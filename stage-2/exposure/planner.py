"""Daily patch planning.

The plan is a set of upgrades, each for one deployment and package (a
"group"). Upgrades of a wren, heron or crane package to the same version share
one slot; each plain upgrade takes its own. Planning is greedy: repeatedly take
the option with the largest closed weight for one slot, either one plain group
with its best version or one shared target version with every group it helps.
It stops only when the slots are used or no group has an upgrade that closes
an exposure, so rule 4 holds. A shared target takes every group it helps, so a
later unplanned group never has a free target left to join.
"""
import heapq
import itertools
from bisect import bisect_left, bisect_right

from .state import is_exposed

PLAIN = "plain"


class Group:
    """One deployment's open exposures on one package."""

    def __init__(self, state, dep_id, pkgkey, items, day):
        self.dep_id = dep_id
        self.pkgkey = pkgkey
        self.items = items
        self.dep = state.deployments[dep_id]
        self.current = self.dep["packages"][pkgkey]
        self.day = day
        self.state = state
        self.cache = {}

    def evaluate(self, version):
        """(closed weight, closed count) of upgrading to `version`; (0, 0) if not newer."""
        if version not in self.cache:
            gain = closed = 0
            if version > self.current:
                for advisory, record in self.items:
                    if not is_exposed(advisory, version):
                        closed += 1
                        gain += self.state.weight(self.dep, advisory, record, self.day)
            self.cache[version] = (gain, closed)
        return self.cache[version]

    def candidates(self, available):
        """Oldest available version of each interval between range bounds, newer than current."""
        start = bisect_right(available, self.current)
        indexes = {start}
        for advisory, _ in self.items:
            for low, high in advisory["ranges"]:
                for bound in (low, high):
                    if bound is not None:
                        indexes.add(bisect_left(available, bound, start))
        return [available[i] for i in sorted(indexes) if i < len(available)]

    def best(self, versions):
        """(gain, closed, version) maximising (gain, closed), oldest on ties; None if nothing closes."""
        best = None
        for version in versions:
            gain, closed = self.evaluate(version)
            if closed and (best is None or (gain, closed) > best[:2]):
                best = (gain, closed, version)
        return best


def _available(state, pkgkey):
    return [v for v in state.releases.get(pkgkey, []) if not state.is_yanked(pkgkey, v)]


def _eligible_groups(state, day):
    groups = []
    for dep_id in state.deployment_order:
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"] or state.is_frozen(dep_id, day):
            continue
        by_pkg = {}
        for adv_id, record in state.exposures[dep_id].items():
            advisory = state.advisories[adv_id]
            by_pkg.setdefault(advisory["pkgkey"], []).append((advisory, record))
        groups.extend(Group(state, dep_id, pkgkey, items, day) for pkgkey, items in by_pkg.items())
    return groups


class Planner:
    def __init__(self, state, day, slots):
        self.slots = slots
        self.available = {}
        self.chosen = {}        # (dep_id, pkgkey) -> Version
        self.heap = []
        self.stamps = {}
        self.sequence = itertools.count()
        self.shared = {}        # shared pkgkey -> [Group], unassigned
        self.candidates = {}    # group -> candidate versions
        for group in _eligible_groups(state, day):
            available = self.available.setdefault(group.pkgkey, _available(state, group.pkgkey))
            versions = group.candidates(available)
            if group.pkgkey[0] == PLAIN:
                self._push_plain(group, versions)
            else:
                self.candidates[group] = versions
                self.shared.setdefault(group.pkgkey, []).append(group)
        for pkgkey in self.shared:
            self._push_shared(pkgkey)

    def _push_plain(self, group, versions):
        best = group.best(versions)
        if best:
            gain, closed, version = best
            eco, name = group.pkgkey
            heapq.heappush(self.heap, (-gain, -closed, group.dep_id, eco, name,
                                       next(self.sequence), "plain", (group, version)))

    def _best_target(self, pkgkey):
        groups = self.shared[pkgkey]
        versions = sorted({v for g in groups for v in self.candidates[g]})
        best = None
        for version in versions:
            gain = closed = 0
            for group in groups:
                g_gain, g_closed = group.evaluate(version)
                gain += g_gain
                closed += g_closed
            if closed and (best is None or (gain, closed) > best[:2]):
                best = (gain, closed, version)
        return best

    def _push_shared(self, pkgkey):
        stamp = self.stamps[pkgkey] = self.stamps.get(pkgkey, 0) + 1
        best = self._best_target(pkgkey) if self.shared[pkgkey] else None
        if best:
            gain, closed, version = best
            first = min(g.dep_id for g in self.shared[pkgkey] if g.evaluate(version)[1])
            heapq.heappush(self.heap, (-gain, -closed, first, pkgkey[0], pkgkey[1],
                                       next(self.sequence), "shared", (pkgkey, version, stamp)))

    def _take_shared(self, pkgkey, version):
        remaining = []
        for group in self.shared[pkgkey]:
            if group.evaluate(version)[1]:
                self.chosen[(group.dep_id, pkgkey)] = version
            else:
                remaining.append(group)
        self.shared[pkgkey] = remaining
        self._push_shared(pkgkey)

    def run(self):
        used = 0
        while self.heap and used < self.slots:
            *_, kind, payload = heapq.heappop(self.heap)
            if kind == "plain":
                group, version = payload
                self.chosen[(group.dep_id, group.pkgkey)] = version
            else:
                pkgkey, version, stamp = payload
                if stamp != self.stamps[pkgkey]:
                    continue
                self._take_shared(pkgkey, version)
            used += 1
        return self._upgrades()

    def _upgrades(self):
        return [(dep_id, pkgkey[0], pkgkey[1], version)
                for (dep_id, pkgkey), version in sorted(
                    self.chosen.items(), key=lambda item: (item[0][0], item[0][1]))]


def build_plan(state, day, slots):
    return Planner(state, day, slots).run()
