"""Daily patch planning.

A plan is, per deployment, a set of upgrades carried out together (rule 3).
Upgrades of one wren, heron or crane package to one version share a slot;
each plain upgrade takes its own slot.

Phase 1 plans single upgrades. Each deployment's exposed packages form groups;
the greedy loop repeatedly takes, for one slot, the best single plain upgrade
or the best shared target version with every deployment it helps. A single
upgrade is allowed when it keeps the deployment's whole set valid (rule 3),
which is checked when it is taken. A sweep then adds every single upgrade that
still closes an exposure and fits, so phase 1 never leaves one out.

Phase 2 uses the remaining slots on sets of several upgrades (an upgrade plus
the helper upgrades its requirements need), found by the search in
dependencies.py. Only that search is bounded in time.
"""
import heapq
import itertools

from .dependencies import Budget, SetSearch, slot_key
from .groups import Group

PLAIN = "plain"


def _available(state, pkgkey):
    return [v for v in state.releases.get(pkgkey, []) if not state.is_yanked(pkgkey, v)]


class Planner:
    def __init__(self, state, day, slots):
        self.state = state
        self.day = day
        self.slots = slots
        self.keys = set()        # slot keys in use
        self.chosen = {}         # dep_id -> {pkgkey: released Version}
        self.targets = {}        # shared pkgkey -> [Version] in the plan
        self.heap = []
        self.sequence = itertools.count()
        self.stamps = {}
        self.shared = {}         # shared pkgkey -> [Group], unassigned
        self.candidates = {}     # Group -> versions to try as a single upgrade
        self.groups = []         # every Group, in deployment order
        self.touched_deps = None  # deployments whose upgrades changed since the last sweep (None: all)
        self.touched_pkgs = set()  # shared packages that gained a slot since the last sweep
        self.searches = {}       # dep_id -> SetSearch, for deployments with linked exposed packages
        self.bounds = {}         # dep_id -> best single closing gain ignoring requirements
        self.budget = Budget()
        self.found = {}          # searches shared by deployments in the same class
        available = {}
        for dep_id in state.deployment_order:
            dep = state.deployments[dep_id]
            if day % 7 not in dep["windows"] or state.is_frozen(dep_id, day):
                continue
            exposures = self._plannable(dep_id)
            if not exposures:
                continue
            for pkgkey in dep["packages"]:
                if pkgkey not in available:
                    available[pkgkey] = _available(state, pkgkey)
            self._add_deployment(dep_id, available, exposures)
        for group in self.groups:
            self._queue(group)
        for pkgkey in self.shared:
            self._push_shared(pkgkey)

    def _plannable(self, dep_id):
        """The deployment's open exposures now, without those accepted on the plan's day."""
        return {adv_id: record
                for adv_id, record in self.state.open_exposures(dep_id, self.state.max_day).items()
                if self.state.accepted_until(dep_id, adv_id, self.day) is None}

    def _add_deployment(self, dep_id, available, exposures):
        groups = self._exposure_groups(dep_id, exposures)
        search = SetSearch(self.state, dep_id, available, self.budget, groups, self.found)
        if search.groups:
            self.searches[dep_id] = search
        for pkgkey, group in groups.items():
            versions = search.newer_versions(pkgkey)
            if pkgkey not in search.linked:
                versions = [v for v in versions if not v.requires]
            self.candidates[group] = group.candidates(versions)
            self.groups.append(group)

    def _exposure_groups(self, dep_id, exposures):
        by_pkg = {}
        for adv_id, record in exposures.items():
            advisory = self.state.advisories[adv_id]
            by_pkg.setdefault(advisory["pkgkey"], []).append((advisory, record))
        return {pkgkey: Group(self.state, dep_id, pkgkey, items, self.day)
                for pkgkey, items in by_pkg.items()}

    # --- validity -------------------------------------------------------------

    def _plan_assign(self, dep_id):
        return self.chosen.get(dep_id, {})

    def _allowed(self, group, version):
        """Whether `version` can be added to the deployment's planned upgrades."""
        search = self.searches.get(group.dep_id)
        if search is None:
            return not version.requires
        return search.valid_single(self._plan_assign(group.dep_id), group.pkgkey, version)

    def _best_single(self, group, versions):
        """(gain, closed, version) of the best allowed single upgrade among `versions`, or None."""
        best = None
        for version in versions:
            gain, closed = group.evaluate(version)
            if closed and (best is None or (gain, closed) > best[:2]) and self._allowed(group, version):
                best = (gain, closed, version)
        return best

    # --- the heap -------------------------------------------------------------

    def _queue(self, group):
        if group.pkgkey[0] == PLAIN:
            self._push_plain(group)
        else:
            self.shared.setdefault(group.pkgkey, []).append(group)

    def _push(self, gain, closed, dep_id, pkgkey, kind, payload):
        heapq.heappush(self.heap, (-gain, -closed, dep_id,
                                   pkgkey[0], pkgkey[1], next(self.sequence), kind, payload))

    def _push_plain(self, group):
        best = self._best_single(group, self.candidates[group])
        if best:
            self._push(best[0], best[1], group.dep_id, group.pkgkey, "plain", (group, best[2]))

    def _best_target(self, pkgkey):
        groups = self.shared[pkgkey]
        versions = sorted({v for g in groups for v in self.candidates[g]})
        best = None
        for version in versions:
            gain = closed = 0
            for group in groups:
                g_gain, g_closed = group.evaluate(version)
                if g_closed and self._allowed(group, version):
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
            first = min(g.dep_id for g in self.shared[pkgkey]
                        if g.evaluate(version)[1] and self._allowed(g, version))
            self._push(gain, closed, first, pkgkey, "shared", (pkgkey, version, stamp))

    # --- taking upgrades --------------------------------------------------------

    def _choose(self, dep_id, pkgkey, version):
        self.chosen.setdefault(dep_id, {})[pkgkey] = version
        if self.touched_deps is not None:
            self.touched_deps.add(dep_id)
        self.bounds.pop(dep_id, None)
        if pkgkey[0] == PLAIN:
            self.keys.add(slot_key(dep_id, pkgkey, version))
        else:
            self.keys.add(slot_key(None, pkgkey, version))
            self.targets.setdefault(pkgkey, []).append(version)
            self.touched_pkgs.add(pkgkey)

    def _take_shared(self, pkgkey, version):
        remaining = []
        for group in self.shared[pkgkey]:
            if group.evaluate(version)[1] and self._allowed(group, version):
                self._choose(group.dep_id, pkgkey, version)
            else:
                remaining.append(group)
        self.shared[pkgkey] = remaining
        self._push_shared(pkgkey)

    def _take_set(self, dep_id, option):
        for pkgkey, version in option.delta.items():
            self._choose(dep_id, pkgkey, version)

    # --- phase 1: single upgrades ---------------------------------------------

    def run(self):
        self._greedy()
        while True:
            progress = self._sweep()
            if len(self.keys) < self.slots:
                progress = self._take_best_set() or progress
            if not progress:
                break
        return self._upgrades()

    def _greedy(self):
        while self.heap and len(self.keys) < self.slots:
            *_, kind, payload = heapq.heappop(self.heap)
            if kind == "plain":
                group, version = payload
                if group.pkgkey in self._plan_assign(group.dep_id):
                    continue
                if self._allowed(group, version):
                    self._choose(group.dep_id, group.pkgkey, version)
                else:
                    self._push_plain(group)
            else:
                pkgkey, version, stamp = payload
                if stamp == self.stamps[pkgkey]:
                    self._take_shared(pkgkey, version)

    def _sweep(self):
        """Add every allowed single upgrade that still closes an exposure and fits the slots.

        Only groups whose answer can have changed are looked at: those of a
        deployment whose upgrades changed, and those on a shared package that
        gained a slot (a free join). The first sweep looks at every group.
        """
        progress = False
        for group in self._swept_groups():
            if group.pkgkey in self._plan_assign(group.dep_id):
                continue
            option = self._best_fitting(group)
            if option:
                self._choose(group.dep_id, group.pkgkey, option)
                progress = True
        return progress

    def _swept_groups(self):
        deps, pkgs = self.touched_deps, self.touched_pkgs
        self.touched_deps, self.touched_pkgs = set(), set()
        if deps is None:
            return list(self.groups)
        return [g for g in self.groups if g.dep_id in deps or g.pkgkey in pkgs]

    def _best_fitting(self, group):
        """The allowed upgrade of `group` that closes the most and fits: a slot in the plan is free."""
        remaining = self.slots - len(self.keys)
        targets = self.targets.get(group.pkgkey, [])
        if remaining == 0:
            versions = list(targets)
        else:
            versions = list(self.candidates[group])
            versions += [v for v in targets if v not in versions]
        best = self._best_rank(group, versions, remaining)
        search = self.searches.get(group.dep_id)
        if best is None and remaining > 0 and search is not None and group.pkgkey in search.linked:
            # Interval representatives may all be invalid for a linked package; try every version.
            best = self._best_rank(group, search.newer_versions(group.pkgkey), remaining)
        return best[1] if best else None

    def _best_rank(self, group, versions, remaining):
        best = None
        for version in versions:
            gain, closed = group.evaluate(version)
            if not closed:
                continue
            free = group.pkgkey[0] != PLAIN and slot_key(None, group.pkgkey, version) in self.keys
            rank = (free, gain, closed)
            if (free or remaining > 0) and (best is None or rank > best[0]) \
                    and self._allowed(group, version):
                best = (rank, version)
        return best

    # --- phase 2: sets with helper upgrades -------------------------------------

    def _bound(self, dep_id):
        """Gain of the best closing upgrade of the deployment, ignoring requirements (0 if none)."""
        if dep_id not in self.bounds:
            bound = self.searches[dep_id].upper_bound(self._plan_assign(dep_id))
            self.bounds[dep_id] = bound[0] if bound else None
        return self.bounds[dep_id]

    def _take_best_set(self):
        """Take the best valid set of several upgrades that fits; False if none exists.

        Deployments are searched by falling bound; the search stops early once
        the best set found beats every remaining bound.
        """
        remaining = self.slots - len(self.keys)
        bounded = [(self._bound(dep_id), dep_id) for dep_id in sorted(self.searches)]
        best = None
        for bound, dep_id in sorted((b for b in bounded if b[0] is not None), key=lambda b: -b[0]):
            if best and bound <= best[1].gain:
                break
            option = self.searches[dep_id].best_extension(
                self._plan_assign(dep_id), self.keys, self.targets, remaining)
            if option and (best is None or option.rank > best[1].rank):
                best = (dep_id, option)
        if best:
            self._take_set(*best)
        return best is not None

    def _upgrades(self):
        return [(dep_id, pkgkey[0], pkgkey[1], version)
                for dep_id in sorted(self.chosen)
                for pkgkey, version in sorted(self.chosen[dep_id].items())]


def build_plan(state, day, slots):
    return Planner(state, day, slots).run()
