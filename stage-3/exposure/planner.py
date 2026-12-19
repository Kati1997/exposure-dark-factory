"""Daily patch planning.

A plan is, per deployment, a set of upgrades carried out together (rule 3).
Upgrades of one wren, heron or crane package to one version share a slot;
each plain upgrade takes its own slot.

A deployment's exposed packages split in two kinds:

* simple: packages no release (run or candidate) links to another running
  package. Each is upgraded independently, so the plan picks,
  greedily and per slot, the best single upgrade or the best shared target
  version with every deployment it helps.
* constrained: packages that some requirement ties together. A breadth-first
  search (dependencies.py) finds the sets of upgrades that satisfy
  rule 3 and close an exposure; their value per new slot competes in the same
  greedy loop.

The greedy loop stops only when the slots are used or no option fits, and a
final pass keeps adding what still fits, so rule 4 holds (dependencies.py
states the one time guard that can end a search early).
"""
import heapq
import itertools
from fractions import Fraction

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
        self.candidates = {}     # Group -> candidate versions
        self.searches = {}       # constrained dep_id -> SetSearch
        self.budget = Budget()
        available = {}
        for dep_id in state.deployment_order:
            dep = state.deployments[dep_id]
            if day % 7 not in dep["windows"] or state.is_frozen(dep_id, day) \
                    or not state.exposures[dep_id]:
                continue
            for pkgkey in dep["packages"]:
                if pkgkey not in available:
                    available[pkgkey] = _available(state, pkgkey)
            search = SetSearch(state, dep_id, day, available, self.budget)
            if search.constrained:
                self.searches[dep_id] = search
            self._add_simple_groups(dep_id, available, search.groups)
        for pkgkey in self.shared:
            self._push_shared(pkgkey)
        for dep_id in self.searches:
            self._push_bound(dep_id)

    # --- simple deployments -------------------------------------------------

    def _add_simple_groups(self, dep_id, available, searched):
        by_pkg = {}
        for adv_id, record in self.state.exposures[dep_id].items():
            advisory = self.state.advisories[adv_id]
            if advisory["pkgkey"] not in searched:
                by_pkg.setdefault(advisory["pkgkey"], []).append((advisory, record))
        for pkgkey, items in by_pkg.items():
            group = Group(self.state, dep_id, pkgkey, items, self.day)
            usable = [v for v in available[pkgkey] if not v.requires]
            versions = group.candidates(usable)
            if pkgkey[0] == PLAIN:
                self._push_plain(group, versions)
            else:
                self.candidates[group] = versions
                self.shared.setdefault(pkgkey, []).append(group)

    def _push(self, gain, closed, cost, dep_id, pkgkey, kind, payload):
        heapq.heappush(self.heap, (-Fraction(gain, cost), -Fraction(closed, cost), dep_id,
                                   pkgkey[0], pkgkey[1], next(self.sequence), kind, payload))

    def _push_plain(self, group, versions):
        best = group.best(versions)
        if best:
            gain, closed, version = best
            self._push(gain, closed, 1, group.dep_id, group.pkgkey, "plain", (group, version))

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
            self._push(gain, closed, 1, first, pkgkey, "shared", (pkgkey, version, stamp))

    def _choose(self, dep_id, pkgkey, version):
        self.chosen.setdefault(dep_id, {})[pkgkey] = version

    def _take_plain(self, group, version):
        self._choose(group.dep_id, group.pkgkey, version)
        self.keys.add(slot_key(group.dep_id, group.pkgkey, version))

    def _take_shared(self, pkgkey, version):
        remaining = []
        for group in self.shared[pkgkey]:
            if group.evaluate(version)[1]:
                self._choose(group.dep_id, pkgkey, version)
            else:
                remaining.append(group)
        self.shared[pkgkey] = remaining
        self._add_target(pkgkey, version)
        self._push_shared(pkgkey)

    def _add_target(self, pkgkey, version):
        self.keys.add(slot_key(None, pkgkey, version))
        self.targets.setdefault(pkgkey, []).append(version)

    # --- constrained deployments --------------------------------------------

    def _plan_assign(self, dep_id):
        return self.chosen.get(dep_id, {})

    def _best_set(self, dep_id):
        remaining = self.slots - len(self.keys)
        return self.searches[dep_id].best_extension(self._plan_assign(dep_id), self.keys, remaining)

    def _push_bound(self, dep_id):
        """Queue a constrained deployment at the value of its best upgrade ignoring requirements."""
        bound = self.searches[dep_id].upper_bound(self._plan_assign(dep_id))
        if bound:
            self._push(bound[0], bound[1], 1, dep_id, min(self.searches[dep_id].groups), "set", False)

    def _take_set(self, dep_id, option):
        for pkgkey, version in option.delta.items():
            self._choose(dep_id, pkgkey, version)
            if pkgkey[0] == PLAIN:
                self.keys.add(slot_key(dep_id, pkgkey, version))
            else:
                self._add_target(pkgkey, version)

    # --- the greedy loop and the final pass -----------------------------------

    def run(self):
        while self.heap and len(self.keys) < self.slots:
            neg_value, _closed, dep_id, _eco, _name, _seq, kind, payload = heapq.heappop(self.heap)
            if kind == "plain":
                self._take_plain(*payload)
            elif kind == "shared":
                pkgkey, version, stamp = payload
                if stamp == self.stamps[pkgkey]:
                    self._take_shared(pkgkey, version)
            else:
                self._pop_set(dep_id, neg_value, payload)
        self._final_pass()
        return self._upgrades()

    def _pop_set(self, dep_id, popped_value, searched):
        """Search a constrained deployment when it reaches the top, and take its set if still best."""
        option = self._best_set(dep_id)
        if option is None:
            return
        value = -Fraction(option.gain, max(option.cost, 1))
        if not searched or value > popped_value:
            self._push(option.gain, option.closed, max(option.cost, 1), dep_id,
                       min(option.delta), "set", True)
            return
        self._take_set(dep_id, option)
        self._push_bound(dep_id)

    def _final_pass(self):
        """Add what still costs nothing or still fits, until nothing changes."""
        changed = True
        while changed:
            changed = False
            for dep_id in sorted(self.searches) if len(self.keys) < self.slots else ():
                option = self._best_set(dep_id)
                if option:
                    self._take_set(dep_id, option)
                    changed = True
            changed = self._join_targets() or changed

    def _join_targets(self):
        """Unplanned simple groups use a requirement-free target version already in the plan: it costs no slot."""
        joined = False
        for pkgkey, groups in self.shared.items():
            for group in list(groups):
                usable = sorted(v for v in self.targets.get(pkgkey, []) if not v.requires)
                best = group.best(usable)
                if best:
                    self._choose(group.dep_id, pkgkey, best[2])
                    groups.remove(group)
                    joined = True
        return joined

    def _upgrades(self):
        return [(dep_id, pkgkey[0], pkgkey[1], version)
                for dep_id in sorted(self.chosen)
                for pkgkey, version in sorted(self.chosen[dep_id].items())]


def build_plan(state, day, slots):
    return Planner(state, day, slots).run()
