"""Search for sets of upgrades on one deployment that satisfy rule 3.

An upgrade set is valid when, applied together, every requirement of an
upgraded package's new release holds and so does every requirement of a
running package that names an upgraded package (graph.violations). Helper
upgrades (packages upgraded only to satisfy a requirement) are found by
depth-first search from each closing upgrade.

The search deepens the allowed set size one upgrade at a time and stops at
the smallest size that has a valid set, so it returns the sets with the fewest
upgrades. Bounds (the search is exact within them):
* closing versions of a package: at most CLASS_LIMIT oldest per set of
  exposures they close;
* helper versions tried per violation: at most FIX_LIMIT, oldest first;
* a set holds at most MAX_SET_SIZE upgrades;
* one deployment's search spends at most SEARCH_NODE_LIMIT nodes, and one plan
  request at most NODE_LIMIT nodes and TIME_LIMIT seconds, after which deployments not yet searched count as having no valid set.
"""
import time
from fractions import Fraction

from .groups import Group
from .graph import RunIndex
from .ranges import in_range

CLASS_LIMIT = 3
FIX_LIMIT = 12
MAX_SET_SIZE = 6
SEARCH_NODE_LIMIT = 1500
NODE_LIMIT = 60000
TIME_LIMIT = 0.4


def slot_key(dep_id, pkgkey, version):
    """Slot a plain upgrade takes alone; wren, heron and crane share by version."""
    if pkgkey[0] == "plain":
        return ("plain", dep_id, pkgkey)
    return (pkgkey, version.key)


class Budget:
    def __init__(self):
        self.nodes = 0
        self.deadline = time.monotonic() + TIME_LIMIT

    def spend(self):
        """Count one search node; False once the plan request has used its allowance."""
        self.nodes += 1
        return self.nodes <= NODE_LIMIT and (self.nodes % 32 or time.monotonic() < self.deadline)

    @property
    def exhausted(self):
        return self.nodes > NODE_LIMIT or time.monotonic() > self.deadline


class Option:
    def __init__(self, delta, gain, closed, cost):
        self.delta = delta
        self.gain = gain
        self.closed = closed
        self.cost = cost

    def rank(self):
        return (self.cost == 0, Fraction(self.gain, max(self.cost, 1)), self.closed, -len(self.delta))


class SetSearch:
    def __init__(self, state, dep_id, day, available, budget):
        self.state = state
        self.dep_id = dep_id
        self.budget = budget
        self.cur = state.deployments[dep_id]["packages"]
        self.releases = {pkgkey: state.find_release(pkgkey, version)
                         for pkgkey, version in self.cur.items()}
        self.closing = {}
        self.index = RunIndex(self.cur, self.releases)
        self.spent = 0
        self.newer = {pkgkey: [v for v in available[pkgkey] if v > version]
                      for pkgkey, version in self.cur.items()}
        self.groups = self._groups(day)
        self.constrained = self._is_constrained()
        self.found = {}

    def _groups(self, day):
        by_pkg = {}
        for adv_id, record in self.state.exposures[self.dep_id].items():
            advisory = self.state.advisories[adv_id]
            by_pkg.setdefault(advisory["pkgkey"], []).append((advisory, record))
        return {pkgkey: Group(self.state, self.dep_id, pkgkey, items, day)
                for pkgkey, items in by_pkg.items()}

    def _is_constrained(self):
        """True when some release of a running package requires another running package."""
        for pkgkey in self.cur:
            for release in [self.releases[pkgkey]] + self.newer[pkgkey]:
                if any((pkgkey[0], name) in self.cur for name, _ in release.requires):
                    return True
        return False

    # --- search -----------------------------------------------------------------

    def best_extension(self, plan_assign, keys, remaining):
        """Best valid set to add to the plan's upgrades of this deployment, or None."""
        best = None
        for delta in self._valid_sets(plan_assign):
            cost = len({slot_key(self.dep_id, p, v) for p, v in delta.items()} - keys)
            if cost > remaining:
                continue
            gain = closed = 0
            for pkgkey, version in delta.items():
                if pkgkey in self.groups:
                    g_gain, g_closed = self.groups[pkgkey].evaluate(version)
                    gain += g_gain
                    closed += g_closed
            option = Option(delta, gain, closed, cost)
            if best is None or option.rank() > best.rank():
                best = option
        return best

    def _valid_sets(self, plan_assign):
        signature = frozenset(plan_assign.items())
        if signature not in self.found:
            self.found[signature] = self._search(plan_assign)
        return self.found[signature]

    def upper_bound(self, plan_assign):
        """(gain, closed) of the best single closing upgrade, ignoring requirements; None if none."""
        best = None
        for pkgkey, group in self.groups.items():
            if pkgkey not in plan_assign:
                top = group.best(group.candidates(self.newer[pkgkey]))
                if top and (best is None or top[:2] > best):
                    best = top[:2]
        return best

    def _search(self, plan_assign):
        results = []
        self.spent = 0
        for limit in range(1, MAX_SET_SIZE + 1):
            for pkgkey in sorted(self.groups):
                if pkgkey in plan_assign:
                    continue
                for version in self._closing_versions(pkgkey):
                    if self.budget.exhausted or self.spent > SEARCH_NODE_LIMIT:
                        return results
                    assign = dict(plan_assign)
                    assign[pkgkey] = version
                    self._dfs(assign, plan_assign, limit, set(), results)
            if results:
                break
        return results

    def _closing_versions(self, pkgkey):
        """Newer versions that close an exposure: the oldest few per set of exposures closed."""
        if pkgkey in self.closing:
            return self.closing[pkgkey]
        group = self.groups[pkgkey]
        per_class = {}
        for version in self.newer[pkgkey]:
            if group.evaluate(version)[1]:
                closed = frozenset(adv["advisory_id"] for adv, _ in group.items
                                   if not any(in_range(version, r) for r in adv["ranges"]))
                per_class.setdefault(closed, []).append(version)
        chosen = [v for versions in per_class.values() for v in versions[:CLASS_LIMIT]]
        self.closing[pkgkey] = sorted(chosen)
        return self.closing[pkgkey]

    def _dfs(self, assign, plan_assign, limit, seen, results):
        signature = frozenset(assign.items())
        self.spent += 1
        if signature in seen or self.spent > SEARCH_NODE_LIMIT or not self.budget.spend():
            return
        seen.add(signature)
        broken = self.index.violations(assign)
        if not broken:
            results.append({k: v for k, v in assign.items() if k not in plan_assign})
            return
        if len(assign) - len(plan_assign) >= limit:
            return
        package, required, rng = broken[0]
        for fixed in (required, package):
            for version in self._fixes(fixed, package, required, rng, assign):
                assign[fixed] = version
                self._dfs(assign, plan_assign, limit, seen, results)
                del assign[fixed]

    def _fixes(self, fixed, package, required, rng, assign):
        """Versions to upgrade `fixed` to, oldest first, that resolve a broken requirement."""
        if fixed in assign or fixed not in self.cur:
            return []
        out = []
        for version in self.newer[fixed]:
            if fixed == required:
                good = in_range(version, rng)
            else:
                required_version = assign.get(required) or self.cur.get(required)
                good = all(required_version is not None and in_range(required_version, r)
                           for name, r in version.requires if (fixed[0], name) == required)
            if good:
                out.append(version)
                if len(out) >= FIX_LIMIT:
                    break
        return out
