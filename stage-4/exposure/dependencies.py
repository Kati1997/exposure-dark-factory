"""Search for sets of upgrades on one deployment that satisfy rule 3.

An upgrade set is valid when, applied together, every requirement of an
upgraded package's new release holds and so does every requirement of a
running package that names an upgraded package (graph.RunIndex). The search
starts from each upgrade that closes an exposure and repeatedly fixes the first
broken requirement, either by upgrading the required package to a version
inside the range or by upgrading the requiring package. It works breadth-first,
one more upgrade per level, and stops at the first level that has a set fitting
the free slots (keeping at most MAX_OPTIONS of them to compare by value, which
never hides whether a fitting set exists). Every state is visited once.

Nothing is capped except by what the plan can use: sets never hold more
upgrades than the free slots plus the packages whose upgrade can reuse a slot.
Versions are dropped before the search only when no valid set could use them:
those whose requirements no version of the required package could ever meet,
and those equivalent to an older version (same requirements, same position
among every range that names the package), unless they already have a slot
in the plan. The only other limit is a guard for the 1 s request time: one plan request
spends at most NODE_LIMIT search nodes and TIME_LIMIT seconds on these
searches. It never limits single upgrades, which the planner always completes
first; deployments still to be searched after the guard trips count as having
no valid set.
"""
import time
from bisect import bisect_left, bisect_right
from fractions import Fraction

from .graph import RunIndex
from .ranges import in_range

MAX_OPTIONS = 64
NODE_LIMIT = 400000
TIME_LIMIT = 0.7


def slot_key(dep_id, pkgkey, version):
    """Slot a plain upgrade takes alone; wren, heron and crane share by version."""
    if pkgkey[0] == "plain":
        return ("plain", dep_id, pkgkey)
    return (pkgkey, version.key)


class Budget:
    def __init__(self):
        self.nodes = 0
        self.deadline = time.monotonic() + TIME_LIMIT

    @property
    def exhausted(self):
        return self.nodes > NODE_LIMIT or time.monotonic() > self.deadline

    def spend(self):
        """Count one search node; False once the plan request has used its allowance."""
        self.nodes += 1
        return self.nodes <= NODE_LIMIT and (self.nodes % 32 or time.monotonic() < self.deadline)


class Option:
    def __init__(self, delta, gain, closed, cost):
        self.delta = delta
        self.gain = gain
        self.closed = closed
        self.cost = cost
        self.rank = (cost == 0, Fraction(gain, max(cost, 1)), closed, -len(delta))


class SetSearch:
    def __init__(self, state, dep_id, available, budget, all_groups, shared_found):
        self.state = state
        self.dep_id = dep_id
        self.budget = budget
        self.cur = state.deployments[dep_id]["packages"]
        self.releases = {pkgkey: state.find_release(pkgkey, version)
                         for pkgkey, version in self.cur.items()}
        self.index = RunIndex(self.cur, self.releases)
        self.newer = {pkgkey: available[pkgkey][bisect_right(available[pkgkey], version):]
                      for pkgkey, version in self.cur.items()}
        self.linked = self._linked_packages()
        self.groups = {pkgkey: g for pkgkey, g in all_groups.items() if pkgkey in self.linked}
        self.shared_packages = sorted(k for k in self.linked if k[0] != "plain")
        self.pruned = False
        self.found = shared_found.setdefault(self._class_key(), {})

    def _class_key(self):
        """Deployments with this key run the same linked releases under the same advisories.

        The valid sets of one such deployment are those of every other; only the
        value of a set (its gain) differs, so searches are shared between them.
        """
        run = frozenset((k, self.cur[k]) for k in self.linked)
        advisories = frozenset((k, frozenset(a["advisory_id"] for a, _ in g.items))
                               for k, g in self.groups.items())
        return run, advisories

    def valid_single(self, plan_assign, pkgkey, version):
        """Whether `version` can join the deployment's planned upgrades as one more upgrade."""
        if pkgkey not in self.linked:
            return not version.requires
        assign = {k: v for k, v in plan_assign.items() if k in self.linked}
        assign[pkgkey] = version
        return not self.index.violations(assign)

    def newer_versions(self, pkgkey):
        """Every newer released, non-yanked version of a running package (satisfiable ones once pruned)."""
        return self.all_newer[pkgkey] if self.pruned else self.newer[pkgkey]

    def _linked_packages(self):
        """Running packages in a component of two or more, linked by any release's requirements."""
        parent = {pkgkey: pkgkey for pkgkey in self.cur}

        def find(pkgkey):
            while parent[pkgkey] != pkgkey:
                parent[pkgkey] = parent[parent[pkgkey]]
                pkgkey = parent[pkgkey]
            return pkgkey

        for pkgkey in self.cur:
            for release in [self.releases[pkgkey]] + self.newer[pkgkey]:
                for name, _ in release.requires:
                    if (pkgkey[0], name) in self.cur:
                        parent[find(pkgkey)] = find((pkgkey[0], name))
        sizes = {}
        for pkgkey in self.cur:
            sizes[find(pkgkey)] = sizes.get(find(pkgkey), 0) + 1
        return {pkgkey for pkgkey in self.cur if sizes[find(pkgkey)] > 1}

    def _prune_versions(self):
        """Drop candidate versions whose requirements no version of the required package can meet."""
        changed = True
        while changed:
            changed = False
            for pkgkey in self.linked:
                kept = [v for v in self.newer[pkgkey] if self._satisfiable(pkgkey, v)]
                if len(kept) != len(self.newer[pkgkey]):
                    self.newer[pkgkey] = kept
                    changed = True
        self.all_newer = {pkgkey: list(self.newer[pkgkey]) for pkgkey in self.linked}
        ranges = self._requirement_ranges()
        for pkgkey in self.linked:
            self.newer[pkgkey] = self._representatives(pkgkey, ranges)
        self.pruned = True

    def _requirement_ranges(self):
        """{pkgkey: [range]} of every requirement, in any candidate release, that names it."""
        ranges = {}
        for pkgkey, versions in self.all_newer.items():
            for release in [self.releases[pkgkey]] + versions:
                for name, rng in release.requires:
                    ranges.setdefault((pkgkey[0], name), []).append(rng)
        return ranges

    def _representatives(self, pkgkey, requirement_ranges):
        """The oldest version of each class of versions no valid set can tell apart."""
        bounds = self._bounds(pkgkey, requirement_ranges.get(pkgkey, []))
        seen, reps = set(), []
        for version in self.all_newer[pkgkey]:
            signature = (tuple((name, low and low.key, high and high.key)
                               for name, (low, high) in version.requires),
                         bisect_right(bounds, version))
            if signature not in seen:
                seen.add(signature)
                reps.append(version)
        return reps

    def _bounds(self, pkgkey, requirement_ranges):
        """Sorted version bounds of every range that decides what a version of `pkgkey` does."""
        ranges = list(requirement_ranges)
        if pkgkey in self.groups:
            ranges.extend(rng for advisory, _ in self.groups[pkgkey].items for rng in advisory["ranges"])
        bounds = {b.key: b for low, high in ranges for b in (low, high) if b is not None}
        return sorted(bounds.values())

    def _satisfiable(self, pkgkey, release):
        for name, rng in release.requires:
            target = (pkgkey[0], name)
            if target not in self.cur:
                return False
            options = [self.cur[target]] + self.newer[target]
            low, _ = rng
            first = 0 if low is None else bisect_left(options, low)
            if first >= len(options) or not in_range(options[first], rng):
                return False
        return True

    # --- search -----------------------------------------------------------------

    def upper_bound(self, plan_assign):
        """(gain, closed) of the best single closing upgrade, ignoring requirements; None if none."""
        best = None
        for pkgkey, group in self.groups.items():
            if pkgkey not in plan_assign:
                top = group.best(group.candidates(self.newer[pkgkey]))
                if top and (best is None or top[:2] > best):
                    best = top[:2]
        return best

    def best_extension(self, plan_assign, keys, targets, remaining):
        """Best valid set to add to the plan's upgrades of this deployment, or None.

        `keys` is the set of slot keys in the plan and `targets` the versions the
        plan moves each shared package to; only those of this deployment's wren,
        heron and crane packages can change what a set costs.
        """
        plan_assign = {k: v for k, v in plan_assign.items() if k in self.linked}
        best = None
        for option in self._options(plan_assign, keys, targets, remaining):
            if best is None or option.rank > best.rank:
                best = option
        return best

    def _options(self, plan_assign, keys, targets, remaining):
        """Fitting valid sets; a search is reused while the plan changes nothing it depends on."""
        if self.budget.exhausted:
            return []
        shared = tuple(len(targets.get(pkgkey, ())) for pkgkey in self.shared_packages)
        signature = (frozenset(plan_assign.items()), shared)
        cached = self.found.get(signature)
        if cached and cached[1] >= remaining:
            fitting = [o for o in cached[2] if o.cost <= remaining]
            if fitting or cached[1] == remaining:
                return [o if cached[0] == self.dep_id else self._option(o.delta, keys)
                        for o in fitting]
        if not self.pruned:
            self._prune_versions()
        options = self._search(plan_assign, keys, remaining)
        self.found[signature] = (self.dep_id, remaining, options)
        return options

    def _option(self, delta, keys):
        cost = len({slot_key(self.dep_id, p, v) for p, v in delta.items()} - keys)
        gain = closed = 0
        for pkgkey, version in delta.items():
            if pkgkey in self.groups:
                g_gain, g_closed = self.groups[pkgkey].evaluate(version)
                gain += g_gain
                closed += g_closed
        return Option(delta, gain, closed, cost)

    def _candidates(self, pkgkey):
        """Representative versions plus versions whose slot is already in the plan."""
        if pkgkey not in self._extras:
            extra = [v for v in self.all_newer[pkgkey]
                     if slot_key(None, pkgkey, v) in self._keys] if pkgkey[0] != "plain" else []
            self._extras[pkgkey] = sorted(set(self.newer[pkgkey]) | set(extra)) if extra \
                else self.newer[pkgkey]
        return self._extras[pkgkey]

    def _search(self, plan_assign, keys, remaining):
        """Valid closing sets that fit `remaining` slots, from the first level that has any."""
        free_slots = sum(1 for pkgkey in self.linked if pkgkey[0] != "plain")
        limit = min(len(self.linked) - len(plan_assign), remaining + free_slots)
        self._keys, self._extras = keys, {}
        seen, frontier, options = set(), [], []
        for pkgkey in sorted(self.groups):
            if pkgkey not in plan_assign:
                for version in self._candidates(pkgkey):
                    if self.groups[pkgkey].evaluate(version)[1]:
                        self._push(dict(plan_assign), pkgkey, version, seen, frontier)
        for level in range(1, limit + 1):
            frontier = self._expand(frontier, plan_assign, level == limit, seen, options, remaining)
            if options or not frontier:
                break
        return options

    @staticmethod
    def _push(assign, pkgkey, version, seen, frontier):
        assign[pkgkey] = version
        signature = frozenset(assign.items())
        if signature not in seen:
            seen.add(signature)
            frontier.append(assign)

    def _expand(self, frontier, plan_assign, last_level, seen, options, remaining):
        """Collect the fitting valid sets of this level; return the states one more upgrade away."""
        following = []
        for assign in frontier:
            if not self.budget.spend() or len(options) >= MAX_OPTIONS:
                return []
            broken = self.index.violations(assign)
            if not broken:
                option = self._option({k: v for k, v in assign.items() if k not in plan_assign}, self._keys)
                if option.cost <= remaining:
                    options.append(option)
            elif not last_level:
                self._fix(assign, broken[0], seen, following)
        return following

    def _fix(self, assign, violation, seen, following):
        """States that resolve a broken requirement by upgrading one more package."""
        package, required, rng = violation
        for fixed in (required, package):
            if fixed in assign or fixed not in self.cur:
                continue
            for version in self._candidates(fixed):
                if fixed != required or in_range(version, rng):
                    self._push(dict(assign), fixed, version, seen, following)
