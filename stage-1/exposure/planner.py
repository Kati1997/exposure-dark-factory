"""Daily patch planning.

For every deployment and package with open exposures, pick the one upgrade
that closes the most weight (then the most exposures, then the oldest
version). Groups are ranked by that gain and the best `slots` are planned,
so a plan is short only when no group has an upgrade that closes anything
(rule 4 of the spec).
"""
from bisect import bisect_left, bisect_right

from .state import is_exposed


def _candidate_versions(released, start, advisories):
    """Oldest released version (at index >= start) in each interval between range boundaries."""
    indexes = {start}
    for advisory in advisories:
        for low, high in advisory["ranges"]:
            for bound in (low, high):
                if bound is not None:
                    indexes.add(bisect_left(released, bound, start))
    return [released[i] for i in sorted(indexes) if i < len(released)]


def _best_upgrade(state, dep, package, items, day):
    """Return (gain, closed_count, version) of the best upgrade, or None."""
    released = state.versions.get(package, [])
    start = bisect_right(released, dep["packages"][package])
    best = None
    for version in _candidate_versions(released, start, [adv for adv, _ in items]):
        gain = closed = 0
        for advisory, record in items:
            if not is_exposed(advisory, version):
                closed += 1
                gain += state.weight(dep, advisory, record, day)
        if closed and (best is None or (gain, closed) > best[:2]):
            best = (gain, closed, version)
    return best


def _group_by_package(state, dep_id):
    groups = {}
    for adv_id, record in state.exposures[dep_id].items():
        advisory = state.advisories[adv_id]
        groups.setdefault(advisory["package"], []).append((advisory, record))
    return groups


def build_plan(state, day, slots):
    ranked = []
    for dep_id in state.deployment_order:
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"]:
            continue
        for package, items in _group_by_package(state, dep_id).items():
            best = _best_upgrade(state, dep, package, items, day)
            if best:
                gain, closed, version = best
                ranked.append((-gain, -closed, dep_id, package, version))
    ranked.sort()
    chosen = sorted(ranked[:slots], key=lambda entry: (entry[2], entry[3]))
    return [(dep_id, package, version) for _, _, dep_id, package, version in chosen]
