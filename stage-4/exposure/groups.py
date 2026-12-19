"""A deployment's open exposures on one package, and what an upgrade would close."""
from bisect import bisect_left, bisect_right

from .ranges import is_exposed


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
                        gain += self.state.weight(self.dep["criticality"], advisory["severity"],
                                              advisory["exploited_day"], record["fix_by"], self.day)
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
