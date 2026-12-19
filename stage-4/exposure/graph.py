"""The run graph of a deployment: which running packages require which."""
from .ranges import in_range


def requirements_of(state, pkgkey, version):
    """Requirements of the release equal to `version`: [(package name, range)]."""
    release = state.find_release(pkgkey, version)
    return release.requires if release is not None else ()


def run_edges(state, packages):
    """{P: [Q]} for each requirement of P's release naming a package that is run."""
    edges = {}
    for pkgkey, version in packages.items():
        targets = [(pkgkey[0], name) for name, _ in requirements_of(state, pkgkey, version)]
        edges[pkgkey] = [q for q in targets if q in packages]
    return edges


def via_map(state, packages):
    """{pkgkey: tuple of the top-level package names that reach it}."""
    edges = run_edges(state, packages)
    required = {q for targets in edges.values() for q in targets}
    top_level = {pkgkey for pkgkey in packages if pkgkey not in required}
    reverse = {}
    for p, targets in edges.items():
        for q in targets:
            reverse.setdefault(q, []).append(p)
    result = {}
    for pkgkey in packages:
        seen, stack = {pkgkey}, [pkgkey]
        while stack:
            for p in reverse.get(stack.pop(), ()):
                if p not in seen:
                    seen.add(p)
                    stack.append(p)
        result[pkgkey] = tuple(sorted(q[1] for q in seen if q in top_level))
    return result


class RunIndex:
    """Requirement checks for one deployment's running packages.

    `releases` maps each running package to the release of the version it runs.
    """

    def __init__(self, packages, releases):
        self.packages = packages
        self.required_by = {}   # Q -> [(P, range)] for the requirements of current releases
        for pkgkey, release in releases.items():
            for name, rng in release.requires:
                self.required_by.setdefault((pkgkey[0], name), []).append((pkgkey, rng))

    def violations(self, assign):
        """Requirements broken after applying `assign` ({pkgkey: released Version}).

        Every requirement of an upgraded package's new release must hold, and so
        must every requirement of any other running package that names an
        upgraded package. A requirement on a package that is not run never holds.
        Returns [(P, Q, range)] in a fixed order.
        """
        broken = []
        for pkgkey, release in assign.items():
            for name, rng in release.requires:
                target = (pkgkey[0], name)
                version = assign.get(target) or self.packages.get(target)
                if version is None or not in_range(version, rng):
                    broken.append((pkgkey, target, rng))
        for upgraded, version in assign.items():
            for pkgkey, rng in self.required_by.get(upgraded, ()):
                if pkgkey not in assign and not in_range(version, rng):
                    broken.append((pkgkey, upgraded, rng))
        return sorted(broken, key=lambda item: (item[0], item[1]))
