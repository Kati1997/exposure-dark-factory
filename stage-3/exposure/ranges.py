"""Version ranges."""


def in_range(version, rng):
    low, high = rng
    return (low is None or version >= low) and (high is None or version < high)


def is_exposed(advisory, version):
    return any(in_range(version, rng) for rng in advisory["ranges"])
