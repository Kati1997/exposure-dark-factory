"""In-memory service state and the rules that derive exposures from it."""
from bisect import bisect_left, insort

EMPTY_BASE = {
    "teams": [], "deployments": [],
    "feed_token": None, "scanner_token": None, "ops_token": None,
}

FIX_BY_DAYS = ((90, 7), (70, 30), (40, 90))
LATE_FIX_BY_DAYS = 180


def fix_by_offset(severity):
    for threshold, days in FIX_BY_DAYS:
        if severity >= threshold:
            return days
    return LATE_FIX_BY_DAYS


def in_range(version, rng):
    low, high = rng
    return (low is None or version >= low) and (high is None or version < high)


def is_exposed(advisory, version):
    return any(in_range(version, rng) for rng in advisory["ranges"])


class State:
    """Packages are identified by pkgkey = (ecosystem, package name)."""

    def __init__(self, base=None):
        self.base = base if base is not None else EMPTY_BASE
        self.events = []
        self.max_day = 0
        self.idem = {}
        self.releases = {}      # pkgkey -> sorted list of Version, as released
        self.yanked = set()     # (pkgkey, Version)
        self.advisories = {}    # advisory_id -> advisory dict
        self.adv_by_pkg = {}    # pkgkey -> [advisory_id]
        self.exposures = {}     # deployment_id -> {advisory_id: {opened_day, fix_by}}
        self.plans = {}         # day -> plan dict
        self.freezes = {}       # deployment_id -> [(from, until)]
        self._load_base()

    def _load_base(self):
        base = self.base
        self.team_ids = {team["team_id"] for team in base["teams"]}
        self.token_caller = {}
        self.caller_token = {}
        self.held_tokens = set()
        for team in base["teams"]:
            self._set_token("team:" + team["team_id"], team["token"])
        for role in ("feed", "scanner", "ops"):
            if base[role + "_token"] is not None:
                self._set_token(role, base[role + "_token"])
        self.deployments = {}
        for dep in base["deployments"]:
            self.deployments[dep["deployment_id"]] = {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": {},
                "last_scan_day": None,
            }
            self.exposures[dep["deployment_id"]] = {}
            self.freezes[dep["deployment_id"]] = []
        self.deployment_order = sorted(self.deployments)

    def _set_token(self, caller, token):
        old = self.caller_token.get(caller)
        if old is not None:
            del self.token_caller[old]
        self.caller_token[caller] = token
        self.token_caller[token] = caller
        self.held_tokens.add(token)

    def give_token(self, caller, token):
        self._set_token(caller, token)

    # --- releases and yanks ------------------------------------------------

    def find_release(self, pkgkey, version):
        """The release equal to `version` (as released), or None."""
        released = self.releases.get(pkgkey, [])
        index = bisect_left(released, version)
        if index < len(released) and released[index] == version:
            return released[index]
        return None

    def add_release(self, pkgkey, version):
        insort(self.releases.setdefault(pkgkey, []), version)

    def is_yanked(self, pkgkey, version):
        return (pkgkey, version) in self.yanked

    def add_yank(self, pkgkey, version):
        self.yanked.add((pkgkey, version))

    # --- freezes ------------------------------------------------------------

    def is_frozen(self, dep_id, day):
        return any(start <= day <= end for start, end in self.freezes[dep_id])

    # --- exposures ----------------------------------------------------------

    def refresh_exposures(self, dep_id, day):
        """Recompute a deployment's open exposures; keep those still holding."""
        dep = self.deployments[dep_id]
        current = self.exposures[dep_id]
        updated = {}
        for pkgkey, version in dep["packages"].items():
            for adv_id in self.adv_by_pkg.get(pkgkey, ()):
                advisory = self.advisories[adv_id]
                if is_exposed(advisory, version):
                    updated[adv_id] = current.get(adv_id) or self._open(advisory, day)
        self.exposures[dep_id] = updated

    def add_advisory(self, advisory, day):
        adv_id = advisory["advisory_id"]
        self.advisories[adv_id] = advisory
        self.adv_by_pkg.setdefault(advisory["pkgkey"], []).append(adv_id)
        for dep_id, dep in self.deployments.items():
            version = dep["packages"].get(advisory["pkgkey"])
            if version is not None and is_exposed(advisory, version):
                self.exposures[dep_id][adv_id] = self._open(advisory, day)

    @staticmethod
    def _open(advisory, day):
        return {"opened_day": day, "fix_by": day + fix_by_offset(advisory["severity"])}

    def weight(self, dep, advisory, record, day):
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
        return (dep["criticality"] * advisory["severity"]
                * (10 if exploited else 1) * (5 if day > record["fix_by"] else 1))

    # --- views --------------------------------------------------------------

    def deployment_view(self, dep):
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": dep["windows"],
            "packages": [{"ecosystem": eco, "package": name, "version": dep["packages"][(eco, name)].text}
                         for eco, name in sorted(dep["packages"])],
            "last_scan_day": dep["last_scan_day"],
        }

    def exposure_view(self, dep_id, adv_id):
        record = self.exposures[dep_id][adv_id]
        advisory = self.advisories[adv_id]
        ecosystem, package = advisory["pkgkey"]
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": self.deployments[dep_id]["packages"][advisory["pkgkey"]].text,
            "opened_day": record["opened_day"],
            "fix_by": record["fix_by"],
            "exploited": advisory["exploited_day"] is not None,
            "overdue": self.max_day > record["fix_by"],
        }

    @staticmethod
    def advisory_view(advisory):
        ecosystem, package = advisory["pkgkey"]
        return {
            "advisory_id": advisory["advisory_id"],
            "ecosystem": ecosystem,
            "package": package,
            "ranges": [{"introduced": None if low is None else low.text,
                        "fixed": None if high is None else high.text}
                       for low, high in advisory["ranges"]],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    def summary(self):
        day = self.max_day
        open_count = overdue = exploited_open = risk = 0
        for dep_id, exposures in self.exposures.items():
            dep = self.deployments[dep_id]
            for adv_id, record in exposures.items():
                advisory = self.advisories[adv_id]
                open_count += 1
                overdue += day > record["fix_by"]
                exploited_open += advisory["exploited_day"] is not None
                risk += self.weight(dep, advisory, record, day)
        return {"day": day, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
