"""In-memory service state and the rules that derive exposures from it."""
from bisect import bisect_left, bisect_right, insort

from .graph import via_map
from .ranges import in_range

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


class State:
    """Packages are identified by pkgkey = (ecosystem, package name).

    Every accepted (200/201) request gets a sequence number `seq`, its index in
    `prefix_max`, whose entries are the highest day accepted up to and including
    it. Records remember the `seq` of the request that made them, so a read can
    be limited to the requests accepted before a given one (`cutoff`).
    """

    def __init__(self, base=None):
        self.base = base if base is not None else EMPTY_BASE
        self.events = []
        self.max_day = 0
        self.idem = {}
        self.releases = {}      # pkgkey -> sorted list of Version, as released
        self.yanked = set()     # (pkgkey, Version)
        self.advisories = {}    # advisory_id -> advisory dict
        self.adv_by_pkg = {}    # pkgkey -> [advisory_id]
        self.plans = {}         # day -> plan dict
        self.freezes = {}       # deployment_id -> [(from, until)]
        self.acceptances = {}   # (deployment_id, advisory_id) -> [(from, until, seq)]
        self.history_floor = 0  # no scan, as_of or known below this day
        self.prefix_max = []    # highest accepted day after each accepted request
        self.epoch = 0          # changes whenever exposures could change
        self.range_epoch = 0    # changes whenever an advisory's ranges could change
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
                "scans": [],            # {"day", "seq", "packages", "via"} in (day, seq) order
                "scan_days": [],
                "changes": [{"day": 0, "seq": -1, "criticality": dep["criticality"],
                             "windows": list(dep["windows"])}],
                "intervals": None,      # (range_epoch, scan count, intervals)
                "open_cache": None,     # (epoch, day, exposures)
            }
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

    # --- sequence numbers and prefixes ----------------------------------------

    def next_seq(self):
        """Sequence number of the request being executed."""
        return len(self.prefix_max)

    def record_accepted(self, day):
        self.prefix_max.append(max(self.max_day, day))
        self.max_day = self.prefix_max[-1]
        self.epoch += 1

    def cutoff_for(self, known):
        """Records with seq below the result were accepted before the first request later than `known`."""
        return bisect_right(self.prefix_max, known)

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

    # --- freezes and acceptances --------------------------------------------

    def is_frozen(self, dep_id, day):
        return any(start <= day <= end for start, end in self.freezes[dep_id])

    def add_acceptance(self, dep_id, adv_id, start, until):
        self.acceptances.setdefault((dep_id, adv_id), []).append((start, until, self.next_seq()))

    def accepted_until(self, dep_id, adv_id, day, cutoff=None):
        """Highest `until` among the acceptances covering `day`, or None."""
        found = [until for start, until, seq in self.acceptances.get((dep_id, adv_id), ())
                 if start <= day <= until and (cutoff is None or seq < cutoff)]
        return max(found) if found else None

    # --- scans and deployment changes ----------------------------------------

    def add_scan(self, dep, day, packages):
        scan = {"day": day, "seq": self.next_seq(), "packages": packages, "via": None}
        position = bisect_right(dep["scan_days"], day)
        dep["scans"].insert(position, scan)
        dep["scan_days"].insert(position, day)
        dep["packages"] = dep["scans"][-1]["packages"]
        dep["last_scan_day"] = dep["scan_days"][-1]
        dep["intervals"] = None

    def scan_at(self, dep, day, cutoff=None):
        """The scan a deployment runs by the end of `day`, or None."""
        index = bisect_right(dep["scan_days"], day) - 1
        while index >= 0 and cutoff is not None and dep["scans"][index]["seq"] >= cutoff:
            index -= 1
        return dep["scans"][index] if index >= 0 else None

    def add_change(self, dep, day, values):
        dep.update(values)
        dep["changes"].append({"day": day, "seq": self.next_seq(),
                               "criticality": dep["criticality"], "windows": list(dep["windows"])})

    @staticmethod
    def change_at(dep, day, cutoff=None):
        for change in reversed(dep["changes"]):
            if change["day"] <= day and (cutoff is None or change["seq"] < cutoff):
                return change
        return dep["changes"][0]

    def scan_via(self, scan):
        if scan["via"] is None:
            scan["via"] = via_map(self, scan["packages"])
        return scan["via"]

    # --- advisories ----------------------------------------------------------

    def add_advisory(self, advisory):
        adv_id = advisory["advisory_id"]
        self.advisories[adv_id] = advisory
        self.adv_by_pkg.setdefault(advisory["pkgkey"], []).append(adv_id)
        self.range_epoch += 1

    def revise_advisory(self, advisory, day, ranges=None, severity=None, withdrawn=False):
        """Record an amendment or withdrawal and make it the advisory's current state."""
        revision = {"day": day, "seq": self.next_seq(), "withdrawn": withdrawn}
        if ranges is not None:
            revision["ranges"] = advisory["ranges"] = ranges
        if severity is not None:
            revision["severity"] = advisory["severity"] = severity
        advisory["revs"].append(revision)
        if withdrawn:
            advisory["withdrawn_day"] = day
        else:
            advisory["amended_day"] = day
        self.range_epoch += 1

    @staticmethod
    def severity_at(advisory, day, cutoff=None):
        severity = None
        for revision in advisory["revs"]:
            if revision["day"] <= day and (cutoff is None or revision["seq"] < cutoff) \
                    and "severity" in revision:
                severity = revision["severity"]
        return severity

    @staticmethod
    def exploited_day_at(advisory, cutoff=None):
        flagged = advisory["exploited_day"] is not None
        return advisory["exploited_day"] if flagged and (cutoff is None or advisory["exploit_seq"] < cutoff) \
            else None

    # --- exposures ----------------------------------------------------------

    def _range_events(self, advisory, cutoff):
        """[(day, seq, ranges or None)]: what the advisory covers, moment by moment."""
        events = []
        for revision in advisory["revs"]:
            if cutoff is not None and revision["seq"] >= cutoff:
                break
            if revision["withdrawn"]:
                events.append((revision["day"], revision["seq"], None))
            elif "ranges" in revision:
                events.append((revision["day"], revision["seq"], revision["ranges"]))
        return events

    def intervals(self, dep, cutoff=None):
        """[(advisory_id, pkgkey, start day, end day or None)] of every exposure the deployment had."""
        cached = dep["intervals"]
        if cutoff is None and cached and cached[0] == self.range_epoch:
            return cached[1]
        scans = [s for s in dep["scans"] if cutoff is None or s["seq"] < cutoff]
        found = []
        for pkgkey in sorted({k for scan in scans for k in scan["packages"]}):
            runs = [(s["day"], s["seq"], s["packages"].get(pkgkey)) for s in scans]
            for adv_id in self.adv_by_pkg.get(pkgkey, ()):
                advisory = self.advisories[adv_id]
                if cutoff is not None and advisory["seq"] >= cutoff:
                    continue
                found.extend(self._advisory_intervals(adv_id, pkgkey, runs,
                                                      self._range_events(advisory, cutoff)))
        if cutoff is None:
            dep["intervals"] = (self.range_epoch, found)
        return found

    @staticmethod
    def _advisory_intervals(adv_id, pkgkey, runs, range_events):
        moments = sorted([(d, q, 0, v) for d, q, v in runs] + [(d, q, 1, r) for d, q, r in range_events],
                         key=lambda m: m[:2])
        version = ranges = None
        start = None
        intervals = []
        for day, _, kind, value in moments:
            if kind == 0:
                version = value
            else:
                ranges = value
            holds = version is not None and ranges is not None \
                and any(in_range(version, rng) for rng in ranges)
            if holds and start is None:
                start = day
            elif not holds and start is not None:
                intervals.append((adv_id, pkgkey, start, day))
                start = None
        if start is not None:
            intervals.append((adv_id, pkgkey, start, None))
        return intervals

    def open_exposures(self, dep_id, day, cutoff=None):
        """{advisory_id: record} of the exposures open at the end of `day`."""
        dep = self.deployments[dep_id]
        cached = dep["open_cache"]
        if cutoff is None and cached and cached[0] == self.epoch and cached[1] == day:
            return cached[2]
        scan = self.scan_at(dep, day, cutoff)
        found = {}
        if scan is not None:
            via = self.scan_via(scan)
            for adv_id, pkgkey, start, end in self.intervals(dep, cutoff):
                if start <= day and (end is None or day < end):
                    severity = self.severity_at(self.advisories[adv_id], day, cutoff)
                    found[adv_id] = {"opened_day": start, "fix_by": start + fix_by_offset(severity),
                                     "version": scan["packages"][pkgkey].text,
                                     "via": via[pkgkey]}
        if cutoff is None:
            dep["open_cache"] = (self.epoch, day, found)
        return found

    @staticmethod
    def weight(criticality, severity, exploited_day, fix_by, day):
        return (criticality * severity
                * (10 if exploited_day is not None and exploited_day <= day else 1)
                * (5 if day > fix_by else 1))

    def exposure_weight(self, dep_id, criticality, adv_id, record, day, cutoff=None):
        """Weight of an open exposure on `day`; 0 when it is accepted that day."""
        if self.accepted_until(dep_id, adv_id, day, cutoff) is not None:
            return 0
        advisory = self.advisories[adv_id]
        return self.weight(criticality, self.severity_at(advisory, day, cutoff),
                           self.exploited_day_at(advisory, cutoff), record["fix_by"], day)

    # --- views --------------------------------------------------------------

    def deployment_view(self, dep, as_of=None):
        if as_of is None:
            change, packages, last_scan_day = dep, dep["packages"], dep["last_scan_day"]
        else:
            change = self.change_at(dep, as_of)
            scan = self.scan_at(dep, as_of)
            packages = scan["packages"] if scan else {}
            last_scan_day = scan["day"] if scan else None
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": change["criticality"],
            "windows": list(change["windows"]),
            "packages": [{"ecosystem": eco, "package": name, "version": packages[(eco, name)].text}
                         for eco, name in sorted(packages)],
            "last_scan_day": last_scan_day,
        }

    def exposure_view(self, dep_id, adv_id, record, day, cutoff=None):
        advisory = self.advisories[adv_id]
        ecosystem, package = advisory["pkgkey"]
        exploited_day = self.exploited_day_at(advisory, cutoff)
        accepted = self.accepted_until(dep_id, adv_id, day, cutoff)
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": record["version"],
            "via": list(record["via"]),
            "opened_day": record["opened_day"],
            "fix_by": record["fix_by"],
            "exploited": exploited_day is not None and exploited_day <= day,
            "overdue": accepted is None and day > record["fix_by"],
            "accepted_until": accepted,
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
            "amended_day": advisory["amended_day"],
            "withdrawn_day": advisory["withdrawn_day"],
        }

    def summary(self, as_of, cutoff=None):
        open_count = overdue = exploited_open = risk = 0
        for dep_id, dep in self.deployments.items():
            criticality = self.change_at(dep, as_of, cutoff)["criticality"]
            for adv_id, record in self.open_exposures(dep_id, as_of, cutoff).items():
                view = self.exposure_view(dep_id, adv_id, record, as_of, cutoff)
                open_count += 1
                overdue += view["overdue"]
                exploited_open += view["exploited"]
                risk += self.exposure_weight(dep_id, criticality, adv_id, record, as_of, cutoff)
        return {"day": as_of, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
