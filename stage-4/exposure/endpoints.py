"""Endpoint table and the request pipeline.

Order of checks (spec section 4): route, caller permission, path ids, body,
ids named in the body, repeated key, early state checks (acceptances),
stale_time, then the state the request needs.
"""
import json
import re

from . import planner
from .errors import ApiError, invalid, not_found
from .validation import (
    ID_RE, int_in, parse_criticality, parse_ranges, parse_windows, require_object,
    valid_day, valid_ecosystem, valid_id, valid_package, parse_range,
)
from .versions import ECOSYSTEMS, parse_version

OPS, FEED, SCANNER, TEAM = "ops", "feed", "scanner", "team"
MAX_KEY_LENGTH = 200
LATE_SCAN_DAYS = 14


class Endpoint:
    def __init__(self, method, pattern, callers, execute, parse=None,
                 check_path=None, check_body=None, idempotent=False,
                 check_state=None, lateness=0):
        self.method = method
        self.pattern = re.compile(pattern)
        self.callers = callers
        self.execute = execute
        self.parse = parse            # None for reads
        self.check_path = check_path
        self.check_body = check_body  # 404 checks on ids named in the body
        self.idempotent = idempotent
        self.check_state = check_state  # state refusal that outranks stale_time
        self.lateness = lateness        # days a request may be behind the highest accepted day


def caller_kind(caller):
    return caller.split(":", 1)[0]


# --- path checks ---------------------------------------------------------

def check_deployment(state, caller, params):
    dep = state.deployments.get(params["id"])
    if dep is None:
        raise not_found("unknown deployment")
    if caller_kind(caller) == TEAM and dep["team_id"] != caller[len("team:"):]:
        raise not_found("unknown deployment")


def check_advisory(state, caller, params):
    if params["id"] not in state.advisories:
        raise not_found("unknown advisory")


def check_body_deployment(state, caller, data):
    check_deployment(state, caller, {"id": data["deployment_id"]})


# --- body parsers: return the cleaned data, always including "day" -------

def parse_token(state, body, params=None):
    require_object(body, ("token", "day"), ("team_id", "role", "feed", "scanner"))
    if not isinstance(body["token"], str) or not body["token"]:
        raise invalid("token must be a non-empty string")
    valid_day(body["day"])
    targets = [name for name in ("team_id", "role", "feed", "scanner") if name in body]
    if len(targets) != 1:
        raise invalid("name exactly one of team_id, role, feed or scanner")
    name = targets[0]
    if name == "team_id":
        team_id = valid_id(body["team_id"], "team_id")
        if team_id not in state.team_ids:
            raise not_found("unknown team")
        caller = "team:" + team_id
    elif name == "role":
        if body["role"] not in ("feed", "scanner"):
            raise invalid("role must be feed or scanner")
        caller = body["role"]
    else:
        if body[name] is not True:
            raise invalid("%s must be true" % name)
        caller = name
    return {"day": body["day"], "token": body["token"], "target": caller}


def parse_package(body):
    """The (ecosystem, package) key a body names."""
    return valid_ecosystem(body), valid_package(body["package"])


def parse_requires(pkgkey, value):
    """[(package name, range)] of a release's `requires`."""
    if not isinstance(value, list) or len(value) > 10:
        raise invalid("requires must be a list of at most 10 requirements")
    requires = []
    for item in value:
        require_object(item, ("package", "range"))
        name = valid_package(item["package"])
        if name == pkgkey[1] or any(name == other for other, _ in requires):
            raise invalid("a requirement names another package, once")
        requires.append((name, parse_range(pkgkey[0], item["range"])))
    return requires


def requires_view(requires):
    return [{"package": name, "range": {"introduced": None if low is None else low.text,
                                        "fixed": None if high is None else high.text}}
            for name, (low, high) in requires]


def parse_release(state, body, params=None):
    require_object(body, ("package", "version", "day"), ("ecosystem", "requires"))
    pkgkey = parse_package(body)
    version = parse_version(pkgkey[0], body["version"])
    version.requires = tuple(parse_requires(pkgkey, body.get("requires", [])))
    version.requires_view = requires_view(version.requires)
    return {"day": valid_day(body["day"]), "pkgkey": pkgkey, "version": version}


def parse_advisory(state, body, params=None):
    require_object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                   ("ecosystem",))
    pkgkey = parse_package(body)
    return {"day": valid_day(body["day"]),
            "advisory_id": valid_id(body["advisory_id"], "advisory_id"),
            "pkgkey": pkgkey,
            "ranges": parse_ranges(pkgkey[0], body["ranges"]),
            "severity": int_in(body["severity"], 0, 100, "severity"),
            "likelihood": int_in(body["likelihood"], 0, 1000, "likelihood")}


def parse_amendment(state, body, params=None):
    require_object(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment needs ranges or severity")
    data = {"day": valid_day(body["day"])}
    if "ranges" in body:
        data["ranges"] = parse_ranges(state.advisories[params["id"]]["pkgkey"][0], body["ranges"])
    if "severity" in body:
        data["severity"] = int_in(body["severity"], 0, 100, "severity")
    return data


def parse_flag(state, body, params=None):
    require_object(body, ("day",), ("since",))
    day = valid_day(body["day"])
    data = {"day": day, "since": None}
    if "since" in body:
        data["since"] = int_in(body["since"], 0, day, "since")
    return data


def parse_acceptance(state, body, params=None):
    require_object(body, ("deployment_id", "advisory_id", "until", "day"))
    day = valid_day(body["day"])
    until = valid_day(body["until"])
    if until < day:
        raise invalid("until must be at least day")
    return {"day": day, "until": until,
            "deployment_id": valid_id(body["deployment_id"], "deployment_id"),
            "advisory_id": valid_id(body["advisory_id"], "advisory_id")}


def parse_yank(state, body, params=None):
    require_object(body, ("package", "version", "day"), ("ecosystem",))
    pkgkey = parse_package(body)
    return {"day": valid_day(body["day"]), "pkgkey": pkgkey,
            "version": parse_version(pkgkey[0], body["version"])}


def parse_freeze(state, body, params=None):
    require_object(body, ("deployment_id", "from", "until", "day"))
    day = valid_day(body["day"])
    start = valid_day(body["from"])
    until = valid_day(body["until"])
    if start < day or until < start:
        raise invalid("from must be at least day and until at least from")
    return {"day": day, "deployment_id": valid_id(body["deployment_id"], "deployment_id"),
            "from": start, "until": until}


def parse_day_only(state, body, params=None):
    require_object(body, ("day",))
    return {"day": valid_day(body["day"])}


def parse_scan(state, body, params=None):
    require_object(body, ("day", "packages"))
    day = valid_day(body["day"])
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    packages = {}
    for item in body["packages"]:
        require_object(item, ("package", "version"), ("ecosystem",))
        pkgkey = parse_package(item)
        if pkgkey in packages:
            raise invalid("package listed twice")
        packages[pkgkey] = parse_version(pkgkey[0], item["version"])
    return {"day": day, "packages": packages}


def parse_change(state, body, params=None):
    require_object(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    data = {"day": valid_day(body["day"])}
    if "criticality" in body:
        data["criticality"] = parse_criticality(body["criticality"])
    if "windows" in body:
        data["windows"] = parse_windows(body["windows"])
    return data


def parse_plan(state, body, params=None):
    require_object(body, ("day", "slots"))
    return {"day": valid_day(body["day"]), "slots": int_in(body["slots"], 0, 1000, "slots")}


# --- executors: return (status, payload) or raise ApiError ----------------

def do_token(state, caller, params, data):
    if data["token"] in state.held_tokens:
        raise ApiError(409, "token_taken", "token is held or was held")
    state.give_token(data["target"], data["token"])
    target = data["target"]
    who = {"team_id": target[len("team:"):]} if target.startswith("team:") else {"role": target}
    return 200, {"token": dict(who, day=data["day"])}


def release_view(pkgkey, version, day):
    return {"ecosystem": pkgkey[0], "package": pkgkey[1], "version": version.text, "day": day}


def release_with_requires(pkgkey, version, day):
    return dict(release_view(pkgkey, version, day), requires=version.requires_view)


def do_release(state, caller, params, data):
    if state.find_release(data["pkgkey"], data["version"]):
        raise ApiError(409, "already_released", "version is already released")
    state.add_release(data["pkgkey"], data["version"])
    return 201, {"release": release_with_requires(data["pkgkey"], data["version"], data["day"])}


def do_advisory(state, caller, params, data):
    if data["advisory_id"] in state.advisories:
        raise ApiError(409, "already_exists", "advisory already exists")
    advisory = {"advisory_id": data["advisory_id"], "pkgkey": data["pkgkey"],
                "ranges": data["ranges"], "severity": data["severity"],
                "likelihood": data["likelihood"], "published_day": data["day"],
                "exploited_day": None, "exploit_seq": None, "amended_day": None,
                "withdrawn_day": None, "seq": state.next_seq(),
                "revs": [{"day": data["day"], "seq": state.next_seq(), "withdrawn": False,
                          "ranges": data["ranges"], "severity": data["severity"]}]}
    state.add_advisory(advisory)
    return 201, {"advisory": state.advisory_view(advisory)}


def do_yank(state, caller, params, data):
    released = state.find_release(data["pkgkey"], data["version"])
    if released is None:
        raise ApiError(409, "unknown_release", "version is not released")
    if state.is_yanked(data["pkgkey"], released):
        raise ApiError(409, "already_yanked", "release is already yanked")
    state.add_yank(data["pkgkey"], released)
    return 200, {"yank": release_view(data["pkgkey"], released, data["day"])}


def do_freeze(state, caller, params, data):
    state.freezes[data["deployment_id"]].append((data["from"], data["until"]))
    return 201, {"freeze": {"deployment_id": data["deployment_id"], "from": data["from"],
                            "until": data["until"], "day": data["day"]}}


def _live_advisory(state, params):
    advisory = state.advisories[params["id"]]
    if advisory["withdrawn_day"] is not None:
        raise ApiError(409, "withdrawn", "advisory is withdrawn")
    return advisory


def do_exploited(state, caller, params, data):
    advisory = _live_advisory(state, params)
    if advisory["exploited_day"] is not None:
        raise ApiError(409, "already_exploited", "advisory is already flagged")
    since = data["since"] if data["since"] is not None else data["day"]
    if since < advisory["published_day"]:
        raise ApiError(409, "before_publication", "since is before the advisory was published")
    advisory["exploited_day"] = since
    advisory["exploit_seq"] = state.next_seq()
    return 200, {"advisory": state.advisory_view(advisory)}


def do_amendment(state, caller, params, data):
    advisory = _live_advisory(state, params)
    state.revise_advisory(advisory, data["day"], data.get("ranges"), data.get("severity"))
    return 200, {"advisory": state.advisory_view(advisory)}


def do_withdrawal(state, caller, params, data):
    advisory = _live_advisory(state, params)
    state.revise_advisory(advisory, data["day"], withdrawn=True)
    return 200, {"advisory": state.advisory_view(advisory)}


def check_exposed(state, caller, data):
    """An acceptance needs an exposure of the pair that is open now."""
    if data["advisory_id"] not in state.open_exposures(data["deployment_id"], state.max_day):
        raise ApiError(409, "not_exposed", "the deployment has no open exposure to this advisory")


def do_acceptance(state, caller, params, data):
    state.add_acceptance(data["deployment_id"], data["advisory_id"], data["day"], data["until"])
    return 201, {"acceptance": {"deployment_id": data["deployment_id"],
                                "advisory_id": data["advisory_id"],
                                "from": data["day"], "until": data["until"]}}


def do_scan(state, caller, params, data):
    for (ecosystem, package), version in data["packages"].items():
        if state.find_release((ecosystem, package), version) is None:
            raise ApiError(409, "unknown_release", "%s %s %s is not released"
                           % (ecosystem, package, version.text))
    dep = state.deployments[params["id"]]
    state.add_scan(dep, data["day"], dict(data["packages"]))
    return 200, {"deployment": state.deployment_view(dep)}


def do_change(state, caller, params, data):
    dep = state.deployments[params["id"]]
    state.add_change(dep, data["day"], {f: data[f] for f in ("criticality", "windows") if f in data})
    return 200, {"deployment": state.deployment_view(dep)}


def do_plan(state, caller, params, data):
    if data["day"] in state.plans:
        raise ApiError(409, "already_planned", "a plan exists for this day")
    upgrades = [{"deployment_id": dep_id, "ecosystem": ecosystem, "package": package,
                 "version": version.text}
                for dep_id, ecosystem, package, version
                in planner.build_plan(state, data["day"], data["slots"])]
    plan = {"day": data["day"], "slots": data["slots"], "upgrades": upgrades}
    state.plans[data["day"]] = plan
    return 201, {"plan": plan}


def get_deployment(state, caller, params, query):
    as_of = parse_as_of(state, query)
    return 200, {"deployment": state.deployment_view(state.deployments[params["id"]], as_of)}


def get_advisory(state, caller, params, query):
    return 200, {"advisory": state.advisory_view(state.advisories[params["id"]])}


def get_summary(state, caller, params, query):
    as_of = parse_as_of(state, query)
    cutoff = parse_known(state, query, as_of)
    return 200, state.summary(state.max_day if as_of is None else as_of, cutoff)


def _first(query, name):
    values = query.get(name)
    return values[0] if values else None


def parse_as_of(state, query):
    """as_of as an integer from the history floor to the highest accepted day, or None."""
    raw = _first(query, "as_of")
    if raw is None:
        return None
    if not re.fullmatch(r"[0-9]{1,9}", raw) or not state.history_floor <= int(raw) <= state.max_day:
        raise invalid("as_of must be a day from %d to %d" % (state.history_floor, state.max_day))
    return int(raw)


def parse_known(state, query, as_of):
    """The cutoff for `known`: an integer from as_of to the highest accepted day, or None."""
    raw = _first(query, "known")
    if raw is None:
        return None
    if as_of is None or not re.fullmatch(r"[0-9]{1,9}", raw) or not as_of <= int(raw) <= state.max_day:
        raise invalid("known needs as_of and must be a day from as_of to %d" % state.max_day)
    return state.cutoff_for(int(raw))


def _parse_limit(query):
    raw = _first(query, "limit")
    if raw is None:
        return 100
    if not re.fullmatch(r"[0-9]{1,9}", raw) or not 1 <= int(raw) <= 500:
        raise invalid("limit must be an integer from 1 to 500")
    return int(raw)


def _parse_after(query):
    raw = _first(query, "after")
    if raw is None:
        return None
    parts = raw.split("/")
    if len(parts) != 2 or not all(ID_RE.fullmatch(part) for part in parts):
        raise invalid("after must be <deployment_id>/<advisory_id>")
    return tuple(parts)


def get_exposures(state, caller, params, query):
    limit = _parse_limit(query)
    after = _parse_after(query)
    ecosystem = _first(query, "ecosystem")
    if ecosystem is not None and ecosystem not in ECOSYSTEMS:
        raise invalid("ecosystem must be one of %s" % ", ".join(ECOSYSTEMS))
    as_of = parse_as_of(state, query)
    cutoff = parse_known(state, query, as_of)
    day = state.max_day if as_of is None else as_of
    is_team = caller_kind(caller) == TEAM
    wanted = _first(query, "deployment_id")
    if wanted is not None:
        check_deployment(state, caller, {"id": wanted})
    found = []
    for dep_id in state.deployment_order:
        dep = state.deployments[dep_id]
        if (wanted is not None and dep_id != wanted) or \
                (is_team and dep["team_id"] != caller[len("team:"):]) or \
                (after is not None and dep_id < after[0]):
            continue
        exposures = state.open_exposures(dep_id, day, cutoff)
        for adv_id in sorted(exposures):
            if ecosystem is not None and state.advisories[adv_id]["pkgkey"][0] != ecosystem:
                continue
            if after is None or (dep_id, adv_id) > after:
                found.append((dep_id, adv_id, exposures[adv_id]))
                if len(found) > limit:
                    break
        if len(found) > limit:
            break
    return 200, {"exposures": [state.exposure_view(d, a, record, day, cutoff) for d, a, record in found[:limit]],
                 "has_more": len(found) > limit}


ENDPOINTS = [
    Endpoint("POST", r"/tokens", {OPS}, do_token, parse_token, idempotent=True),
    Endpoint("POST", r"/releases", {FEED}, do_release, parse_release, idempotent=True),
    Endpoint("POST", r"/advisories", {FEED}, do_advisory, parse_advisory, idempotent=True),
    Endpoint("POST", r"/advisories/(?P<id>[^/]+)/exploited", {FEED}, do_exploited,
             parse_flag, check_advisory, idempotent=True),
    Endpoint("POST", r"/advisories/(?P<id>[^/]+)/amendments", {FEED}, do_amendment,
             parse_amendment, check_advisory, idempotent=True),
    Endpoint("POST", r"/advisories/(?P<id>[^/]+)/withdrawal", {FEED}, do_withdrawal,
             parse_day_only, check_advisory, idempotent=True),
    Endpoint("GET", r"/advisories/(?P<id>[^/]+)", {OPS}, get_advisory, check_path=check_advisory),
    Endpoint("POST", r"/deployments/(?P<id>[^/]+)/scans", {SCANNER}, do_scan,
             parse_scan, check_deployment, idempotent=True, lateness=LATE_SCAN_DAYS),
    Endpoint("POST", r"/deployments/(?P<id>[^/]+)/changes", {OPS}, do_change,
             parse_change, check_deployment, idempotent=True),
    Endpoint("GET", r"/deployments/(?P<id>[^/]+)", {OPS, TEAM}, get_deployment,
             check_path=check_deployment),
    Endpoint("GET", r"/exposures", {OPS, TEAM}, get_exposures),
    Endpoint("POST", r"/yanks", {FEED}, do_yank, parse_yank, idempotent=True),
    Endpoint("POST", r"/freezes", {OPS, TEAM}, do_freeze, parse_freeze,
             check_body=check_body_deployment, idempotent=True),
    Endpoint("POST", r"/acceptances", {OPS, TEAM}, do_acceptance, parse_acceptance,
             check_body=check_body_deployment, idempotent=True, check_state=check_exposed),
    Endpoint("POST", r"/plans", {OPS}, do_plan, parse_plan, idempotent=True),
    Endpoint("GET", r"/summary", {OPS}, get_summary),
]


def find_endpoint(method, path):
    for endpoint in ENDPOINTS:
        match = endpoint.pattern.fullmatch(path)
        if match and endpoint.method == method:
            return endpoint, match.groupdict()
    raise not_found("unknown route")


def check_key(key):
    if key is None or not 1 <= len(key) <= MAX_KEY_LENGTH:
        raise invalid("Idempotency-Key must be 1 to 200 characters")


def process(state, caller, method, path, query, load_body, key):
    """Run one authenticated request. Returns (status, payload, journal_event)."""
    endpoint, params = find_endpoint(method, path)
    if caller_kind(caller) not in endpoint.callers:
        raise ApiError(403, "forbidden", "token may not make this call")
    if endpoint.check_path:
        endpoint.check_path(state, caller, params)
    if endpoint.parse is None:
        status, payload = endpoint.execute(state, caller, params, query)
        return status, payload, None
    body = load_body()
    data = endpoint.parse(state, body, params)
    if endpoint.check_body:
        endpoint.check_body(state, caller, data)
    check_key(key)
    return _run_idempotent(state, caller, endpoint, params, path, body, data, key)


def _run_idempotent(state, caller, endpoint, params, path, body, data, key):
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    previous = state.idem.get((caller, key))
    if previous is not None:
        if previous["path"] == path and previous["body"] == canonical:
            return previous["status"], previous["payload"], None
        raise ApiError(409, "idempotency_key_reuse", "key was used for another request")
    try:
        if endpoint.check_state:
            endpoint.check_state(state, caller, data)
        if data["day"] < max(state.max_day - endpoint.lateness, state.history_floor):
            raise ApiError(409, "stale_time", "day is behind the service")
        status, payload = endpoint.execute(state, caller, params, data)
    except ApiError as error:
        status, payload = error.status, error.payload()
    if status in (200, 201):
        state.record_accepted(data["day"])
    state.idem[(caller, key)] = {"path": path, "body": canonical,
                                 "status": status, "payload": payload}
    event = {"op": "req", "caller": caller, "method": endpoint.method, "path": path,
             "body": body, "key": key}
    state.events.append(event)
    return status, payload, event
