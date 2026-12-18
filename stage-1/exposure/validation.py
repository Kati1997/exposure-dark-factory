"""Request validation helpers and the API error type."""
import re

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VER_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def payload(self):
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message):
    return ApiError(422, "validation_failed", message)


def not_found(message="not found"):
    return ApiError(404, "not_found", message)


def is_int(value):
    return type(value) is int


def int_in(value, low, high, name):
    if not is_int(value) or value < low or value > high:
        raise invalid("%s must be an integer from %d to %d" % (name, low, high))
    return value


def valid_day(value):
    if not is_int(value) or value < 0:
        raise invalid("day must be an integer of 0 or more")
    return value


def valid_id(value, name):
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise invalid("%s is not a valid id" % name)
    return value


def valid_package(value):
    if not isinstance(value, str) or not PKG_RE.fullmatch(value):
        raise invalid("package is not a valid name")
    return value


def parse_version(value, name="version"):
    if not isinstance(value, str):
        raise invalid("%s must be a string" % name)
    match = VER_RE.fullmatch(value)
    if not match:
        raise invalid("%s is not a valid version" % name)
    return tuple(int(part) for part in match.groups())


def format_version(version):
    return ".".join(str(part) for part in version)


def require_object(body, required, optional=()):
    """Check body is an object with all `required` keys and no unnamed ones."""
    if not isinstance(body, dict):
        raise invalid("body must be a JSON object")
    allowed = set(required) | set(optional)
    extra = set(body) - allowed
    if extra:
        raise invalid("unknown field: %s" % sorted(extra)[0])
    missing = [name for name in required if name not in body]
    if missing:
        raise invalid("missing field: %s" % missing[0])
    return body


def parse_criticality(value):
    return int_in(value, 1, 5, "criticality")


def parse_windows(value):
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for item in value:
        int_in(item, 0, 6, "windows entry")
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def parse_range(value):
    require_object(value, ("introduced", "fixed"))
    low = None if value["introduced"] is None else parse_version(value["introduced"], "introduced")
    high = None if value["fixed"] is None else parse_version(value["fixed"], "fixed")
    if low is not None and high is not None and not low < high:
        raise invalid("introduced must be older than fixed")
    return (low, high)


def parse_ranges(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise invalid("ranges must hold 1 to 10 ranges")
    return [parse_range(item) for item in value]


def parse_reset(body):
    """Validate a reset body and return it unchanged."""
    require_object(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = []
    team_ids = set()
    if not isinstance(body["teams"], list):
        raise invalid("teams must be a list")
    for team in body["teams"]:
        require_object(team, ("team_id", "token"))
        team_id = valid_id(team["team_id"], "team_id")
        if team_id in team_ids:
            raise invalid("duplicate team_id")
        team_ids.add(team_id)
        tokens.append(team["token"])
    for name in ("feed_token", "scanner_token", "ops_token"):
        tokens.append(body[name])
    for token in tokens:
        if not isinstance(token, str) or not token:
            raise invalid("tokens must be non-empty strings")
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    if not isinstance(body["deployments"], list):
        raise invalid("deployments must be a list")
    deployment_ids = set()
    for dep in body["deployments"]:
        require_object(dep, ("deployment_id", "team_id", "criticality", "windows"))
        dep_id = valid_id(dep["deployment_id"], "deployment_id")
        if dep_id in deployment_ids:
            raise invalid("duplicate deployment_id")
        deployment_ids.add(dep_id)
        if dep["team_id"] not in team_ids:
            raise invalid("deployment team_id is not a listed team")
        parse_criticality(dep["criticality"])
        parse_windows(dep["windows"])
    return body
