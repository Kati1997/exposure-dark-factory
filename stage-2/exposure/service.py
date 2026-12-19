"""The service: authentication, test endpoints, journaling and replay."""
import json
import threading

from .endpoints import find_endpoint, process
from .dashboard import PAGE, HtmlPage
from .errors import ApiError, invalid
from .state import State
from .validation import parse_reset, require_object

EXPORT_FORMAT = "exposure-state"
EXPORT_VERSION = 2
STAGE_1_EXPORT_VERSION = 1
STRIP_ECOSYSTEM = "strip_ecosystem"


def parse_json_object(raw):
    try:
        body = json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        raise invalid("body is not valid JSON")
    if not isinstance(body, dict):
        raise invalid("body must be a JSON object")
    return body


def strip_ecosystem(value):
    """A copy of a response without the stage-2 `ecosystem` fields."""
    if isinstance(value, dict):
        return {k: strip_ecosystem(v) for k, v in value.items() if k != "ecosystem"}
    if isinstance(value, list):
        return [strip_ecosystem(item) for item in value]
    return value


def apply_event(state, event):
    """Apply one exported or journaled event to `state`."""
    require_object(event, ("op",), ("caller", "method", "path", "body", "key"))
    if event["op"] == STRIP_ECOSYSTEM:
        # Responses completed by a stage-1 service are repeated exactly as they were.
        for entry in state.idem.values():
            entry["payload"] = strip_ecosystem(entry["payload"])
        state.events.append({"op": STRIP_ECOSYSTEM})
        return
    require_object(event, ("op", "caller", "method", "path", "body", "key"))
    if event["op"] != "req" or event["method"] != "POST" \
            or not isinstance(event["body"], dict) or event["caller"] not in state.caller_token:
        raise invalid("bad event")
    _, _, journaled = process(state, event["caller"], "POST", event["path"], {},
                              lambda: event["body"], event["key"])
    if journaled is None:
        raise invalid("event was not a first request")


def replay(entries):
    """Rebuild a State from journal entries."""
    state = State()
    for entry in entries:
        try:
            if entry.get("op") == "reset":
                state = State(entry["body"])
            else:
                apply_event(state, entry)
        except (ApiError, KeyError, TypeError, AttributeError):
            continue
    return state


class Service:
    def __init__(self, journal):
        self.journal = journal
        self.lock = threading.Lock()
        self.state = replay(journal.load())

    def handle(self, method, path, query, raw_body, bearer, key):
        """Return (status, payload); payload None means an empty body."""
        try:
            if path == "/health" and method == "GET":
                return 200, {"status": "ok"}
            if path == "/dashboard" and method == "GET":
                return 200, HtmlPage(PAGE)
            with self.lock:
                if path == "/_test/reset" and method == "POST":
                    return self._reset(raw_body)
                if path == "/_test/export" and method == "GET":
                    return 200, self._export()
                if path == "/_test/import" and method == "POST":
                    return self._import(raw_body)
                return self._authenticated(method, path, query, raw_body, bearer, key)
        except ApiError as error:
            return error.status, error.payload()

    def _authenticated(self, method, path, query, raw_body, bearer, key):
        find_endpoint(method, path)
        caller = self.state.token_caller.get(bearer) if bearer else None
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        status, payload, event = process(self.state, caller, method, path, query,
                                         lambda: parse_json_object(raw_body), key)
        if event is not None:
            self.journal.append(event)
        return status, payload

    def _reset(self, raw_body):
        base = parse_reset(parse_json_object(raw_body))
        self.state = State(base)
        self.journal.rewrite([{"op": "reset", "body": base}])
        return 204, None

    def _export(self):
        return {"format": EXPORT_FORMAT, "version": EXPORT_VERSION,
                "base": self.state.base, "events": self.state.events}

    def _import(self, raw_body):
        doc = parse_json_object(raw_body)
        require_object(doc, ("format", "version", "base", "events"))
        stage_1 = doc["version"] == STAGE_1_EXPORT_VERSION
        if doc["format"] != EXPORT_FORMAT or type(doc["version"]) is not int \
                or doc["version"] not in (STAGE_1_EXPORT_VERSION, EXPORT_VERSION) \
                or not isinstance(doc["events"], list):
            raise invalid("not an exposure export document")
        base = parse_reset(doc["base"])
        state = State(base)
        try:
            for event in doc["events"]:
                if stage_1 and (not isinstance(event, dict) or event.get("op") != "req"):
                    raise invalid("bad event")
                apply_event(state, event)
            if stage_1:
                apply_event(state, {"op": STRIP_ECOSYSTEM})
        except (ApiError, KeyError, TypeError, ValueError, AttributeError):
            raise invalid("export document is inconsistent")
        self.state = state
        self.journal.rewrite([{"op": "reset", "body": base}] + state.events)
        return 204, None
