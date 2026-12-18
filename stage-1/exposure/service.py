"""The service: authentication, test endpoints, journaling and replay."""
import json
import threading

from .endpoints import find_endpoint, process
from .state import State
from .validation import ApiError, invalid, parse_reset, require_object

EXPORT_FORMAT = "exposure-state"
EXPORT_VERSION = 1


def parse_json_object(raw):
    try:
        body = json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        raise invalid("body is not valid JSON")
    if not isinstance(body, dict):
        raise invalid("body must be a JSON object")
    return body


def replay(entries):
    """Rebuild a State from journal entries."""
    state = State()
    for entry in entries:
        try:
            if entry["op"] == "reset":
                state = State(entry["body"])
            elif entry["op"] == "req":
                process(state, entry["caller"], entry["method"], entry["path"],
                        {}, lambda body=entry["body"]: body, entry["key"])
        except (ApiError, KeyError, TypeError):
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
        if doc["format"] != EXPORT_FORMAT or doc["version"] != EXPORT_VERSION \
                or not isinstance(doc["events"], list):
            raise invalid("not an exposure export document")
        base = parse_reset(doc["base"])
        state = State(base)
        try:
            for event in doc["events"]:
                self._replay_event(state, event)
        except (ApiError, KeyError, TypeError, ValueError, AttributeError):
            raise invalid("export document is inconsistent")
        self.state = state
        self.journal.rewrite([{"op": "reset", "body": base}] + state.events)
        return 204, None

    @staticmethod
    def _replay_event(state, event):
        require_object(event, ("op", "caller", "method", "path", "body", "key"))
        if event["op"] != "req" or event["method"] != "POST" \
                or not isinstance(event["body"], dict) or event["caller"] not in _callers(state):
            raise invalid("bad event")
        status, _, journaled = process(state, event["caller"], "POST", event["path"], {},
                                       lambda: event["body"], event["key"])
        if journaled is None:
            raise invalid("event was not a first request")


def _callers(state):
    return set(state.caller_token)
