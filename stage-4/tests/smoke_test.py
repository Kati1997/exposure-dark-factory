"""Smoke tests: start the server locally and exercise the main flows."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]},
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Base(unittest.TestCase):
    data_dir = None

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.port = free_port()
        cls.start()

    @classmethod
    def start(cls):
        env = dict(os.environ, PORT=str(cls.port), DATA_DIR=cls.tmp.name)
        cls.proc = subprocess.Popen([sys.executable, "-m", "exposure.server"], cwd=ROOT, env=env)
        for _ in range(100):
            try:
                if cls.call("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    @classmethod
    def stop(cls):
        cls.proc.kill()
        cls.proc.wait()

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        cls.tmp.cleanup()

    @classmethod
    def call(cls, method, path, body=None, token=None, key=None, raw=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (cls.port, path),
                                     data=data, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        if key:
            req.add_header("Idempotency-Key", key)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                text = resp.read()
                return resp.status, json.loads(text) if text else None
        except urllib.error.HTTPError as err:
            text = err.read()
            return err.code, json.loads(text) if text else None

    def setUp(self):
        self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)
        self.n = 0

    def post(self, path, body, token, key=None):
        self.n += 1
        return self.call("POST", path, body, token, key or "k%d" % self.n)

    def seed(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases", {"package": "libz", "version": v, "day": 0}, "feed")[0], 201)
        adv = {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 1,
               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "day": 1}
        self.assertEqual(self.post("/advisories", adv, "feed")[0], 201)
        scan = {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}
        self.assertEqual(self.post("/deployments/d1/scans", scan, "scan")[0], 200)


class Flows(Base):
    def test_auth_and_errors(self):
        self.assertEqual(self.call("GET", "/summary")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token="feed")[0], 403)
        self.assertEqual(self.call("GET", "/nope", token="ops")[0], 404)
        self.assertEqual(self.call("POST", "/releases", token="feed", key="x", raw=b"{")[0], 422)
        self.assertEqual(self.post("/releases", {"package": "a", "version": "01.0.0", "day": 0}, "feed")[0], 422)
        self.assertEqual(self.post("/releases", {"package": "a", "version": "1.0.0", "day": True}, "feed")[0], 422)
        self.assertEqual(self.call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, "feed")[0], 422)

    def test_exposure_lifecycle_and_team_scope(self):
        self.seed()
        status, body = self.call("GET", "/exposures", token="ops")
        self.assertEqual(status, 200)
        exp = body["exposures"][0]
        self.assertEqual((exp["fix_by"], exp["opened_day"], exp["version"]), (32 + 0, 2, "1.0.0"))
        self.assertEqual(self.call("GET", "/exposures", token="tt2")[1]["exposures"], [])
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt2")[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt1")[0], 200)
        self.assertEqual(self.call("GET", "/exposures?limit=0", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=zz", token="ops")[0], 404)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 3}, "feed")[0], 200)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 3}, "feed")[0], 409)
        summary = self.call("GET", "/summary", token="ops")[1]
        self.assertEqual(summary["risk"], 3 * 75 * 10)
        scan = {"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]}
        self.post("/deployments/d1/scans", scan, "scan")
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1]["exposures"], [])

    def test_stale_and_idempotency(self):
        rel = {"package": "p", "version": "1.0.0", "day": 5}
        first = self.call("POST", "/releases", rel, "feed", "same")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.call("POST", "/releases", rel, "feed", "same"), first)
        self.assertEqual(self.call("POST", "/releases", dict(rel, version="2.0.0"), "feed", "same")[0], 409)
        self.assertEqual(self.post("/releases", dict(rel, version="2.0.0", day=4), "feed")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.post("/releases", rel, "feed")[1]["error"]["code"], "already_released")

    def test_plan(self):
        self.seed()
        status, body = self.post("/plans", {"day": 3, "slots": 5}, "ops")
        self.assertEqual(status, 201)
        self.assertEqual(body["plan"]["upgrades"],
                         [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        self.assertEqual(self.post("/plans", {"day": 3, "slots": 5}, "ops")[1]["error"]["code"], "already_planned")
        self.assertEqual(self.post("/plans", {"day": 4, "slots": 0}, "ops")[1]["plan"]["upgrades"], [])

    def test_tokens(self):
        self.assertEqual(self.post("/tokens", {"team_id": "t1", "token": "new", "day": 1}, "ops")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt1")[0], 401)
        self.assertEqual(self.call("GET", "/deployments/d1", token="new")[0], 200)
        self.assertEqual(self.post("/tokens", {"team_id": "t1", "token": "tt1", "day": 1}, "ops")[0], 409)
        self.assertEqual(self.post("/tokens", {"role": "feed", "token": "f2", "day": 1}, "ops")[0], 200)
        self.assertEqual(self.post("/tokens", {"team_id": "t1", "role": "feed", "token": "f3", "day": 1}, "ops")[0], 422)
        self.assertEqual(self.post("/tokens", {"team_id": "zz", "token": "f3", "day": 1}, "ops")[0], 404)

    def test_export_import(self):
        self.seed()
        doc = self.call("GET", "/_test/export")[1]
        self.call("POST", "/_test/reset", RESET)
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1]["exposures"], [])
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(len(self.call("GET", "/exposures", token="ops")[1]["exposures"]), 1)
        self.assertEqual(self.call("POST", "/_test/import", {"x": 1})[0], 422)
        self.assertEqual(len(self.call("GET", "/exposures", token="ops")[1]["exposures"]), 1)

    def test_restart_keeps_state(self):
        self.seed()
        before = self.call("GET", "/exposures", token="ops")
        self.stop()
        with open(os.path.join(self.tmp.name, "journal.log"), "ab") as f:
            f.write(b'{"op":"req","tor')
        self.start()
        self.assertEqual(self.call("GET", "/exposures", token="ops"), before)
        scan = {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}
        self.assertEqual(self.call("POST", "/deployments/d1/scans", scan, "scan", "k4")[0], 200)


class Stage2(Base):
    def release(self, eco, pkg, version, day=0):
        return self.post("/releases", {"ecosystem": eco, "package": pkg, "version": version, "day": day}, "feed")

    def advise(self, adv_id, eco, pkg, lo, hi, severity=50, day=0):
        body = {"advisory_id": adv_id, "ecosystem": eco, "package": pkg, "severity": severity,
                "likelihood": 1, "ranges": [{"introduced": lo, "fixed": hi}], "day": day}
        return self.post("/advisories", body, "feed")

    def scan(self, dep, entries, day=1):
        return self.post("/deployments/%s/scans" % dep,
                         {"day": day, "packages": [dict(ecosystem=e, package=p, version=v) for e, p, v in entries]},
                         "scan")

    def test_ecosystem_validation_and_equal_versions(self):
        self.assertEqual(self.release("npm", "libz", "1.0.0")[0], 422)
        self.assertEqual(self.release("wren", "libz", "1.0")[0], 422)
        self.assertEqual(self.release("heron", "libz", "2.0")[0], 201)
        self.assertEqual(self.release("heron", "libz", "2.0.0")[1]["error"]["code"], "already_released")
        self.assertEqual(self.release("plain", "libz", "2.0")[0], 422)
        self.assertEqual(self.release("wren", "libz", "1.0.0+build")[0], 201)
        self.assertEqual(self.release("wren", "libz", "1.0.0+other")[1]["error"]["code"], "already_released")
        self.assertEqual(self.scan("d1", [("heron", "libz", "2.0.0.0"), ("heron", "libz", "2.0")])[0], 422)
        status, body = self.scan("d1", [("heron", "libz", "2.0.0"), ("wren", "libz", "1.0.0")])
        self.assertEqual(status, 200)
        self.assertEqual([(p["ecosystem"], p["version"]) for p in body["deployment"]["packages"]],
                         [("heron", "2.0.0"), ("wren", "1.0.0")])

    def test_exposure_ecosystem_filter(self):
        self.release("heron", "libz", "1.0")
        self.release("crane", "libz", "1.0-1")
        self.advise("A1", "heron", "libz", "1.0", "2.0")
        self.advise("A2", "crane", "libz", None, "1.1")
        self.scan("d1", [("heron", "libz", "1.0"), ("crane", "libz", "1.0-1")])
        rows = self.call("GET", "/exposures", token="ops")[1]["exposures"]
        self.assertEqual([(r["advisory_id"], r["ecosystem"]) for r in rows], [("A1", "heron"), ("A2", "crane")])
        rows = self.call("GET", "/exposures?ecosystem=crane", token="ops")[1]["exposures"]
        self.assertEqual([r["advisory_id"] for r in rows], ["A2"])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=npm", token="ops")[0], 422)

    def test_shared_slots_yank_and_freeze(self):
        for d in ("d1", "d2"):
            self.post("/deployments/%s/changes" % d, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "ops")
        for v in ("1.0", "2.0", "3.0"):
            self.release("heron", "libz", v)
        self.release("plain", "p", "1.0.0")
        self.release("plain", "p", "2.0.0")
        self.advise("A1", "heron", "libz", None, "2.0")
        self.advise("A2", "plain", "p", None, "2.0.0")
        self.scan("d1", [("heron", "libz", "1.0"), ("plain", "p", "1.0.0")])
        self.scan("d2", [("heron", "libz", "1.0")])
        upgrades = self.post("/plans", {"day": 7, "slots": 1}, "ops")[1]["plan"]["upgrades"]
        self.assertEqual([(u["deployment_id"], u["package"]) for u in upgrades],
                         [("d1", "libz"), ("d2", "libz")])
        self.assertEqual(self.post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 8}, "feed")[0], 200)
        self.assertEqual(self.post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 8}, "feed")[1]["error"]["code"], "already_yanked")
        self.assertEqual(self.post("/yanks", {"package": "zzz", "version": "1.0.0", "day": 8}, "feed")[1]["error"]["code"], "unknown_release")
        self.assertEqual(self.post("/freezes", {"deployment_id": "d1", "from": 9, "until": 8, "day": 8}, "ops")[0], 422)
        self.assertEqual(self.post("/freezes", {"deployment_id": "d1", "from": 14, "until": 14, "day": 8}, "tt2")[0], 404)
        self.assertEqual(self.post("/freezes", {"deployment_id": "d1", "from": 14, "until": 14, "day": 8}, "tt1")[0], 201)
        plan = self.post("/plans", {"day": 14, "slots": 5}, "ops")[1]["plan"]
        self.assertEqual([(u["deployment_id"], u["ecosystem"], u["version"]) for u in plan["upgrades"]],
                         [("d2", "heron", "3.0")])

    def test_dashboard_page(self):
        req = urllib.request.urlopen("http://127.0.0.1:%d/dashboard" % self.port, timeout=5)
        html = req.read().decode()
        self.assertIn("text/html", req.headers["Content-Type"])
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                       "summary-risk", "exposures-ecosystem", "exposures"):
            self.assertIn('data-testid="%s"' % testid, html)
        self.assertNotIn("http://", html.replace("http://127", ""))
        self.assertNotIn("https://", html)

    def test_import_stage_1_document(self):
        events = [
            {"op": "req", "caller": "feed", "method": "POST", "path": "/releases",
             "body": {"package": "libz", "version": "1.0.0", "day": 3}, "key": "r1"},
        ]
        doc = {"format": "exposure-state", "version": 1, "base": RESET, "events": events}
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        repeat = self.call("POST", "/releases", events[0]["body"], "feed", "r1")
        self.assertEqual(repeat, (201, {"release": {"package": "libz", "version": "1.0.0", "day": 3}}))
        self.assertEqual(self.call("GET", "/summary?as_of=2", token="ops")[0], 422)
        self.assertEqual(self.call("POST", "/releases", dict(events[0]["body"], day=2), "feed", "r2")[1]["error"]["code"], "stale_time")
        exported = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", exported)[0], 204)
        self.assertEqual(self.call("POST", "/_test/import", dict(doc, version=9))[0], 422)


def req(package, low=None, high=None):
    return {"package": package, "range": {"introduced": low, "fixed": high}}


class Stage3(Stage2):
    def setUp(self):
        super().setUp()
        self.post("/deployments/d1/changes", {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "ops")

    def rel(self, package, version, requires=None, day=0, eco=None):
        body = {"package": package, "version": version, "day": day}
        if requires is not None:
            body["requires"] = requires
        if eco:
            body["ecosystem"] = eco
        return self.post("/releases", body, "feed")

    def clients_fixture(self):
        self.rel("libz", "1.0.0"), self.rel("libz", "1.1.0"), self.rel("libz", "2.0.0")
        self.rel("api", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("api", "2.0.0", [req("libz", "1.1.0")])
        self.rel("worker", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")])
        self.advise("A1", "plain", "libz", None, "1.1.0", day=1)
        self.scan("d1", [("plain", p, "1.0.0") for p in ("libz", "api", "worker")], day=2)

    def test_requires_validation(self):
        self.assertEqual(self.rel("a", "1.0.0")[1]["release"]["requires"], [])
        status, body = self.rel("b", "1.0.0", [req("a", "1.0.0", "2.0.0")])
        self.assertEqual((status, body["release"]["requires"]), (201, [req("a", "1.0.0", "2.0.0")]))
        for bad in ([req("c")] * 2, [req("c2")] + [req("x%d" % i) for i in range(10)], [req("d")],
                    [req("e", "2.0.0", "1.0.0")], [{"package": "e"}], [dict(req("e"), extra=1)]):
            self.assertEqual(self.rel("d", "1.0.0", bad)[0], 422, bad)
        self.assertEqual(self.rel("w", "1.0.0", [req("z", "1.0")], eco="wren")[0], 422)
        self.assertEqual(self.rel("a", "1.0.0")[1]["error"]["code"], "already_released")

    def test_via_and_rule_3_sets(self):
        self.clients_fixture()
        exposure = self.call("GET", "/exposures", token="ops")[1]["exposures"][0]
        self.assertEqual((exposure["package"], exposure["via"]), ("libz", ["api", "worker"]))
        self.assertEqual(self.post("/plans", {"day": 3, "slots": 2}, "ops")[1]["plan"]["upgrades"], [])
        upgrades = self.post("/plans", {"day": 4, "slots": 3}, "ops")[1]["plan"]["upgrades"]
        self.assertEqual([(u["package"], u["version"]) for u in upgrades],
                         [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])

    def test_rule_4_considers_every_closing_version(self):
        for v in range(6):
            self.rel("libz", "1.%d.0" % v)
        self.rel("app", "1.0.0", [req("libz", None, "1.1.0")])
        self.rel("app", "2.0.0", [req("libz", "1.4.0", "2.0.0")])
        self.advise("A1", "plain", "libz", None, "1.1.0", day=1)
        self.scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=2)
        upgrades = self.post("/plans", {"day": 7, "slots": 5}, "ops")[1]["plan"]["upgrades"]
        self.assertEqual([(u["package"], u["version"]) for u in upgrades],
                         [("app", "2.0.0"), ("libz", "1.4.0")])

    def test_rule_4_single_upgrade_beyond_the_oldest_closing_version(self):
        self.rel("libz", "1.0.0"), self.rel("libz", "1.1.0")
        self.rel("libz", "1.2.0", [req("ghost")]), self.rel("libz", "1.3.0")
        self.rel("app", "1.0.0", [req("libz", "1.0.0")])
        self.advise("A1", "plain", "libz", None, "1.2.0", day=1)
        self.scan("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=2)
        upgrades = self.post("/plans", {"day": 3, "slots": 1}, "ops")[1]["plan"]["upgrades"]
        self.assertEqual([(u["package"], u["version"]) for u in upgrades], [("libz", "1.3.0")])

    def test_rule_4_sets_of_any_size(self):
        self.rel("libz", "1.0.0"), self.rel("libz", "1.1.0")
        clients = ["c%d" % i for i in range(8)]
        for c in clients:
            self.rel(c, "1.0.0", [req("libz", None, "1.1.0")])
            self.rel(c, "2.0.0", [req("libz", "1.1.0")])
        self.advise("A1", "plain", "libz", None, "1.1.0", day=1)
        self.scan("d1", [("plain", p, "1.0.0") for p in ["libz"] + clients], day=2)
        self.assertEqual(self.post("/plans", {"day": 3, "slots": 8}, "ops")[1]["plan"]["upgrades"], [])
        self.assertEqual(len(self.post("/plans", {"day": 4, "slots": 9}, "ops")[1]["plan"]["upgrades"]), 9)

    def test_as_of(self):
        self.clients_fixture()
        self.post("/advisories/A1/exploited", {"day": 6}, "feed")
        self.scan("d1", [("plain", "libz", "1.1.0")], day=8)
        self.post("/deployments/d1/changes", {"day": 9, "criticality": 5}, "ops")
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1]["exposures"], [])
        past = self.call("GET", "/exposures?as_of=5", token="ops")[1]["exposures"]
        self.assertEqual([(e["version"], e["via"], e["exploited"], e["overdue"]) for e in past],
                         [("1.0.0", ["api", "worker"], False, False)])
        self.assertTrue(self.call("GET", "/exposures?as_of=6", token="ops")[1]["exposures"][0]["exploited"])
        self.assertEqual(self.call("GET", "/summary?as_of=6", token="ops")[1],
                         {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 50 * 10})
        self.assertEqual(self.call("GET", "/summary?as_of=1", token="ops")[1]["open_exposures"], 0)
        dep = self.call("GET", "/deployments/d1?as_of=5", token="ops")[1]["deployment"]
        self.assertEqual((dep["criticality"], dep["last_scan_day"], len(dep["packages"])), (3, 2, 3))
        dep = self.call("GET", "/deployments/d1?as_of=1", token="ops")[1]["deployment"]
        self.assertEqual((dep["last_scan_day"], dep["packages"]), (None, []))
        for bad in ("-1", "10", "x", "1.5", ""):
            self.assertEqual(self.call("GET", "/summary?as_of=" + bad, token="ops")[0], 422, bad)
            self.assertEqual(self.call("GET", "/deployments/d1?as_of=" + bad, token="ops")[0], 422, bad)
        self.assertEqual(self.call("GET", "/deployments/zz?as_of=x", token="ops")[0], 404)
        self.assertEqual(self.call("GET", "/exposures?limit=0&as_of=x", token="ops")[0], 422)

    def test_import_floor_and_round_trip(self):
        self.clients_fixture()
        events = [{"op": "req", "caller": "feed", "method": "POST", "path": "/releases",
                   "body": {"package": "libz", "version": "1.0.0", "day": 5}, "key": "r1"}]
        old = {"format": "exposure-state", "version": 2, "base": RESET, "events": events}
        self.assertEqual(self.call("POST", "/_test/import", old)[0], 204)
        self.assertEqual(self.call("GET", "/summary?as_of=4", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=5", token="ops")[1]["day"], 5)
        self.clients_fixture_after_import()
        exported = self.call("GET", "/_test/export")[1]
        self.assertEqual(exported["version"], 4)
        self.assertEqual(self.call("POST", "/_test/import", exported)[0], 204)
        self.assertEqual(self.call("GET", "/summary?as_of=5", token="ops")[0], 200)
        self.assertEqual(self.call("GET", "/summary?as_of=4", token="ops")[0], 422)

    def clients_fixture_after_import(self):
        self.rel("lib2", "1.0.0", day=6)

    def test_history_survives_restart(self):
        self.clients_fixture()
        before = self.call("GET", "/exposures?as_of=3", token="ops")
        self.stop()
        self.start()
        self.assertEqual(self.call("GET", "/exposures?as_of=3", token="ops"), before)


class Stage4(Base):
    def setUp(self):
        super().setUp()
        self.seed()    # libz 1.0.0..1.2.0, A1 (severity 75) on libz below 1.2.0, d1 scanned day 2 at 1.0.0

    def exposures(self, query="", token="ops"):
        return self.call("GET", "/exposures" + query, token=token)[1]["exposures"]

    def test_amend_changes_what_is_exposed_and_fix_by(self):
        amend = {"day": 5, "ranges": [{"introduced": "1.1.0", "fixed": None}], "severity": 95}
        status, body = self.post("/advisories/A1/amendments", amend, "feed")
        self.assertEqual(status, 200)
        self.assertEqual((body["advisory"]["amended_day"], body["advisory"]["withdrawn_day"]), (5, None))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(len(self.exposures("?as_of=4")), 1)
        found = self.exposures("?as_of=4")[0]
        self.assertEqual((found["opened_day"], found["fix_by"]), (2, 2 + 30))
        # amended back: a new exposure opens on the amendment's day, severity 95 gives 7 days
        back = {"day": 6, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}
        self.assertEqual(self.post("/advisories/A1/amendments", back, "feed")[0], 200)
        found = self.exposures()[0]
        self.assertEqual((found["opened_day"], found["fix_by"]), (6, 6 + 7))
        self.assertEqual(self.post("/advisories/A1/amendments", {"day": 6}, "feed")[0], 422)
        self.assertEqual(self.post("/advisories/A1/amendments", {"day": 6, "x": 1}, "feed")[0], 422)

    def test_withdrawal(self):
        self.assertEqual(self.post("/advisories/A1/withdrawal", {"day": 4}, "feed")[0], 200)
        self.assertEqual(self.exposures(), [])
        self.assertEqual(len(self.exposures("?as_of=3")), 1)
        advisory = self.call("GET", "/advisories/A1", token="ops")[1]["advisory"]
        self.assertEqual(advisory["withdrawn_day"], 4)
        for path, body in (("withdrawal", {"day": 5}), ("amendments", {"day": 5, "severity": 1}),
                           ("exploited", {"day": 5})):
            status, answer = self.post("/advisories/A1/" + path, body, "feed")
            self.assertEqual((status, answer["error"]["code"]), (409, "withdrawn"), path)

    def test_late_flag(self):
        for since, code in ((9, 422), (-1, 422), ("1", 422)):
            self.assertEqual(self.post("/advisories/A1/exploited", {"day": 8, "since": since}, "feed")[0], code)
        status, body = self.post("/advisories/A1/exploited", {"day": 8, "since": 0}, "feed")
        self.assertEqual((status, body["error"]["code"]), (409, "before_publication"))
        status, body = self.post("/advisories/A1/exploited", {"day": 8, "since": 3}, "feed")
        self.assertEqual((status, body["advisory"]["exploited_day"]), (200, 3))
        self.assertTrue(self.exposures("?as_of=3")[0]["exploited"])
        self.assertFalse(self.exposures("?as_of=2")[0]["exploited"])
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 8}, "feed")[1]["error"]["code"],
                         "already_exploited")

    def test_late_scan(self):
        scan = lambda day, version: {"day": day, "packages": [{"package": "libz", "version": version}]}
        self.assertEqual(self.post("/deployments/d1/scans", scan(20, "1.2.0"), "scan")[0], 200)
        self.assertEqual(self.exposures(), [])
        # 6 days late is accepted and runs only until the later scan
        self.assertEqual(self.post("/deployments/d1/scans", scan(14, "1.1.0"), "scan")[0], 200)
        dep = self.call("GET", "/deployments/d1", token="ops")[1]["deployment"]
        self.assertEqual((dep["last_scan_day"], dep["packages"][0]["version"]), (20, "1.2.0"))
        self.assertEqual(self.exposures("?as_of=15")[0]["version"], "1.1.0")
        self.assertEqual(self.exposures("?as_of=15")[0]["opened_day"], 2)
        self.assertEqual(self.exposures(), [])
        status, body = self.post("/deployments/d1/scans", scan(5, "1.0.0"), "scan")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        # the highest accepted day is still 20: a plan for day 19 is stale, one for 20 is not
        self.assertEqual(self.post("/plans", {"day": 19, "slots": 1}, "ops")[0], 409)

    def test_known_reads_a_prefix(self):
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 6, "since": 4}, "feed")[0], 200)
        late = {"day": 3, "packages": [{"package": "libz", "version": "1.2.0"}]}    # accepted after the flag
        self.assertEqual(self.post("/deployments/d1/scans", late, "scan")[0], 200)
        summary = lambda query: self.call("GET", "/summary?" + query, token="ops")[1]
        self.assertEqual(summary("as_of=5")["open_exposures"], 0)
        known_5 = summary("as_of=5&known=5")
        self.assertEqual((known_5["open_exposures"], known_5["exploited_open"]), (1, 0))
        known_6 = summary("as_of=5&known=6")
        self.assertEqual((known_6["open_exposures"], known_6["exploited_open"]), (0, 0))
        self.assertEqual(len(self.exposures("?as_of=2&known=2")), 1)
        self.assertEqual(self.exposures("?as_of=5&known=5")[0]["exploited"], False)
        for query in ("known=3", "as_of=3&known=2", "as_of=3&known=7", "as_of=3&known=x"):
            self.assertEqual(self.call("GET", "/summary?" + query, token="ops")[0], 422, query)
            self.assertEqual(self.call("GET", "/exposures?" + query, token="ops")[0], 422, query)

    def test_acceptances(self):
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
        status, answer = self.post("/acceptances", body, "tt1")
        self.assertEqual((status, answer), (201, {"acceptance": {
            "deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}))
        found = self.exposures()[0]
        self.assertEqual((found["accepted_until"], found["overdue"]), (40, False))
        self.assertEqual(self.exposures("?as_of=11")[0]["accepted_until"], None)
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["risk"], 0)
        # a plan on an accepted day leaves the exposure alone
        self.assertEqual(self.post("/plans", {"day": 14, "slots": 5}, "ops")[1]["plan"]["upgrades"], [])
        later = {"deployment_id": "d1", "advisory_id": "A1", "until": 80, "day": 41}
        self.assertEqual(self.post("/acceptances", later, "ops")[0], 201)
        self.assertEqual(self.call("GET", "/summary?as_of=11", token="ops")[1]["risk"], 3 * 75)
        self.assertEqual(self.exposures()[0]["accepted_until"], 80)
        for who, bad, code in (("tt2", {"deployment_id": "d1"}, 422), ("tt2", dict(body, until=90, day=43), 404),
                               ("ops", dict(body, advisory_id="nope", until=90, day=43), 409),
                               ("ops", dict(body, until=3, day=43), 422)):
            self.assertEqual(self.post("/acceptances", bad, who)[0], code)
        self.assertEqual(self.post("/acceptances", dict(body, deployment_id="d2", until=90, day=43), "ops")[1]["error"]["code"],
                         "not_exposed")

    def test_stage_3_import_floor_and_stage_4_round_trip(self):
        events = [{"op": "req", "caller": "feed", "method": "POST", "path": "/releases",
                   "body": {"package": "libz", "version": "1.0.0", "day": 7}, "key": "r1"}]
        old = {"format": "exposure-state", "version": 3, "base": RESET, "events": events}
        self.assertEqual(self.call("POST", "/_test/import", old)[0], 204)
        scan = {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]}
        self.assertEqual(self.post("/deployments/d1/scans", scan, "scan")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.call("GET", "/summary?as_of=7&known=6", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=6", token="ops")[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", dict(old, version=9))[0], 422)

    def test_stage_4_round_trip_and_restart(self):
        self.assertEqual(self.post("/advisories/A1/amendments", {"day": 5, "severity": 95}, "feed")[0], 200)
        scan = {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]}
        self.assertEqual(self.post("/deployments/d1/scans", scan, "scan")[0], 200)
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
        self.assertEqual(self.post("/acceptances", body, "ops", "acc")[0], 201)
        before = (self.exposures("?as_of=4"), self.exposures(), self.call("GET", "/advisories/A1", token="ops"))
        exported = self.call("GET", "/_test/export")[1]
        self.assertEqual(exported["version"], 4)
        self.assertEqual(self.call("POST", "/_test/import", exported)[0], 204)
        self.assertEqual(before, (self.exposures("?as_of=4"), self.exposures(),
                                  self.call("GET", "/advisories/A1", token="ops")))
        self.assertEqual(self.call("POST", "/acceptances", body, "ops", "acc")[0], 201)
        self.stop()
        self.start()
        self.assertEqual(before, (self.exposures("?as_of=4"), self.exposures(),
                                  self.call("GET", "/advisories/A1", token="ops")))


if __name__ == "__main__":
    unittest.main()
