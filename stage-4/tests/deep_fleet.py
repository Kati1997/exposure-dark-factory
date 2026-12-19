"""Plan on a fleet whose upgrades need sets: python tests/deep_fleet.py <groups> <deployments> <clients per group>.

Package lib<g> has 30 releases; clients c<g>-<j> have 10 releases each, the older
five requiring lib<g> below 1.5.0 and the newer five lib<g> from 1.5.0; one
advisory per group fixed at lib<g> 1.5.0. Every deployment needs lib and its
clients together at 1.5.0, a set of clients+1 upgrades.
"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from exposure.state import State
from exposure.endpoints import process

groups, count, clients = (int(a) for a in sys.argv[1:4])
st = State({"teams": [{"team_id": "t1", "token": "t"}], "feed_token": "f", "scanner_token": "s", "ops_token": "o",
            "deployments": [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": 3, "windows": [0]}
                            for i in range(count)]})
n = [0]
def post(caller, path, body):
    n[0] += 1
    r = process(st, caller, "POST", path, {}, lambda: body, "k%d" % n[0]); assert r[0] in (200, 201), r
V = lambda i: "1.%d.0" % i
for g in range(groups):
    for v in range(30):
        post("feed", "/releases", {"package": "lib%d" % g, "version": V(v), "day": 0, "requires": []})
    for c in range(clients):
        for v in range(10):
            rng = {"introduced": None, "fixed": V(5)} if v < 5 else {"introduced": V(5), "fixed": None}
            post("feed", "/releases", {"package": "c%d-%d" % (g, c), "version": V(v), "day": 0,
                                       "requires": [{"package": "lib%d" % g, "range": rng}]})
for g in range(groups):
    post("feed", "/advisories", {"advisory_id": "A%d" % g, "package": "lib%d" % g,
                                 "ranges": [{"introduced": None, "fixed": V(5)}], "severity": 50, "likelihood": 1, "day": 1})
for i in range(count):
    g = i % groups
    pk = [{"package": "lib%d" % g, "version": V(0)}] + [{"package": "c%d-%d" % (g, c), "version": V(0)} for c in range(clients)]
    post("scanner", "/deployments/d%03d/scans" % i, {"day": 2, "packages": pk})
t = time.time(); r = process(st, "ops", "POST", "/plans", {}, lambda: {"day": 7, "slots": 1000}, "pk")
ups = r[1]["plan"]["upgrades"]
print("groups", groups, "deps", count, "clients", clients, "upgrades", len(ups),
      "deployments upgraded", len({u["deployment_id"] for u in ups}), "expected", min(count, 1000 // (clients + 1)),
      "seconds", round(time.time() - t, 2))
