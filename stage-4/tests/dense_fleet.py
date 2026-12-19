"""Plan on a dense fleet (300 deployments, 25,000+ exposures): python tests/dense_fleet.py <share of releases with requirements>."""
import random, sys, time
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
from exposure.state import State
from exposure.endpoints import process
rnd = random.Random(7)
share = float(sys.argv[1])
deps = [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": 3, "windows": [0]} for i in range(300)]
st = State({"teams": [{"team_id": "t1", "token": "t"}], "deployments": deps, "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
n = [0]
def post(c, path, body):
    n[0] += 1
    r = process(st, c, "POST", path, {}, lambda: body, "k%d" % n[0]); assert r[0] in (200, 201), r
V = lambda i: "1.%d.0" % i
for p in range(100):
    for v in range(30):
        rq = []
        if rnd.random() < share:
            q = rnd.randrange(100)
            if q != p:
                k = rnd.randrange(1, 30)
                rq = [{"package": "p%d" % q, "range": {"introduced": None if rnd.random() < .5 else V(k), "fixed": V(k) if True else None}}]
                if rq[0]["range"]["introduced"]: rq[0]["range"] = {"introduced": V(k), "fixed": None}
        post("feed", "/releases", {"package": "p%d" % p, "version": V(v), "day": 0, "requires": rq})
for i in range(600):
    p = rnd.randrange(100); k = rnd.randrange(1, 30)
    post("feed", "/advisories", {"advisory_id": "A%03d" % i, "package": "p%d" % p, "ranges": [{"introduced": None, "fixed": V(k)}], "severity": rnd.randint(10, 100), "likelihood": 1, "day": 1})
for i in range(300):
    ps = rnd.sample(range(100), 30)
    post("scanner", "/deployments/d%03d/scans" % i, {"day": 2, "packages": [{"package": "p%d" % p, "version": V(rnd.randrange(30))} for p in ps]})
need = {(d, adv_pkg) for d in st.deployments for a in st.open_exposures(d, st.max_day) for adv_pkg in [st.advisories[a]["pkgkey"]]}
print("exposures", sum(len(e) for e in [st.open_exposures(d, st.max_day) for d in st.deployments]), "pairs", len(need))
t = time.time(); r = process(st, "ops", "POST", "/plans", {}, lambda: {"day": 14, "slots": 1000}, "pk")
print("plan seconds", round(time.time() - t, 2), "upgrades", len(r[1]["plan"]["upgrades"]), "of 1000 slots")
