"""Time plans on a large random fleet: python tests/plan_timing.py <seed> <share of releases with requirements>."""
import random, time, sys
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
from exposure.state import State
from exposure.endpoints import process
random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
frac = float(sys.argv[2]) if len(sys.argv) > 2 else 0.3
deps = [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": random.randint(1, 5), "windows": [0,1,2,3,4,5,6]} for i in range(300)]
st = State({"teams": [{"team_id": "t1", "token": "t"}], "deployments": deps, "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
n = [0]
def post(c, path, body):
    n[0] += 1
    r = process(st, c, "POST", path, {}, lambda: body, "k%d" % n[0]); assert r[0] in (200, 201), r
ecos = ["plain", "wren", "heron", "crane"]
fm = {"plain": "1.%d.0", "wren": "1.%d.0", "heron": "1.%d", "crane": "1.%d-1"}
for p in range(100):
    eco = ecos[p % 4]
    for v in range(30):
        reqs = []
        if random.random() < frac:
            q = random.randrange(100)
            if q != p and ecos[q % 4] == eco:
                lo = random.randrange(25)
                reqs.append({"package": "p%d" % q, "range": {"introduced": fm[eco] % lo, "fixed": None}})
        post("feed", "/releases", {"ecosystem": eco, "package": "p%d" % p, "version": fm[eco] % v, "day": 0, "requires": reqs})
for a in range(600):
    p = random.randrange(100); eco = ecos[p % 4]
    lo = random.randrange(25); hi = lo + random.randint(1, 5)
    post("feed", "/advisories", {"advisory_id": "A%d" % a, "ecosystem": eco, "package": "p%d" % p, "severity": random.randint(0, 100), "likelihood": 5, "ranges": [{"introduced": fm[eco] % lo, "fixed": fm[eco] % hi}], "day": 0})
for d in deps:
    ps = random.sample(range(100), 30)
    post("scanner", "/deployments/%s/scans" % d["deployment_id"], {"day": 1, "packages": [{"ecosystem": ecos[p % 4], "package": "p%d" % p, "version": fm[ecos[p % 4]] % random.randrange(30)} for p in ps]})
print("exposures", sum(len(e) for e in [st.open_exposures(d, st.max_day) for d in st.deployments]))
for day, slots in ((7, 100), (8, 1000), (9, 5)):
    t = time.time(); r = process(st, "ops", "POST", "/plans", {}, lambda: {"day": day, "slots": slots}, "pk%d" % day)
    print(day, slots, round(time.time() - t, 2), len(r[1]["plan"]["upgrades"]))
