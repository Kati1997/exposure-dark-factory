"""Randomised check of rules 3 and 4 against brute force: python tests/rule_check.py <cases> [big]."""
import itertools, random, sys
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
from exposure.state import State
from exposure.endpoints import process
from exposure.graph import RunIndex
from exposure.ranges import is_exposed
from exposure.dependencies import slot_key

def run(seed):
    rnd = random.Random(seed)
    nd = rnd.randint(1, 3)
    big = len(sys.argv) > 2
    deps = [{"deployment_id": "d%d" % i, "team_id": "t", "criticality": rnd.randint(1, 5), "windows": list(range(7))} for i in range(nd)]
    st = State({"teams": [{"team_id": "t", "token": "t"}], "deployments": deps, "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    n = [0]
    def post(c, path, body):
        n[0] += 1
        r = process(st, c, "POST", path, {}, lambda: body, "k%d" % n[0]); assert r[0] in (200, 201), (r, body)
    eco = rnd.choice(["plain", "wren"])
    names = ["p%d" % i for i in range(rnd.randint(2, 5 if big else 4))]
    vers = {}
    for nm in names:
        vs = sorted(rnd.sample(range(0, 6), rnd.randint(2, 5 if big else 4)))
        vers[nm] = vs
        for v in vs:
            reqs = []
            for other in names:
                if other != nm and rnd.random() < 0.35:
                    lo = rnd.choice([None, rnd.randint(0, 4)]); hi = rnd.choice([None, rnd.randint(1, 5)])
                    if lo is not None and hi is not None and not lo < hi: continue
                    reqs.append({"package": other, "range": {"introduced": None if lo is None else "%d.0.0" % lo, "fixed": None if hi is None else "%d.0.0" % hi}})
            post("feed", "/releases", {"ecosystem": eco, "package": nm, "version": "%d.0.0" % v, "day": 0, "requires": reqs})
    for a in range(rnd.randint(1, 4)):
        nm = rnd.choice(names); hi = rnd.randint(1, 5 if big else 4)
        post("feed", "/advisories", {"advisory_id": "A%d" % a, "ecosystem": eco, "package": nm, "severity": rnd.randint(0, 100), "likelihood": 1, "ranges": [{"introduced": None, "fixed": "%d.0.0" % hi}], "day": 0})
    for d in deps:
        pk = [nm for nm in names if rnd.random() < 0.8] or names[:1]
        post("scanner", "/deployments/%s/scans" % d["deployment_id"], {"day": 1, "packages": [{"ecosystem": eco, "package": nm, "version": "%d.0.0" % rnd.choice(vers[nm])} for nm in pk]})
    if rnd.random() < 0.3 and vers[names[0]]:
        post("feed", "/yanks", {"ecosystem": eco, "package": names[0], "version": "%d.0.0" % vers[names[0]][-1], "day": 1})
    slots = rnd.randint(0, 7 if big else 5)
    status, body, _ = process(st, "ops", "POST", "/plans", {}, lambda: {"day": 7, "slots": slots}, "pk")
    assert status == 201, body
    plan = body["plan"]["upgrades"]
    # reconstruct
    per = {}
    for u in plan:
        per.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = st.find_release((u["ecosystem"], u["package"]), __import__("exposure.versions", fromlist=["x"]).parse_version(u["ecosystem"], u["version"]))
    keys = set()
    for d, a in per.items():
        for pk, v in a.items():
            keys.add(slot_key(d, pk, v))
            assert not st.is_yanked(pk, v) and v > st.deployments[d]["packages"][pk]
    for d, a in per.items():
        assert not RunIndex(st.deployments[d]["packages"], {k: st.find_release(k, x) for k, x in st.deployments[d]["packages"].items()}).violations(a), ("invalid", seed, d)
    assert len(keys) <= slots, ("slots", seed)
    if len(keys) < slots:
        for dep_id in st.deployment_order:
            dep = st.deployments[dep_id]
            cur = dep["packages"]; base = per.get(dep_id, {}); idx = RunIndex(cur, {k: st.find_release(k, x) for k, x in cur.items()})
            free = [p for p in cur if p not in base]
            opts = {p: [None] + [v for v in st.releases[p] if v > cur[p] and not st.is_yanked(p, v)] for p in free}
            for combo in itertools.product(*[opts[p] for p in free]):
                delta = {p: v for p, v in zip(free, combo) if v is not None}
                if not delta: continue
                full = dict(base); full.update(delta)
                if idx.violations(full): continue
                closes = any(not is_exposed(st.advisories[a], delta[st.advisories[a]["pkgkey"]]) for a in st.open_exposures(dep_id, st.max_day) if st.advisories[a]["pkgkey"] in delta)
                if not closes: continue
                cost = len({slot_key(dep_id, p, v) for p, v in delta.items()} - keys)
                if len(keys) + cost <= slots:
                    return ("RULE4", seed, dep_id, delta, slots, plan)
    return None
bad = 0
for seed in range(int(sys.argv[1])):
    r = run(seed)
    if r: bad += 1; print(r) if bad < 4 else None
print("bad", bad)
