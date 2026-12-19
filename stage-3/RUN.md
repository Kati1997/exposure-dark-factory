# Exposure service — stage 3

Python 3.12, standard library only. State is kept in an append-only journal
under `DATA_DIR` (default `/data`) and survives container restarts.

## Build and run

```
docker build -t exposure-stage3 .
docker run -d --name exposure3 -e PORT=8080 -p 8080:8080 exposure-stage3
curl http://localhost:8080/health
```

The operations dashboard is at `http://localhost:8080/dashboard` (paste the ops token).

Stop and remove: `docker rm -f exposure3`.

## Tests

`python tests/smoke_test.py` starts the server locally on a free port with a
temporary data directory and exercises the main flows (needs only Python 3).

`python tests/rule_check.py 500` checks plans against a brute-force search of rules 3 and 4 on small random
fleets; `python tests/plan_timing.py 1 0.3` times plans on a 300-deployment fleet.
