# Exposure service — stage 1

Python 3.12, standard library only. State is kept in an append-only journal
under `DATA_DIR` (default `/data`) and survives container restarts.

## Build and run

```
docker build -t exposure-stage2 .
docker run -d --name exposure2 -e PORT=8080 -p 8080:8080 exposure-stage2
curl http://localhost:8080/health
```

The operations dashboard is at `http://localhost:8080/dashboard` (paste the ops token).


Stop and remove: `docker rm -f exposure2`.

## Tests

`python tests/smoke_test.py` starts the server locally on a free port with a
temporary data directory and exercises the main flows (needs only Python 3).
