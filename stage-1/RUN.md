# Exposure service — stage 1

Python 3.12, standard library only. State is kept in an append-only journal
under `DATA_DIR` (default `/data`) and survives container restarts.

## Build and run

```
docker build -t exposure-stage1 .
docker run -d --name exposure -e PORT=8080 -p 8080:8080 exposure-stage1
curl http://localhost:8080/health
```

Stop and remove: `docker rm -f exposure`.

## Tests

`python tests/smoke_test.py` starts the server locally on a free port with a
temporary data directory and exercises the main flows (needs only Python 3).
