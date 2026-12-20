# Exposure — built by a dark factory (Starfield Labs × BAND hackathon)

This repository is the submission of **Katerina Koçi** (`katerinakoci98`) for the *Dark Factory* hackathon, exposure track.
Every line under `stage-1/` … `stage-4/` was written by agents in one Band room. The human input was the four stage dispatches, one per stage; there was no steering in between.

## What is here

| Path | What it is |
|---|---|
| `stage-1/` … `stage-4/` | The Exposure service as accepted at the end of each stage: source, `Dockerfile`, `RUN.md`, the agents' own tests |
| `mandates/` | The three seat mandates (generic, with `Harness:` and `Model:` lines) |
| `FACTORY.md` | How the factory is built, how it ran, what it cost, what went wrong |
| `room.json` | The full Band transcript of the submitted run (Room actions → Download → Full transcript) |
| `usage.json` | Token usage per model, from `python -m harness usage` |

## Result

| Stage | Accepted revision | Harness (default mode) | Review rounds |
|---|---|---|---|
| 1 | `ce728ab` | stage 1 pass 8/8 | 1 (ACCEPT) |
| 2 | `be4547d` | stages 1–2 pass (12/12 on stage 2) | 1 (ACCEPT) |
| 3 | `75f348a` | stages 1–3 pass | 4 (3 × REJECT, then ACCEPT) |
| 4 | `7ff95f9` | stages 1–4 pass (stage 4: 6 of 6) | 1 (ACCEPT) |

The supplied tests are only a sample of the full suite. The reviewer also ran its own probes against the spec: brute-force rule checks, a 300-deployment timing fleet and container restarts.

## Run the final stage

```
cd stage-4
docker build -t exposure-stage4 .
docker run -d --name exposure4 -e PORT=8080 -p 8080:8080 exposure-stage4
curl http://localhost:8080/health
# dashboard: http://localhost:8080/dashboard
docker rm -f exposure4
```

Each `stage-N/RUN.md` has the details for that stage. The service is Python 3.12 using only the standard library. State lives in an append-only journal under `DATA_DIR`.

## The band

Three Claude Code seats in Band Desktop, all in one room and one working folder:

- **Coordinator**: Claude Haiku 5.5. Splits the stage, writes self-contained handoffs and closes the stage only after the reviewer accepts.
- **Implementer**: Claude Sonnet 5.5. Builds to the spec, runs the official check and hands over a 40-character revision.
- **Reviewer**: Claude Sonnet 5.5. Checks out that revision, runs the checks and its own probes, then posts ACCEPT or REJECT.

See `FACTORY.md` for the design and the run log.

## Note on `--mode isolated`

The run was made on Windows 11. There, `python -m harness run --mode isolated` passes a backslash path into the Linux container (`challenges\exposure\test\stage_1`) and collects 0 tests, so every check in the run used the harness's default mode. `python -m harness check --track exposure` passes on this repository. On Linux or macOS the isolated mode should work as intended.
