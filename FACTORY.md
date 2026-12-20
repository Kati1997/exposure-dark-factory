# FACTORY.md

## 1. Seats

| Seat | Harness | Model | Role |
|---|---|---|---|
| Coordinator | Claude Code (Band Desktop) | claude-haiku-5-5 | Plans the stage, writes handoffs, enforces the review gate, posts the final report |
| Implementer | Claude Code (Band Desktop) | claude-sonnet-5-5, effort medium | Writes and commits the code, runs the official check before every handoff |
| Reviewer | Claude Code (Band Desktop) | claude-sonnet-5-5 | Reviews the exact committed revision against the full spec, runs the checks itself |

All three seats work in the same folder, `C:\band-work\result`. They use permission mode *Auto* (Claude Code's safety classifier) and the plain Claude setup: no plugins and no MCP servers. The mandates are in `mandates/`. They are generic: they never name the track, its entities or its rules. All track knowledge reaches the seats only through the dispatch and the spec.

### Why this shape

- **Cheap coordinator, strong builders.** Coordinating means reading the spec, splitting it and routing messages, and Haiku is enough for that. The tokens go to building and reviewing.
- **The review is a hard gate.** A stage closes only after an ACCEPT that names the committed 40-character revision. The reviewer must run the checks itself, and code written to the tests is an automatic REJECT. The coordinator may never accept work on a seat's behalf.
- **Every handoff is self-contained.** The full task and the full spec text are pasted into every handoff, in numbered parts (1/6 … 6/6) when they are long. Nobody depends on "see above". The reviewer gets the same requirements as the implementer.
- **Frozen folders.** Each stage starts from a copy of the previous accepted folder (no nested `.git`). Earlier folders are never touched again. Each final report checks this with `git show --stat`.
- **No questions to the human.** The coordinator decides tooling problems itself and records them as known gaps. See section 4 for the one time this rule was broken.

## 2. How the run went (times UTC, from `room.json`)

| Stage | Dispatch | Final report | Notes |
|---|---|---|---|
| 1 | 18 Dec 15:47 | 15:56 | Implementer READY 15:54, Reviewer ACCEPT 15:56 |
| 2 | 19 Dec 03:10 | 03:18 | READY 03:16, ACCEPT 03:18 |
| 3 | 19 Dec 04:39 | 06:12 | REJECT 04:55, 05:12, 05:30 (rule 4 on large constrained fleets), ACCEPT 05:38 |
| 4 | 19 Dec 08:34 | 08:47 | READY 08:41, ACCEPT 08:46 |

The human posted exactly four messages, one dispatch per stage. The stages were dispatched separately, as the participant guide allows, because the Claude Pro plan has a 5-hour usage window. Each stage was started only once there was room for it to finish without stalling.

### The stage 3 review loop

The reviewer rejected three revisions in a row. Each time it gave a concrete counter-example fleet where the planner broke rule 4: version caps dropped valid plans, a time guard skipped single upgrades, and a deep-search cut-off hit a 300-deployment fleet. The implementer fixed each case (`197cf76`, `2424158`, `75f348a`). The reviewer accepted the fourth revision only after rerunning its own brute-force checker and the timing fleets.

## 3. Cost

- The Band room's estimate for the whole submitted run was **≈ $14.42**. Most of it came from stage 3 and stage 4.
- Real spend was $0 beyond the existing Claude Pro subscription. Every seat ran on Claude Code under that plan.
- `usage.json` (from `harness usage`) counts exactly the 3 seat sessions: claude-sonnet-5-5 321,267 output tokens (Implementer + Reviewer), claude-haiku-5-5 156,060 output tokens (Coordinator); most input was served from the prompt cache.

## 4. Failures and how they were handled

Found during the practice runs, before the submitted run:

- **Free-tier models stalled.** Seats on OpenCode's free models hit a shared rate limit (HTTP 429, about 70 minutes to wait), so all seats moved to Claude Code.
- **Codex seat could not work unattended.** A Codex seat in workspace-write mode could not reach the Band daemon. Unattended approval would have needed full access, so the coordinator moved to Claude Code Haiku.
- **A reviewer hung in a long command.** It blocked for 40 minutes on a foreground server. The mandates now require timeouts, no foreground servers or containers, and cleanup.
- **The implementer handed off without running the official check.** The mandate now requires the check, plus its result and the revision, in the handoff.
- **Harness isolated mode does not work on Windows.** `--mode isolated` passes a Windows path into the Linux container and collects 0 tests. Every dispatch therefore says to use default mode. After the run, the fresh public clone was verified in isolated mode with a one-expression local harness fix (`as_posix()`): stage-4 claims stage 4, with stages 1–4 passing (see README).
- **A stage stalled at the 5-hour limit.** This happened in practice stage 2. As a result the submitted run dispatches stage by stage, each at a point where the usage window can hold it.

During the submitted run:

- **Stage 3: the coordinator asked the human for a decision.** After three REJECTs it posted an "I need input" message at 05:30 and again at 06:00, asking which planner trade-off to take. Nobody answered. The reviewer had already accepted `75f348a` at 05:38, and the coordinator then withdrew the question itself ("no option needed your decision… please disregard it") and closed the stage. No human input affected the work, but the question breaks our own mandate. Next fix: the coordinator should check for a pending ACCEPT before escalating, and record an unresolved trade-off as a known gap rather than asking.

## 5. Known gaps (from the final reports)

- Planning on the densest fleets is close to the 1-second limit (about 0.86 s on this machine). It varies by run.
- The planner is greedy across deployments and has no lookahead. The stage 3 set-search guard is still in place.
- Not tested: kill -9 mid-write, 50-way concurrent load, and a browser render of the dashboard.
- The export replays the request log, so it grows with use.
- The full hidden suite was not available, only the supplied sample.
