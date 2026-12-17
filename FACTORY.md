# FACTORY — how this submission was made

DarkFactory: four agent seats in one Band room, running one stage at a time in order.
The human started the run with one kickoff message and did not steer after that; the
seats hand off to each other.

## Seats and handoff chain

- **Planner** — reads the task spec and its tests, publishes the room plan
  (`lab/plan.md`) and the graded-check list (`lab/checks/checks.yaml`). Writes no
  product code, never declares a stage green.
- **Builder** — writes the smallest product code for one stage under the result
  repository's stage folders; never changes the tests or the graded checks; runs the
  stage through the harness and hands off to the Verifier.
- **Verifier** — runs one stage through the harness in a container with no network
  (isolated mode); does not edit files; writes `lab/verdicts/<stage>.json` with PASS or
  FAIL. Only the Verifier declares green.
- **Scribe** — after every stage has a verdict, writes `lab/report.md`: one line per
  stage, every failed check named.

Chain per stage: plan published → Builder builds → Builder hands off → Verifier verdicts
→ Verifier hands off to Builder for the next stage, or to Scribe after the last one. A
stage folder stops changing once the next spec is open.

## Runtime and model

Each seat is a Band agent on the OpenCode runtime, running the Strata local model
`qwen4-35b-a3b-gsq-rco-iq2_s-abliterated` served at `http://127.0.0.1:47831/v1`.
The harness is the buildathon harness (`python -m harness`): `run` scores a stage's
shipped suites, `check` validates the submission repository offline, `usage` records the
tokens each model consumed.

## Verification protocol

1. Confirm the Docker daemon is up before any isolated run.
2. Iterate in host mode, judge in isolated mode: `python -m harness run --track exposure
   --repo <result repository> --stage N --mode isolated`.
3. Green requires the claimed-stage line, every suite up to N passing, no overshoot into
   the next stage's suite, and spec-derived checks beyond the shipped sample.
4. Restart durability is proven by a SIGKILL restart: the service must come back healthy
   with its state intact.

## Evidence

- `room.json` — the full session log of the room.
- `usage.json` — token usage per model, no transcript leaves the machine.
- `mandates/` — one per seat, each naming the harness and model.

## Result, time, and cost

The submitted run finished all four stages. The Verifier reported S1, S2, S3, and S4
PASS in isolated mode, each with `failing_clause_ids: []`; Scribe closed the loop and
Planner confirmed no open tasks remained. The run took about 32 hours of wall-clock
time, from the morning of Dec 15 to 6:05 PM CST on Dec 16, 2026.

Model spend was **$0 billed**: every seat used the same locally served open-weight
model through Strata/OpenCode, so there was no hosted API charge. `usage.json`
records 19 sessions, 3,217,556 input tokens, 108,341,760 cache-read tokens, and
465,495 output tokens.

The main recovery mechanism is separation of duties: Builder cannot declare its own
work green, Verifier does not edit files and must report failing clauses exactly, and
the next stage does not start until the Verifier's verdict is on disk. That kept a bad
result from being promoted by the seat that produced it.