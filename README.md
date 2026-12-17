# Deadcoders — Dark Factory Hackathon submission

Team **Deadcoders** (Roy Liles, lead, and Quinton Muarice Waldon) built **Exposure** for the Starfield Labs / BAND Dark Factory Hackathon.

Exposure is a backend that tracks the software versions a fleet runs, matches them against security advisories, identifies exposed machines and fix-by dates, and produces a daily patch plan. A four-seat BAND agent factory — Planner, Builder, Verifier, and Scribe — built all four stages in order with no human steering after dispatch. All four stages passed in isolated mode.

## How to read this repo

- `FACTORY.md` — factory design, seats, runtime, cost, timing, and verification protocol.
- `mandates/` — the generic mandate for each seat: `planner.md`, `builder.md`, `verifier.md`, and `scribe.md`.
- `room.json` — the exported BAND room session.
- `usage.json` — model token usage for the run.
- `summary.json` — final isolated-mode stage summary.
- `stage-1/` through `stage-4/` — one complete service per stage. Each stage folder contains its `Dockerfile`, `RUN.md`, source, and stage report files.

Start with `FACTORY.md` for how the factory worked, then read the mandates in `mandates/`. To run a stage, follow that stage folder's `RUN.md`.
