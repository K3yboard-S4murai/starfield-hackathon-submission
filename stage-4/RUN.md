# Exposure — Stage 4: build and run

No manual setup. The image carries the whole service: Python 3.12 stdlib only
(`http.server` + `sqlite3`), state persisted in a SQLite database on the container
disk.

Build:

```sh
docker build -t exposure-stage4 .
```

Start (the image listens on `$PORT`, default 8080):

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage4
```

The service is ready when `GET /health` answers `200 {"status": "ok"}`. The browser
dashboard is at `GET /dashboard`. State survives a restart of the container: every
response the service has sent stays true after it.

Stage 4 keeps the moment engine's retelling: an exposure's `fix_by` is recomputed on
the day it is read from the advisory's ranges and severity as they then stand
(rule 2, §9 and rule 5). It adds:

- Amendments (`POST /advisories/{id}/amendments`, feed): a day plus at least one of
  `ranges` or `severity`; `200` with the amended advisory.
- Withdrawal (`POST /advisories/{id}/withdrawal`, feed): a day; amending, withdrawing
  or flagging a withdrawn advisory answers `409 withdrawn`.
- The exploit flag's `since` (feed): an integer from 0 to the day, else `422`; earlier
  than the advisory's publication day answers `409 before_publication`.
- Late scans: a scan day up to 14 below the highest accepted day; lower answers
  `409 stale_time`. `last_scan_day` is the highest scan day.
- `known` reads: `known` is accepted only together with `as_of`, else `422`; the check
  runs after the `as_of` check.
- Acceptances (`POST /acceptances`): `{deployment_id, advisory_id, until, day}`; `201`
  with `{acceptance: {..., from: day, until}}`. An unknown or another team's deployment
  answers `404`; no open exposure (including an unknown advisory) answers `409
  not_exposed`. An accepted exposure carries weight 0 and is never overdue, and rule 4
  leaves an exposure accepted on the plan's day off the plan.
- Import (`POST /_test/import`): a stage-3 document; scans before the document's
  highest day answer `409 stale_time` and a `known` earlier than it answers `422`. The
  starting policy is the stage-3 policy minus the exposures accepted on the plan's day.

Export and import use the `exposure-stage4/1` format.