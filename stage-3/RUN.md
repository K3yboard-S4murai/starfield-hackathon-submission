# Exposure — Stage 3: build and run

No manual setup. The image carries the whole service: Python 3.12 stdlib only
(`http.server` + `sqlite3`), state persisted in a SQLite database on the container
disk.

Build:

```sh
docker build -t exposure-stage3 .
```

Start (the image listens on `$PORT`, default 8080):

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage3
```

The service is ready when `GET /health` answers `200 {"status": "ok"}`. The browser
dashboard is at `GET /dashboard`. State survives a restart of the container: every
response the service has sent stays true after it.

Stage 3 adds release requirements, `via` top-level reachability on exposures, the
plan rule 3 third sentence and the replaced rule 4 (a deployment's upgrades are
carried out together), `as_of` reads of the past on exposures, the summary and a
deployment, and import of a stage-2 document.