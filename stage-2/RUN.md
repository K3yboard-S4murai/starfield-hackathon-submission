# Exposure — Stage 2: build and run

No manual setup. The image carries the whole service: Python 3.12 stdlib only
(`http.server` + `sqlite3`), state persisted in a SQLite database on the container
disk.

Build:

```sh
docker build -t exposure-stage2 .
```

Start (the image listens on `$PORT`, default 8080):

```sh
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage2
```

The service is ready when `GET /health` answers `200 {"status": "ok"}`. The browser
dashboard is at `GET /dashboard`. State survives a restart of the container: every
response the service has sent stays true after it.
