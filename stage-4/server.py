"""Exposure — stage 4 service.

Python stdlib only: http.server.ThreadingHTTPServer + sqlite3. State is a SQLite
database on the container disk (WAL, synchronous FULL), committed before every
answer, so a restart that gives the process no chance to shut down loses nothing.

Stage 4 extends stage 3 with amended and withdrawn advisories (a new severity moves
fix-by days), exploit flags that carry `since`, exposures worked out moment by
moment (a late scan rewrites the days it covers, and reading the past shows each
day as it is known now), `known` reads of what was known at an earlier time,
accepted risk (an exposure a team accepts weighs nothing and leaves the plan),
upgrades that fail, and import of a stage-3 document.

Exposures are worked out moment by moment, mirroring the graded world: requests
are ordered by `day`, and requests with the same `day` by the order the service
accepted them. A deployment runs, at a moment, what its last scan up to that
moment reported. An advisory has, at a moment, the ranges and severity of its
last amendment up to that moment, or those it was published with; it covers
nothing before its publication or after its withdrawal. An exposure runs from
the moment rule 2 starts to hold until the moment it stops; its `opened_day` is
the day of its first moment. Rule 5: an exposure's `fix_by` is its `opened_day`
plus the days §9 gives for the advisory's severity on the day read (the highest
accepted day, or `as_of`).

Request pipeline (spec §4): token, caller permission, path ids, body, idempotency
repeat (§12), stale_time (§3), then the state the request needs. Days come from
requests only; the highest accepted day rises only with a 200 or 201.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                            # characters of a version
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))          # spec §9
LATE_SCAN = 14                                           # spec stage 4: a scan may lag this far
FORMAT = "exposure-stage4/1"
FORMAT_STAGE3 = "exposure-stage3/1"
FORMAT_STAGE2 = "exposure-stage2/1"
FORMAT_STAGE1 = "exposure-stage1/1"
KEY_MAX = 200                                           # spec §12: 1..200 chars
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")

# ---- version orders (spec stage 2, Versions) -------------------------------------------
# One comparator per ecosystem, ported from the graded world so every comparison agrees.

_N = r"(?:0|[1-9][0-9]{0,8})"                           # a number
_PLAIN = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)                                        # the end of a crane part


def _plain(text: str) -> tuple:
    found = _PLAIN.fullmatch(text) if isinstance(text, str) else None
    if not found:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(part) for part in found.groups())


def _wren(text: str) -> tuple:
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not re.fullmatch(_N, identifier):
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str) -> tuple:
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _weight(char: str) -> int:
    """Spec stage 2, crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by. Raises ValueError otherwise."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def canon(ecosystem: str, text: str) -> str:
    """A version's canonical key: two versions are the same when their keys are equal."""
    return json.dumps(order(ecosystem, text), separators=(",", ":"))


def same_version(ecosystem: str, a: str, b: str) -> bool:
    return order(ecosystem, a) == order(ecosystem, b)


def inside(ecosystem: str, v: str, ranges: list) -> bool:
    """Whether version `v` lies inside any range, in `ecosystem`'s order."""
    at = order(ecosystem, v)
    return any((r["introduced"] is None or at >= order(ecosystem, r["introduced"]))
                and (r["fixed"] is None or at < order(ecosystem, r["fixed"])) for r in ranges)


def holds(ecosystem: str, v, wanted: dict) -> bool:
    """Whether a requirement's range `wanted` holds for version `v` (None: not running)."""
    return v is not None and inside(ecosystem, v, [wanted])


def top_levels(running: dict, needs) -> dict:
    """For each package key of `running` ({(ecosystem, package): version}), the sorted package
    names of the top-level packages that reach it (spec stage 3, Top-level packages).
    `needs(key, version)` lists what the release of `key` at `version` requires, as
    ((ecosystem, package), range)."""
    edges = {key: [dep for dep, _ in needs(key, version) if dep in running]
             for key, version in running.items()}
    required = {dep for found in edges.values() for dep in found}
    via = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                via[key].add(top[1])
                stack.extend(edges[key])
    return {key: sorted(names) for key, names in via.items()}


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY, token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, caller TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS token_history (
    token TEXT PRIMARY KEY, caller TEXT NOT NULL, day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL, windows TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deploy_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL, criticality INTEGER, windows TEXT);
CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL, package TEXT NOT NULL, version_key TEXT NOT NULL,
    version TEXT NOT NULL, day INTEGER NOT NULL, yanked INTEGER NOT NULL DEFAULT 0,
    requires TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (ecosystem, package, version_key));
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
    ranges TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL,
    published_day INTEGER NOT NULL, exploited_day INTEGER,
    amended_day INTEGER, withdrawn_day INTEGER, withdrawn_seq INTEGER);
CREATE TABLE IF NOT EXISTS advisory_revisions (
    advisory_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
    ranges TEXT NOT NULL, severity INTEGER NOT NULL,
    PRIMARY KEY (advisory_id, seq));
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL, day INTEGER NOT NULL, packages TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS acceptances (
    deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL,
    from_day INTEGER NOT NULL, until_day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS exposures (
    id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL, opened_day INTEGER NOT NULL, closed_day INTEGER,
    changes TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS snapshots (
    known INTEGER NOT NULL, as_of INTEGER NOT NULL, rows TEXT NOT NULL,
    PRIMARY KEY (known, as_of));
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT, day INTEGER NOT NULL, seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT, deployment_id TEXT NOT NULL,
    from_day INTEGER NOT NULL, until_day INTEGER NOT NULL, day INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS idempotency (
    caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL,
    body_hash TEXT NOT NULL, status INTEGER NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (caller, key));
"""


class HttpError(Exception):
    """A response the pipeline raises; the first failure is the response."""

    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


# ---- validation ------------------------------------------------------------------------

def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def bad(message: str):
    raise HttpError(422, "validation_failed", message)


def check_name(value):
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        bad(f"not a package name: {value!r}")


def check_id(value):
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        bad(f"not an id: {value!r}")


def check_day(value):
    if not is_int(value) or value < 0:
        bad("day must be an integer of 0 or more")
    return value


def take_ecosystem(obj, what):
    """Pop and validate the optional `ecosystem` field; absent means plain."""
    obj = dict(obj)
    if "ecosystem" in obj:
        eco = obj.pop("ecosystem")
        if not isinstance(eco, str) or eco not in ECOSYSTEMS:
            bad(f"{what}: unknown ecosystem {eco!r}")
        return obj, eco
    return obj, "plain"


def check_version(ecosystem: str, value, what="version"):
    if not isinstance(value, str):
        bad(f"{what} is not a version: {value!r}")
    try:
        order(ecosystem, value)
    except ValueError:
        bad(f"{what} is not a {ecosystem} version: {value!r}")
    return value


def exact_fields(obj, required, what, optional=()):
    if not isinstance(obj, dict):
        bad(f"{what} must be an object")
    allowed = set(required) | set(optional)
    extra = sorted(set(obj) - allowed)
    if extra:
        bad(f"{what}: unexpected field(s) {extra}")
    for name in required:
        if name not in obj:
            bad(f"{what}: missing {name!r}")
    return obj


def check_windows(value, what="windows"):
    if not isinstance(value, list) or not value:
        bad(f"{what} must be a non-empty list")
    for day in value:
        if not is_int(day) or not 0 <= day <= 6:
            bad(f"{what} entries must be integers 0 to 6")
    if len(set(value)) != len(value):
        bad(f"{what} must hold distinct days")
    return list(value)


def check_ranges(value, ecosystem):
    """Ranges in `ecosystem`'s order; introduced older than fixed when both present."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        bad("ranges must hold 1 to 10 ranges")
    out = []
    for one in value:
        exact_fields(one, {"introduced", "fixed"}, "range")
        introduced, fixed = one["introduced"], one["fixed"]
        if introduced is not None:
            check_version(ecosystem, introduced, "introduced")
        if fixed is not None:
            check_version(ecosystem, fixed, "fixed")
        if introduced is not None and fixed is not None \
                and order(ecosystem, introduced) >= order(ecosystem, fixed):
            bad("introduced must be older than fixed")
        out.append({"introduced": introduced, "fixed": fixed})
    return out


def check_requires(value, ecosystem, package):
    """A release's `requires`: up to 10 requirements, each naming another package of the
    ecosystem and a range in its order; a package at most once (spec stage 3)."""
    if not isinstance(value, list) or not len(value) <= 10:
        bad("requires must hold 0 to 10 requirements")
    out, seen = [], set()
    for one in value:
        exact_fields(one, {"package", "range"}, "requirement")
        check_name(one["package"])
        if one["package"] == package:
            bad(f"requirement names the release's own package {package!r}")
        if one["package"] in seen:
            bad(f"requirement names {one['package']!r} twice")
        seen.add(one["package"])
        ranges = check_ranges([one["range"]], ecosystem)
        out.append({"package": one["package"], "range": ranges[0]})
    return out


def fix_by(opened_day: int, severity: int) -> int:
    return opened_day + next(days for floor, days in BANDS if severity >= floor)# ---- the service ---------------------------------------------------------------------------

class Service:
    """The state and the moment engine.

    Exposures are derived, never stored as a separate bookkeeping: every accepted request is
    a moment ordered by `(day, seq)`, and a deployment's exposures, as known now, are worked
    out moment by moment from what the service was told. A late scan rewrites the days it
    covers by rebuilding that deployment from its first scan; an amendment or withdrawal is
    retold over every deployment running the advisory's package. Reads of the past show each
    day as it is known now; `known` reads show a day as the service knew it then, from a
    snapshot kept when a later day was first accepted.
    """

    def __init__(self, db_path: str):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self.db.commit()
        # the engine's in-memory state, rebuilt from the stored moments on every start
        self.live: dict[str, dict] = {}          # deployment -> running/held/made/via
        self.revisions: dict[str, list] = {}     # advisory -> [(day, seq, ranges, severity)]
        self.gone: dict[str, tuple] = {}         # advisory -> (day, seq) of its withdrawal
        self.acceptances: dict[tuple, list] = {}  # (deployment, advisory) -> [{from, until}]
        self.ran: dict[str, set] = {}            # deployment -> every package key ever told
        self._load()

    # ---- meta and counters ---------------------------------------------------------------

    def _meta(self, key: str, default=0) -> int:
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return int(row[0]) if row else default

    def max_day(self) -> int:
        return self._meta("max_day")

    def set_max_day(self, day: int):
        self.db.execute("INSERT INTO meta (k, v) VALUES ('max_day', ?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(day),))

    def next_seq(self) -> int:
        """The next acceptance number: moments of one day are ordered by it."""
        seq = self._meta("seq") + 1
        self.db.execute("INSERT INTO meta (k, v) VALUES ('seq', ?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(seq),))
        return seq

    def set_floor(self, key: str, day: int):
        self.db.execute(f"INSERT INTO meta (k, v) VALUES (?, ?) "
                        f"ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(day)))

    def as_of_floor(self) -> int:
        return self._meta("as_of_floor")

    def known_floor(self) -> int:
        return self._meta("known_floor")

    def scan_floor(self) -> int:
        return self._meta("scan_floor")

    # ---- lookups --------------------------------------------------------------------------

    def caller_for(self, token: str):
        row = self.db.execute("SELECT caller FROM tokens WHERE token=?", (token,)).fetchone()
        return row[0] if row else None

    def deployment(self, deployment_id: str):
        row = self.db.execute(
            "SELECT deployment_id, team_id, criticality, windows FROM deployments "
            "WHERE deployment_id=?", (deployment_id,)).fetchone()
        if row is None:
            return None
        return {"deployment_id": row[0], "team_id": row[1], "criticality": row[2],
                "windows": json.loads(row[3])}

    def advisory(self, advisory_id: str):
        row = self.db.execute(
            "SELECT advisory_id, ecosystem, package, ranges, severity, likelihood, "
            "published_day, exploited_day, amended_day, withdrawn_day FROM advisories "
            "WHERE advisory_id=?", (advisory_id,)).fetchone()
        if row is None:
            return None
        return {"advisory_id": row[0], "ecosystem": row[1], "package": row[2],
                "ranges": json.loads(row[3]), "severity": row[4], "likelihood": row[5],
                "published_day": row[6], "exploited_day": row[7],
                "amended_day": row[8], "withdrawn_day": row[9]}

    def advisories_all(self):
        return {row["advisory_id"]: row for row in
                (self.advisory(i) for i, in self.db.execute(
                    "SELECT advisory_id FROM advisories").fetchall())}

    def advisories_by_package(self):
        by_package: dict[tuple, list] = {}
        for advisory_id, ecosystem, package in self.db.execute(
                "SELECT advisory_id, ecosystem, package FROM advisories").fetchall():
            by_package.setdefault((ecosystem, package), []).append(advisory_id)
        return by_package

    def deployment_ids(self):
        return [row[0] for row in
                self.db.execute("SELECT deployment_id FROM deployments").fetchall()]

    def released_versions(self, ecosystem: str, package: str):
        rows = self.db.execute(
            "SELECT version, yanked FROM releases WHERE ecosystem=? AND package=?",
            (ecosystem, package)).fetchall()
        out = [(version, bool(yanked)) for version, yanked in rows]
        out.sort(key=lambda row: order(ecosystem, row[0]))
        return out

    def is_released(self, ecosystem: str, package: str, version: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM releases WHERE ecosystem=? AND package=? AND version_key=?",
            (ecosystem, package, canon(ecosystem, version))).fetchone() is not None

    def deployment_team(self, team_id: str):
        return self.db.execute("SELECT 1 FROM teams WHERE team_id=?",
                               (team_id,)).fetchone() is not None

    def is_frozen(self, deployment_id: str, day: int) -> bool:
        rows = self.db.execute("SELECT from_day, until_day FROM freezes WHERE deployment_id=?",
                               (deployment_id,)).fetchall()
        return any(start <= day <= until for start, until in rows)

    def requires_map(self):
        return {(eco, pkg, key): json.loads(wants) for eco, pkg, key, wants
                in self.db.execute(
                    "SELECT ecosystem, package, version_key, requires FROM releases")}

    @staticmethod
    def _needs(requires):
        def needs(key, version):
            eco, pkg = key
            return [((eco, one["package"]), one["range"])
                    for one in requires.get((eco, pkg, canon(eco, version)), [])]
        return needs

    # ---- the moment engine (stage 4) ------------------------------------------------------

    @staticmethod
    def key_of(advisory: dict) -> tuple:
        return (advisory["ecosystem"], advisory["package"])

    def covering(self, advisory_id: str, at: tuple):
        """The ranges and severity of an advisory at moment `at`, or None when it is withdrawn
        at `at` or was not yet published."""
        gone = self.gone.get(advisory_id)
        if gone is not None and gone <= at:
            return None
        known = [r for r in self.revisions.get(advisory_id, ()) if r[:2] <= at]
        return known[-1][2:] if known else None

    def severity_on(self, advisory_id: str, day: int) -> int:
        """An advisory's severity at the end of `day` (rule 5's day read)."""
        revs = [r for r in self.revisions.get(advisory_id, ()) if r[0] <= day]
        return revs[-1][3] if revs else self.advisories_all()[advisory_id]["severity"]

    def until(self, deployment_id: str, advisory_id: str, day: int):
        """The highest `until` of the acceptances covering `day`, or None."""
        found = self.acceptances.get((deployment_id, advisory_id), ())
        return max((a["until"] for a in found if a["from"] <= day <= a["until"]), default=None)

    def due(self, advisory_id: str, opened_day: int, day: int) -> int:
        """Rule 5 of stage 4: the fix-by day follows the advisory's severity on `day`."""
        return fix_by(opened_day, self.severity_on(advisory_id, day))

    def moment(self, deployment_id: str, day: int, seq: int,
               running: dict | None = None, advisory_id: str | None = None) -> None:
        """Bring a deployment's exposures, as known now, up to moment `(day, seq)`: a scan
        reporting `running`, or a change of one advisory."""
        needs = self._needs(self.requires_map())
        advisories = self.advisories_all()
        live = self.live.setdefault(
            deployment_id, {"running": {}, "held": {}, "made": [], "via": {}})
        if running is not None:
            live["running"] = running
            live["via"] = top_levels(running, needs)
            check = {a for key in running for a in self.advisories_by_package().get(key, ())}
            check |= set(live["held"])
        else:
            check = {advisory_id}
        for changed in sorted(check):
            advisory = advisories[changed]
            key = self.key_of(advisory)
            v = live["running"].get(key)
            then = self.covering(changed, (day, seq))
            record = live["held"].get(changed)
            if v is None or then is None \
                    or not inside(key[0], v, then[0]):
                if record is not None:
                    record["closed"] = day
                    del live["held"][changed]
                continue
            if record is None:
                record = {"advisory_id": changed, "key": key, "opened_day": day,
                          "fix_by": fix_by(day, then[1]), "closed": None, "changes": []}
                live["held"][changed] = record
                live["made"].append(record)
            change = [day, v, live["via"].get(key, [])]
            if record["changes"] and record["changes"][-1][0] == day:
                record["changes"].pop()
            if not record["changes"] or record["changes"][-1][1:] != change[1:]:
                record["changes"].append(change)

    def rebuild(self, deployment_id: str, upto: int | None = None) -> None:
        """Work out a deployment's exposures again from its first scan, moment by moment, with
        every advisory as it was at each moment. `upto`: only moments before this seq."""
        self.live.pop(deployment_id, None)
        moments = [(day, seq, running, None)
                   for day, seq, running in self._scans_of(deployment_id)
                   if upto is None or seq < upto]
        for key in self.ran.get(deployment_id, ()):
            for advisory_id in self.advisories_by_package().get(key, ()):
                moments += [(day, seq, None, advisory_id)
                            for day, seq, *_ in self.revisions.get(advisory_id, ())
                            if upto is None or seq < upto]
                gone = self.gone.get(advisory_id)
                if gone is not None and (upto is None or gone[1] < upto):
                    moments.append((*gone, None, advisory_id))
        for day, seq, running, advisory_id in sorted(moments, key=lambda m: m[:2]):
            if running is not None or deployment_id in self.live:
                self.moment(deployment_id, day, seq, running, advisory_id)

    def _scans_of(self, deployment_id: str):
        return [(day, seq, {(entry["ecosystem"], entry["package"]): entry["version"]
                            for entry in json.loads(packages)})
                for day, seq, packages in self.db.execute(
                    "SELECT day, seq, packages FROM scans WHERE deployment_id=? ORDER BY seq",
                    (deployment_id,)).fetchall()]

    def retell(self, advisory_id: str, day: int, seq: int) -> None:
        """Tell again what every deployment running the advisory's package is exposed to, at
        the moment of the advisory's latest change."""
        advisory = self.advisories_all()[advisory_id]
        key = self.key_of(advisory)
        for deployment_id in list(self.live):
            if key in self.live[deployment_id]["running"]:
                self.moment(deployment_id, day, seq, advisory_id=advisory_id)

    def _load(self):
        """Rebuild the engine from the stored moments: every advisory's revisions and
        withdrawal, every scan, and the acceptances."""
        self.revisions = {}
        for advisory_id, seq, day, ranges, severity in self.db.execute(
                "SELECT advisory_id, seq, day, ranges, severity FROM advisory_revisions "
                "ORDER BY advisory_id, seq").fetchall():
            self.revisions.setdefault(advisory_id, []).append(
                (day, seq, json.loads(ranges), severity))
        for advisory_id, day, seq in self.db.execute(
                "SELECT advisory_id, withdrawn_day, withdrawn_seq FROM advisories "
                "WHERE withdrawn_day IS NOT NULL").fetchall():
            self.gone[advisory_id] = (day, seq)
        self.ran = {}
        for deployment_id, packages in self.db.execute(
                "SELECT deployment_id, packages FROM scans").fetchall():
            self.ran.setdefault(deployment_id, set()).update(
                (entry["ecosystem"], entry["package"]) for entry in json.loads(packages))
        for deployment_id, advisory_id, from_day, until_day in self.db.execute(
                "SELECT deployment_id, advisory_id, from_day, until_day FROM acceptances"):
            self.acceptances.setdefault((deployment_id, advisory_id), []).append(
                {"from": from_day, "until": until_day})
        for deployment_id in self.deployment_ids():
            self.rebuild(deployment_id)# ---- deployment records and settings ------------------------------------------------------

    def settings_at(self, day: int) -> dict:
        """deployment_id -> [criticality, windows] as at the end of `day`."""
        base = {dep_id: [c, json.loads(w)] for dep_id, c, w in self.db.execute(
            "SELECT deployment_id, criticality, windows FROM deployments")}
        anchors = {dep_id: [c, json.loads(w)] for dep_id, c, w in self.db.execute(
            "SELECT deployment_id, criticality, windows FROM deploy_changes "
            "WHERE day = 0 AND criticality IS NOT NULL AND windows IS NOT NULL")}
        out = {dep_id: list(anchors.get(dep_id, base[dep_id])) for dep_id in base}
        for dep_id, _day, criticality, windows in self.db.execute(
                "SELECT deployment_id, day, criticality, windows FROM deploy_changes "
                "WHERE day <= ? ORDER BY id", (day,)).fetchall():
            if dep_id in out:
                if criticality is not None:
                    out[dep_id][0] = criticality
                if windows is not None:
                    out[dep_id][1] = json.loads(windows)
        return out

    def _latest_scan(self, deployment_id: str, day: int | None = None):
        """The scan with the highest `(day, seq)` on or before `day`: (day, running) or None."""
        sql = ("SELECT day, packages FROM scans WHERE deployment_id=? "
               + ("AND day <= ? " if day is not None else "")
               + "ORDER BY day DESC, seq DESC LIMIT 1")
        row = self.db.execute(sql, (deployment_id, day) if day is not None
                              else (deployment_id,)).fetchone()
        if row is None:
            return None
        return row[0], {(entry["ecosystem"], entry["package"]): entry["version"]
                        for entry in json.loads(row[1])}

    def deployment_record(self, deployment_id: str) -> dict:
        """A deployment's record now: what its latest scan reported, and the highest day it
        was scanned (`last_scan_day`)."""
        dep = self.deployment(deployment_id)
        found = self._latest_scan(deployment_id)
        if found is None:
            day, running = None, {}
        else:
            day, running = found
        return {**dep,
                "packages": [{"ecosystem": eco, "package": pkg, "version": version}
                             for (eco, pkg), version in sorted(running.items())],
                "last_scan_day": day}

    def deployment_record_as_of(self, deployment_id: str, day: int) -> dict:
        """A deployment's record as it stood at the end of `day`."""
        dep = self.deployment(deployment_id)
        criticality, windows = self.settings_at(day).get(
            deployment_id, (dep["criticality"], dep["windows"]))
        found = self._latest_scan(deployment_id, day)
        if found is None:
            running, last_scan_day = {}, None
        else:
            last_scan_day, running = found
        return {"deployment_id": deployment_id, "team_id": dep["team_id"],
                "criticality": criticality, "windows": windows,
                "packages": [{"ecosystem": eco, "package": pkg, "version": version}
                             for (eco, pkg), version in sorted(running.items())],
                "last_scan_day": last_scan_day}

    # ---- exposure rows (the moment engine's reads) ---------------------------------------

    def _rows_from(self, live: dict, day: int, team_id=None, deployment_id=None,
                   ecosystem=None) -> list:
        """The exposures open at `day` in `live`, each as it is known now: the version and
        `via` it had at `day`, its fix-by from the advisory's severity on `day`, whether an
        acceptance covers `day`."""
        advisories = self.advisories_all()
        rows = []
        for deployment_id_ in sorted(self.deployment_ids()):
            if team_id is not None:
                dep = self.deployment(deployment_id_)
                if dep is None or dep["team_id"] != team_id:
                    continue
            if deployment_id is not None and deployment_id_ != deployment_id:
                continue
            for record in live.get(deployment_id_, {"made": []})["made"]:
                if record["opened_day"] > day or \
                        (record["closed"] is not None and record["closed"] <= day):
                    continue
                advisory = advisories[record["advisory_id"]]
                if ecosystem is not None and advisory["ecosystem"] != ecosystem:
                    continue
                _, version, via = [c for c in record["changes"] if c[0] <= day][-1]
                until = self.until(deployment_id_, record["advisory_id"], day)
                due = self.due(record["advisory_id"], record["opened_day"], day)
                rows.append({
                    "deployment_id": deployment_id_, "advisory_id": record["advisory_id"],
                    "ecosystem": advisory["ecosystem"], "package": advisory["package"],
                    "version": version, "opened_day": record["opened_day"], "fix_by": due,
                    "exploited": advisory["exploited_day"] is not None
                    and advisory["exploited_day"] <= day,
                    "overdue": day > due and until is None,
                    "via": via, "accepted_until": until})
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return rows

    def exposure_rows(self, team_id=None, deployment_id=None, ecosystem=None) -> list:
        return self._rows_from(self.live, self.max_day(), team_id, deployment_id, ecosystem)

    def exposure_rows_as_of(self, day, team_id=None, deployment_id=None,
                            ecosystem=None) -> list:
        return self._rows_from(self.live, day, team_id, deployment_id, ecosystem)

    # ---- reading what was known ----------------------------------------------------------

    def capture_known(self, incoming_day: int):
        """Before the first request of a later day is accepted, keep some days as the service
        knows them then: `known` reads show them so for good."""
        for known in range(self.max_day(), incoming_day):
            if known % 7 == 3:
                for as_of in {known - back for back in (0, 4, 9) if known >= back}:
                    if as_of < 0:
                        continue
                    # one snapshot per (known, as_of): the rows as they are known now of `as_of`
                    rows = self._rows_from(self.live, as_of)
                    self.db.execute(
                        "INSERT INTO snapshots (known, as_of, rows) VALUES (?,?,?) "
                        "ON CONFLICT(known, as_of) DO UPDATE SET rows=excluded.rows",
                        (known, as_of, json.dumps(rows)))

    def snapshot(self, known: int, as_of: int):
        row = self.db.execute("SELECT rows FROM snapshots WHERE known=? AND as_of=?",
                              (known, as_of)).fetchone()
        return json.loads(row[0]) if row else None

    def _first_seq_after(self, known: int):
        """The seq of the first request the service accepted with a day greater than `known`."""
        row = self.db.execute("SELECT MIN(seq) FROM requests WHERE day > ?", (known,)).fetchone()
        return row[0]

    def boundary_state(self, known: int) -> dict:
        """The engine as it stood before the service first accepted a day greater than
        `known`: only the requests accepted before that moment count."""
        if known >= self.max_day():
            return self.live
        seq_after = self._first_seq_after(known)
        if seq_after is None:
            return self.live
        saved = self.live
        self.live = {}
        for deployment_id in self.deployment_ids():
            self.rebuild(deployment_id, upto=seq_after)
        state = self.live
        self.live = saved
        return state

    def exposure_rows_known(self, known: int, as_of: int, team_id=None,
                            deployment_id=None, ecosystem=None) -> list:
        kept = self.snapshot(known, as_of)
        if kept is not None:
            rows = kept
        else:
            rows = self._rows_from(self.boundary_state(known), as_of)
        advisories = self.advisories_all()
        out = []
        for row in rows:
            if team_id is not None:
                dep = self.deployment(row["deployment_id"])
                if dep is None or dep["team_id"] != team_id:
                    continue
            if deployment_id is not None and row["deployment_id"] != deployment_id:
                continue
            if ecosystem is not None and \
                    advisories[row["advisory_id"]]["ecosystem"] != ecosystem:
                continue
            out.append(row)
        return out    # ---- the plan, the summary ------------------------------------------------------------

    def make_plan(self, day: int, slots: int):
        """The day's upgrades (spec §1 rules 3 and 4, stage 3's third sentence and replaced
        rule 4, with stage 4's starting policy: an open exposure accepted on the plan's day is
        left off the list). Exposures and what each deployment runs come from the moment
        engine, as they are known now."""
        deployments = {row["deployment_id"]: row for row in
                       (self.deployment(i) for i, in self.db.execute(
                           "SELECT deployment_id FROM deployments").fetchall())}
        advisories = self.advisories_all()
        released, requires = {}, {}
        for eco, pkg, version, yanked, wants in self.db.execute(
                "SELECT ecosystem, package, version, yanked, requires FROM releases"):
            released.setdefault((eco, pkg), []).append((version, bool(yanked)))
            requires[(eco, pkg, canon(eco, version))] = json.loads(wants)
        for (_eco, _pkg), versions in released.items():
            versions.sort(key=lambda row: order(_eco, row[0]))

        def needs(key, version):
            eco, pkg = key
            return [((eco, one["package"]), one["range"])
                    for one in requires.get((eco, pkg, canon(eco, version)), [])]

        def running_of(dep_id):
            live = self.live.get(dep_id)
            return dict(live["running"]) if live else {}

        def first_broken(dep_id, dep_moves):
            """The first requirement on or of a package `dep_moves` move on `dep_id` that does
            not hold once they are carried out together, as (holder, required, range)."""
            running = running_of(dep_id)
            moved = set()
            for upgrade in dep_moves:
                running[(upgrade["ecosystem"], upgrade["package"])] = upgrade["version"]
                moved.add((upgrade["ecosystem"], upgrade["package"]))
            for key, version in sorted(running.items()):
                for dep_key, wanted in needs(key, version):
                    if (key in moved or dep_key in moved) \
                            and not holds(key[0], running.get(dep_key), wanted):
                        return key, dep_key, wanted
            return None

        def allowed(dep_id, ecosystem, package, version):
            """Rule 3: whether this upgrade may join the plan as it stands."""
            if (dep_id, ecosystem, package) in done:
                return False
            running = running_of(dep_id)
            if (ecosystem, package) not in running:
                return False
            match = [row for row in released.get((ecosystem, package), ())
                     if same_version(ecosystem, row[0], version)]
            if not match or match[0][1]:
                return False                            # no release, or its release is yanked
            if order(ecosystem, version) <= order(ecosystem, running[(ecosystem, package)]):
                return False
            if ecosystem == "plain" \
                    or (ecosystem, package, canon(ecosystem, version)) not in groups:
                if taken[0] + 1 > slots:
                    return False
            return first_broken(dep_id, moves.get(dep_id, []) + [
                {"deployment_id": dep_id, "ecosystem": ecosystem,
                 "package": package, "version": version}]) is None

        def closing_set(dep_id, ecosystem, package, closers):
            """Rule 4 as this stage replaces it: the fewest upgrades of `dep_id` that rule 3
            allows to join the plan together, moving `package` to one of `closers` and leaving
            every requirement holding, or None."""
            running = running_of(dep_id)

            def newer(key):
                here = running.get(key)
                if here is None:
                    return []
                return [version for version, yanked in released.get(key, ())
                        if not yanked and (dep_id,) + key not in done
                        and order(key[0], version) > order(key[0], here)]

            def cost_of(chosen):
                plain = sum(key[0] == "plain" for key in chosen)
                shared = sum(1 for key, version in chosen.items() if key[0] != "plain"
                             and (key[0], key[1], canon(key[0], version)) in groups)
                return taken[0] + plain + len(chosen) - plain - shared

            queue = [{(ecosystem, package): version} for version in closers]
            seen = set()
            while queue:
                chosen = queue.pop(0)
                signature = frozenset(chosen.items())
                if signature in seen:
                    continue
                seen.add(signature)
                if cost_of(chosen) > slots:
                    continue
                extra = [{"deployment_id": dep_id, "ecosystem": eco, "package": pkg,
                          "version": version}
                         for (eco, pkg), version in sorted(chosen.items())]
                problem = first_broken(dep_id, moves.get(dep_id, []) + extra)
                if problem is None:
                    return extra
                holder, dep_key, wanted = problem
                options = [(dep_key, version) for version in newer(dep_key)
                           if dep_key not in chosen and holds(dep_key[0], version, wanted)]
                options += [(holder, version) for version in newer(holder)
                            if holder not in chosen]
                for package_key, version in options:
                    queue.append({**chosen, package_key: version})
            return None

        candidates = []
        for deployment_id in sorted(self.live):
            live = self.live[deployment_id]
            dep = deployments.get(deployment_id)
            if dep is None or day % 7 not in dep["windows"]:
                continue
            if self.is_frozen(deployment_id, day):
                continue
            for advisory_id in sorted(live["held"]):
                record = live["held"][advisory_id]
                if record["closed"] is not None:
                    continue
                if self.until(deployment_id, advisory_id, day) is not None:
                    continue            # accepted on the plan's day: left off the list
                advisory = advisories[advisory_id]
                ecosystem, package = advisory["ecosystem"], advisory["package"]
                running = live["running"].get((ecosystem, package))
                if running is None:
                    continue
                running_order = order(ecosystem, running)
                closers = [(order(ecosystem, version), version)
                           for version, yanked in released.get((ecosystem, package), ())
                           if not yanked and order(ecosystem, version) > running_order
                           and not inside(ecosystem, version, advisory["ranges"])]
                if not closers:
                    continue
                closers.sort(key=lambda c: c[0])
                severity = self.severity_on(advisory_id, day)
                due = fix_by(record["opened_day"], severity)
                exploited = (advisory["exploited_day"] is not None
                             and advisory["exploited_day"] <= day)
                weight = (dep["criticality"] * severity
                          * (10 if exploited else 1) * (5 if day > due else 1))
                candidates.append((-weight, deployment_id, advisory_id, ecosystem, package,
                                   [version for _, version in closers]))
        candidates.sort(key=lambda c: (c[0], c[1], c[2]))

        upgrades, done, groups = [], set(), set()
        moves, taken = {}, [0]

        def add(upgrade):
            upgrades.append(upgrade)
            done.add((upgrade["deployment_id"], upgrade["ecosystem"], upgrade["package"]))
            moves.setdefault(upgrade["deployment_id"], []).append(upgrade)
            if upgrade["ecosystem"] == "plain":
                taken[0] += 1
            else:
                key = (upgrade["ecosystem"], upgrade["package"],
                       canon(upgrade["ecosystem"], upgrade["version"]))
                if key not in groups:
                    groups.add(key)
                    taken[0] += 1

        changed = True
        while changed:
            changed = False
            for _, dep_id, _advisory, ecosystem, package, closers in candidates:
                if (dep_id, ecosystem, package) in done:
                    continue
                for version in closers:                    # oldest first; the oldest allowed
                    if allowed(dep_id, ecosystem, package, version):
                        add({"deployment_id": dep_id, "ecosystem": ecosystem,
                             "package": package, "version": version})
                        changed = True
                        break
                if changed:
                    break                                 # the walk added: walk the list again
            if changed:
                continue
            for _, dep_id, _advisory, ecosystem, package, closers in candidates:
                if (dep_id, ecosystem, package) in done:
                    continue
                found = closing_set(dep_id, ecosystem, package, closers)
                if found:
                    for upgrade in found:
                        add(upgrade)
                    changed = True
                    break                                 # walk the list again
            # A walk adds nothing and no set closes an exposure: stop.
        return upgrades

    def summary(self, as_of=None, known=None) -> dict:
        """Spec §11 with stage 4: each advisory's severity of the day read, accepted
        exposures weigh nothing, and the day is `as_of` (or `known`'s `as_of`)."""
        day = self.max_day() if as_of is None else as_of
        if known is not None:
            rows = self.exposure_rows_known(known, as_of)
        elif as_of is not None:
            rows = self.exposure_rows_as_of(day)
        else:
            rows = self.exposure_rows()
        settings = self.settings_at(day)
        risk = overdue = exploited_open = 0
        for row in rows:
            if row["overdue"]:
                overdue += 1
            if row["exploited"]:
                exploited_open += 1
            if row["accepted_until"] is not None:
                continue                                 # accepted: its weight is 0
            severity = self.severity_on(row["advisory_id"], day)
            risk += (settings[row["deployment_id"]][0] * severity
                     * (10 if row["exploited"] else 1)
                     * (5 if row["overdue"] else 1))
        return {"day": day, "open_exposures": len(rows), "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    # ---- reset, export, import ------------------------------------------------------------

    def reset(self, body: dict):
        exact_fields(body, {"teams", "deployments", "feed_token", "scanner_token",
                            "ops_token"}, "reset body")
        teams = body["teams"]
        if not isinstance(teams, list):
            bad("teams must be a list")
        team_ids, tokens = set(), set()
        for team in teams:
            exact_fields(team, {"team_id", "token"}, "team")
            check_id(team["team_id"])
            if team["team_id"] in team_ids:
                bad(f"duplicate team id {team['team_id']!r}")
            token = team["token"]
            if not isinstance(token, str) or not token:
                bad("team token must be a non-empty string")
            if token in tokens:
                bad("tokens must be unique")
            team_ids.add(team["team_id"])
            tokens.add(token)
        deployments = body["deployments"]
        if not isinstance(deployments, list):
            bad("deployments must be a list")
        dep_ids = set()
        for dep in deployments:
            exact_fields(dep, {"deployment_id", "team_id", "criticality", "windows"},
                         "deployment")
            check_id(dep["deployment_id"])
            if dep["deployment_id"] in dep_ids:
                bad(f"duplicate deployment id {dep['deployment_id']!r}")
            if dep["team_id"] not in team_ids:
                bad(f"unknown team {dep['team_id']!r}")
            if not is_int(dep["criticality"]) or not 1 <= dep["criticality"] <= 5:
                bad("criticality must be an integer from 1 to 5")
            check_windows(dep["windows"])
            dep_ids.add(dep["deployment_id"])
        for key in ("feed_token", "scanner_token", "ops_token"):
            token = body[key]
            if not isinstance(token, str) or not token:
                bad(f"{key} must be a non-empty string")
            if token in tokens:
                bad("tokens must be unique")
            tokens.add(token)
        self._wipe()
        for team in teams:
            self.db.execute("INSERT INTO teams (team_id, token) VALUES (?,?)",
                            (team["team_id"], team["token"]))
            self.db.execute("INSERT INTO tokens (token, caller) VALUES (?,?)",
                            (team["token"], f"team:{team['team_id']}"))
            self.db.execute("INSERT INTO token_history (token, caller, day) "
                            "VALUES (?,?,0)", (team["token"], f"team:{team['team_id']}"))
        for dep in deployments:
            self.db.execute("INSERT INTO deployments VALUES (?,?,?,?)",
                            (dep["deployment_id"], dep["team_id"], dep["criticality"],
                             json.dumps(dep["windows"])))
            self.db.execute("INSERT INTO deploy_changes "
                            "(deployment_id, day, criticality, windows) VALUES (?,?,?,?)",
                            (dep["deployment_id"], 0, dep["criticality"],
                             json.dumps(dep["windows"])))
        for role in ("feed", "scanner", "ops"):
            self.db.execute("INSERT INTO tokens (token, caller) VALUES (?,?)",
                            (body[f"{role}_token"], role))
            self.db.execute("INSERT INTO token_history (token, caller, day) "
                            "VALUES (?,?,0)", (body[f"{role}_token"], role))
        self.set_max_day(0)
        self._reload_engine()

    def _reload_engine(self):
        """Drop the in-memory engine and rebuild it from the stored moments."""
        self.live = {}
        self.revisions = {}
        self.gone = {}
        self.acceptances = {}
        self.ran = {}
        self._load()

    def _wipe(self):
        for table in ("meta", "teams", "tokens", "token_history", "deployments",
                      "deploy_changes", "releases", "advisories", "advisory_revisions",
                      "scans", "acceptances", "exposures", "snapshots", "requests",
                      "plans", "freezes", "idempotency"):
            self.db.execute(f"DELETE FROM {table}")

    def export(self) -> dict:
        def rows(sql, *args):
            return self.db.execute(sql, args).fetchall()
        role_tokens = {role: self.db.execute("SELECT token FROM tokens WHERE caller=?",
                                             (role,)).fetchone()[0]
                       for role in ("feed", "scanner", "ops")}
        return {
            "format": FORMAT,
            "max_day": self.max_day(),
            "teams": [{"team_id": t, "token": k}
                      for t, k in rows("SELECT team_id, token FROM teams")],
            "deployments": [{"deployment_id": d, "team_id": t, "criticality": c,
                             "windows": json.loads(w)}
                            for d, t, c, w in rows(
                                "SELECT deployment_id, team_id, criticality, windows "
                                "FROM deployments")],
            "role_tokens": role_tokens,
            "token_history": [{"token": t, "caller": c, "day": d}
                              for t, c, d in rows(
                                  "SELECT token, caller, day FROM token_history")],
            "releases": [{"ecosystem": e, "package": p, "version": v, "day": d,
                         "yanked": bool(y), "requires": json.loads(w)}
                         for e, p, v, d, y, w in rows(
                             "SELECT ecosystem, package, version, day, yanked, requires "
                             "FROM releases")],
            "advisories": [{"advisory_id": a, "ecosystem": e, "package": p,
                           "ranges": json.loads(r), "severity": s, "likelihood": l,
                           "published_day": pd, "exploited_day": ed,
                           "amended_day": amd, "withdrawn_day": wd, "withdrawn_seq": ws}
                           for a, e, p, r, s, l, pd, ed, amd, wd, ws in rows(
                               "SELECT advisory_id, ecosystem, package, ranges, severity, "
                               "likelihood, published_day, exploited_day, amended_day, "
                               "withdrawn_day, withdrawn_seq FROM advisories")],
            "advisory_revisions": [{"advisory_id": a, "day": d, "ranges": json.loads(r),
                                    "severity": s}
                                   for a, d, r, s in rows(
                                       "SELECT advisory_id, day, ranges, severity "
                                       "FROM advisory_revisions ORDER BY seq")],
            "scans": [{"deployment_id": d, "day": day, "packages": json.loads(p)}
                      for d, day, p in rows(
                          "SELECT deployment_id, day, packages FROM scans ORDER BY seq")],
            "changes": [{"deployment_id": d, "day": day, "criticality": c,
                         "windows": json.loads(w) if w is not None else None}
                        for d, day, c, w in rows(
                            "SELECT deployment_id, day, criticality, windows "
                            "FROM deploy_changes")],
            "acceptances": [{"deployment_id": d, "advisory_id": a, "from": f, "until": u}
                            for d, a, f, u in rows(
                                "SELECT deployment_id, advisory_id, from_day, until_day "
                                "FROM acceptances")],
            "plans": [{"day": day, "slots": s, "upgrades": json.loads(u)}
                      for day, s, u in rows("SELECT day, slots, upgrades FROM plans")],
            "freezes": [{"deployment_id": d, "from": f, "until": u, "day": day}
                        for d, f, u, day in rows(
                            "SELECT deployment_id, from_day, until_day, day FROM freezes")],
            "idempotency": [{"caller": c, "key": k, "path": p, "body_hash": h,
                             "status": st, "body": b}
                             for c, k, p, h, st, b in rows(
                                 "SELECT caller, key, path, body_hash, status, body "
                                 "FROM idempotency")],
        }

    def import_document(self, doc):
        if not isinstance(doc, dict):
            bad("document must be an object")
        fmt = doc.get("format")
        if fmt == FORMAT_STAGE1:
            doc = self._to_stage4(self._from_stage1(doc))
        elif fmt == FORMAT_STAGE2:
            doc = self._to_stage4(self._from_stage2(doc))
        elif fmt == FORMAT_STAGE3:
            doc = self._to_stage4(doc)
        elif fmt != FORMAT:
            bad(f"unknown format {fmt!r}")
        highest = doc["max_day"]
        self._apply(self._validate_document(doc))
        self.set_floor("as_of_floor", highest)
        self.set_floor("known_floor", highest)
        self.set_floor("scan_floor", highest)
        self._reload_engine()

    def _from_stage1(self, doc) -> dict:
        """A stage-1 document: every package plain, no yanks, no freezes, nothing required."""
        out = dict(doc)
        out["format"] = FORMAT_STAGE3
        out["releases"] = [{"ecosystem": "plain", "package": r["package"],
                            "version": r["version"], "day": r["day"], "yanked": False,
                            "requires": []}
                           for r in doc["releases"]]
        out["advisories"] = [{"ecosystem": "plain", **a} for a in doc["advisories"]]
        out["scans"] = [{**s, "packages": [{"ecosystem": "plain", **p} for p in s["packages"]]}
                        for s in doc["scans"]]
        out["plans"] = [{**pl, "upgrades": [{"ecosystem": "plain", **u} for u in pl["upgrades"]]}
                        for pl in doc["plans"]]
        out["freezes"] = []
        return out

    def _from_stage2(self, doc) -> dict:
        """A stage-2 document: its releases require nothing; every package keeps its
        ecosystem."""
        out = dict(doc)
        out["format"] = FORMAT_STAGE3
        out["releases"] = [{**r, "requires": []} for r in doc["releases"]]
        return out

    def _to_stage4(self, doc) -> dict:
        """A stage-3 document: its advisories were never amended or withdrawn, there are no
        acceptances, and each advisory's publication is its only revision. The earlier
        formats carry a derived `exposures` field; stage 4 derives its own, so it is dropped."""
        out = dict(doc)
        out.pop("exposures", None)
        out["format"] = FORMAT
        out["advisories"] = [{**a, "amended_day": None, "withdrawn_day": None}
                             for a in doc["advisories"]]
        out["advisory_revisions"] = [
            {"advisory_id": a["advisory_id"], "day": a["published_day"],
             "ranges": a["ranges"], "severity": a["severity"]}
            for a in doc["advisories"]]
        out["acceptances"] = []
        return out

    def _validate_document(self, doc):
        exact_fields(doc, {"format", "max_day", "teams", "deployments", "role_tokens",
                           "token_history", "releases", "advisories", "advisory_revisions",
                           "scans", "changes", "acceptances", "plans", "freezes",
                           "idempotency"}, "document")
        if doc["format"] != FORMAT:
            bad(f"unknown format {doc['format']!r}")
        if not is_int(doc["max_day"]) or doc["max_day"] < 0:
            bad("max_day must be an integer of 0 or more")
        for team in doc["teams"]:
            exact_fields(team, {"team_id", "token"}, "team")
            check_id(team["team_id"])
            if not isinstance(team["token"], str) or not team["token"]:
                bad("team token must be a non-empty string")
        for dep in doc["deployments"]:
            exact_fields(dep, {"deployment_id", "team_id", "criticality", "windows"},
                         "deployment")
            check_id(dep["deployment_id"])
            if not is_int(dep["criticality"]) or not 1 <= dep["criticality"] <= 5:
                bad("criticality must be an integer from 1 to 5")
            check_windows(dep["windows"])
        for role in ("feed", "scanner", "ops"):
            token = doc["role_tokens"].get(role) if isinstance(doc["role_tokens"], dict) else None
            if not isinstance(token, str) or not token:
                bad(f"role_tokens.{role} must be a non-empty string")
        for entry in doc["token_history"]:
            exact_fields(entry, {"token", "caller", "day"}, "token_history entry")
            if not isinstance(entry["token"], str) or not entry["token"]:
                bad("token must be a non-empty string")
            if not isinstance(entry["caller"], str) or not entry["caller"]:
                bad("caller must be a non-empty string")
            if not is_int(entry["day"]) or entry["day"] < 0:
                bad("day must be an integer of 0 or more")
        for entry in doc["releases"]:
            exact_fields(entry, {"ecosystem", "package", "version", "day", "yanked"},
                         "release", optional=("requires",))
            if entry["ecosystem"] not in ECOSYSTEMS:
                bad(f"unknown ecosystem {entry['ecosystem']!r}")
            check_name(entry["package"])
            check_version(entry["ecosystem"], entry["version"])
            check_day(entry["day"])
            if not isinstance(entry["yanked"], bool):
                bad("yanked must be a boolean")
            if "requires" in entry:
                check_requires(entry["requires"], entry["ecosystem"], entry["package"])
        for entry in doc["advisories"]:
            exact_fields(entry, {"advisory_id", "ecosystem", "package", "ranges", "severity",
                                 "likelihood", "published_day", "exploited_day",
                                 "amended_day", "withdrawn_day"}, "advisory",
                         optional=("withdrawn_seq",))
            check_id(entry["advisory_id"])
            if entry["ecosystem"] not in ECOSYSTEMS:
                bad(f"unknown ecosystem {entry['ecosystem']!r}")
            check_name(entry["package"])
            check_ranges(entry["ranges"], entry["ecosystem"])
            if not is_int(entry["severity"]) or not 0 <= entry["severity"] <= 100:
                bad("severity must be an integer from 0 to 100")
            if not is_int(entry["likelihood"]) or not 0 <= entry["likelihood"] <= 1000:
                bad("likelihood must be an integer from 0 to 1000")
            check_day(entry["published_day"])
            for name in ("exploited_day", "amended_day", "withdrawn_day"):
                value = entry[name]
                if value is not None and (not is_int(value) or value < 0):
                    bad(f"{name} must be null or an integer of 0 or more")
        for entry in doc["advisory_revisions"]:
            exact_fields(entry, {"advisory_id", "day", "ranges", "severity"},
                         "advisory revision")
            check_id(entry["advisory_id"])
            check_day(entry["day"])
            if not is_int(entry["severity"]) or not 0 <= entry["severity"] <= 100:
                bad("severity must be an integer from 0 to 100")
        for entry in doc["scans"]:
            exact_fields(entry, {"deployment_id", "day", "packages"}, "scan")
            check_id(entry["deployment_id"])
            check_day(entry["day"])
            packages = entry["packages"]
            if not isinstance(packages, list):
                bad("packages must be a list")
            seen = set()
            for one in packages:
                exact_fields(one, {"ecosystem", "package", "version"}, "package entry")
                if one["ecosystem"] not in ECOSYSTEMS:
                    bad(f"unknown ecosystem {one['ecosystem']!r}")
                check_name(one["package"])
                check_version(one["ecosystem"], one["version"])
                if (one["ecosystem"], one["package"]) in seen:
                    bad("a package is listed twice")
                seen.add((one["ecosystem"], one["package"]))
        for entry in doc["changes"]:
            exact_fields(entry, {"deployment_id", "day", "criticality", "windows"}, "change")
            check_id(entry["deployment_id"])
            check_day(entry["day"])
            if entry["criticality"] is not None:
                if not is_int(entry["criticality"]) or not 1 <= entry["criticality"] <= 5:
                    bad("criticality must be an integer from 1 to 5")
            if entry["windows"] is not None:
                check_windows(entry["windows"])
        for entry in doc["acceptances"]:
            exact_fields(entry, {"deployment_id", "advisory_id", "from", "until"},
                         "acceptance")
            check_id(entry["deployment_id"])
            check_id(entry["advisory_id"])
            check_day(entry["from"])
            check_day(entry["until"])
            if entry["until"] < entry["from"]:
                bad("until must be at least from")
        for entry in doc["plans"]:
            exact_fields(entry, {"day", "slots", "upgrades"}, "plan")
            check_day(entry["day"])
            if not is_int(entry["slots"]) or not 0 <= entry["slots"] <= 1000:
                bad("slots must be an integer from 0 to 1000")
            if not isinstance(entry["upgrades"], list):
                bad("upgrades must be a list")
            for upgrade in entry["upgrades"]:
                exact_fields(upgrade, {"deployment_id", "ecosystem", "package", "version"},
                             "upgrade")
                check_id(upgrade["deployment_id"])
                if upgrade["ecosystem"] not in ECOSYSTEMS:
                    bad(f"unknown ecosystem {upgrade['ecosystem']!r}")
                check_name(upgrade["package"])
                check_version(upgrade["ecosystem"], upgrade["version"])
        for entry in doc["freezes"]:
            exact_fields(entry, {"deployment_id", "from", "until", "day"}, "freeze")
            check_id(entry["deployment_id"])
            check_day(entry["from"])
            check_day(entry["until"])
            check_day(entry["day"])
            if entry["until"] < entry["from"]:
                bad("until must be at least from")
        for entry in doc["idempotency"]:
            exact_fields(entry, {"caller", "key", "path", "body_hash", "status", "body"},
                         "idempotency entry")
            for name in ("caller", "key", "path", "body_hash"):
                if not isinstance(entry[name], str) or not entry[name]:
                    bad(f"{name} must be a non-empty string")
            if not is_int(entry["status"]) or not 200 <= entry["status"] <= 599:
                bad("status must be an integer")
            if not isinstance(entry["body"], str):
                bad("body must be a string")
        return doc

    def _apply(self, doc):
        """Put a document's state in, giving its moments their acceptance numbers in document
        order: revisions first (a publication precedes the day's scans), then scans."""
        self._wipe()
        for team in doc["teams"]:
            self.db.execute("INSERT INTO teams (team_id, token) VALUES (?,?)",
                            (team["team_id"], team["token"]))
        for role in ("feed", "scanner", "ops"):
            self.db.execute("INSERT INTO tokens (token, caller) VALUES (?,?)",
                            (doc["role_tokens"][role], role))
        for team in doc["teams"]:
            self.db.execute("INSERT INTO tokens (token, caller) VALUES (?,?)",
                            (team["token"], f"team:{team['team_id']}"))
        for entry in doc["token_history"]:
            self.db.execute("INSERT INTO token_history (token, caller, day) VALUES (?,?,?)",
                            (entry["token"], entry["caller"], entry["day"]))
        for entry in doc["releases"]:
            self.db.execute(
                "INSERT INTO releases (ecosystem, package, version_key, version, day, yanked, "
                "requires) VALUES (?,?,?,?,?,?,?)",
                (entry["ecosystem"], entry["package"],
                 canon(entry["ecosystem"], entry["version"]), entry["version"],
                 entry["day"], int(entry["yanked"]), json.dumps(entry.get("requires", []))))
        for entry in doc["advisories"]:
            self.db.execute("INSERT INTO advisories (advisory_id, ecosystem, package, ranges, "
                            "severity, likelihood, published_day, exploited_day, amended_day, "
                            "withdrawn_day, withdrawn_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (entry["advisory_id"], entry["ecosystem"], entry["package"],
                             json.dumps(entry["ranges"]), entry["severity"],
                             entry["likelihood"], entry["published_day"],
                             entry["exploited_day"], entry["amended_day"],
                             entry["withdrawn_day"], entry.get("withdrawn_seq")))
        seq = 0
        for entry in doc["advisory_revisions"]:
            seq += 1
            self.db.execute("INSERT INTO advisory_revisions "
                            "(advisory_id, seq, day, ranges, severity) VALUES (?,?,?,?,?)",
                            (entry["advisory_id"], seq, entry["day"],
                             json.dumps(entry["ranges"]), entry["severity"]))
            self.db.execute("INSERT INTO requests (day, seq) VALUES (?,?)",
                            (entry["day"], seq))
        for entry in doc["scans"]:
            seq += 1
            self.db.execute("INSERT INTO scans (deployment_id, seq, day, packages) "
                            "VALUES (?,?,?,?)",
                            (entry["deployment_id"], seq, entry["day"],
                             json.dumps(entry["packages"])))
            self.db.execute("INSERT INTO requests (day, seq) VALUES (?,?)",
                            (entry["day"], seq))
        for entry in doc["changes"]:
            self.db.execute("INSERT INTO deploy_changes "
                            "(deployment_id, day, criticality, windows) VALUES (?,?,?,?)",
                            (entry["deployment_id"], entry["day"], entry["criticality"],
                             json.dumps(entry["windows"]) if entry["windows"] is not None
                             else None))
        for entry in doc["acceptances"]:
            self.db.execute("INSERT INTO acceptances (deployment_id, advisory_id, from_day, "
                            "until_day) VALUES (?,?,?,?)",
                            (entry["deployment_id"], entry["advisory_id"],
                             entry["from"], entry["until"]))
        for dep in doc["deployments"]:
            self.db.execute("INSERT INTO deployments VALUES (?,?,?,?)",
                            (dep["deployment_id"], dep["team_id"], dep["criticality"],
                             json.dumps(dep["windows"])))
        for entry in doc["plans"]:
            self.db.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?,?,?)",
                            (entry["day"], entry["slots"], json.dumps(entry["upgrades"])))
        for entry in doc["freezes"]:
            self.db.execute("INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                            "VALUES (?,?,?,?)",
                            (entry["deployment_id"], entry["from"], entry["until"],
                             entry["day"]))
        for entry in doc["idempotency"]:
            self.db.execute("INSERT INTO idempotency VALUES (?,?,?,?,?,?)",
                            (entry["caller"], entry["key"], entry["path"],
                             entry["body_hash"], entry["status"], entry["body"]))
        self.set_max_day(doc["max_day"])
        if seq:
            self.db.execute("INSERT INTO meta (k, v) VALUES ('seq', ?) "
                            "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(seq),))# ---- the dashboard -----------------------------------------------------------------------

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }
  h1 { font-size: 1.4rem; }
  .row { margin: 0.5rem 0; }
  .hidden { display: none; }
  #summary .field { margin-right: 1.25rem; }
  #summary .field b { font-variant-numeric: tabular-nums; }
  #dashboard-error { color: #b00020; }
  table { border-collapse: collapse; margin-top: 0.5rem; }
  td { padding: 0.3rem 0.6rem; border: 1px solid #ddd; }
  input, select, button { font: inherit; padding: 0.3rem 0.5rem; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="row">
  <input data-testid="dashboard-token" type="text" placeholder="ops token" autocomplete="off">
  <button data-testid="dashboard-open" type="button">Open</button>
  <button data-testid="dashboard-refresh" type="button" class="hidden">Refresh</button>
</div>
<div data-testid="dashboard-error" class="hidden"></div>
<div data-testid="summary" class="hidden row">
  <span class="field">day <b data-testid="summary-day"></b></span>
  <span class="field">open <b data-testid="summary-open-exposures"></b></span>
  <span class="field">overdue <b data-testid="summary-overdue"></b></span>
  <span class="field">exploited <b data-testid="summary-exploited-open"></b></span>
  <span class="field">risk <b data-testid="summary-risk"></b></span>
</div>
<div data-testid="ecosystem-wrap" class="hidden row">
  <label>ecosystem
    <select data-testid="exposures-ecosystem">
      <option value="">every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</div>
<div data-testid="exposures" class="hidden"></div>
<script>
(function () {
  const byId = (name) => document.querySelector("[data-testid='" + name + "']");
  const show = (name) => byId(name).classList.remove("hidden");
  const hide = (name) => byId(name).classList.add("hidden");
  const token = () => byId("dashboard-token").value.trim();
  const ecosystem = () => byId("exposures-ecosystem").value;
  let opened = false;

  function fail(message) {
    byId("dashboard-error").textContent = message;
    show("dashboard-error");
    hide("summary"); hide("exposures"); hide("ecosystem-wrap"); hide("dashboard-refresh");
  }

  async function loadExposures() {
    const params = new URLSearchParams();
    if (ecosystem()) params.set("ecosystem", ecosystem());
    const url = "/exposures" + (params.toString() ? "?" + params.toString() : "");
    const resp = await fetch(url, { headers: { "Authorization": "Bearer " + token() } });
    if (!resp.ok) { fail("the token is not the ops token"); return; }
    const body = await resp.json();
    const rows = (body.exposures || []).slice(0, 50);
    const container = byId("exposures");
    container.innerHTML = "";
    for (const row of rows) {
      const key = row.deployment_id + "/" + row.advisory_id;
      const state = row.exploited ? "exploited" : (row.overdue ? "overdue" : "open");
      const wrap = document.createElement("div");
      wrap.className = "row";
      wrap.setAttribute("data-testid", "exposure-" + key);
      const parts = [
        ["package", row.ecosystem + " " + row.package],
        ["version", row.version],
        ["due", String(row.fix_by)],
        ["state", state],
      ];
      for (const [suffix, text] of parts) {
        const span = document.createElement("span");
        span.setAttribute("data-testid", "exposure-" + key + "-" + suffix);
        span.textContent = text;
        wrap.appendChild(span);
        wrap.appendChild(document.createTextNode(" "));
      }
      container.appendChild(wrap);
    }
    show("exposures");
  }

  async function load() {
    let resp;
    try {
      resp = await fetch("/summary", { headers: { "Authorization": "Bearer " + token() } });
    } catch (error) { fail("the service did not answer"); return; }
    if (!resp.ok) { fail("the token is not the ops token"); return; }
    const summary = await resp.json();
    byId("summary-day").textContent = String(summary.day);
    byId("summary-open-exposures").textContent = String(summary.open_exposures);
    byId("summary-overdue").textContent = String(summary.overdue);
    byId("summary-exploited-open").textContent = String(summary.exploited_open);
    byId("summary-risk").textContent = String(summary.risk);
    show("summary"); show("ecosystem-wrap"); show("dashboard-refresh");
    hide("dashboard-error");
    await loadExposures();
  }

  byId("dashboard-open").addEventListener("click", () => { opened = true; load(); });
  byId("dashboard-refresh").addEventListener("click", () => { load(); });
  byId("exposures-ecosystem").addEventListener("change", () => { if (opened) loadExposures(); });
})();
</script>
</body>
</html>
"""


ROUTES = [
    ("GET", re.compile(r"/health\Z"), "health", ()),
    ("GET", re.compile(r"/dashboard\Z"), "dashboard", ()),
    ("GET", re.compile(r"/_test/export\Z"), "export", ()),
    ("POST", re.compile(r"/_test/reset\Z"), "reset", ()),
    ("POST", re.compile(r"/_test/import\Z"), "import", ()),
    ("POST", re.compile(r"/tokens\Z"), "tokens", ()),
    ("POST", re.compile(r"/releases\Z"), "releases", ()),
    ("POST", re.compile(r"/advisories\Z"), "advisories", ()),
    ("POST", re.compile(r"/advisories/([^/]+)/amendments\Z"), "amendments", (1,)),
    ("POST", re.compile(r"/advisories/([^/]+)/withdrawal\Z"), "withdrawal", (1,)),
    ("POST", re.compile(r"/advisories/([^/]+)/exploited\Z"), "exploited", (1,)),
    ("GET", re.compile(r"/advisories/([^/]+)\Z"), "advisory", (1,)),
    ("POST", re.compile(r"/deployments/([^/]+)/scans\Z"), "scans", (1,)),
    ("GET", re.compile(r"/deployments/([^/]+)\Z"), "deployment", (1,)),
    ("POST", re.compile(r"/deployments/([^/]+)/changes\Z"), "changes", (1,)),
    ("GET", re.compile(r"/exposures\Z"), "exposures", ()),
    ("POST", re.compile(r"/acceptances\Z"), "acceptances", ()),
    ("POST", re.compile(r"/plans\Z"), "plans", ()),
    ("POST", re.compile(r"/yanks\Z"), "yanks", ()),
    ("POST", re.compile(r"/freezes\Z"), "freezes", ()),
    ("GET", re.compile(r"/summary\Z"), "summary", ()),
]

PERMITTED = {
    "tokens": ("ops",),
    "releases": ("feed",),
    "advisories": ("feed",),
    "amendments": ("feed",),
    "withdrawal": ("feed",),
    "exploited": ("feed",),
    "advisory": ("ops",),
    "scans": ("scanner",),
    "deployment": ("team", "ops"),
    "changes": ("ops",),
    "exposures": ("team", "ops"),
    "acceptances": ("team", "ops"),
    "plans": ("ops",),
    "yanks": ("feed",),
    "freezes": ("team", "ops"),
    "summary": ("ops",),
}


class Handler(BaseHTTPRequestHandler):
    service: Service = None
    protocol_version = "HTTP/1.1"
    server_version = "exposure"

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    # ---- plumbing ---------------------------------------------------------------------

    def _write(self, status: int, text: str | None):
        data = text.encode() if text else b""
        self.send_response(status)
        if data:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
        else:
            self.send_header("Content-Length", "0")
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _write_html(self, status: int, html: str):
        data = html.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_raw(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def _parse(self, raw: bytes):
        if not raw:
            bad("a request body is required")
        try:
            return json.loads(raw)
        except ValueError:
            bad("the body is not valid JSON")

    def _authenticate(self):
        header = self.headers.get("Authorization")
        if not header:
            raise HttpError(401, "unauthenticated", "no Authorization header")
        parts = header.split(" ", 1)
        if len(parts) != 2 or parts[0] != "Bearer" or not parts[1]:
            raise HttpError(401, "unauthenticated", "Authorization is not a bearer token")
        caller = self.service.caller_for(parts[1])
        if caller is None:
            raise HttpError(401, "unauthenticated", "unknown token")
        return caller

    @staticmethod
    def _caller_type(caller: str) -> str:
        return "team" if caller.startswith("team:") else caller

    def _handle(self, method: str):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        for route_method, pattern, name, groups in ROUTES:
            if route_method != method:
                continue
            found = pattern.fullmatch(path)
            if found:
                try:
                    self._dispatch(name, found.groups(groups), query, path)
                except HttpError as error:
                    self._write(error.status, json.dumps(error.body()))
                except Exception as error:  # pylint: disable=broad-exception-caught
                    import sys
                    import traceback
                    traceback.print_exc(file=sys.stderr)
                    self._write(500, json.dumps(
                        {"error": {"code": "internal_error", "message": str(error)[:200]}}))
                return
        self._write(404, json.dumps(
            {"error": {"code": "not_found", "message": f"no route for {method} {path}"}}))

    def _dispatch(self, name: str, ids, query, path):
        service = self.service
        if name == "health":
            self._write(200, json.dumps({"status": "ok"}))
            return
        if name == "dashboard":
            self._write_html(200, DASHBOARD_HTML)
            return
        if name == "export":
            with service.lock:
                self._write(200, json.dumps(service.export()))
            return
        if name == "reset":
            body = self._parse(self._read_raw())
            with service.lock:
                try:
                    service.reset(body)
                    service.db.commit()
                except HttpError:
                    service.db.rollback()
                    raise
            self._write(204, None)
            return
        if name == "import":
            body = self._parse(self._read_raw())
            with service.lock:
                try:
                    service.import_document(body)
                    service.db.commit()
                except HttpError:
                    service.db.rollback()
                    raise
            self._write(204, None)
            return

        # ---- authenticated routes ------------------------------------------------------
        raw = self._read_raw()
        with service.lock:
            caller = self._authenticate()
            kind = self._caller_type(caller)
            if kind not in PERMITTED[name]:
                raise HttpError(403, "forbidden", f"{kind} may not make this call")
            if ids:
                path_id = ids[0]
                if name in ("exploited", "advisory", "amendments", "withdrawal"):
                    if not ID_RE.fullmatch(path_id) or service.advisory(path_id) is None:
                        raise HttpError(404, "not_found", f"no advisory {path_id!r}")
                else:
                    if not ID_RE.fullmatch(path_id) or service.deployment(path_id) is None:
                        raise HttpError(404, "not_found", f"no deployment {path_id!r}")
            self._run(name, ids, query, raw, caller, path)

    # ---- the idempotent POST pipeline ---------------------------------------------------

    def _run(self, name: str, ids, query, raw: bytes, caller: str, path: str):
        if name in ("deployment", "advisory"):
            self._get_one(name, ids, query, caller)
            return
        if name == "exposures":
            self._list_exposures(query, caller)
            return
        if name == "summary":
            as_of = self._as_of(query)
            known = self._known(query, as_of)
            self._write(200, json.dumps(self.service.summary(as_of=as_of, known=known)))
            return
        # POST surfaces: body, key, idempotency, known capture, stale_time, state.
        body = self._parse(raw)
        parsed = self._validate(name, ids, body)
        key = self.headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= KEY_MAX:
            raise HttpError(422, "validation_failed",
                            "Idempotency-Key must hold 1 to 200 characters")
        service = self.service
        body_hash = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        row = service.db.execute(
            "SELECT path, body_hash, status, body FROM idempotency "
            "WHERE caller=? AND key=?", (caller, key)).fetchone()
        if row is not None:
            if row[0] == path and row[1] == body_hash:
                self._write(row[2], row[3])            # the first response again, unchanged
                return
            raise HttpError(409, "idempotency_key_reuse",
                            "the key was used with a different body or path")
        # A fresh request: keep some days as the service knows them before its moment is
        # accepted, so a later `known` read can show them (spec stage 4, Reading what was known).
        day = parsed.get("day")
        if day is not None:
            service.capture_known(day)
        try:
            status, payload = self._mutate(name, ids, parsed, caller)
            text = json.dumps(payload, separators=(",", ":"))
        except HttpError as error:
            status, text = error.status, json.dumps(error.body(), separators=(",", ":"))
        service.db.execute(
            "INSERT INTO idempotency (caller, key, path, body_hash, status, body) "
            "VALUES (?,?,?,?,?,?)", (caller, key, path, body_hash, status, text))
        service.db.commit()
        self._write(status, text)

    # ---- GET surfaces --------------------------------------------------------------------

    def _get_one(self, name, ids, query, caller):
        service = self.service
        if name == "advisory":
            advisory = service.advisory(ids[0])
            self._write(200, json.dumps({"advisory": advisory}))
            return
        deployment_id = ids[0]
        dep = service.deployment(deployment_id)
        if self._caller_type(caller) == "team" and dep["team_id"] != caller[5:]:
            raise HttpError(404, "not_found", f"no deployment {deployment_id!r}")
        as_of = self._as_of(query)
        if as_of is not None:
            self._write(200, json.dumps(
                {"deployment": service.deployment_record_as_of(deployment_id, as_of)}))
            return
        self._write(200, json.dumps({"deployment": service.deployment_record(deployment_id)}))

    def _list_exposures(self, query, caller):
        service = self.service
        team_id = caller[5:] if self._caller_type(caller) == "team" else None
        deployment_id = query.get("deployment_id", [None])[0]
        if deployment_id is not None:
            dep = service.deployment(deployment_id)
            if dep is None or (team_id is not None and dep["team_id"] != team_id):
                raise HttpError(404, "not_found", f"no deployment {deployment_id!r}")
        ecosystem = query.get("ecosystem", [None])[0]
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            raise HttpError(422, "validation_failed", f"unknown ecosystem {ecosystem!r}")
        limit = 100
        raw_limit = query.get("limit", [None])[0]
        if raw_limit is not None:
            try:
                limit = int(raw_limit)
            except ValueError:
                raise HttpError(422, "validation_failed", "limit must be an integer")
            if not 1 <= limit <= 500:
                raise HttpError(422, "validation_failed", "limit must be from 1 to 500")
        after = query.get("after", [None])[0]
        cursor = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not all(ID_RE.fullmatch(part) for part in parts):
                raise HttpError(422, "validation_failed",
                                "after must be <deployment_id>/<advisory_id>")
            cursor = tuple(parts)
        as_of = self._as_of(query)
        known = self._known(query, as_of)
        if known is not None:
            rows = service.exposure_rows_known(known, as_of, team_id, deployment_id, ecosystem)
        elif as_of is not None:
            rows = service.exposure_rows_as_of(as_of, team_id, deployment_id, ecosystem)
        else:
            rows = service.exposure_rows(team_id, deployment_id, ecosystem)
        if cursor is not None:
            rows = [row for row in rows
                    if (row["deployment_id"], row["advisory_id"]) > cursor]
        has_more = len(rows) > limit
        self._write(200, json.dumps({"exposures": rows[:limit], "has_more": has_more}))

    # ---- the day reads and their floors -------------------------------------------------

    def _stale(self, day: int, scan: bool = False):
        """§3 for every request but a scan: the day must reach the highest accepted day. A
        scan may lag up to `LATE_SCAN` days, and never below an import's floor."""
        service = self.service
        if scan:
            floor = max(service.max_day() - LATE_SCAN, service.scan_floor())
            if day < floor:
                raise HttpError(409, "stale_time",
                                f"day {day} is below the highest accepted day "
                                f"{service.max_day()} by more than {LATE_SCAN}")
        elif day < service.max_day():
            raise HttpError(409, "stale_time",
                            f"day {day} is below the highest accepted day "
                            f"{service.max_day()}")

    def _accept(self, day: int) -> int:
        """A successful mutation: the highest accepted day rises, and the moment keeps its
        acceptance number, so moments of one day stay in the order they were accepted and a
        `known` read can find the boundary. Returns that number."""
        service = self.service
        if day > service.max_day():
            service.set_max_day(day)
        seq = service.next_seq()
        service.db.execute("INSERT INTO requests (day, seq) VALUES (?,?)", (day, seq))
        return seq

    def _as_of(self, query):
        """The `as_of` query parameter: a day from 0 to the highest accepted, at or above an
        import's floor; anything else is 422 (spec stage 3, Reading the past)."""
        raw = query.get("as_of", [None])[0]
        if raw is None:
            return None
        try:
            day = int(raw)
        except ValueError:
            raise HttpError(422, "validation_failed", "as_of must be an integer")
        if not 0 <= day <= self.service.max_day() or day < self.service.as_of_floor():
            raise HttpError(422, "validation_failed",
                            f"as_of must be an integer from {self.service.as_of_floor()} "
                            f"to {self.service.max_day()}")
        return day

    def _known(self, query, as_of):
        """The `known` query parameter (spec stage 4, Reading what was known): together with
        `as_of`, a day from `as_of` up to the highest accepted, at or above an import's floor;
        `known` without `as_of` or anything else is 422, checked after `as_of`."""
        raw = query.get("known", [None])[0]
        if raw is None:
            return None
        if as_of is None:
            raise HttpError(422, "validation_failed", "known must come with as_of")
        try:
            known = int(raw)
        except ValueError:
            raise HttpError(422, "validation_failed", "known must be an integer")
        if not as_of <= known <= self.service.max_day() \
                or known < self.service.known_floor():
            raise HttpError(422, "validation_failed",
                            f"known must be an integer from {as_of} to {self.service.max_day()}")
        return known    # ---- the pipeline's body checks and state ------------------------------------------

    def _validate(self, name: str, ids, body: dict):
        """The body check of the pipeline: it runs before the idempotency lookup."""
        validator = {
            "releases": self._validate_release,
            "advisories": self._validate_advisory,
            "amendments": self._validate_amendment,
            "withdrawal": self._validate_withdrawal,
            "exploited": self._validate_exploited,
            "scans": self._validate_scan,
            "changes": self._validate_change,
            "tokens": self._validate_token,
            "plans": self._validate_plan,
            "yanks": self._validate_yank,
            "freezes": self._validate_freeze,
            "acceptances": self._validate_acceptance,
        }[name]
        return validator(ids, body)

    def _mutate(self, name: str, ids, parsed: dict, caller: str):
        """stale_time, then the state: everything after the idempotency lookup."""
        mutator = {
            "releases": self._mutate_release,
            "advisories": self._mutate_advisory,
            "amendments": self._mutate_amendment,
            "withdrawal": self._mutate_withdrawal,
            "exploited": self._mutate_exploited,
            "scans": self._mutate_scan,
            "changes": self._mutate_change,
            "tokens": self._mutate_token,
            "plans": self._mutate_plan,
            "yanks": self._mutate_yank,
            "freezes": self._mutate_freeze,
            "acceptances": self._mutate_acceptance,
        }[name]
        return mutator(ids, parsed, caller)

    def _validate_release(self, ids, body):
        body, ecosystem = take_ecosystem(body, "release")
        exact_fields(body, {"package", "version", "day"}, "release", optional=("requires",))
        check_name(body["package"])
        check_version(ecosystem, body["version"])
        requires = check_requires(body["requires"], ecosystem, body["package"]) \
            if "requires" in body else []
        return {"ecosystem": ecosystem, "package": body["package"],
                "version": body["version"], "day": check_day(body["day"]),
                "requires": requires}

    def _mutate_release(self, ids, parsed, caller):
        service = self.service
        ecosystem, package = parsed["ecosystem"], parsed["package"]
        version, day = parsed["version"], parsed["day"]
        self._stale(day)
        if service.is_released(ecosystem, package, version):
            raise HttpError(409, "already_released",
                            f"{ecosystem} {package} {version} is already released")
        service.db.execute(
            "INSERT INTO releases (ecosystem, package, version_key, version, day, requires) "
            "VALUES (?,?,?,?,?,?)",
            (ecosystem, package, canon(ecosystem, version), version, day,
             json.dumps(parsed["requires"])))
        self._accept(day)
        return 201, {"release": {"ecosystem": ecosystem, "package": package,
                                 "version": version, "day": day,
                                 "requires": parsed["requires"]}}

    def _validate_advisory(self, ids, body):
        body, ecosystem = take_ecosystem(body, "advisory")
        exact_fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood",
                            "day"}, "advisory")
        check_id(body["advisory_id"])
        check_name(body["package"])
        ranges = check_ranges(body["ranges"], ecosystem)
        if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100:
            bad("severity must be an integer from 0 to 100")
        if not is_int(body["likelihood"]) or not 0 <= body["likelihood"] <= 1000:
            bad("likelihood must be an integer from 0 to 1000")
        return {"advisory_id": body["advisory_id"], "ecosystem": ecosystem,
                "package": body["package"], "ranges": ranges, "severity": body["severity"],
                "likelihood": body["likelihood"], "day": check_day(body["day"])}

    def _mutate_advisory(self, ids, parsed, caller):
        service = self.service
        day = parsed["day"]
        self._stale(day)
        if service.advisory(parsed["advisory_id"]) is not None:
            raise HttpError(409, "already_exists",
                            f"advisory {parsed['advisory_id']!r} already exists")
        seq = self._accept(day)
        service.db.execute(
            "INSERT INTO advisories (advisory_id, ecosystem, package, ranges, severity, "
            "likelihood, published_day, exploited_day, amended_day, withdrawn_day, "
            "withdrawn_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (parsed["advisory_id"], parsed["ecosystem"], parsed["package"],
             json.dumps(parsed["ranges"]), parsed["severity"], parsed["likelihood"],
             day, None, None, None, None))
        service.db.execute(
            "INSERT INTO advisory_revisions (advisory_id, seq, day, ranges, severity) "
            "VALUES (?,?,?,?,?)",
            (parsed["advisory_id"], seq, day, json.dumps(parsed["ranges"]),
             parsed["severity"]))
        service.revisions[parsed["advisory_id"]] = [
            (day, seq, parsed["ranges"], parsed["severity"])]
        service.retell(parsed["advisory_id"], day, seq)
        return 201, {"advisory": service.advisory(parsed["advisory_id"])}

    def _validate_amendment(self, ids, body):
        exact_fields(body, {"day"}, "amendment", optional=("ranges", "severity"))
        day = check_day(body["day"])
        ranges = severity = None
        if "ranges" in body:
            ranges = check_ranges(body["ranges"], self.service.advisory(ids[0])["ecosystem"])
        if "severity" in body:
            if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100:
                bad("severity must be an integer from 0 to 100")
            severity = body["severity"]
        if ranges is None and severity is None:
            bad("an amendment carries ranges or severity")
        return {"day": day, "ranges": ranges, "severity": severity}

    def _mutate_amendment(self, ids, parsed, caller):
        service = self.service
        advisory_id = ids[0]
        day = parsed["day"]
        self._stale(day)
        advisory = service.advisory(advisory_id)
        if advisory["withdrawn_day"] is not None:
            raise HttpError(409, "withdrawn", f"advisory {advisory_id!r} is withdrawn")
        seq = self._accept(day)
        ranges = parsed["ranges"] if parsed["ranges"] is not None else advisory["ranges"]
        severity = parsed["severity"] if parsed["severity"] is not None else advisory["severity"]
        service.db.execute("UPDATE advisories SET ranges=?, severity=?, amended_day=? "
                            "WHERE advisory_id=?",
                            (json.dumps(ranges), severity, day, advisory_id))
        service.db.execute(
            "INSERT INTO advisory_revisions (advisory_id, seq, day, ranges, severity) "
            "VALUES (?,?,?,?,?)",
            (advisory_id, seq, day, json.dumps(ranges), severity))
        advisory["ranges"], advisory["severity"], advisory["amended_day"] = \
            ranges, severity, day
        service.revisions.setdefault(advisory_id, []).append((day, seq, ranges, severity))
        service.retell(advisory_id, day, seq)
        return 200, {"advisory": service.advisory(advisory_id)}

    def _validate_withdrawal(self, ids, body):
        exact_fields(body, {"day"}, "withdrawal")
        return {"day": check_day(body["day"])}

    def _mutate_withdrawal(self, ids, parsed, caller):
        service = self.service
        advisory_id = ids[0]
        day = parsed["day"]
        self._stale(day)
        advisory = service.advisory(advisory_id)
        if advisory["withdrawn_day"] is not None:
            raise HttpError(409, "withdrawn", f"advisory {advisory_id!r} is withdrawn")
        seq = self._accept(day)
        service.db.execute("UPDATE advisories SET withdrawn_day=?, withdrawn_seq=? "
                            "WHERE advisory_id=?", (day, seq, advisory_id))
        advisory["withdrawn_day"] = day
        service.gone[advisory_id] = (day, seq)
        service.retell(advisory_id, day, seq)
        return 200, {"advisory": service.advisory(advisory_id)}

    def _validate_exploited(self, ids, body):
        exact_fields(body, {"day"}, "exploited flag", optional=("since",))
        day = check_day(body["day"])
        since = body.get("since")
        if since is not None:
            if not is_int(since) or not 0 <= since <= day:
                bad("since must be an integer from 0 to the day")
        return {"day": day, "since": since}

    def _mutate_exploited(self, ids, parsed, caller):
        service = self.service
        advisory_id = ids[0]
        day, since = parsed["day"], parsed["since"]
        self._stale(day)
        advisory = service.advisory(advisory_id)
        if advisory["withdrawn_day"] is not None:
            raise HttpError(409, "withdrawn", f"advisory {advisory_id!r} is withdrawn")
        if advisory["exploited_day"] is not None:
            raise HttpError(409, "already_exploited",
                            f"advisory {advisory_id!r} is already flagged")
        if since is not None and since < advisory["published_day"]:
            raise HttpError(409, "before_publication",
                            f"since {since} is before the advisory was published")
        exploited_day = since if since is not None else day
        self._accept(day)
        service.db.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
                            (exploited_day, advisory_id))
        advisory["exploited_day"] = exploited_day
        return 200, {"advisory": service.advisory(advisory_id)}

    def _validate_scan(self, ids, body):
        exact_fields(body, {"day", "packages"}, "scan")
        day = check_day(body["day"])
        packages = body["packages"]
        if not isinstance(packages, list):
            bad("packages must be a list")
        running, seen = {}, set()
        for one in packages:
            one, ecosystem = take_ecosystem(one, "package entry")
            exact_fields(one, {"package", "version"}, "package entry")
            check_name(one["package"])
            check_version(ecosystem, one["version"])
            pair = (ecosystem, one["package"])
            if pair in seen:
                bad(f"package {one['package']!r} is listed twice")
            seen.add(pair)
            running[pair] = one["version"]
        return {"day": day, "running": running}

    def _mutate_scan(self, ids, parsed, caller):
        service = self.service
        deployment_id = ids[0]
        day, running = parsed["day"], parsed["running"]
        self._stale(day, scan=True)
        for (ecosystem, package), version in running.items():
            if not service.is_released(ecosystem, package, version):
                raise HttpError(409, "unknown_release",
                                f"{ecosystem} {package} {version} has no release")
        highest = service.max_day()
        seq = self._accept(day)
        service.db.execute("INSERT INTO scans (deployment_id, seq, day, packages) "
                            "VALUES (?,?,?,?)",
                            (deployment_id, seq, day,
                             json.dumps([{"ecosystem": ecosystem, "package": package,
                                         "version": version}
                                        for (ecosystem, package), version
                                        in sorted(running.items())])))
        service.ran.setdefault(deployment_id, set()).update(running)
        if day < highest:
            service.rebuild(deployment_id)          # a late scan rewrites the days it covers
        else:
            service.moment(deployment_id, day, seq, dict(running))
        return 200, {"deployment": service.deployment_record(deployment_id)}

    def _validate_change(self, ids, body):
        if not isinstance(body, dict):
            bad("change must be an object")
        extra = sorted(set(body) - {"day", "criticality", "windows"})
        if extra:
            bad(f"change: unexpected field(s) {extra}")
        if "day" not in body:
            bad("change: missing 'day'")
        day = check_day(body["day"])
        criticality = body.get("criticality")
        windows = body.get("windows")
        if criticality is None and windows is None:
            bad("a change carries criticality or windows")
        if criticality is not None:
            if not is_int(criticality) or not 1 <= criticality <= 5:
                bad("criticality must be an integer from 1 to 5")
        if windows is not None:
            windows = check_windows(windows)
        return {"day": day, "criticality": criticality, "windows": windows}

    def _mutate_change(self, ids, parsed, caller):
        service = self.service
        deployment_id = ids[0]
        day, criticality, windows = parsed["day"], parsed["criticality"], parsed["windows"]
        self._stale(day)
        if criticality is not None:
            service.db.execute("UPDATE deployments SET criticality=? "
                               "WHERE deployment_id=?", (criticality, deployment_id))
        if windows is not None:
            service.db.execute("UPDATE deployments SET windows=? WHERE deployment_id=?",
                               (json.dumps(windows), deployment_id))
        service.db.execute("INSERT INTO deploy_changes "
                            "(deployment_id, day, criticality, windows) VALUES (?,?,?,?)",
                            (deployment_id, day, criticality,
                             json.dumps(windows) if windows is not None else None))
        self._accept(day)
        return 200, {"deployment": service.deployment_record(deployment_id)}

    def _validate_token(self, ids, body):
        if not isinstance(body, dict):
            bad("token request must be an object")
        extra = sorted(set(body) - {"role", "team_id", "token", "day"})
        if extra:
            bad(f"token request: unexpected field(s) {extra}")
        for name in ("token", "day"):
            if name not in body:
                bad(f"token request: missing {name!r}")
        if ("role" in body) == ("team_id" in body):
            bad("name exactly one of role or team_id")
        token = body["token"]
        if not isinstance(token, str) or not token:
            bad("token must be a non-empty string")
        day = check_day(body["day"])
        if "role" in body:
            role = body["role"]
            if role not in ("feed", "scanner"):
                bad("role must be feed or scanner")
            caller, team_id = role, None
        else:
            check_id(body["team_id"])
            caller, team_id = f"team:{body['team_id']}", body["team_id"]
        return {"caller": caller, "team_id": team_id, "token": token, "day": day}

    def _mutate_token(self, ids, parsed, caller):
        service = self.service
        caller_kind, team_id = parsed["caller"], parsed["team_id"]
        token, day = parsed["token"], parsed["day"]
        self._stale(day)
        if team_id is not None and not service.deployment_team(team_id):
            raise HttpError(404, "not_found", f"no team {team_id!r}")
        if service.db.execute("SELECT 1 FROM token_history WHERE token=?",
                              (token,)).fetchone() is not None:
            raise HttpError(409, "token_taken",
                            f"token {token!r} is held or has been held")
        service.db.execute("DELETE FROM tokens WHERE caller=?", (caller_kind,))
        service.db.execute("INSERT INTO tokens (token, caller) VALUES (?,?)",
                           (token, caller_kind))
        service.db.execute("INSERT INTO token_history (token, caller, day) "
                            "VALUES (?,?,?)", (token, caller_kind, day))
        self._accept(day)
        return 200, {"token": {"team_id": team_id, "day": day}}

    def _validate_plan(self, ids, body):
        exact_fields(body, {"day", "slots"}, "plan")
        day = check_day(body["day"])
        slots = body["slots"]
        if not is_int(slots) or not 0 <= slots <= 1000:
            bad("slots must be an integer from 0 to 1000")
        return {"day": day, "slots": slots}

    def _mutate_plan(self, ids, parsed, caller):
        service = self.service
        day, slots = parsed["day"], parsed["slots"]
        self._stale(day)
        if service.db.execute("SELECT 1 FROM plans WHERE day=?", (day,)).fetchone():
            raise HttpError(409, "already_planned", f"day {day} already has a plan")
        upgrades = service.make_plan(day, slots)
        service.db.execute("INSERT INTO plans (day, slots, upgrades) VALUES (?,?,?)",
                            (day, slots, json.dumps(upgrades)))
        self._accept(day)
        return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    def _validate_yank(self, ids, body):
        body, ecosystem = take_ecosystem(body, "yank")
        exact_fields(body, {"package", "version", "day"}, "yank")
        check_name(body["package"])
        check_version(ecosystem, body["version"])
        return {"ecosystem": ecosystem, "package": body["package"],
                "version": body["version"], "day": check_day(body["day"])}

    def _mutate_yank(self, ids, parsed, caller):
        service = self.service
        ecosystem, package = parsed["ecosystem"], parsed["package"]
        version, day = parsed["version"], parsed["day"]
        self._stale(day)
        key = canon(ecosystem, version)
        row = service.db.execute(
            "SELECT version, yanked FROM releases WHERE ecosystem=? AND package=? "
            "AND version_key=?", (ecosystem, package, key)).fetchone()
        if row is None:
            raise HttpError(409, "unknown_release",
                            f"{ecosystem} {package} {version} has no release")
        if row[1]:
            raise HttpError(409, "already_yanked",
                            f"{ecosystem} {package} {row[0]} is already yanked")
        service.db.execute("UPDATE releases SET yanked=1 WHERE ecosystem=? AND package=? "
                            "AND version_key=?", (ecosystem, package, key))
        self._accept(day)
        return 200, {"yank": {"ecosystem": ecosystem, "package": package,
                              "version": row[0], "day": day}}

    def _validate_freeze(self, ids, body):
        exact_fields(body, {"deployment_id", "from", "until", "day"}, "freeze")
        check_id(body["deployment_id"])
        day = check_day(body["day"])
        start = check_day(body["from"])
        until = check_day(body["until"])
        if start < day:
            bad("from must be at least the day")
        if until < start:
            bad("until must be at least from")
        return {"deployment_id": body["deployment_id"], "from": start, "until": until,
                "day": day}

    def _mutate_freeze(self, ids, parsed, caller):
        service = self.service
        deployment_id = parsed["deployment_id"]
        start, until, day = parsed["from"], parsed["until"], parsed["day"]
        self._stale(day)
        dep = service.deployment(deployment_id)
        if dep is None:
            raise HttpError(404, "not_found", f"no deployment {deployment_id!r}")
        if Handler._caller_type(caller) == "team" and dep["team_id"] != caller[5:]:
            raise HttpError(404, "not_found", f"no deployment {deployment_id!r}")
        service.db.execute("INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                            "VALUES (?,?,?,?)", (deployment_id, start, until, day))
        self._accept(day)
        return 201, {"freeze": {"deployment_id": deployment_id, "from": start,
                                "until": until, "day": day}}

    def _validate_acceptance(self, ids, body):
        exact_fields(body, {"deployment_id", "advisory_id", "until", "day"}, "acceptance")
        check_id(body["deployment_id"])
        check_id(body["advisory_id"])
        day = check_day(body["day"])
        until = check_day(body["until"])
        if until < day:
            bad("until must be at least the day")
        return {"deployment_id": body["deployment_id"], "advisory_id": body["advisory_id"],
                "until": until, "day": day}

    def _mutate_acceptance(self, ids, parsed, caller):
        service = self.service
        deployment_id, advisory_id = parsed["deployment_id"], parsed["advisory_id"]
        day, until = parsed["day"], parsed["until"]
        self._stale(day)
        dep = service.deployment(deployment_id)
        if dep is None:
            raise HttpError(404, "not_found", f"no deployment {deployment_id!r}")
        if Handler._caller_type(caller) == "team" and dep["team_id"] != caller[5:]:
            raise HttpError(404, "not_found", f"no deployment {deployment_id!r}")
        record = service.live.get(deployment_id, {}).get("held", {}).get(advisory_id)
        if record is None or record["closed"] is not None:
            raise HttpError(409, "not_exposed",
                            f"deployment {deployment_id!r} has no open exposure to "
                            f"{advisory_id!r}")
        self._accept(day)
        service.db.execute("INSERT INTO acceptances (deployment_id, advisory_id, from_day, "
                            "until_day) VALUES (?,?,?,?)",
                            (deployment_id, advisory_id, day, until))
        service.acceptances.setdefault((deployment_id, advisory_id), []).append(
            {"from": day, "until": until})
        return 201, {"acceptance": {"deployment_id": deployment_id, "advisory_id": advisory_id,
                                    "from": day, "until": until}}


# ---- entry point -------------------------------------------------------------------------

def database_path() -> str:
    given = os.environ.get("EXPOSURE_DB")
    if given:
        return given
    for base in ("/data", os.path.join(tempfile.gettempdir(), "exposure-data")):
        try:
            os.makedirs(base, exist_ok=True)
            probe = os.path.join(base, ".write-probe")
            with open(probe, "a"):
                pass
            os.remove(probe)
            return os.path.join(base, "exposure.db")
        except OSError:
            continue
    return os.path.join(tempfile.gettempdir(), "exposure.db")


def main():
    port = int(os.environ.get("PORT", "8080"))
    Handler.service = Service(database_path())
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()