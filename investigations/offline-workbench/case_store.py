"""Local evidence store for declared synthetic fixtures only.

Identical bytes, case metadata, and ingest order produce identical manifests and
logical SQLite rows (not a promise about SQLite file layout or filesystem times).
No wall-clock timestamps or absolute source paths are persisted. Timestamps must
include a UTC offset and at most six fractional digits; source spelling is kept,
and normalized values use UTC with six digits so text ordering works.

Verify checks consistency, not authenticity or whether a fixture is really
synthetic. There is no trusted signature or external anchor. Someone who can
rewrite all case files can manufacture a consistent case. Use a trusted local
workspace and input paths; static link/reparse checks are not a sandbox against
concurrent path swaps. A process crash during a cross-file update can leave an
inconsistent case; verify detects it rather than silently repairing evidence.
Run verification and other readers when no writer is active.
"""

import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import stat
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


class WorkbenchError(ValueError):
    """Invalid input, unsafe path, or inconsistent case state."""


MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
MAX_RECORDS = 10_000
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
PARSER_VERSION = 1
CASE_DIRS = ("raw", "normalized", "queries", "timelines", "reports", "manifests", "answer_keys")
MANIFEST = "manifests/evidence.json"
DATABASE = "normalized/events.sqlite3"
_EXTENSIONS = frozenset({".json", ".jsonl"})
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_RESERVED = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]*")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_FILENAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}")
_SHA = re.compile(r"[a-f0-9]{64}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_DOC_NETS = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20",
)))
_NOT_CAPTURED = frozenset({"unsafe_source_path", "source_unreadable", "source_changed",
                           "unsupported_extension", "file_too_large"})
_EVENT_COLUMNS = ("evidence_id", "event_id", "timestamp_utc", "source_timestamp", "provider",
                  "event_code", "host", "user", "detail", "source_sha256", "ordinal", "ip")
_INSERT_EVENT = ("INSERT INTO events (" + ", ".join(_EVENT_COLUMNS) + ") VALUES ("
                 + ", ".join("?" for _ in _EVENT_COLUMNS) + ")")
_SCHEMA = """
CREATE TABLE events (
    evidence_id TEXT PRIMARY KEY NOT NULL,
    event_id TEXT UNIQUE NOT NULL,
    timestamp_utc TEXT NOT NULL,
    source_timestamp TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_code INTEGER NOT NULL,
    host TEXT NOT NULL,
    user TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    ip TEXT
);
CREATE INDEX events_time ON events(timestamp_utc, evidence_id);
CREATE TABLE case_metadata (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    manifest_sha256 TEXT NOT NULL
);
"""


class _Reject(ValueError):
    """Internal stable rejection reason with no untrusted input text."""

    def __init__(self, reason, size=None):
        super().__init__(reason)
        self.size = size


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _valid_component(name):
    return (name not in {"", ".", ".."} and not name.endswith((".", " "))
            and not any(ch in '\\/:<>"|?*' or ord(ch) < 32 for ch in name)
            and not _RESERVED.fullmatch(name.split(".", 1)[0].rstrip(" ")))


def _valid_label(label):
    return isinstance(label, str) and bool(_LABEL.fullmatch(label)) and _valid_component(label)


def _absolute(path):
    try:
        path = Path(path)
        if path.anchor and (not path.is_absolute() or path.anchor.startswith(("\\\\", "//"))):
            raise _Reject("unsafe_source_path")
        if not path.is_absolute():
            path = Path.cwd() / path
        if not all(_valid_component(part) for part in path.parts[1:]):
            raise _Reject("unsafe_source_path")
        return path
    except (TypeError, OSError) as exc:
        raise _Reject("unsafe_source_path") from exc


def _check_stat(info, directory):
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
        raise _Reject("unsafe_source_path")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise _Reject("unsafe_source_path")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise _Reject("unsafe_source_path")


def _checked(path, *, directory=False, mkdirs=False):
    path = _absolute(path)
    current = Path(path.anchor)
    parts = path.parts[1:]
    _check_stat(current.lstat(), True)
    if not parts and not directory:
        raise _Reject("unsafe_source_path")
    for index, part in enumerate(parts):
        current /= part
        expect_dir = directory or index < len(parts) - 1
        if mkdirs and expect_dir:
            try:
                current.mkdir()
            except FileExistsError:
                pass
        _check_stat(current.lstat(), expect_dir)
    return path


def _read_bounded(path, limit):
    """Read at most limit+1 bytes, never open a known link/non-regular file."""
    path = _checked(path)
    before = path.lstat()
    _check_stat(before, False)
    if before.st_size > limit:
        raise _Reject("file_too_large", before.st_size)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        start = os.fstat(source.fileno())
        _check_stat(start, False)
        if not os.path.samestat(before, start):
            raise _Reject("source_changed")
        if start.st_size > limit:
            raise _Reject("file_too_large", start.st_size)
        data = source.read(limit + 1)
        end = os.fstat(source.fileno())
    if len(data) > limit:
        raise _Reject("file_too_large", max(len(data), end.st_size))
    if (start.st_size != end.st_size or len(data) != end.st_size
            or start.st_mtime_ns != end.st_mtime_ns or start.st_ctime_ns != end.st_ctime_ns):
        raise _Reject("source_changed")
    return data


def _json_bytes(obj):
    try:
        return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    except (ValueError, TypeError, RecursionError) as exc:
        raise WorkbenchError("value cannot be serialized as deterministic JSON") from exc


def _atomic_bytes(path, data):
    path = _absolute(path)
    _checked(path.parent, directory=True)
    try:
        _check_stat(path.lstat(), False)
    except FileNotFoundError:
        pass
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as target:
            temp = Path(target.name)
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def write_json(path, obj):
    """Publish deterministic derived JSON by atomic replacement in its parent."""
    try:
        _atomic_bytes(path, _json_bytes(obj))
    except (OSError, _Reject) as exc:
        raise WorkbenchError("cannot write JSON safely") from exc


def _case_directory(case):
    try:
        case = _checked(case, directory=True)
        for name in CASE_DIRS:
            _checked(case / name, directory=True)
        return case
    except (OSError, _Reject) as exc:
        raise WorkbenchError("missing or unsafe case directory") from exc


def _connect(case, mode):
    try:
        normalized = case / "normalized"
        db = _checked(case / DATABASE)
        for suffix in ("-journal", "-wal", "-shm"):
            try:
                _check_stat((normalized / (db.name + suffix)).lstat(), False)
            except FileNotFoundError:
                pass
    except (OSError, _Reject) as exc:
        raise WorkbenchError("missing or unsafe case database") from exc
    conn = sqlite3.connect(db.as_uri() + "?mode=" + mode, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def connect_read(case: Path) -> sqlite3.Connection:
    """Open the existing SQLite case database without write/create access."""
    return _connect(_case_directory(case), "ro")


def local_case_dir(case: Path, name: str) -> Path:
    """Resolve a known case directory with the same checks as ingest."""
    if name not in CASE_DIRS:
        raise WorkbenchError("unknown case directory")
    return _case_directory(case) / name


def local_workspace_dir(workspace: Path) -> Path:
    """Validate an existing workspace using the store's local-only path checks."""
    try:
        return _checked(workspace, directory=True)
    except (OSError, _Reject) as exc:
        raise WorkbenchError("use an existing local workspace without directory links or traversal") from exc


def read_answer_json(path: Path):
    """Read a small grading artifact with strict JSON and path checks."""
    try:
        return _decode(_read_bounded(path, MAX_LINE_BYTES))
    except (OSError, _Reject) as exc:
        raise WorkbenchError("missing or invalid answer key") from exc


def init_case(workspace: Path, case_id: str, scenario: str = "SYN-001") -> Path:
    """Initialize a new case without overwriting any existing case."""
    if not _valid_label(case_id) or not _valid_label(scenario):
        raise WorkbenchError("invalid case ID or scenario")
    try:
        workspace = _checked(workspace, directory=True, mkdirs=True)
        case = workspace / case_id
        case.mkdir()
    except (OSError, _Reject) as exc:
        raise WorkbenchError("cannot create new case directory") from exc
    manifest = {"case_id": case_id, "scenario": scenario, "parser_version": PARSER_VERSION, "sources": []}
    manifest_bytes = _json_bytes(manifest)
    try:
        for directory in CASE_DIRS:
            (case / directory).mkdir()
        with closing(sqlite3.connect(case / DATABASE)) as conn, conn:
            conn.executescript(_SCHEMA)
            conn.execute("INSERT INTO case_metadata VALUES (1, ?)", (_digest(manifest_bytes),))
        _atomic_bytes(case / MANIFEST, manifest_bytes)
    except (OSError, sqlite3.Error, _Reject) as exc:
        raise WorkbenchError("case initialization incomplete") from exc
    return case


def _unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise _Reject("duplicate_json_key")
        obj[key] = value
    return obj


def _reject_constant(_):
    raise _Reject("invalid_json")


def _decode(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=_reject_constant)
    except _Reject:
        raise
    except (ValueError, RecursionError) as exc:
        raise _Reject("invalid_json") from exc


def _token(obj, key, max_length):
    value = obj.get(key)
    if not isinstance(value, str) or len(value) > max_length or not _TOKEN.fullmatch(value):
        raise _Reject("invalid_" + key)
    return value


def _normalize(obj, sha, ordinal):
    if not isinstance(obj, dict):
        raise _Reject("expected_object")
    if obj.get("synthetic") is not True:
        raise _Reject("synthetic_required")
    event_id = _token(obj, "event_id", 80)
    stamp = obj.get("timestamp")
    if not isinstance(stamp, str) or len(stamp) > 32 or not _TIMESTAMP.fullmatch(stamp):
        raise _Reject("invalid_timestamp")
    try:
        utc = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise _Reject("invalid_timestamp") from exc
    provider = _token(obj, "provider", 64)
    code = obj.get("event_code")
    if type(code) is not int or not 0 <= code <= 2147483647:
        raise _Reject("invalid_event_code")
    host = _token(obj, "host", 128)
    user = _token(obj, "user", 128)
    detail = obj.get("detail")
    if not isinstance(detail, str) or len(detail) > 2048 or (detail and not detail.isprintable()):
        raise _Reject("invalid_detail")
    ip = None
    if "ip" in obj:
        ip = obj["ip"]
        if not isinstance(ip, str) or len(ip) > 45 or "%" in ip:
            raise _Reject("invalid_ip")
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise _Reject("invalid_ip") from exc
        if not any(address in network for network in _DOC_NETS):
            raise _Reject("invalid_ip")
        ip = str(address)
    return (f"E-{sha}-{ordinal:05d}", event_id, utc.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            stamp, provider, code, host, user, detail, sha, ordinal, ip)


def _rejection(ordinal, reason):
    return {"ordinal": ordinal, "reason": reason}


def _parse(data, extension, sha, seen):
    """Replay in physical record order. A file-level reject has ordinal null."""
    rows, rejects = [], []
    try:
        if extension == ".json":
            records = _decode(data)
            if not isinstance(records, list):
                raise _Reject("expected_array")
        else:
            records = data.split(b"\n", MAX_RECORDS + 1)
            if records[-1] == b"":
                records.pop()
        if len(records) > MAX_RECORDS:
            raise _Reject("too_many_records")
    except _Reject as exc:
        return rows, [_rejection(None, str(exc))]
    for ordinal, record in enumerate(records, 1):
        try:
            if extension == ".jsonl":
                record = record.removesuffix(b"\r")
                if len(record) > MAX_LINE_BYTES:
                    raise _Reject("line_too_long")
                if not record.strip(b" \t"):
                    continue
                record = _decode(record)
            row = _normalize(record, sha, ordinal)
            event_id = row[1]
            if event_id in seen:
                raise _Reject("duplicate_event_id")
            seen.add(event_id)
            rows.append(row)
        except _Reject as exc:
            rejects.append(_rejection(ordinal, str(exc)))
    return rows, rejects


def _source_name(source):
    try:
        name = Path(source).name
    except (ValueError, TypeError):
        return "[unavailable]"
    return name if _FILENAME.fullmatch(name) and _valid_component(name) else "[unavailable]"


def _raw_locator(sha, extension):
    return f"raw/{sha}{extension}"


def _entry(filename, extension, sha, size, locator, rows, rejects):
    return dict(filename=filename, format=extension, sha256=sha, size=size, source_locator=locator,
                parser_version=PARSER_VERSION, accepted=len(rows), rejected=len(rejects), rejections=rejects)


def _prepare(source, seen):
    name = _source_name(source)
    extension = None
    try:
        source = _checked(source)
        extension = source.suffix.lower()
        if extension not in _EXTENSIONS:
            raise _Reject("unsupported_extension")
        data = _read_bounded(source, MAX_FILE_BYTES)
    except (OSError, _Reject) as exc:
        reason = str(exc) if isinstance(exc, _Reject) else "source_unreadable"
        size = exc.size if isinstance(exc, _Reject) else None
        extension = extension if extension in _EXTENSIONS else None
        return _entry(name, extension, None, size, None, [], [_rejection(None, reason)]), [], None
    sha = _digest(data)
    rows, rejects = _parse(data, extension, sha, seen)
    return _entry(name, extension, sha, len(data), _raw_locator(sha, extension), rows, rejects), rows, data


def _manifest(case, conn):
    try:
        data = _read_bounded(case / MANIFEST, MAX_MANIFEST_BYTES)
        doc = _decode(data)
    except (OSError, _Reject) as exc:
        raise WorkbenchError("cannot read evidence manifest safely") from exc
    stamp = [tuple(row) for row in conn.execute("SELECT id, manifest_sha256 FROM case_metadata")]
    if stamp != [(1, _digest(data))]:
        raise WorkbenchError("evidence manifest digest does not match SQLite metadata")
    if (not isinstance(doc, dict) or set(doc) != {"case_id", "scenario", "parser_version", "sources"}
            or doc["case_id"] != case.name or not _valid_label(doc["case_id"])
            or not _valid_label(doc["scenario"]) or type(doc["parser_version"]) is not int
            or doc["parser_version"] != PARSER_VERSION or not isinstance(doc["sources"], list)
            or _json_bytes(doc) != data):
        raise WorkbenchError("invalid evidence manifest structure")
    return doc, data


def ingestion_coverage(case: Path, conn: sqlite3.Connection) -> tuple[int, int, int]:
    """Count record rejects, captured file-level rejects, and uncaptured attempts.

    Use the same read snapshot as analysis, after the case has been verified.
    """
    doc, _ = _manifest(_case_directory(case), conn)
    records = files = uncaptured = 0
    for entry in doc["sources"]:
        if entry["source_locator"] is None:
            uncaptured += 1
        else:
            for rejection in entry["rejections"]:
                if rejection["ordinal"] is None:
                    files += 1
                else:
                    records += 1
    return records, files, uncaptured


def ingest(case: Path, source: Path) -> dict:
    """Snapshot bounded bytes and append one deterministic manifest attempt."""
    case = _case_directory(case)
    raw_created = None
    old_manifest = None
    manifest_written = False
    try:
        with closing(_connect(case, "rw")) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                doc, old_manifest = _manifest(case, conn)
                seen = {row[0] for row in conn.execute("SELECT event_id FROM events")}
                entry, rows, data = _prepare(source, seen)
                doc["sources"].append(entry)
                updated = _json_bytes(doc)
                if len(updated) > MAX_MANIFEST_BYTES:
                    raise WorkbenchError("evidence manifest limit reached")
                if data is not None:
                    raw = case / entry["source_locator"]
                    try:
                        existing = _read_bounded(raw, MAX_FILE_BYTES)
                    except FileNotFoundError:
                        _atomic_bytes(raw, data)
                        raw_created = raw
                    else:
                        if existing != data:
                            raise WorkbenchError("existing raw evidence does not match supplied bytes")
                conn.executemany(_INSERT_EVENT, rows)
                conn.execute("UPDATE case_metadata SET manifest_sha256=? WHERE id=1", (_digest(updated),))
                _atomic_bytes(case / MANIFEST, updated)
                manifest_written = True
                conn.commit()
            except (OSError, sqlite3.Error, _Reject, WorkbenchError):
                # Restore ordinary failed writes before releasing the SQLite writer lock.
                # Process death can bypass this; verify will report the inconsistency.
                try:
                    if manifest_written and old_manifest is not None:
                        _atomic_bytes(case / MANIFEST, old_manifest)
                    if raw_created is not None:
                        raw_created.unlink()
                finally:
                    conn.rollback()
                raise
    except (OSError, sqlite3.Error, _Reject) as exc:
        raise WorkbenchError("could not ingest evidence safely") from exc
    return entry


def _replay(case, entry, seen):
    if not isinstance(entry, dict):
        raise WorkbenchError("invalid source entry")
    name, extension, size = entry.get("filename"), entry.get("format"), entry.get("size")
    sha, locator = entry.get("sha256"), entry.get("source_locator")
    if (not isinstance(name, str) or (name != "[unavailable]"
            and (not _FILENAME.fullmatch(name) or not _valid_component(name)))):
        raise WorkbenchError("invalid source filename")
    if extension is not None and (not isinstance(extension, str) or extension not in _EXTENSIONS):
        raise WorkbenchError("invalid source format")
    if locator is None:
        rejects = entry.get("rejections")
        if not isinstance(rejects, list) or len(rejects) != 1 or not isinstance(rejects[0], dict):
            raise WorkbenchError("invalid uncaptured attempt")
        reason = rejects[0].get("reason")
        if not isinstance(reason, str) or reason not in _NOT_CAPTURED:
            raise WorkbenchError("invalid uncaptured reason")
        if reason == "file_too_large":
            if type(size) is not int or size <= 0 or extension is None:
                raise WorkbenchError("invalid uncaptured attempt size")
        elif size is not None:
            raise WorkbenchError("unexpected uncaptured attempt size")
        rows, expected = [], _entry(name, extension, None, size, None, [], [_rejection(None, reason)])
    else:
        if (not isinstance(sha, str) or not _SHA.fullmatch(sha) or extension is None
                or locator != _raw_locator(sha, extension)):
            raise WorkbenchError("invalid raw evidence locator")
        data = _read_bounded(case / locator, MAX_FILE_BYTES)
        if _digest(data) != sha:
            raise WorkbenchError("raw evidence SHA-256 mismatch")
        rows, rejects = _parse(data, extension, sha, seen)
        expected = _entry(name, extension, sha, len(data), locator, rows, rejects)
    if _json_bytes(entry) != _json_bytes(expected):
        raise WorkbenchError("source manifest metadata does not match replay")
    return rows, locator


def verify(case: Path) -> dict:
    """Validate manifest binding, exact raw snapshots, and the events projection."""
    try:
        case = _case_directory(case)
        # Originals under inputs/, derived products and other case-root
        # entries are outside the evidence boundary and are not traversed.
        if ({p.name for p in (case / "manifests").iterdir()} != {"evidence.json"}
                or {p.name for p in (case / "normalized").iterdir()} != {"events.sqlite3"}):
            raise WorkbenchError("unexpected or missing files in the storage directories")
        with closing(_connect(case, "ro")) as conn:
            conn.execute("BEGIN")
            doc, _ = _manifest(case, conn)
            if [row[0] for row in conn.execute("PRAGMA integrity_check")] != ["ok"]:
                raise WorkbenchError("SQLite integrity check failed")
            seen, expected, raw_names = set(), {}, set()
            for index, entry in enumerate(doc["sources"], 1):
                try:
                    rows, locator = _replay(case, entry, seen)
                except (OSError, _Reject, WorkbenchError) as exc:
                    reason = str(exc) if isinstance(exc, WorkbenchError) else "missing or unsafe raw evidence"
                    raise WorkbenchError(f"source attempt {index}: {reason}") from exc
                if locator is not None:
                    raw_names.add(Path(locator).name)
                expected.update((row[0], row) for row in rows)
            if {p.name for p in (case / "raw").iterdir()} != raw_names:
                raise WorkbenchError("unexpected or missing files in raw evidence directory")
            cursor = conn.execute("SELECT * FROM events")
            if tuple(col[0] for col in cursor.description) != _EVENT_COLUMNS:
                raise WorkbenchError("unexpected events schema")
            for row in cursor:
                if expected.pop(row["evidence_id"], None) != tuple(row):
                    raise WorkbenchError("SQLite events do not match raw evidence replay")
            if expected:
                raise WorkbenchError("SQLite events are missing accepted evidence")
    except WorkbenchError as exc:
        return {"ok": False, "errors": [str(exc)]}
    except (OSError, _Reject, sqlite3.Error):
        return {"ok": False, "errors": ["case storage is unreadable or invalid"]}
    return {"ok": True, "errors": [], "sources": len(doc["sources"]), "events": len(seen)}
