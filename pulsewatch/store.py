"""SQLite storage for check results and incidents.

Schema versioning (audit item R4): the database carries a real migration
history in the ``schema_migrations`` table. Opening a store applies any
pending migrations in order, inside a single transaction; before altering
a pre-existing file database, a verified snapshot is written next to it
(``<db>.pre-migration-<ts>.bak``), so a failed migration leaves the
original data untouched and recoverable. Legacy databases created before
versioning existed (baseline tables, no bookkeeping) are detected and
upgraded in place, with missing baseline columns added — existing rows
are preserved.
"""
from __future__ import annotations

import math
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Callable, Optional

from .diagnostics import DiagnosticsLog, get_default_log
from .models import CheckResult, Incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    id TEXT PRIMARY KEY,
    target_name TEXT NOT NULL,
    ok INTEGER NOT NULL,
    status_code INTEGER,
    latency_ms REAL,
    error TEXT,
    checked_at REAL NOT NULL,
    ssl_days_left INTEGER,
    content_matched INTEGER
);
CREATE INDEX IF NOT EXISTS idx_results_target_time ON results(target_name, checked_at);
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    target_name TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    failure_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_target ON incidents(target_name, started_at);
"""

REQUIRED_COLUMNS = {
    "results": {"id", "target_name", "ok", "status_code", "latency_ms",
                "error", "checked_at", "ssl_days_left", "content_matched"},
    "incidents": {"id", "target_name", "started_at", "ended_at",
                  "failure_count", "last_error"},
}


class BackupError(ValueError):
    """A backup or restore was refused or failed validation."""


class MigrationError(RuntimeError):
    """A schema migration failed; the database was left untouched."""


# ---------------------------------------------------------------------------
# Schema migrations (R4). Each migration is idempotent and runs inside the
# single migration transaction managed by Store._migrate. Versions are
# recorded in the schema_migrations table and mirrored to PRAGMA
# user_version for external tools.
# ---------------------------------------------------------------------------

_BASELINE_COLUMNS: dict[str, dict[str, str]] = {
    "results": {
        "id": "TEXT PRIMARY KEY", "target_name": "TEXT NOT NULL",
        "ok": "INTEGER NOT NULL", "status_code": "INTEGER",
        "latency_ms": "REAL", "error": "TEXT", "checked_at": "REAL NOT NULL",
        "ssl_days_left": "INTEGER", "content_matched": "INTEGER",
    },
    "incidents": {
        "id": "TEXT PRIMARY KEY", "target_name": "TEXT NOT NULL",
        "started_at": "REAL NOT NULL", "ended_at": "REAL",
        "failure_count": "INTEGER NOT NULL DEFAULT 0", "last_error": "TEXT",
    },
}


def _apply_v1(conn: sqlite3.Connection) -> None:
    """Baseline schema: results + incidents, upgrading legacy tables that
    predate later columns (e.g. a v0 database without ``content_matched``)
    by adding whatever is missing. No data is touched."""
    for table, columns in _BASELINE_COLUMNS.items():
        defs = ", ".join(f"{name} {decl}" for name, decl in columns.items())
        conn.execute(f"CREATE TABLE IF NOT EXISTS {table} ({defs})")
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for name, decl in columns.items():
            if name not in existing:
                # ADD COLUMN cannot carry PRIMARY KEY / NOT NULL w/o default;
                # the only such columns are baseline-originals that a legacy
                # table cannot be missing (it could not have been written).
                base_type = decl.split()[0]
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {base_type}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_results_target_time "
                 "ON results(target_name, checked_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_target "
                 "ON incidents(target_name, started_at)")
    conn.execute("PRAGMA user_version = 1")


def _apply_v2(conn: sqlite3.Connection) -> None:
    """Bookkeeping-era additions: an index for open-incident lookups."""
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_open "
                 "ON incidents(target_name, ended_at)")
    conn.execute("PRAGMA user_version = 2")


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "baseline results/incidents schema (with legacy column upgrade)", _apply_v1),
    (2, "open-incident lookup index", _apply_v2),
]

SCHEMA_VERSION = MIGRATIONS[-1][0]


def _readonly_uri(path: Path) -> str:
    """SQLite URI for ``path`` opened read-only, with special characters
    (``?``, ``#``, spaces) escaped so the file named is the file opened."""
    return path.resolve().as_uri() + "?mode=ro"


def _validate_database(path: Path) -> None:
    """Raise BackupError unless ``path`` is an intact PulseWatch database:
    integrity check passes and both tables carry every required column
    (a foreign database that merely reuses the table names is rejected)."""
    try:
        conn = sqlite3.connect(_readonly_uri(path), uri=True)
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise BackupError(f"integrity check failed for {path}: {integrity}")
            objects = {row[0]: row[1] for row in conn.execute(
                "SELECT name, type FROM sqlite_master WHERE name IN ('results', 'incidents')")}
            for table, required in REQUIRED_COLUMNS.items():
                if objects.get(table) != "table":
                    raise BackupError(
                        f"{path} is not a PulseWatch database: {table!r} is not a table")
                columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                if columns != required:
                    raise BackupError(
                        f"{path} is not a PulseWatch database: table {table!r} "
                        f"columns differ (missing: {', '.join(sorted(required - columns)) or '-'}; "
                        f"unexpected: {', '.join(sorted(columns - required)) or '-'})")
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise BackupError(f"not a valid SQLite database: {path} ({exc})") from exc


def _copy_database(source: Path, destination: Path, *, force: bool) -> None:
    """Copy a SQLite database via the online backup API, atomically.

    The copy lands in a temp file next to the destination and is moved into
    place only after validation, so a failed copy never leaves a partial or
    corrupt file at the destination.
    """
    if not source.exists():
        raise BackupError(f"database not found: {source}")
    if source.resolve() == destination.resolve():
        raise BackupError("source and destination are the same file")
    if destination.exists() and not force:
        raise BackupError(f"destination already exists: {destination} (use --force to overwrite)")
    _validate_database(source)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=destination.parent, prefix=".pulsewatch-", suffix=".tmp")
    except OSError as exc:
        raise BackupError(f"cannot write to {destination}: {exc}") from exc
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        src_conn = sqlite3.connect(_readonly_uri(source), uri=True)
        try:
            dst_conn = sqlite3.connect(tmp)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        finally:
            src_conn.close()
        _validate_database(tmp)
        # Drop stale sidecars of the file being replaced: an orphaned
        # -wal/-shm/-journal would otherwise resurrect the old data on
        # the next open and silently undo the restore.
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(destination) + suffix).unlink(missing_ok=True)
        os.replace(tmp, destination)
    except BackupError:
        tmp.unlink(missing_ok=True)
        raise
    except (sqlite3.Error, OSError) as exc:
        tmp.unlink(missing_ok=True)
        raise BackupError(f"copy failed: {exc}") from exc


def backup_database(source: str | Path, destination: str | Path, *, force: bool = False) -> None:
    """Write a consistent backup of the database at ``source``.

    Safe while ``watch`` is running (SQLite online backup API). Refuses to
    overwrite an existing file unless ``force`` is set.
    """
    _copy_database(Path(source), Path(destination), force=force)


def restore_database(backup: str | Path, destination: str | Path, *, force: bool = False) -> None:
    """Restore a backup created by :func:`backup_database`.

    The backup is validated (integrity + schema) before anything is written,
    and the destination is replaced atomically — a corrupt backup leaves the
    current database untouched. Stop ``watch`` before restoring over a live
    database. Refuses to overwrite unless ``force`` is set.
    """
    _copy_database(Path(backup), Path(destination), force=force)


def percentile(values: list[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    rank = math.ceil(pct / 100 * len(ordered))
    return ordered[max(0, min(rank, len(ordered)) - 1)]


class Store:
    def __init__(self, path: str | Path = "pulsewatch.db",
                 diagnostics: Optional[DiagnosticsLog] = None):
        self.path = str(path)
        self._diagnostics = diagnostics or get_default_log()
        # Path of the verified snapshot taken before the most recent
        # migration of a pre-existing database (None when none was needed).
        self.last_migration_snapshot: Optional[str] = None
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self._migrate()

    # -- schema versioning (R4) ------------------------------------------
    def _applied_versions(self) -> set[int]:
        try:
            rows = self.conn.execute("SELECT version FROM schema_migrations").fetchall()
        except sqlite3.Error:
            return set()
        return {int(r[0]) for r in rows}

    def _baseline_tables_exist(self) -> bool:
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('results', 'incidents')").fetchall()
        return len(rows) > 0

    def _snapshot_before_migration(self) -> str:
        """Verified raw copy of the current database file, taken before a
        migration alters a pre-existing database. Unlike backup_database
        this does NOT demand the current schema — a legacy database must
        be snapshot-able precisely because it is not current yet."""
        source = Path(self.path)
        stamp = int(time.time())
        dest = Path(f"{self.path}.pre-migration-{stamp}.bak")
        counter = 1
        while dest.exists():
            dest = Path(f"{self.path}.pre-migration-{stamp}-{counter}.bak")
            counter += 1
        try:
            src = sqlite3.connect(_readonly_uri(source), uri=True)
            try:
                dst = sqlite3.connect(dest)
                try:
                    src.backup(dst)
                finally:
                    dst.close()
            finally:
                src.close()
            check = sqlite3.connect(_readonly_uri(dest), uri=True)
            try:
                integrity = check.execute("PRAGMA integrity_check").fetchone()
            finally:
                check.close()
            if not integrity or integrity[0] != "ok":
                raise MigrationError(f"pre-migration snapshot failed integrity: {dest}")
        except MigrationError:
            dest.unlink(missing_ok=True)
            raise
        except sqlite3.Error as exc:
            dest.unlink(missing_ok=True)
            raise MigrationError(f"cannot snapshot database before migration: {exc}") from exc
        return str(dest)

    def _migrate(self) -> None:
        applied = self._applied_versions()
        pending = [m for m in MIGRATIONS if m[0] not in applied]
        if not pending:
            return
        file_backed = self.path != ":memory:" and not self.path.startswith("file:")
        if file_backed and Path(self.path).exists() and self._baseline_tables_exist():
            self.last_migration_snapshot = self._snapshot_before_migration()
        try:
            self.conn.execute("SAVEPOINT pulsewatch_migration")
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, description TEXT NOT NULL, "
                "applied_at REAL NOT NULL)")
            for version, description, apply_fn in pending:
                apply_fn(self.conn)
                self.conn.execute(
                    "INSERT INTO schema_migrations VALUES (?,?,?)",
                    (version, description, time.time()))
            self.conn.execute("RELEASE pulsewatch_migration")
            self.conn.commit()
        except Exception as exc:
            try:
                self.conn.execute("ROLLBACK TO pulsewatch_migration")
                self.conn.execute("RELEASE pulsewatch_migration")
            except sqlite3.Error:
                pass
            self._diagnostics.record_failure(
                operation="schema_migration", resource=self.path, error=exc,
                recovery_outcome="failed")
            raise MigrationError(
                f"schema migration failed for {self.path}: {exc} "
                f"(database left untouched; snapshot: {self.last_migration_snapshot})"
            ) from exc

    def schema_version(self) -> int:
        """Current schema version (0 for an unversioned/empty database)."""
        applied = self._applied_versions()
        return max(applied) if applied else 0

    def migration_history(self) -> list[dict]:
        """Recorded migrations, oldest first."""
        try:
            rows = self.conn.execute(
                "SELECT version, description, applied_at FROM schema_migrations "
                "ORDER BY version").fetchall()
        except sqlite3.Error:
            return []
        return [{"version": r[0], "description": r[1], "applied_at": r[2]} for r in rows]

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- results ---------------------------------------------------------
    def add_result(self, result: CheckResult) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO results VALUES (?,?,?,?,?,?,?,?,?)",
            (result.id, result.target_name, int(result.ok), result.status_code,
             result.latency_ms, result.error, result.checked_at, result.ssl_days_left,
             None if result.content_matched is None else int(result.content_matched)),
        )
        self.conn.commit()

    def results_for(self, target_name: str, since: Optional[float] = None, limit: int = 1000) -> list[CheckResult]:
        query = "SELECT * FROM results WHERE target_name = ?"
        params: list = [target_name]
        if since is not None:
            query += " AND checked_at >= ?"
            params.append(since)
        query += " ORDER BY checked_at DESC LIMIT ?"
        params.append(limit)
        rows = self.conn.execute(query, params).fetchall()
        return [self._row_to_result(r) for r in rows]

    def all_target_names(self) -> list[str]:
        rows = self.conn.execute("SELECT DISTINCT target_name FROM results ORDER BY target_name").fetchall()
        return [r[0] for r in rows]

    @staticmethod
    def _row_to_result(row: sqlite3.Row) -> CheckResult:
        return CheckResult(
            id=row["id"], target_name=row["target_name"], ok=bool(row["ok"]),
            status_code=row["status_code"], latency_ms=row["latency_ms"], error=row["error"],
            checked_at=row["checked_at"], ssl_days_left=row["ssl_days_left"],
            content_matched=None if row["content_matched"] is None else bool(row["content_matched"]),
        )

    # -- stats -----------------------------------------------------------
    def stats(self, target_name: str, window_seconds: float = 86400.0, now: Optional[float] = None) -> dict:
        now = now if now is not None else time.time()
        since = now - window_seconds
        rows = self.conn.execute(
            "SELECT ok, latency_ms FROM results WHERE target_name = ? AND checked_at >= ?",
            (target_name, since),
        ).fetchall()
        total = len(rows)
        ok_count = sum(1 for r in rows if r["ok"])
        latencies = [r["latency_ms"] for r in rows if r["latency_ms"] is not None]
        return {
            "target": target_name,
            "window_seconds": window_seconds,
            "checks": total,
            "ok": ok_count,
            "failed": total - ok_count,
            "uptime_pct": round(100.0 * ok_count / total, 3) if total else None,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
            "p50_latency_ms": percentile(latencies, 50),
            "p95_latency_ms": percentile(latencies, 95),
            "p99_latency_ms": percentile(latencies, 99),
            "max_latency_ms": max(latencies) if latencies else None,
        }

    def failure_streak(self, target_name: str) -> tuple[int, Optional[float]]:
        """Current run of consecutive failures for a target, from stored results.

        Returns ``(count, first_failure_at)`` where ``first_failure_at`` is the
        ``checked_at`` of the oldest failure in the current streak (``None``
        when the streak is empty). Deriving the streak from persisted results
        — instead of keeping it in process memory — makes the incident
        lifecycle work across separate ``check`` invocations (cron/CI) and
        across ``watch`` restarts.
        """
        rows = self.conn.execute(
            "SELECT ok, checked_at FROM results WHERE target_name = ? ORDER BY rowid DESC",
            (target_name,),
        )
        count = 0
        first_at: Optional[float] = None
        for ok, checked_at in rows:
            if ok:
                break
            count += 1
            first_at = checked_at
        return count, first_at

    def prune(self, older_than_seconds: float, now: Optional[float] = None) -> int:
        now = now if now is not None else time.time()
        cur = self.conn.execute("DELETE FROM results WHERE checked_at < ?", (now - older_than_seconds,))
        self.conn.commit()
        return cur.rowcount

    # -- incidents -------------------------------------------------------
    def open_incident(self, incident: Incident) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?)",
            (incident.id, incident.target_name, incident.started_at, incident.ended_at,
             incident.failure_count, incident.last_error),
        )
        self.conn.commit()

    def update_incident(self, incident: Incident) -> None:
        self.conn.execute(
            "UPDATE incidents SET ended_at = ?, failure_count = ?, last_error = ? WHERE id = ?",
            (incident.ended_at, incident.failure_count, incident.last_error, incident.id),
        )
        self.conn.commit()

    def current_incident(self, target_name: str) -> Optional[Incident]:
        row = self.conn.execute(
            "SELECT * FROM incidents WHERE target_name = ? AND ended_at IS NULL ORDER BY started_at DESC LIMIT 1",
            (target_name,),
        ).fetchone()
        return self._row_to_incident(row) if row else None

    def incidents_for(self, target_name: Optional[str] = None, limit: int = 100) -> list[Incident]:
        if target_name:
            rows = self.conn.execute(
                "SELECT * FROM incidents WHERE target_name = ? ORDER BY started_at DESC LIMIT ?",
                (target_name, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM incidents ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> Incident:
        return Incident(
            id=row["id"], target_name=row["target_name"], started_at=row["started_at"],
            ended_at=row["ended_at"], failure_count=row["failure_count"], last_error=row["last_error"],
        )

    def downtime_seconds(self, target_name: str, window_seconds: float = 86400.0, now: Optional[float] = None) -> float:
        now = now if now is not None else time.time()
        since = now - window_seconds
        total = 0.0
        for inc in self.incidents_for(target_name, limit=10000):
            start = max(inc.started_at, since)
            end = inc.ended_at if inc.ended_at is not None else now
            end = min(end, now)
            if end > start:
                total += end - start
        return round(total, 2)
