"""R4 tests (consolidation audit, v1.1.0): SQLite schema versioning.

On v1.0.3 the schema was created with CREATE TABLE IF NOT EXISTS and
never versioned: a legacy database missing newer columns was never
upgraded, there was no migration history, no pre-migration backup and no
transaction protecting an upgrade.
"""
import sqlite3
import time
from pathlib import Path

import pytest

import pulsewatch.store as store_module
from pulsewatch.models import CheckResult, Incident
from pulsewatch.store import (
    SCHEMA_VERSION, MigrationError, Store, backup_database, restore_database,
)

V103_SCHEMA = """
CREATE TABLE results (
    id TEXT PRIMARY KEY, target_name TEXT NOT NULL, ok INTEGER NOT NULL,
    status_code INTEGER, latency_ms REAL, error TEXT, checked_at REAL NOT NULL,
    ssl_days_left INTEGER, content_matched INTEGER
);
CREATE TABLE incidents (
    id TEXT PRIMARY KEY, target_name TEXT NOT NULL, started_at REAL NOT NULL,
    ended_at REAL, failure_count INTEGER NOT NULL DEFAULT 0, last_error TEXT
);
"""

# Even older shape: results without ssl_days_left / content_matched.
LEGACY_SCHEMA = """
CREATE TABLE results (
    id TEXT PRIMARY KEY, target_name TEXT NOT NULL, ok INTEGER NOT NULL,
    status_code INTEGER, latency_ms REAL, error TEXT, checked_at REAL NOT NULL
);
CREATE TABLE incidents (
    id TEXT PRIMARY KEY, target_name TEXT NOT NULL, started_at REAL NOT NULL,
    ended_at REAL, failure_count INTEGER NOT NULL DEFAULT 0, last_error TEXT
);
"""


def _make_db(path: Path, schema: str, rows: int = 3) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(schema)
    for i in range(rows):
        conn.execute("INSERT INTO results (id, target_name, ok, checked_at) "
                     "VALUES (?,?,?,?)", (f"chk_{i}", "api", 1, 1000.0 + i))
    conn.execute("INSERT INTO incidents (id, target_name, started_at, failure_count) "
                 "VALUES ('inc_1', 'api', 900.0, 2)")
    conn.commit()
    conn.close()


def test_fresh_install_is_at_current_version_with_history(tmp_path):
    store = Store(tmp_path / "fresh.db")
    try:
        assert store.schema_version() == SCHEMA_VERSION
        history = store.migration_history()
        assert [h["version"] for h in history] == [1, 2]
        assert all(h["description"] for h in history)
        assert store.last_migration_snapshot is None  # nothing to protect
        store.add_result(CheckResult(target_name="api", ok=True))
        assert len(store.results_for("api")) == 1
    finally:
        store.close()


def test_v103_database_is_upgraded_and_versioned(tmp_path):
    db = tmp_path / "v103.db"
    _make_db(db, V103_SCHEMA)
    store = Store(db)
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert [h["version"] for h in store.migration_history()] == [1, 2]
        assert len(store.results_for("api")) == 3  # data preserved
        assert store.current_incident("api") is not None
        # a verified pre-migration snapshot was taken and holds the old data
        assert store.last_migration_snapshot is not None
        snapshot = Path(store.last_migration_snapshot)
        assert snapshot.exists()
        raw = sqlite3.connect(snapshot)
        try:
            assert raw.execute("SELECT COUNT(*) FROM results").fetchone()[0] == 3
        finally:
            raw.close()
    finally:
        store.close()


def test_legacy_database_missing_columns_is_upgraded(tmp_path):
    db = tmp_path / "legacy.db"
    _make_db(db, LEGACY_SCHEMA)
    store = Store(db)
    try:
        assert store.schema_version() == SCHEMA_VERSION
        # old rows readable through the full model (new columns default NULL)
        results = store.results_for("api")
        assert len(results) == 3
        assert results[0].ssl_days_left is None
        assert results[0].content_matched is None
        # and new writes using the new columns work
        store.add_result(CheckResult(target_name="api", ok=False,
                                     ssl_days_left=12, content_matched=False))
        assert len(store.results_for("api")) == 4
    finally:
        store.close()


def test_reopening_a_current_database_does_not_remigrate(tmp_path):
    db = tmp_path / "current.db"
    store = Store(db)
    store.close()
    store = Store(db)
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert store.last_migration_snapshot is None
        assert len(store.migration_history()) == 2
    finally:
        store.close()


def test_failed_migration_rolls_back_and_leaves_data_untouched(tmp_path, monkeypatch):
    db = tmp_path / "fragile.db"
    _make_db(db, V103_SCHEMA)

    def _boom(conn):
        conn.execute("CREATE TABLE should_not_survive (x INTEGER)")
        raise RuntimeError("simulated migration failure")

    broken = list(store_module.MIGRATIONS) + [(3, "doomed migration", _boom)]
    monkeypatch.setattr(store_module, "MIGRATIONS", broken)
    with pytest.raises(MigrationError):
        Store(db)
    monkeypatch.undo()

    raw = sqlite3.connect(db)
    try:
        tables = {r[0] for r in raw.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert "should_not_survive" not in tables  # rolled back
        assert raw.execute("SELECT COUNT(*) FROM results").fetchone()[0] == 3
        versions = set()
        if "schema_migrations" in tables:
            versions = {r[0] for r in raw.execute("SELECT version FROM schema_migrations")}
        assert 3 not in versions
    finally:
        raw.close()

    # and the database still opens cleanly with the real migration list
    store = Store(db)
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert len(store.results_for("api")) == 3
    finally:
        store.close()


def test_migrated_database_backup_restore_round_trip(tmp_path):
    """Real backup/restore of a migrated database, restored and OPENED in
    a separate location: data and schema version survive."""
    db = tmp_path / "live.db"
    _make_db(db, LEGACY_SCHEMA)
    store = Store(db)
    store.add_result(CheckResult(target_name="api", ok=True, ssl_days_left=30))
    store.close()

    backup = tmp_path / "backup.db"
    backup_database(db, backup)

    restored = tmp_path / "elsewhere" / "restored.db"
    restore_database(backup, restored)
    store = Store(restored)
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert len(store.results_for("api")) == 4
        assert store.current_incident("api") is not None
    finally:
        store.close()


def test_user_version_pragma_matches(tmp_path):
    db = tmp_path / "pragma.db"
    store = Store(db)
    store.close()
    raw = sqlite3.connect(db)
    try:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    finally:
        raw.close()
