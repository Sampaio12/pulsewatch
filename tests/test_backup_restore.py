"""Backup/restore: round-trip, overwrite guards, corrupt-backup rejection."""
import pytest

from pulsewatch.cli import main as cli_main
from pulsewatch.models import CheckResult, Incident
from pulsewatch.store import BackupError, Store, backup_database, restore_database


def _seed(path):
    with Store(path) as store:
        store.add_result(CheckResult(
            id="r1", target_name="api", ok=False, status_code=500,
            latency_ms=12.0, error="boom", checked_at=1000.0))
        store.open_incident(Incident(
            id="inc_1", target_name="api", started_at=1000.0,
            failure_count=2, last_error="boom"))


def test_backup_restore_round_trip_preserves_history(tmp_path):
    src, backup, restored = tmp_path / "live.db", tmp_path / "b.db", tmp_path / "new.db"
    _seed(src)
    backup_database(src, backup)
    restore_database(backup, restored)
    with Store(restored) as store:
        assert [r.id for r in store.results_for("api")] == ["r1"]
        incidents = store.incidents_for("api")
        assert len(incidents) == 1 and incidents[0].is_open


def test_backup_refuses_overwrite_without_force(tmp_path):
    src, backup = tmp_path / "live.db", tmp_path / "b.db"
    _seed(src)
    backup_database(src, backup)
    with pytest.raises(BackupError):
        backup_database(src, backup)
    backup_database(src, backup, force=True)  # must not raise


def test_restore_refuses_overwrite_without_force(tmp_path):
    src, backup, dest = tmp_path / "live.db", tmp_path / "b.db", tmp_path / "dest.db"
    _seed(src)
    backup_database(src, backup)
    _seed(dest)
    with pytest.raises(BackupError):
        restore_database(backup, dest)
    restore_database(backup, dest, force=True)  # must not raise


def test_corrupt_backup_is_rejected_and_destination_untouched(tmp_path):
    backup, dest = tmp_path / "bad.db", tmp_path / "dest.db"
    backup.write_bytes(b"this is not sqlite at all")
    _seed(dest)
    with pytest.raises(BackupError):
        restore_database(backup, dest, force=True)
    with Store(dest) as store:  # original data still there
        assert [r.id for r in store.results_for("api")] == ["r1"]


def test_missing_source_and_same_path_are_rejected(tmp_path):
    with pytest.raises(BackupError):
        backup_database(tmp_path / "nope.db", tmp_path / "b.db")
    src = tmp_path / "live.db"
    _seed(src)
    with pytest.raises(BackupError):
        backup_database(src, src, force=True)
    with pytest.raises(BackupError):
        restore_database(src, src, force=True)


def test_cli_backup_and_restore_with_db_only(tmp_path, capsys):
    src, backup, restored = tmp_path / "live.db", tmp_path / "b.db", tmp_path / "new.db"
    _seed(src)
    missing_config = str(tmp_path / "no-config.json")
    assert cli_main(["--config", missing_config, "--db", str(src),
                     "backup", str(backup)]) == 0
    assert cli_main(["--config", missing_config, "--db", str(restored),
                     "restore", str(backup)]) == 0
    out = capsys.readouterr().out
    assert "backup written" in out and "restored" in out
    with Store(restored) as store:
        assert len(store.incidents_for("api")) == 1
    # second restore without --force fails cleanly with exit 1, no traceback
    assert cli_main(["--config", missing_config, "--db", str(restored),
                     "restore", str(backup)]) == 1


def test_foreign_schema_with_same_table_names_is_rejected(tmp_path):
    import sqlite3
    foreign, dest = tmp_path / "foreign.db", tmp_path / "dest.db"
    conn = sqlite3.connect(foreign)
    conn.executescript("CREATE TABLE results (x TEXT); CREATE TABLE incidents (y TEXT);")
    conn.commit(); conn.close()
    _seed(dest)
    with pytest.raises(BackupError):
        restore_database(foreign, dest, force=True)
    with Store(dest) as store:
        assert [r.id for r in store.results_for("api")] == ["r1"]


def test_path_with_question_mark_copies_the_right_file(tmp_path):
    src, backup = tmp_path / "live?x.db", tmp_path / "b?y.db"
    _seed(src)
    (tmp_path / "live").write_bytes(b"corrupt neighbour")
    backup_database(src, backup)
    restored = tmp_path / "restored.db"
    restore_database(backup, restored)
    with Store(restored) as store:
        assert [r.id for r in store.results_for("api")] == ["r1"]


def test_restore_removes_stale_wal_sidecars(tmp_path):
    src, backup, dest = tmp_path / "live.db", tmp_path / "b.db", tmp_path / "dest.db"
    _seed(src)
    backup_database(src, backup)
    _seed(dest)
    for suffix in ("-wal", "-shm", "-journal"):
        (tmp_path / f"dest.db{suffix}").write_bytes(b"stale")
    restore_database(backup, dest, force=True)
    for suffix in ("-wal", "-shm", "-journal"):
        assert not (tmp_path / f"dest.db{suffix}").exists()
    with Store(dest) as store:
        assert len(store.incidents_for("api")) == 1


def test_destination_under_a_file_is_a_clean_error(tmp_path):
    src = tmp_path / "live.db"
    _seed(src)
    with pytest.raises(BackupError):
        backup_database(src, src / "sub.db")


def test_views_or_extra_columns_are_rejected(tmp_path):
    import sqlite3
    dest = tmp_path / "dest.db"
    _seed(dest)
    cols_r = "id,target_name,ok,status_code,latency_ms,error,checked_at,ssl_days_left,content_matched"
    cols_i = "id,target_name,started_at,ended_at,failure_count,last_error"
    views = tmp_path / "views.db"
    conn = sqlite3.connect(views)
    conn.executescript(
        f"CREATE TABLE r ({cols_r}); CREATE TABLE i ({cols_i});"
        f"CREATE VIEW results AS SELECT {cols_r} FROM r;"
        f"CREATE VIEW incidents AS SELECT {cols_i} FROM i;")
    conn.commit(); conn.close()
    with pytest.raises(BackupError):
        restore_database(views, dest, force=True)
    extra = tmp_path / "extra.db"
    conn = sqlite3.connect(extra)
    conn.executescript(
        f"CREATE TABLE results ({cols_r},surprise);"
        f"CREATE TABLE incidents ({cols_i});")
    conn.commit(); conn.close()
    with pytest.raises(BackupError):
        restore_database(extra, dest, force=True)
    with Store(dest) as store:
        assert [r.id for r in store.results_for("api")] == ["r1"]
