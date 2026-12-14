"""Regression tests for the MUSE ELITE audit findings D1, D2, D4 and D8.

D1: the consecutive-failure streak must survive across processes, so the
    repeated `check` mode (cron/CI) opens incidents exactly like `watch`.
D2: an incident's started_at is the FIRST failure of the streak, so SLA
    downtime is measured from the first failed check.
D4: pruning is reachable from the CLI and automatic with retention_days.
D8: a failed webhook delivery is logged, never silently discarded.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from pulsewatch.alerts import AlertManager
from pulsewatch.cli import main as cli_main
from pulsewatch.models import CheckResult, Target
from pulsewatch.scheduler import Monitor
from pulsewatch.store import Store

REPO_ROOT = Path(__file__).resolve().parent.parent


def _failing_at(checked_at):
    def checker(target):
        return CheckResult(target_name=target.name, ok=False,
                           error="connection refused", checked_at=checked_at)
    return checker


def _passing(target):
    return CheckResult(target_name=target.name, ok=True, status_code=200, latency_ms=10.0)


# ---------------------------------------------------------------- D1 -----

def test_incident_opens_across_two_cli_processes(tmp_path):
    """Two separate `pulsewatch check` processes, threshold=2, dead target:
    the second invocation MUST open an incident (the audit's D1 scenario)."""
    config = {
        "database": str(tmp_path / "pw.db"),
        "targets": [{
            "name": "dead-api", "url": "http://127.0.0.1:1/", "kind": "http",
            "failure_threshold": 2, "timeout_seconds": 2,
        }],
    }
    config_path = tmp_path / "pulsewatch.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}

    for _ in range(2):
        proc = subprocess.run(
            [sys.executable, "-m", "pulsewatch", "--config", str(config_path), "check"],
            capture_output=True, text=True, env=env, cwd=str(tmp_path),
        )
        assert proc.returncode == 2  # target is down

    store = Store(tmp_path / "pw.db")
    try:
        incident = store.current_incident("dead-api")
        assert incident is not None, "no incident opened after 2 separate check processes"
        assert incident.failure_count == 2
    finally:
        store.close()

    listing = subprocess.run(
        [sys.executable, "-m", "pulsewatch", "--config", str(config_path), "incidents"],
        capture_output=True, text=True, env=env, cwd=str(tmp_path),
    )
    assert "OPEN" in listing.stdout and "dead-api" in listing.stdout


def test_incident_opens_across_monitor_restart(tmp_path):
    """A fresh Monitor (new process equivalent) resumes the failure streak
    from the store instead of starting from zero."""
    db = tmp_path / "pw.db"
    target = Target(name="api", url="http://127.0.0.1:1/", failure_threshold=2)

    store1 = Store(db)
    Monitor([target], store1, checker=_failing_at(1000.0)).check_one(target)
    assert store1.current_incident("api") is None
    store1.close()

    store2 = Store(db)
    try:
        Monitor([target], store2, checker=_failing_at(1060.0)).check_one(target)
        incident = store2.current_incident("api")
        assert incident is not None
        assert incident.failure_count == 2
    finally:
        store2.close()


def test_success_resets_streak_across_restart(tmp_path):
    db = tmp_path / "pw.db"
    target = Target(name="api", url="http://127.0.0.1:1/", failure_threshold=2)

    store1 = Store(db)
    Monitor([target], store1, checker=_failing_at(1000.0)).check_one(target)
    Monitor([target], store1, checker=_passing).check_one(target)
    store1.close()

    store2 = Store(db)
    try:
        Monitor([target], store2, checker=_failing_at(2000.0)).check_one(target)
        assert store2.current_incident("api") is None  # streak is 1, not 2
    finally:
        store2.close()


# ---------------------------------------------------------------- D2 -----

def test_incident_started_at_is_first_failure(store):
    target = Target(name="api", url="http://127.0.0.1:1/", failure_threshold=3)
    monitor = Monitor([target], store, checker=_failing_at(1000.0))
    monitor.check_one(target)
    monitor._checker = _failing_at(1060.0)
    monitor.check_one(target)
    monitor._checker = _failing_at(1120.0)
    monitor.check_one(target)
    incident = store.current_incident("api")
    assert incident is not None
    assert incident.started_at == 1000.0  # first failure, not the 3rd (1120.0)
    assert incident.failure_count == 3


def test_downtime_counts_from_first_failure(store):
    target = Target(name="api", url="http://127.0.0.1:1/", failure_threshold=2)
    monitor = Monitor([target], store, checker=_failing_at(1000.0))
    monitor.check_one(target)
    monitor._checker = _failing_at(1120.0)
    monitor.check_one(target)
    # Incident spans 1000 -> 1120 (recovery): downtime must be 120s, not 0s.
    assert store.downtime_seconds("api", window_seconds=10000, now=1120.0) == 120.0


# ---------------------------------------------------------------- D8 -----

def test_failed_webhook_delivery_is_logged(tmp_path, capsys):
    target = Target(name="api", url="http://127.0.0.1:1/", failure_threshold=1)
    alerts = AlertManager(webhook_url="https://hooks.example.com/down",
                          printer=lambda msg: None,
                          poster=lambda url, payload: False)
    store = Store(tmp_path / "pw.db")
    try:
        Monitor([target], store, alerts=alerts, checker=_failing_at(1000.0)).check_one(target)
        assert store.current_incident("api") is not None
    finally:
        store.close()
    captured = capsys.readouterr()
    assert "WARNING" in captured.err and "api" in captured.err


def test_alert_manager_records_delivery_error():
    manager = AlertManager(webhook_url="https://hooks.example.com/down",
                           printer=lambda msg: None,
                           poster=lambda url, payload: False)
    from pulsewatch.models import Incident
    inc = Incident(target_name="api", failure_count=1, last_error="down")
    assert manager.incident_opened(inc, now=1000.0) is False
    assert manager.last_delivery_error is not None
    assert "hooks.example.com" in manager.last_delivery_error


# ---------------------------------------------------------------- D4 -----

def test_cli_prune_removes_old_results(tmp_path, capsys):
    db = tmp_path / "pw.db"
    store = Store(db)
    old = CheckResult(target_name="api", ok=True, checked_at=time.time() - 40 * 86400)
    new = CheckResult(target_name="api", ok=True, checked_at=time.time())
    store.add_result(old)
    store.add_result(new)
    store.close()

    config_path = tmp_path / "pulsewatch.json"
    config_path.write_text(json.dumps({"database": str(db), "targets": []}), encoding="utf-8")
    assert cli_main(["--config", str(config_path), "prune", "--days", "30"]) == 0
    out = capsys.readouterr().out
    assert "pruned 1 result(s)" in out

    store = Store(db)
    try:
        remaining = store.results_for("api")
        assert [r.id for r in remaining] == [new.id]
    finally:
        store.close()


def test_watch_retention_prunes_automatically(store):
    old = CheckResult(target_name="api", ok=True, checked_at=time.time() - 40 * 86400)
    store.add_result(old)
    target = Target(name="api", url="http://127.0.0.1:1/", interval_seconds=5)
    monitor = Monitor([target], store, checker=_passing, retention_days=30)
    monitor.run_once()
    remaining_ids = [r.id for r in store.results_for("api", limit=100)]
    assert old.id not in remaining_ids
