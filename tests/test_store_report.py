import time

from pulsewatch.models import CheckResult, Incident
from pulsewatch.report import build_report, report_to_text, results_to_csv, sla_grade
from pulsewatch.store import percentile


def _seed(store, name="api", ok_count=9, fail_count=1, base=None):
    base = base if base is not None else time.time()
    for i in range(ok_count):
        store.add_result(CheckResult(target_name=name, ok=True, status_code=200,
                                     latency_ms=100.0 + i, checked_at=base - i * 10))
    for i in range(fail_count):
        store.add_result(CheckResult(target_name=name, ok=False, error="timeout",
                                     latency_ms=500.0, checked_at=base - 100 - i * 10))


def test_percentile():
    assert percentile([], 95) is None
    assert percentile([10.0], 95) == 10.0
    assert percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 50) == 5
    assert percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 100) == 10


def test_stats_uptime(store):
    _seed(store)
    stats = store.stats("api")
    assert stats["checks"] == 10
    assert stats["uptime_pct"] == 90.0
    assert stats["avg_latency_ms"] is not None


def test_stats_empty(store):
    stats = store.stats("ghost")
    assert stats["checks"] == 0
    assert stats["uptime_pct"] is None


def test_incident_roundtrip(store):
    inc = Incident(target_name="api", failure_count=3, last_error="down")
    store.open_incident(inc)
    current = store.current_incident("api")
    assert current is not None and current.is_open
    current.ended_at = current.started_at + 60
    store.update_incident(current)
    assert store.current_incident("api") is None
    assert store.incidents_for("api")[0].duration_seconds == 60


def test_downtime_seconds(store):
    now = time.time()
    inc = Incident(target_name="api", started_at=now - 120, ended_at=now - 60, failure_count=2)
    store.open_incident(inc)
    assert store.downtime_seconds("api", 86400, now) == 60.0


def test_prune(store):
    _seed(store, base=time.time() - 10 * 86400)
    assert store.prune(older_than_seconds=86400) == 10
    assert store.stats("api", window_seconds=30 * 86400)["checks"] == 0


def test_report_and_csv(store):
    _seed(store)
    report = build_report(store)
    assert report["overall"]["checks"] == 10
    assert report["targets"][0]["sla_grade"] == sla_grade(90.0)
    text = report_to_text(report)
    assert "api" in text
    csv_text = results_to_csv(store, "api")
    assert csv_text.count("\n") >= 10


def test_sla_grade():
    assert sla_grade(None) == "no-data"
    assert sla_grade(99.95) == ">=99.9%"
    assert sla_grade(99.2) == ">=99.0%"
    assert sla_grade(90.0) == "<99.0%"
