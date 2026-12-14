import time

from pulsewatch.alerts import AlertManager
from pulsewatch.models import CheckResult, Incident, Target
from pulsewatch.scheduler import Monitor


def _failing(target):
    return CheckResult(target_name=target.name, ok=False, error="connection refused")


def _passing(target):
    return CheckResult(target_name=target.name, ok=True, status_code=200, latency_ms=42.0)


class _Recorder:
    def __init__(self):
        self.opened = []
        self.resolved = []

    def incident_opened(self, incident, now=None):
        self.opened.append(incident)
        return True

    def incident_resolved(self, incident, now=None):
        self.resolved.append(incident)
        return True


def test_incident_opens_after_threshold(store):
    alerts = _Recorder()
    target = Target(name="api", url="https://x.example.com", failure_threshold=3)
    monitor = Monitor([target], store, alerts=alerts, checker=_failing)
    monitor.check_one(target)
    monitor.check_one(target)
    assert store.current_incident("api") is None
    monitor.check_one(target)
    assert store.current_incident("api") is not None
    assert len(alerts.opened) == 1


def test_incident_resolves_on_recovery(store):
    alerts = _Recorder()
    target = Target(name="api", url="https://x.example.com", failure_threshold=2)
    state = {"checker": _failing}
    monitor = Monitor([target], store, alerts=alerts, checker=lambda t: state["checker"](t))
    monitor.check_one(target)
    monitor.check_one(target)
    assert store.current_incident("api") is not None
    state["checker"] = _passing
    monitor.check_one(target)
    assert store.current_incident("api") is None
    assert len(alerts.resolved) == 1


def test_single_failure_below_threshold_no_incident(store):
    target = Target(name="api", url="https://x.example.com", failure_threshold=3)
    monitor = Monitor([target], store, alerts=_Recorder(), checker=_failing)
    monitor.check_one(target)
    assert store.current_incident("api") is None


def test_due_targets_respect_interval(store):
    target = Target(name="api", url="https://x.example.com", interval_seconds=60)
    monitor = Monitor([target], store, checker=_passing)
    now = time.time()
    assert monitor.due_targets(now) == [target]
    monitor.check_one(target, now)
    assert monitor.due_targets(now + 10) == []
    assert monitor.due_targets(now + 61) == [target]


def test_disabled_target_never_due(store):
    target = Target(name="api", url="https://x.example.com", enabled=False)
    monitor = Monitor([target], store, checker=_passing)
    assert monitor.due_targets() == []


def test_alert_cooldown_suppresses_repeat():
    sent = []
    manager = AlertManager(cooldown_seconds=300, printer=lambda msg: None,
                           poster=lambda url, payload: sent.append(payload) or True)
    manager.webhook_url = "https://hooks.example.com/x"
    inc = Incident(target_name="api", failure_count=3, last_error="down")
    assert manager.incident_opened(inc, now=1000.0) is True
    assert manager.incident_opened(inc, now=1100.0) is False
    assert manager.incident_opened(inc, now=2000.0) is True
    assert len(sent) == 2


def test_alert_without_webhook_still_prints():
    printed = []
    manager = AlertManager(printer=printed.append)
    inc = Incident(target_name="api", failure_count=1, last_error="down")
    assert manager.incident_opened(inc, now=1.0) is True
    assert printed and "api" in printed[0]
