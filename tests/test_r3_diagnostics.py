"""R3 tests (consolidation audit, v1.1.0): structured diagnostics.

Every failure must identify the operation, the (sanitized) resource, the
error type/category, the timestamp, the attempts, the recovery outcome
and a correlation id — and must never leak credentials or tokens.
"""
import json

from pulsewatch.alerts import AlertManager, DeliveryResult
from pulsewatch.checker import check_http
from pulsewatch.diagnostics import (
    DiagnosticsLog, redact_text, sanitize_url,
)
from pulsewatch.models import Incident, Target


def test_sanitize_url_strips_userinfo_query_fragment():
    assert sanitize_url("https://user:pass@hooks.example.com:8443/hook?token=abc#x") == \
        "https://hooks.example.com:8443/hook"
    assert sanitize_url("http://127.0.0.1:9000/a/b") == "http://127.0.0.1:9000/a/b"
    assert sanitize_url("not a url") == "<invalid-url>"


def test_redact_text_masks_secrets():
    out = redact_text("POST https://hooks.example.com/h?token=SECRET failed; "
                      "password: hunter2")
    assert "SECRET" not in out
    assert "hunter2" not in out
    assert "hooks.example.com" in out


def test_record_failure_event_has_all_fields():
    log = DiagnosticsLog()
    event = log.record_failure(
        operation="http_check", resource="https://api.example.com/health?key=ZZZ",
        error=ConnectionRefusedError("refused"), attempts=1,
        correlation_id="chk_abc123")
    d = event.to_dict()
    for field_name in ("operation", "resource", "error_type", "error_category",
                       "message", "attempts", "recovery_outcome",
                       "correlation_id", "timestamp", "timestamp_iso"):
        assert field_name in d, field_name
    assert d["operation"] == "http_check"
    assert d["error_type"] == "ConnectionRefusedError"
    assert d["error_category"] == "network"
    assert d["correlation_id"] == "chk_abc123"
    assert "ZZZ" not in d["resource"]  # query (and its secret) stripped


def test_diagnostics_jsonl_persistence(tmp_path):
    path = tmp_path / "diag.jsonl"
    log = DiagnosticsLog(path=path)
    log.record_failure(operation="webhook_delivery",
                       resource="https://hooks.example.com/x",
                       error=ValueError("boom"), correlation_id="inc_1")
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["operation"] == "webhook_delivery"
    assert record["correlation_id"] == "inc_1"


def test_check_failure_records_diagnostic_with_result_correlation():
    log = DiagnosticsLog()
    target = Target(name="down", url="http://127.0.0.1:1/", timeout_seconds=2,
                    allow_private=True)
    result = check_http(target, diagnostics=log)
    assert result.ok is False
    events = [e for e in log.events() if e.operation == "http_check"]
    assert len(events) == 1
    assert events[0].correlation_id == result.id
    assert events[0].error_category == "network"


def test_policy_block_is_recorded_as_policy_category():
    log = DiagnosticsLog()
    target = Target(name="meta", url="http://169.254.169.254/latest/")
    result = check_http(target, diagnostics=log)
    assert result.ok is False
    events = log.events()
    assert len(events) == 1
    assert events[0].error_type == "UrlPolicyError"
    assert events[0].error_category == "policy"


def test_webhook_failure_records_attempts_and_recovery_outcome():
    log = DiagnosticsLog()
    manager = AlertManager(
        webhook_url="https://hooks.example.com/x?token=DO-NOT-LOG",
        cooldown_seconds=300, diagnostics=log,
        poster=lambda url, payload: DeliveryResult(
            ok=False, error_type="URLError", error="unreachable", attempts=2),
        printer=lambda msg: None)
    inc = Incident(target_name="api", failure_count=1, last_error="down")
    assert manager.incident_opened(inc, now=1000.0) is False
    events = [e for e in log.events() if e.operation == "webhook_delivery"]
    assert len(events) == 1
    event = events[0]
    assert event.attempts == 2
    assert event.recovery_outcome == "failed"
    assert event.correlation_id == inc.id
    assert "DO-NOT-LOG" not in event.resource
    assert "DO-NOT-LOG" not in event.message


def test_webhook_recovered_retry_is_recorded_as_recovered():
    log = DiagnosticsLog()
    manager = AlertManager(
        webhook_url="https://hooks.example.com/x", cooldown_seconds=300,
        diagnostics=log,
        poster=lambda url, payload: DeliveryResult(ok=True, status_code=200,
                                                   attempts=2),
        printer=lambda msg: None)
    inc = Incident(target_name="api", failure_count=1, last_error="down")
    assert manager.incident_opened(inc, now=1000.0) is True
    events = [e for e in log.events() if e.operation == "webhook_delivery"]
    assert len(events) == 1
    assert events[0].recovery_outcome == "recovered"
    assert events[0].attempts == 2
