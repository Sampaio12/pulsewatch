"""Regression tests for residual defect R1 (MUSE ELITE re-audit of v1.0.1).

R1: `cmd_check` built the Monitor WITHOUT the AlertManager from the config,
    so in `check` mode (cron/CI) an incident opened and printed to the
    console, but the configured webhook NEVER received the POST. Only
    `cmd_watch` wired the alerts. These tests cover the CLI -> Monitor
    wiring end to end: a real local webhook receiver, a dead target and
    two `check` invocations with failure_threshold=2 — the POST must
    arrive exactly when the incident opens on the second invocation.

    Both tests were written against the correct behaviour and FAIL on
    v1.0.1 (no POST ever arrives); they pass once `cmd_check` wires the
    AlertManager like `cmd_watch` does.
"""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from pulsewatch.cli import main as cli_main
from pulsewatch.store import Store

REPO_ROOT = Path(__file__).resolve().parent.parent


class _WebhookReceiver:
    """Disposable local HTTP server that records every POST body it gets."""

    def __init__(self):
        self.payloads: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                try:
                    outer.payloads.append(json.loads(body.decode("utf-8")))
                except (ValueError, UnicodeDecodeError):
                    outer.payloads.append({"_unparsed": repr(body)})
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):  # keep test output clean
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/hook"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()


def _write_config(tmp_path: Path, webhook_url: str) -> Path:
    config = {
        "database": str(tmp_path / "pw.db"),
        "webhook_url": webhook_url,
        "webhook_allow_private": True,
        "alert_cooldown_seconds": 0,
        "targets": [{
            "name": "dead-api", "url": "http://127.0.0.1:1/", "kind": "http",
            "failure_threshold": 2, "timeout_seconds": 2, "allow_private": True,
        }],
    }
    config_path = tmp_path / "pulsewatch.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    return config_path


def _assert_incident_opened_payload(payloads):
    opened = [p for p in payloads if p.get("event") == "incident_opened"]
    assert len(opened) == 1, f"expected exactly 1 incident_opened POST, got: {payloads}"
    payload = opened[0]
    assert payload["target"] == "dead-api"
    assert payload["failure_count"] == 2
    assert payload["source"] == "pulsewatch"


def test_check_cli_posts_webhook_when_incident_opens(tmp_path):
    """Two in-process `check` runs (threshold=2, dead target): the webhook
    POST must arrive when the incident opens on the 2nd run — and only then."""
    with _WebhookReceiver() as receiver:
        config_path = _write_config(tmp_path, receiver.url)

        assert cli_main(["--config", str(config_path), "check"]) == 2
        assert receiver.payloads == []  # below threshold: no incident, no POST

        assert cli_main(["--config", str(config_path), "check"]) == 2
        _assert_incident_opened_payload(receiver.payloads)

    store = Store(tmp_path / "pw.db")
    try:
        assert store.current_incident("dead-api") is not None
    finally:
        store.close()


def test_check_cli_posts_webhook_across_processes(tmp_path):
    """The re-audit's exact R1 scenario: two SEPARATE `pulsewatch check`
    processes with a webhook configured — the POST must reach the receiver."""
    with _WebhookReceiver() as receiver:
        config_path = _write_config(tmp_path, receiver.url)
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}

        for _ in range(2):
            proc = subprocess.run(
                [sys.executable, "-m", "pulsewatch", "--config", str(config_path), "check"],
                capture_output=True, text=True, env=env, cwd=str(tmp_path),
            )
            assert proc.returncode == 2  # target is down

        _assert_incident_opened_payload(receiver.payloads)
