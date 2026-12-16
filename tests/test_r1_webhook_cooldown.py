"""R1 regression tests (consolidation audit, v1.1.0): the alert cooldown
must start only after a CONFIRMED successful webhook delivery.

On v1.0.3 these tests fail: `_should_send` recorded the cooldown
timestamp before the POST, so one failed delivery suppressed legitimate
retries for the whole cooldown window.
"""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pulsewatch.alerts import AlertManager, DeliveryResult, post_webhook
from pulsewatch.models import Incident


def _inc():
    return Incident(target_name="api", failure_count=3, last_error="down")


class _ScriptedPoster:
    """Poster returning a scripted sequence of results, recording calls."""

    def __init__(self, results):
        self._results = list(results)
        self.calls = []

    def __call__(self, url, payload):
        self.calls.append(payload)
        return self._results.pop(0) if self._results else True


def test_failed_delivery_does_not_consume_cooldown():
    poster = _ScriptedPoster([False, True])
    manager = AlertManager(webhook_url="https://hooks.example.com/x",
                           cooldown_seconds=300, poster=poster,
                           printer=lambda msg: None)
    assert manager.incident_opened(_inc(), now=1000.0) is False
    # 1s later — deep inside the nominal cooldown — the retry MUST go out:
    # the failed attempt never started the cooldown clock.
    assert manager.incident_opened(_inc(), now=1001.0) is True
    assert len(poster.calls) == 2


def test_successful_delivery_starts_cooldown_and_suppresses_duplicates():
    poster = _ScriptedPoster([True, True])
    manager = AlertManager(webhook_url="https://hooks.example.com/x",
                           cooldown_seconds=300, poster=poster,
                           printer=lambda msg: None)
    assert manager.incident_opened(_inc(), now=1000.0) is True
    assert manager.incident_opened(_inc(), now=1100.0) is False  # suppressed
    assert len(poster.calls) == 1  # no duplicate notification
    assert manager.incident_opened(_inc(), now=1301.0) is True  # cooldown over
    assert len(poster.calls) == 2


def test_delivery_result_poster_is_supported():
    result = DeliveryResult(ok=False, status_code=503, error_type="HTTPError",
                            error="HTTP 503", attempts=1)
    poster = _ScriptedPoster([result, DeliveryResult(ok=True, status_code=200)])
    manager = AlertManager(webhook_url="https://hooks.example.com/x",
                           cooldown_seconds=300, poster=poster,
                           printer=lambda msg: None)
    assert manager.incident_opened(_inc(), now=1000.0) is False
    assert manager.last_delivery.status_code == 503
    assert manager.incident_opened(_inc(), now=1002.0) is True


def test_delivery_error_is_sanitized_but_keeps_host():
    poster = _ScriptedPoster([DeliveryResult(
        ok=False, error_type="URLError",
        error="failed https://hooks.example.com/hook?token=SECRET123",
        attempts=2)])
    manager = AlertManager(webhook_url="https://hooks.example.com/hook?token=SECRET123",
                           cooldown_seconds=300, poster=poster,
                           printer=lambda msg: None)
    assert manager.incident_opened(_inc(), now=1000.0) is False
    assert manager.last_delivery_error is not None
    assert "hooks.example.com" in manager.last_delivery_error
    assert "SECRET123" not in manager.last_delivery_error


# ------------------------------------------------------- real HTTP servers

class _FlakyWebhook:
    """First POST: connection dropped with no response. Later POSTs: 200."""

    def __init__(self):
        self.posts = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                outer.posts += 1
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if outer.posts == 1:
                    # Simulate a transport failure: kill the connection
                    # without any HTTP response.
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self._server.server_address[1]}/hook"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()


class _StatusWebhook:
    def __init__(self, status):
        self.posts = 0
        self._status = status
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                outer.posts += 1
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self.send_response(outer._status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self._server.server_address[1]}/hook"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()


def test_post_webhook_retries_once_on_transport_failure():
    with _FlakyWebhook() as hook:
        result = post_webhook(hook.url, {"event": "incident_opened"},
                              timeout=5, allow_private=True)
    assert result.ok is True
    assert result.status_code == 200
    assert result.attempts == 2
    assert hook.posts == 2


def test_post_webhook_does_not_retry_http_error_status():
    with _StatusWebhook(500) as hook:
        result = post_webhook(hook.url, {"event": "x"}, timeout=5,
                               allow_private=True)
    assert result.ok is False
    assert result.status_code == 500
    assert result.attempts == 1  # server answered: re-POSTing could duplicate
    assert hook.posts == 1


def test_post_webhook_connection_refused_reports_attempts():
    result = post_webhook("http://127.0.0.1:1/hook", {"event": "x"},
                          timeout=2, allow_private=True)
    assert result.ok is False
    assert result.attempts == 2
    assert result.error_type in ("URLError", "ConnectionRefusedError")


def test_post_webhook_blocks_private_destination_by_default():
    result = post_webhook("http://127.0.0.1:9/hook", {"event": "x"}, timeout=2)
    assert result.ok is False
    assert result.error_type == "UrlPolicyError"
    assert result.attempts == 0  # refused before any connection


def test_manager_recovers_after_transport_failure():
    """End to end through AlertManager with the real post_webhook: the
    first dispatch drops, the retry (new dispatch, still 'in cooldown'
    under the old code) must succeed."""
    with _FlakyWebhook() as hook:
        manager = AlertManager(webhook_url=hook.url, cooldown_seconds=300,
                               printer=lambda msg: None)
        # default poster is post_webhook with allow_private_webhook=False,
        # so use an explicit poster bound to the real function:
        manager._poster = lambda url, payload: post_webhook(
            url, payload, timeout=5, allow_private=True)
        assert manager.incident_opened(_inc(), now=1000.0) is True
        assert manager.last_delivery is not None
        assert manager.last_delivery.attempts == 2  # recovered by the retry
        assert hook.posts == 2
        # and the confirmed success started the cooldown:
        assert manager.incident_opened(_inc(), now=1001.0) is False
        assert hook.posts == 2
