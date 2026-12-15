import socket

from pulsewatch.checker import check_tcp, run_check
from pulsewatch.models import Target


def test_http_ok(http_server):
    result = run_check(Target(name="local", url=f"{http_server}/", allow_private=True))
    assert result.ok is True
    assert result.status_code == 200
    assert result.latency_ms is not None and result.latency_ms >= 0


def test_http_contains_text(http_server):
    ok = run_check(Target(name="local", url=f"{http_server}/", contains_text="pulsewatch", allow_private=True))
    assert ok.ok is True and ok.content_matched is True
    bad = run_check(Target(name="local", url=f"{http_server}/", contains_text="missing-text", allow_private=True))
    assert bad.ok is False and bad.content_matched is False


def test_http_unexpected_status(http_server):
    result = run_check(Target(name="local", url=f"{http_server}/fail", allow_private=True))
    assert result.ok is False
    assert result.status_code == 500


def test_http_expected_error_status(http_server):
    result = run_check(Target(name="local", url=f"{http_server}/fail", expected_status=[500], allow_private=True))
    assert result.ok is True


def test_http_unreachable():
    result = run_check(Target(name="down", url="http://127.0.0.1:1/", timeout_seconds=2, allow_private=True))
    assert result.ok is False
    assert result.error


def test_tcp_open_and_closed(http_server):
    port = int(http_server.rsplit(":", 1)[1])
    assert check_tcp(Target(name="tcp", url=f"127.0.0.1:{port}", kind="tcp", allow_private=True)).ok is True
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    result = check_tcp(Target(name="tcp", url=f"127.0.0.1:{closed_port}", kind="tcp", timeout_seconds=2, allow_private=True))
    assert result.ok is False



def test_http_error_status_contains_text_matched(http_server):
    """D7: the HTTPError path must evaluate contains_text against the error
    body (the /fail endpoint answers 500 with body 'boom')."""
    result = run_check(Target(name="local", url=f"{http_server}/fail",
                              expected_status=[500], contains_text="boom", allow_private=True))
    assert result.ok is True
    assert result.content_matched is True
    assert result.status_code == 500


def test_http_error_status_contains_text_missing(http_server):
    """D7: text missing from an error body fails the check even when the
    status itself was expected."""
    result = run_check(Target(name="local", url=f"{http_server}/fail",
                              expected_status=[500], contains_text="all-good", allow_private=True))
    assert result.ok is False
    assert result.content_matched is False
    assert "expected text not found" in (result.error or "")
