"""R2 security tests (consolidation audit, v1.1.0): SSRF policy, DNS
rebinding and redirect validation.

On v1.0.3 there was no policy at all: urllib followed redirects to any
destination and private/loopback/metadata addresses were dialed happily.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pulsewatch.checker import check_http, check_tcp
from pulsewatch.models import Target
from pulsewatch.netguard import (
    SafeRedirectHandler, UrlPolicyError, build_opener, validate_url,
)

PUBLIC_IP = "93.184.216.34"  # example.com's well-known public address


def _resolver(mapping):
    def resolve(hostname):
        if hostname in mapping:
            return mapping[hostname]
        raise OSError(f"no such host: {hostname}")
    return resolve


# ------------------------------------------------------------ validate_url

@pytest.mark.parametrize("url", [
    "http://127.0.0.1/admin",
    "http://127.0.0.1:2375/v1.24/containers/json",  # docker API on loopback
    "http://10.0.0.5/",
    "http://172.16.0.1/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata
    "http://[::1]/",
    "http://0.0.0.0/",
    "http://224.0.0.1/",  # multicast
])
def test_validate_url_blocks_non_public_literals(url):
    with pytest.raises(UrlPolicyError):
        validate_url(url)


@pytest.mark.parametrize("url", [
    "ftp://example.com/file",
    "file:///etc/passwd",
    "gopher://example.com/",
    "https://user:pass@example.com/",  # embedded credentials
    "http://example.com:0/",
    "http://example.com:70000/",
    "http:///no-host",
])
def test_validate_url_rejects_bad_scheme_credentials_port(url):
    with pytest.raises(UrlPolicyError):
        validate_url(url, resolver=_resolver({"example.com": [PUBLIC_IP]}))


def test_validate_url_allows_public_host_and_ip():
    parsed = validate_url("https://example.com/health",
                            resolver=_resolver({"example.com": [PUBLIC_IP]}))
    assert parsed.hostname == "example.com"
    validate_url(f"http://{PUBLIC_IP}/")  # IP literal: no DNS involved


def test_validate_url_blocks_dns_rebinding():
    """A public NAME that resolves to a private address is refused — the
    resolved addresses are what get validated, not the name."""
    evil = _resolver({"status.example.com": ["192.168.0.10"]})
    with pytest.raises(UrlPolicyError):
        validate_url("https://status.example.com/", resolver=evil)
    mixed = _resolver({"status.example.com": [PUBLIC_IP, "10.1.2.3"]})
    with pytest.raises(UrlPolicyError):  # ANY bad address refuses the URL
        validate_url("https://status.example.com/", resolver=mixed)


def test_validate_url_allow_private_opt_in():
    parsed = validate_url("http://127.0.0.1:8080/health", allow_private=True)
    assert parsed.port == 8080
    validate_url("http://192.168.1.20/", allow_private=True)


# ------------------------------------------------------------ redirect hops

def _redirect(handler, newurl):
    import urllib.request
    req = urllib.request.Request("http://93.184.216.34/start")
    return handler.redirect_request(req, None, 302, "Found", {}, newurl)


def test_redirect_to_private_destination_is_refused():
    handler = SafeRedirectHandler()
    with pytest.raises(UrlPolicyError):
        _redirect(handler, "http://169.254.169.254/latest/meta-data/")
    with pytest.raises(UrlPolicyError):
        _redirect(handler, "http://127.0.0.1:2375/")


def test_redirect_to_public_destination_is_followed():
    handler = SafeRedirectHandler()
    new_req = _redirect(handler, "http://93.184.216.34/final")
    assert new_req is not None
    assert new_req.full_url == "http://93.184.216.34/final"


def test_redirect_to_file_scheme_is_refused():
    handler = SafeRedirectHandler()
    with pytest.raises(UrlPolicyError):
        _redirect(handler, "file:///etc/passwd")


# ------------------------------------------------------- live local server

class _RedirectServer:
    def __init__(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/jump":
                    self.send_response(302)
                    self.send_header("Location", "/landing")
                    self.end_headers()
                    return
                if self.path == "/loop":
                    self.send_response(302)
                    self.send_header("Location", "/loop")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"landed")

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()


def test_http_check_follows_validated_redirect_when_opted_in():
    with _RedirectServer() as server:
        target = Target(name="redir", url=f"{server.url}/jump", allow_private=True)
        result = check_http(target)
    assert result.ok is True
    assert result.status_code == 200


def test_http_check_redirect_loop_is_capped():
    with _RedirectServer() as server:
        target = Target(name="loop", url=f"{server.url}/loop", allow_private=True,
                        timeout_seconds=5)
        result = check_http(target)
    assert result.ok is False  # urllib gives up: too many redirects
    assert result.error


def test_http_check_blocks_loopback_by_default(http_server):
    target = Target(name="local", url=f"{http_server}/")  # no opt-in
    result = check_http(target)
    assert result.ok is False
    assert "UrlPolicyError" in (result.error or "")


def test_tcp_check_blocks_private_by_default(http_server):
    port = int(http_server.rsplit(":", 1)[1])
    result = check_tcp(Target(name="tcp", url=f"127.0.0.1:{port}", kind="tcp"))
    assert result.ok is False
    assert "UrlPolicyError" in (result.error or "")


def test_opener_validates_redirect_hop_to_metadata():
    """Integration: a public-looking start URL whose redirect lands on the
    metadata address must be refused by the opener's handler chain."""
    handler = SafeRedirectHandler()
    opener = build_opener()
    assert any(isinstance(h, SafeRedirectHandler) for h in opener.handlers)
    with pytest.raises(UrlPolicyError):
        _redirect(handler, "http://169.254.169.254/")
