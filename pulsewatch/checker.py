"""HTTP and TCP checks using only the Python standard library.

Every outbound connection goes through the SSRF policy in
:mod:`pulsewatch.netguard`: the URL is validated (scheme, port, DNS
resolution to public addresses) before connecting, and redirects are
re-validated hop by hop. Targets that intentionally monitor internal
services opt in with ``Target.allow_private``. Failures are recorded as
structured diagnostics (see :mod:`pulsewatch.diagnostics`), correlated by
the check result's id.
"""
from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from .diagnostics import DiagnosticsLog, get_default_log
from .models import CheckResult, Target
from .netguard import Resolver, UrlPolicyError, build_opener, validate_tcp_target, validate_url

USER_AGENT = "PulseWatch/1.0 (+https://github.com/Sampaio12/pulsewatch)"

# Response bodies are read up to this many bytes; `contains_text` is matched
# against that prefix only (documented in the README and docs/USAGE.md).
MAX_BODY_BYTES = 65536


def ssl_days_left(host: str, port: int = 443, timeout: float = 10.0) -> Optional[int]:
    """Return whole days until the TLS certificate expires, or None on failure."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        not_after = cert.get("notAfter")
        if not not_after:
            return None
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (expires - datetime.now(timezone.utc)).days
    except Exception:
        return None


def _tls_days(target: Target) -> Optional[int]:
    """Certificate days left for an HTTPS target (None for plain HTTP).

    Best-effort probe: it runs only after the main request passed the
    netguard policy, but it re-resolves the hostname on its own
    connection, so a DNS change between the two lookups could yield a
    wrong (or missing) value — never a wrong verdict: the probe cannot
    fail or pass the check itself."""
    parsed = urlparse(target.url)
    if parsed.scheme == "https" and parsed.hostname:
        return ssl_days_left(parsed.hostname, parsed.port or 443, target.timeout_seconds)
    return None


def _record_failure(log: DiagnosticsLog, operation: str, resource: str,
                    result: CheckResult, error: BaseException | str) -> None:
    log.record_failure(
        operation=operation, resource=resource, error=error,
        correlation_id=result.id,
    )


def check_http(target: Target, diagnostics: Optional[DiagnosticsLog] = None,
               resolver: Optional[Resolver] = None) -> CheckResult:
    log = diagnostics or get_default_log()
    started = time.perf_counter()
    try:
        validate_url(target.url, allow_private=target.allow_private, resolver=resolver)
    except UrlPolicyError as exc:
        latency = (time.perf_counter() - started) * 1000
        result = CheckResult(
            target_name=target.name, ok=False, latency_ms=round(latency, 2),
            error=f"{type(exc).__name__}: {exc}",
        )
        _record_failure(log, "http_check", target.url, result, exc)
        return result
    opener = build_opener(allow_private=target.allow_private, resolver=resolver)
    try:
        req = urllib.request.Request(target.url, headers={"User-Agent": USER_AGENT, **target.headers})
        with opener.open(req, timeout=target.timeout_seconds) as resp:
            body = resp.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
            status = resp.status
    except urllib.error.HTTPError as exc:  # server answered with an error status
        latency = (time.perf_counter() - started) * 1000
        # The error path gets the same treatment as a normal response: the
        # body is still evaluated against contains_text and, for HTTPS, the
        # certificate days are still collected.
        try:
            body = exc.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return _http_result(target, status=exc.code, body=body, latency=latency,
                            diagnostics=log)
    except Exception as exc:  # DNS, connection, timeout, TLS, redirect policy...
        latency = (time.perf_counter() - started) * 1000
        result = CheckResult(
            target_name=target.name, ok=False, latency_ms=round(latency, 2),
            error=f"{type(exc).__name__}: {exc}",
        )
        _record_failure(log, "http_check", target.url, result, exc)
        return result
    latency = (time.perf_counter() - started) * 1000
    return _http_result(target, status=status, body=body, latency=latency,
                        diagnostics=log)


def _http_result(target: Target, status: int, body: str, latency: float,
                 diagnostics: Optional[DiagnosticsLog] = None) -> CheckResult:
    """Build the result for any HTTP response, success or error status alike."""
    ok = status in target.expected_status
    error = None if ok else f"unexpected HTTP status {status}"
    content_matched: Optional[bool] = None
    if target.contains_text is not None:
        content_matched = target.contains_text in body
        if not content_matched:
            ok = False
            error = f"expected text not found: {target.contains_text!r}"
    result = CheckResult(
        target_name=target.name, ok=ok, status_code=status, latency_ms=round(latency, 2),
        error=error, ssl_days_left=_tls_days(target), content_matched=content_matched,
    )
    if not ok:
        log = diagnostics or get_default_log()
        _record_failure(log, "http_check", target.url, result, error or "check failed")
    return result


def check_tcp(target: Target, diagnostics: Optional[DiagnosticsLog] = None,
              resolver: Optional[Resolver] = None) -> CheckResult:
    log = diagnostics or get_default_log()
    host, _, port_s = target.url.rpartition(":")
    started = time.perf_counter()
    try:
        port = int(port_s)
        # Validate (and resolve) first, then dial a validated address:
        # for TCP the address checked is the address connected to.
        addresses = validate_tcp_target(host, allow_private=target.allow_private,
                                        resolver=resolver)
        with socket.create_connection((addresses[0], port), timeout=target.timeout_seconds):
            pass
    except Exception as exc:
        latency = (time.perf_counter() - started) * 1000
        result = CheckResult(
            target_name=target.name, ok=False, latency_ms=round(latency, 2),
            error=f"{type(exc).__name__}: {exc}",
        )
        _record_failure(log, "tcp_check", target.url, result, exc)
        return result
    latency = (time.perf_counter() - started) * 1000
    return CheckResult(target_name=target.name, ok=True, latency_ms=round(latency, 2))


def run_check(target: Target) -> CheckResult:
    if target.kind == "tcp":
        return check_tcp(target)
    return check_http(target)
