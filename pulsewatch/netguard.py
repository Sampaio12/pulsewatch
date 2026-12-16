"""SSRF / redirect safety policy for outbound HTTP and TCP connections.

PulseWatch connects to operator-configured URLs, but a monitored server is
semi-untrusted input: it can answer with redirects into the internal
network, and a public hostname can (re)resolve to a private address (DNS
rebinding). This module is the single policy every outbound connection
goes through:

* scheme must be ``http`` or ``https``; URLs with embedded credentials are
  rejected (they leak into logs and are a classic confusion vector);
* the port, when explicit, must be a valid TCP port;
* the hostname is resolved and **every** resulting address must be a
  public address — loopback, private (RFC 1918), link-local (including the
  cloud metadata address 169.254.169.254), multicast, reserved and
  unspecified addresses are refused — unless the operator explicitly
  opted in with ``allow_private=True`` for that target/webhook (the
  legitimate way to monitor services on your own LAN/localhost);
* redirects are re-validated hop by hop with the same policy and capped.

Residual limitation (documented, accepted): validation resolves DNS at
request time, immediately before connecting, and again on every redirect
hop. A hostile authoritative DNS server could still rebind between the
validation lookup and the connection lookup (a sub-millisecond race).
Fully closing that window requires connection-level IP pinning, which the
stdlib HTTP stack cannot do for HTTPS without giving up certificate
hostname verification.
"""
from __future__ import annotations

import ipaddress
import socket
import urllib.request
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse

ALLOWED_SCHEMES = ("http", "https")
MAX_REDIRECTS = 5

# A resolver maps a hostname to an iterable of IP address strings. It is
# injectable so tests can simulate DNS answers (including rebinding)
# without touching the network.
Resolver = Callable[[str], Iterable[str]]


class UrlPolicyError(ValueError):
    """A URL or redirect destination violates the outbound policy."""


def default_resolver(hostname: str) -> list[str]:
    """Resolve ``hostname`` to its A/AAAA addresses (deduplicated)."""
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def ip_is_forbidden(ip: str) -> bool:
    """True when ``ip`` is loopback/private/link-local/multicast/reserved/
    unspecified — i.e. not a public destination."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable answers are treated as hostile
    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _check_addresses(hostname: str, allow_private: bool, resolver: Resolver) -> list[str]:
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        addresses = [str(literal)]
    else:
        try:
            addresses = list(resolver(hostname))
        except Exception as exc:
            raise UrlPolicyError(f"cannot resolve host {hostname!r}: {exc}") from exc
        if not addresses:
            raise UrlPolicyError(f"cannot resolve host {hostname!r}: no addresses")
    if not allow_private:
        for ip in addresses:
            if ip_is_forbidden(ip):
                raise UrlPolicyError(
                    f"host {hostname!r} resolves to non-public address {ip}; "
                    "refusing to connect (set allow_private to monitor internal targets)"
                )
    return addresses


def validate_url(
    url: str,
    *,
    allow_private: bool = False,
    resolver: Optional[Resolver] = None,
) -> urllib.parse.ParseResult:
    """Validate ``url`` against the outbound policy and return its parsed
    form. Raises :class:`UrlPolicyError` on any violation."""
    resolver = resolver or default_resolver
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise UrlPolicyError(f"invalid URL {url!r}: {exc}") from exc
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise UrlPolicyError(
            f"URL scheme must be http or https, got {parsed.scheme!r} in {url!r}")
    if parsed.username or parsed.password:
        raise UrlPolicyError("URLs with embedded credentials are not allowed")
    hostname = parsed.hostname
    if not hostname:
        raise UrlPolicyError(f"URL has no host: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UrlPolicyError(f"invalid port in URL {url!r}: {exc}") from exc
    if port is not None and not 1 <= port <= 65535:
        raise UrlPolicyError(f"port out of range in URL {url!r}: {port}")
    _check_addresses(hostname, allow_private, resolver)
    return parsed


def validate_tcp_target(
    host: str,
    *,
    allow_private: bool = False,
    resolver: Optional[Resolver] = None,
) -> list[str]:
    """Validate a TCP target host and return its validated addresses.

    Callers connect to one of the returned addresses (connection pinning),
    so the address that was validated is the address that is dialed.
    """
    resolver = resolver or default_resolver
    if not host:
        raise UrlPolicyError("tcp target has no host")
    return _check_addresses(host, allow_private, resolver)


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every hop against the policy.

    urllib's default handler follows redirects to any destination,
    including internal addresses and non-HTTP schemes' edge cases; here a
    forbidden hop raises :class:`UrlPolicyError` instead of being followed.
    """

    max_redirections = MAX_REDIRECTS
    max_repeats = MAX_REDIRECTS

    def __init__(self, *, allow_private: bool = False, resolver: Optional[Resolver] = None):
        super().__init__()
        self.allow_private = allow_private
        self.resolver = resolver

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            validate_url(newurl, allow_private=self.allow_private, resolver=self.resolver)
        except UrlPolicyError as exc:
            raise UrlPolicyError(f"redirect to {newurl!r} refused: {exc}") from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_opener(
    *,
    allow_private: bool = False,
    resolver: Optional[Resolver] = None,
) -> urllib.request.OpenerDirector:
    """An urllib opener whose redirects obey the outbound policy."""
    return urllib.request.build_opener(
        SafeRedirectHandler(allow_private=allow_private, resolver=resolver))
