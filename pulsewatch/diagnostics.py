"""Structured diagnostics for PulseWatch failures.

Before this module, every failure was a free-text string: impossible to
tell *what* operation failed, on *which* resource, after *how many*
attempts, or whether a retry recovered it — and raw webhook URLs (which
routinely carry secret tokens in the query string) were printed verbatim
into error messages and stderr warnings.

A :class:`DiagnosticEvent` records, for each failure:

* ``operation`` — what was being done (``http_check``, ``webhook_delivery``,
  ``schema_migration``, ...);
* ``resource`` — the affected target/URL, **sanitized** (userinfo, query
  and fragment stripped, so tokens never reach logs);
* ``error_type`` / ``error_category`` — the exception type and a coarse
  category (``network``, ``http``, ``policy``, ``storage``, ``config``,
  ``unknown``);
* ``timestamp`` — when it happened (epoch + ISO 8601 in dict form);
* ``attempts`` — how many attempts were made;
* ``recovery_outcome`` — ``recovered`` (a retry succeeded), ``failed``,
  ``not_attempted`` or ``not_applicable``;
* ``correlation_id`` — ties the event to the check result / incident that
  produced it.

Events go to a :class:`DiagnosticsLog`: kept in memory (bounded) and,
when a path is configured, appended as JSON Lines. The module-level
:func:`get_default_log` is the shared instance used unless a component is
given its own log.
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

RECOVERY_RECOVERED = "recovered"
RECOVERY_FAILED = "failed"
RECOVERY_NOT_ATTEMPTED = "not_attempted"
RECOVERY_NOT_APPLICABLE = "not_applicable"

_CATEGORY_BY_ERROR_TYPE = {
    "UrlPolicyError": "policy",
    "HTTPError": "http",
    "UnexpectedStatus": "http",
    "URLError": "network",
    "TimeoutError": "network",
    "ConnectionError": "network",
    "ConnectionRefusedError": "network",
    "ConnectionResetError": "network",
    "RemoteDisconnected": "network",
    "gaierror": "network",
    "SSLError": "network",
    "CertificateError": "network",
}

_URL_IN_TEXT = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")
_SECRET_PAIR = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization)\b\s*[:=]\s*[^\s&,;'\"]+")


def categorize(error_type: str) -> str:
    """Coarse category for an error type name."""
    if error_type.startswith("sqlite3.") or error_type in ("MigrationError", "BackupError"):
        return "storage"
    return _CATEGORY_BY_ERROR_TYPE.get(error_type, "unknown")


def sanitize_url(url: str) -> str:
    """``scheme://host[:port]/path`` with userinfo, query and fragment
    removed — safe to log even when the URL carries a secret token."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return "<invalid-url>"
    if not parsed.hostname:
        return "<invalid-url>"
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        port = None
    authority = f"{host}:{port}" if port else host
    return f"{parsed.scheme}://{authority}{parsed.path or '/'}"


def redact_text(text: str) -> str:
    """Strip secrets from free text: URLs are sanitized in place and
    ``token=...`` / ``password: ...`` style pairs are masked."""
    if not text:
        return text
    text = _URL_IN_TEXT.sub(lambda m: sanitize_url(m.group(0)), text)
    return _SECRET_PAIR.sub(lambda m: f"{m.group(1)}=***", text)


@dataclass
class DiagnosticEvent:
    operation: str
    resource: str
    error_type: str
    error_category: str
    message: str
    attempts: int = 1
    recovery_outcome: str = RECOVERY_NOT_ATTEMPTED
    correlation_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        out = asdict(self)
        out["timestamp_iso"] = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.timestamp))
        return out


class DiagnosticsLog:
    """Bounded in-memory event log with optional JSONL persistence."""

    def __init__(self, path: str | Path | None = None, max_events: int = 1000):
        self.path = Path(path) if path is not None else None
        self.max_events = max_events
        self._events: list[DiagnosticEvent] = []
        self._lock = threading.Lock()

    def record(self, event: DiagnosticEvent) -> DiagnosticEvent:
        with self._lock:
            self._events.append(event)
            overflow = len(self._events) - self.max_events
            if overflow > 0:
                del self._events[:overflow]
            if self.path is not None:
                try:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    with self.path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
                except OSError:
                    pass  # diagnostics must never take the monitor down
        return event

    def record_failure(
        self,
        *,
        operation: str,
        resource: str,
        error: BaseException | str,
        attempts: int = 1,
        recovery_outcome: str = RECOVERY_NOT_ATTEMPTED,
        correlation_id: Optional[str] = None,
    ) -> DiagnosticEvent:
        """Build and record an event from an exception or error string.

        The resource and message are sanitized/redacted here, at the single
        choke point, so no caller can accidentally log a secret."""
        if isinstance(error, BaseException):
            error_type = type(error).__name__
            message = str(error)
        else:
            error_type = "Error"
            message = error
        event = DiagnosticEvent(
            operation=operation,
            resource=sanitize_url(resource) if "://" in resource else resource,
            error_type=error_type,
            error_category=categorize(error_type),
            message=redact_text(message),
            attempts=attempts,
            recovery_outcome=recovery_outcome,
            correlation_id=correlation_id or uuid.uuid4().hex,
        )
        return self.record(event)

    def events(self) -> list[DiagnosticEvent]:
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


_default_log = DiagnosticsLog()


def get_default_log() -> DiagnosticsLog:
    return _default_log
