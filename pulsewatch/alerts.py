"""Alert delivery: console output and generic webhooks, with cooldown.

Cooldown semantics (fixed in v1.1.0, audit item R1): the cooldown clock
for an event starts **only after a confirmed successful delivery**. The
previous implementation recorded the timestamp before attempting the
webhook POST, so a single failed delivery (timeout, HTTP error, refused
connection) silently suppressed every legitimate retry for the whole
cooldown window. Now a failed delivery leaves the event immediately
retryable, while a successful one still suppresses duplicates.

Deliveries report a structured :class:`DeliveryResult` (status code,
error type, attempts) instead of a bare bool, and every failure is
recorded as a structured diagnostic with the webhook URL sanitized —
webhook URLs routinely carry secret tokens in the query string, which
must never reach logs.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional, Union

from .diagnostics import (
    RECOVERY_FAILED, RECOVERY_RECOVERED,
    DiagnosticEvent, DiagnosticsLog, categorize, get_default_log,
    redact_text, sanitize_url,
)
from .models import Incident
from .netguard import UrlPolicyError, build_opener, validate_url

# Transport failures where no HTTP response was received: the request may
# never have reached the receiver, so exactly one retry is safe. HTTP
# error statuses are NOT retried — the server answered, and re-POSTing
# could duplicate the notification.
MAX_TRANSPORT_ATTEMPTS = 2


@dataclass
class DeliveryResult:
    """Outcome of one webhook delivery (possibly several attempts).

    When ``ok`` is True but ``attempts`` > 1, ``error_type``/``error``
    describe the transport failure that a retry recovered from.
    """

    ok: bool
    status_code: Optional[int] = None
    error_type: Optional[str] = None
    error: Optional[str] = None
    attempts: int = 1


def post_webhook(url: str, payload: dict, timeout: float = 10.0, *,
                 allow_private: bool = False) -> DeliveryResult:
    """POST a JSON payload to a webhook URL.

    The destination is validated against the SSRF policy first, and
    redirects are re-validated hop by hop. Returns a DeliveryResult:
    ``ok`` is True only on a confirmed 2xx response.
    """
    try:
        validate_url(url, allow_private=allow_private)
    except UrlPolicyError as exc:
        return DeliveryResult(ok=False, error_type=type(exc).__name__,
                              error=str(exc), attempts=0)
    opener = build_opener(allow_private=allow_private)
    data = json.dumps(payload).encode("utf-8")
    attempts = 0
    last_transport_error: Optional[tuple[str, str]] = None
    while True:
        attempts += 1
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"})
        try:
            with opener.open(req, timeout=timeout) as resp:
                return DeliveryResult(
                    ok=200 <= resp.status < 300, status_code=resp.status,
                    attempts=attempts,
                    error_type=last_transport_error[0] if last_transport_error else None,
                    error=last_transport_error[1] if last_transport_error else None)
        except urllib.error.HTTPError as exc:
            return DeliveryResult(ok=False, status_code=exc.code,
                                  error_type=type(exc).__name__,
                                  error=f"HTTP {exc.code}", attempts=attempts)
        except Exception as exc:  # timeout, connection, DNS, redirect policy...
            last_transport_error = (type(exc).__name__, str(exc))
            if attempts >= MAX_TRANSPORT_ATTEMPTS:
                return DeliveryResult(ok=False, error_type=type(exc).__name__,
                                      error=str(exc), attempts=attempts)
            # no response was received: one retry is safe


PosterResult = Union[bool, DeliveryResult]
Poster = Callable[[str, dict], PosterResult]


def _normalize(result: PosterResult) -> DeliveryResult:
    if isinstance(result, DeliveryResult):
        return result
    if result:
        return DeliveryResult(ok=True)
    return DeliveryResult(ok=False, error_type="DeliveryFailed",
                          error="poster reported failure")


class AlertManager:
    """Sends incident open/resolve alerts, suppressing repeats inside a cooldown.

    The cooldown is consumed only by confirmed successful deliveries —
    see the module docstring (audit item R1).
    """

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        cooldown_seconds: float = 300,
        poster: Optional[Poster] = None,
        printer: Callable[[str], None] = print,
        allow_private_webhook: bool = False,
        diagnostics: Optional[DiagnosticsLog] = None,
    ):
        self.webhook_url = webhook_url
        self.cooldown_seconds = cooldown_seconds
        self.allow_private_webhook = allow_private_webhook
        self._poster: Poster = poster or (
            lambda url, payload: post_webhook(url, payload,
                                              allow_private=allow_private_webhook))
        self._printer = printer
        self._diagnostics = diagnostics or get_default_log()
        self._last_sent: dict[str, float] = {}
        # Human-readable reason for the most recent failed webhook delivery,
        # or None when the last dispatch succeeded / was cooldown-suppressed.
        # Reset at the start of every dispatch so callers never read a stale
        # error from an earlier alert. The webhook URL in the message is
        # sanitized (no query/userinfo) and the text is secret-redacted.
        self.last_delivery_error: Optional[str] = None
        # Structured outcome of the most recent delivery attempt.
        self.last_delivery: Optional[DeliveryResult] = None

    def _in_cooldown(self, key: str, now: float) -> bool:
        last = self._last_sent.get(key)
        return last is not None and now - last < self.cooldown_seconds

    def _dispatch(self, event: str, incident: Incident, now: Optional[float] = None) -> bool:
        now = now if now is not None else time.time()
        self.last_delivery_error = None
        self.last_delivery = None
        key = f"{incident.target_name}:{event}"
        if self._in_cooldown(key, now):
            return False
        payload = {
            "event": event,
            "target": incident.target_name,
            "incident_id": incident.id,
            "started_at": incident.started_at,
            "ended_at": incident.ended_at,
            "failure_count": incident.failure_count,
            "last_error": incident.last_error,
            "source": "pulsewatch",
        }
        label = "🔴 INCIDENT OPEN" if event == "incident_opened" else "🟢 INCIDENT RESOLVED"
        self._printer(f"[pulsewatch] {label}: {incident.target_name} "
                      f"(failures={incident.failure_count}, error={incident.last_error})")
        if not self.webhook_url:
            # Console delivery counts as delivered: start the cooldown.
            self._last_sent[key] = now
            return True
        result = _normalize(self._poster(self.webhook_url, payload))
        self.last_delivery = result
        if result.ok:
            # Cooldown starts ONLY now — after confirmed success (R1).
            self._last_sent[key] = now
            if result.attempts > 1:
                # A retry recovered the delivery: keep the failure on the
                # record, with its real error type and outcome=recovered.
                self._diagnostics.record(DiagnosticEvent(
                    operation="webhook_delivery",
                    resource=sanitize_url(self.webhook_url),
                    error_type=result.error_type or "Error",
                    error_category=categorize(result.error_type or "Error"),
                    message=redact_text(result.error or "transport failure"),
                    attempts=result.attempts,
                    recovery_outcome=RECOVERY_RECOVERED,
                    correlation_id=incident.id))
            return True
        detail = result.error or result.error_type or "unknown error"
        self.last_delivery_error = redact_text(
            f"webhook POST to {sanitize_url(self.webhook_url)} failed "
            f"({result.error_type or 'error'}: {detail}) after "
            f"{result.attempts} attempt(s)")
        self._diagnostics.record_failure(
            operation="webhook_delivery", resource=self.webhook_url,
            error=f"{result.error_type or 'Error'}: {detail}",
            attempts=result.attempts, recovery_outcome=RECOVERY_FAILED,
            correlation_id=incident.id)
        return False

    def incident_opened(self, incident: Incident, now: Optional[float] = None) -> bool:
        return self._dispatch("incident_opened", incident, now)

    def incident_resolved(self, incident: Incident, now: Optional[float] = None) -> bool:
        return self._dispatch("incident_resolved", incident, now)
