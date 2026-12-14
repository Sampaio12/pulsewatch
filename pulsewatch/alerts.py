"""Alert delivery: console output and generic webhooks, with cooldown."""
from __future__ import annotations

import json
import time
import urllib.request
from typing import Callable, Optional

from .models import Incident


def post_webhook(url: str, payload: dict, timeout: float = 10.0) -> bool:
    """POST a JSON payload to a webhook URL. Returns True on a 2xx response."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


class AlertManager:
    """Sends incident open/resolve alerts, suppressing repeats inside a cooldown."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        cooldown_seconds: float = 300,
        poster: Callable[[str, dict], bool] = post_webhook,
        printer: Callable[[str], None] = print,
    ):
        self.webhook_url = webhook_url
        self.cooldown_seconds = cooldown_seconds
        self._poster = poster
        self._printer = printer
        self._last_sent: dict[str, float] = {}
        # Human-readable reason for the most recent failed webhook delivery,
        # or None when the last dispatch succeeded / was cooldown-suppressed.
        # Reset at the start of every dispatch so callers never read a stale
        # error from an earlier alert.
        self.last_delivery_error: Optional[str] = None

    def _should_send(self, key: str, now: float) -> bool:
        last = self._last_sent.get(key)
        if last is not None and now - last < self.cooldown_seconds:
            return False
        self._last_sent[key] = now
        return True

    def _dispatch(self, event: str, incident: Incident, now: Optional[float] = None) -> bool:
        now = now if now is not None else time.time()
        self.last_delivery_error = None
        key = f"{incident.target_name}:{event}"
        if not self._should_send(key, now):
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
        if self.webhook_url:
            delivered = self._poster(self.webhook_url, payload)
            if not delivered:
                self.last_delivery_error = (
                    f"webhook POST to {self.webhook_url} did not return a 2xx response"
                )
            return delivered
        return True

    def incident_opened(self, incident: Incident, now: Optional[float] = None) -> bool:
        return self._dispatch("incident_opened", incident, now)

    def incident_resolved(self, incident: Incident, now: Optional[float] = None) -> bool:
        return self._dispatch("incident_resolved", incident, now)
