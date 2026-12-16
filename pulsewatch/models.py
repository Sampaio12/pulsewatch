"""Core data models for PulseWatch."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


def _now() -> float:
    return time.time()


def _uid(prefix: str = "chk") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


@dataclass
class Target:
    """A monitored endpoint (HTTP URL or host:port for TCP)."""

    name: str
    url: str
    kind: str = "http"  # http | tcp
    interval_seconds: int = 60
    timeout_seconds: float = 10.0
    expected_status: list[int] = field(default_factory=lambda: [200])
    contains_text: Optional[str] = None
    headers: dict[str, str] = field(default_factory=dict)
    failure_threshold: int = 3  # consecutive failures before an incident opens
    enabled: bool = True
    tags: list[str] = field(default_factory=list)
    # Explicit operator opt-in: allow this target to resolve to private /
    # loopback / link-local addresses. Default False — the SSRF policy in
    # pulsewatch.netguard refuses non-public destinations and redirects
    # that lead to them.
    allow_private: bool = False

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.name or not self.name.strip():
            errors.append("name must not be empty")
        if self.kind not in ("http", "tcp"):
            errors.append(f"kind must be 'http' or 'tcp', got {self.kind!r}")
        if self.kind == "http" and not self.url.startswith(("http://", "https://")):
            errors.append("http targets need a url starting with http:// or https://")
        if self.kind == "tcp":
            host, sep, port_s = self.url.rpartition(":")
            if not sep or not host:
                errors.append("tcp targets need host:port, e.g. example.com:443")
            else:
                try:
                    port = int(port_s)
                    if not 1 <= port <= 65535:
                        raise ValueError
                except ValueError:
                    errors.append(
                        f"tcp port must be a number between 1 and 65535, got {port_s!r}"
                    )
        if self.interval_seconds < 5:
            errors.append("interval_seconds must be >= 5")
        if self.timeout_seconds <= 0:
            errors.append("timeout_seconds must be > 0")
        if self.failure_threshold < 1:
            errors.append("failure_threshold must be >= 1")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Target":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class CheckResult:
    """Outcome of a single check against a target."""

    target_name: str
    ok: bool
    status_code: Optional[int] = None
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    checked_at: float = field(default_factory=_now)
    id: str = field(default_factory=lambda: _uid("chk"))
    ssl_days_left: Optional[int] = None
    content_matched: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CheckResult":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Incident:
    """A period of consecutive failures for a target."""

    target_name: str
    started_at: float = field(default_factory=_now)
    ended_at: Optional[float] = None
    failure_count: int = 0
    last_error: Optional[str] = None
    id: str = field(default_factory=lambda: _uid("inc"))

    @property
    def is_open(self) -> bool:
        return self.ended_at is None

    @property
    def duration_seconds(self) -> float:
        end = self.ended_at if self.ended_at is not None else _now()
        return max(0.0, end - self.started_at)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Incident":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
