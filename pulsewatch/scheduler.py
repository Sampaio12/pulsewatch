"""Monitoring loop: schedules checks and manages the incident lifecycle."""
from __future__ import annotations

import sys
import time
from typing import Callable, Optional

from .alerts import AlertManager
from .checker import run_check
from .models import CheckResult, Incident, Target
from .store import Store


class Monitor:
    """Runs checks for due targets and opens/closes incidents by failure threshold.

    The consecutive-failure streak is derived from the results persisted in
    the store (see :meth:`Store.failure_streak`), never from process memory,
    so incidents open correctly across separate ``check`` invocations
    (cron/CI) and across ``watch`` restarts.
    """

    def __init__(
        self,
        targets: list[Target],
        store: Store,
        alerts: Optional[AlertManager] = None,
        checker: Callable[[Target], CheckResult] = run_check,
        clock: Callable[[], float] = time.time,
        retention_days: Optional[float] = None,
    ):
        self.targets = {t.name: t for t in targets}
        self.store = store
        self.alerts = alerts or AlertManager()
        self._checker = checker
        self._clock = clock
        self._last_run: dict[str, float] = {}
        self.retention_days = retention_days

    def due_targets(self, now: Optional[float] = None) -> list[Target]:
        now = now if now is not None else self._clock()
        due = []
        for target in self.targets.values():
            if not target.enabled:
                continue
            last = self._last_run.get(target.name)
            if last is None or now - last >= target.interval_seconds:
                due.append(target)
        return due

    def check_one(self, target: Target, now: Optional[float] = None) -> CheckResult:
        now = now if now is not None else self._clock()
        result = self._checker(target)
        self.store.add_result(result)
        self._last_run[target.name] = now
        self._update_incident_state(target, result, now)
        return result

    def _notify(self, event: str, incident: Incident, now: float) -> bool:
        """Dispatch an alert; a failed webhook delivery is logged, never silent."""
        send = (self.alerts.incident_opened if event == "incident_opened"
                else self.alerts.incident_resolved)
        delivered = send(incident, now)
        error = getattr(self.alerts, "last_delivery_error", None)
        if error:
            print(f"[pulsewatch] WARNING: alert delivery failed ({event} for "
                  f"{incident.target_name}): {error}", file=sys.stderr)
        return delivered

    def _update_incident_state(self, target: Target, result: CheckResult, now: float) -> None:
        current = self.store.current_incident(target.name)
        if result.ok:
            if current is not None:
                current.ended_at = now
                self.store.update_incident(current)
                self._notify("incident_resolved", current, now)
            return
        failures, first_failure_at = self.store.failure_streak(target.name)
        if current is not None:
            current.failure_count = failures
            current.last_error = result.error
            self.store.update_incident(current)
        elif failures >= target.failure_threshold:
            incident = Incident(
                target_name=target.name,
                # Downtime is measured from the FIRST failure of the streak,
                # not from the failure that crossed the threshold.
                started_at=first_failure_at if first_failure_at is not None else result.checked_at,
                failure_count=failures, last_error=result.error,
            )
            self.store.open_incident(incident)
            self._notify("incident_opened", incident, now)

    def run_once(self, now: Optional[float] = None) -> list[CheckResult]:
        now = now if now is not None else self._clock()
        results = [self.check_one(t, now) for t in self.due_targets(now)]
        if self.retention_days is not None:
            self.store.prune(self.retention_days * 86400.0, now=now)
        return results

    def run_forever(self, tick_seconds: float = 1.0, max_ticks: Optional[int] = None) -> None:
        ticks = 0
        while max_ticks is None or ticks < max_ticks:
            self.run_once()
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                break
            time.sleep(tick_seconds)
