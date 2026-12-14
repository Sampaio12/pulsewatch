"""SLA / availability reports built from stored check history."""
from __future__ import annotations

import csv
import io
import json
import time
from typing import Optional

from .store import Store

SLA_TARGETS = (99.9, 99.5, 99.0)


def sla_grade(uptime_pct: Optional[float]) -> str:
    if uptime_pct is None:
        return "no-data"
    for threshold in SLA_TARGETS:
        if uptime_pct >= threshold:
            return f">={threshold}%"
    return "<99.0%"


def build_report(store: Store, window_seconds: float = 86400.0, now: Optional[float] = None) -> dict:
    now = now if now is not None else time.time()
    targets = []
    for name in store.all_target_names():
        stats = store.stats(name, window_seconds, now)
        stats["downtime_seconds"] = store.downtime_seconds(name, window_seconds, now)
        stats["sla_grade"] = sla_grade(stats["uptime_pct"])
        stats["open_incident"] = store.current_incident(name) is not None
        targets.append(stats)
    overall_checks = sum(t["checks"] for t in targets)
    overall_ok = sum(t["ok"] for t in targets)
    return {
        "generated_at": now,
        "window_seconds": window_seconds,
        "overall": {
            "targets": len(targets),
            "checks": overall_checks,
            "uptime_pct": round(100.0 * overall_ok / overall_checks, 3) if overall_checks else None,
        },
        "targets": targets,
    }


def report_to_text(report: dict) -> str:
    lines = [
        "PulseWatch SLA report",
        f"Window: {report['window_seconds'] / 3600:.1f}h | Targets: {report['overall']['targets']} | "
        f"Overall uptime: {report['overall']['uptime_pct']}%",
        "-" * 72,
    ]
    for t in report["targets"]:
        status = "INCIDENT" if t["open_incident"] else "ok"
        lines.append(
            f"{t['target']:<28} uptime={t['uptime_pct']}%  avg={t['avg_latency_ms']}ms  "
            f"p95={t['p95_latency_ms']}ms  downtime={t['downtime_seconds']}s  "
            f"sla={t['sla_grade']}  [{status}]"
        )
    return "\n".join(lines)


def report_to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def results_to_csv(store: Store, target_name: str, limit: int = 5000) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["checked_at", "target", "ok", "status_code", "latency_ms", "error", "ssl_days_left"])
    for r in reversed(store.results_for(target_name, limit=limit)):
        writer.writerow([r.checked_at, r.target_name, r.ok, r.status_code, r.latency_ms, r.error, r.ssl_days_left])
    return out.getvalue()
