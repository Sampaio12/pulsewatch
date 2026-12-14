"""Static HTML dashboard generation (no server, no dependencies)."""
from __future__ import annotations

import html
import time
from datetime import datetime, timezone

from .report import build_report
from .store import Store


def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render_dashboard(store: Store, window_seconds: float = 86400.0, now: float | None = None) -> str:
    now = now if now is not None else time.time()
    report = build_report(store, window_seconds, now)
    rows = []
    for t in report["targets"]:
        badge = "#dc2626" if t["open_incident"] else "#16a34a"
        label = "INCIDENT" if t["open_incident"] else "UP"
        rows.append(
            "<tr>"
            f"<td>{html.escape(t['target'])}</td>"
            f"<td><span style='color:{badge};font-weight:700'>{label}</span></td>"
            f"<td>{t['uptime_pct']}%</td><td>{t['checks']}</td>"
            f"<td>{t['avg_latency_ms']} ms</td><td>{t['p95_latency_ms']} ms</td>"
            f"<td>{t['downtime_seconds']} s</td><td>{html.escape(t['sla_grade'])}</td>"
            "</tr>"
        )
    incidents = []
    for inc in store.incidents_for(limit=20):
        state = "open" if inc.is_open else "resolved"
        incidents.append(
            "<tr>"
            f"<td>{html.escape(inc.target_name)}</td><td>{state}</td>"
            f"<td>{_fmt_ts(inc.started_at)}</td><td>{inc.failure_count}</td>"
            f"<td>{html.escape(inc.last_error or '')}</td>"
            "</tr>"
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PulseWatch Dashboard</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#0f172a;color:#e2e8f0}}
table{{border-collapse:collapse;width:100%;margin-bottom:2rem}}
th,td{{border:1px solid #334155;padding:.5rem .75rem;text-align:left}}
th{{background:#1e293b}} h1{{font-size:1.4rem}} .muted{{color:#94a3b8}}
</style></head><body>
<h1>PulseWatch — uptime dashboard</h1>
<p class="muted">Generated {_fmt_ts(now)} · window {window_seconds / 3600:.0f}h · overall uptime {report['overall']['uptime_pct']}%</p>
<h2>Targets</h2>
<table><tr><th>Target</th><th>Status</th><th>Uptime</th><th>Checks</th><th>Avg latency</th><th>p95</th><th>Downtime</th><th>SLA</th></tr>
{''.join(rows) or '<tr><td colspan="8">No data yet — run some checks first.</td></tr>'}
</table>
<h2>Recent incidents</h2>
<table><tr><th>Target</th><th>State</th><th>Started</th><th>Failures</th><th>Last error</th></tr>
{''.join(incidents) or '<tr><td colspan="5">No incidents recorded.</td></tr>'}
</table>
</body></html>
"""
