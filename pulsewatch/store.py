"""SQLite storage for check results and incidents."""
from __future__ import annotations

import math
import sqlite3
import time
from pathlib import Path
from typing import Optional

from .models import CheckResult, Incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    id TEXT PRIMARY KEY,
    target_name TEXT NOT NULL,
    ok INTEGER NOT NULL,
    status_code INTEGER,
    latency_ms REAL,
    error TEXT,
    checked_at REAL NOT NULL,
    ssl_days_left INTEGER,
    content_matched INTEGER
);
CREATE INDEX IF NOT EXISTS idx_results_target_time ON results(target_name, checked_at);
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    target_name TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    failure_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_target ON incidents(target_name, started_at);
"""


def percentile(values: list[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    rank = math.ceil(pct / 100 * len(ordered))
    return ordered[max(0, min(rank, len(ordered)) - 1)]


class Store:
    def __init__(self, path: str | Path = "pulsewatch.db"):
        self.path = str(path)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- results ---------------------------------------------------------
    def add_result(self, result: CheckResult) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO results VALUES (?,?,?,?,?,?,?,?,?)",
            (result.id, result.target_name, int(result.ok), result.status_code,
             result.latency_ms, result.error, result.checked_at, result.ssl_days_left,
             None if result.content_matched is None else int(result.content_matched)),
        )
        self.conn.commit()

    def results_for(self, target_name: str, since: Optional[float] = None, limit: int = 1000) -> list[CheckResult]:
        query = "SELECT * FROM results WHERE target_name = ?"
        params: list = [target_name]
        if since is not None:
            query += " AND checked_at >= ?"
            params.append(since)
        query += " ORDER BY checked_at DESC LIMIT ?"
        params.append(limit)
        rows = self.conn.execute(query, params).fetchall()
        return [self._row_to_result(r) for r in rows]

    def all_target_names(self) -> list[str]:
        rows = self.conn.execute("SELECT DISTINCT target_name FROM results ORDER BY target_name").fetchall()
        return [r[0] for r in rows]

    @staticmethod
    def _row_to_result(row: sqlite3.Row) -> CheckResult:
        return CheckResult(
            id=row["id"], target_name=row["target_name"], ok=bool(row["ok"]),
            status_code=row["status_code"], latency_ms=row["latency_ms"], error=row["error"],
            checked_at=row["checked_at"], ssl_days_left=row["ssl_days_left"],
            content_matched=None if row["content_matched"] is None else bool(row["content_matched"]),
        )

    # -- stats -----------------------------------------------------------
    def stats(self, target_name: str, window_seconds: float = 86400.0, now: Optional[float] = None) -> dict:
        now = now if now is not None else time.time()
        since = now - window_seconds
        rows = self.conn.execute(
            "SELECT ok, latency_ms FROM results WHERE target_name = ? AND checked_at >= ?",
            (target_name, since),
        ).fetchall()
        total = len(rows)
        ok_count = sum(1 for r in rows if r["ok"])
        latencies = [r["latency_ms"] for r in rows if r["latency_ms"] is not None]
        return {
            "target": target_name,
            "window_seconds": window_seconds,
            "checks": total,
            "ok": ok_count,
            "failed": total - ok_count,
            "uptime_pct": round(100.0 * ok_count / total, 3) if total else None,
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
            "p50_latency_ms": percentile(latencies, 50),
            "p95_latency_ms": percentile(latencies, 95),
            "p99_latency_ms": percentile(latencies, 99),
            "max_latency_ms": max(latencies) if latencies else None,
        }

    def failure_streak(self, target_name: str) -> tuple[int, Optional[float]]:
        """Current run of consecutive failures for a target, from stored results.

        Returns ``(count, first_failure_at)`` where ``first_failure_at`` is the
        ``checked_at`` of the oldest failure in the current streak (``None``
        when the streak is empty). Deriving the streak from persisted results
        — instead of keeping it in process memory — makes the incident
        lifecycle work across separate ``check`` invocations (cron/CI) and
        across ``watch`` restarts.
        """
        rows = self.conn.execute(
            "SELECT ok, checked_at FROM results WHERE target_name = ? ORDER BY rowid DESC",
            (target_name,),
        )
        count = 0
        first_at: Optional[float] = None
        for ok, checked_at in rows:
            if ok:
                break
            count += 1
            first_at = checked_at
        return count, first_at

    def prune(self, older_than_seconds: float, now: Optional[float] = None) -> int:
        now = now if now is not None else time.time()
        cur = self.conn.execute("DELETE FROM results WHERE checked_at < ?", (now - older_than_seconds,))
        self.conn.commit()
        return cur.rowcount

    # -- incidents -------------------------------------------------------
    def open_incident(self, incident: Incident) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?)",
            (incident.id, incident.target_name, incident.started_at, incident.ended_at,
             incident.failure_count, incident.last_error),
        )
        self.conn.commit()

    def update_incident(self, incident: Incident) -> None:
        self.conn.execute(
            "UPDATE incidents SET ended_at = ?, failure_count = ?, last_error = ? WHERE id = ?",
            (incident.ended_at, incident.failure_count, incident.last_error, incident.id),
        )
        self.conn.commit()

    def current_incident(self, target_name: str) -> Optional[Incident]:
        row = self.conn.execute(
            "SELECT * FROM incidents WHERE target_name = ? AND ended_at IS NULL ORDER BY started_at DESC LIMIT 1",
            (target_name,),
        ).fetchone()
        return self._row_to_incident(row) if row else None

    def incidents_for(self, target_name: Optional[str] = None, limit: int = 100) -> list[Incident]:
        if target_name:
            rows = self.conn.execute(
                "SELECT * FROM incidents WHERE target_name = ? ORDER BY started_at DESC LIMIT ?",
                (target_name, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM incidents ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> Incident:
        return Incident(
            id=row["id"], target_name=row["target_name"], started_at=row["started_at"],
            ended_at=row["ended_at"], failure_count=row["failure_count"], last_error=row["last_error"],
        )

    def downtime_seconds(self, target_name: str, window_seconds: float = 86400.0, now: Optional[float] = None) -> float:
        now = now if now is not None else time.time()
        since = now - window_seconds
        total = 0.0
        for inc in self.incidents_for(target_name, limit=10000):
            start = max(inc.started_at, since)
            end = inc.ended_at if inc.ended_at is not None else now
            end = min(end, now)
            if end > start:
                total += end - start
        return round(total, 2)
