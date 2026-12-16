# Architecture

PulseWatch is a small, layered, standard-library-only Python package.

## Layers

1. **Models** (`models.py`) — plain dataclasses (`Target`, `CheckResult`, `Incident`) with validation on `Target`. No I/O.
2. **Config** (`config.py`) — JSON file load/save and target add/remove with duplicate and validation checks. Raises `ConfigError` with human-readable messages.
3. **Checker** (`checker.py`) — performs one check:
   - HTTP via `urllib.request`, treating `HTTPError` as an answered check (so expected error statuses can count as "up").
   - TCP via `socket.create_connection` to an address validated by the netguard policy.
   - TLS expiry via `ssl` + `getpeercert()`, best-effort (never fails a check by itself).
   - Every connection is preceded by **Netguard** (`netguard.py`): scheme/port validation, DNS resolution checked against non-public ranges (SSRF/rebinding), and a redirect handler that re-validates each hop. Internal targets opt in per target with `allow_private`.
   - Failures are recorded as structured events by **Diagnostics** (`diagnostics.py`): operation, sanitized resource, error type/category, attempts, recovery outcome, correlation id (the check result id).
4. **Store** (`store.py`) — SQLite persistence for results and incidents; computes uptime, latency percentiles (nearest-rank) and downtime windows. Also owns backup/restore: online-backup-API copies, integrity + schema (tables and columns) validation before any write, stale sidecar removal and atomic replacement, so a corrupt or foreign backup never touches live data. The schema is versioned (`schema_migrations`): pending migrations run in a single transaction on open, a verified `*.pre-migration-*.bak` snapshot is written before altering a pre-existing database, and legacy databases are upgraded in place.
5. **Scheduler** (`scheduler.py`) — the `Monitor` class. Tracks per-target due times; the consecutive-failure streak is derived from the results persisted in SQLite (`Store.failure_streak`), never from process memory, so incidents open correctly across separate `check` invocations and `watch` restarts. Opens an incident when the streak reaches the target's `failure_threshold` (with `started_at` set to the first failure of the streak), closes it on the first success, and notifies the `AlertManager`. Failed webhook deliveries are logged to stderr.
6. **Alerts** (`alerts.py`) — console + generic JSON webhook delivery with a per target/event cooldown map. The cooldown starts only after a confirmed 2xx delivery (a failed POST never suppresses the retry); deliveries return a structured `DeliveryResult` and transport failures without a response are retried exactly once.
7. **Presentation** (`report.py`, `dashboard.py`, `cli.py`) — SLA reports (text/JSON), CSV export, a static HTML dashboard, and the argparse CLI.

## Design decisions

- **Zero dependencies.** Everything uses the standard library, so the tool runs anywhere Python 3.11+ runs and is trivial to audit — a deliberate choice for a monitoring tool that may run on production-adjacent machines.
- **Incidents need consecutive failures.** A threshold (default 3) prevents single network blips from paging anyone, while still measuring downtime from the incident start.
- **Injectable checker/clock/poster.** `Monitor`, `Store` and `AlertManager` accept function parameters for checking, time and webhook delivery, which is what makes the whole lifecycle testable offline.
- **SQLite, one file.** History survives restarts and needs no server; `pulsewatch backup`/`restore` make the copy consistent and the recovery validated instead of a raw file copy.

## Data model

- `results`: one row per check (`ok`, `status_code`, `latency_ms`, `error`, `ssl_days_left`, `content_matched`, `checked_at`).
- `incidents`: one row per incident (`started_at`, `ended_at` NULL while open, `failure_count`, `last_error`).
