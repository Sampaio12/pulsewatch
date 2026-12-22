# Changelog

All notable changes to PulseWatch are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/).

## [1.1.0-dev] - unreleased (branch fix/pulsewatch-r1-r4)

Consolidation audit R1–R4 (VOID ENGINEERING STANDARD). Behaviour changes
are listed first; all 59 pre-existing tests keep passing (110 total).

### Fixed

- **R1 — the alert cooldown is no longer consumed by a failed delivery.**
  `AlertManager` recorded the cooldown timestamp *before* attempting the
  webhook POST, so one failed delivery (timeout, HTTP error, refused
  connection) suppressed every legitimate retry for the whole cooldown
  window. The cooldown now starts only after a confirmed 2xx delivery;
  failures leave the event immediately retryable and successes still
  suppress duplicates.

### Added

- **R2 — SSRF / redirect policy (`pulsewatch/netguard.py`).** Every
  outbound connection (checks, webhook POSTs, each redirect hop) is
  validated: http/https only, no credentials in URLs, valid ports, and
  the hostname must resolve exclusively to public addresses — loopback,
  RFC 1918, link-local (incl. cloud metadata 169.254.169.254), multicast,
  reserved and unspecified destinations are refused, including when a
  public name resolves to them (DNS rebinding) or a redirect leads to
  them (max 5 hops). TCP targets dial a validated address. Monitoring
  internal services remains possible via the explicit per-target opt-in
  `allow_private` (CLI: `add --allow-private`) and `webhook_allow_private`
  for the webhook. Residual DNS-rebinding race documented in the module
  and the README.
- **R3 — structured diagnostics (`pulsewatch/diagnostics.py`).** Every
  check, delivery and migration failure records a `DiagnosticEvent`:
  operation, sanitized resource, error type and category, timestamp,
  attempts, recovery outcome and a correlation id tied to the check
  result / incident. Webhook URLs are logged with userinfo, query and
  fragment stripped and secret-looking pairs redacted, so tokens never
  reach logs. Optional JSONL persistence via `DiagnosticsLog(path=...)`.
- **R4 — SQLite schema versioning.** New `schema_migrations` history
  table and `PRAGMA user_version`; migrations are idempotent and applied
  in a single transaction (rollback leaves the database untouched). A
  verified `*.pre-migration-<ts>.bak` snapshot is written before altering
  a pre-existing database. Legacy databases (including pre-1.0 shapes
  missing `ssl_days_left`/`content_matched`) are upgraded in place with
  data preserved. `Store.schema_version()` / `Store.migration_history()`
  expose the state.

### Changed

- `post_webhook` now returns a `DeliveryResult` (ok, status_code,
  error_type, error, attempts) instead of a bare bool, and retries
  exactly once on transport failures where no response was received
  (HTTP error statuses are never retried — a re-POST could duplicate the
  notification). Custom `poster` callables returning bool keep working.
- Test fixtures that monitor loopback servers now pass
  `allow_private=True` explicitly; no existing assertion was changed.

## [1.0.3] - 2026-12-14

Closes the one limitation declared at the v1.0.2 ELITE approval: the
backup/restore procedure (criterion 10) was only a one-line tip.

### Added

- **`pulsewatch backup FILE` / `pulsewatch restore FILE`** — consistent
  backups via SQLite's online backup API (safe while `watch` runs);
  restore validates integrity (`PRAGMA integrity_check`) and the
  PulseWatch schema before writing, then replaces the database atomically,
  so a corrupt backup leaves live data untouched. Both refuse to
  overwrite without `--force` and work with `--db` alone when the config
  file was lost too. Full procedure in `docs/USAGE.md`.
- 11 backup/restore tests (round-trip preserving results and open
  incidents, overwrite guards, corrupt- and foreign-schema backup
  rejection with the destination untouched, paths containing `?`,
  stale WAL sidecar removal, missing/same-path rejection, CLI with
  `--db` only) — suite grew from 48 to 59 tests, all passing. The
  first implementation was rejected by an independent audit for
  validating table names but not columns and for building SQLite
  URIs without escaping; both are fixed and regression-tested.

## [1.0.2] - 2026-12-14

Fix for the residual defect found by the independent VOID ELITE re-audit
of v1.0.1.

### Fixed

- **R1 — Webhook alerts now fire in `check` mode, not only in `watch`.**
  `cmd_check` built its `Monitor` without the `AlertManager` from the
  config, so in the cron/CI `check` mode an incident opened and printed to
  the console, but the configured webhook never received the POST (and a
  failed delivery could never be logged there either). Both commands now
  build the alert manager through one shared helper (`_alerts_for`), so
  the wiring cannot drift apart again.

### Added

- Regression tests covering the CLI → Monitor webhook wiring in `check`
  mode end to end: a real local webhook receiver, a dead target and two
  `check` invocations (in-process and as separate processes) with
  `failure_threshold=2` — the `incident_opened` POST must arrive exactly
  when the incident opens. Both tests fail on v1.0.1 and pass here
  (suite grew from 46 to 48 tests, all passing).

## [1.0.1] - 2026-12-14

Fixes from the independent VOID ELITE technical audit of v1.0.0.

### Fixed

- **Incidents now open in repeated `check` mode (cron/CI) and survive `watch`
  restarts.** The consecutive-failure streak was kept in process memory, so
  separate `check` invocations never reached the threshold and alerts never
  fired. The streak is now derived from the results persisted in SQLite
  (`Store.failure_streak`).
- **Downtime is measured from the first failure of an incident**, as the
  README always stated. Previously the incident's `started_at` was the
  failure that crossed the threshold, under-reporting downtime by up to
  (threshold − 1) × interval per incident.
- **HTTP error responses now honour `contains_text` and record TLS days.**
  The `HTTPError` path returned early, skipping body text matching and
  `ssl_days_left` collection for HTTPS targets.
- **Failed webhook deliveries are no longer silent.** `AlertManager` records
  `last_delivery_error` and `Monitor` logs a warning to stderr when an alert
  could not be delivered.
- **TCP target validation checks the port**: it must be numeric and within
  1–65535, rejected at configuration time instead of failing at check time.

### Added

- `pulsewatch prune --days N` CLI command to delete stored results older
  than N days (incidents are kept), plus automatic pruning in `watch` and
  `check` when `retention_days` is set in the config.
- `CHANGELOG.md` (this file) and a `dev` extra / `requirements-dev.txt`
  declaring pytest as a development-only dependency.
- Real demo screenshot in the README (`docs/demo-output.png`).
- Tests for the multi-process incident scenario, downtime semantics, HTTP
  error-path text matching, TCP port validation, webhook failure logging and
  pruning (suite grew from 34 to 46 tests, all passing).

### Documentation

- "Zero dependencies" is now stated precisely as **zero runtime
  dependencies**; the Development section installs pytest via the `dev`
  extra.
- The 64 KB response-body read limit for `contains_text` matching is now
  documented.

## [1.0.0] - 2026-12-14

### Added

- Initial release: HTTP/TCP checks with latency and TLS-days visibility,
  SQLite history, incident lifecycle with per-target failure thresholds,
  webhook + console alerts with cooldown, SLA reports (text/JSON), static
  HTML dashboard, CSV export, full CLI
  (`init/add/remove/list/check/watch/report/dashboard/export/incidents`).
