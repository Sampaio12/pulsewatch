# PulseWatch

**Uptime & latency monitoring for APIs and websites — in pure Python, with zero runtime dependencies.**

PulseWatch checks your HTTP endpoints and TCP services on a schedule, stores every result in SQLite, opens incidents after consecutive failures, sends webhook alerts, and produces SLA reports and a static HTML dashboard. No cloud account, no agent, no `pip install` of third-party packages — the standard library does everything.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen)
![Tests](https://img.shields.io/badge/tests-59%20passing-brightgreen)

[Versão em português](README-pt.md)

![PulseWatch in action: the demo opens and resolves an incident, then the CLI shows an open incident and its SLA report](docs/demo-output.png)

*Real output, captured from `python examples/demo.py` and the `pulsewatch` CLI — no mockups.*

## Why it exists

Most uptime tools are either a SaaS subscription or a heavy stack (Prometheus + Grafana + Alertmanager) that is overkill for a small team, a homelab, or a client project. PulseWatch is the middle ground: one small, auditable codebase you can run on any machine with Python 3.11+, point at a JSON file of targets, and get real incident history and SLA numbers — the same numbers you would put in a status report to a client.

## Features

- **HTTP checks** — status code validation, response-body text matching, custom headers, latency in milliseconds
- **TCP checks** — host:port reachability for databases, DNS, mail and custom services
- **TLS visibility** — days left before the HTTPS certificate expires, recorded on every check
- **Incident lifecycle** — an incident opens only after *N* consecutive failures (per-target threshold) and closes automatically on recovery; flapping never spams you
- **Webhook alerts** — generic JSON webhook (Slack/Discord/ntfy/your own endpoint) with a configurable cooldown, plus console alerts
- **SLA reports** — uptime %, average / p50 / p95 / p99 latency, downtime seconds and an SLA grade (≥99.9 / ≥99.5 / ≥99.0) for 1h, 24h, 7d and 30d windows, as text or JSON
- **Static HTML dashboard** — a self-contained status page you can host anywhere or e-mail to a client
- **CSV export** — full check history per target for spreadsheets and audits
- **Backup & restore** — `pulsewatch backup FILE` writes a consistent copy (safe while `watch` runs); `pulsewatch restore FILE` validates integrity and schema before atomically replacing the database, so a corrupt backup never touches live data
- **SQLite storage** — one file; old results are pruned with `pulsewatch prune --days N`, or automatically when `retention_days` is set in the config
- **Zero runtime dependencies** — `urllib`, `socket`, `ssl` and `sqlite3` from the standard library only

## Quick start

```bash
git clone https://github.com/Sampaio12/pulsewatch.git
cd pulsewatch
pip install -e .

pulsewatch init                       # creates pulsewatch.json
pulsewatch add my-api https://api.example.com/health --interval 60
pulsewatch add postgres db.example.com:5432 --kind tcp
pulsewatch list
pulsewatch check                      # one round of checks, exit code 2 if anything is down
pulsewatch watch                      # monitor continuously
pulsewatch report --window 24h        # SLA report
pulsewatch dashboard --output dashboard.html
pulsewatch incidents
pulsewatch export my-api --output my-api.csv
pulsewatch prune --days 30            # delete results older than 30 days (incidents are kept)
pulsewatch backup pulsewatch-backup.db
pulsewatch restore pulsewatch-backup.db --force   # stop watch first
```

No installation is needed either — everything also runs as `python -m pulsewatch ...` from the repo root.

## Configuration

Targets live in a plain JSON file (see [`examples/pulsewatch.json`](examples/pulsewatch.json)):

```json
{
  "database": "pulsewatch.db",
  "webhook_url": "https://hooks.example.com/notify",
  "alert_cooldown_seconds": 300,
  "targets": [
    {
      "name": "example-site",
      "url": "https://example.com",
      "kind": "http",
      "interval_seconds": 60,
      "timeout_seconds": 10.0,
      "expected_status": [200],
      "contains_text": "Example Domain",
      "failure_threshold": 3,
      "enabled": true,
      "tags": ["web"]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `expected_status` | HTTP status codes that count as "up" (e.g. `[200, 204]`) |
| `contains_text` | response body must contain this text, otherwise the check fails (matched against the first 64 KB of the body; also evaluated on error-status responses) |
| `failure_threshold` | consecutive failures required before an incident (and alert) opens — the streak is persisted in SQLite, so it works across separate `check` runs (cron/CI) and `watch` restarts |
| `alert_cooldown_seconds` | minimum gap between repeated alerts for the same target/event — the clock starts only after a **confirmed successful** delivery, so a failed webhook POST never suppresses the retry |
| `allow_private` | (target field, default `false`) explicit opt-in allowing that target to resolve to private/loopback/link-local addresses — for monitoring your own internal services; see *Outbound connection policy* below |
| `webhook_allow_private` | same opt-in for the webhook destination (default `false`) |
| `retention_days` | when set, results older than this are pruned automatically on `check`/`watch` runs (incidents are kept) |

## Outbound connection policy (SSRF protection)

A monitored server is semi-untrusted: it can redirect into your internal
network, and a public hostname can resolve to a private address. Every
outbound connection PulseWatch makes — target checks, webhook POSTs and
every redirect hop — is validated first (`pulsewatch/netguard.py`):

- scheme must be `http`/`https`; URLs with embedded credentials are refused;
- the hostname is resolved and **all** resulting addresses must be public —
  loopback, RFC 1918, link-local (including the cloud metadata address
  `169.254.169.254`), multicast, reserved and unspecified addresses are
  refused, for the initial URL and for each redirect (max 5 hops);
- TCP targets dial one of the validated addresses directly.

Monitoring `localhost` or LAN services still works — opt in explicitly
per target (`"allow_private": true`, or `pulsewatch add … --allow-private`)
or for the webhook (`"webhook_allow_private": true`). Known residual
limitation: DNS is re-validated immediately before each connection, but a
hostile authoritative DNS server could still rebind inside that
sub-millisecond window; closing it fully would require IP pinning, which
the stdlib HTTPS stack cannot do without giving up certificate hostname
verification.

Webhook delivery reports a structured result (HTTP status, error type,
attempt count). Transport failures with no response are retried exactly
once; HTTP error statuses are not retried (the server answered — a re-POST
could duplicate the alert). Failures across checks, deliveries and schema
migrations are recorded as structured diagnostics (operation, sanitized
resource, error category, attempts, recovery outcome, correlation id) via
`pulsewatch.diagnostics` — webhook URLs are logged with userinfo, query
and fragment stripped, so tokens never reach the logs.

The SQLite schema is versioned (`schema_migrations` table): opening a
database applies pending migrations in one transaction, after writing a
verified `*.pre-migration-<ts>.bak` snapshot next to a pre-existing
database, and legacy databases are upgraded in place without data loss.

## How incidents work

```
check fails ──► counter 1 ──► counter 2 ──► counter 3 (= threshold)
                                                │
                                                ▼
                                     INCIDENT OPEN + alert
                                                │
check succeeds ─────────────────────► INCIDENT RESOLVED + alert
```

A single blip never pages anyone. Downtime is measured from the first failed check of the incident until recovery, and feeds the SLA report.

## Demo

```bash
python examples/demo.py
```

Spins up a local server that fails on purpose, opens an incident, recovers, and prints the SLA report — no external network required.

## Architecture

```
pulsewatch/
├── models.py      # Target, CheckResult, Incident dataclasses + validation
├── config.py      # JSON config load/save, target management
├── checker.py     # HTTP / TCP / TLS checks (urllib, socket, ssl)
├── netguard.py    # SSRF / redirect policy for every outbound connection
├── diagnostics.py # structured failure diagnostics (sanitized, correlated)
├── store.py       # SQLite history, statistics, percentiles, incidents, schema migrations
├── scheduler.py   # Monitor loop + incident lifecycle state machine
├── alerts.py      # webhook + console alerts with cooldown (starts on confirmed delivery)
├── report.py      # SLA reports (text/JSON) and CSV export
├── dashboard.py   # static HTML status page
└── cli.py         # argparse CLI (init/add/remove/list/check/watch/report/…)
```

Full notes in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/USAGE.md`](docs/USAGE.md).

## Development

PulseWatch itself has **zero runtime dependencies**. Running the test suite
needs pytest, declared as a development-only extra:

```bash
pip install -e ".[dev]"     # or: pip install -r requirements-dev.txt
python -m pytest            # 110 tests, all offline (local test servers only)
```

See [CHANGELOG.md](CHANGELOG.md) for the version history.

## Responsible use

Only monitor systems you own or are authorised to monitor. PulseWatch performs ordinary availability checks at the interval you configure — keep intervals reasonable (≥ 5 s, 60 s by default) so you never burden a third-party service.

## License

MIT — © 2026 Marcelo Sampaio. See [LICENSE](LICENSE).
