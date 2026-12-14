# Usage guide

## Typical workflows

### Watch a small production stack

```bash
pulsewatch init
pulsewatch add site https://example.com --interval 60 --contains "Example"
pulsewatch add api https://api.example.com/health --interval 30
pulsewatch add db db.example.com:5432 --kind tcp --interval 120
pulsewatch watch
```

Set `webhook_url` in `pulsewatch.json` to receive incident alerts (any endpoint that accepts a JSON POST: Slack/Discord incoming webhooks, ntfy, or your own service).

### One-shot check in CI / cron

```bash
pulsewatch check            # exit 0 = all up, 2 = something down, 1 = config error
```

### Weekly SLA report for a client

```bash
pulsewatch report --window 7d
pulsewatch report --window 7d --json > sla.json
pulsewatch dashboard --window 7d --output status.html
pulsewatch export api --output api-history.csv
```

### Webhook payload

```json
{
  "event": "incident_opened",
  "target": "api",
  "incident_id": "inc_ab12cd34ef56",
  "started_at": 1797000000.0,
  "ended_at": null,
  "failure_count": 3,
  "last_error": "URLError: <urlopen error timed out>",
  "source": "pulsewatch"
}
```

`event` is `incident_opened` or `incident_resolved`.

### Backup and restore

```bash
pulsewatch backup pulsewatch-2026-12-14.db        # consistent copy, safe while watch runs
pulsewatch backup pulsewatch-2026-12-14.db --force  # overwrite an existing backup file
cp pulsewatch.json pulsewatch-2026-12-14.json     # keep the config with the backup
```

Restore (disaster recovery, or moving to a new machine):

```bash
# 1. stop `pulsewatch watch` if it is running
# 2. restore — validated first, replaced atomically; --force overwrites the current database
pulsewatch restore pulsewatch-2026-12-14.db --force
# 3. verify the history came back before resuming monitoring
pulsewatch incidents
pulsewatch report --window 7d
pulsewatch watch
```

Guarantees: the backup is taken with SQLite's online backup API, so it is
consistent even mid-`watch`; restore checks `PRAGMA integrity_check` and the
PulseWatch schema (tables **and** columns) before writing anything, removes
stale `-wal`/`-shm`/`-journal` sidecars of the file being replaced, and swaps
the file in atomically — a corrupt or foreign backup is rejected and the
current database is left untouched. Both commands refuse to overwrite an
existing file without `--force`. If the config file was lost too, `--db`
alone is enough — note it goes **before** the subcommand:

```bash
pulsewatch --db /path/to/pulsewatch.db backup /path/to/backup.db
pulsewatch --db /path/to/pulsewatch.db restore /path/to/backup.db --force
```

Restore replaces the destination path itself: if that path is a symlink, the
link is replaced by a regular file and the link target is not touched. From
Python: `backup_database(src, dst)` / `restore_database(backup, dst)` in
`pulsewatch.store`.

## Tips

- Keep `failure_threshold` at 3 for public websites; use 2 for internal services where minutes matter.
- Use `contains_text` for health endpoints that return 200 even when degraded (e.g. require `"status":"ok"`).
- Back up the database **and** your config together — the database holds the full incident history, the config holds the targets and webhook.
- Prune old raw results with `pulsewatch prune --days 30`, from Python with `Store.prune(older_than_seconds=...)`, or automatically by setting `retention_days` in the config; incidents are kept.
- `contains_text` is matched against the first 64 KB of the response body, including on error-status responses.
