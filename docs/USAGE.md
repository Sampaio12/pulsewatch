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

## Tips

- Keep `failure_threshold` at 3 for public websites; use 2 for internal services where minutes matter.
- Use `contains_text` for health endpoints that return 200 even when degraded (e.g. require `"status":"ok"`).
- Back up the SQLite file (`pulsewatch.db` by default) together with your config — it holds the full incident history.
- Prune old raw results with `pulsewatch prune --days 30`, from Python with `Store.prune(older_than_seconds=...)`, or automatically by setting `retention_days` in the config; incidents are kept.
- `contains_text` is matched against the first 64 KB of the response body, including on error-status responses.
