"""Command-line interface for PulseWatch."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .alerts import AlertManager
from .checker import run_check
from .config import (
    ConfigError, add_target, load_config, remove_target, save_config,
    targets_from_config, write_default_config,
)
from .dashboard import render_dashboard
from .models import Target
from .report import build_report, report_to_json, report_to_text, results_to_csv
from .scheduler import Monitor
from .store import BackupError, Store, backup_database, restore_database

WINDOWS = {"1h": 3600.0, "24h": 86400.0, "7d": 604800.0, "30d": 2592000.0}


def _load(args) -> tuple[dict, list[Target]]:
    config = load_config(args.config)
    return config, targets_from_config(config)


def _store_for(config: dict, args) -> Store:
    return Store(args.db or config.get("database", "pulsewatch.db"))


def cmd_init(args) -> int:
    if Path(args.config).exists():
        print(f"config already exists: {args.config}")
        return 1
    write_default_config(args.config)
    print(f"created {args.config} — edit it, then run: pulsewatch check --config {args.config}")
    return 0


def cmd_add(args) -> int:
    config = load_config(args.config)
    target = Target(
        name=args.name, url=args.url, kind=args.kind, interval_seconds=args.interval,
        timeout_seconds=args.timeout, failure_threshold=args.threshold,
        contains_text=args.contains, tags=[t for t in args.tags.split(",") if t] if args.tags else [],
        allow_private=args.allow_private,
    )
    config = add_target(config, target)
    save_config(args.config, config)
    print(f"added target {target.name} ({target.kind} {target.url})")
    return 0


def cmd_remove(args) -> int:
    config = load_config(args.config)
    config = remove_target(config, args.name)
    save_config(args.config, config)
    print(f"removed target {args.name}")
    return 0


def cmd_list(args) -> int:
    _, targets = _load(args)
    if not targets:
        print("no targets configured")
        return 0
    for t in targets:
        state = "enabled" if t.enabled else "disabled"
        print(f"{t.name:<24} {t.kind:<5} {t.url}  every {t.interval_seconds}s [{state}]")
    return 0


def _retention_days(config: dict):
    value = config.get("retention_days")
    return float(value) if value is not None else None


def _alerts_for(config: dict) -> AlertManager:
    """Build the AlertManager from the config — shared by `check` and `watch`
    so webhook alerts fire identically in both modes (R1 regression fix)."""
    return AlertManager(webhook_url=config.get("webhook_url"),
                        cooldown_seconds=float(config.get("alert_cooldown_seconds", 300)),
                        allow_private_webhook=bool(config.get("webhook_allow_private", False)))


def cmd_check(args) -> int:
    config, targets = _load(args)
    store = _store_for(config, args)
    monitor = Monitor(targets, store, alerts=_alerts_for(config))
    selected = [t for t in targets if args.name is None or t.name == args.name]
    if not selected:
        print(f"target not found: {args.name}")
        return 1
    exit_code = 0
    for target in selected:
        result = monitor.check_one(target)
        mark = "OK  " if result.ok else "FAIL"
        if not result.ok:
            exit_code = 2
        print(f"{mark} {target.name:<24} status={result.status_code} latency={result.latency_ms}ms "
              f"ssl_days={result.ssl_days_left} error={result.error or '-'}")
    retention = _retention_days(config)
    if retention is not None:
        pruned = store.prune(retention * 86400.0)
        if pruned:
            print(f"pruned {pruned} result(s) older than {retention:g} day(s)")
    store.close()
    return exit_code


def _db_path(args) -> str:
    """Database path without opening it. ``--db`` alone is enough, so
    backup/restore still work when the config file itself was lost."""
    if args.db:
        return args.db
    return load_config(args.config).get("database", "pulsewatch.db")


def cmd_backup(args) -> int:
    backup_database(_db_path(args), args.output, force=args.force)
    print(f"backup written to {args.output}")
    return 0


def cmd_restore(args) -> int:
    destination = _db_path(args)
    restore_database(args.backup, destination, force=args.force)
    print(f"restored {args.backup} -> {destination}")
    return 0


def cmd_prune(args) -> int:
    config, _ = _load(args)
    store = _store_for(config, args)
    pruned = store.prune(args.days * 86400.0)
    print(f"pruned {pruned} result(s) older than {args.days:g} day(s); incidents are kept")
    store.close()
    return 0


def cmd_watch(args) -> int:
    config, targets = _load(args)
    store = _store_for(config, args)
    monitor = Monitor(targets, store, alerts=_alerts_for(config),
                      retention_days=_retention_days(config))
    print(f"watching {len(targets)} target(s); Ctrl+C to stop")
    try:
        monitor.run_forever(max_ticks=args.max_ticks)
    except KeyboardInterrupt:
        print("\nstopped")
    store.close()
    return 0


def cmd_report(args) -> int:
    config, _ = _load(args)
    store = _store_for(config, args)
    report = build_report(store, WINDOWS[args.window])
    print(report_to_json(report) if args.json else report_to_text(report))
    store.close()
    return 0


def cmd_dashboard(args) -> int:
    config, _ = _load(args)
    store = _store_for(config, args)
    html_text = render_dashboard(store, WINDOWS[args.window])
    Path(args.output).write_text(html_text, encoding="utf-8")
    print(f"dashboard written to {args.output}")
    store.close()
    return 0


def cmd_export(args) -> int:
    config, _ = _load(args)
    store = _store_for(config, args)
    Path(args.output).write_text(results_to_csv(store, args.name), encoding="utf-8")
    print(f"exported results for {args.name} to {args.output}")
    store.close()
    return 0


def cmd_incidents(args) -> int:
    config, _ = _load(args)
    store = _store_for(config, args)
    incidents = store.incidents_for(args.name)
    if not incidents:
        print("no incidents recorded")
        return 0
    for inc in incidents:
        state = "OPEN" if inc.is_open else "resolved"
        print(f"{state:<9} {inc.target_name:<24} failures={inc.failure_count} error={inc.last_error or '-'}")
    store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pulsewatch", description="Uptime & latency monitor for APIs and websites (stdlib only).")
    parser.add_argument("--config", default="pulsewatch.json", help="config file (default: pulsewatch.json)")
    parser.add_argument("--db", default=None, help="SQLite database path (overrides config)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a starter config").set_defaults(func=cmd_init)

    p = sub.add_parser("add", help="add a target")
    p.add_argument("name"); p.add_argument("url")
    p.add_argument("--kind", choices=["http", "tcp"], default="http")
    p.add_argument("--interval", type=int, default=60)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--threshold", type=int, default=3)
    p.add_argument("--contains", default=None)
    p.add_argument("--tags", default="")
    p.add_argument("--allow-private", action="store_true",
                   help="allow this target to resolve to private/loopback addresses "
                        "(SSRF policy opt-in for internal services)")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("remove", help="remove a target")
    p.add_argument("name"); p.set_defaults(func=cmd_remove)

    sub.add_parser("list", help="list targets").set_defaults(func=cmd_list)

    p = sub.add_parser("check", help="run checks once")
    p.add_argument("name", nargs="?"); p.set_defaults(func=cmd_check)

    p = sub.add_parser("watch", help="monitor continuously")
    p.add_argument("--max-ticks", type=int, default=None); p.set_defaults(func=cmd_watch)

    p = sub.add_parser("report", help="SLA report")
    p.add_argument("--window", choices=list(WINDOWS), default="24h")
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_report)

    p = sub.add_parser("dashboard", help="generate a static HTML dashboard")
    p.add_argument("--window", choices=list(WINDOWS), default="24h")
    p.add_argument("--output", default="dashboard.html"); p.set_defaults(func=cmd_dashboard)

    p = sub.add_parser("export", help="export a target's results as CSV")
    p.add_argument("name"); p.add_argument("--output", default="results.csv"); p.set_defaults(func=cmd_export)

    p = sub.add_parser("prune", help="delete stored results older than N days (incidents are kept)")
    p.add_argument("--days", type=float, default=30.0); p.set_defaults(func=cmd_prune)

    p = sub.add_parser("incidents", help="list incidents")
    p.add_argument("name", nargs="?"); p.set_defaults(func=cmd_incidents)

    p = sub.add_parser("backup", help="write a consistent backup of the database")
    p.add_argument("output"); p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("restore", help="restore the database from a backup (stop watch first)")
    p.add_argument("backup"); p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_restore)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ConfigError, BackupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
