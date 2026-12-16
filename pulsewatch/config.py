"""JSON configuration loading/saving for PulseWatch (stdlib only)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Target

DEFAULT_CONFIG: dict[str, Any] = {
    "database": "pulsewatch.db",
    "webhook_url": None,
    "webhook_allow_private": False,
    "alert_cooldown_seconds": 300,
    "targets": [],
}


class ConfigError(ValueError):
    pass


def load_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"config file not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("config root must be a JSON object")
    merged = {**DEFAULT_CONFIG, **data}
    return merged


def save_config(path: str | Path, config: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def targets_from_config(config: dict[str, Any]) -> list[Target]:
    targets: list[Target] = []
    seen: set[str] = set()
    for raw in config.get("targets", []):
        target = Target.from_dict(raw)
        errors = target.validate()
        if errors:
            raise ConfigError(f"target {target.name!r}: " + "; ".join(errors))
        if target.name in seen:
            raise ConfigError(f"duplicate target name: {target.name!r}")
        seen.add(target.name)
        targets.append(target)
    return targets


def config_with_targets(config: dict[str, Any], targets: list[Target]) -> dict[str, Any]:
    out = dict(config)
    out["targets"] = [t.to_dict() for t in targets]
    return out


def add_target(config: dict[str, Any], target: Target) -> dict[str, Any]:
    errors = target.validate()
    if errors:
        raise ConfigError("; ".join(errors))
    targets = targets_from_config(config)
    if any(t.name == target.name for t in targets):
        raise ConfigError(f"target already exists: {target.name!r}")
    targets.append(target)
    return config_with_targets(config, targets)


def remove_target(config: dict[str, Any], name: str) -> dict[str, Any]:
    targets = targets_from_config(config)
    kept = [t for t in targets if t.name != name]
    if len(kept) == len(targets):
        raise ConfigError(f"target not found: {name!r}")
    return config_with_targets(config, kept)


def write_default_config(path: str | Path) -> dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    config["targets"] = [
        Target(name="example-http", url="https://example.com").to_dict(),
    ]
    save_config(path, config)
    return config
