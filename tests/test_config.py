import pytest

from pulsewatch.config import (
    ConfigError, add_target, load_config, remove_target, save_config,
    targets_from_config, write_default_config,
)
from pulsewatch.models import Target


def test_write_and_load_default_config(tmp_path):
    path = tmp_path / "cfg.json"
    write_default_config(path)
    config = load_config(path)
    targets = targets_from_config(config)
    assert len(targets) == 1
    assert targets[0].name == "example-http"


def test_load_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.json")


def test_load_invalid_json_raises(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_add_and_remove_target(tmp_path):
    path = tmp_path / "cfg.json"
    config = write_default_config(path)
    config = add_target(config, Target(name="api", url="https://api.example.com/health"))
    save_config(path, config)
    names = [t.name for t in targets_from_config(load_config(path))]
    assert names == ["example-http", "api"]
    config = remove_target(load_config(path), "api")
    assert [t.name for t in targets_from_config(config)] == ["example-http"]


def test_add_duplicate_raises():
    from pulsewatch.config import DEFAULT_CONFIG
    cfg = dict(DEFAULT_CONFIG)
    cfg["targets"] = [Target(name="a", url="https://a.example.com").to_dict()]
    with pytest.raises(ConfigError):
        add_target(cfg, Target(name="a", url="https://b.example.com"))


def test_remove_missing_raises():
    from pulsewatch.config import DEFAULT_CONFIG
    with pytest.raises(ConfigError):
        remove_target(dict(DEFAULT_CONFIG), "ghost")


def test_invalid_target_rejected():
    from pulsewatch.config import DEFAULT_CONFIG
    cfg = dict(DEFAULT_CONFIG)
    cfg["targets"] = [{"name": "bad", "url": "ftp://x", "kind": "http"}]
    with pytest.raises(ConfigError):
        targets_from_config(cfg)


def test_target_validation_messages():
    assert Target(name="", url="https://x.example.com").validate()
    assert Target(name="t", url="host-no-port", kind="tcp").validate()
    assert Target(name="t", url="https://x.example.com", interval_seconds=1).validate()
    assert Target(name="t", url="https://x.example.com").validate() == []



def test_tcp_port_validation():
    """D9: TCP targets must carry a numeric port within 1-65535."""
    assert Target(name="t", url="db.example.com:5432", kind="tcp").validate() == []
    assert Target(name="t", url="db.example.com:abc", kind="tcp").validate()
    assert Target(name="t", url="db.example.com:0", kind="tcp").validate()
    assert Target(name="t", url="db.example.com:70000", kind="tcp").validate()
    errors = Target(name="t", url="db.example.com:abc", kind="tcp").validate()
    assert any("port" in e for e in errors)
