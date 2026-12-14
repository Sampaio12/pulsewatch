import json

from pulsewatch.cli import main
from pulsewatch.dashboard import render_dashboard
from pulsewatch.models import CheckResult
from pulsewatch.store import Store


def _config(tmp_path):
    cfg = tmp_path / "pulsewatch.json"
    cfg.write_text(json.dumps({
        "database": str(tmp_path / "pw.db"),
        "targets": [{"name": "local", "url": "http://127.0.0.1:9/", "timeout_seconds": 1}],
    }), encoding="utf-8")
    return cfg


def test_cli_init_and_list(tmp_path):
    cfg = tmp_path / "new.json"
    assert main(["--config", str(cfg), "init"]) == 0
    assert main(["--config", str(cfg), "init"]) == 1  # refuses to overwrite
    assert main(["--config", str(cfg), "list"]) == 0


def test_cli_add_remove(tmp_path):
    cfg = _config(tmp_path)
    assert main(["--config", str(cfg), "add", "api", "https://api.example.com"]) == 0
    assert main(["--config", str(cfg), "add", "api", "https://api.example.com"]) == 1
    assert main(["--config", str(cfg), "remove", "api"]) == 0
    assert main(["--config", str(cfg), "remove", "api"]) == 1


def test_cli_check_failure_exit_code(tmp_path):
    cfg = _config(tmp_path)
    # 127.0.0.1:9 (discard port) refuses connections -> check must fail with exit 2
    assert main(["--config", str(cfg), "check"]) == 2
    assert main(["--config", str(cfg), "report"]) == 0
    assert main(["--config", str(cfg), "incidents"]) == 0


def test_cli_dashboard_and_export(tmp_path):
    cfg = _config(tmp_path)
    out_html = tmp_path / "dash.html"
    out_csv = tmp_path / "out.csv"
    assert main(["--config", str(cfg), "dashboard", "--output", str(out_html)]) == 0
    assert "PulseWatch" in out_html.read_text(encoding="utf-8")
    assert main(["--config", str(cfg), "export", "local", "--output", str(out_csv)]) == 0
    assert out_csv.read_text(encoding="utf-8").startswith("checked_at,target,ok")


def test_dashboard_renders_target(store):
    store.add_result(CheckResult(target_name="api", ok=True, status_code=200, latency_ms=12.0))
    html_text = render_dashboard(store)
    assert "api" in html_text
    assert "UP" in html_text
