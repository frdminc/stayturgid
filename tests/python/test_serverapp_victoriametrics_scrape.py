"""Jinja2 rendering tests for serverapp_victoriametrics' scrape.yml.j2 template."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import jinja2
import yaml

REPO = Path(__file__).resolve().parents[2]
ROLE = REPO / "ansible" / "roles" / "serverapp_victoriametrics"
DEFAULTS_PATH = ROLE / "defaults" / "main.yml"
TEMPLATES_DIR = ROLE / "templates"


def _load_defaults() -> dict[str, Any]:
    data = yaml.safe_load(DEFAULTS_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _render_scrape(**overrides: Any) -> dict[str, Any]:
    defaults = _load_defaults()
    context: dict[str, Any] = {
        "product_version": "0.0.0-test",
        "serverapp_victoriametrics_http_listen": "127.0.0.1:8428",
        "serverapp_victoriametrics_blackbox_exporter_address": defaults[
            "serverapp_victoriametrics_blackbox_exporter_address"
        ],
        "serverapp_victoriametrics_blackbox_scrape_interval": defaults[
            "serverapp_victoriametrics_blackbox_scrape_interval"
        ],
        "serverapp_victoriametrics_blackbox_targets": defaults["serverapp_victoriametrics_blackbox_targets"],
    }
    context.update(overrides)
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,
    )
    rendered = env.get_template("scrape.yml.j2").render(**context)
    parsed = yaml.safe_load(rendered)
    assert isinstance(parsed, dict)
    return parsed


def test_default_blackbox_scrape_interval_is_60s() -> None:
    defaults = _load_defaults()
    assert defaults["serverapp_victoriametrics_blackbox_scrape_interval"] == "60s"


def test_self_scrape_stays_15s_and_blackbox_jobs_default_to_60s() -> None:
    cfg = _render_scrape(
        serverapp_victoriametrics_blackbox_targets={
            "http_2xx": ["127.0.0.1:80"],
            "ssh_banner": [
                {
                    "target": "192.0.2.1:8022",
                    "labels": {"machine_name": "phone1"},
                }
            ],
            "icmp": [],
        }
    )

    assert cfg["global"]["scrape_interval"] == "15s"
    jobs = {job["job_name"]: job for job in cfg["scrape_configs"]}
    assert set(jobs) == {"victoriametrics", "blackbox-http_2xx", "blackbox-ssh_banner"}

    self_job = jobs["victoriametrics"]
    assert "scrape_interval" not in self_job
    assert self_job["static_configs"] == [{"targets": ["127.0.0.1:8428"]}]

    for module in ("http_2xx", "ssh_banner"):
        job = jobs[f"blackbox-{module}"]
        assert job["scrape_interval"] == "60s"
        assert "scrape_timeout" not in job
        assert job["metrics_path"] == "/probe"
        assert job["params"] == {"module": [module]}
        assert job["relabel_configs"][-1] == {
            "target_label": "__address__",
            "replacement": "127.0.0.1:9115",
        }

    assert jobs["blackbox-ssh_banner"]["static_configs"] == [
        {"targets": ["192.0.2.1:8022"], "labels": {"machine_name": "phone1"}}
    ]


def test_blackbox_scrape_interval_honors_override() -> None:
    cfg = _render_scrape(
        serverapp_victoriametrics_blackbox_scrape_interval="120s",
        serverapp_victoriametrics_blackbox_targets={
            "http_2xx": ["https://example.test"],
            "tcp_connect": ["192.0.2.2:5555"],
        },
    )

    assert cfg["global"]["scrape_interval"] == "15s"
    jobs = {job["job_name"]: job for job in cfg["scrape_configs"]}
    assert "scrape_interval" not in jobs["victoriametrics"]
    assert jobs["blackbox-http_2xx"]["scrape_interval"] == "120s"
    assert jobs["blackbox-tcp_connect"]["scrape_interval"] == "120s"


def test_empty_blackbox_targets_renders_only_self_scrape() -> None:
    cfg = _render_scrape(serverapp_victoriametrics_blackbox_targets={})

    assert cfg["global"]["scrape_interval"] == "15s"
    assert [job["job_name"] for job in cfg["scrape_configs"]] == ["victoriametrics"]
