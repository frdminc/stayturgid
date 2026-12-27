"""Guard against bare ``<KeepAlive><true/>`` in LaunchAgent plist templates (#321).

Every LaunchAgent template that sets ``KeepAlive`` must:
1. Use a conditional ``KeepAlive`` dict with ``SuccessfulExit: false`` (never
   bare ``<true/>``), so clean exits do not respawn indefinitely.
2. Specify an integer ``ThrottleInterval >= 10``, so crash loops are bounded.
"""

from __future__ import annotations

import os
import plistlib
import re
from pathlib import Path
from typing import Any

import jinja2
import pytest

REPO = Path(__file__).resolve().parents[2]
ROLES_DIR = REPO / "ansible" / "roles"
MIN_THROTTLE_INTERVAL = 10

EXCLUDED_TEMPLATES = {
    "ansible/roles/serverapp_caddy/templates/caddy.plist.j2",  # covered by PR #371
}

_KEEPALIVE_KEY_RE = re.compile(r"<key>\s*KeepAlive\s*</key>")
_JINJA_COMMENT_RE = re.compile(r"\{#.*?#\}", re.DOTALL)
_XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

_BASE_VARS: dict[str, Any] = {
    "ansible_env": {"HOME": "/Users/example"},
    "conf_dir": "/Users/example/.config/stayturgid",
    "site_dir": "/Users/example/ops/site-example",
    "stayturgid_homebrew_prefix": "/opt/homebrew",
    "stayturgid_repo_root": "/Users/example/ops/stayturgid",
}

TEMPLATE_VARS: dict[str, dict[str, Any]] = {
    "ansible/roles/control_node/templates/dashboard.plist.j2": {
        **_BASE_VARS,
        "stayturgid_dashboard_label": "com.stayturgid.dashboard",
        "stayturgid_dashboard_port": 4097,
    },
    "ansible/roles/control_node/templates/firerpa-mcp.plist.j2": {
        **_BASE_VARS,
    },
    "ansible/roles/control_node/templates/hermes-gateway.plist.j2": {
        **_BASE_VARS,
        "stayturgid_hermes_gateway_label": "com.stayturgid.hermes-gateway",
        "stayturgid_hermes_bin": "/Users/example/.local/bin/hermes",
        "stayturgid_hermes_home": "/Users/example/.hermes",
        "stayturgid_hermes_telegram_allowed_users": "12345",
        "stayturgid_hermes_telegram_home_channel": "67890",
    },
    "ansible/roles/control_node/templates/opencode-web.plist.j2": {
        **_BASE_VARS,
        "stayturgid_opencode_path": "/opt/homebrew/bin/opencode",
        "stayturgid_opencode_web_port": 4096,
    },
    "ansible/roles/control_node/templates/power-unplug-alert.plist.j2": {
        **_BASE_VARS,
    },
    "ansible/roles/serverapp_blackbox_exporter/templates/blackbox_exporter.plist.j2": {
        **_BASE_VARS,
        "serverapp_blackbox_exporter_label": "com.example.blackbox_exporter",
        "serverapp_blackbox_exporter_bin_path": "/opt/homebrew/bin/blackbox_exporter",
        "serverapp_blackbox_exporter_config_path": "/Users/example/.config/example/blackbox_exporter/blackbox.yml",
        "serverapp_blackbox_exporter_http_address": "127.0.0.1",
        "serverapp_blackbox_exporter_http_port": 9115,
        "serverapp_blackbox_exporter_config_dir": "/Users/example/.config/example/blackbox_exporter",
        "serverapp_blackbox_exporter_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_blackbox_exporter_home": "/Users/example",
    },
    "ansible/roles/serverapp_grafana/templates/grafana.plist.j2": {
        **_BASE_VARS,
        "serverapp_grafana_label": "com.example.grafana",
        "serverapp_grafana_bin": "/opt/homebrew/bin/grafana",
        "serverapp_grafana_ini_path": "/Users/example/.config/example/grafana/grafana.ini",
        "serverapp_grafana_homepath": "/opt/homebrew/share/grafana",
        "serverapp_grafana_data_dir": "/Users/example/.local/share/example/grafana",
        "serverapp_grafana_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_grafana_home": "/Users/example",
        "serverapp_grafana_provisioning_dir": "/Users/example/.config/example/grafana/provisioning",
        "serverapp_grafana_openobserve_email": "root@example.invalid",
        "serverapp_grafana_openobserve_password": "secret",
        "serverapp_grafana_openobserve_base_uri": "/openobserve",
    },
    "ansible/roles/serverapp_landing/templates/landing.plist.j2": {
        **_BASE_VARS,
        "serverapp_landing_label": "com.example.landing",
        "serverapp_landing_python": "/opt/homebrew/bin/python3",
        "serverapp_landing_repo_root": "/Users/example/ops/stayturgid",
        "serverapp_landing_port": 8080,
        "serverapp_landing_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_landing_home": "/Users/example",
    },
    "ansible/roles/serverapp_olivetin/templates/olivetin.plist.j2": {
        **_BASE_VARS,
        "serverapp_olivetin_label": "com.example.olivetin",
        "serverapp_olivetin_bin_path": "/opt/homebrew/bin/OliveTin",
        "serverapp_olivetin_config_dir": "/Users/example/.config/example/olivetin",
        "serverapp_olivetin_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_olivetin_home": "/Users/example",
    },
    "ansible/roles/serverapp_openobserve/templates/openobserve.plist.j2": {
        **_BASE_VARS,
        "serverapp_openobserve_label": "com.example.openobserve",
        "serverapp_openobserve_bin_path": "/opt/homebrew/bin/openobserve",
        "serverapp_openobserve_data_dir": "/Users/example/.local/share/example/openobserve",
        "serverapp_openobserve_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_openobserve_home": "/Users/example",
        "serverapp_openobserve_root_email": "root@example.invalid",
        "serverapp_openobserve_root_password": "secret",
        "serverapp_openobserve_http_port": 5080,
        "serverapp_openobserve_http_address": "127.0.0.1",
        "serverapp_openobserve_grpc_address": "127.0.0.1",
        "serverapp_openobserve_base_uri": "/openobserve",
        "serverapp_openobserve_web_url": "https://example.invalid/openobserve",
    },
    "ansible/roles/serverapp_vector/templates/vector.plist.j2": {
        **_BASE_VARS,
        "serverapp_vector_label": "com.example.vector",
        "serverapp_vector_bin": "/opt/homebrew/bin/vector",
        "serverapp_vector_config_path": "/Users/example/.config/example/vector/vector.toml",
        "serverapp_vector_fragment_configs": "/tmp/sources.toml,/tmp/sinks.toml",
        "serverapp_vector_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_vector_home": "/Users/example",
        "serverapp_vector_openobserve_email": "root@example.invalid",
        "serverapp_vector_openobserve_password": "secret",
    },
    "ansible/roles/serverapp_victoriametrics/templates/victoriametrics.plist.j2": {
        **_BASE_VARS,
        "serverapp_victoriametrics_label": "com.example.victoriametrics",
        "serverapp_victoriametrics_bin": "/opt/homebrew/bin/victoria-metrics",
        "serverapp_victoriametrics_http_listen": "127.0.0.1:8428",
        "serverapp_victoriametrics_scrape_path": "/Users/example/.config/example/victoriametrics/scrape.yml",
        "serverapp_victoriametrics_data_dir": "/Users/example/.local/share/example/victoriametrics",
        "serverapp_victoriametrics_logs_dir": "/Users/example/Library/Logs/example",
        "serverapp_victoriametrics_home": "/Users/example",
    },
}


def _fake_lookup(plugin: str, *args: str) -> str:
    if plugin == "env" and args == ("HOME",):
        return "/Users/example"
    raise LookupError(f"Unsupported lookup({plugin!r}, {args!r})")


def _make_jinja_env() -> jinja2.Environment:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False)
    env.filters["realpath"] = os.path.realpath
    env.globals["lookup"] = _fake_lookup
    return env


def _defines_keepalive(template_text: str) -> bool:
    stripped = _JINJA_COMMENT_RE.sub("", template_text)
    stripped = _XML_COMMENT_RE.sub("", stripped)
    return bool(_KEEPALIVE_KEY_RE.search(stripped))


def _discover_keepalive_templates() -> list[str]:
    found: list[str] = []
    for path in sorted(ROLES_DIR.rglob("*.plist.j2")):
        rel = path.relative_to(REPO).as_posix()
        if rel in EXCLUDED_TEMPLATES:
            continue
        if _defines_keepalive(path.read_text(encoding="utf-8")):
            found.append(rel)
    return found


def validate_keepalive_policy(plist: dict[str, Any], *, source: str = "<plist>") -> None:
    """Assert conditional KeepAlive (SuccessfulExit: false) and ThrottleInterval >= 10."""
    if "KeepAlive" not in plist:
        raise AssertionError(f"{source}: missing KeepAlive key")
    keep_alive = plist["KeepAlive"]
    if not isinstance(keep_alive, dict):
        raise AssertionError(f"{source}: KeepAlive must be a dict with SuccessfulExit=false, got {keep_alive!r}")
    if keep_alive.get("SuccessfulExit") is not False:
        raise AssertionError(f"{source}: KeepAlive.SuccessfulExit must be explicitly False, got {keep_alive!r}")
    if set(keep_alive.keys()) != {"SuccessfulExit"}:
        raise AssertionError(
            f"{source}: KeepAlive must equal {{'SuccessfulExit': False}} without extra keys, got {keep_alive!r}"
        )
    throttle = plist.get("ThrottleInterval")
    if not isinstance(throttle, int) or isinstance(throttle, bool) or throttle < MIN_THROTTLE_INTERVAL:
        raise AssertionError(
            f"{source}: ThrottleInterval must be an integer >= {MIN_THROTTLE_INTERVAL}, got {throttle!r}"
        )


def _render_plist(rel_path: str, variables: dict[str, Any]) -> dict[str, Any]:
    template_text = (REPO / rel_path).read_text(encoding="utf-8")
    rendered = _make_jinja_env().from_string(template_text).render(**variables)
    parsed = plistlib.loads(rendered.encode("utf-8"))
    assert isinstance(parsed, dict), f"{rel_path}: expected top-level plist dict, got {type(parsed).__name__}"
    return parsed


def _make_synthetic_plist(body_xml: str) -> dict[str, Any]:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        "    <key>Label</key>\n"
        "    <string>com.example.test</string>\n"
        f"{body_xml}\n"
        "</dict>\n"
        "</plist>\n"
    )
    parsed = plistlib.loads(xml.encode("utf-8"))
    assert isinstance(parsed, dict)
    return parsed


KEEPALIVE_TEMPLATES = _discover_keepalive_templates()


def test_discovered_keepalive_templates_match_fixture_map() -> None:
    assert KEEPALIVE_TEMPLATES, "expected to discover KeepAlive plist templates"
    unknown = set(KEEPALIVE_TEMPLATES) - set(TEMPLATE_VARS)
    assert not unknown, f"add render variables in TEMPLATE_VARS for new KeepAlive template(s): {sorted(unknown)}"
    stale = set(TEMPLATE_VARS) - set(KEEPALIVE_TEMPLATES)
    assert not stale, f"remove obsolete TEMPLATE_VARS entries: {sorted(stale)}"


@pytest.mark.parametrize("rel_path", KEEPALIVE_TEMPLATES)
def test_keepalive_plist_template_uses_conditional_restart_and_throttle(rel_path: str) -> None:
    plist = _render_plist(rel_path, TEMPLATE_VARS[rel_path])
    validate_keepalive_policy(plist, source=rel_path)


def test_optional_jinja_branches_render_valid_keepalive_plists() -> None:
    optional_cases = [
        (
            "ansible/roles/control_node/templates/hermes-gateway.plist.j2",
            {
                k: v
                for k, v in TEMPLATE_VARS["ansible/roles/control_node/templates/hermes-gateway.plist.j2"].items()
                if k not in {"stayturgid_hermes_telegram_allowed_users", "stayturgid_hermes_telegram_home_channel"}
            },
        ),
        (
            "ansible/roles/serverapp_openobserve/templates/openobserve.plist.j2",
            {
                k: v
                for k, v in TEMPLATE_VARS["ansible/roles/serverapp_openobserve/templates/openobserve.plist.j2"].items()
                if k not in {"serverapp_openobserve_base_uri", "serverapp_openobserve_web_url"}
            },
        ),
        (
            "ansible/roles/serverapp_vector/templates/vector.plist.j2",
            {
                **TEMPLATE_VARS["ansible/roles/serverapp_vector/templates/vector.plist.j2"],
                "serverapp_vector_fragment_configs": "",
            },
        ),
    ]
    for rel_path, variables in optional_cases:
        validate_keepalive_policy(_render_plist(rel_path, variables), source=rel_path)


@pytest.mark.parametrize(
    ("body_xml", "match"),
    [
        (
            "    <key>KeepAlive</key>\n    <true/>\n    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "KeepAlive must be a dict",
        ),
        (
            "    <key>KeepAlive</key>\n    <false/>\n    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "KeepAlive must be a dict",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><true/></dict>\n"
            "    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "SuccessfulExit must be explicitly False",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict/>\n    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "SuccessfulExit must be explicitly False",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><integer>0</integer></dict>\n"
            "    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "SuccessfulExit must be explicitly False",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/>"
            "<key>NetworkState</key><true/></dict>\n"
            "    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "without extra keys",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/>"
            "<key>Crashed</key><true/></dict>\n"
            "    <key>ThrottleInterval</key>\n    <integer>10</integer>",
            "without extra keys",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/></dict>",
            "ThrottleInterval must be an integer >= 10",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/></dict>\n"
            "    <key>ThrottleInterval</key>\n    <integer>9</integer>",
            "ThrottleInterval must be an integer >= 10",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/></dict>\n"
            "    <key>ThrottleInterval</key>\n    <true/>",
            "ThrottleInterval must be an integer >= 10",
        ),
        (
            "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/></dict>\n"
            "    <key>ThrottleInterval</key>\n    <string>10</string>",
            "ThrottleInterval must be an integer >= 10",
        ),
        (
            "    <key>RunAtLoad</key>\n    <true/>",
            "missing KeepAlive key",
        ),
    ],
)
def test_validate_keepalive_policy_rejects_invalid_plists(body_xml: str, match: str) -> None:
    with pytest.raises(AssertionError, match=match):
        validate_keepalive_policy(_make_synthetic_plist(body_xml), source="synthetic.plist")


def test_validate_keepalive_policy_accepts_valid_plist() -> None:
    plist = _make_synthetic_plist(
        "    <key>KeepAlive</key>\n    <dict><key>SuccessfulExit</key><false/></dict>\n"
        "    <key>ThrottleInterval</key>\n    <integer>10</integer>"
    )
    validate_keepalive_policy(plist, source="synthetic.plist")
