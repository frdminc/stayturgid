"""Unit tests for control/lib/site_identity.py.

All tests use synthetic ansible-inventory JSON payloads injected via
``monkeypatch``; no real ``ansible-inventory`` binary is needed.
Fixtures use §4.1 example aliases and RFC 5737 addresses only.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

import ansible_context as ac
import pytest
import site_identity as si

# ---------------------------------------------------------------------------
# Fixture helpers — generic example identity only
# ---------------------------------------------------------------------------

_GOOD_INVENTORY = {
    "stayturgid": {
        "hosts": ["oneui-device", "stock-android-device", "fireos-device"],
    },
    "_meta": {
        "hostvars": {
            "oneui-device": {
                "ansible_host": "100.0.0.11",
                "ansible_port": 8022,
                "ansible_user": "termux",
                "device_usb_serial": "EXAMPLE-SERIAL-ONEUI",
                "device_lan_ip": "192.0.2.11",
                "device_phone_number": "+15550100011",
                "device_label": "Example One UI phone",
                "stayturgid_automation_mode": "full",
                "stayturgid_mac_peer": {
                    "user": "operator",
                    "lan": "192.0.2.1",
                    "tailscale": "100.0.0.1",
                },
                "stayturgid_control_ssh_user": "operator",
                "stayturgid_hermes_telegram_allowed_users": "alice,bob",
                "stayturgid_hermes_telegram_home_channel": "-1001234567890",
            },
            "stock-android-device": {
                "ansible_host": "100.0.0.12",
                "ansible_port": 8022,
                "ansible_user": "termux",
                "device_usb_serial": "EXAMPLE-SERIAL-STOCK",
                "device_lan_ip": "192.0.2.12",
                "device_phone_number": "+15550100012",
                "device_label": "Example stock Android phone",
                "stayturgid_automation_mode": "full",
                "stayturgid_mac_peer": {
                    "user": "operator",
                    "lan": "192.0.2.1",
                    "tailscale": "100.0.0.1",
                },
                "stayturgid_control_ssh_user": "operator",
                "stayturgid_hermes_telegram_allowed_users": "alice,bob",
                "stayturgid_hermes_telegram_home_channel": "-1001234567890",
            },
            "fireos-device": {
                "ansible_host": "100.0.0.13",
                "ansible_port": 2222,
                "ansible_user": "termux",
                "device_usb_serial": "EXAMPLE-SERIAL-FIRE",
                "device_lan_ip": "192.0.2.13",
                "device_label": "Example Fire OS tablet",
                "stayturgid_automation_mode": "screen",
                "stayturgid_mac_peer": {
                    "user": "operator",
                    "lan": "192.0.2.1",
                    "tailscale": "100.0.0.1",
                },
                "stayturgid_control_ssh_user": "operator",
                "stayturgid_hermes_telegram_allowed_users": "alice,bob",
                "stayturgid_hermes_telegram_home_channel": "-1001234567890",
            },
        }
    },
}


def _make_run_result(data: dict, returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout=json.dumps(data),
        stderr="",
    )


@pytest.fixture()
def fake_inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Patch subprocess.run to return _GOOD_INVENTORY; return a dummy hosts.yml path."""
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: _make_run_result(_GOOD_INVENTORY),
    )
    # Disable on-disk caching so tests stay isolated
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    return hosts_yml


# ---------------------------------------------------------------------------
# Happy-path tests
# ---------------------------------------------------------------------------


def test_site_has_three_devices(fake_inventory: Path) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    assert set(site.devices.keys()) == {"oneui-device", "stock-android-device", "fireos-device"}


def test_device_fields_correct(fake_inventory: Path) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    oneui = site.devices["oneui-device"]
    assert oneui.alias == "oneui-device"
    assert oneui.ansible_host == "100.0.0.11"
    assert oneui.device_usb_serial == "EXAMPLE-SERIAL-ONEUI"
    assert oneui.device_lan_ip == "192.0.2.11"
    assert oneui.device_phone_number == "+15550100011"
    assert oneui.ansible_port == 8022
    assert oneui.ansible_user == "termux"
    assert oneui.stayturgid_automation_mode == "full"


def test_control_node_parsed(fake_inventory: Path) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    cn = site.control_node
    assert cn.ssh_user == "operator"
    assert cn.lan_ip == "192.0.2.1"
    assert cn.tailscale_ip == "100.0.0.1"


def test_telegram_users_tuple(fake_inventory: Path) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    assert "alice" in site.telegram_allowed_users
    assert "bob" in site.telegram_allowed_users


def test_telegram_home_channel(fake_inventory: Path) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    assert site.telegram_home_channel == "-1001234567890"


def test_device_order_deterministic(fake_inventory: Path) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    assert site.device_order() == sorted(site.devices.keys())


def test_optional_usb_serial_dash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """device_usb_serial missing → stored as '-'."""
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    del data["_meta"]["hostvars"]["fireos-device"]["device_usb_serial"]
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    site = si.load_site_identity(inventory_path=hosts_yml)
    assert site.devices["fireos-device"].device_usb_serial == "-"


def test_optional_lan_ip_dash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """device_lan_ip missing → stored as '-'."""
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    del data["_meta"]["hostvars"]["fireos-device"]["device_lan_ip"]
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    site = si.load_site_identity(inventory_path=hosts_yml)
    assert site.devices["fireos-device"].device_lan_ip == "-"


def test_optional_phone_number_dash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """device_phone_number missing → stored as '-'."""
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    site = si.load_site_identity(inventory_path=hosts_yml)
    assert site.devices["fireos-device"].device_phone_number == "-"


# ---------------------------------------------------------------------------
# Cache round-trip
# ---------------------------------------------------------------------------


def test_cache_written_and_read(fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_path = tmp_path / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_FILE", cache_path)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)

    site_a = si.load_site_identity(inventory_path=fake_inventory)
    assert cache_path.is_file()

    # Make cache appear newer than inventory file
    future = time.time() + 9999
    import os

    os.utime(cache_path, (future, future))

    call_count = {"n": 0}

    def never_called(*_a, **_kw):
        call_count["n"] += 1
        return _make_run_result(_GOOD_INVENTORY)

    monkeypatch.setattr(subprocess, "run", never_called)
    site_b = si.load_site_identity(inventory_path=fake_inventory)

    assert call_count["n"] == 0, "subprocess.run should not be called when cache is fresh"
    assert site_b.devices.keys() == site_a.devices.keys()


def test_cache_stale_when_inventory_newer(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache_path = tmp_path / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_FILE", cache_path)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)

    # First load populates the cache
    si.load_site_identity(inventory_path=fake_inventory)

    # Touch the inventory to make it newer than the cache
    import os

    future = time.time() + 9999
    os.utime(fake_inventory, (future, future))

    call_count = {"n": 0}

    def counting_run(*_a, **_kw):
        call_count["n"] += 1
        return _make_run_result(_GOOD_INVENTORY)

    monkeypatch.setattr(subprocess, "run", counting_run)
    si.load_site_identity(inventory_path=fake_inventory)
    assert call_count["n"] == 1, "subprocess.run should be called when cache is stale"


def test_force_refresh_bypasses_cache(fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_path = tmp_path / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_FILE", cache_path)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)

    si.load_site_identity(inventory_path=fake_inventory)

    call_count = {"n": 0}

    def counting_run(*_a, **_kw):
        call_count["n"] += 1
        return _make_run_result(_GOOD_INVENTORY)

    monkeypatch.setattr(subprocess, "run", counting_run)
    si.load_site_identity(inventory_path=fake_inventory, force_refresh=True)
    assert call_count["n"] == 1


def test_cache_not_reused_for_different_inventory(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cache is keyed by inventory path — a different inventory must re-export."""
    cache_path = tmp_path / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_FILE", cache_path)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)

    si.load_site_identity(inventory_path=fake_inventory)

    other = tmp_path / "other-hosts.yml"
    other.write_text("# other\n", encoding="utf-8")
    future = time.time() + 9999
    import os

    os.utime(cache_path, (future, future))

    call_count = {"n": 0}

    def counting_run(*_a, **_kw):
        call_count["n"] += 1
        return _make_run_result(_GOOD_INVENTORY)

    monkeypatch.setattr(subprocess, "run", counting_run)
    si.load_site_identity(inventory_path=other)
    assert call_count["n"] == 1


# ---------------------------------------------------------------------------
# Context-aware resolution
# ---------------------------------------------------------------------------


def _write_ansible_cfg(root: Path, inventory_rel: str = "inventory/hosts.yml") -> Path:
    cfg = root / "ansible.cfg"
    cfg.write_text(
        f"[defaults]\ninventory = {inventory_rel}\ncollections_path = collections\n",
        encoding="utf-8",
    )
    return cfg


def test_resolve_inventory_explicit_ansible_config(tmp_path: Path) -> None:
    product = tmp_path / "product"
    (product / "ansible").mkdir(parents=True)
    _write_ansible_cfg(product / "ansible")
    explicit = tmp_path / "site"
    explicit.mkdir()
    _write_ansible_cfg(explicit, "inventory/live.yml")
    (explicit / "inventory").mkdir()
    inv = explicit / "inventory" / "live.yml"
    inv.write_text("all: {}\n", encoding="utf-8")

    resolved = si.resolve_inventory_path(
        repo_root=product,
        environ={"ANSIBLE_CONFIG": str(explicit / "ansible.cfg")},
    )
    assert resolved == inv.resolve()


def test_resolve_inventory_site_overlay_default(tmp_path: Path) -> None:
    product = tmp_path / "product"
    (product / "ansible").mkdir(parents=True)
    _write_ansible_cfg(product / "ansible")
    site = tmp_path / "site-overlay"
    site.mkdir()
    _write_ansible_cfg(site)
    (site / "inventory").mkdir()
    inv = site / "inventory" / "hosts.yml"
    inv.write_text("all: {}\n", encoding="utf-8")

    resolved = si.resolve_inventory_path(
        repo_root=product,
        environ={"STAYTURGID_SITE_DIR": str(site)},
    )
    assert resolved == inv.resolve()


def test_resolve_inventory_upstream_example_fallback(tmp_path: Path) -> None:
    product = tmp_path / "product"
    inv_dir = product / "ansible" / "inventory"
    inv_dir.mkdir(parents=True)
    _write_ansible_cfg(product / "ansible")
    example = inv_dir / "hosts.yml.example"
    example.write_text("all: {}\n", encoding="utf-8")
    # No live hosts.yml, no site overlay
    resolved = si.resolve_inventory_path(
        repo_root=product,
        environ={"STAYTURGID_SITE_DIR": str(tmp_path / "missing-site")},
    )
    assert resolved == example


def test_ansible_listable_path_materialises_example(tmp_path: Path) -> None:
    example = tmp_path / "hosts.yml.example"
    example.write_text("all:\n  children: {}\n", encoding="utf-8")
    listable = si._ansible_listable_path(example, tmp_dir=tmp_path / "mat")
    assert listable.name == "hosts.yml"
    assert listable.is_file()
    assert listable.read_text(encoding="utf-8") == example.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Error-path / validation tests
# ---------------------------------------------------------------------------


def test_missing_inventory_file() -> None:
    with pytest.raises(FileNotFoundError, match="Authoritative inventory not found"):
        si.load_site_identity(inventory_path=Path("/nonexistent/hosts.yml"))


def test_ansible_inventory_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 1, "", "fatal error"),
    )
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(RuntimeError, match="ansible-inventory failed"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_invalid_json_from_ansible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 0, "NOT JSON", ""),
    )
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(RuntimeError, match="Could not parse"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_missing_stayturgid_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data: dict[str, Any] = {"_meta": {"hostvars": {}}}
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(ValueError, match="missing a 'stayturgid' group"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_duplicate_usb_serial_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    data["_meta"]["hostvars"]["stock-android-device"]["device_usb_serial"] = "EXAMPLE-SERIAL-ONEUI"
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(ValueError, match="Duplicate device_usb_serial"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_duplicate_tailscale_ip_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    data["_meta"]["hostvars"]["stock-android-device"]["ansible_host"] = "100.0.0.11"
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(ValueError, match="Duplicate ansible_host"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_invalid_lan_ip_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    data["_meta"]["hostvars"]["oneui-device"]["device_lan_ip"] = "not-an-ip"
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(ValueError, match="invalid 'device_lan_ip'"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_missing_device_label_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    del data["_meta"]["hostvars"]["oneui-device"]["device_label"]
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(ValueError, match="missing required variable: 'device_label'"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_invalid_alias_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    data["stayturgid"]["hosts"] = ["BAD_HOST", "stock-android-device", "fireos-device"]
    data["_meta"]["hostvars"]["BAD_HOST"] = data["_meta"]["hostvars"]["oneui-device"]
    del data["_meta"]["hostvars"]["oneui-device"]
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(data))
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    with pytest.raises(ValueError, match="Host alias 'BAD_HOST'"):
        si.load_site_identity(inventory_path=hosts_yml)


def test_site_is_immutable(fake_inventory: Path) -> None:
    """Site and Device are frozen dataclasses — mutation must raise."""
    site = si.load_site_identity(inventory_path=fake_inventory)
    with pytest.raises((AttributeError, TypeError)):
        site.telegram_home_channel = "mutated"
    with pytest.raises((AttributeError, TypeError)):
        site.devices["oneui-device"].alias = "mutated"


# ---------------------------------------------------------------------------
# B6 M1: explicit ANSIBLE_CONFIG errors are fatal in resolve_inventory_path
# ---------------------------------------------------------------------------


def test_resolve_inventory_path_explicit_config_error_is_fatal(tmp_path: Path) -> None:
    """A misspelled explicit config must not downgrade to generic fixtures."""
    with pytest.raises(si.ac.AnsibleConfigError):
        si.resolve_inventory_path(
            repo_root=_repo_root_with_example(tmp_path),
            environ={"ANSIBLE_CONFIG": str(tmp_path / "missing.cfg")},
        )


def test_resolve_inventory_path_explicit_config_missing_inventory_is_fatal(tmp_path: Path) -> None:
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\ninventory = inventory/hosts.yml\n", encoding="utf-8")
    with pytest.raises(si.ac.AnsibleConfigError, match="missing inventory"):
        si.resolve_inventory_path(
            repo_root=_repo_root_with_example(tmp_path),
            environ={"ANSIBLE_CONFIG": str(config)},
        )


def test_resolve_inventory_path_unconfigured_falls_back_to_example(tmp_path: Path) -> None:
    """The example fallback remains for the genuinely-unconfigured case."""
    root = _repo_root_with_example(tmp_path)
    resolved = si.resolve_inventory_path(
        repo_root=root,
        environ={"OPS_ROOT": str(tmp_path / "empty-ops")},
    )
    assert resolved == root / "ansible" / "inventory" / "hosts.yml.example"


def test_resolve_inventory_path_explicit_tendcf_selector_error_does_not_downgrade(tmp_path: Path) -> None:
    root = _repo_root_with_example(tmp_path)
    tendcf_ops = tmp_path / "tendcf-ops"
    tendcf_ops.mkdir()

    with pytest.raises(ac.AnsibleConfigError):
        si.resolve_inventory_path(
            repo_root=root,
            environ={"TENDCF_OPS_ROOT": str(tendcf_ops), "TENDCF_SITE": "missing"},
        )


def _repo_root_with_example(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "ansible" / "inventory").mkdir(parents=True)
    (root / "ansible" / "inventory" / "hosts.yml.example").write_text("all: {}\n", encoding="utf-8")
    return root


# ---------------------------------------------------------------------------
# Security hardening tests
# ---------------------------------------------------------------------------


def _good_cache_payload(inventory_path: Path) -> dict[str, Any]:
    resolved = str(inventory_path.resolve())
    return {
        "inventory_path": resolved,
        "inventory_paths": [resolved],
        "telegram_allowed_users": ["alice", "bob"],
        "telegram_home_channel": "-1001234567890",
        "devices": {
            "oneui-device": {
                "alias": "oneui-device",
                "ansible_host": "100.0.0.11",
                "device_usb_serial": "EXAMPLE-SERIAL-ONEUI",
                "device_lan_ip": "192.0.2.11",
                "device_label": "Example One UI phone",
                "ansible_port": 8022,
                "ansible_user": "termux",
                "stayturgid_automation_mode": "full",
                "device_phone_number": "+15550100011",
            },
        },
        "control_node": {
            "ssh_user": "operator",
            "lan_ip": "192.0.2.1",
            "tailscale_ip": "100.0.0.1",
        },
    }


def _write_json_file(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "   ",
        " /opt/operator",
        "/opt/operator ",
        "relative/home",
        "/opt/op\x00erator",
        "/opt/op\nerator",
        "/opt/op\u200berator",
        "/opt/op\u202eerator",
        "/opt/op\ud800erator",
        "/opt/op\u2028erator",
        "/opt/op\u2029erator",
    ],
)
def test_safe_home_rejects_invalid_values(monkeypatch: pytest.MonkeyPatch, bad_home: str | None) -> None:
    import os
    import pwd

    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: (_ for _ in ()).throw(AssertionError("pwd fallback forbidden")))
    fake_env: dict[str, str] = {} if bad_home is None else {"HOME": bad_home}
    monkeypatch.setattr(os, "environ", fake_env)
    assert si._safe_home() is None


def test_import_safe_without_home(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.util
    import pwd
    import sys

    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: (_ for _ in ()).throw(AssertionError("pwd fallback forbidden")))
    spec = importlib.util.spec_from_file_location("site_identity_no_home", si.__file__)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(spec.name, None)
    assert mod._CACHE_DIR is None
    assert mod._CACHE_FILE is None


def test_write_cache_mode_0600_and_no_leftover_tmp(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat

    cache_dir = tmp_path / "cache"
    cache_file = cache_dir / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_DIR", cache_dir)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)

    si.load_site_identity(inventory_path=fake_inventory)
    assert cache_file.is_file()
    assert stat.S_IMODE(cache_file.lstat().st_mode) == 0o600
    assert [p.name for p in cache_dir.iterdir()] == [".identity_cache.json"]


def test_write_cache_refuses_symlinked_ancestor(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    cache_dir = link_dir / "nested"
    cache_file = cache_dir / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_DIR", cache_dir)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)

    si.load_site_identity(inventory_path=fake_inventory)
    assert not (real_dir / "nested").exists()


def test_write_cache_cleans_temp_file_on_base_exception(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    cache_dir = tmp_path / "cache"
    cache_file = cache_dir / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_DIR", cache_dir)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)
    site = si.load_site_identity(inventory_path=fake_inventory)
    cache_file.unlink()

    def boom_fsync(_fd: int) -> None:
        raise KeyboardInterrupt("simulated interrupt")

    monkeypatch.setattr(os, "fsync", boom_fsync)
    with pytest.raises(KeyboardInterrupt, match="simulated interrupt"):
        si._write_cache(site, (fake_inventory,))
    assert list(cache_dir.iterdir()) == []


def test_write_cache_replaces_symlink_without_touching_target(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    victim = tmp_path / "victim.json"
    victim.write_text("KEEP_ME", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    cache_file = cache_dir / ".identity_cache.json"
    cache_file.symlink_to(victim)
    monkeypatch.setattr(si, "_CACHE_DIR", cache_dir)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)

    si.load_site_identity(inventory_path=fake_inventory)
    assert not cache_file.is_symlink()
    assert cache_file.is_file()
    assert victim.read_text(encoding="utf-8") == "KEEP_ME"


def test_write_cache_noop_when_cache_paths_none(fake_inventory: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    site = si.load_site_identity(inventory_path=fake_inventory)
    monkeypatch.setattr(si, "_CACHE_DIR", None)
    monkeypatch.setattr(si, "_CACHE_FILE", None)
    si._write_cache(site, (fake_inventory,))
    assert si._cache_fresh(fake_inventory) is False
    assert si._read_cache((fake_inventory,)) is None


@pytest.mark.parametrize(
    "raw",
    [
        "NaN",
        "Infinity",
        "-Infinity",
        "1e999",
        '{"a": 1, "a": 2}',
        '"\\ud800"',
        '{"\\ud800": "x"}',
        '{"a": ["\\udc00"]}',
        "[" * 65 + "]" * 65,
        '{"a": "' + "\ud800" + '"}',
    ],
)
def test_loads_strict_json_rejects_bad_inputs(raw: str) -> None:
    with pytest.raises(ValueError):
        si._loads_strict_json(raw, max_bytes=1024 * 1024)


def test_loads_strict_json_edge_cases() -> None:
    assert si._loads_strict_json('"\\ud83d\\ude00"', max_bytes=1024) == "\U0001f600"
    assert isinstance(si._loads_strict_json("[" * 64 + "]" * 64, max_bytes=1024), list)
    with pytest.raises(ValueError):
        si._loads_strict_json("{}", max_bytes=True)
    with pytest.raises(ValueError):
        si._loads_strict_json("{}", max_bytes=False)
    with pytest.raises(ValueError):
        si._loads_strict_json('{"k": "abcdef"}', max_bytes=5)


def test_read_cache_rejects_symlink_and_oversized_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inv = tmp_path / "hosts.yml"
    inv.write_text("# inv\n", encoding="utf-8")
    real_cache = tmp_path / "real.json"
    _write_json_file(real_cache, _good_cache_payload(inv))
    link_cache = tmp_path / ".identity_cache.json"
    link_cache.symlink_to(real_cache)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(si, "_CACHE_FILE", link_cache)

    assert si._cache_fresh(inv) is False
    assert si._read_cache((inv,)) is None

    big_cache = tmp_path / "big.json"
    big_cache.write_bytes(b" " * (si._MAX_CACHE_BYTES + 1))
    monkeypatch.setattr(si, "_CACHE_FILE", big_cache)
    assert si._read_cache((inv,)) is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_port", True),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_port", False),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_port", 0),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_port", 65536),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_port", "8022"),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_port", 8022.0),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_host", "bad host\n"),
        lambda p: p["devices"]["oneui-device"].__setitem__("ansible_host", "host\u202e.example"),
        lambda p: p["devices"]["oneui-device"].__setitem__("device_lan_ip", "not-an-ip"),
        lambda p: p["devices"]["oneui-device"].__setitem__("device_phone_number", "555-1234"),
        lambda p: p["devices"]["oneui-device"].__setitem__("device_label", "label\u200b"),
        lambda p: p["devices"]["oneui-device"].__setitem__("alias", "other-device"),
        lambda p: p["devices"]["oneui-device"].__setitem__("extra", "nope"),
        lambda p: p["devices"]["oneui-device"].pop("ansible_user"),
        lambda p: p.__setitem__("devices", {}),
        lambda p: p["control_node"].__setitem__("lan_ip", "not an ip"),
        lambda p: p["control_node"].__setitem__("tailscale_ip", "bad..host"),
        lambda p: p["control_node"].__setitem__("ssh_user", "op\x1b"),
        lambda p: p["control_node"].__setitem__("extra", "nope"),
        lambda p: p.__setitem__("telegram_allowed_users", "alice"),
        lambda p: p.__setitem__("telegram_allowed_users", ["alice\u202e"]),
        lambda p: p.__setitem__("telegram_allowed_users", [""]),
        lambda p: p.__setitem__("telegram_home_channel", 12345),
        lambda p: p.__setitem__("telegram_home_channel", "-100\n123"),
        lambda p: p.__setitem__("inventory_path", "/different/hosts.yml"),
        lambda p: p.__setitem__("unexpected", 1),
    ],
)
def test_read_cache_rejects_poisoned_payloads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutate: Any) -> None:
    inv = tmp_path / "hosts.yml"
    inv.write_text("# inv\n", encoding="utf-8")
    payload = _good_cache_payload(inv)
    mutate(payload)
    cache_file = tmp_path / ".identity_cache.json"
    _write_json_file(cache_file, payload)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)
    assert si._read_cache((inv,)) is None


def test_read_cache_rejects_duplicate_device_ip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inv = tmp_path / "hosts.yml"
    inv.write_text("# inv\n", encoding="utf-8")
    payload = _good_cache_payload(inv)
    second = dict(payload["devices"]["oneui-device"])
    second["alias"] = "stock-android-device"
    second["device_usb_serial"] = "EXAMPLE-SERIAL-STOCK"
    second["device_lan_ip"] = "192.0.2.12"
    payload["devices"]["stock-android-device"] = second
    cache_file = tmp_path / ".identity_cache.json"
    _write_json_file(cache_file, payload)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)
    assert si._read_cache((inv,)) is None


def test_read_cache_accepts_legacy_single_inventory_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inv = tmp_path / "hosts.yml"
    inv.write_text("# inv\n", encoding="utf-8")
    payload = _good_cache_payload(inv)
    del payload["inventory_paths"]
    cache_file = tmp_path / ".identity_cache.json"
    _write_json_file(cache_file, payload)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)
    site = si._read_cache((inv,))
    assert site is not None
    assert "oneui-device" in site.devices


def test_newest_mtime_ignores_symlink_loops_and_external_targets(tmp_path: Path) -> None:
    import os

    outside = tmp_path / "outside.yml"
    outside.write_text("outside\n", encoding="utf-8")
    future = time.time() + 10000
    os.utime(outside, (future, future))

    inv_dir = tmp_path / "inv"
    inv_dir.mkdir()
    real_file = inv_dir / "hosts.yml"
    real_file.write_text("inside\n", encoding="utf-8")
    base_time = time.time() - 100
    os.utime(real_file, (base_time, base_time))
    os.utime(inv_dir, (base_time, base_time))

    (inv_dir / "loop").symlink_to(inv_dir)
    (inv_dir / "escape.yml").symlink_to(outside)

    newest = si._newest_mtime((inv_dir,))
    assert newest < future


def test_ansible_listable_path_hardening(tmp_path: Path) -> None:
    import stat

    inv_dir = tmp_path / "inv"
    inv_dir.mkdir()
    example = inv_dir / "hosts.yml.example"
    example.write_text("all: {}\n", encoding="utf-8")
    gv = inv_dir / "group_vars"
    gv.mkdir()
    (gv / "all.yml").write_text("k: v\n", encoding="utf-8")
    outside = tmp_path / "secret.yml"
    outside.write_text("secret: true\n", encoding="utf-8")
    (gv / "evil.yml").symlink_to(outside)
    (gv / "loop_dir").symlink_to(gv)

    mat = tmp_path / "mat"
    listable = si._ansible_listable_path(example, tmp_dir=mat)
    assert stat.S_IMODE(listable.lstat().st_mode) == 0o600
    assert stat.S_IMODE((mat / "group_vars" / "all.yml").lstat().st_mode) == 0o600
    assert not (mat / "group_vars" / "evil.yml").exists()
    assert not (mat / "group_vars" / "loop_dir").exists()

    sym_example = tmp_path / "sym.yml.example"
    sym_example.symlink_to(example)
    with pytest.raises(OSError):
        si._ansible_listable_path(sym_example, tmp_dir=tmp_path / "mat2")

    big_example = tmp_path / "big.yml.example"
    big_example.write_bytes(b"a" * (si._MAX_INVENTORY_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="maximum allowed size"):
        si._ansible_listable_path(big_example, tmp_dir=tmp_path / "mat3")


def test_load_site_identity_cleans_up_temp_dir_on_success_and_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    example = tmp_path / "hosts.yml.example"
    example.write_text("all: {}\n", encoding="utf-8")
    created: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def track_mkdtemp(*args: Any, **kwargs: Any) -> str:
        path = real_mkdtemp(*args, **kwargs)
        created.append(Path(path))
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", track_mkdtemp)
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / "cache" / ".identity_cache.json")
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: _make_run_result(_GOOD_INVENTORY))

    si.load_site_identity(inventory_path=example, force_refresh=True)
    assert len(created) == 1
    assert not created[0].exists()

    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 1, "", "boom"))
    with pytest.raises(RuntimeError, match="ansible-inventory failed"):
        si.load_site_identity(inventory_path=example, force_refresh=True)
    assert len(created) == 2
    assert not created[1].exists()


def test_load_site_identity_subprocess_kwargs_and_sanitization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return _make_run_result(_GOOD_INVENTORY)

    monkeypatch.setattr(subprocess, "run", fake_run)
    si.load_site_identity(inventory_path=hosts_yml)
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["timeout"] == 30.0
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"

    noisy = "\x1b]52;c;secret\x07\x1b[31merr https://alice:s3cr3t@example.com/inv?token=xyz#frag\u202e\x00\u2028"
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 1, "", noisy))
    with pytest.raises(RuntimeError) as exc_info:
        si.load_site_identity(inventory_path=hosts_yml, force_refresh=True)
    msg = str(exc_info.value)
    assert "s3cr3t" not in msg
    assert "alice" not in msg
    assert "token=xyz" not in msg
    assert "#frag" not in msg
    assert "\x1b" not in msg
    assert "\u202e" not in msg
    assert "\u2028" not in msg
    assert "\x00" not in msg
    assert "https://example.com/inv" in msg

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess([], False, json.dumps(_GOOD_INVENTORY), ""),
    )
    with pytest.raises(RuntimeError, match="ansible-inventory failed"):
        si.load_site_identity(inventory_path=hosts_yml, force_refresh=True)

    def raise_timeout(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(cmd=["ansible-inventory"], timeout=30.0, output=b"", stderr=noisy.encode())

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    with pytest.raises(RuntimeError, match="timed out") as timeout_exc:
        si.load_site_identity(inventory_path=hosts_yml, force_refresh=True)
    assert "s3cr3t" not in str(timeout_exc.value)
    assert "https://example.com/inv" in str(timeout_exc.value)

    monkeypatch.setattr(
        subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 0, '{"a": 1, "a": 2}', "")
    )
    with pytest.raises(RuntimeError, match="Could not parse"):
        si.load_site_identity(inventory_path=hosts_yml, force_refresh=True)

    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 0, "[]", ""))
    with pytest.raises(RuntimeError, match="top-level value must be an object"):
        si.load_site_identity(inventory_path=hosts_yml, force_refresh=True)


def test_load_site_identity_rejects_nul_argument(tmp_path: Path) -> None:
    with pytest.raises((RuntimeError, ValueError)):
        si.load_site_identity(inventory_path=tmp_path / "bad\x00hosts.yml")


def test_parse_inventory_and_validators_hardening() -> None:
    for bad_port in (True, False, 0, 65536, 8022.0, "8022.5", "8022\u200b"):
        data = json.loads(json.dumps(_GOOD_INVENTORY))
        data["_meta"]["hostvars"]["oneui-device"]["ansible_port"] = bad_port
        with pytest.raises(ValueError, match="ansible_port"):
            si._parse_inventory(data)

    data_str_port = json.loads(json.dumps(_GOOD_INVENTORY))
    data_str_port["_meta"]["hostvars"]["oneui-device"]["ansible_port"] = "8022"
    assert si._parse_inventory(data_str_port).devices["oneui-device"].ansible_port == 8022

    data_unsafe = json.loads(json.dumps(_GOOD_INVENTORY))
    data_unsafe["_meta"]["hostvars"]["oneui-device"]["device_label"] = "bad\u202elabel"
    with pytest.raises(ValueError, match="Unsafe"):
        si._parse_inventory(data_unsafe)

    assert si._valid_hostname("node.example.com.") is True
    assert si._valid_hostname("node.example.com..") is False
    assert si._valid_hostname("node.example.com\n") is False
    assert si._valid_hostname("node\u200b.example.com") is False
    assert si._valid_ip("192.0.2.1") is True
    assert si._valid_ip(" 192.0.2.1") is False
    assert si._valid_ip("192.0.2.1\n") is False
    assert si._valid_ip("192.0.2.1\u200b") is False
    assert si._sanitize_output("https://u:pw@[2001:db8::1]:8443/p?tok=1#f") == "https://[2001:db8::1]:8443/p"


def test_safe_home_accepts_valid_absolute_path(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    monkeypatch.setattr(os, "environ", {"HOME": "/opt/example-home"})
    assert si._safe_home() == Path("/opt/example-home")


def test_write_cache_rejects_nan_and_skips_symlinked_group_vars(
    fake_inventory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache_dir = tmp_path / "cache"
    cache_file = cache_dir / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_DIR", cache_dir)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)
    bad_dev: dict[str, Any] = {
        "alias": "oneui-device",
        "ansible_host": "100.0.0.11",
        "device_usb_serial": "EXAMPLE-SERIAL-ONEUI",
        "device_lan_ip": "192.0.2.11",
        "device_label": "label",
        "ansible_port": float("nan"),
        "ansible_user": "termux",
        "stayturgid_automation_mode": "full",
    }
    bad_site = si.Site(
        telegram_allowed_users=(),
        telegram_home_channel="",
        devices={"oneui-device": si.Device(**bad_dev)},
        control_node=si.ControlNode(ssh_user="operator", lan_ip="192.0.2.1", tailscale_ip="100.0.0.1"),
    )
    si._write_cache(bad_site, (fake_inventory,))
    assert not cache_file.exists()

    inv_dir = tmp_path / "sym_gv_inv"
    inv_dir.mkdir()
    example = inv_dir / "hosts.yml.example"
    example.write_text("all: {}\n", encoding="utf-8")
    real_gv = tmp_path / "real_gv"
    real_gv.mkdir()
    (real_gv / "all.yml").write_text("secret: true\n", encoding="utf-8")
    (inv_dir / "group_vars").symlink_to(real_gv)
    mat = tmp_path / "mat_sym_gv"
    si._ansible_listable_path(example, tmp_dir=mat)
    assert not (mat / "group_vars").exists()


def test_load_site_identity_wraps_subprocess_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hosts_yml = tmp_path / "hosts.yml"
    hosts_yml.write_text("# dummy\n", encoding="utf-8")
    monkeypatch.setattr(si, "_CACHE_DIR", tmp_path)
    monkeypatch.setattr(si, "_CACHE_FILE", tmp_path / ".identity_cache.json")
    for exc in (OSError("missing binary"), ValueError("bad arg"), OverflowError("bad timeout")):

        def _boom(*_a: Any, _exc: Exception = exc, **_kw: Any) -> subprocess.CompletedProcess:
            raise _exc

        monkeypatch.setattr(subprocess, "run", _boom)
        with pytest.raises(RuntimeError, match="failed to execute"):
            si.load_site_identity(inventory_path=hosts_yml, force_refresh=True)


def test_open_dir_secure_macos_root_symlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import stat
    import sys

    fake_root = tmp_path / "macroot"
    for name in ("var", "tmp", "etc", "custom"):
        target = fake_root / "private" / name / "folders" / "ab"
        target.mkdir(parents=True)
        (fake_root / name).symlink_to(f"private/{name}")

    # Non-root-level var symlink inside /sub must still be refused.
    sub_dir = fake_root / "sub"
    (sub_dir / "private" / "var").mkdir(parents=True)
    (sub_dir / "var").symlink_to("private/var")

    # Wrong-target root symlink and symlinked private/var target must be refused.
    (fake_root / "private" / "other").mkdir(parents=True)
    bad_root = tmp_path / "badroot"
    (bad_root / "private" / "other").mkdir(parents=True)
    (bad_root / "var").symlink_to("private/other")

    sym_priv_root = tmp_path / "symprivroot"
    (sym_priv_root / "private").mkdir(parents=True)
    (sym_priv_root / "real_var").mkdir(parents=True)
    (sym_priv_root / "private" / "var").symlink_to("../real_var")
    (sym_priv_root / "var").symlink_to("private/var")

    abs_target_root = tmp_path / "absroot"
    (abs_target_root / "private" / "var" / "folders" / "ab").mkdir(parents=True)
    (abs_target_root / "var").symlink_to("/private/var")

    real_open = os.open
    real_lstat = os.lstat

    def install_root(root_path: Path, *, platform: str, uid: int) -> None:
        monkeypatch.setattr(sys, "platform", platform)

        def fake_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
            if dir_fd is None and path == "/":
                return real_open(str(root_path), flags, mode)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        def fake_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
            st = real_lstat(path, dir_fd=dir_fd)
            if dir_fd is not None and stat.S_ISLNK(st.st_mode):
                vals = list(st)
                vals[4] = uid
                return os.stat_result(vals)
            return st

        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "lstat", fake_lstat)

    install_root(fake_root, platform="darwin", uid=0)
    for name in ("var", "tmp", "etc"):
        fd = si._open_dir_secure(Path(f"/{name}/folders/ab"), create=False)
        try:
            expected_st = os.stat(fake_root / "private" / name / "folders" / "ab")
            got_st = os.fstat(fd)
            assert (got_st.st_dev, got_st.st_ino) == (expected_st.st_dev, expected_st.st_ino)
        finally:
            os.close(fd)

    created_fd = si._open_dir_secure(Path("/var/folders/ab/newchild"), create=True)
    os.close(created_fd)
    assert (fake_root / "private" / "var" / "folders" / "ab" / "newchild").is_dir()

    # Non-system root symlink, nested var symlink, non-root uid, and non-darwin must fail.
    with pytest.raises(OSError, match="Refusing symlinked path component"):
        si._open_dir_secure(Path("/custom/folders/ab"), create=False)
    with pytest.raises(OSError, match="Refusing symlinked path component"):
        si._open_dir_secure(Path("/sub/var"), create=False)

    install_root(fake_root, platform="darwin", uid=1000)
    with pytest.raises(OSError, match="Refusing symlinked path component"):
        si._open_dir_secure(Path("/var/folders/ab"), create=False)

    install_root(fake_root, platform="linux", uid=0)
    with pytest.raises(OSError, match="Refusing symlinked path component"):
        si._open_dir_secure(Path("/var/folders/ab"), create=False)

    install_root(bad_root, platform="darwin", uid=0)
    with pytest.raises(OSError, match="Refusing symlinked path component"):
        si._open_dir_secure(Path("/var"), create=False)

    install_root(sym_priv_root, platform="darwin", uid=0)
    with pytest.raises(OSError):
        si._open_dir_secure(Path("/var"), create=False)

    install_root(abs_target_root, platform="darwin", uid=0)
    abs_fd = si._open_dir_secure(Path("/var/folders/ab"), create=False)
    try:
        expected_st = os.stat(abs_target_root / "private" / "var" / "folders" / "ab")
        got_st = os.fstat(abs_fd)
        assert (got_st.st_dev, got_st.st_ino) == (expected_st.st_dev, expected_st.st_ino)
    finally:
        os.close(abs_fd)


def test_materialize_ansible_listable_path_resolves_mkdtemp_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    import tempfile

    example = tmp_path / "hosts.yml.example"
    example.write_text("all: {}\n", encoding="utf-8")

    private_var = tmp_path / "private" / "var"
    private_var.mkdir(parents=True)
    fake_var = tmp_path / "var"
    fake_var.symlink_to(private_var)

    def fake_mkdtemp(prefix: str = "") -> str:
        created = private_var / f"{prefix}sim"
        created.mkdir()
        return str(fake_var / created.name)

    monkeypatch.setattr(tempfile, "mkdtemp", fake_mkdtemp)
    listable, created_dir = si._materialize_ansible_listable_path(example)
    try:
        assert created_dir == (private_var / "stayturgid-inv-sim").resolve(strict=True)
        assert listable == created_dir / "hosts.yml"
        assert listable.is_file()
    finally:
        if created_dir is not None:
            shutil.rmtree(created_dir, ignore_errors=True)

    # User-supplied symlinked tmp_dir must still be rejected.
    with pytest.raises(OSError, match="Refusing symlinked path component"):
        si._materialize_ansible_listable_path(example, tmp_dir=fake_var / "user-mat")


def test_control_node_hostname_cache_roundtrip_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inv = tmp_path / "hosts.yml"
    inv.write_text("# inv\n", encoding="utf-8")
    data = json.loads(json.dumps(_GOOD_INVENTORY))
    for host_vars in data["_meta"]["hostvars"].values():
        host_vars["stayturgid_mac_peer"] = {
            "user": "op",
            "lan": "mac.local",
            "tailscale": "mac.ts.net",
        }
        host_vars["stayturgid_control_ssh_user"] = "op"

    site = si._parse_inventory(data)
    assert site.control_node == si.ControlNode(ssh_user="op", lan_ip="mac.local", tailscale_ip="mac.ts.net")

    cache_dir = tmp_path / "cache"
    cache_file = cache_dir / ".identity_cache.json"
    monkeypatch.setattr(si, "_CACHE_DIR", cache_dir)
    monkeypatch.setattr(si, "_CACHE_FILE", cache_file)
    si._write_cache(site, (inv,))
    cached = si._read_cache((inv,))
    assert cached is not None
    assert cached.control_node == site.control_node

    for field, bad_val in (
        ("lan", "not an ip"),
        ("lan", "bad..host"),
        ("tailscale", "bad host"),
        ("tailscale", "-bad"),
    ):
        bad_data = json.loads(json.dumps(data))
        bad_data["_meta"]["hostvars"]["oneui-device"]["stayturgid_mac_peer"][field] = bad_val
        with pytest.raises(ValueError, match="Control node has invalid"):
            si._parse_inventory(bad_data)


def test_sanitize_output_dcs_bare_esc_and_non_rfc_urls() -> None:
    assert si._sanitize_output("a\x1bP1;2qdata\x1b\\b") == "ab"
    assert si._sanitize_output("a\x1bP1;2qdata\x07b") == "ab"
    assert si._sanitize_output("a\x1bP1;2qdata") == "a"
    assert si._sanitize_output("a\x1bMb") == "ab"
    assert si._sanitize_output("a\x90qdata\x9cb") == "ab"
    assert si._sanitize_output("https://u:p/w@ex.com/p?t=1#f") == "https://ex.com/p"
    assert si._sanitize_output("https://u:123/a/b@ex.com/p?t=1#f") == "https://ex.com/p"
    assert si._sanitize_output("https://u:123/@ex.com/p?t=1#f") == "https://ex.com/p"
    assert si._sanitize_output("https://u:123/@localhost/p?t=1#f") == "https://localhost/p"
    assert si._sanitize_output("https://u:123/@127.0.0.1:8080/p?t=1#f") == "https://127.0.0.1:8080/p"
    assert si._sanitize_output("https://u:123/a/b@intranet/p?t=1#f") == "https://intranet/p"
    assert si._sanitize_output("https://u:p/w@[2001:db8::1]:8443/p?t=1#f") == "https://[2001:db8::1]:8443/p"
    assert si._sanitize_output("https://u:" + "9" * 5000 + "/w@ex.com/p?t=1#f") == "https://ex.com/p"
    assert si._sanitize_output("https://host:8080/@alice/r?t=1#f") == "https://host:8080/@alice/r"
    assert (
        si._sanitize_output("https://example.com:8080/@example.org/x?t=1#f")
        == "https://example.com:8080/@example.org/x"
    )
    assert si._sanitize_output("https://medium.com/@alice/post?t=1#f") == "https://medium.com/@alice/post"
