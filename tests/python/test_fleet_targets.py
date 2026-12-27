"""Regression coverage for inventory-backed offline target selection."""

from __future__ import annotations

import json
import math
import subprocess
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from control.lib import fleet_targets


def test_resolve_hosts_default_skips_offline(monkeypatch, capsys) -> None:
    data = {
        "stayturgid": {"hosts": {"s24": {}, "p7a": {}, "hd8": {}}},
        "_meta": {"hostvars": {"p7a": {"stayturgid_fleet_status": "offline"}}},
    }
    monkeypatch.setattr(fleet_targets, "inventory_list", lambda _root: data)

    assert fleet_targets.resolve_hosts([], repo_root=Path("."), command_name="cf-run") == ["s24", "hd8"]
    assert "cf-run: skipping offline host(s) p7a" in capsys.readouterr().err


def test_resolve_hosts_explicit_is_override(monkeypatch) -> None:
    monkeypatch.setattr(
        fleet_targets,
        "inventory_list",
        lambda _root: (_ for _ in ()).throw(AssertionError("explicit target must not load inventory")),
    )

    assert fleet_targets.resolve_hosts(["p7a"], repo_root=Path("."), command_name="rollout.py") == ["p7a"]


class _FakeContext:
    def inventory_args(self) -> list[str]:
        return ["-i", "inventory.yml"]


def _stub_inventory_deps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fleet_targets, "resolve_ansible_context", lambda _root: _FakeContext())
    monkeypatch.setattr(fleet_targets, "require_inventory", lambda _ctx: None)
    monkeypatch.setattr(fleet_targets, "resolved_env", lambda _root: {"ANSIBLE_CONFIG": "ansible.cfg"})


def test_parse_inventory_hosts_dict_and_list_and_dedup() -> None:
    assert fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": {"s24": {}, "p7a": {}, "hd8": {}}}}) == [
        "s24",
        "p7a",
        "hd8",
    ]
    assert fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": ["s24", "p7a", "s24", "hd8", "p7a"]}}) == [
        "s24",
        "p7a",
        "hd8",
    ]
    assert fleet_targets.parse_inventory_hosts({"custom": {"hosts": ("a", "b", "a")}}, group="custom") == ["a", "b"]


@pytest.mark.parametrize("bad_data", [None, [], "stayturgid", 42])
def test_parse_inventory_hosts_rejects_non_mapping_data(bad_data: Any) -> None:
    with pytest.raises(ValueError, match="mapping"):
        fleet_targets.parse_inventory_hosts(bad_data)


@pytest.mark.parametrize("bad_group", ["", "   ", "bad\ngroup", "bad\x1bgroup", "bad\x7fgroup", None, 123])
def test_parse_inventory_hosts_rejects_bad_group(bad_group: Any) -> None:
    with pytest.raises(ValueError, match="group name"):
        fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": []}}, group=bad_group)


def test_parse_inventory_hosts_missing_group_or_hosts_raises_key_error() -> None:
    with pytest.raises(KeyError):
        fleet_targets.parse_inventory_hosts({}, group="stayturgid")
    with pytest.raises(KeyError):
        fleet_targets.parse_inventory_hosts({"stayturgid": {}}, group="stayturgid")


@pytest.mark.parametrize("bad_group_value", [None, [], "hosts", 7])
def test_parse_inventory_hosts_rejects_non_mapping_group_entry(bad_group_value: Any) -> None:
    with pytest.raises(ValueError, match="must be a mapping"):
        fleet_targets.parse_inventory_hosts({"stayturgid": bad_group_value})


@pytest.mark.parametrize(
    "bad_hosts",
    ["s24", b"s24", bytearray(b"s24"), memoryview(b"s24"), {"s24"}, None, 123],
)
def test_parse_inventory_hosts_rejects_non_collection_or_bare_string_hosts(bad_hosts: Any) -> None:
    with pytest.raises(ValueError, match="mapping or sequence"):
        fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": bad_hosts}})


@pytest.mark.parametrize(
    "bad_host",
    ["", "   ", " s24", "s24 ", "s24 hd8", "s24\thd8", "s24\nhd8", "s24\x1b[31m", "s24\x7f", None, 42],
)
def test_parse_inventory_hosts_rejects_invalid_host_names(bad_host: Any) -> None:
    with pytest.raises(ValueError, match="invalid host name"):
        fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": [bad_host]}})


def test_inventory_list_uses_safe_subprocess_kwargs_and_valid_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_inventory_deps(monkeypatch)
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return SimpleNamespace(stdout='{"stayturgid": {"hosts": {"s24": {}}}}')

    monkeypatch.setattr(fleet_targets.subprocess, "run", fake_run)

    parsed = fleet_targets.inventory_list(Path("."), timeout=30)

    assert parsed == {"stayturgid": {"hosts": {"s24": {}}}}
    assert seen["cmd"] == ["ansible-inventory", "-i", "inventory.yml", "--list"]
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["capture_output"] is True
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"
    assert seen["kwargs"]["check"] is True
    assert seen["kwargs"]["timeout"] == 30.0
    assert seen["kwargs"]["cwd"] == Path(".")


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, "30", 0, 0.0, -1, -0.1, math.nan, math.inf, -math.inf, 3601.0, 10**400],
)
def test_inventory_list_rejects_invalid_timeouts(monkeypatch: pytest.MonkeyPatch, bad_timeout: Any) -> None:
    _stub_inventory_deps(monkeypatch)
    monkeypatch.setattr(
        fleet_targets.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("subprocess.run must not be called")),
    )

    with pytest.raises(ValueError, match="timeout"):
        fleet_targets.inventory_list(Path("."), timeout=bad_timeout)


class _BytesPathLike:
    def __fspath__(self) -> bytes:
        return b"repo/root"


@pytest.mark.parametrize("bad_root", ["", "   ", "repo\x00root", b".", _BytesPathLike(), None, 123])
def test_inventory_list_rejects_invalid_repo_root(monkeypatch: pytest.MonkeyPatch, bad_root: Any) -> None:
    _stub_inventory_deps(monkeypatch)
    monkeypatch.setattr(
        fleet_targets.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("subprocess.run must not be called")),
    )

    with pytest.raises(ValueError, match="repo_root"):
        fleet_targets.inventory_list(bad_root)


def test_inventory_list_rejects_oversized_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_inventory_deps(monkeypatch)
    oversized = "a" * (fleet_targets._MAX_INVENTORY_BYTES + 1)
    monkeypatch.setattr(fleet_targets.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout=oversized))

    with pytest.raises(ValueError, match="exceeds"):
        fleet_targets.inventory_list(Path("."))


def test_inventory_list_rejects_invalid_json_and_recursion_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_inventory_deps(monkeypatch)
    monkeypatch.setattr(fleet_targets.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout="{bad"))
    with pytest.raises(ValueError, match="invalid ansible-inventory JSON"):
        fleet_targets.inventory_list(Path("."))

    def raise_recursion(_raw: str) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(fleet_targets.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout="{}"))
    monkeypatch.setattr(json, "loads", raise_recursion)
    with pytest.raises(ValueError, match="invalid ansible-inventory JSON"):
        fleet_targets.inventory_list(Path("."))


def test_inventory_list_rejects_non_dict_json(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_inventory_deps(monkeypatch)
    monkeypatch.setattr(fleet_targets.subprocess, "run", lambda *_args, **_kwargs: SimpleNamespace(stdout="[]"))

    with pytest.raises(ValueError, match="must be an object"):
        fleet_targets.inventory_list(Path("."))


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        "not-a-dict",
        {},
        {"_meta": None},
        {"_meta": []},
        {"_meta": {}},
        {"_meta": {"hostvars": None}},
        {"_meta": {"hostvars": []}},
        {"_meta": {"hostvars": {"s24": None, "p7a": "offline", "hd8": []}}},
    ],
)
def test_offline_hosts_handles_non_mapping_shapes(data: Any) -> None:
    assert fleet_targets.offline_hosts(data, ["s24", "p7a", "hd8"]) == []


@pytest.mark.parametrize("bad_hosts", ["s24", b"s24", bytearray(b"s24"), memoryview(b"s24"), None, 123])
def test_offline_hosts_rejects_bare_string_or_non_iterable(bad_hosts: Any) -> None:
    with pytest.raises(ValueError, match="iterable"):
        fleet_targets.offline_hosts({}, bad_hosts)


@pytest.mark.parametrize("bad_hosts", ["p7a", b"p7a", bytearray(b"p7a"), memoryview(b"p7a"), None, 123])
def test_resolve_hosts_rejects_bare_string_or_non_iterable(bad_hosts: Any) -> None:
    with pytest.raises(ValueError, match="iterable"):
        fleet_targets.resolve_hosts(bad_hosts, repo_root=Path("."), command_name="cf-run")


@pytest.mark.parametrize("bad_host", ["", " p7a", "p7a hd8", "p7a\n", "p7a\x1b[31m", 123])
def test_resolve_hosts_rejects_invalid_explicit_host(monkeypatch: pytest.MonkeyPatch, bad_host: Any) -> None:
    monkeypatch.setattr(
        fleet_targets,
        "inventory_list",
        lambda _root: (_ for _ in ()).throw(AssertionError("explicit target must not load inventory")),
    )
    with pytest.raises(ValueError, match="invalid host name"):
        fleet_targets.resolve_hosts([bad_host], repo_root=Path("."), command_name="cf-run")


def test_resolve_hosts_accepts_generator_explicit_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fleet_targets,
        "inventory_list",
        lambda _root: (_ for _ in ()).throw(AssertionError("explicit target must not load inventory")),
    )
    assert fleet_targets.resolve_hosts((h for h in ["p7a", "s24"]), repo_root=Path("."), command_name="cf-run") == [
        "p7a",
        "s24",
    ]


def test_resolve_hosts_sanitizes_control_chars_in_stderr(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    data = {
        "stayturgid": {"hosts": {"s24": {}, "p7a": {}, "hd8": {}}},
        "_meta": {"hostvars": {"p7a": {"stayturgid_fleet_status": "offline"}}},
    }
    monkeypatch.setattr(fleet_targets, "inventory_list", lambda _root: data)
    monkeypatch.setattr(fleet_targets, "offline_hosts", lambda _data, _hosts: ["p7a\x1b[2J\nbad"])

    result = fleet_targets.resolve_hosts([], repo_root=Path("."), command_name="cf\x1b[31m\nrun\ttool\x7f")
    stderr = capsys.readouterr().err

    assert result == ["s24", "p7a", "hd8"]
    assert "\x1b" not in stderr
    assert "\x7f" not in stderr
    assert "\n" == stderr[-1] and stderr.count("\n") == 1
    assert stderr.startswith("cf [31m run tool: skipping offline host(s) p7a [2J bad ")


@pytest.mark.parametrize("bad_host", ["-", "--", "-oProxyCommand=id", "-v"])
def test_parse_inventory_hosts_rejects_leading_dash_host_names(bad_host: str) -> None:
    with pytest.raises(ValueError, match="must not start with '-'"):
        fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": [bad_host]}})
    with pytest.raises(ValueError, match="must not start with '-'"):
        fleet_targets.parse_inventory_hosts({"stayturgid": {"hosts": {bad_host: {}}}})


@pytest.mark.parametrize("bad_host", ["-", "--", "-oProxyCommand=id", "-v"])
def test_resolve_hosts_rejects_leading_dash_explicit_host(monkeypatch: pytest.MonkeyPatch, bad_host: str) -> None:
    monkeypatch.setattr(
        fleet_targets,
        "inventory_list",
        lambda _root: (_ for _ in ()).throw(AssertionError("explicit target must not load inventory")),
    )
    with pytest.raises(ValueError, match="must not start with '-'"):
        fleet_targets.resolve_hosts([bad_host], repo_root=Path("."), command_name="cf-run")


def test_resolve_hosts_rejects_leading_dash_inventory_host(monkeypatch: pytest.MonkeyPatch) -> None:
    data: dict[str, Any] = {"stayturgid": {"hosts": {"s24": {}, "-oProxyCommand=id": {}}}}
    monkeypatch.setattr(fleet_targets, "inventory_list", lambda _root: data)
    with pytest.raises(ValueError, match="must not start with '-'"):
        fleet_targets.resolve_hosts([], repo_root=Path("."), command_name="cf-run")


@pytest.mark.parametrize(
    "bad_hosts",
    [{}, {"p7a": {}}, {"p7a": {"stayturgid_fleet_status": "offline"}}, MappingProxyType({"p7a": {}})],
)
def test_offline_hosts_rejects_mapping(bad_hosts: Any) -> None:
    with pytest.raises(ValueError, match="non-mapping iterable"):
        fleet_targets.offline_hosts(
            {"_meta": {"hostvars": {"p7a": {"stayturgid_fleet_status": "offline"}}}},
            bad_hosts,
        )


@pytest.mark.parametrize("bad_hosts", [{}, {"p7a": {}}, MappingProxyType({"p7a": {}})])
def test_resolve_hosts_rejects_mapping(monkeypatch: pytest.MonkeyPatch, bad_hosts: Any) -> None:
    monkeypatch.setattr(
        fleet_targets,
        "inventory_list",
        lambda _root: (_ for _ in ()).throw(AssertionError("invalid explicit_hosts must not load inventory")),
    )
    with pytest.raises(ValueError, match="non-mapping iterable"):
        fleet_targets.resolve_hosts(bad_hosts, repo_root=Path("."), command_name="cf-run")
