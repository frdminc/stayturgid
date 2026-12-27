"""Unit tests for control/bin/ensure_et_mac.py and control/bin/check_et_mac.py."""

from __future__ import annotations

import argparse
import importlib.util
import runpy
import socket
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENSURE_PATH = ROOT / "control" / "bin" / "ensure_et_mac.py"
CHECK_PATH = ROOT / "control" / "bin" / "check_et_mac.py"

sys.path.insert(0, str(ROOT / "control" / "lib"))
import et_mac as em


def _load_script(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ensure_et_mac = _load_script("ensure_et_mac_cli_test", ENSURE_PATH)
check_et_mac = _load_script("check_et_mac_cli_test", CHECK_PATH)


def _stub_ensure_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """Stub external dependencies for ensure_et_mac.main() and record calls."""
    monkeypatch.delenv("STAYTURGID_CONTROL_ET_PORT", raising=False)
    monkeypatch.delenv("STAYTURGID_CONTROL_TAILSCALE_IP", raising=False)
    monkeypatch.delenv("STAYTURGID_CONTROL_LAN_IP", raising=False)

    ak = tmp_path / "authorized_keys"
    calls: dict[str, Any] = {
        "facts": [],
        "collected": [],
        "applied": [],
        "listening_ports": [],
        "ak": ak,
    }
    monkeypatch.setattr(ensure_et_mac, "_detect_tailscale_ip", lambda: "100.64.0.1")
    monkeypatch.setattr(ensure_et_mac, "_detect_lan_ip", lambda: "192.0.2.10")
    monkeypatch.setattr(socket, "gethostname", lambda: "workstation.local")
    monkeypatch.setattr(em, "hosts_from_devices_conf", lambda: ["oneui-device"])

    def _merge_facts(**kwargs: Any) -> dict[str, Any]:
        calls["facts"].append(kwargs)
        return dict(kwargs)

    def _collect(host: str) -> tuple[bool, str]:
        calls["collected"].append(host)
        return True, f"ssh-ed25519 AAAATEST {host}-fleet"

    def _apply(path: Path | None, keys: list[str] | None = None) -> bool:
        calls["applied"].append((path, keys))
        return True

    def _listening(port: int = em.DEFAULT_ET_PORT, host: str = "127.0.0.1") -> bool:
        calls["listening_ports"].append(port)
        return True

    monkeypatch.setattr(em, "merge_control_facts", _merge_facts)
    monkeypatch.setattr(em, "collect_fleet_pubkey", _collect)
    monkeypatch.setattr(em, "list_cached_pubkeys", lambda: ["ssh-ed25519 AAAATEST oneui-device-fleet"])
    monkeypatch.setattr(em, "apply_authorized_keys", _apply)
    monkeypatch.setattr(em, "etserver_listening", _listening)
    monkeypatch.setattr(em, "etserver_launchd_running", lambda: True)
    monkeypatch.setattr(
        em,
        "load_control_facts",
        lambda: {"user": "operator", "tailscale_ip": "100.64.0.1", "lan_ip": "192.0.2.10"},
    )
    return calls


def _stub_check_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """Stub external dependencies for check_et_mac.main() and return state dict."""
    ak = tmp_path / "authorized_keys"
    ak.write_text(
        f"{em.AK_BEGIN}\n"
        "ssh-ed25519 AAAATEST oneui-device-fleet\n"
        f"{em.AK_END}\n"
        'command="/help" ssh-ed25519 AAAAPEER fireos-device-peerhelp\n',
        encoding="utf-8",
    )
    state: dict[str, Any] = {"listening_ports": [], "ak": ak}

    def _listening(port: int = em.DEFAULT_ET_PORT, host: str = "127.0.0.1") -> bool:
        state["listening_ports"].append(port)
        return True

    monkeypatch.setattr(em, "load_control_facts", lambda: {})
    monkeypatch.setattr(em, "etserver_listening", _listening)
    monkeypatch.setattr(em, "etserver_launchd_running", lambda: True)
    monkeypatch.setattr(em, "list_cached_pubkeys", lambda: ["ssh-ed25519 AAAATEST oneui-device-fleet"])
    monkeypatch.setattr(em, "default_authorized_keys", lambda: ak)
    return state


# --- ensure_et_mac.py --------------------------------------------------------


def test_ensure_default_collect_apply_and_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    rc = ensure_et_mac.main([])
    out = capsys.readouterr()
    assert rc == 0
    assert calls["collected"] == ["oneui-device"]
    assert calls["applied"] == [(None, ["ssh-ed25519 AAAATEST oneui-device-fleet"])]
    assert calls["listening_ports"] == [em.DEFAULT_ET_PORT]
    assert "OK collect oneui-device: oneui-device-fleet" in out.out
    assert "OK authorized_keys updated (1 fleet keys)" in out.out
    assert "etserver port=2022 listen=yes launchd=yes keys=1 user=operator ts=100.64.0.1 lan=192.0.2.10" in out.out
    assert out.err == ""


def test_ensure_all_flags(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    ak = calls["ak"]
    rc = ensure_et_mac.main(
        [
            "--hosts",
            "host-a, host-b ,",
            "--user",
            "alice",
            "--tailscale-ip",
            "100.64.0.9",
            "--lan-ip",
            "192.0.2.9",
            "--et-port",
            "2202",
            "--authorized-keys",
            str(ak),
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    assert calls["facts"] == [
        {
            "user": "alice",
            "tailscale_ip": "100.64.0.9",
            "lan_ip": "192.0.2.9",
            "et_port": 2202,
            "aliases": ["mac", "macbook", "workstation"],
            "identity": em.FLEET_IDENTITY,
            "hostname": "workstation.local",
        }
    ]
    assert calls["collected"] == ["host-a", "host-b"]
    assert calls["applied"] == [(ak, ["ssh-ed25519 AAAATEST oneui-device-fleet"])]
    assert calls["listening_ports"] == [2202]
    assert "etserver port=2202 listen=yes launchd=yes keys=1" in out.out


def test_ensure_apply_only_and_collect_only(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    rc_apply = ensure_et_mac.main(["--apply-only", "--authorized-keys", str(calls["ak"])])
    out_apply = capsys.readouterr()
    assert rc_apply == 0
    assert calls["collected"] == []
    assert len(calls["applied"]) == 1
    assert "etserver port=2022" in out_apply.out

    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    rc_collect = ensure_et_mac.main(["--collect-only", "--hosts", "host-a"])
    out_collect = capsys.readouterr()
    assert rc_collect == 0
    assert calls["collected"] == ["host-a"]
    assert calls["applied"] == []
    assert calls["listening_ports"] == []
    assert "etserver port=" not in out_collect.out


def test_ensure_warnings_and_launchd_states(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _stub_ensure_defaults(monkeypatch, tmp_path)
    monkeypatch.setattr(em, "hosts_from_devices_conf", lambda: [])
    monkeypatch.setattr(em, "list_cached_pubkeys", lambda: [])
    monkeypatch.setattr(em, "apply_authorized_keys", lambda path, keys: False)
    monkeypatch.setattr(em, "etserver_launchd_running", lambda: False)
    rc = ensure_et_mac.main([])
    out = capsys.readouterr()
    assert rc == 0
    assert "WARN: no hosts in devices.conf and --hosts empty" in out.err
    assert "WARN: no cached fleet pubkeys" in out.err
    assert "OK authorized_keys unchanged (0 fleet keys)" in out.out
    assert "launchd=no" in out.out

    monkeypatch.setattr(em, "hosts_from_devices_conf", lambda: ["host-a"])
    monkeypatch.setattr(em, "collect_fleet_pubkey", lambda host: (False, "ssh failed"))
    monkeypatch.setattr(em, "etserver_launchd_running", lambda: None)
    rc2 = ensure_et_mac.main([])
    out2 = capsys.readouterr()
    assert rc2 == 0
    assert "WARN collect host-a: ssh failed" in out2.err
    assert "launchd=?" in out2.out


@pytest.mark.parametrize(
    ("listening", "keys", "expected_rc"),
    [
        (True, ["ssh-ed25519 AAAATEST oneui-device-fleet"], 0),
        (False, ["ssh-ed25519 AAAATEST oneui-device-fleet"], 1),
        (True, [], 1),
        (False, [], 1),
    ],
)
def test_ensure_check_mode(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    listening: bool,
    keys: list[str],
    expected_rc: int,
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    monkeypatch.setattr(em, "etserver_listening", lambda port=em.DEFAULT_ET_PORT, host="127.0.0.1": listening)
    monkeypatch.setattr(em, "list_cached_pubkeys", lambda: keys)
    rc = ensure_et_mac.main(["--check"])
    out = capsys.readouterr()
    assert rc == expected_rc
    assert calls["collected"] == []
    assert calls["applied"] == []
    assert ("listen=yes" if listening else "listen=NO") in out.out
    assert f"keys={len(keys)}" in out.out


@pytest.mark.parametrize("bad_port", ["", "   ", "abc", "22.5", "0", "-1", "65536", "70000"])
def test_ensure_invalid_env_port_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bad_port: str,
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    monkeypatch.setenv("STAYTURGID_CONTROL_ET_PORT", bad_port)
    rc = ensure_et_mac.main([])
    out = capsys.readouterr()
    assert rc == 2
    assert "ERROR:" in out.err
    assert "STAYTURGID_CONTROL_ET_PORT" in out.err
    assert calls["facts"] == []


@pytest.mark.parametrize("bad_port", ["", "   ", "abc", "22.5", "0", "-1", "65536", "70000"])
def test_ensure_invalid_cli_port_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bad_port: str,
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    rc = ensure_et_mac.main(["--et-port", bad_port])
    out = capsys.readouterr()
    assert rc == 2
    assert "ERROR:" in out.err
    assert "--et-port" in out.err
    assert calls["facts"] == []


def test_ensure_valid_env_port_and_cli_override(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    monkeypatch.setenv("STAYTURGID_CONTROL_ET_PORT", " 2345 ")
    assert ensure_et_mac.main(["--check"]) == 0
    assert calls["facts"][-1]["et_port"] == 2345
    assert calls["listening_ports"][-1] == 2345

    monkeypatch.setenv("STAYTURGID_CONTROL_ET_PORT", "invalid")
    assert ensure_et_mac.main(["--check", "--et-port", "1"]) == 0
    assert calls["facts"][-1]["et_port"] == 1
    assert ensure_et_mac.main(["--check", "--et-port", "65535"]) == 0
    assert calls["facts"][-1]["et_port"] == 65535


@pytest.mark.parametrize(
    ("hostname", "expected_aliases"),
    [
        ("workstation.example.com", ["mac", "macbook", "workstation"]),
        ("mac.local", ["mac", "macbook"]),
        ("macbook.local", ["mac", "macbook"]),
        ("", ["mac", "macbook"]),
    ],
)
def test_ensure_aliases_deduplicated_preserving_order(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    hostname: str,
    expected_aliases: list[str],
) -> None:
    calls = _stub_ensure_defaults(monkeypatch, tmp_path)
    monkeypatch.setattr(socket, "gethostname", lambda: hostname)
    assert ensure_et_mac.main(["--check"]) == 0
    assert calls["facts"][0]["aliases"] == expected_aliases
    assert calls["facts"][0]["hostname"] == hostname


def test_detect_lan_ip_closes_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []

    class FakeSocket:
        def __init__(self, family: int, kind: int) -> None:
            self.family = family
            self.kind = kind
            self._ip = "192.0.2.42"
            self._fail_connect = False

        def __enter__(self) -> FakeSocket:
            events.append("enter")
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            events.append("exit")

        def connect(self, addr: tuple[str, int]) -> None:
            if self._fail_connect:
                raise OSError("network unreachable")

        def getsockname(self) -> tuple[str, int]:
            return (self._ip, 12345)

    def _factory(family: int, kind: int) -> FakeSocket:
        return FakeSocket(family, kind)

    monkeypatch.setattr(socket, "socket", _factory)
    assert ensure_et_mac._detect_lan_ip() == "192.0.2.42"
    assert events == ["enter", "exit"]

    def _loopback_factory(family: int, kind: int) -> FakeSocket:
        s = FakeSocket(family, kind)
        s._ip = "127.0.0.1"
        return s

    events.clear()
    monkeypatch.setattr(socket, "socket", _loopback_factory)
    assert ensure_et_mac._detect_lan_ip() == ""
    assert events == ["enter", "exit"]

    def _fail_connect_factory(family: int, kind: int) -> FakeSocket:
        s = FakeSocket(family, kind)
        s._fail_connect = True
        return s

    events.clear()
    monkeypatch.setattr(socket, "socket", _fail_connect_factory)
    assert ensure_et_mac._detect_lan_ip() == ""
    assert events == ["enter", "exit"]

    def _fail_init(family: int, kind: int) -> FakeSocket:
        raise OSError("socket unavailable")

    monkeypatch.setattr(socket, "socket", _fail_init)
    assert ensure_et_mac._detect_lan_ip() == ""


@pytest.mark.parametrize("exc", [OSError("disk full"), ValueError("bad facts")])
def test_ensure_merge_control_facts_failure_returns_1(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
) -> None:
    _stub_ensure_defaults(monkeypatch, tmp_path)

    def _boom(**kwargs: Any) -> dict[str, Any]:
        raise exc

    monkeypatch.setattr(em, "merge_control_facts", _boom)
    rc = ensure_et_mac.main([])
    out = capsys.readouterr()
    assert rc == 1
    assert f"ERROR: failed to persist control facts: {exc}" in out.err


@pytest.mark.parametrize("exc", [OSError("read-only"), ValueError("bad key")])
def test_ensure_apply_authorized_keys_failure_returns_1(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
) -> None:
    _stub_ensure_defaults(monkeypatch, tmp_path)

    def _boom(path: Path | None, keys: list[str] | None = None) -> bool:
        raise exc

    monkeypatch.setattr(em, "apply_authorized_keys", _boom)
    rc = ensure_et_mac.main(["--apply-only"])
    out = capsys.readouterr()
    assert rc == 1
    assert f"ERROR: failed to update authorized_keys: {exc}" in out.err


def test_ensure_main_keyboard_interrupt_exits_130(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "path", list(sys.path))

    def _interrupt(self: argparse.ArgumentParser, args: Any = None, namespace: Any = None) -> argparse.Namespace:
        raise KeyboardInterrupt

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _interrupt)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(ENSURE_PATH), run_name="__main__")
    assert excinfo.value.code == 130
    assert "interrupted" in capsys.readouterr().err


# --- check_et_mac.py ---------------------------------------------------------


def test_check_healthy_run_exits_0(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = _stub_check_defaults(monkeypatch, tmp_path)
    rc = check_et_mac.main([])
    out = capsys.readouterr()
    assert rc == 0
    assert state["listening_ports"] == [em.DEFAULT_ET_PORT]
    assert "OK etserver listening on 2022" in out.out
    assert "OK homebrew.mxcl.et running" in out.out
    assert "OK 1 fleet pubkey(s) cached" in out.out
    assert "OK authorized_keys has STAYTURGID-ET-MAC block" in out.out
    assert "OK peer-help restricted key(s) still present outside block" in out.out
    assert "issues=none" in out.out


@pytest.mark.parametrize("bad_port", ["", "   ", "abc", "22.5", "0", "-1", "65536", "70000"])
def test_check_invalid_et_port_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    bad_port: str,
) -> None:
    state = _stub_check_defaults(monkeypatch, tmp_path)
    rc = check_et_mac.main(["--et-port", bad_port])
    out = capsys.readouterr()
    assert rc == 2
    assert "ERROR:" in out.err
    assert "--et-port" in out.err
    assert state["listening_ports"] == []


@pytest.mark.parametrize("raw_port", [True, False, "bad", "", "   ", 0, -1, 70000, None, 2022.5, []])
def test_check_malformed_facts_et_port_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    raw_port: Any,
) -> None:
    state = _stub_check_defaults(monkeypatch, tmp_path)
    monkeypatch.setattr(em, "load_control_facts", lambda: {"et_port": raw_port})
    rc = check_et_mac.main(["--et-port", "2468"])
    assert rc == 0
    assert state["listening_ports"] == [2468]


@pytest.mark.parametrize(("raw_port", "expected"), [(2025, 2025), ("2030", 2030), (" 2035 ", 2035)])
def test_check_valid_facts_et_port_used(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    raw_port: Any,
    expected: int,
) -> None:
    state = _stub_check_defaults(monkeypatch, tmp_path)
    monkeypatch.setattr(em, "load_control_facts", lambda: {"et_port": raw_port})
    rc = check_et_mac.main(["--et-port", "2022"])
    assert rc == 0
    assert state["listening_ports"] == [expected]


def test_check_unreadable_authorized_keys_exits_1(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = _stub_check_defaults(monkeypatch, tmp_path)
    ak: Path = state["ak"]
    real_read_text = Path.read_text

    def _read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == ak:
            raise PermissionError("permission denied")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _read_text)
    rc = check_et_mac.main([])
    out = capsys.readouterr()
    assert rc == 1
    assert "FAIL ~/.ssh/authorized_keys unreadable: permission denied" in out.out
    assert "issues=ak_unreadable" in out.out


def test_check_missing_authorized_keys_and_block(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = _stub_check_defaults(monkeypatch, tmp_path)
    ak: Path = state["ak"]
    ak.unlink()
    assert check_et_mac.main([]) == 1
    out_missing = capsys.readouterr().out
    assert "FAIL ~/.ssh/authorized_keys missing" in out_missing
    assert "issues=ak_missing" in out_missing

    ak.write_text("ssh-ed25519 AAAAOTHER user\n", encoding="utf-8")
    assert check_et_mac.main([]) == 1
    out_no_block = capsys.readouterr().out
    assert "FAIL authorized_keys missing STAYTURGID-ET-MAC block" in out_no_block
    assert "issues=ak_block_missing" in out_no_block

    ak.write_text(f"{em.AK_BEGIN}\nssh-ed25519 AAAATEST key\n", encoding="utf-8")
    assert check_et_mac.main([]) == 1
    assert "issues=ak_block_missing" in capsys.readouterr().out


def test_check_down_launchd_and_no_keys_issues(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _stub_check_defaults(monkeypatch, tmp_path)
    monkeypatch.setattr(em, "etserver_listening", lambda port=em.DEFAULT_ET_PORT, host="127.0.0.1": False)
    monkeypatch.setattr(em, "etserver_launchd_running", lambda: False)
    monkeypatch.setattr(em, "list_cached_pubkeys", lambda: [])
    rc = check_et_mac.main([])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL etserver not listening on 2022" in out
    assert "FAIL homebrew.mxcl.et not running" in out
    assert "FAIL no fleet pubkeys in state/et-mac" in out
    assert "issues=etserver_down,et_launchd_not_running,no_fleet_keys_cached" in out


def test_check_probe_host_outcomes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _stub_check_defaults(monkeypatch, tmp_path)

    def _ok(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _ok)
    assert check_et_mac.main(["--probe-host", "oneui-device"]) == 0
    out_ok = capsys.readouterr().out
    assert "OK control_ssh via oneui-device" in out_ok
    assert "issues=none" in out_ok

    def _fail_msg(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 255, stdout="", stderr="Permission denied")

    monkeypatch.setattr(subprocess, "run", _fail_msg)
    assert check_et_mac.main(["--probe-host", "oneui-device"]) == 1
    out_fail = capsys.readouterr().out
    assert "FAIL control_ssh via oneui-device: Permission denied" in out_fail
    assert "issues=control_ssh_fail" in out_fail

    def _fail_empty(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 255, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fail_empty)
    assert check_et_mac.main(["--probe-host", "oneui-device"]) == 1
    out_empty = capsys.readouterr().out
    assert "FAIL control_ssh via oneui-device: rc=255" in out_empty
    assert "issues=control_ssh_fail" in out_empty

    def _timeout(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=25)

    monkeypatch.setattr(subprocess, "run", _timeout)
    assert check_et_mac.main(["--probe-host", "oneui-device"]) == 1
    out_timeout = capsys.readouterr().out
    assert "FAIL probe via oneui-device:" in out_timeout
    assert "issues=probe_error" in out_timeout

    def _oserror(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise OSError("ssh not found")

    monkeypatch.setattr(subprocess, "run", _oserror)
    assert check_et_mac.main(["--probe-host", "oneui-device"]) == 1
    out_os = capsys.readouterr().out
    assert "FAIL probe via oneui-device: ssh not found" in out_os
    assert "issues=probe_error" in out_os


def test_check_main_keyboard_interrupt_exits_130(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "path", list(sys.path))

    def _interrupt(self: argparse.ArgumentParser, args: Any = None, namespace: Any = None) -> argparse.Namespace:
        raise KeyboardInterrupt

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", _interrupt)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(CHECK_PATH), run_name="__main__")
    assert excinfo.value.code == 130
    assert "interrupted" in capsys.readouterr().err
