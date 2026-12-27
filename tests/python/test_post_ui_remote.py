"""Unit tests for control/lib/post_ui_remote.py routing."""

import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "control",
        "lib",
    ),
)
import post_ui_remote as remote


def test_hd8_uses_mac_usb(monkeypatch):
    monkeypatch.setattr(remote.dev, "device_row", lambda a, conf_path=None: ("usb", "ts", "lan"))
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda a, conf_path=None: "fireos-device")
    assert remote.host_uses_on_device_ui("fireos-device") is False


def test_s24_uses_on_device(monkeypatch):
    monkeypatch.setattr(remote.dev, "device_row", lambda a, conf_path=None: ("usb", "ts", "lan"))
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda a, conf_path=None: "oneui-device")
    assert remote.host_uses_on_device_ui("oneui-device") is True


def test_raw_serial_uses_mac(monkeypatch):
    monkeypatch.setattr(remote.dev, "device_row", lambda a, conf_path=None: None)
    assert remote.host_uses_on_device_ui("EXAMPLE-SERIAL-ONEUI") is False


def test_run_with_mac_fallback_skips_ssh_for_hd8(monkeypatch):
    calls = []

    def boom(*_a, **_k):
        raise AssertionError("ssh_run_on_device must not run for fireos-device")

    monkeypatch.setattr(remote, "ssh_run_on_device", boom)
    monkeypatch.setattr(remote, "host_uses_on_device_ui", lambda _a: False)

    def mac():
        calls.append("mac")
        return 0

    assert remote.run_with_mac_fallback("fireos-device", "script.py", [], mac) == 0
    assert calls == ["mac"]


def test_run_with_mac_fallback_ssh_success(monkeypatch):
    calls = []
    monkeypatch.setattr(remote, "host_uses_on_device_ui", lambda _a: True)
    monkeypatch.setattr(remote, "ssh_run_on_device", lambda *_a, **_k: calls.append("ssh") or 0)

    def mac():
        calls.append("mac")
        return 0

    assert remote.run_with_mac_fallback("oneui-device", "script.py", ["all"], mac) == 0
    assert calls == ["ssh"]


def test_run_with_mac_fallback_ssh_fail_then_mac(monkeypatch):
    calls = []
    monkeypatch.setattr(remote, "host_uses_on_device_ui", lambda _a: True)
    monkeypatch.setattr(remote, "ssh_run_on_device", lambda *_a, **_k: calls.append("ssh") or 1)

    def mac():
        calls.append("mac")
        return 0

    assert remote.run_with_mac_fallback("oneui-device", "script.py", [], mac) == 0
    assert calls == ["ssh", "mac"]


def test_run_with_mac_fallback_both_fail(monkeypatch):
    monkeypatch.setattr(remote, "host_uses_on_device_ui", lambda _a: True)
    monkeypatch.setattr(remote, "ssh_run_on_device", lambda *_a, **_k: 127)

    def mac():
        return 3

    assert remote.run_with_mac_fallback("stock-android-device", "script.py", [], mac) == 3


@pytest.mark.parametrize(
    "bad_script",
    [
        "x.py; id",
        "../evil.py",
        "a..b.py",
        "sub/script.py",
        "$(id)",
        "a b.py",
        "script.py\n",
        "",
        "-x.py",
        ".hidden.py",
        "a" * 129,
        123,
    ],
)
def test_ssh_run_rejects_invalid_script_name(monkeypatch, bad_script):
    def fail_run(*_a, **_k):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(remote.subprocess, "run", fail_run)
    with pytest.raises(ValueError, match="invalid on-device script name"):
        remote.ssh_run_on_device("oneui-device", bad_script, [])


@pytest.mark.parametrize(
    "bad_host",
    [
        "-oProxyCommand=id",
        "user@host\n",
        "host name",
        " host",
        "host ",
        "host\x1b[31m",
        "",
        123,
    ],
)
def test_ssh_run_rejects_invalid_host(monkeypatch, bad_host):
    resolve_calls = []

    def fake_resolve(alias, conf_path=None):
        resolve_calls.append(alias)
        return bad_host

    def fail_run(*_a, **_k):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(remote.dev, "resolve_ssh_host", fake_resolve)
    monkeypatch.setattr(remote.subprocess, "run", fail_run)
    with pytest.raises(ValueError, match="invalid SSH target host"):
        alias = bad_host if (not isinstance(bad_host, str) or bad_host == "") else "oneui-device"
        remote.ssh_run_on_device(alias, "script.py", [])
    if not isinstance(bad_host, str):
        assert resolve_calls == []


def test_ssh_run_rejects_invalid_host_fallback_from_alias(monkeypatch):
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "")
    with pytest.raises(ValueError, match="invalid SSH target host"):
        remote.ssh_run_on_device("-oProxyCommand=id", "script.py", [])


def test_ssh_run_command_shape_without_args(monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", fake_run)

    rc = remote.ssh_run_on_device("oneui-device", "script.py", [])
    assert rc == 0
    cmd = captured["cmd"]
    sep_idx = cmd.index("--")
    assert cmd[0] == "ssh"
    assert cmd[1:sep_idx] == remote.SSH_OPTS
    assert cmd[sep_idx + 1] == "oneui-device"
    remote_cmd = cmd[sep_idx + 2]
    assert "[ -f ~/.stayturgid/env ] && . ~/.stayturgid/env;" in remote_cmd
    assert remote_cmd.endswith("exec python3 ~/.stayturgid/bin/script.py")
    assert not remote_cmd.endswith(" ")
    assert captured["kwargs"] == {
        "cwd": remote.REPO,
        "stdin": subprocess.DEVNULL,
        "timeout": remote._DEFAULT_SSH_TIMEOUT,
        "check": False,
    }


def test_ssh_run_quotes_args_and_passes_custom_timeout(monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", fake_run)

    rc = remote.ssh_run_on_device("oneui-device", "script_1-a.py", ["it's", "a; id"], timeout=45)
    assert rc == 0
    remote_cmd = captured["cmd"][-1]
    assert remote_cmd.endswith("exec python3 ~/.stayturgid/bin/script_1-a.py 'it'\"'\"'s' 'a; id'")
    assert captured["kwargs"]["timeout"] == 45.0
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["check"] is False


def test_ssh_run_none_args_has_no_trailing_space(monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", fake_run)

    assert remote.ssh_run_on_device("oneui-device", "script.py", None) == 0
    assert captured["cmd"][-1].endswith("exec python3 ~/.stayturgid/bin/script.py")


@pytest.mark.parametrize(
    "bad_args",
    [
        "all",
        b"all",
        bytearray(b"all"),
        memoryview(b"all"),
        {"k": "v"},
        123,
        ["ok", 1],
        ["ok", "bad\x00arg"],
    ],
)
def test_ssh_run_rejects_invalid_args(monkeypatch, bad_args):
    def fail_run(*_a, **_k):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", fail_run)
    with pytest.raises(ValueError):
        remote.ssh_run_on_device("oneui-device", "script.py", bad_args)


def test_shell_quote_rejects_non_str_and_nul():
    with pytest.raises(ValueError):
        remote._shell_quote(123)
    with pytest.raises(ValueError):
        remote._shell_quote("a\x00b")


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        0.0,
        -1,
        float("nan"),
        float("inf"),
        float("-inf"),
        3601.0,
        10**400,
        "10",
        None,
    ],
)
def test_ssh_run_rejects_invalid_timeout(monkeypatch, bad_timeout):
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    with pytest.raises(ValueError):
        remote.ssh_run_on_device("oneui-device", "script.py", [], timeout=bad_timeout)


def test_timeout_expired_returns_124_and_triggers_mac_fallback(monkeypatch, capsys):
    calls = []

    def raise_timeout(*_a, **_k):
        raise subprocess.TimeoutExpired(cmd=["ssh"], timeout=5.0)

    monkeypatch.setattr(remote.dev, "device_row", lambda _a, conf_path=None: ("usb", "ts", "lan"))
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", raise_timeout)

    def mac():
        calls.append("mac")
        return 0

    assert remote.run_with_mac_fallback("oneui-device", "script.py", [], mac) == 0
    assert calls == ["mac"]
    err = capsys.readouterr().err
    assert "timed out" in err
    assert "rc=124" in err


def test_oserror_returns_127_and_triggers_mac_fallback(monkeypatch, capsys):
    calls = []

    def raise_oserror(*_a, **_k):
        raise FileNotFoundError("ssh not found")

    monkeypatch.setattr(remote.dev, "device_row", lambda _a, conf_path=None: ("usb", "ts", "lan"))
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", raise_oserror)

    def mac():
        calls.append("mac")
        return 0

    assert remote.run_with_mac_fallback("oneui-device", "script.py", [], mac) == 0
    assert calls == ["mac"]
    err = capsys.readouterr().err
    assert "failed to execute" in err
    assert "rc=127" in err


@pytest.mark.parametrize(
    "bad_alias",
    [
        [],
        {},
        123,
        None,
        "",
        " oneui-device",
        "oneui-device ",
        "oneui device",
        "oneui-device\n",
        "oneui\x1b[31m",
        "oneui\x7fdevice",
    ],
)
def test_host_uses_on_device_ui_rejects_bad_aliases(monkeypatch, bad_alias):
    def fail_device_row(*_a, **_k):
        raise AssertionError("device_row must not be called for invalid alias")

    monkeypatch.setattr(remote.dev, "device_row", fail_device_row)
    assert remote.host_uses_on_device_ui(bad_alias) is False


def test_ssh_run_sanitizes_control_chars_in_stdout(monkeypatch, capsys):
    monkeypatch.setattr(remote.dev, "resolve_ssh_host", lambda _a, conf_path=None: "oneui-device")
    monkeypatch.setattr(remote.subprocess, "run", lambda *_a, **_k: SimpleNamespace(returncode=0))

    rc = remote.ssh_run_on_device("oneui-device", "script.py", ["ok\x1b[31mred\nline\r\x7fend"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.endswith("\n")
    body = out[:-1]
    assert not any(ord(c) < 32 or ord(c) == 127 for c in body)
    assert body == "On-device UI: ssh oneui-device → script.py ok [31mred line end"


def test_sys_path_idempotency():
    import importlib

    lib_dir = os.path.join(remote.REPO, "control", "lib")
    before = sys.path.count(lib_dir)
    assert before >= 1
    importlib.reload(remote)
    assert sys.path.count(lib_dir) == before
