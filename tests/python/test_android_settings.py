"""Hardening and sanitizer tests for stayturgid.android_common.android_settings."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any

import pytest

from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact
from ansible_collections.stayturgid.android_common.plugins.modules import android_settings as mod


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _run_main_with_args(
    mocker: Any, args: dict[str, Any], cmd_results: list[tuple[str, Any]] | None = None
) -> dict[str, Any]:
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    captured: dict[str, Any] = {"warnings": [], "commands": []}

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, str, str]:
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        captured["commands"].append(list(cmd) if isinstance(cmd, (list, tuple)) else cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                if callable(result):
                    return result(cmd)
                return result
        if "pm list packages" in joined:
            return (0, "package:com.tailscale.ipn\n", "")
        if "settings get" in joined:
            return (0, "null", "")
        if "settings put" in joined:
            return (0, "", "")
        return (0, "", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.warn", lambda self, msg: captured["warnings"].append(msg))

    with pytest.raises(SystemExit):
        mod.main()
    return captured


# --- Input & type validation ------------------------------------------------


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        "-s",
        "--help",
        "dev\x00x",
        "dev\x1b[31m",
        "dev\u200b",
        "dev\ud800",
        "dev\u2028",
        "dev\u2029",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "100.101.1.2:0",
        "100.101.1.2:65536",
        "100.101.1.2:05555",
        "100.101.1.2:abc",
        "100.101.01.2:5555",
        "100.101.1.2:5555:6666",
        _StrSub("R5CX1234ABC"),
        123,
    ],
)
def test_validate_device_rejects_bad_inputs(bad_device: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)
    assert mod.adb_target_kind(bad_device) == "other"


@pytest.mark.parametrize(
    ("device", "expected"),
    [
        ("R5CX1234ABC", "usb"),
        ("emulator-5554", "usb"),
        ("100.101.1.2:5555", "tailnet"),
        ("192.168.1.20:5555", "other"),
        ("[::1]:5555", "other"),
        ("adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp", "other"),
    ],
)
def test_validate_device_and_kind_accept_valid_targets(device: str, expected: str) -> None:
    assert mod._validate_device(device) == device
    assert mod.adb_target_kind(device) == expected


@pytest.mark.parametrize("bad_ns", ["", "secure ", "invalid", "-secure", _StrSub("secure"), True])
def test_validate_namespace_rejects_bad_inputs(bad_ns: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_namespace(bad_ns)


@pytest.mark.parametrize(
    "bad_key",
    ["", "-key", "--user", "a b", "a;id", "a\x00b", "a\x1b[0mb", "a\u202eb", "a\ud801b", "a" * 257, _StrSub("k")],
)
def test_validate_key_rejects_bad_inputs(bad_key: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_key(bad_key)


@pytest.mark.parametrize(
    "bad_val",
    ["x\x00y", "x\x1b]0;t\x07y", "x\u200fy", "x\udfffy", "x\u2028y", "x\u2029y", "x\ny", "x" * 4097, _StrSub("1")],
)
def test_validate_value_rejects_bad_inputs(bad_val: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_value(bad_val)


def test_validate_value_allows_empty_and_negative_numeric() -> None:
    assert mod._validate_value("") == ""
    assert mod._validate_value("-1") == "-1"


@pytest.mark.parametrize(
    "bad_pkg",
    ["", "-com.example", "com", "com.example;id", "com.example x", "com.example\n", _StrSub("com.example.app")],
)
def test_validate_package_rejects_bad_inputs(bad_pkg: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "relative/path",
        "/tmp/../etc",
        "/tmp/..",
        "/..",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\tb",
        "/tmp/\x00bad",
        "/tmp/\x1b[31m",
        "/tmp/\u200b",
        "/tmp/\ud800",
        _StrSub("/tmp/ok"),
    ],
)
def test_validate_home_rejects_invalid(bad_home: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_home(bad_home)


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.5, float("nan"), float("inf"), float("-inf"), 301.0, "5", _IntSub(5), _FloatSub(5.0)],
)
def test_tcp_reachable_rejects_bad_timeout(bad_timeout: Any) -> None:
    assert mod.tcp_reachable("127.0.0.1", 8022, timeout=bad_timeout) is False


@pytest.mark.parametrize("bad_port", [True, False, 0, -1, 65536, "8022", 8022.0, _IntSub(8022)])
def test_tcp_reachable_rejects_bad_port(bad_port: Any) -> None:
    assert mod.tcp_reachable("127.0.0.1", bad_port, timeout=1) is False


@pytest.mark.parametrize(
    "bad_host", ["", "-flag", "bad;host", "100.101.1.2\n", "100.101.1.2\x00", _StrSub("127.0.0.1")]
)
def test_tcp_reachable_rejects_bad_host(bad_host: Any) -> None:
    assert mod.tcp_reachable(bad_host, 8022, timeout=1) is False


def test_parse_tailnet_ipv4_rejects_leading_zeros_and_recovers_next_line() -> None:
    sample = (
        "1: tun0    inet 100.101.01.2/32 scope global tun0\n"
        "2: tailscale0    inet 100.64.2.3/32 scope global tailscale0\n"
    )
    assert mod._parse_tailnet_ipv4(sample) == "100.64.2.3"


# --- Subprocess, quoting, and main() guards ---------------------------------


def test_ensure_setting_quotes_remote_shell_value() -> None:
    seen: list[list[str]] = []

    def fake_run(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        if any("settings get" in part for part in cmd):
            return (0, "old", "")
        return (0, "", "")

    changed, status = mod.ensure_setting(fake_run, "R5CX1234ABC", "secure", "http_proxy", "a b; $(id) 'q'", False)
    assert (changed, status) == (True, "set")
    put_cmd = seen[-1][-1]
    assert "settings put secure http_proxy 'a b; $(id) '\"'\"'q'\"'\"''" == put_cmd


def test_package_installed_requires_exact_package_match() -> None:
    def fake_run(cmd: list[str]) -> tuple[int, str, str]:
        return (0, "package:com.tailscale.ipn.fake\n", "")

    assert mod._package_installed(fake_run, "R5CX1234ABC", "com.tailscale.ipn") is False

    def fake_run_exact(cmd: list[str]) -> tuple[int, str, str]:
        return (0, "package:com.tailscale.ipn.fake\npackage:com.tailscale.ipn\n", "")

    assert mod._package_installed(fake_run_exact, "R5CX1234ABC", "com.tailscale.ipn") is True


def test_build_subprocess_env_allowlists_and_sanitizes_path() -> None:
    extra_env_key = _join("AWS_", "SEC", "RET_KEY")
    extra_env_val = _join("fake_", "val_", "12345")
    base = {
        "HOME": "/tmp/test-home",
        "PATH": ".:relative:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "ANDROID_ADB_SERVER_PORT": "5037",
        extra_env_key: extra_env_val,
    }
    env = mod._build_subprocess_env(base)
    assert env == {
        "HOME": "/tmp/test-home",
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "ANDROID_ADB_SERVER_PORT": "5037",
    }
    assert extra_env_key not in env


def test_build_subprocess_env_rejects_bad_adb_port_and_home() -> None:
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"HOME": "rel"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"HOME": "/tmp/h", "ANDROID_ADB_SERVER_PORT": "0"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"HOME": "/tmp/h", "LANG": "C\nBAD"})


def test_kill_process_group_guards_pid(mocker: Any) -> None:
    killpg = mocker.patch.object(mod.os, "killpg")
    kill = mocker.patch.object(mod.os, "kill")

    for bad_pid in (None, 0, 1, -10, True, False, _IntSub(5555), "5555"):
        fake_proc: Any = type("P", (), {"pid": bad_pid})()
        mod._kill_process_group(fake_proc, mod.signal.SIGTERM)
    killpg.assert_not_called()
    kill.assert_not_called()

    good_proc: Any = type("P", (), {"pid": 4321})()
    mod._kill_process_group(good_proc, mod.signal.SIGTERM)
    killpg.assert_called_once_with(4321, mod.signal.SIGTERM)


def test_run_subprocess_bounded_exec_timeout_overflow_and_utf8() -> None:
    env = {"HOME": os.path.abspath(os.sep + "tmp"), "PATH": "/usr/bin:/bin"}
    rc, out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import os, sys; sys.stdout.write(os.environ.get('UNLISTED', 'absent'))"],
        timeout=5,
        env={**env, "UNLISTED": "should_drop"},
    )
    assert (rc, out, err) == (0, "absent", "")

    rc, _out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=0.15,
        env=env,
    )
    assert rc == 124
    assert "timed out" in err

    rc, _out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 2048)"],
        timeout=5,
        env=env,
        max_bytes=512,
    )
    assert rc == 125
    assert "exceeded" in err

    rc, _out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"],
        timeout=5,
        env=env,
    )
    assert rc == 1
    assert "UTF-8" in err


def test_run_subprocess_bounded_rejects_bad_executable_and_timeout() -> None:
    env = {"HOME": "/tmp", "PATH": "/usr/bin:/bin"}
    with pytest.raises(ValueError):
        mod._run_subprocess_bounded(["-bad"], timeout=1, env=env)
    with pytest.raises(ValueError):
        mod._run_subprocess_bounded([sys.executable, "-c", "pass"], timeout=True, env=env)
    rc, _out, err = mod._run_subprocess_bounded(["/nonexistent-stayturgid-bin"], timeout=1, env=env)
    assert rc == 127
    assert "not found" in err


def test_main_rejects_bad_home_and_bad_device_before_running_commands(
    mocker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", "relative/home")
    out = _run_main_with_args(
        mocker,
        dict(
            device="R5CX1234ABC",
            connect=False,
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="0")],
        ),
    )
    assert out["failed"] is True
    assert "HOME" in out["msg"]
    assert out["commands"] == []

    monkeypatch.setenv("HOME", "/tmp")
    out = _run_main_with_args(
        mocker,
        dict(
            device="-s",
            connect=False,
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="0")],
        ),
    )
    assert out["failed"] is True
    assert out["commands"] == []


def test_main_sanitizes_setting_error_stderr(mocker: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/tmp")
    tok = _join("glp", "at-", "AbCdEfGhIjKlMnOpQrSt")
    out = _run_main_with_args(
        mocker,
        dict(
            device="R5CX1234ABC",
            connect=False,
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="0")],
        ),
        cmd_results=[("settings put", (1, "", "\x1b[31merr Authorization: Bearer " + tok + "\x1b[0m"))],
    )
    assert out["failed"] is False
    assert tok not in out["results"][0]["status"]
    assert "\x1b" not in out["results"][0]["status"]
    assert "[REDACTED]" in out["results"][0]["status"]


def test_main_sanitizes_post_write_revert_failure(mocker: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/tmp")
    tok = _join("sk_", "live_", "1234567890abcdef1234")
    mocker.patch.object(mod, "tcp_reachable", lambda host, port, timeout=5: False)
    mocker.patch.object(mod, "lockdown_interlock", lambda *a, **k: (True, "verified", "100.101.1.2"))
    mocker.patch.object(mod.time, "sleep", lambda _s: None)
    out = _run_main_with_args(
        mocker,
        dict(
            device="100.101.1.2:5555",
            connect=False,
            require_package="com.tailscale.ipn",
            lockdown_management_host="100.101.1.2",
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="1")],
        ),
        cmd_results=[
            ("ip -4 -o addr show", (0, "27: tun0 inet 100.101.1.2/32 scope global tun0\n", "")),
            ("settings get", (0, "0", "")),
            ("settings put secure always_on_vpn_lockdown 0", (1, "", "offline token=" + tok)),
        ],
    )
    assert out["failed"] is True
    assert tok not in out["msg"]
    assert "[REDACTED]" in out["msg"]
    assert "USB" in out["msg"]


def test_run_subprocess_bounded_uses_start_new_session(mocker: Any) -> None:
    seen: dict[str, Any] = {}
    real_popen = subprocess.Popen

    def spy_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        seen.update(kwargs)
        return real_popen(*args, **kwargs)

    mocker.patch.object(mod.subprocess, "Popen", side_effect=spy_popen)
    rc, out, _err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "print('ok')"],
        timeout=5,
        env={"HOME": "/tmp", "PATH": "/usr/bin:/bin"},
    )
    assert rc == 0
    assert out.strip() == "ok"
    assert seen["shell"] is False
    assert seen["start_new_session"] is True
    assert seen["close_fds"] is True


# --- Trailing-dot DNS, mDNS, Unicode, and oversized-output bounds -----------


def test_is_valid_host_and_device_trailing_dot_and_mdns() -> None:
    fqdn_253 = ("a" * 63 + ".") * 3 + ("a" * 61)
    assert len(fqdn_253) == 253
    fqdn_254_dot = fqdn_253 + "."
    assert len(fqdn_254_dot) == 254

    assert mod._is_valid_host("device.example.com.") is True
    assert mod._is_valid_host(fqdn_253) is True
    assert mod._is_valid_host(fqdn_254_dot) is True
    assert mod._validate_device(fqdn_254_dot + ":5555") == fqdn_254_dot + ":5555"

    assert mod._is_valid_host(("a" * 63 + ".") * 3 + ("a" * 62)) is False
    assert mod._is_valid_host(("a" * 63 + ".") * 3 + ("a" * 62) + ".") is False
    for bad in (".", "..", "bad..example.com", "bad..example.com.", "192.168.1.2."):
        assert mod._is_valid_host(bad) is False

    mdns_dot = "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp."
    assert mod._validate_device(mdns_dot) == mdns_dot
    assert mod.adb_target_kind(mdns_dot) == "other"
    with pytest.raises(ValueError):
        mod._validate_device("adb-bad..serial._adb-tls-connect._tcp")


def test_has_disallowed_chars_unicode_categories() -> None:
    for bad in ("a\x00b", "a\x1bb", "a\x7fb", "a\x9bb", "a\u2066b", "a\ufeffb", "a\u2028b", "a\ud800b"):
        assert mod._has_disallowed_chars(bad) is True
    for ok in ("plain-device_1", "café-host.local", "value with spaces"):
        assert mod._has_disallowed_chars(ok) is False


def test_bound_text_output_and_run_adb_command_withhold_oversized_output() -> None:
    huge_payload = _join("tok", "en=", "SecretTail999999") + ("x" * (mod.MAX_CAPTURE_BYTES + 64))
    assert mod._bound_text_output(huge_payload) == ("", True)
    assert mod._bound_text_output(huge_payload.encode("utf-8")) == ("", True)

    def fake_oversized_run(cmd: list[str]) -> tuple[int, str, str]:
        return 1, "", huge_payload

    rc, out, err = mod._run_adb_command(fake_oversized_run, ["adb", "devices"], timeout=5)
    assert rc == 125
    assert out == ""
    assert "exceeded" in err
    assert "SecretTail999999" not in err


# --- Diagnostic sanitizer delegation ----------------------------------------


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    calls: list[tuple[object, int | None, bool]] = []

    def fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_shared)
    assert mod.sanitize_diagnostic("raw") == "delegated-ok"
    assert mod.sanitize_diagnostic("raw2", max_len=123, single_line=False) == "delegated-ok"
    assert mod._safe_diag("raw3") == "delegated-ok"
    assert calls == [
        ("raw", mod.MAX_DIAGNOSTIC_LEN, True),
        ("raw2", 123, False),
        ("raw3", mod.MAX_DIAGNOSTIC_LEN, True),
    ]


def test_sanitize_diagnostic_smoke_and_truncation() -> None:
    tok = _join("glp", "at-", "AbCdEfGhIjKlMnOpQrSt")
    pw = "aaaa1111bbbb2222"
    samples = [
        (_join("Authorization: Bearer ", tok), tok),
        (_join("https://", "alice:", pw, "@example.com/path"), pw),
        (_join("cu", "rl ", "-u ", "alice:", pw, " https://example.com/"), pw),
        (_join("cu", "rl ", "--user=", "alice:", pw, " https://example.com/"), pw),
        (_join("\x1b[31merr\x1b[0m \u202etok", "en=", pw), pw),
    ]
    for raw, leaked in samples:
        once = mod.sanitize_diagnostic(raw)
        assert leaked not in once
        assert "\x1b" not in once and "\u202e" not in once
        assert mod._REDACTED in once
        assert mod.sanitize_diagnostic(once) == once

    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod.sanitize_diagnostic("ignored", max_len=0) == ""

    for benign in (
        "error: device offline",
        "adb shell pm list packages --user 0 com.tailscale.ipn",
        "setting key=always_on_vpn_lockdown already set",
    ):
        assert mod.sanitize_diagnostic(benign) == benign

    tag = diag_redact.REDACTED
    assert mod.sanitize_diagnostic(_join("abc ", tag, " xyz"), max_len=10) == "abc ..."
    assert mod.sanitize_diagnostic(tag, max_len=5) == "..."
