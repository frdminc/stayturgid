"""Security hardening, validation, subprocess, and O(N) sanitizer tests for termux_screen_ready."""

from __future__ import annotations

import json
import math
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from ansible_collections.stayturgid.termux.plugins.modules import termux_screen_ready as mod


def _join(*parts: str) -> str:
    """Assemble synthetic test fixtures without tripping static secret scanners."""
    return "".join(parts)


class _StrSubclass(str):
    pass


class _IntSubclass(int):
    pass


class _FloatSubclass(float):
    pass


class _FakeModule:
    def __init__(
        self,
        params: dict[str, Any],
        *,
        check_mode: Any = False,
        run_command: Any = None,
        get_bin_path: Any = None,
    ) -> None:
        self.params = params
        self.check_mode = check_mode
        self.run_command = run_command if run_command is not None else (lambda cmd, *a, **kw: (0, "", ""))
        if get_bin_path is not None:
            self.get_bin_path = get_bin_path

    def exit_json(self, **kw: Any) -> None:
        raise SystemExit(("ok", kw))

    def fail_json(self, **kw: Any) -> None:
        raise SystemExit(("fail", kw))


_BASE_PARAMS: dict[str, Any] = {
    "device": "100.1.2.3:5555",
    "host": "s24",
    "purpose": "deploy-termux",
    "timeout": 600,
    "poll_interval": 10,
    "only_unless_key_authorized": True,
}


def _run_main(
    monkeypatch: pytest.MonkeyPatch,
    params: dict[str, Any],
    *,
    check_mode: Any = False,
    key_state: Any = "no-key",
    waits: Any = False,
    run_command: Any = None,
    get_bin_path: Any = None,
    patch_helpers: bool = True,
) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    fake = _FakeModule(params, check_mode=check_mode, run_command=run_command, get_bin_path=get_bin_path)
    monkeypatch.setattr(mod, "AnsibleModule", lambda **_k: fake)
    wait_calls: list[dict[str, Any]] = []
    if patch_helpers:

        def _fake_adbkey(*_a: Any, **_k: Any) -> Any:
            if isinstance(key_state, Exception):
                raise key_state
            return key_state

        def _fake_wait(*_a: Any, **k: Any) -> Any:
            wait_calls.append(k)
            if isinstance(waits, Exception):
                raise waits
            return waits

        monkeypatch.setattr(mod, "adbkey_state", _fake_adbkey)
        monkeypatch.setattr(mod, "wait_for_unlocked_screen", _fake_wait)

    with pytest.raises(SystemExit) as exc_info:
        mod.main()
    status, payload = exc_info.value.args[0]
    return status, payload, wait_calls


# ---------------------------------------------------------------------------
# 1. Input validation: exact types, controls, option injection, shell metas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_device",
    [
        "",
        "RFCX",
        "EXAMPLE-SERIAL-ONEUI",
        "100.1.2.3:5555",
        "localhost:5555",
        "phone-01.tailnet.ts.net:5555",
        "adb-SERIAL123-abc._adb-tls-connect._tcp",
        "usb:1-2.3",
        "[fd7a:115c:a1e0::1]:5555",
        "[::1]:5555",
    ],
)
def test_validate_device_accepts_valid_targets(valid_device: str) -> None:
    assert mod._validate_device(valid_device) == valid_device


@pytest.mark.parametrize(
    "bad_device",
    [
        None,
        123,
        True,
        ["100.1.2.3:5555"],
        _StrSubclass("100.1.2.3:5555"),
        " ",
        " 100.1.2.3:5555",
        "100.1.2.3:5555 ",
        "dev 1",
        "-H",
        "--help",
        "-s",
        "dev..bad",
        "dev\x00id",
        "dev\tid",
        "dev\nid",
        "dev\rid",
        "dev\x7fid",
        "dev\x1b[31mid",
        "dev\x9b31mid",
        "dev\u202eid",
        "dev\u200bid",
        "dev\ufeffid",
        "dev\ud800id",
        "dev\u2028id",
        "dev\u2029id",
        "dev;id",
        "dev|id",
        "dev&id",
        "dev$(id)",
        "dev`id`",
        "dev>out",
        "dev'x'",
        'dev"x"',
        "dev*glob",
        "dev?glob",
        "100.1.2.3:0",
        "100.1.2.3:65536",
        "100.1.2.3:99999",
        "[not-an-ipv6]:5555",
        "[::1]:0",
        "[::1]:65536",
        "a" * 256,
    ],
)
def test_validate_device_rejects_malformed_inputs(bad_device: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)


@pytest.mark.parametrize("valid_host", [None, "", "s24", "p7a", "stock-android-device", "lab_01.example.com"])
def test_validate_host_accepts_valid_values(valid_host: str | None) -> None:
    assert mod._validate_host(valid_host) == valid_host


@pytest.mark.parametrize(
    "bad_host",
    [
        123,
        False,
        _StrSubclass("s24"),
        " ",
        " s24",
        "s24 ",
        "s24 bad",
        "-s24",
        "--host",
        "s24..bad",
        "s24\x00",
        "s24\t",
        "s24\n",
        "s24\r",
        "s24\x1b[31m",
        "s24\x9b31m",
        "s24\u202e",
        "s24\ud800",
        "s24\u2028",
        "s24\u2029",
        "s24;id",
        "s24$(id)",
        "s24:5555",
        "a" * 254,
    ],
)
def test_validate_host_rejects_malformed_inputs(bad_host: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_host(bad_host)


@pytest.mark.parametrize("valid_purpose", ["deploy-termux", "bootstrap-ssh", "first adb connect", "step_1.2", "x"])
def test_validate_purpose_accepts_valid_values(valid_purpose: str) -> None:
    assert mod._validate_purpose(valid_purpose) == valid_purpose


@pytest.mark.parametrize(
    "bad_purpose",
    [
        None,
        "",
        "   ",
        " deploy",
        "deploy ",
        123,
        True,
        _StrSubclass("deploy-termux"),
        "-flag",
        "--flag",
        "deploy\x00termux",
        "deploy\ttermux",
        "deploy\ntermux",
        "deploy\rtermux",
        "deploy\x7ftermux",
        "deploy\x1b[31mtermux",
        "deploy\x9b31mtermux",
        "deploy\u202etermux",
        "deploy\ud800termux",
        "deploy\u2028termux",
        "deploy\u2029termux",
        "deploy;id",
        "deploy|id",
        "deploy$(id)",
        "deploy`id`",
        "deploy(x)",
        "a" * 129,
    ],
)
def test_validate_purpose_rejects_malformed_inputs(bad_purpose: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_purpose(bad_purpose)


@pytest.mark.parametrize(
    "bad_int",
    [
        True,
        False,
        _IntSubclass(10),
        10.0,
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        -1,
        10**9,
        10**400,
        "10",
        None,
    ],
)
def test_validate_bounded_int_rejects_invalid_values(bad_int: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_bounded_int("timeout", bad_int, min_value=1, max_value=3600)


@pytest.mark.parametrize("good_timeout", [1, 30, 0.25, 60.0])
def test_validate_subprocess_timeout_accepts_finite_bounded(good_timeout: int | float) -> None:
    res = mod._validate_subprocess_timeout(good_timeout, max_s=60.0)
    assert math.isfinite(res) and 0 < res <= 60.0


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        _IntSubclass(5),
        _FloatSubclass(5.0),
        0,
        0.0,
        -1,
        -0.1,
        float("nan"),
        float("inf"),
        float("-inf"),
        1e9,
        10**400,
        60.1,
        "10",
        None,
    ],
)
def test_validate_subprocess_timeout_rejects_invalid(bad_timeout: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_subprocess_timeout(bad_timeout, max_s=60.0)


@pytest.mark.parametrize("bad_bool", [0, 1, "true", "false", None, []])
def test_validate_bool_rejects_non_bool(bad_bool: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_bool("only_unless_key_authorized", bad_bool)


@pytest.mark.parametrize("valid_home", ["/tmp", "/tmp/a..b", "/var/empty", "/opt/operator"])
def test_validate_home_dir_accepts_safe_paths(valid_home: str) -> None:
    assert mod._validate_home_dir(valid_home) == valid_home


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        123,
        True,
        Path("/tmp"),
        _StrSubclass("/tmp"),
        "relative/path",
        "./tmp",
        " /tmp",
        "/tmp ",
        "/tmp/..",
        "/tmp/../etc",
        "/..",
        "/tmp/a\x00b",
        "/tmp/a\tb",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\x1b[31mb",
        "/tmp/a\x9b31mb",
        "/tmp/a\u202eb",
        "/tmp/a\ud800b",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/" + "a" * 5000,
    ],
)
def test_validate_home_dir_rejects_unsafe_paths(bad_home: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_home_dir(bad_home)


# ---------------------------------------------------------------------------
# 2. Module main() contracts, check mode, real AnsibleModule, error hygiene
# ---------------------------------------------------------------------------


def test_main_validates_params_even_in_check_mode_or_empty_device(monkeypatch: pytest.MonkeyPatch) -> None:
    status, payload, _ = _run_main(monkeypatch, dict(_BASE_PARAMS, device="", timeout=True))
    assert status == "fail" and "timeout" in payload["msg"]

    status, payload, _ = _run_main(monkeypatch, dict(_BASE_PARAMS, purpose="bad;id"), check_mode=True)
    assert status == "fail" and "purpose" in payload["msg"]

    status, payload, _ = _run_main(monkeypatch, dict(_BASE_PARAMS, device="-H"), check_mode=True)
    assert status == "fail" and "device" in payload["msg"]

    status, payload, _ = _run_main(monkeypatch, dict(_BASE_PARAMS), check_mode="yes")
    assert status == "fail" and "check_mode" in payload["msg"]


def test_main_clamps_effective_poll_interval_to_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    status, payload, calls = _run_main(
        monkeypatch,
        dict(_BASE_PARAMS, timeout=5, poll_interval=10),
        key_state="no-key",
        waits=False,
    )
    assert status == "ok" and payload["checked"] is True
    assert calls[0]["timeout_s"] == 5
    assert calls[0]["poll_s"] == 5
    assert calls[0]["notify"] is mod._notify_operator


def test_main_rejects_invalid_helper_return_values(monkeypatch: pytest.MonkeyPatch) -> None:
    status, payload, _ = _run_main(monkeypatch, dict(_BASE_PARAMS), key_state="weird-state")
    assert status == "fail" and "invalid key state" in payload["msg"]

    status, payload, _ = _run_main(monkeypatch, dict(_BASE_PARAMS), key_state="no-key", waits="truthy")
    assert status == "fail" and "non-boolean" in payload["msg"]


def test_main_sanitizes_exceptions_before_truncation(monkeypatch: pytest.MonkeyPatch) -> None:
    tok = _join("ghp", "_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2", "M3n4O5p6", "Q7r8")
    # Place secret right across the 2048-char truncation boundary + ANSI prefix.
    padding = "x" * (mod._MAX_DIAGNOSTIC_LEN - 10)
    raw_err = "\x1b[31m" + padding + " " + tok + " tail"
    status, payload, _ = _run_main(
        monkeypatch,
        dict(_BASE_PARAMS),
        key_state="unauthorized",
        waits=RuntimeError(raw_err),
    )
    assert status == "fail"
    assert payload["key_state"] == "unauthorized"
    assert "\x1b" not in payload["msg"]
    assert tok[:8] not in payload["msg"]
    assert tok not in payload["msg"]
    assert len(payload["msg"]) <= mod._MAX_DIAGNOSTIC_LEN


def test_main_catches_and_sanitizes_adbkey_state_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("github", "_pat_", "11AA", "BBCCDD", "2233445566778899", "_abcdefghijklmno")
    status, payload, _ = _run_main(
        monkeypatch,
        dict(_BASE_PARAMS),
        key_state=OSError("\x9b31mboom " + secret),
    )
    assert status == "fail"
    assert secret not in payload["msg"]
    assert "\x9b" not in payload["msg"]
    assert "[REDACTED]" in payload["msg"]


def test_main_end_to_end_with_real_ansible_module_and_mocked_run_command(monkeypatch: pytest.MonkeyPatch) -> None:
    from ansible.module_utils import basic

    seen_cmds: list[tuple[Any, dict[str, Any]]] = []

    def _fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, str, str]:
        seen_cmds.append((cmd, dict(kw)))
        joined = " ".join(cmd)
        if "adbkey.pub" in joined:
            return (0, "QAAAAPubBlobAAAA u0_a601@localhost\n", "")
        if "dumpsys adb" in joined:
            return (0, "user_keys:\n  QAAAAPubBlobAAAA u0_a601@localhost\n", "")
        return (0, "", "")

    captured: dict[str, Any] = {}

    def _fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw)
        raise SystemExit(0)

    args_payload = json.dumps({"ANSIBLE_MODULE_ARGS": dict(_BASE_PARAMS)}).encode()
    monkeypatch.setattr(basic, "_ANSIBLE_ARGS", args_payload)
    monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy", raising=False)
    monkeypatch.setattr(basic.AnsibleModule, "run_command", _fake_run_command)
    monkeypatch.setattr(basic.AnsibleModule, "exit_json", _fake_exit)
    monkeypatch.setattr(
        basic.AnsibleModule,
        "fail_json",
        lambda self, **kw: (_ for _ in ()).throw(AssertionError("unexpected fail_json: %r" % (kw,))),
    )
    monkeypatch.setattr(mod, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")

    with pytest.raises(SystemExit) as exc_info:
        mod.main()
    assert exc_info.value.code == 0
    assert captured == {"changed": False, "checked": False, "waited": False, "key_state": "authorized"}
    assert seen_cmds
    for cmd, kw in seen_cmds:
        assert kw.get("expand_user_and_vars") is False
        assert cmd[:3] == ["/usr/bin/timeout", "--", "30"]
        assert cmd[3] == "adb"


# ---------------------------------------------------------------------------
# 3. Guarded run_command wrapper & subprocess Popen + killpg notifier
# ---------------------------------------------------------------------------


def test_guarded_run_command_enforces_argv_shell_timeout_and_stderr_sanitization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    secret = _join("ghp", "_", "Z9y8X7w6", "V5u4T3s2", "R1q0P9o8", "N7m6L5k4", "J3i2")
    recorded: list[list[str]] = []

    def _fake_rc(cmd: list[str], *a: Any, **kw: Any) -> tuple[int, str, str]:
        recorded.append(cmd)
        return (124, "ok\n", "\x1b[31merr " + secret)

    fake_mod = _FakeModule(dict(_BASE_PARAMS), run_command=_fake_rc)
    runner = mod._make_guarded_run_command(fake_mod, cmd_timeout_s=15)

    rc, out, err = runner(["adb", "-s", "SERIAL1", "shell", "true"])
    assert rc == 124
    assert out == "ok\n"
    assert recorded == [["/usr/bin/timeout", "--", "15", "adb", "-s", "SERIAL1", "shell", "true"]]
    assert secret not in err
    assert "\x1b" not in err
    assert "timed out after 15s" in err

    # Must not double-wrap an already-timeout-prefixed command.
    recorded.clear()
    runner(["/usr/bin/timeout", "--", "15", "adb", "devices"])
    assert recorded == [["/usr/bin/timeout", "--", "15", "adb", "devices"]]

    # Reject unsafe invocations.
    for bad_argv in ("adb devices", [], ["adb", 123], ["adb", "x\x00y"], ["adb", "x\ud800y"], ["-adb"], ["adb\n"]):
        with pytest.raises(ValueError):
            runner(bad_argv)
    with pytest.raises(ValueError):
        runner(["adb", "devices"], use_unsafe_shell=True)
    with pytest.raises(ValueError):
        runner(["adb", "devices"], expand_user_and_vars=True)


def test_guarded_run_command_rejects_bad_timeout_binary_and_bad_return_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "resolve_timeout_bin", lambda get_bin_path_fn=None: "../bin/timeout")
    with pytest.raises(ValueError):
        mod._make_guarded_run_command(_FakeModule(dict(_BASE_PARAMS)), cmd_timeout_s=10)

    monkeypatch.setattr(mod, "resolve_timeout_bin", lambda get_bin_path_fn=None: None)
    bad_shape_mod = _FakeModule(dict(_BASE_PARAMS), run_command=lambda cmd, *a, **kw: (0, ""))
    runner = mod._make_guarded_run_command(bad_shape_mod, cmd_timeout_s=10)
    with pytest.raises(RuntimeError):
        runner(["adb", "devices"])

    bool_rc_mod = _FakeModule(dict(_BASE_PARAMS), run_command=lambda cmd, *a, **kw: (True, "", ""))
    runner_bool = mod._make_guarded_run_command(bool_rc_mod, cmd_timeout_s=10)
    with pytest.raises(RuntimeError):
        runner_bool(["adb", "devices"])


def test_resolve_hermes_ping_validates_home_and_file_permissions(tmp_path: Path) -> None:
    # Accept `/tmp/a..b`-style directory name (not a `..` traversal segment).
    safe_home = tmp_path / "a..b"
    ping_path = safe_home / ".local" / "bin" / "hermes-ping"
    ping_path.parent.mkdir(parents=True)
    ping_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    ping_path.chmod(0o755)
    assert mod._resolve_hermes_ping(environ={"HOME": str(safe_home)}) == str(ping_path)

    # Reject world-writable binary.
    ping_path.chmod(0o777)
    assert mod._resolve_hermes_ping(environ={"HOME": str(safe_home)}) is None

    # Reject non-executable binary.
    ping_path.chmod(0o644)
    assert mod._resolve_hermes_ping(environ={"HOME": str(safe_home)}) is None

    # Reject invalid HOME values.
    ping_path.chmod(0o755)
    assert mod._resolve_hermes_ping(environ={}) is None
    assert mod._resolve_hermes_ping(environ={"HOME": "relative/home"}) is None
    assert mod._resolve_hermes_ping(environ={"HOME": str(safe_home) + "/../a..b"}) is None
    assert mod._resolve_hermes_ping(environ={"HOME": " " + str(safe_home)}) is None


def test_notify_operator_runs_sanitized_ping_and_kills_pg_on_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    safe_home = tmp_path / "a..b"
    ping_path = safe_home / ".local" / "bin" / "hermes-ping"
    ping_path.parent.mkdir(parents=True)
    out_file = tmp_path / "msg.txt"
    ping_path.write_text(
        f'#!/bin/sh\nprintf "%s" "$1" > "{out_file}"\n',
        encoding="utf-8",
    )
    ping_path.chmod(0o755)

    secret = _join("ghp", "_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2", "M3n4O5p6", "Q7r8")
    ok = mod._notify_operator(
        "stayturgid: unlock s24 " + secret + "\x1b[31m",
        timeout_s=5,
        environ={"HOME": str(safe_home)},
    )
    assert ok is True
    written = out_file.read_text(encoding="utf-8")
    assert secret not in written
    assert "\x1b" not in written
    assert "[REDACTED]" in written

    # Reject option-like message.
    assert mod._notify_operator("--evil", timeout_s=5, environ={"HOME": str(safe_home)}) is False
    assert mod._notify_operator(123, timeout_s=5, environ={"HOME": str(safe_home)}) is False

    # Timeout cleans up real process group cleanly.
    ping_path.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n", encoding="utf-8")
    ping_path.chmod(0o755)
    t0 = time.monotonic()
    timed_out = mod._notify_operator("stayturgid: unlock s24", timeout_s=0.1, environ={"HOME": str(safe_home)})
    elapsed = time.monotonic() - t0
    assert timed_out is False
    assert elapsed < 5.0


@pytest.mark.parametrize("bad_pid", [0, 1, -1, True, False, None, "4242"])
def test_terminate_process_group_guards_killpg_against_unsafe_pids(
    monkeypatch: pytest.MonkeyPatch, bad_pid: Any
) -> None:
    killpg_calls: list[tuple[Any, Any]] = []
    killed = {"fallback": False, "waited": False}
    monkeypatch.setattr(mod.os, "killpg", lambda p, s: killpg_calls.append((p, s)))

    class _Proc:
        pid = bad_pid

        def kill(self) -> None:
            killed["fallback"] = True

        def wait(self, timeout: float | None = None) -> int:
            killed["waited"] = True
            return -9

    proc: Any = _Proc()
    mod._terminate_process_group(proc)
    assert killpg_calls == []
    assert killed == {"fallback": True, "waited": True}


def test_terminate_process_group_escalates_sigterm_to_sigkill_for_valid_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    killpg_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(mod.os, "killpg", lambda p, s: killpg_calls.append((p, s)))

    class _StubbornProc:
        pid = 4242
        waits = 0

        def kill(self) -> None:
            raise AssertionError("proc.kill should not be called when pid > 1")

        def wait(self, timeout: float | None = None) -> int:
            self.waits += 1
            if self.waits == 1:
                raise subprocess.TimeoutExpired("hermes-ping", timeout or 1.0)
            return -signal.SIGKILL

    proc: Any = _StubbornProc()
    mod._terminate_process_group(proc, grace_s=0.01)
    assert killpg_calls == [(4242, signal.SIGTERM), (4242, signal.SIGKILL)]


# ---------------------------------------------------------------------------
# 4. Diagnostic sanitizer: 22/22 ANSI/C1/controls, keys, headers, URIs,
#    params, red_smug, CLI flags, tokens, webhooks, JWTs, benign, idempotency
# ---------------------------------------------------------------------------


def _assert_sanitized_and_idempotent(raw: str, forbidden_substrings: list[str] | tuple[str, ...] = ()) -> str:
    once = mod._sanitize_diagnostic(raw)
    twice = mod._sanitize_diagnostic(once)
    assert twice == once, "sanitizer is not idempotent:\n  once:  %r\n  twice: %r" % (once, twice)
    for forbidden in forbidden_substrings:
        assert forbidden not in once, "leaked %r in %r" % (forbidden, once)
    return once


def test_sanitizer_strips_all_22_ansi_c1_c0_and_unicode_control_families() -> None:
    cases = [
        ("\x1b[31mred\x1b[0m", "red"),  # 1: 7-bit CSI SGR
        ("\x1b[2J\x1b[Hhome", "home"),  # 2: 7-bit CSI cursor
        ("\x1b[?25lhidden", "hidden"),  # 3: 7-bit CSI private mode
        ("\x1b[32mstart", "start"),  # 4: 7-bit CSI at index 0
        ("\x9b31mred\x9b0m", "red"),  # 5: 8-bit CSI
        ("\x9b2Jidx0", "idx0"),  # 6: 8-bit CSI at index 0
        ("\x1b]0;window title\x07ok", "ok"),  # 7: 7-bit OSC BEL
        ("\x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\", "link"),  # 8: 7-bit OSC ST
        ("\x1b]0;title\x9cok", "ok"),  # 9: 7-bit OSC 8-bit ST
        ("\x9d0;title\x07ok", "ok"),  # 10: 8-bit OSC BEL
        ("\x9d0;title\x9cok", "ok"),  # 11: 8-bit OSC ST
        ("\x1bP1$rpayload\x1b\\ok", "ok"),  # 12: 7-bit DCS
        ("\x90payload\x9cok", "ok"),  # 13: 8-bit DCS
        ("\x1b_appcmd\x1b\\ok", "ok"),  # 14: 7-bit APC
        ("\x9fappcmd\x9cok", "ok"),  # 15: 8-bit APC
        ("\x1b^privmsg\x1b\\ok", "ok"),  # 16: 7-bit PM
        ("\x9eprivmsg\x9cok", "ok"),  # 17: 8-bit PM
        ("\x1bXsos\x1b\\ok", "ok"),  # 18: 7-bit SOS
        ("\x98sos\x9cok", "ok"),  # 19: 8-bit SOS
        ("\x1b(B\x1b#8\x1bc\x1b7\x1b8ok", "ok"),  # 20: nF & 2-byte ESC
        ("a\x00\x07\x08\x0b\x0c\x1f\x7f\rb", "ab"),  # 21: C0 + DEL + bare CR
        ("a\x80\x85\x8e\x8f\x9c\u202e\u200b\ufeff\u2028\u2029\ud800b", "ab"),  # 22: C1 + Cf/Zl/Zp/Cs
    ]
    assert len(cases) == 22
    for raw, expected in cases:
        out = _assert_sanitized_and_idempotent(raw)
        assert out == expected, (raw, out, expected)


def test_sanitizer_redacts_pem_putty_ppk_and_der_pkcs8_including_after_equals() -> None:
    body = _join("MIIEowIB", "AAKCAQEA", "01234567", "89abcdef", "GHIJKLMN", "OPQRSTUV")
    pem_full = _join(
        "-----",
        "BEGIN ",
        "RSA ",
        "PRIVATE ",
        "KEY",
        "-----\n",
        "Proc-Type: 4,ENCRYPTED\n",
        "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n",
        body,
        "\n-----",
        "END ",
        "RSA ",
        "PRIVATE ",
        "KEY",
        "-----\nok",
    )
    out_pem = _assert_sanitized_and_idempotent(pem_full, [body, "AES-128-CBC"])
    assert out_pem == "[REDACTED]\nok"

    pem_json_esc = _join(
        '{"k": "-----',
        "BEGIN ",
        "OPENSSH ",
        "PRIVATE ",
        "KEY",
        r"-----\n",
        body,
        r"\n-----",
        "END ",
        "OPENSSH ",
        "PRIVATE ",
        "KEY",
        '-----"}',
    )
    _assert_sanitized_and_idempotent(pem_json_esc, [body])

    # Public key PEM is preserved.
    pub_pem = _join("-----", "BEGIN ", "PUBLIC ", "KEY", "-----\nAAAAB3Nza\n-----", "END ", "PUBLIC ", "KEY", "-----")
    assert _assert_sanitized_and_idempotent(pub_pem) == pub_pem

    # PuTTY PPK v2 & v3 + standalone Private-Lines / Private-MAC.
    ppk_priv = _join("AAABAQC", "secretPPK", "Payload1234567890", "abcdef")
    ppk_mac = _join("01234567", "89abcdef", "fedcba98", "76543210")
    ppk = _join(
        "PuTTY-User-Key-File-",
        "2: ssh-rsa\n",
        "Encryption: none\n",
        "Comment: ops@host\n",
        "Public-Lines: 1\n",
        "AAAAB3NzaC1yc2E\n",
        "Private-Lines: 1\n",
        ppk_priv,
        "\nPrivate-MAC: ",
        ppk_mac,
        "\ndone",
    )
    out_ppk = _assert_sanitized_and_idempotent(ppk, [ppk_priv, ppk_mac])
    assert out_ppk == "[REDACTED]\ndone"

    ppk_partial = _join("Private-Lines: 1\n", ppk_priv, "\nPrivate-MAC: ", ppk_mac)
    _assert_sanitized_and_idempotent(ppk_partial, [ppk_priv, ppk_mac])

    # DER PKCS#8 base64 standalone and right after '='.
    der_rsa = _join("MII", "EvQIB", "ADANBg", "kqhkiG", "9w0BAQ", "EFAASC", "BKcwgg", "SjAgEA", "AoIBAQC")
    der_ed = _join("MC4", "CAQA", "wBQYDK", "2VwBCI", "EIAbCd", "EfGhIj", "KlMnOp", "QrStUv", "WxYz01", "23456789==")
    der_ec = _join("MIGH", "AgEAMB", "MGByqG", "SM49Ag", "EGCCqG", "SM49Aw", "EHBG0w", "awIBAQ", "Qg1234", "567890")
    for blob in (der_rsa, der_ed, der_ec):
        _assert_sanitized_and_idempotent("der " + blob + " end", [blob])
        out_eq = _assert_sanitized_and_idempotent("blob=" + blob, [blob])
        assert out_eq == "blob=[REDACTED]"


def test_sanitizer_redacts_http_headers_yaml_json_and_standalone_auth() -> None:
    sec1 = _join("s3cr3t", "_val_", "991122")
    sec2 = _join("fold", "_cont_", "887766")

    # Standard, x-goog-*, x-amz-*, private-token, API  Key:, CRLF, obs-fold (space & tab).
    raw_headers = _join(
        "Authorization",
        ": ",
        "Bearer ",
        sec1,
        "\r\n ",
        sec2,
        "\r\n",
        "X-Goog-",
        "Api-Key",
        ": ",
        sec1,
        "\r\n",
        "X-Amz-",
        "Security-Token",
        ": ",
        sec1,
        "\r\n",
        "Private-",
        "Token",
        ": ",
        sec1,
        "\r\n",
        "API  ",
        "Key",
        ": ",
        sec1,
        "\r\n",
        "X-Api-",
        "Key",
        ": ",
        sec1,
        "\r\n\t",
        sec2,
        "\r\nHost: example.com",
    )
    out_h = _assert_sanitized_and_idempotent(raw_headers, [sec1, sec2])
    assert "Host: example.com" in out_h

    # Quoted -H / --header CLI flags.
    cli_h1 = _join("curl ", "-H ", '"', "Authorization", ": ", "Bearer ", sec1, '" https://example.com')
    cli_h2 = _join("curl ", "--header=", "'", "X-Goog-", "Api-Key", ": ", sec1, "' https://example.com")
    cli_h3 = _join("curl ", "-H ", '"', "API  ", "Key", ": ", sec1, '" https://example.com')
    for sample in (cli_h1, cli_h2, cli_h3):
        out_c = _assert_sanitized_and_idempotent(sample, [sec1])
        assert "https://example.com" in out_c
        assert "[REDACTED]" in out_c

    # JSON-escaped HTTP headers + obs-fold + escaped JSON key/val.
    json_esc_hdr = _join(
        '{"req": "GET / HTTP/1.1\\r\\n',
        "Authorization",
        ": ",
        "Bearer ",
        sec1,
        "\\r\\n ",
        sec2,
        "\\r\\n",
        "X-Goog-",
        "Signature",
        ": ",
        sec1,
        '\\r\\nHost: example.com"}',
    )
    out_je = _assert_sanitized_and_idempotent(json_esc_hdr, [sec1, sec2])
    assert "Host: example.com" in out_je

    escaped_json_obj = _join(r"{\"", "api_", "token", r"\":\"", sec1, r"\",\"ok\":\"yes\"}")
    out_ejo = _assert_sanitized_and_idempotent(escaped_json_obj, [sec1])
    assert r"\"ok\":\"yes\"" in out_ejo

    # YAML secrets + block scalars.
    yaml_block = _join(
        "api_",
        "token",
        ": |\n  ",
        sec1,
        "\n\n  ",
        sec2,
        "\n",
        "client_",
        "secret",
        ": >-\n  ",
        sec1,
        "\nnormal: ok",
    )
    out_y = _assert_sanitized_and_idempotent(yaml_block, [sec1, sec2])
    assert "normal: ok" in out_y

    # JSON object with api_token & header keys.
    json_obj = _join('{"', "api_", "token", '": "', sec1, '", "', "API  ", "Key", '": "', sec2, '", "status": "ok"}')
    out_j = _assert_sanitized_and_idempotent(json_obj, [sec1, sec2])
    assert '"status": "ok"' in out_j

    # Standalone auth schemes (NO .*, preserve trailing words & already-redacted).
    bearer_call = _join("error using ", "Bearer ", sec1, " for call")
    assert _assert_sanitized_and_idempotent(bearer_call, [sec1]) == "error using Bearer [REDACTED] for call"
    basic_fail = _join("got ", "Basic ", sec1, " failure")
    assert _assert_sanitized_and_idempotent(basic_fail, [sec1]) == "got Basic [REDACTED] failure"


def test_sanitizer_redacts_params_uris_bare_creds_and_red_smug() -> None:
    sec = _join("S3cr3t", "Tok", "98765")

    # Query / matrix / fragment / bare params.
    param_cases = [
        _join("https://example.com/a?", "key", "=", sec, "&page=1"),
        _join("https://example.com/app;", "jsessionid", "=", sec, "/home?page=1"),
        _join("https://example.com/cb#", "otp", "=", sec, "&ok=1"),
        _join("totp", "=", sec),
        _join("auth_", "code", "=", sec),
        _join("hmac", "=", sec),
        _join("x_goog_", "sig", "=", sec),
        _join("next", "=https://evil.test/cb?x=", sec),
        _join("token", "=//", sec),
        _join("authorization", "=Bearer ", sec, " ok"),
        _join("url=https://example.com/auth?", "otp", "=", sec),
        _join("url=https%3A%2F%2Fexample.com%2Fauth%3F", "otp", "%3D", sec, "%26ok%3D1"),
        _join("url=https%253A%252F%252Fexample.com%252Fauth%253F", "otp", "%253D", sec, "%2526ok%253D1"),
    ]
    for case in param_cases:
        out = _assert_sanitized_and_idempotent(case, [sec])
        assert "[REDACTED]" in out

    # Raw, 1x, 2x, backslashed URIs + uri_user_only_at + slash_only_pw + at_slash_bare.
    uri_cases = [
        _join("https://", "alice", ":", sec, "@example.com/path"),
        _join("https://", sec, "@github.com/org/repo.git"),  # uri_user_only_at
        _join("https://", ":", sec, "@example.com/path"),  # empty-user pw
        _join("//", ":", sec, "@example.com/path"),  # slash_only_pw
        _join("https:///", ":", sec, "@example.com/path"),  # slash_only_pw triple
        _join("/", ":", sec, "@example.com/path"),  # slash_only_pw single
        _join("alice", ":", sec, "@/path"),  # at_slash_bare
        _join("https://", "alice", ":", sec, "@/"),  # uri at_slash
        _join("alice", ":", sec, "@example.com/api"),
        _join("https://", "alice@corp.test", ":", sec, "@example.com/path"),
        _join("https:\\/\\/", "alice", ":", sec, "@example.com\\/path"),
        _join("https:\\\\", "alice", ":", sec, "@example.com\\path"),
        _join("https://", "alice", ":", sec, "\\@example.com/path"),
        _join("https%3A%2F%2F", "alice", "%3A", sec, "%40example.com%2Fpath"),
        _join("https%253A%252F%252F", "alice", "%253A", sec, "%2540example.com%252Fpath"),
    ]
    for case in uri_cases:
        out = _assert_sanitized_and_idempotent(case, [sec])
        assert "[REDACTED]" in out

    # [[REDACTED]] collapse BEFORE params & token=//[REDACTED] <S> & all red_smug_*.
    smug_cases = [
        _join("[[", "REDACTED", "]]"),
        _join("token", "=[[", "REDACTED", "]]"),
        _join("token", "=[[", "REDACTED", "]]", sec),
        _join("token", "=[REDACTED]", sec),
        _join("token", "=", sec, "[REDACTED]"),
        _join("token", "=//[REDACTED] ", sec),
        _join("token", "=//[REDACTED]", sec),
        _join("authorization", "=Bearer [REDACTED] ", sec),
        _join("Authorization", ": ", "Bearer [REDACTED] ", sec),
        _join("Bearer ", "[REDACTED]", sec, " for call"),
        _join("Basic ", "[REDACTED]", sec, " failure"),
        _join("https://", "[REDACTED]", ":", sec, "@example.com/api"),
        _join("https://", "alice", ":[REDACTED]", sec, "@example.com/api"),
        _join("[REDACTED]", ":", sec, "@example.com/api"),
        _join('{"', "api_", "token", '": "[REDACTED]', sec, '"}'),
        _join("api_", "token", ": [REDACTED]", sec),
        _join("curl ", "-", "u [REDACTED]", ":", sec, " https://example.com"),
        _join("curl ", "--", "bearer ", "[REDACTED]", sec, " https://example.com"),
    ]
    for case in smug_cases:
        out = _assert_sanitized_and_idempotent(case, [sec])
        assert "[REDACTED]" in out
        assert "[[REDACTED]]" not in out


def test_sanitizer_redacts_cli_flags_and_token_prefixes_and_webhooks_and_jwts() -> None:
    sec = _join("S3cr3t", "Cli", "Value123")
    cli_cases = [
        _join("curl ", "--", "oauth2-", "bearer ", sec, " https://example.com"),
        _join("curl ", "--", "bearer", "=", sec, " https://example.com"),
        _join("tool ", "--", "api", "-", "key ", sec),
        _join("tool ", "--", "pass", "word=", sec),
        _join("curl ", "-", "u ", "alice", ":", sec, " https://example.com"),
        _join("curl ", "-", "U ", "proxy", ":", sec, " https://example.com"),
        _join("curl ", "-", "u", '"', "alice", ":", sec, '" https://example.com'),
        _join("curl ", "-", "u ", '"', "alice", ":", sec, ';tail" https://example.com'),
        _join("python ", "-", "u script.py; curl ", "-", "u ", "alice", ":", sec, " https://example.com"),
        _join("curl ", "-", "u", "alice", ":", sec, " https://example.com"),
        _join("python ", "-", "u ", "--", "api", "-", "key ", sec),
    ]
    for case in cli_cases:
        out = _assert_sanitized_and_idempotent(case, [sec])
        assert "[REDACTED]" in out

    # Explicitly verify github_pat_ is in pre-filter markers!
    assert "github_pat_" in mod._TOKEN_PREFILTER_MARKERS

    tokens = [
        _join("github", "_pat_", "11AA", "BBCCDD", "22334455", "66778899", "_abcdef", "ghijklmno"),
        _join("ghp", "_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2", "M3n4O5p6", "Q7r8"),
        _join("pypi", "-", "AgEIcHl", "waS5vcmc", "CjEyMzQ", "1Njc4OTA", "1234567890"),
        _join("SG", ".", "AbCdEfGh", "IjKlMnOp", "QrStUv", ".", "12345678", "90AbCdEf", "GhIjKlMn", "OpQrStUvWxYz"),
        _join("AIza", "SyA1b2C3", "d4E5f6G7", "h8I9j0K1", "l2M3n4O5", "p6Q"),
        _join("xox", "b-", "123456789012-", "1234567890123-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx"),
        _join("glpat", "-", "AbCdEfGh", "IjKlMnOp", "QrSt"),
        _join("AKIA", "TEST", "1234", "5678", "ABCD"),
        # Discord 4/4 ({17,32} segment-1 lengths + mfa.)
        _join("M", "TExMjIz", "MzQ0NTU2Ng", ".", "AbCdEf", ".", "01234567", "89abcdef", "0123456789a"),  # 17-char seg1
        _join(
            "M", "TExMjIz", "MzQ0NTU2", "Njc3ODg5", "OTAxMg", ".", "AbCdEf", ".", "01234567", "89abcdef", "0123456789a"
        ),
        _join(
            "O",
            "TExMjIz",
            "MzQ0NTU2",
            "Njc3ODg5",
            "OTAxMjM0",
            ".",
            "XyZ123",
            ".",
            "01234567",
            "89abcdef",
            "01234567",
            "89abcdef",
            "012345",
        ),  # 32-char
        _join(
            "mfa",
            ".",
            "a1b2c3d4e5f6",
            "g7h8i9j0k1l2",
            "m3n4o5p6q7r8",
            "s9t0u1v2w3x4",
            "y5z6a7b8c9d0",
            "e1f2g3h4i5j6",
            "k7l8m9n0o1p2",
        ),
        # Discord & Slack webhooks
        _join(
            "https://",
            "discord.com/",
            "api/webhooks/",
            "123456789012345678",
            "/",
            "a1b2c3d4e5f6",
            "g7h8i9j0k1l2",
            "m3n4o5p6q7r8",
        ),
        _join("https://", "hooks.", "slack.com/", "services/", "T00AA11BB", "/B00CC22DD", "/XxYyZz11", "223344556677"),
        # JWT
        _join(
            "eyJ",
            "hbGciOiJ",
            "IUzI1NiJ9",
            ".",
            "eyJ",
            "zdWIiOiI",
            "xMjM0NTY3ODkwIn0",
            ".",
            "dBjftJeZ4C",
            "VP-mB92K27",
            "uhbUJU1p1r",
            "_wW1gFWFOEjXk",
        ),
    ]
    for tok in tokens:
        out = _assert_sanitized_and_idempotent("prefix " + tok + " suffix", [tok])
        assert "[REDACTED]" in out


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/path?page=1&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "[REDACTED]",
    ],
)
def test_sanitizer_preserves_benign_strings(benign: str) -> None:
    assert mod._sanitize_diagnostic(benign) == benign
    assert mod._sanitize_diagnostic(mod._sanitize_diagnostic(benign)) == benign


def test_sanitizer_linear_time_under_60ms_on_stress_bombs() -> None:
    bombs: dict[str, str] = {
        "50k_cli_u": "python " + (_join("-", "u ") * 16666),
        "100k_cli_u": "curl " + (_join("-", "u ") * 33333),
        "100k_cli_u_colon": "curl " + (_join("-", "u ", "a", ":", "b ") * 14285),
        "100k_cli_u_semi": "python " + (_join("-", "u ") * 16666) + "; curl " + (_join("-", "u ") * 16666),
        "50k_basic": _join("Basic", " ") + ("a" * 50000),
        "Basic*8k": _join("Basic", " ") * 8000,
        "50k_json_esc": '"' + (r"\"" * 25000) + '"',
        "50k_query": "?" + ("a=1&" * 12500),
        "enc_https_bare_at_50k": "https%3A%2F%2F" + ("@" * 50000),
        "enc_https_red_50k": "https%3A%2F%2F" + ("[REDACTED]" * 5000) + "%40example.com",
        "https_ats_up_4k": "https://" + (_join("u", ":", "p", "@") * 4000) + "example.com",
        "https_ats_up_8k": "https://" + (_join("u", ":", "p", "@") * 8000) + "example.com",
        "dbl_bracket_red": ("[" * 25000) + "REDACTED" + ("]" * 25000),
        "eq_dbl_open_50k": _join("token", "=") + ("[" * 50000),
        "nested_uri_bomb": ("https://" * 4000) + _join("u", ":", "p", "@example.com"),
    }
    for name, payload in bombs.items():
        t0 = time.perf_counter()
        once = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, "%s took %.4fs (>= 0.06s)" % (name, elapsed)
        twice = mod._sanitize_diagnostic(once)
        assert twice == once, "%s is not idempotent" % name


def test_sanitizer_closes_wave2_extra_smuggling_uri_header_and_cli_leaks() -> None:
    sec = _join("Dyn", "Sec", "9482", "X7Q")
    sec_lower = _join("dyn", "sec", "lower", "only")
    red = _join("[", "REDACTED", "]")
    dred = _join("[", "[", "REDACTED", "]", "]")
    tred = _join("[", "[", "[", "REDACTED", "]", "]", "]")

    cases: dict[str, str] = {
        "red_smug_at_slash": _join(red, "@/", sec),
        "red_smug_at_slash_uri": _join("https://", red, "@/", sec, "@example.com/a"),
        "red_smug_colon_slash": _join(red, ":/", sec),
        "red_smug_colon_slash_uri": _join("https://", red, ":/", sec, "@example.com/a"),
        "red_smug_slash": _join(red, "/", sec),
        "red_smug_slash_uri": _join("https://", red, "/", sec, "@example.com/a"),
        "red_smug_pct_slash": _join(red, "%2F", sec),
        "red_smug_tok_sp": _join("token", "=", red, " ", sec),
        "red_smug_tok_sp_uri": _join("https://example.com/a?", "token", "=", red, " ", sec, "&ok=1"),
        "dbl_bracket_red_sp": _join(dred, " ", sec),
        "dbl_bracket_bearer": _join("Bearer ", dred, " ", sec),
        "dbl_bracket_bearer_midline": _join("log Authorization: Bearer ", dred, " ", sec),
        "dbl_bracket3_bearer": _join("Bearer ", tred, " ", sec),
        "bearer_red_smug_tok": _join("Bearer ", red, "tok ", sec),
        "bearer_red_smug_clean_sp": _join("Bearer ", red, " ", sec),
        "bearer_red_red_smug": _join("Bearer ", red, " ", red, " ", sec),
        "dbl_bracket_basic": _join("Basic ", dred, " ", sec),
        "dbl_bracket_digest": _join("Digest ", dred, " ", sec),
        "dbl_slash_red_sp": _join("// ", red, " ", sec),
        "dbl_slash_red_sp2": _join("//", red, " ", sec),
        "eq_dbl_slash_red_sp": _join("token", "=// ", red, " ", sec),
        "eq_dbl_slash_red_red_sp": _join("token", "=// ", red, " ", red, " ", sec),
        "slash_only_pw_colon_1": _join("https://:/", sec, "@example.com"),
        "slash_only_pw_colon_2": _join(":/", sec, "@example.com"),
        "slash_only_pw_colon_3": _join(":", sec, "@example.com"),
        "slash_only_pw_empty_1": _join("/:", sec, "@"),
        "slash_only_pw_empty_2": _join("///", sec, "@example.com"),
        "slash_only_pw_empty_3": _join("/", sec, ":@example.com"),
        "slash_only_pw_empty_pct": _join("http%3A%2F%2F%2F", sec, "%40example.com"),
        "at_slash_bare_uri": _join("https://", "alice", "@/", sec, "@example.com/a"),
        "at_slash_bare_pct_uri": _join("https%3A%2F%2F", "alice", "%40%2F", sec, "%40example.com%2Fa"),
        "at_slash_bare_pct2_uri": _join("https%253A%252F%252F", "alice", "%2540%252F", sec, "%2540example.com%252Fa"),
        "at_slash_bare_raw": _join("alice", "@/", sec, "@example.com/a"),
        "hdr_api_key_nocolon": _join("API", "-", "Key ", sec),
        "hdr_api_key_nocolon_sp": _join("API", " ", "Key ", sec),
        "hdr_x_api_key_nocolon": _join("X-", "API-", "Key ", sec),
        "hdr_x_api_key_nocolon_curl": _join("curl -H '", "X-", "API-", "Key ", sec, "' https://example.com"),
        "eq_dbl_bracket_red_red": _join("token", "=", dred, " ", red, " ", sec),
        "eq_dbl_slash_red_sp_red": _join("token", "=// ", red, " ", sec, " ", red),
        "dbl_slash_eq_red_sp": _join("//=", red, " ", sec),
        "dbl_slash_eq_sp_red_sp": _join("//= ", red, " ", sec),
        "bearer_chain_3": _join("Bearer ", red, " ", red, " ", red, " ", sec),
        "cli_bearer_dbl_brack": _join("curl --", "bearer ", dred, " ", sec, " https://example.com"),
        "cli_bearer_eq_dbl_brack": _join("curl --", "bearer=", dred, " ", sec, " https://example.com"),
        "cli_bearer_dbl_slash_red": _join("curl --", "bearer // ", red, " ", sec, " https://example.com"),
        "cli_bearer_dbl_slash_red_red": _join("curl --", "bearer // ", red, " ", red, " ", sec, " https://example.com"),
        "cli_u_dbl_brack_quoted_url": _join(
            'python -u "script.py"; curl -', "u ", dred, " ", sec, ' "https://example.com"'
        ),
        "red_smug_tok_sp_lower": _join("token", "=", red, " ", sec_lower),
    }

    for name, raw in cases.items():
        out = _assert_sanitized_and_idempotent(raw, [sec, sec_lower])
        assert red in out, "%s missing marker: %r" % (name, out)
        assert "[[" not in out and "]]" not in out, "%s left nested brackets: %r" % (name, out)

    # Trailing URLs on CLI bearer flags are preserved without breaking idempotency.
    cli_url = _join("curl --", "bearer=", dred, " ", sec, " https://example.com")
    assert _assert_sanitized_and_idempotent(cli_url, [sec]) == "curl --bearer=[REDACTED] https://example.com"


def test_sanitizer_redacts_short_slack_webhooks_and_preserves_benign_strings() -> None:
    slack_short = _join("https://", "hooks.", "slack.com/", "services/", "T000AAA", "/B000BBB", "/XxYyZz", "123456")
    slack_wf_short = _join(
        "https://", "hooks.", "slack.com/", "workflows/", "T000AAA", "/A000BBB", "/12345678", "/XxYyZz", "123456"
    )
    slack_std = _join(
        "https://", "hooks.", "slack.com/", "services/", "T01234567", "/B01234567", "/AaBbCcDd", "EeFf1122", "33445566"
    )
    for wh, marker in (
        (slack_short, "XxYyZz123456"),
        (slack_wf_short, "XxYyZz123456"),
        (slack_std, "AaBbCcDdEeFf112233445566"),
    ):
        out = _assert_sanitized_and_idempotent("notify " + wh, [marker, "T000AAA", "T01234567"])
        assert "[REDACTED]" in out

    benign_cases = [
        "https://hooks.slack.com/services/docs",
        "https://hooks.slack.com/services/T123/B456/short",
        "the api key is missing",
        "API key required for access",
        "see API-Key header docs",
        "https://example.com/app;jsessionid=[REDACTED]/home?page=1",
        "token=[REDACTED] status=ok",
        "curl --bearer [REDACTED] https://example.com",
        "curl --bearer=[REDACTED] https://example.com",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
    ]
    for benign in benign_cases:
        assert _assert_sanitized_and_idempotent(benign) == benign


def test_sanitizer_wave2_linear_time_stress_bombs() -> None:
    bombs: dict[str, str] = {
        "https_ats_sp_4k": "https://" + ("@ " * 4000),
        "https_ats_sp_8k": "https://" + ("@ " * 8000),
        "https_ats_sp_16k": "https://" + ("@ " * 16000),
        "50k_red_smug_sp": _join("[", "REDACTED", "] ") * 4500,
        "eq_red_close_50k": _join("token", "=[", "REDACTED") + ("]" * 50000),
        "50k_tok_dbl_brack": _join("token", "=") + ("[" * 25000) + "REDACTED" + ("]" * 25000),
        "50k_api_key_sp": _join("api  ", "key ") * 5500,
        "enc2_https_bare_at_100k": "https%253A%252F%252F" + ("@" * 100000),
    }
    for name, payload in bombs.items():
        t0 = time.perf_counter()
        once = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, "%s took %.4fs (>= 0.06s)" % (name, elapsed)
        twice = mod._sanitize_diagnostic(once)
        assert twice == once, "%s is not idempotent" % name


def test_sanitizer_redacts_standalone_digest_params_and_preserves_benign_prose() -> None:
    sec = _join("Dyn", "Sec", "9482", "X7Q")
    sec2 = _join("Sec", "Two", "7788", "Z")
    red = _join("[", "REDACTED", "]")
    dred = _join("[", red, "]")

    cases: dict[str, str] = {
        "digest_resp_dq": _join("Digest ", "response", '="', sec, '"'),
        "digest_resp_sq": _join("Digest ", "response", "='", sec, "'"),
        "digest_resp_unquoted": _join("Digest ", "response", "=", sec),
        "digest_resp_json_esc": _join('{"msg": "Digest ', "response", '=\\"', sec, '\\""}'),
        "digest_resp_unclosed": _join("Digest ", "response", '="', sec),
        "digest_resp_esc_quote": _join("Digest ", "response", '="ab\\"cd', sec, '"'),
        "digest_resp_bws": _join("Digest ", "response", ' = "', sec, '"'),
        "digest_empty_then_nonce": _join("Digest ", "response", "=, ", "nonce", '="', sec, '"'),
        "digest_multi_comma": _join(
            "Digest ",
            "username",
            '="alice", realm="api", ',
            "nonce",
            '="',
            sec,
            '", uri="/v1", ',
            "response",
            '="',
            sec2,
            '", ',
            "opaque",
            '="',
            sec,
            '", ',
            "cnonce",
            '="',
            sec2,
            '", nc=00000001, qop=auth, algorithm=SHA-256',
        ),
        "digest_multi_comma_nospace": _join(
            "Digest ",
            "username",
            '="alice",',
            "nonce",
            '="',
            sec,
            '",',
            "response",
            '="',
            sec2,
            '",',
            "opaque",
            '="',
            sec,
            '",',
            "cnonce",
            '="',
            sec2,
            '"',
        ),
        "digest_multi_space": _join(
            "Digest ",
            "username",
            "=alice ",
            "nonce",
            "=",
            sec,
            " ",
            "response",
            "=",
            sec2,
            " qop=auth",
        ),
        "digest_user_star_unquoted": _join(
            "Digest ", "username*", "=UTF-8''alice%20", sec, ", ", "response", '="', sec2, '"'
        ),
        "digest_user_star_quoted": _join(
            "Digest ", "username*", "=\"UTF-8''alice%20", sec, '", ', "response", '="', sec2, '"'
        ),
        "digest_upper": _join(
            "DIGEST ",
            "RESPONSE",
            '="',
            sec,
            '", ',
            "NONCE",
            '="',
            sec2,
            '", ',
            "OPAQUE",
            '="',
            sec,
            '", ',
            "CNONCE",
            '="',
            sec2,
            '", ',
            "USERNAME",
            '="',
            sec,
            '"',
        ),
        "digest_lower": _join("digest ", "response", '="', sec, '"'),
        "digest_nextnonce_rspauth": _join(
            "Digest ",
            "nextnonce",
            '="',
            sec,
            '", ',
            "rspauth",
            '="',
            sec2,
            '", ',
            "authzid",
            '="',
            sec,
            '"',
        ),
        "digest_midline_hdr": _join(
            "log ", "Authorization", ": Digest ", "username", '="alice", ', "response", '="', sec, '" ok'
        ),
        "digest_param_auth": _join(
            "authorization", "=Digest ", "response", '="', sec, '", ', "nonce", '="', sec2, '" ok'
        ),
        "digest_smug_dred": _join("Digest ", dred, " ", sec),
        "digest_resp_smug_q": _join("Digest ", "response", '="', dred, " ", sec, '"'),
        "digest_resp_smug_u": _join("Digest ", "response", "=", red, " ", sec),
        "digest_resp_red_then_ustar": _join("Digest ", "response", "=", red, " ", "username*", "=UTF-8''", sec),
        "digest_resp_dred_then_ustar": _join(
            "Digest ", "response", "=", dred, " ", sec, " ", "username*", "=UTF-8''", sec2
        ),
        "digest_resp_then_bearer": _join("Digest ", "response", '="', sec, '" ', "Bearer ", sec2),
        "digest_raw_token": _join("Digest ", sec),
        "digest_realm_then_resp": _join('Digest realm="api", ', "response", '="', sec, '"'),
    }
    for name, raw in cases.items():
        out = _assert_sanitized_and_idempotent(raw, [sec, sec2])
        assert red in out, "%s missing marker: %r" % (name, out)
        assert "[[" not in out and "]]" not in out, "%s left nested brackets: %r" % (name, out)

    exact_cases: list[tuple[str, str]] = [
        (_join("Digest ", "response", '="', sec, '"'), 'Digest response="[REDACTED]"'),
        (_join("Digest ", "response", "=", sec), "Digest response=[REDACTED]"),
        (
            _join(
                'Digest realm="api", ', "nonce", '="', sec, '", ', "response", '="', sec2, '", qop=auth, nc=00000001'
            ),
            'Digest realm="api", nonce="[REDACTED]", response="[REDACTED]", qop=auth, nc=00000001',
        ),
        (
            _join("Digest ", "username*", "=UTF-8''alice%20", sec, ", ", "response", '="', sec2, '"'),
            'Digest username*=[REDACTED], response="[REDACTED]"',
        ),
        (
            _join("log ", "Authorization", ": Digest ", "username", '="alice", ', "response", '="', sec, '" ok'),
            "log Authorization: [REDACTED] ok",
        ),
        (
            _join("Digest ", "response", '="', sec, '" ', "Bearer ", sec2),
            'Digest response="[REDACTED]" Bearer [REDACTED]',
        ),
    ]
    for raw, expected in exact_cases:
        assert _assert_sanitized_and_idempotent(raw, [sec, sec2]) == expected

    benign_digest = [
        "Digest mismatch",
        "Digest mismatch.",
        "Digest format=sha256",
        "Digest format=sha256, status=ok",
        "Digest header invalid",
        "Digest verification failed",
    ]
    for benign in benign_digest:
        assert _assert_sanitized_and_idempotent(benign) == benign


def test_sanitizer_closes_enc2_userinfo_pw_and_preserves_prose_bearer() -> None:
    sec = _join("Dyn", "Sec", "9482", "X7Q")
    sec_lower = _join("dyn", "sec", "lower", "only")
    red = _join("[", "REDACTED", "]")
    dred = _join("[", red, "]")

    enc_cases: dict[str, str] = {
        "enc2_uri_lower": _join("https%253a%252f%252f", "alice", "%253a", sec, "%2540example.com%252fa"),
        "enc2_uri_upper": _join("https%253A%252F%252F", "alice", "%253A", sec, "%2540example.com%252Fa"),
        "enc2_raw_scheme": _join("https://", "alice", "%253a", sec, "%2540example.com/a"),
        "enc2_raw_scheme_upper": _join("https://", "alice", "%253A", sec, "%2540example.com/a"),
        "enc2_enc1_scheme": _join("https%3a%2f%2f", "alice", "%253a", sec, "%2540example.com%2fa"),
        "enc2_enc1_scheme_upper": _join("https%3A%2F%2F", "alice", "%253A", sec, "%2540example.com%2Fa"),
        "enc2_mixed_slash": _join("https%253a//", "alice", "%253a", sec, "%2540example.com/a"),
        "enc2_bare_lower": _join("alice", "%253a", sec, "%2540example.com"),
        "enc2_bare_upper": _join("alice", "%253A", sec, "%2540example.com"),
        "enc2_bare_path_lower": _join("alice", "%253a", sec, "%2540example.com%252fa"),
        "enc2_bare_path_upper": _join("alice", "%253A", sec, "%2540example.com%252Fa"),
        "enc2_bare_empty_user": _join("%253a", sec, "%2540example.com"),
        "enc2_bare_empty_user_upper": _join("%253A", sec, "%2540example.com"),
        "enc2_bare_after_enc2_eq": _join("url%253d", "alice", "%253a", sec, "%2540example.com"),
        "enc2_bare_after_enc2_sp": _join("msg%2520", "alice", "%253a", sec, "%2540example.com"),
        "enc2_bare_colon_slash": _join("%253a%252f", sec, "%2540example.com"),
        "enc2_bare_no_host": _join("alice", "%253a", sec, "%2540"),
        "enc1_bare_lower": _join("alice", "%3a", sec, "%40example.com"),
        "enc1_bare_upper": _join("alice", "%3A", sec, "%40example.com"),
        "enc2_raw_colon_enc2_at": _join("alice", ":", sec, "%2540example.com"),
        "enc2_colon_raw_at": _join("alice", "%253a", sec, "@example.com"),
        "bearer_token_sec": _join("bearer ", "token ", sec),
        "bearer_token_lower_sec": _join("bearer ", "token ", sec_lower),
        "bearer_token_smug": _join("bearer ", "token ", dred, " ", sec),
        "bearer_token_eq": _join("bearer ", "token=", sec),
        "bearer_of_sec": _join("bearer ", "of ", sec),
        "bearer_lower_sec": _join("bearer ", sec_lower),
    }
    for name, raw in enc_cases.items():
        out = _assert_sanitized_and_idempotent(raw, [sec, sec_lower])
        assert red in out, "%s missing marker: %r" % (name, out)

    benign_cases = [
        "the bearer of good news arrived",
        "the bearer token good news arrived",
        "the bearer token is missing",
        "missing bearer token",
        "Bearer of good news",
        "rate limit token bucket exhausted",
        "mailto%3Aalice%40example.com",
        "mailto%253Aalice%2540example.com",
        "https%3A%2F%2Fexample.com%2F%40alice",
        "https%253A%252F%252Fexample.com%252F%2540alice",
        "https%253A%252F%252Fexample.com%253A8080%252F%2540alice",
        "https%253A%252F%252Fexample.com%253Femail%253Dalice%2540example.com",
        "git%40github.com%3Aorg%2Frepo.git",
        "time%3A12%3A30%20alice%40example.com",
        "msg%253Dalice%2540example.com",
    ]
    for benign in benign_cases:
        assert _assert_sanitized_and_idempotent(benign) == benign


def test_sanitizer_wave3_ansi_and_linear_timing() -> None:
    ansi_vectors: dict[str, str] = {
        "sgr": "\x1b[31mhi\x1b[0m",
        "csi_priv": "\x1b[?25lhi\x1b[?25h",
        "csi_tilde": "\x1b[1;5Chi",
        "csi_c1": "\x9b31mhi\x9b0m",
        "osc_bel": "\x1b]0;title\x07hi",
        "osc_st": "\x1b]52;c;abc\x1b\\hi",
        "osc_c1_st": "\x1b]0;title\x9chi",
        "osc_c1": "\x9d0;title\x07hi",
        "dcs": "\x1bPqdata\x1b\\hi",
        "dcs_c1": "\x90qdata\x9chi",
        "sos": "\x1bXdata\x1b\\hi",
        "sos_c1": "\x98data\x9chi",
        "pm": "\x1b^data\x1b\\hi",
        "pm_c1": "\x9edata\x9chi",
        "apc": "\x1b_data\x1b\\hi",
        "apc_c1": "\x9fdata\x9chi",
        "esc_charset": "\x1b(Bhi",
        "esc_charset_alt": "\x1b)0hi",
        "esc_2char": "\x1bMhi",
        "cr_bare": "a\rbhi",
        "nul_bs": "a\x00\x08\x7fhi",
        "bidi_rlo": "\u202ehi\u202c",
        "zwsp": "\u200bhi",
        "ls_ps": "a\u2028b\u2029hi",
    }
    for name, raw in ansi_vectors.items():
        out = _assert_sanitized_and_idempotent(raw)
        assert out.replace("hi", "").replace("a", "").replace("b", "") == "", "%s leaked ctrl: %r" % (name, out)

    bombs: dict[str, str] = {
        "50k_digest_kv": "Digest " + ("a=1, " * 10000),
        "50k_digest_resp_rep": "Digest " + ("response=x " * 4500),
        "50k_digest_unclosed": 'Digest response="' + ("a" * 50000),
        "50k_digest_resp_lbrack": "Digest response=" + ("[" * 50000),
        "50k_pct_at": "a%2540" * 8000,
        "50k_pct_colon_at": ":%2540" + ("a%2540" * 8000),
        "50k_pct_mixed_bomb": ("%253a" * 5000) + ("%2540" * 5000),
    }
    for name, payload in bombs.items():
        t0 = time.perf_counter()
        once = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, "%s took %.4fs (>= 0.06s)" % (name, elapsed)
        assert mod._sanitize_diagnostic(once) == once, "%s is not idempotent" % name


def test_sanitizer_wave4_ppk_esc_cr_and_residuals() -> None:
    sec = _join("Dyn", "Sec", "9482", "X7Q")
    sec2 = _join("Sec", "Two", "7788", "Z")
    sec_lower = _join("dyn", "sec", "lower", "only")
    red = _join("[", "REDACTED", "]")
    dred = _join("[", red, "]")

    cases: dict[str, str] = {
        "putty_ppk_esc_v2_r": _join(
            "PuTTY-User-Key-File-",
            "2: ssh-rsa\\r",
            "Encryption: none\\r",
            "Comment: ops\\r",
            "Public-Lines: 1\\r",
            "AAAAB3NzaC1yc2E\\r",
            "Private-Lines: 1\\r",
            "AAAA",
            sec,
            "\\rPrivate-MAC: ",
            sec2,
            "\\rdone",
        ),
        "putty_ppk_esc_v3_r": _join(
            "PuTTY-User-Key-File-",
            "3: ssh-ed25519\\r",
            "Encryption: none\\r",
            "Key-Derivation: Argon2id\\r",
            "Argon2-Memory: 8192\\r",
            "Private-Lines: 1\\r",
            "AAAA",
            sec,
            "\\rPrivate-MAC: ",
            sec2,
            "\\rdone",
        ),
        "putty_ppk_esc_v2_r_eof": _join(
            "PuTTY-User-Key-File-",
            "2: ssh-rsa\\r",
            "Encryption: none\\r",
            "Private-Lines: 1\\r",
            "AAAA",
            sec,
        ),
        "putty_ppk_esc_v3_r_eof": _join(
            "PuTTY-User-Key-File-",
            "3: ssh-ed25519\\r",
            "Encryption: none\\r",
            "Private-Lines: 1\\r",
            "AAAA",
            sec,
        ),
        "putty_ppk_esc_partial_r": _join("Private-Lines: 1\\r", "AAAA", sec, "\\rPrivate-MAC: ", sec2),
        "putty_ppk_esc_partial_eof_r": _join("Private-Lines: 1\\r", "AAAA", sec),
        "pem_esc_r": _join(
            "-----",
            "BEGIN RSA ",
            "PRIVATE KEY",
            "-----\\r",
            sec,
            "\\r-----",
            "END RSA ",
            "PRIVATE KEY",
            "-----\\rok",
        ),
        "cli_u_spaced": _join("curl -", "u alice ", sec, " https://example.com"),
        "cli_u_spaced_red": _join("curl -", "u ", red, " ", sec, " https://example.com"),
        "cli_u_spaced_dred": _join("curl -", "u ", dred, " ", sec, " https://example.com"),
        "cli_u_spaced_colon": _join("curl -", "u alice: ", sec, " https://example.com"),
        "cli_u_spaced_colon_red": _join("curl -", "u alice:", red, " ", sec, " https://example.com"),
        "cli_u_spaced_quoted_url": _join('python -u "x.py"; curl -', "u alice ", sec, ' "https://example.com/p"'),
        "cli_bearer_spaced": _join("curl --", "bearer alice ", sec, " https://example.com"),
        "dbl_slash_eq_red_sp_tok": _join("token", "=//=", red, " ", sec),
        "dbl_slash_eq_red_sp_bare": _join("//=", red, " ", sec),
        "dbl_slash_eq_sp_red_sp": _join("token", "=// =", red, " ", sec),
        "dbl_slash_eq_sp2_red_sp": _join("token", "=// = ", red, " ", sec),
        "dbl_slash_eq_red_nosp": _join("//=", red, sec),
        "dbl_slash_eq_red_lower": _join("token", "=//=", red, " ", sec_lower),
        "dbl_slash_triple_eq": _join("token", "=///=", red, " ", sec),
        "dbl_slash_x_eq": _join("token", "=x//=", red, " ", sec),
        "dbl_slash_tok_sp": _join("token", "=// ", sec),
        "dbl_slash_tok_eq_sp": _join("token", "=//= ", sec),
        "dbl_slash_red_eq_red_sp": _join("//", red, "=", red, " ", sec),
        "bearer_dbl_slash_eq": _join("Bearer //=", red, " ", sec),
        "token_eq_ok_dbl_slash": _join("token", "=ok //=", red, " ", sec),
        "dbl_slash_a_red_sp": _join("token", "=// a=", red, " ", sec),
        "hdr_x_auth_token_nocolon": _join("X-Auth-", "Token ", sec),
        "hdr_x_auth_token_nocolon_sp": _join("X Auth ", "Token ", sec),
        "hdr_x_access_token_nocolon": _join("X-Access-", "Token ", sec),
        "hdr_x_refresh_token_nocolon": _join("X-Refresh-", "Token ", sec),
        "hdr_x_private_token_nocolon": _join("X-Private-", "Token ", sec),
        "hdr_x_csrf_token_nocolon": _join("X-CSRF-", "Token ", sec),
        "hdr_x_vault_token_nocolon": _join("X-Vault-", "Token ", sec),
        "hdr_auth_token_nocolon": _join("auth-", "token ", sec),
        "hdr_private_token_nocolon": _join("private-", "token ", sec),
        "hdr_curl_x_auth_token_nocolon": _join("curl -H '", "X-Auth-", "Token ", sec, "' https://example.com"),
        "red_at_bare_tok": _join(red, "@", sec),
        "red_at_bare_tok_sp": _join(red, "@ ", sec),
        "red_at_bare_tok_host": _join(red, "@", sec, " ok"),
        "red_at_bare_tok_colon": _join(red, "@:", sec),
        "red_at_bare_tok_chained": (red + "@") * 4,
        "red_at_user_host": _join(red, "@", sec, "@example.com"),
        "https_sp_at_colon": _join("https://", "alice: ", sec, "@example.com"),
        "https_sp_at_scheme": _join("https:// ", sec, "@example.com"),
        "https_sp_at_user": _join("https://", "alice ", sec, "@example.com"),
        "https_sp_at_before": _join("https://", sec, " @example.com"),
        "https_sp_at_user_pass_sp": _join("https://", "alice:", sec, " @example.com"),
        "https_sp_at_colon_both": _join("https://", "alice: ", sec, " @example.com"),
        "https_sp_at_scheme_sp_both": _join("https:// ", sec, " @example.com"),
    }
    for name, raw in cases.items():
        out = _assert_sanitized_and_idempotent(raw, [sec, sec2, sec_lower])
        assert red in out, "%s missing marker: %r" % (name, out)
        assert "[[" not in out and "]]" not in out, "%s left nested brackets: %r" % (name, out)

    exact_cases: list[tuple[str, str]] = [
        (cases["putty_ppk_esc_v2_r"], "[REDACTED]\\rdone"),
        (cases["putty_ppk_esc_v3_r"], "[REDACTED]\\rdone"),
        (cases["putty_ppk_esc_partial_r"], "[REDACTED]"),
        (cases["putty_ppk_esc_partial_eof_r"], "[REDACTED]"),
        (cases["cli_u_spaced"], "curl -u [REDACTED] https://example.com"),
        (cases["red_at_bare_tok_host"], "[REDACTED] ok"),
        (cases["red_at_bare_tok_chained"], "[REDACTED]@"),
        (cases["https_sp_at_colon"], "https://[REDACTED]@example.com"),
        (cases["https_sp_at_before"], "https://[REDACTED]@example.com"),
        (_join("https://example.com/p?", "token", "=", sec, ". ok"), "https://example.com/p?token=[REDACTED]. ok"),
        (_join("token", "=", sec, ". ok"), "token=[REDACTED]. ok"),
        (_join("?", "token", "=", sec, ". next"), "?token=[REDACTED]. next"),
        (_join("https://example.com/p?", "token", "=", sec, "."), "https://example.com/p?token=[REDACTED]."),
        (
            _join("curl -", "u ", "alice", ":", sec, ' "https://example.com/p". ok'),
            'curl -u [REDACTED] "https://example.com/p". ok',
        ),
        (
            _join("curl -", "u ", "alice", ":", sec, " (https://example.com/p)"),
            "curl -u [REDACTED] (https://example.com/p)",
        ),
        (
            _join("curl -", "u ", "alice", ":", sec, " [https://example.com/p]"),
            "curl -u [REDACTED] [https://example.com/p]",
        ),
    ]
    for raw, expected in exact_cases:
        assert _assert_sanitized_and_idempotent(raw, [sec, sec2, sec_lower]) == expected

    benign_cases: list[str] = [
        "https://example.com alice@example.com",
        "https://example.com @alice",
        "https://example.com/p alice@example.com",
        "https://docs @team",
        "https://[REDACTED]@example.com/api",
        "https://[REDACTED]@app01:8080/api",
        "[REDACTED]@example.com",
        "[REDACTED]@localhost:8080",
        "ssh [REDACTED]@host",
        "X-Auth-Token header docs",
        "access token expired",
        "auth token invalid",
        "refresh token revoked",
        "https://example.com/p?token=[REDACTED]. ok",
        "token=[REDACTED]. ok",
    ]
    for benign in benign_cases:
        assert _assert_sanitized_and_idempotent(benign) == benign

    # Verify chained bare @ and https:// + space-@ stay strictly linear.
    red_at_50k = (red + "@") * 5000
    assert _assert_sanitized_and_idempotent(red_at_50k) == "[REDACTED]@"
    t0 = time.perf_counter()
    mod._sanitize_diagnostic("https://" + ("@ " * 50000))
    elapsed_50k = time.perf_counter() - t0
    assert elapsed_50k < 0.25, "https_ats_sp_50k unexpectedly slow: %.4fs" % elapsed_50k
