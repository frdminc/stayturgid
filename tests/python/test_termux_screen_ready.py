"""Security hardening, validation, subprocess, and O(N) sanitizer tests for termux_screen_ready."""

from __future__ import annotations

import json
import math
import signal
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
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp.",
        "Pixel 8 (2)._adb-tls-connect._tcp",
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
        " adb-SERIAL (2)._adb-tls-connect._tcp",
        "adb-SERIAL (2)._adb-tls-connect._tcp ",
        "Pixel 8  (2)._adb-tls-connect._tcp",
        "Pixel 8 (0)._adb-tls-connect._tcp",
        "Pixel 8 (2)._adb-tls-connect._tcp;id",
        "adb-serial..bad (2)._adb-tls-connect._tcp",
        "-adb-SERIAL (2)._adb-tls-connect._tcp",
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
    monkeypatch.setattr(mod.os, "getpgrp", lambda: 9999)
    monkeypatch.setattr(mod.os, "killpg", lambda p, s: killpg_calls.append((p, s)))

    class _StubbornProc:
        pid = 4242
        polls = 0
        waits = 0

        def poll(self) -> int | None:
            self.polls += 1
            return None

        def kill(self) -> None:
            raise AssertionError("proc.kill should not be called when pid > 1")

        def wait(self, timeout: float | None = None) -> int:
            self.waits += 1
            return -signal.SIGKILL

    proc: Any = _StubbornProc()
    mod._terminate_process_group(proc, grace_s=0.01)
    assert killpg_calls[0] == (4242, signal.SIGTERM)
    assert killpg_calls[-1] == (4242, signal.SIGKILL)
    assert all(sig == 0 for _, sig in killpg_calls[1:-1])
    assert len(killpg_calls) >= 3
    assert proc.polls >= 1
    assert proc.waits == 1


def test_terminate_process_group_early_leader_exit_and_own_pgrp_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Own process group is never signaled via killpg.
    own_pgrp = 7777
    killpg_calls: list[tuple[int, int]] = []
    killed = {"fallback": False, "waited": False}
    monkeypatch.setattr(mod.os, "getpgrp", lambda: own_pgrp)
    monkeypatch.setattr(mod.os, "killpg", lambda p, s: killpg_calls.append((p, s)))

    class _OwnPgrpProc:
        pid = own_pgrp

        def kill(self) -> None:
            killed["fallback"] = True

        def wait(self, timeout: float | None = None) -> int:
            killed["waited"] = True
            return 0

    own_proc: Any = _OwnPgrpProc()
    mod._terminate_process_group(own_proc, grace_s=0.01)
    assert killpg_calls == []
    assert killed == {"fallback": True, "waited": True}

    # 2. Leader exits early (poll() == 0) while a descendant keeps killpg(pid, 0) alive -> SIGKILL fires.
    desc_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(mod.os, "killpg", lambda p, s: desc_calls.append((p, s)))

    class _EarlyLeaderSurvivingGroup:
        pid = 5555
        polls = 0
        waits = 0

        def poll(self) -> int:
            self.polls += 1
            return 0

        def kill(self) -> None:
            raise AssertionError("proc.kill should not be called")

        def wait(self, timeout: float | None = None) -> int:
            self.waits += 1
            return 0

    surviving: Any = _EarlyLeaderSurvivingGroup()
    mod._terminate_process_group(surviving, grace_s=0.01)
    assert desc_calls[0] == (5555, signal.SIGTERM)
    assert desc_calls[-1] == (5555, signal.SIGKILL)
    assert surviving.polls >= 1 and surviving.waits == 1

    # 3. Group disappears cleanly during polling -> no SIGKILL sent.
    clean_calls: list[tuple[int, int]] = []

    def _vanishing_killpg(p: int, s: int) -> None:
        clean_calls.append((p, s))
        if s == 0:
            raise ProcessLookupError

    monkeypatch.setattr(mod.os, "killpg", _vanishing_killpg)
    vanishing: Any = _EarlyLeaderSurvivingGroup()
    mod._terminate_process_group(vanishing, grace_s=0.05)
    assert clean_calls == [(5555, signal.SIGTERM), (5555, 0)]


# ---------------------------------------------------------------------------
# 4. Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact)
# ---------------------------------------------------------------------------


def _assert_sanitized_and_idempotent(raw: str, forbidden_substrings: list[str] | tuple[str, ...] = ()) -> str:
    once = mod._sanitize_diagnostic(raw)
    twice = mod._sanitize_diagnostic(once)
    assert twice == once, "sanitizer is not idempotent:\n  once:  %r\n  twice: %r" % (once, twice)
    for forbidden in forbidden_substrings:
        assert forbidden not in once, "leaked %r in %r" % (forbidden, once)
    return once


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    calls: list[tuple[Any, int | None, bool]] = []
    real_sanitize = diag_redact.sanitize_diagnostic

    def _spy(value: Any, *, max_len: int | None = 512, max_bytes: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return real_sanitize(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    tok = _join("ghp", "_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2", "M3n4O5p6", "Q7r8")
    out = mod._format_diagnostic("err " + tok, max_len=64)
    assert tok not in out and "[REDACTED]" in out
    assert calls == [("err " + tok, None, False)]

    # Bounded coercion for bytes, bytearray, memoryview (valid & released), oversized str, and hostile __str__.
    assert "[REDACTED]" in mod._sanitize_diagnostic(tok.encode("utf-8"))
    assert "[REDACTED]" in mod._sanitize_diagnostic(bytearray(tok.encode("utf-8")))
    assert "[REDACTED]" in mod._sanitize_diagnostic(memoryview(tok.encode("utf-8")))
    released = memoryview(b"abc")
    released.release()
    assert mod._sanitize_diagnostic(released) == "<unprintable>"
    assert mod._sanitize_diagnostic(None) == ""

    class _Hostile:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert mod._sanitize_diagnostic(_Hostile()) == "<unprintable>"

    # Secrets beyond diag_redact default 64 KiB raw cap are still sanitized when max_len=None.
    far_payload = ("a" * 80_000) + " " + tok + " tail"
    sanitized_far = mod._sanitize_diagnostic(far_payload)
    assert tok not in sanitized_far and "[REDACTED]" in sanitized_far

    # Inputs larger than _MAX_CMD_OUTPUT_CHARS are pre-capped before calling shared diag_redact.
    calls.clear()
    huge_str = "x" * (mod._MAX_CMD_OUTPUT_CHARS + 500)
    mod._sanitize_diagnostic(huge_str)
    assert len(calls) == 1 and len(calls[0][0]) == mod._MAX_CMD_OUTPUT_CHARS

    calls.clear()
    huge_bytes = b"y" * (mod._MAX_CMD_OUTPUT_CHARS * 4 + 500)
    mod._sanitize_diagnostic(huge_bytes)
    assert len(calls) == 1 and len(calls[0][0]) == mod._MAX_CMD_OUTPUT_CHARS * 4


def test_format_diagnostic_atomic_redacted_truncation_and_edge_limits() -> None:
    assert mod._format_diagnostic("hello", max_len=0) == ""
    assert mod._format_diagnostic("hello", max_len=-5) == ""
    assert mod._truncate_text("hello", 0) == ""
    assert mod._truncate_text("hello", -1) == ""
    assert mod._truncate_text("ab[REDACTED]cd", 8) == "ab"
    assert mod._truncate_text("ab[REDACTED]cd", 2) == "ab"
    assert mod._truncate_text("ab[REDACTED]cd", 3) == "ab"
    assert mod._truncate_text("[REDACTED]abcdef", 5) == ""

    # Suffix path: never slice through [REDACTED] across every straddling offset.
    suffix = "... [truncated]"
    sample = "prefix " + "[REDACTED]" + " " + ("x" * 20)
    for cut in range(len("prefix ") + 1, len("prefix [REDACTED]")):
        res = mod._truncate_text(sample, cut + len(suffix))
        assert res == "prefix " + suffix
        assert "[RE" not in res or "[REDACTED]" in res
        assert len(res) <= cut + len(suffix)


def test_sanitizer_strips_ansi_c1_c0_and_unicode_controls() -> None:
    cases = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[2J\x1b[Hhome", "home"),
        ("\x1b[?25lhidden", "hidden"),
        ("\x9b31mred\x9b0m", "red"),
        ("\x1b]0;window title\x07ok", "ok"),
        ("\x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1b]0;title\x9cok", ""),  # fail-closed in shared diag_redact
        ("\x9d0;title\x07ok", "ok"),
        ("\x9d0;title\x9cok", "ok"),
        ("\x1bP1$rpayload\x1b\\ok", "ok"),
        ("\x90payload\x9cok", "ok"),
        ("\x1b_appcmd\x1b\\ok", "ok"),
        ("\x9fappcmd\x9cok", "ok"),
        ("\x1b^privmsg\x1b\\ok", "ok"),
        ("\x9eprivmsg\x9cok", "ok"),
        ("\x1bXsos\x1b\\ok", "ok"),
        ("\x98sos\x9cok", "ok"),
        ("\x1b(B\x1b)0ok", "ok"),
        ("a\x00\x07\x08\x0b\x0c\x1f\x7fb", "ab"),
        ("a\rb", "a\nb"),  # bare CR normalized to LF in single_line=False mode
        ("a\x80\x85\x8e\x8f\x9c\u202e\u200b\ufeff\u2028\u2029\ud800b", "a\n\nb"),
    ]
    for raw, expected in cases:
        out = _assert_sanitized_and_idempotent(raw)
        assert out == expected, (raw, out, expected)


def test_sanitizer_redacts_keys_headers_uris_cli_and_tokens_via_shared_diag_redact() -> None:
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
    assert _assert_sanitized_and_idempotent(pem_full, [body, "AES-128-CBC"]) == "[REDACTED]\nok"

    pub_pem = _join("-----", "BEGIN ", "PUBLIC ", "KEY", "-----\nAAAAB3Nza\n-----", "END ", "PUBLIC ", "KEY", "-----")
    assert _assert_sanitized_and_idempotent(pub_pem) == pub_pem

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
    assert "[REDACTED]\ndone" in out_ppk

    sec = _join("S3cr3t", "_val_", "991122")
    cases = [
        _join("Authorization", ": ", "Bearer ", sec, "\r\nHost: example.com"),
        _join("X-Api-", "Key", ": ", sec),
        _join("Private-", "Token", ": ", sec),
        _join("curl ", "-H ", '"', "Authorization", ": ", "Bearer ", sec, '" https://example.com'),
        _join('{"', "api_", "token", '": "', sec, '", "status": "ok"}'),
        _join("error using ", "Bearer ", sec, " for call"),
        _join("got ", "Basic ", sec, " failure"),
        _join("https://", "alice", ":", sec, "@example.com/path"),
        _join("https://", sec, "@github.com/org/repo.git"),
        _join("https://", ":", sec, "@example.com/path"),
        _join("https://example.com/a?", "token", "=", sec, "&page=1"),
        _join("curl ", "--", "oauth2-", "bearer ", sec, " https://example.com"),
        _join("curl ", "-", "u ", "alice", ":", sec, " https://example.com"),
        _join("curl ", "-", "U ", "proxy", ":", sec, " https://example.com"),
        _join("tool ", "--", "api", "-", "key ", sec),
        _join("tool ", "--", "pass", "word=", sec),
    ]
    for case in cases:
        out = _assert_sanitized_and_idempotent(case, [sec])
        assert "[REDACTED]" in out

    tokens = [
        _join("github", "_pat_", "11AA", "BBCCDD", "22334455", "66778899", "_abcdef", "ghijklmno"),
        _join("ghp", "_", "A1b2C3d4", "E5f6G7h8", "I9j0K1l2", "M3n4O5p6", "Q7r8"),
        _join("pypi", "-", "AgEIcHl", "waS5vcmc", "CjEyMzQ", "1Njc4OTA", "1234567890"),
        _join("AIza", "SyA1b2C3", "d4E5f6G7", "h8I9j0K1", "l2M3n4O5", "p6Q"),
        _join("xox", "b-", "123456789012-", "1234567890123-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx"),
        _join("AKIA", "TEST", "1234", "5678", "ABCD"),
        _join("https://", "discord.com/", "api/webhooks/", "123456789012345678", "/", "a1b2c3d4e5f6", "g7h8i9j0k1l2"),
        _join("https://", "hooks.", "slack.com/", "services/", "T00AA11BB", "/B00CC22DD", "/XxYyZz11", "223344556677"),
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


def test_sanitizer_linear_time_smoke() -> None:
    bombs: dict[str, str] = {
        "50k_cli_u": "python " + (_join("-", "u ") * 16666),
        "50k_basic": _join("Basic", " ") + ("a" * 50000),
        "50k_json_esc": '"' + (r"\"" * 25000) + '"',
        "50k_query": "?" + ("a=1&" * 12500),
        "https_ats_sp_16k": "https://" + ("@ " * 16000),
        "50k_alpha": "a" * 50000,
    }
    for name, payload in bombs.items():
        t0 = time.perf_counter()
        once = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, "%s took %.4fs (>= 0.5s)" % (name, elapsed)
        assert mod._sanitize_diagnostic(once) == once, "%s is not idempotent" % name
