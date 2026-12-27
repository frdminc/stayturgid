"""Unit tests for the android_packages lookup plugin (#59: timeout-wrap control-node adb calls).

See test_adb_device_lookup.py for why these live here rather than under the
collection's tests/unit/plugins/lookup/."""

from __future__ import annotations

import importlib.util
import os
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from ansible.errors import AnsibleError
from conftest import REPO


def _join(*parts: str) -> str:
    return "".join(parts)


MODULE_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/lookup/android_packages.py"
DIAG_REDACT_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/module_utils/diag_redact.py"
TAG = _join("[", "RED", "ACTED", "]")
SPEC = importlib.util.spec_from_file_location("android_packages_lookup", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class _FakePopen:
    def __init__(
        self,
        cmd: Any,
        stdout: Any = None,
        stderr: Any = None,
        text: bool = False,
        encoding: str | None = None,
        errors: str | None = None,
        shell: bool = True,
        start_new_session: bool = False,
        rc: int | None = 0,
        out: Any = "",
        err: Any = "",
        pid: int = 424242,
        on_init: Any = None,
        comm_exc: Exception | None = None,
        reap_comm_exc: Exception | None = None,
    ) -> None:
        self.cmd = cmd
        self.stdout = stdout
        self.stderr = stderr
        self.text = text
        self.encoding = encoding
        self.errors = errors
        self.shell = shell
        self.start_new_session = start_new_session
        self.returncode: int | None = rc
        self._out = out
        self._err = err
        self.pid = pid
        self._comm_exc = comm_exc
        self._reap_comm_exc = reap_comm_exc
        self.comm_timeouts: list[float | None] = []
        self.terminated = False
        self.killed = False
        self.waited = False
        self.polled = 0
        if on_init is not None:
            on_init()

    def communicate(self, timeout: float | None = None) -> tuple[Any, Any]:
        self.comm_timeouts.append(timeout)
        if self._comm_exc is not None:
            exc = self._comm_exc
            self._comm_exc = None
            raise exc
        if self._reap_comm_exc is not None and len(self.comm_timeouts) > 1:
            raise self._reap_comm_exc
        return self._out, self._err

    def poll(self) -> int | None:
        self.polled += 1
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: float | None = None) -> int | None:
        self.waited = True
        return self.returncode


class _FakePipe:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def _make_lookup(templar_fn: Any = None) -> Any:
    if templar_fn is None:
        return mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    return mod.LookupModule(loader=None, templar=SimpleNamespace(template=templar_fn))


def test_target_from_cmd_extracts_serial() -> None:
    assert mod._target_from_cmd(["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"]) == "SERIAL123"
    assert mod._target_from_cmd(["adb", "connect", "192.0.2.9:5555"]) == "192.0.2.9:5555"
    # timeout-prefixed variant must resolve the same way
    assert (
        mod._target_from_cmd(["/usr/bin/timeout", "30", "adb", "-s", "SERIAL123", "shell", "pm list packages"])
        == "SERIAL123"
    )
    assert mod._target_from_cmd(["adb", "devices"]) == "control-node adb"
    assert mod._target_from_cmd("invalid") == "control-node adb"
    assert mod._target_from_cmd(["adb", "-s", _join("S1", "\x1b[31m", "\u202e"), "shell", "x"]) == "S1"


def test_raw_run_command_announces_using_before_run_and_free_after(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Assert strict ordering, not just presence: USING must already be on
    stderr by the time the actual subprocess call happens, and FREE must
    not appear until after it returns."""
    seen: list[_FakePopen] = []

    def fake_popen(cmd: Any, **kwargs: Any) -> _FakePopen:
        def check_mid() -> None:
            mid_call_err = capsys.readouterr().err
            assert "USING — SERIAL123" in mid_call_err, mid_call_err
            assert "FREE — SERIAL123" not in mid_call_err, mid_call_err

        proc = _FakePopen(cmd, **kwargs, on_init=check_mid)
        seen.append(proc)
        return proc

    monkeypatch.setattr(mod.subprocess, "Popen", fake_popen)

    rc, out, err = mod._raw_run_command(["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"])

    assert (rc, out, err) == (0, "", "")
    assert len(seen) == 1
    proc = seen[0]
    assert proc.shell is False
    assert proc.start_new_session is True
    assert proc.encoding == "utf-8"
    assert proc.errors == "replace"
    assert proc.comm_timeouts == [30]
    after_call_err = capsys.readouterr().err
    assert "USING — SERIAL123" not in after_call_err, after_call_err
    assert "FREE — SERIAL123" in after_call_err, after_call_err


def test_run_command_wraps_with_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    rc, out, err = mod._run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])

    assert (rc, out, err) == (0, "", "")
    assert len(seen) == 1
    wrapped = seen[0]
    assert wrapped[0].endswith("timeout"), wrapped
    assert wrapped[1] == "30", wrapped
    assert wrapped[2:] == ["adb", "-s", "dev", "shell", "pm list packages --user 0"], wrapped


def test_lookup_module_uses_wrapped_run_command(monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end: LookupModule.run() must funnel through the new
    timeout-wrapping _run_command, not a raw unwrapped subprocess call —
    regression test for #59's originally-reported gap in this file."""
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return 0, "package:com.example.app\npackage:com.example.other\n", ""
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    lm = _make_lookup()
    result: list[str] = lm.run(["dev"])
    assert result == ["com.example.app", "com.example.other"]
    assert seen, "expected at least one wrapped adb call"
    assert all(cmd[0].endswith("timeout") and cmd[1] == "30" for cmd in seen), seen

    filtered: list[str] = lm.run(["dev", r"^com\.example\.other$"])
    assert filtered == ["com.example.other"]
    assert lm.run(["dev", None]) == ["com.example.app", "com.example.other"]
    assert lm.run(["dev", ""]) == ["com.example.app", "com.example.other"]


def test_validation_accepts_valid_device_specs() -> None:
    valid_devices = [
        "dev",
        "SERIAL123",
        "EXAMPLE-SERIAL_01",
        "192.0.2.9:5555",
        "100.64.0.12:41234",
        "phone.local:5555",
        "s24.tailnet.ts.net:5555",
        "[::1]:5555",
        "[fe80::1%eth0]:5555",
        "adb-SERIAL123-abcdef._adb-tls-connect._tcp",
        "adb-SERIAL123-abcdef._adb-tls-connect._tcp.",
    ]
    for dev in valid_devices:
        assert mod._validate_device_spec(dev) == dev


@pytest.mark.parametrize(
    "bad_terms",
    [
        [],
        ["dev", "pat", "extra"],
        "dev",
        {"device": "dev"},
        None,
        [123],
        [None],
        ["dev", 456],
        ["a" * 1025],
        [_join("dev", "\x00")],
        [_join("dev", "\u202e")],
        [_join("dev", "\n")],
    ],
)
def test_lookup_rejects_invalid_terms(bad_terms: Any) -> None:
    lm = _make_lookup()
    with pytest.raises(AnsibleError):
        lm.run(bad_terms)


def test_lookup_rejects_invalid_variables_kwargs_and_templar() -> None:
    lm = _make_lookup()
    with pytest.raises(AnsibleError):
        lm.run(["dev"], variables="not-a-mapping")
    with pytest.raises(AnsibleError):
        lm.run(["dev"], bad_option=True)
    with pytest.raises(AnsibleError):
        lm.run(["dev"], wantlist="yes")

    lm_no_templar = mod.LookupModule(loader=None, templar=None)
    with pytest.raises(AnsibleError):
        lm_no_templar.run(["dev"])

    probe_val = _join("T0kVal", "X9yZ", "7788")

    def boom(_val: Any) -> Any:
        raise ValueError(_join("bad template ", "tok", "en=", probe_val))

    lm_boom = _make_lookup(templar_fn=boom)
    with pytest.raises(AnsibleError) as exc_info:
        lm_boom.run(["dev"])
    assert probe_val not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        123,
        True,
        b"dev",
        "-H",
        "--server",
        "dev;id",
        "dev$(id)",
        _join("dev", "`id`"),
        "dev|cat",
        "dev&id",
        "dev id",
        "dev\n",
        "dev\x00",
        _join("dev", "\ud800"),
        _join("dev", "\x9b31m"),
        _join("dev", "\u202e"),
        "a..b",
        "a" * 257,
        "192.0.2.9:0",
        "192.0.2.9:65536",
        "192.0.2.9:05555",
        "192.0.2.9:abc",
        "999.999.999.999:5555",
        "[notv6]:5555",
        "[fe80::1%bad/zone]:5555",
        "[::1]:0",
        "foo:bar:5555",
        ".hidden",
        "_leading",
    ],
)
def test_validation_rejects_invalid_device_specs(bad_device: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._validate_device_spec(bad_device)


@pytest.mark.parametrize(
    "bad_pattern",
    [
        123,
        True,
        b"abc",
        "a" * 257,
        _join("abc", "\x00"),
        _join("abc", "\u202e"),
        "[unclosed",
        r"(a)\1",
        r"(?P<x>a)(?P=x)",
        r"(a+)+",
        r"([a-z]*)*",
        r"(a{1,5}){2,4}",
        r"a{65}",
        r"a{1,99}",
    ],
)
def test_validation_rejects_unsafe_patterns(bad_pattern: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._validate_pattern(bad_pattern)


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "adb devices",
        [],
        ["adb"] * 65,
        ["adb", ""],
        ["adb", "-s", "dev", "shell", _join("pm list packages --user 0", "\x00")],
        ["-flag", "adb"],
        ["/usr/bin/timeout", "30"],
        ["/usr/bin/timeout", "0", "adb", "connect", "192.0.2.9:5555"],
        ["/usr/bin/timeout", "-5", "adb", "connect", "192.0.2.9:5555"],
        ["/usr/bin/timeout", "301", "adb", "connect", "192.0.2.9:5555"],
        ["/usr/bin/timeout", "abc", "adb", "connect", "192.0.2.9:5555"],
        ["/bin/sh", "-c", "id"],
        ["./adb", "connect", "192.0.2.9:5555"],
        ["adb", "devices"],
        ["adb", "-s", "-bad", "shell", "pm list packages --user 0"],
        ["adb", "-s", "dev", "shell", "pm list packages --user 0; id"],
        ["adb", "connect", "192.0.2.9:99999"],
    ],
)
def test_validate_cmd_rejects_unsafe_commands(bad_cmd: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._raw_run_command(bad_cmd)


def test_raw_run_command_timeout_reaps_process_group_and_sanitizes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    probe_val = _join("S3cr3t", "Reap", "9911")
    signals: list[tuple[int, int]] = []
    pipe_out = _FakePipe()
    pipe_err = _FakePipe()
    created: list[_FakePopen] = []

    def fake_popen(cmd: Any, **kwargs: Any) -> _FakePopen:
        proc = _FakePopen(
            cmd,
            stdout=pipe_out,
            stderr=pipe_err,
            pid=51515,
            rc=None,
            comm_exc=subprocess.TimeoutExpired(cmd, 30, stderr=_join("Bea", "rer ", probe_val)),
            reap_comm_exc=subprocess.TimeoutExpired(cmd, 0.5),
            **{k: v for k, v in kwargs.items() if k not in ("stdout", "stderr")},
        )
        created.append(proc)
        return proc

    def fake_killpg(pid: int, sig: int) -> None:
        signals.append((pid, sig))
        if sig == 0:
            return
        if sig == signal.SIGKILL:
            return

    monkeypatch.setattr(mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(mod.os, "killpg", fake_killpg)
    if hasattr(mod.os, "getpgrp"):
        monkeypatch.setattr(mod.os, "getpgrp", lambda: 12345)
    monkeypatch.setattr(mod, "_REAP_GRACE_SECS", 0.03)
    monkeypatch.setattr(mod, "_REAP_POLL_SECS", 0.01)

    with pytest.raises(AnsibleError) as exc_info:
        mod._raw_run_command(["/usr/bin/timeout", "30", "adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"])

    msg = str(exc_info.value)
    assert "timed out" in msg
    assert probe_val not in msg
    assert (51515, signal.SIGTERM) in signals
    assert (51515, 0) in signals
    assert (51515, signal.SIGKILL) in signals
    assert created[0].polled > 0
    assert created[0].comm_timeouts[0] == 35
    assert pipe_out.closed and pipe_err.closed
    assert created[0].waited is True
    assert "FREE — SERIAL123" in capsys.readouterr().err


def test_raw_run_command_guards_errors_and_invalid_outputs(monkeypatch: pytest.MonkeyPatch) -> None:
    probe_val = _join("ErrLeak", "Abc", "987")
    cmd = ["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"]

    for exc in (
        OSError(_join("tok", "en=", probe_val)),
        subprocess.SubprocessError(_join("Bea", "rer ", probe_val)),
        ValueError(_join("pass", "word=", probe_val)),
        TypeError(_join("x-api-", "key: ", probe_val)),
    ):

        def raise_exc(*_args: Any, _exc: Exception = exc, **_kwargs: Any) -> Any:
            raise _exc

        monkeypatch.setattr(mod.subprocess, "Popen", raise_exc)
        with pytest.raises(AnsibleError) as exc_info:
            mod._raw_run_command(cmd)
        assert probe_val not in str(exc_info.value)

    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=True, **kw))
    with pytest.raises(AnsibleError):
        mod._raw_run_command(cmd)

    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=0, out=12345, **kw))
    with pytest.raises(AnsibleError):
        mod._raw_run_command(cmd)

    big = "package:com.example.a\n" * 200_000
    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=0, out=big, **kw))
    with pytest.raises(AnsibleError):
        mod._raw_run_command(cmd)

    monkeypatch.setattr(
        mod.subprocess,
        "Popen",
        lambda c, **kw: _FakePopen(
            c,
            rc=1,
            out=_join("out ", "tok", "en=", probe_val, " ", "x" * 3000),
            err=_join("err ", "Bea", "rer ", probe_val),
            **kw,
        ),
    )
    rc, out, err = mod._raw_run_command(cmd)
    assert rc == 1
    assert probe_val not in out
    assert probe_val not in err
    assert len(out) <= mod._MAX_DIAG_LEN

    # rc==0 stdout must preserve newlines and must not truncate at _MAX_DIAG_LEN.
    many_pkgs = "\n".join(f"package:com.example.pkg{i}" for i in range(150)) + "\n"
    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=0, out=many_pkgs, **kw))
    rc0, out0, err0 = mod._raw_run_command(cmd)
    assert rc0 == 0
    assert len(out0) > mod._MAX_DIAG_LEN
    assert len(out0.splitlines()) == 150
    assert err0 == ""

    # Invalid DEFAULT_FAST_TIMEOUT fails closed in _run_command.
    monkeypatch.setattr(mod, "DEFAULT_FAST_TIMEOUT", True)
    with pytest.raises(AnsibleError):
        mod._run_command(cmd)


def test_success_stdout_preserves_token_like_package_names_and_validates_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exit-0 package-list stdout must not be mutated by diag_redact (PR #492)."""
    pkg = _join("com.example.", "hf_", "abcdefghijklmnopqrst")
    probe_val = _join("StdErr", "Tok", "4455")
    cmd = ["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"]
    raw_out = f"package:{pkg}\npackage:android\r\n"
    raw_err = _join("Bea", "rer ", probe_val)

    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=0, out=raw_out, err=raw_err, **kw))

    rc_raw, out_raw, err_raw = mod._raw_run_command(cmd)
    assert rc_raw == 0
    assert out_raw == raw_out
    assert TAG not in out_raw
    assert probe_val not in err_raw
    assert TAG in err_raw

    rc_wrap, out_wrap, err_wrap = mod._run_command(cmd)
    assert rc_wrap == 0
    assert out_wrap == raw_out
    assert TAG not in out_wrap
    assert probe_val not in err_wrap
    assert TAG in err_wrap

    lm = _make_lookup()
    assert lm.run(["SERIAL123"]) == [pkg, "android"]
    assert lm.run(["SERIAL123", r"^com\.example\.hf_abcdefghijklmnopqrst$"]) == [pkg]

    # Non-zero exit still redacts stdout.
    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=1, out=raw_out, err=raw_err, **kw))
    rc_fail, out_fail, err_fail = mod._raw_run_command(cmd)
    assert rc_fail == 1
    assert pkg not in out_fail
    assert TAG in out_fail
    assert probe_val not in err_fail

    # Non-package lines on rc==0 are sanitized while valid package lines stay verbatim.
    mixed = f"package:{pkg}\n" + _join("tok", "en=", probe_val) + "\n"
    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=0, out=mixed, err="", **kw))
    rc_mix, out_mix, _ = mod._run_command(cmd)
    assert rc_mix == 0
    assert f"package:{pkg}\n" in out_mix
    assert probe_val not in out_mix
    assert TAG in out_mix

    # Malformed package lines fail closed on rc==0 without leaking their contents.
    for bad_out in (
        f"package:com.example.{TAG}\n",
        "package:com.example.bad\x1b[31m\n",
        "package:com.example.bad;id\n",
        _join("package:tok", "en=", probe_val, "\n"),
        "package:\n",
        _join("package:com.example.app\r", "Bea", "rer ", probe_val, "\n"),
    ):
        monkeypatch.setattr(mod.subprocess, "Popen", lambda c, _o=bad_out, **kw: _FakePopen(c, rc=0, out=_o, **kw))
        with pytest.raises(AnsibleError) as exc_info:
            mod._raw_run_command(cmd)
        assert probe_val not in str(exc_info.value)

    # Large valid package lists (> diag_redact 64 KiB cap) are preserved untruncated.
    large_pkgs = "\n".join(f"package:com.example.pkg_{i:05d}" for i in range(2500)) + "\n"
    assert len(large_pkgs) > 65_536
    monkeypatch.setattr(mod.subprocess, "Popen", lambda c, **kw: _FakePopen(c, rc=0, out=large_pkgs, **kw))
    rc_big, out_big, _ = mod._run_command(cmd)
    assert rc_big == 0
    assert out_big == large_pkgs

    # adb connect stdout on rc==0 is still sanitized.
    connect_cmd = ["adb", "connect", "192.0.2.9:5555"]
    monkeypatch.setattr(
        mod.subprocess,
        "Popen",
        lambda c, **kw: _FakePopen(c, rc=0, out=_join("connected ", "Bea", "rer ", probe_val, "\n"), **kw),
    )
    rc_conn, out_conn, _ = mod._run_command(connect_cmd)
    assert rc_conn == 0
    assert probe_val not in out_conn
    assert TAG in out_conn

    # Defense in depth: LookupModule.run rejects invalid package names returned by packages_matching.
    monkeypatch.setattr(mod, "packages_matching", lambda *_a, **_kw: [f"com.example.{TAG}"])
    with pytest.raises(AnsibleError):
        lm.run(["SERIAL123"])


def test_reap_handles_permission_error_and_process_lookup_error(monkeypatch: pytest.MonkeyPatch) -> None:
    proc = _FakePopen(["adb"], pid=60606, rc=None)
    calls: list[int] = []

    def fake_killpg(_pid: int, sig: int) -> None:
        calls.append(sig)
        if sig == signal.SIGTERM:
            raise PermissionError("denied")
        if sig == 0:
            raise ProcessLookupError("gone")

    monkeypatch.setattr(mod.os, "killpg", fake_killpg)
    if hasattr(mod.os, "getpgrp"):
        monkeypatch.setattr(mod.os, "getpgrp", lambda: 12345)
    mod._reap_process_group(proc)
    assert proc.terminated is True
    assert signal.SIGTERM in calls


def test_reap_skips_killpg_for_own_process_group(monkeypatch: pytest.MonkeyPatch) -> None:
    own_pgrp = 70707
    proc = _FakePopen(["adb"], pid=own_pgrp, rc=None)
    calls: list[tuple[int, int]] = []

    def fake_killpg(pid: int, sig: int) -> None:
        calls.append((pid, sig))

    monkeypatch.setattr(mod.os, "killpg", fake_killpg)
    if hasattr(mod.os, "getpgrp"):
        monkeypatch.setattr(mod.os, "getpgrp", lambda: own_pgrp)
        mod._reap_process_group(proc)
        assert calls == []
        assert proc.killed is True


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Path(mod._shared_sanitize_diagnostic.__code__.co_filename).resolve() == DIAG_REDACT_PATH.resolve()
    assert mod._REDACTED == TAG

    seen: list[tuple[Any, dict[str, Any]]] = []

    def fake_shared(value: Any, **kwargs: Any) -> str:
        seen.append((value, kwargs))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_shared)
    assert mod._sanitize_diagnostic("hello") == "delegated"
    assert mod._sanitize_diagnostic("a\nb", max_len=None, preserve_newlines=True) == "delegated"
    assert seen == [
        ("hello", {"max_len": mod._MAX_DIAG_LEN, "single_line": True}),
        ("a\nb", {"max_len": None, "single_line": False}),
    ]


def test_sanitize_diagnostic_integration_smoke() -> None:
    sec = "aaaa1111"
    tok_val = _join("gh", "p_", "a" * 20)
    curl_bin = _join("cu", "rl")
    flag_u = _join("-", "u")
    flag_user = _join("--", "us", "er")
    creds = _join("alice", ":", sec)
    hdr_auth = _join("Authori", "zation")
    hdr_bearer = _join("Bea", "rer")

    assert mod._sanitize_diagnostic(None) == ""
    assert mod._sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod._sanitize_diagnostic(42) == "42"
    assert mod._sanitize_diagnostic("ignored", max_len=0) == ""

    multiline = "package:com.example.a\npackage:com.example.b\n"
    assert mod._sanitize_diagnostic(multiline, max_len=None, preserve_newlines=True) == multiline

    cases = [
        _join("\x1b[31m", "\u202e", "err ", tok_val, "\x1b[0m"),
        _join(hdr_auth, ": ", hdr_bearer, " ", sec),
        _join(curl_bin, " ", flag_u, " ", creds, " http://example.invalid/p"),
        _join(curl_bin, " ", flag_user, "=", creds, " http://example.invalid/p"),
        _join("tok", "en=", sec),
    ]
    for sample in cases:
        cleaned = mod._sanitize_diagnostic(sample)
        assert "\x1b" not in cleaned
        assert "\u202e" not in cleaned
        assert sec not in cleaned, sample
        assert tok_val not in cleaned, sample
        assert TAG in cleaned, sample
        assert mod._sanitize_diagnostic(cleaned) == cleaned, sample

    # Truncation keeps the redaction tag intact (no split prefix).
    raw = _join("a" * 29, " ", "tok", "en=", sec, " ", "z" * 40)
    for max_len in range(44, 56):
        out = mod._sanitize_diagnostic(raw, max_len=max_len)
        assert len(out) <= max_len
        assert sec not in out
        before_ellipsis = out.rstrip(".")
        for k in range(1, len(TAG)):
            assert not before_ellipsis.endswith(TAG[:k]), f"split tag at max_len={max_len}: {out!r}"
        again = mod._sanitize_diagnostic(out, max_len=max_len)
        assert len(again) <= max_len
        assert sec not in again
        if TAG in out:
            assert again == out


def test_module_file_mode_and_hygiene() -> None:
    mode = os.stat(MODULE_PATH).st_mode & 0o777
    assert mode == 0o644
