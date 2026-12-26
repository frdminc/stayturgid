"""Unit tests for the android_packages lookup plugin (#59: timeout-wrap control-node adb calls).

See test_adb_device_lookup.py for why these live here rather than under the
collection's tests/unit/plugins/lookup/."""

from __future__ import annotations

import importlib.util
import os
import signal
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from ansible.errors import AnsibleError
from conftest import REPO


def _join(*parts: str) -> str:
    return "".join(parts)


MODULE_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/lookup/android_packages.py"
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
    monkeypatch.setattr(mod, "_REAP_GRACE_SECS", 0.03)
    monkeypatch.setattr(mod, "_REAP_POLL_SECS", 0.01)

    with pytest.raises(AnsibleError) as exc_info:
        mod._raw_run_command(["/usr/bin/timeout", "30", "adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"])

    msg = str(exc_info.value)
    assert "timed out" in msg
    assert probe_val not in msg
    assert (51515, signal.SIGTERM) in signals
    assert (51515, signal.SIGKILL) in signals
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
        TypeError(_join("x-api-", "key ", probe_val)),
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
    mod._reap_process_group(proc)
    assert proc.terminated is True
    assert signal.SIGTERM in calls


def test_sanitize_24_ansi_iso_bidi_control_probes() -> None:
    sec = _join("Z9xQ", "7mL2", "kP4r")
    probes: list[tuple[str, str]] = [
        ("sgr_7bit", _join("\x1b[31mBea", "rer ", sec, "\x1b[0m")),
        ("csi_cursor", _join("tok", "\x1b[2J", "en=", sec)),
        ("csi_priv", _join("ok", "\x1b[?25l", "end")),
        ("csi_truecolor", _join("\x1b[38;2;255;0;0m", "hi", "\x1b[m")),
        ("csi_colon", _join("\x1b[38:2::255:0:0m", "hi")),
        ("csi_space_int", _join("\x1b[0 q", "hi")),
        ("csi_truncated", _join("a", "\x1b[31")),
        ("osc_bel", _join("a", "\x1b]0;evil", "\x07", "b")),
        ("osc_st", _join("a", "\x1b]52;c;AAAA", "\x1b\\", "b")),
        ("osc_8", _join("\x1b]8;;https://evil.example\x1b\\", "link", "\x1b]8;;\x1b\\")),
        ("dcs_7bit", _join("a", "\x1bP1+q436f", "\x1b\\", "b")),
        ("sos_7bit", _join("a", "\x1bXsos", "\x1b\\", "b")),
        ("pm_7bit", _join("a", "\x1b^pm", "\x1b\\", "b")),
        ("apc_7bit", _join("a", "\x1b_apc", "\x1b\\", "b")),
        ("c1_csi", _join("tok", "\x9b31m", "en=", sec)),
        ("c1_osc", _join("a", "\x9d0;title", "\x9c", "b")),
        ("c1_dcs", _join("a", "\x90dcs", "\x9c", "b")),
        ("c1_sos", _join("a", "\x98sos", "\x9c", "b")),
        ("c1_pm", _join("a", "\x9epm", "\x9c", "b")),
        ("c1_apc", _join("a", "\x9fapc", "\x9c", "b")),
        ("iso_2022_b", _join("tok", "\x1b(B", "en=", sec)),
        ("iso_2022_0", _join("tok", "\x1b)0", "en=", sec)),
        ("iso_2022_4byte", _join("a", "\x1b$(B", "b")),
        ("bidi_rlo_ctrl", _join("to", "\u202e\u200b\x00\x08\x7f\x85", "ken=", sec)),
    ]
    assert len(probes) == 24
    for name, raw in probes:
        cleaned = mod._sanitize_diagnostic(raw)
        assert sec not in cleaned, f"{name}: leaked secret: {cleaned!r}"
        assert "\x1b" not in cleaned, f"{name}: leaked ESC: {cleaned!r}"
        assert "\u202e" not in cleaned, f"{name}: leaked RLO: {cleaned!r}"
        assert all(32 <= ord(c) != 127 and not (0x80 <= ord(c) <= 0x9F) for c in cleaned), (
            f"{name}: ctrl in {cleaned!r}"
        )
        assert mod._sanitize_diagnostic(cleaned) == cleaned, f"{name}: not idempotent"


def test_sanitize_core_and_extra_adversarial_probes() -> None:
    s1 = _join("S3cr3t", "TokAlpha", "91")
    s2 = _join("PwVal", "Bravo", "82")
    der_body = _join("MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD", "0123456789abcdefABCDEF0123456789")
    assert len(der_body) >= 80
    ed_der = _join("MC4CAQAw", "BQYDK2VwBCIEI", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    ppk_lines = [
        _join("PuTTY-User-", "Key-File-3: ssh-ed25519"),
        "Encryption: none",
        "Comment: test-key",
        "Public-Lines: 1",
        "AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholder",
        "Private-Lines: 1",
        _join("AAAA", s1),
        _join("Private-", "MAC: deadbeef0123456789"),
    ]
    pem_begin = _join("-----", "BEGIN ", "OPENSSH ", "PRIVATE KEY-----")
    pem_end = _join("-----", "END ", "OPENSSH ", "PRIVATE KEY-----")
    rsa_begin = _join("-----", "BEGIN ", "RSA ", "PRIVATE KEY-----")

    probes: list[tuple[str, str, list[str]]] = [
        ("pem_multiline", _join(pem_begin, "\n", "b3BlbnNzaC", s1, "\n", pem_end), [s1, "BEGIN"]),
        ("pem_json_esc", _join('{"k":"', pem_begin, "\\n", "b3BlbnNzaC", s1, "\\n", pem_end, '"}'), [s1, "BEGIN"]),
        ("pem_truncated", _join('{"k":"', rsa_begin, "\\n", "MIIE", s1, '","ok":1}'), [s1, "BEGIN"]),
        ("ppk_multiline", "\n".join(ppk_lines), [s1, "deadbeef0123456789", "PuTTY-User"]),
        ("ppk_json_esc", _join('{"p":"', "\\n".join(ppk_lines), '","ok":1}'), [s1, "deadbeef0123456789", "PuTTY-User"]),
        ("ppk_truncated", _join(ppk_lines[0], "\nPrivate-Lines: 1\n", s1), [s1, "PuTTY-User"]),
        ("der_b64_pkcs8_80", _join("err ", der_body, " end"), [der_body[:20]]),
        ("der_b64_ed25519", _join("err ", ed_der, " end"), [ed_der[:20]]),
        ("uri_raw", _join("http", "://", "alice", ":", s2, "@host.example/path"), [s2]),
        ("uri_json_esc", _join("http", ":\\/\\/", "alice", ":", s2, "@host.example/path"), [s2]),
        ("uri_bare_at_slash", _join("https", "://", "alice", ":", s2, "@/sock/path"), [s2]),
        ("uri_slash_pw_1", _join("https", "://", "alice", ":/", "@host.example/p"), ["alice:/"]),
        ("uri_slash_pw_2", _join("https", "://", "alice", "://", "@host.example/p"), ["alice://"]),
        ("uri_slash_pw_empty_u", _join("https", "://", ":/", "@host.example/p"), [":/@"]),
        ("uri_spaced_redacted", _join("https", "://", "[REDACTED] ", s1, "@host.example/p"), [s1]),
        ("uri_pct1", _join("https%3A%2F%2F", "alice%3A", s2, "%40host.example%2Fp"), [s2]),
        ("uri_pct2", _join("https%253A%252F%252F", "alice%253A", s2, "%2540host.example%252Fp"), [s2]),
        ("uri_pct_slash_pw", _join("https%3A%2F%2F", "alice%3A%2F", "%40host.example"), ["alice%3A%2F"]),
        ("bare_userinfo", _join("admin", ":", s2, "@192.0.2.1:5555"), [s2]),
        ("bare_at_slash", _join("admin", ":", s2, "@/var/run/sock"), [s2]),
        ("bare_tok_at_slash", _join(s1, "@/var/run/sock"), [s1]),
        ("bare_spaced_redacted", _join("[REDACTED] ", s1, "@host.example"), [s1]),
        ("bare_dbl_spaced_redacted", _join("[REDACTED] [REDACTED] ", s1, "@host.example"), [s1]),
        ("bare_pct1_spaced", _join("[REDACTED]%20", s1, "%40host.example"), [s1]),
        ("bare_pct2_spaced", _join("[REDACTED]%2520", s1, "%2540host.example"), [s1]),
        ("bare_dbl_bracket_spaced", _join("[[REDACTED]] ", s1, "@host.example"), [s1, "[["]),
        ("query_raw", _join("https://api.example.com/v1?access_", "token=", s1, "&page=2"), [s1]),
        ("query_key", _join("https://api.example.com/v1?k", "ey=", s1, "&page=2"), [s1]),
        ("query_sig", _join("https://api.example.com/v1?s", "ig=", s1, "&page=2"), [s1]),
        ("query_pct1", _join("https%3A%2F%2Fapi.example.com%2Fv1%3Ftok", "en%3D", s1, "%26page%3D2"), [s1]),
        (
            "query_pct2",
            _join("https%253A%252F%252Fapi.example.com%252Fv1%253Ftok", "en%253D", s1, "%2526page%253D2"),
            [s1],
        ),
        ("env_tok", _join("MY_APP_TOK", "EN=", s1), [s1]),
        ("yaml_pw", _join("pass", "word: ", s2), [s2]),
        ("yaml_pw_block", _join("pass", "word: |\n  ", s2, "\nother: ok"), [s2]),
        ("json_tok", _join('{"tok', 'en": "', s1, '", "ok": true}'), [s1]),
        ("json_pw", _join('{"pass', 'word": "', s2, '", "ok": false}'), [s2]),
        ("json_esc_kv", _join('{\\"tok', 'en\\": \\"', s1, '\\", \\"ok\\": 1}'), [s1]),
        (
            "digest_hdr",
            _join("Auth", "orization: Dig", 'est username="alice", nonce="n1", response="', s1, '"'),
            [s1, "alice"],
        ),
        ("digest_standalone", _join("Dig", 'est username="alice", realm="r", response="', s1, '"'), [s1, "alice"]),
        ("dbl_bracket_digest", _join("Auth", "orization: Dig", "est [[REDACTED]] ", s1), [s1, "[["]),
        ("digest_json_esc", _join("Dig", 'est username=\\"alice\\", response=\\"', s1, '\\"'), [s1, "alice"]),
        ("hdr_bearer", _join("Auth", "orization: Bea", "rer ", s1), [s1]),
        ("hdr_token", _join("Auth", "orization: Tok", "en ", s1), [s1]),
        ("hdr_basic", _join("Auth", "orization: Bas", "ic ", "YWxpY2U6", "c2VjcmV0"), ["YWxpY2U6"]),
        ("hdr_cookie", _join("Coo", "kie: sid=", s1, "; theme=dark"), [s1]),
        ("hdr_set_cookie", _join("Set-Coo", "kie: sid=", s1, "; HttpOnly"), [s1]),
        ("standalone_bearer", _join("Bea", "rer ", s1), [s1]),
        ("standalone_token", _join("Tok", "en ", "ghp_", s1), [s1]),
        ("standalone_basic", _join("Bas", "ic ", "dXNlcjpwYXNz"), ["dXNlcjpwYXNz"]),
        ("nocolon_x_api_key", _join("X-API-", "Key ", s1), [s1]),
        ("nocolon_api_key", _join("API-", "Key ", s1), [s1]),
        ("nocolon_x_auth_token", _join("X-Auth-", "Token ", s1), [s1]),
        ("nocolon_custom_key", _join("X-Custom-Api-", "Key ", s1), [s1]),
        ("nocolon_auth_bearer", _join("Auth", "orization Bea", "rer ", s1), [s1]),
        ("cli_u_space", _join("curl ", "-u ", "alice", ":", s2, " https://example.com"), [s2]),
        ("cli_u_attached", _join("curl ", "-u", "alice", ":", s2, " https://example.com"), [s2]),
        ("cli_user_eq", _join("curl ", "--user=", "alice", ":", s2, " https://example.com"), [s2]),
        ("cli_user_space", _join("curl ", "--user ", "alice", ":", s2, " https://example.com"), [s2]),
        ("cli_U_proxy", _join("curl ", "-U ", "alice", ":", s2, " https://example.com"), [s2]),
        ("cli_sshpass", _join("sshpass ", "-p ", s2, " ssh host"), [s2]),
        (
            "cli_bearer_dbl_space",
            _join("curl ", "--oauth2-bea", "rer [[REDACTED]] ", s1, " https://example.com"),
            [s1, "[["],
        ),
        (
            "cli_bearer_dbl_eq",
            _join("curl ", "--oauth2-bea", "rer=[[REDACTED]] ", s1, " https://example.com"),
            [s1, "[["],
        ),
        (
            "cli_bearer_dbl_quoted",
            _join("curl ", "--bea", 'rer "[[REDACTED]]" ', s1, " https://example.com"),
            [s1, "[["],
        ),
        ("tail_tok_space", _join("tok", "en= [REDACTED] ", s1), [s1]),
        ("tail_slash_redacted", _join("// [REDACTED] ", s1), [s1]),
        ("tail_tok_slash_redacted", _join("tok", "en=//[REDACTED] ", s1), [s1]),
        ("tail_tok_slash_dbl", _join("tok", "en=// [REDACTED] [REDACTED] ", s1), [s1, "[REDACTED] [REDACTED]"]),
        ("tail_bearer_dbl", _join("Bea", "rer [[REDACTED]] ", s1), [s1, "[["]),
        ("tail_bearer_sgl", _join("Bea", "rer [REDACTED] ", s1), [s1]),
        (
            "discord_v10",
            _join("https://", "discord", ".com/api/v10/web", "hooks/1234567890/", "AbC_", s1),
            [s1, "1234567890"],
        ),
        (
            "discord_v9",
            _join("https://", "discord", ".com/api/v9/web", "hooks/1234567890/", "AbC_", s1),
            [s1, "1234567890"],
        ),
        (
            "discord_unver",
            _join("https://", "discordapp", ".com/api/web", "hooks/1234567890/", "AbC_", s1),
            [s1, "1234567890"],
        ),
        (
            "discord_pct",
            _join("https://", "discord", ".com%2Fapi%2Fv10%2Fweb", "hooks%2F1234567890%2F", "AbC_", s1),
            [s1],
        ),
        (
            "slack_12char",
            _join("https://hooks.", "slack", ".com/ser", "vices/T00001234/B00005678/", "AbCdEf123456"),
            ["AbCdEf123456", "T00001234"],
        ),
        (
            "slack_gov",
            _join("https://hooks.", "slack-gov", ".com/ser", "vices/T00001234/B00005678/", "XyZ987654321"),
            ["XyZ987654321"],
        ),
        ("bracket_collapse", "[[[REDACTED]]] [REDACTED] [REDACTED]", ["[[", "]]", "[REDACTED] [REDACTED]"]),
    ]
    for name, raw, forbidden in probes:
        cleaned = mod._sanitize_diagnostic(raw)
        for bad in forbidden:
            assert bad not in cleaned, f"{name}: found {bad!r} in {cleaned!r}"
        again = mod._sanitize_diagnostic(cleaned)
        assert again == cleaned, f"{name}: not idempotent: {cleaned!r} != {again!r}"


def test_sanitize_truncation_never_splits_redacted_tag() -> None:
    prefix = "a" * 30
    raw = _join(prefix, "tok", "en=", "SecretTail999999", "z" * 40)
    # Place max_len so raw truncation boundary would land mid-[REDACTED].
    for max_len in range(44, 65):
        out = mod._sanitize_diagnostic(raw, max_len=max_len)
        assert len(out) <= max_len
        assert "SecretTail999999" not in out
        assert "[REDA" not in out or "[REDACTED]" in out
        # No partial prefix of [REDACTED] before ...[truncated]
        before_trunc = out.split("...[truncated]", 1)[0]
        for k in range(1, len("[REDACTED]")):
            assert not before_trunc.endswith("[REDACTED]"[:k]), f"split tag at max_len={max_len}: {out!r}"
        assert mod._sanitize_diagnostic(out, max_len=max_len) == out


def test_sanitize_9_preservation_probes() -> None:
    probes: list[tuple[str, str]] = [
        ("prose_bearer", "the bearer token is expired; bearer authentication failed"),
        ("prose_tok", "token expired, token refresh failed, invalid token provided"),
        ("prose_basic", "basic authentication required; basic auth failed"),
        ("prose_digest", "digest mismatch while checking SHA-256 digest of package"),
        ("benign_url", "https://example.com/api/v1/packages?page=2&limit=50"),
        ("benign_url_at_path", "https://example.com/@alice/posts and https://example.com:8443/@alice"),
        (
            "benign_cli",
            "adb -s SERIAL123 shell pm list packages --user 0; git push -u origin master; diff -u a b; sudo -u root id; python3 -u app.py",
        ),
        (
            "benign_email_scp",
            "mailto:alice@example.com and git@github.com:frdminc/stayturgid.git and contact bob@example.com",
        ),
        (
            "benign_status_cfg",
            "password: required; TOKEN_TTL=3600; max_tokens=100; token_type=bearer; x-api-key header is missing; --token-file /etc/tok",
        ),
    ]
    assert len(probes) == 9
    for name, raw in probes:
        cleaned = mod._sanitize_diagnostic(raw)
        assert cleaned == raw, f"{name}: altered {raw!r} -> {cleaned!r}"
        assert mod._sanitize_diagnostic(cleaned) == cleaned


def test_sanitize_linear_time_under_adversarial_inputs() -> None:
    payloads: list[tuple[str, str]] = [
        ("open_brackets", "[" * 100_000),
        ("nested_redacted", "[" * 50_000 + "REDACTED" + "]" * 50_000),
        ("many_at", "@" * 50_000),
        ("many_pct40", "%40" * 30_000),
        ("many_pct2540", "%2540" * 20_000),
        ("many_schemes", "https://" * 12_500),
        ("many_token_eq", _join("tok", "en=") * 15_000),
        ("many_digest", "Digest " * 12_500),
        ("many_pem_begin", _join("-----", "BEGIN RSA PRIVATE KEY-----") * 2_000),
        ("many_esc_csi", "\x1b[" * 50_000),
        ("many_redacted", "[REDACTED] " * 10_000),
        ("colon_dbl_open_50k", _join("tok", "en:") + "[" * 50_000),
        ("eq_dbl_open_50k", _join("tok", "en=") + "[" * 50_000),
        ("brack_8k_at", "[" * 8_000 + "@example.com"),
        ("https_ats_sp_50k", _join("htt", "ps://") + "@ " * 25_000 + "example.com"),
        ("pct_mixed_50k", _join("htt", "ps://") + "%252f%2540" * 5_000 + "example.com"),
        ("enc2_https_rep_2630", _join("htt", "ps://%253a%2540") * 2_630),
    ]
    for name, payload in payloads:
        t0 = time.perf_counter()
        out = mod._sanitize_diagnostic(payload, max_len=None)
        elapsed = time.perf_counter() - t0
        assert elapsed <= 0.50, f"{name}: took {elapsed:.4f}s"
        assert isinstance(out, str)


def test_sanitize_wave2_core_extra_ovh_crlf_and_surrogate_guards() -> None:
    s1 = _join("S3cr3t", "WaveTwo", "99")
    gh_tok = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    gh_fine = _join("github", "_pat_", "11ABCDEFG0123456789_xyzABC123456789")
    aws_k1 = _join("AK", "IA", "IOSFODNN7EXAMPL1")
    aws_k2 = _join("AS", "IA", "0123456789ABCDEF")
    slack_t = _join("xo", "xb-", "1234567890-abcdef")
    gl_t = _join("gl", "pat-", "AbCdEf1234567890")
    jwt_t = _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "abc123def456")

    probes: list[tuple[str, str, list[str]]] = [
        ("gh_pat_classic", _join("err ", gh_tok, " end"), [gh_tok]),
        ("gh_pat_fine", _join("err ", gh_fine, " end"), [gh_fine]),
        ("gh_pat_eq", _join("foo=", gh_tok), [gh_tok]),
        ("gh_pat_cli_u", _join("curl -u ", gh_tok, ":x-oauth-basic ", "htt", "ps://api.github.com"), [gh_tok]),
        ("aws_akia", _join("err ", aws_k1, " end"), [aws_k1]),
        ("aws_akia_eq", _join("foo=", aws_k1), [aws_k1]),
        ("aws_asia", _join("err ", aws_k2, " end"), [aws_k2]),
        ("slack_prefix", _join("err ", slack_t, " end"), [slack_t]),
        ("gitlab_prefix", _join("err ", gl_t, " end"), [gl_t]),
        ("jwt_prefix", _join("err ", jwt_t, " end"), [jwt_t]),
        ("ovh_app_key", _join("X-Ovh-", "App", "lication: ", s1), [s1]),
        ("ovh_app_sec", _join("X-Ovh-", "Con", "sumer: ", s1), [s1]),
        ("ovh_sig", _join("X-Ovh-", "Sig", "nature: $1$", s1), [s1]),
        ("ovh_nocolon_app", _join("X-Ovh-", "App", "lication ", s1), [s1]),
        ("ovh_nocolon_con", _join("X-Ovh-", "Con", "sumer ", s1), [s1]),
        ("ovh_json", _join('{"x_ovh_', "app", 'lication": "', s1, '", "x_ovh_', "con", 'sumer": "', s1, '"}'), [s1]),
        ("ovh_kv", _join("x_ovh_", "app", "lication=", s1, "&x_ovh_", "con", "sumer=", s1), [s1]),
        ("dbl_digest_quoted_tag", _join("Auth", "orization: Dig", 'est "[[REDACTED]]" ', s1), [s1, "[["]),
        ("dbl_digest_triple", _join("Auth", "orization: Dig", "est [[[REDACTED]]] ", s1), [s1, "[["]),
        ("dbl_digest_quoted_val", _join("Auth", "orization: Dig", 'est [[REDACTED]] "', s1, '"'), [s1, "[["]),
        ("dbl_digest_attached_eq", _join("Auth", "orization: Dig", "est [[REDACTED]]=", s1), [s1, "[["]),
        ("dbl_digest_attached_sl", _join("Auth", "orization: Dig", "est [[REDACTED]]/", s1), [s1, "[["]),
        ("dbl_digest_param_tag", _join("Auth", "orization: Dig", 'est response="[[REDACTED]]" ', s1), [s1, "[["]),
        ("dbl_digest_eq", _join("Dig", "est=[[REDACTED]] ", s1), [s1, "[["]),
        ("red_smug_at_slash_kv", _join("tok", "en=[REDACTED]@/", s1), [s1]),
        ("red_smug_at_slash_bearer", _join("Bea", "rer [REDACTED]@/", s1), [s1]),
        ("red_smug_at_slash_sl", _join("// [REDACTED]@/", s1), [s1]),
        ("red_smug_at_slash_sp", _join("tok", "en=[REDACTED] @/", s1), [s1]),
        ("red_smug_at_slash_uri_sp", _join("htt", "ps://[REDACTED] ", s1, " @/sock"), [s1]),
        ("red_smug_colon_slash_uri", _join("htt", "ps://[REDACTED]:/", s1, "@host/p"), [s1]),
        ("red_smug_colon_slash_kv", _join("tok", "en=[REDACTED]:/", s1), [s1]),
        ("red_smug_colon_slash_sp", _join("htt", "ps://[REDACTED]:// ", s1, "@host/p"), [s1]),
        ("red_smug_slash_uri", _join("htt", "ps://[REDACTED]/", s1, "@host/p"), [s1]),
        ("red_smug_slash_bare", _join("[REDACTED]/", s1, "@host"), [s1]),
        ("red_smug_slash_kv", _join("tok", "en=[REDACTED]/", s1), [s1]),
        ("red_smug_slash_kv_sp", _join("tok", "en=[REDACTED] / ", s1), [s1]),
        ("red_smug_slash_kv_eq", _join("tok", "en=[REDACTED]=", s1), [s1]),
        ("red_smug_pct_slash_uri", _join("htt", "ps://[REDACTED]%2f", s1, "@host/p"), [s1]),
        ("red_smug_pct2_slash_uri", _join("htt", "ps://[REDACTED]%252f", s1, "@host/p"), [s1]),
        ("red_smug_pct_slash_kv", _join("tok", "en=[REDACTED]%2f", s1), [s1]),
        ("red_smug_pct2_slash_kv", _join("tok", "en=[REDACTED]%252f", s1), [s1]),
        ("slash_only_pw_bare_2", "alice://@host", ["alice"]),
        ("slash_only_pw_bare_pct1", "alice://%40host", ["alice"]),
        ("slash_only_pw_bare_enc1", "alice%3a%2f%2f%40host", ["alice"]),
        ("slash_only_pw_bare_enc2", "alice%253a%252f%252f%2540host", ["alice"]),
        ("at_slash_bare_uri_sub", _join("htt", "ps://", s1, "/sub@/sock"), [s1]),
        ("at_slash_bare_uri_pw_sl", _join("htt", "ps://alice:", s1, "/x@host"), [s1]),
        ("at_slash_bare_uri_esc_sl", _join("htt", "ps://", s1, "@\\/sock"), [s1]),
        ("at_slash_bare_uri_dbl_at", _join("htt", "ps://u:", s1, "@@/sock"), [s1]),
        ("at_slash_bare_uri_port", _join("htt", "ps://u:", s1, "@:8080/p"), [s1]),
        ("at_slash_bare_uri_eof", _join("htt", "ps://u:", s1, "@"), [s1]),
        ("at_slash_bare_uri_red_host", _join("htt", "ps://alice:", s1, "@[REDACTED]"), [s1]),
        ("at_slash_bare_pct_uri_path", _join("htt", "ps://example.com/path/", s1, "%40%2Fp"), [s1]),
        (
            "at_slash_bare_pct_uri_nested",
            _join("htt", "ps%3A%2F%2Fexample.com%3Fnext%3Dhtt", "ps%3A%2F%2F", s1, "%40%2Fsock"),
            [s1],
        ),
        ("at_slash_bare_pct2_raw_scheme", _join("htt", "ps://alice%253a", s1, "%2540example.com/p"), [s1]),
        ("at_slash_bare_raw_pct1", _join(s1, "%40%2fsock"), [s1]),
        ("at_slash_bare_raw_pct2", _join(s1, "%2540%252fsock"), [s1]),
        ("at_slash_bare_raw_mixed", _join(s1, "%40/foo"), [s1]),
        ("red_at_bare_tok_chain", _join("[REDACTED]@", s1, "@host"), [s1]),
        ("red_at_bare_tok_uri_chain", _join("htt", "ps://[REDACTED]@", s1, "@host"), [s1]),
        ("red_at_bare_tok_pct1_chain", _join("[REDACTED]%40", s1, "%40host"), [s1]),
        ("red_at_bare_tok_sp_at", _join("[REDACTED] ", s1, " @host"), [s1]),
        ("red_at_bare_tok_alice_red_sl", _join("htt", "ps://alice:[REDACTED]/", s1, "@host"), [s1]),
        ("https_sp_at_lead", _join("htt", "ps:// ", s1, "@example.com"), [s1]),
        ("https_sp_at_colon", _join("htt", "ps://alice: ", s1, "@example.com"), [s1]),
        ("https_sp_at_pre", _join("htt", "ps://alice:", s1, " @example.com"), [s1]),
        ("https_sp_at_both", _join("htt", "ps://  ", s1, "  @example.com"), [s1]),
        ("https_sp_at_slash", _join("htt", "ps://", s1, " @/sock"), [s1]),
        ("https_sp_at_after_sp", _join("htt", "ps://", s1, "@ /sock"), [s1]),
        ("crlf_hdr_raw", _join("ok Auth", "orization: ", s1, "\r\nend"), [s1]),
        ("crlf_hdr_bearer", _join("ok Auth", "orization: Bea", "rer ", s1, "\r\nend"), [s1]),
        ("lone_surrogate_hi", _join("tok", "\ud800", "en=", s1), [s1, "\ud800"]),
        ("lone_surrogate_lo", _join("a", "\udfff", "b"), ["\udfff"]),
    ]
    for name, raw, forbidden in probes:
        cleaned = mod._sanitize_diagnostic(raw)
        for bad in forbidden:
            assert bad not in cleaned, f"{name}: found {bad!r} in {cleaned!r}"
        again = mod._sanitize_diagnostic(cleaned)
        assert again == cleaned, f"{name}: not idempotent: {cleaned!r} != {again!r}"

    # Verify lone surrogates are rejected by input validation too.
    with pytest.raises(AnsibleError):
        mod._validate_device_spec(_join("dev", "\ud800"))

    # Verify additional preservation cases remain untouched and idempotent.
    extra_preserved = [
        _join("htt", "ps://example.com:8443/user@example.com"),
        _join("htt", "ps://example.com/?email=alice%40example.com"),
        _join("htt", "ps://example.com/[REDACTED]/path"),
        _join("htt", "ps://[REDACTED]@example.com/p"),
        "[REDACTED]@host.example",
        "From: alice@example.com",
        _join("htt", "ps://example.com @foo"),
    ]
    for raw in extra_preserved:
        assert mod._sanitize_diagnostic(raw) == raw
    crlf_out = mod._sanitize_diagnostic(_join("ok Auth", "orization: ", s1, "\r\nend"))
    assert crlf_out.endswith(" end")
    assert mod._sanitize_diagnostic(crlf_out) == crlf_out


def test_module_file_mode_and_hygiene() -> None:
    mode = os.stat(MODULE_PATH).st_mode & 0o777
    assert mode == 0o644
