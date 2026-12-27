"""Unit tests for the fdroid_client lookup plugin (#59: timeout-wrap control-node adb calls).

See test_adb_device_lookup.py for why these live here rather than under the
collection's tests/unit/plugins/lookup/."""

from __future__ import annotations

import importlib.util
import math
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from ansible.errors import AnsibleError
from conftest import REPO

MODULE_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/lookup/fdroid_client.py"
SPEC = importlib.util.spec_from_file_location("fdroid_client_lookup", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class _FakePopen:
    def __init__(
        self,
        cmd: list[str],
        *,
        returncode: int | None = 0,
        stdout: str = "",
        stderr: str = "",
        communicate_exc: BaseException | None = None,
        on_communicate: Any = None,
        pid: int = 42424,
    ) -> None:
        self.cmd = cmd
        self.returncode = returncode
        self._stdout_val = stdout
        self._stderr_val = stderr
        self._communicate_exc = communicate_exc
        self._on_communicate = on_communicate
        self.pid = pid
        self.communicate_calls: list[float | None] = []
        self.poll_calls = 0
        self.terminated = False
        self.killed = False
        self.waited = False
        self.stdout = SimpleNamespace(closed=False, close=self._close_stdout)
        self.stderr = SimpleNamespace(closed=False, close=self._close_stderr)

    def _close_stdout(self) -> None:
        self.stdout.closed = True

    def _close_stderr(self) -> None:
        self.stderr.closed = True

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        self.communicate_calls.append(timeout)
        if self._on_communicate is not None:
            self._on_communicate(timeout)
        if self._communicate_exc is not None:
            exc = self._communicate_exc
            self._communicate_exc = None
            raise exc
        return self._stdout_val, self._stderr_val

    def poll(self) -> int | None:
        self.poll_calls += 1
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: float | None = None) -> int:
        self.waited = True
        return -9 if self.returncode is None else self.returncode


def test_target_from_cmd_extracts_serial() -> None:
    assert mod._target_from_cmd(["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"]) == "SERIAL123"
    assert mod._target_from_cmd(["adb", "connect", "192.0.2.9:5555"]) == "192.0.2.9:5555"
    assert (
        mod._target_from_cmd(["/usr/bin/timeout", "30", "adb", "-s", "SERIAL123", "shell", "pm list packages"])
        == "SERIAL123"
    )
    assert mod._target_from_cmd(["/usr/bin/evil-timeout", "30", "adb", "-s", "SERIAL123"]) == "SERIAL123"
    assert mod._target_from_cmd(None) == "control-node adb"
    assert mod._target_from_cmd("adb -s SERIAL123") == "control-node adb"
    spoofed = mod._target_from_cmd(["adb", "-s", "SERIAL123\x1b[31m\nspoof", "shell", "id"])
    assert "\x1b" not in spoofed
    assert "\n" not in spoofed
    assert "SERIAL123" in spoofed


def test_raw_run_command_announces_using_before_run_and_free_after(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Assert strict ordering and hardened Popen options."""
    captured_kwargs: dict[str, Any] = {}

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        captured_kwargs.update(kwargs)

        def check_mid(_timeout: float | None) -> None:
            mid_call_err = capsys.readouterr().err
            assert "USING — SERIAL123" in mid_call_err, mid_call_err
            assert "FREE — SERIAL123" not in mid_call_err, mid_call_err

        return _FakePopen(cmd, on_communicate=check_mid)

    monkeypatch.setattr(mod.subprocess, "Popen", fake_popen)

    rc, out, err = mod._raw_run_command(["adb", "-s", "SERIAL123", "shell", "pm list packages --user 0"])

    assert (rc, out, err) == (0, "", "")
    assert captured_kwargs["shell"] is False
    assert captured_kwargs["start_new_session"] is True
    assert captured_kwargs["errors"] == "replace"
    assert captured_kwargs["encoding"] == "utf-8"
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert captured_kwargs["close_fds"] is True
    assert captured_kwargs["text"] is True
    after_call_err = capsys.readouterr().err
    assert "USING — SERIAL123" not in after_call_err, after_call_err
    assert "FREE — SERIAL123" in after_call_err, after_call_err


def test_run_command_wraps_with_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    rc, _out, _err = mod._run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])

    assert rc == 0
    assert len(seen) == 1
    wrapped = seen[0]
    assert wrapped[0].endswith("timeout"), wrapped
    assert wrapped[1] == "30", wrapped
    assert wrapped[2:] == ["adb", "-s", "dev", "shell", "pm list packages --user 0"], wrapped


def test_lookup_module_uses_wrapped_run_command(monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end: LookupModule.run() funnels through the timeout-wrapping _run_command."""
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            return 0, "package:com.looker.droidify\n", ""
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    result = lm.run(["dev"])
    result_list = lm.run(["dev"], wantlist=True)

    assert result == ["com.looker.droidify/.MainActivity"]
    assert result_list == ["com.looker.droidify/.MainActivity"]
    assert seen, "expected at least one wrapped adb call"
    assert all(cmd[0].endswith("timeout") and cmd[1] == "30" for cmd in seen), seen


@pytest.mark.parametrize(
    "valid_device",
    [
        "dev",
        "SERIAL123",
        "EXAMPLE-SERIAL",
        "emulator-5554",
        "adb-R5CW123456A-aBcDeF._adb-tls-connect._tcp",
        "192.0.2.9:5555",
        "phone.example.com:5555",
        "[::1]:5555",
        "[2001:db8::1]:5555",
    ],
)
def test_validate_device_accepts_valid_specs(valid_device: str) -> None:
    assert mod._validate_device(valid_device) == valid_device


@pytest.mark.parametrize(
    "bad_device",
    [
        None,
        123,
        True,
        ["dev"],
        "",
        " ",
        "a" * 260,
        "-s",
        "--help",
        "-L",
        "dev;id",
        "dev|cat",
        "dev&id",
        "$(id)",
        "`id`",
        "dev\nfoo",
        "dev\x00foo",
        "dev\u202efoo",
        "dev\x9b31m",
        "dev name",
        "dev/sub",
        "dev..one",
        "dev-",
        "192.0.2.9:0",
        "192.0.2.9:65536",
        "192.0.2.9:05555",
        "192.0.2.9:abc",
        "192.0.2.9:",
        ":5555",
        "999.1.1.1:5555",
        "host:5555:6666",
        "[::1]",
        "[not-an-ip]:5555",
        "[::1]:0",
        "host.:5555",
    ],
)
def test_validate_device_rejects_invalid_specs(bad_device: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._validate_device(bad_device)


def test_lookup_module_validation_guards() -> None:
    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    for bad_terms in ([], ["dev", "extra"], "dev", None, [123], [""], ["a" * 1025], ["dev\x00"], ["dev\u202e"]):
        with pytest.raises(AnsibleError):
            lm.run(bad_terms)
    lm_any: Any = lm
    with pytest.raises(AnsibleError):
        lm_any.run(["dev"], variables=["not-a-mapping"])
    with pytest.raises(AnsibleError):
        lm.run(["dev"], wantlist="yes")
    lm_no_templar = mod.LookupModule(loader=None, templar=None)
    with pytest.raises(AnsibleError):
        lm_no_templar.run(["dev"])
    secret = _join("gh", "p_", "aaaa", "bbbb", "cccc", "dddd", "eeee", "ffff")

    def boom(_term: str) -> str:
        raise ValueError(_join("bad ", "tok", "en=", secret))

    lm_err = mod.LookupModule(loader=None, templar=SimpleNamespace(template=boom))
    with pytest.raises(AnsibleError) as exc_info:
        lm_err.run(["{{ x }}"])
    assert secret not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_cmd",
    [
        None,
        "adb devices",
        [],
        ["adb"] * 33,
        ["adb", "a" * 4097],
        ["adb", 123],
        ["adb", "-s", "dev\x00"],
        ["adb", "-s", "dev\n"],
        ["/bin/sh", "-c", "id"],
        ["-adb", "devices"],
        ["/usr/bin/timeout", "30"],
        ["/usr/bin/timeout", "0", "adb", "devices"],
        ["/usr/bin/timeout", "030", "adb", "devices"],
        ["/usr/bin/timeout", "999", "adb", "devices"],
        ["/usr/bin/timeout", "30", "/bin/sh", "-c", "id"],
        ["adb", "-s"],
        ["adb", "-s", "-L", "shell", "id"],
        ["adb", "connect"],
        ["adb", "connect", "bad;host:5555"],
    ],
)
def test_validate_cmd_rejects_unsafe_vectors(bad_cmd: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._validate_cmd(bad_cmd)


@pytest.mark.parametrize("bad_timeout", [True, False, 0, -1, 301, math.nan, math.inf, "30"])
def test_normalize_timeout_rejects_invalid_values(bad_timeout: Any) -> None:
    with pytest.raises(AnsibleError):
        mod._normalize_timeout(bad_timeout, ["adb", "devices"])


def test_raw_run_command_timeout_reaps_process_group(monkeypatch: pytest.MonkeyPatch) -> None:
    signals_sent: list[tuple[int, int]] = []

    class _AlwaysTimeoutPopen(_FakePopen):
        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self.communicate_calls.append(timeout)
            raise subprocess.TimeoutExpired(["adb"], timeout or 1)

    fake_proc = _AlwaysTimeoutPopen(
        ["adb", "-s", "dev", "shell", "pm list packages --user 0"],
        returncode=None,
        pid=51515,
    )

    def fake_killpg(pgid: int, sig: int) -> None:
        signals_sent.append((pgid, sig))

    monkeypatch.setattr(mod, "_KILL_GRACE_SECONDS", 0.05)
    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: fake_proc)
    monkeypatch.setattr(mod.os, "killpg", fake_killpg)

    with pytest.raises(AnsibleError) as exc_info:
        mod._raw_run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"], timeout=1)

    assert "timed out" in str(exc_info.value)
    assert signals_sent[0] == (51515, signal.SIGTERM)
    assert any(sig == 0 for pgid, sig in signals_sent if pgid == 51515)
    assert signals_sent[-1] == (51515, signal.SIGKILL)
    assert fake_proc.poll_calls >= 1
    assert fake_proc.waited is True
    assert fake_proc.stdout.closed is True
    assert fake_proc.stderr.closed is True


def test_raw_run_command_killpg_eperm_falls_back_to_terminate_kill(monkeypatch: pytest.MonkeyPatch) -> None:
    class _AlwaysTimeoutPopen(_FakePopen):
        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self.communicate_calls.append(timeout)
            raise subprocess.TimeoutExpired(["adb"], timeout or 1)

    fake_proc = _AlwaysTimeoutPopen(["adb", "devices"], returncode=None, pid=61616)

    def deny_killpg(_pgid: int, _sig: int) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(mod, "_KILL_GRACE_SECONDS", 0.05)
    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: fake_proc)
    monkeypatch.setattr(mod.os, "killpg", deny_killpg)

    with pytest.raises(AnsibleError):
        mod._raw_run_command(["adb", "devices"], timeout=1)

    assert fake_proc.terminated is True
    assert fake_proc.killed is True
    assert fake_proc.stdout.closed is True
    assert fake_proc.stderr.closed is True


def test_reap_process_group_skips_killpg_for_own_pgid(monkeypatch: pytest.MonkeyPatch) -> None:
    killpg_calls: list[tuple[int, int]] = []
    fake_proc = _FakePopen(["adb", "devices"], returncode=None, pid=os.getpgrp())

    def record_killpg(pgid: int, sig: int) -> None:
        killpg_calls.append((pgid, sig))

    monkeypatch.setattr(mod, "_KILL_GRACE_SECONDS", 0.05)
    monkeypatch.setattr(mod.os, "killpg", record_killpg)

    mod._reap_process_group(fake_proc)

    assert killpg_calls == []
    assert fake_proc.terminated is True
    assert fake_proc.killed is True
    assert fake_proc.waited is True
    assert fake_proc.stdout.closed is True
    assert fake_proc.stderr.closed is True


def test_reap_process_group_polls_killpg_until_group_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[int, int]] = []
    alive_polls = 2
    fake_proc = _FakePopen(["adb", "devices"], returncode=0, pid=71717)

    def fake_killpg(pgid: int, sig: int) -> None:
        nonlocal alive_polls
        events.append((pgid, sig))
        if sig == 0:
            if alive_polls > 0:
                alive_polls -= 1
                return
            raise ProcessLookupError

    monkeypatch.setattr(mod, "_KILL_GRACE_SECONDS", 0.2)
    monkeypatch.setattr(mod.os, "killpg", fake_killpg)

    mod._reap_process_group(fake_proc)

    assert events == [(71717, signal.SIGTERM), (71717, 0), (71717, 0), (71717, 0)]
    assert fake_proc.poll_calls == 3
    assert fake_proc.killed is False
    assert fake_proc.waited is True


def test_raw_run_command_real_process_group_timeout_reap() -> None:
    script = "import time; time.sleep(30)"
    with subprocess.Popen(
        [sys.executable, "-c", script],
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            mod._reap_process_group(proc)
            assert proc.poll() is not None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda s: OSError(_join("os fail ", "tok", "en=", s)),
        lambda s: subprocess.SubprocessError(_join("sub fail ", "Bea", "rer ", s)),
        lambda s: ValueError(_join("val fail ", "pass", "word=", s)),
        lambda s: TypeError(_join("type fail ", "ap", "i_key=", s)),
    ],
)
def test_raw_run_command_guards_exceptions_and_sanitizes(monkeypatch: pytest.MonkeyPatch, exc_factory: Any) -> None:
    secret = _join("sample", "_val_", "001122")

    def raise_popen(_cmd: list[str], **_kwargs: Any) -> Any:
        raise exc_factory(secret)

    monkeypatch.setattr(mod.subprocess, "Popen", raise_popen)
    with pytest.raises(AnsibleError) as exc_info:
        mod._raw_run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])
    msg = str(exc_info.value)
    assert secret not in msg
    assert "[REDACTED]" in msg


def test_raw_run_command_sanitizes_stdout_stderr_and_rejects_bad_rc(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("sample", "_val_", "001122")
    fake_proc = _FakePopen(
        ["adb", "-s", "dev", "shell", "pm list packages --user 0"],
        returncode=0,
        stdout=_join("package:com.looker.droidify\n", "tok", "en=", secret, "\n"),
        stderr=_join("\x1b[31m", "Bea", "rer ", secret, "\x1b[0m"),
    )
    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: fake_proc)
    rc, out, err = mod._raw_run_command(["adb", "-s", "dev", "shell", "pm list packages --user 0"])
    assert rc == 0
    assert "package:com.looker.droidify" in out
    assert secret not in out
    assert secret not in err
    assert "\x1b" not in err
    assert "[REDACTED]" in err

    bad_rc_proc = _FakePopen(["adb", "devices"], returncode=True)
    monkeypatch.setattr(mod.subprocess, "Popen", lambda cmd, **kw: bad_rc_proc)
    with pytest.raises(AnsibleError):
        mod._raw_run_command(["adb", "devices"])


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    # Low-entropy CLI smoke check verifying delegation redacts flags without leaking.
    fake_val = _join("user", ":", "pass", "0000")
    for flag in (_join("-u", " "), _join("--user", "=")):
        sample = _join("cu", "rl ", flag, fake_val)
        cleaned = mod._sanitize_diagnostic(sample, max_len=128, single_line=True)
        assert fake_val not in cleaned
        assert diag_redact.REDACTED in cleaned

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = None, single_line: bool = False) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod._sanitize_diagnostic("probe", max_len=64, single_line=True) == "delegated"
    assert mod._sanitize_diagnostic("empty", max_len=0) == ""
    with pytest.raises(AnsibleError, match="delegated"):
        mod._validate_device("bad;dev")
    assert mod._target_from_cmd(["adb", "-s", "SERIAL123", "devices"]) == "delegated"
    assert calls == [
        ("probe", 64, True),
        ("bad;dev", 64, True),
        ("SERIAL123", mod._MAX_TARGET_LEN, True),
    ]


def test_sanitize_diagnostic_preserves_large_stdout_and_truncates_safely() -> None:
    line = "package:com.example.app.padding\n"
    large = line * 2500 + "package:com.looker.droidify\n"
    assert len(large) > 70_000
    cleaned = mod._sanitize_diagnostic(large, max_len=mod._MAX_STDOUT_LEN)
    assert "package:com.looker.droidify" in cleaned
    assert len(cleaned) == len(large)

    secret = _join("sample", "_val_", "001122")
    pad = "a" * (mod._MAX_STDOUT_LEN - 10)
    oversized = _join(pad, " tok", "en=", secret, " tail")
    capped = mod._sanitize_diagnostic(oversized, max_len=mod._MAX_STDOUT_LEN)
    assert len(capped) <= mod._MAX_STDOUT_LEN
    assert secret not in capped
    assert capped.endswith("...")
    assert "[REDA" not in capped
