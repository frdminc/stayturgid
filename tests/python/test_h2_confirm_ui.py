"""Tests for hardened control/bin/h2_confirm_ui.py."""

from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import h2_confirm_ui as mod
import pytest


def _join(*parts: str) -> str:
    return "".join(parts)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------


def _assert_clean_controls(text: str) -> None:
    for ch in text:
        o = ord(ch)
        assert o >= 0x20, f"unexpected C0 char U+{o:04X} in {text!r}"
        assert not (0x7F <= o <= 0x9F), f"unexpected DEL/C1 char U+{o:04X} in {text!r}"
        if o >= 0xA0:
            assert unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}


def _assert_idempotent(raw: str) -> str:
    first = mod.sanitize_diagnostic(raw)
    second = mod.sanitize_diagnostic(first)
    assert second == first, f"not idempotent:\nraw:    {raw!r}\nfirst:  {first!r}\nsecond: {second!r}"
    _assert_clean_controls(first)
    return first


# ---------------------------------------------------------------------------
# Validation tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "-h",
        "--help",
        ".",
        "..",
        "a..b",
        "a/b",
        "a\\b",
        "host with space",
        "bad\x00host",
        "bad\x1b[31mhost",
        "bad\x9bhost",
        "bad\u202ehost",
        "bad\u2028host",
        "bad\u2029host",
        "bad\ud800host",
        "bad\nhost",
        "bad\rhost",
        "a" * 129,
        _SubStr("oneui-device"),
        b"oneui-device",
        123,
    ],
)
def test_validate_host_rejects_bad_inputs(bad_host: object) -> None:
    with pytest.raises(ValueError):
        mod._validate_host(bad_host)


@pytest.mark.parametrize(
    "good_host",
    [
        "oneui-device",
        "stock-android-device",
        "fireos-device",
        "192.0.2.10:5555",
        "[::1]:5555",
        "R5CW123456",
    ],
)
def test_validate_host_accepts_valid_inputs(good_host: str) -> None:
    assert mod._validate_host(good_host) == good_host


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/path",
        "./home",
        "/tmp/../etc",
        "/tmp/bad\x00dir",
        "/tmp/bad\x1bdir",
        "/tmp/bad\u202edir",
        _SubStr("/tmp/ok"),
    ],
)
def test_build_subprocess_env_rejects_bad_home(bad_home: object) -> None:
    from typing import Any

    bad_env: Any = {"HOME": bad_home}
    with pytest.raises(ValueError):
        mod._build_subprocess_env(bad_env)


def test_build_subprocess_env_allowlist_and_tmpdir() -> None:
    env = mod._build_subprocess_env(
        {
            "HOME": "/tmp/fakehome",
            "PATH": "/usr/bin:/bin",
            "TMPDIR": "/tmp",
            "EXTRA_CUSTOM_FLAG": "drop-me",
            "STAYTURGID_SKIP_PRESENCE": "1",
        }
    )
    assert env == {"HOME": "/tmp/fakehome", "PATH": "/usr/bin:/bin", "TMPDIR": "/tmp"}
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"TMPDIR": "rel/tmp"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"TMPDIR": "/tmp/../other"})


@pytest.mark.parametrize(
    "bad_component",
    [
        "",
        "-n",
        "com.example.app",
        "com.example.app/a/b",
        "com.example..app/.Main",
        "com.example.app/.Main;id",
        "com.example.app/ .Main",
        "com.example.app/.Main\x00",
        _SubStr("com.machiav3lli.fdroid/.NeoActivity"),
    ],
)
def test_validate_component_rejects_bad_inputs(bad_component: object) -> None:
    with pytest.raises(ValueError):
        mod._validate_component(bad_component)


def test_validate_component_accepts_neo() -> None:
    pkg, comp = mod._validate_component("com.machiav3lli.fdroid/.NeoActivity")
    assert pkg == "com.machiav3lli.fdroid"
    assert comp == "com.machiav3lli.fdroid/.NeoActivity"


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, _SubInt(5), _SubFloat(5.0), 0, -1, float("nan"), float("inf"), 9999.0, "10"],
)
def test_validate_timeout_rejects_bad_inputs(bad_timeout: object) -> None:
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_exact_int_and_float() -> None:
    assert mod._validate_timeout(5) == 5.0
    assert mod._validate_timeout(5.5) == 5.5


def test_adb_rejects_option_injection() -> None:
    with pytest.raises(ValueError):
        mod.adb("emulator-5554", "-bad")
    with pytest.raises(ValueError):
        mod.adb("-s", "echo", "ok")
    with pytest.raises(ValueError):
        mod.adb("emulator-5554")


# ---------------------------------------------------------------------------
# Safe I/O tests
# ---------------------------------------------------------------------------


def test_read_regular_file_utf8_happy_and_failures(tmp_path: Path) -> None:
    good = tmp_path / "good.txt"
    good.write_text("hello world\n", encoding="utf-8")
    assert mod.read_regular_file_utf8(good) == "hello world\n"

    # Symlink rejected
    link = tmp_path / "link.txt"
    link.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod.read_regular_file_utf8(link)

    # FIFO rejected non-blockingly
    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        mod.read_regular_file_utf8(fifo)

    # Directory rejected
    with pytest.raises(ValueError, match="regular file"):
        mod.read_regular_file_utf8(tmp_path)

    # Oversize rejected
    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 20)
    with pytest.raises(ValueError, match="exceeds"):
        mod.read_regular_file_utf8(big, max_bytes=10)

    # NUL byte rejected
    nul = tmp_path / "nul.txt"
    nul.write_bytes(b"abc\x00def")
    with pytest.raises(ValueError, match="NUL"):
        mod.read_regular_file_utf8(nul)

    # Invalid UTF-8 rejected strictly
    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        mod.read_regular_file_utf8(bad_utf8)

    # Traversal rejected
    with pytest.raises(ValueError, match="traversal"):
        mod.read_regular_file_utf8(tmp_path / ".." / good.name)


def test_write_bytes_atomic_and_symlink_refusal(tmp_path: Path) -> None:
    target = tmp_path / "shot.png"
    mod._write_bytes_atomic(target, b"first")
    assert target.read_bytes() == b"first"
    assert (target.stat().st_mode & 0o777) == 0o600

    mod._write_bytes_atomic(target, b"second")
    assert target.read_bytes() == b"second"
    assert [p.name for p in tmp_path.iterdir()] == ["shot.png"]

    # Refuse to overwrite symlink
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"keep")
    link = tmp_path / "link.png"
    link.symlink_to(victim)
    with pytest.raises(ValueError, match="non-regular"):
        mod._write_bytes_atomic(link, b"overwrite")
    assert victim.read_bytes() == b"keep"


def test_write_bytes_atomic_cleans_tmp_on_replace_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "shot.png"

    def _fail_replace(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.ENOSPC, "disk full")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(OSError) as exc_info:
        mod._write_bytes_atomic(target, b"payload")
    assert exc_info.value.errno == errno.ENOSPC
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "ignored_errno",
    [
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        int(getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)),
        int(getattr(errno, "EOPNOTSUPP", errno.EINVAL)),
    ],
)
def test_fsync_dir_ignores_expected_errnos(monkeypatch: pytest.MonkeyPatch, ignored_errno: int) -> None:
    def _fail(_fd: int) -> None:
        raise OSError(ignored_errno, "ignored")

    monkeypatch.setattr(os, "fsync", _fail)
    mod._fsync_dir(3)


@pytest.mark.parametrize("fatal_errno", [errno.EIO, errno.ENOSPC])
def test_fsync_dir_reraises_fatal_errnos(monkeypatch: pytest.MonkeyPatch, fatal_errno: int) -> None:
    def _fail(_fd: int) -> None:
        raise OSError(fatal_errno, "fatal")

    monkeypatch.setattr(os, "fsync", _fail)
    with pytest.raises(OSError) as exc_info:
        mod._fsync_dir(3)
    assert exc_info.value.errno == fatal_errno


def test_ensure_safe_host_dir_rejects_symlink(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    base = tmp_path / "out"
    base.mkdir()
    (base / "oneui-device").symlink_to(other)
    with pytest.raises(ValueError, match="symlink"):
        mod._ensure_safe_host_dir(base, "oneui-device")


# ---------------------------------------------------------------------------
# Subprocess runner tests
# ---------------------------------------------------------------------------


def test_run_subprocess_streaming_both_pipes_and_env() -> None:
    code = (
        "import os, sys;"
        "assert 'UNRELATED_VAR' not in os.environ;"
        "sys.stdout.write('O' * 150000);"
        "sys.stdout.flush();"
        "sys.stderr.write('E' * 40000);"
        "sys.stderr.flush()"
    )
    rc, out_b, err_b = mod._run_subprocess(
        [sys.executable, "-c", code],
        timeout=10,
        max_stdout_bytes=200000,
        max_stderr_bytes=60000,
        env={"PATH": os.environ.get("PATH", "/usr/bin"), "UNRELATED_VAR": "should_drop"},
    )
    assert rc == 0
    assert len(out_b) == 150000
    assert len(err_b) == 40000


def test_run_subprocess_rejects_oversize_output() -> None:
    with pytest.raises(RuntimeError, match="stdout exceeded"):
        mod._run_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('a' * 5000)"],
            timeout=5,
            max_stdout_bytes=1024,
        )
    with pytest.raises(RuntimeError, match="stderr exceeded"):
        mod._run_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.write('e' * 5000)"],
            timeout=5,
            max_stderr_bytes=1024,
        )


def test_run_subprocess_timeout_kills_process_group() -> None:
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_subprocess(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=0.25,
        )
    assert time.monotonic() - start < 5.0


def test_terminate_process_group_guards_pid_le_1(monkeypatch: pytest.MonkeyPatch) -> None:
    from typing import Any

    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: calls.append((pid, sig)))
    monkeypatch.setattr(mod, "_KILL_GRACE_SEC", 0.02)
    monkeypatch.setattr(mod, "_WAIT_SLICE_SEC", 0.005)
    for bad_pid in (-1, 0, 1, os.getpgrp(), True, False, _SubInt(os.getpgrp() + 99999), None, "99999"):
        fake: Any = SimpleNamespace(pid=bad_pid, poll=lambda: 0, wait=lambda timeout=None: 0)
        mod._terminate_process_group(fake)
    assert calls == []

    fake_ok: Any = SimpleNamespace(pid=os.getpgrp() + 99999, poll=lambda: None, wait=lambda timeout=None: 0)
    mod._terminate_process_group(fake_ok)
    assert all(pid == fake_ok.pid for pid, _ in calls)
    sigs = [sig for _, sig in calls]
    assert sigs[0] == signal.SIGTERM
    assert 0 in sigs
    assert signal.SIGKILL in sigs
    assert sigs.index(signal.SIGTERM) < sigs.index(signal.SIGKILL)


def test_terminate_process_group_escalates_when_leader_exits_early(monkeypatch: pytest.MonkeyPatch) -> None:
    from typing import Any

    target_pid = os.getpgrp() + 99999
    calls: list[tuple[int, int]] = []
    killed = False

    def _fake_killpg(pid: int, sig: int) -> None:
        nonlocal killed
        calls.append((pid, sig))
        if sig == signal.SIGKILL:
            killed = True
        elif sig == 0 and killed:
            raise ProcessLookupError(errno.ESRCH, "No such process")

    monkeypatch.setattr(os, "killpg", _fake_killpg)
    monkeypatch.setattr(mod, "_KILL_GRACE_SEC", 0.02)
    monkeypatch.setattr(mod, "_WAIT_SLICE_SEC", 0.005)
    fake_proc: Any = SimpleNamespace(
        pid=target_pid, poll=lambda: -signal.SIGTERM, wait=lambda timeout=None: -signal.SIGTERM
    )
    mod._terminate_process_group(fake_proc)

    sigs = [sig for pid, sig in calls if pid == target_pid]
    assert len(sigs) == len(calls)
    assert sigs[0] == signal.SIGTERM
    assert signal.SIGKILL in sigs
    kill_idx = sigs.index(signal.SIGKILL)
    assert 0 in sigs[:kill_idx]
    assert sigs[kill_idx + 1 :] == [0]


def test_terminate_process_group_kills_sigterm_ignoring_child() -> None:
    import select

    child_code = (
        "import os, signal, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "print(os.getpid(), flush=True); "
        "time.sleep(60)"
    )
    parent_code = (
        "import signal, subprocess, sys, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_DFL); "
        "subprocess.Popen([sys.executable, '-c', sys.argv[1]]); "
        "time.sleep(60)"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", parent_code, child_code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    child_pid: int | None = None
    try:
        assert proc.stdout is not None
        ready, _, _ = select.select([proc.stdout], [], [], 5.0)
        assert ready, "timed out waiting for child process to report its PID"
        line = proc.stdout.readline().decode("ascii").strip()
        child_pid = int(line)
        assert child_pid != proc.pid
        assert os.getpgid(child_pid) == proc.pid
        os.kill(child_pid, 0)

        mod._terminate_process_group(proc)

        assert proc.poll() is not None
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)
        with pytest.raises(ProcessLookupError):
            os.killpg(proc.pid, 0)
    finally:
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if proc.stdout is not None:
            proc.stdout.close()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass


def test_run_subprocess_rejects_non_list_argv() -> None:
    with pytest.raises(ValueError):
        mod._run_subprocess("echo hi", timeout=5)
    with pytest.raises(ValueError):
        mod._run_subprocess([], timeout=5)
    with pytest.raises(ValueError):
        mod._run_subprocess([sys.executable, "-c", _SubStr("pass")], timeout=5)


# ---------------------------------------------------------------------------
# Entry-point & workflow behavior tests
# ---------------------------------------------------------------------------


def test_adb_and_shot_and_launch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[list[str]] = []

    def _fake_run(argv: list[str], **_kwargs: object) -> tuple[int, bytes, bytes]:
        captured.append(list(argv))
        if "screencap" in argv:
            return 0, b"fake-png-bytes", b""
        return 0, b"ok\n", b""

    monkeypatch.setattr(mod.dev, "adb_bin", lambda: "/usr/bin/adb")
    monkeypatch.setattr(mod, "_run_subprocess", _fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    res = mod.adb("emulator-5554", "getprop", "ro.product.model")
    assert res.returncode == 0
    assert res.stdout == "ok\n"
    assert captured[-1] == ["/usr/bin/adb", "-s", "emulator-5554", "shell", "getprop", "ro.product.model"]

    png = tmp_path / "01_neo_home.png"
    mod.shot("emulator-5554", png)
    assert png.read_bytes() == b"fake-png-bytes"

    mod.launch("emulator-5554", "com.machiav3lli.fdroid/.NeoActivity")
    assert captured[-2] == [
        "/usr/bin/adb",
        "-s",
        "emulator-5554",
        "shell",
        "am",
        "force-stop",
        "com.machiav3lli.fdroid",
    ]
    assert captured[-1] == [
        "/usr/bin/adb",
        "-s",
        "emulator-5554",
        "shell",
        "am",
        "start",
        "-n",
        "com.machiav3lli.fdroid/.NeoActivity",
    ]


def test_shot_fails_closed_on_nonzero_rc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tok = _join("tok", "en_val_", "987654")
    monkeypatch.setattr(mod.dev, "adb_bin", lambda: "/usr/bin/adb")
    monkeypatch.setattr(
        mod,
        "_run_subprocess",
        lambda *_a, **_kw: (1, b"", _join("Authorization: ", "Bearer ", tok).encode("utf-8")),
    )
    png = tmp_path / "fail.png"
    with pytest.raises(RuntimeError) as exc_info:
        mod.shot("emulator-5554", png)
    assert tok not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
    assert not png.exists()


def test_main_defaults_and_sanitized_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[str] = []

    def _fake_confirm(host: str) -> Path:
        seen.append(host)
        return Path("/tmp") / host

    monkeypatch.setenv("STAYTURGID_SKIP_PRESENCE", "1")
    monkeypatch.setattr(mod, "confirm_host", _fake_confirm)
    assert mod.main([]) == 0
    assert seen == ["oneui-device", "stock-android-device", "fireos-device"]
    assert "STAYTURGID_SKIP_PRESENCE" not in os.environ

    # Option injection rejected with rc=1
    assert mod.main(["--bad-flag"]) == 1
    assert "--bad-flag" in capsys.readouterr().err

    # Secret in ScreenControlError is sanitized
    secret = _join("sec", "ret_", "abc123")

    def _boom(_host: str) -> Path:
        raise mod.sc.ScreenControlError(_join("Authorization: ", "Bearer ", secret, "\x1b[31m\nfake"))

    monkeypatch.setattr(mod, "confirm_host", _boom)
    assert mod.main(["oneui-device"]) == 1
    err = capsys.readouterr().err
    assert secret not in err
    assert "\x1b" not in err
    assert "[REDACTED]" in err


def test_confirm_host_and_neo_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "OUT", tmp_path / "out")
    monkeypatch.setattr(mod.dev, "DEVICES_CONF", str(tmp_path / "missing_devices.conf"))
    monkeypatch.setattr(mod.dev, "resolve_adb", lambda _h: "192.0.2.10:5555")
    monkeypatch.setattr(mod.dev, "adb_bin", lambda: "/usr/bin/adb")
    monkeypatch.setattr(mod, "_run_subprocess", lambda *_a, **_kw: (0, b"png", b""))
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    fake_ui_guard = SimpleNamespace(check_ui_guard=MagicMock(return_value=True))
    monkeypatch.setitem(sys.modules, "ui_guard", fake_ui_guard)

    class _FakeSession:
        def __init__(self, host: str, label: str = "") -> None:
            self.host = host
            self.label = label
            self.serial = "192.0.2.10:5555"
            self.shell = MagicMock(return_value=(0, ""))

        def __enter__(self) -> _FakeSession:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    class _FakeHs:
        def tap_desc(self, *_a: object, **_kw: object) -> bool:
            return False

        def tap_text(self, *_a: object, **_kw: object) -> bool:
            return True

        def __enter__(self) -> _FakeHs:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(mod.sc, "ScreenControlSession", _FakeSession)
    monkeypatch.setattr(mod.uid, "try_handsets", lambda _s, _h: _FakeHs())

    out_dir = mod.confirm_host("oneui-device")
    assert out_dir == tmp_path / "out" / "oneui-device"
    for name in ("01_neo_home.png", "02_neo_settings.png", "03_neo_installer.png", "04_neo_settings_scrolled.png"):
        assert (out_dir / name).read_bytes() == b"png"
    fake_ui_guard.check_ui_guard.assert_called_once()


def test_confirm_host_rejects_symlink_devices_conf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = tmp_path / "real.conf"
    real.write_text("oneui-device R1 100.64.0.1 192.0.2.10\n", encoding="utf-8")
    link = tmp_path / "devices.conf"
    link.symlink_to(real)
    monkeypatch.setattr(mod.dev, "DEVICES_CONF", str(link))
    with pytest.raises(ValueError, match="symlink"):
        mod.confirm_host("oneui-device")


# ---------------------------------------------------------------------------
# Shared diagnostic sanitizer delegation tests
# ---------------------------------------------------------------------------


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert str(mod.REPO / "control" / "lib") in sys.path

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod.sanitize_diagnostic("hello") == "delegated"
    assert mod.sanitize_diagnostic("world", max_len=123) == "delegated"
    assert mod.sanitize_diagnostic("skip", max_len=0) == ""
    assert calls == [("hello", None, True), ("world", 123, True)]


def test_sanitize_diagnostic_coercion_and_max_len_guards() -> None:
    from typing import Any

    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert mod.sanitize_diagnostic(bytearray(b"line1\r\n  line2\tline3")) == "line1 line2 line3"
    assert mod.sanitize_diagnostic(memoryview(b"mem\tview")) == "mem view"
    assert mod.sanitize_diagnostic(12345, max_len=10) == "12345"
    assert mod.sanitize_diagnostic("hello", max_len=0) == ""

    class _Unprintable:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert mod.sanitize_diagnostic(_Unprintable()) == "<unprintable>"

    bad_limits: tuple[Any, ...] = (True, False, -1, "10")
    for bad_max_len in bad_limits:
        with pytest.raises(ValueError, match="max_len"):
            mod.sanitize_diagnostic("x", max_len=bad_max_len)

    trunc = mod.sanitize_diagnostic("ab [REDACTED] cd", max_len=7)
    assert trunc == "ab ..."
    assert "[RE" not in trunc


def test_sanitize_diagnostic_redacts_secrets_and_preserves_benign() -> None:
    import diag_redact

    pat_tok = _join("gh", "p_", "a" * 24)
    api_tok = _join("sk", "-proj-", "a" * 16)
    pem_hdr = _join("-----BE", "GIN ", "PRI", "VATE ", "KEY-----")
    pem_ftr = _join("-----E", "ND ", "PRI", "VATE ", "KEY-----")
    pem_body = "a" * 20
    scheme = _join("ht", "tps://")
    curl_u = _join("cu", "rl ", "-", "u ")
    pw_val = "aaaa_pass_0000"
    tok_val = "aaaa_tok_0000"

    cases = [
        (_join("\x1b]0;osc\x07\x1b[31m\u202e\u200b\ud800", pat_tok, "\x1b[0m"), pat_tok),
        (_join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " tail"), pem_body),
        (_join("leak ", api_tok, " end"), api_tok),
        (_join("Authorization: ", "Bearer ", tok_val), tok_val),
        (_join(scheme, "alice:", pw_val, "@example.com/p"), pw_val),
        (_join(curl_u, "alice:", pw_val), pw_val),
        (_join("pa", "ssword=", pw_val), pw_val),
    ]
    for raw, needle in cases:
        out = _assert_idempotent(raw)
        assert out == diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True)
        assert needle not in out
        assert "[REDACTED]" in out
        for bad in ("\x1b", "\u202e", "\u200b", "\ud800", "\n", "\r"):
            assert bad not in out

    for benign in (
        "adb connection reset",
        "https://example.com/@alice",
        "exit code=0",
        _join("git push ", "-", "u origin main"),
    ):
        assert _assert_idempotent(benign) == benign
