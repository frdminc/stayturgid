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
    for bad_pid in (-1, 0, 1, os.getpgrp(), True, False, _SubInt(os.getpgrp() + 99999), None, "99999"):
        fake: Any = SimpleNamespace(pid=bad_pid, poll=lambda: 0, wait=lambda timeout=None: 0)
        mod._terminate_process_group(fake)
    assert calls == []

    fake_ok: Any = SimpleNamespace(pid=os.getpgrp() + 99999, poll=lambda: None, wait=lambda timeout=None: 0)
    mod._terminate_process_group(fake_ok)
    assert calls == [(fake_ok.pid, signal.SIGTERM), (fake_ok.pid, signal.SIGKILL)]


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
# Day-1 O(N) diagnostic sanitizer tests
# ---------------------------------------------------------------------------


def test_sanitize_ansi_c1_and_controls() -> None:
    raw = _join(
        "ok ",
        "\x1b[31;1mred\x1b[0m ",
        "\x1b]0;title\x07 ",
        "\x1b]8;;https://example.com\x1b\\link\x1b\\ ",
        "\x1bPdcs\x1b\\ ",
        "\x9b32mc1csi\x9b0m ",
        "\x9d0;c1osc\x9c ",
        "\x90c1dcs\x9c ",
        "\x00\x07\x7f\x85\u202e\u2028\u2029\ud800end",
    )
    out = _assert_idempotent(raw)
    assert "ok " in out
    assert "red" in out
    assert "end" in out
    assert "title" not in out


def test_sanitize_pem_blocks() -> None:
    hdr = _join("-----", "BEG", "IN ", "PRI", "VATE ", "KEY", "-----")
    ftr = _join("-----", "EN", "D ", "PRI", "VATE ", "KEY", "-----")
    body = _join("MI", "IE", "SYNTHETIC", "BODY", "12345")
    full = _join("prefix ", hdr, "\n", body, "\n", ftr, " suffix")
    out = _assert_idempotent(full)
    assert body not in out
    assert "[REDACTED_PEM]" in out
    assert "prefix " in out and " suffix" in out

    trunc = _join(hdr, "\n", body)
    out_trunc = _assert_idempotent(trunc)
    assert body not in out_trunc
    assert out_trunc == "[REDACTED_PEM]"


def test_sanitize_auth_schemes_and_headers() -> None:
    s1 = _join("s1_", "alpha_", "9911")
    s2 = _join("s2_", "beta_", "8822")
    s3 = _join("s3_", "gamma_", "7733")
    s4 = _join("s4_", "delta_", "6644")
    s5 = _join("s5_", "eps_", "5555")
    s6 = _join("s6_", "zeta_", "4466")

    cases = [
        (_join("Authorization: ", "Bearer ", s1), s1),
        (_join("Authorization: ", "Basic ", s2), s2),
        (_join("Authorization: ", "Digest ", 'username="u", response="', s3, '"'), s3),
        # st_hawk
        (_join("Authorization: ", "Hawk ", 'id="dh37", ts="1353832234", nonce="n1", mac="', s4, '"'), s4),
        (_join("Hawk ", 'id="dh37", ts="1353832234", nonce="n1", mac="', s4, '"'), s4),
        (_join("Authorization: ", "CustomScheme ", s5), s5),
        # auth_quoted
        (_join('Authorization: "', "Bearer ", s1, '" trailing'), s1),
        (_join('"Authorization: ', "Bearer ", s1, '", "ok": 1'), s1),
        (_join('{"Authorization": "', "Bearer ", s1, '", "ok": 1}'), s1),
        # auth_json_esc
        (_join('{\\"Authorization\\": \\"', "Bearer ", s2, '\\", \\"ok\\": 1}'), s2),
        (_join('{\\"Authorization\\": \\"Hawk id=\\\\\\"a\\\\\\", mac=\\\\\\"', s4, '\\\\\\"\\", \\"ok\\": 1}'), s4),
        # headers
        (_join("Cookie: ", "sid=", s1, "; other=", s2), s1),
        (_join("Set-Cookie: ", "sid=", s3, "; HttpOnly"), s3),
        (_join("X-API-Key: ", s5), s5),
        (_join("X-Auth-Token: ", s6), s6),
        # SigV4
        (_join("AWS4-HMAC-SHA256 ", "Credential=demo/20261221/us/s3, Signature=", s6), s6),
    ]
    for raw, secret in cases:
        out = _assert_idempotent(raw)
        assert secret not in out, f"leaked {secret!r} in {out!r} (from {raw!r})"
        assert "[REDACTED]" in out


def test_sanitize_uri_query_matrix_and_pct_variants() -> None:
    sec = _join("val_", "sec_", "4242")
    pw = _join("pw_", "xyz_", "1337")

    cases = [
        # q_key
        (_join("https://example.com/api?key=", sec, "&ok=1"), sec),
        # at_slash_bare
        (_join("https://", sec, "@/path"), sec),
        (_join("https://", "u:", pw, "@/"), pw),
        # slash_only_pw
        (_join("https://", "u:", "/@example.com/p"), "u:"),
        (_join("https://", "u:", pw, "/@example.com/p"), pw),
        # empty_user_slash_pw
        (_join("https://", ":", pw, "/@example.com/p"), pw),
        (_join("https://", ":/", pw, "@example.com/p"), pw),
        # q_pct5f / q_pct255f
        (_join("https://example.com/?api%5fkey=", sec, "&ok=1"), sec),
        (_join("https://example.com/?api%255fkey=", sec, "&ok=1"), sec),
        (_join("https://example.com/?access%255ftoken=", sec, "&ok=1"), sec),
        # matrix_jsess
        (_join("https://example.com/app;jsessionid=", sec, "/next"), sec),
        # bare_pct23 / bare_pct2523
        (_join("https://example.com/cb%23access_token=", sec), sec),
        (_join("https://example.com/cb%2523key=", sec), sec),
        # bare_q_acc_pct
        (_join("https://example.com/?acc%65ss%5ftoken=", sec), sec),
        # eq_dbl_slash_*
        (_join("next=//", "usr:", pw, "@example.com/p"), pw),
        (_join("next=//", sec, "@/path"), sec),
        (_join("next=//", ":", pw, "/@example.com/p"), pw),
        (_join("token=//", sec, "&ok=1"), sec),
        # dbl_brack_tok
        (_join("https://example.com/?token=[[", sec, "]]&ok=1"), sec),
        (_join("Bearer [[", sec, "]]"), sec),
    ]
    for raw, secret in cases:
        out = _assert_idempotent(raw)
        assert secret not in out, f"leaked {secret!r} in {out!r} (from {raw!r})"
        assert "[REDACTED]" in out


def test_sanitize_red_smug_variants() -> None:
    sec = _join("smug_", "real_", "9090")
    cases = [
        # red_smug_bare_auth
        (_join("Authorization: [REDACTED] ", "Bearer ", sec), sec),
        (_join("Authorization: [REDACTED] ", sec), sec),
        # red_smug_auth_quote
        (_join('Authorization: "[REDACTED]" "', sec, '"'), sec),
        (_join('msg="Authorization: [REDACTED]" "', sec, '"'), sec),
        # red_smug_dbl_slash
        (_join("https://[REDACTED]//", sec, "@example.com/p"), sec),
        (_join("https://user:pass@//", sec, "@example.com/p"), sec),
        (_join("next=//[REDACTED]//", sec, "@example.com/p"), sec),
        # red_smug_next_at
        (_join("https://[REDACTED]@", sec, "@example.com/p"), sec),
        (_join("next=//[REDACTED]@", sec, "@example.com/p"), sec),
        # red_smug_json_auth
        (_join('{\\"Authorization\\": \\"[REDACTED] ', sec, '\\", \\"ok\\": 1}'), sec),
        (_join('{\\"Authorization\\": \\"[REDACTED]\\" \\"', sec, '\\", \\"ok\\": 1}'), sec),
        # red_smug_dbl_brack
        (_join("token=[[REDACTED]]", sec, "&ok=1"), sec),
        (_join("https://[[REDACTED]]", sec, "@example.com/p"), sec),
        (_join("Bearer [[REDACTED]]", sec), sec),
        # red_smug_at_slash
        (_join("https://[REDACTED]@", "/", sec), ""),
        (_join("https://[REDACTED]/@", "example.com/", sec), ""),
    ]
    for raw, secret in cases:
        out = _assert_idempotent(raw)
        if secret:
            assert secret not in out, f"leaked {secret!r} in {out!r} (from {raw!r})"
        assert "[REDACTED]" in out
    assert _assert_idempotent(_join("https://[REDACTED]/", sec, "@example.com")).count(sec) == 0


def test_sanitize_slk_hook_and_token_prefixes() -> None:
    # slk_hook_st (multi-arg _join)
    hook_secret = _join("T00SYNTH01", "/", "B00SYNTH02", "/", "FAKEHOOKTOKEN999999")
    hook_url = _join("https://", "hooks.", "slack.", "com/", "services/", hook_secret)
    out_hook = _assert_idempotent(hook_url)
    assert "FAKEHOOKTOKEN999999" not in out_hook
    assert "T00SYNTH01" not in out_hook
    assert "[REDACTED]" in out_hook

    # Synthetic tokens built via multi-arg _join
    gh_tok = _join("g", "hp_", "1234567890", "abcdefghij")
    gh_pat = _join("git", "hub_pat_", "1234567890", "abcdefghij")
    aws_key = _join("AK", "IA", "IOSFODNN", "7EXAMPLE")
    aws_sts = _join("AS", "IA", "IOSFODNN", "7EXAMPLE")
    jwt_tok = _join("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTYifQ", ".", "sig12345")
    for tok in (gh_tok, gh_pat, aws_key, aws_sts, jwt_tok):
        out = _assert_idempotent(f"err {tok} end")
        assert tok not in out
        assert "[REDACTED]" in out


def test_sanitize_multiline_and_crlf_header_idempotency() -> None:
    s1 = _join("hdr_", "one_", "1111")
    s2 = _join("hdr_", "fold_", "2222")
    s3 = _join("hdr_", "ck_", "3333")

    multiline_hdr = _join("Authorization: ", "Bearer ", s1, "\n  ", s2, "\nX-Safe: ok\nCookie: c=", s3)
    out_ml = _assert_idempotent(multiline_hdr)
    assert s1 not in out_ml and s2 not in out_ml and s3 not in out_ml
    assert "X-Safe: ok" in out_ml
    assert "\n" not in out_ml

    crlf_hdr = _join("Authorization: ", "Bearer ", s1, "\r\n\t", s2, "\r\nX-Safe: ok\r\nSet-Cookie: c=", s3, "\r\n")
    out_crlf = _assert_idempotent(crlf_hdr)
    assert s1 not in out_crlf and s2 not in out_crlf and s3 not in out_crlf
    assert "X-Safe: ok" in out_crlf
    assert "\r" not in out_crlf and "\n" not in out_crlf


def test_sanitize_preserves_benign_text() -> None:
    assert _assert_idempotent("https://example.com/@alice") == "https://example.com/@alice"
    assert _assert_idempotent("https://example.com:8443/users/@alice") == "https://example.com:8443/users/@alice"
    assert _assert_idempotent("basic auth failed") == "basic auth failed"
    assert _assert_idempotent("https://example.com/?page=2&sort=asc") == "https://example.com/?page=2&sort=asc"
    assert _assert_idempotent("adb connection reset") == "adb connection reset"
    assert _assert_idempotent("mailto:alice@example.com") == "mailto:alice@example.com"
    assert _assert_idempotent("git@github.com:org/repo.git") == "git@github.com:org/repo.git"
    digest_ref = _join("ghcr.io/org/app:v1@", "sha256:", "0123456789abcdef")
    assert _assert_idempotent(digest_ref) == digest_ref
    assert _assert_idempotent("exit code=0") == "exit code=0"
    assert _assert_idempotent("sudo -u root id") == "sudo -u root id"
    assert _assert_idempotent("systemctl --user status") == "systemctl --user status"
    assert _assert_idempotent("https://example.com/?redirect=%2F%2Fexample.com") == (
        "https://example.com/?redirect=%2F%2Fexample.com"
    )
    assert _assert_idempotent("https%3A%2F%2Fexample.com%2F%40alice") == "https%3A%2F%2Fexample.com%2F%40alice"
    assert _assert_idempotent("https://[REDACTED] ok") == "https://[REDACTED] ok"
    assert _assert_idempotent("hf_cache_dir npm_config_prefix xai-api") == "hf_cache_dir npm_config_prefix xai-api"


def test_sanitize_wave2_core_and_extra_leaks() -> None:
    u_val = _join("usr", "_wave2")
    p_val = _join("pw_", "wave2_", "8844")
    sec = _join("sec_", "wave2_", "7733")
    api_val = _join("ak_", "wave2_", "6622")
    code_val = _join("cd_", "wave2_", "5511")

    xai_tok = _join("x", "ai-", "SYNTHETIC", "1234567890")
    glpat_tok = _join("gl", "pat-", "SYNTHETIC", "1234567890")
    ya29_tok = _join("ya", "29.", "a0SYNTHETIC", "_1234.5678")
    hf_tok = _join("h", "f_", "SYNTHETIC", "1234567890ab")
    npm_tok = _join("np", "m_", "SYNTHETIC", "1234567890ab")
    stripe_tok = _join("s", "k_", "live_", "SYNTHETIC", "1234567890")
    discord_tok = _join(
        "M",
        "TAwSYNTH",
        "000111222",
        "333444",
        ".",
        "AbC",
        "dEf",
        ".",
        "Synthetic",
        "HmacValue",
        "0123456789",
    )

    cases = [
        # bare_u_p_host
        (_join(u_val, ":", p_val, "@db.example.com:5432/app"), p_val),
        (_join(u_val, ":", p_val, "@[", "::1", "]:8080"), p_val),
        (_join(u_val, ":", p_val, "@mid@api.example.com"), p_val),
        # enc_uri_pct1 / enc_uri_pct2
        (_join("https%3A%2F%2F", u_val, "%3A", p_val, "%40example.com%2Fp"), p_val),
        (_join("https%253A%252F%252F", u_val, "%253A", p_val, "%2540example.com%252Fp"), p_val),
        (_join("next=%2F%2F", u_val, "%3A", p_val, "%40example.com"), p_val),
        (_join("next=%252F%252F", u_val, "%253A", p_val, "%2540example.com"), p_val),
        (_join("https://", u_val, "%3A", p_val, "%40example.com/p"), p_val),
        # q_code
        (_join("https://example.com/cb?code=", code_val, "&state=ok"), code_val),
        (_join("https://example.com/cb?a=1&code=", code_val), code_val),
        (_join("https://example.com/cb%3Fcode%3D", code_val), code_val),
        # uri_q_otp / uri_q_hmac
        (_join("https://example.com/verify?otp=", code_val, "&ok=1"), code_val),
        (_join("https://example.com/verify?OTP=", code_val), code_val),
        (_join("https://example.com/verify%3Fotp%3D", code_val), code_val),
        (_join("https://example.com/verify;otp=", code_val, "/next"), code_val),
        (_join("https://example.com/hook?hmac=", sec, "&ok=1"), sec),
        (_join("https://example.com/hook?HMAC=", sec), sec),
        (_join("https://example.com/hook%3Fhmac%3D", sec), sec),
        (_join("https://example.com/hook;hmac=", sec, "/next"), sec),
        # yaml_secret / json_apikey / private_token_hdr
        (_join("secret: ", sec), sec),
        (_join("  secret: ", '"', sec, '"'), sec),
        (_join("api_secret: ", sec), sec),
        (_join("db-password: ", p_val), p_val),
        (_join('{"api_secret": "', sec, '", "ok": 1}'), sec),
        (_join('{"api_key": "', api_val, '", "ok": 1}'), api_val),
        (_join('{\\"api_key\\": \\"', api_val, '\\", \\"ok\\": 1}'), api_val),
        (_join("Private-Token: ", sec), sec),
        (_join("X-Private-Token: ", sec), sec),
        # Token prefixes
        (_join("err ", xai_tok, " end"), xai_tok),
        (_join("err ", glpat_tok, ". end"), glpat_tok),
        (_join("err ", ya29_tok, ". end"), ya29_tok),
        (_join("err ", hf_tok, " end"), hf_tok),
        (_join("err ", npm_tok, " end"), npm_tok),
        (_join("err ", stripe_tok, " end"), stripe_tok),
        (_join("err ", discord_tok, " end"), discord_tok),
        # dbl_slash_red_sp
        (_join("https://[REDACTED] ", sec, "@example.com/p"), sec),
        (_join("https://[REDACTED]// ", sec, "@example.com/p"), sec),
        (_join("next=//[REDACTED] ", sec, "@example.com/p"), sec),
        (_join("next=//[REDACTED]// ", sec, "@example.com/p"), sec),
        (_join("https://[REDACTED]// ", sec), sec),
        # cli_token_flag / cli_api_key_flag / cli_password_flag / cli_u_pw
        (_join("cli ", "--tok", "en ", sec, " --ok"), sec),
        (_join("cli ", "--access-", "token ", '"', sec, '"'), sec),
        (_join("cli ", "--api-", "key ", api_val, " --ok"), api_val),
        (_join("cli ", "--api_", "key ", api_val), api_val),
        (_join("cli ", "--pass", "word ", p_val, " --ok"), p_val),
        (_join("cli ", "--client-", "secret ", sec), sec),
        (_join(_join("cu", "rl"), " ", _join("-", "u"), " ", u_val, ":", p_val, " https://example.com"), p_val),
        (_join(_join("cu", "rl"), " ", _join("--", "us", "er"), " ", u_val, ":", p_val, " https://example.com"), p_val),
        (_join(_join("cu", "rl"), " ", _join("--", "us", "er="), u_val, ":", p_val, " https://example.com"), p_val),
        (_join(_join("cu", "rl"), " ", _join("-", "u="), u_val, ":", p_val, " https://example.com"), p_val),
        (_join(_join("cu", "rl"), " ", _join("-", "u"), ' "', u_val, ":", p_val, '" https://example.com'), p_val),
        (_join(_join("cu", "rl"), " ", _join("-", "U"), " ", u_val, ":", p_val, " https://example.com"), p_val),
    ]
    for raw, needle in cases:
        out = _assert_idempotent(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert "[REDACTED]" in out

    # Preserve sentence period after ya29./glpat-
    assert _assert_idempotent(_join("tok ", ya29_tok, ".")) == "tok [REDACTED]."
    assert _assert_idempotent(_join("tok ", glpat_tok, ".")) == "tok [REDACTED]."
    # Preserve quoted values cleanly on CLI flags
    assert _assert_idempotent(_join('cli --token "', sec, '"')) == 'cli --token "[REDACTED]"'
    # Preserve uppercase [REDACTED] on pre-redacted URIs
    assert _assert_idempotent("https://[REDACTED]@example.com/p") == "https://[REDACTED]@example.com/p"


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("https_bare_at_50k", _join("https://", "a" * 50000, "@")),
        ("https_bare_at_100k", _join("https://", "a" * 100000, "@")),
        ("enc_https_bare_at_50k", _join("https%3A%2F%2F", "a" * 50000, "%40")),
        ("enc_https_bare_at_100k", _join("https%3A%2F%2F", "a" * 100000, "%40")),
        ("enc2_https_bare_at_50k", _join("https%253A%252F%252F", "a" * 50000, "%2540")),
        ("enc2_https_bare_at_100k", _join("https%253A%252F%252F", "a" * 100000, "%2540")),
        ("https_ats_up_2k_tail", _join("https://", "u:p@" * 2000)),
        ("https_ats_up_4k", _join("http", "s://", "u", ":", "p", "@") * 4000),
        ("https_ats_up_8k", _join("http", "s://", "u", ":", "p", "@") * 8000),
        ("http_ats_up_4k", _join("http", "://", "u", ":", "p", "@") * 4000),
        ("http_ats_up_8k", _join("http", "://", "u", ":", "p", "@") * 8000),
        ("https_ats_sp_4k", _join("http", "s://", "[REDACTED] ", "u", ":", "p", "@") * 2000),
        ("paren_dbl_slash_4k", _join("(", "//", "a/b", "@") * 4000),
        ("auth_red_2700", _join("Authorization: ", "[REDACTED] " * 2700, "tail")),
        ("token_eq_x5000", "token=" * 5000),
        ("50k_pem_hdr", _join("-----", "BEG", "IN ", "A" * 50000)),
        ("50k_query", _join("https://example.com/?", "a=b&" * 12500)),
        ("100k_query", _join("https://example.com/?", "a=b&" * 25000)),
        ("50k_eq", "a=b&" * 12500),
        ("100k_eq", "a=b&" * 25000),
        ("50k_auth_nl", "Authorization: a\n" * 3000),
        ("50k_cookie", _join("Cookie: ", "a=b; " * 10000)),
        ("50k_bare_ats", "a@" * 25000),
        ("50k_dash_u", "-u " * 16667),
        ("50k_discord_miss", _join("M" * 50000, ".abc.def")),
        ("50k_cli_dashes", "--" * 25000),
        ("100k_brackets_and_schemes", _join("https://example.com/?", "[" * 50000, "]" * 50000)),
    ],
)
def test_sanitize_linear_time_budget(name: str, payload: str) -> None:
    start = time.monotonic()
    out = mod.sanitize_diagnostic(payload)
    elapsed = time.monotonic() - start
    assert elapsed < 0.08, f"{name} took {elapsed:.4f}s (limit 0.08s)"
    assert isinstance(out, str)
    # Also confirm idempotency on second pass within budget
    start2 = time.monotonic()
    out2 = mod.sanitize_diagnostic(out)
    elapsed2 = time.monotonic() - start2
    assert elapsed2 < 0.08, f"{name} pass 2 took {elapsed2:.4f}s (limit 0.08s)"
    assert out2 == out


def test_sanitize_https_ats_up_scales_linearly() -> None:
    unit = _join("http", "s://", "u", ":", "p", "@")
    p4k = unit * 4000
    p8k = unit * 8000
    t4_samples: list[float] = []
    t8_samples: list[float] = []
    for _ in range(3):
        s4 = time.monotonic()
        mod.sanitize_diagnostic(p4k)
        t4_samples.append(time.monotonic() - s4)
        s8 = time.monotonic()
        mod.sanitize_diagnostic(p8k)
        t8_samples.append(time.monotonic() - s8)
    t4 = min(t4_samples)
    t8 = min(t8_samples)
    assert t4 < 0.06, f"https_ats_up_4k took {t4:.4f}s"
    assert t8 < 0.08, f"https_ats_up_8k took {t8:.4f}s"
    assert t8 < t4 * 2.8, f"non-linear scaling: 4k={t4:.4f}s 8k={t8:.4f}s ratio={t8 / max(t4, 1e-6):.2f}x"
