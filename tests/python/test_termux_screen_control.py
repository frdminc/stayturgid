"""Unit and security tests for device/termux/py/stayturgid_screen_control.py."""

from __future__ import annotations

import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))
import stayturgid_screen_control as sc
import stayturgid_shell as sh


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _b_word() -> str:
    return "Bear" + "er"


def _basic_word() -> str:
    return "Bas" + "ic"


def _digest_word() -> str:
    return "Dig" + "est"


def _hdr_auth() -> str:
    return "Author" + "ization"


def _hdr_proxy() -> str:
    return "Proxy-" + _hdr_auth()


def _tok_val() -> str:
    return "syn" + "th_" + "9876" + "5432"


def _pw_val() -> str:
    return "p" + "w_" + "val" + "ue"


def _pem_block(label: str, *, include_end: bool = True, body: str = "QUFBQUFBQUFB") -> str:
    head = "-----" + "BEG" + "IN " + label + "-----"
    if not include_end:
        return head + "\n" + body
    tail = "-----" + "EN" + "D " + label + "-----"
    return head + "\n" + body + "\n" + tail


def _make_exec_script(path: Path, body: str) -> Path:
    path.write_text("#!" + sys.executable + "\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP)
    return path


def _reset_presence_globals(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sc, "PRESENCE_PY", sc._DEFAULT_PRESENCE_PY)
    monkeypatch.setattr(sc, "PRESENCE_SH", sc._DEFAULT_PRESENCE_SH)


def test_presence_cmd_home_missing_falls_back_to_sh_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_presence_globals(monkeypatch)
    bin_dir = tmp_path / ".stayturgid" / "bin"
    bin_dir.mkdir(parents=True)
    py_script = bin_dir / "stayturgid_agent_presence.py"
    py_script.write_text("print('ok')\n", encoding="utf-8")
    monkeypatch.setattr(sh, "HOME", str(tmp_path))
    monkeypatch.delenv("HOME", raising=False)
    assert sc._presence_cmd() == ["python3", str(py_script)]


def test_presence_cmd_home_missing_invalid_sh_home_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_presence_globals(monkeypatch)
    monkeypatch.setattr(sh, "HOME", "relative/home")
    monkeypatch.delenv("HOME", raising=False)
    assert sc._presence_cmd() is None


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "   ",
        "relative/dir",
        "~",
        "~/stayturgid",
        "~other",
        "/a/../b",
        "/..",
        "/a\x00b",
        "/a\nb",
        "/a\rb",
        "/a\tb",
        "/a\x1b[31mb",
        "/a\x7fb",
        "/a\x85b",
        "//double-slash",
        " /leading",
        "/trailing ",
        None,
        123,
        b"/bytes",
    ],
)
def test_presence_cmd_present_invalid_home_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_home: Any
) -> None:
    # Even when PRESENCE_PY points to a real file, invalid HOME in env fails closed.
    real_py = tmp_path / "presence.py"
    real_py.write_text("print('ok')\n", encoding="utf-8")
    monkeypatch.setattr(sc, "PRESENCE_PY", str(real_py))
    monkeypatch.setattr(sh, "HOME", str(tmp_path))
    env: Any = {"HOME": bad_home}
    assert sc._presence_cmd(env=env) is None
    if type(bad_home) is str and "\x00" not in bad_home:
        monkeypatch.setenv("HOME", bad_home)
        assert sc._presence_cmd() is None


def test_presence_cmd_double_dot_in_segment_name_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_presence_globals(monkeypatch)
    home = tmp_path / "dir..name"
    bin_dir = home / ".stayturgid" / "bin"
    bin_dir.mkdir(parents=True)
    sh_script = bin_dir / "agent-presence.sh"
    sh_script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    # Not executable yet -> must fail closed.
    assert sc._presence_cmd(env={"HOME": str(home)}) is None
    sh_script.chmod(sh_script.stat().st_mode | stat.S_IXUSR)
    assert sc._presence_cmd(env={"HOME": str(home)}) == [str(sh_script)]


@pytest.mark.parametrize(
    "args",
    [
        ["input", "tap", "1", "2"],
        ("input", "swipe", "1", "2", "3", "4"),
        ["input", "draganddrop", "1", "2", "3", "4"],
        ["input", "text", "hello"],
        ["input", "keyevent", "KEYCODE_HOME"],
        ["input", "roll", "1", "2"],
        ["input", "motionevent", "DOWN", "1", "2"],
        ["input", "press"],
        ["input"],
        ["/system/bin/input", "tap", "1", "2"],
        ["input tap 1 2"],
        ["input", "-d", "0", "tap", "1", "2"],
    ],
)
def test_is_input_command_positive(args: Any) -> None:
    assert sc.is_input_command(args) is True


@pytest.mark.parametrize(
    "args",
    [
        [],
        (),
        "input tap 1 2",
        b"input tap 1 2",
        None,
        [123],
        [_StrSub("input"), "tap", "1", "2"],
        ["uiautomator", "dump", "/sdcard/x.xml"],
        ["echo", "input", "tap"],
        ["input", "help"],
    ],
)
def test_is_input_command_negative(args: Any) -> None:
    assert sc.is_input_command(args) is False


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        -1,
        0.0,
        -0.0,
        -0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        10**6,
        "10",
        None,
        _IntSub(5),
        _FloatSub(5.0),
    ],
)
def test_timeout_validation_rejects_bad_values(bad_timeout: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sh, "shell", lambda *a, **k: (0, "ok"))
    with pytest.raises(ValueError):
        sc.guarded_shell(False, "id", timeout=bad_timeout)
    if bad_timeout is not None:
        with pytest.raises(ValueError):
            sc.local_presence("status", "s24", "Auto", timeout=bad_timeout)


def test_guarded_shell_validation_and_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, ...]] = []

    def fake_shell(*a: Any, **k: Any) -> tuple[int, str]:
        calls.append((a, k))
        return 0, "ok"

    monkeypatch.setattr(sh, "shell", fake_shell)
    monkeypatch.setattr(sc, "inversion_enabled", lambda _s=None: False)

    bad_active: Any = 1
    with pytest.raises(ValueError):
        sc.guarded_shell(bad_active, "id")

    for bad_args in (
        (),
        ("",),
        (_StrSub("id"),),
        ("-evil",),
        ("echo", "a;id"),
        ("echo", "a|cat"),
        ("echo", "a&b"),
        ("echo", "$(id)"),
        ("echo", "`id`"),
        ("echo", "a b"),
        ("echo", "a\nb"),
        ("echo", "a\x00b"),
        ("echo", "a\x7fb"),
        ("echo", "a" * 4097),
        tuple("a" for _ in range(65)),
    ):
        with pytest.raises(ValueError):
            sc.guarded_shell(False, *bad_args)

    assert calls == []

    with pytest.raises(sc.ScreenControlError, match="inversion is off"):
        sc.guarded_shell(True, "input", "tap", "1", "2")
    assert calls == []

    monkeypatch.setattr(sc, "inversion_enabled", lambda _s=None: True)
    assert sc.guarded_shell(True, "input", "tap", "1", "2", timeout=15) == (0, "ok")
    assert sc.guarded_shell(False, "am", "start", "--activity-single-top", "-n", "com.example.app/.Main") == (0, "ok")
    assert len(calls) == 2


def test_inversion_and_portrait_lock_exact_types(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake_shell(*args: str, **_kw: Any) -> tuple[Any, str]:
        calls.append(args)
        if args[:3] == ("settings", "get", "secure"):
            return 0, "1\n"
        return 0, ""

    monkeypatch.setattr(sh, "shell", fake_shell)
    bad_inv_values: tuple[Any, ...] = (1, 0, "0", "1", None, [])
    for bad in bad_inv_values:
        assert sc.set_inversion(None, bad) is False
    assert calls == []
    assert sc.set_inversion(None, True) is True

    # rc=False must not equal rc=0.
    monkeypatch.setattr(sh, "shell", lambda *a, **k: (False, "1"))
    assert sc.inversion_enabled() is False
    assert sc.apply_portrait_lock() is False

    monkeypatch.setattr(sc, "PORTRAIT_USER_ROTATION", True)
    assert sc.apply_portrait_lock() is False
    monkeypatch.setattr(sc, "PORTRAIT_USER_ROTATION", 4)
    assert sc.apply_portrait_lock() is False
    monkeypatch.setattr(sc, "PORTRAIT_USER_ROTATION", 0)

    wm_calls: list[tuple[str, ...]] = []

    def fake_portrait(*args: str, **_kw: Any) -> tuple[int, str]:
        wm_calls.append(args)
        return 0, ""

    monkeypatch.setattr(sh, "shell", fake_portrait)
    assert sc.apply_portrait_lock() is True
    assert len(wm_calls) == 3  # 2 settings put + first successful wm lock


def test_ime_helpers_reject_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake_ime_shell(*a: str, **_k: Any) -> tuple[int, str]:
        calls.append(a)
        return 0, "com.example.ime/.Latin\n"

    monkeypatch.setattr(sh, "shell", fake_ime_shell)

    assert sc.get_default_ime() == "com.example.ime/.Latin"
    calls.clear()

    bad_imes = (
        None,
        "",
        "null",
        123,
        _StrSub("com.example.ime/.Latin"),
        "-com.example.ime/.Latin",
        "com.example.ime/.Latin;id",
        "com.example.ime/.Latin$(id)",
        "com.example.ime/.Latin$Inner",
        "com.example.ime/.Latin id",
        "com.example.ime/.Latin\nid",
        "com.example.ime/.Latin\x00x",
        "com.example.ime/..Evil",
        "com.example.ime/.Bad.",
        "singlepkg/.Latin",
        "com.example.ime/",
        "com.example.ime/." + "a" * 300,
    )
    for bad in bad_imes:
        assert sc.set_default_ime(None, bad) is False
        if bad is not None and bad != "":
            assert sc.restore_default_ime(None, bad) is False
    assert calls == []

    # Poisoned get_default_ime output fails closed.
    monkeypatch.setattr(sh, "shell", lambda *a, **k: (0, "com.evil/.Ime;id\n"))
    assert sc.get_default_ime() is None
    monkeypatch.setattr(sh, "shell", lambda *a, **k: (False, "com.example.ime/.Latin\n"))
    assert sc.get_default_ime() is None

    assert sc.restore_default_ime(None, None) is True
    assert sc.restore_default_ime(None, "") is True

    cur_ime = {"val": sc.ADB_KEYBOARD}
    monkeypatch.setattr(sc, "get_default_ime", lambda _s=None: cur_ime["val"])

    def fake_set_ime(_s: Any, ime: str) -> bool:
        calls.append(("set", ime))
        return True

    monkeypatch.setattr(sc, "set_default_ime", fake_set_ime)
    assert sc.restore_default_ime(None, "com.example.ime/.Latin") is True
    assert calls == [("set", "com.example.ime/.Latin")]

    calls.clear()
    cur_ime["val"] = "com.other.ime/.Keyboard"
    assert sc.restore_default_ime(None, "com.example.ime/.Latin") is True
    assert calls == []


def test_parse_foreground_component_valid_and_rejected() -> None:
    sample = (
        "  mCurrentFocus=Window{abc u0 NotificationShade}\r\n"
        "  mFocusedApp=ActivityRecord{203 u0 com.example.app/.Main$Inner t1}\r\n"
    )
    assert sc.parse_foreground_component(sample) == "com.example.app/.Main$Inner"
    assert sc.parse_foreground_component("mResumedActivity: ActivityRecord{1 u0 com.example.app/.Home}") == (
        "com.example.app/.Home"
    )
    assert sc.parse_foreground_component("topResumedActivity=http://x/y com.example.app/.Top") == (
        "com.example.app/.Top"
    )
    for bad in (
        None,
        123,
        "",
        "mCurrentFocus=null",
        "mCurrentFocus=Window{u0 com.example.app/.Main;id}",
        "mCurrentFocus=Window{u0 com.example.app/.Main$(id)}",
        "mCurrentFocus=Window{u0 -com.example.app/.Main}",
        "mCurrentFocus=Window{u0 com.example.app/..Evil}",
        "mCurrentFocus=Window{u0 com.example.app/.Bad.}",
        "mCurrentFocus=Window{u0 singlepkg/.Main}",
        "mCurrentFocus=" + "x" * 70_000 + " com.example.app/.Main",
    ):
        assert sc.parse_foreground_component(bad) is None


def test_restore_foreground_guards() -> None:
    calls: list[tuple[str, ...]] = []

    def fake_shell(*args: str, **_kw: Any) -> tuple[Any, str]:
        calls.append(args)
        return 0, ""

    with pytest.raises(ValueError):
        sc.restore_foreground(None, None, shell_fn="not-callable")

    for bad in (
        123,
        _StrSub("com.example.app/.Main"),
        "-n",
        "com.example.app;id",
        "com.example.app/.Main;id",
        "com.example.app/.Main$(id)",
        "com.example.app/.Main$Inner",
        "com.example.app/.Main\nid",
        "com.example.app/.Main\x00x",
        "com.example.app/.Main extra",
        "com.example.app/..Evil",
    ):
        assert sc.restore_foreground(None, bad, shell_fn=fake_shell) is False
    assert calls == []

    assert sc.restore_foreground(None, None, shell_fn=fake_shell) is True
    assert sc.restore_foreground(None, "", shell_fn=fake_shell) is True
    assert sc.restore_foreground(None, "NotificationShade", shell_fn=fake_shell) is True
    assert sc.restore_foreground(None, "com.google.android.apps.nexuslauncher/.Launcher", shell_fn=fake_shell) is True
    assert all(c[:3] == ("input", "keyevent", "KEYCODE_HOME") for c in calls)

    calls.clear()
    assert sc.restore_foreground(None, "com.example.app/.MainActivity", shell_fn=fake_shell) is True
    assert calls[0][0:2] == ("am", "start")
    assert calls[0][-1] == "com.example.app/.MainActivity"

    # rc=False must not be treated as success.
    assert sc.restore_foreground(None, "com.example.app/.MainActivity", shell_fn=lambda *a, **k: (False, "")) is False


def test_local_presence_validation_and_bounded_subprocess(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    _reset_presence_globals(monkeypatch)
    bin_dir = tmp_path / ".stayturgid" / "bin"
    bin_dir.mkdir(parents=True)

    # Validation fails closed before looking up/running script.
    assert sc.local_presence("bad-action", "this phone", "Auto")[0] == 2
    assert sc.local_presence("-on", "this phone", "Auto")[0] == 2
    assert sc.local_presence("on\n", "this phone", "Auto")[0] == 2
    assert sc.local_presence("on", "-s24", "Auto")[0] == 2
    assert sc.local_presence("on", "s24;id", "Auto")[0] == 2
    assert sc.local_presence("on", "s24  two", "Auto")[0] == 2
    assert sc.local_presence("on", "s24\tid", "Auto")[0] == 2
    assert sc.local_presence("on", " leading", "Auto")[0] == 2
    assert sc.local_presence("on", "s24", "bad agent")[0] == 2
    assert sc.local_presence("on", "s24", "-Auto")[0] == 2
    assert sc.local_presence("on", "s24", "Auto$(id)")[0] == 2
    assert sc.local_presence("on", _StrSub("s24"), "Auto")[0] == 2
    assert sc.local_presence("on", "s24", _StrSub("Auto"))[0] == 2

    # Missing script -> 127.
    assert sc.local_presence("status", "this phone", "Auto")[0] == 127

    # Normal script verifies DEVNULL stdin, invalid UTF-8 replacement, and output sanitization.
    script = _make_exec_script(
        bin_dir / "agent-presence.sh",
        (
            "import sys\n"
            "data = sys.stdin.read()\n"
            "assert data == ''\n"
            "auth_hdr = 'Author' + 'ization: ' + 'Bear' + 'er ' + 'xyz123456'\n"
            "sys.stdout.buffer.write(b'ok \\xff\\xfe \\x1b[31m\\x1b/def ' + auth_hdr.encode() + b'\\n')\n"
            "sys.stderr.write(' '.join(sys.argv[1:]) + '\\n')\n"
        ),
    )
    assert script.is_file()
    rc, out = sc.local_presence("status", "this phone", "Auto", timeout=5)
    assert rc == 0
    assert "\ufffd" in out
    assert "/def" in out
    assert "\x1b" not in out
    assert "xyz123456" not in out
    assert "[REDACTED]" in out
    assert "status this phone Auto" in out

    # Large output above 64 KiB cap completes with rc=0 and bounded output.
    _make_exec_script(
        bin_dir / "agent-presence.sh",
        "import sys\nsys.stdout.write('A' * 150_000)\n",
    )
    rc, out = sc.local_presence("status", "s24", "Auto", timeout=5)
    assert rc == 0
    assert len(out) <= 64 * 1024

    # Runaway flood exceeding drain cap is killed and reaped.
    _make_exec_script(
        bin_dir / "agent-presence.sh",
        "import sys\nchunk = 'B' * 32768\nwhile True:\n    sys.stdout.write(chunk)\n    sys.stdout.flush()\n",
    )
    rc, out = sc.local_presence("status", "s24", "Auto", timeout=5)
    assert rc == 127
    assert "exceeded limit" in out

    # Timeout kills and reaps cleanly with rc=124.
    _make_exec_script(
        bin_dir / "agent-presence.sh",
        "import time\ntime.sleep(10)\n",
    )
    t0 = time.monotonic()
    rc, out = sc.local_presence("status", "s24", "Auto", timeout=0.3)
    elapsed = time.monotonic() - t0
    assert rc == 124
    assert "timed out" in out
    assert elapsed < 3.0


def test_session_init_enter_exit_rollback_and_cleanup(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("STAYTURGID_SKIP_PRESENCE", raising=False)
    monkeypatch.delenv("STAYTURGID_AGENT", raising=False)
    monkeypatch.setattr(sh, "device_label", lambda: "this phone")

    with pytest.raises(ValueError):
        sc.ScreenControlSession(label="")
    with pytest.raises(ValueError):
        sc.ScreenControlSession(label="s24;id")
    with pytest.raises(ValueError):
        sc.ScreenControlSession(agent="bad agent")
    bad_bool_int: Any = 1
    bad_bool_str: Any = "yes"
    with pytest.raises(ValueError):
        sc.ScreenControlSession(skip_request=bad_bool_int)
    with pytest.raises(ValueError):
        sc.ScreenControlSession(restore_screen=bad_bool_str)

    events: list[tuple[Any, ...]] = []
    monkeypatch.setattr(sh, "privileged_shell_expected", lambda: True)
    monkeypatch.setattr(sh, "privileged_shell_ok", lambda: True)
    monkeypatch.setattr(sc, "lock_portrait_orientation", lambda _s=None: None)
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s=None: "com.example.ime/.Latin")

    def fake_set_inv(_s: Any, en: bool) -> bool:
        events.append(("inv", en))
        return True

    def fake_restore_ime(_s: Any, ime: str | None) -> bool:
        events.append(("ime", ime))
        return True

    def fake_presence(action: str, label: str, agent: str, timeout: float | None = None) -> tuple[int, str]:
        events.append(("pres", action))
        return 0, "ok"

    monkeypatch.setattr(sc, "set_inversion", fake_set_inv)
    monkeypatch.setattr(sc, "restore_default_ime", fake_restore_ime)
    monkeypatch.setattr(sc, "local_presence", fake_presence)

    # Partial failure in _start_keepalive rolls back presence on + inversion + IME.
    sess = sc.ScreenControlSession()
    assert sess.label == "this phone"
    assert sess.agent == "Auto"
    monkeypatch.setattr(
        sc.ScreenControlSession,
        "_start_keepalive",
        lambda self: (_ for _ in ()).throw(RuntimeError("thread boom")),
    )
    with pytest.raises(RuntimeError, match="thread boom"):
        sess.__enter__()
    assert sess.active is False
    assert ("pres", "on") in events
    assert ("pres", "off") in events
    assert ("inv", True) in events
    assert ("inv", False) in events
    assert ("ime", "com.example.ime/.Latin") in events

    # Normal enter + exit cleans up every resource even if off/inversion/stop raise.
    events.clear()
    monkeypatch.setattr(sc.ScreenControlSession, "_start_keepalive", lambda self: None)
    sess2 = sc.ScreenControlSession(label="Pixel 7a", agent="Auto", skip_request=True)
    with sess2:
        assert sess2.active is True
        with pytest.raises(sc.ScreenControlError, match="already active"):
            sess2.__enter__()
        bad_coord: Any = True
        with pytest.raises(ValueError):
            sess2.tap(bad_coord, 10)
        with pytest.raises(ValueError):
            sess2.tap(-1, 10)
        with pytest.raises(ValueError):
            sess2.tap(10, 200_000)
        bad_sec: Any = True
        with pytest.raises(ValueError):
            sess2.sleep(bad_sec)
        with pytest.raises(ValueError):
            sess2.sleep(-0.1)
        with pytest.raises(ValueError):
            sess2.sleep(float("nan"))
        with pytest.raises(ValueError):
            sess2.sleep(10**400)
        sess2.sleep(0)

        secret_msg = _hdr_auth() + ": " + _b_word() + " " + _tok_val()

        def boom_presence(action: str, *_a: Any, **_k: Any) -> tuple[int, str]:
            events.append(("pres", action))
            raise RuntimeError(secret_msg)

        def boom_inv(_s: Any, en: bool) -> bool:
            events.append(("inv", en))
            raise RuntimeError(secret_msg)

        def boom_stop(self: Any) -> None:
            raise RuntimeError(secret_msg)

        monkeypatch.setattr(sc, "local_presence", boom_presence)
        monkeypatch.setattr(sc, "set_inversion", boom_inv)
        monkeypatch.setattr(sc.ScreenControlSession, "_stop_keepalive_thread", boom_stop)

    assert getattr(sess2, "active") is False
    assert ("pres", "off") in events
    assert ("inv", False) in events
    assert ("ime", "com.example.ime/.Latin") in events
    err_out = capsys.readouterr().err
    assert _tok_val() not in err_out
    assert "[REDACTED]" in err_out


def test_session_keepalive_stops_cleanly_under_thread_race(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sc, "HOLD_KEEPALIVE_SEC", 0.02)
    monkeypatch.setattr(sh, "privileged_shell_expected", lambda: True)
    monkeypatch.setattr(sh, "privileged_shell_ok", lambda: True)
    monkeypatch.setattr(sc, "lock_portrait_orientation", lambda _s=None: None)
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s=None: None)
    monkeypatch.setattr(sc, "apply_portrait_lock", lambda _s=None: True)
    monkeypatch.setattr(sc, "inversion_enabled", lambda _s=None: True)
    monkeypatch.setattr(sc, "local_presence", lambda *a, **k: (0, "ok"))
    inv_state = {"val": False}
    lock = threading.Lock()

    def set_inv(_s: Any, en: bool) -> bool:
        with lock:
            inv_state["val"] = en
        return True

    monkeypatch.setattr(sc, "set_inversion", set_inv)
    sess = sc.ScreenControlSession(label="s24", agent="Auto", skip_request=True)
    with sess:
        time.sleep(0.06)
    assert sess.active is False
    assert inv_state["val"] is False
    assert sess._keepalive_thread is None


def test_sanitizer_ansi_and_controls() -> None:
    assert sc._sanitize_text("\x1b/def") == "/def"
    assert sc._sanitize_text("pre\x1b(Bmid\x1b #8\x1b.Apost") == "premidpost"
    assert sc._sanitize_text("\x1b[31;1mred\x1b[0m") == "red"
    assert sc._sanitize_text("\x1b[31\x1b[32mok") == "ok"
    assert sc._sanitize_text("\x1b[31") == ""
    assert sc._sanitize_text("\x1b[31\u00e9ok") == "\u00e9ok"
    assert sc._sanitize_text("\x1b[31\x00ok") == "ok"
    assert sc._sanitize_text("\x9b31mred\x9b0m") == "red"
    assert sc._sanitize_text("\x9b31\x9b32mok") == "ok"
    assert sc._sanitize_text("\x1b]0;line1\nline2\x07ok") == "ok"
    assert sc._sanitize_text("\x1b]0;line1\nline2\x1b\\ok") == "ok"
    assert sc._sanitize_text("\x1b]0;line1\nline2\x9cok") == "ok"
    assert sc._sanitize_text("\x1bPline1\n\x07line2\x1b\\ok") == "ok"
    assert sc._sanitize_text("\x1bXline1\nline2\x9cok") == "ok"
    assert sc._sanitize_text("\x1b^line1\nline2\x1b\\ok") == "ok"
    assert sc._sanitize_text("\x1b_line1\nline2\x1b\\ok") == "ok"
    assert sc._sanitize_text("\x9d0;line1\nline2\x07ok") == "ok"
    assert sc._sanitize_text("\x90dcs\nbody\x9cok") == "ok"
    assert sc._sanitize_text("\x98sos\nbody\x1b\\ok") == "ok"
    assert sc._sanitize_text("\x9epm\nbody\x9cok") == "ok"
    assert sc._sanitize_text("\x9fapc\nbody\x1b\\ok") == "ok"
    assert sc._sanitize_text("a\x00\x01\x07\x08\x0b\x0c\x0e\x1f\x7f\x80\x85b") == "ab"
    assert sc._sanitize_text("line1\r\nline2\rline3\tline4") == "line1 line2 line3 line4"


def test_sanitizer_urls_headers_pem_and_preserves_clean() -> None:
    user = "al" + "ice"
    pw = _pw_val()
    tok = _tok_val()

    # Clean URLs, handles, emails, and issue refs must be preserved verbatim.
    clean_samples = [
        "https://example.com/docs/page",
        "https://example.com:8443/v1/status",
        "http://[::1]:8080/ok",
        "https://example.com/@djbclark",
        "Contact @djbclark or user@example.com about PR #360",
        "frdminc/stayturgid#360",
        "authorization failed (user declined)",
        "X-" + _hdr_auth() + ": ok",
    ]
    for sample in clean_samples:
        assert sc._sanitize_text(sample, max_len=None) == sample

    # URL userinfo (including '@' in password, %40, uppercase scheme, nested URL, protocol-relative).
    u_basic = "ht" + "tps://" + user + ":" + pw + "@example.com/api"
    assert sc._sanitize_text(u_basic) == "ht" + "tps://[REDACTED]@example.com/api"
    u_at = "ht" + "tps://" + user + ":p@ss@example.org/api"
    assert sc._sanitize_text(u_at) == "ht" + "tps://[REDACTED]@example.org/api"
    u_pct_at = "HT" + "TPS://" + user + ":p%40ss@example.net/api"
    assert sc._sanitize_text(u_pct_at) == "HT" + "TPS://[REDACTED]@example.net/api"
    u_nested = "ht" + "tps://example.com/redir/ht" + "tps://" + user + ":" + pw + "@example.org/ok"
    assert sc._sanitize_text(u_nested) == "ht" + "tps://example.com/redir/ht" + "tps://[REDACTED]@example.org/ok"
    u_proto_rel = "//" + user + ":" + pw + "@example.com/ok"
    assert sc._sanitize_text(u_proto_rel) == "//[REDACTED]@example.com/ok"

    # Matrix params, query + pct, double-pct, bare fragment, encoded delimiters.
    assert sc._sanitize_text("https://example.com/api;jsessionid=" + tok + "/next") == (
        "https://example.com/api;[REDACTED]/next"
    )
    assert sc._sanitize_text("https://example.com/api%3bjsessionid=" + tok + "/next") == (
        "https://example.com/api;[REDACTED]/next"
    )
    assert sc._sanitize_text("https://example.com/api?api%5Fkey=" + tok) == "https://example.com/api?[REDACTED]"
    assert sc._sanitize_text("https://example.com/api%253ftoken=" + tok) == "https://example.com/api?[REDACTED]"
    assert sc._sanitize_text("https://example.com/cb#" + "id_" + "token=" + tok) == (
        "https://example.com/cb#[REDACTED]"
    )
    assert sc._sanitize_text("https://example.com/cb#" + tok) == "https://example.com/cb#[REDACTED]"
    assert sc._sanitize_text("https://example.com/cb%23" + tok) == "https://example.com/cb#[REDACTED]"

    # Bare #, ?, ; secrets (including double-encoded).
    bare_id = "#" + "id_" + "token=" + tok
    assert sc._sanitize_text("cb" + bare_id) == "cb#[REDACTED]"
    assert sc._sanitize_text("?%2574oken=" + tok) == "?[REDACTED]"
    assert sc._sanitize_text("/api%253ftoken=" + tok) == "/api?[REDACTED]"
    assert sc._sanitize_text("/api;jsessionid=" + tok + "/ok") == "/api;[REDACTED]/ok"
    assert sc._sanitize_text("/cb#" + "a" * 24) == "/cb#[REDACTED]"

    # Authorization / Proxy-Authorization: single, two, quoted, Digest, custom, obs-fold, ANSI-split.
    auth_cases = [
        (_hdr_auth() + ": " + tok, _hdr_auth() + ": [REDACTED]"),
        (_hdr_proxy() + ": " + _basic_word() + " " + tok, _hdr_proxy() + ": [REDACTED]"),
        (_hdr_auth() + ": " + _b_word() + " " + tok, _hdr_auth() + ": [REDACTED]"),
        (_hdr_auth() + ': "' + _b_word() + " " + tok + '"', _hdr_auth() + ': "[REDACTED]"'),
        (
            '{"' + _hdr_auth() + '": "' + _b_word() + " " + tok + '", "Host": "example.com"}',
            '{"' + _hdr_auth() + '": "[REDACTED]", "Host": "example.com"}',
        ),
        (
            _hdr_auth() + ": " + _digest_word() + ' username="u", realm="example.com", response="' + tok + '"',
            _hdr_auth() + ": [REDACTED]",
        ),
        (
            "-H '"
            + _hdr_auth()
            + ": "
            + _digest_word()
            + ' username="u", response="'
            + tok
            + "\"' https://example.com",
            "-H '" + _hdr_auth() + ": [REDACTED]' https://example.com",
        ),
        (
            _hdr_auth() + ": CustomScheme k1=v1 k2=" + tok,
            _hdr_auth() + ": [REDACTED]",
        ),
        (
            _hdr_auth() + ": " + _digest_word() + "\n  username=u, response=" + tok + "\nok",
            _hdr_auth() + ": [REDACTED] ok",
        ),
        (
            "Auth\x1b[0morization: " + _b_word() + " " + tok,
            "Authorization: [REDACTED]",
        ),
    ]
    for raw, expected in auth_cases:
        cleaned = sc._sanitize_text(raw, max_len=None)
        assert tok not in cleaned
        assert cleaned == expected
        resanitized = sc._sanitize_text(cleaned, max_len=None)
        assert tok not in resanitized
        if "\n" not in raw:
            assert resanitized == cleaned
        else:
            # Collapsed single-line form remains fail-closed and stabilizes on re-sanitize.
            assert sc._sanitize_text(resanitized, max_len=None) == resanitized

    # Ensure a literal [REDACTED] prefix cannot smuggle a trailing secret.
    assert sc._sanitize_text(_hdr_auth() + ": [REDACTED] " + tok, max_len=None) == _hdr_auth() + ": [REDACTED]"

    # PEM: normal, 128-char label, truncated, lowercase.
    lbl128 = "A" * 128
    for pem in (
        _pem_block("PRI" + "VATE KEY"),
        _pem_block(lbl128),
        _pem_block("EC " + "PRI" + "VATE KEY", include_end=False),
        _pem_block("pri" + "vate key"),
    ):
        cleaned = sc._sanitize_text("err " + pem + " tail", max_len=None)
        assert "QUFBQUFBQUFB" not in cleaned
        assert "[REDACTED_PEM]" in cleaned

    # ScreenControlError applies sanitizer automatically and bounds length.
    err = sc.ScreenControlError("boom " + u_basic + " " + "z" * 1000)
    assert pw not in str(err)
    assert "[REDACTED]" in str(err)
    assert len(str(err)) <= 512


def test_sanitizer_url_boundary_and_slash_authority_regressions() -> None:
    sch = "".join(["ht", "tps://"])
    h_sch = "".join(["ht", "tp://"])
    host = "example.test"
    host2 = "example.org"
    s1 = "".join(["EX", "ID1"])
    s2 = "".join(["EX", "ID2"])
    u1 = "".join(["al", "ice"])
    u2 = "".join(["b", "ob"])

    clean_preserved = [
        "".join([h_sch, "[::1]:8080/@", u1, "/repo"]),
        "".join([h_sch, "intranet:8080/@", u1, "/repo"]),
        "".join(["[::1]:8080/@", u1, "/repo"]),
        "".join(["intranet:8080/@", u1, "/repo"]),
        "".join(["//[::1]:8080/@", u1, "/repo"]),
        "".join(["//intranet:8080/@", u1, "/repo"]),
        "".join(["@", u1, "/repo"]),
        "Unauthorized: bad",
    ]
    for sample in clean_preserved:
        assert sc._sanitize_text(sample, max_len=None) == sample

    # Adjacent ';'/',' + <scheme>:// must split URLs rather than trigger matrix truncation.
    cases = [
        (
            "".join([sch, u1, ":", s1, "@", host, "/p;", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, "[REDACTED]@", host, "/p;", sch, "[REDACTED]@", host2, "/q"]),
            (s1, s2, u1, u2),
        ),
        (
            "".join([sch, host, "/p;", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, "/p;", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        (
            "".join([sch, u1, ":", s1, "@", host, ";", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, "[REDACTED]@", host, ";", sch, "[REDACTED]@", host2, "/q"]),
            (s1, s2, u1, u2),
        ),
        (
            "".join([sch, host, ";", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, ";", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        (
            "".join([sch, host, ":8443;", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, ":8443;", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        (
            "".join([sch, host, ":8443;jsessionid=", s1, ";", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, ":8443;[REDACTED];", sch, "[REDACTED]@", host2, "/q"]),
            (s1, s2, u2),
        ),
        (
            "".join([sch, "[::1]:8080;", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, "[::1]:8080;", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        (
            "".join([sch, u1, ":", s1, "@", host, "/p,", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, "[REDACTED]@", host, "/p,", sch, "[REDACTED]@", host2, "/q"]),
            (s1, s2, u1, u2),
        ),
        (
            "".join([sch, host, ",", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, ",", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        # Semicolon/comma inside passwords stay redacted.
        (
            "".join([sch, u1, ":", s1, ";", s2, "@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, s2, u1),
        ),
        (
            "".join([sch, u1, ":", s1, ",", s2, "@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, s2, u1),
        ),
        (
            "".join([sch, u1, ":", s1, ";", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, "[REDACTED]@", host2, "/q"]),
            (s1, s2, u1, u2),
        ),
        (
            "".join([sch, u1, ":", s1, "/w;", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, "[REDACTED]@", host2, "/q"]),
            (s1, s2, u1, u2),
        ),
        # Percent-encoded ';' before nested scheme:// must not leak nested userinfo.
        (
            "".join([sch, host, "/p%3b", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, "/p%3b", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        (
            "".join([sch, host, "/p%253b", sch, u2, ":", s2, "@", host2, "/q"]),
            "".join([sch, host, "/p%253b", sch, "[REDACTED]@", host2, "/q"]),
            (s2, u2),
        ),
        # Authority scanning past '/' for non-slash '@' (with or without earlier '@' / dot / ':').
        (
            "".join([sch, s1, "/w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1,),
        ),
        (
            "".join([sch, u1, ":", s1, "@s/w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, u1),
        ),
        (
            "".join([sch, u1, ":", s1, "/w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, u1),
        ),
        (
            "".join([sch, "s.example.net/w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            ("s.example.net",),
        ),
        (
            "".join([sch, u1, ":", s1, "@s.example.net/w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, u1, "s.example.net"),
        ),
        (
            "".join([sch, u1, ":", s1, ".example.net/w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, u1),
        ),
        (
            "".join([sch, u1, "/", s1, "@", host]),
            "".join([sch, "[REDACTED]@", host]),
            (s1, u1),
        ),
        (
            "".join([sch, u1, "/", s1, "@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, u1),
        ),
        # usr:/@, usr://@, and invalid host:port /@ or //@ patterns.
        (
            "".join([sch, "usr:/@", host]),
            "".join([sch, "[REDACTED]@", host]),
            ("usr",),
        ),
        (
            "".join([sch, "usr://@", host]),
            "".join([sch, "[REDACTED]@", host]),
            ("usr",),
        ),
        (
            "".join([sch, "usr:", s1, "/@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            ("usr", s1),
        ),
        (
            "".join([sch, "usr:", s1, "//@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            ("usr", s1),
        ),
        (
            "".join([sch, "usr:8080//@", host]),
            "".join([sch, "[REDACTED]@", host]),
            ("usr",),
        ),
        # Backslash variants, trailing /@handle preservation, and nested URLs.
        (
            "".join([sch, u1, ":", s1, "\\w@", host, "/p"]),
            "".join([sch, "[REDACTED]@", host, "/p"]),
            (s1, u1),
        ),
        (
            "".join([sch, "usr:\\@", host]),
            "".join([sch, "[REDACTED]@", host]),
            ("usr",),
        ),
        (
            "".join([sch, u1, ":", s1, "/w@", host, "/@", u2, "/repo"]),
            "".join([sch, "[REDACTED]@", host, "/@", u2, "/repo"]),
            (s1, u1),
        ),
        (
            "".join([sch, u1, ":", s1, "@", host, "/@", u2, "/repo"]),
            "".join([sch, "[REDACTED]@", host, "/@", u2, "/repo"]),
            (s1, u1),
        ),
        (
            "".join([sch, host, "/redir/", sch, u1, ":", s1, "/w@", host2, "/ok"]),
            "".join([sch, host, "/redir/", sch, "[REDACTED]@", host2, "/ok"]),
            (s1, u1),
        ),
        # Protocol-relative variants.
        (
            "".join(["//", u1, ":", s1, "/w@", host, "/p"]),
            "".join(["//[REDACTED]@", host, "/p"]),
            (s1, u1),
        ),
        (
            "".join(["//usr:/@", host]),
            "".join(["//[REDACTED]@", host]),
            ("usr",),
        ),
        (
            "".join(["//usr://@", host]),
            "".join(["//[REDACTED]@", host]),
            ("usr",),
        ),
        (
            "".join(["//", u1, "/", s1, "@", host]),
            "".join(["//[REDACTED]@", host]),
            (s1, u1),
        ),
    ]
    for raw, expected, secrets in cases:
        cleaned = sc._sanitize_text(raw, max_len=None)
        assert cleaned == expected, f"raw={raw!r} got={cleaned!r} expected={expected!r}"
        for secret in secrets:
            assert secret not in cleaned, f"leaked {secret!r} in {cleaned!r}"
        assert sc._sanitize_text(cleaned, max_len=None) == cleaned


def test_sanitizer_percent_encoded_nested_urls_and_proto_rel() -> None:
    host = "example.test"
    host2 = "example.org"
    s1 = "".join(["EX", "ID1"])
    s2 = "".join(["EX", "ID2"])
    u1 = "".join(["al", "ice"])
    u2 = "".join(["b", "ob"])
    enc_sch = "".join(["ht", "tps%3A%2F%2F"])
    dbl_sch = "".join(["ht", "tps%253A%252F%252F"])
    tri_sch = "".join(["ht", "tps%25253A%25252F%25252F"])
    quad_sch = "".join(["ht", "tps%2525253A%2525252F%2525252F"])
    sch = "".join(["ht", "tps://"])
    q_tok = "".join(["tok", "en"])
    q_id_tok = "".join(["id_", "tok", "en"])

    clean_preserved = [
        "".join(["next=", enc_sch, host, "%2Fdocs%2Fpage"]),
        "".join(["?next=", enc_sch, host, "%2Fdocs%2Fpage"]),
        "".join(["next=", enc_sch, host, "%2F%40djbclark"]),
        "".join(["next=", enc_sch, host, "%3A8443%2Fv1%2Fstatus"]),
        "".join(["next=", enc_sch, host, "%2Fdocs%3F"]),
        "".join(["next=", enc_sch, host, "%2Fapi%3B"]),
        "".join(["next=", enc_sch, host, "%2Fp%29"]),
        "".join(["next=", enc_sch, host, "%2Fp?[REDACTED]"]),
        "".join(["next=//", host, "/docs"]),
        "".join(["next=//[::1]:8080/@", u1, "/repo"]),
        "hello%20world",
        "msg=hello%2C%20world",
        "50%25",
        "100% done",
        "path=/a%2Fb%2Fc",
        "ref=PR%20%23360",
        "ref=PR%20%23" + "1" * 24,
        "a%2520b",
        "a%253Ffoo%253D1",
        "a%3bfoo%3D1",
        "?page=2&sort=asc",
        "".join(["msg=see%20", enc_sch, host, "%20ok"]),
    ]
    for sample in clean_preserved:
        assert sc._sanitize_text(sample, max_len=None) == sample

    mixed_nested = "".join(
        [
            "next=",
            enc_sch,
            host,
            "%2Fp%3Fnext2%3D",
            dbl_sch,
            u1,
            "%253A",
            s1,
            "%2540",
            host2,
            "%252Fq%253Fcode%253D",
            s2,
        ]
    )
    cases = [
        # Single-encoded next= and ?next= with credentials, query, fragment, and matrix params.
        (
            "".join(["next=", enc_sch, u1, "%3A", s1, "%40", host, "%2Fp"]),
            "".join(["next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["?next=", enc_sch, u1, "%3A", s1, "%40", host, "%2Fp"]),
            "".join(["?next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3F", q_tok, "%3D", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["?next=", enc_sch, host, "%2Fp%3F", q_tok, "%3D", s1]),
            "".join(["?next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3Ffoo%3D", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["?next=", enc_sch, host, "%2Fp%3F", s1]),
            "".join(["?next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%23", s1]),
            "".join(["next=", sch, host, "/p#[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["?next=", enc_sch, host, "%2Fp%23", q_id_tok, "%3D", s1]),
            "".join(["?next=", sch, host, "/p#[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3Bfoo%3D", s1]),
            "".join(["next=", sch, host, "/p;[REDACTED]"]),
            (s1,),
        ),
        # Double-, triple-, quadruple-, and mixed-encoded nested URLs.
        (
            "".join(["next=", dbl_sch, u1, "%253A", s1, "%2540", host, "%252Fp"]),
            "".join(["next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["?next=", dbl_sch, u1, "%253A", s1, "%2540", host, "%252Fp"]),
            "".join(["?next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["next=", dbl_sch, host, "%252Fp%253F", q_tok, "%253D", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", dbl_sch, host, "%252Fp%2523", s1]),
            "".join(["next=", sch, host, "/p#[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", tri_sch, host, "%25252Fp%25253F", q_tok, "%25253D", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", quad_sch, u1, "%2525253A", s1, "%25252540", host, "%2525252Fp"]),
            "".join(["next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["?next=", enc_sch, host, "%2Fp%3F%25252574oken%2525253D", s1]),
            "".join(["?next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            mixed_nested,
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (u1, s1, s2),
        ),
        # Spaces, quotes, controls, ANSI, lowercase hex, encoded '=', and [REDACTED] smuggling.
        (
            "".join(["next=", enc_sch, u1, "%3Ap%20", s1, "%40", host, "%2Fp"]),
            "".join(["next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3F", q_tok, "%3D", s1, "%20", s2]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1, s2),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3F", q_tok, "%3D", s1, "%22%20", s2]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1, s2),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3Ft%00oken%3D", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3F%1b[31m", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next=", enc_sch, host, "%2Fp%3F[REDACTED]%26", q_tok, "%3D", s1]),
            "".join(["next=", sch, host, "/p?[REDACTED]"]),
            (s1,),
        ),
        (
            "".join(["next%3D", dbl_sch, u1, "%253A", s1, "%2540", host, "%252Fp"]),
            "".join(["next=", sch, "[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["?a=1&next=", enc_sch, u1, "%3A", s1, "%40", host, "%2Fp&b=2"]),
            "".join(["?a=1&next=", sch, "[REDACTED]@", host, "/p&b=2"]),
            (u1, s1),
        ),
        (
            "".join(["?", q_tok, "=", s1, "&next=", enc_sch, u2, "%3A", s2, "%40", host, "%2Fp"]),
            "?[REDACTED]",
            (s1, u2, s2),
        ),
        (
            "".join(["err: GET ?next=", enc_sch, u1, "%3A", s1, "%40", host, "%2Fp failed"]),
            "".join(["err: GET ?next=", sch, "[REDACTED]@", host, "/p failed"]),
            (u1, s1),
        ),
        (
            "".join(["cb?%2520", q_tok, "=", s1]),
            "cb?[REDACTED]",
            (s1,),
        ),
        # Protocol-relative =// assignments (raw and percent-encoded).
        (
            "".join(["next=%2F%2F", u1, "%3A", s1, "%40", host, "%2Fp"]),
            "".join(["next=//[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["?next=%2F%2F", u1, "%3A", s1, "%40", host, "%2Fp"]),
            "".join(["?next=//[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
        (
            "".join(["next=//", u1, ":", s1, "@", host, "/p&next2=//", u2, ":", s2, "@", host2, "/q"]),
            "".join(["next=//[REDACTED]@", host, "/p&next2=//[REDACTED]@", host2, "/q"]),
            (u1, s1, u2, s2),
        ),
        (
            "".join(["%2F%2F", u1, "%3A", s1, "%40", host, "%2Fp"]),
            "".join(["//[REDACTED]@", host, "/p"]),
            (u1, s1),
        ),
    ]
    for raw, expected, secrets in cases:
        cleaned = sc._sanitize_text(raw, max_len=None)
        assert cleaned == expected, f"raw={raw!r} got={cleaned!r} expected={expected!r}"
        for secret in secrets:
            assert secret not in cleaned, f"leaked {secret!r} in {cleaned!r}"
        assert sc._sanitize_text(cleaned, max_len=None) == cleaned


def test_50k_adversarial_benchmarks() -> None:
    pem_prefix = "-----" + "BEG" + "IN "
    auth_prefix = _hdr_auth() + ": "
    sch = "".join(["ht", "tps://"])
    parse_cases = [
        "mCurrentFocus=" + "a." * 25_000,
        "mCurrentFocus=" + "a.b/" * 12_500,
        "mCurrentFocus=" + "/" * 50_000,
    ]
    for payload in parse_cases:
        t0 = time.perf_counter()
        assert sc.parse_foreground_component(payload) is None
        assert time.perf_counter() - t0 < 0.1

    sanitize_cases = [
        "\x1b[31" * 12_500,
        "\x1b]" + "x" * 50_000,
        "(//" * 16_666,
        "?a" * 25_000,
        ";x" * 25_000,
        "#a" * 25_000,
        "a://b/" * 8_500,
        pem_prefix * 4_500,
        auth_prefix + "x" * 50_000,
        (_hdr_auth() + " ") * 3_500,
        "a" * 50_000,
        ";a://" * 8_333,
        (sch + "a;") * 5_000,
        (sch + "a/p;") * 4_166,
        sch + "a" + "/@a" * 16_666,
        sch + "a/" + "@" * 50_000,
        sch + "a:b" + "/a" * 25_000 + "@e",
        sch + "a" + ";a" * 25_000,
    ]
    for payload in sanitize_cases:
        t0 = time.perf_counter()
        _ = sc._sanitize_text(payload, max_len=None)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"slow sanitize ({elapsed:.3f}s) for payload starting {payload[:24]!r}"
