"""Unit tests for control/lib/screen_control.py input gating."""

import os
import sys

import pytest

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "control", "lib")
)
import screen_control as sc


def test_is_input_command_detects_tap():
    assert sc.is_input_command(["input", "tap", "1", "2"])
    assert sc.is_input_command(["input", "keyevent", "KEYCODE_HOME"])


def test_is_input_command_ignores_dump():
    assert not sc.is_input_command(["uiautomator", "dump", "/sdcard/x.xml"])
    assert not sc.is_input_command(["settings", "get", "secure", "x"])


def test_is_input_command_empty():
    assert not sc.is_input_command([])
    assert not sc.is_input_command(["pm", "list", "packages"])


def test_restore_default_ime_skips_when_unchanged(monkeypatch):
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: "com.example/.Ime")
    assert sc.restore_default_ime("serial", "com.example/.Ime") is True


def test_restore_default_ime_from_adb_keyboard(monkeypatch):
    calls = []
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: sc.ADB_KEYBOARD)
    monkeypatch.setattr(sc, "set_default_ime", lambda _s, ime: calls.append(ime) or True)
    assert sc.restore_default_ime("serial", "com.amazon.redstone/.FireKeyboardService")
    assert calls == ["com.amazon.redstone/.FireKeyboardService"]


def test_skip_presence_still_enables_inversion(monkeypatch, tmp_path):
    """SKIP_PRESENCE skips consent/torch but must still invert + gate input."""
    calls = []
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    session = sc.ScreenControlSession("oneui-device", skip_request=True)
    session._skip = True
    monkeypatch.setattr(
        sc,
        "_run",
        lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
    )
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: "com.example/.Ime")
    monkeypatch.setattr(sc, "get_foreground_component", lambda _s: None)
    monkeypatch.setattr(sc, "set_inversion", lambda _s, en: calls.append(("inv", en)) or True)
    monkeypatch.setattr(
        sc,
        "ssh_presence",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("presence must not run")),
    )
    monkeypatch.setattr(sc.ScreenControlSession, "_start_keepalive", lambda self: None)
    monkeypatch.setattr(sc.ScreenControlSession, "_stop_keepalive_thread", lambda self: None)
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda h, *a, **k: "serial-oneui-device")
    monkeypatch.setattr(sc, "lock_portrait_orientation", lambda _s: None)
    session.__enter__()
    assert session.active is True
    assert ("inv", True) in calls
    # Exit must clear inversion even when presence was skipped.
    monkeypatch.setattr(sc, "restore_default_ime", lambda *a, **k: True)
    monkeypatch.setattr(sc, "restore_foreground", lambda *a, **k: True)
    session.__exit__(None, None, None)
    assert ("inv", False) in calls
    assert session.active is False


def test_foreign_lease_blocks_session(monkeypatch, tmp_path):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "other-project")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "0")
    sc.dsl.acquire("stock-android-device", purpose="foreign", agent="them")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    session = sc.ScreenControlSession("stock-android-device")
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda h, *a, **k: "serial-stock-android-device")
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    with pytest.raises(sc.ScreenControlError) as ei:
        session.__enter__()
    assert "blocked" in str(ei.value).lower() or "held" in str(ei.value).lower()


def test_parse_foreground_component():
    sample = (
        "  mCurrentFocus=Window{abc u0 com.discord/.MainActivity}\n"
        "  mFocusedApp=ActivityRecord{… com.discord/.MainActivity}\n"
    )
    assert sc.parse_foreground_component(sample) == "com.discord/.MainActivity"
    assert sc.parse_foreground_component("") is None


def test_restore_foreground_launcher_goes_home(monkeypatch):
    calls = []

    def fake_shell(*args, **_k):
        calls.append(args)
        return 0, ""

    assert sc.restore_foreground(
        "serial",
        "com.google.android.apps.nexuslauncher/.NexusLauncherActivity",
        shell_fn=fake_shell,
    )
    assert calls[0][:2] == ("input", "keyevent")
    assert "KEYCODE_HOME" in calls[0]


def test_restore_foreground_app_am_start(monkeypatch):
    calls = []

    def fake_shell(*args, **_k):
        calls.append(args)
        return 0, ""

    assert sc.restore_foreground("serial", "com.discord/.MainActivity", shell_fn=fake_shell)
    assert calls[0][0] == "am"
    assert "com.discord/.MainActivity" in calls[0]


def test_session_does_not_save_or_restore_foreground(monkeypatch, tmp_path):
    """Foreground save/restore disabled 2026-07-14 (H9)."""
    restored = []
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "0")
    session = sc.ScreenControlSession("oneui-device", skip_request=True)
    session._skip = True
    monkeypatch.setattr(
        sc,
        "_run",
        lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
    )
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: "com.example/.Ime")
    monkeypatch.setattr(sc, "set_inversion", lambda _s, en: True)
    monkeypatch.setattr(sc, "restore_default_ime", lambda *a, **k: True)
    monkeypatch.setattr(sc, "lock_portrait_orientation", lambda _s: None)
    monkeypatch.setattr(
        sc,
        "restore_foreground",
        lambda serial, comp, shell_fn=None: restored.append(comp) or True,
    )
    monkeypatch.setattr(sc.ScreenControlSession, "_start_keepalive", lambda self: None)
    monkeypatch.setattr(sc.ScreenControlSession, "_stop_keepalive_thread", lambda self: None)
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda h, *a, **k: "serial-oneui-device")
    session.__enter__()
    assert session._saved_component is None
    session.__exit__(None, None, None)
    assert restored == []


def test_session_fails_closed_when_presence_on_missing(monkeypatch, tmp_path):
    """rc 127 from agent-presence on must abort (not warn-and-continue)."""
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_WAIT_SEC", "0")
    session = sc.ScreenControlSession("oneui-device", skip_request=True)
    session._skip = False
    monkeypatch.setattr(sc, "_run", lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    monkeypatch.setattr(sc, "mac_adb_shell", lambda *a, **k: (0, "0\n"))
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: "com.example/.Ime")
    monkeypatch.setattr(sc, "get_foreground_component", lambda _s: None)
    monkeypatch.setattr(sc, "set_inversion", lambda _s, en: True)
    monkeypatch.setattr(sc, "ssh_presence", lambda *a, **k: (127, "missing"))
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda h, *a, **k: "serial-oneui-device")
    try:
        session.__enter__()
        assert False, "expected ScreenControlError"
    except sc.ScreenControlError as e:
        assert "agent-presence on failed" in str(e)


def test_guarded_shell_blocks_input_when_inversion_off(monkeypatch):
    monkeypatch.setattr(sc, "inversion_enabled", lambda _s: False)

    def boom(*_a, **_k):
        raise AssertionError("adb must not run")

    monkeypatch.setattr(sc, "mac_adb_shell", boom)
    try:
        sc.guarded_adb_shell("serial", True, "input", "tap", "1", "2")
        assert False, "expected ScreenControlError"
    except sc.ScreenControlError as e:
        assert "inversion is off" in str(e)


def test_ssh_presence_exports_quiet(monkeypatch):
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setenv("STAYTURGID_PRESENCE_QUIET", "1")
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(sc.subprocess, "run", fake_run)
    rc, _out = sc.ssh_presence("oneui-device", "on", "oneui-device", "Auto")
    assert rc == 0
    remote = captured["cmd"][-1]
    assert "STAYTURGID_PRESENCE_QUIET=1" in remote


def test_ssh_presence_timeout_returns_124(monkeypatch):
    import subprocess

    def boom(*_a, **_k):
        raise subprocess.TimeoutExpired(cmd="ssh", timeout=25)

    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "fireos-device")
    monkeypatch.setattr(sc.subprocess, "run", boom)
    rc, out = sc.ssh_presence("fireos-device", "request-screen", "fireos-device", "Auto")
    assert rc == 124
    assert "timed out" in out


def test_apply_portrait_lock_sets_system_settings(monkeypatch):
    calls = []

    def fake_shell(serial, *args, **kw):
        calls.append((serial, args))
        return 0, ""

    monkeypatch.setattr(sc, "mac_adb_shell", fake_shell)
    assert sc.apply_portrait_lock("serial-1") is True
    assert (
        "serial-1",
        ("settings", "put", "system", "accelerometer_rotation", "0"),
    ) in calls
    assert (
        "serial-1",
        ("settings", "put", "system", "user_rotation", "0"),
    ) in calls
    # Best-effort window-manager lock (first successful variant is enough).
    assert any(
        c[0] == "serial-1" and c[1][:2] in (("cmd", "window"), ("wm", "set-user-rotation"), ("wm", "user-rotation"))
        for c in calls
    )


def test_session_locks_portrait_on_enter_and_does_not_restore_on_exit(monkeypatch, tmp_path):
    """Portrait lock is a standing baseline — exit must never touch rotation
    settings, even though a prior manual lock may have happened mid-session."""
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    rotation_calls = []
    # resolve_adb is called in __init__ — mock first.
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda h, *a, **k: "serial-oneui-device")
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    session = sc.ScreenControlSession("oneui-device", skip_request=True)
    session._skip = True
    monkeypatch.setattr(
        sc,
        "_run",
        lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
    )
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: "com.example/.Ime")
    monkeypatch.setattr(sc, "get_foreground_component", lambda _s: None)
    monkeypatch.setattr(sc, "set_inversion", lambda _s, en: True)
    monkeypatch.setattr(
        sc,
        "lock_portrait_orientation",
        lambda s: rotation_calls.append(("lock", s)),
    )
    monkeypatch.setattr(sc.ScreenControlSession, "_start_keepalive", lambda self: None)
    monkeypatch.setattr(sc.ScreenControlSession, "_stop_keepalive_thread", lambda self: None)
    session.__enter__()
    assert session.serial == "serial-oneui-device"
    assert ("lock", "serial-oneui-device") in rotation_calls
    monkeypatch.setattr(sc, "restore_default_ime", lambda *a, **k: True)
    monkeypatch.setattr(sc, "restore_foreground", lambda *a, **k: True)
    session.__exit__(None, None, None)
    assert not hasattr(session, "_saved_rotation")
    assert [c for c in rotation_calls if c[0] == "restore"] == []


@pytest.mark.parametrize(
    "bad_action",
    [
        "on; id",
        "on && id",
        "$(id)",
        "on\nid",
        "on\x00",
        "-v",
        "ON",
        "a" * 65,
        "",
        None,
        123,
    ],
)
def test_ssh_presence_rejects_unsafe_action(monkeypatch, bad_action):
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("ssh must not run")),
    )
    rc, out = sc.ssh_presence("oneui-device", bad_action, "lbl", "Auto")
    assert rc == 127
    assert out == "invalid presence action"


def test_ssh_presence_quotes_action_and_hardens_subprocess_kwargs(monkeypatch):
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["kw"] = kw
        return type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

    monkeypatch.delenv("STAYTURGID_PRESENCE_QUIET", raising=False)
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(sc.subprocess, "run", fake_run)
    rc, out = sc.ssh_presence("oneui-device", "on", "My Phone", "Auto Agent")
    assert rc == 0
    assert out == "ok"
    assert "\"$P\" 'on' 'My Phone' 'Auto Agent'" in captured["cmd"][-1]
    assert captured["kw"]["stdin"] is sc.subprocess.DEVNULL
    assert captured["kw"]["encoding"] == "utf-8"
    assert captured["kw"]["errors"] == "replace"


@pytest.mark.parametrize(
    "bad_host,expected_msg",
    [
        ("", "no ssh host"),
        (None, "no ssh host"),
        ("-oProxyCommand=id", "invalid ssh host"),
        ("bad host", "invalid ssh host"),
        ("host\x00id", "invalid ssh host"),
        ("host\nid", "invalid ssh host"),
        ("host\u202e", "invalid ssh host"),
        (123, "invalid ssh host"),
    ],
)
def test_ssh_presence_rejects_unsafe_host(monkeypatch, bad_host, expected_msg):
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: h)
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("ssh must not run")),
    )
    rc, out = sc.ssh_presence(bad_host, "on", "lbl", "Auto")
    assert rc == 127
    assert out == expected_msg


def test_ssh_presence_rejects_poisoned_resolved_host(monkeypatch):
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda _h: "-oProxyCommand=id")
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("ssh must not run")),
    )
    rc, out = sc.ssh_presence("oneui-device", "on", "lbl", "Auto")
    assert rc == 127
    assert out == "invalid ssh host"


@pytest.mark.parametrize("bad_text", ["a\x00b", "a\nb", "a\x1b[31m", "a\u202eb", "a\u2028b", 123])
def test_ssh_presence_rejects_unsafe_label_and_agent(monkeypatch, bad_text):
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("ssh must not run")),
    )
    assert sc.ssh_presence("oneui-device", "on", bad_text, "Auto") == (127, "invalid presence label")
    assert sc.ssh_presence("oneui-device", "on", "lbl", bad_text) == (127, "invalid presence agent")


def test_ssh_presence_allows_none_and_empty_label_agent(monkeypatch):
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(sc.subprocess, "run", fake_run)
    rc, _out = sc.ssh_presence("oneui-device", "off", None, "")
    assert rc == 0
    assert "'off' '' ''" in captured["cmd"][-1]


@pytest.mark.parametrize("bad_rc", [False, True, "0", None, 0.0])
def test_ssh_presence_coerces_non_int_rc_and_sanitizes_output(monkeypatch, bad_rc):
    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: type(
            "R",
            (),
            {"returncode": bad_rc, "stdout": "err\x1b\u202e\n", "stderr": "more\u2028\x00!"},
        )(),
    )
    rc, out = sc.ssh_presence("oneui-device", "on", "lbl", "Auto")
    assert rc == 127
    assert out == "err more!"


@pytest.mark.parametrize(
    "exc",
    [
        OSError("no\x1bbin\n"),
        ValueError("bad\u202eval"),
        OverflowError("too big"),
        __import__("subprocess").SubprocessError("sub\u2029err"),
    ],
)
def test_ssh_presence_catches_subprocess_errors_and_sanitizes(monkeypatch, exc):
    def boom(*_a, **_k):
        raise exc

    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda h: "oneui-device")
    monkeypatch.setattr(sc.subprocess, "run", boom)
    rc, out = sc.ssh_presence("oneui-device", "on", "lbl", "Auto")
    assert rc == 127
    assert "\x1b" not in out
    assert "\u202e" not in out
    assert "\u2029" not in out
    assert "\n" not in out


def test_run_validates_args_and_timeout_and_passes_hardened_kwargs(monkeypatch):
    import subprocess

    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("subprocess must not run")),
    )
    for bad_args in ([], (), "echo hi", ["echo", 1], ["echo", "a\x00b"]):
        assert sc._run(bad_args) is None
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), 10**400, 86401, "10", None):
        assert sc._run(["echo", "ok"], timeout=bad_timeout) is None

    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["kw"] = kw
        return type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

    monkeypatch.setattr(sc.subprocess, "run", fake_run)
    res = sc._run(("echo", "ok"), timeout=5)
    assert res is not None and res.returncode == 0
    assert captured["cmd"] == ["echo", "ok"]
    assert captured["kw"]["stdin"] is subprocess.DEVNULL
    assert captured["kw"]["encoding"] == "utf-8"
    assert captured["kw"]["errors"] == "replace"

    for exc in (OSError("x"), ValueError("x"), OverflowError("x"), subprocess.SubprocessError("x")):

        def boom(*_a, _exc=exc, **_k):
            raise _exc

        monkeypatch.setattr(sc.subprocess, "run", boom)
        assert sc._run(["echo", "ok"], timeout=5) is None


def test_mac_adb_shell_validation_and_strict_rc(monkeypatch):
    monkeypatch.setattr(
        sc,
        "_run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("_run must not run")),
    )
    for bad_serial in ("", None, "-s", "ser ial", "ser\x00ial", "ser\nid", "ser\u202e"):
        assert sc.mac_adb_shell(bad_serial, "echo", "hi") == (127, "")
    assert sc.mac_adb_shell("serial-1", "echo", "a\x00b") == (127, "")
    assert sc.mac_adb_shell("serial-1", "echo", 123) == (127, "")
    for bad_timeout in (True, False, 10**400, 0, -5):
        assert sc.mac_adb_shell("serial-1", "echo", "hi", timeout=bad_timeout) == (127, "")

    for bad_rc in (False, True, "0", None, 0.0):
        monkeypatch.setattr(
            sc, "_run", lambda *a, _rc=bad_rc, **k: type("R", (), {"returncode": _rc, "stdout": "ok"})()
        )
        assert sc.mac_adb_shell("serial-1", "echo", "hi") == (1, "")

    monkeypatch.setattr(sc, "_run", lambda *a, **k: type("R", (), {"returncode": 0, "stdout": b"bytes"})())
    assert sc.mac_adb_shell("serial-1", "echo", "hi") == (0, "")


@pytest.mark.parametrize(
    "bad_comp",
    [
        "com.example/.Ime; id",
        "com.example/.Ime && id",
        "com.example/.Ime\nreboot",
        "com.example/.Ime\x00",
        "com.example/.Ime\u202e",
        "com.example/.Ime extra",
        "null",
        "no-slash",
        "-a/b",
        123,
    ],
)
def test_ime_and_restore_foreground_reject_unsafe_components(monkeypatch, bad_comp):
    monkeypatch.setattr(
        sc,
        "mac_adb_shell",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("adb must not run")),
    )
    assert sc.set_default_ime("serial-1", bad_comp) is False
    assert sc.restore_default_ime("serial-1", bad_comp) is False
    assert (
        sc.restore_foreground(
            "serial-1",
            bad_comp,
            shell_fn=lambda *a, **k: (_ for _ in ()).throw(AssertionError("shell_fn must not run")),
        )
        is False
    )


def test_restore_default_ime_allows_empty_or_none():
    assert sc.restore_default_ime("serial-1", None) is True
    assert sc.restore_default_ime("serial-1", "") is True


def test_strict_rc_checks_across_adb_helpers(monkeypatch):
    monkeypatch.setattr(sc, "mac_adb_shell", lambda *a, **k: (False, "1\n"))
    assert sc.inversion_enabled("serial-1") is False
    assert sc.set_inversion("serial-1", True) is False
    assert sc.apply_portrait_lock("serial-1") is False
    assert sc.get_default_ime("serial-1") is None
    assert sc.get_foreground_component("serial-1") is None
    assert sc.restore_foreground("serial-1", "com.discord/.MainActivity", shell_fn=lambda *a, **k: (False, "")) is False
    assert sc.restore_foreground("serial-1", "", shell_fn=lambda *a, **k: (False, "")) is False

    monkeypatch.setattr(sc, "mac_adb_shell", lambda *a, **k: (0, "com.example/.Ime; id\n"))
    assert sc.get_default_ime("serial-1") is None


def test_session_rejects_invalid_serial_before_adb_connect(monkeypatch, tmp_path):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda *a, **k: "-Hbad;id")
    monkeypatch.setattr(
        sc,
        "_run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("_run must not run")),
    )
    session = sc.ScreenControlSession("oneui-device")
    with pytest.raises(sc.ScreenControlError, match="invalid adb serial"):
        session.__enter__()
    assert session._lease_acquired is False


@pytest.mark.parametrize(
    "cmd",
    [
        [" input", "tap", "1", "2"],
        ["\tinput", "keyevent", "KEYCODE_HOME"],
        "input tap 1 1",
        ["input tap 1 1"],
        ["; input tap 1 1"],
        ["true; input tap 1 1"],
        ["true", "&&", "input", "tap", "1", "1"],
        ["echo hi\ninput tap 1 1"],
        ["echo $(input tap 1 1)"],
        ["echo `input tap 1 1`"],
        ["/system/bin/input", "tap", "1", "2"],
        ["sh", "-c", "input tap 1 1"],
        ["/system/bin/sh", "-c", "true; /system/bin/input swipe 1 2 3 4"],
        ["su", "-c", "input text hi"],
        ["su", "0", "sh", "-c", "input tap 1 1"],
        ["su", "0", "-c", "input tap 1 1"],
        ["su", "--command=input tap 1 1"],
        ["su", "0", "--command=input tap 1 1"],
        ["su", "0", "--command", "input tap 1 1"],
        ["su", "-s", "/bin/sh", "0", "-c", "input tap 1 1"],
        ["su", "-s", "/system/bin/input", "0"],
        ["su", "-s/system/bin/input", "0"],
        ["su", "--shell=/system/bin/input", "0"],
        ["su", "-", "0", "-c", "input tap 1 1"],
        ["su", "-cinput tap 1 1"],
        ["su", "0", "-c"],
        ["env", "-u", "FOO", "input", "tap", "1", "1"],
        ["env", "-S", "input tap 1 1"],
        ["env", "--split-string=input tap 1 1"],
        ["env", "--split-string", "input tap 1 1"],
        ["env", "-iS", "input tap 1 1"],
        ["env", "-Sinput tap 1 1"],
        ["env", "-S", "sh -c", "input tap 1 1"],
        ["env", "-S", "-u FOO input tap 1 1"],
        ["env", "-S", "unterminated'quote"],
        ["env", "-S"],
        ["env", "-S", "i\\_nput tap 1 1"],
        ["env", "x=input", "$x", "tap", "1", "1"],
        ["sh", "-c", "input<>/dev/null"],
        ["sh", "-c", ">/dev/null input tap 1 1"],
        ["sh", "-c", "input>/dev/null"],
        ["sh", "-c", "2>&1 input tap 1 1"],
        ["sh", "-c", "2>&- input tap 1 1"],
        ["sh", "-c", "&>/dev/null input tap 1 1"],
        ["sh", "-c", "&> /dev/null input tap 1 1"],
        ["sh", "-c", "input&>/dev/null"],
        ["sh", "-c", "2> /dev/null input tap 1 1"],
        ["sh", "-c", "input 2>&1"],
        ["sh", "-c", "$'input tap 1 1'"],
        ["sh", "-c", "$'\\x69nput tap 1 1'"],
        ["sh", "-c", "x=input; $x tap 1 1"],
        ["sh", "-c", "${x} tap 1 1"],
        ["sh", "-o", "errexit", "-c", "input tap 1 1"],
        ["timeout", "5", "input", "tap", "1", "1"],
        ["timeout", "-k", "2", "-s", "TERM", "5s", "input", "tap", "1", "1"],
        ["timeout", "--signal=KILL", "5", "input", "tap", "1", "1"],
        ["nice", "input", "tap", "1", "1"],
        ["nice", "-n", "10", "input", "tap", "1", "1"],
        ["nice", "-n10", "input", "tap", "1", "1"],
        ["stdbuf", "-o0", "input", "tap", "1", "1"],
        ["stdbuf", "-o", "0", "-e", "L", "input", "tap", "1", "1"],
        ["sudo", "input", "tap", "1", "1"],
        ["sudo", "-u", "root", "-E", "input", "tap", "1", "1"],
        ["sudo", "-Eu", "root", "input", "tap", "1", "1"],
        ["if", "true", "then", "input", "tap", "1", "1"],
        ["if", "true", "then", "echo", "hi", "else", "input", "tap", "1", "1"],
        ["if", "true", "then", "echo", "hi", "elif", "true", "then", "input", "tap", "1", "1"],
        ["while", "true", "do", "input", "tap", "1", "1"],
        ["until", "false", "do", "input", "tap", "1", "1"],
        ["sh", "-c", "su -c input tap 1 1"],
        ["su", "-mcinput", "tap", "1", "1"],
        ["su", "-pcinput", "tap", "1", "1"],
        ["su", "-mc", "input tap 1 1"],
        ["su", "-pc", "input tap 1 1"],
        ["su", "-mc"],
        ["su", "-ms/system/bin/input", "0"],
        ["su", "-ps", "/system/bin/input", "0"],
        ["su", "-u0", "-mcinput", "tap", "1", "1"],
        ["su", "-m'c'input", "tap", "1", "1"],
        ["sh", "-c", "! /system/bin/input tap 1 1"],
        ["sh", "-c", "! ! input tap 1 1"],
        ["sh", "-c", "env -S '! input tap 1 1'"],
        ["sh", "-c", "if ! input tap 1 1; then echo hi; fi"],
        ["su", "!", "input", "tap", "1", "1"],
        ["sh", "-c", "exec -a x input tap 1 1"],
        ["sh", "-c", "exec -la x input tap 1 1"],
        ["sh", "-c", "exec -ca x input tap 1 1"],
        ["sh", "-c", "exec -ax input tap 1 1"],
        ["sh", "-c", "exec -cl -a x input tap 1 1"],
        ["sh", "-c", "echo 1 | xargs -n 1 input tap 1 1"],
        ["xargs", "-n1", "input", "tap", "1", "1"],
        ["xargs", "-rn", "1", "input", "tap", "1", "1"],
        ["xargs", "-L", "1", "input", "tap", "1", "1"],
        ["xargs", "-P", "2", "input", "tap", "1", "1"],
        ["xargs", "-s", "100", "input", "tap", "1", "1"],
        ["xargs", "-E", "EOF", "input", "tap", "1", "1"],
        ["xargs", "-I", "{}", "input", "tap", "1", "1"],
        ["xargs", "-I", "{}", "-n", "1", "input", "tap", "1", "1"],
        ["sh", "-c", "echo 1 | xargs -r -n1 -P2 -s100 -E EOF -I {} -L1 -d, -a /dev/null -R 2 input tap 1 1"],
        ["xargs", "-d", ",", "input", "tap", "1", "1"],
        ["xargs", "-a", "/dev/null", "input", "tap", "1", "1"],
        ["xargs", "-R", "2", "input", "tap", "1", "1"],
        ["xargs", "--max-args=1", "input", "tap", "1", "1"],
        ["xargs", "--max-args", "1", "input", "tap", "1", "1"],
        ["xargs", "--max-lines", "1", "input", "tap", "1", "1"],
        ["xargs", "--max-procs", "2", "input", "tap", "1", "1"],
        ["xargs", "--max-chars", "100", "input", "tap", "1", "1"],
        ["xargs", "--eof", "EOF", "input", "tap", "1", "1"],
        ["xargs", "--eof=EOF", "input", "tap", "1", "1"],
        ["xargs", "--eof", "input", "tap", "1", "1"],
        ["xargs", "--replace", "{}", "input", "tap", "1", "1"],
        ["xargs", "--replace={}", "input", "tap", "1", "1"],
        ["xargs", "--replace", "input", "tap", "1", "1"],
        ["xargs", "--delimiter", ",", "input", "tap", "1", "1"],
        ["xargs", "--arg-file", "/dev/null", "input", "tap", "1", "1"],
        ["busybox", "xargs", "-n", "1", "input", "tap", "1", "1"],
        ["mksh", "-c", "input tap 1 1"],
        ["ksh", "-c", "input tap 1 1"],
        ["mksh", "-o", "errexit", "-c", "input tap 1 1"],
        ["sh", "-c", "mksh -c 'input tap 1 1'"],
        ["sh", "-c", "busybox mksh -c 'input tap 1 1'"],
        ["su", "-c", "mksh -c 'input tap 1 1'"],
        ["sh", "-c", "env -S 'busybox mksh -c \"input tap 1 1\"'"],
        ["sh", "-c", "chrt -r 10 input tap 1 1"],
        ["sh", "-c", "toybox chrt -r 10 input tap 1 1"],
        ["chrt", "-d", "-T", "1000", "-P", "2000", "-D", "2000", "0", "input", "tap", "1", "1"],
        ["chrt", "-rT", "1000", "0", "input", "tap", "1", "1"],
        ["sh", "-c", "ionice -c 3 input tap 1 1"],
        ["sh", "-c", "toybox ionice -c 3 input tap 1 1"],
        ["ionice", "-c3", "input", "tap", "1", "1"],
        ["ionice", "--class=3", "-t", "input", "tap", "1", "1"],
        ["sh", "-c", "taskset -c 0 input tap 1 1"],
        ["sh", "-c", "toybox taskset -c 0 input tap 1 1"],
        ["taskset", "03", "input", "tap", "1", "1"],
        ["taskset", "-c0", "input", "tap", "1", "1"],
        ["taskset", "--cpu-list=0,1", "input", "tap", "1", "1"],
        ["taskset", "-ca", "0", "input", "tap", "1", "1"],
        ["taskset", "-c", "-a", "0", "input", "tap", "1", "1"],
        ["taskset", "-c", "input", "tap", "1", "1"],
        ["sh", "-c", "flock /dev/null input tap 1 1"],
        ["sh", "-c", "toybox flock /dev/null input tap 1 1"],
        ["flock", "-n", "-w", "5", "/dev/null", "input", "tap", "1", "1"],
        ["flock", "-w5", "-E1", "-F", "/dev/null", "input", "tap", "1", "1"],
        ["flock", "--wait=5", "--conflict-exit-code=1", "/dev/null", "input", "tap", "1", "1"],
        ["flock", "/dev/null", "-c", "input tap 1 1"],
        ["flock", "/dev/null", "-ncinput tap 1 1"],
        ["flock", "/dev/null", "--command", "input tap 1 1"],
        ["flock", "/dev/null", "--command=input tap 1 1"],
        ["flock", "-c", "mksh -c 'input tap 1 1'", "/dev/null"],
        ["flock", "/dev/null", "-c"],
        ["sh", "-c", "builtin exec input tap 1 1"],
        ["sh", "-c", "builtin exec -a x input tap 1 1"],
        ["sh", "-c", "coproc input tap 1 1"],
        ["cmd", "input", "tap", "1", "1"],
        ["sh", "-c", "'input' tap 1 1"],
        ["sh", "-c", "i''nput tap 1 1"],
        ["input", 1],
        [b"input", b"tap"],
        [None],
        123,
        ["input\x00tap"],
    ],
)
def test_is_input_command_catches_bypasses(cmd):
    assert sc.is_input_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        [],
        "",
        None,
        ["uiautomator", "dump", "/sdcard/input.xml"],
        ["echo", "input", "tap", "1", "1"],
        ["settings", "put", "secure", "x", "1"],
        ["settings", "get", "secure", "default_input_method"],
        ["pm", "list", "packages"],
        ["dumpsys", "window", "windows"],
        ["sh", "-c", "echo hi"],
        ["mksh", "-c", "echo hi"],
        ["ksh", "-c", "echo hi"],
        ["chrt", "-r", "10", "echo", "hi"],
        ["chrt", "-p", "10", "1234"],
        ["chrt", "-pT", "1000", "10", "1234"],
        ["ionice", "-c", "3", "ls"],
        ["ionice", "-c3", "echo", "hi"],
        ["ionice", "-p", "1234"],
        ["taskset", "-c", "0", "echo", "hi"],
        ["taskset", "-p", "03", "700"],
        ["taskset", "03", "echo", "hi"],
        ["flock", "/dev/null", "echo", "hi"],
        ["flock", "/dev/null", "-c", "echo hi"],
        ["flock", "-n", "-w", "5", "/dev/null", "echo", "hi"],
        ["flock", "/dev/null", "echo", "-c", "input tap 1 1"],
        ["flock", "9"],
        ["sh", "-c", "! echo hi"],
        ["sh", "-c", "! ! echo hi"],
        ["sh", "-c", "env -S '! echo hi'"],
        ["sh", "-c", "echo $HOME"],
        ["sh", "-c", "echo $'hello'"],
        ["sh", "-c", "x=hello; echo $x"],
        ["env", "-S", "echo hi"],
        ["env", "-S", "-u FOO echo hi"],
        ["su", "0", "-c", "echo hi"],
        ["su", "-mc", "echo hi"],
        ["su", "-pc", "echo hi"],
        ["su", "-mc'echo", "hi'"],
        ["su", "-g", "0", "-c", "echo hi"],
        ["su", "-uconfig", "echo", "hi"],
        ["su", "--command=echo hi"],
        ["timeout", "5", "echo", "hi"],
        ["nice", "-n", "10", "echo", "hi"],
        ["stdbuf", "-o0", "echo", "hi"],
        ["sudo", "-u", "root", "echo", "hi"],
        ["sh", "-c", "exec -a x echo hi"],
        ["sh", "-c", "exec -la x echo hi"],
        ["sh", "-c", "exec -a input echo hi"],
        ["echo 1 | xargs -n 1 echo hi"],
        ["xargs", "-n", "1", "-E", "EOF", "echo", "hi"],
        ["xargs", "--max-args=1", "echo", "hi"],
        ["xargs", "-a", "/sdcard/input.xml", "cat"],
        ["xargs", "--eof", "EOF", "echo", "hi"],
        ["busybox", "xargs", "-n", "1", "echo", "hi"],
        ["sh", "-c", "builtin echo hi"],
        ["sh", "-c", "coproc echo hi"],
        ["if", "true", "then", "echo", "hi", "fi"],
        ["if", "!", "echo", "hi", "then", "echo", "bye", "fi"],
        ["while", "true", "do", "echo", "hi", "done"],
        ["cat", "</sdcard/input.xml"],
        [">", "/sdcard/input.xml", "echo", "hi"],
        ["sh", "-c", "echo hi &>/dev/null"],
    ],
)
def test_is_input_command_allows_non_input(cmd):
    assert sc.is_input_command(cmd) is False


def test_unsafe_text_rejects_surrogates_and_scrubs_ansi_urls_and_whitespace(monkeypatch):
    assert sc._has_unsafe_text_chars("a\ud800b") is True
    assert sc._is_valid_token("a\ud800b") is False
    assert sc._strip_unsafe_text_chars("a\ud800b") == "ab"
    assert sc._strip_unsafe_text_chars("err\x1b[31m\nhttps://u:pw@ex.com/?tok=s#f") == "err https://ex.com/"
    assert sc._strip_unsafe_text_chars("a\x1b]0;title\x07b") == "ab"
    assert sc._strip_unsafe_text_chars("a\x9d0;title\x07b") == "ab"
    assert sc._strip_unsafe_text_chars("a\x9d0;title\x9cb") == "ab"
    assert sc._strip_unsafe_text_chars("a\x9d0;title\x1b\\b") == "ab"
    assert sc._strip_unsafe_text_chars("a\x1b]8;;https://u:pw@ex.com\x1b\\link\x1b]8;;\x1b\\b") == "alinkb"
    assert sc._strip_unsafe_text_chars("a\tb\r\nc") == "a b c"
    assert sc._strip_unsafe_text_chars("https://u:p@ss@ex.com/p?t=1#f.") == "https://ex.com/p."
    assert sc._strip_unsafe_text_chars("https://u:p/w@ex.com/p?t=1#f") == "https://ex.com/p"
    assert sc._strip_unsafe_text_chars("https://u:123/456@ex.com/p?t=1#f") == "https://ex.com/p"
    assert sc._strip_unsafe_text_chars("https://u:123/a/b@ex.com/p?t=1#f") == "https://ex.com/p"
    assert sc._strip_unsafe_text_chars("https://u:123/@a/b@ex.com/p?t=1#f") == "https://ex.com/p"
    assert sc._strip_unsafe_text_chars("https://u:123/@ex.com/p?t=1#f") == "https://ex.com/p"
    assert sc._strip_unsafe_text_chars("https://u:123/@ex.com?t=1#f") == "https://ex.com"
    assert sc._strip_unsafe_text_chars("https://u:123/@ex.com:8443/p?t=1#f") == "https://ex.com:8443/p"
    assert sc._strip_unsafe_text_chars("https://u:123/@localhost/p?t=1#f") == "https://localhost/p"
    assert sc._strip_unsafe_text_chars("https://u:123/@[::1]/p?t=1#f") == "https://[::1]/p"
    assert sc._strip_unsafe_text_chars("https://ex.com/@alice/r?t=1#f") == "https://ex.com/@alice/r"
    assert sc._strip_unsafe_text_chars("https://ex.com:8080/@alice/r?t=1#f") == "https://ex.com:8080/@alice/r"
    assert (
        sc._strip_unsafe_text_chars("https://ex.com:8080/@alice.bsky.social/r?t=1#f")
        == "https://ex.com:8080/@alice.bsky.social/r"
    )
    assert sc._strip_unsafe_text_chars("https://myhost:8080/@alice/r?t=1#f") == "https://myhost:8080/@alice/r"
    assert (
        sc._strip_unsafe_text_chars("https://ex.com:8080/users/foo@bar.com/profile?t=1#f")
        == "https://ex.com:8080/users/foo@bar.com/profile"
    )
    assert (
        sc._strip_unsafe_text_chars("https://localhost:8080/users/foo@bar.com/profile?t=1#f")
        == "https://localhost:8080/users/foo@bar.com/profile"
    )

    monkeypatch.setattr(sc.dev, "resolve_ssh_host", lambda _h: "oneui-device")
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: type(
            "R",
            (),
            {"returncode": 1, "stdout": "err\x1b[31m ", "stderr": "https://u:pw@ex.com/?tok=s#f"},
        )(),
    )
    assert sc.ssh_presence("oneui-device", "on", "lbl", "Auto") == (1, "err https://ex.com/")


@pytest.mark.parametrize("bad_shell", [True, 1, "yes", None])
def test_run_refuses_non_false_shell(monkeypatch, bad_shell):
    monkeypatch.setattr(
        sc.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("subprocess must not run")),
    )
    with pytest.raises(ValueError, match="shell"):
        sc._run(["echo", "hi"], shell=bad_shell, timeout=10)


def test_run_forces_shell_false(monkeypatch):
    captured = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["kw"] = kw
        return type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

    monkeypatch.setattr(sc.subprocess, "run", fake_run)
    assert sc._run(["echo", "hi"], timeout=10) is not None
    assert captured["kw"]["shell"] is False
    assert sc._run(["echo", "hi"], shell=False, timeout=10) is not None
    assert captured["kw"]["shell"] is False


@pytest.mark.parametrize("bad_val", [None, True, False, 123, b"hi"])
def test_shell_quote_rejects_non_str(bad_val):
    with pytest.raises(TypeError):
        sc._shell_quote(bad_val)


@pytest.mark.parametrize(
    "bad_comp",
    [
        "../..",
        "../com.example",
        "com.example/..",
        "com..example/.Act",
        "./.",
        "com.example/.",
        "com.example/Foo.",
        "com.a/$x",
        "com.a/.$x",
        "com.a/Foo$",
        "com.a/Foo$$Bar",
        "com.a$b/.C",
    ],
)
def test_is_valid_android_component_rejects_traversal(bad_comp):
    assert sc._is_valid_android_component(bad_comp) is False


def test_is_valid_android_component_accepts_valid_component():
    assert sc._is_valid_android_component("com.discord/.MainActivity") is True
    assert (
        sc._is_valid_android_component(
            "com.google.android.youtube/com.google.android.youtube.app.honeycomb.Shell$HomeActivity"
        )
        is True
    )
    assert sc._is_valid_android_component("com.example/.Outer$Inner$1") is True


def test_inner_class_component_foreground_and_shlex_quoting(monkeypatch):
    comp = "com.google.android.youtube/com.google.android.youtube.app.honeycomb.Shell$HomeActivity"
    quoted = "'%s'" % comp
    dumpsys = "  mCurrentFocus=Window{abc u0 %s}\n" % comp
    monkeypatch.setattr(sc, "mac_adb_shell", lambda *_a, **_k: (0, dumpsys))
    assert sc.get_foreground_component("serial-1") == comp

    calls = []

    def spy_shell(*args, **_k):
        calls.append(args)
        return (1, "") if len(calls) == 1 else (0, "")

    assert sc.restore_foreground("serial-1", comp, shell_fn=spy_shell) is True
    assert calls == [
        ("am", "start", "--activity-single-top", "--activity-brought-to-front", "-n", quoted),
        ("am", "start", "-n", quoted),
    ]


def test_set_default_ime_quotes_inner_class_component(monkeypatch):
    ime = "com.example/.Ime$Sub"
    quoted = "'%s'" % ime
    calls = []

    def fake_shell(serial, *args, **_k):
        calls.append((serial, args))
        if args == ("settings", "get", "secure", "default_input_method"):
            return 0, ime + "\n"
        return 0, ""

    monkeypatch.setattr(sc, "mac_adb_shell", fake_shell)
    assert sc.set_default_ime("serial-1", ime) is True
    assert calls == [
        ("serial-1", ("ime", "enable", quoted)),
        ("serial-1", ("settings", "put", "secure", "default_input_method", quoted)),
        ("serial-1", ("settings", "get", "secure", "default_input_method")),
    ]


def test_enter_session_sanitizes_host_in_errors(monkeypatch, tmp_path):
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_DIR", str(tmp_path / "dsc"))
    monkeypatch.setenv("DEVICE_SCREEN_CONTROL_PROJECT", "stayturgid")
    monkeypatch.setattr(sc.dev, "device_row", lambda *a, **k: None)
    monkeypatch.setattr(sc.dev, "resolve_adb", lambda *a, **k: "serial-1")
    monkeypatch.setattr(sc, "_run", lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    monkeypatch.setattr(sc, "lock_portrait_orientation", lambda _s: None)
    monkeypatch.setattr(sc.uc, "clear_ui_obstructions", lambda *a, **k: [])
    monkeypatch.setattr(sc, "get_default_ime", lambda _s: "com.example/.Ime")

    dirty_host = "bad\x1b[31m\u202ehost"
    session = sc.ScreenControlSession(dirty_host)
    with pytest.raises(sc.ScreenControlError) as ei:
        session.__enter__()
    msg = str(ei.value)
    assert msg == "request-screen failed on badhost (rc=127): invalid ssh host"
    assert "\x1b" not in msg
    assert "\u202e" not in msg

    monkeypatch.setattr(sc, "ssh_presence", lambda *a, **k: (75, ""))
    session_denied = sc.ScreenControlSession(dirty_host)
    with pytest.raises(sc.ScreenControlError) as ei_denied:
        session_denied.__enter__()
    assert str(ei_denied.value) == "screen control denied on badhost"

    monkeypatch.setattr(sc, "set_inversion", lambda _s, _en: True)
    monkeypatch.setattr(sc, "ssh_presence", lambda *a, **k: (127, "err\x1b[31m\u202e"))
    session_on = sc.ScreenControlSession(dirty_host, skip_request=True)
    with pytest.raises(sc.ScreenControlError) as ei_on:
        session_on.__enter__()
    assert str(ei_on.value) == "agent-presence on failed on badhost (rc=127): err"
