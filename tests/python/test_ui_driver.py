"""Unit tests for control/lib/ui_driver.py (Handsets helper)."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))

import ui_driver as ud


def test_port_for_defaults():
    assert ud.port_for("oneui-device") == 9013
    assert ud.port_for("fireos-device") == 9012
    assert ud.port_for("stock-android-device") == 9014
    assert ud.port_for("unknown") == 9011


def test_port_for_env_override(monkeypatch):
    monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", "9123")
    assert ud.port_for("oneui-device") == 9123


def test_handsets_available_false_when_missing(monkeypatch):
    monkeypatch.setattr(ud, "HS_BIN", "/no/such/hs")
    monkeypatch.setattr(ud, "HS_JAR", "/no/such/hs.jar")
    assert ud.handsets_available() is False


def test_session_start_pushes_and_forwards(monkeypatch, tmp_path):
    hs = tmp_path / "hs"
    jar = tmp_path / "hs.jar"
    hs.write_text("#!/bin/sh\n")
    jar.write_text("jar")
    monkeypatch.setattr(ud, "HS_BIN", str(hs))
    monkeypatch.setattr(ud, "HS_JAR", str(jar))

    calls: list[list[str]] = []

    def fake_run(cmd, timeout=30):
        calls.append(list(cmd))
        # Pretend ping succeeds once hs is invoked with ping
        if "ping" in cmd:
            return SimpleNamespace(returncode=0, stdout="ok", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(ud, "_run", fake_run)
    session = ud.HandsetsSession("SERIAL", alias="oneui-device", port=9013)
    session.start()
    assert session.active
    joined = [" ".join(c) for c in calls]
    assert any("push" in j and "hs.jar" in j for j in joined)
    assert any("forward" in j and "9013" in j for j in joined)
    assert any("app_process" in j for j in joined)
    session.stop()
    assert session.active is False


_SAMPLE_DRAWER_UI = """\
-    TextView              "Accessibility service"  #title  342,250
tap  Switch                #sw  669,250  [check]
-    TextView              "Foreground service"  #title  342,363
tap  Switch                #sw  669,363  [check]
-    TextView              "Shizuku access"  #title  342,2194
tap  Switch                #sw  669,2189  [check checked]
"""


def test_parse_switch_from_ui_checked_and_coords():
    session = ud.HandsetsSession("SERIAL", alias="oneui-device", port=9013)
    session.active = True
    got = session._parse_switch_from_ui("Shizuku access", _SAMPLE_DRAWER_UI)
    assert got == (True, 669, 2189)
    got_off = session._parse_switch_from_ui("Accessibility service", _SAMPLE_DRAWER_UI)
    assert got_off == (False, 669, 250)


def test_parse_switch_missing_label():
    session = ud.HandsetsSession("SERIAL", alias="oneui-device", port=9013)
    session.active = True
    assert session._parse_switch_from_ui("No such row", _SAMPLE_DRAWER_UI) is None


_SAMPLE_AURORA_UPDATES_UI = """\
-    TextView     "Filter F-Droid apps"  #title  219,705
-    Switch       #switchWidget  969,735  [check checked]
-    TextView     "Filter apps from other sources"  #title  333,928
-    Switch       #switchWidget  969,980  [check checked]
-    Switch       #switchWidget  969,1360  [check]
"""


def test_parse_switch_aurora_preference_rows():
    session = ud.HandsetsSession("SERIAL", alias="stock-android-device", port=9014)
    session.active = True
    assert session._parse_switch_from_ui("Filter F-Droid apps", _SAMPLE_AURORA_UPDATES_UI) == (True, 969, 735)
    assert session._parse_switch_from_ui("Filter apps from other sources", _SAMPLE_AURORA_UPDATES_UI) == (
        True,
        969,
        980,
    )


def test_try_handsets_yields_none_when_missing(monkeypatch):
    monkeypatch.setattr(ud, "handsets_available", lambda: False)
    with ud.try_handsets("SERIAL", "oneui-device") as hs:
        assert hs is None


def _active_session() -> ud.HandsetsSession:
    session = ud.HandsetsSession("SERIAL", alias="oneui-device", port=9013)
    session.active = True
    return session


def _fake_result(returncode: object = 0, stdout: object = "", stderr: object = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def test_safe_home_rejects_bad_values_without_pwd_fallback(monkeypatch):
    import pwd

    def fail_pwd(_uid: int) -> object:
        raise AssertionError("pwd.getpwuid must not be called")

    monkeypatch.setattr(pwd, "getpwuid", fail_pwd)

    import pytest

    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(ud.UiDriverError):
        ud._safe_home()

    bad_homes = [
        "",
        "   ",
        " /opt/test-user",
        "/opt/test-user ",
        "relative/home",
        "/opt/test-user\n",
        "/opt/test-user\x00x",
        "/opt/test-\u202euser",
        "/opt/test-\ud800user",
    ]
    for bad in bad_homes:
        monkeypatch.setattr(ud.os, "environ", {"HOME": bad})
        with pytest.raises(ud.UiDriverError):
            ud._safe_home()

    monkeypatch.setattr(ud.os, "environ", {"HOME": "/opt/test-valid"})
    assert ud._safe_home() == "/opt/test-valid"


def test_import_safe_when_home_unset_and_rejects_unsafe_tool_env(monkeypatch):
    import importlib
    import os
    import subprocess

    env = {"PATH": os.environ.get("PATH", "")}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "import ui_driver as ud; "
                "assert ud.HS_BIN == ''; assert ud.HS_JAR == ''; "
                "assert ud.handsets_available() is False"
            ),
            str(REPO / "control" / "lib"),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout

    import pytest

    orig_environ = ud.os.environ
    for env_name in ("STAYTURGID_HANDSETS_BIN", "STAYTURGID_HANDSETS_JAR"):
        for bad in ("/opt/hs\x00x", "/opt/hs\n", "/opt/\u202ehs", "/opt/\ud800hs", " /opt/hs", "-hs"):
            monkeypatch.setattr(ud.os, "environ", {"HOME": "/opt/test-valid", env_name: bad})
            with pytest.raises(ud.UiDriverError):
                ud._resolve_tool_path(env_name, "hs")

    try:
        monkeypatch.setattr(ud.os, "environ", {"HOME": "/opt/test-valid", "STAYTURGID_HANDSETS_BIN": "/opt/\u202ehs"})
        with pytest.raises(RuntimeError) as exc_info:
            importlib.reload(ud)
        assert type(exc_info.value).__name__ == "UiDriverError"
    finally:
        monkeypatch.setattr(ud.os, "environ", orig_environ)
        importlib.reload(ud)

    monkeypatch.setattr(ud, "HS_BIN", "/bad\x00hs")
    monkeypatch.setattr(ud, "HS_JAR", "/bad\x00hs.jar")
    assert ud.handsets_available() is False
    session = _active_session()
    with pytest.raises(ud.UiDriverError):
        session.hs("ui")


def test_port_for_rejects_invalid_env_and_bool(monkeypatch):
    import pytest

    invalid_values = [
        "0",
        "-1",
        "+9012",
        "65536",
        "99999",
        "100000",
        "00080",
        "9_012",
        " 9012",
        "9012 ",
        "9012\n",
        "abc",
        "True",
        "False",
        "٩٠١٢",
        "9" * 10000,
        "   ",
    ]
    for bad in invalid_values:
        monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", bad)
        with pytest.raises(ud.UiDriverError):
            ud.port_for("oneui-device")

    for bad_obj in (True, False, 9012):
        monkeypatch.setattr(ud.os, "environ", {"STAYTURGID_HANDSETS_PORT": bad_obj})
        with pytest.raises(ud.UiDriverError):
            ud.port_for("oneui-device")

    monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", "")
    assert ud.port_for("oneui-device") == 9013
    monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", "1")
    assert ud.port_for("oneui-device") == 1
    monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", "65535")
    assert ud.port_for("oneui-device") == 65535

    with pytest.raises(ud.UiDriverError):
        ud.port_for("bad\u202ealias")


def test_run_validation_kwargs_and_error_wrapping(monkeypatch):
    import subprocess

    import pytest

    captured: dict[str, object] = {}

    def fake_subprocess_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(ud.subprocess, "run", fake_subprocess_run)
    res = ud._run(("echo", "hi"), timeout=12)
    assert res.returncode == 0
    assert captured["cmd"] == ["echo", "hi"]
    kw = captured["kwargs"]
    assert isinstance(kw, dict)
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["capture_output"] is True
    assert kw["text"] is True
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"
    assert kw["check"] is False
    assert kw["timeout"] == 12.0

    for bad_cmd in ([], (), "echo hi", ["echo", "a\x00b"], ["echo", 123], [""], ["   "]):
        with pytest.raises(ud.UiDriverError):
            ud._run(bad_cmd)

    for bad_timeout in (True, False, 0, 0.0, -1, float("nan"), float("inf"), float("-inf"), 86400.1, 10**400, "5"):
        with pytest.raises(ud.UiDriverError):
            ud._run(["echo"], timeout=bad_timeout)

    for exc in (
        OSError("boom\x1b[31m"),
        ValueError("bad\u202eval"),
        OverflowError("too big"),
        subprocess.TimeoutExpired(["echo"], 1.0),
    ):

        def raise_exc(cmd, **kwargs):
            raise exc

        monkeypatch.setattr(ud.subprocess, "run", raise_exc)
        with pytest.raises(ud.UiDriverError) as exc_info:
            ud._run(["echo"], timeout=1.0)
        msg = str(exc_info.value)
        assert "\x1b" not in msg
        assert "\u202e" not in msg


def test_session_init_validation():
    import pytest

    for bad_serial in ("", "-s", "--help", "a b", "a\tb", "a\x00b", "a\nb", "a\u202eb", "a\ud800b"):
        with pytest.raises(ud.UiDriverError):
            ud.HandsetsSession(bad_serial, port=9013)

    for bad_alias in ("   ", " lead", "trail ", "a\x00b", "a\nb", "a\u202eb", "a\ud800b", None):
        with pytest.raises(ud.UiDriverError):
            ud.HandsetsSession("SERIAL", alias=bad_alias, port=9013)

    for bad_port in (True, False, 0, -1, 65536, 10**400, 9013.0, "9013"):
        with pytest.raises(ud.UiDriverError):
            ud.HandsetsSession("SERIAL", alias="oneui-device", port=bad_port)


def test_session_timeout_ms_and_input_validation(monkeypatch):
    import pytest

    session = _active_session()
    monkeypatch.setattr(session, "hs", lambda *a, **k: _fake_result(0, "", ""))

    for bad_ms in (True, False, 0, -1, 86_400_001, 10**400, 100.0, "100"):
        with pytest.raises(ud.UiDriverError):
            session.tap_text("OK", timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.tap_desc("OK", timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.tap_id("pkg:id/ok", timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.find_text("OK", timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.wait_text("OK", timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.tap_any_text(timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.switch_near_label("OK", timeout_ms=bad_ms)
        with pytest.raises(ud.UiDriverError):
            session.tap_switch_for_label("OK", timeout_ms=bad_ms)

    for bad_val in ("", "   ", "a\x00b", "a\nb", "a\u202eb", "a\ud800b"):
        with pytest.raises(ud.UiDriverError):
            session.tap_text(bad_val)
        with pytest.raises(ud.UiDriverError):
            session.tap_desc(bad_val)
        with pytest.raises(ud.UiDriverError):
            session.tap_id(bad_val)
        with pytest.raises(ud.UiDriverError):
            session.find_text(bad_val)
        with pytest.raises(ud.UiDriverError):
            session.switch_near_label(bad_val)
        with pytest.raises(ud.UiDriverError):
            session.tap_switch_for_label(bad_val)
        with pytest.raises(ud.UiDriverError):
            session.go(bad_val)

    for flag in ("-x", "--timeout"):
        with pytest.raises(ud.UiDriverError):
            session.tap_text(flag)
        with pytest.raises(ud.UiDriverError):
            session.tap_desc(flag)
        with pytest.raises(ud.UiDriverError):
            session.tap_id(flag)
        with pytest.raises(ud.UiDriverError):
            session.go(flag)

    for bad_dir in ("sideways", "UP", "", "--help"):
        with pytest.raises(ud.UiDriverError):
            session.swipe(bad_dir)


def test_selector_escaping_and_normal_selectors_unchanged(monkeypatch):
    session = _active_session()
    calls: list[tuple[tuple[str, ...], float]] = []

    def fake_hs(*args: str, timeout: float = 20) -> SimpleNamespace:
        calls.append((args, timeout))
        return _fake_result(1, "", "")

    monkeypatch.setattr(session, "hs", fake_hs)

    session.tap_desc("Settings")
    assert [c[0][1] for c in calls] == [
        "Settings",
        '*:has-text("Settings")',
        '*[desc="Settings"]',
        '*[content-desc="Settings"]',
    ]

    calls.clear()
    injected = 'a\\"]b'
    session.tap_desc(injected)
    assert [c[0][1] for c in calls] == [
        '*:has-text("a\\\\\\"]b")',
        '*[desc="a\\\\\\"]b"]',
        '*[content-desc="a\\\\\\"]b"]',
    ]

    calls.clear()
    session.tap_id("com.example:id/save_btn")
    assert [c[0][1] for c in calls] == [
        "#save_btn",
        '*[id="com.example:id/save_btn"]',
        '*[resource-id="com.example:id/save_btn"]',
    ]

    calls.clear()
    session.tap_id('com.example:id/a"]b')
    assert [c[0][1] for c in calls] == [
        '*[id="com.example:id/a\\"]b"]',
        '*[resource-id="com.example:id/a\\"]b"]',
    ]

    calls.clear()
    session.find_text('say "hi" \\ bye')
    assert [c[0][1] for c in calls] == [
        'TextView:has-text("say \\"hi\\" \\\\ bye")',
        '*:has-text("say \\"hi\\" \\\\ bye")',
    ]

    calls.clear()
    session.switch_near_label('a"b')
    assert calls[1][0][1] == 'Switch:near(TextView[text="a\\"b"], 400)'

    calls.clear()
    assert session.tap_switch_for_label("-5 dB", timeout_ms=86_400_000) is False
    assert calls[1][0][1] == 'Switch:near(TextView[text="-5 dB"], 400)'
    assert len(calls) == 2

    calls.clear()
    monkeypatch.setattr(session, "switch_coords", lambda _label: (100, 200))
    monkeypatch.setattr(session, "hs", lambda *args, timeout=20: calls.append((args, timeout)) or _fake_result(0))
    assert session.tap_switch_for_label("Label", timeout_ms=86_400_000) is True
    assert calls[0][1] == 86400.0


def test_strict_returncode_and_non_str_outputs(monkeypatch, tmp_path):
    import pytest

    session = _active_session()
    for bad_rc in (False, 0.0, "0", None):
        monkeypatch.setattr(session, "hs", lambda *a, rc=bad_rc, **k: _fake_result(rc, b"bytes", b"err"))
        assert session.tap_text("OK") is False
        assert session.tap_desc("OK") is False
        assert session.tap_id("pkg:id/ok") is False
        assert session.find_text("OK") is False
        assert session.ui() == ""
        assert session.swipe("up") is False
        assert session.go("home") is False
        assert session.switch_near_label("OK") == (None, False)
        assert session.tap_switch_for_label("OK") is False

    monkeypatch.setattr(session, "hs", lambda *a, **k: SimpleNamespace(stdout="no rc"))
    assert session.tap_text("OK") is False
    assert session.ui() == ""

    monkeypatch.setattr(session, "hs", lambda *a, **k: _fake_result(0, b"not-str", None))
    assert session.ui() == ""
    assert session.switch_near_label("OK") == (None, False)

    hs = tmp_path / "hs"
    jar = tmp_path / "hs.jar"
    hs.write_text("#!/bin/sh\n")
    jar.write_text("jar")
    monkeypatch.setattr(ud, "HS_BIN", str(hs))
    monkeypatch.setattr(ud, "HS_JAR", str(jar))

    def fake_push_false_rc(cmd, timeout=30):
        if "push" in cmd:
            return _fake_result(False, "", "bad\x1b[31m\u202eerr")
        return _fake_result(0, "", "")

    monkeypatch.setattr(ud, "_run", fake_push_false_rc)
    with pytest.raises(ud.UiDriverError) as exc_info:
        session.start()
    assert "\x1b" not in str(exc_info.value)
    assert "\u202e" not in str(exc_info.value)


def test_wait_text_and_start_use_monotonic_clock(monkeypatch, tmp_path):
    import pytest

    session = _active_session()
    clock = [100.0]

    def fake_monotonic() -> float:
        return clock[0]

    def fail_wall_time() -> float:
        raise AssertionError("time.time must not be used for deadlines")

    def fake_sleep(dt: float) -> None:
        clock[0] += dt

    monkeypatch.setattr(ud.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(ud.time, "time", fail_wall_time)
    monkeypatch.setattr(ud.time, "sleep", fake_sleep)
    monkeypatch.setattr(session, "find_text", lambda *_a, **_k: False)

    assert session.wait_text("Missing", timeout_ms=500) is False
    assert clock[0] == 100.5

    hs = tmp_path / "hs"
    jar = tmp_path / "hs.jar"
    hs.write_text("#!/bin/sh\n")
    jar.write_text("jar")
    monkeypatch.setattr(ud, "HS_BIN", str(hs))
    monkeypatch.setattr(ud, "HS_JAR", str(jar))

    def fake_run_ping_fail(cmd, timeout=30):
        if "ping" in cmd:
            return _fake_result(1, "", "not ready")
        return _fake_result(0, "", "")

    clock[0] = 200.0
    monkeypatch.setattr(ud, "_run", fake_run_ping_fail)
    with pytest.raises(ud.UiDriverError, match="did not become ready"):
        session.start()
    assert clock[0] == 212.0
