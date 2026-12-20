"""Unit tests for control/bin/harden_fleet_apps.py."""

from __future__ import annotations

import importlib.util
import json
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO / "control" / "bin" / "harden_fleet_apps.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("harden_fleet_apps", SCRIPT_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["harden_fleet_apps"] = module
    spec.loader.exec_module(module)
    return module


hfa = _load_module()


def test_load_profiles_valid_list(tmp_path, monkeypatch):
    profiles_file = tmp_path / "profiles.json"
    expected = [{"package": "com.termux", "battery_unrestricted": True}]
    profiles_file.write_text(json.dumps(expected))
    monkeypatch.setattr(hfa, "PROFILES_JSON", profiles_file)

    assert hfa.load_profiles() == expected


def test_load_profiles_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(hfa, "PROFILES_JSON", tmp_path / "missing.json")

    with pytest.raises(SystemExit, match="missing"):
        hfa.load_profiles()


def test_load_profiles_unreadable_oserror(tmp_path, monkeypatch):
    profiles_file = tmp_path / "profiles.json"
    profiles_file.write_text("[]")
    monkeypatch.setattr(hfa, "PROFILES_JSON", profiles_file)

    def fail_read_text(self, *args, **kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr(Path, "read_text", fail_read_text)

    with pytest.raises(SystemExit, match="cannot read.*permission denied"):
        hfa.load_profiles()


def test_load_profiles_invalid_json(tmp_path, monkeypatch):
    profiles_file = tmp_path / "profiles.json"
    profiles_file.write_text("{not valid json")
    monkeypatch.setattr(hfa, "PROFILES_JSON", profiles_file)

    with pytest.raises(SystemExit, match="invalid JSON"):
        hfa.load_profiles()


def test_load_profiles_non_list_json(tmp_path, monkeypatch):
    profiles_file = tmp_path / "profiles.json"
    profiles_file.write_text("{}")
    monkeypatch.setattr(hfa, "PROFILES_JSON", profiles_file)

    with pytest.raises(SystemExit, match="expected JSON list"):
        hfa.load_profiles()


def test_adb_run_replaces_adb_without_mutating_caller_cmd_and_sets_defaults(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

    monkeypatch.setattr(hfa.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(hfa.subprocess, "run", fake_run)

    cmd = ["adb", "devices"]
    rc, out, err = hfa.adb_run(cmd)

    assert cmd == ["adb", "devices"]
    assert seen["argv"] == ["/custom/bin/adb", "devices"]
    assert seen["kwargs"] == {
        "capture_output": True,
        "text": True,
        "timeout": hfa.ADB_RUN_TIMEOUT_SEC,
        "check": False,
    }
    assert (rc, out, err) == (0, "ok\n", "")


def test_adb_run_respects_custom_timeout_and_check(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(hfa.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(hfa.subprocess, "run", fake_run)

    rc, out, err = hfa.adb_run(["adb", "shell", "true"], timeout=7, check=True)

    assert (rc, out, err) == (0, "", "")
    assert seen["kwargs"]["timeout"] == 7
    assert seen["kwargs"]["check"] is True


def test_adb_run_timeout_expired_returns_124(monkeypatch):
    def fake_run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(hfa.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(hfa.subprocess, "run", fake_run)

    rc, out, err = hfa.adb_run(["adb", "shell", "sleep", "99"], timeout=5)

    assert rc == 124
    assert out == ""
    assert err == "adb timed out after 5s"


def test_adb_run_oserror_returns_1(monkeypatch):
    def fake_run(argv, **kwargs):
        raise OSError("No such file or directory")

    monkeypatch.setattr(hfa.dev, "adb_bin", lambda: "/missing/adb")
    monkeypatch.setattr(hfa.subprocess, "run", fake_run)

    rc, out, err = hfa.adb_run(["adb", "devices"])

    assert rc == 1
    assert out == ""
    assert err == "No such file or directory"


def test_run_command_splits_string_and_passes_list(monkeypatch):
    calls = []

    def fake_adb_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return 0, "", ""

    monkeypatch.setattr(hfa, "adb_run", fake_adb_run)

    hfa.run_command("adb shell echo hi", timeout=9)
    raw_list = ["adb", "devices"]
    hfa.run_command(raw_list, timeout=11)

    assert calls == [
        (["adb", "shell", "echo", "hi"], {"timeout": 9}),
        (raw_list, {"timeout": 11}),
    ]
    assert calls[1][0] is raw_list


def test_summarize_prints_skips_and_changes_omitting_already_and_skipped_items(capsys):
    results = [
        {"package": "com.missing", "status": "skipped"},
        {
            "package": "com.termux",
            "items": [
                {"kind": "deviceidle", "status": "already"},
                {"kind": "appops", "op": "RUN_IN_BACKGROUND", "status": "skipped"},
                {"kind": "appops", "op": "RUN_ANY_IN_BACKGROUND", "status": "set"},
                {"kind": "permission", "permission": "android.permission.CAMERA", "status": "granted"},
            ],
        },
    ]

    hfa.summarize(results)
    lines = capsys.readouterr().out.splitlines()

    assert lines == [
        "  skip com.missing (not installed)",
        "  com.termux appops RUN_ANY_IN_BACKGROUND -> set",
        "  com.termux permission android.permission.CAMERA -> granted",
    ]


def test_main_missing_argv_exits_2(capsys):
    rc = hfa.main([])

    assert rc == 2
    assert "usage: harden_fleet_apps.py" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("changed", "expected_phrase"),
    [
        (True, "applied changes"),
        (False, "already satisfied"),
    ],
)
def test_main_happy_path(monkeypatch, capsys, changed, expected_phrase):
    profiles = [{"package": "com.termux", "battery_unrestricted": True}]
    connect_calls = []
    apply_calls = []

    def fake_run(argv, **kwargs):
        connect_calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout="connected", stderr="")

    def fake_apply_profiles(runner, serial, loaded_profiles):
        apply_calls.append((runner, serial, loaded_profiles))
        return changed, [
            {
                "package": "com.termux",
                "items": [{"kind": "deviceidle", "status": "whitelisted" if changed else "already"}],
            }
        ]

    monkeypatch.setattr(hfa.dev, "resolve_adb", lambda alias: "10.0.0.2:5555")
    monkeypatch.setattr(hfa.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(hfa.subprocess, "run", fake_run)
    monkeypatch.setattr(hfa, "load_profiles", lambda: profiles)
    monkeypatch.setattr(hfa.fp, "apply_profiles", fake_apply_profiles)

    rc = hfa.main(["phone1"])
    captured = capsys.readouterr()

    assert rc == 0
    assert connect_calls == [
        (
            ["/custom/bin/adb", "connect", "10.0.0.2:5555"],
            {
                "capture_output": True,
                "text": True,
                "timeout": hfa.ADB_CONNECT_TIMEOUT_SEC,
                "check": False,
            },
        )
    ]
    assert apply_calls == [(hfa.run_command, "10.0.0.2:5555", profiles)]
    assert "Hardening 1 fleet app profile(s) on phone1..." in captured.out
    assert f"Fleet app hardening {expected_phrase} on phone1." in captured.out
    assert captured.err == ""


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(["/custom/bin/adb", "connect", "10.0.0.2:5555"], 15),
        OSError("adb not found"),
    ],
)
def test_main_adb_connect_error_warns_and_continues(monkeypatch, capsys, exc):
    profiles = [{"package": "com.termux"}]
    apply_calls = []

    def fake_run(argv, **kwargs):
        raise exc

    def fake_apply_profiles(runner, serial, loaded_profiles):
        apply_calls.append((runner, serial, loaded_profiles))
        return False, []

    monkeypatch.setattr(hfa.dev, "resolve_adb", lambda alias: "10.0.0.2:5555")
    monkeypatch.setattr(hfa.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(hfa.subprocess, "run", fake_run)
    monkeypatch.setattr(hfa, "load_profiles", lambda: profiles)
    monkeypatch.setattr(hfa.fp, "apply_profiles", fake_apply_profiles)

    rc = hfa.main(["phone1"])
    captured = capsys.readouterr()

    assert rc == 0
    assert f"WARNING: adb connect 10.0.0.2:5555 failed: {exc}" in captured.err
    assert apply_calls == [(hfa.run_command, "10.0.0.2:5555", profiles)]


def test_main_guard_keyboard_interrupt_exits_130(monkeypatch, capsys):
    def raise_interrupt(_alias):
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "argv", ["harden_fleet_apps.py", "phone1"])
    monkeypatch.setattr(hfa.dev, "resolve_adb", raise_interrupt)

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_path(str(SCRIPT_PATH), run_name="__main__")

    assert exc_info.value.code == 130
    assert "interrupted" in capsys.readouterr().err
