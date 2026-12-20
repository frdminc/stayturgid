"""Unit tests for control/bin/fix_hd8_google_stack.py."""

from __future__ import annotations

import importlib.util
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO / "control" / "bin" / "fix_hd8_google_stack.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("fix_hd8_google_stack", SCRIPT_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["fix_hd8_google_stack"] = module
    spec.loader.exec_module(module)
    return module


fhs = _load_module()


def _base_result(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "gms_version": 243_530_013,
        "play_version": 84_262_300,
        "gsf_version": "10-6494331",
        "whitelist": ["com.google.android.gms", "com.google.android.gsf"],
        "downgraded": False,
    }
    data.update(overrides)
    return data


def _patch_main_defaults(
    monkeypatch: pytest.MonkeyPatch,
    *,
    serial: str = "10.0.0.9:5555",
    result: dict[str, Any] | None = None,
    needs_gms: bool = False,
    needs_play: bool = False,
) -> tuple[list[str], list[tuple[list[str], dict[str, Any]]], list[tuple[Any, str, bool]]]:
    resolved_hosts: list[str] = []
    connect_calls: list[tuple[list[str], dict[str, Any]]] = []
    repair_calls: list[tuple[Any, str, bool]] = []

    def fake_resolve(host: str) -> str:
        resolved_hosts.append(host)
        return serial

    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        connect_calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout="connected\n", stderr="")

    def fake_repair(runner: Any, dev_serial: str, *, force: bool = False) -> dict[str, Any]:
        repair_calls.append((runner, dev_serial, force))
        return result if result is not None else _base_result()

    monkeypatch.setattr(fhs.dev, "resolve_adb", fake_resolve)
    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)
    monkeypatch.setattr(fhs.hgs, "repair_if_needed", fake_repair)
    monkeypatch.setattr(fhs.hgs, "needs_gms_downgrade", lambda _v: needs_gms)
    monkeypatch.setattr(fhs.hgs, "needs_play_downgrade", lambda _v: needs_play)
    return resolved_hosts, connect_calls, repair_calls


def test_run_command_substitutes_adb_without_mutating_caller_list(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)

    cmd = ["adb", "devices"]
    rc, out, err = fhs.run_command(cmd)

    assert cmd == ["adb", "devices"]
    assert seen["argv"] == ["/custom/bin/adb", "devices"]
    assert seen["kwargs"] == {
        "capture_output": True,
        "text": True,
        "timeout": fhs.ADB_RUN_TIMEOUT_SEC,
        "check": False,
    }
    assert (rc, out, err) == (0, "ok\n", "")


def test_run_command_splits_string_and_substitutes_adb(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        seen["argv"] = argv
        return SimpleNamespace(returncode=0, stdout=None, stderr=None)

    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)

    rc, out, err = fhs.run_command("adb shell echo hi")

    assert seen["argv"] == ["/custom/bin/adb", "shell", "echo", "hi"]
    assert (rc, out, err) == (0, "", "")


@pytest.mark.parametrize("cmd", [["echo", "hi"], []])
def test_run_command_passes_non_adb_and_empty_command(monkeypatch: pytest.MonkeyPatch, cmd: list[str]) -> None:
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        seen["argv"] = argv
        return SimpleNamespace(returncode=0, stdout="out", stderr="err")

    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: pytest.fail("adb_bin should not be called"))
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)

    rc, out, err = fhs.run_command(cmd)

    assert seen["argv"] == cmd
    assert seen["argv"] is not cmd
    assert (rc, out, err) == (0, "out", "err")


def test_run_command_respects_caller_timeout_and_check(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)

    rc, out, err = fhs.run_command(["adb", "shell", "true"], timeout=7, check=True)

    assert (rc, out, err) == (0, "", "")
    assert seen["kwargs"]["timeout"] == 7
    assert seen["kwargs"]["check"] is True


@pytest.mark.parametrize(
    ("raw_out", "raw_err", "expected_out", "expected_err"),
    [
        (None, None, "", "command timed out after 5s"),
        (b"partial\xff", b"err bytes", "partial\ufffd", "err bytes"),
        ("partial out", "partial err", "partial out", "partial err"),
        (b"only out", b"", "only out", "command timed out after 5s"),
    ],
)
def test_run_command_timeout_expired_normalizes_output_and_returns_124(
    monkeypatch: pytest.MonkeyPatch,
    raw_out: str | bytes | None,
    raw_err: str | bytes | None,
    expected_out: str,
    expected_err: str,
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=raw_out, stderr=raw_err)

    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: "/custom/bin/adb")
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)

    rc, out, err = fhs.run_command(["adb", "shell", "sleep", "99"], timeout=5)

    assert (rc, out, err) == (124, expected_out, expected_err)


def test_run_command_oserror_returns_1(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        raise OSError("No such file or directory")

    monkeypatch.setattr(fhs.dev, "adb_bin", lambda: "/missing/adb")
    monkeypatch.setattr(fhs.subprocess, "run", fake_run)

    rc, out, err = fhs.run_command(["adb", "devices"])

    assert (rc, out, err) == (1, "", "No such file or directory")


def test_main_defaults_to_fireos_device_ok_no_reinstall(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    resolved_hosts, connect_calls, repair_calls = _patch_main_defaults(monkeypatch)

    rc = fhs.main([])
    captured = capsys.readouterr()

    assert rc == 0
    assert resolved_hosts == ["fireos-device"]
    assert connect_calls == [
        (
            ["/custom/bin/adb", "connect", "10.0.0.9:5555"],
            {
                "capture_output": True,
                "text": True,
                "timeout": fhs.ADB_CONNECT_TIMEOUT_SEC,
                "check": False,
            },
        )
    ]
    assert repair_calls == [(fhs.run_command, "10.0.0.9:5555", False)]
    assert "warning:" not in captured.err
    assert "OK — pinned stack (no reinstall needed)" in captured.out
    assert "doze whitelist: com.google.android.gms, com.google.android.gsf" in captured.out


def test_main_non_fireos_device_warns_and_continues(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    resolved_hosts, _connect_calls, repair_calls = _patch_main_defaults(monkeypatch)

    rc = fhs.main(["other-device"])
    captured = capsys.readouterr()

    assert rc == 0
    assert resolved_hosts == ["other-device"]
    assert repair_calls == [(fhs.run_command, "10.0.0.9:5555", False)]
    assert "warning: this repair targets Fire OS; continuing for other-device" in captured.err


@pytest.mark.parametrize(
    "exc",
    [
        RuntimeError("device offline"),
        ValueError("invalid alias"),
        OSError("config unreadable"),
    ],
)
def test_main_resolve_adb_error_returns_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: Exception
) -> None:
    def fail_resolve(_host: str) -> str:
        raise exc

    monkeypatch.setattr(fhs.dev, "resolve_adb", fail_resolve)
    monkeypatch.setattr(fhs.subprocess, "run", lambda *a, **k: pytest.fail("adb connect must not run"))
    monkeypatch.setattr(fhs.hgs, "repair_if_needed", lambda *a, **k: pytest.fail("repair_if_needed must not run"))

    rc = fhs.main(["fireos-device"])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.err == f"ERROR: {exc}\n"


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(["/custom/bin/adb", "connect", "10.0.0.9:5555"], 15),
        OSError("adb not found"),
    ],
)
def test_main_adb_connect_error_warns_and_continues(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: Exception
) -> None:
    _resolved_hosts, _connect_calls, repair_calls = _patch_main_defaults(monkeypatch)

    def fail_connect(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        raise exc

    monkeypatch.setattr(fhs.subprocess, "run", fail_connect)

    rc = fhs.main(["fireos-device"])
    captured = capsys.readouterr()

    assert rc == 0
    assert f"WARNING: adb connect 10.0.0.9:5555 failed: {exc}" in captured.err
    assert repair_calls == [(fhs.run_command, "10.0.0.9:5555", False)]


def test_main_downgraded_success_returns_0(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    result = _base_result(
        downgraded=True,
        install={
            "gms": {"splits": 4, "rc": 0},
            "play": {"splits": 2, "rc": 0},
        },
    )
    _patch_main_defaults(monkeypatch, result=result)

    rc = fhs.main(["fireos-device"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "reinstalled GMS (4 splits) rc=0" in captured.out
    assert "reinstalled Play (2 splits) rc=0" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize(
    ("gms_rc", "play_rc"),
    [
        (1, 0),
        (0, 2),
    ],
)
def test_main_downgraded_install_failure_returns_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    gms_rc: int,
    play_rc: int,
) -> None:
    result = _base_result(
        downgraded=True,
        install={
            "gms": {"splits": 4, "rc": gms_rc},
            "play": {"splits": 2, "rc": play_rc},
        },
    )
    _patch_main_defaults(monkeypatch, result=result)

    rc = fhs.main(["fireos-device"])
    captured = capsys.readouterr()

    assert rc == 1
    assert "install error" in captured.err


@pytest.mark.parametrize(
    ("needs_gms", "needs_play"),
    [
        (True, False),
        (False, True),
    ],
)
def test_main_still_out_of_range_returns_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    needs_gms: bool,
    needs_play: bool,
) -> None:
    _patch_main_defaults(monkeypatch, needs_gms=needs_gms, needs_play=needs_play)

    rc = fhs.main(["fireos-device"])
    captured = capsys.readouterr()

    assert rc == 1
    assert "still out of range after repair attempt" in captured.out


def test_main_forwards_force_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    _resolved_hosts, _connect_calls, repair_calls = _patch_main_defaults(monkeypatch)

    rc = fhs.main(["fireos-device", "--force"])

    assert rc == 0
    assert repair_calls == [(fhs.run_command, "10.0.0.9:5555", True)]


def test_main_guard_keyboard_interrupt_exits_130(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_interrupt(_host: str) -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "argv", ["fix_hd8_google_stack.py"])
    monkeypatch.setattr(fhs.dev, "resolve_adb", raise_interrupt)

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_path(str(SCRIPT_PATH), run_name="__main__")

    assert exc_info.value.code == 130
