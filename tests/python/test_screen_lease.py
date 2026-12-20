"""Unit tests for control/bin/screen_lease.py (mocked DSCL and device helpers)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]


def _load_module() -> Any:
    path = REPO / "control" / "bin" / "screen_lease.py"
    spec = importlib.util.spec_from_file_location("screen_lease", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["screen_lease"] = module
    spec.loader.exec_module(module)
    return module


sl = _load_module()


def _install_fake_dev(
    monkeypatch: pytest.MonkeyPatch,
    *,
    serial: object = None,
    row: object = None,
    resolve_exc: BaseException | None = None,
    row_exc: BaseException | None = None,
) -> None:
    def fake_resolve(device: str) -> object:
        if resolve_exc is not None:
            raise resolve_exc
        return serial

    def fake_row(device: str) -> object:
        if row_exc is not None:
            raise row_exc
        return row

    monkeypatch.setattr(sl.dev, "resolve_adb", fake_resolve)
    monkeypatch.setattr(sl.dev, "device_row", fake_row)


def test_sys_path_insert_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    lib_dir = str(REPO / "control" / "lib")
    monkeypatch.setattr(sys, "path", [p for p in sys.path if p != lib_dir])
    assert sys.path.count(lib_dir) == 0
    _load_module()
    assert sys.path.count(lib_dir) == 1
    assert sys.path[0] == lib_dir
    _load_module()
    assert sys.path.count(lib_dir) == 1


@pytest.mark.parametrize(
    "device",
    [
        "stock-android-device",
        "oneui-device",
        "fireos-device",
        "R5CT1234567",
        "emulator-5554",
        "10.0.0.1:5555",
        "[::1]:5555",
        "[fe80::1%eth0]:5555",
        "[2001:db8::1]:5555",
        "adb-R5CT1234567-AbCdEf._adb-tls-connect._tcp",
        "phone.local:5555",
        "a" * 128,
    ],
)
def test_validate_device_accepts_valid_identifiers(device: str) -> None:
    assert sl._validate_device(device) == device


@pytest.mark.parametrize(
    "bad",
    [
        None,
        123,
        ["stock-android-device"],
        "",
        "   ",
        " stock-android-device",
        "stock-android-device ",
        "stock android",
        "stock\tdevice",
        "-device",
        "--help",
        "dev\n1",
        "dev\r1",
        "dev\x001",
        "dev\x1b[31m",
        "dev\x7f1",
        "foo/bar",
        "foo\\bar",
        "../device",
        "a..b",
        "a" * 129,
    ],
)
def test_validate_device_rejects_invalid_identifiers(bad: Any) -> None:
    with pytest.raises(ValueError):
        sl._validate_device(bad)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ui check", "ui check"),
        ("  padded  ", "padded"),
        ("bad\x1b[31m\nline\t\r\x00\x7fend", "bad [31m line    end"),
        ("a" * 250, "a" * 200),
        ("a" * 199 + "\x07" + "b", "a" * 199),
        ("", "manual"),
        ("   \t\n\x1b  ", "manual"),
        (None, "manual"),
        (42, "manual"),
        (["reason"], "manual"),
    ],
)
def test_sanitize_purpose(raw: object, expected: str) -> None:
    assert sl._sanitize_purpose(raw) == expected


def test_sanitize_line_handles_none_and_control_chars() -> None:
    assert sl._sanitize_line(None) == ""
    assert sl._sanitize_line("ok\x1b[2J\r\n\t\x00\x7fend") == "ok [2J     end"
    assert sl._sanitize_line(123) == "123"


def test_public_lease_filters_private_keys_and_non_mappings() -> None:
    assert sl._public_lease({"device": "d1", "_path": "secret", "_meta": 1, "purpose": "qa"}) == {
        "device": "d1",
        "purpose": "qa",
    }
    assert sl._public_lease(MappingProxyType({"a": 1, "_b": 2})) == {"a": 1}
    assert sl._public_lease(None) == {}
    assert sl._public_lease("not-a-dict") == {}
    assert sl._public_lease(["a", "b"]) == {}


def test_ids_deduplicates_and_filters_invalid_values(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_dev(
        monkeypatch,
        serial="USB123",
        row=("  USB123  ", "100.64.0.1", "100.64.0.1"),
    )
    assert sl._ids("stock-android-device") == [
        "stock-android-device",
        "USB123",
        "100.64.0.1:5555",
    ]

    _install_fake_dev(
        monkeypatch,
        serial="stock-android-device",
        row=("-", "   ", "bad\x1b[31m"),
    )
    assert sl._ids("stock-android-device") == ["stock-android-device"]

    _install_fake_dev(
        monkeypatch,
        serial="SERIAL\n",
        row=("USB\x7f1", "100.64.0.2", "192.168.1.9"),
    )
    assert sl._ids("stock-android-device") == [
        "stock-android-device",
        "100.64.0.2:5555",
        "192.168.1.9:5555",
    ]

    _install_fake_dev(
        monkeypatch,
        serial=123,
        row=("", "-", None),
    )
    assert sl._ids("stock-android-device") == ["stock-android-device"]


@pytest.mark.parametrize(
    "exc",
    [
        OSError("io fail"),
        ValueError("bad value"),
        TypeError("bad type"),
        RuntimeError("boom"),
        LookupError("missing"),
    ],
)
def test_ids_catches_expected_lookup_errors(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    _install_fake_dev(monkeypatch, resolve_exc=exc)
    assert sl._ids("stock-android-device") == ["stock-android-device"]


def test_ids_keeps_serial_when_row_has_wrong_arity(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_dev(monkeypatch, serial="USB999", row=("only-one",))
    assert sl._ids("stock-android-device") == ["stock-android-device", "USB999"]


def test_ids_does_not_swallow_unexpected_exceptions(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_dev(monkeypatch, resolve_exc=ZeroDivisionError("bug"))
    with pytest.raises(ZeroDivisionError):
        sl._ids("stock-android-device")


def test_cmd_status_sanitizes_output_and_handles_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sl.dsl, "status_lines", lambda dev: ["d1: HELD project=x\x1b[31m\nagent=y"])
    monkeypatch.setattr(sl.dsl, "leases_dir", lambda: Path("leases\x07dir"))
    assert sl.cmd_status(None) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "d1: HELD project=x [31m agent=y" in out
    assert "store: leases dir" in out

    monkeypatch.setattr(sl.dsl, "status_lines", lambda dev: (_ for _ in ()).throw(AssertionError("should not run")))
    assert sl.cmd_status("../escape") == 2
    assert "ERROR:" in capsys.readouterr().err


@pytest.mark.parametrize("exc", [OSError("io"), ValueError("bad"), RuntimeError("fail")])
def test_cmd_status_dsl_errors_return_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: BaseException
) -> None:
    monkeypatch.setattr(sl.dsl, "status_lines", lambda dev: (_ for _ in ()).throw(exc))
    assert sl.cmd_status("stock-android-device") == 2
    assert "ERROR:" in capsys.readouterr().err


def test_cmd_status_leases_dir_error_returns_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sl.dsl, "status_lines", lambda dev: ["ok"])
    monkeypatch.setattr(sl.dsl, "leases_dir", lambda: (_ for _ in ()).throw(OSError("no dir\x1b[31m")))
    assert sl.cmd_status(None) == 2
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert "\x1b" not in err


def test_cmd_check_free_ours_foreign_and_sanitization(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_dev(monkeypatch, serial="USB123", row=("USB123", "10.0.0.2", "-"))

    monkeypatch.setattr(sl.dsl, "find_active_lease", lambda *args: None)
    assert sl.cmd_check("stock-android-device") == 0
    assert capsys.readouterr().out.strip() == "stock-android-device: free"

    lease = {"device": "stock-android-device", "_path": "internal", "purpose": "café\x1b[31m"}
    monkeypatch.setattr(sl.dsl, "find_active_lease", lambda *args: lease)
    monkeypatch.setattr(sl.dsl, "format_holder", lambda item: "project=stayturgid\x1b[2J\npurpose=café")
    monkeypatch.setattr(sl.dsl, "ours", lambda item: True)
    assert sl.cmd_check("stock-android-device") == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "caf\\u00e9\\u001b[31m" in out
    assert "_path" not in out
    assert "safe to renew" in out

    monkeypatch.setattr(sl.dsl, "ours", lambda item: False)
    assert sl.cmd_check("stock-android-device") == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "caf\\u00e9\\u001b[31m" in out
    assert "_path" not in out


@pytest.mark.parametrize("exc", [OSError("io"), ValueError("bad"), RuntimeError("fail")])
def test_cmd_check_validation_and_dsl_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: BaseException
) -> None:
    assert sl.cmd_check("bad/device") == 2
    assert "ERROR:" in capsys.readouterr().err

    _install_fake_dev(monkeypatch)
    monkeypatch.setattr(sl.dsl, "find_active_lease", lambda *args: (_ for _ in ()).throw(exc))
    assert sl.cmd_check("stock-android-device") == 2
    assert "ERROR:" in capsys.readouterr().err

    monkeypatch.setattr(sl.dsl, "find_active_lease", lambda *args: {"device": "stock-android-device"})
    monkeypatch.setattr(sl.dsl, "format_holder", lambda item: "ok")
    monkeypatch.setattr(sl.dsl, "ours", lambda item: (_ for _ in ()).throw(exc))
    assert sl.cmd_check("stock-android-device") == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "ERROR:" in captured.err


def test_cmd_acquire_success_and_sanitizes_purpose(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_dev(monkeypatch, serial="USB123", row=("USB123", "10.0.0.2", "-"))
    seen: dict[str, Any] = {}

    def fake_acquire(device: str, *, device_ids: list[str], purpose: str, agent: str) -> dict[str, Any]:
        seen["device"] = device
        seen["device_ids"] = device_ids
        seen["purpose"] = purpose
        seen["agent"] = agent
        return {"device": device, "purpose": purpose, "note": "café"}

    monkeypatch.setattr(sl.dsl, "agent_id", lambda: "unit")
    monkeypatch.setattr(sl.dsl, "acquire", fake_acquire)
    assert sl.cmd_acquire("stock-android-device", "qa\x1b[31m\nrun") == 0
    assert seen == {
        "device": "stock-android-device",
        "device_ids": ["stock-android-device", "USB123", "10.0.0.2:5555"],
        "purpose": "qa [31m run",
        "agent": "unit",
    }
    out = capsys.readouterr().out
    assert "caf\\u00e9" in out
    assert json.loads(out)["note"] == "café"


@pytest.mark.parametrize(
    ("conflict_lease", "expect_json"),
    [
        ({"device": "stock-android-device", "_path": "hidden", "note": "café"}, True),
        ({"_path": "only-private"}, False),
        ("not-a-dict", False),
        (None, False),
    ],
)
def test_cmd_acquire_conflict_handles_dict_and_non_dict_lease(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    conflict_lease: Any,
    expect_json: bool,
) -> None:
    _install_fake_dev(monkeypatch)
    monkeypatch.setattr(sl.dsl, "agent_id", lambda: "unit")

    def fake_acquire(*args: Any, **kwargs: Any) -> dict[str, Any]:
        err = sl.dsl.LeaseConflict("held by other\x1b[31m\nagent")
        err.lease = conflict_lease
        raise err

    monkeypatch.setattr(sl.dsl, "acquire", fake_acquire)
    assert sl.cmd_acquire("stock-android-device", "qa") == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "CONFLICT: held by other [31m agent" in err
    if expect_json:
        assert "_path" not in err
        assert "caf\\u00e9" in err
    else:
        assert "{" not in err


@pytest.mark.parametrize("exc", [OSError("io"), ValueError("bad"), RuntimeError("fail")])
def test_cmd_acquire_validation_and_dsl_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: BaseException
) -> None:
    assert sl.cmd_acquire("-bad", "qa") == 2
    assert "ERROR:" in capsys.readouterr().err

    _install_fake_dev(monkeypatch)
    monkeypatch.setattr(sl.dsl, "agent_id", lambda: "unit")
    monkeypatch.setattr(sl.dsl, "acquire", lambda *args, **kwargs: (_ for _ in ()).throw(exc))
    assert sl.cmd_acquire("stock-android-device", "qa") == 2
    assert "ERROR:" in capsys.readouterr().err


def test_cmd_release_outcomes_and_errors(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sl.dsl, "release", lambda device: True)
    assert sl.cmd_release("stock-android-device") == 0
    assert "released=True device=stock-android-device" in capsys.readouterr().out

    monkeypatch.setattr(sl.dsl, "release", lambda device: False)
    assert sl.cmd_release("stock-android-device") == 1
    assert "released=False device=stock-android-device" in capsys.readouterr().out

    assert sl.cmd_release("a..b") == 2
    assert "ERROR:" in capsys.readouterr().err

    for exc in (OSError("io"), ValueError("bad"), RuntimeError("fail")):
        monkeypatch.setattr(sl.dsl, "release", lambda device, _e=exc: (_ for _ in ()).throw(_e))
        assert sl.cmd_release("stock-android-device") == 2
        assert "ERROR:" in capsys.readouterr().err


def test_cmd_heartbeat_outcomes_and_errors(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sl.dsl, "heartbeat", lambda device: {"device": device, "note": "café"})
    assert sl.cmd_heartbeat("stock-android-device") == 0
    out = capsys.readouterr().out
    assert "caf\\u00e9" in out
    assert json.loads(out)["note"] == "café"

    monkeypatch.setattr(sl.dsl, "heartbeat", lambda device: None)
    assert sl.cmd_heartbeat("stock-android-device") == 1
    assert "no lease to heartbeat" in capsys.readouterr().err

    assert sl.cmd_heartbeat("bad\\device") == 2
    assert "ERROR:" in capsys.readouterr().err

    for exc in (OSError("io"), ValueError("bad"), RuntimeError("fail")):
        monkeypatch.setattr(sl.dsl, "heartbeat", lambda device, _e=exc: (_ for _ in ()).throw(_e))
        assert sl.cmd_heartbeat("stock-android-device") == 2
        assert "ERROR:" in capsys.readouterr().err


def test_main_dispatch_and_keyboard_interrupt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert sl.main(["check", "--", "-bad"]) == 2
    assert "ERROR:" in capsys.readouterr().err

    monkeypatch.setattr(sl, "cmd_status", lambda dev: 0)
    assert sl.main(["status"]) == 0

    monkeypatch.setattr(sl, "cmd_check", lambda dev: 1)
    assert sl.main(["check", "stock-android-device"]) == 1

    monkeypatch.setattr(sl, "cmd_acquire", lambda dev, purpose: 0 if purpose == "test" else 2)
    assert sl.main(["acquire", "stock-android-device", "--purpose", "test"]) == 0

    monkeypatch.setattr(sl, "cmd_release", lambda dev: 0)
    assert sl.main(["release", "stock-android-device"]) == 0

    monkeypatch.setattr(sl, "cmd_heartbeat", lambda dev: 0)
    assert sl.main(["heartbeat", "stock-android-device"]) == 0

    def interrupt(dev: str | None) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(sl, "cmd_status", interrupt)
    assert sl.main(["status"]) == 130
