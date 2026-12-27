"""Unit tests for control/tools/play/open_play_app.py hardening and diag_redact integration."""

from __future__ import annotations

import importlib.util
import stat
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "control/tools/play/open_play_app.py"
LIB_DIR = str(REPO / "control" / "lib")


def _join(*parts: str) -> str:
    return "".join(parts)


PLACEHOLDER = "aaaa1111"
PLACEHOLDER2 = "bbbb1111"


def _load_mod(name: str = "open_play_app_under_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


open_play_app: Any = _load_mod()


def test_executable_mode_contracts_and_idempotent_sys_path() -> None:
    mode = stat.S_IMODE(SCRIPT.stat().st_mode)
    assert mode == 0o755
    assert Path(open_play_app.REPO_ROOT) == REPO
    assert callable(open_play_app.main)
    assert callable(open_play_app.sanitize_diagnostic)
    assert open_play_app.MAX_TARGET_LEN == 255
    assert open_play_app.MAX_PACKAGE_LEN == 255
    assert open_play_app.MAX_DIAGNOSTIC_LEN == 512
    assert open_play_app.ADB_TIMEOUT_SECONDS == 30

    before = sys.path.count(LIB_DIR)
    _load_mod("open_play_app_reload_a")
    _load_mod("open_play_app_reload_b")
    assert sys.path.count(LIB_DIR) == before


@pytest.mark.parametrize(
    ("target", "resolved", "pkg"),
    [
        ("stock-android-device", "RFCX1234567", "com.example.app"),
        ("oneui-device", "198.51.100.11:5555", "org.fdroid.fdroid"),
        ("fireos-device", "192.0.2.55:5555", "com.android.vending"),
        ("emulator-5554", "emulator-5554", "a.b"),
        ("adb-RFCX1234-abc._adb-tls-connect._tcp", "adb-RFCX1234-abc._adb-tls-connect._tcp", "com.my_app.v2"),
        ("[::1]:5555", "[::1]:5555", "com.example.play_app"),
        ("[::ffff:192.0.2.1]:5555", "[::ffff:192.0.2.1]:5555", "com.example.play_app"),
        ("::1", "::1", "com.example.loopback"),
        ("::ffff:192.0.2.1", "::ffff:192.0.2.1", "com.example.v4mapped"),
        ("2001:db8::1", "2001:db8::1", "com.example.tool"),
    ],
)
def test_main_valid_targets_and_packages(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
    resolved: str,
    pkg: str,
) -> None:
    calls: list[tuple[str, tuple[str, ...], dict[str, Any]]] = []

    def _fake_resolve(alias: str) -> str:
        assert alias == target
        return resolved

    def _fake_adb(serial: str, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((serial, args, kwargs))
        return subprocess.CompletedProcess(["adb", "-s", serial, *args], 0, stdout="", stderr="")

    monkeypatch.setattr(open_play_app.adb, "resolve_target", _fake_resolve)
    monkeypatch.setattr(open_play_app.adb, "adb", _fake_adb)

    rc = open_play_app.main([target, pkg])
    assert rc == 0
    expected_uri = f"market://details?id={pkg}"
    assert calls == [
        (
            resolved,
            ("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", expected_uri),
            {"check": False, "timeout": 30, "errors": "replace"},
        )
    ]
    out = capsys.readouterr().out
    assert out.strip() == f"Opened {expected_uri} on {resolved}"


class _BadMapping(Mapping[str, str]):
    def __getitem__(self, key: str) -> str:
        raise KeyError(key)

    def __iter__(self):
        return iter(())

    def __len__(self) -> int:
        return 0


@pytest.mark.parametrize(
    "bad_argv",
    [
        "dev com.example.app",
        b"dev",
        bytearray(b"dev"),
        memoryview(b"dev"),
        {"a": "b"},
        _BadMapping(),
        {"oneui-device", "com.example.app"},
        123,
        [],
        ["oneui-device"],
        ["oneui-device", "com.example.app", "extra"],
        [1, "com.example.app"],
        ["oneui-device", 2],
    ],
)
def test_main_rejects_invalid_argv(bad_argv: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert open_play_app.main(bad_argv) == 2
    err = capsys.readouterr().err
    assert err != ""


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "a" * 256,
        "-s",
        "--help",
        "dev\x00id",
        "dev\ud800id",
        "dev\u200bid",
        "dev\u202eid",
        "dev\u2028id",
        "dev\u2029id",
        "dev\x07id",
        "dev\x1b[31mid",
        "dev\nid",
        "dev\rid",
        "dev id",
        " dev",
        "dev ",
        "dev\xa0id",
        "dev\u3000id",
        "dev;id",
        "dev&id",
        "dev|id",
        "dev$(id)",
        "dev`id`",
        "dev<in",
        "dev>out",
        "dev\\x",
        'dev"x',
        "dev'x",
        "dev*",
        "dev?",
        "dev{a}",
        "dev[0]",
        "dev!",
        "dev#x",
        "dev~",
        "dev^",
        "dev%20",
        "dev..id",
        ".dev",
        "host:0",
        "host:65536",
        "host:abc",
        "host:",
        "[::1]:0",
        "[::1]:70000",
        "[bad]:5555",
        "[::1]",
        "[192.0.2.1]:5555",
        "[:::1]:5555",
        "[::ffff:999.0.2.1]:5555",
        "[::1%lo]:5555",
        ":1",
        ":",
        ":::1",
        "::1::2",
        "2001:db8::1::2",
        "::gggg",
        "::ffff:999.0.2.1",
        "::ffff:192..0.2.1",
        "::1/64",
        "::1;id",
        "-::1",
        " ::1",
        "::1\n",
        "::1%lo",
        "2001:db8::1%eth0",
        "2001:db8::1%;id",
    ],
)
def test_main_rejects_invalid_target(
    bad_target: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    called = False

    def _should_not_call(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("must not invoke resolve_target/adb")

    monkeypatch.setattr(open_play_app.adb, "resolve_target", _should_not_call)
    monkeypatch.setattr(open_play_app.adb, "adb", _should_not_call)
    assert open_play_app.main([bad_target, "com.example.app"]) == 2
    assert not called
    err = capsys.readouterr().err
    assert "\x00" not in err and "\x1b" not in err


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "a." + "b" * 254,
        "-com.example.app",
        "singleword",
        ".com.example",
        "com.example.",
        "com..example",
        "com.123.app",
        "com.my-app.v1",
        "com.example.app\x00x",
        "com.example.app\ud800",
        "com.example.app\u200b",
        "com.example.app\u202e",
        "com.example.app\u2028",
        "com.example.app\u2029",
        "com.example.app\x07",
        "com.example.app\x1b[31m",
        "com.example.app\n",
        "com.example.app ",
        " com.example.app",
        "com.example.app\xa0",
        "com.example.app&id=evil",
        "com.example.app;id",
        "com.example.app|id",
        "com.example.app$(id)",
        "com.example.app`id`",
        "com.example.app'x",
        'com.example.app"x',
        "com.example.app/path",
    ],
)
def test_main_rejects_invalid_package(
    bad_pkg: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    called = False

    def _should_not_call(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("must not invoke resolve_target/adb")

    monkeypatch.setattr(open_play_app.adb, "resolve_target", _should_not_call)
    monkeypatch.setattr(open_play_app.adb, "adb", _should_not_call)
    assert open_play_app.main(["oneui-device", bad_pkg]) == 2
    assert not called
    err = capsys.readouterr().err
    assert "\x00" not in err and "\x1b" not in err


def test_invalid_argument_error_redacts_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t: (_ for _ in ()).throw(AssertionError()))
    bad_target = _join("-", "tok", "en=", PLACEHOLDER)
    assert open_play_app.main([bad_target, "com.example.app"]) == 2
    err = capsys.readouterr().err
    assert PLACEHOLDER not in err
    assert open_play_app.REDACTED in err


def test_main_error_mapping_and_redaction(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    auth_hdr = _join("Auth", "orization: ", "Bea", "rer ", PLACEHOLDER, "\x1b[31m")
    for exc in (
        OSError(auth_hdr),
        ValueError(auth_hdr),
        RuntimeError(auth_hdr),
        subprocess.SubprocessError(auth_hdr),
    ):
        monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t, _e=exc: (_ for _ in ()).throw(_e))
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert PLACEHOLDER not in err and "\x1b" not in err and open_play_app.REDACTED in err

    for bad_serial in ("-bad", "bad;id", "bad\x1b[31m", 123):
        monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t, _s=bad_serial: _s)
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert "\x1b" not in err

    monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t: "RFCX1234")
    for exc in (
        FileNotFoundError(auth_hdr),
        PermissionError(auth_hdr),
        subprocess.TimeoutExpired(["adb"], 30, stderr=auth_hdr),
        subprocess.SubprocessError(auth_hdr),
        RuntimeError(auth_hdr),
        ValueError(auth_hdr),
    ):
        monkeypatch.setattr(open_play_app.adb, "adb", lambda *a, _e=exc, **kw: (_ for _ in ()).throw(_e))
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert PLACEHOLDER not in err and "\x1b" not in err

    bad_results: list[Any] = [
        None,
        object(),
        SimpleNamespace(returncode=True, stdout="", stderr=auth_hdr),
        subprocess.CompletedProcess(["adb"], 1, stdout="", stderr=auth_hdr),
        subprocess.CompletedProcess(["adb"], 255, stdout=auth_hdr, stderr=""),
        subprocess.CompletedProcess(["adb"], 1, stdout=auth_hdr.encode("utf-8"), stderr=b""),
    ]
    for res in bad_results:
        monkeypatch.setattr(open_play_app.adb, "adb", lambda *a, _r=res, **kw: _r)
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert PLACEHOLDER not in err and "\x1b" not in err
        if isinstance(res, subprocess.CompletedProcess):
            assert open_play_app.REDACTED in err


def test_standalone_invocation_and_keyboard_interrupt_exit_130() -> None:
    usage_res = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, check=False)
    assert usage_res.returncode == 2
    assert "usage: open_play_app.py" in usage_res.stderr

    code = (
        "import runpy, sys;"
        f"sys.path.insert(0, {LIB_DIR!r});"
        "import adb_cli;"
        "adb_cli.resolve_target = lambda _t: (_ for _ in ()).throw(KeyboardInterrupt());"
        "sys.argv = ['open_play_app.py', 'oneui-device', 'com.example.app'];"
        f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.returncode == 130
    assert "interrupted" in res.stderr


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert open_play_app._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert open_play_app.REDACTED == diag_redact.REDACTED
    assert open_play_app.MAX_DIAGNOSTIC_LEN == diag_redact.DEFAULT_MAX_LEN

    calls: list[tuple[object, int | None, bool]] = []

    def _fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(open_play_app, "_shared_sanitize_diagnostic", _fake_shared)
    assert open_play_app.sanitize_diagnostic("hello") == "delegated"
    assert open_play_app.sanitize_diagnostic("world", max_len=42) == "delegated"
    assert open_play_app.sanitize_diagnostic("unbounded", max_len=None) == "delegated"
    assert calls == [
        ("hello", open_play_app.MAX_DIAGNOSTIC_LEN, True),
        ("world", 42, True),
        ("unbounded", None, True),
    ]


def test_sanitize_diagnostic_integration_redaction_and_bounds() -> None:
    raw_hdr = _join("Auth", "orization: ", "Bea", "rer ", PLACEHOLDER).encode("utf-8")
    for payload in (raw_hdr, bytearray(raw_hdr), memoryview(raw_hdr)):
        cleaned = open_play_app.sanitize_diagnostic(payload)
        assert PLACEHOLDER not in cleaned
        assert open_play_app.REDACTED in cleaned

    assert open_play_app.sanitize_diagnostic(b"\xffok") == "\ufffdok"
    assert open_play_app.sanitize_diagnostic(12345) == "12345"
    assert open_play_app.sanitize_diagnostic("abcdef", max_len=5) == "ab..."
    assert open_play_app.sanitize_diagnostic("abcdef", max_len=2) == "ab"
    assert open_play_app.sanitize_diagnostic("abcdef", max_len=0) == ""

    probes = [
        (_join("tok", "en=", PLACEHOLDER), PLACEHOLDER),
        (_join("https://", "alice:", PLACEHOLDER, "@example.com/api"), PLACEHOLDER),
        (_join("curl ", "-u ", "alice:", PLACEHOLDER2, " https://example.com"), PLACEHOLDER2),
        (_join("Private-", "MAC: ", PLACEHOLDER, PLACEHOLDER2), PLACEHOLDER),
    ]
    for raw, secret in probes:
        once = open_play_app.sanitize_diagnostic(_join("err\r\n", raw, "\x1b[31m\u202e"))
        assert secret not in once
        assert open_play_app.REDACTED in once
        assert "\n" not in once and "\r" not in once and "\x1b" not in once and "\u202e" not in once
        assert open_play_app.sanitize_diagnostic(once) == once

    for benign in (
        "Opened market://details?id=com.example.app on 192.0.2.55:5555",
        "token expired before refresh",
        "git push -u origin master",
        "alice@example.com",
    ):
        assert open_play_app.sanitize_diagnostic(benign) == benign
