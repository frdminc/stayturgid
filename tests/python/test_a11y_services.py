"""Unit tests for control/lib/a11y_services.py (detection-only)."""

from __future__ import annotations

import importlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))
import a11y_services as a11y
import diag_redact


def _join(*parts: str) -> str:
    return "".join(parts)


def test_parse_services() -> None:
    cur = "com.other.app/.Service:com.example.app/.ExampleService"
    parsed = a11y.parse_services(cur)
    assert "com.other.app/.Service" in parsed
    assert "com.example.app/.ExampleService" in parsed


def test_normalize_value() -> None:
    assert a11y.normalize_value("  foo  ") == "foo"
    assert a11y.normalize_value("null") == ""
    assert a11y.normalize_value(None) == ""


def test_profile_services() -> None:
    svcs = a11y.profile_services("stock-android-device")
    assert isinstance(svcs, list)


@pytest.mark.parametrize("exc_cls", [RuntimeError, KeyError, OSError])
def test_import_survives_path_home_failure(monkeypatch: pytest.MonkeyPatch, exc_cls: type[Exception]) -> None:
    def _boom() -> Path:
        raise exc_cls("no home")

    monkeypatch.setattr(Path, "home", _boom)
    reloaded = importlib.reload(a11y)
    try:
        assert reloaded._ON_DEVICE_PROFILES is None
        assert reloaded.PROFILES_PATH == reloaded._REPO_PROFILES
        assert isinstance(reloaded._REPO_PROFILES, Path)
    finally:
        monkeypatch.undo()
        importlib.reload(a11y)


def test_import_survives_is_file_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_is_file = Path.is_file

    def _flaky_is_file(self: Path) -> bool:
        if self.name == "a11y_profiles.json" and ".stayturgid" in self.parts:
            raise OSError("permission denied")
        return orig_is_file(self)

    monkeypatch.setattr(Path, "is_file", _flaky_is_file)
    reloaded = importlib.reload(a11y)
    try:
        assert reloaded.PROFILES_PATH == reloaded._REPO_PROFILES
    finally:
        monkeypatch.undo()
        importlib.reload(a11y)


def test_normalize_value_hardening() -> None:
    assert a11y.normalize_value("") == ""
    assert a11y.normalize_value("None") == ""
    assert a11y.normalize_value("  com.example.app/.Svc\r\n") == "com.example.app/.Svc"
    bad_inputs: tuple[Any, ...] = (123, True, b"com.a.b/.C", ["com.a.b/.C"], {"a": 1})
    for bad in bad_inputs:
        assert a11y.normalize_value(bad) == ""
    assert a11y.normalize_value("com.a.b\x00/.Svc") == ""
    assert a11y.normalize_value("com.a.b\x1b/.Svc") == ""
    assert a11y.normalize_value("com.a.b\u202e/.Svc") == ""
    assert a11y.normalize_value("com.a.b\u200b/.Svc") == ""
    assert a11y.normalize_value("com.a.b\u061c/.Svc") == ""
    assert a11y.normalize_value("com.a.b\ud800/.Svc") == ""
    assert a11y.normalize_value("com.a.b\ncom.c.d/.Svc") == ""
    assert a11y.normalize_value("a" * (a11y.MAX_VALUE_LENGTH + 1)) == ""


def test_parse_services_hardening() -> None:
    valid = (
        "null:None::com.example.app/.MainService"
        ":com.example.app/.MainService"
        ":com.example.app/com.example.app.Sub$InnerService"
        ":app.octoclip.v1/com.google.android.accessibility.selecttospeak.SelectToSpeakService"
        ":com.example.app/MyService"
    )
    assert a11y.parse_services(valid) == [
        "com.example.app/.MainService",
        "com.example.app/com.example.app.Sub$InnerService",
        "app.octoclip.v1/com.google.android.accessibility.selecttospeak.SelectToSpeakService",
        "com.example.app/MyService",
    ]
    assert a11y.parse_services("nodot/.Svc") == []
    assert a11y.parse_services("com..app/.Svc") == []
    assert a11y.parse_services("com.app/.") == []
    assert a11y.parse_services("com.app/..Svc") == []
    assert a11y.parse_services("com.app/.Svc/extra") == []
    assert a11y.parse_services("com.app/.Svc bad") == []
    assert a11y.parse_services("com.app/\u0410bc") == []
    assert a11y.parse_services("1com.app/.Svc") == []
    assert a11y.parse_services("com.app/.Svc\x00:com.good.app/.Svc") == []
    assert a11y.parse_services("com.app/.Svc\u202e:com.good.app/.Svc") == []
    assert a11y.parse_services("a." + "b" * a11y.MAX_PACKAGE_LENGTH + "/.Svc") == []
    assert a11y.parse_services("com.app/." + "C" * a11y.MAX_CLASS_LENGTH) == []
    too_many = ":".join(f"com.app.p{i}/.Svc" for i in range(a11y.MAX_SERVICES + 1))
    assert a11y.parse_services(too_many) == []
    bad_raw: Any = 42
    assert a11y.parse_services(bad_raw) == []
    assert a11y.parse_services(None) == []


def test_load_profiles_valid_and_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "missing.json"
    monkeypatch.setattr(a11y, "PROFILES_PATH", missing)
    assert a11y.load_profiles() == {"devices": {}}

    good = tmp_path / "good.json"
    payload = {"devices": {"dev-1": {"services": ["com.example.app/.Svc"]}}}
    good.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(a11y, "PROFILES_PATH", good)
    assert a11y.load_profiles() == payload


def test_load_profiles_rejects_unsafe_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "target.json"
    target.write_text('{"devices": {"d": {"services": ["com.example.app/.Svc"]}}}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    monkeypatch.setattr(a11y, "PROFILES_PATH", link)
    assert a11y.load_profiles() == {"devices": {}}

    monkeypatch.setattr(a11y, "PROFILES_PATH", tmp_path)
    assert a11y.load_profiles() == {"devices": {}}

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "profiles.fifo"
        os.mkfifo(fifo)
        monkeypatch.setattr(a11y, "PROFILES_PATH", fifo)
        assert a11y.load_profiles() == {"devices": {}}

    oversized = tmp_path / "big.json"
    oversized.write_text(" " * (a11y.MAX_PROFILES_BYTES + 1), encoding="utf-8")
    monkeypatch.setattr(a11y, "PROFILES_PATH", oversized)
    assert a11y.load_profiles() == {"devices": {}}

    nul_file = tmp_path / "nul.json"
    nul_file.write_bytes(b'{"devices": {}\x00}')
    monkeypatch.setattr(a11y, "PROFILES_PATH", nul_file)
    assert a11y.load_profiles() == {"devices": {}}

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b'{"devices": {"\xff": {}}}')
    monkeypatch.setattr(a11y, "PROFILES_PATH", bad_utf8)
    assert a11y.load_profiles() == {"devices": {}}

    bad_path: Any = b"bytes-path"
    monkeypatch.setattr(a11y, "PROFILES_PATH", bad_path)
    assert a11y.load_profiles() == {"devices": {}}


@pytest.mark.parametrize(
    "raw_json",
    [
        '{"devices": {"x": NaN}}',
        '{"devices": {"x": Infinity}}',
        '{"devices": {"x": -Infinity}}',
        '{"devices": {}, "devices": {}}',
        '{"devices": {"a": {"services": []}, "a": {"services": []}}}',
        "[" * 2000 + "]" * 2000,
        '["not-a-dict"]',
        '"scalar"',
        "42",
        "null",
        '{"devices": ["not-a-dict"]}',
        "{invalid json",
    ],
)
def test_load_profiles_rejects_bad_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_json: str) -> None:
    cfg = tmp_path / "bad.json"
    cfg.write_text(raw_json, encoding="utf-8")
    monkeypatch.setattr(a11y, "PROFILES_PATH", cfg)
    assert a11y.load_profiles() == {"devices": {}}


def test_profile_services_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    bad_alias: Any = 99
    assert a11y.profile_services(bad_alias) == []
    for alias in ("", " dev", "dev ", "dev\x00", "dev\n", "dev\u202e", "a" * (a11y.MAX_ALIAS_LENGTH + 1)):
        assert a11y.profile_services(alias) == []

    bad_data_cases: tuple[Any, ...] = (
        None,
        [],
        {"devices": "nope"},
        {"devices": {"d": "nope"}},
        {"devices": {"d": {"services": "com.example.app/.Svc"}}},
        {"devices": {"d": {"services": b"com.example.app/.Svc"}}},
        {"devices": {"d": {"services": {"com.example.app/.Svc": True}}}},
        {"devices": {"d": {"services": ("com.example.app/.Svc",)}}},
        {"devices": {"d": {"services": [f"com.a.s{i}/.S" for i in range(a11y.MAX_SERVICES + 1)]}}},
    )
    for bad_data in bad_data_cases:
        monkeypatch.setattr(a11y, "load_profiles", lambda d=bad_data: d)
        assert a11y.profile_services("d") == []

    mixed = {
        "devices": {
            "d": {
                "services": [
                    "com.example.app/.Good",
                    "com.example.app/.Good",
                    "bad-entry",
                    123,
                    "com.example.app/.Bad\x00",
                    "com.other.app/com.other.app.Other$Inner",
                ]
            }
        }
    }
    monkeypatch.setattr(a11y, "load_profiles", lambda: mixed)
    assert a11y.profile_services("d") == [
        "com.example.app/.Good",
        "com.other.app/com.other.app.Other$Inner",
    ]


def test_sanitize_diagnostic_non_str_and_max_length() -> None:
    assert a11y.sanitize_diagnostic(None) == ""
    assert a11y.sanitize_diagnostic(b"ok message") == "ok message"
    assert a11y.sanitize_diagnostic(bytearray(b"ok\xff")) == "ok\ufffd"
    assert a11y.sanitize_diagnostic(404) == "404"
    assert a11y.sanitize_diagnostic("hello world", max_length=0) == ""
    assert a11y.sanitize_diagnostic("hello world", max_length=5) == "he..."
    assert a11y.sanitize_diagnostic(memoryview(b"mv ok")) == "mv ok"
    assert a11y.sanitize_diagnostic("tok=[REDACTED] end", max_length=12) == "tok=..."
    assert a11y.sanitize_diagnostic("line1\r\nline2") == "line1\nline2"


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert a11y.REDACTED == diag_redact.REDACTED
    assert a11y._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def _fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(a11y, "_shared_sanitize_diagnostic", _fake_shared)
    assert a11y.sanitize_diagnostic("msg") == "delegated"
    assert a11y.sanitize_diagnostic("msg2", max_length=12) == "delegated"
    assert calls == [("msg", None, False), ("msg2", 12, False)]


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        (_join("sk-", "proj-", "AbCdEfGhIjKlMnOpQrSt"), _join("AbCdEfGh", "IjKlMnOpQrSt")),
        (_join("https://", "alice:", "s3cretPass", "@example.com/path"), _join("s3cret", "Pass")),
        (_join("curl ", "-u ", "alice:", "s3cretPass"), _join("s3cret", "Pass")),
        (_join("curl ", "-H ", "Authorization: ", "Bearer ", "tok123456789"), _join("tok123", "456789")),
        (_join("tok", "en=", "mySuperSecret123"), _join("mySuper", "Secret123")),
        (_join("Private-", "MAC: ", "deadbeef01234567"), _join("deadbeef", "01234567")),
    ],
)
def test_sanitize_diagnostic_redacts_secrets_and_is_idempotent(raw: str, secret: str) -> None:
    out = a11y.sanitize_diagnostic(raw)
    assert secret not in out
    assert a11y.REDACTED in out
    assert out == diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=False)
    assert a11y.sanitize_diagnostic(out) == out


def test_sanitize_diagnostic_strips_controls_and_preserves_benign() -> None:
    dirty = "ok\x1b[31mred\x1b[0m\x1b]0;pwn\x07\u202e\u200b\ud800\r\nnext"
    cleaned = a11y.sanitize_diagnostic(dirty)
    for bad in ("\x1b", "\x07", "pwn", "\u202e", "\u200b", "\ud800", "\r"):
        assert bad not in cleaned
    assert cleaned == "okred\nnext"
    assert a11y.sanitize_diagnostic(cleaned) == cleaned

    for benign in (
        "git push -u origin main",
        "alice@example.com",
        "token_ttl=3600 token_expires_in=60",
        "line1\nline2",
    ):
        assert a11y.sanitize_diagnostic(benign) == benign


def test_load_profiles_sanitizes_logged_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    cfg = tmp_path / "profiles.json"
    cfg.write_text('{"devices": {}}', encoding="utf-8")
    monkeypatch.setattr(a11y, "PROFILES_PATH", cfg)

    secret = _join("s3cret", "Value99")

    def _boom_loads(*args: object, **kwargs: object) -> object:
        raise ValueError(_join("tok", "en=", secret))

    monkeypatch.setattr(a11y.json, "loads", _boom_loads)
    with caplog.at_level(logging.WARNING, logger=a11y.logger.name):
        assert a11y.load_profiles() == {"devices": {}}
    assert a11y.REDACTED in caplog.text
    assert secret not in caplog.text
