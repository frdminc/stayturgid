"""Unit tests for control/lib/a11y_services.py (detection-only)."""

from __future__ import annotations

import importlib
import json
import os
import statistics
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))
import a11y_services as a11y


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
    assert a11y.sanitize_diagnostic("hello world", max_length=5) == "hello"


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("err ", "s", "k-", "proj-", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWx", "123456"), ("AbCdEfGh",)),
        (_join("s", "k-", "123456", "7890ab", "cdefghij"), ("1234567890",)),
        (_join("AI", "za", "SyFake", "KeyVal", "ue0123", "456789", "abcdefgh"), ("SyFakeKeyValue",)),
        (_join("gl", "pat-", "FakeGit", "LabTok", "en123456"), ("FakeGitLabToken",)),
        (_join("h", "f_", "FakeHug", "gingFa", "ceToken", "123456"), ("FakeHuggingFaceToken",)),
        (
            _join(
                "ey",
                "JhbGci",
                "OiJIUzI1NiJ9",
                ".",
                "ey",
                "JzdWIi",
                "OiIxMjM0NTY3ODkwIn0",
                ".",
                "SflKxw",
                "RJSMeK",
                "KF2QT4",
                "fwpMeJ",
                "f36POk",
                "6yJV_a",
                "dQssw5c",
            ),
            ("SflKxwRJSMeKKF2",),
        ),
        (_join("Coo", "kie: ", "sid=VerySecretCookie99; theme=dark"), ("VerySecretCookie99",)),
        (_join("Set-", "Cookie: ", "sess=TopSecretVal88; HttpOnly"), ("TopSecretVal88",)),
        (_join('{"Coo', 'kie": "', 'sid=JsonSecret77"}'), ("JsonSecret77",)),
        (_join('curl -H "Coo', "kie: ", 'sid=CurlSecret66" https://example.com'), ("CurlSecret66",)),
        (_join("AGE-SECRET-", "KEY-", "1FAKE", "SECRET", "KEYDATA", "0123456789"), ("FAKESECRETKEYDATA",)),
        (_join("age-secret-", "key-", "1fake", "secret", "keydata", "0123456789"), ("fakesecretkeydata",)),
        (_join("Age-Secret-", "Key-", "abcdef", "0123456789", "abcd"), ("abcdef0123456789",)),
        (
            _join("-----BEGIN ", "RSA ", "PRIVATE KEY-----\nMIIFakeBodyData\n-----END ", "RSA ", "PRIVATE KEY-----"),
            ("MIIFakeBodyData",),
        ),
        (
            _join("-----BEGIN ", "PRIVATE KEY-----\\nMIIFakeEscBody\\n-----END ", "PRIVATE KEY-----"),
            ("MIIFakeEscBody",),
        ),
        (
            _join("-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEFakeBodyDataHere"),
            ("FakeBodyDataHere",),
        ),
        (
            _join(
                "Private-",
                "Lines: 2\\nAAAA",
                "BBBBCCCCDDDD\\nEEEE",
                "FFFFGGGGHHHH\\nPrivate-",
                "MAC: ",
                "01234567",
                "89abcdef",
                "01234567",
                "89abcdef",
            ),
            ("AAAABBBB", "EEEEFFFF", "0123456789abcdef"),
        ),
        (
            _join("Private-", "Lines: 1\nZZZZ", "YYYYXXXXWWWW\nPrivate-", "MAC: ", "deadbeef", "cafebabe"),
            ("ZZZZYYYY", "deadbeefcafebabe"),
        ),
        (_join("Private-", "MAC: ", "01234567", "89abcdef", "deadbeef"), ("0123456789abcdef",)),
        (_join('{"Private-', 'MAC": "', "abcdef", "0123456789", '"}'), ("abcdef0123456789",)),
        (_join("MII", "EvgIBADAN", "A" * 68), ("EvgIBADAN",)),
        (_join("MIG", "HAgEAMBMG", "B" * 68), ("HAgEAMBMG",)),
        (_join("MC4", "CAQAwBQYD", "C" * 50), ("CAQAwBQYD",)),
        (_join("http://", "alice", ":", "p%40ss%21word", "@example.com/api"), ("p%40ss", "alice")),
        (_join("alice", ":", "p%40ss%2Fword", "@example.com/path"), ("p%40ss", "alice")),
        (_join("tok%2Fsecret", "@example.com/path"), ("tok%2Fsecret",)),
        (_join("alice", ":", "s3cr3t%40", "example.com/path"), ("s3cr3t", "alice")),
        (_join("tok", "@/path%20x"), ("tok@/",)),
        (_join("https%3A%2F%2F", "alice", "%3A", "s3cr3t", "%40example.com%2Frepo"), ("s3cr3t", "alice")),
        (_join("Auth", "orization%3A%20", "Bea", "rer%20", "Enc1SecretVal"), ("Enc1SecretVal",)),
        (_join("Auth", "orization%3A ", "Bea", "rer ", "Enc1SpSecret"), ("Enc1SpSecret",)),
        (_join("tok", "en%3D", "Enc1KvSecret"), ("Enc1KvSecret",)),
        (_join('{"consumer', 'Key"%3A"Enc1OvhVal"}'), ("Enc1OvhVal",)),
        (_join("https%253A%252F%252F", "alice", "%253A", "s3cr3t2", "%2540example.com%252Frepo"), ("s3cr3t2", "alice")),
        (_join("Auth", "orization%253A%2520", "Bea", "rer%2520", "Enc2SecretVal"), ("Enc2SecretVal",)),
        (_join("tok", "en%253D", "Enc2KvSecret"), ("Enc2KvSecret",)),
        (
            _join(
                "Auth", "orization: ", "Dig", 'est username="alice", realm="r", nonce="n123", response="deadbeef1234"'
            ),
            ("alice", "n123", "deadbeef1234"),
        ),
        (
            _join(
                'curl -H "Auth',
                "orization: ",
                "Dig",
                'est username=\\"bob\\", response=\\"cafebabe\\"" https://example.com',
            ),
            ("bob", "cafebabe"),
        ),
        (_join("Dig", 'est username="carol", realm="api", nonce="nn", response="99887766"'), ("carol", "99887766")),
        (_join("tok", "en", "\\u003d", "UniEscSecret"), ("UniEscSecret",)),
    ],
)
def test_sanitize_diagnostic_core_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert a11y.sanitize_diagnostic(out) == out


def test_sanitize_diagnostic_der_79_boundary() -> None:
    short = _join("MII", "EvgIBADAN", "A" * 67)
    assert len(short) == 79
    assert a11y.sanitize_diagnostic(short) == short


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("https://discord", ".com/api/webhooks/", "12345", "/AbCdEfGhIjKl"), ("12345", "AbCdEfGhIjKl")),
        (
            _join("https://discord", ".com/api/v10/webhooks/", "1234567890123456789012", "/Tok_22-abc"),
            ("1234567890123456789012", "Tok_22-abc"),
        ),
        (_join("https://canary.discord", "app.com/api/webhooks/", "9", "/ZyxWvU"), ("ZyxWvU",)),
        (_join("https://hooks.slack", ".com/services/", "T1", "/B2", "/abcd"), ("abcd",)),
        (_join("https://hooks.slack-gov", ".com/services/", "T01", "/B02", "/GovSecretTok"), ("GovSecretTok",)),
        (_join("xox", "b-", "1234567890-abcdef123456"), ("abcdef123456",)),
        (_join("https://hooks.slack", ".com/triggers/", "T1", "/F2", "/TrigSecret"), ("TrigSecret",)),
        (
            _join("https://outlook.webhook", ".office.com/webhookb2/abc/IncomingWebhook/xyz/123"),
            ("IncomingWebhook", "xyz"),
        ),
    ],
)
def test_sanitize_diagnostic_webhook_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("OVH_CONSUMER_", "KEY=", "OvhConsSecret99"), ("OvhConsSecret99",)),
        (_join("OVH_APPLICATION_", "SECRET=", "OvhAppSec88"), ("OvhAppSec88",)),
        (_join("OVH_APPLICATION_", "KEY=", "OvhAppKey77"), ("OvhAppKey77",)),
        (_join('{"consumer', 'Key": "', 'JsonOvhCk66"}'), ("JsonOvhCk66",)),
        (_join('{"application', 'Secret": "', 'JsonOvhAs55"}'), ("JsonOvhAs55",)),
        (_join('{"application', 'Key": "', 'JsonOvhAk44"}'), ("JsonOvhAk44",)),
        (_join("X-Ovh-", "Consumer: ", "OvhHdrCons33"), ("OvhHdrCons33",)),
    ],
)
def test_sanitize_diagnostic_ovh_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("https://", "[REDACTED]", " RealSmugTok", "@example.com/p"), ("RealSmugTok",)),
        (_join("tok", "en=", "[REDACTED]", " RealSmugKv"), ("RealSmugKv",)),
        (_join("Bea", "rer ", "[REDACTED]", " RealSmugBr"), ("RealSmugBr",)),
        (_join("cmd --tok", "en ", "[REDACTED]", " RealSmugCli"), ("RealSmugCli",)),
        (_join("https://", "[REDACTED]", "/RealSmugSl", "@example.com/p"), ("RealSmugSl",)),
        (_join("https://", "[REDACTED]", "/RealSmugSl2"), ("RealSmugSl2",)),
        (_join("tok", "en=", "[REDACTED]", "/RealSmugSlKv"), ("RealSmugSlKv",)),
        (_join("url=//", "[REDACTED]", ":", "[REDACTED]", " RealEqTok", "@example.com"), ("RealEqTok",)),
        (_join("url=//", "[REDACTED]", ":", "[REDACTED]", " RealEqNoAt"), ("RealEqNoAt",)),
        (_join("url=//", "[REDACTED]", " ", "[REDACTED]", " RealEqWs"), ("RealEqWs",)),
        (_join("alice", ":/", "SlashOnlyPw", "@dbhost"), ("SlashOnlyPw", "alice")),
        (_join(":/", "SlashOnlyPw2", "@dbhost"), ("SlashOnlyPw2",)),
        (_join("https://", "[REDACTED]", "@BareSecretTok"), ("BareSecretTok",)),
        (_join("msg ", "[REDACTED]", "@BareTokVal"), ("BareTokVal",)),
        (_join("tok", "en=", "[REDACTED]", "@BareKvTok"), ("BareKvTok",)),
        (_join("https://", "[REDACTED]", "@MidSecret", "@example.com/repo"), ("MidSecret",)),
    ],
)
def test_sanitize_diagnostic_extra_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("mytool --tok", "en ", "TrailTok1"), ("TrailTok1",)),
        (_join("mytool --tok", "en=", "TrailTok2"), ("TrailTok2",)),
        (_join("mytool --api-", 'key "', 'Trail ApiKey 3"'), ("Trail ApiKey 3",)),
        (_join("mytool --pass", "word '", "TrailPass4'"), ("TrailPass4",)),
        (_join("curl -sS -u ", "alice", ":", "CurlPw5", " https://example.com"), ("alice", "CurlPw5")),
        (_join("mysql -u root -p", "MysqlPw6"), ("MysqlPw6",)),
        (_join("curl --oauth2-bea", "rer ", "OAuthTok7"), ("OAuthTok7",)),
    ],
)
def test_sanitize_diagnostic_trail_cli_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        ("\x1b[31;1mred\x1b[0m", ("\x1b",)),
        ("\x1b[2J\x1b[Hok", ("\x1b",)),
        ("\x1b[?2004h\x1b[?25lok", ("\x1b",)),
        ("\x9b31mhi\x9b0m", ("\x9b",)),
        ("\x1b]0;pwn\x07ok", ("\x1b", "\x07", "pwn")),
        ("\x1b]0;pwn\x1b\\ok", ("\x1b", "pwn")),
        ("\x9d0;pwn\x9cok", ("\x9d", "\x9c", "pwn")),
        ("hi \x1b]0;pwn", ("\x1b", "pwn")),
        ("\x1b]8;;https://evil\x07link\x1b]8;;\x07", ("\x1b", "\x07", "evil")),
        ("\x1bP1$r0m\x1b\\ok", ("\x1b", "1$r0m")),
        ("\x90payload\x9cok", ("\x90", "\x9c", "payload")),
        ("\x1b_Gi=1;AAAA\x1b\\ok", ("\x1b", "Gi=1")),
        ("\x1b^hidden\x1b\\ok", ("\x1b", "hidden")),
        ("\x1bXhidden\x1b\\ok", ("\x1b", "hidden")),
        ("\x1b(B\x1b$B\x1b$(D\x1b%Gok", ("\x1b", "$(D")),
        ("\x0e\x0f\x8e\x8fok", ("\x0e", "\x0f", "\x8e", "\x8f")),
        ("\x1bc\x1b7\x1b8\x1bM\x1b=\x1b>ok", ("\x1b",)),
        ("a\rb", ("\r",)),
        ("a\x00\x07\x08\x0b\x0c\x1a\x7f\x85b", ("\x00", "\x07", "\x08", "\x0b", "\x0c", "\x1a", "\x7f", "\x85")),
        ("a\u200b\u200c\u200d\u2060\ufeffb", ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")),
        ("a\u061cb", ("\u061c",)),
        (
            "a\u202e\u202a\u202b\u202c\u202d\u2066\u2067\u2068\u2069\u200e\u200fb",
            ("\u202e", "\u202a", "\u2066", "\u200e", "\u200f"),
        ),
        ("a\u2028\u2029b", ("\u2028", "\u2029")),
        ("a\U000e0041\U000e007fb", ("\U000e0041", "\U000e007f")),
        ("a\ud800\udfffb", ("\ud800", "\udfff")),
    ],
)
def test_sanitize_diagnostic_ansi_and_controls(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    "text",
    [
        "The bearer token was rotated; bearer authentication is required",
        "Bearer authentication failed: invalid header",
        "invalid token received; token expired",
        "token: expired",
        "token_ttl=3600 token_expires_in=60",
        "git push -u origin main",
        "git@github.com:org/repo.git",
        "https://[REDACTED]@github.com/org/repo.git",
        "alice@example.com https://example.com/@alice/post?q=a%20b",
    ],
)
def test_sanitize_diagnostic_preservation(text: str) -> None:
    out = a11y.sanitize_diagnostic(text)
    assert out == text
    assert a11y.sanitize_diagnostic(out) == out


def _median_runtime(data: str, runs: int = 3) -> float:
    import gc

    samples: list[float] = []
    for _ in range(runs):
        gc.collect()
        t0 = time.perf_counter()
        a11y.sanitize_diagnostic(data)
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


@pytest.mark.parametrize(
    "data",
    [
        "a" * 100_000,
        "//" * 25_000,
        "\x1b[" * 25_000,
        "a=" * 25_000,
        "a%20" * 12_500,
        "https://[REDACTED] " * 2_600,
        "http://a" + "b" * 50_000,
        "token=" + "x" * 100_000,
        "-----BEGIN " * 4_500,
        "M" * 100_000,
        _join("ok line ", "token_ttl=3600 ", "git push -u origin main ", "s", "k-", "123456", "7890ab", "cdefghij\n")
        * 1000,
    ],
)
def test_sanitize_diagnostic_adversarial_latency(data: str) -> None:
    assert _median_runtime(data) < 0.30


@pytest.mark.parametrize("unit", ["a", "//", "a=", "a%20", "tok=x msg "])
def test_sanitize_diagnostic_linear_scaling(unit: str) -> None:
    small = unit * (20_000 // len(unit))
    large = unit * (80_000 // len(unit))
    t_small = _median_runtime(small)
    t_large = _median_runtime(large)
    assert t_large < 0.30
    assert (t_large / max(t_small, 1e-9)) < 7.0


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("Private-", "Hash: ", "01234567", "89abcdef", "deadbeef"), ("0123456789abcdef", "deadbeef")),
        (_join("Private-", "Hash: ", "abcd", "1234"), ("abcd1234",)),
        (
            _join(
                "Private-",
                "Lines: 1\\nAAAA",
                "\\nPrivate-",
                "Hash: ",
                "01234567",
                "89abcdef",
                "\\nPrivate-",
                "MAC: ",
                "deadbeef",
                "cafebabe",
            ),
            ("AAAA", "0123456789abcdef", "deadbeefcafebabe"),
        ),
        (_join('{"Private-', 'Hash": "', "abcdef", "0123456789", '"}'), ("abcdef0123456789",)),
        (_join('{\\"Private-', 'Hash\\":\\"', "abcdef", "0123456789", '\\"}'), ("abcdef0123456789",)),
        (_join("https://", "[REDACTED]", "@/RealSmugAtSl"), ("RealSmugAtSl",)),
        (_join("https://", "[REDACTED]", " @/RealSmugAtSl"), ("RealSmugAtSl",)),
        (_join("https://", "[REDACTED]", "@RealSmugAtSl/path"), ("RealSmugAtSl",)),
        (_join("https://", "[REDACTED]", "@/RealSmug1", " RealSmug2"), ("RealSmug1", "RealSmug2")),
        (_join("Bea", "rer ", "[REDACTED]", "@/RealSmug", " RealSmug2"), ("RealSmug", "RealSmug2")),
        (_join("url=//", "[REDACTED]", " RealEqSp"), ("RealEqSp",)),
        (_join("url=//", "[REDACTED]", " RealEqSp1", " RealEqSp2"), ("RealEqSp1", "RealEqSp2")),
        (_join("url=//", "[REDACTED]", ": RealEqSp"), ("RealEqSp",)),
        (_join("url=//", "[REDACTED]", "=RealEqSp"), ("RealEqSp",)),
        (_join("url=//", "[REDACTED]", " [REDACTED] RealEq1 RealEq2"), ("RealEq1", "RealEq2")),
        (_join("url=// ", "[REDACTED]", " RealEqSp"), ("RealEqSp",)),
        (_join("alice", ":/", "SlashOnlyPwBare"), ("SlashOnlyPwBare", "alice")),
        (_join(":/", "SlashOnlyPwBare"), ("SlashOnlyPwBare",)),
        (_join("alice", ":/", "SlashOnlyPwBare", "@"), ("SlashOnlyPwBare", "alice")),
        (_join("http://", "alice", ":/", "SlashOnlyPwBare"), ("SlashOnlyPwBare", "alice")),
        (_join("http://", ":/", "SlashOnlyPwBare"), ("SlashOnlyPwBare",)),
        (_join("/alice", ":/", "SlashOnlyPwBare", "@dbhost"), ("SlashOnlyPwBare", "alice")),
        (_join("alice", ":/", "SlashOnlyPwBare", "@[REDACTED]"), ("SlashOnlyPwBare", "alice")),
        (_join("alice", ":/", "Pw", ":1"), ("Pw", "alice")),
        (_join(":/", "Pw", ":1"), ("Pw",)),
        (_join("alice", ":/", "Pw", "@:5432"), ("Pw", "alice")),
        (_join(":/", "Pw", "@:5432"), ("Pw",)),
        (_join("mailto:alice:", "Pw", "@example.com"), ("Pw",)),
        (_join("curl --oauth2-bearer //", "[REDACTED]", ":", "[REDACTED]", " RealCliBr"), ("RealCliBr",)),
        (_join("curl --bearer //", "[REDACTED]", "/", "[REDACTED]", " RealCliBr"), ("RealCliBr",)),
        (_join("Bea", "rer //", "[REDACTED]", ":", "[REDACTED]", " Real1 Real2"), ("Real1", "Real2")),
        (_join("https://", "alice", "@/SecretUri"), ("alice", "SecretUri")),
        (_join("https://", "alice:pw", "@/SecretUri"), ("alice", "SecretUri")),
        (_join("https://", "@/SecretUri"), ("SecretUri",)),
        (_join("/alice", "@/SecretUri"), ("alice", "SecretUri")),
        (_join("@alice", "@/SecretUri"), ("alice", "SecretUri")),
        (_join("https%3A%2F%2F", "alice", "%40%2FSecretPct"), ("alice", "SecretPct")),
        (_join("https://", "alice", "%40%2FSecretPct"), ("alice", "SecretPct")),
        (_join("alice", "%40%2FSecretPct"), ("alice", "SecretPct")),
        (_join("alice%3Apw", "@/SecretPct"), ("alice", "SecretPct")),
        (_join('{\\"tok', 'en\\":\\"JsonEscTok\\"}'), ("JsonEscTok",)),
        (_join('{\\\\"tok', 'en\\\\":\\\\"DblEscTok\\\\"}'), ("DblEscTok",)),
        (_join('{\\"tok', 'en\\":\\"a\\\\\\"bSecret\\"}'), ("bSecret",)),
        (_join('{\\"tok', 'en\\":\\"TruncEscTok'), ("TruncEscTok",)),
        (_join('{\\"pass', 'word\\":\\"JsonEscPw\\"}'), ("JsonEscPw",)),
        (_join('{\\\\"pass', 'word\\\\":\\\\"DblEscPw\\\\"}'), ("DblEscPw",)),
        (_join("https://example.com/a?sig=", "FakeQuerySig123"), ("FakeQuerySig123",)),
        (_join("https://example.com/a?sv=2024&sig=", "FakeQuerySig123", "&sp=r"), ("FakeQuerySig123",)),
        (_join("https://example.com/a?X-Amz-Signature=", "deadbeef123456"), ("deadbeef123456",)),
        (_join("https://example.com/a?X-Goog-Signature=", "deadbeef123456"), ("deadbeef123456",)),
        (_join("https://example.com/a?hmac=", "deadbeef123456"), ("deadbeef123456",)),
        (_join("auth failed with pass", "word ", "MySecretPw123"), ("MySecretPw123",)),
        (_join("pass", "word is ", "MySecretPw123"), ("MySecretPw123",)),
        (_join("using pass", "word ", "'MySecretPw123'"), ("MySecretPw123",)),
        (_join("pass", 'word "', 'MySecretQOnly"'), ("MySecretQOnly",)),
        (_join("authentication failed, pass", "word ", "MySecretComma"), ("MySecretComma",)),
        (_join("Bas", "ic ", "dXNlcjpwYXNz"), ("dXNlcjpwYXNz",)),
        (_join("Bas", "ic ", "YWxpY2U6c3VwZXJzZWNyZXQ="), ("YWxpY2U6c3VwZXJzZWNyZXQ=",)),
        (_join("Bas", "ic ", "YTpi"), ("YTpi",)),
        (_join("Bas", "ic ", "AbCdEfGhIjKl"), ("AbCdEfGhIjKl",)),
        (_join("Bas", "ic%20", "dXNlcjpwYXNz"), ("dXNlcjpwYXNz",)),
    ],
)
def test_sanitize_diagnostic_wave2_extra_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert "[[" not in out
    assert "]]" not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden", "expected_suffix"),
    [
        (_join("mytool --tok", "en ", "TrailTok1", "."), ("TrailTok1",), "."),
        (_join("(mytool --tok", "en ", "TrailTok1", ")"), ("TrailTok1",), ")"),
        (_join("mytool --tok", "en=", "TrailTok2", "."), ("TrailTok2",), "."),
        (_join("(mytool --tok", "en=", "TrailTok2", ")"), ("TrailTok2",), ")"),
        (_join("mytool --api-", 'key "', 'Trail ApiKey 3"', "."), ("Trail ApiKey 3",), "."),
        (_join("(mytool --api-", 'key "', 'Trail ApiKey 3"', ")"), ("Trail ApiKey 3",), ")"),
        (_join("mytool --pass", "word '", "TrailPass4'", "."), ("TrailPass4",), "."),
        (_join("(mytool --pass", "word '", "TrailPass4'", ")"), ("TrailPass4",), ")"),
        (_join("curl -sS -u ", "alice", ":", "CurlPw5", "."), ("alice", "CurlPw5"), "."),
        (_join("(curl -sS -u ", "alice", ":", "CurlPw5", ")"), ("alice", "CurlPw5"), ")"),
        (_join("mysql -u root -p", "MysqlPw6", "."), ("MysqlPw6",), "."),
        (_join("(mysql -u root -p", "MysqlPw6", ")"), ("MysqlPw6",), ")"),
        (_join("curl --oauth2-bea", "rer ", "OAuthTok7", "."), ("OAuthTok7",), "."),
        (_join("(curl --oauth2-bea", "rer ", "OAuthTok7", ")"), ("OAuthTok7",), ")"),
    ],
)
def test_sanitize_diagnostic_trail_cli_preserves_dot_and_rparen(
    inp: str, forbidden: tuple[str, ...], expected_suffix: str
) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert out.endswith(expected_suffix)
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    "text",
    [
        "mailto:alice@example.com",
        "PATH=:/usr/bin:/bin",
        "C:/Windows/System32",
        "scp host:/etc/hosts .",
        "docker -v foo:/bar",
        "http://example.com:/api",
        'Basic realm="api"',
        "basic auth failed",
        "Basic Authentication required",
        "Basic Configuration updated",
        "process exited sig=15",
        "process exited sig=SIGTERM",
        "password is required",
        "using password: 'YES'",
        "password incorrect",
        "// normal code comment",
    ],
)
def test_sanitize_diagnostic_wave2_benign_preservation(text: str) -> None:
    out = a11y.sanitize_diagnostic(text)
    assert out == text
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    "builder",
    [
        pytest.param(lambda n: "[" * n + "@a", id="brack_at"),
        pytest.param(lambda n: "a%2g" * (n // 4), id="pct_mixed"),
        pytest.param(lambda n: "a%2" * (n // 3), id="pct_mixed_parity"),
        pytest.param(lambda n: "a\\u00zz" * (n // 6), id="uni_esc"),
        pytest.param(lambda n: "x\\u003d" * (n // 7), id="uni_esc_valid"),
    ],
)
def test_sanitize_diagnostic_redos_four_point_linear(builder: Callable[[int], str]) -> None:
    sizes = (6_250, 12_500, 25_000, 50_000)
    timings: list[float] = []
    for n in sizes:
        payload = builder(n)
        samples: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            a11y.sanitize_diagnostic(payload)
            samples.append(time.perf_counter() - t0)
        timings.append(min(samples))
    assert timings[-1] < 0.30
    assert (timings[-1] / max(timings[0], 1e-4)) < 20.0
