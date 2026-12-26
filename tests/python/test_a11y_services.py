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


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("//[REDACTED]=[REDACTED] ", "W3Eq", "Tok99"), ("W3EqTok99",)),
        (_join("//[REDACTED]=[REDACTED]", "W3Eq", "Att99"), ("W3EqAtt99",)),
        (_join("//[REDACTED]=", "W3Eq", "Val99"), ("W3EqVal99",)),
        (_join("//[REDACTED]=", "W3Eq", "Colon99", ":1"), ("W3EqColon99",)),
        (_join("//[REDACTED]=", "W3Eq", "K99", "=v"), ("W3EqK99",)),
        (_join("url=//[REDACTED]=[REDACTED] ", "W3Url", "Tok99"), ("W3UrlTok99",)),
        (_join("url=//[REDACTED]=[REDACTED]", "W3Url", "Att99"), ("W3UrlAtt99",)),
        (_join("=[REDACTED]//[REDACTED] ", "W3Sl", "Tok99"), ("W3SlTok99",)),
        (_join("=[REDACTED]//[REDACTED]", "W3Sl", "Att99"), ("W3SlAtt99",)),
        (_join("=[REDACTED]//", "W3Sl", "Val99"), ("W3SlVal99",)),
        (_join("tok", "en=[REDACTED]//[REDACTED] ", "W3Kv", "Sl99"), ("W3KvSl99",)),
        (_join("tok", "en=[REDACTED]=[REDACTED] ", "W3Kv", "Eq99"), ("W3KvEq99",)),
        (_join("tok", "en=[REDACTED] =[REDACTED] ", "W3Kv", "SpEq99"), ("W3KvSpEq99",)),
        (_join("tok", "en=[REDACTED]:[REDACTED] ", "W3Kv", "Col99"), ("W3KvCol99",)),
        (_join("Bea", "rer [REDACTED]:[REDACTED] ", "W3Br", "Col99"), ("W3BrCol99",)),
        (_join("Bea", "rer [REDACTED]/[REDACTED] ", "W3Br", "Sl99"), ("W3BrSl99",)),
        (_join("Bea", "rer [REDACTED]=[REDACTED] ", "W3Br", "Eq99"), ("W3BrEq99",)),
        (_join("Bas", "ic [REDACTED]:[REDACTED] ", "W3Bs", "Col99"), ("W3BsCol99",)),
        (_join("curl --tok", "en [REDACTED]=[REDACTED] ", "W3Cli", "Eq99"), ("W3CliEq99",)),
        (_join("u:", "W3At", "Pw1", "/p@example.com"), ("W3AtPw1",)),
        (_join("u/:", "W3At", "Pw2", "@example.com/p"), ("W3AtPw2",)),
        (_join("u/a:", "W3At", "Pw3", "@example.com/p"), ("W3AtPw3",)),
        (_join("https://u/:", "W3Sch", "Pw1", "@example.com/p"), ("W3SchPw1",)),
        (_join("https://u/a:", "W3Sch", "Pw2", "@example.com/p"), ("W3SchPw2",)),
        (_join("http://u/:", "W3Sch", "Pw3", "@example.com/p"), ("W3SchPw3",)),
        (_join("u%3A", "W3Pct", "Pw1", "%2Fp%40example.com"), ("W3PctPw1",)),
        (_join("u%2F%3A", "W3Pct", "Pw2", "%40example.com%2Fp"), ("W3PctPw2",)),
        (_join("u%2Fa%3A", "W3Pct", "Pw3", "%40example.com%2Fp"), ("W3PctPw3",)),
        (_join("https%3A%2F%2Fu%2F%3A", "W3Pct", "Pw4", "%40example.com%2Fp"), ("W3PctPw4",)),
        (_join("u%253A", "W3Pct2", "Pw1", "%252Fp%2540example.com"), ("W3Pct2Pw1",)),
        (_join("u:/", "W3Bare", "Pw1", ":1"), ("W3BarePw1",)),
        (_join("u:/", "Pw", ":1"), ("Pw:1",)),
        (_join("u%3A%2F", "W3Bare", "Pw2", "%3A1"), ("W3BarePw2",)),
        (_join("u%253A%252F", "W3Bare", "Pw3", "%253A1"), ("W3BarePw3",)),
        (_join("u\\u003a\\u002f", "W3Uni", "Pw1", "\\u003a1"), ("W3UniPw1",)),
        (_join("ovh_cons_", "key=", "W3Ovh", "Ck1"), ("W3OvhCk1",)),
        (_join('{"ovh_cons_', 'key": "', "W3Ovh", 'Ck2"}'), ("W3OvhCk2",)),
        (_join("?ovh_cons_", "key=", "W3Ovh", "Ck3"), ("W3OvhCk3",)),
        (_join("ovhCons", "Key=", "W3Ovh", "Ck4"), ("W3OvhCk4",)),
        (_join("OVH_CONS_", "KEY=", "W3Ovh", "Ck5"), ("W3OvhCk5",)),
        (_join("X-Ovh-Cons-", "Key: ", "W3Ovh", "Ck6"), ("W3OvhCk6",)),
        (_join("--ovh-cons-", "key ", "W3Ovh", "Ck7"), ("W3OvhCk7",)),
        (_join("--ovh-cons-", "key=", "W3Ovh", "Ck8"), ("W3OvhCk8",)),
        (_join("ovh_cons_", "key%3D", "W3Ovh", "Ck9"), ("W3OvhCk9",)),
        (_join("ovh_cons_", "key%253D", "W3Ovh", "Ck10"), ("W3OvhCk10",)),
        (_join("ovh_cons_", "key\\u003d", "W3Ovh", "Ck11"), ("W3OvhCk11",)),
        (_join("ovh_cons_", "secret=", "W3Ovh", "Cs1"), ("W3OvhCs1",)),
        (_join("--ovh-cons-", "secret ", "W3Ovh", "Cs2"), ("W3OvhCs2",)),
        (_join("--ovh-cons-", "secret=", "W3Ovh", "Cs3"), ("W3OvhCs3",)),
    ],
)
def test_sanitize_diagnostic_wave3_probes(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert "[[" not in out
    assert "]]" not in out
    assert "[REDACTED]]" not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        (_join("Auth", "orization%3A%20Bea", "rer%20[REDACTED] ", "W3Enc", "Tok1", " ok"), ("W3EncTok1",)),
        (_join("Auth", "orization%253A%2520Bea", "rer%2520[REDACTED] ", "W3Enc", "Tok2", " ok"), ("W3EncTok2",)),
        (_join("Auth", "orization%3A%20Bea", "rer%20[REDACTED]%20", "W3Enc", "Tok3", " ok"), ("W3EncTok3",)),
        (_join("Auth", "orization%253A%2520Bea", "rer%2520[REDACTED]%2520", "W3Enc", "Tok4", " ok"), ("W3EncTok4",)),
        (_join("Bea", "rer%20[REDACTED] ", "W3Enc", "Tok5", " ok"), ("W3EncTok5",)),
        (_join("Bea", "rer%2520[REDACTED] ", "W3Enc", "Tok6", " ok"), ("W3EncTok6",)),
        (_join("Auth", "orization%3A%20Bea", "rer%20[REDACTED] =[REDACTED] ", "W3Enc", "Tok7", " ok"), ("W3EncTok7",)),
        (_join("Auth", "orization%3A%20Bea", "rer%20[REDACTED] /[REDACTED] ", "W3Enc", "Tok8", " ok"), ("W3EncTok8",)),
        (_join("Auth", "orization%3A%20[REDACTED] ", "W3Enc", "Tok9", " ok"), ("W3EncTok9",)),
        (
            _join("Auth", "orization\\u003a\\u0020Bea", "rer\\u0020[REDACTED] ", "W3Enc", "Tok10", " ok"),
            ("W3EncTok10",),
        ),
        (_join("Auth", "orization: [REDACTED] ", "W3Hdr", "Tok11", " ok"), ("W3HdrTok11",)),
        (_join("Auth", "orization%3A%20Bea", "rer%20[REDACTED] ok"), ()),
        (_join("foo: Auth", "orization%3A%20Bea", "rer%20[REDACTED] ", "W3Enc", "Tok12", " ok"), ("W3EncTok12",)),
        (_join("//[REDACTED]=[REDACTED] ", "W3Eq", "Ok1", " ok"), ("W3EqOk1",)),
        (_join("=[REDACTED]//[REDACTED] ", "W3Sl", "Ok2", " ok"), ("W3SlOk2",)),
    ],
)
def test_sanitize_diagnostic_wave3_preserves_trailing_ok(inp: str, forbidden: tuple[str, ...]) -> None:
    out = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in out
    assert out.endswith(" ok")
    assert "[REDACTED]]" not in out
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "expected"),
    [
        ("[token=[REDACTED]//[REDACTED]]", "[token=[REDACTED]]"),
        ("[Bearer [REDACTED]]", "[Bearer [REDACTED]]"),
        ("Bearer [REDACTED].", "Bearer [REDACTED]."),
        ("token=[REDACTED]: error", "token=[REDACTED]: error"),
        ("PATH=foo:/bar:/baz", "PATH=foo:/bar:/baz"),
        ("C:/Windows", "C:/Windows"),
    ],
)
def test_sanitize_diagnostic_wave3_benign_edges(inp: str, expected: str) -> None:
    out = a11y.sanitize_diagnostic(inp)
    assert out == expected
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    "builder",
    [
        pytest.param(lambda n: "token=[REDACTED]" + "=[REDACTED]" * (n // 11), id="smug_eq"),
        pytest.param(lambda n: "=[REDACTED]" + "//[REDACTED]" * (n // 12), id="smug_sl"),
        pytest.param(lambda n: "Bearer [REDACTED]" + ":[REDACTED]" * (n // 11), id="br_rep"),
        pytest.param(lambda n: "Authorization: [REDACTED]" + " ok" * (n // 3), id="hdr_ok"),
        pytest.param(lambda n: "Authorization%3A%20Bearer%20[REDACTED] x " * (n // 41), id="hdr_pct"),
        pytest.param(lambda n: "u:/Pw:1 " * (n // 8), id="slash_pw"),
    ],
)
def test_sanitize_diagnostic_wave3_four_point_linear(builder: Callable[[int], str]) -> None:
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


@pytest.mark.parametrize(
    ("tok", "expected"),
    [
        ("", False),
        ("Ab1c", False),
        ("abc12", False),
        (_join("Ab", "1cd"), True),
        ("--flag", False),
        ("--S3cr3tTok", False),
        ("-x", False),
        ("-foo", False),
        ("-foo-bar", False),
        ("-foo_bar", False),
        (_join("-s3cr3t", "Tok99"), True),
        ("[REDACTED]", False),
        ("[REDACTED", False),
        ("http://example.com", False),
        ("https://example.com", False),
        ("X-Ok:", False),
        ("ok", False),
        ("done", False),
        ("retry", False),
        ("next", False),
        ("end", False),
        ("subcommand", False),
        ("unknown", False),
        ("sha1", False),
        ("sha256", False),
        ("sha384", False),
        ("sha512", False),
        ("md5", False),
        ("base64", False),
        ("utf8", False),
        ("utf16", False),
        ("ipv4", False),
        ("ipv6", False),
        ("http2", False),
        ("http3", False),
        ("tls12", False),
        ("tls13", False),
        ("oauth2", False),
        ("python3", False),
        ("node22", False),
        ("ubuntu24", False),
        ("ed25519", False),
        ("x25519", False),
        ("ed448", False),
        ("x448", False),
        ("rsa2048", False),
        ("rsa4096", False),
        ("ecdsa256", False),
        ("pkcs8", False),
        ("x509", False),
        ("ValueError", False),
        ("RuntimeException", False),
        ("DeprecationWarning", False),
        ("MyError1", True),
        (_join("foo", "=bar"), False),
        (_join("key", "=AbCd12"), False),
        (_join("foo", "=bar="), False),
        ("========", False),
        ("owner/repo", False),
        ("example.com/api", False),
        ("Api1.example.com:443", False),
        ("abcdefg1", True),
        (_join("hun", "ter2"), True),
        (_join("sec", "ret1"), True),
        (_join("MYK", "12AB"), True),
        (_join("RealSmug", "Kv"), True),
        (_join("RealSmug", "Br"), True),
        (_join("RealSmug", "Cli"), True),
        (_join("RealSmug", "Hdr"), True),
        (_join("MySecret", "Passwd"), True),
        (_join("mysec", "ret"), True),
        (_join("mypas", "swd"), True),
        (_join("superapi", "key"), True),
        (_join("mypriv", "key"), True),
        (_join("mytok", "enx"), True),
        (_join("W3", "Tok", "1"), True),
        (_join("ABCD", "1234"), True),
        (_join("dead", "beef", "12"), True),
        (_join("abcd", "efgh", "ijkl", "m1"), True),
        (_join("YWxpY2U6", "c3VwZXJz", "ZWNyZXQ="), True),
        (_join("AbCd", "123=="), True),
        (_join("eyJ", "habG", ".", "eyJ", "zdW1", ".", "Sfl", "Kxw"), True),
        (_join("AbCd", "EfGh", "IjKl", "MnOp"), True),
        (_join("aBc123", "/", "dEf456", "gHi"), True),
    ],
)
def test_looks_like_smuggled_secret(tok: str, expected: bool) -> None:
    assert a11y._looks_like_smuggled_secret(tok) is expected


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: duplicate Bearer redaction without re-emitting consumed matches
        (
            _join("Bea", "rer [REDACTED] Bea", "rer ", "W3Br", "Dup1"),
            "Bearer [REDACTED] Bearer [REDACTED]",
            ("W3BrDup1",),
        ),
        (
            _join("Bea", "rer [REDACTED] [REDACTED] Bea", "rer ", "W3Br", "Dup2"),
            "Bearer [REDACTED]",
            ("W3BrDup2",),
        ),
        # C2: percent-encoded header leak fixes + %26/%3D preservation
        (
            _join("Auth", "orization%3A%20 ", "W3C2", "Leak1"),
            "Authorization%3A%20 [REDACTED]",
            ("W3C2Leak1",),
        ),
        (
            _join("Auth", "orization%3A %20", "W3C2", "Leak2"),
            "Authorization%3A %20[REDACTED]",
            ("W3C2Leak2",),
        ),
        (
            _join("foo=1 Auth", "orization%3A%20 ", "W3C2", "Leak3"),
            "foo=1 Authorization%3A%20 [REDACTED]",
            ("W3C2Leak3",),
        ),
        (
            _join("Auth", "orization%253A%2520 ", "W3C2", "Leak4"),
            "Authorization%253A%2520 [REDACTED]",
            ("W3C2Leak4",),
        ),
        (
            _join("Auth", "orization%253A %2520", "W3C2", "Leak5"),
            "Authorization%253A %2520[REDACTED]",
            ("W3C2Leak5",),
        ),
        (
            _join("Auth", "orization%3A%20Bea", "rer%20[REDACTED] ", "W3C2", "Leak6"),
            "Authorization%3A%20Bearer%20[REDACTED]",
            ("W3C2Leak6",),
        ),
        (
            _join("foo%3D1%26Auth", "orization%3A%20Bea", "rer%20[REDACTED] ", "W3C2", "Leak7", "%26bar%3D2"),
            "foo%3D1%26Authorization%3A%20Bearer%20[REDACTED]%26bar%3D2",
            ("W3C2Leak7",),
        ),
        (
            _join("foo%3D1%26Auth", "orization%3A%20Bea", "rer%20", "W3C2", "Leak8", "%26bar%3D2"),
            "foo%3D1%26Authorization%3A%20Bearer%20[REDACTED]%26bar%3D2",
            ("W3C2Leak8",),
        ),
        (
            _join("foo%3D1%26Auth", "orization%3A%20Bea", "rer%20", "W3C2", "Leak9", "%20done%26bar%3D2"),
            "foo%3D1%26Authorization%3A%20Bearer%20[REDACTED]%20done%26bar%3D2",
            ("W3C2Leak9",),
        ),
        (
            _join("foo%3D1%26Auth", "orization%3A%20Bea", "rer%20", "W3C2", "Leak10", "%20retry%26bar%3D2"),
            "foo%3D1%26Authorization%3A%20Bearer%20[REDACTED]%20retry%26bar%3D2",
            ("W3C2Leak10",),
        ),
        (
            _join("Auth", "orization%253A%2520Bea", "rer%2520[REDACTED] ", "W3C2", "Leak11", "%2526bar%253D2"),
            "Authorization%253A%2520Bearer%2520[REDACTED]%2526bar%253D2",
            ("W3C2Leak11",),
        ),
        (
            _join(
                "Auth",
                "orization%3A%20Dig",
                "est%20user",
                "name%3D%22alice%22%2C%20response%3D%22abc123%22%26ok%3D1",
            ),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("alice", "abc123"),
        ),
        # I1: unquoted header [REDACTED] tail stops at first non-smuggled token / boundary
        ("Authorization: [REDACTED] X-Ok: 1", "Authorization: [REDACTED] X-Ok: 1", ()),
        ("Authorization: [REDACTED] retry", "Authorization: [REDACTED] retry", ()),
        ("Authorization: [REDACTED] done", "Authorization: [REDACTED] done", ()),
        ("Authorization: [REDACTED] ok", "Authorization: [REDACTED] ok", ()),
        ("Authorization: [REDACTED] key=val", "Authorization: [REDACTED] key=val", ()),
        ("Authorization: [REDACTED] --flag val", "Authorization: [REDACTED] --flag val", ()),
        ("Authorization: [REDACTED] https://example.com/a", "Authorization: [REDACTED] https://example.com/a", ()),
        ("Authorization: [REDACTED] ok ready", "Authorization: [REDACTED] ok ready", ()),
        (
            _join("Auth", "orization: [REDACTED] [REDACTED] ", "W3I1", "Tok1 ok"),
            "Authorization: [REDACTED] ok",
            ("W3I1Tok1",),
        ),
        ("Authorization: [REDACTED] [REDACTED] X-Ok: 1", "Authorization: [REDACTED] X-Ok: 1", ()),
        ("Authorization: [REDACTED] [REDACTED] done", "Authorization: [REDACTED] done", ()),
        (
            _join("Auth", "orization: [REDACTED] X-Api-", "Key: ", "W3I1", "Key2"),
            "Authorization: [REDACTED] X-Api-Key: [REDACTED]",
            ("W3I1Key2",),
        ),
        (
            _join("Auth", "orization: [REDACTED] tok", "en=", "W3I1", "Kv3"),
            "Authorization: [REDACTED] token=[REDACTED]",
            ("W3I1Kv3",),
        ),
        ("Authorization: Bearer [REDACTED] retry", "Authorization: Bearer [REDACTED] retry", ()),
        ("Authorization: Bearer [REDACTED] X-Ok: 1", "Authorization: Bearer [REDACTED] X-Ok: 1", ()),
        # I2: percent-encoded span preserves %26/%3D when only trailing smuggled secret is consumed
        (
            _join("foo%3D1%26Bea", "rer%20[REDACTED] ", "W3I2", "Tok1 ok"),
            "foo%3D1%26Bearer%20[REDACTED] ok",
            ("W3I2Tok1",),
        ),
        (
            _join("foo%3D1%26bar%3D2%26Bea", "rer%20[REDACTED] ", "W3I2", "Tok2%20done"),
            "foo%3D1%26bar%3D2%26Bearer%20[REDACTED]%20done",
            ("W3I2Tok2",),
        ),
        ("foo%3D1%26Bearer%20[REDACTED] retry", "foo%3D1%26Bearer%20[REDACTED] retry", ()),
        (
            "foo%3D1%26Authorization%3A%20Bearer%20[REDACTED] retry%26bar%3D2",
            "foo%3D1%26Authorization%3A%20Bearer%20[REDACTED] retry%26bar%3D2",
            (),
        ),
        (
            _join("Auth", "orization%3A%20Bea", "rer%20", "W3I2", "Tok3%20done"),
            "Authorization%3A%20Bearer%20[REDACTED]%20done",
            ("W3I2Tok3",),
        ),
        (
            _join("Auth", "orization%3A%20Bea", "rer%20", "W3I2", "Tok4%20retry"),
            "Authorization%3A%20Bearer%20[REDACTED]%20retry",
            ("W3I2Tok4",),
        ),
        # I3: single-char user u:/<S>, Windows drive paths, and benign email prefixes
        (_join("u:/", "W3I3", "Pw9"), "[REDACTED]", ("W3I3Pw9",)),
        (_join("u:/", "AbCd", "Ef"), "[REDACTED]", ("AbCdEf",)),
        (_join("u:/", "p!x"), "[REDACTED]", ("p!x",)),
        (_join("u:/", "long", "pass"), "[REDACTED]", ("longpass",)),
        (_join("C:/", "MyS3", "cr3t"), "[REDACTED]", ("MyS3cr3t",)),
        ("C:/Users", "C:/Users", ()),
        ("D:/data", "D:/data", ()),
        ("C:/Windows", "C:/Windows", ()),
        ("users/alice@example.com", "users/alice@example.com", ()),
        ("docs/alice@example.com/p", "docs/alice@example.com/p", ()),
        ("example.com/alice@example.com", "example.com/alice@example.com", ()),
        ("members/alice@example.com", "members/alice@example.com", ()),
        ("people/alice@example.com", "people/alice@example.com", ()),
        ("authors/alice@example.com", "authors/alice@example.com", ()),
        ("profiles/alice@example.com", "profiles/alice@example.com", ()),
        ("accounts/alice@example.com", "accounts/alice@example.com", ()),
        ("from/alice@example.com", "from/alice@example.com", ()),
        ("to/alice@example.com", "to/alice@example.com", ()),
        ("org/alice@example.com", "org/alice@example.com", ()),
        ("dir/alice@example.com", "dir/alice@example.com", ()),
        (_join("sec", "ret/alice@example.com"), "[REDACTED]@example.com", ("alice",)),
    ],
)
def test_sanitize_diagnostic_wave4_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p2 == p1
    assert p3 == p1


@pytest.mark.parametrize(
    "builder",
    [
        pytest.param(lambda n: "Bearer [REDACTED] " * (n // 18), id="bearer_red_rep"),
        pytest.param(lambda n: "Authorization: [REDACTED] " + "[REDACTED] " * (n // 11), id="hdr_red_chain"),
    ],
)
def test_sanitize_diagnostic_wave4_four_point_linear(builder: Callable[[int], str]) -> None:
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


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: u/<S>:[REDACTED]@host and variants (literal, single/double pct-encoded, non-host-like @internalhost/p)
        (_join("u/", "R2C1", "Sec1:[REDACTED]@example.com/p"), "[REDACTED]@example.com/p", (_join("R2C1", "Sec1"),)),
        (
            _join("users/", "R2C1", "Sec2:[REDACTED]@example.com/p"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec2"),),
        ),
        (_join("foo/", "R2C1", "Sec3:[REDACTED]@example.com/p"), "[REDACTED]@example.com/p", (_join("R2C1", "Sec3"),)),
        (_join("u/", "R2C1", "Sec4:[REDACTED]@internalhost/p"), "[REDACTED]", (_join("R2C1", "Sec4"),)),
        (
            _join("u/", "R2C1", "Sec5%3A[REDACTED]%40example.com%2Fp"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec5"),),
        ),
        (
            _join("u%2F", "R2C1", "Sec6%3A[REDACTED]%40example.com%2Fp"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec6"),),
        ),
        (
            _join("u/", "R2C1", "Sec7%253A[REDACTED]%2540example.com%252Fp"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec7"),),
        ),
        (
            _join("u%252F", "R2C1", "Sec8%253A[REDACTED]%2540internalhost%252Fp"),
            "[REDACTED]",
            (_join("R2C1", "Sec8"),),
        ),
        (
            _join("https://u/", "R2C1", "Sec9:[REDACTED]@example.com/p"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec9"),),
        ),
        (_join("a:", "R2C1", "Sec10:[REDACTED]@example.com/p"), "[REDACTED]@example.com/p", (_join("R2C1", "Sec10"),)),
        (
            _join("u%2f", "R2C1", "Sec11:[REDACTED]@example.com/p"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec11"),),
        ),
        (
            _join("u%252f", "R2C1", "Sec12:[REDACTED]@example.com/p"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec12"),),
        ),
        (
            _join("u%3a", "R2C1", "Sec13:[REDACTED]@example.com/p"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec13"),),
        ),
        (
            _join("u%253a", "R2C1", "Sec14:[REDACTED]@example.com/p"),
            "[REDACTED]@example.com/p",
            (_join("R2C1", "Sec14"),),
        ),
        ("[REDACTED]@example.com/p", "[REDACTED]@example.com/p", ()),
        ("alice:[REDACTED]@example.com/p", "alice:[REDACTED]@example.com/p", ()),
        ("u/[REDACTED]:[REDACTED]@example.com/p", "u/[REDACTED]:[REDACTED]@example.com/p", ()),
        ("alice:[REDACTED]@internalhost/p", "[REDACTED]", ("alice",)),
        # C2: Cookie/Set-Cookie percent-encoded headers and quoted Digest %26 values
        (
            _join("Coo", "kie%3A%20a%3D1%3B%20sid%3D", "R2C2", "Ck1%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R2C2Ck1",),
        ),
        (
            _join("Coo", "kie%3A%20a%3D%22x%26y%22%3B%20sid%3D", "R2C2", "CkQ1%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R2C2CkQ1",),
        ),
        (
            _join("Coo", "kie%3A%20a%3D1%3B%20sid%3D", "R2C2", "Ck2%2526bar%253D2"),
            "Cookie%3A%20[REDACTED]%2526bar%253D2",
            ("R2C2Ck2",),
        ),
        (
            _join("Coo", "kie%3A%20[REDACTED]%3B%20HttpOnly%3B%20sid%3D", "R2C2", "Ck3%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R2C2Ck3",),
        ),
        (
            _join("Set-Coo", "kie%3A%20sid%3D", "R2C2", "Ck4%3B%20Path%3D%2F%3B%20HttpOnly%26bar%3D2"),
            "Set-Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R2C2Ck4",),
        ),
        (
            _join("Auth", "orization%3A%20Dig", "est%20username%3D%22a%26b%22%2C%20response%3D%22", "R2C2", "Dg1%22"),
            "Authorization%3A%20Digest%20[REDACTED]",
            ("R2C2Dg1",),
        ),
        (
            _join("Auth", "orization%3A%20Dig", "est%20username%3D%27a%26b%27%2C%20response%3D%27", "R2C2", "Dg1s%27"),
            "Authorization%3A%20Digest%20[REDACTED]",
            ("R2C2Dg1s",),
        ),
        (
            _join(
                "Auth",
                "orization%3A%20Dig",
                "est%20username%3D%22a%26b%22%2C%20response%3D%22",
                "R2C2",
                "Dg2%22%26ok%3D1",
            ),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("R2C2Dg2",),
        ),
        (
            _join(
                "Auth",
                "orization%253A%2520Dig",
                "est%2520username%253D%2522a%2526b%2522%252C%2520response%253D%2522",
                "R2C2",
                "Dg3%2522%2526ok%253D1",
            ),
            "Authorization%253A%2520Digest%2520[REDACTED]%2526ok%253D1",
            ("R2C2Dg3",),
        ),
        (
            _join(
                "Auth",
                "orization%3A%20Dig",
                'est%20username%3D"a%26b"%2C%20response%3D"',
                "R2C2",
                'Dg4"%26ok%3D1',
            ),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("R2C2Dg4",),
        ),
        # C3 & I2: Decision A smuggled-secret detection and chained-stop rules
        (_join("Auth", "orization: [REDACTED] ", "RealSmug", "Hdr"), "Authorization: [REDACTED]", ("RealSmugHdr",)),
        (
            _join("Auth", "orization: [REDACTED] ", "MySecret", "Passwd"),
            "Authorization: [REDACTED]",
            (_join("MySecret", "Passwd"),),
        ),
        (_join("Auth", "orization: [REDACTED] ", "hun", "ter2"), "Authorization: [REDACTED]", ("hunter2",)),
        (_join("Auth", "orization: [REDACTED] ", "sec", "ret1"), "Authorization: [REDACTED]", ("secret1",)),
        (_join("Auth", "orization: [REDACTED] ", "MYK", "12AB"), "Authorization: [REDACTED]", ("MYK12AB",)),
        (
            _join("Auth", "orization: [REDACTED] ", "-s3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("-s3cr3t", "Tok99"),),
        ),
        ("Authorization: [REDACTED] retry", "Authorization: [REDACTED] retry", ()),
        ("Authorization: [REDACTED] owner/repo", "Authorization: [REDACTED] owner/repo", ()),
        ("Authorization: [REDACTED] example.com/api", "Authorization: [REDACTED] example.com/api", ()),
        ("Authorization: [REDACTED] sha256", "Authorization: [REDACTED] sha256", ()),
        ("Authorization: [REDACTED] ValueError", "Authorization: [REDACTED] ValueError", ()),
        ("Authorization: [REDACTED] [REDACTED] retry", "Authorization: [REDACTED] retry", ()),
        ("Authorization: [REDACTED] [REDACTED] next", "Authorization: [REDACTED] next", ()),
        ("Authorization: [REDACTED] [REDACTED] end", "Authorization: [REDACTED] end", ()),
        ("Authorization: [REDACTED] [REDACTED] subcommand", "Authorization: [REDACTED] subcommand", ()),
        ("Authorization: [REDACTED] [REDACTED] --flag val", "Authorization: [REDACTED] --flag val", ()),
        ("Authorization: [REDACTED] [REDACTED] -x", "Authorization: [REDACTED] -x", ()),
        (
            "Authorization: [REDACTED] [REDACTED] https://example.com/p",
            "Authorization: [REDACTED] https://example.com/p",
            (),
        ),
        ("Authorization: [REDACTED] [REDACTED] key=val", "Authorization: [REDACTED] key=val", ()),
        ("Authorization: [REDACTED] [REDACTED] X-Ok: 1", "Authorization: [REDACTED] X-Ok: 1", ()),
        # C4: //=<S>, CRLF-folded Authorization: Bearer/Basic, =[REDACTED] %2f%2f / // [REDACTED] <S>, u/[REDACTED] <S>@host
        (_join("//=", "R2C4", "Eq1"), "//=[REDACTED]", ("R2C4Eq1",)),
        (_join("url=//=", "R2C4", "Eq2"), "url=//=[REDACTED]", ("R2C4Eq2",)),
        (_join("url=//=[REDACTED] ", "RealEq", "Smug"), "url=//=[REDACTED]", ("RealEqSmug",)),
        ("//=== section ===", "//=== section ===", ()),
        (
            _join("Auth", "orization: Bea", "rer\r\n", "R2C4", "Fold1"),
            "Authorization: Bearer [REDACTED]",
            ("R2C4Fold1",),
        ),
        (
            _join("Auth", "orization: Bea", "rer\r\n ", "R2C4", "Fold2"),
            "Authorization: Bearer [REDACTED]",
            ("R2C4Fold2",),
        ),
        (_join("Auth", "orization: Bas", "ic\r\n", "R2C4", "Fold3"), "Authorization: Basic [REDACTED]", ("R2C4Fold3",)),
        (
            _join("Auth", "orization: Bea", "rer\r\n", "R2C4", "Fold4\r\nX-Ok: 1"),
            "Authorization: Bearer [REDACTED]\nX-Ok: 1",
            ("R2C4Fold4",),
        ),
        (
            _join("Auth", "orization: Bea", "rer\r\n\r\n", "R2C4", "Keep5"),
            "Authorization: [REDACTED]\n\nR2C4Keep5",
            (),
        ),
        ("Authorization: Bearer\r\nX-Ok: 1", "Authorization: [REDACTED]\nX-Ok: 1", ()),
        ("Authorization: Bearer\r\nretry", "Authorization: [REDACTED]\nretry", ()),
        (_join("=[REDACTED] %2f%2f [REDACTED] ", "R2C4", "PctSl1"), "=[REDACTED]", ("R2C4PctSl1",)),
        (_join("=[REDACTED] %2f%2f [REDACTED] ", "R2C4", "PctSl2 ok"), "=[REDACTED] ok", ("R2C4PctSl2",)),
        (_join("=[REDACTED] %252f%252f [REDACTED] ", "R2C4", "PctSl3"), "=[REDACTED]", ("R2C4PctSl3",)),
        (_join("=[REDACTED] // [REDACTED] ", "R2C4", "Sl1"), "=[REDACTED]", ("R2C4Sl1",)),
        (_join("=[REDACTED] // [REDACTED] ", "R2C4", "Sl2 ok"), "=[REDACTED] ok", ("R2C4Sl2",)),
        (_join("tok", "en=[REDACTED] // [REDACTED] ", "R2C4", "Sl3"), "token=[REDACTED]", ("R2C4Sl3",)),
        ("foo=[REDACTED] // normal comment", "foo=[REDACTED] // normal comment", ()),
        (_join("u/[REDACTED] ", "R2C4", "At1@example.com/p"), "[REDACTED]@example.com/p", ("R2C4At1",)),
        (_join("u/[REDACTED] ", "R2C4", "At2@internalhost/p"), "[REDACTED]", ("R2C4At2",)),
        (_join("u/[REDACTED] [REDACTED] ", "R2C4", "At3@example.com/p"), "[REDACTED]@example.com/p", ("R2C4At3",)),
        ("msg [REDACTED] alice@example.com", "msg [REDACTED] alice@example.com", ()),
        # I1: percent-encoded kv delimiters preserved
        (_join("tok", "en%3D", "R2I1", "Kv1%26ok%3D1"), "token%3D[REDACTED]%26ok%3D1", ("R2I1Kv1",)),
        (_join("tok", "en%253D", "R2I1", "Kv2%2526ok%253D1"), "token%253D[REDACTED]%2526ok%253D1", ("R2I1Kv2",)),
        (_join("ovh_cons_", "key%3D", "R2I1", "Ovh1%26ok%3D1"), "ovh_cons_key%3D[REDACTED]%26ok%3D1", ("R2I1Ovh1",)),
        (
            _join("ovh_cons_", "key%253D", "R2I1", "Ovh2%2526ok%253D1"),
            "ovh_cons_key%253D[REDACTED]%2526ok%253D1",
            ("R2I1Ovh2",),
        ),
        (_join("tok", "en%3D", "R2I1", "Kv3%3Bok%3D1"), "token%3D[REDACTED]%3Bok%3D1", ("R2I1Kv3",)),
        (_join("tok", "en%3D", "R2I1", "Kv4%23frag"), "token%3D[REDACTED]%23frag", ("R2I1Kv4",)),
        (_join("tok", "en%3D", "R2I1", "Kv5%20ok%3D1"), "token%3D[REDACTED]%20ok%3D1", ("R2I1Kv5",)),
        ("token%3D%26ok%3D1", "token%3D%26ok%3D1", ()),
        # I3: direct Bearer%20/Bearer%2520 handling & Windows drive-letter _/- paths
        (
            _join("foo%3D1%26Bea", "rer%20", "R2I3", "Br1%26bar%3D2"),
            "foo%3D1%26Bearer%20[REDACTED]%26bar%3D2",
            ("R2I3Br1",),
        ),
        (
            _join("foo%3D1%26Bea", "rer%2520", "R2I3", "Br2%2526bar%253D2"),
            "foo%3D1%26Bearer%2520[REDACTED]%2526bar%253D2",
            ("R2I3Br2",),
        ),
        (
            _join("Auth", "orization%3A%20Bea", "rer%20", "R2I3", "Br3%2526bar%253D2"),
            "Authorization%3A%20Bearer%20[REDACTED]%2526bar%253D2",
            ("R2I3Br3",),
        ),
        ("Authorization%3A%20Bearer%20error", "Authorization%3A%20Bearer%20error", ()),
        (
            "foo%3D1%26Authorization%3A%20Bearer%20error%26bar%3D2",
            "foo%3D1%26Authorization%3A%20Bearer%20error%26bar%3D2",
            (),
        ),
        ("foo%3D1%26Bearer%20error%26bar%3D2", "foo%3D1%26Bearer%20error%26bar%3D2", ()),
        ("C:/my_dir", "C:/my_dir", ()),
        ("D:/my-folder", "D:/my-folder", ()),
        ("C:/My_Projects", "C:/My_Projects", ()),
        (_join("C:/", "my_pass_1"), "[REDACTED]", ("my_pass_1",)),
        (_join("C:/", "p!x"), "[REDACTED]", ("p!x",)),
    ],
)
def test_sanitize_diagnostic_round2_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p2 == p1
    assert p3 == p1


@pytest.mark.parametrize(
    "builder",
    [
        pytest.param(lambda n: "Cookie%3A%20a%3D1%3B%20" * (n // 23) + "%26bar%3D2", id="pct_cookie"),
        pytest.param(lambda n: "Authorization%3A%20Digest%20" + "%22a%26b%22%2C" * (n // 14), id="pct_digest_q"),
        pytest.param(lambda n: "=[REDACTED] %2f%2f " * (n // 19) + "[REDACTED] ok", id="pct_slash_chain"),
        pytest.param(lambda n: "u/[REDACTED] " * (n // 13) + "a@example.com/p", id="bare_red_at"),
        pytest.param(lambda n: "foo%3D1%26Bearer%20x%26" * (n // 23), id="pct_bearer"),
    ],
)
def test_sanitize_diagnostic_round2_four_point_linear(builder: Callable[[int], str]) -> None:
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


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: 12 Reviewer C2 C1 repros (KV keys never stripped, secrets redacted) + raw Digest [REDACTED]
        (
            _join("Auth", "orization: [REDACTED] pass", 'word="', "R3C1", 'Pw1"'),
            'Authorization: [REDACTED] password="[REDACTED]"',
            ("R3C1Pw1",),
        ),
        (
            _join("Auth", "orization: [REDACTED] api_", 'key="', "R3C1", 'Key2"'),
            'Authorization: [REDACTED] api_key="[REDACTED]"',
            ("R3C1Key2",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", 'onse="', "R3C1", 'Rsp3"'),
            'Authorization: [REDACTED] response="[REDACTED]"',
            ("R3C1Rsp3",),
        ),
        (
            _join("[REDACTED] tok", 'en="', "R3C1", 'Tok4"'),
            '[REDACTED] token="[REDACTED]"',
            ("R3C1Tok4",),
        ),
        (
            _join("[REDACTED] pass", 'word="', "R3C1", 'Pw5"'),
            '[REDACTED] password="[REDACTED]"',
            ("R3C1Pw5",),
        ),
        (
            _join("Bea", "rer [REDACTED] pass", 'word="', "R3C1", 'Pw6"'),
            'Bearer [REDACTED] password="[REDACTED]"',
            ("R3C1Pw6",),
        ),
        (
            _join("tok", "en=[REDACTED] pass", 'word="', "R3C1", 'Pw7"'),
            'token=[REDACTED] password="[REDACTED]"',
            ("R3C1Pw7",),
        ),
        (
            _join("tok", "en=[REDACTED] [REDACTED] pass", 'word="', "R3C1", 'Pw8"'),
            'token=[REDACTED] password="[REDACTED]"',
            ("R3C1Pw8",),
        ),
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice", resp', 'onse="', "R3C1", 'Rsp9"'),
            'Authorization: [REDACTED] username="alice", response="[REDACTED]"',
            ("R3C1Rsp9",),
        ),
        (
            _join(
                "Auth",
                "orization%3A%20Dig",
                "est%20[REDACTED]%20resp",
                "onse%3D%22",
                "R3C1",
                "Dg10%22%26ok%3D1",
            ),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("R3C1Dg10",),
        ),
        (
            _join(
                "Auth",
                "orization%3A%20Dig",
                "est%20[REDACTED]%20non",
                "ce%3D%22",
                "R3C1",
                "Dg11%22%26ok%3D1",
            ),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("R3C1Dg11",),
        ),
        (
            _join(
                "Auth",
                "orization%3A%20Dig",
                "est%20[REDACTED]%20opa",
                "que%3D",
                "R3C1",
                "Dg12%26ok%3D1",
            ),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("R3C1Dg12",),
        ),
        (
            _join("Auth", "orization: Dig", "est [REDACTED] resp", 'onse="', "R3C1", 'Raw1"'),
            'Authorization: Digest [REDACTED] response="[REDACTED]"',
            ("R3C1Raw1",),
        ),
        (
            _join("Auth", "orization: Dig", "est [REDACTED] non", 'ce="', "R3C1", 'Raw2"'),
            'Authorization: Digest [REDACTED] nonce="[REDACTED]"',
            ("R3C1Raw2",),
        ),
        (
            _join("Auth", "orization: Dig", "est [REDACTED] opa", "que=", "R3C1", "Raw3"),
            "Authorization: Digest [REDACTED] opaque=[REDACTED]",
            ("R3C1Raw3",),
        ),
        # C2: quote-aware %26 in Cookie [REDACTED]-prefix loop and ws/%20/%2520 before quote after '='
        (
            _join("Coo", "kie%3A%20[REDACTED]%3B%20a%3D%22x%26y%22%3B%20sid%3D", "R3C2", "Ck1%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R3C2Ck1",),
        ),
        (
            _join("Coo", "kie%3A%20[REDACTED]%3B%20a%3D%22", "R3C2", "S1%26", "R3C2", "S2%22%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R3C2S1", "R3C2S2"),
        ),
        (
            _join("Coo", "kie%3A%20[REDACTED]%20a%3D%22x%26y%22%3B%20sid%3D", "R3C2", "Ck3%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R3C2Ck3",),
        ),
        (
            _join("Coo", "kie%3A%20a%3D%20%22x%26y%22%3B%20sid%3D", "R3C2", "Ck4%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("R3C2Ck4",),
        ),
        # I1: trailing colon / %3a / %253a and non-ASCII lowercase stem preserved
        ("Authorization: [REDACTED] X-Api-Key:", "Authorization: [REDACTED] X-Api-Key:", ()),
        (_join("Auth", "orization: [REDACTED] sec", "ret1:"), "Authorization: [REDACTED] secret1:", ()),
        (_join("Auth", "orization: [REDACTED] mysec", "ret%3A"), "Authorization: [REDACTED] mysecret%3A", ()),
        (_join("Auth", "orization: [REDACTED] mysec", "ret%253a"), "Authorization: [REDACTED] mysecret%253a", ()),
        (_join("Auth", "orization: [REDACTED] sec", "ret\u00e9"), "Authorization: [REDACTED] secret\u00e9", ()),
        # I2: paired escaped backslashes (%5c%5c / %255c%255c) preserve outer delimiters
        (
            _join("Coo", "kie%3A%20a%3D%22foo%5c%5c%22%26bar%3D2"),
            "Cookie%3A%20[REDACTED]%26bar%3D2",
            ("foo",),
        ),
        (
            _join("Auth", "orization%3A%20Dig", "est%20user", "name%3D%22foo%5c%5c%22%26ok%3D1"),
            "Authorization%3A%20Digest%20[REDACTED]%26ok%3D1",
            ("foo",),
        ),
        (
            _join(
                "Auth",
                "orization%253A%2520Dig",
                "est%2520user",
                "name%253D%2522foo%255c%255c%2522%2526ok%253D1",
            ),
            "Authorization%253A%2520Digest%2520[REDACTED]%2526ok%253D1",
            ("foo",),
        ),
    ],
)
def test_sanitize_diagnostic_round3_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p2 == p1
    assert p3 == p1


@pytest.mark.parametrize(
    ("tok", "expected"),
    [
        ("", False),
        (_join("sec", "ret1:"), False),
        (_join("mysec", "ret:.,;"), False),
        (_join("mysec", "ret%3A"), False),
        (_join("mysec", "ret%253a"), False),
        (_join("sec", "ret\u00e9"), False),
        (_join("pass", "word="), False),
        (_join("api_", "key="), False),
        (_join("resp", "onse="), False),
        (_join("user", "name="), False),
        (_join("mysec", "ret.,;"), True),
    ],
)
def test_looks_like_smuggled_secret_round3_i1(tok: str, expected: bool) -> None:
    assert a11y._looks_like_smuggled_secret(tok) is expected


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: colons inside auth tail never clear auth_tail_until; cnonce + smuggled colon values redacted
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice:bob", resp', 'onse="', "R4C1", 'Rsp1"'),
            'Authorization: [REDACTED] username="alice:bob", response="[REDACTED]"',
            ("R4C1Rsp1",),
        ),
        (
            _join("Auth", "orization: [REDACTED] re", 'alm="host:8080", non', 'ce="', "R4C1", 'Non2"'),
            'Authorization: [REDACTED] realm="host:8080", nonce="[REDACTED]"',
            ("R4C1Non2",),
        ),
        (
            _join("Auth", "orization: [REDACTED] re", 'alm="host:8080", opa', 'que="', "R4C1", 'Opq3"'),
            'Authorization: [REDACTED] realm="host:8080", opaque="[REDACTED]"',
            ("R4C1Opq3",),
        ),
        (
            _join("Auth", "orization: [REDACTED] foo:bar, resp", 'onse="', "R4C1", 'Rsp4"'),
            'Authorization: [REDACTED] foo:bar, response="[REDACTED]"',
            ("R4C1Rsp4",),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "foo": "bar", resp', 'onse="', "R4C1", 'Rsp5"'),
            'Authorization: [REDACTED] "foo": "bar", response="[REDACTED]"',
            ("R4C1Rsp5",),
        ),
        (
            _join("Auth", "orization: [REDACTED] 'foo': 'bar', resp", 'onse="', "R4C1", 'Rsp5b"'),
            "Authorization: [REDACTED] 'foo': 'bar', response=\"[REDACTED]\"",
            ("R4C1Rsp5b",),
        ),
        (
            _join("Auth", "orization: [REDACTED] X-Other: val, resp", 'onse="', "R4C1", 'Rsp6"'),
            'Authorization: [REDACTED] X-Other: val, response="[REDACTED]"',
            ("R4C1Rsp6",),
        ),
        (
            _join("Auth", "orization: [REDACTED] X-Custom: ", "R4C1", "Hdr7"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            ("R4C1Hdr7",),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "', "R4C1", 'Hdr8"'),
            'Authorization: [REDACTED] X-Custom: "[REDACTED]"',
            ("R4C1Hdr8",),
        ),
        (
            _join("Auth", "orization: [REDACTED] cnon", 'ce="', "R4C1", 'Cn9"'),
            'Authorization: [REDACTED] cnonce="[REDACTED]"',
            ("R4C1Cn9",),
        ),
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice:bob", cnon', 'ce="', "R4C1", 'Cn10"'),
            'Authorization: [REDACTED] username="alice:bob", cnonce="[REDACTED]"',
            ("R4C1Cn10",),
        ),
        (
            _join("Auth", "orization: [REDACTED] X-Custom: ", "R4C1", "Hdr11, resp", 'onse="', "R4C1", 'Rsp11"'),
            'Authorization: [REDACTED] X-Custom: [REDACTED], response="[REDACTED]"',
            ("R4C1Hdr11", "R4C1Rsp11"),
        ),
        # C1 boundary / preservation checks
        ("Authorization: [REDACTED] X-Ok: 1", "Authorization: [REDACTED] X-Ok: 1", ()),
        (
            "Authorization: [REDACTED] Content-Type: application/json",
            "Authorization: [REDACTED] Content-Type: application/json",
            (),
        ),
        ("Authorization: [REDACTED] X-Api-Key:", "Authorization: [REDACTED] X-Api-Key:", ()),
        (_join("Auth", "orization: [REDACTED] sec", "ret1:"), "Authorization: [REDACTED] secret1:", ()),
        (
            _join("Auth", "orization: [REDACTED]\nX-Custom: ", "R4C1", "NextLine1"),
            _join("Auth", "orization: [REDACTED]\nX-Custom: ", "R4C1", "NextLine1"),
            (),
        ),
        (
            "Authorization: [REDACTED] X-Request-Id: abc-123",
            "Authorization: [REDACTED] X-Request-Id: [REDACTED]",
            ("abc-123",),
        ),
        # C2: whitespace before quote / unquoted secret after '=' stops tail; padded base64 still redacted
        (
            _join("Auth", "orization: [REDACTED] [REDACTED] pass", 'word= "', "R4C2", 'Pw1"'),
            'Authorization: [REDACTED] password= "[REDACTED]"',
            ("R4C2Pw1",),
        ),
        (
            _join("tok", "en=[REDACTED] [REDACTED] pass", 'word= "', "R4C2", 'Pw2"'),
            'token=[REDACTED] password= "[REDACTED]"',
            ("R4C2Pw2",),
        ),
        (
            _join("Auth", "orization: [REDACTED] api_", 'key= "', "R4C2", 'Ak3"'),
            'Authorization: [REDACTED] api_key= "[REDACTED]"',
            ("R4C2Ak3",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", 'onse= "', "R4C2", 'Rsp4"'),
            'Authorization: [REDACTED] response= "[REDACTED]"',
            ("R4C2Rsp4",),
        ),
        (
            _join("Auth", "orization: [REDACTED] [REDACTED] pass", "word= ", "R4C2", "Pw5"),
            "Authorization: [REDACTED] password= [REDACTED]",
            ("R4C2Pw5",),
        ),
        (
            _join("tok", "en=[REDACTED] [REDACTED] pass", "word= ", "R4C2", "Pw6"),
            "token=[REDACTED] password= [REDACTED]",
            ("R4C2Pw6",),
        ),
        (
            _join("Auth", "orization%3A%20[REDACTED]%20[REDACTED]%20pass", "word%3D%20%22", "R4C2", "Pct7%22%26ok%3D1"),
            "Authorization%3A%20[REDACTED]%20password%3D%20%22[REDACTED]%22%26ok%3D1",
            ("R4C2Pct7",),
        ),
        (_join("Auth", "orization: [REDACTED] AbCd", "Ef12="), "Authorization: [REDACTED]", (_join("AbCd", "Ef12="),)),
        (_join("Auth", "orization: [REDACTED] YWJj", "ZGVm=="), "Authorization: [REDACTED]", ("YWJjZGVm==",)),
        (
            _join("Auth", "orization: [REDACTED] [REDACTED] AbCd", "Ef12="),
            "Authorization: [REDACTED]",
            (_join("AbCd", "Ef12="),),
        ),
        (
            _join("Auth", "orization: [REDACTED] [REDACTED] YWJj", "ZGVm=="),
            "Authorization: [REDACTED]",
            ("YWJjZGVm==",),
        ),
        (_join("tok", "en=[REDACTED] AbCd", "Ef12="), "token=[REDACTED]", (_join("AbCd", "Ef12="),)),
        (_join("tok", "en=[REDACTED] YWJj", "ZGVm=="), "token=[REDACTED]", ("YWJjZGVm==",)),
        # I1: smuggled secret under benign email prefix redacted; normal users/docs emails preserved
        (
            _join("users/", "Sup3rS3cr3t", "Tok99@example.com"),
            "[REDACTED]@example.com",
            (_join("Sup3rS3cr3t", "Tok99"),),
        ),
        (
            _join("docs/", "Sup3rS3cr3t", "Tok99@example.com"),
            "[REDACTED]@example.com",
            (_join("Sup3rS3cr3t", "Tok99"),),
        ),
        ("users/alice@example.com", "users/alice@example.com", ()),
        ("docs/jane.doe@example.com", "docs/jane.doe@example.com", ()),
        # _is_cli_flag ASCII-only check: non-ASCII tokens are not treated as CLI flags
        (_join("Auth", "orization: [REDACTED] [REDACTED] -a\u00e9b"), "Authorization: [REDACTED]", ("-a\u00e9b",)),
        (_join("Auth", "orization: [REDACTED] [REDACTED] -a\u00dfb"), "Authorization: [REDACTED]", ("-a\u00dfb",)),
        (_join("tok", "en=[REDACTED] [REDACTED] -a\u00e9b"), "token=[REDACTED]", ("-a\u00e9b",)),
        ("Authorization: [REDACTED] [REDACTED] -flag val", "Authorization: [REDACTED] -flag val", ()),
        ("Authorization: [REDACTED] [REDACTED] -a-b val", "Authorization: [REDACTED] -a-b val", ()),
        ("Authorization: [REDACTED] [REDACTED] -v val", "Authorization: [REDACTED] -v val", ()),
        ("Authorization: [REDACTED] [REDACTED] --flag val", "Authorization: [REDACTED] --flag val", ()),
    ],
)
def test_sanitize_diagnostic_round4_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p2 == p1
    assert p3 == p1


@pytest.mark.parametrize(
    ("core", "expected"),
    [
        ("-a\u00e9b", False),
        ("-a\u00dfb", False),
        ("-\u03b1\u03b2", False),
        (_join("-sec", "ret\u00e9"), False),
        ("-__", False),
        ("-A1", False),
        ("-flag", True),
        ("-a-b", True),
        ("-a_b", True),
        ("-v", True),
        ("--flag", True),
        ("---", True),
        ("-", True),
    ],
)
def test_is_cli_flag_round4_ascii_only(core: str, expected: bool) -> None:
    assert a11y._is_cli_flag(core) is expected


@pytest.mark.parametrize(
    ("text", "allow_pct", "expected"),
    [
        (' \t"x"', False, True),
        (" \t'x'", False, True),
        ("  [REDACTED]", False, True),
        ("%20%22x%22", True, True),
        ("%2520%2522x%2522", True, True),
        ("%20%22x%22", False, False),
        ("  plain", False, False),
        ("   ", False, False),
    ],
)
def test_is_followed_by_quote_or_redacted_round4_ws(text: str, allow_pct: bool, expected: bool) -> None:
    assert a11y._is_followed_by_quote_or_redacted(text, 0, len(text), allow_pct) is expected


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1a: pct-encoded KV leading %20/%2520 and pct-quoted values
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization: [REDACTED] response%3d%20%22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] cnon", "ce%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization: [REDACTED] cnonce%3d%20%22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" cnon', "ce%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            'Authorization: [REDACTED] X-Custom: "ok" cnonce%3d%20%22[REDACTED]%22',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%253d%2520%2522", "R5C1", "Pct2%2522%2526ok%253d1"),
            "Authorization: [REDACTED] response%253d%2520%2522[REDACTED]%2522%2526ok%253d1",
            ("R5C1Pct2",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", 'onse%3d%20"', "R5C1", 'RawQ3"'),
            'Authorization: [REDACTED] response%3d%20"[REDACTED]"',
            ("R5C1RawQ3",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20", "R5C1", "Unq4%26ok%3d1"),
            "Authorization: [REDACTED] response%3d%20[REDACTED]%26ok%3d1",
            ("R5C1Unq4",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22a%5c%22", "R5C1", "Esc5%22%26ok%3d1"),
            "Authorization: [REDACTED] response%3d%20%22[REDACTED]%22%26ok%3d1",
            ("R5C1Esc5",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22", "R5C1", "Uncl6"),
            "Authorization: [REDACTED] response%3d%20%22[REDACTED]",
            ("R5C1Uncl6",),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20[REDACTED]"),
            "Authorization: [REDACTED] response%3d%20[REDACTED]",
            (),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22none%22"),
            "Authorization: [REDACTED] response%3d%20%22none%22",
            (),
        ),
        # C1b: auth_tail_until colon-header full value & tail inspection
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" resp', 'onse="', "R5C1", 'Rsp1"'),
            'Authorization: [REDACTED] X-Custom: "ok" response="[REDACTED]"',
            ("R5C1Rsp1",),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "a\\"', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] X-Custom: "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "a\\"', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] X-Custom: "[REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" foo="', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" foo=', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" "', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" [REDACTED] ', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" [REDACTED]', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" -s3', "cr3t"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("-s3", "cr3t"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok", ', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] X-Custom: ok ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" a:', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" ', "Sup3r", "S3cr3t", "Tok99/x"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" ', "Abc123", "/x"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            ("Abc123",),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: a"', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: Digest [REDACTED] X-Custom: "" ', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: Digest [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] Digest [REDACTED] X-Custom: "" ', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] Digest [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" foo:', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] X-Custom: "ok" foo:[REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "foo": "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] "foo": "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] X-Custom%3a%20%22ok%22%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization: [REDACTED] X-Custom%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" a=YWJj', "ZGVm=="),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("YWJj", "ZGVm=="),),
        ),
        # C1c: benign preservation checks
        ("Authorization: [REDACTED] ok completed", "Authorization: [REDACTED] ok completed", ()),
        ("Authorization: [REDACTED] X-Ok: 1", "Authorization: [REDACTED] X-Ok: 1", ()),
        (
            "Authorization: [REDACTED] Content-Type: application/json",
            "Authorization: [REDACTED] Content-Type: application/json",
            (),
        ),
        ("Authorization: [REDACTED] X-Api-Key:", "Authorization: [REDACTED] X-Api-Key:", ()),
        (_join("Auth", "orization: [REDACTED] sec", "ret1:"), "Authorization: [REDACTED] secret1:", ()),
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice:bob", resp', 'onse="', "R5C1", 'KeepRsp"'),
            'Authorization: [REDACTED] username="alice:bob", response="[REDACTED]"',
            ("R5C1KeepRsp",),
        ),
        (
            _join("Auth", "orization: [REDACTED]\nX-Custom: ", "R5C1", "NextLine"),
            _join("Auth", "orization: [REDACTED]\nX-Custom: ", "R5C1", "NextLine"),
            (),
        ),
        (
            "Authorization: [REDACTED] X-Custom: https://example.com/api/v1",
            "Authorization: [REDACTED] X-Custom: https://example.com/api/v1",
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" -flag',
            'Authorization: [REDACTED] X-Custom: "ok" -flag',
            (),
        ),
        (
            "Authorization: [REDACTED] X-Request-Id: abc-123",
            "Authorization: [REDACTED] X-Request-Id: [REDACTED]",
            ("abc-123",),
        ),
        # Round 5 C1: spaced and pct-spaced KV/header separators
        (
            _join("Auth", 'orization: [REDACTED] X-Custom : "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] X-Custom : "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] X-Custom%20%3a%20%22ok%22%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom%20%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] pass", 'word = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] password = "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] pass", "word%20%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization: [REDACTED] password%20%3d%20%22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("Auth", "orization: [REDACTED] [REDACTED] pass", 'word = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] password = "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en=[REDACTED] pass", 'word = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'token=[REDACTED] password = "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en=[REDACTED] ", "AbCd", "1234", 'Xyz = "ok"'),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] %22X-Custom%22%20%3a%20%22ok%22%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] %22X-Custom%22%20%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # Round 5 C2: pct-quoted keys, adjacent quote-key colons, and quote-wrapped auth tails
        (
            _join("Auth", "orization: [REDACTED] %22X-Custom%22%3a%20%22ok%22%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] %22X-Custom%22%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Auth",
                "orization: [REDACTED] %2522X-Custom%2522%253a%2520%2522ok%2522%2520",
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            "Authorization: [REDACTED] %2522X-Custom%2522%253a%2520[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] %22foo%22%3a%20%22ok%22%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] %22foo%22%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] %2522foo%2522%253a%2520%2522ok%2522%2520", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] %2522foo%2522%253a%2520[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] %22ok%22%22X-Custom%22%3a%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] %22ok%22%22X-Custom%22%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] %2522ok%2522%2522X-Custom%2522%253a%2520", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] %2522ok%2522%2522X-Custom%2522%253a%2520[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "ok"foo: ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] "ok"foo: [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "ok"foo: "ok" ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] "ok"foo: [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "ok" "a"foo: ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] "ok" "a"foo: [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice"foo: ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] username="alice"foo: [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "a"foo: ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] "a"foo: [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] 'a'foo: ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] 'a'foo: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "alice: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] 'alice: ", "Sup3r", "S3cr3t", "Tok99'"),
            "Authorization: [REDACTED] '[REDACTED]'",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "a: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20%22alice%3a%20", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization%3a%20[REDACTED]%20%22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # Round 5 I1: trailing secret after auth-tail digest KVs and short mixed-class slash token
        (
            _join("Auth", "orization: [REDACTED] resp", 'onse="ok" ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] response="ok" [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=none ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=none [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20none ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response%3d%20none [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22none%22 ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response%3d%20%22none%22 [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22%22 ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response%3d%20%22%22 [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse%3d%20%22[REDACTED]%22 ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response%3d%20%22[REDACTED]%22 [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" ', "aBc1", "/", "dEf2"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("aBc1", "/", "dEf2"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" resp', 'onse="ok" ', "Sup3r", "S3cr3t", "Tok99"),
            'Authorization: [REDACTED] X-Custom: "ok" response="ok" [REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=foo ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", 'onse=[REDACTED] "ok" ', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # Benign preservation checks
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice:bob"'),
            'Authorization: [REDACTED] username="alice:bob"',
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" Python3/Lib',
            'Authorization: [REDACTED] X-Custom: "ok" Python3/Lib',
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" owner/repo',
            'Authorization: [REDACTED] X-Custom: "ok" owner/repo',
            (),
        ),
        (
            "Authorization: [REDACTED] response%3d%20%22none%22%26ok%3d1",
            "Authorization: [REDACTED] response%3d%20%22none%22%26ok%3d1",
            (),
        ),
    ],
)
def test_sanitize_diagnostic_round5_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p2 == p1
    assert p3 == p1


@pytest.mark.parametrize(
    ("builder", "max_last_s"),
    [
        pytest.param(lambda n: ("[REDACTED]%2f%2f" * n) + "x", 0.10, id="red_pct_dbl_slash"),
        pytest.param(lambda n: ("[REDACTED]%252f%252f" * n) + "x", 0.10, id="red_pct25_dbl_slash"),
        pytest.param(lambda n: ("%2f%2f[REDACTED]" * n) + "x", 0.10, id="pct_dbl_slash_red"),
        pytest.param(
            lambda n: 'Authorization: [REDACTED] X-Custom: "ok" ' + ("foo:bar " * n),
            0.30,
            id="auth_tail_colon_hdrs",
        ),
        pytest.param(
            lambda n: 'Authorization: [REDACTED] X-Custom: "' + ("a:b " * n) + '"',
            0.10,
            id="auth_tail_quoted_colons",
        ),
        pytest.param(
            lambda n: "Authorization: [REDACTED] " + ("%20" * n) + "foo=bar",
            0.10,
            id="auth_tail_pct_sp_gap",
        ),
        pytest.param(
            lambda n: "Authorization: [REDACTED] " + ("foo=bar " * n),
            0.30,
            id="auth_tail_kv_gap",
        ),
        pytest.param(
            lambda n: 'Authorization: [REDACTED] response="ok" ' + ("%20" * n) + "ok",
            0.10,
            id="auth_tail_post_kv_pct_sp_gap",
        ),
    ],
)
def test_sanitize_diagnostic_round5_linear_scaling(builder: Callable[[int], str], max_last_s: float) -> None:
    sizes = (1_000, 2_000, 4_000, 8_000)
    timings: list[float] = []
    for n in sizes:
        payload = builder(n)
        samples: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            a11y.sanitize_diagnostic(payload)
            samples.append(time.perf_counter() - t0)
        timings.append(min(samples))
    assert timings[-1] < max_last_s
    assert (timings[-1] / max(timings[0], 1e-4)) < 16.0


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: extra auth-tail start characters (:, /, @, pct =/:)
        (
            _join("Auth", "orization: [REDACTED] : ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] / ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] @ ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20%3d%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20%253d%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20%3a%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20%253a%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ("Authorization: [REDACTED] : ok", "Authorization: [REDACTED] : ok", ()),
        ("Authorization: [REDACTED] ok ready", "Authorization: [REDACTED] ok ready", ()),
        # C2: //[REDACTED] auth-header branches set auth_tail_until and run auth-tail redaction
        (
            _join("Auth", 'orization: //[REDACTED] ok "a: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: //[REDACTED] : ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: //[REDACTED] pass", 'word = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: //[REDACTED] X-Custom: "ok" ', "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: //[REDACTED] resp", "onse=none, ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=none, [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20//[REDACTED]%20ok%20%22a%3a%20", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20//[REDACTED]%20pass", "word%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Proxy-Auth", 'orization: //[REDACTED] ok "a: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Proxy-Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ("Authorization: //[REDACTED] ok ready", "Authorization: [REDACTED] ok ready", ()),
        # C3: unconditional pct-quote unwrap, secret-shaped colon rejection, orphaned spaced KV RHS
        (
            _join("tok", "en=[REDACTED] %22pass", 'word%22 = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'token=[REDACTED] %22password%22 = "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en=[REDACTED] %2522pass", 'word%2522 = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'token=[REDACTED] %2522password%2522 = "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en=[REDACTED] %22pass", 'word%22 : "', "Sup3r", "S3cr3t", 'Tok99"'),
            'token=[REDACTED] %22password%22 : "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom : "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] X-Custom : "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en=[REDACTED] ", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en=[REDACTED] ", "AbCd", "1234", "Xyz = ", "Sup3r", "S3cr3t", "Tok99"),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en%3d[REDACTED]%20", "AbCd", "1234", "Xyz%20%3d%20", "Sup3r", "S3cr3t", "Tok99"),
            "token%3d[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("Auth", "orization: [REDACTED] ", "AbCd", "1234", 'Xyz : "', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en=[REDACTED] ", "AbCd", "1234", 'Xyz : "', "Sup3r", "S3cr3t", 'Tok99"'),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en%3d[REDACTED]%20", "AbCd", "1234", "%20%3a%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "token%3d[REDACTED]",
            (_join("AbCd", "1234"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("Auth", "orization: [REDACTED] ", "AbCd", "1234", "Xyz%20%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization: [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en=[REDACTED] ", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99" ok=1'),
            "token=[REDACTED] ok=1",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en=[REDACTED] // [REDACTED] /", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("Auth", "orization: [REDACTED]", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en=[REDACTED]", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("Auth", "orization: [REDACTED] /", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        # I1: KV boundary check after &/; and preserving leading ,;#& before [REDACTED]
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=none, ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=none, [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=none; ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=none; [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=none&", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=none&[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=none#", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", "onse=none # ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=none # [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20resp", "onse%3dnone%3b%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]%20response%3dnone%3b%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20resp", "onse%3dnone%26%20", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]%20response%3dnone%26%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20resp", "onse%3dnone%23", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED] response=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] resp", 'onse=none, "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] response=none, "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            "Authorization: [REDACTED] response%3d%20%22none%22%26ok%3d1",
            "Authorization: [REDACTED] response%3d%20%22none%22%26ok%3d1",
            (),
        ),
        ("Authorization: [REDACTED] response=none; ok=1", "Authorization: [REDACTED] response=none; ok=1", ()),
        ("Authorization: [REDACTED] response=none&ok=1", "Authorization: [REDACTED] response=none&ok=1", ()),
        ("Authorization: [REDACTED] response=none, ok", "Authorization: [REDACTED] response=none, ok", ()),
        # I2: quoted secrets after prose stopword or sentinel inside auth_tail_until
        (
            _join("Auth", 'orization: [REDACTED] ok "a: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] ok "ab: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ok %22a%3a%20", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization: [REDACTED] ok %22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ok %22", "Sup3r", "S3cr3t", "Tok99%3a%20ok%22"),
            "Authorization: [REDACTED] ok %22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] ok "alice ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] ok "', "Sup3r", "S3cr3t", 'Tok99: ok"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] ok "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] ok "alice: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] none "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] none "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ('Authorization: [REDACTED] ok "alice: bob"', 'Authorization: [REDACTED] ok "alice: bob"', ()),
        # I3: short mixed-class slash tokens & pct-delimiter over-redaction cleanup
        (
            _join("Auth", "orization: [REDACTED] ", "aBc1", "/", "dEf2"),
            "Authorization: [REDACTED]",
            (_join("aBc1", "/", "dEf2"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] /", "aBc1", "/", "dEf2"),
            "Authorization: [REDACTED]",
            (_join("aBc1", "/", "dEf2"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ", "aB1", "/", "dEf"),
            "Authorization: [REDACTED]",
            (_join("aB1", "/", "dEf"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] lib/", "aBc1"),
            "Authorization: [REDACTED]",
            (_join("lib/", "aBc1"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" /', "aBc1", "/", "dEf2"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("aBc1", "/", "dEf2"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" ', "aBc1", "%2f", "dEf2"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("aBc1", "%2f", "dEf2"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom: "ok" ', "aBc1", "%252f", "dEf2"),
            "Authorization: [REDACTED] X-Custom: [REDACTED]",
            (_join("aBc1", "%252f", "dEf2"),),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" Python3%2fLib',
            'Authorization: [REDACTED] X-Custom: "ok" Python3%2fLib',
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" owner%2frepo',
            'Authorization: [REDACTED] X-Custom: "ok" owner%2frepo',
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" %22alice%3abob%22',
            'Authorization: [REDACTED] X-Custom: "ok" %22alice%3abob%22',
            (),
        ),
        (
            _join("Auth", "orization: [REDACTED] user", 'name="alice:bob"'),
            'Authorization: [REDACTED] username="alice:bob"',
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" Python3/Lib',
            'Authorization: [REDACTED] X-Custom: "ok" Python3/Lib',
            (),
        ),
        (
            'Authorization: [REDACTED] X-Custom: "ok" owner/repo',
            'Authorization: [REDACTED] X-Custom: "ok" owner/repo',
            (),
        ),
    ],
)
def test_sanitize_diagnostic_round6_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p2 == p1
    assert p3 == p1


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        (
            _join("Auth", "orization: //[REDACTED] pass", 'word = "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] password = "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20//[REDACTED]%20ok%20%22a%3a%20", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization%3a%20[REDACTED]%20ok%20%22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20//[REDACTED]%20pass", "word%3d%20%22", "Sup3r", "S3cr3t", "Tok99%22"),
            "Authorization%3a%20[REDACTED]%20password%3d%20%22[REDACTED]%22",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization%3a%20[REDACTED]%20resp", "onse%3dnone%23", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization%3a%20[REDACTED]%20response%3dnone%23[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
    ],
)
def test_redact_headers_and_kv_round6_direct(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y._redact_headers_and_kv(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert a11y._redact_headers_and_kv(p1) == p1


@pytest.mark.parametrize(
    ("tok", "expected"),
    [
        (_join("aBc1", "/", "dEf2"), True),
        (_join("/", "aBc1", "/", "dEf2"), True),
        (_join("aB1", "/", "dEf"), True),
        (_join("lib/", "aBc1"), True),
        ("Python3/Lib", False),
        ("owner/repo", False),
        (_join("aBc1", "/", "x"), False),
    ],
)
def test_looks_like_smuggled_secret_round6_i3(tok: str, expected: bool) -> None:
    assert a11y._looks_like_smuggled_secret(tok) is expected


@pytest.mark.parametrize(
    ("builder", "max_last_s"),
    [
        pytest.param(
            lambda n: "Authorization: [REDACTED] response=none" + (", " * n) + "ok",
            0.10,
            id="auth_tail_delim_skip",
        ),
        pytest.param(
            lambda n: _join("tok", "en=[REDACTED] ") + (_join("AbCd", "1234", 'Xyz = "ok" ') * n),
            0.30,
            id="orphaned_spaced_kv_chain",
        ),
    ],
)
def test_sanitize_diagnostic_round6_linear_scaling(builder: Callable[[int], str], max_last_s: float) -> None:
    sizes = (1_000, 2_000, 4_000, 8_000)
    timings: list[float] = []
    for n in sizes:
        payload = builder(n)
        samples: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            a11y.sanitize_diagnostic(payload)
            samples.append(time.perf_counter() - t0)
        timings.append(min(samples))
    assert timings[-1] < max_last_s
    assert (timings[-1] / max(timings[0], 1e-4)) < 16.0


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: comma/semicolon/ampersand (raw and single/double pct-encoded) auth-tail delimiters
        (
            _join("Auth", "orization: [REDACTED];", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]&", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]%3b", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]%26", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED],", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]%2c", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]%252c", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]%253b", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED]%2526", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Auth",
                "orization: Bea",
                "rer [REDACTED],",
                "AbCd",
                "1234",
                "Xyz=%2522",
                "Sup3r",
                "S3cr3t",
                "Tok99%2522",
            ),
            "Authorization: Bearer [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        ("Authorization: [REDACTED]&ok=1", "Authorization: [REDACTED]&ok=1", ()),
        ("Authorization: [REDACTED];ok=1", "Authorization: [REDACTED];ok=1", ()),
        # C2: leading slash before spaced KV, pct-spaced token=[REDACTED], and hyphenated header-name check
        (
            _join("tok", "en=[REDACTED] /", "AbCd", "1234", 'Xyz = "', "Sup3r", "S3cr3t", 'Tok99"'),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "tok",
                "en=[REDACTED]%20",
                "AbCd",
                "1234",
                "Xyz%20%3d%20%22",
                "Sup3r",
                "S3cr3t",
                "Tok99%22",
            ),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "tok",
                "en=[REDACTED]%2520",
                "AbCd",
                "1234",
                "Xyz%2520%253d%2520%2522",
                "Sup3r",
                "S3cr3t",
                "Tok99%2522",
            ),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "tok",
                "en=[REDACTED]%20//[REDACTED]%20",
                "AbCd",
                "1234",
                "Xyz%20%3d%20%22",
                "Sup3r",
                "S3cr3t",
                "Tok99%22",
            ),
            "token=[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Custom : "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] X-Custom : "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] X-Request-Id : "', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] X-Request-Id : "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", 'orization: [REDACTED] WWW-Authenticate : "', "Sup3r", "S3cr3t", 'Tok99"'),
            "Authorization: [REDACTED] WWW-Authenticate : [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en=[REDACTED] ", "AbCd", "-", 'EfGh : "', "Sup3r", "S3cr3t", 'Tok99"'),
            "token=[REDACTED]",
            (_join("AbCd", "-", "EfGh"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        # C3: multiple consecutive stopwords before quoted secret vs preserved benign token
        (
            _join("Auth", 'orization: [REDACTED] ok done "a: ', "Sup3r", "S3cr3t", 'Tok99"'),
            'Authorization: [REDACTED] ok done "[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ("Authorization: [REDACTED] ok ready", "Authorization: [REDACTED] ok ready", ()),
        # I1: idempotent P1 == P2 == P3 on fragment / chained // / mid-path @
        (
            _join(
                "Auth",
                "orization%3a%20[REDACTED]#resp",
                "onse=none%20%3d%20%22",
                "Sup3r",
                "S3cr3t",
                'Tok99: ok"',
            ),
            "Authorization%3a%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Auth",
                "orization%3a%20[REDACTED]%23/",
                "AbCd",
                "1234",
                "Xyz %22",
                "Sup3r",
                "S3cr3t",
                'Tok99:"',
            ),
            "Authorization%3a%20[REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en=[REDACTED] // [REDACTED] :/", "AbCd", "1234", "Xyz=''"),
            "token=[REDACTED]''",
            (_join("AbCd", "1234", "Xyz"),),
        ),
        (
            _join("WWW-Auth", "enticate: [REDACTED] @Python3/Lib:'", "Sup3r", "S3cr3t", "Tok99'"),
            "WWW-Authenticate: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # I2: pct-encoded slash/colon/equals segment checks preserve benign paths and redact mixed secrets
        ("Authorization: [REDACTED] owner%2frepo", "Authorization: [REDACTED] owner%2frepo", ()),
        ("Authorization: [REDACTED] Python3%2fLib", "Authorization: [REDACTED] Python3%2fLib", ()),
        (
            "Authorization%3a[REDACTED]%20%22owner%2frepo%22",
            "Authorization%3a[REDACTED]%20%22owner%2frepo%22",
            (),
        ),
        (
            "Authorization%3a[REDACTED]%20%22Python3%2fLib%22",
            "Authorization%3a[REDACTED]%20%22Python3%2fLib%22",
            (),
        ),
        (
            _join("Auth", "orization: [REDACTED] ", "aBc1", "%2f", "dEf2"),
            "Authorization: [REDACTED]",
            (_join("aBc1", "%2f", "dEf2"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ", "aBc1", "%252f", "dEf2"),
            "Authorization: [REDACTED]",
            (_join("aBc1", "%252f", "dEf2"),),
        ),
        # Round 8 differential fuzz regression guards
        (
            _join(
                "Coo",
                "kie: [REDACTED]&pass",
                "word%3d%20%22",
                "Sup3r",
                "S3cr3t",
                'Tok99%22//"a: ',
                "Sup3r",
                "S3cr3t",
                'Tok99"#ok=1',
            ),
            "Cookie: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Coo", "kie%3A%20[REDACTED]%253bok%3D1 // ", '"a: ', "Sup3r", "S3cr3t", 'Tok99"'),
            "Cookie%3A%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: Bas", "ic [REDACTED]  Python3%2fLib:", "Sup3r", "S3cr3t", 'Tok99:X-Custom: "ok"'),
            'Authorization: Basic [REDACTED] X-Custom: "ok"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Bea",
                "rer [REDACTED]%253b",
                "AbCd",
                "1234",
                "Xyz='' // resp",
                "onse%3d%20%22none%22%3a",
                "aBc1",
                "/",
                "dEf2",
            ),
            "Bearer [REDACTED]",
            (_join("AbCd", "1234", "Xyz"), _join("aBc1", "/", "dEf2")),
        ),
        (
            _join(
                "curl -u [REDACTED] // %22",
                "Sup3r",
                "S3cr3t",
                "Tok99%22%23%2527",
                "Sup3r",
                "S3cr3t",
                'Tok99%2527%253dX-Custom: "ok"',
            ),
            'curl -u [REDACTED] "ok"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "https://[REDACTED]/",
                "AbCd",
                "1234",
                'Xyz = "',
                "Sup3r",
                "S3cr3t",
                'Tok99"',
                "AbCd",
                "-",
                'EfGh : "',
                "Sup3r",
                "S3cr3t",
                "Tok99\"%253d''",
            ),
            "https://[REDACTED]''",
            (_join("AbCd", "1234", "Xyz"), _join("AbCd", "-", "EfGh"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
    ],
)
def test_sanitize_diagnostic_round7_remediation(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("tok", "expected"),
    [
        ("owner%2frepo", False),
        ("Python3%2fLib", False),
        ("%22owner%2frepo%22", False),
        ("%22Python3%2fLib%22", False),
        (_join("aBc1", "%2f", "dEf2"), True),
        (_join("aBc1", "%252f", "dEf2"), True),
        (_join("Sup3r", "S3cr3t", "Tok99", "//ok%3d1"), True),
    ],
)
def test_looks_like_smuggled_secret_round7_i2(tok: str, expected: bool) -> None:
    assert a11y._looks_like_smuggled_secret(tok) is expected


def test_sanitize_diagnostic_round7_stopword_linear_scaling() -> None:
    t4_s = "Authorization: [REDACTED] " + ("ok " * 1_333) + "ready"
    t32_s = "Authorization: [REDACTED] " + ("ok " * 10_666) + "ready"
    t4 = min(
        (lambda t0: (a11y.sanitize_diagnostic(t4_s), time.perf_counter() - t0)[1])(time.perf_counter())
        for _ in range(3)
    )
    t32 = min(
        (lambda t0: (a11y.sanitize_diagnostic(t32_s), time.perf_counter() - t0)[1])(time.perf_counter())
        for _ in range(3)
    )
    assert (t32 / max(t4, 1e-4)) < 15.0


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: non-auth, non-cookie headers perform full-line redaction
        (
            _join("X-Api-", "Key: [REDACTED];", "Sup3r", "S3cr3t", "Tok99"),
            "X-Api-Key: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Api-", "Key: [REDACTED]&", "Sup3r", "S3cr3t", "Tok99"),
            "X-Api-Key: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Api-", "Key: [REDACTED],", "Sup3r", "S3cr3t", "Tok99"),
            "X-Api-Key: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Auth-", "Token: [REDACTED];", "Sup3r", "S3cr3t", "Tok99"),
            "X-Auth-Token: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Private-", "Token: [REDACTED];", "Sup3r", "S3cr3t", "Tok99"),
            "Private-Token: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Api-", "Key: [REDACTED] ok foo:", "Sup3r", "S3cr3t", "Tok99"),
            "X-Api-Key: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Api-", "Key%3a[REDACTED]%3b", "Sup3r", "S3cr3t", "Tok99"),
            "X-Api-Key%3a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Api-", "Key%3a[REDACTED] // [REDACTED] :/ foo%253a%27ok%20", "Sup3r", "S3cr3t", "Tok99%27"),
            "X-Api-Key%3a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("X-Api-", 'Key%3a[REDACTED]%2520token:"ok"%23', "Sup3r", "S3cr3t", "Tok99"),
            "X-Api-Key%3a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C2: _is_plain_pct_cookie_qs rejects extra '=', '%', and smuggled secrets in Cookie/Set-Cookie tails
        (
            _join("Coo", "kie: [REDACTED]&a=1&b=foo=", "Sup3r", "S3cr3t", "Tok99"),
            "Cookie: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Set-Coo", "kie: [REDACTED]&a=1&b=foo=", "Sup3r", "S3cr3t", "Tok99"),
            "Set-Cookie: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Coo", "kie%3a[REDACTED]%26a=1%26b=foo%3d", "Sup3r", "S3cr3t", "Tok99"),
            "Cookie%3a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Coo", "kie%3a[REDACTED]%2526a=1%2526b=foo%253d", "Sup3r", "S3cr3t", "Tok99"),
            "Cookie%3a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Coo", "kie: [REDACTED]&a=1&b=c=", "Sup3r", "S3cr3t", "Tok99"),
            "Cookie: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C3: pct-Digest non-plain remainders redact to val_end; raw Digest embedded [REDACTED] stays idempotent
        (
            _join(
                "Auth",
                'orization%3aDigest%20[REDACTED];ok %253a"',
                "YWJj",
                "ZGVm==",
                "%2522%252cX-Api-",
                "Key:'a%2f",
                "Sup3r",
                "S3cr3t",
                "Tok99'",
            ),
            "Authorization%3aDigest%20[REDACTED]",
            (_join("YWJj", "ZGVm=="), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "Auth",
                "orization%3aDigest%20[REDACTED]b%253a%2522",
                "Sup3r",
                "S3cr3t",
                'Tok99",foo:ok :%2527a%3a',
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            "Authorization%3aDigest%20[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Auth",
                "orization: Digest [REDACTED]%2520[REDACTED]%253d%27",
                "Sup3r",
                "S3cr3t",
                "Tok99%27 @Python3/Lib: nonce:%2527",
                "Sup3r",
                "S3cr3t",
                "Tok99%2527",
            ),
            "Authorization: Digest [REDACTED] nonce:%2527[REDACTED]%2527",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Auth",
                "orization: Digest [REDACTED]%2526Foo-Bar1%2527/%3da#",
                "Sup3r",
                "S3cr3t",
                "Tok99'X-Api-",
                'Key%253a"a%3d',
                "Sup3r",
                "S3cr3t",
                "Tok99%22",
            ),
            "Authorization: Digest [REDACTED] X-Api-Key%253a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C4: bare smuggled secrets after stopwords are redacted while benign words remain
        (
            _join("Auth", "orization: [REDACTED] ok ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ok done ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ("Authorization: [REDACTED] ok ready", "Authorization: [REDACTED] ok ready", ()),
        ("Authorization: [REDACTED] ok completed", "Authorization: [REDACTED] ok completed", ()),
        # I1: unquoted KV RHS tail limit/stop_on_digest parity and Bearer tail continuation
        (
            _join("tok", "en%3d @Python3/Lib: foo%22a%23", "Sup3r", "S3cr3t", "Tok99%27"),
            "token%3d [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en%3d/ok ok :'a%3a", "Sup3r", "S3cr3t", 'Tok99"'),
            "token%3d[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en%253d%2cok ok %253a%2522a%23", "Sup3r", "S3cr3t", "Tok99'"),
            "token%253d[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Bea",
                "rer [REDACTED] // [REDACTED] :/ ok =%22",
                "An0th3r",
                "S3cr3t",
                "Z88%22&nonce%3a%2522a%3d",
                "Sup3r",
                "S3cr3t",
                "Tok99%2522",
            ),
            "Bearer [REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        # Differential fuzzer edge cases: escaped quote in curl -H, pct-delim RHS, spaced // [REDACTED], Digest quotes
        (
            _join(
                'curl -H "Auth',
                "orization: Bearer [REDACTED]://[REDACTED]%2527",
                "YWJj",
                "ZGVm==%22/foo%3d",
                '\\"a#',
                "Sup3r",
                "S3cr3t",
                'Tok99\\"%253bresponse%3a%2527ok\\"',
            ),
            'curl -H "Authorization: [REDACTED]',
            (_join("YWJj", "ZGVm=="), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join("tok", "en%253d%253buser", "name%3d%2522a%3d", "Sup3r", "S3cr3t", "Tok99%2522"),
            "token%253d[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("tok", "en%253d // [REDACTED] :/ ready %253d%2527ok%2527%2c", "YWJj", "ZGVm=="),
            "token%253d [REDACTED]",
            (_join("YWJj", "ZGVm=="),),
        ),
        (
            _join("Auth", "orization: Digest [REDACTED] %2520ready %27", "M1x3d", "C4s3", "K3y77%27"),
            "Authorization: Digest [REDACTED]",
            (_join("M1x3d", "C4s3", "K3y77"),),
        ),
    ],
)
def test_sanitize_diagnostic_round8_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("tok", "expected"),
    [
        ("nonce:%2527[REDACTED]%2527", False),
        ("X-Api-Key:[REDACTED]", False),
        ("X-Api-Key%253a[REDACTED]", False),
        ("X-Custom:%2522[REDACTED]%2522", False),
        ("example.com%253a%27ok%27", False),
        (_join("foo[REDACTED]", "Sup3r", "S3cr3t", "Tok99"), True),
    ],
)
def test_looks_like_smuggled_secret_round8_embedded_redacted(tok: str, expected: bool) -> None:
    assert a11y._looks_like_smuggled_secret(tok) is expected


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: //= preserves sensitive KV/header key names instead of destroying them
        (
            _join("url=//=tok", 'en="', "Sup3r", "S3cr3t", 'Tok99"'),
            'url=//=token="[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("url=//=X-Api-", 'Key="', "Sup3r", "S3cr3t", 'Tok99"'),
            "url=//=X-Api-Key=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("url=//=tok", 'en%253a\\\\"a%3d', "Sup3r", "S3cr3t", 'Tok99\\\\"'),
            'url=//=token%253a\\\\"[REDACTED]\\\\"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("url=//=%26X-Api-", 'Key%253a1\\\\"%2c', "Sup3r", "S3cr3t", "Tok99"),
            "url=//=%26X-Api-Key%253a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C2: C:/ and D:/ bare-slash handler preserves sensitive KV/header key names
        (
            _join("D:/%252covh_cons_", "sec", "ret%253d%5c%22MyS3", "cr3t/", "Sup3r", "S3cr3t", "Tok99%2522"),
            "D:/%252covh_cons_secret%253d[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("C:/%2523X-Api-", 'Key%253a\\\\"ok\\\\";opaque:\\"MyS3', "cr3t/", "Sup3r", "S3cr3t", 'Tok99\\"'),
            "C:/%2523X-Api-Key%253a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("C:/tok", 'en="', "Sup3r", "S3cr3t", 'Tok99"'),
            'C:/token="[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("D:/pass", 'word="', "Sup3r", "S3cr3t", 'Tok99"'),
            'D:/password="[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C3: _bearer_smug_pass consumes raw and pct-quoted values without cutting inside delimiters
        (
            _join("Bea", "rer :%2522a%2526", "Sup3r", "S3cr3t", "Tok99%2522"),
            "Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer %22a%26", "Sup3r", "S3cr3t", "Tok99%22"),
            "Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer =%2522a%253b", "Sup3r", "S3cr3t", "Tok99%2522"),
            "Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer :%2522a%2523", "Sup3r", "S3cr3t", "Tok99%2522"),
            "Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer [REDACTED];Bea", "rer =%255c%2522ok%20", "Sup3r", "S3cr3t", "Tok99%2522"),
            "Bearer [REDACTED];Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", 'rer :"ok%20', "Sup3r", "S3cr3t", 'Tok99"&user', 'name:"ok%27', "Sup3r", "S3cr3t", 'Tok99"'),
            'Bearer [REDACTED]&username:"[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer %253buser", "name%3d%22a%2523", "Sup3r", "S3cr3t", "Tok99%22"),
            "Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer %26\\u003a:%255c%2522", "Sup3r", "S3cr3t", "Tok99%255c%2522"),
            "Bearer [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C4: _redact_cli_value -> _consume_header_redacted_tail regressions
        (
            _join("curl -u [REDACTED] Bas", "ic =", "Sup3r", "S3cr3t", "Tok99"),
            "curl -u [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("curl --user=[REDACTED]%2ctok", 'en:"', "Sup3r", "S3cr3t", 'Tok99"'),
            'curl --u[REDACTED]"[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("curl -u[REDACTED] @Python3/Lib: \\u003d%2522a%252c", "Sup3r", "S3cr3t", "Tok99%2522"),
            "curl -u[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "curl -u [REDACTED] // [REDACTED] :/ realm%253d%27a%3a",
                "Sup3r",
                "S3cr3t",
                "Tok99%27/foo=a#",
                "Sup3r",
                "S3cr3t",
                "Tok99%5c%22",
            ),
            "curl -u [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "curl --user=[REDACTED]/Foo-Bar=%5c%22AbCd", "1234%5c%22 X-Api-Keya%253d", "Sup3r", "S3cr3t", "Tok99"
            ),
            "curl --u[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("curl -u[REDACTED]%252fovh_cons_", "sec", "ret%253d%2527a%3b", "Sup3r", "S3cr3t", "Tok99%2527"),
            "curl -u[REDACTED]%252fovh_cons_secret%253d%2527[REDACTED]%2527",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # I1: nested pct-encoding settling, //= and :/ idempotency, ready/completed stopword lookahead
        (
            _join("Auth", "orization%3aBea", "rer%20[REDACTED],X-Api-", 'Key%253a"', "YWJj", 'ZGVm=="'),
            "Authorization%3aBearer%20[REDACTED],X-Api-Key%253a[REDACTED]",
            (_join("YWJj", "ZGVm=="),),
        ),
        (
            _join("url=//=%252ccompleted %253d%271%27%2526", "Sup3r", "S3cr3t", "Tok99"),
            "url=//=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("curl -u[REDACTED]%2cC:/MyS3", "cr3t:1%2527%2520", "Sup3r", "S3cr3t", "Tok99"),
            "curl -u[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ok ready ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Auth", "orization: [REDACTED] ok completed ", "Sup3r", "S3cr3t", "Tok99"),
            "Authorization: [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ("Authorization: [REDACTED] ok ready", "Authorization: [REDACTED] ok ready", ()),
        ("Authorization: [REDACTED] ok completed", "Authorization: [REDACTED] ok completed", ()),
        (
            _join(
                "Auth",
                "orization: Digest [REDACTED]://retry %3d%2527a%252c",
                "Sup3r",
                "S3cr3t",
                "Tok99%2527%20ok ready \\'a%23",
                "Sup3r",
                "S3cr3t",
                "Tok99\\'",
            ),
            "Authorization: Digest [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Bea",
                "rer [REDACTED]%2523nonce%253a'a%23",
                "Sup3r",
                "S3cr3t",
                "Tok99',next=%27foo=",
                "Sup3r",
                "S3cr3t",
                "Tok99%27%23pass",
                'word%253d1\\"',
            ),
            'Bearer [REDACTED]%2523nonce%253a[REDACTED]%23password%253d[REDACTED]"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Auth",
                "orization: Bas",
                'ic [REDACTED]&retry %253d\\\\"users/',
                "Sup3r",
                "S3cr3t",
                'Tok99@example.com\\\\"/pass',
                "word%3d%27ok%22",
            ),
            'Authorization: Basic [REDACTED]&retry %253d\\\\"[REDACTED]"/password%3d%27[REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
    ],
)
def test_sanitize_diagnostic_round10_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: CLI -u / --user= tail handling for spaced KV/header tails (all 10 C10 C1 repros + benign guards)
        (
            _join("curl -u [REDACTED] Foo-Bar : ", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "curl -u [REDACTED] Foo-Bar : [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl -u [REDACTED] X-Custom : %2522a%252f", "Xq7Km9", "Zr4Lp2", "Vw88%2522"),
            "curl -u [REDACTED] X-Custom : %2522[REDACTED]%2522",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl -u [REDACTED] Content-Type : ", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "curl -u [REDACTED] Content-Type : [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl -u [REDACTED] Foo-Bar = ", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "curl -u [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join(
                "curl -u [REDACTED] Bar-Baz %3d %2522a%253a",
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88%2522%2cok, done %253d\\\\"\\\\"',
            ),
            "curl -u [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl -u[REDACTED]\tready %3d%2522ok%20", "Xq7Km9", "Zr4Lp2", "Vw88%2522"),
            "curl -u[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl -u[REDACTED]\tcompleted :%5c%22ok%5c%22#FooBar = %2522%2522%2526", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "curl -u[REDACTED]\tcompleted :[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl -u[REDACTED]\tusers/alice@example.com : %255c%2522a#", "An0th3r", "S3cr3t", "Z88%255c%2522"),
            "curl -u[REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"),),
        ),
        (
            _join("curl --user=[REDACTED] @a %3a %5c%22", "Xq7Km9", "Zr4Lp2", 'Vw88"'),
            "curl --u[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("curl --user=[REDACTED] Foo-Bar : ", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "curl --u[REDACTED] Foo-Bar : [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        ("curl -u [REDACTED] Foo-Bar : ok", "curl -u [REDACTED] Foo-Bar : ok", ()),
        ("curl -u [REDACTED] Foo-Bar = ok", "curl -u [REDACTED] Foo-Bar = ok", ()),
        # C2: _BENIGN_EMAIL_PREFIXES must not exempt non-host-like @domain=<secret>
        (
            _join("users/alice@example.com=", "Sup3r", "S3cr3t", "Tok99"),
            "[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("docs/alice@example.com=", "Sup3r", "S3cr3t", "Tok99"),
            "[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Proxy-Auth",
                "orization: [REDACTED]\nusers/alice@example.com=%22ok%27",
                "Sup3r",
                "S3cr3t",
                "Tok99%5c%22",
            ),
            "Proxy-Authorization: [REDACTED]\n[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        ("users/alice@example.com", "users/alice@example.com", ()),
        ("docs/alice@example.com/p", "docs/alice@example.com/p", ()),
        # C3: Basic / Bearer [REDACTED] @ok completed %253a...
        (
            _join("Bas", "ic [REDACTED] @ok completed %253a%2527a%2526", "Sup3r", "S3cr3t", "Tok99%255c%2522"),
            "Basic [REDACTED] @ok completed %253a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("Bea", "rer [REDACTED] @ok completed %253a%2527a%2526", "Sup3r", "S3cr3t", "Tok99%255c%2522"),
            "Bearer [REDACTED] @ok completed %253a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # C4: multi-line and pct-quote :/ and quoted secret KV tail regressions
        (
            _join("D:/data%253d%2522a\nb%2522%2ffoo-bar %3a %25271%2527:/cnonce:", "YWJj", "ZGVm==%2527"),
            "[REDACTED]\nb%2522%2ffoo-bar %3a %25271%2527[REDACTED]",
            (_join("YWJj", "ZGVm=="),),
        ),
        (
            _join(
                "users/",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88@example.com%5c%22nonce:%2527[REDACTED]%2527:/opaque%253a%2522",
                "AbCd",
                "Ef12=%255c%2522",
            ),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"), _join("AbCd", "Ef12=")),
        ),
        (
            _join(
                "Auth",
                "orization%3aBea",
                'rer%20[REDACTED]\nnonce%22ready%22 completed : \\\\"ready%5c%22:/username=%27a%3d',
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%27",
            ),
            'Authorization%3aBearer%20[REDACTED]\nnonce%22ready%22 completed : \\\\"ready%5c%22[REDACTED]',
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join(
                "Auth",
                "orization: Bas",
                "ic [REDACTED]\nC:/MyS3",
                "cr3t : %271%2527,ovh_cons_",
                "sec",
                "ret%3d%27a%3a",
                "An0th3r",
                "S3cr3t",
                "Z88%27%2fnext%253a%255c%2522a%252f",
                "Sup3r",
                "S3cr3t",
                "Tok99%255c%2522",
            ),
            "Authorization: Basic [REDACTED]\n[REDACTED] : %271%2527,ovh_cons_secret%3d%27[REDACTED]%27%2fnext%253a[REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        # I1: --ovh-cons-key= / --ovh-cons-secret= P1 leak + idempotency
        (
            _join("--ovh-cons-", "sec", "ret=%2520Bas", "ic %27", "YWJj", "ZGVm=="),
            "--ovh-cons-secret=[REDACTED]",
            (_join("YWJj", "ZGVm=="),),
        ),
        (
            _join("--ovh-cons-", "sec", "ret=%0aContent-Type : %2522a%2526", "Sup3r", "S3cr3t", "Tok99%2522"),
            "--ovh-cons-secret=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "--ovh-cons-", "key=#X-Custom = %2522a%23", "Xq7Km9", "Zr4Lp2", "Vw88'%252cAb-Cd=%5c%22completed%5c%22"
            ),
            "--ovh-cons-key=[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("--ovh-cons-", "key=%20X-Api-", "Key %253a 'MyS3", "cr3t/", "Sup3r", "S3cr3t", "Tok99'"),
            "--ovh-cons-key=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        # I2 & additional C8/C9/fresh differential fuzz guards
        (
            _join(
                "tok",
                "en=[REDACTED];Ab-Cd%253d%22users/",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88@example.com%22%2520users/alice@example.com%253a%22retry%22%252cX-Custom %253a \\'a%2523",
                "Sup3r",
                "S3cr3t",
                "Tok99%2527",
            ),
            "token=[REDACTED] %252cX-Custom %253a [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "Auth",
                "orization: Bas",
                "ic [REDACTED]\r\novh_cons_",
                "sec",
                "ret:%5c%22retry%2527\r\nX-Api-",
                "Key %253a 'completed'%2523Ab-Cd%253a%22a%252c",
                "An0th3r",
                "S3cr3t",
                'Z88\\\\" @ok, done %3d%22a#',
                "An0th3r",
                "S3cr3t",
                "Z88%22",
            ),
            "Authorization: Basic [REDACTED]\novh_cons_secret:[REDACTED]\nX-Api-Key %253a [REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"),),
        ),
        (
            _join(
                "Bea",
                "rer%2520[REDACTED]%2cC:/Users%3a%2527",
                "An0th3r",
                "S3cr3t",
                "Z88%2527 Bas",
                "ic :1 // [REDACTED] :/ b %3a %255c%2522MyS3",
                "cr3t/",
                "Sup3r",
                "S3cr3t",
                "Tok99%253bok done  %253a %5c%22a%2526",
                "Sup3r",
                "S3cr3t",
                "Tok99\\'",
            ),
            "Bearer%2520[REDACTED] done  %253a [REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "url=//=://X-Api-",
                "Key%253aready%5c%22%2523%253da%252c",
                "Sup3r",
                "S3cr3t",
                'Tok99%20ok done %3d\\\\"a%3a',
                "Sup3r",
                "S3cr3t",
                'Tok99\\\\"',
            ),
            "url=//=://X-Api-Key%253a[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "WWW-Auth",
                "enticate: Dig",
                "est [REDACTED] Dig",
                "est %5c%22a%252f",
                "Sup3r",
                "S3cr3t",
                "Tok99%5c%22%2c%253dC:/",
                "Sup3r",
                "S3cr3t",
                "Tok99%5c%22;cnonce:'a%3a",
                "Sup3r",
                "S3cr3t",
                "Tok99'",
            ),
            "WWW-Authenticate: Digest [REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "Bas",
                "ic [REDACTED]%20users/",
                "Sup3r",
                "S3cr3t",
                'Tok99@example.com%3a"',
                "An0th3r",
                "S3cr3t",
                "Z88\"%2cfoo:ok %3d'",
                "Sup3r",
                "S3cr3t",
                "Tok99'",
            ),
            'Basic [REDACTED]"[REDACTED]"%2cfoo:[REDACTED]',
            (_join("Sup3r", "S3cr3t", "Tok99"), _join("An0th3r", "S3cr3t", "Z88")),
        ),
        (
            _join(
                "Auth",
                "orization: //[REDACTED]://the and %3d%2522ok%20",
                "Sup3r",
                "S3cr3t",
                "Tok99%2522:/C:/MyS3",
                "cr3t%271%27#pass",
                'word%3d\\"a%2f',
                "Sup3r",
                "S3cr3t",
                'Tok99\\"',
            ),
            'Authorization: [REDACTED] #password%3d\\"[REDACTED]\\"',
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("curl --user=[REDACTED]%2526ok, done :%5c%22MyS3", "cr3t/", "Sup3r", "S3cr3t", "Tok99%5c%22"),
            "curl --u[REDACTED], done :[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join(
                "curl -u[REDACTED] @users/alice@example.com",
                "YWJj",
                "ZGVm==%27 // [REDACTED] :/ Bea",
                "rer %3a%22a\nb%22%252fC:/Users %253a \\'a%3d",
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88"',
            ),
            "curl -u[REDACTED]\nb%22%252fC:/Users %253a \\'a%3d" + _join("Xq7Km9", "Zr4Lp2", 'Vw88"'),
            (_join("YWJj", "ZGVm=="),),
        ),
        (
            _join("Bea", "rer a%253b", "Xq7Km9", "Zr4Lp2", "Vw88%27"),
            "Bearer [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
    ],
)
def test_sanitize_diagnostic_round11_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: [REDACTED] + pct-encoded delim + bare @ non-host / smuggled userinfo vs benign email
        (
            _join("[REDACTED]%20foo@", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("[REDACTED]%26foo@", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("[REDACTED]%3bfoo@", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("[REDACTED]%23foo@", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("[REDACTED]%2cfoo@", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("[REDACTED]%2520foo@", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("[REDACTED]%20", "Xq7Km9", "Zr4Lp2", "Vw88", "@example.com"),
            "[REDACTED]@example.com",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        ("[REDACTED]%20alice@example.com", "[REDACTED]%20alice@example.com", ()),
        # I1: narrowed //=:// exemption only skips when a sensitive KV key leads the segment after '//'
        (
            _join("url=//=://FooBar%3aa%23", "Xq7Km9", "Zr4Lp2", "Vw88%2527"),
            "url=//=[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("url=//=://X-Custom%5c%22a%2526", "Sup3r", "S3cr3t", "Tok99%5c%22"),
            "url=//=[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("url=//=://tok", "en%3aa%23", "Xq7Km9", "Zr4Lp2", "Vw88%2527"),
            "url=//=://token:[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join(
                "//=://response='a%253a",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88'%252frealm %3d %2522C:/",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%2522%250aok  = %22",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%22:/D:/data %253a ",
                "AbCd",
                "1234%2527",
            ),
            "//=[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"), _join("AbCd", "1234")),
        ),
        # I2: hyphenated header names must not be globally excluded from _looks_like_smuggled_secret
        (
            _join("Bea", "rer%20[REDACTED];Content-Type %253a ", "An0th3r", "S3cr3t", "Z88"),
            "Bearer [REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"),),
        ),
        (
            _join(
                "Bea",
                "rer%20[REDACTED];Content-Type %253a %22a\\",
                "An0th3r",
                "S3cr3t",
                'Z88%22/cnonce%3a"a.b:',
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%27%2526C:/Users %253a 'a#",
                "An0th3r",
                "S3cr3t",
                "Z88%5c%22",
            ),
            'Bearer [REDACTED]"[REDACTED]',
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Xq7Km9", "Zr4Lp2", "Vw88")),
        ),
        # I3: percent-encoded quotes after raw sep and atomic [REDACTED] bracket preservation
        (
            _join(
                "curl -u[REDACTED]&C:/Users%271%27 @ovh_cons_",
                "sec",
                "ret%3d%2527",
                "An0th3r",
                "S3cr3t",
                "Z88%2527%20X-Api-",
                "Key %3a %5c%22ok%27",
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            "curl -u[REDACTED]&[REDACTED] @ovh_cons_secret=%27[REDACTED]%27 [REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "--ovh-cons-",
                "key=%20[REDACTED] = ",
                '\\\\"ready\\\\"%2cBar-Baz%3a\\\\"C:/',
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%5c%22",
            ),
            '--ovh-cons-key=[REDACTED] = \\\\"ready\\\\"%2cBar-Baz%3a[REDACTED]',
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join(
                "Bea",
                "rer%20ok%252fpass",
                "word%3da#",
                "An0th3r",
                "S3cr3t",
                "Z88%250aopaque %3a %5c%22ok%20",
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88"%0a%3d\\\\"a%23',
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88\\\\"',
            ),
            "Bearer [REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Xq7Km9", "Zr4Lp2", "Vw88")),
        ),
        (
            _join("wget --user=[REDACTED]%23docs/", "Sup3r", "S3cr3t", "Tok99@example.com"),
            "wget --u[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("ovh_cons_", "sec", "ret=%27", "Sup3r", "S3cr3t", "Tok99%27%20retry"),
            "ovh_cons_secret=%27[REDACTED]%27%20retry",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("ovh_cons_", "sec", "ret=%27[REDACTED]%27%20retry"),
            "ovh_cons_secret=%27[REDACTED]%27%20retry",
            (),
        ),
    ],
)
def test_sanitize_diagnostic_round12_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert "[REDACTED]]" not in p1
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C1: //=:// leading sensitive KV with %20/%2520/%09/%2509 before sep
        (
            _join(
                "//=://pass", "word%20:%20", "Xq7Km9", "Zr4Lp2", "Vw88%20opaque=%2522", "Kz9Pm2", "Qt8Wn4", 'Vb77\\\\"'
            ),
            '//=://password%20:%20[REDACTED]"',
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"), _join("Kz9Pm2", "Qt8Wn4", "Vb77")),
        ),
        (
            _join(
                "x=//=://tok",
                "en%20:%20",
                "Sup3r",
                "S3cr3t",
                "Tok99:pass",
                "word%253d\\'",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%5c%27",
            ),
            "x=//=://token%20:%20[REDACTED]'[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"), _join("Xq7Km9", "Zr4Lp2", "Vw88")),
        ),
        (
            _join(
                "x=//=://X-Api-",
                "Key%20:%20",
                "An0th3r",
                "S3cr3t",
                'Z88/realm%253d\\"',
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88\\'",
            ),
            "x=//=://X-Api-Key%20:%20[REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Xq7Km9", "Zr4Lp2", "Vw88")),
        ),
        (
            _join(
                "//=://pass",
                "word%2520:%2520",
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88%252frealm%253a""',
                "An0th3r",
                "S3cr3t",
                'Z88"',
            ),
            "//=://password%2520:%2520[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"), _join("An0th3r", "S3cr3t", "Z88")),
        ),
        (
            _join("url=//=://pass", "word%20=%20", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "url=//=://password%20=%20[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("url=//=://tok", "en%09:%09", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "url=//=[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join("url=//=://tok", "en%2509:%2509", "Xq7Km9", "Zr4Lp2", "Vw88"),
            "url=//=[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        # C1: //=:// non-sensitive lead followed by empty-quote or multi-span a.b: secret tails
        (
            _join(
                "url=//=://\\\\ready : %2522ready",
                "An0th3r",
                "S3cr3t",
                "Z88\\X-Api-",
                "Key%253a'ready",
                "Kz9Pm2",
                "Qt8Wn4",
                'Vb77\\"/X-Api-',
                'Key=""a\\',
                "An0th3r",
                "S3cr3t",
                "Z88'%252cX-Custom-Header%20:%20\"ready",
                "Sup3r",
                "S3cr3t",
                "Tok99\\\\'",
            ),
            "url=//=[REDACTED]",
            (
                _join("An0th3r", "S3cr3t", "Z88"),
                _join("Kz9Pm2", "Qt8Wn4", "Vb77"),
                _join("Sup3r", "S3cr3t", "Tok99"),
            ),
        ),
        (
            _join("//=://path='a%253a", "Kz9Pm2", "Qt8Wn4", "Vb77%3btok", "en=''", "Sup3r", "S3cr3t", "Tok99%27"),
            "//=[REDACTED]'[REDACTED]",
            (_join("Kz9Pm2", "Qt8Wn4", "Vb77"), _join("Sup3r", "S3cr3t", "Tok99")),
        ),
        (
            _join(
                "url=//=://FooBar%20=%20", "Xq7Km9", "Zr4Lp2", "Vw88:tok", "en%253d''", "An0th3r", "S3cr3t", "Z88%27"
            ),
            "url=//=[REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"), _join("An0th3r", "S3cr3t", "Z88")),
        ),
        (
            _join(
                "//=://%26completed%253d%5c%27a.b:",
                "Sup3r",
                "S3cr3t",
                "Tok99%2523next%3d%2522ready",
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88"%253bX-Api-',
                "Key:%22ready",
                "Kz9Pm2",
                "Qt8Wn4",
                "Vb77\"%20Authorization%253a'a.b:",
                "AbCd",
                "1234",
                "EfGh",
                "5678%5c%27",
            ),
            "//=[REDACTED] a.b:[REDACTED]",
            (
                _join("Sup3r", "S3cr3t", "Tok99"),
                _join("Xq7Km9", "Zr4Lp2", "Vw88"),
                _join("Kz9Pm2", "Qt8Wn4", "Vb77"),
                _join("AbCd", "1234", "EfGh", "5678"),
            ),
        ),
        (
            _join(
                "//=://%2523a%20=%20\\\\'ready",
                "An0th3r",
                "S3cr3t",
                "Z88''%26api_",
                "key%2520:%2520\\\\'a.b:alice\\\\\"&C:/Users = %27a.b:",
                "Kz9Pm2",
                "Qt8Wn4",
                "Vb77%5c%27",
            ),
            "//=[REDACTED] a.b:[REDACTED]",
            (_join("An0th3r", "S3cr3t", "Z88"), _join("Kz9Pm2", "Qt8Wn4", "Vb77")),
        ),
        # C2: Bearer%20[REDACTED] continues past %2526 KV boundary after absorbing %23 header-like prefix
        (
            _join(
                "Bea",
                "rer%20[REDACTED]%23Accept-Encoding%253aok%2526cnonce : %2522",
                "Xq7Km9",
                "Zr4Lp2",
                'Vw88""',
            ),
            "Bearer%20[REDACTED]%2526cnonce : [REDACTED]",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
        (
            _join(
                "Bea",
                "rer%20[REDACTED]%23Accept-Encoding%253aok%2526cnonce : %2522",
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%2522",
            ),
            "Bearer%20[REDACTED]%2526cnonce : %2522[REDACTED]%2522",
            (_join("Xq7Km9", "Zr4Lp2", "Vw88"),),
        ),
    ],
)
def test_sanitize_diagnostic_round13_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert "[REDACTED]]" not in p1
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C2: no-% //=:// non-sensitive lead followed by quoted/multi-span secret tails
        (
            _join(
                '//=://\\\\done : "',
                "AbCd",
                "1234",
                "EfGh",
                '5678\\"\\X-Api-Key\t:\t"a.b:',
                "Sup3r",
                "S3cr3t",
                "Tok99\\'/response=\\'ready",
                "An0th3r",
                "S3cr3t",
                "Z88\\'",
            ),
            "//=[REDACTED] a.b:[REDACTED]",
            (
                _join("AbCd", "1234", "EfGh", "5678"),
                _join("Sup3r", "S3cr3t", "Tok99"),
                _join("An0th3r", "S3cr3t", "Z88"),
            ),
        ),
        (
            _join(
                "x=//=://#completed : '",
                "AbCd",
                "1234",
                "EfGh",
                "5678\ttoken:''",
                "An0th3r",
                "S3cr3t",
                "Z88",
            ),
            "x=//=[REDACTED]'[REDACTED]",
            (
                _join("AbCd", "1234", "EfGh", "5678"),
                _join("An0th3r", "S3cr3t", "Z88"),
            ),
        ),
        # Multi-//=:// on one line: sensitive KV after [REDACTED]//=:// fails closed without %09 whitelist
        (
            _join(
                '//=://pw%20=%20\\"',
                "Xq7Km9",
                "Zr4Lp2",
                "Vw88%2527url=//=://secret%09=%09",
                '\\""',
                "An0th3r",
                "S3cr3t",
                "Z88%2522%2522",
            ),
            "//=[REDACTED]",
            (
                _join("Xq7Km9", "Zr4Lp2", "Vw88"),
                _join("An0th3r", "S3cr3t", "Z88"),
            ),
        ),
        (
            _join(
                "//=://error%20=%20%22%22",
                "AbCd",
                "1234",
                "EfGh",
                "5678%5c%27;url=//=://user \t:\t %5c%22",
                "An0th3r",
                "S3cr3t",
                'Z88\\\\";//=',
                "AbCd",
                "1234",
                "EfGh",
                "5678;//=",
                "An0th3r",
                "S3cr3t",
                "Z88",
            ),
            '//=[REDACTED];url=//=[REDACTED]";//=[REDACTED];//=[REDACTED]',
            (
                _join("AbCd", "1234", "EfGh", "5678"),
                _join("An0th3r", "S3cr3t", "Z88"),
            ),
        ),
        # I1: %2520%09 fails closed to url=//=[REDACTED]; %20\t stays idempotent when split on tab
        (
            _join(
                "url=//=://pass%2520%09:%2520",
                '""',
                "AbCd",
                "1234",
                "EfGh",
                "5678'''",
            ),
            "url=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            'url=//=://pass%20\t:%20""[REDACTED]',
            'url=//=://pass%20\t:%20""[REDACTED]',
            (),
        ),
    ],
)
def test_sanitize_diagnostic_round14_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert "[REDACTED]]" not in p1
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("unit", "divisor"),
    [
        ("url=//=://ready%20:%20x%20", 26),
        ("//=://ready : %2522x;", 22),
        ("//=://ready : x; ", 17),
    ],
)
def test_sanitize_diagnostic_round14_c1_linear_scaling(unit: str, divisor: int) -> None:
    small = unit * (1000 // divisor)
    large = unit * (8000 // divisor)
    a11y.sanitize_diagnostic(small)
    t0 = time.process_time()
    a11y.sanitize_diagnostic(small)
    t_small = time.process_time() - t0
    t0 = time.process_time()
    a11y.sanitize_diagnostic(large)
    t_large = time.process_time() - t0
    assert t_large < 0.5
    assert t_large / max(t_small, 1e-4) < 16.0


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C14 C1: %09/%2509 in sensitive KV helpers must match _KV_RE (fail closed)
        (
            _join("[REDACTED]//=://sec", "ret%20%2509%253D%20\t", "AbCd", "1234", "EfGh", "5678"),
            "[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join("url=//=[REDACTED]//=://tok", "en%09:\t%20", "AbCd", "1234", "EfGh", "5678"),
            "url=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        # C14 C2: d1_ext restricted to %20/%2520 and raw _KV_RE confirmation
        (
            _join("u=//=://pass", "word%09\t=%2509", "AbCd", "1234", "EfGh", "5678"),
            "u=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join("url=//=://pa", "ss%20%09\t:", "AbCd", "1234", "EfGh", "5678"),
            "url=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join("link=//=://sec", "ret%09%20\t%253D \t", "AbCd", "1234", "EfGh", "5678"),
            "link=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join("link=//=://host%20%2509%3d\t%22x%26//=://tok", "en%20%2509%3d\t", "AbCd", "1234", "EfGh", "5678"),
            "link=//=[REDACTED]%20%2509%3d\t%22x%26//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        # Sneaky encodings that decode to valid KV keys/whitespace but fail raw _KV_RE
        (
            _join("url=//=://pa", "ss%20%09%20\t:", "AbCd", "1234", "EfGh", "5678"),
            "url=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join("url=//=://api%5f", "key%20\t:", "AbCd", "1234", "EfGh", "5678"),
            "url=//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        # C13 I1 preserved with finditer skipping leading url= match
        (
            _join("url=//=://pa", "ss%20\t:", "AbCd", "1234", "EfGh", "5678"),
            "url=//=://pass%20\t:[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
    ],
)
def test_sanitize_diagnostic_round15_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert "[REDACTED]]" not in p1
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("inp", "expected", "forbidden"),
    [
        # C15 C1: literal '://' after whitespace is a URL scheme separator, not a KV colon separator
        (
            _join("[REDACTED]//=://pass ://", "Mv4N", "x8Rp", "2Tq6", "Hj33"),
            "[REDACTED]",
            (_join("Mv4N", "x8Rp", "2Tq6", "Hj33"),),
        ),
        (
            _join("[REDACTED]//=://pwd://", "Sup3r", "S3cr3t", "Tok99"),
            "[REDACTED]",
            (_join("Sup3r", "S3cr3t", "Tok99"),),
        ),
        (
            _join("url=//=[REDACTED]//=://password://", "Mv4N", "x8Rp", "2Tq6", "Hj33"),
            "url=//=[REDACTED]",
            (_join("Mv4N", "x8Rp", "2Tq6", "Hj33"),),
        ),
        # 505_SL_k5_2909
        (
            _join(
                'url=//=://token://"',
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
                ",//=://ready%20%09%20\t://ok,//=://token://",
                "Kz9P",
                "m2Qt",
                "8Wn4",
                "Vb77",
            ),
            'url=//=[REDACTED]"[REDACTED],//=[REDACTED]%20\t://ok,//=[REDACTED]',
            (
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
                _join("Kz9P", "m2Qt", "8Wn4", "Vb77"),
            ),
        ),
        # 505_SL_k3_2955
        (
            _join("[REDACTED]//=://pass ://%5c%22", "Mv4N", "x8Rp", "2Tq6", "Hj33"),
            "[REDACTED]",
            (_join("Mv4N", "x8Rp", "2Tq6", "Hj33"),),
        ),
        # All 14 C15 C1 ML hits
        (
            _join(
                "//=://pwd=[REDACTED]\n  next=//=://ready\x0b://x,foo=bar\n  [REDACTED]//=://pwd%2520://",
                "An0t",
                "h3rS",
                "3cr3",
                "tZ88",
            ),
            "//=://pwd=[REDACTED]\n  next=//=[REDACTED],foo=bar\n  [REDACTED]",
            (_join("An0t", "h3rS", "3cr3", "tZ88"),),
        ),
        (
            _join(
                "url=//=://ready\r://x\r\nkey=//=://ready%20%09://x%20foo=bar\r\n[REDACTED]//=://password\r://",
                "AbCd",
                "1234",
                "EfGh",
                "5678",
            ),
            "url=//=[REDACTED]\nkey=//=[REDACTED]%20foo=bar\n[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join(
                "url=//=://link%20\t://x\r\nu=//=://tok%65n%20://Bearer ",
                "An0t",
                "h3rS",
                "3cr3",
                "tZ88",
                "%3b//=://link%20\t://ok%3b//=://token%20://",
                "Sup3r",
                "S3cr3t",
                "Tok99",
                "\r\n[REDACTED]//=://tok%65n%20\t://",
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            "url=//=[REDACTED]\nu=//=[REDACTED]%3b//=[REDACTED]%20\t://ok%3b//=[REDACTED]\n[REDACTED]",
            (
                _join("An0t", "h3rS", "3cr3", "tZ88"),
                _join("Sup3r", "S3cr3t", "Tok99"),
            ),
        ),
        (
            _join(
                "Authorization: Bearer ",
                "Sup3r",
                "S3cr3t",
                "Tok99",
                "\n  link=//=://pass%09\t://%22%22",
                "Sup3r",
                "S3cr3t",
                "Tok99",
                "\n  [REDACTED]//=://pass \t%20://",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
            ),
            "Authorization: [REDACTED]\n  link=//=[REDACTED]\n  [REDACTED]",
            (
                _join("Sup3r", "S3cr3t", "Tok99"),
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
            ),
        ),
        (
            _join(
                "url=//=://foo\x0b://x\n  next=//=://api_key%2520\t%3a//'",
                "Kz9P",
                "m2Qt",
                "8Wn4",
                "Vb77",
                "\n  [REDACTED]//=://api_key\x0b://",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
            ),
            "url=//=[REDACTED]\n  next=//=://api_key%2520\t%3a[REDACTED]'[REDACTED]\n  [REDACTED]",
            (
                _join("Kz9P", "m2Qt", "8Wn4", "Vb77"),
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
            ),
        ),
        (
            _join(
                "Authorization: Bearer ",
                "Kz9P",
                "m2Qt",
                "8Wn4",
                "Vb77",
                "\r\nnext=//=://pwd%2520\t%3d          ",
                "Kz9P",
                "m2Qt",
                "8Wn4",
                "Vb77",
                "\r\n[REDACTED]//=://pwd://",
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            "Authorization: [REDACTED]\nnext=//=://pwd%2520\t%3d          [REDACTED]\n[REDACTED]",
            (
                _join("Kz9P", "m2Qt", "8Wn4", "Vb77"),
                _join("Sup3r", "S3cr3t", "Tok99"),
            ),
        ),
        (
            _join(
                "header: ok\n  //=://api_key%2520\t=          ",
                "Sup3r",
                "S3cr3t",
                "Tok99",
                "\n  [REDACTED]//=://api_key%20://",
                "An0t",
                "h3rS",
                "3cr3",
                "tZ88",
            ),
            "header: ok\n  //=://api_key%2520\t=          [REDACTED]\n  [REDACTED]",
            (
                _join("Sup3r", "S3cr3t", "Tok99"),
                _join("An0t", "h3rS", "3cr3", "tZ88"),
            ),
        ),
        (
            _join(
                '//=://secret=[REDACTED]\n//=://secret%20%2520\t:"',
                "AbCd",
                "1234",
                "EfGh",
                "5678",
                "\n[REDACTED]//=://secret://",
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            '//=://secret=[REDACTED]\n//=://secret%20%2520\t:"[REDACTED]\n[REDACTED]',
            (
                _join("AbCd", "1234", "EfGh", "5678"),
                _join("Sup3r", "S3cr3t", "Tok99"),
            ),
        ),
        (
            _join(
                "Authorization: Bearer ",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
                "\n  url=//=://api_key\t%20://%5c%22",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
                "\n  [REDACTED]//=://api_key%20://",
                "An0t",
                "h3rS",
                "3cr3",
                "tZ88",
            ),
            "Authorization: [REDACTED]\n  url=//=[REDACTED]\n  [REDACTED]",
            (
                _join("Mv4N", "x8Rp", "2Tq6", "Hj33"),
                _join("An0t", "h3rS", "3cr3", "tZ88"),
            ),
        ),
        (
            _join(
                "url=//=://status ://x\n  key=%2f%2f%3d%3a%2f%2fsecret%2520://%2520",
                "Sup3r",
                "S3cr3t",
                "Tok99",
                "\n  [REDACTED]//=://secret ://",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
            ),
            "url=//=[REDACTED]\n  key=//=[REDACTED]\n  [REDACTED]",
            (
                _join("Sup3r", "S3cr3t", "Tok99"),
                _join("Mv4N", "x8Rp", "2Tq6", "Hj33"),
            ),
        ),
        (
            _join(
                "url=//=://ready%2520://x\nhref=//=://api_key%2520\t%3d          ",
                "An0t",
                "h3rS",
                "3cr3",
                "tZ88",
                "\n[REDACTED]//=://api_key%2520://",
                "Sup3r",
                "S3cr3t",
                "Tok99",
            ),
            "url=//=[REDACTED]\nhref=//=://api_key%2520\t%3d          [REDACTED]\n[REDACTED]",
            (
                _join("An0t", "h3rS", "3cr3", "tZ88"),
                _join("Sup3r", "S3cr3t", "Tok99"),
            ),
        ),
        (
            _join(
                "Authorization: Bearer ",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
                "\nurl=//=[REDACTED]//=://password\x0b://%22%22",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
                "\n//=://password\x0b://",
                "AbCd",
                "1234",
                "EfGh",
                "5678",
            ),
            "Authorization: [REDACTED]\nurl=//=[REDACTED]\n//=[REDACTED]",
            (
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
                _join("AbCd", "1234", "EfGh", "5678"),
            ),
        ),
        (
            _join(
                "header: ok\r\nlink=//=://next%20%2509://%22x,//=://token%20%2509://''",
                "An0t",
                "h3rS",
                "3cr3",
                "tZ88",
                "\r\n[REDACTED]//=://token\x0b://",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
            ),
            "header: ok\nlink=//=[REDACTED],//=[REDACTED]\n[REDACTED]",
            (
                _join("An0t", "h3rS", "3cr3", "tZ88"),
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
            ),
        ),
        (
            _join(
                'url=//=://mode\r://x\ntarget=//=://mode \t%20://""ok%20token\r://',
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
                "\n[REDACTED]//=://token\r://",
                "AbCd",
                "1234",
                "EfGh",
                "5678",
            ),
            "url=//=[REDACTED]\ntarget=//=[REDACTED]\n[REDACTED]",
            (
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
                _join("AbCd", "1234", "EfGh", "5678"),
            ),
        ),
        # C15 I1 (505_ML_k5_2105): strictly idempotent across P1 -> P2 -> P3 with zero leaks
        (
            _join(
                "Authorization: Bearer ",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
                "\n  next=//=://token%2520\t%3aBearer ",
                "Xq7K",
                "m9Zr",
                "4Lp2",
                "Vw88",
                ",//=://bar%2509%3aok,//=://token%2520\t%3a",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
                "\n  //=://token%2520\t%3a",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
            ),
            (
                "Authorization: [REDACTED]\n"
                "  next=//=://token%2520\t%3a[REDACTED],//=[REDACTED],//=://token%2520\t%3a[REDACTED]\n"
                "  //=://token%2520\t%3a[REDACTED]"
            ),
            (
                _join("Xq7K", "m9Zr", "4Lp2", "Vw88"),
                _join("Mv4N", "x8Rp", "2Tq6", "Hj33"),
            ),
        ),
        # Cross-comma skip_until slicing & percent-encoded //=:// + d1_ext consistency
        (
            _join(
                "next=%2f%2f%3d%3a%2f%2ftoken%2520%09%3aBearer ",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
                ",//=://bar%2509%3aok,//=://token%2520\t%3a",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
            ),
            "next=//=://token%20\t:[REDACTED],//=[REDACTED],//=://token%2520\t%3a[REDACTED]",
            (_join("Mv4N", "x8Rp", "2Tq6", "Hj33"),),
        ),
        (
            _join(
                "next=//=://token%20%2520\t%3aBearer ",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
                ",//=://token%2520\t%3a",
                "Mv4N",
                "x8Rp",
                "2Tq6",
                "Hj33",
            ),
            "next=//=://token%20%2520\t%3a[REDACTED],//=://token%2520\t%3a[REDACTED]",
            (_join("Mv4N", "x8Rp", "2Tq6", "Hj33"),),
        ),
        (
            _join("%2f%2f%3d%3a%2f%2fpass%2520\t://", "AbCd", "1234", "EfGh", "5678"),
            "//=[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
        (
            _join("%2f%2f%3d%3a%2f%2fpass%2520\t%3a//", "AbCd", "1234", "EfGh", "5678"),
            "%2f%2f%3d%3a%2f%2fpass%2520\t%3a[REDACTED]",
            (_join("AbCd", "1234", "EfGh", "5678"),),
        ),
    ],
)
def test_sanitize_diagnostic_round16_regressions(inp: str, expected: str, forbidden: tuple[str, ...]) -> None:
    p1 = a11y.sanitize_diagnostic(inp)
    p2 = a11y.sanitize_diagnostic(p1)
    p3 = a11y.sanitize_diagnostic(p2)
    assert "[REDACTED]]" not in p1
    for item in forbidden:
        assert item not in p1
    assert p1 == expected
    assert p1 == p2 == p3


@pytest.mark.parametrize(
    ("inp", "expected"),
    [
        (_join("Private-", "Lines: 1", "\\r\\n", "AAAA", "BBBB"), "Private-Lines: [REDACTED]"),
        (_join("Private-", "Lines: 1", "\\\\r\\\\n", "AAAA", "BBBB"), "Private-Lines: [REDACTED]"),
        (_join("Private-", "Lines: 1", "\n", "AAAA", "BBBB"), "Private-Lines: [REDACTED]"),
        (_join("Private-", "Lines: 1", "\\n", "AAAA", "BBBB"), "Private-Lines: [REDACTED]"),
        (_join("Private-", "Lines: 1", "\\r", "AAAA", "BBBB"), "Private-Lines: [REDACTED]"),
        (_join("Private-", "Lines: 1", "\r\n", "AAAA", "BBBB"), "Private-Lines: [REDACTED]"),
        (_join("Private-", "Lines: 1", "\\r\\n", "AAAA:bad"), "Private-Lines: [REDACTED]\\r\\nAAAA:bad"),
        (_join("Private-", "Lines: 1", "\n", "AAAA:bad"), "Private-Lines: [REDACTED]\nAAAA:bad"),
        (
            _join(
                "Private-",
                "Lines: 2",
                "\\r\\n",
                "AAAA",
                "\\\\r\\\\n",
                "BBBB",
                "\n",
                "CCCC",
                "\\r",
                "DDDD",
                "\\n",
                "EEEE",
            ),
            "Private-Lines: [REDACTED]",
        ),
    ],
)
def test_sanitize_diagnostic_ppk_lines_equivalence(inp: str, expected: str) -> None:
    out = a11y.sanitize_diagnostic(inp)
    assert out == expected
    assert a11y.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param(_join("Private-", "Lines: 1") + ("\\r\\n" * 4000) + "!", id="esc_crlf_4000"),
        pytest.param(_join("Private-", "Lines: 1") + ("r\\n\\" * 2000) + "!", id="r_esc_lf_bs_2000"),
        pytest.param(_join("Private-", "Lines: 1\\") + ("r\\n\\" * 2000) + "!", id="bs_r_esc_lf_bs_2000"),
    ],
)
def test_sanitize_diagnostic_ppk_lines_no_backtracking(payload: str) -> None:
    t0 = time.process_time()
    out = a11y.sanitize_diagnostic(payload)
    elapsed = time.process_time() - t0
    assert out.startswith("Private-Lines: [REDACTED]")
    assert elapsed < 0.05
