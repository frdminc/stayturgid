"""Unit and security tests for fleet_privileges validation and diagnostic sanitization."""

from __future__ import annotations

import importlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from ansible_collections.stayturgid.android_common.plugins.module_utils import (
    fleet_privileges as fp,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_UTILS_DIR = REPO_ROOT / "ansible_collections" / "stayturgid" / "android_common" / "plugins" / "module_utils"
PROFILES_JSON = REPO_ROOT / "control" / "lib" / "fleet_app_profiles.json"


def _join(*parts: str) -> str:
    return "".join(parts)


class StrSub(str):
    pass


class ListSub(list):
    pass


class DictSub(dict):
    pass


def _noop_run(_cmd: Any) -> tuple[int, str, str]:
    return 0, "", ""


def test_real_fleet_app_profiles_validate() -> None:
    profiles = json.loads(PROFILES_JSON.read_text(encoding="utf-8"))
    assert type(profiles) is list
    for profile in profiles:
        fp.apply_profile(_noop_run, "R5CX12345AB", profile, check_mode=True, skip_missing=True)


def test_standalone_sys_path_import_matches_collection_api() -> None:
    path_str = str(MODULE_UTILS_DIR)
    added = False
    if path_str not in sys.path:
        sys.path.insert(0, path_str)
        added = True
    try:
        mod_name = "fleet_privileges"
        prev = sys.modules.pop(mod_name, None)
        try:
            standalone = importlib.import_module(mod_name)
            assert standalone.BATTERY_APPOPS == fp.BATTERY_APPOPS
            assert standalone.UNUSED_APPOPS == fp.UNUSED_APPOPS
            assert standalone.STANDBY_BUCKET_ACTIVE == fp.STANDBY_BUCKET_ACTIVE
            assert standalone.STANDBY_BUCKET_ACTIVE_VALUES == fp.STANDBY_BUCKET_ACTIVE_VALUES
            assert callable(standalone.apply_profiles)
            assert callable(standalone.sanitize_diagnostic)
        finally:
            if prev is None:
                sys.modules.pop(mod_name, None)
            else:
                sys.modules[mod_name] = prev
    finally:
        if added and path_str in sys.path:
            sys.path.remove(path_str)


@pytest.mark.parametrize(
    "device",
    [
        "dev",
        "R5CX12345AB",
        "emulator-5554",
        "100.64.0.1:5555",
        "[::1]:5555",
        "adb-SERIAL-JIE0Dg (2)._adb-tls-connect._tcp",
    ],
)
def test_valid_device_identifiers_accepted(device: str) -> None:
    changed, results = fp.apply_profile(
        _noop_run,
        device,
        {"package": "com.example.app", "battery_unrestricted": True},
        check_mode=True,
        skip_missing=False,
    )
    assert changed is True
    assert results[0]["package"] == "com.example.app"


@pytest.mark.parametrize(
    "bad_device,exc",
    [
        ("", ValueError),
        (" ", ValueError),
        (" dev", ValueError),
        ("dev ", ValueError),
        ("-s", ValueError),
        ("--version", ValueError),
        ("dev;id", ValueError),
        ("dev$(id)", ValueError),
        ("dev|cat", ValueError),
        ("dev/extra", ValueError),
        ("a" * 257, ValueError),
        (StrSub("dev"), TypeError),
        (b"dev", TypeError),
        (123, TypeError),
        (True, TypeError),
        (None, TypeError),
    ],
)
def test_invalid_device_rejected(bad_device: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc):
        fp.ensure_appop(_noop_run, bad_device, "com.example.app", "SYSTEM_ALERT_WINDOW", "allow")


FORBIDDEN_UNICODE_CHARS = [
    "\x00",
    "\x07",
    "\x08",
    "\n",
    "\r",
    "\t",
    "\x0b",
    "\x0c",
    "\x1b",
    "\x7f",
    "\x85",
    "\ud800",
    "\u200b",
    "\u200e",
    "\u202a",
    "\u202e",
    "\u2066",
    "\ufeff",
    "\u2028",
    "\u2029",
]


@pytest.mark.parametrize("ch", FORBIDDEN_UNICODE_CHARS)
def test_unicode_control_chars_rejected_in_all_string_inputs(ch: str) -> None:
    with pytest.raises(ValueError):
        fp.ensure_appop(_noop_run, "dev" + ch, "com.example.app", "SYSTEM_ALERT_WINDOW", "allow")
    with pytest.raises(ValueError):
        fp.ensure_appop(_noop_run, "dev", "com.example." + ch + "app", "SYSTEM_ALERT_WINDOW", "allow")
    with pytest.raises(ValueError):
        fp.ensure_appop(_noop_run, "dev", "com.example.app", "SYS" + ch + "OP", "allow")
    with pytest.raises(ValueError):
        fp.ensure_appop(_noop_run, "dev", "com.example.app", "SYSTEM_ALERT_WINDOW", "all" + ch + "ow")
    with pytest.raises(ValueError):
        fp.ensure_permission(_noop_run, "dev", "com.example.app", "android.permission." + ch + "CAMERA")


@pytest.mark.parametrize(
    "bad_pkg,exc",
    [
        ("", ValueError),
        ("singlelabel", ValueError),
        ("com.example;id", ValueError),
        ("com.example$(id)", ValueError),
        ("com..example", ValueError),
        ("com.1bad", ValueError),
        ("-com.example", ValueError),
        ("com." + "a" * 255, ValueError),
        (StrSub("com.example.app"), TypeError),
        (None, TypeError),
    ],
)
def test_invalid_package_rejected(bad_pkg: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc):
        fp.ensure_battery_unrestricted(_noop_run, "dev", bad_pkg)


@pytest.mark.parametrize(
    "bad_op,exc",
    [
        ("", ValueError),
        ("OP;id", ValueError),
        ("OP mode", ValueError),
        ("1BAD", ValueError),
        ("-OP", ValueError),
        ("A" * 129, ValueError),
        ("android:a:b", ValueError),
        (StrSub("SYSTEM_ALERT_WINDOW"), TypeError),
        (None, TypeError),
    ],
)
def test_invalid_appop_rejected(bad_op: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc):
        fp.ensure_appop(_noop_run, "dev", "com.example.app", bad_op, "allow")


def test_colon_canonical_appop_allowed() -> None:
    changed, status = fp.ensure_appop(
        lambda _cmd: (0, "Mode: allow\n", ""),
        "dev",
        "com.example.app",
        "android:system_alert_window",
        "allow",
    )
    assert (changed, status) == (False, "already")


@pytest.mark.parametrize(
    "bad_mode,exc",
    [
        ("", ValueError),
        ("allow;id", ValueError),
        ("ALLOW", ValueError),
        ("unknown", ValueError),
        ("a" * 33, ValueError),
        (StrSub("allow"), TypeError),
        (True, TypeError),
        (None, TypeError),
    ],
)
def test_invalid_appop_mode_rejected(bad_mode: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc):
        fp.ensure_appop(_noop_run, "dev", "com.example.app", "SYSTEM_ALERT_WINDOW", bad_mode)


@pytest.mark.parametrize(
    "bad_perm,exc",
    [
        ("", ValueError),
        ("CAMERA", ValueError),
        ("android.permission.CAMERA;id", ValueError),
        ("android.permission.CAMERA $(id)", ValueError),
        ("android.permission." + "A" * 250, ValueError),
        (StrSub("android.permission.CAMERA"), TypeError),
        (None, TypeError),
    ],
)
def test_invalid_permission_rejected(bad_perm: Any, exc: type[Exception]) -> None:
    with pytest.raises(exc):
        fp.ensure_permission(_noop_run, "dev", "com.example.app", bad_perm)


def test_strict_bool_callable_and_container_checks() -> None:
    with pytest.raises(TypeError):
        fp.ensure_appop("not-callable", "dev", "com.example.app", "SYSTEM_ALERT_WINDOW", "allow")
    bad_bools: tuple[Any, ...] = (0, 1, "true", None)
    for bad_bool in bad_bools:
        with pytest.raises(TypeError):
            fp.ensure_appop(_noop_run, "dev", "com.example.app", "SYSTEM_ALERT_WINDOW", "allow", check_mode=bad_bool)
        with pytest.raises(TypeError):
            fp.apply_profile(_noop_run, "dev", {"package": "com.example.app"}, skip_missing=bad_bool)
        with pytest.raises(TypeError):
            fp.apply_profiles(_noop_run, "dev", [], connect=bad_bool)

    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", DictSub({"package": "com.example.app"}))
    with pytest.raises(TypeError):
        fp.apply_profiles(_noop_run, "dev", ListSub([{"package": "com.example.app"}]))
    bad_profiles: Any = ({"package": "com.example.app"},)
    with pytest.raises(TypeError):
        fp.apply_profiles(_noop_run, "dev", bad_profiles)

    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "battery_unrestricted": 1})
    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "disable_unused_restrictions": "yes"})
    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "grant_all_runtime": 1})
    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "appops": ListSub([])})
    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "permissions": ListSub([])})
    with pytest.raises(TypeError):
        fp.apply_profile(
            _noop_run, "dev", {"package": "com.example.app", "appops": [DictSub({"op": "WRITE_SETTINGS"})]}
        )
    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {StrSub("package"): "com.example.app"})
    with pytest.raises(TypeError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "appops": [{StrSub("op"): "WRITE_SETTINGS"}]})


def test_profile_schema_and_bounds_checks() -> None:
    with pytest.raises(ValueError):
        fp.apply_profile(_noop_run, "dev", {})
    with pytest.raises(ValueError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "extra": True})
    with pytest.raises(ValueError):
        fp.apply_profile(
            _noop_run, "dev", {"package": "com.example.app", "appops": [{"op": "WRITE_SETTINGS", "extra": "x"}]}
        )
    with pytest.raises(ValueError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "appops": [{"mode": "allow"}]})
    with pytest.raises(ValueError):
        fp.apply_profiles(_noop_run, "dev", [{"package": "com.example.app"}] * 513)
    with pytest.raises(ValueError):
        fp.apply_profile(_noop_run, "dev", {"package": "com.example.app", "appops": [{"op": "WRITE_SETTINGS"}] * 129})
    with pytest.raises(ValueError):
        fp.apply_profile(
            _noop_run,
            "dev",
            {"package": "com.example.app", "permissions": ["android.permission.CAMERA"] * 257},
        )


def test_apply_profiles_validates_all_before_connect() -> None:
    calls: list[list[str]] = []

    def run(cmd: list[str]) -> tuple[int, str, str]:
        calls.append(cmd)
        return 0, "", ""

    with pytest.raises(ValueError):
        fp.apply_profiles(
            run,
            "100.64.0.1:5555",
            [{"package": "com.example.ok"}, {"package": "bad;id"}],
            connect=True,
        )
    assert calls == []


def test_helper_return_contracts_and_bool_rc_trap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fp.adb_shell, "appops_get", lambda *_a: (False, "Mode: allow\n", ""))
    with pytest.raises(TypeError):
        fp.ensure_appop(_noop_run, "dev", "com.example.app", "SYSTEM_ALERT_WINDOW", "allow")

    monkeypatch.setattr(fp.adb_shell, "appops_get", lambda *_a: (0, "Mode: allow\n"))
    with pytest.raises(TypeError):
        fp.ensure_appop(_noop_run, "dev", "com.example.app", "SYSTEM_ALERT_WINDOW", "allow")

    monkeypatch.setattr(fp.adb_shell, "permission_granted", lambda *_a: "true")
    with pytest.raises(TypeError):
        fp.ensure_permission(_noop_run, "dev", "com.example.app", "android.permission.CAMERA")

    monkeypatch.setattr(fp.adb_shell, "permission_granted", lambda *_a: False)
    monkeypatch.setattr(fp.adb_shell, "permission_requested", lambda *_a: True)
    monkeypatch.setattr(fp.adb_shell, "pm_grant", lambda *_a: (1, "granted"))
    with pytest.raises(TypeError):
        fp.ensure_permission(_noop_run, "dev", "com.example.app", "android.permission.CAMERA")

    monkeypatch.setattr(fp.adb_shell, "ungranted_runtime_permissions", lambda *_a: ("android.permission.CAMERA",))
    with pytest.raises(TypeError):
        fp.apply_profile(
            _noop_run,
            "dev",
            {"package": "com.example.app", "grant_all_runtime": True},
            skip_missing=False,
        )

    monkeypatch.setattr(
        fp.adb_shell,
        "ungranted_runtime_permissions",
        lambda *_a: ["android.permission.CAMERA"] * 513,
    )
    with pytest.raises(ValueError):
        fp.apply_profile(
            _noop_run,
            "dev",
            {"package": "com.example.app", "grant_all_runtime": True},
            skip_missing=False,
        )

    monkeypatch.setattr(
        fp.adb_shell,
        "ungranted_runtime_permissions",
        lambda *_a: ["android.permission.CAMERA;id"],
    )
    with pytest.raises(ValueError):
        fp.apply_profile(
            _noop_run,
            "dev",
            {"package": "com.example.app", "grant_all_runtime": True},
            skip_missing=False,
        )


def test_standby_bucket_nonzero_rc_not_treated_as_active() -> None:
    calls: list[str] = []

    def run(cmd: list[str]) -> tuple[int, str, str]:
        joined = " ".join(cmd)
        calls.append(joined)
        if joined.endswith("dumpsys deviceidle whitelist"):
            return 0, "user,com.example.app\n", ""
        if "cmd appops get" in joined:
            return 0, "Mode: allow\n", ""
        if "am get-standby-bucket" in joined:
            return 1, "active\n", "failed"
        if "am set-standby-bucket" in joined:
            return 0, "", ""
        return 0, "", ""

    changed, results = fp.ensure_battery_unrestricted(run, "dev", "com.example.app")
    assert changed is True
    assert any("am set-standby-bucket com.example.app active" in c for c in calls)
    assert any(item["kind"] == "standby_bucket" and item["status"] == "active" for item in results)


def test_post_notifications_monkey_launch_and_diagnostic_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    launched: list[str] = []
    slept: list[float] = []
    secret = _join("sk", "-", "ant-test1234567890abcd")

    def _fake_monkey(_r: Any, _d: str, p: str) -> tuple[int, str, str]:
        launched.append(p)
        return 0, "", ""

    monkeypatch.setattr(fp.adb_shell, "permission_granted", lambda *_a: False)
    monkeypatch.setattr(fp.adb_shell, "permission_requested", lambda *_a: True)
    monkeypatch.setattr(fp.adb_shell, "monkey_launch", _fake_monkey)
    monkeypatch.setattr(fp.time, "sleep", lambda secs: slept.append(secs))
    monkeypatch.setattr(
        fp.adb_shell,
        "pm_grant",
        lambda *_a: (False, _join("Authorization: Bearer ", secret, "\x1b[31m\u202e")),
    )

    changed, status = fp.ensure_permission(_noop_run, "dev", "com.example.app", "android.permission.POST_NOTIFICATIONS")
    assert changed is False
    assert launched == ["com.example.app"]
    assert slept == [2]
    assert status == "Authorization: Bearer [REDACTED]"
    assert secret not in status


def test_error_statuses_sanitized_across_battery_and_appops() -> None:
    secret_pw = _join("s3cr", "3tPw", "99")
    secret_tok = _join("tok", "Val", "778899")
    err_appop = _join("Error https://user:", secret_pw, "@example.com/a\x1b[0m")
    err_idle = _join("fail token=//", secret_tok, "&ok=1")
    err_bucket = _join("Err ", "Be", "\u200barer ", secret_tok)

    def run_unrestricted(cmd: list[str]) -> tuple[int, str, str]:
        joined = " ".join(cmd)
        if joined.endswith("dumpsys deviceidle whitelist"):
            return 0, "", ""
        if "dumpsys deviceidle whitelist +" in joined:
            return 1, "", err_idle
        if "cmd appops get" in joined:
            return 0, "Mode: ignore\n", ""
        if "cmd appops set" in joined:
            return 1, "", err_appop
        if "am get-standby-bucket" in joined:
            return 0, "rare\n", ""
        if "am set-standby-bucket" in joined:
            return 1, "", err_bucket
        return 0, "", ""

    changed, results = fp.ensure_battery_unrestricted(run_unrestricted, "dev", "com.example.app")
    assert changed is False
    flat = " ".join(item["status"] for item in results)
    assert secret_pw not in flat
    assert secret_tok not in flat
    assert "[REDACTED]" in flat
    assert "\x1b" not in flat
    assert "\u200b" not in flat

    def run_optimized(cmd: list[str]) -> tuple[int, str, str]:
        joined = " ".join(cmd)
        if joined.endswith("dumpsys deviceidle whitelist"):
            return 0, "user,com.example.app\n", ""
        if "dumpsys deviceidle whitelist -" in joined:
            return 1, "", err_idle
        if "cmd appops get" in joined:
            return 0, "Mode: allow\n", ""
        if "cmd appops set" in joined:
            return 1, "", err_appop
        return 0, "", ""

    changed_opt, results_opt = fp.ensure_battery_optimized(run_optimized, "dev", "com.example.app")
    assert changed_opt is False
    flat_opt = " ".join(item["status"] for item in results_opt)
    assert secret_pw not in flat_opt
    assert secret_tok not in flat_opt


def test_disable_unused_and_grant_all_runtime_check_mode() -> None:
    changed, items = fp.ensure_disable_unused(lambda _c: (0, "Mode: allow\n", ""), "dev", "com.example.app", True)
    assert changed is True
    assert items == [dict(kind="appops", op="AUTO_REVOKE_PERMISSIONS_IF_UNUSED", status="would_set")]

    changed_p, results_p = fp.apply_profile(
        _noop_run,
        "dev",
        {"package": "com.example.app", "grant_all_runtime": True},
        check_mode=True,
        skip_missing=False,
    )
    assert changed_p is True
    assert results_p == [
        dict(package="com.example.app", items=[dict(kind="permission", permission="*", status="would_grant")])
    ]


def test_sanitize_diagnostic_input_validation_and_truncation() -> None:
    with pytest.raises(TypeError):
        fp.sanitize_diagnostic(StrSub("hello"))
    bad_text: Any = b"hello"
    with pytest.raises(TypeError):
        fp.sanitize_diagnostic(bad_text)
    with pytest.raises(ValueError):
        fp.sanitize_diagnostic("hello", max_len=-1)
    with pytest.raises(ValueError):
        fp.sanitize_diagnostic("hello", max_len=True)
    assert fp.sanitize_diagnostic("") == ""
    assert fp.sanitize_diagnostic("hello", max_len=0) == ""

    msg = _join("fail token=", "supersecretvalue12345")
    truncated = fp.sanitize_diagnostic(msg, max_len=15)
    assert "supersecret" not in truncated
    assert "[RED" not in truncated
    assert truncated == "fail token="


SECRET_PROBES: list[tuple[str, str, list[str]]] = [
    ("uri_user_pw", _join("https://alice:", "s3cr3tPass", "@example.com/path"), ["alice:", "s3cr3tPass"]),
    ("uri_tok_only", _join("https://", "tok987654", "@api.example.com/v1"), ["tok987654"]),
    ("uri_user_empty_pw", _join("https://", "aliceOnly", ":@example.com/p"), ["aliceOnly"]),
    ("uri_empty_user_pw", _join("https://:", "onlyPass99", "@example.com/p"), ["onlyPass99"]),
    ("uri_pct_slash_pw", _join("https://alice:", "p%2F", "wSecret", "@example.com/"), ["wSecret"]),
    ("uri_raw_slash_pw", _join("https://alice:", "p/w", "Secret", "@example.com/"), ["p/w", "Secret"]),
    ("uri_multi_at", _join("https://a@", "bSecret", "@example.com/"), ["bSecret"]),
    ("uri_nested_query", _join("https://example.com/?n=https://u:", "nestedPw1", "@evil.test/x"), ["nestedPw1"]),
    ("uri_nested_path", _join("https://example.com/proxy/https://u:", "pathPw2", "@evil.test/x"), ["pathPw2"]),
    ("uri_ssh", _join("ssh://deploy:", "sshPw3", "@host.example/repo"), ["sshPw3"]),
    ("uri_postgres", _join("postgres://admin:", "dbPw4", "@db.example:5432/app"), ["dbPw4"]),
    ("uri_redis", _join("redis://:", "redisPw5", "@cache.example:6379/0"), ["redisPw5"]),
    ("slash_only_pw_1", _join("https://", "aliceSlash", ":/@example.com/x"), ["aliceSlash"]),
    ("slash_only_pw_2", _join("https://", "bobSlash", "://@example.com/x"), ["bobSlash"]),
    ("slash_only_pw_pct1", _join("https%3A%2F%2F", "pctUser1", "%3A%2F%40example.com%2Fx"), ["pctUser1"]),
    ("slash_only_pw_pct2", _join("https%253A%252F%252F", "pctUser2", "%253A%252F%2540example.com"), ["pctUser2"]),
    (
        "q_next_pct1_userinfo",
        _join("https://example.com/login?next=https%3A%2F%2Fu1%3A", "pwPct1", "%40evil.test%2Fp&ok=1"),
        ["pwPct1", "u1%3A"],
    ),
    (
        "q_next_pct2_userinfo",
        _join("https://example.com/login?next=https%253A%252F%252Fu2%253A", "pwPct2", "%2540evil.test%252Fp"),
        ["pwPct2", "u2%253A"],
    ),
    (
        "q_next_pct1_token",
        _join("https://example.com/?next=https%3A%2F%2Fhost%2F%3Ftoken%3D%2F%2F", "encTok1", "%26ok%3D1"),
        ["encTok1"],
    ),
    (
        "q_next_pct2_token",
        _join("https://example.com/?next=https%253A%252F%252Fhost%252F%253Ftoken%253D%252F%252F", "encTok2"),
        ["encTok2"],
    ),
    (
        "bare_q_next_enc",
        _join("next=https%3A%2F%2FbareU%3A", "barePw1", "%40evil.test%2Fhome"),
        ["bareU", "barePw1"],
    ),
    (
        "bare_q_next_enc2",
        _join("next=https%253A%252F%252FbareU2%253A", "barePw2", "%2540evil.test"),
        ["bareU2", "barePw2"],
    ),
    ("at_slash_bare_1", _join("https://userBare:", "pwBare1", "@/"), ["userBare", "pwBare1"]),
    ("at_slash_bare_2", _join("https://", "tokBare2", "@/"), ["tokBare2"]),
    ("at_slash_bare_3", _join("https://", "userBare3", ":/@/"), ["userBare3"]),
    ("redacted_scheme_creds", _join("[REDACTED]://redU:", "redPw1", "@example.com/x"), ["redU", "redPw1"]),
    ("redacted_userinfo_pw", _join("https://[REDACTED]:", "extraPw9", "@example.com/x"), ["extraPw9"]),
    ("redacted_userinfo_extra", _join("https://[REDACTED]", "smug99", "@example.com/x"), ["smug99"]),
    ("query_slash_slash_val", _join("https://example.com/api?token=//", "qSlashTok1", "&ok=1"), ["qSlashTok1"]),
    ("query_slash_slash_empty", "https://example.com/api?token=//&ok=1", ["token=//"]),
    ("query_api_key_slash_slash", _join("https://example.com/api?api_key=//", "qKeySlash2"), ["qKeySlash2"]),
    ("bare_token_slash_slash_val", _join("token=//", "bareSlashTok3"), ["bareSlashTok3"]),
    ("bare_token_slash_slash_empty", "token=//", ["//"]),
    ("query_key_param", _join("https://example.com/maps?key=", "mapsKey123456"), ["mapsKey123456"]),
    ("auth_bearer_hdr", _join("Authorization: Bearer ", "eySecretTok.123"), ["eySecretTok.123"]),
    ("auth_basic_hdr", _join("Authorization: Basic ", "dXNlcjpwYXNz"), ["dXNlcjpwYXNz"]),
    (
        "auth_digest_hdr",
        _join('Authorization: Digest username="Mufasa", realm="r", nonce="dcd9", response="', "6629fae49393", '"'),
        ["Mufasa", "6629fae49393"],
    ),
    (
        "auth_sigv4_hdr",
        _join(
            "Authorization: AWS4",
            "-HMAC-SHA256 ",
            "Cred",
            "ential=",
            "CRED123/us-east-1/s3",
            ", Signed",
            "Headers=host, Signa",
            "ture=",
            "sig999aaa",
        ),
        ["CRED123", "sig999aaa"],
    ),
    ("proxy_auth_hdr", _join("Proxy-Authorization: Bearer ", "proxySecret44"), ["proxySecret44"]),
    ("standalone_bearer", _join("upstream failed Bearer ", "abc123_tok99"), ["abc123_tok99"]),
    ("standalone_basic", _join("upstream failed Basic ", "YWRtaW46c2VjcmV0"), ["YWRtaW46c2VjcmV0"]),
    (
        "standalone_digest",
        _join('Digest username="alice", nonce="n1", response="', "deadbeef1234", '"'),
        ["alice", "deadbeef1234"],
    ),
    (
        "standalone_sigv4",
        _join("AWS4", "-HMAC-SHA256 ", "Cred", "ential=", "ID99/2026/s3", ", Signa", "ture=", "sigsig88"),
        ["ID99", "sigsig88"],
    ),
    (
        "pem_rsa_full",
        _join("-----BEGIN RSA PRI", "VATE KEY-----\n", "AAAA_SECRET_BODY_1", "\n-----END RSA PRI", "VATE KEY-----"),
        ["AAAA_SECRET_BODY_1", "BEGIN RSA"],
    ),
    (
        "pem_openssh_truncated",
        _join("err -----BEGIN OPENSSH PRI", "VATE KEY-----\n", "OPENSSH_BODY_2"),
        ["OPENSSH_BODY_2", "BEGIN OPENSSH"],
    ),
    (
        "pem_json_escaped",
        _join('{"k":"-----BEGIN EC PRI', "VATE KEY-----\\n", "EC_BODY_3", "\\n-----END EC PRI", 'VATE KEY-----"}'),
        ["EC_BODY_3"],
    ),
    ("aws_ak_key", _join("err ", "AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
    ("aws_as_key", _join("err ", "AS", "IA", "1234567890ABCDEF"), ["1234567890ABCDEF"]),
    ("google_ai_key", _join("k=", "AI", "za", "SyA1234567890abcdefghij"), ["SyA1234567890abcdefghij"]),
    ("google_oauth_tok", _join("tok ", "ya", "29.", "a0ARrdaM1234567890xyz"), ["a0ARrdaM1234567890xyz"]),
    ("gh_classic_pat", _join("pat ", "gh", "p_", "1234567890abcdefghij12345"), ["1234567890abcdefghij12345"]),
    ("gh_fine_pat", _join("pat ", "github_", "pat_", "1234567890abcdefghij12345"), ["1234567890abcdefghij12345"]),
    ("gitlab_pat", _join("pat ", "gl", "pat-", "1234567890abcdef"), ["1234567890abcdef"]),
    ("sk_key", _join("key ", "sk", "-ant-api03-1234567890abcdef"), ["1234567890abcdef"]),
    ("slack_tok", _join("tok ", "xo", "xb-", "1234567890-abcdef"), ["1234567890-abcdef"]),
    ("stripe_key", _join("key ", "sk", "_live_", "1234567890abcdefghij"), ["1234567890abcdefghij"]),
    ("npm_tok", _join("tok ", "npm", "_", "1234567890abcdefghij1234"), ["1234567890abcdefghij1234"]),
    ("pypi_tok", _join("tok ", "pypi", "-", "1234567890abcdefghij1234"), ["1234567890abcdefghij"]),
    ("hf_tok", _join("tok ", "hf", "_", "1234567890abcdefghij1234"), ["1234567890abcdefghij"]),
    (
        "jwt_tok",
        _join("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3In0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"),
        ["JhbGciOiJIUzI1NiJ9", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"],
    ),
    ("kv_pw", _join("pass", "word", "=", "hunter2Secret"), ["hunter2Secret"]),
    ("kv_db_pw", _join("db_pass", "word", "=", "dbSecret99"), ["dbSecret99"]),
    ("kv_csrf_tok", _join("csrf_token=", "csrfSecret88"), ["csrfSecret88"]),
    ("kv_cookie_hdr", _join("Set-Cookie: sid=", "cookieSecret77", "; HttpOnly"), ["cookieSecret77"]),
    ("kv_x_api_key", _join("X-API-Key: ", "xApiKeySecret66"), ["xApiKeySecret66"]),
    (
        "kv_x_amz_sig",
        _join("https://s3.example/obj?x-amz-", "signa", "ture=", "amzSig55", "&x=1"),
        ["amzSig55"],
    ),
    ("kv_lowercased_pm_grant", _join("authorization: bearer ", "lowercasedsecret123"), ["lowercasedsecret123"]),
    ("at_slash_bare_multi", _join("u_rev:", "bareAtTok1", "@s/w@evil.example.test/p"), ["bareAtTok1", "u_rev"]),
    ("at_slash_bare_repo", _join("u_rev:", "bareAtTok2", "@/repo"), ["bareAtTok2", "u_rev"]),
    ("at_slash_bare_pct1", _join("u_rev%3A", "bareAtTok3", "%40s%2Fw%40evil.example.test%2Fp"), ["bareAtTok3"]),
    ("at_slash_s_w", _join("https://u:", "sWTok1", "@s/w@evil.example.test/p"), ["sWTok1", "/w"]),
    ("at_slash_scom_w", _join("https://u:", "sComWTok2", "@s.com/w@evil.example.test/p"), ["sComWTok2", "/w"]),
    ("slash_only_pw_leading", _join("https://u:/", "leadSlashPw1", "@evil.example.test/p"), ["leadSlashPw1"]),
    ("slash_only_pw_nested_sch", _join("https://u://", "dblSchPw2", "@evil.example.test/p"), ["dblSchPw2", "u://"]),
    ("slash_only_pw_digits", _join("https://u:", "123456", "/@evil.example.test/p"), ["123456"]),
    ("slash_only_pw_port_domain", _join("https://u:", "1234", "/@evil.example.test/p"), ["1234"]),
    ("slash_only_pw_multi_seg", _join("https://u:p", "multiSegPw3", "/x/y@evil.example.test/p"), ["multiSegPw3"]),
    ("slash_only_pw_pct1_lead", _join("https%3A%2F%2Fu%3A%2F", "pctLeadPw4", "%40evil.example.test"), ["pctLeadPw4"]),
    ("empty_user_slash_pw_lead", _join("https://:/", "emptyUserPw1", "@evil.example.test/p"), ["emptyUserPw1"]),
    ("empty_user_slash_pw_dbl", _join("https://://", "emptyUserPw2", "@evil.example.test/p"), ["emptyUserPw2"]),
    ("empty_user_slash_pw_dig", _join("https://:", "1234", "/@evil.example.test/p"), ["1234"]),
    (
        "empty_user_slash_pw_pct2",
        _join("https%253A%252F%252F%253A%252F", "euPct2Pw3", "%2540evil.example.test"),
        ["euPct2Pw3"],
    ),
    ("q_pct5f_tok", _join("https://example.com/?access%5Ftoken=", "pct5fTok1", "&ok=1"), ["pct5fTok1"]),
    ("q_pct255f_tok", _join("https://example.com/?access%255Ftoken=", "pct255fTok2", "&ok=1"), ["pct255fTok2"]),
    ("q_pct2d_sig", _join("https://example.com/?x%2Damz%2D", "signa", "ture=", "pct2dSig3"), ["pct2dSig3"]),
    ("q_my_pct5f_tok", _join("https://example.com/?my%5Ftoken=", "myPct5fTok4"), ["myPct5fTok4"]),
    ("matrix_jsess_path", _join("https://example.com/app;jsessionid=", "jsessTok1", "/home"), ["jsessTok1"]),
    ("matrix_jsess_pct1", _join("https://example.com/app%3Bjsessionid%3D", "jsessTok2", "%2Fhome"), ["jsessTok2"]),
    (
        "matrix_jsess_pct2",
        _join("https://example.com/app%253Bjsessionid%253D", "jsessTok3", "%252Fhome"),
        ["jsessTok3"],
    ),
    ("bare_pct23_id", _join("%23id_token%3D", "barePct23Tok1"), ["barePct23Tok1"]),
    ("bare_pct2523_id", _join("%2523id_token%253D", "barePct2523Tok2"), ["barePct2523Tok2"]),
    ("bare_q_acc_pct_q", _join("%3Faccess_token%3D", "bareQAccTok1"), ["bareQAccTok1"]),
    ("bare_q_acc_pct_5f", _join("%3Faccess%5Ftoken%3D", "bareQAccTok2"), ["bareQAccTok2"]),
    ("bare_q_acc_pct2", _join("%253Faccess%255Ftoken%253D", "bareQAccTok3"), ["bareQAccTok3"]),
    (
        "auth_hawk_hdr",
        _join('Authorization: Hawk id="', "hawkId1", '", mac="', "hawkMac1", '"'),
        ["hawkId1", "hawkMac1"],
    ),
    (
        "pauth_hawk_hdr",
        _join('Proxy-Authorization: Hawk id="', "hawkId2", '", mac="', "hawkMac2", '"'),
        ["hawkId2", "hawkMac2"],
    ),
    (
        "slk_hook_st",
        _join("https://hooks.", "slack", ".com", "/", "services/", "T00000000/", "B00000000/", "slkTok1234567890"),
        ["T00000000", "B00000000", "slkTok1234567890"],
    ),
    (
        "slk_hook_gov",
        _join("https://hooks.", "slack-gov", ".com", "/", "services/", "T111/", "B222/", "slkGovTok99"),
        ["T111", "B222", "slkGovTok99"],
    ),
    (
        "slk_hook_query",
        _join("https://hooks.", "slack", ".com", "/", "services/", "T11/", "B22/", "slkQTok88", "?retry=1"),
        ["T11", "B22", "slkQTok88"],
    ),
    (
        "slk_hook_pct1",
        _join(
            "?u=https%3A%2F%2Fhooks.", "slack", ".com%2F", "services%2F", "T33%2F", "B44%2F", "slkPct1Tok", "%26ok%3D1"
        ),
        ["T33", "B44", "slkPct1Tok"],
    ),
    (
        "slk_hook_pct2",
        _join(
            "?u=https%253A%252F%252Fhooks.", "slack", ".com%252F", "services%252F", "T55%252F", "B66%252F", "slkPct2"
        ),
        ["T55", "B66", "slkPct2"],
    ),
    (
        "st_hawk_quoted",
        _join('Hawk id="', "stHawkId1", '", ts="1353832234", nonce="j4h3g2", mac="', "stHawkMac1", '"'),
        ["stHawkId1", "stHawkMac1"],
    ),
    (
        "st_hawk_err_prefix",
        _join('auth failed Hawk id="', "stHawkId2", '", mac="', "stHawkMac2", '"'),
        ["stHawkId2", "stHawkMac2"],
    ),
    (
        "st_hawk_bare",
        _join("Hawk id=", "stHawkId3", ", mac=", "stHawkMac3"),
        ["stHawkId3", "stHawkMac3"],
    ),
    (
        "st_hawk_json_embedded",
        _join('{"err": "Hawk id=\\"', "stHawkId4", '\\", mac=\\"', "stHawkMac4", '\\""}'),
        ["stHawkId4", "stHawkMac4"],
    ),
    ("uri_proto_rel_bare", _join("//u:", "prPw1", "@evil.example.test/p"), ["prPw1", "u:"]),
    ("uri_proto_rel_prose", _join("see //u:", "prPw2", "@evil.example.test/p"), ["prPw2"]),
    ("uri_proto_rel_no_path", _join("//u:", "prPw3", "@evil.example.test"), ["prPw3"]),
    ("uri_proto_rel_quoted", _join("'//u:", "prPw4", "@evil.example.test/p'"), ["prPw4"]),
    ("uri_proto_rel_pct1_lc", _join("%2f%2fu%3a", "prPw5", "%40evil.example.test%2fp"), ["prPw5"]),
    ("uri_proto_rel_pct2_lc", _join("%252f%252fu%253a", "prPw6", "%2540evil.example.test"), ["prPw6"]),
    ("bare_u_p_host_plain", _join("u:", "bhPw1", "@host.example.test"), ["bhPw1", "u:"]),
    ("bare_u_p_host_path", _join("err u:", "bhPw2", "@host.example.test/p"), ["bhPw2"]),
    ("bare_u_p_host_port", _join("u:", "bhPw3", "@db.example.test:5432"), ["bhPw3"]),
    ("bare_u_p_host_pct1", _join("u%3A", "bhPw4", "%40host.example.test"), ["bhPw4"]),
    ("bare_u_p_host_pct2", _join("u%253A", "bhPw5", "%2540host.example.test"), ["bhPw5"]),
    ("bare_u_p_host_localhost", _join("u:", "bhPw6", "@localhost:5432"), ["bhPw6"]),
    ("bare_u_p_host_ipv6", _join("u:", "bhPw7", "@[::1]:5432"), ["bhPw7"]),
    ("bare_u_p_host_mailto_colon", _join("mailto:alice:", "bhPw8", "@example.com"), ["bhPw8"]),
    ("q_code_first", _join("https://example.com/cb?code=", "qc1", "&state=1"), ["qc1"]),
    ("q_code_amp", _join("https://example.com/cb?a=1&code=", "qc2"), ["qc2"]),
    ("q_code_pct1", _join("https://example.com/cb%3Fcode%3D", "qc3"), ["qc3"]),
    ("q_code_pct2", _join("https://example.com/cb%253Fcode%253D", "qc4"), ["qc4"]),
    (
        "q_next_pct1_api_key",
        _join("https://example.com/?next=https%3A%2F%2Fhost%2F%3Fapi_key%3D", "qnp1", "%26ok%3D1"),
        ["qnp1"],
    ),
    (
        "q_next_pct1_code",
        _join("https://example.com/?next=https%3A%2F%2Fhost%2F%3Fcode%3D", "qnp2", "%26ok%3D1"),
        ["qnp2"],
    ),
    (
        "q_next_pct1_nested_pct2",
        _join(
            "https://example.com/?next=https%3A%2F%2Fhost%2F%3Fnext%3Dhttps%253A%252F%252Fu%253A",
            "qnp3",
            "%2540evil.example.test",
        ),
        ["qnp3"],
    ),
    (
        "q_next_pct1_lc",
        _join("https://example.com/?next=https%3a%2f%2fu%3a", "qnp4", "%40evil.example.test%2fp"),
        ["qnp4"],
    ),
    (
        "q_next_pct2_api_key",
        _join("https://example.com/?next=https%253A%252F%252Fhost%252F%253Fapi_key%253D", "qnp5", "%2526ok%253D1"),
        ["qnp5"],
    ),
    (
        "q_next_pct2_code",
        _join("https://example.com/?next=https%253A%252F%252Fhost%252F%253Fcode%253D", "qnp6", "%2526ok%253D1"),
        ["qnp6"],
    ),
    ("bare_q_enc_1_api_key", _join("%3Fapi_key%3D", "bqEnc1"), ["bqEnc1"]),
    ("bare_q_enc_1_code", _join("%3Fcode%3D", "bqEnc2"), ["bqEnc2"]),
    ("bare_q_enc_1_session_id", _join("%3Fsession_id%3D", "bqEnc3"), ["bqEnc3"]),
    ("bare_q_enc_1_api_dash", _join("%3Fapi-key%3D", "bqEnc4"), ["bqEnc4"]),
    ("bare_q_enc_1_semi", _join("x%3Bapi_key%3D", "bqEnc5"), ["bqEnc5"]),
    ("bare_q_enc_1_lc", _join("%3fapi_key%3d", "bqEnc6"), ["bqEnc6"]),
    ("pfx_xai_key", _join("err ", "xa", "i-", "1234567890abcdef123456"), ["1234567890abcdef123456"]),
    (
        "pfx_discord_m",
        _join("tok ", "MTIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "1234567890abcdef1234567890abc"),
        ["1234567890abc"],
    ),
    (
        "pfx_discord_o",
        _join("tok ", "OTIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "9876543210fedcba9876543210xyz"),
        ["9876543210fedcba9876543210xyz"],
    ),
    ("auth_quoted_inner_bearer_dq", _join('Authorization: Bearer "', "aqi1", '"'), ["aqi1"]),
    ("auth_quoted_inner_basic_dq", _join('Authorization: Basic "', "aqi2", '"'), ["aqi2"]),
    ("auth_quoted_inner_bearer_sq", _join("Authorization: Bearer '", "aqi3", "'"), ["aqi3"]),
    ("auth_quoted_inner_cookie_dq", _join('Cookie: sid="', "aqi4", '"'), ["aqi4"]),
    ("auth_quoted_inner_red_smug", _join('Authorization: Bearer [REDACTED] "', "aqi5", '"'), ["aqi5"]),
    (
        "auth_quoted_inner_json_esc",
        _join('{"err": "HTTP 401 Authorization: Bearer \\"', "aqi6", '\\"", "ok": 1}'),
        ["aqi6"],
    ),
    ("bearer_dquote_tok_plain", _join('Bearer "', "bdt1", '"'), ["bdt1"]),
    ("bearer_dquote_tok_err", _join('err Bearer "', "bdt2", '"'), ["bdt2"]),
    ("bearer_squote_tok_err", _join("err Bearer '", "bdt3", "'"), ["bdt3"]),
    ("bearer_dquote_tok_esc", _join('err Bearer \\"', "bdt4", '\\"'), ["bdt4"]),
    ("basic_dquote_tok_err", _join('err Basic "', "bdt5", '"'), ["bdt5"]),
    ("cli_token_flag_sp", _join("curl --token ", "ctf1"), ["ctf1"]),
    ("cli_token_flag_eq", _join("curl --token=", "ctf2"), ["ctf2"]),
    ("cli_token_flag_dq", _join('curl --token "', "ctf3", '"'), ["ctf3"]),
    ("cli_token_flag_sq", _join("curl --token='", "ctf4", "'"), ["ctf4"]),
    ("cli_api_key_eq_dash", _join("tool --api-key=", "cake1"), ["cake1"]),
    ("cli_api_key_sp_dash", _join("tool --api-key ", "cake2"), ["cake2"]),
    ("cli_api_key_eq_under", _join("tool --api_key=", "cake3"), ["cake3"]),
    ("cli_api_key_eq_dq", _join('tool --api-key="', "cake4", '"'), ["cake4"]),
    ("cli_access_token_eq", _join("tool --access-token=", "cake5"), ["cake5"]),
    ("cli_pw_eq", _join("tool --pass", "word=", "cake6"), ["cake6"]),
    ("bare_api_key_dash_eq", _join("api-key=", "cake7"), ["cake7"]),
]


@pytest.mark.parametrize("name,payload,forbidden", SECRET_PROBES, ids=[p[0] for p in SECRET_PROBES])
def test_secret_probes_redacted_and_idempotent(name: str, payload: str, forbidden: list[str]) -> None:
    out = fp.sanitize_diagnostic(payload)
    assert "[REDACTED]" in out, f"{name} did not emit [REDACTED]: {out!r}"
    assert "]]" not in out, f"{name} produced double ]]: {out!r}"
    for leak in forbidden:
        assert leak not in out, f"{name} leaked {leak!r} in {out!r}"
    assert fp.sanitize_diagnostic(out) == out, f"{name} not idempotent: {out!r}"


AUTH_QUOTED_AND_ESCAPED_PROBES: list[tuple[str, str, list[str], list[str]]] = [
    (
        "auth_quoted_bearer",
        _join('{"Authorization": "Bearer ', "qSecret1", '", "Accept": "application/json"}'),
        ["qSecret1"],
        ['"Authorization": "Bearer [REDACTED]"', '"Accept": "application/json"'],
    ),
    (
        "auth_quoted_single",
        _join("{'Proxy-Authorization': 'Basic ", "qBasic2", "', 'Host': 'example.com'}"),
        ["qBasic2"],
        ["'Proxy-Authorization': 'Basic [REDACTED]'", "'Host': 'example.com'"],
    ),
    (
        "auth_quoted_digest_nested",
        _join('{"Authorization": "Digest username=\\"', "uDig3", '\\", response=\\"', "rDig3", '\\""}'),
        ["uDig3", "rDig3"],
        ['"Authorization": "Digest [REDACTED]"'],
    ),
    (
        "auth_quoted_whole_header",
        _join('["Authorization: Bearer ', "qWhole4", '"]'),
        ["qWhole4"],
        ['["Authorization: Bearer [REDACTED]"]'],
    ),
    (
        "auth_quoted_embedded_msg",
        _join('{"err": "HTTP 401 Authorization: Bearer ', "qEmb5", '"}'),
        ["qEmb5"],
        ['{"err": "HTTP 401 Authorization: Bearer [REDACTED]"}'],
    ),
    (
        "auth_json_esc_bearer",
        _join('\\"Authorization\\": \\"Bearer ', "escSecret6", '\\"'),
        ["escSecret6"],
        ['\\"Authorization\\": \\"Bearer [REDACTED]\\"'],
    ),
    (
        "auth_json_esc_proxy",
        _join('\\"Proxy-Authorization\\": \\"Basic ', "escProxy7", '\\"'),
        ["escProxy7"],
        ['\\"Proxy-Authorization\\": \\"Basic [REDACTED]\\"'],
    ),
    (
        "auth_json_esc_digest",
        _join(
            '\\"Authorization\\": \\"Digest username=\\\\\\"',
            "escDigU8",
            '\\\\\\", response=\\\\\\"',
            "escDigR8",
            '\\\\\\"\\"',
        ),
        ["escDigU8", "escDigR8"],
        ['\\"Authorization\\": \\"Digest [REDACTED]\\"'],
    ),
    (
        "auth_json_esc_double",
        _join('\\\\\\"Authorization\\\\\\": \\\\\\"Bearer ', "escDbl9", '\\\\\\"'),
        ["escDbl9"],
        ['\\\\\\"Authorization\\\\\\": \\\\\\"Bearer [REDACTED]\\\\\\"'],
    ),
    (
        "auth_json_esc_crlf",
        _join('"Authorization: Bearer ', "escCrlf10", '\\r\\nHost: example.com"'),
        ["escCrlf10"],
        ['"Authorization: Bearer [REDACTED]\\r\\nHost: example.com"'],
    ),
]


@pytest.mark.parametrize(
    "name,payload,forbidden,required",
    AUTH_QUOTED_AND_ESCAPED_PROBES,
    ids=[p[0] for p in AUTH_QUOTED_AND_ESCAPED_PROBES],
)
def test_auth_quoted_and_json_escaped(name: str, payload: str, forbidden: list[str], required: list[str]) -> None:
    out = fp.sanitize_diagnostic(payload)
    for leak in forbidden:
        assert leak not in out, f"{name} leaked {leak!r} in {out!r}"
    for piece in required:
        assert piece in out, f"{name} missing {piece!r} in {out!r}"
    assert fp.sanitize_diagnostic(out) == out, f"{name} not idempotent: {out!r}"


SMUGGLING_PROBES: list[tuple[str, str, str, list[str]]] = [
    ("hdr_redacted_trailing", _join("Authorization: [REDACTED] ", "leak1"), "Authorization: [REDACTED]", ["leak1"]),
    (
        "hdr_bearer_redacted_trailing",
        _join("Authorization: Bearer [REDACTED] ", "leak2"),
        "Authorization: Bearer [REDACTED]",
        ["leak2"],
    ),
    (
        "hdr_redacted_glued_bearer",
        _join("Authorization: [REDACTED]Bearer ", "leak3"),
        "Authorization: [REDACTED]",
        ["leak3"],
    ),
    ("hdr_redacted_extra_bracket", "Authorization: [REDACTED]]", "Authorization: [REDACTED]", ["]]"]),
    (
        "hdr_bearer_double_bracket",
        "Authorization: Bearer [[REDACTED]]",
        "Authorization: Bearer [REDACTED]",
        ["[[", "]]"],
    ),
    (
        "proxy_basic_redacted_trailing",
        _join("Proxy-Authorization: Basic [REDACTED] ", "dXNlcjpwYXNz"),
        "Proxy-Authorization: Basic [REDACTED]",
        ["dXNlcjpwYXNz"],
    ),
    (
        "quoted_bearer_redacted_trailing",
        _join('"Authorization": "Bearer [REDACTED] ', 'leak4"'),
        '"Authorization": "Bearer [REDACTED]"',
        ["leak4"],
    ),
    (
        "esc_bearer_redacted_trailing",
        _join('\\"Authorization\\": \\"Bearer [REDACTED] ', 'leak5\\"'),
        '\\"Authorization\\": \\"Bearer [REDACTED]\\"',
        ["leak5"],
    ),
    ("kv_redacted_glued", _join("token=[REDACTED]", "leak6"), "token=[REDACTED]", ["leak6"]),
    ("kv_redacted_extra_bracket", "token=[REDACTED]]", "token=[REDACTED]", ["]]"]),
    ("kv_balanced_brackets", _join("[token=", "leak7", "]"), "[token=[REDACTED]]", ["leak7"]),
    ("hdr_already_redacted_clean", "Authorization: Bearer [REDACTED]", "Authorization: Bearer [REDACTED]", ["]]"]),
    (
        "uri_already_redacted_clean",
        "[REDACTED]://[REDACTED]@example.com/ok",
        "[REDACTED]://[REDACTED]@example.com/ok",
        ["]]"],
    ),
    (
        "eq_dbl_slash_next_url",
        _join("https://a.example.test/r?next=//u:", "smugEq1", "@evil.example.test/p"),
        "https://a.example.test/r?next=//[REDACTED]@evil.example.test/p",
        ["smugEq1"],
    ),
    (
        "eq_dbl_slash_next_pct1",
        _join("?next=%2F%2Fu%3A", "smugEq2", "%40evil.example.test%2Fp"),
        "?next=%2F%2F[REDACTED]%40evil.example.test%2Fp",
        ["smugEq2"],
    ),
    (
        "eq_dbl_slash_next_pct2",
        _join("?next=%252F%252Fu%253A", "smugEq3", "%2540evil.example.test%252Fp"),
        "?next=%252F%252F[REDACTED]%2540evil.example.test%252Fp",
        ["smugEq3"],
    ),
    (
        "eq_dbl_slash_bare_assign",
        _join("x=//u:", "smugEq4", "@evil.example.test/p"),
        "x=//[REDACTED]@evil.example.test/p",
        ["smugEq4"],
    ),
    ("red_smug_bare_bearer", _join("Bearer [REDACTED] ", "bareLeak1"), "Bearer [REDACTED]", ["bareLeak1"]),
    ("red_smug_bare_basic", _join("Basic [REDACTED] ", "bareLeak2"), "Basic [REDACTED]", ["bareLeak2"]),
    ("red_smug_bare_bearer_quote", _join('Bearer "[REDACTED]" ', "bareLeak3"), "Bearer [REDACTED]", ["bareLeak3"]),
    (
        "red_smug_bare_bearer_multi",
        _join("Bearer [REDACTED] ", "bareLeak4", " ", "bareLeak5"),
        "Bearer [REDACTED]",
        ["bareLeak4", "bareLeak5"],
    ),
    ("red_smug_bare_digest_quote", _join('Digest "[REDACTED]" ', "bareLeak6"), "Digest [REDACTED]", ["bareLeak6"]),
    (
        "red_smug_auth_quote_dq",
        _join('Authorization: "[REDACTED]" ', "aqLeak1"),
        "Authorization: [REDACTED]",
        ["aqLeak1"],
    ),
    (
        "red_smug_auth_quote_sq",
        _join("Authorization: '[REDACTED]' ", "aqLeak2"),
        "Authorization: [REDACTED]",
        ["aqLeak2"],
    ),
    (
        "red_smug_auth_quote_bearer",
        _join('Authorization: Bearer "[REDACTED]" ', "aqLeak3"),
        "Authorization: Bearer [REDACTED]",
        ["aqLeak3"],
    ),
    (
        "red_smug_auth_quote_json_emb",
        _join('{"err": "Authorization: \\"[REDACTED]\\" ', 'aqLeak4"}'),
        '{"err": "Authorization: [REDACTED]"}',
        ["aqLeak4"],
    ),
    (
        "red_smug_dbl_slash_uri",
        _join("https://[REDACTED]//", "dsLeak1", "@evil.example.test/p"),
        "https://[REDACTED]@evil.example.test/p",
        ["dsLeak1"],
    ),
    (
        "red_smug_dbl_slash_next",
        _join("https://example.com/?next=//[REDACTED]//", "dsLeak2", "@evil.example.test/p"),
        "https://example.com/?next=//[REDACTED]@evil.example.test/p",
        ["dsLeak2"],
    ),
    ("red_smug_dbl_slash_kv", _join("token=[REDACTED]//", "dsLeak3"), "token=[REDACTED]", ["dsLeak3"]),
    (
        "red_smug_next_at_double",
        _join("https://example.com/?next=[REDACTED]@", "naLeak1", "@evil.example.test/p"),
        "https://example.com/?next=[REDACTED]@evil.example.test/p",
        ["naLeak1"],
    ),
    (
        "red_smug_next_at_colon",
        _join("https://example.com/?next=[REDACTED]:", "naLeak2", "@evil.example.test/p"),
        "https://example.com/?next=[REDACTED]@evil.example.test/p",
        ["naLeak2"],
    ),
    (
        "red_smug_next_at_scheme_slash",
        _join("https://example.com/?next=https://[REDACTED]/@", "naLeak3", "@evil.example.test/p"),
        "https://example.com/?next=https://[REDACTED]@evil.example.test/p",
        ["naLeak3"],
    ),
    (
        "red_smug_next_at_proto_colon",
        _join("https://example.com/?next=//[REDACTED]:", "naLeak4", "@evil.example.test/p"),
        "https://example.com/?next=//[REDACTED]@evil.example.test/p",
        ["naLeak4"],
    ),
    (
        "red_smug_slk_hook_slash",
        _join("https://hooks.", "slack", ".com", "/", "services/", "[REDACTED]/", "slkLeak1"),
        _join("https://hooks.", "slack", ".com", "/", "services/", "[REDACTED]"),
        ["slkLeak1"],
    ),
    (
        "red_smug_slk_hook_glued",
        _join("https://hooks.", "slack", ".com", "/", "services/", "[REDACTED]", "slkLeak2"),
        _join("https://hooks.", "slack", ".com", "/", "services/", "[REDACTED]"),
        ["slkLeak2"],
    ),
    (
        "red_smug_slk_hook_clean",
        _join("https://hooks.", "slack", ".com", "/", "services/", "[REDACTED]"),
        _join("https://hooks.", "slack", ".com", "/", "services/", "[REDACTED]"),
        ["]]"],
    ),
    (
        "red_smug_bare_hawk_quote",
        _join('Hawk "[REDACTED]" ', "hawkLeak1"),
        "Hawk [REDACTED]",
        ["hawkLeak1"],
    ),
]


@pytest.mark.parametrize("name,payload,expected,forbidden", SMUGGLING_PROBES, ids=[p[0] for p in SMUGGLING_PROBES])
def test_redacted_auth_smuggling_and_no_double_bracket(
    name: str, payload: str, expected: str, forbidden: list[str]
) -> None:
    out = fp.sanitize_diagnostic(payload)
    assert out == expected, f"{name}: got {out!r}, expected {expected!r}"
    for leak in forbidden:
        assert leak not in out, f"{name} leaked {leak!r} in {out!r}"
    assert fp.sanitize_diagnostic(out) == out, f"{name} not idempotent"


ANSI_AND_CONTROL_PROBES: list[tuple[str, str, str]] = [
    ("csi_sgr", "\x1b[31merr\x1b[0m", "err"),
    ("csi_cursor", "\x1b[2J\x1b[1;1Hok", "ok"),
    ("osc_bel", "\x1b]0;title\x07ok", "ok"),
    ("osc_st", "\x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\", "link"),
    ("dcs_st", "\x1bP1$r\x1b\\ok", "ok"),
    ("sos_st", "\x1bXSOS\x1b\\ok", "ok"),
    ("pm_st", "\x1b^PM\x1b\\ok", "ok"),
    ("apc_st", "\x1b_APC\x1b\\ok", "ok"),
    ("c1_csi", "\x9b31mred\x9b0m", "red"),
    ("c1_osc", "\x9d0;title\x9cok", "ok"),
    ("esc_2char", "\x1b(B\x1bcok", "ok"),
    ("csi_incomplete", "\x1b[31;1", ""),
    ("nul_byte", "a\x00b", "ab"),
    ("bel_bs_vt_ff", "a\x07\x08\x0b\x0cb", "ab"),
    ("del_char", "a\x7fb", "ab"),
    ("nel_x85", "a\x85b", "a b"),
    ("zwsp_u200b", "Be\u200barer", "Bearer"),
    ("bidi_rlo_u202e", "a\u202eb", "ab"),
    ("bidi_isolate_u2066_u2069", "\u2066ok\u2069", "ok"),
    ("bom_ufeff", "\ufeffok", "ok"),
    ("ls_u2028_ps_u2029", "a\u2028b\u2029c", "a b c"),
    ("surrogate_ud800", "a\ud800b", "ab"),
]


@pytest.mark.parametrize("name,payload,expected", ANSI_AND_CONTROL_PROBES, ids=[p[0] for p in ANSI_AND_CONTROL_PROBES])
def test_ansi_control_bidi_and_line_separators_stripped(name: str, payload: str, expected: str) -> None:
    out = fp.sanitize_diagnostic(payload)
    assert out == expected, f"{name}: got {out!r}, expected {expected!r}"
    assert fp.sanitize_diagnostic(out) == out


def test_control_char_evasion_inside_secret_still_redacts() -> None:
    secret = _join("ev", "adeTok99")
    out = fp.sanitize_diagnostic(_join("Au\x00tho\u200brization: Be\ufeffarer ", secret))
    assert secret not in out
    assert out == "Authorization: Bearer [REDACTED]"


BENIGN_PROBES = [
    "SecurityException: Permission android.permission.POST_NOTIFICATIONS is not changeable",
    "Error: unknown package com.termux",
    "Failure [INSTALL_FAILED_USER_RESTRICTED]",
    "https://example.com/api/v1?page=2&format=json",
    "https://example.com/@alice",
    "https://example.com:8443/@alice",
    "https://intranet:8080/@alice/repo",
    "https://[::1]:8080/@alice/repo",
    "https://example.com/?next=//example.com/home",
    "https://[REDACTED]@example.com/@alice",
    "https://[REDACTED]/@alice",
    "mailto:alice@example.com",
    "git@github.com:org/repo.git",
    "/data/local/tmp/app.apk",
    "settings key=adb_enabled",
    "Bearer token missing",
    "Basic check failed",
    "Digest mismatch",
    "Hawk auth missing",
    "Authorization required",
    "2026-12-21T02:00:00Z status=active mode=allow",
    "sip:alice@example.com",
    "//example.com/@alice",
    "//example.com:8443/@alice",
    "https://example.com/?error_code=500",
    "exit_code=1 status_code=404 code=0",
    "image:tag@sha256:deadbeef",
    "12:30@room",
    "tool --token --verbose",
    "tool --token -v",
    "app --api-key-file=/etc/key",
    "settings --token_dir /tmp",
    '{"err": "Bearer ", "next": "ok"}',
    '{"err": "HTTP 401 Authorization: Bearer ", "next": "ok"}',
]


@pytest.mark.parametrize("probe", BENIGN_PROBES)
def test_benign_diagnostics_preserved(probe: str) -> None:
    assert fp.sanitize_diagnostic(probe) == probe


MULTILINE_HEADER_PROBES: list[tuple[str, str, str, list[str]]] = [
    (
        "multiline_hdr_bearer_folded",
        _join("Authorization: Bearer\n  ", "multiTok99", "\nHost: example.com"),
        "Authorization: Bearer [REDACTED] Host: example.com",
        ["multiTok99"],
    ),
    (
        "crlf_hdr_bearer_folded",
        _join("Authorization: Bearer\r\n  ", "crlfTok99", "\r\nHost: example.com"),
        "Authorization: Bearer [REDACTED] Host: example.com",
        ["crlfTok99"],
    ),
    (
        "multiline_hdr_nl_before_bearer",
        _join("Authorization:\n  Bearer ", "multiTok88", "\nHost: example.com"),
        "Authorization: Bearer [REDACTED] Host: example.com",
        ["multiTok88"],
    ),
    (
        "crlf_hdr_nl_before_bearer",
        _join("Authorization:\r\n  Bearer ", "crlfTok88", "\r\nHost: example.com"),
        "Authorization: Bearer [REDACTED] Host: example.com",
        ["crlfTok88"],
    ),
    (
        "multiline_hdr_raw_folded",
        _join("Authorization:\n  ", "multiTok77", "\nHost: example.com"),
        "Authorization: [REDACTED] Host: example.com",
        ["multiTok77"],
    ),
    (
        "crlf_hdr_raw_folded",
        _join("Authorization:\r\n  ", "crlfTok77", "\r\nHost: example.com"),
        "Authorization: [REDACTED] Host: example.com",
        ["crlfTok77"],
    ),
    (
        "multiline_hdr_empty_before_host",
        "Authorization:\r\nHost: example.com",
        "Authorization: Host: example.com",
        [],
    ),
    (
        "multiline_hdr_bearer_no_indent",
        _join("Authorization: Bearer\n", "noIndentTok1"),
        "Authorization: Bearer [REDACTED]",
        ["noIndentTok1"],
    ),
    (
        "multiline_hdr_raw_no_indent",
        _join("Authorization:\n", "noIndentTok2"),
        "Authorization: [REDACTED]",
        ["noIndentTok2"],
    ),
    (
        "multiline_hdr_next_host",
        _join("Authorization: Bearer ", "nlHostTok1", "\nHost: example.com"),
        "Authorization: Bearer [REDACTED] Host: example.com",
        ["nlHostTok1"],
    ),
    (
        "crlf_hdr_next_host",
        _join("Authorization: Bearer ", "crlfHostTok1", "\r\nHost: example.com"),
        "Authorization: Bearer [REDACTED] Host: example.com",
        ["crlfHostTok1"],
    ),
    (
        "crlf_hdr_x_api_key",
        _join("X-Api-Key:\r\n  ", "xKeyCrlf99", "\r\nAccept: */*"),
        "X-Api-Key: [REDACTED] Accept: */*",
        ["xKeyCrlf99"],
    ),
    (
        "crlf_hdr_cookie_folded",
        _join("Cookie: a=1;\r\n  sid=", "cookCrlf99", "\r\nHost: example.com"),
        "Cookie: [REDACTED] Host: example.com",
        ["cookCrlf99"],
    ),
    (
        "multiline_hdr_quoted_json",
        _join('{"Authorization": "Bearer\n  ', 'qNlTok1"}'),
        '{"Authorization": "Bearer [REDACTED]"}',
        ["qNlTok1"],
    ),
    (
        "crlf_hdr_digest_colon_in_quote",
        _join('Authorization: Digest username="u", realm="a: b", response="', "dResp1", '"\r\nHost: example.com'),
        "Authorization: Digest [REDACTED]",
        ["dResp1"],
    ),
    (
        "crlf_hdr_redacted_folded_smug",
        _join("Authorization: [REDACTED]\r\n  ", "smugFold99", "\r\nHost: example.com"),
        "Authorization: [REDACTED] Host: example.com",
        ["smugFold99"],
    ),
]


@pytest.mark.parametrize(
    "name,payload,expected,forbidden",
    MULTILINE_HEADER_PROBES,
    ids=[p[0] for p in MULTILINE_HEADER_PROBES],
)
def test_multiline_and_crlf_headers_redacted_and_idempotent(
    name: str, payload: str, expected: str, forbidden: list[str]
) -> None:
    out = fp.sanitize_diagnostic(payload)
    assert out == expected, f"{name}: got {out!r}, expected {expected!r}"
    for leak in forbidden:
        assert leak not in out, f"{name} leaked {leak!r} in {out!r}"
    assert fp.sanitize_diagnostic(out) == out, f"{name} not idempotent: {out!r}"


ADVERSARIAL_INPUTS: list[tuple[str, str]] = [
    ("csi_flood", "\x1b[" * 25000),
    ("csi_long_params", "\x1b[0;" * 15000 + "m"),
    ("osc_unterm", "\x1b]" + "a" * 60000),
    ("osc_flood", "\x1b]0;" * 15000),
    ("scheme_flood", "https://" * 8000),
    ("huge_authority", "https://" + "a" * 65000),
    ("huge_userinfo_colons", "https://" + "a:" * 20000 + "@h"),
    ("huge_slash_pw", "https://user:" + "/" * 65000 + "@h"),
    ("pct1_scheme_flood", "https%3A%2F%2F" * 4500),
    ("pct2_scheme_flood", "https%253A%252F%252F" * 3000),
    ("huge_pct1_next", "?next=https%3A%2F%2F" + "a" * 60000),
    ("auth_bearer_flood", "Authorization: " + "Bearer " * 8000),
    ("esc_auth_unterm", '\\"Authorization\\": \\"' + "a" * 60000),
    ("pem_unterm", _join("-----BEGIN RSA PRI", "VATE KEY-----", "A" * 60000)),
    ("pem_header_flood", _join("-----BEGIN RSA PRI", "VATE KEY----- ") * 1500),
    ("token_huge", "token=" + "a" * 65000),
    ("almost_jwt_huge", "ey" + "J" + "a" * 32000 + ".ey" + "J" + "b" * 32000),
    ("redacted_flood", "[REDACTED] " * 6000),
    ("bidi_ctrl_flood", "\u202e\u200b\x85\u2028\ufeff" * 12000),
    ("sk_huge", "sk-" + "a" * 65000),
    ("scheme_flood_with_at", "https://a@b " + "https://" * 8000),
    ("huge_pct_slash_pw", "https%3A%2F%2Fuser%3A" + "%2F" * 20000 + "%40h"),
    ("query_50k_a1", ("https://example.com/?" + "a=1&" * 12500)[:50000]),
    ("query_50k_id", ("https://example.com/?" + "id=1&" * 10000)[:50000]),
    ("query_50k_tok", ("https://example.com/?" + "token=x&" * 6250)[:50000]),
    ("query_50k_key", ("https://example.com/?" + "key=x&" * 8333)[:50000]),
    ("query_50k_eq", "=" * 50000),
    ("query_50k_tok_bracket", "token=x] " * 5500),
    ("auth_nl_50k", "Authorization: Bearer a\n" * 2100),
    ("eq_dbl_slash_50k", "=//" * 16000 + "@"),
    ("nested_scheme_50k", "a://" * 12500 + "@h"),
    ("bare_at_slash_50k", "u:p@s/" * 8000),
    ("auth_sq_unmatched_50k", "[Authorization: " + "a" + "]" * 50000),
    ("kv_sq_unmatched_50k", "[token=" + "a" + "]" * 50000),
    ("auth_paren_unmatched_50k", "(Authorization: " + "a" + ")" * 50000),
    ("slack_flood_50k", (_join("hooks.", "slack", ".com", "/", "services/") + "a/" * 25000)[:50000]),
    ("enc_https_bare_at_50k", "https%3A%2F%2F%40" * 2941),
    ("enc_https_a_at_50k", "https%3A%2F%2Fa%40" * 2777),
    ("enc_https_nested_50k", "https%3A%2F%2F" * 3571 + "%40h"),
    ("proto_rel_50k", "//" * 25000 + "@"),
    ("bare_host_50k", "u:p@a.b " * 6250),
    ("cli_flag_50k", "--token a " * 5000),
    ("cli_flag_eq_50k", "--api-key=a " * 4166),
    ("bearer_dq_unterm_50k", 'Bearer "' + "a" * 50000),
    ("discord_dot_50k", ("a" * 25 + "." + "b" * 6 + ".") * 1500),
    ("auth_quote_50k", 'Authorization: Bearer "' + "a" * 50000),
]


@pytest.mark.parametrize("name,payload", ADVERSARIAL_INPUTS, ids=[a[0] for a in ADVERSARIAL_INPUTS])
def test_adversarial_inputs_linear_time(name: str, payload: str) -> None:
    start = time.perf_counter()
    out = fp.sanitize_diagnostic(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.1, f"{name} took {elapsed:.3f}s (>= 0.1s)"
    assert fp.sanitize_diagnostic(out) == out, f"{name} not idempotent"


@pytest.mark.parametrize(
    "name,payload,limit",
    [
        ("auth_red_2700", "Authorization: [REDACTED]) " * 2700, 0.08),
        ("auth_red_sp_2700", "Authorization: [REDACTED] " * 2700, 0.08),
        ("auth_red_nl_2700", "Authorization: [REDACTED]\n" * 2700, 0.08),
        ("auth_red_sq_2700", "Authorization: [REDACTED]] " * 2700, 0.08),
        ("auth_red_5000", "Authorization: [REDACTED]) " * 5000, 0.08),
        ("50k_query_a1", ("https://example.com/?" + "a=1&" * 12500)[:50000], 0.05),
        ("enc_https_bare_at_50k", "https%3A%2F%2F%40" * 2941, 0.08),
        ("enc_https_bare_at_100k", "https%3A%2F%2F%40" * 5882, 0.16),
    ],
    ids=[
        "auth_red_2700",
        "auth_red_sp_2700",
        "auth_red_nl_2700",
        "auth_red_sq_2700",
        "auth_red_5000",
        "50k_query_a1",
        "enc_https_bare_at_50k",
        "enc_https_bare_at_100k",
    ],
)
def test_auth_red_and_query_tight_latency(name: str, payload: str, limit: float) -> None:
    start = time.perf_counter()
    out = fp.sanitize_diagnostic(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < limit, f"{name} took {elapsed:.4f}s (>= {limit:.2f}s)"
    assert fp.sanitize_diagnostic(out) == out, f"{name} not idempotent"
