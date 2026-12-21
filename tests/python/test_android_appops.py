"""Security and regression tests for stayturgid.android_common.android_appops."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from ansible_collections.stayturgid.android_common.plugins.modules import android_appops as mod


def _join(*parts: str) -> str:
    """Assemble synthetic credentials/tokens without triggering secret scanners."""
    return "".join(parts)


class _StrSub(str):
    pass


class _ListSub(list):
    pass


class _DictSub(dict):
    pass


def _run_module(mocker, args, cmd_results=None, capture_cmds=None):
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured = {}

    def fake_run_command(self, cmd, *a, **kw):
        if capture_cmds is not None:
            capture_cmds.append((cmd, kw))
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                return result
        if "pm list packages" in joined:
            return (0, "package:com.termux\npackage:com.termux.api\n", "")
        if "cmd appops get" in joined:
            return (0, "default", "")
        if "cmd appops set" in joined:
            return (0, "", "")
        if "dumpsys package" in joined:
            return (0, "android.permission.POST_NOTIFICATIONS: granted=false, flags=[]", "")
        if "pm grant" in joined:
            return (0, "", "")
        return (0, "", "")

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured


def _assert_idempotent(sample: str) -> str:
    once = mod._sanitize_diagnostic(sample)
    twice = mod._sanitize_diagnostic(once)
    assert twice == once, f"sanitizer not idempotent:\n  once={once!r}\n  twice={twice!r}"
    return once


@pytest.mark.parametrize(
    "device",
    [
        "localhost:5555",
        "100.64.0.1:5555",
        "192.168.1.25:5555",
        "[::1]:5555",
        "R5CX1234567",
        "emulator-5554",
        "dev",
        "adb-R5CX123-JIE0Dg._adb-tls-connect._tcp",
        "adb-R5CX123-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-R5CX123-JIE0Dg._adb-tls-pairing._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(device):
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        " localhost:5555",
        "localhost:5555 ",
        "-s",
        "--help",
        "-localhost:5555",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "dev|cat",
        "dev&bg",
        "dev:0",
        "dev:05555",
        "dev:65536",
        "dev:abc",
        "[invalid]:5555",
        "a..b",
        "a" * 257,
        "dev\x00x",
        "dev\tx",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31m",
        "dev\x7fx",
        "dev\x85x",
        "dev\u200bx",
        "dev\u202ex",
        "dev\ud800x",
        "dev\u2028x",
        "dev\u2029x",
        _StrSub("localhost:5555"),
        123,
        None,
    ],
)
def test_validate_device_rejects_invalid_targets(bad):
    with pytest.raises(ValueError):
        mod._validate_device(bad)


@pytest.mark.parametrize(
    "name",
    ["com.termux", "com.termux.api", "org.stayturgid.agent_2", "android", "android.permission.POST_NOTIFICATIONS"],
)
def test_validate_package_and_permission_accept_valid(name):
    assert mod._validate_package(name) == name
    assert mod._validate_permission(name) == name


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-f",
        "--user",
        "com.termux;id",
        "com.termux$(id)",
        "com.termux id",
        "com..termux",
        ".com.termux",
        "com.termux.",
        "com.termux\t",
        "com.termux\n",
        "com.termux\r",
        "com.termux\x00",
        "com.termux\x1b[0m",
        "com.termux\x9b31m",
        "com.termux\u200b",
        "com.termux\u2028",
        "com.termux\u2029",
        "com.termux\ud800",
        "a" * 256,
        _StrSub("com.termux"),
        None,
    ],
)
def test_validate_package_and_permission_reject_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_package(bad)
    with pytest.raises(ValueError):
        mod._validate_permission(bad)


@pytest.mark.parametrize(
    "op", ["WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW", "android:system_alert_window", "RUN_IN_BACKGROUND"]
)
def test_validate_op_accepts_valid(op):
    assert mod._validate_op(op) == op


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-x",
        "WRITE_SETTINGS;id",
        "WRITE_SETTINGS allow",
        "WRITE.SETTINGS",
        "WRITE_SETTINGS\n",
        "WRITE_SETTINGS\r",
        "WRITE_SETTINGS\t",
        "WRITE_SETTINGS\x00",
        "a" * 129,
        _StrSub("WRITE_SETTINGS"),
        1,
    ],
)
def test_validate_op_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_op(bad)


@pytest.mark.parametrize("mode", ["allow", "ignore", "deny", "default"])
def test_validate_mode_accepts_valid(mode):
    assert mod._validate_mode(mode) == mode


@pytest.mark.parametrize("bad", ["", "ALLOW", "allow;id", "allow\n", _StrSub("allow"), True, None])
def test_validate_mode_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_mode(bad)


@pytest.mark.parametrize("timeout", [1, 30, 30.0, 0.5, 300, 300.0])
def test_validate_timeout_accepts_valid(timeout):
    assert mod._validate_timeout(timeout) == float(timeout)


@pytest.mark.parametrize(
    "bad", [True, False, 0, 0.0, -1, -0.5, 0.0001, float("nan"), float("inf"), float("-inf"), 1e9, 10**400, "30", None]
)
def test_validate_timeout_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad)


def test_validate_collections_reject_subclasses_and_bad_entries():
    with pytest.raises(ValueError):
        mod._validate_appops(_ListSub([]))
    with pytest.raises(ValueError):
        mod._validate_appops([_DictSub(package="com.termux", op="WRITE_SETTINGS", mode="allow")])
    with pytest.raises(ValueError):
        mod._validate_permissions(_ListSub([]))
    with pytest.raises(ValueError):
        mod._validate_permissions([_DictSub(package="com.termux", permission="android.permission.POST_NOTIFICATIONS")])
    with pytest.raises(ValueError):
        mod._validate_appops([dict(package="com.termux", op="WRITE_SETTINGS", mode="allow")] * (mod._MAX_ITEMS + 1))


def test_main_fails_before_running_any_adb_command_on_invalid_second_item(mocker):
    cmds = []
    out = _run_module(
        mocker,
        dict(
            device="localhost:5555",
            connect=True,
            appops=[
                dict(package="com.termux", op="WRITE_SETTINGS", mode="allow"),
                dict(package="com.termux;id", op="SYSTEM_ALERT_WINDOW", mode="allow"),
            ],
            permissions=[],
        ),
        capture_cmds=cmds,
    )
    assert out["failed"] is True
    assert cmds == []


def test_main_rejects_option_injection_device(mocker):
    cmds = []
    out = _run_module(
        mocker,
        dict(device="--help", connect=True, appops=[], permissions=[]),
        capture_cmds=cmds,
    )
    assert out["failed"] is True
    assert cmds == []


def test_main_check_mode_and_skip_missing(mocker):
    cmds = []
    out = _run_module(
        mocker,
        dict(
            _ansible_check_mode=True,
            device="localhost:5555",
            connect=True,
            appops=[
                dict(package="com.termux", op="WRITE_SETTINGS", mode="allow"),
                dict(package="com.missing", op="WRITE_SETTINGS", mode="allow"),
            ],
            permissions=[
                dict(package="com.termux", permission="android.permission.POST_NOTIFICATIONS"),
            ],
            skip_missing_packages=True,
        ),
        cmd_results=[
            ("pm list packages --user 0 com.missing", (0, "", "")),
        ],
        capture_cmds=cmds,
    )
    assert out["failed"] is False
    assert out["changed"] is True
    assert [r["status"] for r in out["results"]] == ["would_set", "skipped", "would_grant"]
    assert all("connect" not in " ".join(c[0]) for c in cmds)
    assert all("appops set" not in " ".join(c[0]) for c in cmds)
    assert all("pm grant" not in " ".join(c[0]) for c in cmds)


def test_safe_runner_guards_timeout_zero_and_fractional_and_types():
    seen = []

    def fake_run(cmd):
        seen.append(cmd)
        return (0, b"allow", b"")

    runner = mod._make_safe_runner(fake_run, timeout=0.5)
    assert runner(["/usr/bin/timeout", "0", "adb", "connect", "localhost:5555"]) == (0, "allow", "")
    assert seen[-1][1] == "1"

    assert runner("adb devices") == (1, "", "invalid command argv")
    assert runner([]) == (1, "", "invalid command argv")
    assert runner(["adb", "bad\narg"]) == (1, "", "invalid command argument")
    assert runner(["adb", 123]) == (1, "", "invalid command argument")

    bad_rc_runner = mod._make_safe_runner(lambda _cmd: (False, "allow", ""))
    assert bad_rc_runner(["adb", "devices"]) == (1, "", "invalid command return code")

    bad_res_runner = mod._make_safe_runner(lambda _cmd: (0, "only-two"))
    assert bad_res_runner(["adb", "devices"]) == (1, "", "invalid command result")


def test_ensure_appop_and_permission_sanitize_outputs_and_preserve_case():
    bearer_val = _join("tok", "_appops_", "9988776655")
    gkey = _join("AI", "za", "Sy", "A1b2C3d4E5f6G7h8I9j0K1l2")

    def run_appop(cmd):
        joined = " ".join(cmd)
        if "appops get" in joined:
            return (0, "default", "")
        return (1, "", _join("Authorization: Bearer ", bearer_val, "\n  extra_cont\nX-Detail: boom"))

    changed, status = mod.ensure_appop(run_appop, "dev", "com.termux", "WRITE_SETTINGS", "allow", False)
    assert changed is False
    assert bearer_val not in status
    assert "extra_cont" not in status
    assert "[REDACTED]" in status
    assert "X-Detail: boom" in status

    def run_perm(cmd):
        joined = " ".join(cmd)
        if "dumpsys package" in joined:
            return (0, "android.permission.POST_NOTIFICATIONS: granted=false, flags=[]", "")
        return (1, _join("error key=", gkey), _join("failed Bearer ", bearer_val))

    changed, status = mod.ensure_permission(
        run_perm, "dev", "com.termux", "android.permission.POST_NOTIFICATIONS", False
    )
    assert changed is False
    assert gkey not in status
    assert bearer_val not in status
    assert "[REDACTED]" in status


def test_ensure_appop_and_permission_reject_invalid_timeout_and_bool_rc():
    with pytest.raises(ValueError):
        mod.ensure_appop(
            lambda _cmd: (0, "allow", ""), "dev", "com.termux", "WRITE_SETTINGS", "allow", False, timeout=1e9
        )
    with pytest.raises(ValueError):
        mod.ensure_permission(
            lambda _cmd: (0, "", ""), "dev", "com.termux", "android.permission.POST_NOTIFICATIONS", True, timeout=True
        )


def test_sanitizer_preserves_benign_strings():
    benign = [
        _join("git", "@", "github.com:frdminc/stayturgid.git"),
        "https://example.com/path?foo=bar",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "/usr/bin/python3.12 -u app.py",
        "adb --user 0",
        "[REDACTED]",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "key=foo",
        "file:///tmp/demo/@org/pkg",
        "Authorization: [REDACTED] X-Detail: boom",
        "token=[REDACTED] // [REDACTED]",
        "token=[REDACTED] ok",
    ]
    for sample in benign:
        assert _assert_idempotent(sample) == sample


def test_sanitizer_ansi_c1_and_controls():
    secret = _join("sec", "_", "ctrl_", "12345")
    sample = _join(
        "\x1b[31merr\x1b[0m \x1b]0;title\x07 \x1bPignored\x1b\\ ",
        "\x9b32mgreen\x9bm \x9d0;t\x9c \x90dcs\x9c ",
        "\u200b\u202e\ud800\x00\x7f\u2028",
        "Authorization: Bearer ",
        secret,
        "\u2029ok",
    )
    out = _assert_idempotent(sample)
    assert secret not in out
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\u202e" not in out
    assert "\ud800" not in out
    assert "\x00" not in out
    assert "Authorization: [REDACTED]" in out
    assert out.endswith("ok")


def test_sanitizer_pem_and_der():
    body = _join("MII", "EowIBAAKCAQE", "A" * 40, "==")
    pem = _join(
        "-----BEGIN ",
        "PRIVATE KEY",
        "-----\n",
        body,
        "\n-----END ",
        "PRIVATE KEY",
        "----- done",
    )
    out = _assert_idempotent(pem)
    assert body not in out
    assert "BEGIN" not in out
    assert out == "[REDACTED] done"

    unterm = _join("-----BEGIN ", "OPENSSH PRIVATE KEY", "-----\n", "b3BlbnNzaC1rZXktdjE", "secretbody")
    out2 = _assert_idempotent(unterm)
    assert "secretbody" not in out2
    assert out2 == "[REDACTED]"

    out3 = _assert_idempotent(_join("cert=", body))
    assert body not in out3
    assert out3 == "cert=[REDACTED]"


def test_sanitizer_headers_multiline_obsfold_crlf_quoted_and_json():
    s = _join("hdr", "secret", "99")
    cases = [
        _join("Authorization:   Bearer   ", s, "\r\n  folded\r\n\tmore\r\nHost: example.com"),
        _join("Authorization:\r\n  Basic ", s, "\r\nHost: ok"),
        _join('Proxy-Authorization: "Bearer ', s, '"'),
        _join("Cookie: sid=", s, "; theme=dark\r\n  extra=", s, "\r\nX-Ok: 1"),
        _join("X-Goog-Api-Key: ", s),
        _join("X-Goog-Signature: ", s),
        _join("X-Amz-Signature: ", s),
        _join("Private-Token: ", s),
        _join("Api-Key: ", s),
        _join('{"authorization": "Bearer ', s, '", "ok": true}'),
        _join('{\\"authorization\\": \\"Basic ', s, '\\", \\"ok\\": true}'),
        _join('"headers": "Authorization: Bearer ', s, '\\r\\nHost: example.com"'),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert s not in out, f"leaked in {out!r} from {sample!r}"
        assert "folded" not in out
        assert "[REDACTED]" in out


def test_sanitizer_yaml_block_scalars_and_json():
    s1 = _join("yaml", "line", "one", "secret")
    s2 = _join("yaml", "line", "two", "secret")
    sample = _join("  client_secret: |-\n    ", s1, "\n\n    ", s2, "\n  status: ok")
    out = _assert_idempotent(sample)
    assert s1 not in out
    assert s2 not in out
    assert "status: ok" in out
    assert "[REDACTED]" in out

    sample_fold = _join("private_key: >2+\n  ", s1, "\n  ", s2, "\npublic: yes")
    out2 = _assert_idempotent(sample_fold)
    assert s1 not in out2
    assert s2 not in out2
    assert "public: yes" in out2

    json_sample = _join('{"password": "ab\\"', s1, '", "ok": 1}')
    out3 = _assert_idempotent(json_sample)
    assert s1 not in out3
    assert '"ok": 1' in out3


def test_sanitizer_standalone_auth_schemes():
    tok = _join("auth", "scheme", "secret", "42")
    cases = [
        _join("Bearer ", tok),
        _join("Basic   ", tok),
        _join('Digest username="u", realm="r", response="', tok, '"'),
        _join("AWS4-HMAC-SHA256 Credential=", tok, ", SignedHeaders=host, Signature=", tok),
        _join("Token ", tok),
        _join("OAuth ", tok),
        _join("NTLM ", tok),
        _join("Negotiate ", tok),
        _join("ApiKey ", tok),
        _join("Bot ", tok),
        _join("Basic Basic ", tok),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert tok not in out, f"leaked in {out!r} from {sample!r}"
        assert "[REDACTED]" in out


def test_sanitizer_params_and_eq_dbl_slash():
    s = _join("prm", "secret", "77")
    cases = [
        _join("https://example.com/p?otp=", s, "&ok=1"),
        _join("https://example.com/p?totp=", s, "&ok=1"),
        _join("https://example.com/p;auth_code=", s, ";ok=1"),
        _join("https://example.com/p#hmac=", s, "&ok=1"),
        _join("https://example.com/p?x_goog_sig=", s, "&ok=1"),
        _join("https://example.com/p?next=https://evil.example/", s, "&ok=1"),
        _join("next=//", s, "/cb"),
        _join("url=//", "alice:", s, "@example.com/cb"),
        _join("https%3A%2F%2Fexample.com%2F%3Ftoken%3D", s, "%26ok%3D1"),
        _join("https%253A%252F%252Fexample.com%252F%253Fauth_code%253D", s, "%2526ok%253D1"),
        _join("token=// [REDACTED]", s),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert s not in out, f"leaked in {out!r} from {sample!r}"
        assert "[REDACTED]" in out


def test_sanitizer_uri_and_bare_userinfo_and_encodings():
    pw = _join("pw", "secret", "88")
    user = _join("usr", "name")
    cases = [
        _join("https://", user, ":", pw, "@example.com/path"),
        _join("https://", user, "@example.com/path"),
        _join("https%3A%2F%2F", user, "%3A", pw, "%40example.com%2Fpath"),
        _join("https%253A%252F%252F", user, "%253A", pw, "%2540example.com%252Fpath"),
        _join("https:\\/\\/", user, ":", pw, "@example.com\\/path"),
        _join("\\/\\/", user, ":", pw, "@example.com\\/path"),
        _join("//", user, ":", pw, "@example.com/path"),
        _join(user, ":", pw, "@example.com"),
        _join(user, "%3A", pw, "%40example.com"),
        _join(user, "%253A", pw, "%2540example.com"),
        _join(user, ":p@", pw, "@example.com"),
        _join("https://[REDACTED]:", pw, "@example.com"),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert pw not in out, f"password leaked in {out!r} from {sample!r}"
        assert "[REDACTED]" in out


def test_sanitizer_redacted_smuggling_and_dbl_bracket():
    secret = _join("smug", "secret", "55")
    assert _assert_idempotent("[[REDACTED]]") == "[REDACTED]"
    assert _assert_idempotent("[[[REDACTED]]]") == "[REDACTED]"
    out1 = _assert_idempotent(_join("Authorization: Bearer ", secret, " // [REDACTED]"))
    assert secret not in out1
    out2 = _assert_idempotent(_join("token=", secret, " // [REDACTED]"))
    assert secret not in out2
    out3 = _assert_idempotent(_join("https://user:", secret, "@example.com // [REDACTED]"))
    assert secret not in out3
    out4 = _assert_idempotent(_join("token=[[REDACTED]]", secret))
    assert secret not in out4
    assert out4 == "token=[REDACTED]"
    out5 = _assert_idempotent(_join("cu", "rl", " -", "u [REDACTED]", secret, " https://example.com"))
    assert secret not in out5
    assert "[REDACTED]" in out5


def test_sanitizer_cli_flags():
    cred = _join("cli", "user", ":", "cli", "pass", "99")
    tok = _join("cli", "tok", "99")
    cases = [
        _join("tool --token ", tok),
        _join("tool --token=", tok),
        _join("tool --bearer ", tok),
        _join("tool --api-key ", tok),
        _join("tool --password ", tok),
        _join("tool --user ", cred),
        _join("tool --proxy-user ", cred),
        _join("cu", "rl", " -", "u ", cred, " https://example.com"),
        _join("cu", "rl", " -", "u", cred, " https://example.com"),
        _join("cu", "rl", " -", "U ", cred, " https://example.com"),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert tok not in out
        assert cred not in out
        assert "[REDACTED]" in out


def test_sanitizer_token_prefixes():
    jwt = _join(
        "eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    )
    discord_std = _join("M", "TIzNDU2Nzg5MDEyMzQ1Njc4OQ", ".", "GhIjKl", ".", "AbCdEfGhIjKlMnOpQrStUvWxYz12345")
    discord_mfa = _join("mfa", ".", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    slack_wh = _join("https://hooks.slack.com/", "services", "/", "T00000000", "/", "B00000000", "/", "XXXXXXXXXXXX")
    slack_wh_enc = _join(
        "https%3A%2F%2Fhooks.slack.com%2F", "services", "%2F", "T00000000", "%2F", "B00000000", "%2F", "XXXXXXXXXXXX"
    )
    slack_tok = _join("xox", "b-", "1234567890", "-", "abcdefghijkl")
    gh_tok = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    gcp_key = _join("AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2")
    aws_key = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    sk_tok = _join("sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx")
    for sample in (jwt, discord_std, discord_mfa, slack_wh, slack_wh_enc, slack_tok, gh_tok, gcp_key, aws_key, sk_tok):
        out = _assert_idempotent(sample)
        assert "[REDACTED]" in out, f"not redacted: {sample!r} -> {out!r}"
        assert "XXXXXXXXXXXX" not in out
        assert "IOSFODNN7EXAMPLE" not in out
        assert "AbCdEfGhIjKlMnOpQrStUvWxYz12345" not in out


def test_sanitizer_sanitizes_before_truncation_and_handles_turkish_i():
    secret = _join("AI", "za", "Sy", "A" * 40)
    prefix = "e" * 500 + " "
    out = _assert_idempotent(prefix + secret)
    assert len(out) <= mod._MAX_DIAGNOSTIC_LEN
    assert "A" * 10 not in out
    assert not out.endswith("[REDA")

    tr_sample = _join("\u0130\u0130\u0130 Authorization: Bearer ", "tr_secret_123", "\ntail")
    tr_out = _assert_idempotent(tr_sample)
    assert "tr_secret_123" not in tr_out
    assert tr_out == "\u0130\u0130\u0130 Authorization: [REDACTED] tail"


def test_sanitizer_putty_ppk_redaction():
    secret = _join("ppk", "Priv", "9xQ7mK2p")
    mac = _join("0123", "4567", "89ab", "cdef")
    ppk_hdr = _join("PuTTY-User-", "Key-File-")
    ppk_v2 = _join(
        ppk_hdr,
        "2: ssh-rsa\nEncryption: none\nComment: key\nPublic-Lines: 1\nAAAA\nPrivate-",
        "Lines: 1\n",
        secret,
        "\nPrivate-",
        "MAC: ",
        mac,
        "\nafter",
    )
    out_v2 = _assert_idempotent(ppk_v2)
    assert secret not in out_v2
    assert mac not in out_v2
    assert out_v2 == "[REDACTED] after"

    ppk_v3 = _join(
        "err ",
        ppk_hdr,
        "3: ssh-ed25519\nEncryption: aes256-cbc\nKey-Derivation: Argon2id\nPrivate-",
        "Lines: 1\n",
        secret,
        "\nPrivate-",
        "MAC: ",
        mac,
    )
    out_v3 = _assert_idempotent(ppk_v3)
    assert secret not in out_v3
    assert mac not in out_v3
    assert out_v3 == "err [REDACTED]"

    ppk_trunc = _join(ppk_hdr, "2: ssh-rsa\nEncryption: none\nPrivate-", "Lines: 1\n", secret)
    out_trunc = _assert_idempotent(ppk_trunc)
    assert secret not in out_trunc
    assert out_trunc == "[REDACTED]"

    ppk_json = _join(
        '{"k": "',
        ppk_hdr,
        "2: ssh-rsa\\nPrivate-",
        "Lines: 1\\n",
        secret,
        "\\nPrivate-",
        "MAC: ",
        mac,
        '", "ok": 1}',
    )
    out_json = _assert_idempotent(ppk_json)
    assert secret not in out_json
    assert mac not in out_json
    assert '"ok": 1' in out_json

    ppk_hash = _join(ppk_hdr, "1: ssh-rsa\nPrivate-", "Lines: 1\n", secret, "\nPrivate-", "Hash: ", mac, "\nok")
    out_hash = _assert_idempotent(ppk_hash)
    assert secret not in out_hash
    assert mac not in out_hash
    assert out_hash == "[REDACTED] ok"


def test_sanitizer_uri_query_key_oauth2_bearer_and_discord_webhook():
    secret = _join("w2", "Sec", "Z9xQ7mK2p")
    gh_pat_body = _join("A1b2C3d4E5f6", "G7h8I9j0K1l2M3n4")
    disc_id = _join("123456789", "012345678")
    cases = [
        _join("https://example.com/api?", "key", "=", secret, "&x=1"),
        _join("https://example.com/api?a=1&", "key", "=", secret, "&x=1"),
        _join("https://example.com/api;", "key", "=", secret, ";x=1"),
        _join("https://example.com/api#", "key", "=", secret),
        _join("https%3A%2F%2Fexample.com%2Fapi%3F", "key", "%3D", secret, "%26x%3D1"),
        _join("https%253A%252F%252Fexample.com%252Fapi%253F", "key", "%253D", secret, "%2526x%253D1"),
        _join("url=https://example.com/auth?", "key", "=", secret),
        _join("cu", "rl", " --", "oauth2-bearer", " ", secret, " https://example.com"),
        _join("cu", "rl", " --", "oauth2-bearer", "=", secret, " https://example.com"),
        _join("cu", "rl", " --", "oauth2-bearer", '="', secret, '" https://example.com'),
        _join("cu", "rl", " --", "authorization", " Bearer ", secret, " https://example.com"),
        _join("cu", "rl", " --", "token", " [REDACTED] ", secret, " https://example.com"),
        _join("https://", "discord.com", "/api/webhooks/", disc_id, "/", secret, "abcdef"),
        _join("https://", "discordapp.com", "/api/webhooks/", disc_id, "/", secret, "abcdef"),
        _join("https://ptb.", "discord.com", "/api/v10/webhooks/", disc_id, "/", secret, "abcdef"),
        _join("https://canary.", "discord.com", "/api/v9/webhooks/", disc_id, "/", secret, "abcdef"),
        _join(
            "https%3A%2F%2F",
            "discord.com",
            "%2Fapi%2Fwebhooks%2F",
            disc_id,
            "%2F",
            secret,
            "abcdef",
        ),
        _join("tok=", "github", "_pat_", gh_pat_body),
        _join("M", disc_id, ".", "GhIjKl", ".", "AbCdEfGhIjKlMnOp", "QrStUvWxYz123456"),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert secret not in out, f"leaked in {out!r} from {sample!r}"
        assert disc_id not in out
        assert gh_pat_body not in out
        assert "[REDACTED]" in out


def test_sanitizer_wave2_extra_smuggling_and_slash_vectors():
    secret = _join("smug", "W2", "Z9xQ7mK2p")
    cases = [
        # hdr_api_key_sp variants
        _join("Api ", "Key", ": ", secret),
        _join("API ", "Key", ": ", secret),
        _join("X-Api ", "Key", ": ", secret),
        _join("Api-", "Key", " ", secret),
        _join("X-Api-", "Key", " ", secret),
        _join("Api-", "Key", ": [REDACTED] ", secret),
        _join('{"api ', 'key": "', secret, '", "ok": 1}'),
        # red_smug_at_slash
        _join("https://[REDACTED]", "@/", secret, "@example.com/a"),
        _join("https://[REDACTED]", "/", secret, "@example.com/a"),
        _join("https://alice@[REDACTED]", "/", secret, "@example.com/a"),
        _join("https%3A%2F%2F[REDACTED]", "%40%2F", secret, "%40example.com%2Fa"),
        # red_smug_tok_sp & red_smug_tok_sp_uri
        _join("token", "=[REDACTED] ", secret),
        _join("token", "=[REDACTED]  ", secret),
        _join("https://example.com/a?", "token", "=[REDACTED] ", secret),
        _join("https://example.com/a?", "token", "=[REDACTED] ", secret, "&ok=1"),
        _join("https://example.com/a?", "token", "=[REDACTED]%20", secret, "&ok=1"),
        _join("https://example.com/a?", "key", "=[REDACTED] ", secret),
        # dbl_slash_red_sp & dbl_slash_red_sp2
        _join("//[REDACTED] ", secret, "@example.com/a"),
        _join("// [REDACTED] ", secret, "@example.com/a"),
        _join("//[REDACTED]  ", secret, "@example.com/a"),
        _join("url=//[REDACTED] ", secret, "@example.com/a"),
        _join("url=// [REDACTED] ", secret, "@example.com/a"),
        _join("https://[REDACTED] ", secret, "@example.com/a"),
        _join("https:// [REDACTED] ", secret, "@example.com/a"),
        # eq_dbl_slash_red_sp & eq_dbl_slash_red_sp2
        _join("token", "=// [REDACTED] ", secret),
        _join("token", "=//[REDACTED] ", secret),
        _join("token", "=// [REDACTED]  ", secret),
        _join("token", "=//[REDACTED]  ", secret),
        # slash_only_pw_colon, slash_only_pw_empty, slash_only_pw_bare
        _join("https://", secret, ":/", "@example.com/a"),
        _join("https://alice:/", secret, "@example.com/a"),
        _join("https:///", secret, "@example.com/a"),
        _join("https:////", secret, "@example.com/a"),
        _join("alice:/", secret, "@example.com"),
        _join(secret, ":/", "@example.com"),
        # at_slash_bare_uri & at_slash_bare_raw
        _join("https://alice@/", secret, "@example.com/a"),
        _join("alice@/", secret, "@example.com"),
        _join("[REDACTED]@/", secret, "@example.com"),
        # kv_eq_authorization, KV & auth [REDACTED] smuggling
        _join("authorization", "=Bearer ", secret),
        _join("api_token", ": [REDACTED]", secret),
        _join("api_token", ": [REDACTED] ", secret),
        _join("Bearer", " [REDACTED] ", secret),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert secret not in out, f"leaked in {out!r} from {sample!r}"
        assert "[REDACTED]" in out


def test_main_error_paths_return_and_sanitize_adb_connect_exceptions(mocker):
    # Validation failure returns immediately even if fail_json does not raise.
    stdin_bad = json.dumps({"ANSIBLE_MODULE_ARGS": dict(device="--bad", connect=True, appops=[], permissions=[])})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin_bad.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    failed_msgs = []
    ran_cmds = []

    def fake_fail_no_raise(self, **kw):
        failed_msgs.append(kw.get("msg", ""))

    def fake_run_should_not_run(self, cmd, *a, **kw):
        ran_cmds.append(cmd)
        return (0, "", "")

    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail_no_raise)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_should_not_run)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", lambda self, **kw: None)
    mod.main()
    assert len(failed_msgs) == 1
    assert ran_cmds == []

    # Unexpected exception during adb_connect is caught and sanitized.
    secret = _join("conn", "Err", "Z9xQ7mK2p")

    def boom_connect(_runner, _device, timeout=None):
        raise OSError(_join("connect failed Authorization: Bearer ", secret))

    mocker.patch.object(mod, "adb_connect", boom_connect)
    out = _run_module(mocker, dict(device="localhost:5555", connect=True, appops=[], permissions=[]))
    assert out["failed"] is True
    assert secret not in out["msg"]
    assert "[REDACTED]" in out["msg"]


def test_sanitizer_linear_time_adversarial_benchmarks():
    cases = {
        "50k_basic": _join("Basic ", "A" * 50000),
        "100k_basic": _join("Basic ", "A" * 100000),
        "Basic*8k": _join("Basic ") * 8000,
        "50k_json_esc": _join('{"token": "', '\\"' * 25000, '"}'),
        "enc_https_bare_at_50k": _join("https%3A%2F%2F", "a" * 50000, "@example.com"),
        "enc_https_bare_at_100k": _join("https%3A%2F%2F", "a" * 100000, "@example.com"),
        "enc2_https_bare_at_50k": _join("https%253A%252F%252F", "a" * 50000, "%2540example.com"),
        "https_ats_up_4k": _join("https://", "u:p@" * 4000, "example.com"),
        "https_ats_up_8k": _join("https://", "u:p@" * 8000, "example.com"),
        "http_ats_up_4k": _join("http://", "u:p@" * 4000, "example.com"),
        "http_ats_up_8k": _join("http://", "u:p@" * 8000, "example.com"),
        "dbl_bracket_red": _join("[" * 50000, "REDACTED", "]" * 50000),
        "eq_dbl_open_50k": _join("x=", "[" * 50000),
        "nested_uri_bomb": _join("https://", "u:p@https://" * 1000, "u2:p2@https%3A%2F%2F", "u3%3Ap3%40example.com"),
        "eq_dbl_slash_50k": _join("next=//", "a" * 50000),
        "unterminated_osc_25k": "\x1b]" * 25000,
        "unterminated_csi_25k": "\x1b[" * 25000,
        "50k_query": _join("https://example.com/?", "a=1&" * 12500),
        "50k_eq": "=" * 50000,
        "50k_colon": ":" * 50000,
        "50k_cli_u": "-u " * 16667,
        "50k_putty": _join("PuTTY-User-", "Key-File-", "2: ") * 2200,
        "50k_at_slash": "a@/" * 16667,
        "50k_dbl_slash_sp_at": _join("// " * 16667, "@x"),
        "50k_api_key_sp": "a b:" * 12500,
        "50k_red_smug": _join("token", "=[REDACTED] ") * 3000,
        "50k_discord_wh": _join("discord.com", "/api/webhooks/") * 2000,
    }
    for name, payload in cases.items():
        t0 = time.perf_counter()
        out = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, f"{name} took {elapsed:.4f}s (budget 0.06s)"
        assert mod._sanitize_diagnostic(out) == out, f"{name} not idempotent"
        if name in (
            "50k_basic",
            "100k_basic",
            "Basic*8k",
            "50k_json_esc",
            "enc_https_bare_at_50k",
            "enc_https_bare_at_100k",
            "enc2_https_bare_at_50k",
            "https_ats_up_4k",
            "https_ats_up_8k",
            "http_ats_up_4k",
            "http_ats_up_8k",
            "dbl_bracket_red",
            "nested_uri_bomb",
            "eq_dbl_slash_50k",
            "50k_putty",
        ):
            assert "[REDACTED]" in out, f"{name} did not redact: {out[:80]!r}"
