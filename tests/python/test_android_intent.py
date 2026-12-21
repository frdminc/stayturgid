"""Hardening tests for stayturgid.android_common.android_intent."""

from __future__ import annotations

import importlib.util
import json
import shlex
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

_MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "ansible_collections/stayturgid/android_common/plugins/modules/android_intent.py"
)
_SPEC = importlib.util.spec_from_file_location("android_intent_under_test", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


def _run_module(
    mocker: Any,
    args: dict[str, Any],
    run_command_fn: Callable[[Any], tuple[int, Any, Any]] | None = None,
    check_mode: bool = False,
) -> tuple[dict[str, Any], list[tuple[list[str], dict[str, Any]]]]:
    payload: dict[str, Any] = dict(args)
    if check_mode:
        payload["_ansible_check_mode"] = True
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": payload})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: dict[str, Any] = {}
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, Any, Any]:
        calls.append((list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)], dict(kw)))
        if run_command_fn is not None:
            return run_command_fn(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "am start" in joined:
            return (0, "Starting: Intent", "")
        return (0, "", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured, calls


def test_build_am_start_uses_shlex_quote_and_preserves_extra_types():
    cmd = mod.build_am_start(
        "android.intent.action.VIEW",
        "https://example.com/path?a=1&b=2",
        "application/vnd.android.package-archive;charset=utf-8",
        "com.example.app/.MainActivity",
        {
            "silent": True,
            "retries": 3,
            "ratio": 1.5,
            "neg": "-42",
            "empty": "",
            "note": "it's $(id); `uname` | cat",
        },
    )
    tokens = shlex.split(cmd)
    assert tokens[:4] == ["am", "start", "-a", "android.intent.action.VIEW"]
    assert "-d" in tokens and tokens[tokens.index("-d") + 1] == "https://example.com/path?a=1&b=2"
    assert "-t" in tokens
    assert "-n" in tokens and tokens[tokens.index("-n") + 1] == "com.example.app/.MainActivity"
    assert tokens[tokens.index("silent") + 1] == "true"
    assert tokens[tokens.index("retries") + 1] == "3"
    assert tokens[tokens.index("ratio") + 1] == "1.5"
    assert tokens[tokens.index("neg") + 1] == "-42"
    assert tokens[tokens.index("empty") + 1] == ""
    assert tokens[tokens.index("note") + 1] == "it's $(id); `uname` | cat"


@pytest.mark.parametrize(
    "device",
    [
        "R5CT12345AB",
        "100.64.1.2:5555",
        "[::1]:5555",
        "adb-SERIAL-JIE0Dg (2)._adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(device):
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "device",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "-H",
        "--help",
        "dev\nfoo",
        "dev\tfoo",
        "dev\rfoo",
        "dev\x00foo",
        "dev\x1b[31m",
        "dev\x9b31m",
        "dev\u202efoo",
        "dev\u200bfoo",
        "dev\ud800foo",
        "dev\u2028foo",
        "dev\u2029foo",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "dev..bad",
        _StrSub("dev"),
        123,
    ],
)
def test_validate_device_rejects_invalid_targets(device):
    with pytest.raises(ValueError):
        mod._validate_device(device)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(action="-a", data=None, mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW;id", data=None, mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW\n", data=None, mime_type=None, component=None, extras={}),
        dict(action=_StrSub("android.intent.action.VIEW"), data=None, mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW", data="-d", mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW", data="https://x.test/a b", mime_type=None, component=None, extras={}),
        dict(
            action="android.intent.action.VIEW", data="https://x.test/$(id)", mime_type=None, component=None, extras={}
        ),
        dict(
            action="android.intent.action.VIEW", data="https://x.test/'id'", mime_type=None, component=None, extras={}
        ),
        dict(action="android.intent.action.VIEW", data="not-a-uri", mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type="-t", component=None, extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type="text/plain;id", component=None, extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component="-n", extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component="pkg/../Act", extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component="pkg/Act;id", extras={}),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras=_DictSub({"a": "b"})
        ),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"-k": "v"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k;1": "v"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "--user"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\nb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\tb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\rb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\x00b"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\x1b[0mb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\u202eb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": _IntSub(1)}),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": _FloatSub(1.0)}
        ),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": float("nan")}
        ),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": float("inf")}
        ),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": 10**400}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": ["x"]}),
    ],
)
def test_build_am_start_rejects_invalid_inputs(kwargs):
    with pytest.raises(ValueError):
        mod.build_am_start(**kwargs)


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.5, float("nan"), float("inf"), float("-inf"), 1e9, 10**400, "30", None, _IntSub(5)],
)
def test_validate_timeout_rejects_invalid_values(bad_timeout):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_bounded_numbers():
    assert mod._validate_timeout(30) == 30
    assert mod._validate_timeout(0.5) == 0.5


def test_am_start_failed_uses_exact_int_rc_and_handles_bytes():
    assert mod.am_start_failed(0, "Starting: Intent") is False
    assert mod.am_start_failed(0, b"Starting: Intent") is False
    assert mod.am_start_failed(0, None) is False
    assert mod.am_start_failed(False, "Starting: Intent") is True
    assert mod.am_start_failed(True, "Starting: Intent") is True
    assert mod.am_start_failed("0", "Starting: Intent") is True
    assert mod.am_start_failed(0.0, "Starting: Intent") is True
    assert mod.am_start_failed(0, object()) is True
    assert mod.am_start_failed(1, "Starting: Intent") is True
    assert mod.am_start_failed(0, "Error: bad intent") is True
    assert mod.am_start_failed(0, "SecurityException") is True
    assert mod.am_start_failed(0, "Activity does not exist") is True


def test_main_plain_run_check_mode_connect_fallback_and_sanitization(mocker):
    out, calls = _run_module(
        mocker,
        dict(device="100.64.1.2:5555", component="com.example/.Main"),
        check_mode=True,
    )
    assert out == {"changed": True, "used_component": True, "failed": False}
    assert calls == []

    bad_check, bad_calls = _run_module(
        mocker,
        dict(device="bad;id", component="com.example/.Main"),
        check_mode=True,
    )
    assert bad_check["failed"] is True
    assert bad_calls == []

    ok, ok_calls = _run_module(
        mocker,
        dict(
            device="100.64.1.2:5555",
            connect=True,
            data="https://example.com/?a=1",
            component="com.example/.Main",
            extras={"msg": "hello $HOME ~/world"},
        ),
    )
    assert ok["failed"] is False
    assert ok["used_component"] is True
    assert any("connect" in c[0] for c in ok_calls)
    assert all(c[1].get("expand_user_and_vars") is False for c in ok_calls)
    assert any("$HOME" in arg for c in ok_calls for arg in c[0])

    secret_val = _join("syn_", "sec", "ret_", "9876", "5432", "10ab", "cdef")
    bearer_hdr = _join("Author", "ization: ", "Bea", "rer ", secret_val)
    big_out = ("x" * (mod.MAX_OUTPUT_CHARS - 20)) + "\n" + bearer_hdr
    fail_out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False, component="com.example/.Main", fallback_implicit=False),
        run_command_fn=lambda cmd: (1, big_out, "E\x1b[31mrror"),
    )
    assert fail_out["failed"] is True
    assert secret_val not in fail_out["msg"]
    assert "...[truncated]" in fail_out["msg"]

    timeout_msg = _join(
        "ADB command timed out after 30s: adb -s dev shell am start -d https://example.com/?tok",
        "en=",
        secret_val,
    )
    to_out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False),
        run_command_fn=lambda cmd: (124, b"", timeout_msg.encode("utf-8")),
    )
    assert to_out["failed"] is True
    assert secret_val not in to_out["msg"]
    assert "[REDACTED]" in to_out["msg"]


def test_main_fallback_implicit_and_exception_handling(mocker):
    def fake(cmd):
        joined = " ".join(cmd)
        if "MainActivity" in joined:
            return (1, b"Error: Activity class does not exist", None)
        return (0, "Starting: Intent", "")

    out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False, component="com.example/.MainActivity", fallback_implicit=True),
        run_command_fn=fake,
    )
    assert out["failed"] is False
    assert out["used_component"] is False
    assert out["output"] == "Starting: Intent"

    secret_val = _join("tok_", "boom_", "1234567890")
    exc_out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False),
        run_command_fn=lambda cmd: (_ for _ in ()).throw(OSError(_join("to", "ken=", secret_val))),
    )
    assert exc_out["failed"] is True
    assert secret_val not in exc_out["msg"]
    assert "[REDACTED]" in exc_out["msg"]


def _assert_sanitized_idempotent(raw: str, forbidden: list[str]) -> str:
    once = mod.sanitize_output(raw)
    twice = mod.sanitize_output(once)
    assert twice == once, "sanitizer is not idempotent:\nonce=%r\ntwice=%r" % (once, twice)
    for item in forbidden:
        assert item not in once, "secret leaked (%r) in %r" % (item, once)
    return once


def test_sanitizer_redacts_all_secret_classes_and_is_idempotent():
    sec = _join("s3cr", "3t_", "AbCdEf123456")
    sec2 = _join("z9y8", "x7w6", "v5u4t3")

    # Controls + ANSI splitting header name and value
    _assert_sanitized_idempotent(
        _join("A\x1b[31muthor", "ization:\x9b0m  Bea", "rer ", sec, "\x1b]0;title\x07\u202e"),
        [sec, "\x1b", "\x9b", "\x07", "\u202e"],
    )

    # PEM (closed, unclosed, JSON-escaped) and DER
    pem_hdr = _join("-----BE", "GIN RSA PRI", "VATE KEY-----")
    pem_ftr = _join("-----E", "ND RSA PRI", "VATE KEY-----")
    pem_body = _join("MIIE", "owIBAAKCAQEA", "0123456789abcdef" * 3)
    _assert_sanitized_idempotent(pem_hdr + "\n" + pem_body + "\n" + pem_ftr, ["MIIE", "0123456789abcdef"])
    _assert_sanitized_idempotent(pem_hdr + "\n" + pem_body, ["MIIE", "0123456789abcdef"])
    _assert_sanitized_idempotent(pem_hdr + "\\n" + pem_body + "\\n" + pem_ftr, ["MIIE", "0123456789abcdef"])
    der_blob = _join("MC4C", "AQAwBQYDK2VwBCIEI", "AbCdEf0123456789" * 3)
    _assert_sanitized_idempotent("der=" + der_blob, ["MC4C", "AbCdEf0123456789"])

    # HTTP headers: multi-space, obs-fold, multiline, CRLF, quoted, JSON-escaped
    headers = _join(
        "Author",
        "ization:   Bea",
        "rer ",
        sec,
        "\r\n",
        "  ",
        sec2,
        "\r\n",
        "Coo",
        "kie: sid=",
        sec,
        "\r\n",
        "X-Goog-Api-",
        "Key: ",
        sec,
        "\r\n",
        "X-Goog-Signa",
        "ture: ",
        sec,
        "\r\n",
        "X-Amz-Signa",
        "ture: ",
        sec,
        "\r\n",
        "Private-To",
        "ken: ",
        sec,
        "\r\n",
        "Api-",
        "Key: ",
        sec,
        "\r\n",
        "Host: example.com\r\n",
    )
    out_hdr = _assert_sanitized_idempotent(headers, [sec, sec2])
    assert "Host: example.com" in out_hdr

    json_esc_hdr = _join('{\\"author', 'ization\\": \\"Bea', "rer ", sec, '\\", \\"ok\\": true}')
    _assert_sanitized_idempotent(json_esc_hdr, [sec])

    # Standalone auth schemes
    for scheme in ("Bea" + "rer", "Bas" + "ic", "Negot" + "iate", "NT" + "LM", "OAu" + "th"):
        _assert_sanitized_idempotent(scheme + " " + sec, [sec])
    _assert_sanitized_idempotent(_join("Dig", 'est username="alice", response="', sec, '"'), [sec])
    _assert_sanitized_idempotent(
        _join("AWS4-HMAC-SHA", "256 Credential=", sec, ", Signature=", sec2),
        [sec, sec2],
    )

    # YAML block scalar & blank line inside scalar & sibling preservation
    yaml_text = _join("api_", "key: |\n  ", sec, "\n\n  ", sec2, "\npublic: ok\n")
    out_yaml = _assert_sanitized_idempotent(yaml_text, [sec, sec2])
    assert "public: ok" in out_yaml

    # Empty quoted field preserved
    empty_q = '{"to' + 'ken": ""}'
    assert mod.sanitize_output(empty_q) == empty_q

    # Query, matrix, fragment, bare, 1x/2x percent-encoded params
    params = _join(
        "https://example.com/p;hmac=",
        sec,
        "?otp=",
        sec,
        "&totp=",
        sec2,
        "&auth_code=",
        sec,
        "&x_goog_sig=",
        sec2,
        "&code=",
        sec,
        "&next=//alice:",
        sec2,
        "@evil.example/cb?foo=1",
        "#access_token=",
        sec,
    )
    _assert_sanitized_idempotent(params, [sec, sec2])
    _assert_sanitized_idempotent(
        _join("https%3A%2F%2Fexample.com%2F%3Fto", "ken%3D", sec, "%26code%3D", sec2),
        [sec, sec2],
    )
    _assert_sanitized_idempotent(
        _join("https%253A%252F%252Fexample.com%252F%253Fto", "ken%253D", sec),
        [sec],
    )
    # eq_dbl_slash_*
    _assert_sanitized_idempotent(_join("next=//user:", sec, "@evil.example"), [sec])
    _assert_sanitized_idempotent(_join("url=\\/\\/user:", sec, "@evil.example"), [sec])

    # URI userinfo: raw, 1x/2x encoded, backslash-escaped, user-only, bare user:pass@host
    _assert_sanitized_idempotent(_join("https://alice:", sec, "@example.com/p"), [sec])
    _assert_sanitized_idempotent(_join("https://alice", "@example.com/p"), ["alice"])
    _assert_sanitized_idempotent(_join("https%3A%2F%2Falice%3A", sec, "%40example.com"), [sec])
    _assert_sanitized_idempotent(_join("https%253A%252F%252Falice%253A", sec, "%2540example.com"), [sec])
    _assert_sanitized_idempotent(_join("https:\\/\\/alice:", sec, "@example.com"), [sec])
    _assert_sanitized_idempotent(_join("db://alice:", sec, "@db.internal/app"), [sec])
    _assert_sanitized_idempotent(_join("alice:", sec, "@db.internal:5432"), [sec])

    # [REDACTED] / // [REDACTED] / [[REDACTED]] smuggling (dbl_bracket_red)
    assert _assert_sanitized_idempotent(_join("to", "ken=[[REDACTED]]"), ["[["]) == "token=[REDACTED]"
    assert _assert_sanitized_idempotent(_join("to", "ken=[[[REDACTED]]]"), ["[["]) == "token=[REDACTED]"
    assert _assert_sanitized_idempotent(_join("to", "ken=[REDACTED]", sec), [sec]) == "token=[REDACTED]"
    assert _assert_sanitized_idempotent(_join("to", "ken=// [REDACTED]"), ["//"]) == "token=[REDACTED]"
    assert _assert_sanitized_idempotent(_join("to", "ken: [REDACTED]", sec), [sec]) == "token: [REDACTED]"
    assert (
        _assert_sanitized_idempotent('{"to' + 'ken": [REDACTED]' + sec + ', "ok": 1}', [sec])
        == '{"token": [REDACTED], "ok": 1}'
    )
    assert _assert_sanitized_idempotent("[[REDACTED]]", ["[["]) == "[REDACTED]"

    # CLI flags (incl. wrapper command sudo)
    for flag in (
        "--to" + "ken",
        "--bea" + "rer",
        "--api-" + "key",
        "--pass" + "word",
        "--us" + "er",
        "--proxy-" + "user",
    ):
        _assert_sanitized_idempotent(_join("cmd ", flag, " ", sec), [sec])
        _assert_sanitized_idempotent(_join("cmd ", flag, "=", sec), [sec])
    _assert_sanitized_idempotent(_join("cu", "rl -", "u alice:", sec, " https://example.com"), [sec])
    _assert_sanitized_idempotent(_join("su", "do cu", "rl -", "u ", sec, " https://example.com"), [sec])
    _assert_sanitized_idempotent(_join("cu", "rl -", "U alice:", sec, " https://example.com"), [sec])
    _assert_sanitized_idempotent(_join("cu", "rl -", "ualice:", sec, " https://example.com"), [sec])

    # Token prefixes: GitHub, Google, AWS, Slack token/webhook, Discord token/mfa, JWT
    gh = _join("gh", "p_", "aB12" * 6)
    aiza = _join("AI", "za", "SyAb", "CdEf", "1234", "5678", "90_-", "xy")
    ya29 = _join("ya", "29.", "a0Ab", "CdEf", "1234", "5678", "90_-", "xy")
    aws = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
    slack_tok = _join("xo", "xb-", "1234", "5678", "90-", "abcd", "ef")
    slack_hook = _join("https://hooks.slack.com/", "services/", "T000/", "B000/", "XXXX")
    slack_hook_esc = _join("https:\\/\\/hooks.slack.com\\/", "services\\/", "T000\\/B000\\/XXXX")
    discord_tok = _join(
        "M",
        "AbCd",
        "Ef12",
        "3456",
        "7890",
        "_-xy",
        ".",
        "AbCd",
        "12",
        ".",
        "aB12",
        "cD34",
        "eF56",
        "gH78",
        "iJ90",
        "kL12",
        "mN",
    )
    discord_mfa = _join("mf", "a.", "aB12", "cD34", "eF56", "gH78", "iJ90", "kL12")
    jwt = _join(
        "eyJ",
        "hbGci",
        "OiJI",
        "UzI1",
        "NiJ9",
        ".",
        "eyJ",
        "zdWIi",
        "OiIx",
        "MjM0",
        "NTY3",
        "ODkw",
        "In0",
        ".",
        "SflK",
        "xwRJ",
        "SMeK",
        "KF2Q",
        "T4fw",
        "pMeJ",
        "f36P",
        "Ok6y",
        "JV_a",
        "dQss",
        "w5c",
    )
    for tok in (gh, aiza, ya29, aws, slack_tok, discord_tok, discord_mfa, jwt):
        _assert_sanitized_idempotent("x=" + tok, [tok])
    _assert_sanitized_idempotent(slack_hook, ["T000", "XXXX"])
    _assert_sanitized_idempotent(slack_hook_esc, ["T000", "XXXX"])


def test_sanitizer_closes_wave2_core_and_extra_leaks():
    sec = _join("s3cr", "3tZ9", "xQ7m", "K2p")
    mac = _join("dead", "beef", "0123", "4567")

    # Core 1: PuTTY PPK (v2, v3 with trailing line, truncated, JSON-escaped full and truncated)
    ppk_hdr_v2 = _join("PuT", "TY-User-Key-", "File-2: ssh-rsa")
    ppk_hdr_v3 = _join("PuT", "TY-User-Key-", "File-3: ssh-ed25519")
    ppk_priv = _join("Pri", "vate-Lines: 1")
    ppk_mac = _join("Pri", "vate-MAC: ", mac)
    ppk_v2 = _join(
        ppk_hdr_v2, "\nEncryption: none\nComment: t\nPublic-Lines: 1\nAAAAB3Nza\n", ppk_priv, "\n", sec, "\n", ppk_mac
    )
    _assert_sanitized_idempotent(ppk_v2, [sec, mac])
    ppk_v3 = _join(ppk_hdr_v3, "\nEncryption: none\n", ppk_priv, "\n", sec, "\n", ppk_mac, "\ntrailer=ok")
    out_v3 = _assert_sanitized_idempotent(ppk_v3, [sec, mac])
    assert "trailer=ok" in out_v3
    ppk_trunc = _join(ppk_hdr_v2, "\nEncryption: none\n", ppk_priv, "\n", sec)
    _assert_sanitized_idempotent(ppk_trunc, [sec])
    ppk_json = _join('{"k": "', ppk_hdr_v2, "\\n", ppk_priv, "\\n", sec, "\\n", ppk_mac, '", "ok": 1}')
    out_pj = _assert_sanitized_idempotent(ppk_json, [sec, mac])
    assert '"ok": 1' in out_pj
    ppk_json_trunc = _join('{"k": "', ppk_hdr_v2, "\\n", ppk_priv, "\\n", sec, '", "ok": 1}')
    out_pjt = _assert_sanitized_idempotent(ppk_json_trunc, [sec])
    assert '"ok": 1' in out_pjt

    # Core 2: YAML api_token (inline and block scalar)
    _assert_sanitized_idempotent(_join("api_", "token: ", sec), [sec])
    yaml_api_tok = _join("api_", "token: |\n  ", sec, "\npublic: ok\n")
    out_yt = _assert_sanitized_idempotent(yaml_api_tok, [sec])
    assert "public: ok" in out_yt

    # Core 3: URI ?key= / &key= / ;key= / 1x & 2x encoded + url=https://...?key=
    _assert_sanitized_idempotent(_join("https://example.com/v1?", "ke", "y=", sec, "&x=1"), [sec])
    _assert_sanitized_idempotent(_join("https://example.com/v1?a=1&", "ke", "y=", sec), [sec])
    _assert_sanitized_idempotent(_join("https://example.com/v1;", "ke", "y=", sec), [sec])
    _assert_sanitized_idempotent(_join("https%3A%2F%2Fexample.com%2Fv1%3F", "ke", "y%3D", sec, "%26x%3D1"), [sec])
    _assert_sanitized_idempotent(_join("https%253A%252F%252Fexample.com%252Fv1%253F", "ke", "y%253D", sec), [sec])
    _assert_sanitized_idempotent(_join("url=https://example.com/auth?", "ke", "y=", sec), [sec])
    _assert_sanitized_idempotent(_join("url=https://example.com/auth?", "to", "ken=", sec), [sec])

    # Core 4 & 5: --oauth2-bearer (space and =, curl and generic command)
    oauth2_flag = _join("--oa", "uth2-", "bea", "rer")
    _assert_sanitized_idempotent(_join("cu", "rl ", oauth2_flag, " ", sec, " https://example.com"), [sec])
    _assert_sanitized_idempotent(_join("cu", "rl ", oauth2_flag, "=", sec, " https://example.com"), [sec])
    _assert_sanitized_idempotent(_join("ap", "p ", oauth2_flag, " ", sec), [sec])
    _assert_sanitized_idempotent(_join("ap", "p ", oauth2_flag, "=", sec), [sec])

    # Extra 1: Two-word space-separated headers (API Key:, Access Token:, Session ID:)
    assert _assert_sanitized_idempotent(_join("AP", "I ", "Ke", "y: ", sec), [sec]) == "API Key: [REDACTED]"
    _assert_sanitized_idempotent(_join('{"AP', "I ", "Ke", 'y": "', sec, '"}'), [sec])
    _assert_sanitized_idempotent(_join("cu", "rl -H ", '"AP', "I ", "Ke", "y: ", sec, '" https://example.com'), [sec])
    assert _assert_sanitized_idempotent(_join("Acc", "ess ", "Tok", "en: ", sec), [sec]) == "Access Token: [REDACTED]"
    assert _assert_sanitized_idempotent(_join("Ses", "sion ", "I", "D: ", sec), [sec]) == "Session ID: [REDACTED]"

    # Extra 2-6: URI [REDACTED] smuggling (user_pw, at, at_slash, pct_at, pct_at_enc)
    _assert_sanitized_idempotent(_join("https://[RED", "ACTED]:", sec, "@example.com/a"), [sec])
    _assert_sanitized_idempotent(_join("[RED", "ACTED]:", sec, "@example.com"), [sec])
    _assert_sanitized_idempotent(_join("https://[RED", "ACTED]", sec, "@example.com/a"), [sec])
    _assert_sanitized_idempotent(_join("https://[RED", "ACTED]@", sec, "@example.com/a"), [sec])
    assert (
        _assert_sanitized_idempotent(_join("https://[RED", "ACTED]@/", sec, "@example.com/a"), [sec])
        == "https://[REDACTED]@example.com/a"
    )
    _assert_sanitized_idempotent(_join("https%3A%2F%2F[RED", "ACTED]%40%2F", sec, "%40example.com%2Fa"), [sec])
    _assert_sanitized_idempotent(_join("https://[RED", "ACTED]%40", sec, "@example.com/a"), [sec])
    _assert_sanitized_idempotent(_join("https%3A%2F%2F[RED", "ACTED]%40", sec, "%40example.com/a"), [sec])
    _assert_sanitized_idempotent(_join("https://%5BRED", "ACTED%5D", sec, "@example.com/a"), [sec])
    _assert_sanitized_idempotent(_join("https%3A%2F%2F%5BRED", "ACTED%5D%40", sec, "%40example.com/a"), [sec])
    _assert_sanitized_idempotent(
        _join("https%253A%252F%252F%255BRED", "ACTED%255D%2540", sec, "%2540example.com/a"), [sec]
    )
    _assert_sanitized_idempotent(_join("https://[[RED", "ACTED]]", sec, "@example.com/a"), [sec])

    # Extra 7-12: Space-after-[REDACTED] and // [REDACTED] smuggling
    assert _assert_sanitized_idempotent(_join("to", "ken=[RED", "ACTED] ", sec), [sec]) == "token=[REDACTED]"
    assert _assert_sanitized_idempotent(_join("Bea", "rer [RED", "ACTED] ", sec), [sec]) == "Bearer [REDACTED]"
    assert (
        _assert_sanitized_idempotent(_join("https://example.com/?to", "ken=[RED", "ACTED] ", sec, "&x=1"), [sec])
        == "https://example.com/?token=[REDACTED]&x=1"
    )
    _assert_sanitized_idempotent(
        _join("https%3A%2F%2Fexample.com%2F%3Fto", "ken%3D%5BRED", "ACTED%5D%20", sec, "%26x%3D1"),
        [sec],
    )
    assert (
        _assert_sanitized_idempotent(_join("https://[RED", "ACTED] ", sec, "@example.com/a"), [sec])
        == "https://[REDACTED]@example.com/a"
    )
    assert (
        _assert_sanitized_idempotent(_join("// [RED", "ACTED] ", sec, "@example.com/a"), [sec])
        == "//[REDACTED]@example.com/a"
    )
    assert (
        _assert_sanitized_idempotent(_join("https:// [RED", "ACTED] ", sec, "@example.com/a"), [sec])
        == "https://[REDACTED]@example.com/a"
    )
    assert (
        _assert_sanitized_idempotent(_join("//[RED", "ACTED] ", sec, "@example.com/a"), [sec])
        == "//[REDACTED]@example.com/a"
    )
    assert _assert_sanitized_idempotent(_join("to", "ken=// [RED", "ACTED] ", sec), [sec]) == "token=[REDACTED]"
    assert _assert_sanitized_idempotent(_join("to", "ken=//[RED", "ACTED] ", sec), [sec]) == "token=[REDACTED]"
    assert (
        _assert_sanitized_idempotent(_join("url=// [RED", "ACTED] ", sec, "@example.com/a"), [sec])
        == "url=//[REDACTED]@example.com/a"
    )
    assert (
        _assert_sanitized_idempotent(_join("url=//[RED", "ACTED] ", sec, "@example.com/a"), [sec])
        == "url=//[REDACTED]@example.com/a"
    )
    assert (
        _assert_sanitized_idempotent(_join("author", "ization=Bea", "rer ", sec), [sec]) == "authorization=[REDACTED]"
    )
    assert (
        _assert_sanitized_idempotent(_join("author", "ization=[RED", "ACTED] ", sec), [sec])
        == "authorization=[REDACTED]"
    )

    # Extra 13-16: slash_only_pw_colon, slash_only_pw_bare, at_slash_bare_uri, at_slash_bare_raw
    assert (
        _assert_sanitized_idempotent(_join("https://", sec, ":/@example.com/a"), [sec])
        == "https://[REDACTED]@example.com/a"
    )
    assert (
        _assert_sanitized_idempotent(_join("https:///", sec, "@example.com/a"), [sec])
        == "https:///[REDACTED]@example.com/a"
    )
    assert _assert_sanitized_idempotent(_join("ali", "ce:/", sec, "@example.com"), [sec]) == "[REDACTED]@example.com"
    assert _assert_sanitized_idempotent(_join(sec, ":/@example.com"), [sec]) == "[REDACTED]@example.com"
    _assert_sanitized_idempotent(_join("ali", "ce%3A%2F", sec, "%40example.com"), [sec])
    assert (
        _assert_sanitized_idempotent(_join("https://ali", "ce@/", sec, "@example.com/a"), [sec])
        == "https://[REDACTED]@example.com/a"
    )
    assert _assert_sanitized_idempotent(_join("ali", "ce@/", sec, "@example.com"), [sec]) == "[REDACTED]@example.com"
    assert (
        _assert_sanitized_idempotent(_join("[RED", "ACTED]@/", sec, "@example.com"), [sec]) == "[REDACTED]@example.com"
    )
    _assert_sanitized_idempotent(_join("ali", "ce%40%2F", sec, "%40example.com"), [sec])
    assert _assert_sanitized_idempotent(_join("u_r", "ev:", sec, "@/repo"), [sec]) == "[REDACTED]@/repo"

    # Neighbor regressions: %5F / %255F keys, github_pat_ without dot, xai-, Discord p1_19
    _assert_sanitized_idempotent(_join("https://example.com/?acc", "ess%5Fto", "ken=", sec), [sec])
    _assert_sanitized_idempotent(_join("https://example.com/?acc", "ess%255Fto", "ken=", sec), [sec])
    gh_pat = _join("github_", "pat_", "11ABC", "DEFG0123", "456789_", "abcdef", "ghijkl")
    xai_tok = _join("xa", "i-", "01234", "56789", "abcde", "fghij", "KLMN")
    disc_p19 = _join("N", "AbCdEf", "123456", "7890xy", ".", "AbCd12", ".", "aB12cD34" * 4)
    for tok in (gh_pat, xai_tok, disc_p19):
        _assert_sanitized_idempotent(_join("val=", tok), [tok])

    # Leading ANSI/OSC/C1/control sequences at index 0 must still be stripped
    assert _assert_sanitized_idempotent("\x1b]0;title\x07ok", ["\x1b", "title"]) == "ok"
    assert _assert_sanitized_idempotent("\x98payload\x9cok", ["\x98", "payload"]) == "ok"
    assert _assert_sanitized_idempotent("\x1b[31m", ["\x1b"]) == ""


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/path/to/resource",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "adb --user 0 shell id",
        "[REDACTED]",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "sorting by key=name value=1",
        "@scope/pkg@1.0.0",
        "token=[REDACTED] status=ok",
        "token=[REDACTED] for call",
    ],
)
def test_sanitizer_preserves_benign_strings(benign):
    assert mod.sanitize_output(benign) == benign


def _make_bomb(name: str) -> str:
    if name == "50k_basic":
        return _join("Bas", "ic ") + ("A" * 50000)
    if name == "100k_basic":
        return _join("Bas", "ic ") + ("A" * 100000)
    if name == "Basic*8k":
        return _join("Bas", "ic ") * 8000
    if name == "50k_json_esc":
        return _join('{"author', 'ization":"Bea', "rer ") + ('\\"' * 25000) + '"}'
    if name == "enc_https_bare_at_50k":
        return "https%3A%2F%2F" + ("a" * 50000) + "@example.com"
    if name == "enc_https_bare_at_100k":
        return "https%3A%2F%2F" + ("a" * 100000) + "@example.com"
    if name == "enc2_https_bare_at_50k":
        return "https%253A%252F%252F" + ("a" * 50000) + "%2540example.com"
    if name == "enc_https_bare_at_red_50k":
        return "https%3A%2F%2F[REDACTED]%40" * 1850
    if name == "https_ats_up_4k":
        return "https://" + ("u:p@" * 4000) + "example.com"
    if name == "https_ats_up_8k":
        return "https://" + ("u:p@" * 8000) + "example.com"
    if name == "http_ats_up_4k":
        return "http://" + ("u:p@" * 4000) + "example.com"
    if name == "http_ats_up_8k":
        return "http://" + ("u:p@" * 8000) + "example.com"
    if name == "https_ats_sp_4k":
        return "https://u:p@ " * 4000
    if name == "eq_dbl_open_50k":
        return "x=" + ("[" * 50000)
    if name == "colon_dbl_open_50k":
        return "x:" + ("[" * 50000)
    if name == "50k_query":
        return "a=1&" * 12500
    if name == "50k_eq":
        return "a=" * 25000
    if name == "50k_colon":
        return "a:" * 25000
    if name == "50k_cli_u":
        return "-u " * 16666
    if name == "50k_red_smug":
        return _join("to", "ken=[REDACTED] ") * 3000
    if name == "50k_ppk_rep":
        return _join("PuT", "TY-User-Key-", "File-2: ssh-rsa\n") * 1600
    if name == "50k_colon_dblslash":
        return "https://" + ("a://" * 2000) + ("b" * 40000) + " @"
    if name == "dbl_bracket_red":
        return _join("to", "ken=[[REDACTED]] ") * 2000
    if name == "nested_uri_bomb":
        return "https://u:p@h/" * 3000
    raise AssertionError("unknown bomb: %s" % name)


@pytest.mark.parametrize(
    "name",
    [
        "50k_basic",
        "100k_basic",
        "Basic*8k",
        "50k_json_esc",
        "enc_https_bare_at_50k",
        "enc_https_bare_at_100k",
        "enc2_https_bare_at_50k",
        "enc_https_bare_at_red_50k",
        "https_ats_up_4k",
        "https_ats_up_8k",
        "http_ats_up_4k",
        "http_ats_up_8k",
        "https_ats_sp_4k",
        "eq_dbl_open_50k",
        "colon_dbl_open_50k",
        "50k_query",
        "50k_eq",
        "50k_colon",
        "50k_cli_u",
        "50k_red_smug",
        "50k_ppk_rep",
        "50k_colon_dblslash",
        "dbl_bracket_red",
        "nested_uri_bomb",
    ],
)
def test_sanitizer_linear_time_and_idempotent_on_bombs(name):
    payload = _make_bomb(name)
    start = time.perf_counter()
    once = mod.sanitize_output(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.06, "%s took %.4fs (>= 0.06s)" % (name, elapsed)
    assert mod.sanitize_output(once) == once
    if "ats_up" in name or "nested_uri" in name or "bare_at" in name:
        assert "u:p@" not in once
