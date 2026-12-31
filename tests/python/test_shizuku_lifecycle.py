"""Tests for hardened shizuku_lifecycle helpers, validators, bounds, and O(N) sanitizer."""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
MOD_UTILS_DIR = REPO_ROOT / "ansible_collections" / "stayturgid" / "android_common" / "plugins" / "module_utils"

from ansible_collections.stayturgid.android_common.plugins.module_utils import shizuku_lifecycle as lc


def _join(*parts: str) -> str:
    return "".join(parts)


def _syn_secret(tag: str) -> str:
    return _join("SYNTH", "_", "SEC", "_", tag, "_", "9f8e7d6c5b4a")


def _pem_label(kind: str = "") -> str:
    core = _join("PRIVATE", " ", "KEY")
    return _join(kind, " ", core) if kind else core


def _fake_adb_runner(responses=None):
    calls = []

    def run(cmd, *args, **kwargs):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        calls.append((cmd, joined))
        for needle, result in responses or []:
            if needle in joined:
                if callable(result):
                    return result(cmd, joined)
                return result
        return (0, "", "")

    return run, calls


# --- Caller compatibility & normal Shizuku lifecycle behavior ---


def test_public_constants_and_auth_markers_preserved():
    assert lc.SHIZUKU_PKG == "moe.shizuku.privileged.api"
    assert lc.HEADLESS_STATUS == "moe.shizuku.privileged.api.HEADLESS_STATUS"
    assert lc.AUTH_UNANSWERED == "AUTH_UNANSWERED"
    assert "operator: tap Attempt now" in lc.SHIZUKU_START_WITHHELD_MSG
    assert lc.status_auth_unanswered('result=3, data="STOPPED AUTH_UNANSWERED"') is True
    assert lc.status_auth_unanswered("Broadcast completed: result=4") is False
    assert lc.status_auth_unanswered(None) is False
    assert lc.start_withheld("Broadcast completed: result=4") is True
    assert lc.start_withheld("Broadcast completed: result=40") is False
    assert lc.start_withheld('result=0, data="AUTH_UNANSWERED"') is True
    assert lc.start_withheld(None) is False


def test_shizuku_running_status_and_pgrep_fallback():
    run, calls = _fake_adb_runner([("HEADLESS_STATUS", (0, "Broadcast completed: result=1\r\n", ""))])
    assert lc.shizuku_running(run, "localhost:5555") is True
    assert len(calls) == 1
    assert "am broadcast -a moe.shizuku.privileged.api.HEADLESS_STATUS -p moe.shizuku.privileged.api" in calls[0][1]

    run_pgrep, calls_pgrep = _fake_adb_runner(
        [
            ("HEADLESS_STATUS", (0, "Broadcast completed: result=3\n", "")),
            ("pgrep", (0, "up\r\n", "")),
        ]
    )
    assert lc.shizuku_running(run_pgrep, "R5CT12345AB") is True
    assert len(calls_pgrep) == 2

    run_down, _ = _fake_adb_runner(
        [
            ("HEADLESS_STATUS", (1, "", "offline")),
            ("pgrep", (1, "", "")),
        ]
    )
    assert lc.shizuku_running(run_down, "emulator-5554") is False


def test_resolve_apk_validates_and_skips_malformed_lines():
    valid_apk = "/data/app/~~aaa==/moe.shizuku.privileged.api-bbb==/base.apk"
    run, calls = _fake_adb_runner(
        [
            (
                "pm path",
                (
                    0,
                    "\n".join(
                        [
                            "package:/data/app/bad;id/base.apk",
                            "package:/data/app/../escape/base.apk",
                            "package:" + valid_apk,
                        ]
                    ),
                    "",
                ),
            )
        ]
    )
    assert lc.resolve_apk(run, "dev", "moe.shizuku.privileged.api") == valid_apk
    assert "pm path moe.shizuku.privileged.api" in calls[0][1]

    run_fake, _ = _fake_adb_runner([("pm path", (0, "package:/data/app/.../base.apk\n", ""))])
    assert lc.resolve_apk(run_fake, "dev") == "/data/app/.../base.apk"

    run_bad, _ = _fake_adb_runner([("pm path", (0, "package:/data/app/$(id)/base.apk\n", ""))])
    assert lc.resolve_apk(run_bad, "dev") is None

    run_fail, _ = _fake_adb_runner([("pm path", (1, "", "not found"))])
    assert lc.resolve_apk(run_fail, "dev") is None


def test_start_native_quotes_apkdir_and_preserves_contract():
    apk = "/data/app/~~aaa==/moe.shizuku.privileged.api-bbb==/base.apk"
    run, calls = _fake_adb_runner()
    rc, _out, _err = lc.start_native(run, "dev", apk)
    assert rc == 0
    cmd = calls[-1][1]
    assert "d='/data/app/~~aaa==/moe.shizuku.privileged.api-bbb==';" in cmd
    assert "lib/arm64" not in cmd
    assert "start.sh" not in cmd
    assert "getprop ro.product.cpu.abi" in cmd
    assert "lib/*/libshizuku.so" in cmd
    assert 'LD_LIBRARY_PATH=$libdir "$libdir/libshizuku.so"' in cmd


def test_restart_shizuku_if_running_paths():
    apk = "/data/app/~~x/moe.shizuku.privileged.api/base.apk"

    run_down, calls_down = _fake_adb_runner([("HEADLESS_STATUS", (0, "result=3", "")), ("pgrep", (1, "", ""))])
    assert lc.restart_shizuku_if_running(run_down, "dev") == (False, True)
    assert not any("libshizuku" in c[1] for c in calls_down)

    run_no_apk, _ = _fake_adb_runner([("HEADLESS_STATUS", (0, "result=1", "")), ("pm path", (1, "", "missing"))])
    assert lc.restart_shizuku_if_running(run_no_apk, "dev") == (True, False)

    run_ok, calls_ok = _fake_adb_runner(
        [
            ("HEADLESS_STATUS", (0, 'Broadcast completed: result=1, data="RUNNING AUTH_UNANSWERED"', "")),
            ("pm path", (0, "package:" + apk + "\n", "")),
            ("libshizuku.so", (0, "", "")),
        ]
    )
    assert lc.restart_shizuku_if_running(run_ok, "dev") == (True, True)
    assert any("libshizuku.so" in c[1] for c in calls_ok)
    assert not any("force" in c[1] for c in calls_ok)

    run_fail, _ = _fake_adb_runner(
        [
            ("HEADLESS_STATUS", (0, "result=1", "")),
            ("pm path", (0, "package:" + apk + "\n", "")),
            ("libshizuku.so", (1, "", "boom")),
        ]
    )
    assert lc.restart_shizuku_if_running(run_fail, "dev") == (True, False)


def test_standalone_module_utils_import_without_collection_package(monkeypatch):
    monkeypatch.syspath_prepend(str(MOD_UTILS_DIR))
    sys.modules.pop("shizuku_lifecycle", None)
    mod = importlib.import_module("shizuku_lifecycle")
    try:
        assert mod.SHIZUKU_PKG == lc.SHIZUKU_PKG
        assert callable(mod.adb_shell)
        assert callable(mod.normalize_adb_output)
        assert mod.status_auth_unanswered("AUTH_UNANSWERED") is True
    finally:
        sys.modules.pop("shizuku_lifecycle", None)


# --- Option/shell injection & input/env/path validation ---


@pytest.mark.parametrize(
    "serial",
    [
        "dev",
        "localhost:5555",
        "192.0.2.13:5555",
        "[::1]:5555",
        "[fe80::1]:5555",
        "emulator-5554",
        "R5CT12345AB",
        "adb-R5CT12345AB-x1y2z3._adb-tls-connect._tcp",
        "t:5555",
    ],
)
def test_validate_adb_serial_accepts_valid(serial):
    assert lc.validate_adb_serial(serial) == serial


@pytest.mark.parametrize(
    "bad_serial",
    [
        "",
        "   ",
        None,
        123,
        "-s",
        "--help",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "dev\nid",
        "dev\r\nid",
        "dev\x00id",
        "dev\u202eid",
        "dev\u200bid",
        "dev\ud800id",
        "dev\u2028id",
        "dev\u2029id",
        "../dev",
        "dev:0",
        "dev:65536",
        "dev:abc",
        ":5555",
        "[not-ipv6]:5555",
        "a" * 256,
    ],
)
def test_validate_adb_serial_rejects_invalid(bad_serial):
    with pytest.raises(ValueError):
        lc.validate_adb_serial(bad_serial)


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "-moe.shizuku",
        "singleword",
        "com..example",
        ".com.example",
        "com.example.",
        "com.example;id",
        "com.example$(id)",
        "com.example\nfoo",
        "com.example\x00foo",
        "com.example\u202efoo",
        "a." + "b" * 255,
    ],
)
def test_validate_package_name_rejects_invalid(bad_pkg):
    with pytest.raises(ValueError):
        lc.validate_package_name(bad_pkg)


@pytest.mark.parametrize(
    "bad_apk",
    [
        "",
        "relative/base.apk",
        "/base.apk",
        "-/data/app/base.apk",
        "/data/app/../base.apk",
        "/data/app/./base.apk",
        "/data/app/x;id/base.apk",
        "/data/app/$(id)/base.apk",
        "/data/app/a'b/base.apk",
        '/data/app/a"b/base.apk',
        "/data/app/a b/base.apk",
        "/data/app/x/base.txt",
        "/data/app/x\x00/base.apk",
        "/data/app/x\n/base.apk",
        "/data/app/x\u200b/base.apk",
    ],
)
def test_validate_apk_path_rejects_invalid(bad_apk):
    with pytest.raises(ValueError):
        lc.validate_apk_path(bad_apk)


@pytest.mark.parametrize(
    "bad_exe",
    ["", "-sh", "rel/bin", "/a/../b", "/usr/bin/", "a;b", "a\x00b", "a\nb", "a\u202eb", ".", "..", " adb"],
)
def test_validate_executable_rejects_invalid(bad_exe):
    with pytest.raises(ValueError):
        lc.validate_executable(bad_exe)


def test_validate_executable_and_argv():
    assert lc.validate_executable("adb") == "adb"
    assert lc.validate_executable("/usr/bin/env") == "/usr/bin/env"
    assert lc.validate_command_argv(["adb", "devices"]) == ["adb", "devices"]
    assert lc.validate_command_argv(["adb", "-s", "dev"], allow_flags=True) == ["adb", "-s", "dev"]
    with pytest.raises(ValueError):
        lc.validate_command_argv("adb devices")
    with pytest.raises(ValueError):
        lc.validate_command_argv([])
    with pytest.raises(ValueError):
        lc.validate_command_argv(["adb", "-s", "dev"], allow_flags=False)
    with pytest.raises(ValueError):
        lc.validate_command_argv(["adb", "arg\x00x"])


@pytest.mark.parametrize("good_port", [1, 80, 5555, 65535, "8080"])
def test_validate_port_accepts_valid(good_port):
    assert 1 <= lc.validate_port(good_port) <= 65535


@pytest.mark.parametrize(
    "bad_port", [0, -1, 65536, True, False, "0", "65536", "+80", " 80", "\u0665\u0660", "80\n", "abc", None]
)
def test_validate_port_rejects_invalid(bad_port):
    with pytest.raises(ValueError):
        lc.validate_port(bad_port)


def test_validate_int_and_timeout():
    class _IntSub(int):
        pass

    class _FloatSub(float):
        pass

    assert lc.validate_int("42", min_value=0, max_value=100) == 42
    assert lc.validate_int(-5, min_value=-10, max_value=0) == -5
    for bad in (True, False, "\u0661", "1 ", "1.0", "1\x00"):
        with pytest.raises(ValueError):
            lc.validate_int(bad)
    assert lc.validate_timeout(None) == lc.DEFAULT_COMMAND_TIMEOUT
    assert lc.validate_timeout(5) == 5
    assert lc.validate_timeout(1.5) == 1.5
    for bad_t in (
        True,
        False,
        _IntSub(5),
        _FloatSub(1.5),
        0,
        -1,
        10**400,
        float("nan"),
        float("inf"),
        float("-inf"),
        lc.MAX_COMMAND_TIMEOUT + 1,
        "5",
    ):
        with pytest.raises(ValueError):
            lc.validate_timeout(bad_t)


def test_validate_home_dir(tmp_path, monkeypatch):
    class _StrSub(str):
        pass

    assert lc.validate_home_dir(str(tmp_path)) == str(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert lc.validate_home_dir() == str(tmp_path)
    for bad_home in (
        "",
        "relative/dir",
        "-/opt/bad",
        "/opt/../etc",
        "/opt/a\x00b",
        "/opt/a\nb",
        "/opt/a\u202eb",
        _StrSub(str(tmp_path)),
    ):
        with pytest.raises(ValueError):
            lc.validate_home_dir(bad_home)
    with pytest.raises(ValueError):
        lc._validate_env({"HOME": _StrSub(str(tmp_path))})
    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(ValueError):
        lc.validate_home_dir()


def test_lifecycle_functions_reject_bad_inputs_and_runner_contracts():
    run, _ = _fake_adb_runner()
    with pytest.raises(ValueError):
        lc.shizuku_running("not-callable", "dev")
    with pytest.raises(ValueError):
        lc.shizuku_running(run, "-evil")
    with pytest.raises(ValueError):
        lc.resolve_apk(run, "dev", "com.bad;id")
    with pytest.raises(ValueError):
        lc.start_native(run, "dev", "/data/app/$(id)/base.apk")
    with pytest.raises(ValueError):
        lc.restart_shizuku_if_running(run, "dev;id")

    with pytest.raises(ValueError):
        lc.shizuku_running(lambda _cmd: (0, "ok"), "dev")
    with pytest.raises(ValueError):
        lc.shizuku_running(lambda _cmd: (True, "", ""), "dev")


# --- Bounded subprocess & timeout handling ---


def test_run_bounded_command_normal_timeout_truncation_and_errors(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    rc, out, err = lc.run_bounded_command(
        [sys.executable, "-c", "print('hello')"],
        timeout=5,
        allow_flags=True,
    )
    assert rc == 0
    assert out.strip() == "hello"
    assert err == ""

    with pytest.raises(ValueError):
        lc.run_bounded_command([sys.executable, "-c", "print(1)"], allow_flags=False)
    with pytest.raises(ValueError):
        lc.run_bounded_command("echo nope")
    with pytest.raises(ValueError):
        lc.run_bounded_command([sys.executable, "-c", "pass"], env={"HOME": "relative/bad"}, allow_flags=True)

    rc_t, _out_t, err_t = lc.run_bounded_command(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=0.2,
        allow_flags=True,
    )
    assert rc_t == 124
    assert "timed out" in err_t

    rc_b, out_b, err_b = lc.run_bounded_command(
        [sys.executable, "-c", "import sys; sys.stdout.write('A'*10000); sys.stderr.write('B'*10000)"],
        timeout=5,
        max_output_bytes=256,
        allow_flags=True,
    )
    assert rc_b == 0
    assert "[output truncated]" in out_b
    assert "[output truncated]" in err_b
    assert len(out_b) < 300
    assert len(err_b) < 300

    rc_m, _out_m, err_m = lc.run_bounded_command(["definitely-nonexistent-shizuku-bin"], timeout=5)
    assert rc_m == 127
    assert "command failed to start" in err_m

    monkeypatch.setenv("HOME", "/opt/bad\nline")
    with pytest.raises(ValueError):
        lc.run_bounded_command([sys.executable, "-c", "pass"], allow_flags=True)


def test_run_adb_shell_bounds_output_and_handles_timeout_exception():
    def big_runner(_cmd):
        return (0, b"X" * 2048, b"E" * 2048)

    rc, out, err = lc._run_adb_shell(big_runner, "dev", "true", max_output_bytes=128)
    assert rc == 0
    assert len(out) == 128
    assert len(err) == 128

    def timeout_runner(_cmd):
        raise subprocess.TimeoutExpired(cmd=["adb"], timeout=1)

    rc_t, out_t, err_t = lc._run_adb_shell(timeout_runner, "dev", "true", timeout=1)
    assert rc_t == 124
    assert out_t == ""
    assert "timed out" in err_t


# --- Strict JSON parsing ---


def test_parse_json_strict_valid_and_rejections():
    parsed = lc.parse_json_strict('{"ok": true, "n": 42, "arr": [1, "a\\"b", null]}')
    assert parsed == {"ok": True, "n": 42, "arr": [1, 'a"b', None]}
    assert lc.parse_json_strict(b'{"k": "v"}') == {"k": "v"}
    assert lc.parse_json_strict('{"e": "\\uD83D\\uDE00"}') == {"e": "\U0001f600"}
    assert lc.parse_json_strict('{"lit": "\\\\uD800"}') == {"lit": "\\uD800"}

    for bad_json in (
        '{"a": 1, "a": 2}',
        '{"outer": {"x": 1, "x": 2}}',
        '{"v": NaN}',
        '{"v": Infinity}',
        '{"v": -Infinity}',
        '{"s": "bad\x01ctrl"}',
        '{"s": "unterminated}',
        '{"s": "trail\\"}',
        '{"s": "\\uD800"}',
        '{"s": "\\uDBFF"}',
        '{"s": "\\uDC00"}',
        '{"s": "\\uDFFF"}',
        '{"s": "\\uD800\\u0041"}',
        '{"s": "\\uD800\\uD800"}',
        '{"\\uD800": 1}',
        b'{"s": "\\uD800"}',
        '{"s": "\ud800"}',
        '{"a": 1} trailing',
        "[1, 2]]",
        "[" * 40 + "]" * 40,
        "[" * 10000 + "]" * 10000,
        '{"n": ' + "9" * 1025 + "}",
        b"\xff\xfe",
        123,
    ):
        with pytest.raises(ValueError):
            lc.parse_json_strict(bad_json)

    with pytest.raises(ValueError):
        lc.parse_json_strict(json.dumps({"a": "é" * 20}), max_bytes=30)
    with pytest.raises(ValueError):
        lc.parse_json_strict("[1, 2, 3, 4, 5]", max_nodes=4)


# --- Complete Day-1 diagnostic sanitizer ---


def test_sanitizer_core_vectors_46_plus():
    s = _syn_secret
    jwt_val = _join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "sigPart1234567890")
    aws_akia = _join("AK", "IA", "0123456789ABCDEF")
    aws_asia = _join("AS", "IA", "FEDCBA9876543210")
    gh_tok = _join("gh", "p_", "1234567890abcdefghij1234567890")
    gh_pat = _join("github", "_pat_", "1234567890_abcdefghij_1234567890")
    slack_tok = _join("xox", "b-", "1234567890-abcdef123456")
    slack_hook = _join("https://hooks.", "slack.com/services/", "T00/B00/XXXX")
    goog_key = _join("AI", "za", "0123456789abcdefghijklmnopqrstuvwxyz")
    sk_key = _join("sk-", "proj-", "0123456789abcdefghijklmnop")
    sk_live = _join("sk", "_live_", "0123456789abcdefghij1234")
    rk_live = _join("rk", "_live_", "0123456789abcdefghij1234")
    xai_tok = _join("xa", "i-", "0123456789abcdefghij1234")
    glpat_tok = _join("gl", "pat-", "0123456789abcdefghij1234")
    ya29_tok = _join("ya", "29.", "a0AfH6SMA0123456789abcdefghij")
    hf_tok = _join("hf", "_", "0123456789abcdefghij1234")
    npm_tok = _join("np", "m_", "0123456789abcdefghij1234")
    discord_tok = _join("MTI", "zNDU2Nzg5MDEyMzQ1Njc4OTAx", ".", "G1a2b3", ".", "0123456789abcdefghij12345678")
    discord_mfa = _join("mf", "a.", "0123456789abcdefghij1234567890")
    der_blob = _join("MI", "IE", "owIBAAKCAQEAv1234567890abcdef+/==")
    pem_hdr = _join("-----", "BEGIN ", _pem_label("RSA"), "-----")
    pem_ftr = _join("-----", "END ", _pem_label("RSA"), "-----")
    pem_body = _syn_secret("PEMBODY")

    vectors = [
        # ANSI & controls
        ("ansi_csi_split", _join("Bea\x1b[31mrer\x1b[0m ", s("V01")), s("V01")),
        ("ansi_osc", _join("\x1b]0;title\x07Authorization: Bearer ", s("V02")), s("V02")),
        ("ansi_dcs", _join("\x1bP1$r\x1b\\token=", s("V03")), s("V03")),
        ("ansi_c1", _join("\x9b31mAuthorization: Basic ", s("V04")), s("V04")),
        ("ctrl_zwsp", _join("tok\u200ben=", s("V05")), s("V05")),
        ("ctrl_bidi", _join("Authorization: \u202eBearer ", s("V06")), s("V06")),
        ("ctrl_nul", _join("Bea\x00rer ", s("V07")), s("V07")),
        ("ctrl_ls", _join("line1\u2028Authorization: Bearer ", s("V08")), s("V08")),
        ("ctrl_nel", _join("line1\x85Bearer ", s("V08B")), s("V08B")),
        # Auth schemes & headers
        ("bearer_hdr", _join("Authorization: Bearer ", s("V09")), s("V09")),
        ("basic_hdr", _join("Authorization: Basic ", s("V10")), s("V10")),
        ("digest_hdr", _join('Authorization: Digest username="u", response="', s("V11"), '"'), s("V11")),
        ("hawk_hdr", _join('Authorization: Hawk id="1", mac="', s("V12"), '"'), s("V12")),
        ("custom_hdr", _join("Authorization: CustomScheme ", s("V13")), s("V13")),
        ("proxy_auth", _join("Proxy-Authorization: Bearer ", s("V14")), s("V14")),
        ("proxy_auth_hawk", _join('Proxy-Authorization: Hawk id="1", mac="', s("V14B"), '"'), s("V14B")),
        ("oauth_standalone", _join('OAuth oauth_signature="', s("V15"), '"'), s("V15")),
        ("dpop_standalone", _join("DPoP ", s("V16")), s("V16")),
        ("aws4_hdr", _join("Authorization: AWS4-HMAC-SHA256 Credential=a/b, Signature=", s("V17")), s("V17")),
        ("aws4_standalone", _join("AWS4-HMAC-SHA256 Credential=a/b, Signature=", s("V17B")), s("V17B")),
        ("cookie_hdr", _join("Cookie: a=1; sessionid=", s("V18")), s("V18")),
        ("set_cookie_hdr", _join("Set-Cookie: sid=", s("V19"), "; HttpOnly"), s("V19")),
        ("x_api_key_hdr", _join("X-API-Key: ", s("V20")), s("V20")),
        ("x_amz_sec_tok", _join("X-Amz-Security-Token: ", s("V21")), s("V21")),
        ("custom_single_word_auth", _join("Authorization: ", s("V22")), s("V22")),
        ("bearer_nl_folded", _join("Authorization: Bearer\n  ", s("V22B")), s("V22B")),
        ("bearer_nl_folded_hdr", _join("Authorization:\n  Bearer ", s("V22C")), s("V22C")),
        ("bearer_nl_folded_bare", _join("Bearer\n  ", s("V22D")), s("V22D")),
        ("bearer_nl_folded_crlf", _join("Authorization: Bearer\r\n\t", s("V22E"), "\r\nX-Ok: 1"), s("V22E")),
        # auth_quoted
        ("auth_quoted_outer", _join('Authorization: "Bearer ', s("V23"), '"'), s("V23")),
        ("auth_quoted_inner", _join('Authorization: Bearer "', s("V24"), '"'), s("V24")),
        ("auth_quoted_single", _join("Authorization: 'Basic ", s("V25"), "'"), s("V25")),
        ("auth_quoted_json", _join('{"Authorization": "Bearer ', s("V26"), '", "ok": 1}'), s("V26")),
        ("auth_quoted_escaped", _join('{"Authorization": "Bearer a\\"', s("V27"), '", "ok": 1}'), s("V27")),
        # auth_json_esc (with \")
        ("auth_json_esc_bearer", _join(r"{\"Authorization\":\"Bearer ", s("V28"), r"\",\"ok\":\"1\"}"), s("V28")),
        (
            "auth_json_esc_inner_quote",
            _join(r"{\"Authorization\":\"Bearer p\\\"", s("V29"), r"\",\"next\":\"ok\"}"),
            s("V29"),
        ),
        ("auth_json_esc_custom", _join(r"{\"Authorization\":\"", s("V30"), r"\",\"x\":\"y\"}"), s("V30")),
        ("kv_json_esc", _join(r"{\"api_key\":\"p\\\"", s("V31"), r"\",\"ok\":\"1\"}"), s("V31")),
        # URL userinfo, slash passwords, encoded URIs & at_slash_bare
        ("url_userinfo", _join("https://user:", s("V32"), "@example.com/path"), s("V32")),
        ("url_multi_at", _join("https://a@", s("V33"), "@evil.com/path"), s("V33")),
        ("url_pct40", _join("https://user:", s("V34"), "%40evil.com/path"), s("V34")),
        ("url_backslash_at", _join("https://user:", s("V35"), "\\@evil.com/path"), s("V35")),
        ("url_json_esc", _join(r"https:\/\/user:", s("V36"), "@evil.com/path"), s("V36")),
        ("slash_only_pw", _join("https://", s("V36A"), ":/@example.com/path"), s("V36A")),
        ("slash_only_pw_trailing", _join("https://user:", s("V36B"), "/@example.com/path"), s("V36B")),
        ("empty_user_slash_pw", _join("https://:/", s("V36C"), "@example.com/path"), s("V36C")),
        ("empty_user_slash_pw_dbl", _join("https://://", s("V36D"), "@example.com/path"), s("V36D")),
        ("slash_in_pw", _join("https://user:ab/", s("V36E"), "@example.com/path"), s("V36E")),
        ("slash_in_pw_json", _join(r"https:\/\/user:ab\/", s("V36F"), r"@example.com\/path"), s("V36F")),
        ("slash_in_pw_proto", _join("//user:ab/", s("V36G"), "@example.com/path"), s("V36G")),
        ("enc_uri_pct1", _join("https%3A%2F%2Fuser%3A", s("V36H"), "%40example.com%2Fp"), s("V36H")),
        ("enc_uri_pct1_slash", _join("https%3a%2f%2fuser%3aab%2f", s("V36I"), "%40example.com%2fp"), s("V36I")),
        ("enc_uri_pct2", _join("https%253A%252F%252Fuser%253A", s("V36J"), "%2540example.com%252Fp"), s("V36J")),
        ("enc_uri_pct2_slash", _join("https%253a%252f%252fuser%253aab%252f", s("V36K"), "%2540example.com"), s("V36K")),
        ("at_slash_bare_scheme", _join("https://", s("V37"), "@/path"), s("V37")),
        ("at_slash_bare_proto", _join("//", s("V38"), "@/path"), s("V38")),
        ("at_slash_bare_plain", _join(s("V39"), "@/path"), s("V39")),
        ("bare_colon_at", _join("admin:", s("V40"), "@10.0.0.1:5432/db"), s("V40")),
        # eq_dbl_slash_*
        ("eq_dbl_slash_auth", _join("next=//user:", s("V41"), "@evil.com/cb"), s("V41")),
        ("eq_dbl_slash_query", _join("redirect=//evil.com/?token=", s("V42")), s("V42")),
        ("eq_dbl_slash_tok", _join("token=//", s("V43")), s("V43")),
        ("eq_dbl_slash_apikey", _join("api_key=//seg/", s("V44")), s("V44")),
        # q_pct5f / q_pct255f / q_code / q_next_pct* / bare_q_enc_1 / matrix_jsess / bare_pct23
        ("q_pct5f", _join("https://example.com/?api%5fkey=", s("V45")), s("V45")),
        ("q_pct255f", _join("https://example.com/?access%255ftoken=", s("V46")), s("V46")),
        ("q_code", _join("https://example.com/cb?code=", s("V46A"), "&state=1"), s("V46A")),
        ("q_next_pct1", _join("https://example.com/?next=https%3A%2F%2Fa.example%2F%3Fcode%3D", s("V46B")), s("V46B")),
        ("q_next_pct1_eq_tok", _join("https://example.com/?next=token%3D", s("V46C")), s("V46C")),
        (
            "q_next_pct2",
            _join("https://example.com/?next=https%253A%252F%252Fa.example%252F%253Fcode%253D", s("V46D")),
            s("V46D"),
        ),
        ("q_next_pct2_eq_tok", _join("https://example.com/?next=token%253D", s("V46E")), s("V46E")),
        ("bare_q_enc_1_p2f", _join("err%2Ftoken%3D", s("V46F")), s("V46F")),
        ("bare_q_enc_1_p3d", _join("err%3Dtoken%3D", s("V46G")), s("V46G")),
        ("bare_q_enc_1_p20", _join("err%20token%3D", s("V46H")), s("V46H")),
        ("bare_q_enc_1_p3a", _join("err%3Atoken%3D", s("V46I")), s("V46I")),
        ("bare_q_enc_2_p2f", _join("err%252Ftoken%253D", s("V46J")), s("V46J")),
        ("matrix_jsess", _join("https://example.com/app;jsessionid=", s("V47"), "?v=1"), s("V47")),
        ("matrix_jsess_upper", _join("/api;JSESSIONID=", s("V48"), ";foo=bar"), s("V48")),
        ("bare_pct23", _join("https://example.com/p%23token=", s("V49")), s("V49")),
        ("bare_pct2523", _join("https://example.com/p%2523access%255ftoken%253d", s("V50")), s("V50")),
        ("consec_pct_delims", _join("foo%23%26token=", s("V51")), s("V51")),
        ("query_key_param", _join("https://example.com/api?key=", s("V52"), "&v=1"), s("V52")),
        # red_smug_* & cli_token_flag
        ("red_smug_auth_quote", _join('Authorization: Bearer [REDACTED] "', s("V53"), '"'), s("V53")),
        ("red_smug_bare_auth", _join("Bearer [REDACTED] ", s("V53B")), s("V53B")),
        ("red_smug_bare_auth_dbl", _join("Bearer [[REDACTED]] ", s("V53C")), s("V53C")),
        ("red_smug_bare_auth_quote", _join('Bearer "[REDACTED]" "', s("V53D"), '"'), s("V53D")),
        ("red_smug_bare_auth_hawk", _join("Hawk [REDACTED] ", s("V53E")), s("V53E")),
        ("red_smug_bare_auth_kv", _join("authorization=[REDACTED] ", s("V53F")), s("V53F")),
        ("red_smug_outer_quote", _join('Authorization: "[REDACTED]" "', s("V54"), '"'), s("V54")),
        ("red_smug_inner_quote", _join('Authorization: Bearer "[REDACTED]" ', s("V55")), s("V55")),
        ("red_smug_dbl_brack_auth", _join("Authorization: Bearer [[REDACTED]] ", s("V56")), s("V56")),
        ("red_smug_dbl_brack_kv", _join("token=[[REDACTED]]", s("V57")), s("V57")),
        ("red_smug_kv_adj", _join("token=[REDACTED]", s("V58")), s("V58")),
        ("red_smug_kv_quote", _join('token="[REDACTED]"', s("V59")), s("V59")),
        ("red_smug_kv_extra_brack", _join("token=[REDACTED]]", s("V60")), s("V60")),
        ("red_smug_kv_two_brack", _join("token=[REDACTED][", s("V61"), "]"), s("V61")),
        ("cli_token_flag", _join("cmd --token ", s("V62")), s("V62")),
        ("cli_token_flag_q", _join('cmd --token "', s("V63"), '"'), s("V63")),
        ("cli_token_flag_eq", _join("cmd --token=", s("V64")), s("V64")),
        ("cli_api_key_flag", _join("cmd --api-key ", s("V65")), s("V65")),
        ("cli_api_key_eq", _join("cmd --api-key=", s("V66")), s("V66")),
        ("cli_pass_eq", _join("cmd --pass=", s("V67")), s("V67")),
        ("cli_oauth2_bearer", _join("curl --oauth2-bearer ", s("V68"), " https://api.example.com"), s("V68")),
        # PEM & standalone tokens
        ("pem_complete", _join(pem_hdr, "\n", pem_body, "\n", pem_ftr), pem_body),
        ("pem_truncated", _join(pem_hdr, "\n", pem_body), pem_body),
        ("pem_json_esc", _join(r"{\"k\":\"", pem_hdr, r"\\n", pem_body, r"\",\"ok\":\"1\"}"), pem_body),
        ("jwt", _join("err ", jwt_val), jwt_val),
        ("aws_akia", _join("id=", aws_akia), aws_akia),
        ("aws_asia", _join("id=", aws_asia), aws_asia),
        ("gh_classic", _join("err ", gh_tok), gh_tok),
        ("gh_fine", _join("err ", gh_pat), gh_pat),
        ("slack_tok", _join("err ", slack_tok), slack_tok),
        ("slack_hook", _join("post ", slack_hook), slack_hook),
        ("goog_key", _join("k ", goog_key), goog_key),
        ("sk_key", _join("k ", sk_key), sk_key),
        ("st_sk_live", _join("k ", sk_live), sk_live),
        ("st_rk_live", _join("k ", rk_live), rk_live),
        ("pfx_xai", _join("k ", xai_tok), xai_tok),
        ("pfx_glpat", _join("k ", glpat_tok), glpat_tok),
        ("pfx_ya29", _join("k ", ya29_tok), ya29_tok),
        ("pfx_hf", _join("k ", hf_tok), hf_tok),
        ("pfx_npm", _join("k ", npm_tok), npm_tok),
        ("pfx_discord", _join("k ", discord_tok), discord_tok),
        ("pfx_discord_mfa", _join("k ", discord_mfa), discord_mfa),
        ("der_blob", _join("raw ", der_blob), der_blob),
    ]

    for name, raw, leaked in vectors:
        cleaned = lc.sanitize_diagnostic(raw)
        assert leaked not in cleaned, f"{name} leaked secret: {cleaned!r}"
        assert "[REDACTED" in cleaned, f"{name} did not emit redaction marker: {cleaned!r}"
        assert lc.sanitize_diagnostic(cleaned) == cleaned, f"{name} is not idempotent: {cleaned!r}"


def test_sanitizer_idempotency_redacted_markers_and_preservation():
    for sample in (
        "Proxy-Authorization: Bearer [REDACTED]",
        "Proxy-Authorization: Hawk [REDACTED]",
        "authorization=Bearer [REDACTED]",
        "Hawk [REDACTED]",
        "AWS4-HMAC-SHA256 [REDACTED]",
        "Authorization: Bearer [REDACTED]",
        "token=[REDACTED]",
        "https://[REDACTED]@api.example.com/v1",
    ):
        once = lc.sanitize_diagnostic(sample)
        assert once == sample, f"unexpected change for {sample!r}: {once!r}"
        assert lc.sanitize_diagnostic(once) == once

    json_line = _join(r"{\"Authorization\":\"Bearer ", _syn_secret("J1"), r"\",\"next\":\"ok\"}")
    out_json = lc.sanitize_diagnostic(json_line)
    assert r"\"next\":\"ok\"" in out_json

    quoted_json = _join('{"Authorization": "Bearer ', _syn_secret("J2"), '", "ok": 1}')
    out_quoted = lc.sanitize_diagnostic(quoted_json)
    assert '"ok": 1' in out_quoted
    assert "Bearer [REDACTED]" in out_quoted

    q_code_out = lc.sanitize_diagnostic(_join("https://example.com/cb?code=", _syn_secret("C1"), "&state=1"))
    assert q_code_out == "https://example.com/cb?code=[REDACTED]&state=1"
    pct_tail = lc.sanitize_diagnostic(
        _join("https://example.com/?next=https%3A%2F%2Fa.example%2F%3Ftoken%3D", _syn_secret("T1"), "%26x%3D1")
    )
    assert "%26x%3D1" in pct_tail

    assert lc.sanitize_diagnostic("Broadcast completed: result=1") == "Broadcast completed: result=1"
    assert lc.sanitize_diagnostic("contact alice@example.com") == "contact alice@example.com"
    assert lc.sanitize_diagnostic("mailto:alice@example.com") == "mailto:alice@example.com"
    assert lc.sanitize_diagnostic("git@github.com:org/repo.git") == "git@github.com:org/repo.git"
    assert (
        lc.sanitize_diagnostic("https://api.example.com/v1/items?page=2&limit=50")
        == "https://api.example.com/v1/items?page=2&limit=50"
    )
    assert lc.sanitize_diagnostic('{"code": 200, "msg": "ok"}') == '{"code": 200, "msg": "ok"}'
    assert (
        lc.sanitize_diagnostic("am broadcast -a foo -p moe.shizuku.privileged.api")
        == "am broadcast -a foo -p moe.shizuku.privileged.api"
    )
    assert lc.sanitize_diagnostic(None) == ""
    assert lc.sanitize_diagnostic(b"token=" + _syn_secret("B1").encode()) == "token=[REDACTED]"
    assert lc.sanitize_diagnostic("hello " * 100, max_len=20).endswith("...[truncated]")


def test_sanitizer_redos_50k_under_100ms():
    pem_hdr = _join("-----", "BEGIN ", _pem_label(), "-----")
    adversarial = {
        "token_eq_x5000": "token=" * 5000,
        "token_eq_x8500": "token=" * 8500,
        "token_amp_50k": "token=a&" * 6250,
        "50k_pem_hdr_open": _join("-----", "BEGIN ") + "A" * 50000,
        "50k_pem_hdr_repeat": _join("-----", "BEGIN ") * 5000,
        "50k_pem_unterminated": pem_hdr + "A" * 50000,
        "50k_pem_unmatched_end": pem_hdr + _join("-----", "END ") * 5000,
        "50k_query_pairs": "https://example.com/?" + "a=1&" * 12500,
        "50k_query_empty": "?" + "x=" * 25000,
        "50k_auth_nl_tail": "Authorization: " + "\n" * 50000,
        "50k_auth_nl_repeat": "Authorization:\n" * 5000,
        "50k_auth_nl_fold": "Authorization: " + "\n  " * 16600,
        "https_ats_raw": "https://" + "@" * 50000,
        "https_ats_alt": "https://" + "a@" * 25000,
        "https_slash_colon": "https://a:b/" * 4166,
        "enc_https_bare_at": "https%3a%2f%2f" * 3571 + "%40",
        "enc_https_bare_at2": "https%3a%2f%2f%40" * 2941,
        "enc_https_pct2": "https%253a%252f%252f%2540" * 2083,
        "50k_bare_ats": "a@" * 25000,
        "50k_bare_at_slash": "a" + "@" * 50000 + "/",
        "50k_ansi_csi": "\x1b[" * 25000,
        "50k_ansi_osc": "\x1b]" + "a" * 50000,
        "50k_quotes": 'Authorization: "' + "a" * 50000,
        "50k_json_esc": _join(r"\"token\":\"") + "\\\\" * 25000,
        "50k_cli_flags": "--token " * 6250,
    }
    for name, payload in adversarial.items():
        t0 = time.perf_counter()
        _ = lc.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s (limit 0.1s)"
