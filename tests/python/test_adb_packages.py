"""Unit tests for hardened stayturgid.android_common adb_packages module_utils."""

import importlib.util
import math
import os
import signal
import sys
import time
from pathlib import Path

import pytest
from conftest import REPO

MODULE_PATH = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/module_utils/adb_packages.py"
SPEC = importlib.util.spec_from_file_location("adb_packages_under_test", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


TAG = _join("[", "REDAC", "TED", "]")
SCHEME = _join("ht", "tps", "://")
SCHEME_L = _join("ht", "tps")


def _assert_idem(raw: str) -> str:
    once = mod.sanitize_diagnostic(raw, max_chars=None)
    twice = mod.sanitize_diagnostic(once, max_chars=None)
    assert twice == once, f"not idempotent:\n  once={once!r}\n  twice={twice!r}"
    return once


def test_public_package_listing_and_helpers_preserve_contract():
    calls = []

    def fake_run(cmd):
        calls.append(list(cmd))
        joined = " ".join(cmd)
        if "pm list packages" in joined:
            out = (
                "package:com.machiav3lli.fdroid\r\n"
                "package:com.looker.droidify\r\n"
                "package:android\r\n"
                "package:com.evil;id\r\n"
                "package:com.bad\x1b[31m\r\n"
                "package:\r\n"
                "noise line\r\n"
            )
            return 0, out, ""
        return 0, "", ""

    pkgs = mod.list_packages(fake_run, "192.0.2.9:5555", connect=True)
    assert pkgs == ["com.machiav3lli.fdroid", "com.looker.droidify", "android"]
    assert any("connect" in c and "192.0.2.9:5555" in c for c in calls)

    calls.clear()
    matched = mod.packages_matching(fake_run, "SERIAL123", pattern=r"fdroid|droidify", connect=False)
    assert matched == ["com.machiav3lli.fdroid", "com.looker.droidify"]
    assert all("connect" not in c for c in calls)

    assert mod.packages_matching(fake_run, "SERIAL123", pattern=None, connect=False) == pkgs
    assert mod.packages_matching(fake_run, "SERIAL123", pattern="", connect=False) == pkgs
    assert mod.package_installed_on_device(fake_run, "SERIAL123", "com.looker.droidify", connect=False) is True
    assert mod.package_installed_on_device(fake_run, "SERIAL123", "org.fdroid.fdroid", connect=False) is False
    assert mod.preferred_fdroid_component(fake_run, "SERIAL123", connect=False) == "com.machiav3lli.fdroid/.NeoActivity"
    assert mod.fdroid_components_for_device(fake_run, "SERIAL123", connect=False) == [
        "com.machiav3lli.fdroid/.NeoActivity",
        "com.looker.droidify/.MainActivity",
    ]


def test_list_packages_nonzero_rc_and_default_fdroid_component():
    def fail_run(_cmd):
        return 1, "package:com.looker.droidify\n", "offline"

    assert mod.list_packages(fail_run, "SERIAL123", connect=False) == []
    assert mod.preferred_fdroid_component(fail_run, "SERIAL123", connect=False) == mod.FDROID_CLIENTS[0][1]
    assert mod.fdroid_components_for_device(fail_run, "SERIAL123", connect=False) == []


def test_module_reexports_adb_shell_helpers():
    assert callable(mod.adb_connect)
    assert callable(mod.adb_shell)
    assert mod.normalize_adb_output("a\r\nb\r\n") == "a\nb"


@pytest.mark.parametrize(
    "valid_dev",
    [
        "dev",
        "SERIAL123",
        "emulator-5554",
        "192.0.2.9:5555",
        "[::1]:5555",
        "[fe80::1]:39081",
        "phone.local:5555",
        "adb-EXAMPLE-Av5cQl _adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(valid_dev):
    assert mod._validate_device(valid_dev) == valid_dev


@pytest.mark.parametrize(
    "bad_dev",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "-s",
        "--help",
        "dev;id",
        "dev|cat",
        "dev$(id)",
        "dev`id`",
        "dev\x00x",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31m",
        "dev\u202eabc",
        "dev\u2066abc",
        "dev\u200fabc",
        "dev\ufeffabc",
        "dev\u00adabc",
        "dev\ud800abc",
        "dev\udfffabc",
        "a..b",
        "[::1]",
        "[::1]:0",
        "[::1]:65536",
        "foo[bar",
        "a" * 257,
        123,
        None,
    ],
)
def test_validate_device_rejects_unsafe_targets(bad_dev):
    with pytest.raises(ValueError):
        mod._validate_device(bad_dev)


@pytest.mark.parametrize(
    "valid_pkg",
    ["android", "com.example.app", "org.fdroid.fdroid", "com.machiav3lli.fdroid", "a.b_1.C2"],
)
def test_validate_package_accepts_valid_names(valid_pkg):
    assert mod._validate_package(valid_pkg) == valid_pkg


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "-pkg",
        "com..example",
        "com.example;id",
        "com.example\x00",
        "com.example\u202e",
        "com.example\ud800",
        "com.example app",
        "1com.bad",
        "com.bad-dash",
        "a" * 257,
        None,
    ],
)
def test_validate_package_rejects_invalid_names(bad_pkg):
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


def test_validate_path_int_timeout_and_command_args():
    assert mod._validate_path("/data/local/tmp/app.apk") == "/data/local/tmp/app.apk"
    for bad_path in ("", "-x", "../etc", "a/../b", "a\\b", "a\x00b", "a\u202eb", "a\ud800b", "a" * 4097):
        with pytest.raises(ValueError):
            mod._validate_path(bad_path)

    assert mod._validate_non_bool_int(5, min_value=1, max_value=10) == 5
    for bad_int in (True, False, 1.5, "5", 0, 11):
        with pytest.raises(ValueError):
            mod._validate_non_bool_int(bad_int, min_value=1, max_value=10)

    assert mod._validate_timeout(30) == 30.0
    assert mod._validate_timeout(0.25) == 0.25
    for bad_to in (True, False, 0, -1, math.nan, math.inf, -math.inf, 3601.0, "30"):
        with pytest.raises(ValueError):
            mod._validate_timeout(bad_to)

    assert mod._validate_command_args(["adb", "-s", "dev", "shell", "echo ok"]) == [
        "adb",
        "-s",
        "dev",
        "shell",
        "echo ok",
    ]
    for bad_cmd in (
        "adb devices",
        [],
        ["-flag"],
        ["adb", 123],
        ["adb", "a\x00b"],
        ["adb", "a\u202eb"],
        ["adb", "a\ud800b"],
        ["adb"] * 65,
        ["adb", "a" * 4097],
    ):
        with pytest.raises(ValueError):
            mod._validate_command_args(bad_cmd)


def test_validate_pattern_rejects_unsafe_and_redos():
    assert mod._validate_pattern(None) is None
    assert mod._validate_pattern("") is None
    rx = mod._validate_pattern(r"^com\.example\..+")
    assert rx is not None and rx.search("com.example.foo")

    for bad_pat in (123, "a\x00b", "a\u202eb", "a\ud800b", "(unclosed", "(a+)+$", "(.+)*", "(a{1,3})+", "a" * 513):
        with pytest.raises(ValueError):
            mod._validate_pattern(bad_pat)


def test_guarded_run_command_and_truncation_helpers():
    not_callable = "not-callable"
    with pytest.raises(ValueError):
        mod._guarded_run_command(not_callable)

    bad_ret = mod._guarded_run_command(lambda _cmd: "oops")
    with pytest.raises(RuntimeError):
        bad_ret(["adb", "devices"])

    bool_rc = mod._guarded_run_command(lambda _cmd: (True, "", ""))
    with pytest.raises(ValueError):
        bool_rc(["adb", "devices"])

    raw_bytes = b"package:com.example.app\n" + b"\xff\xfe"
    tok_val = _join("gh", "p_", "A" * 20)
    wrapped = mod._guarded_run_command(lambda _cmd: (0, raw_bytes, ("err " + tok_val).encode("utf-8")))
    rc, out, err = wrapped(["adb", "devices"])
    assert rc == 0
    assert "package:com.example.app" in out
    assert "\ufffd" in out
    assert tok_val not in err
    assert TAG in err

    # Non-splitting UTF-8 byte truncation never yields a broken tail sequence.
    utf8_sample = ("a" * 10 + "\u00e9" * 5).encode("utf-8")
    trunc_s, was_cut = mod._truncate_utf8_bytes(utf8_sample, 11)
    assert was_cut is True
    assert trunc_s == "a" * 10
    assert "\ufffd" not in trunc_s

    # Non-splitting text truncation avoids cutting inside redaction tag or combining mark.
    combined = "e\u0301" * 10
    assert not mod._truncate_text(combined, 3).endswith("e")
    tagged = "prefix " + TAG + " suffix"
    cut_tag = mod._truncate_text(tagged, len("prefix ") + 4)
    assert cut_tag == "prefix "

    # Bounded diagnostic truncation remains idempotent.
    long_msg = "x" * 200 + " " + tok_val
    d1 = mod.sanitize_diagnostic(long_msg, max_chars=80)
    d2 = mod.sanitize_diagnostic(d1, max_chars=80)
    assert len(d1) <= 80
    assert d1 == d2


def test_run_subprocess_new_session_killpg_reap_and_bounds(tmp_path):
    # Verify start_new_session=True gives the child its own session ID.
    rc, out, err = mod._run_subprocess(
        [sys.executable, "-c", "import os; print(os.getsid(0) == os.getpid())"],
        timeout=5.0,
    )
    assert rc == 0
    assert out.strip() == "True"
    assert err == ""

    # Verify bounded output drops partial trailing line without deadlocking.
    rc, out, _err = mod._run_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.write('package:com.a.one\\n' * 500)"],
        timeout=5.0,
        max_output_bytes=200,
    )
    assert rc == 0
    assert out
    assert all(line == "package:com.a.one" for line in out.splitlines())

    # Verify invalid UTF-8 bytes decode with errors='replace' and stderr is sanitized.
    secret = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    rc, out, err = mod._run_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.write(" + repr(secret) + ")",
        ],
        timeout=5.0,
    )
    assert rc == 0
    assert "\ufffd" in out
    assert secret not in err
    assert TAG in err

    # Verify timeout kills both parent and SIGTERM-ignoring grandchild in the process group.
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "open(" + repr(str(pid_file)) + ", 'w').write(str(os.getpid())); time.sleep(30)"
    )
    script = (
        "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', "
        + repr(child_code)
        + "]); time.sleep(30)"
    )
    t0 = time.monotonic()
    rc, _out, err = mod._run_subprocess([sys.executable, "-c", script], timeout=0.6)
    elapsed = time.monotonic() - t0
    assert rc == 124
    assert "timed out" in err
    assert elapsed < 5.0
    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text().strip())
    dead = False
    for _ in range(25):
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            dead = True
            break
        time.sleep(0.05)
    if not dead:
        try:
            os.kill(grandchild_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    assert dead, f"grandchild {grandchild_pid} survived killpg reap"


def test_sanitize_ansi_controls_bidi_and_surrogates():
    raw = (
        "\x1b[31mred\x1b[0m "
        "\x1b]0;title\x07"
        "\x1b]8;;https://example.com\x1b\\"
        "\u202ebidi\u2066iso\u200fzw\ufeff\u00ad "
        "\x00\x07\x08\x7f\x85 "
        "sur\ud800rog\udfff"
    )
    clean = _assert_idem(raw)
    assert "\x1b" not in clean
    assert "\u202e" not in clean
    assert "\u2066" not in clean
    assert "\u200f" not in clean
    assert "\ufeff" not in clean
    assert "\u00ad" not in clean
    assert "\x00" not in clean
    assert "\ud800" not in clean
    assert "\udfff" not in clean
    assert "red" in clean
    assert "bidi" in clean


def test_sanitize_pem_ppk_and_der_pkcs8():
    pem_hdr = _join("-" * 5, "BEG", "IN ", "RSA ", "PRI", "VATE ", "KEY", "-" * 5)
    pem_ftr = _join("-" * 5, "EN", "D ", "RSA ", "PRI", "VATE ", "KEY", "-" * 5)
    pem = _join(pem_hdr, "\n", "AAAA" * 10, "\n", pem_ftr, " tail")
    out = _assert_idem(pem)
    assert pem_hdr not in out
    assert "AAAA" not in out
    assert "tail" in out

    pem_unclosed = _join(pem_hdr, "\n", "BBBB" * 10)
    out = _assert_idem(pem_unclosed)
    assert pem_hdr not in out
    assert "BBBB" not in out

    ppk_hdr = _join("PuT", "TY-User-Key", "-File-3: ssh-rsa")
    ppk_enc = _join("Encry", "ption: none")
    ppk_pub = _join("Public", "-Lines: 1")
    ppk_priv = _join("Private", "-Lines: 1")
    ppk_kd = _join("Key-", "Derivation: Argon2id")
    ppk_arg = _join("Argon", "2-Memory: 8192")
    ppk_mac = _join("Private", "-MAC: deadbeef0123")
    ppk_cr = "\r".join(
        [ppk_hdr, ppk_enc, ppk_kd, ppk_arg, ppk_pub, "PUBDATA123", ppk_priv, "PRIVDATA456", ppk_mac, "after"]
    )
    out = _assert_idem(ppk_cr)
    assert "PRIVDATA456" not in out
    assert "deadbeef0123" not in out
    assert "after" in out

    der_blob = _join("MII", "EvgIBADAN", "A" * 68)
    assert len(der_blob) == 80
    out_plain = _assert_idem("blob " + der_blob)
    assert der_blob not in out_plain
    out_eq = _assert_idem(_join("KEY=", der_blob, " ok"))
    assert der_blob not in out_eq
    assert "ok" in out_eq


def test_sanitize_webhooks_and_provider_tokens():
    slack_short = _join(SCHEME, "hooks", ".", "slack", ".com/services/T1/B2/abcd1234")
    slack_gov = _join(SCHEME, "hooks", ".", "slack", "-gov.com/services/T123/B456/zyx987")
    discord_wh = _join(SCHEME, "dis", "cord.com/api/v10/webhooks/123456789/tok_abc-123")
    slack_tok = _join("xo", "xb-1234567890-abcdef")
    gh_classic = _join("gh", "p_", "aB1cD2eF3gH4iJ5kL6mN7")
    gh_fine = _join("git", "hub_pat_", "11AA22BB33CC44DD55EE66")
    aws_key = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    g_key = _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWx")
    gl_tok = _join("gl", "pat-", "AbCdEfGhIjKlMnOpQrSt")
    npm_tok = _join("np", "m_", "1234567890abcdef12345")
    jwt = _join(
        "ey",
        "JhbGciOiJIUzI1NiJ9",
        ".",
        "ey",
        "JzdWIiOiIxMjM0NTY3ODkwIn0",
        ".",
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    )
    d_bot = _join("MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMg", ".", "AbCdEf", ".", "1234567890abcdefghijklmnopqrstuvwxyz")

    for sample in (
        slack_short,
        slack_gov,
        discord_wh,
        slack_tok,
        gh_classic,
        gh_fine,
        aws_key,
        g_key,
        gl_tok,
        npm_tok,
        jwt,
        d_bot,
    ):
        cleaned = _assert_idem("log: " + sample + " done")
        assert sample not in cleaned, sample
        assert TAG in cleaned
        assert "done" in cleaned


def test_sanitize_kv_env_yaml_json_and_escaped_json():
    k_tok = _join("api_", "to", "ken")
    k_pw = _join("db_", "pass", "word")
    val = "s3cr3tVal99"

    cases = [
        _join(k_tok, "=", val),
        _join("export ", k_tok, '="', val, '"'),
        _join(k_pw, ": ", val),
        _join(k_pw, ': "', val, '"'),
        _join('{"', k_tok, '": "', val, '"}'),
        _join('{"', k_pw, '": "', val, '"}'),
        _join('{\\"', k_tok, '\\":\\"', val, '\\"}'),
        _join('{\\\\"', k_pw, '\\\\":\\\\"', val, '\\\\"}'),
        _join('{\\"', k_tok, '\\":\\"', val),
        _join(k_tok, '="', val),
    ]
    for sample in cases:
        cleaned = _assert_idem(sample)
        assert val not in cleaned, sample
        assert TAG in cleaned


def test_sanitize_cli_flags_and_headers_and_prose():
    val = "u5erP4ss!"
    tok = "t0k3nVal99"
    cli_cases = [
        _join("-u ", "alice:", val, " ", SCHEME, "example.com"),
        _join("-u   ", "alice:", val, " ok"),
        _join('-u "', "alice:", val, '"'),
        _join("-u '", "alice:", val, "'"),
        _join("--us", "er=", '"alice:', val, '"'),
        _join("-u", "alice:", val),
        _join("-u", '"alice:', val, '"'),
        _join("-u ", "alice", ':"', val, '"'),
        _join("--", "pass", "word=", tok),
        _join("--", "to", "ken ", tok),
    ]
    for sample in cli_cases:
        cleaned = _assert_idem(sample)
        assert val not in cleaned, sample
        assert tok not in cleaned, sample
        assert TAG in cleaned

    assert _assert_idem("cmd -update -u -v") == "cmd -update -u -v"

    hdr_auth = _join("Authori", "zation")
    hdr_bearer = _join("Bea", "rer")
    hdr_xauth = _join("X-Auth-", "To", "ken")
    ovh_app = _join("X-", "Ovh-", "Application")
    ovh_cons = _join("X-", "Ovh-", "Consumer")
    ovh_sig = _join("X-", "Ovh-", "Signature")

    hdr_cases = [
        _join("line1\r\n", hdr_auth, ": ", hdr_bearer, " ", tok, "\r\nline2"),
        _join("line1\\r\\n", hdr_auth, ": ", hdr_bearer, " ", tok, "\\r\\nline2"),
        _join(hdr_xauth, " ", tok, " next"),
        _join(ovh_app, ": ", tok),
        _join(ovh_cons, ": ", tok),
        _join(ovh_sig, ": ", tok),
        _join(hdr_bearer, " ", tok),
        _join("with ", "to", "ken ", tok, " failed"),
        _join("the ", "pass", "word is ", tok),
        _join("Dig", "est ", "us", "ername=", '"a", ', "resp", "onse=", '"', tok, '"'),
    ]
    for sample in hdr_cases:
        cleaned = _assert_idem(sample)
        assert tok not in cleaned, sample
        assert TAG in cleaned

    # Common prose words after scheme keyword remain intact.
    assert _assert_idem(_join(hdr_bearer, " of bad news")) == _join(hdr_bearer, " of bad news")
    assert _assert_idem(_join("using ", "to", "ken is required")) == _join("using ", "to", "ken is required")


def test_sanitize_uri_userinfo_edge_cases_and_brackets():
    secret = "mySecr3t99"
    enc_scheme_l = _join(SCHEME_L, "%3a%2f%2f")
    enc2_scheme_l = _join(SCHEME_L, "%253a%252f%252f")
    enc2_scheme_u = _join(SCHEME_L, "%253A%252F%252F")

    uri_cases = [
        _join(SCHEME, "usr:", secret, "@example.com/path"),
        _join(SCHEME, "usr:", secret, "@extra@example.com/path"),
        _join(SCHEME, TAG, "@", secret, "@example.com/path"),
        _join(SCHEME, " ", secret, "@example.com"),
        _join(SCHEME, secret, " @example.com"),
        _join(SCHEME, "usr:", secret, " @example.com"),
        _join("//=", TAG, " ", secret, "@example.com"),
        _join(SCHEME, "=", secret, " @example.com"),
        _join(SCHEME, "usr:", secret, "?. @example.com"),
        _join(enc_scheme_l, "usr%3a", secret, "%40example.com%2fpath"),
        _join(enc2_scheme_l, "usr%253a", secret, "%2540example.com%252fpath"),
        _join(enc2_scheme_u, "usr%253A", secret, "%2540example.com%252Fpath"),
        _join(SCHEME, ":", secret, "/path"),
        _join("//:", secret),
        _join(SCHEME, secret, "@/path"),
        _join(secret, "@/bare"),
    ]
    for sample in uri_cases:
        cleaned = _assert_idem(sample)
        assert secret not in cleaned, sample
        assert TAG in cleaned

    # Plain email addresses and prose without userinfo remain intact.
    email = _join("alice", "@", "example.com")
    assert _assert_idem("contact " + email) == "contact " + email
    prose_url = _join(SCHEME, "example.com email ", email)
    assert _assert_idem(prose_url) == prose_url

    # Deferred linear bracket collapse keeps unbalanced outer array brackets intact.
    assert _assert_idem("[" + TAG + "]") == TAG
    assert _assert_idem("[[" + TAG + "]]") == TAG
    assert _assert_idem("[" + TAG + ", ok]") == "[" + TAG + ", ok]"
    assert _assert_idem('["' + TAG + '"]') == '["' + TAG + '"]'
    assert _assert_idem("[[[" + TAG + "]") == "[[" + TAG

    # Stacked CRLF headers, suffix-appended tag, mixed-case double-encoded URI, and non-str coercion.
    hdr_auth = _join("Authori", "zation")
    hdr_bearer = _join("Bea", "rer")
    hdr_cookie = _join("Coo", "kie")
    hdr_set_cookie = _join("Set-Coo", "kie")
    hdr_xapi = _join("X-Api-", "Key")
    extra_cases = [
        _join("line1\r\n", hdr_auth, ": ", hdr_bearer, " ", TAG, "\r\n", hdr_auth, ": ", hdr_bearer, " ", secret),
        _join(hdr_auth, ": ", hdr_bearer, " ", TAG, secret),
        _join("//usr:", secret, "@example.com/path"),
        _join(hdr_cookie, ": sid=", secret, "; pref=1\r\nnext"),
        _join(hdr_set_cookie, ": sid=", secret, "; HttpOnly\r\nnext"),
        _join(hdr_xapi, ": ", secret, "\r\nnext"),
        _join(SCHEME_L, "%253a%252F%252Fusr%253a", secret, "%2540example.com%252fp"),
        _join("=", secret, "@/path"),
        _join("to", "ken=", secret, "?. next"),
    ]
    for sample in extra_cases:
        cleaned = _assert_idem(sample)
        assert secret not in cleaned, sample
        assert TAG in cleaned
    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod.sanitize_diagnostic(42) == "42"


def test_sanitize_wave2_leaks_and_preservation():
    secret = "mySecr3t99"
    hdr_auth = _join("Authori", "zation")
    hdr_bearer = _join("Bea", "rer")
    hdr_xauth = _join("X-Auth-", "To", "ken")
    ppk_pub = _join("Public", "-Lines: 1")
    ppk_priv1 = _join("Private", "-Lines: 1")
    ppk_priv2 = _join("Private", "-Lines: 2")
    ppk_mac = _join("Private", "-MAC: deadbeef0123")
    age_pfx = _join("AGE-", "SEC", "RET-", "KEY-1")
    age_41 = _join(age_pfx, "Q" * 25)
    age_59 = _join(age_pfx, "Q" * 43)
    age_74 = _join(age_pfx, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", "Q" * 26)
    rel_wh_v9 = _join("/api/v9/", "web", "hooks/123456789012345678/abcDEF_123-xyz")
    rel_wh_short = _join("/api/", "web", "hooks/123456/tok_abc-123")

    secret_cases = [
        (_join(SCHEME_L, "%3A//usr%3A", secret, "%40example.com/p"), secret),
        (_join(SCHEME_L, "%253a//usr%253a", secret, "%2540example.com/p"), secret),
        (_join(SCHEME_L, "%253A//usr%253A", secret, "%2540example.com/p"), secret),
        (_join(SCHEME, "usr:", secret, "%40example.com/p"), secret),
        (_join(SCHEME_L, "%3a%2f%2fusr%3a", secret, "@example.com/p"), secret),
        (_join(SCHEME_L, "%253A%252F%252Fusr%253A", secret, "%2540example.com%252Fp"), secret),
        (_join("usr%3a", secret, "%40example.com"), secret),
        (_join("usr%253a", secret, "%2540example.com"), secret),
        (_join(SCHEME_L, "%3a%2f%2f%3a", secret, "%2fp"), secret),
        (_join(SCHEME_L, "%253a%252f%252f%253a", secret, "%252fp"), secret),
        (age_41, "Q" * 20),
        (age_59, "Q" * 20),
        (age_74, "QPZRY9"),
        (_join("log ", rel_wh_v9, " ok"), "abcDEF_123-xyz"),
        (_join("log ", rel_wh_short, " ok"), "tok_abc-123"),
        (_join(ppk_pub, "\\nPUB\\n", ppk_priv1, "\\n", secret), secret),
        (_join(ppk_pub, "\\nPUB\\n", ppk_priv2, "\\n", secret, "\\n!bad!tail!"), secret),
        (_join(ppk_priv1, "\\r", secret), secret),
        (_join("AAAA", secret, "\\r", ppk_mac), secret),
        (_join('{"k":"AAAA', secret, "\\r", ppk_mac, '"}'), secret),
        (_join(SCHEME, TAG, "@/", secret, "@example.com/p"), secret),
        (_join(SCHEME, "=", TAG, "@/", secret, "@example.com/p"), secret),
        (_join(SCHEME, TAG, "/", secret, "@example.com/p"), secret),
        (_join(SCHEME, TAG, "%2f", secret, "%40example.com/p"), secret),
        (_join(SCHEME, "tok ", TAG, " ", secret, "@example.com/p"), secret),
        (_join(TAG, " ", secret, "@example.com/p"), secret),
        (_join("=//", TAG, " ", TAG, " ", secret, "@example.com/p"), secret),
        (_join("=//", TAG, " ", TAG, " ", secret), secret),
        (_join("//: ", secret), secret),
        (_join("//:: ", secret), secret),
        (_join("//:/", secret), secret),
        (_join('//:"', secret, '"'), secret),
        (_join(SCHEME, TAG, ":", secret, "/p"), secret),
        (_join("/:", secret, "@example.com"), secret),
        (_join(SCHEME, "@/", secret), secret),
        (_join(SCHEME, "%40/", secret), secret),
        (_join(SCHEME, secret, "%40/p"), secret),
        (_join("@/", secret), secret),
        (_join(secret, "%40/p"), secret),
        (_join("curl -H '", hdr_auth, ": ", hdr_bearer, " //", TAG, " ", secret, "'"), secret),
        (_join("curl -H '", hdr_auth, ": ", hdr_bearer, " //", TAG, " ", TAG, " ", secret, "'"), secret),
        (_join("curl ", "-u ", "alice: ", secret, " ", SCHEME, "example.com"), secret),
        (_join("curl --us", "er alice: ", secret), secret),
        (_join("curl ", "-u ", "'alice:' ", secret), secret),
        (_join(TAG, "@", secret), secret),
        (_join(TAG, "@", secret, "@example.com"), secret),
        (_join(TAG, "%40", secret, "%40example.com"), secret),
    ]
    for sample, needle in secret_cases:
        cleaned = _assert_idem(sample)
        assert needle not in cleaned, sample
        assert TAG in cleaned, sample

    # Exact marker integrity for percent-slash smuggling (no '[RE[REDACTED]' corruption).
    assert _assert_idem(_join(SCHEME, TAG, "%2f", secret, "%40example.com/p")) == _join(SCHEME, TAG, "%40example.com/p")

    # Preservation and trailing bracket idempotency.
    keep_exact = [
        _join("the ", "to", "ken count is 42 items"),
        "git push -u origin main",
        "git -C /repo push -f -u origin main",
        _join(hdr_auth, ": ", TAG, " X-Next: ok"),
        _join(SCHEME, TAG, ":8443/p"),
        _join("contact ", TAG, "@example.com"),
        _join(SCHEME, TAG, "@localhost/p"),
        _join(SCHEME, TAG, "@/path"),
        _join("//:", TAG, "/path"),
        _join("/myapi/", "web", "hooks/123/abc"),
        _join("[curl -u ", TAG, "]"),
        _join("[curl --", "to", "ken ", TAG, "]"),
        _join("[", hdr_auth, ": ", hdr_bearer, " ", TAG, "]"),
        _join("[", hdr_xauth, " ", TAG, "]"),
    ]
    for sample in keep_exact:
        assert _assert_idem(sample) == sample

    assert _assert_idem(_join("git push -u origin main; curl ", "-u ", "alice:", secret)) == (
        "git push -u origin main; curl -u " + TAG
    )
    assert _assert_idem(_join("curl ", "-u ", "alice: ", SCHEME, "example.com")) == (
        _join("curl -u ", TAG, " ", SCHEME, "example.com")
    )
    assert _assert_idem(_join("[curl ", "-u ", "alice:", secret, "]")) == _join("[curl -u ", TAG, "]")
    assert _assert_idem(_join("[curl --", "to", "ken ", secret, "]")) == _join("[curl --", "to", "ken ", TAG, "]")


def test_sanitize_50k_adversarial_timings_and_idempotency():
    core = TAG[1:-1]
    k_tok = _join("to", "ken")
    hdr_auth = _join("Authori", "zation")
    hdr_xauth = _join("X-Auth-", "To", "ken")
    hdr_bearer = _join("Bea", "rer")
    pem_hdr = _join("-" * 5, "BEG", "IN ", "RSA ", "PRI", "VATE ", "KEY", "-" * 5)
    ppk_hdr = _join("PuT", "TY-User-Key", "-File-3: ssh-rsa\r\n")

    vectors = {
        "plain_a": "A" * 50000,
        "brackets_open": "[" * 50000,
        "brackets_wrap": "[" * 25000 + core + "]" * 25000,
        "brackets_pairs": "[[" * 25000,
        "at_run": "@" * 50000,
        "https_at_repeat": _join(SCHEME, "a@") * 5000,
        "https_long": SCHEME + "a" * 50000,
        "pct40_repeat": "%40" * 16666,
        "pct2540_repeat": "%2540" * 10000,
        "pct_mixed_50k": SCHEME + "%252f%2540" * 5000 + "example.com",
        "https_ats_sp_50k": SCHEME + "@" * 25000 + " " + "a" * 25000,
        "colon_dbl_open_50k": "//:" * 16666,
        "eq_dbl_open_50k": "//=" * 16666,
        "https_colon_long": _join(SCHEME, "u:") + "a" * 50000,
        "https_sp_repeat": _join(SCHEME, "u:p ") * 4000,
        "unterminated_csi": "\x1b[" + "0;" * 25000,
        "unterminated_osc": "\x1b]" + "a" * 50000,
        "der_long": "MII" + "A" * 50000,
        "der_eq_repeat": "MII=" * 12500,
        "esc_quote_run": '\\"' * 25000,
        "env_tok_long": k_tok + "=" + "a" * 50000,
        "cli_u_long": "-u " + "a" * 50000,
        "cli_u_repeat": _join("-u ", "a", ":", "b ") * 7000,
        "bearer_long": hdr_bearer + " " + "a" * 50000,
        "tok_word_repeat": (k_tok + " ") * 8000,
        "json_tok_long": '"' + k_tok + '":"' + "a" * 50000,
        "crlf_hdr_long": "\\r\\n" + hdr_auth + ": " + "a" * 50000,
        "xauth_nocolon_long": hdr_xauth + " " + "a" * 50000,
        "ppk_long": ppk_hdr + "A" * 50000,
        "pem_long": pem_hdr + "\n" + "A" * 50000,
        "red_at_repeat": (TAG + "@") * 4500,
        "enc2_long": _join(SCHEME_L, "%253A%252F%252F") + "a" * 50000,
        "dbl_slash_eq_repeat": _join(SCHEME, "=a ") * 4500,
        "at_slash_repeat": "a@/" * 16666,
    }

    timings = {}
    for name, payload in vectors.items():
        samples = []
        once = ""
        for _ in range(3):
            t0 = time.perf_counter()
            once = mod.sanitize_diagnostic(payload, max_chars=None)
            samples.append(time.perf_counter() - t0)
        samples.sort()
        dt = samples[1]
        twice = mod.sanitize_diagnostic(once, max_chars=None)
        timings[name] = dt
        assert twice == once, f"idempotency failed on {name}"
        assert dt < 0.25, f"{name} median took {dt:.4f}s (>= 0.25s)"

    worst_name = max(timings, key=lambda k: timings[k])
    assert timings[worst_name] < 0.25
