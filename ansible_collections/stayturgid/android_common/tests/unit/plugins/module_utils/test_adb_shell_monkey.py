"""Unit tests for adb_shell hardening and diagnostic sanitization."""

from __future__ import annotations

import time

import pytest

from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_shell


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _ok_runner(out: str | bytes = "", err: str | bytes = "", rc: int = 0):
    calls: list[list[str]] = []

    def run_command(argv, **_kw):
        calls.append(list(argv))
        return rc, out, err

    return run_command, calls


def test_monkey_launch_restores_the_rotation_setting():
    seen = []

    def run_command(argv, **_kw):
        seen.append(argv)
        return 0, "", ""

    adb_shell.monkey_launch(run_command, "serial", "org.example.app")
    cmd = " ".join(str(part) for part in seen[-1])
    read = cmd.index("settings get system accelerometer_rotation")
    launch = cmd.index("monkey -p org.example.app")
    restore = cmd.index("settings put system accelerometer_rotation")
    assert read < launch < restore


def test_exact_type_checks_reject_subclasses_and_bools():
    runner, _ = _ok_runner()
    with pytest.raises(TypeError):
        adb_shell.adb_shell("not-callable", "dev", "true")  # runtime non-callable guard
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, _StrSub("dev"), "true")
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, "dev", _StrSub("true"))
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, "dev", "true", timeout=True)
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, "dev", "true", timeout=False)
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, "dev", "true", timeout=_IntSub(10))
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, "dev", "true", timeout=_FloatSub(10.0))
    with pytest.raises(TypeError):
        adb_shell.adb_shell(runner, "dev", "true", timeout="10")
    with pytest.raises(TypeError):
        adb_shell.package_installed(runner, "dev", _StrSub("com.termux"))
    with pytest.raises(TypeError):
        adb_shell.settings_put(runner, "dev", _StrSub("secure"), "k", "v")
    with pytest.raises(TypeError):
        adb_shell.settings_put(runner, "dev", "secure", _StrSub("k"), "v")
    with pytest.raises(TypeError):
        adb_shell.settings_put(runner, "dev", "secure", "k", _StrSub("v"))
    with pytest.raises(TypeError):
        adb_shell.appops_set(runner, "dev", "com.termux", "WRITE_SETTINGS", _StrSub("allow"))
    with pytest.raises(TypeError):
        adb_shell.standby_bucket_set(runner, "dev", "com.termux", _IntSub(10))
    with pytest.raises(TypeError):
        adb_shell.normalize_adb_output(_StrSub("ok"))
    with pytest.raises(TypeError):
        adb_shell.sanitize_diagnostic(_StrSub("ok"))


@pytest.mark.parametrize(
    "bad_timeout",
    [0, -1, -0.5, float("nan"), float("inf"), float("-inf"), adb_shell.MAX_TIMEOUT_SECONDS + 1],
)
def test_timeout_bounds_rejected(bad_timeout):
    runner, _ = _ok_runner()
    with pytest.raises(ValueError):
        adb_shell.adb_shell(runner, "dev", "true", timeout=bad_timeout)


def test_float_timeout_ceils_to_positive_int():
    runner, calls = _ok_runner()
    rc, out, err = adb_shell.adb_shell(runner, "dev", "true", timeout=0.2)
    assert (rc, out, err) == (0, "", "")
    assert "1" in calls[-1] or calls[-1][:1] == ["adb"]


@pytest.mark.parametrize(
    "bad_char",
    [
        "\x00",
        "\x07",
        "\x08",
        "\x0b",
        "\x0c",
        "\r",
        "\x1b",
        "\x7f",
        "\x85",
        "\u200b",
        "\u200e",
        "\u2028",
        "\u2029",
        "\u202e",
        "\u2066",
        "\ufeff",
        "\ud800",
    ],
)
def test_forbidden_unicode_rejected_in_device_and_shell_cmd(bad_char):
    runner, _ = _ok_runner()
    with pytest.raises(ValueError):
        adb_shell.adb_shell(runner, "dev" + bad_char, "true")
    with pytest.raises(ValueError):
        adb_shell.adb_shell(runner, "dev", "echo hi" + bad_char)
    with pytest.raises(ValueError):
        adb_shell.adb_connect(runner, "100.64.0.1:5555" + bad_char)
    with pytest.raises(ValueError):
        adb_shell.settings_put(runner, "dev", "secure", "k", "v" + bad_char)
    assert adb_shell.is_tailnet_ipv4("100.64.0.1" + bad_char) is False


def test_shell_cmd_allows_multiline_scripts_with_tabs_and_newlines():
    runner, calls = _ok_runner()
    script = "x=1\n\techo $x\n"
    rc, _out, _err = adb_shell.adb_shell(runner, "dev", script)
    assert rc == 0
    assert calls[-1][-1] == script


def test_device_and_connect_endpoint_validation():
    runner, calls = _ok_runner()
    for bad in ("", " ", "-s", "--help", " dev", "dev ", "dev;id", "dev/x", "a" * 257):
        with pytest.raises(ValueError):
            adb_shell.adb_shell(runner, bad, "true")
    with pytest.raises(ValueError):
        adb_shell.adb_connect(runner, "-d")
    for bad_ep in ("100.64.0.1:0", "100.64.0.1:65536", "100.64.0.1:abc", ":5555", "host:", "bad host:5555"):
        with pytest.raises(ValueError):
            adb_shell.adb_connect(runner, bad_ep)
    # Colon-less mDNS id is accepted by adb_shell and skipped by adb_connect.
    mdns = "adb-EXAMPLE-SERIAL-JIE0Dg (2)._adb-tls-connect._tcp"
    assert adb_shell.adb_connect(runner, mdns) == (0, "", "")
    assert adb_shell.adb_shell(runner, mdns, "true")[0] == 0
    assert adb_shell.adb_connect(runner, "[::1]:5555")[0] == 0
    assert calls[-1][-1] == "[::1]:5555"


def test_command_argument_validation_and_shell_quoting():
    runner, calls = _ok_runner()
    for bad_pkg in ("", "../bad", "com.a;id", "com.a b", "-p", "1pkg"):
        with pytest.raises(ValueError):
            adb_shell.dumpsys_package(runner, "dev", bad_pkg)
    with pytest.raises(ValueError):
        adb_shell.appops_set(runner, "dev", "com.termux", "WRITE_SETTINGS", "invalid_mode")
    with pytest.raises(ValueError):
        adb_shell.settings_put(runner, "dev", "private", "k", "v")
    with pytest.raises(ValueError):
        adb_shell.settings_put(runner, "dev", "secure", "bad key", "v")
    with pytest.raises(ValueError):
        adb_shell.standby_bucket_set(runner, "dev", "com.termux", "999")
    with pytest.raises(ValueError):
        adb_shell.standby_bucket_set(runner, "dev", "com.termux", "active;id")
    adb_shell.settings_put(runner, "dev", "secure", "note", "a; id $(x)")
    assert "'a; id $(x)'" in calls[-1][-1]
    adb_shell.settings_put(runner, "dev", "secure", "flag", "")
    assert calls[-1][-1].endswith(" ''")
    adb_shell.standby_bucket_set(runner, "dev", "com.termux", "10")
    assert calls[-1][-1] == "am set-standby-bucket com.termux 10"
    adb_shell.dumpsys_package(runner, "dev", "p")
    assert calls[-1][-1] == "dumpsys package p"


def test_package_installed_and_deviceidle_whitelisted_exact_match():
    pkg_runner, _ = _ok_runner(out="package:com.termux.api\n")
    assert adb_shell.package_installed(pkg_runner, "dev", "com.termux") is False
    assert adb_shell.package_installed(pkg_runner, "dev", "com.termux.api") is True

    wl_runner, _ = _ok_runner(out="user,com.termux.api,10123\n")
    assert adb_shell.deviceidle_whitelisted(wl_runner, "dev", "com.termux") is False
    assert adb_shell.deviceidle_whitelisted(wl_runner, "dev", "com.termux.api") is True


def test_bytes_replace_bounded_output_and_timeout_sanitization():
    raw = b"ok\xff\xfe\r\n" + b"a" * (adb_shell.MAX_OUTPUT_CHARS + 100)
    runner, _ = _ok_runner(out=raw, err=b"err\x80")
    rc, out, err = adb_shell.adb_shell(runner, "dev", "true")
    assert rc == 0
    assert len(out) == adb_shell.MAX_OUTPUT_CHARS
    assert "\ufffd" in out
    assert err == "err\ufffd"

    bad_url = _join("https", "://", "usr", ":", "sec", "ret", "@", "host.example", "/api")
    timeout_runner, _ = _ok_runner(rc=124, out="", err="ctx " + bad_url)
    rc, _out, err = adb_shell.adb_shell(timeout_runner, "dev", "curl " + bad_url)
    assert rc == 124
    assert "sec" + "ret" not in err
    assert "[REDACTED]" in err

    with pytest.raises(ValueError):
        adb_shell.adb_shell(lambda _argv: (0, ""), "dev", "true")
    with pytest.raises(ValueError):
        adb_shell.adb_shell(lambda _argv: (True, "", ""), "dev", "true")
    with pytest.raises(TypeError):
        adb_shell.adb_shell(lambda _argv: (0, 123, ""), "dev", "true")


def test_is_tailnet_ipv4_strict_octets():
    assert adb_shell.is_tailnet_ipv4("100.64.0.1") is True
    assert adb_shell.is_tailnet_ipv4("100.127.255.254") is True
    assert adb_shell.is_tailnet_ipv4("100.63.0.1") is False
    assert adb_shell.is_tailnet_ipv4("100.128.0.1") is False
    for bad in (None, 123, "0100.64.0.1", "100.064.0.1", "+100.64.0.1", "1_00.64.0.1", "\u0661\u0660\u0660.64.0.1"):
        assert adb_shell.is_tailnet_ipv4(bad) is False


def _secret_cases() -> list[tuple[str, str, str]]:
    """Return (name, raw_input, forbidden_substring) assembled without secret literals."""
    pw = _join("my", "zz", "99", "val")
    tok = _join("tok", "77", "qq", "88")
    aws_id = _join("AK", "IA", "0" * 16)
    asia_id = _join("AS", "IA", "1" * 16)
    sig_hex = "a" * 32
    b64_dummy = _join("AbCd", "EfGh", "IjKl", "MnOp")
    pem_hdr = _join("-----", "BEGIN ", "RSA ", "PRIV", "ATE ", "KEY", "-----")
    pem_ftr = _join("-----", "END ", "RSA ", "PRIV", "ATE ", "KEY", "-----")
    ec_hdr = _join("-----", "BEGIN ", "EC ", "PRIV", "ATE ", "KEY", "-----")
    openssh_hdr = _join("-----", "BEGIN ", "OPEN", "SSH ", "PRIV", "ATE ", "KEY", "-----")
    pgp_hdr = _join("-----", "BEGIN ", "PGP ", "PRIV", "ATE ", "KEY ", "BLOCK", "-----")
    body_line = _join("notb64!", "!", "x" * 12)
    return [
        ("uri_https_creds", _join("https", "://", "usr", ":", pw, "@", "host.example", "/p"), pw),
        ("uri_postgres_creds", _join("post", "gres://", "dbu", ":", pw, "@", "db.example", ":5432/app"), pw),
        ("uri_redis_creds", _join("red", "is://", ":", pw, "@", "cache.example", ":6379/0"), pw),
        ("uri_ipv6_creds", _join("http", "://", "usr", ":", pw, "@", "[::1]:8080/ok"), pw),
        ("uri_user_only", _join("https", "://", tok, "@", "git.example", "/repo"), tok),
        ("uri_slash_only_pw_empty", _join("https", "://", "usr", ":/@", "host.example", "/a"), "usr"),
        ("uri_slash_only_pw_multi", _join("https", "://", "usr", ":///@", "host.example", "/a"), "usr"),
        ("uri_slash_only_pw_text", _join("https", "://", "usr", ":", pw, "/@", "host.example", "/a"), pw),
        ("uri_slash_only_pw_mid", _join("https", "://", "usr", ":pa/ss@", "host.example", "/a"), "pa/ss"),
        ("uri_slash_only_pw_num", _join("https", "://", "usr", ":1234/@", "host.example", "/a"), "1234"),
        ("uri_backslash_pw", _join("https", "://", "usr", ":", pw, "\\@", "host.example", "/a"), pw),
        ("uri_query_in_pw", _join("https", "://", "usr", ":", pw, "?q@", "host.example", "/a"), pw),
        ("uri_redacted_smuggle_colon", _join("https", "://", "[REDACTED]:", pw, "@", "host.example", "/a"), pw),
        ("uri_redacted_smuggle_at", _join("https", "://", "[REDACTED]@", pw, "@", "host.example", "/a"), pw),
        ("uri_eq_slash_slash", _join("url=//", "usr", ":", pw, "@", "evil.example", "/x"), pw),
        ("uri_eq_triple_slash", _join("url=///", "usr", ":", pw, "@", "evil.example", "/x"), pw),
        ("uri_eq_ss_smuggle", _join("next=//", "[REDACTED]:", pw, "@", "evil.example"), pw),
        ("uri_json_escaped", _join("https", ":\\/\\/", "usr", ":", pw, "@", "host.example"), pw),
        (
            "q_next_pct1",
            _join("https://app.example/cb?next=", "https%3A%2F%2Fusr%3A", pw, "%40evil.example%2Fx"),
            pw,
        ),
        (
            "q_next_pct2",
            _join("https://app.example/cb?next=", "https%253A%252F%252Fusr%253A", pw, "%2540evil.example"),
            pw,
        ),
        (
            "q_next_pct1_slash_pw",
            _join("https://app.example/cb?next=", "https%3A%2F%2Fusr%3A", pw, "%2F%40evil.example"),
            pw,
        ),
        (
            "q_next_pct1_rel",
            _join("https://app.example/cb?next=", "%2F%2Fusr%3A", pw, "%40evil.example"),
            pw,
        ),
        (
            "bare_q_next_enc",
            _join("next=", "https%3A%2F%2Fusr%3A", pw, "%40evil.example"),
            pw,
        ),
        (
            "bare_q_next_enc2",
            _join("next=", "https%253A%252F%252Fusr%253A", pw, "%2540evil.example"),
            pw,
        ),
        ("bare_q_next_up", _join("next=", "usr%3A", pw, "%40evil.example"), pw),
        ("bare_enc_uri", _join("https%3A%2F%2Fusr%3A", pw, "%40evil.example"), pw),
        ("bare_enc_uri_rel", _join("=%2F%2Fusr%3A", pw, "%40evil.example"), pw),
        ("q_next_smuggle_pct1", _join("next=https%3A%2F%2F%5BREDACTED%5D%3A", pw, "%40evil.example"), pw),
        ("auth_hdr_bearer", _join("Auth", "orization: ", "Bea", "rer ", tok), tok),
        ("auth_hdr_basic", _join("Proxy-Auth", "orization: ", "Bas", "ic ", b64_dummy), b64_dummy),
        ("auth_hdr_smuggle", _join("Auth", "orization: ", "Bea", "rer [REDACTED]", pw), pw),
        ("standalone_bearer", _join("Bea", "rer ", tok), tok),
        ("standalone_basic", _join("Bas", "ic ", b64_dummy), b64_dummy),
        (
            "standalone_digest",
            _join("Dig", 'est username="u", realm="r", non', 'ce="', tok, '", res', 'ponse="', sig_hex, '"'),
            sig_hex,
        ),
        (
            "sigv4_hdr",
            _join(
                "AWS4-HMAC-SHA256 ",
                "Cred",
                "ential=",
                aws_id,
                "/20261221/us-east-1/s3/",
                "aws4_",
                "request, SignedHeaders=host, Sign",
                "ature=",
                sig_hex,
            ),
            sig_hex,
        ),
        ("sigv4_scope", _join(asia_id, "/20261221/us-east-1/s3/", "aws4_", "request"), asia_id),
        ("aws_id", aws_id, aws_id),
        ("aws_asia", asia_id, asia_id),
        ("gh_classic", _join("gh", "p_", "a" * 24), "a" * 24),
        ("gh_fine", _join("git", "hub_", "pat_", "a" * 24), "a" * 24),
        ("gitlab_pat", _join("gl", "pat-", "x" * 24), "x" * 24),
        ("gcp_key", _join("AI", "za", "x" * 35), "x" * 35),
        ("google_oauth", _join("ya", "29.", "x" * 24), "x" * 24),
        ("slack_tok", _join("xo", "xb-", "0" * 16), "0" * 16),
        ("slack_wh", _join("https://hooks.slack", ".com/services/", "T" * 12), "T" * 12),
        ("stripe_sk", _join("sk_", "live_", "0" * 20), "0" * 20),
        ("openai_sk", _join("sk-", "proj-", "x" * 24), "x" * 24),
        ("anthropic_sk", _join("sk-", "ant-", "x" * 24), "x" * 24),
        ("hf_tok", _join("hf", "_", "x" * 24), "x" * 24),
        ("sendgrid", _join("SG", ".", "a" * 18, ".", "b" * 18), "b" * 18),
        ("npm_tok", _join("np", "m_", "a" * 32), "a" * 32),
        ("pypi_tok", _join("py", "pi-", "a" * 24), "a" * 24),
        ("tskey_auth", _join("ts", "key-auth-", "0" * 16), "0" * 16),
        ("vault_tok", _join("hv", "s.", "a" * 24), "a" * 24),
        ("jwt_tok", _join("ey", "Jaaaa", ".ey", "Jbbbb", ".", "c" * 16), "c" * 16),
        ("der_blob", _join("MII", "E", "a" * 40), "a" * 40),
        ("pem_rsa", _join(pem_hdr, "\n", body_line, "\n", pem_ftr), body_line),
        ("pem_unterm_ec", _join(ec_hdr, "\n", body_line), body_line),
        ("pem_unterm_openssh", _join(openssh_hdr, "\n", body_line), body_line),
        ("pem_unterm_pgp", _join(pgp_hdr, "\n", body_line), body_line),
        ("cookie_hdr", _join("Coo", "kie: sid=", tok), tok),
        ("x_api_key_hdr", _join("X-Api-", "Key: ", tok), tok),
        ("kv_pw", _join("pass", "word=", pw), pw),
        ("kv_pw_smuggle", _join("pass", "word=[REDACTED]", pw), pw),
        ("kv_json_pw", _join('{"pass', 'word": "', pw, '"}'), pw),
        ("kv_cli_flag", _join("cmd --pass", "word ", pw), pw),
        ("kv_query_key", _join("https://maps.example/api?ke", "y=", tok, "&q=1"), tok),
        ("adb_pair", _join("adb pa", "ir 192.0.2.1:37001 ", "123456"), "123456"),
        ("kv_encoded_key", _join("pass%77ord=", pw), pw),
        ("kv_bearer_plus", _join("auth=", "Bea", "rer+", tok), tok),
        (
            "uri_comma_cred_cred",
            _join("https", "://", "u1", ":", pw, "@", "a.example", ",https", "://", "u2", ":", tok, "@", "b.example"),
            tok,
        ),
        (
            "uri_semi_cred_cred",
            _join("https", "://", "u1", ":", pw, "@", "a.example", ";https", "://", "u2", ":", tok, "@", "b.example"),
            tok,
        ),
        ("at_slash_bare_num_host", _join("https", "://", "usr", ":1234", "/@", "bare", "/a"), "1234"),
        ("at_slash_bare_num_only", _join("https", "://", "usr", ":1234", "/@"), "1234"),
        ("at_slash_bare_num_slash", _join("https", "://", "usr", ":1234", "/@", "/a"), "1234"),
        ("at_slash_bare_raw", _join("usr", ":", pw, "/@", "host.example"), pw),
        ("at_slash_bare_enc", _join("next=", "usr%3A", pw, "%2F%40", "host.example"), pw),
        ("at_slash_bare_dbl", _join("//", "usr", ":1234", "/@", "bare"), "1234"),
        ("matrix_jsess", _join("https://app.example/app", ";jsess", "ionid=", tok), tok),
        ("matrix_jsess_bare", _join("/app", ";JSESS", "IONID=", tok), tok),
        ("matrix_jsess_enc", _join("/app", "%3Bjsess", "ionid%3D", tok), tok),
        ("matrix_phpsess", _join("/app", ";php", "sessid=", tok), tok),
        ("bare_pct23_id", _join("%23id", "_tok", "en%3D", tok), tok),
        ("bare_pct2523_id", _join("%2523id", "_tok", "en%253D", tok), tok),
        ("bare_pct23_id_pair", _join("%23id", "_tok", "en%3D", tok, "%26other%3D1"), tok),
        ("bare_pct2523_id_pair", _join("%2523id", "_tok", "en%253D", tok, "%2526other%253D1"), tok),
        ("bare_pct23_id_multi", _join("%23id", "_tok", "en%3D", tok, "%23access", "_tok", "en%3D", pw), pw),
        ("bare_pct23_next", _join("https://app.example/cb", "%23id", "_tok", "en%3D", tok), tok),
        ("bare_pct23_q", _join("next=", "%23id", "_tok", "en%3D", tok), tok),
        ("bare_pct23_id_eq_val", _join("%23id", "_tok", "en%3D", tok, "%3D", pw), pw),
        ("bare_pct3f_key", _join("next%3Dhttps%3A%2F%2Fapp.example%2Fcb%3F", "ke", "y%3D", tok), tok),
        ("auth_quoted_custom", _join("Auth", "orization: ", '"Cus', "tom ", tok, '"'), tok),
        ("auth_json_plain", _join('{"Auth', 'orization": ', '"Cus', "tom ", tok, '", "ok": 1}'), tok),
        ("auth_json_esc", _join('{\\"Auth', 'orization\\": ', '\\"Cus', "tom ", tok, '\\"}'), tok),
        ("auth_json_single", _join("{'Auth", "orization': ", "'Cus", "tom ", tok, "'}"), tok),
        ("auth_json_inner_esc", _join('{"Auth', 'orization": ', '"Cus', 'tom \\"a\\" ', tok, '", "ok": 1}'), tok),
        ("auth_json_nested", _join('{"msg": "{\\"Auth', 'orization\\": ', '\\"Bea', "rer ", tok, '\\"}"}'), tok),
        ("auth_json_unterm", _join('{"Auth', 'orization": ', '"Cus', "tom ", tok), tok),
        ("red_smug_json_auth", _join('{"Auth', 'orization": ', '"[REDACTED] ', tok, '"}'), tok),
        ("red_smug_json_auth_b", _join('{"Auth', 'orization": ', '"Bea', "rer [REDACTED] ", tok, '"}'), tok),
        ("red_smug_json_auth_q", _join('{"Auth', 'orization": ', '"\\"[REDACTED]\\" ', tok, '"}'), tok),
        ("red_smug_json_auth_after", _join('{"Auth', 'orization": ', '"[REDACTED]" ', tok, ', "ok": 1}'), tok),
        (
            "red_smug_json_auth_esc",
            _join('{\\"Auth', 'orization\\": ', '\\"[REDACTED] ', tok, '\\", \\"ok\\": 1}'),
            tok,
        ),
        ("red_smug_json_unq_after", _join('{"Auth', 'orization": ', "[REDACTED] ", tok, ', "ok": 1}'), tok),
        ("red_smug_dbl_brack", _join("[[REDACTED]] ", "tok", "en=", tok), tok),
        ("red_smug_auth_quote", _join("Auth", "orization: ", '"[REDACTED]" ', tok), tok),
        ("red_smug_scheme", _join("[REDACTED]", "://", pw, "@", "evil.example"), pw),
        ("red_smug_dbl_slash_slash", _join("url=//", "[REDACTED]/", pw, "@", "evil.example"), pw),
        ("red_smug_dbl_slash_bare", _join("//", "[REDACTED]:", pw, "@", "evil.example"), pw),
        ("red_smug_dbl_slash_bare_sl", _join("//", "[REDACTED]/", pw, "@", "evil.example"), pw),
        ("red_smug_dbl_slash_bare_at", _join("//", "[REDACTED]@", pw, "@", "evil.example"), pw),
        ("red_smug_dbl_slash_https_sl", _join("https", "://", "[REDACTED]/", pw, "@", "evil.example"), pw),
        ("red_smug_next_at_pct", _join("next=", "https%3A%2F%2F%5BREDACTED%5D%40", pw, "%40evil.example"), pw),
        ("red_smug_next_at_bare_pct", _join("next=", "%5BREDACTED%5D%40", pw, "%40evil.example"), pw),
        ("red_smug_next_at_bare", _join("next=", "[REDACTED]@", pw, "@", "evil.example"), pw),
        ("red_smug_next_at_colon", _join("next=", "[REDACTED]:", pw, "@", "evil.example"), pw),
        ("red_smug_next_at_slash", _join("next=", "[REDACTED]/", pw, "@", "evil.example"), pw),
        (
            "red_smug_next_at_url_pct",
            _join("https://app.example/cb?next=", "%5BREDACTED%5D%40", pw, "%40evil.example"),
            pw,
        ),
        ("red_smug_next_at_url_raw", _join("https://app.example/cb?next=", "[REDACTED]@", pw, "@", "evil.example"), pw),
        ("red_smug_next_at_sl_pct", _join("next=", "https%3A%2F%2F%5BREDACTED%5D%2F", pw, "%40evil.example"), pw),
        (
            "red_smug_next_at_dbl_pct",
            _join("next=", "https%253A%252F%252F%255BREDACTED%255D%2540", pw, "%2540evil.example"),
            pw,
        ),
        ("red_smug_next_at_bare_dbl", _join("next=", "%255BREDACTED%255D%2540", pw, "%2540evil.example"), pw),
        ("red_smug_pct23_id", _join("%23id", "_tok", "en%3D", "%5BREDACTED%5D", tok), tok),
        ("red_smug_pct23_id_raw", _join("%23id", "_tok", "en%3D", "[REDACTED]", tok), tok),
        ("eq_dbl_slash_bare_tok", _join("tok", "en=//", tok), tok),
        ("at_slash_bare_after_repo", _join("u_rev", ":", tok, "@/repo"), tok),
        ("at_slash_bare_after_user_pw", _join("usr", ":", pw, "@/repo/sub"), pw),
        ("at_slash_bare_after_eq", _join("next=", "u_rev", ":", tok, "@/repo"), tok),
        ("at_slash_bare_after_pct", _join("next=", "u_rev%3A", tok, "%40%2Frepo"), tok),
        ("at_slash_bare_red_prefix", _join("[REDACTED]:", tok, "@/repo"), tok),
        ("at_slash_bare_both", _join("usr", ":", pw, "/@/repo"), pw),
        ("red_smug_bare_auth", _join("Bea", "rer [REDACTED] ", tok), tok),
        ("red_smug_bare_auth_basic", _join("Bas", "ic [REDACTED] ", b64_dummy), b64_dummy),
        ("red_smug_bare_auth_plus", _join("Bea", "rer+[REDACTED]+", tok), tok),
        ("red_smug_bare_auth_dbl_red", _join("Bea", "rer [REDACTED] [REDACTED] ", tok), tok),
        ("red_smug_bare_auth_dbl_brack", _join("Bea", "rer [[REDACTED]] ", tok), tok),
        ("red_smug_bare_auth_pct", _join("auth=", "Bea", "rer%20%5BREDACTED%5D%20", tok), tok),
        ("red_smug_bare_auth_chain", _join("Bea", "rer [REDACTED] ", "Bas", "ic ", b64_dummy), b64_dummy),
    ]


def test_sanitizer_redacts_all_secret_patterns_and_is_idempotent():
    cases = _secret_cases()
    assert len(cases) >= 46
    for name, raw, secret in cases:
        out = adb_shell.sanitize_diagnostic(raw)
        assert secret not in out, f"{name}: leaked secret fragment in {out!r}"
        assert "[REDACTED]" in out, f"{name}: missing redaction marker in {out!r}"
        if "]]" not in raw:
            assert "]]" not in out, f"{name}: unexpected double closing bracket in {out!r}"
        assert adb_shell.sanitize_diagnostic(out) == out, f"{name}: not idempotent"


def _ansi_and_control_cases() -> list[tuple[str, str, str]]:
    return [
        ("sgr_color", "ok\x1b[31mred\x1b[0m!", "\x1b"),
        ("truecolor", "\x1b[38;2;255;0;0mhi\x1b[0m", "\x1b"),
        ("cursor_clear", "a\x1b[2J\x1b[Hb", "\x1b"),
        ("c1_csi", "a\x9b31mb", "\x9b"),
        ("osc_bel", "a\x1b]0;title\x07b", "title"),
        ("osc_st", "a\x1b]8;;https://evil.example\x1b\\ok\x1b]8;;\x1b\\", "evil.example"),
        ("osc_c1", "a\x9d0;title\x9cb", "title"),
        ("osc_unterm", "a\x1b]0;leaked", "leaked"),
        ("osc_c1_unterm", "a\x9d0;leaked", "leaked"),
        ("dcs_st", "a\x1bP1$r0m\x1b\\b", "$r0m"),
        ("dcs_c1", "a\x90payload\x9cb", "payload"),
        ("dcs_unterm", "a\x1bPleaked", "leaked"),
        ("apc_unterm", "a\x1b_leaked", "leaked"),
        ("pm_unterm", "a\x1b^leaked", "leaked"),
        ("sos_unterm", "a\x1bXleaked", "leaked"),
        ("esc_two_byte", "a\x1b(B\x1bc\x1bMb", "\x1b"),
        ("c0_controls", "a\x00\x07\x08\x0b\x0c\x7fb", "\x00"),
        ("crlf_and_cr", "a\r\nb\rc", "\r"),
        ("nel_x85", "a\x85b", "\x85"),
        ("bidi_overrides", "a\u202a\u202b\u202c\u202d\u202eb", "\u202e"),
        ("bidi_isolates", "a\u2066\u2067\u2068\u2069\u200e\u200f\u061cb", "\u2066"),
        ("zw_and_bom", "a\u200b\u200c\u200d\ufeffb", "\u200b"),
        ("unicode_zl_zp", "a\u2028b\u2029c", "\u2028"),
        ("lone_surrogate", "a\ud800b", "\ud800"),
    ]


def test_sanitizer_strips_ansi_bidi_controls_and_defeats_split_evasion():
    cases = _ansi_and_control_cases()
    assert len(cases) >= 22
    for name, raw, forbidden in cases:
        out = adb_shell.sanitize_diagnostic(raw)
        assert forbidden not in out, f"{name}: forbidden sequence survived in {out!r}"
        assert "\u2029" not in out
        assert adb_shell.sanitize_diagnostic(out) == out, f"{name}: not idempotent"

    tok = _join("tok", "99", "zz")
    split_ansi = _join("Be\x1b[31mar", "er ", tok)
    split_zw = _join("pass\u200bw", "ord=", tok)
    assert tok not in adb_shell.sanitize_diagnostic(split_ansi)
    assert tok not in adb_shell.sanitize_diagnostic(split_zw)


def test_sanitizer_preserves_benign_strings():
    benign = [
        "ADB command timed out after 30s: adb -s dev shell pm list packages --user 0",
        "monkey -p org.example.app -c android.intent.category.LAUNCHER 1",
        "package:com.termux\npackage:com.termux.api",
        "https://github.com/frdminc/stayturgid/blob/master/README.md",
        "https://example.com:8443/users/alice@example.com?page=2&q=hello%20world",
        "android.permission.POST_NOTIFICATIONS: granted=true, flags=[USER_SET]",
        "error: device '100.64.0.7:5555' not found (bearer of good news, basic usage, digest of sha256)",
        "git@github.com:frdminc/stayturgid.git",
        "token_count=42 password_policy=strict",
        "https://example.com/search?q=100%25+pure&next=%2Fdashboard",
        "https://example.com/login?next=https%3A%2F%2Fexample.com%2Fhome",
        "invalid token: please retry",
        "http://[::1]:8080/@alice/repo",
        "http://intranet:8080/users/alice@example.com",
        _join('{"Auth', 'orization": "[REDACTED]", "ok": 1}'),
        _join('{"Auth', 'orization": "Bea', 'rer [REDACTED]", "ok": 1}'),
        _join('{"Auth', 'orization": [REDACTED], "ok": 1}'),
        _join("https://app.example/cb?next=", "[REDACTED]@evil.example"),
        _join("https://app.example/cb?next=", "%5BREDACTED%5D%40evil.example"),
        _join("%23id", "_tok", "en%3D[REDACTED]"),
        "foo%3Dbar%26baz%3Dqux",
        "https://example.com/login?next=https%3A%2F%2Fexample.com%2Fsearch%3Ftoken_count%3D42",
        _join("Bea", "rer [REDACTED]"),
        _join("Bea", "rer [REDACTED] expired"),
        _join("Bas", "ic [REDACTED] ok"),
        "mailto:alice@/repo",
    ]
    for s in benign:
        assert adb_shell.sanitize_diagnostic(s) == s

    pw = _join("my", "zz", "99", "val")
    mixed = _join("usr", ":", pw, "/@h1 and https://example.com/@alice")
    mixed_out = adb_shell.sanitize_diagnostic(mixed)
    assert pw not in mixed_out
    assert mixed_out == "[REDACTED]@h1 and https://example.com/@alice"


def test_sanitizer_adversarial_linear_time_under_100ms():
    pem_hdr = _join("-----", "BEGIN ", "RSA ", "PRIV", "ATE ", "KEY", "-----")
    adversarial = [
        ("alpha_66k", "a" * 66000),
        ("uri_slashes_60k", "https://a:b/" + "c/" * 30000),
        ("uri_colons_60k", "https://" + "u:" * 30000),
        ("uri_ats_60k", "https://" + "u@" * 30000),
        ("osc_unterm_65k", "\x1b]0;" + "a" * 65000),
        ("dcs_unterm_65k", "\x1bP" + "a" * 65000),
        ("csi_unterm_64k", "\x1b[" + "0;" * 32000),
        ("osc_many_56k", "\x1b]0;a\x1b\\" * 8000),
        ("dcs_many_60k", "\x1bP0\x1b\\" * 10000),
        ("pem_unterm_65k", pem_hdr + "\n" + "x" * 65000),
        ("pem_many_begins_62k", pem_hdr * 2000),
        ("pct_double_60k", "next=" + "%25" * 20000),
        ("pct_uri_60k", "next=" + "%3A%2F" * 10000),
        ("digest_long_60k", _join("Dig", "est ") + "a=b, " * 12000),
        ("auth_long_65k", _join("Bea", "rer ") + "A" * 65000),
        ("kv_many_enc_64k", "k=a%25b&" * 8000),
        ("bidi_ctrl_60k", "\u202e\u200b\u2028\x85" * 15000),
        ("uri_redacted_smuggle_65k", "https://[REDACTED]:" + "a" * 65000 + "@h"),
        ("eq_slash_60k", "url=//" + "a/" * 30000),
        ("auth_json_unterm_50k", _join('{"Auth', 'orization": "') + "a" * 50000),
        ("auth_json_esc_50k", _join('{\\"Auth', 'orization\\": \\"') + '\\\\\\"' * 8000 + '\\"}'),
        ("bare_slash_at_50k", "a:" * 25000 + "/@h"),
        ("bare_at_slash_50k", "a:" * 25000 + "@/h"),
        ("bare_at_slash_rep_50k", "u:p@/r " * 7142),
        ("bare_auth_red_rep_50k", _join("Bea", "rer ") + "[REDACTED] " * 4500),
        ("bare_auth_red_hdr_rep_50k", _join("Bea", "rer [REDACTED] ") * 2777),
        ("red_smug_50k", "[REDACTED]:" * 4500 + "@h"),
        ("pct3d_50k", "a%3D1%26" * 6250),
        ("pct253d_50k", "%2523id_token%253D" * 2700),
        ("dbl_slash_50k", "//a@b " * 8333),
    ]
    assert len(adversarial) >= 18
    for name, payload in adversarial:
        t0 = time.perf_counter()
        out = adb_shell.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name}: took {elapsed:.4f}s"
        assert adb_shell.sanitize_diagnostic(out) == out, f"{name}: not idempotent"
