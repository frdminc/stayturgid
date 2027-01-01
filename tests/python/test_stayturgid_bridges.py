"""Unit and security hardening tests for device/termux/py/stayturgid_bridges.py."""

from __future__ import annotations

import ast
import errno
import importlib.util
import os
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
BRIDGES_PATH = REPO / "device" / "termux" / "py" / "stayturgid_bridges.py"
FORBIDDEN_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


def _load_bridges(name: str = "stayturgid_bridges_under_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, BRIDGES_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def bridges() -> ModuleType:
    return _load_bridges()


def _assert_sanitized_idempotent(mod: ModuleType, raw: str, leaked: str) -> str:
    once = mod.sanitize_diagnostic(raw)
    assert leaked not in once, f"secret leaked in: {once!r}"
    assert "]]" not in once or once.count("]]") == raw.count("]]") or "]]]" not in once
    assert mod.sanitize_diagnostic(once) == once, f"not idempotent: {once!r}"
    assert not any(unicodedata.category(ch) in FORBIDDEN_CATS for ch in once)
    return once


def _build_core_secret_probes() -> list[tuple[str, str, str]]:
    """Return (case_id, raw_input, must_not_appear) tuples with split synthetic values."""
    alpha_24 = "AbCdEfGhIjKlMnOpQrStUvWx"
    hex_32 = "0123456789abcdef0123456789abcdef"
    hex_40 = "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344"
    b64_der = _join("MI", "IE", "owIBAAKCAQEA", "A" * 64, "==")
    pem_open = _join("-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----")
    pem_close = _join("-----END ", "RSA ", "PRIVATE ", "KEY-----")
    ec_open = _join("-----BEGIN ", "EC ", "PRIVATE ", "KEY-----")
    ec_close = _join("-----END ", "EC ", "PRIVATE ", "KEY-----")
    dsa_open = _join("-----BEGIN ", "DSA ", "PRIVATE ", "KEY-----")
    dsa_close = _join("-----END ", "DSA ", "PRIVATE ", "KEY-----")
    ssh_open = _join("-----BEGIN ", "OPENSSH ", "PRIVATE ", "KEY-----")
    ssh_close = _join("-----END ", "OPENSSH ", "PRIVATE ", "KEY-----")
    enc_open = _join("-----BEGIN ", "ENCRYPTED ", "PRIVATE ", "KEY-----")
    enc_close = _join("-----END ", "ENCRYPTED ", "PRIVATE ", "KEY-----")
    pgp_open = _join("-----BEGIN ", "PGP ", "PRIVATE ", "KEY BLOCK-----")
    pgp_close = _join("-----END ", "PGP ", "PRIVATE ", "KEY BLOCK-----")
    pkcs_open = _join("-----BEGIN ", "PRIVATE ", "KEY-----")
    pkcs_close = _join("-----END ", "PRIVATE ", "KEY-----")

    aws_aki = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    aws_asi = _join("AS", "IA", "IOSFODNN7EXAMPLE")
    aws_aid = _join("AI", "DA", "IOSFODNN7EXAMPLE")
    aws_aro = _join("AR", "OA", "IOSFODNN7EXAMPLE")
    aws_abi = _join("AB", "IA", "IOSFODNN7EXAMPLE")
    aws_acc = _join("AC", "CA", "IOSFODNN7EXAMPLE")
    aws_a3t = _join("A3", "T0", "IOSFODNN7EXAMPLE")

    gh_p = _join("gh", "p_", "1234567890abcdefghijKLMN")
    gh_o = _join("gh", "o_", "1234567890abcdefghijKLMN")
    gh_u = _join("gh", "u_", "1234567890abcdefghijKLMN")
    gh_s = _join("gh", "s_", "1234567890abcdefghijKLMN")
    gh_r = _join("gh", "r_", "1234567890abcdefghijKLMN")
    gh_pat = _join("github", "_pat_", "11ABCDEFG0123456789abcdefXYZ")
    gl_pat = _join("gl", "pat-", "AbCdEf0123456789xyzw")

    ant_key = _join("sk-", "ant-", "api03-", "AbCdEf01", "23456789", "_-xyzw")
    oai_proj = _join("sk-", "proj-", "AbCdEf01", "23456789", "ghijkl")
    oai_leg = _join("sk-", "AbCdEf01", "23456789", "ghijklMN")
    gcp_key = _join("AI", "za", "SyAbCdEf01", "23456789", "_-xyzwAB")
    gcp_oauth = _join("ya", "29.", "a0AbCdEf01", "23456789", "._xyzw")
    gcp_refresh = _join("1/", "/04", "AbCdEf01", "23456789", "_-xyzwAB")

    slack_b = _join("xo", "xb-", "123456-789012-AbCdEf")
    slack_p = _join("xo", "xp-", "123456-789012-AbCdEf")
    slack_a = _join("xo", "xa-", "123456-789012-AbCdEf")
    slack_app = _join("xa", "pp-", "1-A123-456-abcdef1234")
    slack_hook_secret = _join("T00000/", "B00000/", "XxYyZz", "123456")
    discord_hook_secret = _join("tok_", "AbCdEf", "012345", "6789")
    tg_bot = _join("123456789:", "AA", "AbCdEf01", "23456789", "_-xyzwABCDE")

    stripe_sk = _join("sk_", "live_", "0123456789AbCdEfGhIj")
    stripe_rk = _join("rk_", "test_", "0123456789AbCdEfGhIj")
    stripe_wh = _join("wh", "sec_", "0123456789AbCdEfGhIj")
    twilio_ac = _join("A", "C", hex_32)
    twilio_sk = _join("S", "K", hex_32)
    sendgrid = _join("S", "G.", "AbCdEf01", "23456789", ".", "ZyXwVu98", "76543210abcd")
    mailgun = _join("ke", "y-", hex_32)
    hf_tok = _join("h", "f_", alpha_24)
    pypi_tok = _join("py", "pi-", "AgEIcHlwaS5vcmc", alpha_24)
    npm_tok = _join("np", "m_", alpha_24)
    do_tok = _join("dop", "_v1_", hex_32)
    dapi_tok = _join("da", "pi", hex_32)
    dp_tok = _join("dp.", "pt.", alpha_24)
    vault_tok = _join("hv", "s.", alpha_24)
    ts_tok = _join("tskey-", "auth-", "k12345-", "AbCdEf", "012345", "6789")
    lin_tok = _join("lin_", "api_", alpha_24)
    pscale_tok = _join("pscale_", "tkn_", alpha_24)
    glc_tok = _join("gl", "c_", alpha_24)
    glsa_tok = _join("gl", "sa_", alpha_24)
    pmak_tok = _join("PM", "AK-", hex_32[:24], "-", "0123456789abcdef0123456789abcdef01")
    age_tok = _join("AGE-SECRET-", "KEY-1", "Q" * 58)
    shop_tok = _join("shp", "at_", hex_32)
    sq_tok = _join("sq0", "atp-", alpha_24)
    notion_tok = _join("nt", "n_", "0" * 36)
    resend_tok = _join("r", "e_", alpha_24)
    groq_tok = _join("gs", "k_", alpha_24)
    pplx_tok = _join("pp", "lx-", alpha_24)
    rep_tok = _join("r", "8_", alpha_24)
    xai_tok = _join("xa", "i-", alpha_24)
    atl_tok = _join("ATATT", "3x", alpha_24)

    jwt_hdr = _join("ey", "JhbGciOiJIUzI1NiJ9")
    jwt_pay = _join("ey", "JzdWIiOiIxMjM0NTY3ODkwIn0")
    jwt_signed = f"{jwt_hdr}.{jwt_pay}.signature_bytes_here"
    jwt_none = f"{jwt_hdr}.{jwt_pay}."

    cred_kw = _join("Creden", "tial", "=")
    sig_kw = _join("Signa", "ture", "=")
    aws4_tail = _join("aws4", "_request")

    return [
        ("pem_rsa", f"{pem_open} {b64_der} {pem_close}", b64_der[:16]),
        ("pem_ec", f"{ec_open}\n{b64_der}\n{ec_close}", b64_der[:16]),
        ("pem_dsa", f"{dsa_open} {b64_der} {dsa_close}", b64_der[:16]),
        ("pem_openssh", f"{ssh_open} {b64_der} {ssh_close}", b64_der[:16]),
        ("pem_encrypted", f"{enc_open} {b64_der} {enc_close}", b64_der[:16]),
        ("pem_pgp", f"{pgp_open} {b64_der} {pgp_close}", b64_der[:16]),
        ("pem_pkcs8", f"{pkcs_open} {b64_der} {pkcs_close}", b64_der[:16]),
        ("pem_truncated", f"{pkcs_open} {b64_der}", b64_der[:16]),
        ("raw_der_b64", f"blob {b64_der} end", b64_der[:20]),
        ("aws_aki", f"id={aws_aki}", aws_aki),
        ("aws_asi", f"id={aws_asi}", aws_asi),
        ("aws_aid", f"id={aws_aid}", aws_aid),
        ("aws_aro", f"id={aws_aro}", aws_aro),
        ("aws_abi", f"id={aws_abi}", aws_abi),
        ("aws_acc", f"id={aws_acc}", aws_acc),
        ("aws_a3t", f"id={aws_a3t}", aws_a3t),
        ("aws_secret_kv", _join("AWS_SECRET_ACCESS_KEY", "=", "synthSecVal98765"), "synthSecVal98765"),
        ("aws_session_kv", _join("AWS_SESSION_TOKEN", "=", "synthSessVal9876"), "synthSessVal9876"),
        ("aws_aki_kv", _join("AWS_ACCESS_KEY_ID", "=", "synthKeyIdVal123"), "synthKeyIdVal123"),
        (
            "aws_sigv4_header",
            f"Authorization: AWS4-HMAC-SHA256 {cred_kw}{aws_aki}/20261221/us-east-1/s3/{aws4_tail}, SignedHeaders=host;x-amz-date, {sig_kw}{hex_40}",
            hex_40,
        ),
        (
            "aws_sigv4_query",
            _join(
                "https://s3.example.com/obj?",
                "X-Amz-",
                cred_kw,
                aws_aki,
                "%2F",
                aws4_tail,
                "&X-Amz-",
                sig_kw,
                hex_40,
                "&X-Amz-Security-Token=tok999",
            ),
            hex_40,
        ),
        ("gh_p", gh_p, gh_p),
        ("gh_o", gh_o, gh_o),
        ("gh_u", gh_u, gh_u),
        ("gh_s", gh_s, gh_s),
        ("gh_r", gh_r, gh_r),
        ("gh_pat", gh_pat, gh_pat),
        ("gl_pat", gl_pat, gl_pat),
        ("ant_key", ant_key, ant_key),
        ("oai_proj", oai_proj, oai_proj),
        ("oai_leg", oai_leg, oai_leg),
        ("gcp_key", gcp_key, gcp_key),
        ("gcp_oauth", gcp_oauth, gcp_oauth),
        ("gcp_refresh", gcp_refresh, gcp_refresh),
        ("slack_b", slack_b, slack_b),
        ("slack_p", slack_p, slack_p),
        ("slack_a", slack_a, slack_a),
        ("slack_app", slack_app, slack_app),
        ("slack_hook", _join("https://hooks.slack", ".com/services/", slack_hook_secret), "XxYyZz123456"),
        ("discord_hook", _join("https://discord.com/api/webhooks/12345/", discord_hook_secret), discord_hook_secret),
        ("telegram_url", _join("https://api.telegram.org/bot", tg_bot, "/sendMessage"), tg_bot),
        ("telegram_bare", f"bot {tg_bot}", tg_bot),
        ("stripe_sk", stripe_sk, stripe_sk),
        ("stripe_rk", stripe_rk, stripe_rk),
        ("stripe_wh", stripe_wh, stripe_wh),
        ("twilio_ac", twilio_ac, twilio_ac),
        ("twilio_sk", twilio_sk, twilio_sk),
        ("sendgrid", sendgrid, sendgrid),
        ("mailgun", mailgun, mailgun),
        ("hf", hf_tok, hf_tok),
        ("pypi", pypi_tok, pypi_tok),
        ("npm", npm_tok, npm_tok),
        ("digitalocean", do_tok, do_tok),
        ("databricks", dapi_tok, dapi_tok),
        ("doppler", dp_tok, dp_tok),
        ("vault", vault_tok, vault_tok),
        ("tailscale", ts_tok, ts_tok),
        ("linear", lin_tok, lin_tok),
        ("planetscale", pscale_tok, pscale_tok),
        ("grafana_c", glc_tok, glc_tok),
        ("grafana_sa", glsa_tok, glsa_tok),
        ("postman", pmak_tok, pmak_tok),
        ("age", age_tok, age_tok),
        ("shopify", shop_tok, shop_tok),
        ("square", sq_tok, sq_tok),
        ("notion", notion_tok, notion_tok),
        ("resend", resend_tok, resend_tok),
        ("groq", groq_tok, groq_tok),
        ("perplexity", pplx_tok, pplx_tok),
        ("replicate", rep_tok, rep_tok),
        ("xai", xai_tok, xai_tok),
        ("atlassian", atl_tok, atl_tok),
        ("jwt_signed", jwt_signed, jwt_pay),
        ("jwt_none", jwt_none, jwt_pay),
        ("auth_bearer", _join("Authorization: ", "Bearer ", "synth", "BearerValue123"), "synthBearerValue123"),
        ("auth_basic", _join("Authorization: ", "Basic ", "dXNlcjpz", "ZWNyZXQ="), _join("dXNlcjpz", "ZWNyZXQ=")),
        ("auth_token", _join("Authorization: ", "Token ", "synth", "TokVal456"), "synthTokVal456"),
        (
            "auth_digest",
            _join('Authorization: Digest username="alice", ', 'nonce="n123", ', 'response="r456"'),
            "r456",
        ),
        ("proxy_auth", _join("Proxy-Authorization: ", "Basic ", "cHJveHk6", "cHc="), _join("cHJveHk6", "cHc=")),
        ("auth_json", _join('{"Authorization": ', '"Bearer ', "jsonTok", 'Val789"}'), "jsonTokVal789"),
        ("auth_quoted_val", _join("Authorization: Bearer ", '"quoted', 'TokVal99"'), "quotedTokVal99"),
        ("bare_bearer", _join("using Bearer ", "bareTok", "Val999"), "bareTokVal999"),
        ("cookie_hdr", "Cookie: sid=sessVal111; csrf=csrfVal222", "sessVal111"),
        (
            "set_cookie_hdr",
            "Set-Cookie: sid=sessVal333; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            "sessVal333",
        ),
        ("cli_user", _join("curl -u ", "alice", ":", "cliPwVal123 ", "https://example.com"), "cliPwVal123"),
        ("cli_password", _join("tool --pass", "word=cliFlagVal456"), "cliFlagVal456"),
        ("cli_api_key", "--api-key cliApiVal789", "cliApiVal789"),
        ("kv_password", _join("pass", "word", "=", "kvPwVal111"), "kvPwVal111"),
        ("kv_passwd", _join("pass", "wd", "=", "kvPwdVal222"), "kvPwdVal222"),
        ("kv_passphrase", _join("pass", "phrase", "=", "kvPhrase333"), "kvPhrase333"),
        ("kv_api_key", _join("api_key", "=", "kvApiVal444"), "kvApiVal444"),
        ("kv_client_secret", _join("client_secret", "=", "kvClient555"), "kvClient555"),
        ("kv_db_pass", _join("db_pass", "=", "kvDbPass666"), "kvDbPass666"),
        ("kv_account_key", _join("AccountKey", "=", "YWJjZGVm==", ";End"), "YWJjZGVm=="),
        ("kv_sas", _join("SharedAccessSignature", "=", "sv=1&sig=sasVal777"), "sasVal777"),
        ("kv_pgpassword", _join("PGPASS", "WORD", "=", "pgPwVal888"), "pgPwVal888"),
        ("kv_json", _join('{"pass', 'word": "json Pw Val 999"}'), "json Pw Val 999"),
        ("kv_unclosed_quote", _join("pass", "word", '="', "truncSecret123"), "truncSecret123"),
        ("kv_fullwidth", _join("pass", "word", "\uff1d", "fwSecret456"), "fwSecret456"),
        ("kv_redacted_smuggle", _join("token=", "[REDACTED]", "smuggledVal99"), "smuggledVal99"),
    ]


@pytest.mark.parametrize(("case_id", "raw", "leaked"), _build_core_secret_probes())
def test_core_secret_redaction(bridges: ModuleType, case_id: str, raw: str, leaked: str) -> None:
    out = _assert_sanitized_idempotent(bridges, raw, leaked)
    assert out != raw, case_id


def test_core_secret_special_preservation(bridges: ModuleType) -> None:
    aws4_tail = _join("aws4", "_request")
    cred_kw = _join("Creden", "tial", "=")
    sig_kw = _join("Signa", "ture", "=")
    aws_aki = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    sig_hdr = f"Authorization: AWS4-HMAC-SHA256 {cred_kw}{aws_aki}/20261221/us-east-1/s3/{aws4_tail}, SignedHeaders=host;x-amz-date, {sig_kw}{'a' * 40}"
    out = bridges.sanitize_diagnostic(sig_hdr)
    assert aws_aki not in out
    assert "a" * 40 not in out
    assert "SignedHeaders=host;x-amz-date" in out
    assert bridges.sanitize_diagnostic(out) == out

    sc = "Set-Cookie: sid=val123; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=Wed, 21 Oct 2015 07:28:00 GMT"
    sc_out = bridges.sanitize_diagnostic(sc)
    assert "val123" not in sc_out
    assert "Path=/" in sc_out and "HttpOnly" in sc_out and "Secure" in sc_out
    assert "Expires=Wed, 21 Oct 2015 07:28:00 GMT" in sc_out
    assert bridges.sanitize_diagnostic(sc_out) == sc_out

    ck = "Cookie: sid=secret1; csrf=secret2"
    ck_out = bridges.sanitize_diagnostic(ck)
    assert "secret1" not in ck_out and "secret2" not in ck_out
    assert bridges.sanitize_diagnostic(ck_out) == ck_out


def _build_url_smuggling_probes() -> list[tuple[str, str, str]]:
    h_u = _join("ht", "tp", "://", "alice", ":", "pwVal1", "@")
    hs_u = _join("ht", "tps", "://", "alice", ":", "pwVal2", "@")
    return [
        ("http_userinfo", f"{h_u}host.example/path", "pwVal1"),
        ("https_port", f"{hs_u}host.example:8443/path?a=1", "pwVal2"),
        ("postgres_dsn", _join("postgres", "://", "dbu", ":", "dbPw3", "@db.local:5432/app"), "dbPw3"),
        ("mongodb_srv", _join("mongodb+srv", "://", "mu", ":", "mPw4", "@cluster.local/db"), "mPw4"),
        ("redis_empty_user", _join("redis", "://", ":", "rPw5", "@cache:6379/0"), "rPw5"),
        ("jdbc_mysql", _join("jdbc:mysql", "://", "ju", ":", "jPw6", "@db:3306/app"), "jPw6"),
        ("uppercase_scheme", _join("HT", "TPS", "://", "u7", ":", "p7", "@host.example/p"), "p7"),
        ("triple_slash", _join("ht", "tps", ":///", "u8", ":", "p8", "@host.example/p"), "p8"),
        ("backslash_scheme", _join("ht", "tps", ":\\\\", "u9", ":", "p9", "@host.example/p"), "p9"),
        ("backslash_authority", _join("ht", "tps", "://", "u10", ":", "p10", "\\@evil.example/p"), "p10"),
        ("multi_at", _join("ht", "tps", "://", "u11", ":", "p@ss11", "@evil@real.example/p"), "p@ss11"),
        ("proto_relative", _join("//", "u12", ":", "p12", "@evil.example/p"), "p12"),
        ("ipv6_host", _join("ht", "tp", "://", "u13", ":", "p13", "@[::1]:8080/api"), "p13"),
        ("pct_encoded_url", _join("https%3A%2F%2F", "u14", "%3A", "p14", "%40host.example%2Fpath"), "p14"),
        (
            "double_encoded_url",
            _join("https%253A%252F%252F", "u15", "%253A", "p15", "%2540host.example%252Fpath"),
            "p15",
        ),
        ("token_only_user", _join("ht", "tps", "://", "tokOnly16", "@github.com/org/repo.git"), "tokOnly16"),
        ("empty_host", _join("ht", "tps", "://", "u17", ":", "p17", "@"), "p17"),
        (
            "nested_query_url",
            _join("https://good.example/?next=", "ht", "tps", "://", "u18", ":", "p18", "@evil.example/p"),
            "p18",
        ),
        ("markdown_link", f"[doc]({hs_u}host.example/p)", "pwVal2"),
        ("angle_brackets", f"<{hs_u}host.example/p>", "pwVal2"),
        ("fragment_token", _join("https://example.com/#access_token", "=", "fragTok21"), "fragTok21"),
        ("matrix_param", _join("https://example.com/cb;jsessionid", "=", "matTok22"), "matTok22"),
        ("pct_query_delim", _join("https://example.com%3Ftoken%3D", "pctTok23"), "pctTok23"),
        ("pct_underscore_key", _join("https://example.com?api%5Fkey%3D", "pctKey24"), "pctKey24"),
    ]


@pytest.mark.parametrize(("case_id", "raw", "leaked"), _build_url_smuggling_probes())
def test_url_and_smuggling_probes(bridges: ModuleType, case_id: str, raw: str, leaked: str) -> None:
    out = _assert_sanitized_idempotent(bridges, raw, leaked)
    assert out != raw, case_id


def test_zero_double_bracket_idempotency(bridges: ModuleType) -> None:
    samples = [
        _join("[", "token", "=", "secVal1]"),
        _join("[", "ht", "tps", "://", "u", ":", "p", "@host.example/p]"),
        _join("nested=[", "api_key", "=", "secVal2]"),
        "Authorization: Bearer [REDACTED]",
        _join("token", "=", "[REDACTED]"),
        _join("msg=[token=[REDACTED]]"),
        _join("url=ht", "tps", "://[REDACTED]@host.example/p"),
    ]
    for sample in samples:
        once = bridges.sanitize_diagnostic(sample)
        twice = bridges.sanitize_diagnostic(once)
        thrice = bridges.sanitize_diagnostic(twice)
        assert twice == once
        assert thrice == once
        if "]]" not in sample and sample.startswith("[") and "=" in sample:
            assert once.endswith("]]")
            assert "]]]" not in once


@pytest.mark.parametrize(
    "seq",
    [
        "\x1b[31m",
        "\x1b[1;38;2;255;0;0m",
        "\x1b[2J",
        "\x1b[?25h",
        "\x1b]0;window title\x07",
        "\x1b]8;;https://evil.example\x1b\\label\x1b]8;;\x1b\\",
        "\x1bP1$rm\x1b\\",
        "\x1b_Ga=T\x1b\\",
        "\x1b^private\x1b\\",
        "\x1bXsos\x1b\\",
        "\x1b(B",
        "\x1bc",
        "\x9b31m",
        "\x9d0;title\x9c",
        "\x00",
        "\x07",
        "\x08",
        "\x7f",
        "\r\n",
        "\r",
        "\n",
        "\x0b",
        "\x0c",
        "\t",
        "\x85",
        "\u2028",
        "\u2029",
        "\u202e",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u200e",
        "\u200f",
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u2060",
        "\ufeff",
        "\u00ad",
        "\ud800",
        "\udfff",
        "\U000e0001",
    ],
)
def test_ansi_control_bidi_line_separator_stripping(bridges: ModuleType, seq: str) -> None:
    raw = f"ok{seq}after"
    out = bridges.sanitize_diagnostic(raw)
    assert not any(unicodedata.category(ch) in FORBIDDEN_CATS for ch in out)
    assert bridges.sanitize_diagnostic(out) == out
    assert "ok" in out and "after" in out


def test_obfuscated_secret_caught_after_escape_strip(bridges: ModuleType) -> None:
    raw = _join("gh", "\x1b[31m", "p_", "\u200b", "1234567890abcdefghijKLMN")
    out = bridges.sanitize_diagnostic(raw)
    assert "1234567890abcdefghijKLMN" not in out
    assert out == "[REDACTED]"


@pytest.mark.parametrize(
    "text",
    [
        "trigger seen",
        "repair complete",
        "2026-12-21 02:45:00 [repair-bridge] missing /data/data/com.termux/files/home/.stayturgid/bin/stayturgid_repair.py",
        "repair error: Command timed out after 120 seconds",
        "contact alice@example.com or git@github.com:frdminc/stayturgid.git",
        "https://example.com/@alice/posts?page=2&limit=50",
        "http://localhost:8080/health and http://[2001:db8::1]:8080/api",
        "exit_code=0 rc=1 status=ok mode=repair pid=4242 timeout=120 max_tokens=100 token_count=5 auth_mode=oauth public_key=ssh-ed25519",
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 uuid=550e8400-e29b-41d4-a716-446655440000",
        "https%3A%2F%2Fexample.com%2F%40alice",
        "Bearer header missing; no token required",
        "STAYTURGID_SD=/sdcard/stayturgid",
        "curl -u alice",
        "token_file=/data/local/tmp/t password_min_length=12 key_path=/etc/ssl/cert.pem",
        "-----BEGIN CERTIFICATE----- MIIBshort -----END CERTIFICATE-----",
    ],
)
def test_preservation_probes(bridges: ModuleType, text: str) -> None:
    assert bridges.sanitize_diagnostic(text) == text


def test_adversarial_linear_time_inputs(bridges: ModuleType) -> None:
    tail_secret = _join("gh", "p_", "1234567890abcdefghijKLMN")
    cases = [
        "a" * 65536,
        "a" * 65500 + "=secret",
        "token_" * 10000,
        "a=" * 25000,
        "a%5F" * 14000,
        "https://" + "a" * 60000,
        "https://" * 7500,
        "https://" + "a@" * 28000,
        "https://a@" * 6000,
        "\x1b[" + "1" * 60000,
        "\x1b]" * 30000,
        "\x1b]" + "a" * 60000,
        _join("-----BEGIN ", "PRIVATE ", "KEY-----") * 2000,
        "Authorization: Digest " + "a=b, " * 11000,
        "Cookie: " + "a=b; " * 11000,
        "token=" + "%26" * 18000,
        'token="' + "a" * 60000,
        "\u200b\u202e\x85\u2028\u2029\ufeff" * 10000,
        ("a" * 65000) + " " + tail_secret,
    ]
    assert len(cases) >= 18
    for idx, payload in enumerate(cases):
        start = time.monotonic()
        out = bridges.sanitize_diagnostic(payload)
        elapsed = time.monotonic() - start
        assert elapsed < 0.1, f"case {idx} took {elapsed:.4f}s (len={len(payload)})"
        assert not any(unicodedata.category(ch) in FORBIDDEN_CATS for ch in out)
        if idx == len(cases) - 1:
            assert tail_secret not in out


@pytest.mark.parametrize(
    "bad_char",
    ["\x00", "\n", "\r", "\t", "\x85", "\ud800", "\u202e", "\ufeff", "\u2028", "\u2029", "\u200b", "\U000e0001"],
)
def test_validate_abs_path_rejects_forbidden_unicode(bridges: ModuleType, bad_char: str) -> None:
    with pytest.raises(ValueError):
        bridges._validate_abs_path(f"/tmp/a{bad_char}b", "HOME")


def test_validate_path_rejects_strsub_and_invalid_shapes(bridges: ModuleType) -> None:
    with pytest.raises(TypeError):
        bridges._validate_abs_path(_StrSub("/tmp/ok"), "HOME")
    with pytest.raises(TypeError):
        bridges._validate_path(_StrSub("/tmp/ok"), "path")
    with pytest.raises(TypeError):
        bridges.sanitize_diagnostic(_StrSub("ok"))
    for bad in ("", "   ", "relative/path", "/tmp/../etc/passwd"):
        with pytest.raises(ValueError):
            bridges._validate_abs_path(bad, "HOME")


@pytest.mark.parametrize("env_var", ["HOME", "PREFIX", "STAYTURGID_SD"])
def test_reload_rejects_poisoned_env_dirs(monkeypatch: pytest.MonkeyPatch, env_var: str) -> None:
    monkeypatch.setenv(env_var, "/tmp/bad\u202edir")
    with pytest.raises(ValueError):
        _load_bridges(f"bridges_bad_{env_var.lower()}")


def test_read_env_sd_validation(bridges: ModuleType, tmp_path: Path) -> None:
    env_file = tmp_path / "env"
    custom_sd = tmp_path / "sd"
    env_file.write_text(f'export STAYTURGID_SD="{custom_sd}"\n', encoding="utf-8")
    assert bridges._read_env_sd(str(env_file)) == str(custom_sd)

    env_file.write_text(f"export STAYTURGID_SD='{custom_sd}'\n", encoding="utf-8")
    assert bridges._read_env_sd(str(env_file)) == str(custom_sd)

    env_file.write_text(f"export STAYTURGID_SD={custom_sd}\n", encoding="utf-8")
    assert bridges._read_env_sd(str(env_file)) == str(custom_sd)

    for bad_content in (
        'export STAYTURGID_SD="/tmp/a\x85b"\n',
        'export STAYTURGID_SD="/tmp/a\u2028b"\n',
        'export STAYTURGID_SD="/tmp/a\u202eb"\n',
        'export STAYTURGID_SD="$(id)"\n',
        'export STAYTURGID_SD="/tmp/unmatched\n',
        "export STAYTURGID_SD=relative/path\n",
        "export STAYTURGID_SD=/tmp/../escape\n",
        "export STAYTURGID_SD=/tmp/ok\nexport STAYTURGID_SD=/tmp/bad\u200b\n",
    ):
        env_file.write_text(bad_content, encoding="utf-8")
        assert bridges._read_env_sd(str(env_file)) is None

    env_file.write_bytes(b"export STAYTURGID_SD=/tmp/ok\x00\n")
    assert bridges._read_env_sd(str(env_file)) is None

    env_file.write_bytes(b"export STAYTURGID_SD=/tmp/\xff\xfe\n")
    assert bridges._read_env_sd(str(env_file)) is None

    env_file.write_bytes(b"#" * (bridges._MAX_ENV_FILE_BYTES + 10))
    assert bridges._read_env_sd(str(env_file)) is None

    target = tmp_path / "real_env"
    target.write_text(f'export STAYTURGID_SD="{custom_sd}"\n', encoding="utf-8")
    link = tmp_path / "link_env"
    link.symlink_to(target)
    assert bridges._read_env_sd(str(link)) is None

    fifo = tmp_path / "fifo_env"
    os.mkfifo(fifo)
    assert bridges._read_env_sd(str(fifo)) is None


def test_write_pidfile_atomic_0600_and_symlink_safety(bridges: ModuleType, tmp_path: Path) -> None:
    stg = tmp_path / "stg"
    bridges._write_pidfile(str(stg), "bridge.pid")
    pf = stg / "run" / "bridge.pid"
    assert pf.is_file() and not pf.is_symlink()
    assert pf.read_text(encoding="ascii") == str(os.getpid())
    assert stat.S_IMODE(pf.stat().st_mode) == 0o600
    assert stat.S_IMODE((stg / "run").stat().st_mode) == 0o700

    victim = tmp_path / "victim"
    victim.write_text("KEEP", encoding="ascii")
    pf.unlink()
    pf.symlink_to(victim)
    bridges._write_pidfile(str(stg), "bridge.pid")
    assert not pf.is_symlink()
    assert victim.read_text(encoding="ascii") == "KEEP"

    with pytest.raises(ValueError):
        bridges._write_pidfile(str(stg), "../evil.pid")
    with pytest.raises(TypeError):
        bridges._write_pidfile(_StrSub(str(stg)), "bridge.pid")

    real_run = tmp_path / "real_run"
    real_run.mkdir()
    stg2 = tmp_path / "stg2"
    stg2.mkdir()
    (stg2 / "run").symlink_to(real_run)
    with pytest.raises(OSError):
        bridges._write_pidfile(str(stg2), "bridge.pid")


def test_log_sanitizes_and_blocks_symlinks_and_fifos(bridges: ModuleType, tmp_path: Path) -> None:
    stg = tmp_path / "stg"
    secret = _join("gh", "p_", "1234567890abcdefghijKLMN")
    bridges._log(str(stg), "repair", f"err\x1b[31m\n\u202e{secret}")
    log_file = stg / "logs" / "repair-bridge.log"
    assert log_file.is_file()
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600
    content = log_file.read_text(encoding="utf-8")
    assert secret not in content
    assert "\x1b" not in content and "\u202e" not in content
    assert content.count("\n") == 1

    bridges._log(str(stg), "repair", "x" * 30000)
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines[-1]) <= bridges._MAX_LOG_MSG_CHARS + 64

    victim = tmp_path / "victim.log"
    victim.write_text("KEEP", encoding="ascii")
    log_file.unlink()
    log_file.symlink_to(victim)
    bridges._log(str(stg), "repair", "should not write")
    assert victim.read_text(encoding="ascii") == "KEEP"

    log_file.unlink()
    os.mkfifo(log_file)
    bridges._log(str(stg), "repair", "should not block")

    bridges._log(str(stg), "../evil", "ignored")
    assert not (stg / "evil-bridge.log").exists()


def test_pidfile_alive_checks(bridges: ModuleType, tmp_path: Path) -> None:
    for bad in ("0", "-1", "\u0661", "1_2", "+12", "999999999", "abc", "1\x00"):
        pf = tmp_path / "bad.pid"
        pf.write_text(bad, encoding="utf-8")
        assert bridges._pidfile_alive(str(pf)) is False

    fifo = tmp_path / "fifo.pid"
    os.mkfifo(fifo)
    assert bridges._pidfile_alive(str(fifo)) is False

    big = tmp_path / "big.pid"
    big.write_text("1" * 100, encoding="ascii")
    assert bridges._pidfile_alive(str(big)) is False

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; print('READY', flush=True); time.sleep(5)", "stayturgid_bridges"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert proc.stdout is not None and proc.stdout.readline() == b"READY\n"
        real_pf = tmp_path / "live.pid"
        real_pf.write_text(str(proc.pid), encoding="ascii")
        assert bridges._pidfile_alive(str(real_pf)) is True
        link_pf = tmp_path / "link.pid"
        link_pf.symlink_to(real_pf)
        assert bridges._pidfile_alive(str(link_pf)) is False
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


def test_is_file_rm_consume_trigger_and_ensure_dir(bridges: ModuleType, tmp_path: Path) -> None:
    reg = tmp_path / "reg"
    reg.write_text("x", encoding="ascii")
    sym = tmp_path / "sym"
    sym.symlink_to(reg)
    sub = tmp_path / "sub"
    sub.mkdir()
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)

    assert bridges._is_file(str(reg)) is True
    assert bridges._is_file(str(sym)) is False
    assert bridges._is_file(str(sub)) is False
    assert bridges._is_file(str(fifo)) is False
    assert bridges._is_file(_StrSub(str(reg))) is False

    bridges._rm(str(sym))
    assert sym.is_symlink() and reg.exists()
    assert bridges._consume_trigger(str(sym)) is False
    assert sym.is_symlink()
    assert bridges._consume_trigger(str(reg)) is True
    assert not reg.exists()

    target_dir = tmp_path / "real_dir"
    target_dir.mkdir()
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(target_dir)
    bridges._ensure_dir(str(dir_link))
    assert dir_link.is_symlink()


def test_build_child_env_and_executable_check(
    bridges: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BASH_ENV", "/evil")
    monkeypatch.setenv("PYTHONPATH", "/evil")
    monkeypatch.setenv("NODE_OPTIONS", "--require=/evil")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("PATH", f"/usr/bin:relative:./dot:/tmp/a\u202eb:{tmp_path}")
    monkeypatch.setenv("STAYTURGID_TEST_KEEP", "ok")

    env = bridges._build_child_env(str(tmp_path / "home"), "/data/data/com.termux/files/usr", str(tmp_path / "sd"))
    assert "BASH_ENV" not in env
    assert "PYTHONPATH" not in env
    assert "NODE_OPTIONS" not in env
    assert "LD_PRELOAD" not in env
    assert env["PATH"] == f"/usr/bin:{tmp_path}"
    assert env["STAYTURGID_TEST_KEEP"] == "ok"

    monkeypatch.setenv("LD_PRELOAD", "/data/data/com.termux/files/usr/lib/libtermux-exec.so")
    env2 = bridges._build_child_env(str(tmp_path / "home"), "/data/data/com.termux/files/usr", str(tmp_path / "sd"))
    assert env2["LD_PRELOAD"] == "/data/data/com.termux/files/usr/lib/libtermux-exec.so"

    exe = tmp_path / "script.py"
    exe.write_text("#!/bin/sh\necho ok\n", encoding="ascii")
    exe.chmod(0o755)
    sym = tmp_path / "link.py"
    sym.symlink_to(exe)
    assert bridges._is_executable_regular_file(str(exe)) is True
    assert bridges._is_executable_regular_file(str(sym)) is False
    assert bridges._is_executable_regular_file(_StrSub(str(exe))) is False
    non_exe = tmp_path / "non_exe.py"
    non_exe.write_text("x\n", encoding="ascii")
    assert bridges._is_executable_regular_file(str(non_exe)) is False


def test_run_repair_script_bounds_timeout_and_decode(bridges: ModuleType, tmp_path: Path) -> None:
    noisy = tmp_path / "noisy.sh"
    noisy.write_text(
        "#!/bin/sh\nprintf '\\377\\376'\nhead -c 5000 /dev/zero | tr '\\0' 'x'\n",
        encoding="ascii",
    )
    noisy.chmod(0o755)
    rc, out, _err, trunc = bridges._run_repair_script(
        str(noisy), timeout=5, max_output_bytes=128, max_drain_bytes=16384
    )
    assert rc == 0
    assert trunc is True
    assert len(out) <= 128
    assert "\ufffd" in out

    with pytest.raises(RuntimeError):
        bridges._run_repair_script(str(noisy), timeout=5, max_output_bytes=64, max_drain_bytes=1024)

    sleeper = tmp_path / "sleep.sh"
    sleeper.write_text("#!/bin/sh\nsleep 30\n", encoding="ascii")
    sleeper.chmod(0o755)
    with pytest.raises(subprocess.TimeoutExpired):
        bridges._run_repair_script(str(sleeper), timeout=0.2)

    with pytest.raises(ValueError):
        bridges._run_repair_script(str(noisy), timeout=float("nan"))
    bad_timeout: Any = True
    with pytest.raises(ValueError):
        bridges._run_repair_script(str(noisy), timeout=bad_timeout)


def test_run_repair_step_and_main_guard(bridges: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stg = tmp_path / "stg"
    sd = tmp_path / "sd"
    (stg / "bin").mkdir(parents=True)
    (sd / "run").mkdir(parents=True)

    assert bridges._run_repair_step(str(stg), str(sd)) is False

    trig = sd / "run" / "repair_now"
    trig.write_text("", encoding="ascii")
    assert bridges._run_repair_step(str(stg), str(sd)) is True
    assert not trig.exists()
    log_text = (stg / "logs" / "repair-bridge.log").read_text(encoding="utf-8")
    assert "trigger seen" in log_text and "missing" in log_text

    script = stg / "bin" / "stayturgid_repair.py"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    script.chmod(0o755)
    trig.write_text("", encoding="ascii")
    assert bridges._run_repair_step(str(stg), str(sd)) is True
    assert "repair complete" in (stg / "logs" / "repair-bridge.log").read_text(encoding="utf-8")

    script.write_text("#!/bin/sh\nexit 7\n", encoding="ascii")
    script.chmod(0o755)
    trig.write_text("", encoding="ascii")
    assert bridges._run_repair_step(str(stg), str(sd)) is True
    assert "repair complete (rc=7)" in (stg / "logs" / "repair-bridge.log").read_text(encoding="utf-8")

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; print('READY', flush=True); time.sleep(5)", "bridges"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert proc.stdout is not None and proc.stdout.readline() == b"READY\n"
        (stg / "run").mkdir(parents=True, exist_ok=True)
        (stg / "run" / "bridge.pid").write_text(str(proc.pid), encoding="ascii")
        monkeypatch.setattr(bridges, "HOME", str(tmp_path))
        monkeypatch.setattr(bridges, "PREFIX", str(tmp_path))
        monkeypatch.setattr(bridges, "STG", str(stg))
        monkeypatch.setattr(bridges, "SD", str(sd))
        monkeypatch.setattr(sys, "argv", ["stayturgid_bridges.py", "--mode", "repair"])
        assert bridges.main() == 0
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


def _build_wave2_leak_and_smuggling_probes() -> list[tuple[str, str, str]]:
    """Return (case_id, raw_input, must_not_appear) tuples covering all Batch 72 Wave 2 vectors."""
    tok = _join("w2", "Synth", "Sec", "98765")
    hdr_a = _join("Author", "ization")
    hdr_pa = _join("Proxy-", "Author", "ization")
    red = "[REDACTED]"
    return [
        ("at_slash_bare_plain", _join("u_rev", ":", tok, "@/repo"), tok),
        ("at_slash_bare_pct40_raw", _join("u_rev", ":", tok, "%40/repo"), tok),
        ("at_slash_bare_pct40_pct2f", _join("u_rev", ":", tok, "%40%2Frepo"), tok),
        ("at_slash_bare_pct2540_pct252f", _join("u_rev", ":", tok, "%2540%252Frepo"), tok),
        ("at_slash_bare_scheme", _join("ht", "tps://", "u_rev", ":", tok, "@/repo"), tok),
        ("at_slash_bare_empty_user", _join(":", tok, "@/repo"), tok),
        ("slash_only_pw_mid", _join("ht", "tps://", "user", ":p/w", tok, "@host.example/p"), tok),
        ("slash_only_pw_lead", _join("ht", "tps://", "user", ":/", tok, "@host.example/p"), tok),
        ("slash_only_pw_multi", _join("ht", "tps://", "user", ":a/b/", tok, "@host.example/p"), tok),
        ("slash_only_pw_digits", _join("ht", "tps://", "user", ":1234/", tok, "@host.example/p"), tok),
        ("slash_only_pw_trail", _join("ht", "tps://", "user", ":", tok, "/@host.example/p"), tok),
        ("slash_only_pw_at_slash", _join("ht", "tps://", "user", ":/", tok, "@/repo"), tok),
        ("slash_only_pw_encoded", _join("https%3A%2F%2F", "user", "%3Ap%2F", tok, "%40host.example%2Fp"), tok),
        ("empty_user_slash_pw_lead", _join("ht", "tps://", ":/", tok, "@host.example/p"), tok),
        ("empty_user_slash_pw_mid", _join("ht", "tps://", ":p/", tok, "@host.example/p"), tok),
        ("empty_user_slash_pw_trail", _join("ht", "tps://", ":", tok, "/@host.example/p"), tok),
        ("q_pct255f_raw_eq", _join("https://example.com/?api%255f", "key=", tok), tok),
        ("q_pct255f_pct3d", _join("https://example.com/?api%255f", "key%3d", tok), tok),
        ("q_pct255f_pct253d", _join("https://example.com/?api%255f", "key%253d", tok), tok),
        ("q_pct255f_access_tok", _join("https://example.com/?access%255f", "token=", tok), tok),
        ("bare_pct2523_id_raw_eq", _join("https://example.com%2523id_", "token=", tok), tok),
        ("bare_pct2523_id_pct3d", _join("https://example.com%2523id_", "token%3d", tok), tok),
        ("bare_pct2523_id_pct253d", _join("https://example.com%2523id_", "token%253d", tok), tok),
        ("bare_pct253f_tok_pct253d", _join("https://example.com%253f", "token%253d", tok), tok),
        ("bare_pct253b_jsess", _join("https://example.com%253b", "jsessionid%253d", tok), tok),
        ("auth_hawk", _join(hdr_a, ': Hawk id="u1", ts="1", nonce="n1", ', 'mac="', tok, '"'), tok),
        ("auth_hawk_unquoted", _join(hdr_a, ": Hawk id=u1, ts=1, nonce=n1, ", "mac=", tok), tok),
        ("auth_hawk_smuggled", _join(hdr_a, ": Hawk ", red, ', mac="', tok, '"'), tok),
        (
            "auth_hawk_json_escaped",
            _join('{\\"', hdr_a, '\\": \\"Hawk id=\\\\\\"u1\\\\\\", ', 'mac=\\\\\\"', tok, '\\\\\\"\\"}'),
            tok,
        ),
        ("pauth_hawk", _join(hdr_pa, ': Hawk id="u1", ts="1", nonce="n1", ', 'mac="', tok, '"'), tok),
        ("st_hawk_quoted", _join('Hawk id="u1", ts="1", nonce="n1", ', 'mac="', tok, '"'), tok),
        ("st_hawk_unquoted", _join("Hawk id=u1, ts=1, nonce=n1, ", "mac=", tok), tok),
        ("auth_digest_bare", _join(hdr_a, ": Digest ", tok), tok),
        ("auth_digest_smuggled", _join(hdr_a, ": Digest ", red, " ", tok), tok),
        ("q_key_query", _join("https://example.com/api?", "key=", tok), tok),
        ("q_key_amp", _join("https://example.com/api?a=1&", "key=", tok, "&b=2"), tok),
        ("q_key_pct3f_pct3d", _join("https://example.com/api%3f", "key%3d", tok), tok),
        ("q_key_pct253f_pct253d", _join("https://example.com/api%253f", "key%253d", tok), tok),
        ("q_key_bare", _join("key", "=", tok), tok),
        ("q_key_upper", _join("https://example.com/api?", "KEY=", tok), tok),
        ("q_key_frag", _join("https://example.com/api#", "key=", tok), tok),
        ("red_smug_bare_auth_bearer", _join("Bearer ", red, " ", tok), tok),
        ("red_smug_bare_auth_basic", _join("Basic ", red, " ", tok), tok),
        ("red_smug_bare_auth_hdr", _join(hdr_a, ": ", red, " ", tok), tok),
        ("red_smug_bare_auth_hdr_bearer", _join(hdr_a, ": Bearer ", red, " ", tok), tok),
        ("red_smug_bare_auth_hdr_basic", _join(hdr_a, ": Basic ", red, " ", tok), tok),
        ("red_smug_bare_auth_glued_bearer", _join("Bearer ", red, tok), tok),
        ("red_smug_bare_auth_glued_basic", _join("Basic ", red, tok), tok),
        ("red_smug_auth_quote_dbl", _join(hdr_a, ': "', red, '" ', tok), tok),
        ("red_smug_auth_quote_sgl", _join(hdr_a, ": '", red, "' ", tok), tok),
        ("red_smug_auth_quote_bearer", _join(hdr_a, ': Bearer "', red, '" ', tok), tok),
        ("red_smug_auth_quote_glued", _join(hdr_a, ': "', red, '"', tok), tok),
        ("red_smug_pauth_quote", _join(hdr_pa, ': "', red, '" ', tok), tok),
        ("red_smug_dbl_slash_url", _join("https://api.example/?", "token=//", red, tok), tok),
        ("red_smug_dbl_slash_tail", _join("https://api.example/?", "token=", red, "//", tok), tok),
        ("red_smug_dbl_slash_bare", _join("token=//", red, tok), tok),
        ("red_smug_dbl_slash_bare_tail", _join("token=", red, "//", tok, "&a=1"), tok),
        ("red_smug_next_at_glued", _join("https://good.example/?next=", red, "u:", tok, "@evil.example/p"), tok),
        ("red_smug_next_at_proto_rel", _join("https://good.example/?next=//", red, ":", tok, "@evil.example/p"), tok),
        ("red_smug_next_at_bare_param", _join("https://good.example/?next=u:", tok, "@evil.example/p"), tok),
        ("red_smug_next_at_nested_scheme", _join("https://good.example/?next=ht", "tps://", red, "@u:", tok, "@evil.example/p"), tok),
        ("red_smug_next_at_double_at", _join("https://good.example/?next=", red, "@", tok, "@evil.example/p"), tok),
        ("red_smug_next_at_enc", _join("https://good.example/?next=u%3A", tok, "%40evil.example"), tok),
        ("red_smug_next_at_enc25", _join("https://good.example/?next=u%253A", tok, "%2540evil.example"), tok),
        ("red_smug_json_auth_plain", _join('{"', hdr_a, '": "', red, " ", tok, '"}'), tok),
        ("red_smug_json_auth_escaped", _join('{\\"', hdr_a, '\\": \\"', red, " ", tok, '\\"}'), tok),
        ("red_smug_json_auth_esc_bearer", _join('{\\"', hdr_a, '\\": \\"Bearer ', tok, '\\"}'), tok),
        ("red_smug_json_auth_esc_red_bearer", _join('{\\"', hdr_a, '\\": \\"Bearer ', red, " ", tok, '\\"}'), tok),
        ("red_smug_dbl_brack_hdr_close", _join(hdr_a, ": ", red, "] ", tok), tok),
        ("red_smug_dbl_brack_hdr_wrap", _join(hdr_a, ": [", red, "] ", tok), tok),
        ("red_smug_dbl_brack_kv_wrap", _join("token=[", red, "]", tok), tok),
        ("red_smug_dbl_brack_kv_wrap_sp", _join("token=[", red, "] ", tok), tok),
        ("red_smug_dbl_brack_kv_close", _join("token=", red, "]", tok), tok),
        ("red_smug_dbl_brack_bearer", _join(hdr_a, ": Bearer [", red, "]", tok), tok),
        ("red_smug_dbl_brack_basic", _join("Basic [", red, "]", tok), tok),
        ("red_smug_at_slash_bare", _join(red, ":", tok, "@/repo"), tok),
        ("red_smug_at_slash_scheme", _join("ht", "tps://", red, ":", tok, "@/repo"), tok),
        ("red_smug_at_slash_bracketed", _join("msg=[", red, ":", tok, "@/repo]"), tok),
        ("red_smug_at_slash_double_wrap", _join("[", red, "]:", tok, "@/repo"), tok),
        ("red_smug_at_slash_next_at", _join("ht", "tps://", red, "@u:", tok, "@/repo"), tok),
        ("red_smug_kv_json_esc", _join('{\\"pass', 'word\\": \\"', tok, '\\"}'), tok),
        ("red_smug_multiline_hdr", _join(hdr_a, ": Bearer\n  ", tok), tok),
        ("red_smug_crlf_hdr", _join(hdr_a, ": Bearer\r\n  ", tok), tok),
        ("red_smug_multiline_red", _join(hdr_a, ": ", red, "\n  ", tok), tok),
    ]


@pytest.mark.parametrize(("case_id", "raw", "leaked"), _build_wave2_leak_and_smuggling_probes())
def test_wave2_leak_and_smuggling_regressions(bridges: ModuleType, case_id: str, raw: str, leaked: str) -> None:
    once = _assert_sanitized_idempotent(bridges, raw, leaked)
    assert out_has_no_extra_dbr(raw, once), case_id
    assert once != raw, case_id


def out_has_no_extra_dbr(raw: str, once: str) -> bool:
    return "]]" not in once or "]]" in raw


def test_wave2_preservation_regressions(bridges: ModuleType) -> None:
    samples = [
        "https://example.com:8443/@alice/posts?page=2",
        "http://localhost:8080/users/alice@example.com",
        "public_key=ssh-ed25519 sort_key=name key_path=/etc/ssl/cert.pem",
        "mailto:alice@example.com",
        "https://example.com/?email=mailto:alice@example.com",
        "owner:alice@example.com",
        "Basic authentication required",
        "Hawk bird flying",
        "msg=[Authorization: Bearer [REDACTED]]",
        '{"Authorization": "[REDACTED]"}',
        '{\\"Authorization\\": \\"[REDACTED]\\"}',
        "Authorization: Bearer [REDACTED] status=401",
        "Authorization: Bearer [REDACTED] X-Next: 1",
    ]
    for sample in samples:
        assert bridges.sanitize_diagnostic(sample) == sample


def test_wave2_redos_50k_and_100k_linear_scaling(bridges: ModuleType) -> None:
    cases_50k = [
        ("https_bare_at_50k", "https://@" * 5555),
        ("https_a_at_50k", "https://a@" * 5000),
        ("https_ats_up_4k", _join("ht", "tps://", "u:p@") * 4000),
        ("kv_tok_5000", "token=" * 5000),
        ("kv_tok_val_5000", "token=a&" * 5000),
        ("50k_pem_hdr", _join("-----BEGIN ", "PRIVATE ", "KEY-----") * 2000),
        ("50k_query", "https://example.com/?" + "a=1&" * 12500),
        ("50k_auth_nl", _join("Author", "ization: Bearer ", "t0k\n") * 2000),
        ("auth_red_50k", "Authorization: Bearer [REDACTED] " * 1515),
        ("50k_basic", "Basic " * 8000),
        ("50k_at_slash", "@/" * 25000),
        ("50k_red_span", "[REDACTED]" * 5000),
        ("50k_dbl_brack", "token=[[REDACTED]]" * 2800),
        ("50k_slash_pw", _join("ht", "tps://", "user:p/w") * 3200),
        ("50k_hawk", "Hawk " * 10000),
        ("50k_pct_kv", "token=" + "%2526" * 10000),
        ("50k_json_esc", r'{\"token\": \"' + "a" * 50000),
        ("50k_cookie", "Cookie: " + "a=b; " * 10000),
    ]
    for label, payload in cases_50k:
        start = time.monotonic()
        bridges.sanitize_diagnostic(payload)
        elapsed = time.monotonic() - start
        assert elapsed < 0.1, f"{label} took {elapsed:.4f}s (len={len(payload)})"

    for base_label, p_half, p_full in (
        ("https_bare_at", "https://@" * 5555, "https://@" * 11111),
        ("auth_red_2700", "Authorization: Bearer [REDACTED] " * 1350, "Authorization: Bearer [REDACTED] " * 2700),
    ):
        t1 = time.monotonic()
        bridges.sanitize_diagnostic(p_half)
        d1 = max(time.monotonic() - t1, 1e-6)
        t2 = time.monotonic()
        bridges.sanitize_diagnostic(p_full)
        d2 = time.monotonic() - t2
        assert d2 < 0.25 and d2 < d1 * 3.5, f"{base_label} non-linear: half={d1:.4f}s full={d2:.4f}s"


@pytest.mark.parametrize(
    "err",
    [errno.EIO, errno.ENOSPC, errno.EACCES],
)
def test_write_pidfile_fsync_reraises_unexpected_oserror(
    bridges: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    stg = tmp_path / "stg"
    run_dir = stg / "run"
    run_dir.mkdir(parents=True)
    pf = run_dir / "bridge.pid"
    pf.write_text("42", encoding="ascii")

    def _fail_fsync(_fd: int) -> None:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(os, "fsync", _fail_fsync)
    with pytest.raises(OSError) as exc_info:
        bridges._write_pidfile(str(stg), "bridge.pid")
    assert exc_info.value.errno == err
    assert pf.read_text(encoding="ascii") == "42"
    assert list(run_dir.glob("*.tmp")) == []


@pytest.mark.parametrize(
    "err",
    [
        err
        for err in (
            errno.EINVAL,
            errno.EROFS,
            errno.EBADF,
            getattr(errno, "ENOTSUP", None),
            getattr(errno, "EOPNOTSUPP", None),
        )
        if err is not None
    ],
)
def test_write_pidfile_fsync_ignores_unsupported_errnos(
    bridges: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, err: int
) -> None:
    stg = tmp_path / "stg"

    def _unsupported_fsync(_fd: int) -> None:
        raise OSError(err, os.strerror(err))

    monkeypatch.setattr(os, "fsync", _unsupported_fsync)
    bridges._write_pidfile(str(stg), "bridge.pid")
    pf = stg / "run" / "bridge.pid"
    assert pf.read_text(encoding="ascii") == str(os.getpid())
    assert stat.S_IMODE(pf.stat().st_mode) == 0o600


def test_no_asserts_in_production_module() -> None:
    tree = ast.parse(BRIDGES_PATH.read_text(encoding="utf-8"), filename=str(BRIDGES_PATH))
    assert not [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
