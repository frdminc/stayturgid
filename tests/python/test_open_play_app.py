"""Unit tests for control/tools/play/open_play_app.py hardening and sanitize_diagnostic."""

from __future__ import annotations

import base64
import importlib.util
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
SCRIPT = REPO / "control/tools/play/open_play_app.py"


def _join(*parts: str) -> str:
    return "".join(parts)


CANARY = _join("Z9X8", "C7V6", "B5N4", "M3L2", "K1")
CANARY2 = _join("Q1W2", "E3R4", "T5Y6", "U7I8", "O9")
RED = "[REDACTED]"


def _load_mod() -> ModuleType:
    spec = importlib.util.spec_from_file_location("open_play_app_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


open_play_app: Any = _load_mod()


def _der_pkcs8_b64() -> str:
    raw = b"\x30\x82\x00\x40\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7" + b"\x41" * 44
    return base64.b64encode(raw).decode("ascii")


def _der_ed25519_b64() -> str:
    raw = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20" + b"\x43" * 32
    return base64.b64encode(raw).decode("ascii")


def _der_x25519_b64() -> str:
    raw = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20" + b"\x44" * 32
    return base64.b64encode(raw).decode("ascii")


def _core_probes() -> list[tuple[str, str, list[str]]]:
    der_pkcs8 = _der_pkcs8_b64()
    ed25519_der = _der_ed25519_b64()
    x25519_der = _der_x25519_b64()
    a_fill = _join("QUFB", "QUFB", "QUFB", "QUFB")
    c_fill = _join("Q0ND", "Q0ND", "Q0ND", "Q0ND")
    d_fill = _join("RERE", "RERE", "RERE", "RERE")
    hex_mac = _join("dead", "beef", "0123", "4567", "89ab", "cdef", "0123", "4567", "89ab", "cdef")
    hex_mac_sub = _join("dead", "beef", "0123", "4567", "89ab", "cdef")
    resp_hex = _join("6629", "fae4", "9393", "a053", "9745", "0978", "507c", "4ef1")
    return [
        (
            "openai_sk",
            _join("err ", "s", "k-", "proj-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456")],
        ),
        (
            "openai_sk_legacy",
            _join("err ", "s", "k-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456")],
        ),
        (
            "anthropic_sk",
            _join("err ", "s", "k-", "ant-api03-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456")],
        ),
        (
            "google_aiza",
            _join("key=", "AI", "za", "SyAbCdEf", "GhIjKlMn", "OpQrStUv", "WxYz0123456"),
            [_join("SyAbCdEf", "GhIjKlMn", "OpQrStUv", "WxYz0123456")],
        ),
        (
            "gitlab_pat",
            _join("tok ", "gl", "pat-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx")],
        ),
        (
            "gh_pat",
            _join("gh ", "gh", "p_", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz1234567890"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz1234567890")],
        ),
        (
            "hf_tok",
            _join("hf ", "h", "f_", "AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz123456")],
        ),
        (
            "jwt",
            _join(
                "hdr ",
                "eyJ",
                "hbGciOiJIUzI1NiJ9",
                ".",
                "eyJ",
                "zdWIiOiIxMjM0NTY3ODkwIn0",
                ".",
                "SflKxwRJ",
                "SMeKKF2Q",
                "T4fwpMeJf36POk6y",
            ),
            [_join("SflKxwRJ", "SMeKKF2Q", "T4fwpMeJf36POk6y"), _join("zdWIiOiI", "xMjM0NTY3ODkwIn0")],
        ),
        ("cookie_hdr", _join("Coo", "kie: sid=", CANARY, "; other=val\nNext: ok"), [CANARY]),
        ("set_cookie_hdr", _join("Set-Coo", "kie: session=", CANARY, "; HttpOnly; Path=/"), [CANARY]),
        (
            "pem_pgp",
            _join("-----BEGIN ", "PRIVATE KEY-----\nMII", CANARY, "AAAA\n-----END ", "PRIVATE KEY-----"),
            [CANARY],
        ),
        (
            "pgp_priv",
            _join("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\nlQ", CANARY, "\n-----END ", "PGP PRIVATE KEY BLOCK-----"),
            [CANARY],
        ),
        ("pem_truncated", _join("-----BEGIN ", "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC", CANARY), [CANARY]),
        (
            "pem_escaped",
            _join('{"k":"-----BEGIN ', "RSA PRIVATE KEY-----\\nMII", CANARY, "\\n-----END ", 'RSA PRIVATE KEY-----"}'),
            [CANARY],
        ),
        (
            "ppk_headered",
            _join(
                "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n",
                "AAAA",
                CANARY,
                "BBBB\nPrivate-MAC: ",
                hex_mac,
            ),
            [CANARY, hex_mac_sub],
        ),
        ("ppk_hash_only", _join("Private-Hash: ", hex_mac), [hex_mac_sub]),
        ("ppk_mac_only", _join("Private-MAC: ", hex_mac), [hex_mac_sub]),
        (
            "ppk_headerless_esc",
            _join(
                "Private-Lines: 2\\nAAAA",
                CANARY,
                "BBBBCCCC\\nDDDD",
                CANARY,
                "EEEEFFFF\\nPrivate-MAC: ",
                hex_mac_sub,
            ),
            [CANARY, hex_mac_sub],
        ),
        (
            "age_secret_upper",
            _join("AGE-SECRET-", "KEY-1", "QPZRY9X8", "GF2TVDW0", "S3JN54KHCE6MUA7L"),
            [_join("QPZRY9X8", "GF2TVDW0", "S3JN")],
        ),
        (
            "age_secret_lower_20",
            _join("age-secret-", "key-1", "qpzry9x8", "gf2tvdw0", "s3jn"),
            [_join("qpzry9x8", "gf2tvdw0", "s3jn")],
        ),
        ("der_pkcs8_80", f"key={der_pkcs8}", [a_fill]),
        ("der_b64_ed25519", f"key={ed25519_der}", [c_fill]),
        ("der_b64_x25519", f"key={x25519_der}", [d_fill]),
        ("http_userinfo_pct", _join("https://user%3A", CANARY, "%40extra@example.com/path"), [CANARY]),
        ("at_slash_bare_pct_uri", _join("https://", CANARY, "/@example.com/path"), [CANARY]),
        ("at_slash_bare_pct_uri2", _join("https://user:", CANARY, "%2Ffoo@example.com/path"), [CANARY]),
        ("at_slash_bare_pct_uri3", _join(CANARY, "/@example.com"), [CANARY]),
        ("at_slash_bare_pct_uri4", _join("https://user:", CANARY, "@example.com%2Fpath"), [CANARY]),
        ("at_slash_pct_localhost", _join("https://", CANARY, "%2F@localhost/path"), [CANARY]),
        ("enc1", _join("https%3A%2F%2Fuser%3A", CANARY, "%40example.com%2Fpath"), [CANARY]),
        ("enc2", _join("https%253A%252F%252Fuser%253A", CANARY, "%2540example.com%252Fpath"), [CANARY]),
        ("enc2_mixed_colon_at1", _join("https%253A%252F%252Fuser:", CANARY, "%2540example.com"), [CANARY]),
        ("enc2_mixed_colon_at2", _join("https%253A%252F%252Fuser%253A", CANARY, "@example.com"), [CANARY]),
        ("enc2_mixed_colon_at3", _join("https://user%3A", CANARY, "%2540example.com"), [CANARY]),
        ("enc2_mixed_colon_at4", _join("https://user%253A", CANARY, "%40example.com"), [CANARY]),
        (
            "digest",
            _join(
                "Auth",
                'orization: Digest username="alice", realm="test@host", nonce="',
                CANARY,
                '", uri="/", response="',
                resp_hex,
                '"',
            ),
            [CANARY, resp_hex, "alice"],
        ),
        (
            "aws4_auth",
            _join(
                "Auth",
                "orization: AWS4-HMAC-SHA256 Credential=",
                "AK",
                "IA/",
                CANARY,
                ", SignedHeaders=host, Signature=",
                "dead",
                "beef1234",
            ),
            [CANARY, _join("dead", "beef1234")],
        ),
        (
            "aas_token",
            _join("tok=", "aas_", "et/", "AbCdEfGh", "IjKlMnOp", "QrStUvWx1234"),
            [_join("AbCdEfGh", "IjKlMnOp", "QrStUvWx1234")],
        ),
    ]


def _webhook_probes() -> list[tuple[str, str, list[str]]]:
    return [
        ("discord_short_id", _join("https://discord.com/api/", "webhooks/1/", CANARY), [CANARY]),
        (
            "discord_22_id",
            _join("https://discord.com/api/v10/", "webhooks/1234567890123456789012/", CANARY),
            [CANARY],
        ),
        ("discordapp_canary", _join("https://canary.discordapp.com/api/", "webhooks/99/", CANARY), [CANARY]),
        ("discord_pct", _join("https%3A%2F%2Fdiscord.com%2Fapi%2F", "webhooks%2F123%2F", CANARY), [CANARY]),
        ("slack_short", _join("https://hooks.slack.com/", "services/T1/B2/", CANARY), [CANARY]),
        ("slack_gov", _join("https://hooks.slack-gov.com/", "services/T12345678/B12345678/", CANARY), [CANARY]),
        ("slack_gov_short", _join("https://hooks.slack-gov.com/", "services/T1/B2/", CANARY), [CANARY]),
        ("slack_workflows", _join("https://hooks.slack.com/", "workflows/T1/A2/3/", CANARY), [CANARY]),
        (
            "teams",
            _join("https://contoso.webhook.office.com/", "webhookb2/", CANARY, "@tenant/IncomingWebhook/a/b"),
            [CANARY],
        ),
        ("telegram", _join("https://api.telegram.org/", "bot123456:", CANARY, "/sendMessage"), [CANARY]),
    ]


def _ovh_probes() -> list[tuple[str, str, list[str]]]:
    sig_hex = _join("0123456789", "abcdef0123", "456789abcd", "ef01234567")
    return [
        ("ovh_consumer_key", _join("ovh_consumer_", "key=", CANARY), [CANARY]),
        ("ovh_cons_key_q", _join("ovh_cons_", 'key="', CANARY, '"'), [CANARY]),
        ("ovh_cons_key_sq", _join("ovh_cons_", "key='", CANARY, "'"), [CANARY]),
        ("ovh_cons_key_query", _join("https://api.ovh.com/1.0/me?ovh_cons_", "key=", CANARY, "&foo=1"), [CANARY]),
        ("ovh_app_key", _join("OVH_APP_", "KEY=", CANARY), [CANARY]),
        ("ovh_application_secret", _join('{"ovh_application_', 'secret": "', CANARY, '"}'), [CANARY]),
        ("ovh_hdr", _join("X-Ovh-", "Consumer: ", CANARY), [CANARY]),
        ("ovh_sig_val", _join("sig ", "$1$", sig_hex), [sig_hex]),
    ]


def _extra_probes() -> list[tuple[str, str, list[str]]]:
    scheme = _join("ht", "tps://")
    tok_w = _join("tok", "en")
    auth_h = _join("Auth", "orization")
    xauth_h = _join("X-Auth-", "Token")
    br = _join("Bea", "rer")
    bs = _join("Ba", "sic")
    bs_b64 = _join("dXNlc", "jpwYX", "NzMTIz")
    return [
        ("red_smug_url_colon", _join(scheme, RED, ":", CANARY, "@example.com/path"), [CANARY]),
        ("red_smug_url_concat", _join(scheme, RED, CANARY, "@example.com/path"), [CANARY]),
        ("red_smug_url_at", _join(scheme, RED, "@", CANARY, "@example.com/path"), [CANARY]),
        ("red_smug_bearer", _join(auth_h, ": ", br, " ", RED, CANARY), [CANARY]),
        ("red_smug_kv", _join(tok_w, "=", RED, CANARY), [CANARY]),
        ("red_smug_cookie", _join("Coo", "kie: a=", RED, CANARY), [CANARY]),
        ("red_smug_cookie_semi", _join("Coo", "kie: ", RED, "; a=", CANARY), [CANARY]),
        ("red_smug_json", _join('{"', tok_w, '":"', RED, CANARY, '"}'), [CANARY]),
        ("eq_dbl_slash_red_red_sp", _join("url=//", RED, ":", CANARY, "@example.com ok"), [CANARY]),
        ("eq_dbl_slash_red_red_sp2", _join("url=//", CANARY, ":", CANARY, "@example.com ok"), [CANARY]),
        ("eq_dbl_slash_red_red_sp3", _join(tok_w, "=//", CANARY, "/other ok"), [CANARY]),
        ("dbl_slash_eq_red_sp", _join("//", tok_w, "=", CANARY, " ok"), [CANARY]),
        ("dbl_slash_eq_red_sp2", _join(scheme, "//=", CANARY, "@example.com ok"), [CANARY]),
        ("dbl_slash_eq_red_sp3", _join(scheme, "example.com//", tok_w, "=", CANARY, " ok"), [CANARY]),
        ("dbl_slash_eq_red_sp4", _join(scheme, "x=", RED, " ", CANARY), [CANARY]),
        ("dbl_slash_eq_red_sp5", _join("//x=", RED, " ", CANARY), [CANARY]),
        ("dbl_slash_eq_red_sp6", _join("// =", RED, " ", CANARY), [CANARY]),
        ("dbl_slash_eq_red_sp7", _join(scheme, "//=", RED, " ", CANARY), [CANARY]),
        ("dbl_slash_eq_red_sp8", _join("///=", RED, " ", CANARY, "@example.com/p"), [CANARY]),
        ("dbl_slash_eq_red_sp9", _join("foo//=", RED, " ", CANARY), [CANARY]),
        ("dbl_slash_eq_red_sp10", _join(scheme, "u/x=", RED, " ", CANARY, "@example.com/p"), [CANARY]),
        ("dbl_slash_eq_red_sp11", _join(scheme, '="', RED, '" ', CANARY), [CANARY]),
        ("dbl_slash_eq_red_sp12", _join("//= ", CANARY), [CANARY]),
        ("slash_only_pw_bare", _join(CANARY, ":/@example.com"), [CANARY]),
        ("slash_only_pw_url", _join(scheme, CANARY, ":/@example.com"), [CANARY]),
        ("slash_only_pw_url2", _join(scheme, "user:", CANARY, "/@example.com"), [CANARY]),
        ("slash_only_pw_bare_colon1", _join("u/", CANARY, ":", RED, "@example.com/p"), [CANARY]),
        ("slash_only_pw_bare_colon_pct", _join("u/", CANARY, "%3a", RED, "@example.com/p"), [CANARY]),
        ("slash_only_pw_bare_colon_sp", _join("u/", CANARY, ": ", RED, "@example.com/p"), [CANARY]),
        ("slash_only_pw_nested_scheme", _join("u/", CANARY, "://", CANARY2, "@example.com/p"), [CANARY, CANARY2]),
        (
            "slash_only_pw_nested_url",
            _join(scheme, "u/", CANARY, "://", CANARY2, "@example.com/p"),
            [CANARY, CANARY2],
        ),
        ("red_at_bare_tok", _join(scheme, RED, "@", CANARY, "@example.com"), [CANARY]),
        ("red_at_bare_tok2", _join("sec", "ret=", RED, "@", CANARY), [CANARY]),
        ("red_at_bare_tok3", _join(RED, "@", CANARY, "@example.com"), [CANARY]),
        ("json_esc_token", _join('{\\"', tok_w, '\\":\\"', CANARY, '\\"}'), [CANARY]),
        ("json_esc_pw_quote", _join('{\\"pass', 'word\\":\\"a\\\\\\"', CANARY, '\\"}'), [CANARY]),
        ("json_esc_ovh", _join('{\\"ovh_consumer_', 'key\\":\\"', CANARY, '\\"}'), [CANARY]),
        ("json_esc_auth", _join('{\\"', auth_h, '\\":\\"', br, " ", CANARY, '\\"}'), [CANARY]),
        ("json_esc_cookie", _join('{\\"Coo', 'kie\\":\\"sid=', CANARY, '; b=2\\"}'), [CANARY]),
        ("query_sig", _join(scheme, "example.com/dl?sig=", CANARY, "&ttl=60"), [CANARY]),
        ("query_sig_amz", _join(scheme, "example.com/dl?X-Amz-Sig", "nature=", CANARY, "&X-Amz-Expires=60"), [CANARY]),
        ("query_sig_enc", _join("https%3A%2F%2Fexample.com%2Fdl%3Fsig%3D", CANARY, "%26ttl%3D60"), [CANARY]),
        (
            "query_sig_enc2",
            _join("https%253A%252F%252Fexample.com%252Fdl%253Fsig%253D", CANARY, "%2526ttl%253D60"),
            [CANARY],
        ),
        ("prose_auth_pw1", _join("authenticated with pass", "word ", CANARY), [CANARY]),
        ("prose_auth_pw2", _join("pass", "word is ", CANARY), [CANARY]),
        ("prose_auth_pw3", _join("pass", "word was '", CANARY, "'"), [CANARY]),
        ("prose_auth_pw4", _join("using pass", 'word "', CANARY, '"'), [CANARY]),
        ("prose_auth_pw5", _join("api ", "key is ", CANARY), [CANARY]),
        ("prose_auth_pw6", _join("sec", "ret is ", CANARY), [CANARY]),
        ("prose_basic", _join("got ", bs, " ", bs_b64), [bs_b64]),
        ("basic_underscore", _join("got ", bs, "_", CANARY), [CANARY]),
        ("basic_underscore_hdr", _join(auth_h, ": ", bs, "_", CANARY), [CANARY]),
        ("basic_underscore_b64", _join("err ", bs, "_", bs_b64), [bs_b64]),
        ("enc1_tok", _join(tok_w, "%3d", CANARY), [CANARY]),
        ("enc1_tok_hdr", _join(tok_w, "%3a%20", CANARY), [CANARY]),
        ("enc1_tok_json", _join("%22", tok_w, "%22%3a%22", CANARY, "%22"), [CANARY]),
        ("enc2_tok", _join(tok_w, "%253d", CANARY), [CANARY]),
        ("enc2_tok_json", _join("%2522", tok_w, "%2522%253a%2522", CANARY, "%2522"), [CANARY]),
        ("enc1_bearer", _join(br, "%20", CANARY), [CANARY]),
        ("enc1_bearer_plus", _join(br, "+", CANARY), [CANARY]),
        ("enc1_bearer_hdr", _join(auth_h, "%3a%20", br, "%20", CANARY), [CANARY]),
        ("enc2_bearer", _join(br, "%2520", CANARY), [CANARY]),
        ("enc2_bearer_hdr", _join(auth_h, "%253a%2520", br, "%2520", CANARY), [CANARY]),
        ("enc1_cookie", _join("Coo", "kie%3a%20sid=", CANARY), [CANARY]),
        (
            "enc1_cookie_full",
            _join("Coo", "kie%3a%20a%3d", CANARY, "%3b%20b%3d", CANARY2, "%26ok=1"),
            [CANARY, CANARY2],
        ),
        ("enc1_set_cookie", _join("Set-Coo", "kie%3a%20sid%3d", CANARY), [CANARY]),
        ("enc2_cookie", _join("Coo", "kie%253a%2520sid%253d", CANARY), [CANARY]),
        ("crlf_hdr_start_real", _join(auth_h, ": ", br, " ", CANARY, "\r\nX-Next: ok"), [CANARY]),
        ("crlf_hdr_start_lit", _join(auth_h, ": ", CANARY, "\\r\\nX-Next: ok"), [CANARY]),
        ("crlf_hdr_pct", _join("x%0d%0a", xauth_h, ": ", CANARY, "%0d%0ay"), [CANARY]),
        ("crlf_hdr_red_smug", _join(auth_h, ": ", RED, " ", CANARY), [CANARY]),
        ("crlf_hdr_red_next_secret", _join(auth_h, ": ", RED, " ", xauth_h, ": ", CANARY), [CANARY]),
        (
            "crlf_hdr_digest_real",
            _join(auth_h, ': Digest username="alice", nonce="', CANARY, '"\r\nX-Next: ok'),
            [CANARY],
        ),
    ]


_TRAIL_CLI: list[tuple[str, str, str, str]] = [
    (
        "curl_h_auth",
        _join("curl -H ", '"Auth', "orization: ", "Bea", "rer ", CANARY, '" https://example.com'),
        CANARY,
        "https://example.com",
    ),
    ("curl_u", _join("curl ", "-u ", "alice", ":", CANARY, " https://example.com"), CANARY, "https://example.com"),
    ("curl_user_eq", _join("curl ", "--user=", "alice", ":", CANARY, " --silent"), CANARY, "--silent"),
    ("cli_token", _join("cli --tok", "en ", CANARY, " --output out.json"), CANARY, "--output out.json"),
    ("cli_pw_eq", _join("cli --pass", "word=", CANARY, " --dry-run"), CANARY, "--dry-run"),
    ("cli_api_key", _join("cli --api-", "key ", CANARY, " --region us-east-1"), CANARY, "--region us-east-1"),
    ("env_prefix", _join("API_", "KEY=", CANARY, " cmd --arg val"), CANARY, "cmd --arg val"),
]

_ANSI_PROBES: list[tuple[str, str]] = [
    ("sgr", "\x1b[31mred\x1b[0m"),
    ("sgr_truecolor", "\x1b[38;2;255;0;0mcolor\x1b[0m"),
    ("dec_priv", "\x1b[?25lhide"),
    ("csi_8bit", "\x9b31mred\x9b0m"),
    ("osc_bel", "\x1b]0;title\x07ok"),
    ("osc_st", "\x1b]0;title\x1b\\ok"),
    ("osc_8bit", "\x9d0;title\x9cok"),
    ("osc8_link", "\x1b]8;;https://evil.test\x07click\x1b]8;;\x07"),
    ("osc52", "\x1b]52;c;AAAA\x07ok"),
    ("dcs", "\x1bP+q41\x1b\\ok"),
    ("dcs_8bit", "\x90+q41\x9cok"),
    ("apc", "\x1b_G123\x1b\\ok"),
    ("apc_8bit", "\x9fG123\x9cok"),
    ("pm", "\x1b^msg\x1b\\ok"),
    ("sos", "\x1bXmsg\x1b\\ok"),
    ("iso2022_jis", "\x1b$Bhello\x1b(B"),
    ("iso2022_ksc", "\x1b$(Chello\x1b(B"),
    ("iso2022_utf8", "\x1b%Gok"),
    ("iso2022_so_si", "\x0ehello\x0f"),
    ("ss2_ss3", "\x1bNa\x1bOb\x8ec\x8fd"),
    ("zwsp", "a\u200bb"),
    ("bidi_alm", "a\u061cb"),
    ("bidi_rlo", "a\u202eb\u202cc"),
    ("bidi_lri", "a\u2066b\u2069c"),
    ("bom_wj", "\ufeffa\u2060b\u00adc"),
    ("lone_surrogate", "a\ud800b"),
]


def _pres_probes() -> list[tuple[str, str, str]]:
    spki_pub = base64.b64encode(
        b"\x30\x82\x01\x22\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" + b"\x42" * 60
    ).decode("ascii")
    return [
        ("hf_helper", _join("running ", "h", "f_helper now"), _join("h", "f_helper")),
        (
            "prose_bearer",
            _join("Bea", "rer authentication is required for this endpoint"),
            _join("Bea", "rer authentication is required"),
        ),
        ("prose_tok", "The token is invalid or expired; please refresh", "The token is invalid or expired"),
        ("token_ttl", "config: token_ttl=3600 ok", "token_ttl=3600"),
        ("git_push_u", "git push -u origin master", "git push -u origin master"),
        ("pw_missing", "error: password is missing", "password is missing"),
        ("email_plain", "contact alice@example.com for help", "alice@example.com"),
        ("git_ssh", "git@github.com:org/repo.git", "git@github.com:org/repo.git"),
        ("spki_pubkey", f"key={spki_pub}", spki_pub[:24]),
    ]


def test_executable_mode_and_contracts() -> None:
    mode = stat.S_IMODE(SCRIPT.stat().st_mode)
    assert mode == 0o755
    assert callable(open_play_app.main)
    assert callable(open_play_app.sanitize_diagnostic)
    assert open_play_app.MAX_TARGET_LEN == 255
    assert open_play_app.MAX_PACKAGE_LEN == 255
    assert open_play_app.ADB_TIMEOUT_SECONDS == 30


@pytest.mark.parametrize(
    ("target", "resolved", "pkg"),
    [
        ("stock-android-device", "RFCX1234567", "com.example.app"),
        ("oneui-device", "100.0.0.11:5555", "org.fdroid.fdroid"),
        ("fireos-device", "192.0.2.55:5555", "com.android.vending"),
        ("emulator-5554", "emulator-5554", "a.b"),
        ("adb-RFCX1234-abc._adb-tls-connect._tcp", "adb-RFCX1234-abc._adb-tls-connect._tcp", "com.my_app.v2"),
        ("[::1]:5555", "[::1]:5555", "com.example.play_app"),
        ("2001:db8::1", "2001:db8::1", "com.example.tool"),
    ],
)
def test_main_valid_targets_and_packages(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
    resolved: str,
    pkg: str,
) -> None:
    calls: list[tuple[str, tuple[str, ...], dict[str, Any]]] = []

    def _fake_resolve(alias: str) -> str:
        assert alias == target
        return resolved

    def _fake_adb(serial: str, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((serial, args, kwargs))
        return subprocess.CompletedProcess(["adb", "-s", serial, *args], 0, stdout="", stderr="")

    monkeypatch.setattr(open_play_app.adb, "resolve_target", _fake_resolve)
    monkeypatch.setattr(open_play_app.adb, "adb", _fake_adb)

    rc = open_play_app.main([target, pkg])
    assert rc == 0
    expected_uri = f"market://details?id={pkg}"
    assert calls == [
        (
            resolved,
            ("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", expected_uri),
            {"check": False, "timeout": 30, "errors": "replace"},
        )
    ]
    out = capsys.readouterr().out
    assert out.strip() == f"Opened {expected_uri} on {resolved}"


@pytest.mark.parametrize(
    "bad_argv",
    [
        "dev com.example.app",
        b"dev",
        bytearray(b"dev"),
        memoryview(b"dev"),
        {"a": "b"},
        123,
        [],
        ["oneui-device"],
        ["oneui-device", "com.example.app", "extra"],
        [1, "com.example.app"],
        ["oneui-device", 2],
    ],
)
def test_main_rejects_invalid_argv(bad_argv: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert open_play_app.main(bad_argv) == 2
    err = capsys.readouterr().err
    assert err != ""


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "a" * 256,
        "-s",
        "--help",
        "dev\x00id",
        "dev\ud800id",
        "dev\u200bid",
        "dev\u202eid",
        "dev\u2028id",
        "dev\u2029id",
        "dev\x07id",
        "dev\x1b[31mid",
        "dev\nid",
        "dev\rid",
        "dev id",
        " dev",
        "dev ",
        "dev\xa0id",
        "dev\u3000id",
        "dev;id",
        "dev&id",
        "dev|id",
        "dev$(id)",
        "dev`id`",
        "dev<in",
        "dev>out",
        "dev\\x",
        'dev"x',
        "dev'x",
        "dev*",
        "dev?",
        "dev{a}",
        "dev[0]",
        "dev!",
        "dev#x",
        "dev~",
        "dev^",
        "dev%20",
        "dev..id",
        ".dev",
        "host:0",
        "host:65536",
        "host:abc",
        "host:",
        "[::1]:0",
        "[::1]:70000",
        "[bad]:5555",
        "[::1]",
    ],
)
def test_main_rejects_invalid_target(
    bad_target: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    called = False

    def _should_not_call(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("must not invoke resolve_target/adb")

    monkeypatch.setattr(open_play_app.adb, "resolve_target", _should_not_call)
    monkeypatch.setattr(open_play_app.adb, "adb", _should_not_call)
    assert open_play_app.main([bad_target, "com.example.app"]) == 2
    assert not called
    err = capsys.readouterr().err
    assert "\x00" not in err and "\x1b" not in err


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "a." + "b" * 254,
        "-com.example.app",
        "singleword",
        ".com.example",
        "com.example.",
        "com..example",
        "com.123.app",
        "com.my-app.v1",
        "com.example.app\x00x",
        "com.example.app\ud800",
        "com.example.app\u200b",
        "com.example.app\u202e",
        "com.example.app\u2028",
        "com.example.app\u2029",
        "com.example.app\x07",
        "com.example.app\x1b[31m",
        "com.example.app\n",
        "com.example.app ",
        " com.example.app",
        "com.example.app\xa0",
        "com.example.app&id=evil",
        "com.example.app;id",
        "com.example.app|id",
        "com.example.app$(id)",
        "com.example.app`id`",
        "com.example.app'x",
        'com.example.app"x',
        "com.example.app/path",
    ],
)
def test_main_rejects_invalid_package(
    bad_pkg: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    called = False

    def _should_not_call(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("must not invoke resolve_target/adb")

    monkeypatch.setattr(open_play_app.adb, "resolve_target", _should_not_call)
    monkeypatch.setattr(open_play_app.adb, "adb", _should_not_call)
    assert open_play_app.main(["oneui-device", bad_pkg]) == 2
    assert not called
    err = capsys.readouterr().err
    assert "\x00" not in err and "\x1b" not in err


def test_main_error_mapping_and_redaction(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    auth_hdr = _join("Auth", "orization: ", "Bea", "rer ", CANARY, "\x1b[31m")
    for exc in (
        OSError(auth_hdr),
        ValueError(auth_hdr),
        RuntimeError(auth_hdr),
        subprocess.SubprocessError(auth_hdr),
    ):
        monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t, _e=exc: (_ for _ in ()).throw(_e))
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert CANARY not in err and "\x1b" not in err

    for bad_serial in ("-bad", "bad;id", "bad\x1b[31m", 123):
        monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t, _s=bad_serial: _s)
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert "\x1b" not in err

    monkeypatch.setattr(open_play_app.adb, "resolve_target", lambda _t: "RFCX1234")
    for exc in (
        FileNotFoundError(auth_hdr),
        PermissionError(auth_hdr),
        subprocess.TimeoutExpired(["adb"], 30, stderr=auth_hdr),
        subprocess.SubprocessError(auth_hdr),
        RuntimeError(auth_hdr),
        ValueError(auth_hdr),
    ):
        monkeypatch.setattr(open_play_app.adb, "adb", lambda *a, _e=exc, **kw: (_ for _ in ()).throw(_e))
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert CANARY not in err and "\x1b" not in err

    from types import SimpleNamespace

    bad_results: list[Any] = [
        None,
        object(),
        SimpleNamespace(returncode=True, stdout="", stderr=auth_hdr),
        subprocess.CompletedProcess(["adb"], 1, stdout="", stderr=auth_hdr),
        subprocess.CompletedProcess(["adb"], 255, stdout=auth_hdr, stderr=""),
    ]
    for res in bad_results:
        monkeypatch.setattr(open_play_app.adb, "adb", lambda *a, _r=res, **kw: _r)
        assert open_play_app.main(["oneui-device", "com.example.app"]) == 1
        err = capsys.readouterr().err
        assert CANARY not in err and "\x1b" not in err


def test_main_preserves_keyboard_interrupt_exit_130() -> None:
    code = (
        "import runpy, sys;"
        f"sys.path.insert(0, {str(REPO / 'control' / 'lib')!r});"
        "import adb_cli;"
        "adb_cli.resolve_target = lambda _t: (_ for _ in ()).throw(KeyboardInterrupt());"
        "sys.argv = ['open_play_app.py', 'oneui-device', 'com.example.app'];"
        f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.returncode == 130
    assert "interrupted" in res.stderr


def test_sanitize_diagnostic_core_webhook_ovh_extra() -> None:
    for group_name, probes in (
        ("core", _core_probes()),
        ("webhook", _webhook_probes()),
        ("ovh", _ovh_probes()),
        ("extra", _extra_probes()),
    ):
        for name, inp, forbidden in probes:
            out = open_play_app.sanitize_diagnostic(inp)
            for secret in forbidden:
                assert secret not in out, f"{group_name}:{name} leaked {secret!r} in {out!r}"
            assert open_play_app.sanitize_diagnostic(out) == out, f"{group_name}:{name} not idempotent: {out!r}"


def test_sanitize_diagnostic_trail_cli_ansi_pres() -> None:
    for name, inp, forbidden, must_keep in _TRAIL_CLI:
        out = open_play_app.sanitize_diagnostic(inp)
        assert forbidden not in out, f"trail_cli:{name} leaked in {out!r}"
        assert must_keep in out, f"trail_cli:{name} dropped {must_keep!r}: {out!r}"
        assert open_play_app.sanitize_diagnostic(out) == out

    for name, inp in _ANSI_PROBES:
        out = open_play_app.sanitize_diagnostic(inp)
        bad = [
            c
            for c in out
            if ord(c) < 0x20 or ord(c) == 0x7F or unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        ]
        assert not bad, f"ansi:{name} left control chars {bad!r} in {out!r}"
        assert open_play_app.sanitize_diagnostic(out) == out

    for name, inp, must_keep in _pres_probes():
        out = open_play_app.sanitize_diagnostic(inp)
        assert must_keep in out, f"pres:{name} altered {must_keep!r}: {out!r}"
        assert open_play_app.sanitize_diagnostic(out) == out

    extra_pres = (
        ("note_email", "note: alice@example.com"),
        ("err_red_email", f"err: {RED} alice@example.com"),
        ("err_red_slash", f"err: {RED}/ ok"),
        ("path_key_red", f"path/to/key:{RED}"),
        ("enc1_ttl", "token_ttl%3d3600"),
        ("enc2_ttl", "token_ttl%253d3600"),
        ("enc1_bearer_prose", _join("Bea", "rer%20of%20good")),
        ("enc1_tok_prose", _join("tok", "en%20count")),
        ("basic_prose", "basic authentication is required"),
        ("basic_lower_word", "basic_auth mode enabled"),
    )
    for name, inp in extra_pres:
        out = open_play_app.sanitize_diagnostic(inp)
        assert out == inp, f"extra_pres:{name} mutated {inp!r} -> {out!r}"
        assert open_play_app.sanitize_diagnostic(out) == out


def test_sanitize_diagnostic_non_str_and_max_len() -> None:
    tok = _join("Bea", "rer ", "AbCdEfGhIjKlMnOpQrStUvWx123456")
    raw = _join("Auth", "orization: ", tok).encode("utf-8")
    assert "AbCdEfGhIjKlMnOpQrStUvWx123456" not in open_play_app.sanitize_diagnostic(raw)
    assert "AbCdEfGhIjKlMnOpQrStUvWx123456" not in open_play_app.sanitize_diagnostic(bytearray(raw))
    assert "AbCdEfGhIjKlMnOpQrStUvWx123456" not in open_play_app.sanitize_diagnostic(memoryview(raw))
    assert open_play_app.sanitize_diagnostic(b"\xffok") == "\ufffdok"
    assert open_play_app.sanitize_diagnostic(12345) == "12345"
    assert open_play_app.sanitize_diagnostic("abcdef", max_len=5) == "ab..."
    assert open_play_app.sanitize_diagnostic("abcdef", max_len=2) == "ab"


def _median_runtime(payload: str) -> float:
    samples: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        open_play_app.sanitize_diagnostic(payload)
        samples.append(time.perf_counter() - t0)
    samples.sort()
    return samples[1]


def test_sanitize_diagnostic_linear_50k_100k_timings() -> None:
    scheme = _join("ht", "tps://")
    auth_hdr = _join("Auth", "orization")
    br = _join("Bea", "rer")
    bs = _join("Ba", "sic")
    tok_w = _join("tok", "en")
    payloads: dict[str, str] = {
        "https_slashes_50k": scheme + "/" * 50_000,
        "https_slashes_100k": scheme + "/" * 100_000,
        "https_slashes_colon_50k": scheme + "/" * 50_000 + ":",
        "slash_at_50k": "/a@" * 16_666,
        "slash_at_100k": "/a@" * 33_333,
        "eq_dbl_open_50k": "a=" + "//[" * 16_666,
        "eq_dbl_open_rep_50k": "a=" + "[[//" * 12_500,
        "brack_dbl_slash_25k": "[//" * 25_000,
        "https_bare_at_50k": _join(scheme, "@") * 5_555,
        "https_bare_at_user_50k": _join(scheme, "a@") * 5_000,
        "pct_mixed_50k": (_join("%40%3a%2540%253a/", scheme, "a") * 2_000)[:50_000],
        "basic_underscore_50k": _join(bs, "_") + "A" * 50_000,
        "enc1_kv_50k": _join(tok_w, "%3d", "a", "%26") * 3_500,
        "enc2_kv_50k": _join(tok_w, "%253d", "a", "%2526") * 3_000,
        "enc1_bearer_50k": _join(br, "%20", "a" * 16, "%20") * 1_800,
        "enc2_bearer_50k": _join(br, "%2520", "a" * 16, "%2520") * 1_700,
        "enc1_cookie_50k": _join("Coo", "kie%3a%20sid%3da%26") * 2_200,
        "enc2_cookie_50k": _join("Coo", "kie%253a%2520sid%253da%2526") * 1_800,
        "ppk_hash_only_50k": "Private-Hash: " + "a" * 50_000,
        "ppk_mac_only_50k": "Private-MAC: " + "a" * 50_000,
        "der_b64_ed25519_50k": "MC4CAQAw" + "A" * 50_000,
        "crlf_hdr_50k": _join(auth_hdr, ": ", RED, " X-Next: ok ") * 1_400,
        "pem_unclosed_50k": _join("-----BEGIN ", "PRIVATE KEY-----") * 1_600,
        "ppk_unclosed_50k": "PuTTY-User-Key-File-3: " * 2_100,
        "at_no_slash_50k": "a@" * 25_000,
        "pw_100k": _join("pass", "word=") + "a" * 100_000,
        "M_100k": "M" + "A" * 100_000,
    }
    for name, payload in payloads.items():
        elapsed = _median_runtime(payload)
        if elapsed >= 0.05:
            elapsed = min(elapsed, _median_runtime(payload))
        assert elapsed < 0.15, f"{name} took {elapsed:.4f}s (budget <0.15s)"

    ladders: dict[str, list[str]] = {
        "https_slashes": [scheme + "/" * sz for sz in (6_250, 12_500, 25_000, 50_000)],
        "brack_dbl_slash": ["[//" * sz for sz in (3_125, 6_250, 12_500, 25_000)],
        "eq_dbl_open": ["a=" + "//[" * sz for sz in (3_125, 6_250, 12_500, 25_000)],
        "https_bare_at": [_join(scheme, "@") * sz for sz in (694, 1_388, 2_777, 5_555)],
        "slash_at": ["/a@" * sz for sz in (2_083, 4_166, 8_333, 16_666)],
    }
    for name, ladder in ladders.items():
        times = [_median_runtime(pl) for pl in ladder]
        t0, _t1, t2, t3 = times
        assert t3 < 0.15, f"{name} max took {t3:.4f}s (ladder={times})"
        assert t3 < max(t2 * 4.5, 0.02), f"{name} 2x scaling regressed: {times}"
        assert t3 < max(t0 * 20.0, 0.02), f"{name} 8x scaling regressed: {times}"
