"""Unit tests for hardened control/landing/landing.py."""

from __future__ import annotations

import io
import json
import os
import signal
import stat
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from control.landing import landing, state


def _join(*parts: str) -> str:
    return "".join(parts)


def _sanitizer_cases() -> list[tuple[str, str, list[str], list[str]]]:
    tok = _join("S3c", "r3t", "Tok", "9876543210")
    pw = _join("P@", "ssW", "0rd!", "99")
    u = _join("op", "user")
    gh = _join("gh", "p_", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV")
    ghf = _join("github_", "pat_", "11ABCDEFG01234567890_abcdefghijklmnop")
    aws = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    slk = _join("xo", "xb-", "1234567890-", "1234567890-", "AbCdEfGhIjKlMnOpQrSt")
    xapp = _join("xa", "pp-", "1-", "A1234567890-", "9876543210-", "abcdefghijkl")
    age_s = _join("AGE-", "SEC", "RET-KEY-1", "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ")
    age_s_lower = _join("age-", "sec", "ret-key-1", "q" * 25)
    slack_short = _join("services/", "T12AB/", "B34CD/", "aBcD1234")
    slack_gov = _join("https://", "hooks.", "slack-gov.com/", "services/", "T12345/", "B67890/", "GovSecret99")
    disc_wh = _join("https://", "discord.", "com/", "api/v10/web", "hooks/", "12345678901234567/", "DiscWhSec_99ab")
    disc_wh_short = _join("https://", "discord.", "com/", "api/v10/web", "hooks/", "12345/", "DiscWhSec_99ab")
    disc_rel = _join("/api/v10/web", "hooks/", "12345678901234567/", "DiscRelSec_99ab")
    disc_rel_short = _join("/api/v10/web", "hooks/", "12345/", "DiscRelSec_99ab")
    disc_bot = _join("MTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI", ".", "AbCdEf", ".", "1234567890abcdef1234567890abcd")
    jwt = _join("ey", "JhbGciOiJIUzI1NiJ9", ".ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".sigPart12345")
    der = _join("MIIE", "A" * 80)
    pem_b = _join("-----", "BEGIN OPEN", "SSH ", "PRIV", "ATE KEY", "-----")
    pem_e = _join("-----", "END OPEN", "SSH ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("b3BlbnNzaC1", "rZXktdjEAAAA", "ABG5vbmU")
    ppk_hdr = _join("PuTTY-", "User-Key-", "File-2: ssh-rsa")
    ppk_body = _join("AAAAB3NzaC1yc2E", "AAAADAQABAAABAQ")
    ppk_mac = _join("Priv", "ate-MAC: deadbeef01234567")
    ppk_key = _join("Priv", "ate-Key: secretKeyBlob99")
    ppk_salt = _join("Arg", "on2-Salt: 0123456789abcdef")
    ppk_lines = _join("Priv", "ate-Lines: 1")
    ppk_lines_2 = _join("Priv", "ate-Lines: 2")
    hdr_auth = _join("Auth", "orization")
    hdr_xauth = _join("X-Auth-", "Tok", "en")
    hdr_ovh_app = _join("X-Ovh-", "Application")
    hdr_ovh_con = _join("X-Ovh-", "Consumer")
    hdr_ovh_sig = _join("X-Ovh-", "Sig", "nature")
    k_dbpw = _join("data", "base_", "pa", "ssword")
    k_pw = _join("pa", "ssword")
    k_tok = _join("api_", "tok", "en")
    k_env = _join("MY_APP_", "TOK", "EN")
    s_br = _join("Bea", "rer")
    s_bs = _join("Ba", "sic")
    basic_b64 = _join("dXNlc", "jpwYX", "NzMTIz")

    return [
        (
            "ansi_osc_csi_bidi_ctrl_surr",
            f"\x1b]0;title\x07\x1b[31m{gh[:5]}\x1b[0m{gh[5:]}\u202e\x00\ud800",
            [gh, "\x1b", "\u202e", "\x00", "\ud800"],
            [],
        ),
        (
            "ansi_iso2022",
            f"a\x1b(Bb c\x1b$(Cd e \x1b)0{gh[:4]}\x1b(B{gh[4:]} f\x1b*Ag h\x1b+Bi",
            [gh, "\x1b", "(B", "$(C", ")0", "*A", "+B"],
            ["ab cd e [REDACTED] fg hi"],
        ),
        (
            "ppk_cr",
            _join(ppk_hdr, "\rEncryption: none\r", ppk_lines, "\r", ppk_body, "\r", ppk_mac),
            [ppk_body, "deadbeef01234567", "\r"],
            ["[REDACTED]"],
        ),
        (
            "ppk_crlf",
            _join(ppk_hdr, "\r\n", ppk_body, "\r\n", ppk_mac, "\r\nafter"),
            [ppk_body, "deadbeef01234567"],
            ["after"],
        ),
        (
            "ppk_lit_r",
            _join(ppk_hdr, r"\r", ppk_lines, r"\r", ppk_body, r"\r", ppk_mac, r"\rok"),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_lit_rn",
            _join(ppk_hdr, r"\r\n", ppk_body, r"\r\n", ppk_mac, r"\r\nok"),
            [ppk_body, "deadbeef01234567"],
            ["ok"],
        ),
        (
            "ppk_unclosed",
            _join(ppk_hdr, "\r", ppk_body),
            [ppk_body],
            ["[REDACTED]"],
        ),
        (
            "ppk_headerless_lines",
            _join(ppk_lines, "\n", ppk_body, "\n", ppk_mac),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "ppk_headerless_bad_tail",
            _join(ppk_lines_2, "\r", ppk_body, "\r", ppk_salt, "\r", ppk_key),
            [ppk_body, "0123456789abcdef", "secretKeyBlob99"],
            ["[REDACTED]"],
        ),
        (
            "ppk_headerless_esc_r",
            _join(ppk_lines, r"\r", ppk_body, r"\r", ppk_mac),
            [ppk_body, "deadbeef01234567"],
            ["[REDACTED]"],
        ),
        (
            "pem_block",
            _join(pem_b, "\n", pem_body, "\n", pem_e, " done"),
            [pem_body, pem_b],
            ["done"],
        ),
        ("pem_unclosed", _join(pem_b, "\n", pem_body), [pem_body], ["[REDACTED]"]),
        ("der_b64_pkcs8_80_eq", _join("key=", der), [der], ["key=[REDACTED]"]),
        ("der_b64_pkcs8_80_bare", der, [der], ["[REDACTED]"]),
        ("key_b64_blob_80", _join("key=", "MIIE", "B" * 76), ["B" * 40], ["key=[REDACTED]"]),
        ("age_secret", _join("k=", age_s), [age_s], ["k=[REDACTED]"]),
        ("age_secret_41_lower", _join("k=", age_s_lower), [age_s_lower], ["k=[REDACTED]"]),
        ("slack_wh_short", slack_short, ["aBcD1234", "T12AB"], ["[REDACTED]"]),
        ("slack_gov", slack_gov, ["GovSecret99", "T12345"], ["[REDACTED]"]),
        ("slack_xoxb", f"x={slk}", [slk], ["x=[REDACTED]"]),
        ("slack_xapp", f"x={xapp}", [xapp], ["x=[REDACTED]"]),
        ("discord_wh", disc_wh, ["DiscWhSec_99ab", "12345678901234567"], ["[REDACTED]"]),
        ("discord_short_id", disc_wh_short, ["DiscWhSec_99ab", "12345"], ["[REDACTED]"]),
        ("discord_rel", disc_rel, ["DiscRelSec_99ab", "12345678901234567"], ["[REDACTED]"]),
        ("discord_rel_short", disc_rel_short, ["DiscRelSec_99ab", "12345"], ["[REDACTED]"]),
        ("discord_bot", f"bot {disc_bot}", [disc_bot], ["bot [REDACTED]"]),
        ("gh_pat", gh, [gh], ["[REDACTED]"]),
        ("gh_fine", ghf, [ghf], ["[REDACTED]"]),
        ("aws_akia", f"id={aws}", [aws], ["id=[REDACTED]"]),
        ("jwt", f"j={jwt}", [jwt], ["j=[REDACTED]"]),
        (
            "digest",
            _join(hdr_auth, ": Digest user", 'name="u1", response="', tok, '"'),
            [tok, "u1"],
            ["Digest [REDACTED]"],
        ),
        (
            "digest_standalone",
            _join("Digest user", 'name="u1", realm="r1", nonce="n1", response="', tok, '"'),
            [tok, "u1", "n1"],
            ["Digest [REDACTED]"],
        ),
        (
            "dbl_bracket_auth_digest",
            _join("[[", hdr_auth, ": Digest user", 'name="a", response="', tok, '"]]'),
            [tok],
            ["Digest [REDACTED]"],
        ),
        ("dbl_bracket_digest", _join("[[", gh, "]]@sha256:abcdef"), [gh, "[["], ["[REDACTED]@sha256:abcdef"]),
        ("env_tok", _join(k_env, "=", tok), [tok], ["[REDACTED]"]),
        ("env_export_tok", _join("export ", k_env, '="', tok, '"'), [tok], ['"[REDACTED]"']),
        ("env_export_quoted_key", _join('export "', k_env, '"="', tok, '"'), [tok], ['"[REDACTED]"']),
        ("env_export_squote_key", _join("export '", k_env, "'='", tok, "'"), [tok], ["'[REDACTED]'"]),
        ("yaml_pw", _join(k_dbpw, ": ", pw), [pw], ["[REDACTED]"]),
        ("json_tok", _join('{"', k_tok, '": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        ("json_pw", _join('{"', k_pw, '": "', pw, '"}'), [pw], ['"[REDACTED]"']),
        ("json_esc_kv", _join(r"{\"", k_pw, r"\":\"", pw, r"\"}"), [pw], [r"\"[REDACTED]\""]),
        ("json_esc_kv_2", _join(r'\\"', k_tok, r'\\":\\"', tok, r'\\"'), [tok], [r'\\"[REDACTED]\\"']),
        ("colon_dbl_open_yaml", _join("tok", "en: ", '"', tok), [tok], ['"[REDACTED]']),
        ("colon_dbl_open_json", _join('"', "tok", 'en": ', '"', tok), [tok], ['"[REDACTED]']),
        ("colon_dbl_open_esc_json", _join('\\"', "tok", 'en\\":\\"', tok), [tok], ['\\"[REDACTED]']),
        ("colon_dbl_open_esc_nl", _join("tok", "en: ", '"', tok, "\\r\\nnext"), [tok], ['"[REDACTED]\\r\\nnext']),
        ("eq_dbl_open_env", _join("API_", "TOK", "EN=", '"', tok), [tok], ['"[REDACTED]']),
        ("cli_u", _join("cu", "rl ", "-", "u ", u, ":", pw, " https://example.com"), [pw, u], ["-u [REDACTED]"]),
        ("cli_u_attached", _join("cu", "rl ", "-", "u", u, ":", pw, " https://example.com"), [pw, u], ["-u[REDACTED]"]),
        ("cli_u_spaced", _join("cu", "rl ", "-", "u   ", u, ":", pw, " https://example.com"), [pw, u], ["[REDACTED]"]),
        (
            "cli_u_spaced_colon",
            _join("cu", "rl ", "-", "u ", u, ": ", tok, " https://example.com"),
            [tok, u],
            ["-u [REDACTED]"],
        ),
        ("cli_u_spaced_both", _join("cu", "rl ", "-", "u ", u, " : ", tok), [tok, u], ["-u [REDACTED]"]),
        ("cli_u_spaced_quoted", _join("cu", "rl ", "-", "u ", u, ': "', tok, '"'), [tok, u], ["-u [REDACTED]"]),
        (
            "cli_u_quoted",
            _join("cu", "rl ", "-", 'u "', u, ":", pw, '" https://example.com'),
            [pw, u],
            ['"[REDACTED]"'],
        ),
        (
            "cli_u_single_quoted",
            _join("cu", "rl ", "-", "u '", u, ":", pw, "' https://example.com"),
            [pw, u],
            ["'[REDACTED]'"],
        ),
        ("cli_u_unclosed_quote", _join("cu", "rl ", "-", 'u "', tok), [tok], ['"[REDACTED]']),
        ("cli_long_unclosed_quote", _join("tool --", "pa", "ssword=", '"', tok), [tok], ['"[REDACTED]']),
        ("cli_hdr_quoted", _join("cu", "rl ", "-", 'H "', hdr_auth, ": ", s_br, " ", tok, '"'), [tok], ["[REDACTED]"]),
        ("cli_hdr_unquoted", _join("cu", "rl ", "-", "H ", hdr_xauth, ":", tok, " ok"), [tok], ["ok"]),
        ("trail_cli_colon", _join("cu", "rl ", "-", "u ", "u1:p1", ": next"), ["p1"], ["-u [REDACTED]: next"]),
        ("trail_cli_pipe", _join("cu", "rl ", "-", "u ", "u1:p1", "|next"), ["p1"], ["-u [REDACTED]|next"]),
        ("crlf_hdr_real", _join("GET /\r\n", hdr_auth, ": ", s_br, " ", tok, "\r\nHost: x"), [tok], ["Host: x"]),
        ("crlf_hdr_lit", _join("GET /\\r\\n", hdr_auth, ": ", s_bs, " ", tok, "\\r\\nHost: x"), [tok], ["Host: x"]),
        ("crlf_hdr_pct", _join("x%0d%0a", hdr_xauth, ": ", tok, "%0d%0ay"), [tok], ["[REDACTED]"]),
        ("inline_auth_hdr", _join("err ", hdr_auth, ": ", s_br, " ", tok, " next"), [tok], ["next"]),
        ("prose_bearer", _join("got ", s_br, " ", tok, " err"), [tok], ["[REDACTED]"]),
        ("prose_basic", _join("got ", s_bs, " ", basic_b64), [basic_b64], ["[REDACTED]"]),
        ("prose_tok_copula", _join("the ", "tok", "en is ", tok, " now"), [tok], ["[REDACTED]"]),
        ("prose_tok_using", _join("using ", "tok", "en ", tok), [tok], ["[REDACTED]"]),
        ("ovh_app_colon", _join(hdr_ovh_app, ": ", tok), [tok], ["[REDACTED]"]),
        ("ovh_con_nocolon", _join(hdr_ovh_con, " ", tok), [tok], ["[REDACTED]"]),
        ("ovh_sig_nocolon", _join(hdr_ovh_sig, " ", "$1$", tok), [tok], ["[REDACTED]"]),
        ("ovh_cons_key_q", _join('{"consumer', 'Key": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        ("ovh_cons_key_prefixed", _join('{"ovhConsumer', 'Key": "', tok, '"}'), [tok], ['"[REDACTED]"']),
        ("ovh_cons_key_esc", _join(r"{\"consumer", r"Key\":\"", tok, r"\"}"), [tok], [r"\"[REDACTED]\""]),
        ("hdr_x_auth_token_nocolon", _join(hdr_xauth, " ", tok), [tok], ["[REDACTED]"]),
        ("trail_q_dot_space", _join("https", "://example.com/?", k_tok, "=", tok, "?. next"), [tok], ["?. next"]),
        ("dbl_slash_eq_red_sp", _join("https", "://=", tok, " next"), [tok], ["next"]),
        ("dbl_slash_eq_red_sp_tok", _join("//=", "[REDACTED] ", tok), [tok], ["//=[REDACTED] [REDACTED]"]),
        (
            "dbl_slash_eq_red_sp_at",
            _join("//=", "[REDACTED] ", tok, " @example.invalid/p"),
            [tok],
            ["//[REDACTED]@example.invalid/p"],
        ),
        (
            "eq_dbl_slash_rr_sp",
            _join("=//", "[REDACTED] ", "[REDACTED] ", tok),
            [tok],
            ["=//[REDACTED] [REDACTED] [REDACTED]"],
        ),
        (
            "eq_dbl_slash_rr_sp_uri",
            _join("https://=", "[REDACTED] ", "[REDACTED] ", tok, " @example.invalid"),
            [tok],
            ["https://[REDACTED]@example.invalid"],
        ),
        ("dbl_slash_eq_already_red", _join("https", "://=[REDACTED] next"), [], ["https://=[REDACTED] next"]),
        ("red_at_bare_tok", _join("https", "://[REDACTED]@", tok), [tok], ["[REDACTED]@[REDACTED]"]),
        ("red_smug_at_slash", _join("[REDACTED]@", tok, "/path"), [tok], ["[REDACTED]@[REDACTED]/path"]),
        ("red_smug_slash_at", _join("[REDACTED]/", tok, "@example.invalid"), [tok], ["[REDACTED]@example.invalid"]),
        (
            "red_smug_slash_x",
            _join("https://[REDACTED]/", tok, "/x@example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "red_smug_slash_red",
            _join("https://[REDACTED]/", tok, "/[REDACTED]@example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "red_smug_slash_empty",
            _join("https://[REDACTED]/", tok, "/@example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "red_smug_slash_pct",
            _join("https://[REDACTED]%2f", tok, "%2fx%40example.com/p"),
            [tok],
            ["https://[REDACTED]%40example.com/p"],
        ),
        (
            "red_smug_pct_slash",
            _join("https://[REDACTED]/", tok, "%40example.com/p"),
            [tok],
            ["https://[REDACTED]%40example.com/p"],
        ),
        (
            "red_smug_tok_sp",
            _join("[REDACTED] ", tok, " @example.invalid/path"),
            [tok],
            ["[REDACTED]@example.invalid/path"],
        ),
        (
            "red_smug_tok_sp_uri",
            _join("https://", "[REDACTED] ", tok, " @example.invalid/path"),
            [tok],
            ["https://[REDACTED]@example.invalid/path"],
        ),
        (
            "red_smug_tok_sp_uri_slash",
            _join("https://", "[REDACTED] ", tok, "/path"),
            [tok],
            ["https://[REDACTED] [REDACTED]/path"],
        ),
        (
            "red_smug_tok_sp_kv",
            _join("tok", "en=[REDACTED] ", tok),
            [tok],
            [_join("tok", "en=[REDACTED]")],
        ),
        (
            "red_smug_tok_sp_kv_trail",
            _join("tok", "en=[REDACTED] ", tok, ". next"),
            [tok],
            [_join("tok", "en=[REDACTED]. next")],
        ),
        (
            "red_smug_tok_sp_kv_dbl",
            _join("tok", "en=[REDACTED] [REDACTED] ", tok),
            [tok],
            [_join("tok", "en=[REDACTED]")],
        ),
        (
            "red_smug_tok_sp_kv_unred",
            _join("tok", "en=oldval ", tok),
            ["oldval", tok],
            [_join("tok", "en=[REDACTED]")],
        ),
        ("https_sp_at_lead", _join("https", ":// ", u, ":", pw, "@example.com/p"), [pw, u], ["@example.com/p"]),
        ("https_sp_at_trail", _join("https", "://", u, ":", pw, " @example.com/p"), [pw, u], ["@example.com/p"]),
        (
            "enc1_userinfo_pw",
            _join("https", "%3a%2f%2f", u, "%3a", pw, "%40example.com%2fp"),
            [pw, u],
            ["%40example.com%2fp"],
        ),
        (
            "enc2_userinfo_pw",
            _join("https", "%253a%252f%252f", u, "%253a", pw, "%2540example.com%252fp"),
            [pw, u],
            ["%2540example.com%252fp"],
        ),
        (
            "enc2_userinfo_pw_upper",
            _join("HTTPS", "%253A%252F%252F", u, "%253A", pw, "%2540EXAMPLE.COM%252FP"),
            [pw, u],
            ["%2540EXAMPLE.COM%252FP"],
        ),
        (
            "double_at_userinfo",
            _join("https", "://", u, ":", "p@ss", "@example.com/p"),
            [_join("p", "@", "ss"), u],
            ["@example.com/p"],
        ),
        ("slash_only_pw_bare", _join("redis", "://", ":", pw, "/0"), [pw], ["/0"]),
        ("slash_only_3_pw", _join("https", "://", "/:", pw), [pw], ["[REDACTED]"]),
        ("slash_only_at_pw", _join("https", "://", "///", pw, "@example.com"), [pw], ["@example.com"]),
        ("at_slash_bare_1", _join("u", "@", "/", tok), [tok], ["@/[REDACTED]"]),
        ("at_slash_bare_3", _join("u", "@", "///", tok), [tok], ["@///[REDACTED]"]),
        (
            "at_slash_bare_pct_uri",
            _join("https://", tok, "%40example.invalid"),
            [tok],
            ["https://[REDACTED]%40example.invalid"],
        ),
        (
            "at_slash_bare_pct_uri_dbl",
            _join("https://", tok, "%2540example.invalid"),
            [tok],
            ["https://[REDACTED]%2540example.invalid"],
        ),
        (
            "at_slash_bare_pct_slash",
            _join("https://alice/", tok, "%40host"),
            [tok],
            ["https://alice/[REDACTED]%40host"],
        ),
        ("at_slash_bare_pct_empty_host", _join(tok, "%40%2fpath"), [tok], ["[REDACTED]%40%2fpath"]),
        ("at_slash_bare_pct_enc_slash", _join("a%2f", tok, "%40host"), [tok], ["a%2f[REDACTED]%40host"]),
        ("at_slash_bare_pct_colon_enc", _join("alice:pw%2f", tok, "%40host"), ["pw", tok], ["[REDACTED]%40host"]),
        ("at_slash_bare_raw_empty_host", _join(tok, "@/path"), [tok], ["[REDACTED]@/path"]),
        (
            "at_slash_bare_raw_slash",
            _join("alice/", tok, "@example.invalid"),
            [tok],
            ["alice/[REDACTED]@example.invalid"],
        ),
        ("at_slash_bare_raw_dotless", _join(tok, "@db/path"), [tok], ["[REDACTED]@[REDACTED]/path"]),
        ("dbl_bracket_bare_at", _join("[[", gh, "]]@", tok), [gh, tok, "[["], ["[REDACTED]"]),
        ("dbl_bracket_double_at", _join("[[[REDACTED]]]", "@", "foo", "@example.com"), ["foo", "[["], ["@example.com"]),
        ("dbl_bracket_redacted", "[[[REDACTED]]]", ["[["], ["[REDACTED]"]),
        (
            "dbl_slash_eq_red_sp_x",
            _join("https://", "x=[REDACTED] ", tok, "@example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "dbl_slash_eq_red_sp_x_trail",
            _join("https://", "x=[REDACTED] ", tok, " @example.com/p"),
            [tok],
            ["https://[REDACTED]@example.com/p"],
        ),
        (
            "eq_dbl_slash_red_sp_x",
            _join("=//", "x=[REDACTED] ", tok, "@example.com/p"),
            [tok],
            ["=//[REDACTED]@example.com/p"],
        ),
        (
            "enc1_dbl_slash_eq_red_sp_x",
            _join("https%3a%2f%2f", "x=[REDACTED] ", tok, "@example.com/p"),
            [tok],
            ["https%3a%2f%2f[REDACTED]@example.com/p"],
        ),
        (
            "crlf_hdr_start_real",
            _join(hdr_auth, ": ", s_br, " ", tok, "\r\nX-Next: ok"),
            [tok],
            [_join(hdr_auth, ": [REDACTED] X-Next: ok")],
        ),
        (
            "crlf_hdr_start_lit",
            _join(hdr_auth, ": ", tok, "\\r\\nX-Next: ok"),
            [tok],
            [_join(hdr_auth, ": [REDACTED]\\r\\nX-Next: ok")],
        ),
        (
            "crlf_hdr_red_smug",
            _join(hdr_auth, ": [REDACTED] ", tok),
            [tok],
            [_join(hdr_auth, ": [REDACTED]")],
        ),
        (
            "crlf_hdr_red_next_secret",
            _join(hdr_auth, ": [REDACTED] ", hdr_xauth, ": ", tok),
            [tok],
            [_join(hdr_auth, ": [REDACTED] ", hdr_xauth, ": [REDACTED]")],
        ),
        (
            "tc_paren",
            _join("(cu", "rl ", "-", "u ", u, ":", pw, ")"),
            [pw, u],
            ["(cu" + "rl " + "-u [REDACTED])"],
        ),
        (
            "tc_comma",
            _join("cu", "rl ", "-", "u ", u, ":", pw, ", ok"),
            [pw, u],
            ["-u [REDACTED], ok"],
        ),
        (
            "tc_semi",
            _join("cu", "rl ", "-", "u ", u, ":", pw, "; ok"),
            [pw, u],
            ["-u [REDACTED]; ok"],
        ),
        (
            "tc_dot",
            _join("cu", "rl ", "-", "u ", u, ":", pw, ". ok"),
            [pw, u],
            ["-u [REDACTED]. ok"],
        ),
        (
            "tc_bang_redacted",
            _join("cu", "rl ", "-", "u ", u, ":", "Abcdef1!"),
            ["Abcdef1", "!"],
            ["-u [REDACTED]"],
        ),
        (
            "git_push_u_and_cli",
            _join("git push -u origin main && cu", "rl ", "-", "u ", u, ":", pw, " https://example.com"),
            [pw, u],
            ["git push -u origin main", "-u [REDACTED]"],
        ),
        (
            "git_push_u_colon_secret",
            _join("git push -u ", u, ":", pw),
            [pw, u],
            ["git push -u [REDACTED]"],
        ),
        (
            "prose_bearer_kv_colon",
            _join(s_br, ": of"),
            [" of"],
            [_join(s_br, ": [REDACTED]")],
        ),
        (
            "prose_bearer_hex",
            _join("got ", s_br, " deadbeef"),
            ["deadbeef"],
            [_join("got ", s_br, " [REDACTED]")],
        ),
        (
            "at_slash_pct_enc_u_slash",
            _join("https://", u, "%40/", tok),
            [tok, u],
            ["https://[REDACTED]%40/[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_at_pct_slash",
            _join("https://", u, "@%2f", tok),
            [tok, u],
            ["https://[REDACTED]@%2f[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_both",
            _join("https://", u, "%40%2f", tok),
            [tok, u],
            ["https://[REDACTED]%40%2f[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_dbl",
            _join("https://", u, "%2540%252f", tok),
            [tok, u],
            ["https://[REDACTED]%2540%252f[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_upper",
            _join("https://", u, "%40%2F", tok),
            [tok, u],
            ["https://[REDACTED]%40%2F[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_scheme",
            _join("https%3a%2f%2f", "a%40%2f", tok),
            [tok],
            ["[REDACTED]%40%2f[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_multi",
            _join("a%40%2f", tok, "%40%2f", pw),
            [tok, pw],
            ["[REDACTED]%40%2f[REDACTED]%40%2f[REDACTED]"],
        ),
        (
            "at_slash_pct_enc_dotless_host",
            _join("https://", tok, "%40db%2fp"),
            [tok, "db"],
            ["https://[REDACTED]%40[REDACTED]%2fp"],
        ),
    ]


def test_sanitizer_redacts_all_classes_and_is_idempotent() -> None:
    cases = _sanitizer_cases()
    idem_mismatches: list[str] = []
    for name, raw, forbidden, required in cases:
        once = landing.sanitize_diagnostic(raw)
        twice = landing.sanitize_diagnostic(once)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        for req in required:
            assert req in once, f"{name}: missing {req!r} in {once!r}"
        assert "\r" not in once, f"{name}: CR remained in {once!r}"
        if once != twice:
            idem_mismatches.append(f"{name}: once={once!r} != twice={twice!r}")
    assert idem_mismatches == []

    benign_samples = [
        _join("key=", "MIIE", "B" * 75),
        "//=[REDACTED] tailKeep",
        "//=[REDACTED] next",
        "sha256 digest mismatch",
        "https://[REDACTED] HTTP/1.1",
        "https://[REDACTED] https://example.invalid",
        "next=//example.invalid/path",
        "https://[REDACTED] returned 403",
        "TOKEN_TTL=3600 max_tokens=100",
        "https://[REDACTED]@example.com/api",
        "https://[REDACTED]@localhost:8080/api",
        "https://[REDACTED]%40example.invalid%2fapi",
        _join("bea", "rer of good news arrived"),
        _join("the ", "bea", "rer is valid"),
        "git push -u origin main",
        "git -C repo push -f -u origin main",
        "git push -u origin, main",
        _join("Auth", "orization: [REDACTED] X-Next: ok"),
        _join("tok", "en=[REDACTED] expired"),
        _join("tok", "en=[REDACTED] status=401"),
        _join("tok", "en=[REDACTED] X-Next: ok"),
        "https://[REDACTED]/api/v1",
    ]
    for sample in benign_samples:
        assert landing.sanitize_diagnostic(sample) == sample, f"over-redacted: {sample!r}"
    assert landing.sanitize_diagnostic("[[REDACTED]]") == "[REDACTED]"


def _median_sanitize_time(payload: str, *, trials: int = 3) -> tuple[str, float]:
    out = ""
    samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        out = landing.sanitize_diagnostic(payload)
        samples.append(time.perf_counter() - t0)
    return out, statistics.median(samples)


def test_sanitizer_50k_timings_under_budget() -> None:
    n = 50_000
    vectors = {
        "brackets": "[" * n,
        "brackets_red": "[" * (n // 2 - 4) + "REDACTED" + "]" * (n // 2 - 4),
        "redacted_rep": "[REDACTED]" * 5000,
        "brackets_word": "[" * 25000 + "REDACTED" + "[" * 25000,
        "at": "@" * n,
        "at_rep": "a@b@" * 12500,
        "pct40": "%40" * (n // 3),
        "pct40_rep": "a%40" * 12500,
        "pct2540": "%2540" * (n // 5),
        "pct2540_rep": "a%2540" * 8333,
        "pct_mixed_rep": "a@b%40c%2540" * 4166,
        "pct_mixed_50k": "https://" + "%252f%2540" * 5000 + "example.com",
        "enc2_https_rep_2630": "https://%253a%2540" * 2630,
        "https_ats_sp_50k": "https://" + "@ " * 25000,
        "colon_dbl_open_50k": _join("tok", 'en: "') * 6250,
        "colon_dbl_uncl_50k": _join("tok", 'en: "') + "a" * n,
        "eq_dbl_open_50k": _join("TOK", 'EN="') * 7142,
        "red_sp_at_50k": " " * 25000 + "@ " * 12500,
        "red_rep_50k": "https://=[REDACTED] " * 2500,
        "key_rep_50k": "key=" * 12500,
        "digest_rep_50k": _join("Digest user", 'name="a", ') * 2380,
        "https_rep": "https://" * (n // 8),
        "https_long_no_at": "https://a:" + ("a" * n),
        "mii_rep": "MII" * (n // 3),
        "a_under": "a_" * (n // 2),
        "backslashes": "\\" * n,
        "json_esc_open": r"{\"a\":\"" * (n // 8),
        "escaped_quotes": ('\\"' + '\\\\\\"') * 8000,
        "ansi_csi": "\x1b[" + "1;" * 24998 + "m",
        "ansi_osc": "\x1b]" * (n // 2),
        "ansi_osc_unterm": "\x1b]0;" + "x" * 49996,
        "ppk_rep": _join("PuTTY-", "User-Key-", "File-2:") * (n // 22),
        "pem_rep": _join("-----", "BEGIN OPEN", "SSH ", "PRIV", "ATE KEY", "-----") * (n // 34),
        "bearer_rep": _join("Bea", "rer ") * (n // 7),
        "tok_rep": _join("tok", "en ") * (n // 6),
        "cli_u_rep": _join("cu", "rl ", "-", "u ", "a ") * 5000,
        "dbl_slash_eq": "//=" * (n // 3),
        "at_slash": "@/" * (n // 2),
        "pct_at_slash": "%40%2f" * (n // 6),
        "pct25_at_slash": "%2540%252f" * (n // 10),
        "dbl_slash_eq_red_sp_50k": "https://x=[REDACTED] a@ " * (n // 24),
        "crlf_hdr_50k": _join("Auth", "orization: [REDACTED] X-Next: ok ") * 1200,
        "x_auth_rep": _join("X-Auth-", "Tok", "en ") * (n // 13),
        "slack_rep": _join("hooks.", "slack.com/", "services/") * (n // 25),
        "discord_rep": _join("discord.", "com/", "api/web", "hooks/") * (n // 25),
        "userinfo_rep": _join("a", ":", "b", "@") * (n // 4),
        "https_userinfo_rep": _join("https://", "a", ":", "b", "@") * (n // 12),
        "kv_rep": "k=v " * (n // 4),
        "plain_mixed": "rc=0 path=/opt/app ok:true " * 1600,
        "iso2022_50k": "a\x1b(B" * 12500,
        "red_smug_slash_50k": "https://[REDACTED]/" + "a/" * 25000 + "x@example.com",
        "red_smug_kv_50k": _join("tok", "en=[REDACTED] ") * 2500,
        "red_smug_kv_red_50k": _join("tok", "en=[REDACTED]") + " [REDACTED]" * 4500,
    }
    slow: list[str] = []
    for name, payload in vectors.items():
        t0 = time.perf_counter()
        out = landing.sanitize_diagnostic(payload)
        dt = time.perf_counter() - t0
        if dt >= 0.30:
            out, dt = _median_sanitize_time(payload, trials=3)
        assert isinstance(out, str)
        if dt >= 0.30:
            slow.append(f"{name}={dt:.4f}s")
        assert landing.sanitize_diagnostic(out) == out, f"{name}: not idempotent"
    assert slow == [], f"Slow 50k timings: {', '.join(slow)}"

    scaling_pairs = [
        ("enc2_https_rep", "https://%253a%2540" * 650, "https://%253a%2540" * 2600),
        (
            "pct_mixed",
            "https://" + "%252f%2540" * 1250 + "example.com",
            "https://" + "%252f%2540" * 5000 + "example.com",
        ),
        ("https_ats_sp", "https://" + "@ " * 6250, "https://" + "@ " * 25000),
        ("colon_dbl_open", _join("tok", 'en: "') * 1500, _join("tok", 'en: "') * 6000),
        ("eq_dbl_open", _join("TOK", 'EN="') * 1750, _join("TOK", 'EN="') * 7000),
        (
            "https_userinfo_rep",
            _join("https://", "a", ":", "b", "@") * 1000,
            _join("https://", "a", ":", "b", "@") * 4000,
        ),
        ("pct_at_slash", "%40%2f" * 2000, "%40%2f" * 8000),
    ]
    superlinear: list[str] = []
    for name, small, big in scaling_pairs:
        _, t_small = _median_sanitize_time(small, trials=3)
        _, t_big = _median_sanitize_time(big, trials=3)
        ratio = t_big / max(t_small, 0.005)
        if ratio >= 10.0:
            superlinear.append(f"{name}: {t_small:.4f}s -> {t_big:.4f}s (ratio={ratio:.2f})")
    assert superlinear == [], f"Superlinear scaling detected: {', '.join(superlinear)}"


def test_safe_io_atomic_write_and_refusals(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "state" / "services.json"
    landing._write_atomic_checked(target, b'{"services": []}\n')
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert [p.name for p in target.parent.iterdir()] == ["services.json"]
    text, existed = landing._read_text_safe(target, max_bytes=1024)
    assert existed is True
    assert text == '{"services": []}\n'

    # Missing file reports existed=False.
    missing = tmp_path / "missing.json"
    assert landing._read_text_safe(missing, max_bytes=1024) == (None, False)

    # Symlink file refused on read, write, and regular-file check.
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert landing._read_text_safe(link, max_bytes=1024) == (None, True)
    assert landing._verify_regular_file_nofollow(link) is False
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(link, b"{}")
    assert target.read_text(encoding="utf-8") == '{"services": []}\n'

    # Symlinked parent directory refused without creating outside subdir.
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(outside)
    with pytest.raises(OSError):
        landing._write_atomic_checked(sym_parent / "newdir" / "state.json", b"{}")
    assert list(outside.iterdir()) == []

    # Directory and FIFO refused.
    subdir = tmp_path / "adir"
    subdir.mkdir()
    assert landing._read_text_safe(subdir, max_bytes=1024) == (None, True)
    assert landing._verify_regular_file_nofollow(subdir) is False
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert landing._read_text_safe(fifo, max_bytes=1024) == (None, True)
    assert landing._verify_regular_file_nofollow(fifo) is False
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(fifo, b"{}")

    # Oversized read and write refused.
    big = tmp_path / "big.json"
    big.write_bytes(b"x" * 2048)
    assert landing._read_text_safe(big, max_bytes=1024) == (None, True)
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(tmp_path / "too_big.json", b"x" * 2048, max_bytes=1024)
    assert not (tmp_path / "too_big.json").exists()

    # Invalid paths refused.
    for bad in ("", "a\x00b", "a\nb", "a\u202eb", "a\ud800b", "../escape", "a/../b"):
        assert landing._read_text_safe(Path(bad), max_bytes=1024) == (None, True)


def test_safe_state_migration_and_symlink_safety(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = tmp_path / "catalog.json"
    runtime = tmp_path / "cfg" / "services.json"
    catalog.write_text(
        json.dumps({"hidden": [], "services": [{"url": "http://example", "label": "Ex", "group": "mac"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    monkeypatch.setattr(state, "STATE_FILE", runtime)

    loaded = landing._safe_load_state()
    assert loaded["services"][0]["url"] == "http://example"
    assert runtime.is_file()
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o600

    # Existing symlink is NOT overwritten by migration.
    real = tmp_path / "real.json"
    real.write_text('{"keep": true}\n', encoding="utf-8")
    sym_state = tmp_path / "sym_services.json"
    sym_state.symlink_to(real)
    monkeypatch.setattr(state, "STATE_FILE", sym_state)
    assert landing._safe_load_state() == {}
    assert real.read_text(encoding="utf-8") == '{"keep": true}\n'

    # Monkeypatched state.load_state / state.write_state still honored.
    written: list[dict[str, object]] = []
    monkeypatch.setattr(state, "load_state", lambda: {"services": [], "hidden": ["http://example"], "last_scan": "t1"})
    monkeypatch.setattr(state, "write_state", lambda data: written.append(dict(data)))
    landing._save_hidden(["http://example", "http://example2"])
    assert written == [{"services": [], "hidden": ["http://example", "http://example2"], "last_scan": "t1"}]


def test_strict_json_guards() -> None:
    assert landing._strict_json_loads('{"a": 1}') == {"a": 1}
    bad_payloads = [
        "",
        "[]",
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": "x\x00y"}',
        '{"a": "x\ud800y"}',
        '{"n": ' + ("9" * (landing.MAX_INT_DIGITS + 1)) + "}",
        ('{"a":' * (landing.MAX_JSON_DEPTH + 2)) + "1" + ("}" * (landing.MAX_JSON_DEPTH + 2)),
        '{"pad": "' + ("\u00e9" * (landing.MAX_STATE_BYTES // 2 + 10)) + '"}',
    ]
    for raw in bad_payloads:
        with pytest.raises(landing._StrictJsonError):
            landing._strict_json_loads(raw)

    with patch.object(landing.json, "loads", side_effect=RecursionError("deep")):
        with pytest.raises(landing._StrictJsonError):
            landing._strict_json_loads('{"a": 1}')

    for bad_int in (True, False, "5", -1, 11):
        with pytest.raises(landing._StrictJsonError):
            landing._strict_int(bad_int, minimum=0, maximum=10)
    assert landing._strict_int(5, minimum=0, maximum=10) == 5


def test_validation_helpers() -> None:
    assert landing._validate_home("/valid/dir") == "/valid/dir"
    for bad_home in (
        "",
        "relative/path",
        "/a/../b",
        "/" + ("a" * landing.MAX_HOME_LEN),
        "/" + ("\u00e9" * (landing.MAX_HOME_LEN // 2 + 1)),
        "/bad\x00dir",
        "/bad\ndir",
        "/bad\u202edir",
        "/bad\ud800dir",
    ):
        assert landing._validate_home(bad_home) is None

    for good_url in (
        "https://mac.example.ts.net/grafana/",
        "http://localhost:8088",
        "http://example",
        "http://[::1]:8080/health",
        "ssh://mac.example.ts.net:22",
        "et://mac.example.ts.net:2022",
        "ard://mac.example.ts.net:3283",
        "adb://127.0.0.1:5555",
        "tcp://127.0.0.1:9000",
        "launchd://com.example.landing",
    ):
        assert landing._validate_service_url(good_url) == good_url

    for bad_url in (
        "",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "ftp://example.com",
        _join("https://", "u", ":", "p", "@example.com"),
        "http://example.com/a b",
        "http://example.com/\x00",
        "http://example.com/\u202e",
        "http://example.com/\ud800",
        "http://example.com:0",
        "http://example.com:70000",
        "http://example.com:abc",
        "http://",
        "https://example.com/" + ("a" * landing.MAX_URL_LEN),
    ):
        assert landing._validate_service_url(bad_url) is None

    sample = "ab\u00e9\U0001f600cd"
    assert landing._truncate_utf8(sample, 5).encode("utf-8") == b"ab\xc3\xa9"
    assert landing._truncate_utf8("x\ud800y", 10) == "xy"

    assert landing._validate_template_name("index.html") == "index.html"
    for bad_name in ("", "../secret.html", "/etc/passwd", "a/b.html", "a\\b.html", "x\x00y", "x\u202ey"):
        assert landing._validate_template_name(bad_name) is None


def test_subprocess_bounded_timeout_overflow_killpg_and_interrupt(tmp_path: Path) -> None:
    rc, out, err = landing._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.buffer.write(b'er\\xfe')"],
        timeout=5.0,
    )
    assert rc == 0
    assert out == "ok\ufffd"
    assert err == "er\ufffd"

    for bad_timeout in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            landing._run_bounded([sys.executable, "-c", "pass"], timeout=bad_timeout)

    # Overflow reaps process group.
    with pytest.raises(landing._OutputLimitExceeded):
        landing._run_bounded(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 50000)"],
            timeout=5.0,
            max_output_bytes=1024,
        )

    # Timeout reaps leader and grandchild in its process group.
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        landing._run_bounded([sys.executable, "-c", script], timeout=0.4)
    time.sleep(0.2)
    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        try:
            os.kill(gc_pid, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        if alive:
            os.kill(gc_pid, signal.SIGKILL)
        assert alive is False

    # PermissionError during killpg falls back to proc.terminate().
    class _FakeProc:
        pid = 12345

        def __init__(self) -> None:
            self.terminated = False
            self.killed = False
            self._rc: int | None = None

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            self.terminated = True
            self._rc = -15

        def kill(self) -> None:
            self.killed = True
            self._rc = -9

        def wait(self, timeout: float | None = None) -> int:
            return self._rc if self._rc is not None else 0

    fake = _FakeProc()
    fake_proc: Any = fake
    with patch.object(landing.os, "killpg", side_effect=PermissionError("denied")):
        landing._reap_process_group(fake_proc)
    assert fake.terminated is True

    # Invalid HOME stripped from subprocess env without mutating os.environ.
    with patch.dict(os.environ, {"HOME": "/bad\nhome"}, clear=False):
        env = landing._build_subprocess_env()
        assert "HOME" not in env
        assert os.environ["HOME"] == "/bad\nhome"


def test_http_routes_render_hide_rescan_health_and_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = tmp_path / "services.json"
    runtime.write_text(
        json.dumps(
            {
                "last_scan": "2026-12-21T10:00:00\u202e\x00",
                "hidden": [],
                "services": [
                    {
                        "url": "http://example:8080",
                        "label": "<script>alert(1)</script>",
                        "group": "mac",
                        "reachable": True,
                    },
                    {"url": "javascript:alert(1)", "label": "bad", "group": "mac", "reachable": True},
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    client = landing.app.test_client()

    # Health endpoint parity.
    hp = client.get("/health")
    assert hp.status_code == 200
    assert hp.data == b"ok"
    assert hp.content_type.startswith("text/plain")

    # Index escapes HTML, drops bad scheme, strips bidi/NUL.
    idx = client.get("/")
    assert idx.status_code == 200
    body = idx.get_data(as_text=True)
    assert "http://example:8080" in body
    assert "javascript:alert(1)" not in body
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert "\u202e" not in body
    assert "\x00" not in body

    # Hide route: empty no-op -> 204, invalid -> 400, valid -> 204 persisted.
    assert client.post("/hide", data={"url": ""}).status_code == 204
    assert client.post("/hide", data={"url": "javascript:alert(1)"}).status_code == 400
    assert client.post("/hide", data={"url": "http://example:8080/\nbad"}).status_code == 400
    assert client.post("/hide", data={"url": "http://example:8080"}).status_code == 204
    saved = json.loads(runtime.read_text(encoding="utf-8"))
    assert saved["hidden"] == ["http://example:8080"]
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o600

    # Template path traversal and symlink refusal.
    assert "-->" in landing._render("../escape.html")
    assert "<script>" not in landing._render("<script>-->.html")
    tpl_dir = tmp_path / "tpl"
    tpl_dir.mkdir()
    secret = tmp_path / "secret.html"
    secret.write_text("SECRET", encoding="utf-8")
    (tpl_dir / "sym.html").symlink_to(secret)
    monkeypatch.setattr(landing, "_TEMPLATES", tpl_dir)
    rendered_sym = landing._render("sym.html")
    assert "SECRET" not in rendered_sym
    assert "not found" in rendered_sym

    # Rescan route emits sanitized diagnostic on failure and returns 204.
    gh_tok = _join("gh", "p_", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV")
    stderr_buf = io.StringIO()
    with (
        patch.object(landing, "_verify_regular_file_nofollow", return_value=True),
        patch.object(landing, "_run_bounded", return_value=(1, "", f"boom {gh_tok}")),
        patch.object(landing.sys, "stderr", stderr_buf),
    ):
        resp = client.post("/rescan")
    assert resp.status_code == 204
    assert gh_tok not in stderr_buf.getvalue()
    assert "[REDACTED]" in stderr_buf.getvalue()

    # Rescan skips cleanly when lock already held.
    assert landing._RESCAN_LOCK.acquire(blocking=False)
    try:
        with patch.object(landing, "_run_bounded") as mock_run:
            assert client.post("/rescan").status_code == 204
            mock_run.assert_not_called()
    finally:
        landing._RESCAN_LOCK.release()

    # CLI port validation and KeyboardInterrupt -> 130.
    assert landing.PORT == 8088
    assert landing._parse_port("8088") == 8088
    for bad_port in ("0", "65536", "-1", "abc", ""):
        with pytest.raises(Exception):
            landing._parse_port(bad_port)
    with patch.object(landing.app, "run", side_effect=KeyboardInterrupt):
        assert landing.main(["--port", "8088"]) == 130
