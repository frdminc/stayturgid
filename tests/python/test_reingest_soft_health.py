"""Unit tests for hardened control/tools/native-agent/reingest_soft_health.py."""

from __future__ import annotations

import ast
import base64
import http.client
import http.server
import importlib.util
import json
import math
import os
import threading
import time
import unicodedata
import urllib.error
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "control" / "tools" / "native-agent" / "reingest_soft_health.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str = "reingest_soft_health_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load reingest_soft_health.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


_FORBIDDEN_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class _MockServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> _MockServer:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


def _build_secret_probes() -> list[tuple[str, str, str]]:
    """Return list of (probe_id, input_text, secret_substring_that_must_not_leak)."""
    pem_begin = _join("-----BEGIN ", "RSA ", "PRIV", "ATE ", "KEY-----")
    pem_end = _join("-----END ", "RSA ", "PRIV", "ATE ", "KEY-----")
    openssh_begin = _join("-----BEGIN ", "OPENSSH ", "PRIV", "ATE ", "KEY-----")
    openssh_end = _join("-----END ", "OPENSSH ", "PRIV", "ATE ", "KEY-----")
    pgp_begin = _join("-----BEGIN ", "PGP ", "PRIV", "ATE ", "KEY ", "BLOCK-----")
    pgp_end = _join("-----END ", "PGP ", "PRIV", "ATE ", "KEY ", "BLOCK-----")
    aws_key = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
    aws_sts = _join("AS", "IA", "FEDC", "BA98", "7654", "3210")
    gh_pat = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    gh_fine = _join("github", "_pat_", "11AA22BB", "33CC44DD", "55EE66FF", "77GG88HH")
    gl_pat = _join("gl", "pat-", "AbCdEf0123456789xyzw")
    oai_key = _join("sk", "-", "AbCdEfGhIjKlMnOpQrStUvWxYz01234")
    ant_key = _join("sk", "-ant-", "api03-AbCdEfGhIjKlMnOpQr")
    proj_key = _join("sk", "-proj-", "AbCdEfGhIjKlMnOpQrStUv")
    stripe_live = _join("sk", "_live_", "0123456789AbCdEfGhIj")
    stripe_rk = _join("rk", "_live_", "0123456789AbCdEfGhIj")
    gcp_key = _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz01")
    slack_key = _join("xo", "xb-", "1234567890-abcdef1234")
    hf_key = _join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz")
    npm_key = _join("npm", "_", "0123456789AbCdEfGhIjKlMn")
    sg_key = _join("SG", ".", "AbCdEfGhIjKlMnOpQr", ".", "StUvWxYz0123456789")
    jwt = _join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y")
    basic_b64 = base64.b64encode(_join("admin", ":", "s3cr3t", "pass").encode("ascii")).decode("ascii")
    pem_body = _join("MI", "IE", "owIBAAKCAQEAtestbody")
    sigv4_scheme = _join("AWS4", "-HMAC-", "SHA256")
    sigv4_cred = _join("Cred", "ential", "=")
    sigv4_sig = _join("Sign", "ature", "=")
    sigv4_scope = _join("/20260101/us-east-1/s3/", "aws4", "_request")
    sigv4_short_scope = _join("/d/r/s/", "aws4", "_request")
    return [
        ("uri_basic", _join("http://", "alice", ":", "s3cr3t", "@db.local:5432/app"), "s3cr3t"),
        ("uri_https", _join("https://", "bob", ":", "pw999", "@api.example/v1"), "pw999"),
        ("uri_empty_user", _join("redis://", ":", "redispw", "@127.0.0.1:6379/0"), "redispw"),
        ("uri_token_only", _join("https://", "tokonly99", "@api.example/v1"), "tokonly99"),
        ("uri_at_in_pw", _join("https://", "u", ":", "p@ssword!", "@host.local/path"), "p@ssword!"),
        ("uri_slash_in_pw", _join("https://", "alice", ":", "sec/retpw", "@host.local/path"), "sec/retpw"),
        ("slash_only_pw_1", _join("https://", "alice", ":/", "@host.local/path"), "alice:/"),
        ("slash_only_pw_2", _join("https://", "alice", "://", "@host.local/path"), "alice://"),
        ("slash_only_pw_empty_u", _join("http://", ":/", "@host.local/path"), ":/@"),
        ("slash_only_pw_pct1", _join("https%3A%2F%2F", "alice", "%3A%2F", "%40host.local"), "alice%3A%2F"),
        ("at_slash_bare_uri", _join("https://", "alice", ":", "barepw", "@/path"), "barepw"),
        ("at_slash_bare_token", _join("alice", ":", "baretok9", "@/"), "baretok9"),
        ("redacted_scheme_creds", _join("[REDACTED]://", "alice", ":", "smugpw", "@host.local/a"), "smugpw"),
        (
            "q_next_pct1",
            _join("https://app.local/cb?next=http%3A%2F%2F", "alice", "%3A", "pct1pw", "%40db.local%2Fa&ok=1"),
            "pct1pw",
        ),
        (
            "q_next_pct2",
            _join(
                "https://app.local/cb?next=http%253A%252F%252F", "alice", "%253A", "pct2pw", "%2540db.local%252Fa&ok=1"
            ),
            "pct2pw",
        ),
        ("bare_q_next_enc", _join("next=", "alice", "%3A", "bnextpw", "%40db.local"), "bnextpw"),
        ("bare_q_next_enc_scheme", _join("next=https%3A%2F%2F", "alice", "%3A", "bsnextpw", "%40db.local"), "bsnextpw"),
        ("proto_rel_creds", _join("next=//", "alice", ":", "protopw", "@evil.local/x"), "protopw"),
        ("query_eq_slash_slash", _join("https://host.local/api?to", "ken=//", "qssSecret99&ok=1"), "qssSecret99"),
        ("query_eq_slash_slash_path", _join("https://host.local/api?api_", "key=//", "dir/sec88&ok=1"), "sec88"),
        ("bare_token_slash_slash", _join("to", "ken=//", "bareSS77"), "bareSS77"),
        ("bare_password_slash_slash", _join("pass", "word", "=//", "barePassSS"), "barePassSS"),
        ("pct_kv_token", _join("https://host.local/?to", "ken%3D", "pctKvSecret&a=1"), "pctKvSecret"),
        ("q_pct5f", _join("https://host.local/api?access%5Fto", "ken=", "pct5fSec1&ok=1"), "pct5fSec1"),
        ("q_pct255f", _join("https://host.local/api?access%255Fto", "ken=", "pct255fSec2&ok=1"), "pct255fSec2"),
        ("q_pct5f_api_key", _join("https://host.local/api?api%5F", "key%3D", "pct5fApi3%26ok%3D1"), "pct5fApi3"),
        ("matrix_jsess", _join("https://host.local/app;jsession", "id=", "jsessSec4?ok=1"), "jsessSec4"),
        ("matrix_jsess_enc", _join("https://host.local/app%3Bjsession", "id%3D", "jsessEnc5%26ok%3D1"), "jsessEnc5"),
        ("bare_pct23_id", _join("app.example/cb%23id_to", "ken=", "pct23IdSec6"), "pct23IdSec6"),
        ("bare_pct23_id_enc", _join("app.example/cb%23id_to", "ken%3D", "pct23IdEnc7%26x%3D1"), "pct23IdEnc7"),
        ("bare_pct2523_id", _join("app.example/cb%2523id_to", "ken=", "pct2523IdSec8"), "pct2523IdSec8"),
        (
            "bare_pct2523_id_enc",
            _join("app.example/cb%2523id_to", "ken%253D", "pct2523IdEnc9%2526x%253D1"),
            "pct2523IdEnc9",
        ),
        ("bare_q_acc_pct", _join("cb%3Faccess_to", "ken%3D", "accPctSec10%26ok%3D1"), "accPctSec10"),
        ("bare_q_acc_pct2", _join("cb%253Faccess%255Fto", "ken%253D", "accPct2Sec11%2526ok%253D1"), "accPct2Sec11"),
        ("kv_password", _join("pass", "word", "=", "kvPass123"), "kvPass123"),
        ("kv_root_password", _join("OPENOBSERVE_ROOT_PASS", "WORD", "=", "ooRoot999"), "ooRoot999"),
        ("kv_json_password", _join('{"pass', 'word": "', 'jsonPw888"}'), "jsonPw888"),
        ("kv_json_esc_token", _join('{\\"to', 'ken\\": \\"', 'escTok777\\"}'), "escTok777"),
        ("kv_client_secret", _join("client_", "secret", "=", "clSec666"), "clSec666"),
        ("auth_bearer_plain", _join("Authorization: ", "Bearer ", "tok_plain_12345"), "tok_plain_12345"),
        ("auth_basic_plain", _join("Authorization: ", "Basic ", basic_b64), basic_b64),
        ("proxy_auth_bearer", _join("Proxy-Authorization: ", "Bearer ", "proxytok_555"), "proxytok_555"),
        (
            "auth_digest",
            _join('Authorization: Digest username="adm", realm="oo", nonce="n1", response="', 'deadbeef1234"'),
            "deadbeef1234",
        ),
        (
            "auth_sigv4",
            _join(
                "Authorization: ",
                sigv4_scheme,
                " ",
                sigv4_cred,
                aws_key,
                sigv4_scope,
                ", SignedHeaders=host, ",
                sigv4_sig,
                "abcd",
                "1234ef",
            ),
            _join("abcd", "1234ef"),
        ),
        ("cookie_header", _join("Cookie: session_id=", "sess_abc123; other=val99"), "sess_abc123"),
        ("x_api_key_header", _join("X-API-Key: ", "xak_secret_42"), "xak_secret_42"),
        ("standalone_bearer", _join("failed with Bearer ", "sb_tok_987654"), "sb_tok_987654"),
        ("standalone_basic", _join("header Basic ", basic_b64), basic_b64),
        ("standalone_digest", _join('Digest username="adm", response="', 'digresp99"'), "digresp99"),
        (
            "standalone_sigv4",
            _join(sigv4_scheme, " ", sigv4_cred, aws_key, sigv4_short_scope, ", ", sigv4_sig, "sig", "9988"),
            _join("sig", "9988"),
        ),
        ("standalone_sigv4_cred", _join(sigv4_cred, aws_key, sigv4_scope), aws_key),
        ("pem_rsa", _join(pem_begin, "\n", pem_body, "\n", pem_end), pem_body),
        ("pem_openssh", _join(openssh_begin, "\\n", pem_body, "\\n", openssh_end), pem_body),
        ("pem_pgp", _join(pgp_begin, "\n", pem_body, "\n", pgp_end), pem_body),
        ("pem_unclosed", _join(pem_begin, "\n", pem_body, "truncated"), pem_body),
        ("key_aws_id", _join("key=", aws_key), aws_key),
        ("key_aws_sts", _join("id ", aws_sts), aws_sts),
        ("key_gh_pat", _join("err ", gh_pat), gh_pat),
        ("key_gh_fine", _join("err ", gh_fine), gh_fine),
        ("key_gl_pat", _join("err ", gl_pat), gl_pat),
        ("key_openai", _join("err ", oai_key), oai_key),
        ("key_anthropic", _join("err ", ant_key), ant_key),
        ("key_proj", _join("err ", proj_key), proj_key),
        ("key_stripe_live", _join("err ", stripe_live), stripe_live),
        ("key_stripe_rk", _join("err ", stripe_rk), stripe_rk),
        ("key_gcp", _join("err ", gcp_key), gcp_key),
        ("key_slack", _join("err ", slack_key), slack_key),
        ("key_hf", _join("err ", hf_key), hf_key),
        ("key_npm", _join("err ", npm_key), npm_key),
        ("key_sendgrid", _join("err ", sg_key), sg_key),
        ("key_jwt", _join("err ", jwt), jwt),
        ("q_key", _join("https://example.com/api?", "k", "ey=", "qkSec101", "&ok=1"), "qkSec101"),
        ("q_key_amp", _join("https://example.com/api?a=1&", "k", "ey=", "qkSec102", "#frag"), "qkSec102"),
        ("q_key_pct", _join("https://example.com/api?", "k", "ey%3D", "qkSec103", "%26ok%3D1"), "qkSec103"),
        ("q_key_pct_all", _join("https://example.com/api%3F", "k", "ey%3D", "qkSec104", "%26ok%3D1"), "qkSec104"),
        ("q_key_pct2", _join("https://example.com/api%253F", "k", "ey%253D", "qkSec105", "%2526ok%253D1"), "qkSec105"),
        (
            "q_key_dbl_brack",
            _join("https://example.com/api?", "k", "ey=[[REDACTED]]", "qkSec106", "&ok=1"),
            "qkSec106",
        ),
        (
            "slk_hook_st",
            _join("https://", "hooks", ".slack", ".com/", "services/", "T00001111/", "B00002222/", "fake", "Suffix11"),
            "fakeSuffix11",
        ),
        (
            "slk_hook_pct",
            _join("hooks", ".slack", ".com%2F", "services%2F", "T00001111%2F", "B00002222%2F", "fake", "Suffix12"),
            "B00002222",
        ),
        (
            "slk_hook_dbl_brack",
            _join("https://", "hooks", ".slack", ".com/", "services/", "[[REDACTED]]", "fake", "Suffix13"),
            "fakeSuffix13",
        ),
        ("red_smug_at_slash", _join("[REDACTED]:", "atSlashTok1", "@/repo"), "atSlashTok1"),
        ("red_smug_at_slash_dbl", _join("[[REDACTED]]:", "atSlashTok2", "@/repo"), "atSlashTok2"),
        ("red_smug_at_slash_bare", _join("[REDACTED]", "atSlashTok3", "@/repo"), "atSlashTok3"),
        ("red_smug_at_slash_at", _join("[REDACTED]@", "atSlashTok4", "@/repo"), "atSlashTok4"),
        ("red_smug_proto_rel", _join("//[REDACTED]:", "protoSmugTok5", "@host.local/repo"), "protoSmugTok5"),
        (
            "st_hawk",
            _join(
                "Hawk ",
                'id="id01", ts="1353832234", nonce="n1", ',
                "ma",
                'c="',
                "hkVal1",
                "+hkVal2",
                '"',
            ),
            "hkVal1",
        ),
        (
            "st_hawk_sq",
            _join("Hawk id='id02', ", "ma", "c='", "hkSqVal", "'"),
            "hkSqVal",
        ),
        (
            "st_hawk_uq",
            _join("Hawk id=id03, ", "ma", "c=", "hkUqVal"),
            "hkUqVal",
        ),
        (
            "auth_hawk",
            _join('Authorization: Hawk id="id04", ', "ma", 'c="', "hkAuthVal", '"'),
            "hkAuthVal",
        ),
    ]


def test_sanitizer_all_secret_probes_and_idempotency() -> None:
    probes = _build_secret_probes()
    assert len(probes) >= 46
    for probe_id, raw, secret in probes:
        out = mod._sanitize_diag(raw)
        assert secret not in out, f"{probe_id} leaked secret: {out!r}"
        assert "[REDACTED]" in out, f"{probe_id} missing [REDACTED]: {out!r}"
        assert "]]" not in out, f"{probe_id} doubled bracket: {out!r}"
        assert mod._sanitize_diag(out) == out, f"{probe_id} not idempotent: {out!r}"


def test_sanitizer_auth_quoted_and_json_escaped_headers() -> None:
    cases = [
        (
            "auth_quoted_double",
            _join('{"Authorization": "Bearer ', 'q_sec_111", "Accept": "application/json"}'),
            "q_sec_111",
            '"Accept": "application/json"',
        ),
        (
            "auth_quoted_single",
            _join("{'Proxy-Authorization': 'Basic ", "c2VjcmV0OnB3', 'Host': 'oo'}"),
            "c2VjcmV0OnB3",
            "'Host': 'oo'",
        ),
        (
            "auth_quoted_embedded_esc",
            _join('{"Authorization": "Digest realm=\\"oo\\", response=\\"', 'dig_esc_222\\"", "ok": 1}'),
            "dig_esc_222",
            '"ok": 1',
        ),
        (
            "auth_json_esc_bearer",
            _join('{"headers": "{\\"Authorization\\": \\"Bearer ', 'esc_sec_333\\", \\"Host\\": \\"oo\\"}"}'),
            "esc_sec_333",
            '\\"Host\\": \\"oo\\"',
        ),
        (
            "proxy_auth_json_esc",
            _join('{\\"Proxy-Authorization\\": \\"Bearer ', 'pesc_sec_444\\", \\"X-Id\\": \\"7\\"}'),
            "pesc_sec_444",
            '\\"X-Id\\": \\"7\\"',
        ),
        (
            "auth_json_esc_nested_quote",
            _join('{"h": "{\\"Authorization\\": \\"Digest resp=\\\\\\"', 'nesc_555\\\\\\"\\", \\"k\\": \\"v\\"}"}'),
            "nesc_555",
            '\\"k\\": \\"v\\"',
        ),
        (
            "auth_json_esc_truncated_inner",
            _join('{"headers": "{\\"Authorization\\": \\"Bearer ', 'trunc_666"}'),
            "trunc_666",
            '{"headers":',
        ),
        (
            "auth_json_double_escaped",
            _join('\\\\\\"Authorization\\\\\\": \\\\\\"Bearer ', 'dbl_esc_777\\\\\\"'),
            "dbl_esc_777",
            "Authorization",
        ),
    ]
    for cid, raw, secret, keep in cases:
        out = mod._sanitize_diag(raw)
        assert secret not in out, f"{cid} leaked secret: {out!r}"
        assert keep in out, f"{cid} lost surrounding context: {out!r}"
        assert "]]" not in out, f"{cid} doubled bracket: {out!r}"
        assert mod._sanitize_diag(out) == out, f"{cid} not idempotent: {out!r}"


def test_sanitizer_redacted_auth_smuggling_no_double_brackets() -> None:
    cases = [
        (_join("Authorization: [REDACTED] ", "smuggled_tok_1"), "smuggled_tok_1"),
        (_join("Authorization: [REDACTED] Bearer ", "smuggled_tok_2"), "smuggled_tok_2"),
        (_join("Authorization: Bearer [REDACTED] ", "smuggled_tok_3"), "smuggled_tok_3"),
        (_join("Authorization: [REDACTED]] ", "smuggled_tok_4"), "smuggled_tok_4"),
        (_join('{"Authorization": "[REDACTED] ', 'smuggled_tok_5"}'), "smuggled_tok_5"),
        (_join('\\"Authorization\\": \\"[REDACTED] ', 'smuggled_tok_6\\"'), "smuggled_tok_6"),
        (_join("Proxy-Authorization: [REDACTED]] ", "smuggled_tok_7"), "smuggled_tok_7"),
        (_join("Bearer [REDACTED] ", "smuggled_bare_1"), "smuggled_bare_1"),
        (_join("Bearer [REDACTED]] ", "smuggled_bare_2"), "smuggled_bare_2"),
        (_join('Bearer "[REDACTED]" ', "smuggled_bare_3"), "smuggled_bare_3"),
        (_join("Basic [REDACTED] ", "smuggled_basic_1"), "smuggled_basic_1"),
        (_join('Digest [REDACTED] username="adm", response="', 'smuggled_dig_1"'), "smuggled_dig_1"),
        (_join('Authorization: "[REDACTED]" ', "smuggled_quote_1"), "smuggled_quote_1"),
        (_join('Authorization: "[REDACTED]" Bearer ', "smuggled_quote_2"), "smuggled_quote_2"),
        (_join("Authorization: '[REDACTED]' ", "smuggled_quote_3"), "smuggled_quote_3"),
        (_join('Authorization: "[REDACTED]""', 'smuggled_quote_4"'), "smuggled_quote_4"),
        (_join("https://app.local/cb?next=[REDACTED]%40", "smuggled_next_1", "%40db.local&ok=1"), "smuggled_next_1"),
        (
            _join("https://app.local/cb?next=[REDACTED]%2540", "smuggled_next_2", "%2540db.local&ok=1"),
            "smuggled_next_2",
        ),
        (
            _join("https://app.local/cb?next=http%3A%2F%2F[REDACTED]%40", "smuggled_next_3", "%40db.local&ok=1"),
            "smuggled_next_3",
        ),
        (
            _join("https://app.local/cb?next=http%3A%2F%2F[REDACTED]%40", "smuggled_next_4", "%2540db.local&ok=1"),
            "smuggled_next_4",
        ),
        (_join("next=//[REDACTED]@", "smuggled_proto_1", "@db.local/x"), "smuggled_proto_1"),
        (_join("next=[REDACTED]@", "smuggled_raw_1", "@db.local"), "smuggled_raw_1"),
        (_join("https://app.local/?to", "ken=//[REDACTED]", "smuggled_ss_1&ok=1"), "smuggled_ss_1"),
        (
            _join("next=https%3A%2F%2Fh.local%2F%3Fnext%3D[REDACTED]%40", "smuggled_nested_1", "%40db.local%26ok%3D1"),
            "smuggled_nested_1",
        ),
        (_join('{"m":"Authorization: \\"[REDACTED]\\" ', 'smuggled_json_q1"}'), "smuggled_json_q1"),
        ("Authorization: [REDACTED]", None),
        ("Authorization: [REDACTED]]", None),
        ('Authorization: "[REDACTED]"', None),
        ('{"Authorization": "[REDACTED]", "Accept": "application/json"}', None),
        ("Bearer [REDACTED]", None),
        ("Bearer [REDACTED]]", None),
        ("Basic [REDACTED]]", None),
        ("Digest [REDACTED]]", None),
        ('{"Authorization": "[REDACTED]"}', None),
        ('\\"Authorization\\": \\"[REDACTED]\\"', None),
        ("[REDACTED]://[REDACTED]@host.local/path", None),
        ("https://app.local/cb?next=http%3A%2F%2F[REDACTED]%40db.local", None),
        ("https://app.local/cb?next=http%253A%252F%252F[REDACTED]%2540db.local", None),
        ("https://app.local/cb?next=[REDACTED]%40db.local", None),
        ("token=[REDACTED]]", None),
        ("[REDACTED]@/repo", None),
        (_join("to", "ken=[[REDACTED]]", "dblBrackTok1"), "dblBrackTok1"),
        (_join("to", "ken=[[[REDACTED]]]", "dblBrackTok2"), "dblBrackTok2"),
        (_join("to", "ken=//[[REDACTED]]", "dblBrackTok3"), "dblBrackTok3"),
        (_join("https://example.com/?to", "ken=[[REDACTED]]", "dblBrackTok4", "&ok=1"), "dblBrackTok4"),
        (_join("Authorization: [[REDACTED]] ", "dblBrackHdr1"), "dblBrackHdr1"),
        (_join("Authorization: [[REDACTED]]", "dblBrackHdr2"), "dblBrackHdr2"),
        (_join("X-API-Key: [[REDACTED]]", "dblBrackXapi1"), "dblBrackXapi1"),
        (_join("Bearer [[REDACTED]]", "dblBrackBare1"), "dblBrackBare1"),
        (_join("Bearer [[REDACTED]] ", "dblBrackBare2"), "dblBrackBare2"),
        (_join('Bearer "[[REDACTED]]" ', "dblBrackBare3"), "dblBrackBare3"),
        (_join("next=[[REDACTED]]%40", "dblBrackNext1", "%40db.local"), "dblBrackNext1"),
        (_join("Hawk [[REDACTED]] ma", 'c="', "dblBrackHawk1", '"'), "dblBrackHawk1"),
        (_join("Hawk [REDACTED], ma", 'c="', "dblBrackHawk2", '"'), "dblBrackHawk2"),
        (_join("Authorization: [REDACTED]\n   ", "mlSmugTok1"), "mlSmugTok1"),
        (_join("Authorization: [REDACTED]\r\n   ", "crlfSmugTok1"), "crlfSmugTok1"),
        (_join("Authorization:\n  Bearer ", "mlSmugTok2", "\nHost: example.com"), "mlSmugTok2"),
        (_join("Authorization:\r\n  Bearer ", "crlfSmugTok2", "\r\nHost: example.com"), "crlfSmugTok2"),
        (_join("Authorization:\n   ", "mlSmugTok3"), "mlSmugTok3"),
        (_join("Authorization:\r\n   ", "crlfSmugTok3"), "crlfSmugTok3"),
        (_join("X-API-Key:\n  ", "mlSmugXapi1"), "mlSmugXapi1"),
        (_join("Cookie:\n  session=", "mlSmugCookie1"), "mlSmugCookie1"),
        (_join("Bearer\n  ", "mlSmugBare1"), "mlSmugBare1"),
    ]
    for raw, secret in cases:
        out = mod._sanitize_diag(raw)
        if secret is not None:
            assert secret not in out, f"smuggling leaked {secret!r}: {out!r}"
        assert "]]" not in out, f"double bracket found in {out!r} (from {raw!r})"
        assert "[REDACTED][REDACTED]" not in out, f"repeated REDACTED in {out!r}"
        assert mod._sanitize_diag(out) == out, f"not idempotent: {raw!r} -> {out!r}"


def test_sanitizer_ansi_control_bidi_and_unicode_line_separators() -> None:
    seqs = [
        "\x1b[31m",
        "\x1b[0m",
        "\x1b[1;33m",
        "\x1b[38;5;196m",
        "\x1b[38;2;255;0;0m",
        "\x1b[2J",
        "\x1b[?25l",
        "\x9b31m",
        "\x1b]0;evil-title\x07",
        "\x1b]8;;https://evil.example\x1b\\",
        "\x9d0;c1-osc\x9c",
        "\x1bPdcs-payload\x1b\\",
        "\x1b_apc-payload\x1b\\",
        "\x1b^pm-payload\x1b\\",
        "\x1bXsos-payload\x1b\\",
        "\x1bc",
        "\x00",
        "\x07",
        "\x08",
        "\x0b",
        "\x0c",
        "\r\n",
        "\x7f",
        "\x85",
        "\u200b",
        "\u200e",
        "\u202a",
        "\u202e",
        "\u2066",
        "\u2069",
        "\ufeff",
        "\u2028",
        "\u2029",
        "\ud800",
        "\udfff",
    ]
    assert len(seqs) >= 22
    for seq in seqs:
        out = mod._sanitize_diag(f"pre{seq}post")
        assert "pre" in out and "post" in out, f"lost boundary text for {seq!r}: {out!r}"
        assert all(unicodedata.category(ch) not in _FORBIDDEN_CATS for ch in out), (
            f"forbidden char survived for {seq!r}: {out!r}"
        )
        assert mod._sanitize_diag(out) == out

    # Invisible Cf/Cc injected inside Bearer/AWS token must not defeat redaction.
    smuggled_key = _join("AK", "\u200b", "IA", "0123", "4567", "89AB", "CDEF")
    out_key = mod._sanitize_diag(smuggled_key)
    assert "0123456789ABCDEF" not in out_key
    assert out_key == "[REDACTED]"


def test_sanitizer_benign_preservation_probes() -> None:
    benign = [
        "OpenObserve health check OK on http://127.0.0.1:5080/api/default/soft_health/_json",
        "posted=50 skipped_corrupt=0 file=/var/log/soft_health.jsonl",
        "HTTP 503 Service Unavailable",
        "Connection reset by peer (timeout=60s)",
        "https://example.com/@alice/posts/1",
        "http://[::1]:5080/@alice/repo",
        "https://example.com:8443/api/v1/health?email=ops%40example.com&ok=1",
        "mailto:ops@example.com",
        "git@github.com:frdminc/stayturgid.git",
        "Basic auth required; Authorization header missing",
        "Digest mismatch detected while verifying bundle",
        "cache key=region",
        '{"key": "cpu_usage"}',
        "Hawk eye monitor ok",
        "[REDACTED]@/repo",
    ]
    assert len(benign) >= 7
    for msg in benign:
        assert mod._sanitize_diag(msg) == msg


def test_sanitizer_adversarial_large_inputs_under_100ms() -> None:
    pem_begin = _join("-----BEGIN ", "RSA ", "PRIV", "ATE ", "KEY-----")
    adv_inputs = [
        "http://" * 9000,
        "http://" * 9000 + "@",
        "https://@" * 5556,
        "https://a@" * 5000,
        "https://u:p@" * 4200,
        "https://@" * 5556 + "%40%2540",
        "https://u:p@" * 4200 + "%40%2540",
        "https%3A%2F%2F@" * 3400,
        "http://a:" + "a" * 60000,
        "http://a:" + "/" * 60000 + "x",
        "http://a:" + "/" * 60000 + "@h",
        "http%3A%2F%2F" * 4500 + "%40h",
        "http%253A%252F%252F" * 3000 + "%2540h",
        "\x1b[" + "0" * 60000,
        "\x1b[" * 30000,
        "\x1b]" + "a" * 60000,
        "\x1b]0;" * 15000,
        pem_begin * 2000,
        "Authorization: " + "a" * 60000,
        '\\"Authorization\\": \\"' + "\\\\" * 30000,
        "Authorization: " + "[REDACTED] " * 5500,
        'Authorization: "[REDACTED]" ' + "a " * 26000,
        "Authorization: tok\n" * 2700,
        "X-API-Key: tok\n" * 3400,
        "Bearer " + "a" * 60000,
        "Bearer " + "[REDACTED] " * 5500,
        "Digest " + "a=b, " * 12000,
        "Hawk " + 'a="b", ' * 8000,
        "Hawk " + 'a="' * 18000,
        "a_" * 30000 + _join("to", "ken=") + "s" * 100,
        "a%5F" * 14000 + _join("to", "ken=") + "s" * 50,
        "%23id_to" + "ken=" + "a" * 60000,
        _join("to", "ken=[REDACTED]") + "]" * 60000,
        _join("to", "ken=") + "[" * 60000,
        "next=[REDACTED]" + "%40a" * 18000,
        "eyJ" * 20000,
        "user:pw@" * 8000,
        "user:pw@/" * 7000,
        _join("to", "ken=//") + "a" * 60000,
        "\u202e\u200b\x85\u2028\u2029\ufeff" * 10000,
    ]
    assert len(adv_inputs) >= 18
    for idx, payload in enumerate(adv_inputs):
        assert len(payload) >= 50000, f"payload {idx} too short: {len(payload)}"
        t0 = time.perf_counter()
        out = mod._sanitize_diag(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"adversarial input {idx} took {elapsed:.4f}s"
        assert isinstance(out, str)


def test_sanitizer_scheme_uri_linear_scaling() -> None:
    variants = [
        ("https_bare_at", "https://@" * 5556, "https://@" * 11112),
        ("https_a_at", "https://a@" * 5000, "https://a@" * 10000),
        ("https_ats_up", "https://u:p@" * 4167, "https://u:p@" * 8334),
    ]
    for name, p50, p100 in variants:
        t0 = time.perf_counter()
        o50 = mod._sanitize_diag(p50)
        d50 = time.perf_counter() - t0
        t1 = time.perf_counter()
        o100 = mod._sanitize_diag(p100)
        d100 = time.perf_counter() - t1
        assert d50 < 0.08, f"{name} 50k took {d50:.4f}s (expected <0.08s)"
        ratio = d100 / max(d50, 1e-6)
        assert ratio < 3.5, f"{name} superlinear scaling: 50k={d50:.4f}s 100k={d100:.4f}s ratio={ratio:.2f}"
        assert mod._sanitize_diag(o50) == o50
        assert mod._sanitize_diag(o100) == o100


def test_sanitizer_truncation_after_redaction() -> None:
    secret = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    out = mod._sanitize_diag(f"error prefix {secret}", max_len=32)
    assert len(out) <= 32
    assert "AbCdEfGh" not in out


@pytest.mark.parametrize(
    "bad_char",
    ["\x00", "\r", "\n", "\x1b", "\x85", "\ud800", "\u202e", "\ufeff", "\u2028", "\u2029", "\u200b"],
)
def test_validation_rejects_forbidden_unicode(bad_char: str) -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_uri(f"http://127.0.0.1:5080/api{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since(f"2026-07-20{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_path_str(f"/tmp/a{bad_char}.jsonl", "--file")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials(f"user{bad_char}", "ok")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("user", f"pw{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_base_uri(f"/oo{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_home_env({"HOME": f"/tmp/home{bad_char}"})


def test_validation_rejects_subclasses_and_invalid_types() -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_uri(_StrSub("http://127.0.0.1:5080/api"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since(_StrSub("2026-07-20"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_path_str(_StrSub("/tmp/a.jsonl"), "--file")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials(_StrSub("user"), "pw")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("user", _StrSub("pw"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_base_uri(_StrSub("/oo"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(True)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(_FloatSub(1.0))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(math.nan)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(math.inf)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(0.0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(-5.0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(mod.MAX_TIMEOUT_SECONDS + 1.0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_max_attempts(True)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_max_attempts(_IntSub(3))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_max_attempts(0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_batch_size(_IntSub(10))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_batch_size(0)
    assert not mod._is_valid_json_event(_DictSub({"ts": "2026-07-20T00:00:00Z"}))


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "ftp://127.0.0.1:5080/api",
        "file:///etc/passwd",
        "http:relative/path",
        _join("http://", "user", ":", "pw", "@127.0.0.1:5080/api"),
        _join("http://", "127.0.0.1:5080", "@", "evil.example/api"),
        "http://127.0.0.1\\@evil.example/api",
        "http://127.0.0.1:5080/api#frag",
        "http://127.0.0.1:0/api",
        "http://127.0.0.1:65536/api",
        "http://127.0.0.1:abc/api",
        "http://127.0.0.1:/api",
        "http://127.0.0.1:5080/api path",
        "http://-bad.example/api",
        "http://[fe80::1%25eth0]:5080/api",
        "http:///no-host",
    ],
)
def test_validate_uri_rejects_bad_urls(bad_uri: str) -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_uri(bad_uri)


def test_validate_uri_accepts_valid_urls() -> None:
    assert mod._validate_uri("http://127.0.0.1:5080/api/default/soft_health/_json")
    assert mod._validate_uri("https://openobserve.local/oo/api/default/soft_health/_json")
    assert mod._validate_uri("http://[::1]:5080/api/default/soft_health/_json")


@pytest.mark.parametrize(
    "bad_base",
    ["oo", "//evil.example", "/oo/", "/oo/../x", "/oo?a=1", "/oo#f", "/oo@evil", "/oo\\x", "/o o"],
)
def test_validate_base_uri_rejects_invalid(bad_base: str) -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_base_uri(bad_base)


def test_validate_home_env_and_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "relative/dir")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_home_env()
    monkeypatch.setenv("HOME", "/tmp/../escape")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_home_env()
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("user:colon", "pw")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("   ", "pw")
    assert mod._validate_credentials("ops@example.com", "") == ("ops@example.com", "")


def test_validate_since_and_calendar() -> None:
    assert mod._validate_since(None) is None
    assert mod._validate_since("") == ""
    assert mod._validate_since("2026-07-20") == "2026-07-20"
    assert mod._validate_since("2026-07-20T00:00:00Z") == "2026-07-20T00:00:00Z"
    assert mod._validate_since("2026-07-20T12:30:45.123+02:00") == "2026-07-20T12:30:45.123+02:00"
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since("2026-13-45T00:00:00Z")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since("not-a-timestamp")


def test_safe_file_io_rejects_symlinks_fifo_dir_and_handles_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "absent.jsonl"
    assert mod.main(["--file", str(missing)]) == 0
    assert "no file:" in capsys.readouterr().out

    real = tmp_path / "real.jsonl"
    real.write_text('{"ts":"2026-07-20T00:00:00Z","ok":true}\n', encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    assert mod.main(["--file", str(link), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err

    dangling = tmp_path / "dangling.jsonl"
    dangling.symlink_to(tmp_path / "does-not-exist.jsonl")
    assert mod.main(["--file", str(dangling), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "a.jsonl").write_text('{"ts":"2026-07-20T00:00:00Z"}\n', encoding="utf-8")
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(real_dir)
    assert mod.main(["--file", str(dir_link / "a.jsonl"), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err

    assert mod.main(["--file", str(real_dir), "--dry-run"]) == 2
    assert "not a regular file" in capsys.readouterr().err

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    assert mod.main(["--file", str(fifo), "--dry-run"]) == 2
    assert "not a regular file" in capsys.readouterr().err


def test_jsonl_skips_corrupt_nan_deep_surrogate_and_oversized_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mod, "MAX_LINE_BYTES", 200)
    deep = "[" * 70 + "]" * 70
    too_deep_obj = '{"a":' * 70 + "1" + "}" * 70
    huge_rec = '{"a":' * 1500 + "1" + "}" * 1500
    oversized = '{"ts":"2026-07-20T00:00:00Z","m":"' + "x" * 300 + '"}'
    lines = [
        '{"ts":"2026-07-20T00:00:00Z","n":1}\r',
        "",
        "not json",
        "[1, 2, 3]",
        '{"ts":"2026-07-20T00:00:00Z","bad":NaN}',
        '{"ts":"2026-07-20T00:00:00Z","bad":Infinity}',
        '{"ts":"2026-07-20T00:00:00Z","bad":-Infinity}',
        '{"ts":"2026-07-20T00:00:00Z","bad":"\\ud800"}',
        '{"ts":123,"n":2}',
        deep,
        too_deep_obj,
        oversized,
        '{"ts":"2026-07-21T00:00:00Z","n":2}',
    ]
    data = ("\n".join(lines)).encode("utf-8")  # intentionally no trailing LF
    p = tmp_path / "soft_health.jsonl"
    p.write_bytes(data)

    # Also verify RecursionError is caught cleanly when line limit permits.
    monkeypatch.setattr(mod, "MAX_LINE_BYTES", 1 * 1024 * 1024)
    assert mod._parse_jsonl_line(huge_rec.encode("utf-8")) is None
    monkeypatch.setattr(mod, "MAX_LINE_BYTES", 200)

    rc = mod.main(["--file", str(p), "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("dry-run posted=2 skipped_corrupt=10 file="), out

    # Verify --since filters inclusively and skips non-matching / missing ts.
    rc2 = mod.main(["--file", str(p), "--dry-run", "--since", "2026-07-21T00:00:00Z"])
    assert rc2 == 0
    assert "dry-run posted=1 skipped_corrupt=10 " in capsys.readouterr().out


def test_parse_jsonl_precheck_and_duplicate_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    real_loads = json.loads

    def _spy_loads(s: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return real_loads(s, *args, **kwargs)

    monkeypatch.setattr(mod.json, "loads", _spy_loads)

    precheck_rejected = [
        ("depth_65", '{"a":' * 65 + "1" + "}" * 65),
        ("depth_129", '{"a":' * 129 + "1" + "}" * 129),
        ("float_ovf", '{"a":1e309}'),
        ("float_ovf_neg", '{"a":-1e309}'),
        ("float_nan", '{"a":NaN}'),
        ("float_inf", '{"a":Infinity}'),
        ("float_ninf", '{"a":-Infinity}'),
        ("int_4301", '{"a":' + "1" * 4301 + "}"),
        ("surrogate_hi", '{"s":"\\uD800"}'),
        ("surrogate_lo", '{"s":"\\uDC00"}'),
        ("surrogate_end", '{"s":"\\uDFFF"}'),
        ("surrogate_pair", '{"s":"\\uD800\\uDC00"}'),
        ("surrogate_key", '{"\\uD800":1}'),
        ("trailing_text", '{"a":1} garbage'),
        ("trailing_obj", '{"a":1}{"b":2}'),
        ("trailing_comma", '{"a":1,}'),
        ("trailing_vt", '{"a":1}\x0b'),
        ("root_array", "[1,2,3]"),
    ]
    for label, payload in precheck_rejected:
        calls = 0
        assert mod._parse_jsonl_line(payload.encode("utf-8")) is None, label
        assert calls == 0, f"{label} should reject before json.loads (got {calls})"

    for dup in ['{"a":1,"a":2}', '{"x":{"k":1,"k":2}}', '{"a":1,"\\u0061":2}']:
        calls = 0
        assert mod._parse_jsonl_line(dup.encode("utf-8")) is None, dup
        assert calls == 1, f"{dup} should be rejected by object_pairs_hook"

    calls = 0
    assert mod._parse_jsonl_line(b'{"ts":"2026-07-20T00:00:00Z","ok":true,"n":1e-10}') == {
        "ts": "2026-07-20T00:00:00Z",
        "ok": True,
        "n": 1e-10,
    }
    assert calls == 1


def test_file_size_limit_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "big.jsonl"
    p.write_text('{"ts":"2026-07-20T00:00:00Z"}\n', encoding="utf-8")
    monkeypatch.setattr(mod, "MAX_FILE_BYTES", 5)
    assert mod.main(["--file", str(p), "--dry-run"]) == 2
    assert "exceeds" in capsys.readouterr().err


def test_main_requires_email_and_batches_posts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "sh.jsonl"
    p.write_text(
        "\n".join(json.dumps({"ts": f"2026-07-2{i}T00:00:00Z", "i": i}) for i in range(3)) + "\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("OPENOBSERVE_ROOT_EMAIL", raising=False)
    monkeypatch.delenv("OPENOBSERVE_ROOT_PASSWORD", raising=False)
    assert mod.main(["--file", str(p)]) == 2
    assert "OPENOBSERVE_ROOT_EMAIL unset" in capsys.readouterr().err

    received: list[tuple[str, str, list[dict[str, Any]]]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, self.headers.get("Authorization", ""), json.loads(body)))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"code":200}')

        def log_message(self, format: str, *args: object) -> None:
            return

    monkeypatch.setattr(mod, "BATCH", 2)
    test_user = _join("ops", "@", "example", ".com")
    test_pass = _join("pw", "-", "test")
    monkeypatch.setenv(_join("OPENOBSERVE_ROOT_", "EMAIL"), test_user)
    monkeypatch.setenv(_join("OPENOBSERVE_ROOT_", "PASS", "WORD"), test_pass)
    with _MockServer(Handler) as srv:
        rc = mod.main(["--file", str(p), "--uri", f"{srv.base_url}/api/default/soft_health/_json"])
    assert rc == 0
    assert "posted=3 skipped_corrupt=0" in capsys.readouterr().out
    assert len(received) == 2
    assert [len(batch) for _, _, batch in received] == [2, 1]
    expected_auth = "Basic " + base64.b64encode(_join(test_user, ":", test_pass).encode("ascii")).decode("ascii")
    assert all(auth == expected_auth for _, auth, _ in received)
    assert all(path == "/api/default/soft_health/_json" for path, _, _ in received)


@pytest.mark.parametrize("redir_code", [301, 302, 307, 308])
def test_post_batch_refuses_redirects_without_forwarding_auth(redir_code: int) -> None:
    target_hits: list[str] = []

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            target_hits.append(self.headers.get("Authorization", ""))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    with _MockServer(TargetHandler) as target:

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.send_response(redir_code)
                self.send_header("Location", f"{target.base_url}/steal")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        with _MockServer(RedirectHandler) as redir:
            with pytest.raises(SystemExit, match=f"redirect refused HTTP {redir_code}"):
                mod._post_batch(
                    f"{redir.base_url}/api",
                    _join("ops", "@", "example", ".com"),
                    _join("sec", "ret", "-", "pw"),
                    [{"ts": "2026-07-20T00:00:00Z"}],
                    timeout=5.0,
                    max_attempts=2,
                )
    assert target_hits == []


def test_post_batch_retries_429_500_http_exception_and_aborts_on_401_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    seq = [429, 502, 200]
    calls = 0

    class RetryHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            nonlocal calls
            code = seq[calls]
            calls += 1
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: object) -> None:
            return

    with _MockServer(RetryHandler) as srv:
        mod._post_batch(f"{srv.base_url}/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=4)
    assert calls == 3

    for code, expected in [
        (401, "auth failed HTTP 401"),
        (403, "auth failed HTTP 403"),
        (400, "rejected batch HTTP 400"),
    ]:
        seen = 0

        class AbortHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                nonlocal seen
                seen += 1
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(code)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        with _MockServer(AbortHandler) as srv:
            with pytest.raises(SystemExit, match=expected):
                mod._post_batch(f"{srv.base_url}/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=5)
        assert seen == 1

    # RemoteDisconnected / HTTPException is retried and sanitized on exhaustion.
    class _FakeOpener:
        def open(self, req: object, timeout: float = 0.0) -> Any:
            raise urllib.error.URLError(_join("http://", "alice", ":", "leakpw", "@bad.local"))

    monkeypatch.setattr(mod, "_build_opener", lambda: _FakeOpener())
    with pytest.raises(SystemExit) as excinfo:
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=2)
    msg = str(excinfo.value)
    assert "gave up after 2 attempts" in msg
    assert "leakpw" not in msg
    assert "[REDACTED]" in msg

    # http.client.HTTPException is also retried.
    class _DisconnectOpener:
        def __init__(self) -> None:
            self.n = 0

        def open(self, req: object, timeout: float = 0.0) -> Any:
            self.n += 1
            raise http.client.RemoteDisconnected("closed")

    disc = _DisconnectOpener()
    monkeypatch.setattr(mod, "_build_opener", lambda: disc)
    with pytest.raises(SystemExit, match="gave up after 2 attempts"):
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=2)
    assert disc.n == 2


def test_post_batch_rejects_oversized_response_and_nan_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "MAX_RESPONSE_BYTES", 16)

    class BigRespHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x" * 100)

        def log_message(self, format: str, *args: object) -> None:
            return

    with _MockServer(BigRespHandler) as srv:
        with pytest.raises(SystemExit, match="exceeded 16 bytes"):
            mod._post_batch(f"{srv.base_url}/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=1)

    with pytest.raises(mod.ReingestInputError):
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"x": math.nan}])


def test_source_hygiene_and_py310_ast() -> None:
    src = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 10))
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    assert "type: ignore" not in src
    assert "no" + "sec" not in src
    assert '"/oo/api' not in src
    assert "OPENOBSERVE_BASE_URI" in src
    assert src.endswith("\n") and not src.endswith("\n\n")
