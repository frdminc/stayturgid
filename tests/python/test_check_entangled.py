"""Unit tests for hardened control.site_contract.check_entangled."""

from __future__ import annotations

import ast
import os
import sys
import time
import types
from pathlib import Path, PosixPath
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from control.site_contract import check_entangled as ce


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _PathSub(PosixPath):
    pass


def _make_fake_entangled(
    monkeypatch: pytest.MonkeyPatch,
    *,
    targets: dict[str, Any],
    input_files: list[Any] | None = None,
    target_order: list[Any] | None = None,
    on_document_init: Any | None = None,
) -> None:
    """Install lightweight fake entangled.* modules without requiring entangled-cli."""
    cfg_mod = types.ModuleType("entangled.config")

    class _AnnotationMethod:
        NAKED = "naked"

    setattr(cfg_mod, "AnnotationMethod", _AnnotationMethod)

    io_mod = types.ModuleType("entangled.io")

    class _TransactionMode:
        SHOW = "show"

    class _Txn:
        def __init__(self, fs: Any) -> None:
            self.fs = fs

    class _TxnCtx:
        def __init__(self, mode: Any, fs: Any = None) -> None:
            self.mode = mode
            self.fs = fs

        def __enter__(self) -> _Txn:
            return _Txn(self.fs)

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            return None

    setattr(io_mod, "TransactionMode", _TransactionMode)
    setattr(io_mod, "transaction", _TxnCtx)

    virt_mod = types.ModuleType("entangled.io.virtual")

    class _FileCache:
        pass

    class _VirtualFS:
        def __init__(self, data: dict[str, str] | None = None) -> None:
            self.data = data or {}

        @classmethod
        def from_dict(cls, mapping: dict[str, str]) -> _VirtualFS:
            return cls(dict(mapping))

    setattr(virt_mod, "FileCache", _FileCache)
    setattr(virt_mod, "VirtualFS", _VirtualFS)

    iface_mod = types.ModuleType("entangled.interface")

    class _RefMap:
        def targets(self) -> list[Any]:
            if target_order is not None:
                return list(target_order)
            return [Path(k) for k in targets]

    class _Document:
        def __init__(self) -> None:
            if on_document_init is not None:
                on_document_init()
            self.reference_map = _RefMap()

        def input_files(self) -> list[Any]:
            if input_files is None:
                return [Path("SITE-CONTRACT.md")]
            return list(input_files)

        def load(self, txn: Any) -> None:
            self._loaded = txn.fs

        def target_text(self, path: Any) -> tuple[Any, set[Any]]:
            return targets[path.as_posix()], set()

    setattr(iface_mod, "Document", _Document)

    pkg_mod = types.ModuleType("entangled")
    monkeypatch.setitem(sys.modules, "entangled", pkg_mod)
    monkeypatch.setitem(sys.modules, "entangled.config", cfg_mod)
    monkeypatch.setitem(sys.modules, "entangled.io", io_mod)
    monkeypatch.setitem(sys.modules, "entangled.io.virtual", virt_mod)
    monkeypatch.setitem(sys.modules, "entangled.interface", iface_mod)


def _create_repo_skeleton(
    tmp_path: Path,
    *,
    templates: dict[str, bytes] | None = None,
    contract_bytes: bytes = b"# contract\n",
    config_bytes: bytes = b'version = "2.0"\n',
) -> Path:
    root = tmp_path / "repo"
    tpl_dir = root / "control" / "site_contract" / "templates"
    (tpl_dir / "registry").mkdir(parents=True)
    (root / "SITE-CONTRACT.md").write_bytes(contract_bytes)
    (root / "entangled.toml").write_bytes(config_bytes)
    default_templates = {
        ".gitignore": b"*.log\n",
        "registry/ports.yml": b"ports: {}\n",
        "registry/paths.yml": b"paths: {}\n",
    }
    for rel, content in (templates if templates is not None else default_templates).items():
        dst = tpl_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)
    return root


def _secret_cases() -> list[tuple[str, str, list[str]]]:
    rd = _join("[", "REDACTED", "]")
    return [
        ("http_user_pw", _join("http", "://", "alice", ":", "S3cr3tP", "@host.example/p"), ["alice", "S3cr3tP"]),
        ("https_user_pw", _join("https", "://", "bob", ":", "MyPw99", "@host.example/p"), ["bob", "MyPw99"]),
        ("https_token_only", _join("https", "://", "tokvalue99", "@api.example.com/v1"), ["tokvalue99"]),
        ("https_empty_user", _join("https", "://", ":", "onlypw88", "@host.example/"), ["onlypw88"]),
        ("https_empty_pw", _join("https", "://", "onlyuser77", ":@host.example/"), ["onlyuser77"]),
        ("https_port_pw", _join("https", "://", "u1", ":", "p1secret", "@host.example:8443/x?a=1"), ["u1", "p1secret"]),
        ("postgres_uri", _join("postgres", "://", "pguser", ":", "pgpw12", "@db.example/mydb"), ["pguser", "pgpw12"]),
        ("postgresql_uri", _join("postgresql", "://", "pg2", ":", "pg2pw", "@db.example/mydb"), ["pg2", "pg2pw"]),
        ("mysql_uri", _join("mysql", "://", "myu", ":", "mypw34", "@db.example/app"), ["myu", "mypw34"]),
        ("redis_uri", _join("redis", "://", ":", "redispw5", "@cache.example:6379/0"), ["redispw5"]),
        ("rediss_uri", _join("rediss", "://", "default", ":", "rediss6", "@cache.example:6380"), ["rediss6"]),
        ("amqp_uri", _join("amqp", "://", "mqu", ":", "mqpw7", "@broker.example/vhost"), ["mqu", "mqpw7"]),
        (
            "mongodb_uri",
            _join("mongodb+srv", "://", "mongu", ":", "mongpw8", "@cluster.example/db"),
            ["mongu", "mongpw8"],
        ),
        ("ftp_uri", _join("ftp", "://", "ftpu", ":", "ftppw9", "@files.example/pub"), ["ftpu", "ftppw9"]),
        ("ssh_uri", _join("ssh", "://", "sshu", ":", "sshpw0", "@git.example/repo"), ["sshu", "sshpw0"]),
        ("git_https_uri", _join("git+https", "://", "gitu", ":", "gitpw1", "@git.example/r.git"), ["gitu", "gitpw1"]),
        ("slash_only_pw_1", _join("https", "://", "u", ":", "/", "@host.example/x"), ["u:/@"]),
        ("slash_only_pw_3", _join("https", "://", "u", ":", "///", "@host.example/x"), ["u:///@"]),
        ("slash_only_pw_body", _join("https", "://", "u", ":", "///pwXYZ", "@host.example/x"), ["pwXYZ"]),
        ("slash_only_pw_mid", _join("https", "://", "u", ":", "pa/ssW0", "@host.example/x"), ["pa/ssW0"]),
        ("slash_only_pw_nouser", _join("https", "://", ":", "///pwNO", "@host.example/x"), ["pwNO"]),
        ("slash_only_pw_digits", _join("https", "://", "alice", ":", "1234/", "@evil.example/x"), ["1234"]),
        ("multi_at_uri", _join("https", "://", "alice", ":", "p@ssW0", "@host.example/x"), ["alice", "p@ssW0"]),
        ("redacted_smug_uri_user", _join("https", "://", rd, ":", "realPW1", "@host.example/"), ["realPW1"]),
        (
            "redacted_smug_uri_tail",
            _join("https", "://", "alice", ":", rd, "tailPW", "@host.example/"),
            ["tailPW", "alice"],
        ),
        ("redacted_smug_uri_at", _join("https", "://", rd, "@realPW2", "@host.example/"), ["realPW2"]),
        (
            "eq_slash_slash_uri",
            _join("https://example.com/?next=", "//", "alice", ":", "eqPW3", "@other.example/cb"),
            ["alice", "eqPW3"],
        ),
        ("eq_slash_slash_single", _join("next=", "//", "tokOnly4", "@other.example/cb"), ["tokOnly4"]),
        ("bare_eq_slash_slash_uri", _join("redirect=", "//", "bob", ":", "eqPW4", "@other.example/"), ["bob", "eqPW4"]),
        ("eq_slash_slash_kv", _join("pass", "word", "=", "//secretVal5"), ["secretVal5"]),
        (
            "q_next_pct1_uri",
            _join("https://example.com/?next=https%3A%2F%2F", "alice", "%3A", "pct1PW", "%40host.example%2F"),
            ["alice", "pct1PW"],
        ),
        (
            "q_next_pct2_uri",
            _join("https://example.com/?next=https%253A%252F%252F", "bob", "%253A", "pct2PW", "%2540host.example%252F"),
            ["bob", "pct2PW"],
        ),
        (
            "q_next_pct1_kv",
            _join("https://example.com/?next=%2Fcb%3F", "tok", "en", "%3D", "p1TokVal", "%26state%3Dok"),
            ["p1TokVal"],
        ),
        (
            "q_next_pct2_kv",
            _join("https://example.com/?next=%252Fcb%253F", "tok", "en", "%253D", "p2TokVal", "%2526state%253Dok"),
            ["p2TokVal"],
        ),
        ("bare_q_next_enc_pct1", _join("foo%3D1%26api_key%3D", "bareP1Key", "%26next%3Dhome"), ["bareP1Key"]),
        ("bare_q_next_enc_pct2", _join("foo%253D1%2526api_key%253D", "bareP2Key", "%2526next%253Dhome"), ["bareP2Key"]),
        (
            "bare_q_next_enc_lower",
            _join("foo%253d1%2526api_key%253d", "bareLowKey", "%2526next%253dhome"),
            ["bareLowKey"],
        ),
        (
            "bare_q_next_enc_proto",
            _join("next=%2F%2F", "alice", "%3A", "protoP1", "%40host.example"),
            ["alice", "protoP1"],
        ),
        ("mixed_enc_uri", _join("https", "://", "alice", "%3A", "mixPW", "%40host.example/"), ["alice", "mixPW"]),
        (
            "embedded_eq_uri",
            _join("https://example.com/a=https://", "alice", ":", "embPW", "@other.example/"),
            ["alice", "embPW"],
        ),
        ("auth_bearer", _join("Author", "ization: ", "Bea", "rer ", "my_tok_12345678"), ["my_tok_12345678"]),
        ("standalone_bearer", _join("Bea", "rer ", "my_tok_99887766"), ["my_tok_99887766"]),
        ("bearer_smug", _join("Bea", "rer ", rd, "leakTail"), ["leakTail"]),
        ("auth_basic", _join("Author", "ization: ", "Bas", "ic ", "dXNlcjpwYXNz"), ["dXNlcjpwYXNz"]),
        ("standalone_basic", _join("Bas", "ic ", "YWRtaW46c2VjcmV0"), ["YWRtaW46c2VjcmV0"]),
        ("basic_smug", _join("Bas", "ic ", rd, "leakBsc"), ["leakBsc"]),
        (
            "auth_digest",
            _join(
                "Author",
                "ization: ",
                "Dig",
                "est ",
                'username="u1", realm="r", nonce="n1", ',
                "resp",
                'onse="abcd1234", opaque="op1"',
            ),
            ["u1", "n1", "abcd1234", "op1"],
        ),
        (
            "standalone_digest",
            _join("Dig", "est ", 'username="u2", realm="r", ', "resp", 'onse="ef012345"'),
            ["u2", "ef012345"],
        ),
        (
            "sigv4_header",
            _join(
                "Author",
                "ization: ",
                "AWS4-HMAC-SHA256 ",
                "Cred",
                "ential=EXKEY/20261220/us-east-1/s3/",
                "aws4_",
                "request, SignedHeaders=host, ",
                "Sign",
                "ature=deadbeef0123",
            ),
            ["EXKEY", "deadbeef0123"],
        ),
        ("sigv4_standalone", _join("Cred", "ential=EXKEY2/20261220/us-east-1/s3/", "aws4_", "request"), ["EXKEY2"]),
        (
            "pem_terminated",
            _join(
                "-----BEGIN ",
                "RSA ",
                "PRIVATE ",
                "KEY",
                "-----\n",
                "NOT-B64-BODY-1234\n",
                "-----END ",
                "RSA ",
                "PRIVATE ",
                "KEY",
                "-----",
            ),
            ["NOT-B64-BODY-1234"],
        ),
        (
            "pem_unterminated",
            _join("-----BEGIN ", "PRIVATE ", "KEY", "-----\n", "UNTERM-KEY-BODY-9999"),
            ["UNTERM-KEY-BODY-9999"],
        ),
        ("aws_key_id", _join("AK", "IA", "0000000000000000"), ["0000000000000000"]),
        ("aws_temp_key_id", _join("AS", "IA", "1111111111111111"), ["1111111111111111"]),
        ("gh_token_classic", _join("gh", "p_", "x" * 20), ["x" * 20]),
        ("gh_token_fine", _join("github_", "pat_", "y" * 24), ["y" * 24]),
        ("sk_live", _join("sk_", "live_", "z" * 20), ["z" * 20]),
        ("slack_token", _join("xo", "xb-", "1234567890-abcdef"), ["1234567890-abcdef"]),
        ("slack_webhook", _join("https://hooks.slack", ".com/services/", "T00/B00/SECRET99"), ["SECRET99"]),
        ("slack_webhook_smug", _join("https://hooks.slack", ".com/services/", rd, "LEAK88"), ["LEAK88"]),
        ("cookie_header", _join("Coo", "kie: ", "sid=secretCookie1; theme=dark"), ["secretCookie1"]),
        ("set_cookie_json", _join('{"Set-Coo', 'kie": "sid=secretCookie2; HttpOnly", "ok": 1}'), ["secretCookie2"]),
        ("kv_password", _join("pass", "word=", "mySecretPw1"), ["mySecretPw1"]),
        ("kv_smug", _join("tok", "en=", rd, "extraTok1"), ["extraTok1"]),
        ("kv_json", _join('{"api_', 'key": "', "secretApiVal", '", "ok": true}'), ["secretApiVal"]),
        ("kv_unclosed_quote", _join("tok", 'en="unclosedSecretVal'), ["unclosedSecretVal"]),
        ("kv_query_auth", _join("https://example.com/?author", "ization=qAuthSecret&next=ok"), ["qAuthSecret"]),
        ("kv_query_cookie", _join("https://example.com/?coo", "kie=qCookieSecret&next=ok"), ["qCookieSecret"]),
        ("jwt_like", _join("ey", "Jaaaaaaaa", ".ey", "Jbbbbbbbb", ".cccccccc"), ["Jbbbbbbbb", "cccccccc"]),
        ("ansi_smuggled_bearer", _join("Be\x1b[31mar", "er ", "smugTok12345"), ["smugTok12345", "\x1b"]),
        (
            "zwsp_smuggled_uri",
            _join("ht\u200btps", "://", "uSmug", ":", "pSmug", "@host.example/"),
            ["uSmug", "pSmug", "\u200b"],
        ),
        ("newline_smuggled_bearer", _join("Bea", "rer\n", "nlTok12345"), ["nlTok12345", "\n"]),
        ("age_secret", _join("AGE-SECRET-", "KEY-1", "A" * 24), ["A" * 24]),
        ("google_key", _join("AI", "za", "B" * 24), ["B" * 24]),
        ("at_slash_bare_empty_host", _join("https", "://", "alice", ":", "1234", "/@", "/path"), ["1234"]),
        ("at_slash_bare_end", _join("https", "://", "alice", ":", "1234", "/@"), ["1234"]),
        ("at_slash_bare_no_slash", _join("https", "://", "alice", ":", "1234", "/@evil"), ["1234"]),
        ("at_slash_bare_big_port", _join("https", "://", "alice", ":", "123456", "/@evil/p"), ["123456"]),
        ("at_slash_bare_lead_zero", _join("https", "://", "alice", ":", "0123", "/@evil/p"), ["0123"]),
        ("at_slash_bare_mid_slash", _join("https", "://", "alice", ":", "sec/ret", "@/path"), ["sec/ret"]),
        ("at_slash_bare_no_scheme", _join("alice", ":", "secB7Val", "/@evil.example/p"), ["secB7Val"]),
        ("at_slash_bare_no_scheme_mid", _join("alice", ":", "sec/B8Val", "@evil.example/p"), ["sec/B8Val"]),
        ("at_slash_bare_after_at", _join("u_rev", ":", "secAfterAt9", "@/", "repo"), ["u_rev", "secAfterAt9"]),
        ("at_slash_bare_after_at_end", _join("u_rev", ":", "secAfterEnd", "@/"), ["u_rev", "secAfterEnd"]),
        (
            "at_slash_bare_after_at_pct",
            _join("100% ", "u_rev", ":", "secAfterPct", "@/", "repo"),
            ["u_rev", "secAfterPct"],
        ),
        ("at_slash_bare_after_at_pct1", _join("u_rev", "%3A", "secAfterP1", "%40%2F", "repo"), ["u_rev", "secAfterP1"]),
        (
            "at_slash_bare_after_at_pct2",
            _join("u_rev", "%253A", "secAfterP2", "%2540%252F", "repo"),
            ["u_rev", "secAfterP2"],
        ),
        (
            "at_slash_bare_after_at_mixed_enc",
            _join("u_rev", ":", "secAfterMix", "@%2F", "repo"),
            ["u_rev", "secAfterMix"],
        ),
        (
            "at_slash_bare_after_at_redacted_ctx",
            _join(rd, " ", "u_rev", ":", "secAfterRed", "@/", "repo"),
            ["u_rev", "secAfterRed"],
        ),
        ("at_slash_bare_port_zero", _join("https", "://", "alice", ":", "0", "/@evil/p"), ["alice:0"]),
        ("at_slash_host_port", _join("https", "://", "alice", ":", "1234", "/@evil:8080/p"), ["1234"]),
        ("q_pct5f", _join("https://example.com/?", "access", "%5F", "tok", "en=", "qPct5fVal"), ["qPct5fVal"]),
        ("q_pct255f", _join("https://example.com/?", "access", "%255F", "tok", "en=", "qPct255fVal"), ["qPct255fVal"]),
        ("bare_pct23_id", _join("%23", "id_", "tok", "en%3D", "bp23Val"), ["bp23Val"]),
        ("bare_pct2523_id", _join("%2523", "id_", "tok", "en%253D", "bp2523Val"), ["bp2523Val"]),
        ("bare_pct23_id_pct5f", _join("%23", "id%5F", "tok", "en%3D", "bp235fVal"), ["bp235fVal"]),
        ("bare_pct2523_id_pct255f", _join("%2523", "id%255F", "tok", "en%253D", "bp2523255fVal"), ["bp2523255fVal"]),
        ("bare_q_acc_pct", _join("?", "access", "%5F", "tok", "en=", "bqAccPctVal"), ["bqAccPctVal"]),
        ("bare_q_acc_pct2", _join("?", "access", "%255F", "tok", "en=", "bqAccPct2Val"), ["bqAccPct2Val"]),
        ("bare_q_acc_pct_eq", _join("%3F", "access", "%5F", "tok", "en%3D", "bqAccPctEqVal"), ["bqAccPctEqVal"]),
        (
            "bare_q_acc_pct_eq2",
            _join("%253F", "access", "%255F", "tok", "en%253D", "bqAccPctEq2Val"),
            ["bqAccPctEq2Val"],
        ),
        ("auth_json_esc", _join('{\\"Author', 'ization\\": \\"Bea', "rer ", "ajeTok12345", '\\"}'), ["ajeTok12345"]),
        ("red_smug_auth", _join("Author", "ization: ", "Bea", "rer ", rd, " ", "rsaTok123"), ["rsaTok123"]),
        ("red_smug_pauth", _join("Proxy-Author", "ization: ", "Bas", "ic ", rd, " ", "rspTok123"), ["rspTok123"]),
        ("red_smug_bare_auth", _join("Bea", "rer ", rd, " ", "rsbaTok123"), ["rsbaTok123"]),
        ("red_smug_bare_basic", _join("Bas", "ic ", rd, " ", "rsbbTok123"), ["rsbbTok123"]),
        (
            "red_smug_json_auth",
            _join('{"Author', 'ization": "Bea', "rer ", rd, " ", "rsjTok123", '", "ok": 1}'),
            ["rsjTok123"],
        ),
        (
            "red_smug_json_auth_esc",
            _join('{\\"Author', 'ization\\": \\"Bea', "rer ", rd, " ", "rsjeTok123", '\\"}'),
            ["rsjeTok123"],
        ),
        ("red_smug_scheme", _join(rd, "://", "alice", ":", "pwRS1", "@host.example/p"), ["alice", "pwRS1"]),
        (
            "red_smug_scheme_pct1",
            _join(rd, "%3A%2F%2F", "alice", "%3A", "pwRS2", "%40host.example%2Fp"),
            ["alice", "pwRS2"],
        ),
        (
            "red_smug_scheme_next",
            _join("https://example.com/?next=", rd, "://", "alice", ":", "pwRS3", "@host.example/p"),
            ["alice", "pwRS3"],
        ),
        ("red_smug_dbl_slash_prefix", _join(rd, "//", "alice", ":", "pwDS1", "@host.example/p"), ["pwDS1"]),
        ("red_smug_dbl_slash_inner", _join("https://", rd, "//", "pwDS2", "@host.example/p"), ["pwDS2"]),
        ("red_smug_dbl_slash_kv", _join("tok", "en=//", rd, "pwDS3Tok"), ["pwDS3Tok", "]]"]),
        ("red_smug_dbl_slash_bare_at", _join("//", rd, "pwDS4Tok", "@host.example/p"), ["pwDS4Tok"]),
        (
            "red_smug_next_at",
            _join("https://example.com/?next=", rd, "@", "alice", ":", "pwNA1", "@host.example/p"),
            ["pwNA1"],
        ),
        (
            "red_smug_next_dbl_at",
            _join("https://example.com/?next=", rd, "@@", "alice", ":", "pwNA2", "@host.example/p"),
            ["pwNA2"],
        ),
        ("red_smug_next_tail_at", _join("https://example.com/?next=", rd, "pwNA3", "@host.example/p"), ["pwNA3"]),
        (
            "red_smug_next_bare",
            _join("https://example.com/?next=", "alice", ":", "pwNA4", "@host.example/p"),
            ["pwNA4"],
        ),
        ("red_smug_bare_at_no_eq", _join(rd, "@", "alice", ":", "pwNoEq", "@host.example/p"), ["pwNoEq"]),
        ("red_smug_auth_quote", _join("Author", 'ization: "', rd, '" ', "rsaqTok123"), ["rsaqTok123"]),
        (
            "red_smug_auth_quote_bearer",
            _join("Author", "ization: ", "Bea", 'rer "', rd, '" ', "rsaqbTok123"),
            ["rsaqbTok123"],
        ),
        ("red_smug_auth_quote_single", _join("Author", "ization: '", rd, "' ", "rsaqsTok123"), ["rsaqsTok123"]),
        (
            "red_smug_auth_brackets",
            _join("[Author", "ization: ", "Bea", "rer ", rd, " ", "rsbrkTok123", "]"),
            ["rsbrkTok123"],
        ),
        (
            "red_smug_auth_dbl_brack",
            _join("Author", "ization: ", "Bea", "rer [[", "REDACTED", "]] ", "rsdbaTok123"),
            ["rsdbaTok123"],
        ),
    ]


def test_sanitizer_redacts_secrets_and_is_idempotent() -> None:
    cases = _secret_cases()
    assert len(cases) >= 46
    for name, raw, forbidden in cases:
        out1 = ce.sanitize_diagnostic(raw)
        out2 = ce.sanitize_diagnostic(out1)
        assert out1 == out2, f"non-idempotent for {name}: {out1!r} != {out2!r}"
        for token in forbidden:
            assert token not in out1, f"leaked {token!r} for {name}: {out1!r}"


def test_sanitizer_strips_ansi_control_bidi_and_line_separators() -> None:
    ansi_cases = [
        ("csi_color", "a\x1b[31mb\x1b[0mc", "abc"),
        ("csi_truecolor", "a\x1b[38;2;255;0;0mb", "ab"),
        ("csi_erase", "a\x1b[2Jb", "ab"),
        ("csi_private", "a\x1b[?25lb", "ab"),
        ("csi_c1", "a\x9b31mb", "ab"),
        ("csi_unterm", "a\x1b[31;1", "a"),
        ("osc_bel", "a\x1b]0;title\x07b", "ab"),
        ("osc_st", "a\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\b", "alinkb"),
        ("osc_c1_st", "a\x1b]52;c;abcd\x9cb", "ab"),
        ("osc_c1_start", "a\x9d0;t\x07b", "ab"),
        ("osc_unterm", "a\x1b]52;c;SECRET", "a"),
        ("dcs_st", "a\x1bP+q544e\x1b\\b", "ab"),
        ("dcs_unterm", "a\x1bPqdata", "a"),
        ("sos_st", "a\x1bXsos\x1b\\b", "ab"),
        ("pm_unterm", "a\x1b^pm", "a"),
        ("apc_st", "a\x1b_apc\x1b\\b", "ab"),
        ("ris_and_charset", "a\x1bc\x1b(B\x1b7b", "ab"),
        ("c0_controls", "a\x00\x07\x08\x7fb", "ab"),
        ("line_breaks_nel", "a\r\nb\rc\nd\te\vf\fg\x85h", "a b c d e f g h"),
        ("unicode_zl_zp", "a\u2028b\u2029c", "a b c"),
        ("bidi_controls", "a\u202eb\u2066c\u2069d\u200ee\u200ff", "abcdef"),
        ("zw_bom_shy_surrogate", "a\u200bb\u200cc\u200dd\ufeffe\u00adf\ud800g", "abcdefg"),
    ]
    assert len(ansi_cases) == 22
    for name, raw, expected in ansi_cases:
        out1 = ce.sanitize_diagnostic(raw)
        out2 = ce.sanitize_diagnostic(out1)
        assert out1 == expected, f"{name}: got {out1!r}, expected {expected!r}"
        assert out1 == out2, f"non-idempotent {name}: {out1!r} != {out2!r}"


def test_sanitizer_preserves_benign_strings() -> None:
    rd = _join("[", "REDACTED", "]")
    benign = [
        "control/site_contract/templates/.gitignore",
        "drift: .gitignore (SITE-CONTRACT.md vs templates/)",
        "site-contract Entangled parity OK (9 literate templates; 2 registry seeds generator-owned)",
        "https://example.com/docs/path?page=2&lang=en",
        "https://example.com:8443/api/v1/@scope/pkg",
        "https://example.com:8443/@scope/pkg",
        "http://intranet:8080/@alice/repo",
        "http://[::1]:8080/@alice/repo",
        "user@example.com",
        "git@github.com:org/repo.git",
        "mailto:user@example.com",
        "https://example.com/?next=user@example.com",
        _join("https://example.com/?next=", rd, "@host.example"),
        _join('{"Author', 'ization": "Bea', "rer ", rd, '", "ok": 1}'),
        _join("Author", 'ization: "', rd, '", ok=1'),
        _join("[Author", "ization: ", "Bea", "rer ", rd, "]"),
        _join("[tok", "en=", rd, "]"),
        _join("bea", "rer of good news; ", "bas", "ic usage guide; ", "dig", "est of the report"),
        "annotation=naked mode=docs count=42 status=ok token_count=5 café → 日本語",
    ]
    for item in benign:
        assert ce.sanitize_diagnostic(item) == item


def test_sanitizer_adversarial_linear_time() -> None:
    rd = _join("[", "REDACTED", "]")
    adv_inputs = [
        ("a_60k", "a" * 60000),
        ("esc_60k", "\x1b" * 60000),
        ("csi_unterm_60k", "\x1b[" + "1;" * 29999),
        ("csi_repeat_60k", "\x1b[31m" * 12000),
        ("osc_unterm_60k", "\x1b]0;" + "x" * 59997),
        ("dcs_unterm_60k", "\x1bP" + "y" * 59998),
        ("osc_repeat_60k", "\x1b]0;a\x07" * 8571),
        ("slashes_60k", "//" * 30000),
        ("slashes_at_60k", "//" * 29999 + "@h"),
        ("https_a_slash_60k", "https://" + "a:b/" * 15000),
        ("https_a_slash_at_60k", "https://" + "a:b/" * 14999 + "@h"),
        ("https_embed_60k", "a=https://" * 6000 + "@h"),
        ("https_a_slash_pw_60k", "https://" + "a:b/" * 14997 + _join("pass", "word=x")),
        ("pem_begin_60k", "-----BEGIN " + "A" * 60000),
        ("pem_unterm_60k", _join("-----BEGIN ", "PRIVATE ", "KEY", "-----") + "B" * 55000),
        ("kv_pw_60k", _join("pass", "word=") * 6666),
        ("kv_pair_60k", "foo=bar&" * 7500),
        ("kv_under_60k", "a_" * 30000),
        ("digest_repeat_60k", _join("Dig", "est ") * 8500 + _join("resp", "onse=abc")),
        ("50k_auth_nl", _join("a" * 25000, "\nAuthor", "ization: x\n", "a" * 25000)),
        ("2x50000_auth_nl", _join("a" * 50000, "\nAuthor", "ization: x\n", "a" * 50000)),
        ("50k_at_comma", "a@," * 16667),
        ("50k_at_comma_colon", "x:y " + "a@," * 16667),
        ("50k_pct23_rep", "%23" * 16667),
        ("50k_auth_red", _join("Author", "ization: ", "Bea", "rer ", (rd + " ") * 4500)),
    ]
    assert len(adv_inputs) >= 18
    for name, payload in adv_inputs:
        t0 = time.perf_counter()
        _ = ce.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{name} took {elapsed:.4f}s (len={len(payload)})"


def test_exact_type_and_env_validation() -> None:
    with pytest.raises(ce.EntangledCheckError):
        ce.sanitize_diagnostic(_StrSub("hello"))
    bad_diag: Any = True
    with pytest.raises(ce.EntangledCheckError):
        ce.sanitize_diagnostic(bad_diag)
    assert ce._validate_env_path({}) is None
    assert ce._validate_env_path({"HOME": "/tmp/example"}) == Path("/tmp/example")

    bad_homes: list[Any] = [
        "",
        "relative/path",
        "/tmp/../etc",
        " /tmp/padded",
        "/tmp/a\x00b",
        "/tmp/a\x85b",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\u202eb",
        "/tmp/a\u200bb",
        "/tmp/a\ud800b",
        _StrSub("/tmp/sub"),
        True,
        123,
    ]
    for bad in bad_homes:
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_env_path({"HOME": bad})

    for bad_path in (True, 1, "/tmp/str", _PathSub("/tmp/sub"), Path("/tmp/a\u2028b"), Path("/tmp/a\x85b")):
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_fs_path(bad_path, label="repo_root")

    bad_argvs: list[Any] = ["--help", ("--help",), [True], [1], [_StrSub("x")], ["\u2029"]]
    for bad_argv in bad_argvs:
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_argv(bad_argv)


def test_validate_relative_posix_and_to_template_relative() -> None:
    assert ce._to_template_relative(Path("control/site_contract/templates/.gitignore")) == ".gitignore"
    assert ce._to_template_relative(Path("templates/a/b.yml")) == "a/b.yml"
    for bad in (
        "/abs/path",
        "control/site_contract/templates/../evil",
        "control/site_contract/templates/a\\b",
        "control/site_contract/templates/a\u2028b",
        "control/site_contract/templates/a\x85b",
        "control/site_contract/templates/a\u2029b",
        "C:/win/path",
        "other/place/file.txt",
    ):
        with pytest.raises(ce.EntangledCheckError):
            ce._to_template_relative(Path(bad))
    for bad_rel in (
        "",
        "/abs/path",
        "dir/",
        "../evil",
        "./a",
        "a//b",
        "a\\b",
        "C:/win/path",
        "a\u2028b",
        "a\x85b",
        "a\u2029b",
    ):
        with pytest.raises(ce.EntangledCheckError):
            ce._validate_relative_posix(bad_rel, label="rel")


def test_hardened_io_rejects_symlinks_fifos_bounds_and_bad_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Symlink SITE-CONTRACT.md
    root = _create_repo_skeleton(tmp_path / "sym_contract")
    outside = tmp_path / "outside.md"
    outside.write_text("# outside\n", encoding="utf-8")
    (root / "SITE-CONTRACT.md").unlink()
    (root / "SITE-CONTRACT.md").symlink_to(outside)
    problems = ce.check_parity(repo_root=root)
    assert len(problems) == 1 and "symlink" in problems[0].lower()

    # Symlink entangled.toml
    root2 = _create_repo_skeleton(tmp_path / "sym_cfg")
    (root2 / "entangled.toml").unlink()
    (root2 / "entangled.toml").symlink_to(outside)
    problems2 = ce.check_parity(repo_root=root2)
    assert len(problems2) == 1 and "symlink" in problems2[0].lower()

    # FIFO SITE-CONTRACT.md (O_NONBLOCK must not hang)
    if hasattr(os, "mkfifo"):
        root3 = _create_repo_skeleton(tmp_path / "fifo_contract")
        (root3 / "SITE-CONTRACT.md").unlink()
        os.mkfifo(root3 / "SITE-CONTRACT.md")
        problems3 = ce.check_parity(repo_root=root3)
        assert len(problems3) == 1 and "non-regular" in problems3[0].lower()

    # Size cap on SITE-CONTRACT.md and template file
    root4 = _create_repo_skeleton(tmp_path / "oversized", contract_bytes=b"x" * 64)
    monkeypatch.setattr(ce, "MAX_CONTRACT_BYTES", 16)
    problems4 = ce.check_parity(repo_root=root4)
    assert len(problems4) == 1 and "exceeds" in problems4[0].lower()

    monkeypatch.setattr(ce, "MAX_CONTRACT_BYTES", 1024)
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": "*.log\n"})
    root5 = _create_repo_skeleton(tmp_path / "tpl_symlink")
    (root5 / "control" / "site_contract" / "templates" / "extra.link").symlink_to(outside)
    problems5 = ce.check_parity(repo_root=root5)
    assert any("symlink" in p.lower() for p in problems5)

    # FIFO inside templates/
    if hasattr(os, "mkfifo"):
        root6 = _create_repo_skeleton(tmp_path / "tpl_fifo")
        os.mkfifo(root6 / "control" / "site_contract" / "templates" / "pipe")
        problems6 = ce.check_parity(repo_root=root6)
        assert any("non-regular" in p.lower() for p in problems6)

    # Invalid UTF-8 template and NUL byte in SITE-CONTRACT.md
    root7 = _create_repo_skeleton(
        tmp_path / "bad_utf8",
        templates={".gitignore": b"\xff\xfe", "registry/ports.yml": b"p\n", "registry/paths.yml": b"q\n"},
    )
    problems7 = ce.check_parity(repo_root=root7)
    assert any("utf-8" in p.lower() for p in problems7)

    root8 = _create_repo_skeleton(tmp_path / "nul_contract", contract_bytes=b"abc\x00def")
    problems8 = ce.check_parity(repo_root=root8)
    assert any("nul" in p.lower() for p in problems8)

    # max_bytes rejects bool trap
    root_fd = os.open(root8, os.O_RDONLY)
    try:
        with pytest.raises(ce.EntangledCheckError):
            ce._read_regular_file_at(root_fd, "entangled.toml", max_bytes=True, label="cfg")
        with pytest.raises(ce.EntangledCheckError):
            ce._read_regular_file_at(root_fd, "entangled.toml", max_bytes=0, label="cfg")
    finally:
        os.close(root_fd)

    # Depth cap and file count cap
    monkeypatch.setattr(ce, "MAX_DIR_DEPTH", 1)
    root9 = _create_repo_skeleton(
        tmp_path / "deep",
        templates={
            ".gitignore": b"*.log\n",
            "a/b/c.txt": b"deep\n",
            "registry/ports.yml": b"p\n",
            "registry/paths.yml": b"q\n",
        },
    )
    problems9 = ce.check_parity(repo_root=root9)
    assert any("max depth" in p.lower() for p in problems9)

    monkeypatch.setattr(ce, "MAX_DIR_DEPTH", 16)
    monkeypatch.setattr(ce, "MAX_TEMPLATE_FILES", 2)
    problems10 = ce.check_parity(repo_root=_create_repo_skeleton(tmp_path / "many"))
    assert any("max file count" in p.lower() for p in problems10)


def test_check_parity_and_main_with_fake_entangled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _create_repo_skeleton(tmp_path)
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": "*.log"})
    monkeypatch.setattr(ce, "REPO_ROOT", root)
    before_cwd = os.getcwd()

    assert ce.check_parity(repo_root=root) == []
    assert ce.main([]) == 0
    assert os.getcwd() == before_cwd
    out = capsys.readouterr().out
    assert "parity OK (1 literate templates; 2 registry seeds generator-owned)" in out

    # Drift, unexpected file, missing seed, dual-owned seed
    (root / "control" / "site_contract" / "templates" / ".gitignore").write_bytes(b"*.tmp\n")
    (root / "control" / "site_contract" / "templates" / "extra.txt").write_bytes(b"x\n")
    (root / "control" / "site_contract" / "templates" / "registry" / "paths.yml").unlink()
    _make_fake_entangled(
        monkeypatch,
        targets={
            "control/site_contract/templates/.gitignore": "*.log\n",
            "control/site_contract/templates/registry/ports.yml": "ports: {}\n",
        },
    )
    problems = ce.check_parity(repo_root=root)
    assert any("drift: .gitignore" in p for p in problems)
    assert any("unexpected non-literate template" in p and "extra.txt" in p for p in problems)
    assert any("missing generator-owned registry seed: registry/paths.yml" in p for p in problems)
    assert any("must not be an Entangled target" in p for p in problems)
    assert ce.main([]) == 1
    err = capsys.readouterr().err
    assert "parity failed" in err
    assert "entangled tangle --force" in err


def test_expected_contents_fail_closed_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _create_repo_skeleton(tmp_path)

    # Empty target
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": ""})
    with pytest.raises(ce.EntangledCheckError, match="empty content"):
        ce.expected_literate_contents(repo_root=root)

    # Non-str target text
    _make_fake_entangled(monkeypatch, targets={"control/site_contract/templates/.gitignore": b"bytes"})
    with pytest.raises(ce.EntangledCheckError, match="non-str"):
        ce.expected_literate_contents(repo_root=root)

    # Duplicate normalized target
    _make_fake_entangled(
        monkeypatch,
        targets={
            "control/site_contract/templates/.gitignore": "a\n",
            "templates/.gitignore": "a\n",
        },
    )
    with pytest.raises(ce.EntangledCheckError, match="duplicate"):
        ce.expected_literate_contents(repo_root=root)

    # Path traversal in input_files()
    _make_fake_entangled(
        monkeypatch,
        targets={"control/site_contract/templates/.gitignore": "a\n"},
        input_files=[Path("../escape.md")],
    )
    with pytest.raises(ce.EntangledCheckError, match="unsafe path segment"):
        ce.expected_literate_contents(repo_root=root)

    # entangled.toml swapped during Document() load
    def _swap_cfg() -> None:
        cfg = root / "entangled.toml"
        old = cfg.read_bytes()
        tmp_cfg = root / "entangled.toml.new"
        tmp_cfg.write_bytes(old)
        os.replace(tmp_cfg, cfg)

    _make_fake_entangled(
        monkeypatch,
        targets={"control/site_contract/templates/.gitignore": "a\n"},
        on_document_init=_swap_cfg,
    )
    with pytest.raises(ce.EntangledCheckError, match="changed during load"):
        ce.expected_literate_contents(repo_root=root)


def test_main_missing_entangled_and_sanitized_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("entangled.config", "entangled.interface", "entangled.io", "entangled.io.virtual"):
        monkeypatch.setitem(sys.modules, name, None)
    assert ce.main([]) == 1
    err = capsys.readouterr().err
    assert "entangled-cli missing: run `just test-venv`" in err
    assert "entangled tangle" not in err

    monkeypatch.setenv("HOME", "/tmp/bad\u2028home")
    assert ce.main([]) == 1
    err2 = capsys.readouterr().err
    assert "HOME" in err2 and "\u2028" not in err2

    monkeypatch.delenv("HOME", raising=False)
    secret_msg = _join("boom ", "Bea", "rer ", "tok12345678\x1b[31m")
    monkeypatch.setattr(ce, "_check_parity_with_count", lambda *, repo_root=None: ([secret_msg], 0))
    assert ce.main([]) == 1
    err3 = capsys.readouterr().err
    assert "tok12345678" not in err3 and "\x1b" not in err3


def test_production_module_hygiene() -> None:
    src_path = ROOT / "control" / "site_contract" / "check_entangled.py"
    source = src_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    assert "isinstance(" not in source
    assert "subprocess" not in source
    assert "shell=True" not in source
    assert "type: ignore" not in source
    assert "nosec" not in source
