"""Unit tests for control/lib/diag_redact.py."""

from __future__ import annotations

import array
import time
import unicodedata

import pytest

from control.lib import diag_redact
from control.lib.diag_redact import DEFAULT_MAX_LEN, REDACTED, sanitize_diagnostic


def _join(*parts: str) -> str:
    return "".join(parts)


class _BadStr:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def __str__(self) -> str:
        raise self._exc


def test_exports_and_constants() -> None:
    assert diag_redact.__all__ == ["DEFAULT_MAX_LEN", "REDACTED", "sanitize_diagnostic"]
    assert DEFAULT_MAX_LEN == 512
    assert REDACTED == "[REDACTED]"


def test_coercion_and_empty_budgets() -> None:
    assert sanitize_diagnostic(None) == ""
    assert sanitize_diagnostic("hello", max_len=0) == ""
    assert sanitize_diagnostic("hello", max_len=-4) == ""
    assert sanitize_diagnostic("hello", max_bytes=0) == ""
    assert sanitize_diagnostic("hello", max_bytes=-2) == ""
    assert sanitize_diagnostic(_BadStr(ValueError("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(TypeError("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(RuntimeError("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(KeyError("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(ZeroDivisionError("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(AttributeError("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(Exception("boom"))) == "<unprintable>"
    assert sanitize_diagnostic(_BadStr(ValueError("boom")), max_len=0) == ""

    released = memoryview(bytearray(b"secret"))
    released.release()
    assert sanitize_diagnostic(released) == "<unprintable>"

    secret = _join("sk-", "proj-", "AbCdEf123456GhIj")
    assert sanitize_diagnostic(f"tok={secret}".encode()) == f"tok={REDACTED}"
    assert sanitize_diagnostic(bytearray(f"tok={secret}".encode())) == f"tok={REDACTED}"
    assert sanitize_diagnostic(memoryview(f"tok={secret}".encode())) == f"tok={REDACTED}"
    strided = memoryview(bytearray(b"tXoXkXeXnX=XaXbXc"))[::2]
    assert sanitize_diagnostic(strided) == f"token={REDACTED}"
    int_view = memoryview(array.array("i", [0x6B6F, 0x6F6E]))
    assert isinstance(sanitize_diagnostic(int_view), str)
    bad_utf8 = b"\xff\xfe " + _join("pass", "word=", "s3cr3t").encode()
    out = sanitize_diagnostic(bad_utf8)
    assert "\ufffd" in out
    assert _join("s3cr", "3t") not in out
    assert REDACTED in out


def test_raw_input_cap_and_unbounded() -> None:
    long_text = "a" * 100_000
    assert len(sanitize_diagnostic(long_text, max_len=None, max_bytes=None)) == 100_000
    assert len(sanitize_diagnostic(long_text, max_len=70_000)) == 65_536
    assert len(sanitize_diagnostic(long_text, max_len=None, max_bytes=70_000)) == 65_536
    huge_bytes = b"b" * (65_536 * 5)
    assert len(sanitize_diagnostic(huge_bytes, max_len=70_000)) == 65_536
    assert len(sanitize_diagnostic(huge_bytes, max_len=None, max_bytes=None)) == 65_536 * 5
    huge_prefix = _join("token=", "s3cr", "3t ") + "b" * (65_536 * 5)
    assert sanitize_diagnostic(huge_prefix.encode(), max_len=32).startswith(f"token={REDACTED} ")
    assert sanitize_diagnostic(bytearray(huge_prefix.encode()), max_len=32).startswith(f"token={REDACTED} ")
    assert sanitize_diagnostic(memoryview(huge_prefix.encode()), max_len=32).startswith(f"token={REDACTED} ")

    # Tokens crossing _MAX_RAW_CHARS must not leak partial prefixes.
    gh_tok = _join("ghp_", "0123456789", "abcdefghij1234")
    cross_fit = "a" * (65_536 - 11) + " " + gh_tok
    out_fit = sanitize_diagnostic(cross_fit, max_len=70_000)
    assert "ghp_" not in out_fit
    assert REDACTED in out_fit
    assert len(out_fit) == 65_536

    cross_cut = "a" * (65_536 - 5) + " " + gh_tok
    out_cut = sanitize_diagnostic(cross_cut, max_len=70_000)
    assert "ghp_" not in out_cut
    assert "[REDAC" not in out_cut
    assert len(out_cut) <= 65_536

    for coerced in (cross_cut.encode(), bytearray(cross_cut.encode()), memoryview(cross_cut.encode())):
        out_bin = sanitize_diagnostic(coerced, max_len=70_000)
        assert "ghp_" not in out_bin
        assert "[REDAC" not in out_bin

    zw_pad = "\u200b" * (65_536 + 4_096 - 12) + gh_tok
    assert sanitize_diagnostic(zw_pad, max_len=70_000) == REDACTED

    sp_fit = " " * (65_536 - 10) + gh_tok
    assert sanitize_diagnostic(sp_fit, max_len=512) == REDACTED

    sp_far = " " * (65_536 + 4_096 - 12) + gh_tok
    assert "ghp_" not in sanitize_diagnostic(sp_far, max_len=512)

    long_jwt = _join("eyJ", "a" * 3_000, ".eyJ", "b" * 3_000, ".sig")
    out_jwt = sanitize_diagnostic("a" * (65_536 - 16) + " " + long_jwt, max_len=70_000)
    assert "eyJ" not in out_jwt
    assert REDACTED in out_jwt

    # Unrelated long input ending after a placeholder stays untouched by tail rule.
    assert "sk-redacted-placeholder123456" in sanitize_diagnostic(
        "a" * (65_536 - 40) + " sk-redacted-placeholder123456", max_len=70_000
    )


def test_ansi_and_unicode_scrubbing() -> None:
    raw = (
        "\x1b[31;1mred\x1b[0m "
        "\x1b]0;title\x07"
        "\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x1b\\ "
        "\x1bPdcs_payload\x1b\\ok "
        "\x1bXsos\x1b\\ "
        "\x1b^pm\x1b\\ "
        "\x1b_apc\x1b\\ "
        "\x1bMup "
        "\x9b32mgreen\x9b0m "
        "\x00\x01\x08\x0b\x0c\x1f\x7f\x80\x9f"
        "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
        "\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e"
        "\ud800\udfff"
    )
    out = sanitize_diagnostic(raw + "\x1bPunterminated")
    assert out == "red link ok up green"
    for ch in out:
        assert unicodedata.category(ch) != "Cs"

    multiline = "a\r\nb\rc\u2028d\u2029e\tf"
    assert sanitize_diagnostic(multiline, single_line=False) == "a\nb\nc\nd\ne\tf"
    assert sanitize_diagnostic(multiline, single_line=True) == "a b c d e f"

    obfuscated = _join("sk-", "proj-", "\u200b", "AbCdEf", "\u202e", "123456")
    assert sanitize_diagnostic(f"err {obfuscated}") == f"err {REDACTED}"

    iso_and_c1 = (
        "\x1b(Bascii "
        "\x1b)0\x1b*A\x1b+B\x1b-A\x1b.A\x1b/A"
        "\x1b$@\x1b$A\x1b$B\x1b$(C\x1b$)D\x1b$*E\x1b$+F"
        "mid "
        "\x9d0;hidden_osc_st\x9c"
        "\x9d0;hidden_osc_bel\x07"
        "\x9d0;hidden_osc_escst\x1b\\"
        "\x90hidden_dcs\x9c"
        "\x98hidden_sos\x1b\\"
        "\x9ehidden_pm\x9c"
        "\x9fhidden_apc\x1b\\"
        "end"
    )
    assert sanitize_diagnostic(iso_and_c1) == "ascii mid end"
    assert sanitize_diagnostic("\x1b\u200b[31mred\x1b\u200c[0m") == "red"
    assert sanitize_diagnostic("\x1b\u200b]0;smuggled\x07ok") == "ok"
    assert sanitize_diagnostic("\x1b\u2060(Bok") == "ok"
    assert sanitize_diagnostic("a\x1b]0;unterm_osc") == "a"
    assert sanitize_diagnostic("a\x1b]0;unterm_osc\nb", single_line=False) == "a\nb"
    assert sanitize_diagnostic("a\x1b]0;unterm_osc\x1b[31mred") == "ared"
    assert sanitize_diagnostic("a\x9d0;unterm_c1\x1b[31mred") == "ared"
    assert sanitize_diagnostic("a\x9d0;unterm_c1\nb", single_line=False) == "a\nb"
    assert sanitize_diagnostic("a\x9d0;unterm_c1") == "a"
    assert sanitize_diagnostic("a\x90unterm_dcs\nb", single_line=False) == "a\nb"
    assert sanitize_diagnostic("a\x9funterm_apc") == "a"
    iso_secret = _join("sk-", "\x1b(B", "proj-", "\u200b", "AbCdEf123456")
    assert sanitize_diagnostic(f"k={iso_secret}") == f"k={REDACTED}"


def test_pem_and_ppk_redaction_preserves_public_keys() -> None:
    pem_rsa = _join("-----BEGIN ", "RSA PRIVATE KEY-----\n", "MIIE", "fakebody\n", "-----END ", "RSA PRIVATE KEY-----")
    pem_openssh = _join(
        "-----BEGIN ", "OPENSSH PRIVATE KEY-----\n", "b3BlbnNzaA", "fake\n", "-----END ", "OPENSSH PRIVATE KEY-----"
    )
    pem_pgp = _join(
        "-----BEGIN ", "PGP PRIVATE KEY BLOCK-----\n", "lQOY", "fake\n", "-----END ", "PGP PRIVATE KEY BLOCK-----"
    )
    pem_trunc = _join("-----BEGIN ", "EC PRIVATE KEY-----\n", "MHcC", "truncatedbody")
    pem_pub = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----"
    ssh_pub_ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexamplekey user@host"
    ssh_pub_rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgexamplekey user@host"

    assert sanitize_diagnostic(f"before\n{pem_rsa}\nafter", single_line=False) == f"before\n{REDACTED}\nafter"
    assert sanitize_diagnostic(pem_openssh) == REDACTED
    assert sanitize_diagnostic(pem_pgp) == REDACTED
    assert sanitize_diagnostic(f"k={pem_trunc}") == f"k={REDACTED}"
    assert sanitize_diagnostic(pem_pub, single_line=False) == pem_pub
    assert sanitize_diagnostic(ssh_pub_ed) == ssh_pub_ed
    assert sanitize_diagnostic(ssh_pub_rsa) == ssh_pub_rsa

    malformed_then_real = f"-----BEGIN {'A' * 90} {pem_openssh}"
    assert REDACTED in sanitize_diagnostic(malformed_then_real)
    assert "b3BlbnNzaA" not in sanitize_diagnostic(malformed_then_real)

    trunc_then_pub = f"{pem_trunc}\n{pem_pub}"
    out_tp = sanitize_diagnostic(trunc_then_pub, single_line=False)
    assert out_tp == f"{REDACTED}\n{pem_pub}"

    ppk = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519\n",
        "Public-Lines: 1\n",
        "AAAAC3NzaC1lZDI1NTE5AAAAIpub\n",
        "Private-",
        "Lines: 2\n",
        "AAAAIsec1\n",
        "AAAAIsec2\n",
        "Private-",
        "MAC: 0123abcd4567\n",
        "Tail: ok",
    )
    out_ppk = sanitize_diagnostic(ppk, single_line=False)
    assert "Public-Lines: 1\nAAAAC3NzaC1lZDI1NTE5AAAAIpub" in out_ppk
    assert "AAAAIsec1" not in out_ppk
    assert "0123abcd4567" not in out_ppk
    assert f"{REDACTED}\nTail: ok" in out_ppk

    ppk_inline = _join("prefix ", "Private-", "Lines: 1 ", "AAAAIsec ", "Private-", "MAC: deadbeef", " suffix")
    assert sanitize_diagnostic(ppk_inline) == f"prefix {REDACTED} suffix"
    mac_only = _join("Private-", "MAC: deadbeef1234")
    assert sanitize_diagnostic(mac_only) == REDACTED
    hash_only = _join("Private-", "Hash: cafebabe1234")
    assert sanitize_diagnostic(hash_only) == REDACTED
    both_inline = _join("a ", "Private-", "MAC: deadbeef ", "Private-", "Hash: cafebabe b")
    assert sanitize_diagnostic(both_inline) == f"a {REDACTED} {REDACTED} b"
    ppk_hash = _join(
        "Private-",
        "Lines: 1\n",
        "AAAAIsec1\n",
        "Private-",
        "Hash: 0123abcd4567\n",
        "Tail: ok",
    )
    assert sanitize_diagnostic(ppk_hash, single_line=False) == f"{REDACTED}\nTail: ok"
    ppk_inline_only = _join("prefix ", "Private-", "Lines: 1 ", "PRIV", "INLINE")
    assert sanitize_diagnostic(ppk_inline_only) == f"prefix {REDACTED}"
    assert sanitize_diagnostic(ppk_inline_only + "\nTail: ok", single_line=False) == f"prefix {REDACTED}\nTail: ok"
    ppk_inline_then_mac = _join("Private-", "Lines: 1 ", "PRIV", "INLINE\n", "Private-", "MAC: deadbeef\nTail: ok")
    assert sanitize_diagnostic(ppk_inline_then_mac, single_line=False) == f"{REDACTED}\nTail: ok"
    ppk_inline_suffix = _join("prefix ", "Private-", "Lines: 1 ", "PRIV", "INLINE suffix")
    assert sanitize_diagnostic(ppk_inline_suffix) == f"prefix {REDACTED} suffix"
    ppk_escaped = _join(
        '{"k": "PuTTY-User-Key-File-3: ssh-ed25519\\n',
        "Private-",
        "Lines: 2\\n",
        "AAAAIsec1\\n",
        "AAAAIsec2\\n",
        "Private-",
        'MAC: deadbeef"}',
    )
    out_esc = sanitize_diagnostic(ppk_escaped)
    assert "AAAAIsec1" not in out_esc
    assert "deadbeef" not in out_esc
    assert out_esc == f'{{"k": "PuTTY-User-Key-File-3: ssh-ed25519\\n{REDACTED}\\n"}}'
    pl_redacted = _join("Private-", "Lines: ", REDACTED)
    assert sanitize_diagnostic(pl_redacted) == pl_redacted

    overlap_pem = _join(
        "-----BEGIN ", "-----BEGIN ", "RSA PRIVATE KEY-----\n", "MIIEfake\n", "-----END ", "RSA PRIVATE KEY-----"
    )
    assert sanitize_diagnostic(overlap_pem) == f"-----BEGIN {REDACTED}"
    overlap_end_pem = _join(
        "-----BEGIN ", "RSA PRIVATE KEY-----\n", "MIIEfake\n", "-----END ", "-----END ", "RSA PRIVATE KEY-----"
    )
    assert sanitize_diagnostic(overlap_end_pem) == REDACTED
    multi_pem = _join(
        "-----BEGIN ",
        "K0 PRIVATE KEY----- ",
        "-----BEGIN ",
        "K1 PRIVATE KEY-----\nbody1\n-----END ",
        "K1 PRIVATE KEY-----\n",
        "-----BEGIN ",
        "K2 PRIVATE KEY-----",
    )
    out_multi_pem = sanitize_diagnostic(multi_pem, single_line=False)
    assert "PRIVATE KEY" not in out_multi_pem
    assert "body1" not in out_multi_pem

    # I5: multi-block inline, back-to-back without trailers, blank lines, nested Private-Lines:, trailer+Private-Lines:
    ppk_b2b = _join(
        "Private-",
        "Lines: 1 ",
        "secOne ",
        "Private-",
        "MAC: macOne ",
        "Private-",
        "Lines: 1 ",
        "secTwo ",
        "Private-",
        "MAC: macTwo",
    )
    ppk_b2b_notr = _join("Private-", "Lines: 1 ", "secOne ", "Private-", "Lines: 1 ", "secTwo")
    ppk_b2b_mixed = _join(
        "Private-", "Lines: 1 ", "secOne ", "Private-", "MAC: macOne ", "Private-", "Lines: 1 ", "secTwo"
    )
    ppk_blank = _join("Private-", "Lines: 2\n\n", "secOne\n\n", "secTwo\n", "Private-", "MAC: macOne\nTail: ok")
    ppk_nested = _join(
        "Private-",
        "Lines: 2\n",
        "secOne\n",
        "Private-",
        "Lines: 1\n",
        "secTwo\n",
        "Private-",
        "MAC: macOne\nTail: ok",
    )
    ppk_tr_then_pl = _join(
        "Private-",
        "Lines: 1\n",
        "secOne\n",
        "Private-",
        "MAC: macOne ",
        "Private-",
        "Lines: 1 ",
        "secTwo\nTail: ok",
    )
    ppk_inline_multi = _join("Private-", "Lines: 3 ", "sA ", "sB ", "sC ", "Tail: ok")
    ppk_inline_big = _join("Private-", "Lines: 999\n") + ("secLine\n" * 30)
    ppk_inline_extra = _join("Private-", "Lines: 1 ", "secOne ", "keepWord ", "Private-", "MAC: macOne")
    ppk_non_digit_then_real = _join("Private-", "Lines: ", REDACTED, " ", "Private-", "Lines: 1 ", "secOne")
    for s in (
        ppk_b2b,
        ppk_b2b_notr,
        ppk_b2b_mixed,
        ppk_blank,
        ppk_nested,
        ppk_tr_then_pl,
        ppk_inline_multi,
        ppk_inline_big,
        ppk_inline_extra,
        ppk_non_digit_then_real,
    ):
        p1 = sanitize_diagnostic(s, max_len=None, single_line=False)
        p2 = sanitize_diagnostic(p1, max_len=None, single_line=False)
        p3 = sanitize_diagnostic(p2, max_len=None, single_line=False)
        assert p1 == p2 == p3, f"non-idempotent PPK for {s!r}: {p1!r} -> {p2!r} -> {p3!r}"
        for leaked in ("secOne", "secTwo", "macOne", "macTwo", "sA", "sB", "sC", "secLine"):
            assert leaked not in p1, f"leaked {leaked!r} in {p1!r}"
    assert sanitize_diagnostic(ppk_b2b) == f"{REDACTED} {REDACTED}"
    assert sanitize_diagnostic(ppk_b2b_notr) == f"{REDACTED} {REDACTED}"
    assert sanitize_diagnostic(ppk_b2b_mixed) == f"{REDACTED} {REDACTED}"
    assert sanitize_diagnostic(ppk_blank, single_line=False) == f"{REDACTED}\nTail: ok"
    assert sanitize_diagnostic(ppk_nested, single_line=False) == f"{REDACTED}\n{REDACTED}\nTail: ok"
    assert sanitize_diagnostic(ppk_inline_multi) == f"{REDACTED} Tail: ok"
    assert sanitize_diagnostic(ppk_inline_extra) == f"{REDACTED} keepWord {REDACTED}"
    assert sanitize_diagnostic(ppk_non_digit_then_real) == f"{pl_redacted} {REDACTED}"


@pytest.mark.parametrize(
    "token",
    [
        _join("sk-", "proj-", "0123456789abcdef"),
        _join("sk-", "svcacct-", "0123456789abcdef"),
        _join("sk-", "admin-", "0123456789abcdef"),
        _join("sk-", "ant-", "0123456789abcdef"),
        _join("sk-", "or-v1-", "0123456789abcdef"),
        _join("sk-", "live-", "0123456789abcdef"),
        _join("sk-", "test-", "0123456789abcdef"),
        _join("sk-", "0123456789", "abcdefghij12"),
        _join("ghp_", "0123456789", "abcdefghij1234"),
        _join("gho_", "0123456789", "abcdefghij1234"),
        _join("ghu_", "0123456789", "abcdefghij1234"),
        _join("ghs_", "0123456789", "abcdefghij1234"),
        _join("ghr_", "0123456789", "abcdefghij1234"),
        _join("github_pat_", "0123456789", "abcdefghij1234"),
        _join("AIza", "0123456789", "abcdefghij_-"),
        _join("ya29.", "0123456789", "abcdefghij._-"),
        _join("GOCSPX-", "0123456789", "abcdefghij_-"),
        _join("AKIA", "0123456789", "ABCDEF"),
        _join("ASIA", "0123456789", "ABCDEF"),
        _join("xoxb-", "1234-5678-", "abcdef"),
        _join("xoxp-", "1234-5678-", "abcdef"),
        _join("xoxa-", "1234-5678-", "abcdef"),
        _join("xoxr-", "1234-5678-", "abcdef"),
        _join("xoxs-", "1234-5678-", "abcdef"),
        _join("rk_live_", "0123456789", "abcdef12"),
        _join("pk_test_", "0123456789", "abcdef12"),
        _join("sk_live_", "0123456789", "abcdef12"),
        _join("eyJ", "hbGciOiJI", ".eyJ", "zdWIiOiIx", ".SflKxwRJS"),
        _join("npm_", "0123456789", "abcdefghij12"),
        _join("pypi-", "0123456789", "abcdefghij_-"),
        _join("hf_", "0123456789", "abcdefghij12"),
        _join("123456789", ":AA", "abcdefghijklmnopqrstuvwxyz012345"),
    ],
)
def test_high_signal_token_prefixes(token: str) -> None:
    assert sanitize_diagnostic(f"leak=({token})") == f"leak=({REDACTED})"


def test_token_boundaries_and_webhooks() -> None:
    assert sanitize_diagnostic("sk-redacted-placeholder123456") == "sk-redacted-placeholder123456"
    assert sanitize_diagnostic("task-proj-0123456789abcdef") == "task-proj-0123456789abcdef"

    w1 = _join("https://example.invalid", "/services/T0123/B0456/", "AbCdEf1234")
    assert sanitize_diagnostic(w1) == f"https://example.invalid/services/{REDACTED}"
    w2 = _join("https://example.invalid", "/api/webhooks/123456789/", "tok_abc-1.2?wait=true")
    assert sanitize_diagnostic(w2) == f"https://example.invalid/api/webhooks/{REDACTED}?wait=true"
    w3 = _join("https://example.invalid", "/hooks/catch/98765/", "xyz_987")
    assert sanitize_diagnostic(w3) == f"https://example.invalid/hooks/catch/{REDACTED}"
    w4 = _join("https://example.invalid", "/api/v10/webhooks/123456789/", "tok_abc-1.2?wait=true")
    assert sanitize_diagnostic(w4) == f"https://example.invalid/api/v10/webhooks/{REDACTED}?wait=true"
    w5 = _join("https://example.invalid", "/webhooks/123456789/", "tok_abc-1.2")
    assert sanitize_diagnostic(w5) == f"https://example.invalid/webhooks/{REDACTED}"
    tg = _join("https://example.invalid/bot", "123456789", ":AA", "abcdefghijklmnopqrstuvwxyz012345", "/sendMessage")
    assert sanitize_diagnostic(tg) == f"https://example.invalid/bot{REDACTED}/sendMessage"
    tg_long_digits = _join("123456789012", ":AA", "abcdefghijklmnopqrstuvwxyz012345")
    assert sanitize_diagnostic(tg_long_digits) == tg_long_digits


def test_url_userinfo_preserves_emails_and_plain_urls() -> None:
    url = _join("https://", "alice:s3cr3t", "@example.invalid/repo.git")
    assert sanitize_diagnostic(url) == f"https://{REDACTED}@example.invalid/repo.git"
    at_pw = _join("https://", "alice:p@ss@w0rd", "@example.invalid/repo.git")
    assert sanitize_diagnostic(at_pw) == f"https://{REDACTED}@example.invalid/repo.git"
    red_pw = _join("https://", f"{REDACTED}:s3cr3t", "@example.invalid/repo.git")
    assert sanitize_diagnostic(red_pw) == f"https://{REDACTED}@example.invalid/repo.git"
    red_user = _join("https://", f"alice:{REDACTED}", "@example.invalid/repo.git")
    assert sanitize_diagnostic(red_user) == f"https://{REDACTED}@example.invalid/repo.git"
    ipv6 = _join("https://", "alice:p@ss", "@[::1]:8080/repo.git")
    assert sanitize_diagnostic(ipv6) == f"https://{REDACTED}@[::1]:8080/repo.git"
    ssh_url = _join("ssh://", "git", "@example.invalid/org/repo.git")
    assert sanitize_diagnostic(ssh_url) == f"ssh://{REDACTED}@example.invalid/org/repo.git"
    assert sanitize_diagnostic("alice@example.invalid") == "alice@example.invalid"
    assert sanitize_diagnostic("https://example.invalid/path") == "https://example.invalid/path"
    mail_q = "https://example.invalid/path?email=alice@example.invalid"
    assert sanitize_diagnostic(mail_q) == mail_q
    mail_q_no_slash = "https://example.invalid?email=alice@example.invalid"
    assert sanitize_diagnostic(mail_q_no_slash) == mail_q_no_slash
    mail_frag_no_slash = "https://example.invalid#alice@example.invalid"
    assert sanitize_diagnostic(mail_frag_no_slash) == mail_frag_no_slash
    both_u_mail = _join("https://", "alice:pw", "@example.invalid?email=alice@example.invalid")
    assert sanitize_diagnostic(both_u_mail) == f"https://{REDACTED}@example.invalid?email=alice@example.invalid"
    comma_urls = _join("https://a.invalid,https://", "alice:", "s3cr", "3t", "@b.invalid")
    assert sanitize_diagnostic(comma_urls) == f"https://a.invalid,https://{REDACTED}@b.invalid"
    semi_urls = _join("https://a.invalid;https://", "alice:", "s3cr", "3t", "@b.invalid")
    assert sanitize_diagnostic(semi_urls) == f"https://a.invalid;https://{REDACTED}@b.invalid"
    paren_urls = _join("(https://a.invalid)https://", "alice:", "s3cr", "3t", "@b.invalid")
    assert sanitize_diagnostic(paren_urls) == f"(https://a.invalid)https://{REDACTED}@b.invalid"
    comma_email = "https://a.invalid,alice@example.invalid"
    assert sanitize_diagnostic(comma_email) == comma_email
    semi_email = "https://a.invalid;alice@example.invalid"
    assert sanitize_diagnostic(semi_email) == semi_email
    paren_email = "(https://a.invalid),alice@example.invalid"
    assert sanitize_diagnostic(paren_email) == paren_email

    # Userinfo punctuation (comma, semicolon, closing paren) before @.
    assert sanitize_diagnostic(_join("https://", "alice:pa,ss", "@example.invalid/repo")) == (
        f"https://{REDACTED}@example.invalid/repo"
    )
    assert sanitize_diagnostic(_join("https://", "alice:pa;ss", "@example.invalid/repo")) == (
        f"https://{REDACTED}@example.invalid/repo"
    )
    assert sanitize_diagnostic(_join("https://", "alice:pa)ss", "@example.invalid/repo")) == (
        f"https://{REDACTED}@example.invalid/repo"
    )
    assert sanitize_diagnostic(_join("https://", "alice:p@ss,w0rd)", "@example.invalid/repo")) == (
        f"https://{REDACTED}@example.invalid/repo"
    )
    assert sanitize_diagnostic(_join("https://", "alice:pa,ss", "@a.invalid,https://", "bob:pw2", "@b.invalid")) == (
        f"https://{REDACTED}@a.invalid,https://{REDACTED}@b.invalid"
    )
    assert sanitize_diagnostic(_join("https://a.invalid:8080,https://", "alice:pw", "@b.invalid")) == (
        f"https://a.invalid:8080,https://{REDACTED}@b.invalid"
    )
    assert sanitize_diagnostic(_join("(https://a.invalid),https://", "alice:pw", "@b.invalid")) == (
        f"(https://a.invalid),https://{REDACTED}@b.invalid"
    )
    assert sanitize_diagnostic(_join("(https://", "alice:pa,ss", "@example.invalid)")) == (
        f"(https://{REDACTED}@example.invalid)"
    )

    # JSON-escaped URL slashes (single- and double-escaped).
    assert sanitize_diagnostic(_join(r"https:\/\/", "alice:s3cr3t", r"@example.invalid\/repo")) == (
        rf"https:\/\/{REDACTED}@example.invalid\/repo"
    )
    assert (
        sanitize_diagnostic(
            _join(r'{"url": "https:\/\/', "alice:s3cr3t", r'@example.invalid\/path?email=bob@example.invalid"}')
        )
        == rf'{{"url": "https:\/\/{REDACTED}@example.invalid\/path?email=bob@example.invalid"}}'
    )
    assert sanitize_diagnostic(_join(r"https:\\/\\/", "alice:s3cr3t", r"@example.invalid\\/repo")) == (
        rf"https:\\/\\/{REDACTED}@example.invalid\\/repo"
    )
    assert (
        sanitize_diagnostic(_join(r"https:\/\/a.invalid,https:\/\/", "alice:pa,ss", r"@b.invalid\/repo"))
        == rf"https:\/\/a.invalid,https:\/\/{REDACTED}@b.invalid\/repo"
    )
    assert sanitize_diagnostic(_join(r"https:\/\/", "alice:pa;ss", r"@example.invalid\/repo")) == (
        rf"https:\/\/{REDACTED}@example.invalid\/repo"
    )
    esc_plain = r"https:\/\/example.invalid\/path?email=alice@example.invalid"
    assert sanitize_diagnostic(esc_plain) == esc_plain


def test_headers_bearer_basic_and_cli_flags() -> None:
    tok = _join("mySec", "retTok", "99")
    b64 = _join("dXNlcj", "pwYXNz")

    assert sanitize_diagnostic(f"Authorization: Bearer {tok}") == f"Authorization: Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Proxy-Authorization: Basic {b64}") == f"Proxy-Authorization: Basic {REDACTED}"
    digest = _join("Authorization: Digest ", 'username="alice", response="', tok, '"')
    assert sanitize_diagnostic(digest) == f"Authorization: Digest {REDACTED}"
    assert sanitize_diagnostic(f"Authorization: {tok}") == f"Authorization: {REDACTED}"
    assert sanitize_diagnostic(f"Cookie: sid={tok}; theme=dark") == f"Cookie: {REDACTED}"
    assert sanitize_diagnostic(f"Set-Cookie: sid={tok}; HttpOnly") == f"Set-Cookie: {REDACTED}"
    for hdr in ("X-Api-Key", "X-Auth-Token", "X-Access-Token", "Private-Token", "X-CSRF-Token", "X-Session-Token"):
        assert sanitize_diagnostic(f"{hdr}: {tok}") == f"{hdr}: {REDACTED}"

    extra = _join("git -c http.extraheader=", '"AUTHORIZATION: basic ', b64, '" fetch')
    assert sanitize_diagnostic(extra) == f'git -c http.extraheader="{REDACTED}" fetch'
    extra_unquoted = _join("git -c http.extraheader=", "AUTHORIZATION: basic ", b64)
    assert sanitize_diagnostic(extra_unquoted) == f"git -c http.extraheader={REDACTED}"
    extra_custom_unquoted = _join("git -c http.extraheader=", "X-Custom: ", tok, " extra")
    assert sanitize_diagnostic(extra_custom_unquoted) == f"git -c http.extraheader={REDACTED}"
    assert sanitize_diagnostic(f"https://example.invalid/?x-api-key={tok}&ok=1") == (
        f"https://example.invalid/?x-api-key={REDACTED}&ok=1"
    )
    assert sanitize_diagnostic(f'{{"Authorization": "Bearer {tok}", "ok": true}}') == (
        f'{{"Authorization": "Bearer {REDACTED}", "ok": true}}'
    )
    esc_cookie = _join('{\\"Cookie\\": \\"sid=', tok, '; theme=dark\\"}')
    assert sanitize_diagnostic(esc_cookie) == f'{{\\"Cookie\\": \\"{REDACTED}\\"}}'
    esc_auth = _join('{\\"Authorization\\": \\"Bearer ', tok, '\\"}')
    assert sanitize_diagnostic(esc_auth) == f'{{\\"Authorization\\": \\"Bearer {REDACTED}\\"}}'

    assert sanitize_diagnostic(f"got Bearer {tok}") == f"got Bearer {REDACTED}"
    assert sanitize_diagnostic(f"got Bearer token {tok}") == f"got Bearer token {REDACTED}"
    assert sanitize_diagnostic(f"got Bearer token {REDACTED}") == f"got Bearer token {REDACTED}"
    assert sanitize_diagnostic(f"got Basic {b64}") == f"got Basic {REDACTED}"
    assert sanitize_diagnostic("requires Bearer token") == "requires Bearer token"
    assert sanitize_diagnostic("requires Bearer token.") == "requires Bearer token."
    assert sanitize_diagnostic('expected "Bearer " prefix') == 'expected "Bearer " prefix'
    assert sanitize_diagnostic("Bearer (optional)") == "Bearer (optional)"
    assert sanitize_diagnostic("Basic authentication failed") == "Basic authentication failed"

    short_sec = _join("s3cr", "3t")
    sup_sec = _join("Super", "Secret99")
    assert sanitize_diagnostic(f"Authorization=Bearer {short_sec}") == f"Authorization=Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=Bearer {short_sec} ok=1") == f"Authorization=Bearer {REDACTED} ok=1"
    assert sanitize_diagnostic(f"Authorization=Bearer {short_sec}&ok=1") == f"Authorization=Bearer {REDACTED}&ok=1"
    assert sanitize_diagnostic(f'Authorization=Bearer "{short_sec}"') == f'Authorization=Bearer "{REDACTED}"'
    assert sanitize_diagnostic("Authorization=Bearer ${API_TOKEN}") == "Authorization=Bearer ${API_TOKEN}"
    assert sanitize_diagnostic(f"Authorization=Bearer ${{API_TOKEN}}{short_sec}") == f"Authorization=Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=Bearer {REDACTED}{short_sec}") == f"Authorization=Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Proxy-Authorization=Basic {b64}") == f"Proxy-Authorization=Basic {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=Token {short_sec}") == f"Authorization=Token {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=NTLM {b64}") == f"Authorization=NTLM {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=Negotiate {b64}") == f"Authorization=Negotiate {REDACTED}"
    assert (
        sanitize_diagnostic(_join("Authorization=Digest ", 'username="alice", response="', short_sec, '"'))
        == f"Authorization=Digest {REDACTED}"
    )
    assert (
        sanitize_diagnostic(_join("Authorization=OAuth ", 'oauth_token="a", oauth_signature="', short_sec, '"'))
        == f"Authorization=OAuth {REDACTED}"
    )
    assert sanitize_diagnostic(f"Bearer {REDACTED}{short_sec}") == f"Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Bearer ${{API_KEY}}{short_sec}") == f"Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Bearer token {REDACTED}{short_sec}") == f"Bearer token {REDACTED}"
    assert sanitize_diagnostic(f"Bearer token ${{API_KEY}}{short_sec}") == f"Bearer token {REDACTED}"
    assert sanitize_diagnostic(f"Bearer {short_sec}") == f"Bearer {REDACTED}"
    assert sanitize_diagnostic(f'Bearer "{sup_sec}"') == f'Bearer "{REDACTED}"'
    assert sanitize_diagnostic(f"Bearer token {REDACTED}") == f"Bearer token {REDACTED}"
    assert sanitize_diagnostic("Bearer token ${API_KEY}") == "Bearer token ${API_KEY}"
    assert sanitize_diagnostic("Bearer ${API_KEY}") == "Bearer ${API_KEY}"

    for flag in (
        "--oauth2-bearer",
        "--token",
        "--api-key",
        "--api_key",
        "--password",
        "--secret",
        "--auth",
        "--bearer",
    ):
        assert sanitize_diagnostic(f"cmd {flag}={tok} --ok") == f"cmd {flag}={REDACTED} --ok"
        assert sanitize_diagnostic(f"cmd {flag} = {tok} --ok") == f"cmd {flag} = {REDACTED} --ok"
        assert sanitize_diagnostic(f'cmd {flag} "{tok}" --ok') == f'cmd {flag} "{REDACTED}" --ok'
    assert sanitize_diagnostic(f"['tool', '--secret', '{tok}']") == f"['tool', '--secret', '{REDACTED}']"
    assert sanitize_diagnostic(f'["tool", "--token", "{tok}"]') == f'["tool", "--token", "{REDACTED}"]'
    assert (
        sanitize_diagnostic(f'[\\"tool\\", \\"--token\\", \\"{tok}\\"]')
        == f'[\\"tool\\", \\"--token\\", \\"{REDACTED}\\"]'
    )
    assert sanitize_diagnostic(f'curl --header "Authorization: Bearer {tok}" https://example.invalid') == (
        f'curl --header "Authorization: Bearer {REDACTED}" https://example.invalid'
    )
    assert sanitize_diagnostic(f'curl --header "X-Custom: {tok}" https://example.invalid') == (
        f'curl --header "{REDACTED}" https://example.invalid'
    )
    assert sanitize_diagnostic(f"curl --header=X-Custom: {tok} extra") == f"curl --header={REDACTED}"
    assert sanitize_diagnostic(f"curl --header=Authorization: Bearer {tok}") == (
        f"curl --header=Authorization: Bearer {REDACTED}"
    )
    creds = _join("alice", ":", tok)
    assert sanitize_diagnostic(f"curl -u {creds} https://example.invalid") == (
        f"curl -u {REDACTED} https://example.invalid"
    )
    assert sanitize_diagnostic(f"curl -u{creds} https://example.invalid") == (
        f"curl -u{REDACTED} https://example.invalid"
    )
    assert sanitize_diagnostic(f'curl -u"{creds}" https://example.invalid') == (
        f'curl -u"{REDACTED}" https://example.invalid'
    )
    assert sanitize_diagnostic(f"curl --user={creds}") == f"curl --user={REDACTED}"
    assert sanitize_diagnostic(f"['curl', '-u', '{creds}']") == f"['curl', '-u', '{REDACTED}']"
    assert sanitize_diagnostic("sudo -u root id") == "sudo -u root id"
    assert sanitize_diagnostic("sudo -uroot id") == "sudo -uroot id"
    assert sanitize_diagnostic(f"curl -u{REDACTED} https://example.invalid") == (
        f"curl -u{REDACTED} https://example.invalid"
    )
    assert sanitize_diagnostic("cmd --user alice") == "cmd --user alice"
    assert sanitize_diagnostic("['sudo', '-u', 'root', 'id']") == "['sudo', '-u', 'root', 'id']"
    assert sanitize_diagnostic("cmd --token-file /etc/tok --password-stdin") == (
        "cmd --token-file /etc/tok --password-stdin"
    )

    # Finding 2: rejected header, CLI flag, and KV candidates preserve skipped prefix text.
    assert sanitize_diagnostic("connection failed; Not-Authorization: irrelevant") == (
        "connection failed; Not-Authorization: irrelevant"
    )
    assert sanitize_diagnostic(f"connection failed; Not-Authorization: Bearer {tok}") == (
        f"connection failed; Not-Authorization: Bearer {REDACTED}"
    )
    assert sanitize_diagnostic('err Not-Cookie": irrelevant') == 'err Not-Cookie": irrelevant'
    assert sanitize_diagnostic("err --token', not_a_quote") == "err --token', not_a_quote"
    assert sanitize_diagnostic('err --token", plain') == 'err --token", plain'
    assert sanitize_diagnostic(f"err --token', plain --secret {tok}") == f"err --token', plain --secret {REDACTED}"
    assert sanitize_diagnostic("err not_a_key': irrelevant") == "err not_a_key': irrelevant"
    assert sanitize_diagnostic('err bad_token": irrelevant') == 'err bad_token": irrelevant'
    assert sanitize_diagnostic(f'err bad_token": irrelevant token="{tok}"') == (
        f'err bad_token": irrelevant token="{REDACTED}"'
    )

    # Finding 3: quoted secrets spanning newlines (including \r, U+2028, U+2029).
    p1, p2 = _join("part", "One"), _join("part", "Two")
    for sep in ("\n", "\r", "\r\n", "\u2028", "\u2029"):
        assert sanitize_diagnostic(f'password="{p1}{sep}{p2}"', single_line=False) == f'password="{REDACTED}"'
        assert sanitize_diagnostic(f'password="{p1}{sep}{p2}"', single_line=True) == f'password="{REDACTED}"'
    assert sanitize_diagnostic(f"secret='{p1}\n{p2}'", single_line=False) == f"secret='{REDACTED}'"
    assert sanitize_diagnostic(f'cmd --token "{p1}\u2028{p2}" --ok') == f'cmd --token "{REDACTED}" --ok'
    assert sanitize_diagnostic(f'Authorization: "Bearer {p1}\n{p2}"') == f'Authorization: "Bearer {REDACTED}"'
    assert sanitize_diagnostic(f'"Authorization: Bearer {p1}\n{p2}"') == f'"Authorization: Bearer {REDACTED}"'
    assert sanitize_diagnostic(_join('{"msg": "{\\"token\\": \\"', p1, "\n", p2, '\\"}"}')) == (
        f'{{"msg": "{{\\"token\\": \\"{REDACTED}\\"}}"}}'
    )
    assert sanitize_diagnostic(_join('{"msg": "{\\"token\\": \\"', p1, "\n", p2, '"}')) == (
        f'{{"msg": "{{\\"token\\": \\"{REDACTED}\\""}}'
    )
    assert sanitize_diagnostic(f'password="{p1}\\\n{p2}"') == f'password="{REDACTED}"'
    assert sanitize_diagnostic(f'password="{p1}\nnext line', single_line=False) == f'password="{REDACTED}"\nnext line'
    assert sanitize_diagnostic(f'password="{p1}\n{p2}"\nnext', single_line=False) == f'password="{REDACTED}"\nnext'

    # Finding 4: curl -H custom headers (case-sensitive, without false positives on -h/grep/df).
    assert sanitize_diagnostic(f'curl -H "X-Custom: {tok}" https://example.invalid') == (
        f'curl -H "{REDACTED}" https://example.invalid'
    )
    assert sanitize_diagnostic(f"curl -H 'X-Custom: {tok}' https://example.invalid") == (
        f"curl -H '{REDACTED}' https://example.invalid"
    )
    assert sanitize_diagnostic(f'curl -H "Authorization: Bearer {tok}" https://example.invalid') == (
        f'curl -H "Authorization: Bearer {REDACTED}" https://example.invalid'
    )
    assert sanitize_diagnostic(f'curl -H"X-Custom: {tok}" https://example.invalid') == (
        f'curl -H"{REDACTED}" https://example.invalid'
    )
    assert sanitize_diagnostic(f"curl -HX-Custom:{tok}") == f"curl -H{REDACTED}"
    assert sanitize_diagnostic(f"curl -H X-Custom: {tok}") == f"curl -H {REDACTED}"
    assert sanitize_diagnostic(f'curl -H="X-Custom: {tok}"') == f'curl -H="{REDACTED}"'
    assert sanitize_diagnostic(f"['curl', '-H', 'X-Custom: {tok}']") == f"['curl', '-H', '{REDACTED}']"
    assert sanitize_diagnostic(f'[\\"curl\\", \\"-H\\", \\"X-Custom: {tok}\\"]') == (
        f'[\\"curl\\", \\"-H\\", \\"{REDACTED}\\"]'
    )
    assert sanitize_diagnostic(f'curl -h "X-Custom: {tok}"') == f'curl -h "X-Custom: {tok}"'
    assert sanitize_diagnostic("grep -H pattern file") == "grep -H pattern file"
    assert sanitize_diagnostic("df -H /tmp") == "df -H /tmp"
    assert sanitize_diagnostic("grep -H foo https://example.invalid") == "grep -H foo https://example.invalid"
    assert sanitize_diagnostic("grep -H http://example.invalid") == "grep -H http://example.invalid"

    # Finding 7: leading Unicode spaces (e.g. NBSP, EM SPACE, IDEOGRAPHIC SPACE) before auth schemes.
    assert sanitize_diagnostic(f"Authorization=\u00a0Bearer {short_sec}") == f"Authorization=\u00a0Bearer {REDACTED}"
    assert sanitize_diagnostic(f"Authorization=\u00a0Bearer\u00a0{short_sec}") == (
        f"Authorization=\u00a0Bearer {REDACTED}"
    )
    assert sanitize_diagnostic(f"Authorization=\u00a0Bearer \u2003{short_sec} ok=1") == (
        f"Authorization=\u00a0Bearer {REDACTED} ok=1"
    )
    assert (
        sanitize_diagnostic(f'Authorization=\u00a0"Bearer {short_sec}"') == f'Authorization=\u00a0"Bearer {REDACTED}"'
    )
    assert (
        sanitize_diagnostic(_join("Authorization=\u00a0Digest ", 'username="alice", response="', short_sec, '"'))
        == f"Authorization=\u00a0Digest {REDACTED}"
    )
    assert sanitize_diagnostic(f"Authorization: \u00a0Bearer {short_sec}") == f"Authorization: \u00a0Bearer {REDACTED}"
    assert sanitize_diagnostic(f"token:\u00a0Bearer {short_sec}") == f"token:\u00a0Bearer {REDACTED}"
    assert sanitize_diagnostic(f"token:\u00a0Bearer\u00a0{short_sec}") == f"token:\u00a0{REDACTED}"
    assert sanitize_diagnostic(f'token:\u00a0"Bearer {short_sec}"') == f'token:\u00a0"{REDACTED}"'
    assert sanitize_diagnostic(f"token=\u3000Basic {b64}") == f"token=\u3000Basic {REDACTED}"
    assert sanitize_diagnostic(f"token:\u00a0Bearer {short_sec} ok=1") == f"token:\u00a0Bearer {REDACTED} ok=1"
    assert sanitize_diagnostic("token:\u00a0") == "token:"
    assert sanitize_diagnostic("token:\u00a0", single_line=False) == "token:\u00a0"


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "api_key",
        "api-key",
        "apikey",
        "access_key",
        "accessKey",
        "secret_key",
        "consumer_key",
        "consumerKey",
        "client_secret",
        "clientSecret",
        "dbPassword",
        "private_key",
        "privateKey",
        "auth_token",
        "authToken",
        "refresh_token",
        "refreshToken",
        "session_id",
        "session_token",
        "sessionToken",
        "cookie",
        "credential",
        "credentials",
        "signing_key",
        "signingKey",
        "webhook_secret",
        "webhookSecret",
        "webhook_url",
        "ovh_app_key",
        "ovh_consumer",
        "ovh_application",
        "ovh_signature",
        "bearer",
        "x-api-key",
    ],
)
def test_kv_json_env_secret_keys_and_placeholders(key: str) -> None:
    val = _join("val_", "987654", "_secret")
    assert sanitize_diagnostic(f"{key}={val}") == f"{key}={REDACTED}"
    assert sanitize_diagnostic(f'{{"{key}": "{val}", "ok": 1}}') == f'{{"{key}": "{REDACTED}", "ok": 1}}'
    assert (
        sanitize_diagnostic(f'{{\\"{key}\\":\\"{val}\\",\\"ok\\":1}}') == f'{{\\"{key}\\":\\"{REDACTED}\\",\\"ok\\":1}}'
    )
    assert sanitize_diagnostic(f"{key}: '{val}'") == f"{key}: '{REDACTED}'"
    for placeholder in (REDACTED, "<redacted>", "***", "none", "null", "true", "false", "${API_KEY}"):
        assert sanitize_diagnostic(f"{key}={placeholder}") == f"{key}={placeholder}"
    assert sanitize_diagnostic(f'{{"{key}": ""}}') == f'{{"{key}": ""}}'
    assert sanitize_diagnostic(f"{key}=''") == f"{key}=''"


def test_kv_prefixed_env_and_short_bearer() -> None:
    val = _join("s3cr", "3t")
    assert sanitize_diagnostic(f"OPENAI_API_KEY={val}") == f"OPENAI_API_KEY={REDACTED}"
    assert sanitize_diagnostic(f'{{"MY_DB_PASSWORD": "{val}"}}') == f'{{"MY_DB_PASSWORD": "{REDACTED}"}}'
    assert sanitize_diagnostic(f'{{"secret": "a\\"{val}", "ok": 1}}') == f'{{"secret": "{REDACTED}", "ok": 1}}'
    esc_inner = _join('{\\"secret\\": \\"a\\\\\\"', val, '\\", \\"ok\\": 1}')
    assert sanitize_diagnostic(esc_inner) == f'{{\\"secret\\": \\"{REDACTED}\\", \\"ok\\": 1}}'
    esc_bs = _join(r"{\"secret\": \"", val, r"\\\\\", \"ok\": 1}")
    assert sanitize_diagnostic(esc_bs) == f'{{\\"secret\\": \\"{REDACTED}\\", \\"ok\\": 1}}'
    esc_trunc = _join('{"msg": "{\\"token\\": \\"', val, '"}')
    assert sanitize_diagnostic(esc_trunc) == f'{{"msg": "{{\\"token\\": \\"{REDACTED}\\""}}'
    assert sanitize_diagnostic(f"token: Bearer {val}") == f"token: Bearer {REDACTED}"
    assert sanitize_diagnostic(f"token: Bearer {REDACTED}") == f"token: Bearer {REDACTED}"
    assert sanitize_diagnostic("Authorization: Bearer ${API_TOKEN}") == "Authorization: Bearer ${API_TOKEN}"
    assert sanitize_diagnostic("cmd --token=${API_TOKEN} --ok") == "cmd --token=${API_TOKEN} --ok"
    assert sanitize_diagnostic("api_key=${API_KEY}, ok=1") == "api_key=${API_KEY}, ok=1"
    assert sanitize_diagnostic('{"api_key":${API_KEY}}') == '{"api_key":${API_KEY}}'
    assert sanitize_diagnostic(f"api_key=${{API_KEY}}{val}") == f"api_key={REDACTED}"
    assert sanitize_diagnostic(f'{{"token": "Bearer {val}"}}') == f'{{"token": "{REDACTED}"}}'
    assert sanitize_diagnostic(f"token={REDACTED}{val}") == f"token={REDACTED}"
    sup = _join("Super", "Secret99")
    assert sanitize_diagnostic(f"token=[abc]{sup}") == f"token={REDACTED}"
    assert sanitize_diagnostic("token=a[b]c") == f"token={REDACTED}"
    assert sanitize_diagnostic("token=foo{bar}baz") == f"token={REDACTED}"
    assert sanitize_diagnostic(f"token=[a,{sup}]") == f"token={REDACTED}"
    assert sanitize_diagnostic("token=[abc]") == f"token={REDACTED}"
    assert sanitize_diagnostic("token=[REDACTED]]") == f"token={REDACTED}]"
    assert sanitize_diagnostic("[token=[abc]]") == f"[token={REDACTED}]"
    assert sanitize_diagnostic(f'token=ab"{sup}') == f"token={REDACTED}"
    assert sanitize_diagnostic(f"token=ab'{sup}") == f"token={REDACTED}"
    assert sanitize_diagnostic(f'token=ab""{sup}') == f"token={REDACTED}"
    assert sanitize_diagnostic(f'token=ab"{sup}" ok=1') == f'token={REDACTED}" ok=1'
    assert sanitize_diagnostic("token=[a,b]\nok=1", single_line=False) == f"token={REDACTED}\nok=1"
    assert sanitize_diagnostic(f"token=[a,{sup}] ok=1") == f"token={REDACTED} ok=1"
    assert sanitize_diagnostic("token=a[redacted]b") == f"token={REDACTED}"
    assert sanitize_diagnostic(f'token={{"a":{sup}}}') == f"token={REDACTED}"
    assert sanitize_diagnostic(f'{{"token": [abc]{sup}, "ok": 1}}') == f'{{"token": {REDACTED}, "ok": 1}}'


def test_truncation_utf8_and_redacted_atomicity() -> None:
    assert sanitize_diagnostic("abcdefghij", max_len=10) == "abcdefghij"
    assert sanitize_diagnostic("abcdefghijk", max_len=10) == "abcdefg..."
    assert sanitize_diagnostic("abcdef", max_len=3) == "abc"
    assert sanitize_diagnostic("tok=[REDACTED] end", max_len=12) == "tok=..."
    assert sanitize_diagnostic("tok=[REDACTED] end", max_len=17) == "tok=[REDACTED]..."
    assert sanitize_diagnostic("[REDACTED]x", max_len=5) == "..."
    assert sanitize_diagnostic("[REDACTED]", max_len=3) == ""

    assert sanitize_diagnostic("cafééé", max_len=None, max_bytes=8) == "café..."
    assert sanitize_diagnostic("cafééé", max_len=None, max_bytes=7) == "caf..."
    assert sanitize_diagnostic("héllo [REDACTED] world", max_len=None, max_bytes=14) == "héllo ..."
    assert sanitize_diagnostic("😀😀😀", max_len=None, max_bytes=3) == ""
    both = sanitize_diagnostic("é" * 10, max_len=10, max_bytes=10)
    assert len(both.encode("utf-8")) <= 10
    assert both.endswith("...")


def test_idempotency_across_cases() -> None:
    tok = _join("sk-", "proj-", "AbCdEf123456GhIj")
    b64 = _join("dXNlcj", "pwYXNz")
    sec = _join("s3cr", "3t")
    samples = [
        f"Authorization: Bearer {tok}",
        f"Proxy-Authorization: Basic {b64}",
        f"Cookie: sid={tok}; a=b",
        _join("https://", "u:p@ss", "@example.invalid/services/T01/B02/", "secret123"),
        _join("https://", f"u:{REDACTED}", "@example.invalid/api/v1/webhooks/123/", "tok_abc"),
        f'curl --header "Authorization: Bearer {tok}" --header "X-Custom: {tok}" -u alice:{tok}',
        f"curl --header=X-Custom: {tok} extra",
        f"curl --header=Authorization: Bearer {tok}",
        f"curl -ualice:{tok}",
        f"['tool', '--secret', '{tok}']",
        f'["tool", "--token", "{tok}"]',
        _join("git -c http.extraheader=", '"AUTHORIZATION: basic ', b64, '"'),
        _join("git -c http.extraheader=", "AUTHORIZATION: basic ", b64),
        f'{{"token": "{tok}", "password": "{sec}", "empty": "", "flag": true}}',
        f'{{\\"Cookie\\": \\"sid={tok}; a=b\\", \\"clientSecret\\": \\"{sec}\\"}}',
        _join("Private-", "Lines: 1\n", "AAAAsec\n", "Private-", "MAC: deadbeef"),
        _join("Private-", "Lines: 1\n", "AAAAsec\n", "Private-", "Hash: cafebabe"),
        _join("Private-", "Lines: 1 ", "PRIV", "INLINE"),
        _join("Private-", "Lines: 1\\n", "AAAAsec\\n", "Private-", "MAC: deadbeef"),
        _join("-----BEGIN ", "PRIVATE KEY-----\n", "MIIEfake\n", "-----END ", "PRIVATE KEY-----"),
        f"tok=Bearer {tok}",
        f"got Bearer token {tok}",
        f"tok=[REDACTED] {tok}",
        "api_key=${API_KEY}",
        "alice@example.invalid https://example.invalid/ok",
        f'password="{sec}\nnext line',
        f"secret='{sec}\nnext line",
        'token="\nnext line',
        f'cmd --token "{sec}\nnext line',
        f'Authorization: "Bearer {sec}\nnext line',
        f'"Authorization: Bearer {sec}\nnext line',
        f'{{\\"token\\": \\"{sec}\nnext line',
        f"Authorization=Bearer {sec}",
        f"Proxy-Authorization=Basic {b64}",
        f"Authorization=Bearer {REDACTED}{sec}",
        f"Bearer {REDACTED}{sec}",
        f"Bearer ${{API_KEY}}{sec}",
        f"Bearer token {REDACTED}{sec}",
        f"Bearer token ${{API_KEY}}{sec}",
        f"Bearer {sec}",
        f'Bearer "{sec}"',
        f"token=[abc]{sec}",
        "token=a[b]c",
        "token=foo{bar}baz",
        f"token=[a,{sec}]",
        "token=[abc]",
        "token=[REDACTED]]",
        f'token=ab"{sec}',
        f"token=ab'{sec}",
        _join("https://a.invalid,https://", "u:p", "@b.invalid"),
        "https://a.invalid,alice@example.invalid",
        _join(
            "Private-",
            "Lines: 1 ",
            "sec1 ",
            "Private-",
            "MAC: m1 ",
            "Private-",
            "Lines: 1 ",
            "sec2 ",
            "Private-",
            "MAC: m2",
        ),
        _join("Private-", "Lines: 2\n\n", "sec1\n\n", "sec2\n", "Private-", "MAC: m1"),
        _join("Private-", "Lines: 2\n", "sec1\n", "Private-", "Lines: 1\n", "sec2\n", "Private-", "MAC: m1"),
        _join("https://", "alice:pa,ss", "@example.invalid/repo"),
        _join("https://", "alice:pa;ss)", "@example.invalid/repo"),
        _join(r"https:\/\/", "alice:pa,ss", r"@example.invalid\/repo"),
        _join(r"https:\\/\\/", "alice:s3cr3t", r"@example.invalid\\/repo"),
        "connection failed; Not-Authorization: irrelevant",
        f"connection failed; Not-Authorization: Bearer {sec}",
        f'err bad_token": irrelevant token="{sec}"',
        f"err --token', plain --secret {sec}",
        f'password="{sec}\nnextPart"',
        f'password="{sec}\u2028nextPart"',
        f'Authorization: "Bearer {sec}\nnextPart"',
        _join('{"msg": "{\\"token\\": \\"', sec, "\nnextPart", '\\"}"}'),
        f'curl -H "X-Custom: {tok}" https://example.invalid',
        f"curl -H 'X-Custom: {tok}' https://example.invalid",
        f"curl -HX-Custom:{tok}",
        f'curl -H="X-Custom: {tok}"',
        f"['curl', '-H', 'X-Custom: {tok}']",
        "grep -H pattern file",
        f"Authorization=\u00a0Bearer {sec}",
        f"Authorization=\u00a0Bearer\u00a0{sec}",
        f'Authorization=\u00a0Digest username="alice", response="{sec}"',
        f"token:\u00a0Bearer {sec}",
        f"token:\u00a0Bearer\u00a0{sec}",
        f'token:\u00a0"Bearer {sec}"',
        f"token=\u3000Basic {b64}",
    ]
    for sample in samples:
        p1 = sanitize_diagnostic(sample, max_len=200, single_line=True)
        p2 = sanitize_diagnostic(p1, max_len=200, single_line=True)
        p3 = sanitize_diagnostic(p2, max_len=200, single_line=True)
        assert p1 == p2 == p3, f"non-idempotent for {sample!r}: {p1!r} -> {p2!r} -> {p3!r}"

    # Raw-cap boundary idempotency (Finding 6).
    gh_tok = _join("ghp_", "0123456789", "abcdefghij1234")
    for capped_sample in (
        "a" * (65_536 - 11) + " " + gh_tok,
        "a" * (65_536 - 5) + " " + gh_tok,
        "\u200b" * (65_536 + 4_096 - 12) + gh_tok,
    ):
        c1 = sanitize_diagnostic(capped_sample, max_len=70_000, single_line=True)
        c2 = sanitize_diagnostic(c1, max_len=70_000, single_line=True)
        assert c1 == c2


def _measure_process_time(fn_input: str, *, max_len: int | None, reps: int = 3) -> float:
    best = float("inf")
    for _ in range(reps):
        t0 = time.process_time()
        sanitize_diagnostic(fn_input, max_len=max_len)
        best = min(best, time.process_time() - t0)
    return best


def test_linear_time_adversarial_inputs() -> None:
    unclosed_pem_unit = _join("-----BEGIN ", "RSA PRIVATE KEY-----")
    out_2000 = sanitize_diagnostic(unclosed_pem_unit * 2000, max_len=None)
    assert "PRIVATE KEY" not in out_2000
    assert REDACTED in out_2000

    pem_800 = _measure_process_time(unclosed_pem_unit * 800, max_len=None, reps=5)
    pem_3200 = _measure_process_time(unclosed_pem_unit * 3200, max_len=None, reps=5)
    assert pem_3200 <= max(pem_800 * 10.0, 0.01), f"unclosed PEM super-linear: 800={pem_800:.5f}s 3200={pem_3200:.5f}s"

    def _distinct_unclosed_pem(n: int) -> str:
        return "".join(_join("-----BEGIN ", f"K{i} PRIVATE KEY-----") for i in range(n))

    ppk_inline_mac_unit = _join("Private-", "Lines: 1 x ", "Private-", "MAC: y ")
    ppk_hash_sp_unit = _join("Private-", "Hash: abc ")

    out_distinct = sanitize_diagnostic(_distinct_unclosed_pem(1000), max_len=None)
    assert "PRIVATE KEY" not in out_distinct
    out_inline_mac = sanitize_diagnostic(ppk_inline_mac_unit * 1000, max_len=None)
    assert "Private-Lines:" not in out_inline_mac
    assert "Private-MAC:" not in out_inline_mac
    out_hash_sp = sanitize_diagnostic(ppk_hash_sp_unit * 1000, max_len=None)
    assert "Private-Hash:" not in out_hash_sp
    assert "abc" not in out_hash_sp

    builders = [
        ("distinct_unclosed_pem", _distinct_unclosed_pem, 1000),
        ("ppk_inline_mac", lambda n: ppk_inline_mac_unit * n, 1000),
        ("ppk_hash_sp", lambda n: ppk_hash_sp_unit * n, 1000),
        ("unclosed_pem", lambda n: unclosed_pem_unit * n, 100),
        ("begin_prefix", lambda n: "-----BEGIN " * n, 200),
        ("url_scheme", lambda n: "a://" * n, 200),
        ("url_at_chain", lambda n: "https://" + "a@" * n + "example.invalid/", 200),
        ("url_soft_stop_chain", lambda n: "https://a:b" + ",)" * n + "example.invalid/", 200),
        ("multiline_unclosed_quote", lambda n: 'password="x\n' * n, 200),
        ("esc_dcs", lambda n: "\x1bP" * n, 200),
        ("esc_osc", lambda n: "\x1b]" * n, 200),
        ("c1_osc", lambda n: "\x9d" * n, 200),
        ("c1_dcs", lambda n: "\x90" * n, 200),
        ("sk_prefix", lambda n: "sk-" * n, 200),
        ("kv_prefix", lambda n: "a" * n + "_password=x", 1000),
        ("ppk_lines", lambda n: _join("Private-", "Lines: 99999\n") + ("AAAA\n" * n), 200),
    ]
    for name, build, base_n in builders:
        t1 = _measure_process_time(build(base_n), max_len=None, reps=5)
        t4 = _measure_process_time(build(base_n * 4), max_len=None, reps=5)
        t16 = _measure_process_time(build(base_n * 16), max_len=None, reps=5)
        assert t4 <= max(t1 * 12.0, 0.01), f"{name} 4N ratio too high: N={t1:.5f}s 4N={t4:.5f}s"
        assert t16 <= max(t1 * 48.0, 0.02), f"{name} 16N ratio too high: N={t1:.5f}s 16N={t16:.5f}s"


def test_ppk_superscript_digits_do_not_crash() -> None:
    raw = _join("Private-", "Lines: ²")
    cleaned = sanitize_diagnostic(raw)
    assert cleaned == raw
    assert sanitize_diagnostic(cleaned) == cleaned
    # Fullwidth/Arabic-Indic digits also stay non-crashing and idempotent.
    for tok in ("²", "₂", "٢", "２"):
        sample = _join("Private-", "Lines: ", tok)
        out = sanitize_diagnostic(sample)
        assert sanitize_diagnostic(out) == out
