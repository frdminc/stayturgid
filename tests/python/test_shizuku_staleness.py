"""Unit tests for shizuku_staleness validation, parsing, and diagnostic sanitization."""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_MOD_PATH = _REPO / "ansible_collections/stayturgid/android_common/plugins/module_utils/shizuku_staleness.py"
_SPEC = importlib.util.spec_from_file_location("shizuku_staleness_unit", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")
_PW_WORD = _join("pass", "word")
_DB_PW_KEY = _join("data", "base_", "pass", "word")
_TOK_WORD = _join("to", "ken")
_API_KEY_WORD = _join("api_", "key")
_AUTH_HDR = _join("Auth", "orization")
_X_AUTH_HDR = _join("X-Auth-", "Token")
_BEARER = _join("Bea", "rer")
_SYNTH_VAL = _join("SyN", "tH9", "kQ2", "xL7")
_SYNTH_USER = _join("al", "ice")
_SYNTH_PASS = _join("vA8", "mP4", "zR6")


def _idem(text: str) -> str:
    once = mod._sanitize_diag(text, max_len=None)
    twice = mod._sanitize_diag(once, max_len=None)
    assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
    return once


def test_public_constants_and_default_probe():
    assert mod.SHIZUKU_PKG == "moe.shizuku.privileged.api"
    assert mod.STALE_TOLERANCE_SEC == 30
    assert mod.STALE_YES == "yes"
    assert mod.STALE_NO == "no"
    assert mod.STALE_UNKNOWN == "unknown"

    probe = mod.staleness_probe()
    assert "'" not in probe
    assert "\n" not in probe
    assert "@PKG@" not in probe
    assert "@TOL@" not in probe
    assert mod.SHIZUKU_PKG in probe
    assert mod.staleness_probe("com.example.app", 0).count("now + 0") == 2
    assert mod.staleness_probe("com.example.app_2", 86400).count("now + 86400") == 2


@pytest.mark.parametrize(
    "bad_pkg",
    [
        None,
        123,
        True,
        False,
        b"com.example.app",
        "",
        "single",
        "1com.example.app",
        "-pkg.name",
        "com..example",
        ".com.example",
        "com.example.",
        "com.example;id",
        "com.example$(id)",
        "com.example`id`",
        "com.example'x",
        'com.example"x',
        "com.example\nid",
        "com.example id",
        "com.@TOL@.app",
        "a." + "b" * 255,
        "com.example\x00.app",
        "com.example\x07.app",
        "com.example\x1b[31m.app",
        "com.example\u202e.app",
        "com.example\u2066.app",
        "com.example\ud800.app",
        "com.example\udfff.app",
    ],
)
def test_staleness_probe_rejects_invalid_pkg(bad_pkg):
    with pytest.raises(ValueError, match="Invalid package name"):
        mod.staleness_probe(pkg=bad_pkg)


def test_staleness_probe_sanitizes_invalid_pkg_error():
    tok = _join("g", "hp_", "A1b2C3d4E5f6G7h8I9j0K1l2")
    bad = _join("com.bad\x1b]0;title\x07\x1b[31m\u202e\ud800.", tok)
    with pytest.raises(ValueError) as exc_info:
        mod.staleness_probe(pkg=bad)
    msg = str(exc_info.value)
    assert tok not in msg
    assert "\x1b" not in msg
    assert "\u202e" not in msg
    assert "\ud800" not in msg
    assert _RED in msg


@pytest.mark.parametrize(
    "bad_tol",
    [
        True,
        False,
        30.0,
        30.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        "30",
        None,
        -1,
        86401,
        10**20,
    ],
)
def test_staleness_probe_rejects_invalid_tolerance(bad_tol):
    with pytest.raises(ValueError, match="Invalid tolerance"):
        mod.staleness_probe(tolerance=bad_tol)


def test_epoch_validation():
    assert mod._epoch("0") == 0
    assert mod._epoch("1") == 1
    assert mod._epoch("996000") == 996000
    assert mod._epoch("253402300799") == 253402300799

    for bad in (
        None,
        "",
        123,
        True,
        False,
        b"123",
        "-1",
        "+1",
        "1.5",
        " 1",
        "1 ",
        "1\n",
        "1\x00",
        "1\u202e",
        "1\ud800",
        "²",
        "٣٠",
        "9" * 13,
        "253402300800",
        "9" * 10000,
    ):
        assert mod._epoch(bad) is None


def test_parse_staleness_valid_and_edge_cases():
    out = "shizuku_server_start=996000\r\nshizuku_pkg_update=998000\r\nshizuku_server_stale=yes\r\n"
    res = mod.parse_staleness(out)
    assert res == {"stale": "yes", "server_start": 996000, "package_updated": 998000}
    res["stale"] = "mutated"
    assert mod.parse_staleness(out)["stale"] == "yes"

    assert mod.parse_staleness("shizuku_server_start=10\rshizuku_server_stale=no\r") == {
        "stale": "no",
        "server_start": 10,
        "package_updated": None,
    }
    assert mod.parse_staleness("benign warning\nshizuku_server_start=unknown\nshizuku_server_stale=no\n") == {
        "stale": "no",
        "server_start": None,
        "package_updated": None,
    }
    assert mod.parse_staleness("extra_key=ignored\nshizuku_server_stale=yes\n") == {
        "stale": "yes",
        "server_start": None,
        "package_updated": None,
    }


@pytest.mark.parametrize(
    "bad_output",
    [
        None,
        "",
        123,
        True,
        b"shizuku_server_stale=yes\n",
        ["shizuku_server_stale=yes"],
        {"shizuku_server_stale": "yes"},
        "shizuku_server_stale=yes\x00",
        "shizuku_server_stale=yes\ud800",
        "shizuku_server_stale=yes\udfff",
        "shizuku_server_stale=yes\u202e",
        "shizuku_server_stale=yes\ufeff",
        "shizuku_server_stale=yes\x1b[0m",
        "shizuku_server_stale=yes\x07",
        "shizuku_server_stale=no\x0bshizuku_server_stale=yes",
        "shizuku_server_stale=no\x0cshizuku_server_stale=yes",
        "shizuku_server_stale=no\x85shizuku_server_stale=yes",
        "shizuku_server_stale=no\u2028shizuku_server_stale=yes",
        "shizuku_server_stale=no\u2029shizuku_server_stale=yes",
        "shizuku_server_stale=no\nshizuku_server_stale=yes\n",
        "shizuku_server_stale=yes\nshizuku_server_stale=yes\n",
        "a=b\n" * 520 + "shizuku_server_stale=yes\n",
        "x" * 65537,
    ],
)
def test_parse_staleness_fails_closed(bad_output):
    assert mod.parse_staleness(bad_output) == {
        "stale": "unknown",
        "server_start": None,
        "package_updated": None,
    }


def test_parse_staleness_rejects_duplicate_and_bad_epochs():
    out = "shizuku_server_start=100\nshizuku_server_start=200\nshizuku_pkg_update=" + "9" * 5000 + "\n"
    assert mod.parse_staleness(out) == {"stale": "unknown", "server_start": None, "package_updated": None}
    out2 = "shizuku_server_start=٣٠\nshizuku_pkg_update=²\nshizuku_server_stale=no\n"
    assert mod.parse_staleness(out2) == {"stale": "no", "server_start": None, "package_updated": None}


def test_sanitize_diag_coercion_and_truncation():
    assert mod._sanitize_diag(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert mod._sanitize_diag(12345, max_len=10) == "12345"
    assert mod._sanitize_diag("hello", max_len=0) == ""
    with pytest.raises(ValueError, match="max_len"):
        mod._sanitize_diag("x", max_len=True)
    with pytest.raises(ValueError, match="max_len"):
        mod._sanitize_diag("x", max_len=-1)

    # Non-splitting truncation never emits a partial placeholder.
    sample = "ab " + _RED + " cd"
    trunc = mod._sanitize_diag(sample, max_len=7)
    assert trunc == "ab "
    assert "[RE" not in trunc
    assert mod._truncate_non_splitting("a\ud800\udc00b", 2) == "a"


def test_sanitize_diag_controls_ansi_bidi_surrogates():
    tok = _join("g", "hp_", "Z9y8X7w6V5u4T3s2R1q0P9o8")
    raw = _join(
        "\x1b]0;osc_title\x07",
        "\x1b[31;1m",
        "\u202e\u2066\ufeff\u200b\u200c\u200d\u2060\u00ad",
        tok[:4],
        "\x1b[0m\x00\ud800\udfff\u200f\u200b",
        tok[4:],
        "\x1bP1;2dcs\x1b\\",
        "\x9b32m",
        "\x1bM",
    )
    out = _idem(raw)
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\x00" not in out
    assert "\u200b" not in out
    assert "\u200c" not in out
    assert "\u200d" not in out
    assert "\u2060" not in out
    assert "\u00ad" not in out
    assert "\u202e" not in out
    assert "\u2066" not in out
    assert "\ufeff" not in out
    assert "\ud800" not in out
    assert "\udfff" not in out
    assert tok not in out
    assert _RED in out

    # ZWSP, format chars, ALM, and ISO-2022 charset designators are stripped cleanly.
    assert _idem("a\u200bb") == "ab"
    assert _idem("a\u200cb\u200dc\u2060d\u00ade") == "abcde"
    assert _idem("a\u061cb") == "ab"
    assert _idem("a\x1b(Bb") == "ab"
    assert _idem("a\x1b(0b\x1b)0c\x1b*Ad\x1b+Be") == "abcde"
    assert _idem("a\x1b$(Bb\x1b$)Cc\x1b$*Hd\x1b$+Ie") == "abcde"
    assert mod.parse_staleness("shizuku_server_stale=yes\u200b")["stale"] == "unknown"


def test_sanitize_diag_pem_and_ppk_variants():
    pem_hdr = _join("-----BE", "GIN ", "PRI", "VATE ", "KEY-----")
    pem_ftr = _join("-----E", "ND ", "PRI", "VATE ", "KEY-----")
    pem_body = _join("MIIE", "fake", "Body", "1234", "5678")
    out = _idem(_join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " tail"))
    assert pem_body not in out
    assert _RED in out
    assert "tail" in out

    # Truncated PEM with bad tail
    out_trunc = _idem(_join(pem_hdr, "\n", pem_body, "\nbad_tail_line"))
    assert pem_body not in out_trunc
    assert "bad_tail_line" not in out_trunc
    assert _RED in out_trunc

    # Bare CR PPK + headerless + bad tail + standalone MAC
    ppk_hdr = _join("Pu", "TTY-User-Key-File-2: ssh-rsa")
    ppk_pl = _join("Pri", "vate-Lines: 2")
    ppk_mac = _join("Pri", "vate-MAC: ", "deadbeefcafebabe")
    ppk_cr = _join(ppk_hdr, "\rEncryption: none\r", ppk_pl, "\r", pem_body, "\rbad_tail_xyz\r", ppk_mac, "\r\nok")
    out_ppk = _idem(ppk_cr)
    assert pem_body not in out_ppk
    assert "bad_tail_xyz" not in out_ppk
    assert "deadbeefcafebabe" not in out_ppk
    assert _RED in out_ppk

    # Headerless PPK
    out_hdrless = _idem(_join(ppk_pl, "\n", pem_body, "\ncorrupt_tail\n", ppk_mac))
    assert pem_body not in out_hdrless
    assert "corrupt_tail" not in out_hdrless
    assert "deadbeefcafebabe" not in out_hdrless

    # Literal escaped \r PPK and MAC-only v3 headerless escaped fragment
    out_lit_ppk = _idem(_join(ppk_hdr, "\\r", ppk_pl, "\\r", pem_body, "\\r", ppk_mac))
    assert pem_body not in out_lit_ppk
    assert "deadbeefcafebabe" not in out_lit_ppk

    out_mac_only = _idem(_join("Argon2-Salt: ", _SYNTH_VAL, "\\r", pem_body, "\\r", ppk_mac))
    assert _SYNTH_VAL not in out_mac_only
    assert pem_body not in out_mac_only
    assert "deadbeefcafebabe" not in out_mac_only
    assert _RED in out_mac_only

    ppk_hash_val = _join("cafebabe", "12345678")
    ppk_hash_line = _join("Pri", "vate-Hash: ", ppk_hash_val)
    assert _idem(ppk_hash_line) == _join("Pri", "vate-Hash: ", _RED)
    assert _idem(_join(ppk_hash_line, "\\rnext")) == _join("Pri", "vate-Hash: ", _RED, "\\rnext")
    out_hash_meta = _idem(_join("Argon2-Salt: ", _SYNTH_VAL, "\\r", pem_body, "\\r", ppk_hash_line))
    assert _SYNTH_VAL not in out_hash_meta
    assert pem_body not in out_hash_meta
    assert ppk_hash_val not in out_hash_meta
    assert _RED in out_hash_meta
    assert _idem(_join("Pri", "vate-Hash: ", _RED)) == _join("Pri", "vate-Hash: ", _RED)


def test_sanitize_diag_der_and_token_prefixes():
    der80 = _join("M", "II", "A" * 77)
    der80_pad = _join("M", "II", "B" * 75, "==")
    ed_der = _join("MC4CA", "QAw", "C" * 44)
    assert _RED in _idem(_join("key=", der80))
    assert der80 not in _idem(_join("key=", der80))
    assert der80_pad not in _idem(_join("val=", der80_pad))
    assert ed_der not in _idem(_join("ed=", ed_der))
    short79 = _join("M", "II", "D" * 76)
    assert _idem(short79) == short79
    prefixed = _join("xM", "II", "E" * 77)
    assert _idem(prefixed) == prefixed

    age_k = _join("A", "GE-SEC", "RET-KEY-1", "QPZRY9", "X8GF2T", "VDW0S3", "JN54KH")
    slack_t = _join("x", "oxb-", "123456", "-789012", "-abcDEF")
    slack_wh = _join("ht", "tps://ho", "oks.sl", "ack.com/ser", "vices/", "T1/", "B2/", "s3cr")
    slack_gov = _join("ht", "tps://ho", "oks.sl", "ack-gov.com/ser", "vices/", "T1/", "B2/", "g3cr")
    disc_full = _join("ht", "tps://dis", "cord.com/api/v10/web", "hooks/", "123456/", "tok_abc")
    disc_rel = _join("/api/web", "hooks/", "123456/", "rel_tok")
    gh_t = _join("g", "hp_", "A1b2", "C3d4", "E5f6", "G7h8")
    aws_k = _join("A", "KIA", "0123", "4567", "89AB", "CDEF")
    gl_t = _join("gl", "pat-", "AbCd", "EfGh", "IjKl", "MnOp", "Qr")
    hf_t = _join("h", "f_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt", "UvWx", "YzAb", "CdEf", "Gh")
    hf_alnum = _join("h", "f_", "a1B2", "c3D4", "e5F6", "g7H8", "i9J0", "k1L2")
    g_k = _join("AI", "za", "0123", "4567", "89Ab", "CdEf", "GhIj")
    sk_t = _join("sk", "-", "0123", "4567", "89Ab", "CdEf", "GhIjKl")
    jwt_t = _join("ey", "Jabc", "defgh.ey", "Jijk", "lmnop.", "qrst", "uvwxyz")

    for secret in (
        age_k,
        slack_t,
        slack_wh,
        slack_gov,
        disc_full,
        disc_rel,
        gh_t,
        aws_k,
        gl_t,
        hf_t,
        hf_alnum,
        g_k,
        sk_t,
        jwt_t,
    ):
        res = _idem("leak " + secret + " end")
        assert secret not in res
        assert res == f"leak {_RED} end"

    # Benign identifiers sharing an hf_ prefix stay intact.
    hf_benign = _join("h", "f_cache_dir=/tmp/", "h", "f")
    assert _idem(hf_benign) == hf_benign
    hf_prefixed = _join("my_", "h", "f_", "AbCdEfGhIjKlMnOpQrSt")
    assert _idem(hf_prefixed) == hf_prefixed


def test_sanitize_diag_digest_variants():
    d_body = _join("Dig", "est ", 'username="', _SYNTH_USER, '", realm="r", nonce="n1", response="h9"')
    res_hdr = _idem(_join(_AUTH_HDR, ": ", d_body))
    assert _SYNTH_USER not in res_hdr
    assert "h9" not in res_hdr
    assert res_hdr == _join(_AUTH_HDR, ": ", _RED)

    res_alone = _idem(_join("bad ", d_body, " ok"))
    assert "n1" not in res_alone
    assert res_alone == _join("bad ", _RED, " ok")

    res_dbl = _idem(_join("[[", d_body, "]]"))
    assert "h9" not in res_dbl
    assert res_dbl == _RED


def test_sanitize_diag_env_yaml_json_and_cli_flags():
    ovh_ck = _join("OVH_", "CONSU", "MER_", "KEY")
    cons_camel = _join("consu", "mer", "Key")
    cases = [
        (_join("APP_", _TOK_WORD.upper(), "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join("export APP_", _TOK_WORD.upper(), "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join('export "', _API_KEY_WORD.upper(), "=", _SYNTH_VAL, '"'), _SYNTH_VAL),
        (_join('"export ', _API_KEY_WORD.upper(), "=", _SYNTH_VAL, '"'), _SYNTH_VAL),
        (_join("export ", _API_KEY_WORD.upper(), '="', _SYNTH_VAL, ' spaced"'), _SYNTH_VAL),
        (_join(ovh_ck, "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join("export ", ovh_ck, "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join('{"', cons_camel, '":"', _SYNTH_VAL, '"}'), _SYNTH_VAL),
        (_join(cons_camel, ": ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("OVH_APP_SEC", "RET=", _SYNTH_VAL), _SYNTH_VAL),
        (_join("OVH_SIG=", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_DB_PW_KEY, ": ", _SYNTH_PASS), _SYNTH_PASS),
        (_join('{"', _API_KEY_WORD, '":"', _SYNTH_VAL, '"}'), _SYNTH_VAL),
        (_join('{"', _PW_WORD, '":"', _SYNTH_PASS, '"}'), _SYNTH_PASS),
        (_join('{"', _PW_WORD, '": 987654}'), "987654"),
        (_join('\\"', _API_KEY_WORD, '\\":\\"', _SYNTH_VAL, '\\"'), _SYNTH_VAL),
        (_join('\\\\\\"', _PW_WORD, '\\\\\\":\\\\\\"', _SYNTH_PASS, '\\\\\\"'), _SYNTH_PASS),
        (
            _join("cu", "rl ", "-", "u ", _SYNTH_USER, ":", _SYNTH_PASS, " ", _join("ht", "tps://"), "example.com"),
            _SYNTH_PASS,
        ),
        (_join("cu", "rl ", "-", "u   ", _SYNTH_USER, " : ", _SYNTH_PASS), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u ", _SYNTH_USER, ": ", _SYNTH_PASS), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u : ", _SYNTH_PASS), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u ", _RED, " : ", _SYNTH_PASS), _SYNTH_PASS),
        (_join("cu", "rl ", "-", 'u "', _SYNTH_USER, ":", _SYNTH_PASS, '"'), _SYNTH_PASS),
        (_join("cu", "rl ", '"-', "u ", _SYNTH_USER, ":", _SYNTH_PASS, '"'), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u", _SYNTH_USER, ":", _SYNTH_PASS), _SYNTH_PASS),
        (_join("--", "user=", _SYNTH_USER, ":", _SYNTH_PASS), _SYNTH_PASS),
        (_join("--", _PW_WORD, " ", _SYNTH_PASS), _SYNTH_PASS),
        # Non-numeric token_ttl is still redacted.
        (_join(_TOK_WORD, "_ttl=", _SYNTH_VAL), _SYNTH_VAL),
    ]
    for raw, needle in cases:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # All 7 trailing CLI delimiters stay intact and idempotent.
    curl_u = _join("cu", "rl ", "-", "u ")
    trail_cases = [
        (_join("(", curl_u, _SYNTH_USER, ":", _SYNTH_PASS, ")"), _join("(", curl_u, _RED, ")")),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, ","), _join(curl_u, _RED, ",")),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, ";"), _join(curl_u, _RED, ";")),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "."), _join(curl_u, _RED, ".")),
        (_join('"', curl_u, _SYNTH_USER, ":", _SYNTH_PASS, '"'), _join('"', curl_u, _RED, '"')),
        (_join("'", curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "'"), _join("'", curl_u, _RED, "'")),
        (_join("[", curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "]"), _join("[", curl_u, _RED, "]")),
    ]
    for raw, expected in trail_cases:
        assert _idem(raw) == expected

    # Non-secret -u flags and numeric TTL/metadata KV values must be preserved.
    assert _idem(_join("sudo ", "-", "u root id")) == _join("sudo ", "-", "u root id")
    assert _idem(_join("git push ", "-", "u origin main")) == _join("git push ", "-", "u origin main")
    assert _idem(_join(_TOK_WORD, "_ttl=3600")) == _join(_TOK_WORD, "_ttl=3600")
    assert _idem(_join(_TOK_WORD, "_ttl=3600s")) == _join(_TOK_WORD, "_ttl=3600s")
    assert _idem(_join(_TOK_WORD, "_ttl: 3600")) == _join(_TOK_WORD, "_ttl: 3600")
    assert _idem(_join('{"', _TOK_WORD, '_ttl": 3600}')) == _join('{"', _TOK_WORD, '_ttl": 3600}')


def test_sanitize_diag_headers_prose_and_ovh():
    ovh_app = _join("X-Ovh-Appli", "cation: ", _SYNTH_VAL)
    ovh_con = _join("X-Ovh-Consu", "mer: ", _SYNTH_PASS)
    ovh_sig = _join("X-Ovh-Signa", "ture: $1$", _SYNTH_VAL)
    for hdr in (ovh_app, ovh_con, ovh_sig):
        out = _idem(hdr)
        assert _SYNTH_VAL not in out and _SYNTH_PASS not in out
        assert _RED in out

    crlf_real = _join("ok\r\n", _AUTH_HDR, ": ", _BEARER, " ", _SYNTH_VAL, "\r\nnext")
    out_crlf = _idem(crlf_real)
    assert _SYNTH_VAL not in out_crlf and _BEARER not in out_crlf
    assert out_crlf == _join("ok ", _AUTH_HDR, ": ", _RED, " next")

    crlf_next_hdr = _join(_AUTH_HDR, ": ", _BEARER, " ", _SYNTH_VAL, "\r\nX-Next: ok")
    assert _idem(crlf_next_hdr) == _join(_AUTH_HDR, ": ", _RED, " X-Next: ok")

    crlf_lit = _join("ok\\r\\n", _X_AUTH_HDR, ": ", _SYNTH_VAL, "\\r\\nnext")
    out_lit = _idem(crlf_lit)
    assert _SYNTH_VAL not in out_lit
    assert _RED in out_lit

    nocolon = _join(_X_AUTH_HDR, " ", _SYNTH_VAL)
    out_nc = _idem(nocolon)
    assert _SYNTH_VAL not in out_nc
    assert out_nc == _join(_X_AUTH_HDR, " ", _RED)

    # Smuggled tokens following [REDACTED] in headers, KV, and prose
    smug_cases = [
        _join(_AUTH_HDR, ": ", _RED, " ", _SYNTH_VAL),
        _join(_AUTH_HDR, ": ", _RED, "/", _SYNTH_VAL),
        _join(_X_AUTH_HDR, ": ", _RED, " ", _SYNTH_VAL),
        _join(_X_AUTH_HDR, " ", _RED, " ", _SYNTH_VAL),
        _join(_BEARER, " ", _RED, " ", _SYNTH_VAL),
        _join(_BEARER, " ", _RED, "/", _SYNTH_VAL),
        _join(_BEARER, " //", _RED, " ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, " ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, "=", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, "=//", _RED, " ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, "=// ", _RED, " ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, "=//", _RED, _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, "=// ", _RED, "/", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, "=//[", _RED, "] [", _RED, "] ", _SYNTH_VAL),
        _join("--", _TOK_WORD, "=// ", _RED, " ", _RED, " ", _SYNTH_VAL),
        _join("--", _TOK_WORD, "=//", _RED, " ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, ": ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, " is ", _RED, " ", _SYNTH_VAL),
        _join(_TOK_WORD, " is ", _RED, "/", _SYNTH_VAL),
    ]
    for raw in smug_cases:
        out = _idem(raw)
        assert _SYNTH_VAL not in out, f"smuggled leak in {out!r} (from {raw!r})"
        assert _RED in out

    prose_b = _join("failed with ", _BEARER, " ", _SYNTH_VAL, "?. next")
    out_pb = _idem(prose_b)
    assert _SYNTH_VAL not in out_pb
    assert out_pb == _join("failed with ", _BEARER, " ", _RED, "?. next")

    prose_t = _join("the ", _TOK_WORD, " is ", _SYNTH_VAL, " now")
    out_pt = _idem(prose_t)
    assert _SYNTH_VAL not in out_pt
    assert out_pt == _join("the ", _TOK_WORD, " is ", _RED, " now")

    # Benign prose phrases containing auth keywords must be preserved.
    assert _idem(_join("the ", _TOK_WORD, " is expired")) == _join("the ", _TOK_WORD, " is expired")
    assert _idem(_join(_BEARER.lower(), " of good news arrived")) == _join(_BEARER.lower(), " of good news arrived")
    assert _idem(_join("the ", _TOK_WORD, " count is 42 items")) == _join("the ", _TOK_WORD, " count is 42 items")


def test_sanitize_diag_url_edge_cases():
    scheme = _join("ht", "tps://")
    http_scheme = _join("ht", "tp://")
    cases = [
        # trailing ?. space
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@example.com?. next"), _SYNTH_PASS),
        (_join(scheme, "example.com?", _TOK_WORD, "=", _SYNTH_VAL, "?. next"), _SYNTH_VAL),
        # double slash equals redacted/secret space (eq_dbl_slash_red_red_sp family)
        (_join("//=", _SYNTH_VAL, " next"), _SYNTH_VAL),
        (_join(scheme, "=", _SYNTH_VAL, " next"), _SYNTH_VAL),
        (_join(scheme, "x=", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, "=", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("//=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("//= ", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("x=//", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("x=// ", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("=// ", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("=// ", _RED, _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("k=%252f%252f", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("a=", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, " ", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("=//", _RED, " ", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        # [REDACTED] smuggling with slash, pct-slash, at-slash, and space
        (_join(scheme, _RED, "/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _RED, "/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "%2f", _SYNTH_VAL, "%40example.com/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "@//", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _RED, "@%2f", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "@a/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, _RED, " ", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        # redacted @ bare token & secret containing @
        (_join(scheme, _RED, "@", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _RED, "@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "%40", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "%2540", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(_RED, "@", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@", _SYNTH_VAL), _SYNTH_VAL),
        # query signature param redaction (X-Amz-Signature)
        (_join("?X-Amz-Sign", "ature=", _SYNTH_VAL, "&ok=1"), _SYNTH_VAL),
        (_join(scheme, "s3.example.com/o?ok=1&X-Amz-Sign", "ature=", _SYNTH_VAL, "&foo=bar"), _SYNTH_VAL),
        (_join("?x-amz-sign", "ature=", _SYNTH_VAL), _SYNTH_VAL),
        # https:// space before userinfo/@ (https_sp_at)
        (_join(scheme, " ", _SYNTH_USER, ":", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join(scheme, " ", _SYNTH_VAL, " @example.com"), _SYNTH_VAL),
        (_join(scheme, " @", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "u ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, "a b ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        # single and double percent-encoded userinfo (lower and upper) + %2f in password
        (_join(http_scheme, _SYNTH_USER, ":", _SYNTH_PASS, "%2Fx@example.com/p"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%3a", _SYNTH_PASS, "%40example.com"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%3A", _SYNTH_PASS, "%40example.com"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253a", _SYNTH_PASS, "%2540example.com"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253A", _SYNTH_PASS, "%2540example.com"), _SYNTH_PASS),
        # slash-only bare pw (raw, colon1 %3a, colon2 %253a, bare /<S>@host, spaced colon-slash)
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "/path"), _SYNTH_PASS),
        (_join(scheme, ":", _SYNTH_PASS, "/path"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, ":p/", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join("//", _SYNTH_USER, ":", _SYNTH_PASS, "/path"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, ":/", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, ":/", _SYNTH_PASS), _SYNTH_PASS),
        (_join(scheme, _SYNTH_VAL, ":/p"), _SYNTH_VAL),
        (_join(scheme, _SYNTH_VAL, "://@example.com/p"), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, "%3a/", _SYNTH_PASS, "%40example.com/p"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%3a/", _SYNTH_PASS), _SYNTH_PASS),
        (_join(scheme, _SYNTH_VAL, "%3a/p"), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, "%253a/", _SYNTH_PASS, "%2540example.com/p"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253a/", _SYNTH_PASS), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253a", _SYNTH_PASS, "/p"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_VAL, "%253a/p"), _SYNTH_VAL),
        (_join("///", _SYNTH_USER, ":", _SYNTH_PASS, "/p"), _SYNTH_PASS),
        (_join(scheme, "/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(_SYNTH_USER, ":/", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join("/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("err /", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("/", _SYNTH_VAL, "%40example.com/p"), _SYNTH_VAL),
        (_join("/", _SYNTH_VAL, "%2540example.com/p"), _SYNTH_VAL),
        (_join("%2f", _SYNTH_VAL, "%40example.com/p"), _SYNTH_VAL),
        (_join("%252f", _SYNTH_VAL, "%2540example.com/p"), _SYNTH_VAL),
        (_join("/", _SYNTH_VAL, "/x@example.com/p"), _SYNTH_VAL),
        (_join("user/", _SYNTH_VAL, "/@example.com"), _SYNTH_VAL),
        (_join(_SYNTH_VAL, "://@example.com"), _SYNTH_VAL),
        (_join(_SYNTH_USER, ": /", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join(_SYNTH_USER, ":/ ", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join(_SYNTH_VAL, ": /@db"), _SYNTH_VAL),
        (_join(_SYNTH_VAL, ":/ @db"), _SYNTH_VAL),
        # @/ bare token variants (uri, pct_uri, raw)
        (_join(scheme, "@/", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "@//", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@/", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "example.com/", _SYNTH_VAL, "@/p"), _SYNTH_VAL),
        (_join(scheme, "example.com/", _SYNTH_VAL, "%40%2fp"), _SYNTH_VAL),
        (_join(scheme, "example.com/%40%2f", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "a:b@%2f", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, "a:b%40%2f", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join("@/", _SYNTH_VAL), _SYNTH_VAL),
        (_join("a@/", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_SYNTH_VAL, "@/p"), _SYNTH_VAL),
        (_join("%40%2f", _SYNTH_VAL), _SYNTH_VAL),
        # dbl_slash_eq_red_sp variants (no @, spaced =, leading slashes, slash sep, quoted, non-delim)
        (_join(scheme, "x=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "x= ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("//x=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("//x= ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("// =", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, " = ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "//=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("///=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "//=", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("///=", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("foo//=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("foo//= ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("foo//=", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("//=", _RED, " / ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("//=", _RED, "/ ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "u/x=", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, '="', _RED, '" ', _SYNTH_VAL), _SYNTH_VAL),
        (_join("//= ", _SYNTH_VAL), _SYNTH_VAL),
        # slash_only_pw_bare_colon1 variants (u/<S>:[REDACTED]@..., encoded colon, nested ://, prefix secret)
        (_join("u/", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "%3a", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "%253a", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ":/", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ":%2f", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ": ", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "://", _SYNTH_PASS, "@example.com/p"), _SYNTH_VAL),
        (_join(scheme, "u/", _SYNTH_VAL, "://", _SYNTH_PASS, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ":", _join("g", "hp_", "A1b2", "C3d4", "E5f6", "G7h8"), "@example.com/p"), _SYNTH_VAL),
        # enc1 / enc2 token, bearer, and cookie variants
        (_join(_TOK_WORD, "%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_TOK_WORD, "%3D", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_TOK_WORD, "%3a%20", _SYNTH_VAL), _SYNTH_VAL),
        (_join("ht", "tps%3a%2f%2fexample.com%2fp%3f", _TOK_WORD, "%3d", _SYNTH_VAL, "%26ok%3d1"), _SYNTH_VAL),
        (_join("%22", _TOK_WORD, "%22%3a%22", _SYNTH_VAL, "%22"), _SYNTH_VAL),
        (_join("%3fk", "ey%3d", _SYNTH_VAL, "%26ok=1"), _SYNTH_VAL),
        (_join(_TOK_WORD, "%253d", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_TOK_WORD, "%253a%2520", _SYNTH_VAL), _SYNTH_VAL),
        (
            _join("ht", "tps%253a%252f%252fexample.com%252fp%253f", _TOK_WORD, "%253d", _SYNTH_VAL, "%2526ok%253d1"),
            _SYNTH_VAL,
        ),
        (_join("%2522", _TOK_WORD, "%2522%253a%2522", _SYNTH_VAL, "%2522"), _SYNTH_VAL),
        (_join(_BEARER, "%20", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_BEARER, "+", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_AUTH_HDR, "%3a%20", _BEARER, "%20", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_BEARER, "%2520", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_AUTH_HDR, "%253a%2520", _BEARER, "%2520", _SYNTH_VAL), _SYNTH_VAL),
        (_join("%2520", _BEARER, "%2520", _SYNTH_VAL), _SYNTH_VAL),
        (_join("Coo", "kie%3a%20sid=", _SYNTH_VAL), _SYNTH_VAL),
        (_join("Coo", "kie%3a%20sid%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join("Coo", "kie%3asid%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join("Set-Coo", "kie%3a%20sid%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join("coo", "kie%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join("Coo", "kie%3a%20a%3d", _SYNTH_VAL, "%3b%20b%3d", _SYNTH_PASS, "%26ok=1"), _SYNTH_VAL),
        (_join("Coo", "kie%253a%2520sid%253d", _SYNTH_VAL), _SYNTH_VAL),
    ]
    for raw, needle in cases:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # Already-redacted //=[REDACTED] stays idempotent and benign URLs stay intact.
    assert _idem(_join("//=", _RED, " next")) == _join("//=", _RED, " next")
    assert _idem(_join(scheme, "example.com:8080/@user")) == _join(scheme, "example.com:8080/@user")
    assert _idem(_join("Visit ", scheme, "example.com and email alice@example.com")) == _join(
        "Visit ", scheme, "example.com and email alice@example.com"
    )
    assert _idem("alice@example.com") == "alice@example.com"
    assert _idem("note: alice@example.com") == "note: alice@example.com"
    assert _idem("git@github.com:org/repo") == "git@github.com:org/repo"
    assert _idem("@scope/pkg") == "@scope/pkg"
    assert _idem("actions/checkout@v4") == "actions/checkout@v4"
    assert _idem("file:///etc/hosts") == "file:///etc/hosts"
    assert _idem("PATH=:/usr/bin") == "PATH=:/usr/bin"
    assert _idem(_join("path/to/k", "ey:", _RED)) == _join("path/to/k", "ey:", _RED)
    assert _idem(_join("err: ", _RED, "/ ok")) == _join("err: ", _RED, "/ ok")
    assert _idem(_join(_TOK_WORD, "_ttl%3d3600")) == _join(_TOK_WORD, "_ttl%3d3600")
    assert _idem(_join(_TOK_WORD, "_ttl%253d3600")) == _join(_TOK_WORD, "_ttl%253d3600")
    assert _idem(_join(_BEARER, "%20of%20good")) == _join(_BEARER, "%20of%20good")
    assert _idem(_join(_TOK_WORD, "%20count")) == _join(_TOK_WORD, "%20count")
    assert _idem(_join(_TOK_WORD, "%3d", _RED)) == _join(_TOK_WORD, "%3d", _RED)
    assert _idem(_join(_BEARER, "%20", _RED)) == _join(_BEARER, "%20", _RED)
    assert _idem(_join("Coo", "kie%3a%20", _RED)) == _join("Coo", "kie%3a%20", _RED)
    assert _idem(_join("ht", "tps%3a%2f%2fexample.com%2fp%3f", _TOK_WORD, "%3d", _SYNTH_VAL, "%26ok%3d1")) == _join(
        "ht", "tps%3a%2f%2fexample.com%2fp%3f", _TOK_WORD, "%3d", _RED, "%26ok%3d1"
    )
    assert _idem(_join("Coo", "kie%3a%20a%3d", _SYNTH_VAL, "%3b%20b%3d", _SYNTH_PASS, "%26ok=1")) == _join(
        "Coo", "kie%3a%20", _RED, "%26ok=1"
    )
    assert _idem(_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@localhost:8080/api")) == _join(
        scheme, _RED, "@localhost:8080/api"
    )
    assert _idem(_join(scheme, _RED, "@example.com/p")) == _join(scheme, _RED, "@example.com/p")
    assert _idem(_join(scheme, _RED, "@localhost/p")) == _join(scheme, _RED, "@localhost/p")
    assert _idem(_join(scheme, _RED, "@myhost:8080/p")) == _join(scheme, _RED, "@myhost:8080/p")
    assert _idem(_join("?X-Amz-Sign", "ature-Version=4&ok=1")) == _join("?X-Amz-Sign", "ature-Version=4&ok=1")
    assert _idem("shizuku_server_stale=yes") == "shizuku_server_stale=yes"


def _median_sanitize_sec(payload: str) -> tuple[float, str]:
    samples: list[float] = []
    out = ""
    for _ in range(3):
        t0 = time.perf_counter()
        out = mod._sanitize_diag(payload, max_len=None)
        samples.append(time.perf_counter() - t0)
    samples.sort()
    return samples[1], out


def test_sanitize_diag_50k_linear_timings():
    n = 50000
    scheme = _join("ht", "tps://")
    u_flag = _join("-", "u ")
    payloads = {
        "open_brackets": "[" * n,
        "wrapped_redacted": "[" * 25000 + _join("RED", "ACTED") + "]" * 25000,
        "many_redacted": _RED * 5000,
        "many_schemes": _join(scheme, "a ") * 5000,
        "many_schemes_at": _join(scheme, "a ") * 4999 + "@",
        "many_schemes_tight": scheme * 6250,
        "https_bare_at_50k": _join(scheme, "@") * 5555,
        "https_slashes_50k": _join(scheme, "/" * n),
        "https_slashes_colon_50k": _join(scheme, "/" * n, ":"),
        "brack_dbl_slash_25k": "[//" * 25000,
        "eq_dbl_open_50k": "a=" + "//[" * 16666,
        "eq_dbl_open_rep_50k": "a=" + "[[//" * 12500,
        "https_bare_a_slash_50k": _join(scheme, "a/" * 25000, "@"),
        "https_bare_slashes_50k": _join(scheme, "/" * 50000, "@"),
        "https_bare_abcd_slash_50k": _join(scheme, "a/b/c/d/" * 6250, "@"),
        "https_colon_sp_50k": _join(scheme, "a:b " * 12500, "@"),
        "https_bare_at_user_50k": _join(scheme, "a@") * 5000,
        "https_ats_sp_50k": scheme + "@ " * 25000,
        "https_ats_sp_rep_50k": _join(scheme, "a @ ") * 4166,
        "pct_mixed_50k": (_join("%40%3a%2540%253a/", scheme, "a") * 2000)[:n],
        "enc2_scheme_rep_2630": "https%253A%252F%252F" * 2630,
        "enc2_https_rep_2630": _join(scheme, "a%253ab%2540c ") * 2630,
        "tok_lbrack_50k": _join(_TOK_WORD, "=[") * 7142,
        "many_slash_slash": "//a " * 12500,
        "many_slash_at": "/a@" * 16666,
        "many_eq_slash": "=/a" * 16666 + " @",
        "many_pct2f": "%2f" * 16666 + " @",
        "many_eq_dbl_red": _join("=// ", _RED, " ") * 3333,
        "many_enc_at": "%40" * 16666,
        "many_enc2_at": "%2540" * 10000,
        "many_at_slash": "@/" * 25000,
        "many_esc_csi": "\x1b[" * 25000,
        "many_esc_osc": "\x1b]" * 25000,
        "many_iso2022": "\x1b(B" * 16666,
        "many_mii": "MII" * 16666,
        "many_xoxb": _join("x", "oxb-") * 10000,
        "many_hf": _join("h", "f_") * 16666,
        "many_backslashes": "\\" * n,
        "many_quotes": '"' * n,
        "many_colons": "a:" * 25000,
        "many_eqs": "a=1&" * 12500,
        "many_digest": "Digest " * 7142,
        "many_export": "export " * 7142,
        "many_u_flag": u_flag * 16666,
        "cli_u_100k": _join(u_flag, "a:b ") * 14285,
        "many_bearer": _join(_BEARER, " ") * 7142,
    }
    for name, payload in payloads.items():
        med, out = _median_sanitize_sec(payload)
        assert med < 0.30, f"{name} median took {med:.4f}s (limit 0.30s)"
        # Spot-check idempotence on the 50k output as well.
        assert mod._sanitize_diag(out, max_len=None) == out, f"{name} not idempotent"

    # Non-flaky O(N) scaling check (25k vs 50k median-of-3 with floor for low-ms jitter).
    scaling_cases = {
        "https_bare_a_slash": (_join(scheme, "a/" * 12500, "@"), _join(scheme, "a/" * 25000, "@")),
        "https_bare_slashes": (_join(scheme, "/" * 25000, "@"), _join(scheme, "/" * 50000, "@")),
        "https_bare_abcd_slash": (_join(scheme, "a/b/c/d/" * 3125, "@"), _join(scheme, "a/b/c/d/" * 6250, "@")),
        "https_colon_sp": (_join(scheme, "a:b " * 6250, "@"), _join(scheme, "a:b " * 12500, "@")),
        "https_ats_sp": (scheme + "@ " * 12500, scheme + "@ " * 25000),
        "pct_mixed": (
            (_join("%40%3a%2540%253a/", scheme, "a") * 1000)[:25000],
            (_join("%40%3a%2540%253a/", scheme, "a") * 2000)[:50000],
        ),
        "enc2_scheme_rep": ("https%253A%252F%252F" * 1315, "https%253A%252F%252F" * 2630),
        "slash_at": ("/a@" * 8333, "/a@" * 16666),
        "eq_dbl_red": (_join("=// ", _RED, " ") * 1666, _join("=// ", _RED, " ") * 3333),
    }
    for name, (small, large) in scaling_cases.items():
        t_small, _ = _median_sanitize_sec(small)
        t_large, _ = _median_sanitize_sec(large)
        limit = max(t_small * 4.0, 0.05)
        assert t_large < limit, (
            f"{name} scaling regressed: 25k={t_small:.4f}s -> 50k={t_large:.4f}s (limit {limit:.4f}s)"
        )

    # 4-point linear ladders for previously quadratic _URL_BARE_PW_HINT_RE paths + https_bare_at.
    four_point_ladders = {
        "https_slashes": [_join(scheme, "/" * sz) for sz in (6250, 12500, 25000, 50000)],
        "brack_dbl_slash": ["[//" * sz for sz in (3125, 6250, 12500, 25000)],
        "eq_dbl_open": ["a=" + "//[" * sz for sz in (3125, 6250, 12500, 25000)],
        "eq_dbl_open_rep": ["a=" + "[[//" * sz for sz in (1562, 3125, 6250, 12500)],
        "https_bare_at": [_join(scheme, "@") * sz for sz in (694, 1388, 2777, 5555)],
    }
    for name, ladder in four_point_ladders.items():
        times = [_median_sanitize_sec(pl)[0] for pl in ladder]
        t0, t1, t2, t3 = times
        assert t3 < 0.30, f"{name} 4-point max took {t3:.4f}s (ladder={times})"
        assert t3 < max(t2 * 4.5, 0.05), f"{name} 2x step regressed: {times}"
        assert t3 < max(t0 * 20.0, 0.06), f"{name} 8x scaling regressed: {times}"
