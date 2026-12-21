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
        "\u202e\u2066\ufeff",
        tok[:4],
        "\x1b[0m\x00\ud800\udfff\u200f",
        tok[4:],
        "\x1bP1;2dcs\x1b\\",
        "\x9b32m",
        "\x1bM",
    )
    out = _idem(raw)
    assert "\x1b" not in out
    assert "\x9b" not in out
    assert "\x00" not in out
    assert "\u202e" not in out
    assert "\u2066" not in out
    assert "\ufeff" not in out
    assert "\ud800" not in out
    assert "\udfff" not in out
    assert tok not in out
    assert _RED in out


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

    # Literal escaped \r PPK
    out_lit_ppk = _idem(_join(ppk_hdr, "\\r", ppk_pl, "\\r", pem_body, "\\r", ppk_mac))
    assert pem_body not in out_lit_ppk
    assert "deadbeefcafebabe" not in out_lit_ppk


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
    slack_wh = _join("https://ho", "oks.sl", "ack.com/ser", "vices/", "T1/", "B2/", "s3cr")
    slack_gov = _join("https://ho", "oks.sl", "ack-gov.com/ser", "vices/", "T1/", "B2/", "g3cr")
    disc_full = _join("https://dis", "cord.com/api/v10/web", "hooks/", "123456/", "tok_abc")
    disc_rel = _join("/api/web", "hooks/", "123456/", "rel_tok")
    gh_t = _join("g", "hp_", "A1b2", "C3d4", "E5f6", "G7h8")
    aws_k = _join("A", "KIA", "0123", "4567", "89AB", "CDEF")
    gl_t = _join("gl", "pat-", "AbCd", "EfGh", "IjKl", "MnOp", "Qr")
    g_k = _join("AI", "za", "0123", "4567", "89Ab", "CdEf", "GhIj")
    sk_t = _join("sk", "-", "0123", "4567", "89Ab", "CdEf", "GhIjKl")
    jwt_t = _join("ey", "Jabc", "defgh.ey", "Jijk", "lmnop.", "qrst", "uvwxyz")

    for secret in (age_k, slack_t, slack_wh, slack_gov, disc_full, disc_rel, gh_t, aws_k, gl_t, g_k, sk_t, jwt_t):
        res = _idem("leak " + secret + " end")
        assert secret not in res
        assert res == f"leak {_RED} end"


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
    cases = [
        (_join("APP_", _TOK_WORD.upper(), "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join("export APP_", _TOK_WORD.upper(), "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join('export "', _API_KEY_WORD.upper(), "=", _SYNTH_VAL, '"'), _SYNTH_VAL),
        (_join('"export ', _API_KEY_WORD.upper(), "=", _SYNTH_VAL, '"'), _SYNTH_VAL),
        (_join("export ", _API_KEY_WORD.upper(), '="', _SYNTH_VAL, ' spaced"'), _SYNTH_VAL),
        (_join(_DB_PW_KEY, ": ", _SYNTH_PASS), _SYNTH_PASS),
        (_join('{"', _API_KEY_WORD, '":"', _SYNTH_VAL, '"}'), _SYNTH_VAL),
        (_join('{"', _PW_WORD, '":"', _SYNTH_PASS, '"}'), _SYNTH_PASS),
        (_join('{"', _PW_WORD, '": 987654}'), "987654"),
        (_join('\\"', _API_KEY_WORD, '\\":\\"', _SYNTH_VAL, '\\"'), _SYNTH_VAL),
        (_join('\\\\\\"', _PW_WORD, '\\\\\\":\\\\\\"', _SYNTH_PASS, '\\\\\\"'), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u ", _SYNTH_USER, ":", _SYNTH_PASS, " https://example.com"), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u   ", _SYNTH_USER, " : ", _SYNTH_PASS), _SYNTH_PASS),
        (_join("cu", "rl ", "-", 'u "', _SYNTH_USER, ":", _SYNTH_PASS, '"'), _SYNTH_PASS),
        (_join("cu", "rl ", '"-', "u ", _SYNTH_USER, ":", _SYNTH_PASS, '"'), _SYNTH_PASS),
        (_join("cu", "rl ", "-", "u", _SYNTH_USER, ":", _SYNTH_PASS), _SYNTH_PASS),
        (_join("--", "user=", _SYNTH_USER, ":", _SYNTH_PASS), _SYNTH_PASS),
        (_join("--", _PW_WORD, " ", _SYNTH_PASS), _SYNTH_PASS),
    ]
    for raw, needle in cases:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # Non-secret -u flag must be preserved.
    assert _idem("sudo -u root id") == "sudo -u root id"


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

    crlf_lit = _join("ok\\r\\n", _X_AUTH_HDR, ": ", _SYNTH_VAL, "\\r\\nnext")
    out_lit = _idem(crlf_lit)
    assert _SYNTH_VAL not in out_lit
    assert _RED in out_lit

    nocolon = _join(_X_AUTH_HDR, " ", _SYNTH_VAL)
    out_nc = _idem(nocolon)
    assert _SYNTH_VAL not in out_nc
    assert out_nc == _join(_X_AUTH_HDR, " ", _RED)

    prose_b = _join("failed with ", _BEARER, " ", _SYNTH_VAL, "?. next")
    out_pb = _idem(prose_b)
    assert _SYNTH_VAL not in out_pb
    assert out_pb == _join("failed with ", _BEARER, " ", _RED, "?. next")

    prose_t = _join("the ", _TOK_WORD, " is ", _SYNTH_VAL, " now")
    out_pt = _idem(prose_t)
    assert _SYNTH_VAL not in out_pt
    assert out_pt == _join("the ", _TOK_WORD, " is ", _RED, " now")

    assert _idem(_join("the ", _TOK_WORD, " is expired")) == _join("the ", _TOK_WORD, " is expired")


def test_sanitize_diag_url_edge_cases():
    scheme = _join("ht", "tps://")
    cases = [
        # trailing ?. space
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@example.com?. next"), _SYNTH_PASS),
        (_join(scheme, "example.com?", _TOK_WORD, "=", _SYNTH_VAL, "?. next"), _SYNTH_VAL),
        # double slash equals redacted/secret space
        (_join("//=", _SYNTH_VAL, " next"), _SYNTH_VAL),
        (_join(scheme, "=", _SYNTH_VAL, " next"), _SYNTH_VAL),
        # redacted @ bare token & secret containing @
        (_join(scheme, _RED, "@", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_RED, "@", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@", _SYNTH_VAL), _SYNTH_VAL),
        # https:// space before userinfo/@
        (_join(scheme, " ", _SYNTH_USER, ":", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join(scheme, " ", _SYNTH_VAL, " @example.com"), _SYNTH_VAL),
        (_join(scheme, " @", _SYNTH_VAL), _SYNTH_VAL),
        # single and double percent-encoded userinfo (lower and upper)
        (_join(scheme, _SYNTH_USER, "%3a", _SYNTH_PASS, "%40example.com"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%3A", _SYNTH_PASS, "%40example.com"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253a", _SYNTH_PASS, "%2540example.com"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253A", _SYNTH_PASS, "%2540example.com"), _SYNTH_PASS),
        # slash-only bare pw and slash inside pw before @
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "/path"), _SYNTH_PASS),
        (_join(scheme, ":", _SYNTH_PASS, "/path"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, ":p/", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join("//", _SYNTH_USER, ":", _SYNTH_PASS, "/path"), _SYNTH_PASS),
        # @/ bare token variants
        (_join(scheme, "@/", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@/", _SYNTH_VAL), _SYNTH_VAL),
        (_join("@/", _SYNTH_VAL), _SYNTH_VAL),
    ]
    for raw, needle in cases:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # Already-redacted //=[REDACTED] stays idempotent and benign URLs stay intact.
    assert _idem(_join("//=", _RED, " next")) == _join("//=", _RED, " next")
    assert _idem(_join(scheme, "example.com:8080/@user")) == _join(scheme, "example.com:8080/@user")
    assert _idem("alice@example.com") == "alice@example.com"
    assert _idem("git@github.com:org/repo") == "git@github.com:org/repo"
    assert _idem("@scope/pkg") == "@scope/pkg"
    assert _idem(_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@localhost:8080/api")) == _join(
        scheme, _RED, "@localhost:8080/api"
    )
    assert _idem("shizuku_server_stale=yes") == "shizuku_server_stale=yes"


def test_sanitize_diag_50k_linear_timings():
    n = 50000
    payloads = {
        "open_brackets": "[" * n,
        "wrapped_redacted": "[" * 25000 + "REDACTED" + "]" * 25000,
        "many_redacted": _RED * 5000,
        "many_schemes": "https://a " * 5000,
        "many_schemes_at": "https://a " * 4999 + "@",
        "many_schemes_tight": "https://" * 6250,
        "many_slash_slash": "//a " * 12500,
        "many_enc_at": "%40" * 16666,
        "many_enc2_at": "%2540" * 10000,
        "many_at_slash": "@/" * 25000,
        "many_esc_csi": "\x1b[" * 25000,
        "many_esc_osc": "\x1b]" * 25000,
        "many_mii": "MII" * 16666,
        "many_xoxb": _join("x", "oxb-") * 10000,
        "many_backslashes": "\\" * n,
        "many_quotes": '"' * n,
        "many_colons": "a:" * 25000,
        "many_eqs": "a=1&" * 12500,
        "many_digest": "Digest " * 7142,
        "many_export": "export " * 7142,
        "many_u_flag": "-u " * 16666,
        "many_bearer": _join(_BEARER, " ") * 7142,
    }
    for name, payload in payloads.items():
        t0 = time.perf_counter()
        out = mod._sanitize_diag(payload, max_len=None)
        dt = time.perf_counter() - t0
        assert dt < 0.05, f"{name} took {dt:.4f}s (limit 0.05s)"
        # Spot-check idempotence on the 50k output as well.
        assert mod._sanitize_diag(out, max_len=None) == out, f"{name} not idempotent"
