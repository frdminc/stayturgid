"""Unit tests for the adb_timeout module_util (systemic command timeout wrapper)."""

import math
import os
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "plugins", "module_utils"))

import adb_timeout as at


def _j(*parts):
    return "".join(parts)


def _assert_idempotent(sample):
    once = at._sanitize_diagnostic(sample)
    twice = at._sanitize_diagnostic(once)
    assert twice == once, "sanitizer not idempotent:\nonce=%r\ntwice=%r" % (once, twice)
    return once


def test_resolve_timeout_bin():
    bin_path = at.resolve_timeout_bin()
    assert bin_path is not None
    assert os.path.isfile(bin_path)


def test_run_command_with_timeout_prefixes_command(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        return 0, "ok", ""

    rc, out, err = at.run_command_with_timeout(fake_run, ["adb", "devices"], timeout=30)
    assert rc == 0
    assert out == "ok"
    assert calls == [["/usr/bin/timeout", "30", "adb", "devices"]]


def test_run_command_with_timeout_names_a_download(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")

    def fake_run(cmd):
        return 124, "", ""

    _rc, _out, err = at.run_command_with_timeout(
        fake_run,
        ["aria2c", "https://example.invalid/a"],
        timeout=1800,
        what="download",
    )
    assert "download timed out after 1800s" in err
    assert "ADB" not in err


def test_run_command_with_timeout_handles_rc_124(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")

    def fake_run(cmd):
        return 124, "", "initial stderr"

    rc, out, err = at.run_command_with_timeout(fake_run, ["adb", "install", "app.apk"], timeout=180)
    assert rc == 124
    assert "ADB command timed out after 180s: adb install app.apk" in err
    assert "initial stderr" in err


def test_run_command_with_timeout_prevents_double_wrapping(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        return 0, "", ""

    already_wrapped = ["/usr/bin/timeout", "60", "adb", "shell", "getprop"]
    rc, out, err = at.run_command_with_timeout(fake_run, already_wrapped, timeout=30)
    assert rc == 0
    assert calls == [already_wrapped]


def test_resolve_timeout_bin_prefers_fresh_get_bin_path_fn_over_cache(monkeypatch):
    """A provided get_bin_path_fn must win even if a prior call (with no
    get_bin_path_fn, or a different one) already populated the process-wide
    fallback cache — regression test for a real cross-call staleness bug
    where android_apk.py's install path got a stale /opt/homebrew/bin/timeout
    instead of the test's own mocked /usr/bin/timeout."""
    monkeypatch.setattr(at, "_CACHED_TIMEOUT_BIN", "/some/other/cached/timeout")
    assert at.resolve_timeout_bin(get_bin_path_fn=lambda name: "/usr/bin/" + name) == "/usr/bin/timeout"


def test_run_command_with_timeout_when_no_timeout_bin(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: None)
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        return 0, "output", ""

    rc, out, err = at.run_command_with_timeout(fake_run, ["adb", "devices"], timeout=30)
    assert rc == 0
    assert out == "output"
    assert calls == [["adb", "devices"]]


def test_resolve_timeout_bin_rejects_invalid_paths_and_callables(monkeypatch):
    with pytest.raises(TypeError):
        at.resolve_timeout_bin(get_bin_path_fn="not-callable")

    monkeypatch.setattr(at, "_CACHED_TIMEOUT_BIN", "relative/timeout")
    for bad in ("relative/timeout", "-timeout", "/usr/bin/time\x00out", "/usr/bin/time\u202eout", "/tmp/\ud800t", 42):
        res = at.resolve_timeout_bin(get_bin_path_fn=lambda _name, val=bad: val)
        assert res is None or (os.path.isabs(res) and not res.startswith("-"))


@pytest.mark.parametrize("bad_timeout", [True, False, 0, -1, -0.1, math.nan, math.inf, -math.inf, 10**9])
def test_validate_timeout_rejects_invalid_values(monkeypatch, bad_timeout):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], timeout=bad_timeout)


@pytest.mark.parametrize("bad_timeout", ["30", None, [30]])
def test_validate_timeout_rejects_non_numeric(monkeypatch, bad_timeout):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(TypeError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], timeout=bad_timeout)


def test_validate_timeout_rounds_up_positive_floats(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        return 124, "", ""

    _rc, _out, err = at.run_command_with_timeout(fake_run, ["adb", "devices"], timeout=0.5)
    assert calls == [["/usr/bin/timeout", "1", "adb", "devices"]]
    assert "after 1s:" in err

    calls.clear()
    at.run_command_with_timeout(fake_run, ["adb", "devices"], timeout=30.2)
    assert calls == [["/usr/bin/timeout", "31", "adb", "devices"]]


@pytest.mark.parametrize(
    "bad_cmd",
    [
        [],
        ["", "devices"],
        ["   ", "devices"],
        ["-flag", "arg"],
        ["adb\x00evil", "devices"],
        ["adb", "dev\x07ices"],
        ["adb", "dev\x1b[31mices"],
        ["adb", "dev\x85ices"],
        ["adb", "dev\u202eices"],
        ["adb", "dev\u2066ices"],
        ["adb", "dev\u2028ices"],
        ["adb", "dev\ufeffices"],
        ["adb", "dev\ud800ices"],
        ["adb", "dev\udfffices"],
    ],
)
def test_validate_cmd_rejects_unsafe_values(monkeypatch, bad_cmd):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), bad_cmd)


@pytest.mark.parametrize("bad_cmd", ["adb devices", b"adb devices", 123, ["adb", 123]])
def test_validate_cmd_rejects_bad_types(monkeypatch, bad_cmd):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(TypeError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), bad_cmd)


@pytest.mark.parametrize("bad_what", ["", "   ", "bad\x00what", "bad\u202ewhat", "bad\ud800what", 99])
def test_validate_what_rejects_unsafe_values(monkeypatch, bad_what):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], what=bad_what)


def test_run_command_with_timeout_checks_callables_and_rc(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(TypeError):
        at.run_command_with_timeout("not-callable", ["adb", "devices"])
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: (True, "", ""), ["adb", "devices"])
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: ("0", "", ""), ["adb", "devices"])


def test_run_command_with_timeout_handles_generator_and_bytes_and_truncation(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    gen = (part for part in ("adb", "devices"))
    rc, out, err = at.run_command_with_timeout(
        lambda _cmd: (124, b"ok-\xff-end", b"bad-\xfe-err"),
        gen,
        timeout=5,
    )
    assert rc == 124
    assert "\ufffd" in out
    assert "\ufffd" in err
    assert "ADB command timed out after 5s: adb devices" in err

    big_err = ("x" * (at.MAX_ERROR_BYTES + 2000)) + " tail"
    rc2, _out2, err2 = at.run_command_with_timeout(lambda _cmd: (124, "", big_err), ["adb", "devices"], timeout=9)
    assert rc2 == 124
    assert len(err2.encode("utf-8")) <= at.MAX_ERROR_BYTES
    assert "timed out after 9s: adb devices" in err2


def test_run_command_with_timeout_sanitizes_secret_in_timeout_msg(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    fake_val = _j("s", "3c", "r3t", "99")
    fake_uri = _j("ht", "tps://", "al", "ice:", fake_val, "@example.invalid/pkg")
    rc, _out, err = at.run_command_with_timeout(lambda _cmd: (124, "", ""), ["aria2c", fake_uri], timeout=12)
    assert rc == 124
    assert fake_val not in err
    assert "[REDACTED]@example.invalid/pkg" in err


def test_truncate_utf8_non_splitting():
    multi = "a" + ("\U0001f4f1" * 10)
    cut = at._truncate_utf8(multi, 25)
    assert len(cut.encode("utf-8")) <= 25
    assert cut.endswith(at._TRUNCATION_SUFFIX)
    assert "\ufffd" not in cut

    red_text = "x" * 10 + "[REDACTED]" + "y" * 20
    # Cut right inside "[REDACTED]" after accounting for suffix length.
    limit = len("x" * 10) + 4 + len(at._TRUNCATION_SUFFIX.encode("utf-8"))
    cut_red = at._truncate_utf8(red_text, limit)
    assert not cut_red.endswith("[RED" + at._TRUNCATION_SUFFIX)
    assert cut_red.endswith(at._TRUNCATION_SUFFIX)
    assert len(cut_red.encode("utf-8")) <= limit

    tiny = at._truncate_utf8("\U0001f4f1\U0001f4f1", 5)
    assert len(tiny.encode("utf-8")) <= 5
    assert "\ufffd" not in tiny


def test_sanitize_ansi_bidi_control_surrogates_and_smuggling():
    fake_gh = _j("gh", "p_", "A" * 24)
    sample = _j(
        "\x1b]0;title\x07",
        "\x1b[31merr\x1b[0m ",
        "\x1b= ",
        "\u202e\u200f\u2066\ufeff",
        "\x00\x07\x85",
        "\ud800\udfff",
        "gh",
        "p_\x1b[32m\x00\u200b",
        "A" * 24,
    )
    out = _assert_idempotent(sample)
    assert "\x1b" not in out
    assert "\x00" not in out
    assert "\u202e" not in out
    assert "\ud800" not in out
    assert "\udfff" not in out
    assert "title" not in out
    assert "A" * 24 not in out
    assert fake_gh not in out
    assert "[REDACTED]" in out


def test_sanitize_pem_and_ppk_and_der():
    b_hdr = _j("-----BE", "GIN PRI", "VATE K", "EY-----")
    b_end = _j("-----E", "ND PRI", "VATE K", "EY-----")
    pem_full = _j("err: ", b_hdr, "\n", "Proc-Type: 4,ENCRYPTED\n", "ABCD1234==\n", b_end, "\ndone")
    out_pem = _assert_idempotent(pem_full)
    assert "ABCD1234" not in out_pem
    assert "err: [REDACTED]" in out_pem
    assert "done" in out_pem

    pem_trunc = _j(b_hdr, "\n", "QWERTY9876==")
    out_trunc = _assert_idempotent(pem_trunc)
    assert "QWERTY9876" not in out_trunc
    assert "[REDACTED]" in out_trunc

    ppk_hdr = _j("PuT", "TY-User-Key-File-2: ssh-rsa")
    ppk_priv = _j("Pri", "vate-Lines: 2")
    ppk_mac = _j("Pri", "vate-MAC: deadbeef01234567")
    for sep in ("\r\n", "\r"):
        ppk = sep.join(
            [
                ppk_hdr,
                "Encryption: none",
                "Comment: t",
                "Public-Lines: 1",
                "PUBLINE1==",
                ppk_priv,
                "PRV1==",
                "BAD!!TAIL",
                ppk_mac,
            ]
        )
        out_ppk = _assert_idempotent(ppk)
        assert "\r" not in out_ppk
        assert "PRV1" not in out_ppk
        assert "BAD!!TAIL" not in out_ppk
        assert "deadbeef" not in out_ppk
        assert "[REDACTED]" in out_ppk

    # Headerless PPK and MAC-only PPK
    hdrless = "\n".join([ppk_priv, "SECRETLINE1==", "NOTB64!!", ppk_mac, "after"])
    out_hl = _assert_idempotent(hdrless)
    assert "SECRETLINE1" not in out_hl
    assert "NOTB64" not in out_hl
    assert "deadbeef" not in out_hl
    assert "after" in out_hl

    mac_only = _j("warn: ", ppk_mac)
    out_mac = _assert_idempotent(mac_only)
    assert "deadbeef" not in out_mac
    assert "[REDACTED]" in out_mac

    # der_b64_pkcs8_80 including immediately after '='
    der_val = _j("MII", "A" * 82, "==")
    out_der = _assert_idempotent(_j("key=", der_val, " ok"))
    assert der_val not in out_der
    assert "key=[REDACTED] ok" == out_der


def test_sanitize_tokens_and_webhooks():
    cases = [
        _j("AGE", "-SEC", "RET-", "KEY-1", "Q" * 58),
        _j("x", "oxb-", "1234567890-abcdef"),
        _j("xa", "pp-", "1-ABCDEF-123456"),
        _j("ht", "tps://ho", "oks.slack.com/ser", "vices/T1/B2/s3cr"),
        _j("ho", "oks.slack.com/ser", "vices/T1/B2"),
        _j("ht", "tps://ho", "oks.slack-gov.com/ser", "vices/T11/B22/xyz999"),
        _j("ht", "tps://canary.dis", "cord.com/api/v10/web", "hooks/12345/ab_cd.ef"),
        _j("/api/web", "hooks/999/tok_value"),
        _j("web", "hooks/999/rel_value"),
        _j("gh", "p_", "z" * 24),
        _j("git", "hub_pat_", "11", "A" * 30),
        _j("A", "KIA", "0123456789ABCDEF"),
        _j("A", "SIA", "ABCDEF0123456789"),
    ]
    for sample in cases:
        out = _assert_idempotent("err " + sample + " end")
        assert sample not in out
        assert "[REDACTED]" in out


def test_sanitize_digest_headers_ovh_and_crlf():
    auth_lbl = _j("Auth", "orization")
    dig_lbl = _j("Di", "gest")
    samples = [
        _j(auth_lbl, ": ", dig_lbl, ' username="alice", nonce="nn1", response="rr1"'),
        _j(dig_lbl, ' realm="r", nonce="n2", response="rr2"'),
        _j("[[", dig_lbl, ' username="alice", response="rr3"]]'),
        _j(auth_lbl, ": ", _j("Bea", "rer"), " mytok123\r\nX-Next: ok"),
        _j(auth_lbl, ": ", _j("Bea", "rer"), " mytok456\\r\\nX-Next: ok"),
        _j("X-Auth-", "To", "ken nocolonval"),
        _j("X-OVH-", "Sig", "nature sigval123"),
        _j("X-OVH-", "Con", "sumer consval123"),
        _j("X-OVH-", "App", "lication appval123"),
        _j("X-OVH-", "Sig", "nature: sigval456"),
        _j("Set-Coo", "kie: sid=abc999; HttpOnly\r\nok"),
    ]
    for sample in samples:
        out = _assert_idempotent(sample)
        assert "[REDACTED]" in out
        for leak in (
            "alice",
            "nn1",
            "rr1",
            "rr2",
            "rr3",
            "mytok123",
            "mytok456",
            "nocolonval",
            "sigval123",
            "consval123",
            "appval123",
            "sigval456",
            "abc999",
        ):
            assert leak not in out
    dbl_out = _assert_idempotent(_j("[[", dig_lbl, ' username="alice", response="rr3"]]'))
    assert dbl_out == "[REDACTED]"


def test_sanitize_env_yaml_json_and_escaped_kv():
    k_pw = _j("data", "base_", "pa", "ss", "wo", "rd")
    k_tok = _j("API", "_TO", "KEN")
    k_sec = _j("cli", "ent_se", "cret")
    val = _j("v", "al", "98", "76")
    samples = [
        _j(k_tok, "=", val),
        _j("export ", k_tok, "=", val),
        _j('export "', k_tok, '"="', val, '"'),
        _j("'export ", k_pw, "=", val, "'"),
        _j("  ", k_pw, ": ", val),
        _j('{"', k_tok, '": "', val, '"}'),
        _j('{"', k_pw, '": "', val, '"}'),
        _j('{"', k_sec, '": "', val, '"}'),
        _j(r"{\"", k_pw, r"\":\"", val, r"\"}"),
        _j(r"{\"", k_pw, r"\":\"", val, r"\\\"more\"}"),
        _j(r"{\"", k_pw, r"\":\"", val, r"\\\\\"}"),
        _j(r"{\\\"", k_tok, r"\\\":\\\"", val, r"\\\"}"),
    ]
    for sample in samples:
        out = _assert_idempotent(sample)
        assert val not in out, (sample, out)
        assert "more" not in out
        assert "[REDACTED]" in out

    # Benign keys stay intact
    benign = "BYPASS_CACHE=1 max_tokens=512 device=p7a"
    assert _assert_idempotent(benign) == benign


def test_sanitize_cli_u_and_git_push_preservation():
    fl = _j("-", "u")
    id_part = _j("al", "ice")
    pw_part = _j("s3", "cr", "3t")
    samples = [
        _j("c", "url ", fl, " ", id_part, ":", pw_part, " https://example.invalid"),
        _j("c", "url ", fl, id_part, ":", pw_part, " https://example.invalid"),
        _j("c", "url ", fl, "   ", id_part, " : ", pw_part, " https://example.invalid"),
        _j("c", "url ", fl, ' "', id_part, ":my ", pw_part, '" https://example.invalid'),
        _j("c", "url ", fl, " '", id_part, ":", pw_part, "' https://example.invalid"),
        _j("c", "url ", fl, ' "', id_part, '":"', pw_part, '" https://example.invalid'),
        _j("c", "url ", "--us", "er=", id_part, ":", pw_part, " https://example.invalid"),
        _j("c", "url ", "--us", "er   ", id_part, ":", pw_part, " https://example.invalid"),
        _j("c", "url ", fl, " ", id_part, ":p@ss"),
    ]
    for sample in samples:
        out = _assert_idempotent(sample)
        assert pw_part not in out, (sample, out)
        assert "p@ss" not in out
        assert "[REDACTED]" in out

    git_plain = "git push -u origin main"
    assert _assert_idempotent(git_plain) == git_plain

    android_user = "pm list packages --user 0 com.example"
    assert _assert_idempotent(android_user) == android_user

    git_with_uri = _j("git push -u ", "ht", "tps://", id_part, ":", pw_part, "@example.invalid/org/repo main")
    out_git = _assert_idempotent(git_with_uri)
    assert out_git == "git push -u https://[REDACTED]@example.invalid/org/repo main"


def test_sanitize_prose_and_trailing_edge_cases():
    b_word = _j("bea", "rer")
    t_word = _j("to", "ken")
    p_word = _j("pa", "ss", "wo", "rd")
    sec = _j("z", "z9", "9x", "x")
    for sample in (
        _j("using ", b_word, " ", sec),
        _j(b_word, " ", t_word, " ", sec, "?. "),
        _j("with ", t_word, " ", sec),
        _j(t_word, " is ", sec),
        _j(p_word, " was '", sec, "'"),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert "[REDACTED]" in out

    for benign in (
        _j(t_word, " expired"),
        _j(t_word, " is missing"),
        _j(p_word, " required"),
    ):
        assert _assert_idempotent(benign) == benign

    # trail_q_dot_space and trail_brack
    t_q = _j("ht", "tps://", "u1:", sec, "@example.invalid?. next")
    assert _assert_idempotent(t_q) == "https://[REDACTED]@example.invalid?. next"
    t_b = _j("[", t_word, "=", sec, "]")
    assert _assert_idempotent(t_b) == "[token=[REDACTED]]"
    t_b2 = _j("ht", "tps://", "u1:", sec, "@example.invalid]")
    assert _assert_idempotent(t_b2) == "https://[REDACTED]@example.invalid]"


def test_sanitize_url_userinfo_all_edge_cases():
    sec = _j("s", "9q", "w8")
    cases = [
        # dbl_slash_eq_red_sp
        (_j("ht", "tps://=[REDACTED] ", sec, "@example.invalid"), "https://[REDACTED]@example.invalid"),
        (_j("//=[REDACTED] ", sec, "@example.invalid"), "//[REDACTED]@example.invalid"),
        # red_smug_pct_slash (prefix_redacted_start anchor)
        (_j("ht", "tps://[REDACTED]", sec, "%2fmore@example.invalid"), "https://[REDACTED]@example.invalid"),
        (_j("ht", "tps://[REDACTED]/", sec, "@example.invalid"), "https://[REDACTED]@example.invalid"),
        (_j("[REDACTED]", sec, "%2f@example.invalid"), "[REDACTED]@example.invalid"),
        # red_at_bare_tok
        (_j("[REDACTED]@", sec), "[REDACTED]@[REDACTED]"),
        # https_sp_at
        (_j("ht", "tps:// ", sec, "@example.invalid"), "https://[REDACTED]@example.invalid"),
        (_j("ht", "tps:// u1 ", sec, "@example.invalid"), "https://[REDACTED]@example.invalid"),
        (_j("ht", "tps:// @example.invalid"), "https://[REDACTED]@example.invalid"),
        # enc1 / enc2 / upper
        (_j("ht", "tps%3a%2f%2fu1%3a", sec, "%40example.invalid"), "https%3a%2f%2f[REDACTED]%40example.invalid"),
        (_j("ht", "tps%3A%2F%2Fu1%3A", sec, "%40example.invalid"), "https%3A%2F%2F[REDACTED]%40example.invalid"),
        (
            _j("ht", "tps%253a%252f%252fu1%253a", sec, "%2540example.invalid"),
            "https%253a%252f%252f[REDACTED]%2540example.invalid",
        ),
        (
            _j("ht", "tps%253A%252F%252Fu1%253A", sec, "%2540example.invalid"),
            "https%253A%252F%252F[REDACTED]%2540example.invalid",
        ),
        (_j("u1%3A", sec, "%40example.invalid"), "[REDACTED]%40example.invalid"),
        (_j("u1%253A", sec, "%2540example.invalid"), "[REDACTED]%2540example.invalid"),
        # slash_only_pw_bare
        (_j("/:", sec, "@example.invalid"), "/[REDACTED]@example.invalid"),
        (_j("//:", sec, "@example.invalid"), "//[REDACTED]@example.invalid"),
        (_j("/", sec, "@example.invalid"), "/[REDACTED]@example.invalid"),
        (_j("ht", "tps://u1:/", sec, "@example.invalid"), "https://[REDACTED]@example.invalid"),
        # at_slash_bare*
        (_j(sec, "@/path"), "[REDACTED]@/path"),
        (_j("ht", "tps://u1:", sec, "@/path"), "https://[REDACTED]@/path"),
        (_j("/", sec, "@/path"), "/[REDACTED]@/path"),
        # Multiple '@' in authority
        (_j("ht", "tps://u1:p@", sec, "@example.invalid/x"), "https://[REDACTED]@example.invalid/x"),
    ]
    for sample, expected in cases:
        out = _assert_idempotent(sample)
        assert out == expected, (sample, out, expected)

    # Preserved non-secret URLs and emails
    for keep in (
        "visit https://example.invalid and email person@example.invalid",
        "https://example.invalid/@handle",
        "https://[REDACTED]@localhost/api",
        "postgres://[REDACTED]@db:5432/app",
        "[[REDACTED]]",
    ):
        out = _assert_idempotent(keep)
        if keep == "[[REDACTED]]":
            assert out == "[REDACTED]"
        else:
            assert out == keep

    assert _assert_idempotent("[[[REDACTED]]]") == "[REDACTED]"
    assert _assert_idempotent("[[[REDACTED]]") == "[[REDACTED]"
    assert _assert_idempotent("[REDACTED][REDACTED]") == "[REDACTED][REDACTED]"


def test_sanitize_50k_linear_time():
    b_hdr = _j("-----BE", "GIN PRI", "VATE K", "EY-----\n")
    ppk_hdr = _j("PuT", "TY-User-Key-File-2: ")
    ppk_priv = _j("Pri", "vate-Lines: 1\n")
    dig_w = _j("Di", "gest ")
    esc_k = _j(r"{\"", "pa", "ss", "wo", "rd", r"\":\"")
    fl = _j("-", "u ")
    wh = _j("/web", "hooks/1/")
    payloads = [
        ("brackets", "[" * 50000),
        ("nested_red", "[" * 25000 + "REDACTED" + "]" * 25000),
        ("at_run", "@" * 50000),
        ("https_at", "https://" + "a@" * 25000),
        ("https_sp", "https:// " * 6000),
        ("dbl_slash_eq", "//=[REDACTED] " * 4000),
        ("enc1", "%40" * 17000),
        ("enc2", "%2540" * 10000),
        ("digest_run", dig_w * 7200),
        ("osc_run", "\x1b]" * 25000),
        ("mii_repeat", "MII" * 17000),
        ("eq_mii", "=MII" * 12500),
        ("mii_long", "MII" + "A" * 50000),
        ("cli_u_run", fl * 17000),
        ("alpha", "a" * 50000),
        ("kv_noise", "foo: bar " * 6000),
        ("ppk_long", ppk_hdr + "A" * 50000),
        ("ppk_lines", ppk_priv * 3500),
        ("pem_open", b_hdr * 1800),
        ("esc_kv_open", esc_k + "a" * 50000),
        ("discord_run", wh * 4200),
        ("https_ats_sp", "https://" + "a@ " * 4500),
        ("https_bare_at", "https://a@" * 5000),
        ("pct_mixed", "%40%3A%2F%2540%253A%252F" * 2083),
        ("enc2_https_rep", "https%253A%252F%252F" * 2630),
        ("jwt_rep", _j("ey", "Jaaaa.") * 8000),
        ("smug_slash_rep", "https://[REDACTED]" + "/a" * 20000 + "@h"),
        ("smug_red_slash_rep", "https://[REDACTED]" + "/[REDACTED]" * 4500 + "@h"),
        ("eq_dbl_red_rep", "=//[REDACTED] " * 3500 + "s@h"),
        ("tok_sp_red_rep", "token=" + "[REDACTED] " * 4500),
        ("tok_sp_kv_rep", "token=[REDACTED] " * 2900),
        ("bearer_red_rep", _j("Bea", "rer [REDACTED] ") * 2800),
        ("iso2022_rep", "a\x1b(B" * 12500),
    ]

    def _median3(fn_payload):
        samples = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = at._sanitize_diagnostic(fn_payload)
            samples.append(time.perf_counter() - t0)
        samples.sort()
        return samples[1], out

    for name, payload in payloads:
        elapsed, res = _median3(payload)
        assert elapsed < 0.30, "%s took %.4fs" % (name, elapsed)
        assert at._sanitize_diagnostic(res) == res, "%s not idempotent" % name

    # Verify linear O(N) scaling across 1x vs 4x sizes for hot userinfo paths.
    for name, unit, n_small, n_large in (
        ("https_ats_sp_scale", "a@ ", 1000, 4000),
        ("https_bare_at_scale", "https://a@", 1000, 4000),
        ("pct_mixed_scale", "%40%3A%2F%2540%253A%252F", 250, 1000),
        ("enc2_https_scale", "https%253A%252F%252F", 500, 2000),
    ):
        prefix = "https://" if name == "https_ats_sp_scale" else ""
        t_small, _ = _median3(prefix + unit * n_small)
        t_large, _ = _median3(prefix + unit * n_large)
        assert t_large < max(t_small * 8.0, 0.05), "%s super-linear: %.4fs -> %.4fs" % (name, t_small, t_large)


def test_sanitize_wave2_core_tokens_and_iso2022():
    sk_legacy = _j("s", "k-", "AbCdEf1234567890wxyz")
    sk_proj = _j("s", "k-pr", "oj-", "ZyXwVu9876543210abcd")
    aiza_39 = _j("AI", "za", "0" * 35)
    glpat = _j("gl", "pat-", "Ab12Cd34Ef56Gh78Ij90")
    glpat_routed = _j("gl", "pat-", "Ab12Cd34Ef56Gh78.01.99xyz")
    glpat_routed_short = _j("gl", "pat-", "Ab12Cd34Ef56.01.99xyz")
    hf_tok = _j("h", "f_", "AbCdEf1234567890GhIjKlMnOpQrSt")
    jwt_hdr = _j("ey", "JhbGciOiJIUzI1NiJ9")
    jwt_pay = _j("ey", "JzdWIiOiIxMjM0NTY3ODkwIn0")
    jwt_sig = _j("SflKxwRJSMeKKF2QT4", "fwpMeJf36POk6yJV_adQssw5c")
    jwt_tok = _j(jwt_hdr, ".", jwt_pay, ".", jwt_sig)
    jwt_2part = _j(jwt_hdr, ".", jwt_pay)
    for sample in (
        sk_legacy,
        sk_proj,
        aiza_39,
        glpat,
        glpat_routed,
        glpat_routed_short,
        hf_tok,
        jwt_tok,
        jwt_2part,
    ):
        out = _assert_idempotent("err " + sample + " end")
        assert sample not in out, (sample, out)
        assert out == "err [REDACTED] end", (sample, out)

    # Trailing sentence period stays outside routed GitLab token and JWT.
    assert _assert_idempotent(glpat_routed + ".") == "[REDACTED]."
    assert _assert_idempotent(jwt_tok + ".") == "[REDACTED]."
    # Benign lookalikes stay untouched.
    assert _assert_idempotent("task-1234567890abcdef") == "task-1234567890abcdef"
    assert _assert_idempotent("hf_download_file_helper") == "hf_download_file_helper"
    assert _assert_idempotent("hf_downloadfilehelper_v2") == "hf_downloadfilehelper_v2"

    # ISO-2022 charset designators stripped cleanly, including mid-token smuggling.
    for seq in ("\x1b(B", "\x1b)0", "\x1b$(C", "\x1b*A", "\x1b+B", "\x1b-A", "\x1b$B", "\x1b%G"):
        assert _assert_idempotent("a" + seq + "b") == "ab"
    smug_tok = _j("s", "k-\x1b(B", "AbCdEf1234567890wxyz")
    assert _assert_idempotent(smug_tok) == "[REDACTED]"


def test_sanitize_wave2_ovh_keys():
    sec = _j("ov", "hSec", "9876")
    cases = [
        _j("OVH_CON", "SUMER_KEY=", sec),
        _j("export OVH_CON", "SUMER_KEY=", sec),
        _j("OVH_APP", "LICATION_KEY=", sec),
        _j('{"con', 'sumerKey": "', sec, '"}'),
        _j('{"con', 'sumer_key": "', sec, '"}'),
        _j('{"con', 'sumerkey": "', sec, '"}'),
        _j('{"app', 'licationKey": "', sec, '"}'),
        _j('{"X-O', "vh-Con", 'sumer": "', sec, '"}'),
        _j("con", "sumerKey='", sec, "'"),
    ]
    for sample in cases:
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert "[REDACTED]" in out

    # Preserve non-secret OVH config and hyphenated metadata keys.
    for keep in ("ovh_region=eu", "token-ttl=3600", "token_ttl=3600"):
        assert _assert_idempotent(keep) == keep


def test_sanitize_wave2_extra_smuggling_and_idempotency():
    sec = _j("z", "z88", "qq")
    tok_lbl = _j("to", "ken")
    b_lbl = _j("Bea", "rer")
    cases = [
        # red_smug_slash (multi-segment and repeated [REDACTED])
        (_j("ht", "tps://[REDACTED]/", sec, "/x@example.invalid/p"), "https://[REDACTED]@example.invalid/p"),
        (_j("ht", "tps://[REDACTED]/", sec, "/[REDACTED]@example.invalid/p"), "https://[REDACTED]@example.invalid/p"),
        (_j("ht", "tps://[REDACTED]//", sec, "/y@example.invalid/p"), "https://[REDACTED]@example.invalid/p"),
        # eq_dbl_slash_red_red_sp
        (_j("=//[REDACTED] [REDACTED] ", sec, "@example.invalid/p"), "=//[REDACTED]@example.invalid/p"),
        (_j("=//[REDACTED] [REDACTED]@example.invalid/p"), "=//[REDACTED]@example.invalid/p"),
        (_j("ht", "tps://=[REDACTED] [REDACTED] ", sec, "@example.invalid/p"), "https://[REDACTED]@example.invalid/p"),
        (_j("url=//[REDACTED] [REDACTED] ", sec, "@example.invalid/p"), "url=//[REDACTED]@example.invalid/p"),
        (_j("=//[REDACTED] [REDACTED]/", sec, "@example.invalid/p"), "=//[REDACTED]@example.invalid/p"),
        # red_smug_tok_sp & red_smug_tok_sp_uri
        (_j(tok_lbl, "=[REDACTED] ", sec), "token=[REDACTED]"),
        (_j(tok_lbl, "=[REDACTED] [REDACTED] ", sec), "token=[REDACTED]"),
        (_j(tok_lbl, "=[REDACTED]", sec), "token=[REDACTED]"),
        (
            _j("https://example.invalid/p?", tok_lbl, "=[REDACTED]%20", sec),
            "https://example.invalid/p?token=[REDACTED]",
        ),
        (_j(tok_lbl, "=[REDACTED] ", sec, " end"), "token=[REDACTED] end"),
        (_j(tok_lbl, "=[REDACTED] ", sec, "."), "token=[REDACTED]."),
        (_j(tok_lbl, "=[REDACTED] ", sec, "@example.invalid/p"), "token=[REDACTED]"),
        (_j(tok_lbl, "=[REDACTED] ", sec, "%40example.invalid/p"), "token=[REDACTED]"),
        (_j(tok_lbl, "=[REDACTED] /", sec, "@example.invalid/p"), "token=[REDACTED]"),
        (_j(tok_lbl, "=[REDACTED] ", sec, "&next=1"), "token=[REDACTED]&next=1"),
        (_j(tok_lbl, "=[REDACTED] ", sec, "?a=1"), "token=[REDACTED]?a=1"),
        (
            _j(tok_lbl, "=[REDACTED] ", sec, " https://example.invalid/p"),
            "token=[REDACTED] https://example.invalid/p",
        ),
        (
            _j("ht", "tps://[REDACTED] ", sec, "@example.invalid/p"),
            "https://[REDACTED]@example.invalid/p",
        ),
        (_j(b_lbl, " //[REDACTED] [REDACTED] ", sec), "Bearer [REDACTED]"),
        (_j("curl --oauth2-", b_lbl.lower(), " //[REDACTED] [REDACTED] ", sec), "curl --oauth2-bearer [REDACTED]"),
        # at_slash_bare_pct_uri & bare-host pass-2 idempotency
        (_j("u1:", sec, "%40%2fpath"), "[REDACTED]%40%2fpath"),
        (_j("u1:", sec, "%2540%252fpath"), "[REDACTED]%2540%252fpath"),
        (_j("/", sec, "%40%2fpath"), "/[REDACTED]%40%2fpath"),
        (_j("ht", "tps://u1:", sec, "%40%2fpath"), "https://[REDACTED]%40%2fpath"),
        (_j("[REDACTED]@", sec, "%2fmore"), "[REDACTED]@[REDACTED]"),
        (_j("u1:", sec, "@barehost"), "[REDACTED]@[REDACTED]"),
    ]
    for sample, expected in cases:
        out = _assert_idempotent(sample)
        assert out == expected, (sample, out, expected)

    # Preserve benign words, flags, headers, URLs, and subsequent assignments.
    for keep in (
        _j(tok_lbl, "=[REDACTED] expired"),
        _j(tok_lbl, "=[REDACTED] next=1"),
        _j(tok_lbl, "=[REDACTED] --verbose"),
        _j(tok_lbl, "=[REDACTED] https://example.invalid/p"),
        _j(tok_lbl, "=[REDACTED] X-Next: ok"),
        _j(b_lbl, " [REDACTED] expired"),
        "visit https://localhost and email person@example.invalid",
    ):
        assert _assert_idempotent(keep) == keep


def test_sanitize_wave2_trail_cli_all_seven():
    fl = _j("-", "u")
    id_part = _j("al", "ice")
    pw_part = _j("s3", "cr", "3t")
    cases = [
        (_j("c", "url ", fl, " ", id_part, ":", pw_part, ", next"), "curl -u [REDACTED], next"),
        (_j("c", "url ", fl, " ", id_part, ":", pw_part, "; next"), "curl -u [REDACTED]; next"),
        (_j("c", "url ", fl, " ", id_part, ":", pw_part, ". next"), "curl -u [REDACTED]. next"),
        (_j("(", "c", "url ", fl, " ", id_part, ":", pw_part, ")"), "(curl -u [REDACTED])"),
        (_j("[", "c", "url ", fl, " ", id_part, ":", pw_part, "]"), "[curl -u [REDACTED]]"),
        (_j('cmd="c', "url ", fl, " ", id_part, ":", pw_part, '"'), 'cmd="curl -u [REDACTED]"'),
        (_j("cmd='c", "url ", fl, " ", id_part, ":", pw_part, "'"), "cmd='curl -u [REDACTED]'"),
        (_j("c", "url ", fl, ' "', id_part, '":"', pw_part, '" done'), 'curl -u "[REDACTED]" done'),
        (_j("c", "url ", fl, " '", id_part, "':'", pw_part, "' done"), "curl -u '[REDACTED]' done"),
        (_j("c", "url ", fl, " ", id_part, ':"', pw_part, '" done'), "curl -u [REDACTED] done"),
        (_j("c", "url ", fl, " ", id_part, ":'", pw_part, "' done"), "curl -u [REDACTED] done"),
        (_j("c", "url ", fl, " ", id_part, ' : "', pw_part, '" done'), "curl -u [REDACTED] done"),
        (_j('cmd="c', "url ", fl, " ", id_part, " : ", pw_part, '"'), 'cmd="curl -u [REDACTED]"'),
        (_j("c", "url ", fl, " [REDACTED]:", pw_part), "curl -u [REDACTED]"),
    ]
    for sample, expected in cases:
        out = _assert_idempotent(sample)
        assert out == expected, (sample, out, expected)


def test_sanitize_wave3_residuals():
    sec = _j("s", "3c", "R3t", "99")
    hex_val = _j("de", "ad", "be", "ef", "01234567")

    # at_slash_bare_pct_uri and variants
    for sample, expected in (
        (_j("ht", "tps://example.com/", sec, "%40%2fp"), "https://example.com/[REDACTED]%40%2fp"),
        (_j("ht", "tps://example.com/", sec, "%40%2Fp"), "https://example.com/[REDACTED]%40%2Fp"),
        (_j("ht", "tps://example.com/", sec, "%2540%252fp"), "https://example.com/[REDACTED]%2540%252fp"),
        (_j("ht", "tps://example.com/", sec, "@%2fp"), "https://example.com/[REDACTED]@%2fp"),
        (_j("ht", "tps://example.com/", sec, "@/p"), "https://example.com/[REDACTED]@/p"),
        ("https://example.com/%40%2fp", "https://example.com/%40%2fp"),
        ("https://example.com/user@example.com", "https://example.com/user@example.com"),
        ("https://example.com/@handle", "https://example.com/@handle"),
    ):
        assert _assert_idempotent(sample) == expected

    # red_smug_at_slash and preserved hosts
    for sample, expected in (
        (_j("ht", "tps://[REDACTED]@", sec, "/p"), "https://[REDACTED]@[REDACTED]/p"),
        (_j("//[REDACTED]@", sec, "/p"), "//[REDACTED]@[REDACTED]/p"),
        (_j("ht", "tps://[REDACTED]@", sec, "%2fp"), "https://[REDACTED]@[REDACTED]%2fp"),
        (_j("ht", "tps://[REDACTED]%40", sec, "%2fp"), "https://[REDACTED]%40[REDACTED]%2fp"),
        (_j("ht", "tps://example.com/[REDACTED]@", sec, "/p"), "https://example.com/[REDACTED]@[REDACTED]/p"),
        (
            _j("ht", "tps://[REDACTED]@", sec, "/[REDACTED]@example.com/p"),
            "https://[REDACTED]@[REDACTED]/[REDACTED]@example.com/p",
        ),
        (_j("ht", "tps://[REDACTED]@", sec, "@example.com/p"), "https://[REDACTED]@example.com/p"),
        (_j("ht", "tps://[REDACTED]@", sec, "%40example.com/p"), "https://[REDACTED]@[REDACTED]%40example.com/p"),
        ("https://[REDACTED]@example.com/p", "https://[REDACTED]@example.com/p"),
        ("https://[REDACTED]@localhost/api", "https://[REDACTED]@localhost/api"),
        ("https://[REDACTED]@localhost%2fapi", "https://[REDACTED]@localhost%2fapi"),
        ("postgres://[REDACTED]@db:5432/app", "postgres://[REDACTED]@db:5432/app"),
    ):
        assert _assert_idempotent(sample) == expected

    # ppk_hash_only (standalone, inline, block, already-redacted, empty)
    ppk_hash = _j("Pri", "vate-Hash: ", hex_val)
    ppk_hash_red = _j("Pri", "vate-Hash: [REDACTED]")
    ppk_hash_empty = _j("Pri", "vate-Hash:")
    out_hash = _assert_idempotent(ppk_hash)
    assert hex_val not in out_hash
    assert out_hash == ppk_hash_red
    out_hash_inline = _assert_idempotent(_j("warn: ", ppk_hash))
    assert out_hash_inline == _j("warn: ", ppk_hash_red)
    ppk_v1_block = "\n".join(
        [_j("PuT", "TY-User-Key-File-1: ssh-rsa"), _j("Pri", "vate-Lines: 1"), "PRV1==", ppk_hash, "after"]
    )
    out_v1 = _assert_idempotent(ppk_v1_block)
    assert "PRV1" not in out_v1
    assert hex_val not in out_v1
    assert out_v1 == "[REDACTED]\nafter"
    assert _assert_idempotent(ppk_hash_red) == ppk_hash_red
    assert _assert_idempotent(ppk_hash_empty) == ppk_hash_empty

    # query_sig (X-Amz-Signature in query, header, JSON, smuggled, and non-query)
    sig_key = _j("X-Amz-Sig", "nature")
    for sample, expected in (
        (_j("?", sig_key, "=", sec, "&ok=1"), _j("?", sig_key, "=[REDACTED]&ok=1")),
        (
            _j("ht", "tps://s3.example.com/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&", sig_key, "=", sec, "&ok=1"),
            _j("ht", "tps://s3.example.com/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&", sig_key, "=[REDACTED]&ok=1"),
        ),
        (_j("?", sig_key.lower(), "=", sec, "&ok=1"), _j("?", sig_key.lower(), "=[REDACTED]&ok=1")),
        (_j("?", sig_key, "=", sec, "#frag"), _j("?", sig_key, "=[REDACTED]#frag")),
        (_j("?", sig_key, "=[REDACTED] ", sec, "&ok=1"), _j("?", sig_key, "=[REDACTED]&ok=1")),
        (_j('{"', sig_key, '":"', sec, '"}'), _j('{"', sig_key, '":"[REDACTED]"}')),
        (_j(sig_key, ": ", sec), _j(sig_key, ": [REDACTED]")),
        (_j(sig_key, "=", sec, "&ok=1"), _j(sig_key, "=[REDACTED]")),
        (_j("?", sig_key, "=[REDACTED]&ok=1"), _j("?", sig_key, "=[REDACTED]&ok=1")),
        (_j("pa", "ss", "wo", "rd=abc&def"), _j("pa", "ss", "wo", "rd=[REDACTED]")),
    ):
        assert _assert_idempotent(sample) == expected

    # Ensure new paths stay strictly linear at ~50k chars.
    for name, payload in (
        ("red_at_slash_50k", "https://[REDACTED]@a/ " * 2200),
        ("query_sig_50k", _j("?", sig_key, "=a&ok=1") * 2000),
    ):
        t0 = time.perf_counter()
        res = at._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.30, "%s took %.4fs" % (name, elapsed)
        assert at._sanitize_diagnostic(res) == res, "%s not idempotent" % name


def test_sanitize_wave4_residuals():
    sec = _j("s", "E", "c", "R", "3t", "99", "xy")
    tok_lbl = _j("to", "ken")
    auth_lbl = _j("Auth", "orization")
    b_lbl = _j("Bea", "rer")
    ck_lbl = _j("Coo", "kie")
    red = "[REDACTED]"

    # eq_dbl_slash_red_red_sp (with and without '@', plus slash bridge)
    for sample, expected in (
        (_j("=//", red, " ", red, " ", sec), _j("=//", red)),
        (_j("url=//", red, " ", red, " ", sec, " next=1"), _j("url=//", red, " next=1")),
        (_j("ht", "tps://=", red, " ", red, " ", sec), _j("ht", "tps://", red)),
        (_j("//=", red, " ", red, " ", sec), _j("//", red)),
        (_j("=//", red, " ", red, " ", sec, "/x@example.com/p"), _j("=//", red, "@example.com/p")),
        (_j("=//", red, " ", red, " expired"), _j("=//", red, " expired")),
    ):
        assert _assert_idempotent(sample) == expected, (sample, expected)

    # slash_only_pw_bare_colon2
    for sample, expected in (
        (_j("u:", sec, "/x@example.com/p"), _j(red, "@example.com/p")),
        (_j("u:", sec, "/a/b@example.com/p"), _j(red, "@example.com/p")),
        (_j("/u:", sec, "/x@example.com/p"), _j("/", red, "@example.com/p")),
        (_j("ht", "tps://u:", sec, "/x@example.com/p"), _j("ht", "tps://", red, "@example.com/p")),
        (_j("url=u:", sec, "/x@example.com/p"), _j("url=", red, "@example.com/p")),
        (_j("u%3a", sec, "/x%40example.com/p"), _j(red, "%40example.com/p")),
        ("visit https://example.com:8443/x@example.com/p", "visit https://example.com:8443/x@example.com/p"),
        ("visit https://localhost:8080/x@example.com/p", "visit https://localhost:8080/x@example.com/p"),
        ("visit https://example.com/a:b/c@example.com/p", "visit https://example.com/a:b/c@example.com/p"),
    ):
        assert _assert_idempotent(sample) == expected, (sample, expected)

    # cli_bearer_dbl_slash_red_red (must collapse on pass 1 and stay idempotent)
    for sample, expected in (
        (_j("curl --oauth2-", b_lbl.lower(), "=//", red, " ", red, " ", sec), _j("curl --oauth2-bearer=", red)),
        (
            _j("curl --oauth2-", b_lbl.lower(), "=//", red, " ", red, " ", sec, " --verbose"),
            _j("curl --oauth2-bearer=", red, " --verbose"),
        ),
        (_j("curl --", b_lbl.lower(), "=//", red, " ", red, " ", sec), _j("curl --bearer=", red)),
        (_j(b_lbl, "=//", red, " ", red, " ", sec), _j("Bearer=", red)),
        (_j(tok_lbl, "=//", red, " ", red, " ", sec), _j("token=", red)),
        (_j("curl --oauth2-", b_lbl.lower(), " //", red, " ", red, " ", sec), _j("curl --oauth2-bearer ", red)),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    # der_b64_ed25519 (48-byte PKCS#8 Ed25519 -> 64 base64 chars prefixed with MC4CAQAw)
    ed_64 = _j("MC4", "CAQAw", "BQYDK2VwBCIEI", "A" * 40, "AAA")
    ed_pad = _j("MC4", "CAQAw", "B" * 54, "==")
    ed_short = _j("MC4", "CAQAw", "A" * 20)
    assert _assert_idempotent(_j("err ", ed_64, " end")) == _j("err ", red, " end")
    assert _assert_idempotent(_j("key=", ed_64, " ok")) == _j("key=", red, " ok")
    assert _assert_idempotent(_j('{"k":"', ed_64, '"}')) == _j('{"k":"', red, '"}')
    assert _assert_idempotent(ed_pad) == red
    assert _assert_idempotent(ed_short) == ed_short

    # Expanded-battery 1x and 2x percent-encoded KV, Bearer, and Cookie forms
    for sample, expected in (
        (_j(tok_lbl, "%3D", sec), _j(tok_lbl, "%3D", red)),
        (_j(tok_lbl, "%3d", sec), _j(tok_lbl, "%3d", red)),
        (
            _j("ht", "tps://example.com/p%3F", tok_lbl, "%3D", sec, "%26ok%3D1"),
            _j("ht", "tps://example.com/p%3F", tok_lbl, "%3D", red, "%26ok%3D1"),
        ),
        (_j("%22", tok_lbl, "%22%3A%22", sec, "%22"), _j("%22", tok_lbl, "%22%3A%22", red, "%22")),
        (_j(tok_lbl, "%3D", red, "%20", sec), _j(tok_lbl, "%3D", red)),
        (_j("foo%26", tok_lbl, "=", sec, "&ok=1"), _j("foo%26", tok_lbl, "=", red, "&ok=1")),
        (_j(tok_lbl, "%253D", sec), _j(tok_lbl, "%253D", red)),
        (
            _j("ht", "tps://example.com/p%253F", tok_lbl, "%253D", sec, "%2526ok%253D1"),
            _j("ht", "tps://example.com/p%253F", tok_lbl, "%253D", red, "%2526ok%253D1"),
        ),
        (_j("%2522", tok_lbl, "%2522%253A%2522", sec, "%2522"), _j("%2522", tok_lbl, "%2522%253A%2522", red, "%2522")),
        (_j(tok_lbl, "%253D%255BREDACTED%255D%2520", sec), _j(tok_lbl, "%253D", red)),
        (_j(b_lbl, "%20", sec), _j(b_lbl, "%20", red)),
        (_j(b_lbl, "+", sec), _j(b_lbl, "+", red)),
        (_j(auth_lbl, "%3A%20", b_lbl, "%20", sec), _j(auth_lbl, "%3A%20", red)),
        (_j(auth_lbl, "%3A+", b_lbl, "+", sec), _j(auth_lbl, "%3A+", red)),
        (_j(b_lbl, "%20", red, "%20", sec), _j(b_lbl, "%20", red)),
        (_j(b_lbl, "%2520", sec), _j(b_lbl, "%2520", red)),
        (_j(auth_lbl, "%253A%2520", b_lbl, "%2520", sec), _j(auth_lbl, "%253A%2520", red)),
        (_j(b_lbl, "%2520", red, "%2520", sec), _j(b_lbl, "%2520", red)),
        (_j(ck_lbl, "%3A%20sid%3D", sec), _j(ck_lbl, "%3A%20", red)),
        (_j(ck_lbl, "%3Dsid%3D", sec), _j(ck_lbl, "%3D", red)),
        (_j(ck_lbl, "%3A%20sid%3D", sec, "%3B%20HttpOnly"), _j(ck_lbl, "%3A%20", red)),
        (_j(ck_lbl, "%3A%20sid%3D", sec, "%0D%0AX-Next%3A%20ok"), _j(ck_lbl, "%3A%20", red, "%0D%0AX-Next%3A%20ok")),
        (_j("Set-", ck_lbl, "%3A%20sid%3D", sec, "%3B%20Secure"), _j("Set-", ck_lbl, "%3A%20", red)),
        (_j(ck_lbl, "%253A%2520sid%253D", sec), _j(ck_lbl, "%253A%2520", red)),
        (_j(ck_lbl, "%253Dsid%253D", sec), _j(ck_lbl, "%253D", red)),
        (
            _j("ht", "tps://example.com/?h=", ck_lbl, "%3A%20sid%3D", sec, "%26ok%3D1"),
            _j("ht", "tps://example.com/?h=", ck_lbl, "%3A%20", red, "%26ok%3D1"),
        ),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    # Benign percent-encoded keys, prose, and already-redacted forms stay intact.
    for keep in (
        "foo%3Dbar",
        "max_tokens%3D512",
        "token_ttl%3D3600",
        "ovh_region%3Deu",
        "https%3A%2F%2Fexample.com%2Fp%3Fa%3D1%26b%3D2",
        _j(b_lbl, "%20expired"),
        _j(b_lbl, "%20", red),
        _j(tok_lbl, "%3D", red),
        _j(tok_lbl, "%253D", red),
        _j(tok_lbl, "%3D%5BREDACTED%5D"),
        _j(ck_lbl, "%3A%20", red),
        _j(auth_lbl, "%3A%20", red),
        _j(tok_lbl, "%3D", red, "%20expired"),
        _j(tok_lbl, "%3D", red, "%20next%3D1"),
    ):
        assert _assert_idempotent(keep) == keep

    # Ensure new paths stay strictly linear at ~50k chars.
    for name, payload in (
        ("ed25519_rep_50k", _j("MC4", "CAQAw") * 6250),
        ("enc_pct3d_50k", "%3d" * 17000),
        ("enc_delim_raw_50k", "%26a" * 12500),
        ("enc_bearer_50k", _j(b_lbl, "%20") * 5500),
        ("enc_cookie_50k", _j(ck_lbl, "%3A%20") * 4100),
        ("eq_dbl_red_noat_50k", _j("=//", red, " ") * 3500 + "s"),
        ("slash_colon_many_at_50k", "u:p/x@e.com " * 4000),
        ("cli_bearer_50k", _j("curl --oauth2-", b_lbl.lower(), "=//", red, " ") * 1400 + "s"),
    ):
        t0 = time.perf_counter()
        res = at._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.30, "%s took %.4fs" % (name, elapsed)
        assert at._sanitize_diagnostic(res) == res, "%s not idempotent" % name


def test_sanitize_ovh_app_key_and_slash_only_pw_bare():
    sec = _j("o", "vA", "pP", "98", "76", "xy")
    k_upper = _j("OVH", "_APP", "_KEY")
    k_lower = _j("ovh", "_app", "_key")
    k_dash = _j("ovh", "-app", "-key")
    k_dot = _j("ovh", ".app", ".key")
    red = "[REDACTED]"

    # OVH_APP_KEY KV/env/JSON/YAML/encoded forms
    for sample, expected in (
        (_j(k_upper, "=", sec), _j(k_upper, "=", red)),
        (_j("export ", k_upper, "=", sec), _j("export ", k_upper, "=", red)),
        (_j(k_lower, "=", sec), _j(k_lower, "=", red)),
        (_j(k_dash, "=", sec), _j(k_dash, "=", red)),
        (_j(k_dot, "=", sec), _j(k_dot, "=", red)),
        (_j(k_lower, ": ", sec), _j(k_lower, ": ", red)),
        (_j('{"', k_upper, '": "', sec, '"}'), _j('{"', k_upper, '": "', red, '"}')),
        (_j(k_upper, "%3D", sec), _j(k_upper, "%3D", red)),
        (_j(k_upper, "%253D", sec), _j(k_upper, "%253D", red)),
        (_j(k_upper, "=", red), _j(k_upper, "=", red)),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    # Preserve benign OVH metadata keys
    for keep in (_j("ovh", "_region=eu"), _j("ovh", "_app_id=42")):
        assert _assert_idempotent(keep) == keep

    # Bare u/<S>@example.com/p and boundary/encoding variants
    for sample, expected in (
        (_j("u/", sec, "@example.com/p"), _j(red, "@example.com/p")),
        (_j("err u/", sec, "@example.com/p"), _j("err ", red, "@example.com/p")),
        (_j("url=u/", sec, "@example.com/p"), _j("url=", red, "@example.com/p")),
        (_j('"', "u/", sec, "@example.com/p", '"'), _j('"', red, "@example.com/p", '"')),
        (_j("u/", sec, "%40example.com/p"), _j(red, "%40example.com/p")),
        (_j("u/", sec, "%40example.com%2fp"), _j(red, "%40example.com%2fp")),
        (_j("u/", sec, "%2540example.com%252fp"), _j(red, "%2540example.com%252fp")),
        (_j("u/", sec, "@barehost/p"), _j(red, "@", red, "/p")),
        (_j(red, "@example.com/p"), _j(red, "@example.com/p")),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    # Preserve paths, scheme URLs, host prefixes, and non-path slash refs
    for keep in (
        "https://example.com/user@example.com",
        "https://example.com/user@example.com/p",
        "https://example.com/a/b@example.com/p",
        "visit https://example.com:8443/x@example.com/p",
        "visit https://localhost:8080/x@example.com/p",
        "visit https://example.com/a:b/c@example.com/p",
        "localhost/x@example.com/p",
        "localhost%3a8080/x@example.com/p",
        "/var/data/x@example.com/p",
        "docs/alice@example.com",
        "org/repo@main",
        "dir/file@2x.png",
    ):
        assert _assert_idempotent(keep) == keep, keep

    # Ensure slash-bare and OVH_APP_KEY paths stay linear at ~50k chars
    for name, payload in (
        ("ovh_app_key_50k", _j(k_upper, "=a ") * 3500),
        ("slash_bare_50k", "u/a@example.com/p " * 2800),
    ):
        t0 = time.perf_counter()
        res = at._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.30, "%s took %.4fs" % (name, elapsed)
        assert at._sanitize_diagnostic(res) == res, "%s not idempotent" % name
