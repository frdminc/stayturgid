"""Unit tests for the adb_timeout module_util (systemic command timeout wrapper)."""

import json
import math
import os
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "plugins", "module_utils"))

import adb_timeout as at


def _join(*parts):
    return "".join(parts)


def _assert_idempotent(sample):
    once = at._sanitize_diagnostic(sample)
    twice = at._sanitize_diagnostic(once)
    thrice = at._sanitize_diagnostic(twice)
    assert once == twice == thrice, "sanitizer not idempotent:\nonce=%r\ntwice=%r\nthrice=%r" % (once, twice, thrice)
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


@pytest.mark.parametrize(
    "bad_timeout", [True, False, 0, -1, -0.1, math.nan, math.inf, -math.inf, 10**9, 10**400, -(10**400)]
)
def test_validate_timeout_rejects_invalid_values(monkeypatch, bad_timeout):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], timeout=bad_timeout)


@pytest.mark.parametrize("bad_timeout", ["30", None, [30]])
def test_validate_timeout_rejects_non_numeric(monkeypatch, bad_timeout):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(TypeError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], timeout=bad_timeout)


@pytest.mark.parametrize("bad_limit", [True, False, 0, -1, -100])
def test_validate_max_stdout_bytes_rejects_invalid_values(monkeypatch, bad_limit):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(ValueError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], max_stdout_bytes=bad_limit)


@pytest.mark.parametrize("bad_limit", [1.5, "100", [100]])
def test_validate_max_stdout_bytes_rejects_non_int(monkeypatch, bad_limit):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    with pytest.raises(TypeError):
        at.run_command_with_timeout(lambda _cmd: (0, "", ""), ["adb", "devices"], max_stdout_bytes=bad_limit)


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
    fake_val = _join("s", "3c", "r3t", "99")
    fake_uri = _join("ht", "tps://", "al", "ice:", fake_val, "@example.invalid/pkg")
    rc, _out, err = at.run_command_with_timeout(lambda _cmd: (124, "", ""), ["aria2c", fake_uri], timeout=12)
    assert rc == 124
    assert fake_val not in err
    assert "[REDACTED]@example.invalid/pkg" in err


def test_run_command_with_timeout_stdout_unbounded_and_opt_in_cap(monkeypatch):
    monkeypatch.setattr(at, "resolve_timeout_bin", lambda get_bin_path_fn=None: "/usr/bin/timeout")
    releases = [{"tag_name": "v%d" % i, "body": "x" * 13000} for i in range(100)]
    payload = json.dumps(releases)
    assert len(payload.encode("utf-8")) > at.MAX_OUTPUT_BYTES

    fake_sec = _join("s3", "cR", "3t", "99")
    big_err = _join("to", "ken=", fake_sec, " ", "e" * (at.MAX_ERROR_BYTES + 2000))

    rc, out, err = at.run_command_with_timeout(
        lambda _cmd: (0, payload, big_err), ["gh", "api", "repos/o/r/releases?per_page=100"], timeout=60
    )
    assert rc == 0
    assert out == payload
    assert json.loads(out) == releases
    assert fake_sec not in err
    assert "[REDACTED]" in err
    assert len(err.encode("utf-8")) <= at.MAX_ERROR_BYTES
    assert err.endswith(at._TRUNCATION_SUFFIX)

    rc_cap, out_cap, _err_cap = at.run_command_with_timeout(
        lambda _cmd: (0, payload, ""),
        ["gh", "api", "repos/o/r/releases?per_page=100"],
        timeout=60,
        max_stdout_bytes=at.MAX_OUTPUT_BYTES,
    )
    assert rc_cap == 0
    assert len(out_cap.encode("utf-8")) <= at.MAX_OUTPUT_BYTES
    assert out_cap.endswith(at._TRUNCATION_SUFFIX)

    multi = "a" + ("\U0001f4f1" * 100)
    rc_utf8, out_utf8, _err_utf8 = at.run_command_with_timeout(
        lambda _cmd: (0, multi, ""), ["adb", "shell", "echo"], timeout=5, max_stdout_bytes=64
    )
    assert rc_utf8 == 0
    assert len(out_utf8.encode("utf-8")) <= 64
    assert out_utf8.endswith(at._TRUNCATION_SUFFIX)
    assert "\ufffd" not in out_utf8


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


def test_sanitize_coercion_truncation_and_collapse():
    assert at._sanitize_diagnostic(None) == ""
    assert at._sanitize_diagnostic(b"ok-\xff-end") == "ok-\ufffd-end"
    assert at._sanitize_diagnostic(bytearray(b"line1\r\nline2")) == "line1 line2"
    assert at._sanitize_diagnostic(memoryview("a\t\tb\u2028c\u2029d".encode("utf-8"))) == "a b c d"

    released = memoryview(bytearray(b"x"))
    released.release()
    assert at._sanitize_diagnostic(released) == "<unprintable>"

    class BadStr:
        def __str__(self):
            raise RuntimeError("boom")

    assert at._sanitize_diagnostic(BadStr()) == "<unprintable>"

    raw_bytes = b"a" * (at._MAX_RAW_CHARS * 4 + 100)
    capped_bytes = _assert_idempotent(at._sanitize_diagnostic(raw_bytes))
    assert capped_bytes.endswith(at._TRUNCATION_SUFFIX)
    assert len(capped_bytes.encode("utf-8")) <= at.MAX_ERROR_BYTES

    near_boundary = "x" * (at._MAX_RAW_CHARS - 4) + "[REDACTED]tail"
    cut = _assert_idempotent(near_boundary)
    assert cut.endswith(at._TRUNCATION_SUFFIX)
    assert "[RED" + at._TRUNCATION_SUFFIX not in cut
    assert len(cut.encode("utf-8")) <= at.MAX_ERROR_BYTES


def test_sanitize_terminal_unicode_and_smuggling():
    fake_gh = _join("gh", "p_", "A" * 24)
    sample = _join(
        "\x1b]0;title\x07\x1bP1$r\x1b\\\x1b[31merr\x1b[0m \x1b= ",
        "\x9b32m\x9dosc\x9c\u00ad\u034f\u061c\u180e\u200b\u200f\u202e\u2066\ufeff",
        "\x00\x07\x85\ud800\udfff ",
        "gh",
        "p_\x1b[32m\x1b(B\x00\u200b",
        "A" * 24,
    )
    out = _assert_idempotent(sample)
    for bad in (
        "\x1b",
        "\x00",
        "\x07",
        "\x85",
        "\x9b",
        "\x9d",
        "\u202e",
        "\u200b",
        "\u2066",
        "\ufeff",
        "\ud800",
        "\udfff",
        "title",
        "osc",
        "A" * 24,
        fake_gh,
    ):
        assert bad not in out
    assert out == "err [REDACTED]"


def test_sanitize_pem_ssh_ppk_and_public_preservation():
    b_priv = _join("-" * 5, "BE", "GIN PRI", "VATE K", "EY", "-" * 5)
    e_priv = _join("-" * 5, "E", "ND PRI", "VATE K", "EY", "-" * 5)
    pem_full = _join("err: ", b_priv, "\nProc-Type: 4,ENCRYPTED\nABCD1234==\n", e_priv, "\ndone")
    assert _assert_idempotent(pem_full) == "err: [REDACTED] done"
    assert _assert_idempotent(_join(b_priv, "\nQWERTY9876==")) == "[REDACTED]"

    b_ssh = _join("-" * 5, "BE", "GIN OPENSSH PRI", "VATE K", "EY", "-" * 5)
    e_ssh = _join("-" * 5, "E", "ND OPENSSH PRI", "VATE K", "EY", "-" * 5)
    assert _assert_idempotent(_join(b_ssh, "\nSSHSECRET123\n", e_ssh)) == "[REDACTED]"

    ppk_hdr = _join("PuT", "TY-User-Key-File-2: ssh-rsa")
    ppk_priv = _join("Pri", "vate-Lines: 2")
    ppk_mac = _join("Pri", "vate-MAC: deadbeef01234567")
    ppk_hash = _join("Pri", "vate-Hash: cafebabe01234567")
    ppk_full = "\r\n".join(
        [ppk_hdr, "Encryption: none", "Public-Lines: 1", "PUB1==", ppk_priv, "PRV1==", ppk_mac, "after"]
    )
    assert _assert_idempotent(ppk_full) == "[REDACTED] after"
    assert _assert_idempotent("\n".join([ppk_priv, "PRV2==", ppk_hash, "end"])) == "[REDACTED] end"
    assert _assert_idempotent(_join("warn: ", ppk_mac)) == _join("warn: Pri", "vate-MAC: [REDACTED]")
    assert _assert_idempotent(_join("warn: ", ppk_hash)) == _join("warn: Pri", "vate-Hash: [REDACTED]")
    ppk_inline_1 = _join("Pri", "vate-Lines: 1")
    ppk_body_1 = _join("AA", "AA", "sec", "1")
    ppk_mac_short = _join("Pri", "vate-MAC: dead", "beef")
    ppk_hash_short = _join("Pri", "vate-Hash: cafe", "babe")
    for sample, expected in (
        ("\n".join([_join("err: ", ppk_priv), ppk_body_1, ppk_mac]), "err: [REDACTED]"),
        ("\n".join([_join("err: ", ppk_priv), ppk_body_1, ppk_hash, "done"]), "err: [REDACTED] done"),
        (" ".join(["err:", ppk_inline_1, ppk_body_1, ppk_mac_short]), "err: [REDACTED]"),
        (" ".join(["err:", ppk_inline_1, ppk_body_1, ppk_mac_short, "done"]), "err: [REDACTED] done"),
        (" ".join(["err:", ppk_inline_1, ppk_body_1, ppk_hash_short]), "err: [REDACTED]"),
        (" ".join(["err:", ppk_inline_1, ppk_body_1, ppk_hash_short, "after"]), "err: [REDACTED] after"),
        (" ".join(["err:", ppk_inline_1, ppk_body_1]), "err: [REDACTED]"),
        (" ".join(["err:", ppk_hdr, ppk_inline_1, ppk_body_1, ppk_mac_short, "ok"]), "err: [REDACTED] ok"),
        (
            "\n".join([_join("err: ", ppk_priv), ppk_body_1, _join("log: ", ppk_mac_short, " tail")]),
            "err: [REDACTED] tail",
        ),
        (
            " ".join(["err:", ppk_inline_1, ppk_body_1, ppk_mac_short, ppk_inline_1, ppk_body_1, ppk_hash_short]),
            "err: [REDACTED] [REDACTED]",
        ),
    ):
        out = _assert_idempotent(sample)
        assert ppk_body_1 not in out, (sample, out)
        assert _join("dead", "beef") not in out, (sample, out)
        assert _join("cafe", "babe") not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    for keep in (
        "-----BEGIN PUBLIC KEY----- MIIBIjANBgkq -----END PUBLIC KEY-----",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@example.invalid",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQTest user@example.invalid",
    ):
        assert _assert_idempotent(keep) == keep


def test_sanitize_tokens_and_webhook_paths():
    jwt = _join(
        _join("ey", "JhbGciOiJIUzI1NiJ9"),
        ".",
        _join("ey", "JzdWIiOiIxMjM0NTY3ODkwIn0"),
        ".",
        _join("SflKxwRJSMeKKF2QT4", "fwpMeJf36POk6yJV"),
    )
    tokens = [
        _join("s", "k-", "AbCdEf1234567890wxyz"),
        _join("s", "k-pr", "oj-", "ZyXwVu9876543210abcd"),
        _join("gh", "p_", "z" * 24),
        _join("gh", "r_", "y" * 24),
        _join("git", "hub_pat_", "11", "A" * 30),
        _join("AI", "za", "0" * 35),
        _join("ya", "29.", "a0AfH6SMBx1234567890"),
        _join("GOCS", "PX-", "AbCdEf1234567890wxyz"),
        _join("A", "KIA", "0123456789ABCDEF"),
        _join("A", "SIA", "ABCDEF0123456789"),
        _join("x", "oxb-", "1234567890-abcdef"),
        _join("x", "oxa-", "1234567890-abcdef"),
        _join("r", "k_live_", "1234567890abcdef12"),
        _join("p", "k_test_", "1234567890abcdef12"),
        _join("s", "k_live_", "1234567890abcdef12"),
        jwt,
        _join("n", "pm_", "AbCdEf1234567890wxyz"),
        _join("py", "pi-", "AbCdEf1234567890wxyz"),
        _join("h", "f_", "AbCdEf1234567890wxyz"),
        _join("123456789", ":AA", "HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"),
    ]
    for tok in tokens:
        assert _assert_idempotent("err " + tok + " end") == "err [REDACTED] end", tok
    assert (
        _assert_idempotent("https://example.invalid/bot" + tokens[-1] + "/send")
        == "https://example.invalid/bot[REDACTED]/send"
    )

    for sample, expected in (
        (
            _join("https://example.invalid/ser", "vices/T0123/B4567/s3cr3t"),
            "https://example.invalid/services/[REDACTED]",
        ),
        (
            _join("https://example.invalid/api/web", "hooks/12345/ab_cd.ef."),
            "https://example.invalid/api/webhooks/[REDACTED].",
        ),
        (
            _join("https://example.invalid/api/v10/web", "hooks/12345/tok99"),
            "https://example.invalid/api/v10/webhooks/[REDACTED]",
        ),
        (
            _join("https://example.invalid/hooks/ca", "tch/999/abc123/"),
            "https://example.invalid/hooks/catch/[REDACTED]/",
        ),
    ):
        assert _assert_idempotent(sample) == expected

    for keep in ("task-1234567890abcdef", "hf_download_file_helper", "hf_downloadfilehelper_v2"):
        assert _assert_idempotent(keep) == keep


def test_sanitize_userinfo_headers_auth_cli_and_kv():
    sec = _join("s3", "cR", "3t", "99")
    for sample, expected in (
        (_join("ht", "tps://alice:", sec, "@example.invalid/pkg"), "https://[REDACTED]@example.invalid/pkg"),
        (_join("postgres://u1:", sec, "@db:5432/app"), "postgres://[REDACTED]@db:5432/app"),
        (_join("git+ssh://u1:p@", sec, "@example.invalid/r"), "git+ssh://[REDACTED]@example.invalid/r"),
        (_join("curl ", "-u alice:", sec, " https://example.invalid"), "curl -u [REDACTED] https://example.invalid"),
        (_join("curl ", "-ualice:", sec), "curl -u[REDACTED]"),
        (_join("curl --us", "er=alice:", sec), "curl --user=[REDACTED]"),
        (_join("cmd --to", "ken ", sec, " --api-k", "ey=", sec), "cmd --token [REDACTED] --api-key=[REDACTED]"),
        (
            _join("cmd --pa", "ss", "wo", "rd ", sec, " --se", "cret=", sec),
            "cmd --password [REDACTED] --secret=[REDACTED]",
        ),
        (
            _join("cmd --au", "th ", sec, " --bea", "rer=", sec, " --hea", 'der "X-C: ', sec, '"'),
            'cmd --auth [REDACTED] --bearer=[REDACTED] --header "[REDACTED]"',
        ),
        (_join("Au", "thorization: Be", "arer ", sec, r"\r\nX-Next: ok"), r"Authorization: [REDACTED]\r\nX-Next: ok"),
        (
            _join('curl -H "Au', "thorization: Be", "arer ", sec, '" https://example.invalid'),
            'curl -H "Authorization: [REDACTED]" https://example.invalid',
        ),
        (_join("Proxy-Au", "thorization: Ba", "sic ", sec), "Proxy-Authorization: [REDACTED]"),
        (_join("Set-Coo", "kie: sid=", sec, "; HttpOnly"), "Set-Cookie: [REDACTED]"),
        (_join('{"Coo', 'kie": "sid=', sec, '", "ok": true}'), '{"Cookie": "[REDACTED]", "ok": true}'),
        (_join("http.extrahea", 'der="Au', "thorization: Ba", "sic ", sec, '"'), 'http.extraheader="[REDACTED]"'),
        (_join("Be", "arer ", sec, "."), "Bearer [REDACTED]."),
        (_join("Ba", "sic ", sec), "Basic [REDACTED]"),
        (_join("export API_TO", "KEN=", sec), "export API_TOKEN=[REDACTED]"),
        (
            _join('{"clientSe', 'cret": "', sec, '", "max_tokens": 512}'),
            '{"clientSecret": "[REDACTED]", "max_tokens": 512}',
        ),
        (_join(r"{\"pa", "ss", "wo", r"rd\":\"", sec, r"\"}"), r"{\"password\":\"[REDACTED]\"}"),
        (
            _join("https://example.invalid/p?to", "ken=", sec, "&ok=1"),
            "https://example.invalid/p?token=[REDACTED]&ok=1",
        ),
        (
            _join("ht", "tps://[REDACTED]:", sec, "@example.invalid/r"),
            "https://[REDACTED]@example.invalid/r",
        ),
        (
            _join("ht", "tps://al", "ice:[REDACTED]@", sec, "@example.invalid/r"),
            "https://[REDACTED]@example.invalid/r",
        ),
        (
            _join("ht", "tps://[redacted]:", sec, "@example.invalid/r"),
            "https://[REDACTED]@example.invalid/r",
        ),
        (
            _join("ht", "tps://al", "ice:[redacted]@", sec, "@example.invalid/r"),
            "https://[REDACTED]@example.invalid/r",
        ),
        (
            _join("https://example.invalid,ht", "tps://al", "ice:", sec, "@example.invalid/r"),
            "https://example.invalid,https://[REDACTED]@example.invalid/r",
        ),
        (_join("curl ", "-u al", "ice:[REDACTED]"), "curl -u [REDACTED]"),
        (_join("curl ", "-u al", "ice:[redacted]"), "curl -u [REDACTED]"),
        (_join("cmd ", "-u [REDACTED]:[REDACTED]"), "cmd -u [REDACTED]"),
        (_join("to", "ken=fo", "o[REDACTED]b", "ar"), "token=[REDACTED]"),
        (_join("to", "ken=fo", "o[redacted]b", "ar"), "token=[REDACTED]"),
        (_join("to", "ken=[REDACTED]b", "ar"), "token=[REDACTED]"),
        (_join("to", "ken=fo", "o[REDACTED]]"), "token=[REDACTED]]"),
        (_join("[to", "ken=fo", "o[REDACTED]]"), "[token=[REDACTED]]"),
        (_join("to", "ken=[redacted]"), "token=[REDACTED]"),
        (_join("to", "ken=${API_TOKEN}", sec), "token=[REDACTED]"),
        (_join("cmd --to", "ken ${API_TOKEN}", sec), "cmd --token [REDACTED]"),
        (_join("{to", "ken=${API_TOKEN}", sec, "}"), "{token=[REDACTED]}"),
        (_join("to", "ken=${API_TOKEN}[REDACTED]"), "token=[REDACTED]"),
        (_join("to", "ken=[a", "bc]"), "token=[REDACTED]"),
        (_join('["to', "ken=", sec, '"]'), '["token=[REDACTED]"]'),
        (_join("[to", "ken=", sec, "]"), "[token=[REDACTED]]"),
        (_join("[to", "ken=[a", "bc]]"), "[token=[REDACTED]]"),
        (_join("to", "ken=a[b]c"), "token=[REDACTED]"),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    for hdr in ("X-Api-Key", "X-Auth-Token", "X-Access-Token", "Private-Token", "X-CSRF-Token", "X-Session-Token"):
        assert _assert_idempotent(_join(hdr, ": ", sec)) == hdr + ": [REDACTED]"

    for keep in (
        "visit https://example.invalid and email person@example.invalid",
        "https://example.invalid/@handle",
        "https://[REDACTED]@example.invalid/pkg",
        "https://example.invalid),person@example.invalid",
        "git push -u origin main",
        "pm list packages --user 0 com.example",
        "cmd --user [abc]",
        "Basic authentication failed",
        "Bearer token expired",
        "BYPASS_CACHE=1 max_tokens=512 token_ttl=3600 ovh_app_id=42",
        "token=[REDACTED] api_key=$API_KEY secret=${SECRET} password=<PW> auth=null",
        "{token=${SECRET}} token=${API_TOKEN};next token=[REDACTED]]",
        '["token=${SECRET}"]',
    ):
        assert _assert_idempotent(keep) == keep


def test_sanitize_suffixed_pair_secret_keys():
    sec = _join("s3", "cR", "3t", "99")
    for sample, expected in (
        (_join("api_", "key_v2=", sec), "api_key_v2=[REDACTED]"),
        (_join("private_", "key_data=", sec), "private_key_data=[REDACTED]"),
        (_join("session_", "id_v2=", sec), "session_id_v2=[REDACTED]"),
        (_join('{"apiKey', 'V2": "', sec, '"}'), '{"apiKeyV2": "[REDACTED]"}'),
        (_join("MY_AUTH_", "KEY_ROTATED=", sec), "MY_AUTH_KEY_ROTATED=[REDACTED]"),
        (_join("client_", "secret_hash: ", sec), "client_secret_hash: [REDACTED]"),
        (_join("access_", "key_backup=", sec), "access_key_backup=[REDACTED]"),
        (_join("encryption_", "key_new=", sec), "encryption_key_new=[REDACTED]"),
        (_join("signing_", "key_2026=", sec), "signing_key_2026=[REDACTED]"),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)
    for keep in ("ovh_app_id=42", "max_tokens=512", "app_version=2"):
        assert _assert_idempotent(keep) == keep


def test_sanitize_regression_i1_to_i5():
    sec = _join("Su", "perSe", "cret", "99")
    sk_tok = _join("s", "k-pr", "oj-", "AbCdEf1234567890wxyz")

    # I1: invisible/control chars stripped before ANSI sequence matching
    for sample, expected in (
        (_join("\x1b\u200b[31m", sk_tok, "\x1b[0m"), "[REDACTED]"),
        (_join("\x1b[\u200b31m", sk_tok, "\x1b[0m"), "[REDACTED]"),
        (_join("\x1b\u200b]0;", sec, "\x07ok"), "ok"),
        (_join("\x1b\x00]0;", sec, "\x07ok"), "ok"),
        (_join("\x1b]0;", sec, "\x1b\u200b\\ok"), "ok"),
        ("\x1b\x00[31mfoo\x1b[0m", "foo"),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out and sk_tok not in out and "\x1b" not in out and "\u200b" not in out and "\x00" not in out
        assert out == expected, (sample, out, expected)

    # I2: balanced ${...} and prose word "token" in auth scheme scanning
    for sample, expected in (
        (_join("to", "ken=Be", "arer ${API_K", "EY}", sec), "token=[REDACTED]"),
        (_join("cmd --to", "ken Be", "arer ${API_K", "EY}", sec), "cmd --token [REDACTED]"),
        (_join("to", "ken=Be", "arer ${API_K", "EY}", sec, ", ok=1"), "token=[REDACTED], ok=1"),
        (_join("Be", "arer ${API_K", "EY}", sec), "Bearer [REDACTED]"),
        (_join("Be", "arer to", "ken ", sec), "Bearer token [REDACTED]"),
        (_join("Be", 'arer "', sec, "\nnext"), 'Bearer "[REDACTED]" next'),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)
    for keep in (
        _join("Au", "thorization: Be", "arer ${API_TO", "KEN}"),
        _join('{"Au', 'thorization": "Be', "arer ${API_TO", 'KEN}"}'),
        _join("Be", "arer ${API_TO", "KEN}"),
        _join("requires Be", "arer to", "ken"),
        _join("requires Be", "arer to", "ken."),
        _join("Be", "arer to", "ken expired"),
        _join("Be", "arer [RE", "DACTED]"),
    ):
        assert _assert_idempotent(keep) == keep

    # I3: unclosed quotes emit matching closing quote for P1 == P2 == P3
    for sample, expected in (
        (_join("pa", "ss", "wo", 'rd="', sec, "\nnext"), 'password="[REDACTED]" next'),
        (_join("pa", "ss", "wo", "rd='", sec, "\nnext"), "password='[REDACTED]' next"),
        (_join("pa", "ss", "wo", 'rd="', sec), 'password="[REDACTED]"'),
        (_join("Au", "thorization: ", '"Be', "arer ", sec, "\nnext"), 'Authorization: "[REDACTED]" next'),
        (_join("cmd --to", 'ken "', sec, "\nnext"), 'cmd --token "[REDACTED]" next'),
        (_join(r"{\"to", r"ken\": \"", sec, "\nnext"), r"{\"token\": \"[REDACTED]\" next"),
        (_join("Au", "thorization: ", r"\"Be", "arer ", sec, "\nnext"), r"Authorization: \"[REDACTED]\" next"),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)

    # I4: CLI = whitespace, JSON-escaped header quotes, http.extraheader KV, \\\" escapes, sq_depth comma
    for sample, expected in (
        (_join("cmd --to", "ken = ", sec), "cmd --token = [REDACTED]"),
        (_join("cmd --to", "ken =", sec), "cmd --token =[REDACTED]"),
        (_join("cmd --to", "ken= ", sec), "cmd --token= [REDACTED]"),
        (_join("cmd --to", 'ken = "', sec, '"'), 'cmd --token = "[REDACTED]"'),
        (_join("cmd --us", "er = al", "ice:", sec), "cmd --user = [REDACTED]"),
        (
            _join(r"{\"Au", r"thorization\": \"Be", "arer ", sec, r"\", \"ok\": 1}"),
            r"{\"Authorization\": \"[REDACTED]\", \"ok\": 1}",
        ),
        (_join(r"curl -H \"Au", "thorization: Be", "arer ", sec, r"\""), r"curl -H \"Authorization: [REDACTED]\""),
        (
            _join(r"{\"http.extrahea", r"der\": \"Au", "thorization: Ba", "sic ", sec, r"\", \"ok\": 1}"),
            r"{\"http.extraheader\": \"[REDACTED]\", \"ok\": 1}",
        ),
        (_join("http_extrahea", "der=", sec), "http_extraheader=[REDACTED]"),
        (_join("http-extrahea", "der=", sec), "http-extraheader=[REDACTED]"),
        (_join(r"{\"se", r"cret\": \"a\\\"", sec, r"\", \"ok\": 1}"), r"{\"secret\": \"[REDACTED]\", \"ok\": 1}"),
        (_join(r"{\"se", r"cret\": \"a\\\\\", \"ok\": 1}"), r"{\"secret\": \"[REDACTED]\", \"ok\": 1}"),
        (_join(r"{\"se", r"cret\": \"a\\\\\\\"", sec, r"\", \"ok\": 1}"), r"{\"secret\": \"[REDACTED]\", \"ok\": 1}"),
        (_join("to", "ken=[a,", sec, "]"), "token=[REDACTED]"),
        (_join("cmd --to", "ken=[a,", sec, "]"), "cmd --token=[REDACTED]"),
        (_join("[to", "ken=[a,", sec, "]]"), "[token=[REDACTED]]"),
        (_join("to", "ken=[a,", sec, "], ok=1"), "token=[REDACTED], ok=1"),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)
    assert _assert_idempotent(_join("cmd --us", "er = al", "ice")) == "cmd --user = alice"

    # I5: userinfo containing comma/semicolon/paren vs adjacent URLs and benign email
    for sample, expected in (
        (_join("ht", "tps://al", "ice:p,w", sec, "@example.invalid/r"), "https://[REDACTED]@example.invalid/r"),
        (_join("ht", "tps://al", "ice:p;w", sec, "@example.invalid/r"), "https://[REDACTED]@example.invalid/r"),
        (_join("ht", "tps://al", "ice:p)w", sec, "@example.invalid/r"), "https://[REDACTED]@example.invalid/r"),
        (
            _join("https://example.invalid;ht", "tps://al", "ice:", sec, "@example.invalid/r"),
            "https://example.invalid;https://[REDACTED]@example.invalid/r",
        ),
        (
            _join("https://example.invalid),ht", "tps://al", "ice:", sec, "@example.invalid/r"),
            "https://example.invalid),https://[REDACTED]@example.invalid/r",
        ),
        (
            _join("ht", "tps://al", "ice:p,w", sec, "@example.invalid/r,ht", "tps://bob:q", sec, "@other.invalid"),
            "https://[REDACTED]@example.invalid/r,https://[REDACTED]@other.invalid",
        ),
    ):
        out = _assert_idempotent(sample)
        assert sec not in out, (sample, out)
        assert out == expected, (sample, out, expected)
    for keep in (
        "https://example.invalid,person@example.invalid",
        "https://example.invalid;person@example.invalid",
    ):
        assert _assert_idempotent(keep) == keep


def test_sanitize_linear_process_time_scaling():
    payloads = [
        ("url_at", "https://" + "a@" * 1000, "https://" + "a@" * 4000),
        ("url_repeat", "https://" * 1000, "https://" * 4000),
        ("url_no_at_scheme", "https://a" * 500 + "@", "https://a" * 2000 + "@"),
        ("esc_osc", "\x1b]0;x\x1b\\" * 1000, "\x1b]0;x\x1b\\" * 4000),
        ("unclosed_hdr", '--header "' * 500, '--header "' * 2000),
        ("auth_unclosed_q", 'Bearer "' * 500, 'Bearer "' * 2000),
        ("auth_brace", "Bearer " + "${A}" * 500, "Bearer " + "${A}" * 2000),
        ("cli_eq_ws", "cmd --token = a " * 500, "cmd --token = a " * 2000),
        ("jwt_repeat", _join("ey", "Jaaaa.") * 500, _join("ey", "Jaaaa.") * 2000),
        ("kv_repeat", "token=abc " * 500, "token=abc " * 2000),
        ("url_redacted", "https://" + "[REDACTED]" * 500 + "@h", "https://" + "[REDACTED]" * 2000 + "@h"),
        ("sq_nest", "token=" + "[" * 500 + "]" * 500, "token=" + "[" * 2000 + "]" * 2000),
        ("sq_comma", "token=[" + "a," * 500 + "b]", "token=[" + "a," * 2000 + "b]"),
        ("brace_nest", "token=" + "${A}" * 500, "token=" + "${A}" * 2000),
        (
            "esc_quote_bs",
            r"{\"secret\": \"" + r"a\\\"" * 500 + r"\", \"ok\": 1}",
            r"{\"secret\": \"" + r"a\\\"" * 2000 + r"\", \"ok\": 1}",
        ),
        (
            "ppk_inline",
            _join("e: Pri", "vate-Lines: 1 x Pri", "vate-MAC: y ") * 250,
            _join("e: Pri", "vate-Lines: 1 x Pri", "vate-MAC: y ") * 1000,
        ),
    ]
    for name, small, large in payloads:
        t0 = time.process_time()
        out_s = at._sanitize_diagnostic(small)
        t_small = time.process_time() - t0
        t1 = time.process_time()
        out_l = at._sanitize_diagnostic(large)
        t_large = time.process_time() - t1
        assert at._sanitize_diagnostic(out_s) == out_s, name
        assert at._sanitize_diagnostic(out_l) == out_l, name
        assert t_large < max(t_small * 8.0, 0.05), "%s super-linear: %.4fs -> %.4fs" % (name, t_small, t_large)
