"""Unit tests for device/termux/py/stayturgid_check_repo_version.py."""

from __future__ import annotations

import os
import signal
import stat
import statistics
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "device/termux/py/stayturgid_check_repo_version.py"
sys.path.insert(0, str(REPO / "device/termux/py"))

import stayturgid_check_repo_version as crv


def _j(*parts: str) -> str:
    return "".join(parts)


def _synth_der_b64() -> str:
    return _j("MI", "IE", "owIBAAKCAQEA", "AbCdEf0123456789+/" * 5, "==")


def _synth_gh_tok() -> str:
    return _j("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")


def _synth_gh_fine() -> str:
    return _j("github_", "pat_", "11ABCDEFG0_aBcDeFgHiJkLmNoPqRs")


def _synth_aws_id() -> str:
    return _j("AK", "IA", "IOSFODNN7EXAMPLE")


def _synth_slack_tok() -> str:
    return _j("xo", "xb-", "1234567890", "-1234567890", "-AbCdEfGhIjKlMnOp")


def _synth_discord_bot() -> str:
    return _j("M", "ABCDEFGHIJKLMNOPQRSTUVWX", ".", "Ab12Cd", ".", "aBcDeFgHiJkLmNoPqRsTuVwXyZ01")


def _synth_jwt() -> str:
    return _j(
        "ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    )


def _make_fake_bin(tmp_path: Path, name: str, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / name
    path.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
    path.chmod(0o755)
    return bin_dir


def test_import_does_not_mutate_environ():
    code = (
        f"import os, sys; sys.path.insert(0, {str(REPO / 'device/termux/py')!r}); "
        "before_p = os.environ.get('PATH'); before_l = os.environ.get('LC_ALL'); "
        "import stayturgid_check_repo_version; "
        "assert os.environ.get('PATH') == before_p; "
        "assert os.environ.get('LC_ALL') == before_l"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def test_safe_io_atomic_write_mode_and_read(tmp_path: Path):
    target = tmp_path / "nested" / "dir" / "repo_version"
    crv._write(str(target), "2.8\n")
    assert target.exists()
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert crv._read_text(str(target)) == "2.8\n"
    leftovers = [p.name for p in target.parent.iterdir() if p.name != "repo_version"]
    assert leftovers == []


def test_safe_io_refuses_symlinks_dirs_fifos_and_oversized(tmp_path: Path):
    real = tmp_path / "real.txt"
    real.write_text("orig\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)

    assert crv._read_text(str(link)) is None
    crv._write(str(link), "clobber\n")
    assert real.read_text(encoding="utf-8") == "orig\n"

    subdir = tmp_path / "adir"
    subdir.mkdir()
    assert crv._read_text(str(subdir)) is None
    crv._write(str(subdir), "nope\n")
    assert subdir.is_dir()

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert crv._read_text(str(fifo)) is None
    crv._write(str(fifo), "nope\n")

    big = tmp_path / "big.txt"
    big.write_text("x" * (crv.MAX_STAMP_BYTES + 1), encoding="utf-8")
    assert crv._read_text(str(big)) is None
    crv._write(str(tmp_path / "too_big.txt"), "x" * (crv.MAX_STAMP_BYTES + 1))
    assert not (tmp_path / "too_big.txt").exists()


def test_safe_io_home_dir_nofollow_and_bad_paths(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / ".stayturgid").symlink_to(outside)

    crv._write_stamp_under_home(str(home), "3.0\n")
    assert crv._read_stamp_under_home(str(home)) is None
    assert list(outside.iterdir()) == []

    home2 = tmp_path / "home2"
    (home2 / ".stayturgid").mkdir(parents=True)
    (home2 / ".stayturgid" / "state").symlink_to(outside)
    crv._write_stamp_under_home(str(home2), "3.0\n")
    assert crv._read_stamp_under_home(str(home2)) is None
    assert list(outside.iterdir()) == []

    for bad in ("", "a\x00b", "a\nb", "a\u202eb", "a\ud800b", "../escape", "a/../b"):
        assert crv._read_text(bad) is None
        crv._write(bad, "1.0\n")

    home3 = tmp_path / "home3"
    home3.mkdir()
    crv._write_stamp_under_home(str(home3), "3.1\n")
    assert crv._read_stamp_under_home(str(home3)) == "3.1\n"
    stamp = home3 / ".stayturgid" / "state" / "repo_version"
    assert stat.S_IMODE(stamp.stat().st_mode) == 0o600


def test_safe_io_bad_utf8_replaces(tmp_path: Path):
    target = tmp_path / "bad_utf8"
    target.write_bytes(b"\xff\xfe1.2\n")
    text = crv._read_text(str(target))
    assert text is not None
    assert "\ufffd" in text


def test_strict_json_guards():
    valid = '{"version": "2.7", "changelog": "ok"}'
    assert crv._field(valid, "version") == "2.7"
    assert crv._field(valid, "changelog") == "ok"
    assert crv._field(valid, "missing") == ""

    # Duplicate keys rejected (fail closed).
    assert crv._field('{"version": "1.0", "version": "9.9"}', "version") == ""
    # Oversized body rejected.
    big = '{"version": "1.0", "pad": "' + ("a" * crv.MAX_BODY_BYTES) + '"}'
    assert crv._field(big, "version") == ""
    # Multi-byte UTF-8 size cap enforced in bytes, not only chars.
    mb_big = '{"version": "1.0", "pad": "' + ("\u00e9" * (crv.MAX_BODY_BYTES // 2 + 10)) + '"}'
    assert crv._field(mb_big, "version") == ""
    # Huge integer digit cap (py3.10 protection).
    huge_int = '{"version": "1.0", "n": ' + ("9" * (crv.MAX_INT_DIGITS + 1)) + "}"
    assert crv._field(huge_int, "version") == ""
    # Disallowed RFC 8259 constants rejected.
    assert crv._field('{"version": "1.0", "n": NaN}', "version") == ""
    assert crv._field('{"version": "1.0", "n": Infinity}', "version") == ""
    assert crv._field('{"version": "1.0", "n": -Infinity}', "version") == ""
    # Deep nesting / recursion rejected.
    deep = ('{"a":' * (crv.MAX_JSON_DEPTH + 2)) + "1" + ("}" * (crv.MAX_JSON_DEPTH + 2))
    assert crv._field(deep, "version") == ""
    # Non-object root and non-str values rejected.
    assert crv._field('["2.7"]', "version") == ""
    assert crv._field('{"version": true}', "version") == ""
    assert crv._field('{"version": 27}', "version") == ""
    # Surrogates / NUL rejected.
    assert crv._field('{"version": "1.\x000"}', "version") == ""
    assert crv._field('{"version": "1.\ud8000"}', "version") == ""
    # Malformed JSON fails closed.
    assert crv._field('{"version": "9.9"', "version") == ""

    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(True)
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(False)
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int("5")
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(-1, minimum=0)
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(11, minimum=0, maximum=10)
    assert crv._strict_int(5, minimum=0, maximum=10) == 5

    with patch.object(crv.json, "loads", side_effect=RecursionError("boom")):
        assert crv._field(valid, "version") == ""


def test_url_home_and_truncation_validation():
    assert crv._validate_https_url(crv.URL) == crv.URL
    assert crv._validate_https_url("https://example.com/version.json") == "https://example.com/version.json"
    assert crv._validate_https_url("https://example.com:443/version.json") is not None

    bad_urls = [
        "",
        "http://example.com/version.json",
        "file:///etc/hosts",
        _j("https://", "u", ":", "p", "@example.com/version.json"),
        "https://example.com:8443/version.json",
        "https://example.com/version.json#frag",
        "https://localhost/version.json",
        "https://sub.localhost/version.json",
        "https://box.local/version.json",
        "https://meta.internal/version.json",
        "https://127.0.0.1/version.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/version.json",
        "https://192.168.1.1/version.json",
        "https://[::1]/version.json",
        "https://[::ffff:127.0.0.1]/version.json",
        "https://intranet/version.json",
        "https://example.com/a b",
        "https://example.com/\x00",
        "https://example.com/\ud800",
        "https://example.com/\u202e",
        "https://example.com/" + ("a" * crv.MAX_URL_LEN),
    ]
    for url in bad_urls:
        assert crv._validate_https_url(url) is None, url

    assert crv._validate_home("/valid/path") == "/valid/path"
    for bad_home in (
        "",
        "relative/path",
        "/a/../b",
        "/" + ("a" * crv.MAX_HOME_LEN),
        "/" + ("\u00e9" * (crv.MAX_HOME_LEN // 2 + 1)),
        "/bad\x00home",
        "/bad\nhome",
        "/bad\u202ehome",
        "/bad\ud800home",
    ):
        assert crv._validate_home(bad_home) is None, repr(bad_home)

    # Non-splitting UTF-8 truncation and surrogate removal.
    sample = "ab\u00e9\U0001f600cd"
    trunc = crv._truncate_utf8(sample, 5)
    assert trunc.encode("utf-8") == b"ab\xc3\xa9"
    assert crv._truncate_utf8("x\ud800y", 10) == "xy"


def test_subprocess_bounded_timeout_overflow_killpg_and_permission_error() -> None:
    rc, out, err = crv._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.write('err')"],
        timeout=5.0,
        max_stdout=64,
        max_stderr=64,
    )
    assert rc == 0
    assert out == "ok\ufffd"
    assert err == "err"

    # Timeout triggers killpg and raises TimeoutExpired.
    seen_sigs: list[int] = []
    real_killpg = os.killpg

    def spy_killpg(pgid: int, sig: int) -> None:
        seen_sigs.append(sig)
        real_killpg(pgid, sig)

    with patch.object(crv.os, "killpg", side_effect=spy_killpg):
        with pytest.raises(subprocess.TimeoutExpired):
            crv._run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)
    assert signal.SIGTERM in seen_sigs

    # Stdout overflow triggers killpg and raises _OutputLimitExceeded.
    with pytest.raises(crv._OutputLimitExceeded):
        crv._run_bounded(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 4096)"], timeout=5.0, max_stdout=100
        )

    # PermissionError on killpg falls back to proc.kill() and finishes cleanly.
    with patch.object(crv.os, "killpg", side_effect=PermissionError("denied")):
        with pytest.raises(subprocess.TimeoutExpired):
            crv._run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)

    # Stderr carries untrusted token -> sanitized in returned stderr.
    tok = _synth_gh_tok()
    rc2, _out2, err2 = crv._run_bounded(
        [sys.executable, "-c", f"import sys; sys.stderr.write({tok!r})"],
        timeout=5.0,
        max_stdout=64,
        max_stderr=256,
    )
    assert rc2 == 0
    assert tok not in err2
    assert "[REDACTED]" in err2


def test_main_cli_semantics_and_keyboard_interrupt(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    log = tmp_path / "calls.log"
    bin_dir = _make_fake_bin(
        tmp_path,
        "curl",
        f'echo "curl $*" >> {str(log)!r}\nprintf \'%s\' \'{{"version": "9.9", "changelog": "test build"}}\'\n',
    )
    _make_fake_bin(
        tmp_path,
        "termux-notification",
        f'echo "notify $*" >> {str(log)!r}\nexit 0\n',
    )
    env = {
        "HOME": str(home),
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "LC_ALL": "C",
    }
    res1 = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res1.returncode == 0
    assert res1.stdout == ""
    assert res1.stderr == ""
    stamp = home / ".stayturgid" / "state" / "repo_version"
    assert stamp.read_text(encoding="utf-8") == "9.9\n"
    assert stat.S_IMODE(stamp.stat().st_mode) == 0o600
    calls1 = log.read_text(encoding="utf-8")
    assert "stayturgid 9.9 on GitHub" in calls1
    assert "--proto =https" in calls1
    assert "--proto-redir =https" in calls1
    assert "--max-redirs 5" in calls1

    # Same version does not re-notify.
    log.write_text("", encoding="utf-8")
    res2 = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res2.returncode == 0
    assert "notify " not in log.read_text(encoding="utf-8")

    # Network failure exits 0 quietly.
    fail_bin = _make_fake_bin(tmp_path / "fail", "curl", "echo 'err' >&2\nexit 22\n")
    env_fail = {"HOME": str(home), "PATH": f"{fail_bin}:{os.environ.get('PATH', '')}", "LC_ALL": "C"}
    res3 = subprocess.run([sys.executable, str(SCRIPT)], env=env_fail, capture_output=True, text=True, check=False)
    assert res3.returncode == 0
    assert res3.stdout == ""
    assert res3.stderr == ""

    # Malicious version with ANSI/control is rejected (no stamp written).
    home_bad = tmp_path / "home_bad"
    home_bad.mkdir()
    bad_bin = _make_fake_bin(
        tmp_path / "badv",
        "curl",
        'printf \'%s\' \'{"version": "1.0\\u001b[31m", "changelog": "x"}\'\n',
    )
    env_bad = {"HOME": str(home_bad), "PATH": f"{bad_bin}:{os.environ.get('PATH', '')}", "LC_ALL": "C"}
    res4 = subprocess.run([sys.executable, str(SCRIPT)], env=env_bad, capture_output=True, text=True, check=False)
    assert res4.returncode == 0
    assert not (home_bad / ".stayturgid" / "state" / "repo_version").exists()

    # Invalid HOME exits 0 without touching cwd.
    cwd = tmp_path / "empty_cwd"
    cwd.mkdir()
    env_nohome = {"HOME": "relative/bad", "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}", "LC_ALL": "C"}
    res5 = subprocess.run(
        [sys.executable, str(SCRIPT)],
        env=env_nohome,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res5.returncode == 0
    assert list(cwd.iterdir()) == []

    # KeyboardInterrupt maps to exit code 130.
    with patch.dict(os.environ, {"HOME": str(home), "PATH": os.environ.get("PATH", "")}):
        with patch.object(crv, "_fetch_version_json", side_effect=KeyboardInterrupt):
            assert crv.main() == 130


def test_clean_changelog_and_notification_fallback_orphans() -> None:
    tok = _synth_gh_tok()
    cleaned = crv._clean_changelog(f"fix \x1b[31m{tok}\x1b[0m\u202e note")
    assert tok not in cleaned
    assert "\x1b" not in cleaned
    assert "\u202e" not in cleaned
    assert "[REDACTED]" in cleaned

    # Fallback Popen must use start_new_session=True and DEVNULL without wait/kill.
    captured: dict[str, object] = {}

    def fake_popen(cmd: list[str], **kwargs: object) -> object:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return object()

    def boom(_cmd: list[str]) -> None:
        raise RuntimeError("no lib")

    with patch.object(crv.subprocess, "Popen", side_effect=fake_popen):
        crv._send_notification("2.8", "notes", notify_fn=boom)
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["stdout"] == subprocess.DEVNULL
    assert kwargs["stderr"] == subprocess.DEVNULL


def _sanitizer_cases() -> list[tuple[str, str, list[str]]]:
    """Return (name, input_text, forbidden_substrings) using dynamic assembly only."""
    gh = _synth_gh_tok()
    ghf = _synth_gh_fine()
    aws = _synth_aws_id()
    slk = _synth_slack_tok()
    der = _synth_der_b64()
    disc_bot = _synth_discord_bot()
    jwt = _synth_jwt()
    pw = _j("Sup", "3rSec", "ret99!")
    tok = _j("Tok", "Val", "98765xyz")
    u = _j("al", "ice")
    hdr_xauth = _j("X-Auth-", "Token")
    hdr_auth = _j("Auth", "orization")
    hdr_ovh_app = _j("X-Ovh-", "Application")
    hdr_ovh_con = _j("X-Ovh-", "Consumer")
    hdr_ovh_sig = _j("X-Ovh-", "Signature")
    ppk_hdr = _j("PuTTY-User-Key-", "File-3: ssh-ed25519")
    ppk_mac = _j("Private-", "MAC: deadbeef01234567")
    ppk_body = _j("AAAAC3NzaC1lZDI1NTE5", "SECRETBODY")
    pem_b = _j("-----", "BEGIN OPENSSH ", "PRIVATE KEY", "-----")
    pem_e = _j("-----", "END OPENSSH ", "PRIVATE KEY", "-----")
    pem_body = _j("b3BlbnNzaC1rZXk", "SECRETKEYMAT")
    slack_short = _j("https://", "hooks.slack.com/", "services/", "T12/B34/aBcD1234")
    slack_gov = _j("https://", "hooks.slack-gov.com/", "services/", "T12345/B67890/GovSecret99")
    disc_wh = _j("https://", "canary.discord.com/", "api/v10/", "webhooks/", "1234567890/", "DiscWhSec_99")
    k_dbpw = _j("data", "base_", "pass", "word")
    k_pw = _j("pass", "word")
    k_tok = _j("api_", "to", "ken")
    k_env = _j("MY_APP_", "TO", "KEN")
    s_br = _j("Bea", "rer")
    s_bs = _j("Ba", "sic")

    return [
        (
            "ansi_osc_csi_bidi_ctrl_surr",
            f"\x1b]0;title\x07\x1b[31m{gh[:5]}\x1b[0m{gh[5:]}\u202e\x00\ud800",
            [gh, "\x1b", "\u202e", "\x00", "\ud800"],
        ),
        (
            "ppk_cr",
            _j(ppk_hdr, "\rEncryption: none\r", "Private-Lines: 1\r", ppk_body, "\r", ppk_mac),
            [ppk_body, "deadbeef01234567", "\r"],
        ),
        ("ppk_crlf", _j(ppk_hdr, "\r\n", ppk_body, "\r\n", ppk_mac, "\r\nafter"), [ppk_body, "deadbeef01234567"]),
        ("ppk_lit_r", _j(ppk_hdr, r"\r\n", ppk_body, r"\r\n", ppk_mac, r"\r\nok"), [ppk_body, "deadbeef01234567"]),
        ("ppk_unclosed", _j(ppk_hdr, "\r", ppk_body), [ppk_body]),
        ("pem_block", _j(pem_b, "\n", pem_body, "\n", pem_e, " done"), [pem_body, pem_b]),
        ("pem_unclosed", _j(pem_b, "\n", pem_body), [pem_body]),
        ("der_b64_pkcs8_80_eq", _j("key=", der), [der]),
        ("der_b64_pkcs8_80_bare", der, [der]),
        ("slack_wh_short", slack_short, ["aBcD1234", "T12"]),
        ("slack_gov", slack_gov, ["GovSecret99", "T12345"]),
        ("slack_tok", f"x={slk}", [slk]),
        ("discord_wh", disc_wh, ["DiscWhSec_99", "1234567890"]),
        ("discord_bot", f"bot {disc_bot}", [disc_bot]),
        ("gh_pat", gh, [gh]),
        ("gh_fine", ghf, [ghf]),
        ("aws_akia", f"id={aws}", [aws]),
        ("jwt", f"j={jwt}", [jwt]),
        ("env_tok", _j(k_env, "=", tok), [tok]),
        ("env_export_tok", _j("export ", k_env, '="', tok, '"'), [tok]),
        ("yaml_pw", _j(k_dbpw, ": ", pw), [pw]),
        ("json_tok", _j('{"', k_tok, '": "', tok, '"}'), [tok]),
        ("json_pw", _j('{"', k_pw, '": "', pw, '"}'), [pw]),
        ("json_esc_kv", _j(r"{\"", k_pw, r"\":\"", pw, r"\"}"), [pw]),
        ("json_esc_kv_2", _j(r'\\"', k_tok, r'\\":\\"', tok, r'\\"'), [tok]),
        ("cli_u", _j("cu", "rl ", "-", "u ", u, ":", pw, " https://example.com"), [pw]),
        ("cli_u_attached", _j("cu", "rl ", "-", "u", u, ":", pw, " https://example.com"), [pw]),
        ("cli_u_spaced", _j("cu", "rl ", "-", "u   ", u, ":", pw, " https://example.com"), [pw]),
        ("cli_u_quoted", _j("cu", "rl ", "-", 'u "', u, ":", pw, '" https://example.com'), [pw]),
        ("cli_u_single_quoted", _j("cu", "rl ", "-", "u '", u, ":", pw, "' https://example.com"), [pw]),
        ("cli_hdr_quoted", _j("cu", "rl ", "-", 'H "', hdr_auth, ": ", s_br, " ", tok, '"'), [tok]),
        ("cli_hdr_unquoted", _j("cu", "rl ", "-", "H ", hdr_xauth, ":", tok, " ok"), [tok]),
        ("crlf_hdr_real", _j("GET /\r\n", hdr_auth, ": ", s_br, " ", tok, "\r\nHost: x"), [tok]),
        ("crlf_hdr_lit", _j("GET /\\r\\n", hdr_auth, ": ", s_bs, " ", tok, "\\r\\nHost: x"), [tok]),
        ("crlf_hdr_pct", _j("x%0d%0a", hdr_xauth, ": ", tok, "%0d%0ay"), [tok]),
        ("inline_auth_hdr", _j("err ", hdr_auth, ": ", s_br, " ", tok, " next"), [tok]),
        ("prose_bearer", _j("got ", s_br, " ", tok, " err"), [tok]),
        ("prose_basic", _j("got ", s_bs, " ", _j("dXNlc", "jpwYX", "NzMTIz")), [_j("dXNlc", "jpwYX", "NzMTIz")]),
        ("prose_tok_copula", _j("the ", "to", "ken is ", tok, " now"), [tok]),
        ("prose_tok_using", _j("using ", "to", "ken ", tok), [tok]),
        ("ovh_app_colon", _j(hdr_ovh_app, ": ", tok), [tok]),
        ("ovh_con_nocolon", _j(hdr_ovh_con, " ", tok), [tok]),
        ("ovh_sig_nocolon", _j(hdr_ovh_sig, " ", "$1$", tok), [tok]),
        ("hdr_x_auth_token_nocolon", _j(hdr_xauth, " ", tok), [tok]),
        ("trail_q_dot_space", _j("https", "://example.com/?", k_tok, "=", tok, "?. next"), [tok]),
        ("dbl_slash_eq_red_sp", _j("https", "://=", tok, " next"), [tok]),
        ("dbl_slash_eq_already_red", _j("https", "://=[REDACTED] next"), []),
        ("red_at_bare_tok", _j("https", "://[REDACTED]@", tok), [tok]),
        ("https_sp_at_lead", _j("https", ":// ", u, ":", pw, "@example.com/p"), [pw]),
        ("https_sp_at_trail", _j("https", "://", u, ":", pw, " @example.com/p"), [pw]),
        ("enc1_userinfo_pw", _j("https", "%3a%2f%2f", u, "%3a", pw, "%40example.com%2fp"), [pw]),
        ("enc2_userinfo_pw", _j("https", "%253a%252f%252f", u, "%253a", pw, "%2540example.com%252fp"), [pw]),
        ("enc2_userinfo_pw_upper", _j("HTTPS", "%253A%252F%252F", u, "%253A", pw, "%2540EXAMPLE.COM%252FP"), [pw]),
        ("double_at_userinfo", _j("https", "://", u, ":", "p@ss", "@example.com/p"), [_j("p", "@", "ss")]),
        ("slash_only_pw_bare", _j("redis", "://", ":", pw, "/0"), [pw]),
        ("slash_only_3_pw", _j("https", "://", "/:", pw), [pw]),
        ("slash_only_at_pw", _j("https", "://", "///", pw, "@example.com"), [pw]),
        ("at_slash_bare_1", _j("u", "@", "/", tok), [tok]),
        ("at_slash_bare_3", _j("u", "@", "///", tok), [tok]),
        ("dbl_bracket_digest", _j("[[", gh, "]]@sha256:abcdef"), [gh, "[["]),
        ("dbl_bracket_bare_at", _j("[[", gh, "]]@", tok), [gh, tok, "[["]),
        ("dbl_bracket_double_at", _j("[[[REDACTED]]]", "@", "foo", "@example.com"), ["foo", "[["]),
        ("dbl_bracket_redacted", "[[[REDACTED]]]", ["[["]),
        ("age_secret_41", _j("AGE-SECRET-", "KEY-1", "A" * 41), [_j("AGE-SECRET-", "KEY-1", "A" * 41)]),
        ("age_secret_59", _j("AGE-SECRET-", "KEY-1", "B" * 59), [_j("AGE-SECRET-", "KEY-1", "B" * 59)]),
        (
            "digest_hdr",
            _j(hdr_auth, ": ", "Di", "gest ", 'username="', u, '", realm="a", response="', tok, '", opaque="', pw, '"'),
            [tok, pw],
        ),
        (
            "digest_hdr_inline",
            _j("err ", hdr_auth, ": ", "Di", "gest ", 'username="', u, '", response="', tok, '"'),
            [tok],
        ),
        (
            "digest_standalone",
            _j("Di", "gest ", 'username="', u, '", realm="a", nonce="', pw, '", response="', tok, '"'),
            [tok, pw],
        ),
        (
            "digest_standalone_unq",
            _j("Di", "gest ", "username=", u, ", response=", tok, ", cnonce=", pw),
            [tok, pw],
        ),
        (
            "digest_brackets",
            _j("[[", "Di", "gest ", 'username="', u, '", response="', tok, '"]]'),
            [tok],
        ),
        ("dbl_bracket_digest_tok", _j("[[", tok, "]]@sha256:abcdef"), [tok, "[["]),
        ("dbl_bracket_digest_upw", _j("[[", u, ":", pw, "]]@sha256:abcdef"), [pw, "[["]),
        ("discord_rel", _j("/api/v9/", "web", "hooks/", "123456789012345678/", tok), [tok, "123456789012345678"]),
        ("discord_rel_short", _j("/api/", "web", "hooks/", "1234567890/", tok), [tok, "1234567890"]),
        (
            "ppk_partial_hdrless",
            _j("Private-", "Lines: 1\\r", ppk_body, "\\r", ppk_mac),
            [ppk_body, "deadbeef01234567"],
        ),
        (
            "ppk_v2_n_bad_tail_hdrless",
            _j("Private-", "Lines: 1\\n", ppk_body, "\\nPrivate-", "Hash: deadbeef01234567"),
            [ppk_body, "deadbeef01234567"],
        ),
        ("ppk_v3_r_only_hdrless", _j("Private-", "Lines: 1\\r", ppk_body), [ppk_body]),
        ("ppk_pub_hdrless", _j("Public-", "Lines: 1\\r", ppk_body, "\\r", ppk_mac), [ppk_body, "deadbeef01234567"]),
        ("ppk_v3_r_only_mac_real", _j(ppk_body, "\r", ppk_mac), [ppk_body, "deadbeef01234567"]),
        ("ppk_v3_r_only_mac_esc", _j(ppk_body, "\\r", ppk_mac), [ppk_body, "deadbeef01234567"]),
        ("red_smug_tok_sp", _j("https", "://[REDACTED] ", tok), [tok]),
        ("red_smug_tok_sp_pct20", _j("https", "://[REDACTED]%20", tok), [tok]),
        ("red_smug_tok_sp_uri", _j("https", "://[REDACTED] ", tok, "@example.com/p"), [tok]),
        ("red_smug_tok_sp_uri_sp", _j("https", "://[REDACTED] ", tok, " @example.com/p"), [tok]),
        ("red_smug_tok_sp_uri_dbl", _j("https", "://[REDACTED] [REDACTED] ", tok, "@example.com/p"), [tok]),
        ("red_smug_pct_slash", _j("https", "://[REDACTED]%2f", tok, "%40example.com/p"), [tok, "[RE[REDACTED]"]),
        ("dbl_slash_eq_red_sp", _j("https", "://=[REDACTED] ", tok), [tok]),
        ("dbl_slash_eq_red_sp_at", _j("https", "://=[REDACTED] ", tok, "@example.com/p"), [tok]),
        ("eq_dbl_slash_red_red_sp", _j("url=//=[REDACTED] [REDACTED] ", tok), [tok]),
        ("slash_only_pw_bare_colon1", _j("https", ":///:12345"), ["12345"]),
        ("slash_only_pw_bare_colon2", _j("https", "://:12345"), ["12345"]),
        ("slash_only_pw_bare_3slash", _j("https", ":///", tok), [tok]),
        ("slash_only_pw_bare_3slash_port", _j("https", "://///", tok, ":1234"), [tok, "1234"]),
        ("slash_only_pw_bare_spaced", _j("https", ":///: ", tok), [tok]),
        ("slash_only_pw_bare_schemeless", _j("///:", tok), [tok]),
        ("slash_red_colon_s", _j("https", "://[REDACTED]/:", tok), [tok]),
        ("slash_only_ipv6_nonport", _j("https", "://[::1]:", tok), [tok]),
        ("at_slash_bare_raw_pct", _j(u, "@%2f", tok), [tok]),
        ("at_slash_bare_raw_2pct", _j(u, "@%252f", tok), [tok]),
        ("at_slash_bare_raw_enc_at", _j(u, "%40/", tok), [tok]),
        ("at_slash_bare_raw_sp", _j(u, "@ /", tok), [tok]),
        ("at_slash_bare_raw_bs", _j(u, "@\\", tok), [tok]),
        ("cli_u_spaced_colon_l", _j("cu", "rl ", "-", "u ", u, " :", pw), [pw]),
        ("cli_u_spaced_colon_r", _j("cu", "rl ", "-", "u ", u, ": ", pw), [pw]),
        ("cli_u_spaced_colon_both", _j("cu", "rl ", "-", "u ", u, " : ", pw), [pw]),
        ("cli_u_spaced_empty_u", _j("cu", "rl ", "-", "u : ", pw), [pw]),
        ("cli_u_spaced_red_colon", _j("cu", "rl ", "-", "u [REDACTED] : ", pw), [pw]),
        ("https_sp_at_mid", _j("https", "://", u, ": ", pw, "@example.com/p"), [pw]),
        ("https_sp_at_both", _j("https", ":// ", u, " : ", pw, " @example.com/p"), [pw]),
        ("crlf_hdr_start_real", _j(hdr_auth, ": ", s_br, " ", tok, "\r\nX-Next: ok"), [tok]),
        ("crlf_hdr_start_lit", _j(hdr_auth, ": ", s_br, " ", tok, "\\r\\nX-Next: ok"), [tok]),
        ("crlf_hdr_start_pct", _j(hdr_auth, ": ", s_br, " ", tok, "%0d%0aX-Next: ok"), [tok]),
        (
            "crlf_hdr_start_secret_next",
            _j(hdr_auth, ": ", s_br, " ", tok, "\r\n", hdr_xauth, ": ", pw),
            [tok, pw],
        ),
        ("trail_brack", _j("[cu", "rl ", "-", "u ", u, ":", pw, "]"), [pw]),
    ]


def test_sanitizer_redacts_all_classes_and_is_idempotent() -> None:
    cases = _sanitizer_cases()
    idem_mismatches: list[str] = []
    for name, raw, forbidden in cases:
        once = crv.sanitize_diagnostic(raw)
        twice = crv.sanitize_diagnostic(once)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        if once != twice:
            idem_mismatches.append(f"{name}: once={once!r} != twice={twice!r}")
    assert idem_mismatches == []

    # Preserves benign version.json and normal prose.
    benign = (
        '{"version": "2.7", "changelog": "On-device post-UI (Termux localhost:5555) '
        'for stock-android-device; screen-control fail-closed."}'
    )
    assert crv.sanitize_diagnostic(benign) == benign
    prose = "token expired while checking Basic auth setup"
    assert crv.sanitize_diagnostic(prose) == prose
    assert crv.sanitize_diagnostic("the token length is 42 items") == "the token length is 42 items"
    assert crv.sanitize_diagnostic("SHA-256 digest mismatch on archive") == "SHA-256 digest mismatch on archive"
    assert crv.sanitize_diagnostic("git push -u origin main") == "git push -u origin main"
    assert crv.sanitize_diagnostic("git -C /repo push -u upstream main") == "git -C /repo push -u upstream main"
    mixed_cmd = _j("git push -u origin main; cu", "rl ", "-", "u ", "al", "ice", ":", "Sec", "99tok")
    assert crv.sanitize_diagnostic(mixed_cmd) == _j("git push -u origin main; cu", "rl ", "-", "u [REDACTED]")
    # Safe hostnames, ports, brackets, and non-secret headers stay intact.
    assert crv.sanitize_diagnostic("https://[REDACTED]@example.com/api") == "https://[REDACTED]@example.com/api"
    assert crv.sanitize_diagnostic("https://[REDACTED]@localhost:8080/api") == "https://[REDACTED]@localhost:8080/api"
    assert crv.sanitize_diagnostic("https://example.com:8443/api") == "https://example.com:8443/api"
    assert crv.sanitize_diagnostic("https://[::1]:8080/api") == "https://[::1]:8080/api"
    assert crv.sanitize_diagnostic("https://example.com contact mail@example.com") == (
        "https://example.com contact mail@example.com"
    )
    assert crv.sanitize_diagnostic("https://example.com: see docs") == "https://example.com: see docs"
    assert crv.sanitize_diagnostic("ubuntu@sha256:abcdef0123456789") == "ubuntu@sha256:abcdef0123456789"
    hdr_line = _j("Auth", "orization: [REDACTED] X-Next: ok")
    assert crv.sanitize_diagnostic(hdr_line) == hdr_line
    assert crv.sanitize_diagnostic(_j("[cu", "rl ", "-", "u [REDACTED]]")) == _j("[cu", "rl ", "-", "u [REDACTED]]")
    assert crv.sanitize_diagnostic("[[REDACTED]]") == "[REDACTED]"


def test_sanitizer_50k_timings_under_budget() -> None:
    n = 50_000
    vectors = {
        "brackets": "[" * n,
        "brackets_red": "[" * (n // 2 - 4) + "REDACTED" + "]" * (n // 2 - 4),
        "at": "@" * n,
        "pct40": "%40" * (n // 3),
        "pct2540": "%2540" * (n // 5),
        "pct_mixed_50k": "https://" + ("%252f%2540" * 5000) + "example.com",
        "https_rep": "https://" * (n // 8),
        "https_ats_sp_50k": "https://" + ("a@ " * (n // 3)),
        "https_bare_at_50k": "https://" + ("@" * n),
        "https_long_no_at": "https://a:" + ("a" * n),
        "mii_rep": "MII" * (n // 3),
        "a_under": "a_" * (n // 2),
        "backslashes": "\\" * n,
        "json_esc_open": r"{\"a\":\"" * (n // 8),
        "ansi_csi": "\x1b[" * (n // 2),
        "ansi_osc": "\x1b]" * (n // 2),
        "ppk_rep": _j("PuTTY-User-Key-", "File-2:") * (n // 22),
        "ppk_hdrless_mac_rep": _j("Private-", "Lines: 1\\rPrivate-", "MAC: x\\r") * 1400,
        "pem_rep": _j("-----", "BEGIN OPENSSH ", "PRIVATE KEY", "-----") * (n // 34),
        "digest_unclosed": _j("Di", "gest ", 'username="', "a" * n),
        "digest_chain": _j("Di", "gest ", "username=a, " * 4000, "response=b"),
        "bearer_rep": _j("Bea", "rer ") * (n // 7),
        "tok_rep": _j("to", "ken ") * (n // 6),
        "cli_u_rep": "-u " * (n // 3),
        "git_push_u_50k": "git push " + ("-u " * 16_000),
        "dbl_slash_eq": "//=" * (n // 3),
        "eq_red_rep": "//=" + ("[REDACTED] " * 4000) + "next",
        "dbl_slash_colon": "//:" * (n // 3),
        "at_slash": "@/" * (n // 2),
        "at_pct_slash": "@%2f" * (n // 4),
        "x_auth_rep": _j("X-Auth-", "Token ") * (n // 13),
        "slack_rep": _j("hooks.slack.com/", "services/") * (n // 25),
        "discord_rep": _j("discord.com/", "api/web", "hooks/") * (n // 25),
        "webhooks_rep": _j("/api/v9/web", "hooks/") * 2900,
        "userinfo_rep": _j("a", ":", "b", "@") * (n // 4),
        "https_userinfo_rep": _j("https://", "a", ":", "b", "@") * (n // 12),
        "kv_rep": "k=v " * (n // 4),
    }
    slow: list[str] = []
    for name, payload in vectors.items():
        samples: list[float] = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = crv.sanitize_diagnostic(payload)
            samples.append(time.perf_counter() - t0)
        dt = statistics.median(samples)
        assert isinstance(out, str)
        if dt >= 0.05:
            slow.append(f"{name}={dt:.4f}s")
    assert slow == [], f"Slow 50k timings: {', '.join(slow)}"
