"""Unit tests for native-agent start script."""

from __future__ import annotations

import importlib.util
import statistics
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "control" / "tools" / "native-agent" / "start_agent.py"
SPEC = importlib.util.spec_from_file_location("start_agent", MODULE_PATH)
assert SPEC and SPEC.loader
start_agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(start_agent)


def test_start_agent_uses_headless_receiver_without_stopping_app(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_adb(serial, *args):
        cmd = ["adb", "-s", serial, *args]
        calls.append(cmd)
        if "pm path" in " ".join(args):
            return SimpleNamespace(returncode=0, stdout="package:org.stayturgid.agent.debug\n", stderr="")
        if "pidof org.stayturgid.agent.debug" in " ".join(args):
            return SimpleNamespace(returncode=0, stdout="101\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")

    monkeypatch.setattr(start_agent.adb, "resolve_target", lambda t: t)
    monkeypatch.setattr(start_agent.adb, "adb", fake_adb)
    monkeypatch.setattr(start_agent.time, "sleep", lambda _s: None)

    exit_code = start_agent.main(["s24"])
    assert exit_code == 0
    shell_commands = [call[-1] for call in calls if len(call) >= 5 and call[-2] == "shell"]
    assert (
        "am broadcast --include-stopped-packages "
        "-a org.stayturgid.agent.action.PEER_START_NOW "
        "-n org.stayturgid.agent.debug/org.stayturgid.agent.PeerStartReceiver"
    ) in shell_commands
    assert not any("am start" in command or "force-stop" in command or "kill " in command for command in shell_commands)


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")
_TOK = _join("S3c", "r3t", "Tok", "9876543210")
_PW = _join("P@", "ssW", "0rd!", "99")
_USER = _join("op", "user")
_SYNTH = _join("SyN", "tH9", "kQ2", "xL7")
_GH = _join("gh", "p_", "A1b2", "C3d4", "E5f6", "G7h8", "I9j0", "K1l2")
_HDR_AUTH = _join("Auth", "orization")
_HDR_XAUTH = _join("X-Auth-", "Tok", "en")
_BEARER = _join("Bea", "rer")
_PW_WORD = _join("pa", "ssword")
_TOK_WORD = _join("tok", "en")


def _idem(raw: str) -> str:
    once = start_agent.sanitize_diagnostic(raw)
    twice = start_agent.sanitize_diagnostic(once)
    assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
    return once


def test_sys_path_insertion_is_idempotent() -> None:
    lib_dir = str(ROOT / "control" / "lib")
    before = sys.path.count(lib_dir)
    assert before >= 1
    spec = importlib.util.spec_from_file_location("start_agent_reload", MODULE_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert sys.path.count(lib_dir) == before


@pytest.mark.parametrize(
    "bad_argv",
    [
        [],
        ["s24", "127.0.0.1:5555", "extra"],
        "s24",
        b"s24",
        bytearray(b"s24"),
        memoryview(b"s24"),
        {"target": "s24"},
        {"s24"},
        123,
        range(10**9),
    ],
)
def test_main_rejects_invalid_argv(bad_argv: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert start_agent.main(bad_argv) == 2
    err = capsys.readouterr().err
    assert "usage: start_agent.py" in err

    class _BadSeq(Sequence[str]):
        def __getitem__(self, index: Any) -> Any:
            raise IndexError("boom")

        def __len__(self) -> int:
            return 1

    assert start_agent.main(_BadSeq()) == 2
    assert "usage: start_agent.py" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_ident",
    [
        None,
        123,
        True,
        b"s24",
        "",
        "   ",
        "s24 id",
        "s24\x00",
        "s24\nid",
        "s24\x1b[31m",
        "s24\u200b",
        "s24\u202e",
        "s24\ud800",
        "-s24",
        "s24;id",
        "s24..a",
        "a" * 257,
    ],
)
def test_main_rejects_invalid_target_and_serial(bad_ident: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert start_agent.main([bad_ident]) == 2
    err1 = capsys.readouterr().err
    assert "ERROR: invalid target:" in err1
    assert "\x1b" not in err1 and "\x00" not in err1 and "\u200b" not in err1 and "\u202e" not in err1

    assert start_agent.main(["s24", bad_ident]) == 2
    err2 = capsys.readouterr().err
    assert "ERROR: invalid serial:" in err2
    assert "\x1b" not in err2 and "\x00" not in err2 and "\u200b" not in err2 and "\u202e" not in err2


def test_main_sanitizes_secret_in_invalid_target(capsys: pytest.CaptureFixture[str]) -> None:
    bad = _join("bad;", _GH, "\x1b[31m\u200b")
    assert start_agent.main([bad]) == 2
    err = capsys.readouterr().err
    assert _GH not in err
    assert "\x1b" not in err
    assert "\u200b" not in err
    assert _RED in err


def test_main_explicit_serial_skips_resolve_target(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_resolve(_target: str) -> str:
        raise AssertionError("resolve_target should not be called when serial is explicit")

    def fake_adb(serial: str, *args: str) -> SimpleNamespace:
        assert serial == "192.168.1.10:5555"
        if "pm path" in " ".join(args):
            return SimpleNamespace(
                returncode=0, stdout="  package:/data/app/org.stayturgid.agent.debug/base.apk\n", stderr=""
            )
        return SimpleNamespace(returncode=0, stdout="123\n", stderr="")

    monkeypatch.setattr(start_agent.adb, "resolve_target", fail_resolve)
    monkeypatch.setattr(start_agent.adb, "adb", fake_adb)
    monkeypatch.setattr(start_agent.time, "sleep", lambda _s: None)
    assert start_agent.main(["s24", "192.168.1.10:5555"]) == 0


@pytest.mark.parametrize(
    "exc",
    [
        OSError(_join("boom ", _GH)),
        ValueError(_join("bad ", _GH)),
        RuntimeError(_join("err ", _GH)),
        KeyError(_GH),
        subprocess.TimeoutExpired(["adb"], 30, output=_join("out ", _GH).encode("utf-8")),
    ],
)
def test_main_guards_resolve_target_exceptions(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
) -> None:
    def boom(_target: str) -> str:
        raise exc

    monkeypatch.setattr(start_agent.adb, "resolve_target", boom)
    assert start_agent.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert "ERROR: failed to resolve target s24:" in err
    assert _GH not in err


@pytest.mark.parametrize(
    "bad_serial",
    [None, 42, "", "  ", "-bad", "a;id", "a\x00b", "a\nb", "a\u200b", "a\u202e", "a" * 257],
)
def test_main_rejects_malformed_resolved_serial(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_serial: Any,
) -> None:
    monkeypatch.setattr(start_agent.adb, "resolve_target", lambda _t: bad_serial)
    assert start_agent.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert "ERROR: invalid serial:" in err
    assert "\x00" not in err and "\u200b" not in err and "\u202e" not in err


def test_resolve_pkg_checks_package_prefix_and_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_adb(_serial: str, *args: str) -> SimpleNamespace:
        cmd = " ".join(args)
        if start_agent.PKG_DEBUG in cmd:
            return SimpleNamespace(returncode=0, stdout="OK\npackage:\n", stderr="")
        return SimpleNamespace(returncode=0, stdout=b"package:/data/app/org.stayturgid.agent/base.apk\n", stderr=b"")

    monkeypatch.setattr(start_agent.adb, "adb", fake_adb)
    assert start_agent._resolve_pkg("s24") == start_agent.PKG_RELEASE


def test_resolve_pkg_guards_adb_errors_and_malformed_results(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(start_agent.adb, "resolve_target", lambda t: t)

    for bad_result in (
        None,
        SimpleNamespace(returncode=True, stdout="package:org.stayturgid.agent.debug\n", stderr=""),
        SimpleNamespace(returncode="0", stdout="package:org.stayturgid.agent.debug\n", stderr=""),
        SimpleNamespace(returncode=0, stdout=123, stderr=""),
    ):
        monkeypatch.setattr(start_agent.adb, "adb", lambda _s, *_a, r=bad_result: r)
        assert start_agent.main(["s24"]) == 1
        assert "ERROR:" in capsys.readouterr().err

    def raise_timeout(_s: str, *_a: str) -> SimpleNamespace:
        raise subprocess.TimeoutExpired(["adb"], 30)

    monkeypatch.setattr(start_agent.adb, "adb", raise_timeout)
    assert start_agent._resolve_pkg("s24") is None
    assert "ERROR: failed to query packages on s24:" in capsys.readouterr().err
    assert start_agent.main(["s24"]) == 1
    assert "ERROR: failed to query packages on s24:" in capsys.readouterr().err


def test_broadcast_failure_sanitizes_and_bounds_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(start_agent.adb, "resolve_target", lambda t: t)

    def fake_adb(_serial: str, *args: str) -> SimpleNamespace:
        cmd = " ".join(args)
        if "pm path" in cmd:
            return SimpleNamespace(returncode=0, stdout="package:org.stayturgid.agent.debug\n", stderr="")
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr=_join("\x1b[31m", _HDR_AUTH, ": ", _BEARER, " ", _TOK, "\u200b\u202e ", "x" * 2000),
        )

    monkeypatch.setattr(start_agent.adb, "adb", fake_adb)
    assert start_agent.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert _TOK not in err
    assert "\x1b" not in err and "\u200b" not in err and "\u202e" not in err
    assert _RED in err
    assert len(err.rstrip("\n")) <= start_agent._MAX_ERR_DIAG_LEN

    def fake_adb_empty_fail(_serial: str, *args: str) -> SimpleNamespace:
        cmd = " ".join(args)
        if "pm path" in cmd:
            return SimpleNamespace(returncode=0, stdout="package:org.stayturgid.agent.debug\n", stderr="")
        return SimpleNamespace(returncode=1, stdout=None, stderr=123)

    monkeypatch.setattr(start_agent.adb, "adb", fake_adb_empty_fail)
    assert start_agent.main(["s24"]) == 1
    assert capsys.readouterr().err.strip() == "peer-start broadcast failed"

    def fake_adb_exc(_serial: str, *args: str) -> SimpleNamespace:
        cmd = " ".join(args)
        if "pm path" in cmd:
            return SimpleNamespace(returncode=0, stdout="package:org.stayturgid.agent.debug\n", stderr="")
        raise RuntimeError(_join("bcast fail ", _GH))

    monkeypatch.setattr(start_agent.adb, "adb", fake_adb_exc)
    assert start_agent.main(["s24"]) == 1
    err_exc = capsys.readouterr().err
    assert "ERROR: peer-start broadcast failed on s24:" in err_exc
    assert _GH not in err_exc


def test_pidof_and_tail_degrade_cleanly_after_broadcast(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(start_agent.adb, "resolve_target", lambda t: t)
    monkeypatch.setattr(start_agent.time, "sleep", lambda _s: None)

    def fake_adb(_serial: str, *args: str) -> Any:
        cmd = " ".join(args)
        if "pm path" in cmd:
            return SimpleNamespace(returncode=0, stdout="package:org.stayturgid.agent.debug\n", stderr="")
        if "am broadcast" in cmd:
            return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")
        if "userservice" in cmd:
            return None
        if "pidof" in cmd:
            raise OSError(_join("pidof boom ", _GH))
        raise subprocess.TimeoutExpired(["adb"], 10)

    monkeypatch.setattr(start_agent.adb, "adb", fake_adb)
    assert start_agent.main(["s24"]) == 0
    captured = capsys.readouterr()
    assert "host_pid=unknown userservice=unknown" in captured.out
    assert "WARN: pidof" in captured.err
    assert "WARN: failed to read agent log tail" in captured.err
    assert _GH not in captured.err


def test_tail_and_pidof_outputs_are_sanitized_and_bytes_safe(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(start_agent.adb, "resolve_target", lambda t: t)
    monkeypatch.setattr(start_agent.time, "sleep", lambda _s: None)

    def fake_adb(_serial: str, *args: str) -> SimpleNamespace:
        cmd = " ".join(args)
        if "pm path" in cmd:
            return SimpleNamespace(returncode=0, stdout="package:org.stayturgid.agent.debug\n", stderr="")
        if "am broadcast" in cmd:
            return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")
        if "userservice" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        if "pidof" in cmd:
            return SimpleNamespace(returncode=0, stdout=b"101\xff\x1b[31m\n", stderr=b"")
        tail_payload = _join("line1 ", _GH, "\n\x1b]0;evil\x07\u200b", "z" * 2500).encode("utf-8")
        return SimpleNamespace(returncode=0, stdout=tail_payload, stderr=b"")

    monkeypatch.setattr(start_agent.adb, "adb", fake_adb)
    assert start_agent.main(["s24"]) == 0
    out = capsys.readouterr().out
    assert "host_pid=101\ufffd userservice=none" in out
    assert _GH not in out
    assert "\x1b" not in out and "\u200b" not in out
    assert _RED in out
    last_line = out.rstrip("\n").splitlines()[-1]
    assert len(last_line) <= start_agent._MAX_LOG_TAIL_LEN


def test_sanitize_diagnostic_coercion_and_truncation() -> None:
    class _BadStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert start_agent.sanitize_diagnostic(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert start_agent.sanitize_diagnostic(bytearray(b"abc")) == "abc"
    assert start_agent.sanitize_diagnostic(memoryview(b"xyz")) == "xyz"
    assert start_agent.sanitize_diagnostic(_BadStr()) == "<_BadStr>"
    assert start_agent.sanitize_diagnostic("hello", max_len=0) == ""
    assert start_agent.sanitize_diagnostic("ab " + _RED + " cd", max_len=7) == "ab "
    with pytest.raises(ValueError, match="max_len"):
        start_agent.sanitize_diagnostic("x", max_len=True)
    with pytest.raises(ValueError, match="max_len"):
        start_agent.sanitize_diagnostic("x", max_len=-1)


def test_sanitize_diagnostic_ansi_25_and_controls() -> None:
    probes = [
        ("\x1b[31mhi\x1b[0m", ["\x1b", "[31m"]),
        ("\x1b[38;5;196mhi\x1b[0m", ["\x1b"]),
        ("\x1b[38;2;1;2;3mhi\x1b[0m", ["\x1b"]),
        ("\x1b[2J\x1b[Hhi", ["\x1b"]),
        ("\x1b[?25lhi", ["\x1b"]),
        ("\x1b[31", ["\x1b"]),
        ("\x9b31mhi", ["\x9b"]),
        ("\x1b]0;title\x07hi", ["\x1b", "\x07", "title"]),
        ("\x1b]0;title\x1b\\hi", ["\x1b", "title"]),
        ("\x1b]0;title\x9chi", ["\x1b", "\x9c", "title"]),
        ("\x1b]0;title", ["\x1b", "title"]),
        ("\x9d0;title\x07hi", ["\x9d", "\x07", "title"]),
        ("\x9d0;title\x9chi", ["\x9d", "\x9c", "title"]),
        ("\x1bP1;2dcs\x1b\\hi", ["\x1b", "dcs"]),
        ("\x90dcs\x9chi", ["\x90", "\x9c", "dcs"]),
        ("\x1bXsos\x1b\\hi", ["\x1b", "sos"]),
        ("\x1b^pm\x1b\\hi", ["\x1b", "pm"]),
        ("\x1b_apc\x1b\\hi", ["\x1b", "apc"]),
        ("\x1bM\x1bc\x1b=\x1b>\x1b7\x1b8hi", ["\x1b"]),
        ("\x1b(B\x1b)0\x1b#8hi", ["\x1b"]),
        (
            "a\x00b\x07c\x08d\x0be\x0cf\x1fg\x7fh\x85i\x9fj",
            ["\x00", "\x07", "\x08", "\x0b", "\x0c", "\x1f", "\x7f", "\x85", "\x9f"],
        ),
        (
            "a\u200bb\u200cc\u200dd\u2060e\u00adf\ufeffg\u034fh",
            ["\u200b", "\u200c", "\u200d", "\u2060", "\u00ad", "\ufeff", "\u034f"],
        ),
        (
            "a\u061cb\u200ec\u200fd\u202ae\u202ef\u2066g\u2069h",
            ["\u061c", "\u200e", "\u200f", "\u202a", "\u202e", "\u2066", "\u2069"],
        ),
        ("a\u2028b\u2029c", ["\u2028", "\u2029"]),
        ("a\ud800b\udfffc\ud83dd", ["\ud800", "\udfff", "\ud83d"]),
    ]
    assert len(probes) == 25
    for raw, forbidden in probes:
        out = _idem(raw)
        for bad in forbidden:
            assert bad not in out, f"leaked {bad!r} in {out!r}"

    split_tok = _join("\x1b]0;t\x07\x1b[31m\u200b", _GH[:4], "\x1b[0m\x00\ud800\u200b", _GH[4:])
    out_split = _idem(split_tok)
    assert _GH not in out_split and _RED in out_split
    assert _idem("a\u200bb") == "ab"


def test_sanitize_diagnostic_secrets_ppk_ovh_der_uri_and_tokens() -> None:
    ovh_ck = _join("OVH_", "CONSU", "MER_", "KEY")
    cons_camel = _join("consu", "mer", "Key")
    age_20 = _join("AGE-", "SEC", "RET-KEY-1", "A" * 20)
    ppk_hdr = _join("PuTTY-User-Key-", "File-2: ssh-rsa")
    ppk_body = _join("AAAAB3NzaC1yc2E", "AAAADAQABAAABAQ")
    ppk_pl = _join("Priv", "ate-Lines: 1")
    ppk_pl2 = _join("Priv", "ate-Lines: 2")
    ppk_mac = _join("Priv", "ate-MAC: deadbeef01234567")
    ppk_salt = _join("Arg", "on2-Salt: 0123456789abcdef")
    ppk_key = _join("Priv", "ate-Key: secretKeyBlob99")
    der80 = _join("MII", "A" * 77)
    der80_pad = _join("MII", "B" * 75, "==")
    ed_der = _join("MC4CA", "QAw", "C" * 44)
    ec_der = _join("MIGHAg", "EA", "E" * 44)

    cases: list[tuple[str, str, list[str]]] = [
        ("ovh_ck", _join(ovh_ck, "=", _SYNTH), [_SYNTH]),
        ("ovh_camel_json", _join('{"', cons_camel, '":"', _SYNTH, '"}'), [_SYNTH]),
        ("ovh_camel_yaml", _join(cons_camel, ": ", _SYNTH), [_SYNTH]),
        ("ovh_app_secret", _join("ovh_app_", "sec", "ret=", _SYNTH), [_SYNTH]),
        ("ovh_sig", _join("ovh_", "sig=", _SYNTH), [_SYNTH]),
        ("age_20", f"k={age_20}", [age_20]),
        ("slack_short", _join("ser", "vices/", "T12AB/", "B34CD/", "aBcD1234"), ["aBcD1234", "T12AB"]),
        (
            "slack_gov",
            _join("ht", "tps://", "hooks.", "slack-gov.com/", "ser", "vices/", "T12345/", "B67890/", "GovSecret99"),
            ["GovSecret99"],
        ),
        (
            "discord_short_id",
            _join("ht", "tps://", "discord.", "com/api/v10/web", "hooks/", "12345/", "DiscWhSec_99ab"),
            ["DiscWhSec_99ab", "12345"],
        ),
        (
            "discord_rel_short",
            _join("/api/v10/web", "hooks/", "12345/", "DiscRelSec_99ab"),
            ["DiscRelSec_99ab", "12345"],
        ),
        (
            "ppk_full_cr",
            _join(ppk_hdr, "\rEncryption: none\r", ppk_pl, "\r", ppk_body, "\r", ppk_mac),
            [ppk_body, "deadbeef01234567"],
        ),
        ("ppk_esc_r", _join(ppk_pl, r"\r", ppk_body, r"\r", ppk_mac), [ppk_body, "deadbeef01234567"]),
        ("ppk_esc_n", _join(ppk_pl, r"\n", ppk_body, r"\n", ppk_mac), [ppk_body, "deadbeef01234567"]),
        (
            "ppk_esc_rn",
            _join(ppk_pl2, r"\r\n", ppk_body, r"\r\n", ppk_salt, r"\r\n", ppk_key),
            [ppk_body, "0123456789abcdef", "secretKeyBlob99"],
        ),
        ("ppk_mac_only_r", _join(ppk_body, r"\r", ppk_mac), [ppk_body, "deadbeef01234567"]),
        ("ppk_mac_only_n", _join(ppk_body, r"\n", ppk_mac), [ppk_body, "deadbeef01234567"]),
        (
            "ppk_mac_only_rn",
            _join(ppk_salt, r"\r\n", ppk_body, r"\r\n", ppk_mac),
            ["0123456789abcdef", ppk_body, "deadbeef01234567"],
        ),
        ("der80", f"key={der80}", [der80]),
        ("der80_pad", f"key={der80_pad}", [der80_pad]),
        ("ed_der", f"key={ed_der}", [ed_der]),
        ("ec_der", f"key={ec_der}", [ec_der]),
        ("http_userinfo_pct", _join("ht", "tp://", _USER, ":", _PW, "%2Fx@example.com/p"), [_PW, _USER]),
        ("at_slash_bare_pct_uri", _join("ht", "tps://", _TOK, "%40example.invalid"), [_TOK]),
        ("at_slash_bare_pct_uri_dbl", _join("ht", "tps://", _TOK, "%2540example.invalid"), [_TOK]),
        ("enc1", _join("ht", "tps%3a%2f%2f", _USER, "%3a", _PW, "%40example.com%2fp"), [_PW, _USER]),
        ("enc2", _join("ht", "tps%253a%252f%252f", _USER, "%253a", _PW, "%2540example.com%252fp"), [_PW, _USER]),
        ("enc2_upper", _join("HT", "TPS%253A%252F%252F", _USER, "%253A", _PW, "%2540EXAMPLE.COM%252FP"), [_PW, _USER]),
        ("scheme_rel_pw", _join("//", _USER, ":", _PW, "/path"), [_PW]),
        ("empty_ui_at", _join("ht", "tps:// @", _SYNTH), [_SYNTH]),
        ("slash_only_enc1", _join("ht", "tps://", _SYNTH, "%3a/p"), [_SYNTH]),
        ("slash_only_enc2", _join("ht", "tps://", _USER, "%253a/", _SYNTH), [_SYNTH]),
        ("cli_u_empty_user", _join("cu", "rl ", "-", "u : ", _SYNTH), [_SYNTH]),
        ("digest", _join(_HDR_AUTH, ": Digest ", "user", 'name="u1", ', 'response="', _TOK, '"'), [_TOK, "u1"]),
        (
            "digest_standalone",
            _join("Digest ", "user", 'name="u1", ', 'realm="r1", ', 'nonce="n1", ', 'response="', _TOK, '"'),
            [_TOK, "u1", "n1"],
        ),
        ("smug_hdr", _join(_HDR_XAUTH, ": ", _RED, " ", _SYNTH), [_SYNTH]),
        ("smug_bearer", _join(_BEARER, " //", _RED, " ", _RED, " ", _SYNTH), [_SYNTH]),
        ("smug_tok_is", _join(_TOK_WORD, " is ", _RED, "/", _SYNTH), [_SYNTH]),
        ("smug_pct_slash", _join(_RED, "%2f", _TOK, "%40example.com/p"), [_TOK]),
        ("red_smug_slash", _join("ht", "tps://", _RED, "/", _SYNTH, "/", _RED, "@example.com/p"), [_SYNTH]),
        (
            "red_smug_slash_multi",
            _join("ht", "tps://", _RED, "/", _SYNTH, "/", _TOK, "/", _RED, "@example.com/p"),
            [_SYNTH, _TOK],
        ),
        (
            "red_smug_slash_unred_tail",
            _join("ht", "tps://", _RED, "/", _SYNTH, "/", _TOK, "@example.com/p"),
            [_SYNTH, _TOK],
        ),
        ("red_smug_slash_pct_at", _join("ht", "tps://", _RED, "/", _SYNTH, "/", _RED, "%40example.com/p"), [_SYNTH]),
        (
            "red_smug_slash_pct25_at",
            _join("ht", "tps://", _RED, "/", _SYNTH, "/", _RED, "%2540example.com/p"),
            [_SYNTH],
        ),
        (
            "red_smug_slash_pct_mixed",
            _join("ht", "tps://", _RED, "%2f", _SYNTH, "/", _RED, "@example.com/p"),
            [_SYNTH],
        ),
        ("red_smug_slash_bare_pct", _join(_RED, "%2f", _SYNTH, "%2f", _RED, "@example.com/p"), [_SYNTH]),
        ("red_smug_slash_ws", _join("ht", "tps://", _RED, " /", _SYNTH, "/ ", _RED, "@example.com/p"), [_SYNTH]),
        ("red_smug_slash_space_tail", _join("ht", "tps://", _RED, "/", _SYNTH, " ", _RED, "@example.com/p"), [_SYNTH]),
        ("red_smug_slash_eq", _join("//=", _RED, "/", _SYNTH, "/", _RED, "@example.com/p"), [_SYNTH]),
        ("red_smug_slash_host_secret", _join("ht", "tps://", _RED, "/", _SYNTH, "/", _RED, "@", _TOK), [_SYNTH, _TOK]),
        (
            "red_smug_slash_user_red",
            _join("ht", "tps://", _USER, ":", _RED, "/", _SYNTH, "/", _RED, "@example.com/p"),
            [_USER, _SYNTH],
        ),
        (
            "red_smug_slash_enc1",
            _join("ht", "tps%3a%2f%2f", _RED, "%2f", _SYNTH, "/", _RED, "@example.com/p"),
            [_SYNTH],
        ),
        (
            "red_smug_slash_chained_pct",
            _join(_RED, "@", _RED, "%2F", _RED, "@example.com/p"),
            ["%2F"],
        ),
        (
            "red_smug_slash_after_red_at",
            _join("ht", "tp://", _RED, "@", _SYNTH, "/", _TOK, "/", _RED, "@example.com/p"),
            [_SYNTH, _TOK],
        ),
        ("token_ttl_secret", _join(_TOK_WORD, "_ttl=", _SYNTH), [_SYNTH]),
        ("json_pw", _join('{"', _PW_WORD, '":"', _PW, '"}'), [_PW]),
        (
            "pem_block",
            _join(
                "-----BEGIN OPEN",
                "SSH ",
                "PRIV",
                "ATE KEY-----\nabcDEF123456\n-----END OPEN",
                "SSH ",
                "PRIV",
                "ATE KEY----- ok",
            ),
            ["abcDEF123456"],
        ),
    ]

    tail_an = _join("0123", "4567", "89Ab", "CdEf", "GhIj", "Kl")
    tail_hex = _join("0123", "4567", "89ab", "cdef")
    tail_alpha = _join("AbCd", "EfGh", "IjKl", "MnOp", "Qr")
    extra_tokens = [
        ("gapi", _join("AI", "za", tail_an)),
        ("sk_dash", _join("sk", "-", "ant-", tail_an)),
        ("sk_live", _join("sk_", "live_", tail_an)),
        ("rk_test", _join("rk_", "test_", tail_an)),
        ("whsec", _join("wh", "sec_", tail_an)),
        ("glpat", _join("gl", "pat-", tail_alpha)),
        ("gldt", _join("gl", "dt-", tail_alpha)),
        ("npm", _join("np", "m_", tail_an)),
        ("pypi", _join("py", "pi-", tail_an)),
        ("hf", _join("hf", "_", tail_an)),
        ("jwt", _join("ey", "Jabc", "defgh.ey", "Jijk", "lmnop.", "qrstuv")),
        ("sendgrid", _join("S", "G.", tail_hex, ".", tail_hex[::-1])),
        ("do_pat", _join("do", "p_v1_", "a" * 32)),
        ("databricks", _join("da", "pi", tail_hex * 2)),
        ("shopify", _join("shp", "at_", tail_hex, "012345")),
        ("supabase", _join("sb", "p_", tail_hex, "012345")),
        ("doppler", _join("dp.", "pt.", tail_an)),
        ("tailscale", _join("ts", "key-auth-", tail_an[:18])),
        ("vault", _join("hv", "s.", tail_an)),
        ("linear", _join("lin_", "api_", tail_an)),
        ("replicate", _join("r", "8_", tail_an)),
        ("postman", _join("PM", "AK-", "a" * 24, "-", "b" * 24)),
        ("atlassian", _join("AT", "ATT3x", tail_an)),
        ("twilio", _join("S", "K", tail_hex * 2)),
        ("mailgun", _join("ke", "y-", tail_hex * 2)),
        ("pulumi", _join("pu", "l-", "a" * 40)),
        ("pscale", _join("pscale_", "tkn_", tail_an)),
        ("rubygems", _join("ruby", "gems_", "a" * 32)),
        ("grafana", _join("gl", "sa_", tail_an)),
        ("cloudflare", _join("cf", "ut_", tail_an)),
        ("telegram", _join("123456789:", "AA", "B" * 33)),
        ("crates", _join("ci", "o", tail_an, "MnOp")),
        ("google_oauth", _join("ya", "29.", tail_an, "._-")),
        ("aws_asia", _join("AS", "IA", "0123", "4567", "89AB", "CDEF")),
        ("gh_fine", _join("github_", "pat_", "11ABC", "DEFG0", "123456", "7890_ab", "cdefgh", "ijklmnop")),
    ]
    assert len(extra_tokens) >= 30
    for ename, eval_s in extra_tokens:
        cases.append((f"tok_{ename}", f"err {eval_s} ok", [eval_s]))

    for name, raw, forbidden in cases:
        out = _idem(raw)
        for bad in forbidden:
            assert bad not in out, f"{name}: leaked {bad!r} in {out!r}"
        assert _RED in out, f"{name}: missing marker in {out!r}"


def test_sanitize_diagnostic_trail_cli_and_preservation() -> None:
    curl_u = _join("cu", "rl ", "-", "u ")
    trail_cases = [
        (_join("(", curl_u, _USER, ":", _PW, ")"), _join("(", curl_u, _RED, ")")),
        (_join(curl_u, _USER, ":", _PW, ","), _join(curl_u, _RED, ",")),
        (_join(curl_u, _USER, ":", _PW, ";"), _join(curl_u, _RED, ";")),
        (_join(curl_u, _USER, ":", _PW, "."), _join(curl_u, _RED, ".")),
        (_join('"', curl_u, _USER, ":", _PW, '"'), _join('"', curl_u, _RED, '"')),
        (_join("'", curl_u, _USER, ":", _PW, "'"), _join("'", curl_u, _RED, "'")),
        (_join("[", curl_u, _USER, ":", _PW, "]"), _join("[", curl_u, _RED, "]")),
    ]
    assert len(trail_cases) == 7
    for raw, expected in trail_cases:
        assert _idem(raw) == expected

    assert _idem(_join("cu", "rl ", "-", "u ", "u1:p1", ": next")) == _join("cu", "rl ", "-", "u ", _RED, ": next")
    assert _idem(_join("cu", "rl ", "-", "u ", "u1:p1", "|next")) == _join("cu", "rl ", "-", "u ", _RED, "|next")
    assert _idem(_join("failed with ", _BEARER, " ", _SYNTH, "?. next")) == _join(
        "failed with ", _BEARER, " ", _RED, "?. next"
    )

    preserved = [
        _join("bea", "rer of good news arrived"),
        _join("the ", "bea", "rer is valid"),
        _join("the ", _TOK_WORD, " is expired"),
        _join("the ", _TOK_WORD, " count is 42 items"),
        _join(_TOK_WORD, "_ttl=3600"),
        _join(_TOK_WORD, "_ttl=3600s"),
        _join('{"', _TOK_WORD, '_ttl": 3600}'),
        "git push -u origin main",
        "sudo -u root id",
        "//=[REDACTED] tailKeep",
        _join(_HDR_AUTH, ": [REDACTED] X-Next: ok"),
        _join("MII", "D" * 76),
        "alice@example.com",
        "git@github.com:org/repo",
        "@scope/pkg",
        _join("ht", "tps://example.com/users/", _RED, "/profile/@alice"),
        _join("path/", _RED, "/file.txt and alice@example.com"),
        _join("msg=", _RED, " user=alice@example.com"),
        _join("url=ht", "tps://", _RED, "/doc?email=alice@example.com"),
    ]
    for sample in preserved:
        assert _idem(sample) == sample


def _median_sanitize_time(payload: str, *, trials: int = 3) -> tuple[str, float]:
    out = ""
    samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        out = start_agent.sanitize_diagnostic(payload)
        samples.append(time.perf_counter() - t0)
    return out, statistics.median(samples)


def test_sanitizer_50k_linear_timings_and_scaling() -> None:
    n = 50_000
    vectors = {
        "brackets": "[" * n,
        "brackets_red": "[" * 24_996 + "REDACTED" + "]" * 24_996,
        "redacted_rep": _RED * 5_000,
        "pct_mixed_50k": _join("ht", "tps://") + "%252f%2540" * 5_000 + "example.com",
        "enc2_https_rep_2630": _join("ht", "tps://%253a%2540") * 2_630,
        "https_ats_sp_50k": _join("ht", "tps://") + "@ " * 25_000,
        "colon_dbl_open_50k": _join(_TOK_WORD, ': "') * 6_250,
        "eq_dbl_open_50k": _join(_TOK_WORD.upper(), '="') * 7_142,
        "tok_lbrack_50k": _join(_TOK_WORD, "=[") * 7_142,
        "cli_u_100k": _join("cu", "rl ", "-", "u ", "a:b ") * 10_000,
        "ansi_csi": "\x1b[" + "1;" * 24_998 + "m",
        "ansi_osc": "\x1b]" * 25_000,
        "ppk_mac_50k": _join("Priv", "ate-MAC: deadbeef\n") * 2_000,
        "mii_rep": "MII" * 16_666,
        "digest_rep": _join("Digest ", "user", 'name="a", ') * 2_380,
        "pct_at_slash": "%40%2f" * 8_333,
        "pct25_at_slash": "%2540%252f" * 5_000,
        "crlf_hdr": _join(_HDR_AUTH, ": [REDACTED] X-Next: ok ") * 1_200,
        "smug_red_slash_50k": _join(_RED, "/a/") * 3_800 + _join(_RED, "@example.com/p"),
        "smug_red_slash_pct_50k": _join("ht", "tps://", _RED) + "%2fa" * 12_000 + _join("%2f", _RED, "@example.com/p"),
        "slash_at_50k": "/" * n + "@example.com",
        "https_slash_at_50k": _join("ht", "tps://") + "/" * n + "@example.com",
        "plain_100k": "rc=0 path=/opt/app ok:true " * 3_700,
    }
    slow: list[str] = []
    for name, payload in vectors.items():
        t0 = time.perf_counter()
        out = start_agent.sanitize_diagnostic(payload)
        dt = time.perf_counter() - t0
        if dt >= 0.30:
            out, dt = _median_sanitize_time(payload, trials=3)
        if dt >= 0.30:
            slow.append(f"{name}={dt:.4f}s")
        assert start_agent.sanitize_diagnostic(out) == out, f"{name}: not idempotent"
    assert slow == [], f"slow vectors: {slow}"

    scaling_pairs = [
        ("enc2_https_rep", _join("ht", "tps://%253a%2540") * 650, _join("ht", "tps://%253a%2540") * 2_600),
        (
            "pct_mixed",
            _join("ht", "tps://") + "%252f%2540" * 1_250 + "example.com",
            _join("ht", "tps://") + "%252f%2540" * 5_000 + "example.com",
        ),
        ("https_ats_sp", _join("ht", "tps://") + "@ " * 6_250, _join("ht", "tps://") + "@ " * 25_000),
        ("pct_at_slash", "%40%2f" * 2_000, "%40%2f" * 8_000),
        (
            "smug_red_slash",
            _join(_RED, "/a/") * 950 + _join(_RED, "@example.com/p"),
            _join(_RED, "/a/") * 3_800 + _join(_RED, "@example.com/p"),
        ),
    ]
    superlinear: list[str] = []
    for name, small, big in scaling_pairs:
        _, t_small = _median_sanitize_time(small, trials=3)
        _, t_big = _median_sanitize_time(big, trials=3)
        ratio = t_big / max(t_small, 0.005)
        if ratio >= 10.0:
            superlinear.append(f"{name}: {t_small:.4f}s -> {t_big:.4f}s (ratio={ratio:.2f})")
    assert superlinear == [], f"superlinear scaling: {superlinear}"


def test_sanitize_diagnostic_slash_at_4point_linear_scaling() -> None:
    sizes = (6_250, 12_500, 25_000, 50_000)
    ladders = [
        ("slash_at", lambda sz: "/" * sz + "@example.com"),
        ("https_slash_at", lambda sz: _join("ht", "tps://") + "/" * sz + "@example.com"),
    ]
    for name, make_payload in ladders:
        timings: list[float] = []
        for sz in sizes:
            out, dt = _median_sanitize_time(make_payload(sz), trials=3)
            assert start_agent.sanitize_diagnostic(out) == out, f"{name}@{sz}: not idempotent"
            timings.append(dt)
        t_6k, t_12k, t_25k, t_50k = timings
        assert t_50k < 0.30, f"{name} 50k too slow: {timings}"
        assert t_25k / max(t_6k, 0.005) < 10.0, f"{name} 4x superlinear (6k->25k): {timings}"
        assert t_50k / max(t_12k, 0.005) < 10.0, f"{name} 4x superlinear (12k->50k): {timings}"


def test_sanitize_diagnostic_ppk_bare_colon_and_encoded_regressions() -> None:
    import urllib.parse

    hex_val = _join("dead", "beef", "0123", "4567")
    ppk_body = _join("AAAAB3NzaC1yc2E", "AAAADAQABAAABAQ")
    pmac = _join("Priv", "ate-MAC")
    phash = _join("Priv", "ate-Hash")
    cookie_hdr = _join("Coo", "kie")
    set_cookie_hdr = _join("Set-", "Coo", "kie")

    cases: list[tuple[str, str, list[str]]] = [
        ("ppk_mac_only_line", _join(pmac, ": ", hex_val), [hex_val]),
        ("ppk_mac_only_inline", _join("err ", pmac, ": ", hex_val), [hex_val]),
        ("ppk_mac_only_eq", _join(pmac, "=", hex_val), [hex_val]),
        ("ppk_mac_only_json", _join('{"', pmac, '":"', hex_val, '"}'), [hex_val]),
        ("ppk_mac_only_nocolon", _join(pmac, " ", hex_val), [hex_val]),
        ("ppk_mac_only_b64", _join(ppk_body, "\n", pmac, ": ", hex_val), [ppk_body, hex_val]),
        ("ppk_mac_only_pct", urllib.parse.quote(_join(pmac, ": ", hex_val), safe=""), [hex_val]),
        ("ppk_hash_only_line", _join(phash, ": ", hex_val), [hex_val]),
        ("ppk_hash_only_inline", _join("err ", phash, ": ", hex_val), [hex_val]),
        ("ppk_hash_only_eq", _join(phash, "=", hex_val), [hex_val]),
        ("ppk_hash_only_json", _join('{"', phash, '":"', hex_val, '"}'), [hex_val]),
        ("ppk_hash_only_nocolon", _join(phash, " ", hex_val), [hex_val]),
        ("ppk_hash_only_b64", _join(ppk_body, "\n", phash, ": ", hex_val), [ppk_body, hex_val]),
        ("ppk_hash_only_pct", urllib.parse.quote(_join(phash, ": ", hex_val), safe=""), [hex_val]),
        ("slash_only_pw_bare_colon2", _join("u:", _SYNTH, "/x@example.com/p"), [_SYNTH]),
        ("slash_only_pw_bare_colon2_multi", _join("u:", _SYNTH, "/a/b@example.com/p"), [_SYNTH]),
        ("slash_only_pw_bare_colon2_empty", _join("u:", _SYNTH, "/@example.com/p"), [_SYNTH]),
        ("slash_only_pw_bare_colon2_pct", _join("u%3a", _SYNTH, "%2fx%40example.com%2fp"), [_SYNTH]),
        ("slash_only_pw_bare_colon2_enc2", _join("u%253a", _SYNTH, "%252fx%2540example.com%252fp"), [_SYNTH]),
        ("slash_only_pw_bare_colon2_red", _join("u:", _SYNTH, "/", _RED, "/x@example.com/p"), [_SYNTH]),
        ("slash_only_pw_bare_colon2_host", _join("host:8080/u:", _SYNTH, "/x@example.com/p"), [_SYNTH]),
        ("a_slash_sp_dbl_pw", _join("a//   //", _USER, ":", _PW, "/path"), [_PW]),
        ("a_eq_slash_sp_dbl_pw", _join("a=//   //", _USER, ":", _PW, "/path"), [_PW]),
        ("a_eq_slash_sp_dbl_at", _join("a=//   //", _USER, ":", _SYNTH, "@example.com/path"), [_USER, _SYNTH]),
        ("enc1_tok_eq", urllib.parse.quote(_join(_TOK_WORD, "=", _SYNTH), safe=""), [_SYNTH]),
        ("enc1_tok_colon", _join(_TOK_WORD, "%3a", _SYNTH), [_SYNTH]),
        ("enc1_tok_hdr", urllib.parse.quote(_join(_HDR_XAUTH, ": ", _SYNTH), safe=""), [_SYNTH]),
        ("enc1_tok_json", urllib.parse.quote(_join('{"', _TOK_WORD, '":"', _SYNTH, '"}'), safe=""), [_SYNTH]),
        ("enc1_tok_json_num", urllib.parse.quote(_join('{"', _TOK_WORD, '":12345678}'), safe=""), ["12345678"]),
        ("enc1_tok_slash", urllib.parse.quote(_join("ht", "tps://", _SYNTH, ":/p"), safe=""), [_SYNTH]),
        ("enc1_tok_space", urllib.parse.quote(_join(_TOK_WORD, " ", _SYNTH), safe=""), [_SYNTH]),
        ("enc1_tok_smug", _join(_TOK_WORD, "%3d", _RED, "%20", _SYNTH), [_SYNTH]),
        ("enc2_tok_q", _join("%253f", _TOK_WORD, "%253d", _SYNTH), [_SYNTH]),
        (
            "enc2_tok_eq",
            urllib.parse.quote(urllib.parse.quote(_join(_TOK_WORD, "=", _SYNTH), safe=""), safe=""),
            [_SYNTH],
        ),
        (
            "enc2_tok_hdr",
            urllib.parse.quote(urllib.parse.quote(_join(_HDR_XAUTH, ": ", _SYNTH), safe=""), safe=""),
            [_SYNTH],
        ),
        (
            "enc2_tok_json",
            urllib.parse.quote(urllib.parse.quote(_join('{"', _TOK_WORD, '":"', _SYNTH, '"}'), safe=""), safe=""),
            [_SYNTH],
        ),
        (
            "enc2_tok_slash",
            urllib.parse.quote(urllib.parse.quote(_join("ht", "tps://", _SYNTH, ":/p"), safe=""), safe=""),
            [_SYNTH],
        ),
        ("enc1_bearer_hdr", urllib.parse.quote(_join(_HDR_AUTH, ": ", _BEARER, " ", _SYNTH), safe=""), [_SYNTH]),
        ("enc1_bearer_hdr_plus", _join(_HDR_AUTH, "%3a+", _BEARER, "+", _SYNTH), [_SYNTH]),
        ("enc1_bearer_bare", urllib.parse.quote(_join(_BEARER, " ", _SYNTH), safe=""), [_SYNTH]),
        ("enc1_bearer_plus", _join(_BEARER, "+", _SYNTH), [_SYNTH]),
        (
            "enc1_bearer_crlf",
            urllib.parse.quote(_join("\r\n", _HDR_AUTH, ": ", _BEARER, " ", _SYNTH), safe=""),
            [_SYNTH],
        ),
        ("enc1_bearer_mixed", _join(_HDR_AUTH, "%3a%20", _BEARER, "%2520", _SYNTH), [_SYNTH]),
        (
            "enc2_bearer_hdr",
            urllib.parse.quote(urllib.parse.quote(_join(_HDR_AUTH, ": ", _BEARER, " ", _SYNTH), safe=""), safe=""),
            [_SYNTH],
        ),
        (
            "enc2_bearer_bare",
            urllib.parse.quote(urllib.parse.quote(_join(_BEARER, " ", _SYNTH), safe=""), safe=""),
            [_SYNTH],
        ),
        ("enc2_bearer_plus", _join(_BEARER, "%252b", _SYNTH), [_SYNTH]),
        ("enc1_cookie_hdr", urllib.parse.quote(_join(cookie_hdr, ": sid=", _SYNTH), safe=""), [_SYNTH]),
        ("enc1_cookie_raw_eq", _join(cookie_hdr, "%3a%20sid=", _SYNTH), [_SYNTH]),
        ("enc1_cookie_set", urllib.parse.quote(_join(set_cookie_hdr, ": sid=", _SYNTH), safe=""), [_SYNTH]),
        (
            "enc1_cookie_inline_semi",
            urllib.parse.quote(_join("err ", cookie_hdr, ": a=1; sid=", _SYNTH), safe=""),
            [_SYNTH],
        ),
        ("enc1_cookie_kv", urllib.parse.quote(_join(cookie_hdr.lower(), "=", _SYNTH), safe=""), [_SYNTH]),
        (
            "enc2_cookie_hdr",
            urllib.parse.quote(urllib.parse.quote(_join(cookie_hdr, ": sid=", _SYNTH), safe=""), safe=""),
            [_SYNTH],
        ),
        ("inline_cookie_semi", _join("err ", cookie_hdr, ": a=1; sid=", _SYNTH), [_SYNTH]),
        ("inline_set_cookie_semi", _join("err ", set_cookie_hdr, ": a=1; sid=", _SYNTH), [_SYNTH]),
    ]
    for name, raw, forbidden in cases:
        out = _idem(raw)
        for bad in forbidden:
            assert bad not in out, f"{name}: leaked {bad!r} in {out!r}"
        assert _RED in out, f"{name}: missing marker in {out!r}"

    preserved = [
        "private_ip=10.0.0.1",
        "private_repo=org/foo",
        "private_dir=/tmp",
        _join("ht", "tps%3a%2f%2fexample.com%3fa%3d1%26b%3dhello%20world"),
        _join(_TOK_WORD, "_ttl%3d3600s"),
        _join(_BEARER, "%20of%20good%20news"),
        _join(_HDR_AUTH, "%3a%20%5bREDACTED%5d%20X-Next%3a%20ok"),
        _join("err ", cookie_hdr, ": ", _RED, " X-Next: ok"),
    ]
    for sample in preserved:
        assert _idem(sample) == sample

    assert _idem("\x9fapc\x9chi") == "hi"
