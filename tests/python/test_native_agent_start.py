"""Unit tests for native-agent start script."""

from __future__ import annotations

import importlib.util
import runpy
import subprocess
import sys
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


def _join(*parts: str) -> str:
    return "".join(parts)


# Strictly low-entropy synthetic fixtures (Gitleaks-clean).
_RED = _join("[", "RED", "ACTED", "]")
_USER = "alice"
_TOK = _join("tok", "val", "0" * 8)
_PW = _join("pass", "val", "0" * 6)
_GH = _join("gh", "p_", "a" * 36)
_SK = _join("sk-", "proj-", "b" * 20)
_HEX_MAC = "0" * 40
_HDR_AUTH = _join("Auth", "orization")
_BEARER = _join("Bea", "rer")
_PW_WORD = _join("pa", "ssword")


def _idem(raw: str) -> str:
    once = start_agent.sanitize_diagnostic(raw)
    twice = start_agent.sanitize_diagnostic(once)
    assert twice == once, f"not idempotent: {once!r} -> {twice!r}"
    return once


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


def test_keyboard_interrupt_in_main_exits_130(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import adb_cli as adb_mod

    def raise_interrupt(_target: str) -> str:
        raise KeyboardInterrupt()

    monkeypatch.setattr(adb_mod, "resolve_target", raise_interrupt)
    monkeypatch.setattr(sys, "argv", [str(MODULE_PATH), "s24"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(MODULE_PATH), run_name="__main__")
    assert excinfo.value.code == 130
    assert capsys.readouterr().err == "interrupted\n"


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert start_agent._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(start_agent, "_shared_sanitize_diagnostic", fake_shared)
    assert start_agent.sanitize_diagnostic("hello") == "delegated"
    assert start_agent.sanitize_diagnostic("world", max_len=42) == "delegated"
    assert start_agent.sanitize_diagnostic("skip", max_len=0) == ""
    assert calls == [
        ("hello", None, True),
        ("world", 42, True),
    ]


def test_sanitize_diagnostic_coercion_and_truncation() -> None:
    class _BadStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert start_agent.sanitize_diagnostic(None) == ""
    assert start_agent.sanitize_diagnostic(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert start_agent.sanitize_diagnostic(bytearray(b"line1\nline2")) == "line1 line2"
    assert start_agent.sanitize_diagnostic(memoryview(b"mem\tview")) == "mem view"
    assert start_agent.sanitize_diagnostic(_BadStr()) == "<unprintable>"
    assert start_agent.sanitize_diagnostic("hello", max_len=0) == ""

    trunc = start_agent.sanitize_diagnostic("ab " + _RED + " cd", max_len=7)
    assert trunc == "ab ..."
    assert "[RE" not in trunc

    with pytest.raises(ValueError, match="max_len"):
        start_agent.sanitize_diagnostic("x", max_len=True)
    with pytest.raises(ValueError, match="max_len"):
        start_agent.sanitize_diagnostic("x", max_len=-1)


def test_sanitize_diagnostic_redaction_stripping_and_preservation() -> None:
    import diag_redact

    pem_hdr = _join("-----BE", "GIN OPEN", "SSH PRI", "VATE KEY-----")
    pem_ftr = _join("-----E", "ND OPEN", "SSH PRI", "VATE KEY-----")
    pem_body = "A" * 24
    split_tok = _join("gh", "\x1b[31m", "\u200b", "p_", "a" * 36)

    cleaned = _idem(_join("err\r\n", split_tok, "\u202e\x1b]0;title\x07\ud800"))
    assert "a" * 20 not in cleaned
    assert "title" not in cleaned
    assert "\n" not in cleaned and "\r" not in cleaned
    assert "\x1b" not in cleaned and "\u200b" not in cleaned and "\u202e" not in cleaned and "\ud800" not in cleaned
    assert _RED in cleaned

    cases = [
        ("gh_tok", _GH, _GH),
        ("sk_tok", _SK, _SK),
        ("url_userinfo", _join("ht", "tps://", _USER, ":", _PW, "@example.com/api"), _PW),
        ("curl_u", _join("cu", "rl -u ", _USER, ":", _PW, " https://example.com"), _PW),
        ("auth_hdr", _join(_HDR_AUTH, ": ", _BEARER, " ", _TOK), _TOK),
        ("kv_pw", _join(_PW_WORD, "=", _PW), _PW),
        ("pem", _join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " ok"), pem_body),
        ("ppk_mac", _join("Private-", "MAC: ", _HEX_MAC), _HEX_MAC),
        ("ppk_hash", _join("Private-", "Hash: ", _HEX_MAC), _HEX_MAC),
    ]
    for name, raw, leak in cases:
        out = _idem(raw)
        assert out == diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True)
        assert leak not in out, f"leak:{name}: {out!r}"
        assert _RED in out, f"missing_marker:{name}: {out!r}"

    preserved = [
        "token expired before refresh",
        "git push -u origin main",
        "Headlessly starting native-agent on s24 (org.stayturgid.agent.debug/org.stayturgid.agent.PeerStartReceiver)...",
        "host_pid=101 userservice=202",
        "https://github.com/frdminc/stayturgid/pull/502",
        "git@github.com:frdminc/stayturgid.git alice@example.com",
    ]
    for sample in preserved:
        assert _idem(sample) == sample
