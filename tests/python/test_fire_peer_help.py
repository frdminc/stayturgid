"""Unit tests for control/bin/fire_peer_help.py ForceCommand parsing."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "bin"))
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

import fire_peer_help as fph
import stayturgid_peer_help as dph


def _registry(tmp_path):
    path = tmp_path / "peerhelp-requesters.json"
    path.write_text(
        json.dumps({"hd8": {"usb_serial": "HD8SERIAL1", "tailscale": "100.64.0.13", "lan": "192.0.2.13"}}),
        encoding="utf-8",
    )
    return path


def test_ssh_original_parses_verb(monkeypatch, tmp_path):
    monkeypatch.setattr(fph, "DEFAULT_REQUESTERS_PATH", _registry(tmp_path))
    monkeypatch.setenv(
        "SSH_ORIGINAL_COMMAND",
        "handsets-start --target 192.0.2.13:5555 --serial HD8SERIAL1 --port 9012",
    )
    seen = {}

    def fake(verb, target, port, serial):
        seen["v"] = verb
        seen["t"] = target
        seen["p"] = port
        seen["s"] = serial
        return 0

    monkeypatch.setattr(fph, "run_verb", fake)
    assert fph.main(["--requester", "hd8"]) == 0
    assert seen == {"v": "handsets-start", "t": "192.0.2.13:5555", "p": 9012, "s": "HD8SERIAL1"}


@pytest.mark.parametrize(
    "raw",
    [
        "handsets-start --target 192.0.2.13:5555 --port 9012",
        "handsets-start --target 192.0.2.13:5555 --serial '' --port 9012",
        "handsets-start --target 192.0.2.13:5555 --serial '-' --port 9012",
        "handsets-start --target 192.0.2.13:5555 --serial 'a;b' --port 9012",
    ],
)
def test_ssh_original_without_a_usable_serial_is_denied(monkeypatch, tmp_path, raw, capsys):
    monkeypatch.setattr(fph, "DEFAULT_REQUESTERS_PATH", _registry(tmp_path))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", raw)
    monkeypatch.setattr(fph, "run_verb", lambda *a, **k: pytest.fail("must be denied before any verb"))
    assert fph.main(["--requester", "hd8"]) == 1
    assert "denied" in capsys.readouterr().err


@pytest.mark.parametrize(
    "raw",
    [
        "python3 /evil/script.py ping --target 192.0.2.13:5555 --serial HD8SERIAL1",
        "ping --target 192.0.2.13:5555 --serial HD8SERIAL1 extra_word",
        "unexpected ping --target 192.0.2.13:5555 --serial HD8SERIAL1",
    ],
)
def test_ssh_original_rejects_unexpected_non_flag_tokens(monkeypatch, tmp_path, raw, capsys):
    monkeypatch.setattr(fph, "DEFAULT_REQUESTERS_PATH", _registry(tmp_path))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", raw)
    monkeypatch.setattr(fph, "run_verb", lambda *a, **k: pytest.fail("must be denied before any verb"))
    assert fph.main(["--requester", "hd8"]) == 1
    assert "denied: unexpected token" in capsys.readouterr().err


def test_ssh_original_ignores_env_registry_override(monkeypatch, tmp_path, capsys):
    evil = _registry(tmp_path)
    monkeypatch.setattr(fph, "DEFAULT_REQUESTERS_PATH", tmp_path / "missing-default.json")
    monkeypatch.setenv("STAYTURGID_PEERHELP_REQUESTERS", str(evil))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "ping --target 192.0.2.13:5555 --serial HD8SERIAL1")
    monkeypatch.setattr(fph, "run_verb", lambda *a, **k: pytest.fail("must ignore env override under SSH"))
    assert fph.main(["--requester", "hd8"]) == 1
    assert "denied" in capsys.readouterr().err


def test_ssh_original_denies_empty(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(fph, "DEFAULT_REQUESTERS_PATH", _registry(tmp_path))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "")
    monkeypatch.setattr(fph, "run_verb", lambda *a, **k: pytest.fail("must be denied before any verb"))
    assert fph.main(["--requester", "hd8"]) == 1
    assert "denied" in capsys.readouterr().err
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND", raising=False)
    # Without SSH_ORIGINAL and without argv, argparse fails
    with pytest.raises(SystemExit):
        fph.main([])


def _fake_target(calls, installed=True, starts=True):
    """adb shell on a target whose Shizuku reports the unanswered-dialog marker."""
    alive = {"up": False}

    def shell(target, cmd, timeout=30):
        calls.append(cmd)
        out = ""
        if "HEADLESS_STATUS" in cmd:
            out = 'Broadcast completed: result=3, data="STOPPED AUTH_UNANSWERED"'
        elif cmd.startswith("pm path"):
            out = "package:/data/app/~~a==/moe.shizuku.privileged.api-b==/base.apk\n" if installed else ""
        elif "libshizuku.so" in cmd:
            alive["up"] = starts
            out = "" if starts else "starter: boom"
        elif cmd.startswith("pgrep"):
            out = "up\n" if alive["up"] else ""
        return subprocess.CompletedProcess(["adb"], 0, out, "")

    return shell


@pytest.mark.parametrize("module", [fph, dph], ids=["mac", "device"])
def test_shizuku_start_runs_the_starter_regardless_of_marker(monkeypatch, module, capsys):
    # The starter runs from an already-authorised adb shell: it offers no key,
    # so an unanswered Shizuku dialog must not stop it.
    calls = []
    monkeypatch.setattr(module, "_ensure_connected", lambda target, timeout=20: None)
    monkeypatch.setattr(module, "_shell", _fake_target(calls))
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)
    assert module.cmd_shizuku_start("192.0.2.13:5555") == 0
    assert any("libshizuku.so" in c for c in calls)
    assert not any("lib/arm64" in c or "start.sh" in c for c in calls)
    assert any("getprop ro.product.cpu.abi" in c for c in calls)
    assert not any("HEADLESS_STATUS" in c or "HEADLESS_START" in c for c in calls)
    assert "OK shizuku_server target=192.0.2.13:5555" in capsys.readouterr().out


def test_device_shizuku_start_failure_messages_unchanged(monkeypatch, capsys):
    monkeypatch.setattr(dph, "_ensure_connected", lambda target, timeout=20: None)
    monkeypatch.setattr(dph.time, "sleep", lambda _s: None)
    monkeypatch.setattr(dph, "_shell", _fake_target([], installed=False))
    assert dph.cmd_shizuku_start("t:5555") == 1
    assert "FAIL Shizuku not installed" in capsys.readouterr().err
    monkeypatch.setattr(dph, "_shell", _fake_target([], starts=False))
    assert dph.cmd_shizuku_start("t:5555") == 1
    assert "FAIL shizuku start: starter: boom" in capsys.readouterr().err


def test_start_shizuku_native_takes_any_authorised_shell(monkeypatch):
    calls = []
    fake = _fake_target(calls)
    monkeypatch.setattr(dph.time, "sleep", lambda _s: None)

    def shell(cmd, timeout):
        r = fake("localhost:5555", cmd, timeout)
        return r.returncode, r.stdout, r.stderr

    assert dph.start_shizuku_native(shell) == (True, "")
    words = [c.split()[0] for c in calls]
    assert words[0] == "pm"
    assert words[1].startswith("d=")
    assert words[2] == "pgrep"
    assert not any("lib/arm64" in c or "start.sh" in c for c in calls)
