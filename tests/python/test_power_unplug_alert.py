"""Unit tests for control/bin/power_unplug_alert.py: transition logic and the afplay call."""

import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "control", "bin")
)
import power_unplug_alert as pua

AC = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t23%; charging; 2:29 remaining present: true\n"
BATT = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t23%; discharging; 3:00 remaining present: true\n"
NEVER = float("-inf")


def test_parse_source():
    assert pua.parse_source(AC) == "ac"
    assert pua.parse_source(BATT) == "battery"
    assert pua.parse_source("Now drawing from 'UPS Power'\n") is None
    assert pua.parse_source("") is None


def test_only_ac_to_battery_rings():
    assert pua.should_ring("ac", "battery", NEVER, 100.0)
    assert not pua.should_ring("battery", "ac", NEVER, 100.0)  # plugging in
    assert not pua.should_ring("ac", "ac", NEVER, 100.0)  # charge-level tick
    assert not pua.should_ring("battery", "battery", NEVER, 100.0)
    assert not pua.should_ring(None, "battery", NEVER, 100.0)  # unknown start
    assert not pua.should_ring("ac", None, NEVER, 100.0)


def test_duplicate_notification_inside_gap_is_ignored():
    assert not pua.should_ring("ac", "battery", 100.0, 100.0 + pua.MIN_GAP_SEC - 0.1)
    assert pua.should_ring("ac", "battery", 100.0, 100.0 + pua.MIN_GAP_SEC)


def test_ring_plays_two_seconds_of_the_battery_sound(monkeypatch):
    calls = []
    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: calls.append(argv))
    assert pua.ring()
    assert calls == [["afplay", "-t", "2", str(pua.SOUND_FILE)]]
    assert pua.SOUND_FILE.name == "locate.mp3"
    assert pua.SOUND_FILE.exists()


def test_ring_skips_missing_sound(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: calls.append(argv))
    assert not pua.ring(Path(tmp_path / "nope.mp3"))
    assert calls == []


@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError("notifyutil missing"),
        OSError("notifyutil error"),
        subprocess.TimeoutExpired(["notifyutil"], 1),
    ],
)
def test_wait_for_change_backs_off_on_exception(monkeypatch, capsys, exc):
    sleeps: list[float] = []

    def fail(argv, **kw):
        raise exc

    monkeypatch.setattr(pua.subprocess, "run", fail)
    monkeypatch.setattr(pua.time, "sleep", sleeps.append)
    pua.wait_for_change()
    assert sleeps == [5]
    assert "notifyutil failed" in capsys.readouterr().err


def test_wait_for_change_backs_off_only_on_nonzero_returncode(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(pua.time, "sleep", sleeps.append)

    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1))
    pua.wait_for_change()
    assert sleeps == [5]

    sleeps.clear()
    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0))
    pua.wait_for_change()
    assert sleeps == []


def test_ring_returns_false_on_nonzero_returncode(monkeypatch, capsys):
    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 2))
    assert not pua.ring()
    assert "afplay exited 2" in capsys.readouterr().err


@pytest.mark.parametrize(
    "exc",
    [
        OSError("afplay error"),
        subprocess.TimeoutExpired(["afplay"], 12),
    ],
)
def test_ring_returns_false_on_exception(monkeypatch, capsys, exc):
    def fail(argv, **kw):
        raise exc

    monkeypatch.setattr(pua.subprocess, "run", fail)
    assert not pua.ring()
    assert "afplay failed" in capsys.readouterr().err


@pytest.mark.parametrize("bad_secs", [0, -1, True])
def test_ring_rejects_invalid_duration(monkeypatch, capsys, bad_secs):
    calls = []
    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: calls.append(argv))
    assert not pua.ring(secs=bad_secs)
    assert calls == []
    assert "invalid duration" in capsys.readouterr().err


@pytest.mark.parametrize(("stdout", "expected"), [(AC, "ac"), (BATT, "battery"), (None, None)])
def test_power_source_parses_output_and_passes_errors_replace(monkeypatch, stdout, expected):
    seen_kw: dict[str, object] = {}

    def fake_run(argv, **kw):
        assert argv == ["pmset", "-g", "ps"]
        seen_kw.update(kw)
        return subprocess.CompletedProcess(argv, 0, stdout=stdout)

    monkeypatch.setattr(pua.subprocess, "run", fake_run)
    assert pua.power_source() == expected
    assert seen_kw["errors"] == "replace"
    assert seen_kw["text"] is True
    assert seen_kw["check"] is False
    assert seen_kw["capture_output"] is True


def test_power_source_returns_none_on_nonzero_returncode(monkeypatch):
    monkeypatch.setattr(pua.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1, stdout=AC))
    assert pua.power_source() is None


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(["pmset"], 10),
        OSError("pmset error"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
    ],
)
def test_power_source_returns_none_on_exception(monkeypatch, exc):
    def fail(argv, **kw):
        raise exc

    monkeypatch.setattr(pua.subprocess, "run", fail)
    assert pua.power_source() is None


@pytest.mark.parametrize("bad_t", [float("nan"), float("inf"), float("-inf")])
def test_should_ring_rejects_non_finite_t(bad_t):
    assert not pua.should_ring("ac", "battery", NEVER, bad_t)
    assert not pua.should_ring("ac", "battery", 100.0, bad_t)


def test_should_ring_rejects_nan_last_ring():
    assert not pua.should_ring("ac", "battery", float("nan"), 100.0)


def test_watch_rings_on_ac_to_battery_and_exits_130_on_interrupt(monkeypatch, capsys):
    sources = iter(["ac", "battery"])
    waits = 0
    rings: list[bool] = []

    def fake_wait() -> None:
        nonlocal waits
        waits += 1
        if waits > 1:
            raise KeyboardInterrupt

    def fake_ring() -> bool:
        rings.append(True)
        return True

    monkeypatch.setattr(pua, "power_source", lambda: next(sources))
    monkeypatch.setattr(pua, "wait_for_change", fake_wait)
    monkeypatch.setattr(pua, "ring", fake_ring)
    monkeypatch.setattr(pua.time, "monotonic", lambda: 100.0)

    assert pua.watch() == 130
    assert rings == [True]
    assert "interrupted" in capsys.readouterr().err


def test_main_test_flag_and_unknown_args(monkeypatch, capsys):
    monkeypatch.setattr(pua, "ring", lambda: True)
    assert pua.main(["prog", "--test"]) == 0

    monkeypatch.setattr(pua, "ring", lambda: False)
    assert pua.main(["prog", "--test"]) == 1

    assert pua.main(["prog", "--unknown"]) == 2
    assert pua.__doc__ is not None
    assert "power_unplug_alert.py --test" in capsys.readouterr().out


def test_entrypoint_keyboard_interrupt_exits_130(monkeypatch, capsys):
    script = str(Path(pua.__file__).resolve())

    def raise_interrupt(argv, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "argv", [script, "--test"])
    monkeypatch.setattr(subprocess, "run", raise_interrupt)
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(script, run_name="__main__")
    assert exc.value.code == 130
    assert "interrupted" in capsys.readouterr().err
