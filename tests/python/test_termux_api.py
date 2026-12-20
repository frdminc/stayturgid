"""Unit tests for control/lib/termux_api.py (no device)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))

import termux_api as tapi


def test_is_termux_api():
    assert tapi.is_termux_api(["termux-notification", "--id", "x"])
    assert tapi.is_termux_api(["/data/data/com.termux/files/usr/bin/termux-torch", "on"])
    assert not tapi.is_termux_api(["adb", "shell", "echo"])


def test_is_fire_and_forget():
    assert tapi.is_fire_and_forget(["termux-toast", "hi"])
    assert tapi.is_fire_and_forget(["termux-notification-remove", "x"])
    assert not tapi.is_fire_and_forget(["termux-dialog", "confirm"])
    assert not tapi.is_fire_and_forget(["termux-battery-status"])


def test_run_timeout_does_not_kill(monkeypatch):
    killed = []

    class FakeTimeout(subprocess.TimeoutExpired):
        def __init__(self):
            super().__init__(cmd="termux-toast", timeout=1)
            self.pid = 4242

    def boom(*_a, **_k):
        raise FakeTimeout()

    monkeypatch.setattr(tapi.subprocess, "run", boom)
    monkeypatch.setattr(
        tapi.os,
        "killpg",
        lambda *a, **k: killed.append(a) or (_ for _ in ()).throw(AssertionError("must not kill")),
    )
    # Even if killpg existed on the module path, run() must not call it.
    assert tapi.run(["termux-toast", "x"], timeout=1) is None
    assert killed == []


def test_run_ff_orphans_on_timeout(monkeypatch):
    class FakeProc:
        returncode = 0

        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="termux-torch", timeout=timeout)

    monkeypatch.setattr(
        tapi.subprocess,
        "Popen",
        lambda *a, **k: FakeProc(),
    )
    r = tapi.run_ff(["termux-torch", "on"], timeout=0.01)
    assert r is not None
    assert r.returncode == 0


_BAD_ARGS: list[Any] = [
    [],
    "termux-toast",
    b"termux-toast",
    bytearray(b"x"),
    memoryview(b"x"),
    {"termux-toast": 1},
    {0: "termux-toast"},
    123,
    None,
    [""],
    ["", "hi"],
    [123],
    ["termux-toast", 123],
    ["termux-toast\x00", "hi"],
    ["termux-toast", "a\x00b"],
]


@pytest.mark.parametrize("bad_args", _BAD_ARGS)
def test_invalid_args_rejected_across_helpers(monkeypatch, bad_args: Any):
    called = False

    def fail(*_a, **_k):
        nonlocal called
        called = True
        raise AssertionError("subprocess must not be invoked for invalid args")

    monkeypatch.setattr(tapi.subprocess, "run", fail)
    monkeypatch.setattr(tapi.subprocess, "Popen", fail)
    assert not tapi.is_termux_api(bad_args)
    assert tapi.run(bad_args) is None
    assert tapi.run_ff(bad_args) is None
    assert tapi.notify(bad_args) is None
    assert not called


@pytest.mark.parametrize(
    "bad_args",
    [
        [],
        "termux-toast",
        b"termux-toast",
        bytearray(b"x"),
        memoryview(b"x"),
        {"termux-toast": 1},
        {0: "termux-toast"},
        123,
        None,
        [""],
        [123],
        ["termux-toast\x00"],
    ],
)
def test_basename_and_fire_and_forget_reject_bad_argv0(bad_args: Any):
    assert tapi._basename(bad_args) == ""
    assert not tapi.is_fire_and_forget(bad_args)


_BAD_TIMEOUTS: list[Any] = [True, False, 0, 0.0, -1, -0.1, float("nan"), float("inf"), float("-inf"), "2"]


@pytest.mark.parametrize("bad_timeout", _BAD_TIMEOUTS)
def test_invalid_timeout_rejected(monkeypatch, bad_timeout: Any):
    monkeypatch.setattr(tapi.subprocess, "run", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("unexpected")))
    monkeypatch.setattr(tapi.subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("unexpected")))
    with pytest.raises(ValueError):
        tapi.run(["echo", "ok"], timeout=bad_timeout)
    with pytest.raises(ValueError):
        tapi.run_ff(["echo", "ok"], timeout=bad_timeout)
    with pytest.raises(ValueError):
        tapi.toast("hi", timeout=bad_timeout)
    with pytest.raises(ValueError):
        tapi.vibrate(100, timeout=bad_timeout)
    with pytest.raises(ValueError):
        tapi.torch("on", timeout=bad_timeout)


def test_run_allows_timeout_none_and_sets_utf8_encoding(monkeypatch):
    seen: dict[str, Any] = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(tapi.subprocess, "run", fake_run)
    r = tapi.run(["echo", "hi"], timeout=None, input_text="hello")
    assert r is not None
    assert r.returncode == 0
    assert seen["cmd"] == ["echo", "hi"]
    assert seen["kwargs"]["timeout"] is None
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"
    assert seen["kwargs"]["check"] is False
    assert seen["kwargs"]["start_new_session"] is True
    assert seen["kwargs"]["input"] == "hello"


def test_run_rejects_non_str_input_text(monkeypatch):
    bad_input: Any = b"bytes"
    monkeypatch.setattr(tapi.subprocess, "run", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("unexpected")))
    with pytest.raises(ValueError, match="input_text"):
        tapi.run(["echo", "hi"], input_text=bad_input)


@pytest.mark.parametrize("exc", [OSError("boom"), ValueError("bad")])
def test_run_and_run_ff_return_none_on_spawn_errors(monkeypatch, exc: Exception):
    def fail(*_a, **_k):
        raise exc

    monkeypatch.setattr(tapi.subprocess, "run", fail)
    monkeypatch.setattr(tapi.subprocess, "Popen", fail)
    assert tapi.run(["echo", "hi"]) is None
    assert tapi.run_ff(["echo", "hi"]) is None


def test_run_ff_sets_utf8_encoding_and_coerces_none_returncode(monkeypatch):
    seen: dict[str, Any] = {}

    class FakeProc:
        returncode = None

        def communicate(self, timeout=None):
            seen["comm_timeout"] = timeout
            return "out", "err"

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return FakeProc()

    monkeypatch.setattr(tapi.subprocess, "Popen", fake_popen)
    r = tapi.run_ff(["echo", "hi"], timeout=2)
    assert r is not None
    assert r.returncode == 0
    assert r.stdout == "out"
    assert r.stderr == "err"
    assert seen["comm_timeout"] == 2.0
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"
    assert seen["kwargs"]["start_new_session"] is True


def test_gap_guards_initial_and_out_of_range_clock(monkeypatch):
    slept: list[float] = []
    times = iter([0.02, 0.02, 0.05, 0.05, 0.05, 0.05])
    monkeypatch.setattr(tapi.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(tapi.time, "sleep", lambda s: slept.append(s))
    monkeypatch.setattr(tapi, "_LAST_CALL_MONO", 0.0)

    # Initial call (_LAST_CALL_MONO == 0.0) must not sleep even with small monotonic value.
    tapi._gap()
    assert slept == []

    # Second call 0.03s later sleeps the remaining ~0.05s.
    tapi._gap()
    assert len(slept) == 1
    assert 0.0 < slept[0] <= tapi._MIN_GAP_SEC

    # Future _LAST_CALL_MONO (wait > _MIN_GAP_SEC) must not sleep.
    monkeypatch.setattr(tapi, "_LAST_CALL_MONO", 10.0)
    tapi._gap()
    assert len(slept) == 1


@pytest.mark.parametrize("bad_msg", [123, b"hi", None])
def test_toast_rejects_non_str_message(bad_msg: Any):
    with pytest.raises(ValueError, match="message"):
        tapi.toast(bad_msg)


@pytest.mark.parametrize("bad_ms", [0, -1, True, False, 1.5, "200"])
def test_vibrate_rejects_invalid_ms(bad_ms: Any):
    with pytest.raises(ValueError, match="ms"):
        tapi.vibrate(bad_ms)


@pytest.mark.parametrize("bad_state", ["", "ON", "off ", "--help", 1, None, True])
def test_torch_rejects_invalid_state(bad_state: Any):
    with pytest.raises(ValueError, match="state"):
        tapi.torch(bad_state)


def test_wrappers_delegate_valid_args(monkeypatch):
    calls: list[tuple[list[str], float]] = []
    monkeypatch.setattr(
        tapi,
        "run_ff",
        lambda cmd, *, timeout=3.0: (
            calls.append((list(cmd), timeout)) or subprocess.CompletedProcess(list(cmd), 0, "", "")
        ),
    )
    tapi.toast("hello", timeout=1)
    tapi.vibrate(250, timeout=1.5)
    tapi.torch("on", timeout=2)
    tapi.torch("off", timeout=2)
    assert calls == [
        (["termux-toast", "hello"], 1.0),
        (["termux-vibrate", "-d", "250"], 1.5),
        (["termux-torch", "on"], 2.0),
        (["termux-torch", "off"], 2.0),
    ]


@pytest.mark.parametrize(
    "exc",
    [OSError("missing"), ValueError("bad"), subprocess.TimeoutExpired(cmd="am", timeout=6)],
)
def test_ensure_torch_off_falls_back_safely_and_swallows_broadcast_errors(monkeypatch, exc: Exception):
    torch_calls: list[tuple[str, float]] = []
    sleeps: list[float] = []
    broadcast_calls: list[tuple[list[str], dict[str, Any]]] = []

    monkeypatch.setattr(tapi, "torch", lambda state, *, timeout=2.0: torch_calls.append((state, timeout)))
    monkeypatch.setattr(tapi.time, "sleep", lambda s: sleeps.append(s))

    def fake_run(cmd, **kwargs):
        broadcast_calls.append((cmd, kwargs))
        raise exc

    monkeypatch.setattr(tapi.subprocess, "run", fake_run)
    bad_settle: Any = -1.0
    bad_timeout: Any = float("nan")
    tapi.ensure_torch_off(settle_s=bad_settle, timeout=bad_timeout)

    assert torch_calls == [("off", 2.0), ("off", 2.0)]
    assert sleeps == [0.5]
    assert len(broadcast_calls) == len(tapi.AGENT_PKGS)
    for cmd, kwargs in broadcast_calls:
        assert cmd[:4] == ["am", "broadcast", "-a", tapi.AGENT_TORCH_OFF]
        assert kwargs["text"] is True
        assert kwargs["encoding"] == "utf-8"
        assert kwargs["errors"] == "replace"
        assert kwargs["check"] is False
        assert kwargs["timeout"] == 6.0


def test_ensure_torch_off_caps_overflowing_settle_s(monkeypatch):
    torch_calls: list[tuple[str, float]] = []
    sleeps: list[float] = []
    monkeypatch.setattr(tapi, "torch", lambda state, *, timeout=2.0: torch_calls.append((state, timeout)))
    monkeypatch.setattr(tapi.time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(tapi.subprocess, "run", lambda *_a, **_k: subprocess.CompletedProcess([], 0, "", ""))

    tapi.ensure_torch_off(settle_s=1e308)

    assert torch_calls == [("off", 2.0), ("off", 2.0)]
    assert sleeps == [0.5]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"n": True},
        {"n": False},
        {"n": 1.5},
        {"on_s": -0.1},
        {"on_s": 1e308},
        {"on_s": float("nan")},
        {"on_s": True},
        {"off_s": -0.1},
        {"off_s": 1e308},
        {"off_s": float("inf")},
        {"off_s": False},
        {"torch_timeout": 0},
        {"torch_timeout": -1},
        {"torch_timeout": True},
        {"torch_timeout": float("nan")},
    ],
)
def test_pulse_torch_fails_fast_without_invoking_torch(monkeypatch, kwargs: dict[str, Any]):
    calls: list[str] = []
    monkeypatch.setattr(tapi, "torch", lambda state, **_k: calls.append(state))
    monkeypatch.setattr(tapi, "ensure_torch_off", lambda **_k: calls.append("ensure_off"))
    with pytest.raises(ValueError):
        tapi.pulse_torch(**kwargs)
    assert calls == []


def test_pulse_torch_valid_runs_and_calls_ensure_torch_off(monkeypatch):
    events: list[tuple[str, Any]] = []
    monkeypatch.setattr(tapi, "torch", lambda state, *, timeout=2.0: events.append((state, timeout)))
    monkeypatch.setattr(tapi.time, "sleep", lambda s: events.append(("sleep", s)))
    monkeypatch.setattr(tapi, "ensure_torch_off", lambda *, timeout=2.0: events.append(("ensure_off", timeout)))

    tapi.pulse_torch(1, on_s=0.1, off_s=0.0, torch_timeout=3)
    assert events == [
        ("on", 3.0),
        ("sleep", 0.1),
        ("off", 3.0),
        ("sleep", 0.0),
        ("ensure_off", 3.0),
    ]

    events.clear()
    tapi.pulse_torch(-2, on_s=0.1, off_s=0.0, torch_timeout=2)
    assert events == [("ensure_off", 2.0)]
