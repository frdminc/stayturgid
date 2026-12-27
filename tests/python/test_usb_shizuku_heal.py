"""Unit tests for control/bin/usb_shizuku_heal.py: decision logic and heal steps with a fake adb."""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest
import usb_shizuku_heal as uh

SERIAL = "EXAMPLE-SERIAL-ONEUI"
RUNNING = 'Broadcast completed: result=1, data="RUNNING (binder=true, ADB: USB:on WiFi:5555)"'
CRASHED = 'Broadcast completed: result=1, data="CRASHED (exit 1)"'
HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
LISTEN = HEADER + "   0: 00000000000000000000000000000000:15B3 00000000000000000000000000000000:0000 0A 0 0 0 2000\n"
CLOSED = HEADER + "   0: 0100007F:CFF3 0100007F:15B3 01 0 0 0 10383\n"


class FakePhone:
    """Minimal adb: `devices`, /proc/net dump, HEADLESS_STATUS/START, tcpip, connect."""

    def __init__(self, usb="device", listening=False, running=False, start_works=True, tcpip_works=True):
        self.usb = usb
        self.listening = listening
        self.running = running
        self.start_works = start_works
        self.tcpip_works = tcpip_works
        self.calls: list[list[str]] = []

    def __call__(self, args, timeout):
        self.calls.append(list(args))
        if args == ["devices"]:
            rows = "" if self.usb is None else "%s\t%s\n" % (SERIAL, self.usb)
            return 0, "List of devices attached\n" + rows
        if args[0] == "connect":
            return 0, "connected to %s" % args[1]
        if args[0] == "disconnect":
            return 0, "disconnected %s" % args[1]
        assert args[:2] == ["-s", SERIAL]
        assert self.usb == "device", "acted on a non-authorised device"
        rest = args[2:]
        if rest[0] == "tcpip":
            if self.tcpip_works:
                self.listening = True
            return 0, "restarting in TCP mode port: 5555"
        cmd = rest[1]
        if cmd.startswith("cat /proc/net/tcp"):
            return 0, LISTEN if self.listening else CLOSED
        if uh.STATUS_ACTION in cmd:
            return 0, RUNNING if self.running else CRASHED
        if uh.START_ACTION in cmd:
            if self.start_works:
                self.running = True
            return 0, "Broadcast completed: result=0"
        raise AssertionError("unexpected adb call %r" % args)

    def did(self, word):
        return any(word in " ".join(c) for c in self.calls)


@pytest.fixture
def env(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text(
        "oneui-device %s 100.0.0.11 192.0.2.5 OneUI Phone -\n"
        "fireos-device FIRE-SERIAL 100.0.0.13 - Fire Tablet - usb_heal=false\n" % SERIAL
    )
    monkeypatch.setattr(uh, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(uh, "_log", lambda level, msg: None)
    notices: list[str] = []
    return {"conf": str(conf), "notices": notices, "notify": lambda t, m: notices.append(m)}


def run_pass(env, phone, alias="oneui-device", dry_run=False):
    return uh.heal_alias(
        alias, dry_run=dry_run, run=phone, conf=env["conf"], notify=env["notify"], sleep=lambda s: None
    )


# ---- pure parsing / decision ----------------------------------------------------------


def test_parse_adb_devices():
    text = "List of devices attached\nA\tdevice\nB\tunauthorized\n100.1:5555\tdevice\n"
    assert uh.parse_adb_devices(text) == {"A": "device", "B": "unauthorized", "100.1:5555": "device"}


def test_parse_status():
    assert uh.parse_status(0, RUNNING).startswith("RUNNING")
    assert uh.parse_status(0, "Broadcast completed: result=0") == ""
    assert uh.parse_status(1, "error") is None
    assert uh.parse_status(124, "timeout") is None


def test_parse_listening():
    assert uh.parse_listening(0, LISTEN) is True
    assert uh.parse_listening(0, CLOSED) is False  # 15B3 as a remote port is not a listener
    assert uh.parse_listening(1, "") is None


@pytest.mark.parametrize(
    "usb,listening,status,cool,action",
    [
        (None, None, None, True, "none"),
        ("unauthorized", None, None, True, "skip"),
        ("offline", None, None, True, "skip"),
        ("device", None, "RUNNING", True, "skip"),
        ("device", True, None, True, "skip"),
        ("device", True, "RUNNING (x)", True, "none"),
        ("device", False, "RUNNING (x)", True, "heal"),
        ("device", True, "CRASHED (x)", True, "heal"),
        ("device", True, "", True, "heal"),
        ("device", False, "", False, "skip"),
    ],
)
def test_decide(usb, listening, status, cool, action):
    assert uh.decide("oneui-device", "OneUI Phone", usb, listening, status, cool).action == action


def test_decide_steps():
    d = uh.decide("oneui-device", "OneUI Phone", "device", False, "RUNNING (x)", True)
    assert (d.tcpip, d.start) == (True, False)
    d = uh.decide("oneui-device", "OneUI Phone", "device", True, "CRASHED", True)
    assert (d.tcpip, d.start) == (False, True)


def test_decide_respects_usb_heal_flag():
    assert uh.decide("fireos-device", "Fire Tablet", "device", False, "", True, usb_heal=False).action == "skip"
    assert uh.decide("fireos-device", "Fire Tablet", "device", False, "", True, usb_heal=True).action == "heal"


# ---- full passes with a fake phone ------------------------------------------------------


def test_healthy_phone_no_action(env):
    phone = FakePhone(listening=True, running=True)
    out = run_pass(env, phone)
    assert ": none: healthy" in out
    assert not phone.did("tcpip") and not phone.did(uh.START_ACTION) and not phone.did("connect")
    assert env["notices"] == []


def test_not_on_usb_no_action(env):
    phone = FakePhone(usb=None)
    assert "not on USB" in run_pass(env, phone)
    assert phone.calls == [["devices"]]


def test_unauthorized_never_touched(env):
    phone = FakePhone(usb="unauthorized")
    out = run_pass(env, phone)
    assert "skip" in out and "not authorised" in out
    assert phone.calls == [["devices"]]


def test_usb_heal_false_never_touched(env):
    phone = FakePhone()
    assert "excluded" in run_pass(env, phone, alias="fireos-device")
    assert phone.calls == []


def test_dry_run_changes_nothing(env):
    phone = FakePhone(listening=False, running=False)
    out = run_pass(env, phone, dry_run=True)
    assert "would run: tcpip 5555, HEADLESS_START, connect" in out
    assert not phone.did("tcpip") and not phone.did(uh.START_ACTION)
    assert not os.path.exists(os.path.join(uh.STATE_DIR, "oneui-device"))


def test_full_heal_this_mornings_case(env):
    phone = FakePhone(listening=False, running=False)
    out = run_pass(env, phone)
    assert "OK" in out
    ordered = [" ".join(c) for c in phone.calls]
    i_tcpip = next(i for i, c in enumerate(ordered) if " tcpip 5555" in c)
    i_start = next(i for i, c in enumerate(ordered) if uh.START_ACTION in c)
    i_conn = next(i for i, c in enumerate(ordered) if c.startswith("connect 100.0.0.11:5555"))
    i_disc = next(i for i, c in enumerate(ordered) if c.startswith("disconnect 100.0.0.11:5555"))
    assert i_tcpip < i_start < i_disc < i_conn
    assert len(env["notices"]) == 1 and "restored" in env["notices"][0]


def test_shizuku_only_down_skips_tcpip(env):
    phone = FakePhone(listening=True, running=False)
    assert "OK" in run_pass(env, phone)
    assert not phone.did("tcpip") and phone.did(uh.START_ACTION)


def test_port_only_closed_skips_start(env):
    phone = FakePhone(listening=False, running=True)
    assert "OK" in run_pass(env, phone)
    assert phone.did("tcpip") and not phone.did(uh.START_ACTION)


def test_rate_limited_to_one_attempt_per_10_min(env):
    phone = FakePhone(listening=False, running=False, start_works=False)
    assert "FAILED" in run_pass(env, phone)
    phone.calls.clear()
    out = run_pass(env, phone)
    assert "cooldown" in out
    assert not phone.did("tcpip") and not phone.did(uh.START_ACTION)


def test_failure_notifies_once_per_streak(env, monkeypatch):
    phone = FakePhone(listening=True, running=False, start_works=False)
    assert "FAILED" in run_pass(env, phone)
    monkeypatch.setattr(uh, "cooldown_ok", lambda alias, now=None: True)
    assert "FAILED" in run_pass(env, phone)
    assert len(env["notices"]) == 1 and "FAILED" in env["notices"][0]
    # Healthy pass clears the streak; the next failure notifies again.
    phone.running = True
    run_pass(env, phone)
    phone.running = False
    run_pass(env, phone)
    assert len(env["notices"]) == 2


def test_usb_not_back_after_tcpip_fails(env):
    phone = FakePhone(listening=False, running=True, tcpip_works=False)
    out = run_pass(env, phone)
    assert "FAILED" in out and "usb not back" in out
    assert not phone.did("connect")


def test_run_alias_honours_skip_env(env, monkeypatch):
    called = []
    monkeypatch.setattr(uh, "heal_alias", lambda alias: called.append(alias))
    monkeypatch.setenv(uh.SKIP_ENV, "1")
    uh.run_alias("oneui-device")
    monkeypatch.delenv(uh.SKIP_ENV)
    uh.run_alias("oneui-device")
    assert called == ["oneui-device"]


# ---- hardening guards ------------------------------------------------------------------


def test_real_runner_replaces_invalid_utf8(monkeypatch):
    monkeypatch.setattr(uh.dev, "adb_bin", lambda: sys.executable)
    rc, out = uh.real_runner(["-c", r"import sys; sys.stdout.buffer.write(b'ok\xff\xfe\n')"], 10)
    assert rc == 0
    assert out == "ok\ufffd\ufffd\n"


@pytest.mark.parametrize(
    "exc",
    [
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ValueError("embedded null byte"),
    ],
)
def test_real_runner_catches_decode_and_value_errors(monkeypatch, exc):
    def fake_run(*args, **kwargs):
        assert kwargs.get("errors") == "replace"
        raise exc

    monkeypatch.setattr(subprocess, "run", fake_run)
    rc, out = uh.real_runner(["devices"], 10)
    assert rc == 127
    assert str(exc) in out


@pytest.mark.parametrize("bad_alias", ["../escape", "a/b", "a\\b", "", ".", "..", "a\x00b"])
def test_path_rejects_traversal_and_invalid_aliases(env, bad_alias):
    with pytest.raises(ValueError):
        uh._path(bad_alias, ".last")


@pytest.mark.parametrize("bad_now", [float("nan"), float("inf"), float("-inf"), 10**400, True, False])
def test_cooldown_and_should_notify_honor_zero_and_guard_invalid_now(env, bad_now):
    stamp = uh._path("oneui-device")
    last = uh._path("oneui-device", ".last")
    uh._write(stamp, "1000")
    uh._write(last, "fail")
    os.utime(stamp, (1000.0, 1000.0))
    os.utime(last, (1000.0, 1000.0))

    assert uh.cooldown_ok("oneui-device", now=0.0) is False
    assert uh.cooldown_ok("oneui-device", now=1000.0 + uh.COOLDOWN_SEC) is True
    assert uh.cooldown_ok("oneui-device", now=bad_now) is False

    assert uh.should_notify("oneui-device", False, now=0.0) is False
    assert uh.should_notify("oneui-device", False, now=1000.0 + uh.FAIL_RENOTIFY_SEC) is True
    assert uh.should_notify("oneui-device", False, now=bad_now) is False
    assert uh.should_notify("oneui-device", True, now=0.0) is True

    with pytest.raises(ValueError):
        uh.cooldown_ok("../escape", now=bad_now)


def test_write_atomic_cleans_tmp_on_fdopen_and_replace_errors(tmp_path, monkeypatch):
    target = tmp_path / "state" / "oneui-device.last"
    uh._write(str(target), "ok")
    assert uh._read(str(target)) == "ok"
    assert [p for p in target.parent.iterdir() if p.name.endswith(".tmp")] == []

    closed_fds: list[int] = []
    real_close = os.close

    def tracking_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    created_fds: list[int] = []
    real_mkstemp = uh.tempfile.mkstemp

    def tracking_mkstemp(*args, **kwargs):
        fd, name = real_mkstemp(*args, **kwargs)
        created_fds.append(fd)
        return fd, name

    monkeypatch.setattr(os, "close", tracking_close)
    monkeypatch.setattr(uh.tempfile, "mkstemp", tracking_mkstemp)

    def fail_fdopen(*args, **kwargs):
        raise OSError("fdopen failed")

    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    uh._write(str(target), "fail")
    assert uh._read(str(target)) == "ok"
    assert created_fds and created_fds[0] in closed_fds
    assert [p for p in target.parent.iterdir() if p.name.endswith(".tmp")] == []

    monkeypatch.undo()

    def fail_replace(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)
    uh._write(str(target), "fail")
    assert uh._read(str(target)) == "ok"
    assert [p for p in target.parent.iterdir() if p.name.endswith(".tmp")] == []


def test_write_bare_relative_path_and_read_invalid_utf8(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    uh._write("state.last", "fail")
    assert (tmp_path / "state.last").read_text(encoding="utf-8") == "fail"
    assert [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []

    raw = tmp_path / "raw.last"
    raw.write_bytes(b"fail\xff\xfe\n")
    assert uh._read(str(raw)) == "fail\ufffd\ufffd"
    assert uh._read("bad\x00path") == ""


@pytest.mark.parametrize("start_works,expected_last", [(True, "ok"), (False, "fail")])
def test_heal_alias_writes_last_when_notify_raises(env, monkeypatch, start_works, expected_last):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(uh, "_log", lambda level, msg: logs.append((level, msg)))
    phone = FakePhone(listening=True, running=False, start_works=start_works)

    def boom(topic, msg):
        raise RuntimeError("notify down")

    out = uh.heal_alias("oneui-device", run=phone, conf=env["conf"], notify=boom, sleep=lambda s: None)
    assert ("OK" if start_works else "FAILED") in out
    assert uh._read(uh._path("oneui-device", ".last")) == expected_last
    assert any("notify error: notify down" in msg for _, msg in logs)


def test_heal_alias_skips_when_state_dir_unwritable(env, tmp_path, monkeypatch):
    logs: list[tuple[int, str]] = []
    monkeypatch.setattr(uh, "_log", lambda level, msg: logs.append((level, msg)))
    blocker = tmp_path / "state-file"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(uh, "STATE_DIR", str(blocker))
    phone = FakePhone(listening=True, running=False)
    out = run_pass(env, phone)
    assert "skip:" in out
    assert "state/lock unavailable" in out
    assert not phone.did(uh.START_ACTION)
    assert any("state/lock error" in msg for _, msg in logs)


def test_mac_reaches_uses_context_manager_and_catches_value_overflow(monkeypatch):
    events: list[str] = []

    class FakeConn:
        def __enter__(self):
            events.append("enter")
            return self

        def __exit__(self, exc_type, exc, tb):
            events.append("exit")
            return False

    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: FakeConn())
    assert uh.mac_reaches("100.0.0.11") is True
    assert events == ["enter", "exit"]

    for exc in (ValueError("bad address"), OverflowError("timeout overflow")):
        monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None, e=exc: (_ for _ in ()).throw(e))
        assert uh.mac_reaches("100.0.0.11") is False


def test_main_returns_2_on_devices_conf_errors_and_130_on_interrupt(monkeypatch, capsys):
    monkeypatch.setattr(uh.dev, "iter_devices_conf", lambda *a, **kw: (_ for _ in ()).throw(OSError("no conf")))
    assert uh.main([]) == 2
    assert "no conf" in capsys.readouterr().err

    monkeypatch.setattr(uh.dev, "iter_devices_conf", lambda *a, **kw: (_ for _ in ()).throw(ValueError("bad conf")))
    assert uh.main([]) == 2
    assert "bad conf" in capsys.readouterr().err

    monkeypatch.setattr(uh.dev, "iter_devices_conf", lambda *a, **kw: (_ for _ in ()).throw(OSError("no conf")))
    assert uh.main(["oneui-device"]) == 2
    assert "no conf" in capsys.readouterr().err

    monkeypatch.setattr(uh.dev, "iter_devices_conf", lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert uh.main([]) == 130
