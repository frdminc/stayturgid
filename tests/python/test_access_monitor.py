"""Unit tests for control/bin/access_monitor.py — the debounce/parse logic."""

import os
import runpy
import stat
import subprocess
import sys
import types

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "mac"))
import access_monitor as am


def test_read_devices(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("# gen\noneui-device RFCX 100.1 192.1\nstock-android-device 3526 100.2 -\nbad\n")
    rows = list(am.read_devices(str(conf)))
    assert rows == [("oneui-device", "100.1", "192.1"), ("stock-android-device", "100.2", "-")]


def test_state_roundtrip(tmp_path):
    sf = str(tmp_path / "oneui-device")
    assert am.read_state(sf) == 0  # missing => 0
    am.write_state(sf, 3)
    assert am.read_state(sf) == 3
    (tmp_path / "junk").write_text("notanumber")
    assert am.read_state(str(tmp_path / "junk")) == 0


def test_recovery_notifies_once_and_resets(tmp_path, monkeypatch):
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": "adb:100.1:5555")
    logs, notifs = [], []
    monkeypatch.setattr(am, "_access_log", lambda _level, message: logs.append(message))
    monkeypatch.setattr(am, "notify", lambda *a, **k: notifs.append(a))

    sf = os.path.join(str(tmp_path), "oneui-device")
    am.write_state(sf, 3)  # was in outage past the limit
    am.check_device("oneui-device", "100.1", "192.1", alert_on_offline=True)
    assert am.read_state(sf) == 0
    assert len(notifs) == 1 and "reachable again" in notifs[0][1]


def test_outage_alerts_only_at_limit_when_opted_in(tmp_path, monkeypatch):
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": None)
    monkeypatch.setattr(am, "tcp_open", lambda h, p, timeout=5: False)
    notifs = []
    monkeypatch.setattr(am, "_access_log", lambda *_: None)
    monkeypatch.setattr(am, "notify", lambda *a, **k: notifs.append(a))

    # run 1: fails=1, no alert; run 2: fails=2 == limit, one alert; run 3: no repeat
    am.check_device("oneui-device", "100.1", "192.1", alert_on_offline=True)
    assert not notifs
    am.check_device("oneui-device", "100.1", "192.1", alert_on_offline=True)
    assert len(notifs) == 1 and "LOST" in notifs[0][0]
    am.check_device("oneui-device", "100.1", "192.1", alert_on_offline=True)
    assert len(notifs) == 1, "no repeat alert per run during a sustained outage"


def test_opportunistic_default_does_not_page_on_offline_or_recovery(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device USB1 100.1 192.1 OneUI -\n")
    monkeypatch.setattr(am, "CONF", str(conf))
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(str(tmp_path / "state"), exist_ok=True)
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": None)
    monkeypatch.setattr(am, "tcp_open", lambda h, p, timeout=5: False)
    notifs = []
    monkeypatch.setattr(am, "_access_log", lambda *_: None)
    monkeypatch.setattr(am, "notify", lambda *a, **k: notifs.append(a))

    am.check_device("oneui-device", "100.1", "192.1")
    am.check_device("oneui-device", "100.1", "192.1")
    assert notifs == []
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": "adb:100.1:5555")
    am.check_device("oneui-device", "100.1", "192.1")
    assert notifs == []
    assert am.read_state(os.path.join(str(tmp_path / "state"), "oneui-device")) == 0


def test_conf_flag_opts_in_to_offline_alert(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device USB1 100.1 192.1 OneUI - alert_on_offline=true\n")
    monkeypatch.setattr(am, "CONF", str(conf))
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(str(tmp_path / "state"), exist_ok=True)
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": None)
    monkeypatch.setattr(am, "tcp_open", lambda h, p, timeout=5: False)
    notifs = []
    monkeypatch.setattr(am, "_access_log", lambda *_: None)
    monkeypatch.setattr(am, "notify", lambda *a, **k: notifs.append(a))

    am.check_device("oneui-device", "100.1", "192.1")
    am.check_device("oneui-device", "100.1", "192.1")
    assert len(notifs) == 1 and "LOST" in notifs[0][0]


def test_ssh_fallback_when_adb_down(tmp_path, monkeypatch):
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": None)
    seen = {}
    monkeypatch.setattr(am, "tcp_open", lambda h, p, timeout=5: seen.setdefault("hp", (h, p)) or True)
    monkeypatch.setattr(am, "_access_log", lambda *_: None)
    monkeypatch.setattr(am, "notify", lambda *a, **k: None)
    am.check_device("oneui-device", "100.1", "192.1")
    assert seen["hp"] == ("100.1", am.SSH_PORT)  # probes the Tailscale ip:8022
    assert am.read_state(os.path.join(str(tmp_path), "oneui-device")) == 0


def test_adb_reachable_passes_safe_subprocess_kwargs_and_handles_none_stdout(monkeypatch):
    calls = []

    def fake_run(args, **kw):
        calls.append((args, kw))
        return types.SimpleNamespace(stdout=None)

    monkeypatch.setattr(am.subprocess, "run", fake_run)
    monkeypatch.setattr(am, "_access_log", lambda *_: None)

    assert am.adb_reachable(["100.1:5555"], "SER1") is None
    assert len(calls) == 2
    assert calls[0][0] == [am.ADB, "devices"]
    assert calls[1][0] == [am.ADB, "connect", "100.1:5555"]
    for _args, kw in calls:
        assert kw["encoding"] == "utf-8"
        assert kw["errors"] == "replace"
        assert kw["check"] is False
        assert kw["capture_output"] is True
        assert kw["text"] is True


@pytest.mark.parametrize(
    "exc",
    [
        OSError("exec failed"),
        subprocess.TimeoutExpired(cmd="adb", timeout=15),
        subprocess.SubprocessError("sub failed"),
        ValueError("bad arg"),
        OverflowError("overflow"),
    ],
)
def test_adb_reachable_catches_subprocess_exceptions(monkeypatch, exc):
    def fake_run(args, **kw):
        raise exc

    monkeypatch.setattr(am.subprocess, "run", fake_run)
    monkeypatch.setattr(am, "_access_log", lambda *_: None)

    assert am.adb_reachable(["100.1:5555"], "SER1") is None


def test_adb_reachable_connect_exception_falls_through_to_next_addr(monkeypatch):
    def fake_run(args, **kw):
        if args[1] == "devices":
            return types.SimpleNamespace(stdout="List of devices attached\n")
        if args[2] == "192.1:5555":
            raise ValueError("bad connect")
        return types.SimpleNamespace(stdout="connected to 100.1:5555\n")

    monkeypatch.setattr(am.subprocess, "run", fake_run)
    monkeypatch.setattr(am, "_identity_ok", lambda addr, serial: addr == "100.1:5555")
    monkeypatch.setattr(am, "_access_log", lambda *_: None)

    assert am.adb_reachable(["192.1:5555", "100.1:5555"], "SER1") == "adb:100.1:5555"


@pytest.mark.parametrize(
    "bad_addr",
    [
        "",
        "-e",
        "--help",
        "100.1:5555\nextra",
        "100.1:5555 extra",
        "100.1:5555\tdevice",
        "100.1:5555\r",
        "100.1:5555\x00",
        "100.1:5555\x1f",
        "100.1:5555\x7f",
        "100.1:5555\x85",
        None,
    ],
)
def test_adb_reachable_skips_invalid_addrs_before_connect(monkeypatch, bad_addr):
    connect_calls = []
    warnings = []

    def fake_run(args, **kw):
        if args[1] == "devices":
            return types.SimpleNamespace(stdout="%s\tdevice\n" % (bad_addr,))
        connect_calls.append(args[2])
        return types.SimpleNamespace(stdout="connected to %s\n" % args[2])

    checked_addrs = []
    monkeypatch.setattr(am.subprocess, "run", fake_run)
    monkeypatch.setattr(am, "_identity_ok", lambda addr, serial: checked_addrs.append(addr) or True)
    monkeypatch.setattr(am, "_access_log", lambda level, msg: warnings.append((level, msg)))

    assert am.adb_reachable([bad_addr, "100.2:5555"], "SER1") == "adb:100.2:5555"
    assert connect_calls == ["100.2:5555"]
    assert checked_addrs == ["100.2:5555"]
    assert warnings and warnings[0][0] == am.WARNING


@pytest.mark.parametrize("bad_port", [True, False, 0, -1, 65536, "8022", 8022.0])
def test_tcp_open_rejects_invalid_port(monkeypatch, bad_port):
    monkeypatch.setattr(
        am.socket,
        "create_connection",
        lambda *_a, **_k: pytest.fail("create_connection should not be called"),
    )
    assert am.tcp_open("100.1", bad_port) is False


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.1, float("nan"), float("inf"), float("-inf"), "5", 10**400],
)
def test_tcp_open_rejects_invalid_timeout(monkeypatch, bad_timeout):
    monkeypatch.setattr(
        am.socket,
        "create_connection",
        lambda *_a, **_k: pytest.fail("create_connection should not be called"),
    )
    assert am.tcp_open("100.1", 8022, timeout=bad_timeout) is False


def test_tcp_open_caps_timeout_and_connects(monkeypatch):
    seen = []

    class _DummyConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_create_connection(addr, timeout=None):
        seen.append((addr, timeout))
        return _DummyConn()

    monkeypatch.setattr(am.socket, "create_connection", fake_create_connection)
    assert am.tcp_open("100.1", 8022, timeout=99999.0) is True
    assert am.tcp_open("100.1", 8022, timeout=2.5) is True
    assert seen == [(("100.1", 8022), 3600.0), (("100.1", 8022), 2.5)]


@pytest.mark.parametrize("exc", [OSError("refused"), ValueError("nul host"), OverflowError("overflow")])
def test_tcp_open_catches_connection_errors(monkeypatch, exc):
    def fake_create_connection(_addr, timeout=None):
        raise exc

    monkeypatch.setattr(am.socket, "create_connection", fake_create_connection)
    assert am.tcp_open("100.1", 8022, timeout=1) is False


def test_read_devices_fallback_decodes_utf8_with_replace(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "stayturgid_device", None)
    conf = tmp_path / "devices.conf"
    conf.write_bytes(b"# comment \xff\noneui-device USB1 100.1 192.1\nstock USB2 100.2 -\n")
    rows = list(am.read_devices(str(conf)))
    assert rows == [("oneui-device", "100.1", "192.1"), ("stock", "100.2", "-")]


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"   \n",
        b"-1",
        b"-42",
        b"\xff\xfe3",
        "٣".encode("utf-8"),
        "3\u00a0".encode("utf-8"),
        b"1" * 100,
        b" " * 64 + b"3",
    ],
)
def test_read_state_rejects_invalid_negative_non_ascii_and_oversized(tmp_path, raw):
    sf = tmp_path / "state"
    sf.write_bytes(raw)
    assert am.read_state(str(sf)) == 0


def test_read_state_parses_valid_ascii_and_handles_oserror(tmp_path, monkeypatch):
    sf = tmp_path / "state"
    sf.write_bytes(b"  7\n")
    assert am.read_state(str(sf)) == 7
    sf.write_bytes(b"0")
    assert am.read_state(str(sf)) == 0

    def raise_oserror(*_a, **_k):
        raise OSError("unreadable")

    monkeypatch.setattr("builtins.open", raise_oserror)
    assert am.read_state(str(sf)) == 0


def test_write_state_is_atomic_with_0600_mode(tmp_path, monkeypatch):
    sf = tmp_path / "oneui-device"
    real_mkstemp = am.tempfile.mkstemp
    mkstemp_calls = []

    def spy_mkstemp(**kw):
        mkstemp_calls.append(kw)
        return real_mkstemp(**kw)

    monkeypatch.setattr(am.tempfile, "mkstemp", spy_mkstemp)
    am.write_state(str(sf), 5)

    assert mkstemp_calls == [
        {"prefix": "oneui-device.", "suffix": ".tmp", "dir": str(tmp_path)},
    ]
    assert sf.read_text(encoding="utf-8") == "5"
    assert stat.S_IMODE(os.stat(sf).st_mode) == 0o600
    assert list(tmp_path.glob("*.tmp")) == []


def test_write_state_fchmod_error_closes_fd_and_cleans_tmp(tmp_path, monkeypatch):
    sf = tmp_path / "dev"
    sf.write_text("2", encoding="utf-8")
    real_mkstemp = am.tempfile.mkstemp
    real_close = os.close
    created_fds = []
    closed_fds = []

    def spy_mkstemp(**kw):
        fd, path = real_mkstemp(**kw)
        created_fds.append(fd)
        return fd, path

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def fail_fchmod(_fd, _mode):
        raise OSError("fchmod denied")

    monkeypatch.setattr(am.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(am.os, "fchmod", fail_fchmod)
    monkeypatch.setattr(am.os, "close", spy_close)

    am.write_state(str(sf), 9)
    assert created_fds and closed_fds == created_fds
    assert sf.read_text(encoding="utf-8") == "2"
    assert list(tmp_path.glob("*.tmp")) == []


def test_write_state_fdopen_error_closes_fd_and_cleans_tmp(tmp_path, monkeypatch):
    sf = tmp_path / "dev"
    sf.write_text("2", encoding="utf-8")
    real_mkstemp = am.tempfile.mkstemp
    real_close = os.close
    created_fds = []
    closed_fds = []

    def spy_mkstemp(**kw):
        fd, path = real_mkstemp(**kw)
        created_fds.append(fd)
        return fd, path

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def fail_fdopen(*_a, **_k):
        raise OSError("fdopen failed")

    monkeypatch.setattr(am.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(am.os, "fdopen", fail_fdopen)
    monkeypatch.setattr(am.os, "close", spy_close)

    am.write_state(str(sf), 9)
    assert created_fds and closed_fds == created_fds
    assert sf.read_text(encoding="utf-8") == "2"
    assert list(tmp_path.glob("*.tmp")) == []


def test_write_state_fdopen_value_error_closes_fd_cleans_tmp_and_raises(tmp_path, monkeypatch):
    sf = tmp_path / "dev"
    real_mkstemp = am.tempfile.mkstemp
    real_close = os.close
    created_fds = []
    closed_fds = []

    def spy_mkstemp(**kw):
        fd, path = real_mkstemp(**kw)
        created_fds.append(fd)
        return fd, path

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def fail_fdopen(*_a, **_k):
        raise ValueError("bad mode")

    monkeypatch.setattr(am.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(am.os, "fdopen", fail_fdopen)
    monkeypatch.setattr(am.os, "close", spy_close)

    with pytest.raises(ValueError):
        am.write_state(str(sf), 9)
    assert created_fds and closed_fds == created_fds
    assert not sf.exists()
    assert list(tmp_path.glob("*.tmp")) == []


def test_write_state_replace_error_cleans_tmp_and_is_non_fatal(tmp_path, monkeypatch):
    sf = tmp_path / "dev"
    sf.write_text("4", encoding="utf-8")

    def fail_replace(_src, _dst):
        raise OSError("replace failed")

    monkeypatch.setattr(am.os, "replace", fail_replace)
    am.write_state(str(sf), 9)
    assert sf.read_text(encoding="utf-8") == "4"
    assert list(tmp_path.glob("*.tmp")) == []


def test_write_state_missing_parent_is_non_fatal(tmp_path):
    am.write_state(str(tmp_path / "missing" / "dev"), 3)


@pytest.mark.parametrize("bad_name", ["", ".", "..", "a/b", "../escape", "a\\b", "bad\x00name"])
def test_check_device_rejects_unsafe_name(tmp_path, monkeypatch, bad_name):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setattr(am, "STATE_DIR", str(state_dir))
    logs = []
    monkeypatch.setattr(am, "_access_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(am, "read_state", lambda _p: pytest.fail("read_state must not be called"))
    monkeypatch.setattr(am, "adb_reachable", lambda *_a, **_k: pytest.fail("adb_reachable must not be called"))
    monkeypatch.setattr(am, "tcp_open", lambda *_a, **_k: pytest.fail("tcp_open must not be called"))
    monkeypatch.setattr(am, "write_state", lambda *_a, **_k: pytest.fail("write_state must not be called"))

    am.check_device(bad_name, "100.1", "192.1", alert_on_offline=True)
    assert logs and logs[0][0] == am.WARNING
    assert list(tmp_path.iterdir()) == [state_dir]
    assert list(state_dir.iterdir()) == []


def test_check_device_isolates_notify_and_stats_errors_on_recovery(tmp_path, monkeypatch):
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(am, "_usb_serial", lambda _name: "SER1")
    monkeypatch.setattr(am, "adb_reachable", lambda _addrs, usb_serial="-": "adb:100.1:5555")
    logs = []
    events = []
    monkeypatch.setattr(am, "_access_log", lambda level, msg: logs.append((level, msg)))

    def fail_notify(*_a, **_k):
        raise RuntimeError("hermes down")

    class _BadStats:
        @staticmethod
        def record_event(*args, **kwargs):
            events.append((args, kwargs))
            raise RuntimeError("stats down")

    monkeypatch.setattr(am, "notify", fail_notify)
    monkeypatch.setattr(am, "stats", _BadStats)

    sf = tmp_path / "oneui-device"
    am.write_state(str(sf), 3)
    am.check_device("oneui-device", "100.1", "192.1", alert_on_offline=True)

    assert am.read_state(str(sf)) == 0
    assert events == [(("device_status", "oneui-device"), {"status": "online"})]
    warnings = [msg for level, msg in logs if level == am.WARNING]
    assert any("notify failed" in msg for msg in warnings)
    assert any("stats.record_event failed" in msg for msg in warnings)


def test_check_device_isolates_notify_and_stats_errors_on_offline_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path))
    monkeypatch.setattr(am, "_usb_serial", lambda _name: "SER1")
    monkeypatch.setattr(am, "adb_reachable", lambda _addrs, usb_serial="-": None)
    monkeypatch.setattr(am, "tcp_open", lambda _h, _p, timeout=5: False)
    logs = []
    events = []
    monkeypatch.setattr(am, "_access_log", lambda level, msg: logs.append((level, msg)))

    def fail_notify(*_a, **_k):
        raise RuntimeError("hermes down")

    class _BadStats:
        @staticmethod
        def record_event(*args, **kwargs):
            events.append((args, kwargs))
            raise RuntimeError("stats down")

    monkeypatch.setattr(am, "notify", fail_notify)
    monkeypatch.setattr(am, "stats", _BadStats)

    sf = tmp_path / "oneui-device"
    am.write_state(str(sf), 1)
    am.check_device("oneui-device", "100.1", "192.1", alert_on_offline=True)

    assert am.read_state(str(sf)) == 2
    assert events == [(("device_status", "oneui-device"), {"status": "offline"})]
    warnings = [msg for level, msg in logs if level == am.WARNING]
    assert any("notify failed" in msg for msg in warnings)
    assert any("stats.record_event failed" in msg for msg in warnings)


def test_main_continues_checking_later_devices_when_notify_and_stats_fail(tmp_path, monkeypatch):
    fake_adb = tmp_path / "adb"
    fake_adb.write_text("", encoding="utf-8")
    conf = tmp_path / "devices.conf"
    conf.write_text(
        "dev1 USB1 100.1 - OneUI - alert_on_offline=true\ndev2 USB2 100.2 - OneUI - alert_on_offline=true\n",
        encoding="utf-8",
    )
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    am.write_state(str(state_dir / "dev1"), 3)
    am.write_state(str(state_dir / "dev2"), 3)

    monkeypatch.setattr(am, "ADB", str(fake_adb))
    monkeypatch.setattr(am, "CONF", str(conf))
    monkeypatch.setattr(am, "ROOT", str(tmp_path))
    monkeypatch.setattr(am, "STATE_DIR", str(state_dir))
    monkeypatch.setattr(am, "trim_log", lambda *_a, **_k: (0, 0))
    monkeypatch.setattr(am, "adb_reachable", lambda addrs, usb_serial="-": "adb:%s" % addrs[0])
    monkeypatch.setattr(am, "_access_log", lambda *_: None)

    def fail_notify(*_a, **_k):
        raise RuntimeError("notify boom")

    class _BadStats:
        @staticmethod
        def record_event(*_a, **_k):
            raise RuntimeError("stats boom")

    monkeypatch.setattr(am, "notify", fail_notify)
    monkeypatch.setattr(am, "stats", _BadStats)

    assert am.main() == 0
    assert am.read_state(str(state_dir / "dev1")) == 0
    assert am.read_state(str(state_dir / "dev2")) == 0


def test_main_returns_nonzero_when_state_dir_makedirs_fails(tmp_path, monkeypatch, capsys):
    fake_adb = tmp_path / "adb"
    fake_adb.write_text("", encoding="utf-8")
    conf = tmp_path / "devices.conf"
    conf.write_text("dev1 USB1 100.1 -\n", encoding="utf-8")
    logs = []

    monkeypatch.setattr(am, "ADB", str(fake_adb))
    monkeypatch.setattr(am, "CONF", str(conf))
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(am, "_access_log", lambda level, msg: logs.append((level, msg)))

    def fail_makedirs(*_a, **_k):
        raise OSError("permission denied")

    monkeypatch.setattr(am.os, "makedirs", fail_makedirs)
    assert am.main() == 1
    assert any(level == am.WARNING and "permission denied" in msg for level, msg in logs)
    assert "permission denied" in capsys.readouterr().err


def test_main_handles_trim_log_oserror_and_continues(tmp_path, monkeypatch, capsys):
    fake_adb = tmp_path / "adb"
    fake_adb.write_text("", encoding="utf-8")
    conf = tmp_path / "devices.conf"
    conf.write_text("dev1 USB1 100.1 -\n", encoding="utf-8")
    checked = []
    logs = []

    monkeypatch.setattr(am, "ADB", str(fake_adb))
    monkeypatch.setattr(am, "CONF", str(conf))
    monkeypatch.setattr(am, "ROOT", str(tmp_path))
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(am, "_access_log", lambda level, msg: logs.append((level, msg)))
    monkeypatch.setattr(am, "check_device", lambda name, ts_ip, lan_ip: checked.append((name, ts_ip, lan_ip)))

    def fail_trim(*_a, **_k):
        raise OSError("read-only fs")

    monkeypatch.setattr(am, "trim_log", fail_trim)
    assert am.main() == 0
    assert checked == [("dev1", "100.1", "-")]
    assert any(level == am.WARNING and "read-only fs" in msg for level, msg in logs)
    assert "read-only fs" in capsys.readouterr().err


def test_main_returns_130_on_keyboard_interrupt(tmp_path, monkeypatch):
    fake_adb = tmp_path / "adb"
    fake_adb.write_text("", encoding="utf-8")
    conf = tmp_path / "devices.conf"
    conf.write_text("dev1 USB1 100.1 -\n", encoding="utf-8")

    monkeypatch.setattr(am, "ADB", str(fake_adb))
    monkeypatch.setattr(am, "CONF", str(conf))
    monkeypatch.setattr(am, "ROOT", str(tmp_path))
    monkeypatch.setattr(am, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(am, "trim_log", lambda *_a, **_k: (0, 0))

    def interrupt(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(am, "check_device", interrupt)
    assert am.main() == 130


def test_dunder_main_exits_130_on_keyboard_interrupt(monkeypatch):
    def interrupt(_path):
        raise KeyboardInterrupt

    monkeypatch.setattr(os.path, "exists", interrupt)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(am.__file__, run_name="__main__")
    assert excinfo.value.code == 130
