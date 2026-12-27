"""Unit tests for control/bin/check_fleet_health.py (no device required)."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "bin"))

import check_fleet_health as cfh


def test_latest_per_host(tmp_path):
    log = tmp_path / "fleet-health.log"
    log.write_text(
        "2026-07-09 10:00:00  oneui-device via adb:1.2.3.4:5555: sshd=ok issues=none\n"
        "2026-07-09 10:05:00  oneui-device via adb:1.2.3.4:5555: sshd=ok issues=watchdog_stale\n"
        "2026-07-09 10:05:01  stock-android-device via adb:2.2.2.2:5555: sshd=ok issues=none\n"
        "2026-07-09 10:06:00  fireos-device unreachable — skip soft health (see access-monitor)\n"
    )
    since = dt.datetime(2026, 7, 9, 9, 0, 0)
    latest = cfh.latest_per_host(log, since)
    assert "watchdog_stale" in latest["oneui-device"][1]
    assert "issues=none" in latest["stock-android-device"][1]
    assert "fireos-device" not in latest


def test_latest_per_host_accepts_severity_column(tmp_path):
    log = tmp_path / "fleet-health.log"
    log.write_text(
        "2026-07-13 12:55:00  INFO oneui-device via adb:1.2.3.4:5555: "
        "sshd=ok issues=watchdog_stale\n"
        "2026-07-13 12:55:01  INFO stock-android-device via adb:2.2.2.2:5555: "
        "sshd=ok issues=none\n"
    )

    latest = cfh.latest_per_host(log, dt.datetime(2026, 7, 13, 12, 0, 0))

    assert set(latest) == {"oneui-device", "stock-android-device"}
    assert "watchdog_stale" in latest["oneui-device"][1]


def test_access_host_accepts_severity_column():
    line = "2026-07-13 12:22:51  WARNING fireos-device unreachable on all paths (consecutive: 2)"
    assert cfh.host_from_access_line(line) == "fireos-device"


def test_issues_from_rest():
    assert cfh.issues_from_rest("sshd=ok issues=none") == []
    assert cfh.issues_from_rest("issues=watchdog_stale,repair_stale") == [
        "watchdog_stale",
        "repair_stale",
    ]


def test_main_reports_problems(tmp_path, monkeypatch, capsys):
    log = tmp_path / "logs" / "fleet-health.log"
    log.parent.mkdir(parents=True)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log.write_text("%s  oneui-device via adb:1.2.3.4:5555: sshd=ok watchdog_age=9 issues=watchdog_stale\n" % now)
    state = tmp_path / "state" / "fleet-health"
    state.mkdir(parents=True)
    (state / "oneui-device").write_text("3")
    monkeypatch.setattr(cfh, "LOG", log)
    monkeypatch.setattr(cfh, "STATE_DIR", state)
    monkeypatch.setattr(cfh, "ACCESS_LOG", tmp_path / "missing-access.log")
    rc = cfh.main(["--hours", "24"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "PROBLEMS" in out
    assert "watchdog_stale" in out


def test_main_ok_with_stale_access_lost(tmp_path, monkeypatch, capsys):
    """Recovered host: old access LOST must not fail triage or make health."""
    log = tmp_path / "logs" / "fleet-health.log"
    access = tmp_path / "logs" / "access-monitor.log"
    log.parent.mkdir(parents=True)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # Within the default --hours window (relative, not a hard-coded date).
    old = (dt.datetime.now() - dt.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    log.write_text("%s  oneui-device via adb:1.2.3.4:5555: sshd=ok issues=none\n" % now)
    access.write_text("%s  oneui-device unreachable on all paths (consecutive: 2)\n" % old)
    state = tmp_path / "state" / "fleet-health"
    state.mkdir(parents=True)
    (state / "oneui-device").write_text("0")
    monkeypatch.setattr(cfh, "LOG", log)
    monkeypatch.setattr(cfh, "STATE_DIR", state)
    monkeypatch.setattr(cfh, "ACCESS_LOG", access)
    rc = cfh.main(["--hours", "24"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK" in out
    assert "resolved access-monitor" in out


def test_soft_issue_still_resolves_old_access_loss(tmp_path, monkeypatch, capsys):
    log = tmp_path / "logs" / "fleet-health.log"
    access = tmp_path / "logs" / "access-monitor.log"
    log.parent.mkdir(parents=True)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    old = (dt.datetime.now() - dt.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    log.write_text("%s  INFO oneui-device via adb:1.2.3.4:5555: sshd=ok issues=watchdog_stale\n" % now)
    access.write_text("%s  WARNING oneui-device unreachable on all paths (consecutive: 2)\n" % old)
    state = tmp_path / "state" / "fleet-health"
    state.mkdir(parents=True)
    (state / "oneui-device").write_text("3")
    monkeypatch.setattr(cfh, "LOG", log)
    monkeypatch.setattr(cfh, "STATE_DIR", state)
    monkeypatch.setattr(cfh, "ACCESS_LOG", access)

    rc = cfh.main(["--hours", "24"])

    assert rc == 1
    out = capsys.readouterr().out
    assert "resolved access-monitor" in out
    assert "recent access-monitor LOST" not in out


def test_main_fails_access_lost_when_host_not_ok(tmp_path, monkeypatch, capsys):
    log = tmp_path / "logs" / "fleet-health.log"
    access = tmp_path / "logs" / "access-monitor.log"
    log.parent.mkdir(parents=True)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log.write_text("%s  stock-android-device via adb:1.2.3.4:5555: sshd=ok issues=none\n" % now)
    access.write_text(
        "%s  oneui-device unreachable on all paths (consecutive: 2)\n" % dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    state = tmp_path / "state" / "fleet-health"
    state.mkdir(parents=True)
    (state / "stock-android-device").write_text("0")
    monkeypatch.setattr(cfh, "LOG", log)
    monkeypatch.setattr(cfh, "STATE_DIR", state)
    monkeypatch.setattr(cfh, "ACCESS_LOG", access)
    rc = cfh.main(["--hours", "24"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "PROBLEMS" in out
    assert "oneui-device unreachable" in out


def test_main_ok(tmp_path, monkeypatch, capsys):
    log = tmp_path / "logs" / "fleet-health.log"
    log.parent.mkdir(parents=True)
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log.write_text("%s  oneui-device via adb:1.2.3.4:5555: sshd=ok issues=none\n" % now)
    state = tmp_path / "state" / "fleet-health"
    state.mkdir(parents=True)
    (state / "oneui-device").write_text("0")
    monkeypatch.setattr(cfh, "LOG", log)
    monkeypatch.setattr(cfh, "STATE_DIR", state)
    monkeypatch.setattr(cfh, "ACCESS_LOG", tmp_path / "missing-access.log")
    rc = cfh.main(["--hours", "24"])
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def test_summarize_device_errors_groups_and_classifies():
    now = dt.datetime.now()
    entries = [
        (now - dt.timedelta(minutes=3), "stock-android-device", "watchdog failed"),
        (now - dt.timedelta(minutes=2), "stock-android-device", "watchdog   failed"),
        (now - dt.timedelta(minutes=1), "oneui-device", "bridge unavailable"),
        (now - dt.timedelta(minutes=1), "fireos-device", "old failure"),
    ]
    summary = cfh.summarize_device_errors(entries, {"oneui-device"}, {"stock-android-device"})
    assert summary["active"][0][0] == "oneui-device: bridge unavailable"
    assert summary["active"][0][1] == 1
    assert summary["recovered"][0][0] == "stock-android-device: watchdog failed"
    assert summary["recovered"][0][1] == 2
    assert summary["historical"][0][0] == "fireos-device: old failure"


def test_main_groups_recovered_device_errors(tmp_path, monkeypatch, capsys):
    log = tmp_path / "logs" / "fleet-health.log"
    errors = tmp_path / "logs" / "errors.log"
    log.parent.mkdir(parents=True)
    now = dt.datetime.now()
    stamp = now.strftime("%Y-%m-%d %H:%M:%S")
    old = (now - dt.timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
    log.write_text(
        "%s  oneui-device via adb:1.2.3.4:5555: sshd=ok issues=none\n"
        "%s  fireos-device via adb:2.2.2.2:5555: sshd=ok issues=watchdog_stale\n" % (stamp, stamp)
    )
    errors.write_text(
        "%s  ERR oneui-device: %s [watchdog] transient failure\n"
        "%s  ERR oneui-device: %s [watchdog] transient failure\n" % (old, old, stamp, stamp)
    )
    state = tmp_path / "state" / "fleet-health"
    state.mkdir(parents=True)
    (state / "oneui-device").write_text("0")
    (state / "fireos-device").write_text("3")
    monkeypatch.setattr(cfh, "LOG", log)
    monkeypatch.setattr(cfh, "ERROR_LOG", errors)
    monkeypatch.setattr(cfh, "STATE_DIR", state)
    monkeypatch.setattr(cfh, "ACCESS_LOG", tmp_path / "missing-access.log")

    assert cfh.main(["--hours", "24"]) == 1
    out = capsys.readouterr().out
    assert "recovered device errors" in out
    assert "oneui-device: [watchdog] transient failure (x2" in out
    assert out.count("transient failure") == 1


@pytest.mark.parametrize("bad_hours", ["0", "-1", "nan", "inf", "1e12"])
def test_main_rejects_invalid_hours_before_touching_logs(monkeypatch, capsys, bad_hours):
    def _fail_is_file(self):
        raise AssertionError("LOG.is_file() should not be called for invalid --hours")

    monkeypatch.setattr(Path, "is_file", _fail_is_file)
    assert cfh.main(["--hours", bad_hours]) == 2
    err = capsys.readouterr().err
    assert "invalid --hours" in err


def test_cutoff_rejects_bool_and_non_finite():
    with pytest.raises(ValueError):
        cfh._cutoff(True)
    with pytest.raises(ValueError):
        cfh._cutoff(False)
    with pytest.raises(ValueError):
        cfh._cutoff(float("-inf"))
    assert isinstance(cfh._cutoff(cfh._MAX_HOURS), dt.datetime)


@pytest.mark.parametrize("bad_hours", [0, -1, float("nan"), float("inf"), float("-inf"), 1e12, True])
def test_readers_return_empty_on_invalid_hours(tmp_path, monkeypatch, bad_hours):
    access = tmp_path / "access-monitor.log"
    errors = tmp_path / "errors.log"
    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    access.write_text(f"{stamp}  oneui-device LOST\n")
    errors.write_text(f"{stamp}  ERR oneui-device: boom\n")
    monkeypatch.setattr(cfh, "ACCESS_LOG", access)
    monkeypatch.setattr(cfh, "ERROR_LOG", errors)

    assert cfh.recent_access_lost(bad_hours) == []
    assert cfh._read_device_error_entries(bad_hours) == []


def test_main_handles_log_stat_error(tmp_path, monkeypatch, capsys):
    log = tmp_path / "fleet-health.log"
    monkeypatch.setattr(cfh, "LOG", log)
    orig_is_file = Path.is_file

    def _boom(self):
        if self == log:
            raise OSError("stat failed")
        return orig_is_file(self)

    monkeypatch.setattr(Path, "is_file", _boom)
    assert cfh.main(["--hours", "24"]) == 2
    assert "cannot access fleet-health.log" in capsys.readouterr().err


def test_read_consecutive_handles_unreadable_dir_and_bad_values(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(cfh, "STATE_DIR", state)

    (state / "valid").write_text("12\n")
    (state / "empty").write_text("   \n")
    (state / "negative").write_text("-3")
    (state / "oversized").write_text("9" * 5000)
    (state / "too-long").write_text("9" * (cfh._MAX_INT_DIGITS + 1))
    (state / "max-ok").write_text("9" * cfh._MAX_INT_DIGITS)
    (state / "bad-utf8").write_bytes(b"\xff\xfe3")
    (state / "non-ascii-digit").write_text("٣")

    consec = cfh.read_consecutive()
    assert consec == {
        "valid": 12,
        "empty": 0,
        "negative": 0,
        "oversized": 0,
        "too-long": 0,
        "max-ok": int("9" * cfh._MAX_INT_DIGITS),
        "bad-utf8": 0,
        "non-ascii-digit": 0,
    }

    orig_iterdir = Path.iterdir

    def _unreadable_iterdir(self):
        if self == state:
            raise OSError("permission denied")
        return orig_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", _unreadable_iterdir)
    assert cfh.read_consecutive() == {}


def test_latest_per_host_handles_bad_utf8_sanitizes_and_oserror(tmp_path, monkeypatch):
    log = tmp_path / "fleet-health.log"
    log.write_bytes(
        b"2026-07-09 10:05:00  \x1b[31moneui-device\x1b[0m via adb:1.2.3.4:5555: "
        b"sshd=ok \x1b]0;pwn\x07\x1b]2;st\x1b\\issues=watchdog_stale\x07\xff\n"
    )
    latest = cfh.latest_per_host(log, dt.datetime(2026, 7, 9, 9, 0, 0))
    assert "oneui-device" in latest
    body = latest["oneui-device"][1]
    assert "\x1b" not in body
    assert "\x07" not in body
    assert "pwn" not in body
    assert "issues=watchdog_stale" in body
    assert "\ufffd" in body

    orig_open = Path.open

    def _boom_open(self, *args, **kwargs):
        if self == log:
            raise OSError("read failed")
        return orig_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _boom_open)
    assert cfh.latest_per_host(log, dt.datetime(2026, 7, 9, 9, 0, 0)) == {}


def test_read_device_error_entries_handles_bad_utf8_and_sanitizes(tmp_path, monkeypatch):
    errors = tmp_path / "errors.log"
    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    errors.write_bytes(
        f"{stamp}  ERR \x1b[31moneui-device:\x1b[0m {stamp} ".encode() + b"\x1b]0;title\x07boom\x1b[0m\x00\x7f\xff\n"
    )
    monkeypatch.setattr(cfh, "ERROR_LOG", errors)

    entries = cfh._read_device_error_entries(24)
    assert len(entries) == 1
    _ts, host, msg = entries[0]
    assert host == "oneui-device"
    assert "\x1b" not in msg
    assert "\x07" not in msg
    assert "\x00" not in msg
    assert "\x7f" not in msg
    assert "title" not in msg
    assert "boom" in msg
    assert "\ufffd" in msg


def test_recent_access_lost_sanitizes_ansi_and_control_chars(tmp_path, monkeypatch):
    access = tmp_path / "access-monitor.log"
    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    access.write_bytes(
        f"{stamp}  WARNING \x1b[31moneui-device\x1b[0m LOST \x1b]0;spoof\x07reason\x08\x7f\xff\n".encode()
    )
    monkeypatch.setattr(cfh, "ACCESS_LOG", access)

    hits = cfh.recent_access_lost(24)
    assert len(hits) == 1
    assert "\x1b" not in hits[0]
    assert "\x07" not in hits[0]
    assert "\x08" not in hits[0]
    assert "\x7f" not in hits[0]
    assert "spoof" not in hits[0]
    assert "oneui-device" in hits[0]
    assert "LOST" in hits[0]
    assert "reason" in hits[0]


def test_main_catches_keyboard_interrupt(tmp_path, monkeypatch):
    log = tmp_path / "logs" / "fleet-health.log"
    log.parent.mkdir(parents=True)
    log.write_text("")
    monkeypatch.setattr(cfh, "LOG", log)

    def _interrupt(_log_path, _since):
        raise KeyboardInterrupt

    monkeypatch.setattr(cfh, "latest_per_host", _interrupt)
    assert cfh.main(["--hours", "24"]) == 130
