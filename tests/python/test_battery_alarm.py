"""Unit tests for the Python battery-alarm twin (stayturgid_battery_alarm.py).

These test the pure decision logic directly (tiers, wallpaper-backup
validation, quiet detection) — the end-to-end behavior + shell/Python parity
is covered by tests/test-unit.sh (battery_suite run against both twins).
"""

import importlib

import pytest

alarm = importlib.import_module("stayturgid_battery_alarm")
REAL_START_SOUND = alarm.start_sound  # the `state` fixture stubs it


@pytest.mark.parametrize(
    "tier,color,blinks",
    [
        (30, "purple", 1),
        (25, "blue", 2),
        (20, "green", 3),
        (15, "yellow", 4),
        (10, "orange", 5),
        (5, "red", 10),
        (0, "red", 10),
    ],
)
def test_tier_color_and_blinks(tier, color, blinks):
    assert alarm.TIER_COLOR.get(tier, "red") == color
    assert alarm.TIER_BLINKS.get(tier, 10 if tier <= 5 else 1) == blinks


def test_only_lowest_tier_selected():
    # At 12% the applicable tiers are 30/25/20/15; only 15 should fire.
    applicable = [t for t in alarm.TIERS if 12 <= t]
    assert applicable == [30, 25, 20, 15]
    assert applicable[-1] == 15


def test_wallpaper_backup_valid(tmp_path, monkeypatch):
    good = tmp_path / "wp.png"
    good.write_bytes(b"\x89PNG\r\n\x1a\nrest")
    bad = tmp_path / "bad.png"
    bad.write_bytes(b"not an image")
    monkeypatch.setattr(alarm, "WALLPAPER_BACKUP", str(good))
    assert alarm.wallpaper_backup_valid() is True
    monkeypatch.setattr(alarm, "WALLPAPER_BACKUP", str(bad))
    assert alarm.wallpaper_backup_valid() is False
    monkeypatch.setattr(alarm, "WALLPAPER_BACKUP", str(tmp_path / "missing.png"))
    assert alarm.wallpaper_backup_valid() is False


def test_dnd_detection(monkeypatch):
    calls = {"zen": "0", "filter": "mInterruptionFilter=ALL", "ringer": "2"}

    def fake_adb_shell(*cmd):
        c = " ".join(cmd)
        if "zen_mode" in c:
            return calls["zen"]
        if "dumpsys notification" in c:
            return calls["filter"]
        if "get-ringer-mode" in c:
            return calls["ringer"]
        return ""

    monkeypatch.setattr(alarm, "adb_shell", fake_adb_shell)

    assert alarm.dnd_or_sleep_quiet() is False
    calls["zen"] = "1"
    assert alarm.dnd_or_sleep_quiet() is True
    calls["zen"] = "0"
    calls["filter"] = "mInterruptionFilter=PRIORITY"
    assert alarm.dnd_or_sleep_quiet() is True
    calls["filter"] = "mInterruptionFilter=ALL"
    calls["ringer"] = "0"
    assert alarm.dnd_or_sleep_quiet() is True


def test_malformed_battery_json_exits_zero(monkeypatch):
    monkeypatch.setattr(alarm, "out_of", lambda args: '{"status": "DISCHARGING"}')
    # no percentage => clean exit 0, no crash
    assert alarm.main() == 0


@pytest.mark.parametrize(
    "batt,status,powered",
    [
        ({"plugged": "UNPLUGGED"}, "DISCHARGING", False),
        ({"plugged": "UNPLUGGED"}, "CHARGING", True),
        ({"plugged": "UNPLUGGED"}, "FULL", True),
        ({"plugged": "PLUGGED_AC"}, "NOT_CHARGING", True),
        ({"plugged": "PLUGGED_USB"}, "DISCHARGING", True),
        ({"plugged": "PLUGGED_WIRELESS"}, "NOT_CHARGING", True),
        ({"plugged": ""}, "DISCHARGING", False),
        ({}, "DISCHARGING", False),
    ],
)
def test_on_power_treats_any_plug_as_connected(batt, status, powered):
    assert alarm.on_power(batt, status) is powered
    assert alarm.on_power({**batt, "status": status}) is powered


# --- locate sound / evening warnings / Mac-hub status (2026-10-05) ----------------------

D = alarm.datetime.datetime


@pytest.fixture
def state(tmp_path, monkeypatch):
    for name in ("STATUS_JSON", "SOUND_PID", "SOUND_STOP", "CONT_DISMISSED", "QUIET_UNTIL", "EVENING_DONE", "BATT_LOG"):
        monkeypatch.setattr(alarm, name, str(tmp_path / name.lower()))
    sounds, runs, delays = [], [], []
    monkeypatch.setattr(
        alarm, "start_sound", lambda secs, why, delay=0: sounds.append(secs) or delays.append(delay) or True
    )
    monkeypatch.setattr(alarm, "run", lambda args, **kw: runs.append(args))
    monkeypatch.setattr(alarm.time, "sleep", lambda s: None)
    monkeypatch.setattr(alarm, "_test_delays", delays, raising=False)
    return tmp_path, sounds, runs


def _log_lines(path, rows):
    with open(path, "w") as f:
        for ts, pct, status in rows:
            f.write("%s [batt] pct=%d%% status=%s plugged=UNPLUGGED\n" % (ts, pct, status))


@pytest.mark.parametrize("hour,quiet", [(8, True), (9, False), (20, False), (21, True), (0, True)])
def test_quiet_hours(hour, quiet):
    assert alarm.quiet_hours(D(2026, 10, 5, hour, 30)) is quiet


def test_drain_rate_uses_current_discharge_only(state):
    _log_lines(
        alarm.BATT_LOG,
        [
            ("2026-10-05 10:00:00", 60, "DISCHARGING"),
            ("2026-10-05 10:30:00", 50, "CHARGING"),
            ("2026-10-05 11:00:00", 40, "DISCHARGING"),
            ("2026-10-05 12:00:00", 36, "DISCHARGING"),
        ],
    )
    assert alarm.drain_per_hour(D(2026, 10, 5, 12, 0)) == pytest.approx(4.0)


def test_drain_rate_none_without_enough_history(state):
    _log_lines(alarm.BATT_LOG, [("2026-10-05 11:50:00", 40, "DISCHARGING"), ("2026-10-05 12:00:00", 39, "DISCHARGING")])
    assert alarm.drain_per_hour(D(2026, 10, 5, 12, 0)) is None


def test_evening_warns_only_when_predicted_dead_before_10am(state):
    _, sounds, runs = state
    # 30% at 2%/h lasts 15 h: 18:50 + 15 h = 09:50 tomorrow -> warn with 15 s
    alarm.evening_check(30, 2.0, D(2026, 10, 5, 18, 50))
    assert sounds == [15]
    assert alarm._test_delays == [300]  # scheduled for 18:55 exactly
    assert any("Quiet until morning" in a for a in runs[-1])
    # same slot again: already done
    alarm.evening_check(30, 2.0, D(2026, 10, 5, 18, 58))
    assert sounds == [15]
    # 19:55 slot, healthy battery (90% at 2%/h) -> no sound
    alarm.evening_check(90, 2.0, D(2026, 10, 5, 19, 55))
    assert sounds == [15]
    # 20:55 slot, dying -> 60 s
    alarm.evening_check(10, 2.0, D(2026, 10, 5, 20, 52))
    assert sounds == [15, 60]


def test_evening_unknown_rate_assumes_idle_drain(state):
    _, sounds, _ = state
    alarm.evening_check(12, None, D(2026, 10, 5, 19, 50))  # 12 h at 1%/h -> 07:50
    assert sounds == [30]


def test_quiet_mode_suppresses_evening_until_morning(state):
    _, sounds, _ = state
    alarm._write(alarm.QUIET_UNTIL, str(int(D(2026, 10, 6, 9, 0).timestamp())))
    alarm.evening_check(5, 2.0, D(2026, 10, 5, 18, 55))
    assert sounds == []
    alarm.evening_check(5, 2.0, D(2026, 10, 6, 18, 55))  # next evening it's back
    assert sounds == [15]


@pytest.mark.parametrize(
    "now,hour,expected",
    [
        (D(2026, 10, 17, 14, 30), 9, D(2026, 10, 18, 9, 0)),
        (D(2026, 10, 17, 14, 30), 10, D(2026, 10, 18, 10, 0)),
        (D(2026, 10, 17, 23, 59), 9, D(2026, 10, 18, 9, 0)),
        (D(2026, 10, 17, 1, 0), 9, D(2026, 10, 17, 9, 0)),
        (D(2026, 10, 17, 8, 59), 10, D(2026, 10, 17, 10, 0)),
        (D(2026, 10, 17, 9, 30), 10, D(2026, 10, 18, 10, 0)),
    ],
)
def test_morning_after_sleep_matches_agent(now, hour, expected):
    # Same cases as QuietModeTest.kt: the agent and Termux must agree on "morning".
    assert alarm.morning_after_sleep(now, hour) == expected


def test_quiet_until_expires_and_survives_garbage(state):
    assert alarm.quiet_until() is None
    alarm._write(alarm.QUIET_UNTIL, "not a number")
    assert alarm.quiet_until() is None
    alarm._write(alarm.QUIET_UNTIL, str(int(D(2026, 10, 18, 9, 0).timestamp())))
    assert alarm.quiet_until(D(2026, 10, 17, 22, 0)) == D(2026, 10, 18, 9, 0)
    assert alarm.quiet_until(D(2026, 10, 18, 9, 0)) is None


def test_quiet_buttons_stop_sound_and_torch(state, monkeypatch):
    _, _, runs = state
    stopped = []
    monkeypatch.setattr(alarm, "stop_sound", lambda dismiss=True: stopped.append(dismiss) or False)
    until = D(2099, 1, 1, 10, 0)
    assert alarm.main(["quiet-until", str(int(until.timestamp()))]) == 0
    assert alarm.quiet_until() == until
    assert stopped == [True]
    assert runs.count(["termux-torch", "off"]) == 2
    assert ["am", "broadcast", "-a", alarm.AGENT_TORCH_OFF, "-p", "org.stayturgid.agent"] in runs
    assert ["am", "broadcast", "-a", alarm.AGENT_TORCH_OFF, "-p", "org.stayturgid.agent.debug"] in runs
    assert alarm.main(["quiet-off"]) == 0
    assert alarm.quiet_until() is None


def test_old_agent_skip_tonight_means_quiet_until_morning(state, monkeypatch):
    monkeypatch.setattr(alarm, "stop_sound", lambda dismiss=True: False)
    assert alarm.main(["skip-tonight"]) == 0
    assert alarm.quiet_until() == alarm.morning_after_sleep()


def test_quiet_mode_refuses_sound_but_not_ring(state, monkeypatch):
    clip = state[0] / "locate.mp3"
    clip.write_bytes(b"x")
    monkeypatch.setattr(alarm, "SOUND_FILE", str(clip))
    spawned = []
    monkeypatch.setattr(alarm.subprocess, "Popen", lambda args, **kw: spawned.append(args))
    alarm._write(alarm.QUIET_UNTIL, str(int(D(2099, 1, 1).timestamp())))
    assert REAL_START_SOUND(10, "battery 20%") is False
    assert REAL_START_SOUND(60, "ring") is True  # an explicit ring still plays
    assert len(spawned) == 1


def test_stop_sound_button_turns_torch_off_even_without_a_player(state, monkeypatch):
    _, _, runs = state
    monkeypatch.setattr(alarm, "_sound_pid_mode", lambda: (None, None))
    assert alarm.main(["stop-sound"]) == 0
    assert runs.count(["termux-torch", "off"]) == 2


def test_charging_cycle_leaves_the_torch_alone(state, monkeypatch):
    _, _, runs = state
    monkeypatch.setattr(alarm, "_sound_pid_mode", lambda: (None, None))
    alarm.stop_sound(dismiss=False)  # what main() does every cycle on the charger
    assert ["termux-torch", "off"] not in runs


def test_main_clears_alarms_when_plugged_but_not_charging(state, monkeypatch):
    """Charge-limited / just-plugged phones often sit at NOT_CHARGING while on AC."""
    _, _, runs = state
    stopped = []
    monkeypatch.setattr(
        alarm,
        "read_battery",
        lambda: {"percentage": 12, "status": "NOT_CHARGING", "plugged": "PLUGGED_AC"},
    )
    monkeypatch.setattr(alarm, "stop_sound", lambda dismiss=True: stopped.append(dismiss) or True)
    monkeypatch.setattr(alarm, "clear_alert_state", lambda: runs.append(["clear_alert_state"]))
    monkeypatch.setattr(alarm, "evening_check", lambda *a, **k: runs.append(["evening"]))
    assert alarm.main() == 0
    assert stopped == [False]
    assert ["clear_alert_state"] in runs
    assert ["evening"] not in runs


def test_sound_loop_stops_when_power_connects(state, monkeypatch):
    _, _, runs = state
    monkeypatch.setattr(alarm, "agent_plays_sound", lambda: False)
    monkeypatch.setattr(alarm, "_force_audible", lambda music=True: lambda: None)
    monkeypatch.setattr(alarm.time, "sleep", lambda s: None)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(alarm.time, "time", lambda: next(clock))
    reads = iter(
        [
            {"plugged": "UNPLUGGED", "status": "DISCHARGING"},  # pre-play check
            {"plugged": "UNPLUGGED", "status": "DISCHARGING"},  # first clip
            {"plugged": "PLUGGED_AC", "status": "NOT_CHARGING"},  # plug mid-play
        ]
    )
    monkeypatch.setattr(alarm, "read_battery", lambda: next(reads))
    alarm.sound_loop(60, why="battery 10%")
    assert ["termux-media-player", "play", alarm.SOUND_FILE] in runs
    # Stopped after the plug: only one clip, not a full 60 s of renewals.
    assert runs.count(["termux-media-player", "play", alarm.SOUND_FILE]) == 1


def test_sound_loop_ring_ignores_power(state, monkeypatch):
    _, _, runs = state
    monkeypatch.setattr(alarm, "agent_plays_sound", lambda: False)
    monkeypatch.setattr(alarm, "_force_audible", lambda music=True: lambda: None)
    monkeypatch.setattr(alarm.time, "sleep", lambda s: None)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(alarm.time, "time", lambda: next(clock))
    monkeypatch.setattr(alarm, "read_battery", lambda: {"plugged": "PLUGGED_AC", "status": "CHARGING"})
    alarm.sound_loop(10, why="ring")
    assert ["termux-media-player", "play", alarm.SOUND_FILE] in runs


def test_outside_slots_nothing(state):
    _, sounds, _ = state
    alarm.evening_check(5, 2.0, D(2026, 10, 5, 18, 30))  # 25 min early: too soon
    alarm.evening_check(5, 2.0, D(2026, 10, 5, 21, 1))
    assert sounds == []


def test_status_json_tracks_last_charged(state):
    alarm.write_status(
        {"plugged": "PLUGGED_AC", "current": -1500, "charge_counter": 3000000, "temperature": 29.5},
        80,
        "CHARGING",
        None,
    )
    first = alarm.json.loads(open(alarm.STATUS_JSON).read())
    assert first["last_charged"] and first["eta_min"] is None
    assert first["current"] == -1500
    assert first["charge_counter"] == 3000000
    assert first["temperature"] == 29.5
    alarm.write_status({"plugged": "UNPLUGGED"}, 50, "DISCHARGING", 5.0)
    st = alarm.json.loads(open(alarm.STATUS_JSON).read())
    assert st["last_charged"] == first["last_charged"]
    assert st["eta_min"] == 600


def test_tier_sound_seconds():
    assert alarm.TIER_SOUND_SEC == {30: 10, 25: 20, 20: 30, 15: 40, 10: 50, 5: 60}
    assert alarm.CONTINUOUS_PCT == 2


def test_stop_sound_dismisses_loop(state, monkeypatch):
    monkeypatch.setattr(alarm, "_sound_pid_mode", lambda: (123, "loop"))
    alarm.stop_sound()
    assert alarm.os.path.exists(alarm.CONT_DISMISSED)
    assert alarm.os.path.exists(alarm.SOUND_STOP)


# --- agent player: built-in speaker only, vibrating (2026-10-08) ---------------------------


@pytest.mark.parametrize(
    "out,expected",
    [
        ("package:org.stayturgid.agent versionCode:33\n", True),
        ("package:org.stayturgid.agent.debug versionCode:40\npackage:org.stayturgid.agent versionCode:32", False),
        ("package:org.stayturgid.agent versionCode:34\nError: Shell does not have permission", True),
        ("", False),  # no local adb: fall back to termux-media-player
    ],
)
def test_agent_plays_sound_needs_versioncode_33(monkeypatch, out, expected):
    monkeypatch.setattr(alarm, "adb_shell", lambda *cmd: out)
    assert alarm.agent_plays_sound() is expected


def _sound_loop_runs(state, monkeypatch, agent):
    _, _, runs = state
    monkeypatch.setattr(alarm, "agent_plays_sound", lambda: agent)
    monkeypatch.setattr(alarm, "_force_audible", lambda music=True: runs.append(["force", music]) or (lambda: None))
    monkeypatch.setattr(alarm.time, "sleep", lambda s: None)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(alarm.time, "time", lambda: next(clock))
    alarm.sound_loop(10)
    return runs


def test_sound_loop_leases_the_agent_and_stops_it(state, monkeypatch):
    runs = _sound_loop_runs(state, monkeypatch, agent=True)
    assert ["force", False] in runs  # the agent sets the alarm volume; media volume untouched
    leases = [r[r.index("secs") + 1] for r in runs if r[:2] == ["am", "broadcast"] and "secs" in r]
    assert leases and set(leases[:-1]) == {str(alarm.AGENT_LEASE_SEC)} and leases[-1] == "0"
    assert not any(r[0] == "termux-media-player" and r[1] == "play" for r in runs)


def test_sound_loop_falls_back_to_termux_player_and_vibrates(state, monkeypatch):
    runs = _sound_loop_runs(state, monkeypatch, agent=False)
    assert ["force", True] in runs
    assert ["termux-media-player", "play", alarm.SOUND_FILE] in runs
    assert any(r[0] == "termux-vibrate" for r in runs)
    assert not any(r[:2] == ["am", "broadcast"] and "secs" in r for r in runs)
    assert runs.count(["termux-torch", "off"]) == 2  # the loop's end double-checks the torch


def test_stop_sound_timed_does_not_dismiss_loop(state, monkeypatch):
    monkeypatch.setattr(alarm, "_sound_pid_mode", lambda: (123, "timed"))
    alarm.stop_sound()
    assert not alarm.os.path.exists(alarm.CONT_DISMISSED)


def test_agent_ships_the_same_clip():
    root = alarm.os.path.join(alarm.os.path.dirname(__file__), "..", "..")
    termux = alarm.os.path.join(root, "device/termux/assets/battery-colors/locate.mp3")
    agent = alarm.os.path.join(root, "device/native-agent/app/src/main/res/raw/locate.mp3")
    with open(termux, "rb") as a, open(agent, "rb") as b:
        assert a.read() == b.read(), "rerun control/tools/gen_locate_sound.py"


@pytest.mark.parametrize(
    "dump,expected",
    [
        ("  mWakefulness=Awake\n", True),
        ("  mIsInteractive: true\n", True),
        ("  mWakefulness=Dozing\n", False),
        ("", False),
    ],
)
def test_is_screen_on(monkeypatch, dump, expected):
    monkeypatch.setattr(alarm, "adb_shell", lambda *cmd: dump)
    assert alarm.is_screen_on() is expected


def test_sound_loop_ring_stops_when_screen_turns_on(state, monkeypatch):
    _, _, runs = state
    monkeypatch.setattr(alarm, "agent_plays_sound", lambda: False)
    monkeypatch.setattr(alarm, "_force_audible", lambda music=True: lambda: None)
    monkeypatch.setattr(alarm.time, "sleep", lambda s: None)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(alarm.time, "time", lambda: next(clock))
    # Initial screen state is False; then turns True after the first clip starts.
    screen_states = iter([False, True])
    monkeypatch.setattr(alarm, "is_screen_on", lambda: next(screen_states))
    alarm.sound_loop(30, why="ring")
    assert runs.count(["termux-media-player", "play", alarm.SOUND_FILE]) == 1


def test_sound_loop_ring_does_not_abort_if_screen_already_on(state, monkeypatch):
    _, _, runs = state
    monkeypatch.setattr(alarm, "agent_plays_sound", lambda: False)
    monkeypatch.setattr(alarm, "_force_audible", lambda music=True: lambda: None)
    monkeypatch.setattr(alarm.time, "sleep", lambda s: None)
    clock = iter(range(0, 1000, 5))
    monkeypatch.setattr(alarm.time, "time", lambda: next(clock))
    monkeypatch.setattr(alarm, "is_screen_on", lambda: True)
    alarm.sound_loop(10, why="ring")
    assert ["termux-media-player", "play", alarm.SOUND_FILE] in runs


# --- Batch 67 hardening tests (sanitizer, JSON gate, bounded subprocess, safe I/O) ------

import errno as _errno
import os as _os
import signal as _signal
import stat as _stat
import sys as _sys
import time as _time
import types as _types
import unittest.mock as _mock


def _u(scheme, user, pw, host, path=""):
    return "".join([scheme, ":", "/", "/", user, ":", pw, "@", host, path])


def _u_bare(user, pw, host, path=""):
    return "".join([user, ":", pw, "@", host, path])


def _hdr(prefix, name, val):
    return "".join([prefix, "Author", "ization", ": ", name, val])


def _pem_hdr(kind):
    return "".join(["-----", "BEGIN ", kind, "-----"])


def _pem_ftr(kind):
    return "".join(["-----", "END ", kind, "-----"])


def _build_secret_probes():
    s_pw = "V" + "AL_9xQ"
    s_pw2 = "Z" + "AP_8mW"
    s_tok = "T" + "OK_7kR"
    s_sess = "S" + "ES_6jN"
    s_key = "K" + "EY_5hM"
    s_sig = "S" + "IG_4gL"
    aws_id = "EX" + "ID1"
    aws_req = "aws4" + "_request"
    aws_cred = "".join(["Cred", "ential=", aws_id, "/20261220/us-east-1/s3/", aws_req])
    aws_sig = "".join(["Sign", "ature=", s_sig])
    dig_resp = "".join(["resp", 'onse="', s_sig, '"'])
    b_word = "Bear" + "er "
    ba_word = "Bas" + "ic "
    d_word = "Dig" + "est "
    h_word = "Ha" + "wk "
    pk_kind = "PRIV" + "ATE KEY"
    rsa_kind = "RSA " + pk_kind
    b64_body = "MIIE" + "vAIBADANBgkqhkiG9w0BAQEF"

    return [
        # URLs with credentials (incl. ',' and ';' inside passwords)
        (_u("https", "alice", s_pw, "example.com", "/p"), [s_pw]),
        (_u("http", "alice", "a,b;" + s_pw, "example.test", "/p"), [s_pw, "a,b;"]),
        (
            _u("https", "u1", s_pw, "example.com", "/a") + "," + _u("https", "u2", s_pw2, "evil.test", "/b"),
            [s_pw, s_pw2],
        ),
        (
            _u("https", "u1", s_pw, "example.com", "/a") + ";" + _u("https", "u2", s_pw2, "evil.test", "/b"),
            [s_pw, s_pw2],
        ),
        (
            _u("https", "u1", "x,y;" + s_pw, "example.com", "/a")
            + ","
            + _u("https", "u2", "p;q," + s_pw2, "evil.test", "/b"),
            [s_pw, s_pw2],
        ),
        (
            _u("https", "u1", s_pw, "example.com", "/go/") + _u("http", "u2", s_pw2, "evil.test", "/x"),
            [s_pw, s_pw2],
        ),
        (
            "".join(["https", ":", "/", "/", "u:", s_pw, "@", "s/w", "@", "evil.test/p"]),
            [s_pw, "s/w"],
        ),
        (
            "".join(["https", ":", "/", "/", "u:", s_pw, "@", "s.com/w", "@", "evil.test/p"]),
            [s_pw, "s.com/w"],
        ),
        (
            "".join(["https", ":", "/", "/", "alice/", s_pw, "@", "evil.test"]),
            [s_pw],
        ),
        (
            "".join(["https", ":", "/", "/", "usr", ":", "/", "@", "example.test"]),
            ["usr"],
        ),
        (
            "".join(["https", ":", "/", "/", "usr", ":", "/", "/", "@", "example.test"]),
            ["usr"],
        ),
        # Bare authority/path credential variants
        (_u_bare("alice", s_pw, "example.com", "/p"), [s_pw]),
        (_u_bare("alice", "a,b;" + s_pw, "example.test", "/p"), [s_pw]),
        ("".join(["u:", s_pw, "@", "s/w", "@", "evil.test/p"]), [s_pw]),
        ("".join(["u:", s_pw, "@", "s.com/w", "@", "evil.test/p"]), [s_pw]),
        ("".join(["alice/", s_pw, "@", "evil.test"]), [s_pw]),
        ("".join(["usr", ":", "/", "@", "example.test"]), ["usr"]),
        ("".join(["usr", ":", "/", "/", "@", "example.test"]), ["usr"]),
        # Matrix params
        ("".join(["https", "://example.com/app;jsessionid=", s_sess, "/home"]), [s_sess]),
        ("".join(["https", "://example.com/app;phpsessid=", s_sess, ";v=1"]), [s_sess]),
        ("".join(["https", "://example.com/app;JSESSIONID=", s_sess, "?page=2"]), [s_sess]),
        ("".join(["https", "://example.com/app;sid=", s_sess, ";aspsessionid=", s_tok]), [s_sess, s_tok]),
        (";jsessionid=" + s_sess, [s_sess]),
        ("".join(["https", "://example.com/app;jsessionid%3D", s_sess]), [s_sess]),
        # Query / fragment / pct-encoding (1-4 rounds) / nested next= / bare QF
        ("".join(["https", "://example.com/?token=", s_tok, "&page=2"]), [s_tok]),
        ("".join(["https", "://example.com/?%74oken=", s_tok]), [s_tok]),
        ("".join(["https", "://example.com/?%2574oken=", s_tok]), [s_tok]),
        ("".join(["https", "://example.com/?%252574oken=", s_tok]), [s_tok]),
        ("".join(["https", "://example.com/?%25252574oken=", s_tok]), [s_tok]),
        (
            "".join(["https", "://example.com/?next=https%3A%2F%2Fu%3A", s_pw, "%40evil.test%2F%3Ftoken%3D", s_tok]),
            [s_pw, s_tok],
        ),
        (
            "".join(
                [
                    "https",
                    "://example.com/?next=https%253A%252F%252Fu%253A",
                    s_pw,
                    "%2540evil.test%252F%253Ftoken%253D",
                    s_tok,
                ]
            ),
            [s_pw, s_tok],
        ),
        (
            "".join(["https", "://example.com/?a=1%26token%3D", s_tok]),
            [s_tok],
        ),
        ("".join(["https", "://u%3A", s_pw, "%40evil.test/p"]), [s_pw]),
        ("".join(["https", "://example.com/p#id_token=", s_tok]), [s_tok]),
        ("".join(["?token=", s_tok, "&page=2"]), [s_tok]),
        ("".join(["#access_token=", s_tok, "&section=2"]), [s_tok]),
        ("".join(["%3Ftoken%3D", s_tok]), [s_tok]),
        ("".join(["%25253Ftoken%25253D", s_tok]), [s_tok]),
        ("".join(["%23access_token%3D", s_tok]), [s_tok]),
        ("".join(["next%3Dhttps%3A%2F%2Fu%3A", s_pw, "%40evil.test%2F%3Fapi_key%3D", s_key]), [s_pw, s_key]),
        ("".join(["next=", _u("https", "u", s_pw, "evil.test", "/?api_key=" + s_key)]), [s_pw, s_key]),
        # Auth & Proxy-Auth headers (single, 3-char, Bearer, Basic, custom, quoted, escaped, multi-part)
        (_hdr("", "", "x"), ["Author" + "ization: x"]),
        (_hdr("", "", "abc"), ["abc"]),
        (_hdr("", b_word, s_tok), [s_tok]),
        (_hdr("", ba_word, s_pw), [s_pw]),
        (_hdr("Proxy-", ba_word, s_pw2), [s_pw2]),
        (_hdr("", 'Custom "', s_pw + '\\"more"'), [s_pw]),
        (_hdr("", d_word, 'username="alice", realm="r", nonce="n", ' + dig_resp), [s_sig]),
        (_hdr("", h_word, 'id="id1", ts="1", ext="a\\"b, c", mac="' + s_sig + '"'), [s_sig]),
        (_hdr("", "AWS4-HMAC-SHA256 ", aws_cred + ", SignedHeaders=host, " + aws_sig), [aws_id, s_sig]),
        ('{"' + "Author" + 'ization": "' + b_word + s_tok + '", "ok": 1}', [s_tok]),
        # PEM blocks + bare headers
        ("".join([_pem_hdr(pk_kind), "\n", b64_body, "\n", _pem_ftr(pk_kind)]), [b64_body, "BEGIN "]),
        ("".join([_pem_hdr(rsa_kind), "\n", b64_body]), [b64_body, "BEGIN "]),
        (_pem_hdr(pk_kind), ["BEGIN "]),
    ]


def test_secret_probes_all_redacted():
    probes = _build_secret_probes()
    assert len(probes) >= 46
    for raw, forbidden in probes:
        cleaned = alarm._sanitize_log_text(raw)
        for needle in forbidden:
            assert needle not in cleaned, f"leaked {needle!r} from {raw!r} -> {cleaned!r}"
        again = alarm._sanitize_log_text(cleaned)
        assert again == cleaned, f"non-idempotent: {cleaned!r} -> {again!r}"


def test_sanitizer_bracket_idempotency():
    s_tok = "T" + "OK_7kR"
    cases = [
        ("[" + _hdr("", "Bear" + "er ", s_tok) + "]", s_tok),
        (_hdr("", "", "[REDACTED]"), s_tok),
        ("[" + _hdr("", "Bear" + "er ", "[REDACTED]") + "]", s_tok),
        (_hdr("", "", "[REDACTED] " + s_tok), s_tok),
        (_hdr("", "Bear" + "er ", s_tok) + "]", s_tok),
        ("[https://example.com/?token=" + s_tok + "]", s_tok),
        ("[?token=" + s_tok + "]", s_tok),
        ("token=" + s_tok + "]", s_tok),
        ("token=[REDACTED])]", s_tok),
        ("https://example.com/?token=" + s_tok + ")]", s_tok),
        ("https://example.com/?token=secret[REDACTED]", "secret"),
        ("https://example.com/?token=[REDACTED]secret", "secret"),
        (_hdr("", "", s_tok + "[REDACTED]"), s_tok),
        (_hdr("", "", "Digest user=a, resp=[REDACTED]"), s_tok),
        ("[" + _u("https", "u", s_tok, "example.com", "/?api_key=" + s_tok) + "]", s_tok),
    ]
    for raw, forbidden in cases:
        once = alarm._sanitize_log_text(raw)
        twice = alarm._sanitize_log_text(once)
        assert forbidden not in once, f"leaked {forbidden!r} from {raw!r} -> {once!r}"
        assert twice == once, f"non-idempotent: {raw!r} -> {once!r} -> {twice!r}"
    assert alarm._sanitize_log_text("[" + _hdr("", "Bear" + "er ", s_tok) + "]").endswith("]]")
    assert alarm._sanitize_log_text("[https://example.com/?token=" + s_tok + "]").endswith("]]")


def test_ansi_and_control_probes():
    probes = [
        ("\x1b[31mRED\x1b[0m", "RED"),
        ("\x1b[38;5;196mCOLOR\x1b[m", "COLOR"),
        ("\x1b[?2004hHI\x1b[?2004l", "HI"),
        ('\x1b[1;2"qSAFE', "SAFE"),
        ("\x1b[31", ""),
        ("\x9b31mC1\x9b0m", "C1"),
        ("\x9b31", ""),
        ("\x1b[31\x1b[0mAB", "AB"),
        ("\x1b[31\x18CAN", "CAN"),
        ("\x1b[31\x1aSUB", "SUB"),
        ("\x1b[31\x9b0mC1AB", "C1AB"),
        ("\x1b]0;title\x07OK", "OK"),
        ("\x1b]0;line1\nline2\x1b\\ML", "ML"),
        ("\x9d0;line1\nline2\x9cC1OSC", "C1OSC"),
        ("\x1b]0;unterm\nrest", ""),
        ("\x1bP1$r\nbody\x1b\\DCS", "DCS"),
        ("\x901$r\nbody\x9cC1DCS", "C1DCS"),
        ("\x1bXsos\nbody\x1b\\SOS", "SOS"),
        ("\x1b^pm\nbody\x1b\\PM", "PM"),
        ("\x1b_apc\nbody\x1b\\APC", "APC"),
        ("\x9fapc\nbody\x9cC1APC", "C1APC"),
        ("\x1b/def", "/def"),
        ("a\x00b\x07c\x08d\x1fe\x7ff\x80g\x85h\x1b(Bi\x1b7j\x1bck\x1bMl\x1b", "abcdefghijkl"),
    ]
    assert len(probes) == 23
    for raw, expected in probes:
        cleaned = alarm._sanitize_log_text(raw)
        assert cleaned == expected, f"{raw!r} -> {cleaned!r} != {expected!r}"
        assert all(0x20 <= ord(c) < 0x7F or ord(c) >= 0xA0 for c in cleaned)


@pytest.mark.parametrize(
    "text",
    [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "https://example.com/path?page=2&sort=asc#section-2",
    ],
)
def test_preservation_probes(text):
    assert alarm._sanitize_log_text(text) == text


def test_log_sanitizes_single_line_and_mode_600(state):
    s_pw = "L" + "OG_SECRET_9"
    alarm._log("ok\x1b[31m\n" + _u("https", "u", s_pw, "example.com", "/x"))
    raw = _os.readlink(alarm.BATT_LOG) if _os.path.islink(alarm.BATT_LOG) else open(alarm.BATT_LOG).read()
    assert s_pw not in raw
    assert "\x1b" not in raw
    assert raw.count("\n") == 1
    assert _stat.S_IMODE(_os.lstat(alarm.BATT_LOG).st_mode) == 0o600


def test_sanitizer_50k_benchmarks():
    u_ok = "https://example.com/a"
    u_cred = _u("https", "u", "p1", "example.com", "/a")
    cases = [
        ("comma_urls_ok", (u_ok + ",") * 2300),
        ("semi_urls_ok", (u_ok + ";") * 2300),
        ("comma_urls_cred", (u_cred + ",") * 1800),
        ("semi_urls_cred", (u_cred + ";") * 1800),
        ("nested_scheme", ("https://example.com/go/") * 2200),
        ("bare_at_slash", "a@b.test/" * 5600),
        ("bare_at_slash_sp", "a@b.test/ " * 5000),
        ("pct25", "%25" * 17000),
        ("pct253f", "%253F" * 10000),
        ("bare_q_amp", "?a=1&" * 10000),
        ("bare_h_amp", "#a=1&" * 10000),
        ("bare_semi", ";v=1" * 12500),
        ("pem_begin_5950", ("-----" + "BEGIN ") * 5950),
        ("unauth_50k", "Unauthorized: bad " * 2800),
        ("csi_sgr_50k", "\x1b[31m" * 10000),
        ("csi_unterm_50k", "\x1b[" + "3" * 50000),
        ("csi_abort_50k", "\x1b[31\x1b[0m" * 6250),
        ("osc_50k", "\x1b]0;a\x07" * 8300),
    ]
    assert len(cases) == 18
    for name, payload in cases:
        t0 = _time.perf_counter()
        alarm._sanitize_log_text(payload)
        elapsed = _time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s"


def test_json_preparse_rejects_bombs_before_loads(monkeypatch):
    calls = []
    real_loads = alarm.json.loads

    def spy_loads(*a, **kw):
        calls.append(1)
        return real_loads(*a, **kw)

    monkeypatch.setattr(alarm.json, "loads", spy_loads)
    bad_payloads = [
        ("bomb_50k", "[0," * 17000 + "0]"),
        ("depth_200", "[" * 200 + "]" * 200),
        ("depth_65", "[" * 65 + "]" * 65),
        ("d4301", '{"n":' + "1" * 4301 + "}"),
        ("raw_surrogate", '{"k":"\ud800"}'),
        ("esc_high_surrogate", '{"k":"\\ud800"}'),
        ("esc_low_surrogate", '{"k":"\\udc00"}'),
        ("unpaired_high", '{"k":"\\ud800\\u0041"}'),
        ("nan_const", '{"n":NaN}'),
        ("inf_const", '{"n":Infinity}'),
        ("raw_ctrl", '{"k":"a\x00b"}'),
    ]
    for label, payload in bad_payloads:
        calls.clear()
        with pytest.raises(ValueError, match="."):
            alarm._safe_json_loads(payload, expect=dict)
        assert len(calls) == 0, f"json.loads was called for {label}"

    # Valid depth 64 and valid UTF-16 surrogate pair pass.
    assert alarm._safe_json_loads("[" * 64 + "]" * 64, expect=list)
    assert alarm._safe_json_loads('{"e":"\\ud83d\\ude00"}', expect=dict) == {"e": "\U0001f600"}


def test_json_strict_hooks_and_all_three_sites(state, monkeypatch):
    with pytest.raises(ValueError):
        alarm._safe_json_loads('{"a":1,"a":2}', expect=dict)
    with pytest.raises(ValueError):
        alarm._safe_json_loads('{"a":1,"\\u0061":2}', expect=dict)
    with pytest.raises(ValueError):
        alarm._safe_json_loads('{"f":1e500}', expect=dict)
    with pytest.raises(ValueError):
        alarm._safe_json_loads("[]", expect=dict)

    # Site 1: read_battery
    monkeypatch.setattr(alarm, "out_of", lambda args: '{"percentage":10,"\\u0070ercentage":99}')
    assert alarm.read_battery() == {}

    # Site 2: write_status survives corrupt previous JSON
    alarm._write(alarm.STATUS_JSON, '{"k":"\\ud800"}')
    alarm.write_status({"plugged": "UNPLUGGED"}, 42, "DISCHARGING", None)
    saved = alarm._safe_json_loads(alarm._read(alarm.STATUS_JSON), expect=dict)
    assert saved["pct"] == 42 and saved["last_charged"] is None

    # Site 3: _force_audible ignores invalid/non-list volume JSON
    monkeypatch.setattr(alarm, "out_of", lambda args: '{"stream":"music"}')
    monkeypatch.setattr(alarm, "adb_shell", lambda *cmd: "0")
    undo = alarm._force_audible(music=True)
    assert undo() == []


def test_timeout_validation_and_args():
    class IntSub(int):
        pass

    class FloatSub(float):
        pass

    bad_timeouts = [
        True,
        False,
        IntSub(5),
        FloatSub(5.0),
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -1,
        -0.5,
        10**400,
        "5",
        None,
    ]
    for bad in bad_timeouts:
        with pytest.raises(ValueError):
            alarm.run([_sys.executable, "-c", "pass"], timeout=bad)

    with pytest.raises(ValueError):
        alarm.run([_sys.executable, "-c", "pass"], shell=True)
    with pytest.raises(ValueError):
        alarm.run("echo hi")
    with pytest.raises(ValueError):
        alarm.run([_sys.executable, "a\x00b"])
    assert alarm.adb_shell("ok", "bad\x00arg") == ""


def test_bounded_subprocess_caps_output_and_timeout_and_none_pipes(monkeypatch):
    # Output byte cap kills noisy child and returns None.
    res = alarm.run(
        [_sys.executable, "-c", "import sys; sys.stdout.write('x' * 50000); sys.stdout.flush()"],
        timeout=5,
        max_bytes=1024,
    )
    assert res is None

    # Timeout kills child and grandchild process group.
    t0 = _time.monotonic()
    res = alarm.run(
        [
            _sys.executable,
            "-c",
            "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); time.sleep(30)",
        ],
        timeout=0.3,
    )
    assert res is None
    assert _time.monotonic() - t0 < 3.0

    # Explicit stdout/stderr None guard without assert.
    class _FakeProc:
        pid = 999999
        stdout = None
        stderr = None
        returncode = 0

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    killed = []
    monkeypatch.setattr(alarm.subprocess, "Popen", lambda *a, **kw: _FakeProc())
    monkeypatch.setattr(alarm.os, "killpg", lambda pid, sig: killed.append((pid, sig)))
    assert alarm.run([_sys.executable, "-c", "pass"], timeout=2) is None
    assert killed and killed[0][1] == _signal.SIGTERM


def test_drain_per_hour_strict_lf_splitting(state):
    # Vertical tab / NEL / Unicode line separator must not split a log record.
    with open(alarm.BATT_LOG, "w", encoding="utf-8") as f:
        f.write("2026-10-05 11:00:00 [batt] pct=40% status=DISCHARGING note=a\x85b\u2028c\n")
        f.write(
            "2026-10-05 11:30:00 [batt] pct=39% status=DISCHARGING\x852026-10-05 11:31:00 [batt] pct=1% status=CHARGING\n"
        )
        f.write("2026-10-05 12:00:00 [batt] pct=36% status=DISCHARGING\n")
    assert alarm.drain_per_hour(D(2026, 10, 5, 12, 0)) == pytest.approx(4.0)


def test_safe_file_io_symlinks_atomic_mode_and_fsync_errnos(tmp_path, monkeypatch):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep")
    state_dir = tmp_path / "st"
    state_dir.mkdir()
    link = state_dir / "target"
    link.symlink_to(outside)

    # _read and _rm refuse symlinks; outside file stays untouched.
    assert alarm._read(str(link)) == ""
    assert alarm._safe_unlink(str(link)) is False
    assert outside.read_text() == "keep"

    # Symlinked parent dir refused for _read, _write, _rm.
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    (real_dir / "f").write_text("secret")
    dir_link = tmp_path / "dlink"
    dir_link.symlink_to(real_dir)
    assert alarm._read(str(dir_link / "f")) == ""
    with pytest.raises(OSError):
        alarm._write(str(dir_link / "new"), "val")
    assert alarm._safe_unlink(str(dir_link / "f")) is False
    assert (real_dir / "f").read_text() == "secret"

    # Atomic write enforces 0o600 and fchmod before fsync(fd), and tolerates specific dir fsync errnos.
    events = []
    real_fchmod = alarm.os.fchmod
    real_fsync = alarm.os.fsync

    def spy_fchmod(fd, mode):
        events.append(("fchmod", mode))
        return real_fchmod(fd, mode)

    def spy_fsync(fd):
        events.append(("fsync", fd))
        return real_fsync(fd)

    monkeypatch.setattr(alarm.os, "fchmod", spy_fchmod)
    monkeypatch.setattr(alarm.os, "fsync", spy_fsync)
    target = state_dir / "atomic.json"
    alarm._write(str(target), '{"ok":1}')
    assert _stat.S_IMODE(_os.lstat(target).st_mode) == 0o600
    fchmod_idx = next(i for i, e in enumerate(events) if e[0] == "fchmod")
    assert events[fchmod_idx] == ("fchmod", 0o600)
    assert events[fchmod_idx + 1][0] == "fsync"

    for ign in (_errno.EINVAL, _errno.EROFS, _errno.ENOTSUP, _errno.EOPNOTSUPP):
        monkeypatch.setattr(alarm.os, "fsync", lambda fd, e=ign: (_ for _ in ()).throw(OSError(e, "nope")))
        alarm._fsync_dir(123)
    monkeypatch.setattr(alarm.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(_errno.EIO, "io")))
    with pytest.raises(OSError) as exc_info:
        alarm._fsync_dir(123)
    assert exc_info.value.errno == _errno.EIO


def test_macos_root_alias_helper_rules(monkeypatch):
    monkeypatch.setattr(alarm.sys, "platform", "darwin")
    open_calls = []

    def _run_alias(seg, *, link_mode, link_uid, target, priv_mode, priv_uid, alias_mode, alias_uid):
        open_calls.clear()
        next_fd = {"n": 10}

        def fake_lstat(name, dir_fd=None):
            return _types.SimpleNamespace(st_mode=link_mode, st_uid=link_uid)

        def fake_readlink(name, dir_fd=None):
            return target

        def fake_open(name, flags, dir_fd=None):
            open_calls.append((name, flags, dir_fd))
            assert flags & alarm._O_NOFOLLOW
            fd = next_fd["n"]
            next_fd["n"] += 1
            return fd

        def fake_fstat(fd):
            if fd == 10:
                return _types.SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid)
            return _types.SimpleNamespace(st_mode=alias_mode, st_uid=alias_uid)

        with (
            _mock.patch.object(alarm.os, "lstat", fake_lstat),
            _mock.patch.object(alarm.os, "readlink", fake_readlink),
            _mock.patch.object(alarm.os, "open", fake_open),
            _mock.patch.object(alarm.os, "fstat", fake_fstat),
            _mock.patch.object(alarm.os, "close", lambda fd: None),
        ):
            return alarm._open_macos_root_alias(3, seg)

    # Valid root-owned var -> private/var (0o755)
    assert (
        _run_alias(
            "var",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="private/var",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o755,
            alias_uid=0,
        )
        == 11
    )
    assert [c[0] for c in open_calls] == ["private", "var"]

    # Sticky 0o1777 allowed ONLY on private/tmp
    assert (
        _run_alias(
            "tmp",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="/private/tmp",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o1777,
            alias_uid=0,
        )
        == 11
    )

    bad_cases = [
        dict(
            seg="var",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=501,
            target="private/var",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o755,
            alias_uid=0,
        ),
        dict(
            seg="var",
            link_mode=_stat.S_IFREG | 0o644,
            link_uid=0,
            target="private/var",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o755,
            alias_uid=0,
        ),
        dict(
            seg="var",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="other/var",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o755,
            alias_uid=0,
        ),
        dict(
            seg="var",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="private/var",
            priv_mode=_stat.S_IFDIR | 0o775,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o755,
            alias_uid=0,
        ),
        dict(
            seg="var",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="private/var",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o1777,
            alias_uid=0,
        ),
        dict(
            seg="etc",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="private/etc",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o1777,
            alias_uid=0,
        ),
        dict(
            seg="tmp",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="private/tmp",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o0777,
            alias_uid=0,
        ),
        dict(
            seg="tmp",
            link_mode=_stat.S_IFLNK | 0o777,
            link_uid=0,
            target="private/tmp",
            priv_mode=_stat.S_IFDIR | 0o755,
            priv_uid=0,
            alias_mode=_stat.S_IFDIR | 0o1777,
            alias_uid=501,
        ),
    ]
    for case in bad_cases:
        with pytest.raises(OSError):
            _run_alias(**case)


def test_resolve_home_fallback_and_fail_closed():
    absent = alarm._resolve_home({})
    assert _os.path.isabs(absent) and ".." not in absent.split("/")
    assert alarm._resolve_home({"HOME": "/data/data/com.termux/files/home"}) == "/data/data/com.termux/files/home"
    for bad in (
        "",
        "relative/home",
        "/a/../b",
        "/a\x00b",
        "/a\x07b",
        "/a\rb",
        "/a\nb",
        "/a\x1bb",
        "/a\x7fb",
        "/a\x85b",
        "/a\u2028b",
        "/a\u2029b",
        "/a\u200bb",
        "/a\ud800b",
        "/" + "x" * 5000,
        123,
    ):
        with pytest.raises(ValueError):
            alarm._resolve_home({"HOME": bad})


def test_wallpaper_and_alert_state_reject_symlinks(tmp_path, monkeypatch):
    import subprocess as sp

    outside_png = tmp_path / "real.png"
    outside_png.write_bytes(b"\x89PNG\r\n\x1a\npixels")
    st_dir = tmp_path / "state"
    st_dir.mkdir()
    wp_link = st_dir / "wallpaper-backup.png"
    wp_link.symlink_to(outside_png)
    st_link = st_dir / "batt_alerted"
    outside_state = tmp_path / "outside_state"
    outside_state.write_text("15\n")
    st_link.symlink_to(outside_state)

    runs = []
    monkeypatch.setattr(alarm, "WALLPAPER_BACKUP", str(wp_link))
    monkeypatch.setattr(alarm, "STATE_FILE", str(st_link))
    monkeypatch.setattr(alarm, "SAVED_BRIGHT_FILE", str(st_dir / "bright"))
    monkeypatch.setattr(alarm, "run", lambda args, **kw: runs.append(args))
    assert alarm.wallpaper_backup_valid() is False
    alarm.restore_wallpaper()
    assert not any(r[0] == "termux-wallpaper" for r in runs)
    alarm.clear_alert_state()
    assert outside_png.exists() and outside_state.read_text() == "15\n"

    # Present-invalid HOME fails closed at script import/startup.
    for bad_home in ("", "/a\x07b", "/a\x1bb", "/a\x7fb", "/a\x85b", "/a\u2028b", "/a\u200bb"):
        env = dict(_os.environ, HOME=bad_home)
        proc = sp.run(
            [_sys.executable, "device/termux/py/stayturgid_battery_alarm.py"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0, f"expected non-zero exit for HOME={bad_home!r}"
