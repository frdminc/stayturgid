"""Unit tests for the on-device battery-use sampler. No device and no dumpsys."""

import errno
import json
import os
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import stayturgid_battery_use as bu

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))

CHECKIN = """\
9,0,i,vers,36,117,P,P
9,0,i,uid,10123,com.termux
9,0,i,uid,10123,com.termux.api
9,0,i,uid,10200,org.stayturgid.agent
9,0,i,uid,10300,com.termux.boot
9,0,i,uid,10999,com.other
9,0,l,pws,4500,120.5,100,140
9,0,l,dc,8,5,3
9,0,l,pwi,screen,40
9,0,l,pwi,cell,10
9,10123,l,pwi,uid,15.5
9,10123,l,pwi,cpu,12
9,10123,l,wl,*alarm*,0,f,0,3600000,p,4,0,w,0
9,10123,l,wl,a,b,1,f,2,3,p,4,5,w,6
9,10123,l,nt,0,0,100,200,0,0,1,2,5000,3
9,10123,l,pr,python3,8000,2000,0,1
9,10123,l,jb,com.termux/.app.TermuxService,1500,2
9,10200,l,pwi,uid,1.25
9,10200,l,wl,stayturgid:locate,100,f,1,0,p,0,0,w,0
9,10300,l,pwi,cpu,1.5
9,10300,l,pwi,wifi,0.5
9,10999,l,pwi,uid,99
"""

HUMAN = """\
Estimated power use (mAh):
  Capacity: 2390, Computed drain: 93.8, actual drain: 80-100
  Screen: 52.5
  Uid u0a96: 6.26 (com.termux)
  Uid u0a1: 50 (com.other)
  Uid u0a2: 3.5

Some other section:
  Uid u0a96: 1 (com.termux)
"""


def _write_proc(proc_root, pid, utime, stime, start, cmd):
    base = proc_root / str(pid)
    base.mkdir(parents=True, exist_ok=True)
    # Field 14/15 are utime/stime and field 22 is starttime. See proc(5).
    tail = [
        "R",
        "1",
        "1",
        "1",
        "0",
        "-1",
        "0",
        "0",
        "0",
        "0",
        "0",
        str(utime),
        str(stime),
        "0",
        "0",
        "20",
        "0",
        "1",
        "0",
        str(start),
    ]
    (base / "stat").write_text("42 (python) " + " ".join(tail) + "\n")
    (base / "cmdline").write_bytes(cmd)


def _status(root, now, charge, pct=70):
    path = root / "state" / "batt_status.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "ts": int(now),
                "pct": pct,
                "status": "DISCHARGING",
                "plugged": "UNPLUGGED",
                "current": -180000,
                "charge_counter": charge,
            }
        )
    )


def _runner(text, rc=0, truncated=False):
    calls = []

    def run(cmd, timeout):
        calls.append((cmd, timeout))
        return {"rc": rc, "text": text, "err": "", "truncated": truncated}

    return calls, run


def test_tracked_packages_match_the_fleet_profile():
    profiles = json.loads((REPO / "control/lib/fleet_app_profiles.json").read_text())
    unrestricted = {entry["package"] for entry in profiles if entry.get("battery_unrestricted")}
    expect = unrestricted | set(bu.EXTRA_PACKAGES)
    assert set(bu.TRACKED_PACKAGES) == expect


def test_dumpsys_command_never_resets():
    cmd = bu.dumpsys_command(15)
    assert "--reset" not in cmd
    assert cmd[0] == "timeout"
    assert "--charged" in cmd and "--checkin" in cmd
    assert "batterystats" in cmd


def test_checkin_attributes_tracked_packages_and_ignores_the_rest():
    parsed = bu.parse_checkin(CHECKIN)
    rows, bases = bu._tracked_rows(parsed, {})
    by_pkg = {}
    for row in rows:
        by_pkg.setdefault(row["pkg"], []).append(row)
    assert set(by_pkg) == {"com.termux", "com.termux.api", "com.termux.boot", "org.stayturgid.agent"}
    termux = by_pkg["com.termux"][0]
    assert termux["mah"] == 15.5
    assert termux["mah_parts"] == {"cpu": 12}
    assert termux["shared_uid"] is True
    assert termux["cpu_user_ms"] == 8000
    assert termux["cpu_system_ms"] == 2000
    assert termux["wakelock_partial_ms"] == 3600003
    names = {w["name"]: w for w in termux["wakelocks"]}
    assert names["*alarm*"]["partial_ms"] == 3600000
    assert names["*alarm*"]["partial_n"] == 4
    assert names["a,b"]["partial_ms"] == 3
    assert termux["net"]["wifi_rx"] == 100
    assert termux["net"]["wifi_tx"] == 200
    assert termux["net"]["mobile_active_ms"] == 5000
    assert termux["jobs"] == [{"name": "com.termux/.app.TermuxService", "time_ms": 1500, "count": 2}]
    assert termux["procs"][0]["name"] == "python3"
    assert by_pkg["com.termux.boot"][0]["mah"] == 2.0
    assert by_pkg["com.termux.boot"][0]["mah_is_sum"] is True
    assert by_pkg["org.stayturgid.agent"][0]["mah"] == 1.25
    assert by_pkg["org.stayturgid.agent"][0]["wakelock_full_ms"] == 100
    assert bu._tracked_mah(rows) == 18.75
    assert parsed["capacity_mah"] == 4500
    assert parsed["computed_drain_mah"] == 120.5
    assert parsed["discharge"] == [8, 5, 3]
    assert parsed["device_power_mah"]["screen"] == 40
    assert "10999" not in bases
    assert bases["10123"]["mah"] == 15.5


def test_human_fallback_keeps_named_packages_only():
    parsed = bu.parse_batterystats(HUMAN)
    assert parsed["kind"] == "human"
    assert parsed["capacity_mah"] == 2390
    assert parsed["computed_drain_mah"] == 93.8
    assert parsed["actual_drain"] == "80-100"
    assert parsed["device_power_mah"]["Screen"] == 52.5
    rows, _ = bu._tracked_rows(parsed, {})
    assert rows == [{"mah": 6.26, "pkg": "com.termux"}]
    assert bu._tracked_mah(rows) == 6.26


def test_backwards_counter_is_a_window_reset_not_a_negative_delta():
    delta, reset = bu._counter_delta(15.5, 1.0)
    assert delta is None and reset is True
    delta, reset = bu._counter_delta(15.5, 16.0)
    assert delta == 0.5 and reset is False
    delta, reset = bu._counter_delta(None, 16.0)
    assert delta is None and reset is False


def test_cfengine_daemons_stay_when_busier_processes_fill_the_sample(tmp_path):
    root = str(tmp_path / "stg")
    proc = tmp_path / "proc"
    for pid in range(1, bu.PROC_TOP_N + 1):
        _write_proc(proc, pid, 1000 + pid, 0, 1, b"busy\0")
    _write_proc(proc, 900, 1, 0, 1, b"/data/data/com.termux/files/usr/sbin/cf-agent\0")
    _write_proc(proc, 901, 0, 0, 1, b"cf-execd\0")
    sample = bu.record(
        root,
        1_000,
        runner=_runner("", rc=1)[1],
        proc_root=str(proc),
        boot_id_path=str(tmp_path / "noboot"),
        environ={},
    )
    names = [bu.proc_cmd_name(row["cmd"]) for row in sample["procs"]]
    assert names.count("cf-agent") == 1
    assert names.count("cf-execd") == 1
    assert len(sample["procs"]) == bu.PROC_TOP_N + 2


def test_proc_stat_fields_match_proc_5():
    stat = "42 (py thon) R 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 999\n"
    assert bu.parse_proc_stat(stat) == (100, 50, 999)


def test_fork_backs_off_after_an_attempt(tmp_path):
    root = str(tmp_path)
    assert bu.fork_due(root, now=1_000_000, environ={}) is True
    bu.mark_attempt(root, now=1_000_000)
    assert bu.fork_due(root, now=1_000_000 + 60, environ={}) is False
    assert bu.fork_due(root, now=1_000_000 + bu.PROC_INTERVAL_SEC, environ={}) is True
    assert bu.proc_interval_sec({"STAYTURGID_BATTERY_USE_PROC_SEC": "1"}) == bu.PROC_INTERVAL_SEC


def test_record_dumps_on_the_uid_interval_and_diffs_the_next_one(tmp_path):
    root = tmp_path / "stg"
    proc = tmp_path / "procroot"
    boot = tmp_path / "boot_id"
    boot.write_text("boot-a\n")
    _write_proc(proc, 42, 100, 50, 999, b"python\0stayturgid_repair.py\0")
    now = 1_700_000_000
    _status(root, now, 3_000_000)
    calls, run = _runner(CHECKIN)
    first = bu.record(str(root), now, runner=run, proc_root=str(proc), boot_id_path=str(boot), environ={})
    assert len(calls) == 1
    assert "--reset" not in calls[0][0]
    assert first["kind"] == "uid"
    assert first["tracked_mah"] == 18.75
    assert first["gauge"]["charge_counter"] == 3_000_000
    assert first["gauge"]["current"] == -180000
    assert "d_charge_uah" not in first
    assert "d_cpu_ticks" not in first
    assert first["procs"][0]["cmd"] == "python stayturgid_repair.py"
    assert first["procs"][0]["cpu_ticks"] == 150

    _write_proc(proc, 42, 110, 55, 999, b"python\0stayturgid_repair.py\0")
    _status(root, now + 100, 2_990_000)
    later = CHECKIN.replace("9,10123,l,pwi,uid,15.5", "9,10123,l,pwi,uid,16.0")
    later = later.replace("3600000,p,4", "3601000,p,5")
    calls2, run2 = _runner(later)
    second = bu.record(
        str(root),
        now + 100,
        force=True,
        runner=run2,
        proc_root=str(proc),
        boot_id_path=str(boot),
        environ={},
    )
    assert len(calls2) == 1
    assert second["d_charge_uah"] == -10000
    assert second["d_cpu_ticks"] == 15
    termux = next(row for row in second["packages"] if row["pkg"] == "com.termux")
    assert termux["d_mah"] == 0.5
    assert termux["d_wakelock_partial_ms"] == 1000
    assert "window_reset" not in termux


def test_charge_window_restart_does_not_look_like_negative_use(tmp_path):
    root = str(tmp_path)
    calls, run = _runner(CHECKIN)
    bu.record(
        root, 2_000_000, runner=run, proc_root=str(tmp_path / "empty"), boot_id_path=str(tmp_path / "nope"), environ={}
    )
    restarted = CHECKIN.replace("9,10123,l,pwi,uid,15.5", "9,10123,l,pwi,uid,1.0")
    _, run2 = _runner(restarted)
    second = bu.record(
        root,
        2_000_100,
        force=True,
        runner=run2,
        proc_root=str(tmp_path / "empty"),
        boot_id_path=str(tmp_path / "nope"),
        environ={},
    )
    termux = next(row for row in second["packages"] if row["pkg"] == "com.termux")
    assert termux["window_reset"] is True
    assert "d_mah" not in termux
    assert termux["mah"] == 1.0


def test_failed_dump_retries_later_not_on_the_next_call(tmp_path):
    root = str(tmp_path)
    calls, run = _runner("", rc=1)
    now = 3_000_000
    sample = bu.record(
        root, now, runner=run, proc_root=str(tmp_path / "p"), boot_id_path=str(tmp_path / "b"), environ={}
    )
    assert sample["uid_error"]
    assert len(calls) == 1
    calls.clear()
    bu.record(root, now + 60, runner=run, proc_root=str(tmp_path / "p"), boot_id_path=str(tmp_path / "b"), environ={})
    assert calls == []
    bu.record(
        root,
        now + bu.UID_RETRY_SEC,
        runner=run,
        proc_root=str(tmp_path / "p"),
        boot_id_path=str(tmp_path / "b"),
        environ={},
    )
    assert len(calls) == 1


def test_truncated_dump_is_not_a_baseline_and_is_not_retried_immediately(tmp_path):
    root = str(tmp_path)
    _, run = _runner(CHECKIN, truncated=True)
    sample = bu.record(
        root, 4_000_000, runner=run, proc_root=str(tmp_path / "p"), boot_id_path=str(tmp_path / "b"), environ={}
    )
    assert sample["uid_partial"] is True
    state = json.loads((tmp_path / "state" / "battery-use.json").read_text())
    assert "uids" not in state
    calls, run2 = _runner(CHECKIN)
    bu.record(root, 4_000_060, runner=run2, proc_root=str(tmp_path / "p"), boot_id_path=str(tmp_path / "b"), environ={})
    assert calls == []


def test_no_local_adb_skips_the_dump(tmp_path):
    root = tmp_path
    (root / "env").write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n')
    calls, run = _runner(CHECKIN)
    sample = bu.record(
        str(root),
        5_000_000,
        force=True,
        runner=run,
        proc_root=str(tmp_path / "p"),
        boot_id_path=str(tmp_path / "b"),
        environ={},
    )
    assert calls == []
    assert sample["uid_skipped"] == "no_local_adb"


def test_a_new_boot_does_not_diff_process_cpu(tmp_path):
    root = str(tmp_path / "stg")
    proc = tmp_path / "proc"
    boot = tmp_path / "boot"
    boot.write_text("one\n")
    _write_proc(proc, 7, 10, 0, 5, b"sshd\0")
    bu.record(root, 6_000_000, runner=_runner("", rc=1)[1], proc_root=str(proc), boot_id_path=str(boot), environ={})
    boot.write_text("two\n")
    _write_proc(proc, 7, 10, 0, 5, b"sshd\0")
    second = bu.record(
        root,
        6_001_000,
        runner=_runner("", rc=1)[1],
        proc_root=str(proc),
        boot_id_path=str(boot),
        environ={},
    )
    assert "d_cpu_ticks" not in second


def test_boot_loop_forks_the_sampler_instead_of_every_pass():
    text = (REPO / "device/termux/py/start_adb.py").read_text()
    assert "_run_battery_use()" in text
    assert "fork_due" in text
    assert "mark_attempt" in text


def test_device_tier_checks_the_deployed_sampler():
    import device_tier as dt

    assert "stayturgid_battery_use.py" in dt.TRACKED_SCRIPTS
    assert "stayturgid_battery_use.py" in dt.REMOTE_GATHER


def test_sampler_is_executable():
    mode = os.stat(REPO / "device/termux/py/stayturgid_battery_use.py").st_mode
    assert mode & 0o111


def test_usage_rejects_unknown_arguments(capsys):
    assert bu.main(["--reset"]) == 2
    assert "usage:" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Hardening tests (synthetic probes built from split literals)
# ---------------------------------------------------------------------------

_SEP = ":" + "//"
_AT = "@"
_COL = ":"
_AUTH = "Author" + "ization"
_PAUTH = "Proxy-" + _AUTH
_BEAR = "Bear" + "er"
_BASIC = "Bas" + "ic"
_DIG = "Dig" + "est"
_RESP = "resp" + "onse"
_CRED = "Cred" + "ential"
_AWS4 = "aws4" + "_request"
_SIG = "Sign" + "ature"
_PEM_B = "-----" + "BEG" + "IN "
_PEM_E = "-----" + "EN" + "D "
_PK = "PRIV" + "ATE " + "KEY"
_EX = "EX" + "ID1"
_D_COM = "example.com"
_D_TEST = "example.test"
_D_EVIL = "evil.test"


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _StrSub(str):
    pass


def _uri(scheme, user, secret, host, path=""):
    cred = "".join([user, _COL, secret, _AT]) if secret is not None else "".join([user, _AT])
    return "".join([scheme, _SEP, cred, host, path])


@pytest.mark.parametrize(
    "bad_val",
    [
        True,
        False,
        _IntSub(600),
        _FloatSub(600.0),
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        -10,
        10**400,
        "1" + "0" * 400,
        "0",
        "-60",
        "1_000",
        "\u0666\u0660",
        "60.5",
        "",
        "  ",
        _StrSub("600"),
        b"600",
        None,
    ],
)
def test_interval_and_timeout_reject_invalid_primitives(bad_val):
    env_p = {bu.ENV_PROC_SEC: bad_val}
    env_u = {bu.ENV_UID_SEC: bad_val}
    env_d = {bu.ENV_DUMP_TIMEOUT: bad_val}
    assert bu.proc_interval_sec(env_p) == bu.PROC_INTERVAL_SEC
    assert bu.uid_interval_sec(env_u) == bu.UID_INTERVAL_SEC
    assert bu.dump_timeout_sec(env_d) == bu.DUMP_TIMEOUT_SEC
    assert bu._interval(env_p, bu.ENV_PROC_SEC, 1800, 60) == 1800


def test_interval_accepts_valid_exact_values():
    assert bu.proc_interval_sec({bu.ENV_PROC_SEC: 120}) == 120
    assert bu.proc_interval_sec({bu.ENV_PROC_SEC: "120"}) == 120
    assert bu.uid_interval_sec({bu.ENV_UID_SEC: 600}) == 600
    assert bu.dump_timeout_sec({bu.ENV_DUMP_TIMEOUT: 20}) == 20
    assert bu.dump_timeout_sec({bu.ENV_DUMP_TIMEOUT: 41}) == bu.DUMP_TIMEOUT_SEC
    assert bu.dump_timeout_sec({bu.ENV_DUMP_TIMEOUT: 4}) == bu.DUMP_TIMEOUT_SEC


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, _IntSub(15), _FloatSub(15.0), 15.0, float("nan"), float("inf"), float("-inf"), 0, -1, 10**400, 301],
)
def test_dumpsys_command_rejects_invalid_timeout(bad_timeout):
    with pytest.raises(ValueError):
        bu.dumpsys_command(bad_timeout)


def test_default_root_home_validation(monkeypatch):
    # Absent HOME uses pwd fallback.
    monkeypatch.setattr(bu.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir="/var/empty"))
    assert bu.default_root({}) == "/var/empty/.stayturgid"

    # Absent HOME with pwd failure fails closed.
    def _boom(_uid):
        raise KeyError("missing")

    monkeypatch.setattr(bu.pwd, "getpwuid", _boom)
    with pytest.raises(ValueError):
        bu.default_root({})

    # Present-invalid HOME fails closed instead of falling back.
    monkeypatch.setattr(bu.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir="/var/empty"))
    for bad in ["", "   ", "relative/dir", "/a/../b", "/a\x00b", "/a\nb", "/", _StrSub("/var/empty"), b"/var/empty", 1]:
        with pytest.raises(ValueError):
            bu.default_root({"HOME": bad})

    assert bu.default_root({"HOME": "/var/empty"}) == "/var/empty/.stayturgid"


def test_numeric_helpers_reject_bool_subclasses_nonfinite_and_huge():
    assert bu._counter_delta(True, 10) == (None, False)
    assert bu._counter_delta(1, _IntSub(2)) == (None, False)
    assert bu._counter_delta(_FloatSub(1.0), 2.0) == (None, False)
    assert bu._counter_delta(float("nan"), 2.0) == (None, False)
    assert bu._counter_delta(1.0, float("inf")) == (None, False)
    assert bu._counter_delta(0, 10**400) == (None, False)
    assert bu._counter_delta(10**400, 0) == (None, False)
    assert bu.proc_delta({"1:2": True}, [{"pid": 1, "start": 2, "cpu_ticks": 5}]) is None
    assert bu.proc_delta({"1:2": _IntSub(1)}, [{"pid": 1, "start": 2, "cpu_ticks": 5}]) is None
    assert bu._uid_due({"uid_ts": True}, 1000, False, 300) is True
    assert bu._uid_due({"uid_ts": _FloatSub(999.0)}, 1000, False, 300) is True
    assert bu._uid_due({"uid_ts": float("nan")}, 1000, False, 300) is True
    assert bu._tracked_mah([{"pkg": "com.termux", "mah": True}]) is None
    assert bu._tracked_mah([{"pkg": "com.termux", "mah": float("inf")}]) is None


def test_load_state_json_preparse_blocks_bombs_before_json_loads(tmp_path, monkeypatch):
    calls = 0
    real_loads = json.loads

    def _counting_loads(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(bu.json, "loads", _counting_loads)

    cases = {
        "bomb_50k_arr": "[" + "0," * 50000 + "0]",
        "bomb_50k_obj": "{" + ",".join('"k%d":1' % i for i in range(25000)) + "}",
        "depth_200": "[" * 200 + "0" + "]" * 200,
        "depth_200_obj": '{"a":' * 200 + "1" + "}" * 200,
        "d4301": '{"n":' + "1" * 4301 + "}",
        "surrogate_hi": '{"s":"\\ud800"}',
        "surrogate_lo": '{"s":"\\udc00"}',
        "surrogate_pair_bad": '{"s":"\\ud800\\u0041"}',
        "nan_const": '{"x":NaN}',
        "inf_const": '{"x":Infinity}',
        "leading_zero": '{"x":01}',
        "bad_escape": '{"x":"\\q"}',
    }
    for name, body in cases.items():
        p = tmp_path / (name + ".json")
        p.write_text(body, encoding="utf-8")
        assert bu.load_state(str(p)) == {}, name
    assert calls == 0

    # Valid surrogate pair and normal object pass through json.loads.
    ok = tmp_path / "ok.json"
    ok.write_text('{"emoji":"\\ud83d\\ude00","n":42}', encoding="utf-8")
    loaded = bu.load_state(str(ok))
    assert loaded == {"emoji": "\U0001f600", "n": 42}
    assert calls == 1

    # Duplicate keys rejected by object_pairs_hook.
    dup = tmp_path / "dup.json"
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    assert bu.load_state(str(dup)) == {}

    # Raw lone surrogate bytes rejected on strict UTF-8 decode before json.loads.
    before_raw = calls
    raw_sur = tmp_path / "raw_sur.json"
    raw_sur.write_bytes(b'{"a":"\xed\xa0\x80"}')
    assert bu.load_state(str(raw_sur)) == {}
    assert calls == before_raw


def test_load_and_save_reject_symlinks_and_preserve_modes(tmp_path, monkeypatch):
    real = tmp_path / "real.json"
    real.write_text('{"ok":true}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert bu.load_state(str(link)) == {}

    sub_real = tmp_path / "sub_real"
    sub_real.mkdir()
    (sub_real / "battery-use.json").write_text('{"ok":true}', encoding="utf-8")
    sub_link = tmp_path / "sub_link"
    sub_link.symlink_to(sub_real)
    assert bu.load_state(str(sub_link / "battery-use.json")) == {}

    with pytest.raises(OSError) as exc_info:
        bu.save_state(str(link), {"a": 1})
    assert exc_info.value.errno == errno.ELOOP

    # save_state sets 0600 before fsync and tolerates EINVAL/EROFS/ENOTSUP/EOPNOTSUPP on dir fsync.
    events = []
    real_fchmod = os.fchmod
    real_fsync = os.fsync

    for ignored_name in ("EINVAL", "EROFS", "ENOTSUP", "EOPNOTSUPP"):
        if not hasattr(errno, ignored_name):
            continue
        ignored_errno = getattr(errno, ignored_name)
        target = tmp_path / ("state_" + ignored_name) / "battery-use.json"
        events.clear()

        def _fchmod(fd, mode):
            events.append(("fchmod", mode))
            return real_fchmod(fd, mode)

        def _fsync(fd):
            st_mode = os.fstat(fd).st_mode
            if stat.S_ISDIR(st_mode):
                events.append(("dir_fsync", ignored_errno))
                raise OSError(ignored_errno, ignored_name)
            events.append(("file_fsync", stat.S_IMODE(st_mode)))
            return real_fsync(fd)

        monkeypatch.setattr(bu.os, "fchmod", _fchmod)
        monkeypatch.setattr(bu.os, "fsync", _fsync)
        bu.save_state(str(target), {"v": 1})
        assert events[0] == ("fchmod", 0o600)
        assert events[1] == ("file_fsync", 0o600)
        assert events[2] == ("dir_fsync", ignored_errno)
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o600

    # Non-ignored dir fsync error propagates.
    def _fsync_eio(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "io error")
        return real_fsync(fd)

    monkeypatch.setattr(bu.os, "fchmod", real_fchmod)
    monkeypatch.setattr(bu.os, "fsync", _fsync_eio)
    with pytest.raises(OSError) as io_exc:
        bu.save_state(str(tmp_path / "eio_state" / "battery-use.json"), {"v": 1})
    assert io_exc.value.errno == errno.EIO

    # append_log rejects symlinks and hardlinks and enforces size caps.
    monkeypatch.setattr(bu.os, "fsync", real_fsync)
    log_real = tmp_path / "real.jsonl"
    log_real.write_text("", encoding="utf-8")
    log_link = tmp_path / "link.jsonl"
    log_link.symlink_to(log_real)
    with pytest.raises(OSError) as log_exc:
        bu.append_log(str(log_link), {"k": 1})
    assert log_exc.value.errno == errno.ELOOP

    hard = tmp_path / "hard.jsonl"
    os.link(log_real, hard)
    with pytest.raises(OSError) as hl_exc:
        bu.append_log(str(hard), {"k": 1})
    assert hl_exc.value.errno == errno.EMLINK

    ok_log = tmp_path / "logs" / "ok.jsonl"
    bu.append_log(str(ok_log), {"k": 1})
    assert stat.S_IMODE(os.stat(ok_log).st_mode) == 0o600
    with pytest.raises(ValueError):
        bu.append_log(str(ok_log), {"blob": "x" * (bu.MAX_LOG_ENTRY_BYTES + 1)})


@pytest.mark.parametrize(
    ("alias", "target", "priv_uid", "priv_mode", "leaf_uid", "leaf_mode", "link_mode", "link_uid", "should_ok"),
    [
        ("var", "private/var", 0, 0o40755, 0, 0o40755, 0o120755, 0, True),
        ("tmp", "private/tmp", 0, 0o40755, 0, 0o41777, 0o120755, 0, True),
        ("etc", "/private/etc", 0, 0o40755, 0, 0o40755, 0o120755, 0, True),
        ("var", "private/var", 0, 0o40755, 0, 0o41777, 0o120755, 0, False),
        ("etc", "private/etc", 0, 0o40755, 0, 0o41777, 0o120755, 0, False),
        ("tmp", "private/tmp", 0, 0o41777, 0, 0o41777, 0o120755, 0, False),
        ("var", "private/var", 501, 0o40755, 0, 0o40755, 0o120755, 0, False),
        ("var", "private/var", 0, 0o40775, 0, 0o40755, 0o120755, 0, False),
        ("var", "private/var", 0, 0o40755, 501, 0o40755, 0o120755, 0, False),
        ("var", "private/var", 0, 0o40755, 0, 0o40775, 0o120755, 0, False),
        ("var", "private/var", 0, 0o40755, 0, 0o40755, 0o120755, 501, False),
        ("var", "private/var", 0, 0o40755, 0, 0o40755, 0o040755, 0, False),
        ("var", "private/evil", 0, 0o40755, 0, 0o40755, 0o120755, 0, False),
        ("var", "../private/var", 0, 0o40755, 0, 0o40755, 0o120755, 0, False),
    ],
)
def test_macos_root_alias_helper_enforces_checks_and_nofollow(
    monkeypatch, alias, target, priv_uid, priv_mode, leaf_uid, leaf_mode, link_mode, link_uid, should_ok
):
    monkeypatch.setattr(bu.sys, "platform", "darwin")
    open_calls = []
    closed = []
    real_fstat = os.fstat
    real_close = os.close

    def _fake_open(path, flags, dir_fd=None):
        open_calls.append((path, flags, dir_fd))
        if path == "private" and dir_fd == 100:
            return 200
        if path == alias and dir_fd == 200:
            return 300
        raise OSError(errno.ELOOP, path)

    def _fake_lstat(path, dir_fd=None):
        assert path == alias and dir_fd == 100
        return SimpleNamespace(st_mode=link_mode, st_uid=link_uid)

    def _fake_readlink(path, dir_fd=None):
        assert path == alias and dir_fd == 100
        return target

    def _fake_fstat(fd):
        if fd == 200:
            return SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid)
        if fd == 300:
            return SimpleNamespace(st_mode=leaf_mode, st_uid=leaf_uid)
        return real_fstat(fd)

    def _fake_close(fd):
        if fd in (100, 200, 300):
            closed.append(fd)
            return None
        return real_close(fd)

    monkeypatch.setattr(bu.os, "open", _fake_open)
    monkeypatch.setattr(bu.os, "lstat", _fake_lstat)
    monkeypatch.setattr(bu.os, "readlink", _fake_readlink)
    monkeypatch.setattr(bu.os, "fstat", _fake_fstat)
    monkeypatch.setattr(bu.os, "close", _fake_close)

    if should_ok:
        assert bu._open_macos_root_alias(100, alias) == 300
        assert closed == [200]
        assert open_calls[0][0] == "private" and (open_calls[0][1] & os.O_NOFOLLOW) != 0
        assert open_calls[1][0] == alias and (open_calls[1][1] & os.O_NOFOLLOW) != 0
    else:
        with pytest.raises(OSError):
            bu._open_macos_root_alias(100, alias)
        for _, flags, _ in open_calls:
            assert (flags & os.O_NOFOLLOW) != 0


def test_macos_root_alias_rejected_on_linux(monkeypatch):
    monkeypatch.setattr(bu.sys, "platform", "linux")
    with pytest.raises(OSError) as exc:
        bu._open_macos_root_alias(100, "var")
    assert exc.value.errno == errno.ELOOP


def test_default_runner_guards_timeout_truncation_and_none_pipes(monkeypatch):
    # Invalid command and timeouts fail closed.
    assert bu.default_runner([], 5)["err"] == "invalid command"
    assert bu.default_runner(["echo", "a\x00b"], 5)["err"] == "invalid command"
    for bad in [True, _IntSub(5), _FloatSub(5.0), float("nan"), float("inf"), 0, -1, 10**400]:
        assert bu.default_runner([sys.executable, "-c", "pass"], bad)["err"] == "invalid timeout"

    # Normal run + sanitized stderr.
    noisy_url = _uri("https", "alice", _EX, _D_EVIL, "/p")
    res = bu.default_runner(
        [sys.executable, "-c", "import sys; print('ok'); sys.stderr.write('\\x1b[31m' + sys.argv[1])", noisy_url],
        5.0,
    )
    assert res["rc"] == 0
    assert res["text"].strip() == "ok"
    assert res["truncated"] is False
    assert _EX not in res["err"] and "\x1b" not in res["err"]

    # Timeout kills process group and returns timeout.
    t0 = time.monotonic()
    timed = bu.default_runner(
        [
            sys.executable,
            "-c",
            "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); time.sleep(30)",
        ],
        0.25,
    )
    assert timed["rc"] is None and timed["err"] == "timeout"
    assert time.monotonic() - t0 < 4.0

    # Output cap triggers truncation and kills process.
    monkeypatch.setattr(bu, "MAX_DUMP_BYTES", 1024)
    monkeypatch.setattr(bu, "MAX_COMBINED_BYTES", 2048)
    trunc = bu.default_runner(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A' * 100000); sys.stdout.flush()"],
        5.0,
    )
    assert trunc["truncated"] is True
    assert len(trunc["text"]) == 1024

    # Explicit stdout/stderr is None guard (no assert).
    killed = []

    class _FakeProc:
        pid = 999999
        stdout = None
        stderr = None
        returncode = -9

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(bu.subprocess, "Popen", lambda *a, **kw: _FakeProc())
    monkeypatch.setattr(bu, "_terminate_process_group", lambda proc: killed.append(proc.pid))
    miss = bu.default_runner(["echo", "hi"], 5)
    assert miss == {"rc": None, "text": "", "err": "missing subprocess pipe", "truncated": False}
    assert killed == [999999]


def test_parsers_use_strict_lf_splitting_and_reject_huge_numbers_and_nonfinite():
    # Vertical tab, form feed, CR, NEL, LS, PS must not split records.
    evil = "9,0,l,wl,tag\x0b9,10123,l,pwi,uid,99,0,f,0,10,p,1,0,w,0"
    parsed = bu.parse_checkin(evil)
    assert 10123 not in parsed["uids"]
    assert list(parsed["uids"]) == [0]
    assert parsed["uids"][0]["mah_parts"] == {}
    assert len(parsed["uids"][0]["wakelocks"]) == 1

    # d4301 integers and NaN/inf floats are rejected.
    huge_int = "1" * 4301
    bad_lines = "\n".join(
        [
            "9,0,l,pws,nan,inf",
            "9,10123,l,pwi,cpu,nan",
            "9,10123,l,pwi,wifi,inf",
            "9,10123,l,wl,w," + huge_int + ",f,0,0,p,0,0,w,0",
            "9,10123,l,jb,j," + huge_int + ",1",
            "9,10123,l,pr,p," + huge_int + ",0",
        ]
    )
    p2 = bu.parse_checkin(bad_lines)
    assert p2["capacity_mah"] is None
    assert p2["uids"] == {}

    # Linear-time dedup on 10k packages under one UID.
    many_pkgs = "\n".join("9,0,i,uid,10123,pkg.%d" % i for i in range(10000))
    t0 = time.monotonic()
    p3 = bu.parse_checkin(many_pkgs)
    assert len(p3["uids"][10123]["pkgs"]) == 10000
    assert time.monotonic() - t0 < 0.5


def test_sanitizer_46_secret_probes():
    probes = [
        # 1-8: URI credentials incl. commas/semicolons in password and multi-URL splits.
        (_uri("https", "alice", _EX, _D_COM, "/a"), [_EX]),
        (_uri("https", "alice", _EX + ",p1;p2", _D_COM, "/a"), [_EX, "p1;p2"]),
        (_uri("https", "u1", _EX, _D_COM) + "," + _uri("https", "u2", "SE" + "C2", _D_TEST), [_EX, "SE" + "C2"]),
        (_uri("https", "u1", _EX, _D_COM) + ";" + _uri("https", "u2", "SE" + "C2", _D_TEST), [_EX, "SE" + "C2"]),
        (_uri("http", "u1", "a,b", _D_COM) + "," + _uri("http", "u2", "c;d", _D_TEST), ["a,b", "c;d"]),
        ("https" + _SEP + _D_COM + "/go/" + _uri("https", "u", _EX, _D_EVIL, "/x"), [_EX]),
        (_uri("https", "u", _EX, _D_COM) + "/?next=" + _uri("https", "u2", "SE" + "C2", _D_EVIL), [_EX, "SE" + "C2"]),
        (_uri("jdbc:postgresql", "dbu", _EX, _D_COM, "/db"), [_EX]),
        # 9-14: other known schemes.
        (_uri("mongodb+srv", "mbu", _EX, _D_COM, "/db"), [_EX]),
        (_uri("git+ssh", "gu", _EX, _D_COM, "/repo"), [_EX]),
        (_uri("redis", "ru", _EX, _D_COM, "/0"), [_EX]),
        (_uri("sftp", "su", _EX, _D_COM, "/f"), [_EX]),
        (_uri("amqp", "au", _EX, _D_COM, "/v"), [_EX]),
        (_uri("wss", "wu", _EX, _D_COM, "/ws"), [_EX]),
        # 15-21: slash / multi-@ authority edge cases.
        (_uri("https", "u", _EX + _AT + "s/w", _D_EVIL, "/p"), [_EX, "s/w"]),
        ("u" + _COL + _EX + _AT + "s/w" + _AT + _D_EVIL + "/p", [_EX, "s/w"]),
        (_uri("https", "u", _EX + _AT + "s.com/w", _D_EVIL, "/p"), [_EX, "s.com/w"]),
        ("u" + _COL + _EX + _AT + "s.com/w" + _AT + _D_EVIL + "/p", [_EX, "s.com/w"]),
        ("alice/" + _EX + _AT + _D_EVIL, [_EX]),
        ("usr" + _COL + "/" + _AT + _D_TEST, ["usr"]),
        ("usr" + _COL + "//" + _AT + _D_TEST, ["usr"]),
        # 22-26: nested usr://, matrix params, and pct-encoded matrix params.
        ("https" + _SEP + "usr" + _COL + "//" + _AT + _D_TEST, ["usr"]),
        ("https" + _SEP + _D_COM + "/app;jsessionid=" + _EX + "/view", [_EX]),
        ("https" + _SEP + _D_COM + "/app;phpsessid=" + _EX + ";foo=bar", [_EX]),
        ("https" + _SEP + _D_COM + "/app;aspsessionid=" + _EX, [_EX]),
        ("https" + _SEP + _D_COM + "/app%3Bjsessionid%3D" + _EX, [_EX]),
        # 27-32: query and fragment secret params.
        ("https" + _SEP + _D_COM + "/p?token=" + _EX + "&page=2", [_EX]),
        ("https" + _SEP + _D_COM + "/p?access_token=" + _EX, [_EX]),
        ("https" + _SEP + _D_COM + "/p?api-key=" + _EX, [_EX]),
        ("https" + _SEP + _D_COM + "/p?x-amz-signature=" + _EX, [_EX]),
        ("https" + _SEP + _D_COM + "/p#access_token=" + _EX, [_EX]),
        ("?password=" + _EX + "&page=2", [_EX]),
        # 33-38: 1..4 round pct-encoded keys, nested ?next=, and bare pct-encoded ?/#/next=.
        ("?%74oken=" + _EX, [_EX]),
        ("?%2574oken=" + _EX, [_EX]),
        ("?%252574oken=" + _EX, [_EX]),
        ("?next=%252Flogin%253Ftoken%253D" + _EX, [_EX]),
        ("foo%3Ftoken%3D" + _EX, [_EX]),
        ("foo%23access_token%3D" + _EX, [_EX]),
        ("next%3D%252Flogin%253Ftoken%253D" + _EX, [_EX]),
        # 39-44: Authorization & Proxy-Authorization variants.
        (_AUTH + _COL + " x", [" x"]),
        (_AUTH + _COL + " abc", [" abc"]),
        (_AUTH + _COL + " " + _BEAR + " " + _EX, [_EX]),
        (_PAUTH + _COL + " " + _BASIC + " " + _EX, [_EX]),
        (_AUTH + _COL + ' "Custom ' + _EX + '\\"tail"', [_EX]),
        (
            _AUTH + _COL + " " + _DIG + ' username="u", ' + _RESP + '="' + _EX + '\\"q"',
            [_EX],
        ),
        (
            _AUTH + _COL + ' Hawk id="u", mac="' + _EX + '"',
            [_EX],
        ),
        (
            _AUTH
            + _COL
            + " AWS4-HMAC-SHA256 "
            + _CRED
            + "="
            + _EX
            + "/20261220/us-east-1/s3/"
            + _AWS4
            + ", "
            + _SIG
            + "=SE"
            + "CSIG",
            [_EX, "SE" + "CSIG"],
        ),
    ]
    # Add PEM complete, truncated, and bare header probes (plus escaped JSON auth & comma bare token).
    pem_full = _PEM_B + _PK + "-----\nMIIE" + _EX + "\n" + _PEM_E + _PK + "-----"
    pem_trunc = _PEM_B + _PK + "-----\nMIIE" + _EX + "\nnext line ok"
    pem_bare = "err: " + _PEM_B + "OPENSSH " + _PK
    escaped_auth = '\\"' + _AUTH + '\\": \\"' + _BEAR + " " + _EX + '\\", \\"ok\\": 1'
    probes.extend(
        [
            (pem_full, [_EX]),
            (pem_trunc, [_EX]),
            (pem_bare, ["OPENSSH"]),
            (escaped_auth, [_EX]),
            ("ok,token=" + _EX, [_EX]),
            ("https" + _SEP + "u" + _COL + _EX + _AT + "s/w" + _AT + _D_EVIL + "/@alice/repo", [_EX]),
            ("?%25252574oken=" + _EX, [_EX]),
            ("?next=%2525252Flogin%2525253Ftoken%2525253D" + _EX, [_EX]),
            ("Author\x1b[31mization" + _COL + " " + _BEAR + " " + _EX, [_EX]),
            (_AUTH + _COL + " " + _DIG + ' u="a",\n  ' + _RESP + '="' + _EX + '"\nnext ok', [_EX]),
        ]
    )
    assert len(probes) >= 46
    for raw, forbidden in probes:
        cleaned = bu._sanitize_text(raw)
        for secret in forbidden:
            assert secret not in cleaned, (raw, cleaned, secret)


def test_sanitizer_22_ansi_probes():
    probes = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[2;10Hpos", "pos"),
        ("\x1b[?25lhide", "hide"),
        ("pre\x1b[31", "pre"),
        ("\x1b[31\x1b[0mok", "ok"),
        ("\x1b[31\nline", "\nline"),
        ("\x1b[31\x07bell", "bell"),
        ("\x9b31mc1\x9b0m", "c1"),
        ("end\x9b?25", "end"),
        ("\x1b]0;title\x07ok", "ok"),
        ("\x1b]0;title\x1b\\ok", "ok"),
        ("\x1b]0;title\x9cok", "ok"),
        ("\x1b]0;multi\nline\x1b\\ok", "ok"),
        ("\x9d0;c1osc\x9cok", "ok"),
        ("\x1bPmulti\ndcs\x1b\\ok", "ok"),
        ("\x90c1dcs\x9cok", "ok"),
        ("\x1bXmulti\nsos\x1b\\ok", "ok"),
        ("\x98c1sos\x9cok", "ok"),
        ("\x1b^multi\npm\x1b\\ok", "ok"),
        ("\x9ec1pm\x9cok", "ok"),
        ("\x1b_multi\napc\x1b\\ok", "ok"),
        ("\x9fc1apc\x9cok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b(Bascii", "ascii"),
        ("trail\x1b", "trail"),
        ("a\x00b\x07c\x08d\x0be\x0cf\rg\x18h\x1ai\x7fj\x80k\x85l", "abcdefghijkl"),
    ]
    assert len(probes) >= 22
    for raw, expected in probes:
        assert bu._sanitize_text(raw) == expected, (raw, expected)


def test_sanitizer_7_preservation_probes():
    keep = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "https" + _SEP + "[::1]:8080/@alice/repo?page=2&sort=asc#section-2",
    ]
    assert len(keep) == 7
    for text in keep:
        assert bu._sanitize_text(text) == text


def test_sanitizer_18_50k_benchmarks():
    u_benign = "https" + _SEP + _D_COM + "/a"
    u_cred = _uri("https", "u", _EX, _D_COM, "/a")
    cases = [
        ("comma_benign", ",".join([u_benign] * 50000)),
        ("comma_cred", ",".join([u_cred] * 50000)),
        ("semi_benign", ";".join([u_benign] * 50000)),
        ("semi_cred", ";".join([u_cred] * 50000)),
        ("nested_scheme", "https" + _SEP + _D_COM + ("/" + u_benign) * 50000),
        ("at_space", "a@b.test/ " * 50000),
        ("at_concat", "a@b.test/" * 50000),
        ("pct25_concat", "%25" * 50000),
        ("pct25_space", "%25 " * 50000),
        ("qa1_concat", "?a=1&" * 50000),
        ("qa1_space", "?a=1& " * 50000),
        ("pem_bare_concat", _PEM_B * 5950),
        ("pem_bare_nl", (_PEM_B + "\n") * 5950),
        ("pem_hdr_no_end", (_PEM_B + "X-----\n") * 5950),
        ("matrix_benign", "/p" + ";v=1" * 50000),
        ("ansi_sgr", "\x1b[31m" * 50000),
        ("ansi_unterm", "\x1b[" * 50000),
        ("unk_schemes", u_benign + "/" + ("unk" + _SEP) * 50000),
    ]
    assert len(cases) == 18
    for name, payload in cases:
        t0 = time.monotonic()
        out = bu._sanitize_text(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.1, "%s took %.4fs" % (name, elapsed)
        assert type(out) is str
