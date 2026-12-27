"""Unit tests for the Mac-hub battery watch (control/lib/battery_watch.py)."""

import datetime

import battery_watch as bw

NOW = datetime.datetime(2026, 10, 5, 15, 0).timestamp()


def phone(**kw):
    st = {"ts": NOW, "pct": 60, "status": "DISCHARGING", "plugged": "UNPLUGGED", "eta_min": None, "last_charged": NOW}
    st.update(kw)
    return st


def test_parse_pmset_discharging():
    out = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t22%; discharging; 0:25 remaining present: true"
    st = bw.parse_pmset(out, NOW)
    assert st["pct"] == 22 and st["eta_min"] == 25 and not bw.on_charger(st)


def test_parse_pmset_charging_and_desktop():
    out = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t29%; charging; 2:17 remaining present: true"
    assert bw.on_charger(bw.parse_pmset(out, NOW))
    assert bw.parse_pmset("Now drawing from 'AC Power'", NOW) is None


def test_phone_low_by_eta_once_until_charged():
    mem = {}
    assert bw.evaluate("s24", phone(pct=40, eta_min=110), mem, NOW)
    assert bw.evaluate("s24", phone(pct=38, eta_min=100), mem, NOW) == []
    assert bw.evaluate("s24", phone(status="CHARGING", plugged="PLUGGED_AC"), mem, NOW) == []
    assert "s24" not in mem
    assert bw.evaluate("s24", phone(pct=40, eta_min=110), mem, NOW)


def test_phone_low_by_pct_without_eta():
    assert "15%" in bw.evaluate("p7a", phone(pct=15), {}, NOW)[0]
    assert bw.evaluate("p7a", phone(pct=16, eta_min=600), {}, NOW) == []


def test_eta_counts_down_from_status_time():
    # 150 min left as of 40 min ago -> 110 min now
    assert bw.evaluate("s24", phone(ts=NOW - 2400, eta_min=150), {}, NOW)


def test_stale_status_ignored():
    assert bw.evaluate("s24", phone(ts=NOW - 3 * 3600, pct=5), {}, NOW) == []


def test_mac_threshold_is_30_min():
    mac = {"ts": NOW, "pct": 30, "status": "discharging", "on_charger": False, "eta_min": 45}
    assert bw.evaluate("mac", mac, {}, NOW, computer=True) == []
    mac["eta_min"] = 25
    assert bw.evaluate("mac", mac, {}, NOW, computer=True)


def test_not_charged_in_24h():
    msgs = bw.evaluate("hd8", phone(last_charged=NOW - 30 * 3600), {}, NOW)
    assert any("30h" in m for m in msgs)


def test_rollcall_once_at_21():
    at21 = datetime.datetime(2026, 10, 5, 21, 10).timestamp()
    statuses = {
        "s24": phone(ts=at21, pct=40),
        "p7a": phone(ts=at21, pct=80),
        "t2e": phone(ts=at21, pct=20, status="CHARGING"),
        "hd8": None,
        "new": {},  # reachable, no status file yet: not listed
    }
    mem = {}
    call = bw.rollcall(statuses, mem, at21)
    assert "s24: 40%" in call and "hd8: unreachable" in call
    assert "p7a" not in call and "t2e" not in call and "new" not in call
    assert bw.rollcall(statuses, mem, at21 + 600) is None
    assert bw.rollcall(statuses, {}, NOW) is None  # 15:00


def test_import_safe_with_missing_or_blank_home(monkeypatch, tmp_path):
    import importlib.util
    import os
    from pathlib import Path

    module_path = Path(bw.__file__).resolve()
    for home_val in (None, "", "   "):
        if home_val is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", home_val)
        spec = importlib.util.spec_from_file_location("battery_watch_env_test", module_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert isinstance(mod.ROOT, str) and mod.ROOT == ""
        assert isinstance(mod.STATE_FILE, str) and mod.STATE_FILE == ""
        assert isinstance(mod.NTFY_TOPIC_FILE, str) and mod.NTFY_TOPIC_FILE == ""
        assert mod._load() == {}
        mod.ntfy("hello")
        try:
            mod._save({"ok": True})
        except (OSError, ValueError):
            pass
        else:
            raise AssertionError("_save should fail closed when HOME is invalid")
        # Direct monkeypatching of STATE_FILE / NTFY_TOPIC_FILE still works.
        state_target = tmp_path / "state.json"
        monkeypatch.setattr(mod, "STATE_FILE", str(state_target))
        mod._save({"ok": 1})
        assert mod._load() == {"ok": 1}
        assert os.path.isfile(state_target)


def test_device_status_rejects_bad_hosts_and_passes_safe_argv(monkeypatch):
    import subprocess

    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, stdout='{"pct": 55}', stderr="")

    monkeypatch.setattr(bw.subprocess, "run", fake_run)
    for bad in ("", "-oProxyCommand=id", "--help", "host name", "host\nname", "host\x00", "host\x7f", 123):
        assert bw.device_status(bad) is None
    assert calls == []

    assert bw.device_status("s24") == {"pct": 55}
    assert len(calls) == 1
    argv, kw = calls[0]
    sep_idx = argv.index("--")
    assert argv[sep_idx + 1] == "s24"
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"


def test_device_status_rejects_bad_json_and_oversized_stdout(monkeypatch):
    import subprocess

    bad_payloads = [
        '{"pct": 1, "pct": 2}',
        '{"pct": NaN}',
        '{"pct": Infinity}',
        '{"pct": -Infinity}',
        '{"pct": 1e999}',
        "[1, 2, 3]",
        '"string"',
        "x" * (bw._MAX_STATUS_BYTES + 1),
    ]
    for payload in bad_payloads:
        monkeypatch.setattr(
            bw.subprocess,
            "run",
            lambda argv, _p=payload, **kw: subprocess.CompletedProcess(argv, 0, stdout=_p, stderr=""),
        )
        assert bw.device_status("s24") == {}

    monkeypatch.setattr(
        bw.subprocess,
        "run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 255, stdout='{"pct": 50}', stderr=""),
    )
    assert bw.device_status("s24") is None
    monkeypatch.setattr(
        bw.subprocess,
        "run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 1, stdout='{"pct": 50}', stderr=""),
    )
    assert bw.device_status("s24") == {}
    for bad_rc in (False, True):
        monkeypatch.setattr(
            bw.subprocess,
            "run",
            lambda argv, _rc=bad_rc, **kw: subprocess.CompletedProcess(argv, _rc, stdout='{"pct": 50}', stderr=""),
        )
        assert bw.device_status("s24") is None


def test_mac_status_checks_returncode_and_parse_pmset_guards(monkeypatch):
    import subprocess

    out = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t22%; discharging; 0:25 remaining present: true"
    calls = []

    def fail_run(argv, **kw):
        calls.append(kw)
        return subprocess.CompletedProcess(argv, 1, stdout=out, stderr="err")

    monkeypatch.setattr(bw.subprocess, "run", fail_run)
    assert bw.mac_status(NOW) is None
    assert calls[0]["stdin"] is subprocess.DEVNULL
    assert calls[0]["encoding"] == "utf-8"
    assert calls[0]["errors"] == "replace"
    for bad_rc in (False, True):
        monkeypatch.setattr(
            bw.subprocess,
            "run",
            lambda argv, _rc=bad_rc, **kw: subprocess.CompletedProcess(argv, _rc, stdout=out, stderr=""),
        )
        assert bw.mac_status(NOW) is None

    assert bw.parse_pmset(None, NOW) is None
    assert bw.parse_pmset(123, NOW) is None
    for bad_now in (float("nan"), float("inf"), float("-inf"), True, False):
        assert bw.parse_pmset(out, bad_now) is None


def test_ntfy_rejects_special_files_oversized_and_ssrf_topics(monkeypatch, tmp_path):
    import os

    opened = []

    class DummyResp:
        def close(self):
            pass

    def fake_urlopen(req, timeout=0):
        opened.append(req.full_url)
        return DummyResp()

    monkeypatch.setattr(bw.urllib.request, "urlopen", fake_urlopen)

    real_topic = tmp_path / "real_topic"
    real_topic.write_text("valid-topic", encoding="utf-8")
    link_topic = tmp_path / "link_topic"
    os.symlink(real_topic, link_topic)
    monkeypatch.setattr(bw, "NTFY_TOPIC_FILE", str(link_topic))
    bw.ntfy("alert")

    fifo_topic = tmp_path / "fifo_topic"
    os.mkfifo(fifo_topic)
    monkeypatch.setattr(bw, "NTFY_TOPIC_FILE", str(fifo_topic))
    bw.ntfy("alert")

    big_topic = tmp_path / "big_topic"
    big_topic.write_text("a" * (bw._MAX_TOPIC_BYTES + 1), encoding="utf-8")
    monkeypatch.setattr(bw, "NTFY_TOPIC_FILE", str(big_topic))
    bw.ntfy("alert")

    topic_file = tmp_path / "ntfy_topic"
    monkeypatch.setattr(bw, "NTFY_TOPIC_FILE", str(topic_file))
    for bad_topic in ("../x", "a/b", "a?x=1", "a#frag", "a b", "a\r\nb", "..", ".", "a" * 65, ""):
        topic_file.write_text(bad_topic, encoding="utf-8")
        bw.ntfy("alert")
    assert opened == []

    topic_file.write_text("my-topic_1.2\n", encoding="utf-8")
    bw.ntfy("alert")
    assert opened == ["https://ntfy.sh/my-topic_1.2"]


def test_send_continues_to_ntfy_when_hermes_raises(monkeypatch):
    seen = []

    def boom(channel, msg):
        raise RuntimeError("hermes down")

    monkeypatch.setattr(bw.hermes_notify, "notify", boom)
    monkeypatch.setattr(bw, "ntfy", lambda msg: seen.append(msg))
    bw.send("battery low")
    assert seen == ["battery low"]


def test_load_rejects_special_files_oversized_and_bad_json(monkeypatch, tmp_path):
    import os

    real_state = tmp_path / "real_state.json"
    real_state.write_text('{"ok": true}', encoding="utf-8")
    link_state = tmp_path / "link_state.json"
    os.symlink(real_state, link_state)
    monkeypatch.setattr(bw, "STATE_FILE", str(link_state))
    assert bw._load() == {}

    fifo_state = tmp_path / "fifo_state.json"
    os.mkfifo(fifo_state)
    monkeypatch.setattr(bw, "STATE_FILE", str(fifo_state))
    assert bw._load() == {}

    state_file = tmp_path / "state.json"
    monkeypatch.setattr(bw, "STATE_FILE", str(state_file))
    for payload in (
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": 1e999}',
        "[1, 2]",
        "x" * (bw._MAX_STATE_BYTES + 1),
    ):
        state_file.write_text(payload, encoding="utf-8")
        assert bw._load() == {}


def test_save_atomic_mode_symlink_and_nan(monkeypatch, tmp_path):
    import json
    import os
    import stat

    import pytest

    state_file = tmp_path / "nested" / "battery-watch.json"
    monkeypatch.setattr(bw, "STATE_FILE", str(state_file))
    bw._save({"devices": {"s24": {"low": True}}})
    assert json.loads(state_file.read_text(encoding="utf-8")) == {"devices": {"s24": {"low": True}}}
    assert stat.S_IMODE(os.lstat(state_file).st_mode) == 0o600
    assert list(state_file.parent.iterdir()) == [state_file]

    with pytest.raises(ValueError):
        bw._save({"bad": float("nan")})

    target = tmp_path / "target.json"
    target.write_text("keep", encoding="utf-8")
    link = tmp_path / "state_link.json"
    os.symlink(target, link)
    monkeypatch.setattr(bw, "STATE_FILE", str(link))
    with pytest.raises(OSError):
        bw._save({"overwrite": True})
    assert target.read_text(encoding="utf-8") == "keep"


def test_numeric_timestamp_and_corrupt_state_guards(monkeypatch):
    import pytest

    for bad in (float("nan"), float("inf"), float("-inf"), True, False, 10**400):
        assert bw._hm(bad) == "0m"

    assert bw.evaluate("s24", {"pct": 10}, {}, NOW) == []
    assert bw.evaluate("s24", phone(ts=float("nan"), pct=10), {}, NOW) == []
    assert bw.evaluate("s24", phone(ts=True, pct=10), {}, NOW) == []
    assert bw.evaluate("s24", phone(ts=NOW, pct=10), {}, float("nan")) == []
    assert bw.evaluate("s24", phone(ts=NOW, pct=10), {}, True) == []
    assert bw.evaluate("s24", phone(ts=10**20, pct=10), {}, 10**20)
    assert bw.evaluate("s24", "bad", {}, NOW) == []

    mem_eval = {"s24": "corrupt"}
    msgs = bw.evaluate("s24", phone(pct=10, eta_min=float("nan"), last_charged=float("inf")), mem_eval, NOW)
    assert len(msgs) == 1 and isinstance(mem_eval["s24"], dict)

    at21 = datetime.datetime(2026, 10, 5, 21, 10).timestamp()
    for bad_now in (float("nan"), float("inf"), True, 10**20):
        assert bw.rollcall({"s24": phone(ts=at21, pct=10)}, {}, bad_now) is None

    call = bw.rollcall(
        {
            "missing_ts": {"pct": 25},
            "huge_ts": {"ts": -(10**20), "pct": 30},
            "nan_ts": {"ts": float("nan"), "pct": 35},
            "corrupt": "bad",
            "down": None,
        },
        {},
        at21,
    )
    assert call is not None
    assert "missing_ts: 25% when last seen unknown" in call
    assert "huge_ts: 30% when last seen unknown" in call
    assert "nan_ts: 35% when last seen unknown" in call
    assert "down: unreachable" in call
    assert "corrupt" not in call

    monkeypatch.setattr(bw, "_load", lambda: {"devices": "corrupt"})
    monkeypatch.setattr(bw, "device_status", lambda host: phone(ts=NOW, pct=10) if host == "s24" else None)
    monkeypatch.setattr(bw, "mac_status", lambda now: None)
    monkeypatch.setattr(bw, "_save", lambda mem: None)
    monkeypatch.setattr(bw, "send", lambda msg: None)
    msgs_run = bw.run(["-oProxyCommand=id", "bad host", "s24"], now=NOW, dry=True)
    assert any("s24" in m for m in msgs_run)

    saved = []
    monkeypatch.setattr(bw, "_load", lambda: {"devices": {"_last": "corrupt", "s24": "bad"}})
    monkeypatch.setattr(bw, "device_status", lambda host: None)
    monkeypatch.setattr(bw, "_save", lambda mem: saved.append(mem))
    bw.run(["s24"], now=NOW, dry=False)
    assert isinstance(saved[0]["devices"]["_last"], dict)

    with pytest.raises(ValueError):
        bw.run(["s24"], now=float("nan"), dry=True)
    with pytest.raises(ValueError):
        bw.run(["s24"], now=True, dry=True)


def test_main_cli_guards_and_sanitization(monkeypatch, capsys):
    assert bw.main(["--unknown"]) == 2
    assert "usage:" in capsys.readouterr().err
    assert bw.main(["--dry-run", "--extra"]) == 2

    import stayturgid_device as dev

    monkeypatch.setattr(dev, "iter_devices_conf", lambda: [("s24",)])
    monkeypatch.setattr(bw, "run", lambda hosts, dry=False: ["s24\x1b[31m\r\nlow"])
    assert bw.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\r" not in out and "s24" in out and "low" in out

    def interrupt(hosts, dry=False):
        raise KeyboardInterrupt

    monkeypatch.setattr(bw, "run", interrupt)
    assert bw.main([]) == 130


def test_main_fails_closed_with_invalid_home_or_run_errors(monkeypatch, tmp_path, capsys):
    import importlib.util
    from pathlib import Path

    import stayturgid_device as dev

    module_path = Path(bw.__file__).resolve()
    called = []
    monkeypatch.setattr(dev, "iter_devices_conf", lambda: called.append("iter") or [("s24",)])

    for home_val in (None, "", "   ", "/bad\x1bdir"):
        if home_val is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", home_val)
        spec = importlib.util.spec_from_file_location("battery_watch_main_env_test", module_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert mod.STATE_FILE == ""
        monkeypatch.setattr(mod, "run", lambda hosts, dry=False: called.append("run") or [])
        assert mod.main([]) == 2
        err = capsys.readouterr().err
        assert "\x1b" not in err and "\r" not in err and "invalid file path" in err
        assert called == []

    monkeypatch.setattr(bw, "STATE_FILE", "/bad\x1bstate.json")
    monkeypatch.setattr(bw, "run", lambda hosts, dry=False: called.append("run") or [])
    assert bw.main([]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\r" not in err and "invalid file path" in err
    assert called == []

    monkeypatch.setattr(bw, "STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(dev, "iter_devices_conf", lambda: [("s24",)])
    for exc, expected in (
        (ValueError("bad\x1b[31m\r\nvalue"), "value"),
        (OSError("disk\x1b[31m\r\nfull"), "full"),
        (ValueError("\x1b\r\n"), "ValueError"),
    ):

        def fail_run(hosts, dry=False, _exc=exc):
            raise _exc

        monkeypatch.setattr(bw, "run", fail_run)
        assert bw.main([]) == 2
        err = capsys.readouterr().err
        assert "\x1b" not in err and "\r" not in err
        assert len(err.splitlines()) == 1
        assert expected in err
