"""Unit tests for control/bin/adb_reconnect.py — candidate ordering, parsing, caching."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "mac"))
import adb_reconnect as ar


def test_build_candidates_order_and_dedup():
    c = ar.build_candidates(
        cached="10.0.0.5:5555", current_ip="192.0.2.9", mdns_addr="192.0.2.9:37000", tailscale_ip="100.1:5555"
    )
    # current LAN first, then cached, then mDNS, then tailscale; no dupes
    assert c == ["192.0.2.9:5555", "10.0.0.5:5555", "192.0.2.9:37000", "100.1:5555"]


def test_build_candidates_dedups_identical():
    c = ar.build_candidates("100.1:5555", None, None, "100.1:5555")
    assert c == ["100.1:5555"]


def test_resolve_target_from_conf(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device RFCX 100.0.0.11 192.0.2.55\n")
    monkeypatch.setattr(ar, "CONF", str(conf))
    assert ar.resolve_target(["oneui-device"]) == ("RFCX", "192.0.2.55:5555", "100.0.0.11:5555")


def test_resolve_target_conf_no_lan(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("stock-android-device 3526 100.65 -\n")
    monkeypatch.setattr(ar, "CONF", str(conf))
    assert ar.resolve_target(["stock-android-device"]) == ("3526", None, "100.65:5555")


def test_resolve_target_legacy_positional(tmp_path, monkeypatch):
    monkeypatch.setattr(ar, "CONF", str(tmp_path / "none"))
    assert ar.resolve_target(["SER", "192.1:5555", "100.1:5555"]) == ("SER", "192.1:5555", "100.1:5555")


def test_discover_mdns_matches_serial(monkeypatch):
    out = (
        "_adb-tls-connect._tcp.\n"
        "adb-EXAMPLE-SERIAL-ONEUI-abc _adb-tls-connect._tcp. 192.0.2.55:41234\n"
        "adb-OTHER-xyz _adb-tls-connect._tcp. 10.0.0.9:5555\n"
    )
    monkeypatch.setattr(ar, "adb", lambda a, timeout=15: type("R", (), {"stdout": out})())
    assert ar.discover_mdns("EXAMPLE-SERIAL-ONEUI") == "192.0.2.55:41234"


def test_discover_lan_ip(monkeypatch):
    out = "    inet 192.0.2.55/24 brd 192.0.2.255 scope global wlan0\n"
    monkeypatch.setattr(ar, "adb", lambda a, timeout=15: type("R", (), {"stdout": out})())
    assert ar.discover_lan_ip("RFCX") == "192.0.2.55"


def test_main_exits_when_already_connected(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device RFCX 100.0.0.11 192.0.2.55\n")
    monkeypatch.setattr(ar, "CONF", str(conf))
    monkeypatch.setattr(os.path, "exists", lambda p: True)
    monkeypatch.setattr(ar, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(ar, "identity_ok", lambda *a: True)  # identity: tests/python/test_adb_endpoint_identity.py
    monkeypatch.setattr(ar, "is_connected", lambda addr: True)  # already up
    called = {"connect": False}
    monkeypatch.setattr(ar, "adb", lambda a, timeout=15: called.__setitem__("connect", True))
    # cached read will fail (no file) -> default_ip; is_connected True -> return 0
    assert ar.main(["oneui-device"]) == 0
    assert called["connect"] is False, "must not attempt connect when already up"


def test_main_caches_successful_non_mdns(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device RFCX 100.0.0.11 192.0.2.55\n")
    monkeypatch.setattr(ar, "CONF", str(conf))
    monkeypatch.setattr(ar, "ROOT", str(tmp_path / ".config" / "stayturgid"))
    monkeypatch.setattr(os.path, "exists", lambda p: p == ar.ADB)
    monkeypatch.setattr(ar, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(ar, "identity_ok", lambda *a: True)
    monkeypatch.setattr(ar, "is_connected", lambda addr: False)
    # DHCP moved the device to a new LAN IP (differs from cached default)
    monkeypatch.setattr(ar, "discover_lan_ip", lambda s: "192.0.2.99")
    monkeypatch.setattr(ar, "discover_mdns", lambda s: None)
    monkeypatch.setattr(ar, "notify", lambda m: None)
    monkeypatch.setattr(ar, "log", lambda *a: None)
    monkeypatch.setattr(ar, "adb", lambda a, timeout=15: type("R", (), {"stdout": "connected to 192.0.2.99:5555"})())
    rc = ar.main(["oneui-device"])
    assert rc == 0
    cache = os.path.join(str(tmp_path), ".config", "stayturgid", "state", "device_ip_RFCX")
    assert open(cache).read() == "192.0.2.99:5555", "new address cached after DHCP move"


def test_main_unreachable_exits_zero_opportunistically(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device RFCX 100.0.0.11 192.0.2.55\n")
    monkeypatch.setattr(ar, "CONF", str(conf))
    monkeypatch.setattr(ar, "ROOT", str(tmp_path / ".config" / "stayturgid"))
    monkeypatch.setattr(os.path, "exists", lambda p: p == ar.ADB)
    monkeypatch.setattr(ar, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(ar, "is_connected", lambda addr: False)
    monkeypatch.setattr(ar, "discover_lan_ip", lambda s: None)
    monkeypatch.setattr(ar, "discover_mdns", lambda s: None)
    monkeypatch.setattr(ar, "log", lambda *a: None)
    monkeypatch.setattr(ar, "adb", lambda a, timeout=15: type("R", (), {"stdout": "unable to connect"})())
    assert ar.main(["oneui-device"]) == 0


def test_main_no_args_iterates_all_devices(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device USB1 100.0.0.11 -\nstock-android-device USB2 100.0.0.12 -\n")
    monkeypatch.setattr(ar, "CONF", str(conf))
    monkeypatch.setattr(os.path, "exists", lambda p: p == ar.ADB)
    monkeypatch.setattr(ar, "trim_log", lambda *a, **k: None)
    seen = []
    monkeypatch.setattr(ar, "_reconnect_one", lambda argv: seen.append(argv) or 0)
    assert ar.main([]) == 0
    assert seen == [["oneui-device"], ["stock-android-device"]]


def _setup_offline_env(tmp_path, monkeypatch, conf_text="oneui-device RFCX 100.0.0.11 192.0.2.55\n"):
    conf = tmp_path / "devices.conf"
    conf.write_text(conf_text)
    root = tmp_path / ".config" / "stayturgid"
    monkeypatch.setattr(ar, "CONF", str(conf))
    monkeypatch.setattr(ar, "ROOT", str(root))
    monkeypatch.setattr(os.path, "exists", lambda p: p == ar.ADB)
    monkeypatch.setattr(ar, "trim_log", lambda *a, **k: None)
    monkeypatch.setattr(ar, "is_connected", lambda addr: False)
    monkeypatch.setattr(ar, "identity_ok", lambda *a: True)
    monkeypatch.setattr(ar, "notify", lambda m: None)
    logs = []
    monkeypatch.setattr(ar, "log", lambda serial, msg: logs.append((serial, msg)))
    calls = {"lan": 0, "mdns": 0, "connect": 0}

    def fake_lan(s):
        calls["lan"] += 1
        return None

    def fake_mdns(s):
        calls["mdns"] += 1
        return None

    monkeypatch.setattr(ar, "discover_lan_ip", fake_lan)
    monkeypatch.setattr(ar, "discover_mdns", fake_mdns)

    def fake_adb(args, timeout=15):
        calls["connect"] += 1
        return type("R", (), {"stdout": "unable to connect"})()

    monkeypatch.setattr(ar, "adb", fake_adb)
    return root, calls, logs


def test_backoff_seconds_schedule():
    assert [ar.backoff_seconds(i) for i in range(8)] == [0, 300, 600, 1200, 2400, 3600, 3600, 3600]


def test_backoff_persists_0600_and_skips_until_elapsed(tmp_path, monkeypatch):
    import json
    import stat

    root, calls, logs = _setup_offline_env(tmp_path, monkeypatch)
    clock = {"now": 1000.0}
    monkeypatch.setattr(ar.time, "time", lambda: clock["now"])

    # Failure 1 -> 5m (300s)
    assert ar.main(["oneui-device"]) == 0
    state_path = tmp_path / ".config" / "stayturgid" / "state" / "adb_reconnect_backoff_RFCX.json"
    assert state_path.is_file()
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    assert not list(state_path.parent.glob("*.tmp"))
    s1 = json.loads(state_path.read_text(encoding="utf-8"))
    assert s1["failures"] == 1
    assert s1["offline_since"] == 1000.0
    assert s1["last_failure_at"] == 1000.0
    assert s1["next_attempt_at"] == 1300.0
    first_calls = dict(calls)
    assert first_calls["connect"] > 0

    # Within backoff window -> skipped, no probes, state unchanged
    clock["now"] = 1200.0
    assert ar.main(["oneui-device"]) == 0
    assert calls == first_calls
    s_skip = json.loads(state_path.read_text(encoding="utf-8"))
    assert s_skip == s1
    assert any("backoff active" in msg for _, msg in logs)

    # Walk through 10m -> 20m -> 40m -> 60m -> 60m cap
    for expected_failures, expected_delay in ((2, 600), (3, 1200), (4, 2400), (5, 3600), (6, 3600)):
        prev = json.loads(state_path.read_text(encoding="utf-8"))
        clock["now"] = prev["next_attempt_at"]
        assert ar.main(["oneui-device"]) == 0
        cur = json.loads(state_path.read_text(encoding="utf-8"))
        assert cur["failures"] == expected_failures
        assert cur["offline_since"] == 1000.0
        assert cur["next_attempt_at"] == clock["now"] + expected_delay
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o600


def test_backoff_force_bypass_and_reset_on_reconnect(tmp_path, monkeypatch):
    import json
    import stat

    _root, calls, _logs = _setup_offline_env(tmp_path, monkeypatch)
    clock = {"now": 2000.0}
    monkeypatch.setattr(ar.time, "time", lambda: clock["now"])

    assert ar.main(["oneui-device"]) == 0
    state_path = tmp_path / ".config" / "stayturgid" / "state" / "adb_reconnect_backoff_RFCX.json"
    assert json.loads(state_path.read_text(encoding="utf-8"))["failures"] == 1

    # --force bypasses active backoff and increments failures when still unreachable
    clock["now"] = 2050.0
    prev_connects = calls["connect"]
    assert ar.main(["--force", "oneui-device"]) == 0
    assert calls["connect"] > prev_connects
    s2 = json.loads(state_path.read_text(encoding="utf-8"))
    assert s2["failures"] == 2
    assert s2["next_attempt_at"] == 2050.0 + 600

    # Successful reconnect under --force resets failures to 0 and clears offline_since
    clock["now"] = 2100.0
    monkeypatch.setattr(ar, "adb", lambda args, timeout=15: type("R", (), {"stdout": "connected to 192.0.2.55:5555"})())
    assert ar.main(["oneui-device", "--force"]) == 0
    s3 = json.loads(state_path.read_text(encoding="utf-8"))
    assert s3["failures"] == 0
    assert s3["next_attempt_at"] == 0.0
    assert s3["offline_since"] is None
    assert s3["last_success_at"] == 2100.0
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600


def test_backoff_resets_when_already_connected_after_failures(tmp_path, monkeypatch):
    import json

    _root, calls, _logs = _setup_offline_env(tmp_path, monkeypatch)
    clock = {"now": 3000.0}
    monkeypatch.setattr(ar.time, "time", lambda: clock["now"])
    assert ar.main(["oneui-device"]) == 0
    state_path = tmp_path / ".config" / "stayturgid" / "state" / "adb_reconnect_backoff_RFCX.json"
    assert json.loads(state_path.read_text(encoding="utf-8"))["failures"] == 1

    # Device reconnected externally while in backoff -> clear state immediately
    clock["now"] = 3010.0
    monkeypatch.setattr(ar, "is_connected", lambda addr: True)
    prev_connects = calls["connect"]
    assert ar.main(["oneui-device"]) == 0
    assert calls["connect"] == prev_connects
    reset = json.loads(state_path.read_text(encoding="utf-8"))
    assert reset["failures"] == 0
    assert reset["next_attempt_at"] == 0.0
    assert reset["offline_since"] is None
    assert reset["last_success_at"] == 3010.0


def test_backoff_handles_corrupt_state_and_sanitizes_serial(tmp_path, monkeypatch):
    import hashlib
    import json
    import stat

    _root, calls, _logs = _setup_offline_env(tmp_path, monkeypatch, conf_text="")
    monkeypatch.setattr(ar.time, "time", lambda: 5000.0)
    digest = hashlib.sha256(b"SER/1").hexdigest()[:8]
    state_path = tmp_path / ".config" / "stayturgid" / "state" / f"adb_reconnect_backoff_SER_1_{digest}.json"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text("{not-json", encoding="utf-8")

    # Legacy positional serial containing "/" must sanitize with hash suffix and recover from corrupt JSON.
    assert ar.backoff_state_path("SER/1") == str(state_path)
    assert ar.main(["SER/1", "192.0.2.10:5555"]) == 0
    assert calls["connect"] == 1
    data = json.loads(state_path.read_text(encoding="utf-8"))
    assert data["failures"] == 1 and data["next_attempt_at"] == 5300.0
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600

    # Non-dict / bool JSON fields must also be ignored safely.
    state_path.write_text(json.dumps({"failures": True, "next_attempt_at": True, "offline_since": False}), encoding="utf-8")
    loaded = ar.load_backoff_state(str(state_path))
    assert loaded["failures"] == 0 and loaded["next_attempt_at"] == 0.0 and loaded["offline_since"] is None


def test_backoff_state_path_prevents_sanitization_collisions(tmp_path, monkeypatch):
    monkeypatch.setattr(ar, "ROOT", str(tmp_path / ".config" / "stayturgid"))
    paths = [ar.backoff_state_path(s) for s in ("SER/1", "SER:1", "SER_1", "", "unknown")]
    assert len(set(paths)) == len(paths)
    # Clean serials keep readable filenames without a hash suffix.
    assert paths[2].endswith("adb_reconnect_backoff_SER_1.json")
    assert paths[4].endswith("adb_reconnect_backoff_unknown.json")


def test_backoff_rejects_nonfinite_json_and_numeric_values(tmp_path, monkeypatch):
    _root, calls, _logs = _setup_offline_env(tmp_path, monkeypatch)
    monkeypatch.setattr(ar.time, "time", lambda: 7000.0)
    state_path = ar.backoff_state_path("RFCX")
    os.makedirs(os.path.dirname(state_path), mode=0o700, exist_ok=True)

    for bad_payload in (
        '{"failures": NaN, "next_attempt_at": 100.0}',
        '{"failures": Infinity, "next_attempt_at": 100.0}',
        '{"failures": -Infinity, "next_attempt_at": 100.0}',
        '{"failures": 1, "next_attempt_at": Infinity}',
        '{"failures": 1, "next_attempt_at": -Infinity, "last_failure_at": NaN}',
        '{"failures": 1, "next_attempt_at": 9999.0, "offline_since": NaN}',
    ):
        with open(state_path, "w", encoding="utf-8") as f:
            f.write(bad_payload)
        loaded = ar.load_backoff_state(state_path)
        assert loaded == {
            "failures": 0,
            "next_attempt_at": 0.0,
            "last_failure_at": None,
            "offline_since": None,
            "last_success_at": None,
        }

    # Wedged Infinity JSON must not crash --all or block reconnect.
    with open(state_path, "w", encoding="utf-8") as f:
        f.write('{"failures": Infinity, "next_attempt_at": Infinity}')
    assert ar.main(["oneui-device"]) == 0
    assert calls["connect"] > 0

    for bad_num in (float("nan"), float("inf"), float("-inf")):
        assert ar._as_nonneg_int(bad_num) == 0
        assert ar._as_nonneg_float(bad_num) == 0.0
        assert ar._as_optional_float(bad_num) is None
    assert ar._as_nonneg_float(10**400) == 0.0
    assert ar._as_optional_float(10**400) is None


def test_backoff_ignores_and_logs_symlinked_state_file(tmp_path, monkeypatch):
    _root, _calls, logs = _setup_offline_env(tmp_path, monkeypatch)
    target = tmp_path / "target.json"
    target.write_text('{"failures": 9, "next_attempt_at": 999999.0}', encoding="utf-8")
    state_path = ar.backoff_state_path("RFCX")
    os.makedirs(os.path.dirname(state_path), mode=0o700, exist_ok=True)
    os.symlink(str(target), state_path)

    loaded = ar.load_backoff_state(state_path)
    assert loaded["failures"] == 0
    assert loaded["next_attempt_at"] == 0.0
    assert any("symlink" in msg for _, msg in logs)


def test_backoff_write_logs_oserror_and_creates_0700_state_dir(tmp_path, monkeypatch):
    import stat

    _root, _calls, logs = _setup_offline_env(tmp_path, monkeypatch)
    state_path = ar.backoff_state_path("RFCX")
    ar._write_backoff_state(state_path, {"failures": 1})
    assert stat.S_IMODE(os.stat(os.path.dirname(state_path)).st_mode) == 0o700

    # Replace failure triggers logged OSError instead of silent swallow.
    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(ar.os, "replace", boom)
    ar._write_backoff_state(state_path, {"failures": 2})
    assert any("disk full" in msg for _, msg in logs)

    # Prepare failure (makedirs) also logs.
    monkeypatch.setattr(ar.os, "makedirs", boom)
    logs.clear()
    ar._write_backoff_state(state_path, {"failures": 3})
    assert any("disk full" in msg for _, msg in logs)


def test_backoff_anchors_next_attempt_to_run_start_time(tmp_path, monkeypatch):
    import json

    _root, _calls, _logs = _setup_offline_env(tmp_path, monkeypatch)
    clock = {"now": 1000.0}
    monkeypatch.setattr(ar.time, "time", lambda: clock["now"])

    def slow_lan(_s):
        clock["now"] = 1020.0
        return None

    monkeypatch.setattr(ar, "discover_lan_ip", slow_lan)
    assert ar.main(["oneui-device"]) == 0
    state_path = ar.backoff_state_path("RFCX")
    data = json.loads(open(state_path, encoding="utf-8").read())
    assert data["last_failure_at"] == 1000.0
    assert data["next_attempt_at"] == 1300.0


def test_backoff_uses_flock_around_updates(tmp_path, monkeypatch):
    _root, _calls, _logs = _setup_offline_env(tmp_path, monkeypatch)
    monkeypatch.setattr(ar.time, "time", lambda: 1000.0)
    ops = []
    real_flock = ar.fcntl.flock

    def spy_flock(fd, op):
        ops.append(op)
        return real_flock(fd, op)

    monkeypatch.setattr(ar.fcntl, "flock", spy_flock)
    ar._record_failure("RFCX", now=1000.0)
    ar._reset_backoff("RFCX", now=1010.0)
    assert ops == [ar.fcntl.LOCK_EX, ar.fcntl.LOCK_UN, ar.fcntl.LOCK_EX, ar.fcntl.LOCK_UN]


def test_main_all_force_and_bare_force_bypass_backoff(tmp_path, monkeypatch):
    conf_text = "dev-a USB_A 100.0.0.11 -\ndev-b USB_B 100.0.0.12 -\n"
    _root, _calls, _logs = _setup_offline_env(tmp_path, monkeypatch, conf_text=conf_text)
    monkeypatch.setattr(ar.time, "time", lambda: 8000.0)
    tried = []

    def fake_adb(args, timeout=15):
        tried.append(args[1])
        return type("R", (), {"stdout": "unable to connect"})()

    monkeypatch.setattr(ar, "adb", fake_adb)
    assert ar.main(["--all"]) == 0
    assert tried == ["100.0.0.11:5555", "100.0.0.12:5555"]

    # Both devices are now backed off; --all --force and --force must both retry all devices.
    tried.clear()
    assert ar.main(["--all", "--force"]) == 0
    assert tried == ["100.0.0.11:5555", "100.0.0.12:5555"]

    tried.clear()
    assert ar.main(["--force"]) == 0
    assert tried == ["100.0.0.11:5555", "100.0.0.12:5555"]


def test_backoff_is_isolated_per_device(tmp_path, monkeypatch):
    conf_text = "dev-a USB_A 100.0.0.11 -\ndev-b USB_B 100.0.0.12 -\n"
    _root, _calls, _logs = _setup_offline_env(tmp_path, monkeypatch, conf_text=conf_text)
    clock = {"now": 6000.0}
    monkeypatch.setattr(ar.time, "time", lambda: clock["now"])
    tried = []

    def fake_adb(args, timeout=15):
        tried.append(args[1])
        return type("R", (), {"stdout": "unable to connect"})()

    monkeypatch.setattr(ar, "adb", fake_adb)
    assert ar.main(["dev-a"]) == 0
    assert tried == ["100.0.0.11:5555"]

    clock["now"] = 6050.0
    tried.clear()
    assert ar.main(["--all"]) == 0
    assert tried == ["100.0.0.12:5555"]


def test_caddy_plist_uses_conditional_keepalive_and_throttle_interval():
    import plistlib
    from pathlib import Path

    import jinja2

    repo = Path(__file__).resolve().parents[2]
    tpl_path = repo / "ansible" / "roles" / "serverapp_caddy" / "templates" / "caddy.plist.j2"
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    rendered = env.from_string(tpl_path.read_text(encoding="utf-8")).render(
        serverapp_caddy_label="com.example.caddy",
        serverapp_caddy_bin="/opt/homebrew/bin/caddy",
        serverapp_caddy_config_path="/Users/test/.config/example/caddy/Caddyfile",
        serverapp_caddy_logs_dir="/Users/test/.config/example/logs",
        serverapp_caddy_home="/Users/test",
    )
    plist = plistlib.loads(rendered.encode("utf-8"))
    assert plist["RunAtLoad"] is True
    assert plist["KeepAlive"] == {"SuccessfulExit": False}
    assert plist["ThrottleInterval"] == 10
