"""Dashboard H8 tests; no device or network access required."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "bin"))

pytest.importorskip("flask")
import dashboard


def test_rish_probe_requires_uid_2000(monkeypatch):
    class Result:
        returncode = 0
        stdout = "1000\n"
        stderr = ""

    monkeypatch.setattr(dashboard, "resolve_ssh_host", lambda _host: "oneui-device")
    monkeypatch.setattr(dashboard.subprocess, "run", lambda *a, **k: Result())
    ok, message = dashboard._rish_probe("oneui-device")
    assert not ok
    assert "not authorized" in message


def test_request_shizuku_opens_app_then_reports_uid_2000(monkeypatch):
    class Shell:
        def sh(self, command, timeout=20):
            if "android.intent.category.HOME" in command:
                return 0, "Starting: Intent { ... HOME ... }"
            assert "moe.shizuku.privileged.api" in command
            return 0, "Starting: Intent { ... }"

    monkeypatch.setattr(dashboard, "PrivShell", lambda _host: Shell())
    monkeypatch.setattr(dashboard, "_rish_probe", lambda _host: (True, "authorized (UID 2000)"))
    assert dashboard.request_shizuku_authorization("oneui-device") == (True, "authorized (UID 2000)")


def test_shizuku_route_rejects_unknown_host(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device - 1.2.3.4 - S24\n")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)
    response = dashboard.app.test_client().post("/api/shizuku/unknown")
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# _safe_home & import safety
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "   ",
        " /example/user",
        "/example/user ",
        "/example/user\n",
        "relative/path",
        "~",
        "/example/\x00user",
        "/example/\x1buser",
        "/example/\x7fuser",
        "/example/\u200buser",
        "/example/\u202euser",
        "/example/\ud800user",
        "/example/\u2028user",
        "/example/\u2029user",
    ],
)
def test_safe_home_rejects_invalid_values(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("HOME", raising=False)
    elif "\x00" in value or "\ud800" in value:
        monkeypatch.setattr(dashboard.os, "environ", {"HOME": value})
    else:
        monkeypatch.setenv("HOME", value)
    assert dashboard._safe_home() is None


def test_safe_home_accepts_absolute_path(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert dashboard._safe_home() == tmp_path


@pytest.mark.parametrize("bad_home", [None, "", "relative/home", "/example/\u202ebad"])
def test_import_safe_without_valid_home(bad_home):
    env = {k: v for k, v in os.environ.items() if k != "HOME"}
    if bad_home is not None:
        env["HOME"] = bad_home
    code = (
        f"import sys; sys.path.insert(0, {str(REPO / 'control' / 'bin')!r}); "
        "import dashboard; "
        "assert dashboard.ROOT is None; "
        "assert dashboard.FLEET_LOG is None; "
        "assert dashboard.FIRERPA_LOG is None; "
        "assert dashboard.ERROR_LOG is None; "
        "assert dashboard.DEVICES_CONF is None; "
        "assert dashboard.ACCESS_STATE is None; "
        "assert dashboard._pending_ui_path() is None; "
        "assert dashboard._latest_fleet_health() == {}; "
        "assert dashboard._latest_firerpa_health() == {}; "
        "assert dashboard._read_access_state() == {}; "
        "assert dashboard.get_pending_ui('oneui-device') is None; "
        "c = dashboard.app.test_client(); "
        "assert c.post('/api/probe/x').status_code == 404; "
        "assert c.post('/api/pending_ui/done/x').status_code == 404; "
        "assert c.get('/errors').status_code == 200"
    )
    proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# _read_regular_text & file readers
# ---------------------------------------------------------------------------
def test_read_regular_text_guards(tmp_path):
    reg = tmp_path / "ok.txt"
    reg.write_text("hello", encoding="utf-8")
    assert dashboard._read_regular_text(reg) == "hello"
    assert dashboard._read_regular_text(reg, max_bytes=5) == "hello"
    assert dashboard._read_regular_text(reg, max_bytes=4) is None
    assert dashboard._read_regular_text(reg, max_bytes=True) is None
    assert dashboard._read_regular_text(reg, max_bytes=-1) is None
    assert dashboard._read_regular_text(None) is None
    assert dashboard._read_regular_text(str(reg) + "\x00bad") is None
    assert dashboard._read_regular_text(tmp_path) is None

    link = tmp_path / "link.txt"
    link.symlink_to(reg)
    assert dashboard._read_regular_text(link) is None

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        assert dashboard._read_regular_text(fifo) is None

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    assert dashboard._read_regular_text(bad_utf8, errors="strict") is None
    assert dashboard._read_regular_text(bad_utf8, errors="replace") is not None


def test_log_readers_skip_symlinks_and_parse_valid(tmp_path, monkeypatch):
    real_fleet = tmp_path / "real-fleet.log"
    real_fleet.write_text("2026-01-01 00:00:00 oneui-device via adb: sshd=ok\n", encoding="utf-8")
    fleet_link = tmp_path / "fleet.log"
    fleet_link.symlink_to(real_fleet)
    monkeypatch.setattr(dashboard, "FLEET_LOG", fleet_link)
    assert dashboard._latest_fleet_health() == {}
    monkeypatch.setattr(dashboard, "FLEET_LOG", real_fleet)
    assert "oneui-device" in dashboard._latest_fleet_health()

    real_firerpa = tmp_path / "real-firerpa.log"
    real_firerpa.write_text("2026-01-01 00:00:00 oneui-device via firerpa:1.2.3.4: firerpa=10 sshd=ok\n")
    firerpa_link = tmp_path / "firerpa.log"
    firerpa_link.symlink_to(real_firerpa)
    monkeypatch.setattr(dashboard, "FIRERPA_LOG", firerpa_link)
    assert dashboard._latest_firerpa_health() == {}
    monkeypatch.setattr(dashboard, "FIRERPA_LOG", real_firerpa)
    assert "oneui-device" in dashboard._latest_firerpa_health()

    real_err = tmp_path / "real-err.log"
    real_err.write_text("2026-01-01 00:00:00 ERR sample boom\n", encoding="utf-8")
    err_link = tmp_path / "err.log"
    err_link.symlink_to(real_err)
    monkeypatch.setattr(dashboard, "ERROR_LOG", err_link)
    resp = dashboard.app.test_client().get("/errors")
    assert resp.status_code == 200
    assert b"sample boom" not in resp.data
    monkeypatch.setattr(dashboard, "ERROR_LOG", real_err)
    resp = dashboard.app.test_client().get("/errors")
    assert resp.status_code == 200
    assert b"sample boom" in resp.data


def test_read_access_state_hardening(tmp_path, monkeypatch):
    state_dir = tmp_path / "access-monitor"
    state_dir.mkdir()
    target = tmp_path / "outside"
    target.write_text("9", encoding="utf-8")

    (state_dir / "good-host").write_text("7\n", encoding="utf-8")
    (state_dir / "empty-host").write_text("  ", encoding="utf-8")
    (state_dir / "bad-int").write_text("abc", encoding="utf-8")
    (state_dir / "huge-int").write_text("9" * 17, encoding="utf-8")
    (state_dir / "sym-host").symlink_to(target)
    (state_dir / "subdir").mkdir()
    (state_dir / "-dash").write_text("3", encoding="utf-8")
    (state_dir / ".hidden").write_text("3", encoding="utf-8")
    (state_dir / "bad..name").write_text("3", encoding="utf-8")
    (state_dir / "space name").write_text("3", encoding="utf-8")
    if hasattr(os, "mkfifo"):
        os.mkfifo(state_dir / "fifo-host")

    monkeypatch.setattr(dashboard, "ACCESS_STATE", state_dir)
    assert dashboard._read_access_state() == {
        "good-host": 7,
        "empty-host": 0,
        "bad-int": 0,
        "huge-int": 0,
    }

    dir_link = tmp_path / "access-link"
    dir_link.symlink_to(state_dir)
    monkeypatch.setattr(dashboard, "ACCESS_STATE", dir_link)
    assert dashboard._read_access_state() == {}


# ---------------------------------------------------------------------------
# _loads_strict_json & _atomic_write_json
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "payload",
    [
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": -1e999}',
        '{"a": 1, "a": 2}',
        '{"outer": {"k": 1, "k": 2}}',
        r'"\ud800"',
        r'"\udc00"',
        r'{"a": "\ud800"}',
        r'{"\ud800": 1}',
        r'["\udfff"]',
        b"\xff\xfe",
        "\ud800",
    ],
)
def test_loads_strict_json_rejects_invalid_payloads(payload):
    with pytest.raises(ValueError):
        dashboard._loads_strict_json(payload)


def test_loads_strict_json_converts_recursion_error(monkeypatch):
    def raise_recursion(*_a, **_k):
        raise RecursionError("too deep")

    monkeypatch.setattr(dashboard.json, "loads", raise_recursion)
    with pytest.raises(ValueError, match="nesting too deep"):
        dashboard._loads_strict_json("{}")


def test_loads_strict_json_caps_and_surrogate_pairs():
    assert dashboard._loads_strict_json(r'"\ud83d\ude00"') == "\U0001f600"
    assert dashboard._loads_strict_json('{"ok": 1}') == {"ok": 1}
    with pytest.raises(ValueError):
        dashboard._loads_strict_json('{"a": "é"}', max_bytes=9)
    with pytest.raises(ValueError):
        dashboard._loads_strict_json("{}", max_bytes=True)
    with pytest.raises(ValueError):
        dashboard._loads_strict_json("{}", max_bytes=-1)


def test_atomic_write_json_mode_replace_and_guards(tmp_path, monkeypatch):
    target = tmp_path / "pending_ui.json"
    dashboard._atomic_write_json(target, {"host": "h1", "status": "pending"})
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert json.loads(target.read_text(encoding="utf-8")) == {"host": "h1", "status": "pending"}

    dashboard._atomic_write_json(target, {"host": "h1", "status": "done"})
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert json.loads(target.read_text(encoding="utf-8"))["status"] == "done"
    assert list(tmp_path.iterdir()) == [target]

    with pytest.raises(ValueError):
        dashboard._atomic_write_json(target, {"x": float("nan")})
    with pytest.raises(ValueError):
        dashboard._atomic_write_json(target, {}, max_bytes=True)
    with pytest.raises(ValueError):
        dashboard._atomic_write_json(str(tmp_path) + "/", {})

    real_file = tmp_path / "real.json"
    real_file.write_text("{}", encoding="utf-8")
    link_target = tmp_path / "link.json"
    link_target.symlink_to(real_file)
    with pytest.raises(OSError):
        dashboard._atomic_write_json(link_target, {"status": "done"})

    sym_dir = tmp_path / "symdir"
    sub = tmp_path / "sub"
    sub.mkdir()
    sym_dir.symlink_to(sub)
    with pytest.raises(OSError):
        dashboard._atomic_write_json(sym_dir / "pending_ui.json", {"status": "done"})

    def boom(_fd, _data):
        raise KeyboardInterrupt("stop")

    monkeypatch.setattr(dashboard.os, "write", boom)
    with pytest.raises(KeyboardInterrupt):
        dashboard._atomic_write_json(target, {"status": "broken"})
    assert list(tmp_path.glob("*.tmp.*")) == []
    assert json.loads(target.read_text(encoding="utf-8"))["status"] == "done"


# ---------------------------------------------------------------------------
# _render_template
# ---------------------------------------------------------------------------
def test_render_template_guards(tmp_path, monkeypatch):
    control = tmp_path / "control"
    tpl_dir = control / "templates"
    tpl_dir.mkdir(parents=True)
    (tpl_dir / "_ok.html").write_text("hi {{ who }}", encoding="utf-8")
    secret = tmp_path / "secret.html"
    secret.write_text("SECRET", encoding="utf-8")
    (tpl_dir / "_sym.html").symlink_to(secret)
    monkeypatch.setattr(dashboard, "_CONTROL", control)

    with dashboard.app.app_context():
        assert dashboard._render_template("_ok.html", who="world") == "hi world"
        for bad in ("../secret.html", "sub/_ok.html", "sub\\_ok.html", "/etc/passwd", "a..b.html", "<b>.html", 123):
            out = dashboard._render_template(bad)
            assert out == "<!-- template not found -->"
        assert "SECRET" not in dashboard._render_template("_sym.html")
        assert "not found" in dashboard._render_template("missing.html")

        sym_control = tmp_path / "symcontrol"
        (sym_control / "templates").parent.mkdir(parents=True)
        (sym_control / "templates").symlink_to(tpl_dir)
        monkeypatch.setattr(dashboard, "_CONTROL", sym_control)
        assert "hi world" not in dashboard._render_template("_ok.html", who="world")


# ---------------------------------------------------------------------------
# _rish_probe, _run, mac_adb_shell
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_host", ["-oProxyCommand=x", "a b", "a\x00b", "a\u202eb", "a\ud800b", "a\u2028b"])
def test_rish_probe_rejects_unsafe_ssh_host(monkeypatch, bad_host):
    called = False

    def fail_run(*_a, **_k):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(dashboard, "resolve_ssh_host", lambda _h: bad_host)
    monkeypatch.setattr(dashboard.subprocess, "run", fail_run)
    ok, message = dashboard._rish_probe("oneui-device")
    assert not ok
    assert "invalid" in message
    assert not called


def test_rish_probe_flags_empty_stdout_bool_rc_and_sanitizes_detail(monkeypatch):
    captured = {}

    class Result:
        returncode = 0
        stdout = "   \n  \t "
        stderr = ""

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["kw"] = kw
        return Result()

    monkeypatch.setattr(dashboard, "resolve_ssh_host", lambda _h: "oneui-device")
    monkeypatch.setattr(dashboard.subprocess, "run", fake_run)
    ok, message = dashboard._rish_probe("oneui-device")
    assert not ok
    assert "no UID-2000 response" in message
    dash_idx = captured["cmd"].index("--")
    assert captured["cmd"][dash_idx + 1] == "oneui-device"
    assert captured["kw"]["stdin"] is subprocess.DEVNULL
    assert captured["kw"]["encoding"] == "utf-8"
    assert captured["kw"]["errors"] == "replace"

    Result.returncode = True
    Result.stdout = "2000\n"
    ok, message = dashboard._rish_probe("oneui-device")
    assert not ok
    assert "invalid subprocess exit status" in message

    Result.returncode = 1
    Result.stdout = ""
    Result.stderr = "\x1b[31mfail\x1b[0m\u202e\ud800 https://user:pw@example.com/p?token=sekrit&password=abc"
    ok, message = dashboard._rish_probe("oneui-device")
    assert not ok
    assert "\x1b" not in message
    assert "\u202e" not in message
    assert "\ud800" not in message
    assert "user:pw" not in message
    assert "sekrit" not in message
    assert "password=abc" not in message
    assert "https://***@example.com/p?token=***&password=***" in message


def test_run_and_mac_adb_shell_guards(monkeypatch):
    for bad_shell in (True, 1, "yes", None):
        with pytest.raises(ValueError):
            dashboard._run(["echo", "hi"], shell=bad_shell)
    with pytest.raises(ValueError):
        dashboard._run([])
    with pytest.raises(ValueError):
        dashboard._run(["echo", "a\x00b"])
    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), 10**400, 86400.1, None, "1"):
        with pytest.raises(ValueError):
            dashboard._run(["echo", "hi"], timeout=bad_timeout)

    monkeypatch.setattr(dashboard, "adb_bin", lambda: "/opt/bin/adb\x00evil")
    with pytest.raises(ValueError):
        dashboard._run(["adb", "devices"])
    monkeypatch.setattr(dashboard, "adb_bin", lambda: "/opt/bin/adb")

    captured = {}

    class Result:
        returncode = 0
        stdout = "ok\r\n"

    def fake_run(args, **kw):
        captured["args"] = args
        captured["kw"] = kw
        return Result()

    monkeypatch.setattr(dashboard.subprocess, "run", fake_run)
    assert dashboard._run(["echo", "hi"], shell=False) is not None
    assert captured["kw"]["stdin"] is subprocess.DEVNULL
    assert captured["kw"]["errors"] == "replace"

    dashboard._run(["cat"], input="abc")
    assert "stdin" not in captured["kw"]

    Result.returncode = True
    assert dashboard._run(["echo", "hi"]) is None

    Result.returncode = 0
    Result.stdout = None
    assert dashboard.mac_adb_shell("SERIAL123", "id", timeout=5) == (0, "")

    with pytest.raises(ValueError):
        dashboard.mac_adb_shell("-bad", "id")
    with pytest.raises(ValueError):
        dashboard.mac_adb_shell("bad serial", "id")
    with pytest.raises(ValueError):
        dashboard.mac_adb_shell("SERIAL\x00", "id")


# ---------------------------------------------------------------------------
# routes & pending_ui
# ---------------------------------------------------------------------------
def test_api_probe_and_pending_ui_done_reject_unknown_and_escape(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device SER123 1.2.3.4 - S24\n", encoding="utf-8")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)
    client = dashboard.app.test_client()

    probe_resp = client.post("/api/probe/<script>")
    assert probe_resp.status_code == 404
    assert b"<script>" not in probe_resp.data
    assert b"&lt;script&gt;" in probe_resp.data

    done_resp = client.post("/api/pending_ui/done/<script>")
    assert done_resp.status_code == 404
    assert b"<script>" not in done_resp.data
    assert b"&lt;script&gt;" in done_resp.data


def test_get_pending_ui_guards_started_at_and_types(tmp_path, monkeypatch):
    state_dir = tmp_path / ".config" / "stayturgid" / "state"
    state_dir.mkdir(parents=True)
    pending = state_dir / "pending_ui.json"
    monkeypatch.setenv("HOME", str(tmp_path))
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device -bad 1.2.3.4 - S24\n", encoding="utf-8")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)

    for bad_json in ("[]", '"text"', "123", "null"):
        pending.write_text(bad_json, encoding="utf-8")
        assert dashboard.get_pending_ui("oneui-device") is None

    for bad_started in ("true", "false", '"nope"', "null", "1" + "0" * 400, "-1" + "0" * 400):
        pending.write_text(
            f'{{"host": "oneui-device", "status": "pending", "started_at": {bad_started}}}',
            encoding="utf-8",
        )
        data = dashboard.get_pending_ui("oneui-device")
        assert data is not None
        assert data["elapsed_s"] == 0

    now = int(time.time())
    pending.write_text(json.dumps({"host": "oneui-device", "status": "pending", "started_at": now - 12}))
    data = dashboard.get_pending_ui("oneui-device")
    assert data is not None
    assert 10 <= data["elapsed_s"] <= 30

    link = state_dir / "pending_ui.link"
    pending.rename(link)
    pending.symlink_to(link)
    assert dashboard.get_pending_ui("oneui-device") is None


def test_api_pending_ui_done_mac_and_device_guards(tmp_path, monkeypatch):
    state_dir = tmp_path / ".config" / "stayturgid" / "state"
    state_dir.mkdir(parents=True)
    pending = state_dir / "pending_ui.json"
    pending.write_text(json.dumps({"host": "oneui-device", "status": "pending"}), encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))

    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device -bad 1.2.3.4 - S24\n", encoding="utf-8")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)
    client = dashboard.app.test_client()

    resp = client.post("/api/pending_ui/done/oneui-device")
    assert resp.status_code == 200
    assert b"Done signal sent" in resp.data
    assert stat.S_IMODE(pending.stat().st_mode) == 0o600
    assert json.loads(pending.read_text(encoding="utf-8"))["status"] == "done"

    pending.unlink()
    conf.write_text("oneui-device SER123 1.2.3.4 - S24\n", encoding="utf-8")
    calls = []

    def fake_mac_adb_shell(serial, *args, timeout=30):
        calls.append((serial, args, timeout))
        if args[0] == "cat":
            return 0, '{"status": "pending"}'
        return 0, ""

    class Proc:
        returncode = True

    proc_kw = {}

    def fake_run(cmd, **kw):
        proc_kw.update(kw)
        return Proc()

    monkeypatch.setattr(dashboard, "mac_adb_shell", fake_mac_adb_shell)
    monkeypatch.setattr(dashboard.subprocess, "run", fake_run)
    resp = client.post("/api/pending_ui/done/oneui-device")
    assert b"No pending UI request" in resp.data
    assert proc_kw["encoding"] == "utf-8"
    assert proc_kw["errors"] == "replace"
    assert len(calls) == 1

    Proc.returncode = 0
    resp = client.post("/api/pending_ui/done/oneui-device")
    assert b"Done signal sent" in resp.data
    assert len(calls) == 3
    assert "android.intent.category.HOME" in calls[2][1]


# ---------------------------------------------------------------------------
# _parse_timeframe & main
# ---------------------------------------------------------------------------
def test_parse_timeframe_preserves_month_vs_minute_and_caps():
    import datetime as dt

    assert dashboard._parse_timeframe("15m") == dt.timedelta(minutes=15)
    assert dashboard._parse_timeframe("1M") == dt.timedelta(days=30)
    assert dashboard._parse_timeframe("3M") == dt.timedelta(days=90)
    assert dashboard._parse_timeframe("2MIN") == dt.timedelta(minutes=2)
    assert dashboard._parse_timeframe("4Hr") == dt.timedelta(hours=4)
    assert dashboard._parse_timeframe("3DAY") == dt.timedelta(days=3)
    assert dashboard._parse_timeframe("2WK") == dt.timedelta(weeks=2)
    assert dashboard._parse_timeframe("2MO") == dt.timedelta(days=60)
    assert dashboard._parse_timeframe("1YR") == dt.timedelta(days=365)
    assert dashboard._parse_timeframe("100y") == dt.timedelta(days=36500)

    week = dt.timedelta(weeks=1)
    for bad in (None, 123, "0d", "0M", "-1d", "100000d", "101y", "99999999y", "9" * 20 + "d", "1\nd"):
        assert dashboard._parse_timeframe(bad) == week


def test_stats_route_uses_month_timeframe(monkeypatch):
    import datetime as dt

    seen = []

    def fake_aggregate(since):
        seen.append(dt.datetime.now(dt.timezone.utc) - since)
        return {}

    monkeypatch.setattr(dashboard._stats, "aggregate_stats", fake_aggregate)
    monkeypatch.setattr(dashboard, "DEVICES_CONF", None)
    resp = dashboard.app.test_client().get("/api/stats?range=3M")
    assert resp.status_code == 200
    assert dt.timedelta(days=89) < seen[0] < dt.timedelta(days=91)

    resp = dashboard.app.test_client().get("/api/stats?range=99999999y")
    assert resp.status_code == 200
    assert dt.timedelta(days=6) < seen[1] < dt.timedelta(days=8)


def test_main_validates_port_and_handles_keyboard_interrupt(monkeypatch):
    monkeypatch.setattr(dashboard.app, "run", lambda **_k: (_ for _ in ()).throw(AssertionError("should not run")))
    for bad_port in ("0", "65536", "-1"):
        monkeypatch.setattr(sys, "argv", ["dashboard.py", "--port", bad_port])
        assert dashboard.main() == 2

    def raise_interrupt(**_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(dashboard.app, "run", raise_interrupt)
    monkeypatch.setattr(sys, "argv", ["dashboard.py", "--port", "4097"])
    assert dashboard.main() == 130

    called = {}
    monkeypatch.setattr(dashboard.app, "run", lambda **kw: called.update(kw))
    monkeypatch.setattr(sys, "argv", ["dashboard.py", "--port", "4097"])
    assert dashboard.main() == 0
    assert called == {"host": "127.0.0.1", "port": 4097, "debug": False}
