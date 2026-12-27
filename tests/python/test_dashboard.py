"""Dashboard H8 tests; no device or network access required."""

from __future__ import annotations

import sys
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


def _setup_pending_ui(tmp_path, monkeypatch):
    import json

    home = tmp_path / "home"
    state_dir = home / ".config" / "stayturgid" / "state"
    state_dir.mkdir(parents=True)
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device - 192.0.2.1 - S24\n")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)
    monkeypatch.setattr(dashboard.os.path, "expanduser", lambda p: str(home) if p == "~" else p)
    return json, state_dir, state_dir / "pending_ui.json"


def test_pending_ui_done_writes_atomically(tmp_path, monkeypatch):
    json, state_dir, mac_path = _setup_pending_ui(tmp_path, monkeypatch)
    mac_path.write_text(json.dumps({"host": "oneui-device", "status": "waiting"}))

    resp = dashboard.app.test_client().post("/api/pending_ui/done/oneui-device")

    assert resp.status_code == 200
    assert b"Done signal sent" in resp.data
    assert json.loads(mac_path.read_text()) == {"host": "oneui-device", "status": "done"}
    assert [p.name for p in state_dir.iterdir()] == ["pending_ui.json"]


def test_pending_ui_done_logs_corrupt_json(tmp_path, monkeypatch, capsys):
    _json, state_dir, mac_path = _setup_pending_ui(tmp_path, monkeypatch)
    mac_path.write_text("{corrupt")

    resp = dashboard.app.test_client().post("/api/pending_ui/done/oneui-device")

    assert resp.status_code == 200
    assert b"No pending UI request found" in resp.data
    assert "warning" in capsys.readouterr().err.lower()
    assert mac_path.read_text() == "{corrupt"
    assert [p.name for p in state_dir.iterdir()] == ["pending_ui.json"]


def test_pending_ui_done_warns_on_non_dict_json(tmp_path, monkeypatch, capsys):
    _json, state_dir, mac_path = _setup_pending_ui(tmp_path, monkeypatch)
    for payload in ("[]", "null"):
        mac_path.write_text(payload)
        resp = dashboard.app.test_client().post("/api/pending_ui/done/oneui-device")
        assert resp.status_code == 200
        assert b"No pending UI request found" in resp.data
        assert "warning" in capsys.readouterr().err.lower()
        assert mac_path.read_text() == payload
        assert [p.name for p in state_dir.iterdir()] == ["pending_ui.json"]


def test_pending_ui_done_write_failure_preserves_original_and_cleans_tmp(tmp_path, monkeypatch, capsys):
    json, state_dir, mac_path = _setup_pending_ui(tmp_path, monkeypatch)
    original = json.dumps({"host": "oneui-device", "status": "waiting"})
    mac_path.write_text(original)

    def fail_replace(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(dashboard.os, "replace", fail_replace)

    resp = dashboard.app.test_client().post("/api/pending_ui/done/oneui-device")

    assert resp.status_code == 200
    assert b"No pending UI request found" in resp.data
    assert "disk full" in capsys.readouterr().err
    assert mac_path.read_text() == original
    assert [p.name for p in state_dir.iterdir()] == ["pending_ui.json"]


def test_get_pending_ui_logs_corrupt_mac_and_device_json(tmp_path, monkeypatch, capsys):
    _json, _state_dir, mac_path = _setup_pending_ui(tmp_path, monkeypatch)
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device USB123 192.0.2.1 - S24\n")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)
    mac_path.write_text("{corrupt")
    monkeypatch.setattr(dashboard, "mac_adb_shell", lambda *_a, **_k: (0, "{also-corrupt"))

    assert dashboard.get_pending_ui("oneui-device") is None
    err = capsys.readouterr().err
    assert "failed to read" in err
    assert "failed to parse device pending_ui" in err


def test_get_pending_ui_handles_infinite_started_at_overflow(tmp_path, monkeypatch, capsys):
    _json, _state_dir, mac_path = _setup_pending_ui(tmp_path, monkeypatch)
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device USB123 192.0.2.1 - S24\n")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)

    mac_path.write_text('{"host": "oneui-device", "status": "pending", "started_at": 1e309}')
    monkeypatch.setattr(
        dashboard,
        "mac_adb_shell",
        lambda *_a, **_k: (0, '{"host": "oneui-device", "status": "pending", "started_at": 1e309}'),
    )

    assert dashboard.get_pending_ui("oneui-device") is None
    err = capsys.readouterr().err
    assert "failed to read" in err
    assert "failed to parse device pending_ui" in err


def test_shizuku_route_passes_canonical_host_name(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device USB123 192.0.2.1 - S24\n")
    monkeypatch.setattr(dashboard, "DEVICES_CONF", conf)
    seen = []
    monkeypatch.setattr(
        dashboard,
        "request_shizuku_authorization",
        lambda host: (seen.append(host), (True, "authorized (UID 2000)"))[1],
    )
    resp = dashboard.app.test_client().post("/api/shizuku/oneui-device")
    assert resp.status_code == 200
    assert seen == ["oneui-device"]
