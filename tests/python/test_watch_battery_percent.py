"""Unit tests for control/bin/watch_battery_percent.py — the #16 evidence
capture diagnostic (see that module's docstring: this is not a fix, it's
attribution tooling for a bug no prior investigation could reproduce)."""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest
import watch_battery_percent as wbp


def test_parse_setting_value_normal():
    assert wbp.parse_setting_value("1\n") == "1"
    assert wbp.parse_setting_value("0") == "0"


def test_parse_setting_value_null_variants():
    assert wbp.parse_setting_value(None) is None
    assert wbp.parse_setting_value("") is None
    assert wbp.parse_setting_value("null\n") is None
    assert wbp.parse_setting_value("NULL") is None


def test_battery_percent_hidden():
    assert wbp.battery_percent_hidden(None) is True
    assert wbp.battery_percent_hidden("0") is True
    assert wbp.battery_percent_hidden("1") is False


def test_extract_dumpsys_attribution_empty_on_missing_section():
    assert wbp.extract_dumpsys_attribution("") == []
    assert wbp.extract_dumpsys_attribution("no relevant lines here\n") == []


def test_extract_dumpsys_attribution_matches_key_and_pkg():
    text = (
        "Settings (0x0):\n"
        "  12-31 09:00:00.123 UPDATE system:status_bar_show_battery_percent "
        "value=0 default=null tag=null pkg=com.android.shell\n"
        "  12-31 09:00:01.456 UPDATE system:accelerometer_rotation "
        "value=1 pkg=com.android.systemui\n"
    )
    hits = wbp.extract_dumpsys_attribution(text)
    assert len(hits) == 1
    assert hits[0]["op"] == "UPDATE"
    assert hits[0]["pkg"] == "com.android.shell"


def test_extract_dumpsys_attribution_line_without_pkg_still_captured():
    text = "  12-31 09:00:00.123 UPDATE system:status_bar_show_battery_percent value=0\n"
    hits = wbp.extract_dumpsys_attribution(text)
    assert len(hits) == 1
    assert hits[0]["pkg"] is None
    assert "status_bar_show_battery_percent" in hits[0]["line"]


def test_build_evidence_record_unchanged():
    record = wbp.build_evidence_record("p7a", ["just", "deploy"], "1", "1", "", "")
    assert record["changed"] is False
    assert record["reset_to_hidden"] is False
    assert record["host"] == "p7a"
    assert record["command"] == ["just", "deploy"]
    # Must be JSON-serializable as-is (this is what gets written to disk).
    json.dumps(record)


def test_build_evidence_record_reset_to_hidden():
    record = wbp.build_evidence_record("p7a", ["just", "deploy"], "1", "0", "", "")
    assert record["changed"] is True
    assert record["reset_to_hidden"] is True


def test_build_evidence_record_changed_but_not_hidden():
    record = wbp.build_evidence_record("p7a", ["just", "deploy"], "0", "1", "", "")
    assert record["changed"] is True
    assert record["reset_to_hidden"] is False


def test_build_evidence_record_absent_after_counts_as_hidden():
    record = wbp.build_evidence_record("p7a", ["just", "deploy"], "1", None, "", "")
    assert record["changed"] is True
    assert record["reset_to_hidden"] is True


def test_main_requires_separator(capsys):
    rc = wbp.main(["p7a", "just", "deploy"])
    assert rc == 2


def test_main_requires_single_host_and_command(capsys):
    assert wbp.main(["--"]) == 2
    assert wbp.main(["p7a", "extra", "--", "cmd"]) == 2


def test_main_runs_command_and_writes_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(wbp, "OUT_DIR", tmp_path)
    monkeypatch.setattr(wbp.dev, "resolve_adb", lambda host: "127.0.0.1:5555")

    values = iter(["1", "0"])  # before, after
    monkeypatch.setattr(wbp, "_get_value", lambda serial: next(values))
    monkeypatch.setattr(wbp, "_get_dumpsys", lambda serial: "")

    calls = []
    monkeypatch.setattr(wbp.subprocess, "call", lambda cmd: calls.append(cmd) or 0)

    rc = wbp.main(["p7a", "--", "echo", "hi"])

    assert rc == 0
    assert calls == [["echo", "hi"]]
    written = list(tmp_path.glob("p7a-*.json"))
    assert len(written) == 1
    record = json.loads(written[0].read_text())
    assert record["before"] == "1"
    assert record["after"] == "0"
    assert record["reset_to_hidden"] is True


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["adb"], timeout=20),
        OSError("adb binary missing"),
    ],
)
def test_get_value_handles_timeout_and_oserror(monkeypatch, capsys, exc):
    def boom(serial, *args, timeout=20):
        raise exc

    monkeypatch.setattr(wbp, "_adb", boom)
    assert wbp._get_value("127.0.0.1:5555") is None
    assert "warning" in capsys.readouterr().err


def test_get_value_handles_nonzero_returncode(monkeypatch, capsys):
    def fail(serial, *args, timeout=20):
        return subprocess.CompletedProcess(
            args=["adb"],
            returncode=1,
            stdout="1\n",
            stderr="error: device offline\n",
        )

    monkeypatch.setattr(wbp, "_adb", fail)
    assert wbp._get_value("127.0.0.1:5555") is None
    err = capsys.readouterr().err
    assert "warning" in err
    assert "device offline" in err


def test_get_value_handles_nonzero_returncode_with_stdout_only(monkeypatch, capsys):
    def fail(serial, *args, timeout=20):
        return subprocess.CompletedProcess(
            args=["adb"],
            returncode=1,
            stdout="Permission denial\n",
            stderr="",
        )

    monkeypatch.setattr(wbp, "_adb", fail)
    assert wbp._get_value("127.0.0.1:5555") is None
    err = capsys.readouterr().err
    assert "warning" in err
    assert "Permission denial" in err


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["adb"], timeout=30),
        OSError("adb unavailable"),
    ],
)
def test_get_dumpsys_handles_timeout_and_oserror(monkeypatch, capsys, exc):
    def boom(serial, *args, timeout=20):
        raise exc

    monkeypatch.setattr(wbp, "_adb", boom)
    assert wbp._get_dumpsys("127.0.0.1:5555") == ""
    assert "warning" in capsys.readouterr().err


def test_get_dumpsys_handles_nonzero_returncode(monkeypatch, capsys):
    def fail(serial, *args, timeout=20):
        return subprocess.CompletedProcess(
            args=["adb"],
            returncode=2,
            stdout="UPDATE system:status_bar_show_battery_percent pkg=com.android.shell\n",
            stderr="",
        )

    monkeypatch.setattr(wbp, "_adb", fail)
    assert wbp._get_dumpsys("127.0.0.1:5555") == ""
    err = capsys.readouterr().err
    assert "warning" in err
    assert "exited 2" in err


@pytest.mark.parametrize("exit_code", [0, 42])
@pytest.mark.parametrize(
    "resolve_exc",
    [OSError("conf unreadable"), ValueError("bad entry"), RuntimeError("resolver boom")],
)
def test_main_continues_when_resolve_adb_raises(tmp_path, monkeypatch, capsys, exit_code, resolve_exc):
    monkeypatch.setattr(wbp, "OUT_DIR", tmp_path)

    def bad_resolve(host):
        raise resolve_exc

    seen_serials = []

    def fake_adb(serial, *args, timeout=20):
        seen_serials.append(serial)
        return subprocess.CompletedProcess(args=["adb"], returncode=0, stdout="1\n", stderr="")

    calls = []

    def fake_call(cmd):
        calls.append(cmd)
        return exit_code

    monkeypatch.setattr(wbp.dev, "resolve_adb", bad_resolve)
    monkeypatch.setattr(wbp, "_adb", fake_adb)
    monkeypatch.setattr(wbp.subprocess, "call", fake_call)

    rc = wbp.main(["p7a", "--", "echo", "ok"])

    assert rc == exit_code
    assert calls == [["echo", "ok"]]
    assert seen_serials and all(s == "p7a" for s in seen_serials)
    assert "falling back to 'p7a'" in capsys.readouterr().err
    assert len(list(tmp_path.glob("p7a-*.json"))) == 1


@pytest.mark.parametrize("exit_code", [0, 42])
def test_main_continues_when_probes_fail(tmp_path, monkeypatch, capsys, exit_code):
    monkeypatch.setattr(wbp, "OUT_DIR", tmp_path)
    monkeypatch.setattr(wbp.dev, "resolve_adb", lambda host: "127.0.0.1:5555")

    def boom_adb(serial, *args, timeout=20):
        raise subprocess.TimeoutExpired(cmd=["adb"], timeout=timeout)

    calls = []

    def fake_call(cmd):
        calls.append(cmd)
        return exit_code

    monkeypatch.setattr(wbp, "_adb", boom_adb)
    monkeypatch.setattr(wbp.subprocess, "call", fake_call)

    rc = wbp.main(["p7a", "--", "echo", "ok"])

    assert rc == exit_code
    assert calls == [["echo", "ok"]]
    assert "warning" in capsys.readouterr().err
    written = list(tmp_path.glob("p7a-*.json"))
    assert len(written) == 1
    record = json.loads(written[0].read_text())
    assert record["before"] is None
    assert record["after"] is None
    assert record["changed"] is False


def test_adb_passes_errors_replace(monkeypatch):
    monkeypatch.setattr(wbp.dev, "adb_bin", lambda: "adb")
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="1\n", stderr="")

    monkeypatch.setattr(wbp.subprocess, "run", fake_run)

    result = wbp._adb("127.0.0.1:5555", "settings", "get", wbp.NAMESPACE, wbp.KEY, timeout=15)

    assert result.returncode == 0
    assert captured["cmd"] == [
        "adb",
        "-s",
        "127.0.0.1:5555",
        "shell",
        "settings",
        "get",
        wbp.NAMESPACE,
        wbp.KEY,
    ]
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["text"] is True
    assert captured["kwargs"]["errors"] == "replace"
    assert captured["kwargs"]["timeout"] == 15


@pytest.mark.parametrize(
    "exc",
    [
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ValueError("invalid output encoding"),
    ],
)
def test_get_value_handles_decode_error(monkeypatch, capsys, exc):
    def boom(serial, *args, timeout=20):
        raise exc

    monkeypatch.setattr(wbp, "_adb", boom)
    assert wbp._get_value("127.0.0.1:5555") is None
    err = capsys.readouterr().err
    assert "warning" in err
    assert f"failed to read {wbp.NAMESPACE}:{wbp.KEY}" in err


@pytest.mark.parametrize(
    "exc",
    [
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ValueError("invalid output encoding"),
    ],
)
def test_get_dumpsys_handles_decode_error(monkeypatch, capsys, exc):
    def boom(serial, *args, timeout=20):
        raise exc

    monkeypatch.setattr(wbp, "_adb", boom)
    assert wbp._get_dumpsys("127.0.0.1:5555") == ""
    err = capsys.readouterr().err
    assert "warning" in err
    assert "failed to run dumpsys settings" in err


@pytest.mark.parametrize("exit_code", [0, 42])
def test_main_continues_when_adb_raises_unicode_decode_error(tmp_path, monkeypatch, capsys, exit_code):
    monkeypatch.setattr(wbp, "OUT_DIR", tmp_path)
    monkeypatch.setattr(wbp.dev, "resolve_adb", lambda host: "127.0.0.1:5555")

    def boom_adb(serial, *args, timeout=20):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    calls = []

    def fake_call(cmd):
        calls.append(cmd)
        return exit_code

    monkeypatch.setattr(wbp, "_adb", boom_adb)
    monkeypatch.setattr(wbp.subprocess, "call", fake_call)

    rc = wbp.main(["p7a", "--", "echo", "ok"])

    assert rc == exit_code
    assert calls == [["echo", "ok"]]
    err = capsys.readouterr().err
    assert "warning" in err
    assert f"failed to read {wbp.NAMESPACE}:{wbp.KEY}" in err
    assert "failed to run dumpsys settings" in err
    written = list(tmp_path.glob("p7a-*.json"))
    assert len(written) == 1
    record = json.loads(written[0].read_text())
    assert record["before"] is None
    assert record["after"] is None
    assert record["changed"] is False


@pytest.mark.parametrize("exit_code", [0, 42])
def test_main_preserves_rc_when_evidence_write_fails(tmp_path, monkeypatch, capsys, exit_code):
    monkeypatch.setattr(wbp, "OUT_DIR", tmp_path)
    monkeypatch.setattr(wbp.dev, "resolve_adb", lambda host: "127.0.0.1:5555")
    monkeypatch.setattr(wbp, "_get_value", lambda serial: "1")
    monkeypatch.setattr(wbp, "_get_dumpsys", lambda serial: "")

    def fail_write(out_dir, host, record):
        raise OSError("disk full")

    calls = []

    def fake_call(cmd):
        calls.append(cmd)
        return exit_code

    monkeypatch.setattr(wbp, "_write_evidence_atomic", fail_write)
    monkeypatch.setattr(wbp.subprocess, "call", fake_call)

    rc = wbp.main(["p7a", "--", "echo", "ok"])

    assert rc == exit_code
    assert calls == [["echo", "ok"]]
    err = capsys.readouterr().err
    assert "failed to write evidence" in err
    assert "disk full" in err


@pytest.mark.parametrize(
    ("exc", "expected_rc", "needle"),
    [
        (FileNotFoundError("no such file"), 127, "command not found"),
        (PermissionError("permission denied"), 126, "failed to execute"),
        (OSError("exec format error"), 126, "failed to execute"),
        (KeyboardInterrupt(), 130, "interrupted"),
    ],
)
def test_main_command_execution_errors(tmp_path, monkeypatch, capsys, exc, expected_rc, needle):
    monkeypatch.setattr(wbp, "OUT_DIR", tmp_path)
    monkeypatch.setattr(wbp.dev, "resolve_adb", lambda host: "127.0.0.1:5555")
    monkeypatch.setattr(wbp, "_get_value", lambda serial: "1")
    monkeypatch.setattr(wbp, "_get_dumpsys", lambda serial: "")

    def raise_call(cmd):
        raise exc

    monkeypatch.setattr(wbp.subprocess, "call", raise_call)

    rc = wbp.main(["p7a", "--", "missing-cmd"])

    assert rc == expected_rc
    assert needle in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("p7a", "p7a"),
        ("../../evil", "evil"),
        ("...", "host"),
        ("", "host"),
        ("___", "host"),
        ("127.0.0.1:5555", "127.0.0.1_5555"),
    ],
)
def test_safe_host_slug(host, expected):
    assert wbp._safe_host_slug(host) == expected


def test_write_evidence_atomic_prevents_traversal_and_leaves_no_tmp(tmp_path):
    out_dir = tmp_path / "evidence"
    record = wbp.build_evidence_record("../../evil", ["echo", "hi"], "1", "1", "", "")

    written = wbp._write_evidence_atomic(out_dir, "../../evil", record)

    assert written.resolve().parent == out_dir.resolve()
    assert written.name.startswith("evil-")
    assert written.suffix == ".json"
    assert not list(tmp_path.glob("evil*"))
    assert not list(out_dir.glob("*.tmp"))
    assert json.loads(written.read_text())["host"] == "../../evil"


def test_write_evidence_atomic_cleans_tmp_on_replace_failure(tmp_path, monkeypatch):
    out_dir = tmp_path / "evidence"
    record = wbp.build_evidence_record("p7a", ["echo", "hi"], "1", "1", "", "")

    def fail_replace(src, dst):
        raise OSError("rename failed")

    monkeypatch.setattr(os, "replace", fail_replace)

    with pytest.raises(OSError, match="rename failed"):
        wbp._write_evidence_atomic(out_dir, "p7a", record)

    assert list(out_dir.glob("*.tmp")) == []
    assert list(out_dir.glob("*.json")) == []


def test_script_keyboard_interrupt_exits_130(monkeypatch, capsys):
    script = Path(wbp.__file__).resolve()
    monkeypatch.setattr(sys, "argv", [str(script), "p7a", "--", "echo", "hi"])

    def interrupt(host):
        raise KeyboardInterrupt()

    monkeypatch.setattr(wbp.dev, "resolve_adb", interrupt)

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(script), run_name="__main__")

    assert excinfo.value.code == 130
    assert "interrupted" in capsys.readouterr().err
