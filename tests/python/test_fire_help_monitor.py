"""Unit tests for control/bin/fire_help_monitor.py."""

from __future__ import annotations

import os
import runpy
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "bin"))
sys.path.insert(0, str(REPO / "control" / "lib"))

import fire_help_monitor as fhm


def _cp(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["adb"], returncode, stdout, "")


# --------------------------------------------------------------------------
# read_state / write_state
# --------------------------------------------------------------------------


def test_state_round_trip_and_atomic_mode_0600(monkeypatch, tmp_path):
    state_dir = tmp_path / "state" / "fire-help"
    logs: list[str] = []
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)
    monkeypatch.setattr(fhm, "log", logs.append)

    replace_calls: list[tuple[str, str | os.PathLike[str]]] = []
    real_replace = fhm.os.replace

    def _recording_replace(src, dst):
        replace_calls.append((src, dst))
        return real_replace(src, dst)

    monkeypatch.setattr(fhm.os, "replace", _recording_replace)

    assert fhm.read_state("fireos-device") == 0

    fhm.write_state("fireos-device", 3)
    path = state_dir / "fireos-device"
    assert path.read_text(encoding="utf-8") == "3"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert fhm.read_state("fireos-device") == 3
    assert len(replace_calls) == 1
    assert os.path.dirname(replace_calls[0][0]) == str(state_dir)
    assert not os.path.exists(replace_calls[0][0])
    assert list(state_dir.iterdir()) == [path]

    max_host = "a" * 128
    fhm.write_state(max_host, 0)
    assert fhm.read_state(max_host) == 0
    assert stat.S_IMODE((state_dir / max_host).stat().st_mode) == 0o600
    assert logs == []


@pytest.mark.parametrize(
    "raw",
    [b"", b"   \n", b"-1", b"+2", b"1_000", b"abc", b"\xff\xfe", b"9" * 65],
)
def test_read_state_returns_zero_for_negative_invalid_or_oversized_contents(monkeypatch, tmp_path, raw):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "hd8").write_bytes(raw)
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)

    assert fhm.read_state("hd8") == 0


def test_read_state_ignores_non_regular_file(monkeypatch, tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "hd8").mkdir()
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)

    assert fhm.read_state("hd8") == 0


def test_read_state_ignores_fifo_without_blocking(monkeypatch, tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo unavailable")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    os.mkfifo(state_dir / "hd8")
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)

    assert fhm.read_state("hd8") == 0


@pytest.mark.parametrize(
    "bad_host",
    [
        "../escape",
        "a/b",
        "a\\b",
        ".",
        "..",
        "a..b",
        "",
        "hd8\x00evil",
        "hd8\n",
        "hd8\r",
        "hd8 evil",
        "hd8:5555",
        "\x1b[31m",
        "a" * 129,
    ],
)
def test_state_rejects_path_traversal_and_invalid_hosts(monkeypatch, tmp_path, bad_host):
    state_dir = tmp_path / "state" / "fire-help"
    logs: list[str] = []
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)
    monkeypatch.setattr(fhm, "log", logs.append)

    assert fhm.read_state(bad_host) == 0
    fhm.write_state(bad_host, 5)

    assert not state_dir.exists()
    assert not (tmp_path / "state" / "escape").exists()
    assert len(logs) == 2
    assert all("invalid host" in msg for msg in logs)
    assert all("\n" not in msg and "\r" not in msg and "\x1b" not in msg for msg in logs)


def test_state_rejects_symlinked_state_dir(monkeypatch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "hd8").write_text("7", encoding="utf-8")
    state_dir = tmp_path / "state-link"
    state_dir.symlink_to(outside)

    logs: list[str] = []
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)
    monkeypatch.setattr(fhm, "log", logs.append)

    assert fhm.read_state("hd8") == 0
    fhm.write_state("hd8", 9)

    assert state_dir.is_symlink()
    assert (outside / "hd8").read_text(encoding="utf-8") == "7"
    assert len(logs) == 2
    assert all("symlinked state dir" in msg for msg in logs)


def test_state_rejects_symlinked_state_file(monkeypatch, tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("4", encoding="utf-8")
    link = state_dir / "hd8"
    link.symlink_to(outside)

    intradir_target = state_dir / "other"
    intradir_target.write_text("6", encoding="utf-8")
    intradir_link = state_dir / "alias"
    intradir_link.symlink_to(intradir_target)

    logs: list[str] = []
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)
    monkeypatch.setattr(fhm, "log", logs.append)

    assert fhm.read_state("hd8") == 0
    fhm.write_state("hd8", 2)
    assert link.is_symlink()
    assert outside.read_text(encoding="utf-8") == "4"

    assert fhm.read_state("alias") == 0
    fhm.write_state("alias", 1)
    assert intradir_link.is_symlink()
    assert intradir_target.read_text(encoding="utf-8") == "6"
    assert len(logs) == 4


def test_write_state_cleans_up_temp_file_on_replace_oserror(monkeypatch, tmp_path):
    state_dir = tmp_path / "state"
    logs: list[str] = []
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)
    monkeypatch.setattr(fhm, "log", logs.append)

    def _fail_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(fhm.os, "replace", _fail_replace)

    fhm.write_state("hd8", 2)

    assert state_dir.is_dir()
    assert list(state_dir.iterdir()) == []
    assert any("Failed to write state for hd8" in msg for msg in logs)


def test_write_state_cleans_up_temp_file_on_fchmod_oserror(monkeypatch, tmp_path):
    state_dir = tmp_path / "state"
    logs: list[str] = []
    monkeypatch.setattr(fhm, "STATE_DIR", state_dir)
    monkeypatch.setattr(fhm, "log", logs.append)

    def _fail_fchmod(fd, mode):
        raise OSError("chmod denied")

    monkeypatch.setattr(fhm.os, "fchmod", _fail_fchmod)

    fhm.write_state("hd8", 2)

    assert state_dir.is_dir()
    assert list(state_dir.iterdir()) == []
    assert any("Failed to write state for hd8" in msg for msg in logs)


# --------------------------------------------------------------------------
# read_devices
# --------------------------------------------------------------------------


def test_read_devices_valid_comments_blanks_and_missing(monkeypatch, tmp_path):
    missing = tmp_path / "missing.conf"
    monkeypatch.setattr(fhm, "CONF", missing)
    assert list(fhm.read_devices()) == []

    conf = tmp_path / "devices.conf"
    conf.write_text(
        "\n# comment line\nshort_row only_two\nhd8 USB123 100.64.0.8 192.0.2.8\nhd10 USB456 100.64.0.10\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(fhm, "CONF", conf)
    assert list(fhm.read_devices()) == [
        ("hd8", "100.64.0.8", "192.0.2.8"),
        ("hd10", "100.64.0.10", "-"),
    ]


def test_read_devices_fallback_avoids_duplicate_partial_yields(monkeypatch, tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text(
        "hd8 USB123 100.64.0.8 192.0.2.8\n# ignored\n\nbadrow onlytwo\nhd10 USB456 100.64.0.10\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(fhm, "CONF", conf)

    def _boom(_path):
        yield ("hd8", "100.64.0.8", "192.0.2.8")
        raise RuntimeError("mid-stream error")

    monkeypatch.setattr(fhm.dev, "iter_monitor_hosts", _boom)

    assert list(fhm.read_devices()) == [
        ("hd8", "100.64.0.8", "192.0.2.8"),
        ("hd10", "100.64.0.10", "-"),
    ]


def test_read_devices_handles_invalid_utf8(monkeypatch, tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_bytes(b"\xff\xfe\x00")
    monkeypatch.setattr(fhm, "CONF", conf)

    def _boom(_path):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte")

    monkeypatch.setattr(fhm.dev, "iter_monitor_hosts", _boom)

    assert list(fhm.read_devices()) == []


# --------------------------------------------------------------------------
# adb_targets
# --------------------------------------------------------------------------


def test_adb_targets_returns_only_verified_resolved_endpoint(monkeypatch):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _name: "HD8SERIAL")

    # Never guesses raw ts_ip or lan_ip when resolve_adb returns bare alias or fails.
    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda name: name)
    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []

    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda name: f"  {name}  ")
    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []

    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda _name: (_ for _ in ()).throw(RuntimeError("boom")))
    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []

    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda _name: "   ")
    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []

    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda _name: None)
    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []

    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda _name: " 192.0.2.8:40123 ")
    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == ["192.0.2.8:40123"]
    assert logs == []


@pytest.mark.parametrize("serial", ["", "-", "   "])
def test_adb_targets_refuses_missing_usb_serial(monkeypatch, serial):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _name: serial)
    monkeypatch.setattr(fhm.dev, "resolve_adb", lambda _name: pytest.fail("must not call resolve_adb"))

    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []
    assert any("no USB serial" in msg for msg in logs)


def test_adb_targets_handles_usb_serial_lookup_errors(monkeypatch):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _name: (_ for _ in ()).throw(OSError("denied")))

    assert fhm.adb_targets("hd8", "100.64.0.8", "192.0.2.8") == []
    assert any("failed to read USB serial" in msg for msg in logs)


# --------------------------------------------------------------------------
# shizuku_tendcf_revision
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("versionName=ShizukuTendCF 13.7.0.r2892", 2892),
        ("versionName=Shizuku+ 13.7.0.r3480", 3480),
        ("ShizukuTendCF 1.r42 extra", 42),
        (None, None),
        ("", None),
        ("13.5.4.r1049.0e53409", None),
        ("ShizukuTendCF 13.7.0", None),
        ("ShizukuTendCF 13.7.0.r", None),
        ("ShizukuTendCF 13.7.0.r" + "9" * 5000, None),
    ],
)
def test_shizuku_tendcf_revision(text, expected):
    assert fhm.shizuku_tendcf_revision(text) == expected


# --------------------------------------------------------------------------
# ensure_wireless_debugging
# --------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["1", "true", "1\r\n"])
def test_ensure_wireless_debugging_already_up(monkeypatch, value):
    cmds: list[str] = []
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)
    monkeypatch.setattr(fhm.fph, "_shell", lambda _t, cmd, timeout=10: (cmds.append(cmd), _cp(value))[1])

    assert fhm.ensure_wireless_debugging("t:5555") == "up"
    assert len(cmds) == 1


def test_ensure_wireless_debugging_repairs_and_reports_failure(monkeypatch):
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)
    monkeypatch.setattr(fhm.time, "sleep", lambda _s: None)

    replies = iter([_cp("0\n"), _cp(""), _cp("1\n")])
    monkeypatch.setattr(fhm.fph, "_shell", lambda _t, _cmd, timeout=10: next(replies))
    assert fhm.ensure_wireless_debugging("t:5555") == "repaired"

    replies_fail = iter([_cp("0\n"), _cp(""), _cp("0\n")])
    monkeypatch.setattr(fhm.fph, "_shell", lambda _t, _cmd, timeout=10: next(replies_fail))
    assert fhm.ensure_wireless_debugging("t:5555") == "FAILED:0"


@pytest.mark.parametrize(
    "exc",
    [SystemExit("offline"), OSError("adb missing"), subprocess.TimeoutExpired(["adb"], 20)],
)
def test_ensure_wireless_debugging_connect_errors(monkeypatch, exc):
    def _fail(_t):
        raise exc

    monkeypatch.setattr(fhm.fph, "_ensure_connected", _fail)
    assert fhm.ensure_wireless_debugging("t:5555").startswith("skip:")


@pytest.mark.parametrize(
    "exc",
    [OSError("adb gone"), subprocess.TimeoutExpired(["adb"], 10)],
)
def test_ensure_wireless_debugging_shell_errors(monkeypatch, exc):
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)
    monkeypatch.setattr(fhm.time, "sleep", lambda _s: None)

    def _fail(_t, _cmd, timeout=10):
        raise exc

    monkeypatch.setattr(fhm.fph, "_shell", _fail)
    assert fhm.ensure_wireless_debugging("t:5555").startswith("FAILED:")


# --------------------------------------------------------------------------
# needs_help
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sh_out", "hs_out", "expected"),
    [
        ("up\n", "up\n", (False, False)),
        ("", "up\n", (True, False)),
        ("up\n", "down\n", (False, True)),
        ("", "down\n", (True, True)),
    ],
)
def test_needs_help_states(monkeypatch, sh_out, hs_out, expected):
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)
    replies = iter([_cp(sh_out), _cp(hs_out)])
    monkeypatch.setattr(fhm.fph, "_shell", lambda _t, _cmd, timeout=10: next(replies))
    assert fhm.needs_help("t:5555") == expected


@pytest.mark.parametrize(
    "exc",
    [SystemExit("offline"), OSError("adb missing"), subprocess.TimeoutExpired(["adb"], 20)],
)
def test_needs_help_connect_errors(monkeypatch, exc):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)

    def _fail(_t):
        raise exc

    monkeypatch.setattr(fhm.fph, "_ensure_connected", _fail)
    assert fhm.needs_help("t:5555") == (False, False)
    assert any("connect fail" in msg for msg in logs)


@pytest.mark.parametrize(
    "exc",
    [OSError("broken pipe"), subprocess.TimeoutExpired(["adb"], 10)],
)
def test_needs_help_shell_errors(monkeypatch, exc):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)

    def _fail(_t, _cmd, timeout=10):
        raise exc

    monkeypatch.setattr(fhm.fph, "_shell", _fail)
    assert fhm.needs_help("t:5555") == (False, False)
    assert any("probe fail" in msg for msg in logs)


# --------------------------------------------------------------------------
# help_host
# --------------------------------------------------------------------------


def test_help_host_no_targets_and_serial_errors(monkeypatch):
    logs: list[str] = []
    states: list[tuple[str, int]] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm, "write_state", lambda h, n: states.append((h, n)))
    monkeypatch.setattr(fhm, "adb_targets", lambda *a: [])

    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert any("no adb targets" in msg for msg in logs)
    assert states == []

    logs.clear()
    monkeypatch.setattr(fhm, "adb_targets", lambda *a: ["192.0.2.8:5555"])
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _n: (_ for _ in ()).throw(OSError("io err")))
    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert any("failed to read USB serial" in msg for msg in logs)
    assert states == []


def test_help_host_unreachable_and_identity_error_increment_state(monkeypatch):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm, "adb_targets", lambda *a: ["t1:5555", "t2:5555"])
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _n: "HD8USB")
    state = {"hd8": 1}
    monkeypatch.setattr(fhm, "read_state", lambda h: state.get(h, 0))
    monkeypatch.setattr(fhm, "write_state", lambda h, n: state.__setitem__(h, n))

    def _connect(t):
        if t == "t1:5555":
            raise subprocess.TimeoutExpired(["adb"], 20)

    monkeypatch.setattr(fhm.fph, "_ensure_connected", _connect)
    monkeypatch.setattr(fhm.dev, "endpoint_identity_ok", lambda *a, **k: (_ for _ in ()).throw(OSError("boom")))

    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert state["hd8"] == 2
    assert any("identity check error" in msg for msg in logs)
    assert any("adb connect failed all targets" in msg for msg in logs)


def test_help_host_healthy_logs_recovered_when_at_threshold_and_resets_state(monkeypatch):
    logs: list[str] = []
    state = {"hd8": fhm.CONSECUTIVE_LIMIT}
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm, "adb_targets", lambda *a: ["HD8USB"])
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _n: "HD8USB")
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)
    monkeypatch.setattr(fhm.dev, "endpoint_identity_ok", lambda *a, **k: pytest.fail("USB serial needs no check"))
    monkeypatch.setattr(fhm, "ensure_wireless_debugging", lambda _t, _n: "repaired")
    monkeypatch.setattr(fhm, "needs_help", lambda _t: (False, False))
    monkeypatch.setattr(fhm, "read_state", lambda h: state.get(h, 0))
    monkeypatch.setattr(fhm, "write_state", lambda h, n: state.__setitem__(h, n))

    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert state["hd8"] == 0
    assert any("re-enabled" in msg for msg in logs)
    assert any("RECOVERED" in msg for msg in logs)

    logs.clear()
    state["hd8"] = fhm.CONSECUTIVE_LIMIT - 1
    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert state["hd8"] == 0
    assert not any("RECOVERED" in msg for msg in logs)


def test_help_host_starts_services_and_updates_state(monkeypatch):
    logs: list[str] = []
    state = {"hd8": 1}
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm, "adb_targets", lambda *a: ["192.0.2.8:5555"])
    monkeypatch.setattr(fhm.dev, "usb_serial_for", lambda _n: "HD8USB")
    monkeypatch.setattr(fhm.fph, "_ensure_connected", lambda _t: None)
    monkeypatch.setattr(fhm.dev, "endpoint_identity_ok", lambda *a, **k: True)
    monkeypatch.setattr(fhm, "ensure_wireless_debugging", lambda _t, _n: "FAILED:0")
    monkeypatch.setattr(fhm, "read_state", lambda h: state.get(h, 0))
    monkeypatch.setattr(fhm, "write_state", lambda h, n: state.__setitem__(h, n))

    probes = iter([(True, True), (False, False)])
    monkeypatch.setattr(fhm, "needs_help", lambda _t: next(probes))
    monkeypatch.setattr(fhm.fph, "cmd_shizuku_start", lambda _t: 0)
    monkeypatch.setattr(fhm.fph, "cmd_handsets_start", lambda _t, _p: 0)

    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert state["hd8"] == 0
    assert any("wireless-debug FAILED:0" in msg for msg in logs)
    assert any("shizuku=ok handsets=ok" in msg for msg in logs)

    logs.clear()
    probes_fail = iter([(True, True), (False, True)])
    monkeypatch.setattr(fhm, "needs_help", lambda _t: next(probes_fail))
    called: list[str] = []

    def _sh_boom(_t):
        called.append("shizuku")
        raise SystemExit("no starter")

    def _hs_boom(_t, _p):
        called.append("handsets")
        raise subprocess.TimeoutExpired(["adb"], 30)

    monkeypatch.setattr(fhm.fph, "cmd_shizuku_start", _sh_boom)
    monkeypatch.setattr(fhm.fph, "cmd_handsets_start", _hs_boom)

    fhm.help_host("hd8", "100.64.0.8", "192.0.2.8")
    assert called == ["shizuku", "handsets"]
    assert state["hd8"] == 1
    assert any("shizuku start error" in msg for msg in logs)
    assert any("handsets start error" in msg for msg in logs)
    assert any("shizuku=fail handsets=fail" in msg for msg in logs)


# --------------------------------------------------------------------------
# main / __main__
# --------------------------------------------------------------------------


def test_main_filters_hosts_and_survives_errors(monkeypatch, tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("dummy", encoding="utf-8")
    logs: list[str] = []
    helped: list[str] = []
    monkeypatch.setattr(fhm, "CONF", conf)
    monkeypatch.setattr(fhm, "SKIP", False)
    monkeypatch.setattr(fhm, "FIRE_HOSTS", ["hd8", "hd10"])
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(
        fhm,
        "read_devices",
        lambda: iter(
            [
                ("other", "100.64.0.1", "-"),
                ("hd8", "100.64.0.8", "-"),
                ("hd10", "100.64.0.10", "-"),
            ]
        ),
    )

    def _help(name, _ts, _lan):
        helped.append(name)
        if name == "hd8":
            raise RuntimeError("transient error")

    monkeypatch.setattr(fhm, "help_host", _help)

    assert fhm.main() == 0
    assert helped == ["hd8", "hd10"]
    assert any("hd8 error: transient error" in msg for msg in logs)


def test_main_skip_missing_and_read_errors(monkeypatch, tmp_path):
    logs: list[str] = []
    monkeypatch.setattr(fhm, "log", logs.append)
    monkeypatch.setattr(fhm, "SKIP", True)
    monkeypatch.setattr(fhm, "help_host", lambda *a: pytest.fail("must not run when SKIP=1"))
    assert fhm.main() == 0

    monkeypatch.setattr(fhm, "SKIP", False)
    monkeypatch.setattr(fhm, "CONF", tmp_path / "nonexistent.conf")
    assert fhm.main() == 0

    conf = tmp_path / "devices.conf"
    conf.write_text("hd8 USB123 100.64.0.8\n", encoding="utf-8")
    monkeypatch.setattr(fhm, "CONF", conf)
    monkeypatch.setattr(fhm, "read_devices", lambda: (_ for _ in ()).throw(OSError("perm denied")))
    assert fhm.main() == 0
    assert any("failed reading devices" in msg for msg in logs)

    logs.clear()

    class _BadConf:
        def is_file(self):
            raise OSError("EACCES")

        def __str__(self):
            return "bad.conf"

    monkeypatch.setattr(fhm, "CONF", _BadConf())
    assert fhm.main() == 0
    assert any("cannot access bad.conf" in msg for msg in logs)


def test_cli_keyboard_interrupt_exits_130(monkeypatch, tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("fireos-device USB123 100.64.0.8\n", encoding="utf-8")
    monkeypatch.setenv("STAYTURGID_DEVICES_CONF", str(conf))
    monkeypatch.delenv("STAYTURGID_SKIP_FIRE_HELP", raising=False)
    monkeypatch.setattr(
        fhm.dev,
        "iter_monitor_hosts",
        lambda _path: (_ for _ in ()).throw(KeyboardInterrupt()),
    )

    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(REPO / "control" / "bin" / "fire_help_monitor.py"), run_name="__main__")

    assert exc.value.code == 130
