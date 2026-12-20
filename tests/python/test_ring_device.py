"""Unit tests for control/bin/ring_device.py."""

import os
import runpy
import subprocess
import sys

import pytest

_BIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "control", "bin"))
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

import ring_device  # noqa: E402


@pytest.fixture
def devices_conf(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text(
        "# comment\n"
        "s24 SER1 100.0.0.1 192.168.1.1 Galaxy_S24 -\n"
        "t2e SER2 100.0.0.2 192.168.1.2 Titan_2 -\n"
        "hd8 SER3 100.0.0.3 - Fire_HD8 -\n"
    )
    return str(conf)


def test_parse_args_single_default_secs(devices_conf):
    hosts, secs, is_all = ring_device.parse_args(["t2e"], conf_path=devices_conf)
    assert hosts == ["t2e"]
    assert secs == 30
    assert is_all is False


def test_parse_args_all_expands_devices(devices_conf):
    hosts, secs, is_all = ring_device.parse_args(["all", "45"], conf_path=devices_conf)
    assert hosts == ["s24", "t2e", "hd8"]
    assert secs == 45
    assert is_all is True


def test_parse_args_list_comma_and_space(devices_conf):
    hosts, secs, is_all = ring_device.parse_args(["s24,t2e", "hd8", "15"], conf_path=devices_conf)
    assert hosts == ["s24", "t2e", "hd8"]
    assert secs == 15
    assert is_all is False


def test_main_all_succeeds_if_at_least_one_rings(devices_conf, monkeypatch):
    called = []

    def fake_ring(host, secs):
        called.append((host, secs))
        return (host, 0, "") if host == "s24" else (host, 255, "offline")

    monkeypatch.setattr(ring_device, "ring_host", fake_ring)
    rc = ring_device.main(["all"], conf_path=devices_conf)
    assert rc == 0
    assert sorted(called) == [("hd8", 30), ("s24", 30), ("t2e", 30)]


def test_main_explicit_list_fails_if_any_fails(devices_conf, monkeypatch):
    monkeypatch.setattr(
        ring_device,
        "ring_host",
        lambda host, secs: (host, 0, "") if host == "s24" else (host, 255, "offline"),
    )
    rc = ring_device.main(["s24,t2e"], conf_path=devices_conf)
    assert rc == 1


@pytest.mark.parametrize("raw_secs,expected", [("1", 1), ("600", 600)])
def test_parse_args_duration_bounds_allowed(devices_conf, raw_secs, expected):
    hosts, secs, is_all = ring_device.parse_args(["t2e", raw_secs], conf_path=devices_conf)
    assert hosts == ["t2e"]
    assert secs == expected
    assert is_all is False


@pytest.mark.parametrize("bad_secs", ["0", "-5", "601", "999999"])
def test_parse_args_duration_out_of_range_rejected(devices_conf, bad_secs):
    with pytest.raises(ValueError, match="duration must be between 1 and 600 seconds"):
        ring_device.parse_args(["t2e", bad_secs], conf_path=devices_conf)


def test_parse_args_unicode_digits_rejected(devices_conf):
    with pytest.raises(ValueError, match="invalid device target"):
        ring_device.parse_args(["t2e", "٣٠"], conf_path=devices_conf)


@pytest.mark.parametrize(
    "bad_host",
    [
        "-oProxyCommand=id",
        "s24;id",
        "s24\x00",
        "s24\x07",
        "s24\x1b[31m",
    ],
)
def test_parse_args_rejects_invalid_hosts(devices_conf, bad_host):
    with pytest.raises(ValueError, match="invalid device target"):
        ring_device.parse_args([bad_host], conf_path=devices_conf)


@pytest.mark.parametrize("good_host", ["s24", "100.64.0.10", "phone.local", "user@host.example"])
def test_parse_args_allows_valid_hosts(devices_conf, good_host):
    hosts, secs, is_all = ring_device.parse_args([good_host], conf_path=devices_conf)
    assert hosts == [good_host]
    assert secs == ring_device.DEFAULT_SECS
    assert is_all is False


def test_parse_args_rejects_invalid_host_in_devices_conf(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("-oProxyCommand=id SER1 100.0.0.1 - - -\n")
    with pytest.raises(ValueError, match="invalid device target in devices.conf"):
        ring_device.parse_args(["all"], conf_path=str(conf))


def test_parse_args_unreadable_devices_conf_raises_value_error(monkeypatch):
    def boom(_conf_path=None):
        raise OSError("permission denied")

    monkeypatch.setattr(ring_device, "iter_devices_conf", boom)
    with pytest.raises(ValueError, match="cannot read devices.conf: permission denied"):
        ring_device.parse_args(["all"], conf_path="/nonexistent/devices.conf")


def test_main_unreadable_devices_conf_returns_2(monkeypatch, capsys):
    def boom(_conf_path=None):
        raise OSError("permission denied")

    monkeypatch.setattr(ring_device, "iter_devices_conf", boom)
    rc = ring_device.main(["all"], conf_path="/nonexistent/devices.conf")
    assert rc == 2
    assert "cannot read devices.conf: permission denied" in capsys.readouterr().err


def test_ring_host_includes_end_of_options_separator(monkeypatch):
    seen_cmd: list[str] = []

    def fake_run(cmd, capture_output, text, errors, timeout):
        assert errors == "replace"
        seen_cmd.extend(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    host, rc, err = ring_device.ring_host("t2e", 30)
    assert (host, rc, err) == ("t2e", 0, "")
    sep_idx = seen_cmd.index("--")
    assert seen_cmd[sep_idx + 1] == "t2e"
    assert seen_cmd[sep_idx + 2] == "python ~/.stayturgid/bin/stayturgid_battery_alarm.py ring 30"


def test_ring_host_handles_timeout_expired(monkeypatch):
    def fake_run(cmd, capture_output, text, errors, timeout):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert ring_device.ring_host("t2e", 30) == ("t2e", 124, "ssh timed out")


def test_ring_host_handles_os_error(monkeypatch):
    def fake_run(cmd, capture_output, text, errors, timeout):
        raise OSError("ssh not found")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert ring_device.ring_host("t2e", 30) == ("t2e", 1, "ssh not found")


def test_ring_host_decodes_non_utf8_subprocess_output(tmp_path, monkeypatch):
    ssh_bin = tmp_path / "ssh"
    ssh_bin.write_text("#!/bin/sh\nprintf '\\377\\376' >&2\nexit 1\n", encoding="ascii")
    ssh_bin.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")

    host, rc, err = ring_device.ring_host("t2e", 30)
    assert host == "t2e"
    assert rc == 1
    assert err == "\ufffd\ufffd"


@pytest.mark.parametrize(
    "exc",
    [
        UnicodeDecodeError("utf-8", b"\xff\xfe", 0, 1, "invalid start byte"),
        ValueError("embedded null byte"),
    ],
)
def test_ring_host_handles_value_error(monkeypatch, exc):
    def fake_run(cmd, capture_output, text, errors, timeout):
        assert errors == "replace"
        raise exc

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert ring_device.ring_host("t2e", 30) == ("t2e", 1, str(exc))


def test_main_continues_batch_after_value_error(devices_conf, monkeypatch, capsys):
    seen_hosts: list[str] = []

    def fake_run(cmd, capture_output, text, errors, timeout):
        assert errors == "replace"
        host = cmd[cmd.index("--") + 1]
        seen_hosts.append(host)
        if host == "s24":
            raise UnicodeDecodeError("utf-8", b"\xff\xfe", 0, 1, "invalid start byte")
        if host == "t2e":
            raise ValueError("embedded null byte")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    rc = ring_device.main(["s24,t2e,hd8"], conf_path=devices_conf)
    assert rc == 1
    assert sorted(seen_hosts) == ["hd8", "s24", "t2e"]
    captured = capsys.readouterr()
    assert "hd8: ringing for 30s" in captured.out
    assert "s24: failed (rc=1)" in captured.err
    assert "invalid start byte" in captured.err
    assert "t2e: failed (rc=1) (embedded null byte)" in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        ["t2e", "30\n"],
        ["t2e", "30\r"],
        ["t2e", "30\r\n"],
        ["t2e\n"],
        ["s24\nt2e"],
    ],
)
def test_parse_args_rejects_cr_lf_before_strip(devices_conf, argv):
    with pytest.raises(ValueError, match="invalid device target"):
        ring_device.parse_args(argv, conf_path=devices_conf)


@pytest.mark.parametrize(
    "bad_host",
    [
        "-oProxyCommand=id",
        "s24 bad",
        "s24\nt2e",
        "s24\x00",
        "s24;id",
        "٣٠",
    ],
)
def test_ring_host_invalid_host_returns_rc_2(monkeypatch, bad_host):
    # Contract: ring_host() returns (host, 2, detail) rather than raising so
    # ThreadPoolExecutor.map does not abort an entire batch mid-flight.
    called = False

    def fail_run(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(subprocess, "run", fail_run)
    host, rc, err = ring_device.ring_host(bad_host, 30)
    assert host == bad_host
    assert rc == 2
    assert err == "invalid host target"
    assert called is False


@pytest.mark.parametrize("bad_secs", [True, False, 0, -5, 601, "30"])
def test_ring_host_invalid_secs_returns_rc_2(monkeypatch, bad_secs):
    called = False

    def fail_run(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr(subprocess, "run", fail_run)
    host, rc, err = ring_device.ring_host("t2e", bad_secs)
    assert host == "t2e"
    assert rc == 2
    assert err.startswith("invalid duration:")
    assert called is False


def test_main_keyboard_interrupt_returns_130(devices_conf, monkeypatch, capsys):
    def raise_interrupt(_host, _secs):
        raise KeyboardInterrupt

    monkeypatch.setattr(ring_device, "ring_host", raise_interrupt)
    rc = ring_device.main(["t2e"], conf_path=devices_conf)
    assert rc == 130
    assert capsys.readouterr().err.strip() == "interrupted"


def test_script_main_keyboard_interrupt_exits_130(monkeypatch, capsys):
    script_path = os.path.join(_BIN_DIR, "ring_device.py")
    monkeypatch.setattr(sys, "argv", [script_path, "t2e"])

    def raise_interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(subprocess, "run", raise_interrupt)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(script_path, run_name="__main__")
    assert excinfo.value.code == 130
    assert capsys.readouterr().err.strip() == "interrupted"
