"""devices.conf parsing and hardening in control/lib/stayturgid_device.py (review L9)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "control" / "lib"))
import stayturgid_device as sd


def test_iter_devices_conf_and_monitor_hosts(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("# c\noneui-device USB1 100.1 192.1\nstock-android-device USB2 100.2\nshort\n")
    rows = list(sd.iter_devices_conf(str(conf)))
    assert rows == [
        ("oneui-device", "USB1", "100.1", "192.1", "-"),
        ("stock-android-device", "USB2", "100.2", "-", "-"),
    ]
    mon = list(sd.iter_monitor_hosts(str(conf)))
    assert mon == [("oneui-device", "100.1", "192.1"), ("stock-android-device", "100.2", "-")]
    assert sd.device_row("oneui-device", str(conf)) == ("USB1", "100.1", "192.1")
    assert sd.device_row("nope", str(conf)) is None


def test_alias_for_host_reverse_lookup(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("# c\noneui-device USB1 100.1 192.1\nstock-android-device USB2 100.2\n")
    assert sd.alias_for_host("100.1", str(conf)) == "oneui-device"
    assert sd.alias_for_host("192.1", str(conf)) == "oneui-device"
    assert sd.alias_for_host("100.2", str(conf)) == "stock-android-device"
    assert sd.alias_for_host("9.9.9.9", str(conf)) is None


def test_device_flags_and_bool_defaults(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text(
        "# v4\n"
        "oneui-device USB1 100.1 192.1 OneUI Phone - alert_on_offline=true\n"
        "fireos-device USB2 100.2 - Fire Tablet - usb_heal=false\n"
        "stock-android-device USB3 100.3 - Stock Phone -\n"
    )
    assert sd.device_flags("oneui-device", str(conf)) == {"alert_on_offline": "true"}
    assert sd.device_flag_bool("oneui-device", "alert_on_offline", False, str(conf)) is True
    assert sd.device_flag_bool("oneui-device", "usb_heal", True, str(conf)) is True
    assert sd.device_flag_bool("fireos-device", "usb_heal", True, str(conf)) is False
    assert sd.device_flag_bool("fireos-device", "alert_on_offline", False, str(conf)) is False
    assert sd.device_flag_bool("stock-android-device", "alert_on_offline", False, str(conf)) is False
    assert sd.device_flag_bool("stock-android-device", "usb_heal", True, str(conf)) is True
    assert sd.device_flag_bool("missing", "usb_heal", True, str(conf)) is True


def test_safe_home_and_default_devices_conf(tmp_path, monkeypatch):
    for bad in (
        None,
        "",
        "   ",
        f" {tmp_path}",
        f"{tmp_path} ",
        "relative/dir",
        f"{tmp_path}/a\x00b",
        f"{tmp_path}/a\nb",
        f"{tmp_path}/a\x7fb",
        f"{tmp_path}/a\u202eb",
        f"{tmp_path}/a\u200bb",
        f"{tmp_path}/a\ud800b",
        f"{tmp_path}/a\u2028b",
        f"{tmp_path}/a\u2029b",
    ):
        env = {} if bad is None else {"HOME": bad}
        monkeypatch.setattr(sd.os, "environ", env)
        assert sd._safe_home() is None
        assert sd._default_devices_conf() == ""

    monkeypatch.setattr(sd.os, "environ", {"HOME": str(tmp_path)})
    assert sd._safe_home() == str(tmp_path)
    assert sd._default_devices_conf() == os.path.join(str(tmp_path), ".config", "stayturgid", "devices.conf")

    custom = str(tmp_path / "custom.conf")
    monkeypatch.setattr(sd.os, "environ", {"HOME": str(tmp_path), "STAYTURGID_DEVICES_CONF": custom})
    assert sd._default_devices_conf() == custom

    for bad_conf in ("", "   ", f" {custom}", f"{custom}\x00", f"{custom}\n", f"{custom}\u202e", f"{custom}\ud800"):
        monkeypatch.setattr(sd.os, "environ", {"HOME": str(tmp_path), "STAYTURGID_DEVICES_CONF": bad_conf})
        assert sd._default_devices_conf() == ""


def test_devices_conf_monkeypatchable_and_empty_path_rejected(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("dev1 USB1 100.1 192.1 - flag_a=yes\n")
    monkeypatch.setattr(sd, "DEVICES_CONF", str(conf))
    assert sd.device_row("dev1") == ("USB1", "100.1", "192.1")
    assert sd.device_flags("dev1") == {"flag_a": "yes"}
    assert list(sd.iter_devices_conf("")) == []
    assert sd.device_flags("dev1", "") == {}


def test_read_regular_text_guards(tmp_path):
    regular = tmp_path / "devices.conf"
    regular.write_text("dev1 USB1 100.1\n", encoding="utf-8")
    assert sd._read_regular_text(regular) == "dev1 USB1 100.1\n"

    link = tmp_path / "link.conf"
    link.symlink_to(regular)
    assert sd._read_regular_text(link) is None
    assert list(sd.iter_devices_conf(link)) == []
    assert sd.device_flags("dev1", link) == {}

    assert sd._read_regular_text(tmp_path) is None

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.conf"
        os.mkfifo(fifo)
        assert sd._read_regular_text(fifo) is None

    big = tmp_path / "big.conf"
    big.write_bytes(b"a" * (sd._MAX_CONF_BYTES + 1))
    assert sd._read_regular_text(big) is None

    bad_utf8 = tmp_path / "bad.conf"
    bad_utf8.write_bytes(b"\xff\xfe")
    assert sd._read_regular_text(bad_utf8) is None

    assert sd._read_regular_text(str(regular) + "\x00") is None
    assert sd._read_regular_text(str(regular) + "\u202e") is None
    assert sd._read_regular_text(regular, max_bytes=True) is None
    assert sd._read_regular_text(regular, max_bytes=-1) is None

    # Line separator U+2028 must not fabricate an extra device row.
    sep_conf = tmp_path / "sep.conf"
    sep_conf.write_text("dev1 USB1 100.1\u2028fake USB2 100.2\n", encoding="utf-8")
    assert [row[0] for row in sd.iter_devices_conf(sep_conf)] == ["dev1"]


def test_loads_strict_json_and_patch_shizuku_json_validation():
    assert sd._loads_strict_json("[" * 64 + "]" * 64)
    assert sd._loads_strict_json('"\\ud83d\\ude00"') == "\U0001f600"

    for bad in (
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": -1e999}',
        '{"a": 1, "a": 2}',
        '{"x": {"a": 1, "a": 2}}',
        "[" * 65 + "]" * 65,
        "[" * 2000 + "]" * 2000,
        '"\\ud800"',
        '{"\\ud800": 1}',
        '{"a": "\\udfff"}',
        '["\\ud800"]',
        "\ud800",
        "x" * (sd._MAX_JSON_BYTES + 1),
        '"' + ("\u00e9" * (sd._MAX_JSON_BYTES // 2 + 1)) + '"',
    ):
        with pytest.raises(ValueError):
            sd._loads_strict_json(bad)

    with pytest.raises(ValueError):
        sd._loads_strict_json("{}", max_bytes=True)
    with pytest.raises(ValueError):
        sd._loads_strict_json("{}", max_bytes=False)

    for bad_uid in (True, False, -1, 2**31, 10**400, "10123", 1.0):
        with pytest.raises(ValueError):
            sd.patch_shizuku_json("", bad_uid, "com.example.app")

    for bad_pkg in ("", "-evil", "com.example.app\n", "a.b;id", "a..b", "a.1b", "a.", ".a", "a" * 256, "a.b\u202e"):
        with pytest.raises(ValueError):
            sd.patch_shizuku_json("", 10123, bad_pkg)

    with pytest.raises(ValueError):
        sd.patch_shizuku_json(123, 10123, "com.example.app")

    assert json.loads(sd.patch_shizuku_json("", 0, "com.example.app"))["packages"][0]["uid"] == 0
    assert json.loads(sd.patch_shizuku_json("", 2**31 - 1, "com.example.app"))["packages"][0]["uid"] == 2**31 - 1

    for weird in (
        "[1, 2, 3]",
        "42",
        "null",
        '{"version": 2, "packages": "oops"}',
        '{"version": 2, "packages": [], "x": NaN}',
        '{"version": 2, "packages": [], "packages": [{"uid": 99, "flags": 2, "packages": ["x.y"]}]}',
        '"\\ud800"',
        json.dumps('{"version": 2, "packages": [], "x": Infinity}'),
        " " * (sd._MAX_JSON_BYTES + 10),
    ):
        patched = json.loads(sd.patch_shizuku_json(weird, 10123, "com.example.app"))
        assert patched == {"version": 2, "packages": [{"uid": 10123, "flags": 2, "packages": ["com.example.app"]}]}

    double = json.dumps(json.dumps({"version": 2, "packages": [{"uid": 10001, "flags": 2, "packages": ["a.b"]}]}))
    patched = json.loads(sd.patch_shizuku_json(double, 10123, "c.d"))
    assert {e["uid"] for e in patched["packages"]} == {10001, 10123}

    bool_uid = json.dumps({"version": 2, "packages": [{"uid": True, "flags": 2, "packages": ["b.c"]}]})
    patched_one = json.loads(sd.patch_shizuku_json(bool_uid, 1, "a.b"))
    assert len(patched_one["packages"]) == 2

    non_dict_entry = json.dumps({"version": 2, "packages": ["junk", {"uid": 10001, "flags": 2, "packages": ["a.b"]}]})
    patched_entry = json.loads(sd.patch_shizuku_json(non_dict_entry, 10123, "c.d"))
    assert {e["uid"] for e in patched_entry["packages"]} == {10001, 10123}


def test_run_hardening_and_returncode_checks(monkeypatch):
    for bad_shell in (True, 1, 0, "sh", None):
        with pytest.raises(ValueError):
            sd._run(["echo", "hi"], shell=bad_shell)

    captured = {}

    def fake_subproc_run(argv, **kw):
        captured["argv"] = argv
        captured["kw"] = kw
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    monkeypatch.setattr(sd.subprocess, "run", fake_subproc_run)
    assert sd._run(["echo", "hi"], shell=False, timeout=5) is not None
    assert captured["argv"] == ["echo", "hi"]
    assert captured["kw"]["shell"] is False
    assert captured["kw"]["stdin"] is subprocess.DEVNULL
    assert captured["kw"]["encoding"] == "utf-8"
    assert captured["kw"]["errors"] == "replace"
    assert captured["kw"]["capture_output"] is True
    assert captured["kw"]["text"] is True

    sd._run(["cat"], input="")
    assert "stdin" not in captured["kw"]

    for bad_argv in ([], (), "echo hi", b"echo hi", ["", "x"], ["echo", "a\x00b"], [123]):
        assert sd._run(bad_argv) is None

    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), 86400.1, 10**400, "5"):
        assert sd._run(["echo", "hi"], timeout=bad_timeout) is None

    for exc in (OSError("e"), ValueError("v"), OverflowError("o"), subprocess.SubprocessError("s")):
        monkeypatch.setattr(sd.subprocess, "run", lambda *a, _e=exc, **k: (_ for _ in ()).throw(_e))
        assert sd._run(["echo", "hi"]) is None

    # Non-int returncode (including bool True/False) must be rejected by callers.
    monkeypatch.setattr(sd, "_run", lambda *a, **k: type("R", (), {"returncode": False, "stdout": "SER1\n"})())
    assert sd.endpoint_identity_ok("192.0.2.1:5555", "SER1", report=lambda _m: None) is False

    shell = sd.PrivShell.__new__(sd.PrivShell)
    shell.ssh_host = ""
    shell.target = "SER1"
    assert shell.sh("echo hi") == (127, "")
    assert shell.push("/a", "/b") is False


def test_privshell_injection_guards(tmp_path, monkeypatch):
    seen = []

    def fake_run(argv, **kw):
        seen.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, "package:com.a uid:10123\n", "")

    monkeypatch.setattr(sd, "_run", fake_run)

    shell = sd.PrivShell.__new__(sd.PrivShell)
    shell.ssh_host = "oneui-device"
    shell.target = "SER1"
    assert shell.sh("echo hi")[0] == 0
    argv, kw = seen[-1]
    assert argv == ["ssh", *sd.SSH_OPTS, "--", "oneui-device", "bash", "-s"]
    assert kw["input"] == "adb -s localhost:5555 shell 'echo hi'\n"

    for bad_host in ("-oProxyCommand=id", "host space", "host\n", "host\x00", "host\u202e", 123):
        shell.ssh_host = bad_host
        with pytest.raises(ValueError):
            shell.sh("echo hi")

    shell.ssh_host = ""
    for bad_target in ("-H", " SER1", "SER1\x00", "SER1\n", "SER1\u202e", "", None):
        shell.target = bad_target
        with pytest.raises(ValueError):
            shell.sh("echo hi")
        with pytest.raises(ValueError):
            shell.push(str(tmp_path / "f"), "/data/stage/f")

    shell.target = "SER1"
    for bad_cmd in ("", "a\x00b", 123):
        with pytest.raises(ValueError):
            shell.sh(bad_cmd)

    # Record sh() calls for higher-level PrivShell helpers.
    cmds = []
    rec = sd.PrivShell.__new__(sd.PrivShell)
    rec.ssh_host = ""
    rec.target = "SER1"
    rec.sh = lambda cmd, timeout=30: (cmds.append(cmd), (0, ""))[1]

    with pytest.raises(ValueError):
        rec.app_uid("com.a;id")
    assert rec.app_uid("com.example.app") is None
    assert cmds[-1] == "pm list packages -U com.example.app"

    for bad_path in ("", "-f", "/data/a\x00b", "/data/a\nb", "/data/a\u202eb", " /data/a"):
        with pytest.raises(ValueError):
            rec.read_shizuku_json(bad_path)
    assert rec.read_shizuku_json("/data/a;id'b") == ("", False)
    assert cmds[-1] == "cat '/data/a;id'\"'\"'b'"

    # Cat returning non-zero must abort even if stdout is non-empty.
    rec_err = sd.PrivShell.__new__(sd.PrivShell)
    rec_err.sh = lambda cmd, timeout=30: (1, '{"partial":1}') if cmd.startswith("cat ") else (0, "")
    assert rec_err.read_shizuku_json("/data/shizuku.json") == ("", False)

    # install_shizuku_json uses 0600 temp file, cleans up, and quotes both paths.
    observed: dict[str, object] = {}

    def fake_push(local, remote):
        observed["mode"] = stat.S_IMODE(os.stat(local).st_mode)
        observed["path"] = local
        observed["content"] = Path(local).read_text(encoding="utf-8")
        observed["remote"] = remote
        return True

    rec.push = fake_push
    assert rec.install_shizuku_json('{"ok":true}', "/data/stage;1", "/data/dst'2") is True
    assert observed["mode"] == 0o600
    assert observed["content"] == '{"ok":true}'
    assert not os.path.exists(str(observed["path"]))
    assert cmds[-1] == "cp '/data/stage;1' '/data/dst'\"'\"'2' && chmod 666 '/data/dst'\"'\"'2'"

    rec.push = lambda local, remote: (observed.update(fail_path=local), False)[1]
    assert rec.install_shizuku_json("{}", "/data/stage", "/data/dst") is False
    assert not os.path.exists(str(observed["fail_path"]))

    with pytest.raises(ValueError):
        rec.install_shizuku_json(123, "/data/stage", "/data/dst")
    with pytest.raises(ValueError):
        rec.install_shizuku_json("{}", "-bad", "/data/dst")

    # shizuku_running, resolve_shizuku_apk, restart_shizuku_if_running, is_permission_granted.
    with pytest.raises(ValueError):
        rec.resolve_shizuku_apk("")
    with pytest.raises(ValueError):
        rec.resolve_shizuku_apk("com.a;id")
    assert rec.resolve_shizuku_apk("com.example.shizuku") is None
    assert cmds[-1] == "pm path com.example.shizuku"

    bad_apk_shell = sd.PrivShell.__new__(sd.PrivShell)
    bad_apk_shell.sh = lambda cmd, timeout=30: (0, "package:/data/app/x\u202e/base.apk\n")
    assert bad_apk_shell.resolve_shizuku_apk() is None

    with pytest.raises(ValueError):
        rec.restart_shizuku_if_running("com.a;id")

    restart_cmds = []
    rst = sd.PrivShell.__new__(sd.PrivShell)
    rst.shizuku_running = lambda: True
    rst.resolve_shizuku_apk = lambda _pkg=None: "/data/app/x;id'y/base.apk"
    rst.sh = lambda cmd, timeout=30: (restart_cmds.append(cmd), (0, ""))[1]
    assert rst.restart_shizuku_if_running() == (True, True)
    assert "d='/data/app/x;id'\"'\"'y'; " in restart_cmds[-1]

    rst.resolve_shizuku_apk = lambda _pkg=None: "relative.apk"
    assert rst.restart_shizuku_if_running() == (True, False)

    with pytest.raises(ValueError):
        rec.is_permission_granted("com.a;id", "android.permission.DUMP")
    with pytest.raises(ValueError):
        rec.is_permission_granted("com.example.app", "perm\n")
    bad_meta = sd.PrivShell.__new__(sd.PrivShell)
    bad_meta.SHIZUKU_PKG = "com.a;id"
    with pytest.raises(ValueError):
        bad_meta.shizuku_running()
