"""Unit tests for control/lib/adb_cli.py."""

import os
import subprocess
import sys

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "control", "lib")
)
import adb_cli as ac


def test_adb_builds_serial_scoped_argv(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs

    monkeypatch.setattr(ac, "run", fake_run)
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    ac.adb("192.0.2.12:5555", "shell", "true", check=False)
    assert seen["cmd"] == ["adb", "-s", "192.0.2.12:5555", "shell", "true"]
    assert seen["kwargs"]["check"] is False


def test_alias_for_host_forwards_to_stayturgid_device(monkeypatch):
    seen = {}

    def fake_alias_for_host(host):
        seen["host"] = host
        return "hd8"

    monkeypatch.setattr(ac.dev, "alias_for_host", fake_alias_for_host)
    assert ac.alias_for_host("100.124.55.39") == "hd8"
    assert seen["host"] == "100.124.55.39"


def test_debugging_dialog_present_detects_usb_activity(monkeypatch):
    monkeypatch.setattr(
        ac,
        "run",
        lambda *a, **k: subprocess.CompletedProcess([], 0, stdout="...UsbDebuggingActivity...", stderr=""),
    )
    assert ac.debugging_dialog_present("serial") is True


def test_debugging_dialog_present_detects_wifi_activity(monkeypatch):
    monkeypatch.setattr(
        ac,
        "run",
        lambda *a, **k: subprocess.CompletedProcess([], 0, stdout="...WifiDebuggingActivity...", stderr=""),
    )
    assert ac.debugging_dialog_present("serial") is True


def test_debugging_dialog_present_false_when_absent(monkeypatch):
    monkeypatch.setattr(
        ac,
        "run",
        lambda *a, **k: subprocess.CompletedProcess([], 0, stdout="nothing interesting", stderr=""),
    )
    assert ac.debugging_dialog_present("serial") is False


def test_debugging_dialog_present_never_sends_keyevents(monkeypatch):
    """The old dismiss function sent 'input keyevent' — the detector must never do this."""
    sent = []

    def fake_run(cmd, **kwargs):
        sent.append(cmd)
        return subprocess.CompletedProcess([], 0, stdout="...WifiDebuggingActivity...", stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    ac.debugging_dialog_present("serial")
    assert not any("keyevent" in part for cmd in sent for part in cmd)


def fake_phone(monkeypatch, inversion_turns_on):
    """run() stand-in for a phone showing the 16 KB dialog until OK is pressed while inverted."""
    state = {"inv": "0", "dialog": True}
    sent = []

    def fake_run(cmd, **kwargs):
        sent.append(cmd)
        out = ""
        if cmd[4:7] == ["settings", "put", "secure"]:
            state["inv"] = cmd[-1] if cmd[-1] != "1" or inversion_turns_on else state["inv"]
        elif cmd[4:7] == ["settings", "get", "secure"]:
            out = state["inv"] + "\n"
        elif "KEYCODE_ENTER" in cmd:
            state["dialog"] = state["inv"] != "1"
        elif "dumpsys" in cmd and state["dialog"]:
            out = "...AppCompatibilityDialog..."
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    monkeypatch.setattr(ac.time, "sleep", lambda _s: None)
    return state, sent


def test_dismiss_app_compatibility_dialog_presses_ok_only_while_inverted(monkeypatch):
    state, sent = fake_phone(monkeypatch, inversion_turns_on=True)
    assert ac.dismiss_app_compatibility_dialog("serial") is True
    assert state["dialog"] is False
    assert state["inv"] == "0"  # restored to what it was


def test_dismiss_app_compatibility_dialog_refuses_without_inversion(monkeypatch):
    state, sent = fake_phone(monkeypatch, inversion_turns_on=False)
    assert ac.dismiss_app_compatibility_dialog("serial") is False
    assert state["dialog"] is True
    assert not any("keyevent" in part for cmd in sent for part in cmd)


PENDING_LOGCAT = (
    "1760760000.123  1234  1250 I adbd    : adbd_auth: received public key\n"
    "1760760000.456  1234  1250 I adbd    : adbd_auth: prompt currently pending, skipping\n"
)
NORMAL_LOGCAT = (
    "1760760000.123  1234  1250 I adbd    : adbd_auth: received public key\n"
    "1760760001.000   800   900 I ActivityTaskManager: START u0 {cmp=com.termux/.app.TermuxActivity}\n"
)


def fake_auth_phone(monkeypatch, logcat, dialog, logcat_rc=0):
    """run() stand-in: logcat returns `logcat`, dumpsys shows the debugging dialog if `dialog`."""
    sent = []

    def fake_run(cmd, **kwargs):
        sent.append(cmd)
        out, rc = "", 0
        if "logcat" in cmd[-1]:
            out, rc = logcat, logcat_rc
        elif "dumpsys" in cmd and dialog:
            out = "...com.android.systemui/.wifi.WifiDebuggingActivity..."
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    return sent


def restarts(sent):
    return [cmd for cmd in sent if "ctl.restart" in cmd[-1]]


def test_adb_prompt_pending_in_detects_pending_line():
    assert ac.adb_prompt_pending_in(PENDING_LOGCAT) is True


def test_adb_prompt_pending_in_ignores_normal_output():
    assert ac.adb_prompt_pending_in(NORMAL_LOGCAT) is False
    assert ac.adb_prompt_pending_in("") is False


def test_check_adb_prompt_ok_on_normal_logcat(monkeypatch):
    sent = fake_auth_phone(monkeypatch, NORMAL_LOGCAT, dialog=False)
    assert ac.check_adb_prompt("serial", restart_adbd=True) == "ok"
    assert not restarts(sent)


def test_check_adb_prompt_unknown_when_logcat_fails(monkeypatch):
    sent = fake_auth_phone(monkeypatch, PENDING_LOGCAT, dialog=False, logcat_rc=1)
    assert ac.check_adb_prompt("serial", restart_adbd=True) == "unknown"
    assert not restarts(sent)


def test_check_adb_prompt_reads_a_device_clock_window(monkeypatch):
    sent = fake_auth_phone(monkeypatch, NORMAL_LOGCAT, dialog=False)
    ac.check_adb_prompt("serial", window_s=300)
    assert sent[0][:4] == ["adb", "-s", "serial", "shell"]
    assert sent[0][4] == 'logcat -d -v epoch -s adbd:V -t "$(( $(date +%s) - 300 )).0"'


def test_check_adb_prompt_offers_hint_by_default(monkeypatch, capsys):
    sent = fake_auth_phone(monkeypatch, PENDING_LOGCAT, dialog=False)
    assert ac.check_adb_prompt("serial") == "stuck"
    assert not restarts(sent)
    assert "stuck prompt" in capsys.readouterr().out


def test_check_adb_prompt_refuses_restart_while_dialog_showing(monkeypatch):
    sent = fake_auth_phone(monkeypatch, PENDING_LOGCAT, dialog=True)
    assert ac.check_adb_prompt("serial", restart_adbd=True) == "dialog"
    assert not restarts(sent)
    assert not any(part in ("am", "start", "keyevent", "input") for cmd in sent for part in cmd)


def test_check_adb_prompt_opt_in_issues_only_a_detached_restart(monkeypatch):
    sent = fake_auth_phone(monkeypatch, PENDING_LOGCAT, dialog=False)
    assert ac.check_adb_prompt("serial", restart_adbd=True) == "restarted"
    assert restarts(sent) == [["adb", "-s", "serial", "shell", ac.ADBD_RESTART_DETACHED]]
    assert ac.ADBD_RESTART_DETACHED.startswith("nohup setsid ")
    assert ac.ADBD_RESTART_DETACHED.endswith(" &")
    # Read logcat, read activities, restart: nothing else reaches the phone.
    assert len(sent) == 3
    assert not any(" am " in " %s " % " ".join(cmd) or "keyevent" in " ".join(cmd) for cmd in sent)


def test_run_uses_devnull_and_utf8_when_no_input(monkeypatch):
    seen = {}

    def fake_subprocess_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(ac.subprocess, "run", fake_subprocess_run)
    ac.run(["echo", "ok"])
    assert seen["cmd"] == ["echo", "ok"]
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert "input" not in seen["kwargs"]
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["timeout"] == 120


def test_run_passes_input_without_stdin_and_omits_encoding_for_bytes(monkeypatch):
    seen = {}

    def fake_subprocess_run(cmd, **kwargs):
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(ac.subprocess, "run", fake_subprocess_run)
    ac.run(["cat"], text=False, input_text="payload", timeout=2.5)
    assert seen["kwargs"]["input"] == "payload"
    assert "stdin" not in seen["kwargs"]
    assert "encoding" not in seen["kwargs"]
    assert seen["kwargs"]["timeout"] == 2.5


def test_run_rejects_invalid_timeout(monkeypatch):
    import pytest

    monkeypatch.setattr(ac.subprocess, "run", lambda *a, **k: pytest.fail("should not invoke subprocess.run"))
    for bad in (
        0,
        -1,
        -0.1,
        True,
        False,
        float("nan"),
        float("inf"),
        float("-inf"),
        "5",
        10**400,
        1e100,
        ac._MAX_TIMEOUT_S + 1,
    ):
        with pytest.raises(ValueError, match="invalid timeout"):
            ac.run(["true"], timeout=bad)


def test_adb_rejects_invalid_serial(monkeypatch):
    import pytest

    monkeypatch.setattr(ac, "run", lambda *a, **k: pytest.fail("should not invoke run"))
    for bad in ("", "-s", "--help", "192.0.2.1 5555", "bad\nserial", "bad\x00serial", "bad\x1bserial", 123):
        with pytest.raises(ValueError, match="invalid adb serial"):
            ac.adb(bad, "devices")


def test_package_installed_accepts_valid_and_rejects_injection(monkeypatch):
    import pytest

    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        out = "package:/data/app/base.apk\n" if cmd[-1] == "org.stayturgid.agent" else ""
        rc = 0 if out else 1
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    assert ac.package_installed("serial", "org.stayturgid.agent") is True
    assert ac.package_installed("serial", "com.example.pkg_1") is False
    assert seen == [
        ["adb", "-s", "serial", "shell", "pm", "path", "org.stayturgid.agent"],
        ["adb", "-s", "serial", "shell", "pm", "path", "com.example.pkg_1"],
    ]

    for bad in ("", "com.foo;id", "com.foo && id", "com..foo", ".com.foo", "com.foo.", "-p", "com.foo\nid", 123):
        with pytest.raises(ValueError, match="invalid Android package name"):
            ac.package_installed("serial", bad)


def test_ssh_ok_uses_double_dash_and_bounds_timeout(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    assert ac.ssh_ok("device.ts.net", timeout=0.5) is True
    assert seen["cmd"] == ["ssh", *ac.SSH_OPTS, "-o", "ConnectTimeout=1", "--", "device.ts.net", "true"]
    assert seen["kwargs"]["timeout"] == 6

    assert ac.ssh_ok("device.ts.net", timeout=ac._MAX_TIMEOUT_S) is True
    assert seen["cmd"] == ["ssh", *ac.SSH_OPTS, "-o", "ConnectTimeout=86400", "--", "device.ts.net", "true"]
    assert seen["kwargs"]["timeout"] == 86400


def test_ssh_ok_handles_invalid_inputs_and_errors(monkeypatch):
    import pytest

    monkeypatch.setattr(ac, "run", lambda *a, **k: pytest.fail("should not invoke run"))
    for bad_host in ("", "-oProxyCommand=id", "ssh://host", "bad host", "bad\nhost", "bad\x00host", None, 42):
        assert ac.ssh_ok(bad_host) is False

    for bad_timeout in (0, -5, True, float("nan"), 1e100, ac._MAX_TIMEOUT_S + 1):
        with pytest.raises(ValueError, match="invalid timeout"):
            ac.ssh_ok("example.com", timeout=bad_timeout)

    for exc in (OSError("ssh missing"), subprocess.TimeoutExpired(["ssh"], 10), OverflowError("timestamp too large")):

        def boom(*a, exc=exc, **k):
            raise exc

        monkeypatch.setattr(ac, "run", boom)
        assert ac.ssh_ok("host") is False

    for bad_rc in (False, True):
        monkeypatch.setattr(
            ac, "run", lambda *a, rc=bad_rc, **k: subprocess.CompletedProcess([], rc, stdout="", stderr="")
        )
        assert ac.ssh_ok("host") is False


def test_ssh_run_validates_and_uses_double_dash(monkeypatch):
    import pytest

    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    ac.ssh_run("host.local", "echo hi", timeout=15)
    assert seen["cmd"] == ["ssh", *ac.SSH_OPTS, "--", "host.local", "bash", "-s"]
    assert seen["kwargs"] == {"input_text": "echo hi", "timeout": 15}

    with pytest.raises(ValueError, match="invalid ssh host"):
        ac.ssh_run("-oProxyCommand=id", "echo hi")
    with pytest.raises(ValueError, match="invalid timeout"):
        ac.ssh_run("host.local", "echo hi", timeout=0)


def test_scp_validates_paths_and_uses_double_dash(monkeypatch):
    from pathlib import Path

    import pytest

    seen = []

    def fake_run(cmd, **kwargs):
        seen.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(ac, "run", fake_run)
    monkeypatch.setenv("HOME", "/sandbox/profile")
    ac.scp(Path("artifact.bin"), "host.local", "dest/artifact.bin")
    ac.scp("~/artifact.bin", "host.local", "/sdcard/artifact.bin")
    assert seen[0] == (["scp", "-q", "--", "artifact.bin", "host.local:dest/artifact.bin"], {"check": True})
    assert seen[1] == (
        ["scp", "-q", "--", "/sandbox/profile/artifact.bin", "host.local:/sdcard/artifact.bin"],
        {"check": True},
    )

    class BytesPath:
        def __fspath__(self):
            return b"artifact.bin"

    for bad_local in (
        b"artifact.bin",
        bytearray(b"artifact.bin"),
        True,
        False,
        123,
        BytesPath(),
        "",
        "bad\x00path",
        "bad\npath",
        " ~/artifact.bin",
        "\t~",
    ):
        with pytest.raises(ValueError, match="invalid local path"):
            ac.scp(bad_local, "host.local", "dest")

    for bad_home in (None, "", "   "):
        if bad_home is None:
            monkeypatch.delenv("HOME", raising=False)
        else:
            monkeypatch.setenv("HOME", bad_home)
        for tilde in ("~", "~/artifact.bin"):
            with pytest.raises(ValueError, match="invalid local path"):
                ac.scp(tilde, "host.local", "dest")

    monkeypatch.setenv("HOME", "/sandbox/profile")
    monkeypatch.setattr(ac.os.path, "expanduser", lambda p: p)
    with pytest.raises(ValueError, match="invalid local path"):
        ac.scp("~/artifact.bin", "host.local", "dest")

    for exc in (RuntimeError("no home"), ValueError("bad"), OSError("fail")):

        def fail_expand(_p, exc=exc):
            raise exc

        monkeypatch.setattr(ac.os.path, "expanduser", fail_expand)
        with pytest.raises(ValueError, match="invalid local path"):
            ac.scp("~/artifact.bin", "host.local", "dest")

    with pytest.raises(ValueError, match="invalid ssh host"):
        ac.scp("artifact.bin", "ssh://host.local", "dest")
    for bad_remote in ("", "-oProxyCommand=id", "bad\x00dest", "bad\ndest", 123):
        with pytest.raises(ValueError, match="invalid remote path"):
            ac.scp("artifact.bin", "host.local", bad_remote)


def test_resolve_external_storage_validates_and_handles_errors(monkeypatch):
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")

    for stdout, expected in (
        ("/storage/emulated/0\n", "/storage/emulated/0"),
        ("/storage/emulated/0..1\n", "/storage/emulated/0..1"),
        ("relative/path", "/sdcard"),
        ("/storage/../evil", "/sdcard"),
        ("/storage/with space", "/sdcard"),
        ("/storage/bad\x1b[31m", "/sdcard"),
        ("/storage/a\nb", "/sdcard"),
        ("   ", "/sdcard"),
    ):
        monkeypatch.setattr(ac, "run", lambda *a, out=stdout, **k: subprocess.CompletedProcess([], 0, stdout=out))
        assert ac.resolve_external_storage("serial") == expected

    for bad_rc, stdout in ((1, "/bogus/err"), (False, "/storage/emulated/0"), (True, "/storage/emulated/0")):
        monkeypatch.setattr(
            ac, "run", lambda *a, rc=bad_rc, out=stdout, **k: subprocess.CompletedProcess([], rc, stdout=out)
        )
        assert ac.resolve_external_storage("serial") == "/sdcard"

    for exc in (OSError("no adb"), subprocess.TimeoutExpired(["adb"], 10)):

        def boom(*a, exc=exc, **k):
            raise exc

        monkeypatch.setattr(ac, "run", boom)
        assert ac.resolve_external_storage("serial") == "/sdcard"


def test_recent_logcat_validates_window_and_catches_errors(monkeypatch):
    import pytest

    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    for bad in (True, False, -1, 1.5, "10"):
        with pytest.raises(ValueError, match="invalid logcat window"):
            ac._recent_logcat("serial", bad)

    monkeypatch.setattr(ac, "run", lambda *a, **k: subprocess.CompletedProcess([], 0, stdout="ok", stderr=""))
    assert ac._recent_logcat("serial", 0) == "ok"

    for exc in (subprocess.TimeoutExpired(["adb"], 15), OSError("missing")):

        def boom(*a, exc=exc, **k):
            raise exc

        monkeypatch.setattr(ac, "run", boom)
        assert ac._recent_logcat("serial", 60) is None


def test_check_adb_prompt_validates_upfront(monkeypatch):
    import pytest

    monkeypatch.setattr(ac, "_recent_logcat", lambda *a, **k: pytest.fail("should validate upfront"))
    with pytest.raises(ValueError, match="invalid adb serial"):
        ac.check_adb_prompt("-s")
    with pytest.raises(ValueError, match="invalid logcat window"):
        ac.check_adb_prompt("serial", window_s=-1)
    with pytest.raises(ValueError, match="invalid logcat window"):
        ac.check_adb_prompt("serial", window_s=True)


def test_check_adb_prompt_handles_restart_error(monkeypatch, capsys):
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    for exc in (OSError("boom\n\x1b[31m"), subprocess.TimeoutExpired(["adb"], 15)):

        def fake_run(cmd, exc=exc, **kwargs):
            if "logcat" in cmd[-1]:
                return subprocess.CompletedProcess(cmd, 0, stdout=PENDING_LOGCAT, stderr="")
            if "dumpsys" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise exc

        monkeypatch.setattr(ac, "run", fake_run)
        assert ac.check_adb_prompt("serial", restart_adbd=True) == "restart-failed"
        out = capsys.readouterr().out
        assert "detached adbd restart failed" in out
        assert "\x1b" not in out

    for bad_rc in (False, True):

        def fake_run_rc(cmd, rc=bad_rc, **kwargs):
            if "logcat" in cmd[-1]:
                return subprocess.CompletedProcess(cmd, 0, stdout=PENDING_LOGCAT, stderr="")
            if "dumpsys" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="")

        monkeypatch.setattr(ac, "run", fake_run_rc)
        assert ac.check_adb_prompt("serial", restart_adbd=True) == "restart-failed"
        out = capsys.readouterr().out
        assert f"rc={bad_rc}" in out


def test_dismiss_app_compatibility_dialog_sanitizes_before_and_guards_restore(monkeypatch):
    import pytest

    with pytest.raises(ValueError, match="invalid adb serial"):
        ac.dismiss_app_compatibility_dialog("-s")

    for bad_before in ("", "null", "2", "0; reboot"):
        puts = []

        def fake_run(cmd, bad=bad_before, **kwargs):
            if cmd[4:7] == ["settings", "get", "secure"]:
                out = "1\n" if len(puts) > 0 else bad + "\n"
            elif cmd[4:7] == ["settings", "put", "secure"]:
                puts.append(cmd[-1])
                out = ""
            elif "dumpsys" in cmd:
                out = "...AppCompatibilityDialog..." if len(puts) < 2 else ""
            else:
                out = ""
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        monkeypatch.setattr(ac, "run", fake_run)
        monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
        monkeypatch.setattr(ac.time, "sleep", lambda _s: None)
        assert ac.dismiss_app_compatibility_dialog("serial") is True
        assert puts == ["1", "0"]

    for exc in (OSError("gone"), subprocess.TimeoutExpired(["adb"], 10)):
        puts = []

        def fake_run_exc(cmd, exc=exc, **kwargs):
            if cmd[4:7] == ["settings", "get", "secure"]:
                out = "1\n" if puts else "0\n"
            elif cmd[4:7] == ["settings", "put", "secure"]:
                puts.append(cmd[-1])
                if len(puts) == 2:
                    raise exc
                out = ""
            elif "dumpsys" in cmd:
                out = "...AppCompatibilityDialog..." if len(puts) < 2 else ""
            else:
                out = ""
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        monkeypatch.setattr(ac, "run", fake_run_exc)
        monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
        monkeypatch.setattr(ac.time, "sleep", lambda _s: None)
        assert ac.dismiss_app_compatibility_dialog("serial") is True
        assert puts == ["1", "0"]

    # Already inverted ("1"): do not overwrite inversion back to "0" in finally.
    puts = []
    dialog_checks = {"n": 0}

    def fake_run_inv1(cmd, **kwargs):
        if cmd[4:7] == ["settings", "get", "secure"]:
            out = "1\n"
        elif cmd[4:7] == ["settings", "put", "secure"]:
            puts.append(cmd[-1])
            out = ""
        elif "dumpsys" in cmd:
            dialog_checks["n"] += 1
            out = "...AppCompatibilityDialog..." if dialog_checks["n"] == 1 else ""
        else:
            out = ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(ac, "run", fake_run_inv1)
    monkeypatch.setattr(ac, "adb_bin", lambda: "adb")
    monkeypatch.setattr(ac.time, "sleep", lambda _s: None)
    assert ac.dismiss_app_compatibility_dialog("serial") is True
    assert puts == ["1"]
