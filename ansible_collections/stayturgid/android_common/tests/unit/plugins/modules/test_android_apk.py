"""Unit tests for android_apk module."""

import fcntl
import json
import os
import stat
import sys
import time
import zipfile
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "plugins", "modules"))
sys.path.insert(0, os.path.join(ROOT, "plugins", "module_utils"))

import android_apk as mod
import apk_install


def test_parse_install_result_success():
    ok, reason = apk_install.parse_install_result("Performing Streamed Install\nSuccess\n")
    assert ok is True
    assert reason == "Success"


def test_parse_install_result_failure():
    ok, reason = apk_install.parse_install_result("Failure [INSTALL_FAILED_VERSION_DOWNGRADE]")
    assert ok is False
    assert "INSTALL_FAILED" in reason


def run_module(mocker, args, cmd_results=None, command_fn=None):
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured = {}
    warnings = []

    def fake_run_command(self, cmd, *a, **kw):
        if command_fn is not None:
            return command_fn(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                return result
        if "pm list packages" in joined:
            return (0, "", "")
        if "dumpsys package" in joined:
            return (1, "", "")
        if " install" in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.get_bin_path", lambda self, name, required=False: "/usr/bin/" + name
    )
    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.warn",
        lambda self, msg: warnings.append(msg),
    )

    with pytest.raises(SystemExit):
        mod.main()
    captured["_warnings"] = warnings
    return captured


def test_android_apk_installs(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            connect=False,
        ),
    )
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert out["reason"] == "Success"


def test_android_apk_disables_play_protect_verifier_around_install(mocker, tmp_path):
    """The install is wrapped in a verifier off/restore pair (unsafe-app dialog)."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "pm list packages" in joined:
            return (0, "", "")
        if "settings get global verifier_verify_adb_installs" in joined:
            return (0, "1\n", "")
        if "settings get global package_verifier_enable" in joined:
            return (0, "null\n", "")
        if " install" in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            connect=False,
        ),
        command_fn=command_fn,
    )
    assert out.get("failed") is not True, out
    install_idx = next(i for i, c in enumerate(seen) if " install" in c)
    disables = [i for i, c in enumerate(seen) if "settings put global" in c and " 0" in c]
    assert len(disables) == 2 and all(i < install_idx for i in disables), seen
    restore_put = [i for i, c in enumerate(seen) if "settings put global verifier_verify_adb_installs 1" in c]
    restore_delete = [i for i, c in enumerate(seen) if "settings delete global package_verifier_enable" in c]
    assert restore_put and restore_put[0] > install_idx, seen
    assert restore_delete and restore_delete[0] > install_idx, seen


def test_android_apk_restores_verifier_on_install_failure(mocker, tmp_path):
    """A failed install must still restore the Play Protect settings."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "pm list packages" in joined:
            return (0, "", "")
        if "settings get global" in joined:
            return (0, "1\n", "")
        if " install" in joined:
            return (1, "Failure [INSTALL_FAILED_INVALID_APK]", "")
        return (0, "", "")

    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            connect=False,
        ),
        command_fn=command_fn,
    )
    assert out.get("failed") is True
    restores = [c for c in seen if "settings put global" in c and c.rstrip().endswith(" 1")]
    assert len(restores) == 2, seen


def test_android_apk_accepts_locked_checksum(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            checksum="sha256:" + sha256(b"PK").hexdigest(),
            connect=False,
        ),
    )
    assert out.get("failed") is not True, out
    assert out["changed"] is True


def test_android_apk_rejects_wrong_checksum(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            checksum="0" * 64,
            connect=False,
        ),
    )
    assert out.get("failed") is True
    assert "checksum mismatch" in out["msg"]


def test_android_apk_install_wrapped_in_timeout(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    seen_cmds = []

    def fake_run_command(self, cmd, *a, **kw):
        seen_cmds.append(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "pm list packages" in joined:
            return (0, "", "")
        if "dumpsys package" in joined:
            return (1, "", "")
        if cmd[0].endswith("timeout"):
            return (0, "Success\n", "")
        return (0, "", "")

    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.get_bin_path", lambda self, name, required=False: "/usr/bin/" + name
    )
    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.exit_json", lambda self, **kw: (_ for _ in ()).throw(SystemExit(0))
    )
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.fail_json", lambda self, **kw: (_ for _ in ()).throw(SystemExit(1))
    )

    stdin = json.dumps(
        {"ANSIBLE_MODULE_ARGS": dict(device="dev", package="com.example.app", apk_path=str(apk), connect=False)}
    )
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    with pytest.raises(SystemExit):
        mod.main()

    # Match the adb install subcommand as a standalone argv element — a plain
    # substring check also matches the Play Protect verifier settings commands
    # (verifier_verify_adb_installs).
    install_cmds = [c for c in seen_cmds if isinstance(c, (list, tuple)) and "install" in c]
    assert len(install_cmds) == 1
    assert install_cmds[0][:3] == ["/usr/bin/timeout", "180", "adb"], install_cmds[0]


def test_android_apk_install_timeout_fails_loudly(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(device="dev", package="com.example.app", apk_path=str(apk), connect=False),
        cmd_results=[(" install", (124, "", ""))],
    )
    assert out.get("failed") is True
    assert "timed out" in out["msg"]


def test_android_apk_work_profile_install_wrapped_in_timeout(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(device="dev", package="com.example.app", apk_path=str(apk), work_profile=True, connect=False),
    )
    assert out.get("failed") is not True, out
    assert "also installed for user 10" in out["reason"]


def test_android_apk_work_profile_timeout_warns_with_dialog_hint(mocker, tmp_path):
    """Regression test for #59: a wedged work-profile install must warn with
    the same "confirmation dialog" hint as the primary install path, not just
    a bare rc number, and must not fail the whole task (best-effort)."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(device="dev", package="com.example.app", apk_path=str(apk), work_profile=True, connect=False),
        cmd_results=[
            ("--user 10", (124, "", "")),
            (" install", (0, "Success\n", "")),
        ],
    )
    assert out.get("failed") is not True, out
    assert "also installed for user 10" not in out["reason"]
    assert any("timed out" in w and "confirmation dialog" in w for w in out["_warnings"]), out["_warnings"]


def test_android_apk_skips_when_present(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            connect=False,
        ),
        cmd_results=[
            ("pm list packages", (0, "package:com.example.app\n", "")),
        ],
    )
    assert out["changed"] is False


def test_android_apk_reinstalls_when_locked_version_is_stale(mocker, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            version_name="2.0.0",
            connect=False,
        ),
        cmd_results=[
            ("pm list packages", (0, "package:com.example.app\n", "")),
            ("dumpsys package", (0, "versionName=1.0.0\n", "")),
        ],
    )
    assert out["changed"] is True
    assert out["reason"] == "Success"


def _capture_commands(mocker, args):
    """Run the module recording every run_command invocation."""
    seen = []

    def fake_run_command(self, cmd, *a, **kw):
        seen.append(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "pm list packages" in joined:
            return (0, "package:com.example.app\n", "")  # present
        if "dumpsys package" in joined:
            return (1, "", "")
        if "uninstall" in joined:
            return (0, "Success\n", "")
        if cmd[0].endswith("timeout"):
            return (0, "Success\n", "")
        return (0, "", "")

    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.get_bin_path", lambda self, name, required=False: "/usr/bin/" + name
    )
    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.exit_json", lambda self, **kw: (_ for _ in ()).throw(SystemExit(0))
    )
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.fail_json", lambda self, **kw: (_ for _ in ()).throw(SystemExit(1))
    )
    with pytest.raises(SystemExit):
        mod.main()
    return [" ".join(c) if isinstance(c, (list, tuple)) else str(c) for c in seen]


def test_android_apk_clean_uninstalls_before_install(mocker, tmp_path):
    """clean=true on a present package uninstalls before installing."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    cmds = _capture_commands(
        mocker,
        dict(device="dev", package="com.example.app", apk_path=str(apk), connect=False, clean=True, force=True),
    )
    uninstall_idx = next((i for i, c in enumerate(cmds) if "uninstall com.example.app" in c), None)
    install_idx = next((i for i, c in enumerate(cmds) if " install -r" in c), None)
    assert uninstall_idx is not None, cmds
    assert install_idx is not None, cmds
    assert uninstall_idx < install_idx, cmds


@pytest.mark.parametrize(
    "uninstall_rc,uninstall_err",
    [
        (1, "Failure [DELETE_FAILED_INTERNAL_ERROR]"),
        (124, ""),
    ],
    ids=["failure", "timeout"],
)
def test_android_apk_clean_uninstall_failure_fails_before_install(mocker, tmp_path, uninstall_rc, uninstall_err):
    """A failed or timed-out clean uninstall must not silently proceed to installing.

    Regression test: run_command_with_timeout()'s clean-uninstall result was
    previously discarded entirely, so a failed/timed-out uninstall silently
    fell through into an in-place `adb install -r`, defeating the native-lib
    re-extraction the `clean` flag exists for (see the module's history with
    #60). Covers both an ordinary adb failure and an rc==124 timeout, since
    run_command_with_timeout() surfaces both the same way (nonzero rc)."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    seen = []

    def fake_run_command(cmd):
        seen.append(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "pm list packages" in joined:
            return (0, "package:com.example.app\n", "")
        if "dumpsys package" in joined:
            return (1, "", "")
        if "uninstall" in joined:
            return (uninstall_rc, "", uninstall_err)
        return (0, "", "")

    out = run_module(
        mocker,
        dict(device="dev", package="com.example.app", apk_path=str(apk), connect=False, clean=True, force=True),
        command_fn=fake_run_command,
    )

    assert out.get("failed") is True
    assert "clean reinstall" in out["msg"], out
    assert not any(" install -r" in " ".join(c) for c in seen), seen


def test_android_apk_clean_false_does_not_uninstall(mocker, tmp_path):
    """clean defaults off: a forced reinstall must not uninstall first."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    cmds = _capture_commands(
        mocker,
        dict(device="dev", package="com.example.app", apk_path=str(apk), connect=False, force=True),
    )
    assert not any("uninstall" in c for c in cmds), cmds


def test_android_apk_incompatible_upgrade_clean_retries(mocker, tmp_path):
    """A stale package from another signing lineage converges automatically."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    seen = []
    install_attempt = 0

    def fake_run_command(cmd):
        nonlocal install_attempt
        seen.append(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "pm list packages" in joined:
            return (0, "package:com.example.app\n", "")
        if "dumpsys package" in joined:
            return (0, "versionName=1.0.0\n", "")
        if " uninstall " in f" {joined} ":
            return (0, "Success\n", "")
        if " install " in f" {joined} ":
            install_attempt += 1
            if install_attempt == 1:
                return (1, "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]\n", "")
            return (0, "Success\n", "")
        return (0, "", "")

    captured = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            version_name="2.0.0",
            connect=False,
        ),
        command_fn=fake_run_command,
    )

    commands = [" ".join(command) for command in seen]
    assert sum(" install " in f" {command} " for command in commands) == 2
    assert sum(" uninstall " in f" {command} " for command in commands) == 1
    assert "clean fallback" in captured["reason"]
    assert any("application data will be lost" in warning for warning in captured["_warnings"])


def test_android_apk_incompatible_upgrade_can_fail_without_data_loss(mocker, tmp_path):
    """A caller can explicitly reject the destructive clean fallback."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    seen = []

    def fake_run_command(cmd):
        seen.append(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "pm list packages" in joined:
            return (0, "package:com.example.app\n", "")
        if "dumpsys package" in joined:
            return (0, "versionName=1.0.0\n", "")
        if " install " in f" {joined} ":
            return (1, "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]\n", "")
        return (0, "", "")

    captured = run_module(
        mocker,
        dict(
            device="dev",
            package="com.example.app",
            apk_path=str(apk),
            version_name="2.0.0",
            clean_on_incompatible=False,
            connect=False,
        ),
        command_fn=fake_run_command,
    )

    commands = [" ".join(command) for command in seen]
    assert captured["failed"] is True
    assert not any(" uninstall " in f" {command} " for command in commands)


class FakeDownloadModule:
    """Just enough AnsibleModule for download_gh_release."""

    def __init__(self, tmpdir, run, bins=("gh", "aria2c")):
        self.tmpdir = str(tmpdir)
        self.bins = bins
        self.run = run
        self.params = {"download_timeout": 180}
        self.calls = []
        self.warnings = []

    def get_bin_path(self, name, required=False):
        return "/usr/bin/" + name if name in self.bins or name == "timeout" else None

    def run_command(self, cmd, *a, **kw):
        self.calls.append(cmd)
        return self.run(cmd)

    def warn(self, msg):
        self.warnings.append(msg)

    def fail_json(self, **kw):
        raise AssertionError(kw)


ASSETS = json.dumps({"assets": [{"name": "app-1.apk", "url": "https://example.invalid/app-1.apk"}]})


def tool(cmd, name):
    return any(str(part).endswith("/" + name) for part in cmd)


def test_download_gh_release_uses_aria2c(tmp_path, monkeypatch):
    monkeypatch.delenv("STAYTURGID_FETCH_SSH_HOST", raising=False)
    monkeypatch.delenv("STAYTURGID_REPO_ROOT", raising=False)
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path))

    def run(cmd):
        if tool(cmd, "gh") and "view" in cmd:
            return (0, ASSETS, "")
        if tool(cmd, "aria2c"):
            assert "--continue=true" in cmd
            assert "--quiet" not in cmd
            assert not any(part.startswith("--lowest-speed-limit") for part in cmd)
            out = cmd[cmd.index("--dir") + 1]
            with open(os.path.join(out, cmd[cmd.index("--out") + 1]), "wb") as f:
                f.write(b"PK")
            return (0, "", "")
        raise AssertionError("unexpected %r" % cmd)

    module = FakeDownloadModule(tmp_path, run)
    path = mod.download_gh_release(module, "o/r", "app-*.apk", "v1")
    assert path.endswith("app-1.apk")
    assert not [c for c in module.calls if tool(c, "gh") and "download" in c]


def test_download_gh_release_does_not_abandon_a_failed_transfer(tmp_path, monkeypatch):
    monkeypatch.delenv("STAYTURGID_FETCH_SSH_HOST", raising=False)
    monkeypatch.delenv("STAYTURGID_REPO_ROOT", raising=False)
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path))

    def run(cmd):
        if tool(cmd, "gh") and "view" in cmd:
            return (0, ASSETS, "")
        if tool(cmd, "aria2c"):
            dest = os.path.join(cmd[cmd.index("--dir") + 1], cmd[cmd.index("--out") + 1])
            with open(dest, "wb") as partial:
                partial.write(b"partial")
            return (1, "", "connection reset")
        raise AssertionError("unexpected %r" % cmd)

    module = FakeDownloadModule(tmp_path, run)
    with pytest.raises(AssertionError, match="download of app-1.apk failed") as raised:
        mod.download_gh_release(module, "o/r", "app-*.apk", "v1")
    assert "partial file was kept" in str(raised.value)
    assert "ADB" not in str(raised.value)
    assert not [c for c in module.calls if tool(c, "gh") and "download" in c]
    kept = list(tmp_path.rglob("app-1.apk"))
    assert kept and kept[0].read_bytes() == b"partial"


def test_download_gh_release_timeout_names_the_window(tmp_path, monkeypatch):
    monkeypatch.delenv("STAYTURGID_FETCH_SSH_HOST", raising=False)
    monkeypatch.delenv("STAYTURGID_REPO_ROOT", raising=False)
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path))

    def run(cmd):
        if tool(cmd, "gh") and "view" in cmd:
            return (0, ASSETS, "")
        if tool(cmd, "aria2c"):
            return (124, "", "download timed out after 180s")
        raise AssertionError("unexpected %r" % cmd)

    module = FakeDownloadModule(tmp_path, run)
    with pytest.raises(AssertionError, match="did not finish within 180s") as raised:
        mod.download_gh_release(module, "o/r", "app-*.apk", "v1")
    assert "The transfer was stopped" in str(raised.value)
    assert "ADB" not in str(raised.value)


def _helper_tree(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    helper = root / "control" / "bin" / "fetch_asset.py"
    helper.parent.mkdir(parents=True)
    helper.write_text("#!/usr/bin/env python3\n")
    monkeypatch.setitem(os.environ, "STAYTURGID_REPO_ROOT", str(root))
    monkeypatch.setitem(os.environ, "STAYTURGID_FETCH_SSH_HOST", "vps-primary")
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path / "cache"))
    return helper


def _writes_apk(cmd, payload):
    dest = cmd[cmd.index("--dest") + 1]
    with open(dest, "wb") as handle:
        handle.write(payload)
    return dest


def test_download_gh_release_uses_the_fetch_helper_when_configured(tmp_path, monkeypatch):
    _helper_tree(tmp_path, monkeypatch)

    def run(cmd):
        if tool(cmd, "gh") and "view" in cmd:
            return (0, ASSETS, "")
        if any(str(part).endswith("fetch_asset.py") for part in cmd):
            _writes_apk(cmd, b"PK")
            return (0, "", "")
        raise AssertionError("unexpected %r" % (cmd,))

    module = FakeDownloadModule(tmp_path, run)
    path = mod.download_gh_release(module, "o/r", "app-*.apk", "v1")
    assert path.endswith("app-1.apk")
    assert open(path, "rb").read() == b"PK"
    assert not [c for c in module.calls if tool(c, "aria2c")]
    assert not [c for c in module.calls if tool(c, "gh") and "download" in c]


def test_download_gh_release_helper_failure_is_not_retried(tmp_path, monkeypatch):
    _helper_tree(tmp_path, monkeypatch)

    def run(cmd):
        if tool(cmd, "gh") and "view" in cmd:
            return (0, ASSETS, "")
        if any(str(part).endswith("fetch_asset.py") for part in cmd):
            dest = _writes_apk(cmd, b"partial")
            return (1, "", "download of app-1.apk failed. The partial file was kept at %s" % dest)
        raise AssertionError("unexpected %r" % (cmd,))

    module = FakeDownloadModule(tmp_path, run)
    with pytest.raises(AssertionError, match="download of app-1.apk failed") as raised:
        mod.download_gh_release(module, "o/r", "app-*.apk", "v1")
    assert "partial file was kept" in str(raised.value)
    assert not [c for c in module.calls if tool(c, "aria2c")]
    assert not [c for c in module.calls if tool(c, "gh") and "download" in c]
    kept = list((tmp_path / "cache").rglob("app-1.apk"))
    assert kept and kept[0].read_bytes() == b"partial"


def test_download_gh_release_helper_timeout_names_the_window(tmp_path, monkeypatch):
    _helper_tree(tmp_path, monkeypatch)

    def run(cmd):
        if tool(cmd, "gh") and "view" in cmd:
            return (0, ASSETS, "")
        if any(str(part).endswith("fetch_asset.py") for part in cmd):
            return (124, "", "download timed out after 180s")
        raise AssertionError("unexpected %r" % (cmd,))

    module = FakeDownloadModule(tmp_path, run)
    with pytest.raises(AssertionError, match="did not finish within 180s") as raised:
        mod.download_gh_release(module, "o/r", "app-*.apk", "v1")
    assert "The transfer was stopped" in str(raised.value)
    assert not [c for c in module.calls if tool(c, "aria2c")]


# --- detached_install: an APK that carries the adb transport (Tailscale) ---

TS_DEVICE = "100.64.0.1:5555"
TS_LOG_PATH = "/data/local/tmp/stayturgid-com.tailscale.ipn.log"
TS_OK_LOG = "Performing Streamed Install\nSuccess\nstayturgid-pm-rc=0\n"


class DetachedDevice:
    """A fake device: offline for the first reads of the log, then the script's log."""

    def __init__(self, log, offline_reads=1, push_rc=0, version_after="2.0.0"):
        self.log = log
        self.offline_reads = offline_reads
        self.push_rc = push_rc
        self.version_after = version_after
        self.seen = []
        self.script_started = False
        self.done = False

    def __call__(self, cmd):
        joined = " ".join(cmd)
        self.seen.append(joined)
        if " push " in joined:
            return (self.push_rc, "", "" if self.push_rc == 0 else "adb: error: failed to copy")
        if "nohup" in joined:
            self.script_started = True
            return (0, "", "")
        if "cat " + TS_LOG_PATH in joined:
            if self.offline_reads > 0:
                self.offline_reads -= 1
                return (1, "", "error: device offline")
            self.done = True
            return (0, self.log, "")
        if "pm list packages" in joined:
            return (0, "package:com.tailscale.ipn\n", "")
        if "dumpsys package" in joined:
            return (0, "versionName=%s\n" % (self.version_after if self.done else "1.0.0"), "")
        if "settings get global verifier_verify_adb_installs" in joined:
            return (0, "1\n", "")
        if "settings get global package_verifier_enable" in joined:
            return (0, "null\n", "")
        return (0, "", "")


@pytest.fixture
def fake_clock(mocker):
    clock = {"t": 0}
    mocker.patch.object(mod, "_now", lambda: clock["t"])
    mocker.patch.object(mod, "_sleep", lambda seconds: clock.__setitem__("t", clock["t"] + seconds))
    return clock


def detached_args(tmp_path, **extra):
    apk = tmp_path / "ts.apk"
    apk.write_bytes(b"PK")
    return dict(
        device=TS_DEVICE,
        package="com.tailscale.ipn",
        apk_path=str(apk),
        version_name="2.0.0",
        detached_install=True,
        **extra,
    )


def test_detached_install_pushes_starts_script_and_survives_offline_read(mocker, tmp_path, fake_clock):
    device = DetachedDevice(TS_OK_LOG, offline_reads=1)
    out = run_module(mocker, detached_args(tmp_path), command_fn=device)
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert out["reason"] == "Success"

    seen = device.seen
    push = next(i for i, c in enumerate(seen) if " push " in c)
    assert seen[push].endswith("/data/local/tmp/stayturgid-com.tailscale.ipn.apk")
    start = next(i for i, c in enumerate(seen) if "nohup" in c)
    script = seen[start]
    assert push < start
    assert "pm install -r --user 0 /data/local/tmp/stayturgid-com.tailscale.ipn.apk" in script
    # The verifier goes off and back on inside the script, restored to its values from before.
    assert script.index("settings put global verifier_verify_adb_installs 0") < script.index("pm install")
    assert script.index("pm install") < script.index("settings put global verifier_verify_adb_installs 1")
    assert script.index("pm install") < script.index("settings delete global package_verifier_enable")
    assert "rm -f /data/local/tmp/stayturgid-com.tailscale.ipn.apk" in script
    # Nothing on the Mac side touches the verifier or runs a plain adb install.
    assert not [c for c in seen if "settings put" in c and "nohup" not in c]
    assert not [c for c in seen if " install " in c and "pm install" not in c]
    # Two log reads (offline, then ready), each preceded by a reconnect.
    reads = [i for i, c in enumerate(seen) if "cat " + TS_LOG_PATH in c]
    assert len(reads) == 2
    connects = [i for i, c in enumerate(seen) if " connect " in c and i > start]
    assert len(connects) >= 2
    assert any("rm -f " + TS_LOG_PATH in c for c in seen[reads[-1] :])
    assert fake_clock["t"] == mod.DETACHED_POLL_SECONDS


def test_detached_install_failure_log_fails(mocker, tmp_path, fake_clock):
    log = "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]\nstayturgid-pm-rc=1\n"
    device = DetachedDevice(log, offline_reads=0)
    out = run_module(mocker, detached_args(tmp_path), command_fn=device)
    assert out["failed"] is True
    assert "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in out["msg"]
    # No clean fallback in detached mode: nothing uninstalls the package.
    assert not [c for c in device.seen if "uninstall" in c]


def test_detached_install_downgrade_is_not_uninstalled(mocker, tmp_path, fake_clock):
    log = "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]\nstayturgid-pm-rc=1\n"
    out = run_module(mocker, detached_args(tmp_path), command_fn=DetachedDevice(log, offline_reads=0))
    assert out["failed"] is True
    assert "newer com.tailscale.ipn" in out["msg"]


def test_detached_install_timeout_fails_with_message(mocker, tmp_path, fake_clock):
    device = DetachedDevice(TS_OK_LOG, offline_reads=10**6)
    out = run_module(mocker, detached_args(tmp_path, detached_timeout=20), command_fn=device)
    assert out["failed"] is True
    assert "device did not come back within 20 s" in out["msg"]
    assert "check versionName" in out["msg"]


def test_detached_install_wrong_version_after_success_fails(mocker, tmp_path, fake_clock):
    device = DetachedDevice(TS_OK_LOG, offline_reads=0, version_after="1.5.0")
    out = run_module(mocker, detached_args(tmp_path), command_fn=device)
    assert out["failed"] is True
    assert "1.5.0" in out["msg"] and "2.0.0" in out["msg"]


def test_detached_install_push_failure_never_starts_script(mocker, tmp_path, fake_clock):
    device = DetachedDevice(TS_OK_LOG, push_rc=1)
    out = run_module(mocker, detached_args(tmp_path), command_fn=device)
    assert out["failed"] is True
    assert "adb push failed" in out["msg"]
    assert device.script_started is False


@pytest.mark.parametrize("option", ["clean", "work_profile"])
def test_detached_install_refuses_unsupported_combinations(mocker, tmp_path, option):
    out = run_module(mocker, detached_args(tmp_path, **{option: True}))
    assert out["failed"] is True
    assert option in out["msg"]


def test_detached_script_runs_under_sh(tmp_path):
    """Run the rendered script against stub pm/settings: quoting and order hold."""
    import subprocess
    import time

    bindir = tmp_path / "bin"
    bindir.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    (bindir / "pm").write_text('#!/bin/sh\necho "pm $*" >> %s/calls\necho Success\n' % state)
    (bindir / "settings").write_text('#!/bin/sh\necho "settings $*" >> %s/calls\n' % state)
    for stub in bindir.iterdir():
        stub.chmod(0o755)
    remote = tmp_path / "remote"
    remote.mkdir()
    script = mod.detached_script(
        "com.tailscale.ipn",
        "0",
        "com.android.vending",
        [],
        {"verifier_verify_adb_installs": "1", "package_verifier_enable": "null"},
    ).replace("/data/local/tmp", str(remote))
    (remote / "stayturgid-com.tailscale.ipn.apk").write_bytes(b"PK")
    env = dict(os.environ, PATH="%s:%s" % (bindir, os.environ["PATH"]))
    subprocess.run(["/bin/sh", "-c", script], env=env, check=True, timeout=10)
    log = remote / "stayturgid-com.tailscale.ipn.log"
    deadline = time.monotonic() + 10
    while not log.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    text = log.read_text()
    assert mod.DETACHED_DONE_RE.search(text) and mod.DETACHED_DONE_RE.search(text).group(1) == "0"
    assert "Success" in text
    assert not (remote / "stayturgid-com.tailscale.ipn.apk").exists()
    calls = (state / "calls").read_text().splitlines()
    assert calls[0] == "settings put global verifier_verify_adb_installs 0"
    assert calls[2].startswith("pm install -r --user 0 -i com.android.vending ")
    assert calls[3:] == [
        "settings put global verifier_verify_adb_installs 1",
        "settings delete global package_verifier_enable",
    ]


def _releases(digest, draft_first=False):
    newest = {
        "tag_name": "nightly",
        "draft": False,
        "assets": [
            {"name": "termux-x11-universal-debug.apk", "digest": digest},
            {"name": "termux-x11-universal-sharedUid-debug.apk", "digest": "sha256:" + "1" * 64},
        ],
    }
    releases = [newest, {"tag_name": "1.02.07", "draft": False, "assets": []}]
    if draft_first:
        releases.insert(0, {"tag_name": "draft-x", "draft": True, "assets": []})
    return json.dumps(releases)


def _run_latest(mocker, tmp_path, monkeypatch, digest, device_sha, apk_bytes=b"PK", draft_first=False):
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path / "cache"))
    downloads = []

    def fake_download(module, repo, pattern, tag):
        downloads.append((repo, pattern, tag))
        path = tmp_path / "dl.apk"
        path.write_bytes(apk_bytes)
        return str(path)

    monkeypatch.setattr(mod, "download_gh_release", fake_download)
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "api repos/termux/termux-x11/releases" in joined:
            return (0, _releases(digest, draft_first), "")
        if "pm list packages" in joined:
            return (0, "package:com.termux.x11\n", "")
        if "pm path" in joined:
            return (0, "package:/data/app/~~x/com.termux.x11-y/base.apk\n", "")
        if "sha256sum" in joined:
            return (0, "%s  /data/app/~~x/com.termux.x11-y/base.apk\n" % device_sha, "")
        if " install" in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.termux.x11",
            gh_repo="termux/termux-x11",
            gh_latest=True,
            gh_pattern="termux-x11-universal-debug.apk",
            connect=False,
        ),
        command_fn=command_fn,
    )
    return out, downloads, seen


def test_gh_latest_skips_when_installed_apk_matches_published_digest(mocker, tmp_path, monkeypatch):
    digest = sha256(b"PK").hexdigest()
    out, downloads, seen = _run_latest(mocker, tmp_path, monkeypatch, "sha256:" + digest, digest)
    assert out.get("failed") is not True, out
    assert out["changed"] is False
    assert out["reason"] == "newest release nightly already installed"
    assert downloads == []


def test_gh_latest_installs_newest_release_verified_by_digest(mocker, tmp_path, monkeypatch):
    digest = sha256(b"PK").hexdigest()
    out, downloads, seen = _run_latest(mocker, tmp_path, monkeypatch, "sha256:" + digest, "0" * 64, draft_first=True)
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert downloads == [("termux/termux-x11", "termux-x11-universal-debug.apk", "nightly")]
    assert any(" install " in c for c in seen)


def test_gh_latest_rejects_asset_that_does_not_match_digest(mocker, tmp_path, monkeypatch):
    out, _downloads, seen = _run_latest(mocker, tmp_path, monkeypatch, "sha256:" + "a" * 64, "0" * 64)
    assert out["failed"] is True
    assert "checksum mismatch" in out["msg"]
    assert not any(" install " in c for c in seen)


def test_gh_latest_installs_unverified_when_no_digest_is_published(mocker, tmp_path, monkeypatch):
    out, downloads, _seen = _run_latest(mocker, tmp_path, monkeypatch, None, "0" * 64)
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert any("installing unverified" in w for w in out["_warnings"])


def test_gh_latest_without_digest_skips_when_download_matches_device(mocker, tmp_path, monkeypatch):
    out, downloads, seen = _run_latest(mocker, tmp_path, monkeypatch, None, sha256(b"PK").hexdigest())
    assert out["changed"] is False
    assert len(downloads) == 1
    assert not any(" install " in c for c in seen)


def _run_latest_offline(mocker, tmp_path, monkeypatch, remembered, present=True, device_sha="0" * 64):
    cache = tmp_path / "cache"
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(cache))
    apk = b"PK-cached"
    digest = sha256(apk).hexdigest()
    if remembered:
        cache.mkdir()
        (cache / (digest + ".apk")).write_bytes(apk)
        mod._remember_gh_release("termux/termux-x11", "termux-x11-universal-release.apk", "nightly", digest)
    downloads = []
    monkeypatch.setattr(mod, "download_gh_release", lambda *a: downloads.append(a))
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "api repos/termux/termux-x11/releases" in joined:
            return (1, "", "error connecting to api.github.com")
        if "pm list packages" in joined:
            return (0, "package:com.termux.x11\n" if present else "", "")
        if "pm path" in joined:
            return (0, "package:/data/app/~~x/com.termux.x11-y/base.apk\n", "")
        if "sha256sum" in joined:
            return (0, "%s  /data/app/~~x/com.termux.x11-y/base.apk\n" % device_sha, "")
        if " install" in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    out = run_module(
        mocker,
        dict(
            device="dev",
            package="com.termux.x11",
            gh_repo="termux/termux-x11",
            gh_latest=True,
            gh_pattern="termux-x11-universal-release.apk",
            connect=False,
        ),
        command_fn=command_fn,
    )
    return out, downloads, seen, digest


def test_gh_latest_outage_installs_the_cached_release_when_absent(mocker, tmp_path, monkeypatch):
    out, downloads, seen, _digest = _run_latest_offline(mocker, tmp_path, monkeypatch, remembered=True, present=False)
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert downloads == []
    assert any("using cached nightly" in w for w in out["_warnings"])
    assert any(" install " in c for c in seen)


def test_gh_latest_outage_with_cached_release_already_installed_is_a_no_op(mocker, tmp_path, monkeypatch):
    digest = sha256(b"PK-cached").hexdigest()
    out, downloads, seen, _d = _run_latest_offline(mocker, tmp_path, monkeypatch, remembered=True, device_sha=digest)
    assert out["changed"] is False
    assert downloads == []
    assert not any(" install " in c for c in seen)


def test_gh_latest_outage_leaves_an_installed_app_alone_when_nothing_is_cached(mocker, tmp_path, monkeypatch):
    out, downloads, seen, _d = _run_latest_offline(mocker, tmp_path, monkeypatch, remembered=False, present=True)
    assert out.get("failed") is not True, out
    assert out["changed"] is False
    assert any("leaving the installed build" in w for w in out["_warnings"])
    assert not any(" install " in c for c in seen)


def test_gh_latest_outage_fails_for_a_first_install_with_nothing_cached(mocker, tmp_path, monkeypatch):
    out, _downloads, _seen, _d = _run_latest_offline(mocker, tmp_path, monkeypatch, remembered=False, present=False)
    assert out["failed"] is True
    assert "could not list releases" in out["msg"]


def test_gh_latest_success_remembers_the_release_for_a_later_outage(mocker, tmp_path, monkeypatch):
    digest = sha256(b"PK").hexdigest()
    _run_latest(mocker, tmp_path, monkeypatch, "sha256:" + digest, digest)
    memory = list((tmp_path / "cache" / "gh-latest").glob("*.json"))
    assert len(memory) == 1
    assert json.loads(memory[0].read_text()) == {"tag": "nightly", "sha256": digest}


def _run_pinned(mocker, tmp_path, monkeypatch, remembered, apk_cached=True, tamper=False, pin=True, present=False):
    cache = tmp_path / "cache"
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(cache))
    apk = b"PK-fleet"
    digest = sha256(apk).hexdigest()
    cache.mkdir()
    if apk_cached:
        (cache / (digest + ".apk")).write_bytes(b"tampered" if tamper else apk)
    if remembered:
        mod._remember_gh_release("termux/termux-x11", "termux-x11-universal-release.apk", "fleet-tag", digest)
    downloads = []
    monkeypatch.setattr(mod, "download_gh_release", lambda *a: downloads.append(a))
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "api repos/termux/termux-x11/releases" in joined:
            return (1, "", "must not be called")
        if "pm list packages" in joined:
            return (0, "package:com.termux.x11\n" if present else "", "")
        if " install" in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    args = dict(
        device="dev",
        package="com.termux.x11",
        gh_repo="termux/termux-x11",
        gh_latest=True,
        gh_pattern="termux-x11-universal-release.apk",
        connect=False,
    )
    if pin:
        args["gh_latest_pin_to_cache"] = True
    return run_module(mocker, args, command_fn=command_fn), downloads, seen


def test_gh_latest_pin_to_cache_installs_the_remembered_release_without_asking_github(mocker, tmp_path, monkeypatch):
    out, downloads, seen = _run_pinned(mocker, tmp_path, monkeypatch, remembered=True)
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert downloads == []
    assert not any("api repos/" in c for c in seen)
    assert any(" install " in c for c in seen)
    assert any("pinned to the cached fleet release fleet-tag" in w for w in out["_warnings"])


def test_gh_latest_pin_to_cache_without_memory_fails_instead_of_resolving_latest(mocker, tmp_path, monkeypatch):
    out, downloads, seen = _run_pinned(mocker, tmp_path, monkeypatch, remembered=False, apk_cached=False)
    assert out["failed"] is True
    assert "no release remembered for termux/termux-x11" in out["msg"]
    assert downloads == []
    assert not any("api repos/" in c for c in seen)
    assert not any(" install " in c for c in seen)


def test_gh_latest_pin_to_cache_with_missing_cached_apk_fails_naming_the_path(mocker, tmp_path, monkeypatch):
    out, downloads, seen = _run_pinned(mocker, tmp_path, monkeypatch, remembered=True, apk_cached=False, present=True)
    digest = sha256(b"PK-fleet").hexdigest()
    assert out["failed"] is True
    assert "missing or does not match" in out["msg"]
    assert str(tmp_path / "cache" / (digest + ".apk")) in out["msg"]
    assert "termux/termux-x11" in out["msg"]
    assert downloads == []
    assert not any("api repos/" in c for c in seen)
    assert not any(" install " in c for c in seen)


def test_gh_latest_pin_to_cache_with_mismatched_cached_apk_fails(mocker, tmp_path, monkeypatch):
    out, downloads, seen = _run_pinned(mocker, tmp_path, monkeypatch, remembered=True, tamper=True)
    assert out["failed"] is True
    assert "missing or does not match" in out["msg"]
    assert downloads == []
    assert not any(" install " in c for c in seen)


def test_gh_latest_pin_to_cache_false_still_asks_github(mocker, tmp_path, monkeypatch):
    # Default behaviour: a remembered release is only an outage fallback, so GitHub is listed first.
    out, _downloads, seen = _run_pinned(mocker, tmp_path, monkeypatch, remembered=True, pin=False)
    assert any("api repos/termux/termux-x11/releases" in c for c in seen)
    assert any("using cached fleet-tag" in w for w in out["_warnings"])


# gh_tag_prefix / gh_skip_prereleases ---------------------------------------------------------


def _rel(tag, asset, digest, prerelease=False, draft=False):
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "assets": [{"name": asset, "digest": digest}] if asset else [],
    }


def test_select_gh_release_without_filters_takes_the_first_published_release():
    releases = [
        _rel("d", None, None, draft=True),
        _rel("agent-ci-1", None, None, prerelease=True),
        _rel("agent-r5", None, None),
    ]
    assert mod.select_gh_release(releases)["tag_name"] == "agent-ci-1"


def test_select_gh_release_prefix_skips_other_tag_families():
    releases = [
        _rel("agent-ci-0.9-ab", None, None, prerelease=True),
        _rel("agent-v0.9.19", None, None),
        _rel("agent-r40", None, None),
        _rel("agent-r39", None, None),
    ]
    assert mod.select_gh_release(releases, tag_prefix="agent-r")["tag_name"] == "agent-r40"
    assert mod.select_gh_release(releases, tag_prefix="nope-") is None


def test_select_gh_release_prefix_must_match_the_whole_tag_as_prefix_plus_version():
    # A stray tag that merely starts with the prefix must not become what the fleet installs.
    stray = [
        "agent-rz",
        "agent-r",
        "agent-r1x",
        "agent-r-1",
        "agent-r1.2-evil",
        "agent-rc1",
        "xagent-r9",
        "agent-r999.1",
    ]
    releases = [_rel(tag, None, None) for tag in stray] + [_rel("agent-r40", None, None)]
    assert mod.select_gh_release(releases, tag_prefix="agent-r")["tag_name"] == "agent-r40"
    assert mod.select_gh_release(releases[:-1], tag_prefix="agent-r") is None
    assert mod.select_gh_release([_rel("v12", None, None)], tag_prefix="v")["tag_name"] == "v12"


def test_select_gh_release_can_skip_prereleases():
    releases = [_rel("v0.119.0-beta.3", None, None, prerelease=True), _rel("v0.118.3", None, None)]
    assert mod.select_gh_release(releases)["tag_name"] == "v0.119.0-beta.3"
    assert mod.select_gh_release(releases, skip_prereleases=True)["tag_name"] == "v0.118.3"


def test_gh_memory_key_is_unchanged_without_filters_and_distinct_with_them():
    plain = mod._gh_memory_path("o/r", "a.apk")
    assert plain == mod._gh_memory_path("o/r", "a.apk", None, False)
    assert mod._gh_memory_path("o/r", "a.apk", "agent-r") != plain
    assert mod._gh_memory_path("o/r", "a.apk", "agent-r") != mod._gh_memory_path("o/r", "a.apk", "agent-v")
    assert mod._gh_memory_path("o/r", "a.apk", None, True) != plain


def _run_prefixed(mocker, tmp_path, monkeypatch, releases, device_sha="0" * 64, **extra):
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path / "cache"))
    downloads = []

    def fake_download(module, repo, pattern, tag):
        downloads.append((repo, pattern, tag))
        path = tmp_path / "dl.apk"
        path.write_bytes(b"PK")
        return str(path)

    monkeypatch.setattr(mod, "download_gh_release", fake_download)
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "api repos/djbclark/stayturgid/releases" in joined:
            return (0, json.dumps(releases), "")
        if "pm list packages" in joined:
            return (0, "package:org.stayturgid.agent\n", "")
        if "pm path" in joined:
            return (0, "package:/data/app/~~x/org.stayturgid.agent-y/base.apk\n", "")
        if "sha256sum" in joined:
            return (0, "%s  /data/app/~~x/org.stayturgid.agent-y/base.apk\n" % device_sha, "")
        if " install" in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    args = dict(
        device="dev",
        package="org.stayturgid.agent",
        gh_repo="djbclark/stayturgid",
        gh_latest=True,
        gh_pattern="app-release.apk",
        connect=False,
        **extra,
    )
    return run_module(mocker, args, command_fn=command_fn), downloads, seen


def test_gh_latest_tag_prefix_installs_the_newest_matching_release_not_the_newest_release(
    mocker, tmp_path, monkeypatch
):
    digest = "sha256:" + sha256(b"PK").hexdigest()
    releases = [
        _rel("agent-ci-0.9.19-cdd76c47", "stayturgid-agent-0.9.19-release-unsigned.apk", digest, prerelease=True),
        _rel("agent-r102", "app-release.apk", digest),
        _rel("agent-v0.9.19", "app-release.apk", digest),
    ]
    out, downloads, seen = _run_prefixed(mocker, tmp_path, monkeypatch, releases, gh_tag_prefix="agent-r")
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert downloads == [("djbclark/stayturgid", "app-release.apk", "agent-r102")]
    assert any("per_page=100" in c for c in seen)


def test_gh_latest_without_tag_prefix_trips_on_the_unsigned_prerelease(mocker, tmp_path, monkeypatch):
    digest = "sha256:" + sha256(b"PK").hexdigest()
    releases = [
        _rel("agent-ci-0.9.19-cdd76c47", "stayturgid-agent-0.9.19-release-unsigned.apk", digest, prerelease=True)
    ]
    out, _downloads, _seen = _run_prefixed(mocker, tmp_path, monkeypatch, releases)
    assert out["failed"] is True
    assert "expected 1" in out["msg"]


def test_gh_latest_tag_prefix_with_no_such_release_fails_naming_the_prefix(mocker, tmp_path, monkeypatch):
    out, downloads, _seen = _run_prefixed(
        mocker, tmp_path, monkeypatch, [_rel("agent-v0.9.19", "app-release.apk", None)], gh_tag_prefix="agent-r"
    )
    assert out["failed"] is True
    assert "tag prefix 'agent-r'" in out["msg"]
    assert downloads == []


def test_gh_latest_skip_prereleases_ignores_a_newer_beta(mocker, tmp_path, monkeypatch):
    digest = "sha256:" + sha256(b"PK").hexdigest()
    releases = [_rel("v2-beta", "app-release.apk", digest, prerelease=True), _rel("v1", "app-release.apk", digest)]
    out, downloads, _seen = _run_prefixed(mocker, tmp_path, monkeypatch, releases, gh_skip_prereleases=True)
    assert out.get("failed") is not True, out
    assert downloads == [("djbclark/stayturgid", "app-release.apk", "v1")]


def test_gh_latest_prefix_release_is_remembered_under_the_prefix_key(mocker, tmp_path, monkeypatch):
    digest = sha256(b"PK").hexdigest()
    _run_prefixed(
        mocker,
        tmp_path,
        monkeypatch,
        [_rel("agent-r7", "app-release.apk", "sha256:" + digest)],
        gh_tag_prefix="agent-r",
    )
    assert mod._read_gh_memory("djbclark/stayturgid", "app-release.apk", "agent-r") == ("agent-r7", digest)
    assert mod._read_gh_memory("djbclark/stayturgid", "app-release.apk") is None


def test_gh_latest_prefix_outage_recalls_only_the_same_prefix(mocker, tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(cache))
    cache.mkdir()
    digest = sha256(b"PK").hexdigest()
    (cache / (digest + ".apk")).write_bytes(b"PK")
    mod._remember_gh_release("o/r", "a.apk", "agent-r9", digest, "agent-r")
    assert mod._recall_gh_release("o/r", "a.apk", "agent-r") == ("agent-r9", digest)
    assert mod._recall_gh_release("o/r", "a.apk", "agent-v") is None
    assert mod._recall_gh_release("o/r", "a.apk") is None


def test_gh_latest_prefix_pin_to_cache_uses_the_prefix_memory(mocker, tmp_path, monkeypatch):
    out, downloads, seen = _run_prefixed(
        mocker, tmp_path, monkeypatch, [], gh_tag_prefix="agent-r", gh_latest_pin_to_cache=True
    )
    assert out["failed"] is True
    assert "no release remembered" in out["msg"]
    assert not any("api repos/" in c for c in seen)


def test_gh_tag_prefix_without_gh_latest_is_refused(mocker):
    out = run_module(
        mocker, dict(device="dev", package="p", gh_repo="o/r", gh_tag="v1", gh_tag_prefix="v", connect=False)
    )
    assert out["failed"] is True


# signer_sha256 ------------------------------------------------------------------------------

SIGNER = "35bbc3d1a93c2a726df14bcc066bdc791f7f55f21b57d9455da27439c5ff9b6a"


def _run_signed(
    mocker,
    tmp_path,
    monkeypatch,
    certs,
    package="org.stayturgid.agent",
    tools=True,
    present=False,
    code="101",
    *,
    installed_cert=SIGNER,
    installed_code="100",
    same_digest=False,
    pull_ok=True,
    incompatible=False,
    check=False,
    payload=b"PK",
    target_package="org.stayturgid.agent",
    **options,
):
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path / "cache"))
    sdk = tmp_path / "sdk"
    sdk.mkdir(exist_ok=True)
    if tools:
        for name in ("apksigner", "aapt2"):
            (sdk / name).write_text("#!/bin/sh\n")
    digest = sha256(payload).hexdigest()
    apk = tmp_path / "dl.apk"
    apk.write_bytes(payload)
    monkeypatch.setattr(mod, "download_gh_release", lambda *a: str(apk))
    seen = []

    def command_fn(cmd):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        seen.append(joined)
        if "api repos/djbclark/stayturgid/releases" in joined:
            return (0, json.dumps([_rel("agent-r101", "app-release.apk", "sha256:" + digest)]), "")
        if "pm path " in joined:
            return (0, "package:/data/app/test/base.apk\n", "")
        if "sha256sum " in joined:
            return (0, "%s  base.apk\n" % (digest if same_digest else "0" * 64), "")
        if " pull " in joined:
            if not pull_ok:
                return (1, "", "read error")
            Path(cmd[-1]).write_bytes(payload)
            return (0, "", "")
        if "apksigner verify" in joined:
            report_certs = [installed_cert] if cmd[-1].endswith("/installed.apk") else certs
            return (
                0,
                "".join("Signer #%d certificate SHA-256 digest: %s\n" % (i, c) for i, c in enumerate(report_certs)),
                "",
            )
        if "dump badging" in joined:
            report_code = installed_code if cmd[-1].endswith("/installed.apk") else code
            return (0, "package: name='%s' versionCode='%s'\n" % (package, report_code), "")
        if "pm list packages" in joined:
            return (0, f"package:{target_package}\n" if present else "", "")
        if " install " in joined and incompatible:
            return (1, "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]", "")
        if " install " in joined or " uninstall " in joined:
            return (0, "Success\n", "")
        return (0, "", "")

    args = dict(
        device="dev",
        package=target_package,
        gh_repo="djbclark/stayturgid",
        gh_latest=True,
        gh_tag_prefix="agent-r",
        gh_pattern="app-release.apk",
        signer_sha256=SIGNER,
        apksigner_bin=str(sdk / "apksigner"),
        connect=False,
    )
    args.update(options)
    if check:
        args["_ansible_check_mode"] = True
    return run_module(mocker, args, command_fn=command_fn), seen


def test_signer_sha256_installs_an_apk_signed_by_the_pinned_certificate(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER])
    assert out.get("failed") is not True, out
    assert out["changed"] is True
    assert any(" install " in c for c in seen)


def test_signer_sha256_refuses_a_foreign_signer_before_any_install_or_uninstall(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, ["a" * 64], present=True)
    assert out["failed"] is True
    assert "not signed by the pinned certificate" in out["msg"]
    assert not any(" install " in c or " uninstall " in c for c in seen)


def test_signer_sha256_refuses_an_extra_signer(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER, "b" * 64])
    assert out["failed"] is True
    assert not any(" install " in c for c in seen)


def test_signer_sha256_refuses_another_package(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER], package="com.evil.app")
    assert out["failed"] is True
    assert "com.evil.app" in out["msg"]
    assert not any(" install " in c for c in seen)


def test_signer_sha256_fails_closed_without_the_sdk_tools(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER], tools=False)
    assert out["failed"] is True
    assert "needs" in out["msg"]
    assert not any(" install " in c for c in seen)


def test_signer_sha256_binds_the_apk_versioncode_to_the_release_tag(mocker, tmp_path, monkeypatch):
    # A genuine, fleet-signed older build attached to a newer tag must not install.
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER], code="77")
    assert out["failed"] is True
    assert "versionCode 77" in out["msg"] and "says 101" in out["msg"]
    assert not any(" install " in c for c in seen)


@pytest.mark.parametrize(
    "options,reason",
    [
        ({"installed_cert": "a" * 64}, "not signed by the pinned certificate"),
        ({"installed_code": "102"}, "installed versionCode 102"),
        ({"installed_code": ""}, "installed versionCode None"),
        ({"pull_ok": False}, "cannot read installed APK"),
    ],
)
def test_pinned_clean_refuses_to_remove_unverified_or_newer_app(mocker, tmp_path, monkeypatch, options, reason):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER], present=True, clean=True, **options)
    assert out["failed"] and reason in out["msg"]
    assert not any(" uninstall " in c or " install " in c for c in seen)


def test_pinned_incompatibility_fallback_checks_installed_signer(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(
        mocker,
        tmp_path,
        monkeypatch,
        [SIGNER],
        present=True,
        clean_on_incompatible=True,
        incompatible=True,
        installed_cert="a" * 64,
    )
    assert out["failed"] and "not signed by the pinned certificate" in out["msg"]
    assert any(" install " in c for c in seen)
    assert not any(" uninstall " in c for c in seen)


def test_pinned_clean_verifies_both_apks_before_removal(mocker, tmp_path, monkeypatch):
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER], present=True, clean=True)
    assert not out["failed"] and out["changed"], out
    remove = next(i for i, c in enumerate(seen) if " uninstall " in c)
    assert sum("apksigner verify" in c for c in seen[:remove]) == 2
    assert sum("dump badging" in c for c in seen[:remove]) == 2
    assert any(" install " in c for c in seen[remove + 1 :])


@pytest.mark.parametrize(
    "certs,options,reason",
    [
        (["a" * 64], {"installed_cert": "a" * 64, "clean": True, "same_digest": True}, "not signed"),
        ([SIGNER], {"installed_code": "102", "clean": True}, "refusing to uninstall"),
        ([SIGNER], {"incompatible": True, "clean_on_incompatible": False}, "adb install failed"),
    ],
)
def test_rejected_signed_release_cannot_replace_fleet_cache_record(
    mocker, tmp_path, monkeypatch, certs, options, reason
):
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(tmp_path / "cache"))
    args = ("djbclark/stayturgid", "app-release.apk")
    previous = sha256(b"old build").hexdigest()
    mod._remember_gh_release(*args, "agent-r100", previous, "agent-r")
    (tmp_path / "cache" / (previous + ".apk")).write_bytes(b"old build")
    out, seen = _run_signed(mocker, tmp_path, monkeypatch, certs, present=True, **options)
    assert out["failed"] and reason in out["msg"]
    assert not any(" uninstall " in c for c in seen)
    assert mod._recall_gh_release(*args, "agent-r") == ("agent-r100", previous)


@pytest.mark.parametrize("source", ["download", "cached", "installed"])
def test_compat_apk_with_the_manager_signer_package_and_code_is_refused(mocker, tmp_path, monkeypatch, source):
    # The embedded r3480 compatibility APK shares all three identities and lacks the outer assets/compat.apk.
    with zipfile.ZipFile(tmp_path / "embedded.apk", "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
    payload = (tmp_path / "embedded.apk").read_bytes()
    cache = tmp_path / "cache"
    cached = cache / (sha256(payload).hexdigest() + ".apk")
    if source == "cached":
        cache.mkdir()
        cached.write_bytes(payload)
    manager = "moe.shizuku.privileged.api"
    signer = "18a40a45fb5919eec915049231ea5bbc6bf1ec5d7d7cd1b70409a000091ce431"
    out, seen = _run_signed(
        mocker,
        tmp_path,
        monkeypatch,
        [signer],
        package=manager,
        target_package=manager,
        code="3480",
        installed_cert=signer,
        installed_code="3480",
        signer_sha256=signer,
        gh_tag_prefix=None,
        present=True,
        clean=True,
        same_digest=source == "installed",
        payload=payload,
        required_apk_entry="assets/compat.apk",
    )
    assert out["failed"] and "lacks required file 'assets/compat.apk'" in out["msg"]
    assert not any(" install " in c or " uninstall " in c for c in seen)
    assert cached.exists() == (source == "cached")
    assert mod._read_gh_memory("djbclark/stayturgid", "app-release.apk") is None


def test_manager_with_its_embedded_compat_apk_is_accepted(mocker, tmp_path, monkeypatch):
    with zipfile.ZipFile(tmp_path / "outer.apk", "w") as archive:
        archive.writestr("assets/compat.apk", b"embedded compatibility app")
    payload = (tmp_path / "outer.apk").read_bytes()
    out, _ = _run_signed(
        mocker, tmp_path, monkeypatch, [SIGNER], payload=payload, required_apk_entry="assets/compat.apk"
    )
    assert not out["failed"] and out["changed"], out
    assert mod._recall_gh_release("djbclark/stayturgid", "app-release.apk", "agent-r") == (
        "agent-r101",
        sha256(payload).hexdigest(),
    )


def test_cached_signed_build_rechecks_signer_even_when_digest_matches(mocker, tmp_path, monkeypatch):
    out, _ = _run_signed(mocker, tmp_path, monkeypatch, [SIGNER])
    assert not out["failed"]
    out, seen = _run_signed(
        mocker,
        tmp_path,
        monkeypatch,
        ["a" * 64],
        present=True,
        same_digest=True,
        gh_latest_pin_to_cache=True,
    )
    assert out["failed"] and "not signed by the pinned certificate" in out["msg"]
    assert not any("api repos/" in c or " install " in c or " uninstall " in c for c in seen)


@pytest.mark.parametrize("check", [True, False])
def test_signed_installed_digest_is_verified_and_left_in_place(mocker, tmp_path, monkeypatch, check):
    out, seen = _run_signed(
        mocker,
        tmp_path,
        monkeypatch,
        [SIGNER],
        present=True,
        same_digest=True,
        clean=True,
        check=check,
        installed_code="101",
    )
    assert not out["failed"] and not out["changed"], out
    assert any("apksigner verify" in c for c in seen)
    assert not any(" install " in c or " uninstall " in c for c in seen)
    record = mod._recall_gh_release("djbclark/stayturgid", "app-release.apk", "agent-r")
    assert record == (None if check else ("agent-r101", sha256(b"PK").hexdigest()))


def test_select_gh_release_takes_the_highest_tag_number_not_the_first_listed():
    # A release re-created on an old tag is listed first (newest created) but is not the newest build.
    releases = [_rel("agent-r105", None, None), _rel("agent-r120", None, None), _rel("agent-r99", None, None)]
    assert mod.select_gh_release(releases, tag_prefix="agent-r")["tag_name"] == "agent-r120"
    assert mod.select_gh_release([_rel("agent-r\u0661\u0660\u0661", None, None)], tag_prefix="agent-r") is None


# --- Hardening: sanitizer, I/O/cache/JSON/locks, validation, run_command ---


def _join(*parts: str) -> str:
    return "".join(parts)


class _StubModule:
    def __init__(
        self,
        tmpdir: Path,
        params: dict[str, Any] | None = None,
        run_fn: Any = None,
    ) -> None:
        self.tmpdir = str(tmpdir)
        self.params: dict[str, Any] = dict(params or {})
        self.warnings: list[str] = []
        self.failed_msgs: list[str] = []
        self._run_fn = run_fn

    def get_bin_path(self, name: str, required: bool = False) -> str:
        return "/usr/bin/" + name

    def run_command(self, cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if self._run_fn is not None:
            return self._run_fn(cmd, **kwargs)
        return (0, "", "")

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def fail_json(self, **kw: Any) -> None:
        self.failed_msgs.append(str(kw.get("msg", "")))
        raise RuntimeError(kw.get("msg", ""))


def test_sanitizer_redacts_secrets_and_is_idempotent() -> None:
    can = _join("CANARY", "_ZXQ987")
    can_low = _join("mycanary", "secret")
    cases: list[tuple[str, str, list[str]]] = [
        ("ansi_split", _join("Be", "\x1b[31m", "ar", "\x1b(B", "er ", can), [can]),
        ("c1_csi", _join("sk", "\x9b31m", "-", "0123456789abcdef0123"), ["0123456789abcdef0123"]),
        ("c1_osc", _join("\x9d0;title\x9c", "ok ", "Tok", "en ", can), [can]),
        ("c1_dcs", _join("\x90q#0\x9c", "ok ", "Bear", "er ", can), [can]),
        ("bidi_split", _join("x-", "api", "\u202e", "-key ", can), [can]),
        ("osc_secret", _join("\x1b]0;", "Bear", "er ", can, "\x07ok"), [can]),
        (
            "pem_rsa",
            _join(
                "-" * 5,
                "BEG",
                "IN RSA ",
                "PRIV",
                "ATE KEY",
                "-" * 5,
                "\n",
                can,
                "\n",
                "-" * 5,
                "E",
                "ND RSA ",
                "PRIV",
                "ATE KEY",
                "-" * 5,
            ),
            [can],
        ),
        (
            "pem_trunc",
            _join("-" * 5, "BEG", "IN OPENSSH ", "PRIV", "ATE KEY", "-" * 5, "\n", can),
            [can],
        ),
        (
            "ppk_v3",
            _join(
                "PuT",
                "TY-User-",
                "Key-File-3: ssh-ed25519\nPriv",
                "ate-Lines: 2\n",
                can,
                "\nPriv",
                "ate-MAC: deadbeef01\nafter",
            ),
            [can, "deadbeef01"],
        ),
        (
            "ppk_trunc",
            _join("PuT", "TY-User-", "Key-File-2: ssh-rsa\nPriv", "ate-Lines: 4\n", can),
            [can],
        ),
        ("uri_raw", _join("https://user:", can, "@host.example/p"), [can]),
        ("uri_1x", _join("https%3A%2F%2Fuser%3A", can, "%40host.example%2Fp"), [can]),
        ("uri_2x", _join("https%253A%252F%252Fuser%253A", can, "%2540host.example%252Fp"), [can]),
        (
            "uri_2x_q",
            _join("https%253A%252F%252Fuser%253A", can, "%2540host.example%252Fp%253Ftok", "en%253D", can_low),
            [can, can_low],
        ),
        ("uri_slash_pw", _join("https://user:/", can, "@host.example/p"), [can]),
        ("uri_slash_only", _join("https://", "///", "@host.example/p"), ["///"]),
        ("uri_bare_at_slash", _join("https://", can, "@/path"), [can]),
        ("uri_spaced_red", _join("https:// [RED", "ACTED] ", can_low, "@host.example/p"), [can_low]),
        (
            "uri_nested_redir",
            _join("https://user:", can, "@host/p?red", "irect=https://u2:", can_low, "@evil/x&ok=1"),
            [can, can_low],
        ),
        ("bare_userinfo", _join("err ", "admin:", can, "@db.internal"), [can]),
        ("bare_1x", _join("err ", "admin%3A", can, "%40db.internal"), [can]),
        ("bare_2x", _join("err ", "admin%253A", can, "%2540db.internal"), [can]),
        ("bare_at_slash", _join("err ", can, "@/foo/bar"), [can]),
        ("bare_spaced_red", _join("err [RED", "ACTED] ", can, "@host.example/p"), [can]),
        ("q_tok", _join("https://example.com/a?tok", "en=", can, "&page=2"), [can]),
        ("q_url", _join("https://example.com/a?u", "rl=https://evil.example/", can, "&page=2"), [can]),
        ("q_redir", _join("https://example.com/a?red", "irect=https://evil.example/", can, "&ok=1"), [can]),
        ("q_href", _join("https://example.com/a?hr", "ef=https://evil.example/", can, "&ok=1"), [can]),
        ("q_json", _join('{"access_', 'token": "', can, '", "ok": 1}'), [can]),
        ("chain_eq_sp", _join("tok", "en= [RED", "ACTED] ", can_low), [can_low]),
        ("chain_slash", _join("tok", "en=//[RED", "ACTED] ", can_low), [can_low]),
        ("chain_slash_sp", _join("tok", "en=// [RED", "ACTED] ", can_low), [can_low]),
        ("chain_slash_dbl", _join("tok", "en=// [RED", "ACTED] [RED", "ACTED] ", can_low), [can_low]),
        ("chain_standalone", _join("oops // [RED", "ACTED] ", can_low), [can_low]),
        ("chain_url_smug", _join("u", "rl=https:// [RED", "ACTED] ", can_low), [can_low]),
        (
            "chain_combo",
            _join("Bear", "er [[RED", "ACTED]] ", can, " tok", "en=// [RED", "ACTED] [RED", "ACTED] ", can_low),
            [can, can_low],
        ),
        (
            "digest_rfc",
            _join("Dig", 'est username="alice", realm="r", nonce="n1", response="', can, '"'),
            [can, "alice", "n1"],
        ),
        ("digest_dbl", _join("Dig", "est [[RED", "ACTED]] ", can_low), [can_low]),
        ("bearer_dbl", _join("Bear", "er [[RED", "ACTED]] ", can_low), [can_low]),
        ("bearer_single", _join("Bear", "er [RED", "ACTED] ", can_low), [can_low]),
        ("token_raw", _join("Tok", "en ", can), [can]),
        ("basic_hdr", _join("Auth", "orization: ", "Bas", "ic dXNlcjpwYXNz"), ["dXNlcjpwYXNz"]),
        ("hdr_nocolon", _join("X-Api", "-Key ", can_low), [can_low]),
        ("hdr_nocolon_dbl", _join("X-Api", "-Key [[RED", "ACTED]] ", can_low), [can_low]),
        ("cli_ks_pass", _join("apksigner --ks-p", "ass pass:", can, " app.apk"), [can]),
        ("cli_pw_eq", _join("tool --pass", "word=", can, " --ok=1"), [can]),
        ("cli_bearer_dbl_1", _join("curl --bear", "er [[RED", "ACTED]] ", can_low), [can_low]),
        (
            "cli_bearer_dbl_2",
            _join('curl -H "', "Auth", "orization: ", "Bear", "er [[RED", "ACTED]] ", can_low, '"'),
            [can_low],
        ),
        ("cli_bearer_dbl_3", _join("curl --tok", "en ", "Bear", "er [[RED", "ACTED]] ", can_low), [can_low]),
        ("cli_oauth2", _join("curl --oauth2", "-bearer [[RED", "ACTED]] ", can_low), [can_low]),
        (
            "discord_v10",
            _join("https://", "disc", "ord.com/a", "pi/v10/web", "hooks/1234567890123/", can),
            [can, "1234567890123"],
        ),
        ("discord_v9", _join("https://", "disc", "ord.com/a", "pi/v9/web", "hooks/1234567890123/", can), [can]),
        ("discord_unver", _join("https://", "disc", "ordapp.com/a", "pi/web", "hooks/1234567890123/", can), [can]),
        (
            "slack_12",
            _join("https://hooks.", "sla", "ck.com/services/T01234567/B01234567/", "abcdefghijkl"),
            ["abcdefghijkl", "T01234567"],
        ),
        ("pfx_ghp", _join("gh", "p_", "AbCdEf1234567890"), ["AbCdEf1234567890"]),
        ("pfx_xoxb", _join("xox", "b-", "1234-5678-abcdef"), ["1234-5678-abcdef"]),
        ("pfx_aws", _join("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
        ("pfx_google", _join("AI", "za", "0123456789abcdefghij12345"), ["0123456789abcdefghij12345"]),
        ("pfx_sk", _join("sk", "-ant-abc123def456"), ["abc123def456"]),
        (
            "pfx_jwt",
            _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "sigpart123"),
            ["sigpart123"],
        ),
        ("pfx_npm", _join("np", "m_", "0123456789abcdef"), ["0123456789abcdef"]),
        ("pfx_pypi", _join("py", "pi-", "0123456789abcdef"), ["0123456789abcdef"]),
        ("pfx_hf", _join("hf", "_", "0123456789abcdefghijkl"), ["0123456789abcdefghijkl"]),
        ("pfx_sg", _join("SG", ".", "0123456789abcdefghij"), ["0123456789abcdefghij"]),
        ("collapse_dbl", _join("[[RED", "ACTED]]"), []),
        ("collapse_adj", _join("[RED", "ACTED] [RED", "ACTED]"), []),
    ]
    for name, raw, forbidden in cases:
        once = mod._sanitize_diagnostic(raw)
        twice = mod._sanitize_diagnostic(once)
        for secret in forbidden:
            assert secret not in once, f"{name}: leaked {secret!r} in {once!r}"
        assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"
        assert "[[" not in once and "]]" not in once, f"{name}: uncollapsed brackets in {once!r}"


def test_sanitizer_preserves_benign_strings_and_stays_linear() -> None:
    benign = [
        "https://example.com/releases?per_page=100&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice",
        "mailto:alice@example.com",
        "alice@example.com",
        "git@github.com:org/repo.git",
        "unexpected digest 'sha256:" + "a" * 64 + "'",
        "certificate SHA-256 digest: " + "3" * 64,
        'curl -H "Accept: application/json" https://api.github.com/repos/o/r',
        "aria2c --continue=true --max-tries=10 --split=4 https://example.com/app.apk",
        "invalid token: token expired",
        "basic check failed",
        "authorization failed with 401",
        "url: https://example.com/docs",
        "a=[REDACTED]&b=[REDACTED]",
        "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]",
    ]
    for item in benign:
        assert mod._sanitize_diagnostic(item) == item

    probes = [
        "\x1b[" + "0" * 50000,
        "\x1b[0" * 20000,
        _join("-" * 5, "BEG", "IN RSA ", "PRIV", "ATE KEY", "-" * 5, "\n") * 5000,
        "a@b" * 15000,
        "a:" * 25000 + "@h",
        _join("tok", "en=") + _join("// [RED", "ACTED] ") * 5000 + "s",
        _join("Bear", "er ") + _join("[RED", "ACTED] ") * 5000 + "s",
        _join("https://", "user:", "pw", "@host/ ") * 3000,
        "error connecting to host example.com port 443; " * 2200,
    ]
    for payload in probes:
        start = time.perf_counter()
        result = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.06, f"sanitizer exceeded 0.06s budget: {elapsed:.4f}s"
        assert mod._sanitize_diagnostic(result) == result


def test_safe_json_loads_rejects_depth_size_nan_and_surrogates() -> None:
    deep = "[" * (mod.MAX_JSON_DEPTH + 1) + "]" * (mod.MAX_JSON_DEPTH + 1)
    with pytest.raises(ValueError, match="depth"):
        mod._safe_json_loads(deep)
    with pytest.raises(ValueError, match="size"):
        mod._safe_json_loads('{"a": "b"}', max_bytes=4)
    with pytest.raises(ValueError, match="disallowed JSON constant"):
        mod._safe_json_loads('{"x": NaN}')
    with pytest.raises(ValueError, match="disallowed JSON constant"):
        mod._safe_json_loads('{"x": Infinity}')
    with pytest.raises(ValueError, match="surrogate"):
        mod._safe_json_loads('{"x": "\\uD800"}')


def test_memory_and_cache_reject_symlinks_and_hardlinks_and_write_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setattr(mod, "APK_CACHE_DIR", str(cache))
    payload = b"PK-hardened"
    digest = sha256(payload).hexdigest()

    mod._remember_gh_release("o/r", "app.apk", "v1", digest)
    mem_path = Path(mod._gh_memory_path("o/r", "app.apk"))
    assert stat.S_IMODE(mem_path.stat().st_mode) == 0o600
    assert mod._read_gh_memory("o/r", "app.apk") == ("v1", digest)

    # Hardlinked memory file is refused.
    mem_hardlink = tmp_path / "mem-hardlink.json"
    os.link(mem_path, mem_hardlink)
    assert mod._read_gh_memory("o/r", "app.apk") is None
    mem_hardlink.unlink()

    # Symlinked memory file is refused.
    real_mem = tmp_path / "real-mem.json"
    mem_path.replace(real_mem)
    mem_path.symlink_to(real_mem)
    assert mod._read_gh_memory("o/r", "app.apk") is None
    mem_path.unlink()

    # Hardlinked and symlinked cache APK files are refused.
    cached_apk = cache / (digest + ".apk")
    cached_apk.write_bytes(payload)
    assert mod._cached_apk_ok(digest) is True
    apk_hardlink = tmp_path / "apk-hardlink.apk"
    os.link(cached_apk, apk_hardlink)
    assert mod._cached_apk_ok(digest) is False
    apk_hardlink.unlink()
    real_apk = tmp_path / "real.apk"
    cached_apk.replace(real_apk)
    cached_apk.symlink_to(real_apk)
    assert mod._cached_apk_ok(digest) is False
    cached_apk.unlink()

    # Symlinked lock file fails closed in _verified_cached_download.
    lock_target = tmp_path / "target.lock"
    lock_target.write_bytes(b"")
    (cache / (digest + ".apk.lock")).symlink_to(lock_target)
    stub = _StubModule(tmp_path / "mod", params={"checksum": digest})
    with pytest.raises(RuntimeError, match="APK cache error"):
        mod.cached_download(stub, lambda: str(real_apk))
    (cache / (digest + ".apk.lock")).unlink()

    # flock OSError fails closed.
    def fail_flock(fd: int, op: int) -> None:
        if op & fcntl.LOCK_EX:
            raise OSError("lock unavailable")

    monkeypatch.setattr(mod.fcntl, "flock", fail_flock)
    with pytest.raises(RuntimeError, match="APK cache error"):
        mod.cached_download(stub, lambda: str(real_apk))


def test_sanitizer_wave2_regressions_and_trailing_urls() -> None:
    sec = _join("SYNTH", "_W2_SEC99")
    der = _join("MI", "IEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD", "A" * 40)
    sl12 = _join("a1B2", "c3D4", "e5F6")
    red = _join("[", "RED", "ACTED]")
    dred = _join("[", "[", "RED", "ACTED", "]", "]")

    curl_u = _join("cu", "rl ", "-", "u ")
    curl_u_eq = _join("cu", "rl ", "-", "u=")
    cases: list[tuple[str, str, list[str], list[str]]] = [
        ("cli_u", _join(curl_u, "alice:", sec, " https://example.com/"), [sec], ["https://example.com/"]),
        (
            "cli_u_spaced",
            _join(curl_u, red, " ", sec, " https://example.com"),
            [sec],
            ["https://example.com"],
        ),
        ("cli_u_eq", _join(curl_u_eq, "alice:", sec, " https://example.com/"), [sec], ["https://example.com/"]),
        ("cli_u_quoted", _join(curl_u, '"alice:', sec, '" https://example.com'), [sec], ["https://example.com"]),
        ("cli_u_half_q", _join(curl_u, 'alice:"', sec, '" https://example.com'), [sec], ["https://example.com"]),
        ("cli_u_user_col_sp", _join(curl_u, "alice: ", sec, " https://example.com"), [sec], ["https://example.com"]),
        ("trail_quote", _join(curl_u, "alice:", sec, ' "https://example.com/p"'), [sec], ['"https://example.com/p"']),
        ("trail_comma", _join(curl_u, "alice:", sec, " https://example.com/p,"), [sec], ["https://example.com/p,"]),
        (
            "trail_paren",
            _join("(", curl_u, "alice:", sec, " https://example.com/p)"),
            [sec],
            ["https://example.com/p)"],
        ),
        (
            "trail_brack",
            _join("[", curl_u, "alice:", sec, " https://example.com/p]"),
            [sec],
            ["https://example.com/p]"],
        ),
        ("trail_semi", _join(curl_u, "alice:", sec, " https://example.com/p;"), [sec], ["https://example.com/p;"]),
        (
            "trail_dot_sp",
            _join(curl_u, "alice:", sec, " https://example.com/p. next"),
            [sec],
            ["https://example.com/p. next"],
        ),
        ("der_b64_pkcs8_80", _join("key=", der), [der[:32]], []),
        (
            "slack_wh_short",
            _join("https://hooks.", "sla", "ck.com/services/T123456/B123456/", sl12),
            [sl12, "T123456"],
            [],
        ),
        ("red_smug_at_slash", _join("https://", red, "@/", sec, "@example.com"), [sec], ["@example.com"]),
        ("red_smug_colon_slash", _join("https://", red, ":/", sec, "@example.com"), [sec], ["@example.com"]),
        ("red_smug_colon_slash_bare", _join("https://", red, ":/", sec), [sec], []),
        ("red_smug_slash", _join("https://", red, "/", sec, "@example.com"), [sec], ["@example.com"]),
        ("red_smug_pct_slash", _join("https://", red, "%2f", sec, "@example.com"), [sec], ["@example.com"]),
        ("red_smug_pct_slash_2x", _join("https://", red, "%252f", sec, "@example.com"), [sec], ["@example.com"]),
        ("dbl_slash_eq_red_sp", _join("//=", red, " ", sec), [sec], []),
        ("slash_only_pw_bare", _join("err /", sec, "@example.com"), [sec], ["@example.com"]),
        ("slash_only_pw_triple", _join("///", sec, "@example.com"), [sec], ["@example.com"]),
        ("at_slash_bare_uri", _join("https://@/", sec), [sec], []),
        ("at_slash_bare_pct_uri", _join("https%3A%2F%2F%40%2F", sec), [sec], []),
        ("at_slash_bare_raw", _join("err @/", sec), [sec], []),
        ("dbl_bracket_digest", _join("Dig", "est ", dred, ' response="', sec, '"'), [sec], []),
        ("dbl_bracket_digest_comma", _join("Dig", "est ", dred, ", ", sec), [sec], []),
        ("json_esc_kv", _join('{\\"tok', 'en\\": \\"', sec, '\\"}'), [sec], []),
        ("json_esc_pw", _join('{\\"pass', 'word\\": \\"', sec, '\\"}'), [sec], []),
        ("red_at_bare_tok", _join("err ", red, "@", sec), [sec], []),
        ("https_sp_at", _join("https://user:", sec, " @example.com"), [sec], ["@example.com"]),
        ("https_sp_at_lead", _join("https:// ", sec, " @example.com"), [sec], ["@example.com"]),
        ("https_sp_at_col", _join("https://user: ", sec, "@example.com"), [sec], ["@example.com"]),
        ("env_export_pw", _join("export DB_PASS", "WORD=", sec), [sec], []),
        ("env_export_pg_pw", _join("export PGPASS", "WORD=", sec), [sec], []),
        ("ovh_app_key", _join("X-Ovh-App", "lication: ", sec), [sec], []),
        ("ovh_app_sec", _join("X-Ovh-App", "lication-Secret: ", sec), [sec], []),
        ("ovh_consumer", _join("X-Ovh-Con", "sumer: ", sec), [sec], []),
        ("ovh_sig", _join("X-Ovh-Sig", "nature: $1$", sec), [sec], []),
    ]
    for name, raw, forbidden, must_keep in cases:
        once = mod._sanitize_diagnostic(raw)
        twice = mod._sanitize_diagnostic(once)
        for secret in forbidden:
            assert secret not in once, f"{name}: leaked {secret!r} in {once!r}"
        for expected in must_keep:
            assert expected in once, f"{name}: dropped {expected!r} in {once!r}"
        assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"

    benign = [
        "curl -u https://example.com/api",
        "python3 -u script.py",
        "git status -u no",
        _join("[https://", red, "] user@example.com"),
        _join("https://", red, "@example.com/path"),
    ]
    for item in benign:
        assert mod._sanitize_diagnostic(item) == item

    # Truncation must never leave a partial redaction marker.
    assert mod._sanitize_diagnostic(_join("abc ", red, " xyz"), max_len=8) == "abc "
    assert mod._sanitize_diagnostic(_join("abc ", red, " xyz"), max_len=14) == _join("abc ", red)
    assert mod._sanitize_diagnostic(red, max_len=5) == ""


def test_safe_json_loads_rejects_duplicate_keys_and_oversized_ints() -> None:
    with pytest.raises(ValueError, match="duplicate JSON key"):
        mod._safe_json_loads('{"a": 1, "a": 2}')

    ok_int = "9" * mod.MAX_JSON_INT_DIGITS
    assert mod._safe_json_loads('{"n": ' + ok_int + "}") == {"n": int(ok_int)}

    too_big = "9" * (mod.MAX_JSON_INT_DIGITS + 1)
    with pytest.raises(ValueError, match="digits"):
        mod._safe_json_loads('{"n": ' + too_big + "}")
    with pytest.raises(ValueError, match="digits"):
        mod._safe_json_loads('{"n": -' + too_big + "}")


def test_open_lock_file_checks_uid_timeout_and_inode_swap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock_path = tmp_path / "apk.lock"
    # Wrong owner uid fails closed.
    monkeypatch.setattr(mod.os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(OSError, match="owner mismatch"):
        mod._open_lock_file(str(lock_path), timeout=0.5)
    monkeypatch.setattr(mod.os, "geteuid", os.getuid)

    # Contended flock times out without blocking indefinitely.
    holder = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        clock = {"t": 0.0}
        monkeypatch.setattr(mod, "_now", lambda: clock["t"])
        monkeypatch.setattr(mod, "_sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
        with pytest.raises(TimeoutError, match="timed out acquiring lock file"):
            mod._open_lock_file(str(lock_path), timeout=0.1)
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)

    # Post-flock inode swap triggers bounded retry and succeeds on the new inode.
    real_lstat = os.lstat
    swapped = {"done": False}

    def swap_once(path: Any) -> Any:
        if str(path) == str(lock_path) and not swapped["done"]:
            swapped["done"] = True
            replacement = tmp_path / "replacement.lock"
            replacement.write_bytes(b"")
            os.replace(replacement, lock_path)
        return real_lstat(path)

    monkeypatch.setattr(mod.os, "lstat", swap_once)
    fd = mod._open_lock_file(str(lock_path), timeout=1.0)
    try:
        assert swapped["done"] is True
        assert os.fstat(fd).st_ino == real_lstat(lock_path).st_ino
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

    # Continuous inode churn exhausts bounded retries.
    def always_swap(path: Any) -> Any:
        if str(path) == str(lock_path):
            replacement = tmp_path / "churn.lock"
            replacement.write_bytes(b"")
            os.replace(replacement, lock_path)
        return real_lstat(path)

    monkeypatch.setattr(mod.os, "lstat", always_swap)
    with pytest.raises(OSError, match="changed too many times"):
        mod._open_lock_file(str(lock_path), timeout=1.0, max_retries=3)


def test_apk_path_symlink_rejected(mocker: Any, tmp_path: Path) -> None:
    real_apk = tmp_path / "real.apk"
    real_apk.write_bytes(b"PK")
    link_apk = tmp_path / "link.apk"
    link_apk.symlink_to(real_apk)
    out = run_module(
        mocker,
        {"device": "dev", "package": "com.example.app", "apk_path": str(link_apk), "connect": False},
    )
    assert out["failed"] is True
    assert "apk_path not found" in out["msg"]


def test_download_url_rejects_non_http_and_sanitizes_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stub = _StubModule(tmp_path)
    with pytest.raises(RuntimeError, match="invalid download url"):
        mod.download_url(stub, "file:///etc/passwd")

    secret = _join("CANARY", "_URL99")
    bad_url = _join("https://user:", secret, "@example.invalid/app.apk?tok", "en=", secret)
    monkeypatch.setattr(mod, "fetch_url", lambda m, u: (None, {"status": 403}))
    with pytest.raises(RuntimeError) as exc_info:
        mod.download_url(stub, bad_url)
    assert secret not in str(exc_info.value)


def test_gh_asset_rejects_traversal_and_non_https_url(tmp_path: Path) -> None:
    bad_assets = json.dumps({"assets": [{"name": "../evil.apk", "url": "https://example.invalid/evil.apk"}]})
    stub = _StubModule(tmp_path, run_fn=lambda cmd, **kw: (0, bad_assets, ""))
    assert mod.gh_asset(stub, "/usr/bin/gh", "o/r", "v1", "*.apk") is None

    http_assets = json.dumps({"assets": [{"name": "app.apk", "url": "http://example.invalid/app.apk"}]})
    stub_http = _StubModule(tmp_path, run_fn=lambda cmd, **kw: (0, http_assets, ""))
    assert mod.gh_asset(stub_http, "/usr/bin/gh", "o/r", "v1", "*.apk") is None


@pytest.mark.parametrize(
    "override",
    [
        {"device": "-flag"},
        {"device": "dev;id"},
        {"device": "dev\n"},
        {"package": "../evil"},
        {"package": "com.example\u202e.app"},
        {"gh_repo": "owner/../repo"},
        {"gh_pattern": "../x.apk"},
        {"gh_tag": "--help"},
        {"version_name": "1.0;id"},
        {"checksum": "not-a-hash"},
        {"signer_sha256": "xyz"},
        {"installer": "-bad"},
        {"required_apk_entry": "../secret"},
        {"install_user": "0;id"},
        {"install_timeout": 0},
        {"download_timeout": 999999},
    ],
)
def test_main_rejects_invalid_params(mocker: Any, tmp_path: Path, override: dict[str, Any]) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    args: dict[str, Any] = {
        "device": "dev",
        "package": "com.example.app",
        "apk_path": str(apk),
        "connect": False,
    }
    args.update(override)
    out = run_module(mocker, args)
    assert out["failed"] is True


def test_run_command_wrapper_enforces_safe_flags_and_fail_closed(tmp_path: Path) -> None:
    seen_kw: list[dict[str, Any]] = []
    secret = _join("CANARY", "_EXC42")

    def ok_run(cmd: Any, **kw: Any) -> tuple[int, str, str]:
        seen_kw.append(dict(kw))
        return (0, "ok", "")

    stub = _StubModule(tmp_path, run_fn=ok_run)
    assert mod._invoke_run_command(stub, ["echo", "hi"]) == (0, "ok", "")
    assert seen_kw[0]["use_unsafe_shell"] is False
    assert seen_kw[0]["expand_user_and_vars"] is False

    def raise_os(cmd: Any, **kw: Any) -> tuple[int, str, str]:
        raise OSError(_join("Bear", "er ", secret))

    stub_exc = _StubModule(tmp_path, run_fn=raise_os)
    with pytest.raises(RuntimeError) as exc_info:
        mod._invoke_run_command(stub_exc, ["adb"])
    assert secret not in str(exc_info.value)

    stub_bad = _StubModule(tmp_path, run_fn=lambda cmd, **kw: (True, "x", "y"))
    with pytest.raises(RuntimeError, match="invalid result"):
        mod._invoke_run_command(stub_bad, ["adb"])


def test_resign_apk_sanitizes_stderr(tmp_path: Path) -> None:
    sdk = tmp_path / "sdk"
    sdk.mkdir()
    apksigner = sdk / "apksigner"
    apksigner.write_text("#!/bin/sh\n")
    ks = tmp_path / "debug.keystore"
    ks.write_bytes(b"ks")
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    secret = _join("CANARY", "_KS77")
    err_text = _join("failed: --ks-p", "ass pass:", secret)
    stub = _StubModule(
        tmp_path,
        params={
            "apksigner_bin": str(apksigner),
            "keystore": str(ks),
            "keystore_pass": secret,
            "key_alias": "androiddebugkey",
        },
        run_fn=lambda cmd, **kw: (1, "", err_text),
    )
    with pytest.raises(RuntimeError) as exc_info:
        mod.resign_apk(stub, str(apk))
    assert "apksigner sign failed" in str(exc_info.value)
    assert secret not in str(exc_info.value)


def test_verify_signer_and_package_uses_timeout_and_sanitizes_err(tmp_path: Path) -> None:
    sdk = tmp_path / "sdk"
    sdk.mkdir()
    for name in ("apksigner", "aapt2"):
        (sdk / name).write_text("#!/bin/sh\n")
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    secret = _join("CANARY", "_VER88")
    seen_cmds: list[Any] = []

    def fail_verify(cmd: Any, **kw: Any) -> tuple[int, str, str]:
        seen_cmds.append(cmd)
        return (1, "", _join("X-Api", "-Key ", secret))

    stub = _StubModule(
        tmp_path,
        params={
            "signer_sha256": SIGNER,
            "apksigner_bin": str(sdk / "apksigner"),
            "package": "com.example.app",
        },
        run_fn=fail_verify,
    )
    with pytest.raises(RuntimeError) as exc_info:
        mod.verify_signer_and_package(stub, str(apk))
    assert seen_cmds[0][:2] == ["/usr/bin/timeout", str(mod.DEFAULT_FAST_TIMEOUT)]
    assert secret not in str(exc_info.value)
