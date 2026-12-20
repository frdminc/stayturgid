"""Unit tests for control/bin/verify_drift.py."""

from __future__ import annotations

import errno
import os
import shlex
import signal
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import verify_drift as vd
from ansible_context import AnsibleConfigError, AnsibleContext
from secretspec_exec import BoundaryUnavailable


def _fake_context(tmp_path: Path) -> AnsibleContext:
    return AnsibleContext(
        config=tmp_path / "ansible.cfg",
        inventory=tmp_path / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="ANSIBLE_CONFIG",
    )


class _FakePopen:
    def __init__(self, pid: int = 4242, returncode: int | None = 0) -> None:
        self.pid = pid
        self.returncode = returncode
        self.wait_timeouts: list[float | None] = []
        self.poll_calls = 0

    def wait(self, timeout: float | None = None) -> int:
        self.wait_timeouts.append(timeout)
        assert self.returncode is not None
        return self.returncode

    def poll(self) -> int | None:
        self.poll_calls += 1
        return self.returncode


def _patch_valid_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AnsibleContext:
    context = _fake_context(tmp_path)
    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", lambda _ctx, _limit: ["oneui-device"])
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(vd, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])
    return context


def test_no_args_returns_1_without_side_effects(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: pytest.fail("must not resolve context"))
    monkeypatch.setattr(vd, "secretspec_run", lambda *_a: pytest.fail("must not build command"))
    monkeypatch.setattr(vd.subprocess, "Popen", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert vd.main([]) == 1
    captured = capsys.readouterr()
    assert "--host" in captured.out and "--all" in captured.out


@pytest.mark.parametrize("returncode", [0, 2])
def test_host_invokes_playbook_copies_env_and_propagates_returncode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    context = _fake_context(tmp_path)
    original_env = {"ANSIBLE_CONFIG": str(context.config), "STAYTURGID_ROOT": str(vd.REPO_ROOT)}
    seen: dict[str, object] = {}
    fake_proc = _FakePopen(returncode=returncode)

    def fake_require_limit(ctx: AnsibleContext, limit: str) -> list[str]:
        seen["limit_call"] = (ctx, limit)
        return ["oneui-device"]

    def fake_secretspec_run(*command: str) -> list[str]:
        seen["secretspec_args"] = command
        return ["sudo-secretspec", "run", "--", *command]

    def fake_popen(cmd: list[str], **kwargs: object) -> _FakePopen:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return fake_proc

    monkeypatch.setattr(vd, "resolve_ansible_context", lambda repo: context if repo == vd.REPO_ROOT else pytest.fail())
    monkeypatch.setattr(vd, "require_limit_hosts", fake_require_limit)
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: original_env)
    monkeypatch.setattr(vd, "secretspec_run", fake_secretspec_run)
    monkeypatch.setattr(vd.subprocess, "Popen", fake_popen)

    assert vd.main(["--host", "oneui-device"]) == returncode
    assert seen["limit_call"] == (context, "oneui-device")
    expected_args = ("ansible-playbook", str(vd.PLAYBOOK), "-l", "oneui-device")
    assert seen["secretspec_args"] == expected_args
    assert seen["cmd"] == ["sudo-secretspec", "run", "--", *expected_args]

    assert "ANSIBLE_STDOUT_CALLBACK" not in original_env
    kwargs = seen["kwargs"]
    assert isinstance(kwargs, dict)
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert env is not original_env
    assert env["ANSIBLE_STDOUT_CALLBACK"] == "default"
    assert env["ANSIBLE_CONFIG"] == str(context.config)
    assert kwargs["start_new_session"] is True
    assert fake_proc.wait_timeouts == [vd.VERIFY_DRIFT_TIMEOUT_SEC]


def test_all_targets_stayturgid_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    context = _fake_context(tmp_path)
    seen: dict[str, object] = {}

    def fake_require_limit(ctx: AnsibleContext, limit: str) -> list[str]:
        seen["limit_call"] = (ctx, limit)
        return ["oneui-device", "stock-android-device"]

    def fake_secretspec_run(*command: str) -> list[str]:
        seen["secretspec_args"] = command
        return ["sudo-secretspec", "run", "--", *command]

    def fake_popen(cmd: list[str], **kwargs: object) -> _FakePopen:
        seen["cmd"] = cmd
        seen["start_new_session"] = kwargs.get("start_new_session")
        return _FakePopen(returncode=0)

    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", fake_require_limit)
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(vd, "secretspec_run", fake_secretspec_run)
    monkeypatch.setattr(vd.subprocess, "Popen", fake_popen)

    assert vd.main(["--all"]) == 0
    assert seen["limit_call"] == (context, "stayturgid")
    assert seen["secretspec_args"] == ("ansible-playbook", str(vd.PLAYBOOK), "-l", "stayturgid")
    assert seen["cmd"] == ["sudo-secretspec", "run", "--", "ansible-playbook", str(vd.PLAYBOOK), "-l", "stayturgid"]
    assert seen["start_new_session"] is True


@pytest.mark.parametrize("failing_step", ["resolve_ansible_context", "require_limit_hosts", "resolved_env"])
def test_ansible_config_error_returns_2_without_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], failing_step: str
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)

    def raise_config_error(*_args: object, **_kwargs: object) -> None:
        raise AnsibleConfigError("bad site config")

    monkeypatch.setattr(vd, failing_step, raise_config_error)
    monkeypatch.setattr(vd, "secretspec_run", lambda *_a: pytest.fail("must not build command"))
    monkeypatch.setattr(vd.subprocess, "Popen", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert vd.main(["--host", "oneui-device"]) == 2
    err = capsys.readouterr().err
    assert "ERROR: bad site config" in err
    assert "Traceback" not in err


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (
            BoundaryUnavailable("sudo-secretspec missing on provisioned host"),
            "ERROR: sudo-secretspec missing on provisioned host",
        ),
        (
            ValueError("alternate SecretSpec manifest selector '--file' is not allowed"),
            "ERROR: alternate SecretSpec manifest selector '--file' is not allowed",
        ),
    ],
)
def test_secretspec_error_returns_2_without_running(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
    expected: str,
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)

    def raise_error(*_args: str) -> list[str]:
        raise exc

    monkeypatch.setattr(vd, "secretspec_run", raise_error)
    monkeypatch.setattr(vd.subprocess, "Popen", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert vd.main(["--host", "oneui-device"]) == 2
    err = capsys.readouterr().err
    assert expected in err
    assert "Traceback" not in err


def test_timeout_expired_reports_exited_and_returns_124(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)
    signals: list[tuple[int, int]] = []
    seen_start_new_session: list[object] = []

    class Expired(_FakePopen):
        def wait(self, timeout: float | None = None) -> int:
            raise subprocess.TimeoutExpired(cmd="sudo-secretspec", timeout=timeout or 0)

    proc = Expired(pid=4242, returncode=None)

    def fake_popen(_cmd: list[str], **kwargs: object) -> Expired:
        seen_start_new_session.append(kwargs.get("start_new_session"))
        return proc

    def fake_killpg(pid: int, sig: int) -> None:
        signals.append((pid, sig))
        if sig == 0:
            proc.returncode = -signal.SIGTERM
            raise ProcessLookupError(errno.ESRCH, "No such process")

    monkeypatch.setattr(vd.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(vd.os, "killpg", fake_killpg)

    assert vd.main(["--host", "oneui-device"]) == 124
    assert seen_start_new_session == [True]
    assert signals == [(4242, signal.SIGTERM), (4242, 0)]
    assert proc.poll_calls >= 1
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert f"{vd.VERIFY_DRIFT_TIMEOUT_SEC}s" in err
    assert "The playbook process group exited." in err
    assert "Traceback" not in err


def test_timeout_expired_reports_unconfirmed_exit_and_returns_124(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)
    signals: list[tuple[int, int]] = []

    class Expired(_FakePopen):
        def wait(self, timeout: float | None = None) -> int:
            raise subprocess.TimeoutExpired(cmd="sudo-secretspec", timeout=timeout or 0)

    proc = Expired(pid=4242, returncode=None)
    ticks = iter((0.0, 6.0, 10.0, 13.0))
    monkeypatch.setattr(vd, "time", SimpleNamespace(monotonic=ticks.__next__, sleep=lambda _s: None))
    monkeypatch.setattr(vd.subprocess, "Popen", lambda *_a, **_k: proc)
    monkeypatch.setattr(vd.os, "killpg", lambda pid, sig: signals.append((pid, sig)))

    assert vd.main(["--host", "oneui-device"]) == 124
    assert signals == [(4242, signal.SIGTERM), (4242, 0), (4242, signal.SIGKILL), (4242, 0)]
    err = capsys.readouterr().err
    assert f"{vd.VERIFY_DRIFT_TIMEOUT_SEC}s" in err
    assert "Could not confirm exit of playbook process group 4242 after attempting termination." in err
    assert "The playbook process group exited." not in err
    assert "Traceback" not in err


def test_timeout_expired_escalates_past_eperm_and_reports_permission_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)
    signals: list[tuple[int, int]] = []
    probe_returncodes: list[int | None] = []

    class Expired(_FakePopen):
        def wait(self, timeout: float | None = None) -> int:
            raise subprocess.TimeoutExpired(cmd="sudo-secretspec", timeout=timeout or 0)

        def poll(self) -> int | None:
            if (self.pid, signal.SIGKILL) in signals:
                self.returncode = -signal.SIGKILL
            return self.returncode

    proc = Expired(pid=4242, returncode=None)
    ticks = iter((0.0, 6.0, 10.0, 13.0))
    monkeypatch.setattr(vd, "time", SimpleNamespace(monotonic=ticks.__next__, sleep=lambda _s: None))
    monkeypatch.setattr(vd.subprocess, "Popen", lambda *_a, **_k: proc)

    def fake_killpg(pid: int, sig: int) -> None:
        signals.append((pid, sig))
        if sig == 0:
            probe_returncodes.append(proc.returncode)
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(vd.os, "killpg", fake_killpg)

    assert vd.main(["--host", "oneui-device"]) == 124
    assert signals == [(4242, signal.SIGTERM), (4242, 0), (4242, signal.SIGKILL), (4242, 0)]
    assert probe_returncodes == [None, -signal.SIGKILL]
    err = capsys.readouterr().err
    assert f"{vd.VERIFY_DRIFT_TIMEOUT_SEC}s" in err
    assert "Permission denied while stopping or checking playbook process group 4242." in err
    assert "Cleanup could not be confirmed." in err
    assert "The playbook process group exited." not in err
    assert "Traceback" not in err


def test_timeout_kills_real_process_group_grandchild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)
    pid_tmp = tmp_path / "grandchild.pid.tmp"
    pid_file = tmp_path / "grandchild.pid"
    shell_cmd = [
        "/bin/sh",
        "-c",
        f'sleep 60 & pid=$!; echo "$pid" > {shlex.quote(str(pid_tmp))} && mv {shlex.quote(str(pid_tmp))} {shlex.quote(str(pid_file))}; wait',
    ]
    monkeypatch.setattr(vd, "secretspec_run", lambda *_cmd: shell_cmd)
    monkeypatch.setattr(vd, "VERIFY_DRIFT_TIMEOUT_SEC", 0.2)

    real_popen = subprocess.Popen
    started: list[subprocess.Popen[bytes]] = []

    def tracking_popen(
        cmd: list[str], *, env: dict[str, str] | None = None, start_new_session: bool = False
    ) -> subprocess.Popen[bytes]:
        proc = real_popen(cmd, env=env, start_new_session=start_new_session)
        started.append(proc)
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert pid_file.exists(), "grandchild pid file was not written"
        return proc

    monkeypatch.setattr(vd.subprocess, "Popen", tracking_popen)

    grandchild_pid: int | None = None
    try:
        rc = vd.main(["--host", "oneui-device"])
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert rc == 124
        assert len(started) == 1
        assert started[0].returncode is not None
        with pytest.raises(ProcessLookupError):
            os.kill(grandchild_pid, 0)
        err = capsys.readouterr().err
        assert "did not finish within 0.2s" in err
        assert "The playbook process group exited." in err
        assert "Traceback" not in err
    finally:
        if started and started[0].returncode is None:
            try:
                os.killpg(started[0].pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            started[0].wait(timeout=5)
        if grandchild_pid is not None:
            try:
                os.kill(grandchild_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_os_error_returns_1_with_clear_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)

    def raise_not_found(*_args: object, **_kwargs: object) -> _FakePopen:
        raise FileNotFoundError("No such file or directory: 'sudo-secretspec'")

    monkeypatch.setattr(vd.subprocess, "Popen", raise_not_found)

    assert vd.main(["--host", "oneui-device"]) == 1
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert "sudo-secretspec" in err
    assert "Traceback" not in err


def test_os_error_with_empty_command_falls_back_to_default_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_valid_context(tmp_path, monkeypatch)
    monkeypatch.setattr(vd, "secretspec_run", lambda *_cmd: [])

    def raise_os_error(*_args: object, **_kwargs: object) -> _FakePopen:
        raise OSError("empty command")

    monkeypatch.setattr(vd.subprocess, "Popen", raise_os_error)

    assert vd.main(["--host", "oneui-device"]) == 1
    err = capsys.readouterr().err
    assert "ERROR: failed to run ansible-playbook: empty command" in err
    assert "Traceback" not in err
