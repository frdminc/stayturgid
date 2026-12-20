"""Unit tests for control/bin/verify_drift.py."""

from __future__ import annotations

import subprocess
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


def test_no_args_returns_1_without_side_effects(monkeypatch, capsys) -> None:
    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: pytest.fail("must not resolve context"))
    monkeypatch.setattr(vd, "secretspec_run", lambda *_a: pytest.fail("must not build command"))
    monkeypatch.setattr(vd.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert vd.main([]) == 1
    captured = capsys.readouterr()
    assert "--host" in captured.out and "--all" in captured.out


@pytest.mark.parametrize("returncode", [0, 2])
def test_host_invokes_playbook_copies_env_and_propagates_returncode(
    tmp_path: Path, monkeypatch, returncode: int
) -> None:
    context = _fake_context(tmp_path)
    original_env = {"ANSIBLE_CONFIG": str(context.config), "STAYTURGID_ROOT": str(vd.REPO_ROOT)}
    seen: dict[str, object] = {}

    def fake_require_limit(ctx: AnsibleContext, limit: str) -> list[str]:
        seen["limit_call"] = (ctx, limit)
        return ["oneui-device"]

    def fake_secretspec_run(*command: str) -> list[str]:
        seen["secretspec_args"] = command
        return ["sudo-secretspec", "run", "--", *command]

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=returncode)

    monkeypatch.setattr(vd, "resolve_ansible_context", lambda repo: context if repo == vd.REPO_ROOT else pytest.fail())
    monkeypatch.setattr(vd, "require_limit_hosts", fake_require_limit)
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: original_env)
    monkeypatch.setattr(vd, "secretspec_run", fake_secretspec_run)
    monkeypatch.setattr(vd.subprocess, "run", fake_run)

    assert vd.main(["--host", "oneui-device"]) == returncode
    assert seen["limit_call"] == (context, "oneui-device")
    expected_args = ("ansible-playbook", str(vd.PLAYBOOK), "-l", "oneui-device")
    assert seen["secretspec_args"] == expected_args
    assert seen["cmd"] == ["sudo-secretspec", "run", "--", *expected_args]

    assert "ANSIBLE_STDOUT_CALLBACK" not in original_env
    kwargs = seen["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["env"] is not original_env
    assert kwargs["env"]["ANSIBLE_STDOUT_CALLBACK"] == "default"
    assert kwargs["env"]["ANSIBLE_CONFIG"] == str(context.config)
    assert kwargs["timeout"] == vd.VERIFY_DRIFT_TIMEOUT_SEC
    assert kwargs["check"] is False


def test_all_targets_stayturgid_group(tmp_path: Path, monkeypatch) -> None:
    context = _fake_context(tmp_path)
    seen: dict[str, object] = {}

    def fake_require_limit(ctx: AnsibleContext, limit: str) -> list[str]:
        seen["limit_call"] = (ctx, limit)
        return ["oneui-device", "stock-android-device"]

    def fake_secretspec_run(*command: str) -> list[str]:
        seen["secretspec_args"] = command
        return ["sudo-secretspec", "run", "--", *command]

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        seen["cmd"] = cmd
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", fake_require_limit)
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(vd, "secretspec_run", fake_secretspec_run)
    monkeypatch.setattr(vd.subprocess, "run", fake_run)

    assert vd.main(["--all"]) == 0
    assert seen["limit_call"] == (context, "stayturgid")
    assert seen["secretspec_args"] == ("ansible-playbook", str(vd.PLAYBOOK), "-l", "stayturgid")
    assert seen["cmd"] == ["sudo-secretspec", "run", "--", "ansible-playbook", str(vd.PLAYBOOK), "-l", "stayturgid"]


@pytest.mark.parametrize("failing_step", ["resolve_ansible_context", "require_limit_hosts", "resolved_env"])
def test_ansible_config_error_returns_2_without_running(tmp_path: Path, monkeypatch, capsys, failing_step: str) -> None:
    context = _fake_context(tmp_path)

    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", lambda _ctx, _limit: ["oneui-device"])
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})

    def raise_config_error(*_args: object, **_kwargs: object) -> None:
        raise AnsibleConfigError("bad site config")

    monkeypatch.setattr(vd, failing_step, raise_config_error)
    monkeypatch.setattr(vd, "secretspec_run", lambda *_a: pytest.fail("must not build command"))
    monkeypatch.setattr(vd.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert vd.main(["--host", "oneui-device"]) == 2
    err = capsys.readouterr().err
    assert "ERROR: bad site config" in err
    assert "Traceback" not in err


def test_boundary_unavailable_returns_2_without_running(tmp_path: Path, monkeypatch, capsys) -> None:
    context = _fake_context(tmp_path)
    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", lambda _ctx, _limit: ["oneui-device"])
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})

    def raise_boundary(*_args: str) -> list[str]:
        raise BoundaryUnavailable("sudo-secretspec missing on provisioned host")

    monkeypatch.setattr(vd, "secretspec_run", raise_boundary)
    monkeypatch.setattr(vd.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert vd.main(["--host", "oneui-device"]) == 2
    err = capsys.readouterr().err
    assert "ERROR: sudo-secretspec missing on provisioned host" in err
    assert "Traceback" not in err


def test_timeout_expired_returns_124_with_clear_error(tmp_path: Path, monkeypatch, capsys) -> None:
    context = _fake_context(tmp_path)
    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", lambda _ctx, _limit: ["oneui-device"])
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(vd, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])

    def raise_timeout(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=vd.VERIFY_DRIFT_TIMEOUT_SEC)

    monkeypatch.setattr(vd.subprocess, "run", raise_timeout)

    assert vd.main(["--host", "oneui-device"]) == 124
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert f"{vd.VERIFY_DRIFT_TIMEOUT_SEC}s" in err
    assert "Traceback" not in err


def test_os_error_returns_1_with_clear_error(tmp_path: Path, monkeypatch, capsys) -> None:
    context = _fake_context(tmp_path)
    monkeypatch.setattr(vd, "resolve_ansible_context", lambda _repo: context)
    monkeypatch.setattr(vd, "require_limit_hosts", lambda _ctx, _limit: ["oneui-device"])
    monkeypatch.setattr(vd, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(vd, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])

    def raise_not_found(*_args: object, **_kwargs: object) -> SimpleNamespace:
        raise FileNotFoundError("No such file or directory: 'sudo-secretspec'")

    monkeypatch.setattr(vd.subprocess, "run", raise_not_found)

    assert vd.main(["--host", "oneui-device"]) == 1
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert "sudo-secretspec" in err
    assert "Traceback" not in err
