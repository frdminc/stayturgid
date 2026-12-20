"""Unit tests for control/bin/deploy_termux.py."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import deploy_termux as dt
import pytest
from ansible_context import AnsibleContext
from secretspec_exec import BoundaryUnavailable


def _fake_context(tmp_path: Path) -> AnsibleContext:
    return AnsibleContext(
        config=tmp_path / "ansible.cfg",
        inventory=tmp_path / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="ANSIBLE_CONFIG",
    )


def _setup_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AnsibleContext:
    context = _fake_context(tmp_path)
    monkeypatch.setattr(dt.shutil, "which", lambda _name: "/usr/bin/tool")
    monkeypatch.setattr(
        dt,
        "resolve_ansible_context",
        lambda repo: context if repo == dt.REPO_ROOT else pytest.fail("unexpected repo root"),
    )
    monkeypatch.setattr(dt, "require_limit_hosts", lambda _ctx, _limit: ["oneui-device"])
    monkeypatch.setattr(dt, "require_fresh_checkout", lambda _repo: None)
    monkeypatch.setattr(dt, "ssh_target", lambda host: host)
    return context


def test_ssh_target_uses_resolved_alias_or_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dt.ac, "resolve_ssh", lambda _host: "phone-alias")
    assert dt.ssh_target("oneui-device") == "phone-alias"

    monkeypatch.setattr(dt.ac, "resolve_ssh", lambda _host: "")
    assert dt.ssh_target("oneui-device") == "oneui-device"


def test_verify_ssh_success_passes_opts_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="termux_ssh_ok\n")

    monkeypatch.setattr(dt.subprocess, "run", fake_run)

    assert dt.verify_ssh("phone-alias") is True
    assert seen["cmd"] == ["ssh", *dt.SSH_OPTS, "phone-alias", "echo termux_ssh_ok"]
    assert seen["kwargs"] == {
        "capture_output": True,
        "text": True,
        "timeout": dt.VERIFY_SSH_TIMEOUT_SEC,
        "check": False,
    }


@pytest.mark.parametrize(
    ("returncode", "stdout"),
    [
        (255, "termux_ssh_ok\n"),
        (0, "unexpected output\n"),
        (0, ""),
    ],
)
def test_verify_ssh_failure_results_return_false(monkeypatch: pytest.MonkeyPatch, returncode: int, stdout: str) -> None:
    monkeypatch.setattr(
        dt.subprocess,
        "run",
        lambda *_a, **_k: SimpleNamespace(returncode=returncode, stdout=stdout),
    )

    assert dt.verify_ssh("phone-alias") is False


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["ssh"], timeout=dt.VERIFY_SSH_TIMEOUT_SEC),
        OSError("ssh not executable"),
    ],
)
def test_verify_ssh_timeout_and_oserror_return_false(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], exc: Exception
) -> None:
    def raise_exc(*_a: object, **_k: object) -> SimpleNamespace:
        raise exc

    monkeypatch.setattr(dt.subprocess, "run", raise_exc)

    assert dt.verify_ssh("phone-alias") is False
    err = capsys.readouterr().err
    assert "WARNING: SSH probe to phone-alias failed:" in err
    assert str(exc) in err


@pytest.mark.parametrize("missing", ["ansible-playbook", "ansible-galaxy", "secretspec"])
def test_missing_required_binary_returns_1_without_resolving_context(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    monkeypatch.setattr(dt.shutil, "which", lambda name: None if name == missing else f"/usr/bin/{name}")
    monkeypatch.setattr(dt, "resolve_ansible_context", lambda _repo: pytest.fail("must not resolve context"))
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: pytest.fail("must not probe ssh"))
    monkeypatch.setattr(dt.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run subprocess"))

    assert dt.main(["oneui-device"]) == 1
    err = capsys.readouterr().err
    assert f"ERROR: {missing} not found" in err


def test_bootstrap_failure_propagates_returncode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _setup_preflight(tmp_path, monkeypatch)
    seen: dict[str, object] = {}

    def fake_bootstrap(repo_root: Path, hosts: list[str], *, context: AnsibleContext | None = None) -> int:
        seen["call"] = (repo_root, hosts, context)
        return 3

    monkeypatch.setattr(dt, "verify_ssh", lambda _t: False)
    monkeypatch.setattr(dt.boot, "run_bootstrap_playbook", fake_bootstrap)
    monkeypatch.setattr(dt.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run galaxy or playbook"))

    assert dt.main(["oneui-device"]) == 3
    assert seen["call"] == (dt.REPO_ROOT, ["oneui-device"], context)
    assert "ERROR: bootstrap playbook failed (exit 3)" in capsys.readouterr().err


def test_bootstrap_boundary_unavailable_returns_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)

    def raise_boundary(*_a: object, **_k: object) -> int:
        raise BoundaryUnavailable("sudo-secretspec missing on provisioned host")

    monkeypatch.setattr(dt, "verify_ssh", lambda _t: False)
    monkeypatch.setattr(dt.boot, "run_bootstrap_playbook", raise_boundary)
    monkeypatch.setattr(dt.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run galaxy or playbook"))

    assert dt.main(["oneui-device"]) == 2
    err = capsys.readouterr().err
    assert "ERROR: sudo-secretspec missing on provisioned host" in err
    assert "Traceback" not in err


def test_bootstrap_value_error_returns_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)

    def raise_value_error(*_a: object, **_k: object) -> int:
        raise ValueError("SECRETSPEC_FILE selects an alternate SecretSpec manifest; unset it")

    monkeypatch.setattr(dt, "verify_ssh", lambda _t: False)
    monkeypatch.setattr(dt.boot, "run_bootstrap_playbook", raise_value_error)
    monkeypatch.setattr(dt.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run galaxy or playbook"))

    assert dt.main(["oneui-device"]) == 2
    err = capsys.readouterr().err
    assert "ERROR: SECRETSPEC_FILE selects an alternate SecretSpec manifest; unset it" in err
    assert "Traceback" not in err


def test_bootstrap_succeeds_but_second_ssh_check_fails_returns_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)
    probes = iter([False, False])
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: next(probes))
    monkeypatch.setattr(dt.boot, "run_bootstrap_playbook", lambda *_a, **_k: 0)
    monkeypatch.setattr(dt.subprocess, "run", lambda *_a, **_k: pytest.fail("must not run galaxy or playbook"))

    assert dt.main(["oneui-device"]) == 1
    assert "ERROR: cannot SSH to oneui-device after bootstrap" in capsys.readouterr().err


def test_bootstrap_succeeds_and_second_ssh_ok_proceeds_to_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _setup_preflight(tmp_path, monkeypatch)
    probes = iter([False, True])
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(dt, "verify_ssh", lambda _t: next(probes))
    monkeypatch.setattr(dt.boot, "run_bootstrap_playbook", lambda *_a, **_k: 0)
    monkeypatch.setattr(dt, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(dt, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])
    monkeypatch.setattr(dt.subprocess, "run", fake_run)

    assert dt.main(["oneui-device"]) == 0
    assert len(calls) == 2
    assert calls[0][0][0] == "ansible-galaxy"
    assert calls[1][0] == [
        "sudo-secretspec",
        "run",
        "--",
        "ansible-playbook",
        str(dt.PLAYBOOK),
        "--limit",
        "oneui-device",
    ]
    assert "Done. Verify: ssh oneui-device" in capsys.readouterr().out


def test_ansible_galaxy_timeout_returns_124(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    monkeypatch.setattr(dt, "secretspec_run", lambda *_a: pytest.fail("must not build playbook command"))

    def raise_timeout(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=dt.ANSIBLE_GALAXY_TIMEOUT_SEC)

    monkeypatch.setattr(dt.subprocess, "run", raise_timeout)

    assert dt.main(["oneui-device"]) == 124
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert f"{dt.ANSIBLE_GALAXY_TIMEOUT_SEC}s" in err
    assert "Traceback" not in err


def test_ansible_galaxy_oserror_returns_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    monkeypatch.setattr(dt, "secretspec_run", lambda *_a: pytest.fail("must not build playbook command"))

    def raise_oserror(*_args: object, **_kwargs: object) -> SimpleNamespace:
        raise FileNotFoundError("No such file or directory: 'ansible-galaxy'")

    monkeypatch.setattr(dt.subprocess, "run", raise_oserror)

    assert dt.main(["oneui-device"]) == 1
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert "ansible-galaxy" in err
    assert "Traceback" not in err


def test_ansible_galaxy_called_process_error_propagates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    monkeypatch.setattr(dt, "secretspec_run", lambda *_a: pytest.fail("must not build playbook command"))

    def raise_cpe(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        raise subprocess.CalledProcessError(returncode=5, cmd=cmd)

    monkeypatch.setattr(dt.subprocess, "run", raise_cpe)

    with pytest.raises(subprocess.CalledProcessError) as exc_info:
        dt.main(["oneui-device"])
    assert exc_info.value.returncode == 5


def test_secretspec_run_boundary_unavailable_returns_2_without_playbook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(returncode=0)

    def raise_boundary(*_args: str) -> list[str]:
        raise BoundaryUnavailable("sudo-secretspec missing on provisioned host")

    monkeypatch.setattr(dt.subprocess, "run", fake_run)
    monkeypatch.setattr(dt, "secretspec_run", raise_boundary)

    assert dt.main(["oneui-device"]) == 2
    assert len(calls) == 1 and calls[0][0] == "ansible-galaxy"
    err = capsys.readouterr().err
    assert "ERROR: sudo-secretspec missing on provisioned host" in err
    assert "Traceback" not in err


def test_secretspec_run_value_error_returns_2_without_playbook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(returncode=0)

    def raise_value_error(*_args: str) -> list[str]:
        raise ValueError("only ansible-playbook is approved through the boundary")

    monkeypatch.setattr(dt.subprocess, "run", fake_run)
    monkeypatch.setattr(dt, "secretspec_run", raise_value_error)

    assert dt.main(["oneui-device"]) == 2
    assert len(calls) == 1 and calls[0][0] == "ansible-galaxy"
    err = capsys.readouterr().err
    assert "ERROR: only ansible-playbook is approved through the boundary" in err
    assert "Traceback" not in err


def test_playbook_timeout_returns_124(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    monkeypatch.setattr(dt, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(dt, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        if cmd[0] == "ansible-galaxy":
            return SimpleNamespace(returncode=0)
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=dt.DEPLOY_TERMUX_TIMEOUT_SEC)

    monkeypatch.setattr(dt.subprocess, "run", fake_run)

    assert dt.main(["oneui-device"]) == 124
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert f"{dt.DEPLOY_TERMUX_TIMEOUT_SEC}s" in err
    assert "Traceback" not in err


def test_playbook_oserror_returns_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    monkeypatch.setattr(dt, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(dt, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        if cmd[0] == "ansible-galaxy":
            return SimpleNamespace(returncode=0)
        raise FileNotFoundError("No such file or directory: 'sudo-secretspec'")

    monkeypatch.setattr(dt.subprocess, "run", fake_run)

    assert dt.main(["oneui-device"]) == 1
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert "sudo-secretspec" in err
    assert "Traceback" not in err


def test_playbook_empty_command_oserror_falls_back_to_ansible_playbook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    monkeypatch.setattr(dt, "resolved_env", lambda _repo: {"ANSIBLE_CONFIG": str(context.config)})
    monkeypatch.setattr(dt, "secretspec_run", lambda *_cmd: [])

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        if cmd and cmd[0] == "ansible-galaxy":
            return SimpleNamespace(returncode=0)
        raise OSError("empty command")

    monkeypatch.setattr(dt.subprocess, "run", fake_run)

    assert dt.main(["oneui-device"]) == 1
    err = capsys.readouterr().err
    assert "ERROR: failed to run ansible-playbook:" in err
    assert "empty command" in err
    assert "Traceback" not in err


@pytest.mark.parametrize("returncode", [0, 4])
def test_playbook_copies_env_propagates_rc_and_prints_hint_on_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], returncode: int
) -> None:
    context = _setup_preflight(tmp_path, monkeypatch)
    monkeypatch.setattr(dt, "ssh_target", lambda _host: "phone-alias")
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: True)
    original_env = {"ANSIBLE_CONFIG": str(context.config)}
    seen: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        seen.append((cmd, kwargs))
        if cmd[0] == "sudo-secretspec":
            env = kwargs["env"]
            assert isinstance(env, dict)
            env["MUTATED"] = "1"
            return SimpleNamespace(returncode=returncode)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(dt, "resolved_env", lambda _repo: original_env)
    monkeypatch.setattr(dt, "secretspec_run", lambda *cmd: ["sudo-secretspec", "run", "--", *cmd])
    monkeypatch.setattr(dt.subprocess, "run", fake_run)

    assert dt.main(["oneui-device"]) == returncode
    assert len(seen) == 2

    galaxy_cmd, galaxy_kwargs = seen[0]
    assert galaxy_cmd == [
        "ansible-galaxy",
        "collection",
        "install",
        "-r",
        str(dt.REQUIREMENTS),
        "-p",
        str(context.collections_path),
    ]
    assert galaxy_kwargs == {
        "check": True,
        "stdout": subprocess.DEVNULL,
        "cwd": dt.REPO_ROOT,
        "timeout": dt.ANSIBLE_GALAXY_TIMEOUT_SEC,
    }

    pb_cmd, pb_kwargs = seen[1]
    assert pb_cmd == ["sudo-secretspec", "run", "--", "ansible-playbook", str(dt.PLAYBOOK), "--limit", "oneui-device"]
    assert pb_kwargs["env"] is not original_env
    assert "MUTATED" not in original_env
    assert pb_kwargs["cwd"] == dt.REPO_ROOT
    assert pb_kwargs["timeout"] == dt.DEPLOY_TERMUX_TIMEOUT_SEC
    assert pb_kwargs["check"] is False

    out = capsys.readouterr().out
    if returncode == 0:
        assert "Done. Verify: ssh phone-alias '~/.stayturgid/bin/stayturgid_repair.py'" in out
    else:
        assert "Done. Verify:" not in out
