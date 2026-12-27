"""Tests for direct just-recipe Ansible execution through the site resolver."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

import ansible_exec as ae
import pytest
import secretspec_exec

import control.lib.ansible_context as ctrl_ansible_context
from control.lib.ansible_context import AnsibleConfigError, AnsibleContext
from control.lib.secretspec_exec import BoundaryUnavailable


def _make_context(tmp_path: Path) -> AnsibleContext:
    return AnsibleContext(
        config=tmp_path / "ansible.cfg",
        inventory=tmp_path / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="ANSIBLE_CONFIG",
    )


def _patch_happy_preflight(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, env: dict[str, str]) -> AnsibleContext:
    context = _make_context(tmp_path)
    monkeypatch.setattr(ae, "resolve_ansible_context", lambda repo, *a, **k: context)
    monkeypatch.setattr(ae, "require_inventory", lambda selected: None)
    monkeypatch.setattr(ae, "require_fresh_checkout", lambda repo, *a, **k: None)
    monkeypatch.setattr(ae, "resolved_env", lambda repo: env)
    return context


def test_ansible_exec_delegates_env_to_resolved_env(monkeypatch, tmp_path):
    context = _make_context(tmp_path)
    # Regression (stayturgid#85): ansible_exec must build the subprocess env via
    # resolved_env(), which pins ANSIBLE_ROLES_PATH/ANSIBLE_COLLECTIONS_PATH to
    # this checkout. resolved_env()'s composition is covered in
    # test_ansible_context.py; here we only assert the delegation. Previously
    # ansible_exec set ANSIBLE_CONFIG alone, so a site overlay whose ansible.cfg
    # omits product paths failed with "role 'control_node' was not found".
    fake_env = {
        "ANSIBLE_CONFIG": str(context.config),
        "STAYTURGID_ROOT": str(ae.REPO_ROOT),
        "ANSIBLE_ROLES_PATH": f"{ae.REPO_ROOT / 'ansible' / 'roles'}",
        "ANSIBLE_COLLECTIONS_PATH": f"{ae.REPO_ROOT / '.ansible' / 'collections'}:{ae.REPO_ROOT}",
    }
    seen = {}

    monkeypatch.setattr(ae, "resolve_ansible_context", lambda repo, *a, **k: context)
    monkeypatch.setattr(ae, "require_inventory", lambda selected: None)
    monkeypatch.setattr(ae, "require_fresh_checkout", lambda repo, *a, **k: None)
    monkeypatch.setattr(ae, "resolved_env", lambda repo: dict(fake_env))

    def fake_run(command, **kwargs):
        seen["command"] = command
        seen["env"] = kwargs["env"]
        seen["cwd"] = kwargs["cwd"]

        class Result:
            returncode = 0

        return Result()

    monkeypatch.setattr(ae.subprocess, "run", fake_run)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml", "--syntax-check"]) == 0
    assert seen["command"] == [
        secretspec_exec.BOUNDARY_BIN,
        "run",
        "--reason",
        secretspec_exec.RUN_REASON,
        "--",
        "ansible-playbook",
        "-e",
        f"stayturgid_repo_root={ae.REPO_ROOT}",
        "ansible/playbooks/site.yml",
        "--syntax-check",
    ]
    assert seen["env"] == fake_env
    assert seen["cwd"] == ae.REPO_ROOT


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["ansible"],
        ["--syntax-check"],
        ["/usr/bin/ansible-playbook", "ansible/playbooks/site.yml"],
    ],
)
def test_ansible_exec_rejects_invalid_argv_without_resolving_context(monkeypatch, capsys, argv):
    def fail(*_args, **_kwargs):
        raise AssertionError("context resolution must not run for invalid argv")

    monkeypatch.setattr(ae, "resolve_ansible_context", fail)
    monkeypatch.setattr(ae.subprocess, "run", fail)

    assert ae.main(argv) == 2
    captured = capsys.readouterr()
    assert "Usage: ansible_exec.py ansible-playbook" in captured.err


@pytest.mark.parametrize(
    "failing_step",
    [
        "resolve_ansible_context",
        "require_inventory",
        "require_fresh_checkout",
        "resolved_env",
    ],
)
def test_ansible_exec_reports_config_errors_and_exits_two(monkeypatch, tmp_path, capsys, failing_step):
    _patch_happy_preflight(monkeypatch, tmp_path, {"ANSIBLE_CONFIG": str(tmp_path / "ansible.cfg")})

    def raise_config_error(*_args, **_kwargs):
        raise AnsibleConfigError(f"boom in {failing_step}")

    def fail_unexpected(*_args, **_kwargs):
        raise AssertionError("secretspec_run and subprocess.run must not be called")

    monkeypatch.setattr(ae, failing_step, raise_config_error)
    monkeypatch.setattr(ae, "secretspec_run", fail_unexpected)
    monkeypatch.setattr(ae.subprocess, "run", fail_unexpected)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 2
    captured = capsys.readouterr()
    assert f"ERROR: boom in {failing_step}" in captured.err


@pytest.mark.parametrize(
    "exc",
    [
        BoundaryUnavailable("vault exists but sudo-secretspec is missing"),
        ValueError("alternate manifest selector rejected"),
    ],
)
def test_ansible_exec_handles_secretspec_errors_without_running_subprocess(monkeypatch, tmp_path, capsys, exc):
    _patch_happy_preflight(monkeypatch, tmp_path, {"ANSIBLE_CONFIG": str(tmp_path / "ansible.cfg")})

    def raise_boundary_error(*_args, **_kwargs):
        raise exc

    def fail_run(*_args, **_kwargs):
        raise AssertionError("subprocess.run must not be invoked")

    monkeypatch.setattr(ae, "secretspec_run", raise_boundary_error)
    monkeypatch.setattr(ae.subprocess, "run", fail_run)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 2
    captured = capsys.readouterr()
    assert f"ERROR: {exc}" in captured.err


def test_ansible_exec_file_not_found_returns_127(monkeypatch, tmp_path, capsys):
    _patch_happy_preflight(monkeypatch, tmp_path, {"ANSIBLE_CONFIG": str(tmp_path / "ansible.cfg")})

    def raise_not_found(*_args, **_kwargs):
        raise FileNotFoundError("no such file or directory")

    monkeypatch.setattr(ae.subprocess, "run", raise_not_found)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 127
    captured = capsys.readouterr()
    assert "ERROR: secretspec or ansible-playbook not found" in captured.err


def test_ansible_exec_os_error_returns_1_with_command_name(monkeypatch, tmp_path, capsys):
    _patch_happy_preflight(monkeypatch, tmp_path, {"ANSIBLE_CONFIG": str(tmp_path / "ansible.cfg")})
    monkeypatch.setattr(ae, "secretspec_run", lambda *_a: ["custom-boundary", "run"])

    def raise_permission_error(*_args, **_kwargs):
        raise PermissionError("permission denied")

    monkeypatch.setattr(ae.subprocess, "run", raise_permission_error)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 1
    captured = capsys.readouterr()
    assert "ERROR: failed to run custom-boundary:" in captured.err
    assert "permission denied" in captured.err


def test_ansible_exec_os_error_empty_command_uses_fallback_name(monkeypatch, tmp_path, capsys):
    _patch_happy_preflight(monkeypatch, tmp_path, {"ANSIBLE_CONFIG": str(tmp_path / "ansible.cfg")})
    monkeypatch.setattr(ae, "secretspec_run", lambda *_a: [])

    def raise_os_error(*_args, **_kwargs):
        raise OSError("exec failed")

    monkeypatch.setattr(ae.subprocess, "run", raise_os_error)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 1
    captured = capsys.readouterr()
    assert "ERROR: failed to run ansible-playbook: exec failed" in captured.err


def test_ansible_exec_propagates_returncode_and_shallow_copies_env(monkeypatch, tmp_path):
    fake_env = {
        "ANSIBLE_CONFIG": str(tmp_path / "ansible.cfg"),
        "STAYTURGID_ROOT": str(ae.REPO_ROOT),
    }
    _patch_happy_preflight(monkeypatch, tmp_path, fake_env)
    seen: dict[str, object] = {}

    def fake_run(command, **kwargs):
        passed_env = kwargs["env"]
        seen["env"] = passed_env
        seen["check"] = kwargs["check"]
        passed_env["MUTATED_BY_SUBPROCESS"] = "1"
        return SimpleNamespace(returncode=4)

    monkeypatch.setattr(ae.subprocess, "run", fake_run)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 4
    assert seen["check"] is False
    assert seen["env"] is not fake_env
    assert "MUTATED_BY_SUBPROCESS" not in fake_env


def test_ansible_exec_main_handles_keyboard_interrupt(monkeypatch, capsys):
    def raise_interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(ctrl_ansible_context, "resolve_ansible_context", raise_interrupt)
    monkeypatch.setattr(sys, "argv", ["ansible_exec.py", "ansible-playbook", "ansible/playbooks/site.yml"])

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(ae.__file__, run_name="__main__")

    assert excinfo.value.code == 130
    assert capsys.readouterr().err.strip() == "interrupted"
