"""Tests for direct just-recipe Ansible execution through the site resolver."""

import os
import select
import signal
import subprocess
import sys
from types import SimpleNamespace

import ansible_exec as ae
import pytest
import secretspec_exec
from ansible_context import AnsibleContext


def _stub_context(monkeypatch, tmp_path, env=None):
    context = AnsibleContext(
        config=tmp_path / "ansible.cfg",
        inventory=tmp_path / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="ANSIBLE_CONFIG",
    )
    monkeypatch.setattr(ae, "resolve_ansible_context", lambda repo, *a, **k: context)
    monkeypatch.setattr(ae, "require_inventory", lambda selected: None)
    monkeypatch.setattr(ae, "require_fresh_checkout", lambda repo, *a, **k: None)
    monkeypatch.setattr(ae, "resolved_env", lambda repo: dict(env or {}))
    return context


def test_ansible_exec_delegates_env_to_resolved_env(monkeypatch, tmp_path):
    monkeypatch.delenv("STAYTURGID_ANSIBLE_TIMEOUT", raising=False)
    context = AnsibleContext(
        config=tmp_path / "ansible.cfg",
        inventory=tmp_path / "inventory" / "hosts.yml",
        collections_path=tmp_path / "collections",
        source="ANSIBLE_CONFIG",
    )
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

    class FakeProc:
        pid = 12345
        returncode = 0

        def communicate(self, timeout=None):
            seen["timeout"] = timeout
            return (None, None)

    def fake_popen(command, **kwargs):
        seen["command"] = command
        seen["env"] = kwargs["env"]
        seen["cwd"] = kwargs["cwd"]
        seen["start_new_session"] = kwargs.get("start_new_session")
        return FakeProc()

    monkeypatch.setattr(ae.subprocess, "Popen", fake_popen)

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
    assert seen["start_new_session"] is True
    assert seen["timeout"] == ae.DEFAULT_ANSIBLE_TIMEOUT_SECONDS


def test_ansible_exec_returns_124_and_terminates_process_group_on_timeout(monkeypatch, tmp_path, capsys):
    _stub_context(monkeypatch, tmp_path)
    monkeypatch.setenv("STAYTURGID_ANSIBLE_TIMEOUT", "42")

    signals = []
    reaped = False

    class FakeProc:
        pid = 4242
        returncode = None

        def communicate(self, timeout=None):
            raise ae.subprocess.TimeoutExpired("ansible-playbook", timeout)

        def poll(self):
            nonlocal reaped
            if (self.pid, signal.SIGTERM) in signals:
                self.returncode = -signal.SIGTERM
                reaped = True
            return self.returncode

        def wait(self, timeout=None):
            return self.poll()

    def fake_killpg(pid, sig):
        signals.append((pid, sig))
        if sig == 0 and reaped:
            raise ProcessLookupError

    monkeypatch.setattr(ae.subprocess, "Popen", lambda *a, **k: FakeProc())
    monkeypatch.setattr(ae.os, "killpg", fake_killpg)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 124
    assert signals == [(4242, signal.SIGTERM), (4242, 0)]
    assert reaped is True
    assert "timed out after 42s" in capsys.readouterr().err


def test_ansible_exec_escalates_to_sigkill_on_timeout(monkeypatch, tmp_path, capsys):
    _stub_context(monkeypatch, tmp_path)
    monkeypatch.setenv("STAYTURGID_ANSIBLE_TIMEOUT", "42")

    signals = []
    reaped = False

    class StubbornProc:
        pid = 5151
        returncode = None

        def communicate(self, timeout=None):
            raise ae.subprocess.TimeoutExpired("ansible-playbook", timeout)

        def poll(self):
            nonlocal reaped
            if (self.pid, signal.SIGKILL) in signals:
                self.returncode = -signal.SIGKILL
                reaped = True
            return self.returncode

        def wait(self, timeout=None):
            return self.poll()

    def fake_killpg(pid, sig):
        signals.append((pid, sig))
        if sig == 0 and (pid, signal.SIGKILL) in signals:
            raise ProcessLookupError

    ticks = iter((0.0, 6.0, 10.0, 10.0))
    monkeypatch.setattr(ae, "time", SimpleNamespace(monotonic=ticks.__next__, sleep=lambda _s: None))
    monkeypatch.setattr(ae.subprocess, "Popen", lambda *a, **k: StubbornProc())
    monkeypatch.setattr(ae.os, "killpg", fake_killpg)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 124
    assert signals == [(5151, signal.SIGTERM), (5151, 0), (5151, signal.SIGKILL), (5151, 0)]
    assert reaped is True
    assert "timed out after 42s" in capsys.readouterr().err


def test_ansible_exec_timeout_ignores_process_lookup_error_and_reaps(monkeypatch, tmp_path, capsys):
    _stub_context(monkeypatch, tmp_path)
    monkeypatch.setenv("STAYTURGID_ANSIBLE_TIMEOUT", "10")

    waited = False

    class ExitingProc:
        pid = 6161
        returncode = None

        def communicate(self, timeout=None):
            raise ae.subprocess.TimeoutExpired("ansible-playbook", timeout)

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            nonlocal waited
            waited = True
            self.returncode = 0
            return 0

    def fake_killpg(pid, sig):
        raise ProcessLookupError

    monkeypatch.setattr(ae.subprocess, "Popen", lambda *a, **k: ExitingProc())
    monkeypatch.setattr(ae.os, "killpg", fake_killpg)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 124
    assert waited is True
    assert "timed out after 10s" in capsys.readouterr().err


def test_ansible_exec_timeout_kills_real_process_group_including_grandchild(monkeypatch, tmp_path, capsys):
    _stub_context(monkeypatch, tmp_path)
    # Leader exits on SIGTERM, while a grandchild in the same process group
    # ignores SIGTERM. Process-group cleanup must escalate to SIGKILL so the
    # grandchild cannot outlive the timed-out wrapper.
    grandchild_code = (
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)"
    )
    leader_code = (
        "import subprocess, sys, time; "
        f"child = subprocess.Popen([sys.executable, '-c', {grandchild_code!r}], stdout=subprocess.PIPE, text=True); "
        "assert child.stdout.readline() == 'ready\\n'; "
        "print(child.pid, flush=True); "
        "time.sleep(60)"
    )

    with subprocess.Popen(
        [sys.executable, "-c", leader_code],
        start_new_session=True,
        stdout=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            assert proc.stdout is not None
            assert select.select([proc.stdout], [], [], 5)[0]
            grandchild_pid = int(proc.stdout.readline().strip())
            os.kill(grandchild_pid, 0)

            monkeypatch.setattr(ae, "_ansible_timeout", lambda: 0.1)
            monkeypatch.setattr(ae, "TERM_GRACE_SECONDS", 0.2)
            monkeypatch.setattr(ae, "KILL_GRACE_SECONDS", 2.0)
            monkeypatch.setattr(ae.subprocess, "Popen", lambda *a, **k: proc)

            rc = ae.main(["ansible-playbook", "ansible/playbooks/site.yml"])

            assert rc == 124
            assert proc.returncode is not None
            with pytest.raises(ProcessLookupError):
                os.kill(grandchild_pid, 0)
            assert "timed out after 0.1s" in capsys.readouterr().err
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if proc.returncode is None:
                proc.wait(timeout=5)


def test_ansible_exec_terminates_process_group_on_keyboard_interrupt(monkeypatch, tmp_path):
    _stub_context(monkeypatch, tmp_path)

    signals = []
    reaped = False

    class InterruptibleProc:
        pid = 7171
        returncode = None

        def communicate(self, timeout=None):
            raise KeyboardInterrupt

        def poll(self):
            nonlocal reaped
            if (self.pid, signal.SIGTERM) in signals:
                self.returncode = -signal.SIGTERM
                reaped = True
            return self.returncode

        def wait(self, timeout=None):
            return self.poll()

    def fake_killpg(pid, sig):
        signals.append((pid, sig))
        if sig == 0 and reaped:
            raise ProcessLookupError

    monkeypatch.setattr(ae.subprocess, "Popen", lambda *a, **k: InterruptibleProc())
    monkeypatch.setattr(ae.os, "killpg", fake_killpg)

    with pytest.raises(KeyboardInterrupt):
        ae.main(["ansible-playbook", "ansible/playbooks/site.yml"])

    assert signals == [(7171, signal.SIGTERM), (7171, 0)]
    assert reaped is True


def test_ansible_exec_second_keyboard_interrupt_escalates_to_sigkill(monkeypatch, tmp_path):
    _stub_context(monkeypatch, tmp_path)

    signals = []
    reaped = False

    class StubbornProc:
        pid = 8181
        returncode = None

        def communicate(self, timeout=None):
            raise KeyboardInterrupt

        def poll(self):
            nonlocal reaped
            if (self.pid, signal.SIGKILL) in signals:
                self.returncode = -signal.SIGKILL
                reaped = True
            return self.returncode

        def wait(self, timeout=None):
            return self.poll()

    def fake_killpg(pid, sig):
        signals.append((pid, sig))
        if sig == 0 and (pid, signal.SIGKILL) in signals:
            raise ProcessLookupError

    def interrupt_sleep(_seconds):
        raise KeyboardInterrupt

    ticks = iter((0.0, 0.1, 1.0, 1.0))
    monkeypatch.setattr(ae, "time", SimpleNamespace(monotonic=ticks.__next__, sleep=interrupt_sleep))
    monkeypatch.setattr(ae.subprocess, "Popen", lambda *a, **k: StubbornProc())
    monkeypatch.setattr(ae.os, "killpg", fake_killpg)

    with pytest.raises(KeyboardInterrupt):
        ae.main(["ansible-playbook", "ansible/playbooks/site.yml"])

    assert signals == [(8181, signal.SIGTERM), (8181, 0), (8181, signal.SIGKILL), (8181, 0)]
    assert reaped is True


def test_ansible_exec_returns_127_when_command_missing(monkeypatch, tmp_path, capsys):
    _stub_context(monkeypatch, tmp_path)

    def fake_popen(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(ae.subprocess, "Popen", fake_popen)

    assert ae.main(["ansible-playbook", "ansible/playbooks/site.yml"]) == 127
    assert "not found" in capsys.readouterr().err
