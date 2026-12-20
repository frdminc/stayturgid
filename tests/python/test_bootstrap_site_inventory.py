"""#330: the fallback bootstrap playbook runs against the resolved site overlay.

``run_bootstrap_playbook`` used to default to the product's own
``ansible/ansible.cfg`` (inventory ``hosts.yml`` exists only as ``.example``),
so ``deploy_termux.py`` / ``bootstrap_ssh.py --ansible`` matched no host.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
for _sub in ("control/lib", "control/bin"):
    if str(_ROOT / _sub) not in sys.path:
        sys.path.insert(0, str(_ROOT / _sub))

import bootstrap_ssh as bs
import deploy_termux as dt
import termux_ssh_bootstrap as boot
from ansible_context import AnsibleConfigError, AnsibleContext
from secretspec_exec import BoundaryUnavailable


def _site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    (site / "inventory").mkdir(parents=True)
    config = site / "ansible.cfg"
    config.write_text(
        "[defaults]\ninventory = inventory/hosts.yml\ncollections_path = site-collections\n",
        encoding="utf-8",
    )
    (site / "inventory" / "hosts.yml").write_text(
        "all:\n  hosts:\n    oneui-device:\n",
        encoding="utf-8",
    )
    return config


def _context(config: Path) -> AnsibleContext:
    return AnsibleContext(
        config=config,
        inventory=config.parent / "inventory" / "hosts.yml",
        collections_path=config.parent / "site-collections",
        source="ANSIBLE_CONFIG",
    )


@pytest.fixture
def recorded(monkeypatch):
    calls: list[tuple[list[str], dict]] = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), kwargs))
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: list(argv))
    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    return calls


def _playbook_call(calls):
    found = [(c, k) for c, k in calls if c and c[0] == "ansible-playbook"]
    assert len(found) == 1
    return found[0]


def test_passed_context_pins_playbook_env_and_collections(tmp_path, recorded) -> None:
    config = _site(tmp_path)
    context = _context(config)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 0
    cmd, kwargs = _playbook_call(recorded)
    assert kwargs["env"]["ANSIBLE_CONFIG"] == str(config)
    assert kwargs["env"]["ANSIBLE_CONFIG"] != str(_ROOT / "ansible" / "ansible.cfg")
    assert cmd[-2:] == ["--limit", "oneui-device"]
    assert ["-i", str(context.inventory)] == cmd[cmd.index("-i") : cmd.index("-i") + 2]
    galaxy = next(c for c, _ in recorded if c[0] == "ansible-galaxy")
    assert galaxy[galaxy.index("-p") + 1] == str(context.collections_path)


def test_without_context_resolves_site_from_environment(tmp_path, monkeypatch, recorded) -> None:
    config = _site(tmp_path)
    monkeypatch.setenv("ANSIBLE_CONFIG", str(config))
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"]) == 0
    _, kwargs = _playbook_call(recorded)
    assert kwargs["env"]["ANSIBLE_CONFIG"] == str(config.resolve())
    galaxy = next(c for c, _ in recorded if c[0] == "ansible-galaxy")
    assert galaxy[galaxy.index("-p") + 1] == str((config.parent / "site-collections").resolve())


def test_unresolvable_site_raises_before_any_subprocess(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ANSIBLE_CONFIG", str(tmp_path / "missing.cfg"))
    monkeypatch.setattr(boot.subprocess, "run", lambda *a, **k: pytest.fail("nothing may run blind"))
    with pytest.raises(AnsibleConfigError, match="missing"):
        boot.run_bootstrap_playbook(_ROOT, ["oneui-device"])


def test_zero_host_limit_raises_before_any_subprocess(tmp_path, monkeypatch) -> None:
    context = _context(_site(tmp_path))

    def zero(ctx, limit):
        raise AnsibleConfigError(f"Limit '{limit}' matches zero hosts")

    monkeypatch.setattr(boot, "require_limit_hosts", zero)
    monkeypatch.setattr(boot.subprocess, "run", lambda *a, **k: pytest.fail("nothing may run on zero hosts"))
    with pytest.raises(AnsibleConfigError, match="zero hosts"):
        boot.run_bootstrap_playbook(_ROOT, ["no-such-host"], context=context)


@pytest.mark.parametrize("hosts", [[], [""], [" "], [","], ["a,b"], ["--version"], ["-h"], ["oneui-*"], ["a b"]])
def test_blank_or_pattern_hosts_never_reach_a_subprocess(tmp_path, monkeypatch, hosts) -> None:
    """An empty/comma limit makes Ansible target every host (adversary M1)."""
    context = _context(_site(tmp_path))
    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: pytest.fail("not a host name"))
    monkeypatch.setattr(boot.subprocess, "run", lambda *a, **k: pytest.fail("nothing may run"))
    with pytest.raises(AnsibleConfigError):
        boot.run_bootstrap_playbook(_ROOT, hosts, context=context)


def test_host_must_be_exactly_one_member_of_the_bootstrap_group(tmp_path, monkeypatch) -> None:
    context = _context(_site(tmp_path))
    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: ["oneui-device", "other"])
    monkeypatch.setattr(boot.subprocess, "run", lambda *a, **k: pytest.fail("nothing may run"))
    with pytest.raises(AnsibleConfigError, match="not exactly one host"):
        boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context)


def test_real_ansible_refuses_host_outside_stayturgid_group(tmp_path, monkeypatch) -> None:
    ansible = Path(sys.executable).parent / "ansible"
    if not ansible.exists():
        pytest.skip("ansible not installed in this interpreter's environment")
    monkeypatch.setenv("PATH", f"{ansible.parent}:{os.environ['PATH']}")
    monkeypatch.setenv("LC_ALL", "en_US.UTF-8")  # ansible refuses a non-UTF-8 locale
    site = tmp_path / "site"
    (site / "inventory").mkdir(parents=True)
    (site / "inventory" / "hosts.yml").write_text(
        "all:\n  children:\n    stayturgid:\n      hosts:\n        oneui-device:\n"
        "    other:\n      hosts:\n        mac:\n",
        encoding="utf-8",
    )
    config = site / "ansible.cfg"
    config.write_text("[defaults]\ninventory = inventory/hosts.yml\n", encoding="utf-8")
    context = _context(config)
    boot._require_exact_hosts(context, ["oneui-device"])
    with pytest.raises(AnsibleConfigError):
        boot._require_exact_hosts(context, ["mac"])
    with pytest.raises(AnsibleConfigError):
        boot._require_exact_hosts(context, ["all"])


def test_bootstrap_ssh_ansible_passes_resolved_context(tmp_path, monkeypatch) -> None:
    config = _site(tmp_path)
    monkeypatch.setenv("ANSIBLE_CONFIG", str(config))
    seen = {}

    def fake_playbook(repo_root, hosts, **kwargs):
        seen["kwargs"] = kwargs
        return 0

    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", fake_playbook)
    assert bs.main(["--ansible", "--no-tailscale-verify", "oneui-device"]) == 0
    assert seen["kwargs"]["context"].config == config.resolve()


def test_bootstrap_ssh_ansible_bad_site_exits_2(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("ANSIBLE_CONFIG", str(tmp_path / "missing.cfg"))
    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", lambda *a, **k: pytest.fail("must not run"))
    assert bs.main(["--ansible", "oneui-device"]) == 2
    assert "missing.cfg" in capsys.readouterr().err


def test_deploy_termux_bootstrap_fallback_passes_resolved_context(tmp_path, monkeypatch) -> None:
    config = _site(tmp_path)
    monkeypatch.setenv("ANSIBLE_CONFIG", str(config))
    monkeypatch.setattr(dt, "require_limit_hosts", lambda ctx, limit: ["oneui-device"])
    monkeypatch.setattr(dt, "require_fresh_checkout", lambda root, *a, **k: None)
    monkeypatch.setattr(dt.shutil, "which", lambda _name: "/usr/bin/x")
    monkeypatch.setattr(dt, "ssh_target", lambda h: h)
    reachable = iter([False, True])
    monkeypatch.setattr(dt, "verify_ssh", lambda _t: next(reachable))
    seen = {}

    def fake_playbook(repo_root, hosts, **kwargs):
        seen["hosts"] = hosts
        seen["context"] = kwargs.get("context")
        return 0

    monkeypatch.setattr(dt.boot, "run_bootstrap_playbook", fake_playbook)
    monkeypatch.setattr(dt.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 0})())
    assert dt.main(["oneui-device"]) == 0
    assert seen["hosts"] == ["oneui-device"]
    assert seen["context"] is not None
    assert seen["context"].config == config.resolve()


def test_run_bootstrap_playbook_passes_timeouts_and_shallow_copies_env(tmp_path, monkeypatch, recorded) -> None:
    config = _site(tmp_path)
    context = _context(config)
    source_env = {"ANSIBLE_CONFIG": str(config), "SENTINEL": "keep"}
    monkeypatch.setattr(boot, "resolved_env", lambda repo_root, context=None: source_env)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 0
    _, galaxy_kwargs = next((c, k) for c, k in recorded if c[0] == "ansible-galaxy")
    _, playbook_kwargs = _playbook_call(recorded)
    assert galaxy_kwargs["timeout"] == boot.BOOTSTRAP_GALAXY_TIMEOUT_SEC
    assert playbook_kwargs["timeout"] == boot.BOOTSTRAP_PLAYBOOK_TIMEOUT_SEC
    assert playbook_kwargs["check"] is False
    assert playbook_kwargs["env"] == source_env
    assert playbook_kwargs["env"] is not source_env


def test_run_bootstrap_playbook_galaxy_timeout_returns_124(tmp_path, monkeypatch, capsys) -> None:
    context = _context(_site(tmp_path))
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: pytest.fail("must not run after galaxy timeout"))
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 124
    assert len(calls) == 1 and calls[0][0] == "ansible-galaxy"
    assert (
        capsys.readouterr().err == f"ERROR: ansible-galaxy did not finish within {boot.BOOTSTRAP_GALAXY_TIMEOUT_SEC}s\n"
    )


def test_run_bootstrap_playbook_galaxy_oserror_returns_1(tmp_path, monkeypatch, capsys) -> None:
    context = _context(_site(tmp_path))
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        raise OSError("galaxy not found")

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: pytest.fail("must not run after galaxy OSError"))
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 1
    assert len(calls) == 1 and calls[0][0] == "ansible-galaxy"
    assert capsys.readouterr().err == "ERROR: failed to run ansible-galaxy: galaxy not found\n"


def test_run_bootstrap_playbook_galaxy_called_process_error_propagates(tmp_path, monkeypatch) -> None:
    context = _context(_site(tmp_path))

    def fake_run(cmd, **kwargs):
        raise subprocess.CalledProcessError(2, cmd)

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: pytest.fail("must not run after galaxy failure"))
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    with pytest.raises(subprocess.CalledProcessError):
        boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context)


def test_run_bootstrap_playbook_playbook_timeout_returns_124(tmp_path, monkeypatch, capsys) -> None:
    context = _context(_site(tmp_path))

    def fake_run(cmd, **kwargs):
        if cmd[0] == "ansible-galaxy":
            return type("R", (), {"returncode": 0})()
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: list(argv))
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 124
    assert (
        capsys.readouterr().err
        == f"ERROR: bootstrap.yml did not finish within {boot.BOOTSTRAP_PLAYBOOK_TIMEOUT_SEC}s\n"
    )


def test_run_bootstrap_playbook_playbook_oserror_returns_1(tmp_path, monkeypatch, capsys) -> None:
    context = _context(_site(tmp_path))

    def fake_run(cmd, **kwargs):
        if cmd[0] == "ansible-galaxy":
            return type("R", (), {"returncode": 0})()
        raise OSError("permission denied")

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: ["sudo-secretspec", *argv])
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 1
    assert capsys.readouterr().err == "ERROR: failed to run sudo-secretspec: permission denied\n"


def test_run_bootstrap_playbook_playbook_oserror_empty_command_fallback(tmp_path, monkeypatch, capsys) -> None:
    context = _context(_site(tmp_path))

    def fake_run(cmd, **kwargs):
        if cmd and cmd[0] == "ansible-galaxy":
            return type("R", (), {"returncode": 0})()
        cmd.clear()
        raise OSError("exec failed")

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", lambda *argv: list(argv))
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    assert boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context) == 1
    assert capsys.readouterr().err == "ERROR: failed to run ansible-playbook: exec failed\n"


@pytest.mark.parametrize("exc", [BoundaryUnavailable("broker down"), ValueError("bad selector")])
def test_run_bootstrap_playbook_propagates_secretspec_errors(tmp_path, monkeypatch, exc) -> None:
    context = _context(_site(tmp_path))
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return type("R", (), {"returncode": 0})()

    def raise_exc(*_argv):
        raise exc

    monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: [limit.split("&")[-1]])
    monkeypatch.setattr(boot, "secretspec_run", raise_exc)
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    with pytest.raises(type(exc), match=str(exc)):
        boot.run_bootstrap_playbook(_ROOT, ["oneui-device"], context=context)
    assert len(calls) == 1 and calls[0][0] == "ansible-galaxy"
