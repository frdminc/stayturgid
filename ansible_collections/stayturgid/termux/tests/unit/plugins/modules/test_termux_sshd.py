"""Unit tests for termux_sshd module."""

import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "plugins", "modules"))

import termux_sshd as mod


def test_apply_config_replaces_existing():
    text = "Port 8022\n#PerSourcePenalties yes\n"
    out = mod.apply_config(text, {"PerSourcePenalties": "no"})
    assert "PerSourcePenalties no" in out
    assert "PerSourcePenalties yes" not in out


def run_module(mocker, args, tmp_path, monkeypatch):
    prefix = tmp_path / "termux"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "etc" / "ssh").mkdir(parents=True)
    sshd_config = prefix / "etc" / "ssh" / "sshd_config"
    sshd_config.write_text("Port 8022\n")
    sshd_bin = prefix / "bin" / "sshd"
    sshd_bin.write_text("#!/bin/sh\nexit 0\n")
    sshd_bin.chmod(0o755)
    bash_bin = prefix / "bin" / "bash"
    bash_bin.write_text("#!/bin/sh\nexit 0\n")
    bash_bin.chmod(0o755)

    args = dict(args)
    args.setdefault("termux_prefix", str(prefix))

    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured = {}

    def fake_run_command(self, cmd, *a, **kw):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "sshd -t" in joined:
            return (0, "", "")
        return (0, "", "")

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.fail_json",
        lambda self, **kw: (_ for _ in ()).throw(SystemExit(1)),
    )

    with pytest.raises(SystemExit):
        mod.main()
    return captured


def test_termux_sshd_updates_config(mocker, tmp_path, monkeypatch):
    out = run_module(
        mocker,
        dict(
            config={"PerSourcePenalties": "no"},
            restart_on_change=False,
        ),
        tmp_path,
        monkeypatch,
    )
    assert out["config_changed"] is True
    assert out["changed"] is True


def test_ensure_running_removes_down_file(mocker, tmp_path, monkeypatch):
    """A stale 'down' file in the runsv service dir must be removed."""
    prefix = tmp_path / "termux"
    (prefix / "var" / "service" / "sshd").mkdir(parents=True)
    down_file = prefix / "var" / "service" / "sshd" / "down"
    down_file.write_text("")

    out = run_module(
        mocker,
        dict(ensure_running=True, restart_on_change=False),
        tmp_path,
        monkeypatch,
    )
    assert out["down_removed"] is True
    assert out["changed"] is True
    assert not down_file.exists()


def test_ensure_running_noop_when_no_down(mocker, tmp_path, monkeypatch):
    """No-op when the down file doesn't exist."""
    out = run_module(
        mocker,
        dict(ensure_running=True, restart_on_change=False),
        tmp_path,
        monkeypatch,
    )
    assert out["down_removed"] is False
    assert out["changed"] is False


def test_ensure_running_disabled(mocker, tmp_path, monkeypatch):
    """When ensure_running=false, leave the down file alone."""
    prefix = tmp_path / "termux"
    (prefix / "var" / "service" / "sshd").mkdir(parents=True)
    down_file = prefix / "var" / "service" / "sshd" / "down"
    down_file.write_text("")

    out = run_module(
        mocker,
        dict(ensure_running=False, restart_on_change=False),
        tmp_path,
        monkeypatch,
    )
    assert out["down_removed"] is False
    assert down_file.exists()


def test_restart_on_change_quotes_prefix_and_matches_reexecd_listener(mocker, tmp_path):
    import re
    import shlex
    import subprocess

    prefix = tmp_path / "termux's dir+1"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "etc" / "ssh").mkdir(parents=True)
    (prefix / "etc" / "ssh" / "sshd_config").write_text("Port 8022\n")
    for name in ("sshd", "bash"):
        p = prefix / "bin" / name
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)

    args = {"config": {"PerSourcePenalties": "no"}, "restart_on_change": True, "termux_prefix": str(prefix)}
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    commands = []

    def fake_run_command(self, cmd, *a, **kw):
        commands.append(cmd)
        return (0, "", "")

    captured = {}
    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.exit_json",
        lambda self, **kw: (captured.update(kw), (_ for _ in ()).throw(SystemExit(0))),
    )
    mocker.patch(
        "ansible.module_utils.basic.AnsibleModule.fail_json",
        lambda self, **kw: (_ for _ in ()).throw(SystemExit(1)),
    )

    with pytest.raises(SystemExit):
        mod.main()

    assert captured["config_changed"] is True
    nohup_cmd = next(c[-1] for c in commands if isinstance(c, list) and "nohup" in c[-1])
    chk = subprocess.run(["bash", "-n"], input=nohup_cmd, text=True, capture_output=True, check=False)
    assert chk.returncode == 0, chk.stderr
    parts = shlex.split(nohup_cmd)
    inner = parts[parts.index("-c") + 1]
    inner_chk = subprocess.run(["bash", "-n"], input=inner, text=True, capture_output=True, check=False)
    assert inner_chk.returncode == 0, inner_chk.stderr
    assert "pkill -x sshd" not in inner
    expected_pkill = shlex.quote(f"{prefix}/bin/pkill")
    assert f"if [ -x {expected_pkill} ]; then {expected_pkill} -f " in inner
    assert "; else pkill -f " in inner
    inner_tokens = shlex.split(inner)
    pat = inner_tokens[inner_tokens.index("-f") + 1].rstrip(";")
    assert re.search(pat, f"{prefix}/bin/sshd -D -e")
    assert re.search(pat, "sshd -D -e")
    assert re.search(pat, f"sshd: {prefix}/bin/sshd [listener] 0 of 10-100 startups")
    assert re.search(pat, "sshd: [listener] 0 of 10-100 startups")
    assert not re.search(pat, "sshd-session: u0_a601@pts/0")
    assert not re.search(pat, "sshd: u0_a601 [priv]")
    assert not re.search(pat, "sshd: u0_a601 [net]")
    assert not re.search(pat, nohup_cmd)
