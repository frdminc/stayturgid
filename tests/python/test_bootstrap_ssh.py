"""Unit tests for control/bin/bootstrap_ssh.py CLI error handling and flags."""

from __future__ import annotations

import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parents[2]
for _sub in ("control/lib", "control/bin"):
    if str(_ROOT / _sub) not in sys.path:
        sys.path.insert(0, str(_ROOT / _sub))

import bootstrap_ssh as bs
from ansible_context import AnsibleConfigError, AnsibleContext
from secretspec_exec import BoundaryUnavailable

SCRIPT_PATH = _ROOT / "control" / "bin" / "bootstrap_ssh.py"


def _fake_context(tmp_path: Path) -> AnsibleContext:
    site = tmp_path / "site"
    return AnsibleContext(
        config=site / "ansible.cfg",
        inventory=site / "inventory" / "hosts.yml",
        collections_path=site / "collections",
        source="ANSIBLE_CONFIG",
    )


def _patch_ansible_context(monkeypatch: pytest.MonkeyPatch, context: AnsibleContext) -> list[Path]:
    seen_roots: list[Path] = []

    def fake_resolve(repo_root: Path) -> AnsibleContext:
        seen_roots.append(repo_root)
        return context

    monkeypatch.setattr(bs, "resolve_ansible_context", fake_resolve)
    return seen_roots


def test_ansible_success_verifies_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _fake_context(tmp_path)
    seen_roots = _patch_ansible_context(monkeypatch, context)
    calls: dict[str, Any] = {}

    def fake_playbook(repo_root: Path, hosts: list[str], *, context: AnsibleContext) -> int:
        calls["playbook"] = (repo_root, hosts, context)
        return 0

    verified: list[str] = []

    def fake_verify(alias: str) -> bool:
        verified.append(alias)
        return True

    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", fake_playbook)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: "ssh-" + host if host == "oneui-device" else "")
    monkeypatch.setattr(bs.boot, "verify_ssh_alias", fake_verify)

    rc = bs.main(["--ansible", "oneui-device", "stock-android-device"])

    assert rc == 0
    assert seen_roots == [bs.REPO_ROOT]
    assert calls["playbook"] == (bs.REPO_ROOT, ["oneui-device", "stock-android-device"], context)
    assert verified == ["ssh-oneui-device", "stock-android-device"]
    captured = capsys.readouterr()
    assert "OK: oneui-device" in captured.out
    assert "OK: stock-android-device" in captured.out
    assert captured.err == ""


def test_ansible_no_tailscale_verify_skips_ssh_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _fake_context(tmp_path)
    _patch_ansible_context(monkeypatch, context)
    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", lambda *a, **k: 0)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: "ssh-" + host)
    monkeypatch.setattr(bs.boot, "verify_ssh_alias", lambda _alias: pytest.fail("must not verify SSH"))

    rc = bs.main(["--ansible", "--no-tailscale-verify", "oneui-device"])

    assert rc == 0
    captured = capsys.readouterr()
    assert "OK: oneui-device" in captured.out
    assert captured.err == ""


def test_ansible_nonzero_rc_passthrough(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _fake_context(tmp_path)
    _patch_ansible_context(monkeypatch, context)
    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", lambda *a, **k: 4)
    monkeypatch.setattr(bs.boot, "verify_ssh_alias", lambda _alias: pytest.fail("must not verify SSH"))

    assert bs.main(["--ansible", "oneui-device"]) == 4
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("target", "exc", "expected_rc", "needle"),
    [
        ("resolve", AnsibleConfigError("bad site config"), 2, "ERROR: bad site config"),
        ("resolve", BoundaryUnavailable("broker missing"), 2, "ERROR: broker missing"),
        ("resolve", ValueError("invalid context"), 2, "ERROR: invalid context"),
        ("playbook", AnsibleConfigError("bad host list"), 2, "ERROR: bad host list"),
        ("playbook", BoundaryUnavailable("vault unavailable"), 2, "ERROR: vault unavailable"),
        ("playbook", ValueError("bad manifest selector"), 2, "ERROR: bad manifest selector"),
        (
            "playbook",
            subprocess.TimeoutExpired(cmd=["ansible-playbook"], timeout=120),
            124,
            "ERROR: bootstrap playbook timed out",
        ),
        (
            "playbook",
            subprocess.CalledProcessError(returncode=7, cmd=["ansible-galaxy"]),
            7,
            "ERROR: bootstrap playbook command failed",
        ),
        (
            "playbook",
            subprocess.CalledProcessError(returncode=0, cmd=["ansible-galaxy"]),
            1,
            "ERROR: bootstrap playbook command failed",
        ),
        ("playbook", OSError("ansible-playbook not found"), 1, "ERROR: bootstrap playbook failed"),
    ],
)
def test_ansible_playbook_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    target: str,
    exc: BaseException,
    expected_rc: int,
    needle: str,
) -> None:
    context = _fake_context(tmp_path)

    def raise_exc(*_a: Any, **_k: Any) -> Any:
        raise exc

    if target == "resolve":
        monkeypatch.setattr(bs, "resolve_ansible_context", raise_exc)
        monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", lambda *a, **k: pytest.fail("must not run"))
    else:
        _patch_ansible_context(monkeypatch, context)
        monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", raise_exc)

    monkeypatch.setattr(bs.boot, "verify_ssh_alias", lambda _alias: pytest.fail("must not verify SSH"))

    assert bs.main(["--ansible", "oneui-device"]) == expected_rc
    assert needle in capsys.readouterr().err


def test_ansible_verify_ssh_failures_continue_across_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _fake_context(tmp_path)
    _patch_ansible_context(monkeypatch, context)
    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", lambda *a, **k: 0)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: "ssh-" + host)
    outcomes: dict[str, Any] = {
        "ssh-host-false": False,
        "ssh-host-timeout": subprocess.TimeoutExpired(cmd=["ssh"], timeout=15),
        "ssh-host-oserror": OSError("ssh binary missing"),
        "ssh-host-ok": True,
    }
    seen: list[str] = []

    def fake_verify(alias: str) -> bool:
        seen.append(alias)
        outcome = outcomes[alias]
        if isinstance(outcome, BaseException):
            raise outcome
        return bool(outcome)

    monkeypatch.setattr(bs.boot, "verify_ssh_alias", fake_verify)

    rc = bs.main(["--ansible", "host-false", "host-timeout", "host-oserror", "host-ok"])

    assert rc == 1
    assert seen == ["ssh-host-false", "ssh-host-timeout", "ssh-host-oserror", "ssh-host-ok"]
    captured = capsys.readouterr()
    assert "FAIL: host-false — bootstrap playbook ran but SSH to ssh-host-false failed" in captured.err
    assert "FAIL: host-timeout — bootstrap playbook ran but SSH to ssh-host-timeout timed out" in captured.err
    assert (
        "FAIL: host-oserror — bootstrap playbook ran but SSH to ssh-host-oserror failed: ssh binary missing"
        in captured.err
    )
    assert "OK: host-ok" in captured.out


def test_ansible_verify_catches_boot_subprocess_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class BootTimeout(Exception):
        pass

    context = _fake_context(tmp_path)
    _patch_ansible_context(monkeypatch, context)
    monkeypatch.setattr(bs.boot, "run_bootstrap_playbook", lambda *a, **k: 0)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: host)
    monkeypatch.setattr(bs.boot, "subprocess", SimpleNamespace(TimeoutExpired=BootTimeout))

    def fake_verify(_alias: str) -> bool:
        raise BootTimeout("custom timeout")

    monkeypatch.setattr(bs.boot, "verify_ssh_alias", fake_verify)

    rc = bs.main(["--ansible", "fireos-device"])

    assert rc == 1
    assert "FAIL: fireos-device — bootstrap playbook ran but SSH to fireos-device timed out" in capsys.readouterr().err


def test_direct_mode_default_happy_path_and_alias_fallback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[str, Any, dict[str, Any]]] = []

    def fake_bootstrap(host: str, resolve_adb: Any, **kwargs: Any) -> None:
        calls.append((host, resolve_adb, kwargs))

    monkeypatch.setattr(bs.boot, "bootstrap_alias", fake_bootstrap)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: "ssh-oneui" if host == "oneui-device" else "")

    rc = bs.main(["oneui-device", "fireos-device"])

    assert rc == 0
    assert calls == [
        (
            "oneui-device",
            bs.ac.resolve_target,
            {
                "pubkey_paths": None,
                "keys_dir": None,
                "install_openssh": True,
                "forward": True,
                "verify_alias": "ssh-oneui",
            },
        ),
        (
            "fireos-device",
            bs.ac.resolve_target,
            {
                "pubkey_paths": None,
                "keys_dir": None,
                "install_openssh": True,
                "forward": True,
                "verify_alias": "fireos-device",
            },
        ),
    ]
    captured = capsys.readouterr()
    assert "OK: oneui-device" in captured.out
    assert "OK: fireos-device" in captured.out
    assert captured.err == ""


def test_direct_mode_all_cli_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    keys_dir = tmp_path / "keys"
    key_one = tmp_path / "first.pub"
    key_two = tmp_path / "second.pub"
    calls: list[tuple[str, Any, dict[str, Any]]] = []

    def fake_bootstrap(host: str, resolve_adb: Any, **kwargs: Any) -> None:
        calls.append((host, resolve_adb, kwargs))

    monkeypatch.setattr(bs.boot, "bootstrap_alias", fake_bootstrap)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: "ssh-" + host)

    rc = bs.main(
        [
            "--keys-dir",
            str(keys_dir),
            "--pubkey",
            str(key_one),
            "--pubkey",
            str(key_two),
            "--no-install-openssh",
            "--no-forward",
            "--no-tailscale-verify",
            "oneui-device",
        ]
    )

    assert rc == 0
    assert calls == [
        (
            "oneui-device",
            bs.ac.resolve_target,
            {
                "pubkey_paths": [key_one, key_two],
                "keys_dir": keys_dir,
                "install_openssh": False,
                "forward": False,
                "verify_alias": "",
            },
        ),
    ]
    assert capsys.readouterr().err == ""


def test_direct_mode_multi_host_error_resilience(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    errors: dict[str, BaseException] = {
        "host-runtime": RuntimeError("adb offline"),
        "host-value": ValueError("bad key format"),
        "host-os": OSError("adb missing"),
        "host-timeout": subprocess.TimeoutExpired(cmd=["ssh"], timeout=15),
        "host-called": subprocess.CalledProcessError(returncode=2, cmd=["adb", "forward"]),
    }
    seen: list[str] = []

    def fake_bootstrap(host: str, _resolve_adb: Any, **_kwargs: Any) -> None:
        seen.append(host)
        if host in errors:
            raise errors[host]

    monkeypatch.setattr(bs.boot, "bootstrap_alias", fake_bootstrap)
    monkeypatch.setattr(bs.ac, "resolve_ssh", lambda host: host)

    hosts = [*errors.keys(), "host-ok"]
    rc = bs.main(hosts)

    assert rc == 1
    assert seen == hosts
    captured = capsys.readouterr()
    assert "FAIL: host-runtime — adb offline" in captured.err
    assert "FAIL: host-value — bad key format" in captured.err
    assert "FAIL: host-os — adb missing" in captured.err
    assert "FAIL: host-timeout — " in captured.err
    assert "FAIL: host-called — " in captured.err
    assert "OK: host-ok" in captured.out


def test_main_keyboard_interrupt_exits_130(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def raise_interrupt(*_a: Any, **_k: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "argv", [str(SCRIPT_PATH), "oneui-device"])
    monkeypatch.setattr(bs.boot, "bootstrap_alias", raise_interrupt)

    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(SCRIPT_PATH), run_name="__main__")

    assert excinfo.value.code == 130
    assert "interrupted" in capsys.readouterr().err
