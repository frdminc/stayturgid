"""Unit tests for termux_run_as helpers and CLI wrapper."""

import os
import subprocess
import sys

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "control", "lib")
)
_COLLECTION_UTILS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "ansible_collections",
    "stayturgid",
    "termux",
    "plugins",
    "module_utils",
)
sys.path.insert(0, _COLLECTION_UTILS)

import pytest
import termux_run_as as tr
import termux_ssh_bootstrap as boot


def test_discover_pubkey_paths_explicit(tmp_path):
    pub = tmp_path / "termux_key.pub"
    pub.write_text("ssh-ed25519 AAA test\n", encoding="utf-8")
    found = tr.discover_pubkey_paths(explicit=[str(pub)])
    assert found == [str(pub)]


def test_discover_pubkey_paths_glob(tmp_path):
    (tmp_path / "a.pub").write_text("ssh-ed25519 A a\n", encoding="utf-8")
    (tmp_path / "b.pub").write_text("ssh-ed25519 B b\n", encoding="utf-8")
    (tmp_path / "termux_key").write_text("secret\n", encoding="utf-8")
    assert len(tr.discover_pubkey_paths(keys_dir=str(tmp_path))) == 2


def test_discover_pubkey_paths_prefers_the_fleet_key_over_personal_keys(tmp_path):
    (tmp_path / "termux_key.pub").write_text("ssh-ed25519 T t\n", encoding="utf-8")
    (tmp_path / "id_ed25519_mit.pub").write_text("ssh-ed25519 M m\n", encoding="utf-8")
    (tmp_path / "id_rsa_gerrit_openafs.pub").write_text("ssh-rsa G g\n", encoding="utf-8")
    assert tr.discover_pubkey_paths(keys_dir=str(tmp_path)) == [str(tmp_path / "termux_key.pub")]


def test_read_pubkey_lines_skips_comments(tmp_path):
    pub = tmp_path / "k.pub"
    pub.write_text("# comment\nssh-ed25519 AAA one\n\nssh-ed25519 BBB two\n", encoding="utf-8")
    assert tr.read_pubkey_lines([str(pub)]) == ["ssh-ed25519 AAA one", "ssh-ed25519 BBB two"]


def test_install_keys_shell_merges_without_clobber():
    script = tr.install_keys_shell(["ssh-ed25519 AAA a@b"])
    assert "grep -qF" in script
    assert "authorized_keys" in script
    assert tr.TERMUX_HOME in script
    assert "ssh-ed25519 AAA a@b" in script
    assert "/sdcard" not in script


def test_run_as_available(monkeypatch):
    def fake_run(cmd):
        joined = " ".join(cmd)
        rc = 0 if "run-as com.termux true" in joined else 1
        return rc, "", ""

    monkeypatch.setattr(tr, "adb_cmd", lambda run_command, device, *args: fake_run(["adb"] + list(args)))
    assert tr.run_as_available(lambda c: fake_run(c), "serial") is True


def test_push_authorized_keys_runs_inline_script(monkeypatch):
    scripts = []
    monkeypatch.setattr(tr, "run_as_termux", lambda rc, dev, script: scripts.append(script) or (0, "", ""))
    monkeypatch.setattr(tr, "read_authorized_keys", lambda *_a, **_k: ([], ""))
    assert tr.push_authorized_keys(lambda c: (0, "", ""), "RFCX", ["ssh-ed25519 AAA stayturgid@test"]) is True
    assert len(scripts) == 1 and "ssh-ed25519 AAA stayturgid@test" in scripts[0]


def test_run_as_termux_quotes_script_as_single_word():
    seen = []
    tr.run_as_termux(lambda c: seen.append(c) or (0, "", ""), "S", "a\nb 'c'")
    cmd = seen[0]
    assert cmd[-3:-1] == [tr.TERMUX_BASH, "-c"]
    assert cmd[-1] == "'a\nb '\"'\"'c'\"'\"''"


def test_ensure_sshd_leaves_app_context_sshd_alone(monkeypatch):
    monkeypatch.setattr(tr, "sshd_domain", lambda *_a: "u:r:untrusted_app_27:s0:c1")
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S") is False


def test_ensure_sshd_replaces_runas_sshd(monkeypatch):
    domains = iter(["u:r:runas_app:s0:c1", "u:r:untrusted_app_27:s0:c1"])
    monkeypatch.setattr(tr, "sshd_domain", lambda *_a: next(domains))
    monkeypatch.setattr(tr, "start_sshd_from_app", lambda *_a, **_k: True)
    monkeypatch.setattr(tr, "run_as_termux", lambda *_a, **_k: (0, "", ""))
    monkeypatch.setattr(tr.time, "sleep", lambda _s: None)
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S") is True


class FakePhoneSshd:
    """run_as_termux stand-in: answers the stale check from a script of verdicts, records restarts."""

    def __init__(self, verdicts, restart_rc=0, retire_rc=0):
        self.retire_rc = retire_rc
        self.verdicts = list(verdicts)
        self.restart_rc = restart_rc
        self.restarts = 0
        self.kills = 0

    def __call__(self, run_command, device, script, *a, **k):
        if 'sv" restart sshd' in script:
            self.restarts += 1
            return self.restart_rc, "", "sv: fail: no" if self.restart_rc else ""
        if "not killing" in script:  # retire_bare_listener_script: kills the pidfile's pid only
            self.kills += 1
            return self.retire_rc, "", "pid 1 is not sshd" if self.retire_rc else ""
        out = self.verdicts.pop(0) if len(self.verdicts) > 1 else self.verdicts[0]
        return 0, out, ""


STALE_SUP = "stale deleted-exe\nsupervised=yes\n"
STALE_BARE = "stale older-than-binary\nsupervised=no\n"
FRESH = "fresh\nsupervised=yes\n"


def _right_domain(monkeypatch, phone):
    monkeypatch.setattr(tr, "sshd_domain", lambda *_a: "u:r:untrusted_app_27:s0:c1")
    monkeypatch.setattr(tr, "run_as_termux", phone)
    monkeypatch.setattr(tr.time, "sleep", lambda _s: None)


def test_ensure_sshd_restarts_a_stale_runit_listener(monkeypatch):
    phone = FakePhoneSshd([STALE_SUP, FRESH])
    _right_domain(monkeypatch, phone)
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S") is True
    assert phone.restarts == 1 and phone.kills == 0


def test_ensure_sshd_check_mode_reports_a_stale_listener_without_touching_it(monkeypatch):
    phone = FakePhoneSshd([STALE_SUP])
    _right_domain(monkeypatch, phone)
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S", check_mode=True) is True
    assert phone.restarts == 0 and phone.kills == 0


def test_ensure_sshd_leaves_a_fresh_listener_alone(monkeypatch):
    phone = FakePhoneSshd([FRESH])
    _right_domain(monkeypatch, phone)
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S") is False
    assert phone.restarts == 0 and phone.kills == 0


@pytest.mark.parametrize("output", ["unknown no-pidfile\nsupervised=yes\n", "", "garbage"])
def test_ensure_sshd_never_restarts_on_an_unknown_verdict(monkeypatch, output):
    phone = FakePhoneSshd([output])
    _right_domain(monkeypatch, phone)
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S") is False
    assert phone.restarts == 0 and phone.kills == 0


def test_ensure_sshd_a_failed_staleness_read_is_not_a_restart(monkeypatch):
    _right_domain(monkeypatch, lambda *_a, **_k: (1, "stale deleted-exe\nsupervised=yes\n", "run-as: denied"))
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S") is False


def test_ensure_sshd_retires_a_stale_bare_listener_and_types_sshd_again(monkeypatch):
    phone = FakePhoneSshd([STALE_BARE, FRESH])
    _right_domain(monkeypatch, phone)
    started = []
    monkeypatch.setattr(tr, "start_sshd_from_app", lambda *_a, **k: started.append(k) or True)
    assert tr.ensure_sshd(lambda c: (0, "", ""), "S", host="m11") is True
    assert phone.kills == 1 and phone.restarts == 0
    assert started == [{"host": "m11"}]


def test_ensure_sshd_never_types_sshd_over_a_listener_it_could_not_retire(monkeypatch):
    phone = FakePhoneSshd([STALE_BARE], retire_rc=3)
    _right_domain(monkeypatch, phone)
    monkeypatch.setattr(tr, "start_sshd_from_app", lambda *_a, **_k: pytest.fail("must not start a second sshd"))
    with pytest.raises(RuntimeError, match="could not retire"):
        tr.ensure_sshd(lambda c: (0, "", ""), "S")


def test_ensure_sshd_fails_when_the_listener_is_still_stale_after_the_restart(monkeypatch):
    phone = FakePhoneSshd([STALE_SUP])  # stays stale forever
    _right_domain(monkeypatch, phone)
    with pytest.raises(RuntimeError, match="still stale after a restart"):
        tr.ensure_sshd(lambda c: (0, "", ""), "S")
    assert phone.restarts == 1


def test_ensure_sshd_surfaces_a_failed_sv_restart(monkeypatch):
    phone = FakePhoneSshd([STALE_SUP], restart_rc=1)
    _right_domain(monkeypatch, phone)
    with pytest.raises(RuntimeError, match="sv restart sshd failed"):
        tr.ensure_sshd(lambda c: (0, "", ""), "S")


def test_bootstrap_device_requires_run_as(monkeypatch):
    monkeypatch.setattr(tr, "termux_installed", lambda *_a, **_k: True)
    monkeypatch.setattr(tr, "run_as_available", lambda *_a, **_k: False)
    try:
        tr.bootstrap_device(lambda c: (0, "", ""), "oneui-device", ["ssh-ed25519 A"])
        assert False, "expected RuntimeError"
    except RuntimeError as exc:
        assert "run-as" in str(exc)


def _fake_runner(run_log, *, ssh_fails_until=0, ss_line="LISTEN 129 128 [::]:8022 *:*"):
    """subprocess.run fake: the first `ssh_fails_until` ssh probes hang, adb ss shows a wedge."""
    ssh_calls = []

    def fake_run(cmd, **kwargs):
        run_log.append(cmd)
        if cmd[0] == "ssh":
            ssh_calls.append(cmd)
            if len(ssh_calls) <= ssh_fails_until:
                raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))
            return subprocess.CompletedProcess(cmd, 0, "termux_ssh_ok", "")
        if "ss" in cmd:
            return subprocess.CompletedProcess(cmd, 0, ss_line, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    return fake_run


def _patch_bootstrap(monkeypatch, fake_run):
    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    monkeypatch.setattr(boot, "_run_command", lambda c: (0, "", ""))
    monkeypatch.setattr(boot, "pick_private_key", lambda d: "key")
    monkeypatch.setattr(boot.tr, "bootstrap_device", lambda *a, **k: None)


def test_ssh_probe_has_hard_timeout(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["timeout"] = kwargs.get("timeout")
        return subprocess.CompletedProcess(cmd, 0, "termux_ssh_ok", "")

    monkeypatch.setattr(boot.subprocess, "run", fake_run)
    assert boot.verify_ssh_local("key")
    assert seen["timeout"] == boot.SSH_PROBE_TIMEOUT_S
    assert boot.verify_ssh_alias("host")
    assert seen["timeout"] == boot.SSH_PROBE_TIMEOUT_S


def test_is_wedged_reads_accept_queue(monkeypatch):
    wedged = "LISTEN 129 128 [::]:8022 *:*"
    healthy = "LISTEN 0 128 [::]:8022 *:*"
    other_port = "LISTEN 129 128 [::]:18022 *:*"
    for line, want in ((wedged, True), (healthy, False), (other_port, False)):
        monkeypatch.setattr(boot, "_adb_run", lambda cmd, line=line: (0, line, ""))
        assert boot.is_wedged("serial") is want


def test_wedge_recovery_is_one_shot(monkeypatch):
    run_log = []
    _patch_bootstrap(monkeypatch, _fake_runner(run_log, ssh_fails_until=1))
    monkeypatch.setattr(boot, "_adb_run", lambda cmd: (0, "LISTEN 129 128 [::]:8022 *:*", ""))

    boot.bootstrap_serial("serial", forward=True, verify_alias="", install_openssh=False)

    assert len([c for c in run_log if "force-stop" in c]) == 1
    assert len([c for c in run_log if c[0] == "ssh"]) == 2


def test_wedge_second_failure_is_reported_not_looped(monkeypatch):
    run_log = []
    _patch_bootstrap(monkeypatch, _fake_runner(run_log, ssh_fails_until=99))
    monkeypatch.setattr(boot, "_adb_run", lambda cmd: (0, "LISTEN 129 128 [::]:8022 *:*", ""))

    with pytest.raises(RuntimeError, match="wedged"):
        boot.bootstrap_serial("serial", forward=True, verify_alias="", install_openssh=False)

    assert len([c for c in run_log if "force-stop" in c]) == 1
    assert len([c for c in run_log if c[0] == "ssh"]) == 2


def test_healthy_ssh_never_force_stops(monkeypatch):
    run_log = []
    _patch_bootstrap(monkeypatch, _fake_runner(run_log))

    boot.bootstrap_serial("serial", forward=True, verify_alias="", install_openssh=False)

    assert not [c for c in run_log if "force-stop" in c]


def test_adb_run_returns_real_output(monkeypatch):
    """is_wedged reads `ss` output through _adb_run; stdout must not be discarded."""
    monkeypatch.setattr(
        boot.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "LISTEN 129 128 [::]:8022 *:*", ""),
    )
    assert boot.is_wedged("serial") is True


def test_wedge_diagnostics_are_printed_before_force_stop(monkeypatch, capsys):
    run_log = []
    _patch_bootstrap(monkeypatch, _fake_runner(run_log, ssh_fails_until=1))

    boot.bootstrap_serial("serial", forward=True, verify_alias="", install_openssh=False)

    assert "wedge-diagnostic" in capsys.readouterr().out


def test_ensure_termux_userland_noop_when_bash_present(monkeypatch):
    calls = []
    monkeypatch.setattr(tr, "adb_cmd", lambda run_command, device, *args: (calls.append(args), (0, "", ""))[1])
    assert tr.ensure_termux_userland(lambda c: (0, "", ""), "serial") is False
    assert all("start" not in args for args in calls)


def test_ensure_termux_userland_launches_termux_then_waits_for_bash(monkeypatch):
    state = {"bash": False, "started": False, "tests": 0}

    def fake_adb(run_command, device, *args):
        if args[:3] == ("shell", "am", "start"):
            state["started"] = True
            return 0, "", ""
        if "test" in args:
            state["tests"] += 1
            state["bash"] = state["started"] and state["tests"] >= 3
            return (0 if state["bash"] else 1), "", ""
        return 0, "", ""

    monkeypatch.setattr(tr, "adb_cmd", fake_adb)
    clock = iter(range(0, 1000, 5))
    assert (
        tr.ensure_termux_userland(lambda c: (0, "", ""), "serial", sleep=lambda s: None, clock=lambda: next(clock))
        is True
    )
    assert state["started"] is True


def test_ensure_termux_userland_times_out(monkeypatch):
    monkeypatch.setattr(
        tr, "adb_cmd", lambda run_command, device, *args: (1, "", "") if "test" in args else (0, "", "")
    )
    clock = iter(range(0, 10000, 100))
    with pytest.raises(RuntimeError, match="did not unpack"):
        tr.ensure_termux_userland(
            lambda c: (0, "", ""), "serial", timeout_s=300, sleep=lambda s: None, clock=lambda: next(clock)
        )


def _join(*parts):
    return "".join(parts)


def _load_ansible_module():
    import importlib
    import pathlib

    repo_root = str(pathlib.Path(__file__).resolve().parents[2])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    return importlib.import_module("ansible_collections.stayturgid.termux.plugins.modules.termux_ssh_bootstrap")


class _StubModule:
    def __init__(self, params):
        self.params = params


def _run_ansible_main(mocker, args, cmd_handler=None):
    import json

    mod = _load_ansible_module()
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    outcome = {}

    def fake_run(self, cmd, *a, **kw):
        if cmd_handler is not None:
            return cmd_handler(cmd, kw)
        joined = " ".join(cmd)
        if "pm path" in joined:
            return (0, "package:com.termux\n", "")
        if "authorized_keys" in joined and "cat" in joined:
            return (1, "", "")
        return (0, "", "")

    def fake_exit(self, **kw):
        outcome.update(kw, _failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        outcome.update(kw, _failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return outcome


class _StrSubclass(str):
    pass


@pytest.mark.parametrize(
    "device",
    [
        "RFCX12345AB",
        "EXAMPLE-SERIAL-ONEUI",
        "emulator-5554",
        "adb-RFCX123-abc._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp.",
        "Pixel 8 (2)._adb-tls-connect._tcp",
        "192.168.1.10:5555",
        "phone.tailnet.ts.net:37123",
        "[::1]:5555",
        "[fd7a:115c:a1e0::1]:8022",
    ],
)
def test_module_validate_device_accepts_valid_targets(device):
    mod = _load_ansible_module()
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        " RFCX12345AB",
        "RFCX12345AB ",
        "-s",
        "--help",
        "dev;id",
        "dev$(id)",
        "dev\nid",
        "dev\rid",
        "dev\tid",
        "dev\x00id",
        "dev\x1b[31m",
        "dev\x7f",
        "dev\x80",
        "dev\x9b31m",
        "dev\u202e",
        "dev\ud800",
        "dev\u2028",
        "dev\u2029",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:abc",
        "bad..host:5555",
        "dev..bad",
        " adb-SERIAL (2)._adb-tls-connect._tcp",
        "adb-SERIAL (2)._adb-tls-connect._tcp ",
        "Pixel 8  (2)._adb-tls-connect._tcp",
        "Pixel 8 (0)._adb-tls-connect._tcp",
        "Pixel 8 (2)._adb-tls-connect._tcp;id",
        "adb-serial..bad (2)._adb-tls-connect._tcp",
        "-adb-SERIAL (2)._adb-tls-connect._tcp",
        "a:b:c",
        "[not-ipv6]:5555",
        "[::1]:99999",
        _StrSubclass("RFCX12345AB"),
        123,
        True,
        None,
        "a" * 256,
    ],
)
def test_module_validate_device_rejects_invalid_targets(bad_device):
    mod = _load_ansible_module()
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)


@pytest.mark.parametrize("pkg", ["com.termux", "com.termux.nix", "org.example_app.v2"])
def test_module_validate_package_accepts_valid(pkg):
    mod = _load_ansible_module()
    assert mod._validate_package(pkg) == pkg


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "termux",
        "-com.termux",
        "com.termux;id",
        "com.termux/evil",
        "com.termux..evil",
        "com.termux\nid",
        "com.termux\tfoo",
        "com.termux\rfoo",
        "com.termux\x00",
        "com.123bad",
        123,
        _StrSubclass("com.termux"),
    ],
)
def test_module_validate_package_rejects_invalid(bad_pkg):
    mod = _load_ansible_module()
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


@pytest.mark.parametrize("host", [None, "m11", "s24", "phone.example.com", "10.0.0.2:5555", "::1", "[::1]:5555"])
def test_module_validate_host_accepts_valid(host):
    mod = _load_ansible_module()
    assert mod._validate_host(host) == host


@pytest.mark.parametrize("bad_host", ["", "-m11", "m11;id", "m11\n", "m11\t", "m11\r", "m11\x1b[31m", 42])
def test_module_validate_host_rejects_invalid(bad_host):
    mod = _load_ansible_module()
    with pytest.raises(ValueError):
        mod._validate_host(bad_host)


def test_module_validate_bool_requires_exact_bool():
    mod = _load_ansible_module()
    assert mod._validate_bool(True, "flag") is True
    assert mod._validate_bool(False, "flag") is False
    for bad in (0, 1, "true", None):
        with pytest.raises(ValueError):
            mod._validate_bool(bad, "flag")


def test_module_home_validation_and_tilde_expansion(tmp_path):
    from unittest.mock import patch

    mod = _load_ansible_module()
    dotdot_name = tmp_path / "a..b"
    keys = dotdot_name / ".ssh"
    keys.mkdir(parents=True)
    (keys / "termux_key.pub").write_text("ssh-ed25519 AAAAB3 test@host\n", encoding="utf-8")

    with patch.dict(os.environ, {"HOME": str(dotdot_name)}):
        stub = _StubModule({"public_keys": [], "public_key_files": [], "keys_dir": "~/.ssh"})
        assert mod.resolve_pubkey_lines(stub) == ["ssh-ed25519 AAAAB3 test@host"]

    for bad_home in (
        "relative/dir",
        " " + str(tmp_path),
        str(tmp_path) + " ",
        str(tmp_path) + "/../escape",
        str(tmp_path) + "\x1b[31m",
        str(tmp_path) + "\t",
        str(tmp_path) + "\n",
        str(tmp_path) + "\r",
        str(tmp_path) + "\u202e",
    ):
        with patch.dict(os.environ, {"HOME": bad_home}):
            stub = _StubModule({"public_keys": [], "public_key_files": [], "keys_dir": "~/.ssh"})
            with pytest.raises(ValueError):
                mod.resolve_pubkey_lines(stub)

    for bad_virtual_home in (str(tmp_path) + "\ud800", 123):
        with patch.object(mod.os, "environ", {"HOME": bad_virtual_home}):
            stub = _StubModule({"public_keys": [], "public_key_files": [], "keys_dir": "~/.ssh"})
            with pytest.raises(ValueError):
                mod.resolve_pubkey_lines(stub)

    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("HOME", None)
        stub = _StubModule({"public_keys": [], "public_key_files": [], "keys_dir": "~/.ssh"})
        with pytest.raises(ValueError):
            mod.resolve_pubkey_lines(stub)

    with pytest.raises(ValueError):
        mod._validate_and_expand_path("~otheruser/.ssh", "keys_dir")
    with pytest.raises(ValueError):
        mod._validate_and_expand_path("~//etc/passwd", "keys_dir")
    with pytest.raises(ValueError):
        mod._validate_and_expand_path(str(tmp_path) + "/../etc/passwd", "public_key_files[0]")


def test_module_safe_file_io_rejects_symlinks_fifo_oversize_and_bad_utf8(tmp_path):
    mod = _load_ansible_module()
    real_pub = tmp_path / "real.pub"
    real_pub.write_text("ssh-ed25519 AAAAB3 test@host\r\n# comment\r\n", encoding="utf-8")
    assert mod.resolve_pubkey_lines(
        _StubModule({"public_keys": [], "public_key_files": [str(real_pub)], "keys_dir": str(tmp_path)})
    ) == ["ssh-ed25519 AAAAB3 test@host"]

    # Explicit symlink target rejected.
    sym_pub = tmp_path / "sym.pub"
    sym_pub.symlink_to(real_pub)
    with pytest.raises(OSError):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [str(sym_pub)], "keys_dir": str(tmp_path)})
        )

    # Symlink keys_dir rejected.
    real_dir = tmp_path / "real_keys"
    real_dir.mkdir()
    (real_dir / "termux_key.pub").write_text("ssh-ed25519 AAAAB3 real@host\n", encoding="utf-8")
    sym_dir = tmp_path / "sym_keys"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        mod.resolve_pubkey_lines(_StubModule({"public_keys": [], "public_key_files": [], "keys_dir": str(sym_dir)}))

    # Symlink termux_key.pub inside keys_dir must fail closed and NOT fall back to other *.pub.
    mixed_dir = tmp_path / "mixed"
    mixed_dir.mkdir()
    (mixed_dir / "personal.pub").write_text("ssh-ed25519 AAAAB3 personal@host\n", encoding="utf-8")
    (mixed_dir / "termux_key.pub").symlink_to(real_pub)
    with pytest.raises(OSError):
        mod.resolve_pubkey_lines(_StubModule({"public_keys": [], "public_key_files": [], "keys_dir": str(mixed_dir)}))

    # Symlink fallback *.pub rejected.
    fallback_dir = tmp_path / "fallback"
    fallback_dir.mkdir()
    (fallback_dir / "a.pub").symlink_to(real_pub)
    with pytest.raises(OSError):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [], "keys_dir": str(fallback_dir)})
        )

    # FIFO rejected without blocking.
    fifo = tmp_path / "pipe.pub"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [str(fifo)], "keys_dir": str(tmp_path)})
        )

    # Directory passed as public_key_files rejected.
    with pytest.raises(ValueError, match="regular file"):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [str(real_dir)], "keys_dir": str(tmp_path)})
        )

    # Invalid UTF-8 rejected strictly.
    bad_utf8 = tmp_path / "bad_utf8.pub"
    bad_utf8.write_bytes(b"ssh-ed25519 AAAAB3 \xff\xfe\n")
    with pytest.raises(ValueError, match="UTF-8"):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [str(bad_utf8)], "keys_dir": str(tmp_path)})
        )

    # NUL byte rejected.
    nul_pub = tmp_path / "nul.pub"
    nul_pub.write_bytes(b"ssh-ed25519 AAAAB3 x\x00y\n")
    with pytest.raises(ValueError, match="NUL"):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [str(nul_pub)], "keys_dir": str(tmp_path)})
        )

    # Oversize file rejected.
    big_pub = tmp_path / "big.pub"
    big_pub.write_bytes(b"#" + b"a" * (mod._MAX_PUBKEY_FILE_BYTES + 16) + b"\n")
    with pytest.raises(ValueError, match="maximum size"):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [str(big_pub)], "keys_dir": str(tmp_path)})
        )

    # Missing keys_dir returns empty list.
    missing = tmp_path / "does-not-exist"
    assert (
        mod.resolve_pubkey_lines(_StubModule({"public_keys": [], "public_key_files": [], "keys_dir": str(missing)}))
        == []
    )


def test_module_safe_file_io_rejects_hardlinks(tmp_path):
    mod = _load_ansible_module()
    source_pub = tmp_path / "source.pub"
    source_pub.write_text("ssh-ed25519 AAAAB3 source@host\n", encoding="utf-8")
    hard_pub = tmp_path / "hard.pub"
    os.link(source_pub, hard_pub)

    # Hardlinked explicit public_key_files rejected (both link and original have st_nlink == 2).
    for candidate in (hard_pub, source_pub):
        with pytest.raises(ValueError, match="hardlink"):
            mod.resolve_pubkey_lines(
                _StubModule({"public_keys": [], "public_key_files": [str(candidate)], "keys_dir": str(tmp_path)})
            )

    # Hardlinked fleet termux_key.pub inside keys_dir fails closed without falling back to other *.pub.
    fleet_dir = tmp_path / "fleet_hard"
    fleet_dir.mkdir()
    (fleet_dir / "personal.pub").write_text("ssh-ed25519 AAAAB3 personal@host\n", encoding="utf-8")
    os.link(source_pub, fleet_dir / "termux_key.pub")
    with pytest.raises(ValueError, match="hardlink"):
        mod.resolve_pubkey_lines(_StubModule({"public_keys": [], "public_key_files": [], "keys_dir": str(fleet_dir)}))

    # Hardlinked fallback *.pub inside keys_dir rejected.
    fallback_dir = tmp_path / "fallback_hard"
    fallback_dir.mkdir()
    os.link(source_pub, fallback_dir / "linked.pub")
    with pytest.raises(ValueError, match="hardlink"):
        mod.resolve_pubkey_lines(
            _StubModule({"public_keys": [], "public_key_files": [], "keys_dir": str(fallback_dir)})
        )


@pytest.mark.parametrize(
    "bad_key",
    [
        "ssh-ed25519 AAAAB3\nSTAYTURGID_KEYS_EOF\nid",
        "ssh-ed25519 AAAAB3 STAYTURGID_KEYS_EOF",
        "ssh-ed25519 AAAAB3\rcomment",
        "ssh-ed25519\tAAAAB3 comment",
        "ssh-ed25519 AAAAB3\x1b[31m",
        "ssh-ed25519 AAAAB3 \u202ecomment",
        "# comment\ninjected",
        'command="id" ssh-ed25519 AAAAB3 comment',
        _join("-----BEGIN ", "OPENSSH PRI", "VATE KEY-----"),
        "ssh-ed25519 $(id) comment",
        "ssh-ed25519",
        "unknown-type AAAAB3 comment",
        123,
    ],
)
def test_module_rejects_malicious_public_keys(bad_key):
    mod = _load_ansible_module()
    with pytest.raises(ValueError):
        mod.resolve_pubkey_lines(_StubModule({"public_keys": [bad_key], "public_key_files": [], "keys_dir": "/tmp"}))


def test_module_accepts_standard_public_key_types():
    mod = _load_ansible_module()
    keys = [
        "# comment line",
        "",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyValueForUnitTestOnly user@host",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC123== rsa@host",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= ec@host",
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t sk@host",
    ]
    out = mod.resolve_pubkey_lines(_StubModule({"public_keys": keys, "public_key_files": [], "keys_dir": "/tmp"}))
    assert len(out) == 4


def test_module_guarded_run_command_contracts():
    mod = _load_ansible_module()
    seen = []

    def raw_run(cmd, *a, **kw):
        seen.append((cmd, kw))
        return (0, "ok\nwith\nlines", "")

    guarded = mod._guarded_run_command(raw_run)
    assert guarded(["adb", "shell", "echo a\nb"]) == (0, "ok\nwith\nlines", "")
    assert seen[-1][1]["expand_user_and_vars"] is False

    for bad_cmd in ("adb devices", [], ["adb", 1], ["adb", "x\x00y"], ["adb", "x\ud800y"]):
        with pytest.raises(ValueError):
            guarded(bad_cmd)
    with pytest.raises(ValueError):
        guarded(["adb"], use_unsafe_shell=True)
    with pytest.raises(ValueError):
        guarded(["adb"], expand_user_and_vars=True)

    bad_shape = mod._guarded_run_command(lambda cmd, **kw: (0, "only-two"))
    with pytest.raises(RuntimeError):
        bad_shape(["adb"])

    bad_rc = mod._guarded_run_command(lambda cmd, **kw: (True, "", ""))
    with pytest.raises(RuntimeError):
        bad_rc(["adb"])

    huge_err = mod._guarded_run_command(lambda cmd, **kw: (1, "o" * 300000, "e" * 300000))
    rc, out, err = huge_err(["adb"])
    assert rc == 1 and len(out) == mod._MAX_CMD_ERR_CHARS and len(err) == mod._MAX_CMD_ERR_CHARS


# --- Sanitizer delegation (engine tests live in test_collection_diag_redact.py) ---


def test_module_error_msg_delegates_to_shared_diag_redact(monkeypatch):
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    mod = _load_ansible_module()
    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls = []

    def fake_sanitize(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_sanitize)
    assert mod._format_error_msg("prefix: ", RuntimeError("boom")) == "delegated-ok"
    assert calls == [("prefix: boom", mod._MAX_ERROR_MSG_CHARS, True)]


def test_module_error_msg_survives_unprintable_exception():
    mod = _load_ansible_module()

    class _BadExc(Exception):
        def __str__(self):
            raise RuntimeError("no str")

    assert mod._format_error_msg("failed: ", _BadExc()) == "failed: _BadExc"


def test_module_error_msg_smoke_redacts_and_preserves_benign_text():
    mod = _load_ansible_module()
    secret = _join("aaaa", "1111", "bbbb", "2222")

    cleaned = mod._format_error_msg(
        "", RuntimeError("\x1b[31mfailed\x1b[0m Authorization: Bearer " + secret + "\nnext")
    )
    assert secret not in cleaned
    assert "Bearer [REDACTED]" in cleaned
    assert "failed" in cleaned and "\x1b" not in cleaned and "\n" not in cleaned

    benign = "invalid parameter: device must be a non-empty trimmed string (ssh-ed25519 key, port 8022)"
    assert mod._format_error_msg("", ValueError(benign)) == benign

    long_msg = mod._format_error_msg("", RuntimeError("x" * 100_000))
    assert len(long_msg) <= mod._MAX_ERROR_MSG_CHARS


def test_module_main_sanitizes_failure_and_preserves_check_mode(mocker, tmp_path):
    pub = tmp_path / "termux_key.pub"
    pub.write_text("ssh-ed25519 AAAAB3 test@host\n", encoding="utf-8")

    # Invalid device fails before run_command executes.
    called = []
    out_bad = _run_ansible_main(
        mocker,
        dict(device="-s;id", connect=False, public_key_files=[str(pub)]),
        cmd_handler=lambda cmd, kw: called.append(cmd) or (0, "", ""),
    )
    assert out_bad["_failed"] is True
    assert not called

    # Secret inside stderr is redacted before fail_json.
    secret = _join("S3cr3t", "Stderr", "Token")
    out_err = _run_ansible_main(
        mocker,
        dict(
            device="EXAMPLE-SERIAL",
            connect=False,
            public_key_files=[str(pub)],
            install_openssh=True,
            start_sshd=False,
        ),
        cmd_handler=lambda cmd, kw: (
            (0, "package:com.termux\n", "")
            if "pm path" in " ".join(cmd)
            else (0, "", "")
            if "run-as com.termux true" in " ".join(cmd)
            else (1, "", "Authorization: Bearer " + secret + "\n")
            if "pkg install" in " ".join(cmd)
            else (1, "", "")
            if "test -x" in " ".join(cmd) and "sshd" in " ".join(cmd)
            else (0, "", "")
        ),
    )
    assert out_err["_failed"] is True
    assert secret not in out_err["msg"]
    assert "Bearer [REDACTED]" in out_err["msg"]

    # Check mode succeeds without invoking install or start commands.
    check_cmds = []
    out_check = _run_ansible_main(
        mocker,
        dict(
            device="EXAMPLE-SERIAL",
            connect=False,
            public_key_files=[str(pub)],
            install_openssh=True,
            start_sshd=True,
            _ansible_check_mode=True,
        ),
        cmd_handler=lambda cmd, kw: (
            check_cmds.append(" ".join(cmd)),
            (0, "package:com.termux\n", "")
            if "pm path" in " ".join(cmd)
            else (0, "", "")
            if "run-as com.termux true" in " ".join(cmd)
            else (1, "", "")
            if "test -x" in " ".join(cmd) and "sshd" in " ".join(cmd)
            else (1, "", "")
            if "authorized_keys" in " ".join(cmd)
            else (0, "", ""),
        )[1],
    )
    assert out_check["_failed"] is False
    assert out_check["changed"] is True
    assert out_check["openssh_changed"] is True
    assert out_check["keys_changed"] is True
    assert out_check["sshd_changed"] is True
    assert out_check["run_as_available"] is True
    assert out_check["public_key_count"] == 1
    assert not any("pkg install" in c for c in check_cmds)
    assert not any("input text sshd" in c for c in check_cmds)


def test_module_main_accepts_mdns_collision_suffix_device_with_host_none(mocker, tmp_path):
    pub = tmp_path / "termux_key.pub"
    pub_line = "ssh-ed25519 AAAAB3 test@host"
    pub.write_text(pub_line + "\n", encoding="utf-8")
    mdns_dev = "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp"

    seen_cmds = []
    out = _run_ansible_main(
        mocker,
        dict(
            device=mdns_dev,
            connect=True,
            host=None,
            public_key_files=[str(pub)],
            install_openssh=False,
            start_sshd=False,
        ),
        cmd_handler=lambda cmd, kw: (
            seen_cmds.append(list(cmd)),
            (0, "package:com.termux\n", "")
            if "pm path" in " ".join(cmd)
            else (0, "isKeyguardShowing=false\nmWakefulness=Awake\n", "")
            if "dumpsys window" in " ".join(cmd)
            else (0, pub_line + "\n", "")
            if "authorized_keys" in " ".join(cmd)
            else (0, "", ""),
        )[1],
    )
    assert out["_failed"] is False
    assert out["changed"] is False
    assert out["run_as_available"] is True
    assert out["public_key_count"] == 1
    assert not any(cmd[:2] == ["adb", "connect"] for cmd in seen_cmds)
    assert all(cmd[:3] == ["adb", "-s", mdns_dev] for cmd in seen_cmds)


def test_run_bootstrap_playbook_timeout_kills_real_process_group_including_grandchild(tmp_path, monkeypatch, capsys):
    import os
    import select
    import signal
    import sys

    site = tmp_path / "site"
    (site / "inventory").mkdir(parents=True)
    config = site / "ansible.cfg"
    config.write_text("[defaults]\ninventory = inventory/hosts.yml\n", encoding="utf-8")
    (site / "inventory" / "hosts.yml").write_text("all:\n  hosts:\n    oneui-device:\n", encoding="utf-8")
    context = boot.AnsibleContext(
        config=config,
        inventory=site / "inventory" / "hosts.yml",
        collections_path=site / "collections",
        source="ANSIBLE_CONFIG",
    )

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

            monkeypatch.setattr(boot, "require_limit_hosts", lambda ctx, limit: ["oneui-device"])
            monkeypatch.setattr(boot, "secretspec_run", lambda *argv: ["secretspec", "run", "--", *argv])
            monkeypatch.setattr(boot.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 0))
            monkeypatch.setattr(boot, "_ansible_timeout", lambda: 0.1)
            monkeypatch.setattr(boot, "TERM_GRACE_SECONDS", 0.2)
            monkeypatch.setattr(boot, "KILL_GRACE_SECONDS", 2.0)
            monkeypatch.setattr(boot.subprocess, "Popen", lambda *a, **k: proc)

            rc = boot.run_bootstrap_playbook(boot.REPO_ROOT, ["oneui-device"], context=context)

            assert rc == 124
            assert proc.returncode is not None
            with pytest.raises(ProcessLookupError):
                os.kill(grandchild_pid, 0)
            assert "bootstrap ansible-playbook timed out after 0.1s" in capsys.readouterr().err
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if proc.returncode is None:
                proc.wait(timeout=5)


def test_run_in_process_group_file_not_found_omits_command_argv(tmp_path, monkeypatch, capsys):
    def fake_popen(*args, **kwargs):
        raise FileNotFoundError("no such file or directory")

    monkeypatch.setattr(boot.subprocess, "Popen", fake_popen)
    sentinel = "missing-wrapper-sentinel"
    rc = boot.run_in_process_group(
        [sentinel, "--opaque-arg"],
        env={},
        cwd=tmp_path,
        timeout=5,
        label="bootstrap ansible-playbook",
    )

    captured = capsys.readouterr()
    assert rc == 127
    assert captured.out == ""
    assert captured.err.strip() == "ERROR: bootstrap ansible-playbook command not found"
    assert sentinel not in captured.err
    assert "--opaque-arg" not in captured.err
