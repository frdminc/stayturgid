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


# --- Helpers ----------------------------------------------------------------------------------


def _join(*parts):
    return "".join(parts)


def _setup_prefix(tmp_path):
    prefix = tmp_path / "termux"
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    (prefix / "etc" / "ssh").mkdir(parents=True, exist_ok=True)
    (prefix / "var" / "service" / "sshd").mkdir(parents=True, exist_ok=True)
    sshd_config = prefix / "etc" / "ssh" / "sshd_config"
    sshd_config.write_text("Port 8022\n", encoding="utf-8")
    for name in ("sshd", "bash"):
        bin_path = prefix / "bin" / name
        bin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bin_path.chmod(0o755)
    return prefix


def _exec_module(mocker, args, fake_run_command=None, check_mode=False):
    args = dict(args, _ansible_check_mode=check_mode)
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    mocker.patch.object(mod.time, "sleep", lambda _s: None)

    result = {}
    warnings = []

    def default_run(self, cmd, *a, **kw):
        return (0, "", "")

    def fake_exit(self, **kw):
        result.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        result.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command or default_run)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.warn", lambda self, msg: warnings.append(msg))

    with pytest.raises(SystemExit):
        mod.main()
    return result, warnings


# --- Input validation -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_prefix",
    [
        "",
        "   ",
        "relative/path",
        "/",
        "///",
        " /data/termux",
        "/data/termux ",
        "/data/../etc",
        "/data/termux;id",
        "/data/termux$(id)",
        "/data/termux`id`",
        "/data/termux'bad",
        "/data/termux\x00bad",
        "/data/termux\nbad",
        "/data/termux\x7fbad",
        "/data/termux\u202ebad",
        "/data/termux\ud800bad",
        "/" + "a" * mod.MAX_PATH_LEN,
        "/" + "\u00e9" * (mod.MAX_PATH_LEN // 2 + 1),
    ],
)
def test_validate_prefix_rejects_unsafe_values(bad_prefix):
    with pytest.raises(ValueError):
        mod._validate_prefix(bad_prefix)


def test_validate_prefix_rejects_symlink_and_non_dir(tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)
    reg_file = tmp_path / "not_a_dir"
    reg_file.write_text("x", encoding="utf-8")

    with pytest.raises(ValueError, match="symlink"):
        mod._validate_prefix(str(link_dir))
    with pytest.raises(ValueError, match="directory"):
        mod._validate_prefix(str(reg_file))
    assert mod._validate_prefix(str(real_dir) + "/") == str(real_dir)


def test_module_fails_cleanly_on_invalid_prefix(mocker):
    out, _warnings = _exec_module(mocker, dict(termux_prefix="/bad/../path", ensure_running=False))
    assert out["failed"] is True
    assert "invalid termux_prefix" in out["msg"]


@pytest.mark.parametrize(
    "options",
    [
        {"Port": True},
        {"Port": False},
        {"Port": 0},
        {"Port": 65536},
        {"Port": "022"},
        {"Port": "-1"},
        {"Port": "8022abc"},
        {"Port": 10**65},
        {"port": "8022", "Port": "8022"},
        {"1BadKey": "no"},
        {"Bad Key": "no"},
        {"Bad\nKey": "no"},
        {"PerSourcePenalties": ""},
        {"PerSourcePenalties": " no"},
        {"PerSourcePenalties": "no\nInjected yes"},
        {"PerSourcePenalties": "no\x00"},
        {"PerSourcePenalties": "no\u202e"},
        {"PerSourcePenalties": "no\ud800"},
        {"PerSourcePenalties": "a" * (mod.MAX_CONFIG_VALUE_LEN + 1)},
        {"PerSourcePenalties": "\u00e9" * (mod.MAX_CONFIG_VALUE_LEN // 2 + 1)},
        {"PerSourcePenalties": ["no"]},
        {"PerSourcePenalties": 1.5},
        {"ListenAddress": "0.0.0.0:0"},
        {"ListenAddress": "0.0.0.0:99999"},
        {"ListenAddress": "[::1"},
        {"ListenAddress": "[::1]bad"},
        {"ListenAddress": "bad_host"},
        {"PidFile": "/var/run/../sshd.pid"},
        {"HostKey": "../etc/ssh_host_key"},
        {"HostCertificate": "/etc/ssh/../cert.pub"},
        {"AuthorizedKeysFile": ".ssh/authorized_keys ../other"},
        {"Banner": "../../etc/banner"},
    ],
)
def test_apply_config_rejects_invalid_options(options):
    with pytest.raises(ValueError):
        mod.apply_config("Port 8022\n", options)


def test_apply_config_accepts_valid_directives_and_case_insensitive_replace():
    out = mod.apply_config(
        "#port 22\nPerSourcePenalties yes\n",
        {
            "Port": 8022,
            "ListenAddress": "[::1]:8022",
            "PerSourcePenalties": "no",
            "AuthorizedKeysFile": ".ssh/authorized_keys %h/.ssh/authorized_keys2",
        },
    )
    assert "Port 8022\n" in out
    assert "#port 22" not in out
    assert "ListenAddress [::1]:8022\n" in out
    assert "PerSourcePenalties no\n" in out
    assert "AuthorizedKeysFile .ssh/authorized_keys %h/.ssh/authorized_keys2\n" in out


def test_apply_config_rejects_too_many_entries_and_oversized_text():
    with pytest.raises(ValueError):
        mod.apply_config("Port 8022\n", {"Opt%d" % i: "no" for i in range(mod.MAX_CONFIG_ENTRIES + 1)})
    with pytest.raises(ValueError):
        mod.apply_config("a" * (mod.MAX_CONFIG_BYTES + 1), {"PerSourcePenalties": "no"})
    with pytest.raises(ValueError):
        mod.apply_config(123, {"PerSourcePenalties": "no"})


# --- Safe I/O ---------------------------------------------------------------------------------


def test_read_file_guards_symlink_nonreg_oversize_and_invalid_utf8(tmp_path):
    missing = tmp_path / "missing"
    assert mod.read_file(str(missing)) == ""

    target = tmp_path / "real.conf"
    target.write_bytes(b"Port 8022\xff\n")
    assert "Port 8022\ufffd\n" == mod.read_file(str(target))

    link = tmp_path / "link.conf"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        mod.read_file(str(link))

    fifo = tmp_path / "pipe.conf"
    os.mkfifo(str(fifo))
    with pytest.raises(ValueError, match="non-regular"):
        mod.read_file(str(fifo))

    big = tmp_path / "big.conf"
    big.write_bytes(b"x" * 100)
    with pytest.raises(ValueError, match="maximum allowed size"):
        mod.read_file(str(big), max_bytes=32)


def test_atomic_write_sets_0600_cleans_temp_on_failure_and_refuses_symlinks(mocker, tmp_path):
    prefix = _setup_prefix(tmp_path)
    config_path = prefix / "etc" / "ssh" / "sshd_config"
    config_path.chmod(0o644)

    out, _warnings = _exec_module(
        mocker,
        dict(termux_prefix=str(prefix), config={"PerSourcePenalties": "no"}, restart_on_change=False),
    )
    assert out["failed"] is False
    assert out["config_changed"] is True
    assert (config_path.stat().st_mode & 0o777) == 0o600
    assert list((prefix / "etc" / "ssh").glob("*.ansible-tmp")) == []

    # When sshd -t fails, temp file is cleaned up, original file stays intact, and msg is sanitized.
    err_marker = _join("Super", "Err", "Val987654")
    err_text = _join("\x1b[31mbad config ", "Auth", "orization: Bea", "rer ", err_marker, "\x1b[0m\r\n")

    def fail_sshd_t(self, cmd, *a, **kw):
        assert kw.get("expand_user_and_vars") is False
        assert kw.get("errors") == "replace"
        if "sshd" in " ".join(cmd) and "-t" in cmd:
            return (1, "", err_text)
        return (0, "", "")

    before = config_path.read_text(encoding="utf-8")
    out_fail, _ = _exec_module(
        mocker,
        dict(termux_prefix=str(prefix), config={"Banner": "none"}, restart_on_change=False),
        fake_run_command=fail_sshd_t,
    )
    assert out_fail["failed"] is True
    assert err_marker not in out_fail["msg"]
    assert "\x1b" not in out_fail["msg"]
    assert "\r" not in out_fail["msg"]
    assert config_path.read_text(encoding="utf-8") == before
    assert list((prefix / "etc" / "ssh").glob("*.ansible-tmp")) == []

    # Refuse symlink sshd_config and symlink down file.
    real_other = tmp_path / "other_config"
    real_other.write_text("Port 8022\n", encoding="utf-8")
    config_path.unlink()
    config_path.symlink_to(real_other)
    out_sym_cfg, _ = _exec_module(
        mocker,
        dict(termux_prefix=str(prefix), config={"Banner": "none"}, restart_on_change=False),
    )
    assert out_sym_cfg["failed"] is True
    assert "symlink" in out_sym_cfg["msg"]

    down_target = tmp_path / "other_down"
    down_target.write_text("", encoding="utf-8")
    down_link = prefix / "var" / "service" / "sshd" / "down"
    down_link.symlink_to(down_target)
    out_sym_down, _ = _exec_module(
        mocker,
        dict(termux_prefix=str(prefix), ensure_running=True, restart_on_change=False),
    )
    assert out_sym_down["failed"] is True
    assert "symlink" in out_sym_down["msg"]
    assert down_target.exists()


def test_check_mode_preserves_down_and_config(mocker, tmp_path):
    prefix = _setup_prefix(tmp_path)
    down_file = prefix / "var" / "service" / "sshd" / "down"
    down_file.write_text("", encoding="utf-8")
    config_path = prefix / "etc" / "ssh" / "sshd_config"
    orig = config_path.read_text(encoding="utf-8")

    out, _ = _exec_module(
        mocker,
        dict(
            termux_prefix=str(prefix),
            ensure_running=True,
            config={"PerSourcePenalties": "no"},
            restart_on_change=True,
        ),
        check_mode=True,
    )
    assert out["failed"] is False
    assert out["changed"] is True
    assert out["down_removed"] is True
    assert out["config_changed"] is True
    assert down_file.exists()
    assert config_path.read_text(encoding="utf-8") == orig


# --- Subprocess / run_command hardening -------------------------------------------------------


def test_run_cmd_timeout_argv_validation_and_bounds(mocker, tmp_path):
    prefix = _setup_prefix(tmp_path)
    seen = []

    class FakeModule:
        def get_bin_path(self, name):
            return "/usr/bin/timeout" if name == "timeout" else None

        def run_command(self, cmd, **kw):
            seen.append((cmd, kw))
            return (124, b"ok\xff", "x" * (mod.MAX_DIAG_INPUT_BYTES + 1000))

    fake_mod = FakeModule()
    mocker.patch.object(mod.os.path, "isfile", lambda p: p == "/usr/bin/timeout")
    mocker.patch.object(mod.os, "access", lambda p, mode: p == "/usr/bin/timeout")

    rc, out, err = mod._run_cmd(fake_mod, ["echo", "hi"], timeout_s=15, what="probe", prefix=str(prefix))
    assert rc == 124
    assert seen[0][0] == ["/usr/bin/timeout", "15", "echo", "hi"]
    assert seen[0][1] == {"expand_user_and_vars": False, "errors": "replace"}
    assert out == "ok\ufffd"
    assert "probe timed out after 15s" in err
    assert len(err) <= mod.MAX_DIAG_INPUT_BYTES + 64

    with pytest.raises(ValueError):
        mod._run_cmd(fake_mod, [], timeout_s=5)
    with pytest.raises(ValueError):
        mod._run_cmd(fake_mod, ["bad\x00arg"], timeout_s=5)
    with pytest.raises(ValueError):
        mod._run_cmd(fake_mod, ["bad\ud800arg"], timeout_s=5)
    with pytest.raises(ValueError):
        mod._run_cmd(fake_mod, ["ok"], timeout_s=True)
    with pytest.raises(ValueError):
        mod._run_cmd(fake_mod, ["ok"], timeout_s=0)


def test_detached_restart_quotes_prefix_validates_pid_and_fails_sanitized(mocker, tmp_path):
    prefix = tmp_path / "termux dir"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "etc" / "ssh").mkdir(parents=True)
    (prefix / "etc" / "ssh" / "sshd_config").write_text("Port 8022\n", encoding="utf-8")
    for name in ("sshd", "bash"):
        p = prefix / "bin" / name
        p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        p.chmod(0o755)

    import shlex

    cmd_str = mod._build_detached_restart_cmd(str(prefix))
    tokens = shlex.split(cmd_str)
    assert tokens[0] == "nohup"
    assert tokens[1] == str(prefix / "bin" / "bash")
    assert tokens[2] == "-c"
    inner = tokens[3]
    assert "pkill -x sshd" not in inner
    assert "/proc/$pid/cmdline" in inner
    assert "[ ! -L " in inner
    assert "''|*[!0-9]*|0*|1" in inner

    fail_marker = _join("Detach", "Fail", "12345")
    seen_cmds = []

    def fake_run(self, cmd, *a, **kw):
        seen_cmds.append(cmd)
        if "nohup " in cmd[-1]:
            return (2, "", _join("X-Auth-", "Tok", "en: ", fail_marker, "\x1b[31m boom\x1b[0m"))
        return (0, "", "")

    out, _ = _exec_module(
        mocker,
        dict(
            termux_prefix=str(prefix),
            config={"PerSourcePenalties": "no"},
            restart_on_change=True,
            ensure_running=False,
        ),
        fake_run_command=fake_run,
    )
    assert out["failed"] is True
    assert fail_marker not in out["msg"]
    assert "\x1b" not in out["msg"]
    assert any("nohup " in c[-1] for c in seen_cmds)


def test_extract_pidfile_parsing_and_safety(tmp_path):
    prefix = str(tmp_path / "termux")
    default_pid = os.path.join(prefix, "var", "run", "sshd.pid")

    assert mod._extract_pidfile("", prefix) == default_pid
    assert mod._extract_pidfile("Port 8022\n#PidFile /ignored.pid\n", prefix) == default_pid
    assert (
        mod._extract_pidfile("PidFile /custom/first.pid\nPidFile /custom/second.pid\n", prefix) == "/custom/first.pid"
    )
    assert mod._extract_pidfile("  pidfile=/custom/eq.pid\n", prefix) == "/custom/eq.pid"
    assert mod._extract_pidfile('PidFile "/custom dir/my sshd.pid"\n', prefix) == "/custom dir/my sshd.pid"
    assert mod._extract_pidfile("Match User guest\nPidFile /ignored/in-match.pid\n", prefix) == default_pid
    assert mod._extract_pidfile("PidFile none\n", prefix) is None
    assert mod._extract_pidfile('PidFile "NONE"\n', prefix) is None

    for bad_line in (
        "PidFile relative/sshd.pid\n",
        "PidFile /var/run/../sshd.pid\n",
        "PidFile /var/run/bad\x00.pid\n",
        "PidFile /var/run/bad\u202e.pid\n",
        'PidFile ""\n',
        'PidFile "/unterminated\n',
    ):
        assert mod._extract_pidfile(bad_line, prefix) is None, bad_line


def test_detached_restart_honors_pre_update_custom_pidfile(mocker, tmp_path):
    import shlex
    import subprocess

    prefix = _setup_prefix(tmp_path)
    old_pid = tmp_path / "custom dir" / "old.pid"
    new_pid = tmp_path / "custom-new.pid"
    default_pid = prefix / "var" / "run" / "sshd.pid"
    config_path = prefix / "etc" / "ssh" / "sshd_config"
    config_path.write_text('Port 8022\nPidFile "%s"\n' % old_pid, encoding="utf-8")

    def capture_cmds(target_list):
        def _fake_run(self, cmd, *a, **kw):
            target_list.append(cmd)
            return (0, "", "")

        return _fake_run

    # First update changes PidFile itself: restart must stop the active listener via old_pid.
    first_cmds = []
    out1, _ = _exec_module(
        mocker,
        dict(
            termux_prefix=str(prefix),
            config={"PidFile": str(new_pid), "PerSourcePenalties": "no"},
            restart_on_change=True,
            ensure_running=False,
        ),
        fake_run_command=capture_cmds(first_cmds),
    )
    assert out1["failed"] is False
    nohup_1 = next(c[-1] for c in first_cmds if "nohup " in c[-1])
    inner_1 = shlex.split(nohup_1)[3]
    old_q = shlex.quote(str(old_pid))
    new_q = shlex.quote(str(new_pid))
    assert "[ -f %s ] && [ ! -L %s ]" % (old_q, old_q) in inner_1
    assert "head -c 32 %s" % old_q in inner_1
    assert str(new_pid) not in inner_1
    assert str(default_pid) not in inner_1
    assert "/proc/$pid/cmdline" in inner_1
    assert "''|*[!0-9]*|0*|1" in inner_1

    # Verify the generated pidfile read block honors regular files and refuses symlinks.
    read_block = inner_1[inner_1.index("pid=''; ") : inner_1.index('case "$pid"')]
    old_pid.parent.mkdir(parents=True)
    old_pid.write_text("42424\n", encoding="utf-8")
    res_reg = subprocess.run(
        ["bash", "-c", read_block + 'printf "%s" "$pid"'],
        check=True,
        capture_output=True,
        text=True,
    )
    assert res_reg.stdout == "42424"

    real_target = tmp_path / "real.pid"
    real_target.write_text("99999\n", encoding="utf-8")
    old_pid.unlink()
    old_pid.symlink_to(real_target)
    res_sym = subprocess.run(
        ["bash", "-c", read_block + 'printf "%s" "$pid"'],
        check=True,
        capture_output=True,
        text=True,
    )
    assert res_sym.stdout == ""

    # Subsequent update after PidFile changed: restart must now target new_pid.
    second_cmds = []
    out2, _ = _exec_module(
        mocker,
        dict(
            termux_prefix=str(prefix),
            config={"LoginGraceTime": "30"},
            restart_on_change=True,
            ensure_running=False,
        ),
        fake_run_command=capture_cmds(second_cmds),
    )
    assert out2["failed"] is False
    nohup_2 = next(c[-1] for c in second_cmds if "nohup " in c[-1])
    inner_2 = shlex.split(nohup_2)[3]
    assert "[ -f %s ] && [ ! -L %s ]" % (new_q, new_q) in inner_2
    assert "head -c 32 %s" % new_q in inner_2
    assert str(old_pid) not in inner_2
    assert str(default_pid) not in inner_2


def test_detached_restart_pidfile_none_and_validation(tmp_path):
    import shlex

    prefix = str(tmp_path / "termux")
    cmd_none = mod._build_detached_restart_cmd(prefix, pidfile=None)
    inner_none = shlex.split(cmd_none)[3]
    assert "pid=''; " in inner_none
    assert "[ -f " not in inner_none
    assert os.path.join(prefix, "var", "run", "sshd.pid") not in inner_none

    for bad_pidfile in (
        "",
        "relative/sshd.pid",
        "/var/run/../sshd.pid",
        "/var/run/sshd.pid ",
        "/var/run/sshd\x00.pid",
        "/var/run/sshd\u202e.pid",
        "/var/run/sshd\ud800.pid",
        123,
    ):
        with pytest.raises(ValueError):
            mod._build_detached_restart_cmd(prefix, pidfile=bad_pidfile)


def test_stale_listener_outputs_are_sanitized(mocker, tmp_path):
    prefix = _setup_prefix(tmp_path)
    stale_marker = _join("Stale", "Leak", "998877")

    def fake_run(self, cmd, *a, **kw):
        script = cmd[-1]
        if "STAYTURGID_PROC" in script:
            return (0, _join("stale \x1b[31m", "tok", "en=", stale_marker, "\x1b[0m\nsupervised=no\n"), "")
        return (0, "", "")

    out, warnings = _exec_module(
        mocker,
        dict(termux_prefix=str(prefix), ensure_running=False, restart_stale=True),
        fake_run_command=fake_run,
    )
    assert out["failed"] is False
    assert stale_marker not in out["stale_listener"]
    assert "\x1b" not in out["stale_listener"]
    assert warnings and stale_marker not in warnings[0]


# --- Sanitizer delegation (engine tests live in test_collection_diag_redact.py) ---------------


def test_sanitize_diag_delegates_to_shared_diag_redact(monkeypatch):
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls = []

    def fake_sanitize(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_sanitize)
    assert mod._sanitize_diag("raw input", max_len=123) == "delegated-ok"
    assert calls == [("raw input", 123, True)]


def test_sanitize_diag_module_smoke_and_truncation():
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    low = "aaaa1111"
    curl_bin = _join("cu", "rl")
    short_u = _join("-", "u")
    long_u = _join("--", "user")
    creds = _join("alice", ":", low)

    probes = [
        (_join("\x1b[31mbad ", "Auth", "orization: Bea", "rer ", low, "\x1b[0m\r\n"), low),
        (_join("X-Auth-", "Tok", "en: ", low), low),
        (_join("tok", "en=", low), low),
        (_join(curl_bin, " ", short_u, " ", creds, " https://192.0.2.10"), low),
        (_join(curl_bin, " ", long_u, " ", creds, " https://192.0.2.10"), low),
    ]
    for raw, leak in probes:
        out = mod._sanitize_diag(raw)
        assert leak not in out, (raw, out)
        assert diag_redact.REDACTED in out
        assert "\x1b" not in out
        assert "\r" not in out
        assert mod._sanitize_diag(out) == out

    for preserved in (
        "fresh",
        "stale deleted-exe",
        "stale older-than-binary",
        "unknown no-pidfile",
        "sv: fail: boom",
        "line 3: Bad configuration option: PerSourcePenalties",
        "sshd -t: /data/data/com.termux/files/usr/etc/ssh/sshd_config line 5: error",
    ):
        assert mod._sanitize_diag(preserved) == preserved

    payload = "a" * (mod.MAX_DIAG_LEN - 6) + diag_redact.REDACTED + "tail" * 5
    truncated = mod._sanitize_diag(payload)
    assert len(truncated) <= mod.MAX_DIAG_LEN
    assert truncated.endswith("...")
    assert "[RED..." not in truncated
    assert mod._sanitize_diag(truncated) == truncated
