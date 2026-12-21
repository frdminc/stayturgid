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


# --- Sanitizer tests (ANSI, secret classes, preservation, idempotence, timing) ----------------


def test_sanitizer_strips_25_ansi_control_bidi_and_surrogates():
    cases = [
        ("\x1b[31merr\x1b[0m", "err"),
        ("\x1b[1;38;2;255;0;128mhi\x1b[m", "hi"),
        ("\x1b[?25lmsg\x1b[?25h", "msg"),
        ("\x1b[2J\x1b[Hok", "ok"),
        ("\x9b31merr\x9b0m", "err"),
        ("abc\x1b[31", "abc"),
        ("\x1b]0;evil title\x07ok", "ok"),
        ("\x1b]0;evil title\x1b\\ok", "ok"),
        ("\x1b]0;evil title\x9cok", "ok"),
        ("\x1b]8;;https://evil.example\x07click\x1b]8;;\x07", "click"),
        ("\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\", "click"),
        ("\x9d0;title\x9cok", "ok"),
        ("\x1bP+q544e\x1b\\ok", "ok"),
        ("\x90payload\x9cok", "ok"),
        ("\x1bXsos\x1b\\ok", "ok"),
        ("\x1b^pm\x1b\\ok", "ok"),
        ("\x1b_Gf=32;AAAA\x1b\\ok", "ok"),
        ("\x1bcok", "ok"),
        ("\x1b(Bok\x1b)0", "ok"),
        ("\x1b#8ok", "ok"),
        ("ok\x1b", "ok"),
        ("a\x00\x01\x02\x07\x08\x0b\x0c\x1fb", "ab"),
        ("a\x7f\x85\x9f\u200e\u200f\u202e\u2066\u2069\ufeffb", "ab"),
        ("a\u200b\u200c\u00ad\u061c\u180eb", "ab"),
        ("a\ud800\udfffb", "ab"),
    ]
    for raw, expected in cases:
        got = mod._sanitize_diag(raw)
        assert got == expected, (raw, got, expected)
        assert mod._sanitize_diag(got) == got


def test_sanitizer_redacts_secret_classes_idempotently():
    probe_val = _join("sample", "Val", "987654")
    long_val = _join("AbCdEfGh", "IjKlMnOp", "QrStUvWx", "Yz012345")
    probes = [
        (
            _join(
                "-----BEGIN ",
                "RSA ",
                "PRI",
                "VATE ",
                "KEY-----\rbody1\rbody2\r-----END ",
                "RSA ",
                "PRI",
                "VATE ",
                "KEY-----\rok",
            ),
            "body1",
        ),
        (
            _join(
                "PuTTY-User-Key-File-3: ssh-ed25519\rPriv",
                "ate-Lines: 2\rlineOne\rlineTwo\rPriv",
                "ate-MAC: abcdef123456\rok",
            ),
            "lineOne",
        ),
        (_join("Priv", "ate-MAC: deadbeef123456\rnext"), "deadbeef123456"),
        (
            _join(
                "PuTTY-User-Key-File-2: ssh-rsa\\nEncryption: none\\nPriv",
                "ate-Lines: 1\\nAAAA",
                probe_val,
                "\\nPriv",
                "ate-MAC: ",
                probe_val,
            ),
            probe_val,
        ),
        (
            _join(
                "PuTTY-User-Key-File-2: ssh-rsa\\r\\nEncryption: none\\r\\nPriv",
                "ate-Lines: 1\\r\\nAAAA",
                probe_val,
                "\\r\\nPriv",
                "ate-MAC: ",
                probe_val,
            ),
            probe_val,
        ),
        (
            _join(
                "PuTTY-User-Key-File-2: ssh-rsa\\rEncryption: none\\rPriv",
                "ate-Lines: 1\\rAAAA",
                probe_val,
                "\\rPriv",
                "ate-MAC: ",
                probe_val,
            ),
            probe_val,
        ),
        (
            _join(
                "PuTTY-User-Key-File-3: ssh-ed25519\\rEncryption: none\\rArgon2-Salt: ",
                probe_val,
                "\\rPriv",
                "ate-Lines: 1\\rAAAA",
                probe_val,
                "\\rPriv",
                "ate-MAC: ",
                probe_val,
            ),
            probe_val,
        ),
        (
            _join(
                "Pub",
                "lic-Lines: 1\\nAAAA",
                probe_val,
                "\\nPriv",
                "ate-Lines: 1\\nAAAA",
                probe_val,
                "\\nbadtail",
            ),
            probe_val,
        ),
        (_join("Priv", "ate-Lines: 1\\rAAAA", probe_val), probe_val),
        ("key=" + _join("M", "I", "I") + "A" * 77 + " ok", "A" * 77),
        (_join("https://hooks.slack", ".com/services/", "T12345/B12345/abcdef123456"), "abcdef123456"),
        (
            _join("https://discord", ".com/api/v10", "/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrSt"),
            "AbCdEfGhIjKlMnOpQrSt",
        ),
        (
            _join("https://discord", ".com/api", "/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrSt"),
            "AbCdEfGhIjKlMnOpQrSt",
        ),
        (
            _join("https://discord", ".com/api/v10", "/webhooks/1234567890/AbCdEfGhIjKlMnOpQrSt"),
            "AbCdEfGhIjKlMnOpQrSt",
        ),
        (_join("/api/v9", "/webhooks/12345678/AbCdEfGhIjKlMn"), "AbCdEfGhIjKlMn"),
        (
            _join("Auth", "orization: Dig", 'est username="a", response="', probe_val, '"'),
            probe_val,
        ),
        (
            _join("Proxy-Auth", "orization: Dig", 'est username="a", realm="r", response="', probe_val, '"'),
            probe_val,
        ),
        (
            _join("Auth", "orization:%20Dig", 'est%20username="a",%20response="', probe_val, '"'),
            probe_val,
        ),
        (_join("Dig", 'est username="a", response="', probe_val, '"'), probe_val),
        (_join("Dig", "est%20username=a,%20response=", probe_val), probe_val),
        (
            _join("AWS4-HMAC", "-SHA256 Credential=", probe_val, "/r, SignedHeaders=host, Sig", "nature=", probe_val),
            probe_val,
        ),
        (
            _join("[[Auth", "orization: Dig", 'est username="a", response="', probe_val, '"]]'),
            probe_val,
        ),
        (
            _join("Auth", "orization: Dig", 'est [[username="a", response="', probe_val, '"]]'),
            probe_val,
        ),
        (
            _join("Auth", "orization: [[Dig", 'est username="a", response="', probe_val, '"]]'),
            probe_val,
        ),
        (
            _join("Auth", "orization: Dig", 'est [REDACTED], response="', probe_val, '"'),
            probe_val,
        ),
        (
            _join("Auth", "orization: Dig", 'est [[ [REDACTED] ]], response="', probe_val, '"'),
            probe_val,
        ),
        (
            _join("[[Dig", 'est username="a", response="', probe_val, '"]]'),
            probe_val,
        ),
        (_join("Auth", "orization: Dig", "est [[", probe_val, "]]"), probe_val),
        (_join("Dig", "est [[", probe_val, "]]"), probe_val),
        (_join("API_", "TOK", "EN=", probe_val), probe_val),
        (_join("export ", "AUTH_", "TOK", 'EN="', probe_val, ' extra"'), probe_val),
        (_join("  ", "pass", "word: ", probe_val, " # note"), probe_val),
        (_join('{"', "api_", "tok", 'en": "', probe_val, '"}'), probe_val),
        (_join('{"', "db_", "pass", 'word": "', probe_val, '"}'), probe_val),
        (_join(r"{\"", "tok", "en", r"\":\"", probe_val, r"\"}"), probe_val),
        (_join(r"{\\\"", "sec", "ret", r"\\\":\\\"", probe_val, r"\\\"}"), probe_val),
        (_join("curl ", "-", "u", "ali", "ce", ":", probe_val, " https://example.com"), probe_val),
        (_join("curl ", "-", "u ", "ali", "ce", ":", probe_val, " https://example.com"), probe_val),
        (_join("curl ", "-", "u ", "ali", "ce", " : ", probe_val, " https://example.com"), probe_val),
        (_join("curl ", "-", "u ", "ali", "ce", ": ", probe_val, " https://example.com"), probe_val),
        (_join("curl ", "-", "u ", "ali", "ce", " :", probe_val, " https://example.com"), probe_val),
        (_join("curl ", "-", 'u "', "ali", "ce", '" : "', probe_val, '" https://example.com'), probe_val),
        (_join("curl ", "--", "bea", "rer ", "//[REDACTED] ", probe_val), probe_val),
        (_join("curl ", "--", "oauth2-bea", "rer ", "//[REDACTED] [REDACTED] ", probe_val), probe_val),
        (_join("curl ", "--", "bea", "rer ", "//[REDACTED] /[REDACTED] ", probe_val), probe_val),
        (_join("curl ", "--", "api-", "key ", "//[REDACTED] ", probe_val), probe_val),
        (_join("ok\r\nAuth", "orization: Bea", "rer ", probe_val, "\r\nnext"), probe_val),
        (_join("ok\\r\\nX-Auth-", "Tok", "en: ", probe_val, "\\r\\nnext"), probe_val),
        (_join("ok%0d%0aX-Auth-", "Tok", "en:%20", probe_val, "%0d%0anext"), probe_val),
        (_join("failed using bea", "rer ", probe_val, " on m11"), probe_val),
        (_join("invalid tok", "en: ", probe_val, " for m11"), probe_val),
        (_join("my tok", "en is ", probe_val), probe_val),
        (_join("X-Ovh-", "Application: ", probe_val), probe_val),
        (_join("X-Ovh-", "Consumer: ", probe_val), probe_val),
        (_join("X-Ovh-", "Signature: $1$", probe_val), probe_val),
        (_join("X-Auth-", "Tok", "en ", probe_val), probe_val),
        (_join("https://example.com/?tok", "en=", probe_val, "?. "), probe_val),
        (_join("https://example.com/?tok", "en=[REDACTED] ", probe_val), probe_val),
        (_join("https://example.com/?k", "ey=[REDACTED] ", probe_val, "&ok=1"), probe_val),
        (_join("tok", "en=[REDACTED] ", probe_val, " reason"), probe_val),
        (_join("X-Auth-", "Tok", "en: [REDACTED] ", probe_val), probe_val),
        (_join("Auth", "orization: Bea", "rer [REDACTED] ", probe_val), probe_val),
        (_join("prefix //=[REDACTED] ", probe_val, " suffix"), probe_val),
        (_join("=//[REDACTED] [REDACTED] ", probe_val), probe_val),
        (_join("https://=[REDACTED] ", probe_val, "@example.com/api"), probe_val),
        (_join("https://[REDACTED]@/", probe_val), probe_val),
        (_join("https://[REDACTED]@[REDACTED]/", probe_val, "@example.com"), probe_val),
        (_join("https://[REDACTED]/", probe_val, "@example.com"), probe_val),
        (_join("https://[REDACTED]/", probe_val, "/@example.com"), probe_val),
        (_join("https://[REDACTED]@%2f", probe_val), probe_val),
        (_join("https://[REDACTED]//@ ", probe_val), probe_val),
        (_join("https://[REDACTED]@", probe_val), probe_val),
        (_join("https://[REDACTED]@", probe_val, "/p"), probe_val),
        (_join("https://[REDACTED]@my_bare_", probe_val), probe_val),
        (_join("https:// ", "ali", "ce", ":", probe_val, "@example.com/api"), probe_val),
        (_join("https://", "ali", "ce", "%3A", probe_val, "%40example.com/api"), probe_val),
        (_join("https://", "ali", "ce", ":", probe_val, "%40example.com/api"), probe_val),
        (_join("https://", "ali", "ce", "%3A", probe_val, "@example.com/api"), probe_val),
        (_join("https://", "ali", "ce", "%253A", probe_val, "%2540example.com/api"), probe_val),
        (_join("ali", "ce", ":", probe_val, "@example.com/api"), probe_val),
        (_join("https://", "ali", "ce", ":", probe_val, "@mid", "sec@example.com/api"), "midsec"),
        (_join("gh", "\x1b[31m", "p_", long_val), long_val),
        (_join("gh", "p_", long_val), long_val),
        (_join("AK", "IA", "IOSFODNN7", "EXAMPLE"), _join("IOSFODNN7", "EXAMPLE")),
        (_join("ey", "JhbGciOiJIUzI1NiJ9.ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "abc123def456"), "abc123def456"),
        (_join("TOK", "EN=[REDACTED]", probe_val), probe_val),
        (_join("X-Auth-", "Tok", "en: [REDACTED]", probe_val), probe_val),
        (_join("invalid tok", "en: [REDACTED]", probe_val), probe_val),
        ("[[[REDACTED]]]", "[[["),
        ("[REDACTED][REDACTED][REDACTED]", "[REDACTED][REDACTED]"),
        ("[[REDACTED]][[REDACTED]]", "[REDACTED][REDACTED]"),
    ]
    for raw, leak in probes:
        out = mod._sanitize_diag(raw)
        assert leak not in out, (raw, out)
        assert mod._sanitize_diag(out) == out, (raw, out)
        assert "\r" not in out


def test_sanitizer_preserves_diagnostics_and_truncates_cleanly():
    preserved = [
        "fresh",
        "stale deleted-exe",
        "stale older-than-binary",
        "unknown no-pidfile",
        "sv: fail: boom",
        "line 3: Bad configuration option: PerSourcePenalties",
        "kex_exchange_identification: Connection reset by peer",
        "ssh -p 8022 m11",
        "id -u root",
        "git push -u origin main",
        "TOKEN_TTL=60 max_tokens=100",
        "the bearer token arrived safely",
        "PasswordAuthentication no",
        "items=[a, [REDACTED]]",
        "See https://example.com and email alice@example.com",
        "https://[REDACTED]@example.com:8443/api",
        "[[Authorization: Digest [REDACTED]]]",
        "digest algorithm is sha256",
        "X-Auth-Token: [REDACTED] boom",
        "invalid token: [REDACTED] for m11",
        "curl --bearer [REDACTED] https://example.com",
        "curl -u alice: https://example.com",
        "sshd -t: /data/data/com.termux/files/usr/etc/ssh/sshd_config line 5: error",
        "ssh-ed25519 sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5",
    ]
    for text in preserved:
        assert mod._sanitize_diag(text) == text

    # Non-splitting truncation never slices [REDACTED] or combining marks.
    payload = "a" * (mod.MAX_DIAG_LEN - len(mod._TRUNC_MARKER) - 3) + "[REDACTED]" + "tail" * 5
    truncated = mod._sanitize_diag(payload)
    assert len(truncated) <= mod.MAX_DIAG_LEN
    assert truncated.endswith(mod._TRUNC_MARKER)
    assert "[RED..." not in truncated
    assert mod._sanitize_diag(truncated) == truncated

    comb = "e\u0301" * (mod.MAX_DIAG_LEN + 20)
    comb_trunc = mod._sanitize_diag(comb)
    assert len(comb_trunc) <= mod.MAX_DIAG_LEN
    assert not comb_trunc.startswith("\u0301")
    assert mod._sanitize_diag(comb_trunc) == comb_trunc


def test_sanitizer_50k_inputs_stay_linear_and_fast():
    import time

    inputs = [
        "[" * 50000,
        "[" * 49999 + "@",
        "https://" + "@ " * 25000 + "example.com",
        "a%40" * 12500,
        "a%3Ab%40" * 6250,
        "a@" * 25000,
        "[REDACTED]" * 5000,
        "\x1b]" * 25000,
        _join("tok", "en=a ") * 6250,
        r"\"" * 25000,
        _join("M", "I", "I") + "A" * 49997,
        _join("Priv", "ate-Lines: 0\\n") * 3000,
        _join("Dig", "est a=1, ") * 4000,
    ]
    for sample in inputs:
        t0 = time.perf_counter()
        _ = mod._redact_secrets(mod._strip_ansi_and_controls(sample))
        assert (time.perf_counter() - t0) < 0.25
