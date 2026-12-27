"""Unit tests for phone→Mac Eternal Terminal key/config helpers."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "control" / "lib"))

import et_mac as em
import ssh_marked_block as smb


def test_replace_marked_block_append():
    text = "ssh-ed25519 AAAAhuman human\n"
    new, changed = smb.replace_marked_block(
        text,
        begin=em.AK_BEGIN,
        end=em.AK_END,
        body="ssh-ed25519 AAAAfleet oneui-device-fleet",
    )
    assert changed
    assert em.AK_BEGIN in new
    assert "oneui-device-fleet" in new
    assert "human" in new
    assert new.index("human") < new.index(em.AK_BEGIN)


def test_replace_marked_block_update_preserves_outside():
    text = (
        "ssh-ed25519 AAAAhuman human\n"
        f"{em.AK_BEGIN}\n"
        "ssh-ed25519 AAAAold old-fleet\n"
        f"{em.AK_END}\n"
        'command="/x",no-port-forwarding ssh-ed25519 AAAApeer fireos-device-peerhelp\n'
    )
    new, changed = smb.replace_marked_block(
        text,
        begin=em.AK_BEGIN,
        end=em.AK_END,
        body="ssh-ed25519 AAAAnew oneui-device-fleet",
    )
    assert changed
    assert "AAAAnew" in new
    assert "AAAAold" not in new
    assert "fireos-device-peerhelp" in new
    assert "command=" in new
    assert "human" in new


def test_normalize_pubkey_line():
    line = "ssh-ed25519 AAAATEST comment-here"
    assert em.normalize_pubkey_line(line, comment="oneui-device-fleet").endswith("oneui-device-fleet")
    assert em.normalize_pubkey_line("# comment") is None
    assert em.normalize_pubkey_line("not-a-key") is None


def test_render_device_ssh_config_includes_identity_and_ips():
    cfg = em.render_device_ssh_config(
        user="operator",
        tailscale_ip="100.1.2.3",
        lan_ip="192.0.2.1",
        identity="id_ed25519_fleet",
        aliases=["mac", "macbook"],
    )
    assert "Host mac" in cfg or "Host mac macbook" in cfg
    assert "100.1.2.3" in cfg
    assert "IdentityFile ~/.ssh/id_ed25519_fleet" in cfg
    assert "IdentitiesOnly yes" in cfg
    assert "Host mac-lan" in cfg
    assert "192.0.2.1" in cfg
    assert "StrictHostKeyChecking accept-new" in cfg  # the Tailscale block
    lan = cfg.split("Host mac-lan\n")[1]
    assert "HostKeyAlias mac" in lan and "StrictHostKeyChecking yes" in lan and "accept-new" not in lan
    assert lan.count("StrictHostKeyChecking") == 1


def test_ssh_host_key_pin_env(monkeypatch):
    monkeypatch.setenv("STAYTURGID_SSH_STRICT_HOST_KEY", "yes")
    monkeypatch.setenv("STAYTURGID_SSH_KNOWN_HOSTS", "/tmp/kh")
    assert em.ssh_strict_host_key() == "yes"
    opts = em.ssh_host_key_cli_opts()
    assert "StrictHostKeyChecking=yes" in opts
    assert "UserKnownHostsFile=/tmp/kh" in opts
    cfg = em.render_device_ssh_config(user="u", tailscale_ip="100.0.0.1", lan_ip="", aliases=["mac"])
    assert "StrictHostKeyChecking yes" in cfg
    assert "UserKnownHostsFile /tmp/kh" in cfg


def test_mac_lan_block_is_strict_whatever_the_env_override_says(monkeypatch):
    monkeypatch.setenv("STAYTURGID_SSH_STRICT_HOST_KEY", "no")
    cfg = em.render_device_ssh_config(user="u", tailscale_ip="100.0.0.1", lan_ip="192.0.2.5", aliases=["mac"])
    lan = cfg.split("Host mac-lan\n")[1]
    assert "StrictHostKeyChecking yes" in lan and "StrictHostKeyChecking no" not in lan
    assert "HostKeyAlias %s" % em.MAC_PEER_ALIAS in lan
    assert "StrictHostKeyChecking no" in cfg.split("Host mac-lan")[0]  # the Tailscale block keeps the override


def test_apply_authorized_keys_file(tmp_path, monkeypatch):
    ak = tmp_path / "authorized_keys"
    ak.write_text(
        'command="/help",no-port-forwarding ssh-ed25519 AAAApeer fireos-device-peerhelp\n',
        encoding="utf-8",
    )
    # point cache at tmp
    monkeypatch.setattr(em, "state_dir", lambda: tmp_path / "state")
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "oneui-device.pub").write_text("ssh-ed25519 AAAAs24 oneui-device-fleet\n", encoding="utf-8")
    changed = em.apply_authorized_keys(ak)
    assert changed
    text = ak.read_text(encoding="utf-8")
    assert "oneui-device-fleet" in text
    assert "fireos-device-peerhelp" in text
    assert "command=" in text
    # second apply idempotent
    assert em.apply_authorized_keys(ak) is False


def test_apply_device_ssh_config_text_roundtrip():
    frag = em.render_device_ssh_config(
        user="u",
        tailscale_ip="100.0.0.1",
        lan_ip="",
        aliases=["mac"],
    )
    new, changed = em.apply_device_ssh_config_text("", frag)
    assert changed
    assert em.SSH_CFG_BEGIN in new
    new2, changed2 = em.apply_device_ssh_config_text(new, frag)
    assert changed2 is False


TERMUX_ROLE = ROOT / "ansible_collections/stayturgid/termux/roles/termux_userland"


def test_template_mac_lan_block_pins_like_the_python_renderer():
    import jinja2

    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TERMUX_ROLE / "templates")))
    out = env.get_template("ssh_config_control_et.j2").render(
        stayturgid_mac_peer={"user": "operator", "tailscale": "100.1.2.3", "lan": "192.0.2.1"},
    )
    lan = out.split("Host mac-lan\n")[1]
    assert "HostKeyAlias %s" % em.MAC_PEER_ALIAS in lan
    assert "StrictHostKeyChecking yes" in lan and "accept-new" not in lan
    assert "StrictHostKeyChecking accept-new" in out.split("Host mac-lan")[0]  # the Tailscale block is unchanged
    py = em.render_device_ssh_config(user="operator", tailscale_ip="100.1.2.3", lan_ip="192.0.2.1").split(
        "Host mac-lan\n"
    )[1]
    keys = lambda text: {ln.split()[0] for ln in text.splitlines() if ln.strip()}  # noqa: E731
    assert keys(lan) == keys(py)


def test_deploy_scans_then_pins_the_mac_host_key_under_the_alias():
    import yaml

    tasks = yaml.safe_load((TERMUX_ROLE / "tasks/control_et.yml").read_text())
    names = [t.get("name", "") for t in tasks]
    scan = next(n for n in names if n.startswith("Scan the control node's ssh host key"))
    assert any(n.startswith("Warn when the control node's host key could not be scanned") for n in names)
    pin = next(n for n in names if n.startswith("Pin the control node's host key under the alias mac"))
    assert names.index(scan) < names.index(pin)
    assert tasks[names.index(pin)]["ansible.builtin.known_hosts"]["state"] == "present"  # in place: never empty
    scan_task = tasks[names.index(scan)]
    # Per phone, not run_once: a run_once task takes its `when` from the first host only.
    assert scan_task["delegate_to"] == "localhost" and "run_once" not in scan_task
    assert scan_task["changed_when"] is False


# --- security & hardening tests ---------------------------------------------


import json
import os
import pwd
import socket
import stat
import subprocess
from types import SimpleNamespace

import pytest


def _set_fake_env(monkeypatch, key: str, value: str) -> None:
    if "\x00" in value:
        fake = dict(os.environ)
        fake[key] = value
        monkeypatch.setattr(os, "environ", fake)
    else:
        monkeypatch.setenv(key, value)


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "   ",
        " /abs/path",
        "/abs/path ",
        "relative/home",
        "./home",
        "/abs/\x00home",
        "/abs/\nhome",
        "/abs/\x1bhome",
        "/abs/\u202ehome",
    ],
)
def test_safe_home_rejects_bad_values_without_pwd_fallback(monkeypatch, bad_home):
    monkeypatch.delenv("STAYTURGID_CONFIG", raising=False)
    if bad_home is None:
        monkeypatch.delenv("HOME", raising=False)
    else:
        _set_fake_env(monkeypatch, "HOME", bad_home)

    def _no_pwd(_uid):
        raise AssertionError("pwd.getpwuid must not be called")

    monkeypatch.setattr(pwd, "getpwuid", _no_pwd)

    with pytest.raises(ValueError):
        em.config_root()
    with pytest.raises(ValueError):
        em.default_authorized_keys()
    with pytest.raises(ValueError):
        em.probe_control_ssh()


@pytest.mark.parametrize("env_var", ["STAYTURGID_CONFIG", "STAYTURGID_DEVICES_CONF"])
@pytest.mark.parametrize("bad_val", ["cfg\x00x", "cfg\nx", "cfg\rx", "cfg\x1bx", "cfg\u202ex"])
def test_env_paths_reject_control_bidi_nul(monkeypatch, env_var, bad_val):
    _set_fake_env(monkeypatch, env_var, bad_val)
    fn = em.config_root if env_var == "STAYTURGID_CONFIG" else em.default_devices_conf
    with pytest.raises(ValueError):
        fn()


def test_ssh_strict_host_key_normalization_and_injection_guard(monkeypatch):
    monkeypatch.delenv("STAYTURGID_SSH_STRICT_HOST_KEY", raising=False)
    monkeypatch.delenv("STAYTURGID_SSH_STRICTHOSTKEYCHECKING", raising=False)
    assert em.ssh_strict_host_key() == "accept-new"

    for raw, expected in [
        ("YES", "yes"),
        ("No", "no"),
        ("ASK", "ask"),
        ("Accept-New", "accept-new"),
        ("OFF", "off"),
    ]:
        monkeypatch.setenv("STAYTURGID_SSH_STRICT_HOST_KEY", raw)
        assert em.ssh_strict_host_key() == expected

    monkeypatch.setenv("STAYTURGID_SSH_STRICT_HOST_KEY", "")
    monkeypatch.setenv("STAYTURGID_SSH_STRICTHOSTKEYCHECKING", "YES")
    assert em.ssh_strict_host_key() == "yes"

    for bad in [
        "yes\nProxyCommand id",
        "yes ",
        " yes",
        "maybe",
        "yes\x00",
        "yes\u202e",
        "   ",
    ]:
        _set_fake_env(monkeypatch, "STAYTURGID_SSH_STRICT_HOST_KEY", bad)
        with pytest.raises(ValueError):
            em.ssh_strict_host_key()
        with pytest.raises(ValueError):
            em.ssh_host_key_cli_opts()
        with pytest.raises(ValueError):
            em.ssh_host_key_config_lines()


@pytest.mark.parametrize(
    "bad_kh",
    [
        "known hosts",
        "known_hosts\nProxyCommand id",
        "known_hosts\rProxyCommand id",
        "known_hosts\x00",
        "known_hosts\x1b",
        "known_hosts\u202e",
        "   ",
    ],
)
def test_ssh_known_hosts_rejects_whitespace_and_control_chars(monkeypatch, bad_kh):
    monkeypatch.setenv("STAYTURGID_SSH_STRICT_HOST_KEY", "yes")
    _set_fake_env(monkeypatch, "STAYTURGID_SSH_KNOWN_HOSTS", bad_kh)
    with pytest.raises(ValueError):
        em.ssh_host_key_cli_opts()
    with pytest.raises(ValueError):
        em.ssh_host_key_config_lines()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"user": "op\nProxyCommand id", "tailscale_ip": "100.1.2.3"},
        {"user": "op user", "tailscale_ip": "100.1.2.3"},
        {"user": "-op", "tailscale_ip": "100.1.2.3"},
        {"user": "op\x00", "tailscale_ip": "100.1.2.3"},
        {"user": "op\u202e", "tailscale_ip": "100.1.2.3"},
        {"user": "op", "tailscale_ip": "100.1.2.3\nProxyCommand id"},
        {"user": "op", "tailscale_ip": "-100.1.2.3"},
        {"user": "op", "tailscale_ip": "100.1.2.3 100.1.2.4"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "lan_ip": "192.0.2.1\nUser root"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "lan_ip": "-192.0.2.1"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "lan_ip": "192.0.2.1\x00"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "aliases": ["-bad"]},
        {"user": "op", "tailscale_ip": "100.1.2.3", "aliases": ["mac\nProxyCommand id"]},
        {"user": "op", "tailscale_ip": "100.1.2.3", "hostname_aliases": ["host alias"]},
        {"user": "op", "tailscale_ip": "100.1.2.3", "hostname_aliases": ["-host"]},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "../id_ed25519"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "sub/id_ed25519"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "sub\\id_ed25519"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "."},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": ".."},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "-id"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "id\nProxyCommand id"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "id\x00"},
        {"user": "op", "tailscale_ip": "100.1.2.3", "identity": "id\u202e"},
    ],
)
def test_render_device_ssh_config_rejects_injection_and_traversal(kwargs):
    with pytest.raises(ValueError):
        em.render_device_ssh_config(**kwargs)


@pytest.mark.parametrize(
    "bad_comment",
    [
        'ok\ncommand="evil" ssh-ed25519 BBBB',
        "ok\rbad",
        "ok\x00bad",
        "ok\x1bbad",
        "ok\u202ebad",
    ],
)
def test_normalize_pubkey_line_rejects_injection_in_comment_and_line(bad_comment):
    valid_key = "ssh-ed25519 AAAATEST original"
    assert em.normalize_pubkey_line(valid_key, comment=bad_comment) is None
    assert em.normalize_pubkey_line(valid_key + "\nsecond-line") is None
    assert em.normalize_pubkey_line(valid_key + "\r") is None
    assert em.normalize_pubkey_line(valid_key + "\x00") is None
    assert em.normalize_pubkey_line(valid_key + "\u202e") is None


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "   ",
        ".",
        "..",
        ".hidden",
        "../../etc/passwd",
        "host\x00evil",
        "host\nevil",
        "host\u202eevil",
    ],
)
def test_pubkey_cache_path_blocks_traversal_and_bad_chars(tmp_path, monkeypatch, bad_host):
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path))
    with pytest.raises(ValueError):
        em.pubkey_cache_path(bad_host)


def test_pubkey_cache_path_valid(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path))
    p = em.pubkey_cache_path("oneui-device")
    assert p == tmp_path / "state" / em.STATE_SUBDIR / "oneui-device.pub"


def test_load_control_facts_safe_read_and_strict_json(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path))
    facts_file = em.control_facts_path()
    target = tmp_path / "target.json"
    target.write_text('{"user": "real"}', encoding="utf-8")

    # Symlink rejected
    facts_file.symlink_to(target)
    assert em.load_control_facts() == {}
    facts_file.unlink()

    # FIFO rejected without blocking
    if hasattr(os, "mkfifo"):
        os.mkfifo(facts_file)
        assert em.load_control_facts() == {}
        facts_file.unlink()

    # Oversized rejected
    facts_file.write_bytes(b"{" + b" " * (1024 * 1024 + 16) + b"}")
    assert em.load_control_facts() == {}

    # Invalid UTF-8 rejected
    facts_file.write_bytes(b"\xff\xfe")
    assert em.load_control_facts() == {}

    # Strict JSON rejections: duplicate keys, NaN, Infinity, 1e999, deep nesting
    for bad_json in [
        '{"a": 1, "a": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        "[" * 2000 + "]" * 2000,
    ]:
        facts_file.write_text(bad_json, encoding="utf-8")
        assert em.load_control_facts() == {}

    # Valid JSON still loads
    facts_file.write_text('{"user": "ok", "et_port": 2022}', encoding="utf-8")
    assert em.load_control_facts() == {"user": "ok", "et_port": 2022}


def test_list_cached_pubkeys_skips_unsafe_entries(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path))
    sd = em.state_dir()
    real_outside = tmp_path / "outside.pub"
    real_outside.write_text("ssh-ed25519 AAAAoutside outside\n", encoding="utf-8")
    (sd / "sym.pub").symlink_to(real_outside)
    if hasattr(os, "mkfifo"):
        os.mkfifo(sd / "pipe.pub")
    (sd / "big.pub").write_bytes(b"ssh-ed25519 " + b"A" * (1024 * 1024 + 16))
    (sd / "badutf8.pub").write_bytes(b"\xff\xfe")
    (sd / "twoline.pub").write_text("ssh-ed25519 AAAAone one\nssh-ed25519 AAAAtwo two\n", encoding="utf-8")
    (sd / "good.pub").write_text("ssh-ed25519 AAAAgood good-fleet\n", encoding="utf-8")

    assert em.list_cached_pubkeys() == ["ssh-ed25519 AAAAgood good-fleet"]


def test_hosts_from_devices_conf_safe_read(tmp_path):
    target = tmp_path / "target.conf"
    target.write_text("oneui-device - 100.1.2.3\n", encoding="utf-8")

    sym = tmp_path / "sym.conf"
    sym.symlink_to(target)
    assert em.hosts_from_devices_conf(sym) == []

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.conf"
        os.mkfifo(fifo)
        assert em.hosts_from_devices_conf(fifo) == []

    big = tmp_path / "big.conf"
    big.write_bytes(b"a - 100.0.0.1\n" + b"#" * (1024 * 1024 + 16))
    assert em.hosts_from_devices_conf(big) == []

    bad = tmp_path / "bad.conf"
    bad.write_bytes(b"\xff\xfe")
    assert em.hosts_from_devices_conf(bad) == []

    assert em.hosts_from_devices_conf(target) == ["oneui-device"]


def test_atomic_save_control_facts_and_cache_pubkey_refuse_symlinks_and_nan(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path))
    facts_file = em.control_facts_path()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep-me", encoding="utf-8")

    # Symlink target refused for save_control_facts
    facts_file.symlink_to(victim)
    with pytest.raises(OSError):
        em.save_control_facts({"user": "attacker"})
    assert victim.read_text(encoding="utf-8") == "keep-me"
    facts_file.unlink()

    # Dangling symlink refused for save_control_facts
    dangling_target = tmp_path / "missing.json"
    facts_file.symlink_to(dangling_target)
    with pytest.raises(OSError):
        em.save_control_facts({"user": "attacker"})
    assert not dangling_target.exists()
    facts_file.unlink()

    # Non-finite rejected via allow_nan=False
    em.save_control_facts({"user": "safe"})
    with pytest.raises(ValueError):
        em.save_control_facts({"bad": float("nan")})
    with pytest.raises(ValueError):
        em.save_control_facts({"bad": float("inf")})
    assert json.loads(facts_file.read_text(encoding="utf-8")) == {"user": "safe"}
    assert stat.S_IMODE(facts_file.stat().st_mode) == 0o644

    # Symlink refused for cache_pubkey
    pub = em.pubkey_cache_path("oneui-device")
    pub.symlink_to(victim)
    with pytest.raises(OSError):
        em.cache_pubkey("oneui-device", "ssh-ed25519 AAAAone")
    assert victim.read_text(encoding="utf-8") == "keep-me"
    pub.unlink()

    # Valid cache_pubkey writes atomically with 0o644
    saved = em.cache_pubkey("oneui-device", "ssh-ed25519 AAAAone")
    assert saved == "ssh-ed25519 AAAAone oneui-device-fleet"
    assert stat.S_IMODE(pub.stat().st_mode) == 0o644

    # Bad host refused
    with pytest.raises(ValueError):
        em.cache_pubkey("..", "ssh-ed25519 AAAAone")

    # Temp file cleaned up on replace failure
    sd = em.state_dir()
    dest = sd / "cleanup.txt"

    def _boom(_src, _dst):
        raise RuntimeError("replace failed")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(RuntimeError, match="replace failed"):
        em._atomic_write_text(dest, "data")
    assert not list(sd.glob(".cleanup.txt.*.tmp"))


@pytest.mark.parametrize("bad_port", [True, False, 0, -1, 65536, 2022.0, "2022"])
def test_port_guards_merge_control_facts_and_etserver_listening(tmp_path, monkeypatch, bad_port):
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path))
    with pytest.raises(ValueError):
        em.merge_control_facts(et_port=bad_port)
    with pytest.raises(ValueError):
        em.merge_control_facts(ssh_port=bad_port)

    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should not connect")),
    )
    assert em.etserver_listening(port=bad_port) is False
    for bad_host in ["", "127.0.0.1 ", "127.0.0.1\x00", "127.0.0.1\u202e"]:
        assert em.etserver_listening(port=2022, host=bad_host) is False


def test_subprocess_guards_collect_probe_and_launchd(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("STAYTURGID_CONFIG", str(tmp_path / "cfg"))

    for bad_host in ["-oProxyCommand=id", "host\x00x", "host\nx", "host\u202ex", "host name", ""]:
        with pytest.raises(ValueError):
            em.collect_fleet_pubkey(bad_host)
        with pytest.raises(ValueError):
            em.probe_control_ssh(host_token=bad_host)

    for bad_timeout in [True, False, 0, -5, 86401, 5.0]:
        with pytest.raises(ValueError):
            em.collect_fleet_pubkey("oneui-device", timeout=bad_timeout)
        with pytest.raises(ValueError):
            em.probe_control_ssh(host_token="mac", timeout=bad_timeout)

    for bad_user in ["-root", "root\x00", "root\n", "root\u202e", "root user"]:
        with pytest.raises(ValueError):
            em.probe_control_ssh(host_token="100.1.2.3", user=bad_user)

    for bad_ident in ["../id_rsa", "a/b", "a\\b", ".", "..", "-i", "id\x00", "id\n", "id\u202e"]:
        with pytest.raises(ValueError):
            em.probe_control_ssh(host_token="mac", identity=bad_ident)

    # Verify "--", stdin=DEVNULL, encoding="utf-8", errors="replace", and error sanitization
    calls = []

    def _fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=1, stdout="", stderr="err\x1b\u202e\nline2\x00")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    ok, msg = em.collect_fleet_pubkey("oneui-device", timeout=5)
    assert ok is False
    assert "\x1b" not in msg and "\u202e" not in msg and "\n" not in msg and "\x00" not in msg
    assert "err" in msg and "line2" in msg
    cmd, kw = calls[-1]
    assert cmd[cmd.index("--") + 1] == "oneui-device"
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"

    ok, msg = em.probe_control_ssh(host_token="100.1.2.3", user="op", timeout=5)
    assert ok is False
    assert "\x1b" not in msg and "\u202e" not in msg and "\n" not in msg and "\x00" not in msg
    cmd, kw = calls[-1]
    assert cmd[cmd.index("--") + 1] == "op@100.1.2.3"
    assert kw["stdin"] is subprocess.DEVNULL
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"

    # Non-int returncode rejected strictly in all three subprocess helpers
    for bad_rc in [False, 0.0, None, "0"]:
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *_a, _rc=bad_rc, **_kw: SimpleNamespace(
                returncode=_rc,
                stdout="state = running\nssh-ed25519 AAAAone one\n",
                stderr="",
            ),
        )
        assert em.collect_fleet_pubkey("oneui-device")[0] is False
        assert em.probe_control_ssh(host_token="mac")[0] is False
        assert em.etserver_launchd_running() is False

    # Subprocess exceptions caught cleanly
    for exc in [OSError("nope"), ValueError("bad"), OverflowError("big"), subprocess.SubprocessError("sub")]:
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *_a, _e=exc, **_kw: (_ for _ in ()).throw(_e),
        )
        assert em.collect_fleet_pubkey("oneui-device")[0] is False
        assert em.probe_control_ssh(host_token="mac")[0] is False
        assert em.etserver_launchd_running() is None
