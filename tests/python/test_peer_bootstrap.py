"""Unit tests for peer bootstrap / rish helpers (no device required)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

import stayturgid_handsets as th
import stayturgid_peer_bootstrap as pb


def test_peer_endpoints_prefer_lan():
    assert pb.peer_endpoints({"lan": "192.0.2.1", "tailscale": "100.1.2.3"}) == [
        "192.0.2.1",
        "100.1.2.3",
    ]
    assert pb.peer_endpoints({"lan": "-", "tailscale": "100.1.2.3"}) == ["100.1.2.3"]


def test_self_adb_targets(tmp_path):
    cfg = {
        "self": {"lan": "192.0.2.13", "tailscale": "100.0.0.13", "usb_serial": "HD8SERIAL1"},
        "peers": [],
    }
    assert pb.self_adb_targets(cfg) == [
        "192.0.2.13:5555",
        "100.0.0.13:5555",
    ]


def test_bootstrap_skips_can_help_false(monkeypatch, tmp_path):
    peers = {
        "self": {"lan": "1.2.3.4", "tailscale": "100.0.0.11", "usb_serial": "HD8SERIAL1"},
        "handsets_port": 9012,
        "peers": [
            {
                "name": "fireos-device",
                "lan": "9.9.9.9",
                "tailscale": "100.9.9.9",
                "can_help": False,
            }
        ],
    }
    path = tmp_path / "peers"
    path.write_text(json.dumps(peers))
    monkeypatch.setattr(pb, "FLEET_KEY", str(tmp_path / "key"))
    monkeypatch.setattr(pb, "PEERHELP_KEY", str(tmp_path / "missing-peerhelp"))
    (tmp_path / "key").write_text("x")
    monkeypatch.setattr(pb, "_wire_ping", lambda port: False)
    monkeypatch.setattr(pb, "_tcp_open", lambda *a, **k: True)

    called = []

    def boom(*a, **k):
        called.append(1)
        raise AssertionError("should not SSH to can_help=false")

    monkeypatch.setattr(pb, "_ssh_help", boom)
    ok, detail = pb.bootstrap_handsets(peers_path=str(path))
    assert ok is False
    assert called == []
    assert "no peers" in detail or detail == "no peers reachable"


def test_peer_ssh_port_mac():
    assert pb._peer_ssh_port({"ssh_port": 22, "kind": "mac"}) == 22
    assert pb._peer_ssh_port({}) == 8022


def test_identity_prefers_peerhelp(tmp_path, monkeypatch):
    ph = tmp_path / "id_ed25519_peerhelp"
    ph.write_text("x")
    monkeypatch.setattr(pb, "PEERHELP_KEY", str(ph))
    monkeypatch.setattr(pb, "FLEET_KEY", str(tmp_path / "fleet"))
    assert pb._identity_for_peer({"kind": "termux"}) == str(ph)


def test_remote_help_cmd_force_vs_fleet(tmp_path, monkeypatch):
    ph = str(tmp_path / "id_ed25519_peerhelp")
    fleet = str(tmp_path / "id_ed25519_fleet")
    short = pb._remote_help_cmd(
        {"kind": "termux"},
        verb="handsets-start",
        target="1.2.3.4:5555",
        port=9012,
        identity=ph,
        serial="HD8SERIAL1",
    )
    assert short == "handsets-start --target 1.2.3.4:5555 --serial HD8SERIAL1 --port 9012"
    mac = pb._remote_help_cmd(
        {
            "kind": "mac",
            "help_cmd": "python3 $HOME/stayturgid/control/bin/fire_peer_help.py",
        },
        verb="shizuku-start",
        target="1.2.3.4:5555",
        port=9012,
        identity=fleet,
        serial="HD8SERIAL1",
    )
    assert mac.startswith("python3 $HOME/stayturgid/control/bin/fire_peer_help.py")
    assert "shizuku-start" in mac
    termux = pb._remote_help_cmd(
        {"kind": "termux"},
        verb="ping",
        target="1.2.3.4:5555",
        port=9012,
        identity=fleet,
        serial="HD8SERIAL1",
    )
    assert "--serial HD8SERIAL1" in mac and "--serial HD8SERIAL1" in termux
    assert "stayturgid_peer_help.py" in termux
    assert termux.startswith("export PATH=")


def test_handsets_enabled_with_peer_on_fire(monkeypatch, tmp_path):
    monkeypatch.setenv("STAYTURGID_HANDSETS", "1")
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")
    monkeypatch.setenv("STAYTURGID_PEER_BOOTSTRAP", "1")
    peers = tmp_path / "peers"
    peers.write_text("{}")
    monkeypatch.setattr(th, "_PEERS_PATH", str(peers))
    monkeypatch.setattr(th.sh, "privileged_shell_expected", lambda: False)
    assert th.enabled() is True
    assert th._peer_bootstrap_enabled() is True


def test_handsets_disabled_without_peers_on_fire(monkeypatch, tmp_path):
    monkeypatch.setenv("STAYTURGID_HANDSETS", "1")
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")
    monkeypatch.setattr(th, "_PEERS_PATH", str(tmp_path / "missing"))
    monkeypatch.setattr(th.sh, "privileged_shell_expected", lambda: False)
    assert th.enabled() is False


def test_bootstrap_ssh_user_arg(monkeypatch):
    monkeypatch.setattr(pb, "DEFAULT_SSH_USER", "original-user")
    pb.main(["--ssh-user", "custom-user", "--port", "9012"])
    assert pb.DEFAULT_SSH_USER == "custom-user"


def _captured_ssh_argv(monkeypatch, tmp_path, peer, host):
    monkeypatch.setattr(pb, "FLEET_KEY", str(tmp_path / "fleet"))
    monkeypatch.setattr(pb, "PEERHELP_KEY", str(tmp_path / "missing-peerhelp"))
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(pb.subprocess, "run", fake_run)
    pb._ssh_help(host, verb="handsets-start", target="192.0.2.13:5555", port=9012, serial="HD8SERIAL1", peer=peer)
    return seen["argv"]


def _opts(argv):
    return [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]


def test_peer_ssh_pins_the_host_key_to_the_peer_name_on_both_endpoints(monkeypatch, tmp_path):
    peer = {"name": "s24", "ssh_port": 8022, "ssh_user": "termux"}
    for host in ("192.168.68.56", "100.123.218.30"):  # LAN (DHCP) and Tailscale share one alias
        opts = _opts(_captured_ssh_argv(monkeypatch, tmp_path, peer, host))
        assert "HostKeyAlias=s24" in opts
        assert "StrictHostKeyChecking=yes" in opts
        assert not any("accept-new" in o or o.endswith("=no") for o in opts)


def test_peer_ssh_without_a_name_still_fails_closed(monkeypatch, tmp_path):
    opts = _opts(_captured_ssh_argv(monkeypatch, tmp_path, {"ssh_port": 8022}, "192.0.2.7"))
    assert "StrictHostKeyChecking=yes" in opts and "HostKeyAlias=192.0.2.7" in opts


def test_peer_ssh_alias_matches_the_known_hosts_names_the_deploy_writes():
    """The mesh writes `[<inventory name>]:<port>` and the control-ET tasks `mac`: the alias must be the peer `name`."""
    import yaml

    tpl = (REPO / "ansible_collections/stayturgid/termux/roles/termux_userland/templates/peers.json.j2").read_text()
    assert "'name': h," in tpl and "'name': 'mac'," in tpl
    tasks = yaml.safe_load(
        (REPO / "ansible_collections/stayturgid/termux/roles/termux_userland/tasks/control_et.yml").read_text()
    )
    pin = next(t for t in tasks if t.get("name", "").startswith("Pin the control node's host key under the alias mac"))
    args = pin["ansible.builtin.known_hosts"]
    # HostKeyAlias is looked up bare (no [alias]:port form), whatever the Mac's ssh port.
    assert args["state"] == "present" and args["name"] == "mac" and args["key"].startswith("mac ")


def test_mesh_known_hosts_carry_a_bare_line_per_peer_for_hostkeyalias():
    import json
    import re

    import jinja2

    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(
            str(REPO / "ansible_collections/stayturgid/termux/roles/termux_userland/templates")
        )
    )
    env.filters["to_json"] = json.dumps
    env.filters["split"] = lambda v, sep=None: v.split(sep)
    env.tests["file"] = lambda path: False
    out = env.get_template("known_hosts_mesh.j2").render(
        groups={"stayturgid": ["s24", "t2e"]},
        inventory_hostname="s24",
        stayturgid_ssh_mesh_group="stayturgid",
        stayturgid_ssh_mesh_host_keys_dir="/nonexistent",
        hostvars={
            "t2e": {
                "inventory_hostname": "t2e",
                "ansible_host": "100.73.253.10",
                "ansible_port": 8022,
                "device_lan_ip": "192.168.68.62",
                "stayturgid_sshd_host_pubkey": "ssh-ed25519 AAAAKEY comment",
                "stayturgid_ssh_known_host_aliases": ["t2e", "100.73.253.10", "192.168.68.62"],
            }
        },
    )
    names = [e["name"] for e in json.loads(out)]
    assert "t2e" in names  # what `HostKeyAlias=t2e` looks up
    assert "[t2e]:8022" in names and "[192.168.68.62]:8022" in names  # the host-name forms stay
    assert all(re.match(r"^t2e ssh-ed25519 AAAAKEY$", e["key"]) for e in json.loads(out) if e["name"] == "t2e")


# --- #328: the helper identity-checks the adb target against self.usb_serial -------------------


def _peers_cfg(tmp_path, usb_serial):
    cfg = {
        "self": {"lan": "192.0.2.13", "tailscale": "100.0.0.13", "usb_serial": usb_serial},
        "handsets_port": 9012,
        "peers": [{"name": "s24", "lan": "192.0.2.7", "tailscale": "100.0.0.7", "can_help": True}],
    }
    path = tmp_path / "peers"
    path.write_text(json.dumps(cfg))
    return str(path)


def _arm(monkeypatch, tmp_path):
    (tmp_path / "key").write_text("x")
    monkeypatch.setattr(pb, "FLEET_KEY", str(tmp_path / "key"))
    monkeypatch.setattr(pb, "PEERHELP_KEY", str(tmp_path / "missing-peerhelp"))
    monkeypatch.setattr(pb, "_wire_ping", lambda port: False)
    monkeypatch.setattr(pb, "_tcp_open", lambda *a, **k: True)


@pytest.mark.parametrize("serial", ["", "-", None, "a b", "x;rm -rf", "--version", "a" * 80])
def test_self_usb_serial_rejects_unusable_values(serial):
    assert pb.self_usb_serial({"self": {"usb_serial": serial}}) is None


def test_self_usb_serial_accepts_a_real_serial():
    assert pb.self_usb_serial({"self": {"usb_serial": " 4HW0123456789 "}}) == "4HW0123456789"


@pytest.mark.parametrize("serial", ["", "-", "a b"])
@pytest.mark.parametrize("verb", ["handsets", "shizuku"])
def test_bootstrap_refuses_to_ask_a_helper_without_a_usable_serial(monkeypatch, tmp_path, serial, verb):
    _arm(monkeypatch, tmp_path)
    monkeypatch.setattr(pb, "_ssh_help", lambda *a, **k: pytest.fail("no helper may be asked without a serial"))
    path = _peers_cfg(tmp_path, serial)
    ok, detail = (pb.bootstrap_handsets if verb == "handsets" else pb.bootstrap_shizuku)(peers_path=path)
    assert ok is False and "usb_serial" in detail


@pytest.mark.parametrize("verb", ["handsets", "shizuku"])
def test_bootstrap_passes_the_serial_to_every_helper_request(monkeypatch, tmp_path, verb):
    _arm(monkeypatch, tmp_path)
    seen = []

    def fake(host, **kwargs):
        seen.append(kwargs)
        return type("R", (), {"returncode": 1, "stdout": "", "stderr": "refused"})()

    monkeypatch.setattr(pb, "_ssh_help", fake)
    path = _peers_cfg(tmp_path, "HD8SERIAL1")
    (pb.bootstrap_handsets if verb == "handsets" else pb.bootstrap_shizuku)(peers_path=path)
    assert seen and all(k["serial"] == "HD8SERIAL1" for k in seen)


# --- Hardening tests: HOME, dirfd/symlink, validation, sockets, JSON, subprocess, sanitizer ---


def test_resolve_home_fallback_only_when_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(pb.Path, "home", classmethod(lambda cls: tmp_path))
    assert pb._resolve_home({}) == str(tmp_path)


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        None,
        "   ",
        " /opt/u",
        "/opt/u ",
        "/opt/my u",
        "relative/path",
        "~/sub",
        "/opt/../etc",
        "/opt/a\x00b",
        "/opt/a\nb",
        "/opt/a\u200bb",  # Cf
        "/opt/a\ud800b",  # Cs
        "/opt/a\u2028b",  # Zl
        "/opt/a\u2029b",  # Zp
        123,
    ],
)
def test_resolve_home_rejects_present_but_invalid(bad_home):
    with pytest.raises(ValueError):
        pb._resolve_home({"HOME": bad_home})


def test_read_regular_file_rejects_symlink_and_traversal(tmp_path):
    real = tmp_path / "real_peers"
    real.write_text("{}")
    link = tmp_path / "link_peers"
    link.symlink_to(real)
    with pytest.raises(OSError):
        pb._read_regular_file_bytes(str(link), max_bytes=1024)
    sub = tmp_path / "sub"
    sub.mkdir()
    with pytest.raises(ValueError):
        pb._read_regular_file_bytes(str(sub / ".." / "real_peers"), max_bytes=1024)


def test_read_regular_file_rejects_dir_symlink_ancestor(tmp_path):
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "peers").write_text("{}")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        pb._read_regular_file_bytes(str(link_dir / "peers"), max_bytes=1024)


def test_read_regular_file_rejects_fifo_and_oversize(tmp_path):
    import os

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        pb._read_regular_file_bytes(str(fifo), max_bytes=1024)
    big = tmp_path / "big"
    big.write_bytes(b"x" * 200)
    with pytest.raises(ValueError):
        pb._read_regular_file_bytes(str(big), max_bytes=100)


def test_read_known_hosts_bounded_regular_file(tmp_path):
    kh = tmp_path / "known_hosts"
    kh.write_text("host.example ssh-ed25519 AAAA\n", encoding="utf-8")
    assert "host.example" in pb.read_known_hosts(str(kh))


def test_darwin_root_symlink_validation(monkeypatch):
    import errno
    import os
    import stat

    real_open = os.open
    real_close = os.close
    real_fstat = os.fstat
    real_lstat = os.lstat
    real_readlink = os.readlink

    monkeypatch.setattr(pb.sys, "platform", "darwin")
    closed: list[int] = []

    def fake_close(fd):
        if fd in (10, 20, 30):
            closed.append(fd)
            return None
        return real_close(fd)

    def fake_open(path, flags, dir_fd=None):
        if dir_fd in (10, 20):
            if path == "var" and dir_fd == 10:
                raise OSError(errno.ELOOP, "symlink")
            if path == "private" and dir_fd == 10:
                return 20
            if path == "var" and dir_fd == 20:
                return 30
            raise AssertionError(f"unexpected open: {path!r} dir_fd={dir_fd!r}")
        return real_open(path, flags) if dir_fd is None else real_open(path, flags, dir_fd=dir_fd)

    class _St:
        def __init__(self, mode, uid):
            self.st_mode = mode
            self.st_uid = uid

    def fake_lstat(p, dir_fd=None):
        if dir_fd == 10:
            return _St(stat.S_IFLNK | 0o777, 0)
        return real_lstat(p) if dir_fd is None else real_lstat(p, dir_fd=dir_fd)

    def fake_readlink(p, dir_fd=None):
        if dir_fd == 10:
            return "private/var"
        return real_readlink(p) if dir_fd is None else real_readlink(p, dir_fd=dir_fd)

    monkeypatch.setattr(pb.os, "close", fake_close)
    monkeypatch.setattr(pb.os, "open", fake_open)
    monkeypatch.setattr(pb.os, "lstat", fake_lstat)
    monkeypatch.setattr(pb.os, "readlink", fake_readlink)
    monkeypatch.setattr(
        pb.os,
        "fstat",
        lambda fd: _St(stat.S_IFDIR | 0o755, 0) if fd in (20, 30) else real_fstat(fd),
    )

    assert pb._open_dir_component(10, "var", idx=0, dir_flags=0) == 30
    assert closed == [20]

    # Non-root /private target must fail and close BOTH fds.
    closed.clear()
    monkeypatch.setattr(
        pb.os,
        "fstat",
        lambda fd: _St(stat.S_IFDIR | 0o755, 0 if fd == 20 else 501) if fd in (20, 30) else real_fstat(fd),
    )
    with pytest.raises(ValueError, match="untrusted /private target"):
        pb._open_dir_component(10, "var", idx=0, dir_flags=0)
    assert set(closed) == {20, 30}

    # Group/world-writable non-sticky /private must fail and close fd 20.
    for bad_mode in (0o777, 0o775, 0o757):
        closed.clear()
        monkeypatch.setattr(
            pb.os,
            "fstat",
            lambda fd, m=bad_mode: (
                _St(stat.S_IFDIR | (m if fd == 20 else 0o755), 0) if fd in (20, 30) else real_fstat(fd)
            ),
        )
        with pytest.raises(ValueError, match="untrusted /private directory"):
            pb._open_dir_component(10, "var", idx=0, dir_flags=0)
        assert closed == [20]

    # Group/world-writable non-sticky target must fail and close BOTH fds.
    for bad_mode in (0o777, 0o775, 0o757):
        closed.clear()
        monkeypatch.setattr(
            pb.os,
            "fstat",
            lambda fd, m=bad_mode: (
                _St(stat.S_IFDIR | (0o755 if fd == 20 else m), 0) if fd in (20, 30) else real_fstat(fd)
            ),
        )
        with pytest.raises(ValueError, match="untrusted /private target"):
            pb._open_dir_component(10, "var", idx=0, dir_flags=0)
        assert set(closed) == {20, 30}

    # Root-owned sticky world-writable directory (e.g., /private/tmp 0o1777) is allowed.
    closed.clear()
    monkeypatch.setattr(
        pb.os,
        "fstat",
        lambda fd: _St(stat.S_IFDIR | (0o755 if fd == 20 else 0o1777), 0) if fd in (20, 30) else real_fstat(fd),
    )
    assert pb._open_dir_component(10, "var", idx=0, dir_flags=0) == 30
    assert closed == [20]

    # idx != 0 must not follow even on darwin.
    with pytest.raises(OSError):
        pb._open_dir_component(10, "var", idx=1, dir_flags=0)


@pytest.mark.parametrize("port", [1, 22, 8022, 65535, "1", "9012", "65535"])
def test_parse_port_accepts_valid(port):
    assert type(pb._parse_port(port)) is int
    assert 1 <= pb._parse_port(port) <= 65535


@pytest.mark.parametrize(
    "bad_port",
    [0, -1, 65536, True, False, 10**400, 9012.0, "", "0", "08022", "000022", "123456", "9" * 5000, " 22", "+22", None],
)
def test_parse_port_rejects_invalid(bad_port):
    with pytest.raises(ValueError):
        pb._parse_port(bad_port)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("peer.example.com", "peer.example.com"),
        ("s24", "s24"),
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("[::1]", "::1"),
    ],
)
def test_validate_host_accepts_valid(raw, expected):
    assert pb._validate_host(raw) == expected


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "-evil",
        "bad host",
        "host;id",
        "999.1.2.3",
        "01.2.3.4",
        "1.2.3",
        "[::1",
        "::1]",
        "[fe80::1%eth0]",
        "fe80::1%eth0",
        "host\nProxyCommand=id",
        "user@host.example",
        "host..example",
        None,
    ],
)
def test_validate_host_rejects_invalid(bad_host):
    with pytest.raises(ValueError):
        pb._validate_host(bad_host)


@pytest.mark.parametrize("bad_user", ["", "-evil", "a b", "a@b", "a;id", "u\nx", "a" * 65, True, None])
def test_validate_ssh_user_rejects_invalid(bad_user):
    with pytest.raises(ValueError):
        pb._validate_ssh_user(bad_user)


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "-c id",
        "python3 -c id",
        "python3 /opt/a;rm -rf /",
        "python3 $(id)",
        "python3 /opt/a\nid",
        "python3 $OTHER/script.py",
        "python3 $HOME/a;id",
        "python3 /opt/../etc/script.py",
        "python3\t/opt/script.py",
        " python3 /opt/script.py",
        "   ",
    ],
)
def test_remote_help_cmd_rejects_unsafe_help_cmd(bad_cmd, tmp_path):
    with pytest.raises(ValueError):
        pb._remote_help_cmd(
            {"kind": "mac", "help_cmd": bad_cmd},
            verb="handsets-start",
            target="192.0.2.1:5555",
            port=9012,
            identity=str(tmp_path / "id_ed25519_fleet"),
            serial="HD8SERIAL1",
        )


def test_validate_help_cmd_rejects_empty():
    with pytest.raises(ValueError):
        pb._validate_help_cmd("")


def test_ssh_help_passes_double_dash_and_subprocess_guards(monkeypatch, tmp_path):
    monkeypatch.setattr(pb, "FLEET_KEY", str(tmp_path / "id_ed25519_fleet"))
    monkeypatch.setattr(pb, "PEERHELP_KEY", str(tmp_path / "missing"))
    seen: dict = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

    monkeypatch.setattr(pb.subprocess, "run", fake_run)
    pb._ssh_help(
        "[2001:db8::1]",
        verb="handsets-start",
        target="192.0.2.1:5555",
        port=9012,
        serial="HD8SERIAL1",
        peer={"name": "peer1", "ssh_port": 8022, "ssh_user": "termux"},
        timeout=15,
    )
    argv = seen["argv"]
    dd = argv.index("--")
    assert argv[dd + 1] == "termux@2001:db8::1"
    kw = seen["kwargs"]
    assert kw["stdin"] is pb.subprocess.DEVNULL
    assert kw["close_fds"] is True
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"
    assert kw["timeout"] == 15.0


def test_bootstrap_rejects_bool_returncode(monkeypatch, tmp_path):
    _arm(monkeypatch, tmp_path)
    path = _peers_cfg(tmp_path, "HD8SERIAL1")
    monkeypatch.setattr(
        pb,
        "_ssh_help",
        lambda *a, **k: type("R", (), {"returncode": False, "stdout": "spoof", "stderr": ""})(),
    )
    ok, detail = pb.bootstrap_handsets(peers_path=path)
    assert ok is False
    assert "rc=invalid" in detail


@pytest.mark.parametrize("bad_timeout", [0, -1.0, float("nan"), float("inf"), True, 10**400, 9999.0])
def test_socket_and_ssh_reject_bad_timeout(bad_timeout):
    with pytest.raises(ValueError):
        pb._tcp_open("127.0.0.1", 8022, timeout=bad_timeout)
    with pytest.raises(ValueError):
        pb._wire_ping(9012, timeout=bad_timeout)


def test_wire_ping_rejects_oversized_frame_and_closes_socket(monkeypatch):
    import struct

    events: list[str] = []

    class FakeSock:
        def __init__(self):
            self._buf = struct.pack(">I", 0x7FFFFFFF)
            self._sent = False

        def settimeout(self, t):
            assert t > 0

        def sendall(self, data):
            self._sent = True

        def recv(self, n):
            chunk, self._buf = self._buf[:n], self._buf[n:]
            return chunk

        def close(self):
            events.append("closed")

    monkeypatch.setattr(pb.socket, "create_connection", lambda *a, **k: FakeSock())
    assert pb._wire_ping(9012, timeout=2.0) is False
    assert events == ["closed"]


def test_wire_ping_accepts_pong(monkeypatch):
    import struct

    closed = []

    class FakeSock:
        def __init__(self):
            self._buf = struct.pack(">I", 4) + b"pong"

        def settimeout(self, t):
            assert t > 0

        def sendall(self, data):
            pass

        def recv(self, n):
            chunk, self._buf = self._buf[:n], self._buf[n:]
            return chunk

        def close(self):
            closed.append(True)

    monkeypatch.setattr(pb.socket, "create_connection", lambda *a, **k: FakeSock())
    assert pb._wire_ping(9012, timeout=2.0) is True
    assert closed == [True]


def test_json_scanner_rejects_before_loads(monkeypatch):
    monkeypatch.setattr(pb.json, "loads", lambda *a, **k: pytest.fail("json.loads must not be called"))
    with pytest.raises(ValueError):
        pb._loads_json_strict("[" + "[]," * 100_005 + "[]]")
    with pytest.raises(ValueError):
        pb._loads_json_strict("[" * 40 + "]" * 40)
    with pytest.raises(ValueError):
        pb._loads_json_strict("[" + "1" * 4301 + "]")


@pytest.mark.parametrize(
    "bad_json",
    [
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e309}',
        '{"a": "\\uD800"}',
        '{"\\uD800": "ok"}',
    ],
)
def test_json_strict_rejects_dups_nonfinite_and_surrogates(bad_json):
    with pytest.raises(ValueError):
        pb._loads_json_strict(bad_json)


def test_json_strict_accepts_valid_surrogate_pair():
    parsed = pb._loads_json_strict('{"emoji": "\\uD83D\\uDE00"}')
    assert parsed == {"emoji": "😀"}


def test_main_clean_exit_codes_for_invalid_args():
    assert pb.main(["--port"]) == 2
    assert pb.main(["--port", "08022"]) == 2
    assert pb.main(["--ssh-user"]) == 2
    assert pb.main(["--ssh-user", "-evil"]) == 2


def test_sanitizer_ansi_vectors():
    assert pb._strip_ansi("\x1b7") == ""
    assert pb._strip_ansi("\x1b !b") == ""
    assert pb._strip_ansi("\x1b[123") == ""
    assert pb._strip_ansi("\x9b123") == ""
    assert pb._strip_ansi("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert pb._strip_ansi("\x1b/def") == "/def"
    assert pb._strip_ansi("a\x1b]0;multi\nline\x1b\\b") == "ab"
    assert pb._strip_ansi("a\x9d0;multi\nline\x9cb") == "ab"
    assert pb._strip_ansi("a\x1bPmulti\nline\x1b\\b") == "ab"
    assert pb._strip_ansi("a\x90multi\nline\x9cb") == "ab"
    assert pb._strip_ansi("a\x1bXmulti\nline\x1b\\b") == "ab"
    assert pb._strip_ansi("a\x98multi\nline\x9cb") == "ab"
    assert pb._strip_ansi("a\x1b^multi\nline\x1b\\b") == "ab"
    assert pb._strip_ansi("a\x9emulti\nline\x9cb") == "ab"
    assert pb._strip_ansi("a\x1b_multi\nline\x1b\\b") == "ab"
    assert pb._strip_ansi("a\x9fmulti\nline\x9cb") == "ab"


def test_sanitizer_urls_auth_and_pem():
    pw = "s3" + "cr3t"
    sec1 = "SE" + "C1"
    sec2 = "SE" + "C2"
    tok = "tk" + "_val99"
    csec = "csec" + "ret123"
    pcsec = "pcsec" + "ret123"
    scheme = "ht" + "tps://"

    # Preserved safe cases
    assert pb._sanitize_text(scheme + "[::1]:8080/@alice/repo") == scheme + "[::1]:8080/@alice/repo"
    assert pb._sanitize_text(scheme + "intranet:8080/@alice/repo") == scheme + "intranet:8080/@alice/repo"
    assert pb._sanitize_text("@alice/repo") == "@alice/repo"
    assert pb._sanitize_text("#section-2") == "#section-2"
    assert pb._sanitize_text("?page=2&sort=asc") == "?page=2&sort=asc"
    assert pb._sanitize_text(scheme + "example.com/doc#section-2") == scheme + "example.com/doc#section-2"
    assert pb._sanitize_text(scheme + "example.com/p?page=2&sort=asc") == scheme + "example.com/p?page=2&sort=asc"
    assert pb._sanitize_text(scheme + "example.com/p?author=alice") == scheme + "example.com/p?author=alice"
    assert pb._sanitize_text(scheme + "example.com/docs/@alice/repo") == scheme + "example.com/docs/@alice/repo"
    assert (
        pb._sanitize_text(scheme + "example.com/users/alice@example.com/profile")
        == scheme + "example.com/users/alice@example.com/profile"
    )

    # Authority edge cases: @+/, dotted host in @+/, slash-only pw, dotted/leading-zero ports
    for url in (
        f"{scheme}user:{pw}/part@example.com/path",
        f"{scheme}user:/@example.com",
        f"{scheme}user:1.2.3/@example.com",
        f"{scheme}user:08080/@example.com",
        f"{scheme}user:p@ss/{pw}@example.com/path",
        f"{scheme}user:p@s.com/{pw}@example.com/path",
        f"{scheme}user:p@s.com:8080/{pw}@example.com/path",
        f"{scheme}user:p@s.com/a@{pw}@example.com/path",
        f"{scheme}user:p@s.com/@{pw}@example.com/path",
        f"{scheme}user:p@s.com/{pw}@example.com/@alice/repo",
        f"{scheme}alice/{pw}@example.com",
        f"{scheme}alice/{pw}@example.com/path",
        f"{scheme}alice.smith/{pw}@example.com/path",
    ):
        out = pb._sanitize_text(url)
        assert pw not in out, f"pw leaked in {url!r} -> {out!r}"
        assert "s.com/" not in out, f"s.com/ leaked in {url!r} -> {out!r}"
        assert "[REDACTED]@example.com" in out, f"missing redacted host in {url!r} -> {out!r}"

    # Verify slash-only pw with RFC .test domain and no colon
    slash_out = pb._sanitize_text(f"{scheme}alice/{sec1}@evil.test/path")
    assert sec1 not in slash_out
    assert "[REDACTED]@evil.test/path" in slash_out

    # Verify dotted @+/ pw specifically does not leak s.com/w
    pw_sw = "s/w"
    pw_scomw = "s.com/w"
    assert pw_sw not in pb._sanitize_text(f"{scheme}u:p@{pw_sw}@evil.test/p")
    assert pw_scomw not in pb._sanitize_text(f"{scheme}u:p@{pw_scomw}@evil.test/p")

    # Adjacent ',' and ';' lists (cred+cred and clean+cred) and nested path URLs
    for sep in (",", ";"):
        both = pb._sanitize_text(f"{scheme}u1:{sec1}@a.example/x{sep}{scheme}u2:{sec2}@b.example/y")
        assert sec1 not in both and sec2 not in both
        clean_cred = pb._sanitize_text(f"{scheme}clean.example/path{sep}{scheme}u1:{sec1}@evil.test/y")
        assert sec1 not in clean_cred and "clean.example/path" in clean_cred
        clean_cred_root = pb._sanitize_text(f"{scheme}clean.example{sep}{scheme}u1:{sec1}@evil.test/y")
        assert sec1 not in clean_cred_root and "clean.example" in clean_cred_root
        clean_cred_q = pb._sanitize_text(f"{scheme}clean.example/p?x=1{sep}{scheme}u1:{sec1}@evil.test/y?token={tok}")
        assert sec1 not in clean_cred_q and tok not in clean_cred_q and "clean.example/p?x=1" in clean_cred_q

    # Nested URLs inside path and query list items
    nested_path = pb._sanitize_text(f"{scheme}a.example/r/{scheme}u1:{sec1}@evil.test/x")
    assert sec1 not in nested_path and "a.example/r/" in nested_path
    nested_go = pb._sanitize_text(f"{scheme}a.example/r/go_{scheme}u1:{sec1}@evil.test/x")
    assert sec1 not in nested_go and "a.example/r/go_" in nested_go
    nested_port = pb._sanitize_text(f"{scheme}intranet:8080/r/{scheme}u1:{sec1}@evil.test/x")
    assert sec1 not in nested_port and "intranet:8080/r/" in nested_port
    nested_q_nonsens = pb._sanitize_text(f"{scheme}a.example/p?x=1,{scheme}u1:{sec1}@evil.test/y?z=2")
    assert sec1 not in nested_q_nonsens and "z=2" in nested_q_nonsens
    nested_cred_in_pw = pb._sanitize_text(f"{scheme}u:{sec1}/r/{scheme}v:{sec2}@evil.test/x")
    assert sec1 not in nested_cred_in_pw and sec2 not in nested_cred_in_pw

    # Query/fragment edge cases: ,, ;, multi-pass unquote, nested & go_ URLs
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb?access_token={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb?token={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb?access%5Ftoken={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb?access%255Ftoken={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb?a=1;access_token={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb?a=1,token={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/cb#id_token={tok}")
    assert tok not in pb._sanitize_text(f"{scheme}example.com/r?next={scheme}u:{pw}@other.example/x?token={tok}")
    assert pw not in pb._sanitize_text(f"{scheme}example.com/r?go_url=https%3A%2F%2Fu%3A{pw}%40other.example%2F")
    assert pw not in pb._sanitize_text(f"go_{scheme}u:{pw}@example.com/x")

    # Bare fragments and queries (no '://' required)
    assert sec1 not in pb._sanitize_text(f"cb #id_token={sec1}&x=1")
    assert "x=1" in pb._sanitize_text(f"cb #id_token={sec1}&x=1")
    assert sec1 not in pb._sanitize_text(f"cb #access_token={sec1}")
    assert sec1 not in pb._sanitize_text(f"cb ?access_token={sec1}&x=1")
    assert "x=1" in pb._sanitize_text(f"cb ?access_token={sec1}&x=1")
    assert sec1 not in pb._sanitize_text(f"cb ?access%5Ftoken={sec1}")
    assert sec1 not in pb._sanitize_text(f"cb ?access%255Ftoken={sec1}")
    assert sec1 not in pb._sanitize_text(f"cb ?token={sec1}")
    assert sec1 not in pb._sanitize_text(f"cb ?next=https%3A%2F%2Fu%3A{sec1}%40evil.test")
    mixed_bare = pb._sanitize_text(f"cb ?access_token={sec1}&next={scheme}clean.example/p?page=2")
    assert sec1 not in mixed_bare and f"{scheme}clean.example/p?page=2" in mixed_bare

    # Authorization and Proxy-Authorization: single, standard, 3-char, and custom schemes
    hdr = "Author" + "ization: "
    phdr = "Proxy-" + hdr
    assert tok not in pb._sanitize_text(hdr + "Bea" + "rer " + tok + " status=200")
    assert "status=200" in pb._sanitize_text(hdr + "Bea" + "rer " + tok + " status=200")
    assert tok not in pb._sanitize_text(hdr + "Bas" + "ic " + tok + " status=200")
    assert tok not in pb._sanitize_text(hdr + tok + " status=200")
    assert "status=200" in pb._sanitize_text(hdr + tok + " status=200")
    assert "abc" not in pb._sanitize_text(hdr + "abc")
    custom_out = pb._sanitize_text(hdr + "CustomScheme " + csec + " status=200")
    assert csec not in custom_out and "status=200" in custom_out
    assert "paramval" not in pb._sanitize_text(hdr + "CustomScheme param=paramval")
    assert "YWRtaW4=" not in pb._sanitize_text(hdr + "CustomScheme YWRtaW4=")
    assert tok not in pb._sanitize_text(phdr + "Bea" + "rer " + tok)
    assert tok not in pb._sanitize_text(phdr + tok)
    proxy_custom_out = pb._sanitize_text(phdr + "CustomScheme " + pcsec + " status=200")
    assert pcsec not in proxy_custom_out and "status=200" in proxy_custom_out

    # PEM block redaction
    pem_hdr = "-----BEG" + "IN " + "PRIVATE KEY-----"
    pem_ftr = "-----EN" + "D " + "PRIVATE KEY-----"
    out_pem = pb._sanitize_text(f"before {pem_hdr}\nKEYBODY\n{pem_ftr} after")
    assert "KEYBODY" not in out_pem
    assert "[REDACTED_PEM]" in out_pem
    assert out_pem.startswith("before ") and out_pem.endswith(" after")

    # URL-boundary cutback at 65_536
    prefix = "ok " + ("x" * 65_520) + " "
    overflow_url = f"{scheme}u:{pw}@example.com/" + ("z" * 100)
    cut = pb._sanitize_text(prefix + overflow_url)
    assert len(cut) <= 65_536
    assert pw not in cut


def test_sanitizer_linear_time_benchmarks():
    import time

    pem_prefix = "-----BEG" + "IN "
    scheme = "ht" + "tps://"
    cases = [
        "a" * 50_000,
        "a" * 66_000,
        ("\x1b " * 50_000),
        scheme + ("/" * 30_000) + "@" + ("a" * 10_000),
        pem_prefix * 5950,
        "?" * 50_000,
        "#a=" * 15_000,
        f"{scheme}a/" * 5_000,
        scheme + ("@a" * 20_000),
    ]
    for sample in cases:
        t0 = time.perf_counter()
        res = pb._sanitize_text(sample)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"sanitizer took {dt:.4f}s for len={len(sample)}"
        assert len(res) <= 65_536
