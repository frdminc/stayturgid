"""Parity and hardening tests for Ansible adb_resolve vs control/lib/stayturgid_device."""

import errno
import importlib.util
import os
import socket
import stat
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from conftest import REPO

_MOD = Path(REPO) / "ansible_collections/stayturgid/android_common/plugins/module_utils/adb_resolve.py"
_spec = importlib.util.spec_from_file_location("adb_resolve", _MOD)
assert _spec is not None
adb_resolve = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(adb_resolve)

sys.path.insert(0, str(Path(REPO) / "control" / "lib"))
import stayturgid_device as dev


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _devices_listing(*lines):
    def run(cmd):
        if len(cmd) >= 2 and cmd[0].endswith("timeout"):
            cmd = cmd[2:]
        if cmd[:2] == ["adb", "devices"]:
            return 0, "\n".join(lines) + "\n", ""
        if cmd[:2] == ["adb", "connect"]:
            return 0, "connected to %s" % cmd[2], ""
        if len(cmd) >= 5 and cmd[:2] == ["adb", "-s"] and cmd[3] == "shell":
            return 0, "EXAMPLE-SERIAL-ONEUI\n", ""
        return 1, "", ""

    return run


# --------------------------------------------------------------------------
# Existing parity tests (preserved)
# --------------------------------------------------------------------------


def test_resolve_adb_refuses_a_lan_only_row_without_a_serial(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("stock-android-device - - 192.0.2.9\n")
    assert adb_resolve.resolve_adb("stock-android-device", _devices_listing(), str(conf)) == "stock-android-device"


def test_resolve_adb_no_dash_tailscale(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device RFCX - -\n")

    def no_usb(_cmd):
        return 0, "", ""

    assert adb_resolve.resolve_adb("oneui-device", no_usb, str(conf)) == "oneui-device"


def test_resolve_adb_prefers_online_lan_over_offline_tailscale(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device EXAMPLE-SERIAL-ONEUI 100.0.0.11 192.0.2.12\n")
    run = _devices_listing("192.0.2.12:5555\tdevice")
    assert adb_resolve.resolve_adb("oneui-device", run, str(conf)) == "192.0.2.12:5555"


def test_resolve_adb_connects_wireless_when_needed(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("stock-android-device EXAMPLE-SERIAL-STOCK 100.0.0.12 192.0.2.65\n")
    monkeypatch.setattr(adb_resolve, "tcp_reachable", lambda ep, timeout=None: ep == "100.0.0.12:5555")
    seen = []

    def run(cmd):
        raw_cmd = cmd[2:] if len(cmd) >= 2 and cmd[0].endswith("timeout") else cmd
        seen.append(raw_cmd)
        if raw_cmd[:2] == ["adb", "devices"]:
            if any(c[:2] == ["adb", "connect"] for c in seen):
                return 0, "100.0.0.12:5555\tdevice\n", ""
            return 0, "", ""
        if raw_cmd[:2] == ["adb", "connect"]:
            return 0, "connected", ""
        return 0, "", ""

    assert adb_resolve.resolve_adb("stock-android-device", run, str(conf)) == "100.0.0.12:5555"
    assert ["adb", "connect", "100.0.0.12:5555"] in seen
    assert ["adb", "connect", "192.0.2.65:5555"] not in seen


def test_resolve_adb_skips_connect_for_unreachable_endpoints(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("stock-android-device EXAMPLE-SERIAL-STOCK 100.0.0.12 192.0.2.65\n")
    monkeypatch.setattr(adb_resolve, "tcp_reachable", lambda ep, timeout=None: False)
    seen = []

    def run(cmd):
        seen.append(cmd)
        if cmd[:2] == ["adb", "devices"]:
            return 0, "", ""
        if cmd[:3] == ["adb", "mdns", "services"]:
            return 0, "", ""
        return 1, "", ""

    assert adb_resolve.resolve_adb("stock-android-device", run, str(conf)) == "100.0.0.12:5555"
    assert not any(c[:2] == ["adb", "connect"] for c in seen)


def test_resolve_adb_prefers_mdns_wireless_debug(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("fireos-device EXAMPLE-SERIAL-FIRE 100.0.0.13 192.0.2.13\n")
    monkeypatch.setattr(adb_resolve, "tcp_reachable", lambda ep, timeout=None: False)
    seen = []

    def run(cmd):
        raw_cmd = cmd[2:] if len(cmd) >= 2 and cmd[0].endswith("timeout") else cmd
        seen.append(raw_cmd)
        if raw_cmd[:2] == ["adb", "devices"]:
            if any(c[:2] == ["adb", "connect"] for c in seen):
                return 0, "192.0.2.68:39081\tdevice\n", ""
            return 0, "", ""
        if raw_cmd[:3] == ["adb", "mdns", "services"]:
            return (
                0,
                "adb-EXAMPLE-SERIAL-FIRE-Av5cQl_adb-tls-connect._tcp192.0.2.68:39081\n",
                "",
            )
        if raw_cmd[:2] == ["adb", "connect"]:
            return 0, "connected", ""
        if raw_cmd[:2] == ["adb", "-s"] and raw_cmd[3:6] == ["shell", "getprop", "ro.serialno"]:
            return 0, "EXAMPLE-SERIAL-FIRE\n", ""
        return 0, "", ""

    assert adb_resolve.resolve_adb("fireos-device", run, str(conf)) == "192.0.2.68:39081"
    assert ["adb", "connect", "192.0.2.68:39081"] in seen
    assert ["adb", "connect", "100.0.0.13:5555"] not in seen


def test_resolve_adb_matches_ro_serialno_when_ip_drifted(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device EXAMPLE-SERIAL-ONEUI 100.0.0.11 192.0.2.55\n")
    run = _devices_listing("192.0.2.99:5555\tdevice")
    assert adb_resolve.resolve_adb("oneui-device", run, str(conf)) == "192.0.2.99:5555"


def test_stayturgid_device_matches_adb_resolve(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device EXAMPLE-SERIAL-ONEUI 100.0.0.11 192.0.2.12\n")

    def fake_run(cmd, **kw):
        rc, out, err = _devices_listing("192.0.2.12:5555\tdevice")(cmd)
        return type("R", (), {"returncode": rc, "stdout": out, "stderr": err})()

    monkeypatch.setattr(dev, "_run", fake_run)
    assert dev.resolve_adb("oneui-device", str(conf)) == "192.0.2.12:5555"


# --------------------------------------------------------------------------
# Env, path, dir_fd, macOS root alias, fsync, bounded read, strict LF tests
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_val",
    [
        _StrSub("/tmp/devices.conf"),
        "",
        "relative/devices.conf",
        "/tmp/../etc/devices.conf",
        "/tmp/devices.conf/",
        "/tmp/a\x00b",
        "/tmp/a\x07b",
        "/tmp/a\x1bb",
        "/tmp/a\x7fb",
        "/tmp/a\x85b",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\u200bb",
        "/tmp/a\ud800b",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\tb",
        "/tmp/.",
        "/tmp/..",
    ],
)
def test_devices_conf_path_rejects_invalid_env_and_fails_closed(monkeypatch, bad_val):
    monkeypatch.setattr(adb_resolve.os, "environ", {"HOME": "/tmp/okhome", "STAYTURGID_DEVICES_CONF": bad_val})
    assert adb_resolve.devices_conf_path() is None
    assert adb_resolve.device_row("oneui-device") is None


@pytest.mark.parametrize(
    "bad_home",
    [
        _StrSub("/tmp/home"),
        "",
        "relative/home",
        "/tmp/../home",
        "/tmp/h\x07",
        "/tmp/h\x1b",
        "/tmp/h\x7f",
        "/tmp/h\x85",
        "/tmp/h\u2028",
        "/tmp/h\u2029",
        "/tmp/h\u200b",
        "/tmp/h\ud800",
    ],
)
def test_devices_conf_path_rejects_invalid_home_and_fails_closed(monkeypatch, bad_home):
    monkeypatch.setattr(adb_resolve.os, "environ", {"HOME": bad_home})
    assert adb_resolve.devices_conf_path() is None
    assert adb_resolve.device_row("oneui-device") is None


def test_devices_conf_path_absent_env_falls_back(monkeypatch):
    monkeypatch.setattr(adb_resolve.os, "environ", {"HOME": "/tmp/validhome"})
    assert adb_resolve.devices_conf_path() == "/tmp/validhome/.config/stayturgid/devices.conf"

    import pwd

    monkeypatch.setattr(adb_resolve.os, "environ", {})
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: types.SimpleNamespace(pw_dir="/tmp/pwhome"))
    assert adb_resolve.devices_conf_path() == "/tmp/pwhome/.config/stayturgid/devices.conf"


def test_device_row_explicit_invalid_conf_path_fails_closed(tmp_path):
    assert adb_resolve.device_row("oneui-device", "") is None
    assert adb_resolve.device_row("oneui-device", _StrSub(str(tmp_path / "devices.conf"))) is None
    assert adb_resolve.device_row("oneui-device", "relative/devices.conf") is None
    assert adb_resolve.device_row("oneui-device", str(tmp_path) + "/../devices.conf") is None
    assert adb_resolve.device_row("oneui-device", str(tmp_path / "devices.conf") + "/") is None
    assert adb_resolve.device_row("oneui-device", str(tmp_path / "a\x07b")) is None
    assert adb_resolve.device_row(_StrSub("oneui-device"), str(tmp_path / "devices.conf")) is None
    assert adb_resolve.device_row("oneui\u200b", str(tmp_path / "devices.conf")) is None


def test_device_row_rejects_symlinks_non_regular_oversize_and_bad_utf8(tmp_path, monkeypatch):
    real_conf = tmp_path / "real.conf"
    real_conf.write_text("oneui-device SERIAL1 100.0.0.1 192.0.2.1\n")
    link_conf = tmp_path / "link.conf"
    link_conf.symlink_to(real_conf)
    assert adb_resolve.device_row("oneui-device", str(link_conf)) is None

    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "devices.conf").write_text("oneui-device SERIAL1 100.0.0.1 192.0.2.1\n")
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(sub)
    assert adb_resolve.device_row("oneui-device", str(link_dir / "devices.conf")) is None

    fifo_path = tmp_path / "devices.fifo"
    os.mkfifo(fifo_path)
    assert adb_resolve.device_row("oneui-device", str(fifo_path)) is None

    bad_utf8 = tmp_path / "badutf8.conf"
    bad_utf8.write_bytes(b"oneui-device \xff\xfe 100.0.0.1\n")
    assert adb_resolve.device_row("oneui-device", str(bad_utf8)) is None

    big_conf = tmp_path / "big.conf"
    big_conf.write_bytes(b"a" * (adb_resolve._MAX_DEVICES_CONF_BYTES + 1))
    assert adb_resolve.device_row("oneui-device", str(big_conf)) is None

    # Also verify streaming read cap catches files that grow past st_size.
    monkeypatch.setattr(adb_resolve, "_MAX_DEVICES_CONF_BYTES", 10)
    assert adb_resolve.device_row("oneui-device", str(real_conf)) is None


@pytest.mark.parametrize(
    "ignored_errno",
    [errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP],
)
def test_device_row_fsync_tolerates_expected_errnos(tmp_path, monkeypatch, ignored_errno):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device SERIAL1 100.0.0.1 192.0.2.1\n")

    def fake_fsync(_fd):
        raise OSError(ignored_errno, "ignored")

    monkeypatch.setattr(adb_resolve.os, "fsync", fake_fsync)
    assert adb_resolve.device_row("oneui-device", str(conf)) == ("SERIAL1", "100.0.0.1", "192.0.2.1")


def test_device_row_fsync_fails_closed_on_eio(tmp_path, monkeypatch):
    conf = tmp_path / "devices.conf"
    conf.write_text("oneui-device SERIAL1 100.0.0.1 192.0.2.1\n")

    def fake_fsync(_fd):
        raise OSError(errno.EIO, "io failure")

    monkeypatch.setattr(adb_resolve.os, "fsync", fake_fsync)
    assert adb_resolve.device_row("oneui-device", str(conf)) is None


def test_device_row_strict_lf_line_splitting(tmp_path):
    conf = tmp_path / "devices.conf"
    conf.write_bytes(
        (
            "# c1\u2028bad1 SER1 100.0.0.1\n"
            "# c2\u2029bad2 SER2 100.0.0.2\n"
            "# c3\rbad3 SER3 100.0.0.3\n"
            "# c4\x85bad4 SER4 100.0.0.4\n"
            "# c5\x0bbad5 SER5 100.0.0.5\n"
            "# c6\x0cbad6 SER6 100.0.0.6\n"
            "bad7 SER7\u200b 100.0.0.7\n"
            "good SEROK 100.0.0.9 192.0.2.9\n"
        ).encode("utf-8")
    )
    for bad in ("bad1", "bad2", "bad3", "bad4", "bad5", "bad6", "bad7"):
        assert adb_resolve.device_row(bad, str(conf)) is None
    assert adb_resolve.device_row("good", str(conf)) == ("SEROK", "100.0.0.9", "192.0.2.9")


def _make_darwin_fs_mocks(
    *,
    alias="tmp",
    link_uid=0,
    link_mode=stat.S_IFLNK | 0o777,
    readlink_target="private/tmp",
    priv_uid=0,
    priv_mode=stat.S_IFDIR | 0o755,
    part_uid=0,
    part_mode=stat.S_IFDIR | 0o1777,
    platform="darwin",
    conf_bytes=b"dev1 SER1 100.0.0.1 192.0.2.1\n",
    sub_symlink=False,
):
    fd_roles = {}
    next_fd_num = 100
    open_calls = []
    read_pos = {}

    def alloc(role):
        nonlocal next_fd_num
        fd = next_fd_num
        next_fd_num += 1
        fd_roles[fd] = role
        return fd

    def fake_open(path, flags, dir_fd=None):
        open_calls.append((path, flags, dir_fd))
        assert (flags & os.O_NOFOLLOW) != 0
        assert (flags & os.O_NONBLOCK) != 0
        assert (flags & os.O_CLOEXEC) != 0
        if dir_fd is None and path == "/":
            return alloc("root")
        parent = fd_roles.get(dir_fd)
        if parent == "root" and path == alias:
            raise OSError(errno.ELOOP, "symlink")
        if parent == "root" and path == "private":
            return alloc("private")
        if parent == "private" and path == alias:
            return alloc("target")
        if parent == "target" and path == "sub":
            if sub_symlink:
                raise OSError(errno.ELOOP, "symlink")
            return alloc("sub")
        if parent == "sub" and path == "devices.conf":
            fd = alloc("file")
            read_pos[fd] = 0
            return fd
        raise OSError(errno.ENOENT, "missing: %s" % path)

    def fake_lstat(path, dir_fd=None):
        assert fd_roles.get(dir_fd) == "root" and path == alias
        return types.SimpleNamespace(st_mode=link_mode, st_uid=link_uid)

    def fake_readlink(path, dir_fd=None):
        assert fd_roles.get(dir_fd) == "root" and path == alias
        return readlink_target

    real_fstat = os.fstat
    real_read = os.read
    real_close = os.close

    def fake_fstat(fd):
        if fd not in fd_roles:
            return real_fstat(fd)
        role = fd_roles[fd]
        if role in ("root", "sub"):
            return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_size=0)
        if role == "private":
            return types.SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid, st_size=0)
        if role == "target":
            return types.SimpleNamespace(st_mode=part_mode, st_uid=part_uid, st_size=0)
        if role == "file":
            return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_size=len(conf_bytes))
        raise OSError(errno.EBADF, "bad fd")

    def fake_read(fd, n):
        if fd not in read_pos:
            return real_read(fd, n)
        pos = read_pos[fd]
        chunk = conf_bytes[pos : pos + n]
        read_pos[fd] = pos + len(chunk)
        return chunk

    def fake_close(fd):
        if fd not in fd_roles:
            return real_close(fd)
        fd_roles.pop(fd, None)
        read_pos.pop(fd, None)

    return platform, open_calls, fd_roles, fake_open, fake_lstat, fake_readlink, fake_fstat, fake_read, fake_close


def _run_darwin_case(monkeypatch, **kwargs):
    platform, open_calls, fd_roles, f_open, f_lstat, f_readlink, f_fstat, f_read, f_close = _make_darwin_fs_mocks(
        **kwargs
    )
    alias = kwargs.get("alias", "tmp")
    monkeypatch.setattr(adb_resolve.sys, "platform", platform)
    monkeypatch.setattr(adb_resolve.os, "open", f_open)
    monkeypatch.setattr(adb_resolve.os, "lstat", f_lstat)
    monkeypatch.setattr(adb_resolve.os, "readlink", f_readlink)
    monkeypatch.setattr(adb_resolve.os, "fstat", f_fstat)
    monkeypatch.setattr(adb_resolve.os, "read", f_read)
    monkeypatch.setattr(adb_resolve.os, "close", f_close)
    monkeypatch.setattr(adb_resolve.os, "fsync", lambda _fd: None)
    res = adb_resolve.device_row("dev1", "/%s/sub/devices.conf" % alias)
    assert fd_roles == {}
    return res, open_calls


@pytest.mark.parametrize(
    ("alias", "target", "part_mode", "expect_ok"),
    [
        ("tmp", "private/tmp", stat.S_IFDIR | 0o1777, True),
        ("tmp", "/private/tmp", stat.S_IFDIR | 0o755, True),
        ("tmp", "private/tmp", stat.S_IFDIR | 0o777, False),
        ("tmp", "private/tmp", stat.S_IFDIR | 0o1775, False),
        ("var", "private/var", stat.S_IFDIR | 0o755, True),
        ("var", "private/var", stat.S_IFDIR | 0o1777, False),
        ("etc", "/private/etc", stat.S_IFDIR | 0o755, True),
        ("etc", "private/etc", stat.S_IFDIR | 0o1777, False),
        ("home", "private/home", stat.S_IFDIR | 0o755, False),
        ("tmp", "../private/tmp", stat.S_IFDIR | 0o1777, False),
        ("tmp", "private/var", stat.S_IFDIR | 0o755, False),
    ],
)
def test_darwin_root_alias_allowlist_and_mode_checks(monkeypatch, alias, target, part_mode, expect_ok):
    res, _calls = _run_darwin_case(monkeypatch, alias=alias, readlink_target=target, part_mode=part_mode)
    if expect_ok:
        assert res == ("SER1", "100.0.0.1", "192.0.2.1")
    else:
        assert res is None


def test_darwin_root_alias_rejects_bad_uid_platform_private_mode_and_nested_symlink(monkeypatch):
    res, _ = _run_darwin_case(monkeypatch, platform="linux")
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, link_uid=501)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, link_mode=stat.S_IFDIR | 0o755)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, priv_uid=501)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, priv_mode=stat.S_IFDIR | 0o1777)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, priv_mode=stat.S_IFDIR | 0o775)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, part_uid=501)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, part_mode=stat.S_IFREG | 0o644)
    assert res is None
    res, _ = _run_darwin_case(monkeypatch, sub_symlink=True)
    assert res is None


# --------------------------------------------------------------------------
# Socket, timeout, port, host, serial, target, and exact primitive tests
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_ep",
    [
        "",
        "no-port",
        "::1:5555",
        "[::1]",
        "[::1]:0",
        "[::1]:65536",
        "127.0.0.1:0",
        "127.0.0.1:05555",
        "127.0.0.1:65536",
        "127.0.0.1:-1",
        "127.0.0.1:+5555",
        "127.0.0.1:%d" % (10**400),
        "0177.0.0.1:5555",
        "127.1:5555",
        "999.0.0.1:5555",
        "0x7f000001:5555",
        "12345:5555",
        "-evil.test:5555",
        ".evil.test:5555",
        "evil.test.:5555",
        "127.0.0.1\x07:5555",
        "127.0.0.1 :5555",
        "u:p@127.0.0.1:5555",
        "[fe80::1%eth0]:5555",
        _StrSub("127.0.0.1:5555"),
    ],
)
def test_tcp_reachable_rejects_bad_endpoints_without_connecting(monkeypatch, bad_ep):
    called = []
    monkeypatch.setattr(adb_resolve.socket, "create_connection", lambda *a, **k: called.append(a))
    assert adb_resolve.tcp_reachable(bad_ep) is False
    assert called == []


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        _IntSub(1),
        _FloatSub(1.0),
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -0.0,
        -1,
        -0.5,
        3601,
        3600.1,
        10**400,
        None,
        "1.5",
    ],
)
def test_timeout_validation_rejects_invalid_values(monkeypatch, bad_timeout):
    called = []
    monkeypatch.setattr(adb_resolve.socket, "create_connection", lambda *a, **k: called.append(a))

    def boom(_cmd):
        raise AssertionError("must not run command")

    assert adb_resolve.tcp_reachable("127.0.0.1:5555", timeout=bad_timeout) is False
    assert called == []
    assert adb_resolve.adb_devices_output(boom, timeout=bad_timeout) == ""
    assert adb_resolve.connect_wireless(boom, "127.0.0.1:5555", timeout=bad_timeout) is False
    assert adb_resolve.match_usb_serial(boom, "SER1", "SER1\tdevice\n", timeout=bad_timeout) is None
    assert adb_resolve.endpoint_serial(boom, "127.0.0.1:5555", timeout=bad_timeout) == ""
    assert adb_resolve.discover_mdns_endpoint(boom, "SER1", timeout=bad_timeout) is None
    said = []
    assert (
        adb_resolve.endpoint_identity_ok(boom, "127.0.0.1:5555", "SER1", timeout=bad_timeout, report=said.append)
        is False
    )
    assert said


def test_tcp_reachable_closes_socket_and_probes_loopback(monkeypatch):
    closed = []

    class _FakeSock:
        def close(self):
            closed.append(True)

    monkeypatch.setattr(adb_resolve.socket, "create_connection", lambda addr, timeout=None: _FakeSock())
    assert adb_resolve.tcp_reachable("[::1]:5555", timeout=1.0) is True
    assert closed == [True]

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    accept_done = threading.Event()

    def _accept_once():
        try:
            conn, _addr = srv.accept()
            conn.close()
        except OSError:
            pass
        finally:
            accept_done.set()

    t = threading.Thread(target=_accept_once, daemon=True)
    t.start()
    try:
        monkeypatch.undo()
        assert adb_resolve.tcp_reachable("127.0.0.1:%d" % port, timeout=1.0) is True
        accept_done.wait(timeout=1.0)
    finally:
        srv.close()


def test_serial_target_and_primitive_validation():
    for bad in ("", "-", "-s", "--help", "a b", "a\tb", "a\nb", "a\x1b[31m", _StrSub("SER1"), None):
        assert adb_resolve.usb_serial_known(bad) is False
        assert adb_resolve.adb_online("%s\tdevice\n" % bad, bad) is False

    # mDNS ids with internal spaces are preserved.
    mdns_id = "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp"
    assert adb_resolve.adb_device_id("%s\tdevice\n" % mdns_id) == mdns_id
    assert adb_resolve.adb_device_id("-bad._adb-tls-connect._tcp\tdevice\n") is None
    assert adb_resolve.adb_device_id("bad target\tdevice\n") is None

    # bool rc=False must not be treated as rc==0.
    assert adb_resolve.adb_devices_output(lambda _c: (False, "SER1\tdevice\n", "")) == ""
    assert adb_resolve.adb_devices_output(lambda _c: (0, _StrSub("SER1\tdevice\n"), "")) == ""
    assert adb_resolve.endpoint_serial(lambda _c: (False, "SER1\n", ""), "192.0.2.1:5555") == ""
    assert adb_resolve.connect_wireless(lambda _c: (0, "", ""), "192.0.2.1:5555", **{"require_probe": 1}) is False

    # Invalid hosts dropped; IPv6 bracketed.
    assert adb_resolve.wireless_endpoints(("SER1", "::1", "192.0.2.5")) == ["192.0.2.5:5555", "[::1]:5555"]
    assert adb_resolve.wireless_endpoints(("SER1", "-bad", "999.0.0.1")) == []
    assert adb_resolve.static_fallback(("SER1", "::1", "-"), "alias1") == "[::1]:5555"
    assert adb_resolve.resolve_adb("-bad", None, None) == ""
    assert adb_resolve.resolve_adb("a\x07b", None, None) == ""

    # mDNS skips invalid IP/port candidate and picks valid one.
    def mdns_run(_cmd):
        return (
            0,
            "adb-SER1-abc_adb-tls-connect._tcp999.0.0.1:5555\nadb-SER1-def_adb-tls-connect._tcp192.0.2.68:39081\n",
            "",
        )

    assert adb_resolve.discover_mdns_endpoint(mdns_run, "SER1") == "192.0.2.68:39081"


def test_endpoint_identity_ok_sanitizes_diagnostics(capsys):
    secret = _join("PW", "TOKEN", "991")
    evil_serial = _join("\x1b[31mFAKE\x1b[0m ", "https://", "usr:", secret, "@evil.test/")

    def run(_cmd):
        return 0, evil_serial + "\n", ""

    said = []
    assert adb_resolve.endpoint_identity_ok(run, "192.0.2.5:5555", "EXPECTED", report=said.append) is False
    assert said
    assert secret not in said[0]
    assert "\x1b" not in said[0]
    assert "[REDACTED]@evil.test/" in said[0]

    adb_resolve._report_identity_mismatch(_join("bad ", "https://", "usr:", secret, "@evil.test/ \x1b[32mmsg\x1b[0m"))
    err = capsys.readouterr().err
    assert secret not in err
    assert "\x1b" not in err
    assert "[REDACTED]@evil.test/" in err


# --------------------------------------------------------------------------
# Sanitizer: 46 secret + idempotent probes, 22 ANSI probes, 7 preservation probes
# --------------------------------------------------------------------------


def _build_secret_probes():
    s = _join("EX", "ID1")
    pw = _join("pw", "X9", "val")
    pw_cs = _join("p,", "1;2", "val")
    tok = _join("tok", "77", "abc")
    h_auth = _join("Auth", "orization: ")
    h_pauth = _join("Proxy-", "Auth", "orization: ")
    sch_b = _join("Bea", "rer ")
    sch_bs = _join("Ba", "sic ")
    sch_d = _join("Di", "gest ")
    sch_h = _join("Ha", "wk ")
    sch_a = _join("AW", "S4-HMAC-SHA256 ")
    pem_b = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    pem_e = _join("-----", "EN", "D ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("KEY", "BODY", "01", "SAMPLE")
    bare_pem = _join("-----", "BE", "GIN ")

    return [
        # 1-4: schemed URL authority with , and ; inside passwords
        (_join("https://", "u:", pw, "@example.test/p"), [pw], ["example.test/p"]),
        (_join("https://", "u:p,1", "@example.test/p"), ["u:p,1"], ["example.test/p"]),
        (_join("https://", "u:p;2", "@example.test/p"), ["u:p;2"], ["example.test/p"]),
        (_join("https://", "u:", pw_cs, "@example.test/p"), [pw_cs, "p,1;2"], ["example.test/p"]),
        # 5-7: ,/; separated URLs
        (
            _join("https://", "u:", pw, "@example.test/a,", "https://", "v:", tok, "@evil.test/b"),
            [pw, tok],
            ["example.test/a,https://[REDACTED]@evil.test/b"],
        ),
        (
            _join("https://", "u:", pw, "@example.test/a;", "https://", "v:", tok, "@evil.test/b"),
            [pw, tok],
            ["example.test/a;https://[REDACTED]@evil.test/b"],
        ),
        (
            _join("https://", "u:", pw_cs, "@s.test/a,", "https://", "v:", tok, "@evil.test/b"),
            [pw_cs, tok],
            ["s.test/a,https://[REDACTED]@evil.test/b"],
        ),
        # 8-10: nested schemes including go_
        (
            _join("https://example.test/r?next=", "https://", "u:", pw, "@evil.test/x"),
            [pw],
            ["https://example.test/r?next=https://[REDACTED]@evil.test/x"],
        ),
        (
            _join("https://example.test/go_http://", "u:", pw, "@evil.test/x"),
            [pw],
            ["go_http://[REDACTED]@evil.test/x"],
        ),
        (
            _join("https://", "u:", pw, "@s.test/x;go_https://", "v:", tok, "@evil.test/y"),
            [pw, tok],
            ["s.test/x;go_https://[REDACTED]@evil.test/y"],
        ),
        # 11-14: past-/ non-slash @ after authority @
        (_join("https://", "u:p@s/w", "@evil.test/p"), ["u:p", "s/w"], ["[REDACTED]@evil.test/p"]),
        (_join("https://", "u:p@s.test/w", "@evil.test/p"), ["u:p", "s.test/w"], ["[REDACTED]@evil.test/p"]),
        (_join("u:p@s/w", "@evil.test/p"), ["u:p", "s/w"], ["[REDACTED]@evil.test/p"]),
        (_join("u:p@s.test/w", "@evil.test/p"), ["u:p", "s.test/w"], ["[REDACTED]@evil.test/p"]),
        # 15-16: alice/EXID1@evil.test
        (_join("https://", "alice/", s, "@evil.test"), ["alice/", s], ["[REDACTED]@evil.test"]),
        (_join("alice/", s, "@evil.test"), ["alice/", s], ["[REDACTED]@evil.test"]),
        # 17-23: /@ and ://@ forms
        (_join("https://", "u:", pw, "/@"), [pw], ["https://[REDACTED]@"]),
        (_join("u:", pw, "/@"), [pw], ["[REDACTED]@"]),
        (_join("https://", ":", pw, "/@"), [pw], ["https://[REDACTED]@"]),
        (_join(":", pw, "/@"), [pw], ["[REDACTED]@"]),
        (_join("https://", "usr:/@example.test"), ["usr:/"], ["https://[REDACTED]@example.test"]),
        (_join("usr:/@example.test"), ["usr:/"], ["[REDACTED]@example.test"]),
        (_join("usr://@example.test"), [], ["usr://[REDACTED]@example.test"]),
        # 24: authority @ preserved alongside /@alice/repo
        (
            _join("https://", "u:", pw, "@example.test/@alice/repo"),
            [pw],
            ["https://[REDACTED]@example.test/@alice/repo"],
        ),
        # 25-27: matrix params
        (_join("https://example.test/app;jsessionid=", tok), [tok], [";jsessionid=[REDACTED]"]),
        (_join("https://example.test/app;phpsessid=", tok), [tok], [";phpsessid=[REDACTED]"]),
        (_join("/app;sid=", tok, ";v=1"), [tok], ["/app;sid=[REDACTED];v=1"]),
        # 28-35: query / pct-unquoting / fragment / bare QF
        (_join("https://example.test/p?token=", tok, "&page=2"), [tok], ["?token=[REDACTED]&page=2"]),
        (_join("https://example.test/p?api_key=", tok, "&sort=asc"), [tok], ["?api_key=[REDACTED]&sort=asc"]),
        (_join("https://example.test/p?access%255Ftoken=", tok), [tok], ["access%255Ftoken=[REDACTED]"]),
        (
            _join("https://example.test/p?next=https%3A%2F%2Fu%3A", pw, "%40evil.test%2Fq"),
            [pw],
            ["https://[REDACTED]@evil.test/q"],
        ),
        (
            _join(
                "https://example.test/p?next=https%253A%252F%252Fu%253A", pw, "%2540evil.test%252Fq%253Ftoken%253D", tok
            ),
            [pw, tok],
            ["https://[REDACTED]@evil.test/q?token=[REDACTED]"],
        ),
        (_join("next=https%3A%2F%2Fu%3A", pw, "%40evil.test%2Fq"), [pw], ["https://[REDACTED]@evil.test/q"]),
        (_join("foo%2523token%253D", tok), [tok], ["foo#token=[REDACTED]"]),
        (_join("https://example.test/cb#access_token=", tok), [tok], ["#access_token=[REDACTED]"]),
        # 36: pct-encoded @ in authority
        (_join("https://u%3A", pw, "%40evil.test/p"), [pw], ["[REDACTED]@evil.test/p"]),
        # 37-45: Authorization & Proxy-Authorization variants
        (_join(h_auth, "z"), [], ["[REDACTED]"]),
        (_join(h_auth, "abc"), [], ["[REDACTED]"]),
        (_join(h_auth, sch_b, tok), [tok], ["[REDACTED]"]),
        (_join(h_auth, sch_bs, tok), [tok], ["[REDACTED]"]),
        (_join(h_auth, 'Custom "', pw, '\\"end"'), [pw], ["[REDACTED]"]),
        (
            _join(h_auth, sch_d, 'username="u1", realm="r1", ', "resp", 'onse="', tok, '"'),
            ["u1", "r1", tok],
            ["[REDACTED]"],
        ),
        (_join(h_auth, sch_h, 'id="id1", ts="1", mac="', tok, '"'), ["id1", tok], ["[REDACTED]"]),
        (
            _join(h_auth, sch_a, "Cred", "ential=id/d/r/s/q, SignedHeaders=host;date, Sig", "nature=", tok),
            [tok, "SignedHeaders"],
            ["[REDACTED]"],
        ),
        (_join(h_pauth, sch_b, tok), [tok], ["[REDACTED]"]),
        # 46: PEM block
        (
            _join("pre\n", pem_b, "\n", pem_body, "\n", pem_e, "\npost"),
            [pem_body, bare_pem],
            ["pre", "[REDACTED]", "post"],
        ),
    ]


def test_sanitizer_46_secret_probes_and_idempotency():
    probes = _build_secret_probes()
    assert len(probes) == 46
    for idx, (sample, forbidden, required) in enumerate(probes, 1):
        out = adb_resolve._sanitize_diagnostic(sample)
        out2 = adb_resolve._sanitize_diagnostic(out)
        assert out2 == out, "probe %d not idempotent: %r -> %r" % (idx, out, out2)
        assert "]]" not in out, "probe %d doubled bracket: %r" % (idx, out)
        for bad in forbidden:
            assert bad not in out, "probe %d leaked %r in %r" % (idx, bad, out)
        for want in required:
            assert want in out, "probe %d missing %r in %r" % (idx, want, out)

    # Also verify bare PEM marker and truncated PEM block.
    bare_pem = _join("-----", "BE", "GIN ")
    pem_b = _join("-----", "BE", "GIN ", "PRIV", "ATE KEY", "-----")
    pem_body = _join("KEY", "BODY", "01", "SAMPLE")
    out_bare = adb_resolve._sanitize_diagnostic("err " + bare_pem + "x")
    assert out_bare == "err [REDACTED]"
    assert adb_resolve._sanitize_diagnostic(out_bare) == out_bare
    out_trunc = adb_resolve._sanitize_diagnostic(_join(pem_b, "\n", pem_body))
    assert out_trunc == "[REDACTED]" and pem_body not in out_trunc


def test_sanitizer_22_ansi_probes():
    probes = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[?25lhide\x1b[?25h", "hide"),
        ("\x1b[38;2;255;0;0mrgb\x1b[m", "rgb"),
        ("ok\x1b[31;1", "ok"),
        ("\x1b[31\x1b[32mhi", "hi"),
        ("\x1b[31\x07hi", "hi"),
        ("\x1b[31\x1b/def", "/def"),
        ("\x1b/def", "/def"),
        ("\x9b31mred\x9b0m", "red"),
        ("ok\x9b31;", "ok"),
        ("\x1b]0;title\x07body", "body"),
        ("\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1b]0;line1\nline2\x1b\\ok", "ok"),
        ("\x9d0;line1\nline2\x9cok", "ok"),
        ("\x1bP1$q\nbody\x1b\\ok", "ok"),
        ("\x1bXsos\nbody\x1b\\ok", "ok"),
        ("\x1b^pm\nbody\x9cok", "ok"),
        ("\x1b_apc\nbody\x1b\\ok", "ok"),
        ("\x90a\x9c\x98b\x9c\x9ec\x9c\x9fd\x9cok", "ok"),
        ("\x1b(B\x1b7\x1b8\x1b=ok\x1b>\x1bc", "ok"),
        ("ok\x1b", "ok"),
        ("a\x00\x07\x08\x0b\x0c\r\x7f\x80\x85\x99\u200b\u2028\u2029b", "ab"),
    ]
    assert len(probes) == 22
    for idx, (sample, expected) in enumerate(probes, 1):
        out = adb_resolve._sanitize_diagnostic(sample)
        assert out == expected, "ansi probe %d: got %r expected %r" % (idx, out, expected)
        assert adb_resolve._sanitize_diagnostic(out) == out
    assert adb_resolve._sanitize_diagnostic("a\x9funterminated") == "a"


def test_sanitizer_7_preservation_probes():
    probes = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "https://example.test/docs/path?page=2&sort=asc#section-2",
    ]
    assert len(probes) == 7
    for sample in probes:
        out = adb_resolve._sanitize_diagnostic(sample)
        assert out == sample
        assert adb_resolve._sanitize_diagnostic(out) == sample


def test_sanitizer_18_50k_timings():
    bare_pem = _join("-----", "BE", "GIN ")
    auth_hdr = _join("Auth", "orization: a\n")
    unit_comma = _join("https://", "u:p", "@a.test,")
    unit_semi = _join("https://", "u:p", "@a.test;")
    unit_mix = _join("https://", "u:p", "@a.test,", "https://", "u:p", "@b.test;")
    unit_go = _join("https://a.test/go_http://", "u:p", "@b.test/")
    probes = [
        ("comma_urls", unit_comma * (50000 // len(unit_comma))),
        ("semi_urls", unit_semi * (50000 // len(unit_semi))),
        ("mix_urls", unit_mix * (50000 // len(unit_mix))),
        ("go_urls", unit_go * (50000 // len(unit_go))),
        ("at_slash", "a@b.test/" * (50000 // 9)),
        ("at_slash_sp", "a@b.test/ " * (50000 // 10)),
        ("pct25", "%25" * (50000 // 3)),
        ("qf_a1", "?a=1&" * (50000 // 5)),
        ("pem_5950", bare_pem * 5950),
        ("pem_5950_nl", (bare_pem + "\n") * 5950),
        ("pem_hdr_5950", (bare_pem + "X-----\n") * 5950),
        ("ansi_csi", "\x1b[31m" * 10000),
        ("ansi_unterm_csi", "\x1b[31" + "1" * 50000),
        ("ansi_osc", "\x1b]0;a\x07" * (50000 // 7)),
        ("long_nonscheme", "a" * 50000 + "://b"),
        ("slash_at", "/a/@b" * 10000),
        ("auth_hdrs", auth_hdr * (50000 // len(auth_hdr))),
        ("matrix_benign", ";bar=1" * (50000 // 6)),
    ]
    assert len(probes) == 18
    for name, payload in probes:
        t0 = time.perf_counter()
        out = adb_resolve._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert isinstance(out, str)
        assert elapsed < 0.1, "%s took %.4fs" % (name, elapsed)


def test_sanitizer_json_quoted_auth_headers_and_timing():
    import json

    h_auth = _join("Auth", "orization")
    h_pauth = _join("Proxy-", "Auth", "orization")
    sch_b = _join("Bea", "rer ")
    tok = _join("tok", "77", "abc")
    tok2 = _join("tok", "88", "xyz")

    cases = [
        (
            _join('{"', h_auth, '": "', sch_b, '\\"', tok, '\\"", "ok": 1}'),
            [tok],
            [_join('{"', h_auth, '": [REDACTED], "ok": 1}')],
        ),
        (
            _join("{'", h_auth, "': '", sch_b, "\\'", tok, "\\'', 'ok': 1}"),
            [tok],
            [_join("{'", h_auth, "': [REDACTED], 'ok': 1}")],
        ),
        (
            _join('{"headers": {"', h_auth, '": "', sch_b, '\\"', tok, '\\""}, "ok": 1}'),
            [tok],
            [_join('{"headers": {"', h_auth, '": [REDACTED]}, "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '": "', sch_b, '\\"', tok, '\\"}"} '),
            [tok],
            [_join('{"', h_auth, '": [REDACTED]} ')],
        ),
        (
            _join('{"', h_auth, '": "', sch_b, '\\"', tok, '\\"}" }'),
            [tok],
            [_join('{"', h_auth, '": [REDACTED]}')],
        ),
        (
            _join('{"', h_pauth, '" \t: "', sch_b, '\\"', tok, '\\"", "ok": 1}'),
            [tok],
            [_join('{"', h_pauth, '"  : [REDACTED], "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '": "', sch_b, tok, '", "', h_pauth, '": "', sch_b, tok2, '", "ok": 1}'),
            [tok, tok2],
            [_join('{"', h_auth, '": [REDACTED], "', h_pauth, '": [REDACTED], "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '": "', sch_b, '\\"', tok, '\\\\", "ok": 1}'),
            [tok],
            [_join('{"', h_auth, '": [REDACTED], "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '": "', sch_b, "a, ", tok, '", "ok": 1}'),
            [tok],
            [_join('{"', h_auth, '": [REDACTED], "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '":"', sch_b, tok, '","ok":1}'),
            [tok],
            [_join('{"', h_auth, '":[REDACTED],"ok":1}')],
        ),
        (
            _join('{"', h_auth, '": "', sch_b, '\\"', tok),
            [tok],
            [_join('{"', h_auth, '": [REDACTED]')],
        ),
        (
            _join('{"', h_auth, '": "[REDACTED]", "ok": 1}'),
            [],
            [_join('{"', h_auth, '": [REDACTED], "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '": [REDACTED]', tok, ', "ok": 1}'),
            [tok],
            [_join('{"', h_auth, '": [REDACTED], "ok": 1}')],
        ),
        (
            _join('{"', h_auth, '": [REDACTED]', tok, "}"),
            [tok],
            [_join('{"', h_auth, '": [REDACTED]')],
        ),
        (
            _join('{"msg": ', json.dumps(json.dumps({h_auth: _join(sch_b, '"', tok, '"'), "ok": 1})), "}"),
            [tok],
            [_join('{\\"', h_auth, '\\": [REDACTED], \\"ok\\": 1}')],
        ),
        (
            _join('{"msg": ', json.dumps(json.dumps({h_auth: _join(sch_b, tok, "\\"), "ok": 1})), "}"),
            [tok],
            [_join('{\\"', h_auth, '\\": [REDACTED], \\"ok\\": 1}')],
        ),
        (
            _join('{"msg": "{\\"', h_auth, '\\": \\"', sch_b, "a, ", tok, '\\", \\"ok\\": 1}"}'),
            [tok],
            [_join('{\\"', h_auth, '\\": [REDACTED], \\"ok\\": 1}')],
        ),
        (
            _join('{"msg": "{\\"', h_auth, '\\": \\"', sch_b, '\\\\\\"', tok, '\\\\\\"\\"}", "ok": 1}'),
            [tok],
            [_join('{\\"', h_auth, '\\": [REDACTED]}", "ok": 1}')],
        ),
        (
            _join('{"', "Au\x1b[31mth", 'orization": "', sch_b, '\\"', tok, '\\"", "ok": 1}'),
            [tok],
            [_join('{"', h_auth, '": [REDACTED], "ok": 1}')],
        ),
    ]
    for idx, (sample, forbidden, required) in enumerate(cases, 1):
        out = adb_resolve._sanitize_diagnostic(sample)
        out2 = adb_resolve._sanitize_diagnostic(out)
        assert out2 == out, "json auth case %d not idempotent: %r -> %r" % (idx, out, out2)
        assert "]]" not in out, "json auth case %d doubled bracket: %r" % (idx, out)
        for bad in forbidden:
            assert bad not in out, "json auth case %d leaked %r in %r" % (idx, bad, out)
        for want in required:
            assert want in out, "json auth case %d missing %r in %r" % (idx, want, out)

    benign = _join('{"Unauthorized": "keep", "my', h_auth, '": "keep", "authorization_url": "https://example.test"}')
    assert adb_resolve._sanitize_diagnostic(benign) == benign

    adv_payloads = [
        ("json_esc_quotes", _join('{"', h_auth, '": "', '\\"' * 25000, '"}')),
        ("json_esc_bs", _join('{"', h_auth, '": "', "\\\\" * 25000, '"}')),
        ("json_key_spaces", _join(h_auth, '"', " " * 50000, "x")),
        ("json_key_bs_spaces", _join(h_auth, '\\"', " " * 50000, "x")),
        ("json_esc_key_bs", _join('{\\"', h_auth, '\\": \\"', "\\\\" * 25000, '\\"}')),
        ("json_redacted_spaces", _join('{"', h_auth, '": [REDACTED]', " " * 50000, "x")),
        ("json_redacted_braces", _join('{"', h_auth, '": [REDACTED]', "}" * 50000)),
        ("json_many_keys", _join('{"', h_auth, '": "a", "ok": 1}') * 1800),
    ]
    for name, payload in adv_payloads:
        t0 = time.perf_counter()
        out = adb_resolve._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert isinstance(out, str)
        assert elapsed < 0.1, "%s took %.4fs" % (name, elapsed)
