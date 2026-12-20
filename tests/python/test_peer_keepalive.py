"""Unit tests for stayturgid_peer_keepalive (no device)."""

from __future__ import annotations

import errno
import os
import stat
import sys
import time
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

import stayturgid_peer_keepalive as pk


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _FakeStat:
    def __init__(self, mode: int, uid: int = 0, dev: int = 1, ino: int = 100, size: int = 0, mtime: float = 0.0):
        self.st_mode = mode
        self.st_uid = uid
        self.st_dev = dev
        self.st_ino = ino
        self.st_size = size
        self.st_mtime = mtime


def _auth_url(scheme: str, creds: str, rest: str) -> str:
    return _join(scheme, "://", creds, "@", rest)


def test_no_local_adb_env(monkeypatch):
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")
    assert pk._no_local_adb() is True
    monkeypatch.delenv("STAYTURGID_NO_LOCAL_ADB", raising=False)
    monkeypatch.setattr(pk, "STG", "/nonexistent")
    assert pk._no_local_adb() is False


def test_main_noop_without_flag(monkeypatch):
    monkeypatch.delenv("STAYTURGID_NO_LOCAL_ADB", raising=False)
    monkeypatch.setattr(pk, "STG", "/nonexistent")
    assert pk.main([]) == 0


# --- Env & numeric validation ---


def test_resolve_home_and_sd_validation():
    assert pk._resolve_home({}) == pk._DEFAULT_HOME
    assert pk._resolve_home({"HOME": "/data/user/0/"}) == "/data/user/0"
    assert pk._resolve_sd_dir({}) == pk._DEFAULT_SD
    assert pk._resolve_sd_dir({"STAYTURGID_SD": "/data/local/sd"}) == "/data/local/sd"

    bad_paths: list[object] = [
        _StrSub("/data/local"),
        "",
        "relative/path",
        "/data/../escape",
        "/data/bad\x00path",
        "/data/bad\npath",
        "/data/bad\u202epath",
        "/data/with space",
        " /data/local",
        "~user",
        "/" + "a" * (pk._MAX_PATH_LEN + 10),
        123,
        None,
    ]
    for bad in bad_paths:
        with pytest.raises(ValueError):
            pk._resolve_home({"HOME": bad})
        with pytest.raises(ValueError):
            pk._resolve_sd_dir({"STAYTURGID_SD": bad})


def test_bool_env_validation(monkeypatch):
    assert pk._resolve_bool_env("STAYTURGID_NO_LOCAL_ADB", env={}) is None
    assert pk._resolve_bool_env("STAYTURGID_NO_LOCAL_ADB", env={"STAYTURGID_NO_LOCAL_ADB": "0"}) == "0"
    assert pk._resolve_bool_env("STAYTURGID_NO_LOCAL_ADB", env={"STAYTURGID_NO_LOCAL_ADB": "1"}) == "1"

    for bad in (_StrSub("1"), "", "true", "yes", "2", "1\n", "0\x00", 1, True):
        with pytest.raises(ValueError):
            pk._resolve_bool_env("STAYTURGID_NO_LOCAL_ADB", env={"STAYTURGID_NO_LOCAL_ADB": bad})
        with pytest.raises(ValueError):
            pk._resolve_bool_env("STAYTURGID_PEER_BOOTSTRAP", env={"STAYTURGID_PEER_BOOTSTRAP": bad})

    # Explicit "0" in env overrides STG/env file.
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "0")
    monkeypatch.setattr(pk, "STG", "/nonexistent")
    assert pk._no_local_adb() is False


def test_interval_and_timeout_validation():
    assert pk._resolve_interval_sec({}) == 240
    assert pk._resolve_interval_sec({"STAYTURGID_PEER_KEEPALIVE_SEC": "1"}) == 1
    assert pk._resolve_interval_sec({"STAYTURGID_PEER_KEEPALIVE_SEC": "240"}) == 240
    assert pk._resolve_interval_sec({"STAYTURGID_PEER_KEEPALIVE_SEC": "86400"}) == 86400

    bad_env: list[object] = [
        _StrSub("240"),
        "",
        "0",
        "-5",
        "+5",
        "0240",
        "240.0",
        " 240",
        "240\n",
        "240\x00",
        "1_0",
        "1" + "0" * 400,
        "999999",
        240,
        True,
    ]
    for bad in bad_env:
        with pytest.raises(ValueError):
            pk._resolve_interval_sec({"STAYTURGID_PEER_KEEPALIVE_SEC": bad})

    assert pk._validate_interval_sec(10) == 10.0
    assert pk._validate_interval_sec(10.5) == 10.5
    assert pk._validate_timeout_sec(30) == 30.0
    assert pk._validate_timeout_sec(0.25) == 0.25

    bad_nums: list[object] = [
        True,
        False,
        _IntSub(10),
        _FloatSub(10.0),
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -1,
        -0.5,
        10**400,
        "10",
        None,
    ]
    for bad in bad_nums:
        with pytest.raises(ValueError):
            pk._validate_interval_sec(bad)
        with pytest.raises(ValueError):
            pk._validate_timeout_sec(bad)


# --- File I/O, strict newline splitting, dir_fd, atomic 0o600, macOS root alias ---


def test_no_local_adb_env_file_strict_newlines_and_symlinks(tmp_path, monkeypatch):
    monkeypatch.delenv("STAYTURGID_NO_LOCAL_ADB", raising=False)
    stg = tmp_path / "stg"
    stg.mkdir()
    monkeypatch.setattr(pk, "STG", str(stg))

    env_file = stg / "env"
    env_file.write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n', encoding="utf-8")
    assert pk._no_local_adb() is True

    env_file.write_text("STAYTURGID_NO_LOCAL_ADB=1\r\n", encoding="utf-8")
    assert pk._no_local_adb() is True

    # Comments, substring matches, and non-LF separators must not trigger.
    for content in (
        "# STAYTURGID_NO_LOCAL_ADB=1\n",
        "FOO=STAYTURGID_NO_LOCAL_ADB=1\n",
        "STAYTURGID_NO_LOCAL_ADB=10\n",
        "export STAYTURGID_NO_LOCAL_ADB=1\nexport STAYTURGID_NO_LOCAL_ADB=0\n",
        "comment\rSTAYTURGID_NO_LOCAL_ADB=1\n",
        "comment\x85STAYTURGID_NO_LOCAL_ADB=1\n",
        "comment\u2028STAYTURGID_NO_LOCAL_ADB=1\n",
        "comment\u2029STAYTURGID_NO_LOCAL_ADB=1\n",
    ):
        env_file.write_text(content, encoding="utf-8")
        assert pk._no_local_adb() is False, repr(content)

    # Oversized file fails closed.
    env_file.write_bytes(b"STAYTURGID_NO_LOCAL_ADB=1\n" + b"a" * (pk._MAX_ENV_BYTES + 1))
    assert pk._no_local_adb() is False

    # Invalid UTF-8 fails closed.
    env_file.write_bytes(b"\xff\xfeSTAYTURGID_NO_LOCAL_ADB=1\n")
    assert pk._no_local_adb() is False

    # Symlinked env file fails closed.
    real_env = tmp_path / "real_env"
    real_env.write_text("STAYTURGID_NO_LOCAL_ADB=1\n", encoding="utf-8")
    env_file.unlink()
    env_file.symlink_to(real_env)
    assert pk._no_local_adb() is False

    # Symlinked parent directory fails closed.
    sym_stg = tmp_path / "sym_stg"
    sym_stg.symlink_to(stg)
    env_file.unlink()
    env_file.write_text("STAYTURGID_NO_LOCAL_ADB=1\n", encoding="utf-8")
    monkeypatch.setattr(pk, "STG", str(sym_stg))
    assert pk._no_local_adb() is False


def test_touch_recent_stamp_and_atomic_write_order(tmp_path, monkeypatch):
    state = tmp_path / "stg" / "state"
    monkeypatch.setattr(pk, "STATE", str(state))
    monkeypatch.setattr(pk, "MIN_INTERVAL_SEC", 120)

    for bad_verb in ("../evil", "shizuku/extra", "", _StrSub("shizuku"), "other"):
        with pytest.raises(ValueError):
            pk._stamp_path(bad_verb)
        with pytest.raises(ValueError):
            pk._recent(bad_verb)

    assert pk._stamp_path("shizuku") == str(state / "peer_keepalive_shizuku")
    assert pk._recent("shizuku") is False

    events: list[tuple[str, object]] = []
    real_open = os.open
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace
    real_lstat = os.lstat

    def spy_open(path, flags, mode=0o777, *, dir_fd=None):
        if isinstance(path, str) and path.startswith(".peer_keepalive_shizuku."):
            assert flags & os.O_CREAT
            assert flags & os.O_EXCL
            assert flags & os.O_NOFOLLOW
            assert flags & os.O_NONBLOCK
            assert flags & os.O_CLOEXEC
            assert dir_fd is not None
            events.append(("open_tmp", stat.S_IMODE(mode)))
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def spy_fchmod(fd, mode):
        events.append(("fchmod", stat.S_IMODE(mode)))
        return real_fchmod(fd, mode)

    def spy_fsync(fd):
        events.append(("fsync", fd))
        return real_fsync(fd)

    def spy_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        assert src_dir_fd is not None and src_dir_fd == dst_dir_fd
        events.append(("replace", dst))
        return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def spy_lstat(path, *, dir_fd=None):
        if isinstance(path, str) and path.startswith(".peer_keepalive_shizuku."):
            events.append(("lstat_tmp", path))
        return real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "fchmod", spy_fchmod)
    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(os, "replace", spy_replace)
    monkeypatch.setattr(os, "lstat", spy_lstat)

    pk._touch("shizuku")
    stamp = state / "peer_keepalive_shizuku"
    assert stamp.is_file()
    assert stat.S_IMODE(stamp.stat().st_mode) == 0o600
    assert pk._recent("shizuku") is True

    names = [e[0] for e in events]
    idx_tmp = names.index("open_tmp")
    idx_fchmod = names.index("fchmod", idx_tmp)
    idx_fsync_file = names.index("fsync", idx_fchmod)
    idx_lstat = names.index("lstat_tmp", idx_fsync_file)
    idx_replace = names.index("replace", idx_lstat)
    idx_fsync_dir = names.index("fsync", idx_replace)
    assert idx_tmp < idx_fchmod < idx_fsync_file < idx_lstat < idx_replace < idx_fsync_dir
    assert events[idx_fchmod] == ("fchmod", 0o600)

    # Refuse to replace a symlink at the target stamp path.
    other = tmp_path / "other"
    other.write_text("keep", encoding="utf-8")
    stamp.unlink()
    stamp.symlink_to(other)
    pk._touch("shizuku")
    assert stamp.is_symlink()
    assert other.read_text(encoding="utf-8") == "keep"
    assert pk._recent("shizuku") is False


def test_safe_fsync_fd_tolerated_and_fatal(monkeypatch):
    for err_name in ("EINVAL", "EROFS", "ENOTSUP", "EOPNOTSUPP"):
        err_no = getattr(errno, err_name, None)
        if err_no is None:
            continue

        def raise_ok(_fd, code=err_no):
            raise OSError(code, "unsupported")

        monkeypatch.setattr(os, "fsync", raise_ok)
        pk._safe_fsync_fd(10)

    def raise_io(_fd):
        raise OSError(errno.EIO, "disk failure")

    monkeypatch.setattr(os, "fsync", raise_io)
    with pytest.raises(OSError) as exc_info:
        pk._safe_fsync_fd(10)
    assert exc_info.value.errno == errno.EIO


def test_log_sanitizes_permissions_and_sd_rules(tmp_path, monkeypatch):
    stg = tmp_path / "stg"
    sd = tmp_path / "sd"
    (sd / "logs").mkdir(parents=True)
    monkeypatch.setattr(pk, "STG", str(stg))
    monkeypatch.setenv("STAYTURGID_SD", str(sd))

    secret = "EX" + "ID1"
    bad_url = _auth_url("https", "u:" + secret, "example.test/p")
    pk._log("err\x1b[31m\n" + bad_url)

    p_log = stg / "logs" / "peer-keepalive.log"
    w_log = sd / "logs" / "watchdog.log"
    assert stat.S_IMODE(p_log.stat().st_mode) == 0o600
    assert stat.S_IMODE(w_log.stat().st_mode) == 0o600
    for content in (p_log.read_text(encoding="utf-8"), w_log.read_text(encoding="utf-8")):
        assert secret not in content
        assert "\x1b" not in content
        assert content.count("\n") == 1

    # Invalid STAYTURGID_SD skips watchdog.log (fail closed).
    monkeypatch.setenv("STAYTURGID_SD", "relative/sd")
    before = w_log.read_text(encoding="utf-8")
    pk._log("second line")
    assert w_log.read_text(encoding="utf-8") == before

    # Does not create missing sd/logs.
    missing_sd = tmp_path / "missing_sd"
    monkeypatch.setenv("STAYTURGID_SD", str(missing_sd))
    pk._log("third line")
    assert not missing_sd.exists()


@pytest.mark.parametrize(
    ("part", "target", "priv_mode", "tgt_mode", "link_uid", "priv_uid", "tgt_uid", "should_ok"),
    [
        ("var", "private/var", 0o755, 0o755, 0, 0, 0, True),
        ("etc", "/private/etc", 0o755, 0o755, 0, 0, 0, True),
        ("tmp", "private/tmp", 0o755, 0o1777, 0, 0, 0, True),
        ("tmp", "/private/tmp", 0o755, 0o755, 0, 0, 0, True),
        # Sticky 0o1777 only allowed on private/tmp, never /private, /private/var, or /private/etc.
        ("tmp", "private/tmp", 0o1777, 0o1777, 0, 0, 0, False),
        ("var", "private/var", 0o755, 0o1777, 0, 0, 0, False),
        ("etc", "private/etc", 0o755, 0o1777, 0, 0, 0, False),
        # Non-sticky world/group-writable or 0o1775 rejected even on private/tmp.
        ("tmp", "private/tmp", 0o755, 0o0777, 0, 0, 0, False),
        ("tmp", "private/tmp", 0o755, 0o1775, 0, 0, 0, False),
        ("var", "private/var", 0o775, 0o755, 0, 0, 0, False),
        ("var", "private/var", 0o755, 0o775, 0, 0, 0, False),
        # Bad ownership or unexpected alias target rejected.
        ("var", "private/var", 0o755, 0o755, 501, 0, 0, False),
        ("var", "private/var", 0o755, 0o755, 0, 501, 0, False),
        ("var", "private/var", 0o755, 0o755, 0, 0, 501, False),
        ("var", "/evil/var", 0o755, 0o755, 0, 0, 0, False),
        ("opt", "private/opt", 0o755, 0o755, 0, 0, 0, False),
    ],
)
def test_darwin_root_alias_checks(
    monkeypatch, part, target, priv_mode, tgt_mode, link_uid, priv_uid, tgt_uid, should_ok
):
    monkeypatch.setattr(sys, "platform", "darwin")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    opened: list[tuple[str, int, int | None]] = []
    closed: list[int] = []

    def fake_open(name, flags, mode=0o777, *, dir_fd=None):
        opened.append((name, flags, dir_fd))
        # O_NOFOLLOW must never be cleared.
        assert flags & os.O_NOFOLLOW
        if dir_fd == 10 and name == part:
            raise OSError(errno.ELOOP, "symlink")
        if dir_fd == 10 and name == "private":
            return 20
        if dir_fd == 20 and name == part:
            return 30
        raise AssertionError((name, dir_fd))

    def fake_lstat(name, *, dir_fd=None):
        assert dir_fd == 10 and name == part
        return _FakeStat(stat.S_IFLNK | 0o777, uid=link_uid)

    def fake_readlink(name, *, dir_fd=None):
        assert dir_fd == 10 and name == part
        return target

    real_fstat = os.fstat
    real_close = os.close

    def fake_fstat(fd):
        if fd == 20:
            return _FakeStat(stat.S_IFDIR | priv_mode, uid=priv_uid)
        if fd == 30:
            return _FakeStat(stat.S_IFDIR | tgt_mode, uid=tgt_uid)
        return real_fstat(fd)

    def fake_close(fd):
        if fd in (20, 30):
            closed.append(fd)
            return
        real_close(fd)

    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "close", fake_close)

    if should_ok:
        assert pk._open_dir_component(10, part, idx=0, dir_flags=dir_flags) == 30
        assert opened == [(part, dir_flags, 10), ("private", dir_flags, 10), (part, dir_flags, 20)]
        assert closed == [20]
    else:
        with pytest.raises((ValueError, OSError)):
            pk._open_dir_component(10, part, idx=0, dir_flags=dir_flags)


# --- Lifecycle / CLI tests ---


def test_ensure_shizuku_and_handsets_and_main(tmp_path, monkeypatch, capsys):
    stg = tmp_path / "stg"
    monkeypatch.setattr(pk, "STG", str(stg))
    monkeypatch.setattr(pk, "STATE", str(stg / "state"))
    monkeypatch.setattr(pk, "MIN_INTERVAL_SEC", 240)
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")
    monkeypatch.setenv("STAYTURGID_SD", str(tmp_path / "no_sd"))

    secret = "EX" + "ID1"
    peer_mod = types.ModuleType("stayturgid_peer_bootstrap")
    peer_mod.bootstrap_shizuku = lambda: (True, "ok " + _auth_url("https", "u:" + secret, "example.test/x"))
    hs_mod = types.ModuleType("stayturgid_handsets")
    hs_mod.enabled = lambda: True
    hs_mod.available = lambda: True
    hs_mod._default_port = lambda: 9012
    hs_mod.ping = lambda port: True
    hs_mod.start = lambda port: None
    monkeypatch.setitem(sys.modules, "stayturgid_peer_bootstrap", peer_mod)
    monkeypatch.setitem(sys.modules, "stayturgid_handsets", hs_mod)

    assert pk.main(["shizuku", "handsets"]) == 0
    log_text = (stg / "logs" / "peer-keepalive.log").read_text(encoding="utf-8")
    assert secret not in log_text
    assert "handsets already up port=9012" in log_text

    # Invalid handsets port (bool / IntSub / out of range) fails closed.
    monkeypatch.setattr(pk, "STATE", str(stg / "state2"))
    for bad_port in (True, _IntSub(9012), 0, 65536):
        hs_mod._default_port = lambda p=bad_port: p
        assert pk.ensure_handsets() is False

    # Invalid verb returns 2; invalid env vars fail closed with 1.
    assert pk.main(["bogus\x1b[31m"]) == 2
    assert "\x1b" not in capsys.readouterr().err

    monkeypatch.setenv("STAYTURGID_PEER_BOOTSTRAP", "maybe")
    assert pk.main([]) == 1
    monkeypatch.setenv("STAYTURGID_PEER_BOOTSTRAP", "0")
    assert pk.main([]) == 0
    monkeypatch.delenv("STAYTURGID_PEER_BOOTSTRAP")

    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "yes")
    assert pk.main([]) == 1
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")

    monkeypatch.setenv("STAYTURGID_PEER_KEEPALIVE_SEC", "0")
    assert pk.main([]) == 1
    monkeypatch.delenv("STAYTURGID_PEER_KEEPALIVE_SEC")

    monkeypatch.setenv("HOME", "relative/home")
    assert pk.main([]) == 1
    monkeypatch.delenv("HOME")

    monkeypatch.setattr(pk, "MIN_INTERVAL_SEC", float("nan"))
    assert pk.main([]) == 1
    monkeypatch.setattr(pk, "MIN_INTERVAL_SEC", 240)

    def raise_kb():
        raise KeyboardInterrupt()

    monkeypatch.setattr(pk, "_resolve_home", raise_kb)
    assert pk.main([]) == 130


# --- 46 secret probes, 22 ANSI probes, 7 preservation probes ---


def test_46_secret_probes_and_idempotency():
    s1 = "EX" + "ID1"
    s2 = "EX" + "ID2"
    hdr_auth = _join("Auth", "orization: ")
    hdr_proxy = _join("Proxy-Auth", "orization: ")
    hdr_x = _join("X-Auth", "orization: ")
    sch_br = _join("Bea", "rer ")
    sch_bs = _join("Ba", "sic ")
    sch_dg = _join("Dig", "est ")
    sch_hk = _join("Ha", "wk ")
    sch_aws = _join("AW", "S4", "-HMAC-SHA256 ")
    p_resp = _join("resp", "onse")
    p_sig = _join("Sig", "nature")
    p_mac = _join("m", "ac")
    k_acc = _join("access", "_token")
    k_acc_pct = _join("access", "%5F", "token")
    k_acc_pct2 = _join("access", "%255F", "token")
    k_id = _join("id", "_token")
    k_tok = _join("tok", "en")
    k_jsess = _join("jsess", "ionid")
    k_php = _join("phpsess", "id")
    pem_b = _join("-" * 5, "BEGIN ")
    pem_e = _join("-" * 5, "END ")
    aws_cred = _join("Credential=", "AK", "XX", "/20261220/r/s/aw", "s4_request")

    cases = [
        # 1-6: Authority / slash / comma / semicolon passwords
        (_auth_url("https", "alice:" + s1, "example.com/p"), s1),
        (_auth_url("https", "alice:" + s1 + ",1;2", "example.com/p"), s1),
        (
            _auth_url("https", "alice:" + s1, "a.example.test/x,")
            + _auth_url("https", "bob:" + s2, "b.example.test/y"),
            s2,
        ),
        (
            _auth_url("https", "alice:" + s1, "a.example.test/x;")
            + _auth_url("https", "bob:" + s2, "b.example.test/y"),
            s2,
        ),
        ("https://a.example.test/x," + _auth_url("https", "bob:" + s1, "b.example.test/y"), s1),
        ("https://a.example.test/x;" + _auth_url("https", "bob:" + s1, "b.example.test/y"), s1),
        # 7-13: Later non-slash @, slash-only, usr:/@, usr://@, nested schemes & go_
        (_auth_url("https", "u:" + s1, "s/w@evil.test/p"), s1),
        (_auth_url("https", "u:" + s1, "s.test/w@evil.test/p"), s1),
        ("https://" + "alice/" + s1 + "@evil.test/p", s1),
        ("https://" + "usr:/@example.test/p", "usr:/"),
        ("https://" + "usr://@example.test/p", "usr://"),
        ("https://a.example.test/r/go_" + _auth_url("https", "bob:" + s1, "evil.test/p"), s1),
        ("https://" + "alice:" + s1 + "/" + _auth_url("https", "bob:" + s2, "evil.test/p"), s1),
        # 14-18: Bare credential forms & matrix params
        ("alice/" + s1 + "@evil.test", s1),
        ("usr:/@example.test", "usr:/"),
        ("https://example.test/app;" + k_jsess + "=" + s1, s1),
        ("https://example.test/app;" + k_php + "=" + s1 + ";v=2", s1),
        (_auth_url("https", "a:" + s1, "example.test;") + k_jsess + "=" + s2 + "/sub", s2),
        # 19-28: Bare query/fragment & bounded pct-unquoting
        ("cb ?" + k_acc + "=" + s1, s1),
        ("cb ?" + k_acc_pct + "=" + s1, s1),
        ("cb ?" + k_acc_pct2 + "=" + s1, s1),
        ("cb %3F" + k_acc + "%3D" + s1, s1),
        ("cb %23" + k_id + "%3D" + s1, s1),
        ("cb %2523" + k_id + "%253D" + s1, s1),
        ("cb%23foo%3D1%20" + k_id + "%3D" + s1, s1),
        ("cb %23id%5Ftoken%3D" + s1, s1),
        ("cb ?next=https%3A%2F%2Falice%3A" + s1 + "%40evil.test%2Fp", s1),
        ("cb ?next=https%253A%252F%252Falice%253A" + s1 + "%2540evil.test%252Fp", s1),
        # 29-31: 3-round pct-unquoting & mixed frag/query & bare kv
        ("cb ?next=https%25253A%25252F%25252Falice%25253A" + s1 + "%252540evil.test%25252Fp", s1),
        ("cb #foo=1?" + k_acc + "=" + s1, s1),
        ("cb " + k_tok + "=" + s1 + ", status=200", s1),
        # 32-43: Authorization / Proxy-Authorization / X-Authorization & standalone schemes
        (hdr_auth + "x", "x"),
        (hdr_auth + "abc", "abc"),
        (hdr_auth + sch_br + s1, s1),
        (hdr_auth + sch_bs + s1, s1),
        (hdr_auth + 'CustomScheme "' + s1 + '"', s1),
        (hdr_auth + sch_br + '"' + s1 + '\\"tail"', s1),
        (hdr_proxy + sch_br + '"' + s1 + '"', s1),
        (hdr_x + "MyScheme " + s1, s1),
        (hdr_auth + sch_dg + 'username="alice", realm="a, b", ' + p_resp + '="' + s1 + '"', s1),
        (hdr_auth + sch_hk + 'id="alice", ' + p_mac + '="' + s1 + '"', s1),
        (hdr_auth + sch_aws + aws_cred + ", SignedHeaders=host;x-amz-date, " + p_sig + "=" + s1, s1),
        (sch_br + '"' + s1 + '"', s1),
        # 44-46: PEM full block, unterminated PEM, bare BEGIN header
        ("pre " + pem_b + "PRIVATE KEY-----\n" + s1 + "\n" + pem_e + "PRIVATE KEY----- post", s1),
        ("pre " + pem_b + "RSA PRIVATE KEY-----\n" + s1, s1),
        ("pre " + pem_b + s1, s1),
    ]
    assert len(cases) == 46
    for idx, (raw, leaked) in enumerate(cases, 1):
        cleaned = pk._sanitize_log_text(raw)
        if leaked in ("x", "abc"):
            assert cleaned == _join("Auth", "orization: [REDACTED-AUTH]"), (idx, raw, cleaned)
        else:
            assert leaked not in cleaned, (idx, raw, cleaned)
        assert "]]" not in cleaned, (idx, raw, cleaned)
        assert pk._sanitize_log_text(cleaned) == cleaned, (idx, "not idempotent", cleaned)


def test_22_ansi_probes():
    cases = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[1;32;40mbold\x1b[m", "bold"),
        ("\x1b[?25lhide\x1b[?25h", "hide"),
        ("\x1b[31;1", ""),
        ("\x1b[31\x1b[32mhi", "hi"),
        ("\x1b[31\x18hi", "hi"),
        ("\x1b[31\x1ahi", "hi"),
        ("\x1b[31 32mhi", "hi"),
        ("\x9b31mc1\x9b0m", "c1"),
        ("\x9b31;1", ""),
        ("\x1b]0;line1\nline2\x07ok", "ok"),
        ("\x1b]0;title\x1b\\ok", "ok"),
        ("\x1b]0;title\x9cok", "ok"),
        ("\x9d0;c1osc\x07ok", "ok"),
        ("\x1bP1;2\nbody\x1b\\ok", "ok"),
        ("\x1bXsos\nbody\x9cok", "ok"),
        ("\x1b^pm\nbody\x1b\\ok", "ok"),
        ("\x1b_apc\nbody\x1b\\ok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b(B\x1b#8\x1bcok", "ok"),
        ("a\x00\x07\x08\x7f\x80\x8fb", "ab"),
        ("a\u200b\u202eb\u2028c\x1b", "ab c"),
    ]
    assert len(cases) == 22
    for raw, expected in cases:
        cleaned = pk._sanitize_log_text(raw)
        assert cleaned == expected, (repr(raw), repr(cleaned), repr(expected))
        assert pk._sanitize_log_text(cleaned) == cleaned


def test_7_preservation_probes():
    preserved = [
        "http://[::1]:8080/@alice/repo",
        "http://intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "https://example.test/app;v=2?page=2&sort=asc",
    ]
    assert len(preserved) == 7
    for sample in preserved:
        cleaned = pk._sanitize_log_text(sample)
        assert cleaned == sample, (sample, cleaned)
        assert pk._sanitize_log_text(cleaned) == cleaned


# --- 18 50k O(N) sanitizer timing benchmarks ---


def test_18_50k_sanitizer_benchmarks():
    pem_b = _join("-" * 5, "BEGIN ")
    hdr_auth = _join("Auth", "orization: ")
    sch_br = _join("Bea", "rer ")
    payloads = [
        ("https://a@b.test/," * 2800),
        ("https://a@b.test/;" * 2800),
        ("a@b.test/" * 5555),
        ("%25" * 16666),
        ("?a=1&" * 10000),
        (pem_b * 5950),
        ("://" * 16666),
        ("#" * 50000),
        ("?" * 50000),
        ("%23a" * 12500),
        ("%3D" * 16666),
        ("a%3D1" * 10000),
        ("%2523" * 10000),
        ("\x1b]0;a" * 8333),
        ("\x1b]0;a\x07" * 7142),
        ("https://example.test/?a=" + "," * 50000),
        ("https://" + "/" * 30000 + "@" + "a" * 10000),
        (hdr_auth * 3333) + (sch_br * 500),
    ]
    assert len(payloads) == 18
    for idx, payload in enumerate(payloads, 1):
        t0 = time.perf_counter()
        cleaned = pk._sanitize_log_text(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"bench {idx} took {dt:.3f}s on {len(payload)} chars"
        assert "]]" not in cleaned
