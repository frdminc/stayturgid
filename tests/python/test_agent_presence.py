from __future__ import annotations

import errno
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
MOD_DIR = REPO / "device" / "termux" / "py"
MOD_PATH = MOD_DIR / "stayturgid_agent_presence.py"


def _load_fresh(monkeypatch: pytest.MonkeyPatch, env_overrides: dict[str, str | None] | None = None) -> Any:
    if str(MOD_DIR) not in sys.path:
        sys.path.insert(0, str(MOD_DIR))
    if env_overrides:
        for key, val in env_overrides.items():
            if val is None:
                monkeypatch.delenv(key, raising=False)
            else:
                monkeypatch.setenv(key, val)
    spec = importlib.util.spec_from_file_location("stayturgid_agent_presence_test", MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_state_mod(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    home = tmp_path / "home"
    sd = tmp_path / "sd"
    home.mkdir(mode=0o700, exist_ok=True)
    sd.mkdir(mode=0o700, exist_ok=True)
    mod = _load_fresh(
        monkeypatch,
        {
            "HOME": str(home),
            "STAYTURGID_SD": str(sd),
            "STAYTURGID_NO_LOCAL_ADB": "1",
            "STAYTURGID_PRESENCE_QUIET": "0",
        },
    )
    mod.tapi = None
    return mod


def _tok(tag: str = "x") -> str:
    return "syn" + "_" + tag + "_" + "9a8b7c6d"


def _hdr_auth(proxy: bool = False) -> str:
    prefix = "Proxy-" if proxy else ""
    return prefix + "Auth" + "orization"


def _kw_bearer() -> str:
    return "Bea" + "rer"


def _kw_basic() -> str:
    return "Ba" + "sic"


def _pem_block(label: str, body: str = "YWJjZGVm") -> str:
    dashes = "-" * 5
    return dashes + "BEGIN " + label + dashes + "\n" + body + "\n" + dashes + "END " + label + dashes


def _basic_auth_url(user: str, pw: str, host: str = "example.com", path: str = "/cb") -> str:
    return "https" + "://" + user + ":" + pw + "@" + host + path


def _param_url(key: str, val: str, sep: str = "?", extra: str = "") -> str:
    return "https://example.com/app" + sep + key + "=" + val + extra


def test_resolve_home_fallback_only_when_absent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    assert mod._resolve_home({}) == "/data/data/com.termux/files/home"
    assert mod._resolve_home({"HOME": str(tmp_path / "h")}) == str(tmp_path / "h")
    assert mod._resolve_home({"HOME": str(tmp_path / "h") + "/"}) == str(tmp_path / "h")


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/home",
        "/",
        "///",
        "/sample/../evil",
        "/sample/./home",
        "/bad\nhome",
        "/bad\x7fhome",
        "/" + "a" * 5000,
    ],
)
def test_import_rejects_invalid_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_home: str) -> None:
    sd = tmp_path / "sd"
    sd.mkdir(mode=0o700, exist_ok=True)
    with pytest.raises(ValueError, match="HOME"):
        _load_fresh(monkeypatch, {"HOME": bad_home, "STAYTURGID_SD": str(sd)})


@pytest.mark.parametrize("bad_home", ["/bad\x00home", "/bad\ud800home"])
def test_resolve_home_rejects_nul_and_surrogate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_home: str) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="HOME"):
        mod._resolve_home({"HOME": bad_home})


def test_import_falls_back_when_home_unset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sd = tmp_path / "sd"
    sd.mkdir(mode=0o700, exist_ok=True)
    mod = _load_fresh(monkeypatch, {"HOME": None, "STAYTURGID_SD": str(sd)})
    assert mod.HOME == "/data/data/com.termux/files/home"


def test_import_rejects_invalid_sd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    with pytest.raises(ValueError, match="STAYTURGID_SD"):
        _load_fresh(monkeypatch, {"HOME": str(home), "STAYTURGID_SD": "relative/sd"})


def test_env_file_loading_valid_and_rejects_bad_values(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    stg = home / ".stayturgid"
    stg.mkdir(parents=True, mode=0o700)
    custom_sd = tmp_path / "custom-sd"
    env_file = stg / "env"
    env_file.write_text(
        f'export STAYTURGID_SD="{custom_sd}"\nexport STAYTURGID_NO_LOCAL_ADB="1"\nexport OTHER_VAR="ignored"\n',
        encoding="utf-8",
    )
    os.chmod(env_file, 0o600)
    mod = _make_state_mod(monkeypatch, tmp_path)
    target: dict[str, str] = {}
    mod._load_env_file(str(home), target)
    assert target == {"STAYTURGID_SD": str(custom_sd), "STAYTURGID_NO_LOCAL_ADB": "1"}

    env_file.write_text(
        'export STAYTURGID_SD="../evil"\nexport STAYTURGID_NO_LOCAL_ADB="yes"\n',
        encoding="utf-8",
    )
    os.chmod(env_file, 0o600)
    target2: dict[str, str] = {}
    mod._load_env_file(str(home), target2)
    assert target2 == {}


def test_env_file_rejects_symlink_fifo_oversize_and_bad_modes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    home = tmp_path / "h_sec"
    stg = home / ".stayturgid"
    stg.mkdir(parents=True, mode=0o700)
    os.chmod(home, 0o700)

    # Real file symlink target
    real_env = tmp_path / "real_env"
    real_env.write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n', encoding="utf-8")
    os.chmod(real_env, 0o600)
    env_path = stg / "env"
    env_path.symlink_to(real_env)
    out: dict[str, str] = {}
    mod._load_env_file(str(home), out)
    assert out == {}
    env_path.unlink()

    # FIFO must not block and must be rejected
    os.mkfifo(env_path, 0o600)
    mod._load_env_file(str(home), out)
    assert out == {}
    env_path.unlink()

    # Oversized file
    env_path.write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n' + "#" * 70000, encoding="utf-8")
    os.chmod(env_path, 0o600)
    mod._load_env_file(str(home), out)
    assert out == {}

    # Invalid UTF-8
    env_path.write_bytes(b'export STAYTURGID_NO_LOCAL_ADB="1"\n\xff\xfe')
    os.chmod(env_path, 0o600)
    mod._load_env_file(str(home), out)
    assert out == {}

    # Group/world-writable env file
    env_path.write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n', encoding="utf-8")
    os.chmod(env_path, 0o666)
    mod._load_env_file(str(home), out)
    assert out == {}
    os.chmod(env_path, 0o620)
    mod._load_env_file(str(home), out)
    assert out == {}

    # Group/world-writable .stayturgid dir
    os.chmod(env_path, 0o600)
    os.chmod(stg, 0o775)
    mod._load_env_file(str(home), out)
    assert out == {}
    os.chmod(stg, 0o700)

    # Non-sticky world-writable ancestor directory rejected
    anc = tmp_path / "anc"
    home2 = anc / "h2"
    stg2 = home2 / ".stayturgid"
    stg2.mkdir(parents=True, mode=0o700)
    env2 = stg2 / "env"
    env2.write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n', encoding="utf-8")
    os.chmod(env2, 0o600)
    os.chmod(home2, 0o700)
    os.chmod(anc, 0o777)
    mod._load_env_file(str(home2), out)
    assert out == {}

    # Sticky world-writable ancestor directory allowed
    os.chmod(anc, 0o1777)
    mod._load_env_file(str(home2), out)
    assert out == {"STAYTURGID_NO_LOCAL_ADB": "1"}

    # Symlink .stayturgid dir rejected
    stg_real = tmp_path / "stg_real"
    stg_real.mkdir(mode=0o700)
    (stg_real / "env").write_text('export STAYTURGID_NO_LOCAL_ADB="1"\n', encoding="utf-8")
    os.chmod(stg_real / "env", 0o600)
    home3 = tmp_path / "h3"
    home3.mkdir(mode=0o700)
    (home3 / ".stayturgid").symlink_to(stg_real)
    out3: dict[str, str] = {}
    mod._load_env_file(str(home3), out3)
    assert out3 == {}


def _stat_result(mode: int, uid: int = 0) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))


def test_macos_idx0_eloop_guard(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    real_open = os.open
    real_stat = os.stat
    real_fstat = os.fstat
    real_readlink = os.readlink
    real_close = os.close
    open_log: list[tuple[str, bool]] = []
    closed_fds: list[int] = []
    fake_fds = {1010, 1020, 1030, 1099}

    state: dict[str, Any] = {
        "link_mode": stat.S_IFLNK | 0o777,
        "link_uid": 0,
        "readlink_target": "private/var",
        "priv_mode": stat.S_IFDIR | 0o755,
        "priv_uid": 0,
        "target_mode": stat.S_IFDIR | 0o755,
        "target_uid": 0,
        "target_name": "var",
    }

    def fake_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        spath = str(path)
        has_nf = bool(flags & nofollow)
        if dir_fd is None and spath == "/":
            open_log.append((spath, has_nf))
            return 1010
        if dir_fd in fake_fds:
            open_log.append((spath, has_nf))
            if spath == state["target_name"] and dir_fd == 1010:
                raise OSError(errno.ELOOP, "Too many levels of symbolic links")
            if spath == "private" and dir_fd == 1010:
                return 1020
            if spath == state["target_name"] and dir_fd == 1020:
                return 1030
            if spath == "x" and dir_fd == 1030:
                return 1099
            raise OSError(errno.ENOENT, f"unexpected open({spath!r}, dir_fd={dir_fd!r})")
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def fake_stat(path: Any, *, dir_fd: int | None = None, follow_symlinks: bool = True) -> os.stat_result:
        if dir_fd == 1010 and str(path) == state["target_name"] and not follow_symlinks:
            return _stat_result(state["link_mode"], state["link_uid"])
        if dir_fd is None:
            return real_stat(path, follow_symlinks=follow_symlinks)
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def fake_fstat(fd: int) -> os.stat_result:
        if fd == 1010:
            return _stat_result(stat.S_IFDIR | 0o755, 0)
        if fd == 1020:
            return _stat_result(state["priv_mode"], state["priv_uid"])
        if fd in (1030, 1099):
            return _stat_result(state["target_mode"], state["target_uid"])
        return real_fstat(fd)

    def fake_readlink(path: Any, *, dir_fd: int | None = None) -> str:
        if dir_fd == 1010 and str(path) == state["target_name"]:
            return str(state["readlink_target"])
        if dir_fd is None:
            return real_readlink(path)
        return real_readlink(path, dir_fd=dir_fd)

    def fake_close(fd: int) -> None:
        if fd in fake_fds:
            closed_fds.append(fd)
            return
        real_close(fd)

    monkeypatch.setattr(mod.os, "open", fake_open)
    monkeypatch.setattr(mod.os, "stat", fake_stat)
    monkeypatch.setattr(mod.os, "fstat", fake_fstat)
    monkeypatch.setattr(mod.os, "readlink", fake_readlink)
    monkeypatch.setattr(mod.os, "close", fake_close)

    # Linux must NOT resolve root aliases at idx == 0.
    monkeypatch.setattr(mod.sys, "platform", "linux")
    with pytest.raises(OSError) as ei_linux:
        mod._open_dir_component(1010, "var", 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700)
    assert ei_linux.value.errno == errno.ELOOP

    # macOS resolves /var -> private/var sequentially while keeping O_NOFOLLOW set.
    monkeypatch.setattr(mod.sys, "platform", "darwin")
    open_log.clear()
    closed_fds.clear()
    fd = mod._open_dir_chain("/var/x", create=False, safe_env_from_idx=None)
    assert fd == 1099
    assert open_log == [("/", True), ("var", True), ("private", True), ("var", True), ("x", True)]
    assert all(has_nf for _, has_nf in open_log)
    assert 1020 in closed_fds

    # Reproducer: 0o777 uid=1000 target directory must fail closed without clearing O_NOFOLLOW.
    open_log.clear()
    closed_fds.clear()
    state["target_mode"] = stat.S_IFDIR | 0o777
    state["target_uid"] = 1000
    with pytest.raises(OSError) as ei_bad_target:
        mod._open_dir_chain("/var/x", create=False, safe_env_from_idx=None)
    assert ei_bad_target.value.errno == errno.EACCES
    assert all(has_nf for _, has_nf in open_log)
    assert 1020 in closed_fds and 1030 in closed_fds

    # idx > 0 must still fail closed on macOS.
    state["target_mode"] = stat.S_IFDIR | 0o755
    state["target_uid"] = 0
    with pytest.raises(OSError) as ei_idx1:
        mod._open_dir_component(1010, "var", 1, os.O_RDONLY | nofollow, create=False, dir_mode=0o700)
    assert ei_idx1.value.errno == errno.ELOOP

    # Reject non-symlink alias, non-root alias owner, and unexpected readlink target.
    for key, val, exp_errno in (
        ("link_mode", stat.S_IFDIR | 0o755, errno.ELOOP),
        ("link_uid", 1000, errno.EACCES),
        ("readlink_target", "attacker/var", errno.ELOOP),
    ):
        prev = state[key]
        state[key] = val
        with pytest.raises(OSError) as ei_link:
            mod._open_dir_component(1010, "var", 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700)
        assert ei_link.value.errno == exp_errno
        state[key] = prev

    # Reject unsafe private/ directory (non-dir, non-root, 0o775, 0o777, 0o1777).
    for mode_val, uid_val, exp_errno in (
        (stat.S_IFREG | 0o755, 0, errno.ENOTDIR),
        (stat.S_IFDIR | 0o755, 1000, errno.EACCES),
        (stat.S_IFDIR | 0o775, 0, errno.EACCES),
        (stat.S_IFDIR | 0o777, 0, errno.EACCES),
        (stat.S_IFDIR | 0o1777, 0, errno.EACCES),
    ):
        state["priv_mode"] = mode_val
        state["priv_uid"] = uid_val
        with pytest.raises(OSError) as ei_priv:
            mod._open_dir_component(1010, "var", 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700)
        assert ei_priv.value.errno == exp_errno
    state["priv_mode"] = stat.S_IFDIR | 0o755
    state["priv_uid"] = 0

    # Reject unsafe private/var and private/etc (non-dir, non-root, 0o775, 0o777, 0o1777).
    for alias in ("var", "etc"):
        state["target_name"] = alias
        state["readlink_target"] = f"private/{alias}"
        for mode_val, uid_val, exp_errno in (
            (stat.S_IFREG | 0o755, 0, errno.ENOTDIR),
            (stat.S_IFDIR | 0o755, 1000, errno.EACCES),
            (stat.S_IFDIR | 0o775, 0, errno.EACCES),
            (stat.S_IFDIR | 0o777, 0, errno.EACCES),
            (stat.S_IFDIR | 0o1777, 0, errno.EACCES),
        ):
            state["target_mode"] = mode_val
            state["target_uid"] = uid_val
            with pytest.raises(OSError) as ei_t:
                mod._open_dir_component(1010, alias, 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700)
            assert ei_t.value.errno == exp_errno
        state["target_mode"] = stat.S_IFDIR | 0o755
        state["target_uid"] = 0
        assert mod._open_dir_component(1010, alias, 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700) == 1030

    # private/tmp allows root-owned sticky 0o1777, rejects non-sticky 0o777/0o775 and non-root.
    state["target_name"] = "tmp"
    state["readlink_target"] = "/private/tmp"
    for mode_val, uid_val in (
        (stat.S_IFDIR | 0o777, 0),
        (stat.S_IFDIR | 0o775, 0),
        (stat.S_IFDIR | 0o1777, 1000),
    ):
        state["target_mode"] = mode_val
        state["target_uid"] = uid_val
        with pytest.raises(OSError) as ei_tmp:
            mod._open_dir_component(1010, "tmp", 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700)
        assert ei_tmp.value.errno == errno.EACCES
    state["target_mode"] = stat.S_IFDIR | 0o1777
    state["target_uid"] = 0
    assert mod._open_dir_component(1010, "tmp", 0, os.O_RDONLY | nofollow, create=False, dir_mode=0o700) == 1030


def test_atomic_write_lease_ordering_and_modes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    events: list[str] = []
    real_mkdir = os.mkdir
    real_fsync = os.fsync
    real_fchmod = os.fchmod
    real_replace = os.replace
    real_mkstemp = mod.tempfile.mkstemp

    def rec_mkdir(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        events.append("mkdir")
        if dir_fd is None:
            real_mkdir(path, mode)
        else:
            real_mkdir(path, mode, dir_fd=dir_fd)

    def rec_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        events.append("mkstemp")
        return real_mkstemp(*args, **kwargs)

    def rec_fchmod(fd: int, mode: int) -> None:
        events.append(f"fchmod:{oct(mode)}")
        real_fchmod(fd, mode)

    def rec_fsync(fd: int) -> None:
        events.append("fsync")
        real_fsync(fd)

    def rec_replace(src: Any, dst: Any, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None) -> None:
        events.append("replace")
        real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(mod.os, "mkdir", rec_mkdir)
    monkeypatch.setattr(mod.tempfile, "mkstemp", rec_mkstemp)
    monkeypatch.setattr(mod.os, "fchmod", rec_fchmod)
    monkeypatch.setattr(mod.os, "fsync", rec_fsync)
    monkeypatch.setattr(mod.os, "replace", rec_replace)

    secret_val = _tok("lease")
    mod.write_lease("Phone " + _hdr_auth() + ": " + _kw_bearer() + " " + secret_val, "\x1b[31mAuto\x1b[0m")

    state_dir = Path(mod.STATE)
    lease_path = Path(mod.LEASE_FILE)
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(lease_path.stat().st_mode) == 0o600

    # Verify ordering: mkdir -> fsync(parent) -> mkstemp -> fchmod(0o600) -> fsync(tmp) -> replace -> fsync(dir)
    mk_idx = events.index("mkdir")
    assert events[mk_idx + 1] == "fsync"
    ms_idx = events.index("mkstemp")
    fc_idx = events.index("fchmod:0o600", ms_idx)
    fs_tmp_idx = events.index("fsync", fc_idx)
    rp_idx = events.index("replace", fs_tmp_idx)
    fs_dir_idx = events.index("fsync", rp_idx)
    assert mk_idx < ms_idx < fc_idx < fs_tmp_idx < rp_idx < fs_dir_idx

    raw_text = lease_path.read_text(encoding="utf-8")
    assert secret_val not in raw_text
    assert "\x1b" not in raw_text
    data = json.loads(raw_text)
    assert data["schema"] == "device-screen-control-lease/v1"
    assert data["agent"] == "Auto"
    assert data["started_at"].endswith("Z")
    assert data["expires_at"].endswith("Z")
    assert mod.lease_active() is True


def test_write_lease_replaces_symlink_without_touching_target(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    Path(mod.STATE).mkdir(parents=True, mode=0o700)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep-me", encoding="utf-8")
    Path(mod.LEASE_FILE).symlink_to(victim)

    mod.write_lease("Pixel", "Agent")
    assert victim.read_text(encoding="utf-8") == "keep-me"
    assert not Path(mod.LEASE_FILE).is_symlink()
    lease = mod.read_lease()
    assert lease is not None
    assert lease["label"] == "Pixel"


def test_write_lease_rejects_non_str(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    with pytest.raises(ValueError):
        mod.write_lease(123, "Agent")
    with pytest.raises(ValueError):
        mod.write_lease("Phone", None)


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"[]",
        b'"str"',
        b"true",
        b'{"a": 1, "a": 2}',
        b'{"outer": {"k": 1, "k": 2}}',
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": -Infinity}',
        b'{"a": 1e400}',
        b'{"a": ' + b"1" * 4301 + b"}",
        b'{"a": 1.' + b"0" * 4300 + b"}",
        b"[" * 129 + b"]" * 129,
        b'{"a":' * 129 + b"1" + b"}" * 129,
        b"[" + b",".join([b"1"] * 4200) + b"]",
        b'{"a": "\\uD800"}',
        b'{"a": "\\uDC00"}',
        b'{"a": "\\uD800\\u0041"}',
        b'{"a": "\\uD800\\uD800"}',
        b'{"\\uD800": 1}',
        b'{"a": "bad\x00byte"}',
        b"\xff\xfe",
        b'{"a": "' + b"x" * 70000 + b'"}',
    ],
)
def test_read_lease_rejects_adversarial_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, payload: bytes) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    state = Path(mod.STATE)
    state.mkdir(parents=True, mode=0o700)
    Path(mod.LEASE_FILE).write_bytes(payload)
    assert mod.read_lease() is None
    assert mod.lease_active() is False


def test_read_lease_accepts_valid_surrogate_pair_and_escaped_backslash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    state = Path(mod.STATE)
    state.mkdir(parents=True, mode=0o700)
    expires = int(time.time()) + 600
    raw = (
        '{"label": "\\uD83E\\uDD16 phone", "agent": "ok \\\\uD800", '
        '"holder": {"agent": "\\u001b[31mbot\\u001b[0m", "project": "p"}, "expires": %d}' % expires
    ).encode("utf-8")
    Path(mod.LEASE_FILE).write_bytes(raw)
    lease = mod.read_lease()
    assert lease is not None
    assert lease["label"] == "\U0001f916 phone"
    assert lease["agent"] == "ok \\uD800"
    assert lease["holder"]["agent"] == "bot"
    assert mod.lease_active() is True


def test_read_lease_rejects_symlink_and_fifo(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    state = Path(mod.STATE)
    state.mkdir(parents=True, mode=0o700)
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"expires": int(time.time()) + 600}), encoding="utf-8")
    lease_path = Path(mod.LEASE_FILE)
    lease_path.symlink_to(target)
    assert mod.read_lease() is None
    lease_path.unlink()

    os.mkfifo(lease_path, 0o600)
    assert mod.read_lease() is None
    lease_path.unlink()


def test_lease_active_strict_expires(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    state = Path(mod.STATE)
    state.mkdir(parents=True, mode=0o700)
    lease_path = Path(mod.LEASE_FILE)

    bad_expires: list[Any] = [True, False, "9999999999", None, [1], {}]
    for bad_exp in bad_expires:
        lease_path.write_text(json.dumps({"expires": bad_exp}), encoding="utf-8")
        assert mod.lease_active() is False

    lease_path.write_text(json.dumps({"expires": int(time.time()) - 10}), encoding="utf-8")
    assert mod.lease_active() is False

    # Huge finite int (401 digits <= 4300) compares safely without float conversion
    huge = 10**400
    lease_path.write_text('{"expires": ' + str(huge) + "}", encoding="utf-8")
    assert mod.lease_active() is True


def test_rm_and_clear_lease_safe_dir_fd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    state = Path(mod.STATE)
    state.mkdir(parents=True, mode=0o700)

    # Normal removal
    lease = Path(mod.LEASE_FILE)
    lease.write_text("{}", encoding="utf-8")
    assert mod.clear_lease() is True
    assert not lease.exists()
    assert mod.clear_lease() is False

    # Refuse symlink
    victim = tmp_path / "victim"
    victim.write_text("keep", encoding="utf-8")
    sym = state / "stop_requested"
    sym.symlink_to(victim)
    assert mod.rm(str(sym)) is False
    assert victim.exists()
    assert sym.is_symlink()
    sym.unlink()

    # Refuse directory
    sub = state / "sub"
    sub.mkdir()
    assert mod.rm(str(sub)) is False
    assert sub.is_dir()

    # Refuse traversal and outside paths
    assert mod.rm(str(state) + "/../victim") is False
    assert mod.rm(str(victim)) is False
    nested = state / "sub" / "file"
    nested.write_text("x", encoding="utf-8")
    assert mod.rm(str(nested)) is False
    assert nested.exists()

    # Refuse non-str and handle OSError cleanly
    assert mod.rm(None) is False
    target = state / "pause_x"
    target.write_text("1", encoding="utf-8")
    monkeypatch.setattr(mod.os, "unlink", lambda *a, **kw: (_ for _ in ()).throw(OSError(errno.EPERM, "denied")))
    assert mod.rm(str(target)) is False
    assert target.exists()


def test_state_files_reject_symlinks_and_unicode_digits(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    state = Path(mod.STATE)
    state.mkdir(parents=True, mode=0o700)
    real_file = tmp_path / "real"
    real_file.write_text(str(int(time.time()) + 600), encoding="utf-8")
    Path(mod.PAUSE_FILE).symlink_to(real_file)
    Path(mod.LATER_FILE).symlink_to(real_file)
    assert mod.pause_active() is False
    assert mod.later_active() is False

    Path(mod.LATER_FILE).unlink()
    Path(mod.LATER_FILE).write_text("\u00b2\u00b2", encoding="utf-8")
    assert mod.later_active() is False


@pytest.mark.parametrize(
    "bad_argv",
    [
        [],
        "echo hi",
        b"echo hi",
        [123],
        ["echo", "bad\x00arg"],
        ["echo", "bad\ud800arg"],
        ["   "],
        ["echo"] + ["x"] * 70,
        ["echo", "x" * 20000],
    ],
)
def test_run_rejects_invalid_argv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_argv: Any) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    with pytest.raises(ValueError):
        mod.run(bad_argv, timeout=5)


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.1, float("nan"), float("inf"), float("-inf"), 10**400, 301, "5", None],
)
def test_run_rejects_invalid_timeout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_timeout: Any) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    with pytest.raises(ValueError):
        mod.run([sys.executable, "-c", "pass"], timeout=bad_timeout)


def test_run_bounded_stdin_devnull_utf8_replace_and_capture_cap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    # stdin must be closed/DEVNULL and invalid UTF-8 bytes decoded with replacement
    r = mod.run(
        [sys.executable, "-c", "import sys; d=sys.stdin.read(); sys.stdout.buffer.write(b'ok:'+b'\\xff'+d.encode())"],
        timeout=5,
    )
    assert r is not None
    assert r.returncode == 0
    assert r.stdout == "ok:\ufffd"

    # Bounded capture stops reading massive stdout cleanly
    r2 = mod._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A' * (2 * 1024 * 1024))"],
        timeout_val=5.0,
        max_capture_bytes=4096,
    )
    assert r2 is not None
    assert len(r2.stdout) == 4096

    # Timeout kills non-termux process group and returns None
    r3 = mod.run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.2)
    assert r3 is None

    # Missing executable returns None cleanly
    r4 = mod.run(["definitely-no-such-binary-stayturgid-test"], timeout=2)
    assert r4 is None


def test_run_does_not_kill_termux_basename_on_timeout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    killed: list[int] = []
    monkeypatch.setattr(mod, "_kill_pg_safe", lambda pid: killed.append(pid))

    class _FakePipe:
        def __init__(self) -> None:
            self.closed = False

        def fileno(self) -> int:
            raise OSError(errno.EINVAL, "no fd")

        def close(self) -> None:
            self.closed = True

    class _FakeProc:
        pid = 99999
        returncode = None

        def __init__(self, *a: Any, **kw: Any) -> None:
            self.stdout = _FakePipe()
            self.stderr = _FakePipe()

        def wait(self, timeout: float | None = None) -> int:
            raise subprocess.TimeoutExpired(["termux-dialog"], timeout or 0.1)

    monkeypatch.setattr(mod.subprocess, "Popen", _FakeProc)
    assert mod.run(["/usr/bin/termux-dialog", "confirm"], timeout=0.1) is None
    assert killed == []


def test_invert_pulse_vibrate_dialog_and_adb_shell_guards(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    for bad_state in ("2", "1; id", "", 1, True, None):
        with pytest.raises(ValueError):
            mod.invert(bad_state)

    for bad_n in (True, False, -1, 21, 10**6, 1.5, "3"):
        with pytest.raises(ValueError):
            mod.pulse(bad_n)
    mod.pulse(0)  # allowed no-op

    for bad_ms in (True, False, 0, -5, 10001, 10**6, 1.5, "200"):
        with pytest.raises(ValueError):
            mod._vibrate(bad_ms)

    # adb_shell rejects empty/invalid cmd and returns "" on non-zero rc
    with pytest.raises(ValueError):
        mod.adb_shell()
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "0")
    monkeypatch.setattr(mod.sh, "connect", lambda timeout=5: True)
    monkeypatch.setattr(mod, "run", lambda args, timeout=15: SimpleNamespace(returncode=1, stdout="1\r\n", stderr=""))
    assert mod.adb_shell("settings get secure x") == ""
    monkeypatch.setattr(mod, "run", lambda args, timeout=15: SimpleNamespace(returncode=0, stdout="1\r\n", stderr=""))
    assert mod.adb_shell("settings get secure x") == "1\n"

    # dialog_choice rejects Unicode digit countdown and huge countdown
    with pytest.raises(ValueError):
        mod.dialog_choice(["\u00b2", "termux-dialog", "confirm"])
    with pytest.raises(ValueError):
        mod.dialog_choice(["999", "termux-dialog", "confirm"])

    # dialog_choice masquerade must not parse args[0] as countdown
    seen: list[tuple[list[str], float]] = []

    def fake_run(cmd: list[str], timeout: float = 15) -> Any:
        seen.append((cmd, timeout))
        return SimpleNamespace(
            returncode=0, stdout='{"code": -1, "text": "\\u001b[31mContinue\\u001b[0m"}\n', stderr=""
        )

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.dialog_choice(["5", "evil-termux-dialog", "confirm"]) == "Continue"
    assert seen[-1][0][0] == "5"
    assert seen[-1][1] == 35.0
    assert mod.dialog_choice(["10", "termux-dialog", "confirm"]) == "Continue"
    assert seen[-1][0] == ["termux-dialog", "confirm"]
    assert seen[-1][1] == 12.0

    # Duplicate-key JSON fails closed instead of falling back to split('"')
    monkeypatch.setattr(
        mod,
        "run",
        lambda cmd, timeout=15: SimpleNamespace(
            returncode=0, stdout='{\n  "text": "Continue",\n  "text": "Pause"\n}\n', stderr=""
        ),
    )
    assert mod.dialog_choice(["termux-dialog", "confirm"]) == ""

    # Legacy non-JSON line fallback still sanitizes raw ANSI
    monkeypatch.setattr(
        mod,
        "run",
        lambda cmd, timeout=15: SimpleNamespace(returncode=0, stdout='  "text": "\x1b[31mYes\x1b[0m"\n', stderr=""),
    )
    assert mod.dialog_choice(["termux-dialog", "confirm"]) == "Yes"

    # JSON cancel/error/non-int codes fail closed; -1, 0, and absent code are accepted.
    for bad_code in (-2, 1, True, False, "-1", -1.0, None):
        payload = json.dumps({"code": bad_code, "text": "Continue"})
        monkeypatch.setattr(
            mod,
            "run",
            lambda cmd, timeout=15, p=payload: SimpleNamespace(returncode=0, stdout=p, stderr=""),
        )
        assert mod.dialog_choice(["termux-dialog", "confirm"]) == ""
    for good_obj in ({"code": -1, "text": "Continue"}, {"code": 0, "text": "Yes"}, {"text": "No"}):
        payload = json.dumps(good_obj)
        monkeypatch.setattr(
            mod,
            "run",
            lambda cmd, timeout=15, p=payload: SimpleNamespace(returncode=0, stdout=p, stderr=""),
        )
        assert mod.dialog_choice(["termux-dialog", "confirm"]) == good_obj["text"]

    # Non-JSON fallback decodes backslash escapes accurately and rejects malformed lines.
    for raw_line, expected in (
        ('  "text": "foo\\"No",', 'foo"No'),
        ('  "text": "a\\\\b"', "a\\b"),
        ('  "text": "unterminated', ""),
        ('  "text": "foo" "No"', ""),
        ('  "text": "bad\\xescape"', ""),
        ('  "text_other": "Ignore"', ""),
    ):
        monkeypatch.setattr(
            mod,
            "run",
            lambda cmd, timeout=15, rl=raw_line: SimpleNamespace(returncode=0, stdout=rl + "\n", stderr=""),
        )
        assert mod.dialog_choice(["termux-dialog", "confirm"]) == expected


def test_sanitizer_ansi_controls_and_preservations(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    # nF 0x20..0x2E vs 0x2F '/'
    assert mod._sanitize_text("\x1b/def") == "/def"
    assert mod._sanitize_text("\x1b/etc/hosts") == "/etc/hosts"
    assert mod._sanitize_text("\x1b(Bhello\x1b#8world\x1b %G!") == "helloworld!"
    assert mod._sanitize_text("\x1b[31;1mred\x1b[0m") == "red"
    assert mod._sanitize_text("\x9b31mred\x9b0m") == "red"

    # Multiline 7-bit & C1 OSC/DCS/SOS/PM/APC
    assert mod._sanitize_text("\x1b]0;line1\nline2\x07ok") == "ok"
    assert mod._sanitize_text("\x1b]0;line1\nline2\x1b\\ok") == "ok"
    assert mod._sanitize_text("\x1b]0;line1\nline2\x9cok") == "ok"
    assert mod._sanitize_text("\x9d0;line1\nline2\x9cok") == "ok"
    assert mod._sanitize_text("\x1bP1$q\nline2\x1b\\ok") == "ok"
    assert mod._sanitize_text("\x901$q\nline2\x9cok") == "ok"
    assert mod._sanitize_text("\x1bXsos\nline2\x1b\\ok") == "ok"
    assert mod._sanitize_text("\x98sos\nline2\x9cok") == "ok"
    assert mod._sanitize_text("\x1b^pm\nline2\x1b\\ok") == "ok"
    assert mod._sanitize_text("\x9epm\nline2\x9cok") == "ok"
    assert mod._sanitize_text("\x1b_apc\nline2\x1b\\ok") == "ok"
    assert mod._sanitize_text("\x9fapc\nline2\x9cok") == "ok"
    assert mod._sanitize_text("\x1b]0;unterminated\nsecret") == ""

    # C0 / DEL / C1 / lone surrogate
    assert mod._sanitize_text("a\x00b\x07c\x7fd\x85e\ud800f") == "abcdef"
    assert mod._sanitize_text("l1\r\nl2\tl3") == "l1 l2 l3"
    assert mod._sanitize_text("l1\r\nl2\tl3", keep_newlines=True) == "l1\nl2\tl3"

    # Preserved clean URLs, handles, emoji, and prose
    clean_url = "https://example.com/docs?page=2&lang=en#install"
    assert mod._sanitize_text(clean_url) == clean_url
    clean_handle_url = "https://example.com/@alice/post"
    assert mod._sanitize_text(clean_handle_url) == clean_handle_url
    assert mod._sanitize_text("@stayturgid") == "@stayturgid"
    assert mod._sanitize_text("#issue-123 ready?") == "#issue-123 ready?"
    assert mod._sanitize_text("\U0001f916 Auto is using Galaxy S24") == "\U0001f916 Auto is using Galaxy S24"
    assert mod._sanitize_text(_kw_basic() + " setup instructions") == _kw_basic() + " setup instructions"


def test_sanitizer_secrets_pem_headers_urls_and_convergence(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    sec1 = _tok("one")
    sec2 = _tok("two")

    # Single, two-token, custom scheme Authorization / Proxy-Authorization
    single = _hdr_auth() + ": " + sec1
    two = _hdr_auth() + ": " + _kw_bearer() + " " + sec1
    proxy_basic = _hdr_auth(proxy=True) + ": " + _kw_basic() + " " + "Zm9vOmJhcg=="
    custom = _hdr_auth() + ": MyCustomScheme part1=a, part2=" + sec2
    quoted_dict = "{'" + _hdr_auth() + "': '" + _kw_bearer() + " " + sec1 + "', 'ok': 'yes'}"
    for sample in (single, two, proxy_basic, custom, quoted_dict):
        out = mod._sanitize_text(sample)
        assert sec1 not in out and sec2 not in out and "Zm9vOmJhcg==" not in out
        assert "[REDACTED]" in out
    assert "'ok': 'yes'" in mod._sanitize_text(quoted_dict)

    # Standalone scheme tokens + convergence with split ANSI
    split_bearer = "Be\x1b[31marer " + sec1
    assert sec1 not in mod._sanitize_text(split_bearer)
    assert "[REDACTED]" in mod._sanitize_text(split_bearer)
    assert "Zm9vOmJhcg==" not in mod._sanitize_text(_kw_basic() + " Zm9vOmJhcg==")

    # URL userinfo (including '@' in password), query, fragment, SPA hash route
    u_info = _basic_auth_url("usr", "p@ss_" + sec1, "example.com", "/path")
    out_u = mod._sanitize_text(u_info)
    assert sec1 not in out_u and "usr" not in out_u
    assert out_u == "https://[REDACTED]@example.com/path"

    u_q = _param_url("access_token", sec1, sep="?", extra="&page=2")
    assert mod._sanitize_text(u_q) == "https://example.com/app?access_token=[REDACTED]&page=2"
    u_h = _param_url("id_token", sec1, sep="#", extra="&state=1")
    assert mod._sanitize_text(u_h) == "https://example.com/app#" + "id_token" + "=[REDACTED]&state=1"
    u_enc = _param_url("access%5Ftoken", sec1, sep="?")
    assert mod._sanitize_text(u_enc) == "https://example.com/app?access%5Ftoken=[REDACTED]"
    u_spa = "https://example.com/#/cb?" + "refresh_token=" + sec1
    assert mod._sanitize_text(u_spa) == "https://example.com/#/cb?refresh_token=[REDACTED]"

    # Bare '?' and '#'
    assert mod._sanitize_text("?" + "api_key=" + sec1 + "&page=2") == "?api_key=[REDACTED]&page=2"
    assert mod._sanitize_text("#" + "id_token=" + sec1 + "&state=1") == "#" + "id_token" + "=[REDACTED]&state=1"

    # Nested ANSI inside URL userinfo converges
    nested_url = "https://usr:\x1b]0;title\x07" + sec1 + "@example.com/ok"
    assert mod._sanitize_text(nested_url) == "https://[REDACTED]@example.com/ok"

    # 128-char PEM block + standard PEM + truncated sensitive PEM
    lbl_128 = "A" * 128
    pem_128 = _pem_block(lbl_128, "SECRETBODY_" + sec1)
    assert mod._sanitize_text("pre " + pem_128 + " post") == "pre [REDACTED_PEM] post"
    pem_trunc = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5 + "\n" + sec1
    assert mod._sanitize_text("pre " + pem_trunc) == "pre [REDACTED_PEM]"


def test_sanitizer_nested_matrix_slash_and_pct_bypasses(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    sec1 = _tok("one")
    sec2 = _tok("two")
    usr = "usr"
    alice = "alice"
    proto = "https" + "://"

    # All 16 bypass families plus encoded authority and nested path variants.
    leak_cases: list[tuple[str, str, tuple[str, ...]]] = [
        ("comma_clean_cred", proto + "example.test/ok," + proto + alice + ":" + sec1 + "@evil.test/x", (alice, sec1)),
        ("semi_clean_cred", proto + "example.test/ok;" + proto + alice + ":" + sec1 + "@evil.test/x", (alice, sec1)),
        ("nested_path_url", proto + "a.example.test/r/" + proto + alice + ":" + sec1 + "@evil.test/x", (alice, sec1)),
        ("go_nested_url", proto + "a.example.test/go_" + proto + alice + ":" + sec1 + "@evil.test/x", (alice, sec1)),
        ("go_nested_url_rel", "go_" + proto + alice + ":" + sec1 + "@evil.test/x", (alice, sec1)),
        ("at_slash_s_w_colon", proto + alice + ":" + sec1 + "/@s/w", (alice, sec1)),
        ("at_slash_s_w_slash", proto + alice + "/" + sec1 + "@s/w", (alice, sec1)),
        ("at_slash_s_w_slash_at", proto + alice + "/" + sec1 + "/@s/w", (alice, sec1)),
        ("at_slash_scom_w_colon", proto + alice + ":" + sec1 + "/@s.com/w", (alice, sec1)),
        ("at_slash_scom_w_slash", proto + alice + "/" + sec1 + "@s.com/w", (alice, sec1)),
        ("at_slash_scom_w_slash_at", proto + alice + "/" + sec1 + "/@s.com/w", (alice, sec1)),
        ("slash_only_pw", proto + alice + "/" + sec1 + "@evil.test", (alice, sec1)),
        ("empty_user_slash_pw", proto + usr + ":/@example.test", (usr,)),
        ("dbl_slash_pw", proto + usr + "://@example.test", (usr,)),
        ("dbl_slash_pw_val", proto + usr + "://" + sec1 + "@example.test", (usr, sec1)),
        (
            "nested_outer_query",
            proto + "a.example.test/ok?next=" + proto + alice + ":" + sec1 + "@evil.test&access_token=" + sec2,
            (alice, sec1, sec2),
        ),
        ("userinfo_semi", proto + usr + ";a:" + sec1 + "@evil.test/ok", (usr, sec1)),
        ("userinfo_comma", proto + usr + ",a:" + sec1 + "@evil.test/ok", (usr, sec1)),
        ("pct_userinfo", proto + alice + "%3A" + sec1 + "%40evil.test/x", (alice, sec1)),
        (
            "pct_nested_path",
            proto + "example.test/r/https%3A%2F%2F" + alice + "%3A" + sec1 + "%40evil.test%2Fx",
            (alice, sec1),
        ),
        (
            "q_next_pct1_cred",
            proto + "example.test/login?next=https%3A%2F%2F" + alice + "%3A" + sec1 + "%40evil.test%2Fcb",
            (alice, sec1),
        ),
        (
            "q_next_pct1_tok",
            proto + "example.test/login?next=https%3A%2F%2Fexample.test%2Fcb%3Faccess_token%3D" + sec1,
            (sec1,),
        ),
        (
            "q_next_pct2_cred",
            proto + "example.test/login?next=https%253A%252F%252F" + alice + "%253A" + sec1 + "%2540evil.test%252Fcb",
            (alice, sec1),
        ),
        (
            "q_next_pct2_tok",
            proto + "example.test/login?next=https%253A%252F%252Fexample.test%252Fcb%253Faccess_token%253D" + sec1,
            (sec1,),
        ),
        ("semi_matrix_jsess_bare", "/app;jsessionid=" + sec1, (sec1,)),
        ("semi_matrix_jsess_url", proto + "example.test/app;jsessionid=" + sec1, (sec1,)),
        ("semi_matrix_jsess_sub", proto + "example.test/app;jsessionid=" + sec1 + "/sub?page=2", (sec1,)),
        ("semi_matrix_jsess_pct", proto + "example.test/app%3Bjsessionid%3D" + sec1, (sec1,)),
        ("bare_frag_pct", "%23id_token%3D" + sec1, (sec1,)),
        ("bare_frag_pct_extra", "%23id_token%3D" + sec1 + "%26state%3D1", (sec1,)),
        ("bare_frag_pct2", "%2523id_token%253D" + sec1, (sec1,)),
        ("bare_q_pct", "?access_token%3D" + sec1, (sec1,)),
        ("bare_q_pct_enc", "%3Faccess_token%3D" + sec1, (sec1,)),
        ("bare_q_next_enc_cred", "next=https%3A%2F%2F" + alice + "%3A" + sec1 + "%40evil.test%2Fcb", (alice, sec1)),
        ("bare_q_next_enc_tok", "next=https%3A%2F%2Fexample.test%2Fcb%3Faccess_token%3D" + sec1, (sec1,)),
        (
            "bare_q_next_enc2_cred",
            "next=https%253A%252F%252F" + alice + "%253A" + sec1 + "%2540evil.test",
            (alice, sec1),
        ),
        (
            "at_in_path_after_userinfo",
            proto + alice + ":" + sec1 + "@evil.test/bob/" + sec2 + "@other.test",
            (alice, sec1, sec2),
        ),
    ]
    for name, vec, forbidden in leak_cases:
        out = mod._sanitize_text(vec)
        for token in forbidden:
            assert token not in out, f"{name} leaked {token!r}: {out!r}"
        assert "[REDACTED]" in out, f"{name} missing redaction marker: {out!r}"

    # Preservation probes must pass through verbatim.
    preserved = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        proto + "[::1]:8080/@alice/repo",
        proto + "intranet:8080/@alice/repo",
        proto + "example.com/@alice/post",
        proto + "example.com/r/@alice/post",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        proto + "example.com/docs?page=2&lang=en#install",
        proto + "example.com/login?next=https%3A%2F%2Fexample.com%2Fdashboard",
        proto + "example.com/search?q=hello%20world&page=2",
        proto + "example.com/app;v=2/sub",
    ]
    for sample in preserved:
        assert mod._sanitize_text(sample) == sample


def test_sanitizer_50k_adversarial_benchmarks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    sec = _tok("bench")
    proto = "https" + "://"
    cases = [
        "\x1b[" + "1;" * 25000,
        "\x1b]0;" + "a" * 50000,
        "\x9d0;" + "b\n" * 25000,
        ("-" * 5 + "BEGIN ") * 4500,
        "a://" * 10000,
        "?" + "a=1&" * 12500,
        _hdr_auth() + ": " + " " * 50000,
        (_kw_bearer() + " " + "x" * 20 + " ") * 1800,
        (proto + "example.test/ok,") * 2000,
        (proto + "example.test/ok;") * 2000,
        (proto + "example.test/a/" + proto) * 1600,
        (proto + "a.test/s;a=1;b=2") * 2000,
        "/app" + ";a=1" * 12500,
        "?" + "k%3Dv%26" * 6000,
        "%2523a%253D1%2526" * 3000,
        "k=" + "%25" * 16000,
        proto + "1://" * 12000,
        "?a" * 25000,
        "a=1;" * 12500,
        proto + "a.test/" + "/@" * 20000,
        proto + "a.test/r/" + "a" * 50000,
        "next=" + "a%20" * 12000,
        (proto + "example.test/ok?a=1&") * 1800,
        proto + "example.test/ok/" + "x;y=1/" * 8000,
        "a=1 " * 12000 + "%23id_token%3D" + sec,
        "%253D" * 10000,
        proto + "example.test/" + "%40" * 16000,
    ]
    for payload in cases:
        t0 = time.perf_counter()
        out = mod._sanitize_text(payload)
        dt = time.perf_counter() - t0
        assert type(out) is str
        assert dt < 0.1, f"sanitizer exceeded 0.1s ({dt:.4f}s) on payload prefix {payload[:24]!r}"


def test_cli_main_validation_and_keyboard_interrupt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    assert mod.main([]) == 2
    assert mod.main(["unknown"]) == 2
    assert mod.main(["on", "a", "b", "c"]) == 2
    assert mod.main(["on", "bad\x00label"]) == 2
    assert mod.main(["on", "bad\ud800label"]) == 2
    bad_cli: Any = "on"
    assert mod.main(bad_cli) == 2

    monkeypatch.setattr(mod, "action_status", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert mod.main(["status"]) == 130

    assert mod.main(["stop-requested"]) == 1
    assert "no stop requested" in capsys.readouterr().out

    Path(mod.STATE).mkdir(parents=True, mode=0o700)
    Path(mod.STOP_FILE).write_text("", encoding="utf-8")
    assert mod.main(["stop-requested"]) == 0
    assert "graceful stop requested" in capsys.readouterr().out

    assert mod.main(["resume"]) == 0
    assert mod.main(["clear-pause"]) == 0


def test_outputs_and_stderr_are_sanitized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    sec = _tok("out")
    monkeypatch.setattr(mod, "invert", lambda state: False)
    monkeypatch.setattr(mod, "pulse", lambda n: None)
    monkeypatch.setattr(mod, "_vibrate", lambda ms: None)
    monkeypatch.setattr(mod, "run", lambda args, timeout=15: None)
    assert mod.main(["on", "\x1b[31mPhone " + _kw_bearer() + " " + sec, "Agent"]) == 0
    captured = capsys.readouterr()
    assert sec not in captured.out
    assert "\x1b" not in captured.out
    assert "WARN:" in captured.err

    mod._warn("err \x1b[31m" + _hdr_auth() + ": " + sec)
    err = capsys.readouterr().err
    assert sec not in err
    assert "\x1b" not in err
    assert "[REDACTED]" in err

    # action_on returns 1 if write_lease fails
    monkeypatch.setattr(mod, "write_lease", lambda label, agent: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")))
    assert mod.action_on("Phone", "Agent") == 1
    assert "ERROR:" in capsys.readouterr().err


def test_action_guard_extends_active_and_clears_expired(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    Path(mod.STATE).mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(mod, "inversion_enabled", lambda: True)
    inverted: list[str] = []

    def fake_invert(state: str) -> bool:
        inverted.append(state)
        return True

    monkeypatch.setattr(mod, "invert", fake_invert)
    monkeypatch.setattr(mod, "run", lambda args, timeout=15: None)

    # Expired lease clears and turns off inversion
    Path(mod.LEASE_FILE).write_text(json.dumps({"expires": int(time.time()) - 5}), encoding="utf-8")
    assert mod.action_guard() == 0
    assert inverted == ["0"]
    assert not Path(mod.LEASE_FILE).exists()

    # Active lease with tampered non-str label/agent falls back safely and extends
    Path(mod.LEASE_FILE).write_text(
        json.dumps({"expires": int(time.time()) + 30, "label": 123, "agent": ["x"]}),
        encoding="utf-8",
    )
    assert mod.action_guard() == 0
    extended = mod.read_lease()
    assert extended is not None
    assert extended["label"] == "this phone"
    assert extended["agent"] == "Auto"
    assert extended["expires"] > int(time.time()) + 1000


def test_action_off_status_gate_and_request_screen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _make_state_mod(monkeypatch, tmp_path)
    Path(mod.STATE).mkdir(parents=True, mode=0o700)
    sec = _tok("status")

    # action_status recursively sanitizes arbitrary lease keys/values
    Path(mod.LEASE_FILE).write_text(
        json.dumps(
            {
                "expires": int(time.time()) + 300,
                "label": "Phone",
                "agent": "Bot",
                "extra": "\x1b[31m" + _hdr_auth() + ": " + sec,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(mod, "inversion_enabled", lambda: False)
    assert mod.action_status() == 0
    status_out = capsys.readouterr().out
    assert sec not in status_out
    assert "\x1b" not in status_out
    assert "[REDACTED]" in status_out

    # action_off passes stdin=DEVNULL and sanitized title to detached dialog
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "0")
    monkeypatch.setattr(mod, "invert", lambda state: True)
    monkeypatch.setattr(mod, "pulse", lambda n: None)
    monkeypatch.setattr(mod, "_vibrate", lambda ms: None)
    monkeypatch.setattr(mod, "run", lambda args, timeout=15: None)
    popen_calls: list[tuple[list[str], dict[str, Any]]] = []
    monkeypatch.setattr(
        mod.subprocess,
        "Popen",
        lambda cmd, **kw: popen_calls.append((list(cmd), kw)),
    )
    Path(mod.STOP_FILE).write_text("", encoding="utf-8")
    assert mod.action_off("\x1b[31mPhone", _kw_bearer() + " " + sec) == 0
    assert len(popen_calls) == 1
    dcmd, dkw = popen_calls[0]
    assert dkw["stdin"] is subprocess.DEVNULL
    assert dkw["close_fds"] is True
    assert sec not in " ".join(dcmd)
    assert "\x1b" not in " ".join(dcmd)
    assert not Path(mod.STOP_FILE).exists()

    # consent_gate handles Pause, Continue, and active later file safely
    monkeypatch.setattr(mod, "screen_interactive", lambda: True)
    monkeypatch.setattr(mod, "foreground_pkg", lambda: "com.android.chrome")
    monkeypatch.setattr(mod, "dialog_choice", lambda args: "Pause")
    assert mod.consent_gate("Phone", "Bot") == 75
    assert mod.pause_active() is True
    assert mod.consent_gate("Phone", "Bot") == 75
    assert mod.main(["resume"]) == 0

    monkeypatch.setattr(mod, "dialog_choice", lambda args: "Continue")
    assert mod.consent_gate("Phone", "Bot") == 0

    monkeypatch.setattr(mod, "dialog_choice", lambda args: "")
    assert mod.consent_gate("Phone", "Bot") == 75
    assert mod.later_active() is True
    assert mod.consent_gate("Phone", "Bot") == 75
    assert mod.main(["resume"]) == 0

    # request_screen disallows on No and allows on Yes / timeout
    monkeypatch.setattr(mod, "dialog_choice", lambda args: "no")
    assert mod.request_screen("Phone", "Bot") == 75
    monkeypatch.setattr(mod, "dialog_choice", lambda args: "yes")
    assert mod.request_screen("Phone", "Bot") == 0
    monkeypatch.setattr(mod, "dialog_choice", lambda args: "")
    assert mod.request_screen("Phone", "Bot") == 0
