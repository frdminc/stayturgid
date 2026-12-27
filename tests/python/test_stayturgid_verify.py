"""Tests for ansible_collections/stayturgid/fleet's stayturgid_verify module.

Covers:
- CHECK_MAP eager-evaluation regression check (all keys callable at import time).
- Strict input validation guards (text, int, timeout, path, HOME env, cmd, pid, checks).
- Safe non-symlink bounded file I/O (dir_fd parent traversal with O_NOFOLLOW, root-owned macOS
  /var, /tmp, /etc OS symlinks at idx == 0, S_ISREG, size caps, replacement decode).
- Subprocess hardening (explicit timeout, start_new_session + killpg grandchild reap, bounded UTF-8 output).
- AnsibleModule main() contract, check_mode, strict fail_json, and delegation to
  stayturgid.android_common.plugins.module_utils.diag_redact.
"""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import os
import signal
import stat
import sys
import time
from pathlib import Path
from typing import Any

import pytest

_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact as dr

_MOD = _REPO / "ansible_collections/stayturgid/fleet/plugins/modules/stayturgid_verify.py"
_spec = importlib.util.spec_from_file_location("stayturgid_verify", _MOD)
assert _spec is not None
sv = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(sv)


def _join(*parts: str) -> str:
    return "".join(parts)


class _ExitJson(Exception):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__("exit_json")
        self.payload = payload


class _FailJson(Exception):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(payload.get("msg", "fail_json"))
        self.payload = payload


def _make_fake_module_cls(params: dict[str, Any], check_mode: bool = False) -> type:
    class _FakeModule:
        def __init__(self, argument_spec: dict[str, Any], supports_check_mode: bool = False) -> None:
            assert supports_check_mode is True
            assert set(argument_spec) == {"checks", "strict"}
            self.params = params
            self.check_mode = check_mode

        def exit_json(self, **kwargs: Any) -> None:
            raise _ExitJson(kwargs)

        def fail_json(self, **kwargs: Any) -> None:
            raise _FailJson(kwargs)

    return _FakeModule


def test_check_map_fully_populated_with_callables() -> None:
    expected_keys = {
        "sshd",
        "bootloop",
        "shell5555",
        "shizuku",
        "repair_log",
        "watchdog",
        "termux_api",
        "mirror",
        "sshd_config",
        "overlay_perms",
        "write_settings",
        "tailscale_vpn",
        "scripts_match",
        "wireless_debugging",
    }
    assert set(sv.CHECK_MAP) == expected_keys
    for key, fn in sv.CHECK_MAP.items():
        assert callable(fn), f"CHECK_MAP[{key!r}] is not callable: {fn!r}"


# ── Input validation guards ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_text",
    [
        "",
        "a\x00b",
        "a\x07b",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\x1bb",
        "a\x7fb",
        "a\x85b",
        "a\x9bb",
        "a\u202eb",
        "a\u2066b",
        "a\u200fb",
        "a\u061cb",
        "a\u2028b",
        "a\ufeffb",
        "a\ud800b",
        "x" * 4097,
        "\u00e9" * 2049,  # 4098 UTF-8 bytes
    ],
)
def test_validate_text_rejects_bad_inputs(bad_text: str) -> None:
    with pytest.raises(ValueError):
        sv._validate_text(bad_text, "field", max_len=4096)


def test_validate_text_rejects_non_string() -> None:
    for val in (None, 123, b"abc", ["a"]):
        with pytest.raises(ValueError):
            sv._validate_text(val, "field")


def test_validate_int_rejects_bool_and_bounds() -> None:
    assert sv._validate_int(5, "n", min_val=1, max_val=10) == 5
    for bad in (True, False, 1.5, "5", 0, 11):
        with pytest.raises(ValueError):
            sv._validate_int(bad, "n", min_val=1, max_val=10)


def test_validate_timeout_guards() -> None:
    assert sv._validate_timeout(5) == 5.0
    assert sv._validate_timeout(0.25) == 0.25
    for bad in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), 121, "8", None):
        with pytest.raises(ValueError):
            sv._validate_timeout(bad)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "relative/path",
        "/tmp/../etc/hostname",
        "/tmp/bad\x00name",
        "/tmp/bad\nname",
        "/tmp/bad\u202ename",
        "/tmp/bad\ud800name",
        "/" + "a" * 4096,
    ],
)
def test_validate_path_rejects_traversal_and_bad_chars(bad_path: str) -> None:
    with pytest.raises(ValueError):
        sv._validate_path(bad_path)


def test_validate_home_env_limits() -> None:
    assert sv.MAX_HOME_LEN == 4096
    sv._validate_home_env({"HOME": "/" + "h" * 4095})
    for bad_home in (
        "",
        "/" + "h" * 4096,
        "/" + "\u00e9" * 2048,  # 4097 UTF-8 bytes
        "/bad\x00dir",
        "/bad\ndir",
        "/bad\u202edir",
        "/bad\ud800dir",
    ):
        with pytest.raises(ValueError):
            sv._validate_home_env({"HOME": bad_home})


def test_validate_cmd_guards() -> None:
    assert sv._validate_cmd(["echo", "ok"]) == ["echo", "ok"]
    for bad in ([], "echo ok", b"echo", [123], ["echo", "a\x00b"], ["echo", "a\ud800b"], ["a"] * 129):
        with pytest.raises(ValueError):
            sv._validate_cmd(bad)


@pytest.mark.parametrize("bad_pid", ["", "0", "01", "-9", "--help", "12abc", "2147483648", "12\n34", "\x1b[31m12"])
def test_validate_pid_rejects_invalid(bad_pid: str) -> None:
    with pytest.raises(ValueError):
        sv._validate_pid(bad_pid)


def test_validate_pid_accepts_valid() -> None:
    assert sv._validate_pid(" 42\n") == "42"
    assert sv._validate_pid("2147483647") == "2147483647"


def test_validate_checks_guards() -> None:
    assert sv._validate_checks(["sshd", "bootloop"]) == ["sshd", "bootloop"]
    for bad in ("sshd", 123, ["a"] * 129, [""], [1], ["ok\x00bad"], ["ok\u202ebad"], ["a" * 65]):
        with pytest.raises(ValueError):
            sv._validate_checks(bad)


# ── Safe I/O guards ──────────────────────────────────────────────────────────


def test_safe_file_io_rejects_symlink_fifo_dir_and_oversize(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"hello\xffworld")
    assert sv._read_file_text(str(real), max_bytes=64) == "hello\ufffdworld"
    assert sv._file_hash(str(real)) == hashlib.sha256(b"hello\xffworld").hexdigest()

    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(link), max_bytes=64)
    assert sv._file_hash(str(link)) is None

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(fifo), max_bytes=64)
    assert sv._file_hash(str(fifo)) is None

    subdir = tmp_path / "dir"
    subdir.mkdir()
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(subdir), max_bytes=64)
    assert sv._file_hash(str(subdir)) is None

    big = tmp_path / "big.txt"
    big.write_bytes(b"x" * 100)
    with pytest.raises(ValueError):
        sv._read_file_bytes(str(big), max_bytes=50)


def test_check_bootloop_rejects_symlink_and_invalid_pidfile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stg = tmp_path / "stg"
    run_dir = stg / "run"
    run_dir.mkdir(parents=True)
    monkeypatch.setattr(sv, "STG", str(stg))

    pidfile = run_dir / "bootloop.pid"
    target = tmp_path / "other"
    target.write_text("42\n", encoding="utf-8")
    pidfile.symlink_to(target)
    ok, detail = sv.check_bootloop()
    assert ok is False and "invalid" in detail

    pidfile.unlink()
    pidfile.write_text("-9\n", encoding="utf-8")
    ok2, detail2 = sv.check_bootloop()
    assert ok2 is False and "invalid" in detail2

    pidfile.write_text("x" * 128, encoding="utf-8")
    ok3, detail3 = sv.check_bootloop()
    assert ok3 is False and "invalid" in detail3

    called: list[list[str]] = []

    def _fake_run(cmd: list[str], **kw: Any) -> tuple[int, str, str]:
        called.append(list(cmd))
        return 0, "", ""

    monkeypatch.setattr(sv, "_run", _fake_run)
    pidfile.write_text("4242\n", encoding="utf-8")
    ok4, detail4 = sv.check_bootloop()
    assert ok4 is True and "4242" in detail4
    assert called == [["kill", "-0", "4242"]]


def test_check_logs_reject_symlinks_and_accept_fresh_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stg = tmp_path / "stg"
    logs = stg / "logs"
    logs.mkdir(parents=True)
    shared_logs = stg / "shared" / "logs"
    shared_logs.mkdir(parents=True)
    monkeypatch.setattr(sv, "STG", str(stg))

    target = tmp_path / "real.log"
    target.write_text("ok", encoding="utf-8")

    repair_log = logs / "repair.log"
    repair_log.symlink_to(target)
    ok, detail = sv.check_repair_log()
    assert ok is False and "invalid" in detail

    repair_log.unlink()
    repair_log.write_text("ok", encoding="utf-8")
    ok2, detail2 = sv.check_repair_log()
    assert ok2 is True and "fresh" in detail2

    watchdog_log = shared_logs / "watchdog.log"
    watchdog_log.symlink_to(target)
    ok3, detail3 = sv.check_watchdog()
    assert ok3 is False and "stale or missing" in detail3

    watchdog_log.unlink()
    watchdog_log.write_text("ok", encoding="utf-8")
    ok4, detail4 = sv.check_watchdog()
    assert ok4 is True and "fresh" in detail4


def test_check_mirror_and_sshd_config_safe_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prefix = tmp_path / "usr"
    apt_dir = prefix / "etc" / "apt"
    ssh_dir = prefix / "etc" / "ssh"
    apt_dir.mkdir(parents=True)
    ssh_dir.mkdir(parents=True)
    monkeypatch.setattr(sv, "TERMUX_PREFIX", str(prefix))

    target = tmp_path / "t"
    target.write_text("packages-cf.termux.dev\nPerSourcePenalties no\n", encoding="utf-8")

    sources = apt_dir / "sources.list"
    sources.symlink_to(target)
    assert sv.check_mirror() == (False, "sources.list invalid")
    sources.unlink()
    sources.write_bytes(b"\xff deb https://packages-cf.termux.dev/ stable main\n")
    ok, msg = sv.check_mirror()
    assert ok is True and "packages-cf.termux.dev" in msg

    sshd_cfg = ssh_dir / "sshd_config"
    sshd_cfg.symlink_to(target)
    assert sv.check_sshd_config() == (False, "sshd_config invalid")
    sshd_cfg.unlink()
    sshd_cfg.write_bytes(b"PerSourcePenalties no\n\xfe\n")
    assert sv.check_sshd_config() == (True, "PerSourcePenalties disabled")


# ── Subprocess hardening ─────────────────────────────────────────────────────


def test_run_reaps_process_group_on_timeout(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = f"sleep 30 & echo $! > {pid_file}; sleep 30"
    start = time.monotonic()
    rc, out, err = sv._run(["sh", "-c", script], timeout=0.25)
    elapsed = time.monotonic() - start
    assert (rc, out, err) == (124, "", "timeout")
    assert elapsed < 3.0
    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        if alive:
            os.kill(gc_pid, signal.SIGKILL)
        assert not alive, f"grandchild pid {gc_pid} survived timeout reap"


def test_run_bounded_output_and_utf8_replace() -> None:
    # Emit > MAX_OUTPUT_BYTES ending with multi-byte UTF-8 and an invalid byte.
    py_code = (
        "import sys; "
        "sys.stdout.buffer.write(b'\\xff' + b'a' * 300000); "
        "sys.stderr.buffer.write(b'\\xe2\\x82\\xac' * 100); "
        "sys.stdout.buffer.flush(); sys.stderr.buffer.flush()"
    )
    rc, out, err = sv._run([sys.executable, "-c", py_code], timeout=5)
    assert rc == 0
    assert len(out.encode("utf-8")) <= sv.MAX_OUTPUT_BYTES + 4
    assert out.startswith("\ufffd")
    assert err == "\u20ac" * 100


def test_decode_utf8_bounded_does_not_split_multibyte_char() -> None:
    raw = ("ok" + "\u20ac").encode("utf-8")  # 2 + 3 bytes
    assert sv._decode_utf8_bounded(raw[:4]) == "ok"
    assert sv._decode_utf8_bounded(raw[:3]) == "ok"
    assert sv._decode_utf8_bounded(raw) == "ok\u20ac"
    raw4 = ("x" + "\U0001f600").encode("utf-8")  # 1 + 4 bytes
    assert sv._decode_utf8_bounded(raw4[:4]) == "x"
    assert sv._decode_utf8_bounded(raw4) == "x\U0001f600"


def test_run_missing_cmd_and_empty_env_and_bad_home() -> None:
    assert sv._run(["/no/such/stayturgid/binary"], timeout=2) == (127, "", "command not found")
    rc, out, _ = sv._run([sys.executable, "-c", "import os; print(os.environ.get('FOO', 'MISSING'))"], env={})
    assert rc == 0 and out.strip() == "MISSING"
    with pytest.raises(ValueError):
        sv._run([sys.executable, "-c", "pass"], env={"HOME": "/" + "h" * 5000})
    with pytest.raises(ValueError):
        sv._shell("", timeout=2)
    with pytest.raises(ValueError):
        sv._shell("echo ok", timeout=True)


# ── Check output & main() contract ───────────────────────────────────────────


def test_check_shell5555_and_wireless_debugging_sanitize_output(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _join("gh", "p_", "aaaa", "1111", "aaaa", "1111", "aaaa", "1111")
    monkeypatch.setattr(
        sv,
        "_run",
        lambda cmd, **kw: (0, "", "") if cmd[1] == "connect" else (1, f"\x1b[31m{secret}\x1b[0m", ""),
    )
    ok, detail = sv.check_shell5555()
    assert ok is False
    assert secret not in detail
    assert "\x1b" not in detail
    assert "[REDACTED]" in detail

    hdr = _join("Bea", "rer ", "aaaa", "1111", "bbbb")
    monkeypatch.setattr(sv, "_shell", lambda cmd, **kw: (1, f"\u202e{hdr}", ""))
    ok2, detail2 = sv.check_wireless_debugging()
    assert ok2 is False
    assert _join("aaaa", "1111", "bbbb") not in detail2
    assert "\u202e" not in detail2
    assert "[REDACTED]" in detail2


def test_main_contract_check_mode_strict_and_sanitization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sv,
        "AnsibleModule",
        _make_fake_module_cls({"checks": ["scripts_match", "unknown_x"], "strict": False}, check_mode=True),
    )
    with pytest.raises(_ExitJson) as ex:
        sv.main()
    p = ex.value.payload
    assert p["changed"] is False
    assert p["passed"] == 1
    assert p["failed_count"] == 1
    assert p["total"] == 2
    assert p["healthy"] is False
    assert p["results"]["scripts_match"]["ok"] is True
    assert p["results"]["unknown_x"] == {"ok": False, "detail": "unknown check"}

    # Strict mode returns fail_json with documented keys and sanitized crashed detail.
    secret = _join("xo", "xb-", "111111", "-aaaa", "-111111")
    monkeypatch.setitem(
        sv.CHECK_MAP, "scripts_match", lambda: (_ for _ in ()).throw(RuntimeError(f"\x1b[31m{secret}\x1b[0m"))
    )
    monkeypatch.setattr(sv, "AnsibleModule", _make_fake_module_cls({"checks": ["scripts_match"], "strict": True}))
    with pytest.raises(_FailJson) as fx:
        sv.main()
    fp = fx.value.payload
    assert fp["passed"] == 0 and fp["failed_count"] == 1 and fp["total"] == 1 and fp["healthy"] is False
    assert secret not in fp["results"]["scripts_match"]["detail"]
    assert "\x1b" not in fp["results"]["scripts_match"]["detail"]
    assert "[REDACTED]" in fp["results"]["scripts_match"]["detail"]

    # Malformed check name and non-bool strict fail cleanly.
    monkeypatch.setattr(sv, "AnsibleModule", _make_fake_module_cls({"checks": ["bad\x00chk"], "strict": False}))
    with pytest.raises(_FailJson):
        sv.main()

    monkeypatch.setattr(sv, "AnsibleModule", _make_fake_module_cls({"checks": [], "strict": "yes"}))
    with pytest.raises(_FailJson):
        sv.main()


def test_safe_file_io_rejects_symlink_parent_dir(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    real_file = real_dir / "data.txt"
    real_file.write_text("ok", encoding="utf-8")

    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    via_link = str(link_dir / "data.txt")

    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._read_file_bytes(via_link, max_bytes=64)
    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._lstat_regular_mtime(via_link)
    assert sv._file_hash(via_link) is None

    for bad_target in ("/", "/a/b/", "/a/b/."):
        with pytest.raises(ValueError, match="must refer to a file"):
            sv._open_parent_dir_no_symlink(bad_target)


def test_open_parent_dir_allows_root_os_symlink_at_idx_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeStat:
        def __init__(self, mode: int, uid: int) -> None:
            self.st_mode = mode
            self.st_uid = uid

    calls: list[tuple[str, int, int | None]] = []
    next_fd = [100]
    closed: list[int] = []

    def _fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        calls.append((path, flags, dir_fd))
        if path == "var" and (flags & getattr(os, "O_NOFOLLOW", 0)):
            raise OSError(errno.ELOOP, "too many levels of symbolic links")
        fd = next_fd[0]
        next_fd[0] += 1
        return fd

    def _fake_close(fd: int) -> None:
        closed.append(fd)

    monkeypatch.setattr(os, "open", _fake_open)
    monkeypatch.setattr(os, "close", _fake_close)
    monkeypatch.setattr(os, "lstat", lambda p, dir_fd=None: _FakeStat(stat.S_IFLNK | 0o777, 0))

    # Root-owned /var symlink at idx == 0 is allowed via base_flags without O_NOFOLLOW.
    fd, name = sv._open_parent_dir_no_symlink("/var/folders/file.txt")
    assert name == "file.txt"
    os.close(fd)
    assert any(p == "var" and not (f & getattr(os, "O_NOFOLLOW", 0)) for p, f, _ in calls)

    # Non-root /var symlink at idx == 0 is rejected.
    monkeypatch.setattr(os, "lstat", lambda p, dir_fd=None: _FakeStat(stat.S_IFLNK | 0o777, 501))
    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._open_parent_dir_no_symlink("/var/folders/file.txt")

    # Root-owned symlink at idx > 0 is rejected.
    monkeypatch.setattr(os, "lstat", lambda p, dir_fd=None: _FakeStat(stat.S_IFLNK | 0o777, 0))
    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._open_parent_dir_no_symlink("/opt/var/file.txt")


def test_open_parent_dir_traverses_execute_only_ancestor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if os.geteuid() == 0 or not hasattr(os, "O_PATH"):
        pytest.skip("requires non-root user and os.O_PATH")

    # Mode 0o111 simulates Android /data (0771) for an unprivileged caller while owning the dir in tests.
    exec_only = tmp_path / "exec_only"
    prefix = exec_only / "usr"
    apt_dir = prefix / "etc" / "apt"
    ssh_dir = prefix / "etc" / "ssh"
    stg = exec_only / "stg"
    run_dir = stg / "run"
    logs_dir = stg / "logs"
    real_dir = exec_only / "real_dir"
    for d in (apt_dir, ssh_dir, run_dir, logs_dir, real_dir):
        d.mkdir(parents=True)

    sources = apt_dir / "sources.list"
    sources.write_text("deb https://packages-cf.termux.dev/ stable main\n", encoding="utf-8")
    sshd_cfg = ssh_dir / "sshd_config"
    sshd_cfg.write_text("PerSourcePenalties no\n", encoding="utf-8")
    pidfile = run_dir / "bootloop.pid"
    pidfile.write_text("4242\n", encoding="utf-8")
    repair_log = logs_dir / "repair.log"
    repair_log.write_text("ok\n", encoding="utf-8")
    real_file = real_dir / "data.txt"
    real_file.write_bytes(b"payload")
    link_dir = exec_only / "link_dir"
    link_dir.symlink_to(real_dir)

    monkeypatch.setattr(sv, "TERMUX_PREFIX", str(prefix))
    monkeypatch.setattr(sv, "STG", str(stg))
    monkeypatch.setattr(sv, "_run", lambda cmd, **kw: (0, "", ""))

    os.chmod(exec_only, 0o111)
    try:
        ro_flags = (
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        )
        with pytest.raises(PermissionError):
            fd = os.open(str(exec_only), ro_flags)
            os.close(fd)

        assert sv._read_file_text(str(real_file), max_bytes=64) == "payload"
        assert sv._file_hash(str(real_file)) == hashlib.sha256(b"payload").hexdigest()
        assert sv._lstat_regular_mtime(str(repair_log)) > 0

        ok_boot, _ = sv.check_bootloop()
        ok_repair, _ = sv.check_repair_log()
        ok_mirror, _ = sv.check_mirror()
        ok_sshd, _ = sv.check_sshd_config()
        assert ok_boot is True
        assert ok_repair is True
        assert ok_mirror is True
        assert ok_sshd is True

        with pytest.raises(ValueError, match="symlink not allowed"):
            sv._read_file_bytes(str(link_dir / "data.txt"), max_bytes=64)
        with pytest.raises(ValueError, match="symlink not allowed"):
            sv._lstat_regular_mtime(str(link_dir / "data.txt"))
    finally:
        os.chmod(exec_only, 0o755)


def test_open_parent_dir_prefers_o_path_and_falls_back_to_o_rdonly(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int, int | None]] = []
    next_fd = [200]

    def _fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        calls.append((path, flags, dir_fd))
        fd = next_fd[0]
        next_fd[0] += 1
        return fd

    monkeypatch.setattr(os, "open", _fake_open)
    monkeypatch.setattr(os, "close", lambda fd: None)

    o_path = 0x200000
    monkeypatch.setattr(os, "O_PATH", o_path, raising=False)
    fd, name = sv._open_parent_dir_no_symlink("/data/data/com.termux/files/home/file.txt")
    assert name == "file.txt" and fd >= 200
    assert calls
    assert all((f & o_path) and (f & getattr(os, "O_NOFOLLOW", 0)) for _, f, _ in calls)

    calls.clear()
    monkeypatch.delattr(os, "O_PATH", raising=False)
    fd2, name2 = sv._open_parent_dir_no_symlink("/data/data/com.termux/files/home/file.txt")
    assert name2 == "file.txt" and fd2 >= 200
    assert calls
    assert all((f & os.O_ACCMODE) == os.O_RDONLY and (f & getattr(os, "O_NOFOLLOW", 0)) for _, f, _ in calls)


def test_sdcard_root_symlink_alias_and_watchdog_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeStat:
        def __init__(self, mode: int, uid: int, mtime: float = 0.0) -> None:
            self.st_mode = mode
            self.st_uid = uid
            self.st_mtime = mtime

    calls: list[tuple[str, int, int | None]] = []
    next_fd = [300]
    link_uid = [0]
    symlink_parts: set[str] = {"sdcard"}
    leaf_mode = [stat.S_IFREG | 0o644]
    leaf_mtime = [time.time()]

    def _fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        calls.append((path, flags, dir_fd))
        if path in symlink_parts and (flags & getattr(os, "O_NOFOLLOW", 0)):
            # Matches Linux O_PATH | O_DIRECTORY | O_NOFOLLOW behavior on symlinks.
            raise OSError(errno.ENOTDIR, "not a directory")
        fd = next_fd[0]
        next_fd[0] += 1
        return fd

    def _fake_lstat(path: str, dir_fd: int | None = None) -> _FakeStat:
        if path in symlink_parts:
            return _FakeStat(stat.S_IFLNK | 0o777, link_uid[0])
        if path == "watchdog.log":
            return _FakeStat(leaf_mode[0], 1000, leaf_mtime[0])
        return _FakeStat(stat.S_IFDIR | 0o755, 1000)

    monkeypatch.setattr(os, "open", _fake_open)
    monkeypatch.setattr(os, "close", lambda fd: None)
    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(sv, "STG", str(tmp_path / "missing-stg"))

    # Root-owned /sdcard symlink at idx == 0 is allowed, while descendants keep O_NOFOLLOW.
    ok, detail = sv.check_watchdog()
    assert ok is True and "fresh" in detail
    assert any(p == "sdcard" and not (f & getattr(os, "O_NOFOLLOW", 0)) for p, f, _ in calls)
    assert all(f & getattr(os, "O_NOFOLLOW", 0) for p, f, _ in calls if p in ("stayturgid", "logs"))

    # Non-root /sdcard symlink is rejected.
    link_uid[0] = 1000
    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._open_parent_dir_no_symlink("/sdcard/stayturgid/logs/watchdog.log")

    # Root-owned sdcard symlink below root (idx > 0) is rejected.
    link_uid[0] = 0
    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._open_parent_dir_no_symlink("/opt/sdcard/stayturgid/logs/watchdog.log")

    # Unexpected root-owned symlink name is rejected.
    symlink_parts.add("evil")
    with pytest.raises(ValueError, match="symlink not allowed"):
        sv._open_parent_dir_no_symlink("/evil/stayturgid/logs/watchdog.log")

    # Symlinked subdirectory beneath /sdcard is rejected in check_watchdog().
    symlink_parts.add("logs")
    ok_sub, detail_sub = sv.check_watchdog()
    assert ok_sub is False and "stale or missing" in detail_sub

    # Symlinked watchdog.log beneath /sdcard is rejected in check_watchdog().
    symlink_parts.remove("logs")
    leaf_mode[0] = stat.S_IFLNK | 0o777
    ok_leaf, detail_leaf = sv.check_watchdog()
    assert ok_leaf is False and "stale or missing" in detail_leaf


def test_reap_process_group_polls_killpg_after_leader_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, int]] = []
    alive_checks = [0]

    class _FakeProc:
        pid = 424242

        def poll(self) -> int:
            events.append(("poll", self.pid))
            return 0  # Leader already exited; grandchild still holds pgid.

        def wait(self, timeout: float | None = None) -> int:
            events.append(("wait", self.pid))
            return 0

    def _fake_killpg(pid: int, sig: int) -> None:
        events.append(("killpg", sig))
        if sig == 0:
            alive_checks[0] += 1
            if alive_checks[0] >= 3:
                raise ProcessLookupError

    monkeypatch.setattr(sv, "_KILL_GRACE_SEC", 0.2)
    monkeypatch.setattr(sv, "_WAIT_SLICE_SEC", 0.005)
    monkeypatch.setattr(os, "getpgrp", lambda: 99999)
    monkeypatch.setattr(os, "killpg", _fake_killpg)

    sv._reap_process_group(_FakeProc())
    assert ("killpg", signal.SIGTERM) in events
    assert events.count(("killpg", 0)) == 3
    assert ("killpg", signal.SIGKILL) not in events
    assert ("wait", 424242) in events


def test_sanitize_diag_delegates_to_android_common_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert sv.sanitize_diagnostic is dr.sanitize_diagnostic
    assert sv.MAX_DETAIL_LEN == dr.DEFAULT_MAX_LEN

    seen: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = dr.DEFAULT_MAX_LEN, single_line: bool = True) -> str:
        seen.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(sv, "sanitize_diagnostic", _spy)
    assert sv._sanitize_diag("hello\nworld", max_len=32) == "delegated"
    assert seen == [("hello\nworld", 32, True)]

    # Sanity check end-to-end with low-entropy split CLI creds through diag_redact.
    monkeypatch.undo()
    curl_bin = _join("cu", "rl")
    flag = _join("-", "u")
    creds = _join("alice", ":", "aaaa1111")
    out = sv._sanitize_diag(f"\x1b[31m{curl_bin} {flag} {creds}\x1b[0m\nnext", max_len=64)
    assert out == f"{curl_bin} {flag} [REDACTED] next"
    assert "aaaa1111" not in out
    assert "\x1b" not in out
