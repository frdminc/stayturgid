"""Unit tests for device/termux/py/stayturgid_check_repo_version.py."""

from __future__ import annotations

import errno
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "device/termux/py/stayturgid_check_repo_version.py"
sys.path.insert(0, str(REPO / "device/termux/py"))

import stayturgid_check_repo_version as crv


def _j(*parts: str) -> str:
    return "".join(parts)


def _synth_gh_tok() -> str:
    return _j("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2")


def _synth_aws_id() -> str:
    return _j("AK", "IA", "IOSFODNN7EXAMPLE")


def _synth_slack_tok() -> str:
    return _j("xo", "xb-", "1234567890", "-1234567890", "-AbCdEfGhIjKlMnOp")


def _make_fake_bin(tmp_path: Path, name: str, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / name
    path.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8")
    path.chmod(0o755)
    return bin_dir


def test_import_does_not_mutate_environ():
    code = (
        f"import os, sys; sys.path.insert(0, {str(REPO / 'device/termux/py')!r}); "
        "before_p = os.environ.get('PATH'); before_l = os.environ.get('LC_ALL'); "
        "import stayturgid_check_repo_version; "
        "assert os.environ.get('PATH') == before_p; "
        "assert os.environ.get('LC_ALL') == before_l"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def test_safe_io_atomic_write_mode_and_read(tmp_path: Path):
    target = tmp_path / "nested" / "dir" / "repo_version"
    crv._write(str(target), "2.8\n")
    assert target.exists()
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert crv._read_text(str(target)) == "2.8\n"
    leftovers = [p.name for p in target.parent.iterdir() if p.name != "repo_version"]
    assert leftovers == []


def test_safe_io_refuses_symlinks_dirs_fifos_and_oversized(tmp_path: Path):
    real = tmp_path / "real.txt"
    real.write_text("orig\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)

    assert crv._read_text(str(link)) is None
    crv._write(str(link), "clobber\n")
    assert real.read_text(encoding="utf-8") == "orig\n"

    # Symlinked intermediate parent directory must also be refused.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "inside.txt").write_text("orig\n", encoding="utf-8")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    assert crv._read_text(str(sym_dir / "inside.txt")) is None
    crv._write(str(sym_dir / "inside.txt"), "clobber\n")
    assert (real_dir / "inside.txt").read_text(encoding="utf-8") == "orig\n"

    subdir = tmp_path / "adir"
    subdir.mkdir()
    assert crv._read_text(str(subdir)) is None
    crv._write(str(subdir), "nope\n")
    assert subdir.is_dir()

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert crv._read_text(str(fifo)) is None
    crv._write(str(fifo), "nope\n")

    big = tmp_path / "big.txt"
    big.write_text("x" * (crv.MAX_STAMP_BYTES + 1), encoding="utf-8")
    assert crv._read_text(str(big)) is None
    crv._write(str(tmp_path / "too_big.txt"), "x" * (crv.MAX_STAMP_BYTES + 1))
    assert not (tmp_path / "too_big.txt").exists()


def test_open_dir_chain_nofollow_macos_os_symlink_policy():
    opened: list[tuple[str, int]] = []
    closed: list[int] = []
    next_fd = 100

    def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        nonlocal next_fd
        opened.append((path, flags))
        next_fd += 1
        return next_fd

    def fake_close(fd: int) -> None:
        closed.append(fd)

    # Root-owned symlink at idx == 0 (/var) with root-owned target directory is allowed.
    with (
        patch.object(crv.os, "open", side_effect=fake_open),
        patch.object(crv.os, "close", side_effect=fake_close),
        patch.object(crv.os, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=0)),
        patch.object(crv.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)),
    ):
        fd = crv._open_dir_chain_nofollow("/var/folders/demo", create=False)
        assert fd > 100
        assert crv._O_NOFOLLOW != 0
        # /var opened without O_NOFOLLOW; subsequent component "folders" opened WITH O_NOFOLLOW.
        flags_by_name = dict(opened)
        assert (flags_by_name["var"] & crv._O_NOFOLLOW) == 0
        assert (flags_by_name["folders"] & crv._O_NOFOLLOW) != 0
        assert (flags_by_name["demo"] & crv._O_NOFOLLOW) != 0

    # Non-root symlink at idx == 0 is rejected with ELOOP.
    opened.clear()
    with (
        patch.object(crv.os, "open", side_effect=fake_open),
        patch.object(crv.os, "close", side_effect=fake_close),
        patch.object(crv.os, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=501)),
    ):
        with pytest.raises(OSError) as exc:
            crv._open_dir_chain_nofollow("/var/folders/demo", create=False)
        assert exc.value.errno == errno.ELOOP


def test_open_dir_chain_execute_only_ancestor_real(tmp_path: Path):
    if os.geteuid() == 0 or crv._O_DIR_TRAVERSE == os.O_RDONLY:
        pytest.skip("requires non-root and O_PATH/O_SEARCH support")
    ancestor = tmp_path / "exec_only"
    home = ancestor / "home"
    home.mkdir(parents=True, mode=0o700)
    sym_dir = ancestor / "sym_dir"
    sym_dir.symlink_to(home)
    ancestor.chmod(0o111)
    try:
        # Confirm O_RDONLY fails on the execute-only ancestor just like /data (0771 system:system).
        with pytest.raises(PermissionError):
            fd = os.open(str(ancestor), os.O_RDONLY | crv._O_DIRECTORY | crv._O_NOFOLLOW | crv._O_CLOEXEC)
            os.close(fd)

        crv._write_stamp_under_home(str(home), "4.2\n")
        assert crv._read_stamp_under_home(str(home)) == "4.2\n"
        stamp = home / ".stayturgid" / "state" / "repo_version"
        assert crv._read_text(str(stamp)) == "4.2\n"

        # Symlinks inside the execute-only ancestor are still refused.
        with pytest.raises(OSError) as exc:
            crv._open_dir_chain_nofollow(str(sym_dir), create=False)
        assert exc.value.errno in (errno.ELOOP, errno.ENOTDIR)
        assert crv._read_stamp_under_home(str(sym_dir)) is None
    finally:
        ancestor.chmod(0o700)


def test_open_dir_chain_execute_only_ancestor_simulated_eacces():
    opened: list[tuple[str, int]] = []
    closed: list[int] = []
    next_fd = 200
    traverse_flag = crv._O_PATH or crv._O_SEARCH or 0x200000

    def fake_open(path: str, flags: int, dir_fd: int | None = None) -> int:
        nonlocal next_fd
        opened.append((path, flags))
        if (flags & traverse_flag) == 0:
            raise PermissionError(errno.EACCES, "read denied", path)
        next_fd += 1
        return next_fd

    def fake_close(fd: int) -> None:
        closed.append(fd)

    # Ancestors use traverse_flag directly; final dir tries O_RDONLY first and falls back on EACCES.
    with (
        patch.object(crv, "_O_DIR_TRAVERSE", traverse_flag),
        patch.object(crv.os, "open", side_effect=fake_open),
        patch.object(crv.os, "close", side_effect=fake_close),
        patch.object(crv.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o771, st_uid=1000)),
    ):
        fd = crv._open_dir_chain_nofollow("/data/data/com.termux/files/home", create=False)
        assert fd > 200

    for name, flags in opened[:-2]:
        assert (flags & traverse_flag) != 0, name
        assert (flags & crv._O_DIRECTORY) != 0, name
        if name != "/":
            assert (flags & crv._O_NOFOLLOW) != 0, name
    assert opened[-2][0] == "home"
    assert (opened[-2][1] & traverse_flag) == 0
    assert opened[-1][0] == "home"
    assert (opened[-1][1] & traverse_flag) != 0
    assert (opened[-1][1] & crv._O_DIRECTORY) != 0
    assert (opened[-1][1] & crv._O_NOFOLLOW) != 0

    # When _O_DIRECTORY is unavailable, a non-directory fd is closed and rejected with ENOTDIR.
    opened.clear()
    closed.clear()
    with (
        patch.object(crv, "_O_DIRECTORY", 0),
        patch.object(crv, "_O_DIR_TRAVERSE", traverse_flag),
        patch.object(crv.os, "open", side_effect=fake_open),
        patch.object(crv.os, "close", side_effect=fake_close),
        patch.object(crv.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=1000)),
    ):
        with pytest.raises(OSError) as exc:
            crv._open_dir_chain_nofollow("/data/link", create=False)
        assert exc.value.errno == errno.ENOTDIR
        assert len(closed) == 1

    # Without O_PATH/O_SEARCH (e.g. macOS/BSD), EACCES fails closed instead of weakening O_NOFOLLOW.
    with (
        patch.object(crv, "_O_DIR_TRAVERSE", os.O_RDONLY),
        patch.object(crv.os, "open", side_effect=PermissionError(errno.EACCES, "denied")),
    ):
        with pytest.raises(PermissionError):
            crv._open_dir_chain_nofollow("/data/data/com.termux/files/home", create=False)


def test_safe_io_home_dir_nofollow_and_bad_paths(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / ".stayturgid").symlink_to(outside)

    crv._write_stamp_under_home(str(home), "3.0\n")
    assert crv._read_stamp_under_home(str(home)) is None
    assert list(outside.iterdir()) == []

    home2 = tmp_path / "home2"
    (home2 / ".stayturgid").mkdir(parents=True)
    (home2 / ".stayturgid" / "state").symlink_to(outside)
    crv._write_stamp_under_home(str(home2), "3.0\n")
    assert crv._read_stamp_under_home(str(home2)) is None
    assert list(outside.iterdir()) == []

    for bad in ("", "a\x00b", "a\nb", "a\u202eb", "a\ud800b", "../escape", "a/../b"):
        assert crv._read_text(bad) is None
        crv._write(bad, "1.0\n")
        assert crv._read_stamp_under_home(bad) is None
        crv._write_stamp_under_home(bad, "1.0\n")

    home3 = tmp_path / "home3"
    home3.mkdir()
    crv._write_stamp_under_home(str(home3), "3.1\n")
    assert crv._read_stamp_under_home(str(home3)) == "3.1\n"
    stamp = home3 / ".stayturgid" / "state" / "repo_version"
    assert stat.S_IMODE(stamp.stat().st_mode) == 0o600


def test_safe_io_bad_utf8_replaces(tmp_path: Path):
    target = tmp_path / "bad_utf8"
    target.write_bytes(b"\xff\xfe1.2\n")
    text = crv._read_text(str(target))
    assert text is not None
    assert "\ufffd" in text


def test_strict_json_guards():
    valid = '{"version": "2.7", "changelog": "ok"}'
    assert crv._field(valid, "version") == "2.7"
    assert crv._field(valid, "changelog") == "ok"
    assert crv._field(valid, "missing") == ""

    assert crv._field('{"version": "1.0", "version": "9.9"}', "version") == ""
    big = '{"version": "1.0", "pad": "' + ("a" * crv.MAX_BODY_BYTES) + '"}'
    assert crv._field(big, "version") == ""
    mb_big = '{"version": "1.0", "pad": "' + ("\u00e9" * (crv.MAX_BODY_BYTES // 2 + 10)) + '"}'
    assert crv._field(mb_big, "version") == ""
    huge_int = '{"version": "1.0", "n": ' + ("9" * (crv.MAX_INT_DIGITS + 1)) + "}"
    assert crv._field(huge_int, "version") == ""
    assert crv._field('{"version": "1.0", "n": NaN}', "version") == ""
    assert crv._field('{"version": "1.0", "n": Infinity}', "version") == ""
    assert crv._field('{"version": "1.0", "n": -Infinity}', "version") == ""
    deep = ('{"a":' * (crv.MAX_JSON_DEPTH + 2)) + "1" + ("}" * (crv.MAX_JSON_DEPTH + 2))
    assert crv._field(deep, "version") == ""
    assert crv._field('["2.7"]', "version") == ""
    assert crv._field('{"version": true}', "version") == ""
    assert crv._field('{"version": 27}', "version") == ""
    assert crv._field('{"version": "1.\x000"}', "version") == ""
    assert crv._field('{"version": "1.\ud8000"}', "version") == ""
    assert crv._field('{"version": "9.9"', "version") == ""

    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(True)
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(False)
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int("5")
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(-1, minimum=0)
    with pytest.raises(crv._StrictJsonError):
        crv._strict_int(11, minimum=0, maximum=10)
    assert crv._strict_int(5, minimum=0, maximum=10) == 5

    with patch.object(crv.json, "loads", side_effect=RecursionError("boom")):
        assert crv._field(valid, "version") == ""


def test_url_home_and_truncation_validation():
    assert crv._validate_https_url(crv.URL) == crv.URL
    assert crv._validate_https_url("https://example.com/version.json") == "https://example.com/version.json"
    assert crv._validate_https_url("https://example.com:443/version.json") is not None

    bad_urls = [
        "",
        "http://example.com/version.json",
        "file:///etc/hosts",
        _j("https://", "u", ":", "p", "@example.com/version.json"),
        "https://example.com:8443/version.json",
        "https://example.com/version.json#frag",
        "https://localhost/version.json",
        "https://sub.localhost/version.json",
        "https://box.local/version.json",
        "https://meta.internal/version.json",
        "https://127.0.0.1/version.json",
        "https://127.1/version.json",
        "https://0x7f.0.0.1/version.json",
        "https://0177.0.0.1/version.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/version.json",
        "https://192.168.1.1/version.json",
        "https://[::1]/version.json",
        "https://[::ffff:127.0.0.1]/version.json",
        "https://[fe80::1%25eth0]/version.json",
        "https://intranet/version.json",
        "https://example.com/a b",
        "https://example.com/\x00",
        "https://example.com/\ud800",
        "https://example.com/\u202e",
        "https://example.com/" + ("a" * crv.MAX_URL_LEN),
    ]
    for url in bad_urls:
        assert crv._validate_https_url(url) is None, url

    assert crv._validate_home("/valid/path") == "/valid/path"
    for bad_home in (
        "",
        "relative/path",
        "/a/../b",
        "/" + ("a" * crv.MAX_HOME_LEN),
        "/" + ("\u00e9" * (crv.MAX_HOME_LEN // 2 + 1)),
        "/bad\x00home",
        "/bad\nhome",
        "/bad\u202ehome",
        "/bad\ud800home",
    ):
        assert crv._validate_home(bad_home) is None, repr(bad_home)

    sample = "ab\u00e9\U0001f600cd"
    trunc = crv._truncate_utf8(sample, 5)
    assert trunc.encode("utf-8") == b"ab\xc3\xa9"
    assert crv._truncate_utf8("x\ud800y", 10) == "xy"


def test_subprocess_bounded_timeout_overflow_killpg_and_permission_error() -> None:
    rc, out, err = crv._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.write('err')"],
        timeout=5.0,
        max_stdout=64,
        max_stderr=64,
    )
    assert rc == 0
    assert out == "ok\ufffd"
    assert err == "err"

    # Timeout triggers killpg(SIGTERM) and polls killpg(pid, 0) while reaping.
    seen_sigs: list[int] = []
    real_killpg = os.killpg

    def spy_killpg(pgid: int, sig: int) -> None:
        seen_sigs.append(sig)
        real_killpg(pgid, sig)

    with patch.object(crv.os, "killpg", side_effect=spy_killpg):
        with pytest.raises(subprocess.TimeoutExpired):
            crv._run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)
    assert signal.SIGTERM in seen_sigs
    assert 0 in seen_sigs

    # Grandchild ignoring SIGTERM after leader exits must escalate to SIGKILL.
    grandchild_script = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        'print("READY", flush=True); time.sleep(30)\']); '
        "time.sleep(30)"
    )
    gc_sigs: list[int] = []

    def spy_gc(pgid: int, sig: int) -> None:
        gc_sigs.append(sig)
        real_killpg(pgid, sig)

    with patch.object(crv.os, "killpg", side_effect=spy_gc):
        proc = subprocess.Popen(
            [sys.executable, "-c", grandchild_script],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        assert proc.stdout is not None
        assert proc.stdout.readline() == b"READY\n"
        crv._reap_process_group(proc, grace_sec=0.15)
        proc.stdout.close()
    assert signal.SIGTERM in gc_sigs
    assert 0 in gc_sigs
    assert signal.SIGKILL in gc_sigs
    assert proc.poll() is not None

    # Stdout overflow triggers killpg and raises _OutputLimitExceeded.
    with pytest.raises(crv._OutputLimitExceeded):
        crv._run_bounded(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 4096)"], timeout=5.0, max_stdout=100
        )

    # PermissionError on killpg falls back to proc.terminate()/kill() and finishes cleanly.
    with patch.object(crv.os, "killpg", side_effect=PermissionError("denied")):
        with pytest.raises(subprocess.TimeoutExpired):
            crv._run_bounded([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.2)

    # Stderr carries untrusted token -> sanitized in returned stderr.
    tok = _synth_gh_tok()
    rc2, _out2, err2 = crv._run_bounded(
        [sys.executable, "-c", f"import sys; sys.stderr.write({tok!r})"],
        timeout=5.0,
        max_stdout=64,
        max_stderr=256,
    )
    assert rc2 == 0
    assert tok not in err2
    assert "[REDACTED]" in err2


def test_main_cli_semantics_and_keyboard_interrupt(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    log = tmp_path / "calls.log"
    bin_dir = _make_fake_bin(
        tmp_path,
        _j("cu", "rl"),
        f'echo "fetch $*" >> {str(log)!r}\nprintf \'%s\' \'{{"version": "9.9", "changelog": "test build"}}\'\n',
    )
    _make_fake_bin(
        tmp_path,
        "termux-notification",
        f'echo "notify $*" >> {str(log)!r}\nexit 0\n',
    )
    env = {
        "HOME": str(home),
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "LC_ALL": "C",
    }
    res1 = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res1.returncode == 0
    assert res1.stdout == ""
    assert res1.stderr == ""
    stamp = home / ".stayturgid" / "state" / "repo_version"
    assert stamp.read_text(encoding="utf-8") == "9.9\n"
    assert stat.S_IMODE(stamp.stat().st_mode) == 0o600
    calls1 = log.read_text(encoding="utf-8")
    assert "stayturgid 9.9 on GitHub" in calls1
    assert "--proto =https" in calls1
    assert "--proto-redir =https" in calls1
    assert "--max-redirs 5" in calls1

    log.write_text("", encoding="utf-8")
    res2 = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True, check=False)
    assert res2.returncode == 0
    assert "notify " not in log.read_text(encoding="utf-8")

    fail_bin = _make_fake_bin(tmp_path / "fail", _j("cu", "rl"), "echo 'err' >&2\nexit 22\n")
    env_fail = {"HOME": str(home), "PATH": f"{fail_bin}:{os.environ.get('PATH', '')}", "LC_ALL": "C"}
    res3 = subprocess.run([sys.executable, str(SCRIPT)], env=env_fail, capture_output=True, text=True, check=False)
    assert res3.returncode == 0
    assert res3.stdout == ""
    assert res3.stderr == ""

    home_bad = tmp_path / "home_bad"
    home_bad.mkdir()
    bad_bin = _make_fake_bin(
        tmp_path / "badv",
        _j("cu", "rl"),
        'printf \'%s\' \'{"version": "1.0\\u001b[31m", "changelog": "x"}\'\n',
    )
    env_bad = {"HOME": str(home_bad), "PATH": f"{bad_bin}:{os.environ.get('PATH', '')}", "LC_ALL": "C"}
    res4 = subprocess.run([sys.executable, str(SCRIPT)], env=env_bad, capture_output=True, text=True, check=False)
    assert res4.returncode == 0
    assert not (home_bad / ".stayturgid" / "state" / "repo_version").exists()

    cwd = tmp_path / "empty_cwd"
    cwd.mkdir()
    env_nohome = {"HOME": "relative/bad", "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}", "LC_ALL": "C"}
    res5 = subprocess.run(
        [sys.executable, str(SCRIPT)],
        env=env_nohome,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res5.returncode == 0
    assert list(cwd.iterdir()) == []

    with patch.dict(os.environ, {"HOME": str(home), "PATH": os.environ.get("PATH", "")}):
        with patch.object(crv, "_fetch_version_json", side_effect=KeyboardInterrupt):
            assert crv.main() == 130


def test_clean_changelog_and_notification_fallback_orphans() -> None:
    tok = _synth_gh_tok()
    cleaned = crv._clean_changelog(f"fix \x1b[31m{tok}\x1b[0m\u202e note")
    assert tok not in cleaned
    assert "\x1b" not in cleaned
    assert "\u202e" not in cleaned
    assert "[REDACTED]" in cleaned

    captured: dict[str, object] = {}

    def fake_popen(cmd: list[str], **kwargs: object) -> object:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return object()

    def boom(_cmd: list[str]) -> None:
        raise RuntimeError("no lib")

    with patch.object(crv.subprocess, "Popen", side_effect=fake_popen):
        crv._send_notification("2.8", "notes", notify_fn=boom)
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["stdout"] == subprocess.DEVNULL
    assert kwargs["stderr"] == subprocess.DEVNULL


def test_sanitize_diagnostic_delegates_to_diag_redact() -> None:
    assert crv._diag_redact is not None
    calls: list[tuple[object, dict[str, object]]] = []
    real_fn = crv._diag_redact.sanitize_diagnostic

    def spy(val: object, **kwargs: object) -> str:
        calls.append((val, kwargs))
        return real_fn(val, **kwargs)

    tok = _synth_gh_tok()
    with patch.object(crv._diag_redact, "sanitize_diagnostic", side_effect=spy):
        out = crv.sanitize_diagnostic(f"err {tok}")
    assert len(calls) == 1
    assert calls[0][1] == {"max_len": None, "max_bytes": None, "single_line": True}
    assert tok not in out
    assert "[REDACTED]" in out

    benign = '{"version": "2.7", "changelog": "On-device check (localhost:5555) ok."}'
    assert crv.sanitize_diagnostic(benign) == benign
    git_push = _j("git push ", "-", "u origin main")
    assert crv.sanitize_diagnostic(git_push) == git_push


def test_standalone_fallback_redacts_quoted_and_unclosed_secrets() -> None:
    gh = _synth_gh_tok()
    aws = _synth_aws_id()
    slk = _synth_slack_tok()
    pw = _j("Sup", "3rSec", "ret99!")
    tok = _j("Tok", "Val", "98765xyz")
    u = _j("al", "ice")
    s_br = _j("Bea", "rer")
    s_bs = _j("Ba", "sic")
    k_tok = _j("api_", "to", "ken")
    k_pw = _j("pass", "word")
    hdr_auth = _j("Auth", "orization")
    pem_b = _j("-----", "BEGIN OPENSSH ", "PRIVATE KEY", "-----")
    pem_e = _j("-----", "END OPENSSH ", "PRIVATE KEY", "-----")
    pem_body = _j("b3BlbnNzaC1rZXk", "SECRETKEYMAT")
    ppk_hdr = _j("PuTTY-User-Key-", "File-3: ssh-ed25519")
    ppk_body = _j("AAAAC3NzaC1lZDI1NTE5", "SECRETBODY")
    ppk_mac = _j("Private-", "MAC: deadbeef01234567")

    class _HostileStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    cases: list[tuple[str, str, list[str]]] = [
        ("ansi_and_gh", f"\x1b[31m{gh}\x1b[0m\u202e\x00", [gh, "\x1b", "\u202e", "\x00"]),
        ("aws_and_slack", f"{aws} {slk}", [aws, slk]),
        ("pem_block", _j(pem_b, "\n", pem_body, "\n", pem_e, " done"), [pem_body, pem_b]),
        ("pem_unclosed", _j(pem_b, "\n", pem_body), [pem_body]),
        ("ppk_block", _j(ppk_hdr, "\n", ppk_body, "\n", ppk_mac), [ppk_body, "deadbeef01234567"]),
        ("url_userinfo", _j("https://", u, ":", pw, "@example.com/v"), [pw]),
        ("cli_user_flag", _j("cu", "rl ", "-", "u ", u, ":", pw, " https://example.com"), [pw]),
        ("cli_user_long", _j("cu", "rl ", "--", "user=", u, ":", pw), [pw]),
        ("cli_hdr", _j("cu", "rl ", "-", 'H "', hdr_auth, ": ", s_br, " ", tok, '"'), [tok]),
        ("bearer_double_q", _j(s_br, ' "', tok, '" tail'), [tok]),
        ("bearer_single_q", _j(s_br, " '", tok, "' tail"), [tok]),
        ("bearer_json_q", _j(s_br, r" \"", tok, r"\" tail"), [tok]),
        ("bearer_unclosed_q", _j(s_br, ' "', tok, " still_secret"), [tok, "still_secret"]),
        ("bearer_unclosed_json_q", _j(s_br, r" \"", tok, " still_secret"), [tok, "still_secret"]),
        ("basic_auth", _j(s_bs, " ", _j("dXNlc", "jpwYX", "NzMTIz")), [_j("dXNlc", "jpwYX", "NzMTIz")]),
        ("kv_double_q", _j('{"', k_tok, '": "', tok, '"}'), [tok]),
        ("kv_single_q", _j(k_pw, "='", pw, "'"), [pw]),
        ("kv_json_esc", _j(r"{\"", k_pw, r"\":\"", pw, r"\"}"), [pw]),
        ("kv_unclosed_q", _j('{"', k_tok, '": "', tok), [tok]),
        ("kv_unclosed_json_q", _j(r"{\"", k_pw, r"\":\"", pw), [pw]),
    ]
    with patch.object(crv, "_diag_redact", None):
        for name, raw, forbidden in cases:
            once = crv.sanitize_diagnostic(raw)
            twice = crv.sanitize_diagnostic(once)
            for bad in forbidden:
                assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
            assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"

        assert crv.sanitize_diagnostic(_j("git push ", "-", "u origin main")) == _j("git push ", "-", "u origin main")
        assert crv.sanitize_diagnostic(_HostileStr()) == "<unprintable>"


def test_standalone_fallback_url_scheme_and_quotes_linear() -> None:
    n = 50_000
    payloads = {
        "scheme_run": "a" * n,
        "scheme_colon": ("a" * 20 + ":") * (n // 21),
        "unclosed_bearer": _j("Bea", "rer ", '"', "x" * n),
        "url_rep": ("https://" + ("a" * 40)) * 1000,
    }
    with patch.object(crv, "_diag_redact", None):
        for name, payload in payloads.items():
            t0 = time.perf_counter()
            out = crv.sanitize_diagnostic(payload)
            dt = time.perf_counter() - t0
            assert isinstance(out, str)
            assert dt < 1.0, f"{name} too slow: {dt:.3f}s"
