"""Unit tests for control/lib/fleet_deploy_lock.py (stayturgid issue #58)."""

import errno
import json
import os
import stat
from pathlib import Path

import fleet_deploy_lock as fdl
import pytest


def test_lock_path_honors_override(tmp_path, monkeypatch):
    override = tmp_path / "custom.lock"
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(override))
    assert fdl.lock_path() == override


def test_second_acquire_raises_fleet_lock_held(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(tmp_path / "fleet-deploy.lock"))

    with fdl.fleet_lock("deploy_fleet.py s24"):
        with pytest.raises(fdl.FleetLockHeld) as exc_info:
            with fdl.fleet_lock("termux_pkg_nightly.py (whole fleet)"):
                pass

    holder = exc_info.value.holder
    assert holder["label"] == "deploy_fleet.py s24"
    assert holder["pid"] == os.getpid()
    assert "deploy_fleet.py s24" in str(exc_info.value)


def test_lock_released_after_context_exits(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(tmp_path / "fleet-deploy.lock"))

    with fdl.fleet_lock("first run"):
        pass

    # A prior holder that has exited must not block the next one.
    with fdl.fleet_lock("second run"):
        pass


def test_lock_released_even_on_exception(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(tmp_path / "fleet-deploy.lock"))

    with pytest.raises(ValueError):
        with fdl.fleet_lock("first run"):
            raise ValueError("boom")

    with fdl.fleet_lock("second run"):
        pass


def test_format_holder_handles_missing_fields():
    assert fdl.format_holder({}) == "? (pid ?, started ?)"


def test_lock_file_and_new_parent_dir_permissions(tmp_path, monkeypatch):
    lock_dir = tmp_path / "locks"
    lock_file = lock_dir / "fleet-deploy.lock"
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(lock_file))

    with fdl.fleet_lock("perms-check"):
        assert stat.S_IMODE(lock_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600

    # Pre-existing overly permissive lock file must be tightened to 0o600.
    os.chmod(lock_file, 0o644)
    with fdl.fleet_lock("tighten-perms"):
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600


def test_symlink_lock_path_refused(tmp_path, monkeypatch):
    target = tmp_path / "target.txt"
    target.write_text("untouched", encoding="utf-8")
    link = tmp_path / "fleet-deploy.lock"
    link.symlink_to(target)
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(link))

    with pytest.raises(OSError) as exc_info:
        with fdl.fleet_lock("symlink-check"):
            pass

    assert exc_info.value.errno == errno.ELOOP
    assert target.read_text(encoding="utf-8") == "untouched"


def test_format_holder_sanitizes_ansi_and_controls():
    holder = {
        "label": "\x1b]0;window-title\x07\x1b[31mdeploy\x1b[0m\r\nfleet\t\x7f",
        "pid": "\x1b]8;;https://example.invalid\x1b\\1234\x1b]8;;\x1b\\",
        "started_at": "\x1b[32m\x00\x1f\r\n\x7f",
    }
    assert fdl.format_holder(holder) == "deploy  fleet (pid 1234, started ?)"


def test_read_holder_edge_cases(tmp_path, monkeypatch):
    oversize_path = tmp_path / "oversize.lock"
    oversize_path.write_text(json.dumps({"label": "x" * (fdl._MAX_HOLDER_BYTES + 100)}), encoding="utf-8")
    with open(oversize_path, "r+", encoding="utf-8", errors="replace") as fd:
        assert fdl._read_holder(fd) == {}

    invalid_utf8_path = tmp_path / "invalid-utf8.lock"
    invalid_utf8_path.write_bytes(b"\xff\xfe\x80invalid")
    with open(invalid_utf8_path, "r+", encoding="utf-8", errors="replace") as fd:
        assert fdl._read_holder(fd) == {}

    array_path = tmp_path / "array.lock"
    array_path.write_text('["not", "a", "dict"]', encoding="utf-8")
    with open(array_path, "r+", encoding="utf-8", errors="replace") as fd:
        assert fdl._read_holder(fd) == {}

    valid_path = tmp_path / "valid.lock"
    valid_path.write_text('{"label": "ok"}', encoding="utf-8")

    def _raise_recursion(_text):
        raise RecursionError("too deeply nested")

    monkeypatch.setattr(fdl.json, "loads", _raise_recursion)
    with open(valid_path, "r+", encoding="utf-8", errors="replace") as fd:
        assert fdl._read_holder(fd) == {}


def test_unexpected_flock_oserror_reraises(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(tmp_path / "fleet-deploy.lock"))

    def _raise_ebadf(_fd, _op):
        raise OSError(errno.EBADF, "bad file descriptor")

    monkeypatch.setattr(fdl.fcntl, "flock", _raise_ebadf)

    with pytest.raises(OSError) as exc_info:
        with fdl.fleet_lock("bad-fd"):
            pass

    assert not isinstance(exc_info.value, fdl.FleetLockHeld)
    assert exc_info.value.errno == errno.EBADF


@pytest.mark.parametrize("fail_step", ["fchmod", "fdopen"])
def test_setup_failure_closes_raw_fd(tmp_path, monkeypatch, fail_step):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(tmp_path / "fleet-deploy.lock"))
    opened_fds: list[int] = []
    closed_fds: list[int] = []
    real_open = os.open
    real_close = os.close

    def _spy_open(path, flags, mode=0o777):
        fd = real_open(path, flags, mode)
        opened_fds.append(fd)
        return fd

    def _spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def _fail(*_args, **_kwargs):
        raise OSError(errno.EPERM, f"{fail_step} failed")

    monkeypatch.setattr(fdl.os, "open", _spy_open)
    monkeypatch.setattr(fdl.os, "close", _spy_close)
    monkeypatch.setattr(fdl.os, fail_step, _fail)

    with pytest.raises(OSError, match=f"{fail_step} failed"):
        with fdl.fleet_lock("setup-fail"):
            pass

    assert len(opened_fds) == 1
    assert opened_fds[0] in closed_fds


def test_lock_path_handles_expanduser_runtime_error(monkeypatch):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", "~/custom/fleet-deploy.lock")

    def _raise_runtime_error(self):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "expanduser", _raise_runtime_error)
    assert fdl.lock_path() == Path("~/custom/fleet-deploy.lock")


def test_unlock_oserror_does_not_mask_body_exception(tmp_path, monkeypatch):
    monkeypatch.setenv("STAYTURGID_FLEET_LOCK_PATH", str(tmp_path / "fleet-deploy.lock"))
    real_flock = fdl.fcntl.flock

    def _fail_unlock(fd, op):
        if op == fdl.fcntl.LOCK_UN:
            raise OSError(errno.EIO, "unlock failed")
        return real_flock(fd, op)

    monkeypatch.setattr(fdl.fcntl, "flock", _fail_unlock)

    with pytest.raises(ValueError, match="body boom"):
        with fdl.fleet_lock("unlock-fail"):
            raise ValueError("body boom")

    monkeypatch.setattr(fdl.fcntl, "flock", real_flock)
    with fdl.fleet_lock("after-unlock-fail"):
        pass
