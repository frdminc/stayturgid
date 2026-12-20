#!/usr/bin/env python3
"""Shared cross-process lock guarding fleet-touching Mac-side scripts.

``deploy_fleet.py`` and ``termux_pkg_nightly.py`` both drive ansible-playbook
against the same devices over adb/ssh. Nothing previously stopped two
invocations — two manual deploys, or a manual deploy colliding with the
nightly package-upgrade launchd job — from running concurrently against the
same devices, risking corrupted partial writes or conflicting
package-manager state on-device (stayturgid issue #58).

This is a single non-blocking flock, not a queue: a second invocation fails
fast with a clear "already running" message rather than waiting or silently
racing. Scripts that already guard themselves against their own concurrent
runs (``adb_reconnect.py``'s per-device flock, the on-device
``stayturgid_repair.py`` lock) are unaffected — this only coordinates the
Mac-side entry points against each other.

Store: ``~/.config/stayturgid/locks/fleet-deploy.lock`` (override with
``STAYTURGID_FLEET_LOCK_PATH``).
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

_MAX_HOLDER_BYTES = 65536
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_text(value: Any) -> str:
    if value is None:
        return "?"
    text = _ANSI_RE.sub("", str(value))
    text = _CTRL_RE.sub(" ", text).strip()
    return text or "?"


class FleetLockHeld(RuntimeError):
    """Another fleet-touching script already holds the lock."""

    def __init__(self, message: str, holder: dict[str, Any] | None = None):
        super().__init__(message)
        self.holder = holder or {}


def lock_path() -> Path:
    override = os.environ.get("STAYTURGID_FLEET_LOCK_PATH", "").strip()
    if override:
        try:
            return Path(override).expanduser()
        except RuntimeError:
            return Path(override)
    return Path.home() / ".config" / "stayturgid" / "locks" / "fleet-deploy.lock"


def _read_holder(fd) -> dict[str, Any]:
    try:
        fd.seek(0)
        data = json.loads(fd.read(_MAX_HOLDER_BYTES) or "{}")
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def format_holder(holder: dict[str, Any]) -> str:
    label = _sanitize_text(holder.get("label"))
    pid = _sanitize_text(holder.get("pid"))
    started = _sanitize_text(holder.get("started_at"))
    return "%s (pid %s, started %s)" % (label, pid, started)


@contextmanager
def fleet_lock(label: str) -> Iterator[None]:
    """Non-blocking exclusive lock; raises FleetLockHeld if already taken.

    *label* identifies the caller in the failure message shown to whoever
    hits the conflict, e.g. ``"deploy_fleet.py s24"``.
    """
    path = lock_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    raw_fd = os.open(path, flags, 0o600)
    fd_owned = True
    try:
        os.fchmod(raw_fd, 0o600)
        fd = os.fdopen(raw_fd, "r+", encoding="utf-8", errors="replace")
        fd_owned = False
    except BaseException:
        if fd_owned:
            try:
                os.close(raw_fd)
            except OSError:
                pass
        raise
    try:
        try:
            fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if not (isinstance(exc, BlockingIOError) or exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES)):
                raise
            holder = _read_holder(fd)
            raise FleetLockHeld(
                "another fleet-touching script is already running: %s" % format_holder(holder),
                holder=holder,
            ) from None
        fd.seek(0)
        fd.truncate()
        json.dump(
            {
                "label": label,
                "pid": os.getpid(),
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            },
            fd,
            ensure_ascii=True,
        )
        fd.flush()
        os.fsync(fd.fileno())
        try:
            yield
        finally:
            try:
                fcntl.flock(fd.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        fd.close()
