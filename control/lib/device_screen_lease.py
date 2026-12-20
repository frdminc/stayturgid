#!/usr/bin/env python3
"""Cross-project device screen-control lease (DSCL v1).

Shared Mac-side registry so multiple agents/projects (stayturgid and others)
do not fight over the same phone glass.

Canonical store (vendor-neutral — not stayturgid-specific)::

  ~/.local/state/device-screen-control/leases/<device_key>.json

Override root with env ``DEVICE_SCREEN_CONTROL_DIR``.

See docs/modules/screen-control-lease.md for the full protocol and the
interop prompt for other projects.
"""

from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import socket
import stat
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA = "device-screen-control-lease/v1"
DEFAULT_TTL_SEC = 1800
DEFAULT_PROJECT = "stayturgid"

# Heartbeat / soft-stale: holders should refresh at least this often while
# actively controlling. Readers treat expires_at as hard deadline.
DEFAULT_HEARTBEAT_SEC = 60

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MAX_LEASE_BYTES = 1_048_576
_MAX_TIMEOUT_S = 86400.0


def _has_ctrl(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _sanitize(value: object) -> str:
    text = str(value)
    return "".join("?" if (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F) else ch for ch in text)


def _finite_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        num = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return num


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float: {token}")
    return value


def _strict_json_loads(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError):
        return None


def _safe_home() -> Path | None:
    raw = os.environ.get("HOME", "")
    if _has_ctrl(raw):
        return None
    home = raw.strip()
    if not home:
        return None
    path = Path(home)
    if not path.is_absolute():
        return None
    return path


def _coerce_dir_path(raw: str) -> Path:
    if not isinstance(raw, str) or _has_ctrl(raw):
        raise ValueError("directory path contains invalid characters")
    text = raw.strip()
    if not text:
        raise ValueError("directory path must not be empty")
    if text == "~":
        home = _safe_home()
        if home is None:
            raise ValueError("HOME is unset, blank, or invalid")
        return home
    if text.startswith("~/"):
        if text.startswith("~//"):
            raise ValueError("tilde path must not override root directory")
        home = _safe_home()
        if home is None:
            raise ValueError("HOME is unset, blank, or invalid")
        return home / text[2:]
    if text.startswith("~"):
        raise ValueError("unsupported tilde user path")
    return Path(text)


class LeaseConflict(RuntimeError):
    """Another project/session holds an active lease for this device."""

    def __init__(self, message: str, lease: dict[str, Any] | None = None):
        super().__init__(message)
        raw: Any = lease
        self.lease: dict[str, Any] = raw if isinstance(raw, dict) else {}


def lease_root() -> Path:
    raw_override = os.environ.get("DEVICE_SCREEN_CONTROL_DIR")
    if raw_override is not None:
        if _has_ctrl(raw_override):
            raise ValueError("DEVICE_SCREEN_CONTROL_DIR contains control characters")
        if raw_override.strip():
            return _coerce_dir_path(raw_override)
    raw_xdg = os.environ.get("XDG_STATE_HOME")
    if raw_xdg is not None:
        if _has_ctrl(raw_xdg):
            raise ValueError("XDG_STATE_HOME contains control characters")
        if raw_xdg.strip():
            return _coerce_dir_path(raw_xdg) / "device-screen-control"
    home = _safe_home()
    if home is None:
        raise ValueError("HOME is unset, blank, or invalid")
    return home / ".local" / "state" / "device-screen-control"


def leases_dir() -> Path:
    return lease_root() / "leases"


def _now() -> float:
    return time.time()


def _iso(ts: float | None = None) -> str:
    t = _now() if ts is None else ts
    num = _finite_number(t)
    if num is None:
        raise ValueError(f"invalid timestamp: {t!r}")
    try:
        return datetime.fromtimestamp(num, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"timestamp out of range: {t!r}") from exc


def _parse_iso(s: str | None) -> float | None:
    if not isinstance(s, str) or _has_ctrl(s):
        return None
    raw = s.strip()
    if not raw:
        return None
    try:
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    return ts if math.isfinite(ts) else None


def device_key(device: str) -> str:
    """Filesystem-safe primary key for a device alias/serial."""
    if not isinstance(device, str):
        raise ValueError("device key must be a string")
    if _has_ctrl(device):
        raise ValueError("device key contains control characters")
    raw = device.strip().lower()
    if not raw:
        raise ValueError("device key must not be empty")
    if "/" in raw or "\\" in raw or raw in (".", "..") or ".." in raw:
        raise ValueError("device key must not contain path separators or traversal segments")
    out = []
    for ch in raw:
        if ch.isalnum() or ch in ("-", "_", "."):
            out.append(ch)
        else:
            out.append("_")
    key = "".join(out).strip("._")
    if not key or key in (".", ".."):
        raise ValueError("device key must not be empty after normalization")
    return key[:120]


def lease_path(device: str) -> Path:
    return leases_dir() / ("%s.json" % device_key(device))


def project_id() -> str:
    return (
        os.environ.get("DEVICE_SCREEN_CONTROL_PROJECT")
        or os.environ.get("STAYTURGID_SCREEN_PROJECT")
        or DEFAULT_PROJECT
    ).strip() or DEFAULT_PROJECT


def agent_id(default: str = "Auto") -> str:
    return (
        os.environ.get("DEVICE_SCREEN_CONTROL_AGENT") or os.environ.get("STAYTURGID_AGENT") or default
    ).strip() or default


def force_acquire() -> bool:
    return os.environ.get("DEVICE_SCREEN_CONTROL_FORCE", "").lower() in (
        "1",
        "true",
        "yes",
    ) or os.environ.get("STAYTURGID_SCREEN_LEASE_FORCE", "").lower() in (
        "1",
        "true",
        "yes",
    )


def wait_sec() -> float:
    raw = os.environ.get("DEVICE_SCREEN_CONTROL_WAIT_SEC") or os.environ.get("STAYTURGID_SCREEN_LEASE_WAIT_SEC", "0")
    if _has_ctrl(raw):
        return 0.0
    stripped = raw.strip()
    if not stripped:
        return 0.0
    try:
        parsed = float(stripped)
    except (OverflowError, ValueError):
        return 0.0
    num = _finite_number(parsed)
    if num is None or num < 0.0 or num > _MAX_TIMEOUT_S:
        return 0.0
    return num


def _ensure_private_dir(directory: Path) -> None:
    missing: list[Path] = []
    cur = directory
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                raise
            missing.append(cur)
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink directory: {cur}")
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.ENOTDIR, f"not a directory: {cur}")
        break
    for part in reversed(missing):
        try:
            os.mkdir(part, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(part)
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, f"refusing symlink directory: {part}")
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.ENOTDIR, f"not a directory: {part}")
    st = os.lstat(directory)
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink directory: {directory}")
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"not a directory: {directory}")


def _validate_ttl(ttl_sec: object, *, now: float | None = None) -> int:
    num = _finite_number(ttl_sec)
    if num is None or num <= 0:
        raise ValueError(f"invalid ttl_sec: {ttl_sec!r}")
    ttl = int(num)
    if ttl <= 0:
        raise ValueError(f"invalid ttl_sec: {ttl_sec!r}")
    base = _now() if now is None else now
    _iso(base + ttl)
    return ttl


def _validate_wait(wait: object) -> float:
    num = _finite_number(wait)
    if num is None or num < 0.0 or num > _MAX_TIMEOUT_S:
        raise ValueError(f"invalid wait: {wait!r}")
    return num


def _read_json(path: Path) -> dict[str, Any] | None:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd: int | None = None
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_LEASE_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        limit = _MAX_LEASE_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_LEASE_BYTES:
            return None
        text = b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    data = _strict_json_loads(text)
    return data if isinstance(data, dict) else None


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    text = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    encoded = text.encode("utf-8")
    if len(encoded) > _MAX_LEASE_BYTES:
        raise ValueError(f"lease JSON exceeds {_MAX_LEASE_BYTES} bytes")
    _ensure_private_dir(path.parent)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, f"refusing to overwrite symlink: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing to overwrite non-regular file: {path}")
    tmp_name: str | None = None
    fd: int | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        os.fchmod(fd, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, f"short write to temporary lease file: {tmp_name}")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = None
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, f"refusing to overwrite symlink: {path}")
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"refusing to overwrite non-regular file: {path}")
        os.replace(tmp_name, path)
        tmp_name = None
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


@contextmanager
def _lease_lock() -> Iterator[None]:
    """Exclusive lock around lease check+write (cross-process TOCTOU guard)."""
    root = lease_root()
    _ensure_private_dir(root)
    lock_path = root / ".acquire.lock"
    flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(lock_path, flags, 0o600)
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"refusing non-regular lock file: {lock_path}")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        locked = True
        yield
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def is_active(lease: dict[str, Any] | None, *, now: float | None = None) -> bool:
    raw: Any = lease
    if not isinstance(raw, dict) or not raw:
        return False
    now_num = _finite_number(_now() if now is None else now)
    if now_num is None:
        return False
    exp = raw.get("expires_at")
    ts = _parse_iso(exp) if isinstance(exp, str) else None
    if ts is None:
        # fallback numeric expires (unix)
        ts = _finite_number(raw.get("expires"))
        if ts is None:
            return False
    return ts > now_num


def holder_project(lease: dict[str, Any]) -> str:
    raw: Any = lease
    if not isinstance(raw, dict):
        return ""
    raw_holder = raw.get("holder")
    h = raw_holder if isinstance(raw_holder, dict) else {}
    return str(h.get("project") or raw.get("project") or "").strip()


def holder_session(lease: dict[str, Any]) -> str:
    raw: Any = lease
    if not isinstance(raw, dict):
        return ""
    raw_holder = raw.get("holder")
    h = raw_holder if isinstance(raw_holder, dict) else {}
    return str(h.get("session_id") or raw.get("session_id") or "").strip()


def lease_device_ids(lease: dict[str, Any]) -> set[str]:
    raw_lease: Any = lease
    if not isinstance(raw_lease, dict):
        return set()
    ids: set[str] = set()
    d = raw_lease.get("device")
    if isinstance(d, str) and d.strip() and not _has_ctrl(d):
        try:
            ids.add(device_key(d))
            ids.add(d.strip().lower())
        except ValueError:
            pass
    raw = raw_lease.get("device_ids")
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and item.strip() and not _has_ctrl(item):
                try:
                    ids.add(device_key(item))
                    ids.add(item.strip().lower())
                except ValueError:
                    pass
    return ids


def load_lease(device: str) -> dict[str, Any] | None:
    """Load lease file for *device* key if present (may be expired)."""
    return _read_json(lease_path(device))


def list_leases(*, active_only: bool = True) -> list[dict[str, Any]]:
    root = leases_dir()
    try:
        st = os.lstat(root)
    except OSError:
        return []
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(root.glob("*.json")):
        data = _read_json(path)
        if not data:
            continue
        if active_only and not is_active(data):
            continue
        data = dict(data)
        data["_path"] = str(path)
        out.append(data)
    return out


def find_active_lease(*device_keys: str) -> dict[str, Any] | None:
    """Find any active lease matching any of the given aliases/serials."""
    keys: set[str] = set()
    for k in device_keys:
        if not isinstance(k, str) or not k.strip() or _has_ctrl(k):
            continue
        try:
            keys.add(device_key(k))
        except ValueError:
            continue
        keys.add(k.strip().lower())
    if not keys:
        return None
    for lease in list_leases(active_only=True):
        if lease_device_ids(lease) & keys:
            return lease
    return None


def format_holder(lease: dict[str, Any]) -> str:
    raw: Any = lease
    if not isinstance(raw, dict):
        return "project=? agent=?"
    raw_holder = raw.get("holder")
    h = raw_holder if isinstance(raw_holder, dict) else {}
    project = _sanitize(h.get("project") or raw.get("project") or "?")
    agent = _sanitize(h.get("agent") or raw.get("agent") or "?")
    purpose = _sanitize(raw.get("purpose") or "")
    exp = _sanitize(raw.get("expires_at") or "")
    bits = ["project=%s" % project, "agent=%s" % agent]
    if purpose:
        bits.append("purpose=%s" % purpose)
    if exp:
        bits.append("expires=%s" % exp)
    return " ".join(bits)


def build_lease(
    device: str,
    *,
    device_ids: list[str] | None = None,
    project: str | None = None,
    agent: str | None = None,
    purpose: str = "",
    session_id: str | None = None,
    ttl_sec: int = DEFAULT_TTL_SEC,
    pid: int | None = None,
) -> dict[str, Any]:
    now = _now()
    ttl = _validate_ttl(ttl_sec, now=now)
    device_key(device)
    ids = [device]
    if device_ids:
        ids.extend(device_ids)
    # de-dupe preserve order
    seen: set[str] = set()
    uniq: list[str] = []
    for i in ids:
        if not isinstance(i, str):
            raise ValueError("device id must be a string")
        if _has_ctrl(i):
            raise ValueError("device id contains control characters")
        s = i.strip()
        if not s:
            continue
        device_key(s)
        if s.lower() in seen:
            continue
        seen.add(s.lower())
        uniq.append(s)
    return {
        "schema": SCHEMA,
        "device": device,
        "device_ids": uniq,
        "holder": {
            "project": project or project_id(),
            "agent": agent or agent_id(),
            "session_id": session_id or str(uuid.uuid4()),
            "pid": int(pid if pid is not None else os.getpid()),
            "hostname": socket.gethostname(),
        },
        "purpose": purpose or "",
        "started_at": _iso(now),
        "heartbeat_at": _iso(now),
        "expires_at": _iso(now + ttl),
        "ttl_sec": ttl,
    }


def ours(lease: dict[str, Any], *, session_id: str | None = None) -> bool:
    raw: Any = lease
    if not isinstance(raw, dict):
        return False
    if holder_project(raw) != project_id():
        return False
    if session_id and holder_session(raw) and holder_session(raw) != session_id:
        return False
    return True


def acquire(
    device: str,
    *,
    device_ids: list[str] | None = None,
    purpose: str = "",
    agent: str | None = None,
    project: str | None = None,
    ttl_sec: int = DEFAULT_TTL_SEC,
    session_id: str | None = None,
    wait: float | None = None,
    force: bool | None = None,
) -> dict[str, Any]:
    """Acquire or renew a lease. Raises LeaseConflict if another holder is active.

    May write when free, when renewing the same session_id, when the same
    process (pid) already holds the lease, or when ``force`` is true.
    Same project with a *different* session does **not** silent-takeover —
    wait until free or use force. Cross-project: same (block / wait / force).
    Check+write runs under an exclusive flock to avoid TOCTOU races.
    """
    device_key(device)
    if device_ids:
        for alt in device_ids:
            if not isinstance(alt, str):
                raise ValueError("device id must be a string")
            if _has_ctrl(alt):
                raise ValueError("device id contains control characters")
            if alt.strip():
                device_key(alt)
    now = _now()
    ttl = _validate_ttl(ttl_sec, now=now)
    force = force_acquire() if force is None else bool(force)
    wait_val = wait_sec() if wait is None else _validate_wait(wait)
    deadline = now + wait_val
    keys = [device] + list(device_ids or [])
    sid = session_id or str(uuid.uuid4())
    proj = project or project_id()

    while True:
        with _lease_lock():
            existing = find_active_lease(*keys)
            can_write = existing is None
            if not can_write:
                assert existing is not None  # can_write is False only when existing was found
                raw_holder = existing.get("holder")
                existing_holder = raw_holder if isinstance(raw_holder, dict) else {}
                holder_pid = existing_holder.get("pid")
                same_pid = (
                    isinstance(holder_pid, int) and not isinstance(holder_pid, bool) and holder_pid == os.getpid()
                )
                if ours(existing, session_id=None) and (holder_session(existing) == sid or same_pid):
                    can_write = True
            if not can_write and force:
                can_write = True
            if can_write:
                lease = build_lease(
                    device,
                    device_ids=device_ids,
                    project=proj,
                    agent=agent,
                    purpose=purpose,
                    session_id=sid,
                    ttl_sec=ttl,
                )
                _write_lease_all_keys(lease, primary_device=device)
                return lease
            remaining = deadline - _now()
            if remaining <= 0:
                assert existing is not None  # can_write is still False here => existing was found
                raise LeaseConflict(
                    "device %s held by another controller: %s" % (_sanitize(device), format_holder(existing)),
                    lease=existing,
                )
        # Sleep outside the lock so other waiters / holders can progress.
        time.sleep(min(2.0, remaining))


def _write_lease_all_keys(
    lease: dict[str, Any],
    *,
    primary_device: str | None = None,
) -> None:
    """Atomic-write lease under primary key, device_ids aliases, and optional _path."""
    clean = {k: v for k, v in lease.items() if not k.startswith("_")}
    written: set[Path] = set()
    keys: list[str] = []
    if primary_device:
        keys.append(primary_device)
    dev = lease.get("device")
    if dev:
        keys.append(str(dev))
    raw_ids = lease.get("device_ids")
    if isinstance(raw_ids, list):
        for alt in raw_ids:
            if alt:
                keys.append(str(alt))
    for key in keys:
        path = lease_path(key)
        if path in written:
            continue
        written.add(path)
        _write_json_atomic(path, clean)
    extra = lease.get("_path")
    if isinstance(extra, str) and extra:
        path = Path(extra)
        if path not in written:
            _write_json_atomic(path, clean)


def heartbeat(
    device: str,
    *,
    session_id: str | None = None,
    ttl_sec: int | None = None,
) -> dict[str, Any] | None:
    """Extend expires_at if we own the lease. Returns updated lease or None.

    Refreshes every alias file written at acquire (not only the discovered path),
    so multi-key leases cannot leave a stale expires_at on a serial/IP alias.
    """
    device_key(device)
    ttl_override = _validate_ttl(ttl_sec, now=_now()) if ttl_sec is not None else None
    with _lease_lock():
        lease = find_active_lease(device)
        if not lease or not ours(lease):
            return None
        if session_id and holder_session(lease) and holder_session(lease) != session_id:
            return None
        now = _now()
        if ttl_override is not None:
            ttl = ttl_override
            expires_at = _iso(now + ttl)
        else:
            stored_ttl = _finite_number(lease.get("ttl_sec"))
            ttl = int(stored_ttl) if stored_ttl is not None and int(stored_ttl) > 0 else DEFAULT_TTL_SEC
            try:
                expires_at = _iso(now + ttl)
            except ValueError:
                ttl = DEFAULT_TTL_SEC
                expires_at = _iso(now + ttl)
        lease["heartbeat_at"] = _iso(now)
        lease["expires_at"] = expires_at
        _write_lease_all_keys(lease, primary_device=device)
        return {k: v for k, v in lease.items() if not k.startswith("_")}


def release(
    device: str,
    *,
    session_id: str | None = None,
    force: bool = False,
) -> bool:
    """Clear lease if we own it (or force). Returns True if a file was removed."""
    primary_key = device_key(device)
    with _lease_lock():
        removed = False
        want = {primary_key, device.strip().lower()}
        targets: list[Path] = [lease_path(device)]
        for lease in list_leases(active_only=False):
            ids = lease_device_ids(lease)
            if not (ids & want):
                continue
            if not force and not ours(lease):
                continue
            if not force and session_id and holder_session(lease) and holder_session(lease) != session_id:
                continue
            raw_path = lease.get("_path")
            p = Path(raw_path) if isinstance(raw_path, str) and raw_path else lease_path(device)
            if p not in targets:
                targets.append(p)
            raw_ids = lease.get("device_ids")
            if isinstance(raw_ids, list):
                for alt in raw_ids:
                    if not isinstance(alt, str) or not alt.strip():
                        continue
                    try:
                        ap = lease_path(alt)
                    except ValueError:
                        continue
                    if ap not in targets:
                        targets.append(ap)
        for p in targets:
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            try:
                data = _read_json(p)
                if data is None and not force:
                    continue
                if data is not None and not force and not ours(data):
                    continue
                if (
                    data is not None
                    and not force
                    and session_id
                    and holder_session(data)
                    and holder_session(data) != session_id
                ):
                    continue
                p.unlink()
                removed = True
            except OSError:
                pass
        return removed


def status_lines(device: str | None = None) -> list[str]:
    lines: list[str] = []
    if device:
        display = _sanitize(device)
        lease = find_active_lease(device)
        if not lease:
            lines.append("%s: free (no active lease)" % display)
            return lines
        lines.append("%s: HELD %s" % (display, format_holder(lease)))
        return lines
    active = list_leases(active_only=True)
    if not active:
        lines.append("no active device screen-control leases")
        return lines
    for lease in active:
        d = _sanitize(lease.get("device") or "?")
        lines.append("%s: HELD %s" % (d, format_holder(lease)))
    return lines
