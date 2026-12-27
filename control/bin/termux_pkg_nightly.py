#!/usr/bin/env python3
"""Run fleet-wide Termux pkg update/upgrade via Ansible (nightly launchd entry).

Standard Termux package maintenance is ``pkg update`` + ``pkg upgrade -y``
(apt under the hood). This wrapper invokes the same
``stayturgid.termux.termux_pkg`` path used at deploy time (mirror pin +
``apt-get full-upgrade`` / ``pkg upgrade``), over SSH to every inventory host.

Usage:
  python3 control/bin/termux_pkg_nightly.py
  python3 control/bin/termux_pkg_nightly.py --limit oneui-device
  CHECK=1 python3 control/bin/termux_pkg_nightly.py   # ansible --check

Logs: ~/.config/stayturgid/logs/termux-pkg-nightly.log
Telemetry (#310): one ``termux_pkg_error`` record per failed or unreachable
host in ~/.config/stayturgid/stats/termux_pkg.jsonl (Vector -> OpenObserve
stream ``termux_pkg``), and a Hermes notice when the set of failing hosts
changes. The playbook runs with ``ignore_unreachable``, so an offline phone
leaves ansible at rc=0; it is found in the output instead. A run that fails
before any host reports (rc != 0, no host lines) sends a run-level notice
instead, once per distinct failure. Only whole-fleet, non-check runs notify
or touch the notice state: a ``--limit``/``HOSTS=`` run says nothing about
the hosts it skipped. The state records a notice only after Hermes accepted
it, so a gateway outage retries on the next run instead of losing the alert.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control.lib import hermes_notify
from control.lib.ansible_context import AnsibleConfigError, require_inventory, resolve_ansible_context, resolved_env
from control.lib.diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
from control.lib.fleet_deploy_lock import FleetLockHeld, fleet_lock
from control.lib.secretspec_exec import BoundaryUnavailable, secretspec_run
from control.lib.stats import record_termux_pkg_error, record_termux_pkg_result, record_termux_pkg_run

PLAYBOOK = REPO_ROOT / "ansible" / "playbooks" / "fleet" / "termux-pkg-upgrade.yml"
CHECK_UPDATES = REPO_ROOT / "control" / "bin" / "check_termux_pkg_updates.py"
LOG_DIR = Path.home() / ".config" / "stayturgid" / "logs"
LOG = LOG_DIR / "termux-pkg-nightly.log"
MAX_LOG_LINES = 4000
# Last notified per-host failure set (and run-level failure, if any), so Hermes
# hears about a change (a new failure, a different one, or recovery), not the
# same offline phone nightly.
STATE_PATH = Path.home() / ".local" / "state" / "stayturgid" / "termux-pkg-nightly.json"

# Bounds for safe file reads, JSON pre-parse gates, and subprocess capture.
_MAX_LOG_BYTES = 8 * 1024 * 1024
_MAX_STATE_BYTES = 256 * 1024
_MAX_RESULT_BYTES = 256 * 1024
_MAX_RESULT_FILES = 256
_MAX_JSON_DEPTH = 32
_MAX_JSON_NODES = 10_000
_MAX_PACKAGES_PER_HOST = 5000
_MAX_STDOUT_BYTES = 8 * 1024 * 1024
_MAX_STDERR_BYTES = 2 * 1024 * 1024
_MAX_PATH_LEN = 4096
_MAX_TIMEOUT_SEC = 86_400
_READ_CHUNK_BYTES = 65_536
_TERM_GRACE_SEC = 2.0
_REAP_TIMEOUT_SEC = 2.0

_IGNORABLE_DIR_FSYNC_ERRNOS: frozenset[int] = frozenset(
    code
    for name in ("EINVAL", "EROFS", "EBADF", "ENOTSUP", "EOPNOTSUPP")
    if isinstance(code := getattr(errno, name, None), int)
)

_FORBIDDEN_UNICODE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_HOST_ITEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$")
_PACKAGE_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$")
_TIMEOUT_RE = re.compile(r"^[0-9]{1,6}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

_ALLOWED_ENV_KEYS = frozenset(
    (
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LC_COLLATE",
        "LC_NUMERIC",
        "LC_TIME",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "OBJC_DISABLE_INITIALIZE_FORK_SAFETY",
        "STAYTURGID_ROOT",
        "STAYTURGID_SITE_DIR",
        "STAYTURGID_DEVICES_CONF",
        "STAYTURGID_FLEET_LOCK_PATH",
        "STAYTURGID_SKIP_FRESHNESS_CHECK",
        "STAYTURGID_SECRETSPEC_DIRECT",
        "STAYTURGID_TERMUX_PKG_TIMEOUT",
        "STAYTURGID_TERMUX_PKG_CHECK_TIMEOUT",
        "TENDCF_SITE",
        "OPS_ROOT",
        "HOSTS",
        "CHECK",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NO_PROXY",
        "no_proxy",
        "PYTHONUNBUFFERED",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "CI",
        "ANSIBLE_CONFIG",
        "ANSIBLE_ROLES_PATH",
        "ANSIBLE_COLLECTIONS_PATH",
        "ANSIBLE_CALLBACKS_ENABLED",
        "ANSIBLE_GATHERING",
        "ANSIBLE_HOST_KEY_CHECKING",
        "ANSIBLE_LOCAL_TEMP",
        "ANSIBLE_REMOTE_TEMP",
        "ANSIBLE_INVENTORY",
        "ANSIBLE_SSH_ARGS",
        "ANSIBLE_SSH_COMMON_ARGS",
        "ANSIBLE_SSH_CONTROL_PATH",
        "ANSIBLE_SSH_CONTROL_PATH_DIR",
        "ANSIBLE_PRIVATE_KEY_FILE",
        "ANSIBLE_REMOTE_USER",
        "ANSIBLE_VERBOSITY",
        "ANSIBLE_NOCOLOR",
        "ANSIBLE_FORCE_COLOR",
        "ANSIBLE_STDOUT_CALLBACK",
        "ANSIBLE_PIPELINING",
        "ANSIBLE_TIMEOUT",
        "ANSIBLE_FORKS",
        "ANSIBLE_LOG_PATH",
        "ANSIBLE_PERSISTENT_CONNECT_TIMEOUT",
        "ANSIBLE_PERSISTENT_COMMAND_TIMEOUT",
    )
)

# `fatal: [s24]: UNREACHABLE! => {...}` / `fatal: [s24]: FAILED! => {...}`.
_FATAL_RE = re.compile(r"^fatal: \[([^\]\s]+)\]: (UNREACHABLE|FAILED)! => (.*)$")
# `fatal: [s24 -> localhost]: ...` is the delegated telemetry write, the only
# delegated task in the playbook: it says nothing about the upgrade on s24 and
# must not page as a failed or unreachable host.
_DELEGATED_FATAL_RE = re.compile(r"^fatal: \[([^\]\s]+) -> [^\]]+\]: ")
# `s24                        : ok=5    changed=1    unreachable=0    failed=1 ...`
_RECAP_RE = re.compile(r"^(\S+)\s+:\s+ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)")
_MAX_ERROR_CHARS = 500
STALE_INDEX_ERROR = "pkg update failed; upgraded against cached indexes (mirror unreachable or dead?)"


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_PARSE_RE = re.compile(
    r"\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|(?=\x1b|\r|\n|$))"
    r"|\x1b[PX^_][^\x1b\r\n]*(?:\x1b\\|(?=\x1b|\r|\n|$))"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)


class _CachedFinder:
    """Cache next occurrence per needle so forward scans stay strictly O(N)."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._cache: dict[str, int] = {}

    def find(self, needle: str, start: int) -> int:
        pos = self._cache.get(needle)
        if pos == -1:
            return -1
        if pos is None or pos < start:
            pos = self._text.find(needle, start)
            self._cache[needle] = pos
        return pos


def _has_forbidden_chars(value: str, *, allow_newlines: bool = False) -> bool:
    if "\x00" in value:
        return True
    if "\x1b" in value:
        return True
    for ch in value:
        if allow_newlines and ch in ("\n", "\r", "\t"):
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _validate_exact_str(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int = _MAX_PATH_LEN,
) -> str:
    if not isinstance(value, str) or type(value) is not str:
        raise ValueError(f"{label} must be an exact str")
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds max length {max_len}")
    if not allow_empty and not value:
        raise ValueError(f"{label} must not be empty")
    if _has_forbidden_chars(value):
        raise ValueError(f"{label} contains forbidden control or format characters")
    return value


def _validate_home(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    raw = env.get("HOME")
    home = _validate_exact_str(raw, "HOME", allow_empty=False, max_len=_MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    path = Path(home)
    if ".." in path.parts:
        raise ValueError("HOME must not contain path traversal segments")
    return path


def _validate_path(path: Path, label: str, *, require_abs: bool = True) -> Path:
    raw = str(path)
    _validate_exact_str(raw, label, allow_empty=False, max_len=_MAX_PATH_LEN)
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{label} must be an absolute path")
    if ".." in path.parts:
        raise ValueError(f"{label} must not contain path traversal segments")
    return path


def _validate_host(value: object, label: str = "host") -> str:
    host = _validate_exact_str(value, label, allow_empty=False, max_len=128)
    if host.startswith("-") or ".." in host or "/" in host or "\\" in host:
        raise ValueError(f"{label} is not a valid host identifier")
    if not _HOST_ITEM_RE.match(host):
        raise ValueError(f"{label} contains invalid characters")
    return host


def _is_valid_host(value: object) -> bool:
    try:
        _validate_host(value)
    except ValueError:
        return False
    return True


def _validate_limit(value: object, label: str = "--limit") -> str:
    raw = _validate_exact_str(value, label, allow_empty=False, max_len=2048)
    items = raw.split(",")
    validated: list[str] = []
    for item in items:
        validated.append(_validate_host(item, label=label))
    return ",".join(validated)


def _validate_limit_env(value: object) -> str | None:
    raw = _validate_exact_str(value, "HOSTS", allow_empty=True, max_len=2048)
    parts = [part for part in raw.replace(",", " ").split() if part]
    if not parts:
        return None
    return ",".join(_validate_host(part, label="HOSTS") for part in parts)


def _validate_package_name(value: object) -> str:
    pkg = _validate_exact_str(value, "package", allow_empty=False, max_len=128)
    if pkg.startswith("-") or ".." in pkg or "/" in pkg or "\\" in pkg:
        raise ValueError("package name contains forbidden prefix or traversal")
    if not _PACKAGE_NAME_RE.match(pkg):
        raise ValueError("package name contains invalid characters")
    return pkg


def _validate_package_entry(value: object) -> str:
    entry = _validate_exact_str(value, "upgraded_package", allow_empty=False, max_len=256)
    if entry.startswith("-") or ".." in entry or "/" in entry or "\\" in entry:
        raise ValueError("package entry contains forbidden prefix or traversal")
    parts = entry.split(" ")
    if len(parts) == 1:
        return _validate_package_name(parts[0])
    if len(parts) == 2:
        name = _validate_package_name(parts[0])
        ver = parts[1]
        if ver.startswith("-") or ".." in ver or not _PACKAGE_VER_RE.match(ver):
            raise ValueError("package version contains invalid characters")
        return f"{name} {ver}"
    raise ValueError("package entry has unexpected format")


def _parse_timeout_env(name: str, default: int, *, minimum: int = 1, maximum: int = _MAX_TIMEOUT_SEC) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    text = _validate_exact_str(raw, name, allow_empty=False, max_len=16)
    if not _TIMEOUT_RE.match(text):
        raise ValueError(f"{name} must be a positive integer")
    value = int(text)
    if value < minimum or value > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _build_subprocess_env(environ: Mapping[str, str], *, extra_path_prefix: str = "") -> dict[str, str]:
    safe: dict[str, str] = {}
    for key, val in environ.items():
        if not isinstance(key, str) or type(key) is not str:
            continue
        if not isinstance(val, str) or type(val) is not str:
            continue
        if key not in _ALLOWED_ENV_KEYS or not _ENV_KEY_RE.match(key):
            continue
        if _has_forbidden_chars(key) or _has_forbidden_chars(val):
            continue
        if key == "HOME" and (not val or not os.path.isabs(val) or ".." in Path(val).parts):
            continue
        safe[key] = val
    if extra_path_prefix:
        base_path = safe.get("PATH", "/usr/bin:/bin")
        if not base_path.startswith(extra_path_prefix + ":"):
            safe["PATH"] = f"{extra_path_prefix}:{base_path}"
    return safe


def _strip_ansi_for_parse(text: str) -> str:
    """Strip terminal escape sequences before line-based Ansible output parsing."""
    if "\x1b" not in text and "\x9b" not in text:
        return text
    return _ANSI_PARSE_RE.sub("", text)


def _sanitize_text(text: object, *, preserve_newlines: bool = True, max_len: int | None = None) -> str:
    """Delegate diagnostic redaction and sanitization to control/lib/diag_redact.py."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=not preserve_newlines)


def _safe_read_bytes(
    path: Path,
    *,
    max_bytes: int,
    dir_fd: int | None = None,
    name: str | None = None,
) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    target: str | Path = name if dir_fd is not None and name is not None else path
    fd = os.open(target, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds max size ({max_bytes} bytes): {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds max size ({max_bytes} bytes): {path.name}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safe_read_text(
    path: Path,
    *,
    max_bytes: int,
    dir_fd: int | None = None,
    name: str | None = None,
) -> str:
    data = _safe_read_bytes(path, max_bytes=max_bytes, dir_fd=dir_fd, name=name)
    return data.decode("utf-8", errors="strict")


class _BoundedTailBuffer:
    """Keep the trailing ``max_bytes`` of a byte stream while tracking truncation."""

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max(0, max_bytes)
        self._chunks: deque[bytes] = deque()
        self._size = 0
        self.truncated = False

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        if self._max_bytes <= 0:
            self.truncated = True
            return
        if len(chunk) >= self._max_bytes:
            if len(chunk) > self._max_bytes or self._size > 0:
                self.truncated = True
            self._chunks.clear()
            self._chunks.append(chunk[-self._max_bytes :])
            self._size = self._max_bytes
            return
        self._chunks.append(chunk)
        self._size += len(chunk)
        if self._size > self._max_bytes:
            self.truncated = True
            excess = self._size - self._max_bytes
            while excess > 0 and self._chunks:
                head = self._chunks[0]
                if len(head) <= excess:
                    self._chunks.popleft()
                    excess -= len(head)
                    self._size -= len(head)
                else:
                    self._chunks[0] = head[excess:]
                    self._size -= excess
                    excess = 0

    def to_bytes(self) -> bytes:
        return b"".join(self._chunks)


def _safe_read_tail_bytes(path: Path, *, max_bytes: int) -> tuple[bytes, bool]:
    """Read up to the trailing ``max_bytes`` of a regular file without following symlinks."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    _validate_path(path, "log path", require_abs=True)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if st.st_size > max_bytes:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = max_bytes
            while remaining > 0:
                chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks), True
        buf = _BoundedTailBuffer(max_bytes)
        read_limit = max_bytes + 1
        total_read = 0
        while total_read < read_limit:
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, read_limit - total_read))
            if not chunk:
                break
            buf.append(chunk)
            total_read += len(chunk)
        return buf.to_bytes(), buf.truncated
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write returned zero bytes")
        written += n


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(directory, flags)
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORABLE_DIR_FSYNC_ERRNOS:
                raise
    finally:
        os.close(dir_fd)


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    _validate_path(path, "output path", require_abs=True)
    data = content.encode("utf-8", errors="strict")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    replaced = False
    try:
        os.fchmod(fd, mode)
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, path)
        replaced = True
        _fsync_dir(path.parent)
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _safe_append_line(path: Path, line: str, *, mode: int = 0o600) -> None:
    _validate_path(path, "log path", require_abs=True)
    data = line.encode("utf-8", errors="strict")
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | os.O_CREAT
        | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        _write_all(fd, data)
    finally:
        os.close(fd)


def _precheck_json_structure(raw: str, *, max_bytes: int, max_depth: int, max_nodes: int) -> None:
    if not isinstance(raw, str) or type(raw) is not str:
        raise ValueError("JSON payload must be an exact str")
    if len(raw) > max_bytes:
        raise ValueError(f"JSON payload exceeds max size ({max_bytes} bytes)")
    if len(raw.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON payload exceeds max size ({max_bytes} bytes)")
    depth = 0
    nodes = 0
    n = len(raw)
    i = 0
    finder = _CachedFinder(raw)
    while i < n:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds limit ({max_nodes})")
            j = i + 1
            while j < n:
                nxt_q = finder.find('"', j)
                if nxt_q == -1:
                    raise ValueError("unterminated JSON string")
                nxt_bs = finder.find("\\", j)
                if nxt_bs == -1 or nxt_bs > nxt_q:
                    i = nxt_q + 1
                    break
                j = nxt_bs + 2
            else:
                raise ValueError("unterminated JSON string")
            continue
        if ch in ("{", "["):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds limit ({max_nodes})")
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closing delimiter")
            i += 1
            continue
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds limit ({max_nodes})")
        while i < n and raw[i] not in (" ", "\t", "\r", "\n", ",", ":", "{", "}", "[", "]", '"'):
            i += 1
    if depth != 0:
        raise ValueError("unbalanced JSON opening delimiter")


def _reject_lone_surrogates(value: object) -> None:
    stack: list[object] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _SURROGATE_RE.search(cur):
                raise ValueError("JSON payload contains lone surrogate")
        elif isinstance(cur, dict):
            for key, val in cur.items():
                if isinstance(key, str) and _SURROGATE_RE.search(key):
                    raise ValueError("JSON payload contains lone surrogate")
                stack.append(val)
        elif isinstance(cur, list):
            stack.extend(cur)


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if _SURROGATE_RE.search(key):
            raise ValueError("JSON payload contains lone surrogate")
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _reject_nonfinite(token: str) -> NoReturn:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_float_strict(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _safe_json_loads(
    raw: str,
    *,
    max_bytes: int = _MAX_RESULT_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> object:
    _precheck_json_structure(raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    data = json.loads(
        raw,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_nonfinite,
        parse_float=_parse_float_strict,
    )
    _reject_lone_surrogates(data)
    return data


@dataclass(frozen=True)
class _CommandResult:
    returncode: int
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> bool:
    """Stop the child's process group with a ``pid > 1`` guard."""
    pid: object = getattr(proc, "pid", None)
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    try:
        os.killpg(pid, signal.SIGTERM)
        deadline = time.monotonic() + _TERM_GRACE_SEC
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                try:
                    os.killpg(pid, 0)
                except ProcessLookupError:
                    return True
            else:
                os.killpg(pid, 0)
            time.sleep(0.05)
        os.killpg(pid, signal.SIGKILL)
        try:
            proc.wait(timeout=_REAP_TIMEOUT_SEC)
        except (subprocess.TimeoutExpired, OSError):
            pass
        os.killpg(pid, 0)
    except ProcessLookupError:
        try:
            proc.wait(timeout=_REAP_TIMEOUT_SEC)
        except (subprocess.TimeoutExpired, OSError):
            pass
        return True
    except PermissionError:
        return False
    return False


def _validate_command(cmd: list[str]) -> list[str]:
    if not isinstance(cmd, list) or type(cmd) is not list or not cmd:
        raise ValueError("command must be a non-empty list of exact strings")
    out: list[str] = []
    for idx, arg in enumerate(cmd):
        out.append(_validate_exact_str(arg, f"cmd[{idx}]", allow_empty=False, max_len=_MAX_PATH_LEN))
    return out


def _run_command_bounded(
    cmd: list[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float,
    max_stdout_bytes: int | None = None,
    max_stderr_bytes: int | None = None,
) -> _CommandResult:
    argv = _validate_command(cmd)
    _validate_path(cwd, "cwd", require_abs=True)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    stdout_limit = _MAX_STDOUT_BYTES if max_stdout_bytes is None else max_stdout_bytes
    stderr_limit = _MAX_STDERR_BYTES if max_stderr_bytes is None else max_stderr_bytes
    safe_env = _build_subprocess_env(env)
    deadline = time.monotonic() + float(timeout)
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=safe_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
        close_fds=True,
    )
    stdout_buf = _BoundedTailBuffer(stdout_limit)
    stderr_buf = _BoundedTailBuffer(stderr_limit)
    sel = selectors.DefaultSelector()
    try:
        for stream, tag in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            if stream is None:
                continue
            fd = stream.fileno()
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ, data=tag)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(
                    cmd=argv,
                    timeout=timeout,
                    output=stdout_buf.to_bytes().decode("utf-8", errors="replace"),
                    stderr=stderr_buf.to_bytes().decode("utf-8", errors="replace"),
                )
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, _READ_CHUNK_BYTES)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    sel.unregister(key.fd)
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if key.data == "stdout":
                    stdout_buf.append(chunk)
                else:
                    stderr_buf.append(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process_group(proc)
            raise subprocess.TimeoutExpired(
                cmd=argv,
                timeout=timeout,
                output=stdout_buf.to_bytes().decode("utf-8", errors="replace"),
                stderr=stderr_buf.to_bytes().decode("utf-8", errors="replace"),
            )
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            raise
    except BaseException:
        if proc.poll() is None:
            _terminate_process_group(proc)
        raise
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    return _CommandResult(
        returncode=int(rc),
        stdout=stdout_buf.to_bytes().decode("utf-8", errors="replace"),
        stderr=stderr_buf.to_bytes().decode("utf-8", errors="replace"),
        stdout_truncated=stdout_buf.truncated,
        stderr_truncated=stderr_buf.truncated,
    )


def ts() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str) -> None:
    clean = _sanitize_text(msg, preserve_newlines=False)
    line = "%s  %s\n" % (ts(), clean)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        _safe_append_line(LOG, line, mode=0o600)
    except (OSError, ValueError):
        pass
    print(line, end="")


def trim_log() -> None:
    try:
        data, truncated = _safe_read_tail_bytes(LOG, max_bytes=_MAX_LOG_BYTES)
        if truncated:
            nl = data.find(b"\n")
            if nl != -1:
                text = data[nl + 1 :].decode("utf-8", errors="strict")
            else:
                skip = 0
                while skip < 3 and skip < len(data) and (data[skip] & 0xC0) == 0x80:
                    skip += 1
                data[skip:].decode("utf-8", errors="strict")
                text = ""
        else:
            text = data.decode("utf-8", errors="strict")
        lines = text.splitlines(True)
        if truncated or len(lines) > MAX_LOG_LINES:
            kept = lines[-MAX_LOG_LINES:] if MAX_LOG_LINES > 0 else []
            _atomic_write_text(LOG, "".join(kept), mode=0o600)
    except (OSError, ValueError, UnicodeDecodeError):
        pass


def _fatal_message(payload: str) -> str:
    """Best-effort `msg` from a fatal result; sanitized raw payload if not valid JSON."""
    clean_payload = _sanitize_text(payload, preserve_newlines=False, max_len=_MAX_ERROR_CHARS)
    try:
        data = _safe_json_loads(payload, max_bytes=_MAX_RESULT_BYTES)
    except (ValueError, UnicodeDecodeError):
        return clean_payload
    if isinstance(data, dict):
        msg = data.get("msg") or data.get("stderr") or data.get("module_stderr") or ""
        if isinstance(msg, str) and msg.strip():
            return _sanitize_text(msg, preserve_newlines=False, max_len=_MAX_ERROR_CHARS)
    return clean_payload


def parse_host_failures(output: str) -> dict[str, dict[str, str]]:
    """Map each host that failed or was unreachable to its status and error.

    A FAILED result outranks UNREACHABLE for the same host (it reached the host
    and the upgrade itself broke). The PLAY RECAP catches a host whose fatal
    line was not printed; with ``ignore_unreachable`` the recap counts an
    unreachable host as ok+ignored, so the fatal lines are the primary source.
    """
    failures: dict[str, dict[str, str]] = {}
    cleaned = _strip_ansi_for_parse(output)
    for line in cleaned.splitlines():
        line = line.strip()
        d = _DELEGATED_FATAL_RE.match(line)
        if d:
            host = d.group(1)
            if _is_valid_host(host):
                log(
                    "WARN: telemetry write for %s failed on the control node: %s"
                    % (host, _sanitize_text(line, preserve_newlines=False, max_len=200))
                )
            continue
        m = _FATAL_RE.match(line)
        if m:
            host, kind, payload = m.groups()
            if not _is_valid_host(host):
                continue
            status = "failed" if kind == "FAILED" else "unreachable"
            current = failures.get(host)
            if current is None or (current["status"] == "unreachable" and status == "failed"):
                failures[host] = {"status": status, "error": _fatal_message(payload)}
            continue
        m = _RECAP_RE.match(line)
        if m:
            host, unreachable, failed = m.group(1), int(m.group(2)), int(m.group(3))
            if not _is_valid_host(host):
                continue
            if failed and failures.get(host, {}).get("status") != "failed":
                failures[host] = {
                    "status": "failed",
                    "error": failures.get(host, {}).get("error") or "failed=%d in PLAY RECAP" % failed,
                }
            elif unreachable and host not in failures:
                failures[host] = {"status": "unreachable", "error": "unreachable=%d in PLAY RECAP" % unreachable}
    return failures


def parse_recap_hosts(output: str) -> list[str]:
    """Every host named in the PLAY RECAP, in order: the hosts the play covered."""
    hosts: list[str] = []
    cleaned = _strip_ansi_for_parse(output)
    for line in cleaned.splitlines():
        m = _RECAP_RE.match(line.strip())
        if m and _is_valid_host(m.group(1)) and m.group(1) not in hosts:
            hosts.append(m.group(1))
    return hosts


def read_host_results(result_dir: Path | None) -> dict[str, dict[str, object]]:
    """The per-host result files the playbook wrote (#310); bad files are skipped."""
    results: dict[str, dict[str, object]] = {}
    if result_dir is None:
        return results
    try:
        _validate_path(result_dir, "result_dir", require_abs=True)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(result_dir, dir_flags)
    except (OSError, ValueError):
        return results
    try:
        try:
            names = sorted(name for name in os.listdir(dir_fd) if name.endswith(".json"))
        except OSError:
            return results
        if len(names) > _MAX_RESULT_FILES:
            log("WARN: truncating result file scan to %d entries" % _MAX_RESULT_FILES)
            names = names[:_MAX_RESULT_FILES]
        for name in names:
            if "/" in name or "\\" in name or name in (".", ".."):
                continue
            path = result_dir / name
            try:
                raw = _safe_read_text(path, max_bytes=_MAX_RESULT_BYTES, dir_fd=dir_fd, name=name)
                data = _safe_json_loads(raw, max_bytes=_MAX_RESULT_BYTES)
            except (OSError, ValueError, UnicodeDecodeError):
                log("WARN: unreadable result file %s" % name)
                continue
            if not isinstance(data, dict):
                continue
            raw_host = data.get("host")
            host_candidate = raw_host if raw_host is not None and raw_host != "" else path.stem
            if not _is_valid_host(host_candidate):
                log("WARN: invalid host in result file %s" % name)
                continue
            results[str(host_candidate)] = data
    finally:
        os.close(dir_fd)
    return results


def _duration_s(result: dict[str, object]) -> float | None:
    started_raw = result.get("started")
    finished_raw = result.get("finished")
    if not isinstance(started_raw, str) or not isinstance(finished_raw, str):
        return None
    try:
        started = dt.datetime.strptime(started_raw, "%Y-%m-%dT%H:%M:%SZ")
        finished = dt.datetime.strptime(finished_raw, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return max(0.0, (finished - started).total_seconds())


@dataclass
class HostOutcome:
    status: str
    changed: bool = False
    upgraded_packages: list[str] = field(default_factory=list)
    index_update_failed: bool = False
    duration_s: float | None = None
    error: str = ""


def _validated_packages(raw_packages: object) -> list[str]:
    if not isinstance(raw_packages, list):
        return []
    out: list[str] = []
    for item in raw_packages[:_MAX_PACKAGES_PER_HOST]:
        try:
            out.append(_validate_package_entry(item))
        except ValueError:
            log("WARN: skipping invalid upgraded package entry")
    return out


def host_outcomes(
    hosts: list[str], results: dict[str, dict[str, object]], failures: dict[str, dict[str, str]]
) -> dict[str, HostOutcome]:
    """One outcome per host the run covered.

    A parsed failure wins over a result file (the play stops for a failed
    host, and an unreachable one writes none). A host in the recap with
    neither is ``skipped``: it finished the play without reaching the result
    task. A host with ``stayturgid_termux_pkg_upgrade_enabled: false`` ends
    before anything is counted, so ansible leaves it out of the recap and it
    gets no row at all.
    """
    outcomes: dict[str, HostOutcome] = {}
    for host in sorted(set(hosts) | set(results) | set(failures)):
        if not _is_valid_host(host):
            continue
        result = results.get(host, {})
        o = HostOutcome(
            status="skipped",
            changed=bool(result.get("changed")),
            upgraded_packages=_validated_packages(result.get("upgraded_packages")),
            index_update_failed=bool(result.get("index_update_failed")),
            duration_s=_duration_s(result) if result else None,
        )
        if host in failures:
            o.status = failures[host]["status"]
            o.error = _sanitize_text(failures[host]["error"], preserve_newlines=False)
        elif result:
            o.status = "changed" if o.changed else "ok"
            if o.index_update_failed:
                o.error = STALE_INDEX_ERROR
        outcomes[host] = o
    return outcomes


def stale_index_hosts(outcomes: dict[str, HostOutcome]) -> dict[str, dict[str, str]]:
    """Hosts that upgraded but could not refresh their indexes, as notice entries.

    termux_pkg tolerates a failed ``pkg update`` (a mirror sync is routine),
    so such a host reports ok while it may be upgrading against a dead mirror
    for weeks: the case #310 names. It joins the Hermes failing set, which
    already alerts once per change, not nightly.
    """
    return {
        host: {"status": "stale_index", "error": STALE_INDEX_ERROR}
        for host, o in outcomes.items()
        if o.status in ("ok", "changed") and o.index_update_failed
    }


def _failure_keys(failures: dict[str, dict[str, str]]) -> list[str]:
    return sorted("%s:%s" % (host, info["status"]) for host, info in failures.items())


def _read_state() -> dict[str, object] | None:
    try:
        _validate_path(STATE_PATH, "STATE_PATH", require_abs=True)
        raw = _safe_read_text(STATE_PATH, max_bytes=_MAX_STATE_BYTES)
        data = _safe_json_loads(raw, max_bytes=_MAX_STATE_BYTES)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _previous_failure_keys(state: dict[str, object] | None) -> list[str] | None:
    keys = state.get("failing") if state else None
    if not isinstance(keys, list):
        return None
    return [k for k in keys if isinstance(k, str) and type(k) is str and not _has_forbidden_chars(k)]


def _previous_run_failure(state: dict[str, object] | None) -> str | None:
    value = state.get("run_failed") if state else None
    if isinstance(value, str) and type(value) is str and value and not _has_forbidden_chars(value):
        return value
    return None


def _write_state(keys: list[str], run_failed: str | None = None) -> None:
    payload: dict[str, object] = {"checked_at": ts(), "failing": keys}
    if run_failed:
        payload["run_failed"] = _sanitize_text(run_failed, preserve_newlines=False)
    try:
        _atomic_write_text(STATE_PATH, json.dumps(payload, indent=2, allow_nan=False) + "\n", mode=0o600)
    except (OSError, ValueError) as exc:
        log("WARN: could not write %s: %s" % (STATE_PATH, exc))


def _send(message: str) -> bool:
    """One Hermes notice; True only when it was accepted. Never raises."""
    clean_message = _sanitize_text(message, preserve_newlines=True)
    try:
        sent = hermes_notify.notify("stayturgid termux-pkg", clean_message)
    except Exception as exc:  # noqa: BLE001 - a dead transport must not fail the job
        log("WARN: hermes notify failed: %s" % exc)
        return False
    if not sent:
        log("WARN: hermes notify failed; the notice will be retried on the next run")
        return False
    return True


def notify_failure_change(failures: dict[str, dict[str, str]]) -> bool:
    """Hermes-notify when the failing-host set differs from the last one sent.

    Call only for a whole-fleet run that completed (the per-host set is
    meaningful). Also announces that the job runs again after a notified
    run-level failure. Returns True when a notice went out; the state is
    written only then. Never raises: like the telemetry writer, the notice
    must not be able to break the upgrade job.
    """
    state = _read_state()
    keys = _failure_keys(failures)
    previous = _previous_failure_keys(state)
    run_failed = _previous_run_failure(state)
    if keys == (previous or []) and not run_failed:
        return False
    if keys:
        lines = [
            "%s %s: %s" % (host, info["status"], _sanitize_text(info["error"], preserve_newlines=False, max_len=200))
            for host, info in sorted(failures.items())
        ]
        message = "nightly pkg upgrade problems on %d host(s):\n%s" % (len(failures), "\n".join(lines))
    elif previous:
        message = "nightly pkg upgrade OK again on every reachable host (was: %s)" % ", ".join(previous)
    else:
        message = "nightly pkg upgrade OK on every reachable host"
    if run_failed:
        message = "nightly pkg upgrade runs again (was: %s)\n%s" % (run_failed, message)
    if not _send(message):
        return False
    _write_state(keys)
    return True


def _run_failure_summary(phase: str, error: str) -> str:
    cleaned = _sanitize_text(error, preserve_newlines=True)
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    pick = next((line for line in lines if "ERROR" in line), lines[-1] if lines else "no output")
    return "%s: %s" % (phase, _sanitize_text(pick, preserve_newlines=False, max_len=200))


def notify_run_failure(phase: str, error: str) -> bool:
    """Hermes-notify a whole-fleet run that failed before any host reported.

    Not an "OK again": the per-host set from the last completed run is kept.
    Sent once per distinct failure (phase plus its ERROR line); the state is
    written only when Hermes accepted the notice. Never raises.
    """
    state = _read_state()
    summary = _run_failure_summary(phase, error)
    if _previous_run_failure(state) == summary:
        return False
    if not _send("nightly pkg upgrade did not complete (%s)" % summary):
        return False
    _write_state(_previous_failure_keys(state) or [], run_failed=summary)
    return True


def _run_failed(phase: str, error: str, rc: int, *, notify: bool, notice: str | None = None) -> int:
    """Record a run that ended before any host reported, and tell Hermes once.

    Every early return goes through here: preflight, lock, missing binary and
    timeout used to record telemetry only, so a nightly that never ran stayed
    silent. ``notice`` is a stable text for the Hermes dedup when ``error``
    varies run to run (the lock holder's pid).
    """
    error = _sanitize_text(error, preserve_newlines=True)
    record_termux_pkg_error(phase, error, rc=rc)
    if notify and notify_run_failure(phase, notice or error):
        log("hermes: notified run-level failure")
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--limit",
        default=None,
        help="Ansible --limit (comma-separated hosts); or HOSTS env",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="ansible-playbook --check --diff (or CHECK=1)",
    )
    args = ap.parse_args(argv)
    try:
        raw_check = os.environ.get("CHECK", "0")
        check_env = _validate_exact_str(raw_check, "CHECK", allow_empty=True, max_len=16)
    except ValueError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=False)
    check = args.check or check_env == "1"

    raw_limit_present = args.limit is not None or bool(os.environ.get("HOSTS", "").strip())
    notify_on_preflight = not check and not raw_limit_present
    try:
        _validate_home(os.environ)
        _validate_path(REPO_ROOT, "REPO_ROOT", require_abs=True)
        _validate_path(PLAYBOOK, "PLAYBOOK", require_abs=True)
        _validate_path(CHECK_UPDATES, "CHECK_UPDATES", require_abs=True)
        _validate_path(LOG_DIR, "LOG_DIR", require_abs=True)
        _validate_path(LOG, "LOG", require_abs=True)
        _validate_path(STATE_PATH, "STATE_PATH", require_abs=True)
        if args.limit is not None:
            limit: str | None = _validate_limit(args.limit, label="--limit")
        elif "HOSTS" in os.environ:
            limit = _validate_limit_env(os.environ["HOSTS"])
        else:
            limit = None
        check_timeout = _parse_timeout_env("STAYTURGID_TERMUX_PKG_CHECK_TIMEOUT", 600)
        upgrade_timeout = _parse_timeout_env("STAYTURGID_TERMUX_PKG_TIMEOUT", 3600)
    except ValueError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify_on_preflight)

    # Only a whole-fleet, real run speaks for the fleet.
    notify = not check and not limit

    if not PLAYBOOK.is_file():
        log("ERROR: missing playbook %s" % PLAYBOOK)
        return _run_failed("preflight", "missing playbook %s" % PLAYBOOK, 2, notify=notify)
    try:
        context = resolve_ansible_context(REPO_ROOT)
        require_inventory(context)
    except AnsibleConfigError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)

    try:
        cmd = secretspec_run(
            "ansible-playbook",
            str(PLAYBOOK),
            "-e",
            "stayturgid_repo_root=%s" % REPO_ROOT,
        )
    except (BoundaryUnavailable, ValueError) as exc:
        # A provisioned node whose sudo-secretspec broke (#287 fails closed).
        # Under launchd an uncaught traceback would only reach the .err.log,
        # failing silently every night: record it and tell Hermes once.
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)
    if limit:
        cmd.extend(["--limit", limit])
    if check:
        cmd.extend(["--check", "--diff"])

    # resolved_env() also supplies ANSIBLE_ROLES_PATH/ANSIBLE_COLLECTIONS_PATH —
    # without them ansible-playbook can't resolve stayturgid.termux.termux_pkg.
    # launchd has a minimal PATH; prefer Homebrew ansible.
    env = _build_subprocess_env(resolved_env(REPO_ROOT), extra_path_prefix="/opt/homebrew/bin:/usr/local/bin")

    log("start: config=%s (%s) inventory=%s" % (context.config, context.source, context.inventory))
    log("start: %s" % " ".join(cmd))
    label = "termux_pkg_nightly.py %s" % (limit or "(whole fleet)")

    # Pre-upgrade visibility (#152): hermes-notify which packages are about to
    # be upgraded. Skip in ansible --check mode so dry-runs stay silent.
    # Failures here must not block the upgrade itself.
    if not check and CHECK_UPDATES.is_file():
        pre_cmd = [sys.executable, str(CHECK_UPDATES)]
        if limit:
            pre_cmd.extend(["--limit", limit])
        log("pre-check: %s" % " ".join(pre_cmd))
        try:
            pre = _run_command_bounded(
                pre_cmd,
                cwd=REPO_ROOT,
                env=env,
                timeout=check_timeout,
            )
            if pre.stdout_truncated or pre.stderr_truncated:
                log("WARN: pre-check output truncated at bounded capture limit")
            pre_out = (pre.stdout + pre.stderr).strip()
            if pre_out:
                for line in pre_out.splitlines()[-40:]:
                    log("  | %s" % line)
            log("pre-check rc=%s" % pre.returncode)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            log("WARN: pre-check failed (continuing upgrade): %s" % exc)

    # Each host that finishes writes <dir>/<host>.json (#310). A dry run
    # upgrades nothing, so it records no results.
    result_dir: Path | None = None
    if not check:
        try:
            candidate = Path(tempfile.mkdtemp(prefix="termux-pkg-nightly-"))
            _validate_path(candidate, "result_dir", require_abs=True)
            result_dir = candidate
        except (OSError, ValueError) as exc:
            # Telemetry must not stop the upgrade: run it without per-host rows
            # rather than crash under launchd.
            log("WARN: no per-host telemetry this run, could not create a temp dir: %s" % exc)
    if result_dir is not None:
        cmd.extend(["-e", json.dumps({"stayturgid_termux_pkg_result_dir": str(result_dir)})])
    try:
        return _run_and_report(
            cmd,
            env,
            label,
            limit=limit or "",
            notify=notify,
            result_dir=result_dir,
            timeout=upgrade_timeout,
        )
    finally:
        if result_dir is not None and not result_dir.is_symlink():
            shutil.rmtree(result_dir, ignore_errors=True)


def _run_and_report(
    cmd: list[str],
    env: dict[str, str],
    label: str,
    *,
    limit: str,
    notify: bool,
    result_dir: Path | None,
    timeout: int | None = None,
) -> int:
    started = time.monotonic()
    try:
        run_timeout = _parse_timeout_env("STAYTURGID_TERMUX_PKG_TIMEOUT", 3600) if timeout is None else timeout
    except ValueError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)
    try:
        with fleet_lock(label):
            r = _run_command_bounded(
                cmd,
                cwd=REPO_ROOT,
                env=env,
                timeout=run_timeout,
            )
    except FleetLockHeld as exc:
        log("ERROR: %s" % exc)
        return _run_failed(
            "lock",
            str(exc),
            3,
            notify=notify,
            notice="the fleet lock was held by another run; tonight's upgrade was skipped",
        )
    except FileNotFoundError:
        log("ERROR: secretspec or ansible-playbook not found on PATH=%s" % env.get("PATH"))
        return _run_failed("preflight", "secretspec or ansible-playbook not found on PATH", 2, notify=notify)
    except subprocess.TimeoutExpired:
        log("ERROR: ansible-playbook timed out")
        return _run_failed("upgrade", "ansible-playbook timed out", 2, notify=notify)
    except (OSError, ValueError) as exc:
        log("ERROR: failed to run ansible-playbook: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)
    duration = time.monotonic() - started

    if r.stdout_truncated or r.stderr_truncated:
        log("WARN: ansible-playbook output truncated at bounded capture limit")
    out = (r.stdout + r.stderr).strip()
    if out:
        for line in out.splitlines()[-80:]:
            log("  | %s" % line)
    log("done rc=%s" % r.returncode)
    failures = parse_host_failures(r.stdout)
    for host, info in sorted(failures.items()):
        first_line = info["error"].splitlines()[0] if info["error"] else ""
        log("host %s %s: %s" % (host, info["status"], first_line))
        phase = "unreachable" if info["status"] == "unreachable" else "upgrade"
        record_termux_pkg_error(phase, info["error"], host=host, rc=r.returncode)

    effective_rc = r.returncode if r.returncode != 0 else (1 if r.stdout_truncated else 0)
    stale: dict[str, dict[str, str]] = {}
    if result_dir is not None:
        outcomes = host_outcomes(parse_recap_hosts(r.stdout), read_host_results(result_dir), failures)
        stale = stale_index_hosts(outcomes)
        for host in sorted(stale):
            log("host %s stale_index: %s" % (host, STALE_INDEX_ERROR))
            record_termux_pkg_error("update", STALE_INDEX_ERROR, host=host, rc=r.returncode)
        run_id = uuid.uuid4().hex[:12]
        statuses: dict[str, int] = {}
        for host, o in outcomes.items():
            statuses[o.status] = statuses.get(o.status, 0) + 1
            record_termux_pkg_result(
                host,
                o.status,
                run_id=run_id,
                changed=o.changed,
                upgraded_packages=o.upgraded_packages,
                index_update_failed=o.index_update_failed,
                duration_s=o.duration_s,
                error=o.error,
                rc=r.returncode,
            )
        record_termux_pkg_run(run_id, rc=effective_rc, duration_s=duration, limit=limit, statuses=statuses)
        log("results: run %s %s" % (run_id, " ".join("%s=%d" % kv for kv in sorted(statuses.items())) or "no hosts"))

    if r.stdout_truncated:
        observed = ", ".join(_failure_keys({**stale, **failures}))
        trunc_error = (
            "ansible-playbook stdout truncated at %d-byte capture limit (rc=%s%s); "
            "host failure summary may be incomplete"
        ) % (_MAX_STDOUT_BYTES, r.returncode, ("; observed: %s" % observed) if observed else "")
        log("ERROR: %s" % trunc_error)
        trunc_notice = (
            "ansible-playbook stdout truncated at %d-byte capture limit; host failure summary is incomplete"
        ) % _MAX_STDOUT_BYTES
        _run_failed("upgrade", trunc_error, effective_rc, notify=notify, notice=trunc_notice)
    elif r.returncode != 0 and not failures:
        # Nothing per-host to attribute it to. Last 20 lines carry the ansible
        # failure summary; the full run stays in the human log. Keep the record
        # small enough for one JSON line.
        tail = "\n".join(out.splitlines()[-20:]) if out else "ansible-playbook rc=%s" % r.returncode
        _run_failed("upgrade", tail, r.returncode, notify=notify)
    elif notify:
        if notify_failure_change({**stale, **failures}):
            log("hermes: notified failing-host set change")
    trim_log()
    # Unreachable-only runs stay rc=0: an offline phone is expected and is now
    # recorded per host, while a real upgrade failure keeps ansible's rc. A
    # stale index stays rc=0 too: the upgrade itself ran. Truncated stdout
    # means the capture is incomplete and cannot be treated as healthy.
    return 0 if effective_rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
