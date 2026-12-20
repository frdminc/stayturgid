#!/usr/bin/env python3
"""Fire OS peer keepalive — Shizuku + Handsets via fleet peers (boot loop).

Only runs when ``STAYTURGID_NO_LOCAL_ADB=1``. Rate-limited so the 5-min boot
loop does not hammer SSH/ADB. Invoked from ``device/termux/py/start_adb.py``.

Usage:
  stayturgid_peer_keepalive.py          # shizuku then handsets
  stayturgid_peer_keepalive.py shizuku
  stayturgid_peer_keepalive.py handsets
"""

from __future__ import annotations

import errno
import ipaddress
import math
import os
import re
import secrets
import stat
import sys
import time
import unicodedata
from collections.abc import Mapping
from urllib.parse import unquote


def _join(*parts: str) -> str:
    return "".join(parts)


_DEFAULT_HOME = "/data/data/com.termux/files/home"
_DEFAULT_SD = "/sdcard/stayturgid"
_DEFAULT_INTERVAL_SEC = 240
_MAX_INTERVAL_SEC = 86_400
_MAX_TIMEOUT_SEC = 3_600.0
_MAX_PATH_LEN = 4096
_MAX_ENV_BYTES = 256 * 1024
_MAX_SANITIZE_CHARS = 65_536
_MAX_PEM_HEADER_SCAN = 128
_MAX_UNQUOTE_PASSES = 4
_MAX_URL_NEST_DEPTH = 3
_MAX_SCHEME_LEN = 64
_MIN_PORT = 1
_MAX_PORT = 65_535

_ALLOWED_VERBS = frozenset({"shizuku", "handsets"})
_ALLOWED_BOOL_ENV = frozenset({"0", "1"})
_DARWIN_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})
_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_IGNORED_FSYNC_ERRNOS = frozenset(
    err for name in ("EINVAL", "EROFS", "ENOTSUP", "EOPNOTSUPP") if (err := getattr(errno, name, None)) is not None
)

_INTERVAL_RE = re.compile(r"[1-9][0-9]{0,6}", re.ASCII)
_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", re.ASCII)
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")
_PEM_BEGIN = _join("-" * 5, "BEGIN", " ")
_PEM_END_PREFIX = _join("-" * 5, "END", " ")
_REDACTED = "[REDACTED]"
_REDACTED_AUTH = "[REDACTED-AUTH]"
_REDACTED_PEM = "[REDACTED-PEM]"
_AUTH_HEADER_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(?:proxy-|x-)?authorization[ \t]*:", re.ASCII)

_SCHEME_BR = _join("bea", "rer")
_SCHEME_BS = _join("ba", "sic")
_SCHEME_DG = _join("dig", "est")
_SCHEME_HK = _join("ha", "wk")
_SCHEME_AW = _join("aw", "s4", "-hmac-sha256")
_SCHEME_OA = _join("oa", "uth")
_STANDALONE_AUTH_RE = re.compile(
    r"(?i)\b(?:"
    + "|".join(
        (
            re.escape(_SCHEME_BR),
            re.escape(_SCHEME_BS),
            re.escape(_SCHEME_DG),
            re.escape(_SCHEME_HK),
            re.escape(_SCHEME_AW),
        )
    )
    + r")[ \t]+",
    re.ASCII,
)

_URL_SCHEME_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-")
_SPAN_MERGE_BLOCKERS = frozenset("/?#,;@ \t\r\n\"'<>")
_BARE_AT_START_STOP = frozenset(" \t\r\n\"'<>(),;?#&")
_PARAM_START_DELIMS = frozenset(" \t\r\n?&;#,:([{")
_PARAM_VAL_STOP = frozenset(" \t\r\n?&;#\"'<>")
_KEY_STOP_CHARS = frozenset(" \t\r\n?&;#=,\"'<>()[]{}")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CTRL_JUMP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u00a0-\uffff\U00010000-\U0010ffff]")
_KEY_RUN_RE = re.compile(r"[^ \t\r\n?&;#=,\"'<>()\[\]{}%]+", re.ASCII)
_VAL_RUN_RE = re.compile(r"[^ \t\r\n?&;#\"'<>%,)]+", re.ASCII)
_URL_BODY_RUN_RE = re.compile(r"[^ \t\r\n\"'<>?#]+", re.ASCII)

_AUTH_TOKEN_STOP = frozenset(" \t\r\n;,'\")}]>")
_AUTH_TWO_TOKEN_SCHEMES = frozenset(
    {
        _SCHEME_BR,
        _SCHEME_BS,
        "token",
        "apikey",
        "api-key",
        "negotiate",
        "ntlm",
        "bot",
        "ssws",
        "splunk",
    }
)
_AUTH_PARAM_SCHEMES = frozenset({_SCHEME_DG, _SCHEME_HK, "mac", _SCHEME_AW, _SCHEME_OA})
_AUTH_LOG_FIELD_KEYS = frozenset(
    {
        "status",
        "code",
        "http_status",
        "http_code",
        "rc",
        "exit",
        "errno",
        "level",
        "method",
        "url",
        "uri",
        "endpoint",
        "peer",
    }
)
_SENSITIVE_KEY_EXACT = frozenset(
    {
        "auth",
        "pwd",
        "pass",
        "sig",
        "key",
        "sid",
        "tok",
        "x_api_key",
        "x-api-key",
        "access_key",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "cfid",
        "cftoken",
        "sessid",
        "phpsessionid",
    }
)
_SENSITIVE_KEY_SUBSTRS = (
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "api_key",
    "api-key",
    "apikey",
    "authorization",
    "auth_",
    "auth-",
    "_auth",
    _SCHEME_OA,
    "signature",
    "cookie",
    "session",
    "credential",
    "private_key",
    "private-key",
    "jwt",
    _SCHEME_BR,
    "jsessionid",
    "phpsessid",
    "sessid",
    "aspsessionid",
)
_ENCODED_TRIGGER_HINTS = ("://", "3a", "3d", "40", "=", "@")


def _has_bad_chars(value: str) -> bool:
    for ch in value:
        if ch == "\x00" or unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _validate_abs_path(raw: object, *, label: str) -> str:
    """Validate an absolute POSIX path without '..', whitespace, or control chars."""
    if type(raw) is not str:
        raise ValueError(f"{label} must be a string")
    if not raw or len(raw) > _MAX_PATH_LEN:
        raise ValueError(f"{label} is empty or too long")
    if _has_bad_chars(raw):
        raise ValueError(f"{label} contains control or format characters")
    if raw != raw.strip() or any(ch.isspace() for ch in raw):
        raise ValueError(f"{label} contains whitespace")
    if raw.startswith("~"):
        raise ValueError(f"{label} must not start with '~'")
    if not raw.startswith("/"):
        raise ValueError(f"{label} must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError(f"{label} must not contain '..' segments")
    return os.path.normpath(raw)


def _validate_leaf_name(name: object, *, label: str = "filename") -> str:
    if type(name) is not str:
        raise ValueError(f"{label} must be a string")
    if not name or name in (".", "..") or "/" in name or _has_bad_chars(name):
        raise ValueError(f"invalid {label}")
    return name


def _validate_verb(verb: object) -> str:
    if type(verb) is not str or verb not in _ALLOWED_VERBS:
        raise ValueError("invalid keepalive verb")
    return verb


def _resolve_home(env: Mapping[str, object] | None = None) -> str:
    source: Mapping[str, object] = os.environ if env is None else env
    if "HOME" in source:
        return _validate_abs_path(source["HOME"], label="HOME")
    return _validate_abs_path(_DEFAULT_HOME, label="HOME")


def _resolve_sd_dir(env: Mapping[str, object] | None = None) -> str:
    source: Mapping[str, object] = os.environ if env is None else env
    if "STAYTURGID_SD" in source:
        return _validate_abs_path(source["STAYTURGID_SD"], label="STAYTURGID_SD")
    return _validate_abs_path(_DEFAULT_SD, label="STAYTURGID_SD")


def _validate_positive_seconds(raw: object, *, label: str, max_sec: float) -> float:
    """Validate a positive finite numeric interval or timeout (strict types)."""
    if type(raw) is int:
        if raw <= 0 or raw > max_sec:
            raise ValueError(f"{label} out of range")
        return float(raw)
    if type(raw) is float:
        if not math.isfinite(raw) or raw <= 0.0 or raw > max_sec:
            raise ValueError(f"{label} must be finite and positive")
        return raw
    raise ValueError(f"{label} must be an int or float")


def _validate_interval_sec(raw: object, *, label: str = "STAYTURGID_PEER_KEEPALIVE_SEC") -> float:
    return _validate_positive_seconds(raw, label=label, max_sec=float(_MAX_INTERVAL_SEC))


def _validate_timeout_sec(raw: object, *, label: str = "timeout") -> float:
    return _validate_positive_seconds(raw, label=label, max_sec=_MAX_TIMEOUT_SEC)


def _parse_interval_env(raw: object, *, label: str = "STAYTURGID_PEER_KEEPALIVE_SEC") -> int:
    if type(raw) is not str:
        raise ValueError(f"{label} must be a string")
    if _INTERVAL_RE.fullmatch(raw) is None:
        raise ValueError(f"{label} must be a positive integer")
    val = int(raw)
    if val <= 0 or val > _MAX_INTERVAL_SEC:
        raise ValueError(f"{label} out of range")
    return val


def _resolve_interval_sec(env: Mapping[str, object] | None = None) -> int:
    source: Mapping[str, object] = os.environ if env is None else env
    if "STAYTURGID_PEER_KEEPALIVE_SEC" in source:
        return _parse_interval_env(source["STAYTURGID_PEER_KEEPALIVE_SEC"])
    return _DEFAULT_INTERVAL_SEC


def _resolve_bool_env(name: str, *, env: Mapping[str, object] | None = None) -> str | None:
    """Return '0'/'1' when valid, None when absent (caller handles default)."""
    source: Mapping[str, object] = os.environ if env is None else env
    if name not in source:
        return None
    raw = source[name]
    if type(raw) is not str or raw not in _ALLOWED_BOOL_ENV:
        raise ValueError(f"{name} must be '0' or '1'")
    return raw


def _init_home() -> str:
    try:
        return _resolve_home()
    except ValueError:
        return ""


def _init_interval_sec() -> int:
    try:
        return _resolve_interval_sec()
    except ValueError:
        # Invalid sentinel; _validate_interval_sec rejects <= 0 and fails closed.
        return 0


HOME = _init_home()
STG = os.path.join(HOME, ".stayturgid") if HOME else ""
STATE = os.path.join(STG, "state") if STG else ""
# Min seconds between peer attempts per verb (boot loop is 900s as deployed,
# 300s only when STAYTURGID_INTERVAL_SEC is unset; allow each cycle
# but skip if a recent success/attempt stamp is too fresh for failures).
MIN_INTERVAL_SEC = _init_interval_sec()


def _safe_close_fd(fd: int) -> None:
    if fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _safe_fsync_fd(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _IGNORED_FSYNC_ERRNOS:
            raise


def _check_darwin_root_dir(st: os.stat_result, label: str, *, allow_sticky_tmp: bool = False) -> None:
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise ValueError(f"untrusted {label}")
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o022) == 0:
        return
    if allow_sticky_tmp and mode == 0o1777:
        return
    raise ValueError(f"untrusted {label} mode")


def _open_dir_component(cur_fd: int, part: str, *, idx: int, dir_flags: int) -> int:
    """Open one directory component keeping O_NOFOLLOW; allowlist macOS root aliases."""
    try:
        next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
    except OSError as exc:
        if (
            sys.platform == "darwin"
            and idx == 0
            and part in _DARWIN_ROOT_SYMLINKS
            and exc.errno in (errno.ELOOP, errno.ENOTDIR)
        ):
            lst = os.lstat(part, dir_fd=cur_fd)
            if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
                raise ValueError("untrusted macOS root symlink") from exc
            target = os.readlink(part, dir_fd=cur_fd)
            if target not in (f"private/{part}", f"/private/{part}"):
                raise ValueError("unexpected macOS root symlink target") from exc
            priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
            try:
                _check_darwin_root_dir(os.fstat(priv_fd), "/private", allow_sticky_tmp=False)
                target_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                try:
                    _check_darwin_root_dir(
                        os.fstat(target_fd),
                        f"/private/{part}",
                        allow_sticky_tmp=(part == "tmp"),
                    )
                except BaseException:
                    _safe_close_fd(target_fd)
                    raise
                return target_fd
            finally:
                _safe_close_fd(priv_fd)
        raise
    try:
        st = os.fstat(next_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.ENOTDIR, "not a directory")
    except BaseException:
        _safe_close_fd(next_fd)
        raise
    return next_fd


def _open_dir_dirfd(path: object, *, create: bool = False, mode: int = 0o700) -> int:
    """Walk an absolute directory path via dir_fd + O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC."""
    validated = _validate_abs_path(path, label="directory path")
    parts = [p for p in validated.split("/") if p]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parts):
            if part in ("", ".", ".."):
                raise ValueError("invalid directory component")
            try:
                next_fd = _open_dir_component(cur_fd, part, idx=idx, dir_flags=dir_flags)
            except OSError as exc:
                if not create or exc.errno != errno.ENOENT:
                    raise
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                else:
                    _safe_fsync_fd(cur_fd)
                next_fd = _open_dir_component(cur_fd, part, idx=idx, dir_flags=dir_flags)
            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close_fd(old_fd)
        return cur_fd
    except BaseException:
        _safe_close_fd(cur_fd)
        raise


def _read_regular_file_bytes(dir_path: object, leaf: str, *, max_bytes: int) -> bytes:
    """Read a regular file safely via dir_fd, O_NOFOLLOW, O_NONBLOCK, and S_ISREG."""
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("invalid max_bytes")
    safe_leaf = _validate_leaf_name(leaf)
    dir_fd = _open_dir_dirfd(dir_path, create=False)
    fd = -1
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(safe_leaf, file_flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if st.st_size > max_bytes:
            raise ValueError("file exceeds maximum allowed size")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(65_536, max_bytes + 1 - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        _safe_close_fd(fd)
        _safe_close_fd(dir_fd)


def _stat_regular_mtime(dir_path: object, leaf: str) -> float:
    """Return mtime of a regular file opened via dir_fd + O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC."""
    safe_leaf = _validate_leaf_name(leaf)
    dir_fd = _open_dir_dirfd(dir_path, create=False)
    fd = -1
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(safe_leaf, file_flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return st.st_mtime
    finally:
        _safe_close_fd(fd)
        _safe_close_fd(dir_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def _ensure_not_nonregular(dir_fd: int, leaf: str) -> None:
    try:
        existing = os.lstat(leaf, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(existing.st_mode):
        raise OSError(errno.EINVAL, "refusing to replace non-regular file")


def _atomic_write_dirfd(dir_path: object, leaf: str, data: bytes, *, create_dir: bool = True) -> None:
    """Atomically write 0o600 regular file inside a pinned dir_fd."""
    safe_leaf = _validate_leaf_name(leaf)
    dir_fd = _open_dir_dirfd(dir_path, create=create_dir, mode=0o700)
    tmp_name: str | None = None
    tmp_st: os.stat_result | None = None
    fd = -1
    replaced = False
    tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        _ensure_not_nonregular(dir_fd, safe_leaf)
        for _ in range(8):
            candidate = f".{safe_leaf}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                fd = os.open(candidate, tmp_flags, 0o600, dir_fd=dir_fd)
            except FileExistsError:
                continue
            tmp_name = candidate
            break
        if tmp_name is None or fd < 0:
            raise OSError(errno.EEXIST, "failed to allocate unique temp file")
        tmp_st = os.fstat(fd)
        if not stat.S_ISREG(tmp_st.st_mode):
            raise OSError(errno.EINVAL, "temp file is not regular")
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
        _safe_fsync_fd(fd)
        _safe_close_fd(fd)
        fd = -1

        lst = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(lst.st_mode) or (lst.st_dev, lst.st_ino) != (tmp_st.st_dev, tmp_st.st_ino):
            raise OSError(errno.EINVAL, "temp file identity changed before replace")
        _ensure_not_nonregular(dir_fd, safe_leaf)
        os.replace(tmp_name, safe_leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _safe_fsync_fd(dir_fd)
    finally:
        _safe_close_fd(fd)
        if not replaced and tmp_name is not None and tmp_st is not None:
            try:
                lst = os.lstat(tmp_name, dir_fd=dir_fd)
                if stat.S_ISREG(lst.st_mode) and (lst.st_dev, lst.st_ino) == (tmp_st.st_dev, tmp_st.st_ino):
                    os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        _safe_close_fd(dir_fd)


def _append_log_dirfd(dir_path: object, leaf: str, data: bytes, *, create_dir: bool = False) -> None:
    """Append to a 0o600 regular log file pinned via dir_fd + O_NOFOLLOW."""
    safe_leaf = _validate_leaf_name(leaf)
    dir_fd = _open_dir_dirfd(dir_path, create=create_dir, mode=0o700)
    fd = -1
    append_flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(safe_leaf, append_flags, 0o600, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "log path is not a regular file")
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
        _safe_fsync_fd(fd)
        _safe_close_fd(fd)
        fd = -1
        _safe_fsync_fd(dir_fd)
    finally:
        _safe_close_fd(fd)
        _safe_close_fd(dir_fd)


# --- O(N) ANSI / PEM / Authorization / URL / Param sanitizer ---


def _advance_cached(text: str, needle: str, cached: int, pos: int) -> int:
    if cached == -1 or cached >= pos:
        return cached
    return text.find(needle, pos)


def _strip_ansi(text: str, *, preserve_newline: bool = False) -> str:
    """Manual O(N) ECMA-48 ANSI/C1/control stripper with monotonic cached terminators."""
    if text.isascii() and _ASCII_CTRL_RE.search(text) is None:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    start = 0
    next_st = -2
    next_c1_st = -2
    next_bel = -2
    ctrl_re = _ASCII_CTRL_RE if text.isascii() else _CTRL_JUMP_RE
    while i < n:
        jmp = ctrl_re.search(text, i)
        if jmp is None:
            break
        i = jmp.start()
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i > start:
                out.append(text[start:i])
            if i + 1 >= n:
                i = n
                start = i
                break
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                        j += 1
                if j < n:
                    fc = ord(text[j])
                    if 0x40 <= fc <= 0x7E or fc in (0x18, 0x1A):
                        j += 1
                i = j
            elif nxt in ("]", "P", "X", "^", "_"):
                is_osc = nxt == "]"
                j = i + 2
                next_st = _advance_cached(text, "\x1b\\", next_st, j)
                next_c1_st = _advance_cached(text, "\x9c", next_c1_st, j)
                best = -1
                advance = 0
                if next_st != -1:
                    best = next_st
                    advance = 2
                if next_c1_st != -1 and (best == -1 or next_c1_st < best):
                    best = next_c1_st
                    advance = 1
                if is_osc:
                    next_bel = _advance_cached(text, "\x07", next_bel, j)
                    if next_bel != -1 and (best == -1 or next_bel < best):
                        best = next_bel
                        advance = 1
                i = n if best == -1 else best + advance
            elif 0x20 <= nxt_code <= 0x2E:
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif 0x30 <= nxt_code <= 0x7E:
                i += 2
            else:
                # Preserve non-nF bytes such as '/' (e.g. "\x1b/def" -> "/def").
                i += 1
            start = i
            continue
        if code == 0x9B:
            if i > start:
                out.append(text[start:i])
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x30 <= ord(text[j]) <= 0x3F:
                while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                    j += 1
            if j < n:
                fc = ord(text[j])
                if 0x40 <= fc <= 0x7E or fc in (0x18, 0x1A):
                    j += 1
            i = j
            start = i
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            if i > start:
                out.append(text[start:i])
            is_osc = code == 0x9D
            j = i + 1
            next_st = _advance_cached(text, "\x1b\\", next_st, j)
            next_c1_st = _advance_cached(text, "\x9c", next_c1_st, j)
            best = -1
            advance = 0
            if next_st != -1:
                best = next_st
                advance = 2
            if next_c1_st != -1 and (best == -1 or next_c1_st < best):
                best = next_c1_st
                advance = 1
            if is_osc:
                next_bel = _advance_cached(text, "\x07", next_bel, j)
                if next_bel != -1 and (best == -1 or next_bel < best):
                    best = next_bel
                    advance = 1
            i = n if best == -1 else best + advance
            start = i
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            if i > start:
                out.append(text[start:i])
            if ch == "\n":
                out.append("\n" if preserve_newline else " ")
            elif ch == "\r":
                if preserve_newline:
                    if i + 1 >= n or text[i + 1] != "\n":
                        out.append("\n")
                else:
                    if i + 1 >= n or text[i + 1] != "\n":
                        out.append(" ")
            elif ch == "\t":
                out.append(" ")
            i += 1
            start = i
            continue
        if code >= 0xA0:
            cat = unicodedata.category(ch)
            if cat in ("Zl", "Zp"):
                if i > start:
                    out.append(text[start:i])
                out.append("\n" if preserve_newline else " ")
                i += 1
                start = i
                continue
            if cat in ("Cf", "Cs"):
                if i > start:
                    out.append(text[start:i])
                i += 1
                start = i
                continue
        i += 1
    if start < n:
        out.append(text[start:])
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    """Redact PEM header/body blocks and bare BEGIN headers in O(N)."""
    if _PEM_BEGIN not in text:
        return text
    marker_len = len(_PEM_BEGIN)
    n = len(text)
    out: list[str] = []
    pos = 0
    next_dashes = -2
    next_nl = -2
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        label_start = start + marker_len
        header_limit = min(n, label_start + _MAX_PEM_HEADER_SCAN)
        next_nl = _advance_cached(text, "\n", next_nl, label_start)
        if next_nl != -1 and next_nl < header_limit:
            header_limit = next_nl
        next_dashes = _advance_cached(text, "-----", next_dashes, label_start)
        if next_dashes == -1 or next_dashes > header_limit:
            out.append(_REDACTED_PEM)
            pos = n
            break
        hdr_end = next_dashes
        label = text[label_start:hdr_end]
        if not label or label.strip() != label or any(ch not in _PEM_LABEL_CHARS for ch in label):
            out.append(_REDACTED_PEM)
            pos = label_start
            continue
        end_marker = _PEM_END_PREFIX + label + "-----"
        end_idx = text.find(end_marker, hdr_end + 5)
        out.append(_REDACTED_PEM)
        if end_idx == -1:
            pos = n
            break
        pos = end_idx + len(end_marker)
    return "".join(out)


def _scan_quoted_end(text: str, start: int, limit: int) -> int:
    quote = text[start]
    j = start + 1
    while j < limit:
        ch = text[j]
        if ch == "\\" and j + 1 < limit:
            j += 2
            continue
        if ch == quote:
            return j + 1
        j += 1
    return limit


def _is_redacted_marker(text: str, pos: int, limit: int) -> int:
    for marker in (_REDACTED_AUTH, _REDACTED_PEM, _REDACTED):
        mlen = len(marker)
        if text.startswith(marker, pos):
            end = pos + mlen
            if end >= limit or text[end] in _AUTH_TOKEN_STOP:
                return end
    return -1


def _scan_auth_tok_end(text: str, pos: int, limit: int) -> int:
    j = pos
    while j < limit and text[j] not in _AUTH_TOKEN_STOP:
        j += 1
    return j


def _peek_kv_key(text: str, pos: int, limit: int) -> tuple[str, int] | None:
    """Return (lower_key, eq_end_pos) when text[pos:] begins with key[ \t]*=[ \t]*."""
    j = pos
    while j < limit and (text[j].isalnum() or text[j] in "_-."):
        j += 1
    if j == pos:
        return None
    k_end = j
    while j < limit and text[j] in (" ", "\t"):
        j += 1
    if j >= limit or text[j] != "=":
        return None
    j += 1
    while j < limit and text[j] in (" ", "\t"):
        j += 1
    return text[pos:k_end].lower(), j


def _scan_param_auth_value(text: str, pos: int, limit: int) -> int:
    """Consume multi-part param-style auth header values (Digest, Hawk, AWS4, OAuth)."""
    end = pos
    saw_param = False
    after_comma = False
    while end < limit:
        ws = end
        while ws < limit and text[ws] in (" ", "\t"):
            ws += 1
        if ws >= limit or text[ws] in (")", "]", "}", ">", "\n"):
            break
        kv = _peek_kv_key(text, ws, limit)
        if kv is not None:
            key, val_pos = kv
            if not after_comma and key in _AUTH_LOG_FIELD_KEYS:
                break
            saw_param = True
            if val_pos < limit and text[val_pos] in ('"', "'"):
                v_end = _scan_quoted_end(text, val_pos, limit)
            else:
                v_end = val_pos
                while v_end < limit and text[v_end] not in (" ", "\t", ",", ")", "]", "}", ">", "\n"):
                    v_end += 1
            end = v_end
            cpos = end
            while cpos < limit and text[cpos] in (" ", "\t"):
                cpos += 1
            if cpos < limit and text[cpos] == ",":
                end = cpos + 1
                after_comma = True
            else:
                after_comma = False
            continue
        if not saw_param:
            if text[ws] in ('"', "'"):
                end = _scan_quoted_end(text, ws, limit)
            else:
                end = _scan_auth_tok_end(text, ws, limit)
        break
    return end


def _scan_auth_header_value_end(text: str, val_start: int, limit: int) -> int:
    if val_start >= limit:
        return val_start
    if text[val_start] in ('"', "'"):
        return _scan_quoted_end(text, val_start, limit)
    tok1_end = _scan_auth_tok_end(text, val_start, limit)
    if tok1_end == val_start:
        return val_start
    tok1 = text[val_start:tok1_end]
    # Guard against swallowing a chained empty header (e.g. "Authorization: Authorization: ").
    if tok1.endswith(":"):
        return val_start
    scheme = tok1.lower()
    if scheme in _AUTH_PARAM_SCHEMES:
        return _scan_param_auth_value(text, tok1_end, limit)
    ws = tok1_end
    while ws < limit and text[ws] in (" ", "\t"):
        ws += 1
    if ws >= limit or text[ws] in (")", "]", "}", ">", ",", ";"):
        return tok1_end
    if _is_redacted_marker(text, ws, limit) != -1:
        return tok1_end
    if scheme in _AUTH_TWO_TOKEN_SCHEMES:
        if text[ws] in ('"', "'"):
            return _scan_quoted_end(text, ws, limit)
        return _scan_auth_tok_end(text, ws, limit)
    # Custom scheme: redact trailing quoted token, key=val params, or second non-log token.
    if text[ws] in ('"', "'"):
        return _scan_quoted_end(text, ws, limit)
    kv = _peek_kv_key(text, ws, limit)
    if kv is not None:
        if kv[0] in _AUTH_LOG_FIELD_KEYS:
            return tok1_end
        return _scan_param_auth_value(text, tok1_end, limit)
    tok2_end = _scan_auth_tok_end(text, ws, limit)
    if tok2_end == ws:
        return tok1_end
    tok2 = text[ws:tok2_end]
    if tok2.endswith(":") or "://" in tok2:
        return tok1_end
    return tok2_end


def _redact_auth_headers(text: str) -> str:
    """Redact Authorization / Proxy-Authorization / X-Authorization and standalone auth tokens."""
    if ":" not in text and " " not in text and "\t" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    next_nl = -2
    while pos < n:
        match = _AUTH_HEADER_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        val_start = match.end()
        next_nl = _advance_cached(text, "\n", next_nl, val_start)
        line_end = n if next_nl == -1 else next_nl
        while val_start < line_end and text[val_start] in (" ", "\t"):
            val_start += 1
        marker_end = _is_redacted_marker(text, val_start, line_end)
        if marker_end != -1:
            out.append(text[pos:marker_end])
            pos = marker_end
            continue
        val_end = _scan_auth_header_value_end(text, val_start, line_end)
        if val_end <= val_start:
            out.append(text[pos : match.end()])
            pos = match.end()
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED_AUTH)
        pos = val_end
    inter = "".join(out)
    return _redact_standalone_auth(inter)


def _looks_like_basic_credential(tok: str) -> bool:
    if len(tok) >= 8:
        return True
    for ch in tok:
        if ch.isdigit() or ch.isupper() or ch in ("=", "+", "/", "-", "_", ":"):
            return True
    return False


def _redact_standalone_auth(text: str) -> str:
    if " " not in text and "\t" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    next_nl = -2
    while pos < n:
        match = _STANDALONE_AUTH_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        scheme_raw = match.group(0).strip().lower()
        val_start = match.end()
        next_nl = _advance_cached(text, "\n", next_nl, val_start)
        line_end = n if next_nl == -1 else next_nl
        if val_start >= line_end or _is_redacted_marker(text, val_start, line_end) != -1:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        if scheme_raw == _SCHEME_BR:
            val_end = (
                _scan_quoted_end(text, val_start, line_end)
                if text[val_start] in ('"', "'")
                else _scan_auth_tok_end(text, val_start, line_end)
            )
            if val_end > val_start:
                out.append(text[pos:val_start])
                out.append(_REDACTED_AUTH)
                pos = val_end
                continue
        elif scheme_raw == _SCHEME_BS:
            if text[val_start] in ('"', "'"):
                val_end = _scan_quoted_end(text, val_start, line_end)
                out.append(text[pos:val_start])
                out.append(_REDACTED_AUTH)
                pos = val_end
                continue
            val_end = _scan_auth_tok_end(text, val_start, line_end)
            tok = text[val_start:val_end]
            if val_end > val_start and _looks_like_basic_credential(tok):
                out.append(text[pos:val_start])
                out.append(_REDACTED_AUTH)
                pos = val_end
                continue
        else:
            if text[val_start] in ('"', "'") or _peek_kv_key(text, val_start, line_end) is not None:
                val_end = _scan_param_auth_value(text, val_start, line_end)
                if val_end > val_start:
                    out.append(text[pos:val_start])
                    out.append(_REDACTED_AUTH)
                    pos = val_end
                    continue
        out.append(text[pos:val_start])
        pos = val_start
    return "".join(out)


def _is_canonical_port_str(port_str: str) -> bool:
    if not port_str or len(port_str) > 5:
        return False
    if not port_str.isascii() or not port_str.isdigit() or port_str.startswith("0"):
        return False
    port = int(port_str)
    return _MIN_PORT <= port <= _MAX_PORT


def _is_valid_host(host: str) -> bool:
    if not host:
        return False
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        if not inner:
            return False
        try:
            ipaddress.IPv6Address(inner)
            return True
        except ValueError:
            return False
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return False
    if "." not in host:
        if host.isascii() and host.isdigit():
            return False
        return _HOST_LABEL_RE.fullmatch(host) is not None
    labels = host.split(".")
    if all(lbl.isascii() and lbl.isdigit() for lbl in labels):
        if len(labels) != 4:
            return False
        for lbl in labels:
            if len(lbl) > 3 or (len(lbl) > 1 and lbl.startswith("0")):
                return False
            if int(lbl) > 255:
                return False
        return True
    return all(_HOST_LABEL_RE.fullmatch(lbl) is not None for lbl in labels)


def _is_valid_host_port(host_port: str) -> bool:
    if not host_port:
        return False
    if host_port.startswith("["):
        close = host_port.find("]")
        if close == -1:
            return False
        host = host_port[: close + 1]
        rest = host_port[close + 1 :]
        if not _is_valid_host(host):
            return False
        if not rest:
            return True
        return rest.startswith(":") and _is_canonical_port_str(rest[1:])
    if ":" in host_port:
        host, sep, port_str = host_port.partition(":")
        if not sep or ":" in port_str:
            return False
        return _is_valid_host(host) and _is_canonical_port_str(port_str)
    return _is_valid_host(host_port)


def _find_scheme_spans(text: str) -> list[tuple[int, int]]:
    """Collect non-overlapping (scheme_start, scheme_end) spans for '<scheme>://' in O(N)."""
    spans: list[tuple[int, int]] = []
    n = len(text)
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            break
        back_limit = max(pos, sep - _MAX_SCHEME_LEN)
        s_start = sep
        while s_start > back_limit and text[s_start - 1] in _URL_SCHEME_CHARS:
            s_start -= 1
        while s_start < sep and text[s_start] not in _URL_SCHEME_START:
            s_start += 1
        if s_start < sep:
            spans.append((s_start, sep + 3))
        pos = sep + 3
    if len(spans) <= 1:
        return spans
    merged: list[tuple[int, int]] = [spans[0]]
    for idx in range(1, len(spans)):
        prev_start, prev_end = merged[-1]
        cur_start, cur_end = spans[idx]
        between = text[prev_end:cur_start]
        if any(ch in _SPAN_MERGE_BLOCKERS for ch in between):
            merged.append((cur_start, cur_end))
            continue
        limit = spans[idx + 1][0] if idx + 1 < len(spans) else n
        j = cur_end
        saw_at = False
        while j < limit:
            ch = text[j]
            if ch == "@":
                saw_at = True
                break
            if ch in _SPAN_MERGE_BLOCKERS:
                break
            j += 1
        if saw_at:
            # Keep e.g. https://usr://@example.test in one span so 'usr://' is redacted.
            merged[-1] = (prev_start, prev_end)
        else:
            merged.append((cur_start, cur_end))
    return merged


def _find_url_cred_at(authority_and_path: str) -> int:
    """Return index of credential '@' to redact up to, or -1 if none."""
    if "@" not in authority_and_path:
        return -1
    first_slash = authority_and_path.find("/")
    prefix_host_port_ok = False
    if first_slash != -1:
        prefix = authority_and_path[:first_slash]
        if "@" not in prefix:
            prefix_host_port_ok = _is_valid_host_port(prefix)
    best = -1
    search = 0
    while True:
        at = authority_and_path.find("@", search)
        if at == -1:
            break
        if first_slash == -1 or at < first_slash:
            best = at
        elif authority_and_path[at - 1] != "/":
            best = at
        elif not prefix_host_port_ok and best == -1:
            best = at
        search = at + 1
    return best


def _scrub_bare_at_segment(text: str) -> str:
    """Redact bare user:pass@host.tld or user/secret@host.tld outside '://' spans in O(N)."""
    if "@" not in text or (":" not in text and "/" not in text):
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    pos = 0
    while pos < n:
        at = text.find("@", pos)
        if at == -1:
            break
        tok_start = at
        while tok_start > pos and text[tok_start - 1] not in _BARE_AT_START_STOP:
            tok_start -= 1
        tok_limit = at + 1
        while tok_limit < n and text[tok_limit] not in _BARE_AT_START_STOP:
            tok_limit += 1
        # Inspect '@' positions inside this single contiguous token from right to left in O(N).
        if text[tok_start] == "/":
            pos = tok_limit
            continue
        first_colon = text.find(":", tok_start, tok_limit)
        first_slash = text.find("/", tok_start, tok_limit)
        chosen_cred_at = -1
        scan_end = tok_limit
        prev_slash = tok_limit
        while True:
            cand_at = text.rfind("@", tok_start, scan_end)
            if cand_at <= tok_start:
                break
            has_colon_or_slash = (first_colon != -1 and first_colon < cand_at) or (
                first_slash != -1 and first_slash < cand_at
            )
            if not has_colon_or_slash:
                break
            host_end = text.find("/", cand_at + 1, min(prev_slash, tok_limit))
            if host_end == -1:
                host_end = min(prev_slash, tok_limit)
            prev_slash = cand_at
            if host_end - (cand_at + 1) <= 255:
                after = text[cand_at + 1 : host_end]
                if ("." in after or ":" in after) and _is_valid_host_port(after):
                    if cand_at - tok_start == len(_REDACTED) and text.startswith(_REDACTED, tok_start):
                        break
                    cred_at = _find_url_cred_at(text[tok_start:host_end])
                    if cred_at > 0 and not (cred_at == len(_REDACTED) and text.startswith(_REDACTED, tok_start)):
                        chosen_cred_at = cred_at
                        break
            scan_end = cand_at
        if chosen_cred_at > 0:
            if tok_start > emit:
                out.append(text[emit:tok_start])
            out.append(_REDACTED)
            emit = tok_start + chosen_cred_at
        pos = tok_limit
    if emit == 0:
        return text
    if emit < n:
        out.append(text[emit:])
    return "".join(out)


def _scrub_url_spans(text: str) -> str:
    if "://" not in text:
        return _scrub_bare_at_segment(text)
    spans = _find_scheme_spans(text)
    if not spans:
        return _scrub_bare_at_segment(text)
    n = len(text)
    out: list[str] = []
    emit = 0
    pos = 0
    changed = False
    for idx, (s_start, s_end) in enumerate(spans):
        if s_start > pos:
            gap = text[pos:s_start]
            scrubbed_gap = _scrub_bare_at_segment(gap)
            if scrubbed_gap is not gap:
                out.append(text[emit:pos])
                out.append(scrubbed_gap)
                emit = s_start
                changed = True
        next_limit = spans[idx + 1][0] if idx + 1 < len(spans) else n
        m_body = _URL_BODY_RUN_RE.match(text, s_end, next_limit)
        body_end = s_end if m_body is None else m_body.end()
        authority_path = text[s_end:body_end]
        cred_at = _find_url_cred_at(authority_path)
        if cred_at > 0:
            if authority_path[:cred_at] != _REDACTED:
                out.append(text[emit:s_end])
                out.append(_REDACTED)
                out.append(authority_path[cred_at:])
                emit = body_end
                changed = True
        elif idx + 1 < len(spans) and body_end == next_limit:
            # Handle outer user:pass/ followed immediately by nested scheme:// (no '@').
            first_slash = authority_path.find("/")
            if first_slash > 0:
                prefix = authority_path[:first_slash]
                if ":" in prefix and prefix != _REDACTED and not _is_valid_host_port(prefix):
                    out.append(text[emit:s_end])
                    out.append(_REDACTED)
                    out.append(authority_path[first_slash:])
                    emit = body_end
                    changed = True
        pos = body_end
    if pos < n:
        tail = text[pos:]
        scrubbed_tail = _scrub_bare_at_segment(tail)
        if scrubbed_tail is not tail:
            out.append(text[emit:pos])
            out.append(scrubbed_tail)
            emit = n
            changed = True
    if not changed:
        return text
    if emit < n:
        out.append(text[emit:])
    return "".join(out)


def _multi_unquote(value: str) -> str:
    cur = value
    for _ in range(_MAX_UNQUOTE_PASSES):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param_key(raw_key: str) -> bool:
    unquoted = _multi_unquote(raw_key) if "%" in raw_key else raw_key
    key = unquoted.strip().lower()
    if not key:
        return False
    if key in _SENSITIVE_KEY_EXACT:
        return True
    if len(key) < 3:
        return False
    return any(sub in key for sub in _SENSITIVE_KEY_SUBSTRS)


def _match_pct_token(text: str, pos: int, n: int) -> tuple[str | None, int]:
    """Decode up to _MAX_UNQUOTE_PASSES layers of %25XX at pos in O(1)."""
    if pos + 2 >= n or text[pos] != "%":
        return None, 0
    cur = pos
    layers = 0
    while layers < _MAX_UNQUOTE_PASSES and cur + 2 < n and text[cur : cur + 3] == "%25":
        cur += 3
        layers += 1
    if layers > 0:
        if cur + 1 < n and text[cur] in _HEX_DIGITS and text[cur + 1] in _HEX_DIGITS:
            byte_val = int(text[cur : cur + 2], 16)
            return chr(byte_val), (cur + 2) - pos
        return None, 0
    if text[pos + 1] in _HEX_DIGITS and text[pos + 2] in _HEX_DIGITS:
        byte_val = int(text[pos + 1 : pos + 3], 16)
        return chr(byte_val), 3
    return None, 0


def _starts_with_known_log_key_eq(text: str, pos: int, n: int) -> bool:
    kv = _peek_kv_key(text, pos, n)
    return kv is not None and kv[0] in _AUTH_LOG_FIELD_KEYS


def _scrub_params_pass(text: str, *, depth: int) -> str:
    """Scrub sensitive query, fragment, matrix (;k=v), and bare k=v parameters in O(N)."""
    if "=" not in text and ("%" not in text or ("3d" not in text and "3D" not in text)):
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    pos = 0
    at_boundary = True
    key_run = _KEY_RUN_RE.match
    val_run = _VAL_RUN_RE.match
    while pos < n:
        ch = text[pos]
        if ch in _PARAM_START_DELIMS:
            pos += 1
            at_boundary = True
            continue
        if ch == "%":
            decoded, consumed = _match_pct_token(text, pos, n)
            if consumed > 0 and decoded is not None and decoded in ("?", "&", "#", ";", " ", "\t", "\r", "\n"):
                pos += consumed
                at_boundary = True
                continue
        if not at_boundary:
            pos += 1
            continue
        # Scan candidate key until '=' or encoded '=' or delimiter.
        k_start = pos
        k_end = pos
        eq_end = -1
        while k_end < n:
            m_k = key_run(text, k_end)
            if m_k is not None:
                k_end = m_k.end()
                if k_end >= n:
                    break
            kc = text[k_end]
            if kc == "=":
                eq_end = k_end + 1
                break
            if kc in _KEY_STOP_CHARS:
                break
            if kc == "%":
                decoded, consumed = _match_pct_token(text, k_end, n)
                if consumed > 0 and decoded is not None:
                    if decoded == "=":
                        eq_end = k_end + consumed
                        break
                    if decoded in ("?", "&", "#", ";", " ", "\t", "\r", "\n"):
                        break
                    k_end += consumed
                    continue
            k_end += 1
        if eq_end == -1 or k_end == k_start:
            pos = k_end if k_end > k_start else k_start + 1
            at_boundary = False
            continue
        raw_key = text[k_start:k_end]
        sensitive = _is_sensitive_param_key(raw_key)
        val_start = eq_end
        if val_start < n and sensitive and text[val_start] in ('"', "'"):
            val_end = _scan_quoted_end(text, val_start, n)
        else:
            val_end = val_start
            while val_end < n:
                m_v = val_run(text, val_end)
                if m_v is not None:
                    val_end = m_v.end()
                    if val_end >= n:
                        break
                vc = text[val_end]
                if vc in _PARAM_VAL_STOP:
                    break
                if vc == ",":
                    if not sensitive:
                        break
                    if (
                        val_end + 1 >= n
                        or text[val_end + 1] in (" ", "\t", "\r", "\n")
                        or _starts_with_known_log_key_eq(text, val_end + 1, n)
                    ):
                        break
                if vc == ")":
                    break
                if vc == "%":
                    decoded, consumed = _match_pct_token(text, val_end, n)
                    if consumed > 0 and decoded is not None and decoded in ("?", "&", "#", ";", " ", "\t", "\r", "\n"):
                        break
                    if consumed > 0:
                        val_end += consumed
                        continue
                val_end += 1
        if val_end > val_start:
            if sensitive:
                if _is_redacted_marker(text, val_start, val_end) != val_end:
                    out.append(text[emit:val_start])
                    out.append(_REDACTED)
                    emit = val_end
            elif depth < _MAX_URL_NEST_DEPTH and "%" in text[val_start:val_end]:
                raw_val = text[val_start:val_end]
                val_lower = raw_val.lower()
                if any(hint in val_lower for hint in _ENCODED_TRIGGER_HINTS):
                    decoded_val = _multi_unquote(raw_val)
                    if decoded_val != raw_val:
                        scrubbed_val = _sanitize_core(decoded_val, depth=depth + 1)
                        if scrubbed_val != decoded_val:
                            out.append(text[emit:val_start])
                            out.append(scrubbed_val)
                            emit = val_end
        pos = val_end
        at_boundary = False
    if emit == 0:
        return text
    if emit < n:
        out.append(text[emit:])
    return "".join(out)


def _sanitize_core(text: str, *, depth: int) -> str:
    step = _strip_ansi(text, preserve_newline=True)
    step = _redact_pem_blocks(step)
    step = _redact_auth_headers(step)
    step = _scrub_url_spans(step)
    step = _scrub_params_pass(step, depth=depth)
    return step


def _sanitize_log_text(raw: object) -> str:
    """Strip ANSI/control chars and redact secrets/credentials/PEM/URLs in O(N)."""
    text = raw if type(raw) is str else str(raw)
    if len(text) > _MAX_SANITIZE_CHARS:
        text = text[:_MAX_SANITIZE_CHARS]
        truncated = True
    else:
        truncated = False
    cleaned = _sanitize_core(text, depth=0)
    if "\n" in cleaned or "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if truncated:
        cleaned += "...[truncated]"
    return cleaned


def _parse_no_local_adb_env_file(text: str) -> bool:
    """Parse STAYTURGID_NO_LOCAL_ADB strictly using '\\n' line splitting."""
    result = False
    for raw_line in text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        if key.strip() != "STAYTURGID_NO_LOCAL_ADB":
            continue
        cleaned = val.strip()
        if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
            cleaned = cleaned[1:-1]
        result = cleaned == "1"
    return result


def _no_local_adb() -> bool:
    try:
        env_flag = _resolve_bool_env("STAYTURGID_NO_LOCAL_ADB")
    except ValueError:
        return False
    if env_flag is not None:
        return env_flag == "1"
    try:
        stg_dir = _validate_abs_path(STG, label="STG")
        raw = _read_regular_file_bytes(stg_dir, "env", max_bytes=_MAX_ENV_BYTES)
        text = raw.decode("utf-8", errors="strict")
    except (OSError, ValueError, UnicodeDecodeError):
        return False
    return _parse_no_local_adb_env_file(text)


def _stamp_path(verb: str) -> str:
    safe_verb = _validate_verb(verb)
    state_dir = _validate_abs_path(STATE, label="STATE")
    return os.path.join(state_dir, f"peer_keepalive_{safe_verb}")


def _recent(verb: str) -> bool:
    safe_verb = _validate_verb(verb)
    interval = _validate_interval_sec(MIN_INTERVAL_SEC)
    try:
        state_dir = _validate_abs_path(STATE, label="STATE")
        mtime = _stat_regular_mtime(state_dir, f"peer_keepalive_{safe_verb}")
        age = time.time() - mtime
        return math.isfinite(age) and age < interval
    except (OSError, ValueError):
        return False


def _touch(verb: str) -> None:
    try:
        safe_verb = _validate_verb(verb)
        state_dir = _validate_abs_path(STATE, label="STATE")
        payload = str(int(time.time())).encode("ascii")
        _atomic_write_dirfd(state_dir, f"peer_keepalive_{safe_verb}", payload, create_dir=True)
    except (OSError, ValueError):
        pass


def _log(msg: str) -> None:
    safe_msg = _sanitize_log_text(msg)
    line = (time.strftime("%Y-%m-%d %H:%M:%S") + " [peer-keepalive] " + safe_msg + "\n").encode("utf-8", "replace")
    try:
        stg_dir = _validate_abs_path(STG, label="STG")
        logs_dir = os.path.join(stg_dir, "logs")
        _append_log_dirfd(logs_dir, "peer-keepalive.log", line, create_dir=True)
    except (OSError, ValueError):
        pass
    # Also append to shared watchdog log when present.
    try:
        sd = _resolve_sd_dir()
        sd_logs = os.path.join(sd, "logs")
        _append_log_dirfd(sd_logs, "watchdog.log", line, create_dir=False)
    except (OSError, ValueError):
        pass


def ensure_shizuku() -> bool:
    try:
        _validate_interval_sec(MIN_INTERVAL_SEC)
    except ValueError as e:
        _log("shizuku invalid interval: %s" % e)
        return False
    if _recent("shizuku"):
        return True
    try:
        import stayturgid_peer_bootstrap as peer
    except ImportError as e:
        _log("shizuku skip: %s" % e)
        return False
    # Cheap local check via pgrep if we somehow have shell — usually skip on Fire.
    try:
        ok_raw, detail_raw = peer.bootstrap_shizuku()
    except Exception as e:
        _touch("shizuku")
        _log("FAIL shizuku: %s" % e)
        return False
    ok = ok_raw is True
    detail = detail_raw if type(detail_raw) is str else repr(detail_raw)
    _touch("shizuku")
    _log(("OK" if ok else "FAIL") + " shizuku: " + detail)
    return ok


def ensure_handsets() -> bool:
    try:
        _validate_interval_sec(MIN_INTERVAL_SEC)
    except ValueError as e:
        _log("handsets invalid interval: %s" % e)
        return False
    if _recent("handsets"):
        return True
    try:
        import stayturgid_handsets as hs
    except ImportError as e:
        _log("handsets skip: %s" % e)
        return False
    try:
        if not hs.enabled() or not hs.available():
            _log("handsets unavailable")
            return False
        port = hs._default_port()
        if type(port) is not int or port < _MIN_PORT or port > _MAX_PORT:
            _log("FAIL handsets: invalid port")
            return False
        if hs.ping(port):
            _touch("handsets")
            _log("handsets already up port=%d" % port)
            return True
        hs.start(port)
        ok = hs.ping(port) is True
        _touch("handsets")
        _log(("OK" if ok else "FAIL") + " handsets start port=%d" % port)
        return ok
    except Exception as e:
        _touch("handsets")
        _log("FAIL handsets: %s" % e)
        return False


def main(argv=None) -> int:
    try:
        argv = argv if argv is not None else sys.argv[1:]
        if type(argv) not in (list, tuple):
            sys.stderr.write("usage: stayturgid_peer_keepalive.py [shizuku|handsets]...\n")
            return 2
        try:
            _resolve_home()
            _resolve_interval_sec()
            _validate_interval_sec(MIN_INTERVAL_SEC)
            no_local_env = _resolve_bool_env("STAYTURGID_NO_LOCAL_ADB")
            bootstrap_env = _resolve_bool_env("STAYTURGID_PEER_BOOTSTRAP")
        except ValueError as exc:
            sys.stderr.write(f"stayturgid_peer_keepalive: {_sanitize_log_text(exc)}\n")
            return 1
        if no_local_env is None:
            if not _no_local_adb():
                return 0
        elif no_local_env != "1":
            return 0
        if bootstrap_env == "0":
            return 0
        verbs = argv or ["shizuku", "handsets"]
        for v in verbs:
            if type(v) is not str or v not in _ALLOWED_VERBS:
                sys.stderr.write("usage: stayturgid_peer_keepalive.py [shizuku|handsets]...\n")
                return 2
        rc = 0
        for v in verbs:
            if v == "shizuku":
                if not ensure_shizuku():
                    rc = 1
            elif v == "handsets":
                if not ensure_handsets():
                    rc = 1
        return rc
    except KeyboardInterrupt:
        sys.stderr.write("stayturgid_peer_keepalive: interrupted\n")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
