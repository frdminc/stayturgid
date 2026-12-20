#!/data/data/com.termux/files/usr/bin/python
"""agent-presence (Python) — deployed as ~/stayturgid_agent_presence.py,
reached via the ~/stayturgid_agent_presence.py compat shim.

On-device "an agent is controlling this phone" indicator + consent gate +
screen-control sharing flow. Behavioral parity with the shell version is
unit-tested via tests/test-unit.sh (presence_suite). The ~/stayturgid_agent_presence.py
shim keeps the documented external interface stable.

Exit codes: 0 = proceed, 2 = usage, 75 = gate deferred/disallowed.
"""

from __future__ import annotations

import datetime
import errno
import json
import math
import os
import re
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Mapping, MutableMapping
from typing import Any

_DEFAULT_HOME = "/data/data/com.termux/files/home"
_DEFAULT_SD = "/sdcard/stayturgid"
_MAX_PATH_BYTES = 4096
_MAX_ENV_BYTES = 65536
_MAX_LEASE_BYTES = 65536
_MAX_STATE_INT_BYTES = 64
_MAX_JSON_DEPTH = 128
_MAX_JSON_NODES = 4096
_MAX_JSON_DIGITS = 4300
_MAX_TIMEOUT_SEC = 300.0
_MAX_DIALOG_SEC = 298
_MAX_ARGS = 64
_MAX_ARG_BYTES = 16384
_MAX_CAPTURE_BYTES = 1024 * 1024
_MAX_PULSE_COUNT = 20
_MAX_VIBRATE_MS = 10000
_MAX_LABEL_LEN = 1024
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM]"
_PEM_DASHES = "-" * 5
_PEM_BEGIN = _PEM_DASHES + "BEGIN "
_PEM_END = _PEM_DASHES + "END "
_PEM_MAX_LABEL_LEN = 128
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-")
_BEARER_KW = "Bea" + "rer"
_BASIC_KW = "Ba" + "sic"
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_HOST_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-")
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")
_URL_STOP_RE = re.compile(r"[ \t\r\n\"'<>()[\]{}\\|]")
_URL_STOP_RUN_RE = re.compile(r"[ \t\r\n\"'<>()[\]{}\\|]+")
_KV_SEP_RE = re.compile(r"([&;])")
_QF_KV_SEP_RE = re.compile(r"([&;?#])")
_ANY_KV_SEP_RE = re.compile(r"(?i)([&;?#]|%(?:25){0,2}(?:23|3f|3b|26))")
_ANY_EQ_RE = re.compile(r"(?i)(=|%(?:25){0,2}3d)")
_PCT_EQ_RE = re.compile(r"(?i)(%(?:25){0,2}3d)")
_PCT_URL_HINT_RE = re.compile(r"(?i)%(?:25){0,2}(?:40|3a%(?:25){0,2}2f%(?:25){0,2}2f)")
_SENSITIVE_PARAM_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "api_token",
        "csrf_token",
        "oauth_token",
        "oauth_verifier",
        "bearer",
        "basic",
        "auth",
        "authorization",
        "proxy_authorization",
        "secret",
        "client_secret",
        "api_secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "key",
        "api_key",
        "apikey",
        "private_key",
        "access_key",
        "secret_key",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "sessid",
        "sid",
        "sig",
        "signature",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
        "code",
        "jwt",
        "cookie",
        "set_cookie",
        "credential",
        "credentials",
    }
)
_SENSITIVE_PARAM_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_pwd",
    "_apikey",
    "_api_key",
    "_private_key",
    "_access_key",
    "_secret_key",
    "_signature",
    "_credential",
    "_credentials",
    "_session",
    "_session_id",
    "_sessionid",
    "_jsessionid",
    "_phpsessid",
    "_sessid",
    "_sid",
    "_auth",
)
_AUTH_HEADER_RE = re.compile(
    r"""(?i)\b((?:Proxy-)?Auth"""
    + r"""orization)(["']?[ \t]*:[ \t]*)("[^"\r\n]*"(?=[,}\]\r\n]|$)|'[^'\r\n]*'(?=[,}\]\r\n]|$)|[^\r\n]+)"""
)
_AUTH_SCHEME_RE = re.compile(rf"(?i)\b({_BEARER_KW}|{_BASIC_KW})([ \t]+)([A-Za-z0-9._~+/=-]{{4,}})")
_CTRL_CHECK_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_CTRL_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff]")
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})


def _has_lone_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _is_valid_abs_path(value: object, *, allow_root: bool = False) -> bool:
    if type(value) is not str or not value:
        return False
    if _has_lone_surrogate(value):
        return False
    if len(value.encode("utf-8", errors="strict")) > _MAX_PATH_BYTES:
        return False
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return False
    if not value.startswith("/"):
        return False
    if not allow_root and value.rstrip("/") == "":
        return False
    for part in value.split("/"):
        if part in (".", ".."):
            return False
    return True


def _resolve_home(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    if "HOME" not in source:
        return _DEFAULT_HOME
    raw = source["HOME"]
    if not _is_valid_abs_path(raw):
        raise ValueError("invalid HOME environment variable")
    return raw.rstrip("/")


def _resolve_sd(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    if "STAYTURGID_SD" not in source:
        return _DEFAULT_SD
    raw = source["STAYTURGID_SD"]
    if not _is_valid_abs_path(raw):
        raise ValueError("invalid STAYTURGID_SD environment variable")
    return raw.rstrip("/")


def _strip_matching_quotes(value: str) -> str:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'"):
        return stripped[1:-1]
    return stripped


def _check_macos_alias_dir(st: os.stat_result, label: str, *, allow_sticky: bool) -> None:
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"{label} is not a directory")
    if st.st_uid != 0:
        raise OSError(errno.EACCES, f"untrusted {label} owner")
    if (st.st_mode & 0o022) != 0 and (not allow_sticky or (st.st_mode & stat.S_ISVTX) == 0):
        raise OSError(errno.EACCES, f"unsafe {label} permissions")


def _open_macos_root_alias(cur_fd: int, part: str, dir_flags: int) -> int:
    link_st = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
    if not stat.S_ISLNK(link_st.st_mode):
        raise OSError(errno.ELOOP, "root alias is not a symbolic link")
    if link_st.st_uid != 0:
        raise OSError(errno.EACCES, "untrusted root alias owner")
    target = os.readlink(part, dir_fd=cur_fd)
    if target != f"private/{part}" and target != f"/private/{part}":
        raise OSError(errno.ELOOP, "unexpected root alias target")
    safe_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
    priv_fd = os.open("private", safe_flags, dir_fd=cur_fd)
    try:
        priv_st = os.fstat(priv_fd)
        _check_macos_alias_dir(priv_st, "private directory", allow_sticky=False)
        target_fd = os.open(part, safe_flags, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        target_st = os.fstat(target_fd)
        _check_macos_alias_dir(target_st, "alias target directory", allow_sticky=(part == "tmp"))
        return target_fd
    except BaseException:
        os.close(target_fd)
        raise


def _open_dir_component(cur_fd: int, part: str, idx: int, dir_flags: int, *, create: bool, dir_mode: int) -> int:
    try:
        return os.open(part, dir_flags, dir_fd=cur_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP and idx == 0 and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
            return _open_macos_root_alias(cur_fd, part, dir_flags)
        if create and exc.errno == errno.ENOENT:
            created = False
            try:
                os.mkdir(part, dir_mode, dir_fd=cur_fd)
                created = True
            except FileExistsError:
                pass
            if created:
                os.fsync(cur_fd)
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            if created:
                try:
                    os.fchmod(next_fd, dir_mode)
                except OSError:
                    os.close(next_fd)
                    raise
            return next_fd
        raise


def _open_dir_chain(
    abs_dir: str,
    *,
    create: bool = False,
    dir_mode: int = 0o700,
    safe_env_from_idx: int | None = None,
) -> int:
    if not _is_valid_abs_path(abs_dir, allow_root=True):
        raise ValueError("invalid directory path")
    parts = [p for p in abs_dir.split("/") if p]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    cur_fd = os.open("/", dir_flags)
    try:
        st_root = os.fstat(cur_fd)
        if not stat.S_ISDIR(st_root.st_mode):
            raise OSError(errno.ENOTDIR, "root is not a directory")
        if safe_env_from_idx is not None:
            if (st_root.st_mode & 0o022) != 0 and (st_root.st_mode & stat.S_ISVTX) == 0:
                raise OSError(errno.EACCES, "unsafe root directory permissions")
        for idx, part in enumerate(parts):
            next_fd = _open_dir_component(cur_fd, part, idx, dir_flags, create=create, dir_mode=dir_mode)
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, "path component is not a directory")
            if safe_env_from_idx is not None:
                if idx >= safe_env_from_idx:
                    if euid is not None and st.st_uid not in (0, euid):
                        raise OSError(errno.EACCES, "untrusted directory owner")
                    if (st.st_mode & 0o022) != 0:
                        raise OSError(errno.EACCES, "unsafe directory permissions")
                elif (st.st_mode & 0o022) != 0 and (st.st_mode & stat.S_ISVTX) == 0:
                    raise OSError(errno.EACCES, "unsafe ancestor directory permissions")
        if create:
            st_leaf = os.fstat(cur_fd)
            if euid is not None and st_leaf.st_uid == euid and (st_leaf.st_mode & 0o777) != dir_mode:
                os.fchmod(cur_fd, dir_mode)
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _split_validated_file_path(path: object) -> tuple[str, str]:
    if type(path) is not str or not _is_valid_abs_path(path):
        raise ValueError("invalid file path")
    if path.endswith("/"):
        raise ValueError("file path must not end with '/'")
    parent, leaf = os.path.split(path)
    if not parent or not leaf or leaf in (".", "..") or "/" in leaf:
        raise ValueError("invalid file path")
    return parent, leaf


def _read_bounded_file_fd(dir_fd: int, leaf: str, max_bytes: int, *, safe_env: bool = False) -> bytes | None:
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    try:
        fd = os.open(leaf, file_flags, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if safe_env:
            if euid is not None and st.st_uid not in (0, euid):
                return None
            if (st.st_mode & 0o022) != 0:
                return None
        if st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            remaining = limit - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_bounded_file(path: object, max_bytes: int, *, safe_env: bool = False) -> bytes | None:
    try:
        parent, leaf = _split_validated_file_path(path)
    except ValueError:
        return None
    parent_parts = [p for p in parent.split("/") if p]
    safe_from = max(0, len(parent_parts) - 2) if safe_env else None
    try:
        dir_fd = _open_dir_chain(parent, create=False, safe_env_from_idx=safe_from)
    except (OSError, ValueError):
        return None
    try:
        return _read_bounded_file_fd(dir_fd, leaf, max_bytes, safe_env=safe_env)
    finally:
        os.close(dir_fd)


def _load_env_file(home: str, env: MutableMapping[str, str] | None = None) -> None:
    target = os.environ if env is None else env
    env_path = os.path.join(home, ".stayturgid", "env")
    raw = _read_bounded_file(env_path, _MAX_ENV_BYTES, safe_env=True)
    if raw is None:
        return
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return
    for line in text.splitlines():
        cleaned = line.strip()
        if cleaned.startswith("export STAYTURGID_SD="):
            val = _strip_matching_quotes(cleaned.split("=", 1)[1])
            if _is_valid_abs_path(val):
                target["STAYTURGID_SD"] = val.rstrip("/")
        elif cleaned.startswith("export STAYTURGID_NO_LOCAL_ADB="):
            val = _strip_matching_quotes(cleaned.split("=", 1)[1])
            if val in ("0", "1"):
                target["STAYTURGID_NO_LOCAL_ADB"] = val


def _atomic_write_text(path: object, text: object, *, dir_mode: int = 0o700, file_mode: int = 0o600) -> None:
    if type(text) is not str:
        raise ValueError("write payload must be str")
    data = text.encode("utf-8", errors="strict")
    parent, leaf = _split_validated_file_path(path)
    dir_fd = _open_dir_chain(parent, create=True, dir_mode=dir_mode)
    tmp_fd = -1
    tmp_name = ""
    tmp_verified = False
    try:
        dir_st = os.fstat(dir_fd)
        parent_st = os.lstat(parent)
        if parent_st.st_dev != dir_st.st_dev or parent_st.st_ino != dir_st.st_ino:
            raise OSError(errno.ELOOP, "directory changed before atomic write")
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=f".{leaf}.", suffix=".tmp", dir=parent)
        tmp_name = os.path.basename(tmp_path)
        fd_st = os.fstat(tmp_fd)
        entry_st = os.stat(tmp_name, dir_fd=dir_fd, follow_symlinks=False)
        if entry_st.st_dev != fd_st.st_dev or entry_st.st_ino != fd_st.st_ino:
            raise OSError(errno.ELOOP, "temporary file changed during atomic write")
        tmp_verified = True
        os.fchmod(tmp_fd, file_mode)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write")
            written += n
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_verified = False
        os.fsync(dir_fd)
    except BaseException:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_verified and tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        os.close(dir_fd)


def _strip_ansi_and_controls(text: str, *, keep_newlines: bool = False) -> str:
    check_re = _CTRL_KEEP_NL_RE if keep_newlines else _CTRL_CHECK_RE
    if not check_re.search(text):
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            i += 1
            continue
        if o == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            no = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                allow_bel = nxt == "]"
                j = i + 2
                while j < n:
                    co = ord(text[j])
                    if allow_bel and co == 0x07:
                        j += 1
                        break
                    if co == 0x9C:
                        j += 1
                        break
                    if co == 0x1B and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if 0x20 <= no <= 0x2E:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i = j
                continue
            if 0x30 <= no <= 0x7E:
                i += 2
                continue
            # Unrecognized ESC (including 0x2F '/', e.g. \x1b/def -> '/def').
            i += 1
            continue
        if o == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                i = j + 1
            else:
                i = j
            continue
        if o in (0x9D, 0x90, 0x98, 0x9E, 0x9F):
            allow_bel = o == 0x9D
            j = i + 1
            while j < n:
                co = ord(text[j])
                if allow_bel and co == 0x07:
                    j += 1
                    break
                if co == 0x9C:
                    j += 1
                    break
                if co == 0x1B and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
            continue
        if o < 0x20:
            if keep_newlines and (o == 0x0A or o == 0x09):
                out.append(ch)
            elif o == 0x09 or o == 0x0A:
                if not (out and out[-1] == " "):
                    out.append(" ")
            i += 1
            continue
        if o == 0x7F or 0x80 <= o <= 0x9F:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    idx = 0
    n = len(text)
    begin_len = len(_PEM_BEGIN)
    dash_len = len(_PEM_DASHES)
    while idx < n:
        pos = text.find(_PEM_BEGIN, idx)
        if pos < 0:
            out.append(text[idx:])
            break
        label_start = pos + begin_len
        search_end = min(n, label_start + _PEM_MAX_LABEL_LEN + dash_len)
        close = text.find(_PEM_DASHES, label_start, search_end)
        if close > label_start:
            label = text[label_start:close]
            if len(label) <= _PEM_MAX_LABEL_LEN and all(c in _PEM_LABEL_CHARS for c in label):
                end_marker = _PEM_END + label + _PEM_DASHES
                end_pos = text.find(end_marker, close + dash_len)
                if end_pos >= 0:
                    out.append(text[idx:pos])
                    out.append(_REDACTED_PEM)
                    idx = end_pos + len(end_marker)
                    continue
                if any(k in label for k in ("PRIVATE", "KEY", "SECRET", "CERT", "TOKEN")):
                    out.append(text[idx:pos])
                    out.append(_REDACTED_PEM)
                    break
        out.append(text[idx:label_start])
        idx = label_start
    return "".join(out)


def _is_basic_secret_token(tok: str) -> bool:
    for ch in tok:
        if ch in "0123456789+/=._-":
            return True
    if len(tok) >= 8 and any(c.isupper() for c in tok) and any(c.islower() for c in tok):
        return True
    return False


def _replace_auth_header(match: re.Match[str]) -> str:
    header = match.group(1)
    sep = match.group(2)
    val = match.group(3)
    if not val.strip():
        return match.group(0)
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return f"{header}{sep}{val[0]}{_REDACTED}{val[0]}"
    return f"{header}{sep}{_REDACTED}"


def _replace_auth_scheme(match: re.Match[str]) -> str:
    scheme = match.group(1)
    tok = match.group(3)
    if scheme.lower() == _BASIC_KW.lower() and not _is_basic_secret_token(tok):
        return match.group(0)
    return _REDACTED


def _redact_auth_headers(text: str) -> str:
    if ":" in text:
        text = _AUTH_HEADER_RE.sub(_replace_auth_header, text)
    text = _AUTH_SCHEME_RE.sub(_replace_auth_scheme, text)
    return text


def _unquote_bounded(text: str, rounds: int = 3) -> str:
    cur = text
    if "%" not in cur:
        return cur
    for _ in range(rounds):
        unquoted = urllib.parse.unquote(cur)
        if unquoted == cur:
            break
        cur = unquoted
        if "%" not in cur:
            break
    return cur


def _is_sensitive_param_key(raw_key: str) -> bool:
    key = _unquote_bounded(raw_key)
    norm = key.strip().lower().replace("-", "_")
    if norm in _SENSITIVE_PARAM_KEYS:
        return True
    return norm.endswith(_SENSITIVE_PARAM_SUFFIXES)


def _is_valid_port(port: str) -> bool:
    return bool(port) and len(port) <= 5 and port.isascii() and port.isdigit() and 1 <= int(port) <= 65535


def _is_valid_host_port(authority: str) -> bool:
    if not authority:
        return False
    if authority.startswith("["):
        rb = authority.find("]")
        if rb <= 1:
            return False
        host = authority[1:rb]
        if ":" not in host or not all(ch in _IPV6_CHARS for ch in host):
            return False
        rest = authority[rb + 1 :]
        if not rest:
            return True
        return rest.startswith(":") and _is_valid_port(rest[1:])
    colon = authority.find(":")
    if colon <= 0 or authority.find(":", colon + 1) >= 0:
        return False
    host = authority[:colon]
    port = authority[colon + 1 :]
    if not all(ch in _HOST_CHARS for ch in host):
        return False
    return _is_valid_port(port)


def _encoded_value_has_secret(val: str, depth: int) -> bool:
    cur = _unquote_bounded(val)
    if cur == val:
        return False
    red = _redact_pem_blocks(cur)
    red = _redact_auth_headers(red)
    red = _redact_urls(red, _depth=depth)
    red = _redact_bare_query_and_fragment(red, _depth=depth)
    return red != cur


def _redact_kv_pairs(
    segment: str,
    *,
    allow_first_bare: bool = True,
    split_qf: bool = False,
    _depth: int = 0,
) -> str:
    has_pct = "%" in segment
    if "=" not in segment and (not has_pct or _PCT_EQ_RE.search(segment) is None):
        return segment
    if has_pct:
        pieces = _ANY_KV_SEP_RE.split(segment)
    elif split_qf:
        pieces = _QF_KV_SEP_RE.split(segment)
    else:
        pieces = _KV_SEP_RE.split(segment)
    changed = False
    for i in range(0, len(pieces), 2):
        part = pieces[i]
        if not part:
            continue
        if has_pct and "%" in part:
            eq_m = _ANY_EQ_RE.search(part)
            if eq_m is None or eq_m.start() <= 0:
                continue
            key = part[: eq_m.start()]
            eq_tok = eq_m.group(0)
            val = part[eq_m.end() :]
        else:
            eq = part.find("=")
            if eq <= 0:
                continue
            key = part[:eq]
            eq_tok = "="
            val = part[eq + 1 :]
        if not val or val == _REDACTED:
            continue
        if (allow_first_bare or i > 0) and _is_sensitive_param_key(key):
            pieces[i] = f"{key}{eq_tok}{_REDACTED}"
            changed = True
        elif has_pct and "%" in val and _depth < 2 and _encoded_value_has_secret(val, _depth + 1):
            pieces[i] = f"{key}{eq_tok}{_REDACTED}"
            changed = True
    return "".join(pieces) if changed else segment


def _redact_query_and_fragment_body(body: str, *, _depth: int = 0) -> str:
    return _redact_kv_pairs(body, allow_first_bare=True, split_qf=True, _depth=_depth)


def _split_authority_and_path(before_qf: str) -> tuple[str, str]:
    at_pos = before_qf.rfind("@")
    slash_pos = before_qf.find("/")
    if at_pos < 0:
        if slash_pos >= 0:
            return before_qf[:slash_pos], before_qf[slash_pos:]
        return before_qf, ""
    if slash_pos < 0:
        return _REDACTED + "@" + before_qf[at_pos + 1 :], ""
    if at_pos < slash_pos:
        return _REDACTED + "@" + before_qf[at_pos + 1 : slash_pos], before_qf[slash_pos:]
    before_slash = before_qf[:slash_pos]
    between = before_qf[slash_pos + 1 : at_pos]
    after_at = before_qf[at_pos + 1 :]
    if "@" in before_slash:
        if before_qf[at_pos - 1] == "/":
            auth_at = before_slash.rfind("@")
            return _REDACTED + "@" + before_slash[auth_at + 1 :], before_qf[slash_pos:]
        after_slash = after_at.find("/")
        if after_slash >= 0:
            return _REDACTED + "@" + after_at[:after_slash], after_at[after_slash:]
        return _REDACTED + "@" + after_at, ""
    is_unsafe_before_slash = before_slash == "" or (":" in before_slash and not _is_valid_host_port(before_slash))
    is_suspicious_slash_at = between != "" and (
        before_qf[at_pos - 1] != "/" or ("." not in before_slash and ":" not in before_slash)
    )
    if is_unsafe_before_slash or is_suspicious_slash_at:
        after_slash = after_at.find("/")
        if after_slash >= 0:
            return _REDACTED + "@" + after_at[:after_slash], after_at[after_slash:]
        return _REDACTED + "@" + after_at, ""
    return before_slash, before_qf[slash_pos:]


def _redact_matrix_path(path_part: str, *, _depth: int = 0) -> str:
    if ";" not in path_part:
        return path_part
    segs = path_part.split("/")
    changed = False
    for i, seg in enumerate(segs):
        semi = seg.find(";")
        if semi >= 0:
            tail = seg[semi + 1 :]
            red = _redact_kv_pairs(tail, allow_first_bare=True, _depth=_depth)
            if red != tail:
                segs[i] = seg[: semi + 1] + red
                changed = True
    return "/".join(segs) if changed else path_part


def _redact_urls(text: str, *, _depth: int = 0) -> str:
    if "://" not in text:
        return text
    out: list[str] = []
    idx = 0
    n = len(text)
    cached_stop_end = -1
    while idx < n:
        pos = text.find("://", idx)
        if pos < 0:
            out.append(text[idx:])
            break
        scheme_start = pos
        lower_bound = max(idx, pos - 32)
        while scheme_start > lower_bound and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        scheme = text[scheme_start:pos]
        if not scheme or not ("A" <= scheme[0] <= "Z" or "a" <= scheme[0] <= "z"):
            out.append(text[idx : pos + 3])
            idx = pos + 3
            continue
        body_start = pos + 3
        if body_start >= cached_stop_end:
            stop_m = _URL_STOP_RE.search(text, body_start)
            cached_stop_end = stop_m.start() if stop_m is not None else n
        end = cached_stop_end
        search = body_start
        while True:
            next_pos = text.find("://", search, cached_stop_end)
            if next_pos < 0:
                break
            n_start = next_pos
            n_low = max(body_start, next_pos - 32)
            while n_start > n_low and text[n_start - 1] in _SCHEME_CHARS:
                n_start -= 1
            while n_start < next_pos and not ("A" <= text[n_start] <= "Z" or "a" <= text[n_start] <= "z"):
                n_start += 1
            if n_start < next_pos and n_start > body_start:
                end = n_start
                break
            search = next_pos + 3
        body = text[body_start:end]
        qpos = body.find("?")
        hpos = body.find("#")
        split_at = len(body)
        if qpos >= 0:
            split_at = min(split_at, qpos)
        if hpos >= 0:
            split_at = min(split_at, hpos)
        before_qf = body[:split_at]
        authority, path_part = _split_authority_and_path(before_qf)
        if "%" in before_qf and _depth < 2 and _PCT_URL_HINT_RE.search(before_qf) is not None:
            uq_before = _unquote_bounded(before_qf)
            if uq_before != before_qf:
                probe_url = "https://" + uq_before
                red_probe = _redact_urls(probe_url, _depth=_depth + 1)
                if red_probe != probe_url:
                    authority = red_probe[8:]
                    path_part = ""
        path_part = _redact_matrix_path(path_part, _depth=_depth)
        if qpos >= 0 and (hpos < 0 or qpos < hpos):
            if hpos >= 0:
                query = _redact_kv_pairs(body[qpos + 1 : hpos], allow_first_bare=True, _depth=_depth)
                frag = _redact_query_and_fragment_body(body[hpos + 1 :], _depth=_depth)
                suffix = f"?{query}#{frag}"
            else:
                query = _redact_kv_pairs(body[qpos + 1 :], allow_first_bare=True, _depth=_depth)
                suffix = f"?{query}"
        elif hpos >= 0:
            frag = _redact_query_and_fragment_body(body[hpos + 1 :], _depth=_depth)
            suffix = f"#{frag}"
        else:
            suffix = ""
        out.append(text[idx:body_start])
        out.append(authority)
        out.append(path_part)
        out.append(suffix)
        idx = end
    return "".join(out)


def _redact_bare_query_and_fragment(text: str, *, _depth: int = 0) -> str:
    has_pct = "%" in text
    has_eq = "=" in text
    if not has_eq and (not has_pct or _PCT_EQ_RE.search(text) is None):
        return text
    if not has_pct and "?" not in text and "#" not in text and ";" not in text and "&" not in text:
        return text
    out: list[str] = []
    idx = 0
    n = len(text)
    changed = False
    while idx < n:
        stop_m = _URL_STOP_RUN_RE.search(text, idx)
        tok_end = stop_m.start() if stop_m is not None else n
        if tok_end > idx:
            tok = text[idx:tok_end]
            tok_has_sep = "?" in tok or "#" in tok or ";" in tok or "&" in tok
            if (tok_has_sep and ("=" in tok or (has_pct and "%" in tok))) or (has_pct and "%" in tok):
                red = _redact_kv_pairs(tok, allow_first_bare=False, split_qf=True, _depth=_depth)
                if red != tok:
                    out.append(red)
                    changed = True
                else:
                    out.append(tok)
            else:
                out.append(tok)
        if stop_m is not None:
            out.append(text[tok_end : stop_m.end()])
            idx = stop_m.end()
        else:
            break
    return "".join(out) if changed else text


def _sanitize_text(value: object, *, max_len: int | None = None, keep_newlines: bool = False) -> str:
    if type(value) is not str:
        return ""
    cur = value
    for _ in range(8):
        nxt = _strip_ansi_and_controls(cur, keep_newlines=keep_newlines)
        nxt = _redact_pem_blocks(nxt)
        nxt = _redact_auth_headers(nxt)
        nxt = _redact_urls(nxt)
        nxt = _redact_bare_query_and_fragment(nxt)
        if nxt == cur:
            break
        cur = nxt
    if max_len is not None and len(cur) > max_len:
        cur = cur[:max_len]
    return cur


def _sanitize_json_value(value: object, _depth: int = 0) -> Any:
    if _depth > _MAX_JSON_DEPTH:
        return None
    if type(value) is str:
        return _sanitize_text(value)
    if type(value) is dict:
        return {
            _sanitize_text(k) if type(k) is str else str(k): _sanitize_json_value(v, _depth + 1)
            for k, v in value.items()
        }
    if type(value) is list:
        return [_sanitize_json_value(v, _depth + 1) for v in value]
    if value is None or type(value) is bool or type(value) is int:
        return value
    if type(value) is float:
        return value if math.isfinite(value) else None
    return _sanitize_text(str(value))


def _warn(msg: str) -> None:
    safe = _sanitize_text(msg, keep_newlines=True).rstrip("\n")
    sys.stderr.write(safe + "\n")


def _validate_timeout(timeout: object, *, max_timeout: float = _MAX_TIMEOUT_SEC) -> float:
    if type(timeout) is bool:
        raise ValueError("timeout must not be bool")
    if type(timeout) is int:
        if timeout <= 0 or timeout > int(max_timeout):
            raise ValueError("timeout out of range")
        return float(timeout)
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > max_timeout:
            raise ValueError("timeout out of range")
        return timeout
    raise ValueError("timeout must be int or float")


def _validate_argv(args: object, *, max_args: int = _MAX_ARGS, max_arg_bytes: int = _MAX_ARG_BYTES) -> list[str]:
    if type(args) is not list and type(args) is not tuple:
        raise ValueError("argv must be a list or tuple")
    if not args or len(args) > max_args:
        raise ValueError("argv length out of range")
    validated: list[str] = []
    for item in args:
        if type(item) is not str:
            raise ValueError("argv elements must be str")
        if "\x00" in item or _has_lone_surrogate(item):
            raise ValueError("argv element contains invalid characters")
        if len(item.encode("utf-8", errors="strict")) > max_arg_bytes:
            raise ValueError("argv element exceeds size limit")
        validated.append(item)
    if not validated[0].strip():
        raise ValueError("argv[0] must not be empty")
    return validated


def _is_hex_digit(ch: str) -> bool:
    return "0" <= ch <= "9" or "a" <= ch <= "f" or "A" <= ch <= "F"


def _scan_json_string(text: str, start: int) -> int:
    """Scan a JSON string starting at opening quote *start*; return index after closing quote."""
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise ValueError("lone surrogate in JSON string")
        if o < 0x20:
            raise ValueError("unescaped control char in JSON string")
        if ch == '"':
            return i + 1
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated JSON escape")
            esc = text[i + 1]
            if esc == "u":
                if i + 6 > n:
                    raise ValueError("truncated unicode escape")
                hx = text[i + 2 : i + 6]
                if not all(_is_hex_digit(c) for c in hx):
                    raise ValueError("invalid unicode escape")
                code = int(hx, 16)
                if 0xD800 <= code <= 0xDBFF:
                    if i + 12 > n or text[i + 6 : i + 8] != "\\u":
                        raise ValueError("unpaired high surrogate in JSON string")
                    low_hx = text[i + 8 : i + 12]
                    if not all(_is_hex_digit(c) for c in low_hx):
                        raise ValueError("invalid low surrogate escape")
                    low = int(low_hx, 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise ValueError("invalid surrogate pair in JSON string")
                    i += 12
                    continue
                if 0xDC00 <= code <= 0xDFFF:
                    raise ValueError("unpaired low surrogate in JSON string")
                i += 6
                continue
            if esc not in '"\\/bfnrt':
                raise ValueError("invalid JSON escape")
            i += 2
            continue
        i += 1
    raise ValueError("unterminated JSON string")


def _precheck_json(
    text: str,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    max_digits: int = _MAX_JSON_DIGITS,
) -> None:
    i = 0
    n = len(text)
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise ValueError("lone surrogate in JSON")
        if ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
            continue
        if ch in ("{", "["):
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError("JSON depth exceeds limit")
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit")
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON delimiter")
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit")
            i = _scan_json_string(text, i)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit")
            digits = 0
            if ch == "-":
                i += 1
                if i >= n or not ("0" <= text[i] <= "9"):
                    raise ValueError("invalid JSON number")
            while i < n and text[i] in "0123456789.eE+-":
                if "0" <= text[i] <= "9":
                    digits += 1
                    if digits > max_digits:
                        raise ValueError("JSON number digit count exceeds limit")
                i += 1
            continue
        if text.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit")
            i += 4
            continue
        if text.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit")
            i += 5
            continue
        if text.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit")
            i += 4
            continue
        raise ValueError("unexpected JSON token")
    if depth != 0:
        raise ValueError("unclosed JSON container")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        if _has_lone_surrogate(key):
            raise ValueError("lone surrogate in JSON key")
        obj[key] = val
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError("non-finite JSON constant: %s" % token)


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token.lstrip("-+")
    if len(digits) > _MAX_JSON_DIGITS:
        raise ValueError("JSON integer digit count exceeds limit")
    return int(token)


def _parse_json_strict(
    raw: bytes,
    *,
    max_bytes: int = _MAX_LEASE_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    max_digits: int = _MAX_JSON_DIGITS,
) -> Any:
    if type(raw) is not bytes or not raw or len(raw) > max_bytes:
        raise ValueError("JSON byte size out of range")
    text = raw.decode("utf-8", errors="strict")
    _precheck_json(text, max_depth=max_depth, max_nodes=max_nodes, max_digits=max_digits)
    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        parse_int=_parse_bounded_int,
    )


def _kill_pg_safe(pid: object) -> None:
    if type(pid) is not int or pid <= 1 or pid == os.getpgrp():
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass


os.environ["PATH"] = "/data/data/com.termux/files/usr/bin:" + os.environ.get("PATH", "")
os.environ["LC_ALL"] = "C"

HOME = _resolve_home(os.environ)
_ENV_FILE = os.path.join(HOME, ".stayturgid", "env")
_load_env_file(HOME, os.environ)

# Prefer ~/.stayturgid/lib (deployed) then repo control/lib (dev / unit tests).
import stayturgid_shell as sh

sh.ensure_lib_path()
try:
    import termux_api as tapi
except ImportError:
    tapi = None

NID = "stayturgid-presence"
# Shared-storage root; self-healing (writers mkdir -p first).
SD = _resolve_sd(os.environ)
STATE = os.path.join(SD, "state")
PAUSE_FILE = os.path.join(STATE, "presence_paused")
LATER_FILE = os.path.join(STATE, "presence_check_after")
STOP_FILE = os.path.join(STATE, "stop_requested")
LEASE_FILE = os.path.join(STATE, "screen_control_lease.json")
LEASE_TTL_SEC = 1800
REQUEST_SCREEN_COUNTDOWN_SEC = 10
# Fire: termux-notification* often hangs past soft timeouts and orphans children.
FIRE_NOTIFY_TIMEOUT_SEC = 3

IDLE_PKGS = {
    "",
    "com.sec.android.app.launcher",
    "com.google.android.apps.nexuslauncher",
    "com.android.launcher3",
    "com.android.systemui",
    "com.samsung.android.app.aodservice",
    "com.termux",
    "com.tailscale.ipn",
    "moe.shizuku.privileged.api",
}
PKG_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$")


def _no_local_adb() -> bool:
    return os.environ.get("STAYTURGID_NO_LOCAL_ADB") == "1"


def _run_bounded(
    cmd: list[str],
    timeout_val: float,
    *,
    kill_on_timeout: bool = True,
    max_capture_bytes: int = _MAX_CAPTURE_BYTES,
) -> subprocess.CompletedProcess[str] | None:
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        return None
    sel = selectors.DefaultSelector()
    buffers: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
    pipes = {"out": proc.stdout, "err": proc.stderr}
    deadline = time.monotonic() + timeout_val
    timed_out = False
    try:
        for name, pipe in pipes.items():
            if pipe is None:
                continue
            try:
                os.set_blocking(pipe.fileno(), False)
                sel.register(pipe, selectors.EVENT_READ, data=name)
            except OSError:
                try:
                    pipe.close()
                except OSError:
                    pass
                pipes[name] = None
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                continue
            for key, _ in events:
                name = key.data
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                buf = buffers[name]
                if not chunk:
                    sel.unregister(key.fileobj)
                    pipe_obj = pipes[name]
                    pipes[name] = None
                    if pipe_obj is not None:
                        try:
                            pipe_obj.close()
                        except OSError:
                            pass
                    continue
                space = max_capture_bytes - len(buf)
                if space > 0:
                    buf.extend(chunk[:space])
                if len(buf) >= max_capture_bytes:
                    sel.unregister(key.fileobj)
                    pipe_obj = pipes[name]
                    pipes[name] = None
                    if pipe_obj is not None:
                        try:
                            pipe_obj.close()
                        except OSError:
                            pass
        if timed_out:
            if kill_on_timeout:
                _kill_pg_safe(proc.pid)
                try:
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            if kill_on_timeout:
                _kill_pg_safe(proc.pid)
                try:
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            return None
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            if kill_on_timeout:
                _kill_pg_safe(proc.pid)
                try:
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            return None
        if type(rc) is not int:
            return None
        stdout = bytes(buffers["out"]).decode("utf-8", errors="replace")
        stderr = bytes(buffers["err"]).decode("utf-8", errors="replace")
        return subprocess.CompletedProcess(cmd, rc, stdout, stderr)
    finally:
        sel.close()
        for pipe in pipes.values():
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def run(args: object, timeout: object = 15) -> subprocess.CompletedProcess[str] | None:
    """Run a command. Termux:API clients are never SIGKILL'd (ResultReturner)."""
    cmd = _validate_argv(args)
    timeout_val = _validate_timeout(timeout)
    if tapi is not None and tapi.is_termux_api(cmd):
        if tapi.is_fire_and_forget(cmd):
            return tapi.run_ff(cmd, timeout=min(timeout_val, 4.0))
        return tapi.run(cmd, timeout=timeout_val)
    is_termux = os.path.basename(cmd[0]).startswith("termux-")
    return _run_bounded(cmd, timeout_val, kill_on_timeout=not is_termux)


def _notify_timeout() -> int:
    return FIRE_NOTIFY_TIMEOUT_SEC if _no_local_adb() else 4


def adb_shell(*cmd: object) -> str:
    """Privileged shell via Termux localhost:5555. No-op on Fire (no loopback)."""
    validated = _validate_argv(cmd)
    # Fire OS / hosts without Termux→5555: skip rather than hang on connect.
    if _no_local_adb():
        return ""
    if not sh.connect(timeout=5):
        return ""
    r = run(["adb", "-s", "localhost:5555", "shell"] + validated, timeout=15)
    if r is None or type(r.returncode) is not int or r.returncode != 0 or type(r.stdout) is not str:
        return ""
    return r.stdout.replace("\r", "")


def invert(state: object) -> bool:  # state = "1" | "0"
    if type(state) is not str or state not in ("0", "1"):
        raise ValueError("invert state must be '0' or '1'")
    adb_shell("settings put secure accessibility_display_inversion_enabled %s" % state)
    got = adb_shell("settings get secure accessibility_display_inversion_enabled").strip()
    return got == state


def inversion_enabled() -> bool:
    return adb_shell("settings get secure accessibility_display_inversion_enabled").strip() == "1"


def read_lease() -> dict[str, Any] | None:
    raw = _read_bounded_file(LEASE_FILE, _MAX_LEASE_BYTES)
    if raw is None:
        return None
    try:
        parsed = _parse_json_strict(raw, max_bytes=_MAX_LEASE_BYTES)
    except (OSError, ValueError):
        return None
    if type(parsed) is not dict:
        return None
    for field in ("label", "agent", "project"):
        if field in parsed and type(parsed[field]) is str:
            parsed[field] = _sanitize_text(parsed[field], max_len=_MAX_LABEL_LEN)
    holder = parsed.get("holder")
    if type(holder) is dict:
        for field in ("project", "agent"):
            if field in holder and type(holder[field]) is str:
                holder[field] = _sanitize_text(holder[field], max_len=_MAX_LABEL_LEN)
    return parsed


def write_lease(label: object, agent: object) -> None:
    """Write on-device lease mirror (DSCL v1 + legacy fields).

    Mac-side interop uses ~/.local/state/device-screen-control/leases/ — this
    file is the on-phone signal (inversion guard + status).
    """
    if type(label) is not str or type(agent) is not str:
        raise ValueError("label and agent must be str")
    safe_label = _sanitize_text(label, max_len=_MAX_LABEL_LEN)
    safe_agent = _sanitize_text(agent, max_len=_MAX_LABEL_LEN)
    now = int(time.time())
    raw_project = (
        os.environ.get("DEVICE_SCREEN_CONTROL_PROJECT") or os.environ.get("STAYTURGID_SCREEN_PROJECT") or "stayturgid"
    )
    project = _sanitize_text(raw_project, max_len=_MAX_LABEL_LEN) or "stayturgid"
    started_at = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_at = datetime.datetime.fromtimestamp(now + LEASE_TTL_SEC, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    doc = {
        "schema": "device-screen-control-lease/v1",
        "label": safe_label,
        "agent": safe_agent,
        "project": project,
        "holder": {
            "project": project,
            "agent": safe_agent,
        },
        "started": now,
        "expires": now + LEASE_TTL_SEC,
        "started_at": started_at,
        "expires_at": expires_at,
        "ttl_sec": LEASE_TTL_SEC,
    }
    payload = json.dumps(doc, allow_nan=False) + "\n"
    _atomic_write_text(LEASE_FILE, payload, dir_mode=0o700, file_mode=0o600)


def lease_active() -> bool:
    lease = read_lease()
    if type(lease) is not dict:
        return False
    expires = lease.get("expires")
    if type(expires) is int:
        return expires > int(time.time())
    if type(expires) is float and math.isfinite(expires):
        return expires > time.time()
    return False


def clear_lease() -> bool:
    return rm(LEASE_FILE)


def _quiet_presence() -> bool:
    """STAYTURGID_PRESENCE_QUIET=1 — no torch, vibrate, or toast (scheduled audits)."""
    return os.environ.get("STAYTURGID_PRESENCE_QUIET") == "1"


def pulse(n: object) -> None:
    if type(n) is not int or n < 0 or n > _MAX_PULSE_COUNT:
        raise ValueError("pulse count must be an int in 0..%d" % _MAX_PULSE_COUNT)
    # Fire OS: termux-torch often hangs past subprocess timeouts and blows the
    # Mac SSH presence budget (~30s). Skip torch; Mac already sets inversion.
    if n == 0 or _no_local_adb() or _quiet_presence():
        return
    if tapi is not None:
        tapi.pulse_torch(n, on_s=0.25, off_s=0.20, torch_timeout=2.0)
        return
    try:
        for _ in range(n):
            run(["termux-torch", "on"], timeout=3)
            time.sleep(0.25)
            run(["termux-torch", "off"], timeout=3)
            time.sleep(0.20)
    finally:  # never leave the flashlight on (tapi.pulse_torch does the same)
        time.sleep(0.5)
        run(["termux-torch", "off"], timeout=3)


def _vibrate(ms: object) -> None:
    if type(ms) is not int or ms <= 0 or ms > _MAX_VIBRATE_MS:
        raise ValueError("vibrate duration must be an int in 1..%d" % _MAX_VIBRATE_MS)
    if _quiet_presence():
        return
    if tapi is not None:
        tapi.vibrate(ms)
        return
    run(["termux-vibrate", "-d", str(ms)], timeout=3)


def foreground_pkg() -> str:
    for line in adb_shell("dumpsys", "window").splitlines():
        if "mCurrentFocus" in line:
            for field in re.split(r"[ /}]", line):
                if len(field) <= 255 and PKG_RE.match(field):
                    return field
    return ""


def screen_interactive() -> bool:
    out = adb_shell("dumpsys", "power")
    return "mWakefulness=Awake" in out or "mIsInteractive: true" in out


def idle_foreground(pkg: object) -> bool:
    return type(pkg) is str and pkg in IDLE_PKGS


def _state_file_exists(path: object) -> bool:
    try:
        parent, leaf = _split_validated_file_path(path)
    except ValueError:
        return False
    try:
        dir_fd = _open_dir_chain(parent, create=False)
    except (OSError, ValueError):
        return False
    try:
        st = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False
    finally:
        os.close(dir_fd)


def pause_active() -> bool:
    return _state_file_exists(PAUSE_FILE)


def _read_later_until() -> int | None:
    raw = _read_bounded_file(LATER_FILE, _MAX_STATE_INT_BYTES)
    if raw is None:
        return None
    try:
        text = raw.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError:
        return None
    if not text:
        return 0
    digits = text[1:] if text.startswith("-") else text
    if not digits or not digits.isascii() or not digits.isdigit():
        return None
    try:
        return int(text)
    except ValueError:
        return None


def later_active() -> bool:
    until = _read_later_until()
    if until is None:
        return False
    return until > int(time.time())


def dialog_choice(args: object) -> str:
    """Run termux-dialog and extract chosen text (4th "…" field).

    Never SIGKILL the dialog client — that triggers ResultReturner toasts.
    Soft-timeout orphans the process; treat as empty choice (caller decides).
    """
    validated = _validate_argv(args)
    # args[0] is countdown seconds when using the legacy [sec, termux-dialog, …]
    # form; otherwise the whole list is the dialog argv.
    first = validated[0]
    if len(validated) > 1 and os.path.basename(validated[1]) == "termux-dialog":
        if not (first.isascii() and first.isdigit()) or len(first) > 3:
            raise ValueError("dialog countdown out of range")
        sec = int(first)
        if sec <= 0 or sec > _MAX_DIALOG_SEC:
            raise ValueError("dialog countdown out of range")
        limit = float(sec + 2)
        cmd = validated[1:]
    else:
        limit = 35.0
        cmd = validated
    cmd = _validate_argv(cmd)
    limit = _validate_timeout(limit)
    if tapi is not None:
        r = tapi.run(cmd, timeout=limit)
    else:
        r = run(cmd, timeout=limit)
    out = r.stdout if r is not None and type(r.stdout) is str else ""
    if not out or len(out) > _MAX_CAPTURE_BYTES:
        return ""
    stripped = out.lstrip()
    if stripped.startswith("{"):
        try:
            parsed = _parse_json_strict(out.encode("utf-8", errors="strict"), max_bytes=_MAX_CAPTURE_BYTES)
        except (ValueError, UnicodeEncodeError):
            return ""
        if type(parsed) is dict:
            if "code" in parsed:
                code = parsed["code"]
                if type(code) is not int or code not in (-1, 0):
                    return ""
            val = parsed.get("text")
            if type(val) is str:
                return _sanitize_text(val, max_len=_MAX_LABEL_LEN)
        return ""
    for line in out.splitlines():
        if line.lstrip().startswith('"text"'):
            parsed_text = _parse_dialog_fallback_text_line(line)
            if parsed_text is None:
                return ""
            return _sanitize_text(parsed_text, max_len=_MAX_LABEL_LEN)
    return ""


def _parse_dialog_fallback_text_line(line: str) -> str | None:
    s = line.lstrip()
    if not s.startswith('"text"'):
        return None
    pos = 6
    n = len(s)
    while pos < n and s[pos] in (" ", "\t"):
        pos += 1
    if pos >= n or s[pos] != ":":
        return None
    pos += 1
    while pos < n and s[pos] in (" ", "\t"):
        pos += 1
    if pos >= n or s[pos] != '"':
        return None
    try:
        val, end_idx = json.JSONDecoder(strict=False).raw_decode(s, pos)
    except ValueError:
        return None
    if type(val) is not str:
        return None
    rest = s[end_idx:].strip()
    if rest not in ("", ","):
        return None
    return val


def rm(path: object) -> bool:
    if type(path) is not str:
        return False
    try:
        parent, leaf = _split_validated_file_path(path)
    except ValueError:
        return False
    allowed_state = STATE.rstrip("/") if _is_valid_abs_path(STATE) else ""
    is_lease_target = _is_valid_abs_path(LEASE_FILE) and path == LEASE_FILE
    if not is_lease_target and parent != allowed_state:
        return False
    try:
        dir_fd = _open_dir_chain(parent, create=False)
    except (OSError, ValueError):
        return False
    try:
        st = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False
        os.unlink(leaf, dir_fd=dir_fd)
        return True
    except OSError:
        return False
    finally:
        os.close(dir_fd)


def write(path: object, text: object) -> None:
    _atomic_write_text(path, text, dir_mode=0o700, file_mode=0o600)


def _graceful_stop_action() -> str:
    return "mkdir -p %s 2>/dev/null; touch %s; termux-toast 'Stop requested — agent wrapping up (~1 min)'" % (
        shlex.quote(STATE),
        shlex.quote(STOP_FILE),
    )


def consent_gate(label: str, agent: str) -> int:
    safe_label = _sanitize_text(label, max_len=_MAX_LABEL_LEN) or "this phone"
    safe_agent = _sanitize_text(agent, max_len=_MAX_LABEL_LEN) or "Auto"
    if pause_active():
        print("presence gate: paused (run stayturgid_agent_presence.py resume to clear)")
        return 75
    until = _read_later_until()
    if until is not None and until > int(time.time()):
        print("presence gate: check later active until %d" % until)
        return 75

    pkg = foreground_pkg()
    if not screen_interactive() or idle_foreground(pkg):
        print("presence gate: proceed (screen idle; foreground=%s)" % (_sanitize_text(pkg) or "unknown"))
        return 0

    _vibrate(200)
    choice = dialog_choice(
        [
            "30",
            "termux-dialog",
            "radio",
            "-t",
            "%s wants to use %s" % (safe_agent, safe_label),
            "-v",
            "Continue,Pause,Check again in 10 minutes",
        ]
    )
    if choice == "Continue":
        rm(LATER_FILE)
        print("presence gate: continue")
        return 0
    if choice == "Pause":
        write(PAUSE_FILE, str(int(time.time())))
        run(
            [
                "termux-notification",
                "--id",
                NID,
                "--priority",
                "high",
                "--alert-once",
                "--title",
                "%s paused on %s" % (safe_agent, safe_label),
                "--content",
                "Run stayturgid_agent_presence.py resume to clear.",
            ]
        )
        print("presence gate: pause")
        return 75
    # "Check again in 10 minutes", timeout, or unrecognized: fail closed.
    write(LATER_FILE, str(int(time.time()) + 600))
    print("presence gate: later (choice=%s)" % (_sanitize_text(choice) or "timeout"))
    return 75


def request_screen(label: str, agent: str) -> int:
    """Countdown consent for screen control.

    Deliberately different from consent_gate: timeout proceeds (silence during
    the countdown = allow). Press No to disallow (75). gate() fails closed on
    timeout because it only appears when the phone is actively in use.
    """
    safe_label = _sanitize_text(label, max_len=_MAX_LABEL_LEN) or "this phone"
    safe_agent = _sanitize_text(agent, max_len=_MAX_LABEL_LEN) or "Auto"
    if pause_active():
        print("request-screen: paused (run stayturgid_agent_presence.py resume to clear)")
        return 75
    # Quiet / overnight audits: no vibrate, no dialog — proceed (inversion still on).
    if _quiet_presence():
        rm(STOP_FILE)
        print("request-screen: allowed (quiet mode)")
        return 0
    _vibrate(300)
    choice = dialog_choice(
        [
            str(REQUEST_SCREEN_COUNTDOWN_SEC),
            "termux-dialog",
            "confirm",
            "-t",
            "%s wants to CONTROL THE SCREEN of %s" % (safe_agent, safe_label),
            "-i",
            "Starting in %d seconds. Press No to disallow, Yes to start now." % REQUEST_SCREEN_COUNTDOWN_SEC,
        ]
    )
    if choice.lower() == "no":
        print("request-screen: DISALLOWED by user")
        return 75
    rm(STOP_FILE)
    print("request-screen: allowed (answer or %ds timeout)" % REQUEST_SCREEN_COUNTDOWN_SEC)
    return 0


def _notify_presence(
    title: str,
    content: str,
    button1: str | None = None,
    button1_action: str | None = None,
) -> None:
    """Post ongoing presence notification; short wait, never SIGKILL."""
    args = [
        "termux-notification",
        "--id",
        NID,
        "--ongoing",
        "--alert-once",
        "--priority",
        "high",
        "--icon",
        "developer_board",
        "--title",
        _sanitize_text(title, max_len=_MAX_LABEL_LEN),
        "--content",
        _sanitize_text(content, max_len=_MAX_LABEL_LEN),
    ]
    if button1 and button1_action:
        args.extend(["--button1", _sanitize_text(button1, max_len=_MAX_LABEL_LEN), "--button1-action", button1_action])
    run(args, timeout=_notify_timeout())


def action_on(label: str, agent: str) -> int:
    safe_label = _sanitize_text(label, max_len=_MAX_LABEL_LEN) or "this phone"
    safe_agent = _sanitize_text(agent, max_len=_MAX_LABEL_LEN) or "Auto"
    rm(LATER_FILE)
    rm(STOP_FILE)
    try:
        write_lease(safe_label, safe_agent)
    except (OSError, ValueError) as exc:
        _warn("ERROR: could not write lease: %s" % exc)
        return 1
    if not invert("1"):
        _warn("WARN: could not confirm display inversion (localhost:5555 shell?)")
    _vibrate(400)
    pulse(3)
    now = datetime.datetime.now().strftime("%H:%M:%S")
    if _quiet_presence():
        print("presence ON quiet (%s)" % safe_label)
        return 0
    _notify_presence(
        "🤖 %s is using %s" % (safe_agent, safe_label),
        "Automation in progress — started %s. Graceful stop gives the agent ~1 min to wrap up." % now,
        button1="Graceful stop",
        button1_action=_graceful_stop_action(),
    )
    print("presence ON (%s)" % safe_label)
    return 0


def action_off(label: str, agent: str) -> int:
    safe_label = _sanitize_text(label, max_len=_MAX_LABEL_LEN) or "this phone"
    safe_agent = _sanitize_text(agent, max_len=_MAX_LABEL_LEN) or "Auto"
    stopped = _state_file_exists(STOP_FILE)
    clear_lease()
    if not invert("0"):
        _warn("WARN: could not confirm inversion off")
    run(["termux-notification-remove", NID], timeout=_notify_timeout())
    run(["termux-notification-remove", "claude-presence"], timeout=_notify_timeout())  # legacy id
    pulse(2)
    _vibrate(250)
    rm(STOP_FILE)
    if stopped and not _no_local_adb() and not _quiet_presence():
        # Modal handoff-back dialog, detached so `off` returns immediately.
        # Skip on Fire — termux-dialog hangs there.
        dialog_cmd = _validate_argv(
            [
                "termux-dialog",
                "confirm",
                "-t",
                "%s has released %s" % (safe_agent, safe_label),
                "-i",
                "Screen control ended after your stop request. The phone is all yours.",
            ]
        )
        try:
            subprocess.Popen(
                dialog_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        except OSError:
            pass
        print("presence OFF (%s) — graceful stop honored" % safe_label)
    elif stopped:
        print("presence OFF (%s) — graceful stop honored" % safe_label)
    else:
        print("presence OFF (%s)" % safe_label)
    return 0


def action_guard() -> int:
    """Boot-loop hook: keep inversion on while lease active; expire stale sessions."""
    if not lease_active():
        if inversion_enabled():
            invert("0")
            run(["termux-notification-remove", NID])
            run(["termux-notification-remove", "claude-presence"])
        clear_lease()
        return 0
    lease = read_lease() or {}
    if not inversion_enabled():
        if not invert("1"):
            _warn("WARN: guard could not re-enable inversion")
    raw_label = lease.get("label")
    raw_agent = lease.get("agent")
    label = (_sanitize_text(raw_label, max_len=_MAX_LABEL_LEN) if type(raw_label) is str else "") or "this phone"
    agent = (_sanitize_text(raw_agent, max_len=_MAX_LABEL_LEN) if type(raw_agent) is str else "") or "Auto"
    now = datetime.datetime.now().strftime("%H:%M:%S")
    if not _quiet_presence():
        _notify_presence(
            "🤖 %s is using %s" % (agent, label),
            "Automation in progress — guarded %s. Graceful stop gives the agent ~1 min to wrap up." % now,
            button1="Graceful stop",
            button1_action=_graceful_stop_action(),
        )
    # Extend lease while automation is still marked active.
    try:
        write_lease(label, agent)
    except (OSError, ValueError) as exc:
        _warn("ERROR: guard could not extend lease: %s" % exc)
        return 1
    return 0


def action_status() -> int:
    lease = read_lease()
    print("lease_active=%s inversion=%s" % (lease_active(), inversion_enabled()))
    if lease:
        print("lease=%s" % json.dumps(_sanitize_json_value(lease), sort_keys=True))
    return 0


def _usage() -> int:
    _warn(
        "usage: stayturgid_agent_presence.py on|off|gate|request-screen|"
        "stop-requested|guard|status [label] [agent] | resume"
    )
    return 2


def main(argv: list[str] | tuple[str, ...] | None = None) -> int:
    try:
        if argv is None:
            args = list(sys.argv[1:])
        elif type(argv) is list or type(argv) is tuple:
            args = list(argv)
        else:
            return _usage()
        if not args or len(args) > 3:
            return _usage()
        for item in args:
            if type(item) is not str or "\x00" in item or _has_lone_surrogate(item):
                return _usage()
        action = args[0]
        raw_label = args[1] if len(args) > 1 else "this phone"
        raw_agent = args[2] if len(args) > 2 else os.environ.get("STAYTURGID_AGENT", "Auto")
        label = _sanitize_text(raw_label, max_len=_MAX_LABEL_LEN) or "this phone"
        agent = _sanitize_text(raw_agent, max_len=_MAX_LABEL_LEN) or "Auto"

        if action == "gate":
            return consent_gate(label, agent)
        if action == "request-screen":
            return request_screen(label, agent)
        if action == "stop-requested":
            if _state_file_exists(STOP_FILE):
                print("graceful stop requested — wrap up within ~1 minute, then run: stayturgid_agent_presence.py off")
                return 0
            print("no stop requested")
            return 1
        if action == "on":
            return action_on(label, agent)
        if action == "off":
            return action_off(label, agent)
        if action == "guard":
            return action_guard()
        if action == "status":
            return action_status()
        if action in ("resume", "clear-pause"):
            rm(PAUSE_FILE)
            rm(LATER_FILE)
            print("presence gate: pause cleared")
            return 0
        return _usage()
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
