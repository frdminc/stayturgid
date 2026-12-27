#!/usr/bin/env python3
"""Ask a fleet peer to start Handsets on this device (Fire OS / no local ADB).

Reads ``~/.stayturgid/peers`` (Ansible-rendered). For each peer: TCP probe
sshd, SSH invoke ``stayturgid_peer_help.py`` (phones) or ``fire_peer_help.py``
(Mac), then local wire ``ping`` to the Handsets daemon.

Usage:
  stayturgid_peer_bootstrap.py              # start Handsets via first peer
  stayturgid_peer_bootstrap.py --port 9012
  stayturgid_peer_bootstrap.py --list
  stayturgid_peer_bootstrap.py shizuku      # start Shizuku via peer instead

Env:
  STAYTURGID_PEER_BOOTSTRAP=0   disable
  STAYTURGID_HANDSETS_PORT      daemon port (default from peers file / 9012)
  STAYTURGID_PEER_SSH_USER      fallback SSH user for legacy fleet keys (default termux)
"""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import re
import shlex
import socket
import stat
import struct
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MAX_PATH_LEN = 4096
_MAX_PEERS_BYTES = 256 * 1024
_MAX_KNOWN_HOSTS_BYTES = 512 * 1024
_MAX_JSON_DEPTH = 32
_MAX_JSON_ELEMENTS = 10_000
_MAX_JSON_INT_DIGITS = 4300
_MAX_JSON_EXP_DIGITS = 16
_MAX_PING_REPLY_BYTES = 64
_MAX_SANITIZE_CHARS = 65_536
_MAX_PEM_HEADER_SCAN = 128
_MAX_UNQUOTE_PASSES = 5
_MAX_URL_NEST_DEPTH = 3
_MAX_TIMEOUT_SEC = 300.0
_DEFAULT_HANDSETS_PORT = 9012
DEFAULT_SSH_PORT = 8022

_ALLOWED_VERBS = frozenset({"handsets-start", "shizuku-start", "ping", "status"})
_ALLOWED_PEER_KINDS = frozenset({"termux", "mac"})
_DARWIN_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})

# A USB serial is alphanumeric plus a few separators (same rule as the helpers).
_SERIAL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", re.ASCII)
_PORT_RE = re.compile(r"[1-9][0-9]{0,4}", re.ASCII)
_SSH_USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", re.ASCII)
_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", re.ASCII)
_HELP_CMD_TOKEN_RE = re.compile(r"(?:\$HOME/|/)[A-Za-z0-9._/-]+|[A-Za-z0-9._-]+", re.ASCII)
_AUTH_HEADER_RE = re.compile(r"(?i)\b(?:proxy-)?authorization[ \t]*:", re.ASCII)
_PEM_LABEL_RE = re.compile(r"[A-Z0-9 ]{1,64}", re.ASCII)

_SHELL_META_CHARS = frozenset(";|&`$()<>'\"\\*?{}[]!#~")
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.")
_URL_SCHEME_START_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_URL_TERMINATORS = frozenset(" \t\r\n\"'<>")
_AUTH_TOKEN_STOP = frozenset(" \t\r\n;,'\"")
_AUTH_TWO_TOKEN_SCHEMES = frozenset(
    {
        "bearer",
        "basic",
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
_AUTH_PARAM_SCHEMES = frozenset({"digest", "hawk", "mac", "aws4-hmac-sha256", "oauth"})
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
_SENSITIVE_KEY_SUBSTRS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "auth_",
    "_auth",
    "oauth",
    "signature",
    "cookie",
    "session",
    "credential",
    "private_key",
    "jwt",
    "bearer",
)
_SENSITIVE_KEY_EXACT = frozenset({"auth", "pwd", "pass", "sig", "key", "sid", "x_api_key", "access_key"})
_PEM_SENSITIVE_MARKERS = ("PRIVATE", "KEY", "OPENSSH", "RSA", "EC", "DSA", "ENCRYPTED", "PGP")


def _has_bad_chars(value: str) -> bool:
    for ch in value:
        if ch == "\x00" or unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _validate_home_path(raw: object) -> str:
    """Validate an absolute POSIX HOME path, failing closed on malformed values."""
    if type(raw) is not str:
        raise ValueError("HOME must be a string")
    if not raw or len(raw) > _MAX_PATH_LEN:
        raise ValueError("HOME is empty or too long")
    if _has_bad_chars(raw):
        raise ValueError("HOME contains control or format characters")
    if raw != raw.strip() or any(ch.isspace() for ch in raw):
        raise ValueError("HOME contains whitespace")
    if raw.startswith("~"):
        raise ValueError("HOME must not start with '~'")
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' segments")
    return os.path.normpath(raw)


def _resolve_home(env: Mapping[str, object] | None = None) -> str:
    """Resolve HOME from env when present; fall back to Path.home() only when absent."""
    source: Mapping[str, object] = os.environ if env is None else env
    if "HOME" in source:
        return _validate_home_path(source["HOME"])
    try:
        fallback = str(Path.home())
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError("unable to determine fallback HOME") from exc
    return _validate_home_path(fallback)


def _safe_close_fd(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _safe_close_sock(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _check_darwin_root_dir(st: os.stat_result, label: str) -> None:
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise ValueError(f"untrusted {label}")
    if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
        raise ValueError(f"untrusted {label} (writable without sticky bit)")


def _open_dir_component(cur_fd: int, part: str, *, idx: int, dir_flags: int) -> int:
    """Open one directory component with O_NOFOLLOW; allow macOS root system symlinks."""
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
                _check_darwin_root_dir(os.fstat(priv_fd), "/private directory")
                target_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                try:
                    _check_darwin_root_dir(os.fstat(target_fd), "/private target directory")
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


def _open_parent_dirfd(path: object) -> tuple[int, str]:
    """Walk all ancestor directories with O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC."""
    if type(path) is not str:
        raise ValueError("path must be a string")
    if not path or len(path) > _MAX_PATH_LEN:
        raise ValueError("path is empty or too long")
    if _has_bad_chars(path):
        raise ValueError("path contains control or format characters")
    if not path.startswith("/"):
        raise ValueError("path must be absolute")
    if path.endswith("/"):
        raise ValueError("file path must not end with '/'")
    if ".." in path.split("/"):
        raise ValueError("path must not contain '..' segments")
    norm = os.path.normpath(path)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        raise ValueError("invalid file path")
    dir_parts, leaf = parts[:-1], parts[-1]
    if leaf in ("", ".", ".."):
        raise ValueError("invalid filename")

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(dir_parts):
            if part in ("", ".", ".."):
                raise ValueError("invalid directory component")
            next_fd = _open_dir_component(cur_fd, part, idx=idx, dir_flags=dir_flags)
            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close_fd(old_fd)
        return cur_fd, leaf
    except BaseException:
        _safe_close_fd(cur_fd)
        raise


def _is_regular_file_nofollow(path: object) -> bool:
    """Return True only when path resolves through non-symlink dirs to a regular file."""
    try:
        dir_fd, leaf = _open_parent_dirfd(path)
    except (OSError, ValueError):
        return False
    try:
        st = os.lstat(leaf, dir_fd=dir_fd)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False
    finally:
        _safe_close_fd(dir_fd)


def _read_regular_file_bytes(path: object, *, max_bytes: int) -> bytes:
    """Read a regular file safely via dirfd, O_NOFOLLOW, O_NONBLOCK, and S_ISREG."""
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("invalid max_bytes")
    dir_fd, leaf = _open_parent_dirfd(path)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(leaf, file_flags, dir_fd=dir_fd)
    finally:
        _safe_close_fd(dir_fd)
    try:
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


def _init_home() -> str:
    try:
        return _resolve_home()
    except ValueError:
        return ""


HOME = _init_home()
_INITIAL_HOME = HOME
STG = os.path.join(HOME, ".stayturgid") if HOME else ""
PEERS_PATH = os.path.join(STG, "peers") if STG else ""
_INITIAL_PEERS_PATH = PEERS_PATH
FLEET_KEY = os.path.join(HOME, ".ssh", "id_ed25519_fleet") if HOME else ""
PEERHELP_KEY = os.path.join(HOME, ".ssh", "id_ed25519_peerhelp") if HOME else ""
KNOWN_HOSTS_PATH = os.path.join(HOME, ".ssh", "known_hosts") if HOME else ""
_INITIAL_KNOWN_HOSTS_PATH = KNOWN_HOSTS_PATH
DEFAULT_SSH_USER = os.environ["STAYTURGID_PEER_SSH_USER"] if "STAYTURGID_PEER_SSH_USER" in os.environ else "termux"


def _strip_ansi(text: str) -> str:
    """Manual linear-time O(N) ANSI/C1 escape sequence stripper."""
    n = len(text)
    if "\x1b" not in text and not any(0x90 <= ord(ch) <= 0x9F for ch in text):
        return text
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            nc = ord(nxt)
            if nxt == "[":
                # 7-bit CSI: params 0x30..0x3F, intermediates 0x20..0x2F, optional final 0x40..0x7E
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt == "]":
                # 7-bit OSC (multiline): terminated by BEL, ESC \, C1 ST, or EOF
                j = i + 2
                while j < n:
                    oc = text[j]
                    if oc == "\x07" or oc == "\x9c":
                        j += 1
                        break
                    if oc == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in ("P", "X", "^", "_"):
                # 7-bit DCS/SOS/PM/APC (multiline): terminated by ESC \, C1 ST, or EOF
                j = i + 2
                while j < n:
                    oc = text[j]
                    if oc == "\x9c":
                        j += 1
                        break
                    if oc == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if 0x20 <= nc <= 0x2E:
                # nF escape sequence (excludes '/' 0x2F so ESC/def -> '/def')
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x30 <= nc <= 0x7E:
                # 2-char escape sequence (e.g. ESC 7, ESC 8, ESC c)
                i += 2
                continue
            # Drop stray ESC so ESC/def yields '/def'
            i += 1
            continue
        if code == 0x9B:
            # C1 CSI
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if code == 0x9D:
            # C1 OSC (multiline)
            j = i + 1
            while j < n:
                oc = text[j]
                if oc == "\x07" or oc == "\x9c":
                    j += 1
                    break
                if oc == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            # C1 DCS/SOS/PM/APC (multiline)
            j = i + 1
            while j < n:
                oc = text[j]
                if oc == "\x9c":
                    j += 1
                    break
                if oc == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
            continue
        if code == 0x9C:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_controls(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\n", "\t"):
            out.append(ch)
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        elif unicodedata.category(ch) in {"Cs", "Zl", "Zp"}:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _truncate_with_url_cutback(text: str, limit: int = _MAX_SANITIZE_CHARS) -> str:
    """Cap text at limit chars, cutting back before any URL or PEM block crossing the cap."""
    n = len(text)
    if n <= limit:
        return text
    cut = limit
    # Walk back to the start of the token crossing the boundary to avoid leaking partial URLs.
    tok_start = cut
    while tok_start > 0 and text[tok_start - 1] not in _URL_TERMINATORS:
        tok_start -= 1
    lookahead_end = min(n, cut + 16)
    if "://" in text[tok_start:lookahead_end]:
        scheme_pos = text.rfind("://", tok_start, lookahead_end)
        if scheme_pos != -1:
            # Ensure no terminator sits between cut and scheme_pos when scheme_pos >= cut.
            if scheme_pos < cut or not any(ch in _URL_TERMINATORS for ch in text[cut:scheme_pos]):
                s = scheme_pos
                while s > tok_start and text[s - 1] in _URL_SCHEME_CHARS:
                    s -= 1
                while s < scheme_pos and text[s] not in _URL_SCHEME_START_CHARS:
                    s += 1
                cut = s if s < scheme_pos else tok_start
    # Avoid leaving an unclosed PEM header straddling the cut boundary.
    pem_window_start = max(0, cut - _MAX_PEM_HEADER_SCAN)
    pem_pos = text.rfind("-----BEGIN ", pem_window_start, cut)
    if pem_pos != -1 and "-----END " not in text[pem_pos:cut]:
        cut = pem_pos
    return text[:cut]


def _redact_pem(text: str) -> str:
    """Linear-time PEM block redactor with bounded header scans."""
    if "-----BEGIN " not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        start = text.find("-----BEGIN ", pos)
        if start == -1:
            out.append(text[pos:])
            break
        hdr_limit = min(n, start + _MAX_PEM_HEADER_SCAN)
        hdr_end = text.find("-----", start + 11, hdr_limit)
        if hdr_end == -1:
            out.append(text[pos : start + 11])
            pos = start + 11
            continue
        label = text[start + 11 : hdr_end]
        if not _PEM_LABEL_RE.fullmatch(label) or "BEGIN" in label:
            out.append(text[pos : start + 11])
            pos = start + 11
            continue
        if not any(marker in label for marker in _PEM_SENSITIVE_MARKERS):
            out.append(text[pos : hdr_end + 5])
            pos = hdr_end + 5
            continue
        out.append(text[pos:start])
        out.append("[REDACTED_PEM]")
        end_marker = text.find(f"-----END {label}-----", hdr_end + 5)
        if end_marker == -1:
            end_marker = text.find("-----END ", hdr_end + 5)
            if end_marker == -1:
                pos = n
                break
            close_limit = min(n, end_marker + _MAX_PEM_HEADER_SCAN)
            close_end = text.find("-----", end_marker + 9, close_limit)
            pos = close_end + 5 if close_end != -1 else n
        else:
            pos = end_marker + len(label) + 14
    return "".join(out)


def _redact_authorization(text: str) -> str:
    """Redact both two-token and single-token Authorization header values."""
    if "authorization" not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _AUTH_HEADER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        out.append(text[pos:val_start])
        if val_start >= n or text[val_start] in ("\r", "\n"):
            pos = val_start
            continue
        if text[val_start] in ('"', "'"):
            quote = text[val_start]
            j = val_start + 1
            while j < n and text[j] not in (quote, "\r", "\n"):
                if text[j] == "\\" and j + 1 < n and text[j + 1] not in ("\r", "\n"):
                    j += 2
                    continue
                j += 1
            if j < n and text[j] == quote:
                j += 1
            out.append("[REDACTED]")
            pos = j
            continue
        tok_end = val_start
        while tok_end < n and text[tok_end] not in _AUTH_TOKEN_STOP:
            tok_end += 1
        first_tok = text[val_start:tok_end]
        first_lower = first_tok.lower()
        end = tok_end
        if first_lower in _AUTH_PARAM_SCHEMES:
            while end < n and text[end] not in ("\r", "\n", ";"):
                end += 1
        else:
            ws_end = tok_end
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end < n and text[ws_end] not in ("\r", "\n", ";"):
                if text[ws_end] in ('"', "'"):
                    quote = text[ws_end]
                    j = ws_end + 1
                    while j < n and text[j] not in (quote, "\r", "\n"):
                        if text[j] == "\\" and j + 1 < n and text[j + 1] not in ("\r", "\n"):
                            j += 2
                            continue
                        j += 1
                    if j < n and text[j] == quote:
                        j += 1
                    end = j
                else:
                    j = ws_end
                    while j < n and text[j] not in _AUTH_TOKEN_STOP:
                        j += 1
                    if j > ws_end:
                        if first_lower in _AUTH_TWO_TOKEN_SCHEMES:
                            end = j
                        else:
                            tok2 = text[ws_end:j]
                            eq = tok2.find("=")
                            is_log_kv = 0 < eq < len(tok2) - 1 and tok2[:eq].lower() in _AUTH_LOG_FIELD_KEYS
                            if not is_log_kv:
                                end = j
        out.append("[REDACTED]")
        pos = end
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


def _is_sensitive_key(raw_key: str) -> bool:
    if len(raw_key) < 3:
        return False
    decoded = _multi_unquote(raw_key).strip().lower().replace("-", "_")
    if len(decoded) < 3:
        return False
    if decoded in _SENSITIVE_KEY_EXACT:
        return True
    return any(sub in decoded for sub in _SENSITIVE_KEY_SUBSTRS)


def _is_valid_port_str(port_str: str) -> bool:
    if not _PORT_RE.fullmatch(port_str):
        return False
    try:
        num = int(port_str)
    except (ValueError, OverflowError):
        return False
    return 1 <= num <= 65535


def _is_valid_host_str(host: str) -> bool:
    if not host or len(host) > 253 or host.startswith("-") or host.endswith(".") or host.startswith("."):
        return False
    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(lbl) is not None for lbl in labels):
        return False
    if all(lbl.isdigit() for lbl in labels):
        try:
            ipaddress.IPv4Address(host)
            return True
        except ValueError:
            return False
    return True


def _is_valid_url_authority(authority: str) -> bool:
    """Return True only when authority is a strict host or host:port (no userinfo, no leading-zero/dotted port)."""
    if not authority or "@" in authority or _has_bad_chars(authority):
        return False
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            return False
        ipv6_part = authority[1:close_idx]
        if "%" in ipv6_part:
            return False
        try:
            ipaddress.IPv6Address(ipv6_part)
        except ValueError:
            return False
        rest = authority[close_idx + 1 :]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        return _is_valid_port_str(rest[1:])
    if ":" in authority:
        parts = authority.split(":")
        if len(parts) != 2:
            return False
        host_part, port_part = parts
        return _is_valid_host_str(host_part) and _is_valid_port_str(port_part)
    return _is_valid_host_str(authority)


def _sanitize_param_value(raw_key: str, raw_val: str, *, depth: int) -> str:
    if _is_sensitive_key(raw_key):
        return "[REDACTED]"
    decoded_val = _multi_unquote(raw_val)
    was_encoded = decoded_val != raw_val
    if "://" in decoded_val:
        if depth >= _MAX_URL_NEST_DEPTH:
            return "[REDACTED]" if was_encoded else _sanitize_nested_query_tail(raw_val)
        sanitized = _sanitize_urls(decoded_val, depth=depth + 1)
        if sanitized != decoded_val:
            return "[REDACTED]" if was_encoded else sanitized
        return raw_val
    if was_encoded and "=" in decoded_val:
        sub_q = _sanitize_kv_segment(decoded_val, depth=depth + 1, allow_subsplit=False)
        if sub_q != decoded_val:
            return "[REDACTED]"
    if ("?" in raw_val or "#" in raw_val) and "=" in raw_val:
        return _sanitize_nested_query_tail(raw_val)
    return raw_val


def _sanitize_nested_query_tail(raw_val: str) -> str:
    """Iteratively redact sensitive k=v pairs after embedded '?' or '#' without recursion."""
    out: list[str] = []
    pos = 0
    n = len(raw_val)
    while pos < n:
        q_pos = raw_val.find("?", pos)
        h_pos = raw_val.find("#", pos)
        candidates = [p for p in (q_pos, h_pos) if p != -1]
        if not candidates:
            out.append(raw_val[pos:])
            break
        sep = min(candidates)
        out.append(raw_val[pos : sep + 1])
        seg_end = n
        if sep == q_pos and h_pos != -1 and h_pos > q_pos:
            seg_end = h_pos
        seg = raw_val[sep + 1 : seg_end]
        out.append(_sanitize_kv_segment(seg, depth=_MAX_URL_NEST_DEPTH, allow_subsplit=False))
        pos = seg_end
    return "".join(out)


def _sanitize_kv_segment(segment: str, *, depth: int, allow_subsplit: bool = True) -> str:
    """Sanitize a query or fragment segment delimited by '&', ';', and ','."""
    if not segment or ("=" not in segment and "://" not in segment and "%" not in segment):
        return segment
    out: list[str] = []
    n = len(segment)
    pos = 0
    while pos <= n:
        sep = pos
        while sep < n and segment[sep] not in ("&", ";", ","):
            sep += 1
        item = segment[pos:sep]
        eq = item.find("=")
        has_scheme_in_key = eq != -1 and "://" in (_multi_unquote(item[:eq]) if "%" in item[:eq] else item[:eq])
        if eq != -1 and not has_scheme_in_key:
            k = item[:eq]
            v = item[eq + 1 :]
            if allow_subsplit:
                new_v = _sanitize_param_value(k, v, depth=depth)
            else:
                if _is_sensitive_key(k):
                    new_v = "[REDACTED]"
                elif "%" in v and _multi_unquote(v) != v:
                    dec = _multi_unquote(v)
                    if "://" in dec:
                        new_v = "[REDACTED]"
                    else:
                        new_v = v
                else:
                    new_v = v
            out.append(k + "=" + new_v)
        else:
            dec = _multi_unquote(item)
            if "://" in dec:
                if depth < _MAX_URL_NEST_DEPTH:
                    san = _sanitize_urls(dec, depth=depth + 1)
                    out.append("[REDACTED]" if san != dec and dec != item else (san if san != dec else item))
                else:
                    out.append("[REDACTED]" if dec != item else item)
            else:
                out.append(item)
        if sep >= n:
            break
        out.append(segment[sep])
        pos = sep + 1
    return "".join(out)


def _sanitize_path_params(path: str, *, depth: int) -> str:
    """Redact sensitive RFC 3986 matrix/semicolon parameters in URL paths."""
    semi = path.find(";")
    if semi == -1:
        return path
    return path[: semi + 1] + _sanitize_kv_segment(path[semi + 1 :], depth=depth, allow_subsplit=False)


def _find_credential_at_in_path(path: str, *, allow_multi_segment: bool) -> int:
    """Return index of credential-delimiting '@' in path, or -1 if none."""
    if not path or "@" not in path:
        return -1
    if not allow_multi_segment:
        if path[0] not in ("/", "\\"):
            return -1
        s_end = path.find("/", 1)
        b_end = path.find("\\", 1)
        if s_end != -1 and b_end != -1:
            limit = min(s_end, b_end)
        elif s_end != -1:
            limit = s_end
        elif b_end != -1:
            limit = b_end
        else:
            limit = len(path)
        if limit <= 1:
            return -1
        at = path.rfind("@", 1, limit)
        if at <= 1 or path[at - 1] in ("/", "\\"):
            return -1
        return at
    best = -1
    pos = 0
    n = len(path)
    while pos < n:
        at = path.find("@", pos)
        if at == -1:
            break
        seg_end = at + 1
        while seg_end < n and path[seg_end] not in ("/", "\\"):
            seg_end += 1
        host_cand = path[at + 1 : seg_end]
        if "@" in host_cand:
            at = at + 1 + host_cand.rfind("@")
        if at > 0 and path[at - 1] not in ("/", "\\"):
            best = at
        pos = seg_end
    return best


def _can_split_before_next_scheme(seg: str, prev_ch: str) -> bool:
    """Return True when a subsequent '://' inside the same token starts a distinct URL."""
    if prev_ch not in (",", ";", "/", "_"):
        return False
    if "?" in seg or "#" in seg:
        return False
    if prev_ch == "_" and "/" not in seg:
        return False
    first_sep = len(seg)
    for ch in ("/", "\\", ",", ";"):
        pos = seg.find(ch)
        if pos != -1 and pos < first_sep:
            first_sep = pos
    first_part = seg[:first_sep]
    if not first_part:
        return False
    if "@" in first_part:
        return _is_valid_url_authority(first_part[first_part.rfind("@") + 1 :])
    return _is_valid_url_authority(first_part)


def _sanitize_single_url(after_scheme: str, *, depth: int) -> str:
    """Sanitize authority (including @+/ and malformed ports), path params, query, and fragment."""
    n = len(after_scheme)
    q_pos = after_scheme.find("?")
    h_pos = after_scheme.find("#")
    qh_candidates = [p for p in (q_pos, h_pos) if p != -1]
    pre_qh_end = min(qh_candidates) if qh_candidates else n

    slash_pos = after_scheme.find("/", 0, pre_qh_end)
    bslash_pos = after_scheme.find("\\", 0, pre_qh_end)
    sep_candidates = [p for p in (slash_pos, bslash_pos) if p != -1]
    auth_end = min(sep_candidates) if sep_candidates else pre_qh_end

    before_slash = after_scheme[:auth_end]
    after_slash = after_scheme[auth_end:pre_qh_end]

    at_in_before = before_slash.rfind("@")
    if at_in_before != -1:
        cred_at = _find_credential_at_in_path(after_slash, allow_multi_segment=True)
        if cred_at != -1:
            authority_and_path = "[REDACTED]" + _sanitize_path_params(after_slash[cred_at:], depth=depth)
        else:
            authority_and_path = (
                "[REDACTED]" + before_slash[at_in_before:] + _sanitize_path_params(after_slash, depth=depth)
            )
    elif "@" in after_slash:
        valid_auth = _is_valid_url_authority(before_slash)
        if valid_auth and ":" not in before_slash and "://" in after_slash and depth < _MAX_URL_NEST_DEPTH:
            nested_path = _sanitize_urls(after_slash, depth=depth + 1)
            authority_and_path = before_slash + _sanitize_path_params(nested_path, depth=depth)
        else:
            allow_multi = not valid_auth or ":" in before_slash
            cred_at = _find_credential_at_in_path(after_slash, allow_multi_segment=allow_multi)
            if cred_at == -1 and not valid_auth:
                cred_at = after_slash.find("@")
            if cred_at != -1:
                authority_and_path = "[REDACTED]" + _sanitize_path_params(after_slash[cred_at:], depth=depth)
            else:
                authority_and_path = before_slash + _sanitize_path_params(after_slash, depth=depth)
    else:
        authority_and_path = before_slash + _sanitize_path_params(after_slash, depth=depth)

    if q_pos != -1 and (h_pos == -1 or q_pos < h_pos):
        query_end = h_pos if h_pos != -1 else n
        query = after_scheme[q_pos + 1 : query_end]
        query_out = "?" + _sanitize_kv_segment(query, depth=depth)
        if h_pos != -1:
            frag = after_scheme[h_pos + 1 :]
            frag_out = "#" + _sanitize_kv_segment(frag, depth=depth)
        else:
            frag_out = ""
        return authority_and_path + query_out + frag_out
    if h_pos != -1:
        frag = after_scheme[h_pos + 1 :]
        return authority_and_path + "#" + _sanitize_kv_segment(frag, depth=depth)
    return authority_and_path


def _sanitize_urls(text: str, *, depth: int = 0) -> str:
    """Manual O(N) str.find('://') URL scanner and sanitizer."""
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    flush_pos = 0
    tok_end = 0
    while pos < n:
        idx = text.find("://", pos)
        if idx == -1:
            break
        scheme_start = idx
        while scheme_start > pos and text[scheme_start - 1] in _URL_SCHEME_CHARS:
            scheme_start -= 1
        while scheme_start < idx and text[scheme_start] not in _URL_SCHEME_START_CHARS:
            scheme_start += 1
        if scheme_start == idx:
            pos = idx + 3
            continue
        if tok_end <= idx + 3:
            tok_end = idx + 3
            while tok_end < n and text[tok_end] not in _URL_TERMINATORS:
                tok_end += 1
        url_end = tok_end
        search_from = idx + 3
        while search_from < tok_end:
            next_sep = text.find("://", search_from, tok_end)
            if next_sep == -1:
                break
            ns_start = next_sep
            while ns_start > idx + 3 and text[ns_start - 1] in _URL_SCHEME_CHARS:
                ns_start -= 1
            while ns_start < next_sep and text[ns_start] not in _URL_SCHEME_START_CHARS:
                ns_start += 1
            if ns_start == next_sep:
                search_from = next_sep + 3
                continue
            if ns_start > idx + 3 and _can_split_before_next_scheme(text[idx + 3 : ns_start], text[ns_start - 1]):
                url_end = ns_start
            break
        raw_url = text[idx + 3 : url_end]
        if "@" in raw_url or "?" in raw_url or "#" in raw_url or ";" in raw_url:
            san = _sanitize_single_url(raw_url, depth=depth)
            if san != raw_url:
                out.append(text[flush_pos : idx + 3])
                out.append(san)
                flush_pos = url_end
        pos = url_end
    if not out:
        return text
    out.append(text[flush_pos:])
    return "".join(out)


def _redact_bare_fragments_and_queries(text: str) -> str:
    """Linear-time redaction of sensitive '?k=v' and '#k=v' segments independent of '://'."""
    if "?" not in text and "#" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    flush_pos = 0
    tok_end = 0
    next_q = text.find("?", 0)
    next_h = text.find("#", 0)
    while pos < n:
        if next_q != -1 and next_q < pos:
            next_q = text.find("?", pos)
        if next_h != -1 and next_h < pos:
            next_h = text.find("#", pos)
        if next_q == -1 and next_h == -1:
            break
        if next_q != -1 and (next_h == -1 or next_q < next_h):
            sep = next_q
            next_q = text.find("?", sep + 1)
        else:
            sep = next_h
            next_h = text.find("#", sep + 1)
        if tok_end <= sep:
            tok_end = sep + 1
            while tok_end < n and text[tok_end] not in _URL_TERMINATORS:
                tok_end += 1
        seg_end = tok_end
        if next_q != -1 and next_q < seg_end:
            seg_end = next_q
        if next_h != -1 and next_h < seg_end:
            seg_end = next_h
        if seg_end - (sep + 1) >= 4:
            seg = text[sep + 1 : seg_end]
            if "=" in seg or "%" in seg or "://" in seg:
                new_seg = _sanitize_kv_segment(seg, depth=0, allow_subsplit=True)
                if new_seg != seg:
                    out.append(text[flush_pos : sep + 1])
                    out.append(new_seg)
                    flush_pos = seg_end
        pos = seg_end
    if not out:
        return text
    out.append(text[flush_pos:])
    return "".join(out)


def _sanitize_text(raw: object) -> str:
    """Linear-time sanitizer: cap, strip ANSI/controls, redact PEM, Authorization, URLs, and query/fragment secrets."""
    if type(raw) is str:
        text = raw
    elif raw is None:
        return ""
    else:
        text = str(raw)
    text = _truncate_with_url_cutback(text, _MAX_SANITIZE_CHARS)
    text = _strip_ansi(text)
    text = _strip_controls(text)
    text = _redact_pem(text)
    text = _redact_authorization(text)
    text = _sanitize_urls(text, depth=0)
    text = _redact_bare_fragments_and_queries(text)
    return text


def _reject_lone_surrogates(value: str) -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("lone surrogate in JSON") from exc


def _scan_json_limits(
    raw: str,
    *,
    max_depth: int = _MAX_JSON_DEPTH,
    max_elements: int = _MAX_JSON_ELEMENTS,
    max_int_digits: int = _MAX_JSON_INT_DIGITS,
) -> None:
    """Single-pass O(N) pre-parse JSON scanner enforcing depth, element, digit, and surrogate limits."""
    if type(raw) is not str:
        raise ValueError("JSON input must be a string")
    n = len(raw)
    depth = 0
    elements = 0
    i = 0
    while i < n:
        ch = raw[i]
        oc = ord(ch)
        if 0xD800 <= oc <= 0xDFFF:
            raise ValueError("lone surrogate in JSON")
        if ch == '"':
            i += 1
            while True:
                if i >= n:
                    raise ValueError("unterminated JSON string")
                c = raw[i]
                co = ord(c)
                if 0xD800 <= co <= 0xDFFF:
                    raise ValueError("lone surrogate in JSON")
                if c == "\\":
                    i += 1
                    if i >= n:
                        raise ValueError("unterminated JSON escape")
                    eo = ord(raw[i])
                    if 0xD800 <= eo <= 0xDFFF:
                        raise ValueError("lone surrogate in JSON")
                    i += 1
                    continue
                if c == '"':
                    i += 1
                    break
                if co < 0x20:
                    raise ValueError("control character in JSON string")
                i += 1
            continue
        if ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
            elements += 1
            if elements > max_elements:
                raise ValueError("too many JSON elements")
            i += 1
            continue
        if ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON container")
            i += 1
            continue
        if ch == ",":
            elements += 1
            if elements > max_elements:
                raise ValueError("too many JSON elements")
            i += 1
            continue
        if ch == "-" or "0" <= ch <= "9":
            if ch == "-":
                i += 1
            int_start = i
            while i < n and "0" <= raw[i] <= "9":
                i += 1
            int_digits = i - int_start
            if int_digits == 0:
                raise ValueError("invalid JSON number")
            if int_digits > max_int_digits:
                raise ValueError("JSON integer exceeds digit limit")
            if i < n and raw[i] == ".":
                i += 1
                frac_start = i
                while i < n and "0" <= raw[i] <= "9":
                    i += 1
                if i == frac_start:
                    raise ValueError("invalid JSON fraction")
                if i - frac_start > max_int_digits:
                    raise ValueError("JSON fraction exceeds digit limit")
            if i < n and raw[i] in ("e", "E"):
                i += 1
                if i < n and raw[i] in ("+", "-"):
                    i += 1
                exp_start = i
                while i < n and "0" <= raw[i] <= "9":
                    i += 1
                if i == exp_start:
                    raise ValueError("invalid JSON exponent")
                if i - exp_start > _MAX_JSON_EXP_DIGITS:
                    raise ValueError("JSON exponent exceeds digit limit")
            continue
        if ch == "N" or ch == "I":
            raise ValueError("non-finite JSON constant rejected")
        i += 1
    if depth != 0:
        raise ValueError("unterminated JSON container")


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if type(key) is not str:
            raise ValueError("JSON object key must be a string")
        _reject_lone_surrogates(key)
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = val
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _validate_json_values(root: Any) -> None:
    """Iterative check rejecting lone surrogates and non-finite floats (e.g. 1e309)."""
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        t = type(item)
        if t is str:
            _reject_lone_surrogates(item)
        elif t is float:
            if not math.isfinite(item):
                raise ValueError("non-finite float in JSON")
        elif t is dict:
            for k, v in item.items():
                if type(k) is not str:
                    raise ValueError("JSON object key must be a string")
                _reject_lone_surrogates(k)
                stack.append(v)
        elif t is list:
            stack.extend(item)
        elif t is int or t is bool or item is None:
            continue
        else:
            raise ValueError("unexpected JSON value type")


def _loads_json_strict(raw: str) -> Any:
    _scan_json_limits(raw)
    data = json.loads(
        raw,
        object_pairs_hook=_no_dup_pairs_hook,
        parse_constant=_reject_json_constant,
    )
    _validate_json_values(data)
    return data


def _parse_port(value: object, *, label: str = "port") -> int:
    """Parse strict TCP port 1..65535; reject bool, leading zeros, len>5, and overflows."""
    if type(value) is int:
        if 1 <= value <= 65535:
            return value
        raise ValueError(f"invalid {label}: out of range")
    if type(value) is str:
        if _is_valid_port_str(value):
            return int(value)
        raise ValueError(f"invalid {label}")
    raise ValueError(f"invalid {label}: expected int or str")


def _validate_timeout(timeout: object, *, max_timeout: float = _MAX_TIMEOUT_SEC) -> float:
    if type(timeout) is bool:
        raise ValueError("timeout must not be bool")
    if type(timeout) is int:
        try:
            val = float(timeout)
        except OverflowError as exc:
            raise ValueError("timeout overflow") from exc
    elif type(timeout) is float:
        val = timeout
    else:
        raise ValueError("timeout must be int or float")
    if not math.isfinite(val) or val <= 0.0 or val > max_timeout:
        raise ValueError("timeout must be finite and within bounds")
    return val


def _validate_host(host: object, *, label: str = "host") -> str:
    """Validate alias, IPv4, or IPv6 (with optional brackets); return unbracketed host."""
    if type(host) is not str or not host or len(host) > 255:
        raise ValueError(f"invalid {label}")
    if _has_bad_chars(host) or any(ch.isspace() for ch in host):
        raise ValueError(f"invalid {label}")
    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            raise ValueError(f"invalid {label}: mismatched brackets")
        inner = host[1:-1]
        if not inner or "[" in inner or "]" in inner or "%" in inner:
            raise ValueError(f"invalid {label}: invalid IPv6 literal")
        try:
            ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise ValueError(f"invalid {label}: invalid IPv6 literal") from exc
        return inner
    if ":" in host:
        if "%" in host:
            raise ValueError(f"invalid {label}: IPv6 zone ID rejected")
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError(f"invalid {label}: invalid IPv6 literal") from exc
        return host
    if not _is_valid_host_str(host):
        raise ValueError(f"invalid {label}")
    return host


def _validate_ssh_user(user: object) -> str:
    if type(user) is not str or not _SSH_USER_RE.fullmatch(user):
        raise ValueError("invalid ssh_user")
    return user


def _validate_target(target: object) -> str:
    if type(target) is not str or not target or _has_bad_chars(target):
        raise ValueError("invalid target")
    if target.startswith("-") or any(ch.isspace() for ch in target):
        raise ValueError("invalid target")
    if any(ch in _SHELL_META_CHARS for ch in target):
        if not (target.startswith("[") and "]:" in target):
            raise ValueError("invalid target")
    host_part, sep, port_part = target.rpartition(":")
    if not sep or not host_part or not port_part:
        raise ValueError("invalid target: expected host:port")
    valid_host = _validate_host(host_part, label="target host")
    valid_port = _parse_port(port_part, label="target port")
    if ":" in valid_host:
        return f"[{valid_host}]:{valid_port}"
    return f"{valid_host}:{valid_port}"


def _validate_help_cmd(help_cmd: object) -> str:
    if type(help_cmd) is not str or not help_cmd or len(help_cmd) > 512:
        raise ValueError("invalid help_cmd")
    if _has_bad_chars(help_cmd) or help_cmd != help_cmd.strip():
        raise ValueError("invalid help_cmd")
    if any(ch in ("\t", "\r", "\n", "\v", "\f") for ch in help_cmd):
        raise ValueError("invalid help_cmd: control whitespace rejected")
    tokens = help_cmd.split(" ")
    if any(not tok for tok in tokens):
        raise ValueError("invalid help_cmd: empty token")
    for tok in tokens:
        if tok.startswith("-"):
            raise ValueError("invalid help_cmd: option injection rejected")
        if ".." in tok.split("/"):
            raise ValueError("invalid help_cmd: traversal rejected")
        if "$" in tok:
            if not tok.startswith("$HOME/") or tok.count("$") != 1:
                raise ValueError("invalid help_cmd: disallowed expansion")
            rest = tok[6:]
            if not rest or any(ch in _SHELL_META_CHARS for ch in rest) or not _HELP_CMD_TOKEN_RE.fullmatch(tok):
                raise ValueError("invalid help_cmd: invalid $HOME path")
            continue
        if any(ch in _SHELL_META_CHARS for ch in tok):
            raise ValueError("invalid help_cmd: shell metacharacter rejected")
        if not _HELP_CMD_TOKEN_RE.fullmatch(tok):
            raise ValueError("invalid help_cmd: invalid token")
    return help_cmd


def _validate_identity_path(identity: object) -> str:
    if type(identity) is not str or not identity or len(identity) > _MAX_PATH_LEN:
        raise ValueError("invalid identity path")
    if _has_bad_chars(identity) or any(ch.isspace() for ch in identity):
        raise ValueError("invalid identity path")
    if identity.startswith("-"):
        raise ValueError("invalid identity path: option injection rejected")
    if ".." in identity.split("/"):
        raise ValueError("invalid identity path: traversal rejected")
    return identity


def enabled() -> bool:
    return os.environ.get("STAYTURGID_PEER_BOOTSTRAP", "1") != "0"


def _resolve_default_peers_path(path: str) -> str:
    if path == _INITIAL_PEERS_PATH:
        home = _resolve_home()
        return os.path.join(home, ".stayturgid", "peers")
    return path


def load_peers(path: str = PEERS_PATH) -> dict[str, Any]:
    resolved = _resolve_default_peers_path(path)
    raw_bytes = _read_regular_file_bytes(resolved, max_bytes=_MAX_PEERS_BYTES)
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("peers file is not valid UTF-8") from exc
    data = _loads_json_strict(text)
    if type(data) is not dict:
        raise ValueError("peers file must contain a JSON object")
    return data


def read_known_hosts(path: str = KNOWN_HOSTS_PATH) -> str:
    resolved = path
    if path == _INITIAL_KNOWN_HOSTS_PATH:
        home = _resolve_home()
        resolved = os.path.join(home, ".ssh", "known_hosts")
    raw_bytes = _read_regular_file_bytes(resolved, max_bytes=_MAX_KNOWN_HOSTS_BYTES)
    try:
        return raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("known_hosts file is not valid UTF-8") from exc


def _tcp_open(host: str, port: int, timeout: float = 2.0) -> bool:
    valid_host = _validate_host(host, label="host")
    valid_port = _parse_port(port, label="port")
    safe_timeout = _validate_timeout(timeout, max_timeout=60.0)
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((valid_host, valid_port), timeout=safe_timeout)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            _safe_close_sock(sock)


def _recv_exact_bounded(
    sock: socket.socket,
    length: int,
    *,
    deadline: float,
    max_bytes: int,
) -> bytes | None:
    if length < 0 or length > max_bytes:
        return None
    chunks: list[bytes] = []
    received = 0
    while received < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return None
        sock.settimeout(remaining)
        chunk = sock.recv(min(length - received, 64))
        if not chunk:
            return None
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def _wire_ping(port: int, timeout: float = 3.0) -> bool:
    valid_port = _parse_port(port, label="port")
    safe_timeout = _validate_timeout(timeout, max_timeout=60.0)
    deadline = time.monotonic() + safe_timeout
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection(("127.0.0.1", valid_port), timeout=safe_timeout)
        body = b"ping"
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return False
        sock.settimeout(rem)
        sock.sendall(struct.pack(">I", len(body)) + body)
        hdr = _recv_exact_bounded(sock, 4, deadline=deadline, max_bytes=4)
        if hdr is None:
            return False
        (n,) = struct.unpack(">I", hdr)
        if n == 0 or n > _MAX_PING_REPLY_BYTES or n != len(b"pong"):
            return False
        data = _recv_exact_bounded(sock, n, deadline=deadline, max_bytes=_MAX_PING_REPLY_BYTES)
        return data == b"pong"
    except OSError:
        return False
    finally:
        if sock is not None:
            _safe_close_sock(sock)


def _identity_for_peer(peer: dict[str, Any]) -> str:
    """Prefer restricted peerhelp key when present; else fleet mesh key."""
    if _is_regular_file_nofollow(PEERHELP_KEY):
        return PEERHELP_KEY
    return FLEET_KEY


def self_usb_serial(cfg: dict[str, Any]) -> str | None:
    """This device's own USB serial from ``peers.json`` ``self.usb_serial``, or None when unusable.

    The helper checks the adb target's ``ro.serialno`` against it (#328); a blank, ``-`` or
    malformed value gives the helper nothing to compare, so no help is requested.
    """
    if type(cfg) is not dict:
        return None
    me = cfg.get("self")
    if type(me) is not dict:
        return None
    raw = me.get("usb_serial")
    if type(raw) is not str or _has_bad_chars(raw):
        return None
    value = raw.strip(" ")
    if not value or any(ch.isspace() for ch in value):
        return None
    return value if _SERIAL_RE.fullmatch(value) else None


def _remote_help_cmd(
    peer: dict[str, Any],
    *,
    verb: str,
    target: str,
    port: int,
    identity: str,
    serial: str,
) -> str:
    """Build SSH remote string for peer help.

    ForceCommand keys (``id_ed25519_peerhelp``) only accept
    ``verb --target … --serial … --port …`` as ``SSH_ORIGINAL_COMMAND``.
    Legacy fleet keys need a full remote command line.
    """
    if type(peer) is not dict:
        raise ValueError("peer must be a dict")
    if type(verb) is not str or verb not in _ALLOWED_VERBS:
        raise ValueError("invalid peer help verb")
    valid_target = _validate_target(target)
    valid_port = _parse_port(port, label="port")
    valid_identity = _validate_identity_path(identity)
    if type(serial) is not str or not _SERIAL_RE.fullmatch(serial):
        raise ValueError("invalid serial")
    serial_arg = shlex.quote(serial)
    target_arg = shlex.quote(valid_target)
    use_force = os.path.basename(valid_identity) == "id_ed25519_peerhelp"
    if use_force:
        cmd = "%s --target %s --serial %s --port %d" % (verb, target_arg, serial_arg, valid_port)
    else:
        raw_kind = peer.get("kind")
        if raw_kind is None:
            kind = "termux"
        elif type(raw_kind) is str and raw_kind in _ALLOWED_PEER_KINDS:
            kind = raw_kind
        else:
            raise ValueError("invalid peer kind")
        if kind == "mac":
            raw_help = peer.get("help_cmd")
            if raw_help is None or (type(raw_help) is str and raw_help == ""):
                help_cmd = "python3 $HOME/stayturgid/control/bin/fire_peer_help.py"
            else:
                help_cmd = _validate_help_cmd(raw_help)
            cmd = "%s %s --target %s --serial %s --port %d" % (help_cmd, verb, target_arg, serial_arg, valid_port)
        else:
            cmd = (
                "export PATH=$PREFIX/bin:$PATH; "
                "python3 $HOME/.stayturgid/bin/stayturgid_peer_help.py %s "
                "--target %s --serial %s --port %d" % (verb, target_arg, serial_arg, valid_port)
            )
    if cmd.startswith("-") or _has_bad_chars(cmd):
        raise ValueError("invalid remote command")
    return cmd


def _host_key_opts(peer: dict[str, Any], peer_host: str) -> list[str]:
    """``-o`` options that pin the peer's host key to the peer, not to its address.

    ``peer_host`` is a DHCP LAN address or a Tailscale address; a reassigned LAN
    address may now answer for another device, and accept-new would trust and
    remember whatever key it presented. ``HostKeyAlias <peer name>`` makes ssh
    look the key up under the bare peer name (a plain ``<name>`` line in
    ``known_hosts``: OpenSSH never appends the port to an alias; written by the
    Ansible deploy, the SSH mesh for phone peers and the control-ET tasks for
    the Mac), and ``StrictHostKeyChecking=yes`` fails on an unknown or changed
    key instead of learning it. Both endpoints of a peer share the alias, so
    LAN and Tailscale are checked against the same keys. A stayturgid-CA host
    certificate whose principals include the name validates too.
    """
    valid_host = _validate_host(peer_host, label="peer_host")
    raw_name = peer.get("name")
    if raw_name is None or (type(raw_name) is str and not raw_name.strip()):
        alias = valid_host
    else:
        alias = _validate_host(raw_name, label="HostKeyAlias")
    return ["-o", "HostKeyAlias=%s" % alias, "-o", "StrictHostKeyChecking=yes"]


def _resolve_peer_ssh_user(peer: dict[str, Any]) -> str:
    if "ssh_user" in peer and peer["ssh_user"] is not None:
        return _validate_ssh_user(peer["ssh_user"])
    return _validate_ssh_user(DEFAULT_SSH_USER)


def _ssh_help(
    peer_host: str,
    *,
    verb: str,
    target: str,
    port: int,
    serial: str,
    peer: dict[str, Any] | None = None,
    timeout: float = 45,
) -> subprocess.CompletedProcess[str]:
    if peer is None:
        peer_cfg: dict[str, Any] = {}
    elif type(peer) is dict:
        peer_cfg = peer
    else:
        raise ValueError("peer must be a dict")
    valid_host = _validate_host(peer_host, label="peer_host")
    ssh_port = _peer_ssh_port(peer_cfg)
    user = _resolve_peer_ssh_user(peer_cfg)
    identity = _validate_identity_path(_identity_for_peer(peer_cfg))
    safe_timeout = _validate_timeout(timeout, max_timeout=_MAX_TIMEOUT_SEC)
    remote = _remote_help_cmd(
        peer_cfg,
        verb=verb,
        target=target,
        port=port,
        identity=identity,
        serial=serial,
    )
    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        *_host_key_opts(peer_cfg, valid_host),
        "-p",
        str(ssh_port),
        "-i",
        identity,
        "--",
        "%s@%s" % (user, valid_host),
        remote,
    ]
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        close_fds=True,
        timeout=safe_timeout,
    )


def peer_endpoints(peer: dict[str, Any]) -> list[str]:
    """Prefer LAN then Tailscale for SSH reachability."""
    if type(peer) is not dict:
        return []
    out: list[str] = []
    for key in ("lan", "tailscale"):
        val = peer.get(key)
        if type(val) is not str or not val or val == "-":
            continue
        try:
            valid = _validate_host(val, label=key)
        except ValueError:
            continue
        if valid not in out:
            out.append(valid)
    return out


def self_adb_targets(cfg: dict[str, Any]) -> list[str]:
    """Addresses the helper should ``adb connect`` to reach *this* device."""
    if type(cfg) is not dict:
        return []
    me = cfg.get("self")
    if type(me) is not dict:
        return []
    out: list[str] = []
    for key in ("lan", "tailscale"):
        val = me.get(key)
        if type(val) is not str or not val or val == "-":
            continue
        try:
            valid = _validate_host(val, label=key)
        except ValueError:
            continue
        formatted = f"[{valid}]:5555" if ":" in valid else f"{valid}:5555"
        if formatted not in out:
            out.append(formatted)
    return out


def _peer_ssh_port(peer: dict[str, Any]) -> int:
    if type(peer) is not dict:
        raise ValueError("peer must be a dict")
    if "ssh_port" not in peer or peer["ssh_port"] is None:
        return DEFAULT_SSH_PORT
    return _parse_port(peer["ssh_port"], label="ssh_port")


def _resolve_handsets_port(port: int | None, cfg: dict[str, Any]) -> int:
    if port is not None:
        return _parse_port(port, label="port")
    if "STAYTURGID_HANDSETS_PORT" in os.environ:
        return _parse_port(os.environ["STAYTURGID_HANDSETS_PORT"], label="STAYTURGID_HANDSETS_PORT")
    if "handsets_port" in cfg and cfg["handsets_port"] is not None:
        return _parse_port(cfg["handsets_port"], label="handsets_port")
    return _DEFAULT_HANDSETS_PORT


def _peer_can_help(peer: dict[str, Any]) -> bool:
    if "can_help" not in peer or peer["can_help"] is None:
        return True
    val = peer["can_help"]
    return type(val) is bool and val is True


def bootstrap_handsets(
    *,
    port: int | None = None,
    peers_path: str = PEERS_PATH,
) -> tuple[bool, str]:
    """Return (ok, detail). No-op success if daemon already answering."""
    if not enabled():
        return False, "peer bootstrap disabled"
    try:
        resolved_peers = _resolve_default_peers_path(peers_path)
    except ValueError as exc:
        return False, _sanitize_text(str(exc))
    if not _is_regular_file_nofollow(resolved_peers):
        return False, "no peers file (%s)" % _sanitize_text(resolved_peers)
    try:
        cfg = load_peers(resolved_peers)
        valid_port = _resolve_handsets_port(port, cfg)
    except (OSError, ValueError) as exc:
        return False, _sanitize_text(str(exc))
    if _wire_ping(valid_port):
        return True, "already up port=%d" % valid_port
    if not _is_regular_file_nofollow(FLEET_KEY) and not _is_regular_file_nofollow(PEERHELP_KEY):
        return False, "missing fleet/peerhelp SSH key"
    targets = self_adb_targets(cfg)
    if not targets:
        return False, "self has no lan/tailscale in peers file"
    serial = self_usb_serial(cfg)
    if not serial:
        return False, "self has no usb_serial in peers file, so a helper cannot identity-check this device"
    peers = cfg.get("peers")
    if peers is None:
        peers = []
    if type(peers) is not list:
        return False, "peers entry must be a list"
    errors: list[str] = []
    for peer in peers:
        if type(peer) is not dict or not _peer_can_help(peer):
            continue
        raw_name = peer.get("name")
        name = _sanitize_text(raw_name) if type(raw_name) is str and raw_name else "?"
        try:
            ssh_port = _peer_ssh_port(peer)
        except ValueError as exc:
            errors.append("%s: %s" % (name, _sanitize_text(str(exc))))
            continue
        for ssh_host in peer_endpoints(peer):
            if not _tcp_open(ssh_host, ssh_port, timeout=2.0):
                errors.append("%s(%s): sshd closed" % (name, ssh_host))
                continue
            for adb_target in targets:
                try:
                    r = _ssh_help(
                        ssh_host,
                        verb="handsets-start",
                        target=adb_target,
                        port=valid_port,
                        serial=serial,
                        peer=peer,
                    )
                except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
                    errors.append("%s→%s err=%s" % (name, adb_target, _sanitize_text(str(exc))[:200]))
                    continue
                stdout = r.stdout if type(r.stdout) is str else ""
                stderr = r.stderr if type(r.stderr) is str else ""
                detail = _sanitize_text(stdout + stderr).strip()
                rc = r.returncode
                if type(rc) is int and rc == 0 and _wire_ping(valid_port):
                    return True, "via %s → %s: %s" % (name, adb_target, detail)
                rc_str = str(rc) if type(rc) is int else "invalid"
                errors.append("%s→%s rc=%s %s" % (name, adb_target, rc_str, detail[:200]))
    return False, "; ".join(errors[:6]) or "no peers reachable"


def bootstrap_shizuku(peers_path: str = PEERS_PATH) -> tuple[bool, str]:
    if not enabled():
        return False, "unavailable"
    try:
        resolved_peers = _resolve_default_peers_path(peers_path)
    except ValueError as exc:
        return False, _sanitize_text(str(exc))
    if not _is_regular_file_nofollow(resolved_peers):
        return False, "unavailable"
    try:
        cfg = load_peers(resolved_peers)
        valid_port = _resolve_handsets_port(None, cfg)
    except (OSError, ValueError) as exc:
        return False, _sanitize_text(str(exc))
    targets = self_adb_targets(cfg)
    if not targets:
        return False, "no self addresses"
    serial = self_usb_serial(cfg)
    if not serial:
        return False, "no self usb_serial"
    if not _is_regular_file_nofollow(FLEET_KEY) and not _is_regular_file_nofollow(PEERHELP_KEY):
        return False, "missing SSH key"
    peers = cfg.get("peers")
    if peers is None:
        peers = []
    if type(peers) is not list:
        return False, "peers entry must be a list"
    for peer in peers:
        if type(peer) is not dict or not _peer_can_help(peer):
            continue
        try:
            ssh_port = _peer_ssh_port(peer)
        except ValueError:
            continue
        raw_name = peer.get("name")
        name = _sanitize_text(raw_name) if type(raw_name) is str and raw_name else "?"
        for ssh_host in peer_endpoints(peer):
            if not _tcp_open(ssh_host, ssh_port, timeout=2.0):
                continue
            for adb_target in targets:
                try:
                    r = _ssh_help(
                        ssh_host,
                        verb="shizuku-start",
                        target=adb_target,
                        port=valid_port,
                        serial=serial,
                        peer=peer,
                    )
                except (subprocess.TimeoutExpired, OSError, ValueError):
                    continue
                rc = r.returncode
                if type(rc) is int and rc == 0:
                    stdout = r.stdout if type(r.stdout) is str else ""
                    return True, "via %s: %s" % (name, _sanitize_text(stdout).strip())
    return False, "all peers failed"


def main(argv: Sequence[str] | None = None) -> int:
    global DEFAULT_SSH_USER
    raw_argv = argv if argv is not None else sys.argv[1:]
    if type(raw_argv) is not list and type(raw_argv) is not tuple:
        sys.stderr.write("invalid argv\n")
        return 2
    args: list[str] = []
    for item in raw_argv:
        if type(item) is not str:
            sys.stderr.write("invalid argument type\n")
            return 2
        args.append(item)
    if args and args[0] in ("-h", "--help"):
        sys.stderr.write(
            "usage: stayturgid_peer_bootstrap.py [--list] [--port N] [--ssh-user USER] [handsets|shizuku]\n"
        )
        return 2
    if args and args[0] == "--list":
        if len(args) != 1:
            sys.stderr.write("unknown arg %r\n" % _sanitize_text(args[1]))
            return 2
        try:
            resolved = _resolve_default_peers_path(PEERS_PATH)
        except ValueError as exc:
            print(_sanitize_text(str(exc)), file=sys.stderr)
            return 1
        if not _is_regular_file_nofollow(resolved):
            print("no peers file", file=sys.stderr)
            return 1
        try:
            print(json.dumps(load_peers(resolved), indent=2))
        except (OSError, ValueError) as exc:
            print(_sanitize_text(str(exc)), file=sys.stderr)
            return 1
        return 0
    port: int | None = None
    verb = "handsets"
    while args:
        if args[0] == "--port":
            if len(args) < 2:
                sys.stderr.write("missing value for --port\n")
                return 2
            try:
                port = _parse_port(args[1], label="--port")
            except ValueError as exc:
                sys.stderr.write("%s\n" % _sanitize_text(str(exc)))
                return 2
            args = args[2:]
            continue
        if args[0] == "--ssh-user":
            if len(args) < 2:
                sys.stderr.write("missing value for --ssh-user\n")
                return 2
            try:
                DEFAULT_SSH_USER = _validate_ssh_user(args[1])
            except ValueError as exc:
                sys.stderr.write("%s\n" % _sanitize_text(str(exc)))
                return 2
            args = args[2:]
            continue
        if args[0] in ("handsets", "shizuku"):
            verb = args[0]
            args = args[1:]
            continue
        sys.stderr.write("unknown arg %r\n" % _sanitize_text(args[0]))
        return 2
    if verb == "shizuku":
        ok, detail = bootstrap_shizuku()
    else:
        ok, detail = bootstrap_handsets(port=port)
    print(("OK" if ok else "FAIL") + ": " + _sanitize_text(detail))
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
