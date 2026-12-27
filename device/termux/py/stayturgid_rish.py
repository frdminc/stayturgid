#!/usr/bin/env python3
"""Install Shizuku ``rish`` into Termux (~/.stayturgid/bin).

Extracts ``rish_shizuku.dex`` from the installed Shizuku APK and writes a
wrapper that loads it via ``app_process``. Default fleet deploy runs
``install``. On Fire OS, Termux↔Shizuku binder often times out — rish is
still installed for stock-Android helpers and future OEM fixes.

Usage:
  stayturgid_rish.py install|status|which [--force]
"""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import posixpath
import re
import secrets
import stat
import subprocess
import sys
import unicodedata
import zipfile
import zlib
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import unquote

_DEFAULT_SHIZUKU_PKG = "moe.shizuku.privileged.api"
_MAX_PATH_LEN = 4096
_MAX_SANITIZE_INPUT_LEN = 65_536
_MAX_APK_BYTES = 128 * 1024 * 1024
_MAX_DEX_BYTES = 16 * 1024 * 1024
_MAX_WRAPPER_BYTES = 64 * 1024
_MAX_ZIP_ENTRIES = 10_000
_MAX_COMPRESSION_RATIO = 100
_RATIO_CHECK_MIN_BYTES = 65_536
_ZIP_READ_CHUNK_BYTES = 65_536
_DEFAULT_TIMEOUT_S = 30.0
_MAX_TIMEOUT_S = 300.0
_ATOMIC_TMP_RETRIES = 8

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FILE_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_C1_STRING_INTRODUCERS = frozenset({"\x90", "\x98", "\x9d", "\x9e", "\x9f"})
_ESC_STRING_INTRODUCERS = frozenset({"P", "X", "]", "^", "_"})
_ALL_C1_INTRODUCERS = ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_URL_DELIMITERS = frozenset({'"', "'", "`", "<", ">", "(", ")", "{", "}", ",", ";"})
_DARWIN_SYSTEM_LINKS = frozenset({"var", "tmp", "etc"})
_FSYNC_IGNORED_ERRNOS = frozenset({errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP})

_PACKAGE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+\Z")
_DEX_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_SAFE_DIR_RE = re.compile(r"\A/[A-Za-z0-9._/+-]+\Z")
_SAFE_BASENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization[ \t]*:[ \t]*)"
    r"(?:"
    r"(?:digest|aws4-hmac-sha256)[ \t]+[^\r\n;]+"
    r"|\"[^\r\n\"]+\""
    r"|'[^\r\n']+'"
    r"|\[redacted\]"
    r"|[^\s,;\"'`<>()]+(?:[ \t]+[^\s,;\"'`<>()]+)?"
    r")"
)

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "bearer",
        "client_secret",
        "code",
        "cookie",
        "credential",
        "credentials",
        "id_token",
        "jwt",
        "key",
        "pass",
        "passphrase",
        "passwd",
        "password",
        "private_key",
        "pwd",
        "refresh_token",
        "sas",
        "se",
        "secret",
        "session",
        "session_id",
        "sessionid",
        "set_cookie",
        "sig",
        "signature",
        "sp",
        "sr",
        "sv",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "x_goog_credential",
        "x_goog_signature",
    }
)


def _has_forbidden_unicode(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return True
        if code >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _is_url_boundary_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code == 0x7F:
        return True
    if ch in _URL_DELIMITERS:
        return True
    if code < 0x80:
        return False
    return ch.isspace() or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES


def _truncate_at_url_boundary(text: str, limit: int = _MAX_SANITIZE_INPUT_LEN) -> str:
    if len(text) <= limit:
        return text
    cut = limit
    if not _is_url_boundary_char(text[limit - 1]) and not _is_url_boundary_char(text[limit]):
        while cut > 0 and not _is_url_boundary_char(text[cut - 1]):
            cut -= 1
    if cut == 0:
        if "://" in text[: min(len(text), limit + 2)]:
            return "[redacted]"
        return text[:limit]
    return text[:cut]


def _strip_ansi(text: str) -> str:
    """Strip ECMA-48 ESC/CSI/OSC/DCS/SOS/PM/APC sequences in linear O(N) time."""
    if "\x1b" not in text and not any(c in text for c in _ALL_C1_INTRODUCERS):
        return text
    n = len(text)
    out: list[str] = []
    plain_start = 0
    i = 0
    next_bel = -2
    next_c1 = -2
    next_st = -2

    def _find_terminator(start: int, *, allow_bel: bool) -> int:
        nonlocal next_bel, next_c1, next_st
        end = n
        if next_st != -1 and next_st < start:
            next_st = text.find("\x1b\\", start)
        if next_st != -1 and next_st + 2 <= end:
            end = next_st + 2
        if next_c1 != -1 and next_c1 < start:
            next_c1 = text.find("\x9c", start)
        if next_c1 != -1 and next_c1 + 1 <= end:
            end = next_c1 + 1
        if allow_bel:
            if next_bel != -1 and next_bel < start:
                next_bel = text.find("\x07", start)
            if next_bel != -1 and next_bel + 1 <= end:
                end = next_bel + 1
        return end

    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i > plain_start:
                out.append(text[plain_start:i])
            if i + 1 >= n:
                i = n
                plain_start = i
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif nxt in _ESC_STRING_INTRODUCERS:
                i = _find_terminator(i + 2, allow_bel=(nxt == "]"))
            else:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            plain_start = i
        elif ch == "\x9b":
            if i > plain_start:
                out.append(text[plain_start:i])
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            plain_start = i
        elif ch in _C1_STRING_INTRODUCERS:
            if i > plain_start:
                out.append(text[plain_start:i])
            i = _find_terminator(i + 1, allow_bel=(ch == "\x9d"))
            plain_start = i
        else:
            i += 1
    if plain_start < n:
        out.append(text[plain_start:n])
    return "".join(out)


def _is_scheme_char(ch: str) -> bool:
    code = ord(ch)
    if 0x61 <= code <= 0x7A or 0x41 <= code <= 0x5A or 0x30 <= code <= 0x39:
        return True
    return ch in ("+", ".", "-")


def _is_ascii_alpha(ch: str) -> bool:
    code = ord(ch)
    return 0x61 <= code <= 0x7A or 0x41 <= code <= 0x5A


def _unquote_bounded(value: str, rounds: int = 2) -> str:
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_valid_port(port_str: str) -> bool:
    if not port_str:
        return True
    if not port_str.isascii() or not port_str.isdigit():
        return False
    if len(port_str) > 5 or port_str[0] == "0":
        return False
    return 1 <= int(port_str) <= 65535


def _is_valid_ipv6(host: str) -> bool:
    candidate = host.replace("%25", "%", 1) if "%25" in host else host
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except ValueError:
        return False


def _is_valid_plain_host(host: str) -> bool:
    if not host:
        return False
    decoded = _unquote_bounded(host)
    for ch in decoded:
        if ch in ("@", ":", "\\", "[", "]", ",", ";") or _is_url_boundary_char(ch):
            return False
    return True


def _scrub_authority(authority: str) -> str:
    if not authority:
        return authority
    at_idx = authority.rfind("@")
    has_userinfo = at_idx != -1
    hostport = authority[at_idx + 1 :] if has_userinfo else authority
    if not has_userinfo and "%" in authority:
        decoded_auth = _unquote_bounded(authority)
        if "@" in decoded_auth:
            return "[redacted]"
    if not hostport:
        return "[redacted]"
    if hostport.startswith("["):
        close_idx = hostport.find("]")
        if close_idx == -1:
            return "[redacted]"
        host_raw = hostport[1:close_idx]
        rest = hostport[close_idx + 1 :]
        if not _is_valid_ipv6(host_raw):
            return "[redacted]"
        if rest:
            if not rest.startswith(":") or not _is_valid_port(rest[1:]):
                return "[redacted]"
        return f"[redacted]@{hostport}" if has_userinfo else hostport
    colon_count = hostport.count(":")
    if colon_count == 0:
        if not _is_valid_plain_host(hostport):
            return "[redacted]"
        return f"[redacted]@{hostport}" if has_userinfo else hostport
    if colon_count == 1:
        host, port_str = hostport.split(":", 1)
        if _is_valid_plain_host(host) and _is_valid_port(port_str):
            return f"[redacted]@{hostport}" if has_userinfo else hostport
        if _is_valid_ipv6(hostport):
            return f"[redacted]@{hostport}" if has_userinfo else hostport
        return "[redacted]"
    if _is_valid_ipv6(hostport):
        return f"[redacted]@{hostport}" if has_userinfo else hostport
    return "[redacted]"


def _scrub_query_like(segment: str, *, depth: int) -> str:
    if not segment:
        return segment
    out: list[str] = []
    n = len(segment)
    i = 0
    while i < n:
        amp = segment.find("&", i)
        semi = segment.find(";", i)
        if amp == -1 and semi == -1:
            end = n
            sep = ""
        elif amp == -1:
            end = semi
            sep = ";"
        elif semi == -1:
            end = amp
            sep = "&"
        elif amp < semi:
            end = amp
            sep = "&"
        else:
            end = semi
            sep = ";"
        part = segment[i:end]
        eq_idx = part.find("=")
        if eq_idx == -1:
            if "://" in part and depth < 2:
                out.append(_scrub_urls(part, _depth=depth + 1))
            elif "%" in part and depth < 2:
                decoded_part = _unquote_bounded(part)
                if "://" in decoded_part:
                    scrubbed_decoded = _scrub_urls(decoded_part, _depth=depth + 1)
                    out.append(scrubbed_decoded if scrubbed_decoded != decoded_part else part)
                else:
                    out.append(part)
            else:
                out.append(part)
        else:
            raw_key = part[:eq_idx]
            raw_val = part[eq_idx + 1 :]
            decoded_key = _unquote_bounded(raw_key)
            if "://" in decoded_key and depth < 2:
                scrubbed_src = part if "://" in raw_key else _unquote_bounded(part)
                out.append(_scrub_urls(scrubbed_src, _depth=depth + 1))
            else:
                norm_key = decoded_key.strip().lower().replace("-", "_")
                if norm_key in _SENSITIVE_QUERY_KEYS and raw_val:
                    out.append(f"{raw_key}=[redacted]")
                elif raw_val:
                    decoded_val = _unquote_bounded(raw_val)
                    if "://" in decoded_val and depth < 2:
                        scrubbed_decoded = _scrub_urls(decoded_val, _depth=depth + 1)
                        if scrubbed_decoded != decoded_val:
                            out.append(f"{raw_key}={scrubbed_decoded}")
                        else:
                            out.append(part)
                    else:
                        out.append(part)
                else:
                    out.append(part)
        if sep:
            out.append(sep)
        i = end + 1 if sep else n
    return "".join(out)


def _find_authority_end(text: str, start: int, limit: int) -> int:
    end = limit
    for ch in ("/", "?", "#", "\\"):
        idx = text.find(ch, start, end)
        if idx != -1:
            end = idx
    return end


def _find_nested_scheme_start(text: str) -> int:
    pos = 0
    while True:
        sep = text.find("://", pos)
        if sep == -1:
            return -1
        start = sep
        while start > pos and _is_scheme_char(text[start - 1]):
            start -= 1
        while start < sep and not _is_ascii_alpha(text[start]):
            start += 1
        if start < sep:
            return start
        pos = sep + 3


def _find_path_cred_at(path_part: str, *, allow_leading_at: bool) -> tuple[str, int] | None:
    """Find an authority-folding '@' index in path_part (raw or percent-decoded)."""
    if "@" in path_part:
        target = path_part
    elif "%" in path_part:
        decoded = _unquote_bounded(path_part)
        if "@" not in decoded:
            return None
        target = decoded
    else:
        return None
    last_nonleading = -1
    first_leading = -1
    i = 0
    while True:
        idx = target.find("@", i)
        if idx == -1:
            break
        if idx > 0 and target[idx - 1] != "/":
            last_nonleading = idx
        elif first_leading == -1:
            first_leading = idx
        i = idx + 1
    if last_nonleading != -1:
        return target, last_nonleading
    if allow_leading_at and first_leading != -1:
        return target, first_leading
    return None


def _scrub_urls(text: str, *, _depth: int = 0) -> str:
    """Scrub URL userinfo, malformed authorities, and sensitive query/fragment params in O(N)."""
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        scheme_start = sep
        while scheme_start > pos and _is_scheme_char(text[scheme_start - 1]):
            scheme_start -= 1
        while scheme_start < sep and not _is_ascii_alpha(text[scheme_start]):
            scheme_start += 1
        if scheme_start == sep:
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        out.append(text[pos:scheme_start])
        scheme = text[scheme_start:sep]
        auth_start = sep + 3
        url_end = auth_start
        in_query_or_frag = False
        while url_end < n:
            ch = text[url_end]
            if ch == "?" or ch == "#":
                in_query_or_frag = True
            elif ch == ";" and in_query_or_frag:
                url_end += 1
                continue
            elif _is_url_boundary_char(ch):
                break
            url_end += 1
        auth_end = _find_authority_end(text, auth_start, url_end)
        authority = text[auth_start:auth_end]
        tail = text[auth_end:url_end]
        scrubbed_auth = _scrub_authority(authority)
        q_idx = tail.find("?")
        h_idx = tail.find("#")
        if h_idx != -1 and (q_idx == -1 or h_idx < q_idx):
            path_part = tail[:h_idx]
            query_part: str | None = None
            frag_part: str | None = tail[h_idx + 1 :]
        elif q_idx != -1:
            path_part = tail[:q_idx]
            if h_idx != -1:
                query_part = tail[q_idx + 1 : h_idx]
                frag_part = tail[h_idx + 1 :]
            else:
                query_part = tail[q_idx + 1 :]
                frag_part = None
        else:
            path_part = tail
            query_part = None
            frag_part = None
        nested_start = _find_nested_scheme_start(path_part) if "://" in path_part else -1
        if nested_start != -1:
            path_head = path_part[:nested_start]
            path_tail = (
                _scrub_urls(path_part[nested_start:], _depth=_depth + 1) if _depth < 2 else path_part[nested_start:]
            )
        else:
            path_head = path_part
            path_tail = ""
        allow_leading_at = scrubbed_auth == "[redacted]" or scrubbed_auth.startswith("[redacted]@")
        fold = _find_path_cred_at(path_head, allow_leading_at=allow_leading_at)
        if fold is not None:
            fold_target, fold_at = fold
            after_at = fold_target[fold_at + 1 :]
            slash = after_at.find("/")
            bslash = after_at.find("\\")
            if bslash != -1 and (slash == -1 or bslash < slash):
                slash = bslash
            if slash == -1:
                cand_host = after_at
                path_head = ""
            else:
                cand_host = after_at[:slash]
                path_head = after_at[slash:]
            scrubbed_auth = _scrub_authority("x@" + cand_host) if cand_host else "[redacted]"
        rebuilt = [f"{scheme}://{scrubbed_auth}{path_head}{path_tail}"]
        if query_part is not None:
            rebuilt.append("?")
            rebuilt.append(_scrub_query_like(query_part, depth=_depth))
        if frag_part is not None:
            rebuilt.append("#")
            if "=" in frag_part or "://" in frag_part or "%" in frag_part:
                rebuilt.append(_scrub_query_like(frag_part, depth=_depth))
            else:
                rebuilt.append(frag_part)
        out.append("".join(rebuilt))
        pos = url_end
    return "".join(out)


def _scrub_bare_fragments(text: str) -> str:
    """Redact secret key/value pairs in '#' fragments independently of '://'."""
    if "#" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        h_idx = text.find("#", pos)
        if h_idx == -1:
            out.append(text[pos:])
            break
        out.append(text[pos : h_idx + 1])
        frag_start = h_idx + 1
        frag_end = frag_start
        while frag_end < n:
            ch = text[frag_end]
            if ch == "#":
                break
            if ch == ";":
                frag_end += 1
                continue
            if _is_url_boundary_char(ch):
                break
            frag_end += 1
        frag_part = text[frag_start:frag_end]
        if "=" in frag_part or "://" in frag_part or "%" in frag_part:
            out.append(_scrub_query_like(frag_part, depth=0))
        else:
            out.append(frag_part)
        pos = frag_end
    return "".join(out)


def _scrub_auth_headers(text: str) -> str:
    """Redact Authorization and Proxy-Authorization header values in O(N) time."""
    if "authorization" not in text.lower():
        return text
    return _AUTH_HEADER_RE.sub(lambda m: m.group(1) + "[redacted]", text)


def _strip_control_chars(text: str) -> str:
    out: list[str] = []
    plain_start = 0
    for i, ch in enumerate(text):
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            if i > plain_start:
                out.append(text[plain_start:i])
            out.append(" ")
            plain_start = i + 1
        elif (
            code < 0x20 or code == 0x7F or (code >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES)
        ):
            if i > plain_start:
                out.append(text[plain_start:i])
            plain_start = i + 1
    if plain_start < len(text):
        out.append(text[plain_start:])
    return "".join(out)


def _sanitize_error_text(value: object) -> str:
    """Cap, ANSI-strip, URL/fragment/auth-redact, and control-scrub untrusted text in linear O(N) time."""
    raw = value if type(value) is str else str(value)
    capped = _truncate_at_url_boundary(raw, _MAX_SANITIZE_INPUT_LEN)
    no_ansi = _strip_ansi(capped)
    scrubbed = _scrub_urls(no_ansi)
    scrubbed = _scrub_bare_fragments(scrubbed)
    scrubbed = _scrub_auth_headers(scrubbed)
    return _strip_control_chars(scrubbed)


def _validate_home_path(value: object) -> str:
    if type(value) is not str:
        raise ValueError("HOME must be a string")
    if not value:
        raise ValueError("HOME must not be empty")
    if value != value.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("HOME exceeds maximum path length")
    if _has_forbidden_unicode(value):
        raise ValueError("HOME contains forbidden control characters")
    if value.startswith("~"):
        raise ValueError("HOME must not use tilde expansion")
    if "\\" in value:
        raise ValueError("HOME must not contain backslashes")
    if not value.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    parts = value.split("/")[1:]
    check_parts = parts[:-1] if len(parts) > 1 and parts[-1] == "" else parts
    if value != "/" and any(part in ("", ".", "..") for part in check_parts):
        raise ValueError(f"HOME contains invalid path component: {_sanitize_error_text(value)!r}")
    return value


def _resolve_home(env: Mapping[str, object] | None = None) -> str:
    source: Mapping[str, object] = os.environ if env is None else env
    if "HOME" in source:
        return _validate_home_path(source["HOME"])
    return _validate_home_path(str(Path.home()))


def _validate_package_name(pkg: object) -> str:
    if type(pkg) is not str:
        raise ValueError("Shizuku package name must be a string")
    if not pkg or len(pkg) > 255 or _has_forbidden_unicode(pkg):
        raise ValueError("Invalid Shizuku package name")
    if not _PACKAGE_RE.fullmatch(pkg):
        raise ValueError(f"Invalid Shizuku package name: {_sanitize_error_text(pkg)!r}")
    return pkg


def _resolve_shizuku_package(env: Mapping[str, object] | None = None) -> str:
    source: Mapping[str, object] = os.environ if env is None else env
    if "STAYTURGID_SHIZUKU_PACKAGE" not in source:
        return _DEFAULT_SHIZUKU_PKG
    return _validate_package_name(source["STAYTURGID_SHIZUKU_PACKAGE"])


def _validate_dex_name(dex: object) -> str:
    if type(dex) is not str:
        raise ValueError("DEX filename must be a string")
    if not dex or len(dex) > 255 or _has_forbidden_unicode(dex):
        raise ValueError("Invalid DEX filename")
    if ".." in dex or not _DEX_NAME_RE.fullmatch(dex):
        raise ValueError(f"Invalid DEX filename: {_sanitize_error_text(dex)!r}")
    return dex


def _validate_safe_basename(name: object, label: str = "filename") -> str:
    if type(name) is not str:
        raise ValueError(f"{label} must be a string")
    if not name or len(name) > 255 or _has_forbidden_unicode(name):
        raise ValueError(f"Invalid {label}")
    if ".." in name or not _SAFE_BASENAME_RE.fullmatch(name):
        raise ValueError(f"Invalid {label}: {_sanitize_error_text(name)!r}")
    return name


def _validate_rish_dir(rish_dir: object) -> str:
    if type(rish_dir) is not str:
        raise ValueError("rish_dir must be a string")
    if not rish_dir or len(rish_dir) > _MAX_PATH_LEN or _has_forbidden_unicode(rish_dir):
        raise ValueError("Invalid rish_dir")
    if not _SAFE_DIR_RE.fullmatch(rish_dir):
        raise ValueError(f"Invalid rish_dir: {_sanitize_error_text(rish_dir)!r}")
    parts = rish_dir.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Invalid rish_dir path component: {_sanitize_error_text(rish_dir)!r}")
    return rish_dir


def _split_abs_path(path: object, label: str = "path") -> list[str]:
    if type(path) is not str:
        raise ValueError(f"{label} must be a string")
    if not path or len(path) > _MAX_PATH_LEN or _has_forbidden_unicode(path):
        raise ValueError(f"Invalid {label}")
    if "\\" in path or not path.startswith("/"):
        raise ValueError(f"{label} must be a POSIX absolute path")
    if path == "/":
        return []
    raw_parts = path.split("/")[1:]
    if len(raw_parts) > 1 and raw_parts[-1] == "":
        raw_parts = raw_parts[:-1]
    for part in raw_parts:
        if part in ("", ".", ".."):
            raise ValueError(f"{label} contains forbidden path component: {_sanitize_error_text(path)!r}")
    return raw_parts


def _safe_close(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _open_darwin_system_alias(root_fd: int, part: str) -> int:
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise OSError(errno.ELOOP, f"Refusing non-root symlink /{part}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, f"Refusing unexpected symlink target for /{part}")
    private_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        priv_st = os.fstat(private_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0:
            raise OSError(errno.ELOOP, "Refusing non-root or non-directory /private")
        target_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=private_fd)
        try:
            tgt_st = os.fstat(target_fd)
            if not stat.S_ISDIR(tgt_st.st_mode) or tgt_st.st_uid != 0:
                raise OSError(errno.ELOOP, f"Refusing non-root or non-directory /private/{part}")
            return target_fd
        except BaseException:
            _safe_close(target_fd)
            raise
    finally:
        _safe_close(private_fd)


def _fsync_dir_after_mkdir(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _open_dir_nofollow(path: str, *, create: bool = False, dir_mode: int = 0o700) -> int:
    parts = _split_abs_path(path, "directory path")
    dir_fd = os.open("/", _DIR_OPEN_FLAGS)
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "Root is not a directory")
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except OSError as exc:
                if sys.platform == "darwin" and idx == 0 and part in _DARWIN_SYSTEM_LINKS and exc.errno == errno.ELOOP:
                    next_fd = _open_darwin_system_alias(dir_fd, part)
                elif create and exc.errno == errno.ENOENT:
                    try:
                        os.mkdir(part, dir_mode, dir_fd=dir_fd)
                    except FileExistsError:
                        pass
                    else:
                        _fsync_dir_after_mkdir(dir_fd)
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
                else:
                    raise
            try:
                if not stat.S_ISDIR(os.fstat(next_fd).st_mode):
                    raise NotADirectoryError(errno.ENOTDIR, f"Not a directory: {_sanitize_error_text(part)}")
            except BaseException:
                _safe_close(next_fd)
                raise
            old_fd = dir_fd
            dir_fd = next_fd
            _safe_close(old_fd)
        return dir_fd
    except BaseException:
        _safe_close(dir_fd)
        raise


def _stat_nofollow(path: str) -> os.stat_result | None:
    try:
        parts = _split_abs_path(path, "path")
    except ValueError:
        return None
    if not parts:
        return None
    parent_parts = parts[:-1]
    name = parts[-1]
    parent_path = "/" + "/".join(parent_parts) if parent_parts else "/"
    try:
        dir_fd = _open_dir_nofollow(parent_path, create=False)
    except OSError:
        return None
    try:
        return os.lstat(name, dir_fd=dir_fd)
    except OSError:
        return None
    finally:
        _safe_close(dir_fd)


def _is_regular_file_nofollow(path: str) -> bool:
    st = _stat_nofollow(path)
    return st is not None and stat.S_ISREG(st.st_mode)


def _is_executable_mode(st: os.stat_result) -> bool:
    mode = st.st_mode
    if not stat.S_ISREG(mode):
        return False
    euid = os.geteuid()
    if euid == 0:
        return bool(mode & 0o111)
    if st.st_uid == euid:
        return bool(mode & stat.S_IXUSR)
    if st.st_gid == os.getegid() or st.st_gid in os.getgroups():
        return bool(mode & stat.S_IXGRP)
    return bool(mode & stat.S_IXOTH)


def _is_executable_regular_file_nofollow(path: str) -> bool:
    st = _stat_nofollow(path)
    return st is not None and _is_executable_mode(st)


def _open_regular_file_nofollow(path: str) -> int:
    parts = _split_abs_path(path, "file path")
    if not parts:
        raise ValueError("Path must refer to a regular file, not '/'")
    parent_parts = parts[:-1]
    name = parts[-1]
    parent_path = "/" + "/".join(parent_parts) if parent_parts else "/"
    dir_fd = _open_dir_nofollow(parent_path, create=False)
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Not a regular file: {_sanitize_error_text(path)}")
            return fd
        except BaseException:
            _safe_close(fd)
            raise
    finally:
        _safe_close(dir_fd)


def _read_regular_file_bounded(path: str, *, max_bytes: int) -> tuple[bytes, os.stat_result]:
    fd = _open_regular_file_nofollow(path)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Not a regular file: {_sanitize_error_text(path)}")
        if st.st_size > max_bytes:
            raise RuntimeError(f"File exceeds maximum allowed size: {_sanitize_error_text(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _ZIP_READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError(f"File exceeds maximum allowed size: {_sanitize_error_text(path)}")
            chunks.append(chunk)
        return b"".join(chunks), st
    finally:
        _safe_close(fd)


def _atomic_write_file(
    dir_path: str,
    filename: str,
    data: bytes,
    *,
    create_mode: int,
    final_mode: int,
    dir_mode: int = 0o700,
) -> None:
    safe_name = _validate_safe_basename(filename, "target filename")
    dir_fd = _open_dir_nofollow(dir_path, create=True, dir_mode=dir_mode)
    try:
        tmp_name = ""
        tmp_fd = -1
        for _ in range(_ATOMIC_TMP_RETRIES):
            candidate = f".{safe_name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(candidate, _FILE_CREATE_FLAGS, create_mode, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd < 0:
            raise RuntimeError(f"Unable to allocate unique temp file for {safe_name}")
        tmp_created = True
        replaced = False
        try:
            if not stat.S_ISREG(os.fstat(tmp_fd).st_mode):
                raise OSError(errno.EINVAL, f"Temp file is not a regular file: {safe_name}")
            view = memoryview(data)
            written = 0
            total = len(view)
            while written < total:
                n = os.write(tmp_fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, f"Short write while writing {safe_name}")
                written += n
            os.fchmod(tmp_fd, final_mode)
            os.fsync(tmp_fd)
            fd_to_close = tmp_fd
            tmp_fd = -1
            os.close(fd_to_close)
            os.replace(tmp_name, safe_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            os.fsync(dir_fd)
        finally:
            if tmp_fd >= 0:
                _safe_close(tmp_fd)
            if tmp_created and not replaced:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
    finally:
        _safe_close(dir_fd)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return mode != 0 and stat.S_ISLNK(mode)


def _validate_zip_entry_name(entry_name: str) -> None:
    if "\x00" in entry_name or "\\" in entry_name or entry_name.startswith("/"):
        raise RuntimeError(f"Shizuku APK contains unsafe entry path: {_sanitize_error_text(entry_name)!r}")
    if ".." in entry_name.split("/"):
        raise RuntimeError(f"Shizuku APK contains path traversal entry: {_sanitize_error_text(entry_name)!r}")


def _read_dex_from_apk(apk_path: str, dex_name: str) -> bytes:
    safe_dex = _validate_dex_name(dex_name)
    expected_member = "assets/" + safe_dex
    expected_lower = expected_member.lower()
    fd = _open_regular_file_nofollow(apk_path)
    fh = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError("Shizuku APK path is not a regular file")
        if st.st_size > _MAX_APK_BYTES:
            raise RuntimeError("Shizuku APK exceeds maximum allowed size")
        fh = os.fdopen(fd, "rb")
        fd = -1
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > _MAX_ZIP_ENTRIES:
                raise RuntimeError("Shizuku APK contains too many archive entries")
            matches: list[zipfile.ZipInfo] = []
            for info in infos:
                _validate_zip_entry_name(info.filename)
                if _is_zip_symlink(info):
                    raise RuntimeError(f"Shizuku APK contains symlink entry: {_sanitize_error_text(info.filename)!r}")
                norm = posixpath.normpath(info.filename)
                if info.filename == expected_member or norm.lower() == expected_lower:
                    matches.append(info)
            if not matches:
                raise RuntimeError(f"Shizuku APK missing assets/{safe_dex}")
            if len(matches) > 1:
                raise RuntimeError(f"Shizuku APK contains duplicate assets/{safe_dex} entries")
            target = matches[0]
            if target.filename != expected_member:
                raise RuntimeError(
                    f"Shizuku APK entry is not canonical assets/{safe_dex}: {_sanitize_error_text(target.filename)!r}"
                )
            if target.is_dir():
                raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} is a directory")
            if target.flag_bits & 0x1:
                raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} is encrypted")
            if target.file_size < 0 or target.compress_size < 0:
                raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} has invalid size metadata")
            if target.file_size > _MAX_DEX_BYTES:
                raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} exceeds maximum DEX size")
            if target.file_size > _RATIO_CHECK_MIN_BYTES and (
                target.compress_size == 0 or target.file_size > target.compress_size * _MAX_COMPRESSION_RATIO
            ):
                raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} exceeds safe compression ratio")
            max_ratio_bytes = max(1, target.compress_size) * _MAX_COMPRESSION_RATIO
            chunks: list[bytes] = []
            total = 0
            try:
                with zf.open(target, "r") as member:
                    while True:
                        chunk = member.read(_ZIP_READ_CHUNK_BYTES)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > _MAX_DEX_BYTES:
                            raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} exceeds maximum DEX size")
                        if total > _RATIO_CHECK_MIN_BYTES and total > max_ratio_bytes:
                            raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} exceeds safe compression ratio")
                        chunks.append(chunk)
            except (zlib.error, EOFError) as exc:
                raise RuntimeError(f"Shizuku APK entry assets/{safe_dex} is corrupt") from exc
            return b"".join(chunks)
    finally:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        if fd >= 0:
            _safe_close(fd)


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("timeout must be a finite positive int or float")
    try:
        value = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("timeout cannot be converted to a finite float") from exc
    if not math.isfinite(value) or value <= 0.0 or value > _MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be in (0, {_MAX_TIMEOUT_S}]")
    return value


def _validate_subprocess_args(args: object) -> list[str]:
    if type(args) is not list or not args:
        raise ValueError("subprocess args must be a non-empty list of strings")
    validated: list[str] = []
    for arg in args:
        if type(arg) is not str:
            raise ValueError("subprocess args must contain only exact strings")
        if not arg or _has_forbidden_unicode(arg):
            raise ValueError("subprocess argument is empty or contains control characters")
        if arg.startswith("-"):
            raise ValueError(f"Refusing option-injecting subprocess argument: {_sanitize_error_text(arg)!r}")
        validated.append(arg)
    if any(ch.isspace() for ch in validated[0]):
        raise ValueError("subprocess executable must not contain whitespace")
    return validated


HOME = _resolve_home()
STG = os.path.join(HOME, ".stayturgid")
BIN = os.path.join(STG, "bin")
RISH_DIR = os.path.join(STG, "lib", "rish")
DEX_NAME = "rish_shizuku.dex"
WRAPPER = os.path.join(BIN, "rish")
SHIZUKU_PKG = _resolve_shizuku_package()

_WRAPPER_BODY = """#!/system/bin/sh
# Generated by stayturgid_rish.py — do not hand-edit.
BASEDIR="{rish_dir}"
DEX="$BASEDIR/{dex}"
if [ ! -f "$DEX" ]; then
  echo "Cannot find $DEX — run stayturgid_rish.py install" >&2
  exit 1
fi
# Termux exports LD_LIBRARY_PATH=$PREFIX/lib; the system app_process would then bind
# Termux's liblzma, which lacks Xzs_Construct (needed by libunwindstack) and abort at
# link time. Run it with the platform's own libraries.
unset LD_LIBRARY_PATH LD_PRELOAD
[ -z "$RISH_APPLICATION_ID" ] && export RISH_APPLICATION_ID="com.termux"
[ -z "$MANAGER_APPLICATION_ID" ] && export MANAGER_APPLICATION_ID="{pkg}"
exec /system/bin/app_process -Djava.class.path="$DEX" /system/bin \\
  --nice-name=rish rikka.shizuku.shell.ShizukuShellLoader "$@"
"""


def _run(args: list[str], timeout: float = _DEFAULT_TIMEOUT_S) -> subprocess.CompletedProcess[str]:
    validated_args = _validate_subprocess_args(args)
    validated_timeout = _validate_timeout(timeout)
    return subprocess.run(
        validated_args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        close_fds=True,
        shell=False,
        timeout=validated_timeout,
    )


def shizuku_apk_path() -> str | None:
    pkg = _validate_package_name(SHIZUKU_PKG)
    try:
        r = _run(["pm", "path", pkg], timeout=15.0)
    except (OSError, subprocess.SubprocessError):
        return None
    if type(r.returncode) is not int or r.returncode != 0:
        return None
    stdout = r.stdout if type(r.stdout) is str else ""
    for line in stdout.splitlines():
        line = line.strip().replace("\r", "")
        if line.startswith("package:"):
            path = line.split(":", 1)[1]
            if path and not _has_forbidden_unicode(path) and _is_regular_file_nofollow(path):
                return path
    return None


def installed() -> bool:
    try:
        dex_name = _validate_dex_name(DEX_NAME)
        rish_dir = _validate_rish_dir(RISH_DIR)
        _split_abs_path(WRAPPER, "wrapper path")
    except ValueError:
        return False
    dex = os.path.join(rish_dir, dex_name)
    return _is_executable_regular_file_nofollow(WRAPPER) and _is_regular_file_nofollow(dex)


def _wrapper_body() -> str:
    rish_dir = _validate_rish_dir(RISH_DIR)
    dex = _validate_dex_name(DEX_NAME)
    pkg = _validate_package_name(SHIZUKU_PKG)
    return _WRAPPER_BODY.format(rish_dir=rish_dir, dex=dex, pkg=pkg)


def _wrapper_current(expected_body: str | None = None) -> bool:
    """True when the wrapper on disk is byte-identical to what this version would write."""
    try:
        body = _wrapper_body() if expected_body is None else expected_body
        raw, st = _read_regular_file_bounded(WRAPPER, max_bytes=_MAX_WRAPPER_BYTES)
        if (st.st_mode & 0o777) != 0o700:
            return False
        return raw.decode("utf-8") == body
    except (OSError, RuntimeError, UnicodeDecodeError, ValueError):
        return False


def install(*, force: bool = False) -> str:
    """Extract dex + write wrapper. Returns path to ``rish`` wrapper."""
    return install_changed(force=force)[0]


def install_changed(*, force: bool = False) -> tuple[str, bool]:
    """Like :func:`install`, plus whether anything was written (Ansible's changed_when).

    Re-extracts whenever the installed APK's dex differs from the one on disk: the dex's
    loader names a class inside the manager APK, so a dex left over from an older build
    fails with "Class not found" after an app update (seen fleet-wide 2026-10-06).
    The wrapper is rewritten whenever its body differs from this version's, so a wrapper
    fix reaches devices whose dex is already current (2026-11-21: the LD_LIBRARY_PATH fix).
    """
    if type(force) is not bool:
        raise ValueError("force must be a bool")
    rish_dir = _validate_rish_dir(RISH_DIR)
    dex_name = _validate_dex_name(DEX_NAME)
    pkg = _validate_package_name(SHIZUKU_PKG)
    _validate_rish_dir(BIN)
    wrapper_parts = _split_abs_path(WRAPPER, "wrapper path")
    if not wrapper_parts:
        raise ValueError("WRAPPER must refer to a file path")
    wrapper_name = _validate_safe_basename(wrapper_parts[-1], "wrapper filename")
    wrapper_dir = "/" + "/".join(wrapper_parts[:-1]) if len(wrapper_parts) > 1 else "/"
    _validate_rish_dir(wrapper_dir)
    wrapper_text = _wrapper_body()

    apk = shizuku_apk_path()
    if not apk:
        if installed() and not force:
            return WRAPPER, False
        raise RuntimeError(f"Shizuku APK not found (pm path {_sanitize_error_text(pkg)}) — install Shizuku first")
    data = _read_dex_from_apk(apk, dex_name)
    dex_dest = os.path.join(rish_dir, dex_name)

    dex_current = False
    wrapper_current = False
    if not force:
        try:
            existing_dex, dex_st = _read_regular_file_bounded(dex_dest, max_bytes=_MAX_DEX_BYTES)
            dex_current = existing_dex == data and (dex_st.st_mode & 0o777) == 0o400
        except (OSError, RuntimeError, ValueError):
            dex_current = False
        wrapper_current = _wrapper_current(wrapper_text)
        if dex_current and wrapper_current:
            return WRAPPER, False

    changed = False
    if force or not dex_current:
        # Android 14+: app_process refuses writable dex — write 0600 then fchmod 0400 before replace.
        _atomic_write_file(
            rish_dir,
            dex_name,
            data,
            create_mode=0o600,
            final_mode=0o400,
            dir_mode=0o700,
        )
        changed = True
    if force or not wrapper_current:
        _atomic_write_file(
            wrapper_dir,
            wrapper_name,
            wrapper_text.encode("utf-8"),
            create_mode=0o700,
            final_mode=0o700,
            dir_mode=0o700,
        )
        changed = True
    return WRAPPER, changed


def status() -> dict[str, bool | str | None]:
    dex = os.path.join(RISH_DIR, DEX_NAME)
    return {
        "installed": installed(),
        "wrapper": WRAPPER if _is_regular_file_nofollow(WRAPPER) else None,
        "dex": dex if _is_regular_file_nofollow(dex) else None,
        "apk": shizuku_apk_path(),
    }


def main(argv: list[str] | tuple[str, ...] | None = None) -> int:
    raw_argv: object = sys.argv[1:] if argv is None else argv
    if type(raw_argv) is not list and type(raw_argv) is not tuple:
        sys.stderr.write("usage: stayturgid_rish.py install|status|which [--force]\n")
        return 2
    if any(type(arg) is not str for arg in raw_argv):
        sys.stderr.write("error: arguments must be strings\n")
        return 2
    if not raw_argv or raw_argv[0] in ("-h", "--help"):
        sys.stderr.write("usage: stayturgid_rish.py install|status|which [--force]\n")
        return 2
    cmd = raw_argv[0]
    rest = raw_argv[1:]
    try:
        if cmd == "install":
            force = False
            for arg in rest:
                if arg == "--force" and not force:
                    force = True
                else:
                    sys.stderr.write(f"error: unknown argument {_sanitize_error_text(arg)!r}\n")
                    return 2
            path, changed = install_changed(force=force)
            print(("rish installed: %s" if changed else "rish up to date: %s") % path)
            return 0
        if cmd == "status":
            if rest:
                sys.stderr.write(f"error: unexpected argument {_sanitize_error_text(rest[0])!r}\n")
                return 2
            print(json.dumps(status(), indent=2))
            return 0 if installed() else 1
        if cmd == "which":
            if rest:
                sys.stderr.write(f"error: unexpected argument {_sanitize_error_text(rest[0])!r}\n")
                return 2
            if not installed():
                print("not installed", file=sys.stderr)
                return 1
            print(WRAPPER)
            return 0
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"error: {_sanitize_error_text(exc)}\n")
        return 1
    sys.stderr.write(f"unknown command {_sanitize_error_text(cmd)!r}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
