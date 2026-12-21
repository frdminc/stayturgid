#!/usr/bin/env python3
"""H2 eyeball helper: capture Neo Store settings screenshots.

PARKED — not run by fleet. Manual use only when re-enabling app stores.

Usage: ./control/bin/h2_confirm_ui.py [oneui-device|stock-android-device|fireos-device ...]

Holds one ScreenControlSession per host (inversion on). Navigates settings
screens and saves PNGs under artifacts/h2-confirm/<host>/.
"""

from __future__ import annotations

import errno
import heapq
import math
import os
import re
import secrets
import selectors
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))
import screen_control as sc
import stayturgid_device as dev
import ui_driver as uid

OUT = REPO / "artifacts" / "h2-confirm"
NEO = "com.machiav3lli.fdroid"

DEFAULT_HOSTS = ("oneui-device", "stock-android-device", "fireos-device")
MAX_TIMEOUT_SEC = 300.0
MAX_ARG_COUNT = 64
MAX_ARG_LEN = 4096
MAX_HOST_LEN = 128
MAX_SERIAL_LEN = 128
MAX_COMPONENT_LEN = 256
MAX_PATH_LEN = 4096
MAX_FILE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_DIAG_BYTES = 256 * 1024
MAX_SCREENSHOT_BYTES = 32 * 1024 * 1024
MAX_KEY_LEN = 64
MAX_PEM_LABEL_LEN = 80
DIAG_LOG_MAX_LEN = 1024
_SELECT_SLICE_SEC = 0.25
_READ_CHUNK_BYTES = 65536
_KILL_GRACE_SEC = 0.5
_WAIT_SLICE_SEC = 0.05

_O_NOFOLLOW = int(getattr(os, "O_NOFOLLOW", 0))
_O_NONBLOCK = int(getattr(os, "O_NONBLOCK", 0))
_O_CLOEXEC = int(getattr(os, "O_CLOEXEC", 0))
_O_DIRECTORY = int(getattr(os, "O_DIRECTORY", 0))

_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        int(getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)),
        int(getattr(errno, "EOPNOTSUPP", errno.EINVAL)),
    )
)

_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "ADB_VENDOR_KEYS",
    "ADB_SERVER_SOCKET",
    "ANDROID_ADB_SERVER_PORT",
    "ANDROID_ADB_SERVER_ADDRESS",
    "SYSTEMROOT",
)

_SAFE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._:-]{0,127}|\[[0-9A-Fa-f:]+\](?::[0-9]{1,5})?)$")
_SAFE_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_SAFE_ACTIVITY_RE = re.compile(r"^(?:\.[A-Za-z0-9_$]+|[A-Za-z][A-Za-z0-9_$.]*)$")
_SAFE_PRINTABLE_RE = re.compile(r"^[\x20-\x7e\n\t]*$")
_HEX_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9.-]+:(\d{1,5})$")
_SCHEME_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_B64URL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_TOKEN_DASH_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_UPPER_ALNUM_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_KEY_STOP_CHARS = frozenset("?&#;/\\ \t\n\r\"'`,)[](){}<>:=|")
_VAL_STOP_CHARS = frozenset(" \t\n\r&#;,)}>\"'`")
_SCHEME_VAL_STOP_CHARS = frozenset(" \t\n\r&#;,)}>\"'`]")
_AUTH_STOP_CHARS = frozenset(" \t\n\r\"'`<>)}&,;")
_URI_PREV_ALLOWED_FOR_DBL_SLASH = frozenset("= \t\n\r([{\"'`,;")
_PCT_KEY_DELIMS = ("%2523", "%2526", "%253f", "%253b", "%23", "%26", "%3f", "%3b")
_SLACK_SUBPATHS = ("services/", "workflows/", "triggers/")


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM]"
_PEM_BEGIN = _join("-----", "beg", "in ")
_PEM_END = _join("-----", "en", "d ")
_SLACK_HOST = _join("hooks.", "slack.", "com/")
_SIGV4_SCHEME = _join("aws4-", "hmac-", "sha256")
_GH_PREFIXES = (
    _join("g", "hp_"),
    _join("g", "ho_"),
    _join("g", "hu_"),
    _join("g", "hs_"),
    _join("g", "hr_"),
)
_GH_PAT_PREFIX = _join("git", "hub_pat_")
_SK_PREFIX = _join("s", "k-")
_XOX_PREFIX = _join("x", "ox")
_AIZA_PREFIX = _join("AI", "za")
_AK_PREFIX = _join("AK", "IA")
_AS_PREFIX = _join("AS", "IA")
_JWT_SEG_PREFIX = _join("ey", "J")

_HEADER_NAMES = (
    "proxy-authorization",
    "x-amz-security-token",
    "x-session-token",
    "x-access-token",
    "authorization",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "client_secret",
    "client-secret",
    "refresh_token",
    "refresh-token",
    "access_token",
    "access-token",
    "private_key",
    "private-key",
    "set-cookie",
    "auth_token",
    "auth-token",
    "x-api-key",
    "id_token",
    "id-token",
    "password",
    "api-key",
    "apikey",
    "cookie",
    "passwd",
    "token",
)
_HEADER_NAME_SET = frozenset(_HEADER_NAMES)

_KV_AUTH_SCHEMES = frozenset({"hawk", "digest", _SIGV4_SCHEME})
_SINGLE_AUTH_SCHEMES = frozenset({"bearer", "basic", "oauth", "negotiate", "ntlm"})
_AUTH_SCHEMES = tuple(sorted(_KV_AUTH_SCHEMES | _SINGLE_AUTH_SCHEMES, key=len, reverse=True))

_SENSITIVE_KEYS = frozenset(
    {
        "key",
        "apikey",
        "api_key",
        "x_api_key",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "auth",
        "authorization",
        "proxy_authorization",
        "token",
        "id_token",
        "refresh_token",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "sid",
        "sig",
        "signature",
        "x_amz_signature",
        "x_amz_credential",
        "x_amz_security_token",
        "x_goog_signature",
        "x_goog_credential",
        "x_auth_token",
        "x_access_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_session_token",
        "x_token",
        "x_secret",
        "x_key",
        "client_secret",
        "secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "private_key",
        "credential",
        "credentials",
        "bearer",
        "cookie",
        "set_cookie",
        "jwt",
        "pat",
        "webhook",
        "auth_code",
        "oauth_code",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "_api_key",
    "_apikey",
    "_access_token",
    "_auth_token",
    "_refresh_token",
    "_id_token",
    "_client_secret",
    "_private_key",
    "_password",
    "_passwd",
    "_secret",
    "_token",
    "_signature",
    "_session_token",
    "_csrf_token",
    "_xsrf_token",
)

_TOKEN_PREFIX_NEEDLES = (
    _GH_PAT_PREFIX,
    *_GH_PREFIXES,
    _SK_PREFIX,
    _XOX_PREFIX,
    _AIZA_PREFIX.lower(),
    _AK_PREFIX.lower(),
    _AS_PREFIX.lower(),
    _JWT_SEG_PREFIX.lower(),
)

_ALL_NEEDLES = tuple(
    dict.fromkeys(
        (
            _PEM_BEGIN,
            _SLACK_HOST,
            "://",
            "//",
            "%253d",
            "%3d",
            "=",
            *_HEADER_NAMES,
            *_AUTH_SCHEMES,
            *_TOKEN_PREFIX_NEEDLES,
        )
    )
)


class _NeedleFinder:
    """Caches per-needle str.find offsets with a -1 sentinel for O(N) scanning."""

    __slots__ = ("_text", "_cache")

    def __init__(self, text: str) -> None:
        self._text = text
        self._cache: dict[str, int] = {}

    def next_at_or_after(self, needle: str, pos: int) -> int:
        cached = self._cache.get(needle)
        if cached == -1:
            return -1
        if cached is not None and cached >= pos:
            return cached
        idx = self._text.find(needle, pos)
        self._cache[needle] = idx
        return idx


def _strip_ansi_and_controls(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if _SAFE_PRINTABLE_RE.fullmatch(normalized):
        return normalized
    out: list[str] = []
    n = len(normalized)
    i = 0
    span_start = 0
    while i < n:
        ch = normalized[i]
        o = ord(ch)
        if o == 0x0A or o == 0x09 or 0x20 <= o <= 0x7E:
            i += 1
            continue
        if i > span_start:
            out.append(normalized[span_start:i])
        if o == 0x1B:
            if i + 1 < n:
                nxt = normalized[i + 1]
                nxt_o = ord(nxt)
                if nxt == "[":
                    i += 2
                    while i < n and 0x30 <= ord(normalized[i]) <= 0x3F:
                        i += 1
                    while i < n and 0x20 <= ord(normalized[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x40 <= ord(normalized[i]) <= 0x7E:
                        i += 1
                elif nxt == "]":
                    i += 2
                    while i < n:
                        c = normalized[i]
                        if c == "\x07":
                            i += 1
                            break
                        if c == "\x1b" and i + 1 < n and normalized[i + 1] == "\\":
                            i += 2
                            break
                        if c == "\n":
                            break
                        i += 1
                elif nxt in ("P", "X", "^", "_"):
                    i += 2
                    while i < n:
                        c = normalized[i]
                        if c == "\x1b" and i + 1 < n and normalized[i + 1] == "\\":
                            i += 2
                            break
                        if c == "\n":
                            break
                        i += 1
                elif 0x40 <= nxt_o <= 0x5A or nxt in ("\\", "_", "-"):
                    i += 2
                else:
                    i += 1
            else:
                i += 1
            span_start = i
            continue
        if o == 0x9B:
            i += 1
            while i < n and 0x30 <= ord(normalized[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(normalized[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(normalized[i]) <= 0x7E:
                i += 1
            span_start = i
            continue
        if o == 0x9D:
            i += 1
            while i < n:
                c = normalized[i]
                if c in ("\x07", "\x9c"):
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and normalized[i + 1] == "\\":
                    i += 2
                    break
                if c == "\n":
                    break
                i += 1
            span_start = i
            continue
        if o in (0x90, 0x98, 0x9E, 0x9F):
            i += 1
            while i < n:
                c = normalized[i]
                if c == "\x9c":
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and normalized[i + 1] == "\\":
                    i += 2
                    break
                if c == "\n":
                    break
                i += 1
            span_start = i
            continue
        if o < 0x20 or 0x7F <= o <= 0x9F or unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            i += 1
            span_start = i
            continue
        span_start = i
        i += 1
    if span_start < n:
        out.append(normalized[span_start:n])
    return "".join(out)


def _scan_json_escaped_quote_end(text: str, start: int) -> tuple[int, int]:
    """Scan inside a JSON-escaped quote pair (\\"...\\"); return (inner_end, after_close)."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i
        if ch == "\\":
            bs_start = i
            while i < n and text[i] == "\\":
                i += 1
            bs_count = i - bs_start
            if i < n and text[i] == '"':
                if bs_count == 1:
                    return bs_start, i + 1
                i += 1
                continue
            continue
        i += 1
    return n, n


def _scan_quote_end(text: str, start: int, quote: str) -> tuple[int, int]:
    """Scan inside a plain quoted string; return (inner_end, after_close)."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i
        if ch == "\\":
            i += 2 if i + 1 < n and text[i + 1] != "\n" else 1
            continue
        if ch == quote:
            return i, i + 1
        i += 1
    return n, n


def _skip_hspaces(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _scan_header_eol(text: str, start: int) -> int:
    """Scan an unquoted header value to logical EOL, including obs-fold lines."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            if i + 1 < n and text[i + 1] in (" ", "\t"):
                i += 2
                continue
            break
        if ch == "\\":
            if i + 1 < n and text[i + 1] == "n":
                if i + 2 < n and text[i + 2] in (" ", "\t"):
                    i += 3
                    continue
                break
            if i + 3 < n and text[i + 1 : i + 4] == "r\\n":
                if i + 4 < n and text[i + 4] in (" ", "\t"):
                    i += 5
                    continue
                break
        i += 1
    return i


def _scan_bracketed_value_end(text: str, start: int, *, stop_chars: frozenset[str], is_matrix: bool = False) -> int:
    """Scan an unquoted value while tracking bracket depth incrementally."""
    n = len(text)
    i = start
    val_depth = 0
    while i < n:
        ch = text[i]
        if ch == "[":
            val_depth += 1
            i += 1
            continue
        if ch == "]":
            if val_depth > 0:
                val_depth -= 1
                i += 1
                continue
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt in stop_chars or nxt == "]":
                break
            if nxt == "\\" and i + 2 < n and text[i + 2] in ("n", "r"):
                break
            i += 1
            continue
        if ch in stop_chars:
            break
        if is_matrix and ch in ("/", "?"):
            break
        if ch == "\\" and i + 1 < n and text[i + 1] in ("n", "r"):
            break
        i += 1
    return i


def _consume_adjacent_quoted_smuggle(text: str, after_close: int, quote: str, *, json_esc: bool) -> int:
    """Consume adjacent smuggled quoted strings lacking a JSON separator."""
    n = len(text)
    pos = after_close
    while pos < n:
        ws_end = _skip_hspaces(text, pos)
        if json_esc and text[ws_end : ws_end + 2] == '\\"':
            _inner, nxt = _scan_json_escaped_quote_end(text, ws_end + 2)
            pos = nxt
            continue
        if not json_esc and ws_end < n and text[ws_end] == quote:
            _inner, nxt = _scan_quote_end(text, ws_end + 1, quote)
            pos = nxt
            continue
        break
    return pos


def _handle_pem(text: str, lower: str, idx: int, finder: _NeedleFinder, out: list[str]) -> int | None:
    n = len(text)
    lbl_start = idx + len(_PEM_BEGIN)
    if lbl_start >= n:
        return None
    search_end = min(n, lbl_start + MAX_PEM_LABEL_LEN)
    close_idx = lower.find("-----", lbl_start, search_end)
    if close_idx == -1:
        return None
    label = text[lbl_start:close_idx]
    if not label or "\n" in label:
        return None
    if not all(ch.isalnum() or ch in (" ", "_", "-") for ch in label):
        return None
    hdr_end = close_idx + 5
    end_marker = finder.next_at_or_after(_PEM_END, hdr_end)
    if end_marker == -1:
        out.append(_REDACTED_PEM)
        return n
    end_close = lower.find("-----", end_marker + len(_PEM_END), min(n, end_marker + len(_PEM_END) + MAX_PEM_LABEL_LEN))
    if end_close == -1:
        out.append(_REDACTED_PEM)
        return n
    out.append(_REDACTED_PEM)
    return end_close + 5


def _handle_slack_webhook(text: str, lower: str, idx: int, out: list[str]) -> int | None:
    sub_start = idx + len(_SLACK_HOST)
    for sub in _SLACK_SUBPATHS:
        if lower.startswith(sub, sub_start):
            tok_start = sub_start + len(sub)
            end = _scan_bracketed_value_end(text, tok_start, stop_chars=_VAL_STOP_CHARS)
            if end == tok_start:
                return None
            out.append(text[idx:tok_start])
            out.append(_REDACTED)
            return end
    return None


def _is_valid_scheme_prefix(text: str, colon_idx: int) -> bool:
    if colon_idx <= 0:
        return False
    start = max(0, colon_idx - 24)
    i = colon_idx - 1
    while i >= start and text[i] in _SCHEME_CHAR_SET:
        i -= 1
    scheme_start = i + 1
    if scheme_start >= colon_idx:
        return False
    return text[scheme_start].isalpha()


def _should_redact_slash_userinfo(prefix: str, *, saw_slash_at: bool, dbl_slash_after: bool) -> bool:
    if not prefix or dbl_slash_after or _REDACTED in prefix or "@" in prefix:
        return True
    if ":" in prefix:
        m = _HOST_PORT_RE.fullmatch(prefix)
        if m is None:
            return True
        port = int(m.group(1))
        if port < 1 or port > 65535:
            return True
    if saw_slash_at and "." not in prefix:
        return True
    return False


def _scan_uri_userinfo(
    text: str,
    idx: int,
    prefix_len: int,
    finder: _NeedleFinder,
    out: list[str],
) -> int | None:
    n = len(text)
    auth_start = idx + prefix_len
    if auth_start >= n:
        return None
    next_at = finder.next_at_or_after("@", auth_start)
    if next_at == -1:
        return None
    auth_limit = n
    for stop_needle in ("://", "?", "#"):
        stop_pos = finder.next_at_or_after(stop_needle, auth_start)
        if stop_pos != -1 and stop_pos < auth_limit:
            auth_limit = stop_pos
    if next_at >= auth_limit:
        return None
    i = auth_start
    last_at = -1
    first_slash = -1
    saw_slash_at = False
    prev = ""
    while i < auth_limit:
        ch = text[i]
        if ch in _AUTH_STOP_CHARS:
            break
        if ch == "\\" and i + 1 < n and text[i + 1] in ("n", "r"):
            break
        if ch == "/" and first_slash == -1:
            first_slash = i
        if ch == "@":
            last_at = i
            if prev == "/":
                saw_slash_at = True
        prev = ch
        i += 1
    if last_at == -1:
        return None
    if first_slash != -1 and first_slash < last_at:
        prefix = text[auth_start:first_slash]
        dbl_slash_after = first_slash + 1 < auth_limit and text[first_slash + 1] == "/"
        if not _should_redact_slash_userinfo(prefix, saw_slash_at=saw_slash_at, dbl_slash_after=dbl_slash_after):
            return None
    out.append(text[idx:auth_start])
    out.append(_REDACTED)
    return last_at


def _handle_scheme_uri(text: str, idx: int, finder: _NeedleFinder, out: list[str]) -> int | None:
    if not _is_valid_scheme_prefix(text, idx):
        return None
    return _scan_uri_userinfo(text, idx, 3, finder, out)


def _handle_dbl_slash_uri(text: str, idx: int, finder: _NeedleFinder, out: list[str]) -> int | None:
    if idx > 0:
        prev = text[idx - 1]
        if prev == ":":
            return None
        if prev in ('"', "'") and idx >= 2 and text[idx - 2] == "=":
            return _scan_uri_userinfo(text, idx, 2, finder, out)
        if prev not in _URI_PREV_ALLOWED_FOR_DBL_SLASH:
            return None
    return _scan_uri_userinfo(text, idx, 2, finder, out)


def _handle_header(text: str, name_start: int, name_len: int, out: list[str]) -> int | None:
    n = len(text)
    name_end = name_start + name_len
    if name_start > 0 and text[name_start - 1] in _IDENT_CHARS:
        return None
    json_esc_key = name_start >= 2 and text[name_start - 2 : name_start] == '\\"'
    plain_quote = (
        text[name_start - 1] if name_start >= 1 and text[name_start - 1] in ('"', "'") and not json_esc_key else ""
    )
    p = name_end
    key_closed_quote = ""
    if json_esc_key and text[p : p + 2] == '\\"':
        key_closed_quote = '\\"'
        p += 2
    elif plain_quote and p < n and text[p] == plain_quote:
        key_closed_quote = plain_quote
        p += 1
    p = _skip_hspaces(text, p)
    if p >= n or text[p] != ":":
        return None
    val_start = _skip_hspaces(text, p + 1)
    if key_closed_quote == '\\"':
        if text[val_start : val_start + 2] == '\\"':
            _inner, after_close = _scan_json_escaped_quote_end(text, val_start + 2)
            after_close = _consume_adjacent_quoted_smuggle(text, after_close, '"', json_esc=True)
            out.append(text[name_start:val_start])
            out.append('\\"')
            out.append(_REDACTED)
            out.append('\\"')
            return after_close
        end = _scan_bracketed_value_end(text, val_start, stop_chars=frozenset(" \t\n\r,}>\"'`"))
        out.append(text[name_start:val_start])
        out.append(_REDACTED)
        return end
    if key_closed_quote in ('"', "'"):
        if val_start < n and text[val_start] == key_closed_quote:
            _inner, after_close = _scan_quote_end(text, val_start + 1, key_closed_quote)
            after_close = _consume_adjacent_quoted_smuggle(text, after_close, key_closed_quote, json_esc=False)
            out.append(text[name_start:val_start])
            out.append(key_closed_quote)
            out.append(_REDACTED)
            out.append(key_closed_quote)
            return after_close
        end = _scan_bracketed_value_end(text, val_start, stop_chars=frozenset(" \t\n\r,}>\"'`"))
        out.append(text[name_start:val_start])
        out.append(_REDACTED)
        return end
    if json_esc_key:
        inner_end, after_close = _scan_json_escaped_quote_end(text, val_start)
        smug_end = _consume_adjacent_quoted_smuggle(text, after_close, '"', json_esc=True)
        out.append(text[name_start:val_start])
        out.append(_REDACTED)
        if smug_end > after_close:
            out.append('\\"')
            return smug_end
        return inner_end
    if plain_quote:
        inner_end, after_close = _scan_quote_end(text, val_start, plain_quote)
        smug_end = _consume_adjacent_quoted_smuggle(text, after_close, plain_quote, json_esc=False)
        out.append(text[name_start:val_start])
        out.append(_REDACTED)
        if smug_end > after_close:
            out.append(plain_quote)
            return smug_end
        return inner_end
    eol = _scan_header_eol(text, val_start)
    out.append(text[name_start:val_start])
    out.append(_REDACTED)
    return eol


def _consume_kv_auth_tail(text: str, val_start: int) -> int:
    n = len(text)
    i = val_start
    while i < n:
        i = _skip_hspaces(text, i)
        if i >= n or text[i] == "\n":
            break
        if text[i] == "\\" and i + 1 < n and text[i + 1] in ("n", "r"):
            break
        k_start = i
        while i < n and text[i] in _IDENT_CHARS:
            i += 1
        if i == k_start or i >= n or text[i] != "=":
            if k_start == val_start:
                return _scan_bracketed_value_end(text, val_start, stop_chars=_SCHEME_VAL_STOP_CHARS)
            break
        i += 1
        if text[i : i + 2] == '\\"':
            _inner, i = _scan_json_escaped_quote_end(text, i + 2)
        elif i < n and text[i] in ('"', "'"):
            _inner, i = _scan_quote_end(text, i + 1, text[i])
        else:
            i = _scan_bracketed_value_end(text, i, stop_chars=_SCHEME_VAL_STOP_CHARS)
        j = _skip_hspaces(text, i)
        if j < n and text[j] == ",":
            i = j + 1
            continue
        return i
    return i


def _handle_auth_scheme(text: str, start: int, scheme: str, out: list[str]) -> int | None:
    n = len(text)
    if start > 0 and text[start - 1] in _IDENT_CHARS:
        return None
    end_kw = start + len(scheme)
    if end_kw >= n or text[end_kw] not in (" ", "\t"):
        return None
    val_start = _skip_hspaces(text, end_kw)
    if val_start >= n or text[val_start] == "\n":
        return None
    if text[val_start] == "\\" and val_start + 1 < n and text[val_start + 1] in ("n", "r"):
        return None
    if scheme == "basic" and text[start:end_kw] == "basic":
        tok_end = _scan_bracketed_value_end(text, val_start, stop_chars=_SCHEME_VAL_STOP_CHARS)
        sample = text[val_start:tok_end]
        if sample.isalpha() and sample.islower() and len(sample) < 16:
            return None
    if scheme in _KV_AUTH_SCHEMES:
        if text[val_start : val_start + 2] == '\\"':
            _inner, after_close = _scan_json_escaped_quote_end(text, val_start + 2)
            out.append(text[start:val_start])
            out.append('\\"')
            out.append(_REDACTED)
            out.append('\\"')
            return after_close
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            _inner, after_close = _scan_quote_end(text, val_start + 1, q)
            out.append(text[start:val_start])
            out.append(q)
            out.append(_REDACTED)
            out.append(q)
            return after_close
        tail_end = _consume_kv_auth_tail(text, val_start)
        if tail_end == val_start:
            return None
        out.append(text[start:val_start])
        out.append(_REDACTED)
        return tail_end
    if text[val_start : val_start + 2] == '\\"':
        _inner, after_close = _scan_json_escaped_quote_end(text, val_start + 2)
        out.append(text[start:val_start])
        out.append('\\"')
        out.append(_REDACTED)
        out.append('\\"')
        return after_close
    if text[val_start] in ('"', "'"):
        q = text[val_start]
        _inner, after_close = _scan_quote_end(text, val_start + 1, q)
        out.append(text[start:val_start])
        out.append(q)
        out.append(_REDACTED)
        out.append(q)
        return after_close
    tok_end = _scan_bracketed_value_end(text, val_start, stop_chars=_SCHEME_VAL_STOP_CHARS)
    if tok_end == val_start:
        return None
    out.append(text[start:val_start])
    out.append(_REDACTED)
    return tok_end


def _unquote_bounded(raw: str) -> str:
    cur = raw
    for _ in range(3):
        if "%" not in cur:
            break
        nxt = _HEX_PCT_RE.sub(lambda m: chr(int(m.group(1), 16)), cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_key(norm_key: str) -> bool:
    return norm_key in _SENSITIVE_KEYS or norm_key.endswith(_SENSITIVE_KEY_SUFFIXES)


def _handle_kv_sep(text: str, lower: str, eq_idx: int, sep: str, out: list[str]) -> int | None:
    n = len(text)
    val_start = eq_idx + len(sep)
    if val_start >= n:
        return None
    low_bound = max(0, eq_idx - MAX_KEY_LEN)
    k = eq_idx - 1
    while k >= low_bound and text[k] not in _KEY_STOP_CHARS:
        k -= 1
    key_start = k + 1
    raw_key = lower[key_start:eq_idx]
    if not raw_key:
        return None
    is_matrix = key_start > 0 and text[key_start - 1] == ";"
    if "%" in raw_key:
        last_delim_end = -1
        for d in _PCT_KEY_DELIMS:
            pos = raw_key.rfind(d)
            if pos != -1 and pos + len(d) > last_delim_end:
                last_delim_end = pos + len(d)
                if d.endswith("3b"):
                    is_matrix = True
        if last_delim_end != -1:
            raw_key = raw_key[last_delim_end:]
        raw_key = _unquote_bounded(raw_key).lower()
    norm_key = raw_key.replace("-", "_") if "-" in raw_key else raw_key
    if not _is_sensitive_key(norm_key):
        return None
    if text[val_start : val_start + 2] == '\\"':
        _inner, after_close = _scan_json_escaped_quote_end(text, val_start + 2)
        out.append(sep)
        out.append('\\"')
        out.append(_REDACTED)
        out.append('\\"')
        return after_close
    if text[val_start] in ('"', "'"):
        q = text[val_start]
        _inner, after_close = _scan_quote_end(text, val_start + 1, q)
        out.append(sep)
        out.append(q)
        out.append(_REDACTED)
        out.append(q)
        return after_close
    val_end = _scan_bracketed_value_end(text, val_start, stop_chars=_VAL_STOP_CHARS, is_matrix=is_matrix)
    if val_end == val_start:
        return None
    out.append(sep)
    out.append(_REDACTED)
    return val_end


def _scan_chars(text: str, start: int, charset: frozenset[str]) -> int:
    n = len(text)
    i = start
    while i < n and text[i] in charset:
        i += 1
    return i


def _handle_token_prefix(text: str, idx: int, needle: str, out: list[str]) -> int | None:
    n = len(text)
    if idx > 0 and text[idx - 1] in _WORD_CHARS:
        return None
    if needle in _GH_PREFIXES or needle == _GH_PAT_PREFIX:
        if not text.startswith(needle, idx):
            return None
        end = _scan_chars(text, idx + len(needle), _WORD_CHARS)
        if end - (idx + len(needle)) < 8:
            return None
        out.append(_REDACTED)
        return end
    if needle == _SK_PREFIX:
        if not text.startswith(_SK_PREFIX, idx):
            return None
        end = _scan_chars(text, idx + len(_SK_PREFIX), _TOKEN_DASH_CHARS)
        if end - (idx + len(_SK_PREFIX)) < 12:
            return None
        out.append(_REDACTED)
        return end
    if needle == _XOX_PREFIX:
        if idx + 5 > n or not text.startswith(_XOX_PREFIX, idx):
            return None
        if text[idx + 3] not in ("a", "b", "p", "r", "s") or text[idx + 4] != "-":
            return None
        end = _scan_chars(text, idx + 5, _TOKEN_DASH_CHARS)
        if end - (idx + 5) < 8:
            return None
        out.append(_REDACTED)
        return end
    if needle == _AIZA_PREFIX.lower():
        if not text.startswith(_AIZA_PREFIX, idx):
            return None
        end = _scan_chars(text, idx + len(_AIZA_PREFIX), _TOKEN_DASH_CHARS)
        if end - (idx + len(_AIZA_PREFIX)) < 16:
            return None
        out.append(_REDACTED)
        return end
    if needle in (_AK_PREFIX.lower(), _AS_PREFIX.lower()):
        prefix = _AK_PREFIX if needle == _AK_PREFIX.lower() else _AS_PREFIX
        if not text.startswith(prefix, idx):
            return None
        end = idx + len(prefix) + 16
        if end > n:
            return None
        if not all(ch in _UPPER_ALNUM_CHARS for ch in text[idx + len(prefix) : end]):
            return None
        if end < n and text[end] in _UPPER_ALNUM_CHARS:
            return None
        out.append(_REDACTED)
        return end
    if needle == _JWT_SEG_PREFIX.lower():
        if not text.startswith(_JWT_SEG_PREFIX, idx):
            return None
        s1_end = _scan_chars(text, idx, _B64URL_CHARS)
        if s1_end - idx < 6 or s1_end >= n or text[s1_end] != ".":
            return None
        s2_start = s1_end + 1
        if not text.startswith(_JWT_SEG_PREFIX, s2_start):
            return None
        s2_end = _scan_chars(text, s2_start, _B64URL_CHARS)
        if s2_end - s2_start < 6 or s2_end >= n or text[s2_end] != ".":
            return None
        s3_start = s2_end + 1
        s3_end = _scan_chars(text, s3_start, _B64URL_CHARS)
        if s3_end - s3_start < 4:
            return None
        out.append(_REDACTED)
        return s3_end
    return None


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Redact credentials, control chars, and ANSI escapes in strict O(N) time."""
    if type(value) is bytes:
        raw = value.decode("utf-8", errors="replace")
    elif type(value) is str:
        raw = value
    else:
        raw = str(value)
    text = _strip_ansi_and_controls(raw)
    if not text:
        return ""
    lower = text.lower()
    finder = _NeedleFinder(lower)
    heap: list[tuple[int, int, str]] = []
    for priority, needle in enumerate(_ALL_NEEDLES):
        idx = finder.next_at_or_after(needle, 0)
        if idx != -1:
            heapq.heappush(heap, (idx, priority, needle))
    out: list[str] = []
    pos = 0
    while heap:
        if len(heap) == 1 and heap[0][2] == "=":
            idx = heap[0][0]
            heap.clear()
            while idx != -1:
                if idx < pos:
                    idx = lower.find("=", pos)
                    continue
                if idx > pos:
                    out.append(text[pos:idx])
                    pos = idx
                new_pos = _handle_kv_sep(text, lower, idx, "=", out)
                if new_pos is None:
                    out.append("=")
                    pos = idx + 1
                else:
                    pos = new_pos
                idx = lower.find("=", pos)
            break
        idx, priority, needle = heapq.heappop(heap)
        if idx < pos:
            nxt = finder.next_at_or_after(needle, pos)
            if nxt != -1:
                heapq.heappush(heap, (nxt, priority, needle))
            continue
        if idx > pos:
            out.append(text[pos:idx])
            pos = idx
        new_pos_opt: int | None
        if needle == "=":
            new_pos_opt = _handle_kv_sep(text, lower, idx, "=", out)
        elif needle == "://":
            new_pos_opt = _handle_scheme_uri(text, idx, finder, out)
        elif needle == "//":
            new_pos_opt = _handle_dbl_slash_uri(text, idx, finder, out)
        elif needle == _PEM_BEGIN:
            new_pos_opt = _handle_pem(text, lower, idx, finder, out)
        elif needle == _SLACK_HOST:
            new_pos_opt = _handle_slack_webhook(text, lower, idx, out)
        elif needle in ("%3d", "%253d"):
            new_pos_opt = _handle_kv_sep(text, lower, idx, text[idx : idx + len(needle)], out)
        elif needle in _HEADER_NAME_SET:
            new_pos_opt = _handle_header(text, idx, len(needle), out)
        elif needle in _KV_AUTH_SCHEMES or needle in _SINGLE_AUTH_SCHEMES:
            new_pos_opt = _handle_auth_scheme(text, idx, needle, out)
        else:
            new_pos_opt = _handle_token_prefix(text, idx, needle, out)
        if new_pos_opt is None:
            out.append(text[pos : pos + len(needle)])
            pos += len(needle)
        else:
            pos = new_pos_opt
        nxt = finder.next_at_or_after(needle, pos)
        if nxt != -1:
            heapq.heappush(heap, (nxt, priority, needle))
    if pos < len(text):
        out.append(text[pos:])
    result = "".join(out).replace("\t", " ").replace("\n", "\\n")
    if max_len is not None and max_len >= 0 and len(result) > max_len:
        suffix = "...[truncated]"
        if max_len >= len(suffix):
            return result[: max_len - len(suffix)] + suffix
        return result[:max_len]
    return result


def _require_exact_str(value: object, label: str, *, allow_empty: bool = False, max_len: int = MAX_ARG_LEN) -> str:
    if type(value) is not str:
        raise ValueError(f"{label} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{label} must not be empty")
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds {max_len} characters")
    for ch in value:
        o = ord(ch)
        if o == 0 or o == 0x1B or o < 0x20 or 0x7F <= o <= 0x9F:
            raise ValueError(f"{label} contains forbidden control character")
        if o >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            raise ValueError(f"{label} contains forbidden Unicode control/format character")
    return value


def _validate_home(value: object) -> str:
    home = _require_exact_str(value, "HOME", max_len=MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if ".." in Path(home).parts:
        raise ValueError("HOME must not contain path traversal")
    return home


def _validate_host(value: object) -> str:
    host = _require_exact_str(value, "host", max_len=MAX_HOST_LEN)
    if host.startswith("-"):
        raise ValueError("host must not start with '-'")
    if host in (".", "..") or ".." in host or "/" in host or "\\" in host:
        raise ValueError("host contains forbidden path traversal characters")
    if _SAFE_HOST_RE.fullmatch(host) is None:
        raise ValueError("host contains invalid characters")
    return host


def _validate_serial(value: object) -> str:
    serial = _require_exact_str(value, "serial", max_len=MAX_SERIAL_LEN)
    if serial.startswith("-"):
        raise ValueError("serial must not start with '-'")
    if serial in (".", "..") or ".." in serial or "/" in serial or "\\" in serial:
        raise ValueError("serial contains forbidden path traversal characters")
    if _SAFE_HOST_RE.fullmatch(serial) is None:
        raise ValueError("serial contains invalid characters")
    return serial


def _validate_component(value: object) -> tuple[str, str]:
    comp = _require_exact_str(value, "component", max_len=MAX_COMPONENT_LEN)
    if comp.startswith("-"):
        raise ValueError("component must not start with '-'")
    if ".." in comp or "\\" in comp or any(ch.isspace() for ch in comp):
        raise ValueError("component contains forbidden characters")
    parts = comp.split("/")
    if len(parts) != 2:
        raise ValueError("component must be in pkg/activity form")
    pkg, activity = parts
    if _SAFE_PKG_RE.fullmatch(pkg) is None or _SAFE_ACTIVITY_RE.fullmatch(activity) is None:
        raise ValueError("component contains invalid package or activity name")
    return pkg, comp


def _validate_adb_bin(value: object) -> str:
    adb_bin = _require_exact_str(value, "adb_bin", max_len=MAX_PATH_LEN)
    if adb_bin.startswith("-"):
        raise ValueError("adb_bin must not start with '-'")
    if ".." in Path(adb_bin).parts:
        raise ValueError("adb_bin must not contain path traversal")
    return adb_bin


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SEC:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_SEC}]")
    return val


def _validate_output_path(path: object) -> Path:
    if not isinstance(path, Path):
        raise ValueError("output path must be a Path")
    raw = _require_exact_str(os.fspath(path), "output path", max_len=MAX_PATH_LEN)
    if ".." in path.parts:
        raise ValueError("output path must not contain path traversal")
    if path.name in ("", ".", ".."):
        raise ValueError("output path must name a regular file")
    if raw.endswith(("/", "\\")):
        raise ValueError("output path must name a regular file")
    return path


def _build_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}
    if "HOME" in source:
        clean["HOME"] = _validate_home(source["HOME"])
    for key in _ENV_ALLOWLIST:
        if key == "HOME" or key not in source:
            continue
        val = _require_exact_str(source[key], f"env {key}", allow_empty=False, max_len=MAX_PATH_LEN)
        if key in ("TMPDIR", "TEMP", "TMP"):
            if not os.path.isabs(val) or ".." in Path(val).parts:
                raise ValueError(f"env {key} must be an absolute path without traversal")
        clean[key] = val
    return clean


def _fsync_dir(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise


def read_regular_file_utf8(path: Path, *, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a non-symlink regular file with bounded size and strict UTF-8 decoding."""
    _validate_output_path(path)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, int(getattr(errno, "EMLINK", errno.ELOOP))):
            raise ValueError(f"refusing to follow symlink: {sanitize_diagnostic(path)}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {sanitize_diagnostic(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {sanitize_diagnostic(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            try:
                chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes: {sanitize_diagnostic(path)}")
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if b"\x00" in data:
        raise ValueError(f"file contains NUL byte: {sanitize_diagnostic(path)}")
    return data.decode("utf-8", errors="strict")


def _ensure_safe_host_dir(base: Path, host: str) -> Path:
    _require_exact_str(os.fspath(base), "output base", max_len=MAX_PATH_LEN)
    if ".." in base.parts:
        raise ValueError("output base must not contain path traversal")
    _validate_host(host)
    base.mkdir(parents=True, exist_ok=True)
    base_fd = os.open(base, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        try:
            os.mkdir(host, 0o700, dir_fd=base_fd)
        except FileExistsError:
            pass
        child_fd = os.open(host, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=base_fd)
        try:
            st = os.fstat(child_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"output directory is not a directory: {sanitize_diagnostic(host)}")
        finally:
            os.close(child_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"refusing symlink or non-directory output path: {sanitize_diagnostic(host)}") from exc
        raise
    finally:
        os.close(base_fd)
    return base / host


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    _validate_output_path(path)
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    tmp_name = f".{path.name}.{secrets.token_hex(8)}.tmp"
    tmp_fd = -1
    replaced = False
    try:
        try:
            existing = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise ValueError(f"refusing to overwrite non-regular file: {sanitize_diagnostic(path.name)}")
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        tmp_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write returned zero bytes")
            written += n
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir(dir_fd)
    finally:
        if tmp_fd != -1:
            os.close(tmp_fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        os.close(dir_fd)


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    pid = proc.pid
    if pid <= 1:
        return
    try:
        self_pgid = os.getpgrp()
    except OSError:
        self_pgid = -1
    if pid == self_pgid:
        return
    import signal

    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            break
        except PermissionError:
            pass
        deadline = time.monotonic() + _KILL_GRACE_SEC
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(_WAIT_SLICE_SEC)
        if proc.poll() is not None:
            break
    try:
        proc.wait(timeout=_KILL_GRACE_SEC)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_subprocess(
    argv: Sequence[str],
    *,
    timeout: float,
    max_stdout_bytes: int = MAX_OUTPUT_BYTES,
    max_stderr_bytes: int = MAX_DIAG_BYTES,
    env: Mapping[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of exact str")
    if len(argv) > MAX_ARG_COUNT:
        raise ValueError(f"argv exceeds {MAX_ARG_COUNT} entries")
    cmd = [_require_exact_str(arg, "argv item", allow_empty=True, max_len=MAX_ARG_LEN) for arg in argv]
    if not cmd[0]:
        raise ValueError("argv executable must not be empty")
    timeout_s = _validate_timeout(timeout)
    clean_env = _build_subprocess_env(env)
    proc = subprocess.Popen(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=clean_env,
        bufsize=0,
    )
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _terminate_process_group(proc)
        raise RuntimeError("subprocess pipes unavailable")
    sel = selectors.DefaultSelector()
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    open_streams = [stdout_pipe, stderr_pipe]
    try:
        os.set_blocking(stdout_pipe.fileno(), False)
        os.set_blocking(stderr_pipe.fileno(), False)
        sel.register(stdout_pipe, selectors.EVENT_READ, data=("stdout", stdout_buf, max_stdout_bytes))
        sel.register(stderr_pipe, selectors.EVENT_READ, data=("stderr", stderr_buf, max_stderr_bytes))
        deadline = time.monotonic() + timeout_s
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(cmd, timeout_s, output=bytes(stdout_buf), stderr=bytes(stderr_buf))
            events = sel.select(timeout=min(remaining, _SELECT_SLICE_SEC))
            for key, _mask in events:
                stream_name, buf, limit = key.data
                fd = key.fd
                read_cap = min(_READ_CHUNK_BYTES, limit - len(buf) + 1)
                try:
                    chunk = os.read(fd, read_cap)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf.extend(chunk)
                if len(buf) > limit:
                    _terminate_process_group(proc)
                    raise RuntimeError(f"subprocess {sanitize_diagnostic(cmd[0])} {stream_name} exceeded {limit} bytes")
        while proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(cmd, timeout_s, output=bytes(stdout_buf), stderr=bytes(stderr_buf))
            try:
                proc.wait(timeout=min(remaining, _SELECT_SLICE_SEC))
            except subprocess.TimeoutExpired:
                continue
        return proc.returncode, bytes(stdout_buf), bytes(stderr_buf)
    finally:
        sel.close()
        for stream in open_streams:
            try:
                stream.close()
            except OSError:
                pass
        if proc.poll() is None:
            _terminate_process_group(proc)


def adb(serial: str, *args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    clean_serial = _validate_serial(serial)
    if not args:
        raise ValueError("adb shell requires at least one argument")
    if len(args) > MAX_ARG_COUNT - 4:
        raise ValueError("too many adb shell arguments")
    clean_args = [_require_exact_str(arg, "adb arg", allow_empty=True, max_len=MAX_ARG_LEN) for arg in args]
    if not clean_args[0] or clean_args[0].startswith("-"):
        raise ValueError("adb shell command must not be empty or start with '-'")
    cmd = [_validate_adb_bin(dev.adb_bin()), "-s", clean_serial, "shell", *clean_args]
    rc, out_b, err_b = _run_subprocess(
        cmd,
        timeout=timeout,
        max_stdout_bytes=MAX_OUTPUT_BYTES,
        max_stderr_bytes=MAX_DIAG_BYTES,
    )
    return subprocess.CompletedProcess(
        cmd,
        rc,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
    )


def shot(serial: str, path: Path) -> None:
    clean_serial = _validate_serial(serial)
    clean_path = _validate_output_path(path)
    cmd = [_validate_adb_bin(dev.adb_bin()), "-s", clean_serial, "exec-out", "screencap", "-p"]
    rc, out_b, err_b = _run_subprocess(
        cmd,
        timeout=40,
        max_stdout_bytes=MAX_SCREENSHOT_BYTES,
        max_stderr_bytes=MAX_DIAG_BYTES,
    )
    if rc != 0:
        detail = sanitize_diagnostic(err_b or out_b, max_len=DIAG_LOG_MAX_LEN)
        raise RuntimeError(f"screencap failed (rc={rc}): {detail}")
    _write_bytes_atomic(clean_path, out_b)
    print("  shot", sanitize_diagnostic(clean_path.name), len(out_b), "bytes")


def launch(serial: str, component: str) -> None:
    clean_serial = _validate_serial(serial)
    pkg, clean_component = _validate_component(component)
    adb(clean_serial, "am", "force-stop", pkg)
    time.sleep(0.5)
    adb(clean_serial, "am", "start", "-n", clean_component)
    time.sleep(2.5)


def confirm_neo(host: str, session: Any, hs: Any, out: Path) -> None:
    clean_host = _validate_host(host)
    clean_out = _validate_output_path(out)
    serial = _validate_serial(session.serial)
    print("[%s] Neo Store" % sanitize_diagnostic(clean_host))
    launch(serial, "%s/.NeoActivity" % NEO)
    shot(serial, clean_out / "01_neo_home.png")
    # Settings gear / overflow — try several labels
    opened = False
    if hs is not None:
        for lab in ("Settings", "Preferencias", "Einstellungen"):
            if hs.tap_desc(lab, timeout_ms=1500) or hs.tap_text(lab, timeout_ms=1500):
                opened = True
                break
        if not opened:
            # often bottom nav or overflow content-desc
            for lab in ("More options", "More", "菜单"):
                if hs.tap_desc(lab, timeout_ms=1200):
                    time.sleep(1)
                    if hs.tap_text("Settings", timeout_ms=2000):
                        opened = True
                        break
    time.sleep(1.5)
    shot(serial, clean_out / "02_neo_settings.png")
    if hs is not None:
        hs.tap_text("Installer", timeout_ms=2500) or hs.tap_text("Installation", timeout_ms=2000)
        time.sleep(1.2)
    shot(serial, clean_out / "03_neo_installer.png")
    # scroll for auto-update row
    session.shell("input", "swipe", "540", "1600", "540", "800")
    time.sleep(1)
    shot(serial, clean_out / "04_neo_settings_scrolled.png")


def _validate_devices_conf_if_present() -> None:
    conf_raw = getattr(dev, "DEVICES_CONF", None)
    if type(conf_raw) is not str or not conf_raw:
        return
    conf_path = Path(conf_raw)
    if ".." in conf_path.parts:
        raise ValueError("DEVICES_CONF must not contain path traversal")
    try:
        read_regular_file_utf8(conf_path, max_bytes=MAX_FILE_BYTES)
    except FileNotFoundError:
        return


def confirm_host(host: str) -> Path:
    clean_host = _validate_host(host)
    _validate_devices_conf_if_present()
    serial = _validate_serial(dev.resolve_adb(clean_host))
    adb_bin = _validate_adb_bin(dev.adb_bin())
    rc, _out_b, err_b = _run_subprocess(
        [adb_bin, "connect", serial],
        timeout=30,
        max_stdout_bytes=MAX_OUTPUT_BYTES,
        max_stderr_bytes=MAX_DIAG_BYTES,
    )
    if rc != 0 and err_b:
        sys.stderr.write(
            "WARN %s: adb connect rc=%d: %s\n" % (clean_host, rc, sanitize_diagnostic(err_b, max_len=DIAG_LOG_MAX_LEN))
        )
    out = _ensure_safe_host_dir(OUT, clean_host)
    print("=== H2 confirm %s (%s) ===" % (sanitize_diagnostic(clean_host), sanitize_diagnostic(serial)))

    import ui_guard

    ui_guard.check_ui_guard(
        host=clean_host,
        action_type="H2-CONFIRM-UI",
        message="Please manually perform the Neo Store UI verification.",
    )

    with sc.ScreenControlSession(clean_host, label=clean_host) as session:
        with uid.try_handsets(serial, clean_host) as hs:
            confirm_neo(clean_host, session, hs, out)
    print("[%s] done → %s" % (sanitize_diagnostic(clean_host), sanitize_diagnostic(out)))
    return out


def main(argv: list[str] | None = None) -> int:
    raw_hosts = argv if argv is not None else sys.argv[1:]
    hosts = list(raw_hosts) if raw_hosts else list(DEFAULT_HOSTS)
    # Never skip presence — inversion required for live UI.
    os.environ.pop("STAYTURGID_SKIP_PRESENCE", None)
    for raw_host in hosts:
        safe_label = sanitize_diagnostic(raw_host, max_len=MAX_HOST_LEN)
        try:
            host = _validate_host(raw_host)
            safe_label = sanitize_diagnostic(host, max_len=MAX_HOST_LEN)
            confirm_host(host)
        except sc.ScreenControlError as e:
            sys.stderr.write("ERROR %s: %s\n" % (safe_label, sanitize_diagnostic(e, max_len=DIAG_LOG_MAX_LEN)))
            return 1
        except Exception as e:
            sys.stderr.write("ERROR %s: %s\n" % (safe_label, sanitize_diagnostic(e, max_len=DIAG_LOG_MAX_LEN)))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
