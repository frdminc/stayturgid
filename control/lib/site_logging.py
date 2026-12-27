"""Shared logging utilities: syslog severity levels, rotation, and error scraping.

All stayturgid components should use these conventions:

  Severity format:                     TIMESTAMP [TAG] LEVEL: message
  Rotation:                            Lines older than 30 days are pruned on trim.
  Error scraping (remote logs):        scrape_errors() detects severity from text patterns.

Usage:
  from control.lib.site_logging import log, ERR, WARNING, NOTICE, INFO, DEBUG

  log("fleet-health.log", INFO, "stock-android-device via ssh: sshd=ok")
  log("fleet-health.log", ERR, "stock-android-device port 5555 CLOSED — escalate to reboot")
"""

from __future__ import annotations

import datetime
import fcntl
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import sys
import time
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import NoReturn
from urllib.parse import unquote, unquote_plus

# ── Syslog severity levels ──────────────────────────────────────────────────
EMERG = 0  # system is unusable
ALERT = 1  # action must be taken immediately
CRIT = 2  # critical conditions
ERR = 3  # error conditions
WARNING = 4  # warning conditions
NOTICE = 5  # normal but significant
INFO = 6  # informational
DEBUG = 7  # debug-level

_SEVERITY_LABELS: dict[int, str] = {
    EMERG: "EMERG",
    ALERT: "ALERT",
    CRIT: "CRIT",
    ERR: "ERR",
    WARNING: "WARNING",
    NOTICE: "NOTICE",
    INFO: "INFO",
    DEBUG: "DEBUG",
}

# Compat aliases (lowercase, common aliases)
ERROR = ERR
WARN = WARNING

# ── Hardening limits ────────────────────────────────────────────────────────
_MAX_SANITIZE_CHARS = 65_536
_MAX_SCRAPE_CHARS = 524_288
_MAX_SCRAPE_LINES = 10_000
_MAX_JSON_LINE_CHARS = 65_536
_MAX_JSON_DEPTH = 32
_MAX_JSON_ITEMS = 1024
_MAX_JSON_INT_DIGITS = 4300
_MAX_ROTATE_BYTES = 16 * 1024 * 1024
_MAX_LOG_NAME_BYTES = 200
_REDACTED = "<redacted>"

_C1_INTRODUCERS = ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_FORBIDDEN_PATH_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_URL_WS_DELIMS = frozenset(" \t\r\n\v\f\"'<>")
_AUTH_DELIMS = frozenset("/?#,;")
_AUTH_PATH_STOP = frozenset("?#")
_QUERY_STOP_BASE = frozenset("&;#")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")
_ASCII_CTRL_TRANS = str.maketrans({c: " " for c in range(0x20)} | {0x7F: " "})
_MACOS_ROOT_SYMLINKS = frozenset(("var", "tmp", "etc"))
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_AUTH_HEADER_RE = re.compile(
    r"""(?P<prefix>(?<![A-Za-z0-9_-])(?:Proxy-)?Authorization["']?[ \t]*:[ \t]*["']?)"""
    r"""(?:(?P<digest>Digest[ \t]+[^\r\n\u2028\u2029]+)"""
    r"""|(?P<scheme>(?:Bearer|Basic|Token|Negotiate)[ \t]+)?"""
    r"""(?P<value>[^\s"'\u2028\u2029}][^\r\n\u2028\u2029"'}]*))""",
    re.I | re.ASCII,
)

_SENSITIVE_QUERY_KEYS = frozenset(
    (
        "token",
        "access_token",
        "auth_token",
        "api_token",
        "id_token",
        "refresh_token",
        "oauth_token",
        "bearer_token",
        "bearer",
        "private_token",
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "client_secret",
        "webhook_secret",
        "api_key",
        "apikey",
        "key",
        "auth",
        "authorization",
        "session",
        "sessionid",
        "sid",
        "cookie",
        "sig",
        "signature",
        "credential",
        "pat",
        "jwt",
        "code",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
    )
)


def _is_exact_int(value: object) -> bool:
    return type(value) is int


def _is_str(value: object) -> bool:
    return type(value) is str


def _has_forbidden_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
        if code > 0x7F and unicodedata.category(ch) in _FORBIDDEN_PATH_CATS:
            return True
    return False


def severity_label(level: int) -> str:
    if not _is_exact_int(level):
        return "UNKNOWN"
    return _SEVERITY_LABELS.get(level, "UNKNOWN")


# ── Timestamp ────────────────────────────────────────────────────────────────
def ts() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ── Linear-time sanitization ────────────────────────────────────────────────
def _scheme_start_for(text: str, sep: int, lower_bound: int) -> int:
    start = sep
    while start > lower_bound and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    while start < sep and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    return start


def _cap_at_url_boundary(text: str, limit: int = _MAX_SANITIZE_CHARS) -> str:
    n = len(text)
    if n <= limit:
        return text
    if text[limit] in _URL_WS_DELIMS:
        return text[:limit]
    sep = text.rfind("://", 0, min(n, limit + 3))
    look_end = min(n, limit + 64)
    ws_after = _find_first_in(text, _URL_WS_DELIMS, limit, look_end)
    after_limit = ws_after if ws_after != -1 else look_end
    after_sep = text.find("://", limit, after_limit)
    if after_sep != -1 and all(ch in _SCHEME_CHARS for ch in text[limit:after_sep]):
        if sep == -1:
            sep = after_sep
        else:
            prev_ws = -1
            for idx in range(limit - 1, max(-1, sep + 2), -1):
                if text[idx] in _URL_WS_DELIMS:
                    prev_ws = idx
                    break
            if prev_ws != -1 and all(ch in _SCHEME_CHARS for ch in text[prev_ws + 1 : limit]):
                sep = after_sep
    if sep == -1:
        return text[:limit]
    # Check if the last URL already terminated before `limit`.
    tail_start = min(sep + 3, limit)
    for idx in range(tail_start, limit):
        if text[idx] in _URL_WS_DELIMS:
            return text[:limit]
    # Find the outer token start so nested URLs cut back cleanly too.
    token_start = 0
    for idx in range(sep - 1, -1, -1):
        if text[idx] in _URL_WS_DELIMS:
            token_start = idx + 1
            break
    outer_sep = text.find("://", token_start, min(n, sep + 3))
    cut_sep = outer_sep if outer_sep != -1 else sep
    return text[: _scheme_start_for(text, cut_sep, token_start)]


def _strip_ansi(text: str) -> str:
    if "\x1b" not in text and not any(intro in text for intro in _C1_INTRODUCERS):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            j = i + 1
            if j >= n:
                break
            nxt = text[j]
            if nxt == "[":
                # CSI: params (0x30-0x3F), intermediates (0x20-0x2F), optional final (0x40-0x7E).
                j += 1
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                # Multiline OSC/DCS/SOS/PM/APC terminated by ST (\x1b\\ or \x9c), or BEL for OSC.
                allow_bel = nxt == "]"
                j += 1
                while j < n:
                    c = text[j]
                    if (allow_bel and c == "\x07") or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            code = ord(nxt)
            if 0x20 <= code <= 0x2E:
                # Escape sequence with intermediate bytes followed by optional final byte (0x30-0x7E).
                j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x30 <= code <= 0x7E:
                # Two-byte escape sequence (e.g. ESC 7).
                i = j + 1
                continue
            # Drop stray ESC without swallowing a following ESC/control introducer.
            i = j
            continue
        if ch == "\x9b":
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if ch in ("\x90", "\x98", "\x9d", "\x9e", "\x9f"):
            allow_bel = ch == "\x9d"
            j = i + 1
            while j < n:
                c = text[j]
                if (allow_bel and c == "\x07") or c == "\x9c":
                    j += 1
                    break
                if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_valid_port(port: str) -> bool:
    if not port or len(port) > 5 or not port.isascii() or not port.isdigit():
        return False
    if port.startswith("0"):
        return False
    return 1 <= int(port) <= 65535


def _is_valid_ipv4(host: str) -> bool:
    labels = host.split(".")
    if len(labels) != 4:
        return False
    for label in labels:
        if not label or len(label) > 3 or not label.isascii() or not label.isdigit():
            return False
        if len(label) > 1 and label.startswith("0"):
            return False
        if int(label) > 255:
            return False
    return True


def _is_valid_host_port(authority: str) -> bool:
    if not authority or len(authority) > 260:
        return False
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return False
        ipv6_body = authority[1:close]
        if not ipv6_body or len(ipv6_body) > 45 or ":" not in ipv6_body:
            return False
        if not all(ch in _IPV6_CHARS for ch in ipv6_body):
            return False
        try:
            ipaddress.IPv6Address(ipv6_body)
        except ValueError:
            return False
        rest = authority[close + 1 :]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        return _is_valid_port(rest[1:])

    host = authority
    if ":" in authority:
        host, _sep, port = authority.partition(":")
        if ":" in port or not _is_valid_port(port):
            return False

    if not host or len(host) > 253 or not host.isascii():
        return False
    if host.endswith("."):
        host = host[:-1]
        if not host:
            return False
    if not all(ch in _HOST_CHARS for ch in host):
        return False
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
    if all(label.isdigit() for label in labels):
        return _is_valid_ipv4(host)
    return True


def _is_sensitive_query_key(raw_key: str) -> bool:
    key = raw_key
    if "%" in key or "+" in key:
        for _ in range(2):
            decoded = unquote_plus(key)
            if decoded == key:
                break
            key = decoded
    norm = key.strip().lower()
    if norm in _SENSITIVE_QUERY_KEYS:
        return True
    return norm.replace("-", "_") in _SENSITIVE_QUERY_KEYS


def _find_first_in(text: str, chars: frozenset[str], start: int, end: int) -> int:
    idx = start
    while idx < end:
        if text[idx] in chars:
            return idx
        idx += 1
    return -1


def _parse_authority(
    text: str,
    auth_start: int,
    raw_end: int,
    limit_end: int,
) -> tuple[int, int]:
    """Return (auth_end, last_at_pos) for the authority starting at auth_start."""
    first_delim = _find_first_in(text, _AUTH_DELIMS, auth_start, limit_end)
    if first_delim == -1:
        at_pos = text.rfind("@", auth_start, limit_end)
        return limit_end, at_pos

    delim_ch = text[first_delim]
    candidate = text[auth_start:first_delim]
    cand_has_at = "@" in candidate
    if cand_has_at:
        last_at = candidate.rfind("@") + auth_start
        host_part = text[last_at + 1 : first_delim]
        cand_valid = _is_valid_host_port(host_part)
        best_end = first_delim
        best_at = last_at
    else:
        cand_valid = _is_valid_host_port(candidate)
        best_end = first_delim
        best_at = -1

    # Query/fragment delimiters stop authority scanning so `?email=a@b.test` or
    # `#a@b.test` is not swallowed into userinfo; nested URLs already bound `limit_end`.
    if delim_ch in _AUTH_PATH_STOP:
        return best_end, best_at

    search_limit = limit_end if raw_end >= limit_end else raw_end
    path_stop = _find_first_in(text, _AUTH_PATH_STOP, first_delim + 1, search_limit)
    scan_end = path_stop if path_stop != -1 else search_limit

    in_comma_seg = cand_valid and not cand_has_at and delim_ch in (",", ";")
    first_slash = text.find("/", first_delim + 1, scan_end) if in_comma_seg else -1
    search_start = first_delim + (1 if cand_has_at or cand_valid else 0)

    next_at = text.find("@", search_start, scan_end)
    while next_at != -1:
        next_delim = _find_first_in(text, _AUTH_DELIMS, next_at + 1, scan_end)
        seg_end = next_delim if next_delim != -1 else scan_end
        if "@" in text[next_at + 1 : seg_end]:
            next_at = text.rfind("@", next_at + 1, seg_end)
        host_after_at = text[next_at + 1 : seg_end]
        preceded_by_slash = next_at > first_delim and text[next_at - 1] == "/"
        is_valid = _is_valid_host_port(host_after_at)
        if (is_valid and (not preceded_by_slash or not cand_valid)) or (
            in_comma_seg and best_at == -1 and (first_slash == -1 or next_at < first_slash)
        ):
            best_end, best_at = seg_end, next_at
            cand_valid = is_valid
            cand_has_at = True
            in_comma_seg = False
        elif not cand_valid and best_at == -1 and next_delim == -1:
            best_end, best_at = seg_end, next_at
        if next_delim == -1:
            break
        next_at = text.find("@", next_delim + 1, scan_end)
    return best_end, best_at


def _consume_nested_url(
    text: str,
    out: list[str],
    cursor: int,
    sep: int,
    cached_ws: int,
) -> tuple[int, int, int, bool]:
    nested_auth_start = sep + 3
    out.append(text[cursor:nested_auth_start])
    next_sep = text.find("://", nested_auth_start, cached_ws)
    if next_sep != -1:
        next_scheme_start = _scheme_start_for(text, next_sep, nested_auth_start)
        nlimit = next_scheme_start
    else:
        next_scheme_start = -1
        nlimit = cached_ws
    n_end, n_at = _parse_authority(text, nested_auth_start, cached_ws, nlimit)
    if n_at != -1:
        out.append(_REDACTED)
        out.append(text[n_at:n_end])
    else:
        out.append(text[nested_auth_start:n_end])
    pos = n_end
    in_query = True
    while pos < cached_ws:
        if next_sep != -1 and pos >= next_scheme_start:
            break
        ch = text[pos]
        if ch in ("?", "&", ";", "#"):
            out.append(ch)
            pos += 1
            break
        if ch == "," and next_sep != -1 and pos + 1 == next_scheme_start:
            out.append(ch)
            pos += 1
            in_query = False
            break
        out.append(ch)
        pos += 1
    return pos, next_sep, next_scheme_start, in_query


def _redact_urls(text: str, *, _allow_encoded_decode: bool = True) -> str:
    if "://" not in text:
        return text
    out: list[str] = []
    n = len(text)
    cursor = 0
    in_query = False
    cached_ws = -1
    cached_stop = -1
    cached_sep = -1
    cached_scheme_start = -1

    while cursor < n:
        if cursor >= cached_ws:
            nxt_ws = _find_first_in(text, _URL_WS_DELIMS, cursor, n)
            cached_ws = nxt_ws if nxt_ws != -1 else n
            cached_stop = -1
            in_query = False

        if not in_query:
            if cached_sep != -1 and cached_sep < cursor:
                cached_sep = -1
            if cached_sep == -1:
                cached_sep = text.find("://", cursor)
                if cached_sep == -1:
                    out.append(text[cursor:])
                    break
                cached_scheme_start = _scheme_start_for(text, cached_sep, cursor)
            sep = cached_sep
            scheme_start = cached_scheme_start
            if sep >= cached_ws:
                out.append(text[cursor:cached_ws])
                cursor = cached_ws
                if cursor < n:
                    out.append(text[cursor])
                    cursor += 1
                in_query = False
                continue
            if scheme_start == sep:
                out.append(text[cursor : sep + 3])
                cursor = sep + 3
                cached_sep = -1
                continue

            auth_start = sep + 3
            out.append(text[cursor:auth_start])
            if auth_start >= cached_ws:
                nxt_ws = _find_first_in(text, _URL_WS_DELIMS, auth_start, n)
                cached_ws = nxt_ws if nxt_ws != -1 else n
                cached_stop = -1

            next_sep = text.find("://", auth_start, cached_ws)
            if next_sep != -1:
                next_scheme_start = _scheme_start_for(text, next_sep, auth_start)
                cached_sep = next_sep
                cached_scheme_start = next_scheme_start
                limit_end = next_scheme_start
            else:
                cached_sep = -1
                cached_scheme_start = -1
                limit_end = cached_ws

            auth_end, at_pos = _parse_authority(text, auth_start, cached_ws, limit_end)
            if at_pos != -1:
                out.append(_REDACTED)
                out.append(text[at_pos:auth_end])
            else:
                out.append(text[auth_start:auth_end])
            cursor = auth_end

            # Preserve path up to query/fragment, nested URL, or outer comma separator.
            while cursor < cached_ws:
                if cached_sep != -1 and cursor >= cached_scheme_start:
                    break
                ch = text[cursor]
                if ch == "?" or ch == "#":
                    out.append(ch)
                    cursor += 1
                    in_query = True
                    break
                if ch == "," and cached_sep != -1 and cursor + 1 == cached_scheme_start:
                    out.append(ch)
                    cursor += 1
                    in_query = False
                    break
                out.append(ch)
                cursor += 1
            continue

        # Query / fragment scanning mode (linear, no recursion).
        if cached_sep != -1 and cached_sep < cursor:
            cached_sep = text.find("://", cursor, cached_ws)
            cached_scheme_start = _scheme_start_for(text, cached_sep, cursor) if cached_sep != -1 else -1

        key_start = cursor
        if cached_sep != -1 and cursor >= cached_scheme_start:
            cursor, cached_sep, cached_scheme_start, in_query = _consume_nested_url(
                text, out, cursor, cached_sep, cached_ws
            )
            continue

        if cached_stop < key_start:
            found_stop = _find_first_in(text, _QUERY_STOP_BASE, key_start, cached_ws)
            cached_stop = found_stop if found_stop != -1 else cached_ws

        raw_stop = cached_stop
        stop_pos = raw_stop if (raw_stop < cached_ws and (cached_sep == -1 or raw_stop < cached_scheme_start)) else -1
        eq_limit = stop_pos if stop_pos != -1 else (cached_scheme_start if cached_sep != -1 else cached_ws)
        eq_pos = text.find("=", key_start, eq_limit)

        if eq_pos == -1:
            if cached_sep != -1 and stop_pos == -1 and cached_scheme_start < cached_ws:
                out.append(text[key_start:cached_scheme_start])
                cursor = cached_scheme_start
                if cursor > key_start and text[cursor - 1] == ",":
                    in_query = False
                else:
                    cursor, cached_sep, cached_scheme_start, in_query = _consume_nested_url(
                        text, out, cursor, cached_sep, cached_ws
                    )
                continue

            end_pos = stop_pos + 1 if stop_pos != -1 else cached_ws
            out.append(text[key_start:end_pos])
            cursor = end_pos
            if stop_pos == -1:
                in_query = False
            continue

        raw_key = text[key_start:eq_pos]
        val_start = eq_pos + 1
        sensitive = _is_sensitive_query_key(raw_key)

        if sensitive:
            val_end = raw_stop
            if cached_sep != -1 and val_start < cached_scheme_start <= val_end:
                if text[cached_scheme_start - 1] == ",":
                    val_end = cached_scheme_start - 1
            out.append(raw_key)
            out.append("=")
            if val_end > val_start:
                out.append(_REDACTED)
            if val_end < cached_ws:
                out.append(text[val_end])
                cursor = val_end + 1
                if text[val_end] == ",":
                    in_query = False
            else:
                cursor = val_end
                in_query = False
            continue

        # Non-sensitive key: if value contains a nested unencoded URL, jump straight to it.
        raw_val_end = raw_stop
        if cached_sep != -1 and val_start <= cached_scheme_start <= raw_val_end:
            out.append(text[key_start:cached_scheme_start])
            cursor = cached_scheme_start
            if cursor > val_start and text[cursor - 1] == ",":
                in_query = False
                continue
            cursor, cached_sep, cached_scheme_start, in_query = _consume_nested_url(
                text, out, cursor, cached_sep, cached_ws
            )
            continue

        raw_val = text[val_start:raw_val_end]
        out.append(raw_key)
        out.append("=")
        if _allow_encoded_decode and "%" in raw_val:
            decoded = raw_val
            for _ in range(2):
                nxt_decoded = unquote(decoded)
                if nxt_decoded == decoded:
                    break
                decoded = nxt_decoded
            if "://" in decoded and len(decoded) <= _MAX_SANITIZE_CHARS:
                redacted = _redact_urls(decoded, _allow_encoded_decode=False)
                out.append(redacted if redacted != decoded else raw_val)
            else:
                out.append(raw_val)
        else:
            out.append(raw_val)

        if raw_val_end < cached_ws:
            out.append(text[raw_val_end])
            cursor = raw_val_end + 1
        else:
            cursor = raw_val_end
            in_query = False

    return "".join(out)


def _neutralize_controls(text: str) -> str:
    if text.isascii():
        return text.translate(_ASCII_CTRL_TRANS)
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            out.append(" ")
            continue
        if code > 0x7F:
            cat = unicodedata.category(ch)
            if cat in ("Zl", "Zp", "Cc"):
                out.append(" ")
                continue
            if cat in ("Cf", "Cs"):
                continue
        out.append(ch)
    return "".join(out)


def _redact_fragments(text: str) -> str:
    if "#" not in text:
        return text
    has_scheme = "://" in text
    out: list[str] = []
    n = len(text)
    cursor = 0
    while cursor < n:
        hash_pos = text.find("#", cursor)
        if hash_pos == -1:
            out.append(text[cursor:])
            break
        out.append(text[cursor : hash_pos + 1])
        pos = hash_pos + 1
        ws_end = _find_first_in(text, _URL_WS_DELIMS, pos, n)
        frag_end = ws_end if ws_end != -1 else n
        while pos < frag_end:
            stop = _find_first_in(text, _QUERY_STOP_BASE, pos, frag_end)
            seg_end = stop if stop != -1 else frag_end
            eq_pos = text.find("=", pos, seg_end)
            if eq_pos != -1:
                raw_key = text[pos:eq_pos]
                val_start = eq_pos + 1
                if _is_sensitive_query_key(raw_key):
                    val_end = seg_end
                    if has_scheme:
                        sep = text.find("://", val_start, seg_end)
                        if sep != -1:
                            scheme_start = _scheme_start_for(text, sep, val_start)
                            if scheme_start > val_start and text[scheme_start - 1] == ",":
                                val_end = scheme_start - 1
                            else:
                                val_end = scheme_start
                    out.append(raw_key)
                    out.append("=")
                    if val_end > val_start:
                        out.append(_REDACTED)
                    if val_end < seg_end:
                        out.append(text[val_end:seg_end])
                else:
                    out.append(text[pos:seg_end])
            else:
                out.append(text[pos:seg_end])
            if stop != -1:
                out.append(text[stop])
                pos = stop + 1
            else:
                pos = seg_end
        cursor = frag_end
    return "".join(out)


def _replace_auth_header(match: re.Match[str]) -> str:
    prefix = match.group("prefix")
    if match.group("digest") is not None:
        return f"{prefix}Digest {_REDACTED}"
    scheme = match.group("scheme")
    if scheme is not None:
        return f"{prefix}{scheme}{_REDACTED}"
    return f"{prefix}{_REDACTED}"


def _redact_auth_headers(text: str) -> str:
    if "authorization" not in text.lower():
        return text
    return _AUTH_HEADER_RE.sub(_replace_auth_header, text)


def _sanitize_text(text: str) -> str:
    capped = _cap_at_url_boundary(text, _MAX_SANITIZE_CHARS)
    stripped = _strip_ansi(capped)
    redacted = _redact_urls(stripped)
    redacted = _redact_fragments(redacted)
    redacted = _redact_auth_headers(redacted)
    return _neutralize_controls(redacted)


# ── HOME & path validation ──────────────────────────────────────────────────
def _validate_home_value(raw: object) -> str:
    if type(raw) is not str or not raw:
        raise ValueError("HOME must be a non-empty string")
    if raw != raw.strip():
        raise ValueError("HOME must not be whitespace or have surrounding whitespace")
    if _has_forbidden_chars(raw):
        raise ValueError("HOME contains forbidden control or format characters")
    if raw.startswith("~"):
        raise ValueError("HOME must not start with '~'")
    if not raw.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in raw.split("/"):
        raise ValueError("HOME must not contain '..' path components")
    return raw


def _validated_home(environ: Mapping[str, str] | None = None) -> str:
    env: Mapping[str, object] = os.environ if environ is None else environ
    if "HOME" not in env:
        try:
            home_str = str(Path.home())
        except (RuntimeError, KeyError, OSError, ValueError) as exc:
            raise ValueError(f"cannot determine HOME: {exc}") from exc
        return _validate_home_value(home_str)
    return _validate_home_value(env["HOME"])


def _validate_log_filename(name: str, *, allow_double_dot_substr: bool = True) -> str:
    if type(name) is not str or not name:
        raise ValueError("log filename must be non-empty")
    if name != name.strip():
        raise ValueError("log filename must not have surrounding whitespace")
    if _has_forbidden_chars(name):
        raise ValueError("log filename contains forbidden characters")
    if "/" in name or "\\" in name:
        raise ValueError("log filename must not contain path separators")
    if name in (".", "..") or (allow_double_dot_substr and ".." in name):
        raise ValueError("log filename must not contain '..'")
    if name.startswith("-"):
        raise ValueError("log filename must not start with '-'")
    if len(name.encode("utf-8")) > _MAX_LOG_NAME_BYTES:
        raise ValueError("log filename exceeds length limit")
    return name


def _validate_abs_or_home_path(raw: str, environ: Mapping[str, str] | None = None) -> str:
    if type(raw) is not str or not raw:
        raise ValueError("path must be a non-empty string")
    if _has_forbidden_chars(raw):
        raise ValueError("path contains forbidden characters")
    if raw.startswith("~"):
        if raw == "~" or not raw.startswith("~/"):
            raise ValueError("only '~/' home-relative paths are allowed")
        tail = raw[2:]
        if not tail or tail.endswith("/"):
            raise ValueError("path must refer to a file")
        if ".." in tail.split("/"):
            raise ValueError("path must not contain '..' components")
        home = _validated_home(environ)
        full = home.rstrip("/") + "/" + tail
    elif raw.startswith("/"):
        if raw.endswith("/"):
            raise ValueError("path must refer to a file")
        if ".." in raw.split("/"):
            raise ValueError("path must not contain '..' components")
        full = raw
    else:
        raise ValueError("path must be absolute or start with '~/'")

    dir_part, base = os.path.split(full)
    if not dir_part:
        dir_part = "/"
    _validate_log_filename(base, allow_double_dot_substr=False)
    return full


def _resolve_log_path(path_or_name: str) -> str:
    if type(path_or_name) is not str or not path_or_name:
        raise ValueError("log path or name must be non-empty")
    if _has_forbidden_chars(path_or_name):
        raise ValueError("log path or name contains forbidden characters")
    if path_or_name.startswith("/") or path_or_name.startswith("~"):
        return _validate_abs_or_home_path(path_or_name)
    name = _validate_log_filename(path_or_name)
    home = _validated_home()
    return os.path.join(home, ".config", "stayturgid", "logs", name)


# ── dirfd / symlink / lock / atomic I/O helpers ─────────────────────────────
def _close_fd_quiet(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _dir_open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _open_macos_root_symlink(cur_fd: int, part: str, dir_flags: int) -> int | None:
    lst = os.lstat(part, dir_fd=cur_fd)
    if not stat.S_ISLNK(lst.st_mode):
        return None
    if lst.st_uid != 0:
        raise OSError(f"refusing non-root symlink /{part}")
    target = os.readlink(part, dir_fd=cur_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(f"refusing unexpected macOS root symlink target for /{part}")
    private_fd = os.open("private", dir_flags, dir_fd=cur_fd)
    next_fd = -1
    try:
        pst = os.fstat(private_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0:
            raise OSError("refusing untrusted /private directory")
        next_fd = os.open(part, dir_flags, dir_fd=private_fd)
        tst = os.fstat(next_fd)
        if not stat.S_ISDIR(tst.st_mode) or tst.st_uid != 0:
            raise OSError(f"refusing untrusted /private/{part} directory")
        return next_fd
    except BaseException:
        _close_fd_quiet(next_fd)
        raise
    finally:
        _close_fd_quiet(private_fd)


def _open_dir_walk(dir_path: str, *, create: bool = False, mode: int = 0o700) -> int:
    if type(dir_path) is not str or not dir_path.startswith("/"):
        raise ValueError("directory path must be absolute")
    if _has_forbidden_chars(dir_path):
        raise ValueError("directory path contains forbidden characters")
    raw_parts = dir_path.split("/")
    if ".." in raw_parts:
        raise ValueError("directory path must not contain '..' components")
    parts = [p for p in raw_parts if p and p != "."]

    dir_flags = _dir_open_flags()
    cur_fd = os.open("/", dir_flags)
    try:
        prev = ""
        for idx, part in enumerate(parts):
            next_fd = -1
            if sys.platform == "darwin" and idx == 0 and part in _MACOS_ROOT_SYMLINKS:
                mac_fd = _open_macos_root_symlink(cur_fd, part, dir_flags)
                if mac_fd is not None:
                    old_fd = cur_fd
                    cur_fd = mac_fd
                    _close_fd_quiet(old_fd)
                    prev = part
                    continue

            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                    os.fsync(cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)

            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError("path component is not a directory")
                if sys.platform == "darwin":
                    if idx == 0 and part == "private" and st.st_uid != 0:
                        raise OSError("refusing untrusted /private directory")
                    if idx == 1 and prev == "private" and part in _MACOS_ROOT_SYMLINKS and st.st_uid != 0:
                        raise OSError(f"refusing untrusted /private/{part} directory")
            except BaseException:
                _close_fd_quiet(next_fd)
                raise

            old_fd = cur_fd
            cur_fd = next_fd
            _close_fd_quiet(old_fd)
            prev = part
        return cur_fd
    except BaseException:
        _close_fd_quiet(cur_fd)
        raise


def _verify_regular_owned_fd(fd: int, label: str) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(f"{label} is not a regular file")
    if st.st_nlink != 1:
        raise OSError(f"{label} has unexpected link count")
    if st.st_uid != os.geteuid():
        raise OSError(f"{label} is not owned by current user")
    return st


def _open_regular_create_or_existing(
    dir_fd: int,
    name: str,
    existing_flags: int,
    *,
    mode: int = 0o600,
    label: str = "file",
) -> tuple[int, bool]:
    base_flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(name, existing_flags | os.O_CREAT | os.O_EXCL | base_flags, mode, dir_fd=dir_fd)
        created = True
    except FileExistsError:
        fd = os.open(name, existing_flags | base_flags, dir_fd=dir_fd)
        created = False
    try:
        _verify_regular_owned_fd(fd, label)
        if created:
            os.fchmod(fd, mode)
    except BaseException:
        _close_fd_quiet(fd)
        raise
    return fd, created


def _acquire_lock(dir_fd: int, lock_name: str) -> int:
    lock_fd, created = _open_regular_create_or_existing(
        dir_fd,
        lock_name,
        os.O_RDWR,
        mode=0o600,
        label="lock file",
    )
    try:
        if created:
            os.fsync(dir_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        fst = _verify_regular_owned_fd(lock_fd, "lock file")
        lst = os.lstat(lock_name, dir_fd=dir_fd)
        if (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
            raise OSError("lock file was replaced during acquisition")
        return lock_fd
    except BaseException:
        _release_lock(lock_fd)
        raise


def _release_lock(lock_fd: int) -> None:
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        _close_fd_quiet(lock_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write made no progress")
        written += n


def _read_log_lines_bounded(dir_fd: int, filename: str) -> list[str]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(filename, flags, dir_fd=dir_fd)
    try:
        st = _verify_regular_owned_fd(fd, "log file")
        if st.st_size > _MAX_ROTATE_BYTES:
            raise OSError("log file exceeds rotation read limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_ROTATE_BYTES:
                raise OSError("log file grew beyond rotation read limit")
            chunks.append(chunk)
    finally:
        _close_fd_quiet(fd)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return _split_unix_lines(text)


def _split_unix_lines(text: str) -> list[str]:
    if not text:
        return []
    lines: list[str] = []
    start = 0
    while True:
        nl = text.find("\n", start)
        if nl == -1:
            if start < len(text):
                lines.append(text[start:])
            break
        lines.append(text[start : nl + 1])
        start = nl + 1
    return lines


def _atomic_write_bytes(dir_fd: int, filename: str, payload: bytes) -> None:
    tmp_name = f".{filename}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    tmp_fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    replaced = False
    try:
        try:
            _verify_regular_owned_fd(tmp_fd, "temporary log file")
            os.fchmod(tmp_fd, 0o600)
            _write_all(tmp_fd, payload)
            os.fsync(tmp_fd)
        finally:
            _close_fd_quiet(tmp_fd)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    except BaseException:
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise


# ── Core logging ─────────────────────────────────────────────────────────────
def log(path_or_name: str, level: int, msg: str, *, also_print: bool = False) -> None:
    """Append a timestamped, severity-leveled line to a log file.

    Automatically creates parent directories.
    """
    if not _is_exact_int(level) or level not in _SEVERITY_LABELS:
        return
    if not _is_str(msg):
        return
    try:
        path = _resolve_log_path(path_or_name)
    except ValueError:
        return

    dir_path, filename = os.path.split(path)
    if not dir_path:
        dir_path = "/"
    lock_name = filename + ".lock"
    clean_msg = _sanitize_text(msg)
    line = "%s  %s %s\n" % (ts(), severity_label(level), clean_msg)
    data = line.encode("utf-8", errors="replace")

    try:
        dir_fd = _open_dir_walk(dir_path, create=True, mode=0o700)
    except (OSError, ValueError):
        return

    try:
        try:
            lock_fd = _acquire_lock(dir_fd, lock_name)
        except OSError:
            return
        try:
            fd, created = _open_regular_create_or_existing(
                dir_fd,
                filename,
                os.O_WRONLY | os.O_APPEND,
                mode=0o600,
                label="log file",
            )
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                _close_fd_quiet(fd)
            if created:
                os.fsync(dir_fd)
        except OSError:
            return
        finally:
            _release_lock(lock_fd)
    finally:
        _close_fd_quiet(dir_fd)

    if also_print:
        print(line.rstrip("\n"))


# ── Rotation / trimming ──────────────────────────────────────────────────────
_EXTRACT_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[ \t]+\d{2}:\d{2}:\d{2})", re.ASCII)


def _parse_ts(line: str) -> float | None:
    if not _is_str(line):
        return None
    m = _EXTRACT_TS_RE.match(line[:40])
    if not m:
        return None
    try:
        normalized = " ".join(m.group(1).split())
        val = datetime.datetime.strptime(
            normalized,
            "%Y-%m-%d %H:%M:%S",
        ).timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    return val if math.isfinite(val) else None


def trim_old_lines(path: str, max_age_days: int = 30, *, keep: int = 500) -> int:
    """Remove lines older than max_age_days. Falls back to line-count trim.

    Returns number of lines removed.
    """
    if not _is_exact_int(max_age_days) or max_age_days < 0:
        return 0
    if not _is_exact_int(keep) or keep < 0:
        return 0
    try:
        cutoff = time.time() - (float(max_age_days) * 86400.0)
        if not math.isfinite(cutoff):
            return 0
        resolved = _validate_abs_or_home_path(path)
    except (OverflowError, ValueError, TypeError):
        return 0

    dir_path, filename = os.path.split(resolved)
    if not dir_path:
        dir_path = "/"
    lock_name = filename + ".lock"

    try:
        dir_fd = _open_dir_walk(dir_path, create=False)
    except (OSError, ValueError):
        return 0

    try:
        try:
            lock_fd = _acquire_lock(dir_fd, lock_name)
        except OSError:
            return 0
        try:
            try:
                lines = _read_log_lines_bounded(dir_fd, filename)
            except OSError:
                return 0

            kept: list[str] = []
            removed = 0
            for line in lines:
                ts_val = _parse_ts(line)
                if ts_val is not None and ts_val < cutoff:
                    removed += 1
                else:
                    kept.append(line)

            if removed > 0:
                try:
                    payload = "".join(kept).encode("utf-8", errors="replace")
                    _atomic_write_bytes(dir_fd, filename, payload)
                except OSError:
                    return 0
            return removed
        finally:
            _release_lock(lock_fd)
    except (OSError, ValueError, OverflowError):
        return 0
    finally:
        _close_fd_quiet(dir_fd)


def trim_to_lines(path: str, max_lines: int) -> int:
    """Keep at most max_lines most recent lines."""
    if not _is_exact_int(max_lines) or max_lines < 0:
        return 0
    try:
        resolved = _validate_abs_or_home_path(path)
    except (OverflowError, ValueError, TypeError):
        return 0

    dir_path, filename = os.path.split(resolved)
    if not dir_path:
        dir_path = "/"
    lock_name = filename + ".lock"

    try:
        dir_fd = _open_dir_walk(dir_path, create=False)
    except (OSError, ValueError):
        return 0

    try:
        try:
            lock_fd = _acquire_lock(dir_fd, lock_name)
        except OSError:
            return 0
        try:
            try:
                lines = _read_log_lines_bounded(dir_fd, filename)
            except OSError:
                return 0

            if len(lines) <= max_lines:
                return 0

            kept = [] if max_lines == 0 else lines[-max_lines:]
            try:
                payload = "".join(kept).encode("utf-8", errors="replace")
                _atomic_write_bytes(dir_fd, filename, payload)
            except OSError:
                return 0
            return len(lines) - max_lines
        finally:
            _release_lock(lock_fd)
    except (OSError, ValueError, OverflowError):
        return 0
    finally:
        _close_fd_quiet(dir_fd)


def trim_log(path: str, *, max_age_days: int = 30, max_lines: int = 4000) -> tuple[int, int]:
    """Combined rotation: age-based prune + line-count cap.

    Returns (age_removed, line_removed) counts.
    """
    if not _is_exact_int(max_age_days) or max_age_days < 0:
        return 0, 0
    if not _is_exact_int(max_lines) or max_lines < 0:
        return 0, 0
    age_removed = trim_old_lines(path, max_age_days=max_age_days)
    line_removed = trim_to_lines(path, max_lines=max_lines)
    return age_removed, line_removed


# ── Error scraping from device logs ──────────────────────────────────────────
_ERROR_PATTERNS: list[tuple[re.Pattern[str], int]] = [
    (re.compile(r"\bFATAL\b", re.I | re.ASCII), CRIT),
    (re.compile(r"\bFAILED\b", re.I | re.ASCII), ERR),
    (re.compile(r"\bCLOSED_NO_SHELL\b", re.ASCII), ERR),
    (re.compile(r"\bError\b", re.ASCII), ERR),
    (re.compile(r"\bException\b", re.ASCII), ERR),
    (re.compile(r"\bTraceback\b", re.ASCII), ERR),
    (re.compile(r"\bSecurityException\b", re.ASCII), ERR),
    (re.compile(r"\bCannot find function\b", re.I | re.ASCII), ERR),
    (re.compile(r"\bcrash(?:ed|ing)?\b", re.I | re.ASCII), ERR),
    (re.compile(r"\bpermission denied\b", re.I | re.ASCII), WARNING),
    (re.compile(r"\btimeout\b", re.I | re.ASCII), WARNING),
    (re.compile(r"\bstale\b", re.I | re.ASCII), WARNING),
    (re.compile(r"\bMISSING\b", re.ASCII), NOTICE),
    (re.compile(r"\bskipped\b", re.I | re.ASCII), INFO),
]

_REPAIR_LOG_GREP = r"""export PATH=/data/data/com.termux/files/usr/bin:$PATH
l1=""; l2=""; l3=""; l4=""
[ -f ~/.stayturgid/logs/repair.log   ] && l1="~/.stayturgid/logs/repair.log"
[ -f ~/.stayturgid/logs/repair.jsonl ] && l3="~/.stayturgid/logs/repair.jsonl"
[ -f /sdcard/stayturgid/logs/watchdog.log  ] && l2="/sdcard/stayturgid/logs/watchdog.log"
[ -f /sdcard/stayturgid/logs/watchdog.jsonl ] && l4="/sdcard/stayturgid/logs/watchdog.jsonl"
grep -h -i -E 'FAILED|CLOSED_NO_SHELL|Error|Exception|Traceback|cannot find|crash|permission|"level":"(err|crit|alert|emerg)' \
  ${l1:+"$l1"} ${l2:+"$l2"} ${l3:+"$l3"} ${l4:+"$l4"} 2>/dev/null | tail -100
"""


_JSON_LEVEL_MAP: dict[str, int] = {
    "emerg": EMERG,
    "alert": ALERT,
    "crit": CRIT,
    "err": ERR,
    "error": ERR,
    "warning": WARNING,
    "warn": WARNING,
    "notice": NOTICE,
    "info": INFO,
    "debug": DEBUG,
}


class _StrictJSONError(ValueError):
    """Raised when JSONL violates strict duplicate-key, constant, float, or surrogate checks."""


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise _StrictJSONError("duplicate JSON object key")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> NoReturn:
    raise _StrictJSONError(f"forbidden JSON constant: {token}")


def _is_valid_json_value(root: object) -> bool:
    stack: list[object] = [root]
    while stack:
        val = stack.pop()
        if type(val) is dict:
            for k, v in val.items():
                stack.append(k)
                stack.append(v)
        elif type(val) is list:
            stack.extend(val)
        elif type(val) is float:
            if not math.isfinite(val):
                return False
        elif type(val) is str:
            if _SURROGATE_RE.search(val) is not None:
                return False
    return True


def _is_safe_json_object(line: str) -> bool:
    n = len(line)
    if n < 2 or n > _MAX_JSON_LINE_CHARS:
        return False
    if line[0] != "{" or line[-1] != "}":
        return False
    depth = 0
    items = 0
    digit_run = 0
    in_str = False
    escaped = False
    for ch in line:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if "0" <= ch <= "9":
            digit_run += 1
            if digit_run > _MAX_JSON_INT_DIGITS:
                return False
            continue
        digit_run = 0
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                return False
            items += 1
            if items > _MAX_JSON_ITEMS:
                return False
        elif ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                return False
        elif ch == "," or ch == ":":
            items += 1
            if items > _MAX_JSON_ITEMS:
                return False
    return not in_str and depth == 0


def scrape_errors(text: str) -> list[tuple[int, str]]:
    """Parse a block of log text and extract error lines with severity levels.

    Handles both structured JSONL lines (from the new dual-write pipeline) and
    legacy plain-text log lines (backwards-compatible fallback during rollout).

    Returns list of (severity_level, line) tuples, sorted by severity (most severe first).
    """
    if type(text) is not str or not text:
        return []

    bounded_text = _cap_at_url_boundary(text, _MAX_SCRAPE_CHARS)
    stripped_text = _strip_ansi(bounded_text)

    results: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    for line_idx, raw_line in enumerate(stripped_text.splitlines()):
        if line_idx >= _MAX_SCRAPE_LINES:
            break
        line = raw_line.strip()
        if not line:
            continue

        # --- Try structured JSONL first ---
        if line.startswith("{") and _is_safe_json_object(line):
            try:
                obj = json.loads(
                    line,
                    object_pairs_hook=_reject_duplicate_json_keys,
                    parse_constant=_reject_json_constant,
                )
            except _StrictJSONError:
                continue
            except (ValueError, RecursionError, TypeError):
                obj = None
            if type(obj) is dict:
                if not _is_valid_json_value(obj):
                    continue
                raw_level_obj = obj.get("level", "")
                raw_level = raw_level_obj.strip().lower() if type(raw_level_obj) is str else ""
                level = _JSON_LEVEL_MAP.get(raw_level, INFO)
                if level <= ERR:  # EMERG / ALERT / CRIT / ERR only
                    raw_msg = obj.get("message", line)
                    raw_ts = obj.get("timestamp", "")
                    raw_tag = obj.get("tag", "")
                    msg_text = _sanitize_text(raw_msg if type(raw_msg) is str else line)
                    ts_text = _sanitize_text(raw_ts if type(raw_ts) is str else "")
                    tag_text = _sanitize_text(raw_tag if type(raw_tag) is str else "")
                    formatted = "%s [%s] %s: %s" % (
                        ts_text,
                        tag_text,
                        severity_label(level),
                        msg_text,
                    )
                    dedup = (level, formatted[-200:])
                    if dedup not in seen:
                        seen.add(dedup)
                        results.append((level, formatted))
                continue

        # --- Legacy plain-text regex matching ---
        clean_line = _sanitize_text(line)
        if not clean_line:
            continue
        for pattern, level in _ERROR_PATTERNS:
            if pattern.search(clean_line):
                dedup = (level, clean_line[-200:])
                if dedup not in seen:
                    seen.add(dedup)
                    results.append((level, clean_line))
                break

    results.sort(key=lambda x: (x[0], x[1]))
    return results
