#!/usr/bin/env python3
"""On-device Handsets wire client (Termux → localhost daemon).

Starts ``hs.jar`` via ``adb -s localhost:5555`` (shell UID) and speaks the
length-prefixed binary protocol. No host ``hs`` binary required.

On Fire OS (``STAYTURGID_NO_LOCAL_ADB=1``), local adb is blocked — ``start()``
asks a fleet peer via ``stayturgid_peer_bootstrap`` to run the same
``app_process`` line, then talks wire on loopback.

Env:
  STAYTURGID_HANDSETS=0     disable (callers fall back to uiautomator dump)
  STAYTURGID_HANDSETS_PORT  daemon port (default 9012)
  STAYTURGID_HS_JAR         path to hs.jar (default /data/local/tmp/hs.jar)
  STAYTURGID_PEER_BOOTSTRAP=0  disable peer start on no-local-adb hosts
  STAYTURGID_HANDSETS_KEEP=1   Session exit never stops daemon (operator soak)

See docs/research/handsets-under-termux.md and fire-os-local-adb.md.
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
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any
from urllib.parse import unquote

import stayturgid_shell as sh

_DEFAULT_TERMUX_HOME = "/data/data/com.termux/files/home"
_DEFAULT_PORT_NUM = 9012
_MIN_PORT = 1
_MAX_PORT = 65535
_MAX_PEERS_BYTES = 1024 * 1024
_MAX_DUMP_BYTES = 16 * 1024 * 1024
_MAX_FRAME_BYTES = 16 * 1024 * 1024
_MAX_CMD_BYTES = 64 * 1024
_MAX_TIMEOUT_SEC = 300.0
_MAX_TIMEOUT_MS = 300_000
_MAX_DUR_MS = 60_000
_MAX_BENCH_N = 1000
_MAX_SUBPROCESS_OUTPUT_CHARS = 8192
_MAX_ERROR_CHARS = 1024
_MAX_PEERS_JSON_DEPTH = 32
_MAX_PEERS_JSON_NODES = 10_000
_MAX_DUMP_JSON_DEPTH = 128
_MAX_DUMP_JSON_NODES = 100_000
_MAX_JSON_INT_DIGITS = 1000
_MAX_JSON_EXP_DIGITS = 6
_MAX_WALK_DEPTH = 128
_MAX_WALK_NODES = 100_000
_MAX_SCHEME_LEN = 32
_MAX_URL_SCRUB_DEPTH = 4
_MAX_UNQUOTE_PASSES = 4
_MAX_PEM_HEADER_SCAN = 128
_MAX_ADB_SERIAL_LEN = 128
_ALLOWED_SWIPE_DIRECTIONS = frozenset({"up", "down", "left", "right"})
_MACOS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.")
_KEY_NAME_RE = re.compile(r"\A[A-Za-z0-9_]{1,64}\Z")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_JSON_STR_SPECIAL_RE = re.compile(r'["\\\x00-\x1f]')
_JSON_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_JSON_WORD_RE = re.compile(r"[A-Za-z]+")
_URL_SCAN_RE = re.compile(r"[\s\"'<>(){}\[\],;@/\\?#]")
_FRAG_STOP_RE = re.compile(r"[\s\"'<>#,]")
_BARE_QF_TRIGGER_RE = re.compile(r"(?i)(?:#+|\?+|(?:%(?:25){0,3}(?:23|3f))+|%(?:25){0,3}(?:3d|3a))")
_BARE_TOK_STOPS = frozenset(" \t\r\n\"'<>#,;&?")
_AUTH_PREFIX_RE = re.compile(r"(?i)\b((?:proxy-)?authorization[ \t]*[:=][ \t]*)")
_AUTH_PARAM_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}[ \t]*=")
_MULTI_PARAM_AUTH_SCHEMES = frozenset({"digest", "aws4-hmac-sha256", "oauth", "hawk", "scram-sha-256", "scram-sha-1"})
_BEARER_RE = re.compile(r'(?i)\b(bearer[ \t]+)(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|[^\s,;]+)')
_BASIC_RE = re.compile(
    r'(?i)\b(basic[ \t]+)(?:"(?:\\.|[^"\\\r\n])*"|\'(?:\\.|[^\'\\\r\n])*\'|(?=[A-Za-z0-9+/=_-]*[0-9+/=])[A-Za-z0-9+/=_-]{4,}|[A-Za-z0-9+/=_-]{8,})'
)
_SENSITIVE_PARAM_EXACT = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "bearer",
        "client_secret",
        "code",
        "cookie",
        "cred",
        "credential",
        "credentials",
        "csrf",
        "id_token",
        "jwt",
        "key",
        "nonce",
        "oauth_token",
        "otp",
        "pass",
        "passcode",
        "passwd",
        "password",
        "pin",
        "private_key",
        "pwd",
        "refresh_token",
        "sas",
        "se",
        "secret",
        "sess",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "sig",
        "signature",
        "sp",
        "sr",
        "ss",
        "sv",
        "token",
        "totp",
        "x-api-key",
        "x-auth-token",
        "xsrf",
    }
)
_SENSITIVE_PARAM_SUBSTRS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "credential",
    "signature",
    "session",
    "cookie",
    "auth",
    "x-amz-",
    "x-goog-",
    "private_key",
    "bearer",
    "jwt",
)


class HandsetsError(RuntimeError):
    pass


def _has_ctl(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
    return False


def _strip_ansi_and_controls(text: str, *, preserve_newline: bool = False) -> str:
    """Strip 7-bit/C1 ANSI escapes (including multiline strings) and control chars in O(N)."""
    n = len(text)
    out: list[str] = []
    start = 0
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i > start:
                out.append(text[start:i])
            if i + 1 >= n:
                i += 1
                start = i
                continue
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif nxt in ("]", "P", "X", "^", "_"):
                is_osc = nxt == "]"
                j = i + 2
                end_st = text.find("\x1b\\", j)
                end_c1 = text.find("\x9c", j)
                end_bel = text.find("\x07", j) if is_osc else -1
                best = -1
                advance = 0
                if end_st != -1:
                    best = end_st
                    advance = 2
                if end_c1 != -1 and (best == -1 or end_c1 < best):
                    best = end_c1
                    advance = 1
                if end_bel != -1 and (best == -1 or end_bel < best):
                    best = end_bel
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
                # Leave non-nF bytes such as '/' intact (e.g. "\x1b/def" -> "/def").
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
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            start = i
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            if i > start:
                out.append(text[start:i])
            is_osc = code == 0x9D
            j = i + 1
            end_st = text.find("\x1b\\", j)
            end_c1 = text.find("\x9c", j)
            end_bel = text.find("\x07", j) if is_osc else -1
            best = -1
            advance = 0
            if end_st != -1:
                best = end_st
                advance = 2
            if end_c1 != -1 and (best == -1 or end_c1 < best):
                best = end_c1
                advance = 1
            if end_bel != -1 and (best == -1 or end_bel < best):
                best = end_bel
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
                    out.append(" ")
            elif ch == "\t":
                out.append(" ")
            i += 1
            start = i
            continue
        i += 1
    if start < n:
        out.append(text[start:])
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    """Redact PEM header/body blocks with bounded header scanning in O(N)."""
    marker = "-----BEGIN "
    marker_len = len(marker)
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        start = text.find(marker, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        label_start = start + marker_len
        header_limit = min(n, start + _MAX_PEM_HEADER_SCAN)
        hdr_end = text.find("-----", label_start, header_limit)
        if hdr_end == -1:
            out.append(marker)
            pos = label_start
            continue
        label = text[label_start:hdr_end]
        if not label or not label.strip() or any(ch not in _PEM_LABEL_CHARS for ch in label):
            out.append(marker)
            pos = label_start
            continue
        end_marker = "-----END " + label + "-----"
        end_idx = text.find(end_marker, hdr_end + 5)
        out.append("[REDACTED-PEM]")
        if end_idx == -1:
            pos = n
            break
        pos = end_idx + len(end_marker)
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
    key = _multi_unquote(raw_key).strip().lower()
    if not key:
        return False
    if key in _SENSITIVE_PARAM_EXACT:
        return True
    return any(sub in key for sub in _SENSITIVE_PARAM_SUBSTRS)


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


def _is_valid_host_port(segment: str) -> bool:
    if not segment:
        return False
    if segment.startswith("["):
        close = segment.find("]")
        if close == -1:
            return False
        host = segment[: close + 1]
        rest = segment[close + 1 :]
        if not _is_valid_host(host):
            return False
        if not rest:
            return True
        return rest.startswith(":") and _is_canonical_port_str(rest[1:])
    colon = segment.find(":")
    if colon == -1:
        return _is_valid_host(segment)
    if segment.find(":", colon + 1) != -1:
        return False
    host = segment[:colon]
    port_str = segment[colon + 1 :]
    return _is_valid_host(host) and _is_canonical_port_str(port_str)


def _scrub_comma_value(value: str) -> str:
    if "," not in value or "=" not in value:
        return value
    parts = value.split(",")
    changed = False
    for idx, part in enumerate(parts):
        eq = part.find("=")
        if eq != -1 and _is_sensitive_param_key(part[:eq]):
            parts[idx] = part[:eq] + "=[REDACTED]"
            changed = True
    return ",".join(parts) if changed else value


def _scrub_unquoted_kv(unq: str, *, depth: int) -> str:
    if "://" in unq or "#" in unq or "?" in unq:
        return _redact_bare_fragment_secrets(_redact_urls(unq, depth + 1), depth + 1)
    if " " not in unq and "\t" not in unq:
        return _scrub_kv_segment(unq, depth=depth + 1)
    out: list[str] = []
    pos = 0
    n = len(unq)
    while pos < n:
        start = pos
        while pos < n and unq[pos] not in (" ", "\t"):
            pos += 1
        if pos > start:
            out.append(_scrub_kv_segment(unq[start:pos], depth=depth + 1))
        ws_start = pos
        while pos < n and unq[pos] in (" ", "\t"):
            pos += 1
        if pos > ws_start:
            out.append(unq[ws_start:pos])
    return "".join(out)


def _scrub_kv_segment(segment: str, *, depth: int) -> str:
    if not segment:
        return segment
    out_parts: list[str] = []
    pos = 0
    n = len(segment)
    while pos <= n:
        amp = segment.find("&", pos)
        semi = segment.find(";", pos)
        sep_idx = -1
        sep_ch = ""
        if amp != -1:
            sep_idx = amp
            sep_ch = "&"
        if semi != -1 and (sep_idx == -1 or semi < sep_idx):
            sep_idx = semi
            sep_ch = ";"
        item = segment[pos:] if sep_idx == -1 else segment[pos:sep_idx]
        if item:
            eq = item.find("=")
            if eq != -1:
                k = item[:eq]
                v = item[eq + 1 :]
                if _is_sensitive_param_key(k):
                    out_parts.append(k + "=[REDACTED]")
                else:
                    unq = _multi_unquote(v)
                    if "://" in unq or "#" in unq or "?" in unq or ("%" in v and "=" in unq):
                        if depth >= _MAX_URL_SCRUB_DEPTH:
                            out_parts.append(k + "=[REDACTED]")
                        else:
                            scrubbed = _scrub_unquoted_kv(unq, depth=depth)
                            out_parts.append(k + "=" + (scrubbed if scrubbed != unq else _scrub_comma_value(v)))
                    else:
                        out_parts.append(k + "=" + _scrub_comma_value(v))
            else:
                unq = _multi_unquote(item)
                if "://" in unq or "#" in unq or "?" in unq or ("%" in item and "=" in unq):
                    if depth >= _MAX_URL_SCRUB_DEPTH:
                        out_parts.append("[REDACTED]")
                    else:
                        scrubbed = _scrub_unquoted_kv(unq, depth=depth)
                        out_parts.append(scrubbed if scrubbed != unq else item)
                else:
                    out_parts.append(item)
        if sep_idx == -1:
            break
        out_parts.append(sep_ch)
        pos = sep_idx + 1
    return "".join(out_parts)


def _find_last_nonslash_at(text: str, start: int, end: int) -> int:
    pos = end
    while pos > start:
        idx = text.rfind("@", start, pos)
        if idx == -1:
            return -1
        if idx > 0 and text[idx - 1] != "/":
            return idx
        pos = idx
    return -1


def _scrub_path_matrix_params(path: str, *, depth: int) -> str:
    if ";" not in path:
        return path
    slash = path.find("/")
    if slash == -1:
        semi = path.find(";")
        if semi == -1:
            return path
        params = path[semi + 1 :]
        scrubbed = _scrub_kv_segment(params, depth=depth)
        return path[: semi + 1] + scrubbed if scrubbed != params else path
    prefix = path[: slash + 1]
    tail = path[slash + 1 :]
    if ";" not in tail:
        return path
    segments = tail.split("/")
    changed = False
    for idx, seg in enumerate(segments):
        semi = seg.find(";")
        if semi != -1:
            params = seg[semi + 1 :]
            scrubbed_params = _scrub_kv_segment(params, depth=depth)
            if scrubbed_params != params:
                segments[idx] = seg[: semi + 1] + scrubbed_params
                changed = True
    return prefix + "/".join(segments) if changed else path


def _scrub_url_rest(rest: str, depth: int) -> str:
    """Scrub userinfo, path matrix params, query, and fragment portions of a single URL body after '://'."""
    if not rest:
        return rest
    n = len(rest)
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    auth_limit = n
    if q_idx != -1 and q_idx < auth_limit:
        auth_limit = q_idx
    if h_idx != -1 and h_idx < auth_limit:
        auth_limit = h_idx

    first_sep = -1
    first_sep_ch = ""
    sl = rest.find("/", 0, auth_limit)
    bs = rest.find("\\", 0, auth_limit)
    if sl != -1:
        first_sep = sl
        first_sep_ch = "/"
    if bs != -1 and (first_sep == -1 or bs < first_sep):
        first_sep = bs
        first_sep_ch = "\\"

    search_end = first_sep if first_sep != -1 else auth_limit
    at_idx = rest.rfind("@", 0, search_end)
    # Scan past '/' for non-slash '@' even when the pre-slash host is valid (e.g. s.com/w@host),
    # while keeping legitimate '/@handle' paths intact when host[:port] is valid and no '\' occurs.
    if first_sep != -1:
        has_bs_after = first_sep_ch == "\\" or rest.find("\\", first_sep, auth_limit) != -1
        if at_idx == -1:
            if has_bs_after or not _is_valid_host_port(rest[:first_sep]):
                at_idx = rest.rfind("@", 0, auth_limit)
            else:
                later_at = _find_last_nonslash_at(rest, first_sep, auth_limit)
                if later_at != -1:
                    at_idx = later_at
        elif has_bs_after or not _is_valid_host_port(rest[at_idx + 1 : first_sep]):
            later_at = rest.rfind("@", first_sep, auth_limit)
            if later_at != -1:
                at_idx = later_at
        else:
            later_at = _find_last_nonslash_at(rest, first_sep, auth_limit)
            if later_at != -1:
                at_idx = later_at

    if at_idx != -1:
        before_path = "[REDACTED]@" + rest[at_idx + 1 : auth_limit]
    else:
        before_path = rest[:auth_limit]
    before_path = _scrub_path_matrix_params(before_path, depth=depth)

    if q_idx == -1 and h_idx == -1:
        return before_path
    if q_idx != -1 and (h_idx == -1 or q_idx < h_idx):
        query_end = h_idx if h_idx != -1 else n
        query_part = _scrub_kv_segment(rest[q_idx + 1 : query_end], depth=depth)
        frag_part = ""
        if h_idx != -1:
            frag_part = "#" + _scrub_kv_segment(rest[h_idx + 1 :], depth=depth)
        return before_path + "?" + query_part + frag_part
    # Only fragment (or '#' before '?').
    return before_path + "#" + _scrub_kv_segment(rest[h_idx + 1 :], depth=depth)


def _looks_like_scheme_prefix(text: str, start: int, sep_idx: int) -> bool:
    if sep_idx <= start or sep_idx - start > _MAX_SCHEME_LEN:
        return False
    # Allow go_ or similar non-scheme prefix immediately before a real scheme.
    idx = start
    if "_" in text[start:sep_idx]:
        idx = text.rfind("_", start, sep_idx) + 1
    if idx >= sep_idx or not text[idx].isascii() or not text[idx].isalpha():
        return False
    return all(ch in _SCHEME_CHARS for ch in text[idx:sep_idx])


def _find_nested_scheme_start(text: str, body_start: int, sep_idx: int) -> int:
    if sep_idx <= body_start:
        return -1
    limit = max(body_start, sep_idx - _MAX_SCHEME_LEN)
    start = sep_idx
    while start > limit and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    if "_" in text[start:sep_idx]:
        start = text.rfind("_", start, sep_idx) + 1
    while start < sep_idx and not (text[start].isascii() and text[start].isalpha()):
        start += 1
    if start <= body_start or start >= sep_idx:
        return -1
    if not all(ch in _SCHEME_CHARS for ch in text[start:sep_idx]):
        return -1
    return start


def _redact_urls(text: str, depth: int = 0) -> str:
    """Scrub URL userinfo, matrix params, sensitive query/fragment keys, and nested URLs in O(N)."""
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    next_sep = text.find("://", 0)
    next_at = text.find("@", 0)
    while next_sep != -1:
        scheme_start = next_sep
        limit = max(pos, next_sep - _MAX_SCHEME_LEN)
        while scheme_start > limit and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        while scheme_start < next_sep and not (text[scheme_start].isascii() and text[scheme_start].isalpha()):
            scheme_start += 1
        if scheme_start >= next_sep:
            out.append(text[pos : next_sep + 3])
            pos = next_sep + 3
            next_sep = text.find("://", pos)
            continue

        body_start = next_sep + 3
        if next_at != -1 and next_at < body_start:
            next_at = text.find("@", body_start)
        following_sep = text.find("://", body_start)

        scan_pos = body_start
        url_end = n
        seen_at = False
        seen_slash = False
        first_slash_pos = -1
        seen_query = False
        seen_frag = False
        while scan_pos < n:
            m = _URL_SCAN_RE.search(text, scan_pos)
            if m is None:
                break
            i = m.start()
            ch = m.group(0)
            if following_sep != -1 and i >= following_sep:
                if seen_slash and not seen_query and not seen_frag:
                    if not (following_sep + 3 < n and text[following_sep + 3] == "@"):
                        if seen_at or (first_slash_pos != -1 and _is_valid_host_port(text[body_start:first_slash_pos])):
                            nested_start = _find_nested_scheme_start(text, body_start, following_sep)
                            if nested_start != -1:
                                url_end = nested_start
                                break
                following_sep = text.find("://", i + 2)
            if ch == "," or ch == ";":
                adjacent_scheme = (
                    following_sep != -1
                    and i + 1 < following_sep
                    and following_sep - (i + 1) <= _MAX_SCHEME_LEN
                    and not (following_sep + 3 < n and text[following_sep + 3] == "@")
                    and _looks_like_scheme_prefix(text, i + 1, following_sep)
                )
                if not seen_query and not seen_frag:
                    if adjacent_scheme:
                        url_end = i
                        break
                    if ch == ";" and (
                        seen_slash or not (next_at != -1 and (following_sep == -1 or next_at < following_sep))
                    ):
                        # Keep matrix parameters (e.g. /app;jsessionid=...) inside the URL for scrubbing.
                        scan_pos = i + 1
                        continue
                    if seen_at or seen_slash:
                        url_end = i
                        break
                    # Keep ','/';' inside userinfo only if an '@' precedes any next '://'.
                    auth_has_at = next_at != -1 and (following_sep == -1 or next_at < following_sep)
                    if not auth_has_at:
                        url_end = i
                        break
                elif adjacent_scheme:
                    url_end = i
                    break
            elif ch == "@":
                seen_at = True
                if next_at <= i:
                    next_at = text.find("@", i + 1)
            elif ch == "/" or ch == "\\":
                if not seen_slash:
                    first_slash_pos = i
                seen_slash = True
            elif ch == "?":
                seen_query = True
            elif ch == "#":
                seen_frag = True
            elif ch == "[":
                if i != body_start or seen_slash or seen_query or seen_frag:
                    url_end = i
                    break
            elif ch == "]":
                if seen_slash or seen_query or seen_frag or text[body_start] != "[":
                    url_end = i
                    break
            else:
                url_end = i
                break
            scan_pos = i + 1

        out.append(text[pos:body_start])
        if depth >= _MAX_URL_SCRUB_DEPTH:
            out.append("[REDACTED]")
        else:
            out.append(_scrub_url_rest(text[body_start:url_end], depth))
        pos = url_end
        next_sep = text.find("://", pos)
    if pos < n:
        out.append(text[pos:])
    return "".join(out)


def _redact_bare_fragment_secrets(text: str, depth: int = 0) -> str:
    """Scrub bare '#...'/'?...' and percent-encoded secret KVs without '://' in O(N)."""
    if "#" not in text and "?" not in text and "%" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _BARE_QF_TRIGGER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        tok_low = m.group(0).lower()
        m_start = m.start()
        m_end = m.end()
        if tok_low.endswith("3d") or tok_low.endswith("3a"):
            token_start = m_start
            while token_start > pos and text[token_start - 1] not in _BARE_TOK_STOPS:
                token_start -= 1
            m_stop = _FRAG_STOP_RE.search(text, m_end)
            end = m_stop.start() if m_stop is not None else n
            out.append(text[pos:token_start])
            out.append(_scrub_kv_segment(text[token_start:end], depth=depth))
            pos = end
            continue
        if m_end >= n:
            out.append(text[pos:])
            break
        out.append(text[pos:m_end])
        m_stop = _FRAG_STOP_RE.search(text, m_end)
        end = m_stop.start() if m_stop is not None else n
        frag = text[m_end:end]
        if frag and ("=" in frag or "://" in frag or "%" in frag or "?" in frag):
            out.append(_scrub_kv_segment(frag, depth=depth))
        else:
            out.append(frag)
        pos = end
    return "".join(out)


def _consume_quoted(text: str, pos: int, n: int) -> int:
    quote = text[pos]
    i = pos + 1
    while i < n:
        ch = text[i]
        if ch == "\n" or ch == "\r":
            break
        if ch == "\\" and i + 1 < n and text[i + 1] not in ("\n", "\r"):
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return i


def _looks_like_auth_param(text: str, pos: int, n: int) -> bool:
    i = pos
    while i < n and text[i] in (" ", "\t"):
        i += 1
    m = _AUTH_PARAM_NAME_RE.match(text, i)
    if m is None:
        return False
    name = m.group(0).rstrip(" \t=").lower()
    return name not in ("authorization", "proxy-authorization")


def _consume_auth_token(text: str, pos: int, n: int, *, multi_param: bool = False) -> int:
    if pos >= n:
        return pos
    if text[pos] in ('"', "'"):
        return _consume_quoted(text, pos, n)
    i = pos
    while i < n:
        ch = text[i]
        if ch in (" ", "\t"):
            if multi_param:
                j = i
                while j < n and text[j] in (" ", "\t"):
                    j += 1
                if j < n and text[j] == "=":
                    i = j
                    continue
            break
        if ch in ("\r", "\n", ","):
            break
        if ch == ";":
            if not multi_param or _looks_like_auth_param(text, i + 1, n):
                break
        if multi_param and ch == "=":
            j = i + 1
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] in ('"', "'"):
                return _consume_quoted(text, j, n)
            i = j
            continue
        i += 1
    return i


def _consume_auth_value(text: str, start: int) -> int:
    n = len(text)
    tok1_end = _consume_auth_token(text, start, n, multi_param=False)
    if tok1_end == start:
        return start
    tok1_low = text[start:tok1_end].lower()
    ws_end = tok1_end
    while ws_end < n and text[ws_end] in (" ", "\t"):
        ws_end += 1
    if ws_end == tok1_end or ws_end >= n or text[ws_end] in ("\r", "\n", ",", ";"):
        return tok1_end
    if tok1_low not in _MULTI_PARAM_AUTH_SCHEMES:
        return _consume_auth_token(text, ws_end, n, multi_param=False)
    cur = _consume_auth_token(text, ws_end, n, multi_param=True)
    while cur < n:
        after_ws = cur
        while after_ws < n and text[after_ws] in (" ", "\t"):
            after_ws += 1
        if after_ws >= n or text[after_ws] in ("\r", "\n"):
            break
        if text[after_ws] in (",", ";"):
            if _looks_like_auth_param(text, after_ws + 1, n):
                nxt = after_ws + 1
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                cur = _consume_auth_token(text, nxt, n, multi_param=True)
                continue
            break
        if _looks_like_auth_param(text, after_ws, n):
            cur = _consume_auth_token(text, after_ws, n, multi_param=True)
            continue
        break
    return cur


def _redact_auth_headers(text: str) -> str:
    """Redact Authorization / Proxy-Authorization (quoted and multi-param) and standalone Bearer/Basic."""
    if "authorization" in text.lower():
        n = len(text)
        out: list[str] = []
        pos = 0
        while pos < n:
            m = _AUTH_PREFIX_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            val_start = m.end()
            val_end = _consume_auth_value(text, val_start)
            out.append(text[pos:val_start])
            if val_end > val_start:
                out.append("[REDACTED]")
                pos = val_end
            else:
                pos = val_start
        text = "".join(out)
    if "bearer" in text.lower():
        text = _BEARER_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)
    if "basic" in text.lower():
        text = _BASIC_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)
    return text


def _sanitize_error(value: Any, *, max_chars: int = _MAX_ERROR_CHARS) -> str:
    """Sanitize untrusted errors/output in O(N) time and bound length."""
    if type(value) is bytes:
        text = value.decode("utf-8", errors="replace")
    elif type(value) is str:
        text = value
    else:
        text = str(value)
    text = _strip_ansi_and_controls(text, preserve_newline=True)
    text = _redact_pem_blocks(text)
    text = _redact_urls(text)
    text = _redact_bare_fragment_secrets(text)
    text = _redact_auth_headers(text)
    text = text.replace("\n", " ")
    if len(text) > max_chars:
        return text[: max(0, max_chars - 3)] + "..."
    return text


def _validate_port(port: Any) -> int:
    if type(port) is not int or port < _MIN_PORT or port > _MAX_PORT:
        raise HandsetsError("invalid port")
    return port


def _parse_port_str(raw: Any, *, label: str) -> int:
    if type(raw) is not str:
        raise HandsetsError("invalid %s" % label)
    if not _is_canonical_port_str(raw):
        raise HandsetsError("invalid %s" % label)
    return int(raw)


def _validate_timeout(timeout: Any, *, default_cap: float = _MAX_TIMEOUT_SEC) -> float:
    t = type(timeout)
    if t is int:
        if timeout <= 0:
            raise HandsetsError("timeout must be positive")
        if timeout > default_cap:
            return float(default_cap)
        return float(timeout)
    if t is float:
        if not math.isfinite(timeout) or timeout <= 0:
            raise HandsetsError("timeout must be positive and finite")
        return min(timeout, default_cap)
    raise HandsetsError("invalid timeout")


def _validate_timeout_ms(timeout_ms: Any) -> int:
    if type(timeout_ms) is not int or timeout_ms < 0 or timeout_ms > _MAX_TIMEOUT_MS:
        raise HandsetsError("timeout_ms must be an int in 0..%d" % _MAX_TIMEOUT_MS)
    return timeout_ms


def _validate_abs_path(path: Any, *, label: str = "path", allow_trailing_slash: bool = False) -> str:
    if type(path) is not str:
        raise HandsetsError("invalid %s" % label)
    if not path or path != path.strip() or not path.strip():
        raise HandsetsError("invalid %s" % label)
    if path.startswith("~") or _has_ctl(path) or not path.startswith("/"):
        raise HandsetsError("invalid %s" % label)
    if not allow_trailing_slash and path.endswith("/"):
        raise HandsetsError("invalid %s" % label)
    parts = [p for p in path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise HandsetsError("invalid %s" % label)
    return path


def _resolve_home(env: Mapping[str, str] | None = None) -> str:
    """Resolve HOME: fall back strictly when absent; fail closed when present-invalid."""
    source = os.environ if env is None else env
    if "HOME" not in source:
        return _DEFAULT_TERMUX_HOME
    return _validate_abs_path(source["HOME"], label="HOME", allow_trailing_slash=True)


def _safe_stg_path(*parts: str) -> str:
    try:
        home = _resolve_home()
    except HandsetsError:
        return ""
    return os.path.join(home, ".stayturgid", *parts)


def _import_default_port() -> int:
    raw = os.environ.get("STAYTURGID_HANDSETS_PORT")
    if raw is None:
        return _DEFAULT_PORT_NUM
    try:
        return _parse_port_str(raw, label="STAYTURGID_HANDSETS_PORT")
    except HandsetsError:
        return _DEFAULT_PORT_NUM


DEFAULT_PORT = _import_default_port()
REMOTE_JAR = os.environ.get("STAYTURGID_HS_JAR", "/data/local/tmp/hs.jar")
# Prefer deployed copy under ~/.stayturgid/lib when present.
_STG_JAR = _safe_stg_path("lib", "hs.jar")
_IMPORT_STG_JAR = _STG_JAR
NICE = "hsd%d" % DEFAULT_PORT
_PEERS_PATH = _safe_stg_path("peers")
_IMPORT_PEERS_PATH = _PEERS_PATH
# Nested Session() refcounts so inner exit does not kill daemon for outer (L5).
_session_refs: dict[int, int] = {}
_session_lock = threading.Lock()


def _resolve_peers_path() -> str:
    if _PEERS_PATH != _IMPORT_PEERS_PATH:
        return _validate_abs_path(_PEERS_PATH, label="peers path", allow_trailing_slash=False)
    return os.path.join(_resolve_home(), ".stayturgid", "peers")


def _resolve_stg_jar() -> str:
    if _STG_JAR != _IMPORT_STG_JAR:
        return _validate_abs_path(_STG_JAR, label="hs.jar path", allow_trailing_slash=False)
    return os.path.join(_resolve_home(), ".stayturgid", "lib", "hs.jar")


def _open_macos_root_firmlink(dir_fd: int, part: str, dir_flags: int) -> int:
    """Resolve root-owned macOS /var, /tmp, /etc -> private/<part> safely."""
    lst = os.lstat(part, dir_fd=dir_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise HandsetsError("refusing untrusted root symlink")
    target = os.readlink(part, dir_fd=dir_fd)
    if target not in ("private/" + part, "/private/" + part):
        raise HandsetsError("refusing unexpected root symlink target")
    private_fd = os.open("private", dir_flags, dir_fd=dir_fd)
    try:
        pst = os.fstat(private_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0:
            raise HandsetsError("refusing untrusted private directory")
        if (pst.st_mode & 0o022) != 0 and not (pst.st_mode & stat.S_ISVTX):
            raise HandsetsError("refusing writable private directory")
        next_fd = os.open(part, dir_flags, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        nst = os.fstat(next_fd)
        if not stat.S_ISDIR(nst.st_mode) or nst.st_uid != 0:
            raise HandsetsError("refusing untrusted private target directory")
        if (nst.st_mode & 0o022) != 0 and not (nst.st_mode & stat.S_ISVTX):
            raise HandsetsError("refusing writable private target directory")
    except Exception:
        os.close(next_fd)
        raise
    return next_fd


def _open_regular_nofollow(path: str, *, label: str) -> tuple[int, os.stat_result]:
    """Open regular file via dir_fd O_NOFOLLOW walk with guarded macOS idx==0 firmlink support."""
    clean = _validate_abs_path(path, label=label, allow_trailing_slash=False)
    parts = [p for p in clean.split("/") if p]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    dir_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parts[:-1]):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            except OSError as e:
                if sys.platform == "darwin" and idx == 0 and e.errno == errno.ELOOP and part in _MACOS_ROOT_SYMLINKS:
                    next_fd = _open_macos_root_firmlink(dir_fd, part, dir_flags)
                elif e.errno == errno.ELOOP:
                    raise HandsetsError("refusing symlink in %s" % label) from e
                else:
                    raise
            dst = os.fstat(next_fd)
            if not stat.S_ISDIR(dst.st_mode):
                os.close(next_fd)
                raise HandsetsError("non-directory component in %s" % label)
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            leaf_fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise HandsetsError("refusing symlink %s" % label) from e
            raise
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise HandsetsError("%s is not a regular file" % label)
    except Exception:
        os.close(leaf_fd)
        raise
    return leaf_fd, st


def _is_safe_regular_file(path: str) -> bool:
    try:
        fd, _ = _open_regular_nofollow(path, label="file")
    except (HandsetsError, OSError):
        return False
    try:
        return True
    finally:
        os.close(fd)


def _read_bounded_regular_file(path: str, *, max_bytes: int, label: str) -> bytes:
    fd, st = _open_regular_nofollow(path, label=label)
    try:
        if st.st_size > max_bytes:
            raise HandsetsError("%s exceeds max size %d bytes" % (label, max_bytes))
        chunks: list[bytes] = []
        total = 0
        cap = max_bytes + 1
        while total < cap:
            chunk = os.read(fd, min(65536, cap - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise HandsetsError("%s exceeds max size %d bytes" % (label, max_bytes))
        return b"".join(chunks)
    finally:
        os.close(fd)


def _is_hex4(value: str) -> bool:
    if len(value) != 4:
        return False
    for ch in value:
        if ch not in "0123456789abcdefABCDEF":
            return False
    return True


def _scan_json_string(text: str, start: int, n: int, *, label: str) -> int:
    """Scan a JSON string starting right after opening quote; reject lone surrogates & ctls."""
    i = start
    while i < n:
        m = _JSON_STR_SPECIAL_RE.search(text, i)
        if m is None:
            raise HandsetsError("%s has unterminated string" % label)
        pos = m.start()
        ch = m.group(0)
        if ch == '"':
            return pos + 1
        if ch != "\\":
            raise HandsetsError("%s contains unescaped control character" % label)
        if pos + 1 >= n:
            raise HandsetsError("%s has truncated escape" % label)
        esc = text[pos + 1]
        if esc == "u":
            hex_part = text[pos + 2 : pos + 6]
            if not _is_hex4(hex_part):
                raise HandsetsError("%s has invalid unicode escape" % label)
            code = int(hex_part, 16)
            if 0xD800 <= code <= 0xDBFF:
                if text[pos + 6 : pos + 8] != "\\u":
                    raise HandsetsError("%s contains lone high surrogate" % label)
                low_hex = text[pos + 8 : pos + 12]
                if not _is_hex4(low_hex):
                    raise HandsetsError("%s has invalid low surrogate escape" % label)
                low_code = int(low_hex, 16)
                if not (0xDC00 <= low_code <= 0xDFFF):
                    raise HandsetsError("%s contains unpaired high surrogate" % label)
                i = pos + 12
                continue
            if 0xDC00 <= code <= 0xDFFF:
                raise HandsetsError("%s contains lone low surrogate" % label)
            i = pos + 6
            continue
        if esc in '"\\/bfnrt':
            i = pos + 2
            continue
        raise HandsetsError("%s has invalid escape sequence" % label)
    raise HandsetsError("%s has unterminated string" % label)


def _prescan_json(text: str, *, max_depth: int, max_nodes: int, max_digits: int, label: str) -> None:
    """Single-pass O(N) pre-parse validator for JSON depth, nodes, digits, constants, and surrogates."""
    n = len(text)
    depth = 0
    nodes = 0
    i = 0
    while i < n:
        ch = text[i]
        if ch in " \t\r\n,:":
            i += 1
            continue
        if ch == "{" or ch == "[":
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise HandsetsError("%s exceeds max JSON depth %d" % (label, max_depth))
            if nodes > max_nodes:
                raise HandsetsError("%s exceeds max JSON nodes %d" % (label, max_nodes))
            i += 1
            continue
        if ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                raise HandsetsError("%s has unmatched closing bracket" % label)
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise HandsetsError("%s exceeds max JSON nodes %d" % (label, max_nodes))
            i = _scan_json_string(text, i + 1, n, label=label)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            m = _JSON_NUM_RE.match(text, i)
            if m is None:
                raise HandsetsError("%s has invalid JSON number" % label)
            tok = m.group(0)
            exp_pos = tok.find("e")
            if exp_pos == -1:
                exp_pos = tok.find("E")
            if exp_pos != -1:
                exp_digits = tok[exp_pos + 1 :]
                if exp_digits.startswith("+") or exp_digits.startswith("-"):
                    exp_digits = exp_digits[1:]
                if len(exp_digits) > _MAX_JSON_EXP_DIGITS:
                    raise HandsetsError("%s has oversized JSON exponent" % label)
                mantissa = tok[:exp_pos]
            else:
                mantissa = tok
            sig_digits = sum(1 for c in mantissa if "0" <= c <= "9")
            if sig_digits > max_digits:
                raise HandsetsError("%s exceeds max JSON digit count %d" % (label, max_digits))
            nodes += 1
            if nodes > max_nodes:
                raise HandsetsError("%s exceeds max JSON nodes %d" % (label, max_nodes))
            i = m.end()
            continue
        m = _JSON_WORD_RE.match(text, i)
        if m is not None:
            word = m.group(0)
            if word not in ("true", "false", "null"):
                raise HandsetsError("%s contains disallowed JSON constant" % label)
            nodes += 1
            if nodes > max_nodes:
                raise HandsetsError("%s exceeds max JSON nodes %d" % (label, max_nodes))
            i = m.end()
            continue
        raise HandsetsError("%s contains invalid JSON token" % label)
    if depth != 0:
        raise HandsetsError("%s has unclosed JSON container" % label)


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if type(k) is not str:
            raise HandsetsError("JSON key must be str")
        if k in obj:
            raise HandsetsError("duplicate JSON key")
        obj[k] = v
    return obj


def _reject_json_constant(token: str) -> Any:
    raise HandsetsError("non-finite JSON constant %s" % _sanitize_error(token))


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise HandsetsError("non-finite JSON float")
    return val


def _parse_bounded_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_JSON_INT_DIGITS:
        raise HandsetsError("JSON integer exceeds digit cap")
    return int(token)


def _strict_json_loads(
    raw: bytes | str,
    *,
    max_bytes: int,
    max_depth: int,
    max_nodes: int,
    label: str,
) -> dict[str, Any]:
    if type(raw) is bytes:
        if len(raw) > max_bytes:
            raise HandsetsError("%s exceeds max size %d bytes" % (label, max_bytes))
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            raise HandsetsError("%s invalid UTF-8: %s" % (label, _sanitize_error(str(e)))) from e
    elif type(raw) is str:
        if len(raw) > max_bytes:
            raise HandsetsError("%s exceeds max size %d bytes" % (label, max_bytes))
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as e:
            raise HandsetsError("%s contains invalid surrogate: %s" % (label, _sanitize_error(str(e)))) from e
        if len(encoded) > max_bytes:
            raise HandsetsError("%s exceeds max size %d bytes" % (label, max_bytes))
        text = raw
    else:
        raise HandsetsError("%s must be bytes or str" % label)
    text = text.strip(" \t\r\n")
    if not text:
        raise HandsetsError("%s is empty" % label)
    _prescan_json(text, max_depth=max_depth, max_nodes=max_nodes, max_digits=_MAX_JSON_INT_DIGITS, label=label)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_dup_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except HandsetsError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as e:
        raise HandsetsError("%s not valid JSON: %s" % (label, _sanitize_error(str(e)))) from e
    if type(parsed) is not dict:
        raise HandsetsError("%s root must be a JSON object" % label)
    return parsed


def _no_local_adb() -> bool:
    if os.environ.get("STAYTURGID_NO_LOCAL_ADB") == "1":
        return True
    return not sh.privileged_shell_expected()


def _peer_bootstrap_enabled() -> bool:
    if not _no_local_adb() or os.environ.get("STAYTURGID_PEER_BOOTSTRAP", "1") == "0":
        return False
    try:
        peers_path = _resolve_peers_path()
    except HandsetsError:
        return False
    return _is_safe_regular_file(peers_path)


def enabled() -> bool:
    if os.environ.get("STAYTURGID_HANDSETS", "1") == "0":
        return False
    if _no_local_adb() and not _peer_bootstrap_enabled():
        return False
    return True


def jar_path() -> str | None:
    candidates: list[str] = []
    try:
        candidates.append(_resolve_stg_jar())
    except HandsetsError:
        pass
    try:
        candidates.append(_validate_abs_path(REMOTE_JAR, label="REMOTE_JAR", allow_trailing_slash=False))
    except HandsetsError:
        pass
    for path in candidates:
        if _is_safe_regular_file(path):
            return path
    return None


def available() -> bool:
    if not enabled():
        return False
    if _peer_bootstrap_enabled():
        return True
    return jar_path() is not None


def _validate_adb_serial(serial: Any) -> str:
    if type(serial) is not str or not serial or len(serial) > _MAX_ADB_SERIAL_LEN:
        raise HandsetsError("invalid adb serial")
    if serial.startswith("-") or _has_ctl(serial) or any(ch.isspace() for ch in serial):
        raise HandsetsError("invalid adb serial")
    return serial


def _validate_adb_arg(arg: Any) -> str:
    if type(arg) is not str or not arg or len(arg) > _MAX_CMD_BYTES:
        raise HandsetsError("invalid adb argument")
    if arg.startswith("-") or _has_ctl(arg):
        raise HandsetsError("invalid adb argument")
    return arg


def _bound_process_result(
    r: subprocess.CompletedProcess[str],
) -> subprocess.CompletedProcess[str]:
    out = r.stdout if type(r.stdout) is str else ""
    err = r.stderr if type(r.stderr) is str else ""
    safe_out = _sanitize_error(out[:_MAX_SUBPROCESS_OUTPUT_CHARS], max_chars=_MAX_SUBPROCESS_OUTPUT_CHARS)
    safe_err = _sanitize_error(err[:_MAX_SUBPROCESS_OUTPUT_CHARS], max_chars=_MAX_SUBPROCESS_OUTPUT_CHARS)
    return subprocess.CompletedProcess(r.args, r.returncode, stdout=safe_out, stderr=safe_err)


def _adb(*args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    if not args:
        raise HandsetsError("adb shell requires at least one argument")
    validated_args = [_validate_adb_arg(a) for a in args]
    bounded_timeout = _validate_timeout(timeout)
    serial = _validate_adb_serial(sh.SERIAL)
    sh.connect()
    try:
        r = subprocess.run(
            ["adb", "-s", serial, "shell", *validated_args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=bounded_timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HandsetsError("adb shell failed: %s" % _sanitize_error(str(e))) from e
    return _bound_process_result(r)


def _ensure_jar_on_device() -> str:
    """Place hs.jar where shell UID can load it (Termux home is not readable)."""
    src = jar_path()
    if not src:
        raise HandsetsError("hs.jar not found (deploy ~/.stayturgid/lib/hs.jar)")
    src = _validate_abs_path(src, label="hs.jar", allow_trailing_slash=False)
    remote = _validate_abs_path(REMOTE_JAR, label="REMOTE_JAR", allow_trailing_slash=False)
    if src.startswith("-") or remote.startswith("-"):
        raise HandsetsError("invalid jar path")
    fd, _ = _open_regular_nofollow(src, label="hs.jar")
    os.close(fd)
    serial = _validate_adb_serial(sh.SERIAL)
    sh.connect()
    # Always push — shell cannot read /data/data/com.termux/… even if jar is there.
    try:
        r = subprocess.run(
            ["adb", "-s", serial, "push", src, remote],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60.0,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HandsetsError("adb push hs.jar failed: %s" % _sanitize_error(str(e))) from e
    bounded = _bound_process_result(r)
    if bounded.returncode != 0:
        detail = (bounded.stderr or bounded.stdout or "").strip()
        raise HandsetsError("adb push hs.jar failed: %s" % _sanitize_error(detail))
    return remote


def _validate_cmd(cmd: Any) -> bytes:
    if type(cmd) is not str:
        raise HandsetsError("command must be str")
    if not cmd:
        raise HandsetsError("command must not be empty")
    if _has_ctl(cmd):
        raise HandsetsError("command contains control characters")
    if len(cmd) > _MAX_CMD_BYTES:
        raise HandsetsError("command exceeds max size")
    try:
        body = cmd.encode("ascii", errors="strict")
    except UnicodeEncodeError as e:
        raise HandsetsError("command must be ASCII: %s" % _sanitize_error(str(e))) from e
    if len(body) > _MAX_CMD_BYTES:
        raise HandsetsError("command exceeds max size")
    return body


def _frame(cmd: str) -> bytes:
    body = _validate_cmd(cmd)
    return struct.pack(">I", len(body)) + body


def _recv_exact(
    sock: socket.socket,
    n: int,
    deadline: float | None = None,
    max_wait: float | None = None,
) -> bytes:
    if type(n) is not int or n < 0 or n > _MAX_FRAME_BYTES:
        raise HandsetsError("invalid frame read length")
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        if deadline is not None:
            time_left = deadline - time.monotonic()
            if time_left <= 0:
                raise HandsetsError("wire read timed out")
            wait = time_left if max_wait is None else min(max_wait, time_left)
            if wait <= 0:
                raise HandsetsError("wire read timed out")
            sock.settimeout(wait)
        chunk = sock.recv(min(65536, remaining))
        if not chunk:
            raise ConnectionError("eof")
        if len(chunk) > remaining:
            raise HandsetsError("socket returned excess bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def call(cmd: str, *, port: int = DEFAULT_PORT, timeout: float = 8.0) -> bytes:
    """Send one wire command; return concatenated response body frames."""
    valid_port = _validate_port(port)
    valid_timeout = _validate_timeout(timeout)
    payload = _frame(cmd)
    try:
        sock = socket.create_connection(("127.0.0.1", valid_port), timeout=valid_timeout)
    except OSError as e:
        raise HandsetsError("connect failed: %s" % _sanitize_error(str(e))) from e
    try:
        sock.settimeout(valid_timeout)
        sock.sendall(payload)
        parts: list[bytes] = []
        total_bytes = 0
        deadline = time.monotonic() + valid_timeout
        body_cap = min(2.0, valid_timeout)
        read_cap = body_cap
        sock.settimeout(read_cap)
        try:
            while True:
                hdr = _recv_exact(sock, 4, deadline, max_wait=read_cap)
                (n,) = struct.unpack(">I", hdr)
                if n == 0:
                    break
                if n > _MAX_FRAME_BYTES or total_bytes + n > _MAX_FRAME_BYTES:
                    raise HandsetsError("bad frame length %d" % n)
                parts.append(_recv_exact(sock, n, deadline, max_wait=body_cap))
                total_bytes += n
                if time.monotonic() >= deadline:
                    break
                # Single-frame replies (ping) omit EOS — stop after short idle.
                read_cap = min(0.2, valid_timeout)
        except TimeoutError:
            pass
        body = b"".join(parts)
        if body.startswith(b"ERR:"):
            raise HandsetsError(_sanitize_error(body.decode("utf-8", errors="replace")))
        return body
    except HandsetsError:
        raise
    except (OSError, UnicodeError) as e:
        raise HandsetsError("wire call failed: %s" % _sanitize_error(str(e))) from e
    finally:
        try:
            sock.close()
        except OSError:
            pass


def ping(port: int = DEFAULT_PORT) -> bool:
    try:
        return call("ping", port=port, timeout=3) == b"pong"
    except (HandsetsError, OSError, UnicodeError):
        return False


def _read_peers_config(path: str) -> dict[str, Any]:
    raw = _read_bounded_regular_file(path, max_bytes=_MAX_PEERS_BYTES, label="peers file")
    return _strict_json_loads(
        raw,
        max_bytes=_MAX_PEERS_BYTES,
        max_depth=_MAX_PEERS_JSON_DEPTH,
        max_nodes=_MAX_PEERS_JSON_NODES,
        label="peers file",
    )


def _default_port() -> int:
    if "STAYTURGID_HANDSETS_PORT" in os.environ:
        return _parse_port_str(os.environ["STAYTURGID_HANDSETS_PORT"], label="STAYTURGID_HANDSETS_PORT")
    if _peer_bootstrap_enabled():
        peers_path = _resolve_peers_path()
        try:
            cfg = _read_peers_config(peers_path)
        except FileNotFoundError:
            return _DEFAULT_PORT_NUM
        port_val = cfg.get("handsets_port")
        if port_val is None:
            return _DEFAULT_PORT_NUM
        return _validate_port(port_val)
    return _validate_port(DEFAULT_PORT)


def _start_via_peer(port: int) -> None:
    valid_port = _validate_port(port)
    try:
        import stayturgid_peer_bootstrap as peer
    except ImportError as e:
        raise HandsetsError("peer bootstrap module missing: %s" % _sanitize_error(str(e))) from e
    ok, detail = peer.bootstrap_handsets(port=valid_port)
    safe_detail = _sanitize_error(detail)
    if not ok:
        raise HandsetsError("peer Handsets start failed: %s" % safe_detail)
    if not ping(valid_port):
        raise HandsetsError("peer reported OK but wire ping failed on :%d (%s)" % (valid_port, safe_detail))


def start(port: int | None = None) -> None:
    valid_port = _default_port() if port is None else _validate_port(port)
    if ping(valid_port):
        return
    if _peer_bootstrap_enabled():
        _start_via_peer(valid_port)
        return
    jar = _ensure_jar_on_device()
    nice = NICE if valid_port == DEFAULT_PORT else "hsd%d" % valid_port
    q_nice = shlex.quote(nice)
    _adb(
        "pkill -f %s 2>/dev/null; pkill -f 'dev.handsets.daemon.Main --port=%d' 2>/dev/null; true"
        % (q_nice, valid_port),
        timeout=15,
    )
    time.sleep(0.3)
    nice = "hsd%d" % valid_port
    log_path = "/data/local/tmp/%s.log" % nice
    start_cmd = (
        "CLASSPATH=%s nohup app_process /system/bin --nice-name=%s "
        "dev.handsets.daemon.Main --port=%d >%s 2>&1 &"
        % (shlex.quote(jar), shlex.quote(nice), valid_port, shlex.quote(log_path))
    )
    _adb(start_cmd, timeout=15)
    deadline = time.time() + 12
    while time.time() < deadline:
        if ping(valid_port):
            return
        time.sleep(0.35)
    log = _adb("tail -n 20 %s" % shlex.quote(log_path), timeout=10)
    raise HandsetsError(
        "Handsets daemon not ready on :%d — %s" % (valid_port, _sanitize_error((log.stdout or "").strip()))
    )


def stop(port: int | None = None) -> None:
    valid_port = _default_port() if port is None else _validate_port(port)
    if _peer_bootstrap_enabled():
        # Daemon was started by a peer; we cannot pkill via local adb.
        # Best-effort: ignore (next start is idempotent via ping).
        return
    nice = "hsd%d" % valid_port
    _adb(
        "pkill -f %s 2>/dev/null; pkill -f 'dev.handsets.daemon.Main --port=%d' 2>/dev/null; true"
        % (shlex.quote(nice), valid_port),
        timeout=15,
    )


def _node_str(node: dict[str, Any], field: str) -> str:
    val = node.get(field)
    return val if type(val) is str else ""


class Session:
    """Context manager: daemon up for the duration of on-device UI work.

    Nested sessions on the same port share one daemon via a process-local
    refcount. Only the last exit calls ``stop()`` (unless
    ``STAYTURGID_HANDSETS_KEEP=1``).
    """

    def __init__(self, port: int | None = None):
        self.port = _validate_port(port) if port is not None else _default_port()
        self.active = False
        self._ref_held = False

    def __enter__(self) -> "Session":
        self.port = _validate_port(self.port)
        if not available():
            raise HandsetsError("Handsets unavailable on this host")
        with _session_lock:
            n = _session_refs.get(self.port, 0)
            if n == 0:
                start(self.port)
            _session_refs[self.port] = n + 1
            self._ref_held = True
        self.active = True
        how = "peer" if _peer_bootstrap_enabled() else "local-adb"
        print("UI driver: Handsets wire on port %d (Termux/%s)" % (self.port, how))
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.active = False
        if not self._ref_held:
            return None
        self._ref_held = False
        try:
            with _session_lock:
                n = _session_refs.get(self.port, 1) - 1
                if n <= 0:
                    _session_refs.pop(self.port, None)
                    keep = os.environ.get("STAYTURGID_HANDSETS_KEEP", "").strip().lower()
                    if keep not in ("1", "true", "yes", "on"):
                        stop(self.port)
                else:
                    _session_refs[self.port] = n
        except Exception:
            pass
        return None

    def call(self, cmd: str, timeout: float = 8.0) -> bytes:
        if not self.active:
            raise HandsetsError("session not active")
        return call(cmd, port=self.port, timeout=timeout)

    def dump(self) -> dict[str, Any]:
        raw = self.call("dump_active", timeout=10)
        if type(raw) is not bytes:
            raise HandsetsError("dump_active returned non-bytes")
        if len(raw) > _MAX_DUMP_BYTES:
            raise HandsetsError("dump_active exceeds max size %d bytes" % _MAX_DUMP_BYTES)
        if not raw or not raw.strip():
            # Occasional empty frame after app switch — one retry.
            time.sleep(0.3)
            raw = self.call("dump_active", timeout=10)
            if type(raw) is not bytes:
                raise HandsetsError("dump_active returned non-bytes")
            if len(raw) > _MAX_DUMP_BYTES:
                raise HandsetsError("dump_active exceeds max size %d bytes" % _MAX_DUMP_BYTES)
        if not raw.strip():
            raise HandsetsError("dump_active returned empty")
        return _strict_json_loads(
            raw,
            max_bytes=_MAX_DUMP_BYTES,
            max_depth=_MAX_DUMP_JSON_DEPTH,
            max_nodes=_MAX_DUMP_JSON_NODES,
            label="dump_active",
        )

    @staticmethod
    def _iter_nodes(root: Any) -> list[dict[str, Any]]:
        """Iteratively walk UI node dicts with explicit stack, depth cap, and node cap."""
        if type(root) is not dict:
            return []
        nodes: list[dict[str, Any]] = []
        stack: list[tuple[dict[str, Any], int]] = [(root, 0)]
        while stack:
            cur, depth = stack.pop()
            if depth > _MAX_WALK_DEPTH:
                raise HandsetsError("UI tree depth exceeds %d" % _MAX_WALK_DEPTH)
            if len(nodes) >= _MAX_WALK_NODES:
                raise HandsetsError("UI tree node count exceeds %d" % _MAX_WALK_NODES)
            nodes.append(cur)
            children = cur.get("children")
            if type(children) is list and children:
                next_depth = depth + 1
                if next_depth > _MAX_WALK_DEPTH:
                    raise HandsetsError("UI tree depth exceeds %d" % _MAX_WALK_DEPTH)
                if len(stack) + len(children) > _MAX_WALK_NODES:
                    raise HandsetsError("UI tree node count exceeds %d" % _MAX_WALK_NODES)
                for idx in range(len(children) - 1, -1, -1):
                    ch = children[idx]
                    if type(ch) is dict:
                        stack.append((ch, next_depth))
        return nodes

    def dump_text(self) -> str:
        """Flatten dump to a searchable string (labels, descs, resource-ids)."""
        data = self.dump()
        if type(data) is not dict:
            raise HandsetsError("dump_active root must be a JSON object")
        root = data.get("root")
        if type(root) is not dict:
            root = data
        parts: list[str] = []
        for n in self._iter_nodes(root):
            for key in ("text", "desc", "rid"):
                val = n.get(key)
                if type(val) is str and val:
                    parts.append(val)
                elif type(val) is int or type(val) is float:
                    parts.append(str(val))
        return "\n".join(parts)

    def contains(self, *needles: str) -> bool:
        blob = self.dump_text()
        return any(n in blob for n in needles if type(n) is str)

    def _walk_nodes(self, data: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        payload = self.dump() if data is None else data
        if type(payload) is not dict:
            raise HandsetsError("UI dump must be a dict")
        root = payload.get("root")
        if type(root) is not dict:
            root = payload
        return self._iter_nodes(root)

    @staticmethod
    def _center(node: dict[str, Any]) -> tuple[int, int] | None:
        if type(node) is not dict:
            return None
        b = node.get("bounds")
        if (type(b) is not list and type(b) is not tuple) or len(b) != 4:
            return None
        x1, y1, x2, y2 = b
        if type(x1) is not int or type(y1) is not int or type(x2) is not int or type(y2) is not int:
            return None
        return (x1 + x2) // 2, (y1 + y2) // 2

    @staticmethod
    def _checked(node: dict[str, Any]) -> bool:
        if type(node) is not dict:
            return False
        # Handsets flags: capital K means checked (e.g. ckKfev vs ckfev).
        flags = node.get("flags")
        if type(flags) is str and "K" in flags:
            return True
        return node.get("checked") is True

    def find_text_node(self, text: str, data: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if type(text) is not str:
            raise HandsetsError("text must be str")
        for n in self._walk_nodes(data):
            nt = _node_str(n, "text")
            nd = _node_str(n, "desc")
            if nt == text or nd == text:
                return n
            if text in nt or text in nd:
                return n
        return None

    def find_rid_node(self, rid: str, data: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if type(rid) is not str:
            raise HandsetsError("rid must be str")
        for n in self._walk_nodes(data):
            if _node_str(n, "rid") == rid:
                return n
        return None

    def find_desc_node(self, desc: str, data: dict[str, Any] | None = None) -> dict[str, Any] | None:
        if type(desc) is not str:
            raise HandsetsError("desc must be str")
        for n in self._walk_nodes(data):
            nd = _node_str(n, "desc")
            if nd == desc or desc in nd:
                return n
        return None

    def center_for(self, attr: str, value: str) -> tuple[int, int] | None:
        """Locate a node by text / content-desc / resource-id and return center."""
        if type(attr) is not str or type(value) is not str:
            return None
        node = None
        if attr in ("text",):
            node = self.find_text_node(value)
        elif attr in ("content-desc", "desc"):
            node = self.find_desc_node(value)
        elif attr in ("resource-id", "rid"):
            node = self.find_rid_node(value)
        else:
            return None
        return self._center(node) if node else None

    def find_text(self, text: str) -> bool:
        return self.find_text_node(text) is not None

    def tap_xy(self, x: int, y: int) -> None:
        if type(x) is not int or x < 0:
            raise HandsetsError("x must be a non-negative int")
        if type(y) is not int or y < 0:
            raise HandsetsError("y must be a non-negative int")
        self.call("tap x=%d y=%d" % (x, y))

    def tap_text(self, text: str) -> bool:
        node = self.find_text_node(text)
        if not node:
            return False
        pt = self._center(node)
        if not pt:
            return False
        self.tap_xy(*pt)
        return True

    def tap_desc(self, desc: str) -> bool:
        node = self.find_desc_node(desc)
        if not node:
            return False
        pt = self._center(node)
        if not pt:
            return False
        self.tap_xy(*pt)
        return True

    def tap_rid(self, rid: str) -> bool:
        node = self.find_rid_node(rid)
        if not node:
            return False
        pt = self._center(node)
        if not pt:
            return False
        self.tap_xy(*pt)
        return True

    def tap_any_text(self, *labels: str) -> str | None:
        data = self.dump()
        for label in labels:
            node = self.find_text_node(label, data)
            if node:
                pt = self._center(node)
                if pt:
                    self.tap_xy(*pt)
                    return label
        return None

    def switch_near_label(self, label: str, timeout_ms: int | None = None) -> tuple[bool, bool]:
        """Return (checked, found) for Switch nearest to label text."""
        if type(label) is not str:
            raise HandsetsError("label must be str")
        if timeout_ms is not None:
            _validate_timeout_ms(timeout_ms)
        data = self.dump()
        nodes = self._walk_nodes(data)
        label_node = None
        for n in nodes:
            if _node_str(n, "text") == label:
                label_node = n
                break
        if not label_node:
            return False, False
        lb = label_node.get("bounds")
        if (type(lb) is list or type(lb) is tuple) and len(lb) == 4 and type(lb[1]) is int and type(lb[3]) is int:
            ly = (lb[1] + lb[3]) // 2
        else:
            ly = 0
        best: tuple[int, dict[str, Any]] | None = None
        for n in nodes:
            if "Switch" not in _node_str(n, "cls"):
                continue
            pt = self._center(n)
            if not pt:
                continue
            dy = abs(pt[1] - ly)
            if best is None or dy < best[0]:
                best = (dy, n)
        if best is None:
            return False, True  # label found, no switch
        return self._checked(best[1]), True

    def tap_switch_for_label(self, label: str) -> bool:
        if type(label) is not str:
            raise HandsetsError("label must be str")
        data = self.dump()
        nodes = self._walk_nodes(data)
        label_node = None
        for n in nodes:
            if _node_str(n, "text") == label:
                label_node = n
                break
        if not label_node:
            return False
        lb = label_node.get("bounds")
        if (type(lb) is list or type(lb) is tuple) and len(lb) == 4 and type(lb[1]) is int and type(lb[3]) is int:
            ly = (lb[1] + lb[3]) // 2
        else:
            ly = 0
        best: tuple[int, tuple[int, int]] | None = None
        for n in nodes:
            if "Switch" not in _node_str(n, "cls"):
                continue
            pt = self._center(n)
            if not pt:
                continue
            dy = abs(pt[1] - ly)
            if best is None or dy < best[0]:
                best = (dy, pt)
        if best is None:
            return self.tap_text(label)
        self.tap_xy(*best[1])
        return True

    def swipe(self, direction: str, dur_ms: int = 400) -> None:
        if type(direction) is not str or direction not in _ALLOWED_SWIPE_DIRECTIONS:
            raise HandsetsError("invalid swipe direction")
        if type(dur_ms) is not int or dur_ms < 1 or dur_ms > _MAX_DUR_MS:
            raise HandsetsError("dur_ms must be an int in 1..%d" % _MAX_DUR_MS)
        self.call("swipe_dir %s dur=%d" % (direction, dur_ms))

    def key(self, name: str) -> None:
        if type(name) is not str or _KEY_NAME_RE.fullmatch(name) is None:
            raise HandsetsError("invalid key name")
        self.call("key %s" % name)


@contextmanager
def try_session(port: int | None = None) -> Iterator["Session | None"]:
    """Yield an active Session, or None if Handsets cannot start."""
    if not available():
        yield None
        return
    try:
        session = Session(port=port)
        session.__enter__()
    except HandsetsError as e:
        sys.stderr.write("WARN: Handsets unavailable (%s) — raw dump fallback\n" % _sanitize_error(str(e)))
        yield None
        return
    try:
        yield session
    finally:
        if session.active:
            session.__exit__(None, None, None)


def _parse_bench_count(raw: str) -> int:
    if not raw or len(raw) > 4 or not raw.isascii() or not raw.isdigit() or raw.startswith("0"):
        raise HandsetsError("bench count must be an int in 1..%d" % _MAX_BENCH_N)
    n = int(raw)
    if n < 1 or n > _MAX_BENCH_N:
        raise HandsetsError("bench count must be an int in 1..%d" % _MAX_BENCH_N)
    return n


def main(argv: list[str] | tuple[str, ...] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    if type(raw_argv) is not list and type(raw_argv) is not tuple:
        sys.stderr.write("usage: stayturgid_handsets.py ping|start|stop|dump|bench\n")
        return 2
    args = list(raw_argv)
    if any(type(a) is not str or _has_ctl(a) for a in args):
        sys.stderr.write("ERROR: invalid CLI argument\n")
        return 2
    if not args or args[0] in ("-h", "--help"):
        sys.stderr.write("usage: stayturgid_handsets.py ping|start|stop|dump|bench\n")
        return 2
    cmd = args[0]
    try:
        if cmd == "ping":
            if len(args) != 1:
                sys.stderr.write("usage: stayturgid_handsets.py ping\n")
                return 2
            if not available():
                print("unavailable")
                return 1
            port = _default_port()
            start(port)
            ok = ping(port)
            if not _peer_bootstrap_enabled():
                stop(port)
            print("pong" if ok else "fail")
            return 0 if ok else 1
        if cmd == "start":
            if len(args) != 1:
                sys.stderr.write("usage: stayturgid_handsets.py start\n")
                return 2
            port = _default_port()
            start(port)
            print("started port=%d" % port)
            return 0
        if cmd == "stop":
            if len(args) != 1:
                sys.stderr.write("usage: stayturgid_handsets.py stop\n")
                return 2
            stop()
            print("stopped")
            return 0
        if cmd == "dump":
            if len(args) != 1:
                sys.stderr.write("usage: stayturgid_handsets.py dump\n")
                return 2
            with Session() as hs:
                print(hs.dump_text()[:2000])
            return 0
        if cmd == "bench":
            if len(args) > 2:
                sys.stderr.write("usage: stayturgid_handsets.py bench [N]\n")
                return 2
            if len(args) == 2:
                try:
                    n = _parse_bench_count(args[1])
                except HandsetsError as e:
                    sys.stderr.write("ERROR: %s\n" % _sanitize_error(str(e)))
                    return 2
            else:
                n = 8
            with Session() as hs:
                times = []
                for _ in range(n):
                    t0 = time.perf_counter()
                    hs.dump()
                    times.append((time.perf_counter() - t0) * 1000)
                times.sort()
                print(
                    "dump_active n=%d p50=%.0f avg=%.0f max=%.0f"
                    % (n, times[len(times) // 2], sum(times) / len(times), max(times))
                )
            # raw dump compare
            times = []
            for _ in range(n):
                t0 = time.perf_counter()
                sh.shell("uiautomator", "dump", "/sdcard/hs_bench.xml")
                sh.shell("cat", "/sdcard/hs_bench.xml")
                times.append((time.perf_counter() - t0) * 1000)
            times.sort()
            print(
                "uiautomator dump n=%d p50=%.0f avg=%.0f max=%.0f"
                % (n, times[len(times) // 2], sum(times) / len(times), max(times))
            )
            return 0
        sys.stderr.write("unknown command %s\n" % _sanitize_error(cmd))
        return 2
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130
    except (HandsetsError, OSError, UnicodeError) as e:
        sys.stderr.write("ERROR: %s\n" % _sanitize_error(str(e)))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
