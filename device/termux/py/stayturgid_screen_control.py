#!/usr/bin/env python3
"""On-device ScreenControlSession (Termux → localhost:5555).

Same policy as control/lib/screen_control.py, but presence is a local
subprocess and adb is always localhost:5555. Fail closed when presence
script is missing (rc 127). Portrait lock is a standing baseline, not
restored on session exit — see the docstring in control/lib/screen_control.py
for why.
"""

from __future__ import annotations

import errno
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from typing import Any, Literal

import stayturgid_shell as sh

sh.ensure_lib_path()
try:
    import ui_clearance as uc
except ImportError:
    from shared import ui_clearance as uc

INVERSION_KEY = "accessibility_display_inversion_enabled"
ADB_KEYBOARD = "com.github.uiautomator/.AdbKeyboard"
_DEFAULT_PRESENCE_PY = os.path.join(sh.STG, "bin", "stayturgid_agent_presence.py")
_DEFAULT_PRESENCE_SH = os.path.join(sh.STG, "bin", "agent-presence.sh")
PRESENCE_PY = _DEFAULT_PRESENCE_PY
PRESENCE_SH = _DEFAULT_PRESENCE_SH
HOLD_KEEPALIVE_SEC = 45
# Match control/lib/screen_control.py — natural portrait for UI automation.
PORTRAIT_USER_ROTATION = 0
_ROTATION_KEYS = ("accelerometer_rotation", "user_rotation")

_MAX_TIMEOUT_SEC = 3600.0
_MAX_PATH_LEN = 4096
_MAX_LABEL_LEN = 128
_MAX_AGENT_LEN = 64
_MAX_COMPONENT_LEN = 300
_MAX_SHELL_ARGS = 64
_MAX_SHELL_ARG_LEN = 4096
_MAX_COORD = 100_000
_MAX_DUMPSYS_CHARS = 2 * 1024 * 1024
_MAX_DUMPSYS_LINE_CHARS = 65_536
_MAX_SUBPROCESS_OUTPUT_BYTES = 64 * 1024
_MAX_SANITIZE_INPUT_CHARS = 256 * 1024
_MAX_DIAG_LEN = 512
_MAX_PEM_LABEL_LEN = 128

_FOCUS_MARKERS = (
    "mCurrentFocus",
    "mFocusedApp",
    "mResumedActivity",
    "topResumedActivity",
)
_FOCUS_COMPONENT_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-/])([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)"
    r"/(\.?[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*(?:\$[A-Za-z0-9_]+)*)"
    r"(?=$|[\s}\],])"
)
_ANDROID_PKG_RE = re.compile(r"\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+\Z")
_PARSED_CLS_RE = re.compile(r"\A\.?[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*(?:\$[A-Za-z0-9_]+)*\Z")
_SHELL_COMPONENT_RE = re.compile(r"\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+/\.?[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*\Z")
_SAFE_NON_COMPONENT_RE = re.compile(r"\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*\Z")
_LABEL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*\Z")
_AGENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

_CONTROL_OR_NUL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SHELL_META_RE = re.compile(r"[\x00-\x1f\x7f-\x9f;|&$`<>(){}\[\]!*?~\\'\"]")
_ANSI_OR_CTRL_START_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_PKG_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.")
_CLS_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.$")
_COMPONENT_LEFT_DELIMS = frozenset(" \t=:{[(,")
_COMPONENT_RIGHT_DELIMS = frozenset(" \t\r\n}],")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_ASCII_ALPHA = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_URL_STOP_CHARS = frozenset(" \t\r\n\"'<>")
_BARE_STOP_CHARS = _URL_STOP_CHARS | frozenset(")]},")
_BARE_STOP_RE = re.compile(r"[ \t\r\n\"'<>)\]},]")
_URL_DELIM_CHARS = frozenset("/\\?#")
_ASCII_DIGITS = frozenset("0123456789")
_IPV6_HOST_CHARS = frozenset("0123456789abcdefABCDEF:.")
_DOUBLE_SLASH_PREFIXES = ("//", "\\\\", "/\\", "\\/")
_PCT_SCHEME_PREFIX_CODES = frozenset({"20", "23", "2c", "2f", "3b", "3d", "3f"})
_MAX_PCT_DECODE_PASSES = 4
_PCT_KEEP_ENCODED_CHARS = frozenset(" \"'<>")
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")


def _build_pct_hex_tables() -> tuple[dict[str, str], dict[str, str]]:
    all_map: dict[str, str] = {}
    safe_map: dict[str, str] = {}
    for code in range(128):
        ch = chr(code)
        hx = f"{code:02x}"
        is_safe = code >= 0x20 and code != 0x7F and ch not in _PCT_KEEP_ENCODED_CHARS
        for c0 in (hx[0], hx[0].upper()):
            for c1 in (hx[1], hx[1].upper()):
                tok = "%" + c0 + c1
                all_map[tok] = ch
                if is_safe:
                    safe_map[tok] = ch
    return all_map, safe_map


_PCT_HEX_ALL, _PCT_HEX_SAFE = _build_pct_hex_tables()
_BARE_DELIM_RE = re.compile(r"[#?;]|%(?:25)?(?:23|3[fb])")

_INPUT_EVENTS = frozenset(
    {
        "tap",
        "swipe",
        "draganddrop",
        "text",
        "keyevent",
        "roll",
        "motionevent",
        "press",
    }
)
_ALLOWED_PRESENCE_ACTIONS = frozenset(
    {
        "on",
        "off",
        "gate",
        "request-screen",
        "stop-requested",
        "guard",
        "status",
        "resume",
        "clear-pause",
    }
)
_LAUNCHER_OR_IDLE_PKGS = frozenset(
    {
        "com.sec.android.app.launcher",
        "com.google.android.apps.nexuslauncher",
        "com.android.launcher3",
        "com.android.systemui",
        "com.samsung.android.app.aodservice",
        "com.amazon.firelauncher",
        "com.amazon.alerter",
    }
)

_PEM_BEGIN_LOWER = ("-----" + "begin ").lower()
_PEM_END_LOWER = ("-----" + "end ").lower()
_PEM_TAIL = "-----"
_PEM_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-")

_SENSITIVE_PARAM_KEYS = frozenset(
    {
        "access_token",
        "access-token",
        "accesstoken",
        "api_key",
        "api-key",
        "apikey",
        "auth",
        "authorization",
        "client_secret",
        "client-secret",
        "code",
        "cookie",
        "credential",
        "credentials",
        "id_token",
        "id-token",
        "idtoken",
        "jsessionid",
        "jwt",
        "key",
        "nonce",
        "passwd",
        "password",
        "private_key",
        "private-key",
        "pwd",
        "refresh_token",
        "refresh-token",
        "refreshtoken",
        "sas",
        "secret",
        "session",
        "session_id",
        "session-id",
        "sessionid",
        "sig",
        "signature",
        "state",
        "token",
        "x-amz-security-token",
        "x-amz-signature",
        "x-api-key",
        "x-auth-token",
        "x-goog-signature",
    }
)


def _strip_ansi_and_controls(text: str) -> str:
    """Manual O(N) ECMA-48 ANSI and C0/DEL/C1 stripper.

    Keeps LF and HT temporarily so downstream line-scoped redaction sees
    accurate boundaries; normalizes CR/CRLF to LF. nF escape intermediates
    are restricted to 0x20..0x2E so ESC followed by '/' keeps '/...'.
    """
    n = len(text)
    if n == 0:
        return ""
    out: list[str] = []
    i = 0
    while i < n:
        match = _ANSI_OR_CTRL_START_RE.search(text, i)
        if match is None:
            out.append(text[i:])
            break
        start = match.start()
        if start > i:
            out.append(text[i:start])
        i = start
        ch = text[i]
        code = ord(ch)

        if code == 0x0D:
            out.append("\n")
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue

        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = ord(text[i + 1])
            if nxt == 0x5B:  # 7-bit CSI: ESC [
                k = i + 2
                while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                    k += 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
                continue
            if nxt == 0x5D:  # 7-bit OSC: ESC ] ... (BEL | ST)
                i = _consume_control_string(text, i + 2, allow_bel=True)
                continue
            if nxt in (0x50, 0x58, 0x5E, 0x5F):  # DCS/SOS/PM/APC: ... ST
                i = _consume_control_string(text, i + 2, allow_bel=False)
                continue
            if 0x20 <= nxt <= 0x2E:  # nF sequence (excludes 0x2F '/')
                k = i + 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2E:
                    k += 1
                if k < n and 0x30 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
                continue
            if 0x30 <= nxt <= 0x7E:  # Fp/Fe/Fs 2-byte escape
                i += 2
                continue
            # Lone ESC (including ESC before '/' 0x2F or non-ASCII): drop ESC only.
            i += 1
            continue

        if code == 0x9B:  # C1 CSI
            k = i + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                i = k + 1
            else:
                i = k
            continue
        if code == 0x9D:  # C1 OSC
            i = _consume_control_string(text, i + 1, allow_bel=True)
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):  # C1 DCS/SOS/PM/APC
            i = _consume_control_string(text, i + 1, allow_bel=False)
            continue

        # Remaining C0 (excluding HT/LF/CR), DEL, and C1 controls.
        i += 1
    return "".join(out)


def _consume_control_string(text: str, start: int, *, allow_bel: bool) -> int:
    """Advance past a possibly multiline OSC/DCS/SOS/PM/APC body to BEL/ST/EOF."""
    n = len(text)
    k = start
    while k < n:
        code = ord(text[k])
        if allow_bel and code == 0x07:
            return k + 1
        if code == 0x9C:
            return k + 1
        if code == 0x1B and k + 1 < n and text[k + 1] == "\\":
            return k + 2
        k += 1
    return n


def _redact_pem(text: str) -> str:
    """Redact PEM blocks (including truncated blocks) with labels up to 128 chars."""
    lower = text.lower()
    if _PEM_BEGIN_LOWER not in lower:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    begin_len = len(_PEM_BEGIN_LOWER)
    end_prefix_len = len(_PEM_END_LOWER)
    tail_len = len(_PEM_TAIL)
    while pos < n:
        idx = lower.find(_PEM_BEGIN_LOWER, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        label_start = idx + begin_len
        search_end = min(n, label_start + _MAX_PEM_LABEL_LEN + tail_len)
        dash = lower.find(_PEM_TAIL, label_start, search_end)
        if dash == -1:
            out.append(text[pos:label_start])
            pos = label_start
            continue
        label = lower[label_start:dash]
        if not label or len(label) > _MAX_PEM_LABEL_LEN or any(c not in _PEM_LABEL_CHARS for c in label):
            out.append(text[pos:label_start])
            pos = label_start
            continue
        out.append(text[pos:idx])
        out.append("[REDACTED_PEM]")
        end_marker = _PEM_END_LOWER + label + _PEM_TAIL
        body_start = dash + tail_len
        end_idx = lower.find(end_marker, body_start)
        if end_idx != -1:
            pos = end_idx + end_prefix_len + len(label) + tail_len
        else:
            pos = n
    return "".join(out)


def _scan_quoted_end(text: str, start: int, quote: str, limit: int) -> int:
    """Return index of matching unescaped quote before limit, or limit."""
    i = start + 1
    while i < limit:
        ch = text[i]
        if ch == "\\" and i + 1 < limit:
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return limit


def _redact_auth_headers(text: str) -> str:
    """Redact Authorization and Proxy-Authorization values in O(N) time."""
    lower = text.lower()
    if "authorization" not in lower:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        idx = lower.find("authorization", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        hdr_start = idx
        if idx >= len("proxy-") and lower[idx - len("proxy-") : idx] == "proxy-":
            hdr_start = idx - len("proxy-")
        # Ensure word boundary before header name (do not mangle X-Authorization).
        if hdr_start > 0 and text[hdr_start - 1] in _WORD_CHARS:
            out.append(text[pos : idx + len("authorization")])
            pos = idx + len("authorization")
            continue
        hdr_end = idx + len("authorization")
        open_quote = text[hdr_start - 1] if hdr_start > 0 and text[hdr_start - 1] in ('"', "'") else None
        cursor = hdr_end
        name_quoted = False
        if open_quote is not None and cursor < n and text[cursor] == open_quote:
            name_quoted = True
            cursor += 1
        while cursor < n and text[cursor] in (" ", "\t"):
            cursor += 1
        if cursor >= n or text[cursor] not in (":", "="):
            out.append(text[pos:hdr_end])
            pos = hdr_end
            continue
        cursor += 1
        while cursor < n and text[cursor] in (" ", "\t"):
            cursor += 1
        if cursor >= n or text[cursor] == "\n":
            out.append(text[pos:cursor])
            pos = cursor
            continue

        # Value starts at cursor.
        if text[cursor] in ('"', "'"):
            vq = text[cursor]
            nl = text.find("\n", cursor + 1)
            limit = n if nl == -1 else nl
            close_idx = _scan_quoted_end(text, cursor, vq, limit)
            out.append(text[pos : cursor + 1])
            out.append("[REDACTED]")
            pos = close_idx
            continue

        # Unquoted value: redact through EOL (or outer closing quote for -H "...").
        nl = text.find("\n", cursor)
        line_end = n if nl == -1 else nl
        val_end = line_end
        if open_quote is not None and not name_quoted:
            q_end = _scan_quoted_end(text, cursor - 1, open_quote, line_end)
            if q_end < line_end:
                val_end = q_end
        # Also stop at unquoted container closing brace when not inside a quote.
        if val_end == line_end and open_quote is None:
            in_q: str | None = None
            k = cursor
            while k < line_end:
                ch = text[k]
                if ch == "\\" and k + 1 < line_end:
                    k += 2
                    continue
                if in_q is not None:
                    if ch == in_q:
                        in_q = None
                elif ch in ('"', "'"):
                    in_q = ch
                elif ch in ("}", "]") and hdr_start > 0 and text[hdr_start - 1] in ("{", "["):
                    val_end = k
                    break
                k += 1
        # Consume RFC 7230 obs-fold continuation lines when header value ends on EOL.
        if val_end == line_end and nl != -1:
            while val_end < n and text[val_end] == "\n":
                nxt_start = val_end + 1
                if nxt_start < n and text[nxt_start] in (" ", "\t"):
                    nxt_nl = text.find("\n", nxt_start)
                    val_end = n if nxt_nl == -1 else nxt_nl
                else:
                    break
        out.append(text[pos:cursor])
        out.append("[REDACTED]")
        pos = val_end
    return "".join(out)


def _decode_pct_bounded(
    text: str,
    passes: int = _MAX_PCT_DECODE_PASSES,
    *,
    keep_unsafe: bool = False,
) -> str:
    """Decode ASCII percent-escapes up to *passes* times in O(N) time."""
    table = _PCT_HEX_SAFE if keep_unsafe else _PCT_HEX_ALL

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        return table.get(tok, tok)

    cur = text
    for _ in range(passes):
        if "%" not in cur:
            break
        nxt = _PCT_HEX_RE.sub(_repl, cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _find_encoded_delim(lower: str, delims: tuple[str, ...], start: int = 0) -> tuple[int, str]:
    """Return earliest (index, matched_token) among *delims*, or (-1, '')."""
    best_idx = -1
    best_tok = ""
    for tok in delims:
        idx = lower.find(tok, start)
        if idx != -1 and (best_idx == -1 or idx < best_idx):
            best_idx = idx
            best_tok = tok
    return best_idx, best_tok


def _redact_path_matrix(path: str) -> str:
    """Redact non-empty matrix segments (;... or %3b.../%253b...) within each path segment."""
    if ";" not in path and "%" not in path:
        return path
    lower = path.lower()
    segments = path.split("/")
    lower_segments = lower.split("/")
    out: list[str] = []
    for seg, lseg in zip(segments, lower_segments):
        idx, tok = _find_encoded_delim(lseg, (";", "%3b", "%253b"))
        if idx != -1 and idx + len(tok) < len(seg):
            out.append(seg[:idx] + ";[REDACTED]")
        else:
            out.append(seg)
    return "/".join(out)


def _is_scheme_at(text: str, start: int, end: int) -> bool:
    """True when text[start:end] starts with a valid <scheme>:// (1..16 scheme chars)."""
    if start >= end or text[start] not in _ASCII_ALPHA:
        return False
    limit = min(end, start + 16)
    i = start + 1
    while i < limit and text[i] in _SCHEME_CHARS:
        i += 1
    return i + 3 <= end and text[i : i + 3] == "://"


def _find_next_scheme(text: str, start: int, end: int) -> tuple[int, int]:
    """Return (scheme_start, sep_idx) for the next valid <scheme>:// in text[start:end], or (-1, -1)."""
    pos = start
    while pos < end:
        sep = text.find("://", pos, end)
        if sep == -1:
            return -1, -1
        scheme_start = sep
        limit = max(start, sep - 16)
        while scheme_start > limit and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        pct_stripped = False
        if scheme_start > 0 and text[scheme_start - 1] == "%":
            if (
                scheme_start + 4 < sep
                and text[scheme_start : scheme_start + 2] == "25"
                and text[scheme_start + 2 : scheme_start + 4].lower() in _PCT_SCHEME_PREFIX_CODES
            ):
                scheme_start += 4
                pct_stripped = True
            elif scheme_start + 2 < sep and text[scheme_start : scheme_start + 2].lower() in _PCT_SCHEME_PREFIX_CODES:
                scheme_start += 2
                pct_stripped = True
        if (
            scheme_start < sep
            and text[scheme_start] in _ASCII_ALPHA
            and (pct_stripped or scheme_start == 0 or text[scheme_start - 1] not in _SCHEME_CHARS)
        ):
            return scheme_start, sep
        pos = sep + 3
    return -1, -1


def _is_host_port(auth_host: str) -> bool:
    """True when auth_host looks like a bare host or host:port (valid port 1..65535)."""
    if not auth_host or "@" in auth_host:
        return False
    if auth_host[0] == "[":
        close = auth_host.find("]")
        if close <= 1:
            return False
        if any(c not in _IPV6_HOST_CHARS for c in auth_host[1:close]):
            return False
        after = auth_host[close + 1 :]
        if not after:
            return True
        if after[0] != ":":
            return False
        port = after[1:]
        return 1 <= len(port) <= 5 and all(c in _ASCII_DIGITS for c in port) and 1 <= int(port) <= 65535
    colon = auth_host.find(":")
    if colon == -1:
        return True
    if colon == 0 or auth_host.find(":", colon + 1) != -1:
        return False
    port = auth_host[colon + 1 :]
    return 1 <= len(port) <= 5 and all(c in _ASCII_DIGITS for c in port) and 1 <= int(port) <= 65535


def _split_url_userinfo(body: str, path_limit: int) -> tuple[str, str, str]:
    """Split URL body into (auth_prefix, host_part, rest), catching '@' past '/' and usr:/@."""
    split_idx = len(body)
    for d in _URL_DELIM_CHARS:
        idx = body.find(d)
        if idx != -1 and idx < split_idx:
            split_idx = idx
    auth = body[:split_idx]
    rest = body[split_idx:]
    if "@" not in body:
        return "", auth, rest

    at_idx = auth.rfind("@")
    auth_host = auth[at_idx + 1 :] if at_idx != -1 else auth

    eff_at_idx = at_idx
    if rest and path_limit > split_idx:
        host_ok = _is_host_port(auth_host)
        scan_end = path_limit
        if host_ok:
            nested_start, _nested_sep = _find_next_scheme(body, split_idx, path_limit)
            if nested_start != -1:
                scan_end = nested_start
        if scan_end > split_idx and "@" in body[split_idx:scan_end]:
            non_slash_at = -1
            p = scan_end
            while p > split_idx:
                cand = body.rfind("@", split_idx, p)
                if cand == -1:
                    break
                if body[cand - 1] not in ("/", "\\"):
                    non_slash_at = cand
                    break
                p = cand
            if non_slash_at != -1:
                eff_at_idx = non_slash_at
            elif not host_ok or (len(rest) >= 3 and rest[2] == "@" and rest.startswith(_DOUBLE_SLASH_PREFIXES)):
                slash_at = body.rfind("@", split_idx, scan_end)
                if slash_at != -1:
                    eff_at_idx = slash_at

    if eff_at_idx > at_idx:
        after_at = body[eff_at_idx + 1 :]
        new_split = len(after_at)
        for d in _URL_DELIM_CHARS:
            idx = after_at.find(d)
            if idx != -1 and idx < new_split:
                new_split = idx
        return "[REDACTED]@", after_at[:new_split], after_at[new_split:]

    if at_idx != -1:
        return "[REDACTED]@", auth_host, rest
    return "", auth, rest


def _redact_url_body(body: str) -> str:
    """Redact userinfo, matrix params, query strings, and fragments from a URL body."""
    if not body:
        return ""
    if "?" not in body and "#" not in body and "%" not in body:
        path_limit = len(body)
    else:
        qf_idx, _qf_tok = _find_encoded_delim(body.lower(), ("?", "#", "%3f", "%23", "%253f", "%2523"))
        path_limit = len(body) if qf_idx == -1 else qf_idx
    auth_prefix, host_part, rest = _split_url_userinfo(body, path_limit)

    if ";" in host_part or "%" in host_part:
        host_lower = host_part.lower()
        h_idx, h_tok = _find_encoded_delim(host_lower, (";", "%3b", "%253b", "%3f", "%253f", "%23", "%2523"))
        if h_idx != -1 and h_idx + len(h_tok) < len(host_part):
            marker = "#" if h_tok in ("%23", "%2523") else ("?" if h_tok in ("%3f", "%253f") else ";")
            clean_host = host_part[:h_idx] + marker + "[REDACTED]"
            return auth_prefix + clean_host

    if not rest:
        return auth_prefix + host_part

    if "?" not in rest and "#" not in rest and "%" not in rest:
        clean_path = _redact_urls_iter(rest) if "://" in rest else rest
        clean_path = _redact_path_matrix(clean_path)
        return auth_prefix + host_part + clean_path

    rest_lower = rest.lower()
    r_qf_idx, r_qf_tok = _find_encoded_delim(rest_lower, ("?", "#", "%3f", "%23", "%253f", "%2523"))
    if r_qf_idx == -1:
        clean_path = _redact_urls_iter(rest) if "://" in rest else rest
        clean_path = _redact_path_matrix(clean_path)
        return auth_prefix + host_part + clean_path

    path_part = rest[:r_qf_idx]
    if "://" in path_part:
        path_part = _redact_urls_iter(path_part)
    path_part = _redact_path_matrix(path_part)
    tail_after = rest[r_qf_idx + len(r_qf_tok) :]
    marker = "#" if r_qf_tok in ("#", "%23", "%2523") else "?"
    if tail_after:
        return auth_prefix + host_part + path_part + marker + "[REDACTED]"
    return auth_prefix + host_part + path_part + rest[r_qf_idx:]


def _redact_urls_iter(path_text: str) -> str:
    """Redact userinfo in nested scheme:// URLs inside a path in strict O(N) time."""
    n = len(path_text)
    out: list[str] = []
    pos = 0
    _cur_start, sep = _find_next_scheme(path_text, 0, n)
    while sep != -1:
        nxt_start, nxt_sep = _find_next_scheme(path_text, sep + 3, n)
        body_end = n if nxt_start == -1 else nxt_start
        seg_body = path_text[sep + 3 : body_end]
        auth_prefix, host_part, rest = _split_url_userinfo(seg_body, len(seg_body))
        out.append(path_text[pos : sep + 3])
        out.append(auth_prefix)
        out.append(host_part)
        out.append(rest)
        pos = body_end
        sep = nxt_sep
    if pos < n:
        out.append(path_text[pos:])
    return "".join(out)


def _trim_url_end(text: str, start: int, end: int) -> int:
    """Trim trailing prose punctuation from a scanned URL token."""
    while end > start:
        ch = text[end - 1]
        if ch in (",", ".", ":", ";"):
            end -= 1
            continue
        if ch in (")", "]", "}"):
            opener = "(" if ch == ")" else ("[" if ch == "]" else "{")
            segment = text[start:end]
            if segment.count(ch) > segment.count(opener):
                end -= 1
                continue
        break
    return end


def _redact_urls(text: str) -> str:
    """Redact credentials, matrix params, queries, and fragments in full URLs."""
    if "://" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        scheme_start, sep = _find_next_scheme(text, pos, n)
        if sep == -1:
            out.append(text[pos:])
            break
        if (
            scheme_start >= 2
            and text[scheme_start - 2 : scheme_start] == "//"
            and (
                scheme_start == 2
                or text[scheme_start - 3] in _URL_STOP_CHARS
                or text[scheme_start - 3] in ("(", "[", "{", "=")
            )
            and sep + 3 < n
            and text[sep + 3] == "@"
        ):
            out.append(text[pos : sep + 3])
            pos = sep + 3
            continue
        end = sep + 3
        seen_sep = False
        seen_at = False
        in_bracket = False
        in_port = False
        port_len = 0
        port_all_digits = True
        while end < n and text[end] not in _URL_STOP_CHARS:
            ch = text[end]
            if ch in (";", ",") and _is_scheme_at(text, end + 1, n):
                bad_authority_port = not seen_at and in_port and (not port_all_digits or port_len == 0 or port_len > 5)
                if not bad_authority_port:
                    break
            elif ch == "%":
                after_pct = -1
                if end + 2 < n and text[end : end + 3].lower() == "%3b":
                    after_pct = end + 3
                elif end + 4 < n and text[end : end + 5].lower() == "%253b":
                    after_pct = end + 5
                if after_pct != -1 and _is_scheme_at(text, after_pct, n):
                    bad_authority_port = (
                        not seen_at and in_port and (not port_all_digits or port_len == 0 or port_len > 5)
                    )
                    if not bad_authority_port:
                        break
            if not seen_sep:
                if ch == "@":
                    seen_at = True
                    in_bracket = False
                    in_port = False
                    port_len = 0
                    port_all_digits = True
                elif ch in _URL_DELIM_CHARS:
                    seen_sep = True
                elif ch in (";", ","):
                    if not in_port or (port_all_digits and 1 <= port_len <= 5):
                        seen_sep = True
                elif ch == "[":
                    in_bracket = True
                elif ch == "]":
                    in_bracket = False
                elif ch == ":" and not in_bracket:
                    if not in_port:
                        in_port = True
                        port_len = 0
                        port_all_digits = True
                    else:
                        port_all_digits = False
                elif in_port:
                    port_len += 1
                    if ch not in _ASCII_DIGITS:
                        port_all_digits = False
            end += 1
        end = _trim_url_end(text, sep + 3, end)
        out.append(text[pos : sep + 3])
        if end > sep + 3:
            out.append(_redact_url_body(text[sep + 3 : end]))
        pos = end
    return "".join(out)


def _has_sensitive_kv(decoded: str, sep: str) -> bool:
    """True when any delimited pair has a key in _SENSITIVE_PARAM_KEYS."""
    for part in decoded.split(sep):
        if "=" not in part:
            continue
        key = part.split("=", 1)[0].strip().lower()
        if key in _SENSITIVE_PARAM_KEYS:
            return True
    return False


def _next_bare_delim(token: str, token_lower: str, start: int) -> tuple[int, str, int]:
    """Return (index, normalized_delim, raw_len) for next #/?/; or pct-encoded form."""
    match = _BARE_DELIM_RE.search(token_lower, start)
    if match is None:
        return -1, "", 0
    raw = match.group(0)
    raw_len = len(raw)
    if raw_len == 1:
        return match.start(), raw, 1
    norm = "#" if raw.endswith("23") else ("?" if raw.endswith("3f") else ";")
    return match.start(), norm, raw_len


def _redact_bare_proto_rel_assignments(token: str) -> str:
    """Redact protocol-relative URLs assigned via '=//' inside a bare token in O(len(token))."""
    eq_idx = token.find("=//")
    if eq_idx == -1:
        return token
    n = len(token)
    out: list[str] = []
    pos = 0
    while eq_idx != -1:
        body_start = eq_idx + 3
        nxt_eq = token.find("=//", body_start)
        body_end = n if nxt_eq == -1 else nxt_eq
        body = token[body_start:body_end]
        split_idx = len(body)
        for d in _URL_DELIM_CHARS:
            d_idx = body.find(d)
            if d_idx != -1 and d_idx < split_idx:
                split_idx = d_idx
        auth = body[:split_idx]
        if body and ("@" in body or ("." in auth and ("?" in body or "#" in body or ";" in body or "%" in body))):
            out.append(token[pos:body_start])
            out.append(_redact_url_body(body))
        else:
            out.append(token[pos:body_end])
        pos = body_end
        eq_idx = nxt_eq
    if pos < n:
        out.append(token[pos:])
    return "".join(out)


def _redact_bare_token(token: str, prev_ch: str, *, _allow_pct_decode: bool = True) -> str:
    """Redact protocol-relative URLs and bare #/?/; secrets in a single token in O(len(token))."""
    if token.startswith("//") and (not prev_ch or prev_ch in _URL_STOP_CHARS or prev_ch in ("(", "[", "{", "=")):
        trimmed_end = _trim_url_end(token, 2, len(token))
        body = token[2:trimmed_end]
        suffix = token[trimmed_end:]
        split_idx = len(body)
        for d in _URL_DELIM_CHARS:
            d_idx = body.find(d)
            if d_idx != -1 and d_idx < split_idx:
                split_idx = d_idx
        auth = body[:split_idx]
        if "@" in body or ("." in auth and ("?" in body or "#" in body or ";" in body or "%" in body)):
            return "//" + _redact_url_body(body) + suffix

    if "#" not in token and "?" not in token and ";" not in token and "%" not in token and "=//" not in token:
        return token
    if _allow_pct_decode and "%" in token:
        decoded_tok = _decode_pct_bounded(token, passes=_MAX_PCT_DECODE_PASSES, keep_unsafe=True)
        if decoded_tok != token:
            redacted_tok = _redact_urls(decoded_tok)
            redacted_tok = _redact_bare_url_secrets(
                redacted_tok,
                _allow_pct_decode=False,
                _initial_prev_ch=prev_ch,
            )
            if redacted_tok != decoded_tok:
                return redacted_tok
            if "=" not in decoded_tok and "#" not in decoded_tok:
                return token
    if "=//" in token:
        token = _redact_bare_proto_rel_assignments(token)
    if "=" not in token and "%" not in token:
        if "#" not in token:
            return token
        parts = token.split("#")
        has_q = "?" in token
        has_s = ";" in token
        hash_out = [parts[0]]
        for idx, part in enumerate(parts[1:], 1):
            if part and part[0] == "[" and part.startswith("[REDACTED]"):
                hash_out.append("#")
                hash_out.append(part)
                continue
            frag_end = len(part)
            if has_q:
                q_pos = part.find("?")
                if q_pos != -1 and q_pos < frag_end:
                    frag_end = q_pos
            if has_s:
                s_pos = part.find(";")
                if s_pos != -1 and s_pos < frag_end:
                    frag_end = s_pos
            if frag_end >= 20 and (idx > 1 or parts[0]) and not part[:frag_end].isdigit():
                hash_out.append("#[REDACTED]")
                return "".join(hash_out)
            hash_out.append("#")
            hash_out.append(part)
        return "".join(hash_out)

    lower = token.lower()
    n = len(token)
    out: list[str] = []
    pos = 0
    d_idx, tok, tok_len = _next_bare_delim(token, lower, 0)
    while d_idx != -1:
        out.append(token[pos:d_idx])
        val_start = d_idx + tok_len
        if val_start < n and token[val_start] == "[" and token.startswith("[REDACTED]", val_start):
            pos = val_start + len("[REDACTED]")
            out.append(token[d_idx:pos])
            d_idx, tok, tok_len = _next_bare_delim(token, lower, pos)
            continue

        # Bound chunk to next disjoint delimiter so repeated delimiters stay strictly O(N).
        nxt_idx, nxt_tok, nxt_len = _next_bare_delim(token, lower, val_start)
        chunk_end = n if nxt_idx == -1 else nxt_idx
        if tok == ";":
            slash_idx = token.find("/", val_start, chunk_end)
            if slash_idx != -1:
                chunk_end = slash_idx

        frag = token[val_start:chunk_end]
        should_redact = False
        if frag:
            decoded = _decode_pct_bounded(frag, passes=_MAX_PCT_DECODE_PASSES) if "%" in frag else frag
            if tok == "#":
                if "=" in decoded and _has_sensitive_kv(decoded, "&"):
                    should_redact = True
                elif (
                    len(frag) >= 20
                    and d_idx > 0
                    and not frag.isdigit()
                    and token[d_idx - 1] not in (" ", "\t", "\n", "\r")
                ):
                    should_redact = True
            elif tok == "?":
                if "=" in decoded and _has_sensitive_kv(decoded, "&"):
                    should_redact = True
            elif tok == ";":
                if "=" in decoded and _has_sensitive_kv(decoded, ";"):
                    should_redact = True

        if should_redact:
            out.append(tok + "[REDACTED]")
            if tok in ("#", "?"):
                return "".join(out)
            pos = chunk_end
            d_idx, tok, tok_len = (
                (nxt_idx, nxt_tok, nxt_len) if chunk_end == nxt_idx else _next_bare_delim(token, lower, pos)
            )
            continue

        out.append(token[d_idx:val_start])
        pos = val_start
        d_idx, tok, tok_len = nxt_idx, nxt_tok, nxt_len
    if pos < n:
        out.append(token[pos:])
    return "".join(out)


def _redact_bare_url_secrets(
    text: str,
    *,
    _allow_pct_decode: bool = True,
    _initial_prev_ch: str = "",
) -> str:
    """Redact protocol-relative URLs and bare #/?/; secrets while preserving prose."""
    if "//" not in text and "#" not in text and "?" not in text and ";" not in text and "%" not in text:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        if text[i] in _BARE_STOP_CHARS:
            out.append(text[i])
            i += 1
            continue
        scan = i
        while True:
            match = _BARE_STOP_RE.search(text, scan)
            end = n if match is None else match.start()
            if end < n and text[end] == "]" and end - i >= 9 and text[end - 9 : end] == "[REDACTED":
                scan = end + 1
                continue
            break
        prev_ch = text[i - 1] if i > 0 else _initial_prev_ch
        out.append(_redact_bare_token(text[i:end], prev_ch, _allow_pct_decode=_allow_pct_decode))
        i = end
    return "".join(out)


def _sanitize_text(text: object, max_len: int | None = _MAX_DIAG_LEN) -> str:
    """Sanitize diagnostic/error/presence strings in bounded O(N) time."""
    raw = text if type(text) is str else str(text)
    if len(raw) > _MAX_SANITIZE_INPUT_CHARS:
        raw = raw[:_MAX_SANITIZE_INPUT_CHARS]
    cleaned = _strip_ansi_and_controls(raw)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_urls(cleaned)
    cleaned = _redact_bare_url_secrets(cleaned)
    cleaned = " ".join(cleaned.split())
    if max_len is not None and type(max_len) is int and max_len >= 0 and len(cleaned) > max_len:
        if max_len >= 3:
            return cleaned[: max_len - 3] + "..."
        return cleaned[:max_len]
    return cleaned


def _validate_timeout(timeout: object) -> float:
    """Validate a strictly positive finite int/float timeout (rejects bool and huge ints)."""
    if type(timeout) is int:
        if timeout <= 0:
            raise ValueError("timeout must be a positive finite number")
        try:
            value = float(timeout)
        except OverflowError as exc:
            raise ValueError("timeout is too large") from exc
    elif type(timeout) is float:
        value = timeout
    else:
        raise ValueError("timeout must be int or float")
    if not math.isfinite(value) or value <= 0.0 or value > _MAX_TIMEOUT_SEC:
        raise ValueError("timeout must be a positive finite number <= %s" % _MAX_TIMEOUT_SEC)
    return value


def _validate_nonneg_duration(seconds: object) -> float:
    """Validate a finite non-negative int/float sleep duration."""
    if type(seconds) is int:
        if seconds < 0:
            raise ValueError("seconds must be a non-negative finite number")
        try:
            value = float(seconds)
        except OverflowError as exc:
            raise ValueError("seconds is too large") from exc
    elif type(seconds) is float:
        value = seconds
    else:
        raise ValueError("seconds must be int or float")
    if not math.isfinite(value) or value < 0.0 or value > _MAX_TIMEOUT_SEC:
        raise ValueError("seconds must be a non-negative finite number <= %s" % _MAX_TIMEOUT_SEC)
    return value


def _has_control_or_nul(text: str) -> bool:
    return _CONTROL_OR_NUL_RE.search(text) is not None


def _has_shell_meta_or_ws(text: str) -> bool:
    if _SHELL_META_RE.search(text) is not None:
        return True
    return any(ch.isspace() for ch in text)


def _validate_home_dir(raw: object) -> str | None:
    """Return *raw* if it is a safe absolute POSIX path without traversal/controls."""
    if type(raw) is not str:
        return None
    if not raw or raw != raw.strip() or len(raw) > _MAX_PATH_LEN:
        return None
    if _has_control_or_nul(raw):
        return None
    if raw.startswith("~") or not raw.startswith("/") or raw.startswith("//"):
        return None
    if ".." in raw.split("/"):
        return None
    return raw


def _resolve_home(env: Mapping[str, str] | None = None) -> str | None:
    """Resolve HOME strictly: fallback to sh.HOME only when 'HOME' is absent from env."""
    environ = os.environ if env is None else env
    if "HOME" not in environ:
        return _validate_home_dir(sh.HOME)
    return _validate_home_dir(environ["HOME"])


def _validate_script_path(path: object) -> str | None:
    return _validate_home_dir(path)


def _validate_shell_component(value: object) -> str | None:
    """Validate an Android pkg/cls string safe to pass to adb shell commands."""
    if type(value) is not str:
        return None
    if not value or len(value) > _MAX_COMPONENT_LEN or value.startswith("-"):
        return None
    if _has_shell_meta_or_ws(value):
        return None
    if ".." in value:
        return None
    if _SHELL_COMPONENT_RE.match(value) is None:
        return None
    return value


def _validate_ime(value: object) -> str | None:
    if value == "null":
        return None
    return _validate_shell_component(value)


def _validate_action(value: object) -> str | None:
    if type(value) is not str:
        return None
    if not value or value.startswith("-") or _has_shell_meta_or_ws(value):
        return None
    if value not in _ALLOWED_PRESENCE_ACTIONS:
        return None
    return value


def _validate_label(value: object) -> str | None:
    """Validate a device label: allows single internal ASCII spaces only."""
    if type(value) is not str:
        return None
    if not value or len(value) > _MAX_LABEL_LEN or value.startswith("-"):
        return None
    if _SHELL_META_RE.search(value) is not None:
        return None
    if _LABEL_RE.match(value) is None:
        return None
    return value


def _validate_agent(value: object) -> str | None:
    """Validate an agent identifier (no whitespace, control, metachars, or leading '-')."""
    if type(value) is not str:
        return None
    if not value or len(value) > _MAX_AGENT_LEN or value.startswith("-"):
        return None
    if _has_shell_meta_or_ws(value):
        return None
    if _AGENT_RE.match(value) is None:
        return None
    return value


def _validate_shell_args(args: tuple[object, ...]) -> tuple[str, ...]:
    if not args or len(args) > _MAX_SHELL_ARGS:
        raise ValueError("shell args must contain 1..%d items" % _MAX_SHELL_ARGS)
    validated: list[str] = []
    for idx, arg in enumerate(args):
        if type(arg) is not str or not arg or len(arg) > _MAX_SHELL_ARG_LEN:
            raise ValueError("shell arg %d must be a non-empty bounded str" % idx)
        if _has_shell_meta_or_ws(arg):
            raise ValueError("shell arg %d contains forbidden characters" % idx)
        if idx == 0 and arg.startswith("-"):
            raise ValueError("shell command must not start with '-'")
        validated.append(arg)
    return tuple(validated)


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _close_stream(stream: Any) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


def _run_bounded(
    cmd: list[str],
    timeout: float,
    max_bytes: int = _MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, str]:
    """Run *cmd* via Popen + selectors with DEVNULL stdin, byte cap, and clean reap."""
    limit_sec = _validate_timeout(timeout)
    if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > 1024 * 1024:
        raise ValueError("max_bytes must be a positive int <= 1048576")
    if type(cmd) is not list or not cmd:
        return 127, "invalid command"
    for item in cmd:
        if type(item) is not str or not item or _has_control_or_nul(item):
            return 127, "invalid command argument"

    deadline = time.monotonic() + limit_sec
    drain_cap = max(max_bytes * 8, 256 * 1024)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        return 127, _sanitize_text(str(exc), max_len=_MAX_DIAG_LEN)

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    total_kept = 0
    total_read = 0
    timed_out = False
    overflowed = False
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data=stdout_buf)
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data=stderr_buf)

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            try:
                events = sel.select(timeout=remaining)
            except InterruptedError:
                continue
            if not events:
                timed_out = True
                break
            for key, _mask in events:
                fd = key.fd
                target_buf: bytearray = key.data
                try:
                    chunk = os.read(fd, 8192)
                except InterruptedError:
                    continue
                except BlockingIOError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        continue
                    sel.unregister(key.fileobj)
                    _close_stream(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    _close_stream(key.fileobj)
                    continue
                total_read += len(chunk)
                if total_kept < max_bytes:
                    take = min(len(chunk), max_bytes - total_kept)
                    target_buf.extend(chunk[:take])
                    total_kept += take
                if total_read > drain_cap:
                    overflowed = True
                    break
            if overflowed:
                break
    except BaseException:
        _kill_and_reap(proc)
        raise
    finally:
        for key in list(sel.get_map().values()):
            try:
                sel.unregister(key.fileobj)
            except (KeyError, ValueError):
                pass
            _close_stream(key.fileobj)
        sel.close()
        _close_stream(proc.stdout)
        _close_stream(proc.stderr)

    if timed_out:
        _kill_and_reap(proc)
        return 124, "presence command timed out after %ss" % limit_sec
    if overflowed:
        _kill_and_reap(proc)
        return 127, "presence command output exceeded limit"

    wait_remaining = max(0.0, min(2.0, deadline - time.monotonic()))
    try:
        rc = proc.wait(timeout=wait_remaining)
    except subprocess.TimeoutExpired:
        _kill_and_reap(proc)
        return 124, "presence command timed out after %ss" % limit_sec

    combined = stdout_buf.decode("utf-8", errors="replace") + stderr_buf.decode("utf-8", errors="replace")
    return rc, _sanitize_text(combined, max_len=max_bytes)


class ScreenControlError(RuntimeError):
    """Sanitized screen-control policy or runtime error."""

    def __init__(self, message: object = "") -> None:
        super().__init__(_sanitize_text(message, max_len=_MAX_DIAG_LEN))


def is_input_command(args: object) -> bool:
    if type(args) is not tuple and type(args) is not list:
        return False
    if not args:
        return False
    for item in args:
        if type(item) is not str:
            return False
    parts = args[0].split() if len(args) == 1 else list(args)
    if not parts:
        return False
    cmd = parts[0]
    if cmd != "input" and os.path.basename(cmd) != "input":
        return False
    if len(parts) < 2:
        return True
    return any(tok in _INPUT_EVENTS for tok in parts[1:])


def inversion_enabled(_serial: object = None) -> bool:
    rc, out = sh.shell("settings", "get", "secure", INVERSION_KEY)
    return type(rc) is int and rc == 0 and type(out) is str and out.strip() == "1"


def set_inversion(_serial: object, enabled: object) -> bool:
    if type(enabled) is not bool:
        return False
    state = "1" if enabled else "0"
    rc, _ = sh.shell("settings", "put", "secure", INVERSION_KEY, state)
    return type(rc) is int and rc == 0 and inversion_enabled() is enabled


def apply_portrait_lock(_serial: object = None) -> bool:
    """Disable auto-rotate and pin natural portrait (user_rotation=0)."""
    if type(PORTRAIT_USER_ROTATION) is not int or not (0 <= PORTRAIT_USER_ROTATION <= 3):
        return False
    ok = True
    for key, val in (
        ("accelerometer_rotation", "0"),
        ("user_rotation", str(PORTRAIT_USER_ROTATION)),
    ):
        rc, _ = sh.shell("settings", "put", "system", key, val)
        ok = ok and (type(rc) is int and rc == 0)
    for args in (
        ("cmd", "window", "set-user-rotation", "lock", str(PORTRAIT_USER_ROTATION)),
        ("wm", "set-user-rotation", "lock", str(PORTRAIT_USER_ROTATION)),
        ("wm", "user-rotation", "lock", str(PORTRAIT_USER_ROTATION)),
    ):
        rc, _ = sh.shell(*args)
        if type(rc) is int and rc == 0:
            break
    return ok


def lock_portrait_orientation(_serial: object = None) -> None:
    if not apply_portrait_lock():
        sys.stderr.write("WARN: failed to lock portrait orientation\n")


def get_default_ime(_serial: object = None) -> str | None:
    rc, out = sh.shell("settings", "get", "secure", "default_input_method")
    if type(rc) is not int or rc != 0 or type(out) is not str:
        return None
    ime = out.strip()
    return _validate_ime(ime)


def set_default_ime(_serial: object, ime: object) -> bool:
    valid_ime = _validate_ime(ime)
    if valid_ime is None:
        return False
    sh.shell("ime", "enable", valid_ime)
    rc, _ = sh.shell("settings", "put", "secure", "default_input_method", valid_ime)
    return type(rc) is int and rc == 0 and get_default_ime() == valid_ime


def restore_default_ime(_serial: object, saved_ime: object) -> bool:
    if saved_ime is None or saved_ime == "":
        return True
    valid_ime = _validate_ime(saved_ime)
    if valid_ime is None:
        return False
    cur = get_default_ime()
    if cur == valid_ime:
        return True
    if cur != ADB_KEYBOARD and cur:
        return True
    return set_default_ime(None, valid_ime)


def _extract_component_from_tail(tail: str) -> str | None:
    """Scan *tail* in guaranteed O(N) time for a validated Android pkg/cls component."""
    n = len(tail)
    pos = 0
    while pos < n:
        slash = tail.find("/", pos)
        if slash == -1:
            break
        pos = slash + 1
        left = slash
        left_limit = max(0, slash - _MAX_COMPONENT_LEN)
        while left > left_limit and tail[left - 1] in _PKG_CHARS:
            left -= 1
        if left > 0 and tail[left - 1] not in _COMPONENT_LEFT_DELIMS:
            continue
        right = slash + 1
        right_limit = min(n, slash + 1 + _MAX_COMPONENT_LEN)
        while right < right_limit and tail[right] in _CLS_CHARS:
            right += 1
        if right < n and tail[right] not in _COMPONENT_RIGHT_DELIMS:
            continue
        pkg = tail[left:slash]
        cls = tail[slash + 1 : right]
        if not pkg or not cls:
            continue
        if len(pkg) + 1 + len(cls) > _MAX_COMPONENT_LEN:
            continue
        if ".." in pkg or ".." in cls or cls.endswith("."):
            continue
        if _ANDROID_PKG_RE.match(pkg) is None or _PARSED_CLS_RE.match(cls) is None:
            continue
        return "%s/%s" % (pkg, cls)
    return None


def parse_foreground_component(dumpsys_text: object) -> str | None:
    if type(dumpsys_text) is not str or not dumpsys_text:
        return None
    text = dumpsys_text[:_MAX_DUMPSYS_CHARS]
    n = len(text)
    line_start = 0
    while line_start < n:
        line_end = text.find("\n", line_start)
        if line_end == -1:
            line_end = n
        actual_end = line_end - 1 if line_end > line_start and text[line_end - 1] == "\r" else line_end
        if actual_end - line_start <= _MAX_DUMPSYS_LINE_CHARS:
            line = text[line_start:actual_end]
            marker_end = -1
            for marker in _FOCUS_MARKERS:
                idx = line.find(marker)
                if idx != -1:
                    cand_end = idx + len(marker)
                    if marker_end == -1 or cand_end < marker_end:
                        marker_end = cand_end
            if marker_end != -1:
                comp = _extract_component_from_tail(line[marker_end:])
                if comp is not None:
                    return comp
        line_start = line_end + 1
    return None


def get_foreground_component(_serial: object = None) -> str | None:
    for args in (
        ("dumpsys", "window", "windows"),
        ("dumpsys", "window"),
        ("dumpsys", "activity", "activities"),
    ):
        rc, out = sh.shell(*args, timeout=20)
        if type(rc) is not int or rc != 0 or type(out) is not str or not out:
            continue
        comp = parse_foreground_component(out)
        if comp:
            return comp
    return None


def restore_foreground(_serial: object, component: object, shell_fn: Any = None) -> bool:
    if shell_fn is not None and not callable(shell_fn):
        raise ValueError("shell_fn must be callable")
    run = shell_fn or (lambda *a, **k: sh.shell(*a, **k))
    if component is None or component == "":
        rc, _ = run("input", "keyevent", "KEYCODE_HOME", timeout=10)
        return type(rc) is int and rc == 0
    if type(component) is not str:
        return False
    if "/" not in component:
        if (
            len(component) > _MAX_COMPONENT_LEN
            or component.startswith("-")
            or ".." in component
            or _has_shell_meta_or_ws(component)
            or _SAFE_NON_COMPONENT_RE.match(component) is None
        ):
            return False
        rc, _ = run("input", "keyevent", "KEYCODE_HOME", timeout=10)
        return type(rc) is int and rc == 0
    valid_component = _validate_shell_component(component)
    if valid_component is None:
        return False
    pkg = valid_component.split("/", 1)[0]
    if pkg in _LAUNCHER_OR_IDLE_PKGS or pkg.endswith(".launcher"):
        rc, _ = run("input", "keyevent", "KEYCODE_HOME", timeout=10)
        return type(rc) is int and rc == 0
    rc, _ = run(
        "am",
        "start",
        "--activity-single-top",
        "--activity-brought-to-front",
        "-n",
        valid_component,
        timeout=15,
    )
    if type(rc) is int and rc == 0:
        return True
    rc, _ = run("am", "start", "-n", valid_component, timeout=15)
    return type(rc) is int and rc == 0


def _presence_cmd(env: Mapping[str, str] | None = None) -> list[str] | None:
    home = _resolve_home(env)
    if home is None:
        return None
    if env is None and PRESENCE_PY != _DEFAULT_PRESENCE_PY:
        py_path = _validate_script_path(PRESENCE_PY)
    else:
        py_path = _validate_script_path(os.path.join(home, ".stayturgid", "bin", "stayturgid_agent_presence.py"))
    if py_path is not None and os.path.isfile(py_path):
        return ["python3", py_path]
    if env is None and PRESENCE_SH != _DEFAULT_PRESENCE_SH:
        sh_path = _validate_script_path(PRESENCE_SH)
    else:
        sh_path = _validate_script_path(os.path.join(home, ".stayturgid", "bin", "agent-presence.sh"))
    if sh_path is not None and os.path.isfile(sh_path) and os.access(sh_path, os.X_OK):
        return [sh_path]
    return None


def local_presence(
    action: object,
    label: object,
    agent: object,
    timeout: int | float | None = None,
) -> tuple[int, str]:
    valid_action = _validate_action(action)
    if valid_action is None:
        return 2, "invalid presence action"
    valid_label = _validate_label(label)
    if valid_label is None:
        return 2, "invalid presence label"
    valid_agent = _validate_agent(agent)
    if valid_agent is None:
        return 2, "invalid presence agent"
    limit_sec = (90.0 if valid_action == "request-screen" else 30.0) if timeout is None else _validate_timeout(timeout)

    cmd = _presence_cmd()
    if not cmd:
        return 127, "presence script missing under ~/.stayturgid/bin/"
    return _run_bounded(cmd + [valid_action, valid_label, valid_agent], timeout=limit_sec)


def guarded_shell(active: bool, *args: str, timeout: int | float = 30) -> tuple[int, str]:
    if type(active) is not bool:
        raise ValueError("active must be a bool")
    limit_sec = _validate_timeout(timeout)
    validated_args = _validate_shell_args(args)
    if active and is_input_command(validated_args) and not inversion_enabled():
        raise ScreenControlError(
            "refusing adb input: accessibility display inversion is off (screen-control session required)"
        )
    return sh.shell(*validated_args, timeout=limit_sec)


class ScreenControlSession:
    """Consent + inverted screen for on-device UI automation."""

    def __init__(
        self,
        label: object = None,
        agent: object = None,
        skip_request: bool = False,
        restore_screen: bool = True,
    ) -> None:
        raw_label = sh.device_label() if label is None else label
        valid_label = _validate_label(raw_label)
        if valid_label is None:
            raise ValueError("invalid device label")
        raw_agent = os.environ.get("STAYTURGID_AGENT", "Auto") if agent is None else agent
        valid_agent = _validate_agent(raw_agent)
        if valid_agent is None:
            raise ValueError("invalid agent name")
        if type(skip_request) is not bool:
            raise ValueError("skip_request must be a bool")
        if type(restore_screen) is not bool:
            raise ValueError("restore_screen must be a bool")

        self.serial = sh.SERIAL
        self.label = valid_label
        self.agent = valid_agent
        self.skip_request = skip_request
        self.restore_screen = restore_screen
        self.active = False
        self._skip = os.environ.get("STAYTURGID_SKIP_PRESENCE") == "1"
        self._saved_ime: str | None = None
        self._saved_component: str | None = None
        self._lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop_keepalive = threading.Event()
        self._keepalive_thread: threading.Thread | None = None
        self._inversion_applied = False
        self._presence_on = False

    def _keepalive_loop(self) -> None:
        while not self._stop_keepalive.wait(HOLD_KEEPALIVE_SEC):
            with self._lock:
                if not self.active or self._stop_keepalive.is_set():
                    return
            try:
                with self._state_lock:
                    with self._lock:
                        if not self.active or self._stop_keepalive.is_set():
                            return
                    if not inversion_enabled():
                        with self._lock:
                            if not self.active or self._stop_keepalive.is_set():
                                return
                        if set_inversion(None, True):
                            sys.stderr.write("WARN: re-enabled display inversion (hold keepalive)\n")
                    with self._lock:
                        if not self.active or self._stop_keepalive.is_set():
                            return
                    apply_portrait_lock()
                    if not self._skip:
                        with self._lock:
                            if not self.active or self._stop_keepalive.is_set():
                                return
                        local_presence("guard", self.label, self.agent)
            except Exception as exc:
                sys.stderr.write("WARN: screen-control keepalive: %s\n" % _sanitize_text(exc, max_len=_MAX_DIAG_LEN))

    def _start_keepalive(self) -> None:
        with self._lock:
            self._stop_keepalive.clear()
            t = threading.Thread(
                target=self._keepalive_loop,
                name="screen-control-keepalive",
                daemon=True,
            )
            self._keepalive_thread = t
        try:
            t.start()
        except Exception:
            with self._lock:
                if self._keepalive_thread is t:
                    self._keepalive_thread = None
            raise

    def _stop_keepalive_thread(self) -> None:
        with self._lock:
            self._stop_keepalive.set()
            t = self._keepalive_thread
            self._keepalive_thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)

    def _cleanup_resources(self, *, release_presence: bool, disable_inversion: bool, restore_ime: bool) -> None:
        with self._state_lock:
            if release_presence and not self._skip:
                try:
                    local_presence("off", self.label, self.agent)
                except Exception as exc:
                    sys.stderr.write(
                        "WARN: failed to release presence: %s\n" % _sanitize_text(exc, max_len=_MAX_DIAG_LEN)
                    )
            if disable_inversion:
                try:
                    if not set_inversion(None, False):
                        sys.stderr.write("WARN: failed to disable display inversion\n")
                except Exception as exc:
                    sys.stderr.write(
                        "WARN: failed to disable display inversion: %s\n" % _sanitize_text(exc, max_len=_MAX_DIAG_LEN)
                    )
            if restore_ime:
                try:
                    if not restore_default_ime(None, self._saved_ime):
                        sys.stderr.write("WARN: failed to restore keyboard IME\n")
                except Exception as exc:
                    sys.stderr.write(
                        "WARN: failed to restore keyboard IME: %s\n" % _sanitize_text(exc, max_len=_MAX_DIAG_LEN)
                    )

    def __enter__(self) -> ScreenControlSession:
        with self._lock:
            if self.active:
                raise ScreenControlError("screen-control session already active")
        if not sh.privileged_shell_expected():
            raise ScreenControlError("privileged localhost:5555 not expected on this host (use Mac USB adb path)")
        if not sh.privileged_shell_ok():
            raise ScreenControlError("localhost:5555 shell unavailable — run stayturgid-repair first")

        # DISABLED 2026-07-14 (H9): foreground save/restore is unreliable across
        # different launchers and Android versions. May add back via FIRERPA
        # OCR/screen-control when more robust.
        # self._saved_component = get_foreground_component()
        lock_portrait_orientation()
        cleared = uc.clear_ui_obstructions(self.serial, sh.shell_fn)
        if cleared:
            safe_cleared = [_sanitize_text(item, max_len=128) for item in cleared]
            print("Cleared UI obstructions: %s" % ", ".join(safe_cleared))
        self._saved_ime = get_default_ime()

        if self._skip:
            sys.stderr.write(
                "WARN: STAYTURGID_SKIP_PRESENCE=1 — skipping consent/torch; display inversion still required\n"
            )
        elif not self.skip_request:
            rc, out = local_presence("request-screen", self.label, self.agent)
            if rc == 75:
                raise ScreenControlError("screen control denied")
            if rc != 0:
                raise ScreenControlError("request-screen failed (rc=%s): %s" % (rc, out.strip()))

        # Inversion is the visible "agent has the glass" signal — always on.
        if not set_inversion(None, True):
            raise ScreenControlError("failed to enable display inversion")
        with self._lock:
            self._inversion_applied = True

        try:
            if not self._skip:
                rc, out = local_presence("on", self.label, self.agent)
                if rc != 0:
                    raise ScreenControlError("agent-presence on failed (rc=%s): %s" % (rc, out.strip()))
                with self._lock:
                    self._presence_on = True

            with self._lock:
                self.active = True
            self._start_keepalive()
            return self
        except BaseException:
            with self._lock:
                self.active = False
                release_presence = self._presence_on
                disable_inversion = self._inversion_applied
                self._presence_on = False
                self._inversion_applied = False
            try:
                self._stop_keepalive_thread()
            except Exception as exc:
                sys.stderr.write(
                    "WARN: failed to stop keepalive thread: %s\n" % _sanitize_text(exc, max_len=_MAX_DIAG_LEN)
                )
            self._cleanup_resources(
                release_presence=release_presence,
                disable_inversion=disable_inversion,
                restore_ime=disable_inversion,
            )
            raise

    def __exit__(self, exc_type: object, exc: object, tb: object) -> Literal[False]:
        with self._lock:
            was_active = self.active
            has_thread = self._keepalive_thread is not None
            release_presence = self._presence_on
            disable_inversion = self._inversion_applied
            if not was_active and not has_thread and not release_presence and not disable_inversion:
                return False
            self.active = False
            self._presence_on = False
            self._inversion_applied = False

        try:
            self._stop_keepalive_thread()
        except Exception as exc:
            sys.stderr.write("WARN: failed to stop keepalive thread: %s\n" % _sanitize_text(exc, max_len=_MAX_DIAG_LEN))
        # DISABLED 2026-07-14 (H9): foreground save/restore is unreliable.
        # Kept for reference.
        # if self.restore_screen:
        #     try:
        #         ok = restore_foreground(
        #             self.serial,
        #             self._saved_component,
        #             shell_fn=self.shell,
        #         )
        #         if ok and self._saved_component:
        #             print("Restored prior screen: %s" % self._saved_component)
        #         elif not ok:
        #             sys.stderr.write("WARN: failed to restore prior screen (%s)\n" % (self._saved_component or "HOME"))
        #     except Exception as e:
        #         sys.stderr.write("WARN: restore prior screen: %s\n" % e)
        self._cleanup_resources(
            release_presence=release_presence or was_active,
            disable_inversion=disable_inversion or was_active,
            restore_ime=was_active or disable_inversion,
        )
        return False

    def shell(self, *args: str, **kwargs: Any) -> tuple[int, str]:
        return guarded_shell(self.active, *args, **kwargs)

    def tap(self, x: int, y: int) -> None:
        if type(x) is not int or type(y) is not int:
            raise ValueError("tap coordinates must be exact ints")
        if x < 0 or y < 0 or x > _MAX_COORD or y > _MAX_COORD:
            raise ValueError("tap coordinates out of bounds")
        self.shell("input", "tap", str(x), str(y))

    def sleep(self, seconds: int | float) -> None:
        time.sleep(_validate_nonneg_duration(seconds))
