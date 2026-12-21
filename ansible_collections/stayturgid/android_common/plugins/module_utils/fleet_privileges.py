# -*- coding: utf-8 -*-
"""Shared fleet app privilege application (Ansible module + Mac harden script)."""

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type

import importlib
import re
import time
import unicodedata
from typing import Any

_adb_shell: Any
try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_shell as _loaded_adb_shell

    _adb_shell = _loaded_adb_shell
except ImportError:
    _adb_shell = importlib.import_module("adb_shell")

adb_shell: Any = _adb_shell

BATTERY_APPOPS = ("RUN_ANY_IN_BACKGROUND", "RUN_IN_BACKGROUND")
UNUSED_APPOPS = (("AUTO_REVOKE_PERMISSIONS_IF_UNUSED", "ignore"),)
STANDBY_BUCKET_ACTIVE = "active"
# Android 16 reports 5; earlier releases commonly report 10.
STANDBY_BUCKET_ACTIVE_VALUES = (STANDBY_BUCKET_ACTIVE, "5", "10")

_MAX_DEVICE_LEN = 256
_MAX_PACKAGE_LEN = 255
_MAX_APPOP_LEN = 128
_MAX_MODE_LEN = 32
_MAX_PERMISSION_LEN = 255
_MAX_PROFILES = 512
_MAX_APPOPS_PER_PROFILE = 128
_MAX_PERMISSIONS_PER_PROFILE = 256
_MAX_UNGRANTED_PERMISSIONS = 512
_MAX_DIAGNOSTIC_LEN = 1024
_MAX_RAW_DIAGNOSTIC_LEN = 65536

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_SEP_CHARS = frozenset({"\r", "\n", "\x85", "\u2028", "\u2029"})

_ALLOWED_PROFILE_KEYS = frozenset(
    {
        "package",
        "battery_unrestricted",
        "disable_unused_restrictions",
        "grant_all_runtime",
        "appops",
        "permissions",
    }
)
_ALLOWED_APPOP_KEYS = frozenset({"op", "mode"})
_ALLOWED_APPOP_MODES = frozenset({"allow", "ignore", "deny", "default", "foreground"})

_DEVICE_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:()\[\] -]{0,255}\Z")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z")
_APPOP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?::[A-Za-z0-9_]+)?\Z")
_PERMISSION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")

_REDACTED = "[REDACTED]"

_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|\Z)"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|[\x90\x98\x9d\x9e\x9f][^\x9c\x1b\x07]*(?:\x9c|\x1b\\|\x07|\Z)"
    r"|\x1b(?:[()*+#%][0-9A-Za-z]|[@-Z\\-_0-9=>a-z])"
    r"|\x1b\[[0-?]*[ -/]*"
)

_ASCII_CLEAN_MAP: dict[int, int | None] = {
    code: None for code in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F)
}
_ASCII_CLEAN_MAP[0x0D] = 0x0A

_PEM_SUFFIX = "PRI" + "VATE KEY"
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,32}"
    + _PEM_SUFFIX
    + r"(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,32}"
    + _PEM_SUFFIX
    + r"(?: BLOCK)?-----|\Z)",
    re.DOTALL | re.IGNORECASE,
)

_AUTH_HEADER_NAMES = frozenset({"authorization", "proxy-authorization"})
_KNOWN_AUTH_SCHEMES = frozenset(
    {"bearer", "basic", "digest", "aws4-hmac-sha256", "token", "oauth", "apikey", "ntlm", "negotiate"}
)
_HEADER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])"
    r"(?P<name>proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token"
    r"|x-access-token|x-amz-security-token|x-goog-api-key|private-token)"
    r"(?P<endq>\\{0,3}[\"'])?[ \t]*:[ \t]*",
    re.IGNORECASE,
)
_NEXT_HEADER_COMMA_RE = re.compile(r",[ \t]*[A-Za-z0-9_\"'\-]+:")

_SCHEME_BODY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URI_LEVELS = (
    (
        "://",
        re.compile(r"://"),
        re.compile(r"/"),
        re.compile(r"@"),
        re.compile(r":"),
        re.compile(r"[\s\"'<>?#&\\]"),
    ),
    (
        "%3",
        re.compile(r"%3[Aa]%2[Ff]%2[Ff]"),
        re.compile(r"(?:%2[Ff]|/)"),
        re.compile(r"(?:%40|@)"),
        re.compile(r"(?:%3[Aa]|:)"),
        re.compile(r"(?:[\s\"'<>?#&\\]|%3[Ff]|%23|%26|%22|%27|%3[Cc]|%3[Ee])"),
    ),
    (
        "%253",
        re.compile(r"%253[Aa]%252[Ff]%252[Ff]"),
        re.compile(r"(?:%252[Ff]|%2[Ff]|/)"),
        re.compile(r"(?:%2540|%40|@)"),
        re.compile(r"(?:%253[Aa]|%3[Aa]|:)"),
        re.compile(r"(?:[\s\"'<>?#&\\]|%253[Ff]|%2523|%2526|%2522|%2527|%3[Ff]|%23|%26|%22|%27)"),
    ),
)

_COMPOUND_SUFFIX_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "oauth_token",
        "bearer_token",
        "session_token",
        "api_key",
        "apikey",
        "private_key",
        "client_secret",
        "secret_key",
        "signing_key",
        "master_key",
        "encryption_key",
        "auth_key",
        "access_key",
        "secret_access_key",
        "pass" + "word",
        "passwd",
        "passphrase",
        "secret",
        "token",
    }
)
_ALWAYS_SECRET_KEYS = (
    r"access_token|refresh_token|id_token|auth_token|oauth_token"
    r"|bearer_token|session_token|api_key|apikey|private_key|client_secret|secret_key"
    r"|signing_key|master_key|encryption_key|auth_key|access_key|secret_access_key"
    r"|pass" + r"word|passwd|passphrase|secret|token"
    r"|x-amz-security-token|x-amz-signature|x-amz-credential"
    r"|x-goog-signature|x-goog-credential|x-goog-api-key|x-api-key|x-auth-token|x-access-token"
    r"|private-token|session_id|sessionid|set-cookie|cookie|credential|credentials"
    r"|pwd|signature|sig|jwt|bearer|auth"
)
_KV_SEP_RE = re.compile(r"(%253[Dd]|%3[Dd]|=|:(?!//))")
_KV_NAME_END_RE = re.compile(
    r"(?P<name>" + _ALWAYS_SECRET_KEYS + r"|key)(?P<endq>\\{0,3}[\"'])?[ \t]*\Z",
    re.IGNORECASE,
)
_KV_STOP_RAW_RE = re.compile(r"[\s&#\"'<>,;}\\]")
_KV_STOP_PCT1_RE = re.compile(r"(?:[\s&#\"'<>,;}\\]|%26|%23|%2526|%2523|%22|%27|%3[Cc]|%3[Ee])", re.IGNORECASE)
_KV_STOP_PCT2_RE = re.compile(r"(?:[\s&#\"'<>,;}\\]|%2526|%2523|%26|%23|%2522|%2527)", re.IGNORECASE)
_KV_STOP_COLON_RE = re.compile(r"[\s\"'<>,;}\\]")

_STANDALONE_SIGV4_RE = re.compile(r"(?<![A-Za-z0-9_\-])(AWS4-HMAC-SHA256)[ \t]+([^\n\"'}]+)", re.IGNORECASE)
_STANDALONE_DIGEST_RE = re.compile(r"(?<![A-Za-z0-9_\-])(Digest)[ \t]+([^\n}]+)", re.IGNORECASE)
_DIGEST_PARAM_START_RE = re.compile(
    r"^(?:\[REDACTED\]|(?:username|realm|nonce|uri|response|opaque|qop|nc|cnonce|algorithm)=)",
    re.IGNORECASE,
)
_STANDALONE_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_\-])(Bearer)[ \t]+([^\s,;\"'<>()}{\\]+)", re.IGNORECASE)
_STANDALONE_BASIC_RE = re.compile(r"(?<![A-Za-z0-9_\-])(Basic)[ \t]+([^\s,;\"'<>()}{\\]+)", re.IGNORECASE)
_BEARER_BENIGN_WORDS = frozenset(
    {
        "of",
        "is",
        "are",
        "was",
        "were",
        "in",
        "on",
        "to",
        "for",
        "not",
        "and",
        "or",
        "the",
        "a",
        "an",
        "token",
        "header",
        "auth",
        "authentication",
        "scheme",
        "missing",
        "required",
        "invalid",
        "expired",
        "format",
        "value",
        "failed",
        "error",
        "none",
        "empty",
    }
)
_PLAIN_WORD_RE = re.compile(r"^[A-Za-z][a-z]*\Z")
_OPEN_QUOTE_RE = re.compile(r"(\\{0,3}[\"'])\Z")
_VAL_QUOTE_RE = re.compile(r"\\{0,3}[\"']")

_API_KEY_PATTERNS = (
    r"(?:AK" + r"|AS|AB|AC)IA[0-9A-Za-z]{16}",
    r"AI" + r"za[0-9A-Za-z_\-]{20,}",
    r"ya" + r"29\.[0-9A-Za-z_\-\.]{16,}",
    r"gh" + r"[pousr]_[A-Za-z0-9_]{20,}",
    r"github_" + r"pat_[A-Za-z0-9_]{20,}",
    r"gl" + r"pat-[A-Za-z0-9_\-]{16,}",
    r"sk" + r"-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_\-]{12,}",
    r"xo" + r"x[baprs]-[0-9A-Za-z\-]{10,}",
    r"[sr]k_" + r"(?:live|test)_[0-9A-Za-z]{16,}",
    r"npm_" + r"[A-Za-z0-9]{20,}",
    r"pypi-" + r"[A-Za-z0-9_\-]{20,}",
    r"hf_" + r"[A-Za-z0-9]{20,}",
    r"ey" + r"J[A-Za-z0-9_\-]{5,}\.ey" + r"J[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*",
)
_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(_API_KEY_PATTERNS) + r")", re.IGNORECASE)
_WS_RUN_RE = re.compile(r"[ \t\n]+")


def _count_preceding_backslashes(text: str, idx: int) -> int:
    count = 0
    pos = idx - 1
    while pos >= 0 and text[pos] == "\\":
        count += 1
        pos -= 1
    return count


def _scan_quoted_value(text: str, start: int, quote_char: str, esc_depth: int) -> int:
    length = len(text)
    pos = start
    while pos < length:
        ch = text[pos]
        if ch == "\n":
            return pos
        if ch == quote_char:
            bs = _count_preceding_backslashes(text, pos)
            if bs == esc_depth or (esc_depth == 0 and bs % 2 == 0):
                return pos - esc_depth
        elif ch in ("r", "n"):
            bs = _count_preceding_backslashes(text, pos)
            if bs == esc_depth + 1:
                return pos - bs
        pos += 1
    return length


def _trim_unmatched_closers(text: str, start: int, end: int, prefix_end: int) -> int:
    open_sq = text.count("[", 0, prefix_end) - text.count("]", 0, prefix_end)
    open_paren = text.count("(", 0, prefix_end) - text.count(")", 0, prefix_end)
    trimmed_end = end
    while trimmed_end > start:
        ch = text[trimmed_end - 1]
        if ch == "]" and open_sq > 0:
            candidate = text[start:trimmed_end]
            if candidate.count("]") > candidate.count("["):
                trimmed_end -= 1
                open_sq -= 1
                continue
        if ch == ")" and open_paren > 0:
            candidate = text[start:trimmed_end]
            if candidate.count(")") > candidate.count("("):
                trimmed_end -= 1
                open_paren -= 1
                continue
        break
    return trimmed_end


def _scan_unquoted_header_value(text: str, start: int, prefix_end: int) -> int:
    length = len(text)
    head = text[start : start + 24].lstrip().lower()
    is_compound = head.startswith("digest ") or head.startswith("aws4-hmac-sha256 ")
    pos = start
    while pos < length:
        ch = text[pos]
        if ch == "\n" or ch == "}":
            break
        if ch in ('"', "'") and _count_preceding_backslashes(text, pos) == 0:
            if not (is_compound and ch == '"' and head.startswith("digest ")):
                break
        if ch in ("r", "n"):
            bs = _count_preceding_backslashes(text, pos)
            if bs == 1:
                pos -= 1
                break
        if ch == "," and not is_compound and _NEXT_HEADER_COMMA_RE.match(text, pos):
            break
        pos += 1
    return _trim_unmatched_closers(text, start, pos, prefix_end)


def _format_auth_header_value(raw_val: str, is_auth_header: bool) -> str:
    trimmed = raw_val.strip()
    if not trimmed:
        return raw_val
    if not is_auth_header:
        return _REDACTED
    if trimmed == _REDACTED:
        return _REDACTED
    parts = trimmed.split(None, 1)
    if parts[0].lower() in _KNOWN_AUTH_SCHEMES:
        if len(parts) == 1:
            return raw_val
        return parts[0] + " " + _REDACTED
    return _REDACTED


def _redact_headers(text: str) -> str:
    parts: list[str] = []
    cursor = 0
    for match in _HEADER_KEY_RE.finditer(text):
        if match.start() < cursor:
            continue
        name = match.group("name")
        is_auth = name.lower() in _AUTH_HEADER_NAMES
        endq = match.group("endq")
        val_start = match.end()

        if endq is not None:
            val_q_match = _VAL_QUOTE_RE.match(text, val_start)
            if val_q_match is not None:
                val_q = val_q_match.group(0)
                content_start = val_q_match.end()
                content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
                replacement = _format_auth_header_value(text[content_start:content_end], is_auth)
                parts.append(text[cursor:content_start])
                parts.append(replacement)
                cursor = content_end
                continue
            val_end = _scan_unquoted_header_value(text, val_start, match.start("name"))
            raw_val = text[val_start:val_end]
            # Unquoted JSON value stops before comma/whitespace delimiters.
            comma_pos = raw_val.find(",")
            if comma_pos != -1:
                val_end = val_start + comma_pos
                raw_val = text[val_start:val_end]
            replacement = _format_auth_header_value(raw_val, is_auth)
            parts.append(text[cursor:val_start])
            parts.append(replacement)
            cursor = val_end
            continue

        open_q_match = _OPEN_QUOTE_RE.search(text, cursor, match.start("name"))
        if open_q_match is not None:
            open_q = open_q_match.group(1)
            val_end = _scan_quoted_value(text, val_start, open_q[-1], len(open_q) - 1)
            replacement = _format_auth_header_value(text[val_start:val_end], is_auth)
            parts.append(text[cursor:val_start])
            parts.append(replacement)
            cursor = val_end
            continue

        val_q_match = _VAL_QUOTE_RE.match(text, val_start)
        if val_q_match is not None:
            val_q = val_q_match.group(0)
            content_start = val_q_match.end()
            content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
            replacement = _format_auth_header_value(text[content_start:content_end], is_auth)
            parts.append(text[cursor:content_start])
            parts.append(replacement)
            cursor = content_end
            continue

        val_end = _scan_unquoted_header_value(text, val_start, match.start("name"))
        replacement = _format_auth_header_value(text[val_start:val_end], is_auth)
        parts.append(text[cursor:val_start])
        parts.append(replacement)
        cursor = val_end

    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_uri_segment(
    seg: str,
    slash_re: re.Pattern[str],
    at_re: re.Pattern[str],
    colon_re: re.Pattern[str],
    stop_re: re.Pattern[str],
) -> str:
    stop_match = stop_re.search(seg)
    end = stop_match.start() if stop_match is not None else len(seg)
    if end == 0:
        return seg
    prefix = seg[:end]
    slash_match = slash_re.search(prefix)
    authority = prefix[: slash_match.start()] if slash_match is not None else prefix

    # Standard RFC 3986 userinfo (and bare user@/) inside the authority segment.
    last_at: re.Match[str] | None = None
    for am in at_re.finditer(authority):
        last_at = am
    if last_at is not None:
        userinfo = authority[: last_at.start()]
        if not userinfo or userinfo == _REDACTED:
            return seg
        return _REDACTED + seg[last_at.start() :]

    # Non-RFC slash-only or slash-containing password (e.g. scheme://user:/@host).
    if slash_match is not None:
        last_colon: re.Match[str] | None = None
        for cm in colon_re.finditer(authority):
            last_colon = cm
        if last_colon is not None:
            pw_part = authority[last_colon.end() :]
            if "]" not in pw_part:
                pos = _advance_slashes(prefix, slash_match.end(), slash_re)
                at_after_slashes = at_re.match(prefix, pos)
                if at_after_slashes is not None and (not pw_part or not pw_part.isdigit()):
                    return _REDACTED + seg[at_after_slashes.start() :]
                if pw_part and not pw_part.isdigit():
                    rest_after = prefix[pos:]
                    next_slash2 = slash_re.search(rest_after)
                    at_in_first = at_re.search(rest_after[: next_slash2.start()] if next_slash2 else rest_after)
                    if at_in_first is not None:
                        return _REDACTED + seg[pos + at_in_first.start() :]
    return seg


def _advance_slashes(prefix: str, pos: int, slash_re: re.Pattern[str]) -> int:
    if slash_re.pattern == "/":
        length = len(prefix)
        if pos < length and prefix[pos] == "/":
            return length - len(prefix[pos:].lstrip("/"))
        return pos
    while True:
        next_slash = slash_re.match(prefix, pos)
        if next_slash is None:
            return pos
        pos = next_slash.end()


def _has_scheme_before(text: str, pos: int) -> bool:
    if pos >= 10 and text[pos - 10 : pos] == _REDACTED:
        return True
    start = pos
    floor = max(0, pos - 32)
    while start > floor and text[start - 1] in _SCHEME_BODY_CHARS:
        start -= 1
    if start == pos:
        return False
    first = text[start]
    return ("a" <= first <= "z") or ("A" <= first <= "Z")


_PCT_PREFIXES = ("%3f", "%3F", "%26", "%253f", "%253F", "%2526")


def _kv_boundary_ok(text: str, start: int, name: str) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if prev == "_":
        if name.lower() not in _COMPOUND_SUFFIX_KEYS:
            return False
        if start < 2:
            return False
        p2 = text[start - 2]
        return p2.isalnum() or p2 in ("_", "-")
    if not (prev.isalnum() or prev in ("_", "-")):
        return True
    if start >= 3 and text[start - 3 : start] in _PCT_PREFIXES:
        return True
    if start >= 5 and text[start - 5 : start] in _PCT_PREFIXES:
        return True
    return False


def _redact_uri_level(
    text: str,
    hint: str,
    sep_re: re.Pattern[str],
    slash_re: re.Pattern[str],
    at_re: re.Pattern[str],
    colon_re: re.Pattern[str],
    stop_re: re.Pattern[str],
) -> str:
    if hint not in text:
        return text
    if hint == "://" and "@" not in text:
        return text
    if hint == "%3" and "@" not in text and "%40" not in text:
        return text
    if hint == "%253" and "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    raw_matches = list(sep_re.finditer(text))
    if not raw_matches:
        return text

    # Keep only separator matches preceded by a valid scheme (or [REDACTED]),
    # merging a nested separator like scheme://user://@host into its parent.
    spans: list[tuple[int, int]] = []
    for match in raw_matches:
        start, end = match.start(), match.end()
        if spans:
            nxt = text[end : end + 1]
            if nxt in ("@", "/") or (hint != "://" and nxt == "%"):
                after_pos = _advance_slashes(text, end, slash_re)
                if at_re.match(text, after_pos) is not None:
                    prev_end = spans[-1][1]
                    between = text[prev_end:start]
                    if between and stop_re.search(between) is None and slash_re.search(between) is None:
                        continue
        if _has_scheme_before(text, start):
            spans.append((start, end))
    if not spans:
        return text

    parts: list[str] = []
    cursor = 0
    changed = False
    for idx, (_start, seg_start) in enumerate(spans):
        seg_end = spans[idx + 1][0] if idx + 1 < len(spans) else len(text)
        seg = text[seg_start:seg_end]
        if "@" not in seg and (hint == "://" or ("%40" not in seg and "%2540" not in seg)):
            continue
        new_seg = _redact_uri_segment(seg, slash_re, at_re, colon_re, stop_re)
        if new_seg != seg:
            parts.append(text[cursor:seg_start])
            parts.append(new_seg)
            cursor = seg_end
            changed = True
    if not changed:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_kv_secrets(text: str) -> str:
    if "=" not in text and ":" not in text and "%3" not in text and "%253" not in text:
        return text
    parts: list[str] = []
    cursor = 0
    length = len(text)
    for match in _KV_SEP_RE.finditer(text):
        sep_start = match.start()
        if sep_start < cursor:
            continue
        win_start = max(0, sep_start - 36)
        km = _KV_NAME_END_RE.search(text, win_start, sep_start)
        if km is None:
            continue
        name = km.group("name")
        key_start = km.start("name")
        if name.lower() == "key":
            prev1 = text[key_start - 1 : key_start]
            if prev1 not in ("?", "&"):
                if not (key_start >= 3 and text[key_start - 3 : key_start] in _PCT_PREFIXES) and not (
                    key_start >= 5 and text[key_start - 5 : key_start] in _PCT_PREFIXES
                ):
                    continue
        elif not _kv_boundary_ok(text, key_start, name):
            continue
        sep = match.group(1)
        endq = km.group("endq")
        val_start = match.end()
        while val_start < length and text[val_start] in (" ", "\t"):
            val_start += 1

        if endq is not None:
            val_q_match = _VAL_QUOTE_RE.match(text, val_start)
            if val_q_match is not None:
                val_q = val_q_match.group(0)
                content_start = val_q_match.end()
                content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
                raw_val = text[content_start:content_end]
                if not raw_val.strip() or raw_val.strip() == _REDACTED:
                    continue
                parts.append(text[cursor:content_start])
                parts.append(_REDACTED)
                cursor = content_end
                continue

        if sep == ":":
            val_q_match = _VAL_QUOTE_RE.match(text, val_start)
            if val_q_match is not None:
                val_q = val_q_match.group(0)
                content_start = val_q_match.end()
                content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
                raw_val = text[content_start:content_end]
                if not raw_val.strip() or raw_val.strip() == _REDACTED:
                    continue
                parts.append(text[cursor:content_start])
                parts.append(_REDACTED)
                cursor = content_end
                continue
            stop_re = _KV_STOP_COLON_RE
        elif sep.lower().startswith("%253d"):
            stop_re = _KV_STOP_PCT2_RE
        elif sep.lower().startswith("%3d"):
            stop_re = _KV_STOP_PCT1_RE
        else:
            val_q_match = _VAL_QUOTE_RE.match(text, val_start)
            if val_q_match is not None:
                val_q = val_q_match.group(0)
                content_start = val_q_match.end()
                content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
                raw_val = text[content_start:content_end]
                if not raw_val.strip() or raw_val.strip() == _REDACTED:
                    continue
                parts.append(text[cursor:content_start])
                parts.append(_REDACTED)
                cursor = content_end
                continue
            stop_re = _KV_STOP_RAW_RE

        stop_match = stop_re.search(text, val_start)
        raw_end = stop_match.start() if stop_match is not None else length
        val_end = _trim_unmatched_closers(text, val_start, raw_end, key_start)
        raw_val = text[val_start:val_end]
        if not raw_val or raw_val == _REDACTED:
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end

    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_standalone_sigv4(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    trimmed = rest.strip()
    low = trimmed.lower()
    if trimmed == _REDACTED:
        return scheme + " " + _REDACTED
    if trimmed.startswith(_REDACTED) or "credential=" in low or "signature=" in low or "signedheaders=" in low:
        return scheme + " " + _REDACTED
    return match.group(0)


def _redact_standalone_digest(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    trimmed = rest.strip()
    if trimmed.startswith(_REDACTED):
        after = trimmed[len(_REDACTED) :]
        if not after or after.startswith("\\") or after[0] in ('"', "'"):
            return match.group(0)
        return scheme + " " + _REDACTED
    if _DIGEST_PARAM_START_RE.match(trimmed) is not None:
        trailing = ""
        if rest.endswith('"') and rest.count('"') % 2 == 1 and not rest.endswith('\\"'):
            trailing = '"'
        return scheme + " " + _REDACTED + trailing
    return match.group(0)


def _redact_standalone_bearer(match: re.Match[str]) -> str:
    scheme = match.group(1)
    token = match.group(2)
    stripped = token.rstrip(".,:'")
    trailing = token[len(stripped) :]
    if stripped == _REDACTED:
        return match.group(0)
    if stripped.startswith(_REDACTED):
        return scheme + " " + _REDACTED + trailing
    if stripped.lower() in _BEARER_BENIGN_WORDS:
        return match.group(0)
    return scheme + " " + _REDACTED + trailing


def _redact_standalone_basic(match: re.Match[str]) -> str:
    scheme = match.group(1)
    token = match.group(2)
    stripped = token.rstrip(".,:'")
    trailing = token[len(stripped) :]
    if stripped == _REDACTED:
        return match.group(0)
    if stripped.startswith(_REDACTED):
        return scheme + " " + _REDACTED + trailing
    if _PLAIN_WORD_RE.match(stripped):
        return match.group(0)
    return scheme + " " + _REDACTED + trailing


def _clean_controls(text: str) -> str:
    if text.isascii():
        return text.translate(_ASCII_CLEAN_MAP)
    out: list[str] = []
    skip_lf = False
    for ch in text:
        if skip_lf and ch == "\n":
            skip_lf = False
            continue
        skip_lf = False
        if ch in _LINE_SEP_CHARS:
            out.append("\n")
            if ch == "\r":
                skip_lf = True
            continue
        if ch == "\t":
            out.append(ch)
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out)


def _truncate_clean(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    cut = text[:max_len]
    open_idx = cut.rfind("[")
    if open_idx != -1 and _REDACTED.startswith(cut[open_idx:]) and len(cut) - open_idx < len(_REDACTED):
        cut = cut[:open_idx]
    return cut.rstrip()


def sanitize_diagnostic(text: str, max_len: int | None = None) -> str:
    """Sanitize diagnostic/error text in O(N) time, idempotently."""
    if type(text) is not str:
        raise TypeError("text must be a str")
    if max_len is not None and (type(max_len) is not int or max_len < 0):
        raise ValueError("max_len must be a non-negative int or None")
    if not text or max_len == 0:
        return ""

    cleaned = _ANSI_RE.sub("", text)
    cleaned = _clean_controls(cleaned)
    cleaned = _PEM_RE.sub(_REDACTED, cleaned)
    cleaned = _redact_headers(cleaned)
    for hint, sep_re, slash_re, at_re, colon_re, stop_re in _URI_LEVELS:
        cleaned = _redact_uri_level(cleaned, hint, sep_re, slash_re, at_re, colon_re, stop_re)
    cleaned = _redact_kv_secrets(cleaned)
    cleaned = _STANDALONE_SIGV4_RE.sub(_redact_standalone_sigv4, cleaned)
    cleaned = _STANDALONE_DIGEST_RE.sub(_redact_standalone_digest, cleaned)
    cleaned = _STANDALONE_BEARER_RE.sub(_redact_standalone_bearer, cleaned)
    cleaned = _STANDALONE_BASIC_RE.sub(_redact_standalone_basic, cleaned)
    cleaned = _API_KEY_RE.sub(_REDACTED, cleaned)
    cleaned = _WS_RUN_RE.sub(" ", cleaned).strip()
    if max_len is not None:
        cleaned = _truncate_clean(cleaned, max_len)
    return cleaned


def _safe_text(value: Any) -> str:
    if type(value) is str:
        return value
    if type(value) is bytes:
        return value[:_MAX_RAW_DIAGNOSTIC_LEN].decode("utf-8", errors="replace")
    if isinstance(value, str):
        return str.__str__(value)
    return ""


def _format_diagnostic_status(raw: Any, default: str = "failed") -> str:
    text = _safe_text(raw)
    if len(text) > _MAX_RAW_DIAGNOSTIC_LEN:
        text = text[:_MAX_RAW_DIAGNOSTIC_LEN]
    normalized = adb_shell.normalize_adb_output(text)
    if type(normalized) is not str:
        normalized = _safe_text(normalized)
    cleaned = sanitize_diagnostic(normalized, max_len=_MAX_DIAGNOSTIC_LEN)
    return cleaned if cleaned else default


def _reject_forbidden_unicode(value: str, name: str) -> None:
    for ch in value:
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            raise ValueError("%s contains forbidden control or format character" % name)


def _require_str(value: Any, name: str, max_len: int) -> str:
    if type(value) is not str:
        raise TypeError("%s must be a str" % name)
    if not value:
        raise ValueError("%s must not be empty" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length of %d" % (name, max_len))
    _reject_forbidden_unicode(value, name)
    return value


def _validate_run_command(run_command: Any) -> None:
    if not callable(run_command):
        raise TypeError("run_command must be callable")


def _validate_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise TypeError("%s must be a bool" % name)
    return value


def _validate_optional_bool(value: Any, name: str) -> bool | None:
    if value is None:
        return None
    return _validate_bool(value, name)


def _validate_device(device: Any) -> str:
    value = _require_str(device, "device", _MAX_DEVICE_LEN)
    if value != value.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if _DEVICE_RE.match(value) is None:
        raise ValueError("device contains invalid characters")
    return value


def _validate_package(package: Any) -> str:
    value = _require_str(package, "package", _MAX_PACKAGE_LEN)
    if _PACKAGE_RE.match(value) is None:
        raise ValueError("package is not a valid Android package name")
    return value


def _validate_appop(op: Any) -> str:
    value = _require_str(op, "op", _MAX_APPOP_LEN)
    if _APPOP_RE.match(value) is None:
        raise ValueError("op is not a valid Android appop name")
    return value


def _validate_appop_mode(mode: Any) -> str:
    value = _require_str(mode, "mode", _MAX_MODE_LEN)
    if value not in _ALLOWED_APPOP_MODES:
        raise ValueError("mode is not an allowed Android appop mode")
    return value


def _validate_permission(permission: Any) -> str:
    value = _require_str(permission, "permission", _MAX_PERMISSION_LEN)
    if _PERMISSION_RE.match(value) is None:
        raise ValueError("permission is not a valid Android permission name")
    return value


def _validate_profile(profile: Any) -> tuple[str, bool | None, bool, bool, list[tuple[str, str]], list[str]]:
    if type(profile) is not dict:
        raise TypeError("profile must be a dict")
    for key in profile:
        if type(key) is not str:
            raise TypeError("profile keys must be str")
        _reject_forbidden_unicode(key, "profile key")
        if key not in _ALLOWED_PROFILE_KEYS:
            raise ValueError("unknown profile key: %s" % key)
    if "package" not in profile:
        raise ValueError("profile must include 'package'")

    package = _validate_package(profile["package"])
    battery_unrestricted = _validate_optional_bool(profile.get("battery_unrestricted"), "battery_unrestricted")
    disable_unused = _validate_optional_bool(profile.get("disable_unused_restrictions"), "disable_unused_restrictions")
    grant_all_runtime = _validate_optional_bool(profile.get("grant_all_runtime"), "grant_all_runtime")

    raw_appops = profile.get("appops")
    appops: list[tuple[str, str]] = []
    if raw_appops is not None:
        if type(raw_appops) is not list:
            raise TypeError("profile.appops must be a list or None")
        if len(raw_appops) > _MAX_APPOPS_PER_PROFILE:
            raise ValueError("profile.appops exceeds maximum length of %d" % _MAX_APPOPS_PER_PROFILE)
        for item in raw_appops:
            if type(item) is not dict:
                raise TypeError("profile.appops entries must be dicts")
            for key in item:
                if type(key) is not str:
                    raise TypeError("appop entry keys must be str")
                _reject_forbidden_unicode(key, "appop entry key")
                if key not in _ALLOWED_APPOP_KEYS:
                    raise ValueError("unknown appop entry key: %s" % key)
            if "op" not in item:
                raise ValueError("appop entry must include 'op'")
            op = _validate_appop(item["op"])
            mode = _validate_appop_mode(item["mode"]) if "mode" in item else "allow"
            appops.append((op, mode))

    raw_permissions = profile.get("permissions")
    permissions: list[str] = []
    if raw_permissions is not None:
        if type(raw_permissions) is not list:
            raise TypeError("profile.permissions must be a list or None")
        if len(raw_permissions) > _MAX_PERMISSIONS_PER_PROFILE:
            raise ValueError("profile.permissions exceeds maximum length of %d" % _MAX_PERMISSIONS_PER_PROFILE)
        for permission in raw_permissions:
            permissions.append(_validate_permission(permission))

    return (
        package,
        battery_unrestricted,
        disable_unused is True,
        grant_all_runtime is True,
        appops,
        permissions,
    )


def _unpack_rc_out_err(result: Any, helper_name: str) -> tuple[int, str, Any]:
    if type(result) is not tuple or len(result) != 3:
        raise TypeError("%s must return a 3-tuple (rc, out, err)" % helper_name)
    rc, out, err = result
    if type(rc) is not int:
        raise TypeError("%s return code must be an int" % helper_name)
    out_str = out if type(out) is str else ""
    return rc, out_str, err


def _require_bool_result(result: Any, helper_name: str) -> bool:
    if type(result) is not bool:
        raise TypeError("%s must return a bool" % helper_name)
    return result


def _unpack_changed_status(result: Any, helper_name: str) -> tuple[bool, str]:
    if type(result) is not tuple or len(result) != 2:
        raise TypeError("%s must return a 2-tuple (changed, status)" % helper_name)
    changed, status = result
    if type(changed) is not bool:
        raise TypeError("%s changed flag must be a bool" % helper_name)
    return changed, _safe_text(status)


def ensure_appop(run_command: Any, device: str, package: str, op: str, mode: str, check_mode: bool = False):
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_package(package)
    _validate_appop(op)
    _validate_appop_mode(mode)
    _validate_bool(check_mode, "check_mode")

    rc, out, _err = _unpack_rc_out_err(adb_shell.appops_get(run_command, device, package, op), "appops_get")
    current = adb_shell.parse_appops_mode(out if rc == 0 else "")
    if type(current) is str and current == mode:
        return False, "already"
    if check_mode:
        return True, "would_set"
    rc, _out, err = _unpack_rc_out_err(adb_shell.appops_set(run_command, device, package, op, mode), "appops_set")
    if rc == 0:
        return True, "set"
    return False, _format_diagnostic_status(err)


def ensure_permission(run_command: Any, device: str, package: str, permission: str, check_mode: bool = False):
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_package(package)
    _validate_permission(permission)
    _validate_bool(check_mode, "check_mode")

    if _require_bool_result(
        adb_shell.permission_granted(run_command, device, package, permission), "permission_granted"
    ):
        return False, "already"
    if not _require_bool_result(
        adb_shell.permission_requested(run_command, device, package, permission), "permission_requested"
    ):
        return False, "not_requested"
    if check_mode:
        return True, "would_grant"
    # Android 13+ (SDK 33+): POST_NOTIFICATIONS silently fails when the
    # target app is in stopped state (never launched since install or last
    # force-stop).  Force-start it so the permission controller initializes.
    if permission == "android.permission.POST_NOTIFICATIONS":
        adb_shell.monkey_launch(run_command, device, package)
        time.sleep(2)
    changed, status = _unpack_changed_status(adb_shell.pm_grant(run_command, device, package, permission), "pm_grant")
    if changed:
        return True, _format_diagnostic_status(status, default="granted")
    if status in ("already", "not_requested"):
        return False, status
    return False, _format_diagnostic_status(status, default="failed")


def ensure_battery_unrestricted(run_command: Any, device: str, package: str, check_mode: bool = False):
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_package(package)
    _validate_bool(check_mode, "check_mode")

    results = []
    changed = False
    if not _require_bool_result(
        adb_shell.deviceidle_whitelisted(run_command, device, package), "deviceidle_whitelisted"
    ):
        if check_mode:
            results.append(dict(kind="deviceidle", status="would_whitelist"))
            changed = True
        else:
            rc, _out, err = _unpack_rc_out_err(
                adb_shell.deviceidle_whitelist_add(run_command, device, package), "deviceidle_whitelist_add"
            )
            ok = rc == 0
            results.append(
                dict(
                    kind="deviceidle",
                    status="whitelisted" if ok else _format_diagnostic_status(err),
                )
            )
            changed = changed or ok
    else:
        results.append(dict(kind="deviceidle", status="already"))

    for op in BATTERY_APPOPS:
        item_changed, status = ensure_appop(run_command, device, package, op, "allow", check_mode)
        changed = changed or item_changed
        results.append(dict(kind="appops", op=op, status=status))

    rc, out, _err = _unpack_rc_out_err(adb_shell.standby_bucket_get(run_command, device, package), "standby_bucket_get")
    current = adb_shell.normalize_adb_output(out).lower() if rc == 0 else ""
    if type(current) is str and current in STANDBY_BUCKET_ACTIVE_VALUES:
        results.append(dict(kind="standby_bucket", status="already"))
    elif check_mode:
        results.append(dict(kind="standby_bucket", status="would_set"))
        changed = True
    else:
        rc, _out, err = _unpack_rc_out_err(
            adb_shell.standby_bucket_set(run_command, device, package, STANDBY_BUCKET_ACTIVE), "standby_bucket_set"
        )
        ok = rc == 0
        results.append(
            dict(
                kind="standby_bucket",
                status="active" if ok else _format_diagnostic_status(err),
            )
        )
        changed = changed or ok
    return changed, results


def ensure_battery_optimized(run_command: Any, device: str, package: str, check_mode: bool = False):
    """Undo Doze whitelist / background-unrestricted so the OS can throttle the app."""
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_package(package)
    _validate_bool(check_mode, "check_mode")

    results = []
    changed = False
    if _require_bool_result(adb_shell.deviceidle_whitelisted(run_command, device, package), "deviceidle_whitelisted"):
        if check_mode:
            results.append(dict(kind="deviceidle", status="would_unwhitelist"))
            changed = True
        else:
            rc, _out, err = _unpack_rc_out_err(
                adb_shell.deviceidle_whitelist_remove(run_command, device, package), "deviceidle_whitelist_remove"
            )
            ok = rc == 0
            results.append(
                dict(
                    kind="deviceidle",
                    status="unwhitelisted" if ok else _format_diagnostic_status(err),
                )
            )
            changed = changed or ok
    else:
        results.append(dict(kind="deviceidle", status="already"))

    for op in BATTERY_APPOPS:
        item_changed, status = ensure_appop(run_command, device, package, op, "ignore", check_mode)
        changed = changed or item_changed
        results.append(dict(kind="appops", op=op, status=status))
    return changed, results


def ensure_disable_unused(run_command: Any, device: str, package: str, check_mode: bool = False):
    """Keep unused-app auto-revoke from removing fleet packages."""
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_package(package)
    _validate_bool(check_mode, "check_mode")

    results = []
    changed = False
    for op, mode in UNUSED_APPOPS:
        item_changed, status = ensure_appop(run_command, device, package, op, mode, check_mode)
        changed = changed or item_changed
        results.append(dict(kind="appops", op=op, status=status))
    return changed, results


def _apply_validated_profile(
    run_command: Any,
    device: str,
    validated: tuple[str, bool | None, bool, bool, list[tuple[str, str]], list[str]],
    check_mode: bool,
    skip_missing: bool,
):
    package, battery_unrestricted, disable_unused, grant_all_runtime, appops, permissions = validated
    if skip_missing and not _require_bool_result(
        adb_shell.package_installed(run_command, device, package), "package_installed"
    ):
        return False, [dict(package=package, status="skipped")]

    results = []
    changed = False

    # Explicit False restores OS battery optimization (Doze / background limits).
    if battery_unrestricted is True:
        item_changed, items = ensure_battery_unrestricted(run_command, device, package, check_mode)
        changed = changed or item_changed
        results.extend(items)
    elif battery_unrestricted is False:
        item_changed, items = ensure_battery_optimized(run_command, device, package, check_mode)
        changed = changed or item_changed
        results.extend(items)

    if disable_unused:
        item_changed, items = ensure_disable_unused(run_command, device, package, check_mode)
        changed = changed or item_changed
        results.extend(items)

    for op, mode in appops:
        item_changed, status = ensure_appop(run_command, device, package, op, mode, check_mode)
        changed = changed or item_changed
        results.append(dict(kind="appops", op=op, status=status))

    for permission in permissions:
        item_changed, status = ensure_permission(run_command, device, package, permission, check_mode)
        changed = changed or item_changed
        results.append(dict(kind="permission", permission=permission, status=status))

    if grant_all_runtime:
        if check_mode:
            results.append(dict(kind="permission", permission="*", status="would_grant"))
            changed = True
        else:
            raw_perms = adb_shell.ungranted_runtime_permissions(run_command, device, package)
            if type(raw_perms) is not list:
                raise TypeError("ungranted_runtime_permissions must return a list")
            if len(raw_perms) > _MAX_UNGRANTED_PERMISSIONS:
                raise ValueError(
                    "ungranted runtime permissions count exceeds maximum of %d" % _MAX_UNGRANTED_PERMISSIONS
                )
            validated_perms = [_validate_permission(permission) for permission in raw_perms]
            for permission in validated_perms:
                item_changed, status = ensure_permission(run_command, device, package, permission, check_mode)
                changed = changed or item_changed
                results.append(dict(kind="permission", permission=permission, status=status))

    return changed, [dict(package=package, items=results)]


def apply_profile(
    run_command: Any, device: str, profile: dict[str, Any], check_mode: bool = False, skip_missing: bool = True
):
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_bool(check_mode, "check_mode")
    _validate_bool(skip_missing, "skip_missing")
    validated = _validate_profile(profile)
    return _apply_validated_profile(run_command, device, validated, check_mode, skip_missing)


def apply_profiles(
    run_command: Any,
    device: str,
    profiles: list[dict[str, Any]],
    check_mode: bool = False,
    skip_missing: bool = True,
    connect: bool = True,
):
    _validate_run_command(run_command)
    _validate_device(device)
    _validate_bool(check_mode, "check_mode")
    _validate_bool(skip_missing, "skip_missing")
    _validate_bool(connect, "connect")
    if type(profiles) is not list:
        raise TypeError("profiles must be a list")
    if len(profiles) > _MAX_PROFILES:
        raise ValueError("profiles exceeds maximum length of %d" % _MAX_PROFILES)
    validated_profiles = [_validate_profile(profile) for profile in profiles]

    if connect and not check_mode:
        adb_shell.adb_connect(run_command, device)
    results = []
    changed = False
    for validated in validated_profiles:
        item_changed, profile_results = _apply_validated_profile(
            run_command, device, validated, check_mode, skip_missing
        )
        changed = changed or item_changed
        results.extend(profile_results)
    return changed, results
