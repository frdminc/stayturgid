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
    {"bearer", "basic", "digest", "aws4-hmac-sha256", "token", "oauth", "apikey", "ntlm", "negotiate", "hawk"}
)
_HEADER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])"
    r"(?P<name>proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token"
    r"|x-access-token|x-amz-security-token|x-goog-api-key|private-token)"
    r"(?P<endq>\\{0,3}[\"'])?[ \t]*:[ \t]*",
    re.IGNORECASE,
)
_NEXT_HEADER_COMMA_RE = re.compile(r",[ \t]*[A-Za-z0-9_\"'\-]+:")
_NEXT_HDR_LINE_RE = re.compile(r"[A-Za-z][A-Za-z0-9\-]*:(?:[ \t]|\Z)")
_UNQUOTED_HDR_STOP_RE = re.compile(r"[\n}\"'\\, \t]")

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
_BOUNDARY_ONLY_KV_KEYS = frozenset({"key", "sid", "code"})
_SECRET_KEY_NAMES = (
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "id_token",
    "id-token",
    "auth_token",
    "auth-token",
    "oauth_token",
    "oauth-token",
    "bearer_token",
    "bearer-token",
    "session_token",
    "session-token",
    "api_key",
    "api-key",
    "apikey",
    "private_key",
    "private-key",
    "client_secret",
    "client-secret",
    "secret_key",
    "secret-key",
    "signing_key",
    "signing-key",
    "master_key",
    "master-key",
    "encryption_key",
    "encryption-key",
    "auth_key",
    "auth-key",
    "access_key",
    "access-key",
    "secret_access_key",
    "secret-access-key",
    "pass" + "word",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "x-amz-security-token",
    "x-amz-signature",
    "x-amz-credential",
    "x-goog-signature",
    "x-goog-credential",
    "x-goog-api-key",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "private-token",
    "session_id",
    "session-id",
    "sessionid",
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "cfid",
    "cftoken",
    "csrf_token",
    "csrf-token",
    "xsrf_token",
    "xsrf-token",
    "set-cookie",
    "cookie",
    "credential",
    "credentials",
    "pwd",
    "signature",
    "sig",
    "jwt",
    "bearer",
    "auth",
)
_ALL_KV_KEYS = _SECRET_KEY_NAMES + ("key", "sid", "code")
_ALL_KV_KEYS_SET = frozenset(_ALL_KV_KEYS)
_MAX_KV_KEY_LEN = max(len(k) for k in _ALL_KV_KEYS)
_MIN_KV_KEY_LEN = min(len(k) for k in _ALL_KV_KEYS)
_KV_KEYS_BY_LAST: dict[str, tuple[str, ...]] = {}
for _last in frozenset(k[-1] for k in _ALL_KV_KEYS):
    _group = tuple(sorted((k for k in _ALL_KV_KEYS if k[-1] == _last), key=len, reverse=True))
    _KV_KEYS_BY_LAST[_last] = _group
    _KV_KEYS_BY_LAST[_last.upper()] = _group
_KV_LAST2_SET = frozenset(
    c1 + c2 for k in _ALL_KV_KEYS for c1 in (k[-2], k[-2].upper()) for c2 in (k[-1], k[-1].upper())
)
_KV_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-")
_HDR_FIRST_CHARS = frozenset("AaPpSsCcXx")
_KV_PCT_WINDOW = 48
_KV_SEP_RE = re.compile(r"(%253[Dd]|%3[Dd]|=|:(?!//))")
_KV_STOP_RAW_RE = re.compile(r"[\s&#\"'<>,;}\\]")
_KV_STOP_PCT1_RE = re.compile(
    r"(?:[\s&#\"'<>,;}\\]|%26|%23|%3[Bb]|%2526|%2523|%253[Bb]|%22|%27|%3[Cc]|%3[Ee])",
    re.IGNORECASE,
)
_KV_STOP_PCT2_RE = re.compile(
    r"(?:[\s&#\"'<>,;}\\]|%2526|%2523|%253[Bb]|%26|%23|%3[Bb]|%2522|%2527)",
    re.IGNORECASE,
)
_KV_STOP_MATRIX_RAW_RE = re.compile(r"[\s&#\"'<>,;}/\\]")
_KV_STOP_MATRIX_PCT1_RE = re.compile(
    r"(?:[\s&#\"'<>,;}/\\]|%2[Ff]|%26|%23|%3[Bb]|%252[Ff]|%2526|%2523|%253[Bb]|%22|%27|%3[Cc]|%3[Ee])",
    re.IGNORECASE,
)
_KV_STOP_MATRIX_PCT2_RE = re.compile(
    r"(?:[\s&#\"'<>,;}/\\]|%252[Ff]|%2[Ff]|%2526|%2523|%253[Bb]|%26|%23|%3[Bb]|%2522|%2527)",
    re.IGNORECASE,
)
_KV_STOP_COLON_RE = re.compile(r"[\s\"'<>,;}\\]")
_NEXT_HDR_START_RE = re.compile(r"[A-Za-z][A-Za-z0-9\-]*[ \t]*:")
_BARE_AT_DELIM_CHARS = frozenset(" \t\n\"'<>?#&,;()={}\\/")
_PROTO_REL_DELIM_CHARS = frozenset(" \t\n\"'<>()[]{},;=?&#\\")
_BENIGN_AT_PREFIXES = frozenset({"mailto", "sip", "sips", "xmpp", "acct", "news", "mid", "cid", "urn"})
_PROTO_REL_LEVELS = (
    (
        "//",
        re.compile(r"//"),
        re.compile(r"/"),
        re.compile(r"@"),
        re.compile(r":"),
        re.compile(r"[\s\"'<>?#&\\]"),
        0,
    ),
    (
        "%2f%2f",
        re.compile(r"%2[Ff]%2[Ff]"),
        re.compile(r"(?:%2[Ff]|/)"),
        re.compile(r"(?:%40|@)"),
        re.compile(r"(?:%3[Aa]|:)"),
        re.compile(r"(?:[\s\"'<>?#&\\]|%3[Ff]|%23|%26|%22|%27|%3[Cc]|%3[Ee])"),
        1,
    ),
    (
        "%252f%252f",
        re.compile(r"%252[Ff]%252[Ff]"),
        re.compile(r"(?:%252[Ff]|%2[Ff]|/)"),
        re.compile(r"(?:%2540|%40|@)"),
        re.compile(r"(?:%253[Aa]|%3[Aa]|:)"),
        re.compile(r"(?:[\s\"'<>?#&\\]|%253[Ff]|%2523|%2526|%2522|%2527|%3[Ff]|%23|%26|%22|%27)"),
        2,
    ),
)
_BARE_AT_LEVELS = (
    ("@", re.compile(r"@"), re.compile(r"/"), re.compile(r":"), re.compile(r"[\s\"'<>?#&,;(){}\\]"), 0),
    (
        "%40",
        re.compile(r"%40"),
        re.compile(r"(?:%2[Ff]|/)"),
        re.compile(r"(?:%3[Aa]|:)"),
        re.compile(r"(?:[\s\"'<>?#&,;(){}\\]|%3[Ff]|%23|%26|%3[Bb]|%22|%27|%3[Cc]|%3[Ee])"),
        1,
    ),
    (
        "%2540",
        re.compile(r"%2540"),
        re.compile(r"(?:%252[Ff]|%2[Ff]|/)"),
        re.compile(r"(?:%253[Aa]|%3[Aa]|:)"),
        re.compile(r"(?:[\s\"'<>?#&,;(){}\\]|%253[Ff]|%2523|%2526|%253[Bb]|%2522|%2527|%3[Ff]|%23|%26|%3[Bb]|%22|%27)"),
        2,
    ),
)

_STANDALONE_SIGV4_RE = re.compile(r"(?<![A-Za-z0-9_\-])(AWS4-HMAC-SHA256)[ \t]+([^\n\"'}]+)", re.IGNORECASE)
_STANDALONE_DIGEST_RE = re.compile(r"(?<![A-Za-z0-9_\-])(Digest)[ \t]+([^\n}]+)", re.IGNORECASE)
_DIGEST_PARAM_START_RE = re.compile(
    r"^(?:\[REDACTED\]|(?:username|realm|nonce|uri|response|opaque|qop|nc|cnonce|algorithm)=)",
    re.IGNORECASE,
)
_STANDALONE_HAWK_RE = re.compile(r"(?<![A-Za-z0-9_\-])(Hawk)[ \t]+([^\n}]+)", re.IGNORECASE)
_HAWK_PARAM_START_RE = re.compile(
    r"^(?:\[REDACTED\]|(?:id|ts|nonce|ext|mac|hash|dlg|app)=)",
    re.IGNORECASE,
)
_SLASH_RAW_RE = re.compile(r"/")
_SLASH_PCT1_RE = re.compile(r"(?:%2[Ff]|/)")
_SLASH_PCT2_RE = re.compile(r"(?:%252[Ff]|%2[Ff]|/)")
_STANDALONE_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(Bearer)[ \t]+"
    r"(\\{0,3}\"\[REDACTED\]\\{0,3}\"|\\{0,3}'\[REDACTED\]\\{0,3}'|\\{0,3}[\"']|[^\s,;\"'<>()}{\\]+)",
    re.IGNORECASE,
)
_STANDALONE_BASIC_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(Basic)[ \t]+"
    r"(\\{0,3}\"\[REDACTED\]\\{0,3}\"|\\{0,3}'\[REDACTED\]\\{0,3}'|\\{0,3}[\"']|[^\s,;\"'<>()}{\\]+)",
    re.IGNORECASE,
)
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
    r"xa" + r"i-[A-Za-z0-9_\-]{12,}",
    r"xo" + r"x[baprs]-[0-9A-Za-z\-]{10,}",
    r"[sr]k_" + r"(?:live|test)_[0-9A-Za-z]{16,}",
    r"npm_" + r"[A-Za-z0-9]{20,}",
    r"pypi-" + r"[A-Za-z0-9_\-]{20,}",
    r"hf_" + r"[A-Za-z0-9]{20,}",
    r"[A-Za-z0-9_\-]{20,32}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{24,64}",
    r"ey" + r"J[A-Za-z0-9_\-]{5,}\.ey" + r"J[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*",
)
_API_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(_API_KEY_PATTERNS) + r")", re.IGNORECASE)
_SLACK_SEP = r"(?:/|%2[Ff]|%252[Ff])"
_SLACK_WEBHOOK_RE = re.compile(
    r"(hooks\.slack"
    + r"(?:-gov)?\.com"
    + _SLACK_SEP
    + r"services"
    + _SLACK_SEP
    + r")"
    + r"(?!\[REDACTED\](?!(?:[A-Za-z0-9_\-]|"
    + _SLACK_SEP
    + r"[A-Za-z0-9_\-])))"
    + r"(?:\[REDACTED\][A-Za-z0-9_\-]*|[A-Za-z0-9_\-]+)"
    + r"(?:"
    + _SLACK_SEP
    + r"[A-Za-z0-9_\-]+)*",
    re.IGNORECASE,
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])--"
    r"(?:"
    r"access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|oauth[-_]token|bearer[-_]token|session[-_]token"
    r"|api[-_]key|apikey|private[-_]key|secret[-_]key|signing[-_]key|master[-_]key|encryption[-_]key"
    r"|auth[-_]key|access[-_]key|secret[-_]access[-_]key|client[-_]secret"
    r"|pass" + r"word|passwd|passphrase|secret|token|bearer|csrf[-_]token|xsrf[-_]token|session[-_]id"
    r")"
    r"(?P<sep>=|[ \t]+)",
    re.IGNORECASE,
)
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


def _trim_unmatched_closers(
    text: str,
    start: int,
    end: int,
    open_sq: int,
    open_paren: int,
) -> int:
    if end <= start or (open_sq <= 0 and open_paren <= 0) or text[end - 1] not in ("]", ")"):
        return end
    excess_sq = text.count("]", start, end) - text.count("[", start, end) if open_sq > 0 else 0
    excess_paren = text.count(")", start, end) - text.count("(", start, end) if open_paren > 0 else 0
    trimmed_end = end
    while trimmed_end > start:
        ch = text[trimmed_end - 1]
        if ch == "]" and open_sq > 0 and excess_sq > 0:
            trimmed_end -= 1
            open_sq -= 1
            excess_sq -= 1
            continue
        if ch == ")" and open_paren > 0 and excess_paren > 0:
            trimmed_end -= 1
            open_paren -= 1
            excess_paren -= 1
            continue
        break
    return trimmed_end


def _trim_header_closers(text: str, start: int, end: int, prefix_end: int, bal: list[int]) -> int:
    if end <= start:
        return end
    last_ch = text[end - 1]
    if last_ch == "]":
        if not bal[0]:
            return end
    elif last_ch == ")":
        if not bal[3]:
            return end
    else:
        return end
    if bal[0] and bal[1] < prefix_end:
        bal[2] += text.count("[", bal[1], prefix_end) - text.count("]", bal[1], prefix_end)
        bal[1] = prefix_end
    if bal[3] and bal[4] < prefix_end:
        bal[5] += text.count("(", bal[4], prefix_end) - text.count(")", bal[4], prefix_end)
        bal[4] = prefix_end
    return _trim_unmatched_closers(text, start, end, bal[2] if bal[0] else 0, bal[5] if bal[3] else 0)


def _redacted_quote_end(text: str, pos: int) -> int:
    val_q_match = _VAL_QUOTE_RE.match(text, pos)
    if val_q_match is None:
        return -1
    val_q = val_q_match.group(0)
    content_start = val_q_match.end()
    content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
    if text[content_start:content_end].strip() != _REDACTED:
        return -1
    close_end = content_end + len(val_q)
    if close_end <= len(text) and text[content_end:close_end] == val_q:
        return close_end
    return -1


def _scan_unquoted_header_value(
    text: str,
    start: int,
    prefix_end: int,
    bal_state: list[int],
    allow_quoted_smug: bool = False,
) -> int:
    length = len(text)
    if start < length and text[start] == "[":
        first_word = ""
        is_compound = False
        is_auth_scheme = False
    else:
        head = text[start : start + 24].lstrip().lower()
        head_parts = head.split(None, 1)
        first_word = head_parts[0] if head_parts else ""
        is_compound = first_word in ("digest", "aws4-hmac-sha256", "hawk") and len(head_parts) > 1
        is_auth_scheme = first_word in _KNOWN_AUTH_SCHEMES
        if not is_compound and start < length:
            first_ch = text[start]
            if (("a" <= first_ch <= "z") or ("A" <= first_ch <= "Z")) and _NEXT_HDR_LINE_RE.match(
                text, start
            ) is not None:
                return start
    in_dquote = False
    pos = start
    stop_search = _UNQUOTED_HDR_STOP_RE.search
    while pos < length:
        stop_m = stop_search(text, pos)
        if stop_m is None:
            pos = length
            break
        pos = stop_m.start()
        ch = text[pos]
        if ch == "\n" or ch == "}":
            break
        if ch == "\\":
            bs_end = pos + 1
            while bs_end < length and text[bs_end] == "\\":
                bs_end += 1
            if bs_end - pos == 1 and bs_end < length and text[bs_end] in ("r", "n"):
                break
            pos = bs_end + 1 if (bs_end < length and text[bs_end] in ('"', "'")) else bs_end
            continue
        if ch in ('"', "'"):
            if is_compound and ch == '"' and first_word in ("digest", "hawk"):
                in_dquote = not in_dquote
                pos += 1
                continue
            eq_inner_quote = (
                pos > start
                and text[pos - 1] == "="
                and pos + 1 < length
                and text[pos + 1] not in (",", ";", "}", "]", ")", "\n", " ", "\t")
            )
            if is_auth_scheme or allow_quoted_smug or eq_inner_quote:
                rq_end = _redacted_quote_end(text, pos)
                if rq_end != -1:
                    pos = rq_end
                    continue
                if allow_quoted_smug or eq_inner_quote:
                    # Skip an inner quoted smuggled token, but never swallow an outer closing quote.
                    close_end = _scan_quoted_value(text, pos + 1, ch, 0)
                    if close_end < length and text[close_end] == ch:
                        pos = close_end + 1
                        continue
                elif (
                    is_auth_scheme
                    and pos > start
                    and text[pos - 1] in (" ", "\t")
                    and pos + 1 < length
                    and text[pos + 1] not in (",", ";", "}", "]", ")", "\n", " ", "\t")
                    and (
                        text[start:pos].strip().lower() in _KNOWN_AUTH_SCHEMES
                        or text[start:pos].rstrip().endswith(_REDACTED)
                    )
                ):
                    close_end = _scan_quoted_value(text, pos + 1, ch, 0)
                    if close_end < length and text[close_end] == ch:
                        pos = close_end + 1
                        continue
            break
        if ch == ",":
            if not is_compound and _NEXT_HEADER_COMMA_RE.match(text, pos):
                break
            pos += 1
            continue
        if not in_dquote and pos + 1 < length:
            nxt = text[pos + 1]
            if nxt in _HDR_FIRST_CHARS and _HEADER_KEY_RE.match(text, pos + 1) is not None:
                break
            if (("a" <= nxt <= "z") or ("A" <= nxt <= "Z")) and _NEXT_HDR_LINE_RE.match(text, pos + 1) is not None:
                break
        pos += 1
    return _trim_header_closers(text, start, pos, prefix_end, bal_state)


def _format_auth_header_value(raw_val: str, is_auth_header: bool) -> str:
    trimmed = raw_val.strip()
    if not trimmed:
        return raw_val
    if not is_auth_header or trimmed[0] == "[":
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
    length = len(text)
    bal_state = [1 if "[" in text else 0, 0, 0, 1 if "(" in text else 0, 0, 0]
    for match in _HEADER_KEY_RE.finditer(text):
        name_start = match.start()
        if name_start < cursor:
            continue
        name = match.group("name")
        is_auth = name.lower() in _AUTH_HEADER_NAMES
        endq = match.group("endq")
        val_start = match.end()

        if endq is not None:
            val_q_match = (
                _VAL_QUOTE_RE.match(text, val_start)
                if val_start < length and text[val_start] in ('"', "'", "\\")
                else None
            )
            if val_q_match is not None:
                val_q = val_q_match.group(0)
                content_start = val_q_match.end()
                content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
                replacement = _format_auth_header_value(text[content_start:content_end], is_auth)
                parts.append(text[cursor:content_start])
                parts.append(replacement)
                cursor = content_end
                continue
            val_end = _scan_unquoted_header_value(text, val_start, name_start, bal_state)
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

        if name_start > cursor and text[name_start - 1] in ('"', "'"):
            open_q_match = _OPEN_QUOTE_RE.search(text, max(cursor, name_start - 4), name_start)
        else:
            open_q_match = None
        if open_q_match is not None:
            open_q = open_q_match.group(1)
            val_end = _scan_quoted_value(text, val_start, open_q[-1], len(open_q) - 1)
            replacement = _format_auth_header_value(text[val_start:val_end], is_auth)
            parts.append(text[cursor:val_start])
            parts.append(replacement)
            cursor = val_end
            continue

        val_q_match = (
            _VAL_QUOTE_RE.match(text, val_start) if val_start < length and text[val_start] in ('"', "'", "\\") else None
        )
        if val_q_match is not None:
            val_q = val_q_match.group(0)
            content_start = val_q_match.end()
            content_end = _scan_quoted_value(text, content_start, val_q[-1], len(val_q) - 1)
            raw_inner = text[content_start:content_end]
            close_end = content_end + len(val_q)
            # Detect unquoted header smuggling like: Authorization: "[REDACTED]" <secret>
            if raw_inner.strip() == _REDACTED and close_end <= length and text[content_end:close_end] == val_q:
                check_pos = close_end
                while check_pos < length and text[check_pos] in (" ", "\t"):
                    check_pos += 1
                if (
                    check_pos < length
                    and text[check_pos] not in ("\n", ",", ";", "}", "]", ")")
                    and not (text[check_pos] in ('"', "'") and val_q != text[check_pos])
                    and _NEXT_HDR_START_RE.match(text, check_pos) is None
                ):
                    ext_end = _scan_unquoted_header_value(
                        text,
                        check_pos,
                        name_start,
                        bal_state,
                        allow_quoted_smug=len(val_q) == 1,
                    )
                    if ext_end > check_pos and text[check_pos:ext_end].strip():
                        parts.append(text[cursor:val_start])
                        parts.append(_REDACTED)
                        cursor = ext_end
                        continue
            replacement = _format_auth_header_value(raw_inner, is_auth)
            parts.append(text[cursor:content_start])
            parts.append(replacement)
            cursor = content_end
            continue

        val_end = _scan_unquoted_header_value(text, val_start, name_start, bal_state)
        replacement = _format_auth_header_value(text[val_start:val_end], is_auth)
        parts.append(text[cursor:val_start])
        parts.append(replacement)
        cursor = val_end

    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _is_valid_port(port: str) -> bool:
    if not port or not port.isascii() or not port.isdigit():
        return False
    if len(port) > 1 and port[0] == "0":
        return False
    val = int(port)
    return 1 <= val <= 65535


def _split_host_port(authority: str, colon_re: re.Pattern[str]) -> tuple[str, str] | None:
    if authority.startswith("["):
        close = authority.find("]")
        if close <= 1:
            return None
        cm = colon_re.match(authority, close + 1)
        if cm is None:
            return None
        port = authority[cm.end() :]
        if colon_re.search(port) is not None or not _is_valid_port(port):
            return None
        return authority[: close + 1], port
    if "[" in authority or "]" in authority:
        return None
    cm = colon_re.search(authority)
    if cm is None:
        return None
    host = authority[: cm.start()]
    port = authority[cm.end() :]
    if not host or colon_re.search(port) is not None or not _is_valid_port(port):
        return None
    return host, port


def _last_match(pattern: re.Pattern[str], text: str, start: int = 0, end: int | None = None) -> re.Match[str] | None:
    last: re.Match[str] | None = None
    if end is None:
        for match in pattern.finditer(text, start):
            last = match
    else:
        for match in pattern.finditer(text, start, end):
            last = match
    return last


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
    last_at = _last_match(at_re, authority)
    if last_at is not None:
        userinfo = authority[: last_at.start()]
        if slash_match is not None:
            last_at_after = _last_match(at_re, prefix, slash_match.end())
            if last_at_after is not None:
                # Redact across spoofed @s/w@host segments while preserving [REDACTED]@host/@handle.
                after_start = slash_match.end()
                if last_at_after.start() > after_start or at_re.search(prefix, after_start, last_at_after.start()):
                    return _REDACTED + seg[last_at_after.start() :]
        if not userinfo or userinfo == _REDACTED:
            return seg
        return _REDACTED + seg[last_at.start() :]

    if slash_match is None:
        return seg
    if "@" not in prefix and (slash_re.pattern == "/" or ("%40" not in prefix and "%2540" not in prefix)):
        return seg
    after_slash_pos = _advance_slashes(prefix, slash_match.end(), slash_re)
    multi_slash = after_slash_pos > slash_match.end()
    last_at_after = _last_match(at_re, prefix, slash_match.end())
    if last_at_after is None:
        return seg
    at_abs = last_at_after.start()
    earlier_at_after = at_re.search(prefix, slash_match.end(), at_abs) is not None

    # Smuggled [REDACTED]//tok@host, [REDACTED]/tok@host, or [REDACTED]/@tok@host.
    if authority == _REDACTED:
        if multi_slash or at_abs > after_slash_pos or earlier_at_after:
            return _REDACTED + seg[at_abs:]
        return seg

    if colon_re.search(authority) is None:
        return seg

    # Non-RFC slash-only or slash-containing password (e.g. scheme://user:/pw@host, scheme://:/1234/@host).
    hp = _split_host_port(authority, colon_re)
    if hp is None:
        return _REDACTED + seg[at_abs:]
    if multi_slash or earlier_at_after:
        return _REDACTED + seg[at_abs:]
    if at_abs == slash_match.end():
        next_sl = slash_re.search(prefix, last_at_after.end())
        handle = prefix[last_at_after.end() : next_sl.start() if next_sl else end]
        low_handle = handle.lower()
        if "." in handle or ":" in handle or "%3a" in low_handle or "%253a" in low_handle:
            return _REDACTED + seg[at_abs:]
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
        if (start >= 3 and text[start - 3 : start] in _ENC_DELIM_PREFIXES) or (
            start >= 5 and text[start - 5 : start] in _ENC_DELIM_PREFIXES
        ):
            break
        start -= 1
    if start == pos:
        return False
    first = text[start]
    return ("a" <= first <= "z") or ("A" <= first <= "Z")


_PCT_PREFIXES = frozenset(
    {
        "%3f",
        "%3F",
        "%26",
        "%23",
        "%3b",
        "%3B",
        "%2f",
        "%2F",
        "%3d",
        "%3D",
        "%253f",
        "%253F",
        "%2526",
        "%2523",
        "%253b",
        "%253B",
        "%252f",
        "%252F",
        "%253d",
        "%253D",
    }
)
_ENC_EXTRA_DELIM_PREFIXES = frozenset(
    {
        "%20",
        "%22",
        "%27",
        "%3c",
        "%3C",
        "%3e",
        "%3E",
        "%0a",
        "%0A",
        "%0d",
        "%0D",
        "%09",
        "%2520",
        "%2522",
        "%2527",
        "%253c",
        "%253C",
        "%253e",
        "%253E",
    }
)
_ENC_DELIM_PREFIXES = _PCT_PREFIXES | _ENC_EXTRA_DELIM_PREFIXES
_PROTO_REL_PCT_PREFIXES = _ENC_DELIM_PREFIXES - frozenset({"%2f", "%2F", "%252f", "%252F"})
_RESTRICTED_KEY_PCT_PREFIXES = frozenset(
    {"%3f", "%3F", "%26", "%23", "%3b", "%3B", "%253f", "%253F", "%2526", "%2523", "%253b", "%253B"}
)
_MATRIX_PCT_PREFIXES = frozenset({"%3b", "%3B", "%253b", "%253B"})


def _is_matrix_prefix(text: str, key_start: int) -> bool:
    if key_start == 0:
        return False
    if text[key_start - 1] == ";":
        return True
    if key_start >= 3 and text[key_start - 3 : key_start] in _MATRIX_PCT_PREFIXES:
        return True
    if key_start >= 5 and text[key_start - 5 : key_start] in _MATRIX_PCT_PREFIXES:
        return True
    return False


def _kv_boundary_ok(text: str, start: int, name: str) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if prev == "_":
        if name not in _COMPOUND_SUFFIX_KEYS or start < 2:
            return False
        p2 = text[start - 2]
        return p2.isalnum() or p2 in ("_", "-")
    if not (prev.isalnum() or prev in ("_", "-")):
        return True
    if start >= 3:
        p3 = text[start - 3 : start]
        if p3 in _PCT_PREFIXES:
            return True
        if p3 in ("%5f", "%5F") and name in _COMPOUND_SUFFIX_KEYS and start >= 4:
            p2 = text[start - 4]
            return p2.isalnum() or p2 in ("_", "-")
    if start >= 5:
        p5 = text[start - 5 : start]
        if p5 in _PCT_PREFIXES:
            return True
        if p5 in ("%255f", "%255F") and name in _COMPOUND_SUFFIX_KEYS and start >= 6:
            p2 = text[start - 6]
            return p2.isalnum() or p2 in ("_", "-")
    return False


def _match_pct_kv_key(text: str, name_end: int, cands: tuple[str, ...]) -> tuple[str, int] | None:
    floor = max(0, name_end - _KV_PCT_WINDOW)
    pos = name_end
    chars: list[str] = []
    starts: list[int] = []
    while pos > floor:
        ch = text[pos - 1]
        if ch in ("F", "f") and pos >= 3:
            p3 = text[pos - 3 : pos].lower()
            if p3 == "%5f":
                chars.append("_")
                starts.append(pos - 3)
                pos -= 3
                continue
            if pos >= 5 and text[pos - 5 : pos].lower() == "%255f":
                chars.append("_")
                starts.append(pos - 5)
                pos -= 5
                continue
        elif ch in ("D", "d") and pos >= 3:
            p3 = text[pos - 3 : pos].lower()
            if p3 == "%2d":
                chars.append("-")
                starts.append(pos - 3)
                pos -= 3
                continue
            if pos >= 5 and text[pos - 5 : pos].lower() == "%252d":
                chars.append("-")
                starts.append(pos - 5)
                pos -= 5
                continue
        if ch in _KV_KEY_CHARS:
            if ch in ("F", "f", "B", "b", "D", "d") and (
                (pos >= 3 and text[pos - 3 : pos] in _PCT_PREFIXES)
                or (pos >= 5 and text[pos - 5 : pos] in _PCT_PREFIXES)
            ):
                break
            chars.append(ch.lower())
            starts.append(pos - 1)
            pos -= 1
            continue
        break
    if not chars:
        return None
    normalized = "".join(reversed(chars))
    for key in cands:
        if normalized.endswith(key):
            return key, starts[len(key) - 1]
    return None


def _extract_kv_key(text: str, sep_start: int, has_pct: bool) -> tuple[str, int, bool] | None:
    pos = sep_start
    while pos > 0 and text[pos - 1] in (" ", "\t"):
        pos -= 1
    endq_present = False
    if pos > 0 and text[pos - 1] in ('"', "'"):
        endq_present = True
        pos -= 1
        bs = 0
        while bs < 3 and pos > 0 and text[pos - 1] == "\\":
            bs += 1
            pos -= 1
    if pos < 2 or text[pos - 2 : pos] not in _KV_LAST2_SET:
        return None
    last_ch = text[pos - 1]
    cands = _KV_KEYS_BY_LAST.get(last_ch)
    if cands is None:
        return None
    floor = max(0, pos - _MAX_KV_KEY_LEN)
    k_start = pos - 1
    while k_start > floor and text[k_start - 1] in _KV_KEY_CHARS:
        k_start -= 1
    if (
        has_pct
        and text[k_start] in ("F", "f", "B", "b", "D", "d")
        and (
            (k_start >= 2 and text[k_start - 2 : k_start + 1] in _PCT_PREFIXES)
            or (k_start >= 4 and text[k_start - 4 : k_start + 1] in _PCT_PREFIXES)
        )
    ):
        k_start += 1
    tok_len = pos - k_start
    if tok_len >= _MIN_KV_KEY_LEN:
        raw_tok = text[k_start:pos]
        if raw_tok in _ALL_KV_KEYS_SET:
            return raw_tok, k_start, endq_present
        low_tok = raw_tok.lower()
        if low_tok in _ALL_KV_KEYS_SET:
            return low_tok, k_start, endq_present
        if "_" in low_tok:
            u_idx = low_tok.find("_")
            while u_idx != -1:
                suffix = low_tok[u_idx + 1 :]
                if suffix in _ALL_KV_KEYS_SET:
                    return suffix, k_start + u_idx + 1, endq_present
                u_idx = low_tok.find("_", u_idx + 1)
    if has_pct:
        pct_floor = max(0, pos - _KV_PCT_WINDOW)
        if "%" in text[pct_floor:pos]:
            pct_match = _match_pct_kv_key(text, pos, cands)
            if pct_match is not None:
                return pct_match[0], pct_match[1], endq_present
    return None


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
    # merging nested separators like scheme://user://pw@host into their parent in O(N).
    spans: list[tuple[int, int]] = []
    open_end = -1
    cache_start = -1
    cache_end = -1
    cache_last_at = -1
    text_len = len(text)
    for match in raw_matches:
        start, end = match.start(), match.end()
        if open_end != -1:
            if start > open_end:
                between = text[open_end:start]
                if stop_re.search(between) is None and slash_re.search(between) is None:
                    if not (cache_start <= end < cache_end):
                        sm = stop_re.search(text, end)
                        cache_start = end
                        cache_end = sm.start() if sm is not None else text_len
                        am = _last_match(at_re, text, end, cache_end)
                        cache_last_at = am.start() if am is not None else -1
                    if cache_last_at >= end:
                        open_end = end
                        continue
            open_end = -1
        if _has_scheme_before(text, start):
            spans.append((start, end))
            open_end = end
    if not spans:
        return text

    parts: list[str] = []
    cursor = 0
    changed = False
    for idx, (_start, seg_start) in enumerate(spans):
        seg_end = spans[idx + 1][0] if idx + 1 < len(spans) else text_len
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


def _walk_back_bare_at_start(text: str, pos: int, floor: int, enc_level: int) -> int:
    while pos > floor:
        ch = text[pos - 1]
        if ch in _BARE_AT_DELIM_CHARS:
            # Keep a preceding [REDACTED]/ or [REDACTED]// prefix attached to the authority token.
            if ch == "/" and pos >= 11 and text[pos - 11 : pos - 1] == _REDACTED:
                pos -= 11
                continue
            break
        if ch == "]":
            if pos >= 10 and text[pos - 10 : pos] == _REDACTED:
                pos -= 10
                continue
            break
        if ch == "[":
            break
        if enc_level >= 1 and pos >= 3:
            p3 = text[pos - 3 : pos].lower()
            if p3 in _PCT_PREFIXES or p3 in ("%22", "%27", "%3c", "%3e"):
                if p3 == "%2f" and pos >= 13 and text[pos - 13 : pos - 3] == _REDACTED:
                    pos -= 13
                    continue
                break
        if enc_level >= 2 and pos >= 5:
            p5 = text[pos - 5 : pos].lower()
            if p5 in _PCT_PREFIXES or p5 in ("%2522", "%2527"):
                if p5 == "%252f" and pos >= 15 and text[pos - 15 : pos - 5] == _REDACTED:
                    pos -= 15
                    continue
                break
        pos -= 1
    return pos


def _is_proto_rel_boundary(text: str, pos: int, enc_level: int) -> bool:
    if pos == 0:
        return True
    if text[pos - 1] in _PROTO_REL_DELIM_CHARS:
        return True
    if enc_level >= 1 and pos >= 3 and text[pos - 3 : pos] in _PROTO_REL_PCT_PREFIXES:
        return True
    if enc_level >= 2 and pos >= 5 and text[pos - 5 : pos] in _PROTO_REL_PCT_PREFIXES:
        return True
    return False


def _looks_like_bare_host(after_at: str, colon_re: re.Pattern[str], slash_re: re.Pattern[str]) -> bool:
    if not after_at:
        return False
    if slash_re.search(after_at) is not None:
        return True
    if after_at.startswith("["):
        close = after_at.find("]")
        if close <= 1:
            return False
        return close == len(after_at) - 1 or _split_host_port(after_at, colon_re) is not None
    if _split_host_port(after_at, colon_re) is not None:
        return True
    cm = colon_re.search(after_at)
    if cm is not None:
        return "." in after_at[: cm.start()]
    return "." in after_at or after_at.lower() == "localhost"


def _redact_proto_rel_and_bare_at(text: str) -> str:
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    length = len(text)
    text_low = text.lower() if "%" in text else ""

    # 1. Protocol-relative URLs (e.g. //u:pw@evil.example.test/p, ?next=//u:pw@evil.example.test/p).
    for hint, dbl_slash_re, slash_re, at_re, colon_re, stop_re, enc_level in _PROTO_REL_LEVELS:
        if enc_level == 0:
            if hint not in text or "@" not in text:
                continue
        else:
            if hint not in text_low:
                continue
            if enc_level == 1 and "@" not in text and "%40" not in text:
                continue
        parts: list[str] = []
        cursor = 0
        skip_until = 0
        changed = False
        for match in dbl_slash_re.finditer(text):
            if match.start() < skip_until:
                continue
            if not _is_proto_rel_boundary(text, match.start(), enc_level):
                continue
            val_start = match.end()
            stop_m = stop_re.search(text, val_start)
            seg_end = stop_m.start() if stop_m is not None else len(text)
            seg = text[val_start:seg_end]
            if "@" not in seg and (enc_level == 0 or ("%40" not in seg and "%2540" not in seg)):
                skip_until = seg_end
                continue
            new_seg = _redact_uri_segment(seg, slash_re, at_re, colon_re, stop_re)
            if new_seg != seg:
                parts.append(text[cursor:val_start])
                parts.append(new_seg)
                cursor = seg_end
                changed = True
            skip_until = seg_end
        if changed:
            parts.append(text[cursor:])
            text = "".join(parts)
            length = len(text)
            text_low = text.lower() if "%" in text else ""

    # 2. Bare user:pw@host, user:pw@/repo, user:pw@s/w@host/p, and [REDACTED]-smuggled @ authorities.
    for hint, at_re, slash_re, colon_re, stop_re, enc_level in _BARE_AT_LEVELS:
        if hint not in text:
            continue
        parts = []
        cursor = 0
        skip_until = 0
        changed = False
        for at_match in at_re.finditer(text):
            at_start = at_match.start()
            at_end = at_match.end()
            if at_start < skip_until:
                continue
            tok_start = _walk_back_bare_at_start(text, at_start, skip_until, enc_level)
            before = text[tok_start:at_start]
            is_red_prefix = before.startswith(_REDACTED)
            colon_match = None if is_red_prefix else colon_re.search(before)
            if not is_red_prefix and colon_match is None:
                skip_until = at_end
                continue
            stop_m = stop_re.search(text, at_end)
            tok_end = stop_m.start() if stop_m is not None else length
            if is_red_prefix:
                last_at = _last_match(at_re, text, at_start, tok_end)
                last_at_pos = last_at.start() if last_at is not None else at_start
                if before == _REDACTED:
                    if last_at_pos == at_start:
                        skip_until = tok_end
                        continue
                    # Preserve clean [REDACTED]@host/@handle (single slash directly before the only later @).
                    sl_m = slash_re.search(text, at_end, last_at_pos)
                    if (
                        sl_m is not None
                        and sl_m.end() == last_at_pos
                        and at_re.search(text, at_end, last_at_pos) is None
                    ):
                        skip_until = tok_end
                        continue
                else:
                    sl_before = slash_re.match(before, len(_REDACTED))
                    if sl_before is not None and sl_before.end() == len(before) and last_at_pos == at_start:
                        skip_until = tok_end
                        continue
                parts.append(text[cursor:tok_start])
                parts.append(_REDACTED)
                cursor = last_at_pos
                skip_until = tok_end
                changed = True
                continue
            if colon_match is not None:
                user = before[: colon_match.start()]
                pw = before[colon_match.end() :]
                if user and pw:
                    if colon_re.search(pw) is None and user.lower() in _BENIGN_AT_PREFIXES:
                        skip_until = tok_end
                        continue
                    slash_after = slash_re.match(text, at_end, tok_end)
                    last_at_after = _last_match(at_re, text, at_end, tok_end)
                    if (
                        slash_after is not None
                        or last_at_after is not None
                        or _looks_like_bare_host(text[at_end:tok_end], colon_re, slash_re)
                    ):
                        target_at = last_at_after.start() if last_at_after is not None else at_start
                        parts.append(text[cursor:tok_start])
                        parts.append(_REDACTED)
                        cursor = target_at
                        skip_until = tok_end
                        changed = True
                        continue
            skip_until = tok_end
        if changed:
            parts.append(text[cursor:])
            text = "".join(parts)
            length = len(text)
    return text


def _iter_kv_separators(text: str):
    if "%3" not in text and "%253" not in text:
        if ":" not in text:
            pos = text.find("=")
            while pos != -1:
                yield pos, pos + 1, "="
                pos = text.find("=", pos + 1)
            return
        eq_pos = text.find("=")
        col_pos = text.find(":")
        while eq_pos != -1 or col_pos != -1:
            if col_pos == -1 or (eq_pos != -1 and eq_pos < col_pos):
                yield eq_pos, eq_pos + 1, "="
                eq_pos = text.find("=", eq_pos + 1)
            else:
                if text[col_pos + 1 : col_pos + 3] != "//":
                    yield col_pos, col_pos + 1, ":"
                col_pos = text.find(":", col_pos + 1)
        return
    for match in _KV_SEP_RE.finditer(text):
        yield match.start(), match.end(), match.group(1)


def _redact_kv_secrets(text: str) -> str:
    if "=" not in text and ":" not in text and "%3" not in text and "%253" not in text:
        return text
    has_pct = "%" in text
    has_semi = ";" in text or has_pct
    parts: list[str] = []
    cursor = 0
    length = len(text)
    bal_pos = 0
    bal_sq = 0
    bal_paren = 0
    for sep_start, val_start, sep in _iter_kv_separators(text):
        if sep_start < cursor or sep_start < 2:
            continue
        prev_ch = text[sep_start - 1]
        if prev_ch not in (" ", "\t", '"', "'") and text[sep_start - 2 : sep_start] not in _KV_LAST2_SET:
            continue
        key_info = _extract_kv_key(text, sep_start, has_pct)
        if key_info is None:
            continue
        name, key_start, endq_present = key_info
        prev1 = text[key_start - 1 : key_start]
        if name in _BOUNDARY_ONLY_KV_KEYS:
            if prev1 not in ("?", "&", "#", ";"):
                if not (key_start >= 3 and text[key_start - 3 : key_start] in _RESTRICTED_KEY_PCT_PREFIXES) and not (
                    key_start >= 5 and text[key_start - 5 : key_start] in _RESTRICTED_KEY_PCT_PREFIXES
                ):
                    continue
        elif prev1 not in ("?", "&", "#", ";", " ", "") and not _kv_boundary_ok(text, key_start, name):
            continue
        is_matrix = has_semi and _is_matrix_prefix(text, key_start)
        while val_start < length and text[val_start] in (" ", "\t"):
            val_start += 1

        is_raw_or_colon = sep == "=" or sep == ":"
        if (endq_present or is_raw_or_colon) and (val_start < length and text[val_start] in ('"', "'", "\\")):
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

        if sep == "=":
            stop_re = _KV_STOP_MATRIX_RAW_RE if is_matrix else _KV_STOP_RAW_RE
        elif sep == ":":
            stop_re = _KV_STOP_COLON_RE
        elif sep[1] == "2":
            stop_re = _KV_STOP_MATRIX_PCT2_RE if is_matrix else _KV_STOP_PCT2_RE
        else:
            stop_re = _KV_STOP_MATRIX_PCT1_RE if is_matrix else _KV_STOP_PCT1_RE
        scan_from = val_start

        if is_matrix:
            slash_skip_re = (
                _SLASH_PCT2_RE
                if stop_re is _KV_STOP_MATRIX_PCT2_RE
                else (_SLASH_PCT1_RE if stop_re is _KV_STOP_MATRIX_PCT1_RE else _SLASH_RAW_RE)
            )
            scan_from = _advance_slashes(text, scan_from, slash_skip_re)

        stop_match = stop_re.search(text, scan_from)
        raw_end = stop_match.start() if stop_match is not None else length
        if raw_end > val_start and text[raw_end - 1] in ("]", ")"):
            if bal_pos < key_start:
                bal_sq += text.count("[", bal_pos, key_start) - text.count("]", bal_pos, key_start)
                bal_paren += text.count("(", bal_pos, key_start) - text.count(")", bal_pos, key_start)
                bal_pos = key_start
            val_end = _trim_unmatched_closers(text, val_start, raw_end, bal_sq, bal_paren)
        else:
            val_end = raw_end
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


def _redact_cli_flags(text: str) -> str:
    if "--" not in text:
        return text
    parts: list[str] = []
    cursor = 0
    length = len(text)
    bal_pos = 0
    bal_sq = 0
    bal_paren = 0
    for match in _CLI_SECRET_FLAG_RE.finditer(text):
        flag_start = match.start()
        if flag_start < cursor:
            continue
        sep = match.group("sep")
        val_start = match.end()
        if val_start >= length:
            break
        if text[val_start] in ('"', "'", "\\"):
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
        if sep != "=" and text[val_start] == "-":
            continue
        stop_match = _KV_STOP_RAW_RE.search(text, val_start)
        raw_end = stop_match.start() if stop_match is not None else length
        if raw_end > val_start and text[raw_end - 1] in ("]", ")"):
            if bal_pos < flag_start:
                bal_sq += text.count("[", bal_pos, flag_start) - text.count("]", bal_pos, flag_start)
                bal_paren += text.count("(", bal_pos, flag_start) - text.count(")", bal_pos, flag_start)
                bal_pos = flag_start
            val_end = _trim_unmatched_closers(text, val_start, raw_end, bal_sq, bal_paren)
        else:
            val_end = raw_end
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


_TRAILING_AUTH_TOK_RE = re.compile(r"[ \t]+([^\s,;<>()}{\\]+)")


def _consume_redacted_trailing_tokens(text: str, end_pos: int) -> int:
    pos = end_pos
    length = len(text)
    while pos < length:
        nxt = _TRAILING_AUTH_TOK_RE.match(text, pos)
        if nxt is None:
            break
        raw_tok = nxt.group(1)
        clean_tok = raw_tok.strip("\"'.,:")
        low_tok = clean_tok.lower()
        if raw_tok.endswith(":") and not clean_tok.startswith(_REDACTED):
            break
        if low_tok in _BEARER_BENIGN_WORDS and clean_tok != _REDACTED:
            break
        if "=" in raw_tok and raw_tok.endswith(_REDACTED):
            break
        pos = nxt.end()
    return pos


def _redact_standalone_sigv4(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    trimmed = rest.strip()
    unquoted = trimmed.strip("\"'")
    low = trimmed.lower()
    if unquoted == _REDACTED or trimmed.startswith(_REDACTED):
        return scheme + " " + _REDACTED
    if unquoted.startswith(_REDACTED) or "credential=" in low or "signature=" in low or "signedheaders=" in low:
        return scheme + " " + _REDACTED
    return match.group(0)


def _redact_standalone_kv_scheme(match: re.Match[str], param_start_re: re.Pattern[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    trimmed = rest.strip()
    if trimmed.startswith(_REDACTED):
        after = trimmed[len(_REDACTED) :]
        if not after or after in ('"', "'") or after.startswith("\\"):
            return match.group(0)
        return scheme + " " + _REDACTED
    if trimmed[:1] in ('"', "'"):
        q = trimmed[0]
        if trimmed[1:].startswith(_REDACTED):
            close = trimmed.find(q, 1)
            if close != -1 and trimmed[1:close].strip() == _REDACTED:
                if trimmed[close + 1 :].strip():
                    return scheme + " " + _REDACTED
                return match.group(0)
            return scheme + " " + _REDACTED
    if param_start_re.match(trimmed) is not None:
        trailing = ""
        if rest.endswith('"') and rest.count('"') % 2 == 1 and not rest.endswith('\\"'):
            trailing = '"'
        return scheme + " " + _REDACTED + trailing
    return match.group(0)


def _redact_standalone_digest(match: re.Match[str]) -> str:
    return _redact_standalone_kv_scheme(match, _DIGEST_PARAM_START_RE)


def _redact_standalone_hawk(match: re.Match[str]) -> str:
    return _redact_standalone_kv_scheme(match, _HAWK_PARAM_START_RE)


def _redact_standalone_scheme(text: str, pattern: re.Pattern[str], allow_plain_word: bool) -> str:
    parts: list[str] = []
    cursor = 0
    length = len(text)
    for match in pattern.finditer(text):
        if match.start() < cursor:
            continue
        scheme = match.group(1)
        token = match.group(2)
        if _VAL_QUOTE_RE.fullmatch(token) is not None:
            content_start = match.end()
            if content_start < length and text[content_start] not in (",", ";", "}", "]", ")", "\n", " ", "\t"):
                content_end = _scan_quoted_value(text, content_start, token[-1], len(token) - 1)
                close_end = content_end + len(token)
                if content_end > content_start and close_end <= length and text[content_end:close_end] == token:
                    raw_inner = text[content_start:content_end]
                    end_pos = (
                        _consume_redacted_trailing_tokens(text, close_end)
                        if raw_inner.strip() == _REDACTED
                        else close_end
                    )
                    parts.append(text[cursor : match.start()])
                    parts.append(scheme + " " + _REDACTED)
                    cursor = end_pos
            continue
        stripped = token.rstrip(".,:'")
        trailing = token[len(stripped) :]
        unquoted = stripped.strip("\\\"'")
        is_wrapped_redacted = (
            stripped == _REDACTED
            or unquoted == _REDACTED
            or (unquoted.startswith("[") and unquoted.endswith("]") and unquoted[1:-1] == _REDACTED)
        )
        if is_wrapped_redacted:
            end_pos = _consume_redacted_trailing_tokens(text, match.end())
            if end_pos > match.end() or stripped != _REDACTED:
                parts.append(text[cursor : match.start()])
                parts.append(scheme + " " + _REDACTED)
                cursor = end_pos
            continue
        if stripped.startswith(_REDACTED) or unquoted.startswith(_REDACTED):
            end_pos = _consume_redacted_trailing_tokens(text, match.end())
            parts.append(text[cursor : match.start()])
            parts.append(scheme + " " + _REDACTED + ("" if end_pos > match.end() else trailing))
            cursor = end_pos
            continue
        if allow_plain_word:
            if _PLAIN_WORD_RE.match(stripped):
                continue
        elif stripped.lower() in _BEARER_BENIGN_WORDS:
            continue
        parts.append(text[cursor : match.start()])
        parts.append(scheme + " " + _REDACTED + trailing)
        cursor = match.end()
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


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

    cleaned = _ANSI_RE.sub("", text) if ("\x1b" in text or not text.isascii()) else text
    cleaned = _clean_controls(cleaned)
    if "-----" in cleaned:
        cleaned = _PEM_RE.sub(_REDACTED, cleaned)
    cleaned = cleaned.strip()
    if "\n" in cleaned or "\t" in cleaned or "  " in cleaned:
        cleaned = _WS_RUN_RE.sub(" ", cleaned)
    cleaned = _redact_headers(cleaned)
    for hint, sep_re, slash_re, at_re, colon_re, stop_re in _URI_LEVELS:
        cleaned = _redact_uri_level(cleaned, hint, sep_re, slash_re, at_re, colon_re, stop_re)
    cleaned = _redact_proto_rel_and_bare_at(cleaned)
    cleaned = _redact_kv_secrets(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    low = cleaned.lower()
    if "aws4-hmac-sha256" in low:
        cleaned = _STANDALONE_SIGV4_RE.sub(_redact_standalone_sigv4, cleaned)
    if "digest" in low:
        cleaned = _STANDALONE_DIGEST_RE.sub(_redact_standalone_digest, cleaned)
    if "hawk" in low:
        cleaned = _STANDALONE_HAWK_RE.sub(_redact_standalone_hawk, cleaned)
    if "bearer" in low:
        cleaned = _redact_standalone_scheme(cleaned, _STANDALONE_BEARER_RE, allow_plain_word=False)
    if "basic" in low:
        cleaned = _redact_standalone_scheme(cleaned, _STANDALONE_BASIC_RE, allow_plain_word=True)
    if "hooks.slack" in low:
        cleaned = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, cleaned)
    cleaned = _API_KEY_RE.sub(_REDACTED, cleaned)
    cleaned = cleaned.strip()
    if "\n" in cleaned or "\t" in cleaned or "  " in cleaned:
        cleaned = _WS_RUN_RE.sub(" ", cleaned)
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
