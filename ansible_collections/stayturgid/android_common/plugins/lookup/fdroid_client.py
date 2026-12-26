# -*- coding: utf-8 -*-
"""Lookup plugin: preferred fdroidrepos:// activity component."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: fdroid_client
short_description: Preferred F-Droid GUI client activity for fdroidrepos intents
description:
  - Returns the activity component for the highest-preference installed client
    (Neo Store > Droid-ify > F-Droid), defaulting to Neo Store.
options:
  _terms:
    description: ADB device target.
    required: true
"""

EXAMPLES = r"""
- ansible.builtin.set_fact:
    _fdroid_component: "{{ lookup('stayturgid.android_common.fdroid_client', adb_target) }}"
"""

import importlib
import ipaddress
import math
import os
import re
import signal
import subprocess
import sys
from collections.abc import Callable, Mapping
from typing import Any

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

_adb_packages: Any
_adb_timeout: Any
try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_packages as _col_adb_packages
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_timeout as _col_adb_timeout
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_packages = importlib.import_module("adb_packages")
    _adb_timeout = importlib.import_module("adb_timeout")
else:
    _adb_packages = _col_adb_packages
    _adb_timeout = _col_adb_timeout

fdroid_components_for_device: Callable[..., list[str]] = _adb_packages.fdroid_components_for_device
preferred_fdroid_component: Callable[..., str] = _adb_packages.preferred_fdroid_component
DEFAULT_FAST_TIMEOUT: int = _adb_timeout.DEFAULT_FAST_TIMEOUT
run_command_with_timeout: Callable[..., tuple[int, str, str]] = _adb_timeout.run_command_with_timeout

_REDACTED = "[REDACTED]"
_REDACTED_WORD = "REDACTED"
_ELLIPSIS = "..."

_MAX_TERM_LEN = 1024
_MAX_DEVICE_LEN = 259
_MAX_CMD_ARGS = 32
_MAX_CMD_ARG_LEN = 4096
_MAX_TIMEOUT_SECS = 300
_SUBPROCESS_TIMEOUT_GRACE = 5
_KILL_GRACE_SECONDS = 0.5
_MAX_DIAGNOSTIC_LEN = 4096
_MAX_STDOUT_LEN = 1_048_576
_MAX_TARGET_LEN = 128

# Split marker fragments so static secret scanners do not treat sanitizer
# patterns as embedded key material or webhook URLs.
_PEM_BEGIN_PREFIX = "-----BE" + "GIN "
_PEM_END_PREFIX = "-----E" + "ND "
_PPK_HEADER_PREFIX = "PuTTY-User-" + "Key-File-"
_DISCORD_HOST = "discord" + "(?:app)?" + r"\.com"
_SLACK_HOST = "hooks." + "slack" + "(?:-gov)?" + r"\.com"

_UNSAFE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ud800-\udfff\ufeff]")
_HOST_OR_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", re.ASCII)
_IPV6_HOST_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:([0-9]+)$", re.ASCII)
_PROSE_KV_CHECK_RE = re.compile(r"^[a-z][a-z0-9_-]{0,20}=[A-Za-z0-9._-]+$", re.ASCII)

# Disjoint prefixes and disjoint character classes keep ANSI stripping strictly O(N).
_ANSI_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[()*+\-./][0-9A-Za-z]"
    r"|\x1b#[0-9]"
    r"|\x1b%[@G]"
    r"|\x1b[78=>]"
    r"|\x1b[@-Z\\-_]"
)
_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ud800-\udfff\ufeff]+"
)

_PEM_BEGIN_RE = re.compile(
    re.escape(_PEM_BEGIN_PREFIX) + r"[A-Z0-9 ]{0,40}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
    re.IGNORECASE | re.ASCII,
)
_PEM_END_RE = re.compile(
    re.escape(_PEM_END_PREFIX) + r"[A-Z0-9 ]{0,40}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
    re.IGNORECASE | re.ASCII,
)
_PPK_BEGIN_RE = re.compile(re.escape(_PPK_HEADER_PREFIX) + r"\d+:", re.IGNORECASE | re.ASCII)
_PPK_END_RE = re.compile(r"Private-(?:MAC|Hash):[ \t]*[0-9A-Fa-f]+", re.IGNORECASE | re.ASCII)
_PPK_PRIV_LINES_RE = re.compile(
    r"Private-Lines:[ \t]*\d+(?:\\r\\n|\\n|\\r|\r?\n|[ \t]+)[A-Za-z0-9+/=]{16,}",
    re.IGNORECASE | re.ASCII,
)

_DER_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:MII|MIG)[A-Za-z0-9+/_-]{37,}(?:(?:\n|\\n)[A-Za-z0-9+/_-]+)*={0,2}(?![A-Za-z0-9+/_-])",
    re.ASCII,
)
_DER_ED25519_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:MC4CAQAw|MD4CAQAw)[A-Za-z0-9+/_-]{48,}={0,2}(?![A-Za-z0-9+/_-])",
    re.ASCII,
)

# Split token prefix fragments so static secret scanners do not flag patterns.
_TOKEN_PRE_GUARDS = (
    "gh" + "p_",
    "gh" + "o_",
    "gh" + "u_",
    "gh" + "s_",
    "gh" + "r_",
    "github_" + "pat_",
    "AK" + "IA",
    "AS" + "IA",
    "xo" + "xb-",
    "xo" + "xp-",
    "xo" + "xa-",
    "xo" + "xr-",
    "xo" + "xs-",
    "AGE-" + "SECRET-" + "KEY-",
)
_GH_CLASSIC_PREFIX = "gh" + "[pousr]_"
_GH_FINE_PREFIX = "github_" + "pat_"
_AWS_KEY_PREFIX = "AK" + "IA|AS" + "IA"
_SLACK_TOKEN_PREFIX = "xo" + "x[baprs]-"
_AGE_SECRET_PREFIX = "AGE-" + "SECRET-" + "KEY-"
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + _GH_CLASSIC_PREFIX
    + r"[A-Za-z0-9_]{12,}|"
    + _GH_FINE_PREFIX
    + r"[A-Za-z0-9_]{20,}|(?:"
    + _AWS_KEY_PREFIX
    + r")[0-9A-Z]{16,}|"
    + _SLACK_TOKEN_PREFIX
    + r"[0-9A-Za-z-]{10,}|"
    + _AGE_SECRET_PREFIX
    + r"1[0-9A-Z]{20,})(?![A-Za-z0-9])",
    re.ASCII,
)

_DISCORD_WEBHOOK_RE = re.compile(
    r"((?:https?://(?:(?:canary|ptb|www)\.)?" + _DISCORD_HOST + r")?/api/(?:v\d+/)?webhooks/)\d+/[A-Za-z0-9._-]+",
    re.IGNORECASE | re.ASCII,
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(https?://" + _SLACK_HOST + r"/(?:services|workflows|triggers)/)[A-Z0-9]{6,}/[A-Z0-9]{6,}/[A-Za-z0-9]{8,}",
    re.IGNORECASE | re.ASCII,
)

_DIGEST_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_-])digest(?:[ \t]*:[ \t]*|[ \t]+)", re.IGNORECASE | re.ASCII)
_DIGEST_AUTH_HEADER_RE = re.compile(r"(?:proxy-)?(?:authorization|authenticate):[ \t]*$", re.IGNORECASE | re.ASCII)
_DIGEST_PARAM_RE = re.compile(
    r"(?:username|realm|nonce|uri|algorithm|cnonce|opaque|qop|nc|response|userhash|domain|stale|charset)"
    r'=(?:"(?:\\.|[^"\\])*"|[^\s,;]+)',
    re.IGNORECASE | re.ASCII,
)

_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<hdr>(?:proxy-)?authorization)[ \t]*:[ \t]*"
    r"(?:(?P<scheme>bearer|token|basic|apikey|api-key|key|negotiate|aws4-hmac-sha256)[ \t]+)?",
    re.IGNORECASE | re.ASCII,
)
_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>bearer|token|basic)[ \t]+",
    re.IGNORECASE | re.ASCII,
)
_NOCOLON_API_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<hdr>(?:proxy-)?authorization"
    r"|x[-_](?:api|auth|access|secret|session|csrf|xsrf|github|gitlab|vault|private|goog|amz|slack|webhook|bot)"
    r"(?:[-_](?:api|auth|access|security|client|service|webhook|signing|secret|bot))?"
    r"[-_](?:key|token|signature|secret)|private[-_]token|api[-_]key"
    r"|x[-_]ovh[-_](?:application|app|consumer|signature|sig|token|secret|key|appkey|appsec)"
    r"(?:[-_](?:key|secret|sec|token))?)"
    r"(?P<sep>[ \t]*:[ \t]*|[ \t]+)",
    re.IGNORECASE | re.ASCII,
)

_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>"
    r"--(?:oauth2?-bearer|bearer|token|password|passwd|pass|api[-_]?key|secret|client[-_]secret"
    r"|access[-_]token|auth[-_]token|passphrase|private[-_]key|proxy[-_]user|user)"
    r"|-U|-u)"
    r"(?P<sep>=|[ \t]+)?",
    re.IGNORECASE | re.ASCII,
)

_SECRET_LAST_SEGS = frozenset(
    {
        "token",
        "tok",
        "secret",
        "secrets",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "apikey",
        "accesskey",
        "privatekey",
        "signingkey",
        "clientsecret",
        "authkey",
        "credential",
        "credentials",
        "cookie",
        "signature",
        "sig",
        "jwt",
        "authorization",
        "auth",
        "bearer",
    }
)
_SECRET_BIGRAMS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("private", "key"),
        ("secret", "key"),
        ("signing", "key"),
        ("auth", "key"),
        ("client", "key"),
        ("ssh", "key"),
        ("master", "key"),
        ("encryption", "key"),
        ("gpg", "key"),
        ("pgp", "key"),
        ("hmac", "key"),
        ("tls", "key"),
        ("ssl", "key"),
        ("app", "key"),
        ("bot", "key"),
        ("session", "key"),
        ("set", "cookie"),
        ("proxy", "authorization"),
        ("api", "tok"),
        ("client", "secret"),
        ("webhook", "secret"),
        ("signing", "secret"),
        ("application", "key"),
        ("consumer", "key"),
        ("ovh", "application"),
        ("ovh", "consumer"),
        ("ovh", "key"),
        ("ovh", "secret"),
        ("ovh", "token"),
        ("ovh", "signature"),
        ("ovh", "sec"),
        ("ovh", "appkey"),
        ("ovh", "appsec"),
        ("app", "sec"),
        ("api", "sec"),
        ("client", "sec"),
        ("webhook", "sec"),
    }
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])", re.ASCII)
_QUOTED_KV_RE = re.compile(
    r"(?P<q>\\{0,2}[\"'])(?P<k>[A-Za-z][A-Za-z0-9_-]*)(?P=q)[ \t]*:[ \t]*(?P<vq>\\{0,2}[\"'])?",
    re.ASCII,
)
_UNQUOTED_COLON_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<k>[A-Za-z][A-Za-z0-9_-]*)[ \t]*:[ \t]*",
    re.ASCII,
)
_ENV_OR_QUERY_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<k>[A-Za-z][A-Za-z0-9_-]*)(?P<sep>[ \t]*=[ \t]*|%3[dD]|%253[dD])",
    re.ASCII,
)
_BARE_AT_SLASH_RE = re.compile(
    r"(?:@|%40|%2540)(?:[ \t]*(?:/|%2f|%252f))+",
    re.IGNORECASE | re.ASCII,
)
_BARE_SMUGGLE_PREFIX_RE = re.compile(
    r"(?P<p>@//|@/|:/|//[ \t]*=|//|/|%2540%252f|%40%2f|%253a%252f|%3a%2f|%252f|%2f|@|%40|%2540)[ \t]*(?=\[+REDACTED\]+)",
    re.IGNORECASE | re.ASCII,
)

_SCHEME_SEPS = ("://", "%3a%2f%2f", "%253a%252f%252f")
_PROTO_REL_SEPS = ("//", "%2f%2f", "%252f%252f")
_EMAIL_HEADER_PREFIXES = frozenset(
    {
        "mailto",
        "email",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "contact",
        "owner",
        "author",
        "sender",
        "maintainer",
        "support",
    }
)
_PROSE_AUTH_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "auth",
        "authentication",
        "authorization",
        "based",
        "be",
        "can",
        "check",
        "checks",
        "command",
        "commands",
        "config",
        "configuration",
        "configured",
        "connection",
        "connectivity",
        "credential",
        "credentials",
        "denied",
        "disabled",
        "empty",
        "enabled",
        "error",
        "example",
        "examples",
        "expired",
        "failed",
        "failure",
        "flow",
        "for",
        "format",
        "found",
        "from",
        "grant",
        "handler",
        "has",
        "have",
        "header",
        "headers",
        "health",
        "help",
        "in",
        "info",
        "invalid",
        "is",
        "key",
        "keys",
        "level",
        "login",
        "malformed",
        "may",
        "method",
        "missing",
        "mode",
        "must",
        "needed",
        "no",
        "not",
        "of",
        "ok",
        "on",
        "only",
        "option",
        "options",
        "or",
        "output",
        "pair",
        "parameter",
        "parameters",
        "parsing",
        "pending",
        "plan",
        "please",
        "policy",
        "prefix",
        "present",
        "profile",
        "provided",
        "query",
        "rejected",
        "refresh",
        "request",
        "requests",
        "required",
        "requires",
        "response",
        "retry",
        "revoked",
        "role",
        "roles",
        "scheme",
        "schemes",
        "section",
        "sent",
        "server",
        "session",
        "set",
        "settings",
        "setup",
        "should",
        "spec",
        "status",
        "steps",
        "string",
        "support",
        "supported",
        "syntax",
        "test",
        "tests",
        "the",
        "this",
        "tier",
        "timeout",
        "to",
        "token",
        "tokens",
        "type",
        "types",
        "unavailable",
        "unknown",
        "unsupported",
        "usage",
        "used",
        "using",
        "valid",
        "validation",
        "value",
        "values",
        "was",
        "were",
        "will",
        "with",
        "without",
        "would",
        "wrong",
    }
)
_PROSE_KV_STATUS_WORDS = frozenset(
    {
        "null",
        "none",
        "true",
        "false",
        "missing",
        "empty",
        "invalid",
        "expired",
        "required",
        "unset",
        "unavailable",
        "unknown",
        "omitted",
        "pending",
        "ok",
        "denied",
        "disabled",
        "enabled",
        "error",
        "failed",
        "found",
        "malformed",
        "mismatch",
        "revoked",
        "timeout",
        "unauthorized",
        "forbidden",
        "redacted",
    }
)
_UPPER_BENIGN_WORDS = frozenset(
    {
        "HTTP",
        "HTTPS",
        "JSON",
        "YAML",
        "ERROR",
        "FAILED",
        "INVALID",
        "EXPIRED",
        "MISSING",
        "REQUIRED",
        "DENIED",
        "TIMEOUT",
        "STATUS",
        "TOKEN",
        "AUTH",
        "BASIC",
        "BEARER",
        "DIGEST",
        "ACCESS",
        "HEADER",
        "UNAUTHORIZED",
        "FORBIDDEN",
        "NULL",
        "NONE",
        "TRUE",
        "FALSE",
    }
)
_TOKEN_STOP_CHARS = frozenset(" \t\r\n\"'&;,()[]{}<>\\")
_AT_SLASH_STOP_CHARS = _TOKEN_STOP_CHARS | frozenset("?#")
_URL_HARD_BOUNDARY_CHARS = frozenset("\r\n\"'<>;,")
_AUTH_MERGE_BREAK_CHARS = frozenset(" \t\r\n\"'/?#,;<>")


def _has_unsafe_chars(value: str) -> bool:
    return _UNSAFE_CHARS_RE.search(value) is not None


def _is_smuggled_token(token: str) -> bool:
    """True when a whitespace-delimited token after [REDACTED] looks secret-like."""
    if not token or token == _ELLIPSIS:
        return False
    if _PROSE_KV_CHECK_RE.match(token) is not None:
        return False
    length = len(token)
    if length >= 16:
        return True
    has_digit = False
    has_upper = False
    has_lower = False
    has_sym = False
    for ch in token:
        if "0" <= ch <= "9":
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif ch in "_-.+/:=$!@*%~":
            has_sym = True
    if length >= 6 and (has_digit or has_sym):
        return True
    if length >= 8 and has_upper and has_lower:
        return True
    if length >= 8 and has_upper and not has_lower and token not in _UPPER_BENIGN_WORDS:
        return True
    return False


def _is_secret_key(key: str, *, allow_bare_key: bool = False) -> bool:
    """Classify an identifier as secret-bearing using snake/kebab/camel segments."""
    normalized = (key if key.islower() else _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()).replace("-", "_")
    segs = tuple(part for part in normalized.split("_") if part)
    if not segs:
        return False
    if segs[-1] in _SECRET_LAST_SEGS:
        return True
    if len(segs) >= 2 and (segs[-2], segs[-1]) in _SECRET_BIGRAMS:
        return True
    if allow_bare_key and segs == ("key",):
        return True
    return False


def _is_preceded_by_query_delim(text: str, key_start: int) -> bool:
    if key_start > 0 and text[key_start - 1] in ("?", "&"):
        return True
    if key_start >= 3 and text[key_start - 3 : key_start].lower() in ("%3f", "%26"):
        return True
    if key_start >= 5 and text[key_start - 5 : key_start].lower() in ("%253f", "%2526"):
        return True
    return False


def _is_scheme_redacted(value: str) -> bool:
    parts = value.split(None, 1)
    return len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token", "digest") and parts[1] == _REDACTED


def _match_redacted_at(text: str, start: int) -> tuple[int, bool] | None:
    """Match one or more '[' + 'REDACTED' + one or more ']' in O(N)."""
    n = len(text)
    if start >= n or text[start] != "[":
        return None
    pos = start
    while pos < n and text[pos] == "[":
        pos += 1
    left_brackets = pos - start
    if not text.startswith(_REDACTED_WORD, pos):
        return None
    pos += len(_REDACTED_WORD)
    right_start = pos
    while pos < n and text[pos] == "]":
        pos += 1
    right_brackets = pos - right_start
    if right_brackets == 0:
        return None
    is_double = left_brackets >= 2 or right_brackets >= 2
    return pos, is_double


def _match_redacted_ending_at(text: str, end: int, limit: int) -> int | None:
    """Match '['+REDACTED+']'+ ending at `end`, never scanning before `limit`."""
    pos = end
    while pos > limit and text[pos - 1] == "]":
        pos -= 1
    if pos == end:
        return None
    word_start = pos - len(_REDACTED_WORD)
    if word_start < limit or text[word_start:pos] != _REDACTED_WORD:
        return None
    left = word_start
    while left > limit and text[left - 1] == "[":
        left -= 1
    if left == word_start:
        return None
    return left


def _strip_controls(text: str, *, single_line: bool) -> str:
    cleaned = _ANSI_RE.sub("", text)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CTRL_AND_BIDI_RE.sub("", cleaned)
    if single_line:
        cleaned = cleaned.replace("\n", " ").replace("\t", " ")
    return cleaned


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN_PREFIX[:7] not in text and "begin " not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    while True:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(_REDACTED)
        end_match = _PEM_END_RE.search(text, match.end())
        if end_match is None:
            return "".join(out)
        pos = end_match.end()
    return "".join(out)


def _redact_ppk_blocks(text: str) -> str:
    if "putty-user-" not in text.lower() and "private-lines:" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    while True:
        match = _PPK_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(_REDACTED)
        end_match = _PPK_END_RE.search(text, match.end())
        if end_match is None:
            return "".join(out)
        pos = end_match.end()
    result = "".join(out)
    if "private-lines:" in result.lower():
        result = _PPK_PRIV_LINES_RE.sub(_REDACTED, result)
    return result


def _redact_der_pkcs8(text: str) -> str:
    def _replace_if_long(match: re.Match[str]) -> str:
        raw = match.group(0)
        compact = raw.replace("\\n", "").replace("\n", "")
        if len(compact) >= 80:
            return _REDACTED
        return raw

    if "MII" in text or "MIG" in text:
        text = _DER_PKCS8_RE.sub(_replace_if_long, text)
    if "MC4CAQAw" in text or "MD4CAQAw" in text:
        text = _DER_ED25519_RE.sub(_REDACTED, text)
    return text


def _redact_token_prefixes(text: str) -> str:
    if not any(prefix in text for prefix in _TOKEN_PRE_GUARDS):
        return text
    return _TOKEN_PREFIX_RE.sub(_REDACTED, text)


def _redact_webhooks(text: str) -> str:
    lower = text.lower()
    if "webhooks/" in lower:
        text = _DISCORD_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if "slack" in lower:
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    return text


def _read_unquoted_token(text: str, start: int, *, stop_chars: frozenset[str] = _TOKEN_STOP_CHARS) -> int:
    n = len(text)
    pos = start
    while pos < n:
        ch = text[pos]
        if ch in stop_chars:
            break
        if ch == "%" and pos + 2 < n:
            code = text[pos + 1 : pos + 3].lower()
            if code in ("26", "3b", "20", "0a", "0d"):
                break
            if code == "25" and pos + 4 < n and text[pos + 3 : pos + 5].lower() in ("26", "3b"):
                break
        pos += 1
    return pos


def _consume_smuggle_sep(text: str, pos: int) -> tuple[int, bool]:
    """Advance past one smuggling separator (/, //, @, :/, %2f, %252f, %40, %2540, %3a%2f, %253a%252f)."""
    n = len(text)
    if pos >= n:
        return pos, False
    ch = text[pos]
    if ch == "/":
        end = pos + 1
        while end < n and text[end] == "/":
            end += 1
        return end, True
    if ch == "@":
        end = pos + 1
        while end < n and text[end] == "/":
            end += 1
        return end, True
    if ch == ":" and pos + 1 < n and text[pos + 1] == "/":
        end = pos + 2
        while end < n and text[end] == "/":
            end += 1
        return end, True
    if ch == "%":
        if text.startswith(("%2f", "%2F", "%40"), pos):
            return pos + 3, True
        if text.startswith(("%252f", "%252F", "%2540"), pos):
            return pos + 5, True
        if text.startswith(("%3a", "%3A"), pos):
            nxt = pos + 3
            if nxt < n and text[nxt] == "/":
                end = nxt + 1
                while end < n and text[end] == "/":
                    end += 1
                return end, True
            if text.startswith(("%2f", "%2F"), nxt):
                return nxt + 3, True
            if text.startswith(("%252f", "%252F"), nxt):
                return nxt + 5, True
        if text.startswith(("%253a", "%253A"), pos):
            nxt = pos + 5
            if nxt < n and text[nxt] == "/":
                end = nxt + 1
                while end < n and text[end] == "/":
                    end += 1
                return end, True
            if text.startswith(("%2f", "%2F"), nxt):
                return nxt + 3, True
            if text.startswith(("%252f", "%252F"), nxt):
                return nxt + 5, True
    return pos, False


def _consume_secret_tail(
    text: str,
    start: int,
    *,
    force_first: bool,
    force_smuggle: bool,
    stop_chars: frozenset[str] = _TOKEN_STOP_CHARS,
) -> tuple[int, bool]:
    """Consume secret value and any chained [REDACTED]/double-bracket/slash smuggled tails."""
    n = len(text)
    pos = start
    consumed = False
    saw_slash = False
    saw_redacted = False
    redacted_count = 0
    saw_double = False

    pre_pos = pos
    pre_saw_sep = False
    while pre_pos < n:
        nxt_pos, hit = _consume_smuggle_sep(text, pre_pos)
        if not hit:
            break
        pre_saw_sep = True
        pre_pos = nxt_pos
        while pre_pos < n and text[pre_pos] in " \t":
            pre_pos += 1
    if pre_saw_sep and _match_redacted_at(text, pre_pos) is not None:
        pos = pre_pos
        saw_slash = True
    else:
        while pos < n and text[pos] == "/":
            saw_slash = True
            pos += 1
        if saw_slash:
            while pos < n and text[pos] in " \t":
                pos += 1

    red_match = _match_redacted_at(text, pos)
    if red_match is not None:
        pos, is_dbl = red_match
        consumed = True
        saw_redacted = True
        redacted_count = 1
        saw_double = is_dbl
        while True:
            ws = pos
            while ws < n and text[ws] in " \t":
                ws += 1
            sep_pos = ws
            sep_hit = False
            while sep_pos < n:
                nxt_sep, hit = _consume_smuggle_sep(text, sep_pos)
                if not hit:
                    break
                sep_hit = True
                sep_pos = nxt_sep
                while sep_pos < n and text[sep_pos] in " \t":
                    sep_pos += 1
            if sep_hit:
                nxt_red = _match_redacted_at(text, sep_pos)
                if nxt_red is not None:
                    pos, nxt_dbl = nxt_red
                    redacted_count += 1
                    saw_double = saw_double or nxt_dbl
                    saw_slash = True
                    continue
                tok_end = _read_unquoted_token(text, sep_pos, stop_chars=stop_chars)
                if tok_end > sep_pos:
                    tok = text[sep_pos:tok_end]
                    space_after_sep = text[sep_pos - 1] in " \t"
                    sep_is_multi_smuggle = text[ws:sep_pos].strip(" \t").lower() not in ("/", "@")
                    if (
                        force_smuggle
                        or saw_slash
                        or saw_double
                        or redacted_count >= 2
                        or space_after_sep
                        or sep_is_multi_smuggle
                        or _is_smuggled_token(tok)
                    ):
                        pos = tok_end
                        saw_slash = True
                        continue
                break
            nxt_red = _match_redacted_at(text, ws)
            if nxt_red is not None:
                pos, nxt_dbl = nxt_red
                redacted_count += 1
                saw_double = saw_double or nxt_dbl
                continue
            if ws == pos:
                break
            tok_end = _read_unquoted_token(text, ws, stop_chars=stop_chars)
            if tok_end == ws:
                break
            tok = text[ws:tok_end]
            if force_smuggle or saw_slash or saw_double or redacted_count >= 2 or _is_smuggled_token(tok):
                pos = tok_end
                continue
            break
        return pos, consumed

    if not force_first and not saw_slash:
        return start, False

    if pos < n and text[pos] == "[":
        # Avoid backtracking across contiguous '[' runs with no REDACTED marker.
        tok_end = pos
        while tok_end < n and text[tok_end] == "[":
            tok_end += 1
        left_brackets = tok_end - pos
        if left_brackets == 1 and tok_end < n and text[tok_end] == "]":
            return start, False
        read_start = tok_end
        if left_brackets >= 2 and read_start < n and text[read_start] in " \t":
            ws_after = read_start
            while ws_after < n and text[ws_after] in " \t":
                ws_after += 1
            if ws_after < n:
                probe_end = _read_unquoted_token(text, ws_after, stop_chars=stop_chars)
                if _match_redacted_at(text, ws_after) is not None or (
                    probe_end > ws_after and _is_smuggled_token(text[ws_after:probe_end])
                ):
                    read_start = ws_after
        tok_end = _read_unquoted_token(text, read_start, stop_chars=stop_chars)
        if left_brackets == 1 and tok_end < n and text[tok_end] == "]":
            inner = text[pos + 1 : tok_end]
            if not inner or inner.lower() in _PROSE_KV_STATUS_WORDS:
                return start, False
        if left_brackets >= 2:
            nxt_pos = tok_end
            while nxt_pos < n and text[nxt_pos] == "]":
                nxt_pos += 1
            if nxt_pos > read_start:
                while True:
                    ws2 = nxt_pos
                    while ws2 < n and text[ws2] in " \t":
                        ws2 += 1
                    if ws2 == nxt_pos:
                        break
                    nxt_red = _match_redacted_at(text, ws2)
                    if nxt_red is not None:
                        nxt_pos, _ = nxt_red
                        continue
                    nxt_end = _read_unquoted_token(text, ws2, stop_chars=stop_chars)
                    if nxt_end == ws2:
                        break
                    nxt_tok = text[ws2:nxt_end]
                    if _is_smuggled_token(nxt_tok):
                        nxt_pos = nxt_end
                        continue
                    break
                return nxt_pos, True
        return (tok_end, tok_end > start) if tok_end > pos else (start, False)

    tok_end = _read_unquoted_token(text, pos, stop_chars=stop_chars)
    if tok_end == pos:
        return start, False
    tok = text[pos:tok_end]
    if tok == _ELLIPSIS:
        return start, False
    pos = tok_end
    if tok.endswith(":") and pos < n and text[pos] in "\"'":
        close_q = _read_quoted_value(text, pos, text[pos])
        if close_q is not None:
            pos = close_q + 1
        else:
            nl = text.find("\n", pos + 1)
            pos = n if nl == -1 else nl
    consumed = True

    if saw_redacted or force_first:
        while True:
            ws = pos
            while ws < n and text[ws] in " \t":
                ws += 1
            nxt_red = _match_redacted_at(text, ws)
            if nxt_red is not None:
                pos, _ = nxt_red
                saw_redacted = True
                redacted_count += 1
                continue
            if ws == pos:
                break
            nxt_end = _read_unquoted_token(text, ws, stop_chars=stop_chars)
            if nxt_end == ws:
                break
            nxt_tok = text[ws:nxt_end]
            if (saw_redacted and saw_slash) or redacted_count >= 2 or _is_smuggled_token(nxt_tok):
                pos = nxt_end
                continue
            break
    return pos, consumed


def _redact_digest(text: str) -> str:
    if "digest" not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    last_end = 0
    search_pos = 0
    while True:
        match = _DIGEST_PREFIX_RE.search(text, search_pos)
        if match is None:
            out.append(text[last_end:])
            break
        start = match.end()
        pos = start
        is_auth_hdr = _DIGEST_AUTH_HEADER_RE.search(text[max(last_end, match.start() - 32) : match.start()]) is not None
        matched_word = text[match.start() : match.start() + 6]
        is_capitalized = matched_word[0].isupper()

        saw_redacted = False
        saw_double = False
        saw_param = False
        redacted_count = 0

        red = _match_redacted_at(text, pos)
        if red is not None:
            pos, is_dbl = red
            saw_redacted = True
            saw_double = is_dbl
            redacted_count = 1

        if not (is_auth_hdr or is_capitalized or saw_redacted) and _DIGEST_PARAM_RE.match(text, pos) is None:
            search_pos = match.end()
            continue

        while pos < n:
            ws = pos
            while ws < n and text[ws] in " \t,;":
                ws += 1
            nxt_red = _match_redacted_at(text, ws)
            if nxt_red is not None:
                pos, nxt_dbl = nxt_red
                saw_redacted = True
                saw_double = saw_double or nxt_dbl
                redacted_count += 1
                continue
            pm = _DIGEST_PARAM_RE.match(text, ws)
            if pm is not None:
                val_text = pm.group(0)
                if _REDACTED_WORD in val_text:
                    eq_idx = val_text.find("=")
                    if eq_idx != -1:
                        raw_val = val_text[eq_idx + 1 :].strip("\"'")
                        rm = _match_redacted_at(raw_val, 0)
                        if rm is not None:
                            saw_redacted = True
                            saw_double = saw_double or rm[1]
                            redacted_count += 1
                pos = pm.end()
                saw_param = True
                continue
            if saw_redacted and ws > pos and text[ws] in "\"'" and (saw_double or redacted_count >= 2):
                close_q = _read_quoted_value(text, ws, text[ws])
                if close_q is not None:
                    pos = close_q + 1
                    continue
            if saw_redacted and ws > pos:
                sep_slice = text[pos:ws]
                allow_after_delim = saw_double or redacted_count >= 2 or ("," not in sep_slice and ";" not in sep_slice)
                if allow_after_delim:
                    tok_end = _read_unquoted_token(text, ws)
                    if tok_end > ws:
                        tok = text[ws:tok_end]
                        if saw_double or redacted_count >= 2 or _is_smuggled_token(tok):
                            pos = tok_end
                            continue
            if saw_redacted and ws < n:
                sep_end = ws
                sep_hit = False
                while sep_end < n:
                    if text[sep_end] == "=":
                        sep_end += 1
                        sep_hit = True
                        continue
                    nxt_sep, hit = _consume_smuggle_sep(text, sep_end)
                    if not hit:
                        break
                    sep_end = nxt_sep
                    sep_hit = True
                if sep_hit:
                    after_sep = sep_end
                    while after_sep < n and text[after_sep] in " \t":
                        after_sep += 1
                    nxt_red = _match_redacted_at(text, after_sep)
                    if nxt_red is not None:
                        pos, nxt_dbl = nxt_red
                        saw_double = saw_double or nxt_dbl
                        redacted_count += 1
                        continue
                    tok_end = _read_unquoted_token(text, after_sep)
                    if tok_end > after_sep:
                        tok = text[after_sep:tok_end]
                        if saw_double or redacted_count >= 2 or _is_smuggled_token(tok):
                            pos = tok_end
                            continue
            break

        if saw_param or saw_redacted:
            out.append(text[last_end : match.end()])
            out.append(_REDACTED)
            last_end = pos
            search_pos = pos
        else:
            search_pos = match.end()
    return "".join(out)


def _find_last_sep(segment_lower: str, seps: tuple[str, ...]) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for sep in seps:
        idx = segment_lower.rfind(sep)
        if idx > best_pos:
            best_pos = idx
            best_len = len(sep)
    return best_pos, best_len


def _find_first_sep(segment_lower: str, seps: tuple[str, ...]) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for sep in seps:
        idx = segment_lower.find(sep)
        if idx != -1 and (best_pos == -1 or idx < best_pos):
            best_pos = idx
            best_len = len(sep)
    return best_pos, best_len


def _find_authority_sep(segment_lower: str, seps: tuple[str, ...]) -> tuple[int, int]:
    """Find the scheme separator owning the userinfo before @ (handles user:/// and ?next=https://)."""
    first_pos, first_len = _find_first_sep(segment_lower, seps)
    if first_pos == -1:
        return -1, 0
    after_first = segment_lower[first_pos + first_len :]
    if not _contains_any(after_first, ("?", "%3f", "%253f", "#")):
        return first_pos, first_len
    return _find_last_sep(segment_lower, seps)


def _contains_any(segment_lower: str, needles: tuple[str, ...]) -> bool:
    for needle in needles:
        if needle in segment_lower:
            return True
    return False


def _redact_userinfo(text: str) -> str:
    next_at = text.find("@")
    next_40 = text.find("%40")
    next_2540 = text.find("%2540")
    if next_at == -1 and next_40 == -1 and next_2540 == -1:
        return text

    n = len(text)
    out: list[str] = []
    last_end = 0
    scan_floor = 0
    last_redacted_at_end = -1

    while True:
        best_pos = next_at
        best_len = 1
        if next_40 != -1 and (best_pos == -1 or next_40 < best_pos):
            best_pos = next_40
            best_len = 3
        if next_2540 != -1 and (best_pos == -1 or next_2540 < best_pos):
            best_pos = next_2540
            best_len = 5
        if best_pos == -1:
            out.append(text[last_end:])
            break

        after_at = best_pos + best_len
        if next_at != -1 and next_at < after_at:
            next_at = text.find("@", after_at)
        if next_40 != -1 and next_40 < after_at:
            next_40 = text.find("%40", after_at)
        if next_2540 != -1 and next_2540 < after_at:
            next_2540 = text.find("%2540", after_at)

        if last_redacted_at_end == -1 and best_pos == scan_floor + 1 and text[scan_floor] in " \t":
            scan_floor = after_at
            continue

        slash_check = after_at
        while slash_check < n and (text[slash_check] == " " or text[slash_check] == "\t"):
            slash_check += 1
        if slash_check < n:
            sc_ch = text[slash_check]
            next_is_slash = sc_ch == "/" or (
                sc_ch == "%" and text.startswith(("%2f", "%2F", "%252f", "%252F"), slash_check)
            )
        else:
            next_is_slash = False

        # Merge multi-@ passwords inside the same authority segment (e.g. http://u:p@ss@host).
        if last_redacted_at_end == last_end and last_end < best_pos:
            between = text[last_end:best_pos]
            if not any(ch in _AUTH_MERGE_BREAK_CHARS for ch in between) and (
                "%" not in between or not _contains_any(between.lower(), ("%2f", "%252f", "%3f", "%253f"))
            ):
                if out:
                    out[-1] = text[best_pos:after_at]
                    last_end = after_at
                    scan_floor = after_at
                    last_redacted_at_end = after_at
                    continue

        scan = best_pos
        saw_redacted = False
        while scan > scan_floor:
            ch = text[scan - 1]
            if ch in _URL_HARD_BOUNDARY_CHARS:
                break
            if ch == " " or ch == "\t":
                ws_end = scan
                while ws_end > scan_floor and (text[ws_end - 1] == " " or text[ws_end - 1] == "\t"):
                    ws_end -= 1
                if ws_end > scan_floor and text[ws_end - 1] == "]":
                    red_start = _match_redacted_ending_at(text, ws_end, scan_floor)
                    if red_start is not None:
                        saw_redacted = True
                        scan = red_start
                        pre_ws = scan
                        while pre_ws > scan_floor and (text[pre_ws - 1] == " " or text[pre_ws - 1] == "\t"):
                            pre_ws -= 1
                        if pre_ws > scan_floor and text[pre_ws - 1] in "/fF":
                            pre_lower = text[pre_ws - 15 if pre_ws - 15 > scan_floor else scan_floor : pre_ws].lower()
                            if pre_lower.endswith(_SCHEME_SEPS) or pre_lower.endswith(_PROTO_REL_SEPS):
                                scan = pre_ws
                        continue
                if ws_end > scan_floor:
                    prev_ch = text[ws_end - 1]
                    if prev_ch in "/:aAfF":
                        start_slice = ws_end - 15 if ws_end - 15 > scan_floor else scan_floor
                        pre_lower = text[start_slice:ws_end].lower()
                        if (
                            pre_lower.endswith(_SCHEME_SEPS)
                            or pre_lower.endswith(_PROTO_REL_SEPS)
                            or pre_lower.endswith((":/", "%3a%2f", "%253a%252f"))
                        ):
                            scan = ws_end
                            continue
                        if pre_lower.endswith((":", "%3a", "%253a")):
                            tok_part = text[scan:best_pos]
                            if _is_smuggled_token(tok_part.strip()) or tok_part.lstrip().startswith(
                                ("/", "%2f", "%252f")
                            ):
                                scan = ws_end
                                continue
                        if pre_lower.endswith(("/", "%2f", "%252f")):
                            tok_part = text[scan:best_pos].strip()
                            if (
                                pre_lower.endswith((":///", "///", "://")) or ws_end - 1 == scan_floor
                            ) and _is_smuggled_token(tok_part):
                                scan = ws_end
                                continue
                    if scan == best_pos and prev_ch not in _URL_HARD_BOUNDARY_CHARS and prev_ch != "@":
                        tok_start = ws_end
                        while (
                            tok_start > scan_floor
                            and text[tok_start - 1] not in _URL_HARD_BOUNDARY_CHARS
                            and text[tok_start - 1] not in " \t/"
                        ):
                            tok_start -= 1
                        pre_ws = tok_start
                        while pre_ws > scan_floor and (text[pre_ws - 1] == " " or text[pre_ws - 1] == "\t"):
                            pre_ws -= 1
                        if pre_ws > scan_floor and pre_ws < tok_start:
                            start_slice = pre_ws - 15 if pre_ws - 15 > scan_floor else scan_floor
                            pre_lower = text[start_slice:pre_ws].lower()
                            tok_part = text[tok_start:ws_end]
                            if pre_lower.endswith(_SCHEME_SEPS) or (
                                pre_lower.endswith((":", "%3a", "%253a"))
                                and (_is_smuggled_token(tok_part) or tok_part.startswith(("/", "%2f", "%252f")))
                            ):
                                scan = tok_start
                                continue
                break
            scan -= 1

        seg = text[scan:best_pos]
        if not seg or (not saw_redacted and not next_is_slash and ":" not in seg and "%" not in seg and "/" not in seg):
            scan_floor = after_at
            last_redacted_at_end = -1
            continue

        seg_lower = seg.lower()
        sep_pos, sep_len = _find_authority_sep(seg_lower, _SCHEME_SEPS)
        if sep_pos == -1:
            for psep in _PROTO_REL_SEPS:
                if seg_lower.startswith(psep):
                    sep_pos = 0
                    sep_len = len(psep)
                    break

        replace_start: int | None = None
        if sep_pos != -1:
            sep_end = scan + sep_pos + sep_len
            after_sep = text[sep_end:best_pos]
            after_sep_lower = after_sep.lower()
            if _contains_any(after_sep_lower, ("?", "%3f", "%253f", "#")):
                scan_floor = after_at
                last_redacted_at_end = -1
                continue
            has_colon = _contains_any(after_sep_lower, (":", "%3a", "%253a"))
            has_slash = _contains_any(after_sep_lower, ("/", "%2f", "%252f"))
            if (
                saw_redacted
                or has_colon
                or next_is_slash
                or not has_slash
                or after_sep_lower.startswith(("/", "%2f", "%252f"))
            ):
                replace_start = sep_end
        else:
            eq_idx = seg.rfind("=")
            candidate = seg[eq_idx + 1 :] if eq_idx != -1 else seg
            cand_start = scan + eq_idx + 1 if eq_idx != -1 else scan
            cand_lower = candidate.lower()
            colon_pos, _ = _find_last_sep(cand_lower, (":", "%3a", "%253a"))
            if colon_pos != -1:
                prefix_before_colon = cand_lower[:colon_pos].strip()
                if prefix_before_colon in _EMAIL_HEADER_PREFIXES:
                    scan_floor = after_at
                    last_redacted_at_end = -1
                    continue
                replace_start = cand_start
            elif saw_redacted or (next_is_slash and candidate):
                replace_start = cand_start
            elif cand_lower.startswith(("/", "%2f", "%252f")):
                if cand_lower.startswith("/"):
                    rest = candidate[1:]
                elif cand_lower.startswith("%2f"):
                    rest = candidate[3:]
                else:
                    rest = candidate[5:]
                rest = rest.lstrip(" \t")
                rest_lower = rest.lower()
                if (
                    rest
                    and "/" not in rest
                    and "%2f" not in rest_lower
                    and "%252f" not in rest_lower
                    and _is_smuggled_token(rest)
                ):
                    replace_start = cand_start
            elif cand_lower.endswith(("/", "%2f", "%252f")):
                if cand_lower.endswith("/"):
                    trimmed = candidate[:-1]
                elif cand_lower.endswith("%2f"):
                    trimmed = candidate[:-3]
                else:
                    trimmed = candidate[:-5]
                trimmed_lower = trimmed.lower()
                slash_pos, slash_len = _find_last_sep(trimmed_lower, ("/", "%2f", "%252f"))
                if slash_pos != -1:
                    middle = trimmed[slash_pos + slash_len :].strip(" \t")
                    if middle and _is_smuggled_token(middle):
                        replace_start = cand_start

        if replace_start is None:
            scan_floor = after_at
            last_redacted_at_end = -1
            continue
        if text[replace_start:best_pos] == _REDACTED:
            out.append(text[last_end:best_pos])
            out.append(text[best_pos:after_at])
            last_end = after_at
            scan_floor = after_at
            last_redacted_at_end = after_at
            continue

        out.append(text[last_end:replace_start])
        out.append(_REDACTED)
        out.append(text[best_pos:after_at])
        last_end = after_at
        scan_floor = after_at
        last_redacted_at_end = after_at

    return "".join(out)


def _redact_bare_at_slash(text: str) -> str:
    """Redact secrets after bare @/, @%2f, %40%2f, %2540%252f in strict O(N)."""
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    n = len(text)
    out: list[str] = []
    last_end = 0
    pos = 0
    while True:
        match = _BARE_AT_SLASH_RE.search(text, pos)
        if match is None:
            out.append(text[last_end:])
            break
        val_start = match.end()
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        if val_start >= n:
            out.append(text[last_end:])
            break
        if _match_redacted_at(text, val_start) is not None:
            val_end, consumed = _consume_secret_tail(
                text, val_start, force_first=False, force_smuggle=True, stop_chars=_AT_SLASH_STOP_CHARS
            )
            if consumed:
                out.append(text[last_end : match.end()])
                out.append(_REDACTED)
                last_end = val_end
                pos = val_end
                continue
        tok_end = _read_unquoted_token(text, val_start, stop_chars=_AT_SLASH_STOP_CHARS)
        if tok_end > val_start:
            tok = text[val_start:tok_end]
            if _is_smuggled_token(tok):
                out.append(text[last_end : match.end()])
                out.append(_REDACTED)
                last_end = tok_end
                pos = tok_end
                continue
            pos = tok_end
            continue
        pos = match.end()
    return "".join(out)


def _redact_auth_headers(text: str) -> str:
    lower = text.lower()
    if not any(kw in lower for kw in ("authorization", "bearer", "token", "basic", "api", "private", "x-", "x_")):
        return text

    # 1. Explicit Authorization / Proxy-Authorization headers (with colon).
    if "authorization" in lower:
        out: list[str] = []
        last_end = 0
        pos = 0
        while True:
            match = _AUTH_HEADER_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            scheme = (match.group("scheme") or "").lower()
            val_start = match.end()
            if not scheme and text[val_start : val_start + 7].lower() == "digest ":
                pos = val_start + 7
                continue
            val_end, consumed = _consume_secret_tail(
                text, val_start, force_first=True, force_smuggle=False, stop_chars=_TOKEN_STOP_CHARS
            )
            if consumed:
                out.append(text[last_end:val_start])
                out.append(_REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = match.end()
        text = "".join(out)

    # 2. Bare Bearer / Token / Basic schemes (preserving prose uses).
    lower = text.lower()
    if "bearer" in lower or "token" in lower or "basic" in lower:
        out = []
        last_end = 0
        pos = 0
        while True:
            match = _AUTH_SCHEME_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            scheme_raw = match.group("scheme")
            scheme = scheme_raw.lower()
            val_start = match.end()
            red = _match_redacted_at(text, val_start)
            if red is not None:
                val_end, consumed = _consume_secret_tail(
                    text, val_start, force_first=True, force_smuggle=False, stop_chars=_TOKEN_STOP_CHARS
                )
                if consumed:
                    out.append(text[last_end:val_start])
                    out.append(_REDACTED)
                    last_end = val_end
                    pos = val_end
                    continue
            tok_end = _read_unquoted_token(text, val_start)
            tok = text[val_start:tok_end]
            tok_lower = tok.lower()
            is_bracket_open = val_start < len(text) and text[val_start] == "["
            if not is_bracket_open and (not tok or tok == _ELLIPSIS):
                pos = match.end()
                continue
            if not is_bracket_open and scheme in ("bearer", "basic"):
                if tok_lower in _PROSE_AUTH_WORDS:
                    pos = tok_end
                    continue
            elif not is_bracket_open:
                if scheme_raw[0].islower() and not _is_smuggled_token(tok):
                    pos = tok_end
                    continue
                if tok_lower in _PROSE_AUTH_WORDS:
                    pos = tok_end
                    continue
            val_end, consumed = _consume_secret_tail(
                text, val_start, force_first=True, force_smuggle=False, stop_chars=_TOKEN_STOP_CHARS
            )
            if consumed:
                out.append(text[last_end:val_start])
                out.append(_REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = tok_end if tok_end > val_start else match.end()
        text = "".join(out)

    # 3. No-colon and colon API-key / auth headers.
    lower = text.lower()
    if any(kw in lower for kw in ("authorization", "x-", "x_", "private-token", "private_token", "api-key", "api_key")):
        out = []
        last_end = 0
        pos = 0
        while True:
            match = _NOCOLON_API_HEADER_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            sep = match.group("sep")
            has_colon = ":" in sep
            val_start = match.end()
            if match.group("hdr").lower().endswith("authorization"):
                tok_end = _read_unquoted_token(text, val_start)
                if text[val_start:tok_end].lower() in ("bearer", "basic", "token", "digest"):
                    pos = tok_end
                    continue
            is_bracket_open = val_start < len(text) and text[val_start] == "["
            if not has_colon and not is_bracket_open and _match_redacted_at(text, val_start) is None:
                tok_end = _read_unquoted_token(text, val_start)
                tok = text[val_start:tok_end]
                if not tok or tok == _ELLIPSIS or tok.lower() in _PROSE_AUTH_WORDS:
                    pos = match.end()
                    continue
            if has_colon and not is_bracket_open and _match_redacted_at(text, val_start) is None:
                tok_end = _read_unquoted_token(text, val_start)
                tok = text[val_start:tok_end]
                if tok.lower() in _PROSE_KV_STATUS_WORDS:
                    pos = match.end()
                    continue
            val_end, consumed = _consume_secret_tail(
                text, val_start, force_first=True, force_smuggle=False, stop_chars=_TOKEN_STOP_CHARS
            )
            if consumed:
                out.append(text[last_end:val_start])
                out.append(_REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = match.end()
        text = "".join(out)
    return text


def _read_quoted_value(text: str, quote_start: int, quote: str) -> int | None:
    qlen = len(quote)
    pos = quote_start + qlen
    n = len(text)
    if qlen == 1:
        while pos < n:
            ch = text[pos]
            if ch == "\\":
                pos += 2
                continue
            if ch == quote:
                return pos
            if ch == "\n":
                return None
            pos += 1
        return None
    while pos < n:
        if text.startswith(quote, pos):
            return pos
        if text[pos] == "\n":
            return None
        pos += 1
    return None


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    n = len(text)
    out: list[str] = []
    last_end = 0
    pos = 0
    while True:
        match = _CLI_FLAG_RE.search(text, pos)
        if match is None:
            out.append(text[last_end:])
            break
        flag = match.group("flag")
        sep = match.group("sep") or ""
        flag_lower = flag.lower()
        val_start = match.end()

        # Require an explicit separator except for attached `-u<user>:<pass>`.
        if not sep and flag not in ("-u", "-U"):
            pos = match.end()
            continue

        quote: str | None = None
        if val_start < n and text[val_start] in "\"'":
            quote = text[val_start]
        elif val_start + 1 < n and text[val_start] == "\\" and text[val_start + 1] in "\"'":
            quote = text[val_start : val_start + 2]
        if quote is not None:
            qlen = len(quote)
            close_pos = _read_quoted_value(text, val_start, quote)
            if close_pos is not None:
                inner = text[val_start + qlen : close_pos]
                if flag_lower in ("-u", "--user") and _match_redacted_at(inner, 0) is None:
                    inner_lower = inner.lower()
                    if ":" not in inner_lower and "%3a" not in inner_lower and "%253a" not in inner_lower:
                        pos = close_pos + qlen
                        continue
                if inner == _REDACTED:
                    pos = close_pos + qlen
                    continue
                out.append(text[last_end : val_start + qlen])
                out.append(_REDACTED)
                last_end = close_pos
                pos = close_pos + qlen
                continue
            nl = text.find("\n", val_start + qlen)
            end_pos = n if nl == -1 else nl
            inner = text[val_start + qlen : end_pos]
            if flag_lower in ("-u", "--user") and _match_redacted_at(inner, 0) is None:
                inner_lower = inner.lower()
                if ":" not in inner_lower and "%3a" not in inner_lower and "%253a" not in inner_lower:
                    pos = end_pos
                    continue
            out.append(text[last_end : val_start + qlen])
            out.append(_REDACTED)
            last_end = end_pos
            pos = end_pos
            continue

        if flag_lower in ("-u", "--user") and _match_redacted_at(text, val_start) is None:
            tok_end = _read_unquoted_token(text, val_start)
            tok = text[val_start:tok_end]
            tok_lower = tok.lower()
            if ":" not in tok_lower and "%3a" not in tok_lower and "%253a" not in tok_lower:
                pos = tok_end if tok_end > match.end() else match.end()
                continue
            if not sep and flag == "-u" and tok.startswith("-"):
                pos = match.end()
                continue

        force_smuggle = "=" in sep and (val_start < n and text[val_start] in " \t")
        is_bracket_open = val_start < n and text[val_start] == "["
        if not force_smuggle and not is_bracket_open and _match_redacted_at(text, val_start) is None:
            tok_end = _read_unquoted_token(text, val_start)
            tok = text[val_start:tok_end]
            if not sep and flag in ("-u", "-U"):
                pass
            elif not tok or tok == _ELLIPSIS or (sep != "=" and tok.lower() in _PROSE_AUTH_WORDS):
                pos = match.end()
                continue

        val_end, consumed = _consume_secret_tail(
            text, val_start, force_first=True, force_smuggle=force_smuggle, stop_chars=_TOKEN_STOP_CHARS
        )
        if consumed:
            out.append(text[last_end:val_start])
            out.append(_REDACTED)
            last_end = val_end
            pos = val_end
        else:
            pos = match.end()
    return "".join(out)


def _redact_kv(text: str) -> str:
    n = len(text)

    # 1. Quoted & JSON-escaped key/value pairs (json_tok, json_pw, json_esc_kv).
    if ":" in text and ('"' in text or "'" in text):
        out: list[str] = []
        last_end = 0
        pos = 0
        while True:
            match = _QUOTED_KV_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            if not _is_secret_key(match.group("k")):
                pos = match.end()
                continue
            vq = match.group("vq")
            val_start = match.end()
            if vq:
                close_pos = _read_quoted_value(text, match.start("vq"), vq)
                if close_pos is not None:
                    inner = text[val_start:close_pos]
                    if inner == _REDACTED or _is_scheme_redacted(inner):
                        pos = close_pos + len(vq)
                        continue
                    out.append(text[last_end:val_start])
                    out.append(_REDACTED)
                    last_end = close_pos
                    pos = close_pos + len(vq)
                    continue
                # Unclosed quote: redact up to newline or EOF in O(N).
                nl = text.find("\n", val_start)
                end_pos = n if nl == -1 else nl
                out.append(text[last_end:val_start])
                out.append(_REDACTED)
                last_end = end_pos
                pos = end_pos
                continue
            val_end, consumed = _consume_secret_tail(
                text, val_start, force_first=True, force_smuggle=False, stop_chars=_TOKEN_STOP_CHARS
            )
            if consumed:
                out.append(text[last_end:val_start])
                out.append(_REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = match.end()
        text = "".join(out)

    # 2. Unquoted YAML / header key: value pairs (yaml_pw).
    if ":" in text:
        out = []
        last_end = 0
        pos = 0
        while True:
            match = _UNQUOTED_COLON_KV_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            key = match.group("k")
            if not _is_secret_key(key):
                pos = match.end()
                continue
            val_start = match.end()
            if val_start < len(text) and text[val_start] in "\"'":
                q = text[val_start]
                close_pos = _read_quoted_value(text, val_start, q)
                if close_pos is not None:
                    inner = text[val_start + 1 : close_pos]
                    if inner == _REDACTED or _is_scheme_redacted(inner):
                        pos = close_pos + 1
                        continue
                    out.append(text[last_end : val_start + 1])
                    out.append(_REDACTED)
                    last_end = close_pos
                    pos = close_pos + 1
                    continue
            tok_end = _read_unquoted_token(text, val_start)
            tok = text[val_start:tok_end]
            if key.lower().endswith("authorization") and tok.lower() in ("bearer", "basic", "token", "digest"):
                pos = tok_end
                continue
            if _match_redacted_at(text, val_start) is None and (val_start >= len(text) or text[val_start] != "["):
                if not tok or tok == _ELLIPSIS or tok.lower() in _PROSE_KV_STATUS_WORDS:
                    pos = match.end()
                    continue
            val_end, consumed = _consume_secret_tail(
                text, val_start, force_first=True, force_smuggle=False, stop_chars=_TOKEN_STOP_CHARS
            )
            if consumed:
                out.append(text[last_end:val_start])
                out.append(_REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = match.end()
        text = "".join(out)

    # 3. Env / query / form key=value pairs (raw + 1x %3D + 2x %253D) + smuggled tails.
    lower = text.lower()
    if "=" in text or "%3d" in lower or "%253d" in lower:
        out = []
        last_end = 0
        pos = 0
        while True:
            match = _ENV_OR_QUERY_KV_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            key_start = match.start("k")
            if key_start > 0 and text[key_start - 1] == "-":
                pos = match.end()
                continue
            key = match.group("k")
            if not _is_secret_key(key, allow_bare_key=_is_preceded_by_query_delim(text, key_start)):
                pos = match.end()
                continue
            sep = match.group("sep")
            has_ws_after_sep = sep[-1] in " \t"
            val_start = match.end()
            if val_start < len(text) and text[val_start] in "\"'":
                q = text[val_start]
                close_pos = _read_quoted_value(text, val_start, q)
                if close_pos is not None:
                    inner = text[val_start + 1 : close_pos]
                    if inner == _REDACTED or _is_scheme_redacted(inner):
                        pos = close_pos + 1
                        continue
                    out.append(text[last_end : val_start + 1])
                    out.append(_REDACTED)
                    last_end = close_pos
                    pos = close_pos + 1
                    continue
            val_end, consumed = _consume_secret_tail(
                text,
                val_start,
                force_first=True,
                force_smuggle=has_ws_after_sep,
                stop_chars=_TOKEN_STOP_CHARS,
            )
            if consumed:
                if has_ws_after_sep and "=" in sep:
                    out.append(text[last_end : match.start("sep")].rstrip(" \t"))
                    out.append("=" + _REDACTED)
                else:
                    out.append(text[last_end:val_start])
                    out.append(_REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = match.end()
        text = "".join(out)

    # 4. Standalone prefix smuggling (`// [REDACTED] <S>`, `@/ [REDACTED] <S>`, `/ [REDACTED] <S>`, `%2f [REDACTED] <S>`, etc.).
    if _REDACTED_WORD in text and (
        "/" in text or "@" in text or "%2f" in lower or "%252f" in lower or "%40" in text or "%2540" in text
    ):
        out = []
        last_end = 0
        pos = 0
        while True:
            match = _BARE_SMUGGLE_PREFIX_RE.search(text, pos)
            if match is None:
                out.append(text[last_end:])
                break
            prefix = match.group("p")
            prefix_lower = prefix.lower()
            has_ws_before_red = match.end() > match.start("p") + len(prefix)
            if prefix_lower == "//" and match.start() > 0 and text[match.start() - 1] == ":":
                pos = match.end()
                continue
            if prefix_lower == "/" and not has_ws_before_red:
                pos = match.end()
                continue
            val_start = match.end()
            val_end, consumed = _consume_secret_tail(
                text,
                val_start,
                force_first=False,
                force_smuggle=(has_ws_before_red or prefix_lower not in ("/", "@", "%40", "%2540")),
                stop_chars=_TOKEN_STOP_CHARS,
            )
            if consumed:
                out.append(text[last_end : match.start()])
                out.append(prefix + _REDACTED)
                last_end = val_end
                pos = val_end
            else:
                pos = match.end()
        text = "".join(out)
        text = _redact_standalone_redacted_tails(text)

    return text


def _redact_standalone_redacted_tails(text: str) -> str:
    """Consume smuggling tails after standalone [REDACTED] markers in strict O(N)."""
    if _REDACTED_WORD not in text:
        return text
    n = len(text)
    word_len = len(_REDACTED_WORD)
    out: list[str] = []
    last_end = 0
    pos = 0
    while True:
        idx = text.find(_REDACTED_WORD, pos)
        if idx == -1:
            out.append(text[last_end:])
            break
        left = idx
        while left > last_end and text[left - 1] == "[":
            left -= 1
        right = idx + word_len
        while right < n and text[right] == "]":
            right += 1
        if left == idx or right == idx + word_len:
            pos = idx + word_len
            continue
        sep_start = right
        while sep_start < n and text[sep_start] in " \t":
            sep_start += 1
        sep_end = sep_start
        sep_hit = False
        while sep_end < n:
            nxt_sep, hit = _consume_smuggle_sep(text, sep_end)
            if not hit:
                break
            sep_hit = True
            sep_end = nxt_sep
            while sep_end < n and text[sep_end] == "@":
                sep_end += 1
        if not sep_hit:
            pos = right
            continue
        sep_lower = text[sep_start:sep_end].lower() if sep_end - sep_start <= 5 else ""
        val_start = sep_end
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        if val_start >= n:
            pos = sep_end
            continue
        has_ws_after = val_start > sep_end
        nxt_red = _match_redacted_at(text, val_start)
        tok_end = _read_unquoted_token(text, val_start, stop_chars=_TOKEN_STOP_CHARS)
        tok = text[val_start:tok_end] if tok_end > val_start else ""
        accept = False
        if sep_lower in ("@", "%40", "%2540"):
            if has_ws_after and (nxt_red is not None or _is_smuggled_token(tok)):
                accept = True
            elif not has_ws_after and nxt_red is None and tok and "." not in tok and _is_smuggled_token(tok):
                pre_lower = text[max(0, left - 15) : left].lower()
                if not any(pre_lower.endswith(s) for s in _SCHEME_SEPS):
                    accept = True
        elif sep_lower == "/":
            if nxt_red is not None or (has_ws_after and _is_smuggled_token(tok)):
                accept = True
        else:
            if nxt_red is not None or (tok and (has_ws_after or _is_smuggled_token(tok))):
                accept = True
        if not accept:
            pos = right
            continue
        if nxt_red is not None:
            end_pos, _ = _consume_secret_tail(
                text, val_start, force_first=False, force_smuggle=True, stop_chars=_TOKEN_STOP_CHARS
            )
        else:
            end_pos = tok_end
        out.append(text[last_end:left])
        out.append(_REDACTED)
        last_end = end_pos
        pos = end_pos
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse any '['+REDACTED+']'+ run to '[REDACTED]' in strict O(N)."""
    if _REDACTED_WORD not in text:
        return text
    n = len(text)
    word_len = len(_REDACTED_WORD)
    out: list[str] = []
    last_end = 0
    pos = 0
    while True:
        idx = text.find(_REDACTED_WORD, pos)
        if idx == -1:
            out.append(text[last_end:])
            break
        left = idx
        while left > last_end and text[left - 1] == "[":
            left -= 1
        right = idx + word_len
        while right < n and text[right] == "]":
            right += 1
        if left < idx and right > idx + word_len:
            out.append(text[last_end:left])
            out.append(_REDACTED)
            last_end = right
            pos = right
        else:
            pos = idx + word_len
    return "".join(out)


def _truncate_preserving_redacted(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    suffix = _ELLIPSIS if max_len >= 4 else ""
    budget = max_len - len(suffix)
    cut = budget
    tok_len = len(_REDACTED)
    search_start = max(0, cut - tok_len + 1)
    search_end = min(len(text), cut + tok_len - 1)
    tok_pos = text.find(_REDACTED, search_start, search_end)
    if tok_pos != -1 and tok_pos < cut < tok_pos + tok_len:
        cut = tok_pos
    return text[:cut] + suffix


def _sanitize_diagnostic(text: Any, max_len: int = _MAX_DIAGNOSTIC_LEN, *, single_line: bool = False) -> str:
    """Strip terminal/control/bidi sequences and redact secrets in strict O(N)."""
    if not isinstance(text, str):
        text = str(text)
    cleaned = _strip_controls(text, single_line=single_line)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_ppk_blocks(cleaned)
    cleaned = _redact_der_pkcs8(cleaned)
    cleaned = _redact_token_prefixes(cleaned)
    cleaned = _redact_webhooks(cleaned)
    cleaned = _redact_digest(cleaned)
    cleaned = _redact_userinfo(cleaned)
    cleaned = _redact_bare_at_slash(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_kv(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    return _truncate_preserving_redacted(cleaned, max_len)


def _validate_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit() or port_str.startswith("0"):
        return False
    port = int(port_str)
    return 1 <= port <= 65535


def _validate_host_or_serial(value: str, *, is_host: bool) -> bool:
    if not value or _HOST_OR_SERIAL_RE.match(value) is None:
        return False
    if ".." in value or value.endswith("-"):
        return False
    if is_host:
        if value.endswith("."):
            return False
        if "." in value and all(ch.isdigit() or ch == "." for ch in value):
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                return False
    return True


def _validate_device(device: Any) -> str:
    if not isinstance(device, str):
        raise AnsibleError("fdroid_client lookup requires a string device target")
    if not device or len(device) > _MAX_DEVICE_LEN:
        raise AnsibleError("fdroid_client lookup rejected invalid device target length")
    if _has_unsafe_chars(device) or device != device.strip() or any(ch.isspace() for ch in device):
        raise AnsibleError(
            "fdroid_client lookup rejected invalid device target: %s"
            % _sanitize_diagnostic(device, max_len=64, single_line=True)
        )
    if device.startswith("-"):
        raise AnsibleError(
            "fdroid_client lookup rejected flag-like device target: %s"
            % _sanitize_diagnostic(device, max_len=64, single_line=True)
        )
    if device.startswith("["):
        ipv6_match = _IPV6_HOST_PORT_RE.match(device)
        if ipv6_match is None or not _validate_port(ipv6_match.group(2)):
            raise AnsibleError(
                "fdroid_client lookup rejected invalid IPv6 device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        try:
            ipaddress.IPv6Address(ipv6_match.group(1))
        except ValueError:
            raise AnsibleError(
                "fdroid_client lookup rejected invalid IPv6 device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        return device
    if ":" in device:
        if device.count(":") != 1:
            raise AnsibleError(
                "fdroid_client lookup rejected invalid device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        host, port = device.split(":", 1)
        if not _validate_host_or_serial(host, is_host=True) or not _validate_port(port):
            raise AnsibleError(
                "fdroid_client lookup rejected invalid host:port device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        return device
    if not _validate_host_or_serial(device, is_host=False):
        raise AnsibleError(
            "fdroid_client lookup rejected invalid device target: %s"
            % _sanitize_diagnostic(device, max_len=64, single_line=True)
        )
    return device


def _validate_raw_term(term: Any) -> str:
    if not isinstance(term, str):
        raise AnsibleError("fdroid_client lookup requires a string device term")
    if not term or len(term) > _MAX_TERM_LEN:
        raise AnsibleError("fdroid_client lookup rejected invalid device term length")
    if _has_unsafe_chars(term) or not term.strip():
        raise AnsibleError("fdroid_client lookup rejected invalid device term characters")
    return term


def _validate_cmd(cmd: Any) -> list[str]:
    if not isinstance(cmd, (list, tuple)) or not (1 <= len(cmd) <= _MAX_CMD_ARGS):
        raise AnsibleError("fdroid_client lookup rejected invalid command vector")
    exec_cmd: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str) or len(arg) > _MAX_CMD_ARG_LEN or _has_unsafe_chars(arg):
            raise AnsibleError("fdroid_client lookup rejected invalid command argument")
        exec_cmd.append(arg)
    executable = exec_cmd[0]
    if not executable or executable.startswith("-"):
        raise AnsibleError("fdroid_client lookup rejected invalid executable")
    base = os.path.basename(executable)
    if base == "timeout":
        if len(exec_cmd) < 3:
            raise AnsibleError("fdroid_client lookup rejected incomplete timeout command")
        secs = exec_cmd[1]
        if (
            not secs.isascii()
            or not secs.isdigit()
            or secs.startswith("0")
            or not (1 <= int(secs) <= _MAX_TIMEOUT_SECS)
        ):
            raise AnsibleError("fdroid_client lookup rejected invalid timeout duration")
        if not exec_cmd[2] or exec_cmd[2].startswith("-") or os.path.basename(exec_cmd[2]) != "adb":
            raise AnsibleError("fdroid_client lookup rejected unexpected timeout target")
        adb_args = exec_cmd[2:]
    elif base == "adb":
        adb_args = exec_cmd
    else:
        raise AnsibleError(
            "fdroid_client lookup rejected unexpected executable: %s"
            % _sanitize_diagnostic(base, max_len=64, single_line=True)
        )
    if "-s" in adb_args:
        idx = adb_args.index("-s")
        if idx + 1 >= len(adb_args):
            raise AnsibleError("fdroid_client lookup rejected incomplete -s option")
        _validate_device(adb_args[idx + 1])
    if len(adb_args) >= 2 and adb_args[1] == "connect":
        if len(adb_args) < 3:
            raise AnsibleError("fdroid_client lookup rejected incomplete connect command")
        _validate_device(adb_args[2])
    return exec_cmd


def _normalize_timeout(timeout: Any, exec_cmd: list[str]) -> float:
    if timeout is None:
        if len(exec_cmd) >= 3 and os.path.basename(exec_cmd[0]) == "timeout":
            cmd_secs = int(exec_cmd[1])
            return float(min(max(cmd_secs + _SUBPROCESS_TIMEOUT_GRACE, 1), _MAX_TIMEOUT_SECS))
        return float(max(1, min(int(DEFAULT_FAST_TIMEOUT), _MAX_TIMEOUT_SECS)))
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise AnsibleError("fdroid_client lookup rejected invalid timeout value")
    if math.isnan(timeout) or math.isinf(timeout) or timeout <= 0 or timeout > _MAX_TIMEOUT_SECS:
        raise AnsibleError("fdroid_client lookup rejected out-of-range timeout value")
    return float(timeout)


def _reap_process_group(proc: Any) -> None:
    """Terminate and reap a subprocess started with start_new_session=True."""
    pgid = getattr(proc, "pid", None)
    try:
        if isinstance(pgid, int) and not isinstance(pgid, bool) and pgid > 0:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.terminate()
                except (ProcessLookupError, OSError):
                    pass
        else:
            try:
                proc.terminate()
            except (ProcessLookupError, OSError):
                pass
        try:
            proc.communicate(timeout=_KILL_GRACE_SECONDS)
            return
        except (subprocess.TimeoutExpired, OSError):
            pass
        if isinstance(pgid, int) and not isinstance(pgid, bool) and pgid > 0:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except (ProcessLookupError, OSError):
                    pass
        else:
            try:
                proc.kill()
            except (ProcessLookupError, OSError):
                pass
        try:
            proc.communicate(timeout=_KILL_GRACE_SECONDS)
        except (subprocess.TimeoutExpired, OSError):
            try:
                proc.wait(timeout=_KILL_GRACE_SECONDS)
            except (subprocess.TimeoutExpired, OSError):
                pass
    finally:
        for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _target_from_cmd(cmd: Any) -> str:
    """Best-effort sanitized device/endpoint label for the device-interaction announcement."""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        return "control-node adb"
    args = cmd[2:] if len(cmd) >= 2 and isinstance(cmd[0], str) and os.path.basename(cmd[0]) == "timeout" else cmd
    if "-s" in args:
        idx = args.index("-s")
        if idx + 1 < len(args) and isinstance(args[idx + 1], str):
            sanitized = _sanitize_diagnostic(args[idx + 1], max_len=_MAX_TARGET_LEN, single_line=True)
            return sanitized or "control-node adb"
    if len(args) >= 3 and args[1] == "connect" and isinstance(args[2], str):
        sanitized = _sanitize_diagnostic(args[2], max_len=_MAX_TARGET_LEN, single_line=True)
        return sanitized or "control-node adb"
    return "control-node adb"


def _raw_run_command(cmd: Any, timeout: float | int | None = None) -> tuple[int, str, str]:
    exec_cmd = _validate_cmd(cmd)
    timeout_secs = _normalize_timeout(timeout, exec_cmd)
    target = _target_from_cmd(exec_cmd)
    sys.stderr.write("🚨📱🚨 USING — %s — control-node adb query (fdroid_client lookup) — ~30s default\n" % target)
    proc: Any = None
    try:
        proc = subprocess.Popen(
            exec_cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
            close_fds=True,
        )
        stdout, stderr = proc.communicate(timeout=timeout_secs)
        rc = proc.returncode
        if not isinstance(rc, int) or isinstance(rc, bool):
            raise AnsibleError(
                "fdroid_client lookup received invalid return code running %s"
                % _sanitize_diagnostic(" ".join(exec_cmd))
            )
        out_str = _sanitize_diagnostic(stdout if isinstance(stdout, str) else "", max_len=_MAX_STDOUT_LEN)
        err_str = _sanitize_diagnostic(stderr if isinstance(stderr, str) else "", max_len=_MAX_DIAGNOSTIC_LEN)
        return rc, out_str, err_str
    except subprocess.TimeoutExpired:
        if proc is not None:
            _reap_process_group(proc)
        raise AnsibleError(
            "fdroid_client lookup timed out after %gs running %s"
            % (timeout_secs, _sanitize_diagnostic(" ".join(exec_cmd)))
        )
    except AnsibleError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        if proc is not None:
            _reap_process_group(proc)
        raise AnsibleError(
            "fdroid_client lookup failed to run %s: %s"
            % (_sanitize_diagnostic(" ".join(exec_cmd)), _sanitize_diagnostic(str(exc)))
        )
    finally:
        sys.stderr.write("🟢📱🟢 FREE — %s — control-node adb query complete\n" % target)


def _run_command(cmd: Any) -> tuple[int, str, str]:
    """Query-class adb call from the control node (#59) — wrap with the
    shared coreutils timeout(1) helper so a wedged shell/adbd can't hang
    this lookup forever, even if this function is ever called directly
    rather than via preferred_fdroid_component()/fdroid_components_for_device().
    No get_bin_path_fn override here (defaults to None, same as every
    adb_shell.py caller upstream of this function) — that's deliberate: it
    makes this call share the same process-wide resolved-binary cache as
    the outer run_command_with_timeout() wrap adb_connect()/adb_shell()
    already apply, so the double-wrap guard reliably recognizes an
    already-wrapped incoming cmd and no-ops instead of prefixing `timeout`
    a second time. A get_bin_path_fn that resolves differently (e.g.
    shutil.which, which searches $PATH rather than the fixed candidate
    list) could pick a different absolute path than the outer wrap and
    defeat that guard."""
    exec_cmd = _validate_cmd(cmd)
    try:
        rc, out, err = run_command_with_timeout(_raw_run_command, exec_cmd, timeout=DEFAULT_FAST_TIMEOUT)
    except AnsibleError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise AnsibleError("fdroid_client lookup failed: %s" % _sanitize_diagnostic(str(exc)))
    if not isinstance(rc, int) or isinstance(rc, bool):
        raise AnsibleError("fdroid_client lookup received invalid return code")
    out_str = _sanitize_diagnostic(out if isinstance(out, str) else "", max_len=_MAX_STDOUT_LEN)
    err_str = _sanitize_diagnostic(err if isinstance(err, str) else "", max_len=_MAX_DIAGNOSTIC_LEN)
    return rc, out_str, err_str


class LookupModule(LookupBase):
    def run(self, terms: Any, variables: Mapping[str, Any] | None = None, **kwargs: Any) -> list[str]:
        if not isinstance(terms, (list, tuple)) or len(terms) != 1:
            raise AnsibleError("fdroid_client lookup requires exactly one device term")
        if variables is not None and not isinstance(variables, Mapping):
            raise AnsibleError("fdroid_client lookup variables must be a mapping")
        wantlist = kwargs.get("wantlist", False)
        if not isinstance(wantlist, bool):
            raise AnsibleError("fdroid_client lookup wantlist must be a boolean")
        raw_term = _validate_raw_term(terms[0])
        templar = getattr(self, "_templar", None)
        if templar is None or not callable(getattr(templar, "template", None)):
            raise AnsibleError("fdroid_client lookup missing templar")
        try:
            templated = templar.template(raw_term)
        except AnsibleError as exc:
            raise AnsibleError("fdroid_client lookup template error: %s" % _sanitize_diagnostic(str(exc)))
        except (TypeError, ValueError) as exc:
            raise AnsibleError("fdroid_client lookup template error: %s" % _sanitize_diagnostic(str(exc)))
        device = _validate_device(templated)
        try:
            if wantlist:
                result = fdroid_components_for_device(_run_command, device)
            else:
                result = [preferred_fdroid_component(_run_command, device)]
        except AnsibleError:
            raise
        except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
            raise AnsibleError("fdroid_client lookup failed: %s" % _sanitize_diagnostic(str(exc)))
        if not isinstance(result, list) or not all(isinstance(item, str) for item in result):
            raise AnsibleError("fdroid_client lookup received invalid component list")
        return result
