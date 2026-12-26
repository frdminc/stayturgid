#!/data/data/com.termux/files/usr/bin/python
"""check-repo-version (Python) — deployed as ~/stayturgid_check_repo_version.py.

Notify when GitHub's version.json is newer than the last seen version.
Notify-only (updates are applied from the Mac). Migrated from the former
check-repo-version.sh; unit-tested via tests/test-unit.sh (version_check_suite).
"""

from __future__ import annotations

import functools
import ipaddress
import json
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable
from typing import Any

TERMUX_BIN = "/data/data/com.termux/files/usr/bin"
URL = "https://raw.githubusercontent.com/operator/stayturgid/master/version.json"

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_URL_LEN = 2048
MAX_BODY_BYTES = 65536
MAX_STDERR_BYTES = 16384
MAX_STAMP_BYTES = 4096
MAX_VERSION_LEN = 128
MAX_CHANGELOG_BYTES = 1024
MAX_DIAG_BYTES = 4096
MAX_INT_DIGITS = 4300
MAX_JSON_DEPTH = 32
CURL_CONNECT_TIMEOUT_SEC = 10
CURL_MAX_TIME_SEC = 20
CURL_MAX_REDIRS = 5
CURL_TIMEOUT_SEC = 30.0
EXIT_KEYBOARD_INTERRUPT = 130

_RED = "[REDACTED]"


def _j(*parts: str) -> str:
    return "".join(parts)


class _StrictJsonError(ValueError):
    """Raised when JSON violates size, depth, integer, constant, or key guards."""


class _OutputLimitExceeded(RuntimeError):
    """Raised when subprocess stdout exceeds its configured byte cap."""


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BIDI_AND_ZW_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_KEEP_NT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_ESC_RE = re.compile(
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)

_PPK_HEADER = _j("PuTTY-User-Key-", "File-")
_PPK_END_MARKERS = (_j("Private-", "MAC:"), _j("Private-", "Hash:"))
_PPK_HDRLESS_START_RE = re.compile(_j(r"(?i)(?:Private|Public)-", r"Lines:[ \t]*\d+"))
_PPK_MAC_PRE_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9+/=_-])AAAA[A-Za-z0-9+/=_-]+",
        r"(?:\n|\\r\\n|\\r|\\n|%0d%0a|%0d|%0a)",
        r"[ \t]*Private-",
        r"(?:MAC|Hash):",
    )
)
_PEM_BEGIN = _j("-----", "BEGIN ")
_PEM_END = _j("-----", "END ")
_PEM_SECRET_TAGS = (
    _j("PRIVATE ", "KEY"),
    _j("PGP ", "PRIVATE"),
    _j("ENCRYPTED ", "PRIVATE"),
    _j("AGE-", "SECRET"),
)
_AGE_SECRET_RE = re.compile(_j(r"(?<![A-Za-z0-9_-])", "AGE-SECRET-", "KEY-1", r"[0-9A-Za-z]{20,}"))

_SECRET_EXACT_KEYS = frozenset(
    {
        _j("pass", "word"),
        _j("pass", "wd"),
        "pwd",
        _j("pass", "phrase"),
        _j("sec", "ret"),
        _j("to", "ken"),
        _j("api", "key"),
        _j("api_", "key"),
        _j("access_", "key"),
        _j("auth_", "key"),
        _j("private_", "key"),
        _j("secret_", "key"),
        _j("signing_", "key"),
        _j("encryption_", "key"),
        _j("master_", "key"),
        _j("consumer_", "key"),
        _j("application_", "key"),
        _j("auth", "orization"),
        _j("proxy_", "authorization"),
        _j("coo", "kie"),
        _j("set_", "cookie"),
        _j("cred", "ential"),
        _j("cred", "entials"),
        _j("x_auth_", "token"),
        _j("x_auth_", "key"),
        _j("x_api_", "key"),
        _j("x_api_", "token"),
        _j("x_api_", "secret"),
        _j("x_access_", "token"),
        _j("x_session_", "token"),
        _j("x_csrf_", "token"),
        _j("x_amz_security_", "token"),
        _j("x_amz_", "signature"),
        _j("x_amz_", "credential"),
        _j("x_vault_", "token"),
        _j("x_gitlab_", "token"),
        _j("x_github_", "token"),
        _j("x_goog_api_", "key"),
        _j("x_functions_", "key"),
        _j("private_", "token"),
        _j("api_", "token"),
        _j("ocp_apim_subscription_", "key"),
        _j("dd_api_", "key"),
        _j("dd_application_", "key"),
        _j("cf_access_client_", "secret"),
        _j("x_cf_access_client_", "secret"),
        _j("x_jfrog_art_", "api"),
        _j("x_mbx_", "apikey"),
        _j("x_finnhub_", "token"),
        _j("x_circleci_", "token"),
        _j("x_ovh_", "application"),
        _j("x_ovh_", "consumer"),
        _j("x_ovh_", "signature"),
        _j("x_ovh_", "token"),
        _j("x_ovh_", "key"),
        _j("x_ovh_", "secret"),
        _j("x_ovh_", "auth"),
        _j("sig", "nature"),
        "sig",
        _j("hm", "ac"),
        _j("private_", "mac"),
        _j("private_", "hash"),
    }
)
_SECRET_SUFFIXES = (
    _j("_pass", "word"),
    _j("_pass", "wd"),
    "_pwd",
    _j("_pass", "phrase"),
    _j("_sec", "ret"),
    _j("_to", "ken"),
    _j("_api_", "key"),
    _j("_api", "key"),
    _j("_access_", "key"),
    _j("_auth_", "key"),
    _j("_private_", "key"),
    _j("_secret_", "key"),
    _j("_signing_", "key"),
    _j("_encryption_", "key"),
    _j("_master_", "key"),
    _j("_consumer_", "key"),
    _j("_application_", "key"),
    _j("_client_", "secret"),
    _j("_webhook_", "secret"),
    _j("_secret_", "id"),
    _j("_cred", "ential"),
    _j("_cred", "entials"),
    _j("_sig", "nature"),
    _j("_hm", "ac"),
    "_sig",
)
_NON_SECRET_KEYS = frozenset({_j("token_", "type")})

_NOCOLON_HEADERS = (
    _j("x-auth-", "token"),
    _j("x-auth-", "key"),
    _j("x-api-", "key"),
    _j("x-api-", "token"),
    _j("x-api-", "secret"),
    _j("x-access-", "token"),
    _j("x-session-", "token"),
    _j("x-csrf-", "token"),
    _j("x-amz-security-", "token"),
    _j("x-vault-", "token"),
    _j("x-gitlab-", "token"),
    _j("x-github-", "token"),
    _j("x-goog-api-", "key"),
    _j("x-functions-", "key"),
    _j("x-ovh-", "application"),
    _j("x-ovh-", "consumer"),
    _j("x-ovh-", "signature"),
    _j("x-ovh-", "token"),
    _j("x-ovh-", "key"),
    _j("x-ovh-", "secret"),
    _j("x-ovh-", "auth"),
    _j("private-", "token"),
    _j("proxy-auth", "orization"),
    _j("auth", "orization"),
    _j("dd-api-", "key"),
    _j("dd-application-", "key"),
    _j("cf-access-client-", "secret"),
    _j("x-cf-access-client-", "secret"),
)
_NOCOLON_HDR_ALT = "|".join(re.escape(h) for h in sorted(_NOCOLON_HEADERS, key=len, reverse=True))
_HDR_NAME_RE = re.compile(
    _j(
        r"(?i)(^|\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d)([ \t]*",
        r"(?:",
        _NOCOLON_HDR_ALT,
        r"|",
        _j("coo", "kie"),
        r"|",
        _j("set-coo", "kie"),
        r"|",
        _j("api-", "key"),
        r"|",
        _j("api-", "token"),
        r"|",
        _j("private-", "mac"),
        r"|",
        _j("private-", "hash"),
        r")[ \t]*:[ \t]*)",
    )
)
_HDR_BREAK_RE = re.compile(r"(?i)\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d")
_NEXT_HDR_RE = re.compile(r"^[ \t]+[A-Za-z][A-Za-z0-9-]*:[ \t]")

_SLACK_WH_RE = re.compile(
    _j(
        r"(?i)(?:https?://)?",
        r"hooks\.slack(?:-gov)?\.com/",
        r"(?:services|workflows|triggers)/",
        r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+",
    )
)
_SLACK_WH_SHORT_RE = re.compile(_j(r"(?i)(?<=/)(?:services)/T[A-Z0-9]{2,}/B[A-Z0-9]{2,}/[A-Za-z0-9_-]{4,}"))
_SLACK_TOK_RE = re.compile(
    _j(
        r"(?<![A-Za-z0-9_-])(?:",
        r"xox[baprs]-[A-Za-z0-9-]+",
        r"|xoxe\.xox[bp]-\d-[A-Za-z0-9-]+",
        r"|xoxe-\d-[A-Za-z0-9-]+",
        r"|xapp-\d-[A-Za-z0-9-]+",
        r")",
    )
)
_DISCORD_WH_RE = re.compile(
    _j(
        r"(?i)(?:https?://)?(?:(?:ptb|canary)\.)?",
        r"discord(?:app)?\.com/api(?:/v\d+)?/webhooks/",
        r"\d+/[A-Za-z0-9._-]+",
    )
)
_DISCORD_WH_REL_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9])/?api(?:/v\d+)?/",
        "web",
        r"hooks/\d+/[A-Za-z0-9._-]+",
    )
)
_DISCORD_BOT_RE = re.compile(r"(?<![A-Za-z0-9_-])[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}")
_GH_PAT_RE = re.compile(_j(r"(?<![A-Za-z0-9])(?:gh", r"[pousr]_|github_", r"pat_)[A-Za-z0-9_]{16,}"))
_AWS_AKIA_RE = re.compile(
    _j(
        r"(?<![A-Za-z0-9])(?:",
        "AK",
        "IA|AS",
        "IA|AG",
        "PA|AI",
        "DA|AR",
        "OA|AI",
        "PA|AN",
        "PA|AN",
        "VA)[0-9A-Z]{16}(?![A-Za-z0-9])",
    )
)
_OTHER_TOK_RE = re.compile(
    _j(
        r"(?<![A-Za-z0-9_-])(?:",
        "AI",
        "za[0-9A-Za-z_-]{20,}",
        "|",
        "sk",
        "-[A-Za-z0-9_-]{20,}",
        "|",
        "gl",
        "pat-[A-Za-z0-9_-]{16,}",
        "|",
        "np",
        "m_[A-Za-z0-9]{20,}",
        "|",
        "py",
        "pi-[A-Za-z0-9_-]{20,}",
        "|",
        "hf",
        "_[A-Za-z0-9]{20,}",
        "|",
        "ey",
        r"J[A-Za-z0-9_-]{10,}\.ey",
        r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*",
        r")",
    )
)
# Exclude "=" from lookbehind so KEY=MII... assignments still redact.
_DER_B64_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/]{77,}|MIGHAgEA[A-Za-z0-9+/]{40,}|MC4CAQAw[A-Za-z0-9+/]{40,})={0,2}"
)

_CLI_CRED_FLAG_RE = re.compile(
    _j(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"(",
        r"-(?:u|U)",
        r"|--(?:user|proxy-user|oauth2-bearer|",
        _j("pass", "word"),
        r"|",
        _j("pass", "wd"),
        r"|",
        _j("pass", "phrase"),
        r"|",
        _j("to", "ken"),
        r"|api-key|apikey|",
        _j("sec", "ret"),
        r"|client-",
        _j("sec", "ret"),
        r")",
        r")",
        r"(=|[ \t]*)",
        r'((?:\\"|\\\')?(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[^\s;,)"\']+))',
    )
)
_CLI_HDR_FLAG_RE = re.compile(
    _j(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"((?:-H|--header)(?:=|[ \t]+))",
        r'(["\']?)',
        r"((?:",
        _NOCOLON_HDR_ALT,
        r"|",
        _j("coo", "kie"),
        r"|",
        _j("set-coo", "kie"),
        r")[ \t]*(?::[ \t]*|[ \t]+))",
        r'((?(2)(?:\\.|[^"\'])*|[^\s;,)"\']+))',
        r"(\2)",
    )
)

_SCHEME_SEP_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]{1,20}(?:://|%3a%2f%2f|%253a%252f%252f)")
_PLAIN_SCHEME_SEP_RE = re.compile(r"[a-z][a-z0-9+.-]{1,20}://")
_UI_STOP_RE = re.compile(r"""[\s<>"'();,?#]""")
_UI_HARD_STOP_RE = re.compile(r"""[<>"'();,?#\r\n]""")
_AUTH_END_RE = re.compile(r"""(?i)[\s<>"'();,?#]|/|%2f|%252f""")
_PLAIN_AUTH_END_RE = re.compile(r"""[\s<>"'();,?#/]""")
_SLASH_TOK_RE = re.compile(r"(?i)(?:/|%2f|%252f)+")
_DBL_SLASH_EQ_RE = re.compile(r"(//=[ \t]*)((?:(?:\[REDACTED\][ \t]+)+)?)([^\s@/?#<>'\"();,]+)")
_AT_SLASH_BARE_RE = re.compile(
    r"(?i)((?:@|%40|%2540)(?:[ \t]*(?:/+|\\+)|(?:/+|\\+|%2f|%252f)+)([ \t]*))([^\s@/?#<>'\"();,]+)"
)
_SCHEMELESS_SLASH_PW_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9:/_.-])(/{2,}:|/{3,}[^\s/:@?#<>'\"();,]+:)([ \t]*)([^\s@/?#<>'\"();,]+)"
)
_DBL_BRACKET_DIGEST_RE = re.compile(r"(?i)\[\[[^\[\]\s]+\]\](?=@(?:sha(?:1|256|384|512)|md5):[0-9a-f]+)")
_RED_AT_BARE_RE = re.compile(r"\[REDACTED\](@|%40|%2540)([^\s/@?#<>'\"();,]+)", re.IGNORECASE)
_ENCODED_COLON_RE = re.compile(r"(?i)%253a|%3a|:")
_PORT_ONLY_RE = re.compile(r"^[0-9]{1,5}$")
_HOST_PORT_RE = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)(?::[0-9]{1,5})?$")
_BARE_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9-]+:[0-9]{1,5}$")
_RED_SP_TOK_UI_RE = re.compile(r"""(?i)^(?:\[REDACTED\](?:[ \t]+|/+|%2f|%252f|%20)+)+[^\s<>"'();,?#]+[ \t]*$""")
_SPACED_COLON_UI_RE = re.compile(r"""^[^\s<>"'();,?#]*(?:[ \t]*:[ \t]*[^\s<>"'();,?#]+)[ \t]*$""")
_RED_COLON_TAIL_RE = re.compile(r"^\[REDACTED\](?:%253a|%3a|:)(.*)$", re.IGNORECASE)
_BRACK_COLON_TAIL_RE = re.compile(r"^\[:(.+)$")
_IPV6_NONPORT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\](?:%253a|%3a|:))(.+)$", re.IGNORECASE)
_AT_COLON_TAIL_RE = re.compile(r"(?i)^((?:@|%40|%2540)(?:%253a|%3a|:))(.+)$")
_DIGEST_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(digest)([ \t]+)"
    r"(?=(?:username|realm|nonce|uri|response|algorithm|cnonce|opaque|qop|nc|userhash|domain|stale|charset)[ \t]*=)"
)
_DIGEST_PAIR_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)[ \t]*=[ \t]*")
_GIT_PUSH_CTX_RE = re.compile(r"(?i)(?:^|[\s;&|(`])git\b[^;\n|&]*\bpush\b[^;\n|&]*$")
_CLI_NEXT_TOK_RE = re.compile(r"""([ \t]+)([^\s;,)"'\]]+)""")
_CLI_COLON_NEXT_RE = re.compile(r"""([ \t]*:[ \t]*)([^\s;,)"'\]]+)""")
_SMUG_SAFE_WORDS = frozenset(
    {
        "a",
        "after",
        "an",
        "and",
        "are",
        "as",
        "at",
        "bad",
        "before",
        "but",
        "by",
        "check",
        "closed",
        "code",
        "done",
        "empty",
        "error",
        "expired",
        "fail",
        "failed",
        "file",
        "for",
        "found",
        "from",
        "header",
        "host",
        "if",
        "in",
        "invalid",
        "is",
        "length",
        "missing",
        "needed",
        "next",
        "none",
        "not",
        "null",
        "of",
        "ok",
        "on",
        "or",
        "out",
        "present",
        "redacted",
        "refused",
        "rejected",
        "required",
        "reset",
        "retried",
        "retry",
        "revoked",
        "set",
        "status",
        "the",
        "then",
        "timed",
        "timeout",
        "to",
        "unset",
        "using",
        "valid",
        "via",
        "was",
        "when",
        "while",
        "with",
    }
)

_JSON_ESC_PREFIX_RE = re.compile(
    r"""(?P<bs>\\+)(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=bs)(?P=q)[ \t]*:[ \t]*(?P=bs)(?P=q)"""
)
_JSON_KV_RE = re.compile(
    r"""(?<![\\])(?P<prefix>(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=q)[ \t]*:[ \t]*)"""
    r"""(?P<v>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"""
)
_INLINE_AUTH_HDR_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_-])((?:proxy-)?",
        _j("auth", "orization"),
        r"[ \t]*:[ \t]*)",
        r"((?:(?:bearer|basic|digest|token|mac|ssws|bot)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_ENV_YAML_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<prefix>(?:export[ \t]+)?(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})[ \t]*(?P<sep>=|:(?!//))[ \t]*)"""
    r"""(?P<v>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s'",;)}&<>]+)"""
)
_HDR_NOCOLON_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _NOCOLON_HDR_ALT,
        r")([ \t]+)(?![:=])",
        r"((?:(?:bearer|basic|digest|token)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_PROSE_BEARER_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_])(bearer)([ \t]*[:=]?[ \t]+)",
        r'(["\']?)([^\s,;\"\'<>()]+)\3',
    )
)
_PROSE_BASIC_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_])(basic)([ \t]+)",
        r"([A-Za-z0-9+/=_-]{8,}|[^\s,;\"'<>()]*[:=][^\s,;\"'<>()]*)",
    )
)
_PROSE_TOK_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_])",
        r"((?:with|using)[ \t]+)?",
        r"(",
        _j("pass", "word"),
        r"|",
        _j("pass", "wd"),
        r"|",
        _j("pass", "phrase"),
        r"|",
        _j("sec", "ret"),
        r"|api[ _-]?",
        "key",
        r"|(?:access|auth|refresh|bearer)[ _-]?",
        _j("to", "ken"),
        r"|",
        _j("to", "ken"),
        r")",
        r"([ \t]+(?:(?:is|was|equals)[ \t]+)?)",
        r'(["\']?)([^\s,;\"\'<>()]+)\4',
    )
)
_PROSE_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "bad",
        "check",
        "empty",
        "error",
        "expired",
        "fail",
        "failed",
        "file",
        "for",
        "found",
        "from",
        "header",
        "in",
        "invalid",
        "is",
        "length",
        "missing",
        "needed",
        "none",
        "not",
        "null",
        "of",
        "ok",
        "on",
        "or",
        "present",
        "redacted",
        "rejected",
        "required",
        "reset",
        "revoked",
        "set",
        "the",
        "to",
        "unset",
        "valid",
        "was",
    }
)


def _has_bad_text_chars(text: str, *, allow_controls: bool = False) -> bool:
    if _SURROGATE_RE.search(text):
        return True
    if _BIDI_AND_ZW_RE.search(text):
        return True
    if not allow_controls and _CTRL_ALL_RE.search(text):
        return True
    return False


def _is_already_redacted(val: str) -> bool:
    stripped = val.strip()
    if stripped == _RED:
        return True
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1] == _RED
    return False


@functools.lru_cache(maxsize=512)
def _is_secret_key(key: str) -> bool:
    norm = key.lower().replace("-", "_").replace(".", "_")
    if norm in _NON_SECRET_KEYS:
        return False
    if norm in _SECRET_EXACT_KEYS:
        return True
    if norm.startswith("x_ovh_"):
        return True
    return any(norm.endswith(sfx) for sfx in _SECRET_SUFFIXES)


_ASCII_PRINT_NT_RE = re.compile(r"^[\x20-\x7e\t\n]*$")
_ASCII_PRINT_ONLY_RE = re.compile(r"^[\x20-\x7e]*$")


def _strip_terminal_and_controls(text: str, *, keep_nt: bool) -> str:
    if keep_nt and _ASCII_PRINT_NT_RE.match(text):
        return text
    if not keep_nt and _ASCII_PRINT_ONLY_RE.match(text):
        return text
    text = _SURROGATE_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _LINE_SEP_RE.sub("\n", text)
    text = _BIDI_AND_ZW_RE.sub("", text)
    if keep_nt:
        return _CTRL_KEEP_NT_RE.sub("", text)
    return _CTRL_ALL_RE.sub("", text)


def _redact_pem_blocks(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        hdr_end = text.find("-----", start + len(_PEM_BEGIN))
        if hdr_end == -1:
            out.append(text[pos:])
            break
        label = text[start + len(_PEM_BEGIN) : hdr_end].upper()
        if not any(tag in label for tag in _PEM_SECRET_TAGS):
            out.append(text[pos : hdr_end + 5])
            pos = hdr_end + 5
            continue
        out.append(text[pos:start])
        out.append(_RED)
        end_marker = text.find(_PEM_END, hdr_end + 5)
        if end_marker == -1:
            pos = n
            break
        end_close = text.find("-----", end_marker + len(_PEM_END))
        if end_close == -1:
            pos = n
            break
        pos = end_close + 5
    return "".join(out)


def _find_ppk_end(text: str, start: int, end_cache: list[int] | None = None) -> int:
    n = len(text)
    best = -1
    for i, marker in enumerate(_PPK_END_MARKERS):
        if end_cache is not None:
            idx = end_cache[i]
            if idx != -1 and idx < start:
                idx = text.find(marker, start)
                end_cache[i] = idx
        else:
            idx = text.find(marker, start)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
    if best == -1:
        return n
    m = _HDR_BREAK_RE.search(text, best)
    return m.start() if m is not None else n


def _redact_ppk_blocks(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    hlen = len(_PPK_HEADER)
    low = text.lower()
    hdr_idx = text.find(_PPK_HEADER, 0)
    hdrless_m = _PPK_HDRLESS_START_RE.search(text, 0) if "lines:" in low else None
    mac_m = _PPK_MAC_PRE_RE.search(text, 0) if ("private-mac:" in low or "private-hash:" in low) else None
    end_cache = [text.find(marker, 0) for marker in _PPK_END_MARKERS]
    while pos < n:
        if hdr_idx != -1 and hdr_idx < pos:
            hdr_idx = text.find(_PPK_HEADER, pos)
        if hdrless_m is not None and hdrless_m.start() < pos:
            hdrless_m = _PPK_HDRLESS_START_RE.search(text, pos)
        if mac_m is not None and mac_m.start() < pos:
            mac_m = _PPK_MAC_PRE_RE.search(text, pos)

        start = -1
        end_search = -1
        if hdr_idx != -1:
            start = hdr_idx
            end_search = hdr_idx + hlen
        if hdrless_m is not None and (start == -1 or hdrless_m.start() < start):
            start = hdrless_m.start()
            end_search = hdrless_m.end()
        if mac_m is not None and (start == -1 or mac_m.start() < start):
            start = mac_m.start()
            brk = _HDR_BREAK_RE.search(text, mac_m.end())
            out.append(text[pos:start])
            out.append(_RED)
            pos = brk.start() if brk is not None else n
            continue
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        out.append(_RED)
        pos = _find_ppk_end(text, end_search, end_cache)
    return "".join(out)


def _redact_crlf_headers(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    rlen = len(_RED)
    while pos < n:
        m = _HDR_NAME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        brk = _HDR_BREAK_RE.search(text, val_start)
        val_end = brk.start() if brk is not None else n
        val = text[val_start:val_end]
        out.append(text[pos:val_start])
        if not val.strip() or _is_already_redacted(val):
            out.append(val)
        elif val.startswith(_RED) and _NEXT_HDR_RE.match(val[rlen:]):
            out.append(_RED)
            pos = val_start + rlen
            continue
        else:
            out.append(_RED)
        pos = val_end
    return "".join(out)


def _find_next_at_token(
    low: str,
    start: int,
    cache: dict[str, int],
    tokens: tuple[str, ...],
) -> tuple[int, str]:
    """Return earliest present '@'-variant index >= start using monotonic cache."""
    best_idx = -1
    best_tok = ""
    for tok in tokens:
        cached = cache[tok]
        if cached != -1 and cached < start:
            cached = low.find(tok, start)
            cache[tok] = cached
        if cached != -1 and (best_idx == -1 or cached < best_idx):
            best_idx = cached
            best_tok = tok
    return best_idx, best_tok


def _find_last_at_token(
    low: str,
    start: int,
    end: int,
    has_pct40: bool,
    has_pct2540: bool,
) -> tuple[int, str]:
    """Return rightmost '@'-variant inside [start, end) using C rfind."""
    best_idx = low.rfind("@", start, end)
    best_tok = "@" if best_idx != -1 else ""
    if has_pct40:
        idx = low.rfind("%40", start, end)
        if idx > best_idx:
            best_idx = idx
            best_tok = "%40"
    if has_pct2540:
        idx = low.rfind("%2540", start, end)
        if idx > best_idx:
            best_idx = idx
            best_tok = "%2540"
    return best_idx, best_tok


def _find_next_colon(
    low: str,
    start: int,
    cache: dict[str, int],
    tokens: tuple[str, ...],
) -> int:
    best_idx = -1
    for tok in tokens:
        cached = cache[tok]
        if cached != -1 and cached < start:
            cached = low.find(tok, start)
            cache[tok] = cached
        if cached != -1 and (best_idx == -1 or cached < best_idx):
            best_idx = cached
    return best_idx


def _skip_brackets(text: str, pos: int, end: int) -> int:
    while pos < end and text[pos] == "[" and not text.startswith(_RED, pos):
        pos += 1
    return pos


def _is_schemed_userinfo_seg(seg: str) -> bool:
    if not _UI_STOP_RE.search(seg.rstrip(" \t")):
        return True
    if _UI_HARD_STOP_RE.search(seg):
        return False
    return bool(_RED_SP_TOK_UI_RE.match(seg) or _SPACED_COLON_UI_RE.match(seg))


def _redact_uri_userinfo(text: str) -> str:
    """Linear O(N) URI/encoded/unschemed userinfo redactor with monotonic floor."""
    n = len(text)
    if "@" not in text and "%" not in text and "://" not in text and "//=" not in text:
        return _redact_uri_tails(text) if "//" in text else text
    low = text.lower()
    has_pct = "%" in low
    has_pct40 = has_pct and "%40" in low
    has_pct2540 = has_pct and "%2540" in low
    has_scheme = "://" in low or (has_pct and ("%3a%2f%2f" in low or "%253a%252f%252f" in low))
    has_colon = ":" in low or (has_pct and ("%3a" in low or "%253a" in low))
    if not has_colon and not has_scheme:
        return _redact_uri_tails(text)

    at_tokens: tuple[str, ...] = ("@",)
    if has_pct40:
        at_tokens = at_tokens + ("%40",)
    if has_pct2540:
        at_tokens = at_tokens + ("%2540",)
    at_cache = {tok: low.find(tok) for tok in at_tokens}
    if all(v == -1 for v in at_cache.values()):
        return _redact_schemed_no_at(text, low) if has_scheme else _redact_uri_tails(text)

    colon_tokens: tuple[str, ...] = (":",)
    if has_pct and "%3a" in low:
        colon_tokens = colon_tokens + ("%3a",)
    if has_pct and "%253a" in low:
        colon_tokens = colon_tokens + ("%253a",)
    colon_cache = {tok: low.find(tok) for tok in colon_tokens}
    only_plain_at = at_tokens == ("@",)

    scheme_re = _SCHEME_SEP_RE if has_pct else _PLAIN_SCHEME_SEP_RE
    auth_re = _AUTH_END_RE if has_pct else _PLAIN_AUTH_END_RE
    out: list[str] = []
    floor = 0
    stop_m = _UI_STOP_RE.search(text, 0)
    stop_s = stop_m.start() if stop_m is not None else -1
    stop_e = stop_m.end() if stop_m is not None else -1
    auth_m = auth_re.search(low, 0)
    auth_s = auth_m.start() if auth_m is not None else -1
    if has_scheme:
        sch_m = scheme_re.search(low, 0)
        sch_s = sch_m.start() if sch_m is not None else -1
        sch_e = sch_m.end() if sch_m is not None else -1
    else:
        sch_s = -1
        sch_e = -1
    all_schemes_consumed = has_scheme
    red = _RED

    while floor < n:
        if only_plain_at:
            at_pos = low.find("@", floor)
            at_tok = "@" if at_pos != -1 else ""
            at_len = 1
        else:
            at_pos, at_tok = _find_next_at_token(low, floor, at_cache, at_tokens)
            at_len = len(at_tok)
        if at_pos == -1:
            if sch_s >= floor:
                all_schemes_consumed = False
            out.append(text[floor:])
            break

        while sch_s != -1 and sch_e <= at_pos:
            nxt_sch = scheme_re.search(low, sch_e)
            if sch_s >= floor:
                if nxt_sch is not None and nxt_sch.end() <= at_pos:
                    all_schemes_consumed = False
                    sch_s = nxt_sch.start()
                    sch_e = nxt_sch.end()
                    continue
                break
            if nxt_sch is None:
                sch_s = -1
                sch_e = -1
            else:
                sch_s = nxt_sch.start()
                sch_e = nxt_sch.end()

        sep_end = -1
        if sch_s != -1 and floor <= sch_s and sch_e <= at_pos:
            cand_start = sch_e
            while cand_start < at_pos and text[cand_start] in (" ", "\t", "/"):
                cand_start += 1
            if cand_start < at_pos and text[cand_start] == "[":
                cand_start = _skip_brackets(text, cand_start, at_pos)
            while stop_s != -1 and stop_s < cand_start:
                stop_m = _UI_STOP_RE.search(text, stop_e)
                if stop_m is None:
                    stop_s = -1
                    stop_e = -1
                else:
                    stop_s = stop_m.start()
                    stop_e = stop_m.end()
            if stop_s == -1 or stop_s >= at_pos or _is_schemed_userinfo_seg(text[cand_start:at_pos]):
                sep_end = cand_start
            else:
                all_schemes_consumed = False
                nxt_sch = scheme_re.search(low, at_pos + at_len)
                if nxt_sch is None:
                    sch_s = -1
                    sch_e = -1
                else:
                    sch_s = nxt_sch.start()
                    sch_e = nxt_sch.end()

        if sep_end != -1:
            probe = at_pos + at_len
            if auth_s != -1 and auth_s < probe:
                auth_m = auth_re.search(low, probe)
                auth_s = auth_m.start() if auth_m is not None else -1
            auth_limit = auth_s if auth_s != -1 else n
            if only_plain_at:
                last_pos = low.rfind("@", probe, auth_limit)
                last_tok = "@" if last_pos != -1 else ""
            else:
                last_pos, last_tok = _find_last_at_token(low, probe, auth_limit, has_pct40, has_pct2540)
            end_at_pos = last_pos if last_pos != -1 else at_pos
            end_at_tok = last_tok if last_pos != -1 else at_tok
            end_at_len = 1 if only_plain_at else len(end_at_tok)
            ui = text[sep_end:end_at_pos]
            if (
                ui == red
                or not ui.strip()
                or (ui[0] in ("'", '"', "=") and _is_already_redacted(ui.lstrip("=")))
                or (ui[0] == "[" and _is_already_redacted(ui))
            ):
                out.append(text[floor:end_at_pos] + text[end_at_pos : end_at_pos + end_at_len])
                if ui.strip() and probe < n and text[probe] == ":":
                    all_schemes_consumed = False
            else:
                out.append(text[floor:sep_end] + red + text[end_at_pos : end_at_pos + end_at_len])
            floor = end_at_pos + end_at_len
            if floor < n and text[floor] == ":":
                all_schemes_consumed = False
            continue

        # Fast-skip runs of '@' when no scheme covers at_pos and no colon lies in [floor, at_pos).
        colon_pos = _find_next_colon(low, floor, colon_cache, colon_tokens) if has_colon else -1
        if colon_pos == -1 or colon_pos >= at_pos:
            next_target = colon_pos
            if sch_s > at_pos and (next_target == -1 or sch_s < next_target):
                next_target = sch_s
            if next_target == -1:
                if sch_s >= floor:
                    all_schemes_consumed = False
                out.append(text[floor:])
                break
            if only_plain_at:
                last_pos = low.rfind("@", at_pos, next_target)
                jump = (last_pos + 1) if last_pos != -1 else (at_pos + 1)
            else:
                last_pos, last_tok = _find_last_at_token(low, at_pos, next_target, has_pct40, has_pct2540)
                jump = (last_pos + len(last_tok)) if last_pos != -1 else (at_pos + at_len)
            out.append(text[floor:jump])
            floor = jump
            continue

        while stop_s != -1 and stop_s < floor:
            stop_m = _UI_STOP_RE.search(text, stop_e)
            if stop_m is None:
                stop_s = -1
                stop_e = -1
            else:
                stop_s = stop_m.start()
                stop_e = stop_m.end()

        seg_start = floor
        if stop_s != -1 and stop_s < at_pos:
            last_stop_end = stop_e
            while True:
                nxt_stop = _UI_STOP_RE.search(text, last_stop_end)
                if nxt_stop is None or nxt_stop.start() >= at_pos:
                    if nxt_stop is None:
                        stop_s = -1
                        stop_e = -1
                    else:
                        stop_s = nxt_stop.start()
                        stop_e = nxt_stop.end()
                    break
                last_stop_end = nxt_stop.end()
            seg_start = last_stop_end
        if seg_start < at_pos and text[seg_start] == "[":
            seg_start = _skip_brackets(text, seg_start, at_pos)

        seg_low = low[seg_start:at_pos]
        has_seg_colon = ":" in seg_low or (has_pct and ("%3a" in seg_low or "%253a" in seg_low))
        if has_seg_colon:
            slash_idx = text.rfind("/", seg_start, at_pos)
            if slash_idx != -1:
                seg_start = _skip_brackets(text, slash_idx + 1, at_pos)
            ui = text[seg_start:at_pos]
            ui_low = low[seg_start:at_pos]
            has_ui_colon = ":" in ui_low or (has_pct and ("%3a" in ui_low or "%253a" in ui_low))
        else:
            ui = ""
            has_ui_colon = False

        if has_ui_colon and not _is_already_redacted(ui):
            probe = at_pos + at_len
            if auth_s != -1 and auth_s < probe:
                auth_m = auth_re.search(low, probe)
                auth_s = auth_m.start() if auth_m is not None else -1
            auth_limit = auth_s if auth_s != -1 else n
            if only_plain_at:
                last_pos = low.rfind("@", probe, auth_limit)
                last_tok = "@" if last_pos != -1 else ""
            else:
                last_pos, last_tok = _find_last_at_token(low, probe, auth_limit, has_pct40, has_pct2540)
            end_at_pos = last_pos if last_pos != -1 else at_pos
            end_at_tok = last_tok if last_pos != -1 else at_tok
            end_at_len = 1 if only_plain_at else len(end_at_tok)
            out.append(text[floor:seg_start] + red + text[end_at_pos : end_at_pos + end_at_len])
            floor = end_at_pos + end_at_len
        else:
            out.append(text[floor : at_pos + at_len])
            floor = at_pos + at_len

    result = "".join(out)
    if has_scheme and not all_schemes_consumed:
        return _redact_schemed_no_at(result, result.lower())
    return _redact_uri_tails(result)


def _peek_smuggled_after_red(text: str, pos: int) -> int:
    """If text[pos:] is repeated [REDACTED] + ws/%20 + non-safe token, return end index."""
    n = len(text)
    cur = pos
    saw_sep = False
    while cur < n:
        if text.startswith(" ", cur) or text.startswith("\t", cur):
            cur += 1
            saw_sep = True
            continue
        if text[cur : cur + 3].lower() == "%20":
            cur += 3
            saw_sep = True
            continue
        if saw_sep and text.startswith(_RED, cur):
            cur += len(_RED)
            saw_sep = False
            continue
        break
    if cur < n and text[cur : cur + 2] == "/:":
        tok_m = _AUTH_END_RE.search(text.lower(), cur + 2)
        tok_end = tok_m.start() if tok_m is not None else n
        tok = text[cur + 2 : tok_end]
        if tok and not _is_already_redacted(tok):
            return tok_end
        return -1
    if not saw_sep or cur >= n:
        return -1
    tok_m = _AUTH_END_RE.search(text.lower(), cur)
    tok_end = tok_m.start() if tok_m is not None else n
    tok = text[cur:tok_end]
    if not tok or _is_already_redacted(tok):
        return -1
    if tok.lower() in _SMUG_SAFE_WORDS or tok.startswith("-") or tok.endswith(":") or "://" in tok:
        return -1
    return tok_end


def _redact_schemed_no_at(text: str, low: str) -> str:
    """Handle scheme://:pw, scheme:///pw, scheme://: pw, scheme://[REDACTED] tok, and tails."""
    out: list[str] = []
    pos = 0
    n = len(text)
    has_pct = "%" in low
    rlen = len(_RED)
    while pos < n:
        m = _SCHEME_SEP_RE.search(low, pos)
        if m is None:
            out.append(text[pos:])
            break
        sep_start = m.start()
        sep_end = m.end()
        out.append(text[pos:sep_end])
        pos = sep_end
        if low.startswith("file:", sep_start):
            continue

        # Skip optional literal or percent-encoded extra slashes after scheme://.
        extra_slashes = 0
        while pos < n:
            ch = text[pos]
            if ch == "/":
                extra_slashes += 1
                out.append(ch)
                pos += 1
            elif has_pct and ch == "%" and (sm := _SLASH_TOK_RE.match(low, pos)) is not None:
                extra_slashes += sm.end() - sm.start()
                out.append(text[pos : sm.end()])
                pos = sm.end()
            else:
                break

        # Peek leading space only if followed by ':' or '/:' after scheme://.
        if pos < n and text[pos] in (" ", "\t"):
            ws_end = pos
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end < n and text[ws_end] in (":", "/"):
                out.append(text[pos:ws_end])
                pos = ws_end
                while pos < n:
                    ch = text[pos]
                    if ch == "/":
                        extra_slashes += 1
                        out.append(ch)
                        pos += 1
                    elif has_pct and ch == "%" and (sm := _SLASH_TOK_RE.match(low, pos)) is not None:
                        extra_slashes += sm.end() - sm.start()
                        out.append(text[pos : sm.end()])
                        pos = sm.end()
                    else:
                        break

        auth_m = _AUTH_END_RE.search(low, pos)
        auth_end = auth_m.start() if auth_m is not None else n
        auth = text[pos:auth_end]
        if not auth:
            continue

        if auth == _RED or (has_pct and auth.startswith(_RED) and low[pos + rlen : pos + rlen + 3] == "%20"):
            if auth_end < n or (has_pct and auth != _RED):
                red_end = pos + rlen
                if red_end < n and text[red_end] in (" ", "\t", "%", "/"):
                    smug_end = _peek_smuggled_after_red(text, red_end)
                    if smug_end != -1:
                        if text[red_end:smug_end].lstrip(" \t").startswith("/:"):
                            out.append(_RED)
                            idx = text.find("/:", red_end, smug_end) + 2
                            out.append(text[red_end:idx])
                            out.append(_RED)
                        else:
                            out.append(_RED)
                        pos = smug_end
                        continue
            out.append(auth)
            pos = auth_end
            continue

        if auth[0] == "[":
            rc = _RED_COLON_TAIL_RE.match(auth)
            if rc is not None:
                tail = rc.group(1)
                if tail and not _is_already_redacted(tail):
                    out.append(_RED)
                else:
                    out.append(auth)
                pos = auth_end
                continue
            ip6 = _IPV6_NONPORT_RE.match(auth)
            if ip6 is not None:
                tail = ip6.group(2)
                if tail and not _PORT_ONLY_RE.match(tail) and not _is_already_redacted(tail):
                    out.append(ip6.group(1))
                    out.append(_RED)
                else:
                    out.append(auth)
                pos = auth_end
                continue
            bc = _BRACK_COLON_TAIL_RE.match(auth)
            if bc is not None:
                tail = bc.group(1)
                if tail and not _is_already_redacted(tail):
                    out.append("[:")
                    out.append(_RED)
                else:
                    out.append(auth)
                pos = auth_end
                continue
            out.append(auth)
            pos = auth_end
            continue

        auth_low = low[pos:auth_end]
        if "@" in auth_low or (has_pct and ("%40" in auth_low or "%2540" in auth_low)):
            ac = _AT_COLON_TAIL_RE.match(auth)
            if ac is not None and ac.group(2) and not _is_already_redacted(ac.group(2)):
                out.append(ac.group(1))
                out.append(_RED)
            else:
                out.append(auth)
            pos = auth_end
            continue

        colon_m = _ENCODED_COLON_RE.search(auth)
        if colon_m is None:
            if extra_slashes >= 1 and not _is_already_redacted(auth) and not auth.startswith("="):
                out.append(_RED)
            else:
                out.append(auth)
            pos = auth_end
            continue

        before_colon = auth[: colon_m.start()]
        after_colon = auth[colon_m.end() :]
        if not after_colon:
            out.append(auth)
            pos = auth_end
            if pos < n and text[pos] in (" ", "\t"):
                ws_end = pos
                while ws_end < n and text[ws_end] in (" ", "\t"):
                    ws_end += 1
                nxt_m = _AUTH_END_RE.search(low, ws_end)
                nxt_end = nxt_m.start() if nxt_m is not None else n
                nxt = text[ws_end:nxt_end]
                can_redact_spaced = (
                    before_colon == ""
                    or extra_slashes >= 1
                    or ("." not in before_colon and before_colon.lower() != "localhost" and before_colon != _RED)
                )
                if (
                    can_redact_spaced
                    and nxt
                    and not _is_already_redacted(nxt)
                    and not nxt.startswith("-")
                    and not nxt.endswith(":")
                    and "://" not in nxt
                    and (before_colon == "" or extra_slashes >= 1 or nxt.lower() not in _SMUG_SAFE_WORDS)
                ):
                    out.append(text[pos:ws_end])
                    out.append(_RED)
                    pos = nxt_end
            continue

        if _is_already_redacted(after_colon):
            out.append(auth)
            pos = auth_end
            continue
        if before_colon == "":
            out.append(auth[: colon_m.end()])
            out.append(_RED)
            pos = auth_end
            continue
        if extra_slashes >= 1:
            out.append(_RED)
            pos = auth_end
            continue
        if _PORT_ONLY_RE.match(after_colon):
            out.append(auth)
            pos = auth_end
            continue
        if after_colon.startswith("="):
            out.append(auth[: colon_m.end() + 1])
            tail = after_colon[1:]
            out.append(tail if _is_already_redacted(tail) else _RED)
            pos = auth_end
            continue
        out.append(auth[: colon_m.end()])
        out.append(_RED)
        pos = auth_end
    res = "".join(out)
    return _redact_uri_tails(res)


def _redact_uri_tails(text: str) -> str:
    if "//=" in text:

        def _repl_eq(m: re.Match[str]) -> str:
            rep, tok = m.group(2), m.group(3)
            if not rep and _is_already_redacted(tok):
                return m.group(0)
            followed_by_at = m.end() < len(m.string) and m.string[m.end()] == "@"
            if rep and not followed_by_at:
                if (
                    _is_already_redacted(tok)
                    or tok.lower() in _SMUG_SAFE_WORDS
                    or tok.startswith("-")
                    or tok.endswith(":")
                    or "://" in tok
                ):
                    return m.group(0)
            return m.group(1) + _RED

        text = _DBL_SLASH_EQ_RE.sub(_repl_eq, text)
    if "//" in text and ":" in text:

        def _repl_sl(m: re.Match[str]) -> str:
            ws, tok = m.group(2), m.group(3)
            if _is_already_redacted(tok):
                return m.group(0)
            if ws and (tok.lower() in _SMUG_SAFE_WORDS or tok.startswith("-") or "://" in tok):
                return m.group(0)
            return m.group(1) + ws + _RED

        text = _SCHEMELESS_SLASH_PW_RE.sub(_repl_sl, text)
    low = text.lower()
    has_at = "@" in low or "%40" in low or "%2540" in low
    if has_at and ("/" in low or "\\" in low or "%2f" in low or "%252f" in low):

        def _repl_at_sl(m: re.Match[str]) -> str:
            ws, tok = m.group(2), m.group(3)
            if _is_already_redacted(tok):
                return m.group(0)
            if ws and tok.lower() in _SMUG_SAFE_WORDS:
                return m.group(0)
            return m.group(1) + _RED

        text = _AT_SLASH_BARE_RE.sub(_repl_at_sl, text)
    return text


_DIGEST_HOST_RE = re.compile(r"^(?:sha(?:1|256|384|512)|md5):[0-9a-fA-F]+$", re.IGNORECASE)


@functools.lru_cache(maxsize=256)
def _is_safe_host_after_red_at(host: str) -> bool:
    if _is_already_redacted(host):
        return True
    low = host.lower()
    if low == "localhost" or low.startswith("localhost:"):
        return True
    if _BARE_HOST_PORT_RE.match(host):
        return True
    if _DIGEST_HOST_RE.match(host):
        return True
    if "." in host and _HOST_PORT_RE.match(host):
        return True
    if host.startswith("[") and "]" in host and _HOST_PORT_RE.match(host):
        return True
    return False


def _redact_red_at_bare(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        host = m.group(2)
        if _is_safe_host_after_red_at(host):
            return m.group(0)
        return _RED

    return _RED_AT_BARE_RE.sub(_repl, text)


def _consume_digest_value(text: str, pos: int) -> int:
    n = len(text)
    if pos >= n:
        return n
    if text[pos] in ('"', "'"):
        q = text[pos]
        cur = pos + 1
        while cur < n:
            ch = text[cur]
            if ch == "\\":
                cur += 2
                continue
            if ch == q:
                return cur + 1
            cur += 1
        return n
    cur = pos
    while cur < n and text[cur] not in " \t\r\n,;\"'<>()]":
        if text[cur] in ("\\", "%") and _HDR_BREAK_RE.match(text, cur) is not None:
            break
        cur += 1
    return cur


def _redact_digest_chains(text: str) -> str:
    """Linear O(N) RFC 7616 Digest parameter-chain redactor."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _DIGEST_START_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.end()])
        cur = m.end()
        while cur < n:
            pm = _DIGEST_PAIR_RE.match(text, cur)
            if pm is None:
                break
            cur = _consume_digest_value(text, pm.end())
            sep_cur = cur
            while sep_cur < n and text[sep_cur] in " \t":
                sep_cur += 1
            if sep_cur >= n or text[sep_cur] != ",":
                break
            sep_cur += 1
            while sep_cur < n and text[sep_cur] in " \t":
                sep_cur += 1
            if _DIGEST_PAIR_RE.match(text, sep_cur) is None:
                break
            cur = sep_cur
        out.append(_RED)
        pos = cur
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    low = text.lower()

    def _repl_hdr(m: re.Match[str]) -> str:
        val = m.group(4)
        if not val.strip() or _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + m.group(3) + _RED + m.group(5)

    if "-h" in low or "--header" in low:
        text = _CLI_HDR_FLAG_RE.sub(_repl_hdr, text)
    if "-u" in low or "--" in text:
        if ":" not in text and "git" not in low:

            def _repl_cred_fast(m: re.Match[str]) -> str:
                flag, sep, raw = m.group(1), m.group(2), m.group(3)
                if sep == "" and flag.lower() != "-u":
                    return m.group(0)
                if raw.startswith("-") and sep != "=":
                    return m.group(0)
                trail = ""
                if raw.endswith("]") and raw.count("[") < raw.count("]"):
                    raw = raw[:-1]
                    trail = "]"
                if _is_already_redacted(raw):
                    return m.group(0)
                if len(raw) >= 4 and raw[:2] in ('\\"', "\\'") and raw[-2:] == raw[:2]:
                    return flag + sep + raw[:2] + _RED + raw[-2:] + trail
                if len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
                    return flag + sep + raw[0] + _RED + raw[0] + trail
                return flag + sep + _RED + trail

            text = _CLI_CRED_FLAG_RE.sub(_repl_cred_fast, text)
        else:
            out: list[str] = []
            pos = 0
            n = len(text)
            while pos < n:
                m = _CLI_CRED_FLAG_RE.search(text, pos)
                if m is None:
                    out.append(text[pos:])
                    break
                flag, sep, raw = m.group(1), m.group(2), m.group(3)
                out.append(text[pos : m.start()])
                flag_low = flag.lower()
                if sep == "" and flag_low != "-u":
                    out.append(m.group(0))
                    pos = m.end()
                    continue
                if raw.startswith("-") and ":" not in raw and sep != "=":
                    out.append(m.group(0))
                    pos = m.end()
                    continue
                if flag == "-u" and ":" not in raw and sep != "=":
                    ctx = text[max(0, m.start() - 80) : m.start()]
                    if _GIT_PUSH_CTX_RE.search(ctx):
                        out.append(m.group(0))
                        pos = m.end()
                        continue
                end_pos = m.end()
                if flag_low in ("-u", "--user", "--proxy-user") and not raw.startswith(('"', "'", '\\"', "\\'")):
                    if raw.endswith(":"):
                        nm = _CLI_NEXT_TOK_RE.match(text, end_pos)
                        if nm is not None:
                            nxt = nm.group(2)
                            if not nxt.startswith("-") and "://" not in nxt:
                                out.append(flag + sep + _RED)
                                pos = nm.end()
                                continue
                    else:
                        cm = _CLI_COLON_NEXT_RE.match(text, end_pos)
                        if cm is not None:
                            nxt = cm.group(2)
                            if not nxt.startswith("-") and "://" not in nxt:
                                out.append(flag + sep + _RED)
                                pos = cm.end()
                                continue
                trail = ""
                if raw.endswith("]") and raw.count("[") < raw.count("]"):
                    raw = raw[:-1]
                    trail = "]"
                if _is_already_redacted(raw):
                    out.append(m.group(0))
                    pos = end_pos
                    continue
                if len(raw) >= 4 and raw[:2] in ('\\"', "\\'") and raw[-2:] == raw[:2]:
                    out.append(flag + sep + raw[:2] + _RED + raw[-2:] + trail)
                elif len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
                    out.append(flag + sep + raw[0] + _RED + raw[0] + trail)
                else:
                    out.append(flag + sep + _RED + trail)
                pos = end_pos
            text = "".join(out)
    return text


def _redact_json_esc_kv(text: str) -> str:
    if ('\\"' not in text and "\\'" not in text) or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _JSON_ESC_PREFIX_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        suffix = m.group("bs") + m.group("q")
        val_start = m.end()
        val_end = text.find(suffix, val_start)
        if val_end == -1:
            out.append(text[pos:val_start])
            pos = val_start
            continue
        out.append(text[pos:val_start])
        val = text[val_start:val_end]
        if _is_secret_key(m.group("k")) and val and not _is_already_redacted(val):
            out.append(_RED)
        else:
            out.append(val)
        out.append(suffix)
        pos = val_end + len(suffix)
    return "".join(out)


def _redact_kv(text: str) -> str:
    has_colon = ":" in text
    has_eq = "=" in text
    if not has_colon and not has_eq:
        if " " in text and "-" in text:
            low = text.lower()
            if any(h in low for h in ("x-", "private-", "auth", "dd-", "cf-")):
                return _HDR_NOCOLON_RE.sub(
                    lambda m: (
                        m.group(0)
                        if _is_already_redacted((m.group(3).split() or [m.group(3)])[-1])
                        else m.group(1) + m.group(2) + _RED
                    ),
                    text,
                )
        return text

    def _repl_json(m: re.Match[str]) -> str:
        if not _is_secret_key(m.group("k")):
            return m.group(0)
        val = m.group("v")
        if _is_already_redacted(val):
            return m.group(0)
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2:
                return m.group(0)
            return m.group("prefix") + val[0] + _RED + val[0]
        return m.group("prefix") + '"' + _RED + '"'

    def _repl_inline_auth(m: re.Match[str]) -> str:
        val = m.group(2)
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        parts = val.split()
        tail = parts[-1] if parts else val
        if not val.strip() or _is_already_redacted(tail):
            return m.group(0)
        return m.group(1) + _RED + tail_keep

    def _repl_env_yaml(m: re.Match[str]) -> str:
        if not _is_secret_key(m.group("k")):
            return m.group(0)
        val = m.group("v")
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2 or _is_already_redacted(val):
                return m.group(0)
            return m.group("prefix") + val[0] + _RED + val[0]
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        if not val.strip() or _is_already_redacted(val):
            return m.group(0)
        if val.lower() in ("null", "none", "true", "false", "~"):
            return m.group(0)
        return m.group("prefix") + _RED + tail_keep

    def _repl_nocolon(m: re.Match[str]) -> str:
        val = m.group(3)
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        parts = val.split()
        tail = parts[-1] if parts else val
        if not val.strip() or _is_already_redacted(tail):
            return m.group(0)
        return m.group(1) + m.group(2) + _RED + tail_keep

    low = text.lower()
    has_secret_hint = any(
        h in low
        for h in (
            "pass",
            "pwd",
            "sec",
            "tok",
            "key",
            "auth",
            "cook",
            "cred",
            "ovh",
            "sig",
            "mac",
            "hash",
            "api",
        )
    )
    if has_colon and has_secret_hint:
        text = _redact_json_esc_kv(text)
        if '"' in text or "'" in text:
            text = _JSON_KV_RE.sub(_repl_json, text)
        if _j("auth", "orization") in low:
            text = _INLINE_AUTH_HDR_RE.sub(_repl_inline_auth, text)
    if has_secret_hint:
        text = _ENV_YAML_KV_RE.sub(_repl_env_yaml, text)
    if " " in text and "-" in text and any(h in low for h in ("x-", "private-", "auth", "dd-", "cf-")):
        text = _HDR_NOCOLON_RE.sub(_repl_nocolon, text)
    return text


def _looks_token_like(val: str) -> bool:
    if len(val) < 6:
        return False
    has_digit = any(ch.isdigit() for ch in val)
    has_sym = any(ch in "_-+/=." for ch in val)
    has_upper = any(ch.isupper() for ch in val)
    has_lower = any(ch.islower() for ch in val)
    return (has_digit and (has_upper or has_lower or has_sym)) or (len(val) >= 12 and has_sym)


_PROSE_FAST_KEYWORDS = (
    _j("pass", "word"),
    _j("pass", "wd"),
    _j("pass", "phrase"),
    _j("sec", "ret"),
    _j("to", "ken"),
    "api ",
    "api_",
    "api-",
    "apikey",
)


def _redact_prose(text: str) -> str:
    low = text.lower()

    def _repl_bearer(m: re.Match[str]) -> str:
        q, val = m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + q + _RED + q

    def _repl_basic(m: re.Match[str]) -> str:
        val = m.group(3)
        if _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + _RED

    def _repl_tok(m: re.Match[str]) -> str:
        intro = m.group(1) or ""
        kw = m.group(2)
        sep = m.group(3)
        q = m.group(4)
        val = m.group(5)
        if _is_already_redacted(val):
            return m.group(0)
        low_val = val.lower().strip("?.!")
        if low_val in _PROSE_STOPWORDS:
            return m.group(0)
        has_copula = sep.strip().lower() in ("is", "was", "equals")
        if not has_copula and not intro and not _looks_token_like(val):
            return m.group(0)
        return intro + kw + sep + q + _RED + q

    if _j("bea", "rer") in low:
        text = _PROSE_BEARER_RE.sub(_repl_bearer, text)
    if _j("ba", "sic") in low:
        text = _PROSE_BASIC_RE.sub(_repl_basic, text)
    if any(k in low for k in _PROSE_FAST_KEYWORDS):
        text = _PROSE_TOK_RE.sub(_repl_tok, text)
    return text


def _collapse_redacted_brackets(text: str) -> str:
    """Linear O(N) collapse of contiguous '['...REDACTED...']' runs."""
    marker = "REDACTED"
    mlen = len(marker)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        pos = text.find(marker, i)
        if pos == -1:
            out.append(text[i:])
            break
        left = pos
        while left > i and text[left - 1] == "[":
            left -= 1
        right = pos + mlen
        while right < n and text[right] == "]":
            right += 1
        if pos - left >= 2 and right > pos + mlen:
            out.append(text[i:left])
            out.append(_RED)
            i = right
        else:
            out.append(text[i : pos + mlen])
            i = pos + mlen
    return "".join(out)


def sanitize_diagnostic(text: object) -> str:
    """O(N), idempotent sanitizer for untrusted stderr/error/changelog text."""
    if isinstance(text, (bytes, bytearray)):
        s = text.decode("utf-8", "replace")
    elif isinstance(text, str):
        s = text
    else:
        s = str(text)
    if not s:
        return ""
    s = _strip_terminal_and_controls(s, keep_nt=True)
    if _PEM_BEGIN in s:
        s = _redact_pem_blocks(s)
    if _PPK_HEADER in s or (
        ("lines:" in (lp := s.lower()) and ("private-" in lp or "public-" in lp))
        or "private-mac:" in lp
        or "private-hash:" in lp
    ):
        s = _redact_ppk_blocks(s)
    if "AGE-SECRET-" in s:
        s = _AGE_SECRET_RE.sub(_RED, s)
    if ":" in s:
        s = _redact_crlf_headers(s)
    if "\n" in s or "\t" in s:
        s = s.replace("\n", " ").replace("\t", " ")
    low = s.lower()
    if "slack" in low:
        s = _SLACK_WH_RE.sub(_RED, s)
    if "services/" in low:
        s = _SLACK_WH_SHORT_RE.sub(_RED, s)
    if "xox" in s or "xapp-" in s:
        s = _SLACK_TOK_RE.sub(_RED, s)
    if "discord" in low:
        s = _DISCORD_WH_RE.sub(_RED, s)
    if "webhooks/" in low:
        s = _DISCORD_WH_REL_RE.sub(_RED, s)
    if "." in s:
        s = _DISCORD_BOT_RE.sub(_RED, s)
    if "gh" in s or "github_pat_" in s:
        s = _GH_PAT_RE.sub(_RED, s)
    if "A" in s:
        s = _AWS_AKIA_RE.sub(_RED, s)
    if any(p in s for p in ("AIza", "sk-", "glpat-", "npm_", "pypi-", "hf_", "eyJ")):
        s = _OTHER_TOK_RE.sub(_RED, s)
    if "MII" in s or "MIGH" in s or "MC4C" in s:
        s = _DER_B64_PKCS8_RE.sub(_RED, s)
    if "[[" in s and "@" in s:
        s = _DBL_BRACKET_DIGEST_RE.sub(_RED, s)
    if "digest" in low:
        s = _redact_digest_chains(s)
    s = _redact_cli_flags(s)
    s = _redact_uri_userinfo(s)
    s = _redact_kv(s)
    s = _redact_prose(s)
    if not _ASCII_PRINT_ONLY_RE.match(s):
        s = _CTRL_ALL_RE.sub("", s)
    if "REDACTED" in s:
        if "[[" in s:
            s = _collapse_redacted_brackets(s)
        if "@" in s or "%40" in s.lower() or "%2540" in s.lower():
            s = _redact_red_at_bare(s)
    return s


def _truncate_utf8(text: str, max_bytes: int, max_chars: int | None = None) -> str:
    """Truncate text without splitting UTF-8 code points or leaving surrogates."""
    clean = _SURROGATE_RE.sub("", text)
    if max_chars is not None and len(clean) > max_chars:
        clean = clean[:max_chars]
    if max_bytes <= 0:
        return ""
    encoded = clean.encode("utf-8")
    if len(encoded) <= max_bytes:
        return clean
    return encoded[:max_bytes].decode("utf-8", "ignore")


def _validate_path_str(path: str, *, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    if len(path) > max_len or _has_bad_text_chars(path):
        return None
    if len(path.encode("utf-8")) > max_len:
        return None
    if require_abs and not os.path.isabs(path):
        return None
    if ".." in path.split("/"):
        return None
    return path


def _validate_home(home: str | None = None) -> str | None:
    raw = os.environ.get("HOME", "") if home is None else home
    return _validate_path_str(raw, max_len=MAX_HOME_LEN, require_abs=True)


def _stamp_path_for_home(home: str | None = None) -> str | None:
    valid = _validate_home(home)
    if valid is None:
        return None
    return os.path.join(valid, ".stayturgid", "state", "repo_version")


STAMP = _stamp_path_for_home() or ""


def _validate_https_url(url: str) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    if len(url) > MAX_URL_LEN or _has_bad_text_chars(url):
        return None
    if len(url.encode("utf-8")) > MAX_URL_LEN:
        return None
    if any(ch.isspace() for ch in url):
        return None
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https":
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    if parsed.fragment:
        return None
    if port not in (None, 443):
        return None
    host = parsed.hostname
    if not host:
        return None
    host_norm = host.rstrip(".").lower()
    if not host_norm or "." not in host_norm:
        return None
    if host_norm == "localhost" or host_norm.endswith((".localhost", ".local", ".internal", ".arpa")):
        return None
    try:
        ip = ipaddress.ip_address(host_norm.strip("[]"))
    except ValueError:
        return url
    if not ip.is_global:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None and not ip.ipv4_mapped.is_global:
        return None
    return url


def _open_dir_nofollow(parent_fd: int, name: str, *, create: bool = False) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
    return os.open(name, flags, dir_fd=parent_fd)


def _read_fd_bounded(fd: int, max_bytes: int) -> str | None:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > max_bytes:
        return None
    buf = bytearray()
    while True:
        chunk = os.read(fd, min(8192, max_bytes + 1 - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None
    return bytes(buf).decode("utf-8", "replace")


def _write_atomic_checked(dir_fd: int, leaf: str, data: bytes, max_bytes: int) -> bool:
    if len(data) > max_bytes:
        return False
    try:
        existing = os.lstat(leaf, dir_fd=dir_fd)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        return False

    tmp_name = f".{leaf}.{secrets.token_hex(12)}.tmp"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
    write_ok = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                return False
            view = view[written:]
        os.fsync(fd)
        write_ok = True
    finally:
        os.close(fd)
        if not write_ok:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
    try:
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except OSError:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        return False
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    return True


def _write(path: str, text: str, *, max_bytes: int = MAX_STAMP_BYTES) -> None:
    """Write atomically with 0o600 mode, self-healing the parent dir."""
    valid_path = _validate_path_str(path)
    if valid_path is None or not isinstance(text, str) or _SURROGATE_RE.search(text) or "\x00" in text:
        return
    data = text.encode("utf-8")
    if len(data) > max_bytes:
        return
    parent = os.path.dirname(valid_path) or "."
    leaf = os.path.basename(valid_path)
    if not leaf or leaf in (".", ".."):
        return
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(parent, dir_flags)
        try:
            _write_atomic_checked(dir_fd, leaf, data, max_bytes)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _read_text(path: str, *, max_bytes: int = MAX_STAMP_BYTES) -> str | None:
    valid_path = _validate_path_str(path)
    if valid_path is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(valid_path, flags)
    except OSError:
        return None
    try:
        return _read_fd_bounded(fd, max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_stamp_under_home(home: str) -> str | None:
    base_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        home_fd = os.open(home, base_flags)
    except OSError:
        return None
    stg_fd = -1
    state_fd = -1
    file_fd = -1
    try:
        stg_fd = _open_dir_nofollow(home_fd, ".stayturgid", create=False)
        state_fd = _open_dir_nofollow(stg_fd, "state", create=False)
        file_fd = os.open("repo_version", file_flags, dir_fd=state_fd)
        return _read_fd_bounded(file_fd, MAX_STAMP_BYTES)
    except OSError:
        return None
    finally:
        for fd in (file_fd, state_fd, stg_fd, home_fd):
            if fd != -1:
                os.close(fd)


def _write_stamp_under_home(home: str, text: str) -> None:
    if not isinstance(text, str) or _SURROGATE_RE.search(text) or "\x00" in text:
        return
    data = text.encode("utf-8")
    if len(data) > MAX_STAMP_BYTES:
        return
    base_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        home_fd = os.open(home, base_flags)
    except OSError:
        return
    stg_fd = -1
    state_fd = -1
    try:
        stg_fd = _open_dir_nofollow(home_fd, ".stayturgid", create=True)
        state_fd = _open_dir_nofollow(stg_fd, "state", create=True)
        _write_atomic_checked(state_fd, "repo_version", data, MAX_STAMP_BYTES)
    except OSError:
        pass
    finally:
        for fd in (state_fd, stg_fd, home_fd):
            if fd != -1:
                os.close(fd)


def _strict_int(value: Any, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _StrictJsonError("expected integer, not bool or non-int")
    if value < minimum:
        raise _StrictJsonError("integer below minimum")
    if maximum is not None and value > maximum:
        raise _StrictJsonError("integer above maximum")
    return value


def _parse_int_bounded(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_INT_DIGITS:
        raise _StrictJsonError("integer exceeds digit cap")
    return int(raw)


def _reject_json_constant(name: str) -> Any:
    raise _StrictJsonError(f"disallowed JSON constant: {name}")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise _StrictJsonError("duplicate JSON key")
        obj[key] = val
    return obj


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise _StrictJsonError("JSON nesting depth exceeded")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise _StrictJsonError("unbalanced JSON closing delimiter")


def _strict_json_loads(text: str, *, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
    if not isinstance(text, str):
        raise _StrictJsonError("JSON payload must be text")
    if len(text) > max_bytes or _SURROGATE_RE.search(text) or "\x00" in text:
        raise _StrictJsonError("JSON payload rejected")
    if len(text.encode("utf-8")) > max_bytes:
        raise _StrictJsonError("JSON payload exceeds byte cap")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_int=_parse_int_bounded,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise _StrictJsonError("JSON recursion limit exceeded") from exc
    if not isinstance(parsed, dict):
        raise _StrictJsonError("JSON root must be an object")
    return parsed


def _field(text: str, key: str) -> str:
    """Strictly parse version JSON and return a string field, failing closed."""
    if not isinstance(key, str) or not key:
        return ""
    try:
        data = _strict_json_loads(text)
    except (ValueError, json.JSONDecodeError, RecursionError):
        return ""
    val = data.get(key)
    if not isinstance(val, str):
        return ""
    return val


def _clean_version(raw: str) -> str:
    if not raw or len(raw) > MAX_VERSION_LEN or _has_bad_text_chars(raw):
        return ""
    if len(raw.encode("utf-8")) > MAX_VERSION_LEN:
        return ""
    cleaned = sanitize_diagnostic(raw).strip()
    if not cleaned or len(cleaned.encode("utf-8")) > MAX_VERSION_LEN:
        return ""
    return cleaned


def _clean_changelog(raw: str) -> str:
    default = "Run control/bin/deploy_termux.py from your Mac"
    if not raw:
        return default
    cleaned = sanitize_diagnostic(raw).strip()
    if not cleaned:
        return default
    return _truncate_utf8(cleaned, MAX_CHANGELOG_BYTES)


def _reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_bounded(
    cmd: list[str],
    *,
    timeout: float = CURL_TIMEOUT_SEC,
    max_stdout: int = MAX_BODY_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=env,
    )
    out_pipe = proc.stdout
    err_pipe = proc.stderr
    if out_pipe is None or err_pipe is None:
        _reap_process_group(proc)
        raise OSError("failed to capture subprocess pipes")

    out_buf = bytearray()
    err_buf = bytearray()
    sel = selectors.DefaultSelector()
    finished = False
    try:
        os.set_blocking(out_pipe.fileno(), False)
        os.set_blocking(err_pipe.fileno(), False)
        sel.register(out_pipe, selectors.EVENT_READ, "out")
        sel.register(err_pipe, selectors.EVENT_READ, "err")
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            events = sel.select(timeout=remaining)
            if not events:
                raise subprocess.TimeoutExpired(cmd, timeout)
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 8192)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "out":
                    if len(out_buf) + len(chunk) > max_stdout:
                        raise _OutputLimitExceeded("stdout exceeded cap")
                    out_buf.extend(chunk)
                else:
                    room = max_stderr - len(err_buf)
                    if room > 0:
                        err_buf.extend(chunk[:room])
        remaining = max(0.0, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
        finished = True
    finally:
        sel.close()
        if not finished:
            _reap_process_group(proc)
        for pipe in (out_pipe, err_pipe):
            try:
                pipe.close()
            except OSError:
                pass
    stdout_text = bytes(out_buf).decode("utf-8", "replace")
    stderr_text = sanitize_diagnostic(bytes(err_buf).decode("utf-8", "replace"))
    stderr_text = _truncate_utf8(stderr_text, MAX_DIAG_BYTES)
    return rc, stdout_text, stderr_text


def _build_env() -> dict[str, str]:
    env = os.environ.copy()
    raw_path = env.get("PATH", "")
    if _SURROGATE_RE.search(raw_path) or "\x00" in raw_path:
        raw_path = _SURROGATE_RE.sub("", raw_path.replace("\x00", ""))
    parts = [p for p in raw_path.split(":") if p]
    if not parts or parts[0] != TERMUX_BIN:
        parts.insert(0, TERMUX_BIN)
    env["PATH"] = ":".join(parts)
    env["LC_ALL"] = "C"
    return env


def _fetch_version_json(url: str, *, env: dict[str, str]) -> tuple[int, str, str]:
    valid_url = _validate_https_url(url)
    if valid_url is None:
        return 1, "", "invalid update URL"
    cmd = [
        "curl",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        str(CURL_MAX_REDIRS),
        "--connect-timeout",
        str(CURL_CONNECT_TIMEOUT_SEC),
        "--max-time",
        str(CURL_MAX_TIME_SEC),
        "--max-filesize",
        str(MAX_BODY_BYTES),
        "--",
        valid_url,
    ]
    return _run_bounded(cmd, timeout=CURL_TIMEOUT_SEC, max_stdout=MAX_BODY_BYTES, max_stderr=MAX_STDERR_BYTES, env=env)


def _send_notification(remote: str, changelog: str, *, notify_fn: Callable[[list[str]], Any] | None = None) -> None:
    cmd = [
        "termux-notification",
        "--id",
        "stayturgid-update",
        "--title",
        f"stayturgid {remote} on GitHub",
        "--content",
        changelog,
        "--priority",
        "high",
        "--button",
        "OK",
    ]
    # Never SIGKILL termux-notification — orphan on hang (ResultReturner).
    try:
        if notify_fn is not None:
            notify_fn(cmd)
            return
        import stayturgid_shell as sh

        sh.ensure_lib_path()
        import termux_api as tapi

        tapi.notify(cmd)
    except Exception:
        try:
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError:
            pass


def main() -> int:
    try:
        env = _build_env()
        os.environ["PATH"] = env["PATH"]
        os.environ["LC_ALL"] = env["LC_ALL"]

        home = _validate_home()
        if home is None:
            return 0

        try:
            rc, body, _sanitized_err = _fetch_version_json(URL, env=env)
        except (OSError, subprocess.TimeoutExpired, _OutputLimitExceeded):
            return 0
        if rc != 0:
            return 0  # network failure — quiet

        remote = _clean_version(_field(body, "version"))
        if not remote:
            return 0

        seen = _read_stamp_under_home(home)
        if seen is not None:
            seen = seen.strip()
        if remote == seen:
            return 0

        changelog = _clean_changelog(_field(body, "changelog"))
        _send_notification(remote, changelog)
        _write_stamp_under_home(home, remote + "\n")
        return 0
    except KeyboardInterrupt:
        return EXIT_KEYBOARD_INTERRUPT


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(EXIT_KEYBOARD_INTERRUPT)
