#!/usr/bin/env python3
"""Publish CI's unsigned stayturgid-agent release APK as a Forgejo release, then prune old ones.

    agent_release.py

Run inside the agent-build job on forgejo.mit.edu, from the repository root. Reads
FORGEJO_TOKEN (the job's automatic token), GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_SHA,
GITHUB_RUN_NUMBER and optionally AGENT_KEEP_RELEASES (default 10). The tag is
agent-ci-<versionName>-<sha8>; the asset is
stayturgid-agent-<versionName>-<sha8>-release-unsigned.apk with a .sha256 beside it.

The APK is unsigned on purpose: the release key never leaves the Mac, which signs it with
apksigner before the GitHub release that bootstrap_apks pins. Adapted from Plektra's
djb_release.py (djbclark/plektra-djbclark, plk/base).
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import http.client
import json
import math
import os
import pathlib
import re
import ssl
import stat
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

OUT = pathlib.Path("device/native-agent/app/build/outputs/apk/release")
PREFIX = "agent-ci-"

DEFAULT_KEEP_RELEASES = 10
MAX_KEEP_RELEASES = 1000
MAX_TOKEN_LEN = 4096
MAX_URL_LEN = 2048
MAX_REPO_LEN = 256
MAX_RUN_NUMBER_DIGITS = 20
MAX_VERSION_LEN = 128
MAX_FILENAME_LEN = 255
MAX_METADATA_BYTES = 256 * 1024
MAX_APK_BYTES = 128 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_ERROR_BODY_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 4300
MAX_RELEASE_PAGES = 100
MAX_REDIRECTS = 5
HTTP_TIMEOUT_SEC = 120
READ_CHUNK_BYTES = 65536
MAX_DIAG_CHARS = 500
EXIT_KEYBOARD_INTERRUPT = 130

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

_RED = "[REDACTED]"
_BAD_UNICODE_CATS = frozenset({"Cf", "Zl", "Zp", "Cc", "Cs"})


def _j(*parts: str) -> str:
    return "".join(parts)


class _StrictJsonError(ValueError):
    """Raised when JSON violates size, depth, integer, constant, duplicate-key, or shape guards."""


class _ValidationError(ValueError):
    """Raised when environment variables, metadata, or paths fail validation."""


@dataclasses.dataclass(frozen=True)
class Config:
    server: str
    repo: str
    sha: str
    run_number: str
    token: str
    keep_releases: int
    api: str
    origin: tuple[str, str, int]


# ---------------------------------------------------------------------------
# Unicode, ANSI, and linear O(N) diagnostic sanitizer
# ---------------------------------------------------------------------------

_ASCII_PRINT_NT_RE = re.compile(r"^[\x20-\x7e\t\n]*$")
_ASCII_PRINT_ONLY_RE = re.compile(r"^[\x20-\x7e]*$")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_KEEP_NT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_ESC_RE = re.compile(
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[()#%*+\-./][0-~]"
    r"|\x1b\$[()][0-~]"
    r"|\x1b\$[0-~]"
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
_PPK_MAC_HASH_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_-])(Private-(?:MAC|Hash)[ \t]*:[ \t]*)([^\s,;\"'<>()]+)",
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
        "otp",
        "totp",
        _j("session", "id"),
        _j("session_", "id"),
        "sid",
        "csrf",
        "xsrf",
        _j("auth_", "code"),
        _j("forgejo_", "token"),
        _j("github_", "token"),
        _j("next", "nonce"),
        _j("rsp", "auth"),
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
    "_otp",
    "_totp",
)
_NON_SECRET_KEYS = frozenset({_j("token_", "type"), _j("token_", "ttl"), _j("token_", "expires_in")})
_POSIX_SIGNAL_NAMES = frozenset(
    {
        "sigterm",
        "sigkill",
        "sigint",
        "sighup",
        "sigabrt",
        "sigsegv",
        "sigquit",
        "sigpipe",
        "sigalrm",
        "sigusr1",
        "sigusr2",
        "sigchld",
        "sigstop",
        "sigcont",
        "sigtrap",
        "sigbus",
        "sigfpe",
        "sigill",
    }
)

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
_ALL_SECRET_HEADERS = frozenset(
    _NOCOLON_HEADERS
    + (
        _j("coo", "kie"),
        _j("set-coo", "kie"),
        _j("api-", "key"),
        _j("api-", "token"),
        _j("private-", "mac"),
        _j("private-", "hash"),
        _j("authentication-", "info"),
    )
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
_NEXT_HDR_RE = re.compile(r"^[ \t]+(?:[A-Za-z][A-Za-z0-9_-]*:[ \t]|\|[ \t]+)")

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
# Exclude "=" from lookbehind so KEY=MII... / KEY=MC4C... assignments still redact.
_DER_B64_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/_-]{77,}|MIGHAgEA[A-Za-z0-9+/_-]{32,}|MC4CAQAw[A-Za-z0-9+/_-]{32,})={0,2}"
)

_CLI_CRED_FLAG_RE = re.compile(
    _j(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"(",
        r"-(?:u|U|p)",
        r"|--(?:user|proxy-user|oauth2-bearer|bearer|",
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
_PLAIN_SLASH_RUN_RE = re.compile(r"/+")
_DBL_SLASH_EQ_RE = re.compile(r"(//=[ \t]*)((?:(?:\[REDACTED\][ \t]+)+)?)([^\s@/?#<>'\"();,]+)")
_DBL_SLASH_RED_RE = re.compile(r"(//[ \t]*(?:\[REDACTED\](?::\[REDACTED\])?[ \t]+)+)([^\s@/?#<>'\"();,]+)")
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
_MYSQL_CTX_RE = re.compile(r"(?i)(?:^|[\s;&|(`])(?:mysql|mariadb|mysqldump)(?:admin)?\b[^;\n|&]*$")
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
        "incorrect",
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
        "received",
        "redacted",
        "refused",
        "rejected",
        "required",
        "reset",
        "retried",
        "retry",
        "revoked",
        "rotated",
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
        r"[ \t]*:[ \t]*)(?!\[REDACTED\](?:[\s,;\"'<>()]|$))",
        r"((?:(?:bearer|basic|digest|token|mac|ssws|bot)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_AUTH_INFO_HDR_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_-])(authentication-info[ \t]*:[ \t]*)",
        r"([^\n;<>()]*)",
    )
)
_ENV_YAML_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<prefix>(?:export[ \t]+)?(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})[ \t]*(?P<sep>=|:(?!//))[ \t]*)"""
    r"""(?!\[REDACTED\](?:[\s'",;)}&<>]|$))"""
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
_ENC_BEARER_BASIC_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_])(bea",
        r"rer|ba",
        r"sic)(%2520|%20|\+)([^&\s\"'<>()]+)",
    )
)
_PROSE_BASIC_RE = re.compile(
    _j(
        r"(?i)(?<![A-Za-z0-9_])(ba",
        r"sic)([ \t]*[:=]?[ \t]+|_)",
        r"([^\s,;\"'<>()]+)",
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
_BEARER_NEXT_TOK_RE = re.compile(r"""([ \t]+)([^\s;,)"']+)""")
_KV_RED_SMUG_RE = re.compile(r"([=:])(\[REDACTED\])(/|%2f|%252f|[ \t]+)([^\s,;\"'<>()]+)", re.IGNORECASE)
_ENC_KV_DELIM_RE = re.compile(
    r"(?i)%2526|%26|%2523|%23|%250d%250a|%250a|%250d|%0d%0a|%0a|%0d|%253b|%3b|%2522|%22|%2527|%27|%2520|%20|[\s&;\"'<>()#,]"
)
_ENC_HDR_DELIM_RE = re.compile(r"(?i)%250d%250a|%250a|%250d|%0d%0a|%0a|%0d|%2526|%26|%2522|%22|%2527|%27|[\r\n&\"'<>]")
_ENC_HDR_NONCOOKIE_STOP_RE = re.compile(
    r"(?i)%250d%250a|%250a|%250d|%0d%0a|%0a|%0d|%2526|%26|%253b|%3b|%252c|%2c|%2522|%22|%2527|%27|%2520|%20|[\r\n\s&;,\"'<>]"
)
_ENC_HDR_SCHEME_RE = re.compile(r"(?i)(?:bearer|basic|digest|token|mac|ssws|bot)(?:%2520|%20|\+|[ \t]+)")
_ENC_PCT_PREFIX_RE = re.compile(r"^(?:25)?(?:26|3f|20|3b|22|27|0a|0d|2c|2f)", re.IGNORECASE)
_ENC_KEY_CH_RE = re.compile(r"[A-Za-z0-9_.-]")
_PROSE_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "auth",
        "authentication",
        "authorization",
        "bad",
        "check",
        "empty",
        "error",
        "expired",
        "fail",
        "failed",
        "failure",
        "file",
        "for",
        "format",
        "found",
        "from",
        "header",
        "headers",
        "in",
        "incorrect",
        "invalid",
        "is",
        "length",
        "missing",
        "mode",
        "must",
        "needed",
        "none",
        "not",
        "null",
        "of",
        "ok",
        "on",
        "or",
        "prefix",
        "present",
        "received",
        "redacted",
        "rejected",
        "required",
        "reset",
        "revoked",
        "rotated",
        "scheme",
        "set",
        "setup",
        "the",
        "to",
        "token",
        "tokens",
        "type",
        "unset",
        "valid",
        "value",
        "was",
        "with",
        "without",
    }
)
_BASIC_BENIGN_WORDS = frozenset(
    {
        "access",
        "auth",
        "authentication",
        "authorization",
        "check",
        "client",
        "config",
        "configuration",
        "credentials",
        "disabled",
        "enabled",
        "error",
        "expired",
        "fail",
        "failed",
        "failure",
        "flow",
        "header",
        "headers",
        "invalid",
        "login",
        "missing",
        "mode",
        "options",
        "password",
        "realm",
        "rejected",
        "required",
        "scheme",
        "settings",
        "setup",
        "token",
        "updated",
        "user",
    }
)
_KV_SAFE_WORDS = frozenset(
    {
        "null",
        "none",
        "true",
        "false",
        "~",
        "expired",
        "missing",
        "invalid",
        "required",
        "unset",
        "empty",
        "revoked",
        "rejected",
        "redacted",
    }
)


def _has_bad_text_chars(text: str, *, allow_nt: bool = False) -> bool:
    if allow_nt and _ASCII_PRINT_NT_RE.match(text):
        return False
    if not allow_nt and _ASCII_PRINT_ONLY_RE.match(text):
        return False
    for ch in text:
        if allow_nt and ch in ("\n", "\t"):
            continue
        if unicodedata.category(ch) in _BAD_UNICODE_CATS:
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


def _is_benign_kv_value(key: str, raw_val: str) -> bool:
    norm_key = key.lower().replace("-", "_").replace(".", "_")
    inner = raw_val
    quoted = len(raw_val) >= 2 and raw_val[0] in ('"', "'") and raw_val[-1] == raw_val[0]
    if quoted:
        inner = raw_val[1:-1]
    low_val = inner.lower()
    if norm_key == "sig":
        if low_val in _POSIX_SIGNAL_NAMES:
            return True
        if inner.isdigit() and inner.isascii() and 1 <= int(inner) <= 64:
            return True
    if norm_key in ("password", "passwd", "pwd") and low_val in ("yes", "no"):
        return True
    if not quoted and low_val in _KV_SAFE_WORDS:
        return True
    return False


def _strip_terminal_and_controls(text: str, *, keep_nt: bool) -> str:
    if keep_nt and _ASCII_PRINT_NT_RE.match(text):
        return text
    if not keep_nt and _ASCII_PRINT_ONLY_RE.match(text):
        return text
    text = _ANSI_ESC_RE.sub("", text)
    text = _LINE_SEP_RE.sub("\n", text)
    if text.isascii():
        return _CTRL_KEEP_NT_RE.sub("", text) if keep_nt else _CTRL_ALL_RE.sub("", text)
    out: list[str] = []
    for ch in text:
        if keep_nt and ch in ("\n", "\t"):
            out.append(ch)
        elif unicodedata.category(ch) not in _BAD_UNICODE_CATS:
            out.append(ch)
    return "".join(out)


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
    has_mac_or_hash = "private-mac:" in low or "private-hash:" in low
    mac_m = _PPK_MAC_PRE_RE.search(text, 0) if has_mac_or_hash else None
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
    res = "".join(out)
    low_res = res.lower()
    if "private-mac:" in low_res or "private-hash:" in low_res:

        def _repl_mac_hash(m: re.Match[str]) -> str:
            val = m.group(2)
            brk = _HDR_BREAK_RE.search(val)
            tail = ""
            if brk is not None:
                tail = val[brk.start() :]
                val = val[: brk.start()]
            if not val or _is_already_redacted(val):
                return m.group(0)
            return m.group(1) + _RED + tail

        res = _PPK_MAC_HASH_RE.sub(_repl_mac_hash, res)
    return res


def _redact_crlf_headers(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    rlen = len(_RED)
    simple_breaks = "\\" not in text and "%" not in text
    while pos < n:
        m = _HDR_NAME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        if simple_breaks:
            val_end = text.find("\n", val_start)
            if val_end == -1:
                val_end = n
        else:
            brk = _HDR_BREAK_RE.search(text, val_start)
            val_end = brk.start() if brk is not None else n
        val = text[val_start:val_end]
        out.append(text[pos:val_start])
        redacted_here = False
        if val == _RED or not val.strip() or _is_already_redacted(val):
            out.append(val)
        elif val.startswith(_RED) and _NEXT_HDR_RE.match(val[rlen:]):
            out.append(_RED)
            pos = val_start + rlen
            continue
        else:
            out.append(_RED)
            redacted_here = True
        if redacted_here and val_end < n and text[val_end] == "\n":
            nxt_start = val_end + 1
            if nxt_start < n and text[nxt_start] != "\n":
                nxt_slice = text[nxt_start : nxt_start + 80]
                if ":" not in nxt_slice or _NEXT_HDR_RE.match(" " + nxt_slice) is None:
                    out.append(" | ")
                    pos = nxt_start
                    continue
        pos = val_end
    return "".join(out)


def _find_next_at_token(
    low: str,
    start: int,
    cache: dict[str, int],
    tokens: tuple[str, ...],
) -> tuple[int, str]:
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


def _peek_smuggled_after_red(text: str, pos: int) -> int:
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
    if "//" in text and _RED in text:

        def _repl_dbl_red(m: re.Match[str]) -> str:
            tok = m.group(2)
            if (
                _is_already_redacted(tok)
                or tok.lower() in _SMUG_SAFE_WORDS
                or tok.startswith("-")
                or tok.endswith(":")
                or "://" in tok
            ):
                return m.group(0)
            return m.group(1) + _RED

        text = _DBL_SLASH_RED_RE.sub(_repl_dbl_red, text)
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


def _redact_schemed_no_at(text: str, low: str) -> str:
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

        extra_slashes = 0
        while pos < n:
            ch = text[pos]
            if ch == "/":
                sm_p = _PLAIN_SLASH_RUN_RE.match(text, pos)
                end_p = sm_p.end() if sm_p is not None else pos + 1
                extra_slashes += end_p - pos
                out.append(text[pos:end_p])
                pos = end_p
            elif has_pct and ch == "%" and (sm := _SLASH_TOK_RE.match(low, pos)) is not None:
                extra_slashes += sm.end() - sm.start()
                out.append(text[pos : sm.end()])
                pos = sm.end()
            else:
                break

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
                        sm_p = _PLAIN_SLASH_RUN_RE.match(text, pos)
                        end_p = sm_p.end() if sm_p is not None else pos + 1
                        extra_slashes += end_p - pos
                        out.append(text[pos:end_p])
                        pos = end_p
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
                out.append(_RED if tail and not _is_already_redacted(tail) else auth)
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
    return _redact_uri_tails("".join(out))


def _redact_uri_userinfo(text: str) -> str:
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
    only_plain_colon = colon_tokens == (":",)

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
            cand_seg = text[cand_start:at_pos]
            is_path_handle = False
            if "/" in cand_seg and not cand_seg.startswith(red):
                sl_first = cand_seg.find("/")
                before_sl = cand_seg[:sl_first]
                if ":" not in before_sl or _HOST_PORT_RE.match(before_sl):
                    is_path_handle = True
            elif has_pct and not cand_seg.startswith(red):
                cand_seg_low = cand_seg.lower()
                p_idx = cand_seg_low.find("%2f")
                p2_idx = cand_seg_low.find("%252f")
                if p_idx != -1 or p2_idx != -1:
                    first_p = p_idx if p2_idx == -1 else (p2_idx if p_idx == -1 else min(p_idx, p2_idx))
                    before_p = cand_seg[:first_p]
                    before_p_low = cand_seg_low[:first_p]
                    if (":" not in before_p and "%3a" not in before_p_low and "%253a" not in before_p_low) or (
                        _HOST_PORT_RE.match(before_p)
                    ):
                        is_path_handle = True
            if not is_path_handle and (stop_s == -1 or stop_s >= at_pos or _is_schemed_userinfo_seg(cand_seg)):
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

        colon_pos = (
            (low.find(":", floor) if only_plain_colon else _find_next_colon(low, floor, colon_cache, colon_tokens))
            if has_colon
            else -1
        )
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

        if stop_s == -1 and colon_pos >= seg_start and only_plain_colon:
            has_seg_colon = True
            is_mailto = text[seg_start] in ("m", "M") and low.startswith("mailto:", seg_start)
        else:
            seg_low = low[seg_start:at_pos]
            has_seg_colon = ":" in seg_low or (has_pct and ("%3a" in seg_low or "%253a" in seg_low))
            is_mailto = has_seg_colon and text[seg_start] in ("m", "M") and seg_low.startswith("mailto:")
        has_ui_colon = False
        if has_seg_colon:
            if is_mailto and ":" not in low[seg_start + 7 : at_pos]:
                out.append(text[floor : at_pos + at_len])
                floor = at_pos + at_len
                continue
            # Handle bare user:pw/@host, :pw/@host, user:/pw/@host, and :/pw@host without breaking /@handle.
            if text[at_pos - 1] == "/":
                trimmed_end = at_pos
                while trimmed_end > seg_start and text[trimmed_end - 1] == "/":
                    trimmed_end -= 1
                if trimmed_end > seg_start:
                    last_sl = text.rfind("/", seg_start, trimmed_end)
                    cand_start = last_sl + 1 if last_sl != -1 else seg_start
                    if cand_start >= seg_start + 2 and text[cand_start - 2] == ":":
                        cand_start = seg_start
                    need_colon = last_sl == -1
                    if not need_colon:
                        cand_low = low[cand_start:trimmed_end]
                        need_colon = ":" in cand_low or (has_pct and ("%3a" in cand_low or "%253a" in cand_low))
                    if need_colon and (
                        not text[trimmed_end - 1].isdigit() or not _HOST_PORT_RE.match(text[cand_start:trimmed_end])
                    ):
                        if text[cand_start] == "[":
                            cand_start = _skip_brackets(text, cand_start, at_pos)
                        seg_start = cand_start
                        has_ui_colon = True
            if not has_ui_colon:
                slash_idx = text.rfind("/", seg_start, at_pos)
                if slash_idx != -1:
                    if slash_idx > seg_start and text[slash_idx - 1] == ":":
                        if text[seg_start] == "[":
                            seg_start = _skip_brackets(text, seg_start, at_pos)
                    else:
                        new_start = slash_idx + 1
                        if new_start < at_pos and text[new_start] == "[":
                            new_start = _skip_brackets(text, new_start, at_pos)
                        seg_start = new_start
                ui_low = low[seg_start:at_pos]
                has_ui_colon = ":" in ui_low or (has_pct and ("%3a" in ui_low or "%253a" in ui_low))

        is_ui_red = False
        if has_ui_colon:
            ui_len = at_pos - seg_start
            if ui_len == 10 and text[seg_start] == "[":
                is_ui_red = text.startswith(red, seg_start)
            elif ui_len > 0 and text[seg_start] in ("[", "'", '"', " ", "\t"):
                is_ui_red = _is_already_redacted(text[seg_start:at_pos])
        if has_ui_colon and not is_ui_red:
            probe = at_pos + at_len
            if auth_s != -1 and auth_s < probe:
                auth_m = auth_re.search(low, probe)
                auth_s = auth_m.start() if auth_m is not None else -1
            auth_limit = auth_s if auth_s != -1 else n
            if only_plain_at:
                last_pos = low.rfind("@", probe, auth_limit) if probe < auth_limit else -1
                end_at_pos = last_pos if last_pos != -1 else at_pos
                out.append((red + "@") if floor == seg_start else (text[floor:seg_start] + red + "@"))
                floor = end_at_pos + 1
            else:
                last_pos, last_tok = _find_last_at_token(low, probe, auth_limit, has_pct40, has_pct2540)
                end_at_pos = last_pos if last_pos != -1 else at_pos
                end_at_tok = last_tok if last_pos != -1 else at_tok
                out.append(text[floor:seg_start] + red + text[end_at_pos : end_at_pos + len(end_at_tok)])
                floor = end_at_pos + len(end_at_tok)
        else:
            out.append(text[floor : at_pos + at_len])
            floor = at_pos + at_len

    result = "".join(out)
    if has_scheme and not all_schemes_consumed:
        return _redact_schemed_no_at(result, result.lower())
    return _redact_uri_tails(result)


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


def _strip_cli_trailing_punct(raw: str) -> tuple[str, str]:
    trail = ""
    while raw:
        if raw.endswith("]") and raw.count("[") < raw.count("]"):
            raw = raw[:-1]
            trail = "]" + trail
        elif raw.endswith(")") and raw.count("(") < raw.count(")"):
            raw = raw[:-1]
            trail = ")" + trail
        elif raw.endswith(".") and not raw.startswith(('"', "'")):
            raw = raw[:-1]
            trail = "." + trail
        else:
            break
    return raw, trail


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
    if "-u" in low or "-p" in low or "--" in text:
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
            if sep == "" and flag not in ("-u", "-U", "-p"):
                out.append(m.group(0))
                pos = m.end()
                continue
            if flag == "-p":
                if sep != "" or not raw or raw.startswith("-") or raw.startswith(("/", ".")):
                    out.append(m.group(0))
                    pos = m.end()
                    continue
                core, trail = _strip_cli_trailing_punct(raw)
                if core.lower().startswith("no:"):
                    out.append(m.group(0))
                    pos = m.end()
                    continue
                if _PORT_ONLY_RE.match(core):
                    ctx = text[max(0, m.start() - 80) : m.start()]
                    if not _MYSQL_CTX_RE.search(ctx):
                        out.append(m.group(0))
                        pos = m.end()
                        continue
                if _is_already_redacted(core):
                    out.append(m.group(0))
                    pos = m.end()
                    continue
                out.append(flag + sep + _RED + trail)
                pos = m.end()
                continue
            if flag == "-P":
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
                            _, ntrail = _strip_cli_trailing_punct(nxt)
                            out.append(flag + sep + _RED + ntrail)
                            pos = nm.end()
                            continue
                else:
                    cm = _CLI_COLON_NEXT_RE.match(text, end_pos)
                    if cm is not None:
                        nxt = cm.group(2)
                        if not nxt.startswith("-") and "://" not in nxt:
                            _, ntrail = _strip_cli_trailing_punct(nxt)
                            out.append(flag + sep + _RED + ntrail)
                            pos = cm.end()
                            continue
                    elif flag_low == "-u" and ":" not in raw and sep != "=":
                        nm = _CLI_NEXT_TOK_RE.match(text, end_pos)
                        if nm is not None:
                            nxt = nm.group(2)
                            if (
                                not nxt.startswith("-")
                                and "://" not in nxt
                                and nxt.lower() not in _SMUG_SAFE_WORDS
                                and not _is_already_redacted(nxt)
                            ):
                                _, ntrail = _strip_cli_trailing_punct(nxt)
                                out.append(flag + sep + _RED + ntrail)
                                pos = nm.end()
                                continue
            if flag_low in ("--oauth2-bearer", "--bearer") and (
                _is_already_redacted(raw)
                or (raw.startswith("[") and raw.endswith("]") and raw.strip("[]") == "REDACTED")
            ):
                nm = _CLI_NEXT_TOK_RE.match(text, end_pos)
                if nm is not None:
                    nxt, ntrail = _strip_cli_trailing_punct(nm.group(2))
                    if (
                        nxt
                        and not nxt.startswith("-")
                        and "://" not in nxt
                        and nxt.lower() not in _SMUG_SAFE_WORDS
                        and not _is_already_redacted(nxt)
                    ):
                        out.append(flag + sep + _RED + ntrail)
                        pos = nm.end()
                        continue
            raw, trail = _strip_cli_trailing_punct(raw)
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
        if (
            _is_secret_key(m.group("k"))
            and val
            and not _is_already_redacted(val)
            and not _is_benign_kv_value(m.group("k"), val)
        ):
            out.append(_RED)
        else:
            out.append(val)
        out.append(suffix)
        pos = val_end + len(suffix)
    return "".join(out)


_ENC_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def _extract_enc_key_back(text: str, end_pos: int, max_len: int = 65) -> str:
    start = max(0, end_pos - max_len)
    i = end_pos
    key_chars = _ENC_KEY_CHARS
    while i > start and text[i - 1] in key_chars:
        i -= 1
    key = text[i:end_pos]
    if i > 0 and text[i - 1] == "%":
        pm = _ENC_PCT_PREFIX_RE.match(key)
        if pm is not None:
            key = key[pm.end() :]
    return key


def _redact_encoded_kv_and_headers(text: str) -> str:
    if "%" not in text:
        return text
    low = text.lower()
    has_eq = "%3d" in low or "%253d" in low
    has_colon = "%3a" in low or "%253a" in low
    if not has_eq and not has_colon:
        return text

    if has_colon:
        tokens_c: tuple[str, ...] = ()
        if "%3a" in low:
            tokens_c = tokens_c + ("%3a",)
        if "%253a" in low:
            tokens_c = tokens_c + ("%253a",)
        cache_c = {tok: low.find(tok) for tok in tokens_c}
        out_c: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            idx = _find_next_colon(low, pos, cache_c, tokens_c)
            if idx == -1:
                out_c.append(text[pos:])
                break
            best_tok = ""
            for cand in tokens_c:
                if low.startswith(cand, idx) and len(cand) > len(best_tok):
                    best_tok = cand
            tok = best_tok
            hdr = _extract_enc_key_back(text, idx, 40).lower()
            if hdr not in _ALL_SECRET_HEADERS:
                out_c.append(text[pos : idx + len(tok)])
                pos = idx + len(tok)
                continue
            val_start = idx + len(tok)
            while val_start < n:
                if text[val_start] in (" ", "\t", "+"):
                    val_start += 1
                elif low.startswith("%2520", val_start):
                    val_start += 5
                elif low.startswith("%20", val_start):
                    val_start += 3
                else:
                    break
            is_cookie = hdr in ("cookie", "set-cookie")
            scan_start = val_start
            if not is_cookie:
                sm = _ENC_HDR_SCHEME_RE.match(low, val_start)
                if sm is not None:
                    scan_start = sm.end()
            delim_re = _ENC_HDR_DELIM_RE if is_cookie else _ENC_HDR_NONCOOKIE_STOP_RE
            dm = delim_re.search(text, scan_start)
            val_end = dm.start() if dm is not None else n
            val = text[val_start:val_end]
            out_c.append(text[pos:val_start])
            if not val or _is_already_redacted(val):
                out_c.append(val)
            else:
                out_c.append(_RED)
            pos = val_end
        text = "".join(out_c)
        low = text.lower()
        has_eq = "%3d" in low or "%253d" in low

    if has_eq:
        tokens_e: tuple[str, ...] = ()
        if "%3d" in low:
            tokens_e = tokens_e + ("%3d",)
        if "%253d" in low:
            tokens_e = tokens_e + ("%253d",)
        cache_e = {tok: low.find(tok) for tok in tokens_e}
        only_enc1_eq = tokens_e == ("%3d",)
        out_e: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            if only_enc1_eq:
                idx = low.find("%3d", pos)
                tok_len = 3
            else:
                idx = _find_next_colon(low, pos, cache_e, tokens_e)
                best_tok = ""
                if idx != -1:
                    for cand in tokens_e:
                        if low.startswith(cand, idx) and len(cand) > len(best_tok):
                            best_tok = cand
                tok_len = len(best_tok)
            if idx == -1:
                out_e.append(text[pos:])
                break
            key = _extract_enc_key_back(text, idx, 65)
            val_start = idx + tok_len
            if not key or not _is_secret_key(key):
                out_e.append(text[pos:val_start])
                pos = val_start
                continue
            dm = _ENC_KV_DELIM_RE.search(text, val_start)
            val_end = dm.start() if dm is not None else n
            val = text[val_start:val_end]
            out_e.append(text[pos:val_start])
            if not val or _is_already_redacted(val) or _is_benign_kv_value(key, val):
                out_e.append(val)
            else:
                out_e.append(_RED)
            pos = val_end
        text = "".join(out_e)
    return text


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
        key = m.group("k")
        if not _is_secret_key(key):
            return m.group(0)
        val = m.group("v")
        if _is_already_redacted(val) or _is_benign_kv_value(key, val):
            return m.group(0)
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2:
                return m.group(0)
            return m.group("prefix") + val[0] + _RED + val[0]
        return m.group("prefix") + '"' + _RED + '"'

    def _repl_inline_auth(m: re.Match[str]) -> str:
        val = m.group(2)
        if val == _RED:
            return m.group(0)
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

    def _repl_auth_info(m: re.Match[str]) -> str:
        val = m.group(2)
        if not val.strip() or _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + _ENV_YAML_KV_RE.sub(_repl_env_yaml, val)

    def _repl_env_yaml(m: re.Match[str]) -> str:
        val = m.group("v")
        if val == _RED:
            return m.group(0)
        key = m.group("k")
        if not _is_secret_key(key):
            return m.group(0)
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2 or _is_already_redacted(val) or _is_benign_kv_value(key, val):
                return m.group(0)
            return m.group("prefix") + val[0] + _RED + val[0]
        if "\\" in val or "%" in val or "\n" in val:
            brk = _HDR_BREAK_RE.search(val)
            tail_keep = ""
            if brk is not None:
                tail_keep = val[brk.start() :]
                val = val[: brk.start()]
        else:
            tail_keep = ""
        if not val.strip() or _is_already_redacted(val) or _is_benign_kv_value(key, val):
            return m.group(0)
        return m.group("prefix") + _RED + tail_keep

    def _repl_nocolon(m: re.Match[str]) -> str:
        val = m.group(3)
        if val == _RED:
            return m.group(0)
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
            "otp",
            "sid",
            "csrf",
            "xsrf",
            "nonce",
        )
    )
    if has_colon and has_secret_hint:
        text = _redact_json_esc_kv(text)
        if '"' in text or "'" in text:
            text = _JSON_KV_RE.sub(_repl_json, text)
        if _j("auth", "orization") in low:
            text = _INLINE_AUTH_HDR_RE.sub(_repl_inline_auth, text)
        if "authentication-info" in low:
            text = _AUTH_INFO_HDR_RE.sub(_repl_auth_info, text)
    if has_secret_hint:
        text = _ENV_YAML_KV_RE.sub(_repl_env_yaml, text)
    if " " in text and "-" in text and any(h in low for h in ("x-", "private-", "auth", "dd-", "cf-")):
        text = _HDR_NOCOLON_RE.sub(_repl_nocolon, text)
    if has_secret_hint and ("=[REDACTED]" in text or ":[REDACTED]" in text):
        # Catch smuggled tokens right after secret=[REDACTED]/tok or secret=[REDACTED] tok.
        def _repl_kv_smug(m: re.Match[str]) -> str:
            pchar, _, sep, tok = m.group(1), m.group(2), m.group(3), m.group(4)
            if sep.startswith(("/", "%")):
                if tok and not _is_already_redacted(tok):
                    return pchar + _RED
            elif (
                tok
                and not _is_already_redacted(tok)
                and tok.lower() not in _SMUG_SAFE_WORDS
                and not tok.startswith("-")
                and not tok.endswith(":")
                and "=" not in tok
                and ":" not in tok
                and "://" not in tok
            ):
                return pchar + _RED
            return m.group(0)

        text = _KV_RED_SMUG_RE.sub(_repl_kv_smug, text)
    return text


def _looks_token_like(val: str) -> bool:
    if len(val) < 6:
        return False
    has_digit = any(ch.isdigit() for ch in val)
    has_sym = any(ch in "_-+/=." for ch in val)
    has_upper = any(ch.isupper() for ch in val)
    has_lower = any(ch.islower() for ch in val)
    return (has_digit and (has_upper or has_lower or has_sym)) or (len(val) >= 12 and has_sym)


def _looks_basic_secret(val: str, *, underscore_sep: bool) -> bool:
    if not val or _is_already_redacted(val):
        return False
    low = val.lower().strip("?.!,;:")
    if low in _BASIC_BENIGN_WORDS or low.startswith("realm="):
        return False
    if ":" in val or "=" in val:
        return True
    if any(ch in "+/" for ch in val) and len(val) >= 6:
        return True
    if any(ch.isdigit() for ch in val) and len(val) >= 6:
        return True
    if len(val) >= 8 and any(ch.isupper() for ch in val[1:]) and any(ch.islower() for ch in val):
        return True
    if not underscore_sep and len(val) >= 16 and not val.isalpha():
        return True
    return False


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

    if "%" in text and (_j("bea", "rer") in low or _j("ba", "sic") in low):

        def _repl_enc_bb(m: re.Match[str]) -> str:
            scheme, sep, val = m.group(1), m.group(2), m.group(3)
            dm = _ENC_KV_DELIM_RE.search(val)
            tail = ""
            if dm is not None:
                tail = val[dm.start() :]
                val = val[: dm.start()]
            if not val or _is_already_redacted(val):
                return m.group(0)
            if scheme.lower() == _j("ba", "sic") and not _looks_basic_secret(val, underscore_sep=False):
                return m.group(0)
            if scheme.lower() == _j("bea", "rer") and val.lower().strip("?.!") in _PROSE_STOPWORDS:
                return m.group(0)
            return scheme + sep + _RED + tail

        text = _ENC_BEARER_BASIC_RE.sub(_repl_enc_bb, text)
        low = text.lower()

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
        out_b: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _PROSE_BEARER_RE.search(text, pos)
            if m is None:
                out_b.append(text[pos:])
                break
            out_b.append(text[pos : m.start()])
            scheme, sep, q, val = m.group(1), m.group(2), m.group(3), m.group(4)
            core_val, trail = (val, "") if q else _strip_cli_trailing_punct(val)
            low_val = core_val.lower().strip("?.!")
            if _is_already_redacted(core_val):
                out_b.append(m.group(0))
                pos = m.end()
                continue
            if low_val == "token" and not q:
                nm = _BEARER_NEXT_TOK_RE.match(text, m.end())
                if nm is not None:
                    nxt, ntrail = _strip_cli_trailing_punct(nm.group(2))
                    if _is_already_redacted(nxt):
                        out_b.append(m.group(0) + nm.group(0))
                        pos = nm.end()
                        continue
                    if nxt and nxt.lower().strip("?.!") not in _PROSE_STOPWORDS and nxt.lower() not in _SMUG_SAFE_WORDS:
                        out_b.append(scheme + sep + val + nm.group(1) + _RED + ntrail)
                        pos = nm.end()
                        continue
            if low_val in _PROSE_STOPWORDS:
                out_b.append(m.group(0))
                pos = m.end()
                continue
            out_b.append(scheme + sep + q + _RED + q + trail)
            pos = m.end()
        text = "".join(out_b)
        low = text.lower()

    if _j("ba", "sic") in low:

        def _repl_basic(m: re.Match[str]) -> str:
            scheme, sep, val = m.group(1), m.group(2), m.group(3)
            if not _looks_basic_secret(val, underscore_sep=(sep == "_")):
                return m.group(0)
            return scheme + sep + _RED

        text = _PROSE_BASIC_RE.sub(_repl_basic, text)

    if any(k in low for k in _PROSE_FAST_KEYWORDS):
        text = _PROSE_TOK_RE.sub(_repl_tok, text)
    return text


def _collapse_redacted_brackets(text: str) -> str:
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


def _scrub_literal_secrets(text: str, secret_values: Sequence[str]) -> str:
    for secret in secret_values:
        if not secret or len(secret) < 4:
            continue
        enc1 = urllib.parse.quote(secret, safe="")
        enc2 = urllib.parse.quote(enc1, safe="")
        for variant in (enc2, enc1, secret):
            if variant and variant in text:
                text = text.replace(variant, _RED)
    return text


def sanitize_diagnostic(text: object, *, secret_values: Sequence[str] = ()) -> str:
    """O(N), idempotent sanitizer for untrusted HTTP error/log/exception text."""
    if isinstance(text, (bytes, bytearray)):
        s = text.decode("utf-8", "replace")
    elif isinstance(text, str):
        s = text
    else:
        s = str(text)
    if not s:
        return ""
    if secret_values:
        s = _scrub_literal_secrets(s, secret_values)
    s = _strip_terminal_and_controls(s, keep_nt=True)
    if _PEM_BEGIN in s:
        s = _redact_pem_blocks(s)
    lp = s.lower()
    if _PPK_HEADER in s or (
        ("lines:" in lp and ("private-" in lp or "public-" in lp)) or "private-mac:" in lp or "private-hash:" in lp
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
    s = _redact_encoded_kv_and_headers(s)
    s = _redact_kv(s)
    s = _redact_prose(s)
    if not _ASCII_PRINT_ONLY_RE.match(s):
        s = _strip_terminal_and_controls(s, keep_nt=False)
    if "REDACTED" in s:
        if "[[" in s:
            s = _collapse_redacted_brackets(s)
        if "@" in s or "%40" in s.lower() or "%2540" in s.lower():
            s = _redact_red_at_bare(s)
    return s


# ---------------------------------------------------------------------------
# Environment, URL, repository, SHA, run number, keep count, and metadata validation
# ---------------------------------------------------------------------------

_REPO_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_SHA_RE = re.compile(r"\A(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_TOKEN_RE = re.compile(r"\A[!-~]+\Z")
_SAFE_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]*\Z")


def _require_env(env: Mapping[str, str], name: str) -> str:
    if name not in env:
        raise _ValidationError(f"missing required environment variable {name}")
    val = env[name]
    if not isinstance(val, str):
        raise _ValidationError(f"invalid type for environment variable {name}")
    return val


def validate_token(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise _ValidationError("FORGEJO_TOKEN must be a non-empty string")
    if len(raw) > MAX_TOKEN_LEN:
        raise _ValidationError("FORGEJO_TOKEN exceeds maximum length")
    if _has_bad_text_chars(raw) or not _TOKEN_RE.match(raw):
        raise _ValidationError("FORGEJO_TOKEN contains invalid or control characters")
    return raw


def validate_server_url(raw: str) -> tuple[str, tuple[str, str, int]]:
    if not isinstance(raw, str) or not raw:
        raise _ValidationError("GITHUB_SERVER_URL must be a non-empty string")
    if len(raw) > MAX_URL_LEN or len(raw.encode("utf-8")) > MAX_URL_LEN:
        raise _ValidationError("GITHUB_SERVER_URL exceeds maximum length")
    if _has_bad_text_chars(raw) or any(ch.isspace() for ch in raw) or "\\" in raw:
        raise _ValidationError("GITHUB_SERVER_URL contains forbidden characters")
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
        hostname = parsed.hostname
    except ValueError as exc:
        raise _ValidationError(f"GITHUB_SERVER_URL is malformed: {sanitize_diagnostic(exc)}") from exc
    if parsed.scheme.lower() != "https":
        raise _ValidationError("GITHUB_SERVER_URL must use https scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or "%" in parsed.netloc:
        raise _ValidationError("GITHUB_SERVER_URL must not contain credentials or percent-encoding in authority")
    if not hostname or _has_bad_text_chars(hostname):
        raise _ValidationError("GITHUB_SERVER_URL must include a valid host")
    if parsed.query or parsed.fragment:
        raise _ValidationError("GITHUB_SERVER_URL must not contain a query string or fragment")
    if port is not None and not (1 <= port <= 65535):
        raise _ValidationError("GITHUB_SERVER_URL port out of range")
    clean_path = parsed.path.rstrip("/")
    if clean_path:
        if "//" in clean_path or ";" in clean_path or "%" in clean_path:
            raise _ValidationError("GITHUB_SERVER_URL path contains forbidden characters")
        if any(seg in (".", "..") for seg in clean_path.split("/")):
            raise _ValidationError("GITHUB_SERVER_URL path must not contain traversal segments")
    eff_port = 443 if port is None else port
    host_lower = hostname.lower()
    host_out = f"[{host_lower}]" if ":" in host_lower else host_lower
    netloc_out = f"{host_out}:{port}" if port is not None else host_out
    normalized = f"https://{netloc_out}{clean_path}"
    return normalized, ("https", host_lower, eff_port)


def validate_repository(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise _ValidationError("GITHUB_REPOSITORY must be a non-empty string")
    if len(raw) > MAX_REPO_LEN or _has_bad_text_chars(raw) or not _REPO_RE.match(raw):
        raise _ValidationError("GITHUB_REPOSITORY must match owner/repo")
    owner, repo = raw.split("/", 1)
    if ".." in owner or ".." in repo or owner in (".", "..") or repo in (".", ".."):
        raise _ValidationError("GITHUB_REPOSITORY must not contain path traversal segments")
    return raw


def validate_sha(raw: str) -> str:
    if not isinstance(raw, str) or not _SHA_RE.match(raw):
        raise _ValidationError("GITHUB_SHA must be a 40- or 64-character hex digest")
    return raw


def validate_run_number(raw: str) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_RUN_NUMBER_DIGITS or not _DIGITS_RE.match(raw):
        raise _ValidationError("GITHUB_RUN_NUMBER must be a positive ASCII integer")
    value = int(raw)
    if value <= 0:
        raise _ValidationError("GITHUB_RUN_NUMBER must be a positive integer")
    return str(value)


def validate_keep_releases(raw: str | None) -> int:
    if raw is None:
        return DEFAULT_KEEP_RELEASES
    if not isinstance(raw, str) or not raw or len(raw) > 6 or not _DIGITS_RE.match(raw):
        raise _ValidationError("AGENT_KEEP_RELEASES must be a bounded positive ASCII integer")
    value = int(raw)
    if value < 1 or value > MAX_KEEP_RELEASES:
        raise _ValidationError(f"AGENT_KEEP_RELEASES must be between 1 and {MAX_KEEP_RELEASES}")
    return value


def validate_safe_filename(name: str, label: str = "filename") -> str:
    if not isinstance(name, str) or not name or len(name) > MAX_FILENAME_LEN:
        raise _ValidationError(f"{label} must be a non-empty string up to {MAX_FILENAME_LEN} characters")
    if _has_bad_text_chars(name) or "/" in name or "\\" in name or ".." in name or name in (".", ".."):
        raise _ValidationError(f"{label} must be a safe leaf filename")
    if not _SAFE_SEGMENT_RE.match(name):
        raise _ValidationError(f"{label} contains forbidden characters")
    return name


def validate_version(raw: object) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_VERSION_LEN:
        raise _ValidationError("versionName must be a non-empty string")
    if _has_bad_text_chars(raw) or ".." in raw or not _SAFE_SEGMENT_RE.match(raw):
        raise _ValidationError("versionName contains forbidden characters")
    return raw


def validate_positive_int(raw: object, label: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        raise _ValidationError(f"{label} must be a positive integer")
    return raw


def load_config(env: Mapping[str, str] | None = None) -> Config:
    source = os.environ if env is None else env
    server, origin = validate_server_url(_require_env(source, "GITHUB_SERVER_URL"))
    repo = validate_repository(_require_env(source, "GITHUB_REPOSITORY"))
    sha = validate_sha(_require_env(source, "GITHUB_SHA"))
    run_number = validate_run_number(_require_env(source, "GITHUB_RUN_NUMBER"))
    token = validate_token(_require_env(source, "FORGEJO_TOKEN"))
    keep_raw = source.get("AGENT_KEEP_RELEASES")
    keep = validate_keep_releases(keep_raw)
    api = f"{server}/api/v1/repos/{repo}"
    return Config(
        server=server,
        repo=repo,
        sha=sha,
        run_number=run_number,
        token=token,
        keep_releases=keep,
        api=api,
        origin=origin,
    )


# ---------------------------------------------------------------------------
# Strict iterative JSON parsing
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise _StrictJsonError(f"forbidden JSON constant: {token}")


def _parse_json_int(token: str) -> int:
    digits = token.lstrip("+-")
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise _StrictJsonError("JSON integer exceeds digit limit")
    return int(token)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _StrictJsonError("duplicate JSON object key")
        result[key] = value
    return result


def _check_json_raw_depth(text: str, max_depth: int) -> None:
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
                raise _StrictJsonError(f"JSON nesting exceeds maximum depth {max_depth}")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise _StrictJsonError("unbalanced JSON closing delimiter")


def _validate_json_tree_iterative(data: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(data, 1 if isinstance(data, (dict, list)) else 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise _StrictJsonError(f"JSON nesting exceeds maximum depth {max_depth}")
        if isinstance(node, float):
            if not math.isfinite(node):
                raise _StrictJsonError("JSON contains non-finite float")
        elif isinstance(node, dict):
            for k, v in node.items():
                if not isinstance(k, str):
                    raise _StrictJsonError("JSON object key must be a string")
                child_depth = depth + 1 if isinstance(v, (dict, list)) else depth
                stack.append((v, child_depth))
        elif isinstance(node, list):
            for item in node:
                child_depth = depth + 1 if isinstance(item, (dict, list)) else depth
                stack.append((item, child_depth))


def parse_json_strict(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    require_type: type[Any] | tuple[type[Any], ...] | None = None,
) -> Any:
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise _StrictJsonError(f"JSON payload exceeds {max_bytes} bytes")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _StrictJsonError("JSON payload is not valid UTF-8") from exc
    elif isinstance(raw, str):
        if len(raw.encode("utf-8")) > max_bytes:
            raise _StrictJsonError(f"JSON payload exceeds {max_bytes} bytes")
        text = raw
    else:
        raise _StrictJsonError("JSON payload must be bytes or str")
    _check_json_raw_depth(text, max_depth)
    try:
        data = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_int=_parse_json_int,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except _StrictJsonError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise _StrictJsonError(f"invalid JSON: {sanitize_diagnostic(exc)}") from exc
    _validate_json_tree_iterative(data, max_depth)
    if require_type is not None and not isinstance(data, require_type):
        raise _StrictJsonError("unexpected JSON container shape")
    return data


# ---------------------------------------------------------------------------
# Hardened POSIX file I/O and single-pass SHA-256 hashing
# ---------------------------------------------------------------------------


def _open_regular_nofollow(path: pathlib.Path) -> tuple[int, int, os.stat_result]:
    path_str = str(path)
    if not path_str or _has_bad_text_chars(path_str):
        raise _ValidationError("invalid file path")
    parent = str(path.parent) or "."
    leaf = path.name
    if not leaf or leaf in (".", ".."):
        raise _ValidationError("file path must name a leaf entry")
    dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        fd = os.open(leaf, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
    except BaseException:
        os.close(dir_fd)
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _ValidationError("target path is not a regular file")
        return dir_fd, fd, st
    except BaseException:
        os.close(fd)
        os.close(dir_fd)
        raise


def _read_regular_bounded(path: pathlib.Path, max_bytes: int, *, compute_sha256: bool = False) -> tuple[bytes, str]:
    dir_fd, fd, st = _open_regular_nofollow(path)
    try:
        if st.st_size > max_bytes:
            raise _ValidationError(f"file exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        hasher = hashlib.sha256() if compute_sha256 else None
        total = 0
        while True:
            to_read = min(READ_CHUNK_BYTES, max_bytes + 1 - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _ValidationError(f"file exceeds {max_bytes} bytes")
            chunks.append(chunk)
            if hasher is not None:
                hasher.update(chunk)
        return b"".join(chunks), hasher.hexdigest() if hasher is not None else ""
    finally:
        os.close(fd)
        os.close(dir_fd)


def read_metadata(out_dir: pathlib.Path) -> tuple[str, int, str]:
    raw, _ = _read_regular_bounded(out_dir / "output-metadata.json", MAX_METADATA_BYTES)
    meta = parse_json_strict(raw, max_bytes=MAX_METADATA_BYTES, require_type=dict)
    elements = meta.get("elements")
    if not isinstance(elements, list) or not elements:
        raise _ValidationError("output-metadata.json elements must be a non-empty list")
    element = elements[0]
    if not isinstance(element, dict):
        raise _ValidationError("output-metadata.json elements[0] must be an object")
    version = validate_version(element.get("versionName"))
    code = validate_positive_int(element.get("versionCode"), "versionCode")
    output_file = validate_safe_filename(element.get("outputFile", ""), "outputFile")
    return version, code, output_file


# ---------------------------------------------------------------------------
# TLS, safe redirect handler, bounded HTTP reads, and Forgejo API calls
# ---------------------------------------------------------------------------


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, expected_origin: tuple[str, str, int], max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._expected_origin = expected_origin
        self._max_redirects = max_redirects
        self._count = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._count += 1
        if self._count > self._max_redirects:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                "too many redirects",
                headers,
                fp,
            )
        if (
            not isinstance(newurl, str)
            or not newurl
            or _has_bad_text_chars(newurl)
            or any(ch.isspace() for ch in newurl)
        ):
            raise urllib.error.HTTPError(req.full_url, code, "invalid redirect location", headers, fp)
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            parsed = urllib.parse.urlsplit(resolved)
            port = parsed.port
            hostname = parsed.hostname
        except ValueError as exc:
            raise urllib.error.HTTPError(req.full_url, code, "malformed redirect location", headers, fp) from exc
        dest_scheme = parsed.scheme.lower()
        if dest_scheme != "https" or not hostname:
            raise urllib.error.HTTPError(req.full_url, code, "refusing non-https redirect", headers, fp)
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise urllib.error.HTTPError(req.full_url, code, "refusing redirect with credentials", headers, fp)
        dest_origin = (dest_scheme, hostname.lower(), 443 if port is None else port)
        if dest_origin != self._expected_origin:
            raise urllib.error.HTTPError(req.full_url, code, "refusing cross-origin redirect", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _build_opener(expected_origin: tuple[str, str, int]) -> urllib.request.OpenerDirector:
    ssl_ctx = _build_ssl_context()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _SafeRedirectHandler(expected_origin),
    )


def _read_response_bounded(resp: Any, max_bytes: int) -> bytes:
    headers = getattr(resp, "headers", None)
    if headers is not None:
        raw_len = headers.get("Content-Length")
        if isinstance(raw_len, str) and raw_len.strip().isdigit():
            if int(raw_len.strip()) > max_bytes:
                raise _ValidationError(f"response exceeds {max_bytes} bytes")
    chunks: list[bytes] = []
    total = 0
    while True:
        to_read = min(READ_CHUNK_BYTES, max_bytes + 1 - total)
        chunk = resp.read(to_read)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise _ValidationError("HTTP response body must be bytes")
        total += len(chunk)
        if total > max_bytes:
            raise _ValidationError(f"response exceeds {max_bytes} bytes")
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def _diag(text: object, token: str = "") -> str:
    secrets = (token,) if token else ()
    return sanitize_diagnostic(text, secret_values=secrets)[:MAX_DIAG_CHARS]


def _validate_api_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or _has_bad_text_chars(path):
        raise _ValidationError("API path must start with '/' and contain no control characters")
    return path


def call(
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    data: bytes | None = None,
    content_type: str | None = None,
    missing_ok: bool = False,
    *,
    config: Config,
    opener: urllib.request.OpenerDirector | None = None,
) -> Any:
    if (
        not isinstance(method, str)
        or not method
        or not method.isascii()
        or not method.isalpha()
        or not method.isupper()
    ):
        raise _ValidationError("HTTP method must be uppercase ASCII letters")
    if content_type is not None and (not isinstance(content_type, str) or _has_bad_text_chars(content_type)):
        raise _ValidationError("Content-Type header contains forbidden characters")
    _validate_api_path(path)
    full_url = config.api + path
    parsed = urllib.parse.urlsplit(full_url)
    if parsed.scheme.lower() != "https" or parsed.username is not None or parsed.password is not None:
        raise _ValidationError("refusing unsafe API request URL")
    headers = {"Authorization": f"token {config.token}", "Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        content_type = "application/json"
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(full_url, data=data, method=method, headers=headers)
    active_opener = _build_opener(config.origin) if opener is None else opener
    try:
        with active_opener.open(req, timeout=HTTP_TIMEOUT_SEC) as resp:
            payload = _read_response_bounded(resp, MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        try:
            if missing_ok and exc.code == 404:
                return None
            try:
                err_bytes = _read_response_bounded(exc, MAX_ERROR_BODY_BYTES)
            except (OSError, ValueError, http.client.HTTPException):
                err_bytes = b""
            err_text = _diag(err_bytes.decode("utf-8", "replace"), config.token)
            sys.exit(
                f"agent_release: {_diag(method, config.token)} {_diag(path, config.token)}: HTTP {exc.code}: {err_text}"
            )
        finally:
            exc.close()
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError, http.client.HTTPException, ValueError) as exc:
        sys.exit(
            f"agent_release: {_diag(method, config.token)} {_diag(path, config.token)}: {_diag(exc, config.token)}"
        )
    if not payload.strip():
        return None
    try:
        return parse_json_strict(payload, max_bytes=MAX_RESPONSE_BYTES, require_type=(dict, list))
    except _StrictJsonError as exc:
        sys.exit(
            f"agent_release: {_diag(method, config.token)} {_diag(path, config.token)}: {_diag(exc, config.token)}"
        )


def upload(release_id: int, name: str, content: bytes, *, config: Config) -> None:
    valid_id = validate_positive_int(release_id, "release id")
    valid_name = validate_safe_filename(name, "asset name")
    boundary = uuid.uuid4().hex
    data = (
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="attachment"; filename="{valid_name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        + content
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )
    query = urllib.parse.urlencode({"name": valid_name})
    call(
        "POST",
        f"/releases/{valid_id}/assets?{query}",
        data=data,
        content_type=f"multipart/form-data; boundary={boundary}",
        config=config,
    )


def prune(keep: int, *, config: Config) -> None:
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1 or keep > MAX_KEEP_RELEASES:
        raise _ValidationError(f"keep count must be between 1 and {MAX_KEEP_RELEASES}")
    releases: list[dict[str, Any]] = []
    page = 1
    while True:
        if page > MAX_RELEASE_PAGES:
            sys.exit(f"agent_release: release pagination exceeded {MAX_RELEASE_PAGES} pages")
        batch = call("GET", f"/releases?limit=50&page={page}", config=config)
        if batch is None:
            break
        if not isinstance(batch, list):
            sys.exit("agent_release: GET /releases returned non-list JSON")
        for item in batch:
            if not isinstance(item, dict):
                sys.exit("agent_release: GET /releases returned non-object entry")
            tag_name = item.get("tag_name")
            if not isinstance(tag_name, str) or _has_bad_text_chars(tag_name):
                sys.exit("agent_release: GET /releases entry missing valid tag_name")
            releases.append(item)
        if len(batch) < 50:
            break
        page += 1
    ours = sorted(
        (r for r in releases if r["tag_name"].startswith(PREFIX)),
        key=lambda r: str(r.get("created_at", "")),
        reverse=True,
    )
    for rel in ours[keep:]:
        tag_name = rel["tag_name"]
        rel_id = validate_positive_int(rel.get("id"), "release id")
        print(f"pruning {_diag(tag_name, config.token)}")
        call("DELETE", f"/releases/{rel_id}", config=config)
        call("DELETE", f"/tags/{urllib.parse.quote(tag_name, safe='')}", config=config)


def _run(config: Config, out_dir: pathlib.Path) -> None:
    version, code, output_file = read_metadata(out_dir)
    apk_path = out_dir / output_file
    if "unsigned" not in apk_path.name:
        sys.exit(f"agent_release: {_diag(apk_path.name, config.token)} is signed; CI must not hold the release key")
    sha8 = config.sha[:8]
    tag = f"{PREFIX}{version}-{sha8}"
    name = f"stayturgid-agent-{version}-{sha8}-release-unsigned.apk"
    # A workflow_dispatch rerun of an already released commit has nothing new to publish.
    existing = call("GET", f"/releases/tags/{urllib.parse.quote(tag, safe='')}", missing_ok=True, config=config)
    if existing is not None:
        if not isinstance(existing, dict):
            sys.exit("agent_release: existing release response must be a JSON object")
        html_url = existing.get("html_url", "")
        if not isinstance(html_url, str):
            sys.exit("agent_release: existing release html_url must be a string")
        print(f"{_diag(tag, config.token)} already released: {_diag(html_url, config.token)}")
        return
    apk, digest = _read_regular_bounded(apk_path, MAX_APK_BYTES, compute_sha256=True)
    run_url = f"{config.server}/{config.repo}/actions/runs/{config.run_number}"
    body = "\n".join(
        [
            f"stayturgid-agent {version} (versionCode {code}), unsigned release build of {config.sha}.",
            "",
            f"Build: {run_url}",
            f"Unsigned APK SHA-256: `{digest}`",
            "",
            "Sign on the Mac with the release key (apksigner), then publish the signed APK as the",
            "GitHub release agent-v<version> that bootstrap_apks pins.",
        ]
    )
    release = call(
        "POST",
        "/releases",
        body={
            "tag_name": tag,
            "target_commitish": config.sha,
            "name": f"stayturgid-agent {version} ({sha8}, unsigned)",
            "body": body,
            "draft": False,
            "prerelease": True,
        },
        config=config,
    )
    if not isinstance(release, dict):
        sys.exit("agent_release: POST /releases did not return a JSON object")
    release_id = validate_positive_int(release.get("id"), "release id")
    upload(release_id, name, apk, config=config)
    upload(release_id, name + ".sha256", f"{digest}  {name}\n".encode("utf-8"), config=config)
    html_url = release.get("html_url", "")
    if not isinstance(html_url, str):
        sys.exit("agent_release: POST /releases html_url must be a string")
    print(f"released {_diag(tag, config.token)}: {_diag(html_url, config.token)}")
    prune(config.keep_releases, config=config)


def main(argv: Sequence[str] | None = None) -> None:
    try:
        args = sys.argv[1:] if argv is None else list(argv)
        if args:
            sys.exit("agent_release: unexpected command-line arguments")
        config = load_config()
        _run(config, OUT)
    except KeyboardInterrupt:
        sys.exit(EXIT_KEYBOARD_INTERRUPT)
    except (_ValidationError, _StrictJsonError, OSError) as exc:
        token = os.environ.get("FORGEJO_TOKEN", "")
        sys.exit(f"agent_release: {_diag(exc, token)}")


if __name__ == "__main__":
    main()
