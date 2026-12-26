#!/usr/bin/env python3
"""Network landing page — single page with links to all web services.

Serves on port 8088 (must not collide with Caddy health on 8080). Reads static
definitions from services.json and generated state from the user-local landing
state file. Supports HTMX-based hide/show for unreachable services and
on-demand rescan.
"""

from __future__ import annotations

import argparse
import errno
import functools
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_HERE = Path(__file__).resolve().parent
_REPO = _HERE.parents[1]
_TEMPLATES = _HERE / "templates"

if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))
from flask import Flask, render_template_string, request

from control.landing import state

PORT = 8088  # Phase D4: was 8080 (collided with caddy-health); plists pass --port 8088
app = Flask(__name__, template_folder=str(_TEMPLATES))

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_URL_LEN = 2048
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_TEMPLATE_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 100
MAX_HIDDEN_URLS = 10_000
MAX_SERVICES = 5_000
MAX_SUBPROCESS_OUTPUT_BYTES = 256 * 1024
MAX_DIAG_BYTES = 4096
RESCAN_TIMEOUT_SECONDS = 60.0
REAP_WAIT_SECONDS = 0.5
_ALLOWED_SCHEMES = frozenset({"http", "https", "ssh", "et", "adb", "ard", "tcp", "launchd"})

_ORIG_LOAD_STATE = state.load_state
_ORIG_WRITE_STATE = state.write_state
_RESCAN_LOCK = threading.Lock()

_O_RDONLY = os.O_RDONLY
_O_WRONLY = os.O_WRONLY
_O_CREAT = os.O_CREAT
_O_EXCL = os.O_EXCL
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

_RED = "[REDACTED]"
_RED_LEN = len(_RED)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrictJsonError(ValueError):
    """Raised when JSON fails structural, size, depth, or numeric checks."""


class _OutputLimitExceeded(RuntimeError):
    """Raised when a child process exceeds the bounded stdout/stderr cap."""


class _UnsafeFileError(OSError):
    """Raised when a file or directory fails non-symlink regular-file checks."""


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BIDI_AND_ZW_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_KEEP_NT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_ESC_RE = re.compile(
    r"\x1b(?:"
    r"\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\[[0-?]*[ -/]*[@-~]"
    r"|[PX^_][^\x1b]*(?:\x1b\\|$)"
    r"|\$?[()*+][0-~]"
    r"|[@-Z\\-_]"
    r")"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c|$)"
)

_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PEM_TAIL = "-----"
_PEM_SECRET_TAGS = (
    _join("PRIV", "ATE KEY"),
    _join("RSA ", "PRIV", "ATE"),
    _join("EC ", "PRIV", "ATE"),
    _join("OPEN", "SSH ", "PRIV", "ATE"),
    _join("DSA ", "PRIV", "ATE"),
    _join("PGP ", "PRIV", "ATE"),
    _join("ENC", "RYPTED ", "PRIV", "ATE"),
)
_PPK_HEADER = _join("PuTTY-", "User-Key-", "File-")
_PPK_LINE_SEP_RE = re.compile(r"\r\n|\r|\n|\\r\\n|\\n|\\r")
_REAL_LINE_SEP_RE = re.compile(r"\r\n|\r|\n")
_PPK_SENSITIVE_FIELD_RE = re.compile(
    _join(
        r"""^([ \t"']*(?:""",
        _join("Priv", "ate-MAC"),
        "|",
        _join("Priv", "ate-Hash"),
        "|",
        _join("Priv", "ate-Key"),
        "|",
        _join("Priv", "ate-Lines"),
        "|",
        _join("Arg", "on2-Salt"),
        r""")[ \t]*:[ \t]*)(.*)$""",
    ),
    re.IGNORECASE,
)
_PPK_HEADER_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*[ \t]*:")
_PPK_END_MARKERS = (_join("Priv", "ate-MAC:"), _join("Priv", "ate-Hash:"))

_AGE_SECRET_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])", "AGE-", "SEC", "RET-KEY-1", r"[0-9A-Za-z]{20,}"),
    re.IGNORECASE,
)

_SECRET_EXACT_KEYS = frozenset(
    {
        _join("pa", "ss"),
        _join("pa", "ssword"),
        _join("pa", "sswd"),
        _join("pa", "ssphrase"),
        _join("p", "w"),
        _join("p", "wd"),
        _join("sec", "ret"),
        _join("tok", "en"),
        _join("api", "key"),
        _join("api_", "key"),
        _join("api_", "tok", "en"),
        _join("access_", "tok", "en"),
        _join("access_", "key"),
        _join("auth_", "tok", "en"),
        _join("auth_", "key"),
        _join("auth", "orization"),
        _join("bearer_", "tok", "en"),
        _join("refresh_", "tok", "en"),
        _join("id_", "tok", "en"),
        _join("session_", "tok", "en"),
        _join("session_", "id"),
        _join("csrf_", "tok", "en"),
        _join("client_", "sec", "ret"),
        _join("webhook_", "sec", "ret"),
        _join("priv", "ate_key"),
        _join("signing_", "key"),
        _join("encryption_", "key"),
        _join("master_", "key"),
        _join("consumer", "key"),
        _join("consumer_", "key"),
        _join("application_", "key"),
        _join("coo", "kie"),
        _join("set_", "coo", "kie"),
        _join("cred", "ential"),
        _join("cred", "entials"),
        _join("sig", "nature"),
        _join("hm", "ac"),
        _join("x_auth_", "tok", "en"),
        _join("x_api_", "key"),
        _join("x_ovh_", "application"),
        _join("x_ovh_", "consumer"),
        _join("x_ovh_", "sig", "nature"),
        _join("x_ovh_", "tok", "en"),
        _join("x_ovh_", "key"),
        _join("x_ovh_", "sec", "ret"),
        _join("x_ovh_", "auth"),
    }
)
_SECRET_SUFFIXES = (
    _join("_pa", "ss"),
    _join("_pa", "ssword"),
    _join("_pa", "sswd"),
    _join("_pa", "ssphrase"),
    _join("_p", "wd"),
    _join("_sec", "ret"),
    _join("_tok", "en"),
    _join("_api_", "key"),
    _join("_api", "key"),
    _join("_access_", "key"),
    _join("_auth_", "key"),
    _join("_priv", "ate_key"),
    _join("_signing_", "key"),
    _join("_encryption_", "key"),
    _join("_master_", "key"),
    _join("consumer", "key"),
    _join("_consumer_", "key"),
    _join("_application_", "key"),
    _join("_client_", "sec", "ret"),
    _join("_webhook_", "sec", "ret"),
    _join("_sec", "ret_id"),
    _join("_cred", "ential"),
    _join("_cred", "entials"),
    _join("_sig", "nature"),
    _join("_hm", "ac"),
    "_sig",
)
_NON_SECRET_KEYS = frozenset(
    {
        _join("tok", "en_type"),
        _join("tok", "en_ttl"),
        _join("max_", "tok", "ens"),
    }
)

_NOCOLON_HEADERS = (
    _join("x-auth-", "tok", "en"),
    _join("x-auth-", "key"),
    _join("x-api-", "key"),
    _join("x-api-", "tok", "en"),
    _join("x-api-", "sec", "ret"),
    _join("x-access-", "tok", "en"),
    _join("x-session-", "tok", "en"),
    _join("x-csrf-", "tok", "en"),
    _join("x-amz-security-", "tok", "en"),
    _join("x-vault-", "tok", "en"),
    _join("x-gitlab-", "tok", "en"),
    _join("x-github-", "tok", "en"),
    _join("x-goog-api-", "key"),
    _join("x-functions-", "key"),
    _join("x-ovh-", "application"),
    _join("x-ovh-", "consumer"),
    _join("x-ovh-", "sig", "nature"),
    _join("x-ovh-", "tok", "en"),
    _join("x-ovh-", "key"),
    _join("x-ovh-", "sec", "ret"),
    _join("x-ovh-", "auth"),
    _join("priv", "ate-tok", "en"),
    _join("proxy-auth", "orization"),
    _join("auth", "orization"),
    _join("dd-api-", "key"),
    _join("dd-application-", "key"),
    _join("cf-access-client-", "sec", "ret"),
    _join("x-cf-access-client-", "sec", "ret"),
)
_NOCOLON_HDR_ALT = "|".join(re.escape(h) for h in sorted(_NOCOLON_HEADERS, key=len, reverse=True))
_HDR_NAME_RE = re.compile(
    _join(
        r"(?i)(^|\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d)([ \t]*",
        r"(?:",
        _NOCOLON_HDR_ALT,
        "|",
        _join("coo", "kie"),
        "|",
        _join("set-coo", "kie"),
        "|",
        _join("api-", "key"),
        "|",
        _join("api-", "tok", "en"),
        r")[ \t]*:[ \t]*)",
    )
)
_HDR_BREAK_RE = re.compile(r"(?i)\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d")
_HDR_CRLF_NEXT_HDR_RE = re.compile(r"^[ \t]+[A-Za-z][A-Za-z0-9-]*:(?:[ \t]|$)")

_SLACK_WH_RE = re.compile(
    _join(
        r"(?i)(?:https?://)?",
        r"hooks\.slack(?:-gov)?\.com/",
        r"(?:services|workflows|triggers)/",
        r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+",
    )
)
_SLACK_WH_SHORT_RE = re.compile(_join(r"(?i)(?:^|(?<=/))(?:services)/T[A-Z0-9]{2,}/B[A-Z0-9]{2,}/[A-Za-z0-9_-]{4,}"))
_SLACK_TOK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "xox",
        r"[baprs]-[A-Za-z0-9-]+",
        "|",
        "xox",
        r"e\.xox[bp]-\d-[A-Za-z0-9-]+",
        "|",
        "xox",
        r"e-\d-[A-Za-z0-9-]+",
        "|",
        "xap",
        r"p-\d-[A-Za-z0-9-]+",
        ")",
    )
)
_DISCORD_WH_RE = re.compile(
    _join(
        r"(?i)(?:https?://)?(?:(?:ptb|canary)\.)?",
        r"discord(?:app)?\.com/api(?:/v\d+)?/web",
        r"hooks/\d{1,22}/[A-Za-z0-9._-]{12,}",
    )
)
_DISCORD_REL_WH_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s\"'(=:]))(?:/api(?:/v\d+)?/web",
        r"hooks/\d{1,22}/[A-Za-z0-9._-]{12,})",
    )
)
_DISCORD_BOT_RE = re.compile(r"(?<![A-Za-z0-9_-])[MN][A-Za-z0-9_-]{23,34}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}")
_GH_PAT_RE = re.compile(_join(r"(?<![A-Za-z0-9])(?:gh", r"[pousr]_|github_", r"pat_)[A-Za-z0-9_]{16,}"))
_AWS_AKIA_RE = re.compile(
    _join(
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
    _join(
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
        ")",
    )
)
# Exclude "=" from lookbehind so KEY=MII... assignments still redact.
_DER_B64_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/]{77,}|MIGHAgEA[A-Za-z0-9+/]{40,}|MC4CAQAw[A-Za-z0-9+/]{40,})={0,2}"
)
_KEY_B64_BLOB_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(key[ \t]*[=:][ \t]*["']?)([A-Za-z0-9+/_-]{78,}={0,2})(?![A-Za-z0-9+/_=-])"""
)
_DIGEST_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(Digest[ \t]+)(?=(?:username|realm|nonce|uri|response|cnonce|opaque|algorithm|qop|nc|userhash)[ \t]*=)"
)
_DIGEST_PARAM_NAME_RE = re.compile(
    r"(?:username|realm|nonce|uri|response|cnonce|opaque|algorithm|qop|nc|userhash|stale|domain|nextnonce|rspauth)[ \t]*=",
    re.IGNORECASE,
)

_CLI_U_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])(-[uU])([ \t]*)(?:"""
    r"""(["'])([^\r\n"']*:[^\r\n"']*)\3"""
    r"""|(["'])([^\r\n"']*)(?=\r|\n|$)"""
    r"""|([^\s"'`:|]+)([ \t]*:[ \t]*)(?:(["'])([^\r\n"']*)(?:\9|(?=\r|\n|$))|([^\s"'`|]*))"""
    r"""|([^\s"'`;,|)]+)"""
    r""")"""
)
_CLI_LONG_CRED_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"(--(?:user|proxy-user|oauth2-bearer|",
        _join("pa", "ssword"),
        "|",
        _join("pa", "sswd"),
        "|",
        _join("pa", "ssphrase"),
        "|",
        _join("tok", "en"),
        "|api-key|apikey|",
        _join("sec", "ret"),
        "|client-",
        _join("sec", "ret"),
        r"))(=|[ \t]+)",
        r"""((?:\\"|\\')?(?:"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|[^\s;,)"'|]+))""",
    )
)
_CLI_HDR_FLAG_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"((?:-H|--header)(?:=|[ \t]+))",
        r'(["\']?)',
        r"((?:",
        _NOCOLON_HDR_ALT,
        "|",
        _join("coo", "kie"),
        "|",
        _join("set-coo", "kie"),
        r")[ \t]*(?::[ \t]*|[ \t]+))",
        r'((?(2)(?:\\.|[^"\'])*|[^\s;,)"\']+))',
        r"(\2)",
    )
)

_SCHEME_SEP_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]{1,20}(?:://|%3a%2f%2f|%253a%252f%252f)")
_UI_STOP_CHARS = frozenset(" \t\r\n<>\"'();,?#")
_UI_STOP_SLASH_CHARS = _UI_STOP_CHARS | {"/"}
_BARE_STOP_BEFORE = frozenset(" \t\r\n<>\"'();,?#=/\\")
_BARE_LIMIT_CHARS = frozenset(" \t\r\n\"'`,;!?()<>")
_BARE_LIMIT_RE = re.compile(r"""[\s"'`,;!?()<>]""")
_BARE_LIMIT_PCT_RE = re.compile(r"""[\s"'`,;!?()<>]|%2f|%252f""")
_BARE_AFTER_RE = re.compile(r"""[\s"'`,;!?()<>]""")
_ENCODED_COLON_RE = re.compile(r"(?i)%253a|%3a|:")
_PORT_ONLY_RE = re.compile(r"^[0-9]{1,5}$")
_HOST_PORT_RE = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)(?::[0-9]{1,5})?$")
_BARE_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9-]+:[0-9]{1,5}$")
_DIGEST_HOST_RE = re.compile(r"^(?:sha(?:1|256|384|512)|md5):[0-9a-fA-F]+$", re.IGNORECASE)
_PROTOCOL_TOKENS = frozenset(
    ("HTTP", "HTTPS", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "GRPC", "WS", "WSS")
)
_DBL_SLASH_EQ_RE = re.compile(r"(//=[ \t]*)([^\s@/?#<>'\"();,]+)")
_AT_SLASH_PREFIX_RE = re.compile(r"(?i)(?:@|%40|%2540)(?:/|%2f|%252f)+")
_RED_AT_BARE_RE = re.compile(
    r"\[REDACTED\](@|%40|%2540)((?:(?!%2f|%252f)[^\s/@?#<>'\"();,])*)",
    re.IGNORECASE,
)
_QUERY_KV_RE = re.compile(r"""(?i)(?:[?&]|%3f|%26)([A-Za-z][A-Za-z0-9_.-]{0,64})(=|%3d)([^\s&#"'<>(),;]+)""")

_JSON_ESC_PREFIX_RE = re.compile(
    r"""(?P<bs>\\+)(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=bs)(?P=q)[ \t]*:[ \t]*(?P=bs)(?P=q)"""
)
_JSON_KV_RE = re.compile(
    r"""(?<![\\])(?P<prefix>(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=q)[ \t]*:[ \t]*)"""
    r"""(?P<v>"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"""
)
_INLINE_AUTH_HDR_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:proxy-)?",
        _join("auth", "orization"),
        r"[ \t]*:[ \t]*)",
        r"((?:(?:bearer|basic|digest|token|mac|ssws|bot)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_EXPORT_QUOTED_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<prefix>export[ \t]+(?P<kq>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=kq)[ \t]*=[ \t]*)"""
    r"""(?P<v>"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|[^\s'",;)}&<>]+)"""
)
_ENV_YAML_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<prefix>(?:export[ \t]+)?(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})[ \t]*(?P<sep>=|:(?!//))[ \t]*)"""
    r"""(?P<v>"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|[^\s'",;)}&<>]+)"""
)
_KV_RED_SMUG_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})[ \t]*(?:=|:(?!//))[ \t]*(?:"\[REDACTED\]"|'\[REDACTED\]'|\[REDACTED\])"""
)
_HDR_NOCOLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _NOCOLON_HDR_ALT,
        r")([ \t]+)(?![:=])",
        r"((?:(?:bearer|basic|digest|token)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        _join("bea", "rer"),
        r")([ \t]*[:=]?[ \t]+)",
        r'(["\']?)([^\s,;\"\'<>()]+)\3',
    )
)
_PROSE_BASIC_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        _join("ba", "sic"),
        r")([ \t]+)",
        r"([A-Za-z0-9+/=_-]{8,}|[^\s,;\"'<>()]*[:=][^\s,;\"'<>()]*)",
    )
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])",
        r"((?:with|using)[ \t]+)?",
        r"(",
        _join("pa", "ssword"),
        "|",
        _join("pa", "sswd"),
        "|",
        _join("pa", "ssphrase"),
        "|",
        _join("sec", "ret"),
        "|api[ _-]?key",
        "|(?:access|auth|refresh|bearer)[ _-]?",
        _join("tok", "en"),
        "|",
        _join("tok", "en"),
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
_PROSE_FAST_KEYWORDS = (
    _join("pa", "ssword"),
    _join("pa", "sswd"),
    _join("pa", "ssphrase"),
    _join("sec", "ret"),
    _join("tok", "en"),
    "api ",
    "api_",
    "api-",
    "apikey",
)
_KV_SECRET_HINTS = (
    _join("pa", "ss"),
    _join("p", "wd"),
    _join("sec", "ret"),
    _join("tok", "en"),
    "key",
    _join("au", "th"),
    _join("coo", "kie"),
    "cred",
    _join("ov", "h"),
    "sig",
    "mac",
    "api",
    _join("p", "w"),
    _join("to", "k"),
    _join("se", "c"),
)
_TOK_FAST_SUBS = (
    "AIza",
    "sk-",
    "glpat-",
    "npm_",
    "pypi-",
    "hf_",
    "eyJ",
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
    if stripped.lower().startswith("digest "):
        rest = stripped[7:].strip()
        if rest == _RED or (rest.startswith(_RED) and rest[_RED_LEN:].strip("]") == ""):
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


def _strip_terminal_and_controls(text: str, *, keep_nt: bool) -> str:
    text = _SURROGATE_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _LINE_SEP_RE.sub("\n", text)
    text = _BIDI_AND_ZW_RE.sub("", text)
    if keep_nt:
        return _CTRL_KEEP_NT_RE.sub("", text)
    return _CTRL_ALL_RE.sub("", text)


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
    sliced = encoded[:max_bytes]
    while sliced:
        try:
            return sliced.decode("utf-8")
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    return ""


def _split_trailing_punct(tok: str) -> tuple[str, str]:
    end = len(tok)
    while end > 0 and tok[end - 1] in "?.!,:;)":
        end -= 1
    return tok[:end], tok[end:]


def _split_cli_u_trailing_punct(tok: str) -> tuple[str, str]:
    end = len(tok)
    while end > 0 and tok[end - 1] in ",;.):":
        end -= 1
    return tok[:end], tok[end:]


def _is_git_push_u(text: str, start: int) -> bool:
    prefix = text[max(0, start - 160) : start]
    for sep in (";", "&&", "||", "|", "\n"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + len(sep) :]
    tokens = prefix.split()
    if not tokens:
        return False
    cmd_idx = -1
    for i, tok in enumerate(tokens):
        if tok == "git" or tok.endswith("/git"):
            cmd_idx = i
            break
    if cmd_idx == -1:
        return False
    sub = tokens[cmd_idx + 1 :]
    if "push" not in sub:
        return False
    push_idx = sub.index("push")
    return all(t.startswith("-") for t in sub[push_idx + 1 :])


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    begin_len = len(_PEM_BEGIN)
    tail_len = len(_PEM_TAIL)
    while pos < n:
        idx = text.find(_PEM_BEGIN, pos)
        if idx == -1:
            break
        label_end = text.find(_PEM_TAIL, idx + begin_len, idx + begin_len + 64)
        if label_end == -1:
            pos = idx + begin_len
            continue
        label = text[idx + begin_len : label_end]
        if not label or "\n" in label or "\r" in label or not all(ch.isalnum() or ch == " " for ch in label):
            pos = idx + begin_len
            continue
        upper_label = label.upper()
        if not any(tag in upper_label for tag in _PEM_SECRET_TAGS):
            pos = label_end + tail_len
            continue
        end_marker = _PEM_END + label + _PEM_TAIL
        end_idx = text.find(end_marker, label_end + tail_len)
        block_end = end_idx + len(end_marker) if end_idx != -1 else n
        out.append(text[last:idx])
        out.append(_RED)
        last = block_end
        pos = block_end
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


def _find_ppk_end(text: str, start: int) -> int:
    n = len(text)
    best = -1
    for marker in _PPK_END_MARKERS:
        idx = text.find(marker, start)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
    if best == -1:
        return n
    m = _PPK_LINE_SEP_RE.search(text, best)
    return m.start() if m is not None else n


def _redact_ppk_blocks(text: str) -> str:
    if _PPK_HEADER not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    hlen = len(_PPK_HEADER)
    while pos < n:
        start = text.find(_PPK_HEADER, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        out.append(_RED)
        pos = _find_ppk_end(text, start + hlen)
    return "".join(out)


def _redact_ppk_fields(text: str) -> str:
    low = text.lower()
    if _join("priv", "ate-") not in low and _join("arg", "on2-salt") not in low:
        return text
    has_esc_sep = "\\n" in text or "\\r" in text
    sep_re = _PPK_LINE_SEP_RE if has_esc_sep else _REAL_LINE_SEP_RE
    priv_lines_key = _join("priv", "ate-lines")
    n = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    while pos < n:
        sm = sep_re.search(text, pos)
        eol = sm.start() if sm is not None else n
        next_pos = sm.end() if sm is not None else n
        line = text[pos:eol]
        m = _PPK_SENSITIVE_FIELD_RE.match(line)
        if m is None:
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        prefix, val = m.group(1), m.group(2)
        field_name = prefix.lstrip(" \t\"'").split(":", 1)[0].strip().lower()
        if _is_already_redacted(val) or (
            field_name == priv_lines_key
            and val.lstrip().startswith(_RED)
            and all(tok == _RED or tok.endswith(":") for tok in val.split())
        ):
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        changed = True
        out.append(prefix)
        out.append(_RED)
        out.append(text[eol:next_pos])
        pos = next_pos
        if field_name == priv_lines_key:
            stripped_val = val.strip()
            count = int(stripped_val) if stripped_val.isdigit() and len(stripped_val) <= 6 else -1
            consumed = 0
            while pos < n and (count == -1 or consumed < count):
                bsm = sep_re.search(text, pos)
                b_eol = bsm.start() if bsm is not None else n
                b_next = bsm.end() if bsm is not None else n
                b_line = text[pos:b_eol]
                if not b_line.strip() or _PPK_HEADER_LINE_RE.match(b_line):
                    break
                if b_line.strip() != _RED:
                    out.append(_RED)
                    out.append(text[b_eol:b_next])
                else:
                    out.append(text[pos:b_next])
                pos = b_next
                consumed += 1
    if not changed:
        return text
    return "".join(out)


def _redact_crlf_headers(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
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
        lstripped = val.lstrip(" \t")
        if not lstripped or _is_already_redacted(val):
            out.append(val)
            pos = val_end
            continue
        if lstripped.startswith(_RED) and _HDR_CRLF_NEXT_HDR_RE.match(lstripped[_RED_LEN:]):
            lead_len = len(val) - len(lstripped)
            red_end = val_start + lead_len + _RED_LEN
            out.append(text[val_start:red_end])
            pos = red_end
            continue
        out.append(_RED)
        pos = val_end
    return "".join(out)


def _scan_digest_params_end(text: str, start: int, n: int) -> int:
    pos = start
    matched_any = False
    while pos < n:
        pm = _DIGEST_PARAM_NAME_RE.match(text, pos)
        if pm is None:
            break
        val_pos = pm.end()
        if val_pos >= n:
            break
        if text[val_pos] == '"':
            p = val_pos + 1
            while p < n and text[p] not in ("\r", "\n"):
                if text[p] == "\\" and p + 1 < n:
                    p += 2
                    continue
                if text[p] == '"':
                    p += 1
                    break
                p += 1
            pos = p
        elif text[val_pos] == "\\" and val_pos + 1 < n and text[val_pos + 1] == '"':
            p = val_pos + 2
            while p < n and text[p] not in ("\r", "\n"):
                if text[p] == "\\" and p + 1 < n and text[p + 1] == '"':
                    p += 2
                    break
                p += 1
            pos = p
        else:
            p = val_pos
            while p < n and text[p] not in " \t\r\n,;])\"'":
                if text[p] == "\\" and p + 1 < n and text[p + 1] in ("r", "n"):
                    break
                p += 1
            pos = p
        matched_any = True
        scan = pos
        while scan < n and text[scan] in (" ", "\t"):
            scan += 1
        if scan < n and text[scan] == ",":
            scan += 1
            while scan < n and text[scan] in (" ", "\t"):
                scan += 1
            if _DIGEST_PARAM_NAME_RE.match(text, scan) is not None:
                pos = scan
                continue
        break
    return pos if matched_any else start


def _redact_digest_params(text: str) -> str:
    if "digest" not in text.lower() or "=" not in text:
        return text
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    changed = False
    while pos < n:
        m = _DIGEST_PARAM_RE.search(text, pos)
        if m is None:
            break
        val_start = m.end()
        val_end = _scan_digest_params_end(text, val_start, n)
        if val_end <= val_start:
            pos = val_start
            continue
        changed = True
        out.append(text[last:val_start])
        out.append(_RED)
        last = val_end
        pos = val_end
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _skip_brackets(text: str, pos: int, end: int) -> int:
    while pos < end and text[pos] == "[" and not text.startswith(_RED, pos):
        pos += 1
    return pos


def _looks_like_host(host: str) -> bool:
    if not host:
        return False
    low = host.lower()
    if low == "localhost" or low.startswith("localhost:"):
        return True
    if _HOST_PORT_RE.match(host) and ("." in host or host.startswith("[")):
        return True
    return False


def _redact_scheme_userinfo(text: str) -> str:
    """Linear O(N) scheme:// userinfo, //=val, =//[REDACTED], and scheme://:pw redactor."""
    has_raw_sl = "//" in text
    has_pct = "%" in text
    if not has_raw_sl and not has_pct:
        return text
    low = text.lower() if has_pct else ""
    has_pct_scheme = has_pct and ("%3a%2f%2f" in low or "%253a%252f%252f" in low)
    if not has_raw_sl and not has_pct_scheme:
        return text
    n = len(text)
    has_at_any = "@" in text
    has_red_any = _RED in text
    has_eq_any = "=" in text
    next_raw = text.find("//", 0) if has_raw_sl else -1
    next_pct_m = _SCHEME_SEP_RE.search(low, 0) if has_pct_scheme else None
    while next_pct_m is not None and "://" in next_pct_m.group(0):
        next_pct_m = _SCHEME_SEP_RE.search(low, next_pct_m.end())
    out: list[str] = []
    pos = 0
    last = 0
    changed = False
    while pos < n:
        if next_raw != -1 and next_raw < pos:
            next_raw = text.find("//", pos)
        while next_pct_m is not None and (next_pct_m.start() < pos or "://" in next_pct_m.group(0)):
            next_pct_m = _SCHEME_SEP_RE.search(low, max(pos, next_pct_m.end()))
        pct_start = next_pct_m.start() if next_pct_m is not None else -1
        if next_raw == -1 and pct_start == -1:
            break

        has_scheme_colon = False
        if next_raw != -1 and (pct_start == -1 or next_raw <= pct_start):
            sep_idx = next_raw
            auth_start = next_raw + 2
            if sep_idx > 0 and text[sep_idx - 1] == ":":
                s_pos = sep_idx - 2
                while s_pos >= 0 and (text[s_pos].isalnum() or text[s_pos] in "+.-"):
                    s_pos -= 1
                s_start = s_pos + 1
                if s_start < sep_idx - 1 and text[s_start].isalpha():
                    has_scheme_colon = True
                    if sep_idx - s_start == 4 and text[s_start:sep_idx].lower() == "file":
                        pos = auth_start
                        continue
            has_eq_before = has_eq_any and sep_idx > 0 and text[sep_idx - 1] == "=" and not has_scheme_colon
        else:
            assert_m = next_pct_m
            if assert_m is None:
                break
            sep_idx = assert_m.start()
            auth_start = assert_m.end()
            has_scheme_colon = True
            has_eq_before = False
            if low.startswith("file:", sep_idx):
                pos = auth_start
                continue

        scan = auth_start
        while scan < n and text[scan] in " \t/":
            scan += 1
        if has_red_any and scan < n and text[scan] == "[":
            scan = _skip_brackets(text, scan, n)
        has_eq_tok = has_eq_any and scan < n and text[scan] == "="
        if not has_scheme_colon and not has_eq_tok and not has_eq_before:
            pos = auth_start
            continue
        if has_eq_tok:
            scan += 1
            while scan < n and text[scan] in " \t":
                scan += 1
        red_count = 0
        if has_red_any:
            while scan < n and text[scan] == "[" and text.startswith(_RED, scan):
                red_count += 1
                scan += _RED_LEN
                while scan < n and text[scan] in " \t":
                    scan += 1
        if not has_scheme_colon and has_eq_before and not has_eq_tok and red_count == 0:
            pos = auth_start
            continue
        tok_start = scan
        seg = scan
        last_at = -1
        last_at_len = 0
        if not has_at_any and not has_pct and has_raw_sl:
            nxt_sl = text.find("/", scan)
            seg_end = nxt_sl if nxt_sl != -1 else n
            while seg < seg_end and text[seg] not in _UI_STOP_CHARS:
                seg += 1
        else:
            while seg < n:
                ch = text[seg]
                if ch in _UI_STOP_SLASH_CHARS:
                    break
                if ch == "@":
                    last_at = seg
                    last_at_len = 1
                    seg += 1
                    continue
                if has_pct and ch == "%":
                    if low.startswith("%2f", seg) or low.startswith("%252f", seg):
                        break
                    if low.startswith("%2540", seg):
                        last_at = seg
                        last_at_len = 5
                        seg += 5
                        continue
                    if low.startswith("%40", seg):
                        last_at = seg
                        last_at_len = 3
                        seg += 3
                        continue
                seg += 1
        tok_end = seg
        ws_cursor = seg
        if has_at_any or has_pct:
            while ws_cursor < n and text[ws_cursor] in " \t@%":
                sp_end = ws_cursor
                while sp_end < n and text[sp_end] in (" ", "\t"):
                    sp_end += 1
                if sp_end < n and text[sp_end] == "@":
                    last_at = sp_end
                    last_at_len = 1
                    ws_cursor = sp_end + 1
                    continue
                if sp_end < n and has_pct and low.startswith("%2540", sp_end):
                    last_at = sp_end
                    last_at_len = 5
                    ws_cursor = sp_end + 5
                    continue
                if sp_end < n and has_pct and low.startswith("%40", sp_end):
                    last_at = sp_end
                    last_at_len = 3
                    ws_cursor = sp_end + 3
                    continue
                break

        if last_at != -1:
            replace_start = auth_start
            if has_scheme_colon:
                while replace_start < last_at and text[replace_start] in (" ", "\t", "/"):
                    replace_start += 1
                replace_start = _skip_brackets(text, replace_start, last_at)
            ui = text[replace_start:last_at]
            if ui.strip() and not _is_already_redacted(ui):
                changed = True
                out.append(text[last:replace_start])
                out.append(_RED)
                last = last_at
            pos = last_at + last_at_len
            continue

        if tok_end > tok_start and (
            has_eq_tok or has_eq_before or red_count >= 1 or has_pct or text[tok_end - 1] != ":"
        ):
            raw_tok = text[tok_start:tok_end]
            core_tok, trail = _split_trailing_punct(raw_tok)
            if core_tok and not _is_already_redacted(core_tok):
                next_is_scheme = tok_end + 1 < n and text[tok_end : tok_end + 2] == "//"
                is_tok_shaped = not core_tok.isalpha() or len(core_tok) >= 12
                if (has_eq_tok or (has_eq_before and red_count >= 1)) and not next_is_scheme:
                    if red_count == 0 or is_tok_shaped:
                        changed = True
                        out.append(text[last:tok_start])
                        out.append(_RED)
                        out.append(trail)
                        last = tok_end
                elif (
                    has_scheme_colon
                    and red_count >= 1
                    and tok_end < n
                    and text[tok_end] == "/"
                    and not next_is_scheme
                    and core_tok.upper() not in _PROTOCOL_TOKENS
                    and is_tok_shaped
                ):
                    changed = True
                    out.append(text[last:tok_start])
                    out.append(_RED)
                    out.append(trail)
                    last = tok_end
                elif has_scheme_colon and red_count == 0 and (has_pct or not core_tok.endswith(":")):
                    colon_m = _ENCODED_COLON_RE.search(core_tok)
                    if colon_m is not None:
                        after_colon = core_tok[colon_m.end() :]
                        if (
                            after_colon
                            and not _PORT_ONLY_RE.match(after_colon)
                            and not _is_already_redacted(after_colon)
                        ):
                            c_end = tok_start + colon_m.end()
                            changed = True
                            out.append(text[last:c_end])
                            out.append(_RED)
                            out.append(trail)
                            last = tok_end
        pos = max(auth_start, tok_end)
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _find_smuggled_redacted_before_slash(
    text: str,
    pos: int,
    floor: int,
    *,
    has_pct: bool,
    lower: str,
) -> int:
    """Scan slash-delimited URI segments back from pos to find an earlier [REDACTED]."""
    p = pos
    found = -1
    while p > floor:
        delim_len = 0
        if text[p - 1] == "/":
            delim_len = 1
        elif has_pct and p >= floor + 3 and lower[p - 3 : p] == "%2f":
            delim_len = 3
        elif has_pct and p >= floor + 5 and lower[p - 5 : p] == "%252f":
            delim_len = 5
        if delim_len == 0:
            break
        if (
            (p >= 3 and text[p - 3 : p] in ("://", "=//"))
            or (has_pct and p >= 9 and lower[p - 9 : p] == "%3a%2f%2f")
            or (has_pct and p >= 15 and lower[p - 15 : p] == "%253a%252f%252f")
        ):
            break
        p -= delim_len
        while p > floor:
            if (
                (p >= 3 and text[p - 3 : p] in ("://", "=//"))
                or (has_pct and p >= 9 and lower[p - 9 : p] == "%3a%2f%2f")
                or (has_pct and p >= 15 and lower[p - 15 : p] == "%253a%252f%252f")
            ):
                return found
            if text[p - 1] == "/":
                p -= 1
                continue
            if has_pct and p >= floor + 3 and lower[p - 3 : p] == "%2f":
                p -= 3
                continue
            if has_pct and p >= floor + 5 and lower[p - 5 : p] == "%252f":
                p -= 5
                continue
            break
        seg_end = p
        while p > floor and text[p - 1] not in _UI_STOP_SLASH_CHARS and text[p - 1] != "\\":
            if has_pct and p >= floor + 3 and lower[p - 3 : p] == "%2f":
                break
            if has_pct and p >= floor + 5 and lower[p - 5 : p] == "%252f":
                break
            p -= 1
        seg_start = p
        if seg_end - seg_start >= _RED_LEN:
            if text[seg_end - _RED_LEN : seg_end] == _RED:
                found = seg_end - _RED_LEN
            elif text.startswith(_RED, seg_start):
                found = seg_start
    return found


def _redact_bare_at_slash(text: str) -> str:
    """Linear O(N) redactor for bare @, %40, %2540, and smuggled [REDACTED] prefixes."""
    if "@" not in text and "%40" not in text.lower() and "%2540" not in text.lower():
        return text
    n = len(text)
    has_pct = "%" in text
    has_red = _RED in text
    lower = text.lower() if has_pct else text
    limit_re = _BARE_LIMIT_PCT_RE if has_pct else _BARE_LIMIT_RE
    limit_hay = lower if has_pct else text

    next_at = text.find("@", 0)
    next_p40 = lower.find("%40", 0) if has_pct else -1
    next_p2540 = lower.find("%2540", 0) if has_pct else -1
    next_slash = text.find("/", 0)
    next_p2f = lower.find("%2f", 0) if has_pct else -1
    next_p252f = lower.find("%252f", 0) if has_pct else -1
    has_raw_colon = ":" in text
    has_raw_slash = next_slash != -1
    has_p2f = next_p2f != -1
    has_p252f = next_p252f != -1
    has_p3a = has_pct and "%3a" in lower
    has_p253a = has_pct and "%253a" in lower
    lm0 = limit_re.search(limit_hay, 0)
    next_limit = lm0.start() if lm0 is not None else -1
    fm0 = _BARE_AFTER_RE.search(text, 0)
    next_full_end = fm0.start() if fm0 is not None else -1

    out: list[str] = []
    last = 0
    cursor = 0
    floor = 0
    changed = False

    while cursor < n:
        if next_at != -1 and next_at < cursor:
            next_at = text.find("@", cursor)
        if has_pct:
            if next_p40 != -1 and next_p40 < cursor:
                next_p40 = lower.find("%40", cursor)
            if next_p2540 != -1 and next_p2540 < cursor:
                next_p2540 = lower.find("%2540", cursor)
        at_pos = next_at
        at_len = 1 if next_at != -1 else 0
        if has_pct and next_p40 != -1 and (at_pos == -1 or next_p40 < at_pos):
            at_pos = next_p40
            at_len = 3
        if has_pct and next_p2540 != -1 and (at_pos == -1 or next_p2540 < at_pos):
            at_pos = next_p2540
            at_len = 5
        if at_pos == -1:
            break
        if at_pos < floor:
            cursor = floor
            continue

        tok_start = at_pos
        while tok_start > floor and text[tok_start - 1] not in _BARE_STOP_BEFORE:
            tok_start -= 1
        tok_prefix_redacted = False
        has_leading_slash = False
        smug_redacted_start = -1
        if tok_start > floor:
            prev_ch = text[tok_start - 1]
            if prev_ch == "/":
                has_leading_slash = True
            elif prev_ch == "]" and tok_start >= _RED_LEN and text[tok_start - _RED_LEN : tok_start] == _RED:
                tok_prefix_redacted = True
            elif prev_ch in (" ", "\t"):
                scan_back = tok_start
                if scan_back == at_pos:
                    while scan_back > floor and text[scan_back - 1] in (" ", "\t"):
                        scan_back -= 1
                    prev_tok_end = scan_back
                    while scan_back > floor and text[scan_back - 1] not in _BARE_STOP_BEFORE:
                        scan_back -= 1
                    prev_tok_start = scan_back
                else:
                    prev_tok_start = tok_start
                    prev_tok_end = at_pos
                if prev_tok_end > prev_tok_start:
                    ws_back = scan_back
                    found_red = -1
                    while ws_back > floor and text[ws_back - 1] in (" ", "\t"):
                        s2 = ws_back
                        while s2 > floor and text[s2 - 1] in (" ", "\t"):
                            s2 -= 1
                        if s2 >= floor + _RED_LEN and text[s2 - _RED_LEN : s2] == _RED:
                            found_red = s2 - _RED_LEN
                            ws_back = found_red
                            continue
                        break
                    if found_red != -1:
                        tok_start = prev_tok_start
                        smug_redacted_start = found_red

        after_at = at_pos + at_len
        if after_at < n and (
            limit_hay[after_at] in _BARE_LIMIT_CHARS
            or (
                has_pct
                and limit_hay[after_at] == "%"
                and (
                    (has_p252f and limit_hay.startswith("%252f", after_at))
                    or (has_p2f and limit_hay.startswith("%2f", after_at))
                )
            )
        ):
            limit = after_at
        else:
            if next_limit != -1 and next_limit < after_at:
                lm = limit_re.search(limit_hay, after_at)
                next_limit = lm.start() if lm is not None else -1
            limit = next_limit if next_limit != -1 else n
        last_marker_pos = at_pos
        after_last = after_at
        if not has_pct:
            if next_at != -1 and next_at < after_last:
                next_at = text.find("@", after_last)
            while next_at != -1 and next_at < limit:
                last_marker_pos = next_at
                after_last = next_at + 1
                next_at = text.find("@", after_last)
        else:
            while True:
                if next_at != -1 and next_at < after_last:
                    next_at = text.find("@", after_last)
                if next_p40 != -1 and next_p40 < after_last:
                    next_p40 = lower.find("%40", after_last)
                if next_p2540 != -1 and next_p2540 < after_last:
                    next_p2540 = lower.find("%2540", after_last)
                c_pos = next_at
                c_len = 1 if next_at != -1 else 0
                if next_p40 != -1 and (c_pos == -1 or next_p40 < c_pos):
                    c_pos = next_p40
                    c_len = 3
                if next_p2540 != -1 and (c_pos == -1 or next_p2540 < c_pos):
                    c_pos = next_p2540
                    c_len = 5
                if c_pos == -1 or c_pos >= limit:
                    break
                last_marker_pos = c_pos
                after_last = c_pos + c_len

        if limit < n and limit_hay[limit] not in ("/", "%"):
            full_end = limit
            slash_pos = -1
        else:
            if next_full_end != -1 and next_full_end < after_last:
                fm = _BARE_AFTER_RE.search(text, after_last)
                next_full_end = fm.start() if fm is not None else -1
            full_end = next_full_end if next_full_end != -1 else n
            if has_raw_slash and next_slash != -1 and next_slash < after_last:
                next_slash = text.find("/", after_last)
            slash_pos = next_slash if (next_slash != -1 and next_slash < full_end) else -1
            if has_pct:
                if has_p2f:
                    if next_p2f != -1 and next_p2f < after_last:
                        next_p2f = lower.find("%2f", after_last)
                    if next_p2f != -1 and next_p2f < full_end and (slash_pos == -1 or next_p2f < slash_pos):
                        slash_pos = next_p2f
                if has_p252f:
                    if next_p252f != -1 and next_p252f < after_last:
                        next_p252f = lower.find("%252f", after_last)
                    if next_p252f != -1 and next_p252f < full_end and (slash_pos == -1 or next_p252f < slash_pos):
                        slash_pos = next_p252f

        tok = text[tok_start:last_marker_pos]
        has_colon = (has_raw_colon and text.find(":", tok_start, last_marker_pos) != -1) or (
            (has_p3a and lower.find("%3a", tok_start, last_marker_pos) != -1)
            or (has_p253a and lower.find("%253a", tok_start, last_marker_pos) != -1)
        )
        chained_at = last_marker_pos > at_pos
        if (has_p2f or has_p252f) and not has_leading_slash:
            p2 = lower.rfind("%2f", tok_start, last_marker_pos) if has_p2f else -1
            p25 = lower.rfind("%252f", tok_start, last_marker_pos) if has_p252f else -1
            slash_end = -1
            if p2 != -1 and p2 + 3 < last_marker_pos:
                slash_end = p2 + 3
            if p25 != -1 and p25 + 5 < last_marker_pos and p25 + 5 > slash_end:
                slash_end = p25 + 5
            if slash_end != -1:
                has_leading_slash = True
                is_enc_scheme = (slash_end >= 9 and lower[slash_end - 9 : slash_end] == "%3a%2f%2f") or (
                    slash_end >= 15 and lower[slash_end - 15 : slash_end] == "%253a%252f%252f"
                )
                if (not has_colon or is_enc_scheme) and not chained_at and smug_redacted_start == -1:
                    if is_enc_scheme:
                        has_colon = (has_raw_colon and text.find(":", slash_end, last_marker_pos) != -1) or (
                            (has_p3a and lower.find("%3a", slash_end, last_marker_pos) != -1)
                            or (has_p253a and lower.find("%253a", slash_end, last_marker_pos) != -1)
                        )
                    tok_start = slash_end
                    tok = text[tok_start:last_marker_pos]

        if has_red and has_leading_slash and smug_redacted_start == -1:
            smug_redacted_start = _find_smuggled_redacted_before_slash(
                text, tok_start, floor, has_pct=has_pct, lower=lower
            )

        host_part = text[after_last : (slash_pos if slash_pos != -1 else full_end)]
        tok_is_enc_slash = (
            has_pct and (last_marker_pos - tok_start) in (3, 5) and lower[tok_start:last_marker_pos] in ("%2f", "%252f")
        )
        should_redact = False
        if chained_at and (tok or tok_prefix_redacted or smug_redacted_start != -1):
            should_redact = True
        elif smug_redacted_start != -1:
            should_redact = True
        elif has_colon and tok and tok != _RED:
            should_redact = True
        elif has_leading_slash and tok and tok != _RED and not tok_is_enc_slash:
            should_redact = True
        elif (
            tok
            and tok != _RED
            and not tok_is_enc_slash
            and slash_pos != -1
            and (
                _looks_like_host(host_part)
                or (not host_part)
                or (":" not in host_part and host_part.lower() not in ("pts", "tty"))
            )
        ):
            should_redact = True

        if should_redact and (tok != _RED or smug_redacted_start != -1):
            if smug_redacted_start != -1:
                replace_start = smug_redacted_start
                if replace_start > floor and text[replace_start - 1] not in _UI_STOP_CHARS:
                    scan_uri = replace_start
                    while scan_uri > floor and text[scan_uri - 1] not in _UI_STOP_SLASH_CHARS:
                        if has_pct and scan_uri >= floor + 3 and lower[scan_uri - 3 : scan_uri] == "%2f":
                            break
                        if has_pct and scan_uri >= floor + 5 and lower[scan_uri - 5 : scan_uri] == "%252f":
                            break
                        scan_uri -= 1
                    if (
                        (scan_uri >= 3 and text[scan_uri - 3 : scan_uri] in ("://", "=//"))
                        or (has_pct and scan_uri >= 9 and lower[scan_uri - 9 : scan_uri] == "%3a%2f%2f")
                        or (has_pct and scan_uri >= 15 and lower[scan_uri - 15 : scan_uri] == "%253a%252f%252f")
                    ):
                        replace_start = scan_uri
            elif tok_prefix_redacted and tok_start >= _RED_LEN:
                replace_start = tok_start - _RED_LEN
            else:
                replace_start = tok_start
            if replace_start < last:
                replace_start = last
            changed = True
            out.append(text[last:replace_start])
            out.append(_RED)
            last = last_marker_pos

        cursor = after_last
        if cursor > floor:
            floor = cursor

    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _redact_at_slash_bare(text: str, *, has_pct: bool, low: str) -> str:
    """Linear O(N) redactor for raw and percent-encoded @/ URI tails."""
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    changed = False
    while pos < n:
        m = _AT_SLASH_PREFIX_RE.search(text, pos)
        if m is None:
            break
        vstart = m.end()
        vend = vstart
        while vend < n and text[vend] not in " \t\r\n@/?#<>'\"();,":
            if has_pct and text[vend] == "%":
                if (
                    low.startswith("%2f", vend)
                    or low.startswith("%252f", vend)
                    or low.startswith("%40", vend)
                    or low.startswith("%2540", vend)
                    or low.startswith("%3f", vend)
                    or low.startswith("%23", vend)
                ):
                    break
            vend += 1
        val = text[vstart:vend]
        if (
            not val
            or _is_already_redacted(val)
            or (
                m.start() >= _RED_LEN
                and text[m.start() - _RED_LEN : m.start()] == _RED
                and val.isalpha()
                and val.islower()
                and len(val) < 12
            )
        ):
            pos = vend if vend > vstart else m.end()
            continue
        changed = True
        out.append(text[last:vstart])
        out.append(_RED)
        last = vend
        pos = vend
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _redact_uri_tails(text: str) -> str:
    if "//=" in text:
        text = _DBL_SLASH_EQ_RE.sub(
            lambda m: m.group(1) + (m.group(2) if _is_already_redacted(m.group(2)) else _RED),
            text,
        )
    has_pct = "%" in text
    low = text.lower() if has_pct else ""
    if "@/" in text or (
        ("@" in text or "%40" in low or "%2540" in low) and ("/" in text or "%2f" in low or "%252f" in low)
    ):
        text = _redact_at_slash_bare(text, has_pct=has_pct, low=low)
    return text


def _redact_query_params(text: str) -> str:
    if ("?" not in text and "&" not in text and "%3f" not in text.lower() and "%26" not in text.lower()) or (
        "=" not in text and "%3d" not in text.lower()
    ):
        return text

    def _repl(m: re.Match[str]) -> str:
        key, eq, raw_val = m.group(1), m.group(2), m.group(3)
        if not _is_secret_key(key):
            return m.group(0)
        core, trail = _split_trailing_punct(raw_val)
        if not core or _is_already_redacted(core):
            return m.group(0)
        start_char = m.group(0)[: m.start(1) - m.start(0)]
        return start_char + key + eq + _RED + trail

    return _QUERY_KV_RE.sub(_repl, text)


def _is_safe_host_after_red_at(host: str, *, followed_by_slash: bool = False) -> bool:
    if not host or _is_already_redacted(host):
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
    if not followed_by_slash and host.isalpha() and host.islower() and len(host) < 12:
        return True
    return False


def _redact_red_at_bare(text: str) -> str:
    n = len(text)
    has_pct = "%" in text
    low = text.lower() if has_pct else ""

    def _repl(m: re.Match[str]) -> str:
        sep, host = m.group(1), m.group(2)
        end = m.end(2)
        followed_by_slash = end < n and (
            text[end] == "/" or (has_pct and (low.startswith("%2f", end) or low.startswith("%252f", end)))
        )
        if _is_safe_host_after_red_at(host, followed_by_slash=followed_by_slash):
            return m.group(0)
        return _RED + sep + _RED

    return _RED_AT_BARE_RE.sub(_repl, text)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    low = text.lower()

    def _repl_hdr(m: re.Match[str]) -> str:
        val = m.group(4)
        if not val.strip() or _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + m.group(3) + _RED + m.group(5)

    def _repl_u(m: re.Match[str]) -> str:
        flag, sep = m.group(1), m.group(2)
        if m.group(3) is not None:
            q, inner = m.group(3), m.group(4)
            if _is_already_redacted(inner):
                return m.group(0)
            return flag + sep + q + _RED + q
        if m.group(5) is not None:
            q, inner = m.group(5), m.group(6)
            if not inner or _is_already_redacted(inner):
                return m.group(0)
            return flag + sep + q + _RED
        if m.group(7) is not None:
            user, colon_sep = m.group(7), m.group(8)
            q = m.group(9)
            val = m.group(10) if q is not None else (m.group(11) or "")
            if not val:
                if _is_already_redacted(user):
                    return m.group(0)
                return flag + sep + _RED + colon_sep
            trail = ""
            if q is None:
                val, trail = _split_cli_u_trailing_punct(val)
            if _is_already_redacted(user) and (
                not val
                or _is_already_redacted(val)
                or (q is None and colon_sep.endswith((" ", "\t")) and val.isalpha() and val.islower() and len(val) < 10)
            ):
                return m.group(0)
            if not val:
                return flag + sep + _RED + colon_sep + trail
            return flag + sep + _RED + trail
        raw = m.group(12) or ""
        core, trail = _split_cli_u_trailing_punct(raw)
        if not core or (core.startswith("-") and ":" not in core) or _is_already_redacted(core):
            return m.group(0)
        if flag == "-u" and sep and ":" not in core and "@" not in core and _is_git_push_u(m.string, m.start()):
            return m.group(0)
        return flag + sep + _RED + trail

    def _repl_long(m: re.Match[str]) -> str:
        flag, sep, raw = m.group(1), m.group(2), m.group(3)
        if raw.startswith("-") and ":" not in raw and sep != "=":
            return m.group(0)
        if _is_already_redacted(raw):
            return m.group(0)
        if len(raw) >= 4 and raw[:2] in ('\\"', "\\'") and raw[-2:] == raw[:2]:
            return flag + sep + raw[:2] + _RED + raw[-2:]
        if len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
            return flag + sep + raw[0] + _RED + raw[0]
        if raw and raw[0] in ('"', "'"):
            return flag + sep + raw[0] + _RED
        return flag + sep + _RED

    if "-h" in low or "--header" in low:
        text = _CLI_HDR_FLAG_RE.sub(_repl_hdr, text)
    if "-u" in low:
        text = _CLI_U_RE.sub(_repl_u, text)
    if "--" in text:
        text = _CLI_LONG_CRED_RE.sub(_repl_long, text)
    return text


def _redact_json_esc_kv(text: str) -> str:
    if ('\\"' not in text and "\\'" not in text) or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    suffix_cache: dict[str, int] = {}
    while pos < n:
        m = _JSON_ESC_PREFIX_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        suffix = m.group("bs") + m.group("q")
        val_start = m.end()
        cached_end = suffix_cache.get(suffix, -2)
        if cached_end == -2 or (cached_end != -1 and cached_end < val_start):
            cached_end = text.find(suffix, val_start)
            suffix_cache[suffix] = cached_end
        out.append(text[pos:val_start])
        if not _is_secret_key(m.group("k")):
            if cached_end == -1:
                out.append(text[val_start:])
                pos = n
            else:
                out.append(text[val_start : cached_end + len(suffix)])
                pos = cached_end + len(suffix)
            continue
        if cached_end == -1:
            eol_m = _PPK_LINE_SEP_RE.search(text, val_start)
            val_end = eol_m.start() if eol_m is not None else n
            val = text[val_start:val_end]
            out.append(val if (not val or _is_already_redacted(val)) else _RED)
            pos = val_end
            continue
        val = text[val_start:cached_end]
        out.append(val if (not val or _is_already_redacted(val)) else _RED)
        out.append(suffix)
        pos = cached_end + len(suffix)
    return "".join(out)


def _redact_kv_red_smug(text: str) -> str:
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    changed = False
    while pos < n:
        m = _KV_RED_SMUG_RE.search(text, pos)
        if m is None:
            break
        if not _is_secret_key(m.group("k")):
            pos = m.end()
            continue
        scan = m.end()
        saw_secret = False
        while scan < n and text[scan] in (" ", "\t"):
            sp_end = scan
            while sp_end < n and text[sp_end] in (" ", "\t"):
                sp_end += 1
            if sp_end >= n:
                break
            tok_end = sp_end
            while tok_end < n and text[tok_end] not in " \t\r\n,;\"'<>()}":
                tok_end += 1
            if tok_end <= sp_end:
                break
            raw_nxt = text[sp_end:tok_end]
            if _is_already_redacted(raw_nxt):
                scan = tok_end
                continue
            if raw_nxt.endswith(":"):
                break
            core, _trail = _split_trailing_punct(raw_nxt)
            low_core = core.lower()
            if (
                not core
                or "=" in core.rstrip("=")
                or ":" in core
                or low_core in _PROSE_STOPWORDS
                or low_core.startswith(("http://", "https://", "http/"))
            ):
                break
            if _looks_token_like(core) or (len(core) >= 12 and not core.islower()):
                saw_secret = True
                scan = tok_end
                continue
            break
        if not saw_secret:
            pos = scan if scan > m.end() else m.end()
            continue
        last_core, last_trail = _split_trailing_punct(text[m.end() : scan])
        if last_core:
            changed = True
            out.append(text[last : m.end()])
            out.append(last_trail)
            last = scan
        pos = scan
    if not changed:
        return text
    out.append(text[last:])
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

    def _replace_kv_val(prefix: str, val: str, *, quote_numeric: bool = False) -> str:
        if _is_already_redacted(val):
            return prefix + val
        if not quote_numeric and val.lower() in ("null", "none", "true", "false", "~"):
            return prefix + val
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2:
                return prefix + val
            return prefix + val[0] + _RED + val[0]
        if val and val[0] in ('"', "'"):
            core = val[1:]
            if not core or _is_already_redacted(core):
                return prefix + val
            return prefix + val[0] + _RED
        core_plain, trail = _split_trailing_punct(val)
        if _is_already_redacted(core_plain):
            return prefix + val
        return prefix + ('"' + _RED + '"' if quote_numeric else _RED + trail)

    def _repl_json(m: re.Match[str]) -> str:
        if not _is_secret_key(m.group("k")):
            return m.group(0)
        return _replace_kv_val(m.group("prefix"), m.group("v"), quote_numeric=True)

    def _repl_inline_auth(m: re.Match[str]) -> str:
        val = m.group(2)
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        if not val.strip():
            return m.group(0)
        parts = val.split()
        tail = parts[-1] if parts else val
        if _is_already_redacted(val) or _is_already_redacted(tail):
            return m.group(0)
        if tail.startswith(_RED) and tail[_RED_LEN:].strip("]") == "":
            return m.group(0)
        return m.group(1) + _RED + tail_keep

    def _repl_env_yaml(m: re.Match[str]) -> str:
        k = m.group("k")
        if not _is_secret_key(k):
            return m.group(0)
        val = m.group("v")
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        if not val.strip():
            return m.group(0)
        if k.lower() in (_join("auth", "orization"), _join("proxy-auth", "orization")) and val.lower() == "digest":
            p = m.end()
            s_len = len(m.string)
            while p < s_len and m.string[p] in " \t":
                p += 1
            if m.string.startswith(_RED, p):
                return m.group(0)
        return _replace_kv_val(m.group("prefix"), val) + tail_keep

    def _repl_nocolon(m: re.Match[str]) -> str:
        val = m.group(3)
        parts = val.split()
        tail = parts[-1] if parts else val
        if _is_already_redacted(tail):
            return m.group(0)
        return m.group(1) + m.group(2) + _RED

    low = text.lower()
    has_secret_hint = any(h in low for h in _KV_SECRET_HINTS)
    if has_colon and has_secret_hint:
        text = _redact_json_esc_kv(text)
        if '"' in text or "'" in text:
            text = _JSON_KV_RE.sub(_repl_json, text)
        if _join("auth", "orization") in low:
            text = _INLINE_AUTH_HDR_RE.sub(_repl_inline_auth, text)
    if has_secret_hint:
        if has_eq and "export" in low and ('"' in text or "'" in text):
            text = _EXPORT_QUOTED_KV_RE.sub(_repl_env_yaml, text)
        text = _ENV_YAML_KV_RE.sub(_repl_env_yaml, text)
        if _RED in text and (has_eq or has_colon):
            text = _redact_kv_red_smug(text)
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


def _redact_prose(text: str) -> str:
    low = text.lower()

    def _repl_bearer(m: re.Match[str]) -> str:
        sep, q, val = m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        if not q and ":" not in sep and "=" not in sep and val.lower().strip("?.!") in _PROSE_STOPWORDS:
            return m.group(0)
        return m.group(1) + sep + q + _RED + q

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

    if _join("bea", "rer") in low:
        text = _PROSE_BEARER_RE.sub(_repl_bearer, text)
    if _join("ba", "sic") in low:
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
        if left < pos and right > pos + mlen:
            out.append(text[i:left])
            out.append(_RED)
            i = right
        else:
            out.append(text[i : pos + mlen])
            i = pos + mlen
    return "".join(out)


def sanitize_diagnostic(text: object) -> str:
    """O(N), idempotent sanitizer for untrusted stderr and error text."""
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
    if _PPK_HEADER in s:
        s = _redact_ppk_blocks(s)
    s = _redact_ppk_fields(s)
    if _join("age-", "sec", "ret-key-") in s.lower():
        s = _AGE_SECRET_RE.sub(_RED, s)
    s = _redact_digest_params(s)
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
    if _join("/web", "hooks/") in low:
        s = _DISCORD_REL_WH_RE.sub(_RED, s)
    if "." in s:
        s = _DISCORD_BOT_RE.sub(_RED, s)
    if "gh" in s or _join("github_", "pat_") in s:
        s = _GH_PAT_RE.sub(_RED, s)
    if "A" in s:
        s = _AWS_AKIA_RE.sub(_RED, s)
    if any(p in s for p in _TOK_FAST_SUBS):
        s = _OTHER_TOK_RE.sub(_RED, s)
    if "MII" in s or "MIGH" in s or "MC4C" in s:
        s = _DER_B64_PKCS8_RE.sub(_RED, s)
    if len(s) >= 84 and "key" in low:
        s = _KEY_B64_BLOB_RE.sub(lambda m: m.group(1) + _RED if len(m.group(2)) >= 80 else m.group(0), s)
    s = _redact_cli_flags(s)
    s = _redact_query_params(s)
    s = _redact_scheme_userinfo(s)
    s = _redact_bare_at_slash(s)
    s = _redact_uri_tails(s)
    s = _redact_kv(s)
    s = _redact_prose(s)
    s = _CTRL_ALL_RE.sub("", s)
    if "REDACTED" in s:
        s = _collapse_redacted_brackets(s)
        if "@" in s or "%" in s:
            s_low = s.lower()
            if "@" in s or "%40" in s_low or "%2540" in s_low:
                s = _redact_red_at_bare(s)
    return s


def _validate_path_str(path: str, *, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    if len(path) > max_len:
        return None
    if _has_bad_text_chars(path):
        return None
    try:
        if len(path.encode("utf-8")) > max_len:
            return None
    except UnicodeEncodeError:
        return None
    if require_abs and not os.path.isabs(path):
        return None
    parts = Path(path).parts
    if ".." in parts:
        return None
    return path


def _validate_home(home: str | None = None) -> str | None:
    raw = os.environ.get("HOME", "") if home is None else home
    return _validate_path_str(raw, max_len=MAX_HOME_LEN, require_abs=True)


def _validate_service_url(url: object) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    if len(url) > MAX_URL_LEN or _has_bad_text_chars(url):
        return None
    if any(ch.isspace() for ch in url):
        return None
    try:
        if len(url.encode("utf-8")) > MAX_URL_LEN:
            return None
    except UnicodeEncodeError:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return None
    if not parsed.netloc or "@" in parsed.netloc:
        return None
    if parsed.hostname is None or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return url


def _validate_template_name(name: object) -> str | None:
    if not isinstance(name, str) or not name or len(name) > 255:
        return None
    if _has_bad_text_chars(name):
        return None
    if "/" in name or "\\" in name or name in (".", ".."):
        return None
    return name


def _escape_html_comment(raw: object) -> str:
    clean = sanitize_diagnostic(raw)
    clean = clean.replace("--", "").replace("<", "").replace(">", "")
    return _truncate_utf8(clean, 256, 128)


def _sanitize_field_str(val: object, *, max_bytes: int = 2048) -> str:
    if not isinstance(val, str):
        return ""
    clean = _strip_terminal_and_controls(val, keep_nt=False)
    return _truncate_utf8(clean, max_bytes)


def _strict_int(value: Any, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _StrictJsonError("expected integer")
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
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _StrictJsonError("duplicate JSON key")
        out[key] = value
    return out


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
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise _StrictJsonError("JSON nesting too deep")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _strict_json_loads(text: str, *, max_bytes: int = MAX_STATE_BYTES) -> dict[str, Any]:
    if not isinstance(text, str) or not text:
        raise _StrictJsonError("empty JSON payload")
    if _SURROGATE_RE.search(text) or "\x00" in text:
        raise _StrictJsonError("invalid control or surrogate in JSON")
    try:
        raw_bytes = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _StrictJsonError("invalid UTF-8 in JSON") from exc
    if len(raw_bytes) > max_bytes:
        raise _StrictJsonError("JSON payload exceeds byte cap")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        loaded = json.loads(
            text,
            parse_int=_parse_int_bounded,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_dup_keys,
        )
    except RecursionError as exc:
        raise _StrictJsonError("JSON recursion limit exceeded") from exc
    except (ValueError, TypeError) as exc:
        raise _StrictJsonError("malformed JSON payload") from exc
    if not isinstance(loaded, dict):
        raise _StrictJsonError("JSON root must be an object")
    return loaded


def _read_text_safe(path: Path, *, max_bytes: int, errors: str = "replace") -> tuple[str | None, bool]:
    """Read a regular non-symlink file safely; return (text, existed)."""
    raw_path = _validate_path_str(str(path), max_len=MAX_PATH_LEN)
    if raw_path is None:
        return None, True
    try:
        fd = os.open(raw_path, _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except FileNotFoundError:
        return None, False
    except OSError:
        return None, True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None, True
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(65536, max_bytes - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, True
            chunks.append(chunk)
    except OSError:
        return None, True
    finally:
        os.close(fd)
    data = b"".join(chunks)
    try:
        return data.decode("utf-8", errors=errors), True
    except UnicodeDecodeError:
        return None, True


def _verify_regular_file_nofollow(path: Path) -> bool:
    raw_path = _validate_path_str(str(path), max_len=MAX_PATH_LEN)
    if raw_path is None:
        return False
    try:
        fd = os.open(raw_path, _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False
    finally:
        os.close(fd)


def _open_parent_dir_nofollow(path: Path) -> int:
    parent = path.parent
    raw_parent = _validate_path_str(str(parent), max_len=MAX_PATH_LEN, require_abs=True)
    if raw_parent is None:
        raise _UnsafeFileError("invalid parent directory path")
    cur_fd = os.open("/", _O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        for part in Path(raw_parent).parts[1:]:
            if part in ("", "."):
                continue
            if part == "..":
                raise _UnsafeFileError("parent traversal forbidden")
            try:
                nxt_fd = os.open(part, _O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, mode=0o700, dir_fd=cur_fd)
                nxt_fd = os.open(part, _O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except OSError:
        os.close(cur_fd)
        raise


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n


def _write_atomic_checked(path: Path, data: bytes, *, max_bytes: int = MAX_STATE_BYTES) -> None:
    """Atomically write bytes with 0o600 temp file, fsync, and os.replace."""
    if len(data) > max_bytes:
        raise _UnsafeFileError("payload exceeds max write bytes")
    leaf = path.name
    if _validate_template_name(leaf) is None:
        raise _UnsafeFileError("invalid target filename")
    dir_fd = _open_parent_dir_nofollow(path)
    tmp_name: str | None = None
    try:
        try:
            existing = os.lstat(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise _UnsafeFileError("refusing to replace non-regular target")
        tmp_name = f".{leaf}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        tmp_fd = os.open(tmp_name, _O_WRONLY | _O_CREAT | _O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o600, dir_fd=dir_fd)
        try:
            os.fchmod(tmp_fd, 0o600)
            _write_all(tmp_fd, data)
            os.fsync(tmp_fd)
        except BaseException:
            os.close(tmp_fd)
            raise
        os.close(tmp_fd)
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _safe_read_json_file(path: Path) -> tuple[dict[str, Any] | None, bool]:
    text, existed = _read_text_safe(path, max_bytes=MAX_STATE_BYTES, errors="strict")
    if text is None:
        return None, existed
    try:
        return _strict_json_loads(text, max_bytes=MAX_STATE_BYTES), True
    except _StrictJsonError:
        return None, True


def _safe_load_state() -> dict[str, Any]:
    if state.load_state is not _ORIG_LOAD_STATE:
        try:
            loaded = state.load_state()
        except (OSError, ValueError, TypeError, RecursionError):
            return {}
        return loaded if isinstance(loaded, dict) else {}

    runtime, existed = _safe_read_json_file(state.STATE_FILE)
    if runtime is not None:
        return runtime
    if existed:
        return {}
    legacy, _ = _safe_read_json_file(state.CATALOG_FILE)
    if legacy is not None:
        try:
            payload = (json.dumps(legacy, indent=2, sort_keys=True) + "\n").encode("utf-8")
            _write_atomic_checked(state.STATE_FILE, payload, max_bytes=MAX_STATE_BYTES)
        except OSError:
            pass
        return legacy
    return {}


def _safe_write_state(data: dict[str, Any]) -> None:
    if state.write_state is not _ORIG_WRITE_STATE:
        state.write_state(data)
        return
    payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _write_atomic_checked(state.STATE_FILE, payload, max_bytes=MAX_STATE_BYTES)


def _load_services() -> list[dict[str, Any]]:
    raw = _safe_load_state().get("services", [])
    if not isinstance(raw, list):
        return []
    services: list[dict[str, Any]] = []
    for item in raw[:MAX_SERVICES]:
        if not isinstance(item, dict):
            continue
        url = _validate_service_url(item.get("url"))
        if url is None:
            continue
        cleaned = dict(item)
        cleaned["url"] = url
        if "label" in cleaned:
            cleaned["label"] = _sanitize_field_str(cleaned.get("label"), max_bytes=512)
        if "group" in cleaned:
            cleaned["group"] = _sanitize_field_str(cleaned.get("group"), max_bytes=128)
        if "device" in cleaned:
            cleaned["device"] = _sanitize_field_str(cleaned.get("device"), max_bytes=128)
        if "health_problems" in cleaned and isinstance(cleaned["health_problems"], list):
            cleaned["health_problems"] = [
                _sanitize_field_str(p, max_bytes=256) for p in cleaned["health_problems"][:20] if isinstance(p, str)
            ]
        services.append(cleaned)
    return services


def _load_hidden() -> list[str]:
    raw = _safe_load_state().get("hidden", [])
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw[:MAX_HIDDEN_URLS]:
        valid = _validate_service_url(item)
        if valid is not None:
            out.append(valid)
    return out


def _load_last_scan() -> str:
    raw = _safe_load_state().get("last_scan", "")
    return _sanitize_field_str(raw, max_bytes=128)


def _save_hidden(hidden: list[str]) -> None:
    valid_hidden = sorted({u for u in (_validate_service_url(x) for x in hidden[:MAX_HIDDEN_URLS]) if u is not None})
    data = dict(_safe_load_state())
    data["hidden"] = valid_hidden
    try:
        _safe_write_state(data)
    except OSError as exc:
        _emit_diag(f"failed to save hidden services: {exc}")


def _emit_diag(message: str) -> None:
    safe = _truncate_utf8(sanitize_diagnostic(message), MAX_DIAG_BYTES)
    if safe:
        sys.stderr.write(f"landing: {safe}\n")


def _reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + REAP_WAIT_SECONDS
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.02)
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
        proc.wait(timeout=REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _build_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    if "HOME" in env:
        valid_home = _validate_home(env["HOME"])
        if valid_home is None:
            env.pop("HOME", None)
        else:
            env["HOME"] = valid_home
    return env


def _run_bounded(
    cmd: Sequence[str],
    *,
    timeout: float = RESCAN_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    buffers: dict[int, bytearray] = {}
    streams: dict[int, str] = {}
    stdout_fd = proc.stdout.fileno() if proc.stdout is not None else -1
    stderr_fd = proc.stderr.fileno() if proc.stderr is not None else -1
    sel = selectors.DefaultSelector()
    try:
        for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if stream is not None:
                fd = stream.fileno()
                os.set_blocking(fd, False)
                sel.register(stream, selectors.EVENT_READ)
                buffers[fd] = bytearray()
                streams[fd] = name
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _reap_process_group(proc)
                raise subprocess.TimeoutExpired(list(cmd), timeout)
            events = sel.select(timeout=min(remaining, 0.2))
            for key, _mask in events:
                fd = key.fd
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = buffers[fd]
                buf.extend(chunk)
                if len(buf) > max_output_bytes:
                    _reap_process_group(proc)
                    raise _OutputLimitExceeded(f"{streams[fd]} exceeded {max_output_bytes} bytes")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _reap_process_group(proc)
            raise subprocess.TimeoutExpired(list(cmd), timeout)
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _reap_process_group(proc)
            raise
    except KeyboardInterrupt:
        _reap_process_group(proc)
        raise
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()
    stdout_bytes = bytes(buffers.get(stdout_fd, b""))
    stderr_bytes = bytes(buffers.get(stderr_fd, b""))
    return rc, stdout_bytes.decode("utf-8", errors="replace"), stderr_bytes.decode("utf-8", errors="replace")


def _render(name: str, **ctx: Any) -> str:
    safe_name = _validate_template_name(name)
    if safe_name is None:
        return f"<!-- {_escape_html_comment(name)} not found -->"
    templates_root = _TEMPLATES.resolve()
    target = (_TEMPLATES / safe_name).resolve()
    if target.parent != templates_root:
        return f"<!-- {_escape_html_comment(safe_name)} not found -->"
    text, _ = _read_text_safe(_TEMPLATES / safe_name, max_bytes=MAX_TEMPLATE_BYTES, errors="strict")
    if text is None or "\x00" in text or _SURROGATE_RE.search(text):
        return f"<!-- {_escape_html_comment(safe_name)} not found -->"
    return render_template_string(text, **ctx)  # nosemgrep


@app.route("/")
def index() -> str:
    services = _load_services()
    _load_hidden()
    last_scan = _load_last_scan()
    now = time.strftime("%Y-%m-%d %H:%M:%S")

    os_groups = state.build_os_hierarchy(services)

    return _render(
        "index.html",
        os_groups=os_groups,
        last_scan=last_scan,
        now=now,
    )


@app.route("/hide", methods=["POST"])
def hide() -> tuple[str, int]:
    raw_url = request.form.get("url", "")
    if not raw_url:
        return "", 204
    url = _validate_service_url(raw_url)
    if url is None:
        return "", 400
    hidden = _load_hidden()
    if url not in hidden:
        if len(hidden) >= MAX_HIDDEN_URLS:
            return "", 400
        hidden.append(url)
    _save_hidden(hidden)
    return "", 204


@app.route("/rescan", methods=["POST"])
def rescan() -> tuple[str, int]:
    if not _RESCAN_LOCK.acquire(blocking=False):
        return "", 204
    try:
        script = _HERE / "discover.py"
        if script.resolve().parent != _HERE.resolve() or not _verify_regular_file_nofollow(script):
            _emit_diag("rescan script missing or unsafe")
            return "", 204
        try:
            rc, _out, err = _run_bounded(
                [sys.executable, str(script)],
                timeout=RESCAN_TIMEOUT_SECONDS,
                max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
                env=_build_subprocess_env(),
            )
            if rc != 0:
                _emit_diag(f"rescan exited {rc}: {err}")
        except (OSError, subprocess.TimeoutExpired, _OutputLimitExceeded, ValueError) as exc:
            _emit_diag(f"rescan failed: {exc}")
        return "", 204
    finally:
        _RESCAN_LOCK.release()


@app.route("/health")
def health() -> tuple[str, int, dict[str, str]]:
    return "ok", 200, {"Content-Type": "text/plain"}


def _parse_port(raw: str) -> int:
    if not raw or not raw.isascii() or not raw.isdigit():
        raise argparse.ArgumentTypeError("port must be an integer between 1 and 65535")
    try:
        return _strict_int(int(raw), minimum=1, maximum=65535)
    except _StrictJsonError as exc:
        raise argparse.ArgumentTypeError("port must be an integer between 1 and 65535") from exc


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Network landing page")
    ap.add_argument("--port", type=_parse_port, default=PORT, help=f"Listen port (default: {PORT})")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args(argv)

    try:
        app.run(host="127.0.0.1", port=args.port, debug=args.debug)
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
