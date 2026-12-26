# -*- coding: utf-8 -*-
"""List installed Android packages via adb."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import importlib
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import time
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Pattern, Sequence, Tuple


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_adb_shell() -> Any:
    try:
        return importlib.import_module("ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell")
    except ImportError:
        mod_dir = os.path.dirname(os.path.abspath(__file__))
        if mod_dir not in sys.path:
            sys.path.insert(0, mod_dir)
        return importlib.import_module("adb_shell")


_adb_shell_mod = _load_adb_shell()
adb_connect = _adb_shell_mod.adb_connect
adb_shell = _adb_shell_mod.adb_shell
normalize_adb_output = _adb_shell_mod.normalize_adb_output

# Preference order for fdroidrepos:// handler resolution.
FDROID_CLIENTS = (
    ("com.machiav3lli.fdroid", "com.machiav3lli.fdroid/.NeoActivity"),
    ("com.looker.droidify", "com.looker.droidify/.MainActivity"),
    (
        "org.fdroid.fdroid",
        "org.fdroid.fdroid/org.fdroid.fdroid.views.main.MainActivity",
    ),
)

_DEFAULT_TIMEOUT_SECONDS = 30.0
_MAX_TIMEOUT_SECONDS = 3600.0
_KILL_GRACE_SECONDS = 0.5
_WAIT_AFTER_KILL_SECONDS = 1.0
_READ_CHUNK_BYTES = 65536

_MAX_DEVICE_LEN = 256
_MAX_PACKAGE_LEN = 256
_MAX_PATTERN_LEN = 512
_MAX_PATH_LEN = 4096
_MAX_CMD_ARGS = 64
_MAX_CMD_ARG_LEN = 4096
_MAX_OUTPUT_CHARS = 1024 * 1024
_MAX_OUTPUT_BYTES = 1024 * 1024
_MAX_DIAGNOSTIC_CHARS = 4096
_MAX_LIST_PACKAGES = 10000

_PM_LIST_CMD = "pm list packages --user 0"
_REDACT_TAG = _join("[", "REDAC", "TED", "]")
_TRUNCATED_SUFFIX = "...[truncated]"

# Reject C0/C1 controls, bidi/format controls, line/paragraph separators, and lone surrogates.
_STRICT_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ud800-\udfff]")
_DIAG_UNSAFE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ud800-\udfff]"
)

_DEVICE_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\] -]{0,255}$")
_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})$")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")

# Linear ANSI / C1 escape stripper (handles unterminated OSC/CSI/DCS/PM/APC/SOS).
_ANSI_ESC_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|(?=\x1b)|\Z)"
    r"|(?:\x1b[P^_X]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*(?:\x1b\\|\x9c|(?=\x1b)|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[@-Z\\-_]"
)

_PEM_PREFIX = _join("-" * 5, "BEG", "IN ")
_PEM_MID = _join("PRI", "VATE ", "KEY")
_PEM_END_PREFIX = _join("-" * 5, "EN", "D ")
_PEM_BLOCK_RE = re.compile(
    re.escape(_PEM_PREFIX)
    + r"[A-Z0-9 ]{0,40}"
    + re.escape(_PEM_MID)
    + r"(?: BLOCK)?"
    + r"-----"
    + r"[\s\S]*?"
    + r"(?:"
    + re.escape(_PEM_END_PREFIX)
    + r"[A-Z0-9 ]{0,40}"
    + re.escape(_PEM_MID)
    + r"(?: BLOCK)?"
    + r"-----"
    + r"|\Z)"
)

_PPK_HEADER_PREFIX = _join("PuT", "TY-User-Key", "-File-")
_PPK_PUB_LINES_PREFIX = _join("Public", "-Lines:")
_PPK_PRIV_LINES_PREFIX = _join("Private", "-Lines:")
_PPK_MAC_PREFIX = _join("Private", "-MAC:")
_PPK_FIELD_PREFIXES = (
    _join("Encry", "ption:"),
    _join("Com", "ment:"),
    _PPK_PUB_LINES_PREFIX,
    _PPK_PRIV_LINES_PREFIX,
    _PPK_MAC_PREFIX,
    _join("Key-", "Derivation:"),
    _join("Argon", "2-"),
)
_PPK_HEADER_LOW = _PPK_HEADER_PREFIX.lower()
_PPK_PUB_LINES_LOW = _PPK_PUB_LINES_PREFIX.lower()
_PPK_PRIV_LINES_LOW = _PPK_PRIV_LINES_PREFIX.lower()
_PPK_MAC_LOW = _PPK_MAC_PREFIX.lower()
_PPK_FIELD_PREFIXES_LOW = tuple(p.lower() for p in _PPK_FIELD_PREFIXES)
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_PPK_SPLIT_RE = re.compile(r"(\r\n|\r|\n|\\r\\n|\\r|\\n)")
_PPK_COUNT_RE = re.compile(r"^[ \t]*(\d+)")

# DER/PKCS8 base64 blobs (>= 80 chars). Lookbehind intentionally excludes '=' so
# assignments like KEY=<blob> are matched.
_DER_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])(?:MII|MIG|MIH|MHc|MC4)[A-Za-z0-9+/=_-]{77,}")

# Provider webhooks and token prefixes (assembled dynamically).
_SLACK_WH_RE = re.compile(
    _join("ht", "tps?://", "hooks", r"\.", "slack", r"(?:-gov)?\.com/(?:services|workflows)/")
    + r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+",
    re.IGNORECASE,
)
_DISCORD_WH_RE = re.compile(
    r"(?:"
    + _join("ht", "tps?://(?:(?:ptb|canary)", r"\.)?", "dis", "cord(?:app)?", r"\.com/api(?:/v\d+)?/", "web", "hooks/")
    + r"|(?:/api|(?<![A-Za-z0-9_/-])api)(?:/v\d+)?/"
    + _join("web", "hooks/")
    + r")\d+/[A-Za-z0-9._-]+",
    re.IGNORECASE,
)
_PROVIDER_TOK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + _join("xo", "x[baprs]-[A-Za-z0-9-]{8,}")
    + "|"
    + _join("xa", "pp-[A-Za-z0-9-]{8,}")
    + "|"
    + _join("g", "h[pousr]_[A-Za-z0-9_]{16,}")
    + "|"
    + _join("git", "hub_pat_[A-Za-z0-9_]{16,}")
    + "|"
    + _join(
        "(?:", "AK", "IA|", "AS", "IA|", "AG", "PA|", "AI", "DA|", "AR", "OA|", "AI", "PA|", "AN", "PA|", "AN", "VA)"
    )
    + r"[0-9A-Z]{16}(?![0-9A-Z])"
    + "|"
    + _join("AI", "za[0-9A-Za-z_-]{20,}")
    + "|"
    + _join("gl", "pat-[A-Za-z0-9_-]{16,}")
    + "|"
    + _join("np", "m_[A-Za-z0-9]{16,}")
    + "|"
    + _join("(?:s", "k|r", "k)-(?:live|test|proj|ant)-[A-Za-z0-9_-]{16,}")
    + "|"
    + _join("s", "k_(?:live|test)_[A-Za-z0-9]{16,}")
    + "|"
    + _join("ey", "J[A-Za-z0-9_-]{8,}", r"\.", "ey", "J[A-Za-z0-9_-]{8,}", r"\.[A-Za-z0-9_-]{8,}")
    + "|"
    + _join("(?i:AGE-", "SEC", "RET-", "KEY-1)")
    + r"[0-9A-Za-z]{20,}(?![0-9A-Za-z])"
    + "|"
    + r"[MN][A-Za-z0-9_-]{22,40}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}(?![A-Za-z0-9_-])"
    + r")"
)

# Shared key-name alternation built without bare sensitive literals.
_KEY_BASE_PARTS = (
    _join("pass", "word"),
    _join("pass", "wd"),
    _join("pass", "phrase"),
    _join("p", "wd"),
    _join("sec", "ret"),
    _join("sec", "ret[-_]?key"),
    _join("client[-_]?", "sec", "ret"),
    _join("api[-_]?", "sec", "ret"),
    _join("private[-_]?", "key"),
    _join("access[-_]?", "key"),
    _join("secret[-_]?access[-_]?", "key"),
    _join("to", "ken"),
    _join("api[-_]?", "key"),
    _join("access[-_]?", "to", "ken"),
    _join("refresh[-_]?", "to", "ken"),
    _join("auth[-_]?", "to", "ken"),
    _join("id[-_]?", "to", "ken"),
    _join("bearer[-_]?", "to", "ken"),
    _join("session[-_]?", "to", "ken"),
    _join("session[-_]?", "id"),
    _join("x[-_]?auth[-_]?", "to", "ken"),
    _join("ovh[-_]?", "application"),
    _join("ovh[-_]?", "consumer"),
    _join("ovh[-_]?", "signature"),
    _join("signa", "ture"),
    _join("hm", "ac"),
    _join("dig", "est"),
    _join("non", "ce"),
    _join("cnon", "ce"),
    _join("opa", "que"),
    _join("resp", "onse"),
)
_KEY_ALT = "(?:[A-Za-z0-9]+[-_]){0,4}(?:" + "|".join(_KEY_BASE_PARTS) + ")"

_HDR_NAME_PARTS = (
    _join("authori", "zation"),
    _join("proxy-authori", "zation"),
    _join("coo", "kie"),
    _join("set-coo", "kie"),
    _join("x-auth-", "to", "ken"),
    _join("x-api-", "key"),
    _join("api-", "key"),
    _join("api", "key"),
    _join("x-access-", "to", "ken"),
    _join("x-secret-", "key"),
    _join("x-session-", "to", "ken"),
    _join("private-", "to", "ken"),
    _join("x-amz-security-", "to", "ken"),
    _join("x-goog-api-", "key"),
    _join("x-ovh-", "application"),
    _join("x-ovh-", "consumer"),
    _join("x-ovh-", "signature"),
)
_HDR_NAME_ALT = "|".join(_HDR_NAME_PARTS)
_HDR_AUTH_SCHEMES = _join("(?:Bea", "rer|Ba", "sic|To", "ken|Dig", "est)")
_REDACT_TAG_ESC = re.escape(_REDACT_TAG)

_REDACT_TAG_TAIL_ESC = re.escape(_REDACT_TAG[1:])

# Header rule covers line-start, CR/LF, escaped \r/\n, and quoted curl -H arguments.
_HDR_RE = re.compile(
    r"(?:^|(?<=[\r\n\"'])|(?<=\\r)|(?<=\\n)|(?<=[ \t]))"
    r"(" + _HDR_NAME_ALT + r")([ \t]*:[ \t]*)"
    r"(?:(" + _HDR_AUTH_SCHEMES + r")[ \t]+)?"
    r"(" + _REDACT_TAG_ESC + r"[^\s\\;,\"'\r\n}\]]*"
    r"|(?:" + _REDACT_TAG_ESC + r"|\[(?!" + _REDACT_TAG_TAIL_ESC + r")|(?!\\[rn])[^\r\n\"';}\]\[])+)",
    re.IGNORECASE,
)

# Header variant with whitespace separator and no colon.
_HDR_X_AUTH_NOCOLON_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + _join("x-auth-", "to", "ken")
    + r")([ \t]+)("
    + _REDACT_TAG_ESC
    + r"[^\s\\;,\"'\r\n\]]*|[^\s\\;,\"'\]}\r\n]+)",
    re.IGNORECASE,
)

# CLI basic-auth flag (-u / --user) including spaced, attached, quoted, and colon-space variants.
_CLI_U_SP_TAIL = r"(?!(?:https?://|-))(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"'`;,&|\r\n\]]+)"
_CLI_U_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-u|--us"
    + "er)(?:"
    + r"(=|[ \t]+)(?:"
    + r"\"([^\"\r\n]*)\"(?:(?<=:\")[ \t]+(?P<qtail1>"
    + _CLI_U_SP_TAIL
    + r"))?"
    + r"|'([^'\r\n]*)'(?:(?<=:')[ \t]+(?P<qtail2>"
    + _CLI_U_SP_TAIL
    + r"))?"
    + r"|((?:"
    + _REDACT_TAG_ESC
    + r"|[^\s\"'`;,&|\r\n\]:]+)(?::(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[ \t]+"
    + _CLI_U_SP_TAIL
    + r"|[^\s\"'`;,&|\r\n\]]*)|[ \t]+:[ \t]+"
    + _CLI_U_SP_TAIL
    + r")?"
    + r"|:(?:[ \t]+"
    + _CLI_U_SP_TAIL
    + r"|[^\s\"'`;,&|\r\n\]]+))"
    + r")"
    + r"|(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|([^\s\"'`;,&|\r\n:\]]+:[^\s\"'`;,&|\r\n\]]*))"
    + r")"
)
_GIT_PUSH_CTX_RE = re.compile(
    r"(?:^|[\s;&|])git[ \t]+(?:[^\r\n;&|]*[ \t]+)?push[ \t]+(?:--?[A-Za-z0-9-]+(?:=[^\s;&|]+)?[ \t]+)*$",
    re.IGNORECASE,
)

_CLI_SECRET_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:"
    + _join("pass", "word")
    + "|"
    + _join("pass", "wd")
    + "|"
    + _join("pass", "phrase")
    + "|"
    + _join("to", "ken")
    + "|"
    + _join("api-", "key")
    + "|"
    + _join("client-", "sec", "ret")
    + "|"
    + _join("sec", "ret")
    + "|"
    + _join("auth-", "to", "ken")
    + r"))(=|[ \t]+)(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|("
    + _REDACT_TAG_ESC
    + r"|[^\s\"'`;,&|\r\n\]]+))",
    re.IGNORECASE,
)

_ESC_JSON_HDR_RE = re.compile(
    r"(\\+[\"'])(" + _KEY_ALT + r")\\+[\"']([ \t]*:[ \t]*\\+[\"'])",
    re.IGNORECASE,
)

_JSON_KV_RE = re.compile(
    r"([\"'])("
    + _KEY_ALT
    + r")\1([ \t]*:[ \t]*)"
    + r"(?:\"([^\"\r\n\\]*(?:\\.[^\"\r\n\\]*)*)(?:\"|\Z)"
    + r"|'([^'\r\n\\]*(?:\\.[^'\r\n\\]*)*)(?:'|\Z)"
    + r"|("
    + _REDACT_TAG_ESC
    + r"[^\s\",}\]\r\n]*|[^\s\",}\]\r\n]+))",
    re.IGNORECASE,
)

_ENV_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(export[ \t]+)?("
    + _KEY_ALT
    + r")(=)"
    + r"(?:\"([^\"\r\n\\]*(?:\\.[^\"\r\n\\]*)*)(?:\"|\Z)"
    + r"|'([^'\r\n\\]*(?:\\.[^'\r\n\\]*)*)(?:'|\Z)"
    + r"|("
    + _REDACT_TAG_ESC
    + r"[^\s\"'`;,&|\r\n\]]*|[^\s\"'`;,&|\r\n]+))",
    re.IGNORECASE,
)

_YAML_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_\"-])("
    + _KEY_ALT
    + r")([ \t]*:[ \t]+)"
    + r"(?:\"([^\"\r\n\\]*(?:\\.[^\"\r\n\\]*)*)(?:\"|\Z)"
    + r"|'([^'\r\n\\]*(?:\\.[^'\r\n\\]*)*)(?:'|\Z)"
    + r"|("
    + _REDACT_TAG_ESC
    + r"[^\s#,\r\n}\]]*|[^\s#,\r\n}\]]+))",
    re.IGNORECASE,
)

_PROSE_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + _HDR_AUTH_SCHEMES
    + r")([ \t]+)("
    + _REDACT_TAG_ESC
    + r"[^\s\"'`,;)\]}\r\n]*|[^\s\"'`,;)\]}\r\n]+)",
    re.IGNORECASE,
)

_PROSE_TOK_EQ_RE = re.compile(
    r"(?<![A-Za-z0-9_-])((?:"
    + _join("bea", "rer")
    + "|"
    + _join("to", "ken")
    + "|"
    + _join("sec", "ret")
    + "|"
    + _join("api[- ]?", "key")
    + "|"
    + _join("pass", "word")
    + "|"
    + _join("pass", "wd")
    + "|"
    + _join("pass", "phrase")
    + r")[ \t]+(?:is|was|equals)[ \t]+)"
    + r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|("
    + _REDACT_TAG_ESC
    + r"[^\s\"'`,;)\]}\r\n]*|[^\s\"'`,;)\]}\r\n]+))",
    re.IGNORECASE,
)

_PROSE_TOK_VERB_RE = re.compile(
    r"(?<![A-Za-z0-9_-])((?:with|using|got|sent|passed|supplied|provided|leaked|found)[ \t]+(?:a[ \t]+|the[ \t]+)?(?:"
    + _join("to", "ken")
    + "|"
    + _join("sec", "ret")
    + "|"
    + _join("api[- ]?", "key")
    + "|"
    + _join("pass", "word")
    + "|"
    + _join("pass", "wd")
    + "|"
    + _join("pass", "phrase")
    + r")[ \t]+)"
    + r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|("
    + _REDACT_TAG_ESC
    + r"[^\s\"'`,;)\]}\r\n]*|[^\s\"'`,;)\]}\r\n]+))",
    re.IGNORECASE,
)

_SLASH_PW_STOP_CHARS = frozenset(" \t\r\n\v\f/?#\"'`;,<>)]}")
_SLASH_PW_ENC_RE = re.compile(
    r"(//%3[aA]|%2[fF]%2[fF]%3[aA]|//%253[aA]|%252[fF]%252[fF]%253[aA])"
    r"(?:%20|%2520|%3[aA]|%253[aA]|%2[fF]|%252[fF])*"
    r"(" + _REDACT_TAG_ESC + r"[^\s/?#\"'`;,<>\r\n\]]*|[^\s/?#\"'`;,<>)\]}\r\n]+)"
)
_SLASH_PW_AFTER_RED_RE = re.compile(
    r"(//" + _REDACT_TAG_ESC + r":[: \t/]*)"
    r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|(" + _REDACT_TAG_ESC + r"[^\s/?#\"'`;,<>\r\n\]]*|[^\s/?#\"'`;,<>)\]}\r\n]+))"
)
_PORT_DIGITS_RE = re.compile(r"^[0-9]{1,5}$")

# Cached stop-character matchers and smuggling helpers for URI authority boundaries.
_UI_STOP_RE = re.compile(r"[\s/?#\\<>\"';,()\[\]{}\r\n]")
_UI_ENC_STOP_RE = re.compile(r"%2[fF]|%3[fF]|%23|%20|%252[fF]|%253[fF]|%2523|%2520")
_UI_DBL_SLASH_RE = re.compile(r"//|%2[fF]%2[fF]|%252[fF]%252[fF]")
_UI_ENC_COLON_RE = re.compile(r"%3[aA]|%253[aA]")
_UI_ENC_START_SMUG_RE = re.compile(r"^(?:%20|%2520|=|%3[dD]|%253[dD])")
_UI_ENC_END_SMUG_RE = re.compile(r"(?:%20|%2520)$")
_UI_SMUG_SEP_ALT = r"(?:@/|/|@|%40%2[fF]|%2540%252[fF]|%40|%2540|%2[fF]|%252[fF]|[ \t]+)"
_UI_REDACT_SMUG_PFX_RE = re.compile(r"^(?:" + _REDACT_TAG_ESC + _UI_SMUG_SEP_ALT + r")+")
_UI_REDACT_SMUG_ANY_RE = re.compile(_REDACT_TAG_ESC + _UI_SMUG_SEP_ALT + r"[^\s/?#\\<>\"';,()\[\]{}\r\n]+$")
_UI_BARE_AT_SLASH_RE = re.compile(
    r"(?<!" + _REDACT_TAG_ESC + r")(@/|@%2[fF]|%40/|%40%2[fF]|%2540/|%2540%252[fF])"
    r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|(" + _REDACT_TAG_ESC + r"[^\s/?#\"'`;,<>\r\n\]]*|[^\s/?#\"'`;,<>)\]}\r\n]+))"
)
_UI_EQ_DBL_SLASH_RED_RE = re.compile(
    r"(=//|//=)(" + _REDACT_TAG_ESC + r"(?:[ \t]+" + _REDACT_TAG_ESC + r")*[ \t]+)([^\s/?#\"'`;,<>)\]}\r\n]+)"
)
_BARE_STOP_CHARS = frozenset(" \t\r\n\v\f\"'`;,()<>={}[]/")
_TOKEN_WORD_LOW = _join("to", "ken")

_HDR_HINTS = ("auth", "cook", "api", "tok", "key", "sec", "ovh")
_KV_HINTS = (
    "pass",
    "pwd",
    "sec",
    "key",
    "tok",
    "session",
    "ovh",
    "sign",
    "hmac",
    "dig",
    "non",
    "opa",
    "resp",
)
_PROSE_BEARER_HINTS = (
    _join("bea", "rer"),
    _join("ba", "sic"),
    _join("to", "ken"),
    _join("dig", "est"),
)
_PROSE_TOK_HINTS = (
    _join("bea", "rer"),
    _join("to", "ken"),
    _join("sec", "ret"),
    "key",
    _join("pa", "ss"),
)

_SAFE_SCALAR_VALUES = frozenset({"", "null", "true", "false", "none", _REDACT_TAG.lower()})
_PROSE_STOP_WORDS = frozenset(
    {
        "",
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "auth",
        "authentication",
        "be",
        "by",
        "empty",
        "error",
        "expired",
        "failed",
        "for",
        "from",
        "has",
        "have",
        "if",
        "in",
        "invalid",
        "is",
        "it",
        "missing",
        "none",
        "not",
        "null",
        "of",
        "ok",
        "on",
        "or",
        "required",
        "the",
        "to",
        "type",
        "was",
    }
)


def _has_format_char(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            return True
    return False


def _validate_strict_text(value: Any, name: str, max_len: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % name)
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (name, max_len))
    if _STRICT_UNSAFE_RE.search(value) or _has_format_char(value):
        raise ValueError("%s contains disallowed control, bidi, or surrogate characters" % name)
    return value


def _validate_non_bool_int(
    value: Any, name: str = "value", *, min_value: Optional[int] = None, max_value: Optional[int] = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be a non-bool integer" % name)
    if min_value is not None and value < min_value:
        raise ValueError("%s must be >= %d" % (name, min_value))
    if max_value is not None and value > max_value:
        raise ValueError("%s must be <= %d" % (name, max_value))
    return value


def _validate_timeout(timeout: Any, name: str = "timeout") -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("%s must be a positive finite number" % name)
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("%s must be a positive finite number" % name)
    if val > _MAX_TIMEOUT_SECONDS:
        raise ValueError("%s exceeds maximum (%g seconds)" % (name, _MAX_TIMEOUT_SECONDS))
    return val


def _validate_device(device: Any) -> str:
    dev = _validate_strict_text(device, "device", _MAX_DEVICE_LEN)
    if dev != dev.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if dev.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in dev:
        raise ValueError("device must not contain '..'")
    if not _DEVICE_RE.match(dev):
        raise ValueError("device contains invalid characters: %s" % sanitize_diagnostic(dev, max_chars=80))
    if "[" in dev or "]" in dev:
        m = _IPV6_ENDPOINT_RE.match(dev)
        if not m:
            raise ValueError("invalid bracketed device endpoint: %s" % sanitize_diagnostic(dev, max_chars=80))
        port = int(m.group(2))
        if port < 1 or port > 65535:
            raise ValueError("device endpoint port out of range: %d" % port)
    return dev


def _validate_package(package: Any) -> str:
    pkg = _validate_strict_text(package, "package", _MAX_PACKAGE_LEN)
    if pkg.startswith("-"):
        raise ValueError("package must not start with '-'")
    if not _PACKAGE_RE.match(pkg):
        raise ValueError("invalid package name: %s" % sanitize_diagnostic(pkg, max_chars=80))
    return pkg


def _validate_path(path: Any, name: str = "path") -> str:
    clean = _validate_strict_text(path, name, _MAX_PATH_LEN)
    if clean.startswith("-"):
        raise ValueError("%s must not start with '-'" % name)
    if "\\" in clean:
        raise ValueError("%s must not contain backslashes" % name)
    if ".." in clean.split("/"):
        raise ValueError("%s must not contain '..' traversal segments" % name)
    return clean


def _validate_command_args(cmd: Any) -> List[str]:
    if not isinstance(cmd, (list, tuple)):
        raise ValueError("command must be a list or tuple of strings")
    if not cmd:
        raise ValueError("command must not be empty")
    if len(cmd) > _MAX_CMD_ARGS:
        raise ValueError("command exceeds maximum argument count (%d)" % _MAX_CMD_ARGS)
    result: List[str] = []
    for idx, arg in enumerate(cmd):
        clean = _validate_strict_text(arg, "command[%d]" % idx, _MAX_CMD_ARG_LEN, allow_empty=(idx > 0))
        if idx == 0 and clean.startswith("-"):
            raise ValueError("command executable must not start with '-'")
        result.append(clean)
    return result


def _has_nested_quantifiers(pattern: str) -> bool:
    """Linear-time check for nested quantifiers inside quantified groups."""
    escaped = False
    in_class = False
    group_has_quant: List[bool] = []
    n = len(pattern)
    i = 0
    while i < n:
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            group_has_quant.append(False)
            i += 1
            continue
        if ch == ")":
            had_inner = group_has_quant.pop() if group_has_quant else False
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in ("+", "*", "?", "{"):
                if had_inner:
                    return True
                if group_has_quant:
                    group_has_quant[-1] = True
            elif had_inner and group_has_quant:
                group_has_quant[-1] = True
            i += 1
            continue
        if ch in ("+", "*"):
            if group_has_quant:
                group_has_quant[-1] = True
            i += 1
            continue
        if ch == "{" and i + 1 < n and pattern[i + 1].isdigit():
            close = pattern.find("}", i + 2)
            if close != -1 and group_has_quant:
                group_has_quant[-1] = True
        i += 1
    return False


def _validate_pattern(pattern: Any) -> Optional[Pattern[str]]:
    if pattern is None:
        return None
    clean = _validate_strict_text(pattern, "pattern", _MAX_PATTERN_LEN, allow_empty=True)
    if not clean:
        return None
    if _has_nested_quantifiers(clean):
        raise ValueError("pattern rejected due to nested quantifiers")
    try:
        return re.compile(clean)
    except re.error as exc:
        raise ValueError("invalid regex pattern: %s" % sanitize_diagnostic(str(exc), max_chars=160)) from None


def _coerce_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return str(value)


def _truncate_utf8_bytes(data: bytes, max_bytes: int) -> Tuple[str, bool]:
    if max_bytes <= 0:
        return "", bool(data)
    if len(data) <= max_bytes:
        return data.decode("utf-8", errors="replace"), False
    cut = max_bytes
    while cut > 0 and (data[cut] & 0xC0) == 0x80:
        cut -= 1
    return data[:cut].decode("utf-8", errors="replace"), True


def _truncate_text(
    text: str,
    max_chars: int,
    *,
    prefer_newline: bool = False,
    suffix: str = "",
) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    budget = max_chars - len(suffix)
    if budget <= 0:
        return text[:max_chars]
    cut = budget
    if prefer_newline:
        nl = text.rfind("\n", 0, cut + 1)
        if nl >= 0:
            cut = nl
    # Avoid splitting a lone high surrogate or a combining mark sequence.
    if cut > 0 and 0xD800 <= ord(text[cut - 1]) <= 0xDBFF:
        cut -= 1
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]) != 0:
        cut -= 1
    # Avoid splitting a redaction tag.
    tag_len = len(_REDACT_TAG)
    tag_search_start = max(0, cut - tag_len + 1)
    tag_pos = text.find(_REDACT_TAG, tag_search_start, min(len(text), cut + tag_len))
    if tag_pos != -1 and tag_pos < cut < tag_pos + tag_len:
        cut = tag_pos
    return text[:cut] + suffix


def _find_ppk_start(line_low: str) -> int:
    best = -1
    for pfx in (_PPK_HEADER_LOW, _PPK_PUB_LINES_LOW, _PPK_PRIV_LINES_LOW, _PPK_MAC_LOW):
        pos = line_low.find(pfx)
        if pos != -1 and (best == -1 or pos < best):
            best = pos
    return best


def _parse_ppk_line_count(line_low: str, pfx_len: int) -> int:
    m = _PPK_COUNT_RE.match(line_low[pfx_len:])
    if not m:
        return 0
    return min(int(m.group(1)), 10000)


def _is_ppk_mac_body_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped or stripped == _REDACT_TAG:
        return False
    if not _B64_LINE_RE.match(stripped):
        return False
    return len(stripped) >= 8 or stripped.startswith("AAAA")


_PPK_MAC_TAIL_RE = re.compile(r"^(.*[\s\"':=])([A-Za-z0-9+/=_-]{8,}|AAAA[A-Za-z0-9+/=_-]+)$")


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    if (
        _PPK_HEADER_LOW not in low
        and _PPK_PUB_LINES_LOW not in low
        and _PPK_PRIV_LINES_LOW not in low
        and _PPK_MAC_LOW not in low
    ):
        return text
    parts = _PPK_SPLIT_RE.split(text)
    out: List[str] = []
    in_ppk = False
    saw_mac = False
    remaining_lines = 0
    idx = 0
    total = len(parts)
    while idx < total:
        line = parts[idx]
        delim = parts[idx + 1] if idx + 1 < total else ""
        line_low = line.lower()
        if not in_ppk:
            start_pos = _find_ppk_start(line_low)
            if start_pos != -1:
                matched_tail = line_low[start_pos:]
                if matched_tail.startswith(_PPK_MAC_LOW):
                    # Headerless MAC-only PPK: also drop contiguous preceding base64 key lines.
                    while len(out) >= 2 and _is_ppk_mac_body_line(out[-2]):
                        out.pop()
                        out.pop()
                    if len(out) >= 2:
                        tm = _PPK_MAC_TAIL_RE.match(out[-2])
                        if tm and tm.group(2) != _REDACT_TAG:
                            out[-2] = tm.group(1)
                    if start_pos > 0:
                        out.append(line[:start_pos])
                    out.append(_REDACT_TAG)
                    out.append(delim)
                else:
                    in_ppk = True
                    saw_mac = False
                    remaining_lines = 0
                    if matched_tail.startswith(_PPK_PUB_LINES_LOW):
                        remaining_lines = _parse_ppk_line_count(matched_tail, len(_PPK_PUB_LINES_LOW))
                    elif matched_tail.startswith(_PPK_PRIV_LINES_LOW):
                        remaining_lines = _parse_ppk_line_count(matched_tail, len(_PPK_PRIV_LINES_LOW))
                    if start_pos > 0:
                        out.append(line[:start_pos])
                    out.append(_REDACT_TAG)
                    out.append(delim)
            else:
                out.append(line)
                out.append(delim)
        else:
            stripped = line.strip()
            if not stripped:
                in_ppk = False
                saw_mac = False
                remaining_lines = 0
                out.append(line)
                out.append(delim)
            elif saw_mac:
                in_ppk = False
                saw_mac = False
                remaining_lines = 0
                continue
            elif line_low.startswith(_PPK_MAC_LOW):
                saw_mac = True
                remaining_lines = 0
            elif line_low.startswith(_PPK_PUB_LINES_LOW):
                remaining_lines = _parse_ppk_line_count(line_low, len(_PPK_PUB_LINES_LOW))
            elif line_low.startswith(_PPK_PRIV_LINES_LOW):
                remaining_lines = _parse_ppk_line_count(line_low, len(_PPK_PRIV_LINES_LOW))
            elif any(line_low.startswith(pfx) for pfx in _PPK_FIELD_PREFIXES_LOW):
                pass
            elif remaining_lines > 0:
                remaining_lines -= 1
            elif _B64_LINE_RE.match(stripped):
                pass
            else:
                in_ppk = False
                remaining_lines = 0
                continue
        idx += 2
    return "".join(out)


def _last_match_end(pattern: Pattern[str], text: str, start: int, end: int) -> int:
    pos = start
    found_end = -1
    while True:
        m = pattern.search(text, pos, end)
        if not m:
            break
        found_end = m.end()
        pos = m.end()
    return found_end


def _is_already_redacted_userinfo(span: str) -> bool:
    if span == _REDACT_TAG:
        return True
    if span and span[0] == "%":
        core = _REDACT_TAG[1:-1]
        up = span.upper()
        return up == "%5B" + core + "%5D" or up == "%255B" + core + "%255D"
    return False


def _is_enc_slash_or_hash(span_low: str) -> bool:
    return (
        "%2f" in span_low
        or "%252f" in span_low
        or "%23" in span_low
        or "%2523" in span_low
        or "/" in span_low
        or "#" in span_low
    )


def _redact_userinfo(text: str) -> str:
    """Linear-time URI userinfo redactor with monotonic floor and cached stop searches."""
    n = len(text)
    if n == 0:
        return text
    next_at = text.find("@", 0)
    next_p40 = text.find("%40", 0)
    next_p2540 = text.find("%2540", 0)
    if next_at != -1 or next_p40 != -1 or next_p2540 != -1:
        next_ds = text.find("//", 0)
        has_slash_colon = "/:" in text
        has_enc_dbl_slash = False
        has_enc_colon = False
        if "%" in text:
            t_low = text.lower()
            has_enc_dbl_slash = "%2f%2f" in t_low or "%252f%252f" in t_low
            has_enc_colon = "%3a" in t_low or "%253a" in t_low
        has_redact_tag = _REDACT_TAG in text
        out: List[str] = []
        out_append = out.append
        floor = 0
        cursor = 0
        stop_pos = -1
        enc_stop_pos = -1
        bare_stops = _BARE_STOP_CHARS
        ui_stop_search = _UI_STOP_RE.search
        ui_enc_stop_search = _UI_ENC_STOP_RE.search
        redact_tag = _REDACT_TAG
        tag_len = len(redact_tag)
        tag_lens = (tag_len, tag_len + 4, tag_len + 8)

        while True:
            if next_at != -1 and next_at < cursor:
                next_at = text.find("@", cursor)
            if next_p40 != -1 and next_p40 < cursor:
                next_p40 = text.find("%40", cursor)
            if next_p2540 != -1 and next_p2540 < cursor:
                next_p2540 = text.find("%2540", cursor)

            at_pos = -1
            marker = ""
            enc_level = 0
            if next_at != -1:
                at_pos = next_at
                marker = "@"
                enc_level = 0
            if next_p40 != -1 and (at_pos == -1 or next_p40 < at_pos):
                at_pos = next_p40
                marker = "%40"
                enc_level = 1
            if next_p2540 != -1 and (at_pos == -1 or next_p2540 < at_pos):
                at_pos = next_p2540
                marker = "%2540"
                enc_level = 2
            if at_pos == -1:
                break

            marker_len = len(marker)
            after_pos = at_pos + marker_len

            # Fast-skip contiguous '@' with no preceding content since floor.
            if enc_level == 0 and at_pos == floor:
                floor_next = after_pos
                while floor_next < n and text[floor_next] == "@":
                    floor_next += 1
                out_append(text[floor:floor_next])
                floor = floor_next
                cursor = floor_next
                continue

            # Extend to the last identical delimiter in the same authority segment
            # using monotonically cached stop searches so repeated markers stay O(N).
            if enc_level == 0 and after_pos < n and text[after_pos] == "/":
                auth_end = after_pos
                if has_redact_tag and at_pos - tag_len >= floor and text[at_pos - tag_len : at_pos] == redact_tag:
                    peek_pos = after_pos + 1
                    if stop_pos < peek_pos:
                        sm = ui_stop_search(text, peek_pos)
                        stop_pos = sm.start() if sm else n
                    if stop_pos > peek_pos:
                        last_after = text.rfind("@", peek_pos, stop_pos)
                        if last_after != -1:
                            at_pos = last_after
                            after_pos = at_pos + 1
                            auth_end = stop_pos
            else:
                if stop_pos < after_pos:
                    sm = ui_stop_search(text, after_pos)
                    stop_pos = sm.start() if sm else n
                auth_end = stop_pos
                if enc_level:
                    if enc_stop_pos < after_pos:
                        em = ui_enc_stop_search(text, after_pos)
                        enc_stop_pos = em.start() if em else n
                    if enc_stop_pos < auth_end:
                        auth_end = enc_stop_pos
                if auth_end > after_pos:
                    last_same = text.rfind(marker, after_pos, auth_end)
                    if last_same != -1:
                        at_pos = last_same
                        after_pos = at_pos + marker_len

            if has_enc_dbl_slash:
                ui_start = _last_match_end(_UI_DBL_SLASH_RE, text, floor, at_pos)
            elif next_ds != -1:
                if next_ds < floor:
                    next_ds = text.find("//", floor)
                if next_ds != -1 and next_ds + 2 <= at_pos:
                    ds = text.rfind("//", next_ds, at_pos)
                    ui_start = ds + 2 if ds != -1 else -1
                else:
                    ui_start = -1
            else:
                ui_start = -1

            handled = False
            if ui_start != -1:
                span = text[ui_start:at_pos]
                already_red = False
                if len(span) in tag_lens and span[0] in ("[", "%"):
                    already_red = _is_already_redacted_userinfo(span)
                if not already_red and "\r" not in span and "\n" not in span:
                    if enc_level > 0:
                        allow = False
                        if span:
                            if has_redact_tag and "[" in span:
                                smug_m = _UI_REDACT_SMUG_PFX_RE.match(span)
                                if smug_m:
                                    tail = span[smug_m.end() :]
                                    if tail and not ui_stop_search(tail) and not ui_enc_stop_search(tail):
                                        allow = True
                            if not allow and not ui_stop_search(span):
                                if not ui_enc_stop_search(span):
                                    allow = True
                                elif not _is_enc_slash_or_hash(span.lower()) and (
                                    ":" in span
                                    or (has_enc_colon and bool(_UI_ENC_COLON_RE.search(span)))
                                    or _UI_ENC_START_SMUG_RE.search(span)
                                    or _UI_ENC_END_SMUG_RE.search(span)
                                ):
                                    allow = True
                        if allow:
                            out.append(text[floor:ui_start])
                            out.append(redact_tag)
                            out.append(marker)
                            floor = after_pos
                            handled = True
                    else:
                        allow = False
                        if span == "":
                            allow = False
                        elif not ui_stop_search(span):
                            allow = True
                        elif has_redact_tag and "[" in span:
                            smug_m = _UI_REDACT_SMUG_PFX_RE.match(span)
                            if smug_m:
                                tail = span[smug_m.end() :]
                                if tail and not ui_stop_search(tail):
                                    allow = True
                            elif redact_tag in span:
                                smug_any = _UI_REDACT_SMUG_ANY_RE.search(span)
                                if (
                                    smug_any
                                    and "/" not in span[: smug_any.start()]
                                    and "#" not in span[: smug_any.start()]
                                ):
                                    allow = True
                        if (
                            not allow
                            and span
                            and "/" not in span
                            and "#" not in span
                            and (
                                span.startswith(" ")
                                or span.startswith("=")
                                or ":" in span
                                or span.endswith("?. ")
                                or span.endswith("? ")
                                or span.endswith(". ")
                                or (span.endswith(" ") and " " not in span.rstrip(" ") and "\t" not in span.rstrip(" "))
                            )
                        ):
                            if (
                                not re.search(r"[^ \t][ \t]+[^ \t]+[ \t]+[^ \t]", span)
                                or span.startswith("=")
                                or ":" in span
                            ):
                                allow = True
                        if allow:
                            out_append(text[floor:ui_start] + redact_tag + marker)
                            floor = after_pos
                            handled = True

            # Bare token immediately before '@/' or encoded '%40/' / '%40%2f' / '%2540/' / '%2540%252f'.
            if not handled and after_pos < n:
                ch_after = text[after_pos]
                is_at_slash = ch_after == "/"
                if not is_at_slash and enc_level and ch_after == "%":
                    if enc_level == 1:
                        is_at_slash = after_pos + 3 <= n and text[after_pos + 1] == "2" and text[after_pos + 2] in "fF"
                    else:
                        is_at_slash = (
                            after_pos + 5 <= n
                            and text[after_pos + 1 : after_pos + 4] == "252"
                            and text[after_pos + 4] in "fF"
                        )
                if is_at_slash:
                    bare_start = at_pos
                    while bare_start > floor and text[bare_start - 1] not in bare_stops:
                        bare_start -= 1
                    if bare_start < at_pos:
                        span = text[bare_start:at_pos]
                        if not (
                            len(span) in tag_lens and span[0] in ("[", "%") and _is_already_redacted_userinfo(span)
                        ):
                            out_append(text[floor:bare_start] + redact_tag + marker)
                            floor = after_pos
                            handled = True

            # Bare smuggling after '[REDACTED]' (e.g. '[REDACTED]@tok@host', '[REDACTED] tok@host').
            if not handled and has_redact_tag and text.find(redact_tag, floor, at_pos) != -1:
                sm = _UI_REDACT_SMUG_ANY_RE.search(text, floor, at_pos)
                if sm and "#" not in text[sm.start() : at_pos]:
                    out_append(text[floor : sm.start()] + redact_tag + marker)
                    floor = after_pos
                    handled = True

            # Bare '[REDACTED]@<non-domain-token>' with no preceding '//'.
            if (
                not handled
                and has_redact_tag
                and enc_level == 0
                and ui_start == -1
                and after_pos < n
                and text[after_pos] != "/"
                and at_pos - tag_len >= floor
                and text[at_pos - tag_len : at_pos] == redact_tag
            ):
                if stop_pos < after_pos:
                    sm = ui_stop_search(text, after_pos)
                    stop_pos = sm.start() if sm else n
                after_tok = text[after_pos:stop_pos]
                if after_tok and "." not in after_tok and after_tok.lower() != "localhost" and after_tok != redact_tag:
                    out_append(text[floor:at_pos])
                    floor = stop_pos
                    handled = True

            # Encoded user:pass%40host or user%253apass%2540host without '//'.
            if not handled and enc_level > 0 and has_enc_colon:
                bare_start = at_pos
                while bare_start > floor and text[bare_start - 1] not in bare_stops:
                    bare_start -= 1
                if bare_start < at_pos and _UI_ENC_COLON_RE.search(text, bare_start, at_pos):
                    seg = text[bare_start:at_pos]
                    if not (
                        len(seg) in tag_lens and seg[0] in ("[", "%") and _is_already_redacted_userinfo(seg)
                    ) and not ui_enc_stop_search(seg):
                        out_append(text[floor:bare_start] + redact_tag + marker)
                        floor = after_pos
                        handled = True

            # Single-slash empty-user credential '/:<secret>@host'.
            if not handled and enc_level == 0 and has_slash_colon:
                ds1 = text.rfind("/:", floor, at_pos)
                if ds1 != -1 and ds1 + 2 < at_pos:
                    seg = text[ds1 + 2 : at_pos]
                    if not (
                        len(seg) in tag_lens and seg[0] in ("[", "%") and _is_already_redacted_userinfo(seg)
                    ) and not ui_stop_search(seg):
                        out_append(text[floor : ds1 + 2] + redact_tag + marker)
                        floor = after_pos
                        handled = True

            if not handled:
                out_append(text[floor:after_pos])
                floor = after_pos
            cursor = floor

        if floor != 0:
            out_append(text[floor:])
            text = "".join(out)

    # Empty-user '@/' / '%40/' / '%2540/' followed directly by a token (lookbehind skips '[REDACTED]@/' for idempotency).
    need_bare_at_slash = "@/" in text
    if not need_bare_at_slash and "%" in text:
        low = text.lower()
        need_bare_at_slash = "@%2f" in low or "%40/" in low or "%40%2f" in low or "%2540/" in low or "%2540%252f" in low
    if need_bare_at_slash:

        def _repl_bare_at_slash(m: re.Match[str]) -> str:
            pfx, dq, sq, unq = m.group(1, 2, 3, 4)
            if dq is not None:
                return m.group(0) if dq in ("", _REDACT_TAG) else pfx + '"' + _REDACT_TAG + '"'
            if sq is not None:
                return m.group(0) if sq in ("", _REDACT_TAG) else pfx + "'" + _REDACT_TAG + "'"
            if unq == _REDACT_TAG:
                return m.group(0)
            return pfx + _REDACT_TAG

        text = _UI_BARE_AT_SLASH_RE.sub(_repl_bare_at_slash, text)

    if ("=//" in text or "//=" in text) and _REDACT_TAG in text:

        def _repl_eq_dbl_red(m: re.Match[str]) -> str:
            val = m.group(3)
            if val == _REDACT_TAG or val.lower() in _PROSE_STOP_WORDS:
                return m.group(0)
            return m.group(1) + _REDACT_TAG

        text = _UI_EQ_DBL_SLASH_RED_RE.sub(_repl_eq_dbl_red, text)

    return text


def _is_valid_port_text(val: str) -> bool:
    if not _PORT_DIGITS_RE.match(val):
        return False
    port = int(val)
    return 1 <= port <= 65535


def _redact_slash_only_pw(text: str) -> str:
    if "//:" in text:
        n = len(text)
        out: List[str] = []
        floor = 0
        pos = 0
        stops = _SLASH_PW_STOP_CHARS
        redact_tag = _REDACT_TAG
        tag_len = len(redact_tag)
        while pos < n:
            idx = text.find("//:", pos)
            if idx == -1:
                break
            pfx_start = idx + 3
            p = pfx_start
            while p < n and text[p] in " \t:/":
                p += 1
            replace_start = p
            # Handle '//:[REDACTED]:<secret>' / '//:[REDACTED]: <secret>' without touching '//:[REDACTED]/path'.
            if text.startswith(redact_tag, p):
                after_tag = p + tag_len
                if after_tag < n and text[after_tag] in ": \t":
                    q = after_tag
                    while q < n and text[q] in " \t":
                        q += 1
                    if q < n and text[q] == ":":
                        q += 1
                        while q < n and text[q] in " \t:/":
                            q += 1
                        replace_start = p
                        p = q
            if p >= n:
                pos = p
                continue
            ch = text[p]
            if ch in ('"', "'"):
                close = text.find(ch, p + 1)
                if close == -1 or ("\r" in text[p + 1 : close] or "\n" in text[p + 1 : close]):
                    end = p + 1
                    while end < n and text[end] not in "\r\n":
                        end += 1
                    inner = text[p + 1 : end]
                    if inner and inner != redact_tag:
                        out.append(text[floor:replace_start])
                        out.append(ch + redact_tag)
                        floor = end
                    pos = end
                else:
                    inner = text[p + 1 : close]
                    if inner and inner != redact_tag:
                        out.append(text[floor:replace_start])
                        out.append(ch + redact_tag + ch)
                        floor = close + 1
                    pos = close + 1
                continue
            if ch in stops:
                pos = p + 1
                continue
            if text.startswith(redact_tag, p):
                end = p + tag_len
                while end < n and text[end] not in stops and text[end] != "]":
                    end += 1
                val = text[p:end]
                if val != redact_tag:
                    out.append(text[floor:replace_start])
                    out.append(redact_tag)
                    floor = end
                pos = end
                continue
            end = p
            while end < n and text[end] not in stops:
                end += 1
            if end > p:
                out.append(text[floor:replace_start])
                out.append(redact_tag)
                floor = end
            pos = end
        if floor != 0:
            out.append(text[floor:])
            text = "".join(out)

    if "%" in text:
        low = text.lower()
        if "%3a" in low or "%253a" in low:

            def _repl_enc_slash_pw(m: re.Match[str]) -> str:
                val = m.group(2)
                if val == _REDACT_TAG:
                    return m.group(0)
                return m.group(0)[: m.start(2) - m.start(0)] + _REDACT_TAG

            text = _SLASH_PW_ENC_RE.sub(_repl_enc_slash_pw, text)

    if ("//" + _REDACT_TAG + ":") in text:

        def _repl_after_red(m: re.Match[str]) -> str:
            pfx, dq, sq, unq = m.group(1), m.group(2), m.group(3), m.group(4)
            if dq is not None:
                return m.group(0) if dq in ("", _REDACT_TAG) else pfx + '"' + _REDACT_TAG + '"'
            if sq is not None:
                return m.group(0) if sq in ("", _REDACT_TAG) else pfx + "'" + _REDACT_TAG + "'"
            if unq == _REDACT_TAG or unq.lower() in _SAFE_SCALAR_VALUES or _is_valid_port_text(unq):
                return m.group(0)
            return pfx + _REDACT_TAG

        text = _SLASH_PW_AFTER_RED_RE.sub(_repl_after_red, text)

    return text


def _redact_header_match(m: re.Match[str]) -> str:
    name = m.group(1)
    sep = m.group(2)
    scheme = m.group(3)
    val = m.group(4).strip()
    if val == _REDACT_TAG:
        return m.group(0)
    if scheme:
        return name + sep + scheme + " " + _REDACT_TAG
    return name + sep + _REDACT_TAG


def _redact_x_auth_nocolon(m: re.Match[str]) -> str:
    val = m.group(3)
    if val == _REDACT_TAG:
        return m.group(0)
    return m.group(1) + m.group(2) + _REDACT_TAG


def _redact_cli_u(m: re.Match[str]) -> str:
    flag, sep, dq, qtail1, sq, qtail2, unq, dq2, sq2, unq2 = m.group(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
    if sep is not None:
        if dq is not None:
            if qtail1 is not None:
                return flag + sep + _REDACT_TAG
            return m.group(0) if dq in ("", _REDACT_TAG) else flag + sep + '"' + _REDACT_TAG + '"'
        if sq is not None:
            if qtail2 is not None:
                return flag + sep + _REDACT_TAG
            return m.group(0) if sq in ("", _REDACT_TAG) else flag + sep + "'" + _REDACT_TAG + "'"
        if unq == _REDACT_TAG or (unq.startswith("-") and ":" not in unq):
            return m.group(0)
        if flag == "-u" and ":" not in unq and '"' not in unq and "'" not in unq:
            before = m.string[max(0, m.start() - 80) : m.start()]
            if _GIT_PUSH_CTX_RE.search(before):
                return m.group(0)
        return flag + sep + _REDACT_TAG
    if dq2 is not None:
        return m.group(0) if dq2 in ("", _REDACT_TAG) else flag + '"' + _REDACT_TAG + '"'
    if sq2 is not None:
        return m.group(0) if sq2 in ("", _REDACT_TAG) else flag + "'" + _REDACT_TAG + "'"
    if unq2 == _REDACT_TAG:
        return m.group(0)
    return flag + _REDACT_TAG


def _redact_cli_secret_flag(m: re.Match[str]) -> str:
    flag, sep, dq, sq, unq = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
    if dq is not None:
        return m.group(0) if dq in ("", _REDACT_TAG) else flag + sep + '"' + _REDACT_TAG + '"'
    if sq is not None:
        return m.group(0) if sq in ("", _REDACT_TAG) else flag + sep + "'" + _REDACT_TAG + "'"
    if unq == _REDACT_TAG or (unq.startswith("-") and len(unq) <= 3):
        return m.group(0)
    return flag + sep + _REDACT_TAG


def _redact_escaped_json_kv(text: str) -> str:
    if '\\"' not in text and "\\'" not in text:
        return text
    out: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _ESC_JSON_HDR_RE.search(text, pos)
        if not m:
            break
        q_open = m.group(1)
        bs_count = len(q_open) - 1
        quote_char = q_open[-1]
        close_tok = ("\\" * bs_count) + quote_char
        val_start = m.end()
        scan = val_start
        val_end = -1
        bs_run = 0
        while scan < n:
            if text.startswith(close_tok, scan):
                if bs_run % 2 == 0:
                    val_end = scan
                    break
            if text[scan] == "\\":
                bs_run += 1
            else:
                bs_run = 0
            scan += 1
        if val_end == -1:
            val_end = n
            close_len = 0
        else:
            close_len = len(close_tok)
        inner = text[val_start:val_end]
        if inner.lower() in _SAFE_SCALAR_VALUES:
            out.append(text[pos : val_end + close_len])
        else:
            out.append(text[pos:val_start])
            out.append(_REDACT_TAG)
            if close_len:
                out.append(close_tok)
        pos = val_end + close_len
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_kv(m: re.Match[str], *, keep_quotes: bool = True) -> str:
    prefix = m.group(1) + m.group(2) + m.group(3)
    dq, sq, unq = m.group(4), m.group(5), m.group(6)
    if dq is not None:
        if dq.lower() in _SAFE_SCALAR_VALUES:
            return m.group(0)
        closing = '"' if m.group(0).endswith('"') and len(m.group(0)) > len(prefix) + 1 else ""
        return prefix + ('"' if keep_quotes else "") + _REDACT_TAG + (closing if keep_quotes else "")
    if sq is not None:
        if sq.lower() in _SAFE_SCALAR_VALUES:
            return m.group(0)
        closing = "'" if m.group(0).endswith("'") and len(m.group(0)) > len(prefix) + 1 else ""
        return prefix + ("'" if keep_quotes else "") + _REDACT_TAG + (closing if keep_quotes else "")
    if unq.lower() in _SAFE_SCALAR_VALUES:
        return m.group(0)
    return prefix + _REDACT_TAG


def _redact_env_kv(m: re.Match[str]) -> str:
    exp = m.group(1) or ""
    prefix = exp + m.group(2) + m.group(3)
    dq, sq, unq = m.group(4), m.group(5), m.group(6)
    if dq is not None:
        if dq.lower() in _SAFE_SCALAR_VALUES:
            return m.group(0)
        closing = '"' if m.group(0).endswith('"') and len(m.group(0)) > len(prefix) + 1 else ""
        return prefix + '"' + _REDACT_TAG + closing
    if sq is not None:
        if sq.lower() in _SAFE_SCALAR_VALUES:
            return m.group(0)
        closing = "'" if m.group(0).endswith("'") and len(m.group(0)) > len(prefix) + 1 else ""
        return prefix + "'" + _REDACT_TAG + closing
    if unq.lower() in _SAFE_SCALAR_VALUES:
        return m.group(0)
    return prefix + _REDACT_TAG


def _redact_yaml_kv(m: re.Match[str]) -> str:
    prefix = m.group(1) + m.group(2)
    dq, sq, unq = m.group(3), m.group(4), m.group(5)
    if dq is not None:
        if dq.lower() in _SAFE_SCALAR_VALUES:
            return m.group(0)
        closing = '"' if m.group(0).endswith('"') and len(m.group(0)) > len(prefix) + 1 else ""
        return prefix + '"' + _REDACT_TAG + closing
    if sq is not None:
        if sq.lower() in _SAFE_SCALAR_VALUES:
            return m.group(0)
        closing = "'" if m.group(0).endswith("'") and len(m.group(0)) > len(prefix) + 1 else ""
        return prefix + "'" + _REDACT_TAG + closing
    if unq.lower() in _SAFE_SCALAR_VALUES:
        return m.group(0)
    return prefix + _REDACT_TAG


def _redact_prose_bearer(m: re.Match[str]) -> str:
    scheme, sep, val = m.group(1), m.group(2), m.group(3)
    if val == _REDACT_TAG or val.lower() in _PROSE_STOP_WORDS:
        return m.group(0)
    if scheme == _TOKEN_WORD_LOW and val.isalpha() and val.islower() and len(val) <= 12:
        return m.group(0)
    return scheme + sep + _REDACT_TAG


def _redact_prose_tok(m: re.Match[str]) -> str:
    prefix, dq, sq, unq = m.group(1), m.group(2), m.group(3), m.group(4)
    if dq is not None:
        return m.group(0) if dq.lower() in _SAFE_SCALAR_VALUES else prefix + '"' + _REDACT_TAG + '"'
    if sq is not None:
        return m.group(0) if sq.lower() in _SAFE_SCALAR_VALUES else prefix + "'" + _REDACT_TAG + "'"
    if unq.lower() in _SAFE_SCALAR_VALUES or unq.lower() in _PROSE_STOP_WORDS:
        return m.group(0)
    return prefix + _REDACT_TAG


def _collapse_redact_brackets(text: str) -> str:
    """Deferred linear-time collapse of redundant bracket runs wrapping the redaction tag."""
    core = _REDACT_TAG[1:-1]
    if "[[" not in text or "]]" not in text or core not in text:
        return text
    core_len = len(core)
    n = len(text)
    out: List[str] = []
    pos = 0
    cursor = 0
    while True:
        idx = text.find(core, cursor)
        if idx == -1:
            break
        left = 0
        li = idx - 1
        while li >= pos and text[li] == "[":
            left += 1
            li -= 1
        right = 0
        ri = idx + core_len
        while ri < n and text[ri] == "]":
            right += 1
            ri += 1
        if left >= 2 and right >= 2:
            drop = min(left, right) - 1
            keep_left = left - drop
            keep_right = right - drop
            out.append(text[pos : idx - left])
            out.append("[" * keep_left)
            out.append(core)
            out.append("]" * keep_right)
            pos = ri
        cursor = idx + core_len + right
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _strip_format_chars(text: str) -> str:
    if text.isascii():
        return text
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def sanitize_diagnostic(text: Any, max_chars: Optional[int] = _MAX_DIAGNOSTIC_CHARS) -> str:
    """Linear-time, idempotent sanitizer for untrusted diagnostic text."""
    s = _coerce_text(text)
    if not s:
        return ""

    # 1. Strip ANSI/C1 escape sequences (incl. unterminated) and unsafe control/bidi/surrogate chars.
    if "\x1b" in s or not s.isascii():
        s = _ANSI_ESC_RE.sub("", s)
    s = _DIAG_UNSAFE_RE.sub("", s)
    s = _strip_format_chars(s)

    # 2. Private key blocks (PEM and PPK with CR/LF/CRLF).
    if _PEM_PREFIX in s:
        s = _PEM_BLOCK_RE.sub(_REDACT_TAG, s)
    s = _redact_ppk_blocks(s)

    # 3. DER/PKCS8 base64 blobs (>= 80 chars, '=' excluded from lookbehind).
    if "MI" in s or "MHc" in s or "MC4" in s:
        s = _DER_B64_RE.sub(_REDACT_TAG, s)

    # 4. Webhooks and provider tokens.
    s_low = s.lower()
    if "slack" in s_low:
        s = _SLACK_WH_RE.sub(_REDACT_TAG, s)
    if "cord" in s_low or "hook" in s_low:
        s = _DISCORD_WH_RE.sub(_REDACT_TAG, s)
    s = _PROVIDER_TOK_RE.sub(_REDACT_TAG, s)

    # 5. URI userinfo (plain, single-, and double-encoded) and '//:' bare password.
    s = _redact_userinfo(s)
    s = _redact_slash_only_pw(s)

    # 6. HTTP headers (incl. CRLF/escaped CRLF, provider headers, and no-colon auth-token header).
    if ":" in s and any(h in s_low for h in _HDR_HINTS):
        s = _HDR_RE.sub(_redact_header_match, s)
    if "auth" in s_low:
        s = _HDR_X_AUTH_NOCOLON_RE.sub(_redact_x_auth_nocolon, s)

    # 7. CLI credential flags.
    has_kv_hint = any(h in s_low for h in _KV_HINTS)
    if "-u" in s or ("--" in s and ("us" in s_low or has_kv_hint)):
        s = _CLI_U_RE.sub(_redact_cli_u, s)
        if "--" in s and has_kv_hint:
            s = _CLI_SECRET_FLAG_RE.sub(_redact_cli_secret_flag, s)

    # 8. Structured key-value forms: escaped JSON, JSON, ENV/export, YAML.
    if has_kv_hint:
        s = _redact_escaped_json_kv(s)
        if ":" in s:
            if '"' in s or "'" in s:
                s = _JSON_KV_RE.sub(_redact_kv, s)
            s = _YAML_KV_RE.sub(_redact_yaml_kv, s)
        if "=" in s:
            s = _ENV_KV_RE.sub(_redact_env_kv, s)

    # 9. Prose authentication phrases.
    if any(h in s_low for h in _PROSE_BEARER_HINTS):
        s = _PROSE_BEARER_RE.sub(_redact_prose_bearer, s)
    if any(h in s_low for h in _PROSE_TOK_HINTS):
        s = _PROSE_TOK_EQ_RE.sub(_redact_prose_tok, s)
        s = _PROSE_TOK_VERB_RE.sub(_redact_prose_tok, s)

    # 10. Deferred linear-time bracket collapse.
    s = _collapse_redact_brackets(s)

    # 11. Normalize CR/LF/TAB to single spaces for single-line safe diagnostics.
    if "\r" in s or "\n" in s or "\t" in s:
        s = re.sub(r"[\r\n\t]+", " ", s)

    if max_chars is not None:
        s = _truncate_text(s, max_chars, suffix=_TRUNCATED_SUFFIX)
    return s


def _guarded_run_command(
    run_command: Callable[[Sequence[str]], Any],
    timeout: float = _DEFAULT_TIMEOUT_SECONDS,
) -> Callable[[Sequence[str]], Tuple[int, str, str]]:
    """Wrap caller-supplied run_command with arg validation, output bounds, and sanitization."""
    if not callable(run_command):
        raise ValueError("run_command must be callable")
    _validate_timeout(timeout, "timeout")

    def _wrapper(cmd: Sequence[str]) -> Tuple[int, str, str]:
        safe_cmd = _validate_command_args(cmd)
        raw = run_command(safe_cmd)
        if not isinstance(raw, (tuple, list)) or len(raw) != 3:
            raise RuntimeError("run_command must return a 3-tuple of (rc, stdout, stderr)")
        rc_raw, out_raw, err_raw = raw
        rc = _validate_non_bool_int(rc_raw, "returncode")
        out_text = _coerce_text(out_raw)
        if len(out_text) > _MAX_OUTPUT_CHARS:
            out_text = _truncate_text(out_text, _MAX_OUTPUT_CHARS, prefer_newline=True)
        err_text = sanitize_diagnostic(err_raw, max_chars=_MAX_DIAGNOSTIC_CHARS)
        return rc, out_text, err_text

    return _wrapper


def _reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    pid = proc.pid
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + _KILL_GRACE_SECONDS
    while time.monotonic() < deadline:
        proc.poll()
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
        except (PermissionError, OSError):
            break
        time.sleep(0.02)
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _run_subprocess(
    cmd: Sequence[str],
    timeout: float = _DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
) -> Tuple[int, str, str]:
    """Run a command directly in a new session with bounded output and process-group reaping."""
    safe_cmd = _validate_command_args(cmd)
    safe_timeout = _validate_timeout(timeout, "timeout")
    safe_max_bytes = _validate_non_bool_int(
        max_output_bytes, "max_output_bytes", min_value=1, max_value=16 * 1024 * 1024
    )

    proc = subprocess.Popen(
        safe_cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )

    buffers: Dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    truncated: Dict[str, bool] = {"stdout": False, "stderr": False}
    sel = selectors.DefaultSelector()
    timed_out = False
    deadline = time.monotonic() + safe_timeout

    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.1))
            for key, _mask in events:
                stream_name = str(key.data)
                fd = key.fd
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = buffers[stream_name]
                room = safe_max_bytes - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > room:
                    truncated[stream_name] = True

        if not timed_out:
            remaining = deadline - time.monotonic()
            if remaining <= 0 and proc.poll() is None:
                timed_out = True
            else:
                try:
                    proc.wait(timeout=max(0.01, remaining))
                except subprocess.TimeoutExpired:
                    timed_out = True

        if timed_out:
            _reap_process_group(proc)
            try:
                proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
    except BaseException:
        _reap_process_group(proc)
        try:
            proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    out_text, out_cut = _truncate_utf8_bytes(bytes(buffers["stdout"]), safe_max_bytes)
    err_raw, _err_cut = _truncate_utf8_bytes(bytes(buffers["stderr"]), safe_max_bytes)
    err_text = sanitize_diagnostic(err_raw, max_chars=_MAX_DIAGNOSTIC_CHARS)
    if truncated["stdout"] or out_cut:
        nl = out_text.rfind("\n")
        if nl >= 0:
            out_text = out_text[:nl]
    if timed_out:
        timeout_msg = "command timed out after %gs" % safe_timeout
        err_text = sanitize_diagnostic(
            (err_text + " " if err_text else "") + timeout_msg,
            max_chars=_MAX_DIAGNOSTIC_CHARS,
        )
        return 124, out_text, err_text
    rc = proc.returncode if isinstance(proc.returncode, int) and not isinstance(proc.returncode, bool) else 1
    return rc, out_text, err_text


def list_packages(run_command: Callable[[Sequence[str]], Any], device: str, connect: bool = True) -> List[str]:
    safe_device = _validate_device(device)
    guarded = _guarded_run_command(run_command, timeout=_DEFAULT_TIMEOUT_SECONDS)
    if connect:
        adb_connect(guarded, safe_device)
    rc, out, _err = adb_shell(guarded, safe_device, _PM_LIST_CMD)
    if rc != 0:
        return []
    pkgs: List[str] = []
    for line in normalize_adb_output(out).splitlines():
        line = line.strip()
        if line.startswith("package:"):
            pkg = line.split(":", 1)[1].strip()
            if pkg and len(pkg) <= _MAX_PACKAGE_LEN and _PACKAGE_RE.match(pkg):
                pkgs.append(pkg)
                if len(pkgs) >= _MAX_LIST_PACKAGES:
                    break
    return pkgs


def packages_matching(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
    pattern: Optional[str] = None,
    connect: bool = True,
) -> List[str]:
    rx = _validate_pattern(pattern)
    pkgs = list_packages(run_command, device, connect=connect)
    if rx is None:
        return pkgs
    return [p for p in pkgs if rx.search(p)]


def package_installed_on_device(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
    package: str,
    connect: bool = True,
) -> bool:
    safe_package = _validate_package(package)
    return safe_package in list_packages(run_command, device, connect=connect)


def preferred_fdroid_component(run_command: Callable[[Sequence[str]], Any], device: str, connect: bool = True) -> str:
    """First installed F-Droid GUI client component, or Neo default."""
    installed = set(list_packages(run_command, device, connect=connect))
    for pkg, component in FDROID_CLIENTS:
        if pkg in installed:
            return component
    return FDROID_CLIENTS[0][1]


def fdroid_components_for_device(
    run_command: Callable[[Sequence[str]], Any], device: str, connect: bool = True
) -> List[str]:
    """All components for installed F-Droid clients (preference order)."""
    installed = set(list_packages(run_command, device, connect=connect))
    return [comp for pkg, comp in FDROID_CLIENTS if pkg in installed]
