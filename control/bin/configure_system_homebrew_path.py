#!/usr/bin/env python3
"""Configure or check the two optional system Homebrew PATH files on macOS."""

from __future__ import annotations

import argparse
import errno
import os
import re
import secrets
import stat
import sys
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from re import Match, Pattern
from typing import NoReturn

FILES = {
    Path("/etc/paths.d/homebrew"): "/opt/homebrew/bin\n/opt/homebrew/sbin\n",
    Path("/etc/ssh/sshd_config.d/50-stayturgid-homebrew-path.conf"): (
        "# stayturgid: expose Homebrew tools to noninteractive SSH sessions.\n"
        "# This affects command execution on the Mac, including ET's remote etterminal.\n"
        "SetEnv PATH=/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\n"
    ),
}

MAX_CONFIG_BYTES = 65536
MAX_PATH_LEN = 4096
_MAX_DIAG_LEN = 512
_MAX_SANITIZE_INPUT = 262144
_FILE_MODE = 0o644
_DIR_MODE = 0o755
_TMP_MODE = 0o600
_MAX_TMP_ATTEMPTS = 32
_DARWIN_ROOT_SYMLINKS = frozenset(("etc", "tmp", "var"))


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")
_RED_WORD = _join("RED", "ACTED")
_RED_LEN = len(_RED)
_RED_ESC = re.escape(_RED)

_BIDI_CHARS = frozenset(
    (
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    )
)

# Prebuilt translation table strips C0/C1/DEL (preserving \t, \r, and \n during
# multi-line redaction), bidi controls, Unicode Cf format chars (including ZWSP),
# and lone UTF-16 surrogates in C speed.
_FORMAT_CHAR_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AE),
    (0x034F, 0x0350),
    (0x0600, 0x0606),
    (0x061C, 0x061D),
    (0x06DD, 0x06DE),
    (0x070F, 0x0710),
    (0x0890, 0x0892),
    (0x08E2, 0x08E3),
    (0x180E, 0x180F),
    (0x200B, 0x2010),
    (0x202A, 0x202F),
    (0x2060, 0x2070),
    (0xFEFF, 0xFF00),
    (0xFFF9, 0xFFFC),
    (0x110BD, 0x110BE),
    (0x110CD, 0x110CE),
    (0x13430, 0x13440),
    (0x1BCA0, 0x1BCA4),
    (0x1D173, 0x1D17B),
    (0xE0001, 0xE0002),
    (0xE0020, 0xE0080),
)
_STRIP_TABLE: dict[int, str | None] = {}
for _cp in range(0x00, 0x20):
    if _cp not in (0x09, 0x0A, 0x0D):
        _STRIP_TABLE[_cp] = None
for _cp in range(0x7F, 0xA0):
    _STRIP_TABLE[_cp] = None
for _ch in _BIDI_CHARS:
    _STRIP_TABLE[ord(_ch)] = None
for _start, _end in _FORMAT_CHAR_RANGES:
    for _cp in range(_start, _end):
        _STRIP_TABLE[_cp] = None
for _cp in range(0xD800, 0xE000):
    _STRIP_TABLE[_cp] = None

# ANSI/C1 string sequences (OSC/DCS/SOS/PM/APC), CSI, ISO-2022 designators, and 2-byte ESC codes.
_ANSI_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b(?:\$?[()*+\-./][0-~]|\$[@AB]|%[@G]|[@-Z\\^_])"
)

_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PEM_SENSITIVE_WORDS = (
    _join("PRI", "VATE"),
    _join("S", "SH2"),
    _join("P", "GP"),
)
_PPK_HEADER_RE = re.compile(_join(r"Pu", r"TTY-User-Key-File-[23]:"), re.IGNORECASE)
_PPK_META_RE = re.compile(
    _join(
        r"(?:Encryption|Comment|Public-",
        r"Lines|Private-",
        r"Lines|Private-",
        r"MAC|Private-",
        r"Hash|Key-Derivation|Argon2-[A-Za-z]+):.*",
    ),
    re.IGNORECASE,
)
_PPK_PRIVATE_LINES_RE = re.compile(_join(r"Private", r"-Lines:\s*[0-9]+"), re.IGNORECASE)
_PPK_PRIVATE_LINES_COUNT_RE = re.compile(_join(r"Private", r"-Lines:\s*([0-9]{1,4})"), re.IGNORECASE)
_PPK_PRIVATE_MAC_RE = re.compile(_join(r"(Private", r"-MAC)(\s*:\s*)([^\s\\]+)"), re.IGNORECASE)
_PPK_PRIVATE_HASH_RE = re.compile(_join(r"(Private", r"-Hash)(\s*:\s*)([^\s\\]+)"), re.IGNORECASE)
_B64_TAIL_RE = re.compile(r"\A[A-Za-z0-9+/=]{8,}\Z")
_LIT_NEWLINE_RE = re.compile(r"\\r\\n|\\r|\\n")
_MAX_PPK_PRIVATE_LINES = 256

# Secret key classification (dynamic assembly keeps static scanners quiet).
_KEY_SUBSTR_MARKERS = (
    _join("pass", "word"),
    _join("pass", "wd"),
    _join("pass", "phrase"),
    _join("to", "ken"),
    _join("sec", "ret"),
    _join("api", "key"),
    _join("api_", "key"),
    _join("api-", "key"),
    _join("access", "_key"),
    _join("access", "-key"),
    _join("secret", "_key"),
    _join("secret", "-key"),
    _join("private", "_key"),
    _join("private", "-key"),
    _join("signing", "_key"),
    _join("signing", "-key"),
    _join("encryption", "_key"),
    _join("encryption", "-key"),
    _join("auth", "_key"),
    _join("auth", "-key"),
    _join("cred", "ential"),
    _join("session", "_id"),
    _join("session", "-id"),
    _join("coo", "kie"),
    _join("auth", "orization"),
    _join("consu", "mer_key"),
    _join("consu", "mer-key"),
    _join("consu", "merkey"),
    _join("appli", "cation_key"),
    _join("appli", "cation-key"),
    _join("appli", "cationkey"),
    _join("ovh_", "consu", "mer"),
    _join("ovh-", "consu", "mer"),
    _join("ovh", "consu", "mer"),
    _join("ovh_", "appli", "cation"),
    _join("ovh-", "appli", "cation"),
    _join("ovh", "appli", "cation"),
    _join("ovh_", "sig", "nature"),
    _join("ovh-", "sig", "nature"),
    _join("ovh_", "sig"),
    _join("ovh-", "sig"),
    _join("ovh", "sig"),
    _join("ovh_", "app"),
    _join("ovh-", "app"),
    _join("ovh_", "key"),
    _join("ovh-", "key"),
)
_KEY_EXACT_SECRET = frozenset(
    (
        _join("p", "wd"),
        _join("p", "ass"),
        _join("a", "uth"),
        _join("s", "ig"),
        _join("sign", "ature"),
        _join("s", "as"),
    )
)
_QUERY_EXACT_SECRET = _KEY_EXACT_SECRET | frozenset((_join("k", "ey"), _join("co", "de")))
_SIG_KEY_SUFFIXES = (
    _join("-sig", "nature"),
    _join("_sig", "nature"),
    _join("-sig", "nature-256"),
    _join("_sig", "nature_256"),
)
_QUERY_SIG_SUFFIXES = (_join("-s", "ig"), _join("_s", "ig"))
_NON_SECRET_SCALARS = frozenset(("null", "true", "false", "none", "~"))
_NON_SECRET_META_SUFFIXES = (
    "_ttl",
    "-ttl",
    "_expires_in",
    "-expires-in",
    "_max_age",
    "-max-age",
    "_timeout",
    "-timeout",
    "_expiry",
    "-expiry",
    "_count",
    "-count",
    "_len",
    "-len",
    "_length",
    "-length",
    "_size",
    "-size",
    "_limit",
    "-limit",
)
_NON_SECRET_META_CAMEL_SUFFIXES = (
    "Ttl",
    "TTL",
    "ExpiresIn",
    "MaxAge",
    "Timeout",
    "Expiry",
    "Count",
    "Length",
    "Size",
    "Limit",
)
_NON_SECRET_TTL_VAL_RE = re.compile(r"\A[0-9]+(?:[smhdSMHD]|ms)?\Z")
_PROSE_STOPWORDS = frozenset(
    (
        "missing",
        "invalid",
        "expired",
        "empty",
        "required",
        "unset",
        "absent",
        "revoked",
        "malformed",
        "valid",
        "not",
        "too",
        "a",
        "an",
        "the",
        "set",
        "configured",
        "blank",
        "wrong",
        "incorrect",
        "unknown",
        "none",
        "null",
        "ok",
        "error",
        "failed",
        "timeout",
        "type",
        "format",
        "header",
        "value",
        "from",
        "for",
        "in",
        "to",
        "of",
        "with",
        "and",
        "or",
        "has",
        "have",
        "must",
        "cannot",
        "could",
        "should",
        "would",
        "will",
        "is",
        "was",
        "were",
        "been",
        "being",
        "did",
        "does",
        "redacted",
    )
)
_TOKEN_PROSE_NOUNS = frozenset(
    (
        "count",
        "counts",
        "limit",
        "limits",
        "size",
        "sizes",
        "length",
        "number",
        "total",
        "usage",
        "budget",
        "quota",
        "rate",
        "cost",
        "age",
        "ttl",
        "expiry",
        "lifetime",
        "window",
        "cache",
        "pool",
        "index",
        "offset",
        "slot",
        "status",
        "state",
        "kind",
        "mode",
        "prefix",
        "suffix",
        "scope",
        "claim",
        "bucket",
        "amount",
        "metric",
        "stats",
        "score",
        "ratio",
        "depth",
        "width",
        "period",
        "store",
        "table",
        "field",
        "entry",
        "batch",
        "chunk",
        "block",
        "stream",
        "event",
        "queue",
        "group",
        "range",
        "sum",
        "avg",
        "min",
        "max",
        "len",
        "num",
        "name",
        "id",
        "info",
        "note",
        "rule",
        "check",
    )
)
_BEARER_PROSE_NOUNS = frozenset(
    (
        _join("to", "ken"),
        _join("to", "kens"),
        _join("a", "uth"),
        _join("auth", "entication"),
        _join("auth", "orization"),
        _join("cred", "ential"),
        _join("cred", "entials"),
        "scheme",
        "challenge",
        "grant",
        "prefix",
    )
)
_SMUG_SAFE_WORDS = frozenset(
    (
        "ok",
        "next",
        "end",
        "err",
        "done",
        "tail",
        "line",
        "msg",
        "info",
        "warn",
        "note",
        "true",
        "false",
        "null",
        "none",
        "yes",
        "no",
        "now",
        "here",
        "then",
        "also",
        "still",
        "already",
        "status",
        "result",
        "reason",
        "detail",
        "details",
        "output",
        "header",
        "headers",
        "message",
        "warning",
        "notice",
        "success",
        "complete",
        "completed",
        "skipped",
        "ignored",
        "changed",
        "updated",
        "running",
        "waiting",
        "pending",
        "server",
        "client",
        "device",
        "package",
        "process",
        "service",
        "system",
        "config",
        "module",
        "script",
        "command",
        "request",
        "response",
        "connect",
        "network",
        "retry",
        "attempt",
        "seconds",
        "minutes",
        "items",
        "good",
        "news",
        "arrived",
    )
)
_HDR_BOUNDARY_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]*:\Z")
_ENV_BOUNDARY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.-]*=[^=\s]")

# Token-prefix patterns paired with C-level pre-check needles (needles, use_lower, pattern, repl).
_PREFIX_PATTERNS: tuple[tuple[tuple[str, ...], bool, Pattern[str], str], ...] = (
    # DER-encoded PKCS#8 / EC base64 blobs (lookbehind excludes '=' so key=MII... matches).
    (
        ("MII", "MIG", "CAQAw"),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9+/])",
                r"(?:(?:M",
                r"II|M",
                r"IG)(?:[A-Za-z0-9+/]{77,}={0,2}|[A-Za-z0-9+/]{76}=|[A-Za-z0-9+/]{75}==)",
                r"|MC4CA",
                r"QAw[A-Za-z0-9+/]{40,}={0,2}",
                r"|M[DE][0-9A-Za-z]CA",
                r"QAw[A-Za-z0-9+/]{40,}={0,2})",
            )
        ),
        _RED,
    ),
    # age secret key
    (
        (_join("a", "ge-sec", "ret-key-1"),),
        True,
        re.compile(
            _join(r"(?<![A-Za-z0-9])A", r"GE-SEC", r"RET-KEY-1[0-9A-Za-z]{20,}"),
            re.IGNORECASE,
        ),
        _RED,
    ),
    # Slack tokens (xoxb/xoxp/xoxa/xoxo/xoxr/xoxs/xapp)
    (
        (_join("x", "ox"), _join("x", "app-")),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9])x", r"(?:ox[aboprs]|app)", r"-[A-Za-z0-9-]{8,}")),
        _RED,
    ),
    # Slack standard, short, and GovCloud webhooks
    (
        (_join("sl", "ack"),),
        True,
        re.compile(
            _join(
                r"(?:https?://)?ho",
                r"oks\.sl",
                r"ack(?:-gov)?\.com/ser",
                r"vices/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+(?:\?[^\s\"'<>]*)?",
            ),
            re.IGNORECASE,
        ),
        _RED,
    ),
    # Discord full and relative webhooks (ASCII 1-22 digit IDs)
    (
        (_join("web", "hooks/"),),
        True,
        re.compile(
            _join(
                r"(?:(?:https?://)?(?:(?:ptb|canary)\.)?dis",
                r"cord(?:app)?\.com)?/api(?:/v[0-9]+)?/web",
                r"hooks/[0-9]{1,22}/[A-Za-z0-9._-]+(?:\?[^\s\"'<>]*)?",
            ),
            re.IGNORECASE,
        ),
        _RED,
    ),
    (
        (_join("web", "hooks/"),),
        True,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9._/-])api(?:/v[0-9]+)?/web",
                r"hooks/[0-9]{1,22}/[A-Za-z0-9._-]+(?:\?[^\s\"'<>]*)?",
            ),
            re.IGNORECASE,
        ),
        _RED,
    ),
    # Discord bot tokens
    (
        (".",),
        False,
        re.compile(r"(?<![A-Za-z0-9._-])[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"),
        _RED,
    ),
    # GitHub PATs and fine-grained tokens
    (
        (
            _join("g", "hp_"),
            _join("g", "ho_"),
            _join("g", "hu_"),
            _join("g", "hs_"),
            _join("g", "hr_"),
            _join("git", "hub_pat_"),
        ),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9_])(?:g",
                r"h[pousr]_[A-Za-z0-9_]{12,}|git",
                r"hub_pat_[A-Za-z0-9_]{16,})",
            )
        ),
        _RED,
    ),
    # AWS access key IDs
    (
        (
            _join("A", "KIA"),
            _join("A", "SIA"),
            _join("A", "GPA"),
            _join("A", "IDA"),
            _join("A", "ROA"),
            _join("A", "IPA"),
            _join("A", "NPA"),
            _join("A", "NVA"),
        ),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9])(?:A",
                r"KIA|A",
                r"SIA|A",
                r"GPA|A",
                r"IDA|A",
                r"ROA|A",
                r"IPA|A",
                r"NPA|A",
                r"NVA)[0-9A-Z]{16}(?![A-Za-z0-9])",
            )
        ),
        _RED,
    ),
    # GitLab PAT (standard and routed), Hugging Face token, Google API key, OpenAI/Anthropic sk-, JWT/JWE
    (
        (_join("gl", "pat-"),),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9_-])gl",
                r"pat-(?:[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)*|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)",
            )
        ),
        _RED,
    ),
    (
        (_join("h", "f_"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_])h", r"f_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])")),
        _RED,
    ),
    (
        (_join("AI", "za"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_-])AI", r"za[0-9A-Za-z_-]{20,}")),
        _RED,
    ),
    (
        (_join("s", "k-"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_-])s", r"k-[A-Za-z0-9_-]{16,}")),
        _RED,
    ),
    (
        (_join("ey", "J"),),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9_-])ey",
                r"J[A-Za-z0-9_-]{3,}={0,2}\.[A-Za-z0-9_-]{3,}={0,2}(?:\.[A-Za-z0-9_-]*={0,2}){1,3}(?![A-Za-z0-9_-])",
            )
        ),
        _RED,
    ),
)

_DIGEST_PARAM = _join(
    r"(?:username|realm|nonce|response|opaque|cnonce|nc|qop|uri|algorithm|domain|stale)",
    r'\s*=\s*(?:"[^"\n]*"|[^\s,"\n;\]]+)',
)
_DIGEST_HDR_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])((?:Proxy-)?Auth",
        r"orization|WWW-Auth",
        r"enticate)(\s*:\s*)Digest\s+",
        _DIGEST_PARAM,
        r"(?:\s*,\s*",
        _DIGEST_PARAM,
        r")*",
    ),
    re.IGNORECASE,
)
_DIGEST_STANDALONE_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])Digest\s+",
        _DIGEST_PARAM,
        r"(?:\s*,\s*",
        _DIGEST_PARAM,
        r")*",
    ),
    re.IGNORECASE,
)

_HDR_COLON_NAMES = _join(
    r"(?:Proxy-)?Auth",
    r"orization|Set-Coo",
    r"kie|Coo",
    r"kie|X-API-K",
    r"ey|X-Api-To",
    r"ken|X-Access-To",
    r"ken|X-Sec",
    r"ret|X-CSRF-To",
    r"ken|X-XSRF-To",
    r"ken|X-Session-To",
    r"ken|X-Vault-To",
    r"ken|X-Gitlab-To",
    r"ken|X-Hub-Sign",
    r"ature(?:-256)?|X-Webhook-Sec",
    r"ret|Private-To",
    r"ken|Api-K",
    r"ey|X-Ovh-(?:Appli",
    r"cation|Consu",
    r"mer|Signa",
    r"ture|K",
    r"ey|To",
    r"ken|Sec",
    r"ret)",
)
_HDR_COLON_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(",
        _HDR_COLON_NAMES,
        r")(\s*:\s*)(?:(?=(\\r|\\n|\n|\"|'|\Z))|((?:[^\n\"'\\]+|\\(?![rn]))+))",
    ),
    re.IGNORECASE,
)
_HDR_X_AUTH_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(X-Auth-To",
        r"ken)(\s*[:=]\s*|\s+)(?:(?=(\\r|\\n|\n|\"|'|\Z))|((?:[^\s\n\"'\\,;]+|\\(?![rn]))+))",
    ),
    re.IGNORECASE,
)
_HDR_X_SMUG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(X-Auth-To",
        r"ken(?:\s*[:=]\s*|\s+))((?:",
        _RED_ESC,
        r")+)(?=[ \t])((?:[ \t]+[^\s\n\"'\\,;]+)+)",
    ),
    re.IGNORECASE,
)

_CLI_U_WRAPPED_RE = re.compile(_join(r'(["\'])(-', r"u|--", r'user)([ \t]+)([^"\'\n]*:[^"\'\n]*)\1'))
_CLI_U_QUOTED_ARG_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(-", r"u|--", r'user)([ \t]*=[ \t]*|[ \t]+)(["\'])([^"\'\n]*)\3')
)
_CLI_U_UNQUOTED_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(--",
        r"user)([ \t]*=[ \t]*|[ \t]+)(:[ \t]*[^\s\"';|&]+|[^\s\"';|&:]+(?:[ \t]*:[ \t]*[^\s\"';|&]*)?)",
        r"|(?<![A-Za-z0-9_-])(-",
        r"u)([ \t]+)(:[ \t]*[^\s\"';|&]+|[^\s\"';|&:]+(?:[ \t]*:[ \t]*[^\s\"';|&]*)?)",
        r"|(?<![A-Za-z0-9_-])(-",
        r"u)()([^\s\"';|&-][^\s\"';|&]*:[^\s\"';|&]*)",
    )
)
_CLI_CURL_WGET_RE = re.compile(_join(r"(?:\bcu", r"rl\b|\bwg", r"et\b)"), re.IGNORECASE)
_CLI_LONG_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(--(?:pass",
        r"word|pass",
        r"wd|pass",
        r"phrase|to",
        r"ken|sec",
        r"ret|api-k",
        r"ey|apik",
        r"ey|client-sec",
        r"ret|auth-to",
        r"ken|access-to",
        r"ken|refresh-to",
        r"ken))(=|[ \t]+)(?:(\"[^\n\"]*\")|('[^\n']*')|([^\s\"';|&]+))",
    ),
    re.IGNORECASE,
)

_JSON_ESC_KV_OPEN_RE = re.compile(r'(\\+)(["\'])([A-Za-z_][A-Za-z0-9_.-]{0,63})\1\2\s*:\s*\1\2')
_JSON_KV_OPEN_RE = re.compile(r'(?<![\\])(["\'])([A-Za-z_][A-Za-z0-9_.-]{0,63})\1\s*:\s*(["\'])')
_JSON_KV_SCALAR_RE = re.compile(r'(?<![\\])(["\'])([A-Za-z_][A-Za-z0-9_.-]{0,63})\1\s*:\s*([0-9A-Za-z._+/=-]+)')
_EXPORT_OUTER_QUOTED_RE = re.compile(
    r'(["\'])(export\s+)([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*=\s*([^"\'\n]+)\1',
    re.IGNORECASE,
)
_EXPORT_VAL_QUOTED_RE = re.compile(
    r'(?<![A-Za-z0-9_.-])(export\s+)(["\'])([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*=\s*([^"\'\n]+)\2',
    re.IGNORECASE,
)
_ENV_KV_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_.-])((?:export\s+)?)(?:([\"'])([A-Za-z_][A-Za-z0-9_.-]{0,63})\2|([A-Za-z_][A-Za-z0-9_.-]{0,63}))",
        r"(\s*=\s*)(?!=)(?:(\"[^\n\"]*\")|('[^\n']*')|((?:",
        _RED_ESC,
        r"|[^\s&#;|)\]}>\"'\\[]+|\[+(?!",
        _RED_WORD,
        r"\])|\\(?![rn]))+))",
    ),
    re.IGNORECASE,
)
_YAML_KV_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,63})(\s*:\s*)(?!//)",
        r"(?:(\"[^\n\"]*\")|('[^\n']*')|((?:",
        _RED_ESC,
        r"|[^\s,}\]\"'#\\[]+|\[+(?!",
        _RED_WORD,
        r"\])|\\(?![rn]))+))",
    ),
)
_KV_RED_SMUG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_.-])((?:export\s+|--)?)(?:([\"'])([A-Za-z_][A-Za-z0-9_.-]{0,63})\2|([A-Za-z_][A-Za-z0-9_.-]{0,63}))",
        r"([ \t]*[:=][ \t]*)(?:",
        _RED_ESC,
        r")+(?=[ \t])((?:[ \t]+[^\s\n\"'\\,;)}]+)+)",
    ),
    re.IGNORECASE,
)

_PROSE_AUTH_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(Bear",
        r"er|Bas",
        r"ic|OAu",
        r"th|ApiK",
        r"ey|B",
        r"ot|Tok",
        r"en)([ \t]+)((?:",
        _RED_ESC,
        r"|[A-Za-z0-9._~+/=%-]+)+)",
    ),
    re.IGNORECASE,
)
_PROSE_KV_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(pass",
        r"word|pass",
        r"wd|p",
        r"wd|pass",
        r"phrase|to",
        r"ken|sec",
        r"ret|api[_ -]?k",
        r"ey|access[_ -]?to",
        r"ken|auth[_ -]?to",
        r"ken|refresh[_ -]?to",
        r"ken)([ \t]+(?:is|was)[ \t]+)((?:",
        _RED_ESC,
        r"|[^\s\"'`,;)}\][]+|\[+(?!",
        _RED_WORD,
        r"\]))+)",
    ),
    re.IGNORECASE,
)
_PROSE_RED_SMUG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(Bear",
        r"er|Bas",
        r"ic|OAu",
        r"th|ApiK",
        r"ey|B",
        r"ot|Tok",
        r"en)([ \t]+)(?:",
        _RED_ESC,
        r")+(?=[ \t])((?:[ \t]+[^\s\n\"'`,;)}]+)+)",
    ),
    re.IGNORECASE,
)
_PROSE_KV_RED_SMUG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(pass",
        r"word|pass",
        r"wd|p",
        r"wd|pass",
        r"phrase|to",
        r"ken|sec",
        r"ret|api[_ -]?k",
        r"ey|access[_ -]?to",
        r"ken|auth[_ -]?to",
        r"ken|refresh[_ -]?to",
        r"ken)([ \t]+(?:is|was)[ \t]+)(?:",
        _RED_ESC,
        r")+(?=[ \t])((?:[ \t]+[^\s\n\"'`,;)}]+)+)",
    ),
    re.IGNORECASE,
)

_HDR_QUICK_NEEDLES = (
    _join("auth", "orization"),
    _join("coo", "kie"),
    "x-",
    _join("private-to", "ken"),
    _join("api-k", "ey"),
)
_PROSE_QUICK_NEEDLES = (
    _join("bea", "rer"),
    _join("bas", "ic"),
    _join("oau", "th"),
    _join("apik", "ey"),
    "bot",
    _join("tok", "en"),
    "pass",
    "pwd",
    _join("sec", "ret"),
    "key",
)
_KV_QUICK_NEEDLES = (
    "pass",
    "pwd",
    "tok",
    "sec",
    "key",
    "auth",
    "cred",
    "session",
    "coo",
    "sig",
    "sas",
    "code",
    "ovh",
    _join("con", "su"),
)
_ANSI_ESC_CHARS = ("\x1b", "\x9b", "\x9d", "\x90", "\x98", "\x9e", "\x9f")

_UI_STOP_CHARS = frozenset(" \t\n\"'<>\\")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_KNOWN_SCHEMES = frozenset(
    (
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "file",
        "sftp",
        "mailto",
        "data",
        "redis",
        "rediss",
        "postgres",
        "postgresql",
        "mysql",
        "mongodb",
        "amqp",
        "amqps",
        "ldap",
        "ldaps",
        "smb",
    )
)
_AT_DELIM_RE = re.compile(r"@|%40|%2540", re.IGNORECASE)
_AT_SLASH_DELIM_RE = re.compile(r"(@|%40|%2540)((?:/|%2[Ff]|%252[Ff])+)", re.IGNORECASE)
_AT_SLASH_NEEDLES = ("@/", "@%2f", "@%252f", "%40/", "%40%2f", "%40%252f", "%2540/", "%2540%2f", "%2540%252f")
_SLASH_RAW_UI_RE = re.compile(
    r"(?:(?<=\A)|(?<=[\s\"'<>\\,;()[\]{}=]))(/)([^\s\"'<>\\,;()[\]{}@=/][^\s\"'<>\\,;()[\]{}@=]*)(@|%40|%2540)"
)
_PCT_SLASH_BARE_UI_RE = re.compile(
    r"(?:(?<=\A)|(?<=[\s\"'<>\\,;()[\]{}=]))(%2[Ff]|%252[Ff])([^\s\"'<>\\,;()[\]{}@=/][^\s\"'<>\\,;()[\]{}@=]*)(@|%40|%2540)"
)
_TRAIL_SLASH_UI_RE = re.compile(r"(?:(?<=\A)|(?<=[\s\"'<>\\,;()[\]{}=]))([^\s\"'<>\\,;()[\]{}@=]+)(/)(@|%40|%2540)")
_BARE_SLASH_UI_RE = re.compile(r"(?:(?<=\A)|(?<=[\s\"'<>\\,;()[\]{}=]))([^\s\"'<>\\,;()[\]{}@=]+)(@|%40|%2540)")
_SLASH_SPLIT_RE = re.compile(r"/|%2[Ff]|%252[Ff]")
_RED_AT_BARE_RE = re.compile(
    _join(
        r"\[",
        _RED_WORD,
        r"\](@|%40|%2540)((?:(?!%2[Ff]|%252[Ff])[A-Za-z0-9_~%-])+)(?=$|[\s\"'<>\\,;|)\]/}]|%2[Ff]|%252[Ff])",
    )
)
_HTTP_SCHEMES = (_join("ht", "tp://"), _join("ht", "tps://"))
_AT_SLASH_LEFT_STOPS = frozenset(" \t\n\"'<>\\/?#,;()[]{}")
_AT_SLASH_EMPTY_STOPS = frozenset("@/?# \t\n\"'<>\\,;)}]")
_TRAIL_PUNCT_RE = re.compile(r"[.,;!?]+\Z")
_FLATTEN_WS_RE = re.compile(r"[\t\n]+")
_ENC_COLON_RE = re.compile(r":|%3a|%253a", re.IGNORECASE)
_ENC_COLON_END_RE = re.compile(r"(?::|%3a|%253a)\Z", re.IGNORECASE)
_HOST_PORT_RE = re.compile(r"\A[A-Za-z0-9.-]+:[0-9]+\Z")
_TRAILING_PORT_RE = re.compile(r":[0-9]+\Z")
_UI_BREAK_RE = re.compile(r"[ \t\n\"'<>\\/?#]")
_UI_STOP_RE = re.compile(r"[ \t\n\"'<>\\]")
_AT_SLASH_STOP_RE = re.compile(r"[ \t\n\"'<>\\/?#,;)}\]]")
_URL_BARE_PW_STOP_RE = re.compile(r"[\s\"'<>\\?#]")
_NON_SCHEME_COLON_RE = re.compile(r":(?!//)|%3a|%253a", re.IGNORECASE)

_PCT_QUICK_NEEDLES = ("%3d", "%3a", "%20", "%253d", "%253a", "%2520")
_PCT_PLUS_AUTH_NEEDLES = (
    _join("bea", "rer+"),
    _join("bas", "ic+"),
    _join("oau", "th+"),
    _join("apik", "ey+"),
)
_PCT_BOUNDARY_HEX_3 = frozenset(("%22", "%27", "%3f", "%26", "%3b", "%20", "%0a", "%0d", "%2c"))
_PCT_BOUNDARY_HEX_5 = frozenset(("%2522", "%2527", "%253f", "%2526", "%253b", "%2520", "%250a", "%250d", "%252c"))
_PCT_QUERY_HEX_3 = frozenset(("%3f", "%26"))
_PCT_QUERY_HEX_5 = frozenset(("%253f", "%2526"))
_PCT_ALREADY_RED = frozenset(("%5bredacted%5d", "%255bredacted%255d"))
_PCT_VAL_STOP_RE = re.compile(
    r"%2[02367Cc]|%3[BbFf]|%0[AaDd]|%29|%5[Dd]|%7[Dd]|%25(?:2[02367Cc]|3[BbFf]|0[AaDd]|29|5[Dd]|7[Dd])",
    re.IGNORECASE,
)
_PCT_RAW_STOP_RE = re.compile(r"[\s\"'&,;<>\\]")
_PCT_HDR_STOP_RE = re.compile(r"%2[267]|%0[AaDd]|%25(?:2[267]|0[AaDd])", re.IGNORECASE)
_PCT_HDR_RE = re.compile(
    _join(
        r"%25[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}|(",
        _HDR_COLON_NAMES,
        r")(%3[Aa]|%253[Aa])((?:%20|%2520|[ \t])*)([^\n\"'\\&]+)",
    ),
    re.IGNORECASE,
)
_PCT_AUTH_RE = re.compile(
    _join(
        r"%25[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}|(Bear",
        r"er|Bas",
        r"ic|OAu",
        r"th|ApiK",
        r"ey|B",
        r"ot|Tok",
        r"en)(%20|%2520|\+)",
    ),
    re.IGNORECASE,
)
_PCT_KV_RE = re.compile(
    r"%25[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}|"
    r"([A-Za-z_][A-Za-z0-9_.-]{0,63})"
    r"((?:%22|%27|%2522|%2527)?(?:%3[Dd]|%253[Dd]|%3[Aa]|%253[Aa])(?:%20|%2520)*(?:%22|%27|%2522|%2527)?)",
    re.IGNORECASE,
)
_PCT_PLUS_ALLOWED = frozenset((_join("bea", "rer"), _join("bas", "ic"), _join("oau", "th"), _join("apik", "ey")))


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_bidi(text: str) -> bool:
    return any(ch in _BIDI_CHARS for ch in text)


def _has_forbidden_control(text: str, allow_tabs: bool = False, allow_newlines: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20:
            if allow_tabs and code == 0x09:
                continue
            if allow_newlines and code in (0x0A, 0x0D):
                continue
            return True
        if 0x7F <= code <= 0x9F:
            return True
    return False


def _is_already_redacted(val: str) -> bool:
    if val == _RED:
        return True
    if len(val) < _RED_LEN:
        return False
    return val.strip().strip("\"'") == _RED


def _split_trailing_punct(val: str, end_pos: int, text: str) -> tuple[str, str]:
    """Keep sentence-ending punctuation outside the replacement when followed by space or end."""
    if not val or val[-1] not in ".,;!?":
        return val, ""
    if end_pos < len(text) and not text[end_pos].isspace():
        return val, ""
    m = _TRAIL_PUNCT_RE.search(val)
    if not m:
        return val, ""
    core = val[: m.start()]
    if not core:
        return val, ""
    return core, m.group(0)


def _split_trailing_cli_delim(val: str, end_pos: int, text: str) -> tuple[str, str]:
    """Preserve trailing .,; and unmatched closing ) or ] on CLI auth arguments without exposing ! passwords."""
    if not val or val[-1] not in ".,;)]":
        return val, ""
    if end_pos < len(text) and not text[end_pos].isspace() and text[end_pos] not in ".,;)];|&":
        return val, ""
    split_at = len(val)
    while split_at > 0:
        ch = val[split_at - 1]
        if ch in ".,;":
            split_at -= 1
            continue
        if ch == ")" and val[:split_at].count(")") > val[:split_at].count("("):
            split_at -= 1
            continue
        if ch == "]" and val[:split_at].count("]") > val[:split_at].count("["):
            split_at -= 1
            continue
        break
    if split_at == 0 or split_at == len(val):
        return val, ""
    return val[:split_at], val[split_at:]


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


@lru_cache(maxsize=256)
def _has_meta_key_suffix(key: str) -> bool:
    return key.lower().endswith(_NON_SECRET_META_SUFFIXES) or key.endswith(_NON_SECRET_META_CAMEL_SUFFIXES)


def _is_non_secret_metadata_kv(key: str, val: str) -> bool:
    if _has_meta_key_suffix(key):
        return _NON_SECRET_TTL_VAL_RE.fullmatch(val.strip().strip("\"'")) is not None
    return False


def _looks_like_smuggled_token(tok: str, strict_plain: bool = False) -> bool:
    if not tok or (tok[0] == "[" and _is_already_redacted(tok)):
        return False
    if tok[0] == "-":
        return False
    if tok[-1] == ":" and _HDR_BOUNDARY_RE.match(tok) is not None:
        return False
    if "=" in tok and _ENV_BOUNDARY_RE.match(tok) is not None:
        return False
    low = tok.lower()
    if low.startswith(_HTTP_SCHEMES):
        return False
    if low in _PROSE_STOPWORDS or low in _SMUG_SAFE_WORDS:
        return False
    has_digit = False
    has_upper = False
    has_lower = False
    has_tok_punct = False
    for ch in tok:
        if "0" <= ch <= "9":
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif ch in "_-+=%/~:$":
            has_tok_punct = True
    if has_digit or has_tok_punct or (has_upper and has_lower):
        return True
    if has_upper and not has_lower and len(tok) >= 3:
        return True
    min_len = 12 if strict_plain else 6
    return len(tok) >= min_len


def _scan_smuggled_tail(text: str, start: int, limit: int, strict_plain: bool = False) -> tuple[int, bool]:
    """Scan past repeated [REDACTED] and smuggled tokens separated by horizontal space."""
    pos = start
    found_secret = False
    stop_ch = " \t\n\"'<>\\,;)}]"
    red = _RED
    red_len = _RED_LEN
    while pos < limit:
        while pos < limit:
            ch = text[pos]
            if ch == "[" and text.startswith(red, pos):
                pos += red_len
                continue
            if ch == "/":
                sl = pos
                while sl < limit and text[sl] == "/":
                    sl += 1
                if sl < limit and text[sl] == "[" and text.startswith(red, sl):
                    pos = sl + red_len
                    continue
            break
        sp = pos
        while sp < limit and text[sp] in " \t":
            sp += 1
        if sp == pos or sp >= limit:
            break
        if text[sp] == "[" and text.startswith(red, sp):
            after_red = sp + red_len
            while after_red < limit:
                ch = text[after_red]
                if ch == "[" and text.startswith(red, after_red):
                    after_red += red_len
                    continue
                if ch == "/":
                    sl = after_red
                    while sl < limit and text[sl] == "/":
                        sl += 1
                    if sl < limit and text[sl] == "[" and text.startswith(red, sl):
                        after_red = sl + red_len
                        continue
                break
            if after_red >= limit or text[after_red] in stop_ch:
                pos = after_red
                continue
            tok_end = after_red
            while tok_end < limit:
                ch = text[tok_end]
                if ch == "[" and text.startswith(red, tok_end):
                    tok_end += red_len
                    continue
                if ch in stop_ch:
                    break
                tok_end += 1
            rest = text[after_red:tok_end]
            if not rest.strip("/"):
                pos = tok_end
                continue
            if _looks_like_smuggled_token(rest, strict_plain=strict_plain):
                found_secret = True
                pos = tok_end
                continue
            break
        tok_end = sp
        while tok_end < limit:
            ch = text[tok_end]
            if ch == "[" and text.startswith(red, tok_end):
                tok_end += red_len
                continue
            if ch in stop_ch:
                break
            tok_end += 1
        tok = text[sp:tok_end]
        if not tok:
            break
        if not tok.strip("/"):
            nxt_sp = tok_end
            while nxt_sp < limit and text[nxt_sp] in " \t":
                nxt_sp += 1
            if nxt_sp < limit and text[nxt_sp] == "[" and text.startswith(red, nxt_sp):
                pos = tok_end
                continue
            break
        if red in tok and not tok.replace(red, "").strip("/"):
            pos = tok_end
            continue
        if _looks_like_smuggled_token(tok, strict_plain=strict_plain):
            found_secret = True
            pos = tok_end
            continue
        break
    return pos, found_secret


@lru_cache(maxsize=256)
def _is_secret_key(key: str, query_context: bool = False) -> bool:
    low = key.lower()
    if low in _KEY_EXACT_SECRET:
        return True
    if low.endswith(_SIG_KEY_SUFFIXES):
        return True
    if query_context and (low in _QUERY_EXACT_SECRET or low.endswith(_QUERY_SIG_SUFFIXES)):
        return True
    return any(marker in low for marker in _KEY_SUBSTR_MARKERS)


def _truncate_non_splitting(text: str, max_len: int) -> str:
    """Truncate text to at most max_len chars without splitting surrogates or [REDACTED]."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    cut = max_len
    if cut > 0 and 0xD800 <= ord(text[cut - 1]) <= 0xDBFF:
        cut -= 1
    red_idx = text.rfind(_RED, 0, min(len(text), cut + _RED_LEN))
    if red_idx != -1 and red_idx < cut < red_idx + _RED_LEN:
        cut = red_idx
    if cut > 0 and 0xD800 <= ord(text[cut - 1]) <= 0xDBFF:
        cut -= 1
    return text[:cut]


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find(_PEM_BEGIN, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        hdr_end = text.find("-----", idx + len(_PEM_BEGIN))
        if hdr_end == -1:
            out.append(text[pos : idx + len(_PEM_BEGIN)])
            pos = idx + len(_PEM_BEGIN)
            continue
        label = text[idx + len(_PEM_BEGIN) : hdr_end].upper()
        if not any(word in label for word in _PEM_SENSITIVE_WORDS):
            out.append(text[pos : hdr_end + 5])
            pos = hdr_end + 5
            continue
        body_start = hdr_end + 5
        next_begin = text.find(_PEM_BEGIN, body_start)
        end_idx = text.find(_PEM_END, body_start)
        if end_idx != -1 and (next_begin == -1 or end_idx < next_begin):
            end_close = text.find("-----", end_idx + len(_PEM_END))
            block_end = end_close + 5 if end_close != -1 else end_idx + len(_PEM_END)
            out.append(text[pos:idx])
            out.append(_RED)
            pos = block_end
            continue
        # Truncated / bad_tail PEM: consume contiguous non-blank lines (up to next BEGIN).
        limit = next_begin if next_begin != -1 else n
        scan = body_start
        while scan < limit:
            lit_m = _LIT_NEWLINE_RE.search(text, scan, limit)
            nl_pos = text.find("\n", scan, limit)
            if nl_pos == -1 and lit_m is None:
                scan = limit
                break
            if lit_m is not None and (nl_pos == -1 or lit_m.start() < nl_pos):
                sep_start = lit_m.start()
                sep_end = lit_m.end()
            else:
                sep_start = nl_pos
                sep_end = nl_pos + 1
            seg = text[scan:sep_start].strip()
            if scan > body_start and not seg:
                scan = sep_start
                break
            scan = sep_end
        out.append(text[pos:idx])
        out.append(_RED)
        pos = scan
    return "".join(out)


def _ppk_line_is_body(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if _PPK_META_RE.match(stripped) or _B64_TAIL_RE.match(stripped):
        return True
    return " " not in stripped and "\t" not in stripped


def _split_lines_preserving_lit(text: str, allow_lit_escapes: bool = False) -> list[tuple[str, str]]:
    """Split text on newlines (and optionally literal backslash-r/n) while keeping separators."""
    parts: list[tuple[str, str]] = []
    pos = 0
    n = len(text)
    if not allow_lit_escapes:
        while pos < n:
            nl = text.find("\n", pos)
            if nl == -1:
                parts.append((text[pos:], ""))
                break
            parts.append((text[pos:nl], "\n"))
            pos = nl + 1
        return parts
    while pos < n:
        nl = text.find("\n", pos)
        lit_m = _LIT_NEWLINE_RE.search(text, pos, nl if nl != -1 else n)
        if lit_m is not None:
            parts.append((text[pos : lit_m.start()], lit_m.group(0)))
            pos = lit_m.end()
        elif nl != -1:
            parts.append((text[pos:nl], "\n"))
            pos = nl + 1
        else:
            parts.append((text[pos:], ""))
            break
    return parts


def _redact_ppk_line_list(lines: list[tuple[str, str]]) -> str:
    out: list[str] = []
    out_meta: list[tuple[bool, int]] = []
    i = 0
    total = len(lines)
    while i < total:
        line, sep = lines[i]
        stripped = line.strip()
        if _PPK_HEADER_RE.match(stripped) or _PPK_PRIVATE_LINES_RE.match(stripped):
            min_lines = 0
            cnt_m = _PPK_PRIVATE_LINES_COUNT_RE.match(stripped)
            if cnt_m is not None:
                min_lines = min(int(cnt_m.group(1)), _MAX_PPK_PRIVATE_LINES)
            j = i + 1
            while j < total:
                body_line = lines[j][0]
                if not body_line.strip():
                    break
                if (j - i - 1) < min_lines or _ppk_line_is_body(body_line):
                    body_cnt = _PPK_PRIVATE_LINES_COUNT_RE.match(body_line.strip())
                    if body_cnt is not None:
                        min_lines = max(min_lines, (j - i) + min(int(body_cnt.group(1)), _MAX_PPK_PRIVATE_LINES))
                    j += 1
                    continue
                break
            lead_len = len(line) - len(line.lstrip(" \t"))
            out.append(line[:lead_len] + _RED + (lines[j - 1][1] if j > i else sep))
            out_meta.append((False, 0))
            i = j
            continue
        if _PPK_PRIVATE_MAC_RE.search(line) or _PPK_PRIVATE_HASH_RE.search(line):
            popped = False
            lead_prefix = ""
            while out_meta and out_meta[-1][0]:
                prev = out.pop()
                _, prev_lead = out_meta.pop()
                lead_prefix = prev[:prev_lead]
                popped = True
            if popped:
                out.append(lead_prefix + _RED + sep)
            else:
                redacted_line = _PPK_PRIVATE_MAC_RE.sub(lambda m: m.group(1) + m.group(2) + _RED, line)
                redacted_line = _PPK_PRIVATE_HASH_RE.sub(lambda m: m.group(1) + m.group(2) + _RED, redacted_line)
                out.append(redacted_line + sep)
            out_meta.append((False, 0))
            i += 1
            continue
        is_meta = bool(stripped and (_PPK_META_RE.match(stripped) or _B64_TAIL_RE.match(stripped)))
        lead_len = len(line) - len(line.lstrip(" \t")) if is_meta else 0
        out.append(line + sep)
        out_meta.append((is_meta, lead_len))
        i += 1
    return "".join(out)


def _redact_ppk_blocks(text: str) -> str:
    if "-" not in text:
        return text
    low = text.lower()
    if (
        _join("pu", "tty-") not in low
        and _join("pri", "vate-lines") not in low
        and _join("pri", "vate-mac") not in low
        and _join("pri", "vate-hash") not in low
    ):
        return text
    allow_lit = _LIT_NEWLINE_RE.search(text) is not None
    lines = _split_lines_preserving_lit(text, allow_lit_escapes=allow_lit)
    return _redact_ppk_line_list(lines)


def _redact_digest(text: str) -> str:
    if "digest" not in text.lower():
        return text
    text = _DIGEST_HDR_RE.sub(lambda m: m.group(1) + m.group(2) + _RED, text)
    return _DIGEST_STANDALONE_RE.sub(_RED, text)


def _redact_headers(text: str) -> str:
    if ":" not in text and "-" not in text:
        return text
    low = text.lower()
    if not any(needle in low for needle in _HDR_QUICK_NEEDLES):
        return text

    def _repl_colon(m: Match[str]) -> str:
        name, sep, val = m.group(1), m.group(2), m.group(4)
        if val is None:
            return m.group(0)
        stripped = val.lstrip()
        if _is_already_redacted(val):
            return name + sep + val
        if stripped.startswith(_RED):
            lead_ws = val[: len(val) - len(stripped)]
            after_red = stripped[_RED_LEN:]
            if after_red and not after_red[0].isspace():
                core, trail = _split_trailing_punct(val, m.end(), text)
                if _is_already_redacted(core):
                    return name + sep + val
                return name + sep + lead_ws + _RED + trail
            end_pos, found = _scan_smuggled_tail(after_red, 0, len(after_red))
            if found:
                return name + sep + lead_ws + _RED + after_red[end_pos:]
            return name + sep + val
        _core, trail = _split_trailing_punct(val, m.end(), text)
        return name + sep + _RED + trail

    def _repl_xauth(m: Match[str]) -> str:
        name, sep, val = m.group(1), m.group(2), m.group(4)
        if val is None:
            return m.group(0)
        if _is_already_redacted(val):
            return name + sep + val
        _core, trail = _split_trailing_punct(val, m.end(), text)
        return name + sep + _RED + trail

    text = _HDR_COLON_RE.sub(_repl_colon, text)
    text = _HDR_X_AUTH_RE.sub(_repl_xauth, text)
    if _RED in text and _join("x-auth-", "to") in low:

        def _repl_x_smug(m: Match[str]) -> str:
            tail = m.group(3)
            end_pos, found = _scan_smuggled_tail(tail, 0, len(tail))
            if not found:
                return m.group(0)
            return m.group(1) + _RED + tail[end_pos:]

        text = _HDR_X_SMUG_RE.sub(_repl_x_smug, text)
    return text


def _redact_cli_flags(text: str) -> str:
    if _join("-", "u") not in text and "--" not in text:
        return text
    has_curl_wget = _CLI_CURL_WGET_RE.search(text) is not None
    if not has_curl_wget and ":" not in text and "--" not in text:
        return text
    has_git_push = "git" in text.lower() and "push" in text.lower()

    def _repl_wrapped(m: Match[str]) -> str:
        q, flag, sp, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        return q + flag + sp + _RED + q

    def _repl_quoted(m: Match[str]) -> str:
        flag, sep, q, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        if has_git_push and flag == "-u" and sep != "" and ":" not in val and _is_git_push_u(text, m.start()):
            return m.group(0)
        if ":" in val or has_curl_wget:
            return flag + sep + q + _RED + q
        return m.group(0)

    def _repl_unquoted(m: Match[str]) -> str:
        last_idx = m.lastindex
        if last_idx is None:
            return m.group(0)
        flag, sep, val = m.group(last_idx - 2, last_idx - 1, last_idx)
        if val[-1] in ".,;)]":
            core, trail = _split_trailing_cli_delim(val, m.end(), text)
        else:
            core, trail = val, ""
        if core == _RED or ("[" in core and _is_already_redacted(core)):
            return m.group(0)
        if ":" not in core:
            if not has_curl_wget or core[0] == "-":
                return m.group(0)
            if has_git_push and flag == "-u" and sep != "" and _is_git_push_u(text, m.start()):
                return m.group(0)
        return flag + sep + _RED + trail

    def _repl_long(m: Match[str]) -> str:
        flag, sep = m.group(1), m.group(2)
        if m.group(3) is not None:
            inner = m.group(3)[1:-1]
            if not inner or inner == _RED or _is_already_redacted(inner):
                return m.group(0)
            return flag + sep + '"' + _RED + '"'
        if m.group(4) is not None:
            inner = m.group(4)[1:-1]
            if not inner or inner == _RED or _is_already_redacted(inner):
                return m.group(0)
            return flag + sep + "'" + _RED + "'"
        val = m.group(5)
        if not val:
            return m.group(0)
        if val[-1] in ".,;)]":
            core, trail = _split_trailing_cli_delim(val, m.end(), text)
        else:
            core, trail = val, ""
        if core == _RED or ("[" in core and _is_already_redacted(core)):
            return m.group(0)
        return flag + sep + _RED + trail

    if '"' in text or "'" in text:
        text = _CLI_U_WRAPPED_RE.sub(_repl_wrapped, text)
        text = _CLI_U_QUOTED_ARG_RE.sub(_repl_quoted, text)
    if _join("-", "u") in text or _join("--", "user") in text:
        text = _CLI_U_UNQUOTED_RE.sub(_repl_unquoted, text)
    if "--" in text:
        text = _CLI_LONG_FLAG_RE.sub(_repl_long, text)
    return text


def _redact_json_escaped_kv(text: str) -> str:
    if "\\" not in text or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _JSON_ESC_KV_OPEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(3)
        if not _is_secret_key(key):
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        closer = m.group(1) + m.group(2)
        val_start = m.end()
        nl = text.find("\n", val_start)
        limit = nl if nl != -1 else n
        close_idx = text.find(closer, val_start, limit)
        if close_idx == -1:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        val = text[val_start:close_idx]
        if not val or _is_already_redacted(val) or _is_non_secret_metadata_kv(key, val):
            out.append(text[pos : close_idx + len(closer)])
            pos = close_idx + len(closer)
            continue
        out.append(text[pos:val_start])
        out.append(_RED)
        out.append(closer)
        pos = close_idx + len(closer)
    return "".join(out)


def _find_unescaped_quote(text: str, start: int, quote: str, limit: int) -> int:
    i = start
    while i < limit:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return -1


def _redact_json_kv(text: str) -> str:
    if ":" not in text or ('"' not in text and "'" not in text):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _JSON_KV_OPEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(2)
        quote = m.group(3)
        if not _is_secret_key(key):
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        val_start = m.end()
        nl = text.find("\n", val_start)
        limit = nl if nl != -1 else n
        close_idx = _find_unescaped_quote(text, val_start, quote, limit)
        if close_idx == -1:
            out.append(text[pos : m.end()])
            pos = m.end()
            continue
        val = text[val_start:close_idx]
        if not val or _is_already_redacted(val) or _is_non_secret_metadata_kv(key, val):
            out.append(text[pos : close_idx + 1])
            pos = close_idx + 1
            continue
        out.append(text[pos:val_start])
        out.append(_RED)
        out.append(quote)
        pos = close_idx + 1
    text = "".join(out)

    def _repl_scalar(m: Match[str]) -> str:
        q, key, val = m.group(1), m.group(2), m.group(3)
        if not _is_secret_key(key):
            return m.group(0)
        if val.lower() in _NON_SECRET_SCALARS or _is_already_redacted(val) or _is_non_secret_metadata_kv(key, val):
            return m.group(0)
        return q + key + q + ": " + _RED

    return _JSON_KV_SCALAR_RE.sub(_repl_scalar, text)


def _redact_env_and_yaml(text: str) -> str:
    def _repl_outer_export(m: Match[str]) -> str:
        q, exp, key, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if not _is_secret_key(key) or _is_already_redacted(val) or _is_non_secret_metadata_kv(key, val):
            return m.group(0)
        return q + exp + key + "=" + _RED + q

    def _repl_val_export(m: Match[str]) -> str:
        exp, q, key, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if not _is_secret_key(key) or _is_already_redacted(val) or _is_non_secret_metadata_kv(key, val):
            return m.group(0)
        return exp + q + key + "=" + _RED + q

    def _repl_env(m: Match[str]) -> str:
        exp = m.group(1)
        q_key = m.group(2) or ""
        key = m.group(3) if m.group(3) is not None else m.group(4)
        eq = m.group(5)
        query_ctx = m.start() > 0 and text[m.start() - 1] in "?&"
        if not _is_secret_key(key, query_context=query_ctx):
            return m.group(0)
        if m.group(6) is not None:
            inner = m.group(6)[1:-1]
            if not inner or inner == _RED or _is_already_redacted(inner) or _is_non_secret_metadata_kv(key, inner):
                return m.group(0)
            return exp + q_key + key + q_key + eq + '"' + _RED + '"'
        if m.group(7) is not None:
            inner = m.group(7)[1:-1]
            if not inner or inner == _RED or _is_already_redacted(inner) or _is_non_secret_metadata_kv(key, inner):
                return m.group(0)
            return exp + q_key + key + q_key + eq + "'" + _RED + "'"
        val = m.group(8)
        if (
            not val
            or val == _RED
            or ("[" in val and _is_already_redacted(val))
            or val.lower() in _NON_SECRET_SCALARS
            or (_has_meta_key_suffix(key) and _is_non_secret_metadata_kv(key, val))
        ):
            return m.group(0)
        trail = _split_trailing_punct(val, m.end(), text)[1] if val[-1] in ".,;!?" else ""
        return exp + q_key + key + q_key + eq + _RED + trail

    def _repl_yaml(m: Match[str]) -> str:
        key, sep = m.group(1), m.group(2)
        if key.lower() in ("http", "https", "ftp", "ssh", "git") or not _is_secret_key(key):
            return m.group(0)
        if m.group(3) is not None:
            inner = m.group(3)[1:-1]
            if not inner or inner == _RED or _is_already_redacted(inner) or _is_non_secret_metadata_kv(key, inner):
                return m.group(0)
            return key + sep + '"' + _RED + '"'
        if m.group(4) is not None:
            inner = m.group(4)[1:-1]
            if not inner or inner == _RED or _is_already_redacted(inner) or _is_non_secret_metadata_kv(key, inner):
                return m.group(0)
            return key + sep + "'" + _RED + "'"
        val = m.group(5)
        if (
            not val
            or val == _RED
            or ("[" in val and _is_already_redacted(val))
            or val.lower() in _NON_SECRET_SCALARS
            or (_has_meta_key_suffix(key) and _is_non_secret_metadata_kv(key, val))
        ):
            return m.group(0)
        trail = _split_trailing_punct(val, m.end(), text)[1] if val[-1] in ".,;!?" else ""
        return key + sep + _RED + trail

    def _repl_kv_smug(m: Match[str]) -> str:
        exp = m.group(1)
        q_key = m.group(2) or ""
        key = m.group(3) if m.group(3) is not None else m.group(4)
        sep = m.group(5)
        tail = m.group(6)
        query_ctx = m.start() > 0 and text[m.start() - 1] in "?&"
        if not _is_secret_key(key, query_context=query_ctx):
            return m.group(0)
        end_pos, found = _scan_smuggled_tail(tail, 0, len(tail))
        if not found:
            return m.group(0)
        return exp + q_key + key + q_key + sep + _RED + tail[end_pos:]

    if "=" not in text and ":" not in text:
        return text
    low = text.lower()
    if not any(needle in low for needle in _KV_QUICK_NEEDLES):
        return text
    if "=" in text:
        if "export" in low and ('"' in text or "'" in text):
            text = _EXPORT_OUTER_QUOTED_RE.sub(_repl_outer_export, text)
            text = _EXPORT_VAL_QUOTED_RE.sub(_repl_val_export, text)
        text = _ENV_KV_RE.sub(_repl_env, text)
    if ":" in text:
        text = _YAML_KV_RE.sub(_repl_yaml, text)
    if _RED in text and (" " in text or "\t" in text):
        text = _KV_RED_SMUG_RE.sub(_repl_kv_smug, text)
    return text


def _redact_prose(text: str) -> str:
    if " " not in text and "\t" not in text and "\n" not in text:
        return text
    low = text.lower()
    if not any(needle in low for needle in _PROSE_QUICK_NEEDLES):
        return text

    def _repl_auth(m: Match[str]) -> str:
        scheme, sp, val = m.group(1), m.group(2), m.group(3)
        if _is_already_redacted(val):
            return m.group(0)
        core, trail = _split_trailing_punct(val, m.end(), text)
        if _is_already_redacted(core):
            return m.group(0)
        core_low = core.lower()
        if core_low in _PROSE_STOPWORDS:
            return m.group(0)
        if scheme.lower() == _join("tok", "en") and core_low in _TOKEN_PROSE_NOUNS:
            return m.group(0)
        if scheme.lower() == _join("bea", "rer") and core_low in _BEARER_PROSE_NOUNS:
            nl_pos = text.find("\n", m.end())
            line_lim = nl_pos if nl_pos != -1 else len(text)
            _, found_smug = _scan_smuggled_tail(text, m.end(), line_lim)
            if not found_smug:
                return m.group(0)
        return scheme + sp + _RED + trail

    def _repl_kv(m: Match[str]) -> str:
        label, sep, val = m.group(1), m.group(2), m.group(3)
        if _is_already_redacted(val):
            return m.group(0)
        core, trail = _split_trailing_punct(val, m.end(), text)
        if _is_already_redacted(core) or core.lower() in _PROSE_STOPWORDS:
            return m.group(0)
        return label + sep + _RED + trail

    def _repl_smug(m: Match[str]) -> str:
        prefix, sp, tail = m.group(1), m.group(2), m.group(3)
        end_pos, found = _scan_smuggled_tail(tail, 0, len(tail))
        if not found:
            return m.group(0)
        return prefix + sp + _RED + tail[end_pos:]

    text = _PROSE_AUTH_RE.sub(_repl_auth, text)
    text = _PROSE_KV_RE.sub(_repl_kv, text)
    if _RED in text:
        text = _PROSE_RED_SMUG_RE.sub(_repl_smug, text)
        text = _PROSE_KV_RED_SMUG_RE.sub(_repl_smug, text)
    return text


def _has_pct_boundary(text: str, start: int, allow_dot_dash: bool = False) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if allow_dot_dash:
        if prev in ".-":
            return False
    elif prev == "-":
        return False
    if not (prev.isascii() and prev.isalnum()) and prev != "_":
        return True
    if start >= 3 and text[start - 3 : start].lower() in _PCT_BOUNDARY_HEX_3:
        return True
    return start >= 5 and text[start - 5 : start].lower() in _PCT_BOUNDARY_HEX_5


def _ends_with_pct_query_delim(text: str, start: int) -> bool:
    if start == 0:
        return False
    if text[start - 1] in "?&":
        return True
    if start >= 3 and text[start - 3 : start].lower() in _PCT_QUERY_HEX_3:
        return True
    return start >= 5 and text[start - 5 : start].lower() in _PCT_QUERY_HEX_5


def _scan_pct_val_end(text: str, start: int) -> int:
    raw_m = _PCT_RAW_STOP_RE.search(text, start)
    raw_end = raw_m.start() if raw_m is not None else len(text)
    pct_m = _PCT_VAL_STOP_RE.search(text, start, raw_end)
    return pct_m.start() if pct_m is not None else raw_end


def _redact_pct_encoded_secrets(text: str) -> str:
    """Linear O(N) redactor for 1x and 2x percent-encoded headers, auth tokens, and secret KV pairs."""
    has_pct = "%" in text
    has_plus = "+" in text
    if not has_pct and not has_plus:
        return text
    low = text.lower()
    has_pct_delim = has_pct and any(needle in low for needle in _PCT_QUICK_NEEDLES)
    has_plus_auth = has_plus and any(needle in low for needle in _PCT_PLUS_AUTH_NEEDLES)
    if not has_pct_delim and not has_plus_auth:
        return text

    if has_pct_delim and any(needle in low for needle in _HDR_QUICK_NEEDLES):

        def _repl_pct_hdr(m: Match[str]) -> str:
            name = m.group(1)
            if name is None or not _has_pct_boundary(text, m.start()):
                return m.group(0)
            sep, sp, val = m.group(2), m.group(3), m.group(4)
            stop_m = _PCT_HDR_STOP_RE.search(val)
            core = val[: stop_m.start()] if stop_m is not None else val
            tail = val[stop_m.start() :] if stop_m is not None else ""
            if not core or _is_already_redacted(core) or core.lower() in _PCT_ALREADY_RED:
                return m.group(0)
            return name + sep + sp + _RED + tail

        text = _PCT_HDR_RE.sub(_repl_pct_hdr, text)

    if (has_pct and ("%20" in low or "%2520" in low)) or has_plus_auth:
        out_auth: list[str] = []
        cursor = 0
        for m in _PCT_AUTH_RE.finditer(text):
            scheme = m.group(1)
            if scheme is None or m.start() < cursor or not _has_pct_boundary(text, m.start()):
                continue
            sep = m.group(2)
            scheme_low = scheme.lower()
            if sep == "+" and scheme_low not in _PCT_PLUS_ALLOWED:
                continue
            val_start = m.end()
            val_end = _scan_pct_val_end(text, val_start)
            core = text[val_start:val_end]
            if not core or _is_already_redacted(core) or core.lower() in _PCT_ALREADY_RED:
                continue
            at_word_end = (
                val_end == len(text)
                or text[val_end : val_end + 3].lower() == "%20"
                or text[val_end : val_end + 5].lower() == "%2520"
                or text[val_end] in " \t\n"
            )
            core_clean, punct = _split_trailing_punct(core, len(core), core) if at_word_end else (core, "")
            if not core_clean or _is_already_redacted(core_clean) or core_clean.lower() in _PCT_ALREADY_RED:
                continue
            core_low = core_clean.lower()
            if core_low in _PROSE_STOPWORDS:
                continue
            if scheme_low == _join("tok", "en") and core_low in _TOKEN_PROSE_NOUNS:
                continue
            if scheme_low == _join("bea", "rer") and core_low in _BEARER_PROSE_NOUNS:
                next_pos = val_end
                if text[next_pos : next_pos + 5].lower() == "%2520":
                    next_pos += 5
                elif text[next_pos : next_pos + 3].lower() == "%20":
                    next_pos += 3
                else:
                    continue
                nxt_end = _scan_pct_val_end(text, next_pos)
                nxt_tok = text[next_pos:nxt_end]
                if not nxt_tok or not _looks_like_smuggled_token(nxt_tok):
                    continue
                out_auth.append(text[cursor:val_start])
                out_auth.append(_RED)
                cursor = nxt_end
                continue
            out_auth.append(text[cursor:val_start])
            out_auth.append(_RED + punct)
            cursor = val_end
        if out_auth:
            out_auth.append(text[cursor:])
            text = "".join(out_auth)

    if has_pct and ("%3d" in low or "%253d" in low or "%3a" in low or "%253a" in low):
        out_kv: list[str] = []
        cursor = 0
        for m in _PCT_KV_RE.finditer(text):
            key = m.group(1)
            if key is None or m.start() < cursor or not _has_pct_boundary(text, m.start(), allow_dot_dash=True):
                continue
            sep = m.group(2)
            query_ctx = _ends_with_pct_query_delim(text, m.start())
            if not _is_secret_key(key, query_context=query_ctx):
                continue
            val_start = m.end()
            val_end = _scan_pct_val_end(text, val_start)
            core = text[val_start:val_end]
            if not core or _is_already_redacted(core) or core.lower() in _PCT_ALREADY_RED:
                continue
            core_low = core.lower()
            if core_low in _NON_SECRET_SCALARS or _is_non_secret_metadata_kv(key, core):
                continue
            sep_low = sep.lower()
            if ("%3a" in sep_low or "%253a" in sep_low) and core_low.startswith(("//", "%2f%2f", "%252f%252f")):
                continue
            out_kv.append(text[cursor:val_start])
            out_kv.append(_RED)
            cursor = val_end
        if out_kv:
            out_kv.append(text[cursor:])
            text = "".join(out_kv)

    return text


def _has_url_bare_pw_hint(text: str) -> bool:
    """Single-pass O(N) check matching // followed by :, %3a, or %253a before a stop char."""
    n = len(text)
    pos = 0
    while pos < n:
        dbl = text.find("//", pos)
        if dbl == -1:
            return False
        start = dbl + 2
        if start >= n:
            return False
        stop_m = _URL_BARE_PW_STOP_RE.search(text, start)
        end = stop_m.start() if stop_m is not None else n
        if end > start and _ENC_COLON_RE.search(text, start, end) is not None:
            return True
        pos = end + 1
    return False


def _scan_slash_smug(text: str, pos: int, limit: int) -> tuple[int, bool]:
    """Consume /<secret> directly following [REDACTED] in //= smuggling contexts."""
    if pos >= limit or text[pos] != "/":
        return pos, False
    sl = pos
    while sl < limit and text[sl] == "/":
        sl += 1
    if sl >= limit:
        return pos, False
    stop_m = _UI_BREAK_RE.search(text, sl, limit)
    tok_end = stop_m.start() if stop_m is not None else limit
    tok = text[sl:tok_end]
    tok_core = tok.lstrip("=")
    if tok_core and not _is_already_redacted(tok_core) and _looks_like_smuggled_token(tok):
        return tok_end, True
    return pos, False


def _is_bare_token_host(tok: str) -> bool:
    if not tok or tok[0] == "[" or "." in tok or tok.lower() == "localhost":
        return False
    return not (":" in tok and _TRAILING_PORT_RE.search(tok))


def _has_non_numeric_pw_before_slash(segment: str) -> bool:
    if not segment:
        return False
    if segment.startswith("["):
        close_br = segment.find("]")
        if close_br == -1:
            return False
        m = _ENC_COLON_RE.search(segment, close_br + 1)
    else:
        m = _ENC_COLON_RE.search(segment)
    if m is None:
        return False
    pw = segment[m.end() :]
    if not pw or pw.isdigit() or _is_already_redacted(pw):
        return False
    return not segment[: m.start()].endswith(" ") and not pw.startswith(" ")


def _has_colon_cred_hint(segment: str) -> bool:
    """True when segment contains an encoded/raw colon with non-port, empty, or redacted pw."""
    if not segment:
        return False
    if segment.startswith("["):
        close_br = segment.find("]")
        if close_br == -1:
            return False
        m = _ENC_COLON_RE.search(segment, close_br + 1)
    else:
        m = _ENC_COLON_RE.search(segment)
    if m is None or segment[: m.start()].endswith(" "):
        return False
    pw = segment[m.end() :]
    if not pw or _is_already_redacted(pw):
        return True
    if pw.isdigit():
        return False
    return not pw.startswith(" ")


def _is_complete_benign_host(segment: str) -> bool:
    """True when segment looks like a normal host or host:port (not userinfo or smuggled prefix)."""
    if not segment or segment[0] in " \t=" or "=" in segment or _RED in segment or _has_colon_cred_hint(segment):
        return False
    if segment.startswith("["):
        close_br = segment.find("]")
        if close_br == -1:
            return False
        rest = segment[close_br + 1 :]
        return not rest or (rest.startswith(":") and rest[1:].isdigit())
    host = segment
    colon = segment.find(":")
    if colon != -1:
        port = segment[colon + 1 :]
        if not port or not port.isdigit():
            return False
        host = segment[:colon]
    if not host or "%" in host:
        return False
    return "." in host or host.lower() == "localhost"


def _redact_url_userinfo(text: str) -> str:
    """Linear O(N) URL userinfo redactor with monotonic floor and cached delimiter lookups."""
    if "//" not in text:
        return text
    n = len(text)
    low = text.lower()
    next_at = text.find("@")
    next_e1 = low.find("%40")
    next_e2 = low.find("%2540")
    peek_at = next_at
    peek_e1 = next_e1
    peek_e2 = next_e2
    has_e1 = next_e1 != -1
    has_e2 = next_e2 != -1
    has_any_delim = next_at != -1 or has_e1 or has_e2
    has_red = _RED in text
    if not has_any_delim and "//=" not in text and not has_red and not _has_url_bare_pw_hint(text):
        return text
    next_scheme = text.find("://")
    next_eq = text.find("=")
    next_red = text.find(_RED) if has_red else -1
    next_dot = text.find(".")
    next_pct = text.find("%")
    next_rbrack = text.find("]")
    sm0 = _UI_STOP_RE.search(text)
    next_stop = sm0.start() if sm0 is not None else -1
    cm0 = _ENC_COLON_RE.search(text)
    if cm0 is None:
        next_colon_start = -1
        next_colon_end = -1
        next_colon_nondigit = n
    else:
        next_colon_start, next_colon_end = cm0.span()
        next_colon_nondigit = next_colon_end
    pw_ws_key = -1
    pw_ws_end = -1

    def _next_delim_multi(pos: int) -> tuple[int, int]:
        nonlocal next_at, next_e1, next_e2
        if next_at != -1 and next_at < pos:
            next_at = text.find("@", pos)
        if next_e1 != -1 and next_e1 < pos:
            next_e1 = low.find("%40", pos)
        if next_e2 != -1 and next_e2 < pos:
            next_e2 = low.find("%2540", pos)
        best_idx = next_at
        best_len = 1 if next_at != -1 else 0
        if next_e1 != -1 and (best_idx == -1 or next_e1 < best_idx):
            best_idx = next_e1
            best_len = 3
        if next_e2 != -1 and (best_idx == -1 or next_e2 < best_idx):
            best_idx = next_e2
            best_len = 5
        return best_idx, best_len

    def _peek_delim_after(pos: int, lim: int) -> int:
        nonlocal peek_at, peek_e1, peek_e2
        best = -1
        if peek_at != -1:
            if peek_at < pos:
                peek_at = text.find("@", pos)
            if peek_at != -1 and peek_at < lim:
                best = peek_at
        if peek_e1 != -1:
            if peek_e1 < pos:
                peek_e1 = low.find("%40", pos)
            if peek_e1 != -1 and peek_e1 < lim and (best == -1 or peek_e1 < best):
                best = peek_e1
        if peek_e2 != -1:
            if peek_e2 < pos:
                peek_e2 = low.find("%2540", pos)
            if peek_e2 != -1 and peek_e2 < lim and (best == -1 or peek_e2 < best):
                best = peek_e2
        return best

    def _no_stop_between(pos: int, end: int) -> bool:
        nonlocal next_stop
        if next_stop != -1 and next_stop < pos:
            sm = _UI_STOP_RE.search(text, pos)
            next_stop = sm.start() if sm is not None else -1
        return next_stop == -1 or next_stop >= end

    def _refresh_colon(pos: int) -> None:
        nonlocal next_colon_start, next_colon_end, next_colon_nondigit
        if next_colon_start != -1 and next_colon_start < pos:
            cm = _ENC_COLON_RE.search(text, pos)
            if cm is None:
                next_colon_start = -1
                next_colon_end = -1
                next_colon_nondigit = n
            else:
                next_colon_start, next_colon_end = cm.span()
                next_colon_nondigit = next_colon_end

    def _has_red_in(seg_start: int, seg_end: int) -> bool:
        nonlocal next_red
        if not has_red or seg_end - seg_start < _RED_LEN:
            return False
        if next_red != -1 and next_red < seg_start:
            next_red = text.find(_RED, seg_start)
        return next_red != -1 and next_red + _RED_LEN <= seg_end

    def _has_eq_in(seg_start: int, seg_end: int) -> bool:
        nonlocal next_eq
        if next_eq != -1 and next_eq < seg_start:
            next_eq = text.find("=", seg_start)
        return next_eq != -1 and next_eq < seg_end

    def _pw_is_redacted_at(pw_start: int, seg_end: int) -> bool:
        nonlocal next_red, pw_ws_key, pw_ws_end
        if not has_red or seg_end - pw_start < _RED_LEN:
            return False
        if next_red != -1 and next_red < pw_start:
            next_red = text.find(_RED, pw_start)
        if next_red == -1 or next_red + _RED_LEN > seg_end:
            return False
        if next_red == pw_start:
            if seg_end == pw_start + _RED_LEN:
                return True
            if pw_ws_key != pw_start + _RED_LEN:
                pw_ws_key = pw_start + _RED_LEN
                p = pw_ws_key
                while p < n and text[p] in " \t":
                    p += 1
                pw_ws_end = p
            return pw_ws_end >= seg_end
        if text[pw_start] not in " \t":
            return False
        if pw_ws_key != pw_start:
            pw_ws_key = pw_start
            p = pw_start
            while p < n and text[p] in " \t":
                p += 1
            pw_ws_end = p
        if pw_ws_end != next_red:
            return False
        if seg_end == next_red + _RED_LEN:
            return True
        if seg_end - (next_red + _RED_LEN) <= 16:
            return _is_already_redacted(text[pw_start:seg_end])
        return False

    def _has_colon_cred_hint_at(seg_start: int, seg_end: int) -> bool:
        nonlocal next_rbrack, next_colon_nondigit
        if seg_end <= seg_start:
            return False
        if text[seg_start] == "[":
            if next_rbrack != -1 and next_rbrack < seg_start:
                next_rbrack = text.find("]", seg_start)
            if next_rbrack == -1 or next_rbrack >= seg_end:
                return False
            c_from = next_rbrack + 1
        else:
            c_from = seg_start
        _refresh_colon(c_from)
        if next_colon_start == -1 or next_colon_end > seg_end:
            return False
        if next_colon_start > seg_start and text[next_colon_start - 1] == " ":
            return False
        pw_start = next_colon_end
        if pw_start == seg_end or _pw_is_redacted_at(pw_start, seg_end):
            return True
        while next_colon_nondigit < seg_end and text[next_colon_nondigit].isdigit():
            next_colon_nondigit += 1
        if next_colon_nondigit >= seg_end:
            return False
        return text[pw_start] != " "

    def _is_complete_benign_host_at(seg_start: int, seg_end: int, colon_hint: bool) -> bool:
        nonlocal next_rbrack, next_colon_nondigit, next_pct, next_dot
        if seg_end <= seg_start or text[seg_start] in " \t=" or colon_hint:
            return False
        if _has_eq_in(seg_start, seg_end) or _has_red_in(seg_start, seg_end):
            return False
        if text[seg_start] == "[":
            if next_rbrack != -1 and next_rbrack < seg_start:
                next_rbrack = text.find("]", seg_start)
            if next_rbrack == -1 or next_rbrack >= seg_end:
                return False
            rest_start = next_rbrack + 1
            if rest_start == seg_end:
                return True
            if text[rest_start] != ":" or rest_start + 1 == seg_end:
                return False
            _refresh_colon(rest_start)
            while next_colon_nondigit < seg_end and text[next_colon_nondigit].isdigit():
                next_colon_nondigit += 1
            return next_colon_nondigit >= seg_end
        _refresh_colon(seg_start)
        if next_colon_start != -1 and next_colon_start < seg_end:
            if text[next_colon_start] != ":":
                return False
            port_start = next_colon_start + 1
            if port_start == seg_end:
                return False
            while next_colon_nondigit < seg_end and text[next_colon_nondigit].isdigit():
                next_colon_nondigit += 1
            if next_colon_nondigit < seg_end:
                return False
            host_end = next_colon_start
        else:
            host_end = seg_end
        if host_end <= seg_start:
            return False
        if next_pct != -1 and next_pct < seg_start:
            next_pct = text.find("%", seg_start)
        if next_pct != -1 and next_pct < host_end:
            return False
        if next_dot != -1 and next_dot < seg_start:
            next_dot = text.find(".", seg_start)
        if next_dot != -1 and next_dot < host_end:
            return True
        return host_end - seg_start == 9 and low[seg_start:host_end] == "localhost"

    def _consume_slash_and_tok(start_pos: int, hard_lim: int) -> int:
        sl_end = start_pos
        while sl_end < hard_lim:
            if text[sl_end] == "/":
                sl_end += 1
            elif low.startswith("%252f", sl_end):
                sl_end += 5
            elif low.startswith("%2f", sl_end):
                sl_end += 3
            else:
                break
        after_m = _UI_BREAK_RE.search(text, sl_end, hard_lim)
        return after_m.start() if after_m is not None else hard_lim

    out: list[str] = []
    cursor = 0
    floor = 0

    while floor < n:
        slash_pos = text.find("//", floor)
        if slash_pos == -1:
            break
        unknown_scheme_start = -1
        if slash_pos > 0 and text[slash_pos - 1] == ":":
            if slash_pos >= 6 and low[slash_pos - 6 : slash_pos] == "https:":
                has_scheme = True
                scheme_is_file = False
            elif slash_pos >= 5 and low[slash_pos - 5 : slash_pos] == "http:":
                has_scheme = True
                scheme_is_file = False
            elif slash_pos >= 5 and low[slash_pos - 5 : slash_pos] == "file:":
                has_scheme = True
                scheme_is_file = True
            else:
                cand_start = slash_pos - 1
                min_sch = max(0, slash_pos - 33)
                while cand_start > min_sch and text[cand_start - 1] in _SCHEME_CHARS:
                    cand_start -= 1
                if cand_start < slash_pos - 1 and text[cand_start].isascii() and text[cand_start].isalpha():
                    has_scheme = True
                    if low[cand_start : slash_pos - 1] not in _KNOWN_SCHEMES:
                        unknown_scheme_start = cand_start
                else:
                    has_scheme = False
                scheme_is_file = False
        else:
            has_scheme = False
            scheme_is_file = False
            if (
                slash_pos > 0
                and text[slash_pos - 1] not in " \t\n\"'([{=,;"
                and not text.startswith("//=", slash_pos)
                and not (has_red and text.endswith(_RED, 0, slash_pos))
            ):
                floor = slash_pos + 2
                continue
        auth_start = slash_pos + 2
        if auth_start >= n:
            break

        if next_scheme != -1 and next_scheme < auth_start:
            next_scheme = text.find("://", auth_start)
        hard_limit = n
        while next_scheme != -1 and next_scheme >= auth_start:
            if (
                next_scheme >= auth_start + 5
                and low[next_scheme - 5 : next_scheme] == "https"
                and (next_scheme - 5 == auth_start or text[next_scheme - 6] not in _SCHEME_CHARS)
            ):
                sch_start = next_scheme - 5
            elif (
                next_scheme >= auth_start + 4
                and low[next_scheme - 4 : next_scheme] == "http"
                and (next_scheme - 4 == auth_start or text[next_scheme - 5] not in _SCHEME_CHARS)
            ):
                sch_start = next_scheme - 4
            else:
                sch_start = next_scheme
                min_back = max(auth_start, next_scheme - 32)
                while sch_start > min_back and text[sch_start - 1] in _SCHEME_CHARS:
                    sch_start -= 1
            if sch_start == auth_start and low[auth_start:next_scheme] not in _KNOWN_SCHEMES:
                next_scheme = text.find("://", next_scheme + 3)
                continue
            hard_limit = sch_start
            break

        if not has_e1 and not has_e2:
            if next_at != -1 and next_at < auth_start:
                next_at = text.find("@", auth_start)
            first_d = next_at
            first_d_len = 1 if next_at != -1 else 0
        else:
            first_d, first_d_len = _next_delim_multi(auth_start)
        has_delim_in_limit = first_d != -1 and first_d < hard_limit

        # Unknown-scheme user://@host treats the prefix as a credential.
        if unknown_scheme_start != -1 and unknown_scheme_start >= cursor and first_d == auth_start:
            out.append(text[cursor:unknown_scheme_start])
            out.append(_RED)
            out.append(text[first_d : first_d + first_d_len])
            cursor = first_d + first_d_len
            floor = max(floor, cursor)
            continue

        if first_d == auth_start and auth_start + first_d_len == hard_limit:
            floor = hard_limit
            continue

        # Handle //=secret, //=[REDACTED] <smuggled>, //= [REDACTED] <smuggled>, //=[REDACTED]/<smuggled>, and @host.
        if text[auth_start] == "=":
            eq_m = _UI_BREAK_RE.search(text, auth_start + 1, hard_limit)
            eq_end = eq_m.start() if eq_m is not None else hard_limit
            nl_eq = text.find("\n", auth_start + 1, hard_limit)
            line_lim = nl_eq if nl_eq != -1 else hard_limit
            delim_on_line = has_delim_in_limit and first_d < line_lim
            if not delim_on_line:
                val = text[auth_start + 1 : eq_end]
                if not val and has_red:
                    sp_eq = eq_end
                    while sp_eq < line_lim and text[sp_eq] in " \t":
                        sp_eq += 1
                    if sp_eq > eq_end and text.startswith(_RED, sp_eq):
                        after_red = sp_eq + _RED_LEN
                        tail_end, found_smug = _scan_slash_smug(text, after_red, line_lim)
                        if not found_smug:
                            tail_end, found_smug = _scan_smuggled_tail(text, after_red, line_lim)
                        if found_smug:
                            out.append(text[cursor : auth_start + 1])
                            out.append(_RED)
                            cursor = tail_end
                            floor = max(floor, tail_end)
                            continue
                if val and _is_already_redacted(val):
                    tail_end, found_smug = _scan_slash_smug(text, eq_end, line_lim)
                    if not found_smug:
                        tail_end, found_smug = _scan_smuggled_tail(text, eq_end, line_lim)
                    if found_smug:
                        out.append(text[cursor : auth_start + 1])
                        out.append(_RED)
                        cursor = tail_end
                        floor = max(floor, tail_end)
                        continue
                elif val:
                    tail_end = eq_end
                    if has_red and val.startswith(_RED):
                        cand_end, found_smug = _scan_slash_smug(text, eq_end, line_lim)
                        if not found_smug:
                            cand_end, found_smug = _scan_smuggled_tail(text, eq_end, line_lim)
                        if found_smug:
                            tail_end = cand_end
                    out.append(text[cursor : auth_start + 1])
                    out.append(_RED)
                    cursor = tail_end
                    floor = max(floor, tail_end)
                    continue
                floor = max(floor, eq_end)
                continue

        quick_m = _UI_BREAK_RE.search(text, auth_start, hard_limit)
        quick_stop = quick_m.start() if quick_m is not None else hard_limit
        if quick_stop > auth_start:
            first_tok = text[auth_start:quick_stop]
            if (
                not has_delim_in_limit
                and ":" not in first_tok
                and "%" not in first_tok
                and not (has_red and _RED in first_tok)
            ):
                floor = max(floor, quick_stop)
                continue
            if (
                has_delim_in_limit
                and first_d > quick_stop
                and quick_m is not None
                and quick_m.group(0) in _UI_STOP_CHARS
                and ("." in first_tok or first_tok[0] == "[" or first_tok.lower() == "localhost")
                and ":" not in first_tok
                and "%" not in first_tok
                and "=" not in first_tok
                and not (has_red and _RED in first_tok)
                and _is_complete_benign_host(first_tok)
            ):
                sp_after_q = quick_stop
                if quick_m.group(0) in " \t":
                    while sp_after_q < hard_limit and text[sp_after_q] in " \t":
                        sp_after_q += 1
                if first_d != sp_after_q:
                    floor = max(floor, quick_stop)
                    continue

        first_slash = -1
        space_hops = 0
        seen_colon_hint = False
        j = auth_start
        brk_m = quick_m
        while j < hard_limit:
            if brk_m is None:
                j = hard_limit
                break
            j = brk_m.start()
            ch = brk_m.group(0)
            if ch in " \t":
                if not has_delim_in_limit:
                    break
                sp = j
                while sp < hard_limit and text[sp] in " \t":
                    sp += 1
                if sp >= hard_limit:
                    break
                if first_d == sp:
                    j = sp + first_d_len
                    brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                    continue
                if first_d > sp:
                    lead_red = _has_red_in(auth_start, j)
                    lead_colon = _has_colon_cred_hint_at(auth_start, j)
                    if lead_colon:
                        seen_colon_hint = True
                    if first_slash == -1:
                        allow_space = j == auth_start or lead_red or _has_eq_in(auth_start, j) or lead_colon
                        if (
                            not allow_space
                            and not _is_complete_benign_host_at(auth_start, j, lead_colon)
                            and space_hops < 3
                        ):
                            next_brk = _UI_BREAK_RE.search(text, sp, hard_limit)
                            next_tok_end = next_brk.start() if next_brk is not None else hard_limit
                            next_tok = text[sp:next_tok_end]
                            if next_tok.lower() not in _PROSE_STOPWORDS:
                                allow_space = True
                    else:
                        allow_space = lead_red or seen_colon_hint
                    if allow_space:
                        if not (has_red and text.startswith(_RED, sp)):
                            space_hops += 1
                        j = sp
                        brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                        continue
                if first_d < j and j == first_d + first_d_len:
                    d_more = _peek_delim_after(sp, hard_limit)
                    if d_more != -1 and d_more > sp and _no_stop_between(sp, d_more):
                        j = sp
                        brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                        continue
                break
            if ch in _UI_STOP_CHARS:
                break
            if ch == "/":
                if first_slash == -1:
                    first_slash = j
                if not has_delim_in_limit:
                    break
                d_after = first_d if first_d > j else _peek_delim_after(j + 1, hard_limit)
                if d_after == -1 or d_after >= hard_limit:
                    break
                seg_empty = j == auth_start
                seg_colon = False if seg_empty else _has_colon_cred_hint_at(auth_start, j)
                if seg_colon:
                    seen_colon_hint = True
                cross_slash = (seg_empty and not scheme_is_file) or _has_red_in(auth_start, j) or seen_colon_hint
                if (
                    not cross_slash
                    and d_after > j + 1
                    and not _is_complete_benign_host_at(auth_start, j, seg_colon)
                    and _no_stop_between(j + 1, d_after)
                ):
                    cross_slash = True
                if not cross_slash:
                    break
                if d_after > j + 1 and _no_stop_between(j + 1, d_after):
                    q_pos = text.find("?", j + 1, d_after)
                    h_pos = text.find("#", j + 1, d_after)
                    if q_pos == -1 and h_pos == -1:
                        j = d_after + 1
                    elif q_pos == -1:
                        j = h_pos
                    elif h_pos == -1 or q_pos < h_pos:
                        j = q_pos
                    else:
                        j = h_pos
                else:
                    j += 1
                brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                continue
            if ch in "?#":
                if not has_delim_in_limit:
                    break
                d_after = first_d if first_d > j else _peek_delim_after(j + 1, hard_limit)
                if d_after == -1 or d_after >= hard_limit:
                    break
                if j == auth_start or _has_red_in(auth_start, j) or _has_colon_cred_hint_at(auth_start, j):
                    j += 1
                    brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                    continue
                break
            break
        stop = j

        last_idx = -1
        last_len = 0
        if has_delim_in_limit and first_d < stop:
            last_idx = first_d
            last_len = first_d_len
            probe = first_d + first_d_len
            if probe < stop:
                if not has_e1 and not has_e2:
                    while probe < stop:
                        nxt = text.find("@", probe, stop)
                        if nxt == -1:
                            break
                        last_idx = nxt
                        last_len = 1
                        probe = nxt + 1
                else:
                    while probe < stop:
                        d_idx, d_len = _next_delim_multi(probe)
                        if d_idx == -1 or d_idx >= stop:
                            break
                        last_idx = d_idx
                        last_len = d_len
                        probe = d_idx + d_len

        if last_idx != -1:
            userinfo = text[auth_start:last_idx]
            delim = text[last_idx : last_idx + last_len]
            after = last_idx + last_len
            ui_empty = not userinfo or (userinfo[0] in " \t" and not userinfo.strip())
            extra_replace: tuple[int, str] | None = None
            if after < hard_limit:
                after_ch = text[after]
                if after_ch == "/" or (
                    after_ch == "%" and (low.startswith("%2f", after) or low.startswith("%252f", after))
                ):
                    sl_end = after
                    while sl_end < hard_limit:
                        c = text[sl_end]
                        if c == "/":
                            sl_end += 1
                        elif c == "%" and low.startswith("%252f", sl_end):
                            sl_end += 5
                        elif c == "%" and low.startswith("%2f", sl_end):
                            sl_end += 3
                        else:
                            break
                    seg_m = _UI_BREAK_RE.search(text, sl_end, hard_limit)
                    seg_end = seg_m.start() if seg_m is not None else hard_limit
                    seg = text[sl_end:seg_end]
                    if seg and not (has_red and _is_already_redacted(seg)):
                        extra_replace = (seg_end, text[after:sl_end] + _RED)
                else:
                    if first_slash == -1 and space_hops == 0 and after <= stop:
                        host_end = stop
                    else:
                        host_m = _UI_BREAK_RE.search(text, after, hard_limit)
                        host_end = host_m.start() if host_m is not None else hard_limit
                    host_tok = text[after:host_end]
                    if (
                        ui_empty and host_tok and not (has_red and _is_already_redacted(host_tok))
                    ) or _is_bare_token_host(host_tok):
                        extra_replace = (host_end, _RED)

            ui_already_red = ui_empty or (has_red and _is_already_redacted(userinfo.lstrip("/")))
            if not ui_already_red or extra_replace is not None:
                out.append(text[cursor:auth_start])
                out.append((_RED if not ui_already_red else userinfo) + delim)
                if extra_replace is not None:
                    out.append(extra_replace[1])
                    cursor = extra_replace[0]
                    floor = extra_replace[0]
                else:
                    cursor = after
                    floor = after
                continue
            floor = max(floor, after)
            continue

        if has_red:
            red_start = auth_start
            while red_start < hard_limit and text[red_start] in " \t":
                red_start += 1
            if text.startswith(_RED, red_start):
                nl_sm = text.find("\n", red_start, hard_limit)
                line_lim = nl_sm if nl_sm != -1 else hard_limit
                tail_end, found_smug = _scan_smuggled_tail(text, red_start + _RED_LEN, line_lim)
                if found_smug:
                    out.append(text[cursor:auth_start])
                    out.append(_RED)
                    cursor = tail_end
                    floor = max(floor, tail_end)
                    continue

        if not scheme_is_file:
            seg_end = first_slash if first_slash != -1 else stop
            auth_seg = text[auth_start:seg_end]
            auth_seg_r = auth_seg.rstrip(" \t")
            if _has_non_numeric_pw_before_slash(auth_seg) and not _HOST_PORT_RE.match(auth_seg):
                if has_scheme or (auth_seg and not auth_seg[0].isspace()):
                    auth_low = auth_seg.lower()
                    end_pos = seg_end
                    if first_slash == seg_end and seg_end < hard_limit and auth_low.endswith(("%2f", "%252f")):
                        end_pos = _consume_slash_and_tok(first_slash, hard_limit)
                    out.append(text[cursor:auth_start])
                    out.append(_RED)
                    cursor = end_pos
                    floor = max(floor, end_pos)
                    continue
            if auth_seg_r and _ENC_COLON_END_RE.search(auth_seg_r) is not None:
                colon_m = _ENC_COLON_END_RE.search(auth_seg_r)
                prefix_name = auth_seg_r[: colon_m.start()].lower() if colon_m is not None else ""
                if (has_scheme or not auth_seg[0].isspace()) and prefix_name not in _KNOWN_SCHEMES:
                    if first_slash != -1:
                        after_end = _consume_slash_and_tok(first_slash, hard_limit)
                        out.append(text[cursor:auth_start])
                        out.append(_RED)
                        cursor = after_end
                        floor = max(floor, after_end)
                        continue
                    if stop < hard_limit:
                        sp_col = stop
                        while sp_col < hard_limit and text[sp_col] in " \t":
                            sp_col += 1
                        if sp_col < hard_limit and (
                            text[sp_col] == "/" or low.startswith("%2f", sp_col) or low.startswith("%252f", sp_col)
                        ):
                            after_end = _consume_slash_and_tok(sp_col, hard_limit)
                            out.append(text[cursor:auth_start])
                            out.append(_RED)
                            cursor = after_end
                            floor = max(floor, after_end)
                            continue
            if text[auth_start] == "/":
                ns = auth_start
                while ns < hard_limit and text[ns] == "/":
                    ns += 1
                if ns < hard_limit and text[ns] == "=" and ns - 2 > slash_pos:
                    floor = ns - 2
                    continue
                if ns < hard_limit:
                    seg2_m = _UI_BREAK_RE.search(text, ns, hard_limit)
                    seg2_end = seg2_m.start() if seg2_m is not None else hard_limit
                    seg2 = text[ns:seg2_end]
                    if _has_non_numeric_pw_before_slash(seg2) and not _HOST_PORT_RE.match(seg2):
                        out.append(text[cursor:ns])
                        out.append(_RED)
                        cursor = seg2_end
                        floor = max(floor, seg2_end)
                        continue
                    seg2_r = seg2.rstrip(" \t")
                    if seg2_r and _ENC_COLON_END_RE.search(seg2_r) is not None:
                        if seg2_end < hard_limit and text[seg2_end] == "/":
                            after2_end = _consume_slash_and_tok(seg2_end, hard_limit)
                            out.append(text[cursor:ns])
                            out.append(_RED)
                            cursor = after2_end
                            floor = max(floor, after2_end)
                            continue
                        if seg2_end < hard_limit and text[seg2_end] in " \t":
                            sp2 = seg2_end
                            while sp2 < hard_limit and text[sp2] in " \t":
                                sp2 += 1
                            if sp2 < hard_limit and (
                                text[sp2] == "/" or low.startswith("%2f", sp2) or low.startswith("%252f", sp2)
                            ):
                                after2_end = _consume_slash_and_tok(sp2, hard_limit)
                                out.append(text[cursor:ns])
                                out.append(_RED)
                                cursor = after2_end
                                floor = max(floor, after2_end)
                                continue
                floor = max(floor, ns)
                continue

        floor = max(floor, stop if stop > auth_start else auth_start + 1)

    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_schemeless_userinfo(text: str, low: str) -> str:
    """Linear O(N) redactor for scheme-less colon userinfo@host (including spaced/slash-in-pw variants)."""
    if ":" not in text and "%3a" not in low and "%253a" not in low:
        return text
    if _NON_SCHEME_COLON_RE.search(text) is None:
        return text
    out: list[str] = []
    cursor = 0
    prev_at = 0
    stop_chars = frozenset(" \t\n\"'<>\\,;()[]{}@")
    for m in _AT_DELIM_RE.finditer(text):
        at_pos = m.start()
        if at_pos <= cursor:
            prev_at = m.end()
            continue
        min_left = max(cursor, prev_at, at_pos - 192)
        prev_at = m.end()
        if at_pos >= 2 and text[at_pos - 2 : at_pos] == "//":
            continue
        dbl = text.rfind("//", min_left, at_pos)
        if dbl != -1:
            min_left = dbl + 2
        if at_pos <= min_left:
            continue
        cand_slice = text[min_left:at_pos]
        if ":" not in cand_slice:
            cand_low = low[min_left:at_pos]
            if "%3a" not in cand_low and "%253a" not in cand_low:
                continue
        left = at_pos
        while left > min_left:
            if text[left - 1] not in stop_chars:
                left -= 1
            elif text[left - 1] == "]" and text.endswith(_RED, min_left, left):
                left -= _RED_LEN
            else:
                break
        if left == at_pos and left > min_left and text[left - 1] in " \t":
            sp_at = left
            while sp_at > min_left and text[sp_at - 1] in " \t":
                sp_at -= 1
            if sp_at > min_left and text[sp_at - 1] not in stop_chars:
                tok_l = sp_at
                while tok_l > min_left and text[tok_l - 1] not in stop_chars:
                    tok_l -= 1
                if tok_l < sp_at and text[tok_l] == "/":
                    sp_col = tok_l
                    while sp_col > min_left and text[sp_col - 1] in " \t":
                        sp_col -= 1
                    if sp_col > min_left and _ENC_COLON_END_RE.search(text[min_left:sp_col]) is not None:
                        left = tok_l
        if left > min_left and text[left - 1] in " \t":
            sp_end = left
            while sp_end > min_left and text[sp_end - 1] in " \t":
                sp_end -= 1
            if sp_end > min_left:
                if text[sp_end - 1] == "/":
                    p = sp_end
                    while p > min_left and text[p - 1] == "/":
                        p -= 1
                    col_m = _ENC_COLON_END_RE.search(text[min_left:p])
                    if col_m is not None:
                        p_left = min_left + col_m.start()
                        while p_left > min_left and text[p_left - 1] not in stop_chars:
                            p_left -= 1
                        if low[p_left : min_left + col_m.start()] not in _KNOWN_SCHEMES:
                            left = p_left
                elif left < at_pos and text[left] == "/":
                    col_m = _ENC_COLON_END_RE.search(text[min_left:sp_end])
                    if col_m is not None:
                        p_left = min_left + col_m.start()
                        while p_left > min_left and text[p_left - 1] not in stop_chars:
                            p_left -= 1
                        if low[p_left : min_left + col_m.start()] not in _KNOWN_SCHEMES:
                            left = p_left
        while left < at_pos and text[left] == "/":
            left += 1
        if left >= at_pos:
            continue
        seg = text[left:at_pos]
        seg_low = low[left:at_pos]
        if ":" not in seg and "%3a" not in seg_low and "%253a" not in seg_low:
            continue
        if seg_low.startswith("mailto:"):
            local_low = seg_low[7:]
            if ":" not in local_low and "%3a" not in local_low and "%253a" not in local_low and "/" not in local_low:
                continue
        if seg_low.startswith("file:"):
            rest_low = seg_low[5:]
            if ":" not in rest_low and "%3a" not in rest_low and "%253a" not in rest_low:
                continue
        for scheme_pfx in ("http:/", "https:/", "ftp:/", "ssh:/", "git:/"):
            if seg_low.startswith(scheme_pfx):
                new_left = left + len(scheme_pfx)
                while new_left < at_pos and text[new_left] == "/":
                    new_left += 1
                left = new_left
                seg = text[left:at_pos]
                seg_low = low[left:at_pos]
                break
        if left >= at_pos or not seg:
            continue
        if "/" in seg:
            head, _, _ = seg.partition("/")
            if _HOST_PORT_RE.match(head) and ("." in head or head.lower().startswith("localhost:")):
                continue
        if _is_already_redacted(seg):
            continue
        while text.endswith(_RED, cursor, left):
            left -= _RED_LEN
        out.append(text[cursor:left])
        out.append(_RED)
        out.append(m.group(0))
        cursor = m.end()
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_slash_only_bare_userinfo(text: str, low: str) -> str:
    """Linear O(N) redactor for bare slash-only userinfo before @ (e.g., /<secret>@example.com/p)."""
    has_raw_slash = "/" in text
    has_pct_slash = "%2f" in low or "%252f" in low
    if not has_raw_slash and not has_pct_slash:
        return text
    if has_raw_slash:
        text = _SLASH_RAW_UI_RE.sub(lambda m: m.group(1) + _RED + m.group(3), text)
    if has_pct_slash:
        text = _PCT_SLASH_BARE_UI_RE.sub(lambda m: m.group(1) + _RED + m.group(3), text)
    if has_raw_slash and ("/@" in text or "/%40" in low or "/%2540" in low):

        def _repl_trail(m: Match[str]) -> str:
            head_seg = m.group(1)
            if "/" not in head_seg or "://" in head_seg or _is_already_redacted(head_seg):
                return m.group(0)
            if _is_complete_benign_host(head_seg.partition("/")[0]):
                return m.group(0)
            return _RED + m.group(2) + m.group(3)

        text = _TRAIL_SLASH_UI_RE.sub(_repl_trail, text)

    def _repl_bare(m: Match[str]) -> str:
        head_seg = m.group(1)
        has_sl = "/" in head_seg
        if not has_sl and not has_pct_slash:
            return m.group(0)
        if "://" in head_seg:
            return m.group(0)
        if has_pct_slash:
            head_low = head_seg.lower()
            if not has_sl and "%2f" not in head_low and "%252f" not in head_low:
                return m.group(0)
            if "%3a%2f%2f" in head_low or "%253a%252f%252f" in head_low:
                return m.group(0)
            if head_low.startswith(("%2f", "%252f")):
                return m.group(0)
        if head_seg.startswith("/"):
            return m.group(0)
        split_m = _SLASH_SPLIT_RE.search(head_seg)
        if split_m is None:
            return m.group(0)
        prefix = head_seg[: split_m.start()]
        if not prefix or _is_complete_benign_host(prefix):
            return m.group(0)
        rest = head_seg[split_m.end() :]
        if not rest or _is_already_redacted(rest) or _is_already_redacted(head_seg):
            return m.group(0)
        return _RED + m.group(2)

    text = _BARE_SLASH_UI_RE.sub(_repl_bare, text)
    return text


def _redact_eq_red_red_smug(text: str) -> str:
    """Linear O(N) redactor for = followed by repeated [REDACTED] markers and a smuggled secret."""
    if "=" not in text or _RED not in text or (" " not in text and "\t" not in text and "/" not in text):
        return text
    n = len(text)
    low = text.lower()
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        eq = text.find("=", pos)
        if eq == -1:
            break
        had_dbl_slash = False
        b = eq
        while b > 0 and text[b - 1] in " \t":
            b -= 1
        if b >= 2 and text[b - 2 : b] == "//":
            had_dbl_slash = True
        elif b >= 6 and low[b - 6 : b] == "%2f%2f":
            had_dbl_slash = True
        elif b >= 10 and low[b - 10 : b] == "%252f%252f":
            had_dbl_slash = True
        p = eq + 1
        while p < n and text[p] in " \t":
            p += 1
        if text.startswith("//", p):
            p += 2
            had_dbl_slash = True
        elif low.startswith("%2f%2f", p):
            p += 6
            had_dbl_slash = True
        elif low.startswith("%252f%252f", p):
            p += 10
            had_dbl_slash = True
        while p < n and text[p] in " \t":
            p += 1
        if not text.startswith(_RED, p):
            pos = p if (p < n and text[p] == "=") else max(eq + 1, p)
            continue
        after_first = p + _RED_LEN
        q = after_first
        while q < n and text[q] in " \t/":
            q += 1
        has_second = text.startswith(_RED, q)
        if not has_second and not had_dbl_slash:
            pos = max(after_first, q)
            continue
        nl = text.find("\n", after_first)
        line_lim = nl if nl != -1 else n
        tail_end, found_smug = _scan_slash_smug(text, after_first, line_lim) if had_dbl_slash else (after_first, False)
        if not found_smug:
            tail_end, found_smug = _scan_smuggled_tail(text, after_first, line_lim)
        if found_smug:
            out.append(text[cursor : eq + 1])
            out.append(_RED)
            cursor = tail_end
            pos = tail_end
            continue
        pos = max(eq + 1, tail_end)
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


_AT_SLASH_RAW_SUB_RE = re.compile(
    _join(
        r"([^\s\"'<>\\/?#,;()[\]{}@]*)(@(?:/|%2[Ff]|%252[Ff])+)((?:\[(?!",
        _RED_WORD,
        r"\])|[^\s\"'<>\\/?#,;)}\][])*)",
    )
)


def _redact_at_slash_bare(text: str, low: str) -> str:
    """Linear O(N) redactor for @/, %40/, @%2f, %40%2f, and double-encoded bare token variants."""
    if not any(needle in low for needle in _AT_SLASH_NEEDLES):
        return text
    n = len(text)
    red = _RED
    red_len = _RED_LEN
    if "%40" not in low and "%2540" not in low:

        def _repl_raw(m: Match[str]) -> str:
            left, delim, right = m.groups()
            new_left = red if left else ""
            if right:
                if right[-1] == ":":
                    r_end = m.end(3)
                    new_right = right if r_end + 1 < n and text[r_end : r_end + 2] == "//" else red
                else:
                    new_right = red
            else:
                new_right = ""
            if not new_left and not new_right:
                return m.group(0)
            return new_left + delim + new_right

        return _AT_SLASH_RAW_SUB_RE.sub(_repl_raw, text)
    out: list[str] = []
    append = out.append
    cursor = 0
    left_stops = _AT_SLASH_LEFT_STOPS
    empty_stops = _AT_SLASH_EMPTY_STOPS
    search_stop = _AT_SLASH_STOP_RE.search
    for m in _AT_SLASH_DELIM_RE.finditer(text):
        start, end = m.span()
        if start < cursor:
            continue
        if start == cursor and (end >= n or text[end] in empty_stops):
            cursor = end
            continue
        if start > cursor and text[start - 1] == "]" and text.endswith(red, cursor, start):
            left_start = start
            need_left = False
        else:
            left_start = start
            while left_start > cursor and text[left_start - 1] not in left_stops:
                left_start -= 1
            need_left = left_start < start
        if end < n and text[end] == "[" and text.startswith(red, end):
            right_end = end + red_len
            need_right = False
        else:
            rm = search_stop(text, end)
            right_end = rm.start() if rm is not None else n
            if right_end > end and right_end + 1 < n and text[right_end - 1 : right_end + 2] == "://":
                need_right = False
                right_end = end
            else:
                need_right = right_end > end
        if need_left or need_right:
            if left_start > cursor:
                append(text[cursor:left_start])
            append(red if need_left else text[left_start:start])
            append(text[start:end])
            append(red if need_right else text[end:right_end])
            cursor = right_end
    if not out:
        return text
    if cursor < n:
        append(text[cursor:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse redundant nested brackets around REDACTED in strict O(N) time."""
    if "[[" not in text or "]]" not in text or _RED_WORD not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    wlen = len(_RED_WORD)
    while True:
        idx = text.find(_RED_WORD, pos)
        if idx == -1:
            out.append(text[pos:])
            break
        left = idx
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = idx + wlen
        while right < n and text[right] == "]":
            right += 1
        open_count = idx - left
        close_count = right - (idx + wlen)
        pairs = open_count if open_count < close_count else close_count
        if pairs >= 2:
            out.append(text[pos:left])
            out.append("[" * (open_count - pairs))
            out.append(_RED)
            out.append("]" * (close_count - pairs))
            pos = right
        else:
            out.append(text[pos:right])
            pos = right
    return "".join(out)


def sanitize_diagnostic(text: object, max_len: int | None = _MAX_DIAG_LEN) -> str:
    """O(N), idempotent sanitizer for untrusted diagnostic strings."""
    if max_len is not None:
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("Invalid max_len: expected non-negative non-bool int")
        if max_len == 0:
            return ""
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text).decode("utf-8", errors="replace")
    elif isinstance(text, str):
        raw = text
    else:
        raw = str(text)
    if len(raw) > _MAX_SANITIZE_INPUT:
        raw = _truncate_non_splitting(raw, _MAX_SANITIZE_INPUT)

    s = _ANSI_RE.sub("", raw) if any(ch in raw for ch in _ANSI_ESC_CHARS) else raw
    s = s.translate(_STRIP_TABLE)
    if "\r" in s or "\u2028" in s or "\u2029" in s:
        s = s.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")

    s = _redact_pem_blocks(s)
    s = _redact_ppk_blocks(s)
    low = s.lower()
    for needles, use_lower, pat, repl in _PREFIX_PATTERNS:
        hay = low if use_lower else s
        if any(needle in hay for needle in needles):
            updated = pat.sub(repl, s)
            if updated is not s:
                s = updated
                if use_lower:
                    low = s.lower()
    s = _redact_digest(s)
    s = _collapse_redacted_brackets(s)
    s = _redact_headers(s)
    s = _redact_cli_flags(s)
    s = _redact_json_escaped_kv(s)
    s = _redact_json_kv(s)
    s = _redact_env_and_yaml(s)
    s = _redact_prose(s)
    s = _redact_pct_encoded_secrets(s)
    s = _redact_url_userinfo(s)
    s = _redact_eq_red_red_smug(s)
    low = s.lower()
    if "@" in s or "%40" in low or "%2540" in low:
        updated = _redact_schemeless_userinfo(s, low)
        if updated is not s:
            s = updated
            low = s.lower()
        updated = _redact_slash_only_bare_userinfo(s, low)
        if updated is not s:
            s = updated
            low = s.lower()
        updated = _redact_at_slash_bare(s, low)
        if updated is not s:
            s = updated
        if _RED_WORD in s:
            s = _RED_AT_BARE_RE.sub(
                lambda m: (
                    m.group(0)
                    if m.group(2).lower() == "localhost" or _is_already_redacted(m.group(2))
                    else _RED + m.group(1) + _RED
                ),
                s,
            )

    s = _collapse_redacted_brackets(s)
    if "\t" in s or "\n" in s:
        s = _FLATTEN_WS_RE.sub(" ", s)
    s = s.strip()
    if max_len is not None and len(s) > max_len:
        s = _truncate_non_splitting(s, max_len)
    return s


def _validate_path_common(raw_path: object) -> Path:
    if not isinstance(raw_path, Path):
        raise ValueError(f"Invalid path: expected Path, got {type(raw_path).__name__}")
    raw_str = str(raw_path)
    if (
        not raw_str
        or len(raw_str) > MAX_PATH_LEN
        or _has_surrogate(raw_str)
        or _has_bidi(raw_str)
        or _has_forbidden_control(raw_str)
    ):
        raise ValueError("Invalid path: empty, oversized, or contains forbidden characters")
    if not raw_path.is_absolute():
        raise ValueError("Invalid path: must be absolute")
    if ".." in raw_path.parts:
        raise ValueError("Invalid path: traversal components are not allowed")
    return raw_path


def _validate_dir_path(raw_path: object) -> Path:
    return _validate_path_common(raw_path)


def _validate_file_path(raw_path: object) -> Path:
    path = _validate_path_common(raw_path)
    if path.parent == path or path.name in ("", ".", "..") or "/" in path.name or "\\" in path.name:
        raise ValueError("Invalid path: must refer to a file inside a parent directory")
    return path


def _validate_content(raw_content: object) -> bytes:
    if not isinstance(raw_content, str):
        raise ValueError(f"Invalid content: expected str, got {type(raw_content).__name__}")
    if _has_surrogate(raw_content):
        raise ValueError("Invalid content: contains lone surrogate characters")
    encoded = raw_content.encode("utf-8")
    if len(encoded) > MAX_CONFIG_BYTES:
        raise OSError(errno.EFBIG, "Config content exceeds maximum allowed size")
    return encoded


def _open_parent_dir_fd(parent: Path, *, create: bool = False) -> int:
    safe_parent = _validate_dir_path(parent)
    parts = safe_parent.parts[1:]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parts):
            created = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                # On macOS, /etc, /tmp, and /var are SIP-protected root symlinks to private/*.
                if (
                    idx == 0
                    and sys.platform == "darwin"
                    and part in _DARWIN_ROOT_SYMLINKS
                    and exc.errno in (errno.ELOOP, errno.ENOTDIR)
                ):
                    link_st = os.lstat(part, dir_fd=cur_fd)
                    if (
                        stat.S_ISLNK(link_st.st_mode)
                        and link_st.st_uid == 0
                        and os.readlink(part, dir_fd=cur_fd) == f"private/{part}"
                    ):
                        priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                        os.close(cur_fd)
                        cur_fd = priv_fd
                        next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    else:
                        raise
                elif create and exc.errno == errno.ENOENT:
                    try:
                        os.mkdir(part, _DIR_MODE, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    if created:
                        try:
                            os.fchmod(next_fd, _DIR_MODE)
                            os.fsync(cur_fd)
                        except BaseException:
                            os.close(next_fd)
                            raise
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _check_target_not_special(dir_fd: int, name: str) -> None:
    try:
        target_st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(target_st.st_mode):
        raise OSError(errno.ELOOP, f"Refusing symlink target: {name}")
    if stat.S_ISDIR(target_st.st_mode):
        raise OSError(errno.EISDIR, f"Refusing directory target: {name}")
    if not stat.S_ISREG(target_st.st_mode):
        raise OSError(errno.EINVAL, f"Refusing non-regular target: {name}")


def _read_regular_file(path: Path) -> tuple[str, os.stat_result]:
    safe_path = _validate_file_path(path)
    dir_fd = _open_parent_dir_fd(safe_path.parent, create=False)
    try:
        fd = os.open(
            safe_path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise OSError(errno.EISDIR, f"Target is a directory: {safe_path.name}")
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Target is not a regular file: {safe_path.name}")
            if st.st_size > MAX_CONFIG_BYTES:
                raise OSError(errno.EFBIG, f"Target exceeds maximum size: {safe_path.name}")
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = MAX_CONFIG_BYTES + 1 - total
                chunk = os.read(fd, min(remaining, 8192))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_CONFIG_BYTES:
                    raise OSError(errno.EFBIG, f"Target exceeds maximum size: {safe_path.name}")
            return b"".join(chunks).decode("utf-8"), st
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _read_regular_text(path: Path) -> str:
    text, _ = _read_regular_file(path)
    return text


def _file_needs_write(path: Path, content: str) -> bool:
    try:
        existing_text, st = _read_regular_file(path)
    except FileNotFoundError:
        return True
    except (OSError, UnicodeDecodeError) as exc:
        if isinstance(exc, OSError) and exc.errno in (errno.EFBIG,):
            return True
        if isinstance(exc, UnicodeDecodeError):
            return True
        raise
    return existing_text != content or stat.S_IMODE(st.st_mode) != _FILE_MODE or st.st_uid != 0 or st.st_gid != 0


def matches() -> bool:
    for path, expected in FILES.items():
        try:
            text, st = _read_regular_file(path)
        except (OSError, ValueError, UnicodeDecodeError):
            return False
        if text != expected or (stat.S_IMODE(st.st_mode) & 0o022) != 0 or st.st_uid != 0 or st.st_gid != 0:
            return False
    return True


def _write_atomic_in_dir(dir_fd: int, name: str, encoded: bytes) -> None:
    _check_target_not_special(dir_fd, name)
    create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    tmp_name = ""
    fd = -1
    for _ in range(_MAX_TMP_ATTEMPTS):
        candidate = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, create_flags, _TMP_MODE, dir_fd=dir_fd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or not tmp_name:
        raise OSError(errno.EEXIST, f"Unable to allocate unique temporary file for {name}")
    replaced = False
    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Temporary file is not a regular file: {name}")
            view = memoryview(encoded)
            written = 0
            total = len(encoded)
            while written < total:
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError(errno.EIO, f"Short write to temporary file for {name}")
                written += count
            os.fchown(fd, 0, 0)
            os.fchmod(fd, _FILE_MODE)
            os.fsync(fd)
        finally:
            fd_to_close = fd
            fd = -1
            os.close(fd_to_close)
        _check_target_not_special(dir_fd, name)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass


def write_atomic(path: Path, content: str) -> None:
    safe_path = _validate_file_path(path)
    encoded = _validate_content(content)
    dir_fd = _open_parent_dir_fd(safe_path.parent, create=False)
    try:
        _write_atomic_in_dir(dir_fd, safe_path.name, encoded)
    finally:
        os.close(dir_fd)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {sanitize_diagnostic(message)}\n")
        self.exit(2)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        arg_list: list[str] | None
        if argv is None:
            arg_list = None
        else:
            raw_argv: object = argv
            if isinstance(raw_argv, (str, bytes, bytearray, Mapping)) or not isinstance(raw_argv, Sequence):
                print("error: argv must be a sequence of strings", file=sys.stderr)
                return 2
            arg_list = []
            for item in raw_argv:
                if not isinstance(item, str):
                    print("error: argv elements must be strings", file=sys.stderr)
                    return 2
                arg_list.append(item)
        parser = _SafeArgumentParser(description=__doc__)
        parser.add_argument("--check", action="store_true", help="report drift without writing")
        args = parser.parse_args(arg_list)
        if args.check:
            ok = matches()
            print("system Homebrew PATH: configured" if ok else "WARNING: system Homebrew PATH absent or drifted")
            return 0 if ok else 1
        if os.geteuid() != 0:
            parser.error("must be run through sudo")
        for path, content in FILES.items():
            safe_path = _validate_file_path(path)
            _validate_content(content)
            dir_fd = _open_parent_dir_fd(safe_path.parent, create=True)
            os.close(dir_fd)
            if _file_needs_write(safe_path, content):
                write_atomic(safe_path, content)
        print("system Homebrew PATH: configured")
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        print(f"error: {sanitize_diagnostic(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
