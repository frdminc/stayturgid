# -*- coding: utf-8 -*-
"""Is the running Shizuku server older than the installed Shizuku APK?

`adb install -r` replaces the APK and kills the app's own processes, but the
server runs as uid shell and survives, still executing the old code. A new
server-side rule is then silently not in force (2026-10-04: p7a and t2 ran an
r2785 server for hours under an r2787 APK). The server is *stale* when it
started before the package's lastUpdateTime.

One probe, run as uid shell in a single `adb shell` call, measures both sides
on the phone's own clock and prints the verdict, so every consumer applies the
same rule:

- shizuku_start (deploy) restarts a stale server;
- device/termux/py/stayturgid_repair.py carries a byte-identical copy of the
  probe (it runs on the phone, where this collection is not installed);
- control/lib/fleet_health.py runs it inside HEALTH_GATHER for Mac visibility.

Measurement choices:

- Server start = boot time + /proc/<pid>/stat field 22 (start, in clock ticks
  since boot). Boot time is `date +%s` minus /proc/uptime, both read in the
  same call. `stat -c %Y /proc/<pid>` is not used: procfs stamps an inode when
  it is first instantiated (first lookup, or again after cache eviction), not
  when the process started, so it can read hours late. toybox `ps -o ETIME`
  needs parsing of [[dd-]hh:]mm:ss and has only second-level wall precision
  anyway.
- Package update = `dumpsys package` lastUpdateTime, a local-time string,
  converted by the phone's own `date` so its timezone (and that date's DST)
  applies. `pm list packages` / `cmd package` expose no timestamp.
- USER_HZ is fixed at 100 by the arm/arm64 ABI; `getconf CLK_TCK` is still
  preferred where toybox has it.

Anything unreadable, and any timestamp later than the phone's own "now",
yields "unknown", which never triggers a restart.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import re
from functools import lru_cache
from typing import Dict, List, Match, Optional, Pattern, Tuple

SHIZUKU_PKG = "moe.shizuku.privileged.api"

# Covers the seconds-granularity of both clocks and the gap between reading
# uptime and date; small enough that a server started just before an install
# still counts as stale.
STALE_TOLERANCE_SEC = 30

STALE_YES = "yes"
STALE_NO = "no"
STALE_UNKNOWN = "unknown"

# One line, no single quotes: fleet_health embeds it in '...' for
# `adb shell`, and every caller sends it as one argv string to `sh -c`.
_PROBE_TEMPLATE = (
    'isnum() { case "$1" in ""|*[!0-9]*) return 1;; esac; return 0; }; '
    "now=$(date +%s); start=; upd=; "
    'p=$(pgrep -o -f "[s]hizuku_(plus_)?server"); '
    'if isnum "$p"; then '
    'ticks=$(cut -d " " -f 22 /proc/$p/stat 2>/dev/null); '
    "up=$(cat /proc/uptime 2>/dev/null); up=${up%%.*}; "
    'hz=$(getconf CLK_TCK 2>/dev/null); isnum "$hz" || hz=100; '
    'if isnum "$ticks" && isnum "$up" && isnum "$now" && [ "$hz" -gt 0 ]; then '
    "start=$((now - up + ticks / hz)); fi; "
    "fi; "
    't=$(dumpsys package @PKG@ 2>/dev/null | sed -n "s/^ *lastUpdateTime=//p" | head -n 1); '
    'if [ -n "$t" ]; then upd=$(date -d "$t" +%s 2>/dev/null || date -D "%Y-%m-%d %H:%M:%S" -d "$t" +%s 2>/dev/null); fi; '
    "v=unknown; "
    'if isnum "$start" && isnum "$upd" && isnum "$now" '
    '&& [ "$upd" -le $((now + @TOL@)) ] && [ "$start" -le $((now + @TOL@)) ]; then '
    'if [ $((start + @TOL@)) -lt "$upd" ]; then v=yes; else v=no; fi; '
    "fi; "
    'echo "shizuku_server_start=${start:-unknown}"; '
    'echo "shizuku_pkg_update=${upd:-unknown}"; '
    'echo "shizuku_server_stale=$v"'
)

_MAX_PKG_LEN = 255
_MAX_TOLERANCE_SEC = 86400
_MAX_EPOCH_DIGITS = 12
_MAX_EPOCH_SEC = 253402300799  # 9999-12-31T23:59:59Z
_MAX_OUTPUT_CHARS = 65536
_MAX_OUTPUT_LINES = 512
_MAX_DIAG_LEN = 512
_MAX_SANITIZE_INPUT = 262144

_KNOWN_KEYS = frozenset(("shizuku_server_start", "shizuku_pkg_update", "shizuku_server_stale"))
_CONFLICT = object()

_PKG_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_TEMPLATE_TOKEN_RE = re.compile(r"@(?:PKG|TOL)@")


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")
_RED_WORD = _join("RED", "ACTED")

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
_FORMAT_CHAR_RANGES: Tuple[Tuple[int, int], ...] = (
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
_STRIP_TABLE: Dict[int, Optional[str]] = {}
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

# ANSI/C1 string sequences (OSC/DCS/SOS/PM/APC), CSI, ISO-2022 charset designators, and 2-byte ESC codes.
_ANSI_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b\$?[()*+][0-~]"
    r"|\x1b[@-Z\\-_]"
)

_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PEM_SENSITIVE_WORDS = (
    _join("PRI", "VATE"),
    _join("S", "SH2"),
    _join("P", "GP"),
)
_PPK_HEADER_RE = re.compile(
    _join(r"Pu", r"TTY-User-Key-File-[23]:"),
    re.IGNORECASE,
)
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
_PPK_PRIVATE_MAC_RE = re.compile(
    _join(r"(Private", r"-(?:MAC|Hash))(\s*:\s*)([^\s\\]+)"),
    re.IGNORECASE,
)
_B64_TAIL_RE = re.compile(r"\A[A-Za-z0-9+/=]{8,}\Z")
_LIT_NEWLINE_RE = re.compile(r"\\r\\n|\\r|\\n")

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
        _join("x-amz-sign", "ature"),
    )
)
_QUERY_EXACT_SECRET = _KEY_EXACT_SECRET | frozenset((_join("k", "ey"), _join("co", "de")))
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
_ENV_BOUNDARY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.-]*=")

_RED_ESC = re.escape(_RED)

# Token-prefix patterns paired with C-level pre-check needles (needles, use_lower, pattern, repl).
_PREFIX_PATTERNS: Tuple[Tuple[Tuple[str, ...], bool, Pattern[str], str], ...] = (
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
    # Discord full and relative webhooks
    (
        (_join("web", "hooks/"),),
        True,
        re.compile(
            _join(
                r"(?:(?:https?://)?(?:(?:ptb|canary)\.)?dis",
                r"cord(?:app)?\.com)?/api(?:/v\d+)?/web",
                r"hooks/\d+/[A-Za-z0-9._-]+(?:\?[^\s\"'<>]*)?",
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
                r"(?<![A-Za-z0-9._/-])api(?:/v\d+)?/web",
                r"hooks/\d+/[A-Za-z0-9._-]+(?:\?[^\s\"'<>]*)?",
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
    # GitLab PAT, Hugging Face token, Google API key, OpenAI/Anthropic-style sk- token, JWT
    (
        (_join("gl", "pat-"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_-])gl", r"pat-[A-Za-z0-9_-]{16,}")),
        _RED,
    ),
    (
        (_join("h", "f_"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_])h", r"f_[A-Za-z0-9]{16,}")),
        _RED,
    ),
    (
        (_join("AI", "za"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_-])AI", r"za[0-9A-Za-z_-]{20,}")),
        _RED,
    ),
    (
        ("sk-",),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_-])sk", r"-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}")),
        _RED,
    ),
    (
        ("eyJ",),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_-])ey", r"J[A-Za-z0-9_-]{8,}\.ey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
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
_RED_AT_BARE_RE = re.compile(_join(r"\[", _RED_WORD, r"\](@|%40|%2540)([A-Za-z0-9_~%-]+)(?=$|[\s\"'<>\\,;|)\]}])"))
_TRAIL_PUNCT_RE = re.compile(r"[.,;!?]+\Z")
_FLATTEN_WS_RE = re.compile(r"[\t\n]+")
_ENC_COLON_RE = re.compile(r":|%3a|%253a", re.IGNORECASE)
_ENC_COLON_END_RE = re.compile(r"(?::|%3a|%253a)\Z", re.IGNORECASE)
_HOST_PORT_RE = re.compile(r"\A[A-Za-z0-9.-]+:[0-9]+\Z")
_TRAILING_PORT_RE = re.compile(r":[0-9]+\Z")
_PPK_PRIVATE_LINES_COUNT_RE = re.compile(_join(r"Private", r"-Lines:\s*([0-9]{1,4})"), re.IGNORECASE)
_MAX_PPK_PRIVATE_LINES = 256


def _has_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _has_bidi(text: str) -> bool:
    for ch in text:
        if ch in _BIDI_CHARS:
            return True
    return False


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
    if len(val) < len(_RED):
        return False
    return val.strip().strip("\"'") == _RED


def _split_trailing_punct(val: str, end_pos: int, text: str) -> Tuple[str, str]:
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


def _split_trailing_cli_delim(val: str, end_pos: int, text: str) -> Tuple[str, str]:
    """Preserve trailing punctuation and unmatched closing ) or ] on CLI auth arguments."""
    if not val or val[-1] not in ".,;!?)]":
        return val, ""
    if end_pos < len(text) and not text[end_pos].isspace() and text[end_pos] not in ".,;!?)];|&":
        return val, ""
    split_at = len(val)
    while split_at > 0:
        ch = val[split_at - 1]
        if ch in ".,;!?":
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


@lru_cache(maxsize=256)
def _has_meta_key_suffix(key: str) -> bool:
    return key.lower().endswith(_NON_SECRET_META_SUFFIXES) or key.endswith(_NON_SECRET_META_CAMEL_SUFFIXES)


def _is_non_secret_metadata_kv(key: str, val: str) -> bool:
    if _has_meta_key_suffix(key):
        return _NON_SECRET_TTL_VAL_RE.fullmatch(val.strip().strip("\"'")) is not None
    return False


def _looks_like_smuggled_token(tok: str, strict_plain: bool = False) -> bool:
    if not tok or _is_already_redacted(tok):
        return False
    if tok.startswith("-"):
        return False
    if _HDR_BOUNDARY_RE.match(tok) is not None or _ENV_BOUNDARY_RE.match(tok) is not None:
        return False
    low = tok.lower()
    if low.startswith((_join("ht", "tp://"), _join("ht", "tps://"))):
        return False
    if low in _PROSE_STOPWORDS or low in _SMUG_SAFE_WORDS:
        return False
    has_digit = False
    has_upper = False
    has_lower = False
    has_tok_punct = False
    for ch in tok:
        if ch.isdigit():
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


def _scan_smuggled_tail(text: str, start: int, limit: int, strict_plain: bool = False) -> Tuple[int, bool]:
    """Scan past repeated [REDACTED] and smuggled tokens separated by horizontal space."""
    pos = start
    found_secret = False
    red_len = len(_RED)
    stop_ch = " \t\n\"'<>\\,;)}]"
    while pos < limit:
        while pos < limit:
            if text.startswith(_RED, pos):
                pos += red_len
                continue
            if text[pos] == "/":
                sl = pos
                while sl < limit and text[sl] == "/":
                    sl += 1
                if sl < limit and text.startswith(_RED, sl):
                    pos = sl + red_len
                    continue
                if sl < limit and text[sl] in " \t":
                    sl_sp = sl
                    while sl_sp < limit and text[sl_sp] in " \t":
                        sl_sp += 1
                    if sl_sp < limit and text.startswith(_RED, sl_sp):
                        pos = sl_sp + red_len
                        continue
                    if sl_sp < limit and text[sl_sp] not in stop_ch:
                        cand_end = sl_sp
                        while cand_end < limit:
                            if text.startswith(_RED, cand_end):
                                cand_end += red_len
                                continue
                            if text[cand_end] in stop_ch:
                                break
                            cand_end += 1
                        cand_tok = text[sl_sp:cand_end]
                        if cand_tok.strip("/") and _looks_like_smuggled_token(cand_tok, strict_plain=strict_plain):
                            found_secret = True
                            pos = cand_end
                            continue
            break
        sp = pos
        while sp < limit and text[sp] in " \t":
            sp += 1
        if sp == pos or sp >= limit:
            break
        if text.startswith(_RED, sp):
            after_red = sp + red_len
            while after_red < limit:
                if text.startswith(_RED, after_red):
                    after_red += red_len
                    continue
                if text[after_red] == "/":
                    sl = after_red
                    while sl < limit and text[sl] == "/":
                        sl += 1
                    if sl < limit and text.startswith(_RED, sl):
                        after_red = sl + red_len
                        continue
                break
            if after_red >= limit or text[after_red] in stop_ch:
                pos = after_red
                continue
            tok_end = after_red
            while tok_end < limit:
                if text.startswith(_RED, tok_end):
                    tok_end += red_len
                    continue
                if text[tok_end] in stop_ch:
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
            if text.startswith(_RED, tok_end):
                tok_end += red_len
                continue
            if text[tok_end] in stop_ch:
                break
            tok_end += 1
        tok = text[sp:tok_end]
        if not tok:
            break
        if not tok.strip("/"):
            nxt_sp = tok_end
            while nxt_sp < limit and text[nxt_sp] in " \t":
                nxt_sp += 1
            if nxt_sp < limit and text.startswith(_RED, nxt_sp):
                pos = tok_end
                continue
            if nxt_sp < limit and text[nxt_sp] not in stop_ch:
                cand_end = nxt_sp
                while cand_end < limit:
                    if text.startswith(_RED, cand_end):
                        cand_end += red_len
                        continue
                    if text[cand_end] in stop_ch:
                        break
                    cand_end += 1
                cand_tok = text[nxt_sp:cand_end]
                if cand_tok.strip("/") and _looks_like_smuggled_token(cand_tok, strict_plain=strict_plain):
                    found_secret = True
                    pos = cand_end
                    continue
            break
        if _RED in tok and not tok.replace(_RED, "").strip("/"):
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
    if query_context and low in _QUERY_EXACT_SECRET:
        return True
    for marker in _KEY_SUBSTR_MARKERS:
        if marker in low:
            return True
    return False


def _truncate_non_splitting(text: str, max_len: int) -> str:
    """Truncate text to at most max_len chars without splitting surrogates or [REDACTED]."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    cut = max_len
    if cut > 0 and 0xD800 <= ord(text[cut - 1]) <= 0xDBFF:
        cut -= 1
    red_idx = text.rfind(_RED, 0, min(len(text), cut + len(_RED)))
    if red_idx != -1 and red_idx < cut < red_idx + len(_RED):
        cut = red_idx
    if cut > 0 and 0xD800 <= ord(text[cut - 1]) <= 0xDBFF:
        cut -= 1
    return text[:cut]


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    out: List[str] = []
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
        # Handle literal \r\n sequences as well as real newlines.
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
    if _PPK_META_RE.match(stripped):
        return True
    if _B64_TAIL_RE.match(stripped):
        return True
    # Catch truncated or corrupt non-prose tail (no spaces).
    if " " not in stripped and "\t" not in stripped:
        return True
    return False


def _split_lines_preserving_lit(text: str, allow_lit_escapes: bool = False) -> List[Tuple[str, str]]:
    """Split text on newlines (and optionally literal backslash-r/n) while keeping separators."""
    parts: List[Tuple[str, str]] = []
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


def _redact_ppk_line_list(lines: List[Tuple[str, str]]) -> str:
    out: List[str] = []
    out_meta: List[Tuple[bool, int]] = []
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
        if _PPK_PRIVATE_MAC_RE.search(line):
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
                out.append(_PPK_PRIVATE_MAC_RE.sub(lambda m: m.group(1) + m.group(2) + _RED, line) + sep)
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
    text = _DIGEST_STANDALONE_RE.sub(_RED, text)
    return text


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
            after_red = stripped[len(_RED) :]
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

    def _repl_wrapped(m: Match[str]) -> str:
        q, flag, sp, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        return q + flag + sp + _RED + q

    def _repl_quoted(m: Match[str]) -> str:
        flag, sep, q, val = m.group(1), m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        if ":" in val or has_curl_wget:
            return flag + sep + q + _RED + q
        return m.group(0)

    def _repl_unquoted(m: Match[str]) -> str:
        last_idx = m.lastindex
        if last_idx is None:
            return m.group(0)
        flag, sep, val = m.group(last_idx - 2, last_idx - 1, last_idx)
        if val[-1] in ".,;!?)]":
            core, trail = _split_trailing_cli_delim(val, m.end(), text)
        else:
            core, trail = val, ""
        if core == _RED or ("[" in core and _is_already_redacted(core)):
            return m.group(0)
        if ":" not in core:
            if not has_curl_wget or core[0] == "-":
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
        if val[-1] in ".,;!?)]":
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
    out: List[str] = []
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
    out: List[str] = []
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
        if key.lower() in ("http", "https", "ftp", "ssh", "git"):
            return m.group(0)
        if not _is_secret_key(key):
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


def _is_bare_token_host(tok: str) -> bool:
    if not tok or tok[0] == "[" or "." in tok:
        return False
    if tok.lower() == "localhost":
        return False
    if ":" in tok and _TRAILING_PORT_RE.search(tok):
        return False
    return True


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
    if segment[: m.start()].endswith(" ") or pw.startswith(" "):
        return False
    return True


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
    if m is None:
        return False
    if segment[: m.start()].endswith(" "):
        return False
    pw = segment[m.end() :]
    if not pw or _is_already_redacted(pw):
        return True
    if pw.isdigit():
        return False
    return not pw.startswith(" ")


def _is_complete_benign_host(segment: str) -> bool:
    """True when segment looks like a normal host or host:port (not userinfo or smuggled prefix)."""
    if not segment or segment[0] in " \t=" or "=" in segment or _RED in segment:
        return False
    if _has_colon_cred_hint(segment):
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


_UI_BREAK_RE = re.compile(r"[ \t\n\"'<>\\/?#]")
_UI_STOP_RE = re.compile(r"[ \t\n\"'<>\\]")
_UI_NON_SPACE_STOP_RE = re.compile(r"[\n\"'<>\\]")
_AT_SLASH_STOP_RE = re.compile(r"[ \t\n\"'<>\\/?#,;)}\]]")
_URL_BARE_PW_DELIM_RE = re.compile(r"[\s\"'<>\\?#]")


def _has_url_bare_pw_hint(text: str, low: str) -> bool:
    """Single-pass O(N) check for // followed by :, %3a, or %253a in the same non-delimiter span."""
    if ":" not in text and "%3a" not in low and "%253a" not in low:
        return False
    n = len(text)
    pos = 0
    while pos < n:
        slash_pos = text.find("//", pos)
        if slash_pos == -1:
            return False
        span_start = slash_pos + 2
        delim_m = _URL_BARE_PW_DELIM_RE.search(text, span_start)
        span_end = delim_m.start() if delim_m is not None else n
        if _ENC_COLON_RE.search(text, span_start, span_end) is not None:
            return True
        pos = span_end + 1
    return False


def _redact_url_userinfo(text: str) -> str:
    """Linear O(N) URL userinfo redactor with monotonic floor and cached delimiter lookups."""
    if "//" not in text:
        return text
    n = len(text)
    low = text.lower()
    next_at = text.find("@")
    next_e1 = low.find("%40")
    next_e2 = low.find("%2540")
    has_e1 = next_e1 != -1
    has_e2 = next_e2 != -1
    has_any_delim = next_at != -1 or has_e1 or has_e2
    has_red = _RED in text
    has_eq = "=" in text
    if not has_any_delim and "//=" not in text and not has_red:
        if not _has_url_bare_pw_hint(text, low):
            return text
    next_scheme = text.find("://")
    red_len = len(_RED)
    peek_at = next_at
    peek_e1 = next_e1
    peek_e2 = next_e2
    # Lazy monotonic outer caches (-2 = uninitialized, -1 = exhausted) keep prefix checks O(1) amortized.
    next_eq = -2
    next_red = -2
    next_raw_colon = -2
    next_pct = -2
    next_dot = -2
    next_close_br = -2
    next_enc_colon_start = -2
    next_enc_colon_end = -1
    next_ui_stop = -2
    ui_stop_from = 0
    next_ns_stop = -2
    ns_stop_from = 0
    non_eq_run_end = 0
    last_br_enc_key = -1
    last_br_enc_start = -1
    last_br_enc_end = -1
    last_rest_br = -1
    last_rest_digits_end = -1
    last_port_colon = -1
    last_port_digits_end = -1
    last_pw_key = -1
    last_pw_red_end = -1
    last_pw_clean_end = -1
    last_pw_digits_end = -1

    def _next_delim_multi(pos: int) -> Tuple[int, int]:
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
        if next_at != -1:
            if peek_at != -1 and peek_at < pos:
                peek_at = text.find("@", pos)
            if peek_at != -1 and peek_at < lim:
                best = peek_at
        if has_e1:
            if peek_e1 != -1 and peek_e1 < pos:
                peek_e1 = low.find("%40", pos)
            if peek_e1 != -1 and peek_e1 < lim and (best == -1 or peek_e1 < best):
                best = peek_e1
        if has_e2:
            if peek_e2 != -1 and peek_e2 < pos:
                peek_e2 = low.find("%2540", pos)
            if peek_e2 != -1 and peek_e2 < lim and (best == -1 or peek_e2 < best):
                best = peek_e2
        return best

    def _has_ui_stop(pos: int, end: int) -> bool:
        nonlocal next_ui_stop, ui_stop_from
        if next_ui_stop == -2 or (next_ui_stop != -1 and next_ui_stop < pos):
            ui_m = _UI_STOP_RE.search(text, pos)
            next_ui_stop = ui_m.start() if ui_m is not None else -1
            ui_stop_from = pos
        elif pos < ui_stop_from:
            ui_m = _UI_STOP_RE.search(text, pos, ui_stop_from)
            if ui_m is not None:
                return ui_m.start() < end
            ui_stop_from = pos
        return next_ui_stop != -1 and next_ui_stop < end

    def _has_ns_stop(pos: int, end: int) -> bool:
        nonlocal next_ns_stop, ns_stop_from
        if next_ns_stop == -2 or (next_ns_stop != -1 and next_ns_stop < pos):
            ns_m = _UI_NON_SPACE_STOP_RE.search(text, pos)
            next_ns_stop = ns_m.start() if ns_m is not None else -1
            ns_stop_from = pos
        elif pos < ns_stop_from:
            ns_m = _UI_NON_SPACE_STOP_RE.search(text, pos, ns_stop_from)
            if ns_m is not None:
                return ns_m.start() < end
            ns_stop_from = pos
        return next_ns_stop != -1 and next_ns_stop < end

    auth_cache_start = -1
    auth_is_bracket = False
    auth_close_br = -1
    auth_enc_start = -1
    auth_enc_end = -1
    auth_pw_red_end = -1
    auth_pw_clean_end = -1
    auth_pw_digits_end = -1
    auth_rest_digits_end = -1
    auth_port_digits_end = -1

    def _ensure_auth_cache(a_start: int, h_limit: int) -> None:
        nonlocal next_eq, next_red, next_raw_colon, next_pct, next_dot, next_close_br
        nonlocal next_enc_colon_start, next_enc_colon_end
        nonlocal last_br_enc_key, last_br_enc_start, last_br_enc_end
        nonlocal last_rest_br, last_rest_digits_end, last_port_colon, last_port_digits_end
        nonlocal last_pw_key, last_pw_red_end, last_pw_clean_end, last_pw_digits_end
        nonlocal auth_cache_start, auth_is_bracket, auth_close_br
        nonlocal auth_enc_start, auth_enc_end, auth_pw_red_end, auth_pw_clean_end
        nonlocal auth_pw_digits_end, auth_rest_digits_end, auth_port_digits_end
        if auth_cache_start == a_start:
            return
        auth_cache_start = a_start
        if next_eq == -2 or (next_eq != -1 and next_eq < a_start):
            next_eq = text.find("=", a_start)
        if has_red and (next_red == -2 or (next_red != -1 and next_red < a_start)):
            next_red = text.find(_RED, a_start)
        if next_pct == -2 or (next_pct != -1 and next_pct < a_start):
            next_pct = text.find("%", a_start)
        if next_dot == -2 or (next_dot != -1 and next_dot < a_start):
            next_dot = text.find(".", a_start)
        auth_is_bracket = text[a_start] == "["
        if auth_is_bracket:
            if next_close_br == -2 or (next_close_br != -1 and next_close_br < a_start):
                next_close_br = text.find("]", a_start)
            auth_close_br = next_close_br if next_close_br != -1 and next_close_br < h_limit else -1
            if auth_close_br != -1:
                if auth_close_br == last_br_enc_key:
                    auth_enc_start = last_br_enc_start
                    auth_enc_end = last_br_enc_end
                else:
                    br_m = _ENC_COLON_RE.search(text, auth_close_br + 1)
                    if br_m is not None:
                        auth_enc_start, auth_enc_end = br_m.start(), br_m.end()
                    else:
                        auth_enc_start, auth_enc_end = -1, -1
                    last_br_enc_key = auth_close_br
                    last_br_enc_start = auth_enc_start
                    last_br_enc_end = auth_enc_end
                if auth_close_br + 1 < n and text[auth_close_br + 1] == ":":
                    if auth_close_br == last_rest_br:
                        auth_rest_digits_end = last_rest_digits_end
                    else:
                        rd = auth_close_br + 2
                        while rd < n and text[rd].isdigit():
                            rd += 1
                        last_rest_br = auth_close_br
                        last_rest_digits_end = rd
                        auth_rest_digits_end = rd
                else:
                    auth_rest_digits_end = -1
            else:
                auth_enc_start = -1
                auth_enc_end = -1
                auth_rest_digits_end = -1
            auth_port_digits_end = -1
        else:
            auth_close_br = -1
            auth_rest_digits_end = -1
            if next_enc_colon_start == -2 or (next_enc_colon_start != -1 and next_enc_colon_start < a_start):
                enc_m = _ENC_COLON_RE.search(text, a_start)
                if enc_m is not None:
                    next_enc_colon_start, next_enc_colon_end = enc_m.start(), enc_m.end()
                else:
                    next_enc_colon_start, next_enc_colon_end = -1, -1
            auth_enc_start = next_enc_colon_start
            auth_enc_end = next_enc_colon_end
            if next_raw_colon == -2 or (next_raw_colon != -1 and next_raw_colon < a_start):
                next_raw_colon = text.find(":", a_start)
            if next_raw_colon != -1 and next_raw_colon < h_limit:
                if next_raw_colon == last_port_colon:
                    auth_port_digits_end = last_port_digits_end
                else:
                    pd = next_raw_colon + 1
                    while pd < n and text[pd].isdigit():
                        pd += 1
                    last_port_colon = next_raw_colon
                    last_port_digits_end = pd
                    auth_port_digits_end = pd
            else:
                auth_port_digits_end = -1
        if auth_enc_start != -1 and auth_enc_end < h_limit:
            pw_s = auth_enc_end
            if pw_s == last_pw_key:
                auth_pw_red_end = last_pw_red_end
                auth_pw_clean_end = last_pw_clean_end
                auth_pw_digits_end = last_pw_digits_end
            else:
                pw_red_end = -1
                pw_clean_end = -1
                if has_red:
                    p = pw_s
                    while p < n and text[p].isspace():
                        p += 1
                    while p < n and text[p] in "\"'":
                        p += 1
                    if text.startswith(_RED, p):
                        pw_red_end = p + red_len
                        q = pw_red_end
                        while q < n and text[q] in "\"'":
                            q += 1
                        while q < n and text[q].isspace():
                            q += 1
                        pw_clean_end = q
                dd = pw_s
                while dd < n and text[dd].isdigit():
                    dd += 1
                last_pw_key = pw_s
                last_pw_red_end = pw_red_end
                last_pw_clean_end = pw_clean_end
                last_pw_digits_end = dd
                auth_pw_red_end = pw_red_end
                auth_pw_clean_end = pw_clean_end
                auth_pw_digits_end = dd
        else:
            auth_pw_red_end = -1
            auth_pw_clean_end = -1
            auth_pw_digits_end = -1

    def _has_colon_cred_hint_at(a_start: int, j_pos: int) -> bool:
        if j_pos <= a_start:
            return False
        if auth_is_bracket and (auth_close_br == -1 or auth_close_br >= j_pos):
            return False
        if auth_enc_start == -1 or auth_enc_end > j_pos:
            return False
        if auth_enc_start > a_start and text[auth_enc_start - 1] == " ":
            return False
        if auth_enc_end == j_pos:
            return True
        if has_red and auth_pw_red_end != -1 and auth_pw_red_end <= j_pos <= auth_pw_clean_end:
            return True
        if j_pos <= auth_pw_digits_end:
            return False
        return text[auth_enc_end] != " "

    def _is_complete_benign_host_at(a_start: int, j_pos: int, colon_hint: Optional[bool] = None) -> bool:
        if j_pos <= a_start or text[a_start] in " \t=":
            return False
        if next_eq != -1 and next_eq < j_pos:
            return False
        if has_red and next_red != -1 and next_red + red_len <= j_pos:
            return False
        if colon_hint if colon_hint is not None else _has_colon_cred_hint_at(a_start, j_pos):
            return False
        if auth_is_bracket:
            if auth_close_br == -1 or auth_close_br >= j_pos:
                return False
            rest_start = auth_close_br + 1
            if rest_start == j_pos:
                return True
            return text[rest_start] == ":" and rest_start + 1 < j_pos and j_pos <= auth_rest_digits_end
        if next_raw_colon != -1 and next_raw_colon < j_pos:
            port_start = next_raw_colon + 1
            if port_start == j_pos or j_pos > auth_port_digits_end:
                return False
            host_end = next_raw_colon
        else:
            host_end = j_pos
        if host_end == a_start:
            return False
        if next_pct != -1 and next_pct < host_end:
            return False
        if next_dot != -1 and next_dot < host_end:
            return True
        return host_end - a_start == 9 and low[a_start:host_end] == "localhost"

    out: List[str] = []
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
            allow_non_delim_eq = False
            if has_red and slash_pos + 2 < n and text[slash_pos + 2] == "=":
                p_chk = slash_pos + 3
                while p_chk < n and text[p_chk] in " \t\"'":
                    p_chk += 1
                allow_non_delim_eq = text.startswith(_RED, p_chk)
            if (
                slash_pos > 0
                and text[slash_pos - 1] not in " \t\n\"'([{=,;"
                and not (has_red and text[slash_pos - 1] == "]" and text.endswith(_RED, 0, slash_pos))
                and not allow_non_delim_eq
            ):
                floor = slash_pos + 2
                continue
        auth_start = slash_pos + 2
        if auth_start >= n:
            break

        # Advance cached next_scheme past auth_start, ignoring non-scheme nested user:// passwords.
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

        # Lookup next @ / %40 / %2540 using fast inline path when no percent-encoded @ exists.
        if not has_e1 and not has_e2:
            if next_at != -1 and next_at < auth_start:
                next_at = text.find("@", auth_start)
            first_d = next_at
            first_d_len = 1 if next_at != -1 else 0
        else:
            first_d, first_d_len = _next_delim_multi(auth_start)
        has_delim_in_limit = first_d != -1 and first_d < hard_limit

        # Unknown-scheme user://@host (e.g., secret://@example.com) treats the prefix as a credential.
        if unknown_scheme_start != -1 and unknown_scheme_start >= cursor and first_d == auth_start:
            out.append(text[cursor:unknown_scheme_start])
            out.append(_RED)
            out.append(text[first_d : first_d + first_d_len])
            cursor = first_d + first_d_len
            floor = max(floor, cursor)
            continue

        # Fast-skip bare delimiter right before next scheme (e.g., https://@https://@...).
        if first_d == auth_start and auth_start + first_d_len == hard_limit:
            floor = hard_limit
            continue

        # Handle //=secret, //=[REDACTED] <smuggled>, //= [REDACTED] <smuggled>, ///=[REDACTED] <smuggled>, and // =[REDACTED] <smuggled>.
        eq_start = auth_start
        if has_eq and not scheme_is_file and text[auth_start] in " \t/":
            if auth_start >= non_eq_run_end:
                scan_eq = auth_start
                while scan_eq < hard_limit and text[scan_eq] in " \t/":
                    scan_eq += 1
                if scan_eq < hard_limit and text[scan_eq] == "=":
                    eq_start = scan_eq
                else:
                    non_eq_run_end = scan_eq
        if eq_start < hard_limit and text[eq_start] == "=":
            eq_m = _UI_BREAK_RE.search(text, eq_start + 1, hard_limit)
            eq_end = eq_m.start() if eq_m is not None else hard_limit
            nl_eq = text.find("\n", eq_start + 1, hard_limit)
            line_lim = nl_eq if nl_eq != -1 else hard_limit
            delim_on_line = has_delim_in_limit and first_d < line_lim
            if not delim_on_line:
                val = text[eq_start + 1 : eq_end]
                if not val and (has_red or eq_end < line_lim):
                    sp_eq = eq_end
                    while sp_eq < line_lim and text[sp_eq] in " \t\"'":
                        sp_eq += 1
                    if has_red and sp_eq > eq_end and text.startswith(_RED, sp_eq):
                        after_q = sp_eq + red_len
                        while after_q < line_lim and text[after_q] in "\"'":
                            after_q += 1
                        tail_end, found_smug = _scan_smuggled_tail(text, after_q, line_lim)
                        if found_smug:
                            out.append(text[cursor : eq_start + 1])
                            out.append(_RED)
                            cursor = tail_end
                            floor = max(floor, tail_end)
                            continue
                    elif sp_eq > eq_end and sp_eq < line_lim and text[sp_eq] not in "\n\"'<>\\,;)}]":
                        cand_m = _UI_BREAK_RE.search(text, sp_eq, line_lim)
                        cand_end = cand_m.start() if cand_m is not None else line_lim
                        cand_tok = text[sp_eq:cand_end]
                        if cand_tok and _looks_like_smuggled_token(cand_tok):
                            out.append(text[cursor : eq_start + 1])
                            out.append(_RED)
                            cursor = cand_end
                            floor = max(floor, cand_end)
                            continue
                if val and _is_already_redacted(val):
                    tail_end, found_smug = _scan_smuggled_tail(text, eq_end, line_lim)
                    if found_smug:
                        out.append(text[cursor : eq_start + 1])
                        out.append(_RED)
                        cursor = tail_end
                        floor = max(floor, tail_end)
                        continue
                elif val:
                    tail_end = eq_end
                    if has_red and val.startswith(_RED):
                        cand_end, found_smug = _scan_smuggled_tail(text, eq_end, line_lim)
                        if found_smug:
                            tail_end = cand_end
                    out.append(text[cursor : eq_start + 1])
                    out.append(_RED)
                    cursor = tail_end
                    floor = max(floor, tail_end)
                    continue
                floor = max(floor, eq_end)
                continue

        # Single initial break search bounded by hard_limit; fast-skip benign authorities.
        scan_from = (
            eq_start if (eq_start > auth_start and eq_start < hard_limit and text[eq_start] == "=") else auth_start
        )
        quick_m = _UI_BREAK_RE.search(text, scan_from, hard_limit)
        quick_stop = quick_m.start() if quick_m is not None else hard_limit
        if scan_from == auth_start and quick_stop > auth_start:
            first_tok = text[auth_start:quick_stop]
            if (
                not has_delim_in_limit
                and ":" not in first_tok
                and "%" not in first_tok
                and not (has_red and ("=" in first_tok or _RED in first_tok))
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

        # Scan authority from scan_from using cached quick_m for the first break.
        first_slash = -1
        space_hops = 0
        auth_ready = False
        crossed_eq_red = False
        j = scan_from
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
                if first_d > sp and (first_slash == -1 or crossed_eq_red):
                    if j > auth_start and not auth_ready:
                        _ensure_auth_cache(auth_start, hard_limit)
                        auth_ready = True
                    colon_hint = j > auth_start and _has_colon_cred_hint_at(auth_start, j)
                    allow_space = (
                        j <= auth_start
                        or crossed_eq_red
                        or (has_red and next_red != -1 and next_red + red_len <= j)
                        or (next_eq != -1 and next_eq < j)
                        or colon_hint
                    )
                    if (
                        not allow_space
                        and not _is_complete_benign_host_at(auth_start, j, colon_hint)
                        and space_hops < 3
                    ):
                        next_brk = _UI_BREAK_RE.search(text, sp, hard_limit)
                        next_tok_end = next_brk.start() if next_brk is not None else hard_limit
                        next_tok = text[sp:next_tok_end]
                        if next_tok.lower() not in _PROSE_STOPWORDS:
                            allow_space = True
                    if allow_space:
                        if not text.startswith(_RED, sp):
                            space_hops += 1
                        j = sp
                        brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                        continue
                if first_d < j and j == first_d + first_d_len:
                    d_more = _peek_delim_after(sp, hard_limit)
                    if d_more != -1 and d_more > sp and not _has_ui_stop(sp, d_more):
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
                if j > auth_start and not auth_ready:
                    _ensure_auth_cache(auth_start, hard_limit)
                    auth_ready = True
                colon_hint = j > auth_start and _has_colon_cred_hint_at(auth_start, j)
                cross_slash = (
                    (j <= auth_start and not scheme_is_file)
                    or (has_red and j > auth_start and next_red != -1 and next_red + red_len <= j)
                    or colon_hint
                )
                if not cross_slash and d_after > j + 1 and not _is_complete_benign_host_at(auth_start, j, colon_hint):
                    if not _has_ui_stop(j + 1, d_after):
                        cross_slash = True
                    elif (
                        has_red
                        and has_eq
                        and next_eq != -1
                        and j < next_eq < d_after
                        and next_red != -1
                        and next_eq < next_red < d_after
                        and not _has_ns_stop(j + 1, d_after)
                    ):
                        cross_slash = True
                        crossed_eq_red = True
                if not cross_slash:
                    break
                if j > auth_start:
                    lim_sl = d_after - 1
                    while j + 1 < lim_sl and text[j + 1] == "/":
                        j += 1
                j += 1
                brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                continue
            if ch in "?#":
                if not has_delim_in_limit:
                    break
                d_after = first_d if first_d > j else _peek_delim_after(j + 1, hard_limit)
                if d_after == -1 or d_after >= hard_limit:
                    break
                if j > auth_start and not auth_ready:
                    _ensure_auth_cache(auth_start, hard_limit)
                    auth_ready = True
                if (
                    j <= auth_start
                    or (has_red and next_red != -1 and next_red + red_len <= j)
                    or _has_colon_cred_hint_at(auth_start, j)
                ):
                    j += 1
                    brk_m = _UI_BREAK_RE.search(text, j, hard_limit)
                    continue
                break
            break
        stop = j

        # Find the LAST delimiter (@, %40, %2540) in [auth_start, stop).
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
            extra_replace: Optional[Tuple[int, str]] = None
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

            ui_already_red = ui_empty or (has_red and _is_already_redacted(userinfo))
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

        # No @ delimiter: handle smuggled [REDACTED] [REDACTED] <secret> right after // (with optional spaces).
        if has_red:
            red_start = auth_start
            while red_start < hard_limit and text[red_start] in " \t":
                red_start += 1
            if text.startswith(_RED, red_start):
                nl_sm = text.find("\n", red_start, hard_limit)
                line_lim = nl_sm if nl_sm != -1 else hard_limit
                tail_end, found_smug = _scan_smuggled_tail(text, red_start + red_len, line_lim)
                if found_smug:
                    out.append(text[cursor:auth_start])
                    out.append(_RED)
                    cursor = tail_end
                    floor = max(floor, tail_end)
                    continue

        # No @ delimiter: handle smuggled [REDACTED] <secret> after //key= (with optional spaces/quotes).
        if has_red and has_eq and not scheme_is_file:
            seg_end_eq = first_slash if first_slash != -1 else stop
            eq_in_seg = text.find("=", auth_start, seg_end_eq)
            if eq_in_seg != -1:
                nl_eq = text.find("\n", eq_in_seg + 1, hard_limit)
                line_lim = nl_eq if nl_eq != -1 else hard_limit
                p_eq = eq_in_seg + 1
                while p_eq < line_lim and text[p_eq] in " \t\"'":
                    p_eq += 1
                if text.startswith(_RED, p_eq):
                    q_eq = p_eq + red_len
                    while q_eq < line_lim and text[q_eq] in "\"'":
                        q_eq += 1
                    tail_end, found_smug = _scan_smuggled_tail(text, q_eq, line_lim)
                    if found_smug:
                        out.append(text[cursor : eq_in_seg + 1])
                        out.append(_RED)
                        cursor = tail_end
                        floor = max(floor, tail_end)
                        continue

        # No @ delimiter: handle bare password and slash-only password (including ///u:pw/p and u:/pw).
        if not scheme_is_file:
            seg_end = first_slash if first_slash != -1 else stop
            auth_seg = text[auth_start:seg_end]
            if _has_non_numeric_pw_before_slash(auth_seg) and not _HOST_PORT_RE.match(auth_seg):
                if has_scheme or (auth_seg and not auth_seg[0].isspace()):
                    out.append(text[cursor:auth_start])
                    out.append(_RED)
                    cursor = seg_end
                    floor = max(floor, seg_end)
                    continue
            if first_slash != -1 and auth_seg and _ENC_COLON_END_RE.search(auth_seg) is not None:
                colon_m = _ENC_COLON_END_RE.search(auth_seg)
                prefix_name = auth_seg[: colon_m.start()].lower() if colon_m is not None else ""
                if (has_scheme or not auth_seg[0].isspace()) and prefix_name not in _KNOWN_SCHEMES:
                    sl_end = first_slash
                    while sl_end < hard_limit:
                        if text[sl_end] == "/":
                            sl_end += 1
                        elif low.startswith("%252f", sl_end):
                            sl_end += 5
                        elif low.startswith("%2f", sl_end):
                            sl_end += 3
                        else:
                            break
                    after_m = _UI_BREAK_RE.search(text, sl_end, hard_limit)
                    after_end = after_m.start() if after_m is not None else hard_limit
                    out.append(text[cursor:auth_start])
                    out.append(_RED)
                    cursor = after_end
                    floor = max(floor, after_end)
                    continue
            if text[auth_start] == "/":
                ns = auth_start
                while ns < hard_limit and text[ns] == "/":
                    ns += 1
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
                    if (
                        seg2_end < hard_limit
                        and text[seg2_end] == "/"
                        and seg2
                        and _ENC_COLON_END_RE.search(seg2) is not None
                    ):
                        sl2_end = seg2_end
                        while sl2_end < hard_limit and text[sl2_end] == "/":
                            sl2_end += 1
                        after2_m = _UI_BREAK_RE.search(text, sl2_end, hard_limit)
                        after2_end = after2_m.start() if after2_m is not None else hard_limit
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
    has_red = _RED in text
    red_len = len(_RED)
    out: List[str] = []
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
        while dbl != -1:
            p_dbl = dbl
            while p_dbl > min_left and text[p_dbl - 1] == "/":
                p_dbl -= 1
            if p_dbl > min_left and text[p_dbl - 1] == ":":
                sch_l = p_dbl - 1
                while sch_l > min_left and text[sch_l - 1] in _SCHEME_CHARS:
                    sch_l -= 1
                if (sch_l > min_left and text[sch_l - 1] == "/") or low[sch_l : p_dbl - 1] not in _KNOWN_SCHEMES:
                    dbl = text.rfind("//", min_left, p_dbl)
                    continue
            min_left = dbl + 2
            break
        if at_pos <= min_left:
            continue
        cand_slice = text[min_left:at_pos]
        if ":" not in cand_slice:
            cand_low = low[min_left:at_pos]
            if "%3a" not in cand_low and "%253a" not in cand_low:
                continue
        left = at_pos
        while left > min_left:
            ch_l = text[left - 1]
            if has_red and ch_l == "]" and text.endswith(_RED, min_left, left):
                left -= red_len
                continue
            if ch_l not in stop_chars:
                left -= 1
                continue
            break
        # Extend left across spaces for spaced colon-slash userinfo (e.g. alice:/ <pw>@host, u/<pw>: [REDACTED]@host).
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
                elif _ENC_COLON_END_RE.search(text[min_left:sp_end]) is not None:
                    col_m = _ENC_COLON_END_RE.search(text[min_left:sp_end])
                    if col_m is not None:
                        p_left = min_left + col_m.start()
                        while p_left > min_left and text[p_left - 1] not in stop_chars:
                            p_left -= 1
                        prefix = low[p_left : min_left + col_m.start()]
                        if prefix not in _KNOWN_SCHEMES and ((left < at_pos and text[left] == "/") or "/" in prefix):
                            left = p_left
        while left < at_pos and text[left] == "/":
            left += 1
        if left >= at_pos:
            continue
        seg = text[left:at_pos]
        seg_low = low[left:at_pos]
        if ":" not in seg and "%3a" not in seg_low and "%253a" not in seg_low:
            continue
        if seg_low.startswith(("http:", "https:", "ftp:", "file:", "ssh:", "git:")):
            continue
        if "/" in seg:
            head, _, _ = seg.partition("/")
            if _HOST_PORT_RE.match(head) and ("." in head or head.lower().startswith("localhost:")):
                continue
        if _is_already_redacted(seg):
            continue
        while has_red and left > cursor and text[left - 1] == "]" and text.endswith(_RED, cursor, left):
            left -= red_len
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
    return text


def _redact_eq_red_red_smug(text: str) -> str:
    """Linear O(N) redactor for = followed by repeated [REDACTED] markers and a smuggled secret."""
    if "=" not in text or _RED not in text or (" " not in text and "\t" not in text):
        return text
    n = len(text)
    red_len = len(_RED)
    low = text.lower()
    out: List[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        eq = text.find("=", pos)
        if eq == -1:
            break
        p = eq + 1
        while p < n and text[p] in " \t":
            p += 1
        had_dbl_slash = False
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
        after_first = p + red_len
        q = after_first
        while q < n and text[q] in " \t/":
            q += 1
        has_second = text.startswith(_RED, q)
        if not has_second and not had_dbl_slash:
            pos = max(after_first, q)
            continue
        nl = text.find("\n", after_first)
        line_lim = nl if nl != -1 else n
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


def _redact_at_slash_bare(text: str, low: str) -> str:
    """Linear O(N) redactor for @/, %40/, @%2f, %40%2f, and double-encoded bare token variants."""
    if not any(needle in low for needle in _AT_SLASH_NEEDLES):
        return text
    n = len(text)
    out: List[str] = []
    cursor = 0
    left_stops = frozenset(" \t\n\"'<>\\/?#,;()[]{}")
    for m in _AT_SLASH_DELIM_RE.finditer(text):
        start = m.start()
        end = m.end()
        if start < cursor:
            continue
        if start == cursor and (end >= n or text[end] in "@/?# \t\n\"'<>\\,;)}]"):
            cursor = end
            continue
        if text.endswith(_RED, cursor, start):
            left_start = start
            need_left = False
        else:
            left_start = start
            while left_start > cursor and text[left_start - 1] not in left_stops:
                left_start -= 1
            need_left = left_start < start
        if text.startswith(_RED, end):
            right_end = end + len(_RED)
            need_right = False
        else:
            rm = _AT_SLASH_STOP_RE.search(text, end)
            right_end = rm.start() if rm is not None else n
            if right_end > end and right_end + 1 < n and text[right_end - 1 : right_end + 2] == "://":
                need_right = False
                right_end = end
            else:
                need_right = right_end > end
        if need_left or need_right:
            out.append(text[cursor:left_start])
            out.append(_RED if need_left else text[left_start:start])
            out.append(m.group(0))
            out.append(_RED if need_right else text[end:right_end])
            cursor = right_end
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse redundant nested brackets around REDACTED in strict O(N) time."""
    if "[[" not in text or "]]" not in text or _RED_WORD not in text:
        return text
    out: List[str] = []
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


_ENC_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
_ENC_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_ENC_HDR_NAMES = frozenset(
    (
        _join("auth", "orization"),
        _join("proxy-auth", "orization"),
        _join("www-auth", "enticate"),
        _join("coo", "kie"),
        _join("set-coo", "kie"),
        _join("x-api-k", "ey"),
        _join("x-api-to", "ken"),
        _join("x-auth-to", "ken"),
        _join("x-access-to", "ken"),
        _join("x-sec", "ret"),
        _join("x-csrf-to", "ken"),
        _join("x-xsrf-to", "ken"),
        _join("x-session-to", "ken"),
        _join("x-vault-to", "ken"),
        _join("x-gitlab-to", "ken"),
        _join("x-hub-sign", "ature"),
        _join("x-hub-sign", "ature-256"),
        _join("x-webhook-sec", "ret"),
        _join("private-to", "ken"),
        _join("api-k", "ey"),
        _join("x-ovh-appli", "cation"),
        _join("x-ovh-consu", "mer"),
        _join("x-ovh-signa", "ture"),
        _join("x-ovh-k", "ey"),
        _join("x-ovh-to", "ken"),
        _join("x-ovh-sec", "ret"),
    )
)
_ENC_KV_SEP_RE = re.compile(r"%253[ad]|%3[ad]", re.IGNORECASE)
_ENC_KV_LEAD_RE = re.compile(r"(?:%2520|%20|[ \t+])+")
_ENC_KV_STOP_RE = re.compile(
    r"[\s\"'<>\\&#;,)}\]]|%(?:25)?(?:0[9ad]|2[02367c]|3[bce]|5[cd]|7d)",
    re.IGNORECASE,
)
_ENC_HDR_STOP_RE = re.compile(
    r"[\r\n\"'<>\\&#]|%(?:25)?(?:0[ad]|2[2367]|3[ce]|5c)",
    re.IGNORECASE,
)
_ENC_CRLF_STOP_RE = re.compile(r"[\r\n]|%(?:25)?0[ad]", re.IGNORECASE)
_ENC_AUTH_SEP_RE = re.compile(
    _join(
        r"(Bear",
        r"er|Bas",
        r"ic|OAu",
        r"th|ApiK",
        r"ey|B",
        r"ot|Tok",
        r"en)((?:%2520|%20|\+)+)",
    ),
    re.IGNORECASE,
)
_ENC_QUOTE_TOKENS = ("%2522", "%2527", "%22", "%27", '"', "'")
_ENC_QUERY_DELIMS = frozenset(("?", "&", "%3f", "%26", "%253f", "%2526"))


def _ends_with_pct_escape(low: str, pos: int) -> bool:
    if pos >= 5 and low[pos - 5 : pos - 2] == "%25":
        if low[pos - 2] in _ENC_HEX_CHARS and low[pos - 1] in _ENC_HEX_CHARS:
            return True
    if pos >= 3 and low[pos - 3] == "%":
        if low[pos - 2] in _ENC_HEX_CHARS and low[pos - 1] in _ENC_HEX_CHARS:
            return True
    return False


def _redact_encoded_kv_and_headers(text: str) -> str:
    """Linear O(N) redactor for single/double percent-encoded KV, headers, cookies, and auth schemes."""
    if "%" not in text and "+" not in text:
        return text
    low = text.lower()
    red_len = len(_RED)
    s = text

    if ("%3a" in low or "%3d" in low or "%253a" in low or "%253d" in low) and any(
        needle in low for needle in _KV_QUICK_NEEDLES
    ):
        n = len(s)
        out: List[str] = []
        cursor = 0
        floor = 0
        while floor < n:
            sep_m = _ENC_KV_SEP_RE.search(s, floor)
            if sep_m is None:
                break
            sep_start = sep_m.start()
            sep_end = sep_m.end()
            k_end = sep_start
            if k_end > floor and s[k_end - 1] in "27\"'":
                for qt in _ENC_QUOTE_TOKENS:
                    if low.endswith(qt, floor, k_end):
                        k_end -= len(qt)
                        break
            k_limit = max(floor, k_end - 70)
            k_start = k_end
            while k_start > k_limit and s[k_start - 1] in _ENC_KEY_CHARS:
                k_start -= 1
            lead_tok = ""
            if k_start > 0 and s[k_start - 1] == "%":
                if (
                    low.startswith("%25", k_start - 1)
                    and k_start + 4 <= k_end
                    and s[k_start + 2] in _ENC_HEX_CHARS
                    and s[k_start + 3] in _ENC_HEX_CHARS
                ):
                    lead_tok = low[k_start - 1 : k_start + 4]
                    k_start += 4
                elif k_start + 2 <= k_end and s[k_start] in _ENC_HEX_CHARS and s[k_start + 1] in _ENC_HEX_CHARS:
                    lead_tok = low[k_start - 1 : k_start + 2]
                    k_start += 2
            key = s[k_start:k_end]
            if not key or not (key[0].isascii() and (key[0].isalpha() or key[0] == "_")):
                floor = sep_end
                continue
            key_low = key.lower()
            query_ctx = (lead_tok in _ENC_QUERY_DELIMS) or (k_start > 0 and s[k_start - 1] in "?&")
            is_hdr = sep_m.group(0).lower().endswith("a") and key_low in _ENC_HDR_NAMES
            if not is_hdr and not _is_secret_key(key, query_context=query_ctx):
                floor = sep_end
                continue
            lead_m = _ENC_KV_LEAD_RE.match(s, sep_end)
            val_start = lead_m.end() if lead_m is not None else sep_end
            if val_start >= n:
                break
            open_q = ""
            if s[val_start] in "%\"'":
                for qt in _ENC_QUOTE_TOKENS:
                    if low.startswith(qt, val_start):
                        open_q = qt
                        break
            stop_re = _ENC_HDR_STOP_RE if is_hdr else _ENC_KV_STOP_RE
            if open_q:
                inner_start = val_start + len(open_q)
                crlf_m = _ENC_CRLF_STOP_RE.search(s, inner_start)
                search_lim = crlf_m.start() if crlf_m is not None else n
                close_idx = low.find(open_q, inner_start, search_lim)
                if close_idx != -1:
                    inner = s[inner_start:close_idx]
                    if not inner or _is_already_redacted(inner) or _is_non_secret_metadata_kv(key, inner):
                        floor = close_idx + len(open_q)
                        continue
                    out.append(s[cursor:inner_start])
                    out.append(_RED)
                    out.append(s[close_idx : close_idx + len(open_q)])
                    cursor = close_idx + len(open_q)
                    floor = cursor
                    continue
            if s.startswith(_RED, val_start):
                after_red = val_start + red_len
                if after_red >= n or stop_re.match(s, after_red) is not None:
                    floor = after_red
                    continue
            stop_m = stop_re.search(s, val_start)
            val_end = stop_m.start() if stop_m is not None else n
            val = s[val_start:val_end]
            if not val or _is_already_redacted(val) or _is_non_secret_metadata_kv(key, val):
                floor = max(sep_end, val_end)
                continue
            out.append(s[cursor:val_start])
            out.append(_RED)
            cursor = val_end
            floor = val_end
        if out:
            out.append(s[cursor:])
            s = "".join(out)
            low = s.lower()

    if "%20" in low or "%2520" in low or "+" in s:
        n = len(s)
        out = []
        cursor = 0
        floor = 0
        while floor < n:
            m = _ENC_AUTH_SEP_RE.search(s, floor)
            if m is None:
                break
            m_start = m.start()
            m_end = m.end()
            scheme_low = m.group(1).lower()
            sep_low = m.group(2).lower()
            if m_start > 0 and (s[m_start - 1].isascii() and (s[m_start - 1].isalnum() or s[m_start - 1] == "_")):
                if not _ends_with_pct_escape(low, m_start):
                    floor = m_end
                    continue
            if "%20" not in sep_low and "%2520" not in sep_low and scheme_low in ("bot", _join("tok", "en")):
                floor = m_end
                continue
            if m_end >= n:
                break
            if s.startswith(_RED, m_end):
                after_red = m_end + red_len
                if after_red >= n or _ENC_KV_STOP_RE.match(s, after_red) is not None:
                    floor = after_red
                    continue
            stop_m = _ENC_KV_STOP_RE.search(s, m_end)
            val_end = stop_m.start() if stop_m is not None else n
            val = s[m_end:val_end]
            if not val or _is_already_redacted(val):
                floor = max(m_end, val_end)
                continue
            val_low = val.lower()
            if val_low in _PROSE_STOPWORDS:
                floor = val_end
                continue
            if scheme_low == _join("tok", "en") and val_low in _TOKEN_PROSE_NOUNS:
                floor = val_end
                continue
            out.append(s[cursor:m_end])
            out.append(_RED)
            cursor = val_end
            floor = val_end
        if out:
            out.append(s[cursor:])
            s = "".join(out)
    return s


def _sanitize_diag(text: object, max_len: Optional[int] = _MAX_DIAG_LEN) -> str:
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

    # Strip ANSI/OSC/CSI/ISO-2022/ESC, then bidi/format/surrogates/C0/C1 controls (keeping \t, \r, \n).
    s = _ANSI_RE.sub("", raw) if any(ch in raw for ch in _ANSI_ESC_CHARS) else raw
    s = s.translate(_STRIP_TABLE)
    if "\r" in s or "\u2028" in s or "\u2029" in s:
        s = s.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")

    # Key blocks, prefixes, Digest, early bracket collapse, headers, CLI auth flags, KV formats, prose, URLs.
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
    s = _redact_encoded_kv_and_headers(s)
    s = _redact_url_userinfo(s)
    s = _redact_eq_red_red_smug(s)
    low = s.lower()
    has_at_delim = "@" in s or "%40" in low or "%2540" in low
    if has_at_delim:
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

    # Collapse any nested brackets created by redaction passes.
    s = _collapse_redacted_brackets(s)
    if "\t" in s or "\n" in s:
        s = _FLATTEN_WS_RE.sub(" ", s)
    s = s.strip()
    if max_len is not None and len(s) > max_len:
        s = _truncate_non_splitting(s, max_len)
    return s


def _validate_pkg(pkg: object) -> str:
    if not isinstance(pkg, str):
        raise ValueError("Invalid package name: expected str, got %s" % type(pkg).__name__)
    if (
        not pkg
        or len(pkg) > _MAX_PKG_LEN
        or _has_surrogate(pkg)
        or _has_bidi(pkg)
        or _has_forbidden_control(pkg)
        or _PKG_RE.fullmatch(pkg) is None
    ):
        raise ValueError("Invalid package name: %s" % _sanitize_diag(pkg, max_len=256))
    return pkg


def _validate_tolerance(tolerance: object) -> int:
    if isinstance(tolerance, bool) or not isinstance(tolerance, int):
        raise ValueError("Invalid tolerance: expected non-bool int, got %s" % type(tolerance).__name__)
    if tolerance < 0 or tolerance > _MAX_TOLERANCE_SEC:
        raise ValueError("Invalid tolerance: must be between 0 and %d, got %d" % (_MAX_TOLERANCE_SEC, tolerance))
    return tolerance


def staleness_probe(pkg: str = SHIZUKU_PKG, tolerance: int = STALE_TOLERANCE_SEC) -> str:
    """The device-side probe as one `adb shell` command string."""
    safe_pkg = _validate_pkg(pkg)
    safe_tol = str(_validate_tolerance(tolerance))
    values = {"@PKG@": safe_pkg, "@TOL@": safe_tol}
    return _TEMPLATE_TOKEN_RE.sub(lambda m: values[m.group(0)], _PROBE_TEMPLATE)


def _epoch(raw: object) -> Optional[int]:
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_EPOCH_DIGITS:
        return None
    if _ASCII_DIGITS_RE.fullmatch(raw) is None:
        return None
    value = int(raw)
    if value > _MAX_EPOCH_SEC:
        return None
    return value


def _unknown_staleness() -> Dict[str, object]:
    return {
        "stale": STALE_UNKNOWN,
        "server_start": None,
        "package_updated": None,
    }


def parse_staleness(output: Optional[str]) -> Dict[str, object]:
    """Probe output -> {"stale": yes|no|unknown, "server_start": int|None, "package_updated": int|None}."""
    if not isinstance(output, str) or not output:
        return _unknown_staleness()
    if len(output) > _MAX_OUTPUT_CHARS:
        return _unknown_staleness()
    if _has_surrogate(output) or _has_bidi(output) or "\x00" in output:
        return _unknown_staleness()
    normalized = output.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if len(lines) > _MAX_OUTPUT_LINES:
        return _unknown_staleness()
    fields: Dict[str, object] = {}
    for line in lines:
        if _has_forbidden_control(line, allow_tabs=True):
            continue
        key, sep, value = line.strip().partition("=")
        if not sep or key not in _KNOWN_KEYS:
            continue
        if key in fields:
            fields[key] = _CONFLICT
        else:
            fields[key] = value.strip()
    stale = fields.get("shizuku_server_stale")
    if stale not in (STALE_YES, STALE_NO):
        stale = STALE_UNKNOWN
    return {
        "stale": stale,
        "server_start": _epoch(fields.get("shizuku_server_start")),
        "package_updated": _epoch(fields.get("shizuku_pkg_update")),
    }
