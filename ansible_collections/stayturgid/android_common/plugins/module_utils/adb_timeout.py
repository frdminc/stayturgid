# -*- coding: utf-8 -*-
"""Command execution with systemic timeout support for stayturgid.android_common modules."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import math
import os
import re

# Default timeout durations in seconds
DEFAULT_FAST_TIMEOUT = 30  # Fast queries: adb devices, adb connect, adb shell getprop, pm list, settings
DEFAULT_SLOW_TIMEOUT = 180  # Slow transfers/installs: adb push, adb install, gh release download, apksigner sign
MAX_TIMEOUT_SECONDS = 86400 * 365
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_ERROR_BYTES = 65536
_TRUNCATION_SUFFIX = "...[truncated]"
_REDACTED = "[REDACTED]"
_REDACTED_LEN = len(_REDACTED)

_CACHED_TIMEOUT_BIN = None


def _join(*parts):
    return "".join(parts)


# Reject NUL, C0/C1 controls, line/paragraph separators, bidi/format chars, and lone surrogates.
_UNSAFE_ARG_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_OSC_DCS_RE = re.compile(r"(?:\x1b\]|\x9d|\x1b[P_^X]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?")
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_FE_ESC_RE = re.compile(r"\x1b(?:\$?[()*+\-./][0-~]|\$[@AB]|%[@G]|[@-Z\\^_])")
_CTRL_BIDI_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BE",
        r"GIN [A-Z0-9 ]{0,40}(?:PRI",
        r"VATE K",
        r"EY|ENC",
        r"RYPTED PRI",
        r"VATE K",
        r"EY|PGP PRI",
        r"VATE K",
        r"EY BLOCK)-{5}",
    )
)
_PEM_END_RE = re.compile(
    _join(
        r"-{5}E",
        r"ND [A-Z0-9 ]{0,40}(?:PRI",
        r"VATE K",
        r"EY|ENC",
        r"RYPTED PRI",
        r"VATE K",
        r"EY|PGP PRI",
        r"VATE K",
        r"EY BLOCK)-{5}",
    )
)
_PEM_HEADER_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,31}:[^\n]*$")
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{1,}$")
_B64_LONG_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")

_PPK_HEADER_RE = re.compile(_join(r"(?i)PuT", r"TY-User-Key-File-\d+\s*:"))
_PPK_START_FIELD_RE = re.compile(
    _join(
        r"(?i)^[ \t]*(?:PuT",
        r"TY-User-Key-File-\d+|Public-Lines|Pri",
        r"vate-Lines|Key-Derivation|Argon2-Salt)[ \t]*:",
    )
)
_PPK_FIELD_RE = re.compile(
    _join(
        r"(?i)^[ \t]*(?:Encryption|Comment|Key-Derivation|Argon2-(?:Memory|Passes|Parallelism|Salt)|",
        r"Public-Lines|Pri",
        r"vate-Lines|Pri",
        r"vate-(?:MAC|Hash))[ \t]*:",
    )
)
_PPK_COUNT_FIELD_RE = re.compile(_join(r"(?i)^[ \t]*(?:Public-Lines|Pri", r"vate-Lines)[ \t]*:[ \t]*(\d+)"))
_PPK_MAC_FIELD_RE = re.compile(_join(r"(?i)^[ \t]*Pri", r"vate-(?:MAC|Hash)[ \t]*:"))
_PPK_MAC_INLINE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(Pri",
        r"vate-(?:MAC|Hash)[ \t]*:[ \t]*)(?!\[REDACTED\](?:$|[\s,;]))\S+",
    )
)

# Exclude '=' from the lookbehind so assignments like key=MII... are matched.
# Include 48-byte (64-char base64) Ed25519/X25519 PKCS#8 keys prefixed with MC4CAQAw.
_DER_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:(?:MII|MIG|MC4)[A-Za-z0-9+/]{77,}|MC4CAQAw[A-Za-z0-9+/]{48,})={0,2}(?![A-Za-z0-9+/])"
)

_TOKEN_GUARDED_PATTERNS = (
    # age secret key
    (
        (_join("age", "-sec", "ret-", "key-1"),),
        True,
        re.compile(_join(r"(?i)(?<![A-Za-z0-9])AGE", r"-SEC", r"RET-", r"KEY-1[0-9A-Za-z]{20,}")),
    ),
    # Slack bot/user/app tokens
    (
        (_join("x", "ox"), _join("xa", "pp-")),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9])(?:x", r"ox[abpors]|xa", r"pp)-[A-Za-z0-9-]{10,}")),
    ),
    # Slack webhooks (standard, short segment, and GovCloud)
    (
        (_join("ho", "oks.sl", "ack"),),
        True,
        re.compile(
            _join(
                r"(?i)(?:https?://)?ho",
                r"oks\.slack(?:-gov)?\.com/ser",
                r"vices/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){1,3}(?:\?[^\s\"'<>)\]]*)?",
            )
        ),
    ),
    # Discord webhooks (absolute and relative paths)
    (
        (_join("web", "hooks/"),),
        True,
        re.compile(
            _join(
                r"(?i)(?<![A-Za-z0-9_])(?:(?:https?://)?(?:(?:ptb|canary)\.)?dis",
                r"cord(?:app)?\.com)?(?:/?api)?(?:/v\d+)?/?web",
                r"hooks/\d+/[A-Za-z0-9._-]*[A-Za-z0-9_-]",
            )
        ),
    ),
    # GitHub tokens (classic and fine-grained)
    (
        (
            _join("gh", "p_"),
            _join("gh", "o_"),
            _join("gh", "u_"),
            _join("gh", "s_"),
            _join("gh", "r_"),
            _join("git", "hub_pat_"),
        ),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_])(?:gh", r"[pousr]_[A-Za-z0-9_]{16,}|git", r"hub_pat_[A-Za-z0-9_]{20,})")),
    ),
    # AWS access key IDs
    (
        (
            _join("A", "KIA"),
            _join("A", "SIA"),
            _join("A", "GPK"),
            _join("A", "IDA"),
            _join("A", "IPA"),
            _join("A", "KPA"),
            _join("A", "NPA"),
            _join("A", "NVA"),
            _join("A", "PKA"),
            _join("A", "ROA"),
            _join("A", "SCA"),
        ),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9])A(?:K",
                r"IA|S",
                r"IA|GPK|IDA|IPA|KPA|NPA|NVA|PKA|ROA|SCA)[0-9A-Z]{16}(?![A-Za-z0-9])",
            )
        ),
    ),
    # OpenAI API keys (legacy and project/service-account/admin prefixes)
    (
        (_join("s", "k-"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_])s", r"k-[A-Za-z0-9_-]{16,}")),
    ),
    # Google API keys
    (
        (_join("AI", "za"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_])AI", r"za[0-9A-Za-z_-]{30,}")),
    ),
    # GitLab personal access tokens
    (
        (_join("gl", "pat-"),),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9_])gl",
                r"pat-(?:[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)*|[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)+)",
            )
        ),
    ),
    # Hugging Face access tokens
    (
        (_join("h", "f_"),),
        False,
        re.compile(_join(r"(?<![A-Za-z0-9_])h", r"f_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])")),
    ),
    # JSON Web Tokens (JWT / JWE)
    (
        (_join("ey", "J"),),
        False,
        re.compile(
            _join(
                r"(?<![A-Za-z0-9_-])ey",
                r"J[A-Za-z0-9_-]{3,}={0,2}\.[A-Za-z0-9_-]{3,}={0,2}(?:\.[A-Za-z0-9_-]+={0,2}){0,3}(?![A-Za-z0-9_-])",
            )
        ),
    ),
)

_PPK_MARKERS = (
    _join("put", "ty-user-key-file-"),
    _join("public", "-lines"),
    _join("pri", "vate-lines"),
    _join("key-der", "ivation"),
    _join("argon2-", "salt"),
    _join("pri", "vate-mac"),
    _join("pri", "vate-hash"),
)
_DER_MARKERS = ("mii", "mig", "mc4")
_HEADER_MARKERS = (
    _join("auth", "orization"),
    _join("coo", "kie"),
    _join("x-auth-to", "ken"),
    _join("x-api-k", "ey"),
    _join("x-api-to", "ken"),
    _join("x-access-to", "ken"),
    _join("x-session-to", "ken"),
    _join("x-sec", "ret-key"),
    _join("x-csrf-to", "ken"),
    _join("x-xsrf-to", "ken"),
    _join("x-github-to", "ken"),
    _join("x-vault-to", "ken"),
    _join("x-amz-sec", "urity-token"),
    _join("x-goog-api-k", "ey"),
    _join("api-k", "ey"),
    _join("pri", "vate-token"),
    _join("job-to", "ken"),
    _join("deploy-to", "ken"),
    _join("ocp-apim-sub", "scription-key"),
    _join("x-o", "vh-"),
)
_HEADER_NOCOLON_MARKERS = (
    _join("x-auth-to", "ken"),
    _join("x-api-k", "ey"),
    _join("x-o", "vh-"),
)
_PROSE_TOK_MARKERS = (
    _join("to", "k", "en"),
    _join("pa", "ss", "wo", "rd"),
    _join("pa", "ss", "wd"),
    _join("pa", "ss", "phr", "ase"),
    _join("se", "cr", "et"),
)
_PROSE_VERB_MARKERS = (
    "with",
    "using",
    "got",
    "sent",
    "passed",
    "supplied",
    "invalid",
    "bad",
    "rejected",
    "revoked",
    "malformed",
    "unexpected",
)
_SECRET_KEY_SUBSTRINGS = (
    _join("pa", "ss"),
    _join("p", "w"),
    _join("se", "cr"),
    _join("to", "k"),
    _join("be", "ar"),
    _join("cre", "d"),
    _join("au", "th"),
    _join("co", "ok"),
    _join("ke", "y"),
    _join("i", "d"),
    _join("o", "vh"),
    _join("sig", "nat"),
)
_C1_CTRL_CHARS = ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")

_DIGEST_AUTH_HEADER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:Proxy-)?Auth",
        r"orization[ \t]*:[ \t]*)(Di",
        r"gest[ \t]+)(?!\[REDACTED\](?:$|[\s,;\]\)]))",
        r"(?:(?!(?:\\r\\n|\\n))[^\r\n\]])+",
    )
)
_DIGEST_START_RE = re.compile(_join(r"(?i)(?<![A-Za-z0-9_-])Di", r"gest[ \t:]+"))
_DIGEST_PARAM_RE = re.compile(r"(?i)\b(?:username|realm|nonce|cnonce|opaque|response|uri|nc|qop|algorithm)[ \t]*=")
_DIGEST_STOP_RE = re.compile(r"(?:\\r\\n|\\n|\])")
_HEADER_WITH_SEP_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:",
        r"(?:Proxy-)?Auth",
        r"orization|Set-Coo",
        r"kie|Coo",
        r"kie|X-Auth-To",
        r"ken|X-API-K",
        r"ey|X-Api-To",
        r"ken|X-Access-To",
        r"ken|X-Session-To",
        r"ken|X-Sec",
        r"ret-Key|X-Csrf-To",
        r"ken|X-Xsrf-To",
        r"ken|X-GitHub-To",
        r"ken|X-Vault-To",
        r"ken|X-AMZ-Sec",
        r"urity-Token|X-Goog-Api-K",
        r"ey|Api-K",
        r"ey|Pri",
        r"vate-Token|Job-To",
        r"ken|Deploy-To",
        r"ken|Ocp-Apim-Sub",
        r"scription-Key|X-OVH-(?:App",
        r"lication|Con",
        r"sumer|Sig",
        r"nature|To",
        r"ken|Key))",
        r"[ \t]*[:=][ \t]*)",
        r"((?:(?!(?:\\r\\n|\\n))[^\r\n])+)",
    )
)
_HEADER_NOCOLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:",
        r"X-Auth-To",
        r"ken|X-API-K",
        r"ey|X-OVH-(?:App",
        r"lication|Con",
        r"sumer|Sig",
        r"nature|To",
        r"ken|Key))",
        r"[ \t]+)(?!\[REDACTED\](?:$|[\s,;\]\)]))([^\s,;\]\)\"'<>\\]+)",
    )
)

_URL_SCHEME_PREFIX_RE = re.compile(r"(?i)^(?:https?|ftps?|ssh|git(?:\+ssh)?|file|s3|ws|wss)://")

_PROSE_VAL_PART = r"(?:[^\s\"'<>)\],;\\\[]|\[REDACTED\]|\[(?!REDACTED\]))+"
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(Bea",
        r"rer[ \t]+(?:to",
        r"ken[ \t]+)?)",
        r"([\"']?)(",
        _PROSE_VAL_PART,
        r")\2",
    )
)
_PROSE_NON_SECRET_WORDS = frozenset(
    (
        "is",
        "was",
        "are",
        "were",
        "not",
        "missing",
        "expired",
        "invalid",
        "required",
        "failed",
        "error",
        "empty",
        "none",
        "null",
        "for",
        "from",
        "to",
        "in",
        "of",
        "on",
        "at",
        "by",
        "and",
        "or",
        "but",
        "set",
        "unset",
        "found",
        "rejected",
        "revoked",
        "provided",
        "present",
        "absent",
        "denied",
        "needed",
        "configured",
        "file",
        "path",
        "name",
        "type",
        "count",
        "length",
    )
)
_KV_BENIGN_FOLLOW_WORDS = _PROSE_NON_SECRET_WORDS | frozenset(
    (
        "ok",
        "end",
        "done",
        "next",
        "err",
        "true",
        "false",
        "yes",
        "no",
        "nil",
        "retry",
        "valid",
        "still",
        "also",
        "then",
        "when",
        "while",
        "after",
        "before",
        "has",
        "have",
        "had",
        "can",
        "may",
        "must",
        "will",
        "should",
        "could",
        "would",
        "used",
        "seen",
        "left",
        "kept",
        "here",
        "there",
    )
)
_PROSE_TOK_COPULA_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        r"(?:(?:api|auth|access|refresh|session|csrf|xsrf|bea",
        r"rer|git",
        r"hub|git",
        r"lab|sl",
        r"ack|vau",
        r"lt|pri",
        r"vate|sec",
        r"ret)[ \t]+)?",
        r"(?:to",
        r"ken|pass",
        r"word|pass",
        r"wd|pass",
        r"phrase|sec",
        r"ret)[ \t]+(?:is|was)[ \t]+)",
        r"([\"']?)(",
        _PROSE_VAL_PART,
        r")\2",
    )
)
_PROSE_TOK_VERB_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        r"(?:with|using|got|sent|passed|supplied|invalid|bad|rejected|revoked|malformed|unexpected)[ \t]+",
        r"(?:(?:an?|the)[ \t]+)?",
        r"(?:(?:api|auth|access|refresh|session|bea",
        r"rer|pri",
        r"vate|sec",
        r"ret)[ \t]+)?",
        r"(?:to",
        r"ken|pass",
        r"word|pass",
        r"wd|pass",
        r"phrase|sec",
        r"ret)[ \t]+)",
        r"([\"']?)(",
        _PROSE_VAL_PART,
        r")\2",
    )
)

_UI_STOP_CHARS = frozenset(" \t\r\n<>\"'`{}|^()\\[")
_UI_AUTH_END_CHARS = frozenset(" \t\r\n<>\"'`{}|^()[]/?#")
_UI_AUTH_END_RE = re.compile(r"[ \t\r\n<>\"'`{}|^()\[\]/?#]")
_SLASH_PATH_STOP_RE = re.compile(r"[ \t\r\n<>\"'`{}|^()\\\[?#]")
_ENC_SLASH_RE = re.compile(r"(?i)%2(?:52)?f")
_CLI_U_MATCH_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:-u[ \t]*|--user(?:[ \t]*=[ \t]*|[ \t]+))(?=['\"]|[^ \t\r\n:]*:|[^ \t\r\n]+[ \t]+:)"
)
_TRAIL_PUNCT_CHARS = ".,;?!"
_KV_STOP_CHARS = frozenset(" \t\r\n,;}\"]'\\")
_KV_STOP_RE = re.compile(r"[ \t\r\n,;}\"'\]\\]")
_KV_QUERY_STOP_CHARS = _KV_STOP_CHARS | frozenset("&#)>")
_KV_QUERY_STOP_RE = re.compile(r"[ \t\r\n,;}\"'\]\\&#)>]")
_KV_RED_END_CHARS = _KV_STOP_CHARS | frozenset(_TRAIL_PUNCT_CHARS) | frozenset("&?#)>")
_KV_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_.-]*)(?:\\*[\"'])?[ \t]*[:=]")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SPLIT_RE = re.compile(r"[_.\-]+")

_SECRET_KEY_TOKENS = frozenset(
    (
        _join("pa", "ss", "wo", "rd"),
        _join("pa", "ss", "wd"),
        _join("pa", "ss", "phr", "ase"),
        _join("pa", "ss"),
        _join("p", "wd"),
        _join("p", "w"),
        _join("se", "cr", "et"),
        _join("to", "k", "en"),
        _join("to", "k", "ens"),
        _join("be", "ar", "er"),
        _join("cre", "den", "tial"),
        _join("cre", "den", "tials"),
        _join("au", "thor", "ization"),
        _join("co", "ok", "ie"),
        _join("co", "ok", "ies"),
        _join("ap", "i", "ke", "y"),
        _join("ap", "i", "to", "ken"),
        _join("au", "th", "ke", "y"),
        _join("au", "th", "to", "ken"),
        _join("acc", "ess", "ke", "y"),
        _join("acc", "ess", "to", "ken"),
        _join("ref", "resh", "to", "ken"),
        _join("pri", "vate", "ke", "y"),
        _join("sig", "ning", "ke", "y"),
        _join("cli", "ent", "se", "cret"),
        _join("ses", "sion", "id"),
        _join("ses", "sion", "to", "ken"),
        _join("cs", "rf", "to", "ken"),
        _join("xs", "rf", "to", "ken"),
        _join("au", "th", "tok"),
    )
)
_SECRET_KEY_FULL = frozenset(
    (
        _join("aw", "s_se", "cr", "et_acc", "ess_ke", "y"),
        _join("aw", "s_ses", "sion_to", "ken"),
        _join("g", "h_to", "ken"),
        _join("git", "hub_to", "ken"),
        _join("git", "lab_to", "ken"),
        _join("sla", "ck_to", "ken"),
        _join("dis", "cord_to", "ken"),
        _join("x_au", "th_to", "ken"),
        _join("x_ap", "i_ke", "y"),
        _join("ov", "h_con", "sumer_k", "ey"),
        _join("con", "sumer", "key"),
        _join("con", "sumer", "_key"),
        _join("ov", "h_app", "lication_k", "ey"),
        _join("ov", "h_app", "_k", "ey"),
        _join("app", "lication", "key"),
        _join("app", "lication", "_key"),
        _join("x_o", "vh_con", "sumer"),
        _join("x_o", "vh_app", "lication"),
        _join("x_o", "vh_sig", "nature"),
        _join("ov", "h_con", "sumer"),
        _join("ov", "h_app", "lication"),
        _join("ov", "h_sig", "nature"),
        _join("x_am", "z_sig", "nature"),
    )
)
_NON_SECRET_KEYS = frozenset(
    (
        _join("max_to", "k", "ens"),
        _join("prompt_to", "k", "ens"),
        _join("completion_to", "k", "ens"),
        _join("input_to", "k", "ens"),
        _join("output_to", "k", "ens"),
        _join("total_to", "k", "ens"),
        _join("to", "k", "en_count"),
        _join("to", "k", "en_limit"),
        _join("to", "k", "en_ttl"),
        _join("to", "k", "en_expiry"),
        _join("to", "k", "en_type"),
    )
)
_SECRET_KEY_PAIR_SUFFIXES = (
    (_join("a", "pi"), _join("k", "ey")),
    (_join("au", "th"), _join("k", "ey")),
    (_join("acc", "ess"), _join("k", "ey")),
    (_join("pri", "vate"), _join("k", "ey")),
    (_join("sig", "ning"), _join("k", "ey")),
    (_join("se", "cret"), _join("k", "ey")),
    (_join("enc", "ryption"), _join("k", "ey")),
    (_join("con", "sumer"), _join("k", "ey")),
    (_join("app", "lication"), _join("k", "ey")),
    (_join("cli", "ent"), _join("se", "cret")),
    (_join("ses", "sion"), _join("id")),
    (_join("se", "cret"), _join("id")),
)

_AT_SEPS = ("@", "%40", "%2540")
_AT_SEP_LENS = (1, 3, 5)
_EQ_DBL_SLASH_RED_RE = re.compile(r"(://=|//=|=//)\[REDACTED\]")
_ENC_KV_SEP_RE = re.compile(r"(?i)%(?:25)?3[ad]")
_ENC_DELIM_RAW_KV_RE = re.compile(
    r"(?i)%(?:25)?(?:0[9ad]|2[023678cf]|3[abcdef]|5[bcd]|7[bd])([A-Za-z_][A-Za-z0-9_.-]*)(?:\\*[\"'])?[ \t]*([:=])"
)
_ENC_BEARER_SEP_RE = re.compile(_join(r"(?i)bea", r"rer(?:%(?:25)?20|\+)(?:to", r"ken(?:%(?:25)?20|\+))?"))
_ENC_HEADER_KEYS = frozenset(
    (
        _join("auth", "orization"),
        _join("proxy-auth", "orization"),
        _join("set-coo", "kie"),
        _join("coo", "kie"),
        _join("x-auth-to", "ken"),
        _join("x-api-k", "ey"),
        _join("x-api-to", "ken"),
        _join("x-access-to", "ken"),
        _join("x-session-to", "ken"),
        _join("x-sec", "ret-key"),
        _join("x-csrf-to", "ken"),
        _join("x-xsrf-to", "ken"),
        _join("x-github-to", "ken"),
        _join("x-vault-to", "ken"),
        _join("x-amz-sec", "urity-token"),
        _join("x-goog-api-k", "ey"),
        _join("api-k", "ey"),
        _join("pri", "vate-token"),
        _join("job-to", "ken"),
        _join("deploy-to", "ken"),
        _join("ocp-apim-sub", "scription-key"),
        _join("x-o", "vh-application"),
        _join("x-o", "vh-consumer"),
        _join("x-o", "vh-signature"),
        _join("x-o", "vh-token"),
        _join("x-o", "vh-key"),
    )
)
_ENC1_DELIMS = frozenset(
    (
        "%09",
        "%0a",
        "%0d",
        "%20",
        "%22",
        "%23",
        "%26",
        "%27",
        "%28",
        "%2c",
        "%2f",
        "%3a",
        "%3b",
        "%3c",
        "%3d",
        "%3e",
        "%3f",
        "%5b",
        "%5c",
        "%5d",
        "%7b",
        "%7d",
    )
)
_ENC2_DELIMS = frozenset("%25" + d[1:] for d in _ENC1_DELIMS)
_ENC1_SP_TOKENS = frozenset(("%20",))
_ENC2_SP_TOKENS = frozenset(("%2520",))
_ENC1_QUOTE_TOKENS = frozenset(("%22", "%27"))
_ENC2_QUOTE_TOKENS = frozenset(("%2522", "%2527"))
_ENC1_KV_STOPS = frozenset(
    ("%09", "%0a", "%0d", "%20", "%22", "%23", "%26", "%27", "%29", "%2c", "%3b", "%3e", "%5c", "%5d", "%7d")
)
_ENC2_KV_STOPS = frozenset("%25" + s[1:] for s in _ENC1_KV_STOPS)
_ENC1_HDR_STOPS = frozenset(("%0a", "%0d", "%23", "%26", "%29", "%3e", "%5c", "%5d", "%7d"))
_ENC2_HDR_STOPS = frozenset("%25" + s[1:] for s in _ENC1_HDR_STOPS)
_ENC_HDR_RAW_STOPS = frozenset("\r\n\"'\\&#)>]")
_ENC_KV_RAW_STOPS = frozenset(" \t\r\n,;}\"'\\&#)>]")
_ENC1_NL_TOKENS = frozenset(("%0a", "%0d"))
_ENC2_NL_TOKENS = frozenset(("%250a", "%250d"))
_ENC_RED_TOKEN = "%5bredacted%5d"
_ENC_RED_TOKEN_LEN = len(_ENC_RED_TOKEN)
_ENC2_RED_TOKEN = "%255bredacted%255d"
_ENC2_RED_TOKEN_LEN = len(_ENC2_RED_TOKEN)


def _to_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _strip_trail_punct(value):
    end = len(value)
    while end > 0 and value[end - 1] in _TRAIL_PUNCT_CHARS:
        end -= 1
    if end == 0:
        return value, ""
    return value[:end], value[end:]


def _is_valid_bin_path(path):
    if not isinstance(path, str) or not path or not path.strip():
        return False
    if path.startswith("-") or not os.path.isabs(path):
        return False
    return _UNSAFE_ARG_RE.search(path) is None


def _validate_timeout(timeout):
    if isinstance(timeout, bool):
        raise ValueError("timeout must be a positive finite number, not bool")
    if not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be an int or float, got %s" % type(timeout).__name__)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number, got %r" % (timeout,))
    if timeout > MAX_TIMEOUT_SECONDS:
        raise ValueError("timeout exceeds maximum of %ds: %r" % (MAX_TIMEOUT_SECONDS, timeout))
    return int(math.ceil(timeout))


def _validate_cmd(cmd):
    if isinstance(cmd, (str, bytes, bytearray)):
        raise TypeError("cmd must be a sequence of strings, not %s" % type(cmd).__name__)
    if not isinstance(cmd, (list, tuple)):
        try:
            items = list(cmd)
        except TypeError:
            raise TypeError("cmd must be a sequence of strings, got %s" % type(cmd).__name__)
    else:
        items = list(cmd)

    if not items:
        raise ValueError("cmd must be a non-empty sequence of strings")

    for idx, arg in enumerate(items):
        if not isinstance(arg, str):
            raise TypeError("cmd[%d] must be a str, got %s" % (idx, type(arg).__name__))
        if _UNSAFE_ARG_RE.search(arg) is not None:
            raise ValueError("cmd[%d] contains forbidden control, bidi, or surrogate characters" % idx)
        if idx == 0:
            if not arg or not arg.strip():
                raise ValueError("cmd[0] must be a non-empty executable name or path")
            if arg.startswith("-"):
                raise ValueError("cmd[0] must not start with '-'")
    return items


def _validate_what(what):
    if not isinstance(what, str) or not what.strip():
        raise ValueError("what must be a non-empty string")
    if _UNSAFE_ARG_RE.search(what) is not None:
        raise ValueError("what contains forbidden control, bidi, or surrogate characters")
    return what


def _truncate_utf8(text, max_bytes, suffix=_TRUNCATION_SUFFIX):
    if max_bytes <= 0:
        return ""
    clean = _SURROGATE_RE.sub("", _to_text(text))
    raw = clean.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return clean

    suffix_bytes = suffix.encode("utf-8", errors="replace")
    if len(suffix_bytes) >= max_bytes:
        cut = max_bytes
        while cut > 0 and (raw[cut] & 0xC0) == 0x80:
            cut -= 1
        return raw[:cut].decode("utf-8", errors="replace")

    budget = max_bytes - len(suffix_bytes)
    cut = budget
    while cut > 0 and (raw[cut] & 0xC0) == 0x80:
        cut -= 1

    prefix = raw[:cut].decode("utf-8", errors="replace")
    # Never split a [REDACTED] token across a truncation boundary.
    last_open = prefix.rfind("[")
    if last_open != -1 and "]" not in prefix[last_open:]:
        tail = prefix[last_open:]
        if _REDACTED.startswith(tail):
            prefix = prefix[:last_open]
    return prefix + suffix


def _redact_pem_blocks(text):
    if "-----" not in text:
        return text
    lines = text.splitlines(keepends=True)
    out = []
    in_pem = False
    for line in lines:
        stripped = line.rstrip("\n")
        if in_pem:
            end_match = _PEM_END_RE.search(stripped)
            if end_match is not None:
                after = stripped[end_match.end() :]
                newline = "\n" if line.endswith("\n") else ""
                if after:
                    out.append(after + newline)
                elif newline:
                    out.append(newline)
                in_pem = False
                continue
            begin_match = _PEM_BEGIN_RE.search(stripped)
            if begin_match is not None:
                continue
            if not stripped or _PEM_HEADER_LINE_RE.match(stripped) or _B64_LINE_RE.match(stripped):
                continue
            in_pem = False
            out.append(line)
            continue

        begin_match = _PEM_BEGIN_RE.search(stripped)
        if begin_match is None:
            out.append(line)
            continue
        before = stripped[: begin_match.start()]
        after_hdr = stripped[begin_match.end() :]
        end_match = _PEM_END_RE.search(after_hdr)
        newline = "\n" if line.endswith("\n") else ""
        if end_match is not None:
            after = after_hdr[end_match.end() :]
            out.append(before + _REDACTED + after + newline)
        else:
            out.append(before + _REDACTED + newline)
            in_pem = True
    return "".join(out)


def _redact_ppk_blocks(text):
    lines = text.splitlines(keepends=True)
    out = []
    in_ppk = False
    remaining_lines = 0
    saw_private = False
    for line in lines:
        stripped = line.rstrip("\n")
        newline = "\n" if line.endswith("\n") else ""
        if in_ppk:
            if _PPK_MAC_FIELD_RE.match(stripped):
                in_ppk = False
                remaining_lines = 0
                saw_private = False
                continue
            if remaining_lines > 0:
                remaining_lines -= 1
                continue
            count_match = _PPK_COUNT_FIELD_RE.match(stripped)
            if count_match is not None:
                remaining_lines = int(count_match.group(1))
                if "private" in stripped.lower():
                    saw_private = True
                continue
            if _PPK_FIELD_RE.match(stripped):
                continue
            if saw_private and _B64_LONG_LINE_RE.match(stripped):
                continue
            in_ppk = False
            saw_private = False
            out.append(line)
            continue

        hdr_match = _PPK_HEADER_RE.search(stripped)
        if hdr_match is not None:
            before = stripped[: hdr_match.start()]
            out.append(before + _REDACTED + newline)
            in_ppk = True
            remaining_lines = 0
            saw_private = False
            continue

        if _PPK_START_FIELD_RE.match(stripped):
            count_match = _PPK_COUNT_FIELD_RE.match(stripped)
            if count_match is not None:
                remaining_lines = int(count_match.group(1))
                saw_private = "private" in stripped.lower()
            out.append(_REDACTED + newline)
            in_ppk = True
            continue

        if _PPK_MAC_FIELD_RE.match(stripped):
            after = stripped.split(":", 1)[1].strip()
            if after and after != _REDACTED:
                prefix = stripped.split(":", 1)[0] + ": "
                out.append(prefix + _REDACTED + newline)
            else:
                out.append(line)
            continue

        low_stripped = stripped.lower()
        if "mac" in low_stripped or "hash" in low_stripped:
            out.append(_PPK_MAC_INLINE_RE.sub(r"\1" + _REDACTED, line))
        else:
            out.append(line)
    return "".join(out)


def _redact_digest_standalone(text):
    if "digest" not in text.lower() or "=" not in text:
        return text
    lines = text.splitlines(keepends=True)
    out = []
    for line in lines:
        if "digest" not in line.lower() or "=" not in line:
            out.append(line)
            continue
        if _DIGEST_PARAM_RE.search(line) is None:
            out.append(line)
            continue
        # Single left-to-right scan per line so repeated "Digest " without params stays O(N).
        parts = []
        cursor = 0
        pos = 0
        n = len(line)
        while pos < n:
            m = _DIGEST_START_RE.search(line, pos)
            if m is None:
                break
            stop_m = _DIGEST_STOP_RE.search(line, m.end())
            seg_end = stop_m.start() if stop_m is not None else n
            if seg_end > m.end() and _DIGEST_PARAM_RE.search(line, m.end(), seg_end) is not None:
                parts.append(line[cursor : m.start()])
                parts.append(_REDACTED)
                cursor = seg_end
                pos = seg_end
            else:
                pos = seg_end if seg_end > m.end() else m.end()
        if parts:
            parts.append(line[cursor:])
            out.append("".join(parts))
        else:
            out.append(line)
    return "".join(out)


def _header_with_sep_replace(match):
    prefix, val = match.group(1), match.group(2)
    trimmed = val.strip()
    if not trimmed or trimmed == _REDACTED:
        return match.group(0)
    return prefix + _REDACTED


def _redact_digest_and_headers(text, lower=None):
    low = lower if lower is not None else text.lower()
    changed = False
    if "digest" in low and _join("auth", "orization") in low:
        updated = _DIGEST_AUTH_HEADER_RE.sub(r"\1" + _REDACTED, text)
        if updated != text:
            text = updated
            changed = True
    if "digest" in low and "=" in text:
        updated = _redact_digest_standalone(text)
        if updated != text:
            text = updated
            changed = True
    if (":" in text or "=" in text) and any(m in low for m in _HEADER_MARKERS):
        updated = _HEADER_WITH_SEP_RE.sub(_header_with_sep_replace, text)
        if updated != text:
            text = updated
            changed = True
    if changed:
        low = text.lower()
    if any(m in low for m in _HEADER_NOCOLON_MARKERS):
        text = _HEADER_NOCOLON_RE.sub(r"\1" + _REDACTED, text)
    return text


def _scan_cli_u_value(text, start):
    n = len(text)
    if start >= n or text[start] in "\r\n":
        return None
    if text[start] in ("'", '"'):
        quote = text[start]
        i = start + 1
        while i < n and text[i] not in "\r\n":
            ch = text[i]
            if quote == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if quote == "'" and text[i : i + 4] == "'\\''":
                i += 4
                continue
            if ch == quote:
                inner = text[start + 1 : i]
                # Support split quoted identity and credential pair after flag
                if i + 1 < n and text[i + 1] == ":":
                    j = i + 2
                    if j < n and text[j] in ("'", '"'):
                        q2 = text[j]
                        k = j + 1
                        while k < n and text[k] not in "\r\n":
                            if q2 == '"' and text[k] == "\\" and k + 1 < n:
                                k += 2
                                continue
                            if q2 == "'" and text[k : k + 4] == "'\\''":
                                k += 4
                                continue
                            if text[k] == q2:
                                if quote == q2:
                                    return start + 1, k, quote
                                return start, k + 1, ""
                            k += 1
                        return start, n, ""
                    while j < n and text[j] not in " \t\r\n,;])\"'":
                        j += 1
                    return start, j, ""
                if ":" in inner and not _URL_SCHEME_PREFIX_RE.match(inner):
                    if inner == _REDACTED:
                        return None
                    return start + 1, i, quote
                return None
            i += 1
        inner = text[start + 1 : i]
        if ":" in inner and inner != _REDACTED and not _URL_SCHEME_PREFIX_RE.match(inner):
            return start + 1, i, quote
        return None

    if text[start : start + _REDACTED_LEN] == _REDACTED:
        red_end = start + _REDACTED_LEN
        if red_end == n or text[red_end] in " \t\r\n,;])\"'":
            return None

    i = start
    while i < n:
        ch = text[i]
        if ch == "[" and text[i : i + _REDACTED_LEN] == _REDACTED:
            i += _REDACTED_LEN
            continue
        if ch in " \t\r\n,;])":
            break
        if ch in ("'", '"'):
            if i > start and text[i - 1] == ":":
                q2 = ch
                k = i + 1
                while k < n and text[k] not in "\r\n":
                    if q2 == '"' and text[k] == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if q2 == "'" and text[k : k + 4] == "'\\''":
                        k += 4
                        continue
                    if text[k] == q2:
                        return start, k + 1, ""
                    k += 1
                return start, k, ""
            break
        i += 1
    token = text[start:i]
    if token == _REDACTED or ("://" in token and _URL_SCHEME_PREFIX_RE.match(token)):
        return None
    if ":" in token:
        trimmed, _trail = _strip_trail_punct(token)
        return start, start + len(trimmed), ""
    # Handle spaced flag pair without touching Android `--user 0` or `git push -u origin`.
    if token and not token.isdigit():
        j = i
        while j < n and text[j] in " \t":
            j += 1
        if j < n and text[j] == ":":
            j += 1
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] not in "\r\n,;])":
                if text[j] in ("'", '"') and j + 1 < n:
                    q2 = text[j]
                    k = j + 1
                    while k < n and text[k] not in "\r\n":
                        if q2 == '"' and text[k] == "\\" and k + 1 < n:
                            k += 2
                            continue
                        if q2 == "'" and text[k : k + 4] == "'\\''":
                            k += 4
                            continue
                        if text[k] == q2:
                            return start, k + 1, ""
                        k += 1
                    return start, k, ""
                k = j
                while k < n and text[k] not in " \t\r\n,;])\"'":
                    k += 1
                trimmed, _trail = _strip_trail_punct(text[start:k])
                return start, start + len(trimmed), ""
    return None


def _redact_cli_u(text):
    if ":" not in text or ("-u" not in text and "--user" not in text):
        return text
    out = []
    cursor = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _CLI_U_MATCH_RE.search(text, pos)
        if match is None:
            break
        val_start = match.end()
        # Preserve `git push -u origin main` unless value has a colon pair.
        span = _scan_cli_u_value(text, val_start)
        if span is None:
            pos = val_start
            continue
        rep_start, rep_end, _quote = span
        if text[rep_start:rep_end] == _REDACTED:
            pos = rep_end
            continue
        out.append(text[cursor:rep_start])
        out.append(_REDACTED)
        cursor = rep_end
        pos = rep_end
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _ends_with_scheme(text, idx, floor):
    if idx - floor < 3:
        return 0
    last = text[idx - 1]
    if last == "/":
        return 3 if text[idx - 3 : idx] == "://" else 0
    if last in "fF":
        if idx - floor >= 9 and text[idx - 9 : idx].lower() == "%3a%2f%2f":
            return 9
        if idx - floor >= 15 and text[idx - 15 : idx].lower() == "%253a%252f%252f":
            return 15
    return 0


def _ends_with_double_slash(text, idx, floor):
    if idx - 2 >= floor and text[idx - 2 : idx] == "//":
        return True
    return False


def _is_host_preserved(host):
    if not host or host == _REDACTED or "." in host or ":" in host or "/" in host:
        return True
    ch0 = host[0]
    if ch0 == "%":
        p3 = host[:3].lower()
        if p3 == "%2f" or p3 == "%3a":
            return True
        if p3 == "%25":
            p5 = host[:5].lower()
            if p5 == "%252f" or p5 == "%253a":
                return True
    if ch0 in "lL" and host.lower() == "localhost":
        return True
    return False


def _is_red_slash_bridge_ok(text, start, end):
    if text.find("://", start, end) != -1:
        return False
    if _SLASH_PATH_STOP_RE.search(text, start, end) is None:
        return True
    saw_non_red = False
    i = start
    while i < end:
        while i < end and text[i] in " \t/":
            i += 1
        if i >= end:
            break
        j = i
        while j < end:
            ch = text[j]
            if ch == "[" and j + _REDACTED_LEN <= end and text[j : j + _REDACTED_LEN] == _REDACTED:
                j += _REDACTED_LEN
                continue
            if ch in " \t/":
                break
            if ch in _UI_STOP_CHARS or ch in "?#":
                return False
            j += 1
        tok = text[i:j]
        if _REDACTED not in tok:
            if saw_non_red or "=" in tok or tok.startswith("-") or "." in tok or tok.lower() == "localhost":
                return False
            saw_non_red = True
        i = j
    return True


def _find_slash_userinfo_colon_start(text, before_slash, floor, has_pct):
    """Walk back across slash-separated segments to detect bare `u:pw/x@host`."""
    seg_end = before_slash
    while seg_end > floor:
        seg_start = seg_end
        while seg_start > floor:
            cch = text[seg_start - 1]
            if cch in _UI_STOP_CHARS or cch in "/?#=&":
                break
            if (
                has_pct
                and cch in "fF"
                and seg_start - floor >= 9
                and (text[seg_start - 3] == "%" or text[seg_start - 5] == "%")
                and _ends_with_scheme(text, seg_start, floor) > 0
            ):
                break
            seg_start -= 1
        if seg_start == seg_end:
            return -1
        seg = text[seg_start:seg_end]
        colon_idx = seg.find(":")
        colon_len = 1
        if colon_idx == -1 and has_pct and "%" in seg:
            seg_low = seg.lower()
            colon_idx = seg_low.find("%3a")
            colon_len = 3
            if colon_idx == -1:
                colon_idx = seg_low.find("%253a")
                colon_len = 5
        if colon_idx != -1:
            left = seg[:colon_idx]
            right = seg[colon_idx + colon_len :]
            if not right:
                return -1
            if "." in left or (left and left[0] in "lL" and left.lower() == "localhost"):
                return -1
            at_bound = (
                seg_start == floor
                or text[seg_start - 1] in _UI_STOP_CHARS
                or text[seg_start - 1] in "=&"
                or _ends_with_scheme(text, seg_start, floor) > 0
                or _ends_with_double_slash(text, seg_start, floor)
                or (text[seg_start - 1] == "/" and (seg_start - 1 == floor or text[seg_start - 2] in " \t\r\n=\"'([<&"))
            )
            return seg_start if at_bound else -1
        if seg_start > floor and text[seg_start - 1] == "/":
            if _ends_with_scheme(text, seg_start, floor) > 0 or _ends_with_double_slash(text, seg_start, floor):
                return -1
            seg_end = seg_start - 1
            continue
        return -1
    return -1


def _redact_url_userinfo(text):
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text

    n = len(text)
    has_pct = "%" in text
    has_red = _REDACTED in text
    next_at = text.find("@", 0)
    next_enc1 = text.find("%40", 0) if has_pct else -1
    next_enc2 = text.find("%2540", 0) if has_pct else -1

    edits = []
    floor = 0
    search_from = 0
    cached_auth_end = -1
    cached_enc_slash = -1

    while True:
        if not has_pct:
            if next_at == -1:
                break
            best_pos = next_at
            best_kind = 0
        else:
            best_pos = -1
            best_kind = -1
            if next_at != -1:
                best_pos = next_at
                best_kind = 0
            if next_enc1 != -1 and (best_pos == -1 or next_enc1 < best_pos):
                best_pos = next_enc1
                best_kind = 1
            if next_enc2 != -1 and (best_pos == -1 or next_enc2 < best_pos):
                best_pos = next_enc2
                best_kind = 2
            if best_pos == -1:
                break

        sep_len = _AT_SEP_LENS[best_kind]
        at_pos = best_pos
        search_from = at_pos + sep_len

        # Collapse multiple '@' signs within the same URL authority to the final separator.
        if search_from >= cached_auth_end:
            if search_from < n and text[search_from] in _UI_AUTH_END_CHARS:
                cached_auth_end = search_from
            else:
                end_m = _UI_AUTH_END_RE.search(text, search_from)
                cached_auth_end = end_m.start() if end_m is not None else n
        auth_end = cached_auth_end
        if best_kind == 0:
            next_at = text.find("@", search_from)
            if next_at != -1 and next_at < auth_end:
                last_at = text.rfind("@", search_from, auth_end)
                if last_at != -1:
                    at_pos = last_at
                    search_from = at_pos + 1
                    next_at = text.find("@", search_from)
        else:
            enc_sep = _AT_SEPS[best_kind]
            if search_from >= auth_end:
                seg_end = auth_end
            else:
                if cached_enc_slash < search_from:
                    slash_m = _ENC_SLASH_RE.search(text, search_from, auth_end)
                    cached_enc_slash = slash_m.start() if slash_m is not None else auth_end
                seg_end = cached_enc_slash if cached_enc_slash < auth_end else auth_end
            if best_kind == 1:
                next_enc1 = text.find("%40", search_from)
                next_same = next_enc1
            else:
                next_enc2 = text.find("%2540", search_from)
                next_same = next_enc2
            if next_same != -1 and next_same < seg_end:
                last_enc = text.rfind(enc_sep, search_from, seg_end)
                if last_enc != -1:
                    at_pos = last_enc
                    search_from = at_pos + sep_len
                    if best_kind == 1:
                        next_enc1 = text.find("%40", search_from)
                    else:
                        next_enc2 = text.find("%2540", search_from)

        # Refresh cached separator indices lazily past search_from.
        if has_pct:
            if next_at != -1 and next_at < search_from:
                next_at = text.find("@", search_from)
            if next_enc1 != -1 and next_enc1 < search_from:
                next_enc1 = text.find("%40", search_from)
            if next_enc2 != -1 and next_enc2 < search_from:
                next_enc2 = text.find("%2540", search_from)

        # Skip contiguous '[' runs when walking backwards from the separator.
        ui_start = at_pos
        while ui_start > floor:
            ch = text[ui_start - 1]
            if ch in _UI_STOP_CHARS or ch in "/?#":
                if (
                    ch == "["
                    and has_red
                    and ui_start - 1 + _REDACTED_LEN <= at_pos
                    and text[ui_start - 1 : ui_start - 1 + _REDACTED_LEN] == _REDACTED
                ):
                    ui_start -= 1
                    continue
                break
            if (
                has_pct
                and ch in "fF"
                and ui_start - floor >= 9
                and (text[ui_start - 3] == "%" or text[ui_start - 5] == "%")
                and _ends_with_scheme(text, ui_start, floor) > 0
            ):
                break
            ui_start -= 1

        avail = ui_start - floor
        is_scheme = avail >= 3 and _ends_with_scheme(text, ui_start, floor) > 0
        is_dbl_slash = (not is_scheme) and avail >= 2 and text[ui_start - 2 : ui_start] == "//"
        # Handle slash(es) and whitespace right after `[REDACTED]`/`=[REDACTED]`/`://`/`//`
        # or `:` inside userinfo (`https://[REDACTED]/a/b@h`, `=//[REDACTED] [REDACTED] s@h`, `user:/pw@h`).
        sp_extended = False
        orig_ui_start = ui_start
        if not is_scheme and ui_start > floor and text[ui_start - 1] in "/ \t":
            while ui_start > floor:
                prev_ui_start = ui_start
                if text[ui_start - 1] == "/":
                    before_slash = ui_start - 1
                    found_red_root = -1
                    if has_red:
                        checked_up_to = ui_start
                        red_pos = text.rfind(_REDACTED, floor, ui_start)
                        while red_pos != -1:
                            seg_check_start = red_pos + _REDACTED_LEN
                            if not _is_red_slash_bridge_ok(text, seg_check_start, checked_up_to):
                                break
                            if red_pos > floor and text[red_pos - 1] == "=":
                                cand = red_pos - 1
                                if _ends_with_scheme(text, cand, floor) > 0 or _ends_with_double_slash(
                                    text, cand, floor
                                ):
                                    found_red_root = cand
                                    break
                            elif (
                                (red_pos == floor and (red_pos == 0 or text[red_pos - 1] != "@"))
                                or text[red_pos - 1] in _UI_STOP_CHARS
                                or _ends_with_scheme(text, red_pos, floor) > 0
                                or _ends_with_double_slash(text, red_pos, floor)
                            ):
                                found_red_root = red_pos
                                break
                            checked_up_to = red_pos
                            red_pos = text.rfind(_REDACTED, floor, red_pos)
                    if found_red_root != -1:
                        ui_start = found_red_root
                        if _ends_with_scheme(text, ui_start, floor) > 0 or _ends_with_double_slash(
                            text, ui_start, floor
                        ):
                            break
                    elif before_slash > floor and text[before_slash - 1] == ":":
                        colon_walk = before_slash - 1
                        while colon_walk > floor:
                            cch = text[colon_walk - 1]
                            if cch in _UI_STOP_CHARS or cch in "/?#":
                                break
                            colon_walk -= 1
                        ui_start = colon_walk
                    elif before_slash > floor:
                        colon_start = _find_slash_userinfo_colon_start(text, before_slash, floor, has_pct)
                        if colon_start != -1:
                            ui_start = colon_start

                if ui_start > floor + 1 and text[ui_start - 1] in " \t":
                    sp_left = ui_start
                    while sp_left > floor and text[sp_left - 1] in " \t":
                        sp_left -= 1
                    if sp_left > floor and (
                        _ends_with_scheme(text, sp_left, floor) or _ends_with_double_slash(text, sp_left, floor)
                    ):
                        ui_start = sp_left
                        sp_extended = True
                    elif sp_left > floor:
                        walk = sp_left
                        saw_non_red = False
                        while walk > floor:
                            tok_end = walk
                            tok_start = tok_end
                            while tok_start > floor:
                                pch = text[tok_start - 1]
                                if pch == "[":
                                    if (
                                        tok_start - 1 + _REDACTED_LEN <= tok_end
                                        and text[tok_start - 1 : tok_start - 1 + _REDACTED_LEN] == _REDACTED
                                    ):
                                        tok_start -= 1
                                        continue
                                    break
                                if pch in _UI_STOP_CHARS or pch in "/?#":
                                    break
                                tok_start -= 1
                            tok = text[tok_start:tok_end]
                            sp_before = tok_start
                            while sp_before > floor and text[sp_before - 1] in " \t":
                                sp_before -= 1
                            is_red_tok = tok == "=" or (has_red and _REDACTED in tok)
                            if sp_before > floor and (
                                _ends_with_scheme(text, sp_before, floor)
                                or _ends_with_double_slash(text, sp_before, floor)
                            ):
                                if (
                                    tok == ""
                                    or is_red_tok
                                    or (
                                        not saw_non_red
                                        and "." not in tok
                                        and tok.lower() != "localhost"
                                        and tok_start < tok_end
                                    )
                                ):
                                    ui_start = sp_before
                                    sp_extended = True
                                break
                            if is_red_tok:
                                walk = sp_before
                                continue
                            if not saw_non_red and tok and "." not in tok and tok.lower() != "localhost":
                                saw_non_red = True
                                walk = sp_before
                                continue
                            break

                if ui_start == prev_ui_start:
                    break

        ui = text[ui_start:at_pos]
        after_at = at_pos + sep_len
        followed_by_slash = False
        if after_at < n:
            ch_after = text[after_at]
            if ch_after == "/":
                followed_by_slash = True
            elif has_pct and ch_after == "%":
                p3 = text[after_at : after_at + 3].lower()
                if p3 == "%2f" or (p3 == "%25" and text[after_at : after_at + 5].lower() == "%252f"):
                    followed_by_slash = True

        if ui_start != orig_ui_start:
            is_scheme = _ends_with_scheme(text, ui_start, floor) > 0
            is_dbl_slash = False if is_scheme else _ends_with_double_slash(text, ui_start, floor)
        is_single_slash = (not is_scheme) and (not is_dbl_slash) and ui_start > floor and text[ui_start - 1] == "/"
        if ":" in ui:
            has_colon = True
        elif has_pct and "%" in ui:
            ui_lower = ui.lower()
            has_colon = "%3a" in ui_lower or "%253a" in ui_lower
        else:
            has_colon = False
        smuggled_prefix = has_red and ui.startswith(_REDACTED) and ui != _REDACTED

        should_redact = False
        if ui:
            if smuggled_prefix:
                should_redact = True
            elif ui == _REDACTED:
                should_redact = False
            elif sp_extended or is_scheme or is_dbl_slash:
                should_redact = True
            elif is_single_slash:
                # Only treat bare `/pw@host` as userinfo when preceded by a boundary char,
                # or bare `u/pw@host/path` when `u` is a plain identifier at a boundary.
                slash_pos = ui_start - 1
                at_boundary = slash_pos == floor or text[slash_pos - 1] in " \t\r\n=\"'([<"
                if has_colon or followed_by_slash or at_boundary:
                    should_redact = True
                elif slash_pos > floor:
                    prev_start = slash_pos
                    while prev_start > floor:
                        pch = text[prev_start - 1]
                        if pch in _UI_STOP_CHARS or pch in "/?#=&":
                            break
                        prev_start -= 1
                    if prev_start < slash_pos and (prev_start == floor or text[prev_start - 1] in " \t\r\n=\"'([<&"):
                        prev_seg = text[prev_start:slash_pos]
                        prev_low = prev_seg.lower() if (has_pct or prev_seg[0] in "lL") else prev_seg
                        has_prev_colon = ":" in prev_seg or (has_pct and ("%3a" in prev_low or "%253a" in prev_low))
                        if "." not in prev_seg and not has_prev_colon and prev_low != "localhost":
                            has_path_after = auth_end < n and text[auth_end] == "/"
                            if not has_path_after and has_pct and after_at < auth_end:
                                if cached_enc_slash < after_at:
                                    slash_m = _ENC_SLASH_RE.search(text, after_at, auth_end)
                                    cached_enc_slash = slash_m.start() if slash_m is not None else auth_end
                                has_path_after = cached_enc_slash < auth_end
                            if has_path_after:
                                ui_start = prev_start
                                should_redact = True
            elif has_colon or followed_by_slash:
                should_redact = True

        if should_redact:
            edits.append((ui_start, at_pos, _REDACTED))
        if should_redact or ui == _REDACTED:
            # Handle `[REDACTED]@tok` where `tok` is not a host/domain/localhost
            # (both bare and scheme/`//`-prefixed forms such as `https://[REDACTED]@<S>/p`).
            tok_limit = n
            if next_at != -1 and next_at < tok_limit:
                tok_limit = next_at
            if next_enc1 != -1 and next_enc1 < tok_limit:
                tok_limit = next_enc1
            if next_enc2 != -1 and next_enc2 < tok_limit:
                tok_limit = next_enc2
            if auth_end < tok_limit:
                tok_limit = auth_end
            if (is_scheme or is_dbl_slash) and has_pct and after_at < auth_end:
                if cached_enc_slash < after_at:
                    slash_m = _ENC_SLASH_RE.search(text, after_at, auth_end)
                    cached_enc_slash = slash_m.start() if slash_m is not None else auth_end
                if cached_enc_slash < tok_limit:
                    tok_limit = cached_enc_slash
            tok_end = after_at
            while tok_end < tok_limit and text[tok_end] not in _UI_STOP_CHARS and text[tok_end] not in ",;":
                tok_end += 1
            raw_host = text[after_at:tok_end]
            if raw_host and raw_host[-1] in _TRAIL_PUNCT_CHARS:
                bare_host, _trail = _strip_trail_punct(raw_host)
            else:
                bare_host = raw_host
            if bare_host and not _is_host_preserved(bare_host):
                edits.append((after_at, after_at + len(bare_host), _REDACTED))
                floor = after_at + len(bare_host)
                continue

        floor = search_from

    if not edits:
        return text

    out = []
    cursor = 0
    for start, end, rep in edits:
        if start < cursor:
            continue
        out.append(text[cursor:start])
        out.append(rep)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def _is_secret_key(key):
    if len(key) < 2:
        return False
    lower = key.lower().strip("-_.")
    if not lower or not any(sub in lower for sub in _SECRET_KEY_SUBSTRINGS):
        return False
    if lower in _NON_SECRET_KEYS:
        return False
    if lower in _SECRET_KEY_TOKENS or lower in _SECRET_KEY_FULL:
        return True
    normalized = lower.replace("-", "_").replace(".", "_")
    if normalized in _NON_SECRET_KEYS:
        return False
    if normalized in _SECRET_KEY_TOKENS or normalized in _SECRET_KEY_FULL:
        return True

    expanded = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()
    parts = [p for p in _KEY_SPLIT_RE.split(expanded) if p]
    if not parts:
        return False
    for part in parts:
        if part in _SECRET_KEY_TOKENS:
            return True
    if len(parts) >= 2:
        last_two = (parts[-2], parts[-1])
        if last_two in _SECRET_KEY_PAIR_SUFFIXES:
            return True
    return False


def _count_backslashes_before(text, idx):
    count = 0
    while idx - 1 - count >= 0 and text[idx - 1 - count] == "\\":
        count += 1
    return count


def _scan_smuggled_follow_end(text, red_end):
    n = len(text)
    if red_end >= n or text[red_end] not in " \t":
        return red_end
    scan_end = red_end
    p = red_end
    while p < n and text[p] in " \t":
        tok_start = p
        while tok_start < n and text[tok_start] in " \t":
            tok_start += 1
        if tok_start >= n or text[tok_start] in "\r\n":
            break
        tok_end = tok_start
        while tok_end < n:
            if text[tok_end] == "[" and text[tok_end : tok_end + _REDACTED_LEN] == _REDACTED:
                tok_end += _REDACTED_LEN
                continue
            if text[tok_end] in _KV_STOP_CHARS or text[tok_end] == "&":
                break
            tok_end += 1
        if tok_end == tok_start:
            break
        raw_next = text[tok_start:tok_end]
        q_pos = raw_next.find("?")
        eq_raw = raw_next.find("=")
        if q_pos > 0 and eq_raw > q_pos:
            raw_next = raw_next[:q_pos]
        next_trimmed, _next_trail = _strip_trail_punct(raw_next)
        if not next_trimmed:
            break
        if next_trimmed == _REDACTED:
            scan_end = tok_start + len(next_trimmed)
            p = scan_end
            continue
        next_low = next_trimmed.lower()
        has_at = "@" in next_trimmed or "%40" in next_low or "%2540" in next_low
        if not has_at:
            if next_trimmed.startswith("-") or next_trimmed.startswith("/"):
                break
            if "://" in next_trimmed and _URL_SCHEME_PREFIX_RE.match(next_trimmed):
                break
            if next_trimmed.endswith(":"):
                break
            eq_pos = next_trimmed.find("=")
            if eq_pos > 0 and next_trimmed[eq_pos + 1 :].strip("="):
                break
            if next_low in _KV_BENIGN_FOLLOW_WORDS:
                break
        scan_end = tok_start + len(next_trimmed)
        p = scan_end
    return scan_end


def _redact_kv_assignments(text, lower=None):
    if ":" not in text and "=" not in text:
        return text
    low = lower if lower is not None else text.lower()
    if not any(sub in low for sub in _SECRET_KEY_SUBSTRINGS):
        return text

    n = len(text)
    has_red = _REDACTED in text
    out = []
    cursor = 0
    pos = 0
    key_cache = {}

    while pos < n:
        match = _KV_KEY_RE.search(text, pos)
        if match is None:
            break
        key = match.group(1)
        is_secret = key_cache.get(key)
        if is_secret is None:
            is_secret = _is_secret_key(key)
            key_cache[key] = is_secret
        if not is_secret:
            pos = match.end()
            continue

        val_start = match.end()
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        if val_start >= n or text[val_start] in "\r\n":
            pos = val_start
            continue

        # Detect escaped quotes like \"key\":\"value\" or \\"key\\":\\"value\\".
        key_start = match.start(1)
        key_bs = 0
        if key_start > 0 and text[key_start - 1] in ("'", '"'):
            key_bs = _count_backslashes_before(text, key_start - 1)

        val_bs = 0
        scan = val_start
        while scan < n and text[scan] == "\\":
            scan += 1
            val_bs += 1

        if scan < n and text[scan] in ("'", '"'):
            quote = text[scan]
            bs_count = val_bs if val_bs > 0 else key_bs
            inner_start = scan + 1
            nl_pos = text.find("\n", inner_start)
            line_end = nl_pos if nl_pos != -1 else n
            i = inner_start
            found_end = -1
            while i < line_end:
                q_pos = text.find(quote, i, line_end)
                if q_pos == -1:
                    i = line_end
                    break
                if bs_count == 0:
                    if quote == '"' and _count_backslashes_before(text, q_pos) % 2 == 1:
                        i = q_pos + 1
                        continue
                    if quote == "'" and text[q_pos : q_pos + 3] == "'\\''":
                        i = q_pos + 3
                        continue
                    found_end = q_pos
                    break
                else:
                    bs_cnt = _count_backslashes_before(text, q_pos)
                    if bs_cnt == bs_count or (bs_count == 1 and bs_cnt > 1 and (bs_cnt - 1) % 4 == 0):
                        found_end = q_pos - bs_count
                        break
                    i = q_pos + 1
            if found_end == -1:
                found_end = i
            if found_end > inner_start:
                inner_val = text[inner_start:found_end]
                if inner_val != _REDACTED:
                    out.append(text[cursor:inner_start])
                    out.append(_REDACTED)
                    cursor = found_end
            pos = found_end + bs_count + 1 if found_end < n else n
            continue

        # Unquoted value
        if has_red and text[val_start : val_start + _REDACTED_LEN] == _REDACTED:
            red_end = val_start + _REDACTED_LEN
            if red_end == n or text[red_end] in _KV_RED_END_CHARS:
                if red_end < n and text[red_end] in " \t":
                    scan_end = _scan_smuggled_follow_end(text, red_end)
                    if scan_end > red_end:
                        out.append(text[cursor:val_start])
                        out.append(_REDACTED)
                        cursor = scan_end
                        pos = scan_end
                        continue
                pos = red_end
                continue

        is_query_param = key_start > 0 and text[key_start - 1] in "?&"
        if not has_red:
            stop_re = _KV_QUERY_STOP_RE if is_query_param else _KV_STOP_RE
            stop_m = stop_re.search(text, val_start)
            i = stop_m.start() if stop_m is not None else n
        else:
            stop_chars = _KV_QUERY_STOP_CHARS if is_query_param else _KV_STOP_CHARS
            i = val_start
            while i < n:
                if text[i] == "[" and text[i : i + _REDACTED_LEN] == _REDACTED:
                    i += _REDACTED_LEN
                    continue
                if text[i] in stop_chars:
                    break
                i += 1
        if i <= val_start:
            pos = val_start + 1
            continue
        raw_val = text[val_start:i]
        trimmed, _trail = _strip_trail_punct(raw_val)
        if trimmed and trimmed != _REDACTED:
            end = val_start + len(trimmed)
            if has_red and not _trail and _REDACTED in trimmed and end < n and text[end] in " \t":
                scan_end = _scan_smuggled_follow_end(text, end)
                if scan_end > end:
                    end = scan_end
            out.append(text[cursor:val_start])
            out.append(_REDACTED)
            cursor = end
            pos = end
        else:
            pos = i

    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _prose_replace(match):
    prefix, quote, word = match.group(1), match.group(2), match.group(3)
    src = match.string
    val_start = match.start(3)
    if src[val_start : val_start + _REDACTED_LEN] == _REDACTED:
        red_end = val_start + _REDACTED_LEN
        if red_end == len(src) or src[red_end] in " \t\r\n\"'<>)].,;?!\\":
            return match.group(0)
    trimmed, trail = _strip_trail_punct(word)
    if not trimmed or trimmed == _REDACTED:
        return match.group(0)
    if not quote and trimmed.lower() in _PROSE_NON_SECRET_WORDS:
        return match.group(0)
    return prefix + quote + _REDACTED + quote + trail


def _redact_prose_bearer(text):
    out = []
    cursor = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _PROSE_BEARER_RE.search(text, pos)
        if match is None:
            break
        prefix, quote, word = match.group(1), match.group(2), match.group(3)
        val_start = match.start(3)
        trimmed, trail = _strip_trail_punct(word)
        if not trimmed:
            pos = match.end()
            continue
        if not quote and trimmed.lower() in _PROSE_NON_SECRET_WORDS:
            pos = match.end()
            continue
        if not quote and not trail and (trimmed == _REDACTED or _REDACTED in trimmed):
            scan_end = _scan_smuggled_follow_end(text, match.end())
            if trimmed == _REDACTED and scan_end == match.end():
                pos = match.end()
                continue
            out.append(text[cursor:val_start])
            out.append(_REDACTED)
            cursor = scan_end
            pos = scan_end
            continue
        if trimmed == _REDACTED:
            pos = match.end()
            continue
        out.append(text[cursor : match.start()])
        out.append(prefix + quote + _REDACTED + quote + trail)
        cursor = match.end()
        pos = match.end()
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _collapse_redacted_brackets(text):
    if "[[" not in text or "]]" not in text:
        return text
    needle = "REDACTED"
    pos = text.find(needle, 0)
    if pos == -1:
        return text

    n = len(text)
    out = []
    cursor = 0
    while pos != -1:
        left = pos
        while left > cursor and text[left - 1] == "[":
            left -= 1
        right = pos + len(needle)
        while right < n and text[right] == "]":
            right += 1
        left_count = pos - left
        right_count = right - (pos + len(needle))
        if left_count >= 2 and right_count >= 2:
            pairs = min(left_count, right_count)
            keep_left = left_count - pairs
            keep_right = right_count - pairs
            out.append(text[cursor:left])
            if keep_left:
                out.append("[" * keep_left)
            out.append(_REDACTED)
            if keep_right:
                out.append("]" * keep_right)
            cursor = right
        pos = text.find(needle, right)

    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_eq_dbl_slash_red(text):
    if _REDACTED not in text or ("=//" not in text and "//=" not in text and "://=" not in text):
        return text
    out = []
    cursor = 0
    pos = 0
    n = len(text)
    while pos < n:
        match = _EQ_DBL_SLASH_RED_RE.search(text, pos)
        if match is None:
            break
        red_end = match.end()
        if red_end >= n or text[red_end] not in " \t":
            pos = red_end
            continue
        scan_end = _scan_smuggled_follow_end(text, red_end)
        if scan_end <= red_end:
            pos = red_end
            continue
        marker = match.group(1)
        prefix = "://" if marker == "://=" else ("//" if marker == "//=" else "=//")
        out.append(text[cursor : match.start()])
        out.append(prefix)
        out.append(_REDACTED)
        cursor = scan_end
        pos = scan_end
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _enc_delim_len_before(low, idx, delims1, delims2):
    if idx >= 3 and low[idx - 3 : idx] in delims1:
        return 3
    if idx >= 5 and low[idx - 5 : idx] in delims2:
        return 5
    return 0


def _enc_token_len_at(low, idx, tok1, tok2):
    if idx >= len(low) or low[idx] != "%":
        return 0
    if idx + 3 <= len(low) and low[idx : idx + 3] in tok1:
        return 3
    if idx + 5 <= len(low) and low[idx : idx + 5] in tok2:
        return 5
    return 0


def _skip_enc_spaces(text, low, idx, allow_plus=False):
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch in " \t" or (allow_plus and ch == "+"):
            idx += 1
            continue
        if ch == "%":
            step = _enc_token_len_at(low, idx, _ENC1_SP_TOKENS, _ENC2_SP_TOKENS)
            if step:
                idx += step
                continue
        break
    return idx


def _is_enc_redacted_at(text, low, idx):
    n = len(text)
    if text[idx : idx + _REDACTED_LEN] == _REDACTED:
        return _REDACTED_LEN
    if idx + _ENC_RED_TOKEN_LEN <= n and low[idx : idx + _ENC_RED_TOKEN_LEN] == _ENC_RED_TOKEN:
        return _ENC_RED_TOKEN_LEN
    if idx + _ENC2_RED_TOKEN_LEN <= n and low[idx : idx + _ENC2_RED_TOKEN_LEN] == _ENC2_RED_TOKEN:
        return _ENC2_RED_TOKEN_LEN
    return 0


def _is_enc_word_boundary_before(text, low, idx):
    if idx <= 0:
        return True
    ch = text[idx - 1]
    if not (ch.isalnum() or ch == "_"):
        return True
    return _enc_delim_len_before(low, idx, _ENC1_DELIMS, _ENC2_DELIMS) > 0


def _contains_any_red(text, low):
    return _REDACTED in text or _ENC_RED_TOKEN in low or _ENC2_RED_TOKEN in low


def _scan_enc_smuggled_follow_end(text, low, red_end):
    n = len(text)
    if red_end >= n or _skip_enc_spaces(text, low, red_end) == red_end:
        return red_end
    scan_end = red_end
    p = red_end
    while p < n:
        tok_start = _skip_enc_spaces(text, low, p)
        if tok_start == p or tok_start >= n or text[tok_start] in "\r\n":
            break
        tok_end = tok_start
        while tok_end < n:
            red_len = _is_enc_redacted_at(text, low, tok_end)
            if red_len:
                tok_end += red_len
                continue
            ch = text[tok_end]
            if ch in _ENC_KV_RAW_STOPS:
                break
            if ch == "%" and _enc_token_len_at(low, tok_end, _ENC1_KV_STOPS, _ENC2_KV_STOPS):
                break
            tok_end += 1
        if tok_end == tok_start:
            break
        raw_next = text[tok_start:tok_end]
        next_trimmed, _next_trail = _strip_trail_punct(raw_next)
        if not next_trimmed:
            break
        next_low = next_trimmed.lower()
        if _is_enc_redacted_at(next_trimmed, next_low, 0) == len(next_trimmed):
            scan_end = tok_start + len(next_trimmed)
            p = scan_end
            continue
        has_at = "@" in next_trimmed or "%40" in next_low or "%2540" in next_low
        if not has_at:
            if next_trimmed.startswith("-") or next_trimmed.startswith("/"):
                break
            if ("://" in next_trimmed and _URL_SCHEME_PREFIX_RE.match(next_trimmed)) or (
                "%3a%2f%2f" in next_low or "%253a%252f%252f" in next_low
            ):
                break
            if next_trimmed.endswith(":") or next_low.endswith("%3a") or next_low.endswith("%253a"):
                break
            eq_pos = next_trimmed.find("=")
            if eq_pos > 0 and next_trimmed[eq_pos + 1 :].strip("="):
                break
            if next_low.find("%3d") > 0 or next_low.find("%253d") > 0:
                break
            if next_low in _KV_BENIGN_FOLLOW_WORDS or next_low == _join("bea", "rer"):
                break
        scan_end = tok_start + len(next_trimmed)
        p = scan_end
    return scan_end


def _enc_key_before_sep(text, low, sep_start, floor_pos):
    p = sep_start
    while p > floor_pos:
        if text[p - 1] in " \t":
            p -= 1
            continue
        step = _enc_delim_len_before(low, p, _ENC1_SP_TOKENS, _ENC2_SP_TOKENS)
        if step:
            p -= step
            continue
        break
    if p > floor_pos and text[p - 1] in ("'", '"'):
        p -= 1
    else:
        qstep = _enc_delim_len_before(low, p, _ENC1_QUOTE_TOKENS, _ENC2_QUOTE_TOKENS)
        if qstep:
            p -= qstep
    key_end = p
    ks = key_end
    while ks > floor_pos:
        ch = text[ks - 1]
        if ch.isalnum() or ch in "_.-":
            ks -= 1
        else:
            break
    if ks > floor_pos and text[ks - 1] == "%":
        if ks + 4 <= key_end and low[ks - 1 : ks + 4] in _ENC2_DELIMS:
            ks += 4
        elif ks + 2 <= key_end and low[ks - 1 : ks + 2] in _ENC1_DELIMS:
            ks += 2
    if ks >= key_end or not (text[ks].isalpha() or text[ks] == "_"):
        return "", -1
    return text[ks:key_end], ks


def _scan_enc_quoted_value_end(text, low, quote_tok, inner_start):
    n = len(text)
    qlen = len(quote_tok)
    i = inner_start
    while i < n:
        ch = text[i]
        if ch in "\r\n":
            return i
        if qlen == 1 and ch == quote_tok:
            if quote_tok == '"' and _count_backslashes_before(text, i) % 2 == 1:
                i += 1
                continue
            return i
        if ch == "%":
            if qlen > 1 and i + qlen <= n and low[i : i + qlen] == quote_tok:
                return i
            if _enc_token_len_at(low, i, _ENC1_NL_TOKENS, _ENC2_NL_TOKENS):
                return i
        i += 1
    return n


def _redact_enc_value_span(text, low, val_start, has_red, allow_prose_skip):
    n = len(text)
    if val_start >= n or text[val_start] in "\r\n":
        return None
    qlen = _enc_token_len_at(low, val_start, _ENC1_QUOTE_TOKENS, _ENC2_QUOTE_TOKENS)
    if qlen:
        quote_tok = low[val_start : val_start + qlen]
        inner_start = val_start + qlen
        end = _scan_enc_quoted_value_end(text, low, quote_tok, inner_start)
        if end <= inner_start:
            return None, end + qlen if end < n else n
        inner_low = low[inner_start:end]
        if _is_enc_redacted_at(text[inner_start:end], inner_low, 0) == end - inner_start:
            return None, end + qlen if end < n else n
        return (inner_start, end), (end + qlen if end < n else n)
    if text[val_start] in ("'", '"'):
        quote_tok = text[val_start]
        inner_start = val_start + 1
        end = _scan_enc_quoted_value_end(text, low, quote_tok, inner_start)
        if end <= inner_start:
            return None, end + 1 if end < n else n
        inner_low = low[inner_start:end]
        if _is_enc_redacted_at(text[inner_start:end], inner_low, 0) == end - inner_start:
            return None, end + 1 if end < n else n
        return (inner_start, end), (end + 1 if end < n else n)

    if has_red:
        red_len = _is_enc_redacted_at(text, low, val_start)
        if red_len:
            red_end = val_start + red_len
            is_end = (
                red_end == n
                or text[red_end] in _ENC_KV_RAW_STOPS
                or text[red_end] in _TRAIL_PUNCT_CHARS
                or _enc_token_len_at(low, red_end, _ENC1_KV_STOPS, _ENC2_KV_STOPS) > 0
            )
            if is_end:
                scan_end = _scan_enc_smuggled_follow_end(text, low, red_end)
                if scan_end > red_end:
                    return (val_start, scan_end), scan_end
                return None, red_end

    i = val_start
    while i < n:
        if has_red:
            red_len = _is_enc_redacted_at(text, low, i)
            if red_len:
                i += red_len
                continue
        ch = text[i]
        if ch in _ENC_KV_RAW_STOPS:
            break
        if ch == "%" and _enc_token_len_at(low, i, _ENC1_KV_STOPS, _ENC2_KV_STOPS):
            break
        i += 1
    if i <= val_start:
        return None, val_start
    raw_val = text[val_start:i]
    trimmed, trail = _strip_trail_punct(raw_val)
    if not trimmed:
        return None, i
    trimmed_low = trimmed.lower()
    if allow_prose_skip and trimmed_low in _PROSE_NON_SECRET_WORDS:
        return None, i
    if _is_enc_redacted_at(trimmed, trimmed_low, 0) == len(trimmed):
        return None, i
    end = val_start + len(trimmed)
    if has_red and not trail and _contains_any_red(trimmed, trimmed_low) and end < n:
        scan_end = _scan_enc_smuggled_follow_end(text, low, end)
        if scan_end > end:
            end = scan_end
    return (val_start, end), end


def _scan_enc_hdr_end(text, low, val_start, hdr_quote, has_red):
    n = len(text)
    i = val_start
    while i < n:
        if has_red:
            red_len = _is_enc_redacted_at(text, low, i)
            if red_len:
                i += red_len
                continue
        ch = text[i]
        if ch in _ENC_HDR_RAW_STOPS:
            break
        if ch == "%":
            if hdr_quote and i + len(hdr_quote) <= n and low[i : i + len(hdr_quote)] == hdr_quote:
                break
            if _enc_token_len_at(low, i, _ENC1_HDR_STOPS, _ENC2_HDR_STOPS):
                break
        i += 1
    end = i
    while end > val_start and text[end - 1] in " \t":
        end -= 1
    return end


def _redact_encoded_kv_and_headers(text, lower=None):
    has_pct = "%" in text
    has_plus = "+" in text
    if not has_pct and not has_plus:
        return text
    low = lower if lower is not None else text.lower()
    has_kv_sep = has_pct and ("%3a" in low or "%3d" in low or "%253a" in low or "%253d" in low)
    if has_kv_sep:
        n = len(text)
        has_red = _contains_any_red(text, low)
        out = []
        cursor = 0
        pos = 0
        floor_pos = 0
        key_cache = {}
        while pos < n:
            sep_m = _ENC_KV_SEP_RE.search(text, pos)
            if sep_m is None:
                break
            key, key_start = _enc_key_before_sep(text, low, sep_m.start(), floor_pos)
            if not key:
                pos = sep_m.end()
                floor_pos = pos
                continue
            key_low = key.lower()
            is_hdr = key_low in _ENC_HEADER_KEYS
            is_secret = is_hdr
            if not is_secret:
                is_secret = key_cache.get(key)
                if is_secret is None:
                    is_secret = _is_secret_key(key)
                    key_cache[key] = is_secret
            if not is_secret:
                pos = sep_m.end()
                floor_pos = pos
                continue
            is_colon = sep_m.group(0)[-1] in "aA"
            val_start = _skip_enc_spaces(text, low, sep_m.end(), allow_plus=is_colon)
            if is_hdr:
                hdr_quote = ""
                qlen = _enc_delim_len_before(low, key_start, _ENC1_QUOTE_TOKENS, _ENC2_QUOTE_TOKENS)
                if qlen:
                    hdr_quote = low[key_start - qlen : key_start]
                end = _scan_enc_hdr_end(text, low, val_start, hdr_quote, has_red)
                if end > val_start:
                    val_low = low[val_start:end]
                    if _is_enc_redacted_at(text[val_start:end], val_low, 0) != end - val_start:
                        out.append(text[cursor:val_start])
                        out.append(_REDACTED)
                        cursor = end
                pos = max(end, sep_m.end())
                floor_pos = pos
                continue
            res = _redact_enc_value_span(text, low, val_start, has_red, allow_prose_skip=False)
            if res is None:
                pos = sep_m.end()
                floor_pos = pos
                continue
            rep, next_pos = res
            if rep is not None:
                rep_start, rep_end = rep
                out.append(text[cursor:rep_start])
                out.append(_REDACTED)
                cursor = rep_end
            pos = max(next_pos, sep_m.end())
            floor_pos = pos
        if out:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    if has_pct and ("=" in text or ":" in text):
        n = len(text)
        has_red = _contains_any_red(text, low)
        out = []
        cursor = 0
        pos = 0
        key_cache = {}
        while pos < n:
            dm = _ENC_DELIM_RAW_KV_RE.search(text, pos)
            if dm is None:
                break
            key = dm.group(1)
            key_low = key.lower()
            is_hdr = key_low in _ENC_HEADER_KEYS
            is_secret = is_hdr
            if not is_secret:
                is_secret = key_cache.get(key)
                if is_secret is None:
                    is_secret = _is_secret_key(key)
                    key_cache[key] = is_secret
            if not is_secret:
                pos = dm.end()
                continue
            is_colon = dm.group(2) == ":"
            val_start = _skip_enc_spaces(text, low, dm.end(), allow_plus=is_colon)
            if is_hdr:
                key_start = dm.start(1)
                hdr_quote = ""
                qlen = _enc_delim_len_before(low, key_start, _ENC1_QUOTE_TOKENS, _ENC2_QUOTE_TOKENS)
                if qlen:
                    hdr_quote = low[key_start - qlen : key_start]
                end = _scan_enc_hdr_end(text, low, val_start, hdr_quote, has_red)
                if end > val_start:
                    val_low = low[val_start:end]
                    if _is_enc_redacted_at(text[val_start:end], val_low, 0) != end - val_start:
                        out.append(text[cursor:val_start])
                        out.append(_REDACTED)
                        cursor = end
                pos = max(end, dm.end())
                continue
            res = _redact_enc_value_span(text, low, val_start, has_red, allow_prose_skip=False)
            if res is None:
                pos = dm.end()
                continue
            rep, next_pos = res
            if rep is not None:
                rep_start, rep_end = rep
                out.append(text[cursor:rep_start])
                out.append(_REDACTED)
                cursor = rep_end
            pos = max(next_pos, dm.end())
        if out:
            out.append(text[cursor:])
            text = "".join(out)
            low = text.lower()

    if _join("bea", "rer") in low and ("%20" in low or "%2520" in low or "+" in text):
        n = len(text)
        has_red = _contains_any_red(text, low)
        out = []
        cursor = 0
        pos = 0
        while pos < n:
            bm = _ENC_BEARER_SEP_RE.search(text, pos)
            if bm is None:
                break
            if not _is_enc_word_boundary_before(text, low, bm.start()):
                pos = bm.end()
                continue
            val_start = _skip_enc_spaces(text, low, bm.end(), allow_plus=False)
            res = _redact_enc_value_span(text, low, val_start, has_red, allow_prose_skip=True)
            if res is None:
                pos = bm.end()
                continue
            rep, next_pos = res
            if rep is not None:
                rep_start, rep_end = rep
                out.append(text[cursor:rep_start])
                out.append(_REDACTED)
                cursor = rep_end
            pos = max(next_pos, bm.end())
        if out:
            out.append(text[cursor:])
            text = "".join(out)
    return text


def _sanitize_diagnostic(text):
    """Sanitize untrusted stderr/error text in O(N) time and idempotently."""
    clean = _to_text(text)
    if not clean:
        return ""
    if "\x1b" in clean or any(ch in clean for ch in _C1_CTRL_CHARS):
        clean = _OSC_DCS_RE.sub("", clean)
        clean = _CSI_RE.sub("", clean)
        clean = _FE_ESC_RE.sub("", clean)
    if not clean.isascii():
        clean = _SURROGATE_RE.sub("", clean)
        clean = _CTRL_BIDI_RE.sub("", clean)
    else:
        clean = _CTRL_BIDI_RE.sub("", clean)
    if "\r" in clean:
        clean = clean.replace("\r\n", "\n").replace("\r", "\n")

    clean = _redact_pem_blocks(clean)
    low = clean.lower()
    if any(m in low for m in _PPK_MARKERS):
        updated = _redact_ppk_blocks(clean)
        if updated != clean:
            clean = updated
            low = clean.lower()
    if any(m in low for m in _DER_MARKERS):
        updated = _DER_PKCS8_RE.sub(_REDACTED, clean)
        if updated != clean:
            clean = updated
            low = clean.lower()

    for guards, case_insensitive, pattern in _TOKEN_GUARDED_PATTERNS:
        hay = low if case_insensitive else clean
        if any(g in hay for g in guards):
            updated = pattern.sub(_REDACTED, clean)
            if updated != clean:
                clean = updated
                low = clean.lower()

    updated = _redact_digest_and_headers(clean, lower=low)
    if updated != clean:
        clean = updated
        low = clean.lower()
    updated = _redact_cli_u(clean)
    if updated != clean:
        clean = updated
        low = clean.lower()
    updated = _redact_url_userinfo(clean)
    if updated != clean:
        clean = updated
        low = clean.lower()
    updated = _redact_eq_dbl_slash_red(clean)
    if updated != clean:
        clean = updated
        low = clean.lower()
    updated = _redact_kv_assignments(clean, lower=low)
    if updated != clean:
        clean = updated
        low = clean.lower()
    if _join("bea", "rer") in low:
        updated = _redact_prose_bearer(clean)
        if updated != clean:
            clean = updated
            low = clean.lower()
    if "%" in clean or "+" in clean:
        updated = _redact_encoded_kv_and_headers(clean, lower=low)
        if updated != clean:
            clean = updated
            low = clean.lower()
    if any(m in low for m in _PROSE_TOK_MARKERS):
        if " is " in low or " was " in low:
            updated = _PROSE_TOK_COPULA_RE.sub(_prose_replace, clean)
            if updated != clean:
                clean = updated
                low = clean.lower()
        if any(m in low for m in _PROSE_VERB_MARKERS):
            clean = _PROSE_TOK_VERB_RE.sub(_prose_replace, clean)
    clean = _collapse_redacted_brackets(clean)
    return clean


def resolve_timeout_bin(get_bin_path_fn=None):
    """Find local coreutils `timeout` binary path or return None if missing.

    A caller-provided ``get_bin_path_fn`` (e.g. ``module.get_bin_path``) is
    authoritative and consulted fresh on every call — it is never cached,
    since different callers (or the same call site under test) may resolve
    it differently. Only the hardcoded-path filesystem scan used when no
    ``get_bin_path_fn`` is available gets memoized process-wide, since that
    represents a real, call-independent system fact worth avoiding repeated
    stat() calls for.
    """
    global _CACHED_TIMEOUT_BIN

    if get_bin_path_fn is not None:
        if not callable(get_bin_path_fn):
            raise TypeError("get_bin_path_fn must be callable or None")
        try:
            bin_path = get_bin_path_fn("timeout")
        except Exception:
            bin_path = None
        if bin_path and _is_valid_bin_path(bin_path):
            return bin_path

    if _CACHED_TIMEOUT_BIN is not None:
        if _is_valid_bin_path(_CACHED_TIMEOUT_BIN):
            return _CACHED_TIMEOUT_BIN
        _CACHED_TIMEOUT_BIN = None

    bin_path = None
    for candidate in ("/opt/homebrew/bin/timeout", "/usr/bin/timeout", "/bin/timeout"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            bin_path = candidate
            break

    if bin_path:
        _CACHED_TIMEOUT_BIN = bin_path
    return bin_path


def run_command_with_timeout(
    run_command_fn, cmd, timeout=DEFAULT_FAST_TIMEOUT, get_bin_path_fn=None, what="ADB command"
):
    """Execute cmd via run_command_fn, prefixing with `timeout <seconds>` if available.

    Handles returncode 124 (coreutils timeout command timeout) by returning
    rc=124 and appending an explicit error message to stderr. ``what`` is the
    noun in that sentence so a download is not reported as an ADB failure.
    """
    if not callable(run_command_fn):
        raise TypeError("run_command_fn must be callable")
    validated_cmd = _validate_cmd(cmd)
    exec_cmd = list(validated_cmd)
    timeout_secs = _validate_timeout(timeout)
    clean_what = _validate_what(what)
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)

    if timeout_bin and exec_cmd[0] != timeout_bin:
        exec_cmd = [timeout_bin, str(timeout_secs)] + exec_cmd

    rc, out, err = run_command_fn(exec_cmd)
    if isinstance(rc, bool) or not isinstance(rc, int):
        raise ValueError("run_command_fn returned non-integer rc: %r" % (rc,))

    safe_out = _truncate_utf8(out, MAX_OUTPUT_BYTES)
    safe_err = _sanitize_diagnostic(err)

    if rc == 124:
        timeout_msg = _sanitize_diagnostic(
            "%s timed out after %ds: %s" % (clean_what, timeout_secs, " ".join(validated_cmd))
        )
        timeout_msg = _truncate_utf8(timeout_msg, MAX_ERROR_BYTES)
        reserve = len(timeout_msg.encode("utf-8", errors="replace")) + (1 if safe_err else 0)
        if safe_err:
            avail = max(0, MAX_ERROR_BYTES - reserve)
            safe_err = _truncate_utf8(safe_err, avail)
        safe_err = (safe_err + "\n" if safe_err else "") + timeout_msg
    else:
        safe_err = _truncate_utf8(safe_err, MAX_ERROR_BYTES)

    return rc, safe_out, safe_err
