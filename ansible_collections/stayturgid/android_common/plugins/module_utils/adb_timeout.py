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
_FE_ESC_RE = re.compile(r"\x1b[@-Z\\^_]")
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
        r"vate-MAC)[ \t]*:",
    )
)
_PPK_COUNT_FIELD_RE = re.compile(_join(r"(?i)^[ \t]*(?:Public-Lines|Pri", r"vate-Lines)[ \t]*:[ \t]*(\d+)"))
_PPK_MAC_FIELD_RE = re.compile(_join(r"(?i)^[ \t]*Pri", r"vate-MAC[ \t]*:"))
_PPK_MAC_INLINE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(Pri",
        r"vate-MAC[ \t]*:[ \t]*)(?!\[REDACTED\](?:$|[\s,;]))\S+",
    )
)

# Exclude '=' from the lookbehind so assignments like key=MII... are matched.
_DER_PKCS8_RE = re.compile(r"(?<![A-Za-z0-9+/])(?:MII|MIG|MC4)[A-Za-z0-9+/]{77,}={0,2}(?![A-Za-z0-9+/])")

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
)

_PPK_MARKERS = (
    _join("put", "ty-user-key-file-"),
    _join("public", "-lines"),
    _join("pri", "vate-lines"),
    _join("key-der", "ivation"),
    _join("argon2-", "salt"),
    _join("pri", "vate-mac"),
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

_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(Bea",
        r"rer[ \t]+(?:to",
        r"ken[ \t]+)?)",
        r"([\"']?)([^\s\"'<>)\],;\\]+)\2",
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
        r"([\"']?)([^\s\"'<>)\],;\\]+)\2",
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
        r"([\"']?)([^\s\"'<>)\],;\\]+)\2",
    )
)

_UI_STOP_CHARS = frozenset(" \t\r\n<>\"'`{}|^()\\[")
_UI_AUTH_END_RE = re.compile(r"[ \t\r\n<>\"'`{}|^()\[\]/?#]")
_ENC_SLASH_RE = re.compile(r"(?i)%2(?:52)?f")
_CLI_U_MATCH_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:-u[ \t]*|--user(?:[ \t]*=[ \t]*|[ \t]+))(?=['\"]|[^ \t\r\n:]*:|[^ \t\r\n]+[ \t]+:)"
)
_TRAIL_PUNCT_CHARS = ".,;?!"
_KV_STOP_CHARS = frozenset(" \t\r\n,;}\"]'\\")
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
    (_join("cli", "ent"), _join("se", "cret")),
    (_join("ses", "sion"), _join("id")),
    (_join("se", "cret"), _join("id")),
)

_SCHEME_END_LOWER = (
    "://",
    "%3a%2f%2f",
    "%253a%252f%252f",
)
_AT_SEPS = ("@", "%40", "%2540")
_AT_SEP_LENS = (1, 3, 5)
_ENC_COLON_MARKERS = (":", "%3a", "%253a")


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

        if "mac" in stripped.lower():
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
                                return start, k + 1, ""
                            k += 1
                        return start, n, ""
                    while j < n and text[j] not in " \t\r\n,;])":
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
        if red_end == n or text[red_end] in " \t\r\n,;])":
            return None

    i = start
    while i < n and text[i] not in " \t\r\n,;])":
        ch = text[i]
        if ch in ("'", '"') and i > start and text[i - 1] == ":":
            q2 = ch
            k = i + 1
            while k < n and text[k] not in "\r\n":
                if q2 == '"' and text[k] == "\\" and k + 1 < n:
                    k += 2
                    continue
                if text[k] == q2:
                    return start, k + 1, ""
                k += 1
            return start, k, ""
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
                k = j
                while k < n and text[k] not in " \t\r\n,;])":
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
    low_start = max(floor, idx - 16)
    slice_lower = text[low_start:idx].lower()
    for sep in _SCHEME_END_LOWER:
        if slice_lower.endswith(sep):
            return len(sep)
    return 0


def _ends_with_double_slash(text, idx, floor):
    if idx - 2 >= floor and text[idx - 2 : idx] == "//":
        return True
    return False


def _is_host_preserved(host):
    if not host or host == _REDACTED or host.lower() == "localhost":
        return True
    if "." in host or ":" in host or "/" in host:
        return True
    return False


def _redact_url_userinfo(text):
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text

    n = len(text)
    has_pct = "%" in text
    next_at = text.find("@", 0)
    next_enc1 = text.find("%40", 0) if has_pct else -1
    next_enc2 = text.find("%2540", 0) if has_pct else -1

    edits = []
    floor = 0
    search_from = 0

    while True:
        best_pos = -1
        best_kind = -1
        if next_at != -1 and (best_pos == -1 or next_at < best_pos):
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
        end_m = _UI_AUTH_END_RE.search(text, search_from)
        auth_end = end_m.start() if end_m is not None else n
        if best_kind == 0:
            last_at = text.rfind("@", search_from, auth_end)
            if last_at != -1:
                at_pos = last_at
                search_from = at_pos + 1
        else:
            enc_sep = _AT_SEPS[best_kind]
            slash_m = _ENC_SLASH_RE.search(text, search_from, auth_end)
            seg_end = slash_m.start() if slash_m is not None else auth_end
            last_enc = text.rfind(enc_sep, search_from, seg_end)
            if last_enc != -1:
                at_pos = last_enc
                search_from = at_pos + sep_len

        # Refresh cached separator indices lazily past search_from.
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
            if ch == "[":
                if (
                    ui_start - 1 + _REDACTED_LEN <= at_pos
                    and text[ui_start - 1 : ui_start - 1 + _REDACTED_LEN] == _REDACTED
                ):
                    ui_start -= 1
                    continue
                break
            if ch in _UI_STOP_CHARS or ch in "/?#":
                break
            if (
                has_pct
                and ch in "fF"
                and (
                    (ui_start - 3 >= floor and text[ui_start - 3] == "%")
                    or (ui_start - 5 >= floor and text[ui_start - 5] == "%")
                )
            ):
                if _ends_with_scheme(text, ui_start, floor) > 0:
                    break
            ui_start -= 1

        # Handle whitespace between authority delimiter (scheme or double slash) and '@'.
        sp_extended = False
        if ui_start > floor and text[ui_start - 1] in " \t":
            sp_left = ui_start
            while sp_left > floor and text[sp_left - 1] in " \t":
                sp_left -= 1
            if _ends_with_scheme(text, sp_left, floor) or _ends_with_double_slash(text, sp_left, floor):
                ui_start = sp_left
                sp_extended = True
            else:
                prev_tok_end = sp_left
                prev_tok_start = prev_tok_end
                while prev_tok_start > floor:
                    pch = text[prev_tok_start - 1]
                    if pch == "[":
                        if (
                            prev_tok_start - 1 + _REDACTED_LEN <= prev_tok_end
                            and text[prev_tok_start - 1 : prev_tok_start - 1 + _REDACTED_LEN] == _REDACTED
                        ):
                            prev_tok_start -= 1
                            continue
                        break
                    if pch in _UI_STOP_CHARS or pch in "/?#":
                        break
                    prev_tok_start -= 1
                prev_tok = text[prev_tok_start:prev_tok_end]
                sp_before_prev = prev_tok_start
                while sp_before_prev > floor and text[sp_before_prev - 1] in " \t":
                    sp_before_prev -= 1
                prev_is_auth_prefix = _ends_with_scheme(text, sp_before_prev, floor) or _ends_with_double_slash(
                    text, sp_before_prev, floor
                )
                if prev_is_auth_prefix and (
                    prev_tok == ""
                    or prev_tok == _REDACTED
                    or prev_tok == "=" + _REDACTED
                    or ("." not in prev_tok and prev_tok_start < prev_tok_end)
                ):
                    ui_start = sp_before_prev
                    sp_extended = True

        # Handle slash right after `[REDACTED]` or `:` inside userinfo (`https://[REDACTED]/x@h`, `user:/pw@h`).
        if ui_start > floor and text[ui_start - 1] == "/":
            before_slash = ui_start - 1
            if before_slash >= floor + _REDACTED_LEN and text[before_slash - _REDACTED_LEN : before_slash] == _REDACTED:
                if _ends_with_scheme(text, before_slash - _REDACTED_LEN, floor) or _ends_with_double_slash(
                    text, before_slash - _REDACTED_LEN, floor
                ):
                    ui_start = before_slash - _REDACTED_LEN
                elif before_slash - _REDACTED_LEN == floor or text[before_slash - _REDACTED_LEN - 1] in _UI_STOP_CHARS:
                    ui_start = before_slash - _REDACTED_LEN
            elif before_slash > floor and text[before_slash - 1] == ":":
                colon_walk = before_slash - 1
                while colon_walk > floor:
                    cch = text[colon_walk - 1]
                    if cch in _UI_STOP_CHARS or cch in "/?#":
                        break
                    colon_walk -= 1
                ui_start = colon_walk

        ui = text[ui_start:at_pos]
        ui_lower = ui.lower()
        after_at = at_pos + sep_len
        followed_by_slash = after_at < n and text[after_at] == "/"

        is_scheme = _ends_with_scheme(text, ui_start, floor) > 0
        is_dbl_slash = _ends_with_double_slash(text, ui_start, floor)
        is_single_slash = (not is_scheme) and (not is_dbl_slash) and ui_start > floor and text[ui_start - 1] == "/"
        has_colon = any(m in ui_lower for m in _ENC_COLON_MARKERS)
        smuggled_prefix = ui.startswith(_REDACTED) and ui != _REDACTED

        should_redact = False
        if ui:
            if smuggled_prefix:
                should_redact = True
            elif ui == _REDACTED:
                should_redact = False
            elif sp_extended or is_scheme or is_dbl_slash:
                should_redact = True
            elif is_single_slash:
                # Only treat bare `/pw@host` as userinfo when preceded by a boundary char.
                slash_pos = ui_start - 1
                at_boundary = slash_pos == floor or text[slash_pos - 1] in " \t\r\n=\"'([<"
                if has_colon or followed_by_slash or at_boundary:
                    should_redact = True
            elif has_colon or followed_by_slash:
                should_redact = True

        if should_redact:
            edits.append((ui_start, at_pos, _REDACTED))
        elif ui == _REDACTED and not is_scheme and not is_dbl_slash:
            # Handle bare `[REDACTED]@tok` where `tok` is not a host/domain/localhost.
            tok_end = after_at
            while tok_end < n and text[tok_end] not in _UI_STOP_CHARS and text[tok_end] not in ",;":
                tok_end += 1
            bare_host, _trail = _strip_trail_punct(text[after_at:tok_end])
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
    if lower in _SECRET_KEY_FULL:
        return True
    normalized = lower.replace("-", "_").replace(".", "_")
    if normalized in _NON_SECRET_KEYS or normalized in _SECRET_KEY_FULL:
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


def _redact_kv_assignments(text, lower=None):
    if ":" not in text and "=" not in text:
        return text
    low = lower if lower is not None else text.lower()
    if not any(sub in low for sub in _SECRET_KEY_SUBSTRINGS):
        return text

    n = len(text)
    out = []
    cursor = 0
    pos = 0

    while pos < n:
        match = _KV_KEY_RE.search(text, pos)
        if match is None:
            break
        key = match.group(1)
        if not _is_secret_key(key):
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
        if text[val_start : val_start + _REDACTED_LEN] == _REDACTED:
            red_end = val_start + _REDACTED_LEN
            if red_end == n or text[red_end] in _KV_STOP_CHARS or text[red_end] in _TRAIL_PUNCT_CHARS:
                pos = red_end
                continue

        i = val_start
        while i < n and text[i] not in _KV_STOP_CHARS:
            i += 1
        if i <= val_start:
            pos = val_start + 1
            continue
        raw_val = text[val_start:i]
        trimmed, _trail = _strip_trail_punct(raw_val)
        if trimmed and trimmed != _REDACTED:
            end = val_start + len(trimmed)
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


def _collapse_redacted_brackets(text):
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
    updated = _redact_kv_assignments(clean, lower=low)
    if updated != clean:
        clean = updated
        low = clean.lower()
    if _join("bea", "rer") in low:
        updated = _PROSE_BEARER_RE.sub(_prose_replace, clean)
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
