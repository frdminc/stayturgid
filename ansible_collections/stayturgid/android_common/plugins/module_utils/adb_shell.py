# -*- coding: utf-8 -*-
"""Thin adb shell helpers and diagnostic sanitizer for stayturgid.android_common."""

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type

import math
import os
import re
import shlex
import sys
import unicodedata
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

_FORBIDDEN_UNICODE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_ALLOWED_MULTILINE_CONTROLS = frozenset(("\n", "\t"))
_LINE_SEP_CHARS = frozenset(("\x85", "\u2028", "\u2029"))


def _has_forbidden_unicode(text: str, *, allow_newlines: bool = False) -> bool:
    for ch in text:
        if allow_newlines and ch in _ALLOWED_MULTILINE_CONTROLS:
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _validate_path_entry(path: str, label: str = "path") -> str:
    if type(path) is not str:
        raise TypeError("%s must be str" % label)
    if not path or not os.path.isabs(path):
        raise ValueError("%s must be an absolute path" % label)
    if _has_forbidden_unicode(path):
        raise ValueError("%s contains forbidden control or format characters" % label)
    return path


if TYPE_CHECKING:
    from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
        DEFAULT_FAST_TIMEOUT,
        run_command_with_timeout,
    )
else:
    try:
        from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
            DEFAULT_FAST_TIMEOUT,
            run_command_with_timeout,
        )
    except ImportError:
        _mod_dir = _validate_path_entry(os.path.dirname(os.path.abspath(__file__)), "module directory")
        if _mod_dir not in sys.path:
            sys.path.insert(0, _mod_dir)
        from adb_timeout import (
            DEFAULT_FAST_TIMEOUT,
            run_command_with_timeout,
        )

MAX_TIMEOUT_SECONDS = 3600
MAX_DEVICE_LEN = 256
MAX_SHELL_CMD_LEN = 65536
MAX_IDENTIFIER_LEN = 256
MAX_SETTINGS_VALUE_LEN = 4096
MAX_OUTPUT_CHARS = 4 * 1024 * 1024

VALID_APPOPS_MODES = frozenset(("allow", "ignore", "deny", "default", "foreground"))
VALID_SETTINGS_NAMESPACES = frozenset(("secure", "global", "system"))
VALID_STANDBY_BUCKETS = frozenset(("active", "working_set", "frequent", "rare", "restricted", "exempted"))

_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9._:@\[\]()+\- ]{1,256}\Z")
_IPV6_TARGET_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})\Z")
_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9._\-]+):([0-9]{1,5})\Z")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*\Z")
_APPOP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_:.\-]{0,127}\Z")
_SETTINGS_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,255}\Z")

_USER_SECTION_RE = re.compile(r"^User ([0-9]+):")
_INLINE_PERM_RE = re.compile(r"^([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+): granted=(true|false)\b")
_MULTILINE_PERM_RE = re.compile(r"^((?:android|com)\.[A-Za-z0-9_.]+):\Z")

# --- Diagnostic sanitizer (strict O(N), idempotent) -------------------------

_REDACTED = "[REDACTED]"

# Translation table for ASCII control characters (C0 except \n and \t, plus DEL).
_ASCII_CTRL_MAP: dict[int, str | None] = {cp: None for cp in range(0x20) if cp not in (0x09, 0x0A)}
_ASCII_CTRL_MAP[0x7F] = None

# Disjoint character classes guarantee linear matching without backtracking.
_ESC_INTRO_RE = re.compile(
    r"\x1b[\]PX^_]"
    r"|[\x90\x98\x9d\x9e\x9f]"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[0-~]"
    r"|\x1b"
)
_OSC_TERM_RE = re.compile(r"[\x07\x9c]|\x1b\\")
_ST_TERM_RE = re.compile(r"\x9c|\x1b\\")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")

_URI_MARKER_RE = re.compile(r"://|=\/+|:\\/\\/|(?:^|(?<=[\s'\"(<`,;&?]))//+")
_IPV6_BRACKET_CHARS = frozenset("0123456789abcdefABCDEF:.")
_URI_TOKEN_DELIMS = frozenset((" ", "\t", "\n", "\r", "'", '"', "<", ">", "`"))
_URI_PATH_AT_DELIMS = frozenset((",", ";", ")", "]", "}"))

_AUTH_HEADER_RE = re.compile(r"(?i)\b((?:Proxy-)?Authorization)(\\*[\"'])?[ \t]*:[ \t]*")
_SAFE_AUTH_VALUES = frozenset((_REDACTED, "Bearer " + _REDACTED, "Basic " + _REDACTED, "Digest " + _REDACTED))
_AUTH_JSON_DELIMS = frozenset((",", "}", "]"))
_SECRET_HEADER_RE = re.compile(
    r"(?i)\b(Set-Cookie|Cookie|X-Api-Key|X-Auth-Token|X-Access-Token|X-Csrf-Token"
    r"|X-Session-Token|X-Goog-Api-Key|X-Vault-Token|Private-Token|Api-Key)[ \t]*:[ \t]*([^\r\n]+)"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)([ \t]+|\+)([A-Za-z0-9._~+/=\-\[\]]+)")
_AUTH_TOKEN_NEXT_RE = re.compile(r"(?:[ \t]+|\+)([A-Za-z0-9._~+/=\-\[\]]+)")
_AUTH_SCHEME_KEYWORDS = frozenset(("bearer", "basic", "digest"))
_DIGEST_AUTH_RE = re.compile(
    r"(?i)\b(Digest)([ \t]+[A-Za-z0-9_\-]+=(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
    r"(?:[ \t]*,[ \t]*[A-Za-z0-9_\-]+=(?:\"[^\"]*\"|'[^']*'|[^\s,;]+))*)"
)
_DIGEST_MARKER_RE = re.compile(r"(?i)\b(?:response|nonce|cnonce|opaque)=")

_SIGV4_SCOPE_RE = re.compile(
    r"(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}"
    r"/[0-9]{8}/[A-Za-z0-9_\-]+/[A-Za-z0-9_\-]+/aws4_request\b"
)
_VENDOR_SECRET_RE = re.compile(
    r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}\b"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"
    r"|\b(?:glpat|gldt|glrt|glsoat)-[A-Za-z0-9_\-]{20,255}\b"
    r"|\bAIza[0-9A-Za-z_\-]{20,128}\b"
    r"|\bya29\.[0-9A-Za-z_\-.]{20,512}\b"
    r"|\b1//[0-9A-Za-z_\-.]{20,256}\b"
    r"|\bxox[baprs]-[0-9A-Za-z\-]{10,255}\b"
    r"|\bxapp-[0-9A-Za-z\-]{10,255}\b"
    r"|\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,255}\b"
    r"|\bwhsec_[0-9A-Za-z]{16,255}\b"
    r"|\bsk-ant-[A-Za-z0-9_\-]{16,255}\b"
    r"|\bsk-proj-[A-Za-z0-9_\-]{16,255}\b"
    r"|\bsk-[A-Za-z0-9_\-]{20,255}\b"
    r"|\bhf_[A-Za-z0-9]{20,255}\b"
    r"|\bSG\.[A-Za-z0-9_\-]{16,128}\.[A-Za-z0-9_\-]{16,128}\b"
    r"|\b(?:AC|SK)[0-9a-fA-F]{32}\b"
    r"|\bkey-[0-9a-fA-F]{32}\b"
    r"|\bnpm_[A-Za-z0-9]{30,255}\b"
    r"|\bpypi-[A-Za-z0-9_\-]{20,255}\b"
    r"|\bdo[por]_v1_[0-9a-fA-F]{64}\b"
    r"|\bdapi[0-9a-f]{32}(?:-[0-9])?\b"
    r"|\blin_api_[A-Za-z0-9]{20,128}\b"
    r"|\bntn_[A-Za-z0-9]{20,128}\b"
    r"|\bATATT3xFfGF0[A-Za-z0-9_\-=]{20,256}\b"
    r"|\btskey-(?:auth|api|client)-[A-Za-z0-9\-]{10,128}\b"
    r"|\b[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}\b"
    r"|\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b"
    r"|\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b"
    r"|\b(?:hvs|hvb)\.[A-Za-z0-9_\-]{20,255}\b"
    r"|\beyJ[A-Za-z0-9_\-]{4,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b"
    r"|\bMII[EJP][A-Za-z0-9+/=_\-]{32,}\b"
)
_WEBHOOK_URL_RE = re.compile(
    r"(https://hooks\.slack\.com/services/)[A-Za-z0-9/_\-]{10,}"
    r"|(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/)[0-9]+/[A-Za-z0-9_\-]+"
)
_ADB_PAIR_RE = re.compile(r"(?i)(\badb[ \t]+pair[ \t]+[A-Za-z0-9.\[\]:\-]+[ \t]+)([0-9]{4,12})\b")

_STRICT_SECRET_KEYS = (
    r"password|passwd|pwd|passphrase"
    r"|client[_-]secret|app[_-]secret|webhook[_-]secret|signing[_-]secret"
    r"|jwt[_-]secret|session[_-]secret|cookie[_-]secret|shared[_-]secret"
    r"|aws_secret_access_key|aws_session_token|aws_access_key_id"
    r"|access[_-]token|refresh[_-]token|auth[_-]token|id[_-]token|api[_-]token"
    r"|bearer[_-]token|csrf[_-]token|session[_-]token|security[_-]token"
    r"|gh_token|github_token|gitlab_token|slack_token|bot_token|oauth_token"
    r"|api[_-]?key|x[_-]api[_-]key|access[_-]key(?:_id)?|auth[_-]key"
    r"|encryption[_-]key|master[_-]key|signing[_-]key|service[_-]key"
    r"|subscription[_-]key|license[_-]key|secret[_-]key|client[_-]key"
    r"|private[_-]key|priv_key|pairing_code|jsessionid|phpsessid"
    r"|x-amz-security-token|x-amz-signature|x-amz-credential"
)
_GENERIC_SECRET_KEYS = r"secret|token|credentials?|signature|sig"
_ALL_SECRET_KEYS = _STRICT_SECRET_KEYS + "|" + _GENERIC_SECRET_KEYS
_STRICT_SECRET_KEY_RE = re.compile(r"^(?:" + _STRICT_SECRET_KEYS + r")\Z", re.IGNORECASE)
_GENERIC_SECRET_KEY_SET = frozenset(("secret", "token", "credential", "credentials", "signature", "sig"))
_KV_HINTS = ("pass", "pwd", "secret", "token", "key", "cred", "sig", "pairing", "sessionid", "sessid")
_VENDOR_HINTS = (
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "AGPA",
    "AIDA",
    "AIPA",
    "ANPA",
    "ANVA",
    "APKA",
    "AROA",
    "ASCA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "gldt-",
    "glrt-",
    "glsoat-",
    "AIza",
    "ya29.",
    "1//",
    "xox",
    "xapp-",
    "_live_",
    "_test_",
    "whsec_",
    "sk-",
    "hf_",
    "SG.",
    "AC",
    "SK",
    "key-",
    "npm_",
    "pypi-",
    "_v1_",
    "dapi",
    "lin_api_",
    "ntn_",
    "ATATT3xFfGF0",
    "tskey-",
    ":AA",
    "AGE-SECRET-KEY-1",
    "shp",
    "hvs.",
    "hvb.",
    "eyJ",
    "MIIE",
    "MIIJ",
    "MIIP",
)

_KV_VALUE_PATTERN = r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\[REDACTED\][^\s&;,)\]}]*|[^\s&;,)\]}]+"
_CLI_FLAG_RE = re.compile(
    r"(?i)(--(?:password|passwd|passphrase|token|secret|api-key|client-secret"
    r"|auth-token|access-token|refresh-token))(=|[ \t]+)(" + _KV_VALUE_PATTERN + r")"
)
_QUOTED_KV_RE = re.compile(
    r"(?i)(\"(?:" + _ALL_SECRET_KEYS + r")\"|'(?:" + _ALL_SECRET_KEYS + r")')"
    r"([ \t]*:[ \t]*)(" + _KV_VALUE_PATTERN + r")"
)
_UNQUOTED_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_\-])(" + _ALL_SECRET_KEYS + r")([ \t]*[:=][ \t]*)(" + _KV_VALUE_PATTERN + r")"
)
_QUERY_KEY_PARAM_RE = re.compile(
    r"(?i)([?&]key=)(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\[REDACTED\][^\s&#;,)\]}]*|[^\s&#;,)\]}]+)"
)

_ENCODED_KV_RE = re.compile(r"(?:^|(?<=[\s?&;,('\"=]))([A-Za-z0-9_.%\-]{1,128})=([^\s&#'\";,<>)]+)")
_ENCODED_FAST_HINT_RE = re.compile(
    r"(?i)%3a|%2f|%40|%20|%3d|%253a|%252f|%2540|%2520|%253d|%2525|://|//|@|\+|bearer|basic|digest"
)
_ENCODED_EQ_RE = re.compile(r"(?i)%(?:25){0,2}3d")
_ENCODED_EQ_STOP_RE = re.compile(r"[\s'\"<>`&;#,)\]}]|(?i:%(?:25){0,2}(?:26|23|3b|3f))")
_ENCODED_VAL_HINT_RE = re.compile(r"(?i)://|//|@|bearer|basic|digest|begin")
_AUTH_JSON_DELIM_RE = re.compile(r"[,}\]]")
_KEY_TAIL_DELIMS = ("?", "#", ";", "&", "/", ":", " ")
_ENCODED_URI_MARKER_RE = re.compile(r"(?i)%3a%2f%2f|%253a%252f%252f|://|=%2f%2f|=%252f%252f")
_ENCODED_URI_BACK_DELIMS = frozenset(
    (" ", "\t", "\n", "\r", "'", '"', "<", ">", "`", "(", ")", "[", "]", ",", ";", "&", "?")
)
_BARE_USER_PASS_AT_RE = re.compile(r"^[^/\s:]+:[^\s@]+@[^\s]+\Z")
_BARE_SLASH_AT_RE = re.compile(r"/@|@/")
_BARE_SLASH_AT_BACK_DELIMS = frozenset(
    (" ", "\t", "\n", "\r", "'", '"', "<", ">", "`", "(", ")", "[", "]", ",", ";", "&", "?", "#", "@", "=")
)
_URI_MERGE_BREAK_CHARS = frozenset(("/", "\\", "?", "#", "=", ",", ";", " ", "\t", "\n", "\r", "'", '"', "<", ">", "`"))


def _strip_ansi_and_controls(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "")

    if _ESC_INTRO_RE.search(text) is not None:
        out: list[str] = []
        pos = 0
        length = len(text)
        while pos < length:
            m = _ESC_INTRO_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            out.append(text[pos : m.start()])
            seq = m.group(0)
            end = m.end()
            if seq == "\x1b]" or seq == "\x9d":
                term = _OSC_TERM_RE.search(text, end)
                if term is None:
                    break
                pos = term.end()
            elif seq in ("\x1bP", "\x1bX", "\x1b^", "\x1b_", "\x90", "\x98", "\x9e", "\x9f"):
                term = _ST_TERM_RE.search(text, end)
                if term is None:
                    break
                pos = term.end()
            else:
                pos = end
        text = "".join(out)

    text = text.translate(_ASCII_CTRL_MAP)
    if text.isascii():
        return text

    non_ascii_map: dict[int, str | None] = {}
    for ch in set(text):
        cp = ord(ch)
        if cp < 128:
            continue
        if ch in _LINE_SEP_CHARS:
            non_ascii_map[cp] = " "
        elif unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            non_ascii_map[cp] = None
    return text.translate(non_ascii_map) if non_ascii_map else text


def _redact_pem_blocks(text: str) -> str:
    if "PRIVATE KEY" not in text:
        return text
    out: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            out.append(text[pos:])
            break
        out.append(text[pos : begin.start()])
        out.append(_REDACTED)
        end = _PEM_END_RE.search(text, begin.end())
        if end is None:
            break
        pos = end.end()
    return "".join(out)


def _is_valid_port(segment: str) -> bool:
    if not segment or len(segment) > 5 or not segment.isascii() or not segment.isdigit():
        return False
    port = int(segment)
    return 1 <= port <= 65535


def _redact_uris(text: str) -> str:
    if "@" not in text:
        return text
    if "://" not in text and "//" not in text and ":\\/\\/" not in text:
        return text
    markers = list(_URI_MARKER_RE.finditer(text))
    if not markers:
        return text

    out: list[str] = []
    cursor = 0
    idx = 0
    total = len(markers)
    length = len(text)
    while idx < total:
        m = markers[idx]
        start = m.end()
        next_idx = idx + 1
        while next_idx < total:
            nxt = markers[next_idx]
            if nxt.group(0) == "://":
                between = text[start : nxt.start()]
                if not any(ch in _URI_MERGE_BREAK_CHARS for ch in between):
                    next_idx += 1
                    continue
            break
        next_start = markers[next_idx].start() if next_idx < total else length
        idx = next_idx
        out.append(text[cursor:start])

        token_end = next_start
        for pos in range(start, next_start):
            if text[pos] in _URI_TOKEN_DELIMS:
                token_end = pos
                break

        is_ipv6_host = False
        scan_start = start
        if start < token_end and text[start] == "[" and not text.startswith(_REDACTED, start):
            close_br = text.find("]", start, token_end)
            if close_br > start + 1:
                inner_br = text[start + 1 : close_br]
                if ":" in inner_br and all(ch in _IPV6_BRACKET_CHARS for ch in inner_br):
                    is_ipv6_host = True
                    scan_start = close_br + 1

        first_sep = token_end
        first_colon = -1
        last_at_auth = -1
        for pos in range(scan_start, token_end):
            ch = text[pos]
            if ch in ("/", "\\", "?", "#"):
                first_sep = pos
                break
            if ch == ":" and first_colon == -1:
                first_colon = pos
            elif ch == "@":
                last_at_auth = pos

        redact_end = -1
        if last_at_auth != -1:
            if text[start:last_at_auth] != _REDACTED:
                redact_end = last_at_auth
        elif first_sep < token_end:
            is_redacted_prefix = text.startswith(_REDACTED, start)
            if first_colon != -1:
                after_colon = text[first_colon + 1 : first_sep]
                is_port = _is_valid_port(after_colon)
                is_slash_at_host = text[first_sep : first_sep + 2] == "/@" and not is_ipv6_host
                should_scan_path_at = not is_port or is_slash_at_host or is_redacted_prefix
            else:
                should_scan_path_at = is_redacted_prefix
            if should_scan_path_at:
                path_end = token_end
                q_pos = -1
                for pos in range(first_sep, token_end):
                    ch = text[pos]
                    if ch in _URI_PATH_AT_DELIMS:
                        path_end = pos
                        break
                    if ch in ("?", "#") and q_pos == -1:
                        q_pos = pos
                sep_ch = text[first_sep]
                if sep_ch in ("/", "\\"):
                    search_end = q_pos if q_pos != -1 else path_end
                    candidate = text.rfind("@", first_sep, search_end)
                    if candidate != -1:
                        redact_end = candidate
                elif sep_ch in ("?", "#"):
                    candidate = text.rfind("@", first_sep, path_end)
                    if candidate != -1 and "=" not in text[first_sep:candidate]:
                        redact_end = candidate

        if redact_end != -1:
            out.append(_REDACTED)
            cursor = redact_end
        else:
            cursor = start

    out.append(text[cursor:])
    return "".join(out)


def _strip_matching_quotes(value: str) -> tuple[str, str]:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1], value[0]
    return value, ""


def _wrap_redacted(raw_value: str) -> str:
    inner, quote = _strip_matching_quotes(raw_value)
    if inner == _REDACTED:
        return raw_value
    if quote:
        return quote + _REDACTED + quote
    return _REDACTED


def _looks_like_auth_token(token: str) -> bool:
    if token == _REDACTED:
        return False
    if _REDACTED in token:
        return True
    if len(token) >= 16:
        return True
    if len(token) < 4:
        return False
    has_upper = False
    has_lower = False
    for ch in token:
        if ch.isdigit() or ch in "._~+/=-":
            return True
        if "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
    return has_upper and has_lower


def _scan_escaped_quoted_end(text: str, pos: int, eol: int) -> tuple[int, int, int, int]:
    """Return (val_start, close_start, close_end, opener_bs) or (-1, -1, -1, -1)."""
    q_pos = pos
    while q_pos < eol and text[q_pos] == "\\":
        q_pos += 1
    if q_pos >= eol or text[q_pos] not in ('"', "'"):
        return -1, -1, -1, -1
    opener_bs = q_pos - pos
    if (opener_bs + 1) & opener_bs != 0:
        return -1, -1, -1, -1
    q_char = text[q_pos]
    mod = 2 * (opener_bs + 1)
    i = q_pos + 1
    while i < eol:
        ch = text[i]
        if ch == "\\":
            bs_end = i + 1
            while bs_end < eol and text[bs_end] == "\\":
                bs_end += 1
            if bs_end < eol and text[bs_end] == q_char:
                if (bs_end - i) % mod == opener_bs:
                    return q_pos + 1, i, bs_end + 1, opener_bs
                i = bs_end + 1
                continue
            i = bs_end
            continue
        if ch == q_char and opener_bs == 0:
            return q_pos + 1, i, i + 1, opener_bs
        i += 1
    return q_pos + 1, -1, -1, opener_bs


def _advance_to_delim(text: str, start: int, limit: int, delim_re: re.Pattern[str]) -> int:
    pos = start
    red_len = len(_REDACTED)
    while pos < limit:
        m = delim_re.search(text, pos, limit)
        if m is None:
            return limit
        end = m.end()
        if m.group(0) == "]" and end - red_len >= start and text[end - red_len : end] == _REDACTED:
            pos = end
            continue
        return m.start()
    return limit


def _redact_auth_headers(text: str) -> str:
    out: list[str] = []
    cursor = 0
    length = len(text)
    while cursor < length:
        m = _AUTH_HEADER_RE.search(text, cursor)
        if m is None:
            break
        pos = m.end()
        eol = text.find("\n", pos)
        if eol == -1:
            eol = length
        if pos >= eol:
            out.append(text[cursor:eol])
            cursor = eol
            continue
        is_quoted_key = bool(m.group(2))
        out.append(text[cursor:pos])
        val_start, close_start, close_end, _opener_bs = _scan_escaped_quoted_end(text, pos, eol)
        if val_start != -1:
            if close_start == -1:
                out.append(_REDACTED)
                cursor = eol
                continue
            inner = text[val_start:close_start]
            after = close_end
            while after < eol and text[after] in (" ", "\t"):
                after += 1
            has_trailing = after < eol and text[after] not in _AUTH_JSON_DELIMS
            if has_trailing:
                if is_quoted_key:
                    smug_end = _advance_to_delim(text, after, eol, _AUTH_JSON_DELIM_RE)
                    out.append(text[pos:val_start] + _REDACTED + text[close_start:close_end])
                    cursor = smug_end
                else:
                    out.append(_REDACTED)
                    cursor = eol
            else:
                if inner.strip() in _SAFE_AUTH_VALUES:
                    out.append(text[pos:close_end])
                else:
                    out.append(text[pos:val_start] + _REDACTED + text[close_start:close_end])
                cursor = close_end
        else:
            val_end = _advance_to_delim(text, pos, eol, _AUTH_JSON_DELIM_RE) if is_quoted_key else eol
            raw_val = text[pos:val_end]
            if raw_val.strip() in _SAFE_AUTH_VALUES:
                out.append(raw_val)
            else:
                out.append(_REDACTED)
            cursor = val_end
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_bare_slash_at(text: str) -> str:
    if ("/@" not in text and "@/" not in text) or ":" not in text:
        return text
    out: list[str] = []
    out_cursor = 0
    scan_pos = 0
    length = len(text)
    while scan_pos < length:
        m = _BARE_SLASH_AT_RE.search(text, scan_pos)
        if m is None:
            break
        replace_end = m.start()
        at_pos = replace_end + 1 if m.group(0) == "/@" else replace_end
        tok_start = replace_end
        while tok_start > scan_pos and text[tok_start - 1] not in _BARE_SLASH_AT_BACK_DELIMS:
            tok_start -= 1
        prefix = text[tok_start:replace_end]
        if "://" in prefix or prefix.startswith("//"):
            scan_pos = at_pos + 1
            continue
        colon = text.find(":", tok_start, replace_end)
        if colon > tok_start and colon + 1 < replace_end and text[colon + 1] != "/":
            if text[tok_start:colon].lower() != "mailto":
                out.append(text[out_cursor:tok_start])
                out.append(_REDACTED)
                out_cursor = at_pos
                scan_pos = at_pos + 1
                continue
        scan_pos = at_pos + 1
    if not out:
        return text
    out.append(text[out_cursor:])
    return "".join(out)


def _redact_redacted_at_smuggle(text: str) -> str:
    if _REDACTED not in text or "@" not in text:
        return text
    out: list[str] = []
    cursor = 0
    length = len(text)
    red_len = len(_REDACTED)
    while cursor < length:
        idx = text.find(_REDACTED, cursor)
        if idx == -1:
            break
        after = idx + red_len
        if after >= length or text[after] not in (":", "@", "/"):
            cursor = after
            continue
        if text[after : after + 3] == "://":
            cursor = after + 3
            continue
        tok_end = after
        last_at = -1
        while tok_end < length:
            ch = text[tok_end]
            if ch in _URI_TOKEN_DELIMS or ch in _URI_PATH_AT_DELIMS or ch in ("&", "?", "#"):
                break
            if ch == "@":
                last_at = tok_end
            tok_end += 1
        if last_at == -1 or (text[after] == "@" and last_at == after):
            cursor = tok_end
            continue
        out.append(text[cursor:idx])
        out.append(_REDACTED)
        cursor = last_at
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _secret_header_repl(m: re.Match[str]) -> str:
    header, raw_val = m.group(1), m.group(2)
    if raw_val.strip() == _REDACTED:
        return m.group(0)
    return "%s: %s" % (header, _REDACTED)


def _redact_auth_schemes(text: str) -> str:
    out: list[str] = []
    cursor = 0
    pos = 0
    length = len(text)
    while pos < length:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            break
        scheme, sep, token = m.group(1), m.group(2), m.group(3)
        if _REDACTED in token:
            scan = m.end()
            smug_end = -1
            while scan < length:
                nm = _AUTH_TOKEN_NEXT_RE.match(text, scan)
                if nm is None:
                    break
                next_tok = nm.group(1)
                if next_tok == _REDACTED:
                    scan = nm.end()
                    continue
                if next_tok.lower() in _AUTH_SCHEME_KEYWORDS:
                    break
                if _REDACTED in next_tok:
                    smug_end = nm.end()
                    scan = nm.end()
                    continue
                if _looks_like_auth_token(next_tok):
                    smug_end = nm.end()
                break
            if smug_end != -1 or token != _REDACTED:
                end_pos = smug_end if smug_end != -1 else m.end()
                out.append(text[cursor : m.start()])
                out.append("%s%s%s" % (scheme, sep, _REDACTED))
                cursor = end_pos
                pos = end_pos
                continue
            pos = scan
            continue
        if _looks_like_auth_token(token):
            out.append(text[cursor : m.start()])
            out.append("%s%s%s" % (scheme, sep, _REDACTED))
            cursor = m.end()
        pos = m.end()
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _digest_auth_repl(m: re.Match[str]) -> str:
    params = m.group(2)
    if _DIGEST_MARKER_RE.search(params) is None:
        return m.group(0)
    return "%s %s" % (m.group(1), _REDACTED)


def _webhook_repl(m: re.Match[str]) -> str:
    prefix = m.group(1) or m.group(2)
    return prefix + _REDACTED


def _kv_repl(m: re.Match[str], *, strict_colon: bool) -> str:
    key_token, sep, raw_val = m.group(1), m.group(2), m.group(3)
    inner, quote = _strip_matching_quotes(raw_val)
    if inner == _REDACTED:
        return m.group(0)
    if not strict_colon and "=" not in sep and not quote:
        key_name = key_token.strip("\"'")
        if _STRICT_SECRET_KEY_RE.match(key_name) is None and not _looks_like_auth_token(inner):
            return m.group(0)
    return key_token + sep + _wrap_redacted(raw_val)


def _redact_secrets_plain(text: str) -> str:
    text = _redact_uris(text)
    text = _redact_bare_slash_at(text)
    text = _redact_redacted_at_smuggle(text)
    low = text.lower()
    has_colon = ":" in text
    has_eq = "=" in text
    if has_colon and "authorization" in low:
        text = _redact_auth_headers(text)
    if has_colon and ("cookie" in low or "key" in low or "token" in low):
        text = _SECRET_HEADER_RE.sub(_secret_header_repl, text)
    if "bearer" in low or "basic" in low:
        text = _redact_auth_schemes(text)
    if has_eq and "digest" in low:
        text = _DIGEST_AUTH_RE.sub(_digest_auth_repl, text)
    if "aws4_request" in text:
        text = _SIGV4_SCOPE_RE.sub(_REDACTED, text)
    if "hooks.slack.com" in text or "discord" in text:
        text = _WEBHOOK_URL_RE.sub(_webhook_repl, text)
    if any(hint in text for hint in _VENDOR_HINTS):
        text = _VENDOR_SECRET_RE.sub(_REDACTED, text)
    if "pair" in low:
        text = _ADB_PAIR_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    if "--" in text:
        text = _CLI_FLAG_RE.sub(lambda m: m.group(1) + m.group(2) + _wrap_redacted(m.group(3)), text)
    if has_colon or has_eq:
        low_after = text.lower()
        if any(hint in low_after for hint in _KV_HINTS):
            if has_colon and ('"' in text or "'" in text):
                text = _QUOTED_KV_RE.sub(lambda m: _kv_repl(m, strict_colon=True), text)
            text = _UNQUOTED_KV_RE.sub(lambda m: _kv_repl(m, strict_colon=False), text)
        if "key=" in low_after:
            text = _QUERY_KEY_PARAM_RE.sub(lambda m: m.group(1) + _wrap_redacted(m.group(2)), text)
    return text


def _unquote_bounded(value: str, max_rounds: int = 3) -> str:
    cur = value
    for _ in range(max_rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _key_is_secret(dec_key: str) -> bool:
    if len(dec_key) < 3:
        return False
    tail = dec_key
    for delim in _KEY_TAIL_DELIMS:
        idx = tail.rfind(delim)
        if idx != -1:
            tail = tail[idx + 1 :]
    if len(tail) < 3:
        return False
    tl = tail.lower()
    if tl in _GENERIC_SECRET_KEY_SET:
        return True
    if any(hint in tl for hint in _KV_HINTS) and _STRICT_SECRET_KEY_RE.match(tail) is not None:
        return True
    return tl == "key" and ("?" in dec_key or "&" in dec_key)


def _encoded_kv_repl(m: re.Match[str]) -> str:
    raw_key, raw_val = m.group(1), m.group(2)
    if "%" not in raw_key and "%" not in raw_val:
        return m.group(0)
    if "%" not in raw_key:
        rk_low = raw_key.lower()
        key_is_secret = len(rk_low) >= 3 and (
            rk_low in _GENERIC_SECRET_KEY_SET
            or (any(hint in rk_low for hint in _KV_HINTS) and _STRICT_SECRET_KEY_RE.match(raw_key) is not None)
        )
        if not key_is_secret and _ENCODED_FAST_HINT_RE.search(raw_val) is None:
            return m.group(0)
        dec_key = raw_key
    else:
        dec_key = _unquote_bounded(raw_key)
        key_is_secret = _key_is_secret(dec_key)
    dec_val = _unquote_bounded(raw_val)
    if dec_val == _REDACTED:
        return m.group(0)
    val_low = dec_val.lower()
    if dec_val.startswith("//") and "@" in dec_val:
        probe = "%s=%s" % (dec_key, dec_val)
        if _redact_secrets_plain(probe) != probe:
            return "%s=%s" % (raw_key, _REDACTED)
    if "://" not in val_low and not val_low.startswith("mailto:") and _BARE_USER_PASS_AT_RE.match(dec_val) is not None:
        return "%s=%s" % (raw_key, _REDACTED)
    has_hint = (
        key_is_secret
        or _ENCODED_VAL_HINT_RE.search(dec_val) is not None
        or ("=" in val_low and any(hint in val_low for hint in _KV_HINTS))
    )
    if not has_hint:
        return m.group(0)
    val_for_probe = dec_val.replace("+", " ") if ("bearer+" in val_low or "basic+" in val_low) else dec_val
    probe = "%s=%s" % (dec_key, val_for_probe)
    if _redact_secrets_plain(probe) != probe:
        return "%s=%s" % (raw_key, _REDACTED)
    return m.group(0)


def _decode_eq_key(text: str, start: int, floor: int, cur_sep_is_query: bool) -> tuple[str, bool]:
    if start - floor < 3:
        return "", False
    tok_start = start
    while tok_start > floor and text[tok_start - 1] not in _BARE_SLASH_AT_BACK_DELIMS:
        if text[tok_start - 1] == "/":
            break
        tok_start -= 1
    raw_key = text[tok_start:start]
    dec_key = _unquote_bounded(raw_key) if "%" in raw_key else raw_key
    return dec_key, _key_is_secret(dec_key) or (cur_sep_is_query and dec_key.lower() == "key")


def _find_eq_val_end(text: str, start: int, val_start: int, limit: int, has_next: bool) -> tuple[int, int, bool]:
    """Return (tok_end, next_sep_end, next_sep_is_query) using single compiled stop regex."""
    pos = start
    red_len = len(_REDACTED)
    while pos < limit:
        sm = _ENCODED_EQ_STOP_RE.search(text, pos, limit)
        if sm is None:
            return limit, -1, False
        tok = sm.group(0)
        end = sm.end()
        if tok[0] == "%":
            if has_next:
                tl = tok.lower()
                return sm.start(), end, (tl.endswith("26") or tl.endswith("3f"))
            pos = end
            continue
        if tok == "]" and end - red_len >= val_start and text[end - red_len : end] == _REDACTED:
            pos = end
            continue
        return sm.start(), -1, tok in ("?", "&")
    return limit, -1, False


def _redact_encoded_eq_segments(text: str) -> str:
    if "3d" not in text.lower():
        return text
    matches = list(_ENCODED_EQ_RE.finditer(text))
    if not matches:
        return text
    out: list[str] = []
    cursor = 0
    key_floor = 0
    prev_sep_is_query = False
    length = len(text)
    total = len(matches)
    idx = 0
    while idx < total:
        m = matches[idx]
        if m.start() < cursor:
            idx += 1
            continue
        val_start = m.end()
        next_idx = idx + 1
        scan_pos = val_start
        dec_key: str | None = None
        key_is_secret: bool | None = None
        cur_sep_is_query = prev_sep_is_query
        next_sep_end = -1
        next_sep_is_query = False
        while True:
            has_next = next_idx < total
            next_limit = matches[next_idx].start() if has_next else length
            tok_end, sep_end, sep_is_q = _find_eq_val_end(text, scan_pos, val_start, next_limit, has_next)
            if tok_end < next_limit or not has_next:
                next_sep_end = sep_end
                next_sep_is_query = sep_is_q
                break
            if key_is_secret is None:
                dec_key, key_is_secret = _decode_eq_key(text, m.start(), key_floor, cur_sep_is_query)
            if key_is_secret:
                scan_pos = matches[next_idx].end()
                next_idx += 1
                continue
            tok_end = next_limit
            break

        raw_val = text[val_start:tok_end]
        idx = next_idx
        prev_floor = key_floor
        key_floor = next_sep_end if next_sep_end != -1 else max(key_floor, tok_end)
        prev_sep_is_query = next_sep_is_query
        if not raw_val:
            continue
        dec_val = _unquote_bounded(raw_val) if "%" in raw_val else raw_val
        if dec_val == _REDACTED:
            continue
        if key_is_secret is None or dec_key is None:
            dec_key, key_is_secret = _decode_eq_key(text, m.start(), prev_floor, cur_sep_is_query)
        should_redact = False
        if key_is_secret:
            should_redact = True
        elif "@" in dec_val or "=" in dec_val or ":" in dec_val or "//" in dec_val or "b" in dec_val.lower():
            val_low = dec_val.lower()
            if (
                "@" in dec_val
                and "://" not in val_low
                and not val_low.startswith("mailto:")
                and _BARE_USER_PASS_AT_RE.match(dec_val) is not None
            ):
                should_redact = True
            elif _ENCODED_VAL_HINT_RE.search(dec_val) is not None or (
                "=" in val_low and any(hint in val_low for hint in _KV_HINTS)
            ):
                val_for_probe = dec_val.replace("+", " ") if ("bearer+" in val_low or "basic+" in val_low) else dec_val
                probe = "%s=%s" % (dec_key, val_for_probe)
                if _redact_secrets_plain(probe) != probe:
                    should_redact = True
        if should_redact:
            out.append(text[cursor:val_start])
            out.append(_REDACTED)
            cursor = tok_end

    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_encoded_segments(text: str) -> str:
    if "%" not in text:
        return text
    text = _ENCODED_KV_RE.sub(_encoded_kv_repl, text)
    if "%" not in text:
        return text
    text = _redact_encoded_eq_segments(text)
    if "%" not in text:
        return text
    markers = list(_ENCODED_URI_MARKER_RE.finditer(text))
    if not markers:
        return text

    out: list[str] = []
    cursor = 0
    length = len(text)
    total = len(markers)
    for idx, m in enumerate(markers):
        if m.start() < cursor:
            continue
        tok_start = m.start()
        while tok_start > cursor and text[tok_start - 1] not in _ENCODED_URI_BACK_DELIMS:
            tok_start -= 1
        next_limit = markers[idx + 1].start() if idx + 1 < total else length
        tok_end = m.end()
        while tok_end < next_limit and text[tok_end] not in _URI_TOKEN_DELIMS:
            tok_end += 1
        raw = text[tok_start:tok_end]
        out.append(text[cursor:tok_start])
        if "%" in raw:
            decoded = _unquote_bounded(raw)
            probe = ("x" + decoded) if decoded.startswith("=") else decoded
            if _redact_secrets_plain(probe) != probe:
                out.append("=" + _REDACTED if raw.startswith("=") else _REDACTED)
            else:
                out.append(raw)
        else:
            out.append(raw)
        cursor = tok_end
    out.append(text[cursor:])
    return "".join(out)


def sanitize_diagnostic(text: str | bytes | None) -> str:
    """Redact secrets and strip ANSI/control/BiDi/line-separator chars in O(N)."""
    if text is None:
        return ""
    if type(text) is bytes:
        text = text.decode("utf-8", errors="replace")
    elif type(text) is not str:
        raise TypeError("text must be str, bytes, or None")
    if not text:
        return ""
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_secrets_plain(cleaned)
    cleaned = _redact_encoded_segments(cleaned)
    return cleaned


# --- Input validation & command execution helpers ---------------------------


def _validate_run_command(run_command: Any) -> Callable[..., Any]:
    if not callable(run_command):
        raise TypeError("run_command must be callable")
    return run_command


def _validate_timeout(timeout: Any) -> int:
    if type(timeout) not in (int, float):
        raise TypeError("timeout must be int or float")
    if not math.isfinite(timeout):
        raise ValueError("timeout must be finite")
    if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        raise ValueError("timeout must be in (0, %d]" % MAX_TIMEOUT_SECONDS)
    if type(timeout) is int:
        return timeout
    return int(math.ceil(timeout))


def _validate_device(device: Any) -> str:
    if type(device) is not str:
        raise TypeError("device must be str")
    if not device or len(device) > MAX_DEVICE_LEN:
        raise ValueError("device must be a non-empty string up to %d chars" % MAX_DEVICE_LEN)
    if device != device.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if _has_forbidden_unicode(device):
        raise ValueError("device contains forbidden control or format characters")
    if _SAFE_DEVICE_RE.match(device) is None:
        raise ValueError("device contains unsupported characters: %s" % sanitize_diagnostic(device))
    return device


def _validate_connect_endpoint(device: str) -> str:
    if " " in device:
        raise ValueError("adb connect endpoint must not contain spaces")
    ipv6 = _IPV6_TARGET_RE.match(device)
    if ipv6 is not None:
        if not _is_valid_port(ipv6.group(2)):
            raise ValueError("invalid port in adb connect endpoint: %s" % sanitize_diagnostic(device))
        return device
    hp = _HOST_PORT_RE.match(device)
    if hp is None or not _is_valid_port(hp.group(2)):
        raise ValueError("invalid adb connect endpoint: %s" % sanitize_diagnostic(device))
    return device


def _validate_shell_cmd(shell_cmd: Any) -> str:
    if type(shell_cmd) is not str:
        raise TypeError("shell_cmd must be str")
    if not shell_cmd.strip():
        raise ValueError("shell_cmd must be a non-empty string")
    if len(shell_cmd) > MAX_SHELL_CMD_LEN:
        raise ValueError("shell_cmd exceeds max length of %d chars" % MAX_SHELL_CMD_LEN)
    if _has_forbidden_unicode(shell_cmd, allow_newlines=True):
        raise ValueError("shell_cmd contains forbidden control or format characters")
    return shell_cmd


def _validate_identifier(value: Any, label: str) -> str:
    if type(value) is not str:
        raise TypeError("%s must be str" % label)
    if not value or len(value) > MAX_IDENTIFIER_LEN:
        raise ValueError("%s must be a non-empty string up to %d chars" % (label, MAX_IDENTIFIER_LEN))
    if _has_forbidden_unicode(value):
        raise ValueError("%s contains forbidden control or format characters" % label)
    if _IDENTIFIER_RE.match(value) is None:
        raise ValueError("invalid %s: %s" % (label, sanitize_diagnostic(value)))
    return value


def _validate_package(package: Any) -> str:
    return _validate_identifier(package, "package")


def _validate_permission(permission: Any) -> str:
    return _validate_identifier(permission, "permission")


def _validate_appop(op: Any) -> str:
    if type(op) is not str:
        raise TypeError("op must be str")
    if not op or _has_forbidden_unicode(op) or _APPOP_RE.match(op) is None:
        raise ValueError("invalid appop: %s" % sanitize_diagnostic(op))
    return op


def _validate_appop_mode(mode: Any) -> str:
    if type(mode) is not str:
        raise TypeError("mode must be str")
    if mode not in VALID_APPOPS_MODES:
        raise ValueError("invalid appops mode: %s" % sanitize_diagnostic(mode))
    return mode


def _validate_standby_bucket(bucket: Any) -> str:
    if type(bucket) is not str:
        raise TypeError("bucket must be str")
    if _has_forbidden_unicode(bucket):
        raise ValueError("bucket contains forbidden control or format characters")
    if bucket in VALID_STANDBY_BUCKETS:
        return bucket
    if bucket.isascii() and bucket.isdigit() and 0 <= int(bucket) <= 50:
        return bucket
    raise ValueError("invalid standby bucket: %s" % sanitize_diagnostic(bucket))


def _validate_settings_namespace(namespace: Any) -> str:
    if type(namespace) is not str:
        raise TypeError("namespace must be str")
    if namespace not in VALID_SETTINGS_NAMESPACES:
        raise ValueError("invalid settings namespace: %s" % sanitize_diagnostic(namespace))
    return namespace


def _validate_settings_key(key: Any) -> str:
    if type(key) is not str:
        raise TypeError("key must be str")
    if not key or _has_forbidden_unicode(key) or _SETTINGS_KEY_RE.match(key) is None:
        raise ValueError("invalid settings key: %s" % sanitize_diagnostic(key))
    return key


def _validate_settings_value(value: Any) -> str:
    if type(value) is not str:
        raise TypeError("value must be str")
    if len(value) > MAX_SETTINGS_VALUE_LEN:
        raise ValueError("value exceeds max length of %d chars" % MAX_SETTINGS_VALUE_LEN)
    if _has_forbidden_unicode(value):
        raise ValueError("value contains forbidden control or format characters")
    return value


def _coerce_output(value: Any, max_chars: int = MAX_OUTPUT_CHARS) -> str:
    if value is None:
        return ""
    if type(value) is bytes:
        return value[:max_chars].decode("utf-8", errors="replace")
    if type(value) is str:
        return value[:max_chars]
    raise TypeError("command output must be str, bytes, or None")


def _exec_adb(
    run_command: Callable[..., Any],
    argv: list[str],
    timeout: int | float = DEFAULT_FAST_TIMEOUT,
) -> tuple[int, str, str]:
    validated_fn = _validate_run_command(run_command)
    validated_timeout = _validate_timeout(timeout)
    if type(argv) is not list or len(argv) < 2:
        raise ValueError("argv must be a list of at least 2 strings")
    for idx, arg in enumerate(argv):
        if type(arg) is not str:
            raise TypeError("argv[%d] must be str" % idx)
        allow_nl = idx == len(argv) - 1 and len(argv) >= 5 and argv[3] == "shell"
        if _has_forbidden_unicode(arg, allow_newlines=allow_nl):
            raise ValueError("argv[%d] contains forbidden control or format characters" % idx)

    result = run_command_with_timeout(validated_fn, list(argv), timeout=validated_timeout)
    if type(result) not in (tuple, list) or len(result) != 3:
        raise ValueError("run_command must return a 3-tuple of (rc, stdout, stderr)")
    rc, raw_out, raw_err = result
    if type(rc) is not int:
        raise ValueError("run_command return code must be int")
    out = _coerce_output(raw_out)
    err = _coerce_output(raw_err)
    if rc == 124:
        err = sanitize_diagnostic(err)
    return rc, out, err


# --- Public ADB helpers -----------------------------------------------------


def normalize_adb_output(text: str | bytes | None) -> str:
    return _coerce_output(text).replace("\r", "").strip()


def adb_connect(
    run_command: Callable[..., Any],
    device: str,
    timeout: int | float = DEFAULT_FAST_TIMEOUT,
) -> tuple[int, str, str]:
    """Best-effort adb connect; ignored for USB serials."""
    validated_fn = _validate_run_command(run_command)
    validated_device = _validate_device(device)
    validated_timeout = _validate_timeout(timeout)
    if ":" not in validated_device:
        return 0, "", ""
    endpoint = _validate_connect_endpoint(validated_device)
    return _exec_adb(validated_fn, ["adb", "connect", endpoint], timeout=validated_timeout)


def adb_shell(
    run_command: Callable[..., Any],
    device: str,
    shell_cmd: str,
    timeout: int | float = DEFAULT_FAST_TIMEOUT,
) -> tuple[int, str, str]:
    validated_fn = _validate_run_command(run_command)
    validated_device = _validate_device(device)
    validated_cmd = _validate_shell_cmd(shell_cmd)
    validated_timeout = _validate_timeout(timeout)
    return _exec_adb(validated_fn, ["adb", "-s", validated_device, "shell", validated_cmd], timeout=validated_timeout)


def package_installed(run_command: Callable[..., Any], device: str, package: str) -> bool:
    validated_pkg = _validate_package(package)
    quoted_pkg = shlex.quote(validated_pkg)
    rc, out, _err = adb_shell(
        run_command,
        device,
        "pm list packages --user 0 %s" % quoted_pkg,
    )
    if rc != 0:
        return False
    needle = "package:%s" % validated_pkg
    needle_prefix = needle + " "
    return any(
        stripped == needle or stripped.startswith(needle_prefix)
        for line in normalize_adb_output(out).splitlines()
        for stripped in (line.strip(),)
    )


MONKEY_LAUNCH_KEEPING_ROTATION = (
    "r=$(settings get system accelerometer_rotation 2>/dev/null); "
    "monkey -p %s -c android.intent.category.LAUNCHER 1 2>/dev/null; rc=$?; "
    'case "$r" in 0|1) settings put system accelerometer_rotation "$r" ;; esac; exit $rc'
)


def monkey_launch(run_command: Callable[..., Any], device: str, package: str) -> tuple[int, str, str]:
    """Force-start an app via monkey so its permission controller initializes.

    Android 13+ (SDK 33+) requires the permission controller to have run
    at least once before ``pm grant`` takes effect for POST_NOTIFICATIONS.
    Without this, ``pm grant`` returns 0 (success) but the permission
    stays ``granted=false`` in dumpsys.  Calling monkey with the LAUNCHER
    category is the lightest way to un-stop the package.

    monkey releases the rotation lock when it exits (thawRotation), which
    turned auto-rotate back on at every deploy; the setting is read first and
    put back afterwards.
    """
    validated_pkg = _validate_package(package)
    return adb_shell(run_command, device, MONKEY_LAUNCH_KEEPING_ROTATION % shlex.quote(validated_pkg))


def pm_grant(
    run_command: Callable[..., Any],
    device: str,
    package: str,
    permission: str,
) -> tuple[bool, str]:
    validated_pkg = _validate_package(package)
    validated_perm = _validate_permission(permission)
    if permission_granted(run_command, device, validated_pkg, validated_perm):
        return False, "already"
    if not permission_requested(run_command, device, validated_pkg, validated_perm):
        return False, "not_requested"
    rc, out, err = adb_shell(
        run_command,
        device,
        "pm grant %s %s" % (shlex.quote(validated_pkg), shlex.quote(validated_perm)),
    )
    combined = normalize_adb_output(out + err).lower()
    if rc == 0:
        return True, "granted"
    if "already" in combined:
        return False, "already"
    return False, sanitize_diagnostic(combined) or "failed"


def parse_permission_granted(dumpsys_output: str | bytes | None, permission: str) -> bool:
    """Return whether user 0 has ``permission`` in package dump output."""
    validated_perm = _validate_permission(permission)
    current = False
    needle = validated_perm + ":"
    for line in normalize_adb_output(dumpsys_output).splitlines():
        stripped = line.strip()
        if stripped.startswith(needle):
            suffix = stripped[len(needle) :]
            if "granted=true" in suffix:
                return True
            if "granted=false" in suffix:
                return False
            current = True
            continue
        if current and stripped.startswith("granted="):
            return stripped == "granted=true"
        if stripped == "--":
            break
    return False


def permission_granted(run_command: Callable[..., Any], device: str, package: str, permission: str) -> bool:
    validated_perm = _validate_permission(permission)
    rc, out, _err = dumpsys_package(run_command, device, package)
    return rc == 0 and parse_permission_granted(out, validated_perm)


def permission_requested(run_command: Callable[..., Any], device: str, package: str, permission: str) -> bool:
    validated_perm = _validate_permission(permission)
    rc, out, _err = dumpsys_package(run_command, device, package)
    if rc != 0:
        return False
    needle = validated_perm + ":"
    return any(
        line.strip() == validated_perm or line.strip().startswith(needle)
        for line in normalize_adb_output(out).splitlines()
    )


def parse_appops_mode(output: str | bytes | None) -> str:
    text = normalize_adb_output(output).lower()
    if "allow" in text:
        return "allow"
    if "ignore" in text:
        return "ignore"
    if "deny" in text:
        return "deny"
    if "default" in text:
        return "default"
    return text


def appops_get(run_command: Callable[..., Any], device: str, package: str, op: str) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    validated_op = _validate_appop(op)
    return adb_shell(
        run_command,
        device,
        "cmd appops get %s %s" % (shlex.quote(validated_pkg), shlex.quote(validated_op)),
    )


def appops_set(
    run_command: Callable[..., Any],
    device: str,
    package: str,
    op: str,
    mode: str,
) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    validated_op = _validate_appop(op)
    validated_mode = _validate_appop_mode(mode)
    return adb_shell(
        run_command,
        device,
        "cmd appops set %s %s %s"
        % (shlex.quote(validated_pkg), shlex.quote(validated_op), shlex.quote(validated_mode)),
    )


def deviceidle_whitelist(run_command: Callable[..., Any], device: str) -> list[str]:
    rc, out, _err = adb_shell(run_command, device, "dumpsys deviceidle whitelist")
    if rc != 0:
        return []
    return [line.strip() for line in normalize_adb_output(out).splitlines() if line.strip()]


def deviceidle_whitelisted(run_command: Callable[..., Any], device: str, package: str) -> bool:
    validated_pkg = _validate_package(package)
    return any(
        part.strip() == validated_pkg for line in deviceidle_whitelist(run_command, device) for part in line.split(",")
    )


def deviceidle_whitelist_add(run_command: Callable[..., Any], device: str, package: str) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    return adb_shell(
        run_command,
        device,
        "dumpsys deviceidle whitelist +%s" % shlex.quote(validated_pkg),
    )


def deviceidle_whitelist_remove(run_command: Callable[..., Any], device: str, package: str) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    return adb_shell(
        run_command,
        device,
        "dumpsys deviceidle whitelist -%s" % shlex.quote(validated_pkg),
    )


def standby_bucket_get(run_command: Callable[..., Any], device: str, package: str) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    return adb_shell(run_command, device, "am get-standby-bucket %s" % shlex.quote(validated_pkg))


def standby_bucket_set(
    run_command: Callable[..., Any],
    device: str,
    package: str,
    bucket: str,
) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    validated_bucket = _validate_standby_bucket(bucket)
    return adb_shell(
        run_command,
        device,
        "am set-standby-bucket %s %s" % (shlex.quote(validated_pkg), shlex.quote(validated_bucket)),
    )


def dumpsys_package(run_command: Callable[..., Any], device: str, package: str) -> tuple[int, str, str]:
    validated_pkg = _validate_package(package)
    return adb_shell(run_command, device, "dumpsys package %s" % shlex.quote(validated_pkg))


def parse_ungranted_runtime_permissions(dumpsys_output: str | bytes | None) -> list[str]:
    """Return permission names still granted=false in dumpsys package output.

    Only user 0 counts (fleet apps run there; work profiles and private spaces
    follow as later ``User N:`` blocks or ``--``-separated sections). Two
    layouts exist: the older one puts ``name:`` and ``granted=...`` on separate
    lines; current Android prints ``name: granted=false, flags=[...]`` on one
    line under ``runtime permissions:``. Reading only the older layout made
    grant_all_runtime a silent no-op on every current device (2026-09-30).
    """
    text = normalize_adb_output(dumpsys_output)
    perms: list[str] = []
    current: str | None = None
    in_user0 = True  # first section is user 0
    in_runtime = False
    for line in text.splitlines():
        stripped = line.strip()
        # Section separator between user profiles
        if stripped == "--":
            in_user0 = False
            continue
        user = _USER_SECTION_RE.match(stripped)
        if user:
            in_user0 = user.group(1) == "0"
            in_runtime = False
            continue
        if not in_user0:
            continue
        if stripped.endswith("permissions:"):
            in_runtime = stripped == "runtime permissions:"
            continue
        inline = _INLINE_PERM_RE.match(stripped)
        if inline:
            if in_runtime and inline.group(2) == "false":
                perms.append(inline.group(1))
            continue
        name = _MULTILINE_PERM_RE.match(stripped)
        if name:
            current = name.group(1)
            continue
        if current and stripped.startswith("granted="):
            if stripped == "granted=false":
                perms.append(current)
            current = None
    return sorted(set(perms))


def ungranted_runtime_permissions(run_command: Callable[..., Any], device: str, package: str) -> list[str]:
    rc, out, _err = dumpsys_package(run_command, device, package)
    if rc != 0:
        return []
    return parse_ungranted_runtime_permissions(out)


def settings_get(run_command: Callable[..., Any], device: str, namespace: str, key: str) -> tuple[int, str, str]:
    validated_ns = _validate_settings_namespace(namespace)
    validated_key = _validate_settings_key(key)
    return adb_shell(
        run_command,
        device,
        "settings get %s %s" % (shlex.quote(validated_ns), shlex.quote(validated_key)),
    )


def settings_put(
    run_command: Callable[..., Any],
    device: str,
    namespace: str,
    key: str,
    value: str,
) -> tuple[int, str, str]:
    validated_ns = _validate_settings_namespace(namespace)
    validated_key = _validate_settings_key(key)
    validated_val = _validate_settings_value(value)
    return adb_shell(
        run_command,
        device,
        "settings put %s %s %s" % (shlex.quote(validated_ns), shlex.quote(validated_key), shlex.quote(validated_val)),
    )


TAILNET_PREFIX_FIRST_OCTET = 100
TAILNET_SECOND_OCTET_RANGE = range(64, 128)  # 100.64.0.0/10, Tailscale's CGNAT block


def is_tailnet_ipv4(addr: Any) -> bool:
    """True when ``addr`` is a dotted IPv4 inside 100.64.0.0/10."""
    if type(addr) is not str or len(addr) > 64 or _has_forbidden_unicode(addr):
        return False
    parts = addr.strip().split(".")
    if len(parts) != 4:
        return False
    octets: list[int] = []
    for p in parts:
        if not p or len(p) > 3 or not p.isascii() or not p.isdigit():
            return False
        if len(p) > 1 and p.startswith("0"):
            return False
        val = int(p)
        if val < 0 or val > 255:
            return False
        octets.append(val)
    return octets[0] == TAILNET_PREFIX_FIRST_OCTET and octets[1] in TAILNET_SECOND_OCTET_RANGE


def parse_tailnet_ipv4(ip_addr_output: str | bytes | None) -> str | None:
    """Tailnet IPv4 held by a tunN/tailscaleN interface in ``ip -4 -o addr show`` output.

    Android gives Tailscale's VpnService whatever TUN index is free, so any tunN
    (or tailscale0) counts. Returns None when no such interface holds an address
    in 100.64.0.0/10, which is the state of an installed but never-logged-in or
    disconnected client.
    """
    for line in normalize_adb_output(ip_addr_output).splitlines():
        fields = line.split()
        if "inet" not in fields:
            continue
        idx = fields.index("inet")
        if idx < 1 or idx + 1 >= len(fields):
            continue
        iface = fields[idx - 1]
        if not (iface.startswith("tun") or iface.startswith("tailscale")):
            continue
        addr = fields[idx + 1].split("/", 1)[0]
        if is_tailnet_ipv4(addr):
            return addr
    return None


def device_tailnet_ipv4(run_command: Callable[..., Any], device: str) -> str | None:
    rc, out, _err = adb_shell(run_command, device, "ip -4 -o addr show 2>/dev/null")
    if rc != 0:
        return None
    return parse_tailnet_ipv4(out)
