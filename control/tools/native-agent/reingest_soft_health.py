#!/usr/bin/env python3
"""Re-post soft_health.jsonl to OpenObserve (catch-up after outages / bad auth).

Vector is the live path; this is the manual / recovery path when:
  - OpenObserve was down for days and sink buffer was cleared
  - 401 Unauthorized dropped events (Vector treats auth as non-retriable)
  - operator wants to re-seed the ``soft_health`` stream from disk SSOT

Never deletes or truncates the JSONL. Skips corrupt lines. Batches POSTs with
retries on 5xx / connection errors (not on permanent 4xx except 429).

Usage:
  sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py
  sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py --since 2026-07-20T00:00:00Z
  sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py --dry-run

The target is passed as `python3 <script>` rather than `./<script>`: the broker
audits the command by basename and refuses an argument containing a path
separator.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import errno
import http.client
import ipaddress
import json
import math
import os
import re
import stat
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

REPO = Path(__file__).resolve().parents[3]
_CONTROL_LIB = str(REPO / "control" / "lib")
if _CONTROL_LIB not in sys.path:
    sys.path.insert(0, _CONTROL_LIB)
import stats  # noqa: E402


def _join(*parts: str) -> str:
    return "".join(parts)


# The /oo prefix is NOT universal: ZO_BASE_URI remaps every OpenObserve HTTP
# route under it, and serverapps.py sets it to "/oo" only when a Caddy public
# host exists, "" otherwise (Choice E / D7-ROUTES-E). Hardcoding "/oo" sends this
# tool to a 404 on a host serving at the root. Read the same env var the Ansible
# roles and the Vector sink read, so all four agree by construction.
_OO_BASE_URI = os.environ.get("OPENOBSERVE_BASE_URI", "")
DEFAULT_URI = f"http://127.0.0.1:5080{_OO_BASE_URI}/api/default/soft_health/_json"
BATCH = 50
MAX_ATTEMPTS = 12
MAX_ATTEMPTS_LIMIT = 60
MAX_BATCH_ROWS = 5000
MAX_BATCH_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = 1 * 1024 * 1024
MAX_RESPONSE_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_KEYS_PER_OBJECT = 1024
MAX_JSON_NODES = 10000
MAX_JSON_INT_DIGITS = 4300
MAX_PATH_LEN = 4096
MAX_URI_LEN = 2048
MAX_BASE_URI_LEN = 512
MAX_CRED_LEN = 4096
MAX_SINCE_LEN = 64
MAX_DIAG_LEN = 512
REQUEST_TIMEOUT_SECONDS = 60.0
MAX_TIMEOUT_SECONDS = 300.0
MAX_BACKOFF_SECONDS = 60
_READ_CHUNK_BYTES = 65536

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_SEP_CHARS = frozenset({"\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"})
_REDACTED = "[REDACTED]"

_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SINCE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})?)?$")
_JSON_STR_SCAN_RE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')

# ANSI / OSC / DCS / SOS / PM / APC / 2-byte ESC sequences with bounded quantifiers (O(N)).
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]{0,256}(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c\r\n]{0,256}(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b\[|\x9b)[0-?]{0,64}[ -/]{0,16}[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_ASCII_CTRL_STRIP_RE = re.compile(r"[\x00-\x08\x0e-\x1f\x7f]")
_ASCII_WS_TO_LF_RE = re.compile(r"[\r\x0b\x0c]")

_PEM_BEGIN_RE = re.compile(_join(r"-{5}BEGIN (?:[A-Z0-9]{1,24} ){0,4}", "PRIV", "ATE ", "KEY(?: BLOCK)?-{5}"))
_PEM_END_RE = re.compile(_join(r"-{5}END (?:[A-Z0-9]{1,24} ){0,4}", "PRIV", "ATE ", "KEY(?: BLOCK)?-{5}"))

_URI_SCHEME_RE = re.compile(r"(?:\[REDACTED\]|[A-Za-z][A-Za-z0-9+.-]{0,31})://")
_PCT1_SCHEME_RE = re.compile(r"(?:\[REDACTED\]|[A-Za-z][A-Za-z0-9+.-]{0,31})%3a%2f%2f", re.IGNORECASE)
_PCT2_SCHEME_RE = re.compile(r"(?:\[REDACTED\]|[A-Za-z][A-Za-z0-9+.-]{0,31})%253a%252f%252f", re.IGNORECASE)
_PROTO_REL_CREDS_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s=\"'(&?]))//"
    r"(\[{1,8}REDACTED\]+(?::[^/\s?#\"'<>()\[\]{},;]{0,256}|@[^/\s?#\"'<>()\[\]{},;]{0,256}"
    r"|[^/\s?#\"'<>()\[\]{},;:@]{1,256})"
    r"|[^/\s?#\"'<>()\[\]{},;:@]{0,128}:[^/\s?#\"'<>()\[\]{},;]{0,256})"
    r"@(?=[A-Za-z0-9\[/])"
)
_BARE_AT_SLASH_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])"
    r"(\[{1,8}REDACTED\]+(?::[^\s/\"'<>()\[\]{},;]{0,128}|@[^\s/\"'<>()\[\]{},;]{0,128}"
    r"|[^\s/:@\"'<>()\[\]{},;]{1,128})"
    r"|[^\s/:@\"'<>()\[\]{},;]{1,64}:[^\s/\"'<>()\[\]{},;]{0,128})@/"
)
_BARE_Q_NEXT_KEY_RE = re.compile(
    r"(?:(?<=^)|(?<=[?&;\s\"',({])|(?<=%2[36])|(?<=%3[bBfF])|(?<=%252[36])|(?<=%253[bBfF]))"
    r"((?:next|redirect|return|return_to|url|uri|target|dest|goto|continue|callback)(?:=|%(?:25)?3[dD]))",
    re.IGNORECASE,
)
_BARE_Q_NEXT_VAL_RE = re.compile(r"((?:\[{1,8}REDACTED\]+|[^&\s\"'<>()\[\]{},;]){1,512})")
_ENC_COLON_RE = re.compile(r"%253a|%3a", re.IGNORECASE)
_ENC_AT_RE = re.compile(r"%2540|%40|@", re.IGNORECASE)
_ENC_SLASH_RE = re.compile(r"%252f|%2f|/", re.IGNORECASE)
_URI_STOP_RE = re.compile(r"[ \t\n\"')]},;?#]")
_PCT1_BOUNDARY_TOKS = frozenset(
    {
        "%20",
        "%22",
        "%23",
        "%26",
        "%27",
        "%28",
        "%29",
        "%2c",
        "%2f",
        "%3a",
        "%3b",
        "%3c",
        "%3d",
        "%3e",
        "%3f",
        "%5b",
        "%5d",
        "%7b",
        "%7d",
    }
)
_PCT2_BOUNDARY_TOKS = frozenset(f"%25{tok[1:]}" for tok in _PCT1_BOUNDARY_TOKS)
_PCT1_QUERY_TOKS = frozenset({"%23", "%26", "%3b", "%3f"})
_PCT2_QUERY_TOKS = frozenset(f"%25{tok[1:]}" for tok in _PCT1_QUERY_TOKS)
_PCT1_VALUE_STOPS = frozenset({"%20", "%22", "%23", "%26", "%27", "%2c", "%3b", "%3f", "%0a", "%0d"})
_PCT2_VALUE_STOPS = frozenset(f"%25{tok[1:]}" for tok in _PCT1_VALUE_STOPS)

_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:proxy-authorization|authorization|set-cookie|cookie|"
    r"x-api-key|x-auth-token|x-access-token|x-amz-security-token)"
    r"(\\{0,3}[\"'])?[ \t]*[:=][ \t]*",
    re.IGNORECASE,
)
_KV_KEY_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])"
    r"|(?<=%2[0236789cCfF])"
    r"|(?<=%3[aAbBcCdDeEfF])"
    r"|(?<=%5[bBdD])"
    r"|(?<=%7[bBdD])"
    r"|(?<=%252[0236789cCfF])"
    r"|(?<=%253[aAbBcCdDeEfF])"
    r"|(?<=%255[bBdD])"
    r"|(?<=%257[bBdD]))"
    r"([A-Za-z](?:[A-Za-z0-9_-]|%(?:25)?(?:5[fF]|2[dD])){0,63})"
    r"(\\{0,3}[\"'])?[ \t]*([:=]|%(?:25)?3[dD])[ \t]*"
)
_SCHEME_RED_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Bearer|Basic|Digest|Hawk|AWS4-HMAC-SHA256)[ \t]+",
    re.IGNORECASE,
)
_KV_CONT_RE = re.compile(r"[ \t]*[A-Za-z_][A-Za-z0-9_-]{0,31}=")
_AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-amz-security-token",
    }
)
_SECRET_KEY_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "access_key",
        "access-key",
        "secret_key",
        "secret-key",
        "private_key",
        "private-key",
        "client_secret",
        "client-secret",
        "auth_token",
        "auth-token",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "bearer_token",
        "bearer-token",
        "session_token",
        "session-token",
        "csrf_token",
        "csrf-token",
        "session_id",
        "session-id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "signature",
        "sig",
        "credential",
        "credentials",
    }
)
_SECRET_KEY_SUFFIXES = (
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_secret",
    "-secret",
    "_token",
    "-token",
    "_api_key",
    "-api-key",
    "_apikey",
    "-apikey",
    "_access_key",
    "-access-key",
    "_secret_key",
    "-secret-key",
    "_private_key",
    "-private-key",
    "_passphrase",
    "-passphrase",
    "_signature",
    "-signature",
    "_credential",
    "-credential",
    "_session_id",
    "-session-id",
    "_sessionid",
    "-sessionid",
)

_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Bearer[ \t]+)(?:\[REDACTED\]\]*|[A-Za-z0-9._~+/=-]{1,4096})",
    re.IGNORECASE,
)
_BASIC_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Basic[ \t]+)"
    r"(?:\[REDACTED\]\]*|(?!(?:auth|authentication|realm)\b)"
    r"(?=[A-Za-z0-9+/=-]*[0-9A-Z+/=])[A-Za-z0-9+/=-]{4,4096})",
    re.IGNORECASE,
)
_DIGEST_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Digest[ \t]+)"
    r"(?:\[REDACTED\]\]*|[A-Za-z_][A-Za-z0-9_-]{0,31}=(?:\\?\"[^\"\n]{0,512}\"|[^\s,\n]{1,512})"
    r"(?:[ \t]*,[ \t]*[A-Za-z_][A-Za-z0-9_-]{0,31}=(?:\\?\"[^\"\n]{0,512}\"|[^\s,\n]{1,512}))*)",
    re.IGNORECASE,
)
_HAWK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Hawk[ \t]+)"
    r"(?:\[{1,8}REDACTED\]+|[A-Za-z_][A-Za-z0-9_-]{0,31}=(?:\\?\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'|[^\s,\n]{1,512})"
    r"(?:[ \t]*,[ \t]*[A-Za-z_][A-Za-z0-9_-]{0,31}=(?:\\?\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'|[^\s,\n]{1,512}))*)",
    re.IGNORECASE,
)
_SIGV4_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(AWS4-HMAC-SHA256[ \t]+)"
    r"(?:\[REDACTED\]\]*|(?:Credential|SignedHeaders|Signature)=[^\s,\n]{1,512}"
    r"(?:[ \t]*,[ \t]*(?:Credential|SignedHeaders|Signature)=[^\s,\n]{1,512}){0,8})",
    re.IGNORECASE,
)
_SIGV4_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Credential=)[^,\s\"'&\n]{1,256}/aws4_request",
    re.IGNORECASE,
)
_SLACK_HOOK_HINT = _join("hooks", ".slack")
_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(hooks",
        r"\.slack",
        r"(?:-gov)?\.com",
        r"(?:/|%2[fF]|%252[fF])",
        r"services",
        r"(?:/|%2[fF]|%252[fF]))",
        r"(?:\[{1,8}REDACTED\]+[A-Za-z0-9_-]{0,256}|",
        r"[A-Za-z0-9_-]{1,64}(?:/|%2[fF]|%252[fF])",
        r"[A-Za-z0-9_-]{1,64}(?:/|%2[fF]|%252[fF])",
        r"[A-Za-z0-9_-]{1,256})",
    ),
    re.IGNORECASE,
)

_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "|".join(
        [
            _join(
                "(?:",
                "AK",
                "IA",
                "|",
                "AS",
                "IA",
                "|",
                "AR",
                "OA",
                "|",
                "AI",
                "DA",
                "|",
                "AB",
                "IA",
                "|",
                "AG",
                "PA",
                "|",
                "AN",
                "PA",
                "|",
                "AN",
                "VA",
                "|",
                "AP",
                "KA",
                ")[0-9A-Z]{16}",
            ),
            _join("gh", "[pousr]_", "[A-Za-z0-9_]{20,255}"),
            _join("github", "_pat_", "[A-Za-z0-9_]{20,255}"),
            _join("gl", "pat-", "[0-9A-Za-z_-]{16,255}"),
            _join("sk", "-ant-", "[A-Za-z0-9_-]{12,255}"),
            _join("sk", "-proj-", "[A-Za-z0-9_-]{12,255}"),
            _join("sk", "-", "[A-Za-z0-9_-]{20,255}"),
            _join("sk", "_live_", "[0-9A-Za-z]{16,255}"),
            _join("sk", "_test_", "[0-9A-Za-z]{16,255}"),
            _join("rk", "_live_", "[0-9A-Za-z]{16,255}"),
            _join("rk", "_test_", "[0-9A-Za-z]{16,255}"),
            _join("AI", "za", "[0-9A-Za-z_-]{20,64}"),
            _join("xo", "x[bpare]-", "[0-9A-Za-z-]{10,255}"),
            _join("hf", "_", "[0-9A-Za-z]{20,255}"),
            _join("npm", "_", "[0-9A-Za-z]{20,255}"),
            _join("SG", r"\.", "[0-9A-Za-z_-]{16,128}", r"\.", "[0-9A-Za-z_-]{16,128}"),
            r"eyJ[A-Za-z0-9_-]{10,2048}\.eyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,2048}",
        ]
    )
    + r")(?![A-Za-z0-9_-])"
)
_REDACTED_DOUBLE_BRACKET_RE = re.compile(r"\[REDACTED\]\]+")


class ReingestInputError(ValueError):
    """Raised when CLI args, env vars, URLs, or input files fail validation."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Basic Auth credentials are never forwarded."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _has_forbidden_unicode(value: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in value)


def _has_surrogate(value: str) -> bool:
    return any("\ud800" <= ch <= "\udfff" for ch in value)


def _strip_controls_keep_lf(text: str) -> str:
    if "\x1b" in text or any(c in text for c in ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")):
        text = _ANSI_RE.sub("", text)
    if text.isascii():
        text = _ASCII_WS_TO_LF_RE.sub("\n", text).replace("\t", " ")
        return _ASCII_CTRL_STRIP_RE.sub("", text)
    out: list[str] = []
    for ch in text:
        if " " <= ch <= "~":
            out.append(ch)
        elif ch == "\n":
            out.append("\n")
        elif ch == "\t":
            out.append(" ")
        elif ch in _LINE_SEP_CHARS:
            out.append("\n")
        elif unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    parts: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : begin.start()])
        end = _PEM_END_RE.search(text, begin.end())
        parts.append(_REDACTED)
        if end is None:
            break
        pos = end.end()
    return "".join(parts)


def _is_valid_port_digits(text: str) -> bool:
    return text.isdigit() and 1 <= len(text) <= 5 and 1 <= int(text) <= 65535


def _find_uri_span_end(
    text: str,
    start: int,
    hard_limit: int,
    *,
    encoded_stops: tuple[str, ...],
) -> int:
    stop_match = _URI_STOP_RE.search(text, start, hard_limit)
    end = hard_limit if stop_match is None else stop_match.start()
    if encoded_stops:
        low = text[start:end].lower()
        for tok in encoded_stops:
            found = low.find(tok)
            if found != -1:
                cand = start + found
                if cand < end:
                    end = cand
    return end


def _redacted_marker_prefix_end(text: str, start: int, *, allow_leading_slashes: bool = False) -> int:
    """If text[start:] begins with (optional slashes and) '[+REDACTED]+', return index after closing ']' run."""
    n = len(text)
    i = start
    if allow_leading_slashes:
        while i < n and text[i] == "/":
            i += 1
    if i >= n or text[i] != "[":
        return -1
    while i < n and text[i] == "[":
        i += 1
    if not text.startswith("REDACTED]", i):
        return -1
    i += len("REDACTED]")
    while i < n and text[i] == "]":
        i += 1
    return i


def _redact_scheme_uris(
    text: str,
    scheme_re: re.Pattern[str],
    *,
    slash_tokens: tuple[str, ...],
    at_tokens: tuple[str, ...],
    encoded_stops: tuple[str, ...],
) -> str:
    at_low = tuple(a.lower() for a in at_tokens)
    text_low = text.lower()
    # Precompute next candidate offset per '@' token; drop absent tokens immediately (strict O(N)).
    active_at: list[str] = []
    at_next: list[int] = []
    for tok in at_low:
        pos = text_low.find(tok, 0)
        if pos != -1:
            active_at.append(tok)
            at_next.append(pos)
    if not at_next:
        return text
    next_at_pos = min(at_next)
    single_at = active_at[0] if len(active_at) == 1 else ""

    matches = list(scheme_re.finditer(text))
    if not matches:
        return text

    n = len(text)
    parts: list[str] = []
    cursor = 0
    idx = 0
    m_count = len(matches)
    slash_low = tuple(s.lower() for s in slash_tokens)
    single_slash = slash_low[0] if len(slash_low) == 1 else ""
    colon_toks = (":", "%3a", "%253a") if encoded_stops else (":",)

    def _find_first(hay_low: str, toks: tuple[str, ...], start_off: int = 0) -> tuple[int, int]:
        best_pos = -1
        best_len = 0
        for tok in toks:
            pos = hay_low.find(tok, start_off)
            if pos != -1 and (best_pos == -1 or pos < best_pos):
                best_pos = pos
                best_len = len(tok)
        return best_pos, best_len

    def _find_last(hay_low: str, toks: list[str], end_off: int) -> int:
        best_pos = -1
        for tok in toks:
            pos = hay_low.rfind(tok, 0, end_off)
            if pos > best_pos:
                best_pos = pos
        return best_pos

    while idx < m_count:
        m = matches[idx]
        if m.start() < cursor:
            idx += 1
            continue
        auth_start = m.end()
        if next_at_pos < auth_start:
            if single_at:
                next_at_pos = text_low.find(single_at, auth_start)
                if next_at_pos == -1:
                    break
            else:
                next_at_pos = -1
                for t_i, tok in enumerate(active_at):
                    cached = at_next[t_i]
                    if cached != -1 and cached < auth_start:
                        cached = text_low.find(tok, auth_start)
                        at_next[t_i] = cached
                    if cached != -1 and (next_at_pos == -1 or cached < next_at_pos):
                        next_at_pos = cached
                if next_at_pos == -1:
                    break

        hard_limit = n
        if idx + 1 < m_count:
            nxt = matches[idx + 1]
            nxt_end = nxt.end()
            is_scheme_before_at = False
            if nxt_end < n and text_low[nxt_end] in ("/", "@", "%"):
                # Handle slash-only / scheme-in-password form like scheme://user://@host
                nxt_after = text_low[nxt_end : nxt_end + 16]
                pos_check = 0
                while pos_check < len(nxt_after):
                    matched_slash = False
                    for st in slash_low:
                        if nxt_after.startswith(st, pos_check):
                            pos_check += len(st)
                            matched_slash = True
                            break
                    if matched_slash:
                        continue
                    for at in active_at:
                        if nxt_after.startswith(at, pos_check):
                            is_scheme_before_at = True
                            break
                    break
            if is_scheme_before_at:
                hard_limit = n if idx + 2 >= m_count else matches[idx + 2].start()
            else:
                hard_limit = nxt.start()

        if next_at_pos >= hard_limit:
            idx += 1
            continue

        span_end = _find_uri_span_end(text, auth_start, hard_limit, encoded_stops=encoded_stops)
        if next_at_pos >= span_end:
            idx += 1
            continue

        span_low = text_low[auth_start:span_end]
        at_pos = next_at_pos - auth_start

        if single_slash:
            slash_pos = span_low.find(single_slash)
            slash_len = 1 if slash_pos != -1 else 0
        else:
            slash_pos, slash_len = _find_first(span_low, slash_low)
        redact_end = -1
        if slash_pos == -1 or at_pos < slash_pos:
            # Standard authority userinfo, including '@' inside passwords and user:pw@/
            limit = len(span_low) if slash_pos == -1 else slash_pos
            last_at = span_low.rfind(single_at, 0, limit) if single_at else _find_last(span_low, active_at, limit)
            if last_at != -1:
                redact_end = auth_start + last_at
        else:
            # Possible slash inside password before '@' (e.g. user:/@host or user:p/w@host)
            before_slash = span_low[:slash_pos]
            colon_search_start = 0
            if before_slash.startswith("["):
                close_br = before_slash.find("]")
                colon_search_start = len(before_slash) if close_br == -1 else close_br + 1
            colon_pos, colon_len = _find_first(before_slash, colon_toks, colon_search_start)
            if colon_pos != -1:
                pw_prefix = before_slash[colon_pos + colon_len :]
                # Check slash-only password right after colon: user:/@host, user://@host
                scan = slash_pos
                while scan < len(span_low):
                    adv = 0
                    for st in slash_low:
                        if span_low.startswith(st, scan):
                            adv = len(st)
                            break
                    if adv == 0:
                        break
                    scan += adv
                after_slashes_is_at = any(span_low.startswith(at, scan) for at in active_at)
                if pw_prefix == "" and after_slashes_is_at:
                    redact_end = auth_start + scan
                elif not _is_valid_port_digits(pw_prefix):
                    # Non-port text after colon followed by slash and '@' before span end
                    if single_slash:
                        next_slash = span_low.find(single_slash, at_pos + 1)
                    else:
                        next_slash, _ns_len = _find_first(span_low, slash_low, at_pos + 1)
                    limit = len(span_low) if next_slash == -1 else next_slash
                    last_at = (
                        span_low.rfind(single_at, 0, limit) if single_at else _find_last(span_low, active_at, limit)
                    )
                    if last_at != -1 and slash_len > 0:
                        redact_end = auth_start + last_at

        if redact_end != -1:
            existing = text[auth_start:redact_end]
            parts.append(text[cursor:auth_start])
            parts.append(existing if existing == _REDACTED else _REDACTED)
            cursor = redact_end
        idx += 1

    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_uri_creds(text: str) -> str:
    text = _redact_scheme_uris(
        text,
        _URI_SCHEME_RE,
        slash_tokens=("/",),
        at_tokens=("@", "%40", "%2540"),
        encoded_stops=(),
    )
    if "%" in text:
        text = _redact_scheme_uris(
            text,
            _PCT1_SCHEME_RE,
            slash_tokens=("%2f", "/"),
            at_tokens=("%40", "%2540", "@"),
            encoded_stops=("%26", "&", "%3f", "%23"),
        )
        text = _redact_scheme_uris(
            text,
            _PCT2_SCHEME_RE,
            slash_tokens=("%252f", "%2f", "/"),
            at_tokens=("%2540", "%40", "@"),
            encoded_stops=("%2526", "%26", "&", "%253f", "%2523", "%3f", "%23"),
        )

    def _repl_proto_rel(match: re.Match[str]) -> str:
        userinfo = match.group(1)
        if userinfo == _REDACTED:
            return match.group(0)
        return f"//{_REDACTED}@"

    def _repl_bare_at_slash(match: re.Match[str]) -> str:
        userinfo = match.group(1)
        if userinfo == _REDACTED:
            return match.group(0)
        return f"{_REDACTED}@/"

    if "@" in text:
        if "//" in text:
            text = _PROTO_REL_CREDS_RE.sub(_repl_proto_rel, text)
        if "@/" in text:
            text = _BARE_AT_SLASH_RE.sub(_repl_bare_at_slash, text)
    if "@" not in text and "%40" not in text.lower() and "%2540" not in text.lower():
        return text
    parts: list[str] = []
    cursor = 0
    for km in _BARE_Q_NEXT_KEY_RE.finditer(text):
        if km.start() < cursor:
            continue
        val_m = _BARE_Q_NEXT_VAL_RE.match(text, km.end())
        if val_m is None:
            continue
        key_eq = km.group(1)
        full_val = val_m.group(1)
        val = full_val
        if "%" in key_eq:
            low_val = full_val.lower()
            stop_idx = len(full_val)
            for tok in _PCT2_VALUE_STOPS:
                found = low_val.find(tok)
                if found != -1 and found < stop_idx:
                    stop_idx = found
            for tok in _PCT1_VALUE_STOPS:
                found = low_val.find(tok)
                if found != -1 and found < stop_idx:
                    stop_idx = found
            val = full_val[:stop_idx]
        if (
            _URI_SCHEME_RE.search(val) is not None
            or _PCT1_SCHEME_RE.search(val) is not None
            or _PCT2_SCHEME_RE.search(val) is not None
        ):
            continue
        slash_m = _ENC_SLASH_RE.search(val)
        auth_limit = len(val) if slash_m is None else slash_m.start()
        at_matches = list(_ENC_AT_RE.finditer(val, 0, auth_limit))
        if not at_matches:
            continue
        last_at = at_matches[-1].start()
        prefix = val[:last_at]
        if prefix == _REDACTED:
            continue
        has_colon = ":" in prefix or _ENC_COLON_RE.search(prefix) is not None
        is_redacted_prefix = _redacted_marker_prefix_end(prefix, 0) != -1
        if not has_colon and not is_redacted_prefix and len(at_matches) < 2:
            continue
        parts.append(text[cursor : km.end()])
        parts.append(_REDACTED)
        cursor = km.end() + last_at
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _match_open_quote(text: str, pos: int) -> tuple[str, str, int]:
    """Return (open_quote_token, quote_char, backslash_count) or ('', '', -1)."""
    n = len(text)
    if pos >= n:
        return "", "", -1
    bs = 0
    while pos + bs < n and text[pos + bs] == "\\":
        bs += 1
    if pos + bs < n and text[pos + bs] in ('"', "'"):
        qch = text[pos + bs]
        # Accept unescaped quote (bs=0), JSON-escaped quote (bs=1), or double-escaped (bs=3).
        if bs in (0, 1, 3):
            return text[pos : pos + bs + 1], qch, bs
    return "", "", -1


def _find_close_quote(text: str, start: int, qch: str, expected_bs: int) -> tuple[int, int]:
    """Return (content_end, after_close_quote) stopping at LF or matching quote."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i
        if ch == "\\":
            bs = 0
            while i + bs < n and text[i + bs] == "\\":
                bs += 1
            if i + bs < n and text[i + bs] == qch:
                if bs == expected_bs:
                    return i, i + bs + 1
                if bs < expected_bs:
                    # Outer JSON closing quote ended an unclosed inner value.
                    return i, i
                if expected_bs == 0:
                    if bs % 2 == 0:
                        return i + bs, i + bs + 1
                    i += bs + 1
                    continue
                if bs % 2 == 0:
                    return i + bs, i + bs
                i += bs + 1
                continue
            i += bs
            continue
        if ch == qch:
            if expected_bs == 0:
                return i, i + 1
            return i, i
        i += 1
    return n, n


def _consume_unquoted_value(text: str, start: int, *, single_token: bool) -> int:
    n = len(text)
    if single_token:
        marker_end = _redacted_marker_prefix_end(text, start)
        i = start if marker_end == -1 else marker_end
        while i < n:
            ch = text[i]
            if ch in " \t\n&\"'<>(),;}\r]":
                break
            i += 1
        return i
    end = text.find("\n", start)
    return n if end == -1 else end


def _normalize_kv_key(raw_key: str) -> str:
    low = raw_key.lower()
    if "%" not in low:
        return low
    return low.replace("%255f", "_").replace("%5f", "_").replace("%252d", "-").replace("%2d", "-")


def _has_encoded_boundary_before(text_low: str, pos: int) -> bool:
    if pos >= 5 and text_low[pos - 5 : pos] in _PCT2_BOUNDARY_TOKS:
        return True
    if pos >= 3 and text_low[pos - 3 : pos] in _PCT1_BOUNDARY_TOKS:
        return True
    return False


def _has_encoded_query_boundary_before(text_low: str, pos: int) -> bool:
    if pos >= 5 and text_low[pos - 5 : pos] in _PCT2_QUERY_TOKS:
        return True
    if pos >= 3 and text_low[pos - 3 : pos] in _PCT1_QUERY_TOKS:
        return True
    return False


def _consume_kv_unquoted_value(
    text: str,
    text_low: str,
    start: int,
    *,
    stop_encoded: bool,
    stop_url_delims: bool,
    stop_slash: bool,
) -> int:
    n = len(text)
    marker_end = _redacted_marker_prefix_end(text, start, allow_leading_slashes=True)
    i = start if marker_end == -1 else marker_end
    while i < n:
        ch = text[i]
        if ch in " \t\n&\"'<>(),;}\r]":
            break
        if stop_url_delims and ch in "?#":
            break
        if stop_slash and ch == "/":
            break
        if stop_encoded and ch == "%":
            if i + 5 <= n and text_low[i : i + 5] in _PCT2_VALUE_STOPS:
                break
            if i + 3 <= n and text_low[i : i + 3] in _PCT1_VALUE_STOPS:
                break
        i += 1
    return i


def _consume_smuggled_header_tail(text: str, pos: int, *, bs: int) -> int:
    """If a quoted auth header value is followed by smuggled text, return end offset; else -1."""
    n = len(text)
    if pos >= n:
        return -1
    j = pos
    while j < n and text[j] in " \t":
        j += 1
    if j >= n or text[j] == "\n":
        return -1
    if j == pos:
        if text[j] in ('"', "'") and bs == 0:
            pass
        elif text[j] == "\\" and bs > 0:
            k = 0
            while j + k < n and text[j + k] == "\\":
                k += 1
            if not (k == bs and j + k < n and text[j + k] in ('"', "'")):
                return -1
        else:
            return -1
    elif text[j] in ",;})>]":
        return -1
    elif bs > 0 and text[j] in ('"', "'"):
        return -1
    elif bs > 0 and text[j] == "\\":
        k = 0
        while j + k < n and text[j + k] == "\\":
            k += 1
        if k < bs and j + k < n and text[j + k] in ('"', "'"):
            return -1

    end = j
    while end < n:
        ch = text[end]
        if ch == "\n":
            break
        if bs > 0 and ch in ('"', "'"):
            break
        if bs > 0 and ch == "\\":
            k = 0
            while end + k < n and text[end + k] == "\\":
                k += 1
            if k < bs and end + k < n and text[end + k] in ('"', "'"):
                break
            end += k
            if end < n and text[end] != "\n":
                end += 1
            continue
        end += 1
    return end


def _consume_scheme_kv_value(text: str, pos: int) -> int:
    n = len(text)
    vq, vqch, vbs = _match_open_quote(text, pos)
    if vq:
        _, end = _find_close_quote(text, pos + len(vq), vqch, vbs)
        return end
    marker_end = _redacted_marker_prefix_end(text, pos)
    i = pos if marker_end == -1 else marker_end
    while i < n:
        ch = text[i]
        if ch in " \t\n,;})>\"'\\]":
            break
        i += 1
    return i


def _consume_standalone_redacted_tail(text: str, pos: int, *, allow_kv_commas: bool) -> int:
    """If a standalone auth scheme starts with [REDACTED], consume any smuggled tail."""
    n = len(text)
    open_q, qch, open_bs = _match_open_quote(text, pos)
    if open_q:
        val_start = pos + len(open_q)
        marker_end = _redacted_marker_prefix_end(text, val_start)
        if marker_end == -1:
            return -1
        c_end, after_close = _find_close_quote(text, marker_end, qch, open_bs)
        if c_end != marker_end:
            return -1
        i = after_close
    else:
        marker_end = _redacted_marker_prefix_end(text, pos)
        if marker_end == -1:
            return -1
        open_bs = -1
        i = marker_end

    while i < n:
        j = i
        while j < n and text[j] in " \t":
            j += 1
        if j >= n or text[j] == "\n":
            break
        ch = text[j]
        if ch in ",;})>]":
            if allow_kv_commas and ch == ",":
                km = _KV_CONT_RE.match(text, j + 1)
                if km is not None:
                    i = _consume_scheme_kv_value(text, km.end()) if km.end() < n else km.end()
                    continue
            break
        if ch == "\\":
            k = 0
            while j + k < n and text[j + k] == "\\":
                k += 1
            if j + k < n and text[j + k] in ('"', "'"):
                if open_bs == -1 or k <= open_bs:
                    break
            j += k
            if j < n and text[j] != "\n":
                j += 1
            i = j
            continue
        if ch in ('"', "'"):
            if open_bs > 0:
                break
            _, i = _find_close_quote(text, j + 1, ch, 0)
            continue
        while j < n and text[j] not in " \t\n,;})>]\"'\\=":
            j += 1
        if j < n and text[j] == "=" and j > i:
            j = _consume_scheme_kv_value(text, j + 1)
        elif j < n and text[j] == "]":
            while j < n and text[j] == "]":
                j += 1
        i = j
    return i


def _redact_standalone_redacted_schemes(text: str) -> str:
    if _REDACTED not in text:
        return text
    parts: list[str] = []
    cursor = 0
    for m in _SCHEME_RED_PREFIX_RE.finditer(text):
        if m.start() < cursor:
            continue
        scheme = m.group(1).lower()
        end = _consume_standalone_redacted_tail(
            text,
            m.end(),
            allow_kv_commas=scheme in ("digest", "hawk", "aws4-hmac-sha256"),
        )
        if end != -1:
            parts.append(text[cursor : m.end()])
            parts.append(_REDACTED)
            cursor = end
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _normalize_redacted_value(raw: str) -> str:
    if raw == "":
        return ""
    if raw == _REDACTED:
        return _REDACTED
    if raw.startswith(_REDACTED) and all(ch == "]" for ch in raw[len(_REDACTED) :]):
        return _REDACTED
    return _REDACTED


def _redact_headers_and_kv(text: str) -> str:
    low = text.lower()
    # Pass A: Authorization / Proxy-Authorization / Cookie / token headers.
    if any(name in low for name in _AUTH_HEADER_NAMES):
        parts: list[str] = []
        cursor = 0
        for m in _AUTH_HEADER_RE.finditer(text):
            if m.start() < cursor:
                continue
            header_raw = m.group(0).lower()
            single_token = header_raw.startswith("x-")
            val_start = m.end()
            parts.append(text[cursor:val_start])
            open_q, qch, bs = _match_open_quote(text, val_start)
            if open_q:
                content_start = val_start + len(open_q)
                content_end, after_close = _find_close_quote(text, content_start, qch, bs)
                close_tok = text[content_end:after_close]
                raw_val = text[content_start:content_end]
                smug_end = _consume_smuggled_header_tail(text, after_close, bs=bs)
                if smug_end != -1:
                    if bs > 0:
                        parts.append(open_q)
                        parts.append(_REDACTED)
                        parts.append(close_tok)
                    else:
                        parts.append(_REDACTED)
                    cursor = smug_end
                else:
                    parts.append(open_q)
                    parts.append(_normalize_redacted_value(raw_val))
                    parts.append(close_tok)
                    cursor = after_close
            else:
                val_end = _consume_unquoted_value(text, val_start, single_token=single_token)
                raw_val = text[val_start:val_end]
                if raw_val.strip() == "":
                    parts.append(raw_val)
                else:
                    parts.append(_normalize_redacted_value(raw_val.rstrip(" \t")))
                    trailing_len = len(raw_val) - len(raw_val.rstrip(" \t"))
                    if trailing_len:
                        parts.append(raw_val[-trailing_len:])
                cursor = val_end
        parts.append(text[cursor:])
        text = "".join(parts)
        low = text.lower()

    # Pass B: generic secret key=value / encoded query/fragment / matrix params / JSON "key": "val".
    if not any(hint in low for hint in ("pass", "pwd", "secret", "token", "key", "sig", "cred", "sess")):
        return text
    parts = []
    cursor = 0
    for m in _KV_KEY_RE.finditer(text):
        if m.start() < cursor:
            continue
        key_low = _normalize_kv_key(m.group(1))
        if key_low in _AUTH_HEADER_NAMES:
            continue
        sep_low = m.group(3).lower()
        enc_sep = sep_low.startswith("%")
        is_q_key = (
            enc_sep
            or (m.start() > 0 and text[m.start() - 1] in "?&#;")
            or _has_encoded_query_boundary_before(low, m.start())
        )
        if key_low == "key":
            if not is_q_key:
                continue
        elif key_low not in _SECRET_KEY_EXACT and not key_low.endswith(_SECRET_KEY_SUFFIXES):
            continue
        val_start = m.end()
        parts.append(text[cursor:val_start])
        enc_boundary = _has_encoded_boundary_before(low, m.start())
        is_matrix_sess = key_low in ("jsessionid", "phpsessid", "aspsessionid") or (
            m.start() > 0 and text[m.start() - 1] == ";"
        )
        open_q, qch, bs = ("", "", -1) if enc_sep else _match_open_quote(text, val_start)
        if open_q:
            content_start = val_start + len(open_q)
            content_end, after_close = _find_close_quote(text, content_start, qch, bs)
            close_tok = text[content_end:after_close]
            raw_val = text[content_start:content_end]
            parts.append(open_q)
            parts.append(_normalize_redacted_value(raw_val))
            parts.append(close_tok)
            cursor = after_close
        else:
            val_end = _consume_kv_unquoted_value(
                text,
                low,
                val_start,
                stop_encoded=enc_sep or enc_boundary,
                stop_url_delims=enc_sep or enc_boundary or is_matrix_sess or is_q_key,
                stop_slash=is_matrix_sess,
            )
            raw_val = text[val_start:val_end]
            parts.append(_normalize_redacted_value(raw_val))
            cursor = val_end
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_diag_pass(text: str) -> str:
    if "-----BEGIN " in text:
        text = _redact_pem_blocks(text)
    if "@" in text or "%" in text:
        text = _redact_uri_creds(text)
    low = text.lower()
    if ":" in text or "=" in text or "%3d" in low or "%253d" in low:
        text = _redact_headers_and_kv(text)
        low = text.lower()
    if "bearer" in low:
        text = _BEARER_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "basic" in low:
        text = _BASIC_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "digest" in low:
        text = _DIGEST_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "hawk" in low:
        text = _HAWK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "aws4-hmac-sha256" in low:
        text = _SIGV4_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if any(tok in low for tok in ("bearer", "basic", "digest", "hawk", "aws4-hmac-sha256")):
        text = _redact_standalone_redacted_schemes(text)
    if "credential=" in low:
        text = _SIGV4_CRED_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}/aws4_request", text)
    if _SLACK_HOOK_HINT in low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    text = _API_KEY_RE.sub(_REDACTED, text)
    if "[REDACTED]]" in text:
        text = _REDACTED_DOUBLE_BRACKET_RE.sub(_REDACTED, text)
    return text


def _sanitize_diag(value: object, *, max_len: int | None = None) -> str:
    """Linear-time, idempotent diagnostic sanitizer for logs and error output."""
    text = value if type(value) is str else str(value)
    text = _strip_controls_keep_lf(text)
    text = _redact_diag_pass(text)
    had_lf = "\n" in text

    if text.isascii():
        out = _ASCII_CTRL_STRIP_RE.sub("", _ASCII_WS_TO_LF_RE.sub(" ", text).replace("\n", " ").replace("\t", " "))
    else:
        cleaned: list[str] = []
        for ch in text:
            if " " <= ch <= "~":
                cleaned.append(ch)
            elif ch == "\n" or ch == "\t" or ch in _LINE_SEP_CHARS:
                cleaned.append(" ")
            elif unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
                continue
            else:
                cleaned.append(ch)
        out = "".join(cleaned)
    if had_lf:
        # Re-run once after collapsing line breaks so folded headers/schemes redact cleanly on pass 1.
        out = _redact_diag_pass(out)
    if max_len is not None and type(max_len) is int and max_len >= 0 and len(out) > max_len:
        if max_len > 3:
            return out[: max_len - 3] + "..."
        return out[:max_len]
    return out


def _require_exact_str(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int | None = None,
) -> str:
    if type(value) is not str:
        raise ReingestInputError(f"{label} must be an exact str")
    if not allow_empty and not value:
        raise ReingestInputError(f"{label} must not be empty")
    if max_len is not None and len(value) > max_len:
        raise ReingestInputError(f"{label} exceeds maximum length of {max_len}")
    if _has_forbidden_unicode(value):
        raise ReingestInputError(f"{label} contains forbidden control, format, surrogate, or line-separator characters")
    return value


def _validate_base_uri(base_uri: object) -> str:
    cleaned = _require_exact_str(base_uri, "OPENOBSERVE_BASE_URI", allow_empty=True, max_len=MAX_BASE_URI_LEN)
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned):
        raise ReingestInputError("OPENOBSERVE_BASE_URI must not contain whitespace")
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        raise ReingestInputError("OPENOBSERVE_BASE_URI must be empty or start with a single '/'")
    if any(ch in cleaned for ch in ("?", "#", "@", "\\")):
        raise ReingestInputError("OPENOBSERVE_BASE_URI contains forbidden URI delimiter")
    if cleaned.endswith("/"):
        raise ReingestInputError("OPENOBSERVE_BASE_URI must not end with '/'")
    for seg in cleaned.split("/")[1:]:
        if not seg or seg in (".", ".."):
            raise ReingestInputError("OPENOBSERVE_BASE_URI contains invalid path segment")
    return cleaned


def _validate_hostname(host: str) -> None:
    if not host or "%" in host:
        raise ReingestInputError("URI host is invalid")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if len(host) > 253:
        raise ReingestInputError("URI hostname exceeds maximum length")
    labels = host.split(".")
    for label in labels:
        if not _HOST_LABEL_RE.match(label):
            raise ReingestInputError("URI hostname contains invalid characters")


def _validate_uri(uri: object) -> str:
    cleaned = _require_exact_str(uri, "URI", allow_empty=False, max_len=MAX_URI_LEN)
    if any(ch.isspace() for ch in cleaned):
        raise ReingestInputError("URI must not contain whitespace")
    if "\\" in cleaned:
        raise ReingestInputError("URI must not contain backslashes")
    if "#" in cleaned:
        raise ReingestInputError("URI must not contain a fragment")
    lower = cleaned.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        raise ReingestInputError("URI scheme must be http or https")
    parts = urllib.parse.urlsplit(cleaned)
    if parts.scheme not in ("http", "https"):
        raise ReingestInputError("URI scheme must be http or https")
    if not parts.netloc:
        raise ReingestInputError("URI must include a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ReingestInputError("URI must not contain embedded userinfo credentials")
    if parts.fragment:
        raise ReingestInputError("URI must not contain a fragment")
    try:
        port = parts.port
    except ValueError as exc:
        raise ReingestInputError("URI port is invalid") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ReingestInputError("URI port out of range")
    if parts.hostname is None:
        raise ReingestInputError("URI must include a valid host")
    # Reject bare trailing colon in netloc (e.g. http://127.0.0.1:/api).
    netloc_no_ipv6 = parts.netloc.rsplit("]", 1)[1] if parts.netloc.startswith("[") else parts.netloc
    if netloc_no_ipv6.endswith(":"):
        raise ReingestInputError("URI port must not be empty")
    _validate_hostname(parts.hostname)
    return cleaned


def _validate_since(since: object) -> str | None:
    if since is None:
        return None
    cleaned = _require_exact_str(since, "--since", allow_empty=True, max_len=MAX_SINCE_LEN)
    if not cleaned:
        return ""
    if not _SINCE_RE.match(cleaned):
        raise ReingestInputError("--since must be an ISO-8601 date or timestamp")
    norm = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        if "T" in norm:
            datetime.datetime.fromisoformat(norm)
        else:
            datetime.date.fromisoformat(norm)
    except ValueError as exc:
        raise ReingestInputError("--since is not a valid calendar date/time") from exc
    return cleaned


def _validate_path_str(raw_path: object, label: str, *, require_abs: bool = False) -> Path:
    cleaned = _require_exact_str(raw_path, label, allow_empty=False, max_len=MAX_PATH_LEN)
    if cleaned in (".", "..") or cleaned.endswith(("/", "\\")):
        raise ReingestInputError(f"{label} must refer to a regular file, not a directory")
    if require_abs:
        if not os.path.isabs(cleaned):
            raise ReingestInputError(f"{label} must be an absolute path")
        if ".." in Path(cleaned).parts:
            raise ReingestInputError(f"{label} must not contain '..' segments")
    return Path(cleaned)


def _validate_home_env(env: Mapping[str, object] | None = None) -> None:
    source = os.environ if env is None else env
    if "HOME" not in source:
        return
    home = _require_exact_str(source["HOME"], "HOME", allow_empty=False, max_len=MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise ReingestInputError("HOME must be an absolute path")
    if ".." in Path(home).parts:
        raise ReingestInputError("HOME must not contain '..' segments")


def _validate_credentials(user: object, password: object) -> tuple[str, str]:
    valid_user = _require_exact_str(user, "OPENOBSERVE_ROOT_EMAIL", allow_empty=False, max_len=MAX_CRED_LEN)
    if not valid_user.strip():
        raise ReingestInputError("OPENOBSERVE_ROOT_EMAIL unset")
    if ":" in valid_user:
        raise ReingestInputError("OPENOBSERVE_ROOT_EMAIL must not contain ':'")
    valid_password = _require_exact_str(password, "OPENOBSERVE_ROOT_PASSWORD", allow_empty=True, max_len=MAX_CRED_LEN)
    return valid_user, valid_password


def _validate_timeout(timeout: object) -> float:
    if not isinstance(timeout, (int, float)) or type(timeout) not in (int, float):
        raise ReingestInputError("timeout must be a finite positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SECONDS:
        raise ReingestInputError("timeout must be a finite positive number within bounds")
    return val


def _validate_max_attempts(max_attempts: object) -> int:
    if type(max_attempts) is not int or max_attempts < 1 or max_attempts > MAX_ATTEMPTS_LIMIT:
        raise ReingestInputError("max_attempts must be an integer within bounds")
    return max_attempts


def _validate_batch_size(batch_size: object) -> int:
    if type(batch_size) is not int or batch_size < 1 or batch_size > MAX_BATCH_ROWS:
        raise ReingestInputError("batch size must be an integer within bounds")
    return batch_size


def _reject_non_finite_json(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len(pairs) > MAX_JSON_KEYS_PER_OBJECT:
        raise ValueError("JSON object exceeds maximum key count")
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON object key")
        obj[k] = v
    return obj


def _scan_json_string(text: str, start: int) -> int:
    """Validate an RFC 8259 JSON string starting at start; reject surrogates and raw controls."""
    n = len(text)
    i = start + 1
    while i < n:
        m = _JSON_STR_SCAN_RE.search(text, i)
        if m is None:
            return -1
        pos = m.start()
        ch = m.group(0)
        if ch == '"':
            return pos + 1
        if ch == "\\":
            esc_pos = pos + 1
            if esc_pos >= n:
                return -1
            esc = text[esc_pos]
            if esc in '"\\/bfnrt':
                i = esc_pos + 1
                continue
            if esc == "u":
                hex_end = esc_pos + 5
                if hex_end > n:
                    return -1
                hx = text[esc_pos + 1 : hex_end]
                if not all(c in "0123456789abcdefABCDEF" for c in hx):
                    return -1
                code = int(hx, 16)
                if 0xD800 <= code <= 0xDFFF:
                    return -1
                i = hex_end
                continue
            return -1
        return -1
    return -1


def _scan_json_number(text: str, start: int) -> int:
    """Validate an RFC 8259 JSON number with bounded integer digits and finite float range."""
    n = len(text)
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        return -1
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            return -1
    elif "1" <= text[i] <= "9":
        int_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i - int_start > MAX_JSON_INT_DIGITS:
            return -1
    else:
        return -1

    is_float = False
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            return -1

    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            return -1

    if is_float:
        if i - start > MAX_JSON_INT_DIGITS + 256:
            return -1
        try:
            fval = float(text[start:i])
        except (ValueError, OverflowError):
            return -1
        if not math.isfinite(fval):
            return -1
    return i


def _precheck_json_object(text: str) -> bool:
    """Iterative pre-parse gate enforcing object root, depth, nodes, keys, digits, finite floats, no surrogates/tail."""
    n = len(text)
    i = 0
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n or text[i] != "{":
        return False

    stack: list[int] = [0]
    counts: list[int] = [0]
    nodes = 1
    i += 1

    while stack:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            return False
        st = stack[-1]
        ch = text[i]
        if st == 0:
            if ch == "}":
                stack.pop()
                counts.pop()
                i += 1
                continue
            if ch != '"':
                return False
            end = _scan_json_string(text, i)
            if end < 0:
                return False
            counts[-1] += 1
            if counts[-1] > MAX_JSON_KEYS_PER_OBJECT:
                return False
            i = end
            stack[-1] = 2
            continue
        if st == 1:
            if ch != '"':
                return False
            end = _scan_json_string(text, i)
            if end < 0:
                return False
            counts[-1] += 1
            if counts[-1] > MAX_JSON_KEYS_PER_OBJECT:
                return False
            i = end
            stack[-1] = 2
            continue
        if st == 2:
            if ch != ":":
                return False
            i += 1
            stack[-1] = 3
            continue
        if st == 4:
            if ch == ",":
                i += 1
                stack[-1] = 1
                continue
            if ch == "}":
                stack.pop()
                counts.pop()
                i += 1
                continue
            return False
        if st == 7:
            if ch == ",":
                i += 1
                stack[-1] = 6
                continue
            if ch == "]":
                stack.pop()
                counts.pop()
                i += 1
                continue
            return False
        if st == 5 and ch == "]":
            stack.pop()
            counts.pop()
            i += 1
            continue

        stack[-1] = 4 if st == 3 else 7
        nodes += 1
        if nodes > MAX_JSON_NODES:
            return False
        if ch == "{":
            if len(stack) >= MAX_JSON_DEPTH:
                return False
            stack.append(0)
            counts.append(0)
            i += 1
        elif ch == "[":
            if len(stack) >= MAX_JSON_DEPTH:
                return False
            stack.append(5)
            counts.append(0)
            i += 1
        elif ch == '"':
            end = _scan_json_string(text, i)
            if end < 0:
                return False
            i = end
        elif ch == "-" or ("0" <= ch <= "9"):
            end = _scan_json_number(text, i)
            if end < 0:
                return False
            i = end
        elif text.startswith("true", i):
            i += 4
        elif text.startswith("false", i):
            i += 5
        elif text.startswith("null", i):
            i += 4
        else:
            return False

    while i < n and text[i] in " \t\r\n":
        i += 1
    return i == n


def _is_valid_json_event(obj: object) -> bool:
    if type(obj) is not dict:
        return False
    if "ts" in obj and obj["ts"] is not None and type(obj["ts"]) is not str:
        return False
    stack: list[tuple[object, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            return False
        node_type = type(node)
        if node_type is dict and isinstance(node, dict):
            if len(node) > MAX_JSON_KEYS_PER_OBJECT:
                return False
            for k, v in node.items():
                if type(k) is not str or _has_surrogate(k):
                    return False
                stack.append((v, depth + 1))
        elif node_type is list and isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
        elif node_type is str and isinstance(node, str):
            if _has_surrogate(node):
                return False
        elif node_type is float and isinstance(node, float):
            if not math.isfinite(node):
                return False
        elif node_type in (int, bool) or node is None:
            continue
        else:
            return False
    return True


def _parse_jsonl_line(raw_line: bytes) -> dict[str, object] | None:
    stripped = raw_line.decode("utf-8", errors="replace").strip(" \t\r\n")
    if not stripped:
        return None
    if not _precheck_json_object(stripped):
        return None
    try:
        ev = json.loads(
            stripped,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json,
        )
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not _is_valid_json_event(ev):
        return None
    return ev


def _open_regular_jsonl(path: Path) -> IO[bytes] | None:
    """Open a non-symlink regular file safely using dir_fd + O_NOFOLLOW + O_NONBLOCK."""
    name = path.name
    if not name or name in (".", ".."):
        raise ReingestInputError(f"input path must refer to a regular file: {_sanitize_diag(path)}")
    parent = str(path.parent) or "."
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(parent, dir_flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise ReingestInputError(
                f"refusing symlink directory: {_sanitize_diag(parent, max_len=MAX_DIAG_LEN)}"
            ) from exc
        if exc.errno == errno.ENOTDIR:
            try:
                is_lnk = stat.S_ISLNK(os.lstat(parent).st_mode)
            except OSError:
                is_lnk = False
            if is_lnk:
                raise ReingestInputError(
                    f"refusing symlink directory: {_sanitize_diag(parent, max_len=MAX_DIAG_LEN)}"
                ) from exc
        raise ReingestInputError(
            f"cannot open input directory {_sanitize_diag(parent, max_len=MAX_DIAG_LEN)}: "
            f"{_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}"
        ) from exc

    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(name, file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise ReingestInputError(
                    f"refusing symlink file: {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}"
                ) from exc
            raise ReingestInputError(
                f"cannot open input file {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}: "
                f"{_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}"
            ) from exc
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReingestInputError(f"input path is not a regular file: {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}")
        if st.st_size > MAX_FILE_BYTES:
            raise ReingestInputError(
                f"input file exceeds {MAX_FILE_BYTES} bytes: {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}"
            )
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _iter_bounded_lines(fh: IO[bytes]) -> Iterator[bytes | None]:
    """Yield raw lines up to MAX_LINE_BYTES; yield None for each oversized corrupt line."""
    buf = bytearray()
    total_bytes = 0
    discarding = False

    while True:
        chunk = fh.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > MAX_FILE_BYTES:
            raise ReingestInputError(f"input file exceeded {MAX_FILE_BYTES} bytes while reading")

        start = 0
        while start < len(chunk):
            nl = chunk.find(b"\n", start)
            if nl == -1:
                segment = chunk[start:]
                if discarding:
                    break
                if len(buf) + len(segment) > MAX_LINE_BYTES:
                    buf.clear()
                    discarding = True
                    yield None
                else:
                    buf.extend(segment)
                break

            segment = chunk[start:nl]
            start = nl + 1
            if discarding:
                discarding = False
                continue
            if len(buf) + len(segment) > MAX_LINE_BYTES:
                buf.clear()
                yield None
                continue
            if buf:
                buf.extend(segment)
                yield bytes(buf)
                buf.clear()
            else:
                yield segment

    if not discarding and buf:
        yield bytes(buf)


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def _post_batch(
    uri: str,
    user: str,
    password: str,
    rows: list[dict[str, object]],
    *,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    max_attempts: int | None = None,
) -> None:
    valid_uri = _validate_uri(uri)
    valid_user, valid_password = _validate_credentials(user, password)
    valid_timeout = _validate_timeout(timeout)
    attempts = _validate_max_attempts(MAX_ATTEMPTS if max_attempts is None else max_attempts)
    if type(rows) is not list or not rows or len(rows) > MAX_BATCH_ROWS:
        raise ReingestInputError("batch rows must be a non-empty bounded list")
    for row in rows:
        if not _is_valid_json_event(row):
            raise ReingestInputError("batch contains invalid JSON event object")

    try:
        body = json.dumps(rows, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ReingestInputError(f"failed to encode batch JSON: {_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}") from exc
    if len(body) > MAX_BATCH_BYTES:
        raise ReingestInputError(f"encoded batch exceeds {MAX_BATCH_BYTES} bytes")

    req = urllib.request.Request(
        valid_uri,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    token = base64.b64encode(f"{valid_user}:{valid_password}".encode("utf-8")).decode("ascii")
    req.add_header("Authorization", f"Basic {token}")

    opener = _build_opener()
    last_err: str | None = None
    for attempt in range(1, attempts + 1):
        try:
            # URI is validated above (http/https only, no userinfo/fragment/control chars, no redirects).
            with opener.open(req, timeout=valid_timeout) as resp:
                raw_status = getattr(resp, "status", None)
                if type(raw_status) is int and 200 <= raw_status < 300:
                    resp_body = resp.read(MAX_RESPONSE_BYTES + 1)
                    if len(resp_body) > MAX_RESPONSE_BYTES:
                        raise SystemExit(f"OpenObserve response exceeded {MAX_RESPONSE_BYTES} bytes")
                    return
                if type(raw_status) is int and 300 <= raw_status < 400:
                    raise SystemExit(f"OpenObserve redirect refused HTTP {raw_status}")
                raise SystemExit(f"OpenObserve unexpected HTTP {_sanitize_diag(raw_status)}")
        except urllib.error.HTTPError as e:
            code = e.code if type(e.code) is int else 0
            reason = _sanitize_diag(str(e.reason), max_len=MAX_DIAG_LEN)
            try:
                e.close()
            except OSError:
                pass
            last_err = f"HTTP {code}: {reason}"
            # 401/403 — do not spin forever; operator must fix creds
            if code in (401, 403):
                raise SystemExit(
                    f"OpenObserve auth failed HTTP {code}. "
                    "Run via `sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py` "
                    "(and update Vector launchd EnvironmentVariables)."
                ) from None
            if 300 <= code < 400:
                raise SystemExit(f"OpenObserve redirect refused HTTP {code}: {reason}") from None
            if code == 429 or code >= 500:
                if attempt < attempts:
                    time.sleep(min(MAX_BACKOFF_SECONDS, 2**attempt))
                continue
            raise SystemExit(f"OpenObserve rejected batch HTTP {code}: {reason}") from None
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
            last_err = _sanitize_diag(str(e), max_len=MAX_DIAG_LEN)
            if attempt < attempts:
                time.sleep(min(MAX_BACKOFF_SECONDS, 2**attempt))
    raise SystemExit(f"gave up after {attempts} attempts: {last_err}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--uri", default=os.environ.get("SOFT_HEALTH_OO_URI", DEFAULT_URI))
    p.add_argument("--since", default=None, help="ISO ts inclusive, e.g. 2026-07-20T00:00:00Z")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--file", type=str, default=None, help="override soft_health.jsonl path")
    args = p.parse_args(argv)

    try:
        batch_size = _validate_batch_size(BATCH)
        if "SOFT_HEALTH_OO_URI" not in os.environ and args.uri == DEFAULT_URI:
            _validate_base_uri(_OO_BASE_URI)
        uri = _validate_uri(args.uri)
        since = _validate_since(args.since)
        if args.file is not None:
            path = _validate_path_str(args.file, "--file")
        else:
            _validate_home_env()
            raw_path = stats.soft_health_path()
            if type(raw_path) is str:
                path = _validate_path_str(raw_path, "soft_health_path")
            elif isinstance(raw_path, Path):
                path = _validate_path_str(str(raw_path), "soft_health_path")
            else:
                raise ReingestInputError("soft_health_path returned invalid path type")
        fh = _open_regular_jsonl(path)
    except ReingestInputError as exc:
        print(_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN), file=sys.stderr)
        return 2

    if fh is None:
        print(f"no file: {_sanitize_diag(str(path), max_len=MAX_DIAG_LEN)}")
        return 0

    user = os.environ.get("OPENOBSERVE_ROOT_EMAIL", "")
    password = os.environ.get("OPENOBSERVE_ROOT_PASSWORD", "")
    if not args.dry_run:
        if type(user) is not str or not user.strip():
            fh.close()
            print("OPENOBSERVE_ROOT_EMAIL unset", file=sys.stderr)
            return 2
        try:
            user, password = _validate_credentials(user, password)
        except ReingestInputError as exc:
            fh.close()
            print(_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN), file=sys.stderr)
            return 2

    batch: list[dict[str, object]] = []
    ok = 0
    skipped = 0
    try:
        with fh:
            for raw_line in _iter_bounded_lines(fh):
                if raw_line is None:
                    skipped += 1
                    continue
                if not raw_line.strip():
                    continue
                ev = _parse_jsonl_line(raw_line)
                if ev is None:
                    skipped += 1
                    continue
                if since:
                    ev_ts = ev.get("ts")
                    ev_ts_str = ev_ts if type(ev_ts) is str else ""
                    if ev_ts_str < since:
                        continue
                batch.append(ev)
                if len(batch) >= batch_size:
                    if args.dry_run:
                        ok += len(batch)
                    else:
                        _post_batch(uri, user, password, batch)
                        ok += len(batch)
                    batch = []
            if batch:
                if args.dry_run:
                    ok += len(batch)
                else:
                    _post_batch(uri, user, password, batch)
                    ok += len(batch)
    except (ReingestInputError, OSError) as exc:
        print(_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN), file=sys.stderr)
        return 2

    safe_path = _sanitize_diag(str(path), max_len=MAX_DIAG_LEN)
    print(f"{'dry-run ' if args.dry_run else ''}posted={ok} skipped_corrupt={skipped} file={safe_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
