#!/usr/bin/env python3
"""Fail closed when SITE-CONTRACT.md and literate C1 templates drift.

Entangled 2.x has no ``tangle --check`` exit code that compares disk to the
document (``entangled tangle`` exits 0 even on conflicts). This module is the
project's equivalent: load ``SITE-CONTRACT.md`` via the Entangled API, compute
expected naked-annotation content for every ``file=`` target, and compare
byte-for-byte with the checked-in templates.

Registry seeds under ``templates/registry/`` are intentionally *not* literate
(single authority: ``generate_registry_seeds``). They must still exist on disk
and are listed as known non-literate scaffold members.

Exit codes:
    0  document and literate templates match; scaffold inventory complete
    1  drift, missing files, unexpected files, or Entangled unavailable
"""

from __future__ import annotations

import argparse
import errno
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Callable, Mapping
from pathlib import Path, PosixPath, PurePath, PurePosixPath, PureWindowsPath, WindowsPath

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = CONTRACT_DIR / "templates"
SITE_CONTRACT_MD = REPO_ROOT / "SITE-CONTRACT.md"
ENTANGLED_TOML = REPO_ROOT / "entangled.toml"

# Generator-owned; must exist but are not Entangled targets.
REGISTRY_SEED_RELATIVE = frozenset(
    {
        "registry/ports.yml",
        "registry/paths.yml",
    }
)

TEMPLATE_PREFIX = "control/site_contract/templates/"

MAX_CONFIG_BYTES = 256 * 1024
MAX_CONTRACT_BYTES = 2 * 1024 * 1024
MAX_TEMPLATE_BYTES = 1 * 1024 * 1024
MAX_TEMPLATE_FILES = 1024
MAX_DIR_DEPTH = 16
_READ_CHUNK_BYTES = 64 * 1024

_REDACTED = "[REDACTED]"
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_AND_TAB_CHARS = frozenset({"\r", "\n", "\t", "\v", "\f", "\x85", "\u2028", "\u2029"})

_EXACT_FS_PATH_TYPES = (Path, PosixPath, WindowsPath)
_EXACT_PURE_PATH_TYPES = (Path, PosixPath, WindowsPath, PurePath, PurePosixPath, PureWindowsPath)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

# URI scanner constants (matched in strictly linear passes).
_URI_MARKER_RE = re.compile(
    r"(?P<sep>(?:%252[fF]|%2[fF]|/){2})",
)
_URI_SCHEME_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])((?:\[REDACTED\]|[A-Za-z])(?:\[REDACTED\]|[A-Za-z0-9+.-])*)(%253[aA]|%3[aA]|:)\Z"
)
_PCT2_SEP = "%252f"
_PCT1_SEP = "%2f"
_URI_END_CHARS = frozenset(" \t\r\n\"'`<>)]},;?#&")
_URI_PROTO_REL_PREV = frozenset(" \t\r\n\"'`(<[=,;?&")
_DIGITS_SLASH_RE = re.compile(r"^[0-9]+/")
_HOST_START_RE = re.compile(r"^[A-Za-z0-9\[]")
_EMBEDDED_SCHEME_RE = re.compile(
    r"(?:=|%3[dD]|%253[dD])"
    r"(?:(?:\[REDACTED\]|[A-Za-z])(?:\[REDACTED\]|[A-Za-z0-9+.-])*(?::|%3[aA]|%253[aA]))?"
    r"(?://|%2[fF]%2[fF]|%252[fF]%252[fF])"
)
_AT_TOKEN_RE = re.compile(r"(?:%2540|%40|@)")
_AT_DBL_RE = re.compile(r"@[^ \t\r\n\"'`<>()\[\]{},;?&=@]*@")
_BARE_AT_DELIM_CHARS = frozenset(" \t\r\n\"'`<>()[]{},;?&")
_BARE_AT_STOP_RE = re.compile(r"[ \t\r\n\"'`<>()\[\]{},;?&=]")
_NON_CRED_AT_SCHEMES = ("mailto:", "sip:", "sips:", "xmpp:", "acct:", "tel:", "pkg:", "urn:")

# Auth / header / PEM / API-key / KV patterns (linear-time, no nested quantifiers).
_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,32})?PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END (?:[A-Z0-9 ]{0,32})?PRIVATE KEY(?: BLOCK)?-----")
_COOKIE_HEADER_RE = re.compile(
    r"(?P<open>[\"']?)(?P<name>(?:Set-)?Cookie)(?P<sep>[\"']?[ \t]*:[ \t]*)(?P<q>[\"']?)",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?P<open>[\"']?)(?P<name>(?:Proxy-)?Authorization)(?P<sep>[\"']?[ \t]*:[ \t]*)(?P<q>[\"']?)",
    re.IGNORECASE,
)
_DIGEST_RE = re.compile(r"(?<![A-Za-z0-9_])Digest[ \t]+", re.IGNORECASE)
_DIGEST_PARAM_RE = re.compile(
    r"(?P<k>[A-Za-z_][A-Za-z0-9_-]{0,31})(?P<eq>[ \t]*=[ \t]*)(?P<v>\"[^\"]*\"|'[^']*'|[^,\s\"';}]+)",
)
_DIGEST_SECRET_KEYS = frozenset({"username", "nonce", "cnonce", "opaque", "response"})
_SIGV4_HEADER_RE = re.compile(r"(?<![A-Za-z0-9_])AWS4-HMAC-SHA256[ \t]+", re.IGNORECASE)
_SIGV4_PARAM_RE = re.compile(
    r"(?P<k>Credential|Signature)(?P<eq>=|%3[dD]|%253[dD])(?P<v>[^,\s&\"';#)}]+)",
    re.IGNORECASE,
)
_BEARER_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<scheme>Bearer)(?P<sp>[ \t]+)(?P<tok>[\"']?(?:\[REDACTED\])+[^\s\"'`,;)\\\]}]*|[A-Za-z0-9._~+/=-]+)",
    re.IGNORECASE,
)
_BASIC_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<scheme>Basic)(?P<sp>[ \t]+)(?P<tok>[\"']?(?:\[REDACTED\])+[^\s\"'`,;)\\\]}]*|[A-Za-z0-9+/=-]+)",
    re.IGNORECASE,
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(https://hooks\.slack\.com/services/)((?:\[REDACTED\])+[^\s\"'`,;?#&)}\]]*|[^\s\"'`,;?#&)}\]]+)"
)
_API_KEY_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|sk-(?:proj-|svcacct-|ant-api[0-9]+-)?[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|AIza[A-Za-z0-9_-]{20,}"
    r"|ya29\.[A-Za-z0-9._-]{16,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|dapi[0-9a-f]{24,}"
    r"|do[opr]_v1_[0-9a-f]{24,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")(?![A-Za-z0-9_-])"
)
_AWS4_CRED_RE = re.compile(r"(?i)(?P<k>Credential)(?P<eq>=|%3[dD]|%253[dD])(?P<v>[^,\s&\"';#)}]{1,256}/aws4_request)")

_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_NON_PLAIN_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)

# Percent-aware key-value scanner (anchored at word/delimiter start so long runs skip in O(N)).
_KV_ENTRY_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])|(?<=%2[630cCfF])|(?<=%3[fFbB])|(?<=%252[630cCfF])|(?<=%253[fFbB]))"
    r"(?P<key>(?:%255[fF]|%5[fF]|[A-Za-z_])(?:%255[fF]|%5[fF]|[A-Za-z0-9_-]){0,63})"
    r"(?P<kclose>[\"']?)"
    r"(?P<sep>[ \t]*(?:%253[dDaA]|%3[dDaA]|[=:])[ \t]*)"
)
_KV_END_DELIM_RE = re.compile(r"%25(?:26|3[bB]|23)|%26|%3[bB]|%23|[ \t\r\n&#;,\"'`)\]}]")
_KV_DELIM_PREV_PCT_RE = re.compile(r"(?:%25(?:26|2[fF]|3[fFbB]|2[cC]|23|20)|%26|%2[fF]|%3[fFbB]|%2[cC]|%23|%20)\Z")
_KV_SENSITIVE_HINTS = (
    "pass",
    "pwd",
    "secret",
    "token",
    "key",
    "cred",
    "sig",
    "auth",
    "cookie",
    "session",
    "dsn",
    "conn",
    "database",
)
_KV_EXACT_SENSITIVE_KEYS = frozenset(
    {
        "pass",
        "pwd",
        "passwd",
        "password",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "signature",
        "sig",
        "authorization",
        "cookie",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "dsn",
        "awsaccesskeyid",
    }
)
_KV_SUFFIX_BOUNDED_SEGMENTS = frozenset({"pass", "pwd", "passwd", "cookie", "authorization", "sig"})


class EntangledCheckError(Exception):
    """Parity or inventory failure."""


class EntangledMissing(EntangledCheckError):
    """entangled-cli is not importable: an environment problem, not parity drift.

    Kept apart from parity problems so ``main`` never answers a missing
    dependency with the "edit SITE-CONTRACT.md then entangled tangle" hint,
    which sent a worker editing the document for a venv problem.
    """

    MESSAGE = "entangled-cli missing: run `just test-venv` (installs tests/python/requirements.txt)"


def _require_str(value: object, *, label: str) -> str:
    if type(value) is not str:
        raise EntangledCheckError(f"{label} must be a str")
    return value


def _find_forbidden_char(value: str) -> str | None:
    for ch in value:
        if ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return f"U+{ord(ch):04X}"
    return None


def _reject_forbidden_chars(value: str, *, label: str) -> str:
    bad = _find_forbidden_char(value)
    if bad is not None:
        raise EntangledCheckError(f"{label} contains forbidden control/format character {bad}")
    return value


def _validate_fs_path(value: object, *, label: str) -> Path:
    if type(value) not in _EXACT_FS_PATH_TYPES:
        raise EntangledCheckError(f"{label} must be a Path")
    raw = str(value)
    _reject_forbidden_chars(raw, label=label)
    return Path(raw)


def _validate_pure_path(value: object, *, label: str) -> PurePath:
    if type(value) not in _EXACT_PURE_PATH_TYPES:
        raise EntangledCheckError(f"{label} must be a Path")
    raw = str(value)
    _reject_forbidden_chars(raw, label=label)
    return PurePath(raw)


def _validate_env_path(environ: Mapping[str, str] | None = None, *, var: str = "HOME") -> Path | None:
    """Validate an environment path variable (e.g. ``HOME``) when present."""
    env: Mapping[str, str] = os.environ if environ is None else environ
    if var not in env:
        return None
    raw = env[var]
    if type(raw) is not str:
        raise EntangledCheckError(f"{var} must be a str")
    if not raw:
        raise EntangledCheckError(f"{var} must not be empty")
    _reject_forbidden_chars(raw, label=var)
    if raw != raw.strip():
        raise EntangledCheckError(f"{var} must not have leading or trailing whitespace")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise EntangledCheckError(f"{var} must be an absolute path")
    if ".." in candidate.parts:
        raise EntangledCheckError(f"{var} must not contain '..' path segments")
    return candidate


def _strip_terminal_and_control(text: str) -> str:
    """Remove ANSI/C1/control/BiDi/surrogate chars; map line breaks and tabs to spaces (O(N))."""
    if text.isascii():
        if _ASCII_CTRL_RE.search(text) is None:
            return text
    elif _NON_PLAIN_CHAR_RE.search(text) is None:
        # Still check rare Cf chars outside _NON_PLAIN_CHAR_RE.
        if all(unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATEGORIES for ch in text):
            return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            next_m = _NON_PLAIN_CHAR_RE.search(text, i)
            end = n if next_m is None else next_m.start()
            out.append(text[i:end])
            i = end
            continue

        if ch == "\x1b":
            i += 1
            if i >= n:
                break
            nxt = text[i]
            if nxt == "[":
                # CSI: params (0x30-0x3F)* intermediates (0x20-0x2F)* final (0x40-0x7E)
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if nxt == "]":
                # OSC: terminated by BEL, 8-bit ST, ESC \, or EOF (unterminated).
                i += 1
                while i < n:
                    c2 = text[i]
                    if c2 == "\x07" or c2 == "\x9c":
                        i += 1
                        break
                    if c2 == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
                continue
            if nxt in ("P", "X", "^", "_"):
                # DCS, SOS, PM, APC: terminated by ST (ESC \ or 0x9C) or EOF.
                i += 1
                while i < n:
                    c2 = text[i]
                    if c2 == "\x9c":
                        i += 1
                        break
                    if c2 == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
                continue
            if nxt == "\x1b":
                # Back-to-back ESC: re-evaluate the second ESC.
                continue
            # nF / Fp / Fe / Fs two-or-more-byte escape sequences.
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                i += 1
            continue

        if code == 0x9B:
            # 8-bit C1 CSI
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue

        if code == 0x9D:
            # 8-bit C1 OSC
            i += 1
            while i < n:
                c2 = text[i]
                if c2 == "\x07" or c2 == "\x9c":
                    i += 1
                    break
                if c2 == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue

        if code in (0x90, 0x98, 0x9E, 0x9F):
            # 8-bit C1 DCS, SOS, PM, APC
            i += 1
            while i < n:
                c2 = text[i]
                if c2 == "\x9c":
                    i += 1
                    break
                if c2 == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue

        if ch in _LINE_AND_TAB_CHARS:
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            out.append(" ")
            continue

        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            i += 1
            continue

        if code > 0x9F and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(_REDACTED)
        end_match = _PEM_END_RE.search(text, match.end())
        if end_match is None:
            break
        pos = end_match.end()
    return "".join(out)


def _find_uri_chunk_end(text: str, start: int, sep_token: str) -> int:
    """Find the end of a URI authority/path slice without crossing delimiters."""
    n = len(text)
    low_sep = sep_token.lower()
    i = start
    while i < n:
        ch = text[i]
        if ch == "[" and text.startswith(_REDACTED, i):
            i += len(_REDACTED)
            continue
        if ch in _URI_END_CHARS:
            return i
        if ch == "%":
            tail_low = text[i : i + 5].lower()
            if low_sep == _PCT2_SEP and tail_low in ("%253f", "%2523", "%2526", "%253b", "%252c"):
                return i
            if tail_low[:3] in ("%3f", "%23", "%26", "%3b", "%2c"):
                return i
        i += 1
    return n


def _is_uri_prev_allowed(text: str, sep_start: int) -> bool:
    if sep_start == 0:
        return True
    if text[sep_start - 1] in _URI_PROTO_REL_PREV:
        return True
    if sep_start >= len(_REDACTED) and text.startswith(_REDACTED, sep_start - len(_REDACTED)):
        return True
    prev3 = text[max(0, sep_start - 3) : sep_start].lower()
    if prev3 in ("%3d", "%26", "%3f"):
        return True
    prev5 = text[max(0, sep_start - 5) : sep_start].lower()
    return prev5 in ("%253d", "%2526", "%253f")


def _find_last_encoded_token(chunk: str, token: str) -> tuple[int, int]:
    """Return ``(index, length)`` of the last case-insensitive *token* in *chunk*."""
    idx = chunk.lower().rfind(token.lower())
    if idx < 0:
        return -1, 0
    return idx, len(token)


def _find_first_encoded_token(chunk: str, token: str) -> int:
    return chunk.lower().find(token.lower())


def _is_valid_port_prefix(pw_and_path: str, slash_tok: str) -> bool:
    """Return True only when *pw_and_path* begins with a canonical TCP port (1..65535) and slash."""
    slash_idx = _find_first_encoded_token(pw_and_path, slash_tok)
    if slash_idx <= 0:
        return False
    port_str = pw_and_path[:slash_idx]
    if not port_str.isascii() or not port_str.isdigit() or port_str.startswith("0"):
        return False
    return 1 <= int(port_str) <= 65535


def _should_redact_slash_userinfo(before_at: str, after_at: str, colon_tok: str, slash_tok: str) -> bool:
    colon_idx = _find_first_encoded_token(before_at, colon_tok)
    if colon_idx < 0:
        low_before = before_at.lower()
        low_red = _REDACTED.lower()
        return low_before.startswith((low_red + "//", low_red + "%2f%2f", low_red + "%252f%252f"))
    pw_and_path = before_at[colon_idx + len(colon_tok) :]
    low_pw = pw_and_path.lower()
    low_slash = slash_tok.lower()
    if low_pw.startswith(low_slash):
        return True
    if not low_pw.endswith(low_slash):
        return True
    if not _is_valid_port_prefix(pw_and_path, slash_tok):
        return True
    if not after_at or after_at.lower().startswith(low_slash) or after_at.startswith("/"):
        return True
    # Distinguish host:port/@handle/path from user:1234/@evil.example, user:1234/@host:port, or user:1234/@bare.
    first_after_slash = _find_first_encoded_token(after_at, slash_tok)
    if first_after_slash < 0:
        return True
    after_host = after_at[:first_after_slash]
    return ("." in after_host) or (colon_tok.lower() in after_host.lower())


def _redact_uri_chunk(
    chunk: str,
    *,
    has_scheme: bool,
    sep_token: str,
    preceded_by_eq: bool = False,
) -> str:
    low_sep = sep_token.lower()
    if low_sep == _PCT2_SEP:
        primary_at, primary_colon, primary_slash = "%2540", "%253a", "%252f"
    elif low_sep == _PCT1_SEP:
        primary_at, primary_colon, primary_slash = "%40", "%3a", "%2f"
    else:
        primary_at, primary_colon, primary_slash = "@", ":", "/"

    # Locate the rightmost matching '@' token (same encoding level, or literal fallback).
    at_idx, at_len, colon_tok, slash_tok = -1, 0, primary_colon, primary_slash
    idx, ln = _find_last_encoded_token(chunk, primary_at)
    if idx >= 0:
        at_idx, at_len = idx, ln
    elif primary_at == "@":
        for alt_at, alt_col, alt_sl in (("%40", "%3a", "%2f"), ("%2540", "%253a", "%252f")):
            idx, ln = _find_last_encoded_token(chunk, alt_at)
            if idx >= 0 and _find_first_encoded_token(chunk[:idx], alt_col) >= 0:
                at_idx, at_len, colon_tok, slash_tok = idx, ln, alt_col, alt_sl
                break
    else:
        idx, ln = _find_last_encoded_token(chunk, "@")
        if idx >= 0 and _find_first_encoded_token(chunk[:idx], ":") >= 0:
            at_idx, at_len, colon_tok, slash_tok = idx, ln, ":", "/"

    if at_idx < 0:
        return chunk

    before_at = chunk[:at_idx]
    after_at = chunk[at_idx + at_len :]

    # If an embedded =<scheme>:// or =// appears before '@', redact only the inner URI's userinfo.
    embed_prefix = ""
    low_before = before_at.lower()
    if ("=" in before_at or "%3d" in low_before) and ("//" in low_before or "%2f" in low_before):
        last_embed_end = -1
        for em in _EMBEDDED_SCHEME_RE.finditer(before_at):
            last_embed_end = em.end()
        if last_embed_end > 0:
            embed_prefix = before_at[:last_embed_end]
            before_at = before_at[last_embed_end:]
            if not before_at:
                return chunk

    if before_at == _REDACTED:
        return chunk

    first_slash = _find_first_encoded_token(before_at, slash_tok)
    if first_slash < 0 and slash_tok != "/":
        first_slash = before_at.find("/")
    if first_slash < 0:
        if (
            has_scheme
            or preceded_by_eq
            or before_at.startswith(_REDACTED)
            or (colon_tok.lower() in before_at.lower())
            or bool(embed_prefix)
        ):
            return embed_prefix + _REDACTED + chunk[at_idx:]
        return chunk

    if _should_redact_slash_userinfo(before_at, after_at, colon_tok, slash_tok):
        return embed_prefix + _REDACTED + chunk[at_idx:]
    return chunk


def _is_uri_preceded_by_eq(text: str, sep_start: int) -> bool:
    if sep_start <= 0:
        return False
    if text[sep_start - 1] == "=":
        return True
    prev3 = text[max(0, sep_start - 3) : sep_start].lower()
    if prev3 == "%3d":
        return True
    prev5 = text[max(0, sep_start - 5) : sep_start].lower()
    return prev5 == "%253d"


def _is_bare_at_boundary(text: str, idx: int, *, check_pct: bool) -> bool:
    if text[idx] in _BARE_AT_DELIM_CHARS:
        return True
    if check_pct and text[idx] == "%":
        tail = text[idx : idx + 5].lower()
        if tail in ("%253f", "%2523", "%2526", "%253b", "%252c", "%2520"):
            return True
        if tail[:3] in ("%3f", "%23", "%26", "%3b", "%2c", "%20"):
            return True
    return False


def _scan_bare_at_segment_bounds(text: str, at_pos: int, floor: int, *, check_pct: bool) -> tuple[int, int]:
    """Return ``(start, end)`` of the token containing ``@`` at *at_pos*, skipping ``[REDACTED]``."""
    n = len(text)
    red_len = len(_REDACTED)
    start = at_pos
    while start > floor:
        if start >= floor + red_len and text[start - 1] == "]" and text.startswith(_REDACTED, start - red_len):
            start -= red_len
            continue
        if text[start - 1] == "=" or _is_bare_at_boundary(text, start - 1, check_pct=check_pct):
            break
        if check_pct and text[start - 1] in ("d", "D"):
            if start >= floor + 3 and text[start - 3 : start].lower() == "%3d":
                break
            if start >= floor + 5 and text[start - 5 : start].lower() == "%253d":
                break
        start -= 1
    end = at_pos
    while end < n:
        if text[end] == "[" and text.startswith(_REDACTED, end):
            end += red_len
            continue
        if _is_bare_at_boundary(text, end, check_pct=check_pct):
            break
        end += 1
    return start, end


def _redact_bare_at_credentials(text: str) -> str:
    """Redact bare ``user:pw/@host``, ``user:pw@/path``, and ``=<smuggled>@host`` authorities without touching emails/SSH/IPv6 handles."""
    has_pct = "%" in text
    if not has_pct:
        if "@" not in text:
            return text
        if ":" not in text and _REDACTED not in text and _AT_DBL_RE.search(text) is None:
            return text
    else:
        low_text = text.lower()
        if "@" not in text and "%40" not in low_text and "%2540" not in low_text:
            return text
    has_red = _REDACTED in text
    out: list[str] | None = None
    emit_pos = 0
    floor = 0
    pos = 0
    n = len(text)
    if not has_pct and not has_red:
        stop_search = _BARE_AT_STOP_RE.search
        find_at = text.find
        while pos < n:
            at_pos = find_at("@", pos)
            if at_pos < 0:
                break
            end_m = stop_search(text, at_pos)
            end = n if end_m is None else end_m.start()
            # Scan backward from at_pos using a single slice find instead of per-char Python calls.
            start = floor
            # Find the last stop char inside text[floor:at_pos].
            prefix_slice = text[floor:at_pos]
            for sep_m in _BARE_AT_STOP_RE.finditer(prefix_slice):
                start = floor + sep_m.end()
            floor = end
            pos = end
            seg = text[start:end]
            has_colon = ":" in seg
            at_idx = seg.rfind("@")
            if at_idx <= 0:
                continue
            has_second_at = "@" in seg[:at_idx]
            if not has_colon and not has_second_at:
                continue
            seg_low = seg.lower()
            if "://" in seg_low or seg_low.startswith("//") or seg_low.startswith(_NON_CRED_AT_SCHEMES):
                continue
            before_at = seg[:at_idx]
            after_at = seg[at_idx + 1 :]
            preceded_by_eq = start > 0 and text[start - 1] == "="
            colon_idx = before_at.find(":")
            if colon_idx == 0 and start > 0 and text[start - 1] == "]":
                continue
            should_redact = False
            if has_second_at:
                should_redact = True
            elif colon_idx >= 0:
                if "/" not in before_at:
                    should_redact = preceded_by_eq or (0 < colon_idx < len(before_at) - 1 and after_at.startswith("/"))
                else:
                    should_redact = _should_redact_slash_userinfo(before_at, after_at, ":", "/")
            if not should_redact:
                continue
            if out is None:
                out = []
            out.append(text[emit_pos:start])
            out.append(_REDACTED)
            emit_pos = start + at_idx
        if out is None:
            return text
        out.append(text[emit_pos:])
        return "".join(out)
    while pos < n:
        m = _AT_TOKEN_RE.search(text, pos)
        if m is None:
            break
        start, end = _scan_bare_at_segment_bounds(text, m.start(), floor, check_pct=has_pct)
        floor = end
        pos = end
        seg = text[start:end]
        seg_low = seg.lower()
        if (
            "://" in seg_low
            or "%3a%2f%2f" in seg_low
            or "%253a%252f%252f" in seg_low
            or seg_low.startswith(("//", "%2f%2f", "%252f%252f"))
            or seg_low.startswith(_NON_CRED_AT_SCHEMES)
        ):
            continue
        at_tok = m.group(0).lower()
        if at_tok == "%2540":
            primary_at, colon_tok, slash_tok = "%2540", "%253a", "%252f"
        elif at_tok == "%40":
            primary_at, colon_tok, slash_tok = "%40", "%3a", "%2f"
        else:
            primary_at, colon_tok, slash_tok = "@", ":", "/"
        at_idx, at_len = _find_last_encoded_token(seg, primary_at)
        if at_idx <= 0:
            continue
        before_at = seg[:at_idx]
        after_at = seg[at_idx + at_len :]
        if before_at == _REDACTED:
            continue
        preceded_by_eq = _is_uri_preceded_by_eq(text, start)
        colon_idx = _find_first_encoded_token(before_at, colon_tok)
        if colon_idx == 0 and start > 0 and text[start - 1] == "]":
            # Preserve IPv6 literal host:port/@handle slices like http://[::1]:8080/@alice/repo.
            continue
        first_slash = _find_first_encoded_token(before_at, slash_tok)
        if first_slash < 0 and slash_tok != "/":
            first_slash = before_at.find("/")
        has_second_at = _find_first_encoded_token(before_at, primary_at) >= 0
        should_redact = False
        if before_at.startswith(_REDACTED) or has_second_at:
            should_redact = True
        elif colon_idx >= 0:
            if first_slash < 0:
                should_redact = preceded_by_eq or (
                    0 < colon_idx < len(before_at) - len(colon_tok)
                    and after_at[:5].lower().startswith(("/", "%2f", "%252f"))
                )
            else:
                should_redact = _should_redact_slash_userinfo(before_at, after_at, colon_tok, slash_tok)
        if not should_redact:
            continue
        if out is None:
            out = []
        out.append(text[emit_pos:start])
        out.append(_REDACTED)
        emit_pos = start + at_idx
    if out is None:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _redact_uri_credentials(text: str) -> str:
    """Redact URI userinfo including slash-only passwords, =//, pct1/pct2, and [REDACTED] smuggling."""
    low_text = text.lower()
    if "/" not in text and "%2f" not in low_text:
        return text
    if "@" not in text and "%40" not in low_text and "%2540" not in low_text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _URI_MARKER_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        sep_start, sep_end = match.start(), match.end()
        sep_token = match.group("sep")
        scheme_match = _URI_SCHEME_TAIL_RE.search(text, max(pos, sep_start - 48), sep_start)
        has_scheme = scheme_match is not None
        if not has_scheme and not _is_uri_prev_allowed(text, sep_start):
            out.append(text[pos:sep_end])
            pos = sep_end
            continue
        if has_scheme and scheme_match is not None:
            # Ensure scheme and separator encoding are compatible (plain, pct1, or pct2).
            low_sep = sep_token.lower()
            low_col = scheme_match.group(2).lower()
            if (low_sep == _PCT2_SEP and low_col != "%253a") or (low_sep == _PCT1_SEP and low_col != "%3a"):
                has_scheme = False
        preceded_by_eq = (not has_scheme) and _is_uri_preceded_by_eq(text, sep_start)
        chunk_end = _find_uri_chunk_end(text, sep_end, sep_token)
        chunk = text[sep_end:chunk_end]
        out.append(text[pos:sep_end])
        low_chunk = chunk.lower()
        if chunk and ("@" in chunk or "%40" in low_chunk or "%2540" in low_chunk):
            out.append(
                _redact_uri_chunk(
                    chunk,
                    has_scheme=has_scheme,
                    sep_token=sep_token,
                    preceded_by_eq=preceded_by_eq,
                )
            )
        else:
            out.append(chunk)
        pos = chunk_end
    return "".join(out)


def _find_header_value_end(text: str, start: int, open_quote: str) -> int:
    n = len(text)
    if open_quote:
        i = start
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == open_quote:
                return i
            i += 1
        return n
    return n


def _looks_like_bearer_token(tok: str) -> bool:
    if tok.startswith(_REDACTED):
        return tok != _REDACTED
    if len(tok) < 8:
        return False
    has_upper = False
    has_lower = False
    for ch in tok:
        if ch.isdigit() or ch in "._~+/=-":
            return True
        if "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
    return (has_upper and has_lower) or len(tok) >= 16


def _looks_like_basic_token(tok: str) -> bool:
    if tok.startswith(_REDACTED):
        return tok != _REDACTED
    if len(tok) < 8:
        return False
    has_upper = False
    has_lower = False
    for ch in tok:
        if ch.isdigit() or ch in "+/=":
            return True
        if "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
    return (has_upper and has_lower) or len(tok) >= 16


def _redact_digest_params(segment: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group("k")
        if key.lower() not in _DIGEST_SECRET_KEYS:
            return match.group(0)
        val = match.group("v")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            inner = val[1:-1]
            if inner == _REDACTED:
                return match.group(0)
            return f"{key}{match.group('eq')}{val[0]}{_REDACTED}{val[-1]}"
        if val == _REDACTED:
            return match.group(0)
        return f"{key}{match.group('eq')}{_REDACTED}"

    return _DIGEST_PARAM_RE.sub(_sub, segment)


def _redact_sigv4_params(segment: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        val = match.group("v")
        if val == _REDACTED:
            return match.group(0)
        return f"{match.group('k')}{match.group('eq')}{_REDACTED}"

    return _SIGV4_PARAM_RE.sub(_sub, segment)


def _skip_redacted_prefix(text: str, start: int) -> int:
    pos = start
    red_len = len(_REDACTED)
    while text.startswith(_REDACTED, pos):
        pos += red_len
    return pos


def _find_auth_tail_end(text: str, start: int) -> int:
    """Scan past an auth token (and any smuggled [REDACTED] segments) to the next delimiter."""
    n = len(text)
    red_len = len(_REDACTED)
    bracket_depth = 0
    i = start
    while i < n:
        ch = text[i]
        if ch == "[" and text.startswith(_REDACTED, i):
            i += red_len
            continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                return i
            bracket_depth -= 1
        elif ch in ",;)}":
            return i
        i += 1
    return n


def _is_quote_wrapped_redacted(tok: str) -> bool:
    if len(tok) >= 2 and tok[0] in ('"', "'") and tok[-1] == tok[0]:
        tok = tok[1:-1]
    return tok.startswith(_REDACTED)


def _redact_standalone_scheme(text: str, pattern: re.Pattern[str], predicate: Callable[[str], bool]) -> str:
    """Redact standalone Bearer/Basic tokens including space-separated [REDACTED] smuggling in O(N)."""
    out: list[str] | None = None
    emit_pos = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = pattern.search(text, pos)
        if m is None:
            break
        tok = m.group("tok")
        tok_start = m.start("tok")
        end = m.end()
        should_redact = False
        if tok.startswith(_REDACTED):
            should_redact = tok != _REDACTED
        elif _is_quote_wrapped_redacted(tok):
            should_redact = tok not in (f'"{_REDACTED}"', f"'{_REDACTED}'")
        elif predicate(tok):
            should_redact = True
        # Consume immediately following horizontal-whitespace-separated smuggled tokens in one pass.
        if should_redact or tok == _REDACTED or _is_quote_wrapped_redacted(tok):
            scan = end
            while scan < n and text[scan] in (" ", "\t"):
                ws = scan
                while scan < n and text[scan] in (" ", "\t"):
                    scan += 1
                if scan == ws or scan >= n:
                    break
                tok_end = scan
                while tok_end < n:
                    ch = text[tok_end]
                    if ch == "[" and text.startswith(_REDACTED, tok_end):
                        tok_end += len(_REDACTED)
                        continue
                    if ch in " \t\"'`,;)\\]}":
                        break
                    tok_end += 1
                nxt = text[scan:tok_end]
                if not nxt:
                    break
                if nxt.startswith(_REDACTED) or _is_quote_wrapped_redacted(nxt) or predicate(nxt):
                    should_redact = True
                    end = tok_end
                    scan = tok_end
                    continue
                break
        if should_redact:
            if out is None:
                out = []
            out.append(text[emit_pos:tok_start])
            out.append(_REDACTED)
            emit_pos = end
        pos = end
    if out is None:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _redact_auth_headers(text: str) -> str:
    # Redact Cookie / Set-Cookie header values.
    if "cookie" in text.lower():
        out: list[str] = []
        pos = 0
        while pos < len(text):
            m = _COOKIE_HEADER_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            prev = text[m.start() - 1] if m.start() > 0 else ""
            if prev and (prev.isalnum() or prev in ("_", "-")):
                out.append(text[pos : m.end()])
                pos = m.end()
                continue
            val_start = m.end()
            quote = m.group("q")
            val_end = _find_header_value_end(text, val_start, quote)
            val = text[val_start:val_end]
            out.append(text[pos:val_start])
            out.append(_REDACTED if val and val != _REDACTED else val)
            pos = val_end
        text = "".join(out)

    # Redact Authorization / Proxy-Authorization headers (preserving scheme labels where safe).
    if "authorization" in text.lower():
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _AUTH_HEADER_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            prev = text[m.start() - 1] if m.start() > 0 else ""
            if prev and (prev.isalnum() or prev in ("_", "-")):
                out.append(text[pos : m.end()])
                pos = m.end()
                continue
            val_start = m.end()
            quote = m.group("q")
            val_end = _find_header_value_end(text, val_start, quote)
            val = text[val_start:val_end]
            out.append(text[pos:val_start])
            if not val or val == _REDACTED:
                out.append(val)
            else:
                low_val = val.lower()
                if low_val.startswith("aws4-hmac-sha256 "):
                    out.append(_redact_sigv4_params(val))
                elif low_val.startswith("digest "):
                    out.append(_redact_digest_params(val))
                elif low_val.startswith(("bearer ", "basic ", "token ", "apikey ", "oauth ", "ntlm ", "negotiate ")):
                    space = val.find(" ")
                    scheme = val[:space]
                    rest = val[space + 1 :].lstrip()
                    if not rest or rest == _REDACTED:
                        out.append(val)
                    elif quote:
                        out.append(f"{scheme} {_REDACTED}")
                    else:
                        tail_end = _find_auth_tail_end(rest, 0)
                        out.append(f"{scheme} {_REDACTED}{rest[tail_end:]}")
                else:
                    out.append(_REDACTED)
            # Consume un-delimited trailing smuggled tokens after a quoted auth value (e.g. "[REDACTED]" <tok>).
            if quote and val_end < n and text[val_end] == quote:
                ws_end = val_end + 1
                while ws_end < n and text[ws_end] in (" ", "\t"):
                    ws_end += 1
                if ws_end < n and text[ws_end] not in ",;)}]:":
                    tail_end = _find_auth_tail_end(text, ws_end)
                    out.append(quote)
                    pos = tail_end
                    continue
            pos = val_end
        text = "".join(out)

    # Standalone SigV4 headers.
    if "aws4-hmac-sha256" in text.lower():
        out = []
        pos = 0
        while pos < len(text):
            m = _SIGV4_HEADER_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            seg_start = m.end()
            seg_end = len(text)
            out.append(text[pos:seg_start])
            out.append(_redact_sigv4_params(text[seg_start:seg_end]))
            pos = seg_end
        text = "".join(out)

    # Standalone Digest headers containing response=.
    if "digest" in text.lower() and "response=" in text.lower():
        out = []
        pos = 0
        while pos < len(text):
            m = _DIGEST_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            seg_start = m.end()
            seg = text[seg_start:]
            out.append(text[pos:seg_start])
            if "response=" in seg.lower():
                out.append(_redact_digest_params(seg))
                pos = len(text)
            else:
                pos = seg_start
        text = "".join(out)

    # Standalone Bearer / Basic credentials.
    if "bearer" in text.lower():
        text = _redact_standalone_scheme(text, _BEARER_STANDALONE_RE, _looks_like_bearer_token)

    if "basic" in text.lower():
        text = _redact_standalone_scheme(text, _BASIC_STANDALONE_RE, _looks_like_basic_token)

    return text


_HEADER_ONLY_COLON_KEYS = frozenset({"authorization", "proxy_authorization", "cookie", "set_cookie"})


_SENSITIVE_KEY_SUFFIX_RE = re.compile(
    r"(?:password|passwd|passphrase|pass_phrase|password_value|password_hash|passwd_hash|"
    r"secret|secret_key|secret_value|secret_access_key|token|token_value|token_hex|token_str|"
    r"apikey|api_key|api_key_value|access_key|access_key_id|private_key|signing_key|"
    r"master_key|encryption_key|auth_key|service_key|license_key|ssh_key|credential|"
    r"credentials|signature|session_id|sessionid|set_cookie|conn_str|connection_string|database_url)\Z"
)


def _normalize_kv_key(key: str) -> str:
    norm = key.lower().replace("-", "_")
    if "%" in norm:
        norm = norm.replace("%255f", "_").replace("%5f", "_")
    return norm


def _is_sensitive_key(key: str) -> bool:
    if len(key) < 3:
        return False
    norm = _normalize_kv_key(key)
    if norm in _KV_EXACT_SENSITIVE_KEYS:
        return True
    last_sep = norm.rfind("_")
    tail = norm[last_sep + 1 :] if last_sep >= 0 else norm
    if tail in _KV_SUFFIX_BOUNDED_SEGMENTS:
        return True
    return _SENSITIVE_KEY_SUFFIX_RE.search(norm) is not None


def _is_kv_prev_allowed(text: str, start: int, *, has_pct: bool) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if not (prev.isalnum() or prev in ("_", "-", ".")):
        return True
    if not has_pct:
        return False
    return _KV_DELIM_PREV_PCT_RE.search(text, max(0, start - 5), start) is not None


def _redact_kv_secrets(text: str) -> str:
    low_text = text.lower()
    has_pct = "%" in text
    if (
        "=" not in text
        and ":" not in text
        and (
            not has_pct
            or ("%3d" not in low_text and "%3a" not in low_text and "%253d" not in low_text and "%253a" not in low_text)
        )
    ):
        return text
    if not any(hint in low_text for hint in _KV_SENSITIVE_HINTS):
        return text
    out: list[str] | None = None
    emit_pos = 0
    pos = 0
    n = len(text)
    red_len = len(_REDACTED)
    key_cache: dict[str, bool] = {}
    search = _KV_ENTRY_RE.search
    while pos < n:
        match = search(text, pos)
        if match is None:
            break
        key = match.group("key")
        if len(key) < 3:
            pos = match.end()
            continue
        sens = key_cache.get(key)
        if sens is None:
            sens = _is_sensitive_key(key)
            if len(key_cache) < 512:
                key_cache[key] = sens
        if not sens:
            pos = match.end()
            continue
        key_start = match.start()
        sep = match.group("sep")
        norm_key = _normalize_kv_key(key)
        if not _is_kv_prev_allowed(text, key_start, has_pct=has_pct) or (
            norm_key in _HEADER_ONLY_COLON_KEYS and (":" in sep or "%3a" in sep.lower())
        ):
            pos = match.end()
            continue
        val_start = match.end()
        if val_start >= n:
            pos = val_start
            break
        first = text[val_start]
        if first in ('"', "'"):
            i = val_start + 1
            while i < n:
                ch = text[i]
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == first:
                    break
                i += 1
            if i < n and text[i] == first:
                inner = text[val_start + 1 : i]
                if inner and inner != _REDACTED:
                    if out is None:
                        out = []
                    out.append(text[emit_pos : val_start + 1])
                    out.append(_REDACTED)
                    emit_pos = i
                pos = i + 1
            else:
                inner = text[val_start + 1 :]
                if inner and inner != _REDACTED:
                    if out is None:
                        out = []
                    out.append(text[emit_pos : val_start + 1])
                    out.append(_REDACTED)
                    emit_pos = n
                pos = n
            continue
        search_from = _skip_redacted_prefix(text, val_start)
        while True:
            end_m = _KV_END_DELIM_RE.search(text, search_from)
            if end_m is None:
                val_end = n
                break
            hit = end_m.start()
            # Never split an embedded [REDACTED] marker inside a value (prevents ']]' doubling and leaks).
            if (
                text[hit] == "]"
                and hit - (red_len - 1) >= val_start
                and text.startswith(_REDACTED, hit - (red_len - 1))
            ):
                search_from = hit + 1
                continue
            val_end = hit
            break
        val = text[val_start:val_end]
        if val and val != _REDACTED:
            if out is None:
                out = []
            out.append(text[emit_pos:val_start])
            out.append(_REDACTED)
            emit_pos = val_end
        pos = val_end
    if out is None:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def sanitize_diagnostic(text: str) -> str:
    """Strip terminal/control/BiDi characters and redact secrets in linear time.

    Idempotent: ``sanitize_diagnostic(sanitize_diagnostic(x)) == sanitize_diagnostic(x)``.
    """
    raw = _require_str(text, label="diagnostic text")
    cleaned = _strip_terminal_and_control(raw)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_uri_credentials(cleaned)
    cleaned = _redact_bare_at_credentials(cleaned)
    cleaned = _SLACK_WEBHOOK_RE.sub(
        lambda m: m.group(0) if m.group(2) == _REDACTED else m.group(1) + _REDACTED,
        cleaned,
    )
    cleaned = _API_KEY_TOKEN_RE.sub(_REDACTED, cleaned)
    if "aws4_request" in cleaned.lower():
        cleaned = _AWS4_CRED_RE.sub(
            lambda m: m.group(0) if m.group("v") == _REDACTED else f"{m.group('k')}{m.group('eq')}{_REDACTED}",
            cleaned,
        )
    cleaned = _redact_kv_secrets(cleaned)
    return cleaned


def _format_error(exc: BaseException) -> str:
    return sanitize_diagnostic(str(exc))


def _is_symlink_errno(err: int | None) -> bool:
    return err in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP))


def _open_dir_nofollow(
    path: Path | None,
    *,
    label: str,
    dir_fd: int | None = None,
    name: str | None = None,
) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        if dir_fd is not None and name is not None:
            _reject_forbidden_chars(name, label=label)
            if not name or name in (".", "..") or "/" in name or "\\" in name:
                raise EntangledCheckError(f"unsafe directory entry name for {label}: {name!r}")
            fd = os.open(name, flags, dir_fd=dir_fd)
        elif path is not None:
            fd = os.open(path, flags)
        else:
            raise EntangledCheckError(f"missing directory target for {label}")
    except FileNotFoundError:
        raise
    except OSError as exc:
        if _is_symlink_errno(exc.errno):
            raise EntangledCheckError(f"refusing symlink directory for {label}") from exc
        if exc.errno == errno.ENOTDIR:
            raise EntangledCheckError(f"expected directory for {label}") from exc
        raise EntangledCheckError(f"cannot open directory {label}: {_format_error(exc)}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise EntangledCheckError(f"expected directory for {label}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_root_fd(repo_root: Path | None) -> tuple[Path, int]:
    raw_root: object = REPO_ROOT if repo_root is None else repo_root
    validated = _validate_fs_path(raw_root, label="repo_root")
    try:
        resolved = validated.resolve(strict=True)
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing repo root: {sanitize_diagnostic(str(validated))}") from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise EntangledCheckError(
            f"cannot resolve repo root {sanitize_diagnostic(str(validated))}: {_format_error(exc)}"
        ) from exc
    _reject_forbidden_chars(str(resolved), label="resolved repo_root")
    try:
        fd = _open_dir_nofollow(resolved, label=sanitize_diagnostic(str(resolved)))
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing repo root: {sanitize_diagnostic(str(resolved))}") from exc
    return resolved, fd


def _read_regular_file_at(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    label: str,
) -> tuple[bytes, os.stat_result]:
    _reject_forbidden_chars(name, label=label)
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise EntangledCheckError(f"unsafe file entry name for {label}: {sanitize_diagnostic(name)!r}")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise EntangledCheckError(f"invalid max_bytes for {label}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if _is_symlink_errno(exc.errno):
            raise EntangledCheckError(f"refusing symlink file for {label}") from exc
        raise EntangledCheckError(f"cannot open {label}: {_format_error(exc)}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EntangledCheckError(f"refusing non-regular file for {label}")
        if st.st_size > max_bytes:
            raise EntangledCheckError(f"{label} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise EntangledCheckError(f"{label} exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks), st
    except EntangledCheckError:
        raise
    except OSError as exc:
        raise EntangledCheckError(f"cannot read {label}: {_format_error(exc)}") from exc
    finally:
        os.close(fd)


def _decode_utf8_strict(data: bytes, *, label: str) -> str:
    if b"\x00" in data:
        raise EntangledCheckError(f"{label} contains a NUL byte")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EntangledCheckError(f"{label} is not valid UTF-8: {_format_error(exc)}") from exc


def _read_relative_regular_file(
    root_fd: int,
    rel_posix: str,
    *,
    max_bytes: int,
    label: str,
) -> tuple[bytes, os.stat_result]:
    parts = _validate_relative_posix(rel_posix, label=label)
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for part in parts[:-1]:
            next_fd = _open_dir_nofollow(None, dir_fd=cur_fd, name=part, label=f"{label} parent {part}")
            opened.append(next_fd)
            cur_fd = next_fd
        return _read_regular_file_at(cur_fd, parts[-1], max_bytes=max_bytes, label=label)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _validate_relative_posix(rel: str, *, label: str) -> tuple[str, ...]:
    _reject_forbidden_chars(rel, label=label)
    if not rel:
        raise EntangledCheckError(f"{label} must not be empty")
    if rel.startswith("/") or rel.endswith("/") or "\\" in rel:
        raise EntangledCheckError(f"{label} must be a normalized relative POSIX path: {sanitize_diagnostic(rel)!r}")
    if _WINDOWS_DRIVE_RE.match(rel) is not None:
        raise EntangledCheckError(f"{label} must not include a drive prefix: {sanitize_diagnostic(rel)!r}")
    parts = tuple(rel.split("/"))
    for part in parts:
        if not part or part in (".", ".."):
            raise EntangledCheckError(f"{label} contains unsafe path segment: {sanitize_diagnostic(rel)!r}")
    return parts


def _scan_templates_dir(root_fd: int) -> tuple[dict[str, str], list[str]]:
    """Safely walk ``control/site_contract/templates`` via ``dir_fd`` without following symlinks."""
    problems: list[str] = []
    on_disk: dict[str, str] = {}
    opened: list[int] = []
    try:
        cur_fd = root_fd
        for part in ("control", "site_contract", "templates"):
            try:
                next_fd = _open_dir_nofollow(None, dir_fd=cur_fd, name=part, label=f"templates path component {part}")
            except FileNotFoundError:
                return {}, [f"missing template directory: {TEMPLATE_PREFIX.rstrip('/')}"]
            except EntangledCheckError as exc:
                return {}, [_format_error(exc)]
            opened.append(next_fd)
            cur_fd = next_fd

        seen_files = 0

        def _walk(dir_fd: int, prefix: str, depth: int) -> None:
            nonlocal seen_files
            if depth > MAX_DIR_DEPTH:
                problems.append(f"template directory exceeds max depth {MAX_DIR_DEPTH}: {sanitize_diagnostic(prefix)}")
                return
            try:
                names = sorted(os.listdir(dir_fd))
            except OSError as exc:
                problems.append(f"cannot list template directory {sanitize_diagnostic(prefix)}: {_format_error(exc)}")
                return
            for name in names:
                rel = f"{prefix}{name}" if not prefix else f"{prefix}/{name}"
                bad = _find_forbidden_char(name)
                if bad is not None:
                    problems.append(f"unsafe template entry name contains {bad}: {sanitize_diagnostic(rel)}")
                    continue
                if name in (".", "..") or "/" in name or "\\" in name:
                    problems.append(f"unsafe template entry name: {sanitize_diagnostic(rel)}")
                    continue
                try:
                    entry_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError as exc:
                    problems.append(f"cannot stat template entry {sanitize_diagnostic(rel)}: {_format_error(exc)}")
                    continue
                mode = entry_st.st_mode
                if stat.S_ISLNK(mode):
                    problems.append(f"symlink not allowed in templates/: {sanitize_diagnostic(rel)}")
                    continue
                if stat.S_ISDIR(mode):
                    try:
                        sub_fd = _open_dir_nofollow(None, dir_fd=dir_fd, name=name, label=f"template dir {rel}")
                    except (FileNotFoundError, EntangledCheckError) as exc:
                        problems.append(f"unsafe template directory {sanitize_diagnostic(rel)}: {_format_error(exc)}")
                        continue
                    try:
                        _walk(sub_fd, rel, depth + 1)
                    finally:
                        os.close(sub_fd)
                    continue
                if not stat.S_ISREG(mode):
                    problems.append(f"non-regular file not allowed in templates/: {sanitize_diagnostic(rel)}")
                    continue
                seen_files += 1
                if seen_files > MAX_TEMPLATE_FILES:
                    problems.append(f"templates/ exceeds max file count {MAX_TEMPLATE_FILES}")
                    return
                try:
                    raw, _st = _read_regular_file_at(
                        dir_fd,
                        name,
                        max_bytes=MAX_TEMPLATE_BYTES,
                        label=f"template {rel}",
                    )
                    text = _decode_utf8_strict(raw, label=f"template {rel}")
                except (FileNotFoundError, EntangledCheckError) as exc:
                    problems.append(_format_error(exc))
                    continue
                on_disk[rel] = text

        _walk(cur_fd, "", 0)
        return on_disk, problems
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _require_entangled() -> None:
    try:
        from entangled.config import AnnotationMethod  # noqa: F401
        from entangled.interface import Document  # noqa: F401
        from entangled.io import TransactionMode, transaction  # noqa: F401
        from entangled.io.virtual import FileCache, VirtualFS  # noqa: F401
    except ModuleNotFoundError as exc:  # pragma: no cover - env-dependent
        raise EntangledMissing(EntangledMissing.MESSAGE) from exc


def _load_expected_from_root_fd(root: Path, root_fd: int) -> dict[str, str]:
    _require_entangled()
    from entangled.config import AnnotationMethod
    from entangled.interface import Document
    from entangled.io import TransactionMode, transaction
    from entangled.io.virtual import VirtualFS

    site_contract = root / "SITE-CONTRACT.md"
    entangled_toml = root / "entangled.toml"

    try:
        contract_raw, _contract_st = _read_regular_file_at(
            root_fd,
            "SITE-CONTRACT.md",
            max_bytes=MAX_CONTRACT_BYTES,
            label=f"literate source {site_contract}",
        )
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing literate source: {sanitize_diagnostic(str(site_contract))}") from exc
    contract_text = _decode_utf8_strict(contract_raw, label="SITE-CONTRACT.md")

    try:
        _cfg_raw, cfg_st = _read_regular_file_at(
            root_fd,
            "entangled.toml",
            max_bytes=MAX_CONFIG_BYTES,
            label=f"Entangled config {entangled_toml}",
        )
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing Entangled config: {sanitize_diagnostic(str(entangled_toml))}") from exc
    _decode_utf8_strict(_cfg_raw, label="entangled.toml")

    # Entangled resolves config relative to process cwd. Keep cwd pinned to the
    # verified root fd for Document() construction and restore on exit.
    prev_cwd_fd: int | None = None
    prev_cwd_path: str | None = None
    has_fchdir = hasattr(os, "fchdir")
    try:
        if has_fchdir:
            prev_cwd_fd = os.open(".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            os.fchdir(root_fd)
        else:
            prev_cwd_path = os.getcwd()
            os.chdir(root)

        doc = Document()
        try:
            post_cfg_st = os.stat("entangled.toml", dir_fd=root_fd, follow_symlinks=False)
        except OSError as exc:
            raise EntangledCheckError(f"entangled.toml unavailable during load: {_format_error(exc)}") from exc
        if not stat.S_ISREG(post_cfg_st.st_mode) or (post_cfg_st.st_dev, post_cfg_st.st_ino) != (
            cfg_st.st_dev,
            cfg_st.st_ino,
        ):
            raise EntangledCheckError("entangled.toml changed during load")

        # Load input files via hardened dir_fd reads into VirtualFS so Entangled
        # never opens symlinks, FIFOs, or on-disk .entangled/ state.
        virtual_files: dict[str, str] = {}
        input_files = list(doc.input_files()) if hasattr(doc, "input_files") else [Path("SITE-CONTRACT.md")]
        for input_path in input_files:
            pure_input = _validate_pure_path(input_path, label="Entangled input file")
            rel_input = pure_input.as_posix()
            if rel_input == "SITE-CONTRACT.md":
                virtual_files[rel_input] = contract_text
                continue
            try:
                raw_input, _in_st = _read_relative_regular_file(
                    root_fd,
                    rel_input,
                    max_bytes=MAX_CONTRACT_BYTES,
                    label=f"Entangled input {rel_input}",
                )
            except FileNotFoundError as exc:
                raise EntangledCheckError(f"missing Entangled input: {sanitize_diagnostic(rel_input)}") from exc
            virtual_files[rel_input] = _decode_utf8_strict(raw_input, label=rel_input)

        if "SITE-CONTRACT.md" not in virtual_files:
            virtual_files["SITE-CONTRACT.md"] = contract_text
        fs = VirtualFS.from_dict(virtual_files)
        with transaction(TransactionMode.SHOW, fs=fs) as txn:
            doc.load(txn)
            targets = list(doc.reference_map.targets())
            if not targets:
                raise EntangledCheckError(f"{site_contract.name} defines no Entangled file= targets")
            expected: dict[str, str] = {}
            for target in targets:
                path = _validate_pure_path(target, label="Entangled target")
                text, _deps = doc.target_text(path)
                if type(text) is not str:
                    raise EntangledCheckError(
                        f"Entangled target {sanitize_diagnostic(path.as_posix())} returned non-str"
                    )
                # Match Entangled's on-disk write normalization (final newline).
                if text and not text.endswith("\n"):
                    text = text + "\n"
                elif text == "":
                    # Empty fence bodies crash Entangled on write; treat as invalid.
                    raise EntangledCheckError(
                        f"Entangled target {sanitize_diagnostic(path.as_posix())} has empty content"
                    )
                rel = _to_template_relative(path)
                if rel in expected:
                    raise EntangledCheckError(f"duplicate Entangled target for {sanitize_diagnostic(rel)}")
                expected[rel] = text
            # AnnotationMethod documents the naked requirement in entangled.toml.
            _ = AnnotationMethod.NAKED
            return expected
    finally:
        if prev_cwd_fd is not None:
            try:
                os.fchdir(prev_cwd_fd)
            finally:
                os.close(prev_cwd_fd)
        elif prev_cwd_path is not None:
            os.chdir(prev_cwd_path)


def expected_literate_contents(*, repo_root: Path | None = None) -> dict[str, str]:
    """Return relative template path -> expected text from SITE-CONTRACT.md."""
    _require_entangled()
    root, root_fd = _open_root_fd(repo_root)
    try:
        return _load_expected_from_root_fd(root, root_fd)
    finally:
        os.close(root_fd)


def _to_template_relative(path: Path | PurePath) -> str:
    pure = _validate_pure_path(path, label="Entangled target")
    posix = pure.as_posix()
    _reject_forbidden_chars(posix, label="Entangled target")
    if posix.startswith("/") or "\\" in posix or _WINDOWS_DRIVE_RE.match(posix) is not None:
        raise EntangledCheckError(
            f"Entangled target {sanitize_diagnostic(posix)!r} must be a relative path under {TEMPLATE_PREFIX}"
        )
    if posix.startswith(TEMPLATE_PREFIX):
        rel = posix[len(TEMPLATE_PREFIX) :]
    # Allow targets written relative to templates/ only if misconfigured.
    elif posix.startswith("templates/"):
        rel = posix[len("templates/") :]
    else:
        raise EntangledCheckError(
            f"Entangled target {sanitize_diagnostic(posix)!r} is outside {TEMPLATE_PREFIX} "
            "(site-contract literate scope is templates only)"
        )
    _validate_relative_posix(rel, label="Entangled template relative path")
    return rel


def _check_parity_with_count(*, repo_root: Path | None = None) -> tuple[list[str], int]:
    try:
        root, root_fd = _open_root_fd(repo_root)
    except EntangledCheckError as exc:
        return [_format_error(exc)], 0

    try:
        try:
            _raw_contract, _st_c = _read_regular_file_at(
                root_fd,
                "SITE-CONTRACT.md",
                max_bytes=MAX_CONTRACT_BYTES,
                label="SITE-CONTRACT.md",
            )
        except FileNotFoundError:
            return [f"missing {sanitize_diagnostic(str(root / 'SITE-CONTRACT.md'))}"], 0
        except EntangledCheckError as exc:
            return [_format_error(exc)], 0

        try:
            _raw_cfg, _st_cfg = _read_regular_file_at(
                root_fd,
                "entangled.toml",
                max_bytes=MAX_CONFIG_BYTES,
                label="entangled.toml",
            )
        except FileNotFoundError:
            return [f"missing {sanitize_diagnostic(str(root / 'entangled.toml'))}"], 0
        except EntangledCheckError as exc:
            return [_format_error(exc)], 0

        try:
            expected = _load_expected_from_root_fd(root, root_fd)
        except EntangledMissing:
            raise  # environment problem: main() reports it without the parity hint
        except EntangledCheckError as exc:
            return [_format_error(exc)], 0

        on_disk, problems = _scan_templates_dir(root_fd)
    finally:
        os.close(root_fd)

    # Every literate target must match on disk exactly.
    for rel, text in sorted(expected.items()):
        if rel not in on_disk:
            problems.append(f"missing tangled template: {sanitize_diagnostic(rel)}")
            continue
        if on_disk[rel] != text:
            problems.append(f"drift: {sanitize_diagnostic(rel)} (SITE-CONTRACT.md vs templates/)")

    # Scaffold inventory: every on-disk template is literate or a registry seed.
    for rel in sorted(on_disk):
        if rel in expected:
            continue
        if rel in REGISTRY_SEED_RELATIVE:
            continue
        problems.append(
            "unexpected non-literate template (not in SITE-CONTRACT.md and not a registry seed): "
            f"{sanitize_diagnostic(rel)}"
        )

    # Registry seeds must still be present (site-init depends on them).
    for rel in sorted(REGISTRY_SEED_RELATIVE):
        if rel not in on_disk:
            problems.append(f"missing generator-owned registry seed: {sanitize_diagnostic(rel)}")

    # No Entangled target may claim a registry seed path (would dual-own).
    for rel in sorted(expected):
        if rel in REGISTRY_SEED_RELATIVE:
            problems.append(
                f"registry seed {sanitize_diagnostic(rel)} must not be an Entangled target "
                "(single authority: generate_registry_seeds)"
            )

    return problems, len(expected)


def check_parity(*, repo_root: Path | None = None) -> list[str]:
    """Return a list of human-readable problems (empty means OK)."""
    problems, _literate = _check_parity_with_count(repo_root=repo_root)
    return problems


def _validate_argv(argv: list[str] | None) -> list[str] | None:
    if argv is None:
        return None
    if type(argv) is not list:
        raise EntangledCheckError("argv must be a list of str or None")
    for idx, item in enumerate(argv):
        if type(item) is not str:
            raise EntangledCheckError(f"argv[{idx}] must be a str")
        _reject_forbidden_chars(item, label=f"argv[{idx}]")
    return argv


def main(argv: list[str] | None = None) -> int:
    try:
        validated_argv = _validate_argv(argv)
        _validate_env_path(os.environ, var="HOME")
    except EntangledCheckError as exc:
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1

    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(validated_argv)

    prev_cwd = os.getcwd()
    try:
        os.chdir(REPO_ROOT)
        problems, literate = _check_parity_with_count(repo_root=REPO_ROOT)
    except EntangledCheckError as exc:  # includes EntangledMissing: no parity hint
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1
    finally:
        try:
            os.chdir(prev_cwd)
        except OSError:
            pass

    if problems:
        print("error: site-contract Entangled parity failed:", file=sys.stderr)
        for item in problems:
            print(f"  - {sanitize_diagnostic(item)}", file=sys.stderr)
        print(
            "hint: edit SITE-CONTRACT.md then `entangled tangle --force`, "
            "or restore templates from the document; registry seeds use "
            "`python -m control.site_contract.generate_registry_seeds`",
            file=sys.stderr,
        )
        return 1

    print(
        f"site-contract Entangled parity OK "
        f"({literate} literate templates; {len(REGISTRY_SEED_RELATIVE)} registry seeds generator-owned)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
