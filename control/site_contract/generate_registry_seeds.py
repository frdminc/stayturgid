#!/usr/bin/env python3
"""Generate site registry seeds from product-owned defaults and declarations."""

from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import cast
from urllib.parse import unquote, urlsplit

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_DIR = Path(__file__).resolve().parent
SOURCE_MAP = CONTRACT_DIR / "registry_sources.yml"
TEMPLATE_DIR = CONTRACT_DIR / "templates" / "registry"

_HOME_LOOKUP = re.compile(r"\{\{\s{0,32}lookup\('env',\s{0,32}'HOME'\)\s{0,32}\}\}")
_JINJA_DEFAULT_INTEGER = re.compile(r"default\(\s{0,32}([0-9]{1,10})\s{0,32}(?:,\s{0,32}true\s{0,32})?\)")

_MAX_YAML_BYTES = 1_048_576
_MAX_JSON_BYTES = 1_048_576
_MAX_TEXT_BYTES = 1_048_576
_MAX_DEPTH = 64
_MAX_NODES = 10_000
_MAX_DIGITS = 4300
_MAX_JSON_ESCAPES = 10_000
_MAX_URL_LENGTH = 2048
_MAX_HOSTNAME_LENGTH = 253
_MAX_REGEX_LENGTH = 512
_MAX_PCT_ROUNDS = 4
_MAX_SCHEME_LENGTH = 32
_MAX_PEM_HEADER_SPAN = 128

_ALLOWED_URL_SCHEMES = frozenset({"http", "https", "ssh", "et", "ard"})
_KNOWN_TRANSPORT_SCHEMES = frozenset(
    {"http", "https", "ftp", "ftps", "ssh", "git", "ws", "wss", "et", "ard", "grpc", "grpcs"}
)
_FORBIDDEN_YAML_TAGS = frozenset(
    {
        "tag:yaml.org,2002:merge",
        "tag:yaml.org,2002:omap",
        "tag:yaml.org,2002:pairs",
        "tag:yaml.org,2002:set",
        "tag:yaml.org,2002:binary",
    }
)
_DARWIN_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_FSYNC_IGNORED_ERRNOS = frozenset({errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP})

_REDACTED = "[REDACTED]"
_PEM_DASHES = "-" * 5
_PEM_BEGIN = _PEM_DASHES + "BEGIN "
_PEM_END = _PEM_DASHES + "END "
_ASCII_LOWER_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+._-")
_SCHEME_START_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_")
_HEADER_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_TOKEN_STOP_CHARS = frozenset(" \t\r\n\f\v\"'`<>()")
_JSON_WHITESPACE = frozenset(" \t\r\n")
_JSON_SIMPLE_ESCAPES = frozenset('"\\/bfnrt')
_CTRL_OR_ESC_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SURROGATE_RE = re.compile(r"[\uD800-\uDFFF]")
_QF_DELIM_RE = re.compile(r"[?#&;]")
_TOKEN_STOP_RE = re.compile(r"[ \t\r\n\f\v\"'`<>()\[\]]")
_AUTH_HDR_LOW_RE = re.compile(r"(?<![a-z0-9_-])(?:proxy-)?authorization(?![a-z0-9_-])")

_SENSITIVE_PARAMS = frozenset(
    {
        "token",
        "access_token",
        "accesstoken",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_token",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "client_token",
        "bearer",
        "bearer_token",
        "private_token",
        "oauth_token",
        "bot_token",
        "gh_token",
        "github_token",
        "pat",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "pin",
        "secret",
        "client_secret",
        "api_secret",
        "app_secret",
        "signing_secret",
        "webhook_secret",
        "shared_secret",
        "aws_secret_access_key",
        "key",
        "api_key",
        "apikey",
        "access_key",
        "accesskey",
        "access_key_id",
        "aws_access_key_id",
        "private_key",
        "signing_key",
        "master_key",
        "encryption_key",
        "secret_key",
        "auth_key",
        "x_api_key",
        "x_auth_token",
        "auth",
        "authorization",
        "proxy_authorization",
        "credential",
        "credentials",
        "cred",
        "signature",
        "sig",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
        "session",
        "sessionid",
        "session_id",
        "sessid",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "cfid",
        "cftoken",
        "jwt",
        "cookie",
        "set_cookie",
        "code",
        "samlresponse",
        "assertion",
    }
)
_SENSITIVE_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_apikey",
    "_api_key",
    "_access_key",
    "_private_key",
    "_secret_key",
    "_signature",
    "_session",
    "_session_id",
    "_sessionid",
    "_credential",
    "_credentials",
    "_auth",
    "_cookie",
)
_REDIRECT_PARAMS = frozenset(
    {
        "next",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "return_to",
        "return_url",
        "url",
        "callback",
        "continue",
        "goto",
        "dest",
        "target",
    }
)


class RegistrySourceError(ValueError):
    """Raised when a declared product claim cannot be resolved."""


class _IndentedSafeDumper(yaml.SafeDumper):
    """Match the repository's yamllint indentation for block sequences."""

    def increase_indent(self, flow: bool = False, indentless: bool = False) -> None:
        return super().increase_indent(flow, False)


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ECMA-48 escape/control sequences and C0/DEL/C1 controls in O(N)."""
    if not _CTRL_OR_ESC_RE.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        o = ord(ch)
        if o == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            no = ord(nxt)
            if nxt == "[":
                i = _consume_csi(text, i + 2, n)
                continue
            if nxt == "]":
                i = _consume_string_sequence(text, i + 2, n, allow_bel=True)
                continue
            if nxt in ("P", "X", "^", "_"):
                i = _consume_string_sequence(text, i + 2, n, allow_bel=False)
                continue
            if nxt in ("(", ")", "*", "+", "-", "."):
                if i + 2 < n and 0x30 <= ord(text[i + 2]) <= 0x7E:
                    i += 3
                else:
                    i += 1
                continue
            if 0x30 <= no <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if o == 0x9B:
            i = _consume_csi(text, i + 1, n)
            continue
        if o == 0x9D:
            i = _consume_string_sequence(text, i + 1, n, allow_bel=True)
            continue
        if o in (0x90, 0x98, 0x9E, 0x9F):
            i = _consume_string_sequence(text, i + 1, n, allow_bel=False)
            continue
        if (o < 0x20 and ch not in ("\n", "\t")) or o == 0x7F or 0x80 <= o <= 0x9F:
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _consume_csi(text: str, start: int, n: int) -> int:
    j = start
    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j >= n:
        return n
    o = ord(text[j])
    if 0x40 <= o <= 0x7E or o in (0x18, 0x1A):
        return j + 1
    return j


def _consume_string_sequence(text: str, start: int, n: int, *, allow_bel: bool) -> int:
    j = start
    while j < n:
        o = ord(text[j])
        if allow_bel and o == 0x07:
            return j + 1
        if o in (0x9C, 0x18, 0x1A):
            return j + 1
        if o == 0x1B and j + 1 < n and text[j + 1] == "\\":
            return j + 2
        j += 1
    return n


def _scrub_pem(text: str) -> str:
    """Redact PEM blocks and bare BEGIN markers in strictly linear time."""
    if _PEM_BEGIN not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    end_search_from = 0
    while pos < n:
        start = text.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        hdr_limit = min(n, start + _MAX_PEM_HEADER_SPAN)
        hdr_end = text.find(_PEM_DASHES, start + len(_PEM_BEGIN), hdr_limit)
        if hdr_end != -1 and "\n" not in text[start + len(_PEM_BEGIN) : hdr_end]:
            search_at = max(hdr_end + len(_PEM_DASHES), end_search_from)
            end_idx = text.find(_PEM_END, search_at) if search_at < n else -1
            if end_idx != -1:
                end_limit = min(n, end_idx + _MAX_PEM_HEADER_SPAN)
                end_dashes = text.find(_PEM_DASHES, end_idx + len(_PEM_END), end_limit)
                if end_dashes != -1 and "\n" not in text[end_idx + len(_PEM_END) : end_dashes]:
                    out.append(_REDACTED)
                    pos = end_dashes + len(_PEM_DASHES)
                    end_search_from = pos
                    continue
            out.append(_REDACTED)
            break
        out.append(_REDACTED)
        next_nl = text.find("\n", start)
        if next_nl == -1:
            break
        pos = next_nl
    return "".join(out)


def _match_next_header_start(low: str, pos: int, n: int) -> tuple[int, int, str]:
    """Find the earliest Authorization or Proxy-Authorization header name at or after pos."""
    match = _AUTH_HDR_LOW_RE.search(low, pos, n)
    if match is None:
        return -1, 0, ""
    name = match.group(0)
    return match.start(), len(name), name


def _is_next_http_header(text: str, comma_idx: int, n: int) -> bool:
    """Return True if a comma introduces another HTTP header like ', Host: ...'."""
    j = comma_idx + 1
    while j < n and text[j] in (" ", "\t"):
        j += 1
    name_start = j
    while j < n and text[j] in _HEADER_CHARS:
        j += 1
    if j == name_start or j >= n or text[j] != ":":
        return False
    return text[name_start] in _SCHEME_START_CHARS


def _scrub_auth_headers(text: str) -> str:
    """Redact Authorization and Proxy-Authorization header values in O(N)."""
    low = text.translate(_ASCII_LOWER_TABLE)
    if "authorization" not in low:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        idx, name_len, _ = _match_next_header_start(low, pos, n)
        if idx == -1:
            out.append(text[pos:])
            break
        after_name = idx + name_len
        outer_quote = ""
        if idx > 0 and text[idx - 1] in ('"', "'"):
            if after_name < n and text[after_name] == text[idx - 1]:
                outer_quote = text[idx - 1]
                after_name += 1
        j = after_name
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j >= n or text[j] != ":":
            out.append(text[pos : idx + name_len])
            pos = idx + name_len
            continue
        j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if outer_quote and j < n and text[j] == outer_quote:
            val_start = j + 1
            k = val_start
            escaped = False
            while k < n:
                ch = text[k]
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == outer_quote:
                    break
                elif ch == "\n":
                    break
                k += 1
            raw_val = text[val_start:k]
            out.append(text[pos:val_start])
            out.append(_REDACTED if raw_val != _REDACTED else raw_val)
            pos = k
            continue
        val_start = j
        k = val_start
        in_quote = ""
        escaped = False
        bracket_depth = 0
        while k < n:
            ch = text[k]
            if escaped:
                escaped = False
                k += 1
                continue
            if in_quote:
                if ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = ""
                elif ch == "\n":
                    break
                k += 1
                continue
            if ch in ('"', "'"):
                in_quote = ch
                k += 1
                continue
            if ch == "[":
                bracket_depth += 1
                k += 1
                continue
            if ch == "]":
                if bracket_depth == 0:
                    break
                bracket_depth -= 1
                k += 1
                continue
            if ch == "\n":
                # Follow RFC 9110 obs-fold continuation lines unless another header starts.
                nxt = k + 1
                if nxt < n and text[nxt] in (" ", "\t"):
                    while nxt < n and text[nxt] in (" ", "\t"):
                        nxt += 1
                    if nxt < n and text[nxt] != "\n":
                        k = nxt
                        continue
                break
            if ch == "," and _is_next_http_header(text, k, n):
                break
            k += 1
        val_end = k
        while val_end > val_start and text[val_end - 1] in (" ", "\t"):
            val_end -= 1
        raw_val = text[val_start:val_end]
        if raw_val == _REDACTED or not raw_val:
            out.append(text[pos:k])
        else:
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            out.append(text[val_end:k])
        pos = k
    return "".join(out)


def _pct_unquote_bounded(text: str, rounds: int = _MAX_PCT_ROUNDS) -> str:
    cur = text
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param_name(raw_key: str) -> bool:
    key = _pct_unquote_bounded(raw_key) if "%" in raw_key else raw_key
    if not key.isascii() or not key.islower():
        key = key.translate(_ASCII_LOWER_TABLE)
    key = key.strip()
    norm = key.replace("-", "_") if "-" in key else key
    if norm in _SENSITIVE_PARAMS:
        return True
    if norm.startswith("x_amz_") or norm.startswith("x_goog_"):
        return True
    return norm.endswith(_SENSITIVE_SUFFIXES)


def _is_redirect_param_name(raw_key: str) -> bool:
    key = _pct_unquote_bounded(raw_key) if "%" in raw_key else raw_key
    if not key.isascii() or not key.islower():
        key = key.translate(_ASCII_LOWER_TABLE)
    key = key.strip()
    norm = key.replace("-", "_") if "-" in key else key
    return norm in _REDIRECT_PARAMS


def _is_ipv6_literal(text: str) -> bool:
    if not text or len(text) > 45:
        return False
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def _is_valid_port_digits(text: str) -> bool:
    if not text or len(text) > 5 or text.startswith("0"):
        return False
    if not text.isascii() or not text.isdigit():
        return False
    return 1 <= int(text, 10) <= 65535


def _is_host_port_before_slash_at(prefix: str) -> bool:
    if "@" in prefix:
        return False
    if ":" not in prefix:
        return True
    if "/" in prefix:
        authority, rest_path = prefix.split("/", 1)
        if ":" in rest_path:
            return False
    else:
        authority = prefix
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            return False
        ipv6_text = authority[1:close_idx]
        if ipv6_text != "::1" and not _is_ipv6_literal(ipv6_text):
            return False
        tail = authority[close_idx + 1 :]
        if not tail:
            return True
        if not tail.startswith(":"):
            return False
        return _is_valid_port_digits(tail[1:])
    if authority.count(":") != 1:
        return False
    host, port_text = authority.split(":", 1)
    if not host or not all(ch in _HOST_CHARS for ch in host):
        return False
    return _is_valid_port_digits(port_text)


def _find_last_credential_at(before_qf: str, *, allow_leading_at: bool) -> int:
    last_at = -1
    pos = 0
    n = len(before_qf)
    while pos < n:
        idx = before_qf.find("@", pos)
        if idx == -1:
            break
        if idx == 0:
            if allow_leading_at:
                last_at = 0
        elif before_qf[idx - 1] != "/":
            last_at = idx
        elif idx >= 2 and not _is_host_port_before_slash_at(before_qf[: idx - 1]):
            last_at = idx
        pos = idx + 1
    return last_at


def _scrub_matrix_params(path_part: str) -> str:
    if ";" not in path_part:
        return path_part
    segments = path_part.split(";")
    out = [segments[0]]
    changed = False
    for seg in segments[1:]:
        if "=" in seg:
            key, val = seg.split("=", 1)
            if _is_sensitive_param_name(key) and val != _REDACTED:
                out.append(f"{key}={_REDACTED}")
                changed = True
                continue
        out.append(seg)
    return ";".join(out) if changed else path_part


def _scrub_qf_tail(tail: str, *, depth: int) -> str:
    out: list[str] = []
    n = len(tail)
    pos = 0
    changed = False
    while pos < n:
        delim = tail[pos]
        out.append(delim)
        seg_start = pos + 1
        delim_match = _QF_DELIM_RE.search(tail, seg_start, n)
        j = delim_match.start() if delim_match is not None else n
        seg = tail[seg_start:j]
        if "=" in seg:
            key, val = seg.split("=", 1)
            if _is_sensitive_param_name(key):
                if val == _REDACTED:
                    out.append(seg)
                else:
                    out.append(f"{key}={_REDACTED}")
                    changed = True
            elif _is_redirect_param_name(key) and depth < 2:
                scrubbed = _scrub_embedded_value(val, force_unquote=True, depth=depth + 1)
                if scrubbed != val:
                    out.append(f"{key}={scrubbed}")
                    changed = True
                else:
                    out.append(seg)
            elif depth < 2 and ("@" in val or "://" in val or "%" in val):
                scrubbed = _scrub_embedded_value(val, force_unquote=False, depth=depth + 1)
                if scrubbed != val:
                    out.append(f"{key}={scrubbed}")
                    changed = True
                else:
                    out.append(seg)
            else:
                out.append(seg)
        else:
            out.append(seg)
        pos = j
    return "".join(out) if changed else tail


def _scrub_embedded_value(val: str, *, force_unquote: bool, depth: int) -> str:
    if not val or val == _REDACTED:
        return val
    cur = val
    if "@" in cur or "://" in cur or ";" in cur or "?" in cur or "#" in cur:
        cur = _scrub_urls_and_params(cur, depth=depth)
    if "%" in cur and depth < 2:
        unq = _pct_unquote_bounded(cur)
        if unq != cur and (force_unquote or any(ch in unq for ch in "@?=#;") or unq.count("://") > 1):
            scrubbed_unq = _scrub_urls_and_params(unq, depth=depth)
            if scrubbed_unq != unq:
                return scrubbed_unq
    return cur


def _find_all_scheme_starts(text: str) -> list[tuple[int, int]]:
    """Return sorted (scheme_start, after_sep) pairs for <scheme>:// including underscores."""
    results: list[tuple[int, int]] = []
    pos = 0
    n = len(text)
    while pos < n:
        sep_idx = text.find("://", pos)
        if sep_idx == -1:
            break
        start = sep_idx
        limit = max(0, sep_idx - _MAX_SCHEME_LENGTH)
        while start > limit and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        if start < sep_idx and text[start] in _SCHEME_START_CHARS:
            if start == 0 or text[start - 1] not in _SCHEME_CHARS:
                results.append((start, sep_idx + 3))
        pos = sep_idx + 3
    return results


def _find_qf_index(text: str) -> int:
    q_idx = text.find("?")
    h_idx = text.find("#")
    if q_idx == -1:
        return h_idx
    if h_idx == -1:
        return q_idx
    return q_idx if q_idx < h_idx else h_idx


def _scrub_url_chunk(chunk: str, *, has_scheme: bool, scheme_end: int, depth: int) -> str:
    if not chunk:
        return chunk
    if has_scheme:
        scheme = chunk[: scheme_end - 3]
        rest = chunk[scheme_end:]
        if rest.startswith("@") and scheme.translate(_ASCII_LOWER_TABLE) not in _KNOWN_TRANSPORT_SCHEMES:
            result = f"{_REDACTED}@{rest[1:]}"
            return _maybe_rescrub_pct(result, depth=depth)
        qf_idx = _find_qf_index(rest)
        if qf_idx == -1:
            before_qf = rest
            tail = ""
        else:
            before_qf = rest[:qf_idx]
            tail = rest[qf_idx:]
        last_at = _find_last_credential_at(before_qf, allow_leading_at=False)
        if last_at != -1:
            userinfo = before_qf[:last_at]
            if userinfo != _REDACTED:
                before_qf = f"{_REDACTED}{before_qf[last_at:]}"
        before_qf = _scrub_matrix_params(before_qf)
        if tail:
            tail = _scrub_qf_tail(tail, depth=depth)
        result = f"{chunk[:scheme_end]}{before_qf}{tail}"
        return _maybe_rescrub_pct(result, depth=depth)

    qf_idx = _find_qf_index(chunk)
    if qf_idx == -1:
        before_qf = chunk
        tail = ""
    else:
        before_qf = chunk[:qf_idx]
        tail = chunk[qf_idx:]
    if "@" in before_qf:
        last_at = _find_last_credential_at(before_qf, allow_leading_at=False)
        if last_at != -1:
            userinfo = before_qf[:last_at]
            if userinfo != _REDACTED:
                before_qf = f"{_REDACTED}{before_qf[last_at:]}"
    before_qf = _scrub_matrix_params(before_qf)
    if tail:
        tail = _scrub_qf_tail(tail, depth=depth)
    result = f"{before_qf}{tail}"
    return _maybe_rescrub_pct(result, depth=depth)


def _maybe_rescrub_pct(chunk: str, *, depth: int) -> str:
    if "%" not in chunk or depth >= 2:
        return chunk
    unq = _pct_unquote_bounded(chunk)
    if unq == chunk:
        return chunk
    has_scheme_extra = unq.count("://") > (1 if "://" in chunk else 0)
    if not has_scheme_extra and not any(ch in unq for ch in "@?=#;"):
        return chunk
    scrubbed = _scrub_urls_and_params(unq, depth=depth + 1)
    return scrubbed if scrubbed != unq else chunk


def _consume_token_end(text: str, start: int, limit: int) -> int:
    j = start
    bracket_depth = 0
    while j < limit:
        match = _TOKEN_STOP_RE.search(text, j, limit)
        if match is None:
            return limit
        pos = match.start()
        ch = text[pos]
        if ch == "[":
            bracket_depth += 1
            j = pos + 1
            continue
        if ch == "]":
            if bracket_depth == 0:
                return pos
            bracket_depth -= 1
            j = pos + 1
            continue
        return pos
    return limit


def _scrub_urls_and_params(text: str, *, depth: int = 0) -> str:
    """Scrub URL userinfo, matrix params, query/fragment secrets, and encoded forms in O(N)."""
    if not text:
        return text
    if not any(ch in text for ch in ("@", ":", "?", "#", ";", "%")):
        return text
    schemes = _find_all_scheme_starts(text)
    out: list[str] = []
    n = len(text)
    pos = 0
    scheme_ptr = 0
    num_schemes = len(schemes)
    while pos < n:
        while scheme_ptr < num_schemes and schemes[scheme_ptr][0] < pos:
            scheme_ptr += 1
        next_scheme_start = schemes[scheme_ptr][0] if scheme_ptr < num_schemes else n
        if pos == next_scheme_start:
            _, sep_end = schemes[scheme_ptr]
            scheme_ptr += 1
            after_start = schemes[scheme_ptr][0] if scheme_ptr < num_schemes else n
            limit = (
                after_start - 1
                if (after_start < n and after_start > pos and text[after_start - 1] in (",", ";"))
                else after_start
            )
            tok_end = _consume_token_end(text, pos, limit)
            out.append(_scrub_url_chunk(text[pos:tok_end], has_scheme=True, scheme_end=sep_end - pos, depth=depth))
            pos = tok_end
            continue
        ch = text[pos]
        if ch in _TOKEN_STOP_CHARS or ch in (",", ";", "]", "["):
            # Keep bracketed IPv6 literals like [::1]:8080/@alice/repo intact.
            if ch == "[":
                close_idx = text.find("]", pos + 1, min(n, pos + 48))
                is_ipv6 = False
                if close_idx != -1 and ":" in text[pos + 1 : close_idx]:
                    ipv6_cand = text[pos + 1 : close_idx]
                    is_ipv6 = ipv6_cand == "::1" or _is_ipv6_literal(ipv6_cand)
                if is_ipv6:
                    limit = (
                        next_scheme_start - 1
                        if (
                            next_scheme_start < n
                            and next_scheme_start > pos
                            and text[next_scheme_start - 1] in (",", ";")
                        )
                        else next_scheme_start
                    )
                    tok_end = _consume_token_end(text, pos, limit)
                    tok = text[pos:tok_end]
                    if any(c in tok for c in ("@", "?", "#", ";", "%")):
                        out.append(_scrub_url_chunk(tok, has_scheme=False, scheme_end=0, depth=depth))
                    else:
                        out.append(tok)
                    pos = tok_end
                    continue
            # Keep standalone leading ';' attached when starting a bare matrix param token.
            if ch == ";" and pos + 1 < n and text[pos + 1] not in _TOKEN_STOP_CHARS:
                if pos + 1 != next_scheme_start:
                    limit = (
                        next_scheme_start - 1
                        if (next_scheme_start < n and text[next_scheme_start - 1] in (",", ";"))
                        else next_scheme_start
                    )
                    tok_end = _consume_token_end(text, pos, limit)
                    out.append(_scrub_url_chunk(text[pos:tok_end], has_scheme=False, scheme_end=0, depth=depth))
                    pos = tok_end
                    continue
            out.append(ch)
            pos += 1
            continue
        limit = (
            next_scheme_start - 1
            if (next_scheme_start < n and next_scheme_start > pos and text[next_scheme_start - 1] in (",", ";"))
            else next_scheme_start
        )
        tok_end = _consume_token_end(text, pos, limit)
        if tok_end == pos:
            out.append(ch)
            pos += 1
            continue
        tok = text[pos:tok_end]
        if any(c in tok for c in ("@", "?", "#", ";", "%")):
            out.append(_scrub_url_chunk(tok, has_scheme=False, scheme_end=0, depth=depth))
        else:
            out.append(tok)
        pos = tok_end
    return "".join(out)


def _sanitize_diag(value: object) -> str:
    """Sanitize diagnostic/error text: strip ANSI/controls, PEMs, auth headers, and URL secrets."""
    text = value if type(value) is str else repr(value)
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _scrub_pem(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _scrub_urls_and_params(cleaned, depth=0)
    return cleaned


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _validate_single_name(name: str, *, label: str) -> str:
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise RegistrySourceError(f"invalid path component in {_sanitize_diag(label)}")
    return name


def _validate_relative_source_path(raw: object) -> tuple[str, ...]:
    if type(raw) is not str:
        raise RegistrySourceError(f"source file must be text: {_sanitize_diag(raw)}")
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise RegistrySourceError(f"invalid relative source path: {_sanitize_diag(raw)}")
    parts = raw.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise RegistrySourceError(f"invalid relative source path: {_sanitize_diag(raw)}")
    return tuple(parts)


def _split_absolute_dir_parts(directory: Path) -> tuple[str, ...]:
    raw = os.fspath(directory)
    if not raw or "\x00" in raw:
        raise RegistrySourceError(f"invalid directory path: {_sanitize_diag(raw)}")
    abs_raw = raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw)
    parts: list[str] = []
    for part in abs_raw.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise RegistrySourceError(f"parent traversal not allowed in path: {_sanitize_diag(raw)}")
        parts.append(part)
    return tuple(parts)


def _is_darwin() -> bool:
    return str(sys.platform) == "darwin"


def _open_darwin_root_alias(root_fd: int, part: str, dir_flags: int) -> int:
    """Safely resolve macOS /var, /tmp, /etc root symlinks to /private/<part> with O_NOFOLLOW."""
    if not _is_darwin() or part not in _DARWIN_ROOT_ALIASES:
        raise RegistrySourceError(f"symlink not allowed at /{_sanitize_diag(part)}")
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode) or lst.st_uid != 0:
        raise RegistrySourceError(f"untrusted root alias /{_sanitize_diag(part)}")
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise RegistrySourceError(f"unexpected root alias target for /{_sanitize_diag(part)}")
    private_fd = os.open("private", dir_flags, dir_fd=root_fd)
    try:
        pst = os.fstat(private_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0 or (stat.S_IMODE(pst.st_mode) & 0o7022) != 0:
            raise RegistrySourceError("untrusted /private directory metadata")
        part_fd = os.open(part, dir_flags, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        st = os.fstat(part_fd)
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
            raise RegistrySourceError(f"untrusted /private/{_sanitize_diag(part)} directory metadata")
        if part == "tmp":
            if mode != 0o1777:
                raise RegistrySourceError("untrusted /private/tmp permissions")
        elif (mode & 0o7022) != 0:
            raise RegistrySourceError(f"untrusted /private/{_sanitize_diag(part)} permissions")
    except BaseException:
        os.close(part_fd)
        raise
    return part_fd


def _open_dir_fd_walk(directory: Path, *, create: bool = False, dir_mode: int = 0o755) -> int:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    parts = _split_absolute_dir_parts(directory)
    try:
        cur_fd = os.open("/", dir_flags)
    except OSError as exc:
        raise RegistrySourceError(f"cannot open root directory safely: {_sanitize_diag(str(exc))}") from exc
    try:
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP and sys.platform == "darwin" and idx == 0 and part in _DARWIN_ROOT_ALIASES:
                    next_fd = _open_darwin_root_alias(cur_fd, part, dir_flags)
                elif exc.errno == errno.ENOENT and create:
                    try:
                        os.mkdir(part, dir_mode, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    _fsync_dir_fd(cur_fd)
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                else:
                    raise RegistrySourceError(
                        f"cannot open directory safely: {_sanitize_diag(str(directory))}: {_sanitize_diag(str(exc))}"
                    ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise RegistrySourceError(f"path component is not a directory: {_sanitize_diag(str(directory))}")
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_parent_dir_fd(path: Path, *, create: bool = False, dir_mode: int = 0o755) -> tuple[int, str]:
    raw = os.fspath(path)
    if not raw or "\x00" in raw or raw.endswith("/"):
        raise RegistrySourceError(f"invalid file path: {_sanitize_diag(raw)}")
    filename = _validate_single_name(path.name, label=raw)
    dir_fd = _open_dir_fd_walk(path.parent, create=create, dir_mode=dir_mode)
    return dir_fd, filename


def _read_text_at(dir_fd: int, filename: str, *, max_bytes: int, label: str) -> str:
    safe_name = _validate_single_name(filename, label=label)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(safe_name, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise RegistrySourceError(
            f"cannot read file safely: {_sanitize_diag(label)}: {_sanitize_diag(str(exc))}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RegistrySourceError(f"source path is not a regular file: {_sanitize_diag(label)}")
        if st.st_size > max_bytes:
            raise RegistrySourceError(f"file exceeds maximum size ({max_bytes} bytes): {_sanitize_diag(label)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RegistrySourceError(f"file exceeds maximum size ({max_bytes} bytes): {_sanitize_diag(label)}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        raise RegistrySourceError(f"failed reading file: {_sanitize_diag(label)}: {_sanitize_diag(str(exc))}") from exc
    finally:
        os.close(fd)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RegistrySourceError(f"file is not valid UTF-8: {_sanitize_diag(label)}") from exc


def _read_text_file(path: Path, *, max_bytes: int = _MAX_TEXT_BYTES) -> str:
    dir_fd, filename = _open_parent_dir_fd(path, create=False)
    try:
        return _read_text_at(dir_fd, filename, max_bytes=max_bytes, label=str(path))
    finally:
        os.close(dir_fd)


def _read_repo_file(rel_path: object, *, max_bytes: int = _MAX_TEXT_BYTES) -> str:
    parts = _validate_relative_source_path(rel_path)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    cur_fd = _open_dir_fd_walk(REPO_ROOT, create=False)
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise RegistrySourceError(
                    f"cannot open source directory safely: {_sanitize_diag(str(rel_path))}: {_sanitize_diag(str(exc))}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
            if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
                raise RegistrySourceError(f"source parent is not a directory: {_sanitize_diag(str(rel_path))}")
        return _read_text_at(cur_fd, parts[-1], max_bytes=max_bytes, label=str(rel_path))
    finally:
        os.close(cur_fd)


def _atomic_write_text(
    path: Path,
    content: str,
    *,
    mode: int = 0o600,
    preserve_readable_mode: bool = False,
) -> None:
    try:
        data = content.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RegistrySourceError(f"output content is not valid UTF-8 for {_sanitize_diag(str(path))}") from exc
    if len(data) > _MAX_TEXT_BYTES:
        raise RegistrySourceError(f"output exceeds maximum size ({_MAX_TEXT_BYTES} bytes): {_sanitize_diag(str(path))}")
    dir_fd, filename = _open_parent_dir_fd(path, create=True, dir_mode=0o755)
    tmp_name = ""
    tmp_fd = -1
    try:
        target_mode = mode
        try:
            existing = os.lstat(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise RegistrySourceError(f"refusing to overwrite symlink: {_sanitize_diag(str(path))}")
            if not stat.S_ISREG(existing.st_mode):
                raise RegistrySourceError(f"refusing to overwrite non-regular file: {_sanitize_diag(str(path))}")
            if preserve_readable_mode:
                target_mode = 0o644 if (stat.S_IMODE(existing.st_mode) & 0o444) == 0o444 else 0o600
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        for _ in range(16):
            candidate = f".{filename}.{secrets.token_hex(12)}.tmp"
            try:
                tmp_fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd < 0:
            raise RegistrySourceError(f"could not create unique temp file for {_sanitize_diag(str(path))}")
        view = memoryview(data)
        while view:
            written = os.write(tmp_fd, view)
            if written <= 0:
                raise OSError(errno.EIO, "short write returned zero bytes")
            view = view[written:]
        if target_mode != 0o600:
            os.fchmod(tmp_fd, target_mode)
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = ""
        _fsync_dir_fd(dir_fd)
    except OSError as exc:
        raise RegistrySourceError(
            f"atomic write failed for {_sanitize_diag(str(path))}: {_sanitize_diag(str(exc))}"
        ) from exc
    finally:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader rejecting anchors, aliases, duplicate keys, merges, non-finite floats, and deep/large docs."""

    _label: str = "YAML"

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0
        self._depth = 0

    def fetch_anchor(self) -> None:
        raise RegistrySourceError(f"YAML anchors are not allowed in {_sanitize_diag(self._label)}")

    def fetch_alias(self) -> None:
        raise RegistrySourceError(f"YAML aliases are not allowed in {_sanitize_diag(self._label)}")

    def fetch_flow_collection_start(self, TokenClass: type[yaml.Token]) -> None:
        super().fetch_flow_collection_start(TokenClass)
        if self.flow_level > _MAX_DEPTH:
            raise RegistrySourceError(
                f"YAML nesting depth exceeds maximum ({_MAX_DEPTH}) in {_sanitize_diag(self._label)}"
            )

    def add_indent(self, column: int) -> bool:
        added = super().add_indent(column)
        if added and len(self.indents) > _MAX_DEPTH * 2:
            raise RegistrySourceError(
                f"YAML indentation depth exceeds maximum ({_MAX_DEPTH}) in {_sanitize_diag(self._label)}"
            )
        return added

    def compose_node(self, parent: yaml.Node | None, index: object) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise RegistrySourceError(f"YAML aliases are not allowed in {_sanitize_diag(self._label)}")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise RegistrySourceError(f"YAML anchors are not allowed in {_sanitize_diag(self._label)}")
        tag = getattr(event, "tag", None)
        if tag in _FORBIDDEN_YAML_TAGS:
            raise RegistrySourceError(f"unsupported YAML tag in {_sanitize_diag(self._label)}")
        self._node_count += 1
        if self._node_count > _MAX_NODES:
            raise RegistrySourceError(
                f"YAML node count exceeds maximum ({_MAX_NODES}) in {_sanitize_diag(self._label)}"
            )
        is_container = self.check_event(yaml.SequenceStartEvent) or self.check_event(yaml.MappingStartEvent)
        if is_container:
            self._depth += 1
            if self._depth > _MAX_DEPTH:
                raise RegistrySourceError(
                    f"YAML nesting depth exceeds maximum ({_MAX_DEPTH}) in {_sanitize_diag(self._label)}"
                )
        try:
            node = super().compose_node(parent, index)
        finally:
            if is_container:
                self._depth -= 1
        if type(node) is yaml.ScalarNode and type(node.value) is str and _SURROGATE_RE.search(node.value) is not None:
            raise RegistrySourceError(f"YAML contains invalid Unicode surrogate in {_sanitize_diag(self._label)}")
        return node

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[object, object]:
        if type(node) is not yaml.MappingNode:
            raise RegistrySourceError(f"expected YAML mapping node in {_sanitize_diag(self._label)}")
        mapping: dict[object, object] = {}
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise RegistrySourceError(f"YAML merge keys are not allowed in {_sanitize_diag(self._label)}")
            key = self.construct_object(key_node, deep=True)
            try:
                hash(key)
            except TypeError as exc:
                raise RegistrySourceError(f"unhashable YAML mapping key in {_sanitize_diag(self._label)}") from exc
            if key in mapping:
                raise RegistrySourceError(f"duplicate YAML key in {_sanitize_diag(self._label)}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping

    def construct_yaml_map(self, node: yaml.MappingNode) -> dict[object, object]:
        return self.construct_mapping(node, deep=True)

    def construct_yaml_int(self, node: yaml.ScalarNode) -> int:
        raw = self.construct_scalar(node)
        if type(raw) is not str or not raw:
            raise RegistrySourceError(f"invalid YAML integer in {_sanitize_diag(self._label)}")
        cleaned = raw.replace("_", "")
        if not cleaned or ":" in cleaned:
            raise RegistrySourceError(f"invalid YAML integer in {_sanitize_diag(self._label)}")
        digits = cleaned[1:] if cleaned[0] in ("+", "-") else cleaned
        lowered = digits.translate(_ASCII_LOWER_TABLE)
        if lowered.startswith(("0x", "0o", "0b")):
            digits_only = lowered[2:]
        else:
            digits_only = lowered
        if not digits_only or len(digits_only) > _MAX_DIGITS:
            raise RegistrySourceError(
                f"YAML integer exceeds maximum digit length ({_MAX_DIGITS}) in {_sanitize_diag(self._label)}"
            )
        try:
            result = super().construct_yaml_int(node)
        except (ValueError, yaml.YAMLError) as exc:
            raise RegistrySourceError(f"invalid YAML integer in {_sanitize_diag(self._label)}") from exc
        if type(result) is not int:
            raise RegistrySourceError(f"YAML integer resolved to non-integer in {_sanitize_diag(self._label)}")
        return result

    def construct_yaml_float(self, node: yaml.ScalarNode) -> float:
        raw = self.construct_scalar(node)
        if type(raw) is not str or not raw:
            raise RegistrySourceError(f"invalid YAML float in {_sanitize_diag(self._label)}")
        cleaned = raw.replace("_", "").translate(_ASCII_LOWER_TABLE)
        if not cleaned or ":" in cleaned or len(cleaned) > _MAX_DIGITS:
            raise RegistrySourceError(f"invalid YAML float in {_sanitize_diag(self._label)}")
        stripped = cleaned[1:] if cleaned[0] in ("+", "-") else cleaned
        if stripped in (".nan", ".inf"):
            raise RegistrySourceError(f"non-finite YAML float rejected in {_sanitize_diag(self._label)}")
        try:
            result = super().construct_yaml_float(node)
        except (ValueError, OverflowError, yaml.YAMLError) as exc:
            raise RegistrySourceError(f"invalid YAML float in {_sanitize_diag(self._label)}") from exc
        if type(result) is not float or not math.isfinite(result):
            raise RegistrySourceError(f"non-finite YAML float rejected in {_sanitize_diag(self._label)}")
        return result

    def reject_forbidden_tag(self, node: yaml.Node) -> object:
        raise RegistrySourceError(f"unsupported YAML tag in {_sanitize_diag(self._label)}")


_StrictSafeLoader.add_constructor("tag:yaml.org,2002:int", _StrictSafeLoader.construct_yaml_int)
_StrictSafeLoader.add_constructor("tag:yaml.org,2002:float", _StrictSafeLoader.construct_yaml_float)
_StrictSafeLoader.add_constructor("tag:yaml.org,2002:map", _StrictSafeLoader.construct_yaml_map)
for _tag in _FORBIDDEN_YAML_TAGS:
    _StrictSafeLoader.add_constructor(_tag, _StrictSafeLoader.reject_forbidden_tag)


def _strict_yaml_load(text: str, *, label: str) -> object:
    if type(text) is not str:
        raise RegistrySourceError(f"YAML content must be text in {_sanitize_diag(label)}")
    if len(text) > _MAX_YAML_BYTES:
        raise RegistrySourceError(f"YAML exceeds maximum size ({_MAX_YAML_BYTES} bytes) in {_sanitize_diag(label)}")
    try:
        encoded = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RegistrySourceError(f"YAML contains invalid Unicode in {_sanitize_diag(label)}") from exc
    if len(encoded) > _MAX_YAML_BYTES:
        raise RegistrySourceError(f"YAML exceeds maximum size ({_MAX_YAML_BYTES} bytes) in {_sanitize_diag(label)}")
    if "\x00" in text:
        raise RegistrySourceError(f"YAML contains NUL byte in {_sanitize_diag(label)}")
    loader_cls = type("_BoundStrictSafeLoader", (_StrictSafeLoader,), {"_label": label})
    loader: _StrictSafeLoader | None = None
    try:
        loader = loader_cls(text)
        return loader.get_single_data()
    except RegistrySourceError:
        raise
    except (yaml.YAMLError, RecursionError, ValueError, TypeError) as exc:
        raise RegistrySourceError(f"invalid YAML in {_sanitize_diag(label)}: {_sanitize_diag(str(exc))}") from exc
    finally:
        if loader is not None:
            loader.dispose()


def _skip_json_ws(text: str, i: int, n: int) -> int:
    while i < n and text[i] in _JSON_WHITESPACE:
        i += 1
    return i


def _scan_json_string(text: str, start: int, n: int, escapes_so_far: int, label: str) -> tuple[int, int]:
    """Validate a JSON string starting at opening quote; return (next_index, total_escapes)."""
    i = start + 1
    escapes = escapes_so_far
    while i < n:
        ch = text[i]
        o = ord(ch)
        if ch == '"':
            return i + 1, escapes
        if o < 0x20:
            raise RegistrySourceError(f"unescaped control character in JSON string in {_sanitize_diag(label)}")
        if 0xD800 <= o <= 0xDFFF:
            raise RegistrySourceError(f"lone surrogate in JSON string in {_sanitize_diag(label)}")
        if ch == "\\":
            escapes += 1
            if escapes > _MAX_JSON_ESCAPES:
                raise RegistrySourceError(
                    f"JSON escape count exceeds maximum ({_MAX_JSON_ESCAPES}) in {_sanitize_diag(label)}"
                )
            i += 1
            if i >= n:
                raise RegistrySourceError(f"unterminated JSON escape in {_sanitize_diag(label)}")
            esc = text[i]
            if esc in _JSON_SIMPLE_ESCAPES:
                i += 1
                continue
            if esc == "u":
                if i + 4 >= n:
                    raise RegistrySourceError(f"truncated JSON unicode escape in {_sanitize_diag(label)}")
                hex_part = text[i + 1 : i + 5]
                if not all(h in _HEX_CHARS for h in hex_part):
                    raise RegistrySourceError(f"invalid JSON unicode escape in {_sanitize_diag(label)}")
                cp = int(hex_part, 16)
                i += 5
                if 0xD800 <= cp <= 0xDBFF:
                    if i + 6 > n or text[i] != "\\" or text[i + 1] != "u":
                        raise RegistrySourceError(f"lone high surrogate in JSON string in {_sanitize_diag(label)}")
                    escapes += 1
                    if escapes > _MAX_JSON_ESCAPES:
                        raise RegistrySourceError(
                            f"JSON escape count exceeds maximum ({_MAX_JSON_ESCAPES}) in {_sanitize_diag(label)}"
                        )
                    low_hex = text[i + 2 : i + 6]
                    if not all(h in _HEX_CHARS for h in low_hex):
                        raise RegistrySourceError(f"invalid JSON low surrogate escape in {_sanitize_diag(label)}")
                    low_cp = int(low_hex, 16)
                    if not 0xDC00 <= low_cp <= 0xDFFF:
                        raise RegistrySourceError(f"invalid JSON surrogate pair in {_sanitize_diag(label)}")
                    i += 6
                elif 0xDC00 <= cp <= 0xDFFF:
                    raise RegistrySourceError(f"lone low surrogate in JSON string in {_sanitize_diag(label)}")
                continue
            raise RegistrySourceError(f"invalid JSON escape sequence in {_sanitize_diag(label)}")
        i += 1
    raise RegistrySourceError(f"unterminated JSON string in {_sanitize_diag(label)}")


def _scan_json_number(text: str, start: int, n: int, label: str) -> int:
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise RegistrySourceError(f"invalid JSON number in {_sanitize_diag(label)}")
    total_digits = 0
    if text[i] == "0":
        i += 1
        total_digits += 1
        if i < n and "0" <= text[i] <= "9":
            raise RegistrySourceError(f"leading zero in JSON number in {_sanitize_diag(label)}")
    elif "1" <= text[i] <= "9":
        d_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        total_digits += i - d_start
        if total_digits > _MAX_DIGITS:
            raise RegistrySourceError(
                f"JSON number exceeds maximum digit length ({_MAX_DIGITS}) in {_sanitize_diag(label)}"
            )
    else:
        raise RegistrySourceError(f"invalid JSON number in {_sanitize_diag(label)}")
    if i < n and text[i] == ".":
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            raise RegistrySourceError(f"invalid JSON fraction in {_sanitize_diag(label)}")
        total_digits += i - frac_start
        if total_digits > _MAX_DIGITS:
            raise RegistrySourceError(
                f"JSON number exceeds maximum digit length ({_MAX_DIGITS}) in {_sanitize_diag(label)}"
            )
    if i < n and text[i] in ("e", "E"):
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            raise RegistrySourceError(f"invalid JSON exponent in {_sanitize_diag(label)}")
        exp_digits = text[exp_start:i]
        if len(exp_digits) > 4 or int(exp_digits, 10) > 308:
            raise RegistrySourceError(f"JSON exponent out of finite bounds in {_sanitize_diag(label)}")
    return i


def _prevalidate_json_text(text: str, *, label: str) -> None:
    """Non-recursive O(N) JSON pre-parse gate enforcing size, depth, nodes, digits, escapes, and surrogates."""
    if type(text) is not str:
        raise RegistrySourceError(f"JSON content must be text in {_sanitize_diag(label)}")
    if len(text) > _MAX_JSON_BYTES:
        raise RegistrySourceError(f"JSON exceeds maximum size ({_MAX_JSON_BYTES} bytes) in {_sanitize_diag(label)}")
    try:
        encoded = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RegistrySourceError(f"JSON contains lone surrogate in {_sanitize_diag(label)}") from exc
    if len(encoded) > _MAX_JSON_BYTES:
        raise RegistrySourceError(f"JSON exceeds maximum size ({_MAX_JSON_BYTES} bytes) in {_sanitize_diag(label)}")

    n = len(text)
    i = _skip_json_ws(text, 0, n)
    if i >= n:
        raise RegistrySourceError(f"empty JSON document in {_sanitize_diag(label)}")

    # Stack entries: [container_kind, state]
    # container_kind: '{' or '['
    # array states: 0 = expect value or ']', 1 = expect value, 2 = expect ',' or ']'
    # object states: 0 = expect key or '}', 1 = expect key, 2 = expect ':', 3 = expect value, 4 = expect ',' or '}'
    stack: list[list[int]] = []
    root_done = False
    nodes = 0
    escapes = 0

    while True:
        i = _skip_json_ws(text, i, n)
        if not stack and root_done:
            if i != n:
                raise RegistrySourceError(f"trailing content after JSON document in {_sanitize_diag(label)}")
            return
        if i >= n:
            raise RegistrySourceError(f"unexpected end of JSON in {_sanitize_diag(label)}")
        ch = text[i]
        expect_value = False
        if not stack:
            expect_value = True
        else:
            top = stack[-1]
            kind, state = top[0], top[1]
            if kind == 1:  # array
                if state == 0 and ch == "]":
                    stack.pop()
                    i += 1
                    if not stack:
                        root_done = True
                    else:
                        stack[-1][1] = 4 if stack[-1][0] == 2 else 2
                    continue
                if state in (0, 1):
                    expect_value = True
                elif state == 2:
                    if ch == ",":
                        top[1] = 1
                        i += 1
                        continue
                    if ch == "]":
                        stack.pop()
                        i += 1
                        if not stack:
                            root_done = True
                        else:
                            stack[-1][1] = 4 if stack[-1][0] == 2 else 2
                        continue
                    raise RegistrySourceError(f"expected ',' or ']' in JSON array in {_sanitize_diag(label)}")
            else:  # object
                if state == 0 and ch == "}":
                    stack.pop()
                    i += 1
                    if not stack:
                        root_done = True
                    else:
                        stack[-1][1] = 4 if stack[-1][0] == 2 else 2
                    continue
                if state in (0, 1):
                    if ch != '"':
                        raise RegistrySourceError(f"expected string key in JSON object in {_sanitize_diag(label)}")
                    nodes += 1
                    if nodes > _MAX_NODES:
                        raise RegistrySourceError(
                            f"JSON node count exceeds maximum ({_MAX_NODES}) in {_sanitize_diag(label)}"
                        )
                    i, escapes = _scan_json_string(text, i, n, escapes, label)
                    top[1] = 2
                    continue
                if state == 2:
                    if ch != ":":
                        raise RegistrySourceError(f"expected ':' in JSON object in {_sanitize_diag(label)}")
                    top[1] = 3
                    i += 1
                    continue
                if state == 3:
                    expect_value = True
                elif state == 4:
                    if ch == ",":
                        top[1] = 1
                        i += 1
                        continue
                    if ch == "}":
                        stack.pop()
                        i += 1
                        if not stack:
                            root_done = True
                        else:
                            stack[-1][1] = 4 if stack[-1][0] == 2 else 2
                        continue
                    raise RegistrySourceError(f"expected ',' or '}}' in JSON object in {_sanitize_diag(label)}")

        if expect_value:
            nodes += 1
            if nodes > _MAX_NODES:
                raise RegistrySourceError(f"JSON node count exceeds maximum ({_MAX_NODES}) in {_sanitize_diag(label)}")
            if ch == "{":
                if len(stack) >= _MAX_DEPTH:
                    raise RegistrySourceError(
                        f"JSON nesting depth exceeds maximum ({_MAX_DEPTH}) in {_sanitize_diag(label)}"
                    )
                stack.append([2, 0])
                i += 1
                continue
            if ch == "[":
                if len(stack) >= _MAX_DEPTH:
                    raise RegistrySourceError(
                        f"JSON nesting depth exceeds maximum ({_MAX_DEPTH}) in {_sanitize_diag(label)}"
                    )
                stack.append([1, 0])
                i += 1
                continue
            if ch == '"':
                i, escapes = _scan_json_string(text, i, n, escapes, label)
            elif ch == "-" or ("0" <= ch <= "9"):
                i = _scan_json_number(text, i, n, label)
            elif text.startswith("true", i):
                i += 4
            elif text.startswith("false", i):
                i += 5
            elif text.startswith("null", i):
                i += 4
            else:
                raise RegistrySourceError(f"unexpected JSON token in {_sanitize_diag(label)}")
            if not stack:
                root_done = True
            else:
                stack[-1][1] = 4 if stack[-1][0] == 2 else 2


def _json_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in obj:
            raise RegistrySourceError(f"duplicate JSON key: {_sanitize_diag(key)}")
        obj[key] = val
    return obj


def _json_parse_constant(token: str) -> object:
    raise RegistrySourceError(f"non-finite JSON constant rejected: {_sanitize_diag(token)}")


def _json_parse_float(token: str) -> float:
    if len(token) > _MAX_DIGITS:
        raise RegistrySourceError(f"JSON float exceeds maximum digit length ({_MAX_DIGITS})")
    val = float(token)
    if not math.isfinite(val):
        raise RegistrySourceError(f"non-finite JSON float rejected: {_sanitize_diag(token)}")
    return val


def _json_parse_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > _MAX_DIGITS:
        raise RegistrySourceError(f"JSON integer exceeds maximum digit length ({_MAX_DIGITS})")
    return int(token, 10)


def _strict_json_loads(text: str, *, label: str) -> object:
    _prevalidate_json_text(text, label=label)
    try:
        return json.loads(
            text,
            strict=True,
            object_pairs_hook=_json_object_pairs_hook,
            parse_constant=_json_parse_constant,
            parse_float=_json_parse_float,
            parse_int=_json_parse_int,
        )
    except RegistrySourceError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise RegistrySourceError(f"invalid JSON in {_sanitize_diag(label)}: {_sanitize_diag(str(exc))}") from exc


def _validate_hostname(host: str, label: str) -> None:
    if not host or len(host) > _MAX_HOSTNAME_LENGTH:
        raise RegistrySourceError(f"invalid URL host in {_sanitize_diag(label)}")
    if "%" in host:
        raise RegistrySourceError(f"percent-encoded URL host rejected in {_sanitize_diag(label)}")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise RegistrySourceError(f"invalid IPv6 URL host in {_sanitize_diag(label)}") from exc
        return
    try:
        ipaddress.IPv4Address(host)
        return
    except ValueError:
        pass
    labels = host.split(".")
    for part in labels:
        if not part or len(part) > 63:
            raise RegistrySourceError(f"invalid DNS label in URL host in {_sanitize_diag(label)}")
        if part.startswith("-") or part.endswith("-"):
            raise RegistrySourceError(f"invalid DNS label hyphen in URL host in {_sanitize_diag(label)}")
        if not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in part):
            raise RegistrySourceError(f"invalid character in URL host in {_sanitize_diag(label)}")


def _extract_url_port(raw_url: object, *, label: str) -> int:
    if type(raw_url) is not str:
        raise RegistrySourceError(f"service URL must be text in {_sanitize_diag(label)}")
    if not raw_url or len(raw_url) > _MAX_URL_LENGTH:
        raise RegistrySourceError(f"service URL length out of bounds in {_sanitize_diag(label)}")
    if "\\" in raw_url:
        raise RegistrySourceError(f"backslash rejected in service URL in {_sanitize_diag(label)}")
    for ch in raw_url:
        o = ord(ch)
        if o <= 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            raise RegistrySourceError(f"control or whitespace character rejected in URL in {_sanitize_diag(label)}")
    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        raise RegistrySourceError(f"invalid service URL in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}") from exc
    if parsed.scheme not in _ALLOWED_URL_SCHEMES:
        raise RegistrySourceError(f"unsupported URL scheme in {_sanitize_diag(label)}: {_sanitize_diag(parsed.scheme)}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise RegistrySourceError(
            f"credentials rejected in service URL in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}"
        )
    host = parsed.hostname
    if type(host) is not str:
        raise RegistrySourceError(f"missing URL host in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}")
    _validate_hostname(host, label)
    netloc = parsed.netloc
    if netloc.startswith("["):
        close_idx = netloc.find("]")
        if close_idx == -1:
            raise RegistrySourceError(f"unclosed IPv6 host in {_sanitize_diag(label)}")
        port_part = netloc[close_idx + 1 :]
    else:
        if ":" not in netloc:
            raise RegistrySourceError(f"missing URL port in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}")
        _, raw_port = netloc.split(":", 1)
        port_part = f":{raw_port}"
    if not port_part.startswith(":") or not _is_valid_port_digits(port_part[1:]):
        raise RegistrySourceError(f"invalid URL port in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise RegistrySourceError(f"invalid URL port in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}") from exc
    if type(port) is not int or not 1 <= port <= 65535:
        raise RegistrySourceError(f"URL port out of range in {_sanitize_diag(label)}: {_sanitize_diag(raw_url)}")
    return port


def _source_label(source: dict[str, object]) -> str:
    selector = source.get("yaml_path") or source.get("json_service_label") or "regex"
    return f"{source['file']}#{selector}"


def _nested_value(data: object, dotted_path: str) -> object:
    value = data
    for part in dotted_path.split("."):
        if type(value) is not dict or part not in value:
            raise RegistrySourceError(f"missing YAML path {_sanitize_diag(repr(dotted_path))}")
        value = value[part]
    return value


def _load_source_value(source: dict[str, object]) -> object:
    file_rel = source.get("file")
    label = _sanitize_diag(str(file_rel))
    if "yaml_path" in source:
        yaml_path = source["yaml_path"]
        if type(yaml_path) is not str:
            raise RegistrySourceError(f"yaml_path must be text in {label}")
        text = _read_repo_file(file_rel, max_bytes=_MAX_YAML_BYTES)
        data = _strict_yaml_load(text, label=label)
        value = _nested_value(data, yaml_path)
    elif "json_service_label" in source:
        svc_label = source["json_service_label"]
        if type(svc_label) is not str:
            raise RegistrySourceError(f"json_service_label must be text in {label}")
        text = _read_repo_file(file_rel, max_bytes=_MAX_JSON_BYTES)
        data = _strict_json_loads(text, label=label)
        if type(data) is not dict or type(data.get("services")) is not list:
            raise RegistrySourceError(f"services manifest in {label} must contain a services list")
        matches: list[dict[object, object]] = []
        for item in data["services"]:
            if type(item) is dict and item.get("label") == svc_label:
                matches.append(item)
        if len(matches) != 1:
            raise RegistrySourceError(f"expected one service labelled {_sanitize_diag(repr(svc_label))} in {label}")
        value = _extract_url_port(matches[0].get("url"), label=f"{label}#{svc_label}")
    elif "regex" in source:
        pattern = source["regex"]
        if type(pattern) is not str or not pattern or len(pattern) > _MAX_REGEX_LENGTH:
            raise RegistrySourceError(f"invalid regex pattern in {label}")
        try:
            compiled = re.compile(pattern, re.MULTILINE)
        except re.error as exc:
            raise RegistrySourceError(f"invalid regex pattern in {label}: {_sanitize_diag(str(exc))}") from exc
        text = _read_repo_file(file_rel, max_bytes=_MAX_TEXT_BYTES)
        raw_matches = compiled.findall(text)
        if len(raw_matches) != 1:
            raise RegistrySourceError(f"expected one regex match in {label}, found {len(raw_matches)}")
        match = raw_matches[0]
        if type(match) is not str:
            raise RegistrySourceError(f"regex must capture a single text group in {label}")
        value = match
    else:
        raise RegistrySourceError(f"source has no supported selector: {_sanitize_diag(source)}")

    if source.get("extract") == "jinja_default_integer":
        defaults = _JINJA_DEFAULT_INTEGER.findall(str(value))
        if len(defaults) != 1:
            raise RegistrySourceError(f"expected one integer Jinja default in {_sanitize_diag(_source_label(source))}")
        value = defaults[0]
    return value


def _port_from_source(source: dict[str, object]) -> int:
    value = _load_source_value(source)
    label = _sanitize_diag(_source_label(source))
    if type(value) is bool:
        raise RegistrySourceError(f"port source {label} resolved to a boolean")
    if type(value) is int:
        port = value
    elif type(value) is str:
        text = value.strip()
        if not _is_valid_port_digits(text):
            raise RegistrySourceError(f"port source {label} is not an integer: {_sanitize_diag(repr(value))}")
        port = int(text, 10)
    else:
        raise RegistrySourceError(f"port source {label} is not an integer: {_sanitize_diag(repr(value))}")
    if not 1 <= port <= 65535:
        raise RegistrySourceError(f"port source {label} is out of range: {port}")
    return port


def _path_from_source(source: dict[str, object], suffix: str = "") -> str:
    value = _load_source_value(source)
    label = _sanitize_diag(_source_label(source))
    if type(value) is not str:
        raise RegistrySourceError(f"path source {label} is not text: {_sanitize_diag(repr(value))}")
    value = _HOME_LOOKUP.sub("~", value)
    if "{{" in value or "}}" in value:
        raise RegistrySourceError(f"path source {label} needs unsupported Jinja resolution")
    return value.rstrip("/") + suffix


def load_source_map() -> dict[str, list[dict[str, object]]]:
    """Load and minimally validate the allocation-free source manifest."""
    text = _read_text_file(SOURCE_MAP, max_bytes=_MAX_YAML_BYTES)
    data = _strict_yaml_load(text, label=str(SOURCE_MAP))
    if type(data) is not dict or type(data.get("ports")) is not list or type(data.get("paths")) is not list:
        raise RegistrySourceError("registry_sources.yml must contain ports and paths lists")
    return cast(dict[str, list[dict[str, object]]], data)


def port_registry() -> dict[str, object]:
    """Resolve the product port claims, grouped without inventing site hosts."""
    claims: dict[str, list[dict[str, object]]] = {}
    for spec in load_source_map()["ports"]:
        if type(spec) is not dict:
            raise RegistrySourceError("port entry in registry_sources.yml must be a mapping")
        source = spec.get("source")
        if type(source) is not dict:
            raise RegistrySourceError(f"port entry source must be a mapping for {_sanitize_diag(spec.get('service'))}")
        scope = str(spec["scope"])
        claims.setdefault(scope, []).append(
            {
                "port": _port_from_source(source),
                "bind": spec["bind"],
                "owner": "stayturgid",
                "service": spec["service"],
                "status": "default-claim",
                "source": _source_label(source),
            }
        )
    for entries in claims.values():
        entries.sort(key=lambda entry: (cast(int, entry["port"]), str(entry["service"])))
    return {"contract_version": 1, "product": "stayturgid", "hosts": {}, "product_defaults": claims}


def path_registry() -> dict[str, object]:
    """Resolve product-owned prefixes while retaining derivation metadata."""
    prefixes: list[str] = []
    sources: dict[str, dict[str, str]] = {}
    for spec in load_source_map()["paths"]:
        if type(spec) is not dict:
            raise RegistrySourceError("path entry in registry_sources.yml must be a mapping")
        source = spec.get("source")
        if type(source) is not dict:
            raise RegistrySourceError("path entry source in registry_sources.yml must be a mapping")
        path = _path_from_source(source, str(spec.get("suffix", "")))
        if path not in prefixes:
            prefixes.append(path)
        metadata = {"source": _source_label(source)}
        if "access" in spec:
            metadata["access"] = str(spec["access"])
        sources[path] = metadata
    return {
        "contract_version": 1,
        "product": "stayturgid",
        "prefixes": {"stayturgid": prefixes},
        "claim_sources": sources,
    }


def _dump_seed(kind: str, data: dict[str, object]) -> str:
    header = (
        "---\n"
        f"# Product-owned {kind} defaults for a new site registry.\n"
        "# Generated by control/site_contract/generate_registry_seeds.py; do not hand-copy values.\n"
        "# Site inventory may override these defaults and remains authoritative.\n"
    )
    return header + yaml.dump(
        data,
        Dumper=_IndentedSafeDumper,
        sort_keys=False,
        explicit_start=False,
        width=120,
    )


def rendered_seeds() -> dict[str, str]:
    """Return the reproducible registry template payloads."""
    return {"ports.yml": _dump_seed("port", port_registry()), "paths.yml": _dump_seed("path", path_registry())}


def write_seeds() -> None:
    """Write both committed registry templates atomically."""
    for name, content in rendered_seeds().items():
        _atomic_write_text(TEMPLATE_DIR / name, content, mode=0o600, preserve_readable_mode=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if committed registry templates are stale")
    args = parser.parse_args()
    expected = rendered_seeds()
    if args.check:
        stale = [
            name
            for name, content in expected.items()
            if _read_text_file(TEMPLATE_DIR / name, max_bytes=_MAX_TEXT_BYTES) != content
        ]
        if stale:
            parser.error(_sanitize_diag(f"stale registry templates: {', '.join(stale)}"))
        return 0
    write_seeds()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
