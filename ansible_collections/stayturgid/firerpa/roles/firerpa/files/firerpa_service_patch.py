#!/usr/bin/env python3
"""Patch FIRERPA's UIAutomation driver to preserve accessibility services.

FIRERPA bundles an ``Instrumentation`` subclass that
overrides both ``getUiAutomation()`` and ``getUiAutomation(int)``.  The no-argument
override constructs a ``UiAutomation`` by reflection and then calls its hidden
``connect()`` with no arguments, which is equivalent to ``connect(0)``: Android
registers the test automation service with flags 0 and suppresses every
accessibility service.  The ``getUiAutomation(int)`` override is the
flag-aware path that handles ``isDestroyed``/``getFlags`` and reconnects.

On each vetted release this patch rewrites the no-argument override's prologue
so it simply delegates::

    const/4             v0, 1              # FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES
    invoke-virtual      {v5, v0}, getUiAutomation(I)Landroid/app/UiAutomation;
    move-result-object  v0
    return-object       v0

That is 12 bytes replacing the override's first 12 bytes (six 16-bit code units),
landing exactly on an instruction boundary, so the method's remaining units become
unreachable and no branch target, ``try`` range or offset shifts.  The method has
``tries_size`` 0 and ``outs_size`` 3, so the two-argument invoke needs no header
change and the DEX keeps its original length.  Rebuilding the driver moves two
indexes inside those bytes: the cache field in the original prologue, and the
method index of ``getUiAutomation(I)`` in the replacement.  v10.9 uses
method@0x0cf4; v10.12 uses method@0x0d00.  v10.14 moves the class
from ``Ld/r;`` to ``Lcom/android/driver/r;`` and uses method@0x0916.
In all three versions, the original prologue reads the same cache field
``b:Landroid/app/UiAutomation;``.

Patching this single override is deliberate: it is the chokepoint every
no-argument call passes through.  It also agrees with upstream's own intent —
FIRERPA's driver already sets ``Configurator.uiAutomationFlags = 1`` before it
starts, and ``UiDevice``'s helper honours that on API 24+; only this private
override ignored it.

The role deploys whatever FIRERPA release is latest upstream, but this patch edits
exact bytes, so it is keyed by version in ``SUPPORTED_DRIVERS``.  A version with no
entry, or whose driver does not hash to its entry, fails closed with instructions,
before the deploy touches the device: an upgrade can never silently receive a
potentially invalid DEX edit.
"""

from __future__ import annotations

import argparse
import errno
import gzip
import hashlib
import hmac
import io
import ipaddress
import os
import re
import secrets
import stat
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import IO, NamedTuple, Protocol
from urllib.parse import unquote


class DriverPatch(NamedTuple):
    """The exact bytes one FIRERPA release's driver is patched from and to."""

    original_dex_sha256: str
    patched_dex_sha256: str
    # lamda/aab.zip as upstream ships it, and as this script writes it.  The same
    # pair is pinned on-device in firerpa_lifecycle.py's SUPPORTED_DRIVERS.
    signed_archive_sha256: str
    patched_archive_sha256: str
    original_prologue: bytes
    patched_prologue: bytes


SUPPORTED_DRIVERS: dict[str, DriverPatch] = {
    "10.9": DriverPatch(
        original_dex_sha256="ddac4b5bfc7787b90a97b5bf7d70478d70ac8a5563334107c0bbfd8390782eb0",
        patched_dex_sha256="175454bce2efb19f147b14c860bd917794f0e3f9ff967d9b2a579a6179079a70",
        signed_archive_sha256="74d2f1493025acdb92905d8cf5b5fa75a3978508b440049f81a1dd0eab2c7465",
        patched_archive_sha256="3be26ac64d6532d1c8635737d4c186c976ea5c1c02e71c17b7207ab0cfbcb510",
        # The first six code units of Ld/r;->getUiAutomation(), which cache-check
        # ``this.b`` and return it when already connected:
        #     const/4 v0, 0; iget-object v1, v5, Ld/r;->b; if-eqz v1, +3; return-object v1
        original_prologue=bytes.fromhex("120054519505380103001101"),
        # Replaced by an unconditional delegation to the flag-aware overload
        # (method@0cf4 = Ld/r;->getUiAutomation(I)); v5 is ``this``.
        patched_prologue=bytes.fromhex("12106e20f40c05000c001100"),
    ),
    # v10.12 keeps the same cache-check prologue and the same delegation. The
    # cache field moved from 0x0595 to 0x05a0 (still Ld/r;->b), and
    # getUiAutomation(I) moved from method@0x0cf4 to method@0x0d00. No later
    # branch target lands inside the replaced six code units. Checked by
    # disassembly of this release's classes.dex.
    "10.12": DriverPatch(
        original_dex_sha256="0b8cb034bd1c6da356d416d3cceb6a9731a7c2324c4150e573ad56827302ce41",
        patched_dex_sha256="d868a3366b2190b6e7669ebf47e1a3c3b402a7b3616e3fe8b0bcf2b3f2cad613",
        signed_archive_sha256="e8c62a004bb4f383e297073b4feef83bb02ccdf9f6733a440c15b2d9842d96d7",
        patched_archive_sha256="ac0dcbf8d7528aae7770e8d8387152991d5a4690c45b37f9f8ab24a1a9139e2e",
        original_prologue=bytes.fromhex("12005451a005380103001101"),
        patched_prologue=bytes.fromhex("12106e20000d05000c001100"),
    ),
    # The v10.14 class is Lcom/android/driver/r;. Its cache field is field@0379
    # and the flag-aware overload is method@0916. The six replaced code units
    # still end on an instruction boundary with no later branches into them.
    "10.14": DriverPatch(
        original_dex_sha256="3004e98f1d216c91f5ee5afaf9b4d8d17943fa586a9313ddea127ce2683a341f",
        patched_dex_sha256="3b8a6ab7462ee243047234cfd3ced6cc3af9e6ef1361b3879e19874e0cd1b1d1",
        signed_archive_sha256="494fa54a40556e241b3d7e9e63e4c641aece3b8f9ccde8c685226fae3b5a33e7",
        patched_archive_sha256="f71320c282a15982f89e1307316ffc62c594ae65278aa4c8f663b4692a3d1ea2",
        original_prologue=bytes.fromhex("120054517903380103001101"),
        patched_prologue=bytes.fromhex("12106e20160905000c001100"),
    ),
}

# The embedded runtime's Python minor is upstream's choice (v10.0 shipped 3.9,
# v10.9 ships 3.12), so match any lib/python3.N rather than one release's.
DRIVER_ARCHIVE_PATTERN = re.compile(r"(?:^|/)lib/python3\.[0-9]+/site-packages/lamda/aab\.zip\Z")

# Archive, DEX, and I/O safety bounds.
_DEX_HEADER_SIZE = 112
_DEX_STANDARD_ENDIAN_TAG = 0x12345678
_MAX_DEX_BYTES = 64 * 1024 * 1024
_MAX_DRIVER_ARCHIVE_BYTES = 64 * 1024 * 1024
_MAX_SERVER_ARCHIVE_BYTES = 512 * 1024 * 1024
_MAX_ZIP_MEMBERS = 4096
_MAX_ZIP_MEMBER_BYTES = 64 * 1024 * 1024
_MAX_ZIP_TOTAL_BYTES = 128 * 1024 * 1024
_ZIP_RATIO_CHECK_MIN_BYTES = 1024 * 1024
_MAX_ZIP_COMPRESSION_RATIO = 200
_MAX_TAR_MEMBERS = 65536
_MAX_TAR_MEMBER_BYTES = 256 * 1024 * 1024
_MAX_TAR_TOTAL_BYTES = 1024 * 1024 * 1024
_MAX_TAR_STREAM_BYTES = _MAX_TAR_TOTAL_BYTES + _MAX_TAR_MEMBERS * 1024
_MAX_MEMBER_NAME_LEN = 1024
_MAX_MEMBER_COMPONENT_BYTES = 255
_READ_CHUNK_BYTES = 64 * 1024
_MAX_DIAGNOSTIC_LEN = 65536
_MAX_UNQUOTE_ROUNDS = 4
_MAX_SCRUB_DEPTH = 3
_MAX_SCHEME_PREFIX_SCAN = 64
_TEMP_CREATE_ATTEMPTS = 16
_TEMP_PREFIX_LIMIT = 120

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_TEMP_WRITE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_FSYNC_IGNORED_ERRNOS = frozenset(
    {errno.EINVAL, errno.EROFS} | {getattr(errno, name) for name in ("ENOTSUP", "EOPNOTSUPP") if hasattr(errno, name)}
)

_ALLOWED_TAR_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)

# Sanitizer constants.
_REDACTED = "[redacted]"
_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_PEM_DASHES = "-----"
_ESC_STRING_INTRODUCERS = frozenset({"]", "P", "X", "^", "_"})
_C1_STRING_INTRODUCERS = frozenset({"\x9d", "\x90", "\x98", "\x9e", "\x9f"})
_TOKEN_DELIMITERS = frozenset({"<", ">", '"', "'", "`", "(", ")", "{", "}"})
_KNOWN_SCHEMES = frozenset(
    {
        "amqp",
        "amqps",
        "docker",
        "file",
        "ftp",
        "ftps",
        "git",
        "gs",
        "hg",
        "http",
        "https",
        "imap",
        "imaps",
        "jdbc",
        "ldap",
        "ldaps",
        "mongodb",
        "mysql",
        "oci",
        "pop3",
        "postgres",
        "postgresql",
        "redis",
        "rediss",
        "rsync",
        "s3",
        "sftp",
        "smtp",
        "smtps",
        "socks",
        "socks4",
        "socks4a",
        "socks5",
        "socks5h",
        "ssh",
        "svn",
        "telnet",
        "ws",
        "wss",
    }
)
_SENSITIVE_PARAM_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "aspsessionid",
        "auth",
        "auth_token",
        "authorization",
        "bearer",
        "cfid",
        "cftoken",
        "client_secret",
        "cookie",
        "credential",
        "credentials",
        "csrf",
        "csrf_token",
        "id_token",
        "jsessionid",
        "jwt",
        "oauth_token",
        "pass",
        "passphrase",
        "password",
        "phpsessid",
        "private_key",
        "proxy_authorization",
        "pwd",
        "refresh_token",
        "secret",
        "sessid",
        "session",
        "session_id",
        "sessionid",
        "set_cookie",
        "sid",
        "sig",
        "signature",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "xsrf",
        "xsrf_token",
    }
)
_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:proxy-)?authorization(?:\\?[\"'])?[ \t]*:[ \t]*",
    re.IGNORECASE,
)
_CONTROL_OR_ESC_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_NON_RUN_RE = re.compile(r"[\s<>\"'`(){}[\]]")
_PLAIN_HOST_BAD_ASCII_RE = re.compile(r"[\x00-\x20\x7f@:\\\[\],;/?#<>\"'`(){}]")
_SCHEME_PREFIX_CHARS_RE = re.compile(r"\A[A-Za-z0-9+_.-]+\Z")
_SCHEME_RUN_TAIL_RE = re.compile(r"[A-Za-z0-9+.-]+\Z")
_ASCII_ALPHA_RE = re.compile(r"[A-Za-z]")
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")


class PatchError(RuntimeError):
    """Raised when the input is not the exact supported FIRERPA driver."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- O(N) diagnostic sanitizer ----------------------------------------------


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ECMA-48 escape sequences, C0 (except tab/LF), DEL, and C1 controls."""
    n = len(text)
    if n == 0:
        return text
    first_hit = _CONTROL_OR_ESC_RE.search(text)
    if first_hit is None:
        return text
    out: list[str] = []
    i = first_hit.start()
    if i > 0:
        out.append(text[:i])
    next_bel = -2
    next_esc_bs = -2
    next_c1_st = -2

    def _find_terminator(start: int, *, allow_bel: bool) -> int:
        nonlocal next_bel, next_esc_bs, next_c1_st
        end = n
        if next_esc_bs != -1 and (next_esc_bs == -2 or next_esc_bs < start):
            next_esc_bs = text.find("\x1b\\", start)
        if next_esc_bs != -1 and next_esc_bs + 2 <= end:
            end = next_esc_bs + 2
        if next_c1_st != -1 and (next_c1_st == -2 or next_c1_st < start):
            next_c1_st = text.find("\x9c", start)
        if next_c1_st != -1 and next_c1_st + 1 <= end:
            end = next_c1_st + 1
        if allow_bel:
            if next_bel != -1 and (next_bel == -2 or next_bel < start):
                next_bel = text.find("\x07", start)
            if next_bel != -1 and next_bel + 1 <= end:
                end = next_bel + 1
        return end

    def _consume_csi(start: int) -> int:
        j = start
        while j < n:
            code = ord(text[j])
            if 0x30 <= code <= 0x3F:
                j += 1
            else:
                break
        while j < n:
            code = ord(text[j])
            if 0x20 <= code <= 0x2F:
                j += 1
            else:
                break
        if j < n:
            ch_j = text[j]
            code_j = ord(ch_j)
            if 0x40 <= code_j <= 0x7E or ch_j in ("\x18", "\x1a"):
                return j + 1
        return j

    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                i = n
                break
            nxt = text[i + 1]
            if nxt == "[":
                i = _consume_csi(i + 2)
            elif nxt in _ESC_STRING_INTRODUCERS:
                i = _find_terminator(i + 2, allow_bel=(nxt == "]"))
            else:
                j = i + 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
        elif ch == "\x9b":
            i = _consume_csi(i + 1)
        elif ch in _C1_STRING_INTRODUCERS:
            i = _find_terminator(i + 1, allow_bel=(ch == "\x9d"))
        else:
            i += 1
        if i >= n:
            break
        nxt_hit = _CONTROL_OR_ESC_RE.search(text, i)
        if nxt_hit is None:
            out.append(text[i:])
            break
        hit_pos = nxt_hit.start()
        if hit_pos > i:
            out.append(text[i:hit_pos])
        i = hit_pos
    return "".join(out)


def _scrub_pem(text: str) -> str:
    """Redact complete PEM blocks and bare BEGIN markers in O(N) time."""
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    next_end = -2
    next_nl = -2
    next_dashes = -2
    while i < n:
        pos = text.find(_PEM_BEGIN, i)
        if pos == -1:
            out.append(text[i:])
            break
        if pos > i:
            out.append(text[i:pos])
        hdr_search = pos + len(_PEM_BEGIN)
        if next_nl != -1 and (next_nl == -2 or next_nl < hdr_search):
            next_nl = text.find("\n", hdr_search)
        hdr_line_end = n if next_nl == -1 else next_nl
        if next_dashes != -1 and (next_dashes == -2 or next_dashes < hdr_search):
            next_dashes = text.find(_PEM_DASHES, hdr_search)
        if next_dashes == -1 or next_dashes >= hdr_line_end:
            # Bare or unterminated BEGIN marker: redact through end of text.
            out.append(_REDACTED)
            break
        body_start = next_dashes + len(_PEM_DASHES)
        if next_end != -1 and (next_end == -2 or next_end < body_start):
            next_end = text.find(_PEM_END, body_start)
        if next_end == -1:
            out.append(_REDACTED)
            break
        end_search = next_end + len(_PEM_END)
        if next_nl != -1 and (next_nl == -2 or next_nl < end_search):
            next_nl = text.find("\n", end_search)
        end_line_end = n if next_nl == -1 else next_nl
        if next_dashes != -1 and (next_dashes == -2 or next_dashes < end_search):
            next_dashes = text.find(_PEM_DASHES, end_search)
        if next_dashes != -1 and next_dashes < end_line_end:
            i = next_dashes + len(_PEM_DASHES)
        else:
            i = end_line_end
        out.append(_REDACTED)
    return "".join(out)


def _find_closing_quote(text: str, start: int, quote: str, limit: int, *, escaped: bool) -> int:
    i = start
    while i < limit:
        ch = text[i]
        if escaped:
            if ch == "\\" and i + 1 < limit and text[i + 1] == quote:
                return i
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return -1


def _scrub_auth_headers(text: str) -> str:
    """Redact Authorization and Proxy-Authorization header values in O(N) time."""
    if ":" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    for match in _AUTH_HEADER_RE.finditer(text):
        val_start = match.end()
        if val_start < pos:
            continue
        hdr_start = match.start()
        nl_idx = text.find("\n", val_start)
        line_end = n if nl_idx == -1 else nl_idx
        if val_start >= line_end:
            continue

        # Detect whether the value itself is quoted, escaped-quoted, or inside a quoted header string.
        open_len = 0
        quote_char = ""
        escaped_quote = False
        if text[val_start] in ('"', "'"):
            quote_char = text[val_start]
            open_len = 1
        elif val_start + 1 < line_end and text[val_start] == "\\" and text[val_start + 1] in ('"', "'"):
            quote_char = text[val_start + 1]
            open_len = 2
            escaped_quote = True

        if open_len:
            inner_start = val_start + open_len
            close_idx = _find_closing_quote(text, inner_start, quote_char, line_end, escaped=escaped_quote)
            val_end = close_idx if close_idx != -1 else line_end
            inner = text[inner_start:val_end]
            if inner == _REDACTED:
                continue
            out.append(text[pos:inner_start])
            out.append(_REDACTED)
            pos = val_end
            changed = True
            continue

        outer_quote = ""
        if hdr_start > 0 and text[hdr_start - 1] in ('"', "'"):
            outer_quote = text[hdr_start - 1]
        if outer_quote:
            close_idx = _find_closing_quote(text, val_start, outer_quote, line_end, escaped=False)
            val_end = close_idx if close_idx != -1 else line_end
        else:
            val_end = line_end
        raw_val = text[val_start:val_end]
        if not raw_val.strip() or raw_val.strip() == _REDACTED:
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        changed = True
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _find_scheme_start(text: str, sep: int) -> int:
    window_start = 0 if sep <= _MAX_SCHEME_PREFIX_SCAN else sep - _MAX_SCHEME_PREFIX_SCAN
    run_match = _SCHEME_RUN_TAIL_RE.search(text, window_start, sep)
    if run_match is None:
        return -1
    alpha_match = _ASCII_ALPHA_RE.search(text, run_match.start(), sep)
    return -1 if alpha_match is None else alpha_match.start()


def _has_scheme_prefix_before_sep(text: str, start: int, sep: int) -> bool:
    if sep <= start or sep - start > _MAX_SCHEME_PREFIX_SCAN:
        return False
    if _SCHEME_PREFIX_CHARS_RE.match(text[start:sep]) is None:
        return False
    scheme_start = _find_scheme_start(text, sep)
    return scheme_start != -1 and scheme_start >= start


def _unquote_bounded(value: str, rounds: int = _MAX_UNQUOTE_ROUNDS) -> str:
    cur = value
    for _ in range(rounds):
        if "%" not in cur or _PCT_HEX_RE.search(cur) is None:
            break
        nxt = unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_valid_port(port_str: str) -> bool:
    if not port_str or len(port_str) > 5 or port_str[0] == "0":
        return False
    if not port_str.isascii() or not port_str.isdigit():
        return False
    return 1 <= int(port_str) <= 65535


def _is_valid_ipv6(host: str) -> bool:
    candidate = host.replace("%25", "%", 1) if "%25" in host else host
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except ValueError:
        return False


def _is_valid_plain_host(host: str) -> bool:
    if not host:
        return False
    if "%" not in host and host.isascii():
        return _PLAIN_HOST_BAD_ASCII_RE.search(host) is None
    decoded = _unquote_bounded(host) if "%" in host else host
    for ch in decoded:
        code = ord(ch)
        if ch in ("@", ":", "\\", "[", "]", ",", ";", "/", "?", "#") or ch.isspace() or code < 0x20 or code == 0x7F:
            return False
        if ch in _TOKEN_DELIMITERS:
            return False
    return True


def _is_valid_hostport_only(hostport: str) -> bool:
    if not hostport:
        return False
    if hostport.startswith("["):
        close_idx = hostport.find("]")
        if close_idx == -1:
            return False
        host_raw = hostport[1:close_idx]
        rest = hostport[close_idx + 1 :]
        if not _is_valid_ipv6(host_raw):
            return False
        if rest:
            return rest.startswith(":") and _is_valid_port(rest[1:])
        return True
    colon_count = hostport.count(":")
    if colon_count == 0:
        return _is_valid_plain_host(hostport)
    if colon_count == 1:
        host, port_str = hostport.split(":", 1)
        return _is_valid_plain_host(host) and _is_valid_port(port_str)
    return _is_valid_ipv6(hostport)


def _parse_authority(authority: str) -> tuple[str, bool, bool]:
    """Return ``(scrubbed_authority, is_valid_hostport, had_userinfo)``."""
    if not authority:
        return authority, True, False
    at_idx = authority.rfind("@")
    has_userinfo = at_idx != -1
    hostport = authority[at_idx + 1 :] if has_userinfo else authority
    if not has_userinfo and "%" in authority:
        decoded_auth = _unquote_bounded(authority)
        if any(ch in decoded_auth for ch in ("@", ":", "\\", "/", "?", "#", ";", ",")):
            return _REDACTED, False, True
    if not hostport:
        return _REDACTED, False, has_userinfo
    if _is_valid_hostport_only(hostport):
        return (f"{_REDACTED}@{hostport}" if has_userinfo else hostport), True, has_userinfo
    return _REDACTED, False, has_userinfo


def _is_sensitive_param_key(norm_key: str) -> bool:
    return norm_key in _SENSITIVE_PARAM_KEYS or norm_key.startswith("aspsessionid")


def _scrub_scheme_relative(value: str, *, depth: int) -> str:
    """Scrub a protocol-relative ``//...`` URL value as authority, path, query, and fragment."""
    pre, has_q, query, has_h, frag = _split_pre_query_frag(value[2:])
    result = f"//{_scrub_url_pre(pre, depth=depth)}"
    if has_q:
        result = f"{result}?{_scrub_query_like(query, depth=depth)}"
    if has_h:
        result = f"{result}#{_scrub_query_like(frag, depth=depth)}"
    return result


def _scrub_param_pair(part: str, *, depth: int) -> str:
    if not part:
        return part
    eq_idx = part.find("=")
    if eq_idx == -1:
        if part.startswith("//") and "@" in part and depth < _MAX_SCRUB_DEPTH:
            return _scrub_scheme_relative(part, depth=depth + 1)
        if "://" in part and depth < _MAX_SCRUB_DEPTH:
            return _scrub_urls_and_tokens(part, _depth=depth + 1)
        if "%" in part and depth < _MAX_SCRUB_DEPTH:
            decoded_part = _unquote_bounded(part)
            if decoded_part != part and ("://" in decoded_part or "=" in decoded_part or "@" in decoded_part):
                scrubbed = _scrub_urls_and_tokens(decoded_part, _depth=depth + 1)
                if scrubbed != decoded_part:
                    return scrubbed
        return part

    raw_key = part[:eq_idx]
    raw_val = part[eq_idx + 1 :]
    key_has_pct = "%" in raw_key
    decoded_key = _unquote_bounded(raw_key) if key_has_pct else raw_key
    if depth < _MAX_SCRUB_DEPTH and (
        "://" in decoded_key
        or (key_has_pct and ("#" in decoded_key or "?" in decoded_key or ";" in decoded_key))
        or ("#" in raw_key or ";" in raw_key)
    ):
        scrubbed_src = part if "://" in raw_key else _unquote_bounded(part)
        return _scrub_urls_and_tokens(scrubbed_src, _depth=depth + 1)
    if depth < _MAX_SCRUB_DEPTH and decoded_key.startswith("//") and "@" in decoded_key:
        scrubbed_src = part if (raw_key.startswith("//") and "@" in raw_key) else _unquote_bounded(part)
        return _scrub_scheme_relative(scrubbed_src, depth=depth + 1)

    norm_key = decoded_key.lstrip("?").strip().lower().replace("-", "_")
    if _is_sensitive_param_key(norm_key) and raw_val:
        if raw_val == _REDACTED:
            return part
        return f"{raw_key}={_REDACTED}"
    if not raw_val:
        return part
    if raw_val.startswith("//") and "@" in raw_val and depth < _MAX_SCRUB_DEPTH:
        scrubbed_val = _scrub_scheme_relative(raw_val, depth=depth + 1)
        return f"{raw_key}={scrubbed_val}" if scrubbed_val != raw_val else part
    if "://" in raw_val and depth < _MAX_SCRUB_DEPTH:
        scrubbed_val = _scrub_urls_and_tokens(raw_val, _depth=depth + 1)
        return f"{raw_key}={scrubbed_val}" if scrubbed_val != raw_val else part
    if "%" in raw_val and depth < _MAX_SCRUB_DEPTH:
        decoded_val = _unquote_bounded(raw_val)
        if decoded_val != raw_val and ("://" in decoded_val or "=" in decoded_val or "@" in decoded_val):
            scrubbed_decoded = _scrub_urls_and_tokens(decoded_val, _depth=depth + 1)
            if scrubbed_decoded != decoded_val:
                return f"{raw_key}={scrubbed_decoded}"
    return part


def _scrub_query_like(segment: str, *, depth: int) -> str:
    if not segment:
        return segment
    has_pct = "%" in segment
    has_sep = "://" in segment
    has_hash = "#" in segment
    has_semi = ";" in segment
    has_rel_at = "//" in segment and "@" in segment
    if not has_pct and not has_sep and not has_hash and not has_semi and not has_rel_at:
        parts = segment.split("&")
        changed = False
        for idx, part in enumerate(parts):
            eq_idx = part.find("=")
            if eq_idx == -1:
                continue
            raw_key = part[:eq_idx]
            raw_val = part[eq_idx + 1 :]
            if not raw_val or raw_val == _REDACTED:
                continue
            norm_key = raw_key.lstrip("?").strip().lower().replace("-", "_")
            if _is_sensitive_param_key(norm_key):
                parts[idx] = f"{raw_key}={_REDACTED}"
                changed = True
        return "&".join(parts) if changed else segment
    out: list[str] = []
    n = len(segment)
    i = 0
    next_amp = -2
    next_semi = -2
    changed = False
    while i < n:
        if next_amp != -1 and (next_amp == -2 or next_amp < i):
            next_amp = segment.find("&", i)
        if next_semi != -1 and (next_semi == -2 or next_semi < i):
            next_semi = segment.find(";", i)
        if next_amp == -1 and next_semi == -1:
            end = n
            sep = ""
        elif next_amp == -1:
            end = next_semi
            sep = ";"
        elif next_semi == -1:
            end = next_amp
            sep = "&"
        elif next_amp < next_semi:
            end = next_amp
            sep = "&"
        else:
            end = next_semi
            sep = ";"
        part = segment[i:end]
        scrubbed = _scrub_param_pair(part, depth=depth)
        if scrubbed != part:
            changed = True
        out.append(scrubbed)
        if sep:
            out.append(sep)
        i = end + 1 if sep else n
    return "".join(out) if changed else segment


def _scrub_matrix_path(path: str, *, depth: int) -> str:
    """Scrub ``;name=val`` matrix params within path segments without crossing ``/``."""
    if ";" not in path:
        return path
    n = len(path)
    out: list[str] = []
    i = 0
    next_semi = -2
    next_slash = -2
    changed = False
    while i < n:
        if next_semi != -1 and (next_semi == -2 or next_semi < i):
            next_semi = path.find(";", i)
        if next_semi == -1:
            out.append(path[i:])
            break
        out.append(path[i : next_semi + 1])
        param_start = next_semi + 1
        if next_slash != -1 and (next_slash == -2 or next_slash < param_start):
            next_slash = path.find("/", param_start)
        if next_semi != -1:
            next_semi_after = path.find(";", param_start)
            next_semi = next_semi_after
        if next_slash == -1 and next_semi == -1:
            param_end = n
        elif next_slash == -1:
            param_end = next_semi
        elif next_semi == -1:
            param_end = next_slash
        else:
            param_end = next_slash if next_slash < next_semi else next_semi
        part = path[param_start:param_end]
        scrubbed = _scrub_param_pair(part, depth=depth)
        if scrubbed != part:
            changed = True
        out.append(scrubbed)
        i = param_end
    return "".join(out) if changed else path


def _find_first_slash_or_backslash(text: str) -> int:
    slash = text.find("/")
    bslash = text.find("\\")
    if slash == -1:
        return bslash
    if bslash == -1:
        return slash
    return slash if slash < bslash else bslash


def _split_pre_query_frag(rest: str) -> tuple[str, bool, str, bool, str]:
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    if h_idx != -1 and (q_idx == -1 or h_idx < q_idx):
        return rest[:h_idx], False, "", True, rest[h_idx + 1 :]
    if q_idx == -1:
        return rest, False, "", False, ""
    pre = rest[:q_idx]
    after_q = rest[q_idx + 1 :]
    frag_in_q = after_q.find("#")
    if frag_in_q == -1:
        return pre, True, after_q, False, ""
    return pre, True, after_q[:frag_in_q], True, after_q[frag_in_q + 1 :]


def _scrub_path_with_bad_at(raw_auth: str, raw_path: str, *, is_valid_host: bool, depth: int) -> str:
    """Scan past ``/`` for non-slash ``@`` or ``/@`` following an invalid authority."""
    last_bad_at = -1
    if "@" in raw_path:
        pos = 0
        while True:
            idx = raw_path.find("@", pos)
            if idx == -1:
                break
            if idx > 0 and (raw_path[idx - 1] != "/" or not is_valid_host):
                last_bad_at = idx
            pos = idx + 1
    if last_bad_at != -1:
        after = raw_path[last_bad_at + 1 :]
        host_end = len(after)
        for ch in ("/", ";", "\\"):
            found = after.find(ch, 0, host_end)
            if found != -1:
                host_end = found
        cand_host = after[:host_end]
        tail = _scrub_matrix_path(after[host_end:], depth=depth)
        if cand_host and _is_valid_hostport_only(cand_host):
            return f"{_REDACTED}@{cand_host}{tail}"
        return f"{_REDACTED}{tail}"
    return f"{raw_auth}{_scrub_matrix_path(raw_path, depth=depth)}"


def _scrub_url_pre(pre: str, *, depth: int) -> str:
    nested_sep = pre.find("://")
    if nested_sep != -1 and depth < _MAX_SCRUB_DEPTH:
        nested_start = _find_scheme_start(pre, nested_sep)
        if nested_start > 0:
            head = pre[:nested_start]
            nested = pre[nested_start:]
            scrubbed_head = _scrub_url_pre(head, depth=depth + 1)
            scrubbed_nested = _scrub_single_url_or_bare(nested, depth=depth + 1)
            return f"{scrubbed_head}{scrubbed_nested}"
    sep_idx = _find_first_slash_or_backslash(pre)
    if sep_idx == -1:
        scrubbed_auth, _is_valid, _had_info = _parse_authority(pre)
        return scrubbed_auth
    raw_auth = pre[:sep_idx]
    raw_path = pre[sep_idx:]
    scrubbed_auth, is_valid_host, _had_info = _parse_authority(raw_auth)
    return _scrub_path_with_bad_at(scrubbed_auth, raw_path, is_valid_host=is_valid_host, depth=depth)


def _scrub_bare_pre(pre: str, *, depth: int) -> str:
    if not pre:
        return pre
    eq_idx = pre.find("=")
    if eq_idx != -1 and "/" not in pre[:eq_idx] and ";" not in pre[:eq_idx]:
        return _scrub_query_like(pre, depth=depth)
    if "@" in pre:
        if pre.startswith("@"):
            # Leading @handle/repo stays intact unless a later non-slash @ appears.
            return _scrub_path_with_bad_at("", pre, is_valid_host=True, depth=depth)
        sep_idx = _find_first_slash_or_backslash(pre)
        if sep_idx == -1:
            at_idx = pre.rfind("@")
            user = pre[:at_idx]
            host = pre[at_idx + 1 :]
            if user == _REDACTED:
                return pre
            if ":" in user:
                if host and _is_valid_hostport_only(host):
                    return f"{_REDACTED}@{host}"
                return _REDACTED
            return _scrub_matrix_path(pre, depth=depth)
        raw_auth = pre[:sep_idx]
        raw_path = pre[sep_idx:]
        scrubbed_auth, is_valid_host, _had_info = _parse_authority(raw_auth)
        return _scrub_path_with_bad_at(scrubbed_auth, raw_path, is_valid_host=is_valid_host, depth=depth)
    if "%" in pre and depth < _MAX_SCRUB_DEPTH:
        decoded = _unquote_bounded(pre)
        if decoded != pre and ("://" in decoded or "=" in decoded or "@" in decoded):
            scrubbed = _scrub_urls_and_tokens(decoded, _depth=depth + 1)
            if scrubbed != decoded:
                return scrubbed
    return _scrub_matrix_path(pre, depth=depth)


def _scrub_single_url_or_bare(chunk: str, *, depth: int) -> str:
    if not chunk:
        return chunk
    sep = chunk.find("://")
    if sep != -1:
        scheme_start = _find_scheme_start(chunk, sep)
        if scheme_start != -1:
            prefix = chunk[:scheme_start]
            scheme = chunk[scheme_start:sep]
            rest = chunk[sep + 3 :]
            pre, has_q, query, has_h, frag = _split_pre_query_frag(rest)
            scrubbed_query = _scrub_query_like(query, depth=depth) if has_q else ""
            scrubbed_frag = _scrub_query_like(frag, depth=depth) if has_h else ""
            if not prefix and pre.startswith("@") and scheme.lower() not in _KNOWN_SCHEMES:
                # Forms like usr://@example.test carry a username before :// rather than a known scheme.
                if pre == "@":
                    result = _REDACTED
                else:
                    result = _scrub_path_with_bad_at(_REDACTED, pre, is_valid_host=True, depth=depth)
            else:
                scrubbed_prefix = ""
                if prefix:
                    if prefix.endswith("=") and "/" not in prefix and ";" not in prefix:
                        raw_key = prefix[:-1]
                        decoded_key = _unquote_bounded(raw_key) if "%" in raw_key else raw_key
                        norm_key = decoded_key.strip().lower().replace("-", "_")
                        if _is_sensitive_param_key(norm_key):
                            return f"{raw_key}={_REDACTED}"
                        scrubbed_prefix = prefix
                    else:
                        scrubbed_prefix = _scrub_bare_pre(prefix, depth=depth)
                scrubbed_pre = _scrub_url_pre(pre, depth=depth)
                result = f"{scrubbed_prefix}{scheme}://{scrubbed_pre}"
            if has_q:
                result = f"{result}?{scrubbed_query}"
            if has_h:
                result = f"{result}#{scrubbed_frag}"
            return result

    pre, has_q, query, has_h, frag = _split_pre_query_frag(chunk)
    scrubbed_pre = _scrub_bare_pre(pre, depth=depth)
    result = scrubbed_pre
    if has_q:
        result = f"{result}?{_scrub_query_like(query, depth=depth)}"
    if has_h:
        result = f"{result}#{_scrub_query_like(frag, depth=depth)}"
    return result


def _scrub_run(run: str, *, depth: int) -> str:
    """Split a non-whitespace run at ``,``/``;`` followed by ``<scheme>://`` and scrub each part."""
    if "," not in run and ";" not in run:
        return _scrub_single_url_or_bare(run, depth=depth)
    n = len(run)
    out: list[str] = []
    seg_start = 0
    scan = 0
    next_sep = -2
    next_comma = -2
    next_semi = -2
    while scan < n:
        if next_sep != -1 and (next_sep == -2 or next_sep < scan):
            next_sep = run.find("://", scan)
        if next_sep == -1:
            break
        if next_comma != -1 and (next_comma == -2 or next_comma < scan):
            next_comma = run.find(",", scan)
        if next_semi != -1 and (next_semi == -2 or next_semi < scan):
            next_semi = run.find(";", scan)
        if next_comma == -1 and next_semi == -1:
            break
        if next_comma == -1:
            delim_pos = next_semi
        elif next_semi == -1:
            delim_pos = next_comma
        else:
            delim_pos = next_comma if next_comma < next_semi else next_semi
        if delim_pos >= next_sep:
            scan = next_sep + 3
            continue
        if _has_scheme_prefix_before_sep(run, delim_pos + 1, next_sep):
            out.append(_scrub_single_url_or_bare(run[seg_start:delim_pos], depth=depth))
            out.append(run[delim_pos])
            seg_start = delim_pos + 1
            scan = next_sep + 3
            continue
        scan = delim_pos + 1
    out.append(_scrub_single_url_or_bare(run[seg_start:], depth=depth))
    return "".join(out)


def _starts_bracketed_ipv6_or_redacted(text: str, start: int, end: int) -> int:
    """If ``text[start:]`` begins with ``[ipv6]`` or ``[redacted]``, return index past ``]``, else ``-1``."""
    if text.startswith(_REDACTED, start):
        return start + len(_REDACTED)
    close_idx = text.find("]", start + 1, min(end, start + 80))
    if close_idx == -1:
        return -1
    inner = text[start + 1 : close_idx]
    if _is_valid_ipv6(inner):
        return close_idx + 1
    return -1


def _scrub_urls_and_tokens(text: str, *, _depth: int = 0) -> str:
    if _depth > _MAX_SCRUB_DEPTH or not text:
        return text
    if (
        "://" not in text
        and "@" not in text
        and ";" not in text
        and "?" not in text
        and "#" not in text
        and "=" not in text
        and "%" not in text
    ):
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch.isspace() or ch in _TOKEN_DELIMITERS or ch == "]":
            out.append(ch)
            i += 1
            continue
        if ch == "[":
            after = _starts_bracketed_ipv6_or_redacted(text, i, n)
            if after == -1:
                out.append(ch)
                i += 1
                continue
            bracket_depth = 0
            scan_pos = after
        else:
            bracket_depth = 0
            scan_pos = i
        j = n
        while scan_pos < n:
            hit = _NON_RUN_RE.search(text, scan_pos)
            if hit is None:
                break
            cj = hit.group()
            if cj == "[":
                bracket_depth += 1
                scan_pos = hit.end()
                continue
            if cj == "]" and bracket_depth > 0:
                bracket_depth -= 1
                scan_pos = hit.end()
                continue
            j = hit.start()
            break
        out.append(_scrub_run(text[i:j], depth=_depth))
        i = j
    return "".join(out)


def _truncate_diagnostic(text: str, limit: int = _MAX_DIAGNOSTIC_LEN) -> str:
    if len(text) <= limit:
        return text
    cut = text.rfind("\n", 0, limit)
    if cut < limit // 2:
        ws = text.rfind(" ", 0, limit)
        cut = ws if ws > cut else limit
    head = text[:cut].rstrip()
    if "://" in head and head.rfind("://") > head.rfind(" "):
        space_before = head.rfind(" ")
        if space_before == -1:
            return f"{_REDACTED}..."
        head = head[:space_before]
    return f"{head}..."


def _sanitize_text(raw: object) -> str:
    """Strip terminal controls and redact credentials, headers, and PEM data."""
    text = raw if type(raw) is str else str(raw)
    if not text:
        return text
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _scrub_pem(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _scrub_urls_and_tokens(cleaned)
    return _truncate_diagnostic(cleaned)


# --- Safe filesystem I/O ----------------------------------------------------


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _validate_fs_path(path: Path, *, allow_dir: bool) -> str:
    if not isinstance(path, Path):
        raise PatchError("expected a pathlib.Path")
    raw = os.fspath(path)
    if type(raw) is not str or not raw:
        raise PatchError("path must be a non-empty string")
    if "\x00" in raw:
        raise PatchError("path must not contain NUL bytes")
    if ".." in path.parts:
        raise PatchError(f"path must not contain '..' components: {_sanitize_text(raw)}")
    if not allow_dir:
        if raw.endswith("/"):
            raise PatchError(f"expected a file path, not a directory: {_sanitize_text(raw)}")
        leaf = path.name
        if not leaf or leaf in (".", "..") or "/" in leaf:
            raise PatchError(f"invalid file name in path: {_sanitize_text(raw)}")
    return raw


def _open_macos_root_alias(root_fd: int, part: str) -> int:
    """Follow only root-owned macOS ``/var``, ``/tmp``, and ``/etc`` firmlink aliases."""
    if part not in _MACOS_ROOT_ALIASES:
        raise OSError(errno.ELOOP, "symlink traversal refused", part)
    lst = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(lst.st_mode):
        fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=root_fd)
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(fd)
            raise OSError(errno.ENOTDIR, "expected directory", part)
        return fd
    if lst.st_uid != 0:
        raise OSError(errno.EPERM, "root alias symlink is not root-owned", part)
    target = os.readlink(part, dir_fd=root_fd)
    if target not in (f"private/{part}", f"/private/{part}"):
        raise OSError(errno.ELOOP, "unexpected root alias target", part)
    private_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        pst = os.fstat(private_fd)
        if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != 0 or (pst.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe /private directory", "private")
        part_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=private_fd)
    finally:
        os.close(private_fd)
    try:
        tst = os.fstat(part_fd)
        mode = stat.S_IMODE(tst.st_mode)
        if not stat.S_ISDIR(tst.st_mode) or tst.st_uid != 0:
            raise OSError(errno.EPERM, "unsafe macOS root alias target", part)
        if part == "tmp":
            if (tst.st_mode & 0o022) != 0 and mode != 0o1777:
                raise OSError(errno.EPERM, "unsafe /private/tmp permissions", part)
        elif (tst.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe macOS system directory permissions", part)
    except BaseException:
        os.close(part_fd)
        raise
    return part_fd


def _open_dir_nofollow(directory: Path, *, create: bool) -> int:
    """Walk ``directory`` component by component using ``dir_fd`` and ``O_NOFOLLOW``."""
    _validate_fs_path(directory, allow_dir=True)
    is_abs = directory.is_absolute()
    anchor = "/" if is_abs else "."
    cur_fd = os.open(anchor, _DIR_OPEN_FLAGS)
    try:
        cst = os.fstat(cur_fd)
        if not stat.S_ISDIR(cst.st_mode):
            raise OSError(errno.ENOTDIR, "anchor is not a directory", anchor)
        at_root = is_abs
        parts = directory.parts[1:] if is_abs else directory.parts
        for part in parts:
            if not part or part == ".":
                continue
            if part == "..":
                raise PatchError("path must not contain '..' components")
            if at_root and sys.platform == "darwin" and part in _MACOS_ROOT_ALIASES:
                try:
                    next_fd = _open_macos_root_alias(cur_fd, part)
                except FileNotFoundError:
                    if not create:
                        raise
                    raise OSError(errno.ENOENT, "macOS root alias missing", part) from None
            else:
                try:
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    created = False
                    try:
                        os.mkdir(part, mode=0o755, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    if created:
                        _fsync_dir_fd(cur_fd)
                    next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            try:
                nst = os.fstat(next_fd)
                if not stat.S_ISDIR(nst.st_mode):
                    raise OSError(errno.ENOTDIR, "expected directory", part)
            except BaseException:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            at_root = False
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_regular_nofollow(path: Path, *, max_bytes: int) -> tuple[int, int]:
    _validate_fs_path(path, allow_dir=False)
    parent_fd = _open_dir_nofollow(path.parent, create=False)
    try:
        fd = os.open(path.name, _FILE_READ_FLAGS, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PatchError(f"input is not a regular file: {_sanitize_text(path)}")
        if st.st_size < 0 or st.st_size > max_bytes:
            raise PatchError(f"input file exceeds {max_bytes} byte limit: {_sanitize_text(path)}")
        return fd, st.st_size
    except BaseException:
        os.close(fd)
        raise


def _read_bounded_stream(stream: IO[bytes], *, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = max_bytes - total
        to_read = min(_READ_CHUNK_BYTES, remaining + 1)
        chunk = stream.read(to_read)
        if not chunk:
            break
        if type(chunk) is not bytes:
            raise PatchError(f"{label} returned non-bytes data")
        total += len(chunk)
        if total > max_bytes:
            raise PatchError(f"{label} exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_regular_file(path: Path, *, max_bytes: int) -> bytes:
    fd, _size = _open_regular_nofollow(path, max_bytes=max_bytes)
    with os.fdopen(fd, "rb") as stream:
        return _read_bounded_stream(stream, max_bytes=max_bytes, label=f"file {_sanitize_text(path)}")


def _unlink_temp_if_same(dir_fd: int, tmp_name: str, expected_dev: int, expected_ino: int) -> None:
    try:
        lst = os.lstat(tmp_name, dir_fd=dir_fd)
    except OSError:
        return
    if stat.S_ISREG(lst.st_mode) and lst.st_dev == expected_dev and lst.st_ino == expected_ino:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError(errno.EIO, "short write returned zero bytes")
        written += count


def write_atomic(path: Path, data: bytes) -> None:
    """Write output beside its destination, then atomically replace it."""
    _validate_fs_path(path, allow_dir=False)
    if type(data) is not bytes:
        raise PatchError("output data must be bytes")
    leaf = path.name
    prefix = leaf[:_TEMP_PREFIX_LIMIT]
    dir_fd = _open_dir_nofollow(path.parent, create=True)
    tmp_name = ""
    tmp_dev = -1
    tmp_ino = -1
    fd = -1
    replaced = False
    try:
        for _ in range(_TEMP_CREATE_ATTEMPTS):
            candidate = f".{prefix}.{secrets.token_hex(12)}.tmp"
            try:
                fd = os.open(candidate, _TEMP_WRITE_FLAGS, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or not tmp_name:
            raise PatchError("could not allocate temporary output file")
        tmp_stat = os.fstat(fd)
        if not stat.S_ISREG(tmp_stat.st_mode):
            raise PatchError("temporary output file is not a regular file")
        tmp_dev = tmp_stat.st_dev
        tmp_ino = tmp_stat.st_ino
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        lst = os.lstat(tmp_name, dir_fd=dir_fd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_dev != tmp_dev or lst.st_ino != tmp_ino:
            raise PatchError("temporary output file changed identity before replace")
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir_fd(dir_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        if not replaced and tmp_name and tmp_dev >= 0 and tmp_ino >= 0:
            _unlink_temp_if_same(dir_fd, tmp_name, tmp_dev, tmp_ino)
        os.close(dir_fd)


# --- Archive and DEX validation ---------------------------------------------


def _validate_archive_member_name(name: str, *, allow_leading_dot: bool, allow_dir: bool) -> str:
    if type(name) is not str or not name:
        raise PatchError("archive member has an invalid empty name")
    if len(name) > _MAX_MEMBER_NAME_LEN:
        raise PatchError("archive member name exceeds maximum length")
    for ch in name:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            raise PatchError("archive member name contains control characters")
    if "\\" in name:
        raise PatchError("archive member name contains a backslash")
    if name.startswith("/"):
        raise PatchError("archive member name must not be absolute")
    if len(name) >= 2 and name[1] == ":" and name[0].isascii() and name[0].isalpha():
        raise PatchError("archive member name must not contain a drive prefix")
    is_dir_name = name.endswith("/")
    if is_dir_name and not allow_dir:
        raise PatchError("unexpected directory member name")
    trimmed = name.rstrip("/") if is_dir_name else name
    if not trimmed:
        if allow_dir and allow_leading_dot:
            return "."
        raise PatchError("archive member has an invalid empty name")
    parts = trimmed.split("/")
    cleaned: list[str] = []
    for idx, part in enumerate(parts):
        if not part:
            raise PatchError("archive member name contains an empty path component")
        if part == "..":
            raise PatchError("archive member name contains path traversal")
        if part == ".":
            if allow_leading_dot and idx == 0:
                continue
            raise PatchError("archive member name contains a dot path component")
        if len(part.encode("utf-8")) > _MAX_MEMBER_COMPONENT_BYTES:
            raise PatchError("archive member path component exceeds maximum length")
        cleaned.append(part)
    if not cleaned:
        if allow_dir and allow_leading_dot:
            return "."
        raise PatchError("archive member has an invalid empty name")
    return "/".join(cleaned)


def _validate_zip_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    infos = archive.infolist()
    if len(infos) > _MAX_ZIP_MEMBERS:
        raise PatchError(f"aab.zip exceeds {_MAX_ZIP_MEMBERS} member limit")
    seen_names: set[str] = set()
    total_declared = 0
    for info in infos:
        is_dir = info.is_dir()
        norm_name = _validate_archive_member_name(info.filename, allow_leading_dot=False, allow_dir=is_dir)
        if norm_name in seen_names:
            raise PatchError(f"aab.zip contains duplicate member {_sanitize_text(norm_name)!r}")
        seen_names.add(norm_name)
        if type(info.flag_bits) is not int or (info.flag_bits & 0x1) != 0:
            raise PatchError("aab.zip must not contain encrypted members")
        file_type = stat.S_IFMT(info.external_attr >> 16)
        if file_type == stat.S_IFLNK:
            raise PatchError("aab.zip must not contain symlink members")
        if file_type != 0 and file_type not in (stat.S_IFREG, stat.S_IFDIR):
            raise PatchError("aab.zip must not contain special file members")
        if is_dir and file_type not in (0, stat.S_IFDIR):
            raise PatchError("aab.zip directory member has invalid file type")
        if not is_dir and file_type == stat.S_IFDIR:
            raise PatchError("aab.zip file member has directory file type")
        if type(info.file_size) is not int or info.file_size < 0:
            raise PatchError("aab.zip member has invalid uncompressed size")
        if type(info.compress_size) is not int or info.compress_size < 0:
            raise PatchError("aab.zip member has invalid compressed size")
        if is_dir and info.file_size != 0:
            raise PatchError("aab.zip directory member must be empty")
        if info.file_size > _MAX_ZIP_MEMBER_BYTES:
            raise PatchError(f"aab.zip member exceeds {_MAX_ZIP_MEMBER_BYTES} byte limit")
        if info.file_size > _ZIP_RATIO_CHECK_MIN_BYTES and (
            info.compress_size == 0 or info.file_size > info.compress_size * _MAX_ZIP_COMPRESSION_RATIO
        ):
            raise PatchError("aab.zip member exceeds compression ratio limit")
        total_declared += info.file_size
        if total_declared > _MAX_ZIP_TOTAL_BYTES:
            raise PatchError(f"aab.zip exceeds {_MAX_ZIP_TOTAL_BYTES} total uncompressed byte limit")
    return infos


def _read_zip_member_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo, *, remaining_total: int) -> bytes:
    limit = min(_MAX_ZIP_MEMBER_BYTES, remaining_total)
    with archive.open(info, "r") as stream:
        payload = _read_bounded_stream(stream, max_bytes=limit, label="aab.zip member")
    if len(payload) != info.file_size:
        raise PatchError("aab.zip member size does not match header")
    if len(payload) > _ZIP_RATIO_CHECK_MIN_BYTES and (
        info.compress_size == 0 or len(payload) > info.compress_size * _MAX_ZIP_COMPRESSION_RATIO
    ):
        raise PatchError("aab.zip member exceeds compression ratio limit")
    return payload


def _validate_driver_patch_spec(spec: DriverPatch) -> None:
    if type(spec) is not DriverPatch:
        raise PatchError("expected a DriverPatch specification")
    for field_name, value in (
        ("original_dex_sha256", spec.original_dex_sha256),
        ("patched_dex_sha256", spec.patched_dex_sha256),
        ("signed_archive_sha256", spec.signed_archive_sha256),
        ("patched_archive_sha256", spec.patched_archive_sha256),
    ):
        if type(value) is not str:
            raise PatchError(f"DriverPatch.{field_name} must be str")
    if type(spec.original_prologue) is not bytes or type(spec.patched_prologue) is not bytes:
        raise PatchError("DriverPatch prologues must be bytes")
    if not spec.original_prologue or len(spec.original_prologue) != len(spec.patched_prologue):
        raise PatchError("DriverPatch prologues must be non-empty and equal length")


def _validate_dex_header(dex: bytes | bytearray) -> None:
    if type(dex) not in (bytes, bytearray):
        raise PatchError("classes.dex must be bytes or bytearray")
    length = len(dex)
    if length < _DEX_HEADER_SIZE or length > _MAX_DEX_BYTES:
        raise PatchError("classes.dex has an invalid DEX size")
    if dex[:4] != b"dex\n" or dex[7] != 0 or not all(0x30 <= b <= 0x39 for b in dex[4:7]):
        raise PatchError("classes.dex has an invalid DEX header")
    file_size = int.from_bytes(dex[32:36], "little")
    header_size = int.from_bytes(dex[36:40], "little")
    endian_tag = int.from_bytes(dex[40:44], "little")
    if (file_size, header_size, endian_tag) != (0, 0, 0):
        if file_size != length or header_size != _DEX_HEADER_SIZE or endian_tag != _DEX_STANDARD_ENDIAN_TAG:
            raise PatchError("classes.dex has invalid DEX header bounds")


def _validate_dex_integrity(dex: bytes) -> None:
    _validate_dex_header(dex)
    expected_checksum = int.from_bytes(dex[8:12], "little")
    actual_checksum = zlib.adler32(dex[12:]) & 0xFFFFFFFF
    if actual_checksum != expected_checksum:
        raise PatchError("classes.dex Adler-32 checksum mismatch")
    actual_signature = hashlib.sha1(dex[32:], usedforsecurity=False).digest()  # nosemgrep
    if not hmac.compare_digest(bytes(dex[12:32]), actual_signature):
        raise PatchError("classes.dex SHA-1 signature mismatch")


def _read_dex_sha256_safely(driver: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(driver), "r") as archive:
            infos = _validate_zip_members(archive)
            matches = [info for info in infos if info.filename == "classes.dex" and not info.is_dir()]
            if len(matches) != 1:
                return "<unreadable>"
            payload = _read_zip_member_bounded(archive, matches[0], remaining_total=_MAX_ZIP_TOTAL_BYTES)
            return _sha256(payload)
    except (
        PatchError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        KeyError,
        RuntimeError,
        ValueError,
        EOFError,
        zlib.error,
        OSError,
    ):
        return "<unreadable>"


def _add_entry_instructions(version: str, driver: bytes) -> str:
    safe_version = _sanitize_text(version)
    dex_sha256 = _read_dex_sha256_safely(driver)
    return (
        f"To deploy FIRERPA {safe_version}, first check that the getUiAutomation() patch still applies to "
        f"its driver: find the no-argument getUiAutomation() override's prologue in classes.dex "
        f"(SHA-256 {dex_sha256}) and the method index of the flag-aware getUiAutomation(I), and "
        f"confirm the patched driver keeps accessibility services running on a device. Then add "
        f"SUPPORTED_DRIVERS[{safe_version!r}] to {Path(__file__).name} with those prologues, "
        f"signed_archive_sha256={_sha256(driver)!r} and original_dex_sha256={dex_sha256!r}, plus the "
        f"patched hashes this script reports, and add the matching (signed, patched) aab.zip pair to "
        f"SUPPORTED_DRIVERS in firerpa_lifecycle.py."
    )


def driver_patch_for(version: str, driver: bytes) -> DriverPatch:
    """Return the vetted patch for ``version``, refusing anything not vetted."""
    if type(version) is not str:
        raise PatchError("FIRERPA version must be a string")
    if type(driver) is not bytes:
        raise PatchError("FIRERPA driver archive must be bytes")
    if len(driver) > _MAX_DRIVER_ARCHIVE_BYTES:
        raise PatchError(f"FIRERPA driver archive exceeds {_MAX_DRIVER_ARCHIVE_BYTES} byte limit")
    safe_version = _sanitize_text(version)
    spec = SUPPORTED_DRIVERS.get(version)
    if spec is None:
        raise PatchError(
            f"FIRERPA {safe_version} has no entry in SUPPORTED_DRIVERS (vetted: {', '.join(sorted(SUPPORTED_DRIVERS))}); "
            f"refusing to patch an unvetted driver. {_add_entry_instructions(version, driver)}"
        )
    digest = _sha256(driver)
    if not (
        hmac.compare_digest(digest, spec.signed_archive_sha256)
        or hmac.compare_digest(digest, spec.patched_archive_sha256)
    ):
        raise PatchError(
            f"FIRERPA {safe_version} aab.zip SHA-256 {digest} does not match SUPPORTED_DRIVERS[{safe_version!r}] "
            f"(expected {spec.signed_archive_sha256}): upstream changed the driver bytes. "
            f"{_add_entry_instructions(version, driver)} Replace the existing entry rather than adding one."
        )
    return spec


def _repair_dex_header(dex: bytearray) -> None:
    """Recalculate the DEX SHA-1 signature and Adler-32 checksum in place."""
    if type(dex) is not bytearray:
        raise PatchError("classes.dex buffer must be a bytearray")
    _validate_dex_header(dex)
    # SHA-1 here is the DEX header signature field mandated by the file format, not a security
    # control; usedforsecurity=False (Python 3.9+) says so and yields the identical digest.
    dex[12:32] = hashlib.sha1(dex[32:], usedforsecurity=False).digest()  # nosemgrep
    checksum = zlib.adler32(dex[12:]) & 0xFFFFFFFF
    dex[8:12] = checksum.to_bytes(4, "little")


def patch_dex(data: bytes, spec: DriverPatch) -> tuple[bytes, bool]:
    """Return a coexistence-patched DEX and whether it changed."""
    if type(data) is not bytes:
        raise PatchError("classes.dex data must be bytes")
    _validate_driver_patch_spec(spec)
    _validate_dex_integrity(data)
    digest = _sha256(data)
    if hmac.compare_digest(digest, spec.patched_dex_sha256):
        return data, False
    if not hmac.compare_digest(digest, spec.original_dex_sha256):
        raise PatchError(
            f"unsupported FIRERPA classes.dex SHA-256 {digest}; expected {_sanitize_text(spec.original_dex_sha256)}"
        )
    if data.count(spec.original_prologue) != 1:
        raise PatchError("expected exactly one getUiAutomation() override prologue")
    if spec.patched_prologue in data:
        raise PatchError("patched getUiAutomation() prologue already appears unexpectedly")

    dex = bytearray(data)
    offset = dex.index(spec.original_prologue)
    dex[offset : offset + len(spec.original_prologue)] = spec.patched_prologue
    _repair_dex_header(dex)
    result = bytes(dex)
    result_digest = _sha256(result)
    if not hmac.compare_digest(result_digest, spec.patched_dex_sha256):
        raise PatchError(
            f"patched FIRERPA classes.dex SHA-256 mismatch: {result_digest}; "
            f"expected {_sanitize_text(spec.patched_dex_sha256)}"
        )
    return result, True


def patch_driver_archive(data: bytes, spec: DriverPatch) -> tuple[bytes, bool]:
    """Patch ``classes.dex`` inside FIRERPA's driver archive (``aab.zip``)."""
    if type(data) is not bytes:
        raise PatchError("aab.zip data must be bytes")
    _validate_driver_patch_spec(spec)
    if len(data) > _MAX_DRIVER_ARCHIVE_BYTES:
        raise PatchError(f"aab.zip exceeds {_MAX_DRIVER_ARCHIVE_BYTES} byte limit")
    if hmac.compare_digest(_sha256(data), spec.patched_archive_sha256):
        return data, False
    source = io.BytesIO(data)
    output = io.BytesIO()
    changed = False
    try:
        with zipfile.ZipFile(source, "r") as zin, zipfile.ZipFile(output, "w") as zout:
            infos = _validate_zip_members(zin)
            names = [info.filename for info in infos if not info.is_dir()]
            if names.count("classes.dex") != 1:
                raise PatchError("aab.zip must contain exactly one classes.dex")
            total_actual = 0
            for info in infos:
                if info.is_dir():
                    zout.writestr(info, b"")
                    continue
                member = _read_zip_member_bounded(zin, info, remaining_total=_MAX_ZIP_TOTAL_BYTES - total_actual)
                total_actual += len(member)
                if info.filename == "classes.dex":
                    member, changed = patch_dex(member, spec)
                zout.writestr(info, member)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, zlib.error, RuntimeError, ValueError, OSError) as exc:
        raise PatchError(f"aab.zip is not a valid ZIP archive: {_sanitize_text(exc)}") from exc
    result = output.getvalue()
    # The on-device lifecycle refuses any other bytes, so catch a mismatch (for
    # example a zlib that compresses differently) here, before the device is touched.
    result_digest = _sha256(result)
    if changed and not hmac.compare_digest(result_digest, spec.patched_archive_sha256):
        raise PatchError(
            f"patched FIRERPA aab.zip SHA-256 mismatch: {result_digest}; "
            f"expected {_sanitize_text(spec.patched_archive_sha256)}"
        )
    return result, changed


class _ReadableBytes(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class _BoundedReadStream(io.IOBase):
    """Wrap a readable binary stream and fail closed past a byte ceiling."""

    def __init__(self, stream: _ReadableBytes, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._read_bytes = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        remaining = self._max_bytes - self._read_bytes
        if size < 0:
            chunk = self._stream.read(remaining + 1)
        else:
            chunk = self._stream.read(min(size, remaining + 1))
        if type(chunk) is not bytes:
            raise PatchError("archive stream returned non-bytes data")
        self._read_bytes += len(chunk)
        if self._read_bytes > self._max_bytes:
            raise PatchError(f"decompressed archive stream exceeds {self._max_bytes} byte limit")
        return chunk


def driver_archive_from_server_archive(archive: Path) -> bytes:
    """Read the single FIRERPA driver archive from a server tar archive."""
    if not isinstance(archive, Path):
        raise PatchError("archive path must be a pathlib.Path")
    safe_archive = _sanitize_text(archive)
    try:
        fd, _file_size = _open_regular_nofollow(archive, max_bytes=_MAX_SERVER_ARCHIVE_BYTES)
        with os.fdopen(fd, "rb") as raw_file, gzip.GzipFile(fileobj=raw_file, mode="rb") as gz_stream:
            bounded_stream = _BoundedReadStream(gz_stream, _MAX_TAR_STREAM_BYTES)
            with tarfile.open(fileobj=bounded_stream, mode="r|") as tar:
                seen_names: set[str] = set()
                member_count = 0
                total_bytes = 0
                matched_payload: bytes | None = None
                for member in tar:
                    member_count += 1
                    if member_count > _MAX_TAR_MEMBERS:
                        raise PatchError(f"FIRERPA archive exceeds {_MAX_TAR_MEMBERS} member limit")
                    if member.issym() or member.islnk():
                        raise PatchError("FIRERPA archive must not contain symlink or hardlink members")
                    if member.ischr() or member.isblk() or member.isfifo() or member.type not in _ALLOWED_TAR_TYPES:
                        raise PatchError("FIRERPA archive must not contain device, FIFO, or special members")
                    is_dir = member.isdir()
                    norm_name = _validate_archive_member_name(member.name, allow_leading_dot=True, allow_dir=is_dir)
                    if norm_name in seen_names:
                        raise PatchError(f"FIRERPA archive contains duplicate member {_sanitize_text(norm_name)!r}")
                    seen_names.add(norm_name)
                    if type(member.size) is not int or member.size < 0:
                        raise PatchError("FIRERPA archive member has invalid size")
                    if is_dir and member.size != 0:
                        raise PatchError("FIRERPA archive directory member must be empty")
                    if member.size > _MAX_TAR_MEMBER_BYTES:
                        raise PatchError(f"FIRERPA archive member exceeds {_MAX_TAR_MEMBER_BYTES} byte limit")
                    total_bytes += member.size
                    if total_bytes > _MAX_TAR_TOTAL_BYTES:
                        raise PatchError(
                            f"FIRERPA archive exceeds {_MAX_TAR_TOTAL_BYTES} total uncompressed byte limit"
                        )
                    if member.isfile() and DRIVER_ARCHIVE_PATTERN.search(norm_name):
                        if matched_payload is not None:
                            raise PatchError(
                                "FIRERPA archive must contain exactly one lib/python3.N/site-packages/lamda/aab.zip"
                            )
                        if member.size > _MAX_DRIVER_ARCHIVE_BYTES:
                            raise PatchError(f"lamda/aab.zip exceeds {_MAX_DRIVER_ARCHIVE_BYTES} byte limit")
                        extracted = tar.extractfile(member)
                        if extracted is None:
                            raise PatchError("could not read lamda/aab.zip from archive")
                        payload = _read_bounded_stream(
                            extracted,
                            max_bytes=min(member.size, _MAX_DRIVER_ARCHIVE_BYTES),
                            label="lamda/aab.zip",
                        )
                        if len(payload) != member.size:
                            raise PatchError("lamda/aab.zip size does not match tar header")
                        matched_payload = payload
                if matched_payload is None:
                    raise PatchError(
                        "FIRERPA archive must contain exactly one lib/python3.N/site-packages/lamda/aab.zip"
                    )
                return matched_payload
    except PatchError:
        raise
    except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError, OSError, ValueError) as exc:
        raise PatchError(f"could not read FIRERPA archive {safe_archive}: {_sanitize_text(exc)}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Patch FIRERPA's aab.zip for accessibility coexistence.")
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--version", required=True, help="FIRERPA release the archive belongs to, e.g. 10.9")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    try:
        driver = driver_archive_from_server_archive(args.archive)
        spec = driver_patch_for(args.version, driver)
        patched, changed = patch_driver_archive(driver, spec)
        write_atomic(args.output, patched)
    except (PatchError, OSError) as exc:
        parser.exit(1, f"ERROR: {_sanitize_text(exc)}\n")
    state = "patched" if changed else "already-patched"
    print(f"{state} FIRERPA {_sanitize_text(args.version)} aab.zip -> {_sanitize_text(args.output)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
