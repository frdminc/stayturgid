from __future__ import annotations

import argparse
import hmac
import ipaddress
import math
import re
import subprocess
import sys
import unicodedata
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

import control.bin.firerpa_heal as heal
from control.lib import secretspec_exec
from control.lib.firerpa_auth import certificate_path
from control.lib.firerpa_consent import HealSession, check_consent
from control.lib.firerpa_fleet import get_fleet
from control.lib.secretspec_exec import APPROVED_SECRET, secretspec_token_command
from control.lib.site_logging import ERROR, log

LOG_NAME = "firerpa-mcp.log"
TOKEN_TIMEOUT_SEC = 10.0
TAILSCALE_TIMEOUT_SEC = 5.0
MAX_HOST_LEN = 128
MAX_TOKEN_LEN = 4096
MIN_PORT = 1
MAX_PORT = 65535
_MAX_ERROR_LEN = 512
_MAX_ERROR_SCAN_LEN = 65_536
_SCAN_CUTBACK_WINDOW = 4096
_MAX_SCHEME_LEN = 64
_MAX_RESULT_DEPTH = 32

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_BREAK_CHARS = frozenset({"\r", "\n", "\t", "\x85", "\u2028", "\u2029"})
_URL_TERMINATORS = frozenset(
    {" ", "\t", "\r", "\n", "\x85", "\u2028", "\u2029", ",", ";", "'", '"', "<", ">", "`", "{", "}", "(", ")"}
)
_PEM_HEADER_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")
_AUTH_SCHEMES = frozenset(
    {
        "bearer",
        "basic",
        "digest",
        "dpop",
        "gnap",
        "hoba",
        "mac",
        "mutual",
        "negotiate",
        "ntlm",
        "oauth",
        "scram-sha-1",
        "scram-sha-256",
        "token",
        "vapid",
    }
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "bearer",
        "client_secret",
        "id_token",
        "key",
        "pass",
        "passwd",
        "password",
        "private_key",
        "refresh_token",
        "secret",
        "session",
        "session_id",
        "sessionid",
        "sig",
        "signature",
        "token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_goog_credential",
        "x_goog_signature",
    }
)

_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization\s*:\s*)([^\s,;'\"]+)(?:([ \t]+)([^\s,;'\"]+))?")
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[^\s,;'\"]+")
_QUERY_PARAM_RE = re.compile(r"([?&])([^=&#?\s,;'\"]{1,128})=([^&#\s,;'\"]*)")
_URL_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\Z")
_HOST_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_BIND_HOSTNAME_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z")


def _has_unsafe_chars(text: str) -> bool:
    """Return True if *text* contains control, format/bidi, surrogate, or line/paragraph separator chars."""
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in text)


def _strip_ansi_and_controls(text: str) -> str:
    """Strip ANSI CSI/OSC/DCS/C1/ESC sequences and unsafe Unicode categories in O(n)."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt == "]":
                j = i + 2
                while j < n:
                    c = text[j]
                    if c == "\x07" or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b":
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in ("P", "X", "^", "_"):
                j = i + 2
                while j < n:
                    c = text[j]
                    if c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b":
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            if 0x20 <= nxt_code <= 0x2E:
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x30 <= nxt_code <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue
        if code == 0x9D:
            j = i + 1
            while j < n:
                c = text[j]
                if c == "\x07" or c == "\x9c":
                    j += 1
                    break
                if c == "\x1b":
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            j = i + 1
            while j < n:
                c = text[j]
                if c == "\x9c":
                    j += 1
                    break
                if c == "\x1b":
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue
        if 0x20 <= code <= 0x7E:
            out.append(ch)
        elif ch in _LINE_BREAK_CHARS:
            out.append(" ")
        elif code > 0x9F and unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES:
            out.append(ch)
        i += 1
    return "".join(out)


def _find_pem_marker_end(text: str, start: int, prefix: str) -> int:
    """Return index immediately after ``prefix[A-Z0-9 ]+-----`` if valid, else -1."""
    label_start = start + len(prefix)
    limit = min(len(text), label_start + 64)
    j = label_start
    while j < limit and text[j] in _PEM_HEADER_CHARS:
        j += 1
    if j > label_start and text.startswith("-----", j):
        return j + 5
    return -1


def _redact_pem_blocks(text: str) -> str:
    """Replace PEM blocks in O(n) without regex backtracking."""
    begin_prefix = "-----BEGIN "
    end_prefix = "-----END "
    pos = 0
    n = len(text)
    out: list[str] = []
    while pos < n:
        begin = text.find(begin_prefix, pos)
        if begin == -1:
            out.append(text[pos:])
            break
        header_end = _find_pem_marker_end(text, begin, begin_prefix)
        if header_end == -1:
            out.append(text[pos : begin + len(begin_prefix)])
            pos = begin + len(begin_prefix)
            continue
        out.append(text[pos:begin])
        out.append("[redacted cert/key]")
        search = header_end
        block_end = n
        while search < n:
            end_pos = text.find(end_prefix, search)
            if end_pos == -1:
                break
            footer_end = _find_pem_marker_end(text, end_pos, end_prefix)
            if footer_end != -1:
                block_end = footer_end
                break
            search = end_pos + len(end_prefix)
        pos = block_end
    return "".join(out)


def _truncate_for_scan(text: str, limit: int = _MAX_ERROR_SCAN_LEN) -> tuple[str, bool]:
    """Bound scan input length while avoiding mid-URL cuts when possible."""
    if len(text) <= limit:
        return text, False
    if text[limit] in _URL_TERMINATORS or text[limit].isspace():
        return text[:limit], True
    floor = max(_MAX_ERROR_LEN, limit - _SCAN_CUTBACK_WINDOW)
    for pos in range(limit - 1, floor - 1, -1):
        ch = text[pos]
        if ch in _URL_TERMINATORS or ch.isspace():
            return text[:pos], True
    scheme_sep = text.rfind("://", floor, limit)
    if scheme_sep != -1:
        return text[:scheme_sep], True
    return text[:limit], True


def _redact_auth_header(text: str) -> str:
    """Redact single-token and multi-token Authorization header values."""

    def _replace(match: re.Match[str]) -> str:
        prefix, first, sep, second = match.group(1), match.group(2), match.group(3), match.group(4)
        if second is None:
            return f"{prefix}***"
        if first.lower() in _AUTH_SCHEMES:
            return f"{prefix}{first}{sep}***"
        return f"{prefix}***{sep}***"

    return _AUTH_HEADER_RE.sub(_replace, text)


def _is_canonical_port(port_str: str) -> bool:
    """Return True iff *port_str* is a canonical ASCII decimal port in ``1..65535``."""
    return (
        1 <= len(port_str) <= 5
        and port_str.isascii()
        and port_str.isdigit()
        and not port_str.startswith("0")
        and MIN_PORT <= int(port_str) <= MAX_PORT
    )


def _parse_host_part(host_port: str) -> tuple[bool, bool, bool]:
    """Classify *host_port* as ``(is_valid_host, has_port, is_qualified_or_ipv6)``."""
    if not host_port:
        return (False, False, False)
    if host_port.startswith("["):
        rb = host_port.find("]")
        if rb == -1:
            return (False, False, False)
        inner = host_port[1:rb]
        if not inner or len(inner) > 45 or "%" in inner:
            return (False, False, False)
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return (False, False, False)
        rest = host_port[rb + 1 :]
        if not rest:
            return (True, False, True)
        if rest.startswith(":") and _is_canonical_port(rest[1:]):
            return (True, True, True)
        return (False, False, False)

    if ":" in host_port:
        if host_port.count(":") != 1:
            return (False, False, False)
        host_only, port_str = host_port.split(":", 1)
        if not _is_canonical_port(port_str):
            return (False, False, False)
        has_port = True
    else:
        host_only = host_port
        has_port = False

    if not host_only or len(host_only) > 253:
        return (False, False, False)
    if host_only.endswith(".") and not host_only.endswith(".."):
        host_only = host_only[:-1]
    if not host_only or host_only.startswith(".") or ".." in host_only:
        return (False, False, False)

    labels = host_only.split(".")
    if all(label.isdigit() and label.isascii() for label in labels):
        try:
            ipaddress.IPv4Address(host_only)
        except ValueError:
            return (False, False, False)
        return (True, has_port, True)

    if not all(_URL_HOST_LABEL_RE.fullmatch(label) for label in labels):
        return (False, False, False)
    return (True, has_port, "." in host_only)


def _scrub_url_authority_and_path(ap: str, *, truncated: bool) -> str:
    """Redact userinfo/slash/port/at credentials while preserving clean ``@user`` paths."""
    if "@" not in ap:
        if truncated and "/" not in ap and ":" in ap:
            valid, has_port, _ = _parse_host_part(ap)
            if not (valid and has_port):
                return "***"
        return ap

    first_at = ap.find("@")
    first_slash = ap.find("/")
    ap_len = len(ap)

    candidates: list[tuple[int, int]] = []
    seg_start = 0
    while seg_start < ap_len:
        seg_end = ap.find("/", seg_start)
        if seg_end == -1:
            seg_end = ap_len
        at_idx = ap.rfind("@", seg_start, seg_end)
        if at_idx != -1:
            candidates.append((at_idx, seg_end))
        if seg_end == ap_len:
            break
        seg_start = seg_end + 1

    if first_slash == -1 or first_at < first_slash:
        chosen_at = first_at
        first_seg_after = ap[first_at + 1 : first_slash if first_slash != -1 else ap_len]
        _, _, first_seg_qualified = _parse_host_part(first_seg_after)
        for at_idx, seg_end in reversed(candidates):
            if at_idx <= first_at:
                break
            valid, has_port, qualified = _parse_host_part(ap[at_idx + 1 : seg_end])
            if valid and (qualified or has_port):
                chosen_at = at_idx
                break
            if valid and not first_seg_qualified and ap[at_idx - 1] != "/":
                chosen_at = at_idx
                break
        return "***@" + ap[chosen_at + 1 :]

    prefix = ap[:first_slash]
    prefix_valid, _, prefix_qualified = _parse_host_part(prefix)
    if not prefix_valid:
        chosen_at = candidates[-1][0]
        fallback_valid_at: int | None = None
        for at_idx, seg_end in reversed(candidates):
            valid, has_port, qualified = _parse_host_part(ap[at_idx + 1 : seg_end])
            if valid and (qualified or has_port):
                chosen_at = at_idx
                break
            if valid and fallback_valid_at is None:
                fallback_valid_at = at_idx
        else:
            if fallback_valid_at is not None:
                chosen_at = fallback_valid_at
        return "***@" + ap[chosen_at + 1 :]

    for at_idx, seg_end in reversed(candidates):
        valid, has_port, qualified = _parse_host_part(ap[at_idx + 1 : seg_end])
        if valid and (qualified or has_port):
            return "***@" + ap[at_idx + 1 :]
        between = ap[first_slash + 1 : at_idx]
        if valid and not prefix_qualified and between and not between.endswith("/"):
            return "***@" + ap[at_idx + 1 :]
    return ap


def _scrub_url_credentials(text: str, *, truncated: bool = False) -> str:
    """Scan ``scheme://`` URLs in O(n) and redact embedded credentials."""
    if "://" not in text:
        return text

    seps: list[tuple[int, int]] = []
    search_from = 0
    n = len(text)
    while search_from < n:
        sep = text.find("://", search_from)
        if sep == -1:
            break
        floor = max(seps[-1][1] + 3 if seps else 0, sep - _MAX_SCHEME_LEN)
        start = sep
        while start > floor:
            c = text[start - 1]
            if c.isascii() and (c.isalnum() or c in "+.-"):
                start -= 1
            else:
                break
        while start < sep and not (text[start].isascii() and text[start].isalpha()):
            start += 1
        if start < sep:
            seps.append((start, sep))
        search_from = sep + 3

    if not seps:
        return text

    out: list[str] = []
    cursor = 0
    total = len(seps)
    for idx, (scheme_start, sep_pos) in enumerate(seps):
        if scheme_start > cursor:
            out.append(text[cursor:scheme_start])
        out.append(text[scheme_start : sep_pos + 3])
        body_start = sep_pos + 3
        limit = seps[idx + 1][0] if idx + 1 < total else n
        body_end = body_start
        while body_end < limit:
            ch = text[body_end]
            if ch in _URL_TERMINATORS or ch.isspace():
                break
            body_end += 1
        body = text[body_start:body_end]
        q_idx = body.find("?")
        h_idx = body.find("#")
        if q_idx == -1:
            split_idx = h_idx
        elif h_idx == -1:
            split_idx = q_idx
        else:
            split_idx = min(q_idx, h_idx)
        at_truncated_end = truncated and idx + 1 == total and body_end == n and split_idx == -1
        if split_idx == -1:
            out.append(_scrub_url_authority_and_path(body, truncated=at_truncated_end))
        else:
            out.append(_scrub_url_authority_and_path(body[:split_idx], truncated=False))
            out.append(body[split_idx:])
        cursor = body_end
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _scrub_query_secrets(text: str) -> str:
    """Redact sensitive query parameter values including percent-encoded keys."""

    def _replace(match: re.Match[str]) -> str:
        sep, raw_key, raw_val = match.group(1), match.group(2), match.group(3)
        if not raw_val:
            return match.group(0)
        decoded = unquote(unquote(raw_key)).strip().lower().replace("-", "_")
        if decoded in _SENSITIVE_QUERY_KEYS:
            return f"{sep}{raw_key}=***"
        return match.group(0)

    return _QUERY_PARAM_RE.sub(_replace, text)


def _redact_secrets(text: str, secrets: Iterable[object]) -> str:
    """Replace any exact non-empty secret values (including ``Path``) with a fixed placeholder."""
    raw_secrets: set[str] = set()
    for secret_obj in secrets:
        if isinstance(secret_obj, str):
            candidate = secret_obj
        elif isinstance(secret_obj, Path):
            if not secret_obj.parts:
                continue
            candidate = str(secret_obj)
        else:
            continue
        if candidate:
            raw_secrets.add(candidate)
    for secret in sorted(raw_secrets, key=len, reverse=True):
        text = text.replace(secret, "***")
    return text


def _sanitize_error(value: object, *, secrets: Iterable[object] = ()) -> str:
    """Return a single-line, bounded, redacted error string safe for logs and MCP responses."""
    raw = str(value)
    cleaned = _redact_secrets(raw, secrets)
    cleaned, was_truncated = _truncate_for_scan(cleaned, _MAX_ERROR_SCAN_LEN)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _strip_ansi_and_controls(cleaned)
    cleaned = _redact_secrets(cleaned, secrets)
    cleaned = _redact_auth_header(cleaned)
    cleaned = _BEARER_RE.sub(r"\1 ***", cleaned)
    cleaned = _scrub_url_credentials(cleaned, truncated=was_truncated)
    cleaned = _scrub_query_secrets(cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > _MAX_ERROR_LEN:
        return cleaned[: _MAX_ERROR_LEN - 3] + "..."
    return cleaned


def _validate_timeout(timeout: object) -> float:
    """Return a positive finite timeout in seconds or raise ValueError."""
    if type(timeout) is int:
        try:
            value = float(timeout)
        except (OverflowError, ValueError, TypeError):
            raise ValueError("timeout must be a positive finite number") from None
    elif type(timeout) is float:
        value = timeout
    else:
        raise ValueError("timeout must be a positive finite number")
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError("timeout must be a positive finite number")
    return value


def _is_valid_bearer_token(token: object) -> bool:
    """Return True iff *token* is a bounded printable non-space ASCII bearer token."""
    return isinstance(token, str) and 0 < len(token) <= MAX_TOKEN_LEN and all(0x21 <= ord(ch) <= 0x7E for ch in token)


def _parse_bearer_header(auth_header: object) -> str | None:
    """Strictly parse ``Authorization: Bearer <token>`` and return the token or None."""
    if not isinstance(auth_header, str):
        return None
    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        return None
    if len(auth_header) > len(prefix) + MAX_TOKEN_LEN:
        return None
    if _has_unsafe_chars(auth_header):
        return None
    token = auth_header[len(prefix) :]
    if not _is_valid_bearer_token(token):
        return None
    return token


def _validate_host_alias(host_alias: object) -> str:
    """Strictly validate a fleet host alias."""
    if not isinstance(host_alias, str) or not host_alias:
        raise ValueError("Invalid host alias: must be a non-empty string")
    if len(host_alias) > MAX_HOST_LEN:
        raise ValueError(f"Invalid host alias: exceeds {MAX_HOST_LEN} characters")
    if host_alias.startswith("-"):
        raise ValueError("Invalid host alias: must not start with '-'")
    if _has_unsafe_chars(host_alias) or any(ch.isspace() for ch in host_alias):
        raise ValueError("Invalid host alias: contains forbidden characters")
    if ".." in host_alias or not _HOST_ALIAS_RE.fullmatch(host_alias):
        raise ValueError("Invalid host alias: contains forbidden characters")
    return host_alias


def _validate_bind_host(host: object) -> str:
    """Strictly validate a bind host (IPv4/IPv6 literal or DNS hostname)."""
    if not isinstance(host, str) or not host:
        raise ValueError("Invalid host: must be a non-empty string")
    if len(host) > MAX_HOST_LEN:
        raise ValueError(f"Invalid host: exceeds {MAX_HOST_LEN} characters")
    if host.startswith("-"):
        raise ValueError("Invalid host: must not start with '-'")
    if _has_unsafe_chars(host) or any(ch.isspace() for ch in host):
        raise ValueError("Invalid host: contains forbidden characters")
    if "%" in host:
        raise ValueError("Invalid host: zone identifiers are not allowed")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if ".." in host or not _BIND_HOSTNAME_RE.fullmatch(host):
        raise ValueError("Invalid host: contains forbidden characters")
    if all(label.isdigit() for label in host.split(".")):
        raise ValueError("Invalid host: invalid numeric address")
    return host


def _validate_port(port: object) -> int:
    """Validate that *port* is a non-bool int in ``1..65535``."""
    if type(port) is not int:
        raise ValueError(f"Invalid port: must be an integer between {MIN_PORT} and {MAX_PORT}")
    if port < MIN_PORT or port > MAX_PORT:
        raise ValueError(f"Invalid port: must be between {MIN_PORT} and {MAX_PORT}")
    return port


def _parse_port(raw: str) -> int:
    """Argparse type converter for a strict ASCII TCP port in ``1..65535``."""
    if type(raw) is not str or not raw or len(raw) > 5 or raw.startswith("0") or not raw.isascii() or not raw.isdigit():
        raise argparse.ArgumentTypeError(f"port must be an integer between {MIN_PORT} and {MAX_PORT}")
    value = int(raw)
    try:
        return _validate_port(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _log(level: int, msg: str) -> None:
    # stdout is the MCP stdio transport's JSON-RPC protocol channel when
    # this server runs with --transport stdio — never print diagnostics
    # there, the log file is the only sink.
    log(LOG_NAME, level, _strip_ansi_and_controls(msg))


Device: Any
try:
    from lamda.client import Device as _LamdaDevice

    Device = _LamdaDevice
except ImportError:
    Device = None


def get_bearer_token(*, timeout: float = TOKEN_TIMEOUT_SEC) -> str | None:
    """Fetch the bearer token; None when it does not resolve or is malformed.

    A broken SecretSpec boundary is not "the token is undeclared": building
    the command raises ``BoundaryUnavailable`` before the ``try``, so the
    caller can report the real repair instead of telling the operator to
    declare a secret that may already exist.
    """
    validated_timeout = _validate_timeout(timeout)
    cmd = secretspec_token_command(APPROVED_SECRET)
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=validated_timeout,
            check=True,
        )
        raw: object = res.stdout
        if not isinstance(raw, str):
            return None
        token = raw.rstrip("\r\n")
        return token if _is_valid_bearer_token(token) else None
    except Exception:
        return None


def get_tailscale_ip(*, timeout: float = TAILSCALE_TIMEOUT_SEC) -> str:
    """Return the local Tailscale IPv4 address, falling back to ``127.0.0.1``."""
    validated_timeout = _validate_timeout(timeout)
    try:
        res = subprocess.run(
            ["tailscale", "ip", "-4"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=validated_timeout,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return "127.0.0.1"

    if type(res.returncode) is int and res.returncode == 0 and isinstance(res.stdout, str):
        for line in res.stdout.splitlines():
            candidate = line.strip()
            if not candidate or candidate.startswith("Warning") or _has_unsafe_chars(candidate):
                continue
            try:
                addr = ipaddress.IPv4Address(candidate)
            except ValueError:
                continue
            if addr.is_unspecified or addr.is_multicast:
                continue
            return str(addr)
    return "127.0.0.1"


class TokenAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, token: str | None) -> None:
        super().__init__(app)
        self.token = token if isinstance(token, str) and _is_valid_bearer_token(token) else ""

    async def dispatch(self, request: Any, call_next: Any) -> Any:
        if not self.token:
            return JSONResponse({"error": "Service unavailable"}, status_code=503)

        headers = request.headers
        getlist = getattr(headers, "getlist", None)
        if callable(getlist):
            auth_values = getlist("authorization")
            if len(auth_values) != 1:
                return JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            auth_header = auth_values[0]
        else:
            auth_values = [v for k, v in headers.items() if isinstance(k, str) and k.lower() == "authorization"]
            if len(auth_values) != 1:
                return JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            auth_header = auth_values[0]

        token = _parse_bearer_header(auth_header)
        if token is None or not hmac.compare_digest(token.encode("ascii"), self.token.encode("ascii")):
            return JSONResponse(
                {"error": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return await call_next(request)
        except Exception as exc:
            _log(ERROR, f"Unhandled request error: {_sanitize_error(exc, secrets=(self.token,))}")
            return JSONResponse({"error": "Internal server error"}, status_code=500)


mcp = MCPServer("FIRERPA")


@mcp.tool()
def list_fleet() -> list[dict[str, str]]:
    try:
        fleet = get_fleet()
        return [
            {
                "alias": _strip_ansi_and_controls(str(f.alias)),
                "ip": _strip_ansi_and_controls(str(f.ip)),
            }
            for f in fleet
        ]
    except Exception as exc:
        return [{"error": _sanitize_error(exc)}]


def _resolve_host(host_alias: str):
    validated = _validate_host_alias(host_alias)
    fleet = get_fleet()
    for f in fleet:
        if f.alias == validated:
            return f
    return None


def _connect(host_alias: str):
    validated = _validate_host_alias(host_alias)
    if Device is None:
        raise RuntimeError("lamda-client not installed")
    f = _resolve_host(validated)
    if not f:
        raise ValueError(f"Unknown host alias: {validated}")
    target_ip = _validate_bind_host(f.ip)
    target_port = _validate_port(f.port)
    try:
        cert = certificate_path()
    except Exception as exc:
        _log(ERROR, f"FIRERPA certificate unavailable for {validated}: {_sanitize_error(exc)}")
        raise RuntimeError("FIRERPA service certificate unavailable") from None
    try:
        return Device(target_ip, port=target_port, certificate=cert)
    except Exception as exc:
        raise RuntimeError(
            f"Failed to connect to FIRERPA on {validated}: {_sanitize_error(exc, secrets=(cert,))}"
        ) from None


def _sanitize_result_value(
    value: Any,
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
) -> Any:
    """Recursively sanitize strings inside nested dict/list/tuple results."""
    if isinstance(value, str):
        return _sanitize_error(value)
    if _depth >= _MAX_RESULT_DEPTH and isinstance(value, (dict, list, tuple)):
        return "[truncated]"
    if isinstance(value, dict):
        seen = set() if _seen is None else _seen
        obj_id = id(value)
        if obj_id in seen:
            return "[cycle]"
        seen.add(obj_id)
        try:
            return {
                (_sanitize_error(k) if isinstance(k, str) else k): _sanitize_result_value(
                    v, _depth=_depth + 1, _seen=seen
                )
                for k, v in value.items()
            }
        finally:
            seen.discard(obj_id)
    if isinstance(value, list):
        seen = set() if _seen is None else _seen
        obj_id = id(value)
        if obj_id in seen:
            return "[cycle]"
        seen.add(obj_id)
        try:
            return [_sanitize_result_value(item, _depth=_depth + 1, _seen=seen) for item in value]
        finally:
            seen.discard(obj_id)
    if isinstance(value, tuple):
        seen = set() if _seen is None else _seen
        obj_id = id(value)
        if obj_id in seen:
            return "[cycle]"
        seen.add(obj_id)
        try:
            return tuple(_sanitize_result_value(item, _depth=_depth + 1, _seen=seen) for item in value)
        finally:
            seen.discard(obj_id)
    return value


@mcp.tool()
def device_status(host: str) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        d = _connect(validated)
        info = d.server_info()
        return {
            "firerpa": _sanitize_error(info.version),
            "sshd": "up" if heal.is_sshd_alive(d) else "down",
            "shizuku": "up" if heal.is_port_5555_alive(d) else "down",
            "bootloop": "up" if heal.is_bootloop_alive(d) else "down",
        }
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def heal_device(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"heal_device on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            results: dict[str, Any] = {}
            sshd_alive = heal.is_sshd_alive(d)
            port5555_alive = heal.is_port_5555_alive(d)
            bootloop_alive = heal.is_bootloop_alive(d)

            results["sshd"] = "up" if sshd_alive else "down"
            results["shizuku"] = "up" if port5555_alive else "down"
            results["bootloop"] = "up" if bootloop_alive else "down"

            if not sshd_alive:
                session.add_action("remove_sshd_down")
                results["sshd_down_file"] = _sanitize_result_value(heal.remove_sshd_down(d))
                if not heal.is_sshd_alive(d):
                    session.add_action("restart_sshd")
                    results["sshd_restart"] = _sanitize_result_value(heal.restart_sshd(d))

            if not port5555_alive:
                session.add_action("restart_shizuku")
                results["shizuku_restart"] = _sanitize_result_value(heal.restart_shizuku(d))

            if not bootloop_alive:
                session.add_action("restart_bootloop")
                results["bootloop_restart"] = _sanitize_result_value(heal.restart_bootloop(d))

            results["sshd_final"] = "up" if heal.is_sshd_alive(d) else "down"
            results["shizuku_final"] = "up" if heal.is_port_5555_alive(d) else "down"

            return results
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def restart_sshd(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"restart_sshd on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            session.add_action("remove_sshd_down")
            heal.remove_sshd_down(d)
            session.add_action("restart_sshd")
            res = _sanitize_result_value(heal.restart_sshd(d))
            return {"status": res, "consent": "proceeded"}
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def restart_shizuku(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"restart_shizuku on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            session.add_action("restart_shizuku")
            res = _sanitize_result_value(heal.restart_shizuku(d))
            return {"status": res}
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


@mcp.tool()
async def restart_bootloop(host: str, ctx: Context) -> dict[str, Any]:
    try:
        validated = _validate_host_alias(host)
        _resolve_host(validated)
    except Exception as e:
        return {"error": _sanitize_error(e)}

    try:
        consented = await check_consent(f"restart_bootloop on {validated}", ctx)
    except Exception as e:
        return {"error": _sanitize_error(e)}
    if not consented:
        return {"status": "refused"}
    try:
        d = _connect(validated)
        session = HealSession(d, validated)
        try:
            session.add_action("restart_bootloop")
            res = _sanitize_result_value(heal.restart_bootloop(d))
            return {"status": res}
        finally:
            session.close()
    except Exception as e:
        return {"error": _sanitize_error(e)}


def _run_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=_parse_port, default=8000)
    args = parser.parse_args(argv)

    port = _validate_port(args.port)
    validated_host: str | None = None
    if args.host is not None:
        validated_host = _validate_bind_host(args.host)

    if args.transport == "stdio":
        mcp.run("stdio")
        return 0

    if args.transport == "streamable-http":
        # Fail closed. This used to log a warning and serve anyway, which meant
        # a missing token silently downgraded a tailnet-exposed MCP server to
        # no authentication at all -- and because the log line is a WARNING on
        # an otherwise healthy service, nothing surfaced it. It ran that way
        # from 2026-08-01 to 2026-08-15.
        try:
            token = get_bearer_token()
        except secretspec_exec.BoundaryUnavailable as exc:
            msg = f"Refusing to start HTTP transport: SecretSpec boundary unavailable: {_sanitize_error(exc)}"
            _log(ERROR, msg)
            print(msg, file=sys.stderr)
            return 78  # EX_CONFIG
        if not token or not _is_valid_bearer_token(token):
            msg = (
                f"Refusing to start HTTP transport: {secretspec_exec.APPROVED_SECRET} "
                "did not resolve or was invalid. Declare it with `sudo-secretspec add` and set it with "
                "`sudo-secretspec set` before starting this service."
            )
            _log(ERROR, msg)
            print(msg, file=sys.stderr)
            return 78  # EX_CONFIG

        try:
            host = validated_host if validated_host is not None else _validate_bind_host(get_tailscale_ip())
            # The MCP SDK enables DNS-rebinding protection by default with an empty
            # allowlist, which rejects EVERY Host header. That is why this service
            # answered `421 Invalid Host header` to every request and never served
            # a single successful session. Bind-address and port must be allowed
            # explicitly.
            url_host = f"[{host}]" if ":" in host else host
            app = mcp.streamable_http_app(
                host=host,
                transport_security=TransportSecuritySettings(
                    allowed_hosts=[url_host, f"{url_host}:{port}"],
                    allowed_origins=[f"http://{url_host}:{port}"],
                ),
            )
            app.add_middleware(TokenAuthMiddleware, token=token)
            uvicorn.run(app, host=host, port=port)
        except KeyboardInterrupt:
            return 130
        except Exception as exc:
            msg = f"Failed to start HTTP transport: {_sanitize_error(exc, secrets=(token,))}"
            _log(ERROR, msg)
            print(msg, file=sys.stderr)
            return 1
        return 0

    return 2


def main(argv: list[str] | None = None) -> int:
    try:
        return _run_main(argv)
    except KeyboardInterrupt:
        return 130
    except SystemExit as exc:
        if isinstance(exc.code, bool):
            return int(exc.code)
        if isinstance(exc.code, int):
            return exc.code
        return 1 if exc.code else 0
    except (OSError, ValueError, RuntimeError) as exc:
        msg = f"ERROR: {_sanitize_error(exc)}"
        _log(ERROR, msg)
        print(msg, file=sys.stderr)
        return 2
    except Exception as exc:
        msg = f"ERROR: {_sanitize_error(exc)}"
        _log(ERROR, msg)
        print(msg, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
