#!/usr/bin/env python3
"""Obtain Google Play AAS token via Chrome EmbeddedSetup + apkeep.

The EmbeddedSetup page hangs forever after "I agree" — that is expected.
This script opens the page, waits until Chrome has a fresh oauth_token cookie,
exchanges it with apkeep for a long-lived AAS token, and writes:

  ~/.config/stayturgid/play.env   (GPLAY_EMAIL + GPLAY_AAS_TOKEN)
  ~/.config/apkeep/apkeep.ini     (optional mirror for apkeep -i)

Requires: Chrome, apkeep on PATH, and (once) Keychain access to Chrome cookies.
Deps: pip install browser-cookie3  (or use a venv).
"""

from __future__ import annotations

import argparse
import errno
import http.client
import json
import math
import os
import re
import secrets
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Any

_LIB_DIR = str(Path(__file__).resolve().parents[2] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from diag_redact import DEFAULT_MAX_LEN as _DEFAULT_MAX_LEN
from diag_redact import REDACTED as REDACTED
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

EMBEDDED_SETUP = "https://accounts.google.com/EmbeddedSetup"
ALLOWED_EMBEDDED_SETUP_HOSTS: tuple[str, ...] = ("accounts.google.com",)

MAX_PATH_LEN = 4096
MAX_EMAIL_LEN = 254
MAX_TOKEN_LEN = 4096
MAX_URL_LEN = 2048
MAX_CRED_BYTES = 16 * 1024
MAX_READ_BYTES = 64 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 64 * 1024
MAX_HTTP_RESPONSE_BYTES = 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_JSON_EXP_ABS = 1000
MAX_TIMEOUT_SECONDS = 86_400
MAX_POLL_SECONDS = 3600.0
MAX_HTTP_TIMEOUT_SECONDS = 300.0
APKEEP_TIMEOUT_SECONDS = 120.0
MAX_DIAGNOSTIC_LEN = _DEFAULT_MAX_LEN
_MAX_DIAG_RAW_CHARS = 65_536
_ROOT_OS_SYMLINKS = frozenset({"var", "tmp", "etc"})

_IGNORABLE_DIR_FSYNC_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    }
)

_SUBPROCESS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "CARGO_HTTP_CAINFO",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_FAST_PRINTABLE_ASCII_RE = re.compile(r"^[\x20-\x7e]*\Z")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-/+=:]+$")
_EMAIL_SHELL_SAFE_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z0-9\-]+$")
_AAS_EXTRACT_RE = re.compile(r"(aas_et/[A-Za-z0-9_\-]+)")
_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$"
)
_IPV6_HOST_RE = re.compile(r"^[0-9A-Fa-f:.]+$")
_RAW_SURROGATE_RE = re.compile(r"[\uD800-\uDFFF]")
_HEX4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")

# ---------------------------------------------------------------------------
# Exact type & Unicode / path validation helpers
# ---------------------------------------------------------------------------


def _has_unsafe_unicode(value: str) -> bool:
    """Return True if value contains any Cc, Cf, Cs, Zl, or Zp code point."""
    if _FAST_PRINTABLE_ASCII_RE.match(value) is not None:
        return False
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def _validate_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    max_len: int = MAX_PATH_LEN,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if len(value) > max_len:
        raise ValueError(f"{name} exceeds maximum length ({max_len})")
    if _has_unsafe_unicode(value):
        raise ValueError(f"{name} contains forbidden control, format, surrogate, or line-separator character")
    return value


def _validate_exact_int(
    value: object,
    name: str,
    *,
    min_value: int,
    max_value: int,
) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact int")
    if value < min_value or value > max_value:
        raise ValueError(f"{name} must be between {min_value} and {max_value}")
    return value


def _validate_timeout(value: object, name: str = "timeout", *, max_timeout: float = MAX_HTTP_TIMEOUT_SECONDS) -> float:
    if type(value) is int:
        num = float(value)
    elif type(value) is float:
        num = value
    else:
        raise ValueError(f"{name} must be an exact int or float")
    if not math.isfinite(num) or num <= 0.0 or num > max_timeout:
        raise ValueError(f"{name} must be finite, > 0, and <= {max_timeout}")
    return num


def _validate_home_dir(home_raw: object = None) -> Path:
    raw: object = os.environ.get("HOME") if home_raw is None else home_raw
    home_str = _validate_exact_str(raw, "HOME", max_len=MAX_PATH_LEN)
    if not os.path.isabs(home_str) or not home_str.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    parts = Path(home_str).parts
    if ".." in parts:
        raise ValueError("HOME must not contain '..' components")
    return Path(home_str)


def _validate_path_obj(value: object, name: str) -> Path:
    if not isinstance(value, Path):
        raise ValueError(f"{name} must be a Path")
    raw = str(value)
    _validate_exact_str(raw, name, max_len=MAX_PATH_LEN)
    if not os.path.isabs(raw) or not raw.startswith("/"):
        raise ValueError(f"{name} must be an absolute path")
    if ".." in value.parts:
        raise ValueError(f"{name} must not contain '..' components")
    return value


def _validate_email(email: object) -> str:
    val = _validate_exact_str(email, "email", max_len=MAX_EMAIL_LEN)
    if val.startswith("-"):
        raise ValueError("email must not start with '-'")
    if not _EMAIL_SHELL_SAFE_RE.fullmatch(val):
        raise ValueError("email contains invalid characters or format")
    return val


def _validate_oauth_token(oauth: object) -> str:
    val = _validate_exact_str(oauth, "oauth_token", max_len=MAX_TOKEN_LEN)
    if val.startswith("-"):
        raise ValueError("oauth_token must not start with '-'")
    if not val.startswith("oauth2_4/"):
        raise ValueError("oauth_token must start with 'oauth2_4/'")
    if not _SAFE_TOKEN_RE.fullmatch(val):
        raise ValueError("oauth_token contains invalid characters")
    return val


def _validate_aas_token(aas: object) -> str:
    val = _validate_exact_str(aas, "aas_token", max_len=MAX_TOKEN_LEN)
    if val.startswith("-"):
        raise ValueError("aas_token must not start with '-'")
    if not _SAFE_TOKEN_RE.fullmatch(val):
        raise ValueError("aas_token contains invalid characters")
    return val


def _initial_path_pair() -> tuple[Path | None, Path | None, Path | None]:
    try:
        home = _validate_home_dir()
    except ValueError:
        return (None, None, None)
    cfg = home / ".config" / "stayturgid"
    return (cfg, cfg / "play.env", home / ".config" / "apkeep" / "apkeep.ini")


CONFIG_DIR: Path | None
PLAY_ENV: Path | None
APKEEP_INI: Path | None
CONFIG_DIR, PLAY_ENV, APKEEP_INI = _initial_path_pair()
_INITIAL_CONFIG_DIR = CONFIG_DIR
_INITIAL_PLAY_ENV = PLAY_ENV
_INITIAL_APKEEP_INI = APKEEP_INI


def _resolve_config_paths() -> tuple[Path, Path, Path]:
    """Return validated (config_dir, play_env, apkeep_ini), respecting overrides."""
    if CONFIG_DIR != _INITIAL_CONFIG_DIR or PLAY_ENV != _INITIAL_PLAY_ENV or APKEEP_INI != _INITIAL_APKEEP_INI:
        home: Path | None = None
        if CONFIG_DIR == _INITIAL_CONFIG_DIR or PLAY_ENV == _INITIAL_PLAY_ENV or APKEEP_INI == _INITIAL_APKEEP_INI:
            home = _validate_home_dir()
        cfg = (
            _validate_path_obj(CONFIG_DIR, "CONFIG_DIR")
            if CONFIG_DIR != _INITIAL_CONFIG_DIR
            else (home if home is not None else _validate_home_dir()) / ".config" / "stayturgid"
        )
        play_env = _validate_path_obj(PLAY_ENV, "PLAY_ENV") if PLAY_ENV != _INITIAL_PLAY_ENV else cfg / "play.env"
        apkeep_ini = (
            _validate_path_obj(APKEEP_INI, "APKEEP_INI")
            if APKEEP_INI != _INITIAL_APKEEP_INI
            else (home if home is not None else _validate_home_dir()) / ".config" / "apkeep" / "apkeep.ini"
        )
        return (cfg, play_env, apkeep_ini)

    home = _validate_home_dir()
    cfg = home / ".config" / "stayturgid"
    return (cfg, cfg / "play.env", home / ".config" / "apkeep" / "apkeep.ini")


# ---------------------------------------------------------------------------
# Diagnostic sanitizer (delegates to control/lib/diag_redact.py)
# ---------------------------------------------------------------------------

_PLAY_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"oauth2_4/[A-Za-z0-9_.\-/+=:]+"
    r"|aas_et/[A-Za-z0-9_.\-/+=:]+"
    r"|aas_(?!token(?:\.tmp)?\b|redacted\b)[A-Za-z0-9_.\-/+=:]{8,}"
    r")"
)
_PLAY_OAUTH_FLAG_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])(--oauth-token(?:[ \t]*=[ \t]*|[ \t]+))("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[REDACTED\][^\s;,\]}]*|[^\s;,\]}]+)"""
)
_PLAY_PLACEHOLDERS = frozenset({"", "[redacted]", "<redacted>", "***", "none", "null", "true", "false"})


def _redact_play_oauth_flag(match: re.Match[str]) -> str:
    prefix, raw_val = match.group(1), match.group(2)
    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
        inner = raw_val[1:-1]
        if inner.strip().lower() in _PLAY_PLACEHOLDERS:
            return match.group(0)
        return f"{prefix}{raw_val[0]}{REDACTED}{raw_val[0]}"
    if raw_val.strip().lower() in _PLAY_PLACEHOLDERS:
        return match.group(0)
    return f"{prefix}{REDACTED}"


def _redact_play_secrets(text: str) -> str:
    if not text:
        return text
    if "oauth-token" in text.lower():
        text = _PLAY_OAUTH_FLAG_RE.sub(_redact_play_oauth_flag, text)
    if "oauth2_4/" in text or "aas_" in text:
        text = _PLAY_TOKEN_RE.sub(REDACTED, text)
    return text


def _cut_atomic_redacted(text: str, cut: int) -> str:
    rlen = len(REDACTED)
    idx = text.find(REDACTED, max(0, cut - rlen + 1), cut + rlen - 1)
    return text[: idx if idx != -1 and idx < cut < idx + rlen else cut]


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Delegate diagnostic sanitization to control/lib/diag_redact.py plus Play token rules."""
    if max_len is not None and max_len <= 0:
        return ""
    cap = _MAX_DIAG_RAW_CHARS if max_len is not None else None
    text = _shared_sanitize_diagnostic(value, max_len=cap, single_line=True)
    text = _redact_play_secrets(text)
    if max_len is not None and len(text) > max_len:
        suffix = "..." if max_len > 3 else ""
        text = _cut_atomic_redacted(text, max_len - len(suffix)) + suffix
    return text


def _truncate_diagnostic(text: str, limit: int = MAX_DIAGNOSTIC_LEN) -> str:
    return sanitize_diagnostic(text, max_len=limit)


# ---------------------------------------------------------------------------
# Strict URL validation & bounded no-redirect HTTP helper
# ---------------------------------------------------------------------------


def validate_url(
    url: object,
    *,
    allowed_schemes: tuple[str, ...] = ("https",),
    allowed_hosts: tuple[str, ...] | None = None,
) -> str:
    """Validate URL scheme, host, port, userinfo, backslashes, and control/format chars."""
    clean = _validate_exact_str(url, "url", max_len=MAX_URL_LEN)
    for ch in clean:
        if ch.isspace() or ch == "\\":
            raise ValueError("url must not contain whitespace or backslashes")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f"url scheme must be one of {allowed_schemes}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("url must not contain userinfo")
    if "%" in parsed.netloc:
        raise ValueError("url host must not contain percent-encoding")
    host = parsed.hostname
    if not host:
        raise ValueError("url must include a host")
    if ":" in host:
        if not _IPV6_HOST_RE.fullmatch(host):
            raise ValueError("url IPv6 host is invalid")
    elif not _HOST_RE.fullmatch(host):
        raise ValueError("url host is invalid")
    if allowed_hosts is not None and host.lower() not in tuple(h.lower() for h in allowed_hosts):
        raise ValueError("url host is not allowed")
    # Reject empty port like 'https://example.com:/' as well as out-of-range ports
    host_part = f"[{host}]" if ":" in host else host
    if parsed.netloc.lower().startswith(host_part.lower() + ":"):
        port_raw = parsed.netloc[len(host_part) + 1 :]
        if not _DIGITS_RE.fullmatch(port_raw):
            raise ValueError("url port is invalid")
        port_val = int(port_raw)
        if port_val < 1 or port_val > 65535:
            raise ValueError("url port out of range")
    else:
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("url port is invalid") from exc
        if port is not None and (port < 1 or port > 65535):
            raise ValueError("url port out of range")
    return clean


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP redirect response."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "redirects are not permitted",
            headers,
            fp,
        )


def fetch_bounded_url(
    url: object,
    *,
    timeout: object = 15.0,
    max_bytes: object = MAX_HTTP_RESPONSE_BYTES,
    allowed_hosts: tuple[str, ...] | None = None,
) -> bytes:
    """Perform a bounded HTTPS GET with strict validation, timeout, and no redirects."""
    clean_url = validate_url(url, allowed_schemes=("https",), allowed_hosts=allowed_hosts)
    clean_timeout = _validate_timeout(timeout, "timeout", max_timeout=MAX_HTTP_TIMEOUT_SECONDS)
    clean_max_bytes = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_HTTP_RESPONSE_BYTES)

    tls_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls_ctx),
        _NoRedirectHandler(),
    )
    req = urllib.request.Request(clean_url, method="GET")
    try:
        with opener.open(req, timeout=clean_timeout) as resp:
            final_url = resp.geturl()
            validate_url(final_url, allowed_schemes=("https",), allowed_hosts=allowed_hosts)
            cl_header = resp.headers.get("Content-Length") if resp.headers is not None else None
            if cl_header is not None:
                cl_str = cl_header.strip()
                if not _DIGITS_RE.fullmatch(cl_str):
                    raise ValueError("invalid Content-Length header")
                if int(cl_str) > clean_max_bytes:
                    raise ValueError(f"response exceeds maximum size ({clean_max_bytes} bytes)")
            data = resp.read(clean_max_bytes + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        if isinstance(exc, urllib.error.HTTPError):
            try:
                exc.close()
            except OSError:
                pass
        raise RuntimeError(f"HTTP request failed: {_truncate_diagnostic(str(exc))}") from exc

    if type(data) is not bytes:
        raise RuntimeError("HTTP response returned unexpected data type")
    if len(data) > clean_max_bytes:
        raise ValueError(f"response exceeds maximum size ({clean_max_bytes} bytes)")
    return data


# ---------------------------------------------------------------------------
# Iterative pre-parse JSON gate BEFORE json.loads
# ---------------------------------------------------------------------------

_STATE_TOP_VALUE = 0
_STATE_ARRAY_FIRST_OR_END = 1
_STATE_ARRAY_VALUE = 2
_STATE_ARRAY_COMMA_OR_END = 3
_STATE_OBJECT_FIRST_OR_END = 4
_STATE_OBJECT_KEY = 5
_STATE_OBJECT_COLON = 6
_STATE_OBJECT_VALUE = 7
_STATE_OBJECT_COMMA_OR_END = 8
_STATE_DONE = 9


def _validate_json_number_token(text: str, start: int, max_int_digits: int) -> int:
    """Validate a single RFC 8259 number token starting at start; return end index."""
    n = len(text)
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise ValueError("JSON number missing digits")

    int_start = i
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("JSON number has leading zero")
        int_digits = 1
        int_part = "0"
    elif "1" <= text[i] <= "9":
        while i < n and "0" <= text[i] <= "9":
            i += 1
        int_digits = i - int_start
        if int_digits > max_int_digits:
            raise ValueError(f"JSON integer exceeds maximum digit limit ({max_int_digits})")
        int_part = text[int_start:i]
    else:
        raise ValueError("JSON number missing integer digits")

    is_float = False
    frac_part = ""
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            raise ValueError("JSON number missing fractional digits")
        if i - frac_start > max_int_digits:
            raise ValueError(f"JSON fractional part exceeds maximum digit limit ({max_int_digits})")
        frac_part = text[frac_start:i]

    exp_val = 0
    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        exp_sign = 1
        if i < n and text[i] in ("+", "-"):
            if text[i] == "-":
                exp_sign = -1
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            raise ValueError("JSON number missing exponent digits")
        exp_digits = text[exp_start:i].lstrip("0") or "0"
        if len(exp_digits) > 6:
            raise ValueError("JSON exponent out of safe range")
        exp_val = exp_sign * int(exp_digits)
        if abs(exp_val) > MAX_JSON_EXP_ABS:
            raise ValueError("JSON exponent out of safe range")

    if is_float:
        _check_json_float_finite(int_part, frac_part, exp_val, text[start:i])
    return i


def _check_json_float_finite(int_part: str, frac_part: str, exp_val: int, raw_token: str) -> None:
    """Reject JSON floats that overflow IEEE 754 binary64 (e.g. 1e309)."""
    nz_int = int_part.lstrip("0")
    if nz_int:
        sci_exp = len(nz_int) - 1 + exp_val
    else:
        nz_frac = frac_part.lstrip("0")
        if not nz_frac:
            return
        leading_zeros = len(frac_part) - len(nz_frac)
        sci_exp = -(leading_zeros + 1) + exp_val
    if sci_exp > sys.float_info.max_10_exp:
        raise ValueError("JSON float overflows finite IEEE 754 range")
    val = float(raw_token)
    if not math.isfinite(val):
        raise ValueError("JSON float is non-finite")


def _validate_json_string_token(text: str, start: int) -> int:
    """Validate a single RFC 8259 string token, rejecting raw and lone escaped surrogates."""
    n = len(text)
    i = start + 1
    while i < n:
        ch = text[i]
        o = ord(ch)
        if ch == '"':
            return i + 1
        if o <= 0x1F:
            raise ValueError("JSON string contains unescaped control character")
        if 0xD800 <= o <= 0xDFFF:
            raise ValueError("JSON string contains raw surrogate code point")
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError("JSON string has truncated escape")
            esc = text[i]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 1
                continue
            if esc == "u":
                hex4 = text[i + 1 : i + 5]
                if not _HEX4_RE.fullmatch(hex4):
                    raise ValueError("JSON string has invalid \\u escape")
                cu = int(hex4, 16)
                i += 5
                if 0xD800 <= cu <= 0xDBFF:
                    if text[i : i + 2] != "\\u":
                        raise ValueError("JSON string contains unpaired high surrogate escape")
                    low_hex = text[i + 2 : i + 6]
                    if not _HEX4_RE.fullmatch(low_hex):
                        raise ValueError("JSON string has invalid low surrogate \\u escape")
                    low_cu = int(low_hex, 16)
                    if not (0xDC00 <= low_cu <= 0xDFFF):
                        raise ValueError("JSON string contains unpaired high surrogate escape")
                    i += 6
                elif 0xDC00 <= cu <= 0xDFFF:
                    raise ValueError("JSON string contains unpaired low surrogate escape")
                continue
            raise ValueError("JSON string has invalid escape sequence")
        i += 1
    raise ValueError("JSON string is unterminated")


def _skip_json_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in (" ", "\t", "\r", "\n"):
        i += 1
    return i


def _preparse_validate_json(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    max_int_digits: int,
) -> None:
    """Iterative O(N) structural & safety gate executed BEFORE json.loads."""
    if not text:
        raise ValueError("JSON input is empty")
    if text[0] == "\ufeff":
        raise ValueError("JSON input must not start with UTF-8 BOM")
    if _RAW_SURROGATE_RE.search(text) is not None:
        raise ValueError("JSON input contains surrogate code point")

    n = len(text)
    i = 0
    nodes = 0
    container_stack: list[str] = []
    state = _STATE_TOP_VALUE

    while True:
        i = _skip_json_ws(text, i)
        if state == _STATE_DONE:
            if i != n:
                raise ValueError("JSON input has trailing content")
            return
        if i >= n:
            raise ValueError("JSON input ended unexpectedly")

        ch = text[i]
        if state == _STATE_ARRAY_FIRST_OR_END:
            if ch == "]":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            state = _STATE_ARRAY_VALUE
        elif state == _STATE_OBJECT_FIRST_OR_END:
            if ch == "}":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            state = _STATE_OBJECT_KEY
        elif state == _STATE_ARRAY_COMMA_OR_END:
            if ch == "]":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            if ch == ",":
                i += 1
                state = _STATE_ARRAY_VALUE
                continue
            raise ValueError("JSON array expected ',' or ']'")
        elif state == _STATE_OBJECT_COMMA_OR_END:
            if ch == "}":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            if ch == ",":
                i += 1
                state = _STATE_OBJECT_KEY
                continue
            raise ValueError("JSON object expected ',' or '}'")
        elif state == _STATE_OBJECT_COLON:
            if ch != ":":
                raise ValueError("JSON object expected ':'")
            i += 1
            state = _STATE_OBJECT_VALUE
            continue

        if state == _STATE_OBJECT_KEY:
            if ch != '"':
                raise ValueError("JSON object key must be a string")
            i = _validate_json_string_token(text, i)
            state = _STATE_OBJECT_COLON
            continue

        # Expect a JSON value
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds maximum ({max_nodes})")

        if ch == "{":
            container_stack.append("{")
            if len(container_stack) > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth})")
            i += 1
            state = _STATE_OBJECT_FIRST_OR_END
        elif ch == "[":
            container_stack.append("[")
            if len(container_stack) > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth})")
            i += 1
            state = _STATE_ARRAY_FIRST_OR_END
        elif ch == '"':
            i = _validate_json_string_token(text, i)
            state = _after_value_state(container_stack)
        elif ch == "-" or ("0" <= ch <= "9"):
            i = _validate_json_number_token(text, i, max_int_digits)
            state = _after_value_state(container_stack)
        elif text.startswith("true", i):
            i += 4
            state = _after_value_state(container_stack)
        elif text.startswith("false", i):
            i += 5
            state = _after_value_state(container_stack)
        elif text.startswith("null", i):
            i += 4
            state = _after_value_state(container_stack)
        else:
            raise ValueError("JSON input contains unexpected token")


def _after_value_state(container_stack: list[str]) -> int:
    if not container_stack:
        return _STATE_DONE
    if container_stack[-1] == "[":
        return _STATE_ARRAY_COMMA_OR_END
    return _STATE_OBJECT_COMMA_OR_END


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"JSON non-standard constant rejected: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("JSON float is non-finite")
    return val


def _reject_duplicate_object_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("JSON object contains duplicate key")
        obj[k] = v
    return obj


def parse_json_bounded(
    raw: object,
    *,
    max_bytes: object = MAX_JSON_BYTES,
    max_depth: object = MAX_JSON_DEPTH,
    max_nodes: object = MAX_JSON_NODES,
    max_int_digits: object = MAX_JSON_INT_DIGITS,
) -> Any:
    """Parse JSON only after passing the iterative pre-parse gate."""
    clean_max_bytes = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_JSON_BYTES)
    clean_max_depth = _validate_exact_int(max_depth, "max_depth", min_value=1, max_value=MAX_JSON_DEPTH)
    clean_max_nodes = _validate_exact_int(max_nodes, "max_nodes", min_value=1, max_value=MAX_JSON_NODES)
    clean_max_int_digits = _validate_exact_int(
        max_int_digits, "max_int_digits", min_value=1, max_value=MAX_JSON_INT_DIGITS
    )

    if type(raw) is bytes:
        if len(raw) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON input is not valid UTF-8") from exc
    elif type(raw) is bytearray:
        if len(raw) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON input is not valid UTF-8") from exc
    elif type(raw) is str:
        if len(raw) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        if _RAW_SURROGATE_RE.search(raw) is not None:
            raise ValueError("JSON input contains surrogate code point")
        if len(raw.encode("utf-8", errors="strict")) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        text = raw
    else:
        raise ValueError("JSON input must be an exact str, bytes, or bytearray")

    _preparse_validate_json(
        text,
        max_depth=clean_max_depth,
        max_nodes=clean_max_nodes,
        max_int_digits=clean_max_int_digits,
    )
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_reject_duplicate_object_keys,
    )


# ---------------------------------------------------------------------------
# Hardened file I/O (O_NOFOLLOW | O_NONBLOCK, dir_fd, fstat S_ISREG, atomic 0o600)
# ---------------------------------------------------------------------------


def _dir_open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _file_read_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def _is_path_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _handle_dir_symlink(
    parent_fd: int,
    part: str,
    idx: int,
    exc: OSError,
    base_flags: int,
    eloop_errnos: tuple[int, ...],
) -> int:
    try:
        link_st = os.lstat(part, dir_fd=parent_fd)
    except OSError:
        link_st = None
    if link_st is not None and stat.S_ISLNK(link_st.st_mode):
        # On macOS, /var, /tmp, and /etc are root-owned OS symlinks to private/*.
        if idx == 0 and part in _ROOT_OS_SYMLINKS and link_st.st_uid == 0:
            return os.open(part, base_flags, dir_fd=parent_fd)
        raise ValueError(f"Directory component must not be a symlink: {part}") from exc
    if exc.errno in eloop_errnos:
        raise ValueError(f"Directory component must not be a symlink: {part}") from exc
    raise exc


def _open_dir_walk_fd(target_dir: Path, *, create: bool = False, create_mode: int = 0o700) -> int:
    """Open target_dir from '/' using O_DIRECTORY | O_NOFOLLOW per component.

    Allows root-owned macOS OS symlinks (/var, /tmp, /etc) at idx == 0 with st_uid == 0,
    while rejecting deeper or non-root symlinks anywhere in the path.
    """
    _validate_path_obj(target_dir, "target_dir")
    base_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_flags = _dir_open_flags()
    eloop_errnos = (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP))
    symlink_dir_errnos = (*eloop_errnos, errno.ENOTDIR)
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(target_dir.parts[1:]):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, create_mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in symlink_dir_errnos:
                        next_fd = _handle_dir_symlink(cur_fd, part, idx, exc, base_flags, eloop_errnos)
                    else:
                        raise
            except OSError as exc:
                if exc.errno in symlink_dir_errnos:
                    next_fd = _handle_dir_symlink(cur_fd, part, idx, exc, base_flags, eloop_errnos)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_or_create_dir_fd(target_dir: Path, *, home: Path | None = None, leaf_mode: int = 0o700) -> int:
    """Open target_dir safely with O_DIRECTORY | O_NOFOLLOW, rejecting group/world-writable dirs."""
    _validate_path_obj(target_dir, "target_dir")
    euid = os.geteuid()

    if home is not None and _is_path_within(target_dir, home) and target_dir != home:
        rel_parts = target_dir.relative_to(home).parts
        try:
            cur_fd = _open_dir_walk_fd(home)
        except OSError as exc:
            raise OSError(f"Cannot open HOME directory: {exc}") from exc

        try:
            st_home = os.fstat(cur_fd)
            if not stat.S_ISDIR(st_home.st_mode):
                raise ValueError("HOME is not a directory")
            for idx, part in enumerate(rel_parts):
                is_leaf = idx == len(rel_parts) - 1
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, _dir_open_flags(), dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP), errno.ENOTDIR):
                        raise ValueError(f"Directory component must not be a symlink: {part}") from exc
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
                st = os.fstat(cur_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise ValueError(f"Path component is not a directory: {part}")
                if st.st_uid != euid:
                    raise ValueError(f"Directory is not owned by current user: {part}")
                if st.st_mode & 0o022:
                    raise ValueError(f"Directory must not be group- or world-writable: {part}")
                if is_leaf and (st.st_mode & 0o077):
                    os.fchmod(cur_fd, leaf_mode)
            return cur_fd
        except BaseException:
            os.close(cur_fd)
            raise

    # Outside HOME (e.g., explicit override): walk from '/' enforcing O_NOFOLLOW per component
    dir_fd = _open_dir_walk_fd(target_dir, create=True, create_mode=leaf_mode)
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("Target path is not a directory")
        if st.st_uid != euid:
            raise ValueError("Target directory is not owned by current user")
        if st.st_mode & 0o022:
            raise ValueError("Target directory must not be group- or world-writable")
        if st.st_mode & 0o077:
            os.fchmod(dir_fd, leaf_mode)
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _atomic_write_secret(
    path: Path,
    content: str,
    *,
    home: Path | None = None,
    mode: int = 0o600,
    max_bytes: int = MAX_CRED_BYTES,
) -> None:
    """Atomically write content to path with O_NOFOLLOW, dir_fd, and 0o600 permissions."""
    _validate_path_obj(path, "secret_path")
    name = path.name
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("secret_path must have a valid filename")
    data = content.encode("utf-8", errors="strict")
    if len(data) > max_bytes:
        raise ValueError(f"secret content exceeds maximum size ({max_bytes} bytes)")

    dir_fd = _open_or_create_dir_fd(path.parent, home=home, leaf_mode=0o700)
    tmp_name: str | None = None
    try:
        # Refuse existing symlink or non-regular target file
        try:
            existing = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise ValueError("Secret file target must not be a symlink")
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError("Secret file target must be a regular file")

        tmp_name = f".{name}.{secrets.token_hex(12)}.tmp"
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_name, create_flags, mode, dir_fd=dir_fd)
        try:
            os.fchmod(fd, mode)
            mv = memoryview(data)
            written = 0
            while written < len(data):
                n_written = os.write(fd, mv[written:])
                if n_written <= 0:
                    raise OSError("short write while persisting secret file")
                written += n_written
            os.fsync(fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != len(data):
                raise ValueError("Temporary secret file failed integrity verification")
        finally:
            os.close(fd)

        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORABLE_DIR_FSYNC_ERRNOS:
                raise
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def read_bounded_file(path: Path, *, max_bytes: int = MAX_READ_BYTES) -> str:
    """Safely read a regular non-symlink UTF-8 file using dir_fd, O_NOFOLLOW | O_NONBLOCK, fstat."""
    _validate_path_obj(path, "path")
    clean_max = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_HTTP_RESPONSE_BYTES)
    name = path.name
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("path must have a valid filename")
    dir_fd = _open_dir_walk_fd(path.parent)
    try:
        try:
            fd = os.open(name, _file_read_flags(), dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise ValueError("File must not be a symlink") from exc
            raise
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Path must be a regular file")
        if st.st_size > clean_max:
            raise ValueError(f"File exceeds maximum size ({clean_max} bytes)")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

    with fh:
        data = fh.read(clean_max + 1)
    if len(data) > clean_max:
        raise ValueError(f"File exceeds maximum size ({clean_max} bytes)")
    if b"\x00" in data:
        raise ValueError("File contains NUL byte")
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("File is not valid UTF-8") from exc


def _unlink_scratch_files(config_dir: Path, names: tuple[str, ...]) -> None:
    """Safely remove regular files or symlinks inside config_dir via dir_fd without following links."""
    try:
        dir_fd = _open_dir_walk_fd(config_dir)
    except (OSError, ValueError):
        return
    try:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != os.geteuid():
            return
        for name in names:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
    finally:
        os.close(dir_fd)


def _find_safe_venv_python(home: Path) -> Path | None:
    """Locate ~/.venv-stayturgid-play/bin/python safely using dir_fd and fstat checks."""
    euid = os.geteuid()
    try:
        cur_fd = _open_dir_walk_fd(home)
    except (OSError, ValueError):
        return None
    try:
        for part in (".venv-stayturgid-play", "bin"):
            try:
                next_fd = os.open(part, _dir_open_flags(), dir_fd=cur_fd)
            except OSError:
                return None
            os.close(cur_fd)
            cur_fd = next_fd
            st_dir = os.fstat(cur_fd)
            if not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != euid or (st_dir.st_mode & 0o022):
                return None

        try:
            st_py = os.lstat("python", dir_fd=cur_fd)
        except OSError:
            return None

        venv_py = home / ".venv-stayturgid-play" / "bin" / "python"
        if stat.S_ISLNK(st_py.st_mode):
            # Standard Python venvs symlink bin/python to the base interpreter.
            # Resolve and verify target is regular, executable, owned by root/euid, and not world-writable.
            try:
                raw_target = os.readlink("python", dir_fd=cur_fd)
            except OSError:
                return None
            if _has_unsafe_unicode(raw_target):
                return None
            resolved = Path(os.path.realpath(str(venv_py)))
            if any(resolved.is_relative_to(Path(os.path.realpath(root))) for root in ("/tmp", "/var/tmp")):
                return None
            try:
                py_fd = os.open(resolved, _file_read_flags())
            except OSError:
                return None
        elif stat.S_ISREG(st_py.st_mode):
            try:
                py_fd = os.open("python", _file_read_flags(), dir_fd=cur_fd)
            except OSError:
                return None
        else:
            return None

        try:
            st_target = os.fstat(py_fd)
            if not stat.S_ISREG(st_target.st_mode):
                return None
            if st_target.st_uid not in (0, euid):
                return None
            if st_target.st_mode & 0o002:
                return None
            if not (st_target.st_mode & 0o111):
                return None
            if stat.S_ISREG(st_py.st_mode) and (st_target.st_mode & 0o022):
                return None
        finally:
            os.close(py_fd)
        return venv_py
    finally:
        os.close(cur_fd)


# ---------------------------------------------------------------------------
# Core workflow functions
# ---------------------------------------------------------------------------


def _ensure_browser_cookie3_python() -> None:
    """Re-exec under a venv that has browser-cookie3 if system Python lacks it."""
    try:
        import browser_cookie3  # noqa: F401

        return
    except ImportError:
        pass
    # Only the home-dir venv is checked — a fixed /tmp path here would mean
    # execv()'ing a binary from a predictable, world-writable location (see
    # tmpfile security audit, 2026-07-21).
    try:
        home = _validate_home_dir()
    except ValueError as exc:
        sys.stderr.write(f"ERROR: invalid HOME environment: {_truncate_diagnostic(str(exc))}\n")
        raise SystemExit(2) from exc
    py = _find_safe_venv_python(home)
    if py is not None:
        py_str = _validate_exact_str(str(py), "venv_python", max_len=MAX_PATH_LEN)
        script_path = _validate_exact_str(os.path.abspath(__file__), "script_path", max_len=MAX_PATH_LEN)
        safe_args = [_validate_exact_str(arg, "argv", allow_empty=True, max_len=MAX_PATH_LEN) for arg in sys.argv[1:]]
        os.execv(py_str, [py_str, script_path, *safe_args])
    sys.stderr.write(
        "ERROR: browser-cookie3 not installed. Try:\n"
        "  python3 -m venv ~/.venv-stayturgid-play\n"
        "  ~/.venv-stayturgid-play/bin/pip install browser-cookie3\n"
        "  ~/.venv-stayturgid-play/bin/python %s …\n" % _truncate_diagnostic(__file__)
    )
    raise SystemExit(2)


def read_oauth_cookie() -> str | None:
    import browser_cookie3

    cj = browser_cookie3.chrome(domain_name="accounts.google.com")
    for c in cj:
        name = getattr(c, "name", None)
        value = getattr(c, "value", None)
        if type(name) is str and name == "oauth_token" and type(value) is str and value.startswith("oauth2_4/"):
            return _validate_oauth_token(value)
    return None


def _extract_aas_token(text: str, returncode: int) -> str | None:
    m = _AAS_EXTRACT_RE.search(text)
    if m:
        candidate = m.group(1)
        return _validate_aas_token(candidate)
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("aas_et/") or line.startswith("aas_"):
            return _validate_aas_token(line)
    if returncode == 0 and text and not text.lower().startswith("error"):
        if "\n" not in text and " " not in text:
            return _validate_aas_token(text)
    return None


def _sanitized_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a minimal allowlisted environment dictionary for subprocess invocations."""
    src = os.environ if base_env is None else base_env
    sanitized: dict[str, str] = {}
    max_val_len = MAX_PATH_LEN * 4
    for key in _SUBPROCESS_ENV_ALLOWLIST:
        val = src.get(key)
        if type(val) is not str:
            continue
        if len(val) > max_val_len or _has_unsafe_unicode(val):
            continue
        sanitized[key] = val
    return sanitized


def _terminate_process_safely(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a child process (and its process group when pid > 1) and reap it cleanly."""
    pid = getattr(proc, "pid", 0)
    use_pg = (
        type(pid) is int and pid > 1 and hasattr(os, "killpg") and (not hasattr(os, "getpgrp") or pid != os.getpgrp())
    )
    if not use_pg:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=0.2)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
        return

    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        proc.poll()
        return
    except (PermissionError, OSError):
        pass

    deadline = time.monotonic() + 0.2
    while True:
        proc.poll()
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
            return
        except (PermissionError, OSError):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            break
        time.sleep(min(0.02, remaining))

    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _run_subprocess_bounded(
    cmd: list[str],
    *,
    timeout: float = APKEEP_TIMEOUT_SECONDS,
    max_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str, bool]:
    """Run cmd via Popen + selectors with bounded output capture, monotonic deadline, and sanitized env.

    Returns ``(returncode, stdout, stderr, truncated)`` where ``truncated`` is
    True if either stream produced more than ``max_bytes`` bytes.
    """
    clean_timeout = _validate_timeout(timeout, "timeout", max_timeout=MAX_TIMEOUT_SECONDS)
    clean_max = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_HTTP_RESPONSE_BYTES)
    proc_env = _sanitized_subprocess_env(env)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        env=proc_env,
        start_new_session=True,
    )
    streams: dict[int, tuple[IO[bytes], bytearray]] = {}
    sel = selectors.DefaultSelector()
    deadline = time.monotonic() + clean_timeout
    truncated = False
    try:
        for stream_obj in (proc.stdout, proc.stderr):
            if stream_obj is None:
                continue
            fd = stream_obj.fileno()
            if hasattr(os, "set_blocking"):
                os.set_blocking(fd, False)
            streams[fd] = (stream_obj, bytearray())
            sel.register(fd, selectors.EVENT_READ)

        out_buf = streams[proc.stdout.fileno()][1] if proc.stdout is not None else bytearray()
        err_buf = streams[proc.stderr.fileno()][1] if proc.stderr is not None else bytearray()

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise subprocess.TimeoutExpired(cmd, clean_timeout)
            events = sel.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(cmd, clean_timeout)
                continue
            for key, _mask in events:
                entry = streams.get(key.fd)
                if entry is None:
                    sel.unregister(key.fd)
                    continue
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(cmd, clean_timeout)
                fh, buf = entry
                try:
                    chunk = os.read(key.fd, 65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(key.fd)
                    streams.pop(key.fd, None)
                    try:
                        fh.close()
                    except OSError:
                        pass
                    continue
                if len(buf) < clean_max:
                    keep = clean_max - len(buf)
                    buf.extend(chunk[:keep])
                    if len(chunk) > keep:
                        truncated = True
                else:
                    truncated = True
        remaining = max(0.0, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
    except BaseException:
        _terminate_process_safely(proc)
        raise
    finally:
        sel.close()
        for fh, _buf in list(streams.values()):
            try:
                fh.close()
            except OSError:
                pass
        streams.clear()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    out_text = bytes(out_buf).decode("utf-8", errors="replace")
    err_text = bytes(err_buf).decode("utf-8", errors="replace")
    return (rc, out_text, err_text, truncated)


def exchange_aas(email: str, oauth: str) -> str:
    clean_email = _validate_email(email)
    clean_oauth = _validate_oauth_token(oauth)
    apkeep = shutil.which("apkeep")
    if not apkeep:
        raise SystemExit("ERROR: apkeep not on PATH (brew install apkeep)")
    clean_apkeep = _validate_exact_str(apkeep, "apkeep", max_len=MAX_PATH_LEN)
    # Do not quote the oauth token value in a way that breaks apkeep; pass as argv.
    try:
        returncode, raw_out, raw_err, truncated = _run_subprocess_bounded(
            [clean_apkeep, "-e", clean_email, "--oauth-token", clean_oauth],
            timeout=APKEEP_TIMEOUT_SECONDS,
            max_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"apkeep timed out after {APKEEP_TIMEOUT_SECONDS:.0f}s") from exc
    except OSError as exc:
        raise RuntimeError(f"apkeep execution failed: {_truncate_diagnostic(str(exc))}") from exc

    if truncated:
        raise RuntimeError(
            f"apkeep output exceeded {MAX_SUBPROCESS_OUTPUT_BYTES} bytes (truncated; refusing partial token)"
        )

    out = raw_out.strip()
    err = raw_err.strip()
    text = "\n".join(x for x in (out, err) if x)
    # apkeep prints "AAS Token: aas_et/…" (sometimes on stderr).
    token = _extract_aas_token(text, returncode)
    if token is not None:
        return token
    diag = _truncate_diagnostic(text)
    raise RuntimeError(diag or ("apkeep failed rc=%s" % returncode))


def write_creds(email: str, aas: str) -> None:
    clean_email = _validate_email(email)
    clean_aas = _validate_aas_token(aas)
    try:
        home: Path | None = _validate_home_dir()
    except ValueError:
        home = None
    _cfg, play_env, apkeep_ini = _resolve_config_paths()

    play = (
        "# Local only — never commit. Generated by obtain_play_aas.py\n"
        "export GPLAY_EMAIL=%r\n"
        "export GPLAY_AAS_TOKEN=%r\n" % (clean_email, clean_aas)
    )
    _atomic_write_secret(play_env, play, home=home, mode=0o600)

    ini = "[google]\nemail = %s\naas_token = %s\n" % (clean_email, clean_aas)
    _atomic_write_secret(apkeep_ini, ini, home=home, mode=0o600)


def main(argv: list[str] | None = None) -> int:
    _ensure_browser_cookie3_python()

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-e", "--email", required=True, help="Google Play account email address")
    p.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="seconds to wait for a fresh oauth cookie (default 300)",
    )
    p.add_argument(
        "--poll",
        type=float,
        default=2.0,
        help="seconds between cookie polls",
    )
    p.add_argument(
        "--no-open",
        action="store_true",
        help="do not open the browser (you already have EmbeddedSetup open)",
    )
    p.add_argument(
        "--smoke-test",
        action="store_true",
        help="after success, try apkeep --list-versions on a free app",
    )
    args = p.parse_args(argv)

    try:
        email = _validate_email(args.email)
        timeout = _validate_exact_int(args.timeout, "--timeout", min_value=1, max_value=MAX_TIMEOUT_SECONDS)
        poll = _validate_timeout(args.poll, "--poll", max_timeout=MAX_POLL_SECONDS)
        if type(args.no_open) is not bool:
            raise ValueError("--no-open must be an exact bool")
        if type(args.smoke_test) is not bool:
            raise ValueError("--smoke-test must be an exact bool")
        embedded_url = validate_url(
            EMBEDDED_SETUP,
            allowed_schemes=("https",),
            allowed_hosts=ALLOWED_EMBEDDED_SETUP_HOSTS,
        )
    except ValueError as exc:
        p.error(_truncate_diagnostic(str(exc)))

    try:
        config_dir, play_env, apkeep_ini = _resolve_config_paths()
    except ValueError as exc:
        print("ERROR: invalid configuration path: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
        return 1

    try:
        baseline = read_oauth_cookie()
    except ValueError:
        baseline = None
    if baseline:
        print(
            "Chrome already has an oauth_token (will wait until it changes — stale cookies fail exchange).",
            flush=True,
        )

    if not args.no_open:
        print("Opening EmbeddedSetup in your default browser…", flush=True)
        webbrowser.open(embedded_url)

    print(
        "\nDo this in Chrome:\n"
        "  1. Sign in as %s if asked\n"
        "  2. Click **I agree** on Terms of Service\n"
        "  3. Ignore the forever spinner — that is normal\n"
        "  4. Leave this terminal running; it will pick up the new cookie\n"
        "  5. Approve any macOS Keychain prompt for Chrome cookies\n" % email,
        flush=True,
    )

    deadline = time.monotonic() + timeout
    oauth: str | None = None
    while time.monotonic() < deadline:
        try:
            cur = read_oauth_cookie()
        except Exception as exc:
            print("cookie read error (retrying): %s" % _truncate_diagnostic(str(exc)), flush=True)
            time.sleep(poll)
            continue
        # Need a cookie that differs from baseline (or any cookie if none before).
        if cur and cur != baseline:
            oauth = cur
            print("Fresh oauth_token cookie detected.", flush=True)
            break
        time.sleep(poll)
    else:
        print(
            "ERROR: timed out waiting for a new oauth_token cookie.\n"
            "Open DevTools → Application → Cookies → accounts.google.com → "
            "oauth_token, then re-run after a fresh I-agree click.",
            file=sys.stderr,
        )
        return 1

    print("Exchanging oauth → AAS via apkeep…", flush=True)
    try:
        aas = exchange_aas(email, oauth)
    except (RuntimeError, ValueError) as exc:
        print("ERROR: AAS exchange failed: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
        print(
            "Click I agree again (or restart EmbeddedSetup) for an unused oauth cookie.",
            file=sys.stderr,
        )
        return 1

    try:
        write_creds(email, aas)
    except (OSError, ValueError) as exc:
        print("ERROR: failed to write credentials: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
        return 1

    print(
        "Wrote %s and %s (AAS prefix %s… len %d)"
        % (_truncate_diagnostic(str(play_env)), _truncate_diagnostic(str(apkeep_ini)), aas[:12], len(aas)),
        flush=True,
    )

    # Clear one-time oauth scratch if present
    _unlink_scratch_files(config_dir, ("oauth_token.tmp", "aas_token.tmp"))

    if args.smoke_test:
        print("Smoke: apkeep --list-versions for a free app…", flush=True)
        apkeep = shutil.which("apkeep")
        if not apkeep:
            print("ERROR: apkeep not on PATH (brew install apkeep)", file=sys.stderr)
            return 1
        try:
            clean_apkeep = _validate_exact_str(apkeep, "apkeep", max_len=MAX_PATH_LEN)
            rc_smoke, smoke_out, smoke_err, smoke_truncated = _run_subprocess_bounded(
                [
                    clean_apkeep,
                    "-a",
                    "com.google.android.youtube",
                    "-d",
                    "google-play",
                    "-e",
                    email,
                    "-t",
                    aas,
                    "--list-versions",
                    "/tmp",  # apkeep's required OUTPUT arg; --list-versions writes nothing
                ],
                timeout=APKEEP_TIMEOUT_SECONDS,
                max_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
            )
            print("apkeep_rc=%s" % rc_smoke, flush=True)
            if smoke_truncated:
                print(
                    "NOTE: smoke test output exceeded %d bytes and was truncated." % MAX_SUBPROCESS_OUTPUT_BYTES,
                    flush=True,
                )
            if smoke_out:
                print(_truncate_diagnostic(smoke_out, 300), flush=True)
            if smoke_err:
                print(_truncate_diagnostic(smoke_err, 300), flush=True)
        except subprocess.TimeoutExpired:
            print("ERROR: smoke test apkeep timed out", file=sys.stderr)
            return 1
        except (OSError, ValueError) as exc:
            print("ERROR: smoke test failed: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
            return 1

    print(
        "Done. Source before Ansible/play downloads:\n"
        "  source ~/.config/stayturgid/play.env\n"
        "Then mark H1 ready in human/RESPONSES.md (do not paste the token).",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        raise SystemExit(130) from None
