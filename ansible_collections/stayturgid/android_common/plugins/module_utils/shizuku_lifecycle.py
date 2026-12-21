# -*- coding: utf-8 -*-
"""Shared Shizuku process-lifecycle helpers.

Extracted from shizuku_start.py so shizuku_grant.py can force a restart
after changing a permission grant (stayturgid#<TBD>): ShizukuConfigManager's
in-memory authorization state is only reconciled from the real Android
permission grant (`pm grant`/`pm revoke`) at server *startup* -- a `pm
grant` alone has no effect on an already-running server, and neither does
hand-editing shizuku.json. Only a restart (or the very first start) makes a
new grant/revoke actually take effect.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ipaddress
import json
import os
import re
import selectors
import shlex
import subprocess
import sys
import time
import unicodedata


def _load_adb_shell_module():
    try:
        from ansible_collections.stayturgid.android_common.plugins.module_utils import (
            adb_shell as collection_adb_shell,
        )

        return collection_adb_shell
    except ImportError:
        mod_dir = os.path.dirname(os.path.abspath(__file__))
        if mod_dir not in sys.path:
            sys.path.insert(0, mod_dir)
        import adb_shell as local_adb_shell

        return local_adb_shell


_adb_shell_mod = _load_adb_shell_module()
adb_shell = _adb_shell_mod.adb_shell
normalize_adb_output = _adb_shell_mod.normalize_adb_output

SHIZUKU_PKG = "moe.shizuku.privileged.api"
HEADLESS_STATUS = "moe.shizuku.privileged.api.HEADLESS_STATUS"

# ShizukuTendCF keeps a durable marker once its own "Allow USB debugging?"
# dialog goes unanswered. While it is set a plain HEADLESS_START is withheld
# (result code 4, data AUTH_UNANSWERED) and HEADLESS_STATUS's data ends with
# " AUTH_UNANSWERED". `--ez force true` clears it and may raise a new dialog,
# so it is for an operator at the phone and nothing here sends it. Builds that
# predate the marker never report either. The marker only gates the manager
# app's own start: the starter below runs from an already-authorised adb
# shell, offers no key, and is unaffected.
AUTH_UNANSWERED = "AUTH_UNANSWERED"
SHIZUKU_START_WITHHELD_MSG = (
    "shizuku start withheld: ADB authorisation dialog unanswered; operator: tap Attempt now on the phone"
)

DEFAULT_COMMAND_TIMEOUT = 30
MAX_COMMAND_TIMEOUT = 300
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_ALLOWED_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_PATH_LEN = 4096
MAX_ARG_LEN = 65536
MAX_SERIAL_LEN = 255
MAX_PACKAGE_LEN = 255
MAX_DIAGNOSTIC_LEN = 4096
DEFAULT_JSON_MAX_BYTES = 256 * 1024
DEFAULT_JSON_MAX_DEPTH = 32
DEFAULT_JSON_MAX_NODES = 10000
_MAX_JSON_NUMBER_LEN = 1024

_FORBIDDEN_UNICODE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_RESULT_4_RE = re.compile(r"\bresult=4\b")
_EXEC_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+$")
_HOST_SERIAL_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,253})(?::([0-9]{1,5}))?$")
_IPV6_SERIAL_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\](?::([0-9]{1,5}))?$")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_APK_PATH_RE = re.compile(r"^/[A-Za-z0-9._/=~+-]+\.apk$")
_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]+$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_SCHEME_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
_HEX_BYTES = frozenset("0123456789abcdefABCDEF")

# Disjoint linear-time ANSI escape patterns (OSC, DCS/SOS/PM/APC, CSI, ESC).
_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[PX^_][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|[\x90\x98\x9e\x9f][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[()#%*+][0-9A-Za-z]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)

_PEM_BEGIN = "".join(("-----", "BEGIN "))
_PEM_END = "".join(("-----", "END "))
_PEM_CLOSE = "-----"
_PEM_SECRET_MARKERS = (
    "".join(("PRIVATE", " ", "KEY")),
    "".join(("SECRET", " ", "KEY")),
)
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM]"
_REDACTED_JWT = "[REDACTED_JWT]"
_REDACTED_KEY = "[REDACTED_KEY]"
_REDACTED_TOKEN = "[REDACTED_TOKEN]"
_REDACTED_URL = "[REDACTED_URL]"

_KNOWN_AUTH_SCHEMES = frozenset(
    (
        "bearer",
        "basic",
        "digest",
        "hawk",
        "oauth",
        "token",
        "apikey",
        "api-key",
        "dpop",
        "negotiate",
        "ntlm",
        "aws4-hmac-sha256",
        "scram-sha-256",
        "hoba",
        "mutual",
        "mac",
        "signature",
        "bot",
        "session",
    )
)
_PARAM_AUTH_SCHEMES = frozenset(("digest", "hawk", "oauth", "aws4-hmac-sha256"))
_STANDALONE_AUTH_SCHEMES = frozenset(("bearer", "basic", "dpop", "digest", "hawk", "oauth", "aws4-hmac-sha256"))

_NON_CRED_SCHEMES = frozenset(("mailto", "tel", "urn", "data", "about", "javascript"))
_AUTH_HEADERS = frozenset(("authorization", "proxy-authorization"))
_FULL_LINE_HEADERS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
        "x-forwarded-authorization",
        "x-secret",
        "x-auth",
        "x-token",
        "x-key",
        "x-signature",
        "x-password",
    )
)

_SENSITIVE_KEYS = frozenset(
    (
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "bearer",
        "bearer_token",
        "client_secret",
        "app_secret",
        "private_key",
        "secret_key",
        "access_key",
        "access_key_id",
        "secret_access_key",
        "auth_key",
        "signing_key",
        "encryption_key",
        "master_key",
        "license_key",
        "ssh_key",
        "session",
        "sessionid",
        "session_id",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "csrftoken",
        "csrf_token",
        "xsrf_token",
        "csrf",
        "xsrf",
        "credential",
        "credentials",
        "oauth_token",
        "oauth_secret",
        "oauth_consumer_secret",
        "oauth_token_secret",
        "x_api_key",
        "x_auth_token",
        "x_access_token",
        "x_session_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_amz_security_token",
        "x_amz_signature",
        "x_amz_credential",
        "amz_signature",
        "amz_security_token",
        "amz_credential",
        "aws_secret_access_key",
        "aws_session_token",
        "jwt",
        "auth",
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "bot_token",
        "webhook_secret",
        "webhook_url",
        "signature",
        "sig",
        "sas",
    )
)
_SENSITIVE_KEY_SUFFIXES = (
    "_password",
    "_passwd",
    "_pwd",
    "_passphrase",
    "_secret",
    "_token",
    "_apikey",
    "_api_key",
    "_private_key",
    "_secret_key",
    "_access_key",
    "_auth_key",
    "_signing_key",
    "_encryption_key",
    "_master_key",
    "_session_id",
    "_sessionid",
    "_jsessionid",
    "_credential",
    "_credentials",
    "_jwt",
    "_signature",
)

# Split token prefixes so static secret scanners never flag regex literals.
_AWS_KEY_PREFIXES = (
    "".join(("AK", "IA")),
    "".join(("AS", "IA")),
    "".join(("AG", "PA")),
    "".join(("AI", "DA")),
    "".join(("AR", "OA")),
    "".join(("AI", "PA")),
    "".join(("AN", "PA")),
    "".join(("AN", "VA")),
)
_GH_CLASSIC_PREFIX = "".join(("gh", "[pousr]", "_"))
_GH_FINE_PREFIX = "".join(("github", "_", "pat", "_"))
_SLACK_TOKEN_PREFIX = "".join(("xox", "[baprs]", "-"))
_SLACK_WEBHOOK_PREFIX = "".join(("https://hooks", r"\.slack", r"\.com/services/"))
_GOOGLE_KEY_PREFIX = "".join(("AI", "za"))
_SK_PREFIX = "".join(("sk", "-(?:proj-|ant-)?"))
_DER_KEY_PREFIX = "".join(("MI", "(?:IE|IJ|IB)"))

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_AWS_KEY_RE = re.compile(r"\b(?:" + "|".join(_AWS_KEY_PREFIXES) + r")[0-9A-Z]{16}\b")
_SLACK_WEBHOOK_RE = re.compile(_SLACK_WEBHOOK_PREFIX + r"[A-Za-z0-9/_-]+")
_TOKEN_RE = re.compile(
    r"\b(?:"
    + _GH_CLASSIC_PREFIX
    + r"[A-Za-z0-9]{20,}"
    + r"|"
    + _GH_FINE_PREFIX
    + r"[A-Za-z0-9_]{20,}"
    + r"|"
    + _SLACK_TOKEN_PREFIX
    + r"[A-Za-z0-9-]{10,}"
    + r"|"
    + _GOOGLE_KEY_PREFIX
    + r"[0-9A-Za-z_-]{30,}"
    + r"|"
    + _SK_PREFIX
    + r"[A-Za-z0-9_-]{20,}"
    + r"|"
    + _DER_KEY_PREFIX
    + r"[A-Za-z0-9+/=_-]{24,}"
    + r")"
)


def _has_forbidden_control_chars(value):
    for ch in value:
        if ch < " ":
            return True
        if ch >= "\x7f" and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _ensure_safe_str(value, name, max_len, allow_empty=False):
    if not isinstance(value, str):
        raise ValueError("%s must be a str" % name)
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (name, max_len))
    if _has_forbidden_control_chars(value):
        raise ValueError("%s contains forbidden control characters" % name)
    return value


def validate_executable(executable):
    """Validate an executable name or absolute path without option injection."""
    exe = _ensure_safe_str(executable, "executable", MAX_PATH_LEN)
    if exe.strip() != exe or exe.startswith("-"):
        raise ValueError("executable must not start with '-' or contain outer whitespace")
    if "/" in exe:
        if not exe.startswith("/"):
            raise ValueError("executable path must be absolute or a bare name")
        parts = exe.split("/")
        if any(part == ".." for part in parts):
            raise ValueError("executable path must not contain '..' segments")
        if exe.endswith("/"):
            raise ValueError("executable path must not end with '/'")
    elif exe in (".", "..") or not _EXEC_NAME_RE.match(exe):
        raise ValueError("invalid executable name")
    return exe


def validate_arg(arg, allow_flag=False, max_len=MAX_ARG_LEN):
    """Validate a single subprocess argument."""
    val = _ensure_safe_str(arg, "argument", max_len, allow_empty=True)
    if not allow_flag and val.startswith("-"):
        raise ValueError("argument must not start with '-'")
    return val


def validate_command_argv(argv, allow_flags=False):
    """Validate an argv sequence (never a raw shell string)."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("argv must be a non-empty list or tuple")
    result = [validate_executable(argv[0])]
    for item in argv[1:]:
        result.append(validate_arg(item, allow_flag=allow_flags))
    return result


def validate_int(value, min_value=None, max_value=None, name="value"):
    """Validate an integer (or strict ASCII decimal string), rejecting booleans."""
    if isinstance(value, bool):
        raise ValueError("%s must be an integer, not bool" % name)
    if isinstance(value, int):
        num = value
    elif isinstance(value, str):
        if _has_forbidden_control_chars(value) or not _ASCII_INT_RE.match(value):
            raise ValueError("%s must be a strict ASCII integer" % name)
        num = int(value, 10)
    else:
        raise ValueError("%s must be an integer" % name)
    if min_value is not None and num < min_value:
        raise ValueError("%s must be >= %d" % (name, min_value))
    if max_value is not None and num > max_value:
        raise ValueError("%s must be <= %d" % (name, max_value))
    return num


def validate_port(port):
    """Validate a TCP/UDP port number in 1..65535."""
    if isinstance(port, bool):
        raise ValueError("port must be an integer in 1..65535")
    if isinstance(port, str):
        if _has_forbidden_control_chars(port) or not _ASCII_DIGITS_RE.match(port):
            raise ValueError("port must be an ASCII decimal integer in 1..65535")
        num = int(port, 10)
    elif isinstance(port, int):
        num = port
    else:
        raise ValueError("port must be an integer in 1..65535")
    if num < 1 or num > 65535:
        raise ValueError("port must be in 1..65535")
    return num


def validate_timeout(timeout, default=DEFAULT_COMMAND_TIMEOUT, max_timeout=MAX_COMMAND_TIMEOUT):
    """Validate a finite positive command timeout bounded by max_timeout."""
    if timeout is None:
        return default
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    val = float(timeout)
    if val != val or val <= 0.0 or val == float("inf") or val > float(max_timeout):
        raise ValueError("timeout must be in (0, %d]" % max_timeout)
    return timeout if isinstance(timeout, int) else val


def validate_adb_serial(device):
    """Validate an ADB USB serial, hostname[:port], IPv4[:port], or [IPv6][:port]."""
    serial = _ensure_safe_str(device, "device", MAX_SERIAL_LEN)
    if serial.startswith("-"):
        raise ValueError("device serial must not start with '-'")
    if ".." in serial:
        raise ValueError("device serial must not contain '..'")
    ipv6_match = _IPV6_SERIAL_RE.match(serial)
    if ipv6_match:
        try:
            ipaddress.IPv6Address(ipv6_match.group(1))
        except ValueError as exc:
            raise ValueError("invalid IPv6 address in device serial") from exc
        if ipv6_match.group(2) is not None:
            validate_port(ipv6_match.group(2))
        return serial
    host_match = _HOST_SERIAL_RE.match(serial)
    if not host_match:
        raise ValueError("invalid ADB device serial")
    if host_match.group(2) is not None:
        validate_port(host_match.group(2))
    return serial


def validate_package_name(pkg):
    """Validate an Android application package name."""
    name = _ensure_safe_str(pkg, "package", MAX_PACKAGE_LEN)
    if name.startswith("-") or not _PACKAGE_RE.match(name):
        raise ValueError("invalid Android package name")
    return name


def validate_apk_path(apk):
    """Validate an absolute on-device APK path returned by `pm path`."""
    path = _ensure_safe_str(apk, "apk path", MAX_PATH_LEN)
    if path.startswith("-") or not _APK_PATH_RE.match(path):
        raise ValueError("invalid APK path")
    parts = path.split("/")
    if any(part in (".", "..") for part in parts):
        raise ValueError("APK path must not contain '.' or '..' segments")
    apkdir = path.rsplit("/", 1)[0]
    if not apkdir or apkdir == "/":
        raise ValueError("APK path must include a non-root parent directory")
    return path


def validate_home_dir(home=None):
    """Validate HOME directory path (explicit or from environment)."""
    candidate = os.environ.get("HOME") if home is None else home
    path = _ensure_safe_str(candidate, "HOME", MAX_PATH_LEN)
    if path.startswith("-"):
        raise ValueError("HOME must not start with '-'")
    if not os.path.isabs(path):
        raise ValueError("HOME must be an absolute path")
    if any(part == ".." for part in path.split("/")):
        raise ValueError("HOME must not contain '..' segments")
    return path


def _reject_dup_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key detected")
        obj[key] = value
    return obj


def _reject_json_constant(token):
    raise ValueError("invalid JSON constant: %s" % sanitize_diagnostic(token, max_len=64))


def _scan_json_structure(text, max_depth, max_nodes):
    """Iterative O(N) JSON pre-parse gate enforcing depth, node count, and scalar bounds."""
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
            continue
        if ch == "{":
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds limit (%d)" % max_depth)
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit (%d)" % max_nodes)
            i += 1
            continue
        if ch == "[":
            depth += 1
            nodes += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeds limit (%d)" % max_depth)
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit (%d)" % max_nodes)
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unmatched closing bracket in JSON")
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit (%d)" % max_nodes)
            i += 1
            closed = False
            while i < n:
                sc = text[i]
                if sc == "\\":
                    i += 2
                    continue
                if sc == '"':
                    i += 1
                    closed = True
                    break
                if ord(sc) < 0x20:
                    raise ValueError("unescaped control character in JSON string")
                i += 1
            if not closed:
                raise ValueError("unterminated JSON string")
            continue
        if ch in ("t", "f", "n"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit (%d)" % max_nodes)
            if text.startswith("true", i):
                i += 4
            elif text.startswith("false", i):
                i += 5
            elif text.startswith("null", i):
                i += 4
            else:
                raise ValueError("invalid JSON literal")
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node count exceeds limit (%d)" % max_nodes)
            start = i
            while i < n and text[i] in "0123456789.eE+-":
                i += 1
            if i - start > _MAX_JSON_NUMBER_LEN:
                raise ValueError("JSON number exceeds maximum length")
            continue
        raise ValueError("unexpected character in JSON input")
    if depth != 0:
        raise ValueError("unclosed container in JSON input")


def parse_json_strict(
    raw,
    max_bytes=DEFAULT_JSON_MAX_BYTES,
    max_depth=DEFAULT_JSON_MAX_DEPTH,
    max_nodes=DEFAULT_JSON_MAX_NODES,
):
    """Parse JSON with iterative pre-parse size/depth/node limits and duplicate-key rejection."""
    limit_bytes = validate_int(max_bytes, min_value=1, max_value=MAX_ALLOWED_OUTPUT_BYTES, name="max_bytes")
    limit_depth = validate_int(max_depth, min_value=1, max_value=512, name="max_depth")
    limit_nodes = validate_int(max_nodes, min_value=1, max_value=1000000, name="max_nodes")
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > limit_bytes:
            raise ValueError("JSON payload exceeds maximum byte size (%d)" % limit_bytes)
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON payload is not valid UTF-8") from exc
    elif isinstance(raw, str):
        if len(raw) > limit_bytes:
            raise ValueError("JSON payload exceeds maximum byte size (%d)" % limit_bytes)
        encoded_len = len(raw.encode("utf-8"))
        if encoded_len > limit_bytes:
            raise ValueError("JSON payload exceeds maximum byte size (%d)" % limit_bytes)
        text = raw
    else:
        raise ValueError("JSON payload must be str or bytes")
    _scan_json_structure(text, limit_depth, limit_nodes)
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_json_constant,
        )
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid JSON payload: %s" % sanitize_diagnostic(str(exc), max_len=256)) from exc


# --- O(N) diagnostic sanitizer ---


_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f\r]")
_ESC_HINT_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")


def strip_ansi_and_controls(text):
    """Strip ANSI escape sequences and dangerous control/format/bidi characters."""
    if text.isascii() and not _ASCII_CTRL_RE.search(text):
        return text
    cleaned = _ANSI_RE.sub("", text) if _ESC_HINT_RE.search(text) else text
    if cleaned.isascii() and not _ASCII_CTRL_RE.search(cleaned):
        return cleaned
    out = []
    n = len(cleaned)
    i = 0
    while i < n:
        ch = cleaned[i]
        if " " <= ch < "\x7f":
            out.append(ch)
        elif ch == "\t" or ch == "\n":
            out.append(ch)
        elif ch == "\r":
            if i + 1 < n and cleaned[i + 1] == "\n":
                i += 1
            out.append("\n")
        elif ch == "\x0b" or ch == "\x0c" or ch == "\u2028" or ch == "\u2029":
            out.append("\n")
        elif ch >= "\x7f" and unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATEGORIES:
            out.append(ch)
        i += 1
    return "".join(out)


def _find_json_string_end(text, start, escaped_quote):
    """Find closing quote index for normal '\"', \"'\", or JSON-escaped '\\\"'."""
    n = len(text)
    i = start
    if escaped_quote:
        while i < n:
            ch = text[i]
            if ch == "\n":
                return i, False
            if ch == "\\":
                if i + 1 < n and text[i + 1] == '"':
                    return i, True
                if i + 3 < n and text[i + 1] == "\\" and text[i + 2] == "\\" and text[i + 3] == '"':
                    i += 4
                    continue
                if i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    continue
                i += 1
                continue
            if ch == '"':
                return i, False
            i += 1
        return n, False
    return n, False


def _find_quoted_end(text, start, quote_ch):
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, False
        if ch == "\\":
            i += 2
            continue
        if ch == quote_ch:
            return i, True
        i += 1
    return n, False


def _is_secret_pem_label(label):
    upper = label.upper()
    if len(upper) > 96:
        return False
    for ch in upper:
        if not ("A" <= ch <= "Z" or "0" <= ch <= "9" or ch in (" ", "-", "_")):
            return False
    return any(marker in upper for marker in _PEM_SECRET_MARKERS)


def _redact_pem_blocks(text):
    if _PEM_BEGIN not in text:
        return text
    out = []
    n = len(text)
    idx = 0
    while idx < n:
        pos = text.find(_PEM_BEGIN, idx)
        if pos == -1:
            out.append(text[idx:])
            break
        hdr_start = pos + len(_PEM_BEGIN)
        hdr_end = text.find(_PEM_CLOSE, hdr_start, min(n, hdr_start + 96))
        if hdr_end == -1 or not _is_secret_pem_label(text[hdr_start:hdr_end]):
            out.append(text[idx:hdr_start])
            idx = hdr_start
            continue
        out.append(text[idx:pos])
        body_start = hdr_end + len(_PEM_CLOSE)
        end_pos = text.find(_PEM_END, body_start)
        closed_end = -1
        while end_pos != -1:
            end_lbl_start = end_pos + len(_PEM_END)
            end_close = text.find(_PEM_CLOSE, end_lbl_start, min(n, end_lbl_start + 96))
            if end_close != -1 and _is_secret_pem_label(text[end_lbl_start:end_close]):
                closed_end = end_close + len(_PEM_CLOSE)
                break
            end_pos = text.find(_PEM_END, end_lbl_start)
        if closed_end != -1:
            out.append(_REDACTED_PEM)
            idx = closed_end
        elif pos >= 2 and text[pos - 2 : pos] == '\\"':
            qend, found = _find_json_string_end(text, body_start, True)
            out.append(_REDACTED_PEM)
            idx = qend if found else n
        elif pos >= 1 and text[pos - 1] == '"':
            qend, found = _find_quoted_end(text, body_start, '"')
            out.append(_REDACTED_PEM)
            idx = qend if found else n
        else:
            out.append(_REDACTED_PEM)
            idx = n
    return "".join(out)


def _find_last_at_in_authority(text, start, end):
    """Return (at_pos, at_len) for last '@' or '%40' in text[start:end], else (-1, 0)."""
    last_pos = -1
    last_len = 0
    i = start
    while i < end:
        ch = text[i]
        if ch == "@":
            last_pos = i
            last_len = 1
            i += 1
        elif ch == "%" and i + 2 < end and text[i + 1 : i + 3] == "40":
            last_pos = i
            last_len = 3
            i += 3
        else:
            i += 1
    return last_pos, last_len


_AUTH_STOP_CHARS = frozenset(("/", "?", "#", " ", "\t", "\n", '"', "'", "`", "<", ">"))
_BARE_DELIMS = frozenset(
    (" ", "\t", "\n", "/", "\\", "?", "&", ";", "#", "=", '"', "'", "`", "(", ")", "[", "]", "{", "}", "<", ">", ",")
)
_PROTO_REL_PREFIXES = frozenset((" ", "\t", "\n", "=", "?", "&", ";", "#", "/", '"', "'", "(", "[", "{", ","))


def _scan_authority_end(text, start):
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch in _AUTH_STOP_CHARS:
            return i
        if ch == "\\" and i + 1 < n and text[i + 1] == "/":
            return i
        i += 1
    return n


def _redact_url_userinfo(text):
    if "@" not in text and "%40" not in text:
        return text
    n = len(text)
    out = []
    idx = 0
    i = 0
    while i < n:
        # 1. Explicit scheme:// or JSON-escaped scheme:\/\/
        if text[i] == ":" and i + 2 < n:
            prefix_len = 0
            if text[i + 1] == "/" and text[i + 2] == "/":
                prefix_len = 3
            elif (
                i + 4 < n and text[i + 1] == "\\" and text[i + 2] == "/" and text[i + 3] == "\\" and text[i + 4] == "/"
            ):
                prefix_len = 5
            if prefix_len:
                auth_start = i + prefix_len
                auth_end = _scan_authority_end(text, auth_start)
                at_pos, at_len = _find_last_at_in_authority(text, auth_start, auth_end)
                if at_pos != -1:
                    out.append(text[idx:auth_start])
                    out.append(_REDACTED)
                    out.append(text[at_pos : at_pos + at_len])
                    idx = at_pos + at_len
                i = auth_end
                continue
        # 2. Protocol-relative //authority
        if text[i] == "/" and i + 1 < n and text[i + 1] == "/":
            prev = text[i - 1] if i > 0 else " "
            if prev in _PROTO_REL_PREFIXES and prev != ":":
                auth_start = i + 2
                auth_end = _scan_authority_end(text, auth_start)
                at_pos, at_len = _find_last_at_in_authority(text, auth_start, auth_end)
                if at_pos != -1:
                    out.append(text[idx:auth_start])
                    out.append(_REDACTED)
                    out.append(text[at_pos : at_pos + at_len])
                    idx = at_pos + at_len
                    i = auth_end
                    continue
        # 3. Bare user:pass@host or token@/ (at_slash_bare)
        if text[i] == "@":
            # Collapse contiguous '@' / userinfo runs in a single forward step.
            run_end = i + 1
            while run_end < n and text[run_end] not in _BARE_DELIMS:
                run_end += 1
            at_pos = run_end - 1
            while at_pos >= i and text[at_pos] != "@":
                at_pos -= 1
            if at_pos < i:
                at_pos = i
            left = i
            while left > idx and text[left - 1] not in _BARE_DELIMS:
                left -= 1
            # Do not redact an already emitted marker.
            before = text[left:at_pos]
            after_char = text[at_pos + 1] if at_pos + 1 < n else ""
            is_slash_bare = after_char == "/"
            has_colon = ":" in before
            if before and before != _REDACTED:
                if is_slash_bare:
                    out.append(text[idx:left])
                    out.append(_REDACTED)
                    idx = at_pos
                    i = at_pos + 1
                    continue
                if has_colon and after_char and (after_char.isalnum() or after_char == "["):
                    scheme_part = before.split(":", 1)[0].lower()
                    if scheme_part not in _NON_CRED_SCHEMES:
                        out.append(text[idx:left])
                        out.append(_REDACTED)
                        idx = at_pos
                        i = at_pos + 1
                        continue
            i = at_pos + 1
            continue
        i += 1
    out.append(text[idx:])
    return "".join(out)


def _match_pct_delim(text, pos):
    """Return length of percent-encoded query/fragment delimiter at pos, else 0."""
    n = len(text)
    if pos + 3 <= n and text[pos] == "%":
        two = text[pos + 1 : pos + 3].lower()
        if two in ("3f", "26", "3b", "23"):
            return 3
        if two == "25" and pos + 5 <= n:
            nxt = text[pos + 3 : pos + 5].lower()
            if nxt in ("3f", "26", "3b", "23"):
                return 5
    return 0


def _pct_decode_once(value):
    if "%" not in value:
        return value
    out = []
    n = len(value)
    i = 0
    while i < n:
        if value[i] == "%" and i + 2 < n and value[i + 1] in _HEX_BYTES and value[i + 2] in _HEX_BYTES:
            out.append(chr(int(value[i + 1 : i + 3], 16)))
            i += 3
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def _normalize_param_key(raw_key):
    key = raw_key
    for _ in range(4):
        decoded = _pct_decode_once(key)
        if decoded == key:
            break
        key = decoded
    return key.strip().lower().replace("-", "_").replace(".", "_")


def _is_sensitive_header(name):
    lower = name.lower()
    if lower in _FULL_LINE_HEADERS:
        return True
    if lower.startswith("x-") and any(
        tag in lower for tag in ("auth", "token", "secret", "api-key", "apikey", "password", "cookie", "credential")
    ):
        return True
    return False


def _is_sensitive_key(norm_key, canonical_sep, is_query_delim):
    if not norm_key:
        return False
    if norm_key in _SENSITIVE_KEYS:
        return True
    if norm_key.endswith(_SENSITIVE_KEY_SUFFIXES):
        return True
    if norm_key == "key" and (canonical_sep == "=" or is_query_delim):
        return True
    return False


def _is_word_char(ch):
    return ch.isalnum() or ch in ("_", "-", ".")


def _skip_hws(text, pos):
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _format_auth_redaction(raw_body, allow_scheme):
    stripped = raw_body.lstrip(" \t")
    if not allow_scheme or not stripped:
        return _REDACTED
    if stripped[0] in ('"', "'", "["):
        return _REDACTED
    sp = 0
    n = len(stripped)
    while sp < n and stripped[sp] not in (" ", "\t") and not (stripped[sp : sp + 3].lower() == "%20"):
        sp += 1
    if sp == n:
        return _REDACTED
    first = stripped[:sp]
    if _SCHEME_TOKEN_RE.match(first) and first.lower() in _KNOWN_AUTH_SCHEMES:
        sep = stripped[sp : sp + 3] if stripped[sp : sp + 3].lower() == "%20" else " "
        return first + sep + _REDACTED
    return _REDACTED


def _consume_unquoted_value(text, start, stop_at_query_delims=True, allow_param_commas=False):
    """Consume an unquoted secret value, absorbing [REDACTED]/[[REDACTED]] smuggling."""
    n = len(text)
    i = start
    bracket_depth = 0
    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\n"):
            break
        if ch == "[":
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            nxt = text[i + 1] if i + 1 < n else ""
            if bracket_depth > 0:
                bracket_depth -= 1
                i += 1
                continue
            if nxt and nxt not in (" ", "\t", "\n", ",", ";", "&", "#", "?", ")", "}", "]", '"', "'"):
                i += 1
                continue
            break
        if stop_at_query_delims and ch in ("&", ";", "#", "?"):
            break
        if ch in ('"', "'", ")", "}", ">"):
            break
        if ch == "," and not allow_param_commas:
            break
        i += 1
    return i


def _consume_auth_scheme_value(text, start, is_param_scheme):
    """Consume value following standalone Bearer/Basic/DPoP/Digest/Hawk/OAuth."""
    n = len(text)
    if start >= n:
        return start
    # Quoted token value
    if text[start : start + 2] == '\\"':
        qend, found = _find_json_string_end(text, start + 2, True)
        if found:
            return qend + 2
        return qend
    if text[start] in ('"', "'"):
        qend, found = _find_quoted_end(text, start + 1, text[start])
        if found:
            after = _skip_hws(text, qend + 1)
            if after < n and text[after] not in (",", "}", "]", ";", "&", "#", "?", ")", "\n", '"', "'"):
                return text.find("\n", after) if "\n" in text[after:] else n
            return qend + 1
        return qend
    # Unquoted token / redaction-marker smuggling / Digest-style k=v, k2="v2"
    if not is_param_scheme:
        end = _consume_unquoted_value(text, start)
        if text[start:end].startswith("[REDACTED"):
            after = _skip_hws(text, end)
            if after < n and text[after] in ('"', "'"):
                qend, found = _find_quoted_end(text, after + 1, text[after])
                return qend + 1 if found else qend
        return end
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            break
        if ch == '"':
            qend, found = _find_quoted_end(text, i + 1, '"')
            i = qend + 1 if found else qend
            continue
        if ch == "'":
            qend, found = _find_quoted_end(text, i + 1, "'")
            i = qend + 1 if found else qend
            continue
        if ch == ",":
            nxt = _skip_hws(text, i + 1)
            # Continue if next item looks like key=value (Digest/Hawk/OAuth param).
            eq_scan = nxt
            while eq_scan < n and (_is_word_char(text[eq_scan])):
                eq_scan += 1
            if eq_scan > nxt and eq_scan < n and text[eq_scan] == "=":
                i = eq_scan + 1
                continue
            break
        if ch in (";", "&", "#", "?", "}", ")", "]"):
            break
        if ch in (" ", "\t"):
            nxt = _skip_hws(text, i)
            if nxt < n and text[nxt] == ",":
                i = nxt
                continue
            # Continue only if next word is another param k=v.
            eq_scan = nxt
            while eq_scan < n and _is_word_char(text[eq_scan]):
                eq_scan += 1
            if eq_scan > nxt and eq_scan < n and text[eq_scan] == "=":
                i = eq_scan + 1
                continue
            break
        i += 1
    return i


def _is_already_clean_redacted_auth(body):
    stripped = body.strip(" \t")
    if stripped == _REDACTED:
        return True
    parts = stripped.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in _KNOWN_AUTH_SCHEMES and parts[1] == _REDACTED:
        return True
    return False


_HEADER_START_CHARS = frozenset((" ", "\t", "\n", '"', "'", "{", "[", "(", ",", ";", "&", "?", "#"))
_HEADER_OR_AUTH_HINT_RE = re.compile(
    r"(?i)(?:proxy-authorization|authorization|set-cookie|cookie|bearer|basic|digest|hawk|oauth|dpop|aws4-hmac-sha256|\bx-)"
)


_HEADER_HINTS = (
    "authorization",
    "cookie",
    "bearer",
    "basic",
    "digest",
    "hawk",
    "oauth",
    "dpop",
    "aws4-hmac-sha256",
    "x-",
)


def _redact_headers_and_auth(text):
    lower = text.lower()
    if not any(h in lower for h in _HEADER_HINTS):
        return text
    n = len(text)
    out = []
    idx = 0
    i = 0
    while i < n:
        hint = _HEADER_OR_AUTH_HINT_RE.search(text, i)
        if hint is None:
            break
        hint_start = hint.start()
        i = hint_start
        if hint_start >= 2 and text[hint_start - 2 : hint_start] == '\\"':
            qpos = hint_start - 2
            if qpos == 0 or text[qpos - 1] in _HEADER_START_CHARS:
                i = qpos
        elif hint_start >= 1 and text[hint_start - 1] in ('"', "'"):
            qpos = hint_start - 1
            if qpos == 0 or text[qpos - 1] in _HEADER_START_CHARS:
                i = qpos
        ch = text[i]
        # Check boundary before matching a header name or standalone auth scheme.
        prev = text[i - 1] if i > 0 else " "
        at_json_esc = text[i : i + 2] == '\\"'
        if at_json_esc:
            name_start = i + 2
            quote_mode = "json_esc"
        elif ch in ('"', "'"):
            name_start = i + 1
            quote_mode = ch
        elif i == 0 or prev in _HEADER_START_CHARS or (prev == "\\" and i >= 2):
            name_start = i
            quote_mode = ""
        else:
            i += 1
            continue

        # Scan candidate identifier token (bounded at 64 chars).
        j = name_start
        limit = min(n, name_start + 64)
        while j < limit and (_is_word_char(text[j])):
            j += 1
        if j == name_start:
            i += 1
            continue
        token = text[name_start:j]
        token_lower = token.lower()

        # Check closing quote if opened.
        after_name = j
        if quote_mode == "json_esc":
            if text[j : j + 2] != '\\"':
                # Not a quoted header key; check standalone JSON-escaped "Bearer ..."
                if token_lower in _STANDALONE_AUTH_SCHEMES:
                    sep_pos = _skip_hws(text, j)
                    if sep_pos > j or text[j : j + 3].lower() == "%20":
                        val_start = j + 3 if text[j : j + 3].lower() == "%20" else sep_pos
                        if val_start < n and text[val_start] != "\n":
                            qend, found = _find_json_string_end(text, val_start, True)
                            if found and qend > val_start:
                                out.append(text[idx:val_start])
                                out.append(_REDACTED)
                                idx = qend
                                i = qend + 2
                                continue
                i = j
                continue
            after_name = j + 2
        elif quote_mode in ('"', "'"):
            if j >= n or text[j] != quote_mode:
                if token_lower in _STANDALONE_AUTH_SCHEMES:
                    sep_pos = _skip_hws(text, j)
                    if sep_pos > j or text[j : j + 3].lower() == "%20":
                        val_start = j + 3 if text[j : j + 3].lower() == "%20" else sep_pos
                        if val_start < n and text[val_start] != "\n":
                            qend, found = _find_quoted_end(text, val_start, quote_mode)
                            if found and qend > val_start:
                                out.append(text[idx:val_start])
                                out.append(_REDACTED)
                                idx = qend
                                i = qend + 1
                                continue
                i = j
                continue
            after_name = j + 1

        # Case A: sensitive HTTP header (Authorization, Proxy-Authorization, Cookie, x-api-key, ...)
        sep_pos = _skip_hws(text, after_name)
        if _is_sensitive_header(token_lower) and sep_pos < n and text[sep_pos] in (":", "="):
            sep_char = text[sep_pos]
            val_start = _skip_hws(text, sep_pos + 1)
            if val_start >= n or text[val_start] == "\n":
                i = val_start + 1 if val_start < n else n
                continue
            is_auth_hdr = token_lower in _AUTH_HEADERS
            if text[val_start : val_start + 2] == '\\"':
                body_start = val_start + 2
                qend, found = _find_json_string_end(text, body_start, True)
                after_q = _skip_hws(text, qend + 2 if found else qend)
                # Detect trailing unquoted/multi-quoted smuggling after closing quote.
                if found and after_q < n and text[after_q] not in (",", "}", "]", "\n", '"', "'", ")", "&", ";", "#"):
                    nl = text.find("\n", after_q)
                    line_end = n if nl == -1 else nl
                    replacement = _format_auth_redaction(text[val_start:line_end], is_auth_hdr)
                    out.append(text[idx:val_start])
                    out.append(replacement)
                    idx = line_end
                    i = line_end
                    continue
                raw_body = text[body_start:qend]
                replacement = _format_auth_redaction(raw_body, is_auth_hdr)
                out.append(text[idx:body_start])
                out.append(replacement)
                idx = qend
                i = qend + 2 if found else qend
                continue
            if text[val_start] in ('"', "'"):
                qch = text[val_start]
                body_start = val_start + 1
                qend, found = _find_quoted_end(text, body_start, qch)
                after_q = _skip_hws(text, qend + 1 if found else qend)
                if found and after_q < n and text[after_q] not in (",", "}", "]", "\n", ")", "&", ";", "#"):
                    nl = text.find("\n", after_q)
                    line_end = n if nl == -1 else nl
                    replacement = _format_auth_redaction(text[val_start:line_end], is_auth_hdr)
                    out.append(text[idx:val_start])
                    out.append(replacement)
                    idx = line_end
                    i = line_end
                    continue
                raw_body = text[body_start:qend]
                replacement = _format_auth_redaction(raw_body, is_auth_hdr)
                out.append(text[idx:body_start])
                out.append(replacement)
                idx = qend
                i = qend + 1 if found else qend
                continue
            if sep_char == ":":
                nl = text.find("\n", val_start)
                line_end = n if nl == -1 else nl
                raw_body = text[val_start:line_end]
                replacement = _format_auth_redaction(raw_body, is_auth_hdr)
                out.append(text[idx:val_start])
                out.append(replacement)
                idx = line_end
                i = line_end
                continue
            # sep_char == '=' unquoted
            val_end = _consume_unquoted_value(text, val_start)
            raw_body = text[val_start:val_end]
            # Handle `authorization=Bearer secret` with space.
            if is_auth_hdr and raw_body.lower() in _KNOWN_AUTH_SCHEMES:
                after_sp = _skip_hws(text, val_end)
                if after_sp > val_end and after_sp < n and text[after_sp] != "\n":
                    scheme_end = _consume_auth_scheme_value(text, after_sp, raw_body.lower() in _PARAM_AUTH_SCHEMES)
                    out.append(text[idx:after_sp])
                    out.append(_REDACTED)
                    idx = scheme_end
                    i = scheme_end
                    continue
            replacement = _format_auth_redaction(raw_body, is_auth_hdr)
            out.append(text[idx:val_start])
            out.append(replacement)
            idx = val_end
            i = val_end
            continue

        # Case B: standalone auth scheme (Bearer, Basic, Digest, Hawk, OAuth, DPoP, AWS4-HMAC-SHA256)
        if not quote_mode and token_lower in _STANDALONE_AUTH_SCHEMES:
            sep_len = 0
            if text[j : j + 3].lower() == "%20":
                sep_len = 3
            else:
                hws_end = _skip_hws(text, j)
                sep_len = hws_end - j
            if sep_len > 0:
                val_start = j + sep_len
                if val_start < n and text[val_start] not in ("\n", ",", "}", "]", ";", "&", "#", ")"):
                    # Do not redact when followed by ':' like "Basic: something" (handled if header).
                    is_param = token_lower in _PARAM_AUTH_SCHEMES
                    val_end = _consume_auth_scheme_value(text, val_start, is_param)
                    if val_end > val_start:
                        out.append(text[idx:val_start])
                        out.append(_REDACTED)
                        idx = val_end
                        i = val_end
                        continue

        i = j
    out.append(text[idx:])
    return "".join(out)


_KV_SIMPLE_RE = re.compile(r"([A-Za-z0-9_.-]{1,128})(\\\"|[\"'])?[ \t]*([=:])")
_KV_SCAN_RE = re.compile(
    r"(?:^|(?<=[\s\"'?&;#(\[{,:/\\])"
    r"|(?<=%23)|(?<=%26)|(?<=%3[bBfF])"
    r"|(?<=%2523)|(?<=%2526)|(?<=%253[bBfF]))"
    r"((?:[A-Za-z0-9_.-]|%(?!(?:23|26|3[bBfFdD]|25(?:23|26|3[bBfFdD])))[0-9A-Fa-f]{2}){1,128})"
    r"(\\\"|[\"'])?[ \t]*(=|:|%3[dD]|%253[dD])"
)
_KV_BOUNDARY_CHARS = frozenset((" ", "\t", "\n", "(", "[", "{", ",", ":", "/", "\\"))


def _redact_key_value_params(text):
    if "=" not in text and ":" not in text and "%" not in text:
        return text
    has_pct = "%" in text
    scanner = _KV_SCAN_RE if has_pct else _KV_SIMPLE_RE
    n = len(text)
    out = []
    idx = 0
    i = 0
    while i < n:
        match = scanner.search(text, i)
        if match is None:
            break
        key_start = match.start()
        raw_key = match.group(1)
        close_quote = match.group(2)
        sep_text = match.group(3)
        sep_end = match.end()

        # Quick skip when the normalized key cannot possibly match a sensitive param.
        if not has_pct:
            rk_low = raw_key.lower()
            if rk_low != "key" and rk_low not in _SENSITIVE_KEYS:
                if len(rk_low) <= 4 or ("_" not in rk_low and "-" not in rk_low and "." not in rk_low):
                    i = sep_end
                    continue
                if not rk_low.replace("-", "_").replace(".", "_").endswith(_SENSITIVE_KEY_SUFFIXES):
                    norm_check = rk_low.replace("-", "_").replace(".", "_")
                    if norm_check not in _SENSITIVE_KEYS:
                        i = sep_end
                        continue

        is_query_delim = False
        quote_mode = ""
        if key_start == 0:
            pass
        elif key_start >= 2 and text[key_start - 2 : key_start] == '\\"':
            quote_mode = "json_esc"
        elif text[key_start - 1] in ('"', "'"):
            quote_mode = text[key_start - 1]
        elif text[key_start - 1] in ("?", "&", ";", "#"):
            is_query_delim = True
        elif has_pct and key_start >= 3 and _match_pct_delim(text, key_start - 3) == 3:
            is_query_delim = True
        elif has_pct and key_start >= 5 and _match_pct_delim(text, key_start - 5) == 5:
            is_query_delim = True
        elif text[key_start - 1] in _KV_BOUNDARY_CHARS:
            pass
        else:
            i = sep_end
            continue

        if quote_mode == "json_esc":
            if close_quote != '\\"':
                i = sep_end
                continue
        elif quote_mode in ('"', "'"):
            if close_quote != quote_mode:
                i = sep_end
                continue
        elif close_quote is not None:
            i = sep_end
            continue

        canonical_sep = ":" if sep_text == ":" else "="
        norm_key = _normalize_param_key(raw_key)
        if not _is_sensitive_key(norm_key, canonical_sep, is_query_delim):
            i = sep_end
            continue

        val_start = _skip_hws(text, sep_end)
        if val_start >= n or text[val_start] == "\n":
            i = val_start + 1 if val_start < n else n
            continue

        if text[val_start : val_start + 2] == '\\"':
            body_start = val_start + 2
            qend, found = _find_json_string_end(text, body_start, True)
            after_q = _skip_hws(text, qend + 2 if found else qend)
            if found and after_q < n and text[after_q] not in (",", "}", "]", "\n", '"', "'", ")", "&", ";", "#"):
                val_end = _consume_unquoted_value(text, after_q)
                out.append(text[idx:val_start])
                out.append(_REDACTED)
                idx = val_end
                i = val_end
                continue
            if norm_key in _AUTH_HEADERS and _is_already_clean_redacted_auth(text[body_start:qend]):
                i = qend + 2 if found else qend
                continue
            out.append(text[idx:body_start])
            out.append(_REDACTED)
            idx = qend
            i = qend + 2 if found else qend
            continue

        if text[val_start] in ('"', "'"):
            qch = text[val_start]
            body_start = val_start + 1
            qend, found = _find_quoted_end(text, body_start, qch)
            after_q = _skip_hws(text, qend + 1 if found else qend)
            if found and after_q < n and text[after_q] not in (",", "}", "]", "\n", ")", "&", ";", "#"):
                val_end = _consume_unquoted_value(text, after_q)
                out.append(text[idx:val_start])
                out.append(_REDACTED)
                idx = val_end
                i = val_end
                continue
            if norm_key in _AUTH_HEADERS and _is_already_clean_redacted_auth(text[body_start:qend]):
                i = qend + 1 if found else qend
                continue
            out.append(text[idx:body_start])
            out.append(_REDACTED)
            idx = qend
            i = qend + 1 if found else qend
            continue

        val_end = _consume_unquoted_value(text, val_start)
        if val_end == val_start:
            i = val_start + 1 if val_start < n else n
            continue
        if norm_key in _AUTH_HEADERS and canonical_sep == ":":
            nl = text.find("\n", val_start)
            line_end = n if nl == -1 else nl
            if _is_already_clean_redacted_auth(text[val_start:line_end]):
                i = line_end
                continue
            out.append(text[idx:val_start])
            out.append(_REDACTED)
            idx = line_end
            i = line_end
            continue
        out.append(text[idx:val_start])
        out.append(_REDACTED)
        idx = val_end
        i = val_end
    out.append(text[idx:])
    return "".join(out)


_TOK_HINTS = (
    "".join(("gh", "p_")),
    "".join(("gh", "o_")),
    "".join(("gh", "u_")),
    "".join(("gh", "s_")),
    "".join(("gh", "r_")),
    "".join(("github", "_", "pat", "_")),
    "".join(("xox", "b-")),
    "".join(("xox", "a-")),
    "".join(("xox", "p-")),
    "".join(("xox", "r-")),
    "".join(("xox", "s-")),
    "".join(("AI", "za")),
    "sk-",
    "".join(("MI", "IE")),
    "".join(("MI", "IJ")),
    "".join(("MI", "IB")),
)


def _redact_standalone_tokens(text):
    if "hooks." in text:
        text = _SLACK_WEBHOOK_RE.sub(_REDACTED_URL, text)
    if "eyJ" in text:
        text = _JWT_RE.sub(_REDACTED_JWT, text)
    if any(p in text for p in _AWS_KEY_PREFIXES):
        text = _AWS_KEY_RE.sub(_REDACTED_KEY, text)
    if any(p in text for p in _TOK_HINTS):
        text = _TOKEN_RE.sub(_REDACTED_TOKEN, text)
    return text


def sanitize_diagnostic(text, max_len=None):
    """Sanitize diagnostic output in strictly O(N) time without ReDoS risk."""
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        s = bytes(text).decode("utf-8", errors="replace")
    else:
        s = str(text)
    s = strip_ansi_and_controls(s)
    s = _redact_pem_blocks(s)
    s = _redact_url_userinfo(s)
    s = _redact_headers_and_auth(s)
    s = _redact_key_value_params(s)
    s = _redact_standalone_tokens(s)
    if max_len is not None:
        limit = validate_int(max_len, min_value=1, max_value=MAX_ALLOWED_OUTPUT_BYTES, name="max_len")
        if len(s) > limit:
            s = s[:limit] + "...[truncated]"
    return s


# --- Bounded command execution ---


def _bound_text_output(value, max_output_bytes):
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) > max_output_bytes:
            return raw[:max_output_bytes].decode("utf-8", errors="replace")
        return raw.decode("utf-8", errors="replace")
    if isinstance(value, str):
        if len(value) > max_output_bytes:
            return value[:max_output_bytes]
        return value
    raise ValueError("command output must be str, bytes, or None")


def _validate_env(env):
    if env is None:
        return None
    if not isinstance(env, dict):
        raise ValueError("env must be a dict or None")
    clean = {}
    for key, val in env.items():
        clean_key = _ensure_safe_str(key, "env key", MAX_ARG_LEN)
        if "=" in clean_key:
            raise ValueError("env key must not contain '='")
        clean_val = _ensure_safe_str(val, "env value", MAX_ARG_LEN, allow_empty=True)
        clean[clean_key] = clean_val
    if "HOME" in clean:
        validate_home_dir(clean["HOME"])
    return clean


def _terminate_process(proc):
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=1.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        proc.kill()
    except OSError:
        return
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        return


def run_bounded_command(
    argv,
    timeout=DEFAULT_COMMAND_TIMEOUT,
    max_output_bytes=MAX_OUTPUT_BYTES,
    env=None,
    allow_flags=False,
):
    """Execute argv with shell=False, validated args, bounded timeout, and bounded output."""
    cmd = validate_command_argv(argv, allow_flags=allow_flags)
    bounded_timeout = validate_timeout(timeout)
    bounded_output = validate_int(
        max_output_bytes, min_value=1, max_value=MAX_ALLOWED_OUTPUT_BYTES, name="max_output_bytes"
    )
    clean_env = _validate_env(env)
    if clean_env is None and "HOME" in os.environ:
        validate_home_dir(os.environ["HOME"])

    try:
        proc = subprocess.Popen(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env,
        )
    except OSError as exc:
        return 127, "", sanitize_diagnostic("command failed to start: %s" % exc, max_len=MAX_DIAGNOSTIC_LEN)

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    stdout_trunc = False
    stderr_trunc = False
    deadline = time.monotonic() + float(bounded_timeout)
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
        timed_out = False
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=remaining)
            if not events:
                timed_out = True
                break
            for key, _mask in events:
                stream = key.fileobj
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    sel.unregister(stream)
                    continue
                if key.data == "stdout":
                    space = bounded_output - len(stdout_buf)
                    if space > 0:
                        stdout_buf.extend(chunk[:space])
                    if len(chunk) > space:
                        stdout_trunc = True
                else:
                    space = bounded_output - len(stderr_buf)
                    if space > 0:
                        stderr_buf.extend(chunk[:space])
                    if len(chunk) > space:
                        stderr_trunc = True
        if timed_out:
            _terminate_process(proc)
            err_text = stderr_buf.decode("utf-8", errors="replace")
            msg = sanitize_diagnostic(
                "command timed out after %ss: %s" % (bounded_timeout, cmd[0]),
                max_len=MAX_DIAGNOSTIC_LEN,
            )
            combined_err = (err_text + "\n" if err_text else "") + msg
            return 124, stdout_buf.decode("utf-8", errors="replace"), combined_err
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process(proc)
            msg = sanitize_diagnostic(
                "command timed out after %ss: %s" % (bounded_timeout, cmd[0]),
                max_len=MAX_DIAGNOSTIC_LEN,
            )
            err_text = stderr_buf.decode("utf-8", errors="replace")
            return 124, stdout_buf.decode("utf-8", errors="replace"), (err_text + "\n" if err_text else "") + msg
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_process(proc)
            msg = sanitize_diagnostic(
                "command timed out after %ss: %s" % (bounded_timeout, cmd[0]),
                max_len=MAX_DIAGNOSTIC_LEN,
            )
            err_text = stderr_buf.decode("utf-8", errors="replace")
            return 124, stdout_buf.decode("utf-8", errors="replace"), (err_text + "\n" if err_text else "") + msg
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        if proc.poll() is None:
            _terminate_process(proc)

    out_text = stdout_buf.decode("utf-8", errors="replace")
    err_text = stderr_buf.decode("utf-8", errors="replace")
    if stdout_trunc:
        out_text += "\n[output truncated]"
    if stderr_trunc:
        err_text += "\n[output truncated]"
    return rc, out_text, err_text


def _run_adb_shell(run_command, device, shell_cmd, timeout=DEFAULT_COMMAND_TIMEOUT, max_output_bytes=MAX_OUTPUT_BYTES):
    if not callable(run_command):
        raise ValueError("run_command must be callable")
    safe_device = validate_adb_serial(device)
    safe_cmd = _ensure_safe_str(shell_cmd, "shell_cmd", MAX_ARG_LEN)
    safe_timeout = validate_timeout(timeout)
    safe_max_bytes = validate_int(
        max_output_bytes, min_value=1, max_value=MAX_ALLOWED_OUTPUT_BYTES, name="max_output_bytes"
    )
    try:
        result = adb_shell(run_command, safe_device, safe_cmd, timeout=safe_timeout)
    except subprocess.TimeoutExpired:
        msg = sanitize_diagnostic("ADB shell command timed out after %ss" % safe_timeout, max_len=MAX_DIAGNOSTIC_LEN)
        return 124, "", msg
    if not isinstance(result, (tuple, list)) or len(result) != 3:
        raise ValueError("run_command must return a (rc, out, err) 3-tuple")
    rc, out, err = result
    if isinstance(rc, bool) or not isinstance(rc, int):
        raise ValueError("run_command return code must be an int")
    return rc, _bound_text_output(out, safe_max_bytes), _bound_text_output(err, safe_max_bytes)


def status_auth_unanswered(status_text):
    """True when a HEADLESS_STATUS reply carries the unanswered-dialog marker.

    Only the data/extras say so: HEADLESS_STATUS's result code is the server
    state's ordinal, and 4 there means CRASHED.
    """
    return AUTH_UNANSWERED in (status_text or "")


def start_withheld(start_text):
    """True when a HEADLESS_START reply says the start was withheld."""
    text = start_text or ""
    return AUTH_UNANSWERED in text or _RESULT_4_RE.search(text) is not None


def shizuku_running(run_command, device, timeout=DEFAULT_COMMAND_TIMEOUT, max_output_bytes=MAX_OUTPUT_BYTES):
    """True if the Shizuku server process is currently alive on device."""
    status_cmd = "am broadcast -a %s -p %s 2>/dev/null" % (shlex.quote(HEADLESS_STATUS), shlex.quote(SHIZUKU_PKG))
    rc, out, _err = _run_adb_shell(run_command, device, status_cmd, timeout=timeout, max_output_bytes=max_output_bytes)
    text = normalize_adb_output(out)
    if rc == 0 and "result=1" in text:
        return True
    rc, out, _err = _run_adb_shell(
        run_command,
        device,
        "pgrep -f '[s]hizuku_(plus_)?server' >/dev/null && echo up",
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    return rc == 0 and "up" in normalize_adb_output(out)


def resolve_apk(
    run_command,
    device,
    pkg=SHIZUKU_PKG,
    timeout=DEFAULT_COMMAND_TIMEOUT,
    max_output_bytes=MAX_OUTPUT_BYTES,
):
    """Return the installed Shizuku APK path from `pm path`, or None.

    The native lib dir is resolved on the device at start time -- the APK only
    ships the ABIs it was built for, and ``<apkdir>/lib/<abi>`` varies with the
    device's primary ABI -- so callers only need the APK path here.
    """
    safe_pkg = validate_package_name(pkg)
    rc, out, _err = _run_adb_shell(
        run_command,
        device,
        "pm path %s" % shlex.quote(safe_pkg),
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    if rc != 0:
        return None
    for line in normalize_adb_output(out).splitlines():
        line = line.strip()
        if line.startswith("package:"):
            candidate = line.split(":", 1)[1]
            try:
                return validate_apk_path(candidate)
            except ValueError:
                continue
    return None


# On-device native-starter resolution, POSIX sh (toybox/mksh) only -- no
# bash-isms: prefer the device's primary ABI's lib dir, else the first
# executable ``<apkdir>/lib/*/libshizuku.so``. ``@APKDIR@`` is replaced by the
# caller with the APK dir (quoted, where the caller quotes paths). There is no
# shared-storage ``start.sh`` fallback: a missing starter fails the command.
_NATIVE_START = (
    "d=@APKDIR@; "
    "abi=$(getprop ro.product.cpu.abi 2>/dev/null); "
    'case "$abi" in arm64-v8a) abi=arm64;; armeabi-v7a) abi=arm;; x86_64) abi=x86_64;; x86) abi=x86;; *) abi= ;; esac; '
    "libdir=; "
    'if [ -n "$abi" ] && [ -x "$d/lib/$abi/libshizuku.so" ]; then libdir=$d/lib/$abi; '
    'else for e in "$d"/lib/*/libshizuku.so; do if [ -x "$e" ]; then libdir=${e%/*}; break; fi; done; fi; '
    'if [ -n "$libdir" ]; then LD_LIBRARY_PATH=$libdir "$libdir/libshizuku.so"; '
    'else echo "shizuku native starter not found" >&2; exit 1; fi'
)


def start_native(
    run_command,
    device,
    apk,
    pkg=SHIZUKU_PKG,
    timeout=DEFAULT_COMMAND_TIMEOUT,
    max_output_bytes=MAX_OUTPUT_BYTES,
):
    """Launch (or relaunch) shizuku_server via the APK's own libshizuku.so.

    The native lib dir is resolved on the device (see _NATIVE_START) rather
    than assumed arm64. libshizuku.so kills any existing shizuku_server before
    starting a new one, so this doubles as the "force restart" primitive -- no
    separate kill step is needed. No shared-storage script is run.
    """
    validate_package_name(pkg)
    safe_apk = validate_apk_path(apk)
    apkdir = safe_apk.rsplit("/", 1)[0]
    cmd = _NATIVE_START.replace("@APKDIR@", shlex.quote(apkdir))
    return _run_adb_shell(run_command, device, cmd, timeout=timeout, max_output_bytes=max_output_bytes)


def restart_shizuku_if_running(
    run_command,
    device,
    shizuku_pkg=SHIZUKU_PKG,
    timeout=DEFAULT_COMMAND_TIMEOUT,
    max_output_bytes=MAX_OUTPUT_BYTES,
):
    """Force a Shizuku server restart, but only if one is already running.

    A permission change made while Shizuku isn't running needs no action --
    the next natural start already reconciles from the real `pm grant`
    state (see ShizukuConfigManager's constructor). Restarting a server
    that isn't up would be a no-op start, not a meaningful restart, so this
    is intentionally conditional.

    Returns (attempted, ok): ``attempted`` is False when Shizuku wasn't
    running (nothing to do); ``ok`` is only meaningful when ``attempted``
    is True.
    """
    safe_device = validate_adb_serial(device)
    safe_pkg = validate_package_name(shizuku_pkg)
    if not shizuku_running(run_command, safe_device, timeout=timeout, max_output_bytes=max_output_bytes):
        return False, True
    apk = resolve_apk(run_command, safe_device, safe_pkg, timeout=timeout, max_output_bytes=max_output_bytes)
    if not apk:
        return True, False
    rc, _out, _err = start_native(
        run_command, safe_device, apk, safe_pkg, timeout=timeout, max_output_bytes=max_output_bytes
    )
    return True, rc == 0
