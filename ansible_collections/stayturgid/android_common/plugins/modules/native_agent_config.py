#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: native_agent_config
short_description: Reconcile stayturgid native-agent peer configuration over ADB
description:
  - Writes the complete peer target assignment consumed by the native agent.
  - Compares parsed JSON, so formatting differences do not cause false changes.
  - Supports check mode and fails closed when the desired file cannot be installed.
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  package:
    description: Installed native-agent package id.
    type: str
    default: org.stayturgid.agent
  targets:
    description: Complete desired list of peer ADB targets.
    type: list
    elements: str
    required: true
  shizuku_package:
    description: Shizuku package to start on each peer target.
    type: str
    default: moe.shizuku.privileged.api
  connect:
    description: Run C(adb connect) before other operations.
    type: bool
    default: true
"""

RETURN = r"""
changed:
  description: Whether the peer configuration changed.
  type: bool
path:
  description: Reconciled device path.
  type: str
"""

import errno
import ipaddress
import json
import math
import os
import re
import shlex
import stat
import sys
import tempfile
import unicodedata
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    normalize_adb_output,
    package_installed,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
        DEFAULT_SLOW_TIMEOUT,
        run_command_with_timeout,
    )
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    import adb_timeout as _adb_timeout

    DEFAULT_SLOW_TIMEOUT = _adb_timeout.DEFAULT_SLOW_TIMEOUT
    run_command_with_timeout = _adb_timeout.run_command_with_timeout

_MAX_CONFIG_BYTES = 256 * 1024
_MAX_JSON_DEPTH = 16
_MAX_JSON_NODES = 4096
_MAX_JSON_INT_DIGITS = 64
_MAX_JSON_FRAC_DIGITS = 64
_MAX_JSON_EXP = 308
_MAX_TARGETS = 256
_MAX_IDENTIFIER_LEN = 255
_MAX_TIMEOUT_SECONDS = 3600
_MAX_DIAGNOSTIC_LEN = 2048
_REDACTED = "[REDACTED]"

_IGNORED_FSYNC_ERRNOS = frozenset(
    err
    for err in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if err is not None
)

_ASCII_LOWER_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SHELL_META_RE = re.compile(r"[;&|`$<>\\(){}\[\]!#*?~'\"]")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_DEVICE_SAFE_RE = re.compile(r"^[A-Za-z0-9._: -]+$")
_BRACKET_HOSTPORT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_HEX4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
_JSON_WS_RE = re.compile(r"[ \t\r\n]*")
_JSON_STR_CHUNK_RE = re.compile(r'["\\\x00-\x1f]')
_JSON_NUMBER_RE = re.compile(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?")
_JSON_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}

_J_OBJ_START_OR_END = 0
_J_OBJ_KEY = 1
_J_OBJ_COLON = 2
_J_OBJ_VAL = 3
_J_OBJ_COMMA_OR_END = 4
_J_ARR_START_OR_END = 5
_J_ARR_VAL = 6
_J_ARR_COMMA_OR_END = 7

_DER_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])MII[A-Za-z0-9+/=]{32,}")
_DER_HEX_RE = re.compile(r"(?i)(?<![0-9a-f])308[12][0-9a-f]{4}0201[0-9a-f]{16,}|(?<![0-9a-f])308[12][0-9a-f]{80,}")

_HEADER_NAME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    r"proxy[-_]authorization|authorization|set[-_]cookie|cookie|"
    r"x[-_]goog[-_](?:api[-_]key|signature|credential|security[-_]token)|"
    r"x[-_]amz[-_](?:signature|security[-_]token|credential)|"
    r"x[-_]api[-_]?key|api[-_]?key|"
    r"x[-_](?:auth|access|session|csrf|xsrf|secret|gitlab|github)[-_]token|"
    r"x[-_](?:slack|webhook|hub)[-_](?:signature|secret)(?:[-_]256)?|"
    r"x[-_]signature|private[-_]token|job[-_]token|deploy[-_]token"
    r")"
)

_SECRET_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "proxy_password",
        "proxy_pass",
        "secret",
        "client_secret",
        "app_secret",
        "webhook_secret",
        "shared_secret",
        "signing_secret",
        "api_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "bearer_token",
        "api_token",
        "client_token",
        "device_token",
        "oauth_token",
        "private_token",
        "job_token",
        "deploy_token",
        "bot_token",
        "user_token",
        "github_token",
        "gitlab_token",
        "slack_token",
        "key",
        "api_key",
        "apikey",
        "x_api_key",
        "x_goog_api_key",
        "private_key",
        "signing_key",
        "encryption_key",
        "master_key",
        "secret_key",
        "access_key",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "app_key",
        "auth_key",
        "client_key",
        "service_key",
        "webhook_key",
        "subscription_key",
        "auth",
        "authorization",
        "proxy_authorization",
        "basic_auth",
        "bearer",
        "credential",
        "credentials",
        "hmac",
        "mac",
        "signature",
        "sig",
        "x_goog_sig",
        "x_goog_signature",
        "x_amz_signature",
        "x_amz_credential",
        "x_goog_credential",
        "x_hub_signature",
        "x_hub_signature_256",
        "x_slack_signature",
        "otp",
        "totp",
        "hotp",
        "auth_code",
        "authorization_code",
        "code_verifier",
        "mfa_code",
        "verification_code",
        "pin",
        "cookie",
        "set_cookie",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "jsessionid",
        "phpsessid",
        "csrftoken",
        "csrf",
        "jwt",
        "assertion",
        "samlresponse",
        "id_token_hint",
        "webhook_url",
        "slack_webhook",
        "connection_string",
        "database_url",
        "dsn",
        "next",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return_to",
        "return_url",
        "continue",
        "callback",
    }
)

_SECRET_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_passphrase",
    "_api_key",
    "_apikey",
    "_private_key",
    "_signing_key",
    "_access_key",
    "_session_id",
    "_auth_code",
    "_otp",
    "_totp",
    "_hmac",
    "_sig",
    "_signature",
    "_credential",
    "_credentials",
    "_jwt",
    "_cookie",
)

_IDENT_COLON_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_-]{1,63})(?=(?:\\[\"']|[\"'])?[ \t]*:)")
_PARAM_EQ_RE = re.compile(
    r"(?:(?<=%253[fF])|(?<=%2526)|(?<=%253[bB])|(?<=%2523)|(?<=%3[fF])|(?<=%26)|(?<=%3[bB])|(?<=%23)|(?<![A-Za-z0-9_.-]))"
    r"([A-Za-z][A-Za-z0-9_-]{1,63})"
    r"(?=(?:=|%3[dD]|%253[dD]))"
)
_BLOCK_SCALAR_HEADER_RE = re.compile(r"^[|>](?:[1-9][+-]?|[+-][1-9]?)?(?:[ \t]+#.*)?$")
_REDACTED_SMUGGLE_RE = re.compile(r"\[\[+REDACTED\]+\]")
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    r"--(?:(?:access|auth|refresh|id|api|session|bearer|private|deploy|job)[-_])?token|"
    r"--(?:x[-_])?api[-_]?key|"
    r"--(?:client[-_]|webhook[-_])?secret|"
    r"--(?:proxy[-_])?(?:password|passwd|passphrase|pass)|"
    r"--bearer|--auth|--private[-_]key|--proxy[-_]user|--user|"
    r"-[uU]"
    r")"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(bearer|basic|digest|token|apikey|api-key|ssws|bot|ntlm|negotiate|hawk|aws4-hmac-sha256)\b"
)
_USER_FLAG_TOOLS = frozenset({"curl", "wget", "aria2c", "http", "https", "httpie", "ftp", "lftp", "ncftp"})
_BENIGN_COLON_PREFIXES = frozenset(
    {
        "mailto",
        "sip",
        "sips",
        "xmpp",
        "tel",
        "acct",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "contact",
        "author",
        "owner",
        "maintainer",
        "email",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "file",
        "data",
        "about",
    }
)
_URI_MARKER_RE = re.compile(
    r"(?::\\/\\/|:\/\/|%3a%2f%2f|%253a%252f%252f)|(?:^|(?<=[= \t\n\"'([,]))(?:\/\/|\\\/\\\/|%2f%2f|%252f%252f)"
)
_AT_TOKEN_RE = re.compile(r"@|%40|%2540")
_UNSAFE_OR_NONASCII_RE = re.compile(r"[^\t\n\x20-\x7e]")
_AUTH_SCAN_RE = re.compile(r"[@%\\ \t\n\"')\]>}<,/?#]")
_PARAM_STOP_RE = re.compile(r"[ \t\n\"')\]>}<,&;#\\%]")
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(hooks\.slack\.com(?:/|\\/|%2f|%252f)(?:services|workflows|triggers)(?:/|\\/|%2f|%252f))"
    r"[A-Za-z0-9_./\\%=-]+"
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?:\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"
    r"|\bxox[abposr]-[A-Za-z0-9-]{10,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bAIza[0-9A-Za-z_-]{20,}\b"
    r"|\bya29\.[0-9A-Za-z_-]{20,}\b"
    r"|\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b"
    r"|\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b"
    r"|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"
    r"|\bglpat-[A-Za-z0-9_-]{20,}\b"
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"
    r"|\bnpm_[A-Za-z0-9]{20,}\b"
    r"|\bpypi-[A-Za-z0-9_-]{20,}\b"
    r"|\bhf_[A-Za-z0-9]{20,}\b"
    r"|\bmfa\.[A-Za-z0-9_-]{20,}\b"
    r"|\b[MNO][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b"
    r"|\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b"
    r"|\btskey-(?:auth|api|client)-[A-Za-z0-9_-]{12,}\b"
    r"|\blin_api_[A-Za-z0-9]{20,}\b"
    r"|\bdop_v1_[a-f0-9]{64}\b"
    r"|\bsbp_[a-f0-9]{40}\b)"
)
_STOP_VALUE_CHARS = frozenset(" \t\n\"')]>}<,")
_BARE_STOP_CHARS = frozenset(" \t\n\"'()[]<>\\{},;=/?#")


class _NeedleFinder:
    """Monotonic cached substring finder keeping repeated forward scans O(N)."""

    __slots__ = ("_text", "_positions")

    def __init__(self, text: str) -> None:
        self._text = text
        self._positions: Dict[str, int] = {}

    def find(self, needle: str, start: int) -> int:
        cached = self._positions.get(needle)
        if cached is not None:
            if cached == -1 or cached >= start:
                return cached
        pos = self._text.find(needle, start)
        self._positions[needle] = pos
        return pos


def _is_secret_name(raw_name: str) -> bool:
    norm = raw_name.translate(_ASCII_LOWER_TRANS).replace("-", "_")
    if norm in _SECRET_NAMES:
        return True
    return norm.endswith(_SECRET_SUFFIXES)


def _strip_ansi_and_controls(text: str) -> str:
    """Remove ANSI/C1/unsafe Unicode controls while preserving LF and TAB."""
    if not text:
        return ""
    first = _UNSAFE_OR_NONASCII_RE.search(text)
    if first is None:
        return text
    out: List[str] = []
    n = len(text)
    i = 0
    while i < n:
        hit = first if i == 0 else _UNSAFE_OR_NONASCII_RE.search(text, i)
        if hit is None:
            out.append(text[i:])
            break
        if hit.start() > i:
            out.append(text[i : hit.start()])
        i = hit.start()
        ch = text[i]
        code = ord(ch)
        if ch == "\r":
            out.append("\n")
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        if ch == "\u2028" or ch == "\u2029":
            out.append("\n")
            i += 1
            continue
        if ch == "\n" or ch == "\t":
            out.append(ch)
            i += 1
            continue
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "[":
                i += 2
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if nxt == "]":
                i += 2
                while i < n:
                    c = text[i]
                    if c == "\x07" or c == "\x9c":
                        i += 1
                        break
                    if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    if c == "\n":
                        break
                    i += 1
                continue
            if nxt in ("P", "X", "^", "_"):
                i += 2
                while i < n:
                    c = text[i]
                    if c == "\x9c":
                        i += 1
                        break
                    if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    if c == "\n":
                        break
                    i += 1
                continue
            if 0x40 <= ord(nxt) <= 0x7E:
                i += 2
                continue
            i += 1
            continue
        if code == 0x9B:
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            i += 1
            while i < n:
                c = text[i]
                if c == "\x07" or c == "\x9c":
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                if c == "\n":
                    break
                i += 1
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            i += 1
            continue
        if code > 0x9F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem_and_der(text: str) -> str:
    if "-----BEGIN " not in text:
        if "MII" in text:
            text = _DER_BASE64_RE.sub(_REDACTED, text)
        if "308" in text:
            text = _DER_HEX_RE.sub(_REDACTED, text)
        return text
    finder = _NeedleFinder(text)
    out: List[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        start = finder.find("-----BEGIN ", pos)
        if start == -1:
            out.append(text[pos:])
            break
        header_end = finder.find("-----", start + 11)
        if header_end == -1 or header_end - start > 96:
            out.append(text[pos : start + 11])
            pos = start + 11
            continue
        label = text[start + 11 : header_end]
        if "\n" in label:
            out.append(text[pos : start + 11])
            pos = start + 11
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        end_marker = finder.find("-----END ", header_end + 5)
        if end_marker != -1:
            end_close = finder.find("-----", end_marker + 9)
            if end_close != -1 and end_close - end_marker <= 96 and "\n" not in text[end_marker + 9 : end_close]:
                pos = end_close + 5
                continue
        blank = finder.find("\n\n", header_end + 5)
        pos = blank if blank != -1 else n
    joined = "".join(out)
    joined = _DER_BASE64_RE.sub(_REDACTED, joined)
    return _DER_HEX_RE.sub(_REDACTED, joined)


def _line_indent(text: str, index: int) -> int:
    line_start = text.rfind("\n", 0, index) + 1
    indent = 0
    pos = line_start
    while pos < index and text[pos] in (" ", "\t"):
        indent += 4 if text[pos] == "\t" else 1
        pos += 1
    return indent


def _is_only_whitespace_before(text: str, line_start: int, index: int) -> bool:
    pos = line_start
    while pos < index:
        if text[pos] not in (" ", "\t"):
            return False
        pos += 1
    return True


def _consume_indented_lines(text: str, pos: int, base_indent: int, allow_blank_bridge: bool) -> int:
    n = len(text)
    last_consumed = pos
    scan = pos
    while scan < n:
        if text[scan] != "\n":
            break
        next_start = scan + 1
        if next_start >= n:
            break
        line_end = text.find("\n", next_start)
        if line_end == -1:
            line_end = n
        indent = 0
        p = next_start
        while p < line_end and text[p] in (" ", "\t"):
            indent += 4 if text[p] == "\t" else 1
            p += 1
        if p == line_end:
            if allow_blank_bridge:
                scan = line_end
                continue
            break
        if indent > base_indent:
            last_consumed = line_end
            scan = line_end
            continue
        break
    return last_consumed


def _find_closing_quote(text: str, start: int, quote: str, escaped_quote: bool) -> int:
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i
        if ch == "\\":
            if escaped_quote and i + 1 < n and text[i + 1] == quote:
                return i
            i += 2
            continue
        if ch == quote and not escaped_quote:
            return i
        i += 1
    return n


def _consume_smuggled_marker_tail(text: str, pos: int) -> int:
    """Advance past `// [REDACTED]` / `[[REDACTED]]` smuggling tails."""
    n = len(text)
    while pos < n:
        if text.startswith("//", pos):
            p = pos + 2
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if text.startswith("[" + _REDACTED, p):
                pos = p + len(_REDACTED) + 1
                while pos < n and text[pos] == "]":
                    pos += 1
            elif text.startswith(_REDACTED, p):
                pos = p + len(_REDACTED)
            else:
                break
            while pos < n and text[pos] not in _STOP_VALUE_CHARS and text[pos] not in ("&", ";", "#"):
                pos += 1
            continue
        break
    return pos


def _consume_header_or_yaml_value(
    text: str, val_start: int, base_indent: int, is_yaml_key: bool
) -> Tuple[str, int, int]:
    """Return (replacement, replace_start, replace_end) for a header/YAML value."""
    n = len(text)
    pos = val_start
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    if pos >= n:
        return _REDACTED, pos, pos

    if text.startswith('\\"', pos):
        inner_start = pos + 2
        inner_end = _find_closing_quote(text, inner_start, '"', escaped_quote=True)
        return _REDACTED, inner_start, inner_end
    if text[pos] in ('"', "'"):
        quote = text[pos]
        inner_start = pos + 1
        inner_end = _find_closing_quote(text, inner_start, quote, escaped_quote=False)
        return _REDACTED, inner_start, inner_end

    # Stop at literal JSON-escaped CR/LF if embedded inside a JSON log line.
    line_end = text.find("\n", pos)
    if line_end == -1:
        line_end = n
    esc_rn = text.find("\\r\\n", pos, line_end)
    esc_n = text.find("\\n", pos, line_end)
    esc_r = text.find("\\r", pos, line_end)
    seg_end = line_end
    for candidate in (esc_rn, esc_n, esc_r):
        if candidate != -1 and candidate < seg_end:
            seg_end = candidate

    raw_line = text[pos:seg_end].strip()
    if seg_end < n and text[seg_end] != "\n":
        # Embedded escaped newline inside a quoted string; stop there.
        return _REDACTED, pos, seg_end

    # Handle inline JSON/YAML flow mapping or list edge without mangling `[REDACTED]`.
    if raw_line and raw_line[0] == "{" and ("}" in raw_line or not is_yaml_key):
        depth = 0
        i = pos
        while i < seg_end:
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return _REDACTED, pos, i + 1
            i += 1

    # Check if this header/key appears inside a single-line JSON/flow object: `, "other": ...`
    end = seg_end
    if is_yaml_key and not _BLOCK_SCALAR_HEADER_RE.match(raw_line):
        if raw_line.startswith("[["):
            pass
        elif raw_line.endswith("}") or raw_line.endswith("]"):
            # Trim closing flow delimiter when not part of `[REDACTED]`
            if not (raw_line == _REDACTED or raw_line.startswith(_REDACTED)):
                while end > pos and text[end - 1] in (" ", "\t"):
                    end -= 1
                if end > pos and text[end - 1] in ("}", "]") and not text[pos:end] == _REDACTED:
                    end -= 1

    if raw_line == "" or (is_yaml_key and _BLOCK_SCALAR_HEADER_RE.match(raw_line)):
        consumed = _consume_indented_lines(text, seg_end, base_indent, allow_blank_bridge=True)
        return _REDACTED, pos, consumed
    consumed = _consume_indented_lines(text, end, base_indent, allow_blank_bridge=False)
    if consumed > end:
        end = consumed
    return _REDACTED, pos, end


def _redact_headers_and_kv(text: str) -> str:
    if ":" not in text:
        return text
    # Pass A: HTTP headers (including multi-space, obs-fold, multiline, quoted, JSON-escaped).
    out: List[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _HEADER_NAME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        name_start, name_end = m.span(1)
        p = name_end
        if text.startswith('\\"', p):
            p += 2
        elif p < n and text[p] in ('"', "'"):
            p += 1
        while p < n and text[p] in (" ", "\t"):
            p += 1
        if p >= n or text[p] != ":":
            out.append(text[pos:name_end])
            pos = name_end
            continue
        # Ensure we are at a plausible header boundary, not inside prose like `foo bar` mid-word.
        colon_pos = p
        line_start = text.rfind("\n", 0, name_start) + 1
        prev_char = text[name_start - 1] if name_start > 0 else "\n"
        valid_prefix = (
            name_start == line_start
            or _is_only_whitespace_before(text, line_start, name_start)
            or prev_char in ('"', "'", "{", ",", ";", "[", "(", " ", "\t")
            or (name_start >= 2 and text[name_start - 2 : name_start] in ("\\n", "\\r"))
        )
        if not valid_prefix:
            out.append(text[pos:name_end])
            pos = name_end
            continue
        base_indent = _line_indent(text, name_start)
        val_start = colon_pos + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if val_start >= n or text[val_start] == "\n":
            consumed = _consume_indented_lines(text, val_start, base_indent, allow_blank_bridge=True)
            if consumed == val_start:
                out.append(text[pos:val_start])
                pos = val_start
                continue
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = consumed
            continue
        rep, rstart, rend = _consume_header_or_yaml_value(text, val_start, base_indent, is_yaml_key=False)
        out.append(text[pos:rstart])
        out.append(rep)
        pos = rend
    text = "".join(out)

    # Pass B: YAML / JSON secret keys (including block scalars and quoted/escaped values).
    out = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _IDENT_COLON_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(1)
        key_start, key_end = m.span(1)
        if not _is_secret_name(key):
            out.append(text[pos:key_end])
            pos = key_end
            continue
        p = key_end
        if text.startswith('\\"', p):
            p += 2
        elif p < n and text[p] in ('"', "'"):
            p += 1
        while p < n and text[p] in (" ", "\t"):
            p += 1
        if p >= n or text[p] != ":":
            out.append(text[pos:key_end])
            pos = key_end
            continue
        # Skip URL schemes like `token://` or `key://` (handled by URI pass).
        if p + 1 < n and text[p + 1 : p + 3] == "//":
            out.append(text[pos : p + 1])
            pos = p + 1
            continue
        val_start = p + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        base_indent = _line_indent(text, key_start)
        if val_start >= n or text[val_start] == "\n":
            consumed = _consume_indented_lines(text, val_start, base_indent, allow_blank_bridge=True)
            if consumed == val_start:
                out.append(text[pos:val_start])
                pos = val_start
                continue
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = consumed
            continue
        rep, rstart, rend = _consume_header_or_yaml_value(text, val_start, base_indent, is_yaml_key=True)
        out.append(text[pos:rstart])
        out.append(rep)
        pos = rend
    return "".join(out)


def _consume_cli_value(text: str, pos: int) -> Tuple[int, int]:
    n = len(text)
    if pos >= n:
        return pos, pos
    if text[pos] in ('"', "'"):
        quote = text[pos]
        end = _find_closing_quote(text, pos + 1, quote, escaped_quote=False)
        return pos + 1, end
    if text.startswith('\\"', pos):
        end = _find_closing_quote(text, pos + 2, '"', escaped_quote=True)
        return pos + 2, end
    start = pos
    if text.startswith("//", pos):
        smuggled_end = _consume_smuggled_marker_tail(text, pos)
        if smuggled_end > pos:
            return start, smuggled_end
    end = pos
    while end < n and text[end] not in (" ", "\t", "\n", '"', "'", ";", "&", "|", ")", "]"):
        end += 1
    if text[start:end].startswith(_REDACTED[:-1]) or text[start:end].startswith("[" + _REDACTED[:-1]):
        while end < n and text[end] == "]":
            end += 1
        while end < n and text[end] not in (" ", "\t", "\n", '"', "'", ";", "&", "|", ")", "]"):
            end += 1
    end = _consume_smuggled_marker_tail(text, end)
    return start, end


def _command_tool_before(text: str, pos: int, floor: int) -> Tuple[str, int]:
    """Return (basename_of_command_head, next_floor) scanning only since last separator."""
    i = pos
    while i > floor and text[i - 1] not in ("\n", ";", "|", "&"):
        i -= 1
    cmd_start = i
    n = len(text)
    while i < n and text[i] in (" ", "\t"):
        i += 1
    end = i
    while end < n and text[end] not in (" ", "\t", "\n", ";", "|", "&", '"', "'"):
        end += 1
    tool = text[i:end].translate(_ASCII_LOWER_TRANS).rsplit("/", 1)[-1]
    return tool, cmd_start


def _redact_auth_schemes_and_cli(text: str) -> str:
    if " " not in text and "\t" not in text and "-" not in text:
        return text
    # Standalone auth schemes.
    if " " in text or "\t" in text:
        out: List[str] = []
        n = len(text)
        pos = 0
        while pos < n:
            m = _AUTH_SCHEME_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            scheme = m.group(1).translate(_ASCII_LOWER_TRANS)
            s_start, s_end = m.span(1)
            p = s_end
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if p == s_end or p >= n or text[p] == "\n":
                out.append(text[pos:s_end])
                pos = s_end
                continue
            # Avoid touching `token=foo` or `Bearer:`: handled elsewhere, except `Bearer` with value.
            if text[p] in (":", "="):
                out.append(text[pos:s_end])
                pos = s_end
                continue
            if scheme == "digest":
                line_end = text.find("\n", p)
                if line_end == -1:
                    line_end = n
                snippet = text[p:line_end]
                low_snip = snippet.translate(_ASCII_LOWER_TRANS)
                if "=" in snippet or low_snip.startswith("[redacted]") or low_snip.startswith("[[redacted]]"):
                    out.append(text[pos:p])
                    out.append(_REDACTED)
                    pos = line_end
                    continue
                out.append(text[pos:s_end])
                pos = s_end
                continue
            if scheme in ("hawk", "aws4-hmac-sha256"):
                line_end = text.find("\n", p)
                if line_end == -1:
                    line_end = n
                if "=" in text[p:line_end] or text[p:line_end].startswith(_REDACTED):
                    out.append(text[pos:p])
                    out.append(_REDACTED)
                    pos = line_end
                    continue
                out.append(text[pos:s_end])
                pos = s_end
                continue
            vstart, vend = _consume_cli_value(text, p)
            val = text[vstart:vend]
            should_redact = False
            if scheme == "bearer":
                should_redact = bool(val)
            elif scheme == "basic":
                should_redact = (
                    val.startswith(_REDACTED)
                    or val.startswith("[" + _REDACTED)
                    or ":" in val
                    or len(val) >= 16
                    or (len(val) >= 8 and any(c in val for c in "0123456789+/="))
                )
            elif scheme in ("token", "apikey", "api-key", "ssws"):
                should_redact = (
                    val.startswith(_REDACTED)
                    or val.startswith("[" + _REDACTED)
                    or len(val) >= 16
                    or (len(val) >= 8 and any(c in val for c in "0123456789_-./+="))
                )
            elif scheme == "bot":
                should_redact = (
                    val.startswith(_REDACTED)
                    or val.startswith("[" + _REDACTED)
                    or (len(val) >= 24 and val.count(".") >= 2)
                )
            elif scheme in ("ntlm", "negotiate"):
                should_redact = (
                    val.startswith(_REDACTED)
                    or val.startswith("[" + _REDACTED)
                    or len(val) >= 12
                    or any(c in val for c in "+/=")
                )
            if should_redact and vend > vstart:
                out.append(text[pos:vstart])
                out.append(_REDACTED)
                pos = vend
            else:
                out.append(text[pos:s_end])
                pos = s_end
        text = "".join(out)

    if "-" not in text:
        return text

    # CLI flags (--token, --api-key, --password, --user, --proxy-user, -u, -U).
    out = []
    n = len(text)
    pos = 0
    cmd_floor = 0
    cmd_tool = ""
    while pos < n:
        m = _CLI_SECRET_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1)
        flag_low = flag.translate(_ASCII_LOWER_TRANS)
        f_start, f_end = m.span(1)
        p = f_end
        has_eq = False
        if p < n and text[p] == "=":
            has_eq = True
            p += 1
        elif flag in ("-u", "-U") and p < n and text[p] not in (" ", "\t", "\n"):
            # Attached short user option form.
            pass
        else:
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if p == f_end:
                out.append(text[pos:f_end])
                pos = f_end
                continue
        if p >= n or text[p] == "\n":
            out.append(text[pos:f_end])
            pos = f_end
            continue
        vstart, vend = _consume_cli_value(text, p)
        if vend <= vstart:
            out.append(text[pos:f_end])
            pos = f_end
            continue
        val = text[vstart:vend]
        if flag in ("-u", "-U") or flag_low == "--user":
            prev_tool, next_floor = _command_tool_before(text, f_start, cmd_floor)
            if next_floor > cmd_floor or not cmd_tool:
                cmd_floor = next_floor
                cmd_tool = prev_tool
            tool = cmd_tool
        else:
            tool = ""
        if flag in ("-u", "-U"):
            is_sensitive = (
                ":" in val
                or val.startswith(_REDACTED)
                or val.startswith("[" + _REDACTED)
                or (tool in _USER_FLAG_TOOLS and not has_eq)
            )
            if not is_sensitive:
                out.append(text[pos:f_end])
                pos = f_end
                continue
        elif flag_low == "--user":
            if _ASCII_DIGITS_RE.match(val) or val in ("current", "all", "system"):
                out.append(text[pos:vend])
                pos = vend
                continue
            if not (
                ":" in val or val.startswith(_REDACTED) or val.startswith("[" + _REDACTED) or tool in _USER_FLAG_TOOLS
            ):
                out.append(text[pos:f_end])
                pos = f_end
                continue
        out.append(text[pos:vstart])
        out.append(_REDACTED)
        pos = vend
    return "".join(out)


def _match_pct_token(low: str, pos: int, tokens: Tuple[str, ...]) -> int:
    for tok in tokens:
        if low.startswith(tok, pos):
            return len(tok)
    return 0


def _scan_authority(text: str, low: str, auth_start: int) -> Tuple[int, int]:
    """Scan a URI authority once in O(len), returning (last_at_pos, auth_end)."""
    n = len(text)
    i = auth_start
    last_at = -1
    while i < n:
        hit = _AUTH_SCAN_RE.search(text, i)
        if hit is None:
            i = n
            break
        i = hit.start()
        ch = text[i]
        if ch == "@":
            last_at = i
            i += 1
            continue
        if ch == "%":
            if low.startswith("%40", i):
                last_at = i
                i += 3
                continue
            if low.startswith("%2540", i):
                last_at = i
                i += 5
                continue
            tlen = _match_pct_token(low, i, ("%2f", "%3f", "%23", "%252f", "%253f", "%2523"))
            if tlen:
                break
            i += 1
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] == "/":
            break
        if ch == "]" and i >= 9 and text[i - 9 : i + 1] == _REDACTED:
            i += 1
            continue
        # Allow `// [REDACTED]` smuggling inside authority without terminating early.
        if ch == "/" and text.startswith("//", i):
            p = i + 2
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if text.startswith(_REDACTED, p) or text.startswith("[" + _REDACTED, p):
                i = p + len(_REDACTED)
                continue
        break
    return last_at, i


def _redact_uris_and_bare_userinfo(text: str) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if "://" in low or "//" in low or "%2f" in low or "\\/" in low:
        n = len(text)
        out: List[str] = []
        pos = 0
        out_pos = 0
        while pos < n:
            m = _URI_MARKER_RE.search(low, pos)
            if m is None:
                break
            mpos = m.start()
            marker = m.group(0)
            auth_start = m.end()
            if marker not in ("//", "\\/\\/", "%2f%2f", "%252f%252f"):
                # Verify valid scheme before `://` (walk back at most 32 chars).
                s = mpos - 1
                limit = max(0, mpos - 32)
                while s >= limit and (text[s].isalnum() or text[s] in "+.-"):
                    s -= 1
                scheme_start = s + 1
                if scheme_start >= mpos or not text[scheme_start].isalpha():
                    pos = auth_start
                    continue
            last_at, auth_end = _scan_authority(text, low, auth_start)
            if last_at > auth_start:
                out.append(text[out_pos:auth_start])
                out.append(_REDACTED)
                out_pos = last_at
            pos = max(auth_end, auth_start)
        if out_pos:
            out.append(text[out_pos:])
            text = "".join(out)
            low = text.translate(_ASCII_LOWER_TRANS)

    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text

    # Bare `user:pass@host` (including %3A/%40 and %253A/%2540), preserving git_ssh and mailto:.
    n = len(text)
    out = []
    out_pos = 0
    pos = 0
    while pos < n:
        am = _AT_TOKEN_RE.search(low, pos)
        if am is None:
            break
        at_pos = am.start()
        after = am.end()
        if after >= n or not (text[after].isalnum() or text[after] in ".["):
            pos = after
            continue
        # Scan backward strictly down to out_pos (never rescan earlier bytes -> O(N)).
        tstart = at_pos
        while tstart > out_pos:
            ch = text[tstart - 1]
            if ch in _BARE_STOP_CHARS:
                break
            tstart -= 1
        token = low[tstart:at_pos]
        # Skip already-redacted URI authority `[REDACTED]@host`.
        if token == "[redacted]":
            pos = after
            continue
        colon_idx = token.find(":")
        colon_len = 1
        if colon_idx == -1:
            colon_idx = token.find("%3a")
            colon_len = 3
        if colon_idx == -1:
            colon_idx = token.find("%253a")
            colon_len = 5
        if colon_idx <= 0 or colon_idx + colon_len >= len(token):
            pos = after
            continue
        prefix = token[:colon_idx]
        if prefix in _BENIGN_COLON_PREFIXES:
            # Only preserve benign URI schemes when there is no second colon (e.g. mailto:alice@example.com).
            rest = token[colon_idx + colon_len :]
            if ":" not in rest and "%3a" not in rest and "%253a" not in rest:
                pos = after
                continue
        out.append(text[out_pos:tstart])
        out.append(_REDACTED)
        out_pos = at_pos
        pos = after
    out.append(text[out_pos:])
    return "".join(out)


def _find_param_value_end(text: str, low: str, start: int) -> int:
    n = len(text)
    i = start
    if text.startswith("[" + _REDACTED, i):
        i += len(_REDACTED) + 1
        while i < n and text[i] == "]":
            i += 1
    elif text.startswith(_REDACTED, i):
        i += len(_REDACTED)
    while i < n:
        hit = _PARAM_STOP_RE.search(text, i)
        if hit is None:
            i = n
            break
        i = hit.start()
        ch = text[i]
        if ch in _STOP_VALUE_CHARS or ch in ("&", ";", "#"):
            break
        if ch == "\\":
            if i + 1 < n and text[i + 1] in ("n", "r", "t", '"'):
                break
            i += 1
            continue
        if ch == "%":
            tlen = _match_pct_token(low, i, ("%26", "%3b", "%23", "%20", "%2526", "%253b", "%2523", "%2520"))
            if tlen:
                break
            i += 1
            continue
        break
    return _consume_smuggled_marker_tail(text, i)


def _redact_params(text: str) -> str:
    if "=" not in text and "%3d" not in text and "%3D" not in text and "%253d" not in text and "%253D" not in text:
        return text
    n = len(text)
    low = text.translate(_ASCII_LOWER_TRANS)
    out: List[str] = []
    pos = 0
    while pos < n:
        m = _PARAM_EQ_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        name = m.group(1)
        n_end = m.end(1)
        if not _is_secret_name(name):
            out.append(text[pos:n_end])
            pos = n_end
            continue
        if text[n_end] == "=":
            eq_tok = "="
        elif low.startswith("%253d", n_end):
            eq_tok = text[n_end : n_end + 5]
        elif low.startswith("%3d", n_end):
            eq_tok = text[n_end : n_end + 3]
        else:
            out.append(text[pos:n_end])
            pos = n_end
            continue
        vstart = n_end + len(eq_tok)
        if vstart >= n:
            out.append(text[pos:vstart])
            pos = vstart
            continue
        # Handle `// [REDACTED]` smuggling right after `=`.
        if text.startswith("//", vstart):
            smug_end = _consume_smuggled_marker_tail(text, vstart)
            if smug_end > vstart:
                out.append(text[pos:vstart])
                out.append(_REDACTED)
                pos = smug_end
                continue
        vend = _find_param_value_end(text, low, vstart)
        if vend <= vstart:
            out.append(text[pos:vstart])
            pos = vstart
            continue
        out.append(text[pos:vstart])
        out.append(_REDACTED)
        pos = vend
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    if ("slack.com" in text or "SLACK.COM" in text) or "hooks.slack.com" in text.translate(_ASCII_LOWER_TRANS):
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    if (
        "eyJ" in text
        or "xox" in text
        or "gh" in text
        or "AIza" in text
        or "ya29." in text
        or "sk" in text
        or "rk_" in text
        or "pk_" in text
        or "glpat-" in text
        or "SG." in text
        or "npm_" in text
        or "pypi-" in text
        or "hf_" in text
        or "mfa." in text
        or ":AA" in text
        or "tskey-" in text
        or "lin_api_" in text
        or "dop_v1_" in text
        or "sbp_" in text
        or "AKIA" in text
        or "ASIA" in text
        or "AGPA" in text
        or "AIDA" in text
        or "AROA" in text
        or "AIPA" in text
        or "ANPA" in text
        or "ANVA" in text
        or "." in text
    ):
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    return text


def _sanitize_diagnostic(value: object, max_len: Optional[int] = None) -> str:
    """O(N), idempotent diagnostic sanitizer for untrusted output and messages."""
    if value is None:
        return ""
    if type(value) is bytes:
        text = value.decode("utf-8", errors="replace")
    elif type(value) is str:
        text = value
    else:
        text = str(value)
    text = _strip_ansi_and_controls(text)
    text = _redact_pem_and_der(text)
    text = _redact_headers_and_kv(text)
    text = _redact_auth_schemes_and_cli(text)
    text = _redact_uris_and_bare_userinfo(text)
    text = _redact_params(text)
    text = _redact_token_prefixes(text)
    if "[[" in text:
        text = _REDACTED_SMUGGLE_RE.sub(_REDACTED, text)
    if max_len is not None and len(text) > max_len:
        text = text[:max_len] + "...[truncated]"
    return text


def _has_unsafe_control(value: str) -> bool:
    if _CONTROL_RE.search(value) is not None:
        return True
    for ch in value:
        if ord(ch) > 0x9F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _validate_nonempty_str(value: object, name: str, max_len: int = _MAX_IDENTIFIER_LEN) -> str:
    if type(value) is not str:
        raise ValueError("%s must be a string" % name)
    if not value or value != value.strip():
        raise ValueError("%s must be non-empty and trimmed" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (name, max_len))
    if _has_unsafe_control(value):
        raise ValueError("%s contains forbidden control characters" % name)
    return value


def _validate_package(value: object, name: str = "package") -> str:
    pkg = _validate_nonempty_str(value, name)
    if pkg.startswith("-"):
        raise ValueError("%s must not start with '-'" % name)
    if _SHELL_META_RE.search(pkg) is not None or "/" in pkg or ".." in pkg:
        raise ValueError("%s contains forbidden characters" % name)
    if _PACKAGE_RE.match(pkg) is None:
        raise ValueError("%s is not a valid Android package id" % name)
    return pkg


def _validate_host_or_ipv4(host: str, name: str) -> None:
    if not host or host.startswith("-") or ".." in host:
        raise ValueError("%s has invalid host" % name)
    if _HOSTNAME_RE.match(host) is None:
        raise ValueError("%s has invalid host" % name)
    for label in host.split("."):
        if not label or label.startswith("-") or label.endswith("-"):
            raise ValueError("%s has invalid host label" % name)


def _validate_port(port_text: str, name: str) -> None:
    if not port_text or _ASCII_DIGITS_RE.match(port_text) is None:
        raise ValueError("%s has invalid port" % name)
    if len(port_text) > 1 and port_text[0] == "0":
        raise ValueError("%s has invalid port" % name)
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError("%s port must be in 1..65535" % name)


def _validate_device(value: object) -> str:
    device = _validate_nonempty_str(value, "device")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if "/" in device or "\\" in device or ".." in device:
        raise ValueError("device contains forbidden path characters")
    bracket_match = _BRACKET_HOSTPORT_RE.match(device)
    if bracket_match is not None:
        try:
            ipaddress.IPv6Address(bracket_match.group(1))
        except ValueError:
            raise ValueError("device has invalid IPv6 address")
        _validate_port(bracket_match.group(2), "device")
        return device
    if _SHELL_META_RE.search(device) is not None or _DEVICE_SAFE_RE.match(device) is None:
        raise ValueError("device contains forbidden characters")
    return device


def _validate_target(value: object) -> str:
    target = _validate_nonempty_str(value, "target")
    if target.startswith("-"):
        raise ValueError("target must not start with '-'")
    if " " in target or "/" in target or "\\" in target:
        raise ValueError("target contains forbidden characters")
    bracket_match = _BRACKET_HOSTPORT_RE.match(target)
    if bracket_match is not None:
        try:
            ipaddress.IPv6Address(bracket_match.group(1))
        except ValueError:
            raise ValueError("target has invalid IPv6 address")
        _validate_port(bracket_match.group(2), "target")
        return target
    if _SHELL_META_RE.search(target) is not None:
        raise ValueError("target contains forbidden characters")
    if ":" in target:
        host, sep, port_text = target.partition(":")
        if not sep or ":" in port_text:
            raise ValueError("target has invalid host:port format")
        _validate_host_or_ipv4(host, "target")
        _validate_port(port_text, "target")
    else:
        _validate_host_or_ipv4(target, "target")
    return target


def _validate_targets(value: object, allow_tuple: bool = False) -> List[str]:
    if type(value) is list:
        items = value
    elif allow_tuple and type(value) is tuple:
        items = list(value)
    else:
        raise ValueError("targets must be a list")
    if len(items) > _MAX_TARGETS:
        raise ValueError("targets exceeds maximum count (%d)" % _MAX_TARGETS)
    return [_validate_target(item) for item in items]


def _validate_bool(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % name)
    return value


def _validate_timeout(value: object) -> Union[int, float]:
    if type(value) is int:
        if value <= 0 or value > _MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be in 1..%d" % _MAX_TIMEOUT_SECONDS)
        return value
    if type(value) is float:
        if not math.isfinite(value) or value <= 0.0 or value > float(_MAX_TIMEOUT_SECONDS):
            raise ValueError("timeout must be finite and in (0, %d]" % _MAX_TIMEOUT_SECONDS)
        return value
    raise ValueError("timeout must be an int or float")


def _validate_tmpdir(value: object) -> str:
    tmpdir = _validate_nonempty_str(value, "tmpdir", max_len=4096)
    if not os.path.isabs(tmpdir):
        raise ValueError("tmpdir must be an absolute path")
    if ".." in tmpdir.split(os.sep):
        raise ValueError("tmpdir must not contain '..' path segments")
    try:
        st = os.lstat(tmpdir)
    except OSError as exc:
        raise ValueError("tmpdir is not accessible: %s" % exc.strerror)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("tmpdir must be a non-symlink directory")
    return tmpdir


def _fsync_ignore_unsupported(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _IGNORED_FSYNC_ERRNOS:
            raise


def _fsync_directory(dir_path: str) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        dir_fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno in _IGNORED_FSYNC_ERRNOS:
            return
        raise
    try:
        _fsync_ignore_unsupported(dir_fd)
    finally:
        os.close(dir_fd)


def _write_temp_config(tmpdir: str, content: str) -> str:
    if type(content) is not str:
        raise ValueError("config content must be a string")
    if len(content) > _MAX_CONFIG_BYTES:
        raise ValueError("config content exceeds byte limit")
    try:
        payload = content.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise ValueError("config content contains invalid UTF-8")
    if len(payload) > _MAX_CONFIG_BYTES:
        raise ValueError("config content exceeds byte limit")

    fd, tmp_path = tempfile.mkstemp(prefix="stayturgid-peer-", suffix=".json", dir=tmpdir)
    keep = False
    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("temporary staging file is not a regular file")
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                chunk = os.write(fd, view[written:])
                if chunk <= 0:
                    raise OSError(errno.EIO, "short write to staging file")
                written += chunk
            _fsync_ignore_unsupported(fd)
        finally:
            os.close(fd)
        _fsync_directory(tmpdir)
        keep = True
        return tmp_path
    finally:
        if not keep:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _decode_json_string(text: str, start: int, collect: bool) -> Optional[Tuple[str, int]]:
    n = len(text)
    if start >= n or text[start] != '"':
        return None
    pos = start + 1
    parts: Optional[List[str]] = [] if collect else None
    while pos < n:
        m = _JSON_STR_CHUNK_RE.search(text, pos)
        if m is None:
            return None
        if parts is not None and m.start() > pos:
            parts.append(text[pos : m.start()])
        ch = m.group(0)
        if ch == '"':
            return ("".join(parts) if parts is not None else "", m.end())
        if ch != "\\":
            return None
        esc_pos = m.end()
        if esc_pos >= n:
            return None
        esc = text[esc_pos]
        mapped = _JSON_ESCAPES.get(esc)
        if mapped is not None:
            if parts is not None:
                parts.append(mapped)
            pos = esc_pos + 1
            continue
        if esc != "u" or esc_pos + 5 > n:
            return None
        hex1 = text[esc_pos + 1 : esc_pos + 5]
        if _HEX4_RE.match(hex1) is None:
            return None
        code = int(hex1, 16)
        if 0xD800 <= code <= 0xDBFF:
            if esc_pos + 11 > n or text[esc_pos + 5 : esc_pos + 7] != "\\u":
                return None
            hex2 = text[esc_pos + 7 : esc_pos + 11]
            if _HEX4_RE.match(hex2) is None:
                return None
            low = int(hex2, 16)
            if not (0xDC00 <= low <= 0xDFFF):
                return None
            if parts is not None:
                parts.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
            pos = esc_pos + 11
            continue
        if 0xDC00 <= code <= 0xDFFF:
            return None
        if parts is not None:
            parts.append(chr(code))
        pos = esc_pos + 5
    return None


def _parse_json_number_end(text: str, pos: int) -> int:
    m = _JSON_NUMBER_RE.match(text, pos)
    if m is None:
        return -1
    int_part = m.group(2)
    frac_part = m.group(3)
    exp_part = m.group(4)
    if len(int_part) > _MAX_JSON_INT_DIGITS:
        return -1
    if frac_part is not None and len(frac_part) > _MAX_JSON_FRAC_DIGITS:
        return -1
    if exp_part is not None:
        digits = exp_part[1:] if exp_part[0] in ("+", "-") else exp_part
        stripped = digits.lstrip("0")
        if len(stripped) > 3:
            return -1
        if stripped and int(stripped) > _MAX_JSON_EXP:
            return -1
    if frac_part is not None or exp_part is not None:
        try:
            fval = float(m.group(0))
        except ValueError:
            return -1
        if not math.isfinite(fval):
            return -1
    return m.end()


def _skip_json_ws(text: str, pos: int) -> int:
    m = _JSON_WS_RE.match(text, pos)
    return m.end() if m is not None else pos


def _prevalidate_json_object(text: str) -> bool:
    """Iterative O(N) JSON validator enforcing bounds, strict UTF-16, finite numbers, and unique keys."""
    n = len(text)
    if n == 0 or n > _MAX_CONFIG_BYTES:
        return False
    try:
        raw = text.encode("utf-8", "strict")
    except UnicodeEncodeError:
        return False
    if len(raw) > _MAX_CONFIG_BYTES:
        return False

    pos = _skip_json_ws(text, 0)
    if pos >= n or text[pos] != "{":
        return False
    stack: List[Tuple[int, Optional[Set[str]]]] = [(_J_OBJ_START_OR_END, set())]
    pos += 1
    nodes = 1

    while stack:
        pos = _skip_json_ws(text, pos)
        if pos >= n:
            return False
        state, seen_keys = stack[-1]
        ch = text[pos]

        if state == _J_OBJ_START_OR_END:
            if ch == "}":
                stack.pop()
                pos += 1
                continue
            decoded = _decode_json_string(text, pos, collect=True)
            if decoded is None or seen_keys is None:
                return False
            key, pos = decoded
            if key in seen_keys:
                return False
            seen_keys.add(key)
            stack[-1] = (_J_OBJ_COLON, seen_keys)
            continue

        if state == _J_OBJ_KEY:
            decoded = _decode_json_string(text, pos, collect=True)
            if decoded is None or seen_keys is None:
                return False
            key, pos = decoded
            if key in seen_keys:
                return False
            seen_keys.add(key)
            stack[-1] = (_J_OBJ_COLON, seen_keys)
            continue

        if state == _J_OBJ_COLON:
            if ch != ":":
                return False
            pos += 1
            stack[-1] = (_J_OBJ_VAL, seen_keys)
            continue

        if state == _J_OBJ_COMMA_OR_END:
            if ch == ",":
                pos += 1
                stack[-1] = (_J_OBJ_KEY, seen_keys)
                continue
            if ch == "}":
                stack.pop()
                pos += 1
                continue
            return False

        if state == _J_ARR_START_OR_END:
            if ch == "]":
                stack.pop()
                pos += 1
                continue
            stack[-1] = (_J_ARR_COMMA_OR_END, None)
        elif state == _J_ARR_COMMA_OR_END:
            if ch == ",":
                pos += 1
                stack[-1] = (_J_ARR_VAL, None)
                continue
            if ch == "]":
                stack.pop()
                pos += 1
                continue
            return False
        elif state == _J_OBJ_VAL:
            stack[-1] = (_J_OBJ_COMMA_OR_END, seen_keys)
        elif state == _J_ARR_VAL:
            stack[-1] = (_J_ARR_COMMA_OR_END, None)
        else:
            return False

        nodes += 1
        if nodes > _MAX_JSON_NODES:
            return False
        if ch == "{":
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            stack.append((_J_OBJ_START_OR_END, set()))
            pos += 1
        elif ch == "[":
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            stack.append((_J_ARR_START_OR_END, None))
            pos += 1
        elif ch == '"':
            decoded_val = _decode_json_string(text, pos, collect=False)
            if decoded_val is None:
                return False
            pos = decoded_val[1]
        elif text.startswith("true", pos):
            pos += 4
        elif text.startswith("false", pos):
            pos += 5
        elif text.startswith("null", pos):
            pos += 4
        elif ch == "-" or ("0" <= ch <= "9"):
            num_end = _parse_json_number_end(text, pos)
            if num_end == -1:
                return False
            pos = num_end
        else:
            return False

    pos = _skip_json_ws(text, pos)
    return pos == n


def _reject_json_constant(token: str) -> Any:
    raise ValueError("invalid JSON constant: %s" % token)


def _strict_object_pairs(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = val
    return result


def desired_config(targets: object, shizuku_package: object) -> Dict[str, Any]:
    validated_targets = _validate_targets(targets, allow_tuple=True)
    validated_shizuku = _validate_package(shizuku_package, "shizuku_package")
    return {
        "shizuku_pkg": validated_shizuku,
        "targets": validated_targets,
    }


def parse_config(text: object) -> Optional[Dict[str, Any]]:
    if type(text) is not str:
        return None
    if not _prevalidate_json_object(text):
        return None
    try:
        value = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_json_constant,
        )
    except (TypeError, ValueError):
        return None
    return value if type(value) is dict else None


def external_config_path(package: object) -> str:
    validated_package = _validate_package(package, "package")
    return "/sdcard/Android/data/%s/files/peer.json" % validated_package


def _fail_sanitized(module: Any, prefix: str, detail: object) -> None:
    sanitized = _sanitize_diagnostic(detail, max_len=_MAX_DIAGNOSTIC_LEN)
    module.fail_json(msg="%s%s" % (prefix, sanitized))


def install_config(module: Any, device: object, package: object, content: object) -> str:
    try:
        validated_device = _validate_device(device)
        validated_package = _validate_package(package, "package")
        destination = external_config_path(validated_package)
        tmpdir = _validate_tmpdir(module.tmpdir)
        timeout = _validate_timeout(DEFAULT_SLOW_TIMEOUT)
    except ValueError as exc:
        _fail_sanitized(module, "native-agent config validation failed: ", str(exc))
        raise

    staging = "/data/local/tmp/stayturgid-peer.json"
    safe_device = _sanitize_diagnostic(validated_device)
    try:
        if type(content) is not str:
            raise ValueError("config content must be a string")
        tmp_path = _write_temp_config(tmpdir, content)
    except (OSError, ValueError) as exc:
        _fail_sanitized(module, "native-agent config local staging failed: ", str(exc))
        raise

    try:
        sys.stderr.write("🚨📱🚨 USING — %s — push native-agent peer config — ~3 min\n" % safe_device)
        rc, _out, err = run_command_with_timeout(
            module.run_command,
            ["adb", "-s", validated_device, "push", tmp_path, staging],
            timeout=timeout,
            get_bin_path_fn=module.get_bin_path,
        )
        sys.stderr.write("🟢📱🟢 FREE — %s — push native-agent peer config complete\n" % safe_device)
        if rc != 0:
            _fail_sanitized(module, "native-agent config staging failed: ", normalize_adb_output(err))
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    directory = destination.rsplit("/", 1)[0]
    staged_dest = destination + ".tmp"
    remote_cmd = "mkdir -p -- %s && cp -- %s %s && mv -f -- %s %s; rc=$?; rm -f -- %s %s; exit $rc" % tuple(
        shlex.quote(path) for path in (directory, staging, staged_dest, staged_dest, destination, staged_dest, staging)
    )
    rc, _out, err = adb_shell(module.run_command, validated_device, remote_cmd)
    if rc != 0:
        _fail_sanitized(
            module,
            "native-agent config install failed at %s: " % destination,
            normalize_adb_output(err),
        )
    return destination


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            package=dict(type="str", default="org.stayturgid.agent"),
            targets=dict(type="list", elements="str", required=True),
            shizuku_package=dict(type="str", default="moe.shizuku.privileged.api"),
            connect=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        package = _validate_package(module.params["package"], "package")
        targets = _validate_targets(module.params["targets"], allow_tuple=False)
        shizuku_package = _validate_package(module.params["shizuku_package"], "shizuku_package")
        connect = _validate_bool(module.params["connect"], "connect")
        destination = external_config_path(package)
        wanted = desired_config(targets, shizuku_package)
    except ValueError as exc:
        _fail_sanitized(module, "invalid parameter: ", str(exc))
        return

    if connect and not module.check_mode:
        adb_connect(module.run_command, device)
    if not package_installed(module.run_command, device, package):
        _fail_sanitized(module, "", "%s is not installed on %s" % (package, device))
        return

    rc, out, _err = adb_shell(module.run_command, device, "cat -- %s" % shlex.quote(destination))
    current = parse_config(normalize_adb_output(out)) if rc == 0 else None
    if current == wanted:
        module.exit_json(changed=False, path=destination)
        return
    if module.check_mode:
        module.exit_json(changed=True, path=destination)
        return

    content = json.dumps(wanted, indent=2, sort_keys=True) + "\n"
    install_config(module, device, package, content)

    rc, out, err = adb_shell(module.run_command, device, "cat -- %s" % shlex.quote(destination))
    actual = parse_config(normalize_adb_output(out)) if rc == 0 else None
    if actual != wanted:
        _fail_sanitized(
            module,
            "native-agent config verification failed at %s: " % destination,
            normalize_adb_output(err or out),
        )
        return
    module.exit_json(changed=True, path=destination)


if __name__ == "__main__":
    main()
