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
    r"x[-_]api[-_]?key|api[-_ ]?key|"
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
        "private_mac",
        "private_hash",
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
        "oauth2_bearer",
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
    "_bearer",
)

_IDENT_COLON_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_-]{1,63})(?=(?:\\[\"']|[\"'])?[ \t]*:(?!//))")
_PARAM_EQ_RE = re.compile(
    r"(?:(?<=%253[fF])|(?<=%2526)|(?<=%253[bB])|(?<=%2523)|(?<=%3[fF])|(?<=%26)|(?<=%3[bB])|(?<=%23)|(?<![A-Za-z0-9_.-]))"
    r"([A-Za-z][A-Za-z0-9_-]{1,63})"
    r"(?=(?:[ \t]*=(?!=)|%3[dD]|%253[dD]))"
)
_BLOCK_SCALAR_HEADER_RE = re.compile(r"^[|>](?:[1-9][+-]?|[+-][1-9]?)?(?:[ \t]+#.*)?$")
_REDACTED_ATTACHED_RE = re.compile(r"REDACTED[ \t]*\]+[A-Za-z0-9_-]")
_PUTTY_PPK_HINT_RE = re.compile(r"(?i)putty-user-key-file-")
_CMD_SEP_RE = re.compile(r"[\n;|&]")
_CLI_VAL_STOP_RE = re.compile(r"[ \t\n\"';&|)\]]")
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    r"--(?:(?:access|auth|refresh|id|api|session|bearer|private|deploy|job)[-_])?token|"
    r"--(?:x[-_])?api[-_]?key|"
    r"--(?:client[-_]|webhook[-_])?secret|"
    r"--(?:proxy[-_])?(?:password|passwd|passphrase|pass)|"
    r"--(?:oauth2[-_])?bearer|--auth|--private[-_]key|--proxy[-_]user|--user|"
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
_URI_MARKER_RE = re.compile(r"(?::\\/\\/|:\/\/|%3a%2f%2f|%253a%252f%252f)|(?:\/\/|\\\/\\\/|%2f%2f|%252f%252f)")
_AT_TOKEN_RE = re.compile(r"@|%40|%2540")
_UNSAFE_OR_NONASCII_RE = re.compile(r"[^\t\n\x20-\x7e]")
_AUTH_SCAN_RE = re.compile(r"[@%\\ \t\n\"')\]>}<,/?#]")
_PARAM_STOP_RE = re.compile(r"[ \t\n\"')\]>}<,&;#\\%]")
_SLACK_HINT_RE = re.compile(r"(?i)hooks\.slack\.com")
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(hooks\.slack\.com(?:/|\\/|%2f|%252f)(?:services|workflows|triggers)(?:/|\\/|%2f|%252f))"
    r"[A-Za-z0-9_./\\%=-]+"
)
_DISCORD_HINT_RE = re.compile(r"(?i)discord(?:app)?\.com")
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)((?:(?:ptb|canary)\.)?discord(?:app)?\.com"
    r"(?:/|\\/|%2f|%252f)api(?:/|\\/|%2f|%252f)(?:v[0-9]+(?:/|\\/|%2f|%252f))?"
    r"webhooks(?:/|\\/|%2f|%252f))"
    r"[0-9]{1,32}(?:/|\\/|%2f|%252f)[A-Za-z0-9_.-]{8,}"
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
    r"|(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{18,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}(?![A-Za-z0-9_-])"
    r"|\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b"
    r"|\btskey-(?:auth|api|client)-[A-Za-z0-9_-]{12,}\b"
    r"|\blin_api_[A-Za-z0-9]{20,}\b"
    r"|\bdop_v1_[a-f0-9]{64}\b"
    r"|\bsbp_[a-f0-9]{40}\b)"
)
_STOP_VALUE_CHARS = frozenset(" \t\n\"')]>}<,")
_BARE_STOP_CHARS = frozenset(" \t\n\"'()[]<>\\{},;=/?#@")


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


def _redact_putty_ppk(text: str) -> str:
    """Redact PuTTY Private Key (.ppk v1/v2/v3) blocks in strict O(N)."""
    if _PUTTY_PPK_HINT_RE.search(text) is None:
        return text
    low = text.translate(_ASCII_LOWER_TRANS)
    finder = _NeedleFinder(low)
    out: List[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        start = finder.find("putty-user-key-file-", pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        out.append(_REDACTED)
        body_start = start + 20
        blank = finder.find("\n\n", body_start)
        mac = finder.find("private-mac:", body_start)
        phash = finder.find("private-hash:", body_start)
        end_tag = -1
        end_tag_len = 0
        if mac != -1 and (blank == -1 or mac < blank):
            end_tag = mac
            end_tag_len = 12
        if phash != -1 and (blank == -1 or phash < blank):
            if end_tag == -1 or phash < end_tag:
                end_tag = phash
                end_tag_len = 13
        if end_tag != -1:
            p = end_tag + end_tag_len
            while p < n and text[p] in (" ", "\t"):
                p += 1
            while p < n and text[p] not in ("\n", '"', "'"):
                if text[p] == "\\" and p + 1 < n and text[p + 1] in ("n", "r", '"'):
                    break
                p += 1
            pos = p
            continue
        if blank != -1:
            pos = blank
            continue
        if start > 0 and text[start - 1] in ('"', "'"):
            pos = _find_closing_quote(text, body_start, text[start - 1], escaped_quote=False)
            continue
        pos = n
    return "".join(out)


def _redact_pem_and_der(text: str) -> str:
    text = _redact_putty_ppk(text)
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
    if "MII" in joined:
        joined = _DER_BASE64_RE.sub(_REDACTED, joined)
    if "308" in joined:
        joined = _DER_HEX_RE.sub(_REDACTED, joined)
    return joined


def _looks_like_smuggled_secret_token(tok: str) -> bool:
    """Return True for high-entropy standalone tokens smuggled after `[REDACTED] `."""
    tlen = len(tok)
    if tlen < 8:
        return False
    if tok[0] in ("-", ".", "/", "\\", "[", "{", "(", '"', "'"):
        return False
    has_lower = False
    has_digit = False
    has_internal_upper = False
    for idx, ch in enumerate(tok):
        if ch in ("=", ":", "/", "\\", "@", "?", "#", ",", ";", "(", ")", "[", "]", "{", "}", '"', "'"):
            if ch == "=" and idx >= tlen - 2 and tok[idx:] == "=" * (tlen - idx):
                continue
            return False
        if "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            if idx > 0 and has_lower:
                has_internal_upper = True
        elif "0" <= ch <= "9":
            has_digit = True
    return has_lower and (has_digit or has_internal_upper)


def _normalize_redacted_markers(text: str) -> str:
    """Collapse `[[REDACTED]]`, `[ REDACTED ]`, and `[REDACTED]secret` smuggling in O(N)."""
    if "REDACTED" not in text:
        return text
    has_dbl_slash_sp = "//" in text and ("] " in text or "]\t" in text)
    if (
        not has_dbl_slash_sp
        and "[[" not in text
        and "]]" not in text
        and "[ " not in text
        and " ]" not in text
        and "[\t" not in text
        and "\t]" not in text
        and _REDACTED_ATTACHED_RE.search(text) is None
    ):
        return text
    n = len(text)
    out: List[str] = []
    out_pos = 0
    scan_floor = 0
    pos = 0
    while pos < n:
        rpos = text.find("REDACTED", pos)
        if rpos == -1:
            break
        left = rpos
        while left > scan_floor and text[left - 1] in (" ", "\t"):
            left -= 1
        left_br = left
        while left_br > scan_floor and text[left_br - 1] == "[":
            left_br -= 1
        right = rpos + 8
        while right < n and text[right] in (" ", "\t"):
            right += 1
        right_br = right
        while right_br < n and text[right_br] == "]":
            right_br += 1
        matched = min(left - left_br, right_br - right)
        if matched > 0:
            l_start = left - matched
            r_end = right + matched
            end = r_end
            while end < n and (text[end].isalnum() or text[end] in ("_", "-")):
                end += 1
            if end == r_end and has_dbl_slash_sp and end < n and text[end] in (" ", "\t"):
                pre = l_start
                while pre > scan_floor and text[pre - 1] in (" ", "\t"):
                    pre -= 1
                if pre >= scan_floor + 2 and text[pre - 2 : pre] == "//":
                    sp = end
                    while sp < n and text[sp] in (" ", "\t"):
                        sp += 1
                    tok_end = sp
                    while (
                        tok_end < n and text[tok_end] not in _STOP_VALUE_CHARS and text[tok_end] not in ("&", ";", "#")
                    ):
                        tok_end += 1
                    if _looks_like_smuggled_secret_token(text[sp:tok_end]):
                        end = tok_end
            if l_start != rpos - 1 or end != rpos + 9:
                out.append(text[out_pos:l_start])
                out.append(_REDACTED)
                out_pos = end
            scan_floor = max(out_pos, end)
            pos = max(end, rpos + 8)
        else:
            scan_floor = rpos + 8
            pos = rpos + 8
    if not out_pos:
        return text
    out.append(text[out_pos:])
    return "".join(out)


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
            attached_start = pos
            while pos < n and text[pos] not in _STOP_VALUE_CHARS and text[pos] not in ("&", ";", "#"):
                pos += 1
            if pos == attached_start:
                sp = pos
                while sp < n and text[sp] in (" ", "\t"):
                    sp += 1
                if sp > pos and sp < n:
                    tok_end = sp
                    while (
                        tok_end < n and text[tok_end] not in _STOP_VALUE_CHARS and text[tok_end] not in ("&", ";", "#")
                    ):
                        tok_end += 1
                    if _looks_like_smuggled_secret_token(text[sp:tok_end]):
                        pos = tok_end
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
    out_pos = 0
    while pos < n:
        m = _HEADER_NAME_RE.search(text, pos)
        if m is None:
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
            pos = name_end
            continue
        base_indent = _line_indent(text, name_start)
        val_start = colon_pos + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if val_start >= n or text[val_start] == "\n":
            consumed = _consume_indented_lines(text, val_start, base_indent, allow_blank_bridge=True)
            if consumed == val_start:
                pos = val_start
                continue
            out.append(text[out_pos:val_start])
            out.append(_REDACTED)
            out_pos = consumed
            pos = consumed
            continue
        rep, rstart, rend = _consume_header_or_yaml_value(text, val_start, base_indent, is_yaml_key=False)
        if rend - rstart != len(rep) or text[rstart:rend] != rep:
            out.append(text[out_pos:rstart])
            out.append(rep)
            out_pos = rend
        pos = rend
    if out_pos:
        out.append(text[out_pos:])
        text = "".join(out)

    # Pass B: YAML / JSON secret keys (including block scalars and quoted/escaped values).
    out = []
    n = len(text)
    pos = 0
    out_pos = 0
    while pos < n:
        m = _IDENT_COLON_RE.search(text, pos)
        if m is None:
            break
        key_start, key_end = m.span(1)
        key = text[key_start:key_end]
        if not _is_secret_name(key):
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
            pos = key_end
            continue
        # Skip URL schemes like `token://` or `key://` (handled by URI pass).
        if p + 1 < n and text[p + 1 : p + 3] == "//":
            pos = p + 1
            continue
        val_start = p + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        base_indent = _line_indent(text, key_start)
        if val_start >= n or text[val_start] == "\n":
            consumed = _consume_indented_lines(text, val_start, base_indent, allow_blank_bridge=True)
            if consumed == val_start:
                pos = val_start
                continue
            out.append(text[out_pos:val_start])
            out.append(_REDACTED)
            out_pos = consumed
            pos = consumed
            continue
        rep, rstart, rend = _consume_header_or_yaml_value(text, val_start, base_indent, is_yaml_key=True)
        if rend - rstart != len(rep) or text[rstart:rend] != rep:
            out.append(text[out_pos:rstart])
            out.append(rep)
            out_pos = rend
        pos = rend
    if not out_pos:
        return text
    out.append(text[out_pos:])
    return "".join(out)


def _consume_cli_value(text: str, pos: int) -> Tuple[int, int]:
    n = len(text)
    if pos >= n:
        return pos, pos
    first = text[pos]
    if first in ('"', "'"):
        end = _find_closing_quote(text, pos + 1, first, escaped_quote=False)
        return pos + 1, end
    if first == "\\" and pos + 1 < n and text[pos + 1] == '"':
        end = _find_closing_quote(text, pos + 2, '"', escaped_quote=True)
        return pos + 2, end
    start = pos
    if first == "/" and pos + 1 < n and text[pos + 1] == "/":
        smuggled_end = _consume_smuggled_marker_tail(text, pos)
        if smuggled_end > pos:
            return start, smuggled_end
    hit = _CLI_VAL_STOP_RE.search(text, pos)
    end = hit.start() if hit is not None else n
    if first == "[" and end < n and text[end] == "]":
        if text[start:end].startswith(_REDACTED[:-1]) or text[start:end].startswith("[" + _REDACTED[:-1]):
            while end < n and text[end] == "]":
                end += 1
            hit2 = _CLI_VAL_STOP_RE.search(text, end)
            end = hit2.start() if hit2 is not None else n
    if end - start == len(_REDACTED) and text[start:end] == _REDACTED:
        sp = end
        while sp < n and text[sp] in (" ", "\t"):
            sp += 1
        if sp > end and sp < n:
            hit_next = _CLI_VAL_STOP_RE.search(text, sp)
            tok_end = hit_next.start() if hit_next is not None else n
            if _looks_like_smuggled_secret_token(text[sp:tok_end]):
                end = tok_end
    if end + 1 < n and text[end] == "/" and text[end + 1] == "/":
        end = _consume_smuggled_marker_tail(text, end)
    return start, end


def _extract_command_head(text: str, cmd_start: int) -> str:
    """Return lowercased basename of the first command token starting at cmd_start."""
    n = len(text)
    i = cmd_start
    while i < n and text[i] in (" ", "\t"):
        i += 1
    end = i
    while end < n and text[end] not in (" ", "\t", "\n", ";", "|", "&", '"', "'"):
        end += 1
    return text[i:end].translate(_ASCII_LOWER_TRANS).rsplit("/", 1)[-1]


def _redact_auth_schemes_and_cli(text: str) -> str:
    if " " not in text and "\t" not in text and "-" not in text:
        return text
    # Standalone auth schemes.
    if " " in text or "\t" in text:
        out: List[str] = []
        n = len(text)
        pos = 0
        out_pos = 0
        while pos < n:
            m = _AUTH_SCHEME_RE.search(text, pos)
            if m is None:
                break
            scheme = m.group(1).translate(_ASCII_LOWER_TRANS)
            _s_start, s_end = m.span(1)
            p = s_end
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if p == s_end or p >= n or text[p] == "\n":
                pos = s_end
                continue
            # Avoid touching `token=foo` or `Bearer:`: handled elsewhere, except `Bearer` with value.
            if text[p] in (":", "="):
                pos = s_end
                continue
            if scheme == "digest":
                line_end = text.find("\n", p)
                if line_end == -1:
                    line_end = n
                snippet = text[p:line_end]
                low_snip = snippet.translate(_ASCII_LOWER_TRANS)
                if "=" in snippet or low_snip.startswith("[redacted]") or low_snip.startswith("[[redacted]]"):
                    out.append(text[out_pos:p])
                    out.append(_REDACTED)
                    out_pos = line_end
                    pos = line_end
                    continue
                pos = s_end
                continue
            if scheme in ("hawk", "aws4-hmac-sha256"):
                line_end = text.find("\n", p)
                if line_end == -1:
                    line_end = n
                if "=" in text[p:line_end] or text[p:line_end].startswith(_REDACTED):
                    out.append(text[out_pos:p])
                    out.append(_REDACTED)
                    out_pos = line_end
                    pos = line_end
                    continue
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
                    or _looks_like_smuggled_secret_token(val)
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
                if vend - vstart != len(_REDACTED) or val != _REDACTED:
                    out.append(text[out_pos:vstart])
                    out.append(_REDACTED)
                    out_pos = vend
                pos = vend
            else:
                pos = s_end
        if out_pos:
            out.append(text[out_pos:])
            text = "".join(out)

    if "-" not in text:
        return text

    # CLI flags (--token, --api-key, --password, --user, --proxy-user, -u, -U).
    # Monotonic separator cursor ensures strict O(N) command-head tracking even on `-u ` * N.
    out = []
    n = len(text)
    pos = 0
    out_pos = 0
    cmd_start = 0
    cmd_tool: Optional[str] = None
    sep_chars = tuple(c for c in ("\n", ";", "|", "&") if c in text)
    next_sep = n if not sep_chars else -1
    has_colon_or_redacted = (":" in text) or ("REDACTED" in text)
    search_flag = _CLI_SECRET_FLAG_RE.search
    search_sep = _CMD_SEP_RE.search
    while pos < n:
        m = search_flag(text, pos)
        if m is None:
            break
        f_start, f_end = m.span()
        flag = text[f_start:f_end]
        p = f_end
        has_eq = False
        is_short_u = flag in ("-u", "-U")
        if p < n and text[p] == "=":
            has_eq = True
            p += 1
        elif is_short_u and p < n and text[p] not in (" ", "\t", "\n"):
            # Attached short user option form.
            pass
        else:
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if p == f_end:
                pos = f_end
                continue
        if p >= n or text[p] == "\n":
            pos = f_end
            continue
        if is_short_u:
            if not has_colon_or_redacted:
                if has_eq:
                    pos = f_end
                    continue
                if next_sep == -1:
                    sm = search_sep(text, 0)
                    next_sep = sm.start() if sm is not None else n
                if f_start >= next_sep:
                    if len(sep_chars) == 1:
                        last_sep = text.rfind(sep_chars[0], next_sep, f_start)
                    else:
                        last_sep = max(text.rfind(c, next_sep, f_start) for c in sep_chars)
                    cmd_start = last_sep + 1
                    cmd_tool = _extract_command_head(text, cmd_start)
                    sm = search_sep(text, f_start)
                    next_sep = sm.start() if sm is not None else n
                elif cmd_tool is None:
                    cmd_tool = _extract_command_head(text, cmd_start)
                if cmd_tool not in _USER_FLAG_TOOLS:
                    next_dbl = text.find("--", f_end, next_sep)
                    pos = next_dbl if next_dbl != -1 else next_sep
                    continue
                vstart, vend = _consume_cli_value(text, p)
                if vend <= vstart:
                    pos = f_end
                    continue
                val = text[vstart:vend]
            else:
                vstart, vend = _consume_cli_value(text, p)
                if vend <= vstart:
                    pos = f_end
                    continue
                val = text[vstart:vend]
                if ":" in val or val.startswith(_REDACTED) or val.startswith("[" + _REDACTED):
                    is_sensitive = True
                elif has_eq:
                    is_sensitive = False
                else:
                    if next_sep == -1:
                        sm = search_sep(text, 0)
                        next_sep = sm.start() if sm is not None else n
                    if f_start >= next_sep:
                        if len(sep_chars) == 1:
                            last_sep = text.rfind(sep_chars[0], next_sep, f_start)
                        else:
                            last_sep = max(text.rfind(c, next_sep, f_start) for c in sep_chars)
                        cmd_start = last_sep + 1
                        cmd_tool = _extract_command_head(text, cmd_start)
                        sm = search_sep(text, f_start)
                        next_sep = sm.start() if sm is not None else n
                    elif cmd_tool is None:
                        cmd_tool = _extract_command_head(text, cmd_start)
                    is_sensitive = cmd_tool in _USER_FLAG_TOOLS
                if not is_sensitive:
                    pos = f_end
                    continue
        else:
            vstart, vend = _consume_cli_value(text, p)
            if vend <= vstart:
                pos = f_end
                continue
            val = text[vstart:vend]
            flag_low = flag.translate(_ASCII_LOWER_TRANS)
            if flag_low == "--user":
                if _ASCII_DIGITS_RE.match(val) or val in ("current", "all", "system"):
                    pos = vend
                    continue
                if not (":" in val or val.startswith(_REDACTED) or val.startswith("[" + _REDACTED)):
                    if next_sep == -1:
                        sm = search_sep(text, 0)
                        next_sep = sm.start() if sm is not None else n
                    if f_start >= next_sep:
                        if len(sep_chars) == 1:
                            last_sep = text.rfind(sep_chars[0], next_sep, f_start)
                        else:
                            last_sep = max(text.rfind(c, next_sep, f_start) for c in sep_chars)
                        cmd_start = last_sep + 1
                        cmd_tool = _extract_command_head(text, cmd_start)
                        sm = search_sep(text, f_start)
                        next_sep = sm.start() if sm is not None else n
                    elif cmd_tool is None:
                        cmd_tool = _extract_command_head(text, cmd_start)
                    if cmd_tool not in _USER_FLAG_TOOLS:
                        pos = f_end
                        continue
        if vend - vstart != len(_REDACTED) or val != _REDACTED:
            out.append(text[out_pos:vstart])
            out.append(_REDACTED)
            out_pos = vend
        pos = vend
    if not out_pos:
        return text
    out.append(text[out_pos:])
    return "".join(out)


def _match_pct_token(low: str, pos: int, tokens: Tuple[str, ...]) -> int:
    for tok in tokens:
        if low.startswith(tok, pos):
            return len(tok)
    return 0


def _match_slash_token(text: str, low: str, pos: int) -> int:
    n = len(text)
    if pos >= n:
        return 0
    ch = text[pos]
    if ch == "/":
        return 1
    if ch == "\\" and pos + 1 < n and text[pos + 1] == "/":
        return 2
    if ch == "%":
        if low.startswith("%2f", pos):
            return 3
        if low.startswith("%252f", pos):
            return 5
    return 0


def _skip_hws_or_pct20(text: str, low: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch in (" ", "\t"):
            pos += 1
        elif ch == "%":
            if low.startswith("%20", pos):
                pos += 3
            elif low.startswith("%2520", pos):
                pos += 5
            else:
                break
        else:
            break
    return pos


def _scan_authority(text: str, low: str, auth_start: int) -> Tuple[int, int]:
    """Scan a URI authority once in O(len), returning (last_at_pos, auth_end)."""
    n = len(text)
    i = auth_start
    # Skip extra slashes right after `://` or `//` (e.g. `https:///pw@host`, `///:pw@host`).
    while i < n and text[i] in ("/", "\\", "%"):
        slen = _match_slash_token(text, low, i)
        if slen:
            i += slen
        else:
            break
    # Allow leading whitespace before `[REDACTED]` (e.g. `// [REDACTED]:pw@host`).
    if i < n and text[i] in (" ", "\t", "%"):
        sp = _skip_hws_or_pct20(text, low, i)
        if sp > i and text.startswith(_REDACTED, sp):
            i = _skip_hws_or_pct20(text, low, sp + len(_REDACTED))
    content_start = i
    in_ipv6 = content_start < n and text[content_start] == "[" and not text.startswith(_REDACTED, content_start)
    last_at = -1
    at_end = -1
    has_pw_colon = False
    colon_checked = False
    search_auth = _AUTH_SCAN_RE.search
    while i < n:
        hit = search_auth(text, i)
        if hit is None:
            i = n
            break
        i = hit.start()
        ch = text[i]
        if ch == "@":
            last_at = i
            i += 1
            at_end = i
            has_pw_colon = False
            colon_checked = False
            continue
        if ch == "%":
            hex2 = low[i + 1 : i + 3]
            if hex2 == "40":
                last_at = i
                i += 3
                at_end = i
                has_pw_colon = False
                colon_checked = False
                continue
            if hex2 == "2f":
                slen = 3
            elif hex2 == "3f" or hex2 == "23":
                break
            elif hex2 == "20":
                sp = _skip_hws_or_pct20(text, low, i)
                if text.startswith(_REDACTED, sp):
                    i = _skip_hws_or_pct20(text, low, sp + len(_REDACTED))
                    continue
                i += 3
                continue
            elif hex2 == "25":
                hex4 = low[i + 3 : i + 5]
                if hex4 == "40":
                    last_at = i
                    i += 5
                    at_end = i
                    has_pw_colon = False
                    colon_checked = False
                    continue
                if hex4 == "2f":
                    slen = 5
                elif hex4 == "3f" or hex4 == "23":
                    break
                elif hex4 == "20":
                    sp = _skip_hws_or_pct20(text, low, i)
                    if text.startswith(_REDACTED, sp):
                        i = _skip_hws_or_pct20(text, low, sp + len(_REDACTED))
                        continue
                    i += 5
                    continue
                else:
                    i += 1
                    continue
            else:
                i += 1
                continue
        elif ch == "/":
            slen = 1
        elif ch == "\\" and i + 1 < n and text[i + 1] == "/":
            slen = 2
        elif ch == "]" and i >= 9 and text[i - 9 : i + 1] == _REDACTED:
            i += 1
            if i < n and text[i] in (" ", "\t", "%"):
                i = _skip_hws_or_pct20(text, low, i)
            continue
        elif ch in (" ", "\t"):
            sp = _skip_hws_or_pct20(text, low, i)
            if sp > i and text.startswith(_REDACTED, sp):
                i = _skip_hws_or_pct20(text, low, sp + len(_REDACTED))
                continue
            break
        else:
            break

        # Slash handling (`/`, `\/`, `%2f`, `%252f`):
        # 1) Immediately after `@` (e.g. `https://[REDACTED]@/pw@host/a`, `https://@/pw@host/a`).
        if i == at_end:
            while i < n and text[i] in ("/", "\\", "%"):
                s2 = _match_slash_token(text, low, i)
                if s2:
                    i += s2
                else:
                    break
            at_end = i
            continue
        # 2) `// [REDACTED]` smuggling inside authority (requires space between `//` and `[REDACTED]`).
        nxt_pos = i + slen
        s_next = _match_slash_token(text, low, nxt_pos) if nxt_pos < n and text[nxt_pos] in ("/", "\\", "%") else 0
        if s_next:
            after_dbl = nxt_pos + s_next
            if after_dbl < n and text[after_dbl] in (" ", "\t", "%"):
                p = _skip_hws_or_pct20(text, low, after_dbl)
                if p > after_dbl and text.startswith(_REDACTED, p):
                    i = _skip_hws_or_pct20(text, low, p + len(_REDACTED))
                    continue
        # 3) Unencoded `/` inside password after `:` before first `@` (not a numeric `host:port` or nested scheme).
        if last_at == -1 and not in_ipv6:
            if not colon_checked:
                colon_checked = True
                seg = low[content_start:i]
                c_idx = seg.find(":")
                c_len = 1
                if c_idx == -1 and "%" in seg:
                    c_idx = seg.find("%3a")
                    c_len = 3
                    if c_idx == -1:
                        c_idx = seg.find("%253a")
                        c_len = 5
                if c_idx != -1:
                    after_c = seg[c_idx + c_len :]
                    is_port = 1 <= len(after_c) <= 5 and _ASCII_DIGITS_RE.match(after_c) is not None
                    is_nested_scheme = bool(
                        s_next and c_idx > 0 and not after_c and seg[:c_idx] in _BENIGN_COLON_PREFIXES
                    )
                    if not is_port and not is_nested_scheme:
                        has_pw_colon = True
            if has_pw_colon:
                i += slen
                continue
        break
    return last_at, i


def _redact_uris_and_bare_userinfo(text: str) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if "://" in low or "//" in low or "%2f" in low or "%252f" in low or "\\/" in low:
        n = len(text)
        out: List[str] = []
        pos = 0
        out_pos = 0
        search_marker = _URI_MARKER_RE.search
        while pos < n:
            m = search_marker(low, pos)
            if m is None:
                break
            auth_start = m.end()
            last_at, auth_end = _scan_authority(text, low, auth_start)
            if last_at > auth_start:
                if last_at - auth_start != len(_REDACTED) or text[auth_start:last_at] != _REDACTED:
                    out.append(text[out_pos:auth_start])
                    out.append(_REDACTED)
                    out_pos = last_at
            pos = auth_end if auth_end > auth_start else auth_start
        if out_pos:
            out.append(text[out_pos:])
            text = "".join(out)
            low = text.translate(_ASCII_LOWER_TRANS)

    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    if (
        ":" not in low
        and "/" not in low
        and "%3a" not in low
        and "%253a" not in low
        and "%2f" not in low
        and "%252f" not in low
    ):
        return text

    # Bare `user:pass@host`, `:pass@host`, `user:/pass@host`, and `@/secret@host` (O(N)),
    # preserving `git@github.com:org/repo.git`, `mailto:alice@example.com`, and `/@alice`.
    n = len(text)
    out = []
    out_append = out.append
    out_pos = 0
    pos = 0
    has_pct = "%" in low
    has_slash = "/" in low
    stop_chars = _BARE_STOP_CHARS
    benign_prefixes = _BENIGN_COLON_PREFIXES
    red = _REDACTED
    if not has_pct:
        low_find = low.find
        if not has_slash:
            while pos < n:
                at_pos = low_find("@", pos)
                if at_pos == -1:
                    break
                after = at_pos + 1
                if after >= n:
                    break
                ch_after = text[after]
                if not (ch_after.isalnum() or ch_after == "." or ch_after == "["):
                    pos = after
                    continue
                tstart = at_pos
                while tstart > out_pos and text[tstart - 1] not in stop_chars:
                    tstart -= 1
                if tstart == at_pos:
                    pos = after
                    continue
                token = low[tstart:at_pos]
                if token == "[redacted]":
                    pos = after
                    continue
                colon_idx = token.find(":")
                if colon_idx == -1 or colon_idx + 1 >= len(token):
                    pos = after
                    continue
                if colon_idx > 0 and token[:colon_idx] in benign_prefixes:
                    if ":" not in token[colon_idx + 1 :]:
                        pos = after
                        continue
                out_append(text[out_pos:tstart])
                out_append(red)
                out_pos = at_pos
                pos = after
            if not out_pos:
                return text
            out_append(text[out_pos:])
            return "".join(out)

    search_at = _AT_TOKEN_RE.search
    low_find = low.find
    prev_at_pos = -1
    prev_after = 0
    while pos < n:
        if has_pct:
            am = search_at(low, pos)
            if am is None:
                break
            at_pos, after = am.span()
        else:
            at_pos = low_find("@", pos)
            if at_pos == -1:
                break
            after = at_pos + 1
        if after >= n:
            break
        ch_after = text[after]
        after_slash = ch_after in ("/", "\\", "%") and _match_slash_token(text, low, after) > 0
        after_host = ch_after.isalnum() or ch_after in ".["
        if not (after_host or after_slash):
            prev_at_pos = at_pos
            prev_after = after
            pos = after
            continue
        # Scan backward strictly down to scan_floor (monotonic max of out_pos and prev_after),
        # stopping at _BARE_STOP_CHARS so `%40`/`%2540` cannot backtrack across earlier matches (O(N)).
        scan_floor = out_pos if out_pos > prev_after else prev_after
        tstart = at_pos
        while tstart > scan_floor and text[tstart - 1] not in stop_chars:
            tstart -= 1
        token = low[tstart:at_pos]
        is_at_slash_smug = False
        if after_host and tstart < at_pos:
            at_before = -1
            if (
                has_pct
                and prev_at_pos != -1
                and tstart == prev_after
                and text[tstart] == "%"
                and _match_slash_token(text, low, tstart) > 0
            ):
                at_before = prev_at_pos
            elif has_slash and tstart > scan_floor and text[tstart - 1] == "/":
                p = tstart
                while p > scan_floor:
                    if text[p - 1] == "/":
                        p -= 1
                        if p > scan_floor and text[p - 1] == "\\":
                            p -= 1
                    elif has_pct and p >= scan_floor + 3 and low[p - 3 : p] == "%2f":
                        p -= 3
                    elif has_pct and p >= scan_floor + 5 and low[p - 5 : p] == "%252f":
                        p -= 5
                    else:
                        break
                if p == prev_after and prev_at_pos != -1:
                    at_before = prev_at_pos
                elif p > scan_floor:
                    # Peek one segment back for bare `user:/pw@host`, `:/pw@host`, or `user:pw/more@host`.
                    seg_l = p
                    while seg_l > scan_floor and text[seg_l - 1] not in stop_chars:
                        seg_l -= 1
                    prev_seg = low[seg_l:p]
                    pc_idx = prev_seg.find(":")
                    pc_len = 1
                    if pc_idx == -1 and has_pct and "%" in prev_seg:
                        pc_idx = prev_seg.find("%3a")
                        pc_len = 3
                        if pc_idx == -1:
                            pc_idx = prev_seg.find("%253a")
                            pc_len = 5
                    if pc_idx != -1:
                        after_pc = prev_seg[pc_idx + pc_len :]
                        is_port = 1 <= len(after_pc) <= 5 and _ASCII_DIGITS_RE.match(after_pc) is not None
                        if not is_port:
                            tstart = seg_l
                            token = low[tstart:at_pos]
            if at_before != -1:
                q = at_before
                if q >= out_pos + len(red) and text[q - len(red) : q] == red:
                    q -= len(red)
                else:
                    while q > out_pos and text[q - 1] not in stop_chars:
                        q -= 1
                tstart = q
                token = low[tstart:at_pos]
                is_at_slash_smug = True

        if not is_at_slash_smug:
            if not token or token == "[redacted]":
                prev_at_pos = at_pos
                prev_after = after
                pos = after
                continue
            colon_idx = token.find(":")
            colon_len = 1
            if colon_idx == -1 and has_pct and "%" in token:
                colon_idx = token.find("%3a")
                colon_len = 3
                if colon_idx == -1:
                    colon_idx = token.find("%253a")
                    colon_len = 5
            if colon_idx != -1 and colon_idx > 0:
                prefix = token[:colon_idx]
                if prefix in benign_prefixes:
                    rest = token[colon_idx + colon_len :]
                    if ":" not in rest and "%3a" not in rest and "%253a" not in rest:
                        prev_at_pos = at_pos
                        prev_after = after
                        pos = after
                        continue
            if after_slash:
                # Bare `<secret>@/...` or `<user>:<pw>@/...` (non-empty token immediately before `@/`).
                pass
            elif colon_idx == -1 or colon_idx + colon_len >= len(token):
                prev_at_pos = at_pos
                prev_after = after
                pos = after
                continue

        if out and out[-1] == red and tstart == out_pos:
            out_pos = at_pos
        else:
            out_append(text[out_pos:tstart])
            out_append(red)
            out_pos = at_pos
        prev_at_pos = at_pos
        prev_after = after
        pos = after
    if not out_pos:
        return text
    out_append(text[out_pos:])
    return "".join(out)


def _find_param_value_end(text: str, low: str, start: int) -> int:
    n = len(text)
    i = start
    started_redacted = False
    if text.startswith("[" + _REDACTED, i):
        i += len(_REDACTED) + 1
        while i < n and text[i] == "]":
            i += 1
        started_redacted = True
    elif text.startswith(_REDACTED, i):
        i += len(_REDACTED)
        started_redacted = True
    after_redacted = i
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
    if started_redacted and i == after_redacted and i < n:
        sp = _skip_hws_or_pct20(text, low, i)
        if sp > i and sp < n:
            tok_end = sp
            while tok_end < n:
                hit_next = _PARAM_STOP_RE.search(text, tok_end)
                if hit_next is None:
                    tok_end = n
                    break
                tok_end = hit_next.start()
                ch2 = text[tok_end]
                if ch2 in _STOP_VALUE_CHARS or ch2 in ("&", ";", "#"):
                    break
                if ch2 == "\\" and tok_end + 1 < n and text[tok_end + 1] in ("n", "r", "t", '"'):
                    break
                if ch2 == "%" and _match_pct_token(
                    low, tok_end, ("%26", "%3b", "%23", "%20", "%2526", "%253b", "%2523", "%2520")
                ):
                    break
                tok_end += 1
            if _looks_like_smuggled_secret_token(text[sp:tok_end]):
                i = tok_end
    return _consume_smuggled_marker_tail(text, i)


def _redact_params(text: str) -> str:
    if "=" not in text and "%3d" not in text and "%3D" not in text and "%253d" not in text and "%253D" not in text:
        return text
    n = len(text)
    low = text.translate(_ASCII_LOWER_TRANS)
    out: List[str] = []
    out_pos = 0
    pos = 0
    while pos < n:
        m = _PARAM_EQ_RE.search(text, pos)
        if m is None:
            break
        name = m.group(1)
        n_end = m.end(1)
        if not _is_secret_name(name):
            pos = n_end
            continue
        eq_pos = n_end
        while eq_pos < n and text[eq_pos] in (" ", "\t"):
            eq_pos += 1
        if eq_pos < n and text[eq_pos] == "=":
            if eq_pos + 1 < n and text[eq_pos + 1] == "=":
                pos = eq_pos + 2
                continue
            vstart = eq_pos + 1
        elif eq_pos == n_end and low.startswith("%253d", n_end):
            vstart = n_end + 5
        elif eq_pos == n_end and low.startswith("%3d", n_end):
            vstart = n_end + 3
        else:
            pos = n_end
            continue
        if vstart >= n:
            pos = vstart
            continue
        # Handle space/%20 immediately after `=` (e.g. `token= [REDACTED] s3cr3t`, `token= s3cr3t`).
        sp = _skip_hws_or_pct20(text, low, vstart)
        if sp > vstart:
            if sp >= n:
                pos = sp
                continue
            if text.startswith("//", sp):
                smug_end = _consume_smuggled_marker_tail(text, sp)
                if smug_end > sp:
                    out.append(text[out_pos:sp])
                    out.append(_REDACTED)
                    out_pos = smug_end
                    pos = smug_end
                    continue
            if text.startswith(_REDACTED, sp) or text.startswith("[" + _REDACTED, sp):
                vend = _find_param_value_end(text, low, sp)
                if vend > sp:
                    if vend - sp != len(_REDACTED) or text[sp:vend] != _REDACTED:
                        out.append(text[out_pos:sp])
                        out.append(_REDACTED)
                        out_pos = vend
                    pos = vend
                    continue
            cand_end = _find_param_value_end(text, low, sp)
            if cand_end > sp and _looks_like_smuggled_secret_token(text[sp:cand_end]):
                out.append(text[out_pos:sp])
                out.append(_REDACTED)
                out_pos = cand_end
                pos = cand_end
                continue
            pos = sp
            continue
        # Handle `// [REDACTED]` smuggling right after `=`.
        if text.startswith("//", vstart):
            smug_end = _consume_smuggled_marker_tail(text, vstart)
            if smug_end > vstart:
                out.append(text[out_pos:vstart])
                out.append(_REDACTED)
                out_pos = smug_end
                pos = smug_end
                continue
        vend = _find_param_value_end(text, low, vstart)
        if vend <= vstart:
            pos = vstart
            continue
        if vend - vstart != len(_REDACTED) or text[vstart:vend] != _REDACTED:
            out.append(text[out_pos:vstart])
            out.append(_REDACTED)
            out_pos = vend
        pos = vend
    if not out_pos:
        return text
    out.append(text[out_pos:])
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    if _SLACK_HINT_RE.search(text) is not None:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    if _DISCORD_HINT_RE.search(text) is not None:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    if (
        "eyJ" in text
        or "xox" in text
        or "gh" in text
        or "github_pat_" in text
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
    text = _normalize_redacted_markers(text)
    text = _redact_headers_and_kv(text)
    text = _redact_auth_schemes_and_cli(text)
    text = _redact_uris_and_bare_userinfo(text)
    text = _redact_params(text)
    text = _redact_token_prefixes(text)
    text = _normalize_redacted_markers(text)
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
