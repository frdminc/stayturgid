#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_appops
short_description: Idempotent Android appops and runtime permission grants via adb
description:
  - Sets C(cmd appops) modes and grants runtime permissions with C(pm grant) over adb.
  - Skips packages that are not installed when C(skip_missing_packages=true).
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  appops:
    description: List of appops to ensure.
    type: list
    elements: dict
    suboptions:
      package:
        type: str
        required: true
      op:
        type: str
        required: true
      mode:
        type: str
        default: allow
        choices: [allow, ignore, deny, default]
  permissions:
    description: Runtime permissions to grant with C(pm grant).
    type: list
    elements: dict
    suboptions:
      package:
        type: str
        required: true
      permission:
        type: str
        required: true
  skip_missing_packages:
    description: Skip grants when the package is not installed on the device.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Grant Termux overlay and notification permissions (privileged shell)
  stayturgid.android_common.android_appops:
    device: localhost:5555
    appops:
      - package: com.termux.api
        op: WRITE_SETTINGS
        mode: allow
      - package: com.termux
        op: SYSTEM_ALERT_WINDOW
        mode: allow
    permissions:
      - package: com.termux
        permission: android.permission.POST_NOTIFICATIONS
"""

RETURN = r"""
changed:
  description: Whether any grant or appops change was applied.
  type: bool
results:
  description: Per-item outcomes.
  type: list
"""

import ipaddress
import math
import os
import re
import string
import unicodedata

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    appops_get,
    appops_set,
    package_installed,
    parse_appops_mode,
    pm_grant,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_MAX_DEVICE_LEN = 256
_MAX_NAME_LEN = 255
_MAX_OP_LEN = 128
_MAX_ITEMS = 1024
_MIN_TIMEOUT = 0.001
_MAX_TIMEOUT = 300.0
_MAX_CMD_OUTPUT_CHARS = 2 * 1024 * 1024
_MAX_DIAGNOSTIC_LEN = 512
_REDACTED = "[REDACTED]"

_ALLOWED_MODES = frozenset(("allow", "ignore", "deny", "default"))
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_IDENT_CHARS = frozenset(string.ascii_lowercase + string.digits + "_-")
_PARAM_KEY_CHARS = frozenset(string.ascii_lowercase + string.digits + "_-.")
_HOST_START_CHARS = frozenset(string.ascii_letters + string.digits + ".[")

_USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
_MDNS_DEVICE_RE = re.compile(r"^adb-[A-Za-z0-9._-]+(?: \([0-9]{1,4}\))?\._adb-tls-(?:connect|pairing)\._tcp\Z")
_DOTTED_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*\Z")
_OP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?::[A-Za-z0-9_]+)?\Z")

_PEM_HEADER_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]{1,64})-----")
_DER_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])MII[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?:#[^\n]*)?\Z")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0d\x0e-\x1f\x7f]")
_AUTH_TOK_STOP_RE = re.compile(r'[ \t\n,;"\'\])}]')
_MULTI_WS_RE = re.compile(r"[ \t\n]+")

_RAW_AUTH_STOP_RE = re.compile(r'[/\\?# \t\n"\'<>;,)\]}]|%2540|%40|@')
_PCT1_AUTH_STOP_RE = re.compile(
    r'[/\\?# \t\n"\'<>;,)\]}]|%(?:2f|5c|3f|23|20|09|0a|0d|22|27|3c|3e|3b|2c|29|5d|7d)|%2540|%40|@'
)
_PCT2_AUTH_STOP_RE = re.compile(
    r'[/\\?# \t\n"\'<>;,)\]}]|'
    r"%(?:25(?:2f|5c|3f|23|20|09|0a|0d|22|27|3c|3e|3b|2c|29|5d|7d)|"
    r"2f|5c|3f|23|20|09|0a|0d|22|27|3c|3e|3b|2c|29|5d|7d)|%2540|%40|@"
)
_PARAM_STOP_RE = re.compile(r'[&;# \t\n"\'>)\]},]|%(?:25(?:26|3b|23|20|09|0a|0d|22|27)|26|3b|23|20|09|0a|0d|22|27)')
_PCT_DELIM_PREFIXES = (
    "253f",
    "2526",
    "253b",
    "2523",
    "2520",
    "2509",
    "250a",
    "250d",
    "2522",
    "2527",
    "3f",
    "26",
    "3b",
    "23",
    "20",
    "09",
    "0a",
    "0d",
    "22",
    "27",
)

_AUTH_SCHEME_NAMES = frozenset(
    (
        "aws4-hmac-sha256",
        "negotiate",
        "bearer",
        "basic",
        "digest",
        "apikey",
        "oauth",
        "token",
        "ntlm",
        "hoba",
        "bot",
    )
)
_AUTH_SCHEME_HEAD_RE = re.compile(
    r"(?<![a-z0-9_-])(?:aws4-hmac-sha256|negotiate|bearer|basic|digest|apikey|oauth|token|ntlm|hoba|bot)[ \t]+"
)
_KV_SCHEME_NAMES = frozenset(("digest", "aws4-hmac-sha256"))
_KV_PAIR_RE = re.compile(r'[a-z0-9_-]+=(?:"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|[^\s,]+)')

_PYTHON_BIN_RE = re.compile(r"^(?:python|pypy)(?:[0-9]+(?:\.[0-9]+)?)?\Z")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_CLI_FLAG_RE = re.compile(
    r'(?:^|(?<=[\s"\'(\[{,;]))'
    r"(--(?:proxy-authorization|proxy-user|proxy_user|private-token|private_token|"
    r"refresh-token|refresh_token|access-token|access_token|client-secret|client_secret|"
    r"auth-token|auth_token|authorization|passphrase|password|api-key|api_key|apikey|"
    r"passwd|secret|bearer|cookie|token|user)|-[uU])"
)

_HEADER_KEYS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-goog-api-key",
        "x-goog-signature",
        "x-goog-sig",
        "x-amz-signature",
        "x-amz-security-token",
        "x-amz-credential",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-vault-token",
        "private-token",
        "api-key",
        "apikey",
    )
)
_SECRET_KEYS = _HEADER_KEYS | frozenset(
    (
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "client-secret",
        "api_key",
        "api_secret",
        "api-secret",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "auth_token",
        "auth-token",
        "id_token",
        "id-token",
        "session_token",
        "session-token",
        "bearer_token",
        "bearer-token",
        "csrf_token",
        "csrf-token",
        "xsrf_token",
        "xsrf-token",
        "private_token",
        "private_key",
        "private-key",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "master_key",
        "master-key",
        "secret_key",
        "secret-key",
        "access_key",
        "access-key",
        "aws_secret_access_key",
        "aws_session_token",
        "ssh_key",
        "ssh-key",
        "webhook_secret",
        "webhook-secret",
        "token",
        "auth",
        "bearer",
        "credential",
        "credentials",
        "x_goog_api_key",
        "x_goog_signature",
        "x_goog_sig",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_api_key",
        "x_auth_token",
        "x_access_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_vault_token",
        "proxy_authorization",
        "set_cookie",
        "signature",
        "sig",
        "hmac",
        "otp",
        "totp",
        "auth_code",
        "auth-code",
        "verification_code",
        "verification-code",
        "jwt",
        "sessionid",
        "jsessionid",
        "phpsessid",
    )
)
_SECRET_SUFFIXES = (
    "_secret",
    "-secret",
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_passphrase",
    "-passphrase",
    "_token",
    "-token",
    "_api_key",
    "-api-key",
    "_apikey",
    "-apikey",
    "_private_key",
    "-private-key",
    "_access_key",
    "-access-key",
    "_signing_key",
    "-signing-key",
    "_hmac",
    "-hmac",
    "_signature",
    "-signature",
    "_sig",
    "-sig",
    "_otp",
    "-otp",
    "_totp",
    "-totp",
    "_auth_code",
    "-auth-code",
)
_SECRET_PARAMS = _SECRET_KEYS | frozenset(("next",))

_NON_CRED_SCHEMES = frozenset(
    (
        "mailto",
        "tel",
        "urn",
        "data",
        "blob",
        "cid",
        "mid",
        "sip",
        "sips",
        "xmpp",
        "acct",
        "news",
        "javascript",
        "about",
        "file",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "android",
        "content",
        "package",
        "intent",
        "market",
    )
)

_URI_NEEDLES = (
    "%253a%252f%252f",
    "%3a%2f%2f",
    ":\\/\\/",
    "://",
    "%252f%252f",
    "%2f%2f",
    "\\/\\/",
    "//",
)
_PROTO_REL_NEEDLES = frozenset(("%252f%252f", "%2f%2f", "\\/\\/", "//"))
_PROTO_REL_PREV_OK = frozenset(" \t\n='\"(<[{,;:>")
_AT_NEEDLES = ("%2540", "%40", "@")
_EQ_NEEDLES = ("%253d", "%3d", "=")

_SLACK_WEBHOOK_RE = re.compile(
    r"(hooks\.slack\.com(?:/|%2f|%252f|\\/)(?:services|workflows|triggers)(?:/|%2f|%252f|\\/))"
    r"([A-Za-z0-9_-]+(?:(?:/|%2f|%252f|\\/)[A-Za-z0-9_-]+)*)",
    re.IGNORECASE,
)
_TOKEN_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{18,32}\.[A-Za-z0-9_-]{6,8}\.[A-Za-z0-9_-]{25,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])mfa\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(?:xox[baprs]|xapp)-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])"),
    re.compile(
        r"(?<![A-Za-z0-9_-])(?:AIza[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{16,})"
        r"(?![A-Za-z0-9_-])"
    ),
    re.compile(r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}(?![A-Za-z0-9_-])"),
    re.compile(
        r"(?<![A-Za-z0-9_-])(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|"
        r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{16,}|"
        r"npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|"
        r"hvs\.[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|"
        r"dp\.(?:pt|ct|st|audit|scim)\.[A-Za-z0-9_-]{20,}|key-[0-9a-fA-F]{32})(?![A-Za-z0-9_-])"
    ),
)


class _NeedleFinder:
    """Monotonic O(N) multi-needle forward finder."""

    def __init__(self, text, needles):
        self._text = text
        self._needles = tuple(needles)
        self._pos = {needle: text.find(needle, 0) for needle in self._needles}

    def next_after(self, start):
        best_idx = -1
        best_needle = ""
        for needle in self._needles:
            idx = self._pos[needle]
            if idx != -1 and idx < start:
                idx = self._text.find(needle, start)
                self._pos[needle] = idx
            if idx != -1 and (best_idx == -1 or idx < best_idx or (idx == best_idx and len(needle) > len(best_needle))):
                best_idx = idx
                best_needle = needle
        return best_idx, best_needle


def _has_forbidden_chars(text):
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code > 0x9F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _validate_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % label)
    return value


def _validate_timeout(value):
    if type(value) not in (int, float):
        raise ValueError("timeout must be a finite int or float")
    if type(value) is int:
        if value <= 0 or value > _MAX_TIMEOUT:
            raise ValueError("timeout out of bounds")
        return float(value)
    if not math.isfinite(value) or value < _MIN_TIMEOUT or value > _MAX_TIMEOUT:
        raise ValueError("timeout must be a finite number in bounds")
    return float(value)


def _validate_device(value):
    if type(value) is not str:
        raise ValueError("device must be a string")
    if not value or len(value) > _MAX_DEVICE_LEN:
        raise ValueError("device length out of bounds")
    if value != value.strip() or value.startswith("-"):
        raise ValueError("invalid device identifier")
    if _has_forbidden_chars(value):
        raise ValueError("device contains forbidden control characters")
    if ".." in value:
        raise ValueError("invalid device identifier")
    if _MDNS_DEVICE_RE.match(value):
        return value
    if ":" in value:
        host, _sep, port = value.rpartition(":")
        if not _PORT_RE.match(port) or int(port) > 65535:
            raise ValueError("invalid device port")
        if host.startswith("[") and host.endswith("]"):
            ipaddress.IPv6Address(host[1:-1])
            return value
        if _HOST_RE.match(host):
            return value
        raise ValueError("invalid device host")
    if _USB_SERIAL_RE.match(value):
        return value
    raise ValueError("invalid device identifier")


def _validate_package(value):
    if type(value) is not str:
        raise ValueError("package must be a string")
    if not value or len(value) > _MAX_NAME_LEN or value.startswith("-"):
        raise ValueError("invalid package name")
    if _has_forbidden_chars(value) or not _DOTTED_NAME_RE.match(value):
        raise ValueError("invalid package name")
    return value


def _validate_op(value):
    if type(value) is not str:
        raise ValueError("op must be a string")
    if not value or len(value) > _MAX_OP_LEN or value.startswith("-"):
        raise ValueError("invalid appops op")
    if _has_forbidden_chars(value) or not _OP_NAME_RE.match(value):
        raise ValueError("invalid appops op")
    return value


def _validate_mode(value):
    if type(value) is not str or value not in _ALLOWED_MODES:
        raise ValueError("invalid appops mode")
    return value


def _validate_permission(value):
    if type(value) is not str:
        raise ValueError("permission must be a string")
    if not value or len(value) > _MAX_NAME_LEN or value.startswith("-"):
        raise ValueError("invalid permission name")
    if _has_forbidden_chars(value) or not _DOTTED_NAME_RE.match(value):
        raise ValueError("invalid permission name")
    return value


def _validate_appops(items):
    if items is None:
        return []
    if type(items) not in (list, tuple) or len(items) > _MAX_ITEMS:
        raise ValueError("appops must be a bounded list")
    validated = []
    for item in items:
        if type(item) is not dict:
            raise ValueError("appops entry must be a dict")
        validated.append(
            dict(
                package=_validate_package(item.get("package")),
                op=_validate_op(item.get("op")),
                mode=_validate_mode(item.get("mode", "allow") if "mode" in item else "allow"),
            )
        )
    return validated


def _validate_permissions(items):
    if items is None:
        return []
    if type(items) not in (list, tuple) or len(items) > _MAX_ITEMS:
        raise ValueError("permissions must be a bounded list")
    validated = []
    for item in items:
        if type(item) is not dict:
            raise ValueError("permissions entry must be a dict")
        validated.append(
            dict(
                package=_validate_package(item.get("package")),
                permission=_validate_permission(item.get("permission")),
            )
        )
    return validated


def _coerce_output(value):
    if type(value) is str:
        return value[:_MAX_CMD_OUTPUT_CHARS] if len(value) > _MAX_CMD_OUTPUT_CHARS else value
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value[:_MAX_CMD_OUTPUT_CHARS]) if len(value) > _MAX_CMD_OUTPUT_CHARS else bytes(value)
        return raw.decode("utf-8", errors="replace")
    return ""


def _make_safe_runner(run_command, timeout=DEFAULT_FAST_TIMEOUT, capture=None):
    validated = _validate_timeout(timeout)
    timeout_int = max(1, min(int(_MAX_TIMEOUT), math.ceil(validated)))

    def _safe_run(cmd):
        if type(cmd) not in (list, tuple) or not cmd:
            return 1, "", "invalid command argv"
        exec_cmd = []
        for arg in cmd:
            if type(arg) is not str or _has_forbidden_chars(arg):
                return 1, "", "invalid command argument"
            exec_cmd.append(arg)
        if len(exec_cmd) >= 3 and os.path.basename(exec_cmd[0]) == "timeout" and _ASCII_DIGITS_RE.match(exec_cmd[1]):
            if int(exec_cmd[1]) <= 0 or timeout_int != int(DEFAULT_FAST_TIMEOUT):
                exec_cmd[1] = str(timeout_int)
        result = run_command(exec_cmd)
        if type(result) not in (tuple, list) or len(result) != 3:
            return 1, "", "invalid command result"
        rc, out, err = result
        if type(rc) is not int:
            return 1, "", "invalid command return code"
        out_str = _coerce_output(out)
        err_str = _coerce_output(err)
        if capture is not None:
            capture["out"] = out_str
            capture["err"] = err_str
        return rc, out_str, err_str

    return _safe_run


def _is_redacted_close(low, idx):
    return idx >= len(_REDACTED) - 1 and low.startswith("[redacted]", idx - (len(_REDACTED) - 1))


def _strip_ansi_and_controls(text):
    if text.isascii() and not _ASCII_CTRL_RE.search(text):
        return text
    out = []
    n = len(text)
    i = 0
    osc_term_finder = None
    dcs_term_finder = None
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                else:
                    i += 2
                continue
            if nxt == "]":
                if osc_term_finder is None:
                    osc_term_finder = _NeedleFinder(text, ("\x07", "\x1b\\"))
                end_idx, end_tok = osc_term_finder.next_after(i + 2)
                if end_idx != -1:
                    i = end_idx + len(end_tok)
                else:
                    i += 2
                continue
            if nxt in ("P", "X", "^", "_"):
                if dcs_term_finder is None:
                    dcs_term_finder = _NeedleFinder(text, ("\x1b\\",))
                end_idx, end_tok = dcs_term_finder.next_after(i + 2)
                if end_idx != -1:
                    i = end_idx + len(end_tok)
                else:
                    i += 2
                continue
            if 0x40 <= ord(nxt) <= 0x5F:
                i += 2
                continue
            i += 1
            continue
        if code == 0x9B:
            j = i + 1
            while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                i = j + 1
            else:
                i += 1
            continue
        if code == 0x9D:
            if osc_term_finder is None:
                osc_term_finder = _NeedleFinder(text, ("\x07", "\x9c", "\x1b\\"))
            end_idx, end_tok = osc_term_finder.next_after(i + 1)
            if end_idx != -1:
                i = end_idx + len(end_tok)
            else:
                i += 1
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            if dcs_term_finder is None:
                dcs_term_finder = _NeedleFinder(text, ("\x9c", "\x1b\\"))
            end_idx, end_tok = dcs_term_finder.next_after(i + 1)
            if end_idx != -1:
                i = end_idx + len(end_tok)
            else:
                i += 1
            continue
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            out.append("\n")
            continue
        if ch in ("\u2028", "\u2029"):
            out.append("\n")
            i += 1
            continue
        if ch in ("\n", "\t"):
            out.append(ch)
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


def _collapse_redacted_brackets(text):
    if "REDACTED" not in text:
        return text
    out = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] == "[":
            j = i
            while j < n and text[j] == "[":
                j += 1
            if text.startswith("REDACTED]", j):
                k = j + 9
                while k < n and text[k] == "]":
                    k += 1
                out.append(_REDACTED)
                i = k
                continue
            out.append(text[i:j])
            i = j
            continue
        nxt = text.find("[", i)
        if nxt == -1:
            out.append(text[i:])
            break
        out.append(text[i:nxt])
        i = nxt
    return "".join(out)


def _redact_pem_and_der(text):
    if "-----BEGIN " in text:
        out = []
        n = len(text)
        pos = 0
        while pos < n:
            match = _PEM_HEADER_RE.search(text, pos)
            if not match:
                out.append(text[pos:])
                break
            out.append(text[pos : match.start()])
            out.append(_REDACTED)
            label = match.group(1)
            end_marker = "-----END %s-----" % label
            end_idx = text.find(end_marker, match.end())
            if end_idx != -1:
                pos = end_idx + len(end_marker)
            elif "PRIVATE" in label or "SECRET" in label:
                pos = n
            else:
                nl = text.find("\n", match.end())
                pos = n if nl == -1 else nl
        text = "".join(out)
    if "MII" in text:
        text = _DER_B64_RE.sub(_REDACTED, text)
    return text


def _is_secret_key(key_low):
    if not key_low:
        return False
    if key_low in _SECRET_KEYS:
        return True
    return key_low.endswith(_SECRET_SUFFIXES)


def _is_secret_param(key_low):
    if not key_low:
        return False
    if key_low in _SECRET_PARAMS:
        return True
    return key_low.endswith(_SECRET_SUFFIXES)


def _strip_leading_pct_delim(low, key_start, key_end):
    if key_start > 0 and low[key_start - 1] == "%":
        seg = low[key_start:key_end]
        for prefix in _PCT_DELIM_PREFIXES:
            if seg.startswith(prefix) and len(seg) > len(prefix):
                return key_start + len(prefix)
    return key_start


def _scan_quoted_value(text, start, quote_tok):
    n = len(text)
    qlen = len(quote_tok)
    j = start + qlen
    if qlen == 2:
        while j < n:
            if text[j] == "\n":
                return j, False
            if text[j : j + 2] in ("\\n", "\\r"):
                return j, False
            if text[j] == "\\" and j + 1 < n:
                if text[j + 1] == quote_tok[1]:
                    return j + 2, True
                j += 2
                continue
            if text[j] == '"':
                return j, False
            j += 1
        return n, False
    qch = quote_tok
    while j < n:
        ch = text[j]
        if ch == "\n":
            return j, False
        if ch == "\\" and j + 1 < n:
            j += 2
            continue
        if ch == qch:
            return j + 1, True
        j += 1
    return n, False


def _scan_header_value(text, val_start):
    n = len(text)
    if text.startswith(_REDACTED, val_start):
        end = val_start + len(_REDACTED)
        if end == n or text[end] in (" ", "\t", '"', "}") or text.startswith(("\\r\\n", "\\n", '\\"'), end):
            return end
    j = val_start
    while j < n:
        ch = text[j]
        if ch == "\n":
            k = j + 1
            if k < n and text[k] in (" ", "\t"):
                while k < n and text[k] in (" ", "\t"):
                    k += 1
                if k < n and text[k] != "\n":
                    j = k
                    continue
            return j
        if ch == "\\" and j + 1 < n:
            nxt = text[j + 1]
            if nxt == "r" and text[j + 2 : j + 4] == "\\n":
                k = j + 4
                if k < n and text[k] in (" ", "\t"):
                    j = k + 1
                    continue
                if text[k : k + 2] == "\\t":
                    j = k + 2
                    continue
                return j
            if nxt == "n":
                k = j + 2
                if k < n and text[k] in (" ", "\t"):
                    j = k + 1
                    continue
                if text[k : k + 2] == "\\t":
                    j = k + 2
                    continue
                return j
            if nxt == '"':
                return j
            j += 2
            continue
        if ch in ('"', "}"):
            return j
        j += 1
    return n


def _scan_yaml_block_scalar(text, line_start, after_colon):
    n = len(text)
    nl = text.find("\n", after_colon)
    rest = text[after_colon:] if nl == -1 else text[after_colon:nl]
    if not _YAML_BLOCK_SCALAR_RE.match(rest):
        return -1
    key_indent = 0
    idx = line_start
    while idx < n and text[idx] in (" ", "\t"):
        key_indent += 1
        idx += 1
    if nl == -1:
        return n
    cur = nl + 1
    last_consumed = nl
    while cur < n:
        next_nl = text.find("\n", cur)
        line_end = n if next_nl == -1 else next_nl
        ws = cur
        while ws < line_end and text[ws] in (" ", "\t"):
            ws += 1
        if ws == line_end:
            last_consumed = line_end
            cur = n if next_nl == -1 else next_nl + 1
            continue
        if ws - cur > key_indent:
            last_consumed = line_end
            cur = n if next_nl == -1 else next_nl + 1
            continue
        break
    return last_consumed


def _scan_kv_value(text, val_start):
    n = len(text)
    j = val_start
    while j < n:
        ch = text[j]
        if ch in ("\n", ",", ";", "}", "]", '"', "'"):
            return j
        if ch == "\\" and j + 1 < n and text[j + 1] in ("n", "r", '"', "'"):
            return j
        j += 1
    return n


def _redact_kv_and_headers(text):
    if ":" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    out = []
    n = len(text)
    pos = 0
    cursor = 0
    floor = 0
    while cursor < n:
        colon = low.find(":", cursor)
        if colon == -1:
            break
        key_end = colon
        while key_end > floor and low[key_end - 1] in (" ", "\t"):
            key_end -= 1
        if key_end >= floor + 2 and text[key_end - 2 : key_end] in ('\\"', "\\'"):
            key_end -= 2
        elif key_end > floor and text[key_end - 1] in ('"', "'"):
            key_end -= 1
        key_start = key_end
        while key_start > floor and low[key_start - 1] in _IDENT_CHARS:
            key_start -= 1
        key_start = _strip_leading_pct_delim(low, key_start, key_end)
        key_low = low[key_start:key_end]
        if not _is_secret_key(key_low):
            floor = colon + 1
            cursor = colon + 1
            continue
        val_start = colon + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if val_start >= n:
            break
        out.append(text[pos:val_start])
        if text[val_start : val_start + 2] in ('\\"', "\\'"):
            qtok = text[val_start : val_start + 2]
            val_end, closed = _scan_quoted_value(text, val_start, qtok)
            out.append(qtok)
            out.append(_REDACTED)
            if closed:
                out.append(qtok)
            pos = cursor = floor = val_end
            continue
        if text[val_start] in ('"', "'"):
            qtok = text[val_start]
            val_end, closed = _scan_quoted_value(text, val_start, qtok)
            out.append(qtok)
            out.append(_REDACTED)
            if closed:
                out.append(qtok)
            pos = cursor = floor = val_end
            continue
        line_start = text.rfind("\n", 0, key_start)
        line_start = 0 if line_start == -1 else line_start + 1
        block_end = _scan_yaml_block_scalar(text, line_start, val_start)
        if block_end != -1:
            out.append(_REDACTED)
            pos = cursor = floor = block_end
            continue
        if key_low in _HEADER_KEYS:
            val_end = _scan_header_value(text, val_start)
        else:
            val_end = _scan_kv_value(text, val_start)
        if val_end == val_start and val_start < n and text[val_start] == "\n":
            val_end = _scan_header_value(text, val_start)
        if val_end == val_start:
            pos = cursor = floor = val_start
            continue
        out.append(_REDACTED)
        pos = cursor = floor = val_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_uri_userinfo(text):
    if "//" not in text and "\\/" not in text and "2f" not in text and "2F" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    finder = _NeedleFinder(low, _URI_NEEDLES)
    out = []
    n = len(text)
    pos = 0
    cursor = 0
    while cursor < n:
        idx, needle = finder.next_after(cursor)
        if idx == -1:
            break
        if needle in _PROTO_REL_NEEDLES and idx > 0 and text[idx - 1] not in _PROTO_REL_PREV_OK:
            cursor = idx + 1
            continue
        auth_start = idx + len(needle)
        if needle.startswith("%25"):
            stop_re = _PCT2_AUTH_STOP_RE
        elif needle.startswith("%3a") or needle.startswith("%2f"):
            stop_re = _PCT1_AUTH_STOP_RE
        else:
            stop_re = _RAW_AUTH_STOP_RE
        last_at = -1
        last_at_len = 0
        auth_end = n
        for match in stop_re.finditer(low, auth_start):
            tok = match.group(0)
            if tok in ("@", "%40", "%2540"):
                last_at = match.start()
                last_at_len = len(tok)
            elif tok == "]" and _is_redacted_close(low, match.start()):
                continue
            else:
                auth_end = match.start()
                break
        if last_at != -1:
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            out.append(text[last_at : last_at + last_at_len])
            pos = cursor = last_at + last_at_len
        else:
            cursor = auth_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _is_bare_user_delim(ch):
    return ch in " \t\n/\\?#;,\"'<>()[]{}" or ch == "="


def _find_first_colon(creds_low, at_tok):
    candidates = [(":", 1)]
    if at_tok == "%2540":
        candidates.extend((("%253a", 5), ("%3a", 3)))
    elif at_tok == "%40":
        candidates.append(("%3a", 3))
    best_idx = -1
    best_len = 0
    for tok, tok_len in candidates:
        idx = creds_low.find(tok)
        if idx != -1 and (best_idx == -1 or idx < best_idx):
            best_idx = idx
            best_len = tok_len
    return best_idx, best_len


def _redact_bare_userinfo(text):
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    finder = _NeedleFinder(low, _AT_NEEDLES)
    out = []
    n = len(text)
    pos = 0
    cursor = 0
    floor = 0
    while cursor < n:
        at_idx, at_tok = finder.next_after(cursor)
        if at_idx == -1:
            break
        at_len = len(at_tok)
        left = at_idx
        while left > floor and not _is_bare_user_delim(low[left - 1]):
            left -= 1
        creds_low = low[left:at_idx]
        after = at_idx + at_len
        has_host = after < n and text[after] in _HOST_START_CHARS
        colon_idx, colon_tok_len = _find_first_colon(creds_low, at_tok)
        if not has_host or colon_idx <= 0:
            floor = at_idx + at_len
            cursor = at_idx + at_len
            continue
        user_low = creds_low[:colon_idx]
        # Skip mailto:user@host and similar non-credential schemes unless a second colon is present.
        if user_low in _NON_CRED_SCHEMES:
            next_colon = creds_low.find(":", colon_idx + colon_tok_len)
            if next_colon <= colon_idx + colon_tok_len:
                floor = at_idx + at_len
                cursor = at_idx + at_len
                continue
            left = left + colon_idx + colon_tok_len
            creds_low = low[left:at_idx]
            colon_idx = next_colon - (colon_idx + colon_tok_len)
            colon_tok_len = 1
        if colon_idx + colon_tok_len >= len(creds_low):
            floor = at_idx + at_len
            cursor = at_idx + at_len
            continue
        # Absorb consecutive @ within the same host token (e.g. passwords containing @).
        final_at = at_idx
        final_at_len = at_len
        scan = at_idx + at_len
        while scan < n and not _is_bare_user_delim(low[scan]):
            if low[scan] == "@":
                final_at = scan
                final_at_len = 1
                scan += 1
                continue
            if low.startswith("%2540", scan):
                final_at = scan
                final_at_len = 5
                scan += 5
                continue
            if low.startswith("%40", scan):
                final_at = scan
                final_at_len = 3
                scan += 3
                continue
            scan += 1
        out.append(text[pos:left])
        out.append(_REDACTED)
        out.append(text[final_at : final_at + final_at_len])
        pos = cursor = floor = final_at + final_at_len
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_params(text):
    if "=" not in text and "3d" not in text and "3D" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    finder = _NeedleFinder(low, _EQ_NEEDLES)
    out = []
    n = len(text)
    pos = 0
    cursor = 0
    floor = 0
    while cursor < n:
        eq_idx, eq_tok = finder.next_after(cursor)
        if eq_idx == -1:
            break
        eq_len = len(eq_tok)
        key_end = eq_idx
        if key_end >= floor + 2 and text[key_end - 2 : key_end] in ('\\"', "\\'"):
            key_end -= 2
        elif key_end > floor and text[key_end - 1] in ('"', "'"):
            key_end -= 1
        key_start = key_end
        while key_start > floor and low[key_start - 1] in _PARAM_KEY_CHARS:
            key_start -= 1
        key_start = _strip_leading_pct_delim(low, key_start, key_end)
        key_low = low[key_start:key_end]
        if not _is_secret_param(key_low):
            floor = cursor = eq_idx + eq_len
            continue
        val_start = eq_idx + eq_len
        if val_start >= n:
            break
        if text[val_start : val_start + 2] in ('\\"', "\\'"):
            qtok = text[val_start : val_start + 2]
            val_end, closed = _scan_quoted_value(text, val_start, qtok)
            out.append(text[pos:val_start])
            out.append(qtok)
            out.append(_REDACTED)
            if closed:
                out.append(qtok)
            pos = cursor = floor = val_end
            continue
        if text[val_start] in ('"', "'"):
            qtok = text[val_start]
            val_end, closed = _scan_quoted_value(text, val_start, qtok)
            out.append(text[pos:val_start])
            out.append(qtok)
            out.append(_REDACTED)
            if closed:
                out.append(qtok)
            pos = cursor = floor = val_end
            continue
        search_from = val_start
        val_end = n
        while search_from < n:
            stop_match = _PARAM_STOP_RE.search(low, search_from)
            if stop_match is None:
                break
            if stop_match.group(0) == "]" and _is_redacted_close(low, stop_match.start()):
                search_from = stop_match.end()
                continue
            val_end = stop_match.start()
            break
        if text[val_start:val_end] == "//":
            ws_end = val_end
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if text.startswith(_REDACTED, ws_end):
                tail_from = ws_end + len(_REDACTED)
                tail_end = n
                while tail_from < n:
                    tail_match = _PARAM_STOP_RE.search(low, tail_from)
                    if tail_match is None:
                        break
                    if tail_match.group(0) == "]" and _is_redacted_close(low, tail_match.start()):
                        tail_from = tail_match.end()
                        continue
                    tail_end = tail_match.start()
                    break
                val_end = tail_end
        if val_end == val_start:
            floor = cursor = val_start
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = cursor = floor = val_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _scan_cli_value(text, val_start):
    n = len(text)
    if text[val_start : val_start + 2] in ('\\"', "\\'"):
        qtok = text[val_start : val_start + 2]
        end, closed = _scan_quoted_value(text, val_start, qtok)
        return end, qtok, closed
    if text[val_start] in ('"', "'"):
        qtok = text[val_start]
        end, closed = _scan_quoted_value(text, val_start, qtok)
        return end, qtok, closed
    j = val_start
    while j < n and text[j] not in " \t\n\"'(),;]}":
        j += 1
        if j < n and text[j] == "]" and j >= 9 and text[j - 9 : j + 1].translate(_ASCII_LOWER) == "[redacted]":
            j += 1
    return j, "", False


def _prev_token_basename(text, idx):
    j = idx
    while j > 0 and text[j - 1] in (" ", "\t"):
        j -= 1
    end = j
    while j > 0 and text[j - 1] not in (" ", "\t", "\n", ";", "|", "&", "("):
        j -= 1
    return os.path.basename(text[j:end]).translate(_ASCII_LOWER)


def _redact_cli_flags(text):
    if "-" not in text:
        return text
    out = []
    n = len(text)
    pos = 0
    cursor = 0
    while cursor < n:
        match = _CLI_FLAG_RE.search(text, cursor)
        if not match:
            break
        flag = match.group(1)
        after_flag = match.end()
        if after_flag >= n:
            break
        if flag in ("-u", "-U"):
            if text[after_flag] in ("=", " ", "\t"):
                sep_end = after_flag + 1
                while sep_end < n and text[sep_end] in (" ", "\t"):
                    sep_end += 1
                if sep_end >= n or text[sep_end] == "-":
                    cursor = sep_end
                    continue
                val_end, qtok, closed = _scan_cli_value(text, sep_end)
                val = text[sep_end:val_end]
                if flag == "-u" and ":" not in val and _PYTHON_BIN_RE.match(_prev_token_basename(text, match.start())):
                    cursor = val_end
                    continue
                if val_end == sep_end:
                    cursor = val_end
                    continue
                out.append(text[pos:sep_end])
                out.append(qtok)
                out.append(_REDACTED)
                if closed:
                    out.append(qtok)
                pos = cursor = val_end
                continue
            val_end, qtok, closed = _scan_cli_value(text, after_flag)
            attached = text[after_flag:val_end]
            if ":" in attached:
                out.append(text[pos:after_flag])
                out.append(qtok)
                out.append(_REDACTED)
                if closed:
                    out.append(qtok)
                pos = cursor = val_end
                continue
            cursor = val_end
            continue
        sep_idx = after_flag
        if text[sep_idx] == "=":
            val_start = sep_idx + 1
        elif text[sep_idx] in (" ", "\t"):
            val_start = sep_idx + 1
            while val_start < n and text[val_start] in (" ", "\t"):
                val_start += 1
        else:
            cursor = after_flag
            continue
        if val_start >= n:
            break
        val_end, qtok, closed = _scan_cli_value(text, val_start)
        if val_end == val_start:
            cursor = val_start
            continue
        val = text[val_start:val_end]
        if flag == "--user" and _ASCII_DIGITS_RE.match(val):
            cursor = val_end
            continue
        out.append(text[pos:val_start])
        out.append(qtok)
        out.append(_REDACTED)
        if closed:
            out.append(qtok)
        pos = cursor = val_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_auth_schemes(text):
    if " " not in text and "\t" not in text:
        return text
    low = text.translate(_ASCII_LOWER)
    out = []
    n = len(text)
    pos = 0
    cursor = 0
    while cursor < n:
        match = _AUTH_SCHEME_HEAD_RE.search(low, cursor)
        if not match:
            break
        scheme_end = match.start()
        while scheme_end < match.end() and low[scheme_end] not in (" ", "\t"):
            scheme_end += 1
        scheme_low = low[match.start() : scheme_end]
        val_start = match.end()
        if val_start >= n:
            break
        if scheme_low in _KV_SCHEME_NAMES:
            scan = val_start
            matched_kv = False
            while scan < n:
                pair = _KV_PAIR_RE.match(low, scan)
                if not pair:
                    break
                matched_kv = True
                scan = pair.end()
                if scan < n and text[scan] == ",":
                    scan += 1
                    while scan < n and text[scan] in (" ", "\t"):
                        scan += 1
                    continue
                break
            if matched_kv:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = cursor = scan
                continue
        if text[val_start : val_start + 2] in ('\\"', "\\'"):
            qtok = text[val_start : val_start + 2]
            val_end, closed = _scan_quoted_value(text, val_start, qtok)
            out.append(text[pos:val_start])
            out.append(qtok)
            out.append(_REDACTED)
            if closed:
                out.append(qtok)
            pos = cursor = val_end
            continue
        if text[val_start] in ('"', "'"):
            qtok = text[val_start]
            val_end, closed = _scan_quoted_value(text, val_start, qtok)
            out.append(text[pos:val_start])
            out.append(qtok)
            out.append(_REDACTED)
            if closed:
                out.append(qtok)
            pos = cursor = val_end
            continue
        scan = val_start
        while scan < n:
            tok_from = scan
            tok_end = n
            while tok_from < n:
                stop_match = _AUTH_TOK_STOP_RE.search(low, tok_from)
                if stop_match is None:
                    break
                if stop_match.group(0) == "]" and _is_redacted_close(low, stop_match.start()):
                    tok_from = stop_match.end()
                    continue
                tok_end = stop_match.start()
                break
            if tok_end == scan:
                break
            tok_low = low[scan:tok_end]
            if tok_low in _AUTH_SCHEME_NAMES:
                ws_end = tok_end
                while ws_end < n and text[ws_end] in (" ", "\t"):
                    ws_end += 1
                if ws_end > tok_end and ws_end < n and text[ws_end] not in "\n,;\"']})":
                    scan = ws_end
                    continue
            scan = tok_end
            break
        if scan == val_start:
            cursor = val_start
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = cursor = scan
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_token_prefixes(text):
    if "hooks.slack.com" in text.translate(_ASCII_LOWER):
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    for pattern in _TOKEN_PATTERNS:
        text = pattern.sub(_REDACTED, text)
    return text


def _flatten_whitespace(text):
    if not text:
        return ""
    if "\t" not in text and "\n" not in text and "  " not in text:
        return text.strip()
    return _MULTI_WS_RE.sub(" ", text).strip()


def _truncate_clean(text, max_len):
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    cut = max_len - 3
    marker_start = text.rfind("[", max(0, cut - len(_REDACTED)), cut)
    if marker_start != -1 and text.startswith(_REDACTED, marker_start):
        if marker_start + len(_REDACTED) > cut:
            cut = marker_start
    return text[:cut].rstrip() + "..."


def _sanitize_diagnostic(text, max_len=_MAX_DIAGNOSTIC_LEN):
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    elif type(text) is not str:
        return ""
    if not text:
        return ""
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _collapse_redacted_brackets(cleaned)
    cleaned = _redact_pem_and_der(cleaned)
    cleaned = _redact_kv_and_headers(cleaned)
    cleaned = _redact_uri_userinfo(cleaned)
    cleaned = _redact_bare_userinfo(cleaned)
    cleaned = _redact_params(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_auth_schemes(cleaned)
    cleaned = _redact_token_prefixes(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    cleaned = _flatten_whitespace(cleaned)
    return _truncate_clean(cleaned, max_len)


def ensure_appop(run_command, device, package, op, mode, check_mode, timeout=DEFAULT_FAST_TIMEOUT):
    device = _validate_device(device)
    package = _validate_package(package)
    op = _validate_op(op)
    mode = _validate_mode(mode)
    check_mode = _validate_bool(check_mode, "check_mode")
    runner = _make_safe_runner(run_command, timeout=timeout)
    rc, out, _err = appops_get(runner, device, package, op)
    current = parse_appops_mode(out if type(rc) is int and rc == 0 else "")
    if current == mode:
        return False, "already"
    if check_mode:
        return True, "would_set"
    rc, _out, err = appops_set(runner, device, package, op, mode)
    if type(rc) is int and rc == 0:
        return True, "set"
    return False, _sanitize_diagnostic(err) or "failed"


def ensure_permission(run_command, device, package, permission, check_mode, timeout=DEFAULT_FAST_TIMEOUT):
    device = _validate_device(device)
    package = _validate_package(package)
    permission = _validate_permission(permission)
    check_mode = _validate_bool(check_mode, "check_mode")
    capture = {}
    runner = _make_safe_runner(run_command, timeout=timeout, capture=capture)
    if check_mode:
        return True, "would_grant"
    changed, status = pm_grant(runner, device, package, permission)
    item_changed = changed is True
    if status in ("already", "not_requested", "granted"):
        return item_changed, status
    # Preserve original casing from the command output so case-sensitive token prefixes redact.
    if capture:
        raw_combined = "\n".join(part for part in (capture.get("out", ""), capture.get("err", "")) if part)
        return item_changed, _sanitize_diagnostic(raw_combined) or "failed"
    return item_changed, _sanitize_diagnostic(status) or "failed"


def main():
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            appops=dict(
                type="list",
                elements="dict",
                options=dict(
                    package=dict(type="str", required=True),
                    op=dict(type="str", required=True),
                    mode=dict(
                        type="str",
                        default="allow",
                        choices=["allow", "ignore", "deny", "default"],
                    ),
                ),
            ),
            permissions=dict(
                type="list",
                elements="dict",
                options=dict(
                    package=dict(type="str", required=True),
                    permission=dict(type="str", required=True),
                ),
            ),
            skip_missing_packages=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        connect = _validate_bool(module.params["connect"], "connect")
        skip_missing = _validate_bool(module.params["skip_missing_packages"], "skip_missing_packages")
        appops = _validate_appops(module.params["appops"])
        permissions = _validate_permissions(module.params["permissions"])
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diagnostic(str(exc)) or "invalid module parameters")

    runner = _make_safe_runner(module.run_command, timeout=DEFAULT_FAST_TIMEOUT)
    results = []
    changed = False

    if connect and not module.check_mode:
        adb_connect(runner, device, timeout=int(DEFAULT_FAST_TIMEOUT))

    for item in appops:
        pkg = item["package"]
        if skip_missing and not package_installed(runner, device, pkg):
            results.append(dict(kind="appops", package=pkg, op=item["op"], status="skipped"))
            continue
        item_changed, status = ensure_appop(
            module.run_command,
            device,
            pkg,
            item["op"],
            item["mode"],
            module.check_mode,
        )
        changed = changed or item_changed
        results.append(dict(kind="appops", package=pkg, op=item["op"], status=status))

    for item in permissions:
        pkg = item["package"]
        perm = item["permission"]
        if skip_missing and not package_installed(runner, device, pkg):
            results.append(dict(kind="permission", package=pkg, permission=perm, status="skipped"))
            continue
        item_changed, status = ensure_permission(module.run_command, device, pkg, perm, module.check_mode)
        changed = changed or item_changed
        results.append(dict(kind="permission", package=pkg, permission=perm, status=status))

    module.exit_json(changed=changed, results=results)


if __name__ == "__main__":
    main()
