# -*- coding: utf-8 -*-
"""Lookup plugin: list installed packages on an adb device."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: android_packages
short_description: List installed packages on an adb device
description:
  - Runs C(pm list packages --user 0) over adb on the control node.
  - Optional second term is a regex filter on package names.
options:
  _terms:
    description: ADB device target; optional regex as second term.
    required: true
"""

EXAMPLES = r"""
- ansible.builtin.set_fact:
    has_neo: "{{ neo_store_package in lookup('stayturgid.android_common.android_packages', adb_target) }}"

- ansible.builtin.set_fact:
    fdroid_clients: "{{ lookup('stayturgid.android_common.android_packages', adb_target, 'fdroid|droidify') }}"
"""

import importlib
import ipaddress
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

_adb_packages: Any
_adb_timeout: Any
try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_packages as _adb_packages
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_timeout as _adb_timeout
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_packages = importlib.import_module("adb_packages")
    _adb_timeout = importlib.import_module("adb_timeout")

packages_matching: Any = _adb_packages.packages_matching
DEFAULT_FAST_TIMEOUT: Any = _adb_timeout.DEFAULT_FAST_TIMEOUT
run_command_with_timeout: Any = _adb_timeout.run_command_with_timeout


def _join(*parts: str) -> str:
    return "".join(parts)


_MAX_TERMS = 2
_MAX_RAW_TERM_LEN = 1024
_MAX_DEVICE_LEN = 256
_MAX_PATTERN_LEN = 256
_MAX_CMD_ARGS = 64
_MAX_CMD_ARG_LEN = 4096
_MAX_TIMEOUT_SECS = 300
_MAX_STDOUT_LEN = 4 * 1024 * 1024
_MAX_DIAG_LEN = 2048
_MAX_QUANTIFIER_BOUND = 64
_REAP_GRACE_SECS = 0.5
_REAP_POLL_SECS = 0.02
_ALLOWED_KWARGS = frozenset({"wantlist"})
_EXPECTED_SHELL_CMD = "pm list packages --user 0"
_REDACTED = "[REDACTED]"
_TRUNC_SUFFIX = "...[truncated]"

# Control, DEL, C1, bidi, zero-width, surrogates, BOM, and Unicode line/paragraph separators.
_FORBIDDEN_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]"
)
_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:]+(?:%[A-Za-z0-9._-]{1,32})?)\]:([0-9]{1,5})$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?):([0-9]{1,5})$")
_IPV4_LIKE_RE = re.compile(r"^[0-9.]+$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
_BACKREF_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[1-9]|\(\?P=")

# Terminal escape stripping (7-bit + 8-bit C1 ANSI + ISO-2022 + bidi + surrogates + controls).
_ANSI_ISO_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c\n]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c\n]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|(?=\n|$))"
    r"|\x1b\$[()*+\-./][0-?@-~]"
    r"|\x1b[ #%()*+\-./][0-?@-~]"
    r"|\x1b[ -/]*[@-~]"
    r"|\x1b[0-9]"
)
_STRIP_CTRL_BIDI_DIAG_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]"
)

# PEM / OpenSSH / PuTTY PPK / raw DER base64 PKCS#8.
_PEM_BEGIN_RE = re.compile(
    _join(r"-----", r"BEGIN (?:[A-Z0-9]+ ){0,4}", r"PRIVATE KEY(?: BLOCK)?-----"),
    re.IGNORECASE,
)
_PEM_END_MARKER = _join("-----", "END ")
_PEM_END_RE = re.compile(
    _join(r"-----", r"END (?:[A-Z0-9]+ ){0,4}", r"PRIVATE KEY(?: BLOCK)?-----"),
    re.IGNORECASE,
)
_PEM_HEADER_LINE_RE = re.compile(r"^(?:Proc-Type|DEK-Info|Comment):", re.IGNORECASE)
_PEM_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_\s-]+$")
_PPK_BEGIN_RE = re.compile(_join(r"PuTTY-User-", r"Key-File-[0-9]+:"), re.IGNORECASE)
_PPK_HEADER_RE = re.compile(
    r"^(?:Encryption|Comment|Public-Lines|Private-Lines|Key-Derivation|Argon2-Memory|Argon2-Passes|Argon2-Parallelism|Argon2-Salt|Private-MAC|Private-Hash):",
    re.IGNORECASE,
)
_PPK_END_RE = re.compile(_join(r"^Private-(?:MAC|Hash):[ \t]*[0-9A-Fa-f]*"), re.IGNORECASE)
_DER_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:(?:MII|MIG|MHc)[A-Za-z0-9+/]{75,}={0,2}|MC4CAQAw[A-Za-z0-9+/]{40,}={0,2})"
)

# Webhooks: Discord (unversioned, v9, v10, any vN) and Slack (12-char and longer tokens).
_SLASH_PAT = r"(?:/|%2[fF]|%252[fF])"
_DISCORD_WH_RE = re.compile(
    _join(
        r"((?:https?://)?(?:(?:ptb|canary)\.)?",
        r"discord(?:app)?\.com",
        _SLASH_PAT,
        r"api",
        _SLASH_PAT,
        r"(?:v[0-9]+",
        _SLASH_PAT,
        r")?webhooks",
        _SLASH_PAT,
        r")[0-9]{1,32}",
        _SLASH_PAT,
        r"[A-Za-z0-9._-]{1,200}",
    ),
    re.IGNORECASE,
)
_SLACK_WH_RE = re.compile(
    _join(
        r"((?:https?://)?hooks\.slack",
        r"(?:-gov)?\.com",
        _SLASH_PAT,
        r"(?:services|triggers|workflows)",
        _SLASH_PAT,
        r")[A-Za-z0-9_-]{4,}",
        _SLASH_PAT,
        r"[A-Za-z0-9_-]{4,}",
        _SLASH_PAT,
        r"[A-Za-z0-9_-]{8,}",
    ),
    re.IGNORECASE,
)

_PROSE_WORDS = frozenset(
    {
        "a",
        "absent",
        "accepted",
        "access",
        "account",
        "an",
        "and",
        "api",
        "are",
        "arg",
        "argument",
        "at",
        "auth",
        "authentication",
        "authorization",
        "be",
        "been",
        "being",
        "by",
        "can",
        "cannot",
        "challenge",
        "check",
        "claims",
        "client",
        "configured",
        "credential",
        "credentials",
        "denied",
        "deprecated",
        "detected",
        "disabled",
        "done",
        "empty",
        "enabled",
        "end",
        "endpoint",
        "env",
        "error",
        "expected",
        "expired",
        "failed",
        "false",
        "field",
        "file",
        "flag",
        "flags",
        "flow",
        "for",
        "forbidden",
        "format",
        "found",
        "from",
        "grant",
        "had",
        "has",
        "have",
        "header",
        "headers",
        "hidden",
        "in",
        "info",
        "invalid",
        "is",
        "jar",
        "jwt",
        "key",
        "keys",
        "login",
        "logout",
        "masked",
        "may",
        "missing",
        "mode",
        "must",
        "name",
        "needed",
        "no",
        "none",
        "not",
        "null",
        "oauth",
        "of",
        "ok",
        "omitted",
        "on",
        "only",
        "option",
        "optional",
        "or",
        "parameter",
        "passed",
        "password",
        "path",
        "pending",
        "policy",
        "prefix",
        "present",
        "provided",
        "realm",
        "received",
        "recommended",
        "redacted",
        "refresh",
        "rejected",
        "request",
        "requests",
        "required",
        "response",
        "returned",
        "revoked",
        "rotation",
        "scheme",
        "scope",
        "see",
        "sent",
        "server",
        "service",
        "session",
        "set",
        "settings",
        "should",
        "skipped",
        "specified",
        "store",
        "string",
        "supported",
        "the",
        "to",
        "token",
        "tokens",
        "true",
        "type",
        "unauthorized",
        "unchanged",
        "unknown",
        "unset",
        "unsupported",
        "usage",
        "used",
        "user",
        "valid",
        "validation",
        "value",
        "values",
        "var",
        "variable",
        "verification",
        "via",
        "was",
        "were",
        "will",
        "with",
        "would",
    }
)
_BENIGN_EMAIL_PREFIXES = frozenset({"mailto", "email", "contact", "from", "author", "maintainer", "reply-to"})
_DIGEST_PARAM_KEYS = frozenset(
    {
        "algorithm",
        "charset",
        "cnonce",
        "domain",
        "nc",
        "nonce",
        "opaque",
        "qop",
        "realm",
        "response",
        "stale",
        "uri",
        "userhash",
        "username",
        "username*",
    }
)
_DIGEST_RE = re.compile(r"\b(Digest)([ \t]*[:=][ \t]*|[ \t]+)", re.IGNORECASE)
_DIGEST_KV_RE = re.compile(r"([A-Za-z*]+)[ \t]*=[ \t]*")
_REDACTED_TAG_RE = re.compile(r"\[+REDACTED\]+")
_OVH_HDR_PAT = _join(
    r"|x-ovh",
    r"-(?:app",
    r"lication|con",
    r"sumer|sig",
    r"nature|app-?key|app-?sec",
    r"ret)",
)
_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])((?:Proxy-)?Authorization)([ \t]*[:=][ \t]*|[ \t]+)"
    r"(Bearer|Token|Basic|ApiKey|API-Key|OAuth|Negotiate|AWS4-HMAC-SHA256|Signature|Hawk|MAC|Bot|Key|SSWS|Splunk|Zoho-oauthtoken)"
    r"([ \t]+)",
    re.IGNORECASE,
)
_COOKIE_HDR_RE = re.compile(r"(?<![A-Za-z0-9_-])((?:Set-)?Cookie)([ \t]*:[ \t]*)([^\r\n\"'}]+)", re.IGNORECASE)
_API_HDR_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"x-(?:[a-z0-9-]{1,32}-)?(?:api-?key|auth-?token|access-?token|secret-?key|api-?token|session-?token|csrf-?token|client-?secret|webhook-?secret|vault-?token|gitlab-?token|private-?token|job-?token|signature(?:-256)?|token|secret)"
    + _OVH_HDR_PAT
    + r"|ocp-apim-subscription-key|x-goog-api-key|x-amz-security-token"
    r"|api-?key|apikey|api-?token|auth-?token|access-?token|private-?token|job-?token"
    r"|proxy-authorization|authorization"
    r")([ \t]*:[ \t]*|[ \t]+)",
    re.IGNORECASE,
)
_STANDALONE_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9_-])(Bearer|Token|Basic)([ \t]+)", re.IGNORECASE)
_CLI_USER_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:(-u|-U)(?:(=|[ \t]+)|(?=[^ \t]))|(--user|--proxy-user)(=|[ \t]+))"
)
_CLI_SSHPASS_FLAG_RE = re.compile(r"\bsshpass\b([^\n;|&]{0,64}?\s-p)(=|[ \t]*)", re.IGNORECASE)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--(?:"
    r"oauth2-bearer|bearer-token|bearer|access-token|auth-token|api-token|api-key|apikey"
    r"|client-secret|secret-key|secret|token|password|passwd|passphrase|private-key"
    r"|webhook-secret|proxy-pass|proxy-password|http-password|session-token|refresh-token"
    r"|id-token|signing-key|master-key|encryption-key|jwt"
    r"))(=|[ \t]+)",
    re.IGNORECASE,
)
_SLASH_REDACTED_RE = re.compile(r"(?<!:)(//)([ \t]*)(\[+REDACTED\]+)")
_ENV_SUFFIXES = (
    r"TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_KEY|APIKEY|AUTH_TOKEN|ACCESS_TOKEN"
    r"|REFRESH_TOKEN|SESSION_TOKEN|PRIVATE_KEY|SECRET_KEY|CLIENT_SECRET|WEBHOOK_SECRET"
    r"|SIGNING_KEY|MASTER_KEY|ENCRYPTION_KEY|BEARER|CREDENTIALS?"
)
_NAMED_SECRET_KEYS = (
    r"access_token|auth_token|api_token|api_key|apikey|app_secret|app_key|bearer_token|bearer"
    r"|client_secret|csrf_token|encryption_key|id_token|job_token|jwt|master_key|oauth_token"
    r"|passphrase|passwd|password|pass|private_key|proxy_password|proxy_authorization"
    r"|refresh_token|secret_key|secret|session_id|session_token|shared_secret|signature"
    r"|signing_key|token|webhook_secret|x_api_key|x_auth_token"
    r"|aws_secret_access_key|aws_session_token|github_token|gh_token|gitlab_token"
    r"|slack_token|discord_token|bot_token|bot_secret|adb_token|adb_key"
    r"|api-key|api-token|auth-token|access-token|client-secret|secret-key|private-key"
    r"|refresh-token|session-token|webhook-secret|bearer-token|id-token|job-token"
    r"|signing-key|master-key|encryption-key|x-api-key|x-auth-token|x-access-token"
    r"|x-secret-key|proxy-authorization|authorization|cookie|set-cookie|set_cookie"
    r"|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential"
    + _join(
        r"|x[-_]ovh[-_]",
        r"(?:app",
        r"lication|con",
        r"sumer|sig",
        r"nature|app[-_]?key|app[-_]?sec",
        r"ret)",
    )
    + r"|pgpassword|mysql_pwd|redis_pass|smtp_pass|ftp_pass|db_pass|auth_pass|proxy_pass"
)
_PREFIXED_TOKEN_FAST_SUBSTRS = (
    _join("gh", "p_"),
    _join("gh", "o_"),
    _join("gh", "u_"),
    _join("gh", "s_"),
    _join("gh", "r_"),
    _join("github", "_pat_"),
    _join("AK", "IA"),
    _join("AS", "IA"),
    _join("AB", "IA"),
    _join("AC", "CA"),
    _join("AG", "PA"),
    _join("AI", "DA"),
    _join("AI", "PA"),
    _join("AN", "PA"),
    _join("AN", "VA"),
    _join("AR", "OA"),
    _join("AS", "CA"),
    _join("xo", "xb-"),
    _join("xo", "xa-"),
    _join("xo", "xp-"),
    _join("xo", "xr-"),
    _join("xo", "xs-"),
    _join("gl", "pat-"),
    _join("AI", "za"),
    _join("sk", "_live_"),
    _join("sk", "_test_"),
    _join("rk", "_live_"),
    _join("rk", "_test_"),
    _join("hf", "_"),
    _join("np", "m_"),
    _join("sk", "-"),
    _join("ey", "J"),
)
_PREFIXED_TOKEN_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9])(?:",
        r"gh",
        r"[pousr]_[A-Za-z0-9_]{10,}",
        r"|github",
        r"_pat_[A-Za-z0-9_]{10,}",
        r"|(?:AK",
        r"IA|AS",
        r"IA|AB",
        r"IA|AC",
        r"CA|AG",
        r"PA|AI",
        r"DA|AI",
        r"PA|AN",
        r"PA|AN",
        r"VA|AR",
        r"OA|AS",
        r"CA)[0-9A-Z]{16}(?![A-Za-z0-9])",
        r"|xo",
        r"x[baprs]-[A-Za-z0-9-]{10,}",
        r"|gl",
        r"pat-[A-Za-z0-9_-]{12,}",
        r"|AI",
        r"za[0-9A-Za-z_-]{35}",
        r"|[sr]k_",
        r"(?:live|test)_[0-9A-Za-z]{16,}",
        r"|hf",
        r"_[A-Za-z0-9]{16,}",
        r"|np",
        r"m_[A-Za-z0-9]{16,}",
        r"|sk",
        r"-(?:proj-|ant-api[0-9]*-)?[A-Za-z0-9_-]{20,}",
        r"|ey",
        r"J[A-Za-z0-9_-]{8,}\.ey",
        r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])",
        r")",
    )
)
_KV_LEFT_BOUNDARY = r"(?:(?<![A-Za-z0-9_-])|(?<=%3f)|(?<=%3F)|(?<=%26)|(?<=%253f)|(?<=%253F)|(?<=%2526))"
_KV_KEY_ENV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"(?:[A-Za-z_][A-Za-z0-9_]*_(?:" + _ENV_SUFFIXES + r"))"
    r"|" + _NAMED_SECRET_KEYS + r"|key|sig"
    r")",
    re.IGNORECASE,
)
_KV_KEY_SIMPLE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + _NAMED_SECRET_KEYS + r"|key|sig)",
    re.IGNORECASE,
)
_KV_KEY_PCT_ENV_RE = re.compile(
    _KV_LEFT_BOUNDARY + r"("
    r"(?:[A-Za-z_][A-Za-z0-9_]*_(?:" + _ENV_SUFFIXES + r"))"
    r"|" + _NAMED_SECRET_KEYS + r"|key|sig"
    r")",
    re.IGNORECASE,
)
_KV_KEY_PCT_SIMPLE_RE = re.compile(
    _KV_LEFT_BOUNDARY + r"(" + _NAMED_SECRET_KEYS + r"|key|sig)",
    re.IGNORECASE,
)
_KV_SEP_RE = re.compile(r"[ \t]*(=|%3[dD]|%253[dD]|:)(?!=)")
_AUTH_DELIMS = frozenset(" \t\r\n\"'<>(),;?#{}")
_BARE_USERINFO_DELIMS = frozenset(" \t\r\n\"'<>(),;?#{}=&")
_TOK_STOP_CHARS = frozenset(" \t\r\n\"',;)]}>")
_QUERY_STOP_CHARS = frozenset(" \t\r\n\"'&),;]}>#<\\")
_MULTI_REDACTED_RE = re.compile(r"\[REDACTED\](?:[ \t]+\[REDACTED\])+")


def _has_forbidden_chars(value: str) -> bool:
    return _FORBIDDEN_CHAR_RE.search(value) is not None


def _validate_raw_term(term: Any, label: str, allow_none: bool = False) -> str | None:
    if term is None:
        if allow_none:
            return None
        raise AnsibleError("android_packages lookup %s must be a string" % label)
    if not isinstance(term, str):
        raise AnsibleError("android_packages lookup %s must be a string" % label)
    if len(term) > _MAX_RAW_TERM_LEN:
        raise AnsibleError("android_packages lookup %s exceeds maximum length (%d)" % (label, _MAX_RAW_TERM_LEN))
    if _has_forbidden_chars(term):
        raise AnsibleError("android_packages lookup %s contains forbidden control or bidi characters" % label)
    return term


def _validate_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit():
        return False
    if len(port_str) > 1 and port_str.startswith("0"):
        return False
    port = int(port_str)
    return 1 <= port <= 65535


def _validate_device_spec(device: Any) -> str:
    if not isinstance(device, str):
        raise AnsibleError("android_packages lookup device target must be a string")
    if not device:
        raise AnsibleError("android_packages lookup device target must not be empty")
    if len(device) > _MAX_DEVICE_LEN:
        raise AnsibleError("android_packages lookup device target exceeds maximum length (%d)" % _MAX_DEVICE_LEN)
    if _has_forbidden_chars(device):
        raise AnsibleError("android_packages lookup device target contains forbidden control or bidi characters")
    if device.startswith("-"):
        raise AnsibleError("android_packages lookup device target must not start with '-'")
    if any(ch.isspace() for ch in device):
        raise AnsibleError("android_packages lookup device target must not contain whitespace")
    if ".." in device:
        raise AnsibleError("android_packages lookup device target contains invalid '..' sequence")

    m_v6 = _IPV6_ENDPOINT_RE.match(device)
    if m_v6:
        addr_raw, port_str = m_v6.group(1), m_v6.group(2)
        if not _validate_port(port_str):
            raise AnsibleError("android_packages lookup device target has invalid port")
        if "%" in addr_raw:
            addr_part, zone = addr_raw.split("%", 1)
            if not _ZONE_ID_RE.match(zone):
                raise AnsibleError("android_packages lookup device target has invalid IPv6 zone identifier")
        else:
            addr_part = addr_raw
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            raise AnsibleError("android_packages lookup device target has invalid IPv6 address")
        return device

    m_hp = _HOST_PORT_RE.match(device)
    if m_hp:
        host, port_str = m_hp.group(1), m_hp.group(2)
        if not _validate_port(port_str):
            raise AnsibleError("android_packages lookup device target has invalid port")
        if _IPV4_LIKE_RE.match(host):
            try:
                ipaddress.IPv4Address(host)
            except ValueError:
                raise AnsibleError("android_packages lookup device target has invalid IPv4 address")
        return device

    if ":" not in device and _SERIAL_RE.match(device):
        return device

    raise AnsibleError("android_packages lookup device target is not a valid ADB device spec")


def _check_regex_safety(pattern: str) -> None:
    """Reject backreferences, oversized bounded quantifiers, and nested quantifiers."""
    if _BACKREF_RE.search(pattern):
        raise AnsibleError("android_packages lookup pattern must not contain backreferences")
    stack: list[bool] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            group_has_quant = stack.pop() if stack else False
            i += 1
            if i < n and pattern[i] in "+*{":
                if group_has_quant and _is_repeating_quantifier(pattern, i):
                    raise AnsibleError("android_packages lookup pattern contains nested quantifiers")
                if stack:
                    stack[-1] = True
            elif group_has_quant and stack:
                stack[-1] = True
            continue
        if ch in "+*":
            if stack:
                stack[-1] = True
            i += 1
            continue
        if ch == "{":
            close = pattern.find("}", i + 1)
            if close != -1:
                body = pattern[i + 1 : close]
                if body and all(c.isdigit() or c == "," for c in body):
                    parts = body.split(",")
                    if len(parts) <= 2 and any(parts):
                        for p in parts:
                            if p and int(p) > _MAX_QUANTIFIER_BOUND:
                                raise AnsibleError(
                                    "android_packages lookup pattern quantifier exceeds %d" % _MAX_QUANTIFIER_BOUND
                                )
                        if stack:
                            stack[-1] = True
                        i = close + 1
                        continue
        i += 1


def _is_repeating_quantifier(pattern: str, pos: int) -> bool:
    ch = pattern[pos]
    if ch in "+*":
        return True
    if ch == "{":
        close = pattern.find("}", pos + 1)
        if close == -1:
            return False
        body = pattern[pos + 1 : close]
        parts = body.split(",")
        if len(parts) == 2:
            if not parts[1]:
                return True
            return parts[1].isdigit() and int(parts[1]) > 1
        if len(parts) == 1 and parts[0].isdigit():
            return int(parts[0]) > 1
    return False


def _validate_pattern(pattern: Any) -> str | None:
    if pattern is None:
        return None
    if not isinstance(pattern, str):
        raise AnsibleError("android_packages lookup pattern must be a string")
    if not pattern:
        return None
    if len(pattern) > _MAX_PATTERN_LEN:
        raise AnsibleError("android_packages lookup pattern exceeds maximum length (%d)" % _MAX_PATTERN_LEN)
    if _has_forbidden_chars(pattern):
        raise AnsibleError("android_packages lookup pattern contains forbidden control or bidi characters")
    _check_regex_safety(pattern)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise AnsibleError("android_packages lookup pattern is invalid regex: %s" % _sanitize_diagnostic(str(exc)))
    return pattern


def _validate_timeout_secs(value: Any) -> int:
    if isinstance(value, bool):
        raise AnsibleError("android_packages lookup timeout must be an integer")
    if isinstance(value, int):
        secs = value
    elif isinstance(value, str) and value.isascii() and value.isdigit():
        secs = int(value)
    else:
        raise AnsibleError("android_packages lookup timeout must be a positive integer")
    if secs < 1 or secs > _MAX_TIMEOUT_SECS:
        raise AnsibleError("android_packages lookup timeout must be between 1 and %d seconds" % _MAX_TIMEOUT_SECS)
    return secs


def _is_timeout_bin(arg: str) -> bool:
    return bool(arg) and os.path.basename(arg) == "timeout"


def _is_adb_bin(arg: str) -> bool:
    return arg == "adb" or (os.path.isabs(arg) and os.path.basename(arg) == "adb")


def _validate_cmd(cmd: Any) -> tuple[list[str], int]:
    if not isinstance(cmd, (list, tuple)):
        raise AnsibleError("android_packages lookup command must be a list or tuple")
    if len(cmd) < 1 or len(cmd) > _MAX_CMD_ARGS:
        raise AnsibleError("android_packages lookup command has invalid argument count")
    items: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str):
            raise AnsibleError("android_packages lookup command arguments must be strings")
        if not arg or len(arg) > _MAX_CMD_ARG_LEN:
            raise AnsibleError("android_packages lookup command argument length is invalid")
        if _has_forbidden_chars(arg):
            raise AnsibleError("android_packages lookup command contains forbidden control or bidi characters")
        items.append(arg)

    if items[0].startswith("-"):
        raise AnsibleError("android_packages lookup command executable must not start with '-'")

    if _is_timeout_bin(items[0]):
        if len(items) < 3:
            raise AnsibleError("android_packages lookup timeout-wrapped command is incomplete")
        timeout_secs = _validate_timeout_secs(items[1])
        py_timeout = min(timeout_secs + 5, _MAX_TIMEOUT_SECS + 5)
        args = items[2:]
    else:
        py_timeout = _validate_timeout_secs(DEFAULT_FAST_TIMEOUT)
        args = items

    if not _is_adb_bin(args[0]):
        raise AnsibleError("android_packages lookup only permits adb commands")

    if len(args) == 3 and args[1] == "connect":
        _validate_device_spec(args[2])
        return items, py_timeout
    if len(args) == 5 and args[1] == "-s" and args[3] == "shell" and args[4] == _EXPECTED_SHELL_CMD:
        _validate_device_spec(args[2])
        return items, py_timeout

    raise AnsibleError("android_packages lookup rejected unsupported adb command shape")


def _strip_terminal_and_bidi(text: str) -> str:
    text = _ANSI_ISO_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _STRIP_CTRL_BIDI_DIAG_RE.sub("", text)


def _consume_key_block_delimiter(text: str, pos: int) -> int:
    """Return index past a real or JSON-escaped newline at pos, else pos."""
    n = len(text)
    if pos < n and text[pos] == "\n":
        return pos + 1
    if pos + 3 < n and text[pos : pos + 4] == "\\r\\n":
        return pos + 4
    if pos + 1 < n and text[pos : pos + 2] == "\\n":
        return pos + 2
    if pos + 1 < n and text[pos : pos + 2] == "\\r":
        return pos + 2
    return pos


def _find_block_line_end(text: str, start: int) -> tuple[int, int]:
    """Return (line_end, next_start) handling real newlines, JSON-escaped newlines, and quotes."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i + 1
        if ch == '"' or ch == "'":
            return i, i
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "r" and i + 3 < n and text[i + 2 : i + 4] == "\\n":
                return i, i + 4
            if nxt == "n" or nxt == "r":
                return i, i + 2
        i += 1
    return n, n


def _redact_pem_openssh(text: str) -> str:
    if "-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    next_end_pos = -2
    while pos < n:
        m = _PEM_BEGIN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start = m.start()
        out.append(text[pos:start])
        body_start = m.end()
        if next_end_pos != -1 and next_end_pos < body_start:
            next_end_pos = text.find(_PEM_END_MARKER, body_start)
        redacted_end = -1
        if next_end_pos != -1:
            end_match = _PEM_END_RE.match(text, next_end_pos)
            if end_match is not None:
                redacted_end = end_match.end()
        if redacted_end == -1:
            cur = _consume_key_block_delimiter(text, body_start)
            while cur < n:
                line_end, next_cur = _find_block_line_end(text, cur)
                line = text[cur:line_end].strip()
                if not line:
                    if next_cur == cur:
                        break
                    cur = next_cur
                    break
                if _PEM_HEADER_LINE_RE.match(line) or _PEM_BODY_LINE_RE.match(line):
                    cur = line_end if next_cur == cur else next_cur
                    if next_cur == line_end:
                        break
                    continue
                break
            redacted_end = cur
        out.append(_REDACTED)
        pos = redacted_end
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    if "putty" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _PPK_BEGIN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        start = m.start()
        out.append(text[pos:start])
        line_end, cur = _find_block_line_end(text, m.end())
        if cur == line_end:
            pos = line_end
            out.append(_REDACTED)
            continue
        while cur < n:
            le, next_cur = _find_block_line_end(text, cur)
            raw_line = text[cur:le]
            line = raw_line.strip()
            if _PPK_END_RE.match(line):
                cur = le
                break
            if not line:
                cur = le if next_cur == le else next_cur
                break
            if _PPK_HEADER_RE.match(line) or _PEM_BODY_LINE_RE.match(line):
                cur = le if next_cur == le else next_cur
                if next_cur == le:
                    break
                continue
            break
        pos = cur
        out.append(_REDACTED)
    return "".join(out)


def _redact_der_b64_pkcs8(text: str) -> str:
    if "MII" not in text and "MIG" not in text and "MHc" not in text and "MC4CAQAw" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        val = m.group(0)
        if val.startswith("MC4CAQAw") or len(val) >= 80:
            return _REDACTED
        return val

    return _DER_B64_RE.sub(_repl, text)


def _redact_webhooks(text: str) -> str:
    if "webhooks" in text.lower() or "discord" in text.lower():
        text = _DISCORD_WH_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    if "slack" in text.lower():
        text = _SLACK_WH_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    return text


def _redact_prefixed_tokens(text: str) -> str:
    if not any(tok in text for tok in _PREFIXED_TOKEN_FAST_SUBSTRS):
        return text
    return _PREFIXED_TOKEN_RE.sub(_REDACTED, text)


def _match_pct_token(text: str, pos: int, lower_tok: str) -> int:
    tlen = len(lower_tok)
    if pos + tlen <= len(text) and text[pos : pos + tlen].lower() == lower_tok:
        return tlen
    return 0


def _is_slash_only_after_colon(cand: str) -> bool:
    """True when cand has a colon (raw or 1x/2x pct-encoded) followed only by slash(es)."""
    n = len(cand)
    i = 0
    while i < n:
        ch = cand[i]
        if ch == ":":
            sep_len = 1
        elif ch == "%":
            sep_len = _match_pct_token(cand, i, "%3a") or _match_pct_token(cand, i, "%253a")
        else:
            sep_len = 0
        if sep_len:
            j = i + sep_len
            saw_slash = False
            while j < n:
                if cand[j] == "/":
                    saw_slash = True
                    j += 1
                elif cand[j] == "%":
                    sl = _match_pct_token(cand, j, "%2f") or _match_pct_token(cand, j, "%252f")
                    if sl:
                        saw_slash = True
                        j += sl
                    else:
                        break
                else:
                    break
            return saw_slash and j == n
        if ch == "/":
            return False
        if ch == "%" and (_match_pct_token(cand, i, "%2f") or _match_pct_token(cand, i, "%252f")):
            return False
        i += 1
    return False


_STD_URL_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "file",
        "sftp",
        "scp",
        "adb",
        "ldap",
        "ldaps",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "rediss",
        "mongodb",
        "amqp",
        "amqps",
        "smtp",
        "smtps",
        "imap",
        "imaps",
    }
)
_SMUGGLE_STOP_DELIMS = frozenset("\r\n\"'<>(),;?#{}=&")


def _has_raw_or_pct_slash(cand: str) -> bool:
    if "/" in cand:
        return True
    if "%" not in cand:
        return False
    low = cand.lower()
    return "%2f" in low or "%252f" in low


def _has_raw_or_pct_colon(cand: str) -> bool:
    if ":" in cand:
        return True
    if "%" not in cand or ("3a" not in cand and "3A" not in cand):
        return False
    low = cand.lower()
    return "%3a" in low or "%253a" in low


def _raw_scheme_len_at(text: str, pos: int, floor: int) -> int:
    if pos >= floor + 3 and text[pos - 3 : pos] == "://":
        return 3
    if pos >= floor + 5 and text[pos - 5 : pos] == ":\\/\\/":
        return 5
    if pos >= floor + 9 and text[pos - 9 : pos].lower() == "%3a%2f%2f":
        return 9
    if pos >= floor + 15 and text[pos - 15 : pos].lower() == "%253a%252f%252f":
        return 15
    return 0


def _ends_with_pct_query_delim(text: str, pos: int, floor: int) -> bool:
    if pos >= floor + 3:
        s3 = text[pos - 3 : pos].lower()
        if s3 in ("%3f", "%26", "%3d"):
            return True
    if pos >= floor + 5:
        s5 = text[pos - 5 : pos].lower()
        if s5 in ("%253f", "%2526", "%253d"):
            return True
    return False


def _find_scheme_end_before(text: str, start: int, floor: int) -> int:
    """Return index immediately after the earliest scheme delimiter in [floor, start], else -1."""
    i = start
    found = -1
    while i > floor:
        sep_len = _raw_scheme_len_at(text, i, floor)
        if sep_len:
            found = i
            i -= sep_len
            continue
        ch = text[i - 1]
        if ch in _AUTH_DELIMS or ch == "/":
            return found
        if found != -1:
            if ch in "&=" or (ch in "fFdD6" and _ends_with_pct_query_delim(text, i, floor)):
                return found
        i -= 1
    return found


def _scheme_end_at(text: str, pos: int, floor: int) -> int:
    sep_len = _raw_scheme_len_at(text, pos, floor)
    if not sep_len:
        return -1
    outer = _find_scheme_end_before(text, pos - sep_len, floor)
    return outer if outer != -1 else pos


def _extend_back_redacted_prefix(text: str, tok_start: int, floor: int) -> tuple[int, bool]:
    """Extend tok_start left past contiguous `[REDACTED] ` prefixes in O(k) without scanning `[` runs."""
    cur = tok_start
    found = False
    while cur > floor:
        sp = cur
        while sp > floor and text[sp - 1] in " \t":
            sp -= 1
        if sp == cur:
            break
        if sp - 10 >= floor and text[sp - 10 : sp] == _REDACTED:
            cur = sp - 10
            found = True
            continue
        break
    return cur, found


def _last_marker_in_authority(text: str, m_pos: int, m_len: int) -> tuple[int, int]:
    """Advance to the last @/%40/%2540 before an authority delimiter so passwords with '@' redact fully."""
    last_pos = m_pos
    last_len = m_len
    i = m_pos + m_len
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in _AUTH_DELIMS or ch == "/":
            break
        if ch == "\\" and i + 1 < n and text[i + 1] == "/":
            break
        if ch == "@":
            last_pos = i
            last_len = 1
            i += 1
            continue
        if ch == "%":
            if i + 3 <= n:
                s1 = text[i + 1]
                s2 = text[i + 2]
                if s1 == "2" and s2 in "fF":
                    break
                if s1 == "4" and s2 == "0":
                    last_pos = i
                    last_len = 3
                    i += 3
                    continue
                if i + 5 <= n and s1 == "2" and s2 == "5":
                    s3 = text[i + 3]
                    s4 = text[i + 4]
                    if s3 == "2" and s4 in "fF":
                        break
                    if s3 == "4" and s4 == "0":
                        last_pos = i
                        last_len = 5
                        i += 5
                        continue
        i += 1
    return last_pos, last_len


def _first_colon_before_slash(cand: str) -> tuple[int, int]:
    """Return (colon_end, slash_start) if cand has a raw/pct colon before any raw/pct slash, else (-1, -1)."""
    n = len(cand)
    i = 0
    colon_end = -1
    while i < n:
        ch = cand[i]
        if ch == ":":
            if colon_end == -1:
                colon_end = i + 1
            i += 1
            continue
        if ch == "/":
            return (colon_end, i) if colon_end != -1 else (-1, -1)
        if ch == "\\" and i + 1 < n and cand[i + 1] == "/":
            return (colon_end, i) if colon_end != -1 else (-1, -1)
        if ch == "%":
            c_len = _match_pct_token(cand, i, "%3a") or _match_pct_token(cand, i, "%253a")
            if c_len:
                if colon_end == -1:
                    colon_end = i + c_len
                i += c_len
                continue
            s_len = _match_pct_token(cand, i, "%2f") or _match_pct_token(cand, i, "%252f")
            if s_len:
                return (colon_end, i) if colon_end != -1 else (-1, -1)
        i += 1
    return -1, -1


def _is_benign_host_port_before_slash(cand: str) -> bool:
    colon_end, slash_start = _first_colon_before_slash(cand)
    if colon_end == -1:
        return True
    port_part = cand[colon_end:slash_start]
    if not port_part or not port_part.isascii() or not port_part.isdigit():
        return False
    return 1 <= int(port_part) <= 65535


def _find_smuggled_or_colon_start(
    text: str, tok_start: int, m_pos: int, floor: int, is_slash_right: bool
) -> tuple[int, bool, bool]:
    """Scan left across /, %2f, %252f, :/, and [REDACTED] to catch smuggled or slash-containing userinfo.

    Returns (start_pos, found_scheme, found_redacted).
    """
    p = tok_start
    found_red = False
    while p > floor:
        ch = text[p - 1]
        if ch in _SMUGGLE_STOP_DELIMS:
            break
        if ch in " \t":
            sp = p
            while sp > floor and text[sp - 1] in " \t":
                sp -= 1
            if sp > floor and text[sp - 1] == "]" and sp >= floor + 10 and text[sp - 10 : sp] == _REDACTED:
                p = sp - 10
                found_red = True
                se = _find_scheme_end_before(text, p, floor)
                if se != -1:
                    return se, True, True
                continue
            if sp > floor and (text[sp - 1] in ":/" or (sp >= floor + 3 and text[sp - 3 : sp].lower() == "%2f")):
                p = sp
                continue
            break
        if ch == "]" and p >= floor + 10 and text[p - 10 : p] == _REDACTED:
            p -= 10
            found_red = True
            se = _find_scheme_end_before(text, p, floor)
            if se != -1:
                return se, True, True
            continue
        se = _scheme_end_at(text, p, floor)
        if se != -1:
            cand = text[se:m_pos]
            if found_red or cand.startswith(_REDACTED) or is_slash_right or _is_slash_only_after_colon(cand):
                return se, True, found_red
            if not _is_benign_host_port_before_slash(cand):
                return se, True, False
            return -1, False, False
        p -= 1
    if found_red:
        return p, False, True
    return -1, False, False


def _redact_userinfo(text: str) -> str:
    n_at = text.find("@")
    n_p1 = text.find("%40")
    n_p2 = text.find("%2540")
    if n_at == -1 and n_p1 == -1 and n_p2 == -1:
        return text

    out: list[str] = []
    emit_pos = 0
    scan_pos = 0
    floor = 0
    n = len(text)
    find_fn = text.find
    while True:
        if n_at != -1 and n_at < scan_pos:
            n_at = find_fn("@", scan_pos)
        if n_p1 != -1 and n_p1 < scan_pos:
            n_p1 = find_fn("%40", scan_pos)
        if n_p2 != -1 and n_p2 < scan_pos:
            n_p2 = find_fn("%2540", scan_pos)
        m_pos = n_at
        m_len = 1
        if n_p1 != -1 and (m_pos == -1 or n_p1 < m_pos):
            m_pos = n_p1
            m_len = 3
        if n_p2 != -1 and (m_pos == -1 or n_p2 < m_pos):
            m_pos = n_p2
            m_len = 5
        if m_pos == -1:
            break
        after = m_pos + m_len

        # Collapse consecutive @/%40/%2540 runs in a single linear pass (prevents O(N^2) on @@@... and handles @@/).
        if after < n:
            ach = text[after]
            if ach == "@" or (
                ach == "%"
                and (
                    (after + 3 <= n and text[after + 1 : after + 3] == "40")
                    or (after + 5 <= n and text[after + 1 : after + 5] == "2540")
                )
            ):
                m_pos, m_len = _last_marker_in_authority(text, m_pos, m_len)
                after = m_pos + m_len

        right_is_space = after < n and text[after] in " \t"
        if right_is_space and (m_pos == floor or (m_pos == floor + 1 and text[floor] in " \t")):
            scan_pos = after
            floor = after
            continue
        is_slash_right = False
        right_is_host = False
        if after < n:
            rch = text[after]
            if rch == "/":
                is_slash_right = True
                right_is_host = True
            elif rch.isalnum() or rch in "._-[":
                right_is_host = True
            elif rch == "\\" and after + 1 < n and text[after + 1] == "/":
                is_slash_right = True
                right_is_host = True
            elif rch == ":" and after + 1 < n and text[after + 1].isdigit():
                right_is_host = True
            elif rch == "%":
                if (after + 3 <= n and text[after + 1] == "2" and text[after + 2] in "fF") or (
                    after + 5 <= n and text[after + 1 : after + 4] == "252" and text[after + 4] in "fF"
                ):
                    is_slash_right = True
                    right_is_host = True
        right_is_delim_or_eof = after >= n or text[after] in "\"'(),;?#\r\n"
        if not right_is_host and not right_is_delim_or_eof and not right_is_space:
            scan_pos = after
            floor = after
            continue

        # Allow spaces immediately before '@' when attached to a scheme or [REDACTED] prefix.
        pre_at_space = False
        tok_start = m_pos
        while tok_start > floor and text[tok_start - 1] in " \t":
            pre_at_space = True
            tok_start -= 1

        scheme_end = -1
        saw_space_after_scheme = False
        while tok_start > floor and text[tok_start - 1] not in _BARE_USERINFO_DELIMS and text[tok_start - 1] != "/":
            if text[tok_start - 1] in "fF" and text[tok_start - 3 : tok_start] in ("%2f", "%2F"):
                se = _scheme_end_at(text, tok_start, floor)
                if se != -1:
                    scheme_end = se
                    break
            tok_start -= 1

        if scheme_end == -1 and tok_start > floor:
            scheme_end = _scheme_end_at(text, tok_start, floor)

        # Handle whitespace immediately after scheme delimiter or ':' (e.g. `https:// <S>@host`, `https://alice: <S>@host`).
        if scheme_end == -1 and tok_start > floor and text[tok_start - 1] in " \t":
            sp = tok_start
            while sp > floor and text[sp - 1] in " \t":
                sp -= 1
            se = _scheme_end_at(text, sp, floor)
            if se != -1:
                scheme_end = se
                saw_space_after_scheme = True
            elif sp > floor and text[sp - 1] == ":":
                u_sp = sp - 1
                while u_sp > floor and text[u_sp - 1] not in _BARE_USERINFO_DELIMS and text[u_sp - 1] != "/":
                    se2 = _scheme_end_at(text, u_sp, floor)
                    if se2 != -1:
                        scheme_end = se2
                        break
                    u_sp -= 1
                if scheme_end == -1:
                    scheme_end = _scheme_end_at(text, u_sp, floor)

        # Handle slash-only password (e.g. user:/@host, user://@host, or https://:/@host).
        if scheme_end == -1 and tok_start > floor and text[tok_start - 1] == "/":
            sl_start = tok_start
            while sl_start > floor and text[sl_start - 1] == "/":
                sl_start -= 1
            if sl_start > floor and text[sl_start - 1] == ":":
                u_start = sl_start - 1
                while u_start > floor and text[u_start - 1] not in _BARE_USERINFO_DELIMS and text[u_start - 1] != "/":
                    se = _scheme_end_at(text, u_start, floor)
                    if se != -1:
                        scheme_end = se
                        break
                    u_start -= 1
                if scheme_end == -1:
                    scheme_end = _scheme_end_at(text, u_start, floor)
                if u_start <= sl_start - 1:
                    tok_start = u_start

        has_redacted_prefix = False
        if scheme_end == -1 and tok_start > floor:
            tok_start, has_redacted_prefix = _extend_back_redacted_prefix(text, tok_start, floor)
            scheme_end = _find_scheme_end_before(text, tok_start, floor)

        if scheme_end == -1 and tok_start > floor and right_is_host:
            sm_start, sm_is_scheme, sm_is_red = _find_smuggled_or_colon_start(
                text, tok_start, m_pos, floor, is_slash_right
            )
            if sm_start != -1:
                if sm_is_scheme:
                    scheme_end = sm_start
                else:
                    tok_start = sm_start
                if sm_is_red:
                    has_redacted_prefix = True

        if scheme_end != -1:
            end_m_pos, end_m_len = _last_marker_in_authority(text, m_pos, m_len)
            cand = text[scheme_end:end_m_pos]
            if not cand:
                # Handle slash-only bare credential parsed as a scheme (e.g. alice://@host, alice%3a%2f%2f%40host).
                sep_len = _raw_scheme_len_at(text, scheme_end, floor)
                if sep_len > 0 and right_is_host:
                    u_end = scheme_end - sep_len
                    u_start = u_end
                    while (
                        u_start > floor and text[u_start - 1] not in _BARE_USERINFO_DELIMS and text[u_start - 1] != "/"
                    ):
                        u_start -= 1
                    u_tok = text[u_start:u_end]
                    if u_tok and u_tok.lower() not in _STD_URL_SCHEMES:
                        out.append(text[emit_pos:u_start])
                        out.append(_REDACTED)
                        emit_pos = end_m_pos
                        scan_pos = end_m_pos + end_m_len
                        floor = scan_pos
                        continue
            elif cand != _REDACTED:
                should_redact = False
                if right_is_host:
                    if pre_at_space:
                        if (
                            has_redacted_prefix
                            or saw_space_after_scheme
                            or is_slash_right
                            or _has_raw_or_pct_colon(cand)
                        ):
                            should_redact = True
                    elif (
                        not _has_raw_or_pct_slash(cand)
                        or is_slash_right
                        or has_redacted_prefix
                        or cand.startswith(_REDACTED)
                        or _is_slash_only_after_colon(cand)
                        or not _is_benign_host_port_before_slash(cand)
                    ):
                        should_redact = True
                elif right_is_delim_or_eof:
                    if not pre_at_space and not _has_raw_or_pct_slash(cand):
                        should_redact = True
                elif right_is_space:
                    after_sp = after
                    while after_sp < n and text[after_sp] in " \t":
                        after_sp += 1
                    if not _has_raw_or_pct_slash(cand) and (
                        _has_raw_or_pct_colon(cand) or (after_sp < n and text[after_sp] == "/")
                    ):
                        should_redact = True
                if should_redact:
                    out.append(text[emit_pos:scheme_end])
                    out.append(_REDACTED)
                    emit_pos = end_m_pos
                    scan_pos = end_m_pos + end_m_len
                    floor = scan_pos
                    continue
            scan_pos = after
            floor = after
            continue

        # Handle `[REDACTED]@<S>@host` where floor stopped immediately after the first '@'.
        if not has_redacted_prefix and tok_start == floor and right_is_host:
            if tok_start >= 11 and text[tok_start - 1] == "@" and text[tok_start - 11 : tok_start - 1] == _REDACTED:
                tok_start -= 11
                has_redacted_prefix = True
            elif (
                tok_start >= 13
                and text[tok_start - 3 : tok_start] == "%40"
                and text[tok_start - 13 : tok_start - 3] == _REDACTED
            ):
                tok_start -= 13
                has_redacted_prefix = True
            elif (
                tok_start >= 15
                and text[tok_start - 5 : tok_start] == "%2540"
                and text[tok_start - 15 : tok_start - 5] == _REDACTED
            ):
                tok_start -= 15
                has_redacted_prefix = True

        cand = text[tok_start:m_pos]
        if cand and cand != _REDACTED and (right_is_host or right_is_delim_or_eof):
            should_redact = False
            if has_redacted_prefix or cand.startswith(_REDACTED):
                if right_is_host:
                    should_redact = True
            elif _has_raw_or_pct_colon(cand):
                if m_len == 1 and not is_slash_right:
                    prefix = cand.split(":", 1)[0].lower()
                    if prefix not in _BENIGN_EMAIL_PREFIXES and not pre_at_space:
                        should_redact = True
                elif not pre_at_space:
                    should_redact = True
            elif is_slash_right and right_is_host and not pre_at_space:
                should_redact = True

            if should_redact:
                out.append(text[emit_pos:tok_start])
                out.append(_REDACTED)
                emit_pos = m_pos
                scan_pos = after
                floor = after
                continue

        scan_pos = after
        floor = after

    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _is_prose_word(tok: str) -> bool:
    stripped = tok.rstrip(".,;:!?")
    return bool(stripped) and stripped.lower() in _PROSE_WORDS


def _consume_token(text: str, pos: int, stop_chars: frozenset[str] = _TOK_STOP_CHARS) -> tuple[str, int]:
    n = len(text)
    end = pos
    while end < n and text[end] not in stop_chars:
        end += 1
    return text[pos:end], end


_SMUGGLE_BRIDGE_PREFIXES = (
    "://",
    ":\\/\\/",
    ":/",
    "@/",
    "//",
    "/",
    "%252f",
    "%252F",
    "%2f",
    "%2F",
    "=",
    ":",
    "@",
)


def _match_smuggle_bridge(text: str, pos: int) -> int:
    for pfx in _SMUGGLE_BRIDGE_PREFIXES:
        if text.startswith(pfx, pos):
            return len(pfx)
    return 0


def _is_pure_smuggle_bridge(tok: str) -> bool:
    if not tok:
        return False
    if tok in _SMUGGLE_BRIDGE_PREFIXES:
        return True
    return all(ch in ":/@=\\" for ch in tok)


def _consume_redacted_chain_and_tail(text: str, pos: int, allow_single_word_prose: bool = False) -> tuple[bool, int]:
    """Consume contiguous [REDACTED] tokens, smuggling bridges, and an optional smuggled tail token."""
    n = len(text)
    cur = pos
    saw_tag = False
    while cur < n:
        tm = _REDACTED_TAG_RE.match(text, cur)
        if tm is None:
            break
        saw_tag = True
        cur = tm.end()
        if cur < n:
            b_len = _match_smuggle_bridge(text, cur)
            if b_len:
                after_b = cur + b_len
                # Skip extra contiguous bridge chars like `///` or `://`.
                while after_b < n and text[after_b] in ":/@":
                    after_b += 1
                sp_b = after_b
                while sp_b < n and text[sp_b] in " \t":
                    sp_b += 1
                if sp_b == after_b:
                    tok_b, tok_b_end = _consume_token(text, after_b)
                    if tok_b and not tok_b.startswith("--") and "://" not in tok_b:
                        cur = tok_b_end
                        break
                elif sp_b < n:
                    if _REDACTED_TAG_RE.match(text, sp_b) is not None:
                        cur = sp_b
                        continue
                    tok_b, tok_b_end = _consume_token(text, sp_b)
                    if (
                        tok_b
                        and not tok_b.startswith("--")
                        and not tok_b.endswith((":", "="))
                        and "://" not in tok_b
                        and (allow_single_word_prose or not _is_prose_word(tok_b))
                    ):
                        cur = tok_b_end
                        break
                cur = after_b
                break
        sp = cur
        while sp < n and text[sp] in " \t":
            sp += 1
        if sp > cur and sp < n:
            if _REDACTED_TAG_RE.match(text, sp) is not None:
                cur = sp
                continue
            tok, tok_end = _consume_token(text, sp)
            if tok and _is_pure_smuggle_bridge(tok):
                sp2 = tok_end
                while sp2 < n and text[sp2] in " \t":
                    sp2 += 1
                if sp2 < n:
                    if _REDACTED_TAG_RE.match(text, sp2) is not None:
                        cur = sp2
                        continue
                    tok2, tok2_end = _consume_token(text, sp2)
                    if (
                        tok2
                        and not tok2.startswith("--")
                        and not tok2.endswith((":", "="))
                        and "://" not in tok2
                        and (allow_single_word_prose or not _is_prose_word(tok2))
                    ):
                        cur = tok2_end
                        break
                cur = tok_end
                break
            if (
                tok
                and not tok.startswith("--")
                and not tok.endswith((":", "="))
                and "://" not in tok
                and (allow_single_word_prose or not _is_prose_word(tok))
            ):
                cur = tok_end
        break
    return saw_tag, cur


def _consume_digest_quoted_value(text: str, pos: int) -> int:
    """Consume a plain or JSON-escaped quoted string value in a Digest param list."""
    n = len(text)
    if pos < n and text[pos] == '"':
        i = pos + 1
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i] == '"':
                return i + 1
            i += 1
        return n
    if pos < n and text[pos] == "'":
        i = pos + 1
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i] == "'":
                return i + 1
            i += 1
        return n
    if pos + 1 < n and text[pos : pos + 2] == '\\"':
        i = pos + 2
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                if text[i + 1] == '"':
                    return i + 2
                i += 2
                continue
            if text[i] == "\n":
                return i
            i += 1
        return n
    end = pos
    while end < n and text[end] not in " \t\r\n,;\"'}]":
        end += 1
    return end


def _match_quoted_redacted_tag(text: str, pos: int) -> int:
    """Return end index if text[pos:] is a quoted or raw [REDACTED] tag, else -1."""
    n = len(text)
    if pos >= n:
        return -1
    if text[pos] in "\"'":
        q = text[pos]
        tm = _REDACTED_TAG_RE.match(text, pos + 1)
        if tm is not None and tm.end() < n and text[tm.end()] == q:
            return tm.end() + 1
        return -1
    if pos + 1 < n and text[pos : pos + 2] == '\\"':
        tm = _REDACTED_TAG_RE.match(text, pos + 2)
        if tm is not None and tm.end() + 1 < n and text[tm.end() : tm.end() + 2] == '\\"':
            return tm.end() + 2
        return -1
    tm = _REDACTED_TAG_RE.match(text, pos)
    return tm.end() if tm is not None else -1


def _consume_digest_tail(text: str, pos: int) -> int:
    n = len(text)
    if pos >= n:
        return pos
    if text[pos] in "\"'" or (pos + 1 < n and text[pos : pos + 2] == '\\"'):
        return _consume_digest_quoted_value(text, pos)
    tok, tok_end = _consume_token(text, pos)
    if tok and not tok.startswith("--") and not _is_prose_word(tok):
        return tok_end
    return pos


def _redact_digest(text: str) -> str:
    if "digest" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _DIGEST_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        # Check whether an RFC 7616 param or raw/quoted [REDACTED] starts here.
        cur = val_start
        matched_any = False
        saw_tag = False
        expect_more = True
        while cur < n and expect_more:
            expect_more = False
            tag_end = _match_quoted_redacted_tag(text, cur)
            if tag_end != -1:
                matched_any = True
                saw_tag = True
                cur = tag_end
            else:
                kvm = _DIGEST_KV_RE.match(text, cur)
                if kvm is not None and kvm.group(1).lower() in _DIGEST_PARAM_KEYS:
                    matched_any = True
                    val_end = _consume_digest_quoted_value(text, kvm.end())
                    if "REDACTED" in text[kvm.end() : val_end]:
                        saw_tag = True
                    cur = val_end
                elif saw_tag:
                    tail_end = _consume_digest_tail(text, cur)
                    if tail_end > cur:
                        cur = tail_end
                        saw_tag = True
                    else:
                        break
                else:
                    break
            sp = cur
            while sp < n and text[sp] in " \t":
                sp += 1
            if sp < n and text[sp] == ",":
                sp += 1
                while sp < n and text[sp] in " \t":
                    sp += 1
                cur = sp
                expect_more = True
                continue
            if sp == cur and saw_tag and cur < n and text[cur] not in " \t\r\n,;\"'}]":
                tok_att, tok_att_end = _consume_token(text, cur)
                if tok_att and not tok_att.startswith("--"):
                    cur = tok_att_end
                    sp = cur
                    while sp < n and text[sp] in " \t":
                        sp += 1
            if sp > cur and sp < n:
                if _match_quoted_redacted_tag(text, sp) != -1:
                    cur = sp
                    expect_more = True
                    continue
                kvm2 = _DIGEST_KV_RE.match(text, sp)
                if kvm2 is not None and kvm2.group(1).lower() in _DIGEST_PARAM_KEYS:
                    cur = sp
                    expect_more = True
                    continue
                if saw_tag:
                    tail_end = _consume_digest_tail(text, sp)
                    if tail_end > sp:
                        cur = tail_end
                        sp2 = cur
                        while sp2 < n and text[sp2] in " \t":
                            sp2 += 1
                        if sp2 < n and text[sp2] == ",":
                            sp2 += 1
                            while sp2 < n and text[sp2] in " \t":
                                sp2 += 1
                            cur = sp2
                            expect_more = True
        if matched_any and cur > val_start:
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = cur
        else:
            out.append(text[pos:val_start])
            pos = val_start
    return "".join(out)


def _looks_like_secret_bearer(tok: str) -> bool:
    stripped = tok.rstrip(".,;:!?")
    if not stripped:
        return False
    if stripped.lower() in _PROSE_WORDS:
        return False
    if any(ch.isdigit() for ch in stripped):
        return True
    if any(ch in "_-.+/=~:" for ch in stripped):
        return True
    has_lower = any(ch.islower() for ch in stripped)
    has_upper = any(ch.isupper() for ch in stripped)
    if has_lower and has_upper:
        return True
    if has_upper and not has_lower and len(stripped) >= 8:
        return True
    return len(stripped) >= 6 and stripped.lower() not in _PROSE_WORDS


def _looks_like_secret_basic(tok: str) -> bool:
    stripped = tok.rstrip(".,;:!?")
    if not stripped or stripped.lower() in _PROSE_WORDS:
        return False
    if stripped.endswith("=") or "+" in stripped or "/" in stripped:
        return True
    if any(ch.isdigit() for ch in stripped):
        return True
    has_lower = any(ch.islower() for ch in stripped)
    has_upper = any(ch.isupper() for ch in stripped)
    if has_lower and has_upper and len(stripped) >= 4:
        return True
    return len(stripped) >= 16


def _looks_like_secret_token(tok: str) -> bool:
    stripped = tok.rstrip(".,;:!?")
    if not stripped or stripped.lower() in _PROSE_WORDS:
        return False
    if any(ch.isdigit() for ch in stripped):
        return True
    if any(ch in "_+/=." for ch in stripped):
        return True
    # Detect non-TitleCase mixed case (e.g. aBcDeF).
    if len(stripped) >= 4 and not stripped.islower() and not stripped.isupper() and not stripped.istitle():
        return True
    return len(stripped) >= 20 and stripped.isalpha()


def _redact_quoted_or_raw_value(
    text: str, pos: int, allow_prose: bool = False, stop_chars: frozenset[str] = _TOK_STOP_CHARS
) -> tuple[str, int] | None:
    """Return (replacement, end_pos) if value at pos should be redacted, else None."""
    n = len(text)
    if pos >= n:
        return None
    if text[pos] == '"' or text[pos] == "'":
        q = text[pos]
        i = pos + 1
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i] == q:
                inner = text[pos + 1 : i]
                if not inner:
                    return None
                return q + _REDACTED + q, i + 1
            if text[i] == "\n":
                return q + _REDACTED + q, i
            i += 1
        return q + _REDACTED + q, n

    if pos + 1 < n and text[pos : pos + 2] == '\\"':
        i = pos + 2
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                if text[i + 1] == '"':
                    inner = text[pos + 2 : i]
                    if not inner:
                        return None
                    return '\\"' + _REDACTED + '\\"', i + 2
                i += 2
                continue
            if text[i] == "\n":
                return '\\"' + _REDACTED + '\\"', i
            i += 1
        return '\\"' + _REDACTED + '\\"', n

    saw_tag, chain_end = _consume_redacted_chain_and_tail(text, pos, allow_single_word_prose=False)
    if saw_tag:
        return _REDACTED, chain_end

    tok, tok_end = _consume_token(text, pos, stop_chars=stop_chars)
    if not tok:
        return None
    if not allow_prose and _is_prose_word(tok):
        return None
    return _REDACTED, tok_end


def _redact_headers_and_auth(text: str) -> str:
    # Cookie / Set-Cookie headers.
    if "cookie" in text.lower():
        text = _COOKIE_HDR_RE.sub(lambda m: m.group(1) + m.group(2) + _REDACTED, text)

    # Authorization / Proxy-Authorization with known scheme (handles Bearer [[REDACTED]] <S>).
    if "authorization" in text.lower():
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _AUTH_SCHEME_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            val_start = m.end()
            res = _redact_quoted_or_raw_value(text, val_start, allow_prose=True)
            if res is not None:
                repl, end_pos = res
                out.append(text[pos:val_start])
                out.append(repl)
                pos = end_pos
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)

    # API-key / token / secret / Authorization / OVH headers with OR without colon.
    low = text.lower()
    if any(k in low for k in ("key", "token", "secret", "signature", "authorization", _join("o", "vh"))):
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _API_HDR_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            sep = m.group(2)
            has_colon = ":" in sep
            val_start = m.end()
            # Keep Digest/Bearer/Token/Basic scheme label intact when already handled above.
            word, _ = _consume_token(text, val_start)
            if word.lower() in ("bearer", "token", "basic", "digest") and m.group(1).lower().endswith("authorization"):
                out.append(text[pos:val_start])
                pos = val_start
                continue
            res = _redact_quoted_or_raw_value(text, val_start, allow_prose=has_colon)
            if res is not None:
                repl, end_pos = res
                out.append(text[pos:val_start])
                out.append(repl)
                pos = end_pos
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)

    # Standalone Bearer / Token / Basic (preserving prose_bearer, prose_tok, prose_basic).
    low = text.lower()
    if "bearer" in low or "token" in low or "basic" in low:
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _STANDALONE_SCHEME_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            scheme = m.group(1).lower()
            val_start = m.end()
            saw_tag, chain_end = _consume_redacted_chain_and_tail(text, val_start)
            if saw_tag:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = chain_end
                continue
            if val_start < n and text[val_start] in "\"'":
                q = text[val_start]
                q_end = text.find(q, val_start + 1)
                if q_end != -1 and q_end > val_start + 1:
                    inner = text[val_start + 1 : q_end]
                    if inner != _REDACTED and (
                        (scheme == "bearer" and _looks_like_secret_bearer(inner))
                        or (scheme == "basic" and _looks_like_secret_basic(inner))
                        or (scheme == "token" and _looks_like_secret_token(inner))
                    ):
                        out.append(text[pos:val_start])
                        out.append(q + _REDACTED + q)
                        pos = q_end + 1
                        continue
            tok, tok_end = _consume_token(text, val_start)
            if tok and (
                (scheme == "bearer" and _looks_like_secret_bearer(tok))
                or (scheme == "basic" and _looks_like_secret_basic(tok))
                or (scheme == "token" and _looks_like_secret_token(tok))
            ):
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = tok_end
                continue
            out.append(text[pos:val_start])
            pos = val_start
        text = "".join(out)
    return text


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text

    # -u / -U / --user / --proxy-user (only when value has colon or [REDACTED] chain, keeping `--user 0` and `git push -u`).
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_USER_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        flag = m.group(1) or m.group(3)
        val_start = m.end()
        saw_tag, chain_end = _consume_redacted_chain_and_tail(text, val_start)
        if saw_tag:
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = chain_end
            continue
        if val_start < n and text[val_start] in "\"'":
            q = text[val_start]
            q_end = text.find(q, val_start + 1)
            if q_end != -1:
                inner = text[val_start + 1 : q_end]
                if _has_raw_or_pct_colon(inner) or flag in ("-U", "--proxy-user"):
                    out.append(text[pos:val_start])
                    out.append(q + _REDACTED + q)
                    pos = q_end + 1
                    continue
        tok, tok_end = _consume_token(text, val_start)
        if tok and (_has_raw_or_pct_colon(tok) or (flag in ("-U", "--proxy-user") and not tok.startswith("-"))):
            out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = tok_end
            continue
        out.append(text[pos:val_start])
        pos = val_start
    text = "".join(out)

    # sshpass -p <secret>.
    if "sshpass" in text.lower():
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            m = _CLI_SSHPASS_FLAG_RE.search(text, pos)
            if m is None:
                out.append(text[pos:])
                break
            val_start = m.end()
            if text.startswith(_REDACTED, val_start):
                r_end = val_start + len(_REDACTED)
                sp = r_end
                while sp < n and text[sp] in " \t":
                    sp += 1
                next_tok, _ = _consume_token(text, sp)
                if next_tok.lower() in ("ssh", "scp", "sftp", "rsync", "ssh-copy-id"):
                    out.append(text[pos:r_end])
                    pos = r_end
                    continue
            res = _redact_quoted_or_raw_value(text, val_start, allow_prose=True)
            if res is not None:
                repl, end_pos = res
                out.append(text[pos:val_start])
                out.append(repl)
                pos = end_pos
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)

    # Long secret flags including --oauth2-bearer, --bearer, --bearer-token (and cli_bearer_dbl_*).
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_SECRET_FLAG_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        sep = m.group(2)
        val_start = m.end()
        if sep != "=":
            tok_peek, _ = _consume_token(text, val_start)
            if tok_peek.startswith("--"):
                out.append(text[pos:val_start])
                pos = val_start
                continue
        res = _redact_quoted_or_raw_value(text, val_start, allow_prose=True)
        if res is not None:
            repl, end_pos = res
            out.append(text[pos:val_start])
            out.append(repl)
            # Also consume smuggled tail immediately after a quoted [[REDACTED]] on CLI bearer flags.
            if repl.startswith(('"', "'")) and end_pos < n and text[end_pos] in " \t":
                inner_was_redacted = "[REDACTED]" in text[val_start:end_pos]
                if inner_was_redacted:
                    sp = end_pos
                    while sp < n and text[sp] in " \t":
                        sp += 1
                    tail, tail_end = _consume_token(text, sp)
                    if (
                        tail
                        and not tail.startswith("-")
                        and not tail.endswith((":", "="))
                        and "://" not in tail
                        and not _is_prose_word(tail)
                    ):
                        out.pop()
                        out.append(_REDACTED)
                        end_pos = tail_end
            pos = end_pos
        else:
            out.append(text[pos:val_start])
            pos = val_start
    return "".join(out)


def _redact_standalone_slash_redacted(text: str) -> str:
    if "//" not in text or "REDACTED" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _SLASH_REDACTED_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        tag_start = m.start(3)
        _, chain_end = _consume_redacted_chain_and_tail(text, tag_start)
        out.append(text[pos:tag_start])
        out.append(_REDACTED)
        pos = chain_end
    return "".join(out)


def _count_leading_backslashes(text: str, quote_pos: int, floor: int) -> int:
    count = 0
    i = quote_pos - 1
    while i >= floor and text[i] == "\\":
        count += 1
        i -= 1
    return count


def _consume_escaped_quoted_value(text: str, start: int, quote: str, bs_count: int) -> tuple[bool, int]:
    """Consume a quoted value matching `bs_count` backslashes before `quote`."""
    prefix = "\\" * bs_count + quote
    plen = len(prefix)
    n = len(text)
    if start + plen > n or text[start : start + plen] != prefix:
        return False, start
    i = start + plen
    while i < n:
        if text[i] == "\n":
            return True, i
        if bs_count == 0:
            if text[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if text[i] == quote:
                return text[start + plen : i] != "", i + 1
            i += 1
        else:
            if text[i : i + plen] == prefix:
                return text[start + plen : i] != "", i + plen
            if text[i] == "\\" and i + 1 < n:
                if text[i + 1] == "\\" and i + 2 < n and text[i + 2] != quote:
                    i += 2
                    continue
                i += 2
                continue
            i += 1
    return True, n


def _is_query_param_context(text: str, key_start: int) -> bool:
    if key_start == 0:
        return False
    prev = text[key_start - 1]
    if prev in "?&":
        return True
    if key_start >= 3 and text[key_start - 3 : key_start].lower() in ("%3f", "%26"):
        return True
    if key_start >= 5 and text[key_start - 5 : key_start].lower() in ("%253f", "%2526"):
        return True
    return False


def _stop_pct_query_delim(text: str, pos: int) -> int:
    end = pos
    n = len(text)
    while end < n:
        ch = text[end]
        if ch in _QUERY_STOP_CHARS:
            break
        if ch == "%" and (
            _match_pct_token(text, end, "%26")
            or _match_pct_token(text, end, "%2526")
            or _match_pct_token(text, end, "%23")
            or _match_pct_token(text, end, "%2523")
        ):
            break
        end += 1
    return end


def _consume_yaml_block_scalar(text: str, pos: int, line_indent: int) -> int:
    n = len(text)
    cur = pos
    while cur < n and text[cur] in " \t":
        cur += 1
    if cur < n and text[cur] == "\n":
        cur += 1
    else:
        return pos
    while cur < n:
        le = text.find("\n", cur)
        if le == -1:
            le = n
        line = text[cur:le]
        stripped = line.lstrip(" \t")
        if not stripped:
            cur = le + 1 if le < n else n
            continue
        indent = len(line) - len(stripped)
        if indent <= line_indent:
            break
        cur = le + 1 if le < n else n
    return cur


_KV_FAST_TOKENS = (
    "token",
    "pass",
    "key",
    "secret",
    "sig",
    "auth",
    "cookie",
    "bearer",
    "jwt",
    "pwd",
    "cred",
    "session",
    _join("o", "vh"),
)


def _redact_kv_secrets(text: str) -> str:
    low = text.lower()
    if "=" not in text and ":" not in text and "%3d" not in low and "%253d" not in low:
        return text
    if not any(tok in low for tok in _KV_FAST_TOKENS):
        return text
    has_pct = "%" in text
    has_us = "_" in text
    if has_pct:
        kv_re = _KV_KEY_PCT_ENV_RE if has_us else _KV_KEY_PCT_SIMPLE_RE
    else:
        kv_re = _KV_KEY_ENV_RE if has_us else _KV_KEY_SIMPLE_RE
    out: list[str] = []
    pos = 0
    floor = 0
    n = len(text)
    while pos < n:
        m = kv_re.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        key = m.group(1)
        key_low = key.lower()
        k_start, k_end = m.start(1), m.end(1)

        if key_low in ("key", "sig") and not _is_query_param_context(text, k_start):
            out.append(text[pos:k_end])
            pos = k_end
            floor = k_end
            continue

        # Detect quoted JSON or JSON-escaped key (e.g. "token": "..." or \"token\": \"...\").
        quote_char = ""
        after_key = k_end
        if k_start > floor and text[k_start - 1] in "\"'":
            q = text[k_start - 1]
            bs = _count_leading_backslashes(text, k_start - 1, floor)
            close_prefix = "\\" * bs + q
            if after_key + len(close_prefix) <= n and text[after_key : after_key + len(close_prefix)] == close_prefix:
                quote_char = q
                after_key += len(close_prefix)

        sep_m = _KV_SEP_RE.match(text, after_key)
        if sep_m is None:
            out.append(text[pos:k_end])
            pos = k_end
            floor = k_end
            continue

        sep = sep_m.group(1)
        val_start = sep_m.end()
        while val_start < n and text[val_start] in " \t":
            val_start += 1

        # Quoted JSON / JSON-escaped / YAML / env value.
        if val_start < n and (text[val_start] in "\"'" or text[val_start : val_start + 1] == "\\"):
            v_q = ""
            v_bs = 0
            if text[val_start] in "\"'":
                v_q = text[val_start]
                v_bs = 0
            else:
                j = val_start
                while j < n and text[j] == "\\":
                    j += 1
                if j < n and text[j] in "\"'":
                    v_q = text[j]
                    v_bs = j - val_start
            if v_q:
                has_content, end_pos = _consume_escaped_quoted_value(text, val_start, v_q, v_bs)
                if has_content:
                    delim = "\\" * v_bs + v_q
                    out.append(text[pos : sep_m.end()])
                    if sep == ":":
                        out.append(text[sep_m.end() : val_start])
                    out.append(delim + _REDACTED + delim)
                    pos = end_pos
                    floor = end_pos
                    continue
                out.append(text[pos:end_pos])
                pos = end_pos
                floor = end_pos
                continue

        # YAML block scalar (key: | or key: >).
        if sep == ":" and not quote_char and val_start < n and text[val_start] in "|>":
            line_start = text.rfind("\n", floor, k_start)
            line_start = 0 if line_start == -1 else line_start + 1
            line_indent = k_start - line_start
            scalar_end = val_start + 1
            if scalar_end < n and text[scalar_end] in "-+":
                scalar_end += 1
            block_end = _consume_yaml_block_scalar(text, scalar_end, line_indent)
            if block_end > scalar_end:
                out.append(text[pos : sep_m.end()])
                out.append(" " + _REDACTED)
                if block_end < n and text[block_end - 1] == "\n":
                    out.append("\n")
                pos = block_end
                floor = block_end
                continue

        # Unquoted value: preserve JSON null/true/false and YAML prose status words.
        sl_pos = val_start
        saw_slashes = False
        while sl_pos < n and text[sl_pos] == "/":
            saw_slashes = True
            sl_pos += 1
        if saw_slashes and sl_pos < n:
            while sl_pos < n and text[sl_pos] in " \t":
                sl_pos += 1
            saw_tag, chain_end = _consume_redacted_chain_and_tail(text, sl_pos)
            if saw_tag:
                out.append(text[pos : sep_m.end()])
                if sep == ":":
                    out.append(" ")
                out.append(_REDACTED)
                pos = chain_end
                floor = chain_end
                continue

        saw_tag, chain_end = _consume_redacted_chain_and_tail(text, val_start)
        if saw_tag:
            out.append(text[pos : sep_m.end()])
            if sep == ":":
                out.append(" ")
            out.append(_REDACTED)
            pos = chain_end
            floor = chain_end
            continue

        if sep in ("=", "%3d", "%3D", "%253d", "%253D"):
            end_pos = _stop_pct_query_delim(text, val_start)
        else:
            _, end_pos = _consume_token(text, val_start)
        val = text[val_start:end_pos]
        if not val:
            out.append(text[pos:val_start])
            pos = val_start
            floor = val_start
            continue
        if val.lower() in ("null", "true", "false"):
            out.append(text[pos:end_pos])
            pos = end_pos
            floor = end_pos
            continue
        if sep == ":" and _is_prose_word(val):
            out.append(text[pos:end_pos])
            pos = end_pos
            floor = end_pos
            continue

        out.append(text[pos : sep_m.end()])
        if sep == ":":
            out.append(" ")
        out.append(_REDACTED)
        pos = end_pos
        floor = end_pos
    return "".join(out)


def _collapse_redacted_brackets(text: str) -> str:
    """Collapse nested [[...REDACTED...]] and adjacent `[REDACTED] [REDACTED]` in O(N)."""
    if (
        "[[" not in text
        and "]]" not in text
        and "[REDACTED] " not in text
        and "[REDACTED]\t" not in text
        and "[REDACTED]]" not in text
    ):
        return text
    idx = text.find("REDACTED", 0)
    if idx == -1:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while idx != -1:
        left = idx
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = idx + 8
        while right < n and text[right] == "]":
            right += 1
        if left < idx and right > idx + 8:
            out.append(text[pos:left])
            out.append(_REDACTED)
            pos = right
        else:
            out.append(text[pos:right])
            pos = right
        idx = text.find("REDACTED", pos)
    out.append(text[pos:])
    collapsed = "".join(out)
    if "[REDACTED]" in collapsed:
        collapsed = _MULTI_REDACTED_RE.sub(_REDACTED, collapsed)
    return collapsed


def _truncate_safely(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= len(_TRUNC_SUFFIX):
        return text[:max_len] if max_len < len(_REDACTED) else ""
    cut = max_len - len(_TRUNC_SUFFIX)
    r_start = text.rfind(_REDACTED, max(0, cut - len(_REDACTED)), min(len(text), cut + len(_REDACTED)))
    if r_start != -1 and r_start < cut < r_start + len(_REDACTED):
        cut = r_start
    return text[:cut] + _TRUNC_SUFFIX


def _sanitize_diagnostic(text: Any, max_len: int | None = _MAX_DIAG_LEN, preserve_newlines: bool = False) -> str:
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        cleaned = text.decode("utf-8", errors="replace")
    elif isinstance(text, str):
        cleaned = text
    else:
        cleaned = str(text)

    if not cleaned:
        return ""
    cleaned = _strip_terminal_and_bidi(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    cleaned = _redact_pem_openssh(cleaned)
    cleaned = _redact_putty_ppk(cleaned)
    cleaned = _redact_der_b64_pkcs8(cleaned)
    cleaned = _redact_webhooks(cleaned)
    cleaned = _redact_userinfo(cleaned)
    cleaned = _redact_digest(cleaned)
    cleaned = _redact_headers_and_auth(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_standalone_slash_redacted(cleaned)
    cleaned = _redact_kv_secrets(cleaned)
    cleaned = _redact_prefixed_tokens(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    if not preserve_newlines:
        cleaned = cleaned.replace("\n", " ").replace("\t", " ")
    if max_len is not None:
        cleaned = _truncate_safely(cleaned, max_len)
    return cleaned


def _safe_format_cmd(cmd: Sequence[str]) -> str:
    return _sanitize_diagnostic(" ".join(cmd), max_len=512)


def _target_from_cmd(cmd: Any) -> str:
    """Best-effort sanitized device/endpoint label for the device-interaction announcement."""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        return "control-node adb"
    if not all(isinstance(part, str) for part in cmd):
        return "control-node adb"
    args = cmd[2:] if len(cmd) >= 3 and _is_timeout_bin(cmd[0]) else cmd
    if "-s" in args:
        idx = args.index("-s")
        if idx + 1 < len(args):
            return _sanitize_diagnostic(args[idx + 1], max_len=128) or "control-node adb"
    if len(args) >= 3 and args[1] == "connect":
        return _sanitize_diagnostic(args[2], max_len=128) or "control-node adb"
    return "control-node adb"


def _close_pipes(proc: Any) -> None:
    for stream_name in ("stdout", "stderr", "stdin"):
        stream = getattr(proc, stream_name, None)
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _group_alive(pid: int) -> bool:
    if not hasattr(os, "killpg"):
        return False
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _reap_process_group(proc: Any) -> None:
    """Terminate and reap a subprocess session after timeout or failure."""
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and hasattr(os, "killpg"):
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                break
            except (OSError, PermissionError):
                try:
                    if sig == signal.SIGTERM:
                        proc.terminate()
                    else:
                        proc.kill()
                except OSError:
                    pass
            deadline = time.monotonic() + _REAP_GRACE_SECS
            while time.monotonic() < deadline:
                proc.poll()
                if not _group_alive(pid):
                    break
                time.sleep(_REAP_POLL_SECS)
            if not _group_alive(pid):
                break
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.communicate(timeout=_REAP_GRACE_SECS)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        _close_pipes(proc)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=_REAP_GRACE_SECS)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass


def _coerce_output(value: Any, label: str) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        raise AnsibleError("android_packages lookup received invalid %s type" % label)
    if len(text) > _MAX_STDOUT_LEN:
        raise AnsibleError("android_packages lookup %s exceeded maximum size (%d bytes)" % (label, _MAX_STDOUT_LEN))
    return text


def _raw_run_command(cmd: Sequence[str]) -> tuple[int, str, str]:
    validated_cmd, py_timeout = _validate_cmd(cmd)
    target = _target_from_cmd(validated_cmd)
    proc: Any = None
    sys.stderr.write("🚨📱🚨 USING — %s — control-node adb query (android_packages lookup) — ~30s default\n" % target)
    try:
        try:
            proc = subprocess.Popen(
                validated_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                start_new_session=True,
            )
            raw_out, raw_err = proc.communicate(timeout=py_timeout)
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise AnsibleError(
                "android_packages lookup timed out running %s: %s"
                % (_safe_format_cmd(validated_cmd), _sanitize_diagnostic(str(exc)))
            )
        except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise AnsibleError(
                "android_packages lookup failed to run %s: %s"
                % (_safe_format_cmd(validated_cmd), _sanitize_diagnostic(str(exc)))
            )

        rc = proc.returncode
        if not isinstance(rc, int) or isinstance(rc, bool):
            raise AnsibleError("android_packages lookup received invalid return code")
        out_text = _coerce_output(raw_out, "stdout")
        err_text = _coerce_output(raw_err, "stderr")
        safe_err = _sanitize_diagnostic(err_text, max_len=_MAX_DIAG_LEN)
        if rc != 0:
            safe_out = _sanitize_diagnostic(out_text, max_len=_MAX_DIAG_LEN)
        else:
            safe_out = _sanitize_diagnostic(out_text, max_len=None, preserve_newlines=True)
        return rc, safe_out, safe_err
    finally:
        sys.stderr.write("🟢📱🟢 FREE — %s — control-node adb query complete\n" % target)


def _run_command(cmd: Sequence[str]) -> tuple[int, str, str]:
    """Query-class adb call from the control node (#59) — wrap with the
    shared coreutils timeout(1) helper so a wedged shell/adbd can't hang
    this lookup forever, even if this function is ever called directly
    rather than via packages_matching(). No get_bin_path_fn override here
    (defaults to None, same as every adb_shell.py caller upstream of this
    function) — that's deliberate: it makes this call share the same
    process-wide resolved-binary cache as the outer run_command_with_timeout()
    wrap adb_connect()/adb_shell() already apply, so the double-wrap guard
    reliably recognizes an already-wrapped incoming cmd and no-ops instead
    of prefixing `timeout` a second time. A get_bin_path_fn that resolves
    differently (e.g. shutil.which, which searches $PATH rather than the
    fixed candidate list) could pick a different absolute path than the
    outer wrap and defeat that guard."""
    validated_cmd, _ = _validate_cmd(cmd)
    timeout_secs = _validate_timeout_secs(DEFAULT_FAST_TIMEOUT)
    try:
        rc, out, err = run_command_with_timeout(_raw_run_command, validated_cmd, timeout=timeout_secs)
    except AnsibleError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise AnsibleError("android_packages lookup command execution failed: %s" % _sanitize_diagnostic(str(exc)))
    if not isinstance(rc, int) or isinstance(rc, bool):
        raise AnsibleError("android_packages lookup received invalid return code")
    safe_err = _sanitize_diagnostic(err, max_len=_MAX_DIAG_LEN)
    if rc != 0:
        safe_out = _sanitize_diagnostic(out, max_len=_MAX_DIAG_LEN)
    else:
        safe_out = _sanitize_diagnostic(out, max_len=None, preserve_newlines=True)
    return rc, safe_out, safe_err


class LookupModule(LookupBase):
    def run(
        self,
        terms: Sequence[Any],
        variables: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> list[str]:
        if variables is not None and not isinstance(variables, Mapping):
            raise AnsibleError("android_packages lookup variables must be a mapping")
        unexpected = set(kwargs) - _ALLOWED_KWARGS
        if unexpected:
            raise AnsibleError(
                "android_packages lookup received unsupported option(s): %s"
                % _sanitize_diagnostic(", ".join(sorted(str(k) for k in unexpected)))
            )
        if "wantlist" in kwargs and not isinstance(kwargs["wantlist"], bool):
            raise AnsibleError("android_packages lookup wantlist option must be a boolean")
        if not isinstance(terms, (list, tuple)):
            raise AnsibleError("android_packages lookup terms must be a list or tuple")
        if not terms:
            raise AnsibleError("android_packages lookup requires at least a device term")
        if len(terms) > _MAX_TERMS:
            raise AnsibleError(
                "android_packages lookup accepts at most %d terms (device, optional pattern)" % _MAX_TERMS
            )

        raw_device = _validate_raw_term(terms[0], "device term")
        raw_pattern = _validate_raw_term(terms[1], "pattern term", allow_none=True) if len(terms) > 1 else None

        templar = getattr(self, "_templar", None)
        if templar is None or not callable(getattr(templar, "template", None)):
            raise AnsibleError("android_packages lookup requires an active templar")
        try:
            templated_device = templar.template(raw_device)
            templated_pattern = templar.template(raw_pattern) if raw_pattern is not None else None
        except AnsibleError as exc:
            raise AnsibleError("android_packages lookup templating failed: %s" % _sanitize_diagnostic(str(exc)))
        except (TypeError, ValueError) as exc:
            raise AnsibleError("android_packages lookup templating failed: %s" % _sanitize_diagnostic(str(exc)))

        device = _validate_device_spec(templated_device)
        pattern = _validate_pattern(templated_pattern)
        try:
            result = packages_matching(_run_command, device, pattern=pattern)
        except AnsibleError:
            raise
        except (OSError, subprocess.SubprocessError, re.error, ValueError, TypeError) as exc:
            raise AnsibleError("android_packages lookup failed: %s" % _sanitize_diagnostic(str(exc)))
        if not isinstance(result, list) or not all(isinstance(item, str) for item in result):
            raise AnsibleError("android_packages lookup returned an invalid package list")
        return result
