#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: play_apps
short_description: Ensure Play apps are installed via apkeep/gplaycli + adb
description:
  - Downloads APKs on the control node (C(apkeep) or C(gplaycli)) and installs
    on a device with C(adb). Optionally spoofs C(com.android.vending) as installer.
  - Google Play downloads require credentials on the control node (env vars or
    gplaycli.conf); see C(docs/modules/play.md).
options:
  apps:
    description: Apps to ensure.
    type: list
    elements: dict
    required: true
    suboptions:
      id:
        type: str
        required: true
        description: Android package name (app id).
      apk_path:
        type: str
        required: false
        description: Use this APK instead of downloading.
  device:
    description: ADB target or fleet alias (resolved on control node).
    type: str
    default: localhost:5555
  state:
    description: Target state.
    type: str
    choices: [present, absent]
    default: present
  download_backend:
    description: Downloader when C(apk_path) is omitted.
    type: str
    choices: [apkeep, gplaycli, none]
    default: apkeep
  apkeep_source:
    description: C(apkeep -d) source when backend is apkeep.
    type: str
    default: apk-pure
  apkeep_options:
    description: C(apkeep -o) options (e.g. C(arch=arm64-v8a) for APKPure).
    type: str
    default: arch=arm64-v8a
  apkeep_bin:
    type: path
    default: apkeep
  gplaycli_bin:
    type: path
    default: control/tools/play/gplaycli.py
  gplaycli_config:
    type: str
    default: ""
  download_dir:
    description:
      - Persistent cache of downloaded APK/XAPK files, re-read across
        invocations by find_apk()/resolve_installable_apks() — not ephemeral
        scratch space, so it belongs outside /tmp (see tmpfile security
        audit, 2026-07-21).
    type: str
    default: ~/.cache/stayturgid/play-apps
  spoof_play_installer:
    description: Pass C(-i com.android.vending) to adb install.
    type: bool
    default: true
  installer_package:
    type: str
    default: com.android.vending
author:
  - stayturgid project
"""

EXAMPLES = r"""
- name: Install a Play app (apk-pure mirror)
  stayturgid.play.play_apps:
    device: stock-android-device
    apps:
      - id: com.google.android.apps.authenticator2
    download_backend: apkeep
    apkeep_source: apk-pure

- name: Install from a local APK
  stayturgid.play.play_apps:
    device: stock-android-device
    apps:
      - id: com.example.app
        apk_path: /tmp/com.example.app.apk
    download_backend: none
"""

RETURN = r"""
changed:
  type: bool
installed:
  type: list
  elements: str
removed:
  type: list
  elements: str
device_resolved:
  type: str
output:
  type: list
  elements: str
"""

import contextlib
import errno
import math
import os
import re
import secrets
import selectors
import shlex
import signal
import stat
import subprocess
import time
import unicodedata
import zipfile
from typing import Any, Callable, Iterator, Optional, Sequence

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_resolve import (
    resolve_adb,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    resolve_timeout_bin,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

DEFAULT_FAST_TIMEOUT = 30.0
DEFAULT_SLOW_TIMEOUT = 180.0
MAX_CMD_TIMEOUT = 600.0
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_OUTPUT_LIMIT_BYTES = 16 * 1024 * 1024
MAX_VALUE_LEN = 4096
MAX_PATH_LEN = 4096
MAX_DIR_SCAN_ENTRIES = 10000
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_XAPK_BYTES = 1024 * 1024 * 1024
MAX_XAPK_ENTRIES = 64
MAX_XAPK_APK_ENTRIES = 32
MAX_XAPK_MEMBER_BYTES = 512 * 1024 * 1024
MAX_XAPK_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_XAPK_COMPRESSION_RATIO = 100
MAX_XAPK_RATIO_CHECK_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
_COPY_CHUNK_BYTES = 64 * 1024
_KILL_GRACE_SECONDS = 2.0

_IGNORED_DIR_FSYNC_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        errno.EOPNOTSUPP,
    }
)

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_METACHARS = frozenset(";&|$`<>(){}'\"\\*?~!#%^=,")
_EXEC_METACHARS = frozenset(";&|$`<>(){}'\"\\*?~!#%^=,")

_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@\[\]\- ]*$")
_SOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_OPTION_PAIR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*=[A-Za-z0-9_.:+/-]+$")
_INSTALL_USER_RE = re.compile(r"^(?:current|all|[0-9]{1,5})$")
_APK_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$")
_BARE_EXEC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

_BASE_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "ADB_VENDOR_KEYS",
        "ADB_SERVER_SOCKET",
        "ANDROID_ADB_SERVER_PORT",
        "ANDROID_ADB_SERVER_ADDRESS",
    }
)
_GPLAYCLI_ENV_ALLOWLIST = _BASE_ENV_ALLOWLIST | frozenset({"GPLAYCLI_PYTHON"})

_REDACTED_FLAGS = frozenset({"-e", "-t", "--auth-token", "--oauth-token", "--token", "--password", "--api-key"})

# ---------------------------------------------------------------------------
# O(N) diagnostic sanitizer (zero backtracking, idempotent, preserves clean)
# ---------------------------------------------------------------------------

_REDACTED = "[REDACTED]"
_ASCII_LOWER_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*+[ -/]*+[@-~]"
    r"|\x1b\][^\x07\x1b]*+(?:\x07|\x1b\\)?"
    r"|\x9b[0-?]*+[ -/]*+[@-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)

_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "api-key",
        "x-api-key",
        "x-goog-api-key",
        "x-goog-signature",
        "x-goog-credential",
        "x-auth-token",
        "x-access-token",
        "x-amz-security-token",
        "x-amz-credential",
        "x-amz-signature",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "private-token",
    }
)
_HDR_NAME_RE = re.compile(
    r"(?:^|(?<=[\s,;{\"'(\[])|(?<=\\[nrt]))"
    r"(?P<quote>\\\"|\"|')?"
    r"(?P<name>"
    r"proxy(?:[-_]|[ \t]++)authorization|authorization|set(?:[-_]|[ \t]++)cookie|cookie"
    r"|x(?:[-_]|[ \t]++)amz(?:[-_]|[ \t]++)security(?:[-_]|[ \t]++)token"
    r"|x(?:[-_]|[ \t]++)amz(?:[-_]|[ \t]++)credential|x(?:[-_]|[ \t]++)amz(?:[-_]|[ \t]++)signature"
    r"|x(?:[-_]|[ \t]++)goog(?:[-_]|[ \t]++)api(?:[-_]|[ \t]++)key"
    r"|x(?:[-_]|[ \t]++)goog(?:[-_]|[ \t]++)signature|x(?:[-_]|[ \t]++)goog(?:[-_]|[ \t]++)credential"
    r"|x(?:[-_]|[ \t]++)api(?:[-_]|[ \t]++)key|api(?:[-_]|[ \t]++)key|x(?:[-_]|[ \t]++)auth(?:[-_]|[ \t]++)token"
    r"|x(?:[-_]|[ \t]++)access(?:[-_]|[ \t]++)token|x(?:[-_]|[ \t]++)csrf(?:[-_]|[ \t]++)token"
    r"|x(?:[-_]|[ \t]++)xsrf(?:[-_]|[ \t]++)token|x(?:[-_]|[ \t]++)session(?:[-_]|[ \t]++)token"
    r"|private(?:[-_]|[ \t]++)token"
    r")",
    re.IGNORECASE,
)
_HDR_SEP_RE = re.compile(r"[-_ \t]++")

_SCHEME_AUTH_RE = re.compile(
    r"(?:^|(?<=[^A-Za-z0-9_])|(?<=\\[nrt]))(?P<scheme>bearer|basic|digest|hawk)(?=[ \t\n]|\\[nt])",
    re.IGNORECASE,
)

_URI_START_RE = re.compile(
    r":\\/\\/|:/\\/|:\\//|:\\\\|://|%3a%2f%2f|%253a%252f%252f|\\/\\/|//|%2f%2f|%252f%252f",
    re.IGNORECASE,
)
_BS_URI_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ws",
        "wss",
        "ssh",
        "git+ssh",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "rediss",
        "mongodb",
        "amqp",
        "amqps",
        "socks5",
        "socks5h",
        "rtsp",
        "ldap",
        "ldaps",
    }
)

_SECRET_KEYS = frozenset(
    {
        "token",
        "access_token",
        "access-token",
        "id_token",
        "id-token",
        "refresh_token",
        "refresh-token",
        "auth_token",
        "auth-token",
        "oauth_token",
        "oauth-token",
        "aas_token",
        "aas-token",
        "api_token",
        "api-token",
        "apitoken",
        "bot_token",
        "bot-token",
        "user_token",
        "user-token",
        "session_token",
        "session-token",
        "csrf_token",
        "csrf-token",
        "xsrf_token",
        "xsrf-token",
        "private_token",
        "private-token",
        "api_key",
        "api-key",
        "apikey",
        "x-api-key",
        "x_api_key",
        "x-goog-api-key",
        "x_goog_api_key",
        "x-goog-signature",
        "x_goog_signature",
        "x-goog-credential",
        "x_goog_credential",
        "x-auth-token",
        "x_auth_token",
        "key",
        "code",
        "auth_code",
        "auth-code",
        "authcode",
        "authorization_code",
        "authorization-code",
        "verification_code",
        "verification-code",
        "verify_code",
        "verify-code",
        "access_code",
        "access-code",
        "reset_code",
        "reset-code",
        "recovery_code",
        "recovery-code",
        "otp",
        "totp",
        "hotp",
        "otp_code",
        "otp-code",
        "mfa_code",
        "mfa-code",
        "one_time_password",
        "one-time-password",
        "hmac",
        "hmac_sig",
        "hmac-sig",
        "hmac_signature",
        "hmac-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-signature",
        "x_signature",
        "secret",
        "client_secret",
        "client-secret",
        "api_secret",
        "api-secret",
        "apisecret",
        "app_secret",
        "app-secret",
        "webhook_secret",
        "webhook-secret",
        "signing_secret",
        "signing-secret",
        "session_secret",
        "session-secret",
        "jwt_secret",
        "jwt-secret",
        "secret_key",
        "secret-key",
        "secretkey",
        "encryption_key",
        "encryption-key",
        "master_key",
        "master-key",
        "signing_key",
        "signing-key",
        "private_key",
        "private-key",
        "password",
        "passwd",
        "pwd",
        "pass",
        "db_password",
        "db-password",
        "db_pass",
        "db-pass",
        "user_password",
        "user-password",
        "admin_password",
        "admin-password",
        "root_password",
        "root-password",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-security-token",
        "x-amz-credential",
        "session",
        "sessionid",
        "session_id",
        "sid",
        "jsessionid",
        "phpsessid",
        "jwt",
        "bearer",
        "auth",
        "authorization",
        "cookie",
        "set-cookie",
        "credential",
        "credentials",
        "sas",
    }
)
_COLON_SECRET_KEYS = _SECRET_KEYS - frozenset({"code", "key"})
_NON_SECRET_CODE_PREFIXES = frozenset(
    {"exit", "status", "return", "error", "err", "http", "response", "resp", "result"}
)
_QUERY_DELIM_CHARS = frozenset("?&;#")
_SECRET_KEY_SUFFIXES = (
    "_token",
    "-token",
    "_secret",
    "-secret",
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_pwd",
    "-pwd",
    "_pass",
    "-pass",
    "_api_key",
    "-api-key",
    "_apikey",
    "-apikey",
    "_private_key",
    "-private-key",
    "_secret_key",
    "-secret-key",
    "_signing_key",
    "-signing-key",
    "_master_key",
    "-master-key",
    "_encryption_key",
    "-encryption-key",
    "_goog_api_key",
    "-goog-api-key",
    "_goog_signature",
    "-goog-signature",
    "_access_key",
    "-access-key",
    "_auth_code",
    "-auth-code",
    "_otp",
    "-otp",
    "_hmac",
    "-hmac",
    "_sig",
    "-sig",
    "_signature",
    "-signature",
    "_sessionid",
)
_MAX_SECRET_KEY_LEN = 40
_COLON_KEY_RE = re.compile(
    r"(?:^|(?<=[\s,{(\[;\"'])|(?<=\\[nrt]))"
    r"(?P<quote>\\\"|\"|')?"
    r"(?P<key>[A-Za-z][A-Za-z0-9_-]{0,39}+)"
    r"(?=(?:\\\"|\"|')?[ \t]*+:)"
)
_COLON_UNQUOTED_STOP_CHARS = frozenset(" \t\r\n,}]\"'<>")
_COLON_NON_SECRET_LITERALS = frozenset({"null", "none", "true", "false"})
_AUTH_SCHEME_NAMES = frozenset({"bearer", "basic", "digest", "hawk"})

_CLI_FLAG_RE = re.compile(
    r"(?:^|(?<=[\s\"'(\[])|(?<=\\[nrt]))"
    r"(?P<flag>"
    r"--(?:auth[-_]token|oauth[-_]token|aas[-_]token|access[-_]token|refresh[-_]token"
    r"|id[-_]token|session[-_]token|api[-_]token|client[-_]secret|api[-_]secret"
    r"|private[-_]key|x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|api[-_]key|apikey"
    r"|http[-_]password|proxy[-_]password|ftp[-_]password|password|passwd|pwd|pass"
    r"|secret|token)"
    r")(?P<sep>=|[ \t]++)",
    re.IGNORECASE,
)
_CLI_USER_FLAG_RE = re.compile(
    r"(?:^|(?<=[\s\"'(\[])|(?<=\\[nrt]))"
    r"(?P<flag>--(?:proxy-user|user)(?:=|[ \t]++)|-[uU][ \t]*+)"
)
_APKEEP_T_RE = re.compile(r"(?:^|(?<=\s))(-t)([ \t]++)")
_URL_SCHEME_PREFIXES = ("http://", "https://", "ftp://", "ftps://", "file://", "ssh://")

_TOKEN_PREFIX_RE = re.compile(
    r"(?:^|(?<=[^A-Za-z0-9_]))(?:"
    r"https://hooks\.slack\.com/services/T[A-Za-z0-9]++/B[A-Za-z0-9]++/[A-Za-z0-9]++"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}+"
    r"|xai-[A-Za-z0-9_-]{8,}+"
    r"|glpat-[A-Za-z0-9._-]{8,}+"
    r"|ya29\.[A-Za-z0-9._-]{8,}+"
    r"|hf_[A-Za-z0-9]{8,}+"
    r"|npm_[A-Za-z0-9]{8,}+"
    r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}+"
    r"|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}+"
    r"|github_pat_[A-Za-z0-9_]{20,}+"
    r"|gh[pousr]_[A-Za-z0-9]{20,}+"
    r"|AKIA[0-9A-Z]{16}"
    r"|ASIA[0-9A-Z]{16}"
    r"|AIza[A-Za-z0-9_-]{20,}+"
    r"|sq0[a-z]{3}-[A-Za-z0-9_-]{20,}+"
    r"|eyJ[A-Za-z0-9_-]{10,}+\.[A-Za-z0-9_-]{10,}+\.[A-Za-z0-9_-]{10,}+"
    r"|[MNO][A-Za-z0-9_-]{22,30}+\.[A-Za-z0-9_-]{5,8}+\.[A-Za-z0-9_-]{25,}+"
    r"|mfa\.[A-Za-z0-9_-]{20,}+"
    r")"
)

_NON_CRED_SCHEMES = frozenset({"mailto", "xmpp", "sip", "sips", "tel", "urn"})
_SSH_PRESERVE_SCHEMES = frozenset({"ssh", "git+ssh"})
_WS_CHARS = frozenset(" \t\r\n")
_URI_STOP_CHARS = frozenset(" \t\r\n\"'`<>(){},;")
_VALUE_STOP_CHARS = frozenset(" \t\r\n&;?#\"'`<>(),}")
_BARE_AT_STOP_CHARS = frozenset(" \t\n\"'`<>()[]{},;?&=/\\")
_HDR_NORM_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ_ ", "abcdefghijklmnopqrstuvwxyz--")


_CTRL_FAST_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\r\x1b]|[^\x00-\x7f]")
_PCT1_DELIMS = ("3f", "26", "3b", "23", "20", "0a", "0d", "09", "22", "27", "2f")
_PCT2_DELIMS = ("253f", "2526", "253b", "2523", "2520", "250a", "250d", "2509", "2522", "2527", "252f")
_EQ_KEY_RE = re.compile(r"(?<![a-z0-9_-])[a-z0-9_-]++(?:%253d|%3d|=)")


def _strip_ansi_and_controls(text: str) -> str:
    if not _CTRL_FAST_RE.search(text):
        return text
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _ANSI_RE.sub("", cleaned)
    out: list[str] = []
    for ch in cleaned:
        if ch == "\n" or ch == "\t":
            out.append(ch)
            continue
        if ch == "\x00" or ch == "\x1b" or ch == "\x9b":
            continue
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    marker = "-----BEGIN "
    pos = text.find(marker)
    if pos == -1:
        return text
    parts: list[str] = []
    cursor = 0
    n = len(text)
    while pos != -1:
        hdr_end = text.find("-----", pos + len(marker))
        nl = text.find("\n", pos)
        if hdr_end == -1 or (nl != -1 and hdr_end > nl) or (hdr_end - pos) > 96:
            pos = text.find(marker, pos + len(marker))
            continue
        parts.append(text[cursor:pos])
        parts.append(_REDACTED)
        end_marker = text.find("-----END ", hdr_end + 5)
        if end_marker == -1:
            cursor = n
            break
        end_close = text.find("-----", end_marker + 9)
        end_nl = text.find("\n", end_marker)
        if end_close == -1 or (end_nl != -1 and end_close > end_nl):
            cursor = n
            break
        cursor = end_close + 5
        pos = text.find(marker, cursor)
    if cursor < n:
        parts.append(text[cursor:])
    return "".join(parts)


def _consume_folded_header_value(text: str, start: int) -> int:
    n = len(text)
    pos = start
    has_esc_nl = "\\n" in text
    has_esc_cr = "\\r" in text
    while pos < n:
        nl = text.find("\n", pos)
        limit = nl if nl != -1 else n
        if has_esc_nl or has_esc_cr:
            esc_nl = text.find("\\n", pos, limit) if has_esc_nl else -1
            esc_cr = text.find("\\r", pos, limit) if has_esc_cr else -1
            if esc_nl != -1 and esc_cr != -1:
                return min(esc_nl, esc_cr)
            if esc_nl != -1:
                return esc_nl
            if esc_cr != -1:
                return esc_cr
        if nl == -1:
            return n
        if nl + 1 < n and text[nl + 1] in (" ", "\t"):
            pos = nl + 2
            while pos < n and text[pos] in (" ", "\t"):
                pos += 1
            if pos < n and text[pos] == "\n":
                continue
            continue
        return nl
    return n


def _consume_json_escaped_value(text: str, start: int) -> int:
    n = len(text)
    pos = start
    while pos < n:
        ch = text[pos]
        if ch == "\n":
            return pos
        if ch == "\\" and pos + 1 < n:
            nxt = text[pos + 1]
            if nxt == '"':
                return pos
            pos += 2
            continue
        pos += 1
    return n


def _consume_quoted_value(text: str, start: int, quote: str) -> int:
    n = len(text)
    pos = start
    while pos < n:
        ch = text[pos]
        if ch == "\n":
            return pos
        if ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch == quote:
            return pos
        pos += 1
    return n


def _norm_header_name(name: str) -> str:
    low = name.translate(_HDR_NORM_TRANS)
    if "--" in low or "\t" in low:
        return _HDR_SEP_RE.sub("-", low)
    return low


def _redact_headers(text: str) -> str:
    if ":" not in text:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    for m in _HDR_NAME_RE.finditer(text):
        start = m.start("quote") if m.group("quote") else m.start("name")
        if start < cursor:
            continue
        name = m.group("name")
        if _norm_header_name(name) not in _SENSITIVE_HEADERS:
            continue
        quote = m.group("quote")
        pos = m.end()
        if quote:
            if not text.startswith(quote, pos):
                continue
            pos += len(quote)
        while pos < n and text[pos] in (" ", "\t"):
            pos += 1
        if pos >= n or text[pos] != ":":
            continue
        colon_pos = pos
        pos += 1
        while pos < n and text[pos] in (" ", "\t"):
            pos += 1
        if quote == '\\"':
            if text.startswith('\\"', pos):
                val_start = pos + 2
                val_end = _consume_json_escaped_value(text, val_start)
                if val_end == val_start or text[val_start:val_end] == _REDACTED:
                    continue
                parts.append(text[cursor:val_start])
                parts.append(_REDACTED)
                cursor = val_end
                if text.startswith('\\"', cursor):
                    parts.append('\\"')
                    cursor += 2
                continue
            continue
        if quote in ('"', "'"):
            if pos < n and text[pos] == quote:
                val_start = pos + 1
                val_end = _consume_quoted_value(text, val_start, quote)
                if val_end == val_start or text[val_start:val_end] == _REDACTED:
                    continue
                parts.append(text[cursor:val_start])
                parts.append(_REDACTED)
                cursor = val_end
                if cursor < n and text[cursor] == quote:
                    parts.append(quote)
                    cursor += 1
                continue
            continue
        val_start = pos
        if val_start < n and text[val_start] == "\n":
            if val_start + 1 < n and text[val_start + 1] in (" ", "\t"):
                val_end = _consume_folded_header_value(text, val_start)
            else:
                continue
        else:
            val_end = _consume_folded_header_value(text, val_start)
        raw_val = text[val_start:val_end].strip()
        if not raw_val or raw_val == _REDACTED:
            continue
        parts.append(text[cursor : colon_pos + 1])
        parts.append(" ")
        parts.append(_REDACTED)
        cursor = val_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _consume_folded_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch in (" ", "\t"):
            pos += 1
            continue
        if ch == "\n" and pos + 1 < n and text[pos + 1] in (" ", "\t"):
            pos += 2
            continue
        if ch == "\\" and pos + 1 < n and text[pos + 1] == "t":
            pos += 2
            continue
        if ch == "\\" and pos + 2 < n and text[pos + 1] == "n" and text[pos + 2] in (" ", "\t"):
            pos += 3
            continue
        break
    return pos


def _consume_auth_value(text: str, pos: int, scheme_low: str) -> int:
    n = len(text)
    if pos >= n:
        return pos
    if scheme_low in ("digest", "hawk"):
        return _consume_folded_header_value(text, pos)
    if text.startswith('\\"', pos):
        end = _consume_json_escaped_value(text, pos + 2)
        if text.startswith('\\"', end):
            return end + 2
        return end
    if text[pos] in ('"', "'"):
        q = text[pos]
        end = _consume_quoted_value(text, pos + 1, q)
        if end < n and text[end] == q:
            return end + 1
        return end
    if text.startswith("[[", pos):
        close = text.find("]]", pos + 2)
        nl = text.find("\n", pos + 2)
        if close != -1 and (nl == -1 or close < nl):
            return close + 2
    while pos < n:
        ch = text[pos]
        if ch in _WS_CHARS or ch in "\"',;)<>}":
            break
        if ch == "\\" and pos + 1 < n and text[pos + 1] in ('"', "n", "r", "t"):
            break
        if ch == "]" and not text.startswith(_REDACTED, max(0, pos - 9)):
            break
        pos += 1
    return pos


def _redact_auth_schemes(text: str) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if "bearer" not in low and "basic" not in low and "digest" not in low and "hawk" not in low:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    for m in _SCHEME_AUTH_RE.finditer(text):
        start = m.start("scheme")
        if start < cursor:
            continue
        scheme_end = m.end("scheme")
        scheme_low = m.group("scheme").translate(_ASCII_LOWER_TRANS)
        crossed_bare_nl = False
        val_start = _consume_folded_ws(text, scheme_end)
        if val_start == scheme_end and scheme_low == "bearer":
            if val_start < n and text[val_start] == "\n":
                val_start += 1
                crossed_bare_nl = True
            elif text.startswith("\\n", val_start):
                val_start += 2
                crossed_bare_nl = True
        if val_start == scheme_end or val_start >= n:
            continue
        val_end = _consume_auth_value(text, val_start, scheme_low)
        if val_end <= val_start:
            continue
        val = text[val_start:val_end]
        if val == _REDACTED:
            continue
        if crossed_bare_nl and ":" in val:
            continue
        if scheme_low == "hawk" and "=" not in val:
            continue
        if scheme_low == "digest" and "=" not in val:
            continue
        parts.append(text[cursor:scheme_end])
        parts.append(" ")
        parts.append(_REDACTED)
        cursor = val_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _find_scheme_start(low: str, sep_pos: int) -> int:
    pos = sep_pos
    while pos > 0 and low[pos - 1] in "abcdefghijklmnopqrstuvwxyz0123456789+-.":
        pos -= 1
    return pos


def _skip_redacted_sp(low: str, pos: int, level: int) -> int:
    n = len(low)
    sp_tok = "%20" if level == 1 else ("%2520" if level == 2 else "")
    while pos < n:
        if low[pos] in (" ", "\t"):
            pos += 1
            continue
        if sp_tok and low.startswith(sp_tok, pos):
            pos += len(sp_tok)
            continue
        break
    return pos


def _starts_with_opt_ws_redacted(low: str, pos: int, level: int) -> bool:
    skip = _skip_redacted_sp(low, pos, level)
    return low.startswith("[redacted]", skip)


def _scan_uri_end(low: str, text: str, start: int, level: int = 0) -> int:
    n = len(low)
    pos = _skip_redacted_sp(low, start, level)
    if not low.startswith("[redacted]", pos):
        pos = start
        allow_red_sp = False
    else:
        allow_red_sp = True
    while pos < n:
        ch = low[pos]
        if allow_red_sp and ch in (" ", "\t"):
            nxt = _skip_redacted_sp(low, pos, level)
            if nxt < n and low[nxt] not in _URI_STOP_CHARS and low[nxt] not in "?#&]":
                pos = nxt
                allow_red_sp = False
                continue
            break
        if ch in _URI_STOP_CHARS:
            break
        if ch in "?#&":
            break
        if ch == "[":
            if low.startswith("[redacted]", pos):
                pos += len(_REDACTED)
                allow_red_sp = True
                continue
            if text.startswith("[[", pos):
                close = text.find("]]", pos + 2)
                if close != -1:
                    next_at = low.find("@", close + 2, min(n, close + 260))
                    if next_at != -1:
                        pos = close + 2
                        continue
            pos += 1
            continue
        if ch == "]":
            break
        if ch == "%":
            if allow_red_sp:
                sp_tok = "%2520" if level == 2 else "%20"
                if low.startswith(sp_tok, pos):
                    nxt = _skip_redacted_sp(low, pos, level if level in (1, 2) else 1)
                    if nxt < n and low[nxt] not in _URI_STOP_CHARS and low[nxt] not in "?#&]":
                        pos = nxt
                        allow_red_sp = False
                        continue
            if low.startswith(("%3f", "%23", "%26", "%3b", "%20", "%0a", "%0d", "%09", "%22", "%27"), pos):
                break
            if low.startswith(("%253f", "%2523", "%2526", "%253b", "%2520", "%250a", "%250d", "%2509"), pos):
                break
        if allow_red_sp and ch == "@":
            nxt = _skip_redacted_sp(low, pos + 1, level)
            if nxt > pos + 1 and nxt < n and low[nxt] not in _URI_STOP_CHARS:
                pos = nxt
                allow_red_sp = False
                continue
            allow_red_sp = False
            pos += 1
            continue
        if allow_red_sp:
            allow_red_sp = False
        pos += 1
    return pos


def _should_redact_uri_prefix(prefix_low: str, level: int, scheme_low: str, *, allow_bs: bool = False) -> bool:
    if not prefix_low:
        return True
    if prefix_low == "[redacted]":
        return False
    if prefix_low.startswith("[redacted]"):
        return True
    slash_tok = "/" if level == 0 else ("%2f" if level == 1 else "%252f")
    colon_tok = ":" if level == 0 else ("%3a" if level == 1 else "%253a")
    at_tok = "@" if level == 0 else ("%40" if level == 1 else "%2540")

    first_slash = prefix_low.find(slash_tok)
    if level == 0 and allow_bs:
        bs_slash = prefix_low.find("\\/")
        if bs_slash != -1 and (first_slash == -1 or bs_slash < first_slash):
            first_slash = bs_slash
        bs_only = prefix_low.find("\\")
        if bs_only != -1 and (first_slash == -1 or bs_only < first_slash):
            first_slash = bs_only
    if first_slash == -1:
        if scheme_low in _SSH_PRESERVE_SCHEMES and prefix_low == "git":
            return False
        return True
    if first_slash == 0:
        return True
    if prefix_low.startswith(colon_tok) or at_tok in prefix_low:
        return True
    first_colon = prefix_low.find(colon_tok)
    if first_colon != -1 and first_colon < first_slash:
        return True
    return False


def _bare_at_step_back(low: str, pos: int, floor: int, encoded: bool) -> int:
    tok_start = pos
    while tok_start > floor:
        ch = low[tok_start - 1]
        if ch == "]":
            if tok_start >= floor + len(_REDACTED) and low.startswith("[redacted]", tok_start - len(_REDACTED)):
                tok_start -= len(_REDACTED)
                continue
            break
        if ch in _BARE_AT_STOP_CHARS:
            break
        if encoded and ch == "%" and tok_start + 2 <= len(low):
            if low.startswith(("%2f", "%3f", "%26", "%3b", "%23", "%20", "%3d"), tok_start - 1):
                tok_start += 2
                break
        tok_start -= 1
    if encoded and tok_start > floor:
        # Stop cleanly after an immediately preceding percent-encoded delimiter.
        for delim in _PCT2_DELIMS:
            dlen = len(delim) + 1
            if (
                tok_start >= floor + dlen
                and low[tok_start - dlen] == "%"
                and low.startswith(delim, tok_start - dlen + 1)
            ):
                break
    return tok_start


def _redact_bare_at_token(text: str, at_tok: str, colon_toks: tuple[str, ...], skip_prefixes: tuple[str, ...]) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if at_tok not in low:
        return text
    n = len(text)
    encoded = at_tok != "@"
    parts: list[str] = []
    cursor = 0
    floor = 0
    at_len = len(at_tok)
    pos = low.find(at_tok, 0)
    while pos != -1:
        tok_start = _bare_at_step_back(low, pos, floor, encoded)
        sub = low[tok_start:pos]
        if sub and "%" in sub:
            # Trim any leading percent-encoded delimiter inside the captured prefix.
            cut = -1
            for d in (
                "%252f",
                "%253f",
                "%2526",
                "%253b",
                "%2523",
                "%2520",
                "%253d",
                "%2f",
                "%3f",
                "%26",
                "%3b",
                "%23",
                "%20",
                "%3d",
            ):
                idx = sub.rfind(d)
                if idx != -1:
                    end_d = idx + len(d)
                    if end_d > cut:
                        cut = end_d
            if cut != -1:
                tok_start += cut
        prefix_low = low[tok_start:pos]
        floor = pos + at_len
        has_colon = any(ct in prefix_low for ct in colon_toks)
        is_smug = prefix_low.startswith("[redacted]") and prefix_low != "[redacted]"
        if (
            (has_colon or is_smug)
            and "://" not in prefix_low
            and "/" not in prefix_low
            and prefix_low != "[redacted]"
            and not prefix_low.startswith(skip_prefixes)
        ):
            scheme_part = prefix_low.split(":", 1)[0]
            if (is_smug or (scheme_part not in _NON_CRED_SCHEMES and not prefix_low.startswith("%"))) and (
                tok_start >= cursor and (pos + at_len < n and low[pos + at_len] not in _WS_CHARS)
            ):
                if not (prefix_low.startswith("git:") and at_tok in low[pos + at_len :]):
                    parts.append(text[cursor:tok_start])
                    parts.append(_REDACTED)
                    cursor = pos
        pos = low.find(at_tok, floor)
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_uris(text: str) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    scan_floor = 0

    for m in _URI_START_RE.finditer(low):
        sep_pos = m.start()
        if sep_pos < scan_floor:
            continue
        sep = m.group(0)
        sep_end = m.end()
        allow_bs = False
        if sep in ("://", ":\\/\\/", ":/\\/", ":\\//", ":\\\\"):
            level = 0
            allow_bs = sep != "://"
            scheme_start = _find_scheme_start(low, sep_pos)
            scheme_low = low[scheme_start:sep_pos]
            if not scheme_low:
                continue
        elif sep == "%3a%2f%2f":
            level = 1
            scheme_start = _find_scheme_start(low, sep_pos)
            scheme_low = low[scheme_start:sep_pos]
            if not scheme_low:
                continue
        elif sep == "%253a%252f%252f":
            level = 2
            scheme_start = _find_scheme_start(low, sep_pos)
            scheme_low = low[scheme_start:sep_pos]
            if not scheme_low:
                continue
        elif sep in ("//", "\\/\\/"):
            allow_bs = sep == "\\/\\/"
            level = 0
            scheme_low = ""
            if (
                sep_pos > 0
                and low[sep_pos - 1] not in " \t\n'\"([<=,;/:\\"
                and not _starts_with_opt_ws_redacted(low, sep_end, level)
            ):
                continue
            if (
                sep == "//"
                and sep_end < n
                and low[sep_end] == "/"
                and not _starts_with_opt_ws_redacted(low, sep_end + 1, level)
            ):
                continue
        elif sep == "%2f%2f":
            level = 1
            scheme_low = ""
            if (
                sep_pos > 0
                and low[sep_pos - 1] not in " \t\n'\"([<=,;"
                and not low.endswith(("%3d", "%253d"), 0, sep_pos)
                and not _starts_with_opt_ws_redacted(low, sep_end, level)
            ):
                continue
        else:
            level = 2
            scheme_low = ""
            if (
                sep_pos > 0
                and low[sep_pos - 1] not in " \t\n'\"([<=,;"
                and not low.endswith(("%3d", "%253d"), 0, sep_pos)
                and not _starts_with_opt_ws_redacted(low, sep_end, level)
            ):
                continue

        auth_end = _scan_uri_end(low, text, sep_end, level)
        scan_floor = auth_end
        at_tok = "@" if level == 0 else ("%40" if level == 1 else "%2540")
        last_at = low.rfind(at_tok, sep_end, auth_end)
        if last_at == -1:
            continue
        prefix_low = low[sep_end:last_at]
        if sep == ":\\\\" and scheme_low not in _BS_URI_SCHEMES and ":" not in prefix_low:
            continue
        if prefix_low.strip(" \t") == "[redacted]" and "%20" not in prefix_low:
            continue
        redact_start = sep_end
        if not _should_redact_uri_prefix(prefix_low, level, scheme_low, allow_bs=allow_bs):
            slash_tok = "/" if level == 0 else ("%2f" if level == 1 else "%252f")
            dbl_tok = slash_tok + slash_tok
            inner_pos = prefix_low.rfind(dbl_tok)
            inner_len = len(dbl_tok)
            if inner_pos == -1 and level == 0:
                inner_pos = prefix_low.rfind("\\/\\/")
                inner_len = 4
            if inner_pos == -1:
                continue
            inner_prefix = prefix_low[inner_pos + inner_len :]
            if not _should_redact_uri_prefix(inner_prefix, level, "", allow_bs=True):
                continue
            redact_start = sep_end + inner_pos + inner_len
        parts.append(text[cursor:redact_start])
        parts.append(_REDACTED)
        cursor = last_at

    if parts:
        parts.append(text[cursor:])
        text = "".join(parts)

    text = _redact_bare_at_token(text, "@", (":",), ("http:", "https:"))
    text = _redact_bare_at_token(text, "%40", (":", "%3a"), ("http:", "https:", "http%3a", "https%3a"))
    text = _redact_bare_at_token(
        text,
        "%2540",
        (":", "%3a", "%253a"),
        ("http:", "https:", "http%3a", "https%3a", "http%253a", "https%253a"),
    )
    return text


def _is_secret_key(key_low: str) -> bool:
    if not key_low or len(key_low) > _MAX_SECRET_KEY_LEN:
        return False
    if key_low in _SECRET_KEYS:
        return True
    return key_low.endswith(_SECRET_KEY_SUFFIXES)


def _is_colon_secret_key(key_low: str) -> bool:
    if not key_low or len(key_low) > _MAX_SECRET_KEY_LEN:
        return False
    if key_low in _COLON_SECRET_KEYS:
        return True
    return key_low.endswith(_SECRET_KEY_SUFFIXES)


def _scan_kv_value_end(low: str, text: str, start: int) -> int:
    n = len(low)
    pos = start
    if text.startswith("[[", pos):
        close = text.find("]]", pos + 2)
        if close != -1:
            nl = text.find("\n", pos + 2)
            if nl == -1 or close < nl:
                return close + 2
    while pos < n:
        ch = low[pos]
        if ch in _VALUE_STOP_CHARS:
            break
        if ch == "[":
            if text.startswith(_REDACTED, pos):
                pos += len(_REDACTED)
                continue
            pos += 1
            continue
        if ch == "]":
            break
        if ch == "%":
            if low.startswith(("%26", "%3b", "%3f", "%23", "%20", "%0a", "%0d", "%09", "%22", "%27"), pos):
                break
            if low.startswith(("%2526", "%253b", "%253f", "%2523", "%2520", "%250a", "%250d", "%2509"), pos):
                break
        pos += 1
    return pos


def _strip_encoded_delim_prefix(low: str, k_start: int, key_low: str) -> tuple[str, bool]:
    if k_start > 0 and low[k_start - 1] == "%":
        if len(key_low) > 4 and key_low[:4] in _PCT2_DELIMS:
            return key_low[4:], True
        if len(key_low) > 2 and key_low[:2] in _PCT1_DELIMS:
            return key_low[2:], True
    return key_low, False


def _prev_word_lower(low: str, pos: int) -> str:
    end = pos
    while end > 0 and low[end - 1] in (" ", "\t"):
        end -= 1
    start = end
    while start > 0 and low[start - 1].isalpha():
        start -= 1
    return low[start:end]


def _redact_kv_secrets(text: str) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if "=" not in text and "%3d" not in low and "%253d" not in low:
        return text
    parts: list[str] = []
    cursor = 0
    for m in _EQ_KEY_RE.finditer(low):
        k_start = m.start()
        if k_start < cursor:
            continue
        eq_end = m.end()
        token = m.group(0)
        if token.endswith("%253d"):
            key_low = token[:-5]
        elif token.endswith("%3d"):
            key_low = token[:-3]
        else:
            key_low = token[:-1]
        key_low, had_enc_delim = _strip_encoded_delim_prefix(low, k_start, key_low)
        if not _is_secret_key(key_low):
            continue
        if key_low == "code":
            query_delimited = had_enc_delim or (k_start > 0 and low[k_start - 1] in _QUERY_DELIM_CHARS)
            if not query_delimited and _prev_word_lower(low, k_start) in _NON_SECRET_CODE_PREFIXES:
                continue
        val_start = eq_end
        val_end = _scan_kv_value_end(low, text, val_start)
        if val_end <= val_start:
            continue
        val = text[val_start:val_end]
        if val == _REDACTED:
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _consume_colon_unquoted_value(text: str, start: int) -> int:
    n = len(text)
    pos = start
    if text.startswith("[[", pos):
        close = text.find("]]", pos + 2)
        nl = text.find("\n", pos + 2)
        if close != -1 and (nl == -1 or close < nl):
            return close + 2
    while pos < n:
        ch = text[pos]
        if ch in _COLON_UNQUOTED_STOP_CHARS:
            break
        if ch == "\\" and pos + 1 < n and text[pos + 1] in ('"', "n", "r", "t"):
            break
        if ch == "[":
            if text.startswith(_REDACTED, pos):
                pos += len(_REDACTED)
                continue
            pos += 1
            continue
        if ch == "]":
            break
        pos += 1
    return pos


def _redact_colon_kv(text: str) -> str:
    if ":" not in text:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    for m in _COLON_KEY_RE.finditer(text):
        start = m.start("quote") if m.group("quote") else m.start("key")
        if start < cursor:
            continue
        key_low = m.group("key").translate(_ASCII_LOWER_TRANS)
        if not _is_colon_secret_key(key_low):
            continue
        quote = m.group("quote")
        pos = m.end()
        if quote:
            if not text.startswith(quote, pos):
                continue
            pos += len(quote)
        while pos < n and text[pos] in (" ", "\t"):
            pos += 1
        if pos >= n or text[pos] != ":":
            continue
        pos += 1
        while pos < n and text[pos] in (" ", "\t"):
            pos += 1
        if pos >= n or text[pos] in ("\n", "\r"):
            continue
        if text.startswith('\\"', pos):
            val_start = pos + 2
            val_end = _consume_json_escaped_value(text, val_start)
            if val_end == val_start or text[val_start:val_end] == _REDACTED:
                continue
            parts.append(text[cursor:val_start])
            parts.append(_REDACTED)
            cursor = val_end
            if text.startswith('\\"', cursor):
                parts.append('\\"')
                cursor += 2
            continue
        if text[pos] in ('"', "'"):
            vq = text[pos]
            val_start = pos + 1
            val_end = _consume_quoted_value(text, val_start, vq)
            if val_end == val_start or text[val_start:val_end] == _REDACTED:
                continue
            parts.append(text[cursor:val_start])
            parts.append(_REDACTED)
            cursor = val_end
            if cursor < n and text[cursor] == vq:
                parts.append(vq)
                cursor += 1
            continue
        val_start = pos
        val_end = _consume_colon_unquoted_value(text, val_start)
        if val_end <= val_start:
            continue
        raw_val = text[val_start:val_end]
        raw_low = raw_val.translate(_ASCII_LOWER_TRANS)
        if raw_val == _REDACTED or raw_low in _COLON_NON_SECRET_LITERALS:
            continue
        if raw_low in _AUTH_SCHEME_NAMES and text[val_end:].lstrip(" \t").startswith(_REDACTED):
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _should_redact_cli_user_val(val: str) -> bool:
    if not val or val == _REDACTED:
        return False
    unquoted = val
    if len(unquoted) >= 4 and unquoted.startswith('\\"') and unquoted.endswith('\\"'):
        unquoted = unquoted[2:-2]
    elif len(unquoted) >= 2 and unquoted[0] in ('"', "'") and unquoted[-1] == unquoted[0]:
        unquoted = unquoted[1:-1]
    if not unquoted or unquoted == _REDACTED:
        return False
    if unquoted.startswith(_REDACTED) and unquoted != _REDACTED:
        return True
    low = unquoted.translate(_ASCII_LOWER_TRANS)
    if low.startswith(_URL_SCHEME_PREFIXES):
        return False
    return ":" in unquoted


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    for m in _CLI_FLAG_RE.finditer(text):
        start = m.start("flag")
        if start < cursor:
            continue
        val_start = m.end()
        if val_start >= n:
            continue
        if text[val_start] == "-":
            continue
        val_end = _consume_auth_value(text, val_start, "bearer")
        if val_end <= val_start or text[val_start:val_end] == _REDACTED:
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end
    if parts:
        parts.append(text[cursor:])
        text = "".join(parts)

    parts = []
    cursor = 0
    for m in _CLI_USER_FLAG_RE.finditer(text):
        start = m.start("flag")
        if start < cursor:
            continue
        val_start = m.end()
        if val_start >= len(text) or text[val_start] == "-":
            continue
        val_end = _consume_auth_value(text, val_start, "bearer")
        if val_end <= val_start:
            continue
        val = text[val_start:val_end]
        if not _should_redact_cli_user_val(val):
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end
    if parts:
        parts.append(text[cursor:])
        text = "".join(parts)

    # Redact apkeep -t <token> values when apkeep appears in the diagnostic
    if "apkeep" in text.translate(_ASCII_LOWER_TRANS):
        parts = []
        cursor = 0
        for m in _APKEEP_T_RE.finditer(text):
            val_start = m.end()
            if val_start < cursor or val_start >= len(text) or text[val_start] == "-":
                continue
            val_end = _consume_auth_value(text, val_start, "bearer")
            if val_end <= val_start or text[val_start:val_end] == _REDACTED:
                continue
            parts.append(text[cursor:val_start])
            parts.append(_REDACTED)
            cursor = val_end
        if parts:
            parts.append(text[cursor:])
            text = "".join(parts)
    return text


def _collapse_nested_redacted(text: str) -> str:
    while "[[REDACTED]]" in text:
        text = text.replace("[[REDACTED]]", _REDACTED)
    return text


def sanitize_diagnostic(text: Any) -> str:
    """Redact credentials, control sequences, and sensitive URIs in O(N) time."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    s = _strip_ansi_and_controls(text)
    s = _redact_pem_blocks(s)
    s = _redact_headers(s)
    s = _redact_auth_schemes(s)
    s = _redact_uris(s)
    s = _redact_kv_secrets(s)
    s = _redact_colon_kv(s)
    s = _redact_cli_flags(s)
    s = _TOKEN_PREFIX_RE.sub(_REDACTED, s)
    s = _collapse_nested_redacted(s)
    return s


# ---------------------------------------------------------------------------
# Strict input validation helpers
# ---------------------------------------------------------------------------


def _has_unsafe_chars(value: str) -> bool:
    for ch in value:
        if ch == "\x00" or ch == "\x1b" or ch == "\x9b":
            return True
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def _validate_text(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int = MAX_VALUE_LEN,
) -> str:
    if type(value) is not str:
        raise ValueError("%s must be an exact str" % label)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (label, max_len))
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % label)
    if _has_unsafe_chars(value):
        raise ValueError("%s contains disallowed control or escape characters" % label)
    return value


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is int:
        val = float(timeout)
    elif type(timeout) is float:
        val = timeout
    else:
        raise ValueError("timeout must be an exact int or float")
    if not math.isfinite(val) or val <= 0.0 or val > MAX_CMD_TIMEOUT:
        raise ValueError("timeout must be finite and within (0, %s]" % MAX_CMD_TIMEOUT)
    return val


def _validate_max_output_bytes(max_output_bytes: object) -> int:
    if type(max_output_bytes) is not int:
        raise ValueError("max_output_bytes must be an exact int")
    if max_output_bytes <= 0 or max_output_bytes > MAX_OUTPUT_LIMIT_BYTES:
        raise ValueError("max_output_bytes must be within [1, %d]" % MAX_OUTPUT_LIMIT_BYTES)
    return max_output_bytes


def _validated_home() -> str:
    home = os.environ.get("HOME")
    if type(home) is not str or not home:
        raise ValueError("HOME must be set to an absolute control-free exact str path")
    if len(home) > MAX_PATH_LEN or _has_unsafe_chars(home) or not os.path.isabs(home):
        raise ValueError("HOME must be an absolute control-free exact str path")
    if ".." in home.split("/"):
        raise ValueError("HOME must not contain '..' path traversal")
    return home


def _safe_expanduser(path: str) -> str:
    if path == "~":
        return _validated_home()
    if path.startswith("~/"):
        return os.path.join(_validated_home(), path[2:])
    if path.startswith("~"):
        raise ValueError("user-specific tilde expansion is not allowed")
    return path


def _validate_package(pkg: object, label: str = "package") -> str:
    text = _validate_text(pkg, label, max_len=255)
    if text.startswith("-") or not _PKG_RE.match(text):
        raise ValueError("invalid %s name" % label)
    return text


def _validate_device(device: object) -> str:
    text = _validate_text(device, "device", max_len=255)
    if text.startswith("-") or text != text.strip() or ".." in text or "/" in text:
        raise ValueError("invalid adb device target")
    if any(ch in _SHELL_METACHARS for ch in text):
        raise ValueError("adb device target contains disallowed shell metacharacters")
    if not _DEVICE_RE.match(text):
        raise ValueError("invalid adb device target")
    return text


def _validate_executable(bin_path: object, label: str = "executable") -> str:
    text = _validate_text(bin_path, label, max_len=MAX_PATH_LEN)
    if text.startswith("-"):
        raise ValueError("%s must not start with '-'" % label)
    if any(ch in _EXEC_METACHARS for ch in text):
        raise ValueError("%s contains disallowed shell metacharacters" % label)
    if "/" in text:
        parts = text.split("/")
        if ".." in parts:
            raise ValueError("%s must not contain '..' path traversal" % label)
    elif not _BARE_EXEC_RE.match(text):
        raise ValueError("invalid %s name" % label)
    return text


def _validate_path(
    path: object,
    label: str = "path",
    *,
    allow_empty: bool = False,
    allow_tilde: bool = False,
    reject_traversal: bool = True,
) -> str:
    text = _validate_text(path, label, allow_empty=allow_empty, max_len=MAX_PATH_LEN)
    if not text:
        return ""
    if text.startswith("-"):
        raise ValueError("%s must not start with '-'" % label)
    if reject_traversal and ".." in text.split("/"):
        raise ValueError("%s must not contain '..' path traversal" % label)
    if allow_tilde:
        text = _safe_expanduser(text)
    elif text.startswith("~"):
        raise ValueError("%s must not use tilde expansion" % label)
    return text


def _validate_apkeep_source(source: object) -> str:
    text = _validate_text(source, "apkeep_source", max_len=64)
    if text.startswith("-") or not _SOURCE_RE.match(text):
        raise ValueError("invalid apkeep_source")
    return text


def _validate_apkeep_options(options: object) -> str:
    text = _validate_text(options, "apkeep_options", allow_empty=True, max_len=512).strip()
    if not text:
        return ""
    if text.startswith("-"):
        raise ValueError("apkeep_options must not start with '-'")
    for item in text.split(","):
        if not item or not _OPTION_PAIR_RE.match(item):
            raise ValueError("invalid apkeep_options entry")
    return text


def _validate_install_user(user: object) -> str:
    text = _validate_text(user, "install_user", max_len=16)
    if text.startswith("-") or not _INSTALL_USER_RE.match(text):
        raise ValueError("invalid install_user")
    return text


def _validate_token_arg(value: object, label: str) -> str:
    text = _validate_text(value, label, max_len=MAX_VALUE_LEN)
    if text.startswith("-"):
        raise ValueError("%s must not start with '-'" % label)
    if any(ch.isspace() for ch in text):
        raise ValueError("%s must not contain whitespace" % label)
    return text


def _validate_cmd(cmd: object) -> list[str]:
    if not isinstance(cmd, (list, tuple)) or not cmd:
        raise ValueError("command must be a non-empty list or tuple")
    out: list[str] = []
    for idx, arg in enumerate(cmd):
        if idx == 0:
            out.append(_validate_executable(arg, "command executable"))
        else:
            out.append(_validate_text(arg, "command argument", allow_empty=True, max_len=MAX_VALUE_LEN))
    return out


# ---------------------------------------------------------------------------
# Safe filesystem I/O (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, atomic writes)
# ---------------------------------------------------------------------------


def _fsync_dir(dir_path: str) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC
    try:
        dir_fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno in _IGNORED_DIR_FSYNC_ERRNOS:
            return
        raise
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno in _IGNORED_DIR_FSYNC_ERRNOS:
            return
        raise
    finally:
        os.close(dir_fd)


def _open_regular_readonly(path: str, *, max_bytes: int = MAX_FILE_BYTES) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("expected regular file: %s" % sanitize_diagnostic(path))
        if st.st_size > max_bytes:
            raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_regular_file(path: str, *, max_bytes: int = MAX_FILE_BYTES) -> None:
    fd = _open_regular_readonly(path, max_bytes=max_bytes)
    os.close(fd)


def _read_regular_bytes(path: str, *, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    fd = _open_regular_readonly(path, max_bytes=max_bytes)
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_text_utf8(path: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> str:
    data = _read_regular_bytes(path, max_bytes=max_bytes)
    text = data.decode("utf-8", errors="strict")
    if any(unicodedata.category(ch) == "Cs" for ch in text):
        raise ValueError("file contains invalid lone surrogate code points")
    return text


def _atomic_write_stream(
    dest_path: str,
    src_obj: Any,
    *,
    max_member_bytes: int,
    total_written_before: int,
    max_total_bytes: int,
    compress_size: int,
    mode: int = 0o600,
) -> int:
    parent = os.path.dirname(os.path.abspath(dest_path)) or "."
    tmp_fd = -1
    tmp_path = ""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        for _ in range(32):
            candidate = os.path.join(parent, ".tmp-%s-%s" % (os.getpid(), secrets.token_hex(8)))
            try:
                tmp_fd = os.open(candidate, flags, mode)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd < 0:
            raise OSError(errno.EEXIST, "could not create temporary file")

        written = 0
        while True:
            chunk = src_obj.read(_COPY_CHUNK_BYTES)
            if not chunk:
                break
            written += len(chunk)
            if written > max_member_bytes:
                raise ValueError("XAPK member exceeds max uncompressed size (%d bytes)" % max_member_bytes)
            if total_written_before + written > max_total_bytes:
                raise ValueError("XAPK total extracted size exceeds limit (%d bytes)" % max_total_bytes)
            if written > MAX_XAPK_RATIO_CHECK_BYTES:
                if compress_size <= 0 or written > compress_size * MAX_XAPK_COMPRESSION_RATIO:
                    raise ValueError("XAPK member compression ratio exceeds safety limit")
            view = memoryview(chunk)
            while view:
                count = os.write(tmp_fd, view)
                view = view[count:]

        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_path, dest_path)
        tmp_path = ""
        _fsync_dir(parent)
        return written
    finally:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Subprocess safety helpers (env allowlist, bounded capture, killpg)
# ---------------------------------------------------------------------------


def _build_safe_env(allowlist: frozenset[str] = _BASE_ENV_ALLOWLIST) -> dict[str, str]:
    safe: dict[str, str] = {}
    for key in allowlist:
        val = os.environ.get(key)
        if type(val) is not str:
            continue
        if _has_unsafe_chars(val):
            continue
        if key == "HOME" and (not os.path.isabs(val) or ".." in val.split("/")):
            continue
        safe[key] = val
    return safe


@contextlib.contextmanager
def _scoped_env(allowlist: frozenset[str]) -> Iterator[None]:
    safe = _build_safe_env(allowlist)
    original = dict(os.environ)
    os.environ.clear()
    os.environ.update(safe)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(original)


def _kill_process_group(pid: object, sig: int) -> bool:
    if type(pid) is not int or pid <= 1:
        return False
    try:
        os.killpg(pid, sig)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        return False


def _stop_process_group(proc: subprocess.Popen[bytes], grace_seconds: float = _KILL_GRACE_SECONDS) -> None:
    pid = proc.pid
    if type(pid) is int and pid > 1:
        _kill_process_group(pid, signal.SIGTERM)
        deadline = time.monotonic() + grace_seconds
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return
            except PermissionError:
                break
            time.sleep(0.05)
        if proc.poll() is None:
            _kill_process_group(pid, signal.SIGKILL)
    try:
        proc.wait(timeout=grace_seconds)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _decode_stream_bytes(data: bytes, *, truncated: bool) -> str:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
    if truncated:
        text = text + "\n[output truncated]"
    return sanitize_diagnostic(text)


def _redact_cmd_summary(cmd: Sequence[str]) -> str:
    if not cmd:
        return ""
    name = os.path.basename(cmd[0])
    out = [sanitize_diagnostic(name)]
    skip_next = False
    for arg in cmd[1:]:
        if skip_next:
            out.append(_REDACTED)
            skip_next = False
            continue
        if arg in _REDACTED_FLAGS:
            out.append(arg)
            skip_next = True
            continue
        out.append(sanitize_diagnostic(arg))
    return " ".join(out)


def _run_subprocess_bounded(
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_FAST_TIMEOUT,
    env_allowlist: frozenset[str] = _BASE_ENV_ALLOWLIST,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    validated = _validate_cmd(cmd)
    valid_timeout = _validate_timeout(timeout)
    valid_limit = _validate_max_output_bytes(max_output_bytes)
    safe_env = _build_safe_env(env_allowlist)

    proc = subprocess.Popen(
        validated,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=safe_env,
    )
    buffers: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
    truncated: dict[str, bool] = {"out": False, "err": False}
    discarded: dict[str, int] = {"out": 0, "err": 0}
    hard_discard_cap = valid_limit * 4
    timed_out = False
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "out")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "err")

        deadline = time.monotonic() + valid_timeout
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _mask in events:
                stream = key.fileobj
                tag = str(key.data)
                fd = stream if isinstance(stream, int) else stream.fileno()
                try:
                    chunk = os.read(fd, _COPY_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(stream)
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                buf = buffers[tag]
                if len(buf) < valid_limit:
                    space = valid_limit - len(buf)
                    buf.extend(chunk[:space])
                    if len(chunk) > space:
                        truncated[tag] = True
                        discarded[tag] += len(chunk) - space
                else:
                    truncated[tag] = True
                    discarded[tag] += len(chunk)
                if discarded[tag] > hard_discard_cap:
                    timed_out = False
                    _stop_process_group(proc)
                    sel.unregister(stream)
                    break

        if timed_out:
            _stop_process_group(proc)
            rc = 124
        else:
            remaining = max(0.1, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _stop_process_group(proc)
                rc = 124
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        if proc.poll() is None:
            _stop_process_group(proc)

    out_text = _decode_stream_bytes(bytes(buffers["out"]), truncated=truncated["out"])
    err_text = _decode_stream_bytes(bytes(buffers["err"]), truncated=truncated["err"])
    if timed_out:
        msg = "command timed out after %ss: %s" % (valid_timeout, _redact_cmd_summary(validated))
        err_text = (err_text + "\n" if err_text else "") + msg
    return rc, out_text, err_text


def _bound_and_sanitize_text(text: Any, max_output_bytes: int) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        encoded = text
        truncated = len(encoded) > max_output_bytes
        if truncated:
            encoded = encoded[:max_output_bytes]
        try:
            decoded = encoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            decoded = encoded.decode("utf-8", errors="replace")
        if truncated:
            decoded = decoded + "\n[output truncated]"
        return sanitize_diagnostic(decoded)
    if not isinstance(text, str):
        text = str(text)
    encoded = text.encode("utf-8", errors="replace")
    truncated = len(encoded) > max_output_bytes
    if truncated:
        text = encoded[:max_output_bytes].decode("utf-8", errors="replace") + "\n[output truncated]"
    return sanitize_diagnostic(text)


def _safe_adb_runner(module: Any) -> Callable[..., tuple[int, str, str]]:
    def _runner(cmd: Sequence[str], *args: Any, **kwargs: Any) -> tuple[int, str, str]:
        validated = _validate_cmd(cmd)
        with _scoped_env(_BASE_ENV_ALLOWLIST):
            rc, out, err = module.run_command(validated, *args, **kwargs)
        out_str = out if isinstance(out, str) else ""
        err_str = _bound_and_sanitize_text(err, MAX_OUTPUT_BYTES)
        if len(out_str) > MAX_OUTPUT_BYTES:
            out_str = out_str[:MAX_OUTPUT_BYTES]
        return rc, out_str, err_str

    return _runner


def run_cmd(
    module: Any,
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_FAST_TIMEOUT,
    env_allowlist: frozenset[str] = _BASE_ENV_ALLOWLIST,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, str]:
    validated = _validate_cmd(cmd)
    valid_timeout = _validate_timeout(timeout)
    valid_limit = _validate_max_output_bytes(max_output_bytes)

    if module is None:
        rc, out, err = _run_subprocess_bounded(
            validated,
            timeout=valid_timeout,
            env_allowlist=env_allowlist,
            max_output_bytes=valid_limit,
        )
        text = ((out or "") + ("\n" + err if err else "")).strip()
        return rc, sanitize_diagnostic(text)

    get_bin_path_fn = getattr(module, "get_bin_path", None)
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)
    exec_cmd = list(validated)
    if timeout_bin is not None:
        validated_timeout_bin = _validate_executable(timeout_bin, "timeout binary")
        if os.path.isabs(validated_timeout_bin) and exec_cmd[0] != validated_timeout_bin:
            exec_cmd = [validated_timeout_bin, str(max(1, math.ceil(valid_timeout)))] + exec_cmd

    with _scoped_env(env_allowlist):
        rc, out, err = module.run_command(exec_cmd)

    out_s = _bound_and_sanitize_text(out, valid_limit)
    err_s = _bound_and_sanitize_text(err, valid_limit)
    if rc == 124:
        timeout_msg = "command timed out after %ss: %s" % (valid_timeout, _redact_cmd_summary(validated))
        err_s = (err_s + "\n" if err_s else "") + timeout_msg
    text = ((out_s or "") + ("\n" + err_s if err_s else "")).strip()
    return rc, sanitize_diagnostic(text)


# ---------------------------------------------------------------------------
# Module logic (preserved signatures, return shapes, check-mode semantics)
# ---------------------------------------------------------------------------


def package_installed(module: Any, device: str, pkg: str) -> bool:
    valid_device = _validate_device(device)
    valid_pkg = _validate_package(pkg)
    rc, out = run_cmd(
        module,
        [
            "adb",
            "-s",
            valid_device,
            "shell",
            "pm",
            "list",
            "packages",
            "--user",
            shlex.quote("0"),
            shlex.quote(valid_pkg),
        ],
        timeout=DEFAULT_FAST_TIMEOUT,
    )
    if rc != 0:
        return False
    target = "package:%s" % valid_pkg
    return any(line.strip() == target for line in (out or "").splitlines())


def _safe_walk_regular_files(root_dir: str, suffix: str) -> list[tuple[float, str]]:
    """List regular non-symlink files matching suffix under root_dir, bounded."""
    matches: list[tuple[float, str]] = []
    if not os.path.isdir(root_dir):
        return matches
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            scanned += 1
            if scanned > MAX_DIR_SCAN_ENTRIES:
                return matches
            if not name.endswith(suffix):
                continue
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            matches.append((st.st_mtime, full))
    return matches


def find_apk(download_dir: str, pkg: str) -> Optional[str]:
    valid_dir = _validate_path(download_dir, "download_dir", allow_tilde=True)
    valid_pkg = _validate_package(pkg)
    entries = _safe_walk_regular_files(valid_dir, ".apk")
    if not entries:
        return None
    entries.sort(key=lambda item: (0 if os.path.basename(item[1]).startswith(valid_pkg) else 1, -item[0], item[1]))
    return entries[0][1]


def find_split_apks(download_dir: str, pkg: str) -> list[str]:
    """Return ordered APK paths for a split set (base first), or [].

    apkeep -o split_apk=true writes under download_dir/<pkg>/*.apk.
    """
    valid_dir = _validate_path(download_dir, "download_dir", allow_tilde=True)
    valid_pkg = _validate_package(pkg)
    split_dir = os.path.join(valid_dir, valid_pkg)
    if os.path.islink(split_dir) or not os.path.isdir(split_dir):
        return []
    root_real = os.path.realpath(valid_dir)
    split_real = os.path.realpath(split_dir)
    if os.path.commonpath([root_real, split_real]) != root_real:
        raise ValueError("split_dir escapes download_dir")
    apks: list[str] = []
    with os.scandir(split_dir) as it:
        for idx, entry in enumerate(it):
            if idx >= MAX_DIR_SCAN_ENTRIES:
                break
            if not entry.name.endswith(".apk"):
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            apks.append(entry.path)
    apks.sort(key=lambda p: (0 if os.path.basename(p) == "%s.apk" % valid_pkg else 1, p))
    return apks if len(apks) >= 2 else []


def _validate_xapk_member(info: zipfile.ZipInfo, seen_basenames: set[str]) -> str:
    name = info.filename
    if type(name) is not str or not name or _has_unsafe_chars(name):
        raise ValueError("unsafe XAPK member filename")
    if info.is_dir():
        raise ValueError("XAPK APK member must not be a directory")
    if info.flag_bits & 0x1:
        raise ValueError("encrypted XAPK entries are not allowed")
    mode = (info.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        raise ValueError("symlink XAPK entries are not allowed")
    if "\\" in name or name.startswith("/") or ":" in name:
        raise ValueError("unsafe XAPK member path")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("XAPK member path contains traversal or empty segment")
    base = parts[-1]
    if base.startswith("-") or not _APK_BASENAME_RE.match(base):
        raise ValueError("invalid XAPK APK member basename")
    if base in seen_basenames:
        raise ValueError("duplicate APK basename in XAPK archive")
    if info.file_size < 0 or info.file_size > MAX_XAPK_MEMBER_BYTES:
        raise ValueError("XAPK member size exceeds safety limit")
    seen_basenames.add(base)
    return base


def extract_xapk(xapk_path: str, dest_dir: str) -> list[str]:
    """APKPure often ships .xapk (zip); extract all APKs safely for install-multiple."""
    valid_xapk = _validate_path(xapk_path, "xapk_path", allow_tilde=True)
    valid_dest = _validate_path(dest_dir, "dest_dir", allow_tilde=True)
    os.makedirs(valid_dest, mode=0o700, exist_ok=True)
    dest_real = os.path.realpath(valid_dest)

    fd = _open_regular_readonly(valid_xapk, max_bytes=MAX_XAPK_BYTES)
    with os.fdopen(fd, "rb") as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_XAPK_ENTRIES:
                raise ValueError("XAPK contains too many entries (%d)" % len(infos))
            apk_infos = [info for info in infos if info.filename.endswith(".apk")]
            if not apk_infos:
                return []
            if len(apk_infos) > MAX_XAPK_APK_ENTRIES:
                raise ValueError("XAPK contains too many APK entries (%d)" % len(apk_infos))

            seen_basenames: set[str] = set()
            planned: list[tuple[zipfile.ZipInfo, str, str]] = []
            declared_total = 0
            for info in apk_infos:
                base = _validate_xapk_member(info, seen_basenames)
                declared_total += info.file_size
                if declared_total > MAX_XAPK_TOTAL_BYTES:
                    raise ValueError("XAPK declared total size exceeds limit")
                out_path = os.path.join(valid_dest, base)
                out_real = os.path.realpath(out_path)
                if os.path.commonpath([dest_real, out_real]) != dest_real:
                    raise ValueError("XAPK extraction path escapes destination directory")
                planned.append((info, base, out_path))

            out_paths: list[str] = []
            total_written = 0
            for info, _base, out_path in planned:
                with zf.open(info, "r") as src:
                    written = _atomic_write_stream(
                        out_path,
                        src,
                        max_member_bytes=MAX_XAPK_MEMBER_BYTES,
                        total_written_before=total_written,
                        max_total_bytes=MAX_XAPK_TOTAL_BYTES,
                        compress_size=info.compress_size,
                    )
                total_written += written
                out_paths.append(out_path)

            out_paths.sort(key=lambda p: (0 if "base" in os.path.basename(p).lower() else 1, p))
            return out_paths


def resolve_installable_apks(download_dir: str, pkg: str) -> list[str]:
    """Return a list of APK paths (length 1 = single, >1 = splits)."""
    valid_dir = _validate_path(download_dir, "download_dir", allow_tilde=True)
    valid_pkg = _validate_package(pkg)
    splits = find_split_apks(valid_dir, valid_pkg)
    if splits:
        return splits
    xapks = _safe_walk_regular_files(valid_dir, ".xapk")
    xapks.sort(key=lambda item: (0 if os.path.basename(item[1]).startswith(valid_pkg) else 1, -item[0], item[1]))
    for _mtime, xapk in xapks:
        extracted = extract_xapk(xapk, valid_dir)
        if extracted:
            return extracted
    apk = find_apk(valid_dir, valid_pkg)
    return [apk] if apk else []


def resolve_installable_apk(download_dir: str, pkg: str) -> Optional[str]:
    """Back-compat: first installable APK path, or None."""
    apks = resolve_installable_apks(download_dir, pkg)
    return apks[0] if apks else None


def apkeep_auth_args(module: Any) -> list[str]:
    args: list[str] = []
    email = os.environ.get("GPLAY_EMAIL", "")
    aas = os.environ.get("GPLAY_AAS_TOKEN", "")
    auth = os.environ.get("GPLAY_AUTH_TOKEN", "")
    oauth = os.environ.get("GPLAY_OAUTH_TOKEN", "")
    if email:
        args.extend(["-e", _validate_token_arg(email, "GPLAY_EMAIL")])
    if aas:
        args.extend(["-t", _validate_token_arg(aas, "GPLAY_AAS_TOKEN")])
    if auth:
        args.extend(["--auth-token", _validate_token_arg(auth, "GPLAY_AUTH_TOKEN")])
    if oauth:
        args.extend(["--oauth-token", _validate_token_arg(oauth, "GPLAY_OAUTH_TOKEN")])
    if module.params.get("apkeep_accept_tos"):
        args.append("--accept-tos")
    return args


def download_apkeep(module: Any, pkg: str, dest: str) -> tuple[int, str]:
    valid_pkg = _validate_package(pkg)
    valid_dest = _validate_path(dest, "download_dir", allow_tilde=True)
    apkeep_bin = _validate_executable(module.params["apkeep_bin"], "apkeep_bin")
    apkeep_source = _validate_apkeep_source(module.params["apkeep_source"])
    opts = _validate_apkeep_options(module.params.get("apkeep_options", ""))
    os.makedirs(valid_dest, mode=0o700, exist_ok=True)
    cmd = [
        apkeep_bin,
        "-a",
        valid_pkg,
        "-d",
        apkeep_source,
        "-r",
        "1",
    ] + apkeep_auth_args(module)
    if opts:
        cmd.extend(["-o", opts])
    cmd.append(valid_dest)
    return run_cmd(module, cmd, timeout=DEFAULT_SLOW_TIMEOUT, env_allowlist=_BASE_ENV_ALLOWLIST)


def download_gplaycli(module: Any, pkg: str, dest: str) -> tuple[int, str]:
    valid_pkg = _validate_package(pkg)
    valid_dest = _validate_path(dest, "download_dir", allow_tilde=True)
    gpath = _validate_executable(module.params["gplaycli_bin"], "gplaycli_bin")
    if not os.path.isabs(gpath):
        root_raw = module.params.get("repo_root") or os.environ.get("STAYTURGID_REPO_ROOT", "")
        if root_raw:
            root = _validate_path(root_raw, "repo_root", allow_tilde=True, reject_traversal=False)
            root_real = os.path.realpath(root)
            joined = os.path.join(root_real, gpath)
            joined_real = os.path.realpath(joined)
            if os.path.commonpath([root_real, joined_real]) != root_real:
                raise ValueError("gplaycli_bin escapes repo_root")
            gpath = joined_real
    os.makedirs(valid_dest, mode=0o700, exist_ok=True)
    cmd = [gpath, "-y", "-d", valid_pkg, "-l", valid_dest]
    cfg_raw = module.params.get("gplaycli_config") or ""
    if cfg_raw:
        cfg = _validate_path(cfg_raw, "gplaycli_config", allow_tilde=True)
        _check_regular_file(cfg, max_bytes=MAX_CONFIG_BYTES)
        cmd.extend(["-c", cfg])
    return run_cmd(module, cmd, timeout=DEFAULT_SLOW_TIMEOUT, env_allowlist=_GPLAYCLI_ENV_ALLOWLIST)


def install_apks(module: Any, device: str, apks: Sequence[str], spoof: bool, installer: str) -> tuple[int, str]:
    """Install one APK or a split set via adb install / install-multiple."""
    valid_device = _validate_device(device)
    if not apks:
        return 1, "no APKs to install"
    valid_apks = [_validate_path(apk, "apk_path", allow_tilde=True) for apk in apks]
    if type(spoof) is not bool:
        raise ValueError("spoof_play_installer must be a bool")
    valid_installer = _validate_package(installer, "installer_package") if spoof else ""
    valid_user = _validate_install_user(module.params.get("install_user", "0"))
    user = ("--user", valid_user)
    if len(valid_apks) == 1:
        cmd = ["adb", "-s", valid_device, "install", "-r", *user]
        if spoof:
            cmd.extend(["-i", valid_installer])
        cmd.append(valid_apks[0])
    else:
        cmd = ["adb", "-s", valid_device, "install-multiple", "-r", *user]
        if spoof:
            cmd.extend(["-i", valid_installer])
        cmd.extend(valid_apks)
    return run_cmd(module, cmd, timeout=DEFAULT_SLOW_TIMEOUT)


def install_apk(module: Any, device: str, apk: str, spoof: bool, installer: str) -> tuple[int, str]:
    return install_apks(module, device, [apk], spoof, installer)


def uninstall_pkg(module: Any, device: str, pkg: str) -> tuple[int, str]:
    valid_device = _validate_device(device)
    valid_pkg = _validate_package(pkg)
    return run_cmd(
        module,
        ["adb", "-s", valid_device, "uninstall", "--user", "0", valid_pkg],
        timeout=DEFAULT_SLOW_TIMEOUT,
    )


def ensure_present(module: Any, device: str, spec: Any, outputs: list[str]) -> bool:
    if not isinstance(spec, dict):
        module.fail_json(msg="each app entry must be a dict")
    pkg = _validate_package(spec["id"])
    valid_device = _validate_device(device)
    if package_installed(module, valid_device, pkg):
        return False

    if module.check_mode:
        return True

    apk_path_raw = spec.get("apk_path")
    if apk_path_raw:
        apk_path = _validate_path(apk_path_raw, "apk_path", allow_tilde=True)
        if not os.path.exists(apk_path):
            module.fail_json(msg="apk_path not found for %s: %s" % (pkg, sanitize_diagnostic(apk_path)))
        try:
            _check_regular_file(apk_path, max_bytes=MAX_FILE_BYTES)
        except (OSError, ValueError) as exc:
            module.fail_json(msg="invalid apk_path for %s: %s" % (pkg, sanitize_diagnostic(str(exc))))
        apks = [apk_path]
    else:
        backend = module.params["download_backend"]
        if backend == "none":
            module.fail_json(msg="app %s missing and download_backend=none (set apk_path)" % pkg)
        if backend == "apkeep":
            src = _validate_apkeep_source(module.params["apkeep_source"])
            if src == "google-play" and not (os.environ.get("GPLAY_AAS_TOKEN") or os.environ.get("GPLAY_AUTH_TOKEN")):
                module.fail_json(
                    msg="google-play download needs GPLAY_AAS_TOKEN or GPLAY_AUTH_TOKEN "
                    "(and usually GPLAY_EMAIL) — see docs/modules/play.md",
                )
            dest = _validate_path(module.params["download_dir"], "download_dir", allow_tilde=True)
            rc, out = download_apkeep(module, pkg, dest)
            outputs.append(out)
            if rc != 0:
                module.fail_json(msg="apkeep download failed for %s" % pkg, rc=rc, output=out)
        elif backend == "gplaycli":
            dest = _validate_path(module.params["download_dir"], "download_dir", allow_tilde=True)
            rc, out = download_gplaycli(module, pkg, dest)
            outputs.append(out)
            if rc != 0:
                module.fail_json(
                    msg="gplaycli download failed for %s (configure gplaycli.conf?)" % pkg,
                    rc=rc,
                    output=out,
                )
        else:
            module.fail_json(msg="unknown download_backend: %s" % sanitize_diagnostic(backend))

        apks = resolve_installable_apks(dest, pkg)
        if not apks:
            module.fail_json(
                msg="no APK found for %s under %s after download" % (pkg, sanitize_diagnostic(dest)),
                output=outputs,
            )

    rc, out = install_apks(
        module,
        valid_device,
        apks,
        module.params["spoof_play_installer"],
        module.params["installer_package"],
    )
    outputs.append(out)
    if rc != 0:
        module.fail_json(msg="adb install failed for %s" % pkg, rc=rc, output=out)
    return True


def ensure_absent(module: Any, device: str, pkg: str, outputs: list[str]) -> bool:
    valid_device = _validate_device(device)
    valid_pkg = _validate_package(pkg)
    if not package_installed(module, valid_device, valid_pkg):
        return False
    if module.check_mode:
        return True
    rc, out = uninstall_pkg(module, valid_device, valid_pkg)
    outputs.append(out)
    if rc != 0:
        module.fail_json(msg="adb uninstall failed for %s" % valid_pkg, rc=rc, output=out)
    return True


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            apps=dict(type="list", elements="dict", required=True),
            device=dict(type="str", default="localhost:5555"),
            state=dict(type="str", default="present", choices=["present", "absent"]),
            download_backend=dict(
                type="str",
                default="apkeep",
                choices=["apkeep", "gplaycli", "none"],
            ),
            apkeep_source=dict(type="str", default="apk-pure"),
            apkeep_options=dict(type="str", default="arch=arm64-v8a"),
            apkeep_bin=dict(type="path", default="apkeep"),
            apkeep_accept_tos=dict(type="bool", default=False),
            gplaycli_bin=dict(type="path", default="control/tools/play/gplaycli.py"),
            gplaycli_config=dict(type="str", default=""),
            repo_root=dict(
                type="path",
                default="",
                description="Repo root when gplaycli_bin is a relative path.",
            ),
            download_dir=dict(type="str", default="~/.cache/stayturgid/play-apps"),
            spoof_play_installer=dict(type="bool", default=True),
            installer_package=dict(type="str", default="com.android.vending"),
            install_user=dict(type="str", default="0"),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    outputs: list[str] = []
    changed = False
    installed: list[str] = []
    removed: list[str] = []

    try:
        apps = module.params["apps"]
        raw_device = _validate_device(module.params["device"])
        device = _validate_device(resolve_adb(raw_device, _safe_adb_runner(module)))

        rc, out = run_cmd(module, ["adb", "connect", device], timeout=DEFAULT_FAST_TIMEOUT)
        outputs.append("adb connect %s: rc=%s %s" % (device, rc, out))
        rc, out = run_cmd(module, ["adb", "-s", device, "shell", "true"], timeout=DEFAULT_FAST_TIMEOUT)
        if rc != 0:
            module.fail_json(msg="adb device %s not reachable" % device, adb_output=out)

        state = module.params["state"]
        for spec in apps:
            if not isinstance(spec, dict):
                module.fail_json(msg="each app entry must be a dict")
            pkg = spec.get("id")
            if not pkg:
                module.fail_json(msg="each app requires 'id' (package name)")
            valid_pkg = _validate_package(pkg)
            if state == "absent":
                if ensure_absent(module, device, valid_pkg, outputs):
                    changed = True
                    removed.append(valid_pkg)
            else:
                if ensure_present(module, device, spec, outputs):
                    changed = True
                    installed.append(valid_pkg)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        module.fail_json(msg=sanitize_diagnostic(str(exc)), output=outputs)
        return

    module.exit_json(
        changed=changed,
        installed=installed,
        removed=removed,
        device_resolved=device,
        output=outputs,
    )


if __name__ == "__main__":
    main()
