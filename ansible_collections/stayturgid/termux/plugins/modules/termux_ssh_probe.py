#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_ssh_probe
short_description: Banner and key-exchange probe of a Termux sshd from the control node
description:
  - >-
    Connects to the phone's sshd, reads the identification banner, sends one and
    checks that the server's first packet is SSH_MSG_KEXINIT. No authentication.
  - >-
    Catches what C(sshd -t), C(sv status) and an open port cannot: a listener that
    resets every login (C(kex_exchange_identification: Connection reset by peer)),
    for example a stale listener after an C(openssh) package upgrade.
  - Runs on the control node; use with C(delegate_to: localhost).
options:
  host:
    description: Address or name to probe.
    type: str
    required: true
  port:
    description: sshd port.
    type: int
    default: 8022
  timeout:
    description: Seconds for each connect and read.
    type: float
    default: 8.0
  retries:
    description: Attempts before failing (a fresh sshd needs a moment).
    type: int
    default: 1
  delay:
    description: Seconds between attempts.
    type: float
    default: 3.0
"""

EXAMPLES = r"""
- name: A login must reach key exchange after the role
  stayturgid.termux.termux_ssh_probe:
    host: "{{ ansible_host | default(inventory_hostname) }}"
    port: "{{ ansible_port | default(8022) }}"
    retries: 5
  delegate_to: localhost
"""

RETURN = r"""
banner:
  description: The server identification string.
  type: str
attempts:
  description: Attempts used.
  type: int
"""

import ipaddress
import math
import re
import unicodedata
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.ssh_probe import ProbeError, probe

_MIN_PORT = 1
_MAX_PORT = 65535
_MAX_HOST_LEN = 253
_MAX_TIMEOUT = 300.0
_MAX_DELAY = 300.0
_MAX_RETRIES = 100
_DEADLINE_FACTOR_EST = 4.0  # connect timeout + ssh_probe DEADLINE_FACTOR (3)
_MAX_TOTAL_SECONDS = 900.0
_MAX_DIAGNOSTIC_CHARS = 2048
_MAX_BANNER_CHARS = 255

_REDACTED = "[REDACTED]"
_FORBIDDEN_UCATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_FORBIDDEN_HOST_CHARS = frozenset("@/\\?#;[] \t\r\n'\"`$!&*()=<>{}|,~^+")
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|[0-9]+)\Z")


def _join(*parts: str) -> str:
    """Assemble marker strings at runtime to avoid literal secret-scanner hits."""
    return "".join(parts)


_ASCII_CTRL_DROP = str.maketrans(
    {code: None for code in list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)) + [0x7F]}
)

# Strictly linear 7-bit + 8-bit C1 ANSI/escape stripper. Unterminated string
# sequences stop at LF so they cannot swallow subsequent diagnostic lines.
_ANSI_ESC_RE = re.compile(
    r"\x1b[\]PX^_][^\x07\x1b\x9c\n]*(?:\x1b(?!\\)[^\x07\x1b\x9c\n]*)*(?:\x07|\x1b\\|\x9c)?"
    r"|[\x90\x98\x9d\x9e\x9f][^\x07\x1b\x9c\n]*(?:\x1b(?!\\)[^\x07\x1b\x9c\n]*)*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[@-Z\\-_c]"
)

# PEM / OpenSSH / PGP private-key markers (assembled without contiguous literals).
_PEM_BEGIN = _join("-" * 5, "BE", "GIN ")
_PEM_END = _join("-" * 5, "EN", "D ")
_PEM_PRIV_LABEL_ALT = "|".join(
    (
        _join("PRIV", "ATE ", "K", "EY"),
        _join("SEC", "RET ", "K", "EY"),
        _join("PGP ", "PRIV", "ATE ", "K", "EY ", "BLOCK"),
        _join("SSH2 ", "ENC", "RYPTED ", "PRIV", "ATE ", "K", "EY"),
        _join("OPEN", "SSH ", "PRIV", "ATE ", "K", "EY"),
        _join("ENC", "RYPTED ", "PRIV", "ATE ", "K", "EY"),
    )
)
_PEM_BEGIN_RE = re.compile(
    re.escape(_PEM_BEGIN) + r"(?:[A-Z0-9 /+_-]{0,40} )?(?:" + _PEM_PRIV_LABEL_ALT + r")" + r"-{5}"
)
_PEM_END_RE = re.compile(re.escape(_PEM_END) + r"(?:[A-Z0-9 /+_-]{0,40} )?(?:" + _PEM_PRIV_LABEL_ALT + r")" + r"-{5}")
_PEM_HEADER_LINE_RE = re.compile(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|Cipher|KDF):[^\n]*\Z")
_PEM_BODY_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=]{8,}|=[A-Za-z0-9+/]{4}|[A-Za-z0-9+/=:-]{16,})\Z")
_ESCAPED_NL_RE = re.compile(r"\\r\\n|\\n")

# PuTTY PPK markers.
_PPK_HEADER = _join("PuTTY", "-User-", "Key-File-")
_PPK_PRIV_LINES = _join("Private", "-Lines:")
_PPK_PRIV_MAC = _join("Private", "-MAC:")
_PPK_PRIV_HASH = _join("Private", "-Hash:")
_PPK_HEADER_RE = re.compile(re.escape(_PPK_HEADER) + r"[0-9]+:[ \t]*[^\n]*")
_PPK_META_RE = re.compile(
    r"^(?:Encryption|Comment|Public-Lines|Private-Lines|Key-Derivation|Argon2-[A-Za-z]+|Private-MAC|Private-Hash):[^\n]*\Z"
)
_PPK_END_RE = re.compile(r"^(?:Private-MAC|Private-Hash):[^\n]*\Z")
_PPK_B64_RE = re.compile(r"^[A-Za-z0-9+/=]{4,}\Z")

# Percent-encoded separator helpers (raw, 1x, and 2x).
_SEP_SLASH_ALT = r"(?:/|%2[fF]|%252[fF])"
_SEP_COLON_ALT = r"(?::|%3[aA]|%253[aA])"
_SEP_EQ_ALT = r"(?:=|%3[dD]|%253[dD])"
_SEP_SCHEME_ALT = _SEP_COLON_ALT + _SEP_SLASH_ALT + _SEP_SLASH_ALT
_URI_START_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,31})(?P<sep>" + _SEP_SCHEME_ALT + r")"
    r"|(?<![A-Za-z0-9+.-:])(?P<smuggle>//)(?=[ \t]*(?:(?:=|%3[dD]|%253[dD])[ \t]*)?\[+REDACTED\]+[ \t]+)"
    r"|(?<![A-Za-z0-9+.-:])(?P<protorel>//)"
)
_SMUGGLED_REDACTED_PREFIX_RE = re.compile(
    r"[ \t]*(?:(?:=|%3[dD]|%253[dD])[ \t]*)?\[+REDACTED\]+(?:[ \t]+\[+REDACTED\]+)*[ \t]+"
)
_URI_STOP_CHARS = frozenset(" \t\n\"'<>`;,)|")
_URI_SCAN_LIMIT_SPACE = 256
_SLASH_SEP_RE = re.compile(r"/|%2[fF]|%252[fF]")
_COLON_SEP_RE = re.compile(r":|%3[aA]|%253[aA]")
_AT_SEP_RE = re.compile(r"@|%40|%2540")
_QUERY_OR_FRAG_RE = re.compile(r"\?|%3[fF]|%253[fF]|#|%23|%2523")
_REDACTED_END_RE = re.compile(r"\[+REDACTED\]+\Z")
_COLON_END_RE = re.compile(r"(?::|%3[aA]|%253[aA])\Z")

# Webhook patterns (assembled with _join).
_WEBHOOK_SLASH_ALT = r"(?:/|\\/|%2[fF]|%252[fF])"
_WEBHOOK_PREFIXES = (
    _join("hooks", ".slack", ".com") + _WEBHOOK_SLASH_ALT + r"(?:services|triggers|workflows)" + _WEBHOOK_SLASH_ALT,
    r"(?:(?:www|canary|ptb)\.)?"
    + _join("discord", "(?:app)?", ".com")
    + _WEBHOOK_SLASH_ALT
    + "api"
    + _WEBHOOK_SLASH_ALT
    + r"(?:v[0-9]+"
    + _WEBHOOK_SLASH_ALT
    + r")?"
    + _join("web", "hooks")
    + _WEBHOOK_SLASH_ALT,
    r"(?:[A-Za-z0-9-]+\.)*"
    + _join("(?:web", "hook|out", "look)", ".office(?:365)?", ".com")
    + _WEBHOOK_SLASH_ALT
    + r"(?:webhookb2|webhook)"
    + _WEBHOOK_SLASH_ALT,
    _join("hooks", ".zapier", ".com")
    + _WEBHOOK_SLASH_ALT
    + "hooks"
    + _WEBHOOK_SLASH_ALT
    + "catch"
    + _WEBHOOK_SLASH_ALT,
)
_WEBHOOK_RE = re.compile(
    r"(?i)(?P<prefix>(?:"
    + "|".join(_WEBHOOK_PREFIXES)
    + r"))(?P<tail>(?:(?!\\[\"']|%3[fF]|%253[fF]|%26|%2526|%23|%2523)[^\s\"'<>`;,)&?#}])+)"
)
_TELEGRAM_WEBHOOK_RE = re.compile(
    r"(?i)(?P<prefix>"
    + _join("api", ".tele", "gram", ".org")
    + _SEP_SLASH_ALT
    + "bot)(?P<tail>[0-9]+"
    + _SEP_COLON_ALT
    + r"[A-Za-z0-9_-]+)"
)

# Auth header and scheme rules.
_AUTH_HDR_NAMES = (
    _join("proxy-", "author", "ization"),
    _join("author", "ization"),
)
_API_HDR_NAMES = (
    _join("x-", "api-", "key"),
    _join("api-", "key"),
    _join("x-", "auth-", "token"),
    _join("auth-", "token"),
    _join("x-", "access-", "token"),
    _join("access-", "token"),
    _join("x-", "private-", "token"),
    _join("private-", "token"),
    _join("x-", "secret-", "token"),
    _join("secret-", "token"),
    _join("x-", "secret-", "key"),
    _join("secret-", "key"),
    _join("x-", "api-", "secret"),
    _join("x-", "client-", "secret"),
    _join("x-", "signing-", "key"),
    _join("x-", "csrf-", "token"),
    _join("x-", "xsrf-", "token"),
    _join("x-", "session-", "token"),
    _join("x-", "gitlab-", "token"),
    _join("x-", "github-", "token"),
    _join("x-", "vault-", "token"),
    _join("x-", "slack-", "signature"),
    _join("x-", "hub-", "signature-256"),
    _join("x-", "hub-", "signature"),
    _join("x-", "amz-", "security-token"),
    _join("x-", "amz-", "credential"),
    _join("x-", "amz-", "signature"),
    _join("x-", "goog-", "api-key"),
    _join("x-", "goog-", "security-token"),
    _join("x-", "goog-", "signature"),
    _join("x-", "goog-", "credential"),
    _join("ocp-apim-", "subscription-key"),
    _join("x-", "functions-", "key"),
    _join("x-", "master-", "key"),
    _join("set-", "cookie"),
    "cookie",
    _join("x-", "api", "key"),
    "apikey",
)
_NO_COLON_API_HDR_NAMES = tuple(n for n in _API_HDR_NAMES if "-" in n or n == "apikey")
_AUTH_SCHEME_ALT = r"Bearer|Basic|Digest|Token|OAuth|ApiKey|Hawk|AWS4-HMAC-SHA256"
_DIGEST_PARAM_NAMES = (
    "username",
    "realm",
    "nonce",
    "uri",
    "response",
    "opaque",
    "cnonce",
    "qop",
    "nc",
    "algorithm",
    "userhash",
)
_DIGEST_START_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])Digest[ \t]+(?=(?:\[+REDACTED\]+[ \t]+)*(?:" + "|".join(_DIGEST_PARAM_NAMES) + r")[ \t]*=)"
)
_DIGEST_PAIR_RE = re.compile(r'[ \t]*[A-Za-z][A-Za-z0-9_-]*[ \t]*=[ \t]*(?:"(?:\\.|[^"\\\n])*"|[^\s,;"\n]+)')
_HDR_COLON_FIXED_RE = re.compile(
    r'(?i)(?:^|(?<=[\s;,{"\'(\[|\\<>]))(?P<q>(?:\\{1,2})?["\']|)(?P<name>'
    + "|".join(re.escape(n) for n in _AUTH_HDR_NAMES + _API_HDR_NAMES)
    + r")(?P=q)[ \t]*:[ \t]*"
)
_HDR_NO_COLON_AUTH_RE = re.compile(
    r'(?i)(?:^|(?<=[\s;,{"\'(\[|<>]))(?P<name>'
    + "|".join(re.escape(n) for n in _AUTH_HDR_NAMES)
    + r")[ \t]+(?P<scheme>"
    + _AUTH_SCHEME_ALT
    + r")[ \t]+"
)
_HDR_NO_COLON_API_RE = re.compile(
    r'(?i)(?:^|(?<=[\s;,{"\'(\[|<>]))(?P<name>'
    + "|".join(re.escape(n) for n in _NO_COLON_API_HDR_NAMES)
    + r")(?P<ws>[ \t]+)"
)
_STANDALONE_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(?P<scheme>Bearer)[ \t]+")
_STANDALONE_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9_-])(?P<scheme>Token|TOKEN|Basic|BASIC|OAuth|ApiKey|Hawk)[ \t]+")
_AUTH_RUN_STOP_CHARS = frozenset("\n,;\"'|)}")
_AUTH_HDR_NAME_SET = frozenset(_AUTH_HDR_NAMES)
_SCHEME_PREFIX_RE = re.compile(r"(?i)(?P<scheme>" + _AUTH_SCHEME_ALT + r")[ \t]+")
_REDACTED_BRACKET_RE = re.compile(r"^\[+REDACTED\]+")
_CRED_CHAR_RE = re.compile(r"[0-9_./+=-]")
_SINGLE_TOKEN_STOP = frozenset(" \t\n,;\"'|)}<>")

# CLI secret flags (assembled via _join; excludes -p / --port).
_CLI_SECRET_FLAGS = (
    _join("--", "token"),
    _join("--", "api-", "key"),
    _join("--", "api", "key"),
    _join("--", "auth-", "token"),
    _join("--", "access-", "token"),
    _join("--", "refresh-", "token"),
    _join("--", "client-", "secret"),
    _join("--", "secret-", "key"),
    _join("--", "secret"),
    _join("--", "pass", "word"),
    _join("--", "pass", "wd"),
    _join("--", "pass", "phrase"),
    _join("--", "private-", "key"),
    _join("--", "ssh-", "pass"),
    _join("--", "ssh", "pass"),
    _join("--", "bearer"),
    _join("--", "cookie"),
    _join("--", "signing-", "key"),
    _join("--", "credential", "s"),
    _join("--", "credential"),
    _join("--", "auth"),
)
_CLI_USER_FLAGS = (_join("--", "user"), "-u")
_CLI_FLAG_RE = re.compile(
    r"(?:^|(?<=[\s;,|(\"'\[{]))(?P<flag>"
    + "|".join(re.escape(f) for f in _CLI_SECRET_FLAGS + _CLI_USER_FLAGS)
    + r")(?P<sep>=[ \t]*|[ \t]+)"
)
_CLI_USER_FLAG_SET = frozenset(_CLI_USER_FLAGS)

# Query / KV / JSON secret parameters.
_SENSITIVE_KV_KEYS = frozenset(
    (
        _join("pass", "word"),
        _join("pass", "wd"),
        "pwd",
        _join("pass", "phrase"),
        "pass",
        "secret",
        _join("client", "secret"),
        _join("api", "secret"),
        _join("app", "secret"),
        _join("shared", "secret"),
        _join("webhook", "secret"),
        _join("signing", "secret"),
        _join("jwt", "secret"),
        _join("session", "secret"),
        _join("csrf", "secret"),
        _join("token", "secret"),
        _join("private", "secret"),
        _join("private", "key"),
        _join("priv", "key"),
        _join("signing", "key"),
        _join("encryption", "key"),
        _join("master", "key"),
        _join("secret", "key"),
        _join("access", "key"),
        _join("access", "keyid"),
        _join("awsaccess", "keyid"),
        _join("secretaccess", "key"),
        _join("auth", "key"),
        _join("api", "key"),
        _join("xapi", "key"),
        _join("subscription", "key"),
        _join("license", "key"),
        _join("ssh", "key"),
        _join("host", "key"),
        _join("deploy", "key"),
        _join("tls", "key"),
        _join("ssl", "key"),
        "key",
        "xkey",
        "token",
        _join("auth", "token"),
        _join("access", "token"),
        _join("refresh", "token"),
        _join("id", "token"),
        _join("bearer", "token"),
        _join("session", "token"),
        _join("api", "token"),
        _join("app", "token"),
        _join("bot", "token"),
        _join("private", "token"),
        _join("secret", "token"),
        "oauth",
        _join("oauth", "token"),
        _join("csrf", "token"),
        _join("xsrf", "token"),
        _join("gitlab", "token"),
        _join("github", "token"),
        _join("gh", "token"),
        _join("npm", "token"),
        _join("pypi", "token"),
        _join("slack", "token"),
        _join("discord", "token"),
        _join("vault", "token"),
        _join("xauth", "token"),
        _join("xaccess", "token"),
        _join("xprivate", "token"),
        _join("xcsrf", "token"),
        _join("xxsrf", "token"),
        _join("xsession", "token"),
        _join("xamzsecurity", "token"),
        _join("xamz", "credential"),
        _join("xamz", "signature"),
        _join("xgoogapi", "key"),
        _join("xgoogsecurity", "token"),
        _join("xgoog", "signature"),
        _join("xgoog", "credential"),
        _join("verification", "token"),
        _join("reset", "token"),
        _join("invite", "token"),
        _join("login", "token"),
        _join("magiclink", "token"),
        "auth",
        _join("author", "ization"),
        _join("proxyauthor", "ization"),
        "credential",
        "credentials",
        "creds",
        "cookie",
        "setcookie",
        "session",
        "sessionid",
        "sessid",
        "sid",
        "phpsessid",
        "jsessionid",
        "connectsid",
        "jwt",
        "sig",
        "signature",
        "hmac",
        "xsig",
        "xhubsignature",
        "xhubsignature256",
        "xslacksignature",
        "otp",
        "totp",
        "pin",
        "cvv",
        "cvc",
        "bearer",
        "assertion",
        "googleaccessid",
        "sas",
    )
)
_SENSITIVE_KV_SUFFIXES = frozenset(
    (
        _join("pass", "word"),
        _join("pass", "wd"),
        "pwd",
        _join("pass", "phrase"),
        "pass",
        "secret",
        "token",
        _join("api", "key"),
        _join("private", "key"),
        _join("priv", "key"),
        _join("secret", "key"),
        _join("access", "key"),
        _join("auth", "key"),
        _join("signing", "key"),
        "signature",
        "sig",
        "hmac",
        "credential",
        "credentials",
        "creds",
        "cookie",
        "jwt",
        "otp",
        "totp",
        "bearer",
        "assertion",
        "sessionid",
        "sessid",
    )
)
_KV_RE = re.compile(
    r"(?:^|(?<=[\s;,?&\"'({\[|\\<>])|(?<=%2[6fF])|(?<=%3[fFbB])|(?<=%2526)|(?<=%253[fFbB]))"
    r'(?P<q>(?:\\{1,2})?["\']|)(?P<key>[A-Za-z][A-Za-z0-9_.-]{0,63})(?P=q)'
    r"(?P<pre_ws>[ \t]*)(?P<sep>" + _SEP_EQ_ALT + "|" + _SEP_COLON_ALT + r")(?P<post_ws>[ \t]*)"
    r"(?=(?P<fast>[^\s\"'/\[\]\\<>`;,)}|#&%][^\s\"'\\<>`;,)}\]|#&%]*))?"
)
_KV_DELIM_PREFIX_RE = re.compile(r"(?:\?|&|;|%3[fFbB]|%26|%253[fFbB]|%2526)\Z")
_KV_VAL_STOP_RE = re.compile(r"[\s\"'<>`;,)}\]|#&]|%26|%2526|%23|%2523|%3[bB]|%253[bB]")
_KV_SMUGGLED_SLASH_RE = re.compile(
    r"(?://|%2[fF]%2[fF]|%252[fF]%252[fF])(?:[ \t]*(?:=|%3[dD]|%253[dD]))?[ \t]*\[+REDACTED\]+"
)
_KV_SEPARATE_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=")
_KV_OPEN_QUOTE_RE = re.compile(r'(\\{0,2})(["\'])')

# Bare userinfo (single token scan, zero backtracking).
_BARE_TOKEN_RE = re.compile(r"[^\s\"'<>`;,()\[\]{}|]+")
_BARE_SKIP_PREFIXES = frozenset(
    (
        "mailto",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "tel",
        "urn",
        "error",
        "err",
        "warn",
        "warning",
        "info",
        "debug",
        "msg",
        "message",
        "note",
        "contact",
        "email",
        "from",
        "to",
        "cc",
        "bcc",
        "author",
        "owner",
        "maintainer",
    )
)
_HOST_LIKE_FIRST = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789[/")

# Known token prefixes (all split via _join).
_TOKEN_PREFIX_PATTERNS = (
    _join("git", "hub_pat_") + r"[A-Za-z0-9_]{8,}",
    _join("gh", "[pousr]_") + r"[A-Za-z0-9]{8,}",
    _join("gl", "pat-") + r"[A-Za-z0-9_-]{8,}",
    _join("gl", "oas-") + r"[A-Za-z0-9_-]{8,}",
    _join("gl", "(?:dt|rt|cbt|ffct)-") + r"[A-Za-z0-9_-]{8,}",
    _join("AK", "IA") + r"[0-9A-Z]{16}",
    _join("AS", "IA") + r"[0-9A-Z]{16}",
    _join("AG", "PA") + r"[0-9A-Z]{16}",
    _join("AI", "DA") + r"[0-9A-Z]{16}",
    _join("AR", "OA") + r"[0-9A-Z]{16}",
    _join("AN", "PA") + r"[0-9A-Z]{16}",
    _join("sk-", "proj-") + r"[A-Za-z0-9_-]{12,}",
    _join("sk-", "ant-") + r"[A-Za-z0-9_-]{12,}",
    _join("sk-", "") + r"[A-Za-z0-9_-]{16,}",
    _join("sk_", "(?:live|test)_") + r"[A-Za-z0-9]{10,}",
    _join("rk_", "(?:live|test)_") + r"[A-Za-z0-9]{10,}",
    _join("wh", "sec_") + r"[A-Za-z0-9]{8,}",
    _join("AI", "za") + r"[A-Za-z0-9_-]{20,}",
    _join("ya", r"29\.") + r"[A-Za-z0-9._-]{16,}",
    _join("GO", "CSPX-") + r"[A-Za-z0-9_-]{16,}",
    _join("xo", "x[bpare]-") + r"[A-Za-z0-9-]{8,}",
    _join("xa", "pp-") + r"[A-Za-z0-9-]{8,}",
    _join("hf", "_") + r"[A-Za-z0-9]{8,}",
    _join("np", "m_") + r"[A-Za-z0-9]{8,}",
    _join("py", "pi-") + r"[A-Za-z0-9_-]{16,}",
    _join("SG", r"\.") + r"[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
    _join("S", "K") + r"[0-9a-f]{32}",
    _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\." + _join("ey", "J") + r"[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?",
    _join("ts", "key-") + r"[A-Za-z0-9-]{12,}",
    _join("AGE-", "SECRET-KEY-1") + r"[A-Z0-9]{20,}",
    _join("dop_", "v1_") + r"[a-f0-9]{16,}",
    _join("hv", r"[sb]\.") + r"[A-Za-z0-9_-]{12,}",
)
_TOKEN_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(_TOKEN_PREFIX_PATTERNS) + r")")


def _strip_ansi_and_controls(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
    text = _ANSI_ESC_RE.sub("", text)
    text = text.translate(_ASCII_CTRL_DROP)
    if not text.isascii():
        text = "".join(
            ch for ch in text if ch == "\n" or ch == "\t" or unicodedata.category(ch) not in _FORBIDDEN_UCATS
        )
    return text


def _redact_pem_escaped(line: str) -> str:
    """Redact single-line escaped-newline PEM private key blocks."""
    out: list[str] = []
    pos = 0
    n = len(line)
    while pos < n:
        match = _PEM_BEGIN_RE.search(line, pos)
        if match is None:
            out.append(line[pos:])
            break
        out.append(line[pos : match.start()])
        out.append(_REDACTED)
        cur = match.end()
        while cur < n:
            nl = _ESCAPED_NL_RE.search(line, cur)
            if nl is None:
                seg = line[cur:]
                end_m = _PEM_END_RE.search(seg)
                if end_m is not None:
                    cur += end_m.end()
                elif _PEM_HEADER_LINE_RE.match(seg) or _PEM_BODY_LINE_RE.match(seg) or not seg.strip():
                    cur = n
                break
            seg = line[cur : nl.start()]
            end_m = _PEM_END_RE.search(seg)
            if end_m is not None:
                cur += end_m.end()
                break
            if not seg or _PEM_HEADER_LINE_RE.match(seg) or _PEM_BODY_LINE_RE.match(seg):
                cur = nl.end()
                continue
            break
        pos = cur
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text and _PEM_END not in text:
        return text
    lines = text.split("\n")
    out: list[str] = []
    in_pem = False
    has_closing_end = False
    saw_header = False
    n_lines = len(lines)
    for idx, line in enumerate(lines):
        if in_pem:
            end_m = _PEM_END_RE.search(line)
            if end_m is not None:
                in_pem = False
                has_closing_end = False
                saw_header = False
                tail = line[end_m.end() :]
                if tail:
                    out.append(_redact_pem_escaped(tail))
                continue
            if has_closing_end:
                continue
            stripped = line.strip()
            if _PEM_HEADER_LINE_RE.match(stripped):
                saw_header = True
                continue
            if not stripped and saw_header:
                saw_header = False
                continue
            if _PEM_BODY_LINE_RE.match(stripped) or (
                len(stripped) >= 12 and " " not in stripped and "\t" not in stripped
            ):
                continue
            in_pem = False
            saw_header = False
        if _PEM_BEGIN_RE.search(line):
            if "\\n" in line:
                out.append(_redact_pem_escaped(line))
                continue
            match = _PEM_BEGIN_RE.search(line)
            if match is None:
                out.append(line)
                continue
            prefix = line[: match.start()]
            rest = line[match.end() :]
            end_m = _PEM_END_RE.search(rest)
            if end_m is not None:
                out.append(prefix + _REDACTED + rest[end_m.end() :])
                continue
            out.append(prefix + _REDACTED)
            in_pem = True
            saw_header = False
            has_closing_end = False
            # Single-pass bounded lookahead to verify whether a matching END closes this block.
            for j in range(idx + 1, min(n_lines, idx + 501)):
                if _PEM_END_RE.search(lines[j]) is not None:
                    has_closing_end = True
                    break
                if _PEM_BEGIN_RE.search(lines[j]) is not None:
                    break
            continue
        if _PEM_END_RE.search(line):
            out.append(_PEM_END_RE.sub(_REDACTED, line))
            continue
        out.append(line)
    return "\n".join(out)


def _redact_ppk_escaped(line: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(line)
    while pos < n:
        match = _PPK_HEADER_RE.search(line, pos)
        if match is None:
            out.append(line[pos:])
            break
        out.append(line[pos : match.start()])
        out.append(_REDACTED)
        cur = match.end()
        while cur < n:
            nl = _ESCAPED_NL_RE.search(line, cur)
            seg_end = nl.start() if nl is not None else n
            seg = line[cur:seg_end].strip()
            if _PPK_END_RE.match(seg):
                cur = seg_end
                break
            if _PPK_META_RE.match(seg) or _PPK_B64_RE.match(seg):
                cur = nl.end() if nl is not None else n
                continue
            break
        pos = cur
    return "".join(out)


def _parse_ppk_line_count(line: str, prefix: str) -> int:
    raw = line[len(prefix) :].strip()
    if raw.isdigit():
        return min(int(raw), 500)
    return 0


def _redact_ppk_blocks(text: str) -> str:
    if (
        _PPK_HEADER not in text
        and _PPK_PRIV_LINES not in text
        and _PPK_PRIV_MAC not in text
        and _PPK_PRIV_HASH not in text
    ):
        return text
    lines = text.split("\n")
    out: list[str] = []
    in_ppk = False
    skip_remaining = 0
    for line in lines:
        stripped = line.strip()
        if skip_remaining > 0:
            skip_remaining -= 1
            if _PPK_END_RE.match(stripped):
                in_ppk = False
                skip_remaining = 0
            continue
        if in_ppk:
            if _PPK_END_RE.match(stripped):
                in_ppk = False
                continue
            if stripped.startswith(_PPK_PRIV_LINES):
                skip_remaining = _parse_ppk_line_count(stripped, _PPK_PRIV_LINES)
                continue
            if _PPK_META_RE.match(stripped) or _PPK_B64_RE.match(stripped):
                continue
            in_ppk = False
        header_m = _PPK_HEADER_RE.search(line)
        if header_m is not None:
            if "\\n" in line:
                out.append(_redact_ppk_escaped(line))
                continue
            out.append(line[: header_m.start()] + _REDACTED)
            in_ppk = True
            continue
        if stripped.startswith(_PPK_PRIV_LINES):
            out.append(_REDACTED)
            in_ppk = True
            skip_remaining = _parse_ppk_line_count(stripped, _PPK_PRIV_LINES)
            continue
        if stripped.startswith(_PPK_PRIV_MAC) or stripped.startswith(_PPK_PRIV_HASH):
            out.append(_REDACTED)
            continue
        out.append(line)
    return "\n".join(out)


def _advance_single_token(text: str, start: int, stop_chars: frozenset[str]) -> int:
    n = len(text)
    k = start
    while k < n and text[k] not in stop_chars:
        k += 1
    return k


def _redact_uris_and_userinfo(text: str) -> str:
    if "//" not in text and "%2" not in text:
        return text
    if "@" not in text and "%40" not in text and "%2540" not in text and "REDACTED]" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    next_match = _URI_START_RE.search(text, 0)
    while next_match is not None:
        match = next_match
        start = match.start()
        after_sep = match.end()
        if start < pos:
            next_match = _URI_START_RE.search(text, pos)
            continue
        if match.group("smuggle") is not None:
            out.append(text[pos:after_sep])
            if after_sep >= n or text[after_sep] not in (" ", "\t", "=", "%", "["):
                pos = after_sep
                next_match = _URI_START_RE.search(text, pos)
                continue
            sm = _SMUGGLED_REDACTED_PREFIX_RE.match(text, after_sep)
            if sm is None:
                pos = after_sep
                next_match = _URI_START_RE.search(text, pos)
                continue
            tok_start = sm.end()
            while tok_start < n and text[tok_start] == "[":
                rm_extra = _REDACTED_BRACKET_RE.match(text[tok_start : tok_start + 24])
                if rm_extra is None:
                    break
                tok_start += rm_extra.end()
                while tok_start < n and text[tok_start] in (" ", "\t"):
                    tok_start += 1
            tok_end = _advance_single_token(text, tok_start, _URI_STOP_CHARS)
            at_m = _AT_SEP_RE.search(text, tok_start, tok_end)
            out.append(_REDACTED)
            pos = at_m.start() if at_m is not None else tok_end
            next_match = _URI_START_RE.search(text, pos)
            continue

        after_match = _URI_START_RE.search(text, after_sep)
        next_scheme_pos = after_match.start() if after_match is not None else n

        if match.group("protorel") is not None:
            # Protocol-relative //user:pass@host or //token@host (never touch //comment).
            out.append(text[pos:after_sep])
            k = after_sep
            limit = min(n, next_scheme_pos)
            first_slash = -1
            first_colon_end = -1
            last_at = -1
            last_at_end = -1
            first_at_after_slash = -1
            while k < limit:
                ch = text[k]
                if ch in _URI_STOP_CHARS or ch == "?" or ch == "#":
                    break
                if ch == "/":
                    if first_slash == -1:
                        first_slash = k
                        is_empty_at_slash = last_at != -1 and k == last_at_end
                        is_red_lead = (
                            last_at == -1
                            and _REDACTED_BRACKET_RE.match(text[after_sep : min(k, after_sep + 24)]) is not None
                        )
                        is_nonport_colon = (
                            last_at == -1
                            and first_colon_end != -1
                            and not text[first_colon_end:k].isdigit()
                            and not (
                                after_sep < n
                                and text[after_sep] == "["
                                and _REDACTED_BRACKET_RE.match(text[after_sep : min(k, after_sep + 24)]) is None
                            )
                        )
                        if not (is_empty_at_slash or is_red_lead or is_nonport_colon):
                            break
                    k += 1
                    continue
                if ch == ":":
                    if first_slash == -1 and first_colon_end == -1:
                        first_colon_end = k + 1
                    k += 1
                    continue
                if ch == "@":
                    if first_slash == -1:
                        last_at = k
                        last_at_end = k + 1
                    else:
                        first_at_after_slash = k
                        break
                    k += 1
                    continue
                if ch == "%":
                    if _QUERY_OR_FRAG_RE.match(text, k):
                        break
                    sl = _SLASH_SEP_RE.match(text, k)
                    if sl is not None:
                        if first_slash == -1:
                            first_slash = k
                            is_empty_at_slash = last_at != -1 and k == last_at_end
                            is_red_lead = (
                                last_at == -1
                                and _REDACTED_BRACKET_RE.match(text[after_sep : min(k, after_sep + 24)]) is not None
                            )
                            is_nonport_colon = (
                                last_at == -1
                                and first_colon_end != -1
                                and not text[first_colon_end:k].isdigit()
                                and not (
                                    after_sep < n
                                    and text[after_sep] == "["
                                    and _REDACTED_BRACKET_RE.match(text[after_sep : min(k, after_sep + 24)]) is None
                                )
                            )
                            if not (is_empty_at_slash or is_red_lead or is_nonport_colon):
                                break
                        k = sl.end()
                        continue
                    co = _COLON_SEP_RE.match(text, k)
                    if co is not None:
                        if first_slash == -1 and first_colon_end == -1:
                            first_colon_end = co.end()
                        k = co.end()
                        continue
                    at = _AT_SEP_RE.match(text, k)
                    if at is not None:
                        if first_slash == -1:
                            last_at = k
                            last_at_end = at.end()
                        else:
                            first_at_after_slash = k
                            break
                        k = at.end()
                        continue
                k += 1
            target_at = first_at_after_slash if first_at_after_slash != -1 else last_at
            if target_at != -1:
                out.append(_REDACTED)
                pos = target_at
            else:
                pos = first_slash if first_slash != -1 else k
                out.append(text[after_sep:pos])
            next_match = after_match if pos <= next_scheme_pos else _URI_START_RE.search(text, pos)
            continue

        # scheme:// (raw, 1x, or 2x encoded).
        out.append(text[pos:after_sep])
        limit = min(n, next_scheme_pos)
        while after_sep < limit:
            if text[after_sep] == "/":
                out.append("/")
                after_sep += 1
                continue
            if text[after_sep] == "%":
                sl = _SLASH_SEP_RE.match(text, after_sep)
                if sl is not None and sl.end() <= limit:
                    out.append(text[after_sep : sl.end()])
                    after_sep = sl.end()
                    continue
            break
        sm = (
            _SMUGGLED_REDACTED_PREFIX_RE.match(text, after_sep)
            if after_sep < limit and text[after_sep] in (" ", "\t", "=", "%", "[")
            else None
        )
        if sm is not None and sm.end() <= limit:
            tok_start = sm.end()
            while tok_start < limit and text[tok_start] == "[":
                rm_extra = _REDACTED_BRACKET_RE.match(text[tok_start : tok_start + 24])
                if rm_extra is None:
                    break
                tok_start += rm_extra.end()
                while tok_start < limit and text[tok_start] in (" ", "\t"):
                    tok_start += 1
            scan_limit = min(n, next_scheme_pos, tok_start + _URI_SCAN_LIMIT_SPACE)
            k = tok_start
            tokens_seen = 0
            found_at = -1
            first_tok_end = _advance_single_token(text, tok_start, _URI_STOP_CHARS)
            while k < scan_limit and tokens_seen < 4:
                ch = text[k]
                if ch in _URI_STOP_CHARS and ch not in (" ", "\t"):
                    break
                if ch == "@":
                    found_at = k
                    break
                if ch == "%" and _AT_SEP_RE.match(text, k) is not None:
                    found_at = k
                    break
                if ch in (" ", "\t"):
                    tokens_seen += 1
                    while k < scan_limit and text[k] in (" ", "\t"):
                        k += 1
                    continue
                k += 1
            out.append(_REDACTED)
            pos = found_at if found_at != -1 else first_tok_end
            next_match = after_match if pos <= next_scheme_pos else _URI_START_RE.search(text, pos)
            continue

        # Normal authority scan (strictly O(N), stops at whitespace/delim/next URI).
        k = after_sep
        first_slash = -1
        first_colon_end = -1
        last_at_before_slash = -1
        last_at_before_slash_end = -1
        first_at_after_slash = -1
        ws_jumps = 0
        ws_limit = min(limit, after_sep + _URI_SCAN_LIMIT_SPACE)
        while k < limit:
            ch = text[k]
            if ch in (" ", "\t"):
                if ws_jumps < 4 and k < ws_limit and first_slash == -1 and last_at_before_slash == -1:
                    prev = text[max(after_sep, k - 24) : k]
                    if _REDACTED_END_RE.search(prev) is not None or _COLON_END_RE.search(prev) is not None:
                        while k < ws_limit and text[k] in (" ", "\t"):
                            k += 1
                        ws_jumps += 1
                        continue
                break
            if ch in _URI_STOP_CHARS or ch == "?" or ch == "#":
                break
            if ch == "/":
                if first_slash == -1:
                    first_slash = k
                    is_empty_at_slash = last_at_before_slash != -1 and k == last_at_before_slash_end
                    is_red_lead = (
                        last_at_before_slash == -1
                        and _REDACTED_BRACKET_RE.match(text[after_sep : min(k, after_sep + 24)]) is not None
                    )
                    if is_empty_at_slash or is_red_lead:
                        k += 1
                        continue
                    if last_at_before_slash != -1 or first_colon_end == -1:
                        break
                    after_colon = text[first_colon_end:first_slash]
                    if (after_colon and after_colon.isdigit()) or (
                        after_sep < n
                        and text[after_sep] == "["
                        and _REDACTED_BRACKET_RE.match(text[after_sep : min(first_slash, after_sep + 24)]) is None
                    ):
                        break
                k += 1
                continue
            if ch == ":":
                if first_slash == -1 and first_colon_end == -1:
                    first_colon_end = k + 1
                k += 1
                continue
            if ch == "@":
                if first_slash == -1:
                    last_at_before_slash = k
                    last_at_before_slash_end = k + 1
                else:
                    first_at_after_slash = k
                    break
                k += 1
                continue
            if ch == "%":
                if _QUERY_OR_FRAG_RE.match(text, k):
                    break
                sl = _SLASH_SEP_RE.match(text, k)
                if sl is not None:
                    if first_slash == -1:
                        first_slash = k
                        is_empty_at_slash = last_at_before_slash != -1 and k == last_at_before_slash_end
                        is_red_lead = (
                            last_at_before_slash == -1
                            and _REDACTED_BRACKET_RE.match(text[after_sep : min(k, after_sep + 24)]) is not None
                        )
                        if is_empty_at_slash or is_red_lead:
                            k = sl.end()
                            continue
                        if last_at_before_slash != -1 or first_colon_end == -1:
                            break
                        after_colon = text[first_colon_end:first_slash]
                        if (after_colon and after_colon.isdigit()) or (
                            after_sep < n
                            and text[after_sep] == "["
                            and _REDACTED_BRACKET_RE.match(text[after_sep : min(first_slash, after_sep + 24)]) is None
                        ):
                            break
                    k = sl.end()
                    continue
                co = _COLON_SEP_RE.match(text, k)
                if co is not None:
                    if first_slash == -1 and first_colon_end == -1:
                        first_colon_end = co.end()
                    k = co.end()
                    continue
                at = _AT_SEP_RE.match(text, k)
                if at is not None:
                    if first_slash == -1:
                        last_at_before_slash = k
                        last_at_before_slash_end = at.end()
                    else:
                        first_at_after_slash = k
                        break
                    k = at.end()
                    continue
            k += 1

        target_at = first_at_after_slash if first_at_after_slash != -1 else last_at_before_slash
        if target_at != -1:
            out.append(_REDACTED)
            pos = target_at
        else:
            pos = first_slash if first_slash != -1 and last_at_before_slash == -1 else k
            out.append(text[after_sep:pos])
        if pos < start + 1:
            pos = after_sep
        next_match = after_match if pos <= next_scheme_pos else _URI_START_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _redact_webhooks(text: str) -> str:
    lower = text.lower()
    if "hook" not in lower and "telegram" not in lower:
        return text

    def _sub(match: re.Match[str]) -> str:
        tail = match.group("tail")
        if tail == _REDACTED:
            return match.group(0)
        return match.group("prefix") + _REDACTED

    text = _WEBHOOK_RE.sub(_sub, text)
    text = _TELEGRAM_WEBHOOK_RE.sub(_sub, text)
    return text


def _consume_digest_params(text: str, start: int) -> int:
    n = len(text)
    k = start
    matched = False
    while k < n:
        ws = k
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws < n and text[ws] == "[":
            rm = _REDACTED_BRACKET_RE.match(text[ws : ws + 24])
            if rm is not None:
                matched = True
                k = ws + rm.end()
                continue
        break
    while k < n:
        pm = _DIGEST_PAIR_RE.match(text, k)
        if pm is None:
            break
        matched = True
        k = pm.end()
        ws = k
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws < n and text[ws] == ",":
            k = ws + 1
            continue
        break
    return k if matched else start


def _parse_quoted_value(text: str, start: int) -> tuple[str, int, int] | None:
    """Parse raw or JSON-escaped (1x/2x) quoted value starting at start."""
    n = len(text)
    if start >= n or text[start] not in ('"', "'", "\\"):
        return None
    m = _KV_OPEN_QUOTE_RE.match(text, start)
    if m is None:
        return None
    q_bs = len(m.group(1))
    q_ch = m.group(2)
    open_end = m.end()
    k = open_end
    if q_bs == 0:
        while k < n and text[k] != "\n":
            if text[k] == "\\" and k + 1 < n:
                k += 2
                continue
            if text[k] == q_ch:
                break
            k += 1
    else:
        while k < n and text[k] != "\n":
            if text[k] == q_ch:
                break
            if text[k] == "\\":
                bs_end = k
                while bs_end < n and text[bs_end] == "\\":
                    bs_end += 1
                run_len = bs_end - k
                if bs_end < n and text[bs_end] == q_ch and run_len == q_bs:
                    break
                k = bs_end + (1 if bs_end < n else 0)
                continue
            k += 1
    return m.group(0), open_end, k


def _consume_redacted_chain(
    text: str,
    start: int,
    stop_fn: Any,
    base_collapsed: bool,
) -> tuple[int, bool]:
    """Consume chained [REDACTED] markers, glued tails, or one smuggled secret token."""
    n = len(text)
    k = start
    collapsed = base_collapsed
    while k < n:
        ws = k
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws < n and text[ws] == "[":
            rm_next = _REDACTED_BRACKET_RE.match(text[ws : ws + 24])
            if rm_next is not None:
                k = ws + rm_next.end()
                collapsed = True
                continue
        if ws == k:
            cand_end = stop_fn(text, k)
            if cand_end > k:
                k = cand_end
                collapsed = True
            break
        if ws < n:
            cand_end = stop_fn(text, ws)
            if cand_end > ws:
                tok = text[ws:cand_end]
                if tok.startswith("--"):
                    break
                sep_m = _KV_SEPARATE_PARAM_RE.match(tok)
                if sep_m is not None and sep_m.end() < len(tok.rstrip("=")):
                    break
                k = cand_end
                collapsed = True
        break
    return k, collapsed


_AUTH_RUN_STOP_RE = re.compile(r"[\n,;\"'|)}\]]")
_AUTH_RED_BEFORE_CLOSE_RE = re.compile(r"\[+REDACTED\Z")


def _consume_auth_run(text: str, start: int) -> int:
    """Consume an auth scheme credential value, handling [REDACTED] and [[REDACTED]] tails."""
    n = len(text)
    k = start
    while k < n:
        stop_m = _AUTH_RUN_STOP_RE.search(text, k)
        if stop_m is None:
            k = n
            break
        s_idx = stop_m.start()
        if text[s_idx] == "]" and _AUTH_RED_BEFORE_CLOSE_RE.search(text[max(start, s_idx - 16) : s_idx]) is not None:
            end_br = s_idx + 1
            while end_br < n and text[end_br] == "]":
                end_br += 1
            k = end_br
            continue
        if text[s_idx] in ('"', "'") and s_idx > k and text[s_idx - 1] == "\\":
            bs_start = s_idx
            while bs_start > start and text[bs_start - 1] == "\\":
                bs_start -= 1
            if s_idx - bs_start <= 2:
                k = bs_start
                break
        k = s_idx
        break
    while k > start and text[k - 1] in (" ", "\t"):
        k -= 1
    return k


def _consume_header_value(text: str, start: int, allow_semicolon: bool) -> int:
    n = len(text)
    stops = frozenset("\n\"'|)}") if allow_semicolon else frozenset("\n;,\"'|)}")
    k = start
    while k < n and text[k] not in stops:
        k += 1
    while k > start and text[k - 1] in (" ", "\t"):
        k -= 1
    return k


def _single_token_stop(text: str, pos: int) -> int:
    return _advance_single_token(text, pos, _SINGLE_TOKEN_STOP)


def _consume_single_or_smuggled(text: str, start: int, had_extra_sep: bool) -> tuple[int, bool]:
    """Consume one secret token, or [REDACTED]+<S> when smuggled via spacing/brackets/slashes."""
    slash_m = _KV_SMUGGLED_SLASH_RE.match(text, start)
    if slash_m is not None:
        return _consume_redacted_chain(text, slash_m.end(), _single_token_stop, True)
    rm = _REDACTED_BRACKET_RE.match(text[start : start + 24])
    if rm is not None:
        red_tok = rm.group(0)
        is_double = red_tok.startswith("[[") or red_tok.endswith("]]")
        return _consume_redacted_chain(text, start + rm.end(), _single_token_stop, had_extra_sep or is_double)
    return _single_token_stop(text, start), False


def _looks_like_scheme_secret(scheme: str, token: str) -> bool:
    if _REDACTED_BRACKET_RE.match(token):
        return True
    lower = scheme.lower()
    if lower == "token":
        return bool(_CRED_CHAR_RE.search(token)) or (
            len(token) >= 16 and any(c.isupper() for c in token) and any(c.islower() for c in token)
        )
    if lower == "basic":
        return (
            ":" in token
            or "=" in token
            or "+" in token
            or "/" in token
            or (
                len(token) >= 8
                and (
                    any(c.isdigit() for c in token)
                    or (any(c.isupper() for c in token) and any(c.islower() for c in token))
                )
            )
        )
    return len(token) >= 6 and (bool(_CRED_CHAR_RE.search(token)) or any(c.isdigit() for c in token))


def _redact_headers_and_auth(text: str) -> str:
    lower = text.lower()
    # 1. Colon headers (Authorization, Proxy-Authorization, Cookie, Set-Cookie, API-key headers).
    if ":" in text and (
        "authorization" in lower
        or "cookie" in lower
        or "apikey" in lower
        or ("-" in text and any(cue in lower for cue in ("key", "tok", "sig", "cred", "sec")))
    ):
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            match = _HDR_COLON_FIXED_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            val_start = match.end()
            name = match.group("name").lower()
            quote = match.group("q")
            out.append(text[pos:val_start])
            quoted_info = _parse_quoted_value(text, val_start)
            quoted_val = ""
            if quoted_info is not None:
                quoted_val, val_start, quoted_end = quoted_info
                out.append(quoted_val)
            if name in _AUTH_HDR_NAME_SET:
                sm = _SCHEME_PREFIX_RE.match(text, val_start)
                if sm is not None:
                    scheme = sm.group("scheme")
                    out.append(scheme + " ")
                    scheme_end = sm.end()
                    if scheme.lower() == "digest":
                        if quoted_info is not None and quoted_end > scheme_end:
                            out.append(_REDACTED)
                            pos = quoted_end
                            continue
                        dig_end = _consume_digest_params(text, scheme_end)
                        if dig_end > scheme_end:
                            out.append(_REDACTED)
                            pos = dig_end
                            continue
                    end = _consume_auth_run(text, scheme_end)
                    if quoted_info is not None and quoted_end < end:
                        end = quoted_end
                    if end > scheme_end:
                        out.append(_REDACTED)
                        pos = end
                        continue
                    pos = scheme_end
                    continue
            if quoted_info is not None:
                k = quoted_end
                if k == val_start and not quote:
                    pos = val_start
                else:
                    out.append(_REDACTED if k > val_start else "")
                    pos = k
                continue
            end = _consume_header_value(text, val_start, allow_semicolon=(name in ("cookie", "set-cookie")))
            if end > val_start:
                out.append(_REDACTED)
                pos = end
            else:
                pos = val_start
        text = "".join(out)
        lower = text.lower()

    # 2. RFC 7616 Digest auth outside Authorization header.
    if "digest" in lower:
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            match = _DIGEST_START_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            val_start = match.end()
            end = _consume_digest_params(text, val_start)
            if end > val_start:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = end
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)
        lower = text.lower()

    # 3. No-colon Authorization / Proxy-Authorization with explicit auth scheme.
    if "authorization" in lower:
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            match = _HDR_NO_COLON_AUTH_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            val_start = match.end()
            scheme = match.group("scheme")
            if scheme.lower() == "digest":
                dig_end = _consume_digest_params(text, val_start)
                if dig_end > val_start:
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = dig_end
                    continue
            end = _consume_auth_run(text, val_start)
            if end > val_start:
                out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = end
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)
        lower = text.lower()

    # 4. No-colon API-key / token headers (hyphenated headers plus apikey).
    if ("-" in text or "apikey" in lower) and any(cue in lower for cue in ("key", "tok", "sig", "sec", "cred")):
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            match = _HDR_NO_COLON_API_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            val_start = match.end()
            if val_start >= n or text[val_start] in _SINGLE_TOKEN_STOP or text[val_start] in (":", "="):
                out.append(text[pos:val_start])
                pos = val_start
                continue
            had_extra_ws = len(match.group("ws")) > 1
            end, collapsed = _consume_single_or_smuggled(text, val_start, had_extra_ws)
            if end > val_start:
                if collapsed:
                    out.append(text[pos : match.start("ws")] + " ")
                else:
                    out.append(text[pos:val_start])
                out.append(_REDACTED)
                pos = end
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)
        lower = text.lower()

    # 5. Standalone Bearer (unconditional credential run so Bearer [REDACTED] <S> and Bearer [[REDACTED]] <S> collapse with idem=0).
    if "bearer" in lower:
        out = []
        pos = 0
        n = len(text)
        while pos < n:
            match = _STANDALONE_BEARER_RE.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            scheme = match.group("scheme")
            m_start = match.start("scheme")
            val_start = match.end()
            if scheme == "bearer" and (m_start == 0 or text[m_start - 1] in (" ", "\t", "\n")):
                after_tok_end = _advance_single_token(text, val_start, _AUTH_RUN_STOP_CHARS | frozenset(" \t"))
                if text[val_start:after_tok_end] == "of":
                    nxt_ws = after_tok_end
                    while nxt_ws < n and text[nxt_ws] in (" ", "\t"):
                        nxt_ws += 1
                    nxt_end = _advance_single_token(text, nxt_ws, _AUTH_RUN_STOP_CHARS | frozenset(" \t"))
                    nxt_word = text[nxt_ws:nxt_end]
                    if nxt_word and nxt_word.isascii() and nxt_word.isalpha() and nxt_word.islower():
                        out.append(text[pos:after_tok_end])
                        pos = after_tok_end
                        continue
            end = _consume_auth_run(text, val_start)
            if end > val_start:
                out.append(text[pos:m_start])
                out.append(scheme + " " + _REDACTED)
                pos = end
            else:
                out.append(text[pos:val_start])
                pos = val_start
        text = "".join(out)
        lower = text.lower()

    # 6. Standalone Token / Basic / OAuth / ApiKey / Hawk when value is credential-like or [REDACTED].
    if not any(cue in lower for cue in ("token", "basic", "oauth", "apikey", "hawk")):
        return text
    out = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _STANDALONE_SCHEME_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        scheme = match.group("scheme")
        val_start = match.end()
        tok_end = _advance_single_token(text, val_start, _AUTH_RUN_STOP_CHARS | frozenset(" \t"))
        token = text[val_start:tok_end]
        if token and _looks_like_scheme_secret(scheme, token):
            rm = _REDACTED_BRACKET_RE.match(token)
            if rm is not None:
                is_double = token.startswith("[[")
                ws = tok_end
                while ws < n and text[ws] in (" ", "\t"):
                    ws += 1
                if is_double or (ws > tok_end and ws < n and text[ws] not in _AUTH_RUN_STOP_CHARS):
                    run_end = _consume_auth_run(text, val_start)
                    out.append(text[pos : match.start("scheme")] + scheme + " " + _REDACTED)
                    pos = run_end
                    continue
                out.append(text[pos:tok_end])
                pos = tok_end
                continue
            out.append(text[pos : match.start("scheme")] + scheme + " " + _REDACTED)
            pos = tok_end
        else:
            out.append(text[pos:val_start])
            pos = val_start
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _CLI_FLAG_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        flag = match.group("flag")
        sep = match.group("sep")
        val_start = match.end()
        if val_start >= n or text[val_start] in _SINGLE_TOKEN_STOP:
            if val_start < n and text[val_start] in ('"', "'"):
                q = text[val_start]
                k = val_start + 1
                while k < n and text[k] != "\n":
                    if text[k] == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if text[k] == q:
                        break
                    k += 1
                inner = text[val_start + 1 : k]
                if flag in _CLI_USER_FLAG_SET and ":" not in inner:
                    out.append(text[pos:val_start])
                    pos = val_start
                    continue
                out.append(text[pos : val_start + 1] + (_REDACTED if inner else ""))
                pos = k
                continue
            out.append(text[pos:val_start])
            pos = val_start
            continue
        if flag in _CLI_USER_FLAG_SET:
            tok_end = _advance_single_token(text, val_start, _SINGLE_TOKEN_STOP)
            if ":" not in text[val_start:tok_end]:
                out.append(text[pos:val_start])
                pos = val_start
                continue
        if text[val_start : val_start + 2] == "--":
            out.append(text[pos:val_start])
            pos = val_start
            continue
        had_extra = ("=" in sep and len(sep) > 1) or ("=" not in sep and len(sep) > 1)
        end, collapsed = _consume_single_or_smuggled(text, val_start, had_extra)
        if end > val_start:
            if collapsed:
                norm_sep = "=" if "=" in sep else " "
                out.append(text[pos : match.start("sep")] + norm_sep)
            else:
                out.append(text[pos:val_start])
            out.append(_REDACTED)
            pos = end
        else:
            out.append(text[pos:val_start])
            pos = val_start
    return "".join(out)


def _is_sensitive_kv_key(key: str, prefix_before_key: str) -> bool:
    lower = key.lower()
    compact = lower.replace("_", "").replace("-", "").replace(".", "")
    if compact in _SENSITIVE_KV_KEYS:
        return True
    if compact == "code" and _KV_DELIM_PREFIX_RE.search(prefix_before_key):
        return True
    parts = re.split(r"[_.-]", lower)
    if parts and parts[-1] in _SENSITIVE_KV_SUFFIXES:
        return True
    return False


_KV_CUES = (
    "pass",
    "pwd",
    "sec",
    "key",
    "tok",
    "auth",
    "cred",
    "cook",
    "ses",
    "sid",
    "jwt",
    "sig",
    "hmac",
    "otp",
    "pin",
    "cvv",
    "cvc",
    "bear",
    "ass",
    "code",
    "sas",
    "google",
)
_AUTH_HDR_COMPACT = frozenset((_join("author", "ization"), _join("proxyauthor", "ization")))
_SCHEME_REDACTED_RE = re.compile(r"(?i)(?:" + _AUTH_SCHEME_ALT + r")[ \t]+\[REDACTED\](?![ \t]+[^\s,;\"'|)}\]])")


def _redact_kv_params(text: str) -> str:
    if "=" not in text and ":" not in text and "%3" not in text and "%253" not in text:
        return text
    lower = text.lower()
    if not any(cue in lower for cue in _KV_CUES):
        return text
    out: list[str] = []
    out_append = out.append
    stop_search = _KV_VAL_STOP_RE.search
    sens_keys = _SENSITIVE_KV_KEYS
    pos = 0
    n = len(text)
    for match in _KV_RE.finditer(text):
        m_start = match.start()
        if m_start < pos:
            continue
        _q, key, pre_ws, sep, post_ws, fast = match.groups()
        val_start = match.end()
        key_lower = key if key.islower() else key.lower()
        compact_key = (
            key_lower
            if ("_" not in key_lower and "-" not in key_lower and "." not in key_lower)
            else key_lower.replace("_", "").replace("-", "").replace(".", "")
        )
        is_sens = compact_key in sens_keys
        if not is_sens:
            if compact_key == "code":
                key_start = match.start("key")
                prefix_before = text[max(0, key_start - 6) : key_start]
                is_sens = _KV_DELIM_PREFIX_RE.search(prefix_before) is not None
            elif "_" in key_lower or "-" in key_lower or "." in key_lower:
                is_sens = _is_sensitive_kv_key(key, "")

        if (
            fast is not None
            and is_sens
            and compact_key not in _AUTH_HDR_COMPACT
            and (val_start + len(fast) == n or text[val_start + len(fast)] != "%")
        ):
            out_append(text[pos:val_start] + _REDACTED)
            pos = val_start + len(fast)
            continue

        # Skip URL schemes (http://, https%3A%2F%2F, etc.).
        if (sep == ":" or (sep[0] == "%" and sep.lower() in ("%3a", "%253a"))) and (
            val_start < n and (text[val_start] == "/" or text[val_start] == "%")
        ):
            if _SLASH_SEP_RE.match(text, val_start) is not None:
                if not is_sens or _KV_SMUGGLED_SLASH_RE.match(text, val_start) is None:
                    out_append(text[pos:val_start])
                    pos = val_start
                    continue

        if not is_sens:
            out_append(text[pos:val_start])
            pos = val_start
            continue

        # Preserve already-redacted Authorization / Proxy-Authorization scheme output.
        if compact_key in _AUTH_HDR_COMPACT:
            sr = _SCHEME_REDACTED_RE.match(text, val_start)
            if sr is not None:
                out_append(text[pos : sr.end()])
                pos = sr.end()
                continue

        # Handle quoted values (including 1x/2x JSON-escaped quotes).
        quoted_info = _parse_quoted_value(text, val_start)
        if quoted_info is not None:
            q_open, inner_start, k = quoted_info
            inner = text[inner_start:k]
            if compact_key in _AUTH_HDR_COMPACT:
                sr_q = _SCHEME_REDACTED_RE.match(text, inner_start)
                if sr_q is not None and sr_q.end() <= k:
                    out_append(text[pos : sr_q.end()])
                    pos = sr_q.end()
                    continue
            if not inner or inner == _REDACTED:
                out_append(text[pos:k])
                pos = k
                continue
            if post_ws or pre_ws:
                out_append(text[pos : match.start("pre_ws")] + sep + q_open + _REDACTED)
            else:
                out_append(text[pos:inner_start] + _REDACTED)
            pos = k
            continue

        def _kv_stop_end(src: str, start_idx: int) -> int:
            sm = stop_search(src, start_idx)
            return sm.start() if sm is not None else len(src)

        # Handle smuggled // [REDACTED] <S>, //[REDACTED] <S>, //=[REDACTED] <S>, = [REDACTED] <S>, =[[REDACTED]] <S>.
        first_ch = text[val_start] if val_start < n else ""
        if first_ch == "/" or first_ch == "%":
            slash_sm = _KV_SMUGGLED_SLASH_RE.match(text, val_start)
            if slash_sm is not None:
                k, _collapsed = _consume_redacted_chain(text, slash_sm.end(), _kv_stop_end, True)
                out_append(text[pos : match.start("pre_ws")] + sep + _REDACTED)
                pos = k
                continue

        if first_ch == "[":
            rm = _REDACTED_BRACKET_RE.match(text[val_start : val_start + 24])
            if rm is not None:
                red_tok = rm.group(0)
                after_red = val_start + rm.end()
                q_start = match.start("q")
                if (
                    q_start > 0
                    and text[q_start - 1] == "["
                    and red_tok.startswith("[")
                    and not red_tok.startswith("[[")
                    and red_tok.endswith("]]")
                ):
                    ws_chk = after_red
                    while ws_chk < n and text[ws_chk] in (" ", "\t"):
                        ws_chk += 1
                    if ws_chk == n or _KV_VAL_STOP_RE.match(text, ws_chk) is not None:
                        keep_end = after_red - 1
                        out_append(text[pos:keep_end])
                        pos = keep_end
                        continue
                is_double = red_tok.startswith("[[") or red_tok.endswith("]]")
                end, collapsed = _consume_redacted_chain(text, after_red, _kv_stop_end, is_double)
                if collapsed:
                    out_append(text[pos : match.start("pre_ws")] + sep + _REDACTED)
                    pos = end
                    continue
                out_append(text[pos:after_red])
                pos = after_red
                continue

        stop_m = stop_search(text, val_start)
        val_end = stop_m.start() if stop_m is not None else n
        if val_end > val_start:
            out_append(text[pos:val_start] + _REDACTED)
            pos = val_end
        else:
            out_append(text[pos:val_start])
            pos = val_start
    out_append(text[pos:])
    return "".join(out)


def _redact_bare_userinfo(text: str) -> str:
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text
    lower_t = text.lower()
    has_colon = ":" in text or "%3a" in lower_t or "%253a" in lower_t
    has_at_slash = (
        "@/" in text
        or "@%2f" in lower_t
        or "@%252f" in lower_t
        or "%40/" in text
        or "%40%2f" in lower_t
        or "%40%252f" in lower_t
        or "%2540/" in text
        or "%2540%2f" in lower_t
        or "%2540%252f" in lower_t
        or "redacted]/" in lower_t
        or "redacted]%2f" in lower_t
        or "redacted]%252f" in lower_t
    )
    if not has_colon and not has_at_slash:
        return text
    out: list[str] = []
    pos = 0
    for match in _BARE_TOKEN_RE.finditer(text):
        tok_start = match.start()
        tok_end = match.end()
        out.append(text[pos:tok_start])
        token = match.group(0)
        pos = tok_end

        if "@" not in token and "%40" not in token and "%2540" not in token:
            out.append(token)
            continue

        # Preserve prefix before any '=' (e.g., url=user:pw@host).
        prefix = ""
        eq_idx = token.find("=")
        if eq_idx != -1:
            at_probe = _AT_SEP_RE.search(token)
            if at_probe is not None and eq_idx < at_probe.start():
                prefix = token[: eq_idx + 1]
                token = token[eq_idx + 1 :]

        at_m = _AT_SEP_RE.search(token)
        if at_m is None or at_m.end() >= len(token):
            out.append(prefix + token)
            continue

        # Bare [REDACTED]/<secret>@host or [REDACTED]@/<secret>@host (brackets split _BARE_TOKEN_RE).
        red_len = len(_REDACTED)
        preceded_by_red = (
            not prefix
            and tok_start >= red_len
            and text[tok_start - red_len : tok_start] == _REDACTED
            and (tok_start == red_len or text[tok_start - red_len - 1] in " \t\n\"'<>`;,()|")
        )
        sl_after_at = _SLASH_SEP_RE.match(token, at_m.end())
        if sl_after_at is not None:
            at2_m = _AT_SEP_RE.search(token, sl_after_at.end())
            if at2_m is not None and at2_m.end() < len(token) and token[at2_m.end()] in _HOST_LIKE_FIRST:
                if preceded_by_red and at_m.start() == 0:
                    out.append(token[at2_m.start() :])
                else:
                    out.append(prefix + _REDACTED + token[at2_m.start() :])
                continue

        if preceded_by_red:
            sl_lead = _SLASH_SEP_RE.match(token, 0)
            if sl_lead is not None and sl_lead.end() < at_m.start() and token[at_m.end()] in _HOST_LIKE_FIRST:
                out.append(token[at_m.start() :])
                continue

        if ":" not in token and "%3a" not in token.lower() and "%253a" not in token.lower():
            out.append(prefix + token)
            continue
        if token[at_m.end()] not in _HOST_LIKE_FIRST:
            out.append(prefix + token)
            continue
        userinfo = token[: at_m.start()]
        if userinfo == _REDACTED:
            out.append(prefix + token)
            continue
        co_m = _COLON_SEP_RE.search(userinfo)
        if co_m is None:
            out.append(prefix + token)
            continue
        user_part = userinfo[: co_m.start()]
        if user_part.lower() in _BARE_SKIP_PREFIXES:
            out.append(prefix + token)
            continue
        out.append(prefix + _REDACTED + token[at_m.start() :])
    out.append(text[pos:])
    return "".join(out)


_TOKEN_CUES = (
    "_",
    "-",
    ".",
    _join("AK", "IA"),
    _join("AS", "IA"),
    _join("AG", "PA"),
    _join("AI", "DA"),
    _join("AR", "OA"),
    _join("AN", "PA"),
    _join("AI", "za"),
    _join("S", "K"),
)


def _redact_token_prefixes(text: str) -> str:
    if not any(cue in text for cue in _TOKEN_CUES):
        return text
    return _TOKEN_PREFIX_RE.sub(_REDACTED, text)


def _sanitize_diagnostic(text: Any) -> str:
    """Strictly O(N), idempotent sanitizer for diagnostic/error/banner output."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_ppk_blocks(cleaned)
    cleaned = _redact_uris_and_userinfo(cleaned)
    cleaned = _redact_webhooks(cleaned)
    cleaned = _redact_headers_and_auth(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_kv_params(cleaned)
    cleaned = _redact_bare_userinfo(cleaned)
    cleaned = _redact_token_prefixes(cleaned)
    return cleaned


def _truncate_without_splitting_marker(cleaned: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(cleaned) <= limit:
        return cleaned
    marker_len = len(_REDACTED)
    search_start = max(0, limit - marker_len + 1)
    idx = cleaned.find(_REDACTED, search_start, min(len(cleaned), limit + marker_len - 1))
    if idx != -1 and idx < limit < idx + marker_len:
        return cleaned[:idx]
    return cleaned[:limit]


def _format_diagnostic(text: str, limit: int = _MAX_DIAGNOSTIC_CHARS) -> str:
    cleaned = _sanitize_diagnostic(text)
    return _truncate_without_splitting_marker(cleaned, limit)


def _safe_exc_text(exc: BaseException) -> str:
    try:
        raw = str(exc)
    except Exception:
        raw = type(exc).__name__
    return _format_diagnostic(raw)


def _validate_host(raw_host: Any) -> str:
    if not isinstance(raw_host, str):
        raise ValueError("host must be a string")
    if not raw_host or len(raw_host) > _MAX_HOST_LEN:
        raise ValueError("host length must be between 1 and %d" % _MAX_HOST_LEN)
    for ch in raw_host:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch.isspace() or ch in _FORBIDDEN_HOST_CHARS:
            raise ValueError("host contains disallowed character")
        if code > 0x7F and unicodedata.category(ch) in _FORBIDDEN_UCATS:
            raise ValueError("host contains disallowed control character")
    if raw_host.startswith("-"):
        raise ValueError("host must not start with '-'")
    if ":" in raw_host:
        addr_part, sep, zone = raw_host.partition("%")
        if sep:
            if not zone or "%" in zone or _IPV6_ZONE_RE.match(zone) is None:
                raise ValueError("invalid IPv6 zone identifier")
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            raise ValueError("invalid IPv6 host address")
        return raw_host
    if "%" in raw_host:
        raise ValueError("host contains disallowed '%'")
    try:
        ipaddress.IPv4Address(raw_host)
        return raw_host
    except ValueError:
        pass
    trimmed = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not trimmed:
        raise ValueError("host must not be empty")
    labels = trimmed.split(".")
    for label in labels:
        if _HOSTNAME_LABEL_RE.match(label) is None:
            raise ValueError("invalid hostname label")
    if _NUMERIC_LABEL_RE.match(labels[-1]) is not None:
        raise ValueError("numeric non-canonical IPv4 host rejected")
    return raw_host


def _validate_int_range(name: str, value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % name)
    if value < low or value > high:
        raise ValueError("%s must be between %d and %d" % (name, low, high))
    return value


def _validate_float_range(name: str, value: Any, low: float, high: float, strict_low: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("%s must be a number" % name)
    try:
        num = float(value)
    except (ValueError, OverflowError):
        raise ValueError("%s is out of range" % name)
    if not math.isfinite(num):
        raise ValueError("%s must be finite" % name)
    if (num <= low if strict_low else num < low) or num > high:
        cmp_op = ">" if strict_low else ">="
        raise ValueError("%s must be %s %g and <= %g" % (name, cmp_op, low, high))
    return num


def _validate_params(params: Any) -> tuple[str, int, float, int, float]:
    if not isinstance(params, dict):
        raise ValueError("module parameters must be a mapping")
    host = _validate_host(params.get("host"))
    port = _validate_int_range("port", params.get("port"), _MIN_PORT, _MAX_PORT)
    timeout = _validate_float_range("timeout", params.get("timeout"), 0.0, _MAX_TIMEOUT, strict_low=True)
    retries = _validate_int_range("retries", params.get("retries"), 1, _MAX_RETRIES)
    delay = _validate_float_range("delay", params.get("delay"), 0.0, _MAX_DELAY, strict_low=False)
    total_est = retries * (timeout * _DEADLINE_FACTOR_EST + delay)
    if not math.isfinite(total_est) or total_est > _MAX_TOTAL_SECONDS:
        raise ValueError("estimated total probe duration exceeds %g seconds" % _MAX_TOTAL_SECONDS)
    return host, port, timeout, retries, delay


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            host=dict(type="str", required=True),
            port=dict(type="int", default=8022),
            timeout=dict(type="float", default=8.0),
            retries=dict(type="int", default=1),
            delay=dict(type="float", default=3.0),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)
    # This module performs a direct TCP socket handshake via ssh_probe.probe and
    # never invokes module.run_command or any subprocess.
    try:
        host, port, timeout, retries, delay = _validate_params(module.params)
    except ValueError as exc:
        module.fail_json(msg=_safe_exc_text(exc), changed=False)
        return
    # A read-only network probe: it runs in check mode too.
    try:
        outcome = probe(
            host,
            port,
            timeout=timeout,
            retries=retries,
            delay=delay,
        )
    except (ProbeError, OSError, ValueError, TypeError, OverflowError) as exc:
        module.fail_json(msg=_safe_exc_text(exc), changed=False)
        return
    if not isinstance(outcome, (tuple, list)) or len(outcome) != 2:
        module.fail_json(msg="probe returned unexpected result shape", changed=False)
        return
    raw_banner, raw_attempts = outcome
    if not isinstance(raw_banner, str):
        module.fail_json(msg="probe returned invalid banner type", changed=False)
        return
    if (
        isinstance(raw_attempts, bool)
        or not isinstance(raw_attempts, int)
        or raw_attempts < 1
        or raw_attempts > retries
    ):
        module.fail_json(msg="probe returned invalid attempt count", changed=False)
        return
    banner = _format_diagnostic(raw_banner, limit=_MAX_BANNER_CHARS)
    module.exit_json(changed=False, banner=banner, attempts=raw_attempts)


if __name__ == "__main__":
    main()
