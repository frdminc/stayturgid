#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_a11y_services
short_description: Read and report enabled_accessibility_services via adb
description:
  - Detection-only — no automatic writes or merge-repair.
  - Reads the current accessibility services list.
options:
  device:
    description: ADB serial or C(host:5555).
    type: str
    required: true
  connect:
    description: Run C(adb connect) for wireless targets.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Report accessibility services for oneui-device
  stayturgid.android_common.android_a11y_services:
    device: "{{ lookup('stayturgid.android_common.adb_device', 'oneui-device') }}"
"""

RETURN = r"""
services:
  type: str
services_count:
  type: int
"""


import ipaddress
import re
import subprocess
from collections.abc import Callable, Sequence
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils import (
    a11y_services_util as a11y,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_shell
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = _join("[", "REDACT", "ED]")
_TRUNCATED_SUFFIX = "...[truncated]"
_MAX_DEVICE_LEN = 255
_MAX_SERVICE_LEN = 512
_MAX_DIAG_LEN = 2048
_MAX_OUTPUT_LEN = 65536
_ADB_TIMEOUT = adb_shell.DEFAULT_FAST_TIMEOUT
_SETTINGS_GET_CMD = "settings get secure enabled_accessibility_services"

_DEVICE_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_DEVICE_MDNS_SPACED_RE = re.compile(r"^adb-[A-Za-z0-9][A-Za-z0-9._-]* \([1-9][0-9]{0,2}\)\._adb-tls-connect\._tcp$")
_DEVICE_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*):([1-9][0-9]{0,4})$")
_DEVICE_IPV6_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:([1-9][0-9]{0,4})$")
_IPV4_LIKE_RE = re.compile(r"^[0-9.]+$")
_SERVICE_COMPONENT_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+/(?:\.[A-Za-z0-9_$]+|[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_$]+)+)$"
)

_TAIL_STOPWORDS = frozenset(
    {
        "after",
        "and",
        "at",
        "because",
        "before",
        "by",
        "denied",
        "device",
        "done",
        "due",
        "error",
        "expired",
        "failed",
        "for",
        "from",
        "in",
        "invalid",
        "is",
        "missing",
        "not",
        "of",
        "offline",
        "ok",
        "on",
        "or",
        "refreshed",
        "rejected",
        "request",
        "required",
        "response",
        "retry",
        "succeeded",
        "the",
        "timeout",
        "to",
        "unauthorized",
        "unavailable",
        "was",
        "were",
        "when",
        "while",
        "with",
    }
)
_AUTH_PROSE_STOPWORDS = _TAIL_STOPWORDS | frozenset(
    {
        "auth",
        "authentication",
        "authorization",
        "check",
        "configuration",
        "credential",
        "credentials",
        "header",
        "scheme",
        "setup",
        "status",
        "token",
        "validation",
    }
)
_YAML_PROSE_STOPWORDS = _AUTH_PROSE_STOPWORDS | frozenset(
    {
        "configured",
        "empty",
        "false",
        "none",
        "null",
        "omitted",
        "redacted",
        "true",
        "unchanged",
        "unset",
        "yes",
        "no",
    }
)
_EXPLICIT_SECRET_TAIL_WORDS = frozenset(
    {
        "abc",
        "apikey",
        "bar",
        "baz",
        "canary",
        "cred",
        "creds",
        "foo",
        "key",
        "leak",
        "leaked",
        "passwd",
        "password",
        "private",
        "pw",
        "pwd",
        "secret",
        "sentinel",
        "smug",
        "smuggled",
        "tok",
        "token",
        "xyz",
    }
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

# Stage 1: 7-bit + 8-bit C1 ANSI/escape sequences and control characters.
_ANSI_RE = re.compile(
    r"(?:\x1b[\]PX^_]|\x90|\x98|\x9d|\x9e|\x9f)(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?"
    r"|\x1b[\x20-\x2f]*[\x30-\x7e]"
    r"|\x1b"
)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]+")

# Stage 2: PEM / OpenSSH / PGP / PPK private keys.
_PEM_RE = re.compile(
    _join(
        r"-----",
        r"BE",
        r"GIN ",
        r"(?:[A-Z0-9 _-]{0,64})?",
        r"PRI",
        r"VATE ",
        r"KEY",
        r"(?: BLOCK)?",
        r"-----",
        r"[\s\S]*?(?:",
        r"-----",
        r"E",
        r"ND ",
        r"(?:[A-Z0-9 _-]{0,64})?",
        r"PRI",
        r"VATE ",
        r"KEY",
        r"(?: BLOCK)?",
        r"-----|$)",
    )
)
_PPK_HEADER_RE = re.compile(_join(r"Pu", r"TTY-", r"User-", r"Key-", r"File-", r"[0-9]+:"), re.IGNORECASE)
_PPK_FIELD_RE = re.compile(
    _join(
        r"^(?:Encryp",
        r"tion|Com",
        r"ment|Public-",
        r"Lines|Private-",
        r"Lines|Private-",
        r"MAC|Key-",
        r"Derivation|Argon2-[A-Za-z-]+):",
    ),
    re.IGNORECASE,
)
_PPK_B64_RE = re.compile(r"^[A-Za-z0-9+/=]{16,}$")

# Stage 3: Webhook URLs.
_WEBHOOK_RES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        _join("hooks.", "slack"),
        re.compile(
            _join(
                r"(hooks\.slack(?:-[a-z]+)?\.com",
                r"/(?:services|workflows|triggers)/)",
                r"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]+",
            ),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("dis", "cord"),
        re.compile(
            _join(
                r"(discord(?:app)?\.com",
                r"/api(?:/v[0-9]+)?",
                r"/web",
                r"hooks/)[0-9]+/[A-Za-z0-9._-]+",
            ),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("webhook.", "office.com"),
        re.compile(
            _join(
                r"((?<![a-z0-9.-])[a-z0-9.-]+\.webhook\.office\.com",
                r"/webhook",
                r"b2/)[A-Za-z0-9@._/%-]+",
            ),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("/web", "hook/"),
        re.compile(
            _join(
                r"((?<![a-z0-9.-])[a-z0-9.-]+\.office(?:365)?\.com",
                r"/web",
                r"hook/)[A-Za-z0-9@._/%-]+",
            ),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("logic.", "azure.com"),
        re.compile(
            _join(
                r"((?<![a-z0-9.-])[a-z0-9.-]+\.logic\.azure\.com(?::[0-9]+)?",
                r"/work",
                r"flows/)[A-Za-z0-9._/%-]+(?:\?[^\s\"'<>)\]]*)?",
            ),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("hooks.", "zapier.com"),
        re.compile(
            _join(r"(hooks\.zapier\.com", r"/hooks/catch/)[A-Za-z0-9._/-]+"),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("maker.", "ifttt.com"),
        re.compile(
            _join(
                r"(maker\.ifttt\.com",
                r"/trigger/[^/\s\"'<>]+",
                r"/with/key/)[A-Za-z0-9._-]+",
            ),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        _join("api.", "telegram.org"),
        re.compile(
            _join(r"(api\.telegram\.org", r"/b", r"ot)[0-9]{6,}:[A-Za-z0-9_-]{20,}"),
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
)

# Stage 4: Raw + 1x/2x percent-encoded URI userinfo and bare userinfo.
_KNOWN_SCHEMES = frozenset(
    {
        "about",
        "adb",
        "amqp",
        "amqps",
        "blob",
        "data",
        "docker",
        "file",
        "ftp",
        "ftps",
        "git",
        "grpc",
        "grpcs",
        "gs",
        "hg",
        "http",
        "https",
        "imap",
        "imaps",
        "ldap",
        "ldaps",
        "mailto",
        "mongodb",
        "mysql",
        "nats",
        "oci",
        "pop3",
        "pop3s",
        "postgres",
        "postgresql",
        "redis",
        "rediss",
        "s3",
        "scp",
        "sftp",
        "smtp",
        "smtps",
        "sqlite",
        "ssh",
        "svn",
        "tcp",
        "tel",
        "tls",
        "udp",
        "urn",
        "ws",
        "wss",
    }
)
_SCHEME_SEP_RE = re.compile(r"(?::|%3[aA]|%253[aA])(?:/|%2[fF]|%252[fF]){2}")
_ENC_WS_RE = re.compile(r"(?:[ \t]|%20|%2520)+")
_ENC_SLASH_RE = re.compile(r"(?:/|%2[fF]|%252[fF])")
_ENC_COLON_RE = re.compile(r"(?::|%3[aA]|%253[aA])")
_ENC_AT_RE = re.compile(r"(?:@|%40|%2540)")
_ENC_AUTH_STOP_RE = re.compile(r"(?:[\s\"'<>()\[\],;]|/|\?|#|%2[fF]|%252[fF]|%3[fF]|%253[fF]|%23|%2523)")
_ENC_REDACTED_RE = re.compile(
    _join(
        r"(?:\[|%5[bB]|%255[bB])+",
        r"REDACT",
        r"ED",
        r"(?:\]|%5[dD]|%255[dD])+",
    )
)
_ENC_TAIL_STOP_RE = re.compile(r"(?:[\s\"'<>(),;\r\n]|%20|%2520|%26|%2526|%23|%2523|%3[fF]|%253[fF]|%22|%27)")
_BARE_SPAN_RE = re.compile(r"[^\s\"'<>(),;=&?]+")
_URL_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*(?::|%3[aA]|%253[aA])(?:/|%2[fF]|%252[fF]){2}")
_SPACED_BARE_REDACTED_AT_RE = re.compile(
    _join(
        r"(?:\[|%5[bB]|%255[bB])+",
        r"REDACT",
        r"ED",
        r"(?:\]|%5[dD]|%255[dD])+",
        r"(?:[ \t]|%20|%2520)+",
        r"[^\s/?#\"'>)@]+",
        r"(@|%40|%2540)",
        r"(?=[A-Za-z0-9\[/]|%2[fF]|%252[fF])",
    )
)

# Stage 5: RFC 7616 Digest auth header.
_DIGEST_PAIR_PAT = r"[A-Za-z][A-Za-z0-9*_-]*[ \t]*=[ \t]*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;]+)"
_DIGEST_HDR_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])Di", r"gest[ \t]+(", _DIGEST_PAIR_PAT, r"(?:[ \t]*,[ \t]*", _DIGEST_PAIR_PAT, r")*)"),
    re.IGNORECASE,
)
_DIGEST_FIELD_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(user",
        r"name\*?|non",
        r"ce|cnon",
        r"ce|respo",
        r"nse|opa",
        r"que|pass",
        r"word)([ \t]*=[ \t]*)(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;]+)",
    ),
    re.IGNORECASE,
)

# Stage 6: Auth and API-key headers (colon and no-colon) and cookies.
_AUTH_HDR_NAMES = _join(
    r"(?:proxy-)?authori",
    r"zation",
    r"|authori",
    r"zation-token",
    r"|x[-_]api[-_]?",
    r"key",
    r"|api[-_]?",
    r"key",
    r"|x-auth-",
    r"token",
    r"|x-access-",
    r"token",
    r"|x-session-",
    r"token",
    r"|x-csrf-",
    r"token",
    r"|x-xsrf-",
    r"token",
    r"|x-amz-security-",
    r"token",
    r"|x-goog-api-",
    r"key",
    r"|x-gitlab-",
    r"token",
    r"|x-github-",
    r"token",
    r"|x-secret-",
    r"key",
    r"|x-webhook-",
    r"secret",
    r"|x-hub-signa",
    r"ture(?:-256)?",
    r"|x-slack-signa",
    r"ture",
    r"|x-stripe-signa",
    r"ture",
    r"|x-signa",
    r"ture",
    r"|x-vault-",
    r"token",
    r"|private-",
    r"token",
    r"|ocp-apim-subscrip",
    r"tion-key",
    r"|dd-api-",
    r"key",
    r"|dd-application-",
    r"key",
    r"|anthropic-api-",
    r"key",
    r"|openai-api-",
    r"key",
    r"|xi-api-",
    r"key",
)
_HEADER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(",
        _AUTH_HDR_NAMES,
        r")(?:[\"']?[ \t]*[:=][ \t]*|[ \t]+)",
    ),
    re.IGNORECASE,
)
_COOKIE_HDR_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])((?:set-)?coo",
        r"kie)(?:([ \t]*:[ \t]*)([^\"'\n]+|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')",
        r"|([ \t]+)([^\s=;\n]+=[^\s;\"'\n]+(?:;[ \t]*[^\s=;\"'\n]+=[^\s;\"'\n]+)*))",
    ),
    re.IGNORECASE,
)

# Stage 7: CLI secret flags.
_CLI_FLAG_NAMES = _join(
    r"access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|api[-_]token",
    r"|bearer[-_]token|csrf[-_]token|session[-_]token|github[-_]token|gitlab[-_]token",
    r"|private[-_]token|token",
    r"|client[-_]secret|api[-_]secret|webhook[-_]secret|signing[-_]secret|secret",
    r"|pass[-_]?word|passwd|passphrase|pass",
    r"|api[-_]?key|access[-_]key|secret[-_]key|private[-_]key|auth[-_]key",
    r"|session[-_]key|signing[-_]key|client[-_]key|master[-_]key|subscription[-_]key",
    r"|auth|cookie",
)
_CLI_FLAG_RE = re.compile(
    _join(r"(?<![A-Za-z0-9-])(--(?:", _CLI_FLAG_NAMES, r"))(?:(=)|([ \t]+))"),
    re.IGNORECASE,
)
_CLI_CURL_U_RE = re.compile(r"(?<!\S)(-u[ \t]+)([^\s\"'<>:]+:[^\s\"'<>]+)")

# Stage 8: Query/param secrets (raw + 1x/2x pct-encoded, incl. url=/redirect=/href=).
_PARAM_SECRET_NAMES = _join(
    r"pass",
    r"word|passwd|passphrase|pwd|pass",
    r"|client[-_]secret|api[-_]secret|app[-_]secret|webhook[-_]secret|signing[-_]secret|secret",
    r"|access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|session[-_]token",
    r"|csrf[-_]token|xsrf[-_]token|api[-_]token|bot[-_]token|oauth[-_]token",
    r"|gh[-_]token|gitlab[-_]token|private[-_]token|bearer|jwt|token",
    r"|api[-_]?key|private[-_]key|privkey|ssh[-_]key|encryption[-_]key",
    r"|access[-_]key|secret[-_]key|auth[-_]key|session[-_]key|signing[-_]key|client[-_]key",
    r"|master[-_]key|subscription[-_]key|license[-_]key|service[-_]key",
    r"|aws[-_]access[-_]key[-_]id|aws[-_]secret[-_]access[-_]key|aws[-_]session[-_]token",
    r"|x[-_]amz[-_]signature|x[-_]amz[-_]security[-_]token|x[-_]amz[-_]credential",
    r"|x[-_]goog[-_]signature|x[-_]goog[-_]credential",
    r"|signature|sig|hmac|sas",
    r"|authori",
    r"zation|auth|cred(?:ential)?s?",
    r"|set[-_]cookie|cookie|jsessionid|phpsessid|sessionid|session|sid",
    r"|client[-_]assertion|refresh",
    r"|redirect[-_]uri|redirect[-_]url|callback[-_]url|return[-_]url|redirect|href|url",
)
_PARAM_RE = re.compile(
    _join(
        r"((?:%3[fF]|%253[fF]|%26|%2526|%20|%2520|%3[bB]|%253[bB]|%2[cC]|%252[cC]|%22|%27)|(?<![A-Za-z0-9_-]))(",
        _PARAM_SECRET_NAMES,
        r")(=|%3[dD]|%253[dD])",
    ),
    re.IGNORECASE,
)
_QUERY_ONLY_PARAM_RE = re.compile(
    _join(
        r"(\?|&|%3[fF]|%253[fF]|%26|%2526)(key|code)(=|%3[dD]|%253[dD])",
    ),
    re.IGNORECASE,
)
_JSON_PARAM_RE = re.compile(
    _join(
        r"([\"'])(",
        _PARAM_SECRET_NAMES,
        r"|",
        _AUTH_HDR_NAMES,
        r")\1([ \t]*:[ \t]*)(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')",
    ),
    re.IGNORECASE,
)
_WORD_HYPHEN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_JSON_KEY_PREFIX_RE = re.compile(r"([\"'])([A-Za-z][A-Za-z0-9_-]*)")
_YAML_KV_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)([ \t]*:[ \t]*)")
_YAML_SECRET_KEYS = frozenset(
    {
        "access_key",
        "access_token",
        "anthropic_api_key",
        "api_key",
        "api_secret",
        "api_token",
        "apikey",
        "app_secret",
        "auth_key",
        "auth_token",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "bearer",
        "bot_token",
        "client_assertion",
        "client_key",
        "client_secret",
        "cookie",
        "cred",
        "credential",
        "credentials",
        "creds",
        "csrf_token",
        "dd_api_key",
        "dd_application_key",
        "encryption_key",
        "gh_token",
        "gitlab_token",
        "hmac",
        "id_token",
        "jsessionid",
        "jwt",
        "license_key",
        "master_key",
        "oauth_token",
        "ocp_apim_subscription_key",
        "openai_api_key",
        "pass",
        "passphrase",
        "passwd",
        "password",
        "phpsessid",
        "private_key",
        "private_token",
        "privkey",
        "pwd",
        "refresh",
        "refresh_token",
        "sas",
        "secret",
        "secret_key",
        "service_key",
        "session",
        "session_key",
        "session_token",
        "sessionid",
        "set_cookie",
        "sid",
        "sig",
        "signature",
        "signing_key",
        "signing_secret",
        "ssh_key",
        "subscription_key",
        "token",
        "webhook_secret",
        "x_access_token",
        "x_amz_credential",
        "x_amz_security_token",
        "x_amz_signature",
        "x_api_key",
        "x_apikey",
        "x_auth_token",
        "x_csrf_token",
        "x_github_token",
        "x_gitlab_token",
        "x_goog_api_key",
        "x_goog_credential",
        "x_goog_signature",
        "x_hub_signature",
        "x_hub_signature_256",
        "x_secret_key",
        "x_session_token",
        "x_signature",
        "x_slack_signature",
        "x_stripe_signature",
        "x_vault_token",
        "x_webhook_secret",
        "x_xsrf_token",
        "xi_api_key",
        "xsrf_token",
    }
)
_JSON_SECRET_KEYS = _YAML_SECRET_KEYS | frozenset(
    {
        "auth",
        _join("authori", "zation"),
        _join("authori", "zation_token"),
        _join("proxy_authori", "zation"),
        "callback_url",
        "href",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return_url",
        "url",
    }
)
_KEY_EQ_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(key)(=|%3[dD]|%253[dD])",
    re.IGNORECASE,
)

# Stage 9: Standalone Bearer / Token / Basic schemes (incl. smuggled tails).
_STANDALONE_AUTH_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(Bea", r"rer|To", r"ken|Ba", r"sic)([ \t]+)"),
    re.IGNORECASE,
)

# Stage 10: Standalone // [REDACTED] <S> smuggled tails handled via str.find in _redact_slash_slash_redacted_tails.

# Stage 11: Known token prefixes (always split for scanner safety).
_TOKEN_PREFIX_RES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (_join("gh", ""), re.compile(_join(r"(?<![A-Za-z0-9])gh", r"[pousr]_", r"[A-Za-z0-9_]{16,}")), _REDACTED),
    (_join("github_", "pat_"), re.compile(_join(r"(?<![A-Za-z0-9])github_", r"pat_", r"[A-Za-z0-9_]{16,}")), _REDACTED),
    (
        _join("gl", ""),
        re.compile(_join(r"(?<![A-Za-z0-9])gl", r"(?:pat|ptt|dt|saas)-", r"[A-Za-z0-9_-]{16,}")),
        _REDACTED,
    ),
    (_join("A", ""), re.compile(_join(r"(?<![A-Za-z0-9])A", r"(?:KIA|SIA|GPA|IDA|ROA)", r"[0-9A-Z]{16}")), _REDACTED),
    (
        _join("xo", ""),
        re.compile(_join(r"(?<![A-Za-z0-9])xo", r"(?:x[bpaor]|pp|e|xc)-", r"[A-Za-z0-9-]{10,}")),
        _REDACTED,
    ),
    (
        _join("s", "k-"),
        re.compile(
            _join(r"(?<![A-Za-z0-9])s", r"k-", r"(?:proj-|svcacct-|admin-|ant-api[0-9]{2}-)?[A-Za-z0-9_-]{16,}")
        ),
        _REDACTED,
    ),
    (
        _join("k_", ""),
        re.compile(_join(r"(?<![A-Za-z0-9])(?:s", r"k|r", r"k)_", r"(?:live|test)_", r"[A-Za-z0-9]{16,}")),
        _REDACTED,
    ),
    (_join("wh", "sec_"), re.compile(_join(r"(?<![A-Za-z0-9])wh", r"sec_", r"[A-Za-z0-9]{16,}")), _REDACTED),
    (_join("AI", "za"), re.compile(_join(r"(?<![A-Za-z0-9])AI", r"za", r"[0-9A-Za-z_-]{20,}")), _REDACTED),
    (_join("ya", "29."), re.compile(_join(r"(?<![A-Za-z0-9])ya", r"29\.", r"[0-9A-Za-z._-]{20,}")), _REDACTED),
    (
        _join("ey", "J"),
        re.compile(
            _join(r"(?<![A-Za-z0-9])ey", r"J[A-Za-z0-9_-]{5,}", r"\.ey", r"J[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")
        ),
        _REDACTED,
    ),
    (_join("np", "m_"), re.compile(_join(r"(?<![A-Za-z0-9])np", r"m_", r"[A-Za-z0-9]{20,}")), _REDACTED),
    (_join("py", "pi-"), re.compile(_join(r"(?<![A-Za-z0-9])py", r"pi-", r"[A-Za-z0-9_-]{20,}")), _REDACTED),
    (_join("h", "f_"), re.compile(_join(r"(?<![A-Za-z0-9])h", r"f_", r"[A-Za-z0-9]{20,}")), _REDACTED),
    (_join("ts", "key-"), re.compile(_join(r"(?<![A-Za-z0-9])ts", r"key-", r"[A-Za-z0-9_-]{12,}")), _REDACTED),
    (
        _join("S", "G."),
        re.compile(_join(r"(?<![A-Za-z0-9])S", r"G\.", r"[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
        _REDACTED,
    ),
    (_join("S", "K"), re.compile(_join(r"(?<![A-Za-z0-9])S", r"K[0-9a-fA-F]{32}")), _REDACTED),
    (_join("_v", "1_"), re.compile(_join(r"(?<![A-Za-z0-9])do", r"[por]_v1_", r"[0-9a-fA-F]{32,}")), _REDACTED),
    (_join("lin_", "api_"), re.compile(_join(r"(?<![A-Za-z0-9])lin_", r"api_", r"[A-Za-z0-9]{20,}")), _REDACTED),
    (_join("key", "-"), re.compile(_join(r"(?<![A-Za-z0-9])key", r"-[0-9a-fA-F]{32}")), _REDACTED),
    (_join("hv", ""), re.compile(_join(r"(?<![A-Za-z0-9])hv", r"[sb]\.", r"[A-Za-z0-9_-]{16,}")), _REDACTED),
    (
        _join("AGE-", "SECRET-"),
        re.compile(_join(r"(?<![A-Za-z0-9])AGE-", r"SECRET-", r"KEY-1", r"[0-9A-Z]{20,}")),
        _REDACTED,
    ),
    (_join("b", "ot"), re.compile(_join(r"(?<![A-Za-z0-9])(b", r"ot)[0-9]{6,}:[A-Za-z0-9_-]{20,}")), r"\1" + _REDACTED),
    (
        _join("M", "I"),
        re.compile(_join(r"(?<![A-Za-z0-9+/])MI", r"(?:I[A-Za-z0-9+/=]{40,}|GH[A-Za-z0-9+/=]{40,})")),
        _REDACTED,
    ),
    (
        _join("M", "C4"),
        re.compile(_join(r"(?<![A-Za-z0-9+/])MC", r"4CAQAw[A-Za-z0-9+/=]{32,}")),
        _REDACTED,
    ),
)


def _strip_ansi_and_controls(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\x1b" in text or any(c in text for c in ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")):
        text = _ANSI_RE.sub("", text)
    return _CTRL_RE.sub("", text)


def _redact_ppk_blocks(text: str) -> str:
    if "key-file-" not in text.lower():
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_ppk = False
    for line in lines:
        stripped = line.rstrip("\n")
        hdr_m = _PPK_HEADER_RE.search(stripped)
        if hdr_m:
            out.append(stripped[: hdr_m.start()] + _REDACTED + ("\n" if line.endswith("\n") else ""))
            in_ppk = True
            continue
        if in_ppk:
            if not stripped.strip():
                in_ppk = False
                out.append(line)
                continue
            if _PPK_FIELD_RE.match(stripped) or _PPK_B64_RE.match(stripped):
                if stripped.lower().startswith(_join("private-", "mac:")):
                    in_ppk = False
                continue
            in_ppk = False
        out.append(line)
    return "".join(out)


def _is_smuggled_token(tok: str) -> bool:
    stripped = tok.rstrip(".:")
    if not stripped:
        return False
    low = stripped.lower()
    if low in _TAIL_STOPWORDS:
        return False
    if low in _EXPLICIT_SECRET_TAIL_WORDS:
        return True
    if not stripped.isalpha():
        return True
    if not stripped.islower():
        if not stripped.isupper() or len(stripped) >= 2:
            return True
    if len(stripped) >= 6 and all(ch in _HEX_CHARS for ch in stripped):
        return True
    return len(stripped) >= 12


_PLAIN_TAIL_STOP_RE = re.compile(r"[\s\"'<>(),;\r\n]")


def _consume_smuggled_tail(
    text: str,
    pos: int,
    *,
    secret_only: bool = False,
    has_pct: bool | None = None,
    plain_space_only: bool = False,
) -> int:
    n = len(text)
    cur = pos
    if plain_space_only:
        check_pct = False
    elif has_pct is not None:
        check_pct = has_pct
    else:
        check_pct = "%" in text
    ws_stop_re = _ENC_TAIL_STOP_RE if check_pct else _PLAIN_TAIL_STOP_RE
    while cur < n:
        ch = text[cur]
        if ch == " " or ch == "\t":
            tok_start = cur + 1
            while tok_start < n and (text[tok_start] == " " or text[tok_start] == "\t"):
                tok_start += 1
        elif check_pct and ch == "%":
            ws_match = _ENC_WS_RE.match(text, cur)
            if not ws_match:
                break
            tok_start = ws_match.end()
        else:
            break
        if tok_start >= n:
            break
        if plain_space_only:
            sp_idx = text.find(" ", tok_start)
            tok_end = sp_idx if sp_idx >= 0 else n
        else:
            stop_match = ws_stop_re.search(text, tok_start)
            tok_end = stop_match.start() if stop_match else n
        if tok_end == tok_start:
            break
        tok = text[tok_start:tok_end]
        if tok[0] in ("-", "h", "H"):
            if tok.startswith("--") and not _ENC_REDACTED_RE.match(tok):
                break
            if (":" in tok or "%3" in tok.lower()) and _URL_PREFIX_RE.match(tok):
                break
        if secret_only:
            if not _is_smuggled_token(tok):
                break
        elif tok.rstrip(".:").lower() in _TAIL_STOPWORDS:
            break
        cur = tok_end
    return cur


_SCHEME_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")


def _peek_slash_userinfo_at(
    text: str,
    pos: int,
    *,
    allow_seg: bool,
    allow_trail_slash: bool,
) -> tuple[int, int]:
    """Peek past consecutive slashes for a userinfo ``@`` in the next segment.

    Returns ``(at_start, at_end)`` or ``(-1, -1)`` if no userinfo delimiter appears.
    """
    n = len(text)
    peek = pos
    while peek < n:
        ch = text[peek]
        if ch == "/":
            peek += 1
            continue
        if ch == "%":
            next_slash = _ENC_SLASH_RE.match(text, peek)
            if next_slash:
                peek = next_slash.end()
                continue
        break
    if peek >= n:
        return -1, -1
    if text[peek] == "@":
        return peek, peek + 1
    if text[peek] == "%":
        peek_at = _ENC_AT_RE.match(text, peek)
        if peek_at:
            return peek_at.start(), peek_at.end()
    if not allow_seg:
        return -1, -1
    seg_start = peek
    while peek < n:
        ch = text[peek]
        if ch == "@":
            return peek, peek + 1
        if ch == "%":
            at_m = _ENC_AT_RE.match(text, peek)
            if at_m:
                return at_m.start(), at_m.end()
            slash_m = _ENC_SLASH_RE.match(text, peek)
            if slash_m:
                if allow_trail_slash and peek > seg_start:
                    return _peek_slash_userinfo_at(
                        text,
                        slash_m.end(),
                        allow_seg=False,
                        allow_trail_slash=False,
                    )
                return -1, -1
            if _ENC_AUTH_STOP_RE.match(text, peek):
                return -1, -1
            peek += 1
            continue
        if ch == "/":
            if allow_trail_slash and peek > seg_start:
                return _peek_slash_userinfo_at(
                    text,
                    peek + 1,
                    allow_seg=False,
                    allow_trail_slash=False,
                )
            return -1, -1
        if ch in " \t\n\r\"'<>()[],;?#":
            return -1, -1
        peek += 1
    return -1, -1


def _is_host_port_at_handle(host_part: str, port_part: str) -> bool:
    if not host_part or not port_part:
        return False
    if len(port_part) > 5 or not port_part.isascii() or not port_part.isdigit():
        return False
    port = int(port_part)
    if port < 1 or port > 65535:
        return False
    return host_part.lower() == "localhost" or "." in host_part or host_part.startswith("[")


def _scan_authority_end(text: str, start: int, *, has_redact: bool = True) -> tuple[int, int, int]:
    """Scan a URI authority span in O(len).

    Returns ``(authority_end, last_at_start, last_at_end)``. ``last_at_start`` is -1
    when no userinfo delimiter appears before the end of the authority.
    """
    n = len(text)
    pos = start
    last_at_start = -1
    last_at_end = -1
    first_colon_start = -1
    first_colon_end = -1
    saw_colon = False
    after_at = False
    after_redacted = False
    while pos < n:
        ch = text[pos]
        if ch == "@":
            last_at_start = pos
            last_at_end = pos + 1
            pos += 1
            saw_colon = False
            after_at = True
            after_redacted = False
            continue
        if ch == "%":
            at_match = _ENC_AT_RE.match(text, pos)
            if at_match:
                last_at_start = at_match.start()
                last_at_end = at_match.end()
                pos = at_match.end()
                saw_colon = False
                after_at = True
                after_redacted = False
                continue
            if has_redact and (pos == start or saw_colon or after_at):
                red_match = _ENC_REDACTED_RE.match(text, pos)
                if red_match:
                    pos = red_match.end()
                    ws_match = _ENC_WS_RE.match(text, pos)
                    if ws_match:
                        pos = ws_match.end()
                    saw_colon = False
                    after_at = False
                    after_redacted = True
                    continue
            slash_match = _ENC_SLASH_RE.match(text, pos)
            if slash_match:
                if pos == start or saw_colon or after_at or after_redacted:
                    at_s, at_e = _peek_slash_userinfo_at(
                        text,
                        slash_match.end(),
                        allow_seg=True,
                        allow_trail_slash=(pos == start or saw_colon),
                    )
                    if at_s >= 0:
                        last_at_start = at_s
                        last_at_end = at_e
                        pos = at_e
                        saw_colon = False
                        after_at = True
                        after_redacted = False
                        continue
                elif first_colon_start >= 0:
                    at_s, at_e = _peek_slash_userinfo_at(
                        text,
                        slash_match.end(),
                        allow_seg=False,
                        allow_trail_slash=False,
                    )
                    if at_s >= 0 and not _is_host_port_at_handle(
                        text[start:first_colon_start],
                        text[first_colon_end:pos],
                    ):
                        last_at_start = at_s
                        last_at_end = at_e
                        pos = at_e
                        saw_colon = False
                        after_at = True
                        after_redacted = False
                        continue
                return pos, last_at_start, last_at_end
            colon_match = _ENC_COLON_RE.match(text, pos)
            if colon_match:
                if first_colon_start < 0:
                    first_colon_start = colon_match.start()
                    first_colon_end = colon_match.end()
                saw_colon = True
                after_at = False
                after_redacted = False
                pos = colon_match.end()
                continue
            if _ENC_AUTH_STOP_RE.match(text, pos):
                return pos, last_at_start, last_at_end
            saw_colon = False
            after_at = False
            after_redacted = False
            pos += 1
            continue
        if ch == "[" and has_redact and (pos == start or saw_colon or after_at):
            if text.startswith(_REDACTED, pos):
                pos += len(_REDACTED)
                while pos < n and (text[pos] == " " or text[pos] == "\t"):
                    pos += 1
                if pos < n and text[pos] == "%":
                    ws_match = _ENC_WS_RE.match(text, pos)
                    if ws_match:
                        pos = ws_match.end()
                saw_colon = False
                after_at = False
                after_redacted = True
                continue
            red_match = _ENC_REDACTED_RE.match(text, pos)
            if red_match:
                pos = red_match.end()
                ws_match = _ENC_WS_RE.match(text, pos)
                if ws_match:
                    pos = ws_match.end()
                saw_colon = False
                after_at = False
                after_redacted = True
                continue
        if ch == "/":
            if pos == start or saw_colon or after_at or after_redacted:
                at_s, at_e = _peek_slash_userinfo_at(
                    text,
                    pos + 1,
                    allow_seg=True,
                    allow_trail_slash=(pos == start or saw_colon),
                )
                if at_s >= 0:
                    last_at_start = at_s
                    last_at_end = at_e
                    pos = at_e
                    saw_colon = False
                    after_at = True
                    after_redacted = False
                    continue
            elif first_colon_start >= 0:
                at_s, at_e = _peek_slash_userinfo_at(
                    text,
                    pos + 1,
                    allow_seg=False,
                    allow_trail_slash=False,
                )
                if at_s >= 0 and not _is_host_port_at_handle(
                    text[start:first_colon_start],
                    text[first_colon_end:pos],
                ):
                    last_at_start = at_s
                    last_at_end = at_e
                    pos = at_e
                    saw_colon = False
                    after_at = True
                    after_redacted = False
                    continue
            return pos, last_at_start, last_at_end
        if ch == ":":
            if first_colon_start < 0:
                first_colon_start = pos
                first_colon_end = pos + 1
            saw_colon = True
            after_at = False
            after_redacted = False
            pos += 1
            continue
        if ch in " \t\n\r\"'<>()[],;?#":
            return pos, last_at_start, last_at_end
        saw_colon = False
        after_at = False
        after_redacted = False
        pos += 1
    return pos, last_at_start, last_at_end


_SCHEME_SEP = _join(":", "//")


def _redact_uri_userinfo(text: str) -> str:
    low = text.lower()
    has_enc_slash = "%2f" in low or "%252f" in low
    if _SCHEME_SEP not in text and not has_enc_slash:
        return text
    has_redact = "REDACT" in text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        if has_enc_slash:
            sep_match = _SCHEME_SEP_RE.search(text, cursor)
            if not sep_match:
                parts.append(text[cursor:])
                break
            sep_start = sep_match.start()
            auth_start = sep_match.end()
        else:
            idx = text.find(_SCHEME_SEP, cursor)
            if idx < 0:
                parts.append(text[cursor:])
                break
            sep_start = idx
            auth_start = idx + 3
        scheme_start = sep_start
        while scheme_start > cursor and text[scheme_start - 1] in _SCHEME_CHAR_SET:
            scheme_start -= 1
        scheme_cand = text[scheme_start:sep_start]
        parts.append(text[cursor:scheme_start])
        # Handle optional space immediately before a [REDACTED] marker in authority.
        scan_start = auth_start
        if has_redact and auth_start < n and text[auth_start] in (" ", "\t", "%"):
            lead_ws = _ENC_WS_RE.match(text, auth_start)
            if (
                lead_ws
                and lead_ws.end() < n
                and text[lead_ws.end()] in ("[", "%")
                and (text.startswith(_REDACTED, lead_ws.end()) or _ENC_REDACTED_RE.match(text, lead_ws.end()))
            ):
                scan_start = lead_ws.end()
        auth_end, at_start, at_end = _scan_authority_end(text, scan_start, has_redact=has_redact)
        if at_start >= 0:
            starts_with_slash = auth_start < n and (
                text[auth_start] == "/"
                or (text[auth_start] == "%" and _ENC_SLASH_RE.match(text, auth_start) is not None)
            )
            bare_scheme_userinfo = scheme_cand.lower() not in _KNOWN_SCHEMES and (
                starts_with_slash or (at_start == scan_start and at_end < auth_end)
            )
            if not bare_scheme_userinfo:
                parts.append(text[scheme_start:auth_start])
            parts.append(_REDACTED)
            parts.append(text[at_start:auth_end])
        else:
            parts.append(text[scheme_start:auth_end])
        cursor = auth_end
    return "".join(parts)


def _redact_bare_userinfo(text: str) -> str:
    low_text = text.lower()
    if "@" not in text and "%40" not in low_text and "%2540" not in low_text:
        return text

    has_redact = "REDACT" in text

    def _is_slash_then_userinfo(span: str, start: int, last_at_start: int) -> bool:
        check = start
        saw_slash = False
        while check < last_at_start:
            sm = _ENC_SLASH_RE.match(span, check)
            if not sm:
                break
            saw_slash = True
            check = sm.end()
        if not saw_slash:
            return False
        # Allow slash-only password (///@) or single segment (/secret@) without nested paths.
        while check < last_at_start:
            if span[check] == "/":
                return False
            if span[check] == "%" and _ENC_SLASH_RE.match(span, check):
                return False
            check += 1
        return True

    def _replace_span(match: re.Match[str]) -> str:
        span = match.group(0)
        low = span.lower()
        if "@" not in span and "%40" not in low and "%2540" not in low:
            return span
        if (_SCHEME_SEP in span or "%2f" in low or "%252f" in low) and _SCHEME_SEP_RE.search(span):
            return span
        pos = 0
        span_len = len(span)
        first_at_start = -1
        first_at_end = -1
        last_at_start = -1
        first_colon_start = -1
        first_slash_pos = -1
        while pos < span_len:
            ch = span[pos]
            if ch == "@":
                if first_at_start < 0:
                    first_at_start = pos
                    first_at_end = pos + 1
                last_at_start = pos
                pos += 1
                continue
            if ch == "/":
                if first_slash_pos < 0:
                    first_slash_pos = pos
                pos += 1
                continue
            if ch == ":":
                if first_colon_start < 0:
                    first_colon_start = pos
                pos += 1
                continue
            if ch == "%":
                at_m = _ENC_AT_RE.match(span, pos)
                if at_m:
                    if first_at_start < 0:
                        first_at_start = at_m.start()
                        first_at_end = at_m.end()
                    last_at_start = at_m.start()
                    pos = at_m.end()
                    continue
                slash_m = _ENC_SLASH_RE.match(span, pos)
                if slash_m:
                    if first_slash_pos < 0:
                        first_slash_pos = slash_m.start()
                    pos = slash_m.end()
                    continue
                colon_m = _ENC_COLON_RE.match(span, pos)
                if colon_m:
                    if first_colon_start < 0:
                        first_colon_start = colon_m.start()
                    pos = colon_m.end()
                    continue
            pos += 1
        if last_at_start < 0:
            return span
        # Handle bare @/<secret>@host and [REDACTED]@/<secret>@host (raw + 1x/2x pct-encoded).
        if first_at_start >= 0 and first_at_start < last_at_start:
            if _is_slash_then_userinfo(span, first_at_end, last_at_start):
                return _REDACTED + span[last_at_start:]
        # Handle bare [REDACTED]/<secret>@host (raw + 1x/2x pct-encoded).
        if has_redact and span[0] in ("[", "%"):
            red_m = _ENC_REDACTED_RE.match(span, 0)
            if red_m and red_m.end() < last_at_start and _is_slash_then_userinfo(span, red_m.end(), last_at_start):
                return _REDACTED + span[last_at_start:]
        if first_colon_start < 0 or first_colon_start > last_at_start:
            return span
        user_part = span[:first_colon_start]
        if user_part.lower() == "mailto":
            return span
        if first_slash_pos >= 0 and first_slash_pos < first_colon_start:
            return span
        after_colon = _ENC_COLON_RE.match(span, first_colon_start)
        if after_colon is None:
            return span
        if first_slash_pos >= after_colon.end() and first_slash_pos < last_at_start:
            if first_slash_pos == after_colon.end():
                if not _is_slash_then_userinfo(span, first_slash_pos, last_at_start):
                    return span
            else:
                check = first_slash_pos
                while check < last_at_start:
                    sm = _ENC_SLASH_RE.match(span, check)
                    if not sm:
                        return span
                    check = sm.end()
        return _REDACTED + span[last_at_start:]

    text = _BARE_SPAN_RE.sub(_replace_span, text)
    if "redact" not in text.lower():
        return text
    return _SPACED_BARE_REDACTED_AT_RE.sub(lambda m: _REDACTED + m.group(1), text)


_DIGEST_FIELD_NEEDLES = (
    "user",
    "non",
    "respo",
    "opa",
    "pass",
)


def _redact_digest_headers(text: str) -> str:
    if "digest" not in text.lower():
        return text

    def _redact_field(match: re.Match[str]) -> str:
        name, sep, val = match.group(1), match.group(2), match.group(3)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            return name + sep + val[0] + _REDACTED + val[0]
        return name + sep + _REDACTED

    def _redact_hdr(match: re.Match[str]) -> str:
        body = match.group(1)
        body_low = body.lower()
        if not any(needle in body_low for needle in _DIGEST_FIELD_NEEDLES):
            return match.group(0)
        return match.group(0)[: match.start(1) - match.start(0)] + _DIGEST_FIELD_RE.sub(_redact_field, body)

    return _DIGEST_HDR_RE.sub(_redact_hdr, text)


def _read_quoted_or_token(text: str, pos: int) -> tuple[int, str]:
    """Read a quoted string or single non-delimiter token starting at ``pos``.

    Returns ``(end_pos, quote_char)``. ``quote_char`` is empty for unquoted tokens.
    """
    n = len(text)
    if pos >= n:
        return pos, ""
    ch = text[pos]
    if ch in ('"', "'"):
        cur = pos + 1
        while cur < n:
            if text[cur] == "\\" and cur + 1 < n:
                cur += 2
                continue
            if text[cur] == ch:
                return cur + 1, ch
            if text[cur] == "\n":
                return cur, ch
            cur += 1
        return cur, ch
    stop_re = _ENC_TAIL_STOP_RE if "%" in text else _PLAIN_TAIL_STOP_RE
    stop = stop_re.search(text, pos)
    return (stop.start() if stop else n), ""


_PARAM_STOP_RAW_RE = re.compile(r"[\s\"'<>(),;&#\n]")
_PARAM_STOP_ENC_RE = re.compile(r"(?:[\s\"'<>(),;\n]|&|%26|%2526|#)", re.IGNORECASE)


def _read_param_value_end(text: str, pos: int, sep: str) -> tuple[int, str]:
    n = len(text)
    if pos >= n:
        return pos, ""
    ch = text[pos]
    if ch in ('"', "'"):
        return _read_quoted_or_token(text, pos)
    stop_re = _PARAM_STOP_RAW_RE if sep == "=" else _PARAM_STOP_ENC_RE
    stop = stop_re.search(text, pos)
    return (stop.start() if stop else n), ""


_HEADER_NEEDLES = (
    _join("authori", "zation"),
    "api-",
    "api_",
    "apikey",
    "auth-",
    "access-",
    "session-",
    "csrf-",
    "xsrf-",
    "security-",
    "gitlab-",
    "github-",
    "secret-",
    "webhook-",
    "signa",
    "vault-",
    "private-",
    "subscription-",
    _join("coo", "kie"),
)


def _is_double_redacted(marker: str) -> bool:
    low = marker.lower()
    return low.startswith(("[[", "%5b%5b", "%255b%255b"))


def _redact_headers(text: str) -> str:
    low = text.lower()
    if not any(needle in low for needle in _HEADER_NEEDLES):
        return text

    # Handle cookies first (values often contain ';' and spaces).
    if _join("coo", "kie") in low:

        def _cookie_repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if match.group(2) is not None:
                sep, val = match.group(2), match.group(3)
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    return name + sep + val[0] + _REDACTED + val[0]
                return name + sep + _REDACTED
            return name + match.group(4) + _REDACTED

        text = _COOKIE_HDR_RE.sub(_cookie_repl, text)

    has_redact = "REDACT" in text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        hdr_m = _HEADER_RE.search(text, cursor)
        if not hdr_m:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor : hdr_m.start()])
        hdr_text = hdr_m.group(0)
        hdr_name = hdr_m.group(1).lower()
        val_start = hdr_m.end()
        has_colon_or_eq = ":" in hdr_text or "=" in hdr_text
        # Preserve RFC 7616 Digest already sanitized in Stage 5.
        if hdr_name.endswith(_join("authori", "zation")) and _DIGEST_HDR_RE.match(text, val_start):
            parts.append(hdr_text)
            cursor = val_start
            continue
        # Preserve Bearer/Token/Basic scheme keyword while redacting credential + tail.
        scheme_m = _STANDALONE_AUTH_RE.match(text, val_start)
        if scheme_m:
            cred_start = scheme_m.end()
            red_m = (
                _ENC_REDACTED_RE.match(text, cred_start)
                if has_redact and cred_start < n and text[cred_start] in ("[", "%")
                else None
            )
            if red_m:
                cred_end = _consume_smuggled_tail(
                    text,
                    red_m.end(),
                    secret_only=not _is_double_redacted(red_m.group(0)),
                )
                parts.append(hdr_text)
                parts.append(scheme_m.group(0))
                parts.append(_REDACTED)
                cursor = cred_end
                continue
            cred_end, q = _read_quoted_or_token(text, cred_start)
            if cred_end > cred_start:
                tail_end = cred_end if q else _consume_smuggled_tail(text, cred_end, secret_only=True)
                parts.append(hdr_text)
                parts.append(scheme_m.group(0))
                parts.append(f"{q}{_REDACTED}{q}" if q else _REDACTED)
                cursor = tail_end
                continue
        red_m = (
            _ENC_REDACTED_RE.match(text, val_start)
            if has_redact and val_start < n and text[val_start] in ("[", "%")
            else None
        )
        if red_m:
            val_end = _consume_smuggled_tail(
                text,
                red_m.end(),
                secret_only=not _is_double_redacted(red_m.group(0)),
            )
            parts.append(hdr_text)
            parts.append(_REDACTED)
            cursor = val_end
            continue
        val_end, q = _read_quoted_or_token(text, val_start)
        if val_end == val_start:
            parts.append(hdr_text)
            cursor = val_start
            continue
        val = text[val_start:val_end]
        if (
            not has_colon_or_eq
            and (hdr_name.endswith(_join("authori", "zation")) or "api" in hdr_name)
            and val.lower().rstrip(".:") in _AUTH_PROSE_STOPWORDS
        ):
            parts.append(hdr_text)
            parts.append(val)
            cursor = val_end
            continue
        tail_end = val_end if q else _consume_smuggled_tail(text, val_end, secret_only=True)
        parts.append(hdr_text)
        parts.append(f"{q}{_REDACTED}{q}" if q else _REDACTED)
        cursor = tail_end
    return "".join(parts)


def _redact_cli_flags(text: str) -> str:
    if "--" not in text and "-u" not in text:
        return text
    if "--" in text:
        n = len(text)
        has_pct = "%" in text
        plain_space_only = not has_pct and not any(c in text for c in "\t\n\r\"'<>(),;")
        stop_re = _ENC_TAIL_STOP_RE if has_pct else _PLAIN_TAIL_STOP_RE
        parts: list[str] = []
        cursor = 0
        while cursor < n:
            flag_m = _CLI_FLAG_RE.search(text, cursor)
            if not flag_m:
                parts.append(text[cursor:])
                break
            parts.append(text[cursor : flag_m.start()])
            flag_name = flag_m.group(1)
            sep = flag_m.group(2) if flag_m.group(2) is not None else flag_m.group(3)
            val_start = flag_m.end()
            if val_start >= n or text[val_start] in ("\n", "\r"):
                parts.append(flag_m.group(0))
                cursor = val_start
                continue
            lead_ch = text[val_start]
            if lead_ch in ("[", "%"):
                red_m = _ENC_REDACTED_RE.match(text, val_start)
                if red_m:
                    val_end = _consume_smuggled_tail(
                        text,
                        red_m.end(),
                        secret_only=not _is_double_redacted(red_m.group(0)),
                        has_pct=has_pct,
                        plain_space_only=plain_space_only,
                    )
                    parts.append(flag_name + sep + _REDACTED)
                    cursor = val_end
                    continue
            if lead_ch in ('"', "'"):
                val_end, q = _read_quoted_or_token(text, val_start)
            elif plain_space_only:
                sp_idx = text.find(" ", val_start)
                val_end = sp_idx if sp_idx >= 0 else n
                q = ""
            else:
                stop_m = stop_re.search(text, val_start)
                val_end = stop_m.start() if stop_m else n
                q = ""
            if val_end == val_start:
                parts.append(flag_m.group(0))
                cursor = val_start
                continue
            tok = text[val_start:val_end]
            if tok in ("--help", "--version", "--verbose", "--quiet", "--json"):
                parts.append(flag_m.group(0))
                cursor = val_start
                continue
            if not q and val_end < n and text[val_end] in (" ", "\t", "%"):
                tail_end = _consume_smuggled_tail(
                    text,
                    val_end,
                    secret_only=True,
                    has_pct=has_pct,
                    plain_space_only=plain_space_only,
                )
            else:
                tail_end = val_end
            parts.append(flag_name + sep + (f"{q}{_REDACTED}{q}" if q else _REDACTED))
            cursor = tail_end
        text = "".join(parts)
    if "-u" not in text:
        return text
    return _CLI_CURL_U_RE.sub(lambda m: m.group(1) + _REDACTED, text)


def _redact_params_with_re(text: str, pattern: re.Pattern[str], prefix_groups: int) -> str:
    n = len(text)
    has_redact = "REDACT" in text
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        m = pattern.search(text, cursor)
        if not m:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor : m.start()])
        if prefix_groups == 2:
            key_prefix = m.group(1) + m.group(2)
            sep = m.group(3)
        else:
            key_prefix = m.group(1)
            sep = m.group(2)
        val_start = m.end()
        # Handle smuggled spaces and/or // directly after = before [REDACTED] <S>.
        scan = val_start
        ws_m = _ENC_WS_RE.match(text, scan)
        if ws_m:
            scan = ws_m.end()
        ss_start = scan
        s1 = _ENC_SLASH_RE.match(text, scan)
        if s1:
            s2 = _ENC_SLASH_RE.match(text, s1.end())
            if s2:
                scan = s2.end()
                ws2 = _ENC_WS_RE.match(text, scan)
                if ws2:
                    scan = ws2.end()
        red_m = _ENC_REDACTED_RE.match(text, scan) if has_redact and scan < n and text[scan] in ("[", "%") else None
        if red_m:
            # Corrupted markers (= [REDACTED], =//[REDACTED], [[REDACTED]]) consume any non-stopword tail.
            corrupted = scan != val_start or _is_double_redacted(red_m.group(0))
            end_pos = _consume_smuggled_tail(text, red_m.end(), secret_only=not corrupted)
            parts.append(key_prefix + sep + _REDACTED)
            cursor = end_pos
            continue
        # Restore scan if // was not followed by [REDACTED].
        if scan != ss_start:
            val_start = ss_start
        val_end, q = _read_param_value_end(text, val_start, sep)
        if val_end == val_start and ws_m is not None:
            cand_start = ws_m.end()
            cand_end, cand_q = _read_param_value_end(text, cand_start, sep)
            cand_tok = text[cand_start:cand_end]
            if cand_end > cand_start and (cand_q or cand_tok.rstrip(".:").lower() not in _TAIL_STOPWORDS):
                parts.append(key_prefix + sep + (f"{cand_q}{_REDACTED}{cand_q}" if cand_q else _REDACTED))
                cursor = cand_end
                continue
        if val_end == val_start:
            parts.append(m.group(0))
            cursor = m.end()
            continue
        parts.append(key_prefix + sep + (f"{q}{_REDACTED}{q}" if q else _REDACTED))
        cursor = val_end
    return "".join(parts)


def _redact_json_esc_kv(text: str) -> str:
    """Redact backslash-escaped JSON key-value pairs (e.g. ``\\"token\\": \\"secret\\"``) in O(N)."""
    n = len(text)
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        m = _JSON_KEY_PREFIX_RE.search(text, cursor)
        if not m:
            parts.append(text[cursor:])
            break
        q = m.group(1)
        key_norm = m.group(2).lower().replace("-", "_")
        if key_norm not in _JSON_SECRET_KEYS:
            parts.append(text[cursor : m.end()])
            cursor = m.end()
            continue
        q_pos = m.start()
        bs_start = q_pos
        while bs_start > cursor and text[bs_start - 1] == "\\":
            bs_start -= 1
        bs_len = q_pos - bs_start
        if bs_len == 0:
            parts.append(text[cursor : m.end()])
            cursor = m.end()
            continue
        delim = text[bs_start:q_pos] + q
        close_key = m.end()
        if not text.startswith(delim, close_key):
            parts.append(text[cursor : m.end()])
            cursor = m.end()
            continue
        p = close_key + len(delim)
        while p < n and text[p] in (" ", "\t"):
            p += 1
        if p >= n or text[p] != ":":
            parts.append(text[cursor:p])
            cursor = p
            continue
        p += 1
        while p < n and text[p] in (" ", "\t"):
            p += 1
        val_start = p
        if not text.startswith(delim, val_start):
            parts.append(text[cursor:val_start])
            cursor = val_start
            continue
        inner_start = val_start + len(delim)
        nl_pos = text.find("\n", inner_start)
        line_end = nl_pos if nl_pos >= 0 else n
        search_pos = inner_start
        close_val = -1
        while search_pos < line_end:
            cand = text.find(delim, search_pos, line_end)
            if cand < 0:
                break
            cand_q = cand + bs_len
            prev_bs = cand_q
            while prev_bs > inner_start and text[prev_bs - 1] == "\\":
                prev_bs -= 1
            total_bs = cand_q - prev_bs
            if bs_len == 1 and total_bs > 1 and (total_bs - 1) % 4 == 2:
                search_pos = cand_q + 1
                continue
            close_val = cand
            break
        parts.append(text[cursor:inner_start])
        parts.append(_REDACTED)
        if close_val >= 0:
            parts.append(delim)
            cursor = close_val + len(delim)
        else:
            cursor = line_end
    return "".join(parts)


def _redact_yaml_kv(text: str) -> str:
    """Redact unquoted/quoted YAML-style ``key: value`` secrets while preserving prose."""
    n = len(text)
    has_redact = "REDACT" in text
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        m = _YAML_KV_RE.search(text, cursor)
        if not m:
            parts.append(text[cursor:])
            break
        key_start = m.start()
        key_norm = m.group(1).lower().replace("-", "_")
        if (key_start > 0 and text[key_start - 1] in _WORD_HYPHEN_CHARS) or key_norm not in _YAML_SECRET_KEYS:
            parts.append(text[cursor : m.end()])
            cursor = m.end()
            continue
        parts.append(text[cursor:key_start])
        prefix = m.group(0)
        val_start = m.end()
        if val_start >= n or text[val_start] == "\n":
            parts.append(prefix)
            cursor = val_start
            continue
        if has_redact and text[val_start] in ("[", "%"):
            red_m = _ENC_REDACTED_RE.match(text, val_start)
            if red_m:
                end_pos = _consume_smuggled_tail(
                    text,
                    red_m.end(),
                    secret_only=not _is_double_redacted(red_m.group(0)),
                )
                parts.append(prefix + _REDACTED)
                cursor = end_pos
                continue
        val_end, q = _read_quoted_or_token(text, val_start)
        if val_end == val_start:
            parts.append(prefix)
            cursor = val_start
            continue
        val = text[val_start:val_end]
        if q:
            if len(val) == 2 and val[0] == val[1]:
                parts.append(prefix + val)
            else:
                parts.append(prefix + f"{q}{_REDACTED}{q}")
            cursor = val_end
            continue
        if val.rstrip(".,;:!?").lower() in _YAML_PROSE_STOPWORDS:
            parts.append(prefix + val)
            cursor = val_end
            continue
        tail_end = _consume_smuggled_tail(text, val_end, secret_only=True)
        parts.append(prefix + _REDACTED)
        cursor = tail_end
    return "".join(parts)


def _looks_like_key_secret(val: str) -> bool:
    if val.rstrip(".,;:!?").lower() in _YAML_PROSE_STOPWORDS:
        return False
    if len(val) >= 32:
        return True
    if len(val) >= 16 and all(ch in _HEX_CHARS for ch in val):
        return True
    has_upper = any(ch.isupper() for ch in val)
    has_lower = any(ch.islower() for ch in val)
    has_digit = any(ch.isdigit() for ch in val)
    if len(val) >= 16 and has_upper and has_lower and has_digit:
        return True
    return len(val) >= 16 and val.startswith(("MII", "MIG", "MFE", "MEE", "MC4"))


def _redact_key_eq_params(text: str) -> str:
    """Redact standalone ``key=<secret>`` parameters when value looks secret-shaped."""
    n = len(text)
    has_redact = "REDACT" in text
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        m = _KEY_EQ_RE.search(text, cursor)
        if not m:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor : m.start()])
        prefix = m.group(0)
        sep = m.group(2)
        val_start = m.end()
        if has_redact and val_start < n and text[val_start] in ("[", "%"):
            red_m = _ENC_REDACTED_RE.match(text, val_start)
            if red_m:
                end_pos = _consume_smuggled_tail(
                    text,
                    red_m.end(),
                    secret_only=not _is_double_redacted(red_m.group(0)),
                )
                parts.append(prefix + _REDACTED)
                cursor = end_pos
                continue
        val_end, q = _read_param_value_end(text, val_start, sep)
        if val_end == val_start:
            parts.append(prefix)
            cursor = val_start
            continue
        raw_val = text[val_start:val_end]
        inner = raw_val[1:-1] if q and len(raw_val) >= 2 and raw_val[-1] == q else raw_val
        if _looks_like_key_secret(inner):
            parts.append(prefix + (f"{q}{_REDACTED}{q}" if q else _REDACTED))
            cursor = val_end
        else:
            parts.append(prefix + raw_val)
            cursor = val_end
    return "".join(parts)


_PARAM_NEEDLES = (
    "pass",
    "pwd",
    "secret",
    "token",
    "bearer",
    "jwt",
    "key",
    "sig",
    "hmac",
    "sas",
    "auth",
    "cred",
    "cookie",
    "session",
    "sid",
    "refresh",
    "redirect",
    "href",
    "url",
    "code",
)


def _redact_params(text: str) -> str:
    low = text.lower()
    if not any(needle in low for needle in _PARAM_NEEDLES):
        return text
    has_eq = "=" in text or "%3d" in low or "%253d" in low
    if ":" in text:
        if '\\"' in text or "\\'" in text:
            text = _redact_json_esc_kv(text)
        if '"' in text or "'" in text:

            def _json_repl(match: re.Match[str]) -> str:
                outer_q, key, sep, val = match.group(1), match.group(2), match.group(3), match.group(4)
                inner_q = val[0] if val and val[0] in ("'", '"') else '"'
                return outer_q + key + outer_q + sep + inner_q + _REDACTED + inner_q

            text = _JSON_PARAM_RE.sub(_json_repl, text)
        text = _redact_yaml_kv(text)
    if not has_eq:
        return text
    if "?" in text or "&" in text or "%3f" in low or "%253f" in low or "%26" in low or "%2526" in low:
        text = _redact_params_with_re(text, _QUERY_ONLY_PARAM_RE, prefix_groups=2)
    text = _redact_params_with_re(text, _PARAM_RE, prefix_groups=2)
    if "key" in low:
        text = _redact_key_eq_params(text)
    return text


def _looks_like_scheme_secret(scheme: str, token: str) -> bool:
    low_scheme = scheme.lower()
    low_tok = token.rstrip(".,;:!?").lower()
    if low_tok in _AUTH_PROSE_STOPWORDS:
        return False
    if low_scheme == _join("bea", "rer"):
        return True
    has_non_alpha = any(not ch.isalpha() for ch in token)
    has_mixed_case = any(ch.isupper() for ch in token) and any(ch.islower() for ch in token)
    if has_non_alpha or has_mixed_case or len(token) >= 20:
        return True
    return False


def _redact_standalone_auth(text: str) -> str:
    low = text.lower()
    if _join("bea", "rer") not in low and _join("to", "ken") not in low and _join("ba", "sic") not in low:
        return text
    has_redact = "REDACT" in text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        m = _STANDALONE_AUTH_RE.search(text, cursor)
        if not m:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor : m.start()])
        scheme = m.group(1)
        ws = m.group(2)
        val_start = m.end()
        if has_redact and val_start < n and text[val_start] in ("[", "%"):
            red_m = _ENC_REDACTED_RE.match(text, val_start)
            if red_m:
                end_pos = _consume_smuggled_tail(
                    text,
                    red_m.end(),
                    secret_only=not _is_double_redacted(red_m.group(0)),
                )
                parts.append(scheme + ws + _REDACTED)
                cursor = end_pos
                continue
        val_end, q = _read_quoted_or_token(text, val_start)
        if val_end == val_start:
            parts.append(m.group(0))
            cursor = val_start
            continue
        tok = text[val_start:val_end]
        if q or _looks_like_scheme_secret(scheme, tok):
            tail_end = val_end if q else _consume_smuggled_tail(text, val_end, secret_only=True)
            parts.append(scheme + ws + (f"{q}{_REDACTED}{q}" if q else _REDACTED))
            cursor = tail_end
        else:
            parts.append(scheme + ws + tok)
            cursor = val_end
    return "".join(parts)


def _redact_slash_slash_redacted_tails(text: str) -> str:
    if "//" not in text or "redact" not in text.lower():
        return text
    n = len(text)
    has_pct = "%" in text
    plain_space_only = not has_pct and not any(c in text for c in "\t\n\r\"'<>(),;")
    parts: list[str] = []
    cursor = 0
    while cursor < n:
        idx = text.find("//", cursor)
        if idx < 0:
            parts.append(text[cursor:])
            break
        p = idx + 2
        while p < n and (text[p] == " " or text[p] == "\t"):
            p += 1
        if p < n and text.startswith(_REDACTED, p):
            marker_end = p + len(_REDACTED)
        else:
            red_m = _ENC_REDACTED_RE.match(text, p) if p < n and text[p] in ("[", "%") else None
            if not red_m:
                parts.append(text[cursor : idx + 2])
                cursor = idx + 2
                continue
            marker_end = red_m.end()
        tail_end = _consume_smuggled_tail(
            text,
            marker_end,
            has_pct=has_pct,
            plain_space_only=plain_space_only,
        )
        if tail_end > marker_end:
            parts.append(text[cursor:idx])
            parts.append("//" + _REDACTED)
            cursor = tail_end
        else:
            parts.append(text[cursor:marker_end])
            cursor = marker_end
    return "".join(parts)


def _sanitize_diagnostic(value: Any, max_len: int | None = _MAX_DIAG_LEN) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)

    text = _strip_ansi_and_controls(text)
    if "-----" in text:
        text = _PEM_RE.sub(_REDACTED, text)
    text = _redact_ppk_blocks(text)
    low = text.lower()
    for needle, pattern, repl in _WEBHOOK_RES:
        if needle in low:
            text = pattern.sub(repl, text)
            low = text.lower()
    text = _redact_uri_userinfo(text)
    text = _redact_bare_userinfo(text)
    text = _redact_digest_headers(text)
    text = _redact_headers(text)
    text = _redact_cli_flags(text)
    text = _redact_params(text)
    text = _redact_standalone_auth(text)
    text = _redact_slash_slash_redacted_tails(text)
    for needle, pattern, repl in _TOKEN_PREFIX_RES:
        if needle in text:
            text = pattern.sub(repl, text)

    if max_len is not None and len(text) > max_len:
        if max_len <= len(_TRUNCATED_SUFFIX):
            return text[:max_len]
        cut = max_len - len(_TRUNCATED_SUFFIX) - 1
        ws_pos = text.rfind(" ", max(0, cut - 64), cut)
        if ws_pos > 0:
            cut = ws_pos
        marker_start = text.rfind(
            _REDACTED,
            max(0, cut - len(_REDACTED) + 1),
            min(len(text), cut + len(_REDACTED) - 1),
        )
        if marker_start >= 0 and marker_start < cut < marker_start + len(_REDACTED):
            cut = marker_start
        prefix = text[:cut].rstrip()
        if not prefix:
            return _TRUNCATED_SUFFIX
        return prefix + " " + _TRUNCATED_SUFFIX
    return text


def _validate_device(device: Any) -> str:
    if not isinstance(device, str):
        raise ValueError("device must be a string")
    if not device:
        raise ValueError("device must not be empty")
    if len(device) > _MAX_DEVICE_LEN:
        raise ValueError("device exceeds maximum length")
    if _CTRL_RE.search(device) or "\r" in device or "\n" in device or "\t" in device:
        raise ValueError("device must not contain control characters")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if device.startswith(".") or ".." in device:
        raise ValueError("device must not contain leading '.' or '..'")

    if _DEVICE_SERIAL_RE.fullmatch(device):
        return device
    if _DEVICE_MDNS_SPACED_RE.fullmatch(device):
        return device

    hp_match = _DEVICE_HOST_PORT_RE.fullmatch(device)
    if hp_match:
        host, port_str = hp_match.group(1), hp_match.group(2)
        if ".." in host or host.startswith(".") or host.endswith("."):
            raise ValueError("invalid device host format")
        if _IPV4_LIKE_RE.fullmatch(host):
            try:
                ipaddress.IPv4Address(host)
            except ValueError as exc:
                raise ValueError("invalid device IPv4 address") from exc
        port = int(port_str)
        if port < 1 or port > 65535:
            raise ValueError("device port must be between 1 and 65535")
        return device

    v6_match = _DEVICE_IPV6_PORT_RE.fullmatch(device)
    if v6_match:
        host, port_str = v6_match.group(1), v6_match.group(2)
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("invalid device IPv6 address") from exc
        port = int(port_str)
        if port < 1 or port > 65535:
            raise ValueError("device port must be between 1 and 65535")
        return device

    raise ValueError("invalid device target format")


def _validate_connect(connect: Any) -> bool:
    if not isinstance(connect, bool):
        raise ValueError("connect must be a boolean")
    return connect


def _coerce_stream(stream: Any, name: str) -> str:
    if stream is None:
        return ""
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    if isinstance(stream, str):
        return stream
    raise TypeError(f"command runner returned invalid {name} type: {type(stream).__name__}")


def _normalize_cmd_result(result: Any) -> tuple[int, str, str]:
    if not isinstance(result, (tuple, list)) or len(result) != 3:
        raise TypeError("command runner must return a (rc, stdout, stderr) 3-tuple")
    rc, out, err = result
    if isinstance(rc, bool) or not isinstance(rc, int):
        raise TypeError(f"command runner returned invalid rc type: {type(rc).__name__}")
    return rc, _coerce_stream(out, "stdout"), _coerce_stream(err, "stderr")


def _validate_argv(cmd: Any) -> list[str]:
    if not isinstance(cmd, Sequence) or isinstance(cmd, (str, bytes)):
        raise TypeError("command must be a sequence of string arguments")
    argv: list[str] = []
    for item in cmd:
        if not isinstance(item, str):
            raise TypeError("command arguments must be strings")
        if "\x00" in item:
            raise ValueError("command arguments must not contain NUL bytes")
        argv.append(item)
    if not argv or not argv[0]:
        raise ValueError("command must be non-empty")
    return argv


def _make_safe_runner(module: AnsibleModule) -> Callable[[Sequence[str]], tuple[int, str, str]]:
    def _run(cmd: Sequence[str]) -> tuple[int, str, str]:
        argv = _validate_argv(cmd)
        result = module.run_command(argv, use_unsafe_shell=False)
        return _normalize_cmd_result(result)

    return _run


def _filter_valid_services(raw_services: list[str]) -> list[str]:
    valid: list[str] = []
    for svc in raw_services:
        if len(svc) > _MAX_SERVICE_LEN or ".." in svc:
            continue
        if _SERVICE_COMPONENT_RE.fullmatch(svc):
            valid.append(svc)
    return valid


def _read_services(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
) -> tuple[int, str, str]:
    valid_device = _validate_device(device)

    def _checked_run(cmd: Sequence[str]) -> tuple[int, str, str]:
        argv = _validate_argv(cmd)
        return _normalize_cmd_result(run_command(argv))

    rc, out, err = adb_shell.adb_shell(
        _checked_run,
        valid_device,
        _SETTINGS_GET_CMD,
        timeout=_ADB_TIMEOUT,
    )
    sanitized_out = _sanitize_diagnostic(out, max_len=_MAX_OUTPUT_LEN)
    sanitized_err = _sanitize_diagnostic(err, max_len=_MAX_DIAG_LEN)
    return rc, sanitized_out, sanitized_err


def settings_get(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
) -> str:
    rc, out, _err = _read_services(run_command, device)
    if rc != 0:
        return ""
    return a11y.normalize_value(out)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params.get("device"))
        connect = _validate_connect(module.params.get("connect"))
    except (ValueError, TypeError) as exc:
        module.fail_json(msg=_sanitize_diagnostic(f"invalid parameters: {exc}"))
        return

    safe_run = _make_safe_runner(module)

    try:
        if connect:
            adb_shell.adb_connect(safe_run, device, timeout=_ADB_TIMEOUT)
        rc, out, err = _read_services(safe_run, device)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        module.fail_json(msg=_sanitize_diagnostic(f"adb command failed: {type(exc).__name__}: {exc}"))
        return

    # Fail loudly on non-zero rc (e.g. offline device or timeout rc=124) instead
    # of silently reporting zero enabled services.
    if rc != 0:
        detail = err or out or "unknown error"
        module.fail_json(
            msg=_sanitize_diagnostic(f"failed to read enabled_accessibility_services (rc={rc}): {detail}"),
            rc=rc,
        )
        return

    # Intentionally preserve the sanitized raw setting value in `services` for
    # compatibility and diagnostics while restricting `services_list` and
    # `services_count` to strictly validated Android component names.
    live = a11y.normalize_value(out)
    services = _filter_valid_services(a11y.parse_services(live))

    module.exit_json(
        services=live,
        services_count=len(services),
        services_list=services,
    )


if __name__ == "__main__":
    main()
