#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_intent
short_description: Fire an Android intent via adb shell am start
description:
  - Thin wrapper over C(adb shell am start) with structured parameters.
  - When C(component) is set and the explicit start fails (activity renamed
    across app versions), optionally falls back to an implicit intent so the
    system chooser can still resolve it.
  - Intents are fire-and-forget; the module reports C(changed=true) whenever
    an intent was sent (set C(changed=false) in the task via C(changed_when)
    if you treat it as a query).
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  action:
    description: Intent action (e.g. C(android.intent.action.VIEW)).
    type: str
    default: android.intent.action.VIEW
  data:
    description: Intent data URI (e.g. C(fdroidrepos://...), C(market://...)).
    type: str
  mime_type:
    description: Intent MIME type (C(-t)).
    type: str
  component:
    description: Explicit component (C(-n pkg/Activity)).
    type: str
  fallback_implicit:
    description: Retry without C(component) when the explicit start fails.
    type: bool
    default: true
  extras:
    description: Extras. A YAML boolean is sent as C(--ez key value), anything else as a string (C(--es key value)).
    type: dict
    default: {}
"""

EXAMPLES = r"""
- name: Push F-Droid repo to Neo Store
  stayturgid.android_common.android_intent:
    device: "{{ adb_target }}"
    data: "fdroidrepos://apt.izzysoft.de/fdroid/repo?fingerprint=3BF0..."
    component: com.machiav3lli.fdroid/.NeoActivity
  delegate_to: localhost
  changed_when: false
"""

RETURN = r"""
used_component:
  description: Whether the explicit component start succeeded (false = implicit fallback).
  type: bool
output:
  description: am start output.
  type: str
"""

import math
import re
import shlex
import unicodedata

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    normalize_adb_output,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_REDACTED = "[REDACTED]"
MAX_OUTPUT_CHARS = 16384
MAX_TIMEOUT_SECONDS = 300
MAX_DEVICE_LEN = 256
MAX_ACTION_LEN = 256
MAX_DATA_LEN = 4096
MAX_MIME_LEN = 256
MAX_COMPONENT_LEN = 512
MAX_EXTRAS_COUNT = 128
MAX_EXTRA_KEY_LEN = 256
MAX_EXTRA_VALUE_LEN = 4096
MAX_EXTRA_INT_BIT_LENGTH = 213

_DEVICE_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:()\[\] -]{0,255}$")
_ACTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DATA_FORBIDDEN_CHARS = frozenset("`'$\\\"<>|{}^")
_MIME_RE = re.compile(
    r"^[A-Za-z0-9*][A-Za-z0-9._+-]{0,126}/[A-Za-z0-9*][A-Za-z0-9._+-]{0,126}"
    r"(?:;[A-Za-z0-9._-]+=[A-Za-z0-9._-]+)*$"
)
_COMPONENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*/\.?[A-Za-z0-9_][A-Za-z0-9_.]*$")
_EXTRA_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,255}$")
_NEG_DECIMAL_RE = re.compile(r"^-(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][0-9]*[+-]?$")
_DIGITS_RE = re.compile(r"^[0-9]+$")

_UNSAFE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_IDENT_DOT_CHARS = _IDENT_CHARS | frozenset(".")

_SENSITIVE_FIELD_KEYS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "cookie2",
        "www-authenticate",
        "proxy-authenticate",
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
        "x-session-token",
        "x-secret",
        "x-private-token",
        "x-api-token",
        "private-token",
        "api-key",
        "apikey",
        "api-token",
        "apitoken",
        "api-secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "secret",
        "client-secret",
        "signing-secret",
        "app-secret",
        "token",
        "access-token",
        "refresh-token",
        "id-token",
        "auth-token",
        "session-token",
        "bearer-token",
        "token-id",
        "oauth-token",
        "oauth-verifier",
        "oauth-signature",
        "fb-access-token",
        "session-id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "sid",
        "jwt",
        "bearer",
        "private-key",
        "signing-key",
        "master-key",
        "encryption-key",
        "access-key",
        "accesskey",
        "secret-key",
        "secretkey",
        "webhook-secret",
        "otp",
        "totp",
        "hotp",
        "auth-code",
        "authcode",
        "hmac",
        "signature",
        "sig",
        "csrf",
        "xsrf",
        "credential",
        "credentials",
        "pin",
        "private-mac",
        "private-hash",
    )
)

_SENSITIVE_PARAM_KEYS = frozenset(
    (
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "private_token",
        "bearer_token",
        "token_id",
        "api_key",
        "apikey",
        "api_token",
        "apitoken",
        "x_api_key",
        "x_api_token",
        "x_goog_api_key",
        "x_goog_signature",
        "x_goog_sig",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_amz_algorithm",
        "x_auth_token",
        "x_access_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_session_token",
        "x_secret",
        "x_private_token",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "secret",
        "client_secret",
        "api_secret",
        "webhook_secret",
        "signing_secret",
        "app_secret",
        "private_key",
        "signing_key",
        "master_key",
        "encryption_key",
        "access_key",
        "accesskey",
        "secret_key",
        "secretkey",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "jsessionid",
        "phpsessid",
        "cookie",
        "set_cookie",
        "authorization",
        "proxy_authorization",
        "auth",
        "bearer",
        "jwt",
        "credential",
        "credentials",
        "otp",
        "totp",
        "hotp",
        "auth_code",
        "authcode",
        "hmac",
        "sig",
        "signature",
        "next",
        "redirect",
        "redirect_uri",
        "return_to",
        "callback",
        "nonce",
        "csrf",
        "xsrf",
        "pin",
        "oauth_token",
        "oauth_verifier",
        "oauth_signature",
        "fb_access_token",
        "private_mac",
        "private_hash",
    )
)

_URI_ONLY_PARAM_KEYS = frozenset(("code", "key"))
_URI_PARAM_FULL_KEYS = frozenset(("next", "redirect", "redirect_uri", "return_to", "callback"))

_MULTI_KV_AUTH_SCHEMES = frozenset(("digest", "aws4-hmac-sha256"))

_NON_USERINFO_SCHEMES = frozenset(("mailto", "xmpp", "sip", "sips", "tel", "urn", "data", "javascript", "about"))

_LONG_CLI_FLAGS = frozenset(
    (
        "--token",
        "--bearer",
        "--oauth2-bearer",
        "--oauth-bearer",
        "--bearer-token",
        "--api-key",
        "--apikey",
        "--api_key",
        "--api-token",
        "--api_token",
        "--password",
        "--passwd",
        "--pass",
        "--secret",
        "--client-secret",
        "--access-token",
        "--refresh-token",
        "--auth-token",
        "--id-token",
        "--session-token",
        "--private-token",
        "--user",
        "--proxy-user",
        "--auth",
        "--basic-auth",
    )
)
_CREDENTIAL_COMMANDS = frozenset(("curl", "wget", "http", "https", "httpie", "aria2c", "sshpass"))
_WRAPPER_COMMANDS = frozenset(("sudo", "env", "timeout", "exec", "nohup"))

_PEM_KEYWORDS = (
    "PRIVATE KEY",
    "PUBLIC KEY",
    "CERTIFICATE",
    "PGP PRIVATE",
    "OPENSSH PRIVATE",
    "ENCRYPTED PRIVATE",
    "PKCS",
    "X509",
    "KEY",
)

_SIMPLE_TOKEN_PREFIXES = (
    ("github_pat_", 22, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")),
    ("ghp_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("gho_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("ghu_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("ghs_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("ghr_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("glpat-", 20, _IDENT_CHARS),
    ("gloas-", 20, _IDENT_CHARS),
    ("AIza", 20, _IDENT_CHARS),
    ("ya29.", 20, _IDENT_DOT_CHARS),
    ("xoxb-", 10, _IDENT_CHARS),
    ("xoxp-", 10, _IDENT_CHARS),
    ("xoxa-", 10, _IDENT_CHARS),
    ("xoxr-", 10, _IDENT_CHARS),
    ("xoxs-", 10, _IDENT_CHARS),
    ("xoxo-", 10, _IDENT_CHARS),
    ("xapp-", 10, _IDENT_CHARS),
    ("xai-", 20, _IDENT_CHARS),
    ("sk-proj-", 16, _IDENT_CHARS),
    ("sk-ant-", 16, _IDENT_CHARS),
    ("sk-live-", 16, _IDENT_CHARS),
    ("sk-test-", 16, _IDENT_CHARS),
    ("sk_live_", 16, _IDENT_CHARS),
    ("sk_test_", 16, _IDENT_CHARS),
    ("rk_live_", 16, _IDENT_CHARS),
    ("rk_test_", 16, _IDENT_CHARS),
    ("sk-", 20, _IDENT_CHARS),
    ("npm_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("pypi-", 20, _IDENT_CHARS),
    ("hf_", 20, frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")),
    ("mfa.", 20, _IDENT_CHARS),
)
_AWS_KEY_PREFIXES = ("AKIA", "ASIA", "AROA", "AIDA", "AGPA", "ANPA", "ANVA", "APKA")
_AWS_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_B64_URL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_DISCORD_FIRST = frozenset("MNO")
_WEBHOOK_NEEDLES = (
    "hooks.slack.com/services/",
    "hooks.slack.com\\/services\\/",
    "hooks.slack.com%2fservices%2f",
    "hooks.slack-gov.com/services/",
    "hooks.slack-gov.com\\/services\\/",
    "hooks.slack-gov.com%2fservices%2f",
    "discord.com/api/webhooks/",
    "discord.com\\/api\\/webhooks\\/",
    "discord.com%2fapi%2fwebhooks%2f",
    "discordapp.com/api/webhooks/",
    "discordapp.com\\/api\\/webhooks\\/",
    "discordapp.com%2fapi%2fwebhooks%2f",
)

_RAW_BARE_TERMS = frozenset(" \t\n/\\?#;\"'<>()[],=&{}")
_RAW_URI_DELIMS = frozenset("?&;#")
_ENC1_URI_DELIMS = frozenset(("3f", "26", "3b", "23"))

_FIELD_KEY_LAST_CHARS = frozenset(c for k in _SENSITIVE_FIELD_KEYS for c in (k[-1], k[-1].upper()))
_PARAM_KEY_LAST_CHARS = frozenset(
    c for k in (_SENSITIVE_PARAM_KEYS | _URI_ONLY_PARAM_KEYS) for c in (k[-1], k[-1].upper())
)

_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DER_RE = re.compile(r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/=]{37,}|(?:MC4CAQAw|MIGHAgEA|MHcCAQEE)[A-Za-z0-9+/=]{32,})")
_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:bearer|basic|digest|negotiate|ntlm|oauth|hoba|scram-sha-256|scram-sha-1|aws4-hmac-sha256)[ \t]+",
    re.IGNORECASE,
)
_AUTH_SIMPLE_VAL_RE = re.compile(r'[^ \t\n"\',;)}>]+')
_PARAM_SEP_RE = re.compile(r"=|%3[dD]|%253[dD]")
_PARAM_STOP_RE = re.compile(r'[&;# \t\n"\')>},]')
_PARAM_FULL_STOP_RE = re.compile(r'[&# \t\n"\')>},]')
_PARAM_STOP_ENC1_RE = re.compile(r'[&;# \t\n"\')>},]|%(?:26|3[bB]|23|20|09|0[aA]|0[dD]|22|27|29|3[eE]|7[dD]|2[cC])')
_PARAM_FULL_STOP_ENC1_RE = re.compile(r'[&# \t\n"\')>},]|%(?:26|23|20|09|0[aA]|0[dD]|22|27|29|3[eE]|7[dD]|2[cC])')
_PARAM_STOP_ENC2_RE = re.compile(
    r'[&;# \t\n"\')>},]|%(?:25)?(?:26|3[bB]|23|20|09|0[aA]|0[dD]|22|27|29|3[eE]|7[dD]|2[cC])'
)
_PARAM_FULL_STOP_ENC2_RE = re.compile(
    r'[&# \t\n"\')>},]|%(?:25)?(?:26|23|20|09|0[aA]|0[dD]|22|27|29|3[eE]|7[dD]|2[cC])'
)
_RAW_URI_OPENER_RE = re.compile(r":(?:/|\\/){2,}|(?<![A-Za-z0-9._/\\-])(?:/|\\/){2}")
_URI_OPENER_RE = re.compile(
    r"(?::|%3[aA]|%253[aA])(?:/|\\/|%2[fF]|%252[fF]){2,}|(?<![A-Za-z0-9._/\\-])(?:/|\\/|%2[fF]|%252[fF]){2}"
)
_RAW_AUTH_TERM_RE = re.compile(r'[/\?# \t\n"\'<>\]\),;}]|\\/')
_AUTH_TERM_RE = re.compile(
    r'[/\?# \t\n"\'<>\]\),;}]|\\/|%(?:25)?(?:2[fF]|3[fF]|23|20|09|0[aA]|0[dD]|22|27|3[cC]|3[eE]|29|5[dD]|2[cC]|3[bB]|7[dD])'
)
_BARE_AT_RE = re.compile(r"@|%40|%2540")
_RAW_BARE_TERM_RE = re.compile(r'[ \t\n/\\?#;"\'<>()\[\],=&{}]')
_BARE_TERM_RE = re.compile(
    r'[ \t\n/\\?#;"\'<>()\[\],=&{}]|%(?:25)?(?:2[fF]|3[fF]|23|20|09|0[aA]|0[dD]|22|27|3[cC]|3[eE]|29|5[dD]|2[cC]|3[bB]|7[dD]|26|3[dD]|5[bB]|28|7[bB])'
)
_CLI_TOK_RE = re.compile(r"[^ \t\n;|&=]+|[\n;|&=]")
_CLI_VAL_RE = re.compile(r"[^ \t\n;|&)}]+")
_TOKEN_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9._-])"
    r"(?:github_pat_|gh[pousr]_|gl(?:pat|oas)-|AIza|ya29\.|xox[bparsxo]-|xapp-|xai-|"
    r"sk-|sk_live_|sk_test_|rk_live_|rk_test_|npm_|pypi-|hf_|mfa\.|"
    r"AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|APKA|SG\.|eyJ|[MNO][A-Za-z0-9_-]{18,32}\.)"
    r"[A-Za-z0-9._-]+"
)
_UNQUOTED_STOP_RE = re.compile(r"[\n\\]")
_UNQUOTED_STRUCT_STOP_RE = re.compile(r'[\n\\,}"\']')
_BS_RUN_DQ_RE = re.compile(r'(\\+)"|"')
_BS_RUN_SQ_RE = re.compile(r"(\\+)'|'")
_WEBHOOK_STOP_CHARS = frozenset(" \t\n\"'?#&)]}>,;")


class _NeedleFinder:
    """Monotonic forward substring finder avoiding quadratic rescans."""

    __slots__ = ("_text", "_needle", "_hit")

    def __init__(self, text, needle):
        self._text = text
        self._needle = needle
        self._hit = text.find(needle)

    def next_from(self, start):
        if self._hit == -1:
            return -1
        if start <= self._hit:
            return self._hit
        self._hit = self._text.find(self._needle, start)
        return self._hit


def _coerce_text(value):
    if value is None:
        return ""
    if type(value) is str:
        return value
    if type(value) is bytes:
        return value.decode("utf-8", errors="replace")
    return str(value)


def _has_unsafe_char(text):
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            return True
    return False


def _validate_exact_str(value, name, max_len, allow_empty=False):
    if type(value) is not str:
        raise ValueError("%s must be a string" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length of %d" % (name, max_len))
    if _has_unsafe_char(value):
        raise ValueError("%s contains disallowed control or invisible characters" % name)
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % name)
    return value


def _validate_device(device):
    device = _validate_exact_str(device, "device", MAX_DEVICE_LEN)
    if device != device.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in device:
        raise ValueError("device must not contain '..'")
    if not _DEVICE_RE.fullmatch(device):
        raise ValueError("device contains disallowed characters")
    return device


def _validate_action(action):
    action = _validate_exact_str(action, "action", MAX_ACTION_LEN)
    if action.startswith("-"):
        raise ValueError("action must not start with '-'")
    if not _ACTION_RE.fullmatch(action):
        raise ValueError("action contains disallowed characters")
    return action


def _validate_data(data):
    if data is None:
        return None
    data = _validate_exact_str(data, "data", MAX_DATA_LEN, allow_empty=True)
    if data == "":
        return None
    if data != data.strip() or any(ch.isspace() for ch in data):
        raise ValueError("data must not contain whitespace")
    if data.startswith("-"):
        raise ValueError("data must not start with '-'")
    if any(ch in _DATA_FORBIDDEN_CHARS for ch in data):
        raise ValueError("data contains disallowed shell or quote characters")
    if not _URI_SCHEME_RE.match(data):
        raise ValueError("data must start with a valid URI scheme")
    return data


def _validate_mime_type(mime_type):
    if mime_type is None:
        return None
    mime_type = _validate_exact_str(mime_type, "mime_type", MAX_MIME_LEN, allow_empty=True)
    if mime_type == "":
        return None
    if mime_type.startswith("-"):
        raise ValueError("mime_type must not start with '-'")
    if not _MIME_RE.fullmatch(mime_type):
        raise ValueError("mime_type is invalid")
    return mime_type


def _validate_component(component):
    if component is None:
        return None
    component = _validate_exact_str(component, "component", MAX_COMPONENT_LEN, allow_empty=True)
    if component == "":
        return None
    if component.startswith("-"):
        raise ValueError("component must not start with '-'")
    if ".." in component:
        raise ValueError("component must not contain '..'")
    if not _COMPONENT_RE.fullmatch(component):
        raise ValueError("component must be in pkg/Activity format")
    return component


def _validate_extras(extras):
    if extras is None:
        return {}
    if type(extras) is not dict:
        raise ValueError("extras must be a dict")
    if len(extras) > MAX_EXTRAS_COUNT:
        raise ValueError("extras exceeds maximum entry count of %d" % MAX_EXTRAS_COUNT)
    validated = {}
    for key, value in extras.items():
        key = _validate_exact_str(key, "extras key", MAX_EXTRA_KEY_LEN)
        if key.startswith("-"):
            raise ValueError("extras key must not start with '-'")
        if not _EXTRA_KEY_RE.fullmatch(key):
            raise ValueError("extras key contains disallowed characters")
        if type(value) is bool:
            validated[key] = value
        elif type(value) is int:
            if abs(value).bit_length() > MAX_EXTRA_INT_BIT_LENGTH:
                raise ValueError("extras int value exceeds safe digit limit")
            validated[key] = value
        elif type(value) is float:
            if not math.isfinite(value):
                raise ValueError("extras float value must be finite")
            validated[key] = value
        elif type(value) is str:
            value = _validate_exact_str(value, "extras value", MAX_EXTRA_VALUE_LEN, allow_empty=True)
            if value.startswith("-") and not _NEG_DECIMAL_RE.fullmatch(value):
                raise ValueError("extras string value must not start with '-'")
            validated[key] = value
        else:
            raise ValueError("extras value must be bool, int, float, or str")
    return validated


def _validate_bool(value, name):
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % name)
    return value


def _validate_timeout(timeout):
    if type(timeout) is int:
        if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be between 1 and %d seconds" % MAX_TIMEOUT_SECONDS)
        return timeout
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be a finite number between 0 and %d seconds" % MAX_TIMEOUT_SECONDS)
        return timeout
    raise ValueError("timeout must be an int or float")


def _strip_controls(text):
    """Strip ANSI/CSI/OSC/DCS/C1 and Cc/Cf/Cs/Zl/Zp controls while preserving \n and \t."""
    if text.isascii() and _ASCII_CTRL_RE.search(text) is None:
        return text
    n = len(text)
    out = []
    emit = 0
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if emit < i:
                out.append(text[emit:i])
            i += 1
            if i >= n:
                emit = i
                break
            nxt = text[i]
            ncode = ord(nxt)
            if nxt == "[":
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt == "]":
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c == 0x07 or c == 0x9C:
                        i += 1
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    if c == 0x0A:
                        break
                    i += 1
            elif nxt in "PX^_":
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c == 0x9C:
                        i += 1
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    if c == 0x0A:
                        break
                    i += 1
            elif 0x20 <= ncode <= 0x7E:
                i += 1
            emit = i
            continue
        if code == 0x9B:
            if emit < i:
                out.append(text[emit:i])
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            emit = i
            continue
        if code == 0x9D:
            if emit < i:
                out.append(text[emit:i])
            i += 1
            while i < n:
                c = ord(text[i])
                if c == 0x07 or c == 0x9C:
                    i += 1
                    break
                if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                if c == 0x0A:
                    break
                i += 1
            emit = i
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):
            if emit < i:
                out.append(text[emit:i])
            i += 1
            while i < n:
                c = ord(text[i])
                if c == 0x9C:
                    i += 1
                    break
                if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                if c == 0x0A:
                    break
                i += 1
            emit = i
            continue
        if ch == "\n" or ch == "\t":
            i += 1
            continue
        if code <= 0x1F or 0x7F <= code <= 0x9F or unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            if emit < i:
                out.append(text[emit:i])
            i += 1
            emit = i
            continue
        i += 1
    if not out and emit == 0:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _redact_pem_and_der(text):
    if "-----" in text:
        lower = text.lower()
        if "-----begin " in lower:
            begin_finder = _NeedleFinder(lower, "-----begin ")
            end_finder = _NeedleFinder(lower, "-----end ")
            dash_finder = _NeedleFinder(text, "-----")
            n = len(text)
            out = []
            emit = 0
            pos = 0
            while pos < n:
                b = begin_finder.next_from(pos)
                if b == -1:
                    break
                label_start = b + 11
                hdr_close = dash_finder.next_from(label_start)
                if hdr_close == -1 or hdr_close - label_start > 96:
                    pos = label_start
                    continue
                label = text[label_start:hdr_close].upper()
                if "\n" in label or not any(kw in label for kw in _PEM_KEYWORDS):
                    pos = hdr_close + 5
                    continue
                e = end_finder.next_from(hdr_close + 5)
                if e == -1:
                    block_end = n
                else:
                    end_close = dash_finder.next_from(e + 9)
                    if end_close == -1 or end_close - (e + 9) > 96:
                        block_end = n
                    else:
                        block_end = end_close + 5
                out.append(text[emit:b])
                out.append(_REDACTED)
                emit = block_end
                pos = block_end
            if out:
                if emit < n:
                    out.append(text[emit:n])
                text = "".join(out)
    if "PuTTY" in text or "Putty" in text or "putty" in text or "PUTTY" in text:
        lower = text.lower()
        if "putty-user-key-file-" in lower:
            ppk_finder = _NeedleFinder(lower, "putty-user-key-file-")
            mac_finder = _NeedleFinder(lower, "private-mac:")
            hash_finder = _NeedleFinder(lower, "private-hash:")
            n = len(text)
            out = []
            emit = 0
            pos = 0
            while pos < n:
                b = ppk_finder.next_from(pos)
                if b == -1:
                    break
                ver_start = b + 20
                ver_end = ver_start
                while ver_end < n and ver_end - ver_start < 4 and text[ver_end].isdigit():
                    ver_end += 1
                if ver_end == ver_start or ver_end >= n or text[ver_end] != ":":
                    pos = ver_start
                    continue
                hdr_end = ver_end + 1
                m_mac = mac_finder.next_from(hdr_end)
                m_hash = hash_finder.next_from(hdr_end)
                if m_mac != -1 and (m_hash == -1 or m_mac < m_hash):
                    m_pos = m_mac
                    m_len = 12
                elif m_hash != -1:
                    m_pos = m_hash
                    m_len = 13
                else:
                    m_pos = -1
                    m_len = 0
                if m_pos == -1:
                    if b > 0 and text[b - 1] in ('"', "'") and "\\n" in text[b : min(n, b + 512)]:
                        ce, _after = _scan_quoted_value(text, b, text[b - 1], 0)
                        block_end = ce
                    else:
                        block_end = n
                else:
                    val_pos = m_pos + m_len
                    while val_pos < n and text[val_pos] in (" ", "\t"):
                        val_pos += 1
                    block_end = val_pos
                    while block_end < n and text[block_end] not in " \t\n\r\"'\\":
                        block_end += 1
                out.append(text[emit:b])
                out.append(_REDACTED)
                emit = block_end
                pos = block_end
            if out:
                if emit < n:
                    out.append(text[emit:n])
                text = "".join(out)
    if "MII" in text or "MC4CAQAw" in text or "MIGHAgEA" in text or "MHcCAQEE" in text:
        text = _DER_RE.sub(_REDACTED, text)
    return text


def _count_backslashes(text, pos):
    n = len(text)
    j = pos
    while j < n and text[j] == "\\":
        j += 1
    return j - pos


def _scan_quoted_value(text, start, quote_ch, quote_bs):
    """Scan a quoted or JSON-escaped quoted string linearly. Returns (content_end, after_quote)."""
    n = len(text)
    finder = _BS_RUN_DQ_RE if quote_ch == '"' else _BS_RUN_SQ_RE
    j = start
    while j < n:
        m = finder.search(text, j)
        if m is None:
            return n, n
        run = m.group(1)
        if run is None:
            pos = m.start()
            if quote_bs == 0:
                return pos, pos + 1
            return pos, pos
        bs = len(run)
        pos = m.start()
        qpos = m.end() - 1
        if quote_bs == 0:
            if bs % 2 == 0:
                return qpos, qpos + 1
            j = qpos + 1
            continue
        if bs == quote_bs:
            return pos, qpos + 1
        if bs % 2 == 0:
            return pos, pos
        if bs == 3 or (bs > quote_bs and (bs - quote_bs) % 2 == 0):
            j = qpos + 1
            continue
        return pos, qpos + 1
    return n, n


def _line_indent_len(text, line_start):
    n = len(text)
    j = line_start
    while j < n and text[j] in (" ", "\t"):
        j += 1
    return j - line_start


def _consume_indented_lines(text, pos, key_col, allow_blank):
    """Consume continuation lines indented strictly more than key_col in O(N)."""
    n = len(text)
    cur = pos
    last_consumed = pos
    while cur < n:
        nl = text.find("\n", cur)
        line_end = n if nl == -1 else nl
        indent = _line_indent_len(text, cur)
        content_start = cur + indent
        if content_start == line_end:
            if not allow_blank or nl == -1:
                break
            cur = nl + 1
            continue
        if indent <= key_col:
            break
        last_consumed = line_end
        if nl == -1:
            break
        cur = nl + 1
    return last_consumed


def _scan_unquoted_field_value(text, val_start, key_col, in_struct, allow_obs_fold):
    n = len(text)
    j = val_start
    if in_struct and val_start < n and text[val_start] == "[":
        depth = 0
        while j < n and text[j] != "\n":
            c = text[j]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
                if depth <= 0:
                    k = j + 1
                    while k < n and text[k] in (" ", "\t"):
                        k += 1
                    if k >= n or text[k] in (",", "}", "\n"):
                        return j + 1
                    j += 1
                    break
            j += 1
        else:
            return j
    stop_re = _UNQUOTED_STRUCT_STOP_RE if in_struct else _UNQUOTED_STOP_RE
    while j < n:
        m = stop_re.search(text, j)
        if m is None:
            j = n
            break
        pos = m.start()
        c = text[pos]
        if c == "\n":
            j = pos
            break
        if c == "\\":
            bs = _count_backslashes(text, pos)
            nxt = pos + bs
            if nxt < n and text[nxt] in ("r", "n") and bs % 2 == 1:
                esc_end = nxt + 1
                if nxt + 1 < n and text[nxt] == "r" and text[nxt + 1 : nxt + 2] == "\\":
                    bs2 = _count_backslashes(text, nxt + 1)
                    if bs2 % 2 == 1 and nxt + 1 + bs2 < n and text[nxt + 1 + bs2] == "n":
                        esc_end = nxt + 1 + bs2 + 1
                if esc_end < n and text[esc_end] in (" ", "\t"):
                    j = esc_end
                    continue
                return pos
            if nxt < n and text[nxt] in ('"', "'"):
                if in_struct and bs == 1:
                    return pos
                j = nxt + 1
                continue
            j = nxt
            continue
        return pos
    val_end = j
    if allow_obs_fold and j < n and text[j] == "\n":
        first_line = text[val_start:val_end].strip()
        is_block = bool(_YAML_BLOCK_SCALAR_RE.fullmatch(first_line))
        if is_block or first_line == "" or not in_struct:
            extended = _consume_indented_lines(text, j + 1, key_col, allow_blank=is_block)
            if extended > j + 1:
                return extended
    return val_end


def _redact_headers_and_fields(text):
    if ":" not in text:
        return text
    n = len(text)
    out = []
    emit = 0
    search_from = 0
    while search_from < n:
        sep = text.find(":", search_from)
        if sep == -1:
            break
        if sep + 1 < n and text[sep + 1] == ":":
            search_from = sep + 2
            continue
        p = sep
        while p > emit and sep - p < 16 and text[p - 1] in (" ", "\t"):
            p -= 1
        quote_ch = ""
        quote_bs = 0
        k_end = p
        if p > emit and text[p - 1] in ('"', "'"):
            quote_ch = text[p - 1]
            qpos = p - 1
            bs_start = qpos
            while bs_start > emit and qpos - bs_start < 8 and text[bs_start - 1] == "\\":
                bs_start -= 1
            quote_bs = qpos - bs_start
            k_end = bs_start
        if k_end <= emit or text[k_end - 1] not in _FIELD_KEY_LAST_CHARS:
            search_from = sep + 1
            continue
        k_start = k_end
        while k_start > emit and k_end - k_start <= 48 and text[k_start - 1] in _IDENT_CHARS:
            k_start -= 1
        k_len = k_end - k_start
        if k_len < 2 or k_len > 48:
            search_from = sep + 1
            continue
        if k_start > 0 and not quote_ch and text[k_start - 1] in _IDENT_CHARS:
            search_from = sep + 1
            continue
        raw_k = text[k_start:k_end]
        norm_key = raw_k.lower().replace("_", "-") if "_" in raw_k else raw_k.lower()
        if norm_key not in _SENSITIVE_FIELD_KEYS:
            if k_start > emit and text[k_start - 1] in (" ", "\t"):
                sp = k_start - 1
                while sp > emit and k_start - sp < 8 and text[sp - 1] in (" ", "\t"):
                    sp -= 1
                p_end = sp
                p_start = p_end
                while p_start > emit and k_end - p_start <= 48 and text[p_start - 1] in _IDENT_CHARS:
                    p_start -= 1
                if (
                    p_start < p_end
                    and k_end - p_start <= 48
                    and not (p_start > 0 and not quote_ch and text[p_start - 1] in _IDENT_CHARS)
                ):
                    two_word = text[p_start:p_end].lower().replace("_", "-") + "-" + norm_key
                    if two_word in _SENSITIVE_FIELD_KEYS:
                        k_start = p_start
                        norm_key = two_word
            if norm_key not in _SENSITIVE_FIELD_KEYS:
                search_from = sep + 1
                continue

        key_open_pos = k_start
        if quote_ch:
            if k_start == 0 or text[k_start - 1] != quote_ch:
                search_from = sep + 1
                continue
            obs_start = k_start - 1
            while obs_start > emit and (k_start - 1) - obs_start < 8 and text[obs_start - 1] == "\\":
                obs_start -= 1
            if (k_start - 1) - obs_start != quote_bs:
                search_from = sep + 1
                continue
            key_open_pos = obs_start

        val_start = sep + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1

        line_start = text.rfind("\n", 0, key_open_pos) + 1
        key_col = _line_indent_len(text, line_start)
        in_struct = bool(quote_ch)
        if not in_struct and key_open_pos > 0 and text[key_open_pos - 1] in ("{", ","):
            in_struct = True

        val_quote_ch = ""
        val_quote_bs = 0
        val_open_end = val_start
        if val_start < n:
            vc = text[val_start]
            if vc == "\\":
                vbs = _count_backslashes(text, val_start)
                if val_start + vbs < n and text[val_start + vbs] in ('"', "'"):
                    val_quote_bs = vbs
                    val_quote_ch = text[val_start + vbs]
                    val_open_end = val_start + vbs + 1
            elif vc in ('"', "'"):
                val_quote_ch = vc
                val_quote_bs = 0
                val_open_end = val_start + 1

        if val_quote_ch:
            content_end, after_val = _scan_quoted_value(text, val_open_end, val_quote_ch, val_quote_bs)
            if content_end > val_open_end:
                out.append(text[emit:val_open_end])
                out.append(_REDACTED)
                if after_val > content_end:
                    out.append(text[content_end:after_val])
                emit = after_val
            search_from = after_val
            continue

        if val_start >= n or text[val_start] == "\n":
            if val_start < n and text[val_start] == "\n":
                extended = _consume_indented_lines(text, val_start + 1, key_col, allow_blank=False)
                if extended > val_start + 1:
                    out.append(text[emit : sep + 1])
                    out.append(" " + _REDACTED)
                    emit = extended
                    search_from = extended
                    continue
            search_from = val_start
            continue

        val_end = _scan_unquoted_field_value(
            text, val_start, key_col, in_struct=in_struct, allow_obs_fold=not in_struct
        )
        out.append(text[emit:val_start])
        out.append(_REDACTED)
        emit = val_end
        search_from = val_end

    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


_AUTH_SCHEME_WORDS = frozenset(
    (
        "bearer",
        "basic",
        "digest",
        "negotiate",
        "ntlm",
        "oauth",
        "hoba",
        "scram-sha-256",
        "scram-sha-1",
        "aws4-hmac-sha256",
    )
)


def _match_redacted_marker_at(text, pos):
    n = len(text)
    if pos >= n:
        return -1
    ch = text[pos]
    if ch == "[":
        if text.startswith(_REDACTED, pos):
            return pos + 10
        return -1
    if ch == "%":
        low = text[pos : pos + 18].lower()
        if low.startswith("%5bredacted%5d"):
            return pos + 14
        if low.startswith("%255bredacted%255d"):
            return pos + 18
    return -1


def _is_redacted_marker_ending_at(text, tpos, tstr):
    if tstr == "]":
        return tpos >= 9 and text[tpos - 9 : tpos + 1] == _REDACTED
    low = tstr.lower()
    if low == "%5d":
        return tpos >= 11 and text[tpos - 11 : tpos + 3].lower() == "%5bredacted%5d"
    if low == "%255d":
        return tpos >= 13 and text[tpos - 13 : tpos + 5].lower() == "%255bredacted%255d"
    return False


def _is_smuggled_secret_token(tok):
    if not tok:
        return False
    if _match_redacted_marker_at(tok, 0) != -1:
        return True
    if "=" in tok or tok.endswith(":") or tok[0] in ("-", '"', "'", "(", "{", "<"):
        return False
    low = tok.lower()
    if low in _AUTH_SCHEME_WORDS:
        return False
    if low.startswith(("http://", "https://", "ftp://", "ws://", "wss://", "http/")):
        return "@" in tok or "%40" in low
    if "@" in tok or "%40" in low:
        return True
    has_digit = False
    has_lower = False
    has_inner_upper = False
    has_upper = False
    has_sym = False
    for idx, ch in enumerate(tok):
        if "0" <= ch <= "9":
            has_digit = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            has_upper = True
            if idx > 0:
                has_inner_upper = True
        elif ch in ("_", "/", "+", ":", "%"):
            has_sym = True
    if has_digit and (has_lower or has_upper or len(tok) >= 4):
        return True
    if has_inner_upper and has_lower:
        return True
    if has_sym:
        return True
    if has_upper and not has_lower and len(tok) >= 8:
        return True
    return False


def _consume_auth_scheme_value(text, start, multi_kv):
    n = len(text)
    if start < n and text[start] == "\\":
        bs = _count_backslashes(text, start)
        if start + bs < n and text[start + bs] in ('"', "'"):
            content_end, after = _scan_quoted_value(text, start + bs + 1, text[start + bs], bs)
            return start + bs + 1, content_end, after
    if start < n and text[start] in ('"', "'"):
        content_end, after = _scan_quoted_value(text, start + 1, text[start], 0)
        return start + 1, content_end, after

    m = _AUTH_SIMPLE_VAL_RE.match(text, start)
    j = start if m is None else m.end()
    if multi_kv:
        if j < n and text[j] in ('"', "'"):
            _ce, j = _scan_quoted_value(text, j + 1, text[j], 0)
        while j < n and text[j] not in ("\n", "}", ">", ";", ")"):
            if text[j] == ",":
                j += 1
                while j < n and text[j] in (" ", "\t"):
                    j += 1
                continue
            if text[j] in (" ", "\t"):
                k = j
                while k < n and text[k] in (" ", "\t"):
                    k += 1
                m2 = k
                while m2 < n and text[m2] in _IDENT_CHARS:
                    m2 += 1
                if m2 > k and m2 < n and text[m2] == "=":
                    j = m2 + 1
                    if j < n and text[j] in ('"', "'"):
                        _ce, j = _scan_quoted_value(text, j + 1, text[j], 0)
                        continue
                    mv = _AUTH_SIMPLE_VAL_RE.match(text, j)
                    j = j if mv is None else mv.end()
                    if j < n and text[j] in ('"', "'"):
                        _ce, j = _scan_quoted_value(text, j + 1, text[j], 0)
                    continue
                break
            if text[j] in ('"', "'"):
                _ce, j = _scan_quoted_value(text, j + 1, text[j], 0)
                continue
            m3 = _AUTH_SIMPLE_VAL_RE.match(text, j)
            if m3 is None:
                break
            j = m3.end()
    elif j > start:
        while j < n and text[j] in (" ", "\t"):
            k = j
            while k < n and text[k] in (" ", "\t"):
                k += 1
            if k >= n:
                break
            mn = _AUTH_SIMPLE_VAL_RE.match(text, k)
            if mn is None:
                break
            if _is_smuggled_secret_token(text[k : mn.end()]):
                j = mn.end()
                continue
            break
    return start, j, j


def _redact_auth_schemes(text):
    n = len(text)
    out = []
    emit = 0
    pos = 0
    while pos < n:
        m = _AUTH_SCHEME_RE.search(text, pos)
        if m is None:
            break
        ws = m.end()
        if ws >= n or text[ws] == "\n":
            pos = ws
            continue
        word = m.group(0).rstrip(" \t").lower()
        r_start, r_end, after = _consume_auth_scheme_value(text, ws, multi_kv=word in _MULTI_KV_AUTH_SCHEMES)
        if r_end > r_start:
            out.append(text[emit:r_start])
            out.append(_REDACTED)
            if after > r_end:
                out.append(text[r_end:after])
            emit = after
            pos = after
            continue
        pos = ws
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _has_uri_delim_before(text, pos):
    if pos <= 0:
        return False
    if text[pos - 1] in _RAW_URI_DELIMS:
        return True
    if pos >= 3 and text[pos - 3] == "%" and text[pos - 2 : pos].lower() in _ENC1_URI_DELIMS:
        return True
    if pos >= 5 and text[pos - 5 : pos - 2] == "%25" and text[pos - 2 : pos].lower() in _ENC1_URI_DELIMS:
        return True
    return False


def _skip_param_spaces(text, pos, sep_len):
    n = len(text)
    k = pos
    while k < n:
        ch = text[k]
        if ch in (" ", "\t"):
            k += 1
            continue
        if sep_len >= 3 and ch == "%":
            low = text[k : k + 5].lower()
            if sep_len >= 5 and low in ("%2520", "%2509"):
                k += 5
                continue
            if low[:3] in ("%20", "%09"):
                k += 3
                continue
        break
    return k


def _strip_dbl_slash_prefix(val):
    if val.startswith("//"):
        return True, val[2:]
    if val.startswith("\\/\\/"):
        return True, val[4:]
    if val[0] == "%":
        low = val[:10].lower()
        if low.startswith("%2f%2f"):
            return True, val[6:]
        if low.startswith("%252f%252f"):
            return True, val[10:]
    return False, val


def _consume_param_unquoted_end(text, val_start, sep_len, stop_re):
    n = len(text)
    sm = stop_re.search(text, val_start)
    j = n if sm is None else sm.start()
    val = text[val_start:j]
    if not val:
        return j
    had_dbl_slash, rest = _strip_dbl_slash_prefix(val)
    if had_dbl_slash and not rest:
        k = _skip_param_spaces(text, j, sep_len)
        m_end = _match_redacted_marker_at(text, k)
        if m_end != -1:
            sm2 = stop_re.search(text, m_end)
            j = n if sm2 is None else sm2.start()
        else:
            had_dbl_slash = False
    elif had_dbl_slash and _match_redacted_marker_at(rest, 0) == -1:
        had_dbl_slash = False

    while j < n:
        k = _skip_param_spaces(text, j, sep_len)
        if k == j or k >= n:
            break
        sm_next = stop_re.search(text, k)
        next_end = n if sm_next is None else sm_next.start()
        next_tok = text[k:next_end]
        if not next_tok:
            break
        if _is_smuggled_secret_token(next_tok):
            j = next_end
            continue
        if had_dbl_slash and "=" not in next_tok and not next_tok.endswith(":") and not next_tok.startswith("-"):
            j = next_end
            had_dbl_slash = False
            continue
        break
    return j


def _redact_params(text):
    has_pct = "%" in text
    if "=" not in text and not has_pct:
        return text
    n = len(text)
    out = []
    emit = 0
    pos = 0
    if not has_pct:
        while pos < n:
            sep_start = text.find("=", pos)
            if sep_start == -1:
                break
            if sep_start + 1 < n and text[sep_start + 1] == "=":
                pos = sep_start + 2
                continue
            if sep_start <= emit or text[sep_start - 1] not in _PARAM_KEY_LAST_CHARS:
                pos = sep_start + 1
                continue
            k_start = sep_start
            while k_start > emit and sep_start - k_start <= 48 and text[k_start - 1] in _IDENT_CHARS:
                k_start -= 1
            k_len = sep_start - k_start
            if k_len < 3 or k_len > 48:
                pos = sep_start + 1
                continue
            if k_start > 0 and text[k_start - 1] in _IDENT_CHARS:
                pos = sep_start + 1
                continue
            raw_key = text[k_start:sep_start]
            norm_key = raw_key.lower().replace("-", "_") if "-" in raw_key else raw_key.lower()
            if norm_key not in _SENSITIVE_PARAM_KEYS:
                if not (norm_key in _URI_ONLY_PARAM_KEYS and k_start > 0 and text[k_start - 1] in _RAW_URI_DELIMS):
                    pos = sep_start + 1
                    continue
            val_start = sep_start + 1
            if val_start < n and text[val_start] in ('"', "'"):
                ce, after = _scan_quoted_value(text, val_start + 1, text[val_start], 0)
                if ce > val_start + 1:
                    out.append(text[emit : val_start + 1])
                    out.append(_REDACTED)
                    if after > ce:
                        out.append(text[ce:after])
                    emit = after
                pos = after
                continue
            if val_start < n and text[val_start] == "\\":
                bs = _count_backslashes(text, val_start)
                if val_start + bs < n and text[val_start + bs] in ('"', "'"):
                    ce, after = _scan_quoted_value(text, val_start + bs + 1, text[val_start + bs], bs)
                    if ce > val_start + bs + 1:
                        out.append(text[emit : val_start + bs + 1])
                        out.append(_REDACTED)
                        if after > ce:
                            out.append(text[ce:after])
                        emit = after
                    pos = after
                    continue
            stop_re = _PARAM_FULL_STOP_RE if norm_key in _URI_PARAM_FULL_KEYS else _PARAM_STOP_RE
            j = _consume_param_unquoted_end(text, val_start, 1, stop_re)
            if j > val_start:
                out.append(text[emit:val_start])
                out.append(_REDACTED)
                emit = j
            pos = j
    else:
        while pos < n:
            m = _PARAM_SEP_RE.search(text, pos)
            if m is None:
                break
            sep_start = m.start()
            sep_str = m.group(0)
            sep_len = len(sep_str)
            if sep_len == 1 and sep_start + 1 < n and text[sep_start + 1] == "=":
                pos = sep_start + 2
                continue
            k_start = sep_start
            while k_start > emit and sep_start - k_start <= 64:
                if _has_uri_delim_before(text, k_start):
                    break
                if (
                    k_start - 5 >= emit
                    and text[k_start - 5 : k_start - 2] == "%25"
                    and text[k_start - 2 : k_start].lower() in ("5f", "2d")
                ):
                    k_start -= 5
                    continue
                if (
                    k_start - 3 >= emit
                    and text[k_start - 3] == "%"
                    and text[k_start - 2 : k_start].lower() in ("5f", "2d")
                ):
                    k_start -= 3
                    continue
                if text[k_start - 1] in _IDENT_CHARS:
                    k_start -= 1
                    continue
                break
            if k_start == sep_start or sep_start - k_start > 64:
                pos = sep_start + sep_len
                continue
            after_uri_delim = _has_uri_delim_before(text, k_start)
            if k_start > 0 and text[k_start - 1] in _IDENT_CHARS and not after_uri_delim:
                pos = sep_start + sep_len
                continue
            raw_key = text[k_start:sep_start].lower()
            if "%" in raw_key:
                raw_key = raw_key.replace("%255f", "_").replace("%5f", "_").replace("%252d", "_").replace("%2d", "_")
            norm_key = raw_key.replace("-", "_")
            if norm_key not in _SENSITIVE_PARAM_KEYS and not (norm_key in _URI_ONLY_PARAM_KEYS and after_uri_delim):
                pos = sep_start + sep_len
                continue
            val_start = sep_start + sep_len
            if val_start < n and text[val_start] in ('"', "'"):
                ce, after = _scan_quoted_value(text, val_start + 1, text[val_start], 0)
                if ce > val_start + 1:
                    out.append(text[emit : val_start + 1])
                    out.append(_REDACTED)
                    if after > ce:
                        out.append(text[ce:after])
                    emit = after
                pos = after
                continue
            if val_start < n and text[val_start] == "\\":
                bs = _count_backslashes(text, val_start)
                if val_start + bs < n and text[val_start + bs] in ('"', "'"):
                    ce, after = _scan_quoted_value(text, val_start + bs + 1, text[val_start + bs], bs)
                    if ce > val_start + bs + 1:
                        out.append(text[emit : val_start + bs + 1])
                        out.append(_REDACTED)
                        if after > ce:
                            out.append(text[ce:after])
                        emit = after
                    pos = after
                    continue
            full_uri_val = norm_key in _URI_PARAM_FULL_KEYS
            if sep_len == 1:
                stop_re = _PARAM_FULL_STOP_RE if full_uri_val else _PARAM_STOP_RE
            elif sep_len == 3:
                stop_re = _PARAM_FULL_STOP_ENC1_RE if full_uri_val else _PARAM_STOP_ENC1_RE
            else:
                stop_re = _PARAM_FULL_STOP_ENC2_RE if full_uri_val else _PARAM_STOP_ENC2_RE
            j = _consume_param_unquoted_end(text, val_start, sep_len, stop_re)
            if j > val_start:
                out.append(text[emit:val_start])
                out.append(_REDACTED)
                emit = j
            pos = j
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _find_last_at(text, start, end):
    last = text.rfind("@", start, end)
    if "%" in text[start:end]:
        p1 = text.rfind("%40", start, end)
        p2 = text.rfind("%2540", start, end)
        if p1 > last:
            last = p1
        if p2 > last:
            last = p2
    return last


def _is_slash_term(tstr):
    if tstr in ("/", "\\/"):
        return True
    low = tstr.lower()
    return low in ("%2f", "%252f")


def _match_slash_at(text, pos):
    n = len(text)
    if pos >= n:
        return -1
    ch = text[pos]
    if ch == "/":
        return pos + 1
    if ch == "\\" and pos + 1 < n and text[pos + 1] == "/":
        return pos + 2
    if ch == "%":
        low = text[pos : pos + 5].lower()
        if low.startswith("%2f"):
            return pos + 3
        if low.startswith("%252f"):
            return pos + 5
    return -1


def _ends_with_at_or_colon(text, pos, floor):
    if pos - 1 >= floor and text[pos - 1] in ("@", ":"):
        return True
    if pos - 3 >= floor and text[pos - 3] == "%" and text[pos - 2 : pos].lower() in ("40", "3a"):
        return True
    if pos - 5 >= floor and text[pos - 5 : pos - 2] == "%25" and text[pos - 2 : pos].lower() in ("40", "3a"):
        return True
    return False


def _skip_uri_hspaces(text, pos):
    n = len(text)
    k = pos
    while k < n:
        ch = text[k]
        if ch in (" ", "\t"):
            k += 1
            continue
        if ch == "%":
            low = text[k : k + 5].lower()
            if low in ("%2520", "%2509"):
                k += 5
                continue
            if low[:3] in ("%20", "%09"):
                k += 3
                continue
        break
    return k


def _next_at_from(finders, pos):
    best_pos = -1
    best_len = 0
    for flen, finder in finders:
        hit = finder.next_from(pos)
        if hit != -1 and (best_pos == -1 or hit < best_pos):
            best_pos = hit
            best_len = flen
    return best_pos, best_len


def _reaches_at_cleanly(text, start, limit, term_re, has_pct):
    cur = start
    while cur < limit:
        m = term_re.search(text, cur, limit)
        if m is None:
            return True
        tpos = m.start()
        tstr = m.group(0)
        if _is_redacted_marker_ending_at(text, tpos, tstr):
            cur = m.end()
            continue
        if tstr == "/" or tstr == "\\/" or (has_pct and _is_slash_term(tstr)):
            ends_ok = (
                (tpos - 1 >= start and text[tpos - 1] in ("@", ":"))
                if not has_pct
                else _ends_with_at_or_colon(text, tpos, start)
            )
            if ends_ok and _match_slash_at(text, m.end()) == -1:
                cur = m.end()
                continue
        return False
    return True


def _find_uri_auth_end(text, auth_start, at_finders, term_re, has_pct, has_red):
    n = len(text)
    cur = auth_start
    # Allow leading space(s) immediately before [REDACTED] (e.g. "// [REDACTED] <S>@host").
    if has_red:
        k0 = _skip_uri_hspaces(text, cur)
        if k0 > cur:
            m0 = _match_redacted_marker_at(text, k0)
            if m0 != -1:
                cur = m0
                while True:
                    k1 = _skip_uri_hspaces(text, cur)
                    if k1 == cur:
                        break
                    m1 = _match_redacted_marker_at(text, k1)
                    if m1 != -1:
                        cur = m1
                        continue
                    nxt_at, _alen = _next_at_from(at_finders, k1)
                    if nxt_at != -1 and _reaches_at_cleanly(text, k1, nxt_at, term_re, has_pct):
                        cur = k1
                    else:
                        return cur
                    break
    while cur < n:
        tm = term_re.search(text, cur)
        if tm is None:
            return n
        tpos = tm.start()
        tend = tm.end()
        tstr = tm.group(0)
        if (
            has_red
            and (tstr == "]" or (has_pct and tstr[0] == "%"))
            and _is_redacted_marker_ending_at(text, tpos, tstr)
        ):
            cur = tend
            while True:
                k = _skip_uri_hspaces(text, cur)
                if k == cur:
                    break
                mk = _match_redacted_marker_at(text, k)
                if mk != -1:
                    cur = mk
                    continue
                nxt_at, _alen = _next_at_from(at_finders, k)
                if nxt_at != -1 and _reaches_at_cleanly(text, k, nxt_at, term_re, has_pct):
                    cur = k
                else:
                    return cur
                break
            continue
        if tstr == "/" or tstr == "\\/" or (has_pct and _is_slash_term(tstr)):
            ends_ok = (
                (tpos > auth_start and text[tpos - 1] in ("@", ":"))
                if not has_pct
                else _ends_with_at_or_colon(text, tpos, auth_start)
            )
            if ends_ok and _match_slash_at(text, tend) == -1:
                nxt_at, alen = _next_at_from(at_finders, tend)
                if nxt_at != -1 and _reaches_at_cleanly(text, tend, nxt_at, term_re, has_pct):
                    cur = nxt_at + alen
                    continue
        return tpos
    return n


def _redact_uri_userinfo(text):
    has_at = "@" in text
    has_pct = "%" in text
    if not has_at and not has_pct:
        return text
    at_finders = []
    if has_at:
        at_finders.append((1, _NeedleFinder(text, "@")))
    if has_pct:
        if "%40" in text:
            at_finders.append((3, _NeedleFinder(text, "%40")))
        if "%2540" in text:
            at_finders.append((5, _NeedleFinder(text, "%2540")))
    if not at_finders:
        return text
    opener_re = _URI_OPENER_RE if has_pct else _RAW_URI_OPENER_RE
    term_re = _AUTH_TERM_RE if has_pct else _RAW_AUTH_TERM_RE
    has_red = "REDACTED" in text or (has_pct and "redacted" in text.lower())
    single_at_finder = at_finders[0][1] if (not has_pct and len(at_finders) == 1) else None
    n = len(text)
    out = []
    emit = 0
    pos = 0
    while pos < n:
        if single_at_finder is not None:
            if single_at_finder.next_from(pos) == -1:
                break
        else:
            nxt_any, _alen = _next_at_from(at_finders, pos)
            if nxt_any == -1:
                break
        m = opener_re.search(text, pos)
        if m is None:
            break
        auth_start = m.end()
        if not has_red and not has_pct:
            tm = term_re.search(text, auth_start)
            if tm is None:
                auth_end = n
            else:
                tpos = tm.start()
                tstr = tm.group(0)
                if (
                    (tstr == "/" or tstr == "\\/")
                    and tpos > auth_start
                    and text[tpos - 1] in ("@", ":")
                    and _match_slash_at(text, tm.end()) == -1
                ):
                    auth_end = _find_uri_auth_end(text, auth_start, at_finders, term_re, False, False)
                else:
                    auth_end = tpos
            last_at = text.rfind("@", auth_start, auth_end)
        else:
            auth_end = _find_uri_auth_end(text, auth_start, at_finders, term_re, has_pct, has_red)
            last_at = _find_last_at(text, auth_start, auth_end) if has_pct else text.rfind("@", auth_start, auth_end)
        if last_at > auth_start:
            out.append(text[emit:auth_start])
            out.append(_REDACTED)
            emit = last_at
        pos = auth_end
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _find_first_colon(text, start, end):
    first = text.find(":", start, end)
    if "%" in text[start:end]:
        low = text[start:end].lower()
        p1 = low.find("%3a")
        p2 = low.find("%253a")
        if p1 != -1:
            abs_p1 = start + p1
            if first == -1 or abs_p1 < first:
                first = abs_p1
        if p2 != -1:
            abs_p2 = start + p2
            if first == -1 or abs_p2 < first:
                first = abs_p2
    return first


def _find_bare_seg_end(text, start, term_re):
    n = len(text)
    cur = start
    while cur < n:
        tm = term_re.search(text, cur)
        if tm is None:
            return n
        if _is_redacted_marker_ending_at(text, tm.start(), tm.group(0)):
            cur = tm.end()
            continue
        return tm.start()
    return n


def _redact_bare_userinfo(text):
    first_at = text.find("@")
    has_pct = "%" in text
    if first_at == -1 and not has_pct:
        return text
    if not has_pct and ":" not in text and text.find("@", first_at + 1) == -1:
        return text
    term_re = _BARE_TERM_RE if has_pct else _RAW_BARE_TERM_RE
    has_red = "REDACTED" in text or (has_pct and "redacted" in text.lower())
    n = len(text)
    out = []
    emit = 0
    scanned_end = 0
    while scanned_end < n:
        if not has_pct:
            at_pos = text.find("@", scanned_end)
            if at_pos == -1:
                break
            at_end = at_pos + 1
        else:
            m = _BARE_AT_RE.search(text, scanned_end)
            if m is None:
                break
            at_pos = m.start()
            at_end = m.end()
        if has_red and at_pos >= 12 and text[at_pos - 10 : at_pos] == _REDACTED:
            if text[at_pos - 12 : at_pos - 10] == "//" or (
                has_pct and at_pos >= 16 and text[at_pos - 16 : at_pos - 10].lower() == "%2f%2f"
            ):
                scanned_end = at_end
                continue
        tm = term_re.search(text, at_end)
        tok_end = n if tm is None else tm.start()
        if has_red and tm is not None and _is_redacted_marker_ending_at(text, tm.start(), tm.group(0)):
            tok_end = _find_bare_seg_end(text, tm.end(), term_re)
        elif (
            tm is not None
            and tok_end == at_end
            and (tm.group(0) in ("/", "\\/") or (has_pct and _is_slash_term(tm.group(0))))
            and _match_slash_at(text, tm.end()) == -1
        ):
            cand_end = _find_bare_seg_end(text, tm.end(), term_re)
            if (_find_last_at(text, tm.end(), cand_end) if has_pct else text.rfind("@", tm.end(), cand_end)) != -1:
                tok_end = cand_end

        tok_start = at_pos
        while tok_start > scanned_end:
            ch = text[tok_start - 1]
            if ch not in _RAW_BARE_TERMS:
                tok_start -= 1
                continue
            if (
                has_red
                and ch == "]"
                and tok_start - 10 >= scanned_end
                and text[tok_start - 10 : tok_start] == _REDACTED
            ):
                tok_start -= 10
                continue
            if (
                ch == "/"
                and _match_slash_at(text, tok_start) == -1
                and _ends_with_at_or_colon(text, tok_start - 1, scanned_end)
            ):
                # Step across a single slash immediately preceded by : or @ (e.g. alice:/<S>@host).
                if not (tok_start - 2 >= scanned_end and text[tok_start - 2] == "/"):
                    tok_start -= 1
                    continue
            break
        if has_pct and "%" in text[tok_start:at_pos]:
            lm = None
            for bm in _BARE_TERM_RE.finditer(text, tok_start, at_pos):
                bstr = bm.group(0)
                if _is_redacted_marker_ending_at(text, bm.start(), bstr):
                    continue
                if (
                    _is_slash_term(bstr)
                    and _match_slash_at(text, bm.end()) == -1
                    and _ends_with_at_or_colon(text, bm.start(), tok_start)
                ):
                    continue
                lm = bm
            if lm is not None:
                tok_start = lm.end()

        first_colon = _find_first_colon(text, tok_start, at_pos) if has_pct else text.find(":", tok_start, at_pos)
        last_at = _find_last_at(text, tok_start, tok_end) if has_pct else text.rfind("@", tok_start, tok_end)
        if last_at != -1:
            at_len = (
                1
                if not has_pct
                else (
                    5 if text[last_at : last_at + 5] == "%2540" else (3 if text[last_at : last_at + 3] == "%40" else 1)
                )
            )
            host = text[last_at + at_len : tok_end]
            has_host = bool(host) and any(c.isalnum() for c in host)
            has_at_slash_path = not host and _match_slash_at(text, last_at + at_len) != -1
            if first_colon != -1 and tok_start < first_colon < last_at:
                scheme = text[tok_start:first_colon].lower()
                if scheme not in _NON_USERINFO_SCHEMES and (has_host or has_at_slash_path):
                    out.append(text[emit:tok_start])
                    out.append(_REDACTED)
                    emit = last_at
            elif first_colon == -1 and tok_start < at_pos < last_at and (has_host or has_at_slash_path):
                out.append(text[emit:tok_start])
                out.append(_REDACTED)
                emit = last_at
        scanned_end = tok_end if tok_end > at_end else at_end
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _consume_cli_value(text, start):
    n = len(text)
    if start < n and text[start] in ('"', "'"):
        ce, after = _scan_quoted_value(text, start + 1, text[start], 0)
        return start + 1, ce, after
    if start < n and text[start] == "\\":
        bs = _count_backslashes(text, start)
        if start + bs < n and text[start + bs] in ('"', "'"):
            ce, after = _scan_quoted_value(text, start + bs + 1, text[start + bs], bs)
            return start + bs + 1, ce, after
    m = _CLI_VAL_RE.match(text, start)
    end = start if m is None else m.end()
    return start, end, end


def _redact_cli_flags(text):
    if "-" not in text:
        return text
    n = len(text)
    out = []
    emit = 0
    pos = 0
    cmd_word = ""
    while pos < n:
        m = _CLI_TOK_RE.search(text, pos)
        if m is None:
            break
        tok_start = m.start()
        j = m.end()
        tok = m.group(0)
        if tok in ("\n", ";", "|", "&"):
            cmd_word = ""
            pos = j
            continue
        if tok == "=":
            pos = j
            continue
        if not cmd_word and not tok.startswith("-"):
            base = tok.rsplit("/", 1)[-1].lower()
            if base not in _WRAPPER_COMMANDS:
                cmd_word = base
            pos = j
            continue
        tok_low = tok.lower()
        if tok_low in _LONG_CLI_FLAGS:
            if j < n and text[j] == "=":
                val_start = j + 1
            else:
                val_start = j
                while val_start < n and text[val_start] in (" ", "\t"):
                    val_start += 1
            if val_start < n and text[val_start] != "\n":
                rs, re_pos, after = _consume_cli_value(text, val_start)
                val_text = text[rs:re_pos]
                if tok_low == "--user" and ":" not in val_text and _DIGITS_RE.fullmatch(val_text):
                    if cmd_word not in _CREDENTIAL_COMMANDS:
                        pos = after
                        continue
                if re_pos > rs:
                    out.append(text[emit:rs])
                    out.append(_REDACTED)
                    if after > re_pos:
                        out.append(text[re_pos:after])
                    emit = after
                    pos = after
                    continue
        elif tok in ("-u", "-U"):
            if j < n and text[j] == "=":
                val_start = j + 1
            else:
                val_start = j
                while val_start < n and text[val_start] in (" ", "\t"):
                    val_start += 1
            if val_start < n and text[val_start] != "\n":
                rs, re_pos, after = _consume_cli_value(text, val_start)
                val_text = text[rs:re_pos]
                if cmd_word in _CREDENTIAL_COMMANDS or ":" in val_text:
                    if re_pos > rs:
                        out.append(text[emit:rs])
                        out.append(_REDACTED)
                        if after > re_pos:
                            out.append(text[re_pos:after])
                        emit = after
                        pos = after
                        continue
                pos = after
                continue
        elif len(tok) > 2 and tok[:2] in ("-u", "-U") and (":" in tok[2:] or cmd_word in _CREDENTIAL_COMMANDS):
            out.append(text[emit : tok_start + 2])
            out.append(_REDACTED)
            emit = j
            pos = j
            continue
        pos = j
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _is_discord_token(tok):
    if len(tok) < 52 or tok[0] not in _DISCORD_FIRST:
        return False
    p1 = tok.find(".")
    if p1 < 19 or p1 > 33:
        return False
    p2 = tok.find(".", p1 + 1)
    if p2 == -1 or p2 - p1 - 1 < 6 or len(tok) - p2 - 1 < 25:
        return False
    return (
        all(c in _B64_URL_CHARS for c in tok[:p1])
        and all(c in _B64_URL_CHARS for c in tok[p1 + 1 : p2])
        and all(c in _B64_URL_CHARS for c in tok[p2 + 1 :])
    )


def _is_jwt(tok):
    if not tok.startswith("eyJ"):
        return False
    p1 = tok.find(".")
    if p1 < 8 or not tok.startswith("eyJ", p1 + 1):
        return False
    p2 = tok.find(".", p1 + 1)
    if p2 == -1 or p2 - p1 - 1 < 8 or len(tok) - p2 - 1 < 10:
        return False
    return (
        all(c in _B64_URL_CHARS for c in tok[:p1])
        and all(c in _B64_URL_CHARS for c in tok[p1 + 1 : p2])
        and all(c in _B64_URL_CHARS for c in tok[p2 + 1 :])
    )


def _is_sendgrid_token(tok):
    if not tok.startswith("SG."):
        return False
    p2 = tok.find(".", 3)
    if p2 == -1 or p2 - 3 < 16 or len(tok) - p2 - 1 < 16:
        return False
    return all(c in _B64_URL_CHARS for c in tok[3:p2]) and all(c in _B64_URL_CHARS for c in tok[p2 + 1 :])


def _matches_known_token(tok):
    if _is_jwt(tok) or _is_discord_token(tok) or _is_sendgrid_token(tok):
        return True
    if len(tok) == 20 and tok[:4] in _AWS_KEY_PREFIXES and all(c in _AWS_ALNUM for c in tok[4:]):
        return True
    for prefix, min_tail, allowed in _SIMPLE_TOKEN_PREFIXES:
        if tok.startswith(prefix):
            tail = tok[len(prefix) :]
            if len(tail) >= min_tail and all(c in allowed for c in tail):
                return True
    return False


def _redact_token_prefixes(text):
    if (
        "slack" in text
        or "SLACK" in text
        or "discord" in text
        or "DISCORD" in text
        or "Slack" in text
        or "Discord" in text
    ):
        lower = text.lower()
        if "slack" in lower or "discord" in lower:
            finders = [_NeedleFinder(lower, needle) for needle in _WEBHOOK_NEEDLES]
            n = len(text)
            out = []
            emit = 0
            pos = 0
            while pos < n:
                best_idx = -1
                best_len = 0
                for needle, finder in zip(_WEBHOOK_NEEDLES, finders):
                    hit = finder.next_from(pos)
                    if hit != -1 and (best_idx == -1 or hit < best_idx):
                        best_idx = hit
                        best_len = len(needle)
                if best_idx == -1:
                    break
                s_start = best_idx + best_len
                if text.startswith(_REDACTED, s_start):
                    k = s_start + len(_REDACTED)
                    if k >= n or text[k] in _WEBHOOK_STOP_CHARS:
                        pos = k
                        continue
                    j = k
                else:
                    j = s_start
                while j < n and text[j] not in _WEBHOOK_STOP_CHARS:
                    j += 1
                if j > s_start:
                    out.append(text[emit:s_start])
                    out.append(_REDACTED)
                    emit = j
                pos = j
            if out:
                if emit < n:
                    out.append(text[emit:n])
                text = "".join(out)

    n = len(text)
    out = []
    emit = 0
    pos = 0
    while pos < n:
        m = _TOKEN_CAND_RE.search(text, pos)
        if m is None:
            break
        tok = m.group(0)
        if _matches_known_token(tok):
            out.append(text[emit : m.start()])
            out.append(_REDACTED)
            emit = m.end()
        pos = m.end()
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def _collapse_redacted_brackets(text):
    """Collapse repeated brackets around REDACTED (e.g. [[REDACTED]] -> [REDACTED])."""
    if "[[" not in text or "REDACTED" not in text:
        return text
    n = len(text)
    out = []
    emit = 0
    pos = 0
    while pos < n:
        hit = text.find("REDACTED", pos)
        if hit == -1:
            break
        left = hit
        while left > emit and text[left - 1] == "[":
            left -= 1
        right = hit + 8
        while right < n and text[right] == "]":
            right += 1
        open_cnt = hit - left
        close_cnt = right - (hit + 8)
        if open_cnt >= 2 and close_cnt >= 2 and open_cnt == close_cnt:
            out.append(text[emit:left])
            out.append(_REDACTED)
            emit = right
        pos = right
    if not out:
        return text
    if emit < n:
        out.append(text[emit:n])
    return "".join(out)


def sanitize_output(text):
    """O(N) idempotent sanitizer for ADB/intent diagnostics."""
    cleaned = _coerce_text(text).replace("\r\n", "\n").replace("\r", "\n")
    if not cleaned:
        return ""
    cleaned = _strip_controls(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    cleaned = _redact_pem_and_der(cleaned)
    cleaned = _redact_headers_and_fields(cleaned)
    cleaned = _redact_auth_schemes(cleaned)
    cleaned = _redact_params(cleaned)
    cleaned = _redact_uri_userinfo(cleaned)
    cleaned = _redact_bare_userinfo(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_token_prefixes(cleaned)
    cleaned = _collapse_redacted_brackets(cleaned)
    return cleaned


def truncate_sanitized_output(text, max_chars=MAX_OUTPUT_CHARS):
    if len(text) <= max_chars:
        return text
    suffix = "\n...[truncated]"
    if max_chars <= len(suffix):
        return text[:max_chars]
    return text[: max_chars - len(suffix)].rstrip() + suffix


def _coercing_run_command(run_command):
    def wrapped(cmd, *args, **kwargs):
        rc, out, err = run_command(cmd, *args, **kwargs)
        return rc, _coerce_text(out), _coerce_text(err)

    return wrapped


def _run_adb_connect(run_command, device, timeout=DEFAULT_FAST_TIMEOUT):
    return adb_connect(_coercing_run_command(run_command), _validate_device(device), timeout=_validate_timeout(timeout))


def _run_adb_shell(run_command, device, shell_cmd, timeout=DEFAULT_FAST_TIMEOUT):
    return adb_shell(
        _coercing_run_command(run_command), _validate_device(device), shell_cmd, timeout=_validate_timeout(timeout)
    )


def build_am_start(action, data, mime_type, component, extras):
    action = _validate_action(action)
    data = _validate_data(data)
    mime_type = _validate_mime_type(mime_type)
    component = _validate_component(component)
    extras = _validate_extras(extras)

    parts = ["am", "start", "-a", shlex.quote(action)]
    if data:
        parts += ["-d", shlex.quote(data)]
    if mime_type:
        parts += ["-t", shlex.quote(mime_type)]
    if component:
        parts += ["-n", shlex.quote(component)]
    for key, value in sorted(extras.items()):
        if type(value) is bool:
            # A receiver calling getBooleanExtra() reads a string extra as false.
            parts += ["--ez", shlex.quote(key), "true" if value else "false"]
        else:
            parts += ["--es", shlex.quote(key), shlex.quote(str(value))]
    return " ".join(parts)


def am_start_failed(rc, output):
    if type(rc) is not int or rc != 0:
        return True
    if output is not None and type(output) not in (str, bytes):
        return True
    text = _coerce_text(output).lower()
    return "error" in text or "exception" in text or "does not exist" in text


def _format_adb_output(out, err):
    combined = _coerce_text(out) + "\n" + _coerce_text(err)
    return normalize_adb_output(sanitize_output(combined))


def main():
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            action=dict(type="str", default="android.intent.action.VIEW"),
            data=dict(type="str"),
            mime_type=dict(type="str"),
            component=dict(type="str"),
            fallback_implicit=dict(type="bool", default=True),
            extras=dict(type="dict", default={}),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        connect = _validate_bool(module.params["connect"], "connect")
        fallback_implicit = _validate_bool(module.params["fallback_implicit"], "fallback_implicit")
        action = module.params["action"]
        data = module.params["data"]
        mime_type = module.params["mime_type"]
        component = _validate_component(module.params["component"])
        cmd = build_am_start(action, data, mime_type, component, module.params["extras"])
    except ValueError as exc:
        module.fail_json(msg="invalid android_intent parameter: %s" % sanitize_output(str(exc)))
        return

    if module.check_mode:
        module.exit_json(changed=True, used_component=bool(component))
        return

    try:
        if connect:
            _run_adb_connect(module.run_command, device, timeout=DEFAULT_FAST_TIMEOUT)

        rc, out, err = _run_adb_shell(module.run_command, device, cmd, timeout=DEFAULT_FAST_TIMEOUT)
        output = _format_adb_output(out, err)
        used_component = bool(component)

        if am_start_failed(rc, output) and component and fallback_implicit:
            cmd = build_am_start(action, data, mime_type, None, module.params["extras"])
            rc, out, err = _run_adb_shell(module.run_command, device, cmd, timeout=DEFAULT_FAST_TIMEOUT)
            output = _format_adb_output(out, err)
            used_component = False
    except (OSError, ValueError, TypeError) as exc:
        module.fail_json(msg="am start failed: %s" % truncate_sanitized_output(sanitize_output(str(exc))))
        return

    failed = am_start_failed(rc, output)
    output = truncate_sanitized_output(output)
    if failed:
        module.fail_json(msg="am start failed: %s" % output)
        return

    module.exit_json(changed=True, used_component=used_component, output=output)


if __name__ == "__main__":
    main()
