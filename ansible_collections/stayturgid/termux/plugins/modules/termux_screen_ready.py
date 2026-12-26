#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_screen_ready
short_description: Wait for an awake, unlocked screen before Termux's first adb connect
description:
  - >-
    The first C(adb connect localhost:5555) from a Termux whose adb key is not yet
    authorised raises the "Allow USB debugging?" dialog, and Samsung drops that
    dialog silently on the lock screen (C(startConfirmation: isLockScreenMode)),
    so nobody ever sees it. This module checks C(dumpsys window) isKeyguardShowing
    and C(dumpsys power) mWakefulness over the control node's adb. When the phone
    is asleep or locked it sends one C(hermes-ping) and polls until it is awake and
    unlocked, or fails after C(timeout).
  - With C(only_unless_key_authorized) it does nothing when Termux's own adb key is
    already in adbd's key store (no dialog can be raised then).
  - An unreadable state (adb failure, no dumpsys line) proceeds; the next adb call
    reports the real fault.
  - "Runs on the control node; use with C(delegate_to: localhost)."
options:
  device:
    description: ADB device serial or C(host:5555) target. Empty skips the check.
    type: str
    required: true
  host:
    description: Fleet host name used in the ping text.
    type: str
  purpose:
    description: Words completing "unlock <host> for ..." in the ping.
    type: str
    default: deploy-termux
  timeout:
    description: Seconds to wait for the unlock.
    type: int
    default: 600
  poll_interval:
    description: Seconds between polls.
    type: int
    default: 10
  only_unless_key_authorized:
    description: Skip the check when Termux's adb key is already authorised.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Wait for an unlocked screen before Termux's first adb connect
  stayturgid.termux.termux_screen_ready:
    device: "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"
    host: "{{ inventory_hostname }}"
  delegate_to: localhost
"""

RETURN = r"""
checked:
  description: False when the check was skipped (no device, or the key is already authorised).
  type: bool
waited:
  description: True when the phone was locked or asleep and the module waited for it.
  type: bool
key_state:
  description: Termux's adb key state (authorized, unauthorized, no-key, unknown) when it was read.
  type: str
"""

import ipaddress
import math
import os
import re
import signal
import stat
import subprocess
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
    resolve_timeout_bin,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.termux_run_as import (
    adbkey_state,
    wait_for_unlocked_screen,
)

_REDACTED = "[REDACTED]"
_MAX_DEVICE_LEN = 255
_MAX_HOST_LEN = 253
_MAX_PURPOSE_LEN = 128
_MAX_PATH_LEN = 4096
_MAX_TIMEOUT_S = 3600
_MAX_POLL_INTERVAL_S = 600
_DEFAULT_CMD_TIMEOUT_S = DEFAULT_FAST_TIMEOUT
_MAX_CMD_TIMEOUT_S = 300
_PING_TIMEOUT_S = 60
_MAX_PING_TIMEOUT_S = 60
_KILL_GRACE_S = 1.0
_MAX_ARGV_LEN = 64
_MAX_ARG_LEN = 65536
_MAX_CMD_OUTPUT_CHARS = 1048576
_MAX_DIAGNOSTIC_LEN = 2048
_MAX_PING_MSG_LEN = 512

_VALID_KEY_STATES = frozenset({"", "authorized", "unauthorized", "no-key", "unknown"})
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_META_CHARS = frozenset(";|&$`()<>\\'\"!*?{}[]~#%^=\t\n\r")

_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$")
_DEVICE_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([1-9][0-9]{0,4})$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_PURPOSE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,126}[A-Za-z0-9._-])?$")

_NEXT_SPECIAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]|[^\x00-\x9f]")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Z0-9 _-]{0,64})-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 _-]{0,64}-----")
_PEM_ARMOR_HEADER_RE = re.compile(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):[^\n]*$")
_PEM_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

_PPK_START_RE = re.compile(r"PuTTY-User-Key-File-[23]:")
_PPK_FIELD_RE = re.compile(
    r"^(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-Memory|Argon2-Passes"
    r"|Argon2-Parallelism|Argon2-Salt|Private-Lines|Private-MAC|Private-Hash):[^\n]*$"
)
_PPK_SENSITIVE_FIELD_RE = re.compile(r"(?:Private-Lines|Private-MAC|Private-Hash):[ \t]*[^\n\"\\]*")
_PPK_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=]+$")

_DER_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:MII[A-Za-z0-9+/_-]{36,}"
    r"|M(?:C4|FM|EE|FE|F4|G4)CAQA[A-Za-z0-9+/_-]{28,}"
    r"|MIG[HT2][A-Za-z0-9+/_-]{32,}"
    r"|MHcCAQEE[A-Za-z0-9+/_-]{28,})"
    r"={0,2}"
    r"(?![A-Za-z0-9+/_=-])"
)

_SENSITIVE_HEADER_NAME_PATTERN = (
    r"(?:"
    r"(?:proxy-)?authorization"
    r"|(?:set-)?cookie"
    r"|(?:x-)?private-token"
    r"|(?:x-)?api[ \t_-]{0,16}key"
    r"|(?:x-)?(?:auth|access|refresh|session|secret|csrf|xsrf|id|gitlab|github|vault)-token"
    r"|x-(?:token|secret|password|passwd|client-secret|webhook-secret|signing-secret"
    r"|functions-key|signature|slack-signature|hub-signature(?:-256)?)"
    r"|ocp-apim-subscription-key"
    r"|x-goog-[a-z0-9_-]{1,64}"
    r"|x-amz-[a-z0-9_-]{1,64}"
    r")"
)

_QUOTED_CLI_HEADER_DQ_RE = re.compile(
    r'(?i)(--header(?:[ \t]*=[ \t]*|[ \t]+)|-H[ \t]*)"([ \t]*'
    + _SENSITIVE_HEADER_NAME_PATTERN
    + r'[ \t]*:)[ \t]*[^"\n\\]*(?:\\.[^"\n\\]*)*"'
)
_QUOTED_CLI_HEADER_SQ_RE = re.compile(
    r"(?i)(--header(?:[ \t]*=[ \t]*|[ \t]+)|-H[ \t]*)'([ \t]*"
    + _SENSITIVE_HEADER_NAME_PATTERN
    + r"[ \t]*:)[ \t]*[^'\n]*'"
)

_JSON_ESCAPED_HEADER_START_RE = re.compile(
    r'(?i)(?:^|(?<=["\n])|(?<=\\n)|(?<=\\r))([ \t]*' + _SENSITIVE_HEADER_NAME_PATTERN + r"[ \t]*:)[ \t]*"
)

_JSON_KEY_COLON_RE = re.compile(r'("([A-Za-z0-9 _-]{1,64})"[ \t]*:[ \t]*)"([^"\n\\]*(?:\\.[^"\n\\]*)*)"')
_SINGLE_QUOTED_KEY_COLON_RE = re.compile(r"('([A-Za-z0-9 _-]{1,64})'[ \t]*:[ \t]*)'([^'\n\\]*(?:\\.[^'\n\\]*)*)'")
_ESCAPED_JSON_KEY_RE = re.compile(r'\\"([A-Za-z0-9 _-]{1,64})\\"[ \t]*:[ \t]*\\"')

_LINE_HEADER_OR_YAML_RE = re.compile(r"^([ \t]*(?:-[ \t]+)?)([A-Za-z][A-Za-z0-9 _-]{0,63})([ \t]*:[ \t]*)(.*)$")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?(?:[1-9])?(?:[+-])?(?:[ \t]+#.*)?$")
_YAML_MAPPING_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9_.-]+[ \t]*:(?:[ \t]|$)")
_MIDLINE_HEADER_PREFIX_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(" + _SENSITIVE_HEADER_NAME_PATTERN + r")([ \t]*:[ \t]*)"
    r"(?:(?:Bearer|Basic|Token|Digest|OAuth|ApiKey|AWS4-HMAC-SHA256)[ \t]+)?"
)
_MIDLINE_HEADER_STOP_RE = re.compile(r"[\s,;}\"'><]")

_SENSITIVE_HEADER_FULL_RE = re.compile(r"(?i)^" + _SENSITIVE_HEADER_NAME_PATTERN + r"$")

_SECRET_YAML_JSON_KEYS_NORM = frozenset(
    {
        "accesstoken",
        "adminpassword",
        "apikey",
        "apisecret",
        "apitoken",
        "appsecret",
        "auth",
        "authcode",
        "authorization",
        "authorizationcode",
        "authtoken",
        "awsaccesskeyid",
        "awssecretaccesskey",
        "awssessiontoken",
        "bearer",
        "bearertoken",
        "clientsecret",
        "consumersecret",
        "cookie",
        "credential",
        "credentials",
        "creds",
        "csrftoken",
        "databasepassword",
        "dbpass",
        "dbpassword",
        "encryptionkey",
        "githubtoken",
        "gitlabtoken",
        "googleapikey",
        "hmac",
        "hotp",
        "idtoken",
        "jsessionid",
        "jwt",
        "masterkey",
        "mfacode",
        "oauthtoken",
        "oauthtokensecret",
        "oauthsignature",
        "oauthverifier",
        "ocpapimsubscriptionkey",
        "otp",
        "passcode",
        "passphrase",
        "passwd",
        "password",
        "phpsessid",
        "pin",
        "privatekey",
        "privatetoken",
        "proxyauthorization",
        "proxypassword",
        "pwd",
        "refreshtoken",
        "rootpassword",
        "secret",
        "secretkey",
        "sessionid",
        "sessiontoken",
        "setcookie",
        "sharedsecret",
        "signature",
        "signingsecret",
        "slacktoken",
        "token",
        "totp",
        "userpass",
        "vaulttoken",
        "webhooksecret",
        "xamzcredential",
        "xamzsecuritytoken",
        "xamzsignature",
        "xapikey",
        "xauthtoken",
        "xgoogapikey",
        "xgoogcredential",
        "xgoogsig",
        "xgoogsignature",
        "xprivatetoken",
        "xsrftoken",
    }
)

_SECRET_PARAM_KEYS_NORM = _SECRET_YAML_JSON_KEYS_NORM | frozenset(
    {
        "aspsessionid",
        "key",
        "next",
        "pass",
        "session",
        "sid",
        "sig",
    }
)

_URI_RAW_INTRO_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]{0,31}:[/\\]{2,}|(?:^|(?<=[\s\"'(=,;{\[|]))/{2,})")
_URI_RAW_STOP_RE = re.compile(r"[\s/?#\"'<>(){},;`]|\\[/\"'nrt\\]")
_URI_RAW_CONT_STOP_RE = re.compile(r"[\s?#&\"'<>(){},;`]|\\[/\"'nrt\\]")

_URI_ENC2_INTRO_RE = re.compile(r"(?i)(?::|%3a|%253a)(?:/|%2f|%252f){2,}|(?:^|(?<=[\s\"'(=,;{\[|]))(?:%252f|%2f|/){2,}")
_URI_ENC2_STOP_RE = re.compile(r"(?i)[\s/?#\"'&;<>(){},`]|%25(?:2[0237f]|3f|0[ad])|%(?:2[0237f]|3f|0[ad])")
_URI_ENC2_CONT_STOP_RE = re.compile(r"(?i)[\s?#\"'&;<>(){},`]|%25(?:2[0237]|3f|0[ad])|%(?:2[0237]|3f|0[ad])")

_URI_ENC1_INTRO_RE = re.compile(r"(?i)(?::|%3a|%253a)(?:/|%2f|%252f){2,}|(?:^|(?<=[\s\"'(=,;{\[|]))(?:%252f|%2f|/){2,}")
_URI_ENC1_STOP_RE = re.compile(r"(?i)[\s/?#\"'&;<>(){},`]|%(?:2[0237f]|3f|0[ad])")
_URI_ENC1_CONT_STOP_RE = re.compile(r"(?i)[\s?#\"'&;<>(){},`]|%(?:2[0237]|3f|0[ad])")

_PCT_OR_RAW_AT_RE = re.compile(r"(?i)%2540|%40|@")
_PCT_COLON_MARKERS = ("%253a", "%3a", ":")
_PCT_SLASH_MARKERS = ("%252f", "%2f", "/")
_PCT_LEFT_STOP_CODES = frozenset(
    {"0a", "0d", "20", "22", "23", "26", "27", "28", "2c", "2f", "3b", "3c", "3d", "3e", "3f", "5b", "60", "7b", "7c"}
)
_PCT_RIGHT_STOP_CODES = _PCT_LEFT_STOP_CODES | frozenset({"29", "5d", "7d"})

_BARE_CRED_LEFT_DELIMS = frozenset(" \t\r\n/\"'(=,;{[|<>`")
_BARE_CRED_RIGHT_DELIMS = frozenset(" \t\r\n\"')},;]|<>`")
_BARE_CRED_CONT_STOP_CHARS = _BARE_CRED_RIGHT_DELIMS | frozenset("?#&")
_NON_CRED_SCHEMES = frozenset(
    {
        "about",
        "acct",
        "data",
        "file",
        "ftp",
        "ftps",
        "git",
        "http",
        "https",
        "mailto",
        "sip",
        "sips",
        "ssh",
        "tel",
        "urn",
        "ws",
        "wss",
        "xmpp",
    }
)
_NON_CRED_COLON_SLASH_SCHEMES = frozenset({"about", "acct", "data", "mailto", "sip", "sips", "tel", "urn", "xmpp"})

_ASSIGN_OP_RE = re.compile(r"(?i)=|%253d|%3d")
_ENC_KEY_DELIMS = frozenset({"3f", "26", "3b", "23", "20", "2f", "22", "27", "0a", "0d", "3a", "3d", "7c"})
_PARAM_STOP_RAW_RE = re.compile(r"[\s&;#\"')}\],<>`]")
_PARAM_STOP_MATRIX_RE = re.compile(r"[\s/&;#\"')}\],<>`]")
_PARAM_STOP_ENC1_RE = re.compile(r"(?i)[\s&;#\"')}\],<>`]|%(?:2[02367]|3[bf]|0[ad])")
_PARAM_STOP_ENC2_RE = re.compile(r"(?i)[\s&;#\"')}\],<>`]|%25(?:2[02367]|3[bf]|0[ad])|%(?:2[02367]|3[bf]|0[ad])")
_AUTH_SCHEME_PREFIX_RE = re.compile(r"(?i)(?:Bearer|Basic|Token|Digest|OAuth|ApiKey|AWS4-HMAC-SHA256)[ \t]+")
_PARAM_ASSIGN_WORD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}=[^=]")
_SMUG_STOP_RE = re.compile(r"[\s&;#\"')}\],<>`]")
_SMUG_SLASH_STOP_RE = re.compile(r"[\s&;#\"')}\],<>`?/@]")
_SMUG_ADJ_RE = re.compile(r"\][ \t]*\[")
_URL_SCHEME_PREFIX_RE = re.compile(r"(?i)^(?:https?|ftps?|ssh|wss?)://")
_PCT_AT_SLASH_RE = re.compile(r"(?i)%2540%252f|%40%2f")

_CRED_U_COMMANDS = frozenset({"aria2c", "curl", "ftp", "http", "httpie", "https", "lftp", "ncftp", "smbclient", "xh"})
_CLI_WRAPPER_COMMANDS = frozenset({"command", "env", "nohup", "sudo", "time", "timeout"})
_CLI_SEG_SPLIT_RE = re.compile(r"([\n;|&]+)")
_MIDLINE_HEADER_HINTS = ("auth", "cookie", "token", "key", "x-", "secret", "pass", "sig")
_CLI_STOP_RE = re.compile(r"[\s;|&)}\]><\"']")
_CLI_ALWAYS_SECRET_PREFIX_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))"
    r"(--(?:oauth2-bearer|bearer(?:-token)?|(?:api|access|refresh|auth|private|session)-token|token"
    r"|api-?key|(?:secret|private)-key|client-secret|secret"
    r"|(?:proxy-|http-|ftp-|db-)?password|passwd|passphrase|auth-pass|auth|proxy-user))"
    r"([ \t]*=[ \t]*|[ \t]+)"
)
_CLI_U_UNQUOTED_PREFIX_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))(--user|-[uU])([ \t]*=[ \t]*|[ \t]+|(?=[A-Za-z0-9_.\[\]\"'-]*:))"
)
_CLI_U_UNQUOTED_VAL_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))"
    r"(--user|-[uU])"
    r"([ \t]*=[ \t]*|[ \t]+|(?=[A-Za-z0-9_.\[\]'-]*:))"
    r"([^\s;|&)}\]><\"']+)"
)
_CLI_U_SPACED_CANDIDATE_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))(?:--user|-[uU])"
    r"(?:[ \t]*=[ \t]*|[ \t]+|(?=[A-Za-z0-9_.\[\]'-]*:))"
    r"[^\s;|&)}\]><\"']+[ \t]+(?!(?:$|-|[\(\[]?(?i:https?|ftps?|ssh|wss?)://))"
)
_CLI_U_VAL_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))"
    r"(--user|-[uU])"
    r"(?:([ \t]*=[ \t]*|[ \t]+)|(?=[A-Za-z0-9_.\[\]\"'-]*:))"
    r"(?:\"([^\"\n\\]*(?:\\.[^\"\n\\]*)*)\"|'([^'\n]*)'|(\[+REDACTED\]+[^\s;|&)}\]><\"']*|"
    r"[^\s;|&)}\]><\"']+))"
)
_CLI_U_COLON_VAL_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))"
    r"(--user|-[uU])"
    r"(?:([ \t]*=[ \t]*|[ \t]+)|(?=[A-Za-z0-9_.\[\]\"'-]*:))"
    r"(?:\"([^\"\n\\:]*:[^\"\n\\]*(?:\\.[^\"\n\\]*)*)\"|'([^'\n:]*:[^'\n]*)'|"
    r"(\[+REDACTED\]+[^\s;|&)}\]><\"']*:[^\s;|&)}\]><\"']*|[^\s;|&)}\]><\"']*:[^\s;|&)}\]><\"']+))"
)

_STANDALONE_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Bearer|Basic|AWS4-HMAC-SHA256|OAuth|Digest|Negotiate|NTLM|HOBA|ApiKey)\b([ \t]+)"
)
_STANDALONE_AUTH_STOP_RE = re.compile(r"[\s\"'<>)}\],;]")
_DIGEST_PARAM_PREFIX_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.*-]{0,63})([ \t]*=[ \t]*)")
_DIGEST_UNQUOTED_STOP_RE = re.compile(r"[\s,;\"<>)}\]]")
_DIGEST_SECRET_PARAMS = frozenset(
    {
        "authzid",
        "cnonce",
        "digest",
        "hmac",
        "key",
        "mac",
        "nextnonce",
        "nonce",
        "opaque",
        "passwd",
        "password",
        "response",
        "rspauth",
        "secret",
        "sig",
        "signature",
        "token",
        "username",
        "username*",
    }
)
_DIGEST_PROSE_WORDS = frozenset(
    {
        "accepted",
        "algorithm",
        "are",
        "at",
        "auth",
        "authentication",
        "by",
        "calculation",
        "challenge",
        "check",
        "computed",
        "error",
        "expected",
        "failed",
        "failure",
        "for",
        "format",
        "from",
        "header",
        "headers",
        "in",
        "invalid",
        "is",
        "mismatch",
        "missing",
        "not",
        "of",
        "ok",
        "on",
        "passed",
        "received",
        "rejected",
        "required",
        "scheme",
        "to",
        "value",
        "values",
        "verification",
        "verified",
        "was",
        "were",
        "with",
        "without",
    }
)
_BEARER_PROSE_PREPOSITIONS = frozenset(
    {
        "are",
        "can",
        "could",
        "had",
        "has",
        "is",
        "may",
        "might",
        "must",
        "not",
        "of",
        "should",
        "was",
        "were",
        "will",
        "would",
    }
)
_BEARER_TOKEN_PROSE_FOLLOWERS = frozenset(
    {
        "accepted",
        "after",
        "and",
        "are",
        "arrived",
        "as",
        "at",
        "before",
        "bucket",
        "by",
        "can",
        "check",
        "configured",
        "could",
        "denied",
        "disabled",
        "during",
        "empty",
        "enabled",
        "error",
        "exhausted",
        "expired",
        "failed",
        "failure",
        "for",
        "format",
        "found",
        "from",
        "good",
        "had",
        "has",
        "header",
        "headers",
        "if",
        "in",
        "invalid",
        "is",
        "may",
        "might",
        "missing",
        "must",
        "news",
        "not",
        "of",
        "on",
        "or",
        "per",
        "provided",
        "received",
        "rejected",
        "required",
        "revoked",
        "rotated",
        "sent",
        "set",
        "should",
        "supplied",
        "to",
        "type",
        "unset",
        "used",
        "using",
        "value",
        "values",
        "via",
        "was",
        "were",
        "when",
        "will",
        "with",
        "without",
        "would",
    }
)

_NOCOLON_API_KEY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])("
    r"(?:x[ \t_-]{1,2})?api(?:[ \t_-]{1,4}key|key)"
    r"|x[ \t_-]{1,2}(?:auth|access|refresh|session|secret|private|csrf|xsrf|id|gitlab|github|vault)[ \t_-]{1,2}token"
    r"|(?:auth|access|refresh|session|private)[_-]token"
    r")([ \t]+)"
)
_NOCOLON_API_KEY_STOP_RE = re.compile(r"[\s,;}\"'\]<>:=]")
_NOCOLON_PROSE_WORDS = frozenset(
    {
        "accepted",
        "and",
        "are",
        "call",
        "can",
        "cannot",
        "check",
        "configured",
        "denied",
        "disabled",
        "empty",
        "enabled",
        "env",
        "error",
        "expired",
        "failed",
        "failure",
        "file",
        "for",
        "found",
        "from",
        "header",
        "headers",
        "in",
        "invalid",
        "is",
        "length",
        "may",
        "missing",
        "must",
        "name",
        "not",
        "of",
        "on",
        "or",
        "path",
        "provided",
        "rejected",
        "required",
        "revoked",
        "rotated",
        "set",
        "supplied",
        "to",
        "type",
        "unset",
        "value",
        "values",
        "var",
        "variable",
        "was",
        "were",
        "with",
        "without",
    }
)
_BEARER_SMUG_STOPWORDS = frozenset(
    {"and", "at", "by", "call", "error", "failed", "failure", "for", "from", "in", "of", "on", "or", "to", "with"}
)

_TOKEN_PREFILTER_MARKERS = (
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "glpat-",
    "gloas-",
    "glrt-",
    "gldt-",
    "glcbt-",
    "pypi-",
    "SG.",
    "AIza",
    "ya29.",
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "AIDA",
    "AROA",
    "AIPA",
    "ANPA",
    "ANVA",
    "xox",
    "xapp-",
    "sk-",
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "npm_",
    "hf_",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "tskey-",
    "hvs.",
    "hvb.",
    "ATATT3xFfGF0",
    "sq0",
    "bot",
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"github_pat_[A-Za-z0-9_]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|gl(?:pat|oas|rt|dt|cbt)-[A-Za-z0-9_-]{16,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|xapp-[0-9]-[A-Za-z0-9-]{10,}"
    r"|sk-(?:proj-|live-|test-|ant-api[0-9]*-)?[A-Za-z0-9_-]{20,}"
    r"|[pr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|do[opr]_v1_[a-f0-9]{32,}"
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,}"
    r"|hv[sb]\.[A-Za-z0-9_-]{20,}"
    r"|ATATT3xFfGF0[A-Za-z0-9_-]{20,}"
    r"|sq0[a-z]{3}-[A-Za-z0-9_-]{20,}"
    r"|bot[0-9]{8,10}:[A-Za-z0-9_-]{30,}"
    r")(?![A-Za-z0-9_-])"
)

_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"eyJ[A-Za-z0-9_-]{6,}\.(?:eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}"
    r"|[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})"
    r"(?![A-Za-z0-9_.-])"
)

_DISCORD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:mfa\.[A-Za-z0-9_-]{60,96}"
    r"|[MNO][A-Za-z0-9_-]{16,35}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{25,45})"
    r"(?![A-Za-z0-9_.-])"
)

_DISCORD_WEBHOOK_RE = re.compile(
    r"(https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v[0-9]+)?/webhooks/)[0-9]{15,22}/[A-Za-z0-9_-]{32,}"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(https://hooks\.slack\.com/(?:services|workflows)/)"
    r"(?:T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{12,}"
    r"|T[A-Z0-9]{6,}/[A-Z0-9]{6,}/[0-9]{8,}/[A-Za-z0-9]{12,})"
)


def _has_unsafe_control_or_format(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _has_surrogate(text: str) -> bool:
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
    return False


def _has_shell_metachar(text: str) -> bool:
    return any(ch in _SHELL_META_CHARS for ch in text)


def _validate_device(value: Any) -> str:
    if type(value) is not str:
        raise ValueError("device must be a string")
    if value == "":
        return ""
    if len(value) > _MAX_DEVICE_LEN:
        raise ValueError("device exceeds maximum length (%d)" % _MAX_DEVICE_LEN)
    if _has_unsafe_control_or_format(value):
        raise ValueError("device contains unsafe control or format characters")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError("device must not contain whitespace")
    if value.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in value:
        raise ValueError("device must not contain '..'")

    ipv6_match = _DEVICE_IPV6_ENDPOINT_RE.fullmatch(value)
    if ipv6_match is not None:
        addr_str, port_str = ipv6_match.group(1), ipv6_match.group(2)
        try:
            ipaddress.IPv6Address(addr_str)
        except ValueError:
            raise ValueError("device contains invalid IPv6 address")
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            raise ValueError("device port must be between 1 and 65535")
        return value

    if _has_shell_metachar(value) or _DEVICE_STANDARD_RE.fullmatch(value) is None:
        raise ValueError("device contains invalid characters")
    if ":" in value:
        _host_part, port_part = value.rsplit(":", 1)
        if port_part.isdigit():
            port_num = int(port_part)
            if port_num < 1 or port_num > 65535:
                raise ValueError("device port must be between 1 and 65535")
    return value


def _validate_host(value: Any) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise ValueError("host must be a string or None")
    if value == "":
        return ""
    if len(value) > _MAX_HOST_LEN:
        raise ValueError("host exceeds maximum length (%d)" % _MAX_HOST_LEN)
    if _has_unsafe_control_or_format(value):
        raise ValueError("host contains unsafe control or format characters")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError("host must not contain whitespace")
    if value.startswith("-"):
        raise ValueError("host must not start with '-'")
    if ".." in value:
        raise ValueError("host must not contain '..'")
    if _has_shell_metachar(value) or _HOST_RE.fullmatch(value) is None:
        raise ValueError("host contains invalid characters")
    return value


def _validate_purpose(value: Any) -> str:
    if type(value) is not str:
        raise ValueError("purpose must be a string")
    if not value:
        raise ValueError("purpose must not be empty")
    if len(value) > _MAX_PURPOSE_LEN:
        raise ValueError("purpose exceeds maximum length (%d)" % _MAX_PURPOSE_LEN)
    if _has_unsafe_control_or_format(value):
        raise ValueError("purpose contains unsafe control or format characters")
    if value != value.strip():
        raise ValueError("purpose must not have leading or trailing whitespace")
    if value.startswith("-"):
        raise ValueError("purpose must not start with '-'")
    if _has_shell_metachar(value) or _PURPOSE_RE.fullmatch(value) is None:
        raise ValueError("purpose contains invalid characters")
    return value


def _validate_bounded_int(name: str, value: Any, *, min_value: int, max_value: int) -> int:
    if type(value) is not int:
        raise ValueError("%s must be an integer" % name)
    if value < min_value or value > max_value:
        raise ValueError("%s must be between %d and %d" % (name, min_value, max_value))
    return value


def _validate_subprocess_timeout(value: Any, *, max_s: float) -> float:
    if type(value) is int:
        if value <= 0 or value > max_s:
            raise ValueError("subprocess timeout must be between 0 and %g seconds" % max_s)
        return float(value)
    if type(value) is float:
        if not math.isfinite(value) or value <= 0.0 or value > max_s:
            raise ValueError("subprocess timeout must be finite and between 0 and %g seconds" % max_s)
        return value
    raise ValueError("subprocess timeout must be an int or float")


def _validate_bool(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % name)
    return value


def _validate_home_dir(home: Any) -> str:
    if type(home) is not str:
        raise ValueError("HOME must be a string")
    if not home:
        raise ValueError("HOME must not be empty")
    if len(home) > _MAX_PATH_LEN:
        raise ValueError("HOME exceeds maximum path length")
    if _has_unsafe_control_or_format(home):
        raise ValueError("HOME contains unsafe control or format characters")
    if home != home.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if not home.startswith("/") or not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if ".." in home.split("/"):
        raise ValueError("HOME must not contain '..' path segments")
    return home


def _validate_abs_path(name: str, path: Any) -> str:
    if type(path) is not str:
        raise ValueError("%s must be a string" % name)
    if not path or len(path) > _MAX_PATH_LEN:
        raise ValueError("%s length is out of bounds" % name)
    if _has_unsafe_control_or_format(path):
        raise ValueError("%s contains unsafe control or format characters" % name)
    if path != path.strip():
        raise ValueError("%s must not have leading or trailing whitespace" % name)
    if not path.startswith("/") or not os.path.isabs(path):
        raise ValueError("%s must be an absolute path" % name)
    if ".." in path.split("/"):
        raise ValueError("%s must not contain '..' path segments" % name)
    return path


def _strip_ansi_and_controls(text: str) -> str:
    if _NEXT_SPECIAL_CTRL_RE.search(text) is None:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        match = _NEXT_SPECIAL_CTRL_RE.search(text, i)
        if match is None:
            out.append(text[i:])
            break
        start = match.start()
        if start > i:
            out.append(text[i:start])
        ch = text[start]
        code = ord(ch)

        if ch == "\x1b":
            if start + 1 >= n:
                i = start + 1
                continue
            nxt = text[start + 1]
            nxt_code = ord(nxt)
            if nxt == "[":
                j = start + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if nxt == "]":
                j = start + 2
                while j < n:
                    c = text[j]
                    if c == "\x07" or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b":
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            if nxt in ("P", "X", "^", "_"):
                j = start + 2
                while j < n:
                    c = text[j]
                    if c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b":
                        if j + 1 < n and text[j + 1] == "\\":
                            j += 2
                        break
                    j += 1
                i = j
                continue
            if 0x20 <= nxt_code <= 0x2F:
                j = start + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
                continue
            if 0x30 <= nxt_code <= 0x7E:
                i = start + 2
                continue
            i = start + 1
            continue

        if ch == "\x9b":
            j = start + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
            continue

        if ch == "\x9d":
            j = start + 1
            while j < n:
                c = text[j]
                if c == "\x07" or c == "\x9c":
                    j += 1
                    break
                if c == "\x1b":
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue

        if ch in ("\x90", "\x98", "\x9e", "\x9f"):
            j = start + 1
            while j < n:
                c = text[j]
                if c == "\x9c":
                    j += 1
                    break
                if c == "\x1b":
                    if j + 1 < n and text[j + 1] == "\\":
                        j += 2
                    break
                j += 1
            i = j
            continue

        if ch == "\r":
            if start + 1 < n and text[start + 1] == "\n":
                out.append("\n")
                i = start + 2
            else:
                i = start + 1
            continue

        if code < 0x20 or 0x7F <= code <= 0x9F:
            i = start + 1
            continue

        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            i = start + 1
            continue

        out.append(ch)
        i = start + 1

    return "".join(out)


def _collapse_nested_redacted(text: str) -> str:
    if "[[REDACTED" not in text and "REDACTED]]" not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    search_from = 0
    while search_from < n:
        idx = text.find("REDACTED", search_from)
        if idx == -1:
            break
        left = idx
        while left > cursor and text[left - 1] == "[":
            left -= 1
        right = idx + 8
        while right < n and text[right] == "]":
            right += 1
        if left < idx and right > idx + 8:
            out.append(text[cursor:left])
            out.append(_REDACTED)
            cursor = right
            search_from = right
        else:
            search_from = idx + 8
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _is_sensitive_pem_label(label: str) -> bool:
    if "PUBLIC" in label:
        return False
    if "PRIVATE" in label or "SECRET" in label:
        return True
    return label.endswith(" KEY") or label == "KEY"


def _consume_line_sep(text: str, pos: int) -> tuple[int, bool]:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    if pos >= n:
        return pos, False
    if text[pos] == "\n":
        return pos + 1, True
    if text[pos : pos + 4] == r"\r\n":
        return pos + 4, True
    if text[pos : pos + 2] == r"\n":
        return pos + 2, True
    if text[pos : pos + 2] == r"\r":
        return pos + 2, True
    return pos, False


def _next_line_end(text: str, pos: int) -> int:
    n = len(text)
    j = pos
    while j < n:
        ch = text[j]
        if ch == "\n" or ch == '"':
            break
        if ch == "\\" and j + 1 < n and text[j + 1] in ("n", "r"):
            break
        j += 1
    return j


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    search_from = 0
    while search_from < n:
        idx = text.find("-----BEGIN ", search_from)
        if idx == -1:
            break
        header_match = _PEM_BEGIN_RE.match(text, idx)
        if header_match is None or not _is_sensitive_pem_label(header_match.group(1)):
            search_from = idx + 11
            continue
        end_pos = header_match.end()
        scan = end_pos
        _next_start, had_sep = _consume_line_sep(text, scan)
        if had_sep:
            while scan < n:
                next_start, had_sep = _consume_line_sep(text, scan)
                if not had_sep:
                    break
                line_end = _next_line_end(text, next_start)
                line_raw = text[next_start:line_end].strip()
                if not line_raw:
                    scan = line_end
                    continue
                if _PEM_END_RE.fullmatch(line_raw) is not None:
                    end_pos = line_end
                    break
                if (
                    _PEM_ARMOR_HEADER_RE.fullmatch(line_raw) is not None
                    or _PEM_B64_LINE_RE.fullmatch(line_raw) is not None
                ):
                    end_pos = line_end
                    scan = line_end
                    continue
                break
        else:
            line_end = _next_line_end(text, end_pos)
            end_marker = _PEM_END_RE.search(text, end_pos, line_end)
            if end_marker is not None:
                end_pos = end_marker.end()
            else:
                j = end_pos
                while j < line_end:
                    while j < line_end and text[j] in (" ", "\t"):
                        j += 1
                    tok_start = j
                    while j < line_end and text[j] not in (" ", "\t"):
                        j += 1
                    tok = text[tok_start:j]
                    if tok and _PEM_B64_LINE_RE.fullmatch(tok) is not None:
                        end_pos = j
                    else:
                        break
        out.append(text[cursor:idx])
        out.append(_REDACTED)
        cursor = end_pos
        search_from = end_pos
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_putty_ppk(text: str) -> str:
    if (
        "PuTTY-User-Key-File-" not in text
        and "Private-Lines:" not in text
        and "Private-MAC:" not in text
        and "Private-Hash:" not in text
    ):
        return text
    if "PuTTY-User-Key-File-" in text:
        n = len(text)
        out: list[str] = []
        cursor = 0
        pos = 0
        while pos < n:
            match = _PPK_START_RE.search(text, pos)
            if match is None:
                break
            start = match.start()
            end_pos = _next_line_end(text, start)
            scan = end_pos
            in_body = False
            while scan < n:
                next_start, had_sep = _consume_line_sep(text, scan)
                if not had_sep:
                    break
                line_end = _next_line_end(text, next_start)
                line_raw = text[next_start:line_end].strip()
                if not line_raw:
                    break
                if _PPK_FIELD_RE.fullmatch(line_raw) is not None:
                    end_pos = line_end
                    scan = line_end
                    if line_raw.startswith(("Private-MAC:", "Private-Hash:")):
                        break
                    in_body = line_raw.startswith(("Public-Lines:", "Private-Lines:"))
                    continue
                if in_body and _PPK_BODY_LINE_RE.fullmatch(line_raw) is not None:
                    end_pos = line_end
                    scan = line_end
                    continue
                break
            out.append(text[cursor:start])
            out.append(_REDACTED)
            cursor = end_pos
            pos = end_pos
        if cursor < n:
            out.append(text[cursor:])
        text = "".join(out)

    if "Private-Lines:" in text or "Private-MAC:" in text or "Private-Hash:" in text:
        n = len(text)
        out = []
        cursor = 0
        pos = 0
        while pos < n:
            match = _PPK_SENSITIVE_FIELD_RE.search(text, pos)
            if match is None:
                break
            start = match.start()
            end_pos = _next_line_end(text, start)
            first_line = text[start:end_pos].strip()
            scan = end_pos
            if first_line.startswith("Private-Lines:"):
                while scan < n:
                    next_start, had_sep = _consume_line_sep(text, scan)
                    if not had_sep:
                        break
                    line_end = _next_line_end(text, next_start)
                    line_raw = text[next_start:line_end].strip()
                    if not line_raw:
                        break
                    if line_raw.startswith(("Private-MAC:", "Private-Hash:")):
                        end_pos = line_end
                        break
                    if _PPK_BODY_LINE_RE.fullmatch(line_raw) is not None:
                        end_pos = line_end
                        scan = line_end
                        continue
                    break
            out.append(text[cursor:start])
            out.append(_REDACTED)
            cursor = end_pos
            pos = end_pos
        if cursor < n:
            out.append(text[cursor:])
        text = "".join(out)

    return text


def _redact_key_blobs(text: str) -> str:
    text = _redact_pem_blocks(text)
    text = _redact_putty_ppk(text)
    if "MII" in text or "CAQA" in text or "MIG" in text or "MHcCAQEE" in text:
        text = _DER_B64_RE.sub(_REDACTED, text)
    return text


def _redact_quoted_cli_headers(text: str) -> str:
    if "-H" not in text and "--header" not in text.lower():
        return text
    if '"' in text:
        text = _QUOTED_CLI_HEADER_DQ_RE.sub(r'\1"\2 ' + _REDACTED + '"', text)
    if "'" in text:
        text = _QUOTED_CLI_HEADER_SQ_RE.sub(r"\1'\2 " + _REDACTED + "'", text)
    return text


def _is_secret_key_name(key: str, *, include_params: bool = False) -> bool:
    stripped = key.strip()
    if len(stripped) < 3:
        return False
    norm = stripped.lower().replace("-", "").replace("_", "").replace(" ", "")
    if include_params:
        if norm in _SECRET_PARAM_KEYS_NORM:
            return True
    elif norm in _SECRET_YAML_JSON_KEYS_NORM:
        return True
    if len(stripped) >= 6:
        return _SENSITIVE_HEADER_FULL_RE.fullmatch(stripped) is not None
    return False


def _redact_json_escaped_headers(text: str) -> str:
    if ":" not in text or (r"\n" not in text and r"\r" not in text):
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _JSON_ESCAPED_HEADER_START_RE.search(text, pos)
        if match is None:
            break
        val_start = match.end()
        j = val_start
        while j < n:
            ch = text[j]
            if ch == '"' or ch == "\n":
                break
            if ch == "\\":
                if text[j : j + 4] == r"\r\n":
                    after = j + 4
                    if after < n and text[after] in (" ", "\t"):
                        j = after + 1
                        continue
                    if text[after : after + 2] == r"\t":
                        j = after + 2
                        continue
                    break
                if text[j : j + 2] == r"\n":
                    after = j + 2
                    if after < n and text[after] in (" ", "\t"):
                        j = after + 1
                        continue
                    if text[after : after + 2] == r"\t":
                        j = after + 2
                        continue
                    break
                if text[j : j + 2] == r"\r":
                    break
                if j + 1 < n:
                    j += 2
                    continue
                j += 1
                continue
            j += 1
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = j
        pos = j
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_escaped_json_values(text: str) -> str:
    if r"\"" not in text or ":" not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _ESCAPED_JSON_KEY_RE.search(text, pos)
        if match is None:
            break
        key = match.group(1)
        if not _is_secret_key_name(key):
            pos = match.end()
            continue
        val_start = match.end()
        j = val_start
        closed = False
        while j < n:
            if text[j] == "\n":
                break
            if text[j : j + 2] == r"\"":
                closed = True
                break
            if text[j] == "\\" and j + 1 < n:
                j += 2
                continue
            j += 1
        if not closed:
            pos = j
            continue
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = j
        pos = j + 2
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_json_and_escaped_headers(text: str) -> str:
    if ":" not in text:
        return text
    text = _redact_json_escaped_headers(text)
    text = _redact_escaped_json_values(text)
    if '"' in text:

        def _repl_dq(match: re.Match[str]) -> str:
            if _is_secret_key_name(match.group(2)):
                return '%s"%s"' % (match.group(1), _REDACTED)
            return match.group(0)

        text = _JSON_KEY_COLON_RE.sub(_repl_dq, text)
    if "'" in text:

        def _repl_sq(match: re.Match[str]) -> str:
            if _is_secret_key_name(match.group(2)):
                return "%s'%s'" % (match.group(1), _REDACTED)
            return match.group(0)

        text = _SINGLE_QUOTED_KEY_COLON_RE.sub(_repl_sq, text)
    return text


def _line_indent_width(line: str) -> int:
    width = 0
    for ch in line:
        if ch == " " or ch == "\t":
            width += 1
        else:
            break
    return width


def _redact_headers_and_yaml(text: str) -> str:
    if ":" not in text:
        return text
    lines = text.split("\n")
    out_lines: list[str] = []
    num_lines = len(lines)
    idx = 0
    while idx < num_lines:
        line = lines[idx]
        match = _LINE_HEADER_OR_YAML_RE.match(line)
        if match is not None:
            prefix, key, sep, rest = match.group(1), match.group(2), match.group(3), match.group(4)
            is_header = _SENSITIVE_HEADER_FULL_RE.fullmatch(key.strip()) is not None
            is_secret_yaml = _is_secret_key_name(key)
            if is_header or is_secret_yaml:
                base_indent = len(prefix)
                stripped_rest = rest.strip()
                if _YAML_BLOCK_SCALAR_RE.fullmatch(stripped_rest) is not None:
                    out_lines.append("%s%s: %s" % (prefix, key.rstrip(), _REDACTED))
                    idx += 1
                    while idx < num_lines:
                        nxt = lines[idx]
                        if not nxt.strip():
                            look = idx + 1
                            while look < num_lines and not lines[look].strip():
                                look += 1
                            if look < num_lines and _line_indent_width(lines[look]) > base_indent:
                                idx += 1
                                continue
                            break
                        if _line_indent_width(nxt) > base_indent:
                            idx += 1
                            continue
                        break
                    continue

                if stripped_rest == "":
                    look = idx + 1
                    if (
                        look < num_lines
                        and lines[look].strip()
                        and _line_indent_width(lines[look]) > base_indent
                        and (is_header or _YAML_MAPPING_LINE_RE.match(lines[look]) is None)
                    ):
                        out_lines.append("%s%s: %s" % (prefix, key.rstrip(), _REDACTED))
                        idx += 1
                        while idx < num_lines and lines[idx].strip() and _line_indent_width(lines[idx]) > base_indent:
                            idx += 1
                        continue
                    out_lines.append(line)
                    idx += 1
                    continue

                out_lines.append("%s%s%s%s" % (prefix, key, sep, _REDACTED))
                idx += 1
                if is_header:
                    while idx < num_lines and lines[idx].strip() and _line_indent_width(lines[idx]) > base_indent:
                        idx += 1
                continue

        if ":" in line:
            low_line = line.lower()
            if any(hint in low_line for hint in _MIDLINE_HEADER_HINTS):
                ln = len(line)
                m_out: list[str] = []
                m_cursor = 0
                m_pos = 0
                while m_pos < ln:
                    mm = _MIDLINE_HEADER_PREFIX_RE.search(line, m_pos)
                    if mm is None:
                        break
                    val_start = mm.end()
                    if val_start >= ln:
                        break
                    if (
                        mm.group(0).rstrip(" \t").lower().endswith("digest")
                        and _DIGEST_PARAM_PREFIX_RE.match(line, val_start) is not None
                    ):
                        _, val_end = _parse_digest_param_list(line, val_start)
                    else:
                        smug_end = _consume_smuggled_end(
                            line,
                            val_start,
                            _MIDLINE_HEADER_STOP_RE,
                            allow_single_red_tail=False,
                            skip_urls_and_flags=True,
                            skip_param_assign=True,
                            allow_secret_single_red_tail=True,
                        )
                        if smug_end is not None and smug_end > val_start:
                            val_end = smug_end
                        else:
                            val_end = _find_token_end_skip_redacted(line, val_start, _MIDLINE_HEADER_STOP_RE)
                    if val_end <= val_start:
                        m_pos = val_start
                        continue
                    m_out.append(line[m_cursor : mm.end(2)])
                    m_out.append(_REDACTED)
                    m_cursor = val_end
                    m_pos = val_end
                if m_cursor > 0:
                    if m_cursor < ln:
                        m_out.append(line[m_cursor:])
                    line = "".join(m_out)
        out_lines.append(line)
        idx += 1
    return "\n".join(out_lines)


def _skip_slash_markers(text_low: str, pos: int, slash_markers: tuple[str, ...]) -> int:
    n = len(text_low)
    while pos < n:
        advanced = False
        for marker in slash_markers:
            if text_low.startswith(marker, pos):
                pos += len(marker)
                advanced = True
                break
        if not advanced:
            break
    return pos


def _find_earliest_marker(text_low: str, pos: int, markers: tuple[str, ...]) -> tuple[int, int]:
    best = -1
    best_len = 0
    for marker in markers:
        found = text_low.find(marker, pos)
        if found != -1 and (best == -1 or found < best):
            best = found
            best_len = len(marker)
    return best, best_len


def _is_redacted_authority(auth_low: str) -> bool:
    stripped = auth_low.rstrip(":@")
    while stripped.endswith("%3a") or stripped.endswith("%253a"):
        stripped = stripped[:-3] if stripped.endswith("%3a") else stripped[:-5]
    while stripped.endswith("%40") or stripped.endswith("%2540"):
        stripped = stripped[:-3] if stripped.endswith("%40") else stripped[:-5]
    return bool(stripped) and stripped.strip("[]") == "redacted"


def _authority_ends_with_colon(auth_low: str) -> bool:
    return auth_low.endswith(":") or auth_low.endswith("%3a") or auth_low.endswith("%253a")


def _authority_has_non_port_colon(auth_low: str) -> bool:
    for sep in (":", "%3a", "%253a"):
        idx = auth_low.rfind(sep)
        if idx != -1:
            tail = auth_low[idx + len(sep) :]
            if tail and not tail.isdigit():
                return True
    return False


def _redact_uri_pass(
    text: str,
    intro_re: re.Pattern[str],
    stop_re: re.Pattern[str],
    at_markers: tuple[str, ...],
    rewind_margin: int,
    *,
    cont_stop_re: re.Pattern[str] = _URI_RAW_CONT_STOP_RE,
    slash_markers: tuple[str, ...] = ("/",),
) -> str:
    n = len(text)
    text_low = text.lower()
    out: list[str] = []
    cursor = 0
    pos = 0
    next_at_idx = -2
    while pos < n:
        match = intro_re.search(text, pos)
        if match is None:
            break
        auth_start = match.end()
        stop_match = stop_re.search(text, auth_start)
        auth_end = stop_match.start() if stop_match is not None else n
        auth_low = text_low[auth_start:auth_end]
        last_at = -1
        last_at_len = 0
        for marker in at_markers:
            found = auth_low.rfind(marker)
            if found > last_at:
                last_at = found
                last_at_len = len(marker)

        if stop_match is not None and auth_end < n:
            s_pos = _skip_slash_markers(text_low, auth_end, slash_markers)
            if s_pos > auth_end:
                ends_with_at = any(auth_low.endswith(m) for m in at_markers)
                ends_with_colon = _authority_ends_with_colon(auth_low)
                is_red_auth = _is_redacted_authority(auth_low)
                is_empty_colon = auth_low in (":", "%3a", "%253a")
                has_non_port_colon = not (
                    ends_with_at or ends_with_colon or is_red_auth
                ) and _authority_has_non_port_colon(auth_low)
                if ends_with_at or ends_with_colon or is_red_auth or has_non_port_colon:
                    if next_at_idx != -1 and next_at_idx < s_pos:
                        next_at_idx, _ = _find_earliest_marker(text_low, s_pos, at_markers)
                    cont_last_at = -1
                    cont_last_at_len = 0
                    if next_at_idx != -1:
                        cont_stop = cont_stop_re.search(text, s_pos)
                        cont_end = cont_stop.start() if cont_stop is not None else n
                        if next_at_idx < cont_end:
                            cont_low = text_low[s_pos:cont_end]
                            for marker in at_markers:
                                found = cont_low.rfind(marker)
                                if found > cont_last_at:
                                    cont_last_at = found
                                    cont_last_at_len = len(marker)
                    if cont_last_at >= 0:
                        at_abs = s_pos + cont_last_at
                        out.append(text[cursor:auth_start])
                        out.append(_REDACTED)
                        cursor = at_abs
                        pos = at_abs + cont_last_at_len
                        continue
                    if ends_with_at or is_red_auth or is_empty_colon:
                        seg_stop = stop_re.search(text, s_pos)
                        seg_end = seg_stop.start() if seg_stop is not None else n
                        if seg_end > s_pos:
                            out.append(text[cursor:auth_start])
                            out.append(_REDACTED)
                            cursor = seg_end
                            pos = seg_end
                            continue

        if last_at >= 0:
            at_abs = auth_start + last_at
            if at_abs > auth_start:
                out.append(text[cursor:auth_start])
                out.append(_REDACTED)
                cursor = at_abs
            pos = at_abs + last_at_len
        else:
            pos = max(auth_start, auth_end - rewind_margin)
            if pos <= match.start():
                pos = match.end()
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _is_bare_redacted_marker(part: str) -> bool:
    return bool(part) and part.strip("[]") == "REDACTED"


def _redact_pct_at_slash(text: str) -> str:
    low = text.lower()
    if "%40%2f" not in low and "%2540%252f" not in low:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _PCT_AT_SLASH_RE.search(text, pos)
        if match is None:
            break
        at_pos = match.start()
        at_len = 5 if match.group(0).lower().startswith("%2540") else 3
        tok_left = at_pos
        while tok_left > cursor and text[tok_left - 1] not in _BARE_CRED_LEFT_DELIMS:
            tok_left -= 1
        slash_markers = ("%252f", "%2f", "/") if at_len == 5 else ("%2f", "/")
        at_markers = ("%2540", "%40", "@") if at_len == 5 else ("%40", "@")
        cont_stop_re = _URI_ENC2_CONT_STOP_RE if at_len == 5 else _URI_ENC1_CONT_STOP_RE
        s_pos = _skip_slash_markers(low, at_pos + at_len, slash_markers)
        cont_stop = cont_stop_re.search(text, s_pos)
        cont_end = cont_stop.start() if cont_stop is not None else n
        cont_low = low[s_pos:cont_end]
        cont_last_at = -1
        cont_last_at_len = 0
        for marker in at_markers:
            found = cont_low.rfind(marker)
            if found > cont_last_at:
                cont_last_at = found
                cont_last_at_len = len(marker)
        if cont_last_at >= 0:
            at_abs = s_pos + cont_last_at
            out.append(text[cursor:tok_left])
            out.append(_REDACTED)
            cursor = at_abs
            pos = at_abs + cont_last_at_len
            continue
        pos = max(s_pos, cont_end)
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _preceded_by_cred_scheme_sep(text: str, slash_end: int) -> bool:
    if slash_end < 4 or text[slash_end - 3 : slash_end] != "://":
        return False
    sch_start = slash_end - 3
    while sch_start > 0 and (text[sch_start - 1].isalnum() or text[sch_start - 1] in ("+", "-", ".")):
        sch_start -= 1
    if sch_start == slash_end - 3:
        return False
    return text[sch_start : slash_end - 3].lower() not in _NON_CRED_COLON_SLASH_SCHEMES


def _find_scheme_space_cred_start(
    text: str,
    tok_left: int,
    left_floor: int,
    left_part: str,
    right_host_start: int,
    n: int,
) -> int | None:
    p = tok_left
    while p > left_floor and text[p - 1] in (" ", "\t"):
        p -= 1
    if p == tok_left or p <= left_floor:
        return None
    t1_end = p
    t1_start = t1_end
    while t1_start > left_floor and text[t1_start - 1] not in _BARE_CRED_LEFT_DELIMS:
        t1_start -= 1
    if t1_start == t1_end:
        if left_part and _preceded_by_cred_scheme_sep(text, t1_end):
            return tok_left
        return None
    t1 = text[t1_start:t1_end]
    has_dot_right = False
    r = right_host_start
    while r < n and text[r] not in _BARE_CRED_RIGHT_DELIMS and text[r] != "/":
        if text[r] == ".":
            has_dot_right = True
            break
        r += 1
    if _preceded_by_cred_scheme_sep(text, t1_start):
        if t1.endswith(":") or ":" in t1:
            return t1_start
        if "." not in t1 and (left_part or has_dot_right or _looks_like_secret_token(t1)):
            return t1_start
        return None
    if t1_start > left_floor and text[t1_start - 1] in (" ", "\t"):
        p2 = t1_start
        while p2 > left_floor and text[p2 - 1] in (" ", "\t"):
            p2 -= 1
        t2_start = p2
        while t2_start > left_floor and text[t2_start - 1] not in _BARE_CRED_LEFT_DELIMS:
            t2_start -= 1
        if t2_start < p2 and text[p2 - 1] == ":" and _preceded_by_cred_scheme_sep(text, t2_start):
            return t2_start
        if t2_start == p2 and not left_part and _preceded_by_cred_scheme_sep(text, p2):
            if "." not in t1 and (has_dot_right or _looks_like_secret_token(t1)):
                return t1_start
    return None


def _redact_bare_creds(text: str) -> str:
    if "@" not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    min_tok_left = 0
    text_find = text.find
    left_delims = _BARE_CRED_LEFT_DELIMS
    right_delims = _BARE_CRED_RIGHT_DELIMS
    has_redacted = "REDACTED" in text
    has_colon = ":" in text
    has_slash = "/" in text
    has_scheme_sep = "://" in text
    while pos < n:
        at_idx = text_find("@", pos)
        if at_idx == -1:
            break
        left_floor = cursor if cursor > min_tok_left else min_tok_left
        if (at_idx == left_floor or text[at_idx - 1] in left_delims) and (
            at_idx + 1 == n or text[at_idx + 1] in right_delims
        ):
            pos = at_idx + 1
            min_tok_left = pos
            continue
        tok_left = at_idx
        while tok_left > left_floor and text[tok_left - 1] not in left_delims:
            tok_left -= 1
        if has_redacted and tok_left < at_idx and text[tok_left] in ("R", "["):
            if text.startswith("REDACTED]", tok_left) or text.startswith("[REDACTED]", tok_left):
                while tok_left > cursor and text[tok_left - 1] == "[":
                    tok_left -= 1
        tok_right = at_idx + 1
        last_at = at_idx
        while tok_right < n and text[tok_right] not in right_delims:
            if text[tok_right] == "/":
                break
            if text[tok_right] == "@":
                last_at = tok_right
            tok_right += 1

        left_part = text[tok_left:last_at]
        if has_slash and last_at + 1 < n and text[last_at + 1] == "/":
            cont_start = last_at + 1
            while cont_start < n and text[cont_start] == "/":
                cont_start += 1
            cont_end = cont_start
            cont_last_at = -1
            while cont_end < n and text[cont_end] not in _BARE_CRED_CONT_STOP_CHARS:
                if text[cont_end] == "@":
                    cont_last_at = cont_end
                cont_end += 1
            if cont_last_at != -1 and (left_part or cont_last_at > cont_start):
                out.append(text[cursor:tok_left])
                out.append(_REDACTED)
                cursor = cont_last_at
                pos = cont_last_at + 1
                min_tok_left = pos
                continue
            if has_redacted and _is_bare_redacted_marker(left_part) and cont_end > cont_start:
                seg_end = cont_start
                while seg_end < cont_end and text[seg_end] != "/":
                    seg_end += 1
                out.append(text[cursor:tok_left])
                out.append(_REDACTED)
                cursor = seg_end
                pos = seg_end
                min_tok_left = pos
                continue

        colon_idx = left_part.find(":") if has_colon and left_part else -1
        has_valid_right = (last_at + 1 < n) and (
            text[last_at + 1] == "/" or text[last_at + 1].isalnum() or text[last_at + 1] in (".", "_", "-", "[")
        )
        at_delim_right = (last_at + 1 == n) or (text[last_at + 1] in right_delims)
        preceded_by_slash = tok_left > 0 and text[tok_left - 1] == "/"
        if colon_idx != -1:
            user_part = left_part[:colon_idx]
            pass_part = left_part[colon_idx + 1 :]
            if user_part == "":
                if pass_part and (
                    (preceded_by_slash and (has_valid_right or at_delim_right))
                    or ((tok_left == 0 or text[tok_left - 1] in left_delims) and (has_valid_right or at_delim_right))
                ):
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
            else:
                if left_part.count(":") == 1 and user_part.lower() in _NON_CRED_SCHEMES:
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
                if pass_part and (has_valid_right or (preceded_by_slash and at_delim_right)):
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
                if not pass_part and left_part.endswith(":") and has_valid_right:
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
        elif left_part and has_valid_right and preceded_by_slash:
            slash_start = tok_left
            while slash_start > 0 and text[slash_start - 1] == "/":
                slash_start -= 1
            if slash_start > 0 and text[slash_start - 1] == ":":
                sch_start = slash_start - 1
                while sch_start > 0 and (text[sch_start - 1].isalnum() or text[sch_start - 1] in ("+", "-", ".")):
                    sch_start -= 1
                scheme = text[sch_start : slash_start - 1].lower()
                if scheme not in _NON_CRED_COLON_SLASH_SCHEMES:
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
        if has_valid_right and has_scheme_sep:
            sp_start = _find_scheme_space_cred_start(text, tok_left, left_floor, left_part, last_at + 1, n)
            if sp_start is not None:
                out.append(text[cursor:sp_start])
                out.append(_REDACTED)
                cursor = last_at
                pos = last_at + 1
                min_tok_left = pos
                continue
        pos = last_at + 1
        min_tok_left = pos
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _starts_with_pct_code(text_low: str, pos: int, codes: frozenset[str]) -> bool:
    if pos + 3 <= len(text_low) and text_low[pos] == "%":
        if pos + 5 <= len(text_low) and text_low[pos + 1 : pos + 3] == "25" and text_low[pos + 3 : pos + 5] in codes:
            return True
        if text_low[pos + 1 : pos + 3] in codes:
            return True
    return False


def _pct_left_delim_len(text_low: str, pos: int, floor: int) -> int:
    if pos - 5 >= floor and text_low[pos - 5 : pos - 2] == "%25" and text_low[pos - 2 : pos] in _PCT_LEFT_STOP_CODES:
        return 5
    if pos - 3 >= floor and text_low[pos - 3] == "%" and text_low[pos - 2 : pos] in _PCT_LEFT_STOP_CODES:
        return 3
    return 0


def _ends_with_colon_slash(text_low: str, pos: int) -> bool:
    slash_len = 0
    for s_marker in _PCT_SLASH_MARKERS:
        if pos >= len(s_marker) and text_low.endswith(s_marker, 0, pos):
            slash_len = len(s_marker)
            break
    if slash_len == 0:
        return False
    before_slash = pos - slash_len
    return any(before_slash >= len(c) and text_low.endswith(c, 0, before_slash) for c in _PCT_COLON_MARKERS)


def _redact_bare_pct_creds(text: str) -> str:
    if "%" not in text:
        return text
    text_low = text.lower()
    has_at_marker = "%2540" in text_low or "%40" in text_low or "@" in text
    has_colon_marker = "%253a" in text_low or "%3a" in text_low or ":" in text
    if not (has_at_marker and has_colon_marker):
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    min_tok_left = 0
    while pos < n:
        match = _PCT_OR_RAW_AT_RE.search(text, pos)
        if match is None:
            break
        at_idx = match.start()
        at_len = match.end() - at_idx
        left_floor = cursor if cursor > min_tok_left else min_tok_left
        tok_left = at_idx
        while tok_left > left_floor:
            if text[tok_left - 1] in _BARE_CRED_LEFT_DELIMS:
                break
            if _pct_left_delim_len(text_low, tok_left, left_floor):
                break
            tok_left -= 1
        tok_right = at_idx + at_len
        last_at = at_idx
        last_at_len = at_len
        while tok_right < n:
            if text_low.startswith("%2540", tok_right):
                last_at = tok_right
                last_at_len = 5
                tok_right += 5
                continue
            if text_low.startswith("%40", tok_right):
                last_at = tok_right
                last_at_len = 3
                tok_right += 3
                continue
            ch = text[tok_right]
            if ch == "@":
                last_at = tok_right
                last_at_len = 1
                tok_right += 1
                continue
            if ch == "/" or ch in _BARE_CRED_RIGHT_DELIMS:
                break
            if ch == "%" and _starts_with_pct_code(text_low, tok_right, _PCT_RIGHT_STOP_CODES):
                break
            tok_right += 1

        left_low = text_low[tok_left:last_at]
        after_at = last_at + last_at_len
        has_valid_right = (after_at < n) and (
            text[after_at].isalnum()
            or text[after_at] in (".", "_", "-", "[", "/")
            or text_low.startswith("%252f", after_at)
            or text_low.startswith("%2f", after_at)
        )
        at_delim_right = (
            (after_at == n)
            or (text[after_at] in _BARE_CRED_RIGHT_DELIMS)
            or (text[after_at] == "%" and _starts_with_pct_code(text_low, after_at, _PCT_RIGHT_STOP_CODES))
        )
        colon_pos, colon_len = _find_earliest_marker(left_low, 0, _PCT_COLON_MARKERS)
        if colon_pos != -1 and not (last_at_len == 1 and colon_len == 1):
            user_part = left_low[:colon_pos]
            pass_part = left_low[colon_pos + colon_len :]
            if user_part == "":
                if pass_part and (has_valid_right or at_delim_right):
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = after_at
                    min_tok_left = pos
                    continue
            else:
                next_colon, _ = _find_earliest_marker(left_low, colon_pos + colon_len, _PCT_COLON_MARKERS)
                if next_colon == -1 and user_part in _NON_CRED_SCHEMES:
                    pos = after_at
                    min_tok_left = pos
                    continue
                if pass_part and (has_valid_right or at_delim_right):
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = after_at
                    min_tok_left = pos
                    continue
                if not pass_part and has_valid_right:
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = after_at
                    min_tok_left = pos
                    continue
        elif left_low and has_valid_right and _ends_with_colon_slash(text_low, tok_left):
            out.append(text[cursor:tok_left])
            out.append(_REDACTED)
            cursor = last_at
            pos = after_at
            min_tok_left = pos
            continue
        pos = after_at
        min_tok_left = pos
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_uris_and_bare_creds(text: str) -> str:
    low = text.lower()
    has_at = "@" in text
    has_enc1_at = "%40" in low
    has_enc2_at = "%2540" in low
    if not (has_at or has_enc1_at or has_enc2_at):
        return text
    if has_enc2_at or "%253a%252f%252f" in low or ("%253a" in low and ("//" in text or "%2f%2f" in low)):
        text = _redact_uri_pass(
            text,
            _URI_ENC2_INTRO_RE,
            _URI_ENC2_STOP_RE,
            ("%2540", "%40", "@"),
            rewind_margin=6,
            cont_stop_re=_URI_ENC2_CONT_STOP_RE,
            slash_markers=("%252f", "%2f", "/"),
        )
    if has_enc1_at or "%3a%2f%2f" in low:
        text = _redact_uri_pass(
            text,
            _URI_ENC1_INTRO_RE,
            _URI_ENC1_STOP_RE,
            ("%40", "@"),
            rewind_margin=4,
            cont_stop_re=_URI_ENC1_CONT_STOP_RE,
            slash_markers=("%2f", "/"),
        )
    if "%40%2f" in text.lower() or "%2540%252f" in text.lower():
        text = _redact_pct_at_slash(text)
    if "@" in text and ("://" in text or ":\\" in text or ":/" in text or "//" in text):
        text = _redact_uri_pass(
            text,
            _URI_RAW_INTRO_RE,
            _URI_RAW_STOP_RE,
            ("@",),
            rewind_margin=2,
            cont_stop_re=_URI_RAW_CONT_STOP_RE,
            slash_markers=("/",),
        )
    text = _redact_bare_creds(text)
    text = _redact_bare_pct_creds(text)
    return text


def _extract_param_key(text: str, op_start: int) -> tuple[str, str]:
    """Walk back at most 44 chars from an assignment operator to extract (key, delimiter_char)."""
    limit = max(0, op_start - 44)
    k_start = op_start
    while k_start > limit:
        ch = text[k_start - 1]
        if ch.isalnum() or ch in ("_", "-"):
            k_start -= 1
        else:
            break
    if op_start - k_start < 3:
        return "", ""
    raw_key = text[k_start:op_start]
    delim = text[k_start - 1] if k_start > 0 else ""

    if delim == "%" and len(raw_key) > 2:
        low_key = raw_key.lower()
        if low_key.startswith("25") and len(raw_key) > 4 and low_key[2:4] in _ENC_KEY_DELIMS:
            raw_key = raw_key[4:]
            delim = ";" if low_key[2:4] == "3b" else "?"
        elif low_key[:2] in _ENC_KEY_DELIMS:
            raw_key = raw_key[2:]
            delim = ";" if low_key[:2] == "3b" else "?"
    elif k_start > 0 and (text[k_start - 1].isalnum() or text[k_start - 1] in ("_", "-")):
        return "", ""

    return raw_key, delim


def _find_token_end_skip_redacted(text: str, start: int, stop_re: re.Pattern[str]) -> int:
    """Scan forward to stop_re while never stopping on the closing ']' of [REDACTED]."""
    n = len(text)
    scan = start
    while scan < n:
        stop_match = stop_re.search(text, scan)
        if stop_match is None:
            return n
        idx = stop_match.start()
        if text[idx] == "]" and idx >= start + 9:
            k = idx
            while k >= start and text[k] == "]":
                k -= 1
            if k - 7 >= start and text[k - 7 : k + 1] == "REDACTED":
                m = k - 8
                while m >= start and text[m] == "[":
                    m -= 1
                if m < k - 8:
                    end_r = idx + 1
                    while end_r < n and text[end_r] == "]":
                        end_r += 1
                    scan = end_r
                    continue
        return idx
    return n


def _scan_redacted_marker(text: str, pos: int) -> tuple[int, bool] | None:
    """If text[pos:] starts with 1+ '[' + 'REDACTED' + 1+ ']', return (end, is_nested)."""
    n = len(text)
    j = pos
    while j < n and text[j] == "[":
        j += 1
    open_count = j - pos
    if open_count == 0 or not text.startswith("REDACTED", j):
        return None
    j += 8
    close_start = j
    while j < n and text[j] == "]":
        j += 1
    close_count = j - close_start
    if close_count == 0:
        return None
    return j, (open_count > 1 or close_count > 1)


def _looks_like_secret_token(tok: str) -> bool:
    if not tok:
        return False
    low = tok.lower()
    if low in _BEARER_SMUG_STOPWORDS:
        return False
    if "REDACTED" in tok:
        return True
    has_upper_after_0 = False
    for i, ch in enumerate(tok):
        if ch.isdigit() or ch in ("_", "=", "+", "/", ":", "~", "%"):
            return True
        if i > 0 and ch.isupper():
            has_upper_after_0 = True
    if has_upper_after_0:
        return True
    if tok[0].isupper() and len(tok) >= 8:
        return True
    return len(tok) >= 16 and "-" in tok


def _is_non_secret_trailing_token(
    tok: str,
    *,
    skip_urls_and_flags: bool,
    skip_param_assign: bool,
) -> bool:
    if not tok:
        return True
    if skip_urls_and_flags and (tok.startswith("-") or _URL_SCHEME_PREFIX_RE.match(tok.lstrip("([")) is not None):
        return True
    if skip_param_assign and _PARAM_ASSIGN_WORD_RE.match(tok) is not None:
        return True
    return False


def _trim_trailing_dot(text: str, start: int, end: int) -> int:
    n = len(text)
    while end > start and text[end - 1] == "." and (end == n or text[end].isspace()):
        end -= 1
    return end


def _skip_slash_eq_prefix(text: str, pos: int) -> tuple[int, bool, bool]:
    n = len(text)
    if pos + 1 >= n or text[pos] != "/" or text[pos + 1] != "/":
        return pos, False, False
    scan = pos
    while scan < n and text[scan] == "/":
        scan += 1
    while scan < n and text[scan] in (" ", "\t"):
        scan += 1
    saw_eq = False
    if scan < n and text[scan] == "=":
        saw_eq = True
        scan += 1
        while scan < n and text[scan] in (" ", "\t"):
            scan += 1
    return scan, True, saw_eq


def _consume_smuggled_end(
    text: str,
    start: int,
    stop_re: re.Pattern[str],
    *,
    allow_single_red_tail: bool,
    skip_urls_and_flags: bool = False,
    skip_param_assign: bool = True,
    allow_secret_single_red_tail: bool = False,
    allow_slash_prefix: bool = True,
    from_marker_end: int | None = None,
    initial_is_smug: bool = False,
    trim_trailing_dot: bool = False,
) -> int | None:
    """Scan forward over chained [REDACTED]/[[REDACTED]]/'//' smuggling and return end index or None."""
    n = len(text)
    if start >= n and from_marker_end is None:
        return None
    scan = start
    saw_slash = False
    saw_nested = initial_is_smug
    saw_suffix = False
    marker_count = 0
    last_end = start

    if from_marker_end is not None:
        marker_count = 1
        scan = from_marker_end
        tok_end = _find_token_end_skip_redacted(text, scan, stop_re)
        if trim_trailing_dot:
            tok_end = _trim_trailing_dot(text, scan, tok_end)
        if tok_end > scan:
            saw_suffix = True
            scan = tok_end
        last_end = scan
    else:
        saw_eq = False
        if allow_slash_prefix:
            scan, saw_slash, saw_eq = _skip_slash_eq_prefix(text, scan)
            if saw_slash:
                last_end = scan
        marker = _scan_redacted_marker(text, scan)
        if marker is None:
            if not saw_slash:
                return None
            # Consume '// <tok>', '//=<tok>', or '//= <tok>'; let caller handle bare '//tok' without space/'='.
            if saw_eq or (scan > start and text[scan - 1] in (" ", "\t")):
                tok_end = _find_token_end_skip_redacted(text, scan, stop_re)
                if trim_trailing_dot:
                    tok_end = _trim_trailing_dot(text, scan, tok_end)
                if tok_end > scan:
                    scan = tok_end
                    last_end = tok_end
                else:
                    return None
            else:
                return None
        else:
            m_end, m_nested = marker
            marker_count += 1
            if m_nested:
                saw_nested = True
            scan = m_end
            last_end = m_end
            tok_end = _find_token_end_skip_redacted(text, scan, stop_re)
            if trim_trailing_dot:
                tok_end = _trim_trailing_dot(text, scan, tok_end)
            if tok_end > scan:
                saw_suffix = True
                scan = tok_end
                last_end = tok_end

    # Consume any chained markers/tokens monotonically in O(N).
    while scan < n:
        # Step 1: Consume any immediately attached or whitespace-separated markers (or // + marker).
        while scan < n:
            ws = scan
            while ws < n and text[ws] in (" ", "\t"):
                ws += 1
            sl = ws
            saw_chain_slash = False
            if allow_slash_prefix:
                sl, saw_chain_slash, _ = _skip_slash_eq_prefix(text, sl)
            nxt_marker = _scan_redacted_marker(text, sl)
            if nxt_marker is not None:
                m_end, m_nested = nxt_marker
                marker_count += 1
                if m_nested:
                    saw_nested = True
                if saw_chain_slash:
                    saw_slash = True
                scan = m_end
                last_end = m_end
                tok_end = _find_token_end_skip_redacted(text, scan, stop_re)
                if trim_trailing_dot:
                    tok_end = _trim_trailing_dot(text, scan, tok_end)
                if tok_end > scan:
                    saw_suffix = True
                    scan = tok_end
                    last_end = tok_end
                continue
            if saw_chain_slash and sl < n:
                saw_slash = True
                tok_end = _find_token_end_skip_redacted(text, sl, stop_re)
                if trim_trailing_dot:
                    tok_end = _trim_trailing_dot(text, sl, tok_end)
                if tok_end > sl:
                    scan = tok_end
                    last_end = tok_end
                    continue
            break

        # Step 2: Optionally consume one trailing non-marker token after whitespace.
        ws = scan
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws == scan or ws >= n:
            break
        is_smug_state = saw_slash or saw_nested or marker_count >= 2
        tok_end = _find_token_end_skip_redacted(text, ws, stop_re)
        if trim_trailing_dot:
            tok_end = _trim_trailing_dot(text, ws, tok_end)
        if tok_end <= ws:
            break
        tok = text[ws:tok_end]
        if _is_non_secret_trailing_token(
            tok,
            skip_urls_and_flags=skip_urls_and_flags,
            skip_param_assign=skip_param_assign,
        ):
            break
        should_take = (
            is_smug_state
            or (saw_suffix and tok.lower() not in _BEARER_SMUG_STOPWORDS)
            or (allow_single_red_tail and marker_count >= 1)
            or (allow_secret_single_red_tail and marker_count >= 1 and _looks_like_secret_token(tok))
        )
        if not should_take:
            break
        scan = tok_end
        last_end = tok_end
        # Only loop again if another marker follows after whitespace.
        peek = scan
        while peek < n and text[peek] in (" ", "\t"):
            peek += 1
        if peek == scan or peek >= n:
            break
        p_sl = peek
        if allow_slash_prefix:
            p_sl, _, _ = _skip_slash_eq_prefix(text, p_sl)
        if _scan_redacted_marker(text, p_sl) is None:
            break

    if marker_count == 0 and not saw_slash:
        return None
    if last_end <= start and from_marker_end is None:
        return None
    return last_end


def _redact_params(text: str) -> str:
    has_raw_eq = "=" in text
    has_pct = "%" in text
    has_enc_eq = has_pct and ("%3d" in text.lower() or "%253d" in text.lower())
    if not has_raw_eq and not has_enc_eq:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        if has_enc_eq:
            match = _ASSIGN_OP_RE.search(text, pos)
            if match is None:
                break
            op_start = match.start()
            op_end = match.end()
            op_text = match.group(0).lower()
        else:
            op_start = text.find("=", pos)
            if op_start == -1:
                break
            op_end = op_start + 1
            op_text = "="

        # Fast-reject keys shorter than 3 chars (e.g. a=1&b=2 in 50k_query).
        if op_start < 3 or not (
            text[op_start - 1].isalnum()
            and (text[op_start - 2].isalnum() or text[op_start - 2] in ("_", "-"))
            and (text[op_start - 3].isalnum() or text[op_start - 3] in ("_", "-"))
        ):
            pos = op_end
            continue

        key, delim = _extract_param_key(text, op_start)
        if not key or not _is_secret_key_name(key, include_params=True):
            pos = op_end
            continue

        val_start = op_end
        if val_start >= n:
            pos = op_end
            continue

        key_norm = key.lower().replace("-", "").replace("_", "")

        if op_text == "=" and text[val_start] in ('"', "'"):
            quote_ch = text[val_start]
            j = val_start + 1
            while j < n:
                ch = text[j]
                if ch == "\n":
                    break
                if ch == "\\" and quote_ch == '"' and j + 1 < n:
                    j += 2
                    continue
                if ch == quote_ch:
                    break
                j += 1
            out.append(text[cursor : val_start + 1])
            out.append(_REDACTED)
            cursor = j
            pos = j + 1 if j < n and text[j] == quote_ch else j
            continue

        if op_text == "%253d":
            stop_re = _PARAM_STOP_ENC2_RE
        elif op_text == "%3d":
            stop_re = _PARAM_STOP_ENC1_RE
        elif delim == ";":
            stop_re = _PARAM_STOP_MATRIX_RE
        else:
            stop_re = _PARAM_STOP_RAW_RE

        if op_text == "=" and key_norm in ("authorization", "proxyauthorization"):
            scheme_match = _AUTH_SCHEME_PREFIX_RE.match(text, val_start)
            if scheme_match is not None:
                after_scheme = scheme_match.end()
                if (
                    scheme_match.group(0).strip().lower() == "digest"
                    and _DIGEST_PARAM_PREFIX_RE.match(text, after_scheme) is not None
                ):
                    _, digest_end = _parse_digest_param_list(text, after_scheme)
                    if digest_end > val_start:
                        out.append(text[cursor:val_start])
                        out.append(_REDACTED)
                        cursor = digest_end
                        pos = digest_end
                        continue
                smug_end = _consume_smuggled_end(
                    text,
                    after_scheme,
                    stop_re,
                    allow_single_red_tail=not key.startswith("--"),
                    skip_urls_and_flags=True,
                    skip_param_assign=True,
                    allow_secret_single_red_tail=True,
                )
                if smug_end is not None and smug_end > val_start:
                    out.append(text[cursor:val_start])
                    out.append(_REDACTED)
                    cursor = smug_end
                    pos = smug_end
                    continue
                val_end = _find_token_end_skip_redacted(text, after_scheme, stop_re)
                if val_end > val_start:
                    peek = val_end
                    while peek < n and text[peek] in (" ", "\t"):
                        peek += 1
                    if peek > val_end and peek < n:
                        chain_end = _consume_smuggled_end(
                            text,
                            peek,
                            stop_re,
                            allow_single_red_tail=False,
                            skip_urls_and_flags=True,
                            skip_param_assign=True,
                            allow_secret_single_red_tail=True,
                            from_marker_end=val_end,
                        )
                        if chain_end is not None and chain_end > val_end:
                            val_end = chain_end
                    out.append(text[cursor:val_start])
                    out.append(_REDACTED)
                    cursor = val_end
                    pos = val_end
                    continue

        if op_text == "=":
            scan_start = val_start
            while scan_start < n and text[scan_start] in (" ", "\t"):
                scan_start += 1
            if scan_start < n and (text[scan_start] == "[" or text.startswith("//", scan_start)):
                smug_end = _consume_smuggled_end(
                    text,
                    scan_start,
                    stop_re,
                    allow_single_red_tail=(
                        delim != ";"
                        and not key.startswith("--")
                        and key_norm not in ("authorization", "proxyauthorization")
                    ),
                    skip_urls_and_flags=True,
                    skip_param_assign=True,
                    allow_secret_single_red_tail=True,
                    trim_trailing_dot=(stop_re is _PARAM_STOP_RAW_RE),
                )
                if smug_end is not None and smug_end > scan_start:
                    out.append(text[cursor:val_start])
                    out.append(_REDACTED)
                    cursor = smug_end
                    pos = smug_end
                    continue

        val_end = _find_token_end_skip_redacted(text, val_start, stop_re)
        if stop_re is _PARAM_STOP_RAW_RE:
            val_end = _trim_trailing_dot(text, val_start, val_end)
        if val_end == val_start:
            pos = op_end
            continue
        if op_text == "=":
            val_slice = text[val_start:val_end]
            has_inline_marker = "[" in val_slice or "//" in val_slice
            peek = val_end
            while peek < n and text[peek] in (" ", "\t"):
                peek += 1
            if peek > val_end and peek < n:
                has_slash_marker_after = False
                if not has_inline_marker and text.startswith("//", peek):
                    p_after, p_slash, _ = _skip_slash_eq_prefix(text, peek)
                    has_slash_marker_after = p_slash and _scan_redacted_marker(text, p_after) is not None
                if has_inline_marker or has_slash_marker_after:
                    chain_end = _consume_smuggled_end(
                        text,
                        peek,
                        stop_re,
                        allow_single_red_tail=False,
                        skip_urls_and_flags=True,
                        skip_param_assign=True,
                        allow_secret_single_red_tail=True,
                        from_marker_end=val_end,
                        initial_is_smug=("//" in val_slice or "[[" in val_slice or has_slash_marker_after),
                        trim_trailing_dot=(stop_re is _PARAM_STOP_RAW_RE),
                    )
                    if chain_end is not None and chain_end > val_end:
                        val_end = chain_end
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = val_end
        pos = val_end
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _command_name_for_segment(segment: str) -> str:
    tokens = segment.split()
    idx = 0
    total = len(tokens)
    while idx < total:
        tok = tokens[idx].strip("\"'`(")
        if not tok:
            idx += 1
            continue
        if "=" in tok and not tok.startswith("-"):
            idx += 1
            continue
        base = os.path.basename(tok).lower()
        if base in _CLI_WRAPPER_COMMANDS:
            idx += 1
            while idx < total and (tokens[idx].startswith("-") or tokens[idx].isdigit()):
                idx += 1
            continue
        return base
    return ""


def _format_cli_val_replacement(match: re.Match[str]) -> str:
    flag = match.group(1)
    sep = match.group(2) or ""
    if match.group(3) is not None:
        return '%s%s"%s"' % (flag, sep, _REDACTED)
    if match.group(4) is not None:
        return "%s%s'%s'" % (flag, sep, _REDACTED)
    return "%s%s%s" % (flag, sep, _REDACTED)


def _redact_cli_always_secret(text: str) -> str:
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _CLI_ALWAYS_SECRET_PREFIX_RE.search(text, pos)
        if match is None:
            break
        val_start = match.end()
        if val_start >= n:
            break
        ch = text[val_start]
        if ch == '"':
            j = val_start + 1
            while j < n:
                c = text[j]
                if c == "\n":
                    break
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == '"':
                    break
                j += 1
            if j < n and text[j] == '"':
                out.append(text[cursor : val_start + 1])
                out.append(_REDACTED)
                cursor = j
                pos = j + 1
                continue
            pos = val_start
            continue
        if ch == "'":
            j = val_start + 1
            while j < n and text[j] not in ("\n", "'"):
                j += 1
            if j < n and text[j] == "'":
                out.append(text[cursor : val_start + 1])
                out.append(_REDACTED)
                cursor = j
                pos = j + 1
                continue
            pos = val_start
            continue
        smug_end = _consume_smuggled_end(
            text,
            val_start,
            _CLI_STOP_RE,
            allow_single_red_tail=False,
            skip_urls_and_flags=True,
            skip_param_assign=True,
            allow_secret_single_red_tail=True,
        )
        if smug_end is not None and smug_end > val_start:
            out.append(text[cursor:val_start])
            out.append(_REDACTED)
            cursor = smug_end
            pos = smug_end
            continue
        val_end = _find_token_end_skip_redacted(text, val_start, _CLI_STOP_RE)
        if val_end <= val_start:
            pos = val_start
            continue
        val_end = _extend_cli_val_end(text, val_end)
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = val_end
        pos = val_end
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _extend_cli_val_end(text: str, val_end: int) -> int:
    n = len(text)
    peek = val_end
    while peek < n and text[peek] in (" ", "\t"):
        peek += 1
    if peek > val_end and peek < n and text[peek] not in ("-", '"', "'"):
        chain_end = _consume_smuggled_end(
            text,
            peek,
            _CLI_STOP_RE,
            allow_single_red_tail=False,
            skip_urls_and_flags=True,
            skip_param_assign=True,
            allow_secret_single_red_tail=True,
            from_marker_end=val_end,
        )
        if chain_end is not None and chain_end > val_end:
            return chain_end
    return val_end


def _redact_cli_u_unquoted_smug(segment: str) -> str:
    n = len(segment)
    out: list[str] = []
    cursor = 0
    pos = 0
    has_marker_or_slash = "[" in segment or "//" in segment
    search_prefix = _CLI_U_UNQUOTED_PREFIX_RE.search
    stop_search = _CLI_STOP_RE.search
    while pos < n:
        match = search_prefix(segment, pos)
        if match is None:
            break
        val_start = match.end()
        if val_start >= n:
            break
        ch = segment[val_start]
        if ch == '"':
            j = val_start + 1
            while j < n:
                c = segment[j]
                if c == "\n":
                    break
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == '"':
                    break
                j += 1
            if j < n and segment[j] == '"':
                out.append(segment[cursor : val_start + 1])
                out.append(_REDACTED)
                cursor = j
                pos = j + 1
                continue
            pos = val_start
            continue
        if ch == "'":
            j = val_start + 1
            while j < n and segment[j] not in ("\n", "'"):
                j += 1
            if j < n and segment[j] == "'":
                out.append(segment[cursor : val_start + 1])
                out.append(_REDACTED)
                cursor = j
                pos = j + 1
                continue
            pos = val_start
            continue
        smug_end: int | None = None
        if has_marker_or_slash and ch in ("[", "/"):
            smug_end = _consume_smuggled_end(
                segment,
                val_start,
                _CLI_STOP_RE,
                allow_single_red_tail=False,
                skip_urls_and_flags=True,
                skip_param_assign=True,
                allow_secret_single_red_tail=True,
            )
        if smug_end is not None and smug_end > val_start:
            val_end = smug_end
        elif has_marker_or_slash:
            val_end = _find_token_end_skip_redacted(segment, val_start, _CLI_STOP_RE)
            if val_end > val_start:
                val_end = _extend_cli_val_end(segment, val_end)
        else:
            stop_match = stop_search(segment, val_start)
            val_end = stop_match.start() if stop_match is not None else n
            if val_end > val_start:
                val_end = _extend_cli_val_end(segment, val_end)
        if val_end <= val_start:
            pos = val_start
            continue
        out.append(segment[cursor:val_start])
        out.append(_REDACTED)
        cursor = val_end
        pos = val_end
    if cursor < n:
        out.append(segment[cursor:])
    return "".join(out)


def _redact_cli_u_segment(segment: str) -> str:
    if "-u" not in segment and "-U" not in segment and "--user" not in segment.lower():
        return segment
    cmd = _command_name_for_segment(segment)
    if cmd in _CRED_U_COMMANDS:
        if (
            "[" not in segment
            and "//" not in segment
            and '"' not in segment
            and "'" not in segment
            and _CLI_U_SPACED_CANDIDATE_RE.search(segment) is None
        ):
            return _CLI_U_UNQUOTED_VAL_RE.sub(r"\1\2" + _REDACTED, segment)
        return _redact_cli_u_unquoted_smug(segment)
    if ":" in segment:
        return _CLI_U_COLON_VAL_RE.sub(_format_cli_val_replacement, segment)
    return segment


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    if "--" in text:
        text = _redact_cli_always_secret(text)
    if "-u" not in text and "-U" not in text and "--user" not in text.lower():
        return text
    if "\n" not in text and ";" not in text and "|" not in text and "&" not in text:
        return _redact_cli_u_segment(text)
    if '"' not in text and "'" not in text:
        parts = _CLI_SEG_SPLIT_RE.split(text)
        for idx in range(0, len(parts), 2):
            parts[idx] = _redact_cli_u_segment(parts[idx])
        return "".join(parts)

    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    scan_pos = 0
    current_cmd = ""
    cmd_initialized = False
    while pos < n:
        match = _CLI_U_VAL_RE.search(text, pos)
        if match is None:
            break
        flag_start = match.start()
        if flag_start > scan_pos or not cmd_initialized:
            seg = text[scan_pos:flag_start]
            last_sep = -1
            for sep_ch in ("\n", ";", "|", "&"):
                found = seg.rfind(sep_ch)
                if found > last_sep:
                    last_sep = found
            if last_sep != -1:
                current_cmd = _command_name_for_segment(seg[last_sep + 1 :])
                cmd_initialized = True
            elif not cmd_initialized:
                current_cmd = _command_name_for_segment(seg)
                cmd_initialized = True
        scan_pos = match.end()
        val = (
            match.group(3)
            if match.group(3) is not None
            else (match.group(4) if match.group(4) is not None else match.group(5))
        )
        if current_cmd in _CRED_U_COMMANDS or (val is not None and ":" in val):
            val_start = match.end(2) if match.group(2) is not None else match.end(1)
            if match.group(3) is None and match.group(4) is None:
                smug_end = _consume_smuggled_end(
                    text,
                    val_start,
                    _CLI_STOP_RE,
                    allow_single_red_tail=False,
                    skip_urls_and_flags=True,
                    skip_param_assign=True,
                    allow_secret_single_red_tail=True,
                )
                if smug_end is None or smug_end <= match.end():
                    ext_end = _extend_cli_val_end(text, match.end())
                    smug_end = ext_end if ext_end > match.end() else None
                if smug_end is not None and smug_end > match.end():
                    out.append(text[cursor:val_start])
                    out.append(_REDACTED)
                    cursor = smug_end
                    pos = smug_end
                    scan_pos = smug_end
                    continue
            out.append(text[cursor:flag_start])
            out.append(_format_cli_val_replacement(match))
            cursor = match.end()
            pos = match.end()
            continue
        pos = match.end()
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _parse_digest_param_list(text: str, start: int) -> tuple[list[tuple[int, int, str]], int]:
    """Parse an RFC 7616 Digest auth-param list starting at start, returning (replacements, end_pos)."""
    n = len(text)
    pos = start
    end_pos = start
    replacements: list[tuple[int, int, str]] = []
    while pos < n:
        pm = _DIGEST_PARAM_PREFIX_RE.match(text, pos)
        if pm is None:
            break
        param_low = pm.group(1).lower()
        is_secret = param_low in _DIGEST_SECRET_PARAMS or _is_secret_key_name(param_low)
        v_start = pm.end()
        if v_start >= n:
            end_pos = v_start
            break
        if text.startswith(r"\"", v_start):
            inner_start = v_start + 2
            j = inner_start
            closed = False
            while j < n:
                if text[j] == "\n":
                    break
                if text[j : j + 2] == r"\"":
                    closed = True
                    break
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            if is_secret and j > inner_start and text[inner_start:j] != _REDACTED:
                replacements.append((inner_start, j, _REDACTED))
            end_pos = j + 2 if closed else j
        elif text[v_start] == '"':
            inner_start = v_start + 1
            j = inner_start
            closed = False
            while j < n:
                ch = text[j]
                if ch == "\n":
                    break
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == '"':
                    closed = True
                    break
                j += 1
            if is_secret and j > inner_start and text[inner_start:j] != _REDACTED:
                replacements.append((inner_start, j, _REDACTED))
            end_pos = j + 1 if closed else j
        elif text[v_start] == "'":
            inner_start = v_start + 1
            j = inner_start
            while j < n and text[j] not in ("\n", "'"):
                j += 1
            closed = j < n and text[j] == "'"
            if is_secret and j > inner_start and text[inner_start:j] != _REDACTED:
                replacements.append((inner_start, j, _REDACTED))
            end_pos = j + 1 if closed else j
        else:
            if is_secret and text[v_start] in ("[", "/"):
                marker = _scan_redacted_marker(text, v_start)
                if marker is not None:
                    m_end, m_nested = marker
                    tok_end = _find_token_end_skip_redacted(text, m_end, _DIGEST_UNQUOTED_STOP_RE)
                    peek = tok_end
                    while peek < n and text[peek] in (" ", "\t"):
                        peek += 1
                    if peek < n and _DIGEST_PARAM_PREFIX_RE.match(text, peek) is not None:
                        end_pos = tok_end
                        if m_nested or text[v_start:tok_end] != _REDACTED:
                            replacements.append((v_start, tok_end, _REDACTED))
                    else:
                        smug_end = _consume_smuggled_end(
                            text,
                            v_start,
                            _DIGEST_UNQUOTED_STOP_RE,
                            allow_single_red_tail=False,
                            skip_urls_and_flags=True,
                            skip_param_assign=True,
                            allow_secret_single_red_tail=True,
                        )
                        end_pos = smug_end if smug_end is not None and smug_end > v_start else tok_end
                        if end_pos > v_start and text[v_start:end_pos] != _REDACTED:
                            replacements.append((v_start, end_pos, _REDACTED))
                else:
                    smug_end = _consume_smuggled_end(
                        text,
                        v_start,
                        _DIGEST_UNQUOTED_STOP_RE,
                        allow_single_red_tail=False,
                        skip_urls_and_flags=True,
                        skip_param_assign=True,
                        allow_secret_single_red_tail=True,
                    )
                    if smug_end is not None and smug_end > v_start:
                        end_pos = smug_end
                        if text[v_start:end_pos] != _REDACTED:
                            replacements.append((v_start, end_pos, _REDACTED))
                    else:
                        v_end = _find_token_end_skip_redacted(text, v_start, _DIGEST_UNQUOTED_STOP_RE)
                        end_pos = v_end
                        if v_end > v_start and text[v_start:v_end] != _REDACTED:
                            replacements.append((v_start, v_end, _REDACTED))
            else:
                v_end = _find_token_end_skip_redacted(text, v_start, _DIGEST_UNQUOTED_STOP_RE)
                end_pos = v_end
                if is_secret and v_end > v_start and text[v_start:v_end] != _REDACTED:
                    replacements.append((v_start, v_end, _REDACTED))

        scan = end_pos
        while scan < n and text[scan] in (" ", "\t"):
            scan += 1
        if scan < n and text[scan] == ",":
            scan += 1
            while scan < n and text[scan] in (" ", "\t"):
                scan += 1
        elif scan == end_pos:
            break
        if scan >= n or _DIGEST_PARAM_PREFIX_RE.match(text, scan) is None:
            break
        pos = scan
    return replacements, end_pos


def _redact_standalone_auth(text: str) -> str:
    low = text.lower()
    if not (
        "bearer" in low
        or "basic" in low
        or "oauth" in low
        or "digest" in low
        or "apikey" in low
        or "aws4-hmac-sha256" in low
        or "negotiate" in low
        or "ntlm" in low
        or "hoba" in low
    ):
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _STANDALONE_AUTH_SCHEME_RE.search(text, pos)
        if match is None:
            break
        scheme_low = match.group(1).lower()
        val_start = match.end()
        if val_start >= n:
            break
        if scheme_low == "digest" and _DIGEST_PARAM_PREFIX_RE.match(text, val_start) is not None:
            repls, digest_end = _parse_digest_param_list(text, val_start)
            for rep_start, rep_end, rep_text in repls:
                out.append(text[cursor:rep_start])
                out.append(rep_text)
                cursor = rep_end
            pos = max(digest_end, val_start)
            continue
        smug_end = _consume_smuggled_end(
            text,
            val_start,
            _STANDALONE_AUTH_STOP_RE,
            allow_single_red_tail=False,
            skip_urls_and_flags=True,
            skip_param_assign=True,
            allow_secret_single_red_tail=True,
        )
        if smug_end is not None and smug_end > val_start:
            val_span = text[val_start:smug_end]
            if val_span == _REDACTED:
                pos = smug_end
                continue
            out.append(text[cursor:val_start])
            out.append(_REDACTED)
            cursor = smug_end
            pos = smug_end
            continue
        val_end = _find_token_end_skip_redacted(text, val_start, _STANDALONE_AUTH_STOP_RE)
        if val_end <= val_start:
            pos = val_start
            continue
        val = text[val_start:val_end]
        val_low = val.lower()
        if scheme_low == "digest" and val.islower() and val.rstrip(".") in _DIGEST_PROSE_WORDS:
            pos = val_end
            continue
        if scheme_low == "bearer":
            if val_low == "token=" or val_low.startswith("token=[redacted]"):
                pos = val_end
                continue
            if val_low == "token" or (val.islower() and val.rstrip(".") in _BEARER_PROSE_PREPOSITIONS):
                peek = val_end
                while peek < n and text[peek] in (" ", "\t"):
                    peek += 1
                if peek == val_end or peek >= n:
                    pos = val_end
                    continue
                nxt_smug = _consume_smuggled_end(
                    text,
                    peek,
                    _STANDALONE_AUTH_STOP_RE,
                    allow_single_red_tail=False,
                    skip_urls_and_flags=True,
                    skip_param_assign=True,
                    allow_secret_single_red_tail=True,
                )
                if nxt_smug is not None and nxt_smug > peek:
                    if text[peek:nxt_smug] == _REDACTED:
                        pos = nxt_smug
                        continue
                    out.append(text[cursor:peek])
                    out.append(_REDACTED)
                    cursor = nxt_smug
                    pos = nxt_smug
                    continue
                nxt_end = _find_token_end_skip_redacted(text, peek, _STANDALONE_AUTH_STOP_RE)
                if nxt_end <= peek:
                    pos = val_end
                    continue
                nxt_tok = text[peek:nxt_end]
                if nxt_tok.startswith("-"):
                    pos = val_end
                    continue
                if val_low == "token":
                    is_prose_next = nxt_tok.rstrip(
                        "."
                    ).lower() in _BEARER_TOKEN_PROSE_FOLLOWERS and not _looks_like_secret_token(nxt_tok)
                else:
                    is_prose_next = not _looks_like_secret_token(nxt_tok)
                if is_prose_next:
                    pos = val_end
                    continue
                out.append(text[cursor:peek])
                out.append(_REDACTED)
                cursor = nxt_end
                pos = nxt_end
                continue
        # If a non-marker token is immediately followed by a [REDACTED] marker, consume the chain in pass 1.
        peek = val_end
        while peek < n and text[peek] in (" ", "\t"):
            peek += 1
        if peek > val_end and peek < n:
            chain_end = _consume_smuggled_end(
                text,
                peek,
                _STANDALONE_AUTH_STOP_RE,
                allow_single_red_tail=False,
                skip_urls_and_flags=True,
                skip_param_assign=True,
                allow_secret_single_red_tail=True,
            )
            if chain_end is not None and chain_end > peek:
                val_end = chain_end
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = val_end
        pos = val_end
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_nocolon_api_key_headers(text: str) -> str:
    low = text.lower()
    if not (("api" in low and "key" in low) or "token" in low):
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _NOCOLON_API_KEY_RE.search(text, pos)
        if match is None:
            break
        name = match.group(1)
        val_start = match.end()
        if val_start >= n:
            break
        smug_end = _consume_smuggled_end(
            text,
            val_start,
            _NOCOLON_API_KEY_STOP_RE,
            allow_single_red_tail=False,
            skip_urls_and_flags=True,
            skip_param_assign=True,
            allow_secret_single_red_tail=True,
        )
        if smug_end is not None and smug_end > val_start:
            val_span = text[val_start:smug_end]
            if val_span == _REDACTED:
                pos = smug_end
                continue
            out.append(text[cursor:val_start])
            out.append(_REDACTED)
            cursor = smug_end
            pos = smug_end
            continue
        val_end = _find_token_end_skip_redacted(text, val_start, _NOCOLON_API_KEY_STOP_RE)
        if val_end <= val_start:
            pos = val_start
            continue
        val = text[val_start:val_end]
        name_low = name.lower()
        val_low = val.lower()
        if val_low in ("header", "headers"):
            pos = val_end
            continue
        if (" " in name_low or "\t" in name_low) and not name_low.startswith("x") and val_low in _NOCOLON_PROSE_WORDS:
            pos = val_end
            continue
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = val_end
        pos = val_end
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_smuggled_redacted(text: str) -> str:
    if "REDACTED" not in text:
        return text
    if (
        "[[REDACTED" not in text
        and "REDACTED]]" not in text
        and "//" not in text
        and "]/" not in text
        and "]@" not in text
        and "]:/" not in text
        and "]%2f" not in text.lower()
        and _SMUG_ADJ_RE.search(text) is None
    ):
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    search_from = 0
    while search_from < n:
        idx = text.find("REDACTED", search_from)
        if idx == -1:
            break
        left = idx
        while left > cursor and text[left - 1] == "[":
            left -= 1
        right = idx + 8
        while right < n and text[right] == "]":
            right += 1
        open_count = idx - left
        close_count = right - (idx + 8)
        if open_count == 0 or close_count == 0:
            search_from = right
            continue

        is_nested = open_count > 1 or close_count > 1
        prefix_start = left
        has_dbl_slash_prefix = False
        preceded_by_eq = False
        p = left
        while p > cursor and text[p - 1] in (" ", "\t"):
            p -= 1
        if p > cursor and text[p - 1] == "=":
            eq_pos = p - 1
            q = eq_pos
            while q > cursor and text[q - 1] in (" ", "\t"):
                q -= 1
            if q >= cursor + 2 and text[q - 1] == "/" and text[q - 2] == "/":
                has_dbl_slash_prefix = True
            else:
                preceded_by_eq = p == left
        elif p >= cursor + 2 and text[p - 1] == "/" and text[p - 2] == "/":
            slash_left = p
            while slash_left > cursor and text[slash_left - 1] == "/":
                slash_left -= 1
            if not (slash_left > 0 and text[slash_left - 1] == ":"):
                has_dbl_slash_prefix = True
                prefix_start = slash_left

        # Case A: Nested [[REDACTED]] or bare '// [REDACTED]' / '//=[REDACTED]' smuggling.
        if is_nested or has_dbl_slash_prefix:
            smug_end = _consume_smuggled_end(
                text,
                prefix_start,
                _SMUG_STOP_RE,
                allow_single_red_tail=False,
                skip_urls_and_flags=True,
                skip_param_assign=True,
                from_marker_end=right,
                initial_is_smug=True,
            )
            end_pos = smug_end if smug_end is not None and smug_end > right else right
            if end_pos > right or is_nested or has_dbl_slash_prefix:
                out.append(text[cursor:prefix_start])
                out.append(_REDACTED)
                cursor = end_pos
                search_from = end_pos
                continue

        # Case B: [REDACTED]@/<S>, [REDACTED]@<S>, [REDACTED]:/<S>, [REDACTED]//<S>, [REDACTED]%2F<S>, [REDACTED]/<S>.
        scan = right
        while scan < n:
            if text.startswith("@/", scan):
                cont_start = scan + 2
                while cont_start < n and text[cont_start] == "/":
                    cont_start += 1
                tok_end = _find_token_end_skip_redacted(text, cont_start, _SMUG_SLASH_STOP_RE)
                if tok_end > cont_start:
                    scan = tok_end
                    continue
                break
            if text[scan] == "@" and not (left >= 3 and text[left - 3 : left] == "://"):
                tok_start = scan + 1
                while tok_start < n and text[tok_start] in (" ", "\t"):
                    tok_start += 1
                tok_end = _find_token_end_skip_redacted(text, tok_start, _SMUG_SLASH_STOP_RE)
                tok = text[tok_start:tok_end]
                if tok:
                    if tok.startswith(":") and tok_end > tok_start + 1:
                        scan = tok_end
                        continue
                    if "." not in tok:
                        host_check = tok
                        if ":" in tok:
                            maybe_host, maybe_port = tok.rsplit(":", 1)
                            if maybe_port.isdigit():
                                host_check = maybe_host
                        if host_check and _looks_like_secret_token(host_check):
                            scan = tok_end
                            continue
                break
            if text.startswith(":/", scan):
                cont_start = scan + 2
                while cont_start < n and text[cont_start] == "/":
                    cont_start += 1
                tok_end = _find_token_end_skip_redacted(text, cont_start, _SMUG_SLASH_STOP_RE)
                if tok_end > cont_start:
                    scan = tok_end
                    continue
                break
            if text.startswith("//", scan):
                cont_start = scan + 2
                while cont_start < n and text[cont_start] == "/":
                    cont_start += 1
                tok_end = _find_token_end_skip_redacted(text, cont_start, _SMUG_SLASH_STOP_RE)
                if tok_end > cont_start:
                    scan = tok_end
                    continue
                break
            if (text.startswith("%2F", scan) or text.startswith("%2f", scan)) and not preceded_by_eq:
                cont_start = scan + 3
                tok_end = _find_token_end_skip_redacted(text, cont_start, _SMUG_SLASH_STOP_RE)
                if tok_end > cont_start:
                    scan = tok_end
                    continue
                break
            if scan < n and text[scan] == "/" and not preceded_by_eq:
                cont_start = scan + 1
                tok_end = _find_token_end_skip_redacted(text, cont_start, _SMUG_SLASH_STOP_RE)
                if tok_end > cont_start:
                    scan = tok_end
                    continue
                break
            break
        if scan > right:
            out.append(text[cursor:left])
            out.append(_REDACTED)
            cursor = scan
            search_from = scan
            continue

        # Case C: Chained bare '[REDACTED] [REDACTED] <S>' markers.
        ws = right
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws > right and ws < n and _scan_redacted_marker(text, ws) is not None:
            smug_end = _consume_smuggled_end(
                text,
                left,
                _SMUG_STOP_RE,
                allow_single_red_tail=False,
                skip_urls_and_flags=True,
                skip_param_assign=True,
                from_marker_end=right,
                initial_is_smug=False,
            )
            if smug_end is not None and smug_end > right:
                out.append(text[cursor:left])
                out.append(_REDACTED)
                cursor = smug_end
                search_from = smug_end
                continue

        search_from = right
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_tokens_and_webhooks(text: str) -> str:
    if "discord.com/api" in text or "discordapp.com/api" in text:
        text = _DISCORD_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if "hooks.slack.com/" in text:
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if "eyJ" in text:
        text = _JWT_RE.sub(_REDACTED, text)
    if any(marker in text for marker in _TOKEN_PREFILTER_MARKERS):
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if "." in text and ("mfa." in text or "M" in text or "N" in text or "O" in text):
        text = _DISCORD_TOKEN_RE.sub(_REDACTED, text)
    return text


def _sanitize_diagnostic(text: Any) -> str:
    if type(text) is not str:
        text = str(text)
    if not text:
        return ""
    text = _strip_ansi_and_controls(text)
    text = _redact_key_blobs(text)
    text = _redact_quoted_cli_headers(text)
    text = _redact_json_and_escaped_headers(text)
    text = _redact_headers_and_yaml(text)
    text = _redact_uris_and_bare_creds(text)
    text = _redact_params(text)
    text = _redact_cli_flags(text)
    text = _redact_standalone_auth(text)
    text = _redact_nocolon_api_key_headers(text)
    text = _redact_smuggled_redacted(text)
    text = _redact_tokens_and_webhooks(text)
    if "\t" in text:
        text = text.replace("\t", " ")
    text = _collapse_nested_redacted(text)
    return text


def _truncate_text(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    suffix = "... [truncated]"
    if max_len <= len(suffix):
        return text[:max_len]
    return text[: max_len - len(suffix)] + suffix


def _format_diagnostic(text: Any, *, max_len: int = _MAX_DIAGNOSTIC_LEN) -> str:
    """Sanitize BEFORE truncation so partial secrets cannot leak across truncation boundaries."""
    sanitized = _sanitize_diagnostic(text)
    return _truncate_text(sanitized, max_len)


def _resolve_hermes_ping(environ: Mapping[str, str] | None = None) -> str | None:
    env = os.environ if environ is None else environ
    raw_home = env.get("HOME")
    if raw_home is None:
        return None
    try:
        home = _validate_home_dir(raw_home)
    except ValueError:
        return None
    candidate = os.path.join(home, ".local", "bin", "hermes-ping")
    try:
        st = os.stat(candidate)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if (st.st_mode & stat.S_IWOTH) != 0:
        return None
    if not os.access(candidate, os.X_OK):
        return None
    return candidate


def _terminate_process_group(proc: subprocess.Popen[bytes], *, grace_s: float = _KILL_GRACE_S) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is int and pid > 1:
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.wait(timeout=grace_s)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_s)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _notify_operator(
    message: Any,
    *,
    timeout_s: int | float = _PING_TIMEOUT_S,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Send one bounded, sanitized hermes-ping notice; missing/failing ping never blocks."""
    if type(message) is not str:
        return False
    timeout_val = _validate_subprocess_timeout(timeout_s, max_s=_MAX_PING_TIMEOUT_S)
    sanitized = _format_diagnostic(message, max_len=_MAX_PING_MSG_LEN)
    single_line = " ".join(sanitized.splitlines()).strip()
    if not single_line or single_line.startswith("-") or _has_unsafe_control_or_format(single_line):
        return False
    ping_bin = _resolve_hermes_ping(environ=environ)
    if ping_bin is None:
        return False
    try:
        proc = subprocess.Popen(
            [ping_bin, single_line],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except OSError:
        return False
    try:
        rc = proc.wait(timeout=timeout_val)
        return rc == 0
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc)
        return False
    except BaseException:
        _terminate_process_group(proc)
        raise


def _resolve_safe_timeout_bin(get_bin_path_fn: Callable[[str], str | None] | None) -> str | None:
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)
    if timeout_bin is None:
        return None
    return _validate_abs_path("timeout binary", timeout_bin)


def _validate_command_argv(args: Any) -> list[str]:
    if type(args) not in (list, tuple) or not args:
        raise ValueError("command argv must be a non-empty list or tuple")
    if len(args) > _MAX_ARGV_LEN:
        raise ValueError("command argv exceeds maximum length (%d)" % _MAX_ARGV_LEN)
    argv: list[str] = []
    for index, element in enumerate(args):
        if type(element) is not str:
            raise ValueError("command argv[%d] must be a string" % index)
        if "\x00" in element or _has_surrogate(element):
            raise ValueError("command argv[%d] contains unsafe NUL or surrogate characters" % index)
        if len(element) > _MAX_ARG_LEN:
            raise ValueError("command argv[%d] exceeds maximum length" % index)
        argv.append(element)
    executable = argv[0]
    if not executable or executable != executable.strip() or executable.startswith("-"):
        raise ValueError("command executable is invalid")
    if _has_unsafe_control_or_format(executable):
        raise ValueError("command executable contains unsafe control characters")
    return argv


def _coerce_cmd_stream(name: str, value: Any, *, max_len: int) -> str:
    if value is None:
        return ""
    if type(value) is str:
        return value[:max_len]
    if type(value) is bytes:
        return value[: max_len * 4].decode("utf-8", errors="replace")[:max_len]
    raise RuntimeError("unexpected %s type from run_command" % name)


def _make_guarded_run_command(
    module: Any,
    *,
    cmd_timeout_s: int | float = _DEFAULT_CMD_TIMEOUT_S,
) -> Callable[..., tuple[int, str, str]]:
    validated_timeout = _validate_subprocess_timeout(cmd_timeout_s, max_s=_MAX_CMD_TIMEOUT_S)
    timeout_int = max(1, math.ceil(validated_timeout))
    get_bin_path = getattr(module, "get_bin_path", None)
    timeout_bin = _resolve_safe_timeout_bin(get_bin_path if callable(get_bin_path) else None)

    def guarded_run_command(args: Any, *positional: Any, **kwargs: Any) -> tuple[int, str, str]:
        argv = _validate_command_argv(args)
        if kwargs.get("use_unsafe_shell"):
            raise ValueError("use_unsafe_shell is forbidden")
        if kwargs.get("expand_user_and_vars"):
            raise ValueError("expand_user_and_vars is forbidden")
        exec_cmd = list(argv)
        if timeout_bin is not None and exec_cmd[0] != timeout_bin and os.path.basename(exec_cmd[0]) != "timeout":
            exec_cmd = [timeout_bin, "--", str(timeout_int)] + exec_cmd
        result = module.run_command(exec_cmd, *positional, **kwargs)
        if type(result) not in (tuple, list) or len(result) != 3:
            raise RuntimeError("run_command returned an unexpected result shape")
        rc, raw_out, raw_err = result
        if type(rc) is not int:
            raise RuntimeError("run_command returned a non-integer exit code")
        out_text = _coerce_cmd_stream("stdout", raw_out, max_len=_MAX_CMD_OUTPUT_CHARS)
        err_raw = _coerce_cmd_stream("stderr", raw_err, max_len=_MAX_CMD_OUTPUT_CHARS)
        if rc == 124:
            timeout_note = "ADB command timed out after %ds" % timeout_int
            err_raw = (err_raw + "\n" if err_raw else "") + timeout_note
        err_text = _format_diagnostic(err_raw, max_len=_MAX_DIAGNOSTIC_LEN)
        return rc, out_text, err_text

    return guarded_run_command


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            host=dict(type="str"),
            purpose=dict(type="str", default="deploy-termux"),
            timeout=dict(type="int", default=600),
            poll_interval=dict(type="int", default=10),
            only_unless_key_authorized=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params.get("device"))
        host = _validate_host(module.params.get("host"))
        purpose = _validate_purpose(module.params.get("purpose"))
        timeout = _validate_bounded_int("timeout", module.params.get("timeout"), min_value=1, max_value=_MAX_TIMEOUT_S)
        poll_interval = _validate_bounded_int(
            "poll_interval",
            module.params.get("poll_interval"),
            min_value=1,
            max_value=_MAX_POLL_INTERVAL_S,
        )
        only_unless_key_authorized = _validate_bool(
            "only_unless_key_authorized",
            module.params.get("only_unless_key_authorized"),
        )
        check_mode = _validate_bool("check_mode", module.check_mode)
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)), key_state="")
        return

    if not device or check_mode:
        module.exit_json(changed=False, checked=False, waited=False, key_state="")
        return

    try:
        guarded_run = _make_guarded_run_command(module, cmd_timeout_s=min(_DEFAULT_CMD_TIMEOUT_S, timeout))
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)), key_state="")
        return

    key_state = ""
    if only_unless_key_authorized:
        try:
            raw_key_state = adbkey_state(guarded_run, device)
        except (RuntimeError, ValueError, OSError) as exc:
            module.fail_json(msg=_format_diagnostic(str(exc)), key_state="")
            return
        if type(raw_key_state) is not str or raw_key_state not in _VALID_KEY_STATES:
            module.fail_json(msg="adbkey_state returned an invalid key state", key_state="")
            return
        key_state = raw_key_state
        if key_state == "authorized":
            module.exit_json(changed=False, checked=False, waited=False, key_state=key_state)
            return

    effective_poll_s = min(poll_interval, timeout)
    try:
        waited = wait_for_unlocked_screen(
            guarded_run,
            device,
            host=host,
            purpose=purpose,
            timeout_s=timeout,
            poll_s=effective_poll_s,
            notify=_notify_operator,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)), key_state=key_state)
        return

    if type(waited) is not bool:
        module.fail_json(msg="wait_for_unlocked_screen returned a non-boolean waited flag", key_state=key_state)
        return

    module.exit_json(changed=False, checked=True, waited=waited, key_state=key_state)


if __name__ == "__main__":
    main()
