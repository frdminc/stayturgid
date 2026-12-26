# -*- coding: utf-8 -*-
"""Lookup plugin: resolve fleet alias to ADB target on the control node."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: adb_device
short_description: Resolve stayturgid fleet alias to ADB serial or host:port
description:
  - Reads C(~/.config/stayturgid/devices.conf) (or C(STAYTURGID_DEVICES_CONF)).
  - Prefers USB serial when the device is connected.
  - Otherwise tries LAN then Tailscale C(ip:5555), running C(adb connect) when needed.
  - Scans connected devices by C(ro.serialno) when inventory IPs drift.
  - Unknown aliases pass through unchanged (raw serial or host:port).
options:
  _terms:
    description: Device alias or raw ADB target.
    required: true
"""

EXAMPLES = r"""
- name: Grant Shizuku using resolved ADB target
  ansible.builtin.command:
    argv: [python3, grant.py, "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"]
  delegate_to: localhost
"""

import importlib
import ipaddress
import math
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display

try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import (
        adb_resolve as _collection_adb_resolve,
    )
    from ansible_collections.stayturgid.android_common.plugins.module_utils import (
        adb_timeout as _collection_adb_timeout,
    )

    _adb_resolve_mod: Any = _collection_adb_resolve
    _adb_timeout_mod: Any = _collection_adb_timeout
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_resolve_mod = importlib.import_module("adb_resolve")
    _adb_timeout_mod = importlib.import_module("adb_timeout")

device_row = _adb_resolve_mod.device_row
resolve_adb = _adb_resolve_mod.resolve_adb
DEFAULT_FAST_TIMEOUT = _adb_timeout_mod.DEFAULT_FAST_TIMEOUT
run_command_with_timeout = _adb_timeout_mod.run_command_with_timeout

display = Display()

_REDACTED = "[REDACTED]"
_MAX_TERMS = 1024
_MAX_TERM_LEN = 4096
_MAX_DEVICE_LEN = 255
_MAX_ARGV_LEN = 64
_MAX_ARG_LEN = 65536
_MAX_CMD_TIMEOUT_S = 300.0
_TIMEOUT_GRACE_S = 5.0
_MAX_CMD_OUTPUT_CHARS = 1048576
_MAX_DIAGNOSTIC_LEN = 2048
_MAX_LABEL_LEN = 255

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_META_CHARS = frozenset(";|&$`()<>\\'\"!*?{}[]~#%^=\t\n\r")

_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$")
_DEVICE_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([1-9][0-9]{0,4})$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_TIMEOUT_ARG_RE = re.compile(r"^[1-9][0-9]{0,5}(?:\.[0-9]+)?$")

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
_PPK_SENSITIVE_FIELD_RE = re.compile(
    r"(?:Public-Lines|Argon2-Salt|Private-Lines|Private-MAC|Private-Hash):[ \t]*(?:[^\n\"\\]|\\(?![nr\"]))*"
)
_PPK_PUBLIC_LINES_RE = re.compile(r"^Public-Lines:[ \t]*[0-9]+$")
_PPK_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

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
    r"|authentication-info"
    r"|(?:set-)?cookie"
    r"|(?:x-)?private-token"
    r"|(?:x-)?api[ \t_-]{0,16}key"
    r"|(?:x-)?(?:auth|access|refresh|session|secret|csrf|xsrf|id|gitlab|github|vault)-token"
    r"|x-(?:token|secret|password|passwd|client-secret|webhook-secret|signing-secret"
    r"|functions-key|signature|slack-signature|hub-signature(?:-256)?)"
    r"|ocp-apim-subscription-key"
    r"|x-goog-[a-z0-9_-]{1,64}"
    r"|x-amz-[a-z0-9_-]{1,64}"
    r"|x-ovh-(?:application(?:-key|-secret)?|consumer(?:-key)?|signature)"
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
    r"(?:(Bearer|Basic|Token|Digest|OAuth|ApiKey|AWS4-HMAC-SHA256)[ \t]+)?"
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
        "authenticationinfo",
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
        "xovhapplication",
        "xovhapplicationkey",
        "xovhapplicationsecret",
        "xovhconsumer",
        "xovhconsumerkey",
        "xovhsignature",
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

_URI_RAW_INTRO_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]{0,31}:[/\\]{2,}[ \t]*|(?:^|(?<=[\s\"'(=,;{\[|]))/{2,})")
_URI_RAW_STOP_RE = re.compile(r"[\s/?#\"'<>(){},;`]|\\[/\"'nrt\\]")
_URI_RAW_CONT_STOP_RE = re.compile(r"[\s?#&\"'<>(){},;`]|\\[/\"'nrt\\]")

_URI_ENC2_INTRO_RE = re.compile(
    r"(?i)(?::|%3a|%253a)(?:/|%2f|%252f){2,}(?:[ \t]|%2520|%20)*|(?:^|(?<=[\s\"'(=,;{\[|]))(?:%252f|%2f|/){2,}"
)
_URI_ENC2_STOP_RE = re.compile(r"(?i)[\s/?#\"'&;<>(){},`]|%25(?:2[0237f]|3f|0[ad])|%(?:2[0237f]|3f|0[ad])")
_URI_ENC2_CONT_STOP_RE = re.compile(r"(?i)[\s?#\"'&;<>(){},`]|%25(?:2[0237]|3f|0[ad])|%(?:2[0237]|3f|0[ad])")

_URI_ENC1_INTRO_RE = re.compile(r"(?i)(?::|%3a)(?:/|%2f){2,}(?:[ \t]|%20)*|(?:^|(?<=[\s\"'(=,;{\[|]))(?:%2f){2,}")
_URI_ENC1_STOP_RE = re.compile(r"(?i)[\s/?#\"'&;<>(){},`]|%(?:2[0237f]|3f|0[ad])")
_URI_ENC1_CONT_STOP_RE = re.compile(r"(?i)[\s?#\"'&;<>(){},`]|%(?:2[0237]|3f|0[ad])")

_SPACED_RED_WS_RE = re.compile(r"(?i)(?:[ \t]|%2520|%20)+")
_SPACED_RED_TOK_STOP_RE = re.compile(r"(?i)[\s/?#\"'<>(){},;`]|%25(?:2[0237f]|3f|0[ad])|%(?:2[0237f]|3f|0[ad])")
_SPACED_RED_AT_MARKERS = ("%2540", "%40", "@")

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
_AUTH_SCHEME_PREFIX_RE = re.compile(r"(?i)(Bearer|Basic|Token|Digest|OAuth|ApiKey|AWS4-HMAC-SHA256)[ \t]+")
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
    r"|(?:proxy-|http-|ftp-|db-)?password|passwd|passphrase|auth-pass|(?:proxy-)?authorization|auth|proxy-user))"
    r"([ \t]*=[ \t]*|[ \t]+)"
)
_CLI_U_UNQUOTED_PREFIX_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))(--user|-[uU])([ \t]*=[ \t]*|[ \t]+|(?=[A-Za-z0-9_.\[\]\"'-]*:))"
)
_CLI_U_UNQUOTED_VAL_RE = re.compile(
    r"(?:^|(?<=[\s;|&(\"'`]))"
    r"(--user|-[uU])"
    r"([ \t]*=[ \t]*|[ \t]+|(?=[A-Za-z0-9_.\[\]'-]*:))"
    r"(?:\[+REDACTED\]+[^\s;|&)}\]><\"']*|[^\s;|&)}\]><\"']+)"
)
_CLI_U_SPACED_TAIL_RE = re.compile(
    r"-(?:-user|[uU])(?:[ \t]*=[ \t]*|[ \t]+)[^\s;|&)}\]><\"'-][^\s;|&)}\]><\"']*[ \t]+[^\s;|&)}\]><\"'-]"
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
    r"(?i)\b(Bearer|Basic|Token|AWS4-HMAC-SHA256|OAuth|Digest|Negotiate|NTLM|HOBA|ApiKey)\b([ \t]+)"
)
_STANDALONE_AUTH_STOP_RE = re.compile(r"[\s\"'<>)}\],;]")

_DIGEST_PARAM_RE = re.compile(
    r"(?i)([A-Za-z][A-Za-z0-9_-]{0,31}\*?)[ \t]*=[ \t]*(?:\"([^\"\n\\]*(?:\\.[^\"\n\\]*)*)\"|([^\s,;\"'<>)}\]]+))"
)
_RFC7616_DIGEST_KEYS = frozenset(
    {
        "algorithm",
        "charset",
        "cnonce",
        "domain",
        "nc",
        "nextnonce",
        "nonce",
        "opaque",
        "qop",
        "realm",
        "response",
        "rspauth",
        "snonce",
        "stale",
        "uri",
        "userhash",
        "username",
    }
)

_NOCOLON_API_KEY_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])((?:x[ \t_-]{1,2})?api(?:[ \t_-]{1,4}key|key))([ \t]+)")
_NOCOLON_API_KEY_STOP_RE = re.compile(r"[\s,;}\"'\]<>:=]")
_NOCOLON_PROSE_WORDS = frozenset(
    {
        "accepted",
        "and",
        "are",
        "authentication",
        "cache",
        "call",
        "can",
        "cannot",
        "check",
        "configured",
        "denied",
        "disabled",
        "docs",
        "empty",
        "enabled",
        "env",
        "error",
        "expired",
        "failed",
        "failure",
        "file",
        "for",
        "format",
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
        "parsing",
        "path",
        "provided",
        "refresh",
        "rejected",
        "required",
        "revoked",
        "rotated",
        "rotation",
        "set",
        "store",
        "supplied",
        "to",
        "type",
        "unset",
        "validation",
        "value",
        "values",
        "var",
        "variable",
        "verification",
        "was",
        "were",
        "with",
        "without",
    }
)
_BEARER_SMUG_STOPWORDS = frozenset(
    {"and", "at", "by", "call", "error", "failed", "failure", "for", "from", "in", "of", "on", "or", "to", "with"}
)
_AUTH_SCHEME_KEYWORDS = frozenset(
    {"apikey", "aws4-hmac-sha256", "basic", "bearer", "digest", "hoba", "negotiate", "ntlm", "oauth", "token"}
)
_AUTH_TAIL_PROSE_WORDS = (
    _NOCOLON_PROSE_WORDS
    | _BEARER_SMUG_STOPWORDS
    | _AUTH_SCHEME_KEYWORDS
    | frozenset({"again", "done", "end", "here", "now", "ok", "okay", "seen", "sent", "status", "there", "used"})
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
    r"(?i)(https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v[0-9]+)?/webhooks/)[0-9]{8,22}/[A-Za-z0-9_-]{20,}"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(https://hooks\.slack(?:-gov)?\.com/(?:services|workflows)/)"
    r"(?:T[A-Z0-9]{5,}/[A-Z0-9]{5,}/[A-Za-z0-9]{12,}"
    r"|T[A-Z0-9]{5,}/[A-Z0-9]{5,}/[0-9]{8,}/[A-Za-z0-9]{12,})"
)


def _has_unsafe_control_or_format(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _validate_timeout_value(value: Any, *, name: str = "timeout") -> float:
    if type(value) is int:
        if value <= 0 or value > _MAX_CMD_TIMEOUT_S:
            raise ValueError("%s must be between 0 and %g seconds" % (name, _MAX_CMD_TIMEOUT_S))
        return float(value)
    if type(value) is float:
        if not math.isfinite(value) or value <= 0.0 or value > _MAX_CMD_TIMEOUT_S:
            raise ValueError("%s must be finite and between 0 and %g seconds" % (name, _MAX_CMD_TIMEOUT_S))
        return value
    raise ValueError("%s must be an int or float" % name)


def _validate_device_spec(value: Any, *, name: str = "device") -> str:
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % name)
    raw = str.__str__(value)
    if not raw:
        raise ValueError("%s must not be empty" % name)
    if len(raw) > _MAX_DEVICE_LEN:
        raise ValueError("%s exceeds maximum length (%d)" % (name, _MAX_DEVICE_LEN))
    if _has_unsafe_control_or_format(raw):
        raise ValueError("%s contains unsafe control or format characters" % name)
    if raw != raw.strip() or any(ch.isspace() for ch in raw):
        raise ValueError("%s must not contain whitespace" % name)
    if raw.startswith("-"):
        raise ValueError("%s must not start with '-'" % name)
    if ".." in raw:
        raise ValueError("%s must not contain '..'" % name)

    ipv6_match = _DEVICE_IPV6_ENDPOINT_RE.fullmatch(raw)
    if ipv6_match is not None:
        addr_str, port_str = ipv6_match.group(1), ipv6_match.group(2)
        try:
            ipaddress.IPv6Address(addr_str)
        except ValueError:
            raise ValueError("%s contains invalid IPv6 address" % name) from None
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            raise ValueError("%s port must be between 1 and 65535" % name)
        return raw

    if any(ch in _SHELL_META_CHARS for ch in raw) or _DEVICE_STANDARD_RE.fullmatch(raw) is None:
        raise ValueError("%s contains invalid characters" % name)
    if ":" in raw:
        if raw.count(":") > 1:
            raise ValueError("%s contains too many ':' separators" % name)
        host_part, port_part = raw.split(":", 1)
        if not host_part or _PORT_RE.fullmatch(port_part) is None:
            raise ValueError("%s contains invalid host:port endpoint" % name)
        port_num = int(port_part)
        if port_num < 1 or port_num > 65535:
            raise ValueError("%s port must be between 1 and 65535" % name)
    return raw


def _validate_term(term: Any) -> str:
    if not isinstance(term, str):
        raise ValueError("term must be a string")
    raw = str.__str__(term)
    if not raw:
        raise ValueError("term must not be empty")
    if len(raw) > _MAX_TERM_LEN:
        raise ValueError("term exceeds maximum length (%d)" % _MAX_TERM_LEN)
    if _has_unsafe_control_or_format(raw):
        raise ValueError("term contains unsafe control or format characters")
    return raw


def _validate_cmd(cmd: Any) -> tuple[list[str], float | None]:
    if isinstance(cmd, (str, bytes, bytearray, Mapping)) or not isinstance(cmd, Sequence):
        raise ValueError("command must be a non-empty sequence of strings")
    if len(cmd) == 0 or len(cmd) > _MAX_ARGV_LEN:
        raise ValueError("command length must be between 1 and %d" % _MAX_ARGV_LEN)
    argv: list[str] = []
    for idx, arg in enumerate(cmd):
        if not isinstance(arg, str):
            raise ValueError("command argument %d must be a string" % idx)
        raw = str.__str__(arg)
        if len(raw) > _MAX_ARG_LEN:
            raise ValueError("command argument %d exceeds maximum length" % idx)
        if _has_unsafe_control_or_format(raw):
            raise ValueError("command argument %d contains unsafe control or format characters" % idx)
        argv.append(raw)

    if not argv[0] or argv[0] != argv[0].strip() or argv[0].startswith("-"):
        raise ValueError("command executable must be a non-flag non-empty string")

    inner_timeout: float | None = None
    if os.path.basename(argv[0]) == "timeout":
        if len(argv) < 3:
            raise ValueError("timeout command must include duration and executable")
        if _TIMEOUT_ARG_RE.fullmatch(argv[1]) is None:
            raise ValueError("timeout duration must be a positive number")
        inner_timeout = _validate_timeout_value(float(argv[1]), name="timeout duration")
        if not argv[2] or argv[2] != argv[2].strip() or argv[2].startswith("-"):
            raise ValueError("wrapped executable must be a non-flag non-empty string")
    return argv, inner_timeout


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
    if text[pos : pos + 2] == r"\n" or text[pos : pos + 2] == r"\r":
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
        and "Public-Lines:" not in text
        and "Argon2-Salt:" not in text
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

    if (
        "Public-Lines:" in text
        or "Argon2-Salt:" in text
        or "Private-Lines:" in text
        or "Private-MAC:" in text
        or "Private-Hash:" in text
    ):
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
            if first_line.startswith("Public-Lines:") and _PPK_PUBLIC_LINES_RE.fullmatch(first_line) is None:
                pos = match.end()
                continue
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
            elif first_line.startswith("Public-Lines:"):
                in_body = True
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


def _consume_digest_params(text: str, start: int) -> int | None:
    """Consume an RFC 7616 Digest parameter list in O(N) starting at start."""
    n = len(text)
    scan = start
    matched_any = False
    while scan < n:
        match = _DIGEST_PARAM_RE.match(text, scan)
        if match is None:
            break
        key = match.group(1).lower().rstrip("*")
        if key not in _RFC7616_DIGEST_KEYS:
            break
        matched_any = True
        scan = match.end()
        sep = scan
        while sep < n and text[sep] in (" ", "\t"):
            sep += 1
        if sep < n and text[sep] == ",":
            after_comma = sep + 1
            while after_comma < n and text[after_comma] in (" ", "\t"):
                after_comma += 1
            if _DIGEST_PARAM_RE.match(text, after_comma) is not None:
                scan = after_comma
                continue
        break
    return scan if matched_any else None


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
                    scheme = (mm.group(3) or "").lower()
                    digest_end = _consume_digest_params(line, val_start) if scheme == "digest" else None
                    if digest_end is not None and digest_end > val_start:
                        val_end = digest_end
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


def _redact_spaced_redacted_userinfo(text: str) -> str:
    """Collapse spaced `[REDACTED] <S>@host` (raw or %20/%2520 + %40/%2540) in O(N)."""
    if "REDACTED" not in text:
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
        if left == idx or right == idx + 8:
            search_from = right
            continue
        scan = right
        saw_ws = False
        while scan < n:
            ws_match = _SPACED_RED_WS_RE.match(text, scan)
            if ws_match is None:
                break
            saw_ws = True
            after_ws = ws_match.end()
            nxt_marker = _scan_redacted_marker(text, after_ws)
            if nxt_marker is not None:
                scan = nxt_marker[0]
                continue
            scan = after_ws
            break
        if not saw_ws or scan >= n:
            search_from = scan if scan > right else right
            continue
        tok_stop = _SPACED_RED_TOK_STOP_RE.search(text, scan)
        tok_end = tok_stop.start() if tok_stop is not None else n
        if tok_end <= scan:
            search_from = scan
            continue
        tok = text[scan:tok_end]
        if tok.startswith("-") or _PARAM_ASSIGN_WORD_RE.match(tok) is not None:
            search_from = tok_end
            continue
        tok_low = tok.lower()
        last_at = -1
        last_at_len = 0
        for marker in _SPACED_RED_AT_MARKERS:
            found = tok_low.rfind(marker)
            if found > last_at:
                last_at = found
                last_at_len = len(marker)
        if last_at < 0:
            search_from = tok_end
            continue
        at_abs = scan + last_at
        after_at = at_abs + last_at_len
        if after_at >= n or not (text[after_at].isalnum() or text[after_at] in (".", "_", "-", "[", "/", "%")):
            search_from = tok_end
            continue
        out.append(text[cursor:left])
        out.append(_REDACTED)
        cursor = at_abs
        search_from = after_at
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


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


def _is_bare_secret_after_redacted_at(right_tok: str, *, has_slash: bool) -> bool:
    if not right_tok or right_tok.startswith("["):
        return False
    low = right_tok.lower()
    if low == "localhost" or low.startswith("localhost:"):
        return False
    if "." in right_tok.rstrip("."):
        return False
    if ":" in right_tok:
        _host_p, port_p = right_tok.split(":", 1)
        if port_p.isdigit() and 1 <= len(port_p) <= 5:
            return False
    if has_slash:
        return _looks_like_secret_token(right_tok)
    return True


def _redact_bare_creds(text: str) -> str:
    if "@" not in text:
        return text
    n = len(text)
    out: list[str] = []
    cursor = 0
    pos = 0
    min_tok_left = 0
    while pos < n:
        at_idx = text.find("@", pos)
        if at_idx == -1:
            break
        left_floor = cursor if cursor > min_tok_left else min_tok_left
        if (at_idx == left_floor or (text[at_idx - 1] in _BARE_CRED_LEFT_DELIMS and text[at_idx - 1] != "/")) and (
            at_idx + 1 >= n or text[at_idx + 1] in _BARE_CRED_RIGHT_DELIMS
        ):
            pos = at_idx + 1
            min_tok_left = pos
            continue
        tok_left = at_idx
        while tok_left > left_floor and text[tok_left - 1] not in _BARE_CRED_LEFT_DELIMS:
            tok_left -= 1
        if text.startswith("REDACTED]", tok_left) or text.startswith("[REDACTED]", tok_left):
            while tok_left > cursor and text[tok_left - 1] == "[":
                tok_left -= 1
        tok_right = at_idx + 1
        last_at = at_idx
        while tok_right < n and text[tok_right] not in _BARE_CRED_RIGHT_DELIMS:
            if text[tok_right] == "/":
                break
            if text[tok_right] == "@":
                last_at = tok_right
            tok_right += 1

        left_part = text[tok_left:last_at]
        if not left_part and tok_left > left_floor and text[tok_left - 1] == "/":
            slash_start = tok_left
            while slash_start > left_floor and text[slash_start - 1] == "/":
                slash_start -= 1
            prev_left = slash_start
            while prev_left > left_floor and text[prev_left - 1] not in _BARE_CRED_LEFT_DELIMS:
                prev_left -= 1
            prev_tok = text[prev_left:slash_start]
            at_delim_right = (last_at + 1 == n) or (text[last_at + 1] in _BARE_CRED_RIGHT_DELIMS)
            right_host = text[last_at + 1 : tok_right]
            right_is_host_or_end = (
                at_delim_right or "." in right_host or ":" in right_host or right_host.lower() == "localhost"
            )
            prev_colon = prev_tok.find(":")
            if prev_colon != -1 and right_is_host_or_end:
                u_part = prev_tok[:prev_colon]
                p_part = prev_tok[prev_colon + 1 :]
                is_host_port = (
                    p_part.isdigit() and 1 <= len(p_part) <= 5 and (u_part.lower() == "localhost" or "." in u_part)
                )
                is_non_cred = prev_tok.count(":") == 1 and u_part.lower() in _NON_CRED_SCHEMES
                if p_part and not is_host_port and not is_non_cred:
                    out.append(text[cursor:prev_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
            elif (
                prev_tok
                and not prev_tok.startswith("[")
                and right_is_host_or_end
                and prev_left > left_floor
                and text[prev_left - 1] == "/"
            ):
                prev_slash_start = prev_left
                while prev_slash_start > 0 and text[prev_slash_start - 1] == "/":
                    prev_slash_start -= 1
                if prev_slash_start > 0 and text[prev_slash_start - 1] == ":":
                    sch_start = prev_slash_start - 1
                    while sch_start > 0 and (text[sch_start - 1].isalnum() or text[sch_start - 1] in ("+", "-", ".")):
                        sch_start -= 1
                    scheme = text[sch_start : prev_slash_start - 1].lower()
                    single_slash = prev_left - prev_slash_start == 1
                    if (single_slash and scheme not in _NON_CRED_COLON_SLASH_SCHEMES) or (
                        not single_slash and scheme not in _NON_CRED_SCHEMES
                    ):
                        out.append(text[cursor:prev_left])
                        out.append(_REDACTED)
                        cursor = last_at
                        pos = last_at + 1
                        min_tok_left = pos
                        continue
        if not left_part and not (last_at + 1 < n and text[last_at + 1] == "/"):
            pos = last_at + 1
            min_tok_left = pos
            continue
        if last_at + 1 < n and text[last_at + 1] == "/":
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
            if _is_bare_redacted_marker(left_part) and cont_end > cont_start:
                seg_end = cont_start
                while seg_end < cont_end and text[seg_end] != "/":
                    seg_end += 1
                out.append(text[cursor:tok_left])
                out.append(_REDACTED)
                cursor = seg_end
                pos = seg_end
                min_tok_left = pos
                continue
        first_left_part = text[tok_left:at_idx]
        if _is_bare_redacted_marker(first_left_part) and last_at + 1 < tok_right:
            trim_end = tok_right
            while trim_end > last_at + 1 and text[trim_end - 1] == ".":
                trim_end -= 1
            right_tok = text[last_at + 1 : trim_end]
            has_slash = tok_right < n and text[tok_right] == "/"
            if _is_bare_secret_after_redacted_at(right_tok, has_slash=has_slash):
                out.append(text[cursor:tok_left])
                out.append(_REDACTED)
                cursor = trim_end
                pos = trim_end
                min_tok_left = pos
                continue
            if last_at > at_idx:
                out.append(text[cursor:tok_left])
                out.append(_REDACTED)
                cursor = last_at
                pos = last_at + 1
                min_tok_left = pos
                continue

        colon_idx = left_part.find(":")
        has_valid_right = (last_at + 1 < n) and (
            text[last_at + 1] == "/" or text[last_at + 1].isalnum() or text[last_at + 1] in (".", "_", "-", "[")
        )
        at_delim_right = (last_at + 1 == n) or (text[last_at + 1] in _BARE_CRED_RIGHT_DELIMS)
        preceded_by_slash = tok_left > 0 and text[tok_left - 1] == "/"
        if colon_idx != -1:
            user_part = left_part[:colon_idx]
            pass_part = left_part[colon_idx + 1 :]
            if user_part == "":
                if pass_part and (
                    (preceded_by_slash and (has_valid_right or at_delim_right))
                    or (
                        (tok_left == 0 or text[tok_left - 1] in _BARE_CRED_LEFT_DELIMS)
                        and (has_valid_right or at_delim_right)
                    )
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
                    trim_end = tok_right
                    while trim_end > last_at + 1 and text[trim_end - 1] == ".":
                        trim_end -= 1
                    right_tok = text[last_at + 1 : trim_end]
                    has_slash = tok_right < n and text[tok_right] == "/"
                    if last_at + 1 < trim_end and _is_bare_secret_after_redacted_at(right_tok, has_slash=has_slash):
                        out.append(text[cursor:tok_left])
                        out.append(_REDACTED)
                        cursor = trim_end
                        pos = trim_end
                        min_tok_left = pos
                        continue
                    out.append(text[cursor:tok_left])
                    out.append(_REDACTED)
                    cursor = last_at
                    pos = last_at + 1
                    min_tok_left = pos
                    continue
        elif left_part.startswith("@") and last_at > at_idx:
            out.append(text[cursor:at_idx])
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
        pos = last_at + 1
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
    if "REDACTED" in text:
        text = _redact_spaced_redacted_userinfo(text)
    if has_enc2_at or "%253a%252f%252f" in low:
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
    if skip_urls_and_flags and (tok.startswith("-") or _URL_SCHEME_PREFIX_RE.match(tok) is not None):
        return True
    if skip_param_assign and _PARAM_ASSIGN_WORD_RE.match(tok) is not None:
        return True
    return False


def _trim_trailing_punct(text: str, start: int, end: int) -> int:
    n = len(text)
    if end < n and not text[end].isspace():
        return end
    trimmed = end
    while trimmed > start and text[trimmed - 1] in (".", ":"):
        trimmed -= 1
    return trimmed


def _consume_smuggled_end(
    text: str,
    start: int,
    stop_re: re.Pattern[str],
    *,
    allow_single_red_tail: bool,
    skip_urls_and_flags: bool = False,
    skip_param_assign: bool = True,
    allow_secret_single_red_tail: bool = False,
    allow_non_prose_single_red_tail: bool = False,
    allow_slash_prefix: bool = True,
    from_marker_end: int | None = None,
    initial_is_smug: bool = False,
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
        last_end = from_marker_end
    else:
        if allow_slash_prefix and scan + 1 < n and text[scan] == "/" and text[scan + 1] == "/":
            saw_slash = True
            while scan < n and text[scan] == "/":
                scan += 1
            while scan < n and text[scan] in (" ", "\t"):
                scan += 1
            eq_scan = scan
            if eq_scan < n and text[eq_scan] == "=":
                eq_scan += 1
                while eq_scan < n and text[eq_scan] in (" ", "\t"):
                    eq_scan += 1
                if eq_scan < n and (
                    _scan_redacted_marker(text, eq_scan) is not None or text[eq_scan - 1] in (" ", "\t")
                ):
                    scan = eq_scan
            last_end = scan
        marker = _scan_redacted_marker(text, scan)
        if marker is None:
            if not saw_slash:
                return None
            if scan == start or text[scan - 1] not in (" ", "\t"):
                return None
            tok_end = _find_token_end_skip_redacted(text, scan, stop_re)
            if tok_end > scan and not _is_non_secret_trailing_token(
                text[scan:tok_end],
                skip_urls_and_flags=skip_urls_and_flags,
                skip_param_assign=skip_param_assign,
            ):
                scan = tok_end
                last_end = tok_end
        else:
            m_end, m_nested = marker
            marker_count += 1
            if m_nested:
                saw_nested = True
            scan = m_end
            last_end = m_end
            tok_end = _find_token_end_skip_redacted(text, scan, stop_re)
            if tok_end > scan and stop_re is _PARAM_STOP_RAW_RE:
                tok_end = _trim_trailing_punct(text, scan, tok_end)
            if tok_end > scan:
                saw_suffix = True
                scan = tok_end
                last_end = tok_end

    while scan < n:
        while scan < n:
            ws = scan
            while ws < n and text[ws] in (" ", "\t"):
                ws += 1
            sl = ws
            saw_chain_slash = False
            if allow_slash_prefix and sl + 1 < n and text[sl] == "/" and text[sl + 1] == "/":
                saw_chain_slash = True
                while sl < n and text[sl] == "/":
                    sl += 1
                while sl < n and text[sl] in (" ", "\t"):
                    sl += 1
                eq_sl = sl
                if eq_sl < n and text[eq_sl] == "=":
                    eq_sl += 1
                    while eq_sl < n and text[eq_sl] in (" ", "\t"):
                        eq_sl += 1
                    if eq_sl < n and (_scan_redacted_marker(text, eq_sl) is not None or text[eq_sl - 1] in (" ", "\t")):
                        sl = eq_sl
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
                if tok_end > scan and stop_re is _PARAM_STOP_RAW_RE:
                    tok_end = _trim_trailing_punct(text, scan, tok_end)
                if tok_end > scan:
                    saw_suffix = True
                    scan = tok_end
                    last_end = tok_end
                continue
            if saw_chain_slash and sl < n:
                saw_slash = True
                tok_end = _find_token_end_skip_redacted(text, sl, stop_re)
                if tok_end > sl:
                    scan = tok_end
                    last_end = tok_end
                    continue
            break

        ws = scan
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws == scan or ws >= n:
            break
        is_smug_state = saw_slash or saw_nested or marker_count >= 2
        tok_end = _find_token_end_skip_redacted(text, ws, stop_re)
        if tok_end <= ws:
            break
        tok = text[ws:tok_end]
        if _is_non_secret_trailing_token(
            tok,
            skip_urls_and_flags=skip_urls_and_flags,
            skip_param_assign=skip_param_assign,
        ):
            break
        if allow_non_prose_single_red_tail and tok.lower() in _AUTH_SCHEME_KEYWORDS:
            break
        should_take = (
            is_smug_state
            or (saw_suffix and tok.lower() not in _BEARER_SMUG_STOPWORDS)
            or (allow_single_red_tail and marker_count >= 1)
            or (allow_secret_single_red_tail and marker_count >= 1 and _looks_like_secret_token(tok))
            or (allow_non_prose_single_red_tail and marker_count >= 1 and tok.lower() not in _AUTH_TAIL_PROSE_WORDS)
        )
        if not should_take:
            break
        scan = tok_end
        last_end = tok_end
        peek = scan
        while peek < n and text[peek] in (" ", "\t"):
            peek += 1
        if peek == scan or peek >= n:
            break
        p_sl = peek
        if allow_slash_prefix and p_sl + 1 < n and text[p_sl] == "/" and text[p_sl + 1] == "/":
            while p_sl < n and text[p_sl] == "/":
                p_sl += 1
            while p_sl < n and text[p_sl] in (" ", "\t"):
                p_sl += 1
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
                scheme = scheme_match.group(1).lower()
                if scheme == "digest":
                    digest_end = _consume_digest_params(text, after_scheme)
                    if digest_end is not None and digest_end > val_start:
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
                    allow_single_red_tail=False,
                    skip_urls_and_flags=True,
                    skip_param_assign=True,
                    allow_secret_single_red_tail=True,
                    allow_non_prose_single_red_tail=(
                        delim != ";"
                        and not key.startswith("--")
                        and key_norm not in ("authorization", "proxyauthorization")
                    ),
                )
                if smug_end is not None and smug_end > scan_start:
                    out.append(text[cursor:val_start])
                    out.append(_REDACTED)
                    cursor = smug_end
                    pos = smug_end
                    continue

        val_end = _find_token_end_skip_redacted(text, val_start, stop_re)
        if val_end > val_start and stop_re is _PARAM_STOP_RAW_RE:
            val_end = _trim_trailing_punct(text, val_start, val_end)
        if val_end == val_start:
            pos = op_end
            continue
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
        peek = val_end
        while peek < n and text[peek] in (" ", "\t"):
            peek += 1
        if peek > val_end and peek < n and text[peek] != "-":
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
                val_end = chain_end
        out.append(text[cursor:val_start])
        out.append(_REDACTED)
        cursor = val_end
        pos = val_end
    if cursor < n:
        out.append(text[cursor:])
    return "".join(out)


def _redact_cli_u_unquoted_smug(segment: str) -> str:
    n = len(segment)
    out: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _CLI_U_UNQUOTED_PREFIX_RE.search(segment, pos)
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
        else:
            val_end = _find_token_end_skip_redacted(segment, val_start, _CLI_STOP_RE)
            if val_end > val_start:
                peek = val_end
                while peek < n and segment[peek] in (" ", "\t"):
                    peek += 1
                if peek > val_end and peek < n and segment[peek] != "-":
                    chain_end = _consume_smuggled_end(
                        segment,
                        peek,
                        _CLI_STOP_RE,
                        allow_single_red_tail=segment[val_end - 1] == ":",
                        skip_urls_and_flags=True,
                        skip_param_assign=True,
                        allow_secret_single_red_tail=True,
                        from_marker_end=val_end,
                    )
                    if chain_end is not None and chain_end > val_end:
                        val_end = chain_end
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
        if "[" in segment or "//" in segment:
            return _redact_cli_u_unquoted_smug(segment)
        if '"' not in segment and "'" not in segment:
            if _CLI_U_SPACED_TAIL_RE.search(segment) is not None:
                return _redact_cli_u_unquoted_smug(segment)
            return _CLI_U_UNQUOTED_VAL_RE.sub(r"\1\2" + _REDACTED, segment)
        return _CLI_U_VAL_RE.sub(_format_cli_val_replacement, segment)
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
                val_end = smug_end if smug_end is not None and smug_end > match.end() else match.end()
                if val_end == match.end() and val_end > val_start:
                    peek = val_end
                    while peek < n and text[peek] in (" ", "\t"):
                        peek += 1
                    if peek > val_end and peek < n and text[peek] != "-":
                        chain_end = _consume_smuggled_end(
                            text,
                            peek,
                            _CLI_STOP_RE,
                            allow_single_red_tail=text[val_end - 1] == ":",
                            skip_urls_and_flags=True,
                            skip_param_assign=True,
                            allow_secret_single_red_tail=True,
                            from_marker_end=val_end,
                        )
                        if chain_end is not None and chain_end > val_end:
                            val_end = chain_end
                if val_end > match.end():
                    out.append(text[cursor:val_start])
                    out.append(_REDACTED)
                    cursor = val_end
                    pos = val_end
                    scan_pos = val_end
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


def _redact_standalone_auth(text: str) -> str:
    low = text.lower()
    if not (
        "bearer" in low
        or "basic" in low
        or "token" in low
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
        scheme = match.group(1).lower()
        val_start = match.end()
        if val_start >= n:
            break
        if scheme == "digest":
            digest_end = _consume_digest_params(text, val_start)
            if digest_end is not None and digest_end > val_start:
                out.append(text[cursor:val_start])
                out.append(_REDACTED)
                cursor = digest_end
                pos = digest_end
                continue
        smug_end = _consume_smuggled_end(
            text,
            val_start,
            _STANDALONE_AUTH_STOP_RE,
            allow_single_red_tail=False,
            skip_urls_and_flags=True,
            skip_param_assign=True,
            allow_secret_single_red_tail=True,
            allow_non_prose_single_red_tail=True,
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
        if scheme == "token":
            if val_low in _NOCOLON_PROSE_WORDS or not _looks_like_secret_token(val):
                pos = val_end
                continue
        elif val_low in _BEARER_SMUG_STOPWORDS or val_low in _NOCOLON_PROSE_WORDS:
            pos = val_end
            continue
        elif scheme == "bearer" and val_low in _AUTH_SCHEME_KEYWORDS:
            pos = match.end(1)
            continue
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
                allow_non_prose_single_red_tail=True,
                initial_is_smug=True,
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
    if "api" not in low or "key" not in low:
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
        and "]@/" not in text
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
    low = text.lower()
    if "discord.com/api" in low or "discordapp.com/api" in low:
        text = _DISCORD_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if "hooks.slack.com/" in low or "hooks.slack-gov.com/" in low:
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
    if "eyJ" in text:
        text = _JWT_RE.sub(_REDACTED, text)
    if any(marker in text for marker in _TOKEN_PREFILTER_MARKERS):
        text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if "." in text and ("mfa." in text or "M" in text or "N" in text or "O" in text):
        text = _DISCORD_TOKEN_RE.sub(_REDACTED, text)
    return text


def _sanitize_diagnostic(text: Any) -> str:
    """Strip ANSI/controls and redact credentials/tokens/webhooks in O(N) time."""
    if not isinstance(text, str):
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


def _sanitize_error(text: Any) -> str:
    return _truncate_text(_sanitize_diagnostic(text), _MAX_DIAGNOSTIC_LEN)


def _sanitize_label(text: Any) -> str:
    cleaned = _sanitize_diagnostic(text).replace("\n", " ")
    return _truncate_text(cleaned, _MAX_LABEL_LEN)


def _target_from_cmd(cmd: Any) -> str:
    """Best-effort device/endpoint label for the device-interaction announcement."""
    if isinstance(cmd, (str, bytes, bytearray, Mapping)) or not isinstance(cmd, Sequence):
        return "control-node adb"
    raw_args = list(cmd)
    if not raw_args or not all(isinstance(item, str) for item in raw_args):
        return "control-node adb"
    args = (
        raw_args[2:]
        if len(raw_args) >= 3
        and os.path.basename(raw_args[0]).endswith("timeout")
        and _TIMEOUT_ARG_RE.fullmatch(raw_args[1]) is not None
        else raw_args
    )
    if "-s" in args:
        idx = args.index("-s")
        if idx + 1 < len(args):
            return _sanitize_label(args[idx + 1])
    if len(args) >= 3 and args[1] == "connect":
        return _sanitize_label(args[2])
    return "control-node adb"


def _raw_run_command(cmd: Sequence[str], timeout: float | None = None) -> tuple[int, str, str]:
    try:
        argv, inner_timeout = _validate_cmd(cmd)
        if timeout is not None:
            effective_timeout = _validate_timeout_value(timeout, name="subprocess timeout")
        elif inner_timeout is not None:
            effective_timeout = min(inner_timeout + _TIMEOUT_GRACE_S, _MAX_CMD_TIMEOUT_S)
        else:
            effective_timeout = _validate_timeout_value(DEFAULT_FAST_TIMEOUT, name="DEFAULT_FAST_TIMEOUT")
    except (ValueError, TypeError) as exc:
        raise AnsibleError("adb_device lookup rejected invalid command: %s" % _sanitize_error(exc)) from None

    target = _target_from_cmd(argv)
    cmd_label = _sanitize_error(" ".join(argv))
    sys.stderr.write("🚨📱🚨 USING — %s — control-node adb query (adb_device lookup) — ~30s default\n" % target)
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=effective_timeout,
            check=False,
        )
        rc = proc.returncode
        if type(rc) is not int:
            raise AnsibleError("adb_device lookup received invalid exit status from %s" % cmd_label)
        stdout = proc.stdout if isinstance(proc.stdout, str) else ""
        stderr = proc.stderr if isinstance(proc.stderr, str) else ""
        if len(stdout) > _MAX_CMD_OUTPUT_CHARS:
            raise AnsibleError("adb_device lookup stdout exceeded %d chars for %s" % (_MAX_CMD_OUTPUT_CHARS, cmd_label))
        if len(stderr) > _MAX_CMD_OUTPUT_CHARS:
            raise AnsibleError("adb_device lookup stderr exceeded %d chars for %s" % (_MAX_CMD_OUTPUT_CHARS, cmd_label))
        return rc, stdout, _sanitize_error(stderr)
    except AnsibleError:
        raise
    except subprocess.TimeoutExpired as exc:
        raise AnsibleError(
            "adb_device lookup timed out after %.1fs running %s: %s"
            % (effective_timeout, cmd_label, _sanitize_error(exc))
        ) from None
    except (OSError, ValueError, TypeError) as exc:
        raise AnsibleError("adb_device lookup failed to run %s: %s" % (cmd_label, _sanitize_error(exc))) from None
    finally:
        sys.stderr.write("🟢📱🟢 FREE — %s — control-node adb query complete\n" % target)


def _run_command(cmd: Sequence[str]) -> tuple[int, str, str]:
    """Query-class adb call from the control node (#59) — wrap with the
    shared coreutils timeout(1) helper so a wedged shell/adbd can't hang
    this lookup forever, even if this function is ever called directly
    rather than via resolve_adb(). No get_bin_path_fn override here
    (defaults to None, same as every adb_resolve.py caller upstream of
    this function) — that's deliberate: it makes this call share the same
    process-wide resolved-binary cache as the outer run_command_with_timeout()
    wrap resolve_adb() already applies, so the double-wrap guard reliably
    recognizes an already-wrapped incoming cmd and no-ops instead of
    prefixing `timeout` a second time. A get_bin_path_fn that resolves
    differently (e.g. shutil.which, which searches $PATH rather than the
    fixed candidate list) could pick a different absolute path than the
    outer wrap and defeat that guard."""
    try:
        argv, _inner_timeout = _validate_cmd(cmd)
        fast_timeout = _validate_timeout_value(DEFAULT_FAST_TIMEOUT, name="DEFAULT_FAST_TIMEOUT")
        rc, out, err = run_command_with_timeout(_raw_run_command, argv, timeout=fast_timeout)
    except AnsibleError:
        raise
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError) as exc:
        raise AnsibleError("adb_device lookup command failed: %s" % _sanitize_error(exc)) from None
    stdout = out if isinstance(out, str) else ""
    stderr = err if isinstance(err, str) else ""
    if len(stdout) > _MAX_CMD_OUTPUT_CHARS:
        raise AnsibleError("adb_device lookup stdout exceeded %d chars" % _MAX_CMD_OUTPUT_CHARS)
    if len(stderr) > _MAX_CMD_OUTPUT_CHARS:
        raise AnsibleError("adb_device lookup stderr exceeded %d chars" % _MAX_CMD_OUTPUT_CHARS)
    return rc, stdout, _sanitize_error(stderr)


class LookupModule(LookupBase):
    def run(self, terms: Any, variables: Any = None, **kwargs: Any) -> list[str]:
        templar = getattr(self, "_templar", None)
        if templar is None or not callable(getattr(templar, "template", None)):
            raise AnsibleError("adb_device lookup requires a configured templar")
        if variables is not None and not isinstance(variables, Mapping):
            raise AnsibleError("adb_device lookup variables must be a mapping")
        if isinstance(terms, (str, bytes, bytearray, Mapping)) or not isinstance(terms, Sequence):
            raise AnsibleError("adb_device lookup terms must be a sequence")
        if len(terms) > _MAX_TERMS:
            raise AnsibleError("adb_device lookup received too many terms (max %d)" % _MAX_TERMS)

        ret: list[str] = []
        for idx, term in enumerate(terms):
            try:
                _validate_term(term)
                templated = templar.template(term)
                alias = _validate_device_spec(templated, name="device")
            except AnsibleError:
                raise
            except (OSError, ValueError, TypeError) as exc:
                raise AnsibleError("adb_device lookup invalid term %d: %s" % (idx, _sanitize_error(exc))) from None

            try:
                row = device_row(alias)
            except AnsibleError:
                raise
            except (OSError, ValueError, TypeError) as exc:
                raise AnsibleError("adb_device lookup failed reading devices.conf: %s" % _sanitize_error(exc)) from None

            # A host added to the inventory is not in the rendered devices.conf until the
            # next control-node pass; resolve it from its own device_usb_serial meanwhile
            # (an unknown alias passes through resolve_adb unchanged, as a raw serial).
            if row is None:
                hostvars = variables.get("hostvars") if variables is not None else None
                host_entry = hostvars.get(alias) if isinstance(hostvars, Mapping) else None
                serial = host_entry.get("device_usb_serial") if isinstance(host_entry, Mapping) else None
                if serial is not None:
                    if not isinstance(serial, str):
                        raise AnsibleError("adb_device lookup: device_usb_serial must be a string")
                    serial_raw = str.__str__(serial)
                    if serial_raw and serial_raw != "-":
                        try:
                            serial_clean = _validate_device_spec(serial_raw, name="device_usb_serial")
                        except ValueError as exc:
                            raise AnsibleError(
                                "adb_device lookup invalid device_usb_serial: %s" % _sanitize_error(exc)
                            ) from None
                        display.vv(
                            "adb_device: %s not in devices.conf; using inventory device_usb_serial"
                            % _sanitize_label(alias)
                        )
                        alias = serial_clean

            try:
                resolved = resolve_adb(alias, run_command=_run_command)
            except AnsibleError:
                raise
            except (OSError, subprocess.TimeoutExpired, ValueError, TypeError) as exc:
                raise AnsibleError("adb_device lookup failed resolving device: %s" % _sanitize_error(exc)) from None

            if not isinstance(resolved, str):
                raise AnsibleError("adb_device lookup resolved device must be a string")
            resolved_raw = str.__str__(resolved)
            if not resolved_raw or len(resolved_raw) > _MAX_DEVICE_LEN or _has_unsafe_control_or_format(resolved_raw):
                raise AnsibleError("adb_device lookup resolved invalid device value")
            ret.append(resolved_raw)
        return ret
