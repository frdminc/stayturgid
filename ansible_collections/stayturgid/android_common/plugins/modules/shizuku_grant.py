#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: shizuku_grant
short_description: Grant Shizuku API access to an app via the privileged adb shell
description:
  - Grants C(moe.shizuku.manager.permission.API_V23) with C(pm grant), then forces
    a Shizuku server restart (only if one is already running) so the grant takes
    effect immediately.
  - Runs on the control node against an adb target with a privileged shell
    (Shizuku adbd, uid 2000).
  - >-
    Historically this module also hand-patched Shizuku's C(shizuku.json)
    authorization file directly. That file's per-app C(flags) are only ever a
    cache reconciled from the real C(pm grant)/C(pm revoke) state at Shizuku
    server *startup* (see C(ShizukuConfigManager)'s constructor upstream) --
    editing it directly, or restarting without first fixing the underlying
    C(pm) grant, has no effect on an already-running server. This module no
    longer touches that file at all; C(pm grant) plus a conditional restart is
    both simpler and is the mechanism actually verified to work end-to-end.
options:
  device:
    description: ADB device serial or C(host:5555) target with privileged shell.
    type: str
    required: true
  package:
    description: App package to authorize (e.g. org.stayturgid.agent, com.termux).
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Grant Shizuku to Neo Store
  stayturgid.android_common.shizuku_grant:
    device: "{{ adb_target }}"
    package: com.machiav3lli.fdroid
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: True when the permission was not already granted (a grant + restart happened).
  type: bool
uid:
  description: Resolved app uid.
  type: str
restarted:
  description: True when a Shizuku server restart was attempted as part of this run.
  type: bool
"""

import ipaddress
import math
import re
import shlex
import unicodedata
from typing import Any, Callable, List, Optional, Tuple

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    permission_granted,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.android_common.plugins.module_utils.shizuku import (
    SHIZUKU_PERMISSION,
    parse_uid,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.shizuku_lifecycle import (
    _NATIVE_START,
    restart_shizuku_if_running,
)

REDACTED = "[REDACTED]"
TRUNCATED_SUFFIX = "...[truncated]"

MAX_DEVICE_LENGTH = 255
MAX_PACKAGE_LENGTH = 255
MAX_PERMISSION_LENGTH = 255
MAX_UID_LENGTH = 10
MAX_UID_VALUE = 2_147_483_647
MAX_APK_PATH_LENGTH = 512
MAX_TIMEOUT_SECONDS = 600
MAX_ARGV_LEN = 16
MAX_ARG_CHARS = 4096
MAX_COMMAND_OUTPUT_BYTES = 1024 * 1024
MAX_DIAGNOSTIC_CHARS = 2048

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_NUMERIC_DOTTED_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_MDNS_DEVICE_RE = re.compile(
    r"^adb-[A-Za-z0-9._-]{1,128}(?: \([0-9]{1,6}\))?\._adb-tls-(?:connect|pairing)\._tcp(?:\.local)?\.?$"
)
_ANDROID_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_APK_PATH_RE = re.compile(r"^/[A-Za-z0-9._/~=+@-]+(?:/[A-Za-z0-9._/~=+@-]+)*\.apk$")
_APK_DIR_RE = re.compile(r"^/[A-Za-z0-9._/~=+@-]+(?:/[A-Za-z0-9._/~=+@-]+)*$")
_TIMEOUT_ARG_RE = re.compile(r"^[1-9][0-9]{0,4}$")

# ---------------------------------------------------------------------------
# Diagnostic sanitizer regexes & constants (strictly O(N), zero backtracking)
# ---------------------------------------------------------------------------

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]?"
    r"|\x9b[0-?]*[ -/]*[@-~]?"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b[ -/]{0,8}[0-~]"
    r"|\x1b"
)
_ASCII_UNSAFE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_MULTI_BRACKET_REDACTED_RE = re.compile(r"(\[+)REDACTED(\]+)")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 _-]{0,64}-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 _-]{0,64}-----")
_PEM_BODY_LINE_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z0-9+/=_-]{16,}|(?:Proc-Type|DEK-Info|Comment|Version|Hash|Armor)[ \t]*:[^\n]*)[ \t]*$"
)

_PPK_START_RE = re.compile(r"PuTTY-User-Key-File-[0-9]{1,4}:[^\n]*")
_PPK_HEADER_LINE_RE = re.compile(
    r"^[ \t]*(?:Encryption|Comment|Public-Lines|Private-Lines|Private-MAC|Private-Hash"
    r"|Key-Derivation|Argon2-[A-Za-z0-9-]+)[ \t]*:[^\n]*$"
)
_PPK_BODY_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/=]{16,}[ \t]*$")
_PPK_STANDALONE_MAC_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Private-(?:MAC|Hash)[ \t]*:[ \t]*)[0-9A-Fa-f]{16,256}",
    re.IGNORECASE,
)
_PPK_STANDALONE_PRIV_LINES_RE = re.compile(
    r"(?<![A-Za-z0-9_-])Private-Lines[ \t]*:[ \t]*[0-9]{1,4}(?:(?:\\r\\n|\\n|\n)[ \t]*[A-Za-z0-9+/=]{16,})+",
    re.IGNORECASE,
)

# ASN.1 DER PKCS#8 / PKCS#1 / SEC1 private keys in Base64/Base64URL (allowed after '=').
_DER_B64_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:"
    r"MII[A-Za-z0-9+/_-]{3}IBA[AD][A-Za-z0-9+/_-]{16,}"
    r"|MIG[A-Za-z0-9+/_-]AgEA[A-Za-z0-9+/_-]{16,}"
    r"|M[A-Za-z0-9+/_-]{2}CAQA[A-Za-z0-9+/_-]{16,}"
    r"|M(?:Hc|G8)CAQEE[A-Za-z0-9+/_-]{16,}"
    r"|MI[GH][A-Za-z0-9+/_-]AgEBB[A-Za-z0-9+/_-]{16,}"
    r")={0,2}"
)

_SENSITIVE_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "user_pass",
        "userpass",
        "db_pass",
        "dbpass",
        "db_password",
        "dbpassword",
        "secret",
        "secret_key",
        "secretkey",
        "secret_token",
        "secrettoken",
        "secret_access_key",
        "client_secret",
        "clientsecret",
        "app_secret",
        "appsecret",
        "signing_secret",
        "webhook_secret",
        "jwt_secret",
        "shared_secret",
        "consumer_secret",
        "totp_secret",
        "token",
        "api_token",
        "apitoken",
        "access_token",
        "accesstoken",
        "refresh_token",
        "refreshtoken",
        "id_token",
        "idtoken",
        "auth_token",
        "authtoken",
        "bearer_token",
        "bearertoken",
        "session_token",
        "sessiontoken",
        "private_token",
        "privatetoken",
        "csrf_token",
        "xsrf_token",
        "oauth_token",
        "oauth_token_secret",
        "oauth_verifier",
        "oauth_signature",
        "security_token",
        "bot_token",
        "slack_token",
        "github_token",
        "gitlab_token",
        "npm_token",
        "pypi_token",
        "vault_token",
        "job_token",
        "deploy_token",
        "reset_token",
        "verify_token",
        "invite_token",
        "state_token",
        "api_key",
        "apikey",
        "api_secret",
        "x_api_key",
        "x_api_token",
        "x_auth_token",
        "x_auth_key",
        "x_access_token",
        "x_refresh_token",
        "x_session_token",
        "x_session_id",
        "x_csrf_token",
        "x_xsrf_token",
        "x_secret",
        "x_secret_key",
        "x_secret_token",
        "x_token",
        "x_signature",
        "x_hub_signature",
        "x_hub_signature_256",
        "x_webhook_secret",
        "x_signing_key",
        "x_client_secret",
        "x_master_key",
        "x_user_token",
        "x_vault_token",
        "x_gitlab_token",
        "x_functions_key",
        "x_oc_api_key",
        "auth_key",
        "authkey",
        "access_key",
        "accesskey",
        "access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "private_key",
        "privatekey",
        "signing_key",
        "encryption_key",
        "master_key",
        "ssh_key",
        "tls_key",
        "subscription_key",
        "ocp_apim_subscription_key",
        "authorization",
        "proxy_authorization",
        "authorization_token",
        "authorization_key",
        "cookie",
        "cookie2",
        "set_cookie",
        "session_id",
        "sessionid",
        "session_key",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "asp_net_sessionid",
        "connect_sid",
        "hmac",
        "hmac_key",
        "hmac_secret",
        "hmac_sig",
        "hmac_signature",
        "signature",
        "x_goog_sig",
        "credential",
        "credentials",
        "otp",
        "totp",
        "hotp",
        "auth_code",
        "authcode",
        "authorization_code",
        "mfa_code",
        "verify_code",
        "verification_code",
        "recovery_code",
        "backup_code",
        "passcode",
        "pin",
        "cvv",
        "jwt",
    }
)

_JSON_DOUBLE_KV_RE = re.compile(
    r'("(?P<k>[A-Za-z][A-Za-z0-9 _-]{1,64})"[ \t]*:[ \t]*")(?P<v>[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*)(")'
)
_JSON_SINGLE_KV_RE = re.compile(
    r"('(?P<k>[A-Za-z][A-Za-z0-9 _-]{1,64})'[ \t]*:[ \t]*')(?P<v>[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*)(')"
)
_JSON_NUM_KV_RE = re.compile(
    r"""(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9 _-]{1,64})(?P=q)[ \t]*:[ \t]*(?P<v>-?[0-9]+(?:\.[0-9]+)?)"""
)
_JSON_ESC_KV_PREFIX_RE = re.compile(r'\\"(?P<k>[A-Za-z][A-Za-z0-9 _-]{1,64})\\"[ \t]*:[ \t]*\\"')
_MULTI_SPACE_HDR_ALT = r"(?:API|Private|Auth|Access|Secret|Session)[ \t]+(?:Key|Token|Secret)"
_QUOTED_DBL_HEADER_RE = re.compile(
    r'("[ \t]*(?P<k>'
    + _MULTI_SPACE_HDR_ALT
    + r'|[A-Za-z][A-Za-z0-9_-]{2,64})[ \t]*:[ \t]*)(?P<v>[^"\\\r\n]*(?:\\(?![rn"])[^"\\\r\n]*)*)',
    re.IGNORECASE,
)
_QUOTED_SGL_HEADER_RE = re.compile(
    r"('[ \t]*(?P<k>"
    + _MULTI_SPACE_HDR_ALT
    + r"|[A-Za-z][A-Za-z0-9_-]{2,64})[ \t]*:[ \t]*)(?P<v>[^'\\\r\n]*(?:\\(?![rn'])[^'\\\r\n]*)*)",
    re.IGNORECASE,
)
_JSON_ESC_HEADER_PREFIX_RE = re.compile(
    r'\\"[ \t]*(?P<k>' + _MULTI_SPACE_HDR_ALT + r"|[A-Za-z][A-Za-z0-9_-]{2,64})[ \t]*:[ \t]*",
    re.IGNORECASE,
)

# Line-oriented HTTP headers & YAML keys/block scalars.
_LINE_KEY_VAL_RE = re.compile(r"^([ \t]*(?:-[ \t]+)?)(['\"]?)([A-Za-z][A-Za-z0-9 _-]{0,80})\2([ \t]*:[ \t]*)(.*)$")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#[^\n]*)?[ \t]*$")
_YAML_SIBLING_KEY_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?['\"]?[A-Za-z][A-Za-z0-9 _-]{0,80}['\"]?[ \t]*:(?:[ \t]|$)")
_INLINE_HEADER_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<hname>" + _MULTI_SPACE_HDR_ALT + r"|[A-Za-z][A-Za-z0-9_-]{2,64})(?P<sep>[ \t]*:[ \t]*)",
    re.IGNORECASE,
)
_INLINE_HEADER_VAL_RE = re.compile(r"""[^\r\n"'\\]*(?:\\(?![rn"'])[^\r\n"'\\]*)*""")
_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "set-cookie",
        "private-token",
        "job-token",
        "deploy-token",
        "api-key",
        "apikey",
        "api-token",
        "api-secret",
        "auth-token",
        "auth-key",
        "authorization-token",
        "authorization-key",
        "access-token",
        "access-key",
        "refresh-token",
        "session-token",
        "session-id",
        "session-key",
        "bearer-token",
        "client-secret",
        "secret-key",
        "secret-token",
        "x-api-key",
        "x-api-token",
        "x-auth-token",
        "x-auth-key",
        "x-access-token",
        "x-refresh-token",
        "x-session-token",
        "x-session-id",
        "x-csrf-token",
        "x-xsrf-token",
        "x-secret",
        "x-secret-key",
        "x-secret-token",
        "x-token",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-webhook-secret",
        "x-signing-key",
        "x-client-secret",
        "x-master-key",
        "x-user-token",
        "x-vault-token",
        "x-gitlab-token",
        "x-functions-key",
        "x-oc-api-key",
    }
)
_GOOG_AMZ_SENSITIVE_SUBSTRS = (
    "key",
    "token",
    "secret",
    "sig",
    "auth",
    "cred",
    "jwt",
    "cookie",
    "pass",
    "session",
)

# URI scheme & C-speed authority scanners (raw, backslashed, 1x pct-encoded, 2x pct-encoded).
_URI_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,15}"
    r"(?::(?://|\\/\\/)|%(?:25)?3[aA]%(?:25)?2[fF]%(?:25)?2[fF])"
)
_URI_AUTH_RAW_RE = re.compile(r"""[^\s"'<>(){};,?#/\\]*(?:\\(?![/"nr])[^\s"'<>(){};,?#/\\]*)*""")
_URI_AUTH_PCT1_RE = re.compile(r"""(?:[^\s"'<>(){};,?#/\\\%]|%(?!2[fF]|3[fF]|23|20|26|3[bB])|\\(?![/"nr]))*""")
_URI_AUTH_PCT2_RE = re.compile(
    r"""(?:[^\s"'<>(){};,?#/\\\%]|%(?!25(?:2[fF]|3[fF]|23|20|26|3[bB])|2[fF]|3[fF]|23|20|26|3[bB])|\\(?![/"nr]))*"""
)
_URI_NESTED_SCHEME_END_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,15}(?::|%(?:25)?3[aA])$")
_NON_CRED_URI_SCHEMES = frozenset(
    {
        "mailto",
        "sip",
        "sips",
        "xmpp",
        "acct",
        "urn",
        "tel",
        "data",
        "javascript",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "file",
    }
)

# Bare credentials (user:pass@host, slash_only_pw user:/@host, at_slash_bare user:pass@/).
_BARE_CRED_RAW_RE = re.compile(
    r"(?<![A-Za-z0-9._%+/-])([A-Za-z0-9._~%+\[\]-]{1,128}):"
    r"([^\s@\"'<>()\[\]{};,?#/\\]{1,256}|/+)(@)"
    r"(?=(?:[A-Za-z0-9][A-Za-z0-9._-]{0,252}|\[[0-9A-Fa-f:.]{2,64}\]|/))",
)
_BARE_CRED_PCT_RE = re.compile(
    r"(?<![A-Za-z0-9._%+/-])([A-Za-z0-9._~+\[\]-]{1,128})"
    r"(%(?:25)?3[aA])"
    r"((?:[A-Za-z0-9._~+-]|%(?:25)?[0-9A-Fa-f]{2}){1,256})"
    r"(%(?:25)?40)"
    r"(?=(?:[A-Za-z0-9\[\]._-]|%(?:25)?2[fF]|/))",
)

# Query / matrix / fragment / bare params (O(1) frozenset name lookup + C-speed value scans).
_SENSITIVE_PARAM_NAMES = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "x_api_key",
        "x_goog_api_key",
        "access_key",
        "access_key_id",
        "secret_key",
        "secret_access_key",
        "private_key",
        "signing_key",
        "client_key",
        "app_key",
        "master_key",
        "subscription_key",
        "ocp_apim_subscription_key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_token",
        "bearer_token",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "private_token",
        "oauth_token",
        "oauth_token_secret",
        "oauth_verifier",
        "oauth_signature",
        "security_token",
        "x_amz_security_token",
        "x_goog_security_token",
        "x_amz_credential",
        "x_goog_credential",
        "x_amz_signature",
        "x_goog_signature",
        "x_goog_sig",
        "x_amz_sig",
        "x_auth_token",
        "bot_token",
        "reset_token",
        "verify_token",
        "invite_token",
        "state_token",
        "jwt",
        "bearer",
        "secret",
        "client_secret",
        "app_secret",
        "webhook_secret",
        "signing_secret",
        "shared_secret",
        "consumer_secret",
        "totp_secret",
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "user_pass",
        "db_pass",
        "db_password",
        "authorization",
        "proxy_authorization",
        "auth",
        "credential",
        "credentials",
        "sig",
        "signature",
        "hmac",
        "hmac_sig",
        "hmac_signature",
        "hmac_key",
        "hmac_secret",
        "digest",
        "mac",
        "session",
        "session_id",
        "sessionid",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "asp_net_sessionid",
        "connect_sid",
        "cookie",
        "cookies",
        "otp",
        "totp",
        "hotp",
        "mfa_code",
        "verify_code",
        "verification_code",
        "auth_code",
        "authorization_code",
        "recovery_code",
        "backup_code",
        "passcode",
        "pin",
        "next",
    }
)
_PARAM_CANDIDATE_RE = re.compile(
    r"(?:(?P<delim>[?&;#]|%(?:25)?(?:3[fF]|26|3[bB]|23))|(?<![A-Za-z0-9_.-]))"
    r"(?P<name>[A-Za-z](?:[A-Za-z0-9_-]|%(?:25)?(?:5[fF]|2[dD])){0,63})(?P<eq>=|%(?:25)?3[dD])"
)
_PCT_SEP_RE = re.compile(r"%(?:25)?(?:5[fF]|2[dD])")
_PARAM_VAL_RAW_FAST_RE = re.compile(r"""[^\s&;#"'<>(){},\[\\\]]*(?:\\(?![rn"'])[^\s&;#"'<>(){},\[\\\]]*)*""")
_PARAM_VAL_RAW_MATRIX_FAST_RE = re.compile(r"""[^\s&;#?"'<>(){},\[\\\]]*(?:\\(?![rn"'])[^\s&;#?"'<>(){},\[\\\]]*)*""")
_AUTH_PARAM_SCHEME_RE = re.compile(
    r"(?:Bearer|Basic|Token|Digest|AWS4-HMAC-SHA256|OAuth|Bot|ApiKey|Api-Key)[ \t]+([^\s&;#\"'<>(){},]+)",
    re.IGNORECASE,
)
_PARAM_STOP_RAW = frozenset(" \t\r\n&;#\"'<>(){},")
_PARAM_STOP_MATRIX = frozenset(" \t\r\n&;#?\"'<>(){},")

# CLI credential flags (strictly O(N) monotonic segment splitting + C-speed regexes).
_CLI_WRAPPER_CMDS = frozenset(
    {
        "env",
        "sudo",
        "timeout",
        "nice",
        "nohup",
        "time",
        "command",
        "exec",
        "xargs",
        "stdbuf",
        "ionice",
        "chrt",
        "setsid",
        "strace",
        "ltrace",
        "unbuffer",
        "caffeinate",
    }
)
_NON_AUTH_U_CMDS = frozenset(
    {
        "python",
        "python2",
        "python3",
        "pypy",
        "pypy3",
        "diff",
        "sort",
        "uniq",
        "git",
        "sed",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "ls",
        "id",
        "ps",
        "pgrep",
        "pkill",
        "su",
        "sudo",
        "chown",
        "chmod",
        "tar",
        "zip",
        "unzip",
        "cp",
        "mv",
        "ln",
        "touch",
        "date",
        "uname",
        "stat",
        "cat",
        "head",
        "tail",
        "awk",
        "gawk",
        "mawk",
        "perl",
        "ruby",
        "node",
        "make",
        "pytest",
        "uv",
        "adb",
        "pm",
        "am",
        "cmd",
        "dumpsys",
        "settings",
        "content",
        "monkey",
    }
)
_NON_AUTH_LONG_USER_CMDS = frozenset(
    {
        "adb",
        "pm",
        "am",
        "cmd",
        "dumpsys",
        "content",
        "settings",
        "monkey",
        "systemctl",
        "journalctl",
        "ps",
        "pgrep",
        "pkill",
        "su",
        "sudo",
    }
)
_CLI_LONG_SECRET_FLAGS = frozenset(
    {
        "--token",
        "--access-token",
        "--refresh-token",
        "--auth-token",
        "--api-token",
        "--bearer-token",
        "--session-token",
        "--private-token",
        "--id-token",
        "--bot-token",
        "--oauth-token",
        "--bearer",
        "--oauth2-bearer",
        "--api-key",
        "--apikey",
        "--auth-key",
        "--access-key",
        "--secret-key",
        "--private-key",
        "--signing-key",
        "--client-key",
        "--master-key",
        "--encryption-key",
        "--password",
        "--passwd",
        "--pass",
        "--passphrase",
        "--proxy-password",
        "--db-password",
        "--bind-pw",
        "--http-password",
        "--ftp-password",
        "--secret",
        "--client-secret",
        "--app-secret",
        "--webhook-secret",
        "--shared-secret",
        "--auth",
        "--basic-auth",
        "--proxy-auth",
        "--credentials",
        "--credential",
        "--proxy-user",
        "--http-user",
        "--ftp-user",
        "--user",
    }
)
_CLI_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CLI_DURATION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?[smhd]?$")
_CLI_VALUE_TOKEN_RE = re.compile(
    r"""(?:"[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*"|'[^'\r\n]*'|[^\s;|&"'<>]+)""",
)
_CLI_SEG_SPLIT_RE = re.compile(r"(\n|&&|\|\||[|]|;(?=[ \t]|$)|(?<=[ \t])&(?=[ \t]|$))")
_CLI_LONG_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<flag>--[A-Za-z0-9-]{2,24})"
    r"(?:(?P<sep>=|[ \t]+)(?P<val>\"[^\"\\\r\n]*(?:\\.[^\"\\\r\n]*)*\"|'[^'\r\n]*'|[^\s;|&\"'<>-][^\s;|&\"'<>]*))"
    r"(?:[ \t]+(?P<smug>[^\s;|&\"'<>-][^\s;|&\"'<>]*))?",
)
_CLI_SHORT_U_RAW_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(-[uU])(=|[ \t]+|)(?!\[REDACTED\](?=$|[\s;|&\"'<>]))(\"[^\"\\\r\n]*(?:\\.[^\"\\\r\n]*)*\"|'[^'\r\n]*'|[^\s=;|&\"'<>-][^\s;|&\"'<>]*)"
)
_CLI_SHORT_U_SMUG_RE = re.compile(r"(?<![A-Za-z0-9_.-])(-[uU][ \t]+)/+\[REDACTED\][ \t]+[^\s;|&\"'<>-][^\s;|&\"'<>]*")
_CLI_SHORT_U_COLON_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(-[uU])(=|[ \t]+)?(\"[^\"\\\r\n:]*:[^\"\\\r\n]*\"|'[^'\r\n:]*:[^'\r\n]*'|[^\s=;|&\"'<>:-]*:[^\s;|&\"'<>]*)"
)

# Standalone auth schemes (zero backtracking, NO .*, preserves Bearer/Basic [REDACTED] prose).
_AUTH_SCHEME_PREFILTER = (
    "bearer",
    "basic",
    "digest",
    "aws4-hmac-sha256",
    "oauth",
    "hawk",
    "hoba",
    "mutual",
    "scram-sha-256",
    "vapid",
    "token",
    "apikey",
    "api-key",
    "bot",
    "negotiate",
    "ntlm",
    "dpop",
    "gnap",
    "splunk",
    "ssws",
    "sharedkey",
)
_AUTH_SMUG_SLASH_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Bearer|Basic|Token|ApiKey|Api-Key|Bot)([ \t]+)/+\[REDACTED\][ \t]+[^\s\"'`,;)}\]]+",
    re.IGNORECASE,
)
_AUTH_MULTI_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Digest|AWS4-HMAC-SHA256|OAuth|Hawk|HOBA|Mutual|SCRAM-SHA-256|VAPID)([ \t]+)"
    r'(?!\[REDACTED\](?=$|[\s"\'`,;)}\]]))'
    r'(?:[A-Za-z0-9_-]{1,40}=(?:(?:"[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*")|[^\s,\r\n;"\']+))'
    r'(?:[ \t]*,[ \t]*[A-Za-z0-9_-]{1,40}=(?:(?:"[^"\\\r\n]*(?:\\.[^"\\\r\n]*)*")|[^\s,\r\n;"\']+))*',
    re.IGNORECASE,
)
_AUTH_SINGLE_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Bearer|Basic|Token|ApiKey|Api-Key|Bot|Negotiate|NTLM|DPoP|GNAP|Splunk|SSWS|SharedKeyLite|SharedKey)([ \t]+)"
    r'(?!\[REDACTED\](?=$|[\s"\'`,;)}\]])|(?:Bearer|Basic|Token|ApiKey|Api-Key|Digest|OAuth|NTLM|Negotiate)(?=[ \t]|$))'
    r'(?:[^\s"\'`,;)}\]\[]+|\[REDACTED\]|\[)+',
    re.IGNORECASE,
)

# Webhooks, JWTs, prefixed tokens, and Discord tokens.
_SLACK_WEBHOOK_RE = re.compile(
    r"https?(?::(?://|\\/\\/)|%(?:25)?3[aA]%(?:25)?2[fF]%(?:25)?2[fF])"
    r"hooks\.slack\.com(?:/|\\/|%(?:25)?2[fF])services(?:/|\\/|%(?:25)?2[fF])"
    r"T[A-Z0-9]{6,20}(?:/|\\/|%(?:25)?2[fF])B[A-Z0-9]{6,20}(?:/|\\/|%(?:25)?2[fF])[A-Za-z0-9]{16,64}",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"https?(?::(?://|\\/\\/)|%(?:25)?3[aA]%(?:25)?2[fF]%(?:25)?2[fF])"
    r"(?:(?:ptb|canary)\.)?discord(?:app)?\.com(?:/|\\/|%(?:25)?2[fF])api(?:/|\\/|%(?:25)?2[fF])"
    r"(?:v[0-9]{1,3}(?:/|\\/|%(?:25)?2[fF]))?webhooks(?:/|\\/|%(?:25)?2[fF])"
    r"[0-9]{15,22}(?:/|\\/|%(?:25)?2[fF])[A-Za-z0-9_-]{20,128}",
    re.IGNORECASE,
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\."
    r"(?:eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{4,}|\.(?![A-Za-z0-9_-]))"
    r"|[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"
)
_TOKEN_PREFILTER_UNDERSCORE = (
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "pk_test_",
    "whsec_",
    "npm_",
    "hf_",
    "shpat_",
    "shpca_",
    "shppa_",
    "shpss_",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "sntrys_",
    "sntryu_",
)
_TOKEN_PREFILTER_HYPHEN = (
    "glpat-",
    "gldt-",
    "glrt-",
    "gloas-",
    "glptt-",
    "pypi-",
    "xox",
    "xapp-",
    "sk-",
    "tskey-",
    "AGE-SECRET-KEY-1",
)
_TOKEN_PREFILTER_DOT = (
    "SG.",
    "ya29.",
    "mfa.",
    "hvs.",
    "hvb.",
    "hvr.",
)
_TOKEN_PREFILTER_UPPER_A = (
    "AIza",
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "A3T",
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"github_pat_[A-Za-z0-9_]{20,255}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,255}"
    r"|gl(?:pat|dt|rt|oas|ptt)-[A-Za-z0-9_-]{16,255}"
    r"|pypi-[A-Za-z0-9_-]{20,255}"
    r"|SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,128}"
    r"|AIza[0-9A-Za-z_-]{30,64}"
    r"|ya29\.[0-9A-Za-z._-]{20,512}"
    r"|1//[0-9A-Za-z_-]{30,256}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,256}"
    r"|xoxe(?:\.xox[bp])?-[0-9]-[A-Za-z0-9_-]{16,256}"
    r"|xapp-[0-9]+-[A-Za-z0-9-]{16,256}"
    r"|sk-(?:proj-|svcacct-|ant-api[0-9]+-)?[A-Za-z0-9_-]{20,256}"
    r"|[srp]k_(?:live|test)_[A-Za-z0-9]{16,128}"
    r"|whsec_[A-Za-z0-9]{16,128}"
    r"|npm_[A-Za-z0-9]{20,128}"
    r"|hf_[A-Za-z0-9]{20,128}"
    r"|mfa\.[A-Za-z0-9_-]{20,96}"
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,128}"
    r"|hv[sbr]\.[A-Za-z0-9_-]{16,256}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{30,100}"
    r"|shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32,64}"
    r"|do[por]_v1_[A-Fa-f0-9]{40,80}"
    r"|sntry[su]_[A-Za-z0-9+/=_-]{30,128}"
    r")"
)
_DISCORD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[MNO][A-Za-z0-9_-]{17,32}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_.-])"
)


# ---------------------------------------------------------------------------
# Strict Input & Runtime Validators
# ---------------------------------------------------------------------------


def _contains_unsafe_control(value: str) -> bool:
    """True when value contains NUL, ASCII C0/DEL (incl. tab/LF/CR), C1, or Cc/Cf/Cs/Zl/Zp."""
    for ch in value:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0x80 and unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def _validate_exact_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % name)
    return value


def _validate_timeout(timeout: Any) -> int:
    """Validate finite bounded int/float timeout, rejecting bool/NaN/inf/huge values."""
    if type(timeout) is int:
        if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be in range 1..%d" % MAX_TIMEOUT_SECONDS)
        return timeout
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > float(MAX_TIMEOUT_SECONDS):
            raise ValueError("timeout must be a finite number in range (0, %d]" % MAX_TIMEOUT_SECONDS)
        return max(1, math.ceil(timeout))
    raise ValueError("timeout must be an exact int or float")


def _validate_device(device: Any) -> str:
    """Validate an ADB target: USB serial, host:port, [ipv6]:port, or Android mDNS id."""
    if type(device) is not str:
        raise ValueError("device must be a string")
    if not device or len(device) > MAX_DEVICE_LENGTH:
        raise ValueError("device must be a non-empty string of at most %d chars" % MAX_DEVICE_LENGTH)
    if device != device.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if _contains_unsafe_control(device):
        raise ValueError("device contains unsafe control characters")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in device:
        raise ValueError("device must not contain '..'")

    if _MDNS_DEVICE_RE.fullmatch(device):
        return device

    if device.startswith("["):
        sep = device.find("]:")
        if sep <= 1:
            raise ValueError("device IPv6 target must use [ipv6]:port format")
        host_part = device[1:sep]
        port_part = device[sep + 2 :]
        if "%" in host_part or not _PORT_RE.fullmatch(port_part):
            raise ValueError("device IPv6 target has invalid host or port")
        port = int(port_part)
        if port < 1 or port > 65535:
            raise ValueError("device port must be in range 1..65535")
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ValueError("device IPv6 address is invalid") from exc
        return device

    if ":" in device:
        parts = device.split(":")
        if len(parts) != 2:
            raise ValueError("device target must use host:port format")
        host_part, port_part = parts
        if not host_part or len(host_part) > 253 or not _PORT_RE.fullmatch(port_part):
            raise ValueError("device host:port is invalid")
        port = int(port_part)
        if port < 1 or port > 65535:
            raise ValueError("device port must be in range 1..65535")
        if _NUMERIC_DOTTED_RE.fullmatch(host_part):
            try:
                ipaddress.IPv4Address(host_part)
            except ValueError as exc:
                raise ValueError("device IPv4 address is invalid") from exc
            return device
        if not _HOSTNAME_RE.fullmatch(host_part):
            raise ValueError("device hostname is invalid")
        return device

    if _USB_SERIAL_RE.fullmatch(device):
        return device

    raise ValueError("device format is invalid")


def _validate_android_identifier(value: Any, name: str, max_len: int) -> str:
    if type(value) is not str:
        raise ValueError("%s must be a string" % name)
    if not value or len(value) > max_len:
        raise ValueError("%s must be a non-empty string of at most %d chars" % (name, max_len))
    if _contains_unsafe_control(value):
        raise ValueError("%s contains unsafe control characters" % name)
    if value.startswith("-") or ".." in value:
        raise ValueError("%s is invalid" % name)
    if not _ANDROID_IDENT_RE.fullmatch(value):
        raise ValueError("%s must be a valid dotted Android identifier" % name)
    return value


def _validate_package(package: Any) -> str:
    return _validate_android_identifier(package, "package", MAX_PACKAGE_LENGTH)


def _validate_permission(permission: Any) -> str:
    return _validate_android_identifier(permission, "permission", MAX_PERMISSION_LENGTH)


def _validate_apk_path(path: Any) -> str:
    if type(path) is not str:
        raise ValueError("apk path must be a string")
    if not path or len(path) > MAX_APK_PATH_LENGTH or _contains_unsafe_control(path):
        raise ValueError("apk path is invalid")
    if ".." in path.split("/") or "//" in path:
        raise ValueError("apk path contains unsafe path segments")
    if not _APK_PATH_RE.fullmatch(path):
        raise ValueError("apk path contains disallowed characters")
    return path


def _validate_apk_dir(apkdir: str) -> str:
    if type(apkdir) is not str:
        raise ValueError("apk dir must be a string")
    candidate = apkdir
    if len(candidate) >= 2 and candidate[0] == "'" and candidate[-1] == "'":
        candidate = candidate[1:-1]
        if "'" in candidate:
            raise ValueError("apk dir has unsafe quoting")
    if not candidate or len(candidate) > MAX_APK_PATH_LENGTH or _contains_unsafe_control(candidate):
        raise ValueError("apk dir is invalid")
    if ".." in candidate.split("/") or "//" in candidate:
        raise ValueError("apk dir contains unsafe path segments")
    if not _APK_DIR_RE.fullmatch(candidate):
        raise ValueError("apk dir contains disallowed characters")
    return candidate


def _extract_package_uid(pm_output: str, pkg: str) -> Optional[str]:
    """Extract the exact package UID from `pm list packages -U <pkg>` output."""
    if type(pm_output) is not str or not pm_output:
        return None
    target_prefix = "package:" + pkg
    for raw_line in pm_output.replace("\r", "").splitlines():
        parts = raw_line.strip().split()
        if not parts or parts[0] != target_prefix:
            continue
        uid = parse_uid(raw_line)
        if type(uid) is str and 1 <= len(uid) <= MAX_UID_LENGTH and uid.isascii() and uid.isdigit():
            if int(uid) <= MAX_UID_VALUE:
                return uid
    return None


def _coerce_bounded_output(value: Any, name: str) -> str:
    if value is None:
        return ""
    if type(value) is str:
        if len(value) > MAX_COMMAND_OUTPUT_BYTES:
            return value[:MAX_COMMAND_OUTPUT_BYTES]
        return value
    if type(value) is bytes:
        bounded = value[:MAX_COMMAND_OUTPUT_BYTES]
        return bounded.decode("utf-8", errors="replace")
    raise ValueError("run_command %s must be str, bytes, or None" % name)


# ---------------------------------------------------------------------------
# Day-1 O(N) Idempotent Diagnostic Sanitizer
# ---------------------------------------------------------------------------


def _strip_controls(text: str) -> str:
    """Strip 7-bit/8-bit ANSI/CSI/OSC/DCS/C1/C0/Cf/Cs/Zl/Zp, preserving \\n and \\t."""
    if "\x1b" in text or not text.isascii():
        text = _ANSI_ESCAPE_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ASCII_UNSAFE_CTRL_RE.sub("", text)
    if not text.isascii():
        out: List[str] = []
        for ch in text:
            code = ord(ch)
            if code < 0x80:
                out.append(ch)
            elif ch == "\u2028" or ch == "\u2029":
                out.append("\n")
            elif unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES:
                out.append(ch)
        text = "".join(out)
    return text


def _collapse_redacted_brackets(text: str) -> str:
    if "[[REDACTED" not in text or "REDACTED]]" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        opens = match.group(1)
        closes = match.group(2)
        if len(opens) >= 2 and len(closes) >= 2:
            extra = min(len(opens), len(closes)) - 1
            return opens[extra:] + "REDACTED" + closes[extra:]
        return match.group(0)

    return _MULTI_BRACKET_REDACTED_RE.sub(_repl, text)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    out: List[str] = []
    pos = 0
    n = len(text)
    next_end_idx = text.find("-----END ")
    while pos < n:
        idx = text.find("-----BEGIN ", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        begin_m = _PEM_BEGIN_RE.match(text, idx)
        if begin_m is None:
            out.append(text[pos : idx + 11])
            pos = idx + 11
            continue
        out.append(text[pos:idx])
        after_begin = begin_m.end()
        if next_end_idx != -1 and next_end_idx < after_begin:
            next_end_idx = text.find("-----END ", after_begin)
        if next_end_idx != -1:
            end_m = _PEM_END_RE.match(text, next_end_idx)
            if end_m is not None:
                out.append(REDACTED)
                pos = end_m.end()
                continue
        cursor = after_begin
        if text.startswith("\\r\\n", cursor) or text.startswith("\\n", cursor):
            while cursor < n:
                if text.startswith("\\r\\n", cursor):
                    sep_len = 4
                elif text.startswith("\\n", cursor):
                    sep_len = 2
                else:
                    break
                next_pos = cursor + sep_len
                next_nl = text.find("\\n", next_pos)
                next_rnl = text.find("\\r\\n", next_pos)
                line_end = n
                if next_nl != -1:
                    line_end = min(line_end, next_nl)
                if next_rnl != -1:
                    line_end = min(line_end, next_rnl)
                quote_end = text.find('"', next_pos, line_end)
                if quote_end != -1:
                    line_end = quote_end
                segment = text[next_pos:line_end]
                if not segment or _PEM_BODY_LINE_RE.match(segment):
                    cursor = line_end
                else:
                    break
        else:
            while cursor < n:
                if text[cursor] == "\n":
                    line_start = cursor + 1
                    nl = text.find("\n", line_start)
                    line_end = n if nl == -1 else nl
                    segment = text[line_start:line_end]
                    if not segment.strip() or _PEM_BODY_LINE_RE.match(segment):
                        cursor = line_end
                    else:
                        break
                else:
                    break
        out.append(REDACTED)
        pos = cursor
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
        out: List[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            idx = text.find("PuTTY-User-Key-File-", pos)
            if idx == -1:
                out.append(text[pos:])
                break
            start_m = _PPK_START_RE.match(text, idx)
            if start_m is None:
                out.append(text[pos : idx + 20])
                pos = idx + 20
                continue
            out.append(text[pos:idx])
            cursor = start_m.end()
            if "\\n" in text[idx:cursor]:
                line_slice = text[idx:cursor]
                parts = line_slice.split("\\n")
                keep_from = len(parts)
                for p_idx in range(1, len(parts)):
                    seg = parts[p_idx].rstrip("\\r")
                    if not (_PPK_HEADER_LINE_RE.match(seg) or _PPK_BODY_LINE_RE.match(seg)):
                        keep_from = p_idx
                        break
                out.append(REDACTED)
                if keep_from < len(parts):
                    out.append("\\n" + "\\n".join(parts[keep_from:]))
                pos = cursor
                continue
            while cursor < n and text[cursor] == "\n":
                line_start = cursor + 1
                nl = text.find("\n", line_start)
                line_end = n if nl == -1 else nl
                segment = text[line_start:line_end]
                if _PPK_HEADER_LINE_RE.match(segment) or _PPK_BODY_LINE_RE.match(segment):
                    cursor = line_end
                else:
                    break
            out.append(REDACTED)
            pos = cursor
        text = "".join(out)

    if "Private-Lines:" in text:
        text = _PPK_STANDALONE_PRIV_LINES_RE.sub(REDACTED, text)
    if "Private-MAC:" in text or "Private-Hash:" in text:
        text = _PPK_STANDALONE_MAC_RE.sub(r"\1" + REDACTED, text)
    return text


def _redact_der_b64_keys(text: str) -> str:
    if "M" not in text:
        return text
    return _DER_B64_KEY_RE.sub(REDACTED, text)


def _is_sensitive_secret_key(raw_key: str) -> bool:
    norm = raw_key.strip().lower().replace("-", "_")
    if " " in norm or "\t" in norm:
        norm = "_".join(norm.split())
    if norm in _SENSITIVE_SECRET_KEYS:
        return True
    if norm.startswith("x_goog_") or norm.startswith("x_amz_"):
        return any(sub in norm for sub in _GOOG_AMZ_SENSITIVE_SUBSTRS)
    return False


def _is_sensitive_header_name(raw_name: str) -> bool:
    norm = raw_name.strip().lower().replace("_", "-")
    if " " in norm or "\t" in norm:
        norm = "-".join(norm.split())
    if norm in _SENSITIVE_HEADER_NAMES:
        return True
    if norm.startswith("x-goog-") or norm.startswith("x-amz-"):
        return any(sub in norm for sub in _GOOG_AMZ_SENSITIVE_SUBSTRS)
    return False


def _scan_json_escaped_string_end(text: str, start: int) -> int:
    """Find closing `\\"` for a JSON-escaped string starting at `start` in strict O(N)."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n" or ch == '"':
            return i
        if ch == "\\":
            if i + 1 < n and text[i + 1] in ('"', "r", "n"):
                return i
            i += 2
            continue
        i += 1
    return n


def _redact_json_and_quoted_headers(text: str) -> str:
    if ":" not in text:
        return text

    if '"' in text:

        def _repl_dbl(m: re.Match[str]) -> str:
            if not _is_sensitive_secret_key(m.group("k")):
                return m.group(0)
            if m.group("v") == REDACTED:
                return m.group(0)
            return m.group(1) + REDACTED + m.group(4)

        text = _JSON_DOUBLE_KV_RE.sub(_repl_dbl, text)

        def _repl_qhdr_dbl(m: re.Match[str]) -> str:
            if not _is_sensitive_header_name(m.group("k")):
                return m.group(0)
            if m.group("v").strip() == REDACTED:
                return m.group(0)
            return m.group(1) + REDACTED

        text = _QUOTED_DBL_HEADER_RE.sub(_repl_qhdr_dbl, text)

    if "'" in text:

        def _repl_sgl(m: re.Match[str]) -> str:
            if not _is_sensitive_secret_key(m.group("k")):
                return m.group(0)
            if m.group("v") == REDACTED:
                return m.group(0)
            return m.group(1) + REDACTED + m.group(4)

        text = _JSON_SINGLE_KV_RE.sub(_repl_sgl, text)

        def _repl_qhdr_sgl(m: re.Match[str]) -> str:
            if not _is_sensitive_header_name(m.group("k")):
                return m.group(0)
            if m.group("v").strip() == REDACTED:
                return m.group(0)
            return m.group(1) + REDACTED

        text = _QUOTED_SGL_HEADER_RE.sub(_repl_qhdr_sgl, text)

    if '"' in text or "'" in text:

        def _repl_num(m: re.Match[str]) -> str:
            if not _is_sensitive_secret_key(m.group("k")):
                return m.group(0)
            return m.group(0)[: len(m.group(0)) - len(m.group("v"))] + '"' + REDACTED + '"'

        text = _JSON_NUM_KV_RE.sub(_repl_num, text)

    if '\\"' in text:
        out: List[str] = []
        emit_pos = 0
        search_pos = 0
        n = len(text)
        while search_pos < n:
            m = _JSON_ESC_KV_PREFIX_RE.search(text, search_pos)
            if m is None:
                break
            if not _is_sensitive_secret_key(m.group("k")):
                search_pos = m.end()
                continue
            val_end = _scan_json_escaped_string_end(text, m.end())
            out.append(text[emit_pos : m.end()])
            out.append(REDACTED)
            if val_end + 1 < n and text[val_end] == "\\" and text[val_end + 1] == '"':
                out.append('\\"')
                emit_pos = val_end + 2
                search_pos = val_end + 2
            else:
                emit_pos = val_end
                search_pos = val_end
        if emit_pos > 0:
            out.append(text[emit_pos:])
            text = "".join(out)

        out = []
        emit_pos = 0
        search_pos = 0
        n = len(text)
        while search_pos < n:
            m = _JSON_ESC_HEADER_PREFIX_RE.search(text, search_pos)
            if m is None:
                break
            if not _is_sensitive_header_name(m.group("k")):
                search_pos = m.end()
                continue
            val_end = _scan_json_escaped_string_end(text, m.end())
            cursor = val_end
            while cursor < n:
                if text.startswith("\\r\\n", cursor):
                    sep_len = 4
                elif text.startswith("\\n", cursor):
                    sep_len = 2
                else:
                    break
                after_sep = cursor + sep_len
                if after_sep < n and text[after_sep] in (" ", "\t"):
                    cursor = _scan_json_escaped_string_end(text, after_sep)
                else:
                    break
            out.append(text[emit_pos : m.end()])
            out.append(REDACTED)
            emit_pos = cursor
            search_pos = cursor
        if emit_pos > 0:
            out.append(text[emit_pos:])
            text = "".join(out)

    return text


def _line_indent(line: str) -> int:
    count = 0
    for ch in line:
        if ch == " ":
            count += 1
        elif ch == "\t":
            count += 2
        else:
            break
    return count


def _redact_inline_headers(line: str) -> str:
    if ":" not in line:
        return line
    out: List[str] = []
    emit_pos = 0
    search_pos = 0
    n = len(line)
    while search_pos < n:
        m = _INLINE_HEADER_CANDIDATE_RE.search(line, search_pos)
        if m is None:
            break
        if not _is_sensitive_header_name(m.group("hname")):
            search_pos = m.end()
            continue
        val_m = _INLINE_HEADER_VAL_RE.match(line, m.end())
        val_end = val_m.end() if val_m is not None else m.end()
        if val_end <= m.end():
            search_pos = m.end()
            continue
        val = line[m.end() : val_end]
        if val.strip() == REDACTED:
            search_pos = val_end
            continue
        out.append(line[emit_pos : m.end()])
        out.append(REDACTED)
        emit_pos = val_end
        search_pos = val_end
    if emit_pos == 0:
        return line
    out.append(line[emit_pos:])
    return "".join(out)


def _redact_headers_and_yaml_lines(text: str) -> str:
    if ":" not in text:
        return text

    lines = text.splitlines(keepends=True)
    out: List[str] = []
    i = 0
    total = len(lines)

    while i < total:
        raw_line = lines[i]
        nl = "\n" if raw_line.endswith("\n") else ""
        line = raw_line[:-1] if nl else raw_line
        m = _LINE_KEY_VAL_RE.match(line)
        if m is None:
            out.append(_redact_inline_headers(line) + nl)
            i += 1
            continue

        prefix, quote, key, colon_sep, val = m.groups()
        if not (_is_sensitive_header_name(key) or _is_sensitive_secret_key(key)):
            out.append(_redact_inline_headers(line) + nl)
            i += 1
            continue

        key_indent = _line_indent(prefix)
        val_stripped = val.strip()

        if _YAML_BLOCK_SCALAR_RE.fullmatch(val_stripped):
            out.append(prefix + quote + key + quote + ": " + REDACTED + nl)
            i += 1
            last_nonblank = i
            scan = i
            while scan < total:
                next_raw = lines[scan]
                next_stripped = next_raw.strip()
                if not next_stripped:
                    scan += 1
                    continue
                if _line_indent(next_raw) > key_indent:
                    scan += 1
                    last_nonblank = scan
                    continue
                break
            i = last_nonblank
            continue

        if not val_stripped:
            if i + 1 < total:
                nxt = lines[i + 1]
                if nxt.strip() and _line_indent(nxt) > key_indent and not _YAML_SIBLING_KEY_RE.match(nxt):
                    out.append(prefix + quote + key + quote + ": " + REDACTED + nl)
                    i += 2
                    while i < total and lines[i].strip() and _line_indent(lines[i]) > key_indent:
                        if _YAML_SIBLING_KEY_RE.match(lines[i]):
                            break
                        i += 1
                    continue
            out.append(raw_line)
            i += 1
            continue

        i += 1
        consumed_fold = False
        while i < total:
            nxt = lines[i]
            nxt_stripped = nxt.strip()
            if not nxt_stripped:
                break
            if _line_indent(nxt) > key_indent and not _YAML_SIBLING_KEY_RE.match(nxt):
                consumed_fold = True
                i += 1
                continue
            break

        if not consumed_fold and val_stripped in (REDACTED, '"' + REDACTED + '"', "'" + REDACTED + "'"):
            out.append(raw_line)
            continue
        if not consumed_fold and val_stripped.lower() in ("null", "~", "true", "false"):
            out.append(raw_line)
            continue

        if (
            not consumed_fold
            and len(val_stripped) >= 2
            and val_stripped[0] == val_stripped[-1]
            and val_stripped[0] in ('"', "'")
        ):
            q = val_stripped[0]
            out.append(prefix + quote + key + quote + colon_sep + q + REDACTED + q + nl)
        else:
            out.append(prefix + quote + key + quote + colon_sep + REDACTED + nl)

    return "".join(out)


def _match_pct_token(text: str, pos: int, mode: str, hex_pair: str) -> int:
    """Return length of matching 1x or 2x percent-encoded byte at `pos`, or 0."""
    if mode == "pct2":
        if pos + 5 <= len(text) and text[pos : pos + 3] == "%25":
            if text[pos + 3 : pos + 5].lower() == hex_pair:
                return 5
        if pos + 3 <= len(text) and text[pos] == "%":
            if text[pos + 1 : pos + 3].lower() == hex_pair:
                return 3
    elif mode == "pct1":
        if pos + 3 <= len(text) and text[pos] == "%":
            if text[pos + 1 : pos + 3].lower() == hex_pair:
                return 3
    return 0


def _match_slash_at(text: str, pos: int, mode: str) -> int:
    """Return length of a path-slash token at `pos` for the URI encoding mode, or 0."""
    n = len(text)
    if pos >= n:
        return 0
    if text[pos] == "/":
        return 1
    if text[pos] == "\\" and pos + 1 < n and text[pos + 1] == "/":
        return 2
    if mode in ("pct1", "pct2"):
        return _match_pct_token(text, pos, mode, "2f")
    return 0


def _match_at_sign(text: str, pos: int) -> int:
    """Return length of `@`, `%40`, or `%2540` at `pos`, or 0."""
    n = len(text)
    if pos >= n:
        return 0
    if text[pos] == "@":
        return 1
    if text[pos] == "%":
        if pos + 5 <= n and text[pos : pos + 5] == "%2540":
            return 5
        if pos + 3 <= n and text[pos : pos + 3] == "%40":
            return 3
    return 0


def _trim_unbalanced_trailing_brackets(text: str, start: int, end: int) -> int:
    """Trim trailing `]` characters that close an outer container around a URI."""
    while end > start and text[end - 1] == "]":
        segment = text[start:end]
        if segment.count("]") > segment.count("["):
            end -= 1
        else:
            break
    return end


def _find_last_at_in_span(text: str, start: int, end: int) -> Tuple[int, int]:
    """Return (at_start, at_end) for the last `@`, `%40`, or `%2540` in text[start:end]."""
    best_start = -1
    best_end = -1
    idx = text.rfind("@", start, end)
    if idx != -1:
        best_start = idx
        best_end = idx + 1
    idx40 = text.rfind("%40", start, end)
    if idx40 != -1 and idx40 > best_start:
        best_start = idx40
        best_end = idx40 + 3
    idx2540 = text.rfind("%2540", start, end)
    if idx2540 != -1 and idx2540 > best_start:
        best_start = idx2540
        best_end = idx2540 + 5
    return best_start, best_end


def _redact_uri_userinfo(text: str) -> str:
    """Strictly O(N) C-accelerated URI userinfo redactor (raw, 1x, 2x, backslashed, user-only, slash-only-pw)."""
    if "://" not in text and ":\\/\\/" not in text:
        if "%" not in text:
            return text
        lower_check = text.lower()
        if "%3a%2f%2f" not in lower_check and "%253a%252f%252f" not in lower_check:
            return text

    out: List[str] = []
    pos = 0
    n = len(text)

    while pos < n:
        m = _URI_SCHEME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break

        auth_start = m.end()
        scheme_tok = m.group(0).lower()
        if "%253a" in scheme_tok:
            mode = "pct2"
            auth_re = _URI_AUTH_PCT2_RE
        elif "%3a" in scheme_tok:
            mode = "pct1"
            auth_re = _URI_AUTH_PCT1_RE
        else:
            mode = "raw"
            auth_re = _URI_AUTH_RAW_RE

        out.append(text[pos:auth_start])

        am = auth_re.match(text, auth_start)
        auth_end = am.end() if am is not None else auth_start

        if auth_end > auth_start and auth_end < n:
            ends_with_colon = text[auth_end - 1] == ":" or (
                mode in ("pct1", "pct2")
                and (
                    (auth_end - auth_start >= 3 and text[auth_end - 3 : auth_end].lower() == "%3a")
                    or (
                        mode == "pct2"
                        and auth_end - auth_start >= 5
                        and text[auth_end - 5 : auth_end].lower() == "%253a"
                    )
                )
            )
            if ends_with_colon and _match_slash_at(text, auth_end, mode):
                j = auth_end
                while j < n:
                    sl = _match_slash_at(text, j, mode)
                    if sl:
                        j += sl
                    else:
                        break
                if j > auth_end and _match_at_sign(text, j):
                    am2 = auth_re.match(text, j)
                    auth_end = am2.end() if am2 is not None else j

        auth_end = _trim_unbalanced_trailing_brackets(text, auth_start, auth_end)
        last_at_start, last_at_end = _find_last_at_in_span(text, auth_start, auth_end)

        if last_at_start > auth_start and auth_end > last_at_end and auth_end < n:
            host_part = text[last_at_end:auth_end]
            nested_m = _URI_NESTED_SCHEME_END_RE.search(host_part)
            if nested_m is not None:
                sl1 = _match_slash_at(text, auth_end, mode)
                if sl1 and _match_slash_at(text, auth_end + sl1, mode):
                    auth_end = last_at_end + nested_m.start()

        if last_at_start > auth_start:
            userinfo = text[auth_start:last_at_start]
            if userinfo == REDACTED:
                out.append(text[auth_start:auth_end])
            else:
                out.append(REDACTED)
                out.append(text[last_at_start:auth_end])
        else:
            out.append(text[auth_start:auth_end])
        pos = auth_end

    return "".join(out)


def _redact_bare_creds(text: str) -> str:
    if "@" not in text and "%40" not in text and "%2540" not in text:
        return text

    if "@" in text:

        def _repl_raw(m: re.Match[str]) -> str:
            user = m.group(1)
            if user.lower() in _NON_CRED_URI_SCHEMES:
                return m.group(0)
            return REDACTED + m.group(3)

        text = _BARE_CRED_RAW_RE.sub(_repl_raw, text)

    if "%40" in text or "%2540" in text:

        def _repl_pct(m: re.Match[str]) -> str:
            user = m.group(1)
            if user.lower() in _NON_CRED_URI_SCHEMES:
                return m.group(0)
            return REDACTED + m.group(4)

        text = _BARE_CRED_PCT_RE.sub(_repl_pct, text)

    return text


def _scan_param_value_end(text: str, start: int, eq_mode: str, is_matrix: bool) -> int:
    """Scan a query/matrix/fragment/bare parameter value linearly in O(N)."""
    n = len(text)
    if eq_mode == "raw":
        fast_re = _PARAM_VAL_RAW_MATRIX_FAST_RE if is_matrix else _PARAM_VAL_RAW_FAST_RE
        fm = fast_re.match(text, start)
        i = fm.end() if fm is not None else start
        if i >= n or text[i] != "[":
            return i
    else:
        i = start

    stop_chars = _PARAM_STOP_MATRIX if is_matrix else _PARAM_STOP_RAW
    bracket_depth = 0
    while i < n:
        ch = text[i]
        if ch in stop_chars:
            break
        if ch == "[":
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                i += 1
                continue
            break
        if eq_mode in ("pct1", "pct2") and ch == "%":
            if (
                _match_pct_token(text, i, eq_mode, "26")
                or _match_pct_token(text, i, eq_mode, "23")
                or _match_pct_token(text, i, eq_mode, "3b")
                or _match_pct_token(text, i, eq_mode, "20")
                or _match_pct_token(text, i, eq_mode, "0a")
                or _match_pct_token(text, i, eq_mode, "0d")
                or (is_matrix and _match_pct_token(text, i, eq_mode, "3f"))
            ):
                break
        if ch == "\\" and i + 1 < n and text[i + 1] in ('"', "'", "n", "r"):
            break
        i += 1

    return i


def _normalize_param_name(raw_name: str) -> str:
    lowered = raw_name.lower()
    if "%" in lowered:
        lowered = _PCT_SEP_RE.sub("_", lowered)
    if "-" in lowered:
        lowered = lowered.replace("-", "_")
    return lowered


def _redact_params(text: str) -> str:
    """Strictly O(N) query/matrix/fragment/bare parameter and red_smug redactor."""
    if "=" not in text:
        if "%" not in text:
            return text
        lower = text.lower()
        if "%3d" not in lower and "%253d" not in lower:
            return text

    out: List[str] = []
    emit_pos = 0
    search_pos = 0
    n = len(text)

    while search_pos < n:
        m = _PARAM_CANDIDATE_RE.search(text, search_pos)
        if m is None:
            break

        delim = m.group("delim")
        is_uri_delim = delim is not None
        is_matrix = is_uri_delim and delim.lower() in (";", "%3b", "%253b")

        norm_name = _normalize_param_name(m.group("name"))
        if norm_name == "code":
            if not is_uri_delim:
                search_pos = m.end()
                continue
        elif norm_name not in _SENSITIVE_PARAM_NAMES:
            search_pos = m.end()
            continue

        eq = m.group("eq")
        eq_lower = eq.lower()
        if eq_lower == "%253d":
            eq_mode = "pct2"
        elif eq_lower == "%3d":
            eq_mode = "pct1"
        else:
            eq_mode = "raw"

        vstart = m.end()
        if vstart >= n:
            search_pos = vstart
            continue

        if eq_mode == "raw" and text.startswith('\\"', vstart):
            val_end = _scan_json_escaped_string_end(text, vstart + 2)
            inner = text[vstart + 2 : val_end]
            if val_end + 1 < n and text[val_end] == "\\" and text[val_end + 1] == '"':
                if inner == REDACTED:
                    search_pos = val_end + 2
                    continue
                out.append(text[emit_pos:vstart])
                out.append('\\"' + REDACTED + '\\"')
                emit_pos = val_end + 2
                search_pos = val_end + 2
            else:
                out.append(text[emit_pos:vstart])
                out.append('\\"' + REDACTED)
                emit_pos = val_end
                search_pos = val_end
            continue

        if eq_mode == "raw" and text[vstart] in ('"', "'"):
            q = text[vstart]
            i = vstart + 1
            while i < n:
                ch = text[i]
                if ch == "\n":
                    break
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == q:
                    break
                i += 1
            inner = text[vstart + 1 : i]
            if i < n and text[i] == q:
                if inner == REDACTED:
                    search_pos = i + 1
                    continue
                out.append(text[emit_pos:vstart])
                out.append(q + REDACTED + q)
                emit_pos = i + 1
                search_pos = i + 1
            else:
                out.append(text[emit_pos:vstart])
                out.append(q + REDACTED)
                emit_pos = i
                search_pos = i
            continue

        is_raw_slash_smug = eq_mode == "raw" and (
            text.startswith("//", vstart)
            or text.startswith("/" + REDACTED, vstart)
            or text[vstart : vstart + 6].lower() == "%2f%2f"
        )
        is_pct_slash_smug = eq_mode in ("pct1", "pct2") and (
            text[vstart : vstart + 6].lower() == "%2f%2f" or text[vstart : vstart + 10].lower() == "%252f%252f"
        )
        if is_raw_slash_smug or is_pct_slash_smug:
            cur = vstart
            if text[cur] == "/":
                while cur < n and text[cur] == "/":
                    cur += 1
            elif text[cur : cur + 10].lower() == "%252f%252f":
                cur += 10
            else:
                cur += 6
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
            vend = _scan_param_value_end(text, cur, eq_mode, is_matrix)
            tok = text[cur:vend]
            while REDACTED in tok or "%5bredacted%5d" in tok.lower() or "%255bredacted%255d" in tok.lower():
                ws = vend
                if eq_mode == "raw":
                    while ws < n and text[ws] in (" ", "\t"):
                        ws += 1
                else:
                    while ws < n:
                        if text[ws] in (" ", "\t"):
                            ws += 1
                        else:
                            sp_len = _match_pct_token(text, ws, eq_mode, "20")
                            if sp_len:
                                ws += sp_len
                            else:
                                break
                if ws == vend or ws >= n:
                    break
                smug_end = _scan_param_value_end(text, ws, eq_mode, is_matrix)
                if smug_end <= ws:
                    break
                tok = text[ws:smug_end]
                vend = smug_end
            out.append(text[emit_pos:vstart])
            out.append(REDACTED)
            emit_pos = vend
            search_pos = vend
            continue

        if eq_mode == "raw" and norm_name in ("authorization", "proxy_authorization"):
            am = _AUTH_PARAM_SCHEME_RE.match(text, vstart)
            if am is not None:
                out.append(text[emit_pos:vstart])
                out.append(REDACTED)
                emit_pos = am.end()
                search_pos = am.end()
                continue

        vend = _scan_param_value_end(text, vstart, eq_mode, is_matrix)
        if vend == vstart:
            search_pos = vend
            continue
        val = text[vstart:vend]
        if val == REDACTED:
            search_pos = vend
            continue
        out.append(text[emit_pos:vstart])
        out.append(REDACTED)
        emit_pos = vend
        search_pos = vend

    if emit_pos == 0:
        return text
    out.append(text[emit_pos:])
    return "".join(out)


def _normalize_cmd_name(token: str) -> str:
    cleaned = token.strip("\"'")
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    return cleaned.lower()


def _is_non_auth_u_cmd(cmd: Optional[str]) -> bool:
    if not cmd:
        return False
    if cmd in _NON_AUTH_U_CMDS:
        return True
    return cmd.startswith("python") or cmd.startswith("pypy")


def _extract_segment_cmd(segment: str) -> Optional[str]:
    """Resolve the active command in a single command segment, skipping env vars and wrappers."""
    pos = 0
    n = len(segment)
    in_wrapper: Optional[str] = None
    skip_next_arg = False

    while pos < n:
        while pos < n and segment[pos] in (" ", "\t"):
            pos += 1
        if pos >= n:
            break
        m = _CLI_VALUE_TOKEN_RE.match(segment, pos)
        if m is None:
            break
        tok = m.group(0)
        pos = m.end()

        if skip_next_arg:
            skip_next_arg = False
            continue
        if _CLI_ENV_ASSIGN_RE.match(tok):
            continue
        if tok.startswith("-"):
            if in_wrapper == "sudo" and tok in ("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U"):
                skip_next_arg = True
            elif in_wrapper == "timeout" and tok in ("-k", "-s", "--kill-after", "--signal"):
                skip_next_arg = True
            elif in_wrapper == "env" and tok in ("-u", "-C", "-S"):
                skip_next_arg = True
            elif in_wrapper == "nice" and tok == "-n":
                skip_next_arg = True
            elif in_wrapper == "stdbuf" and tok in ("-i", "-o", "-e"):
                skip_next_arg = True
            elif in_wrapper is None:
                return None
            continue
        if in_wrapper == "timeout" and _CLI_DURATION_RE.fullmatch(tok):
            in_wrapper = "timeout_done"
            continue

        base = _normalize_cmd_name(tok)
        if base in _CLI_WRAPPER_CMDS:
            in_wrapper = base
            continue
        return base
    return None


def _redact_quoted_or_raw_token(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
        inner = tok[1:-1]
        if inner == REDACTED:
            return tok
        return tok[0] + REDACTED + tok[0]
    if tok == REDACTED:
        return tok
    return REDACTED


def _redact_cli_segment(segment: str) -> str:
    """Redact CLI credential flags inside a single command segment in C-speed O(N)."""
    has_long = "--" in segment
    has_short = "-u" in segment or "-U" in segment
    if not has_long and not has_short:
        return segment

    current_cmd = _extract_segment_cmd(segment)

    if has_long:

        def _repl_long(m: re.Match[str]) -> str:
            flag = m.group("flag")
            flag_lower = flag.lower()
            if flag_lower not in _CLI_LONG_SECRET_FLAGS:
                return m.group(0)
            val = m.group("val")
            if flag_lower == "--user" and current_cmd in _NON_AUTH_LONG_USER_CMDS and ":" not in val:
                return m.group(0)
            sep = m.group("sep")
            smug = m.group("smug")
            red_val = _redact_quoted_or_raw_token(val)
            if smug is not None:
                if val.startswith("/") and REDACTED in val:
                    return flag + sep + REDACTED
                return flag + sep + red_val + m.group(0)[m.end("val") - m.start() :]
            return flag + sep + red_val

        segment = _CLI_LONG_FLAG_RE.sub(_repl_long, segment)

    if has_short:
        non_auth = _is_non_auth_u_cmd(current_cmd)
        if non_auth:
            if ":" in segment:

                def _repl_colon(m: re.Match[str]) -> str:
                    return m.group(1) + (m.group(2) or "") + _redact_quoted_or_raw_token(m.group(3))

                segment = _CLI_SHORT_U_COLON_RE.sub(_repl_colon, segment)
        else:
            if "/[REDACTED]" in segment:
                segment = _CLI_SHORT_U_SMUG_RE.sub(r"\1" + REDACTED, segment)
            if '"' in segment or "'" in segment:

                def _repl_short(m: re.Match[str]) -> str:
                    return m.group(1) + (m.group(2) or "") + _redact_quoted_or_raw_token(m.group(3))

                segment = _CLI_SHORT_U_RAW_RE.sub(_repl_short, segment)
            else:
                segment = _CLI_SHORT_U_RAW_RE.sub(r"\1\2" + REDACTED, segment)

    return segment


def _redact_cli_flags(text: str) -> str:
    """Strictly O(N) CLI secret-flag redactor with monotonic command tracking."""
    if "-" not in text:
        return text
    if "--" not in text and "-u" not in text and "-U" not in text:
        return text
    if "\n" not in text and "|" not in text and ";" not in text and "&" not in text:
        return _redact_cli_segment(text)

    parts = _CLI_SEG_SPLIT_RE.split(text)
    for idx in range(0, len(parts), 2):
        parts[idx] = _redact_cli_segment(parts[idx])
    return "".join(parts)


def _redact_auth_schemes(text: str) -> str:
    if " " not in text and "\t" not in text:
        return text
    lower = text.lower()
    if not any(kw in lower for kw in _AUTH_SCHEME_PREFILTER):
        return text
    if "/[REDACTED]" in text:
        text = _AUTH_SMUG_SLASH_RE.sub(r"\1\2" + REDACTED, text)
    text = _AUTH_MULTI_KV_RE.sub(r"\1\2" + REDACTED, text)
    text = _AUTH_SINGLE_SCHEME_RE.sub(r"\1\2" + REDACTED, text)
    return text


def _has_prefixed_token(text: str) -> bool:
    if "_" in text and any(p in text for p in _TOKEN_PREFILTER_UNDERSCORE):
        return True
    if "-" in text and any(p in text for p in _TOKEN_PREFILTER_HYPHEN):
        return True
    if "." in text and any(p in text for p in _TOKEN_PREFILTER_DOT):
        return True
    if "A" in text and any(p in text for p in _TOKEN_PREFILTER_UPPER_A):
        return True
    return "1//" in text


def _redact_tokens_and_webhooks(text: str) -> str:
    if "slack.com" in text or "SLACK.COM" in text or ("slack" in text.lower()):
        text = _SLACK_WEBHOOK_RE.sub(REDACTED, text)
    if "discord" in text or "DISCORD" in text or ("discord" in text.lower()):
        text = _DISCORD_WEBHOOK_RE.sub(REDACTED, text)
    if "eyJ" in text:
        text = _JWT_RE.sub(REDACTED, text)
    if _has_prefixed_token(text):
        text = _TOKEN_PREFIX_RE.sub(REDACTED, text)
    if "." in text:
        text = _DISCORD_TOKEN_RE.sub(REDACTED, text)
    return text


def sanitize_diagnostic(text: Any) -> str:
    """Sanitize untrusted diagnostic output in strict O(N) time (idempotent)."""
    if text is None:
        return ""
    if type(text) is bytes:
        s = text[:MAX_COMMAND_OUTPUT_BYTES].decode("utf-8", errors="replace")
    elif type(text) is str:
        s = text
    else:
        s = str(text)
    if not s:
        return ""

    s = _strip_controls(s)
    s = _collapse_redacted_brackets(s)
    s = _redact_pem_blocks(s)
    s = _redact_putty_ppk(s)
    s = _redact_der_b64_keys(s)
    s = _redact_json_and_quoted_headers(s)
    s = _redact_headers_and_yaml_lines(s)
    s = _redact_uri_userinfo(s)
    s = _redact_bare_creds(s)
    s = _redact_params(s)
    s = _redact_cli_flags(s)
    s = _redact_auth_schemes(s)
    s = _redact_tokens_and_webhooks(s)
    s = _collapse_redacted_brackets(s)
    return s


def format_diagnostic(text: Any, max_chars: int = MAX_DIAGNOSTIC_CHARS) -> str:
    """Sanitize diagnostic output BEFORE truncating to `max_chars`."""
    if type(max_chars) is not int or max_chars < len(TRUNCATED_SUFFIX) + 1:
        raise ValueError("max_chars must be an int greater than %d" % len(TRUNCATED_SUFFIX))
    sanitized = sanitize_diagnostic(text).strip()
    if len(sanitized) <= max_chars:
        return sanitized
    cutoff = max_chars - len(TRUNCATED_SUFFIX)
    # Avoid slicing through the middle of a `[REDACTED]` marker.
    marker_start = sanitized.rfind(
        REDACTED,
        max(0, cutoff - len(REDACTED) + 1),
        min(len(sanitized), cutoff + len(REDACTED) - 1),
    )
    if marker_start != -1 and marker_start < cutoff < marker_start + len(REDACTED):
        cutoff = marker_start
    return sanitized[:cutoff].rstrip() + TRUNCATED_SUFFIX


# ---------------------------------------------------------------------------
# Guarded Subprocess / AnsibleModule.run_command Execution
# ---------------------------------------------------------------------------


def _validate_guarded_argv(cmd: Any, expected_device: str) -> Tuple[List[str], List[str]]:
    """Validate list argv (`shell=False`) and return (full_argv, adb_argv)."""
    if type(cmd) is not list and type(cmd) is not tuple:
        raise ValueError("run_command argv must be a list or tuple")
    if not cmd or len(cmd) > MAX_ARGV_LEN:
        raise ValueError("run_command argv length out of bounds")

    argv: List[str] = []
    for arg in cmd:
        if type(arg) is not str:
            raise ValueError("run_command argv elements must be exact str")
        if len(arg) > MAX_ARG_CHARS:
            raise ValueError("run_command argv element exceeds max length")
        if _contains_unsafe_control(arg):
            raise ValueError("run_command argv element contains unsafe control characters")
        argv.append(arg)

    adb_argv = argv
    first = argv[0]
    if first == "timeout" or (first.startswith("/") and first.rsplit("/", 1)[-1] == "timeout"):
        if ".." in first.split("/") or "//" in first:
            raise ValueError("timeout executable path is invalid")
        if len(argv) < 3 or not _TIMEOUT_ARG_RE.fullmatch(argv[1]):
            raise ValueError("timeout wrapper argument is invalid")
        t_val = int(argv[1])
        if t_val < 1 or t_val > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout wrapper value out of bounds")
        adb_argv = argv[2:]

    if len(adb_argv) < 3 or adb_argv[0] != "adb":
        raise ValueError("unexpected command executable; expected adb")

    if len(adb_argv) == 3 and adb_argv[1] == "connect" and adb_argv[2] == expected_device:
        return argv, adb_argv

    if (
        len(adb_argv) == 5
        and adb_argv[1] == "-s"
        and adb_argv[2] == expected_device
        and adb_argv[3] == "shell"
        and bool(adb_argv[4])
    ):
        shell_cmd = adb_argv[4]
        if shell_cmd.startswith("d=") and "libshizuku.so" in shell_cmd:
            if ";" not in shell_cmd:
                raise ValueError("unexpected shizuku native start command")
            apk_part, rest = shell_cmd[2:].split(";", 1)
            _validate_apk_dir(apk_part)
            expected_rest = _NATIVE_START.split(";", 1)[1]
            if rest != expected_rest:
                raise ValueError("unexpected shizuku native start command body")
        return argv, adb_argv

    raise ValueError("unexpected adb command shape")


def _filter_pm_path_output(out: str) -> Tuple[bool, str]:
    """Validate APK paths returned by `pm path` before `shizuku_lifecycle` can interpolate them."""
    safe_lines: List[str] = []
    saw_package = False
    for raw_line in out.replace("\r", "").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("package:"):
            saw_package = True
            apk_path = stripped.split(":", 1)[1]
            _validate_apk_path(apk_path)
            safe_lines.append("package:" + apk_path)
        else:
            safe_lines.append(stripped)
    if not saw_package:
        return True, out
    return True, "\n".join(safe_lines)


def _make_guarded_run_command(
    raw_run_command: Callable[..., Any],
    expected_device: str,
) -> Callable[..., Tuple[int, str, str]]:
    """Wrap module.run_command with list-argv, control, timeout, and return-value guards."""

    def _guarded_run_command(cmd: Any, *args: Any, **kwargs: Any) -> Tuple[int, str, str]:
        if args:
            raise ValueError("unexpected positional arguments to run_command")
        if kwargs.get("use_unsafe_shell"):
            raise ValueError("use_unsafe_shell is forbidden")
        if kwargs.get("expand_user_and_vars") is True:
            raise ValueError("expand_user_and_vars must remain disabled")

        argv, adb_argv = _validate_guarded_argv(cmd, expected_device)
        result = raw_run_command(argv, **kwargs)
        if (type(result) is not tuple and type(result) is not list) or len(result) != 3:
            raise ValueError("run_command must return a 3-tuple (rc, stdout, stderr)")
        rc, raw_out, raw_err = result
        if type(rc) is not int:
            raise ValueError("run_command exit code must be an exact int")
        out = _coerce_bounded_output(raw_out, "stdout")
        err = _coerce_bounded_output(raw_err, "stderr")

        if rc == 0 and len(adb_argv) == 5 and adb_argv[3] == "shell" and adb_argv[4].startswith("pm path "):
            try:
                _ok, out = _filter_pm_path_output(out)
            except ValueError:
                return 1, "", "unsafe apk path from pm path"

        return rc, out, err

    return _guarded_run_command


def _run_adb_connect(
    run_command: Callable[..., Tuple[int, str, str]],
    device: str,
    timeout: Any = DEFAULT_FAST_TIMEOUT,
) -> Tuple[int, str, str]:
    valid_device = _validate_device(device)
    valid_timeout = _validate_timeout(timeout)
    return adb_connect(run_command, valid_device, timeout=valid_timeout)


def _run_adb_shell(
    run_command: Callable[..., Tuple[int, str, str]],
    device: str,
    shell_cmd: str,
    timeout: Any = DEFAULT_FAST_TIMEOUT,
) -> Tuple[int, str, str]:
    valid_device = _validate_device(device)
    if type(shell_cmd) is not str or not shell_cmd or len(shell_cmd) > MAX_ARG_CHARS:
        raise ValueError("shell_cmd must be a bounded non-empty str")
    if _contains_unsafe_control(shell_cmd):
        raise ValueError("shell_cmd contains unsafe control characters")
    valid_timeout = _validate_timeout(timeout)
    return adb_shell(run_command, valid_device, shell_cmd, timeout=valid_timeout)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            package=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        check_mode = _validate_exact_bool(module.check_mode, "check_mode")
        connect = _validate_exact_bool(module.params.get("connect"), "connect")
        device = _validate_device(module.params.get("device"))
        pkg = _validate_package(module.params.get("package"))
        perm = _validate_permission(SHIZUKU_PERMISSION)
    except ValueError as exc:
        module.fail_json(msg=format_diagnostic(str(exc)))
        return

    guarded_run = _make_guarded_run_command(module.run_command, device)

    try:
        if connect and not check_mode:
            _run_adb_connect(guarded_run, device)

        rc, _out, err = _run_adb_shell(guarded_run, device, "true")
        if rc != 0:
            msg = "no adb shell on %s — connect device and ensure Shizuku adbd is up" % device
            detail = format_diagnostic(err)
            if detail:
                msg = "%s: %s" % (msg, detail)
            module.fail_json(msg=msg)
            return

        rc, out, err = _run_adb_shell(guarded_run, device, "pm list packages -U %s" % shlex.quote(pkg))
        uid = _extract_package_uid(out, pkg) if rc == 0 else None
        if not uid:
            msg = "%s not installed on %s" % (pkg, device)
            if rc != 0:
                detail = format_diagnostic(err)
                if detail:
                    msg = "%s: %s" % (msg, detail)
            module.fail_json(msg=msg)
            return

        already_granted = _validate_exact_bool(
            permission_granted(guarded_run, device, pkg, perm),
            "already_granted",
        )

        if check_mode:
            module.exit_json(changed=not already_granted, uid=uid, restarted=False)
            return

        if already_granted:
            module.exit_json(changed=False, uid=uid, restarted=False)
            return

        rc, out, err = _run_adb_shell(
            guarded_run,
            device,
            "pm grant %s %s" % (shlex.quote(pkg), shlex.quote(perm)),
        )
        if rc != 0:
            detail = format_diagnostic(err) or format_diagnostic(out) or ("exit code %d" % rc)
            module.fail_json(msg="pm grant %s %s failed: %s" % (pkg, perm, detail))
            return

        restart_res = restart_shizuku_if_running(guarded_run, device)
        if type(restart_res) is not tuple or len(restart_res) != 2:
            raise ValueError("restart_shizuku_if_running returned an invalid result")
        attempted = _validate_exact_bool(restart_res[0], "attempted")
        restart_ok = _validate_exact_bool(restart_res[1], "restart_ok")
    except (OSError, ValueError, TypeError) as exc:
        module.fail_json(msg=format_diagnostic("shizuku_grant failed: %s" % exc))
        return

    if attempted and not restart_ok:
        module.warn(
            "granted %s but the Shizuku server restart failed — the grant "
            "will only take effect on the next natural restart" % pkg
        )

    module.exit_json(changed=True, uid=uid, restarted=attempted)


if __name__ == "__main__":
    main()
