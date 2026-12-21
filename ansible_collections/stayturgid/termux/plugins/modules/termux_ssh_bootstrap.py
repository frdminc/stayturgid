#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_ssh_bootstrap
short_description: Bootstrap Termux SSH authorized_keys over adb (pre-SSH)
description:
  - Installs control-node SSH public keys into Termux C(~/.ssh/authorized_keys)
    via C(adb push) and C(run-as com.termux) — the pre-SSH path before Ansible
    can connect on port 8022.
  - Optionally installs C(openssh) and starts C(sshd).
  - Requires a debuggable Termux build where C(run-as com.termux) succeeds.
  - Runs on the control node; use with C(delegate_to: localhost).
  - Ongoing key sync after SSH works belongs in C(ansible.posix.authorized_key)
    (see C(termux_userland) role).
options:
  device:
    description: ADB device serial or C(host:5555) wireless target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (wireless targets).
    type: bool
    default: true
  keys_dir:
    description: Directory searched for C(termux_key.pub) (every C(*.pub) when it
      is absent) when C(public_key_files) and C(public_keys) are omitted.
    type: path
    default: "~/.ssh"
  public_key_files:
    description: Explicit public key file paths on the control node (overrides C(keys_dir) discovery).
    type: list
    elements: path
    default: []
  public_keys:
    description: SSH public key lines to install (overrides file discovery).
    type: list
    elements: str
    default: []
  install_openssh:
    description: Run C(pkg install -y openssh) when the sshd binary is missing.
    type: bool
    default: true
  start_sshd:
    description: Start C(sshd) when it is not already running.
    type: bool
    default: true
  termux_package:
    description: Termux application package name.
    type: str
    default: com.termux
  host:
    description: Fleet host name used in the C(hermes-ping) sent when the phone is
      locked or asleep. The module waits (up to ten minutes) for an unlocked screen
      before it types C(sshd) into Termux. Defaults to C(device).
    type: str
"""

EXAMPLES = r"""
- name: Bootstrap Termux SSH before fleet deploy
  stayturgid.termux.termux_ssh_bootstrap:
    device: "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"
    keys_dir: "{{ stayturgid_ssh_keys_dir }}"
  delegate_to: localhost

- name: Bootstrap with explicit key files
  stayturgid.termux.termux_ssh_bootstrap:
    device: EXAMPLE-SERIAL-ONEUI
    public_key_files:
      - "{{ lookup('env', 'HOME') }}/.ssh/termux_key.pub"
    connect: false
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: True when keys, openssh, or sshd state changed.
  type: bool
keys_changed:
  type: bool
openssh_changed:
  type: bool
sshd_changed:
  type: bool
run_as_available:
  type: bool
public_key_count:
  type: int
"""

import ipaddress
import os
import re
import stat
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.termux_run_as import (
    FLEET_PUBKEY_NAME,
    bootstrap_device,
)

_HEREDOC_SENTINEL = "STAYTURGID_KEYS_EOF"
_MAX_PUBKEY_FILES = 64
_MAX_PUBKEY_COUNT = 256
_MAX_PUBKEY_FILE_BYTES = 1024 * 1024
_MAX_PUBKEY_TOTAL_BYTES = 1024 * 1024
_MAX_PUBKEY_LINE_BYTES = 16384
_MAX_PARAM_LEN = 255
_MAX_PATH_LEN = 4096
_MAX_DIAGNOSTIC_SCAN_CHARS = 262144
_MAX_ERROR_MSG_CHARS = 4096
_MAX_CMD_ERR_CHARS = 262144

_SAFE_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
)
_SAFE_DIR_FLAGS = _SAFE_OPEN_FLAGS | getattr(os, "O_DIRECTORY", 0)

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ALLOWED_PUBKEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    }
)

_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_HOST_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,248}$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_BRACKETED_IPV6_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})$")
_ANDROID_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_DER_OR_AGE_RE = re.compile(
    r"(?<![A-Za-z0-9+/])"
    r"(?:AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r"|MII[BCDEFGHIJKL][A-Za-z0-9+/_-]{16,}={0,2}"
    r"|MI[EFGH][A-Za-z0-9+/]AgE[AB][A-Za-z0-9+/_-]{16,}={0,2}"
    r"|MI[EFGH][A-Za-z0-9+/]MB[A-Za-z0-9+/_-]{16,}={0,2}"
    r"|M[C-H][A-Za-z0-9+/]CAQ[AE]w[A-Za-z0-9+/_-]{14,}={0,2}"
    r"|MH[A-Za-z0-9+/]CAQEEI[A-Za-z0-9+/_-]{16,}={0,2}"
    r"|b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/_-]{16,}={0,2})"
    r"(?![A-Za-z0-9+/=])"
)
_DER_HINTS = ("MI", "MH", "MC", "MD", "ME", "MF", "MG", "b3Blbn", "AGE-SECRET-KEY-1")
_PPK_HEADER_RE = re.compile(r"putty-user-key-file-[0-9]+[ \t]*:", re.IGNORECASE)
_PPK_MAC_RE = re.compile(r"private-(?:mac|hash)[ \t]*:[ \t]*[A-Za-z0-9+/=_-]+", re.IGNORECASE)

_SECRET_HEADER_NAMES = (
    "proxy-authorization",
    "proxy_authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-goog-api-key",
    "x-goog-signature",
    "x-goog-sig",
    "x-goog-credential",
    "x-goog-security-token",
    "x-amz-signature",
    "x-amz-sig",
    "x-amz-security-token",
    "x-amz-credential",
    "x-api-key",
    "x-api-token",
    "x-api-secret",
    "x-auth-token",
    "x-auth-key",
    "x-access-token",
    "x-refresh-token",
    "x-session-token",
    "x-session-id",
    "x-bearer-token",
    "x-id-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-vault-token",
    "x-gitlab-token",
    "x-github-token",
    "x-client-secret",
    "x-signing-key",
    "x-master-key",
    "x-private-key",
    "x-secret-key",
    "x-secret",
    "x-token",
    "api-key",
    "api key",
    "api token",
    "api secret",
    "access token",
    "refresh token",
    "auth token",
    "auth key",
    "private-token",
    "private token",
    "session token",
    "session id",
    "bearer token",
    "client secret",
    "secret key",
    "private key",
    "signing key",
    "id token",
    "csrf token",
    "xsrf token",
    "vault token",
)

_AUTH_SCHEME_HEADERS = frozenset({"authorization", "proxy-authorization", "proxy_authorization"})
_KNOWN_AUTH_SCHEMES = frozenset(
    {
        "bearer",
        "basic",
        "digest",
        "token",
        "aws4-hmac-sha256",
        "negotiate",
        "ntlm",
        "oauth",
        "bot",
        "ssws",
        "apikey",
        "hoba",
        "mutual",
        "scram-sha-256",
    }
)

_SECRET_HEADER_SET = frozenset(_SECRET_HEADER_NAMES)
_HEADER_RE = re.compile(
    r"(?:(?P<q>\\?[\"'])(?P<name_q>[A-Za-z][A-Za-z0-9 _-]{2,31})(?P=q)"
    r"|(?<![A-Za-z0-9_-])(?P<name_u>[A-Za-z][A-Za-z0-9_-]{2,31}(?:[ \t]+[A-Za-z]{2,12})?))"
    r"[ \t]*:(?!//)[ \t]*",
)
_SINGLE_SLASH_SCHEMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ws",
        "wss",
        "sftp",
        "ssh",
        "git+ssh",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "mongodb",
        "mongodb+srv",
        "amqp",
        "amqps",
        "ldap",
        "ldaps",
        "socks4",
        "socks4a",
        "socks5",
        "socks5h",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
    }
)

# Explicit non-backtracking URI openers: 2+ slashes (raw/escaped/pct) or single-slash after scheme colon.
_URI_OPENER_RE = re.compile(
    r"(?:/{2,}|(?:\\/){2,}|(?:\\\\/){2,}|(?:%2[fF]){2,}|(?:%252[fF]){2,}"
    r"|(?<=[A-Za-z0-9])(?::|%3[aA]|%253[aA])(?:/(?!/)|%2[fF](?!%2[fF])|%252[fF](?!%252[fF])|\\(?![nr\"'t])))"
)
_URI_OPENER_SIMPLE_RE = re.compile(r"(?:/{2,}|(?<=[A-Za-z0-9]):/(?!/))")
_EXTRA_SLASH_RE = re.compile(r"(?:/|%2[fF]|%252[fF]|\\(?![nr\"'t]))+")
# Deterministic LL(1) authority span: skips [REDACTED]+ markers without stopping at ']'.
_AUTH_SPAN_RE = re.compile(
    r"(?:"
    r"\[{1,4}REDACTED\]+"
    r"|\["
    r"|%(?!(?:2[fF]|3[fF]|23|3[bB]|252[fF]|253[fF]|2523|253[bB]))"
    r"|[^ \t\n\r/\\?#;\"'><)\]},%\[]+"
    r")*"
)
_AUTH_SPAN_SIMPLE_RE = re.compile(r"[^ \t\n\r/\\?#;\"'><)\]},]*")
_BARE_SEG_RE = re.compile(
    r"(?:"
    r"\[{1,4}REDACTED\]+"
    r"|[^ \t\n\r/\\'\"()\[\]{}<>,;?#=]+"
    r")+"
)
_BARE_DELIM_CHARS = frozenset(" \t\n\r/\\'\"()[]{}<>,;?#=")
_AT_ONLY_RE = re.compile(r"(?:@|%2540|%40)")
_URI_PROTO_REL_PREV = frozenset(" \t\n\r\"'(<[{,=@")
_SSH_SCHEMES = frozenset({"ssh", "git+ssh"})
_SIMPLE_USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_COLON_AT_PREFIXES = frozenset(
    {
        "mailto",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "sender",
        "email",
        "contact",
        "author",
        "owner",
        "maintainer",
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git+ssh",
    }
)

_CLI_SECRET_FLAGS = (
    "oauth2-bearer",
    "proxy-password",
    "proxy-pass",
    "proxy-user",
    "http-password",
    "http-passwd",
    "client-secret",
    "authorization",
    "security-token",
    "access-token",
    "refresh-token",
    "bearer-token",
    "bearer-auth",
    "session-token",
    "private-token",
    "github-token",
    "gitlab-token",
    "oauth-token",
    "vault-token",
    "auth-token",
    "csrf-token",
    "api-token",
    "bot-token",
    "id-token",
    "signing-key",
    "private-key",
    "secret-key",
    "access-key",
    "auth-key",
    "api-key",
    "apikey",
    "credentials",
    "credential",
    "passphrase",
    "password",
    "passwd",
    "bearer",
    "cookie",
    "secret",
    "token",
    "user",
)

_CLI_FLAG_PAT = "|".join(re.escape(f).replace(r"\-", "[-_]") for f in sorted(_CLI_SECRET_FLAGS, key=len, reverse=True))
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--(?:" + _CLI_FLAG_PAT + r")|-[uU])(?P<sep>=|[ \t]+)?",
    re.IGNORECASE,
)
_CLI_SHORT_U_RE = re.compile(r"(?<![A-Za-z0-9_-])(?P<flag>-[uU])(?P<sep>=|[ \t]+)?")
_CRED_CMD_HINTS = ("curl", "wget", "aria2c", "http", "smbclient", "ldapsearch")
_CLI_UNQUOTED_VAL_RE = re.compile(r"(?:\[REDACTED\]+|[^ \t\n\"';)\]}])+")
_CMD_SEP_RE = re.compile(r"[\n;|&]")
_CRED_CMD_WORD_RE = re.compile(
    r"(?:^|[ \t/])(?:curl|wget|aria2c|http|https|smbclient|ldapsearch)(?=[ \t]|$)",
    re.IGNORECASE,
)
_PYTHON_WORD_RE = re.compile(r"(?:^|[ \t/])python(?:3(?:\.\d+)?)?(?=[ \t]|$)")
_DIGITS_RE = re.compile(r"^[0-9]+$")

_SECRET_KV_KEYS = (
    "authorization_code",
    "proxy_authorization",
    "x_goog_security_token",
    "x_goog_credential",
    "x_goog_signature",
    "x_goog_api_key",
    "x_goog_sig",
    "x_amz_security_token",
    "x_amz_credential",
    "x_amz_signature",
    "x_amz_sig",
    "x_session_token",
    "x_refresh_token",
    "x_bearer_token",
    "x_access_token",
    "x_gitlab_token",
    "x_github_token",
    "x_vault_token",
    "x_auth_token",
    "x_csrf_token",
    "x_xsrf_token",
    "x_api_secret",
    "x_api_token",
    "x_id_token",
    "x_api_key",
    "x_secret",
    "x_token",
    "oauth_token_secret",
    "consumer_secret",
    "webhook_secret",
    "signing_secret",
    "session_secret",
    "client_secret",
    "oauth_secret",
    "shared_secret",
    "private_token",
    "security_token",
    "session_token",
    "refresh_token",
    "service_token",
    "access_token",
    "bearer_token",
    "client_token",
    "github_token",
    "gitlab_token",
    "discord_token",
    "slack_token",
    "vault_token",
    "oauth_token",
    "admin_token",
    "csrf_token",
    "xsrf_token",
    "auth_token",
    "user_token",
    "api_token",
    "bot_token",
    "jwt_secret",
    "hmac_secret",
    "api_secret",
    "auth_secret",
    "app_secret",
    "encryption_key",
    "consumer_key",
    "private_key",
    "signing_key",
    "master_key",
    "secret_key",
    "access_key",
    "client_key",
    "auth_key",
    "api_key",
    "app_key",
    "apikey",
    "id_token",
    "authorization",
    "passphrase",
    "credentials",
    "credential",
    "session_id",
    "sessionid",
    "jsessionid",
    "phpsessid",
    "set_cookie",
    "auth_code",
    "authcode",
    "password",
    "passwd",
    "signature",
    "cookie",
    "secret",
    "token",
    "hmac",
    "totp",
    "hotp",
    "otp",
    "pwd",
    "sig",
    "pin",
    "sid",
    "key",
    "next",
)

_SECRET_KV_SET = frozenset(_SECRET_KV_KEYS)
_KV_RE = re.compile(
    r"(?:(?P<q>\\?[\"'])(?P<key_q>[A-Za-z][A-Za-z0-9_-]{2,31})(?P=q)"
    r"|(?<![A-Za-z0-9_-])(?P<key_u>[A-Za-z][A-Za-z0-9_-]{2,31}))"
    r"(?P<sep>[ \t]*:(?!//)[ \t]*|[ \t]*=[ \t]*|%3[dD]|%253[dD])",
)

_NONBLANK_RE = re.compile(r"[^ \t\n]")
_PARAM_STOP_RE = re.compile(r"[ \t\n\r&;#?\"')\]}<>]|%(?:26|3[bBfF]|23|2526|253[bBfF]|2523)|\\[\"'nr]")
_NEXT_STOP_RE = re.compile(r"[ \t\n\r&;#\"')\]}<>]|%(?:26|3[bB]|23|2526|253[bB]|2523)|\\[\"'nr]")
_COLON_AT_SUB_RE = re.compile(r"(?:%253[aA]|%3[aA]|:|%2540|%40|@)")
_YAML_BLOCK_HEADER_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?=\n|$)")
_COLON_STOP_CHARS = frozenset("\n,}]")
_SECRET_TOKEN_CHARS_RE = re.compile(r"^[A-Za-z0-9_.~+-]+={0,2}$")
_HAS_DIGIT_RE = re.compile(r"[0-9]")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_BASIC_SYM_OR_DIGIT_RE = re.compile(r"[=:+/0-9]")

_STANDALONE_AUTH_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:(?P<scheme_kv>Digest|AWS4-HMAC-SHA256)[ \t]+"
    r"(?P<val_kv>(?:[A-Za-z0-9_-]+=(?:\"[^\"\r\n]*\"|[^\s\"',;]+))"
    r"(?:,[ \t]*[A-Za-z0-9_-]+=(?:\"[^\"\r\n]*\"|[^\s\"',;]+))*)"
    r"|(?P<scheme>Bearer|Basic|SSWS|Bot|OAuth|Token)[ \t]+(?P<val>[^\s\"',;]+))",
    re.IGNORECASE,
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|[MNO][A-Za-z0-9_-]{17,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,45}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|xapp-[0-9]+-[A-Za-z0-9-]+-[0-9]+-[A-Za-z0-9]+"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|gl(?:pat|ptt|dt|rt|oas)-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|1//[0-9A-Za-z_-]{20,}"
    r"|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|whsec_[0-9A-Za-z]{20,}"
    r"|sk-(?:proj-|ant-[A-Za-z0-9_-]+-)?[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|hv[sbr]\.[A-Za-z0-9_-]{20,}"
    r"|do[por]_v1_[0-9a-f]{40,})"
    r"(?![A-Za-z0-9_-])"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?P<prefix>(?:https?:(?://|\\/\\/|%2[fF]%2[fF]))?hooks\.slack\.com(?:/|\\/|%2[fF])(?:services|workflows|triggers)(?:/|\\/|%2[fF]))[A-Za-z0-9/_\\-]{8,}",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?P<prefix>(?:https?:(?://|\\/\\/|%2[fF]%2[fF]))?(?:(?:ptb|canary)\.)?discord(?:app)?\.com"
    r"(?:/|\\/|%2[fF])api(?:/|\\/|%2[fF])(?:v[0-9]{1,2}(?:/|\\/|%2[fF]))?webhooks(?:/|\\/|%2[fF]))"
    r"[0-9]{10,22}(?:/|\\/|%2[fF])[A-Za-z0-9_-]{10,}",
    re.IGNORECASE,
)
_COLLAPSE_BRACKETS_RE = re.compile(r"\[+REDACTED\]+")
_COLLAPSE_GLUED_TAIL_RE = re.compile(r"\[REDACTED\][A-Za-z0-9_][A-Za-z0-9_.+-]*")
_COLLAPSE_ADJ_RE = re.compile(r"(?:\[REDACTED\]){2,}")


def _has_forbidden_char(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _assert_clean_text(value: Any, field_name: str, *, max_len: int) -> str:
    if type(value) is not str:
        raise ValueError("%s must be a string" % field_name)
    if not value or value != value.strip():
        raise ValueError("%s must be a non-empty trimmed string" % field_name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (field_name, max_len))
    if _has_forbidden_char(value):
        raise ValueError("%s contains forbidden control or Unicode characters" % field_name)
    return value


def _has_dotdot_segment(path: str) -> bool:
    return any(segment == ".." for segment in path.split("/"))


def _validated_home() -> str:
    home = os.environ.get("HOME")
    if home is None:
        raise ValueError("HOME must be set to expand '~' paths")
    cleaned = _assert_clean_text(home, "HOME", max_len=_MAX_PATH_LEN)
    if not os.path.isabs(cleaned):
        raise ValueError("HOME must be an absolute path")
    if _has_dotdot_segment(cleaned):
        raise ValueError("HOME must not contain '..' path segments")
    return cleaned


def _validate_and_expand_path(raw_path: Any, field_name: str) -> str:
    path = _assert_clean_text(raw_path, field_name, max_len=_MAX_PATH_LEN)
    if _has_dotdot_segment(path):
        raise ValueError("%s must not contain '..' path segments" % field_name)
    if path == "~":
        return _validated_home()
    if path.startswith("~/"):
        suffix = path[2:]
        if not suffix:
            return _validated_home()
        if suffix.startswith("/"):
            raise ValueError("%s must not use redundant leading slash after '~/'" % field_name)
        return os.path.join(_validated_home(), suffix)
    if path.startswith("~"):
        raise ValueError("%s must not use '~user' expansion" % field_name)
    return path


def _validate_port(port_str: str, field_name: str) -> None:
    if not _PORT_RE.fullmatch(port_str):
        raise ValueError("%s contains an invalid port" % field_name)
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValueError("%s port must be between 1 and 65535" % field_name)


def _validate_device(device: Any) -> str:
    cleaned = _assert_clean_text(device, "device", max_len=_MAX_PARAM_LEN)
    if cleaned.startswith("-"):
        raise ValueError("device must not start with '-'")
    match_v6 = _BRACKETED_IPV6_PORT_RE.fullmatch(cleaned)
    if match_v6 is not None:
        try:
            ipaddress.IPv6Address(match_v6.group(1))
        except ValueError as exc:
            raise ValueError("device contains an invalid IPv6 address") from exc
        _validate_port(match_v6.group(2), "device")
        return cleaned
    if ":" in cleaned:
        parts = cleaned.split(":")
        if len(parts) != 2:
            raise ValueError("device contains invalid ':' syntax")
        host_part, port_str = parts
        if not _HOST_PART_RE.fullmatch(host_part) or ".." in host_part:
            raise ValueError("device contains an invalid host")
        _validate_port(port_str, "device")
        return cleaned
    if not _SERIAL_RE.fullmatch(cleaned):
        raise ValueError("device contains invalid characters")
    return cleaned


def _validate_package(pkg: Any) -> str:
    cleaned = _assert_clean_text(pkg, "termux_package", max_len=_MAX_PARAM_LEN)
    if not _ANDROID_PKG_RE.fullmatch(cleaned):
        raise ValueError("termux_package must be a valid Android package name")
    return cleaned


def _validate_host(host: Any) -> Optional[str]:
    if host is None:
        return None
    cleaned = _assert_clean_text(host, "host", max_len=_MAX_PARAM_LEN)
    if cleaned.startswith("-"):
        raise ValueError("host must not start with '-'")
    try:
        ipaddress.IPv6Address(cleaned)
        return cleaned
    except ValueError:
        pass
    match_v6 = _BRACKETED_IPV6_PORT_RE.fullmatch(cleaned)
    if match_v6 is not None:
        try:
            ipaddress.IPv6Address(match_v6.group(1))
        except ValueError as exc:
            raise ValueError("host contains an invalid IPv6 address") from exc
        _validate_port(match_v6.group(2), "host")
        return cleaned
    if ":" in cleaned:
        parts = cleaned.split(":")
        if len(parts) != 2:
            raise ValueError("host contains invalid ':' syntax")
        host_part, port_str = parts
        if not _HOST_PART_RE.fullmatch(host_part) or ".." in host_part:
            raise ValueError("host contains invalid characters")
        _validate_port(port_str, "host")
        return cleaned
    if not _SERIAL_RE.fullmatch(cleaned):
        raise ValueError("host contains invalid characters")
    return cleaned


def _validate_bool(value: Any, field_name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % field_name)
    return value


def _strip_ansi_and_controls(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii() and not _ASCII_CTRL_RE.search(text):
        return text
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B or code == 0x9B:
            if code == 0x9B or (i + 1 < n and text[i + 1] == "["):
                i += 1 if code == 0x9B else 2
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            if i + 1 < n and text[i + 1] in ("]", "P", "^", "_"):
                i += 2
                while i < n:
                    cur = ord(text[i])
                    if cur == 0x07 or cur == 0x9C:
                        i += 1
                        break
                    if cur == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
                continue
            i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if code in (0x90, 0x9D, 0x9E, 0x9F):
            i += 1
            while i < n:
                cur = ord(text[i])
                if cur == 0x07 or cur == 0x9C:
                    i += 1
                    break
                if cur == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if ch in ("\n", "\t"):
            out.append(ch)
        elif code < 0x20 or 0x7F <= code <= 0x9F:
            pass
        elif code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            pass
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _is_secret_like_token(tok: str) -> bool:
    if len(tok) < 4 or tok.startswith("-") or _SECRET_TOKEN_CHARS_RE.fullmatch(tok) is None:
        return False
    has_digit = _HAS_DIGIT_RE.search(tok) is not None
    has_alpha = _HAS_ALPHA_RE.search(tok) is not None
    if has_digit and has_alpha:
        if "." in tok and len(tok) < 12:
            return False
        return True
    if has_alpha and not tok.islower() and not tok.isupper() and not (tok[0].isupper() and tok[1:].islower()):
        return True
    if tok.isdigit() and len(tok) >= 6:
        return True
    if len(tok) >= 20:
        return True
    return False


def _redact_putty_ppk(text: str) -> str:
    out: List[str] = []
    n = len(text)
    cursor = 0
    while cursor < n:
        match = _PPK_HEADER_RE.search(text, cursor)
        if match is None:
            break
        pos = match.start()
        mac_match = _PPK_MAC_RE.search(text, match.end())
        if mac_match is not None:
            end_pos = mac_match.end()
        elif pos > 0 and text[pos - 1] in ('"', "'") and "\n" not in text[pos:]:
            q = text[pos - 2 : pos] if pos >= 2 and text[pos - 2] == "\\" else text[pos - 1]
            q_end = _consume_quoted_value(text, pos - len(q), q)
            end_pos = q_end - len(q) if text[q_end - len(q) : q_end] == q else q_end
        else:
            end_pos = n
        out.append(text[cursor:pos])
        out.append("[REDACTED]")
        cursor = end_pos
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_pem_and_der(text: str) -> str:
    if "-----" in text:
        lower = text.lower()
        marker = "-----begin "
        pos = lower.find(marker)
    else:
        lower = ""
        marker = "-----begin "
        pos = -1
    if pos != -1:
        out: List[str] = []
        cursor = 0
        n = len(text)
        while pos != -1:
            header_end = lower.find("-----", pos + len(marker))
            if header_end == -1 or header_end - pos > 128:
                out.append(text[cursor : pos + len(marker)])
                cursor = pos + len(marker)
                pos = lower.find(marker, cursor)
                continue
            label = lower[pos + len(marker) : header_end]
            is_secret_pem = any(
                tag in label
                for tag in ("private key", "secret key", "pgp private", "encrypted private", "putty-user-key-file")
            )
            if not is_secret_pem:
                out.append(text[cursor : header_end + 5])
                cursor = header_end + 5
                pos = lower.find(marker, cursor)
                continue
            out.append(text[cursor:pos])
            out.append("[REDACTED]")
            end_marker = lower.find("-----end ", header_end + 5)
            if end_marker == -1:
                cursor = n
                break
            close_end = lower.find("-----", end_marker + 9)
            cursor = n if close_end == -1 else close_end + 5
            pos = lower.find(marker, cursor)
        if cursor < n:
            out.append(text[cursor:])
        text = "".join(out)
    if ("p" in text or "P" in text) and ("y" in text or "Y" in text) and "putty-user-key-file-" in text.lower():
        text = _redact_putty_ppk(text)
    if any(hint in text for hint in _DER_HINTS):
        text = _DER_OR_AGE_RE.sub("[REDACTED]", text)
    return text


def _consume_quoted_value(text: str, start: int, quote: str) -> int:
    """Return index immediately after closing quote (or end of string if unterminated)."""
    n = len(text)
    qlen = len(quote)
    i = start + qlen
    while i < n:
        if qlen == 2 and text[i] == "\\" and i + 1 < n and text[i + 1] == quote[1]:
            return i + 2
        if text[i] == "\\":
            i += 2
            continue
        if qlen == 1 and text[i] == quote:
            return i + 1
        i += 1
    return n


def _match_opening_quote(text: str, pos: int) -> str:
    if pos + 1 < len(text) and text[pos] == "\\" and text[pos + 1] in ('"', "'"):
        return text[pos : pos + 2]
    if pos < len(text) and text[pos] in ('"', "'"):
        return text[pos]
    return ""


def _line_indent(text: str, line_start: int) -> int:
    n = len(text)
    i = line_start
    while i < n and text[i] in (" ", "\t"):
        i += 1
    return i - line_start


def _consume_indented_continuation(text: str, pos: int, key_indent: int) -> int:
    """Consume lines indented strictly more than key_indent (jumping blank lines in C speed)."""
    n = len(text)
    last_consumed = pos
    i = pos
    while i < n and text[i] == "\n":
        nonblank = _NONBLANK_RE.search(text, i)
        if nonblank is None:
            break
        nb_pos = nonblank.start()
        line_start = text.rfind("\n", i, nb_pos) + 1
        indent = nb_pos - line_start
        if indent <= key_indent:
            break
        nl = text.find("\n", nb_pos)
        if nl == -1:
            return n
        last_consumed = nl
        i = nl
    return last_consumed


def _consume_escaped_obs_fold(text: str, pos: int) -> int:
    """Consume literal JSON-escaped obs-fold continuations (\\r\\n[ \\t] or \\n[ \\t])."""
    n = len(text)
    i = pos
    while i < n:
        if text.startswith("\\r\\n", i):
            after = i + 4
        elif text.startswith("\\n", i):
            after = i + 2
        else:
            break
        if after < n and (text[after] in (" ", "\t") or text.startswith("\\t", after)):
            j = after
            while j < n:
                if text.startswith("\\r\\n", j) or text.startswith("\\n", j):
                    break
                if text[j] in ("\n", '"', "'"):
                    break
                j += 1
            i = j
            continue
        break
    return i


def _format_auth_header_value(raw_val: str) -> str:
    stripped = raw_val.lstrip(" \t")
    parts = stripped.split(None, 1)
    if parts and parts[0].lower() in _KNOWN_AUTH_SCHEMES:
        return "%s [REDACTED]" % parts[0]
    return "[REDACTED]"


def _redact_headers(text: str) -> str:
    if ":" not in text or text.count(":") == text.count("://"):
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    emit_cursor = 0
    line_start = 0
    prev_scan = 0
    while cursor < n:
        match = _HEADER_RE.search(text, cursor)
        if match is None:
            break
        name_q = match.group("name_q")
        if name_q is not None:
            name = name_q
            name_start = match.start("name_q")
        else:
            name = match.group("name_u")
            name_start = match.start("name_u")
        name_lower = name.lower()
        if " " in name_lower or "\t" in name_lower:
            norm_name = " ".join(name_lower.split())
            if norm_name in _SECRET_HEADER_SET:
                name_lower = norm_name
            elif name_q is None:
                second = name.rsplit(None, 1)[-1]
                second_low = second.lower()
                if second_low in _SECRET_HEADER_SET:
                    name = second
                    name_start = match.end("name_u") - len(second)
                    name_lower = second_low
                else:
                    cursor = match.end()
                    continue
            else:
                cursor = match.end()
                continue
        elif name_lower not in _SECRET_HEADER_SET:
            cursor = match.end()
            continue
        start = name_start if name_q is None else match.start()
        nl = text.rfind("\n", prev_scan, start)
        if nl != -1:
            line_start = nl + 1
        prev_scan = start
        key_indent = _line_indent(text, line_start)
        val_start = match.end()

        if val_start < n:
            val_quote = _match_opening_quote(text, val_start)
            if val_quote:
                val_end = _consume_quoted_value(text, val_start, val_quote)
                close_len = len(val_quote) if text[val_end - len(val_quote) : val_end] == val_quote else 0
                inner = text[val_start + len(val_quote) : val_end - close_len]
                replacement = _format_auth_header_value(inner) if name_lower in _AUTH_SCHEME_HEADERS else "[REDACTED]"
                out.append(text[emit_cursor:val_start])
                out.append(val_quote + replacement + (val_quote if close_len else ""))
                emit_cursor = val_end
                cursor = val_end
                continue

        # Unquoted header value (possibly inside -H "..." or multiline obs-fold).
        enclosing_quote = ""
        if name_q is None and line_start < start and text[start - 1] in ('"', "'"):
            enclosing_quote = text[start - 1]
        if enclosing_quote:
            i = val_start
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == enclosing_quote or text[i] == "\n":
                    break
                i += 1
            val_end = i
        else:
            eol = text.find("\n", val_start)
            val_end = n if eol == -1 else eol
            esc_pos = -1
            if text.find("\\", val_start, val_end) != -1:
                esc_nl = text.find("\\n", val_start, val_end)
                esc_rn = text.find("\\r\\n", val_start, val_end)
                if esc_nl != -1 and esc_rn != -1:
                    esc_pos = min(esc_nl, esc_rn)
                elif esc_nl != -1:
                    esc_pos = esc_nl
                elif esc_rn != -1:
                    esc_pos = esc_rn
            if esc_pos != -1:
                val_end = _consume_escaped_obs_fold(text, esc_pos)
            elif val_end < n and text[val_end] == "\n":
                val_end = _consume_indented_continuation(text, val_end, key_indent)

        raw_val = text[val_start:val_end]
        if not raw_val.strip(" \t"):
            cursor = val_end
            continue
        replacement = _format_auth_header_value(raw_val) if name_lower in _AUTH_SCHEME_HEADERS else "[REDACTED]"
        out.append(text[emit_cursor:name_start])
        out.append(name + ": " + replacement)
        emit_cursor = val_end
        cursor = val_end
    if not out:
        return text
    out.append(text[emit_cursor:])
    return "".join(out)


def _extract_scheme_before_opener(text: str, opener_start: int, *, has_pct: bool = True) -> Tuple[bool, str]:
    """Return (is_authority_opener, lower_scheme_or_empty)."""
    if opener_start == 0:
        return True, ""
    prev_ch = text[opener_start - 1]
    if prev_ch == ":":
        end = opener_start - 1
        start = end
        while start > 0 and end - start < 24 and (text[start - 1].isalnum() or text[start - 1] in "+.-"):
            start -= 1
        if start < end:
            return True, text[start:end].lower()
        return False, ""
    if prev_ch in _URI_PROTO_REL_PREV:
        return True, ""
    if not has_pct:
        return False, ""
    lower_prev = text[max(0, opener_start - 5) : opener_start].lower()
    colon_len = 0
    if lower_prev.endswith("%3a"):
        colon_len = 3
    elif lower_prev.endswith("%253a"):
        colon_len = 5
    if colon_len:
        end = opener_start - colon_len
        start = end
        while start > 0 and end - start < 24 and (text[start - 1].isalnum() or text[start - 1] in "+.-"):
            start -= 1
        if start < end:
            return True, text[start:end].lower()
    if lower_prev.endswith("%3d") or lower_prev.endswith("%253d"):
        return True, ""
    return False, ""


def _find_last_at_in_span(span: str) -> Tuple[int, int, bool]:
    if "%" not in span:
        pos = span.rfind("@")
        return pos, (1 if pos != -1 else 0), (":" in span)
    low = span.lower()
    p1 = low.rfind("@")
    p3 = low.rfind("%40")
    p5 = low.rfind("%2540")
    pos = p1
    alen = 1 if p1 != -1 else 0
    if p3 > pos:
        pos = p3
        alen = 3
    if p5 > pos:
        pos = p5
        alen = 5
    has_colon = (":" in low) or ("%3a" in low) or ("%253a" in low)
    return pos, alen, has_colon


_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")


def _redact_uri_userinfo(text: str) -> str:
    has_slash = "/" in text
    has_bslash = "\\" in text
    has_pct = "%" in text
    if not has_slash and not has_bslash and not has_pct:
        return text
    has_red = "REDACTED]" in text
    if "@" not in text and not has_pct and not has_red and "//:" not in text and "/:" not in text:
        return text
    use_plain_find = (not has_bslash) and (not has_pct) and (text.count(":/") == text.count("://"))
    has_ssh = ("s" in text or "S" in text) and ("ssh" in text.lower())
    opener_re = _URI_OPENER_RE if (has_bslash or has_pct) else _URI_OPENER_SIMPLE_RE
    span_re = _AUTH_SPAN_RE if (has_pct or has_red) else _AUTH_SPAN_SIMPLE_RE
    out: List[str] = []
    n = len(text)
    cursor = 0
    emit_cursor = 0
    while cursor < n:
        if use_plain_find:
            mstart = text.find("//", cursor)
            if mstart == -1:
                break
            auth_start = mstart + 2
            while auth_start < n and text[auth_start] == "/":
                auth_start += 1
            if has_ssh:
                is_opener, scheme = _extract_scheme_before_opener(text, mstart, has_pct=False)
            elif mstart == 0:
                is_opener, scheme = True, ""
            else:
                prev_ch = text[mstart - 1]
                if prev_ch == ":":
                    is_opener = mstart >= 2 and text[mstart - 2] in _SCHEME_CHARS
                    scheme = ""
                else:
                    is_opener = prev_ch in _URI_PROTO_REL_PREV
                    scheme = ""
        else:
            match = opener_re.search(text, cursor)
            if match is None:
                break
            mstart = match.start()
            first_ch = text[mstart]
            if first_ch == ":" or (
                has_pct and first_ch == "%" and text[mstart : mstart + 5].lower().startswith(("%3a", "%253a"))
            ):
                end = mstart
                s_start = end
                while s_start > 0 and end - s_start < 24 and text[s_start - 1] in _SCHEME_CHARS:
                    s_start -= 1
                scheme = text[s_start:end].lower() if s_start < end else ""
                is_opener = scheme in _SINGLE_SLASH_SCHEMES
            else:
                is_opener, scheme = _extract_scheme_before_opener(text, mstart, has_pct=has_pct)
            auth_start = match.end()
        if not is_opener:
            cursor = auth_start
            continue
        if not use_plain_find and auth_start < n and text[auth_start] in ("/", "\\", "%"):
            extra = _EXTRA_SLASH_RE.match(text, auth_start)
            if extra is not None:
                auth_start = extra.end()

        scan_start = auth_start
        leading_red_sp = False
        if has_red and scan_start < n and text[scan_start] in (" ", "\t"):
            sp_end = scan_start
            while sp_end < n and text[sp_end] in (" ", "\t"):
                sp_end += 1
            if sp_end < n and text[sp_end] == "[" and _COLLAPSE_BRACKETS_RE.match(text, sp_end) is not None:
                scan_start = sp_end
                leading_red_sp = True

        span_m = span_re.match(text, scan_start)
        j = scan_start if span_m is None else span_m.end()
        span = text[scan_start:j]
        if not has_pct:
            last_at_rel = span.rfind("@")
            last_at_len = 1 if last_at_rel != -1 else 0
            has_colon = ":" in span
        else:
            last_at_rel, last_at_len, has_colon = _find_last_at_in_span(span)

        # Handle // [REDACTED] <secret>@host and // [REDACTED] <secret_token> smuggling.
        if (leading_red_sp or "REDACTED]" in span) and j < n and text[j] in (" ", "\t"):
            sp_end = j
            while sp_end < n and text[sp_end] in (" ", "\t"):
                sp_end += 1
            if sp_end < n:
                nxt_m = _AUTH_SPAN_RE.match(text, sp_end)
                nxt_end = sp_end if nxt_m is None else nxt_m.end()
                nxt_span = text[sp_end:nxt_end]
                if nxt_span:
                    nxt_at_rel, nxt_at_len, nxt_colon = _find_last_at_in_span(nxt_span)
                    if nxt_at_rel != -1:
                        j = nxt_end
                        span = text[scan_start:j]
                        last_at_rel = (sp_end - scan_start) + nxt_at_rel
                        last_at_len = nxt_at_len
                        has_colon = has_colon or nxt_colon
                    elif (
                        last_at_rel == -1
                        and _COLLAPSE_BRACKETS_RE.fullmatch(span) is not None
                        and _is_secret_like_token(nxt_span)
                    ):
                        consumed_end = nxt_end
                        while consumed_end < n and text[consumed_end] in (" ", "\t"):
                            sp2 = consumed_end
                            while sp2 < n and text[sp2] in (" ", "\t"):
                                sp2 += 1
                            m2 = _AUTH_SPAN_RE.match(text, sp2)
                            e2 = sp2 if m2 is None else m2.end()
                            t2 = text[sp2:e2]
                            if not t2 or not _is_secret_like_token(t2):
                                break
                            consumed_end = e2
                        out.append(text[emit_cursor:auth_start])
                        out.append("[REDACTED]")
                        emit_cursor = consumed_end
                        cursor = consumed_end
                        continue

        # Handle slash inside authority userinfo (e.g. https://user:/secret@host or https://user:secret/foo@host).
        if last_at_rel == -1 and has_colon and j < n and text[j] in ("/", "\\", "%"):
            sl_m = _EXTRA_SLASH_RE.match(text, j)
            if sl_m is not None:
                colon_idx = span.find(":")
                after_colon = span[colon_idx + 1 :] if colon_idx != -1 else ""
                if not (colon_idx > 0 and _DIGITS_RE.fullmatch(after_colon) is not None):
                    nxt_m = _AUTH_SPAN_RE.match(text, sl_m.end())
                    nxt_end = sl_m.end() if nxt_m is None else nxt_m.end()
                    nxt_span = text[sl_m.end() : nxt_end]
                    if nxt_span:
                        nxt_at, nxt_at_len, _ = _find_last_at_in_span(nxt_span)
                        if nxt_at > 0:
                            j = nxt_end
                            span = text[scan_start:j]
                            last_at_rel = (sl_m.end() - scan_start) + nxt_at
                            last_at_len = nxt_at_len

        if last_at_rel != -1:
            last_at_pos = scan_start + last_at_rel
            userinfo = text[scan_start:last_at_pos]
            if scheme in _SSH_SCHEMES:
                userinfo_has_colon = ":" in userinfo
                if not userinfo_has_colon and "%" in userinfo:
                    userinfo_low = userinfo.lower()
                    userinfo_has_colon = ("%3a" in userinfo_low) or ("%253a" in userinfo_low)
                if not userinfo_has_colon and _SIMPLE_USER_RE.fullmatch(userinfo) is not None:
                    cursor = j
                    continue
            if userinfo != "[REDACTED]" or scan_start != auth_start:
                out.append(text[emit_cursor:auth_start])
                out.append("[REDACTED]")
                emit_cursor = last_at_pos
            # Handle @/ smuggling (e.g. https://[REDACTED]@/secret@example.com/a or https://user@/secret@example.com/a).
            if last_at_pos + last_at_len == j and j < n and text[j] in ("/", "\\", "%"):
                while j < n and text[j] in ("/", "\\", "%"):
                    sl_m = _EXTRA_SLASH_RE.match(text, j)
                    if sl_m is None:
                        break
                    nxt_m = _AUTH_SPAN_RE.match(text, sl_m.end())
                    nxt_end = sl_m.end() if nxt_m is None else nxt_m.end()
                    nxt_span = text[sl_m.end() : nxt_end]
                    if not nxt_span:
                        break
                    nxt_at, nxt_at_len, _ = _find_last_at_in_span(nxt_span)
                    if nxt_at <= 0:
                        break
                    if nxt_span[:nxt_at] != "[REDACTED]":
                        out.append(text[emit_cursor : sl_m.end()])
                        out.append("[REDACTED]")
                        emit_cursor = sl_m.end() + nxt_at
                    j = nxt_end
                    if sl_m.end() + nxt_at + nxt_at_len != j:
                        break
            cursor = j
            continue

        # Password-only authority without '@' (e.g. https://:secret/path or //:secret/path).
        if span and span[0] in (":", "%"):
            colon_prefix_len = 0
            if span[0] == ":":
                colon_prefix_len = 1
            else:
                span_low = span[:5].lower()
                if span_low.startswith("%3a"):
                    colon_prefix_len = 3
                elif span_low.startswith("%253a"):
                    colon_prefix_len = 5
            if colon_prefix_len:
                after_c = span[colon_prefix_len:]
                if after_c and after_c != "[REDACTED]" and _DIGITS_RE.fullmatch(after_c) is None:
                    out.append(text[emit_cursor:auth_start])
                    out.append("[REDACTED]")
                    emit_cursor = j
                    cursor = j
                    continue

        # Authority is [REDACTED] immediately followed by /secret@host.
        if (
            j < n
            and text[j] in ("/", "\\", "%")
            and span.endswith("]")
            and _COLLAPSE_BRACKETS_RE.fullmatch(span) is not None
        ):
            sl_m = _EXTRA_SLASH_RE.match(text, j)
            if sl_m is not None:
                nxt_m = _AUTH_SPAN_RE.match(text, sl_m.end())
                nxt_end = sl_m.end() if nxt_m is None else nxt_m.end()
                nxt_span = text[sl_m.end() : nxt_end]
                if nxt_span:
                    nxt_at, _, _ = _find_last_at_in_span(nxt_span)
                    if nxt_at > 0 and nxt_span[:nxt_at] != "[REDACTED]":
                        out.append(text[emit_cursor : sl_m.end()])
                        out.append("[REDACTED]")
                        emit_cursor = sl_m.end() + nxt_at
                        cursor = nxt_end
                        continue

        cursor = j if j > auth_start else auth_start
    if not out:
        return text
    out.append(text[emit_cursor:])
    return "".join(out)


_PCT_DELIM_SPLIT_RE = re.compile(r"(%25(?:3[dDfFbB]|2[fF63])|%3[dDfFbB]|%2[fF63])")


def _replace_bare_userinfo_segment(seg: str) -> str:
    if "%" not in seg:
        last_at_pos = seg.rfind("@")
        if last_at_pos <= 0:
            return seg
        before_at = seg[:last_at_pos]
        after_at = seg[last_at_pos + 1 :]
        if "@" in before_at:
            return seg if before_at == "[REDACTED]" else "[REDACTED]" + seg[last_at_pos:]
        if not after_at:
            return seg
        first_colon_pos = seg.find(":", 0, last_at_pos)
        if first_colon_pos != -1:
            if first_colon_pos > 0 and "[REDACTED]" not in before_at:
                prefix = seg[:first_colon_pos].lower()
                if (
                    prefix in _SAFE_COLON_AT_PREFIXES
                    and seg.find(":", first_colon_pos + 1, last_at_pos) == -1
                    and first_colon_pos + 1 < last_at_pos
                ):
                    return seg
            return seg if before_at == "[REDACTED]" else "[REDACTED]" + seg[last_at_pos:]
        if ("[REDACTED]" in before_at or after_at.startswith("[REDACTED]")) and before_at != "[REDACTED]":
            return "[REDACTED]" + seg[last_at_pos:]
        return seg

    last_at_pos, last_at_len, _ = _find_last_at_in_span(seg)
    if last_at_pos <= 0:
        return seg
    before_at = seg[:last_at_pos]
    low = seg.lower()
    before_low = low[:last_at_pos]
    after_at = seg[last_at_pos + last_at_len :]
    if ("@" in before_low) or ("%40" in before_low) or ("%2540" in before_low):
        return seg if before_at == "[REDACTED]" else "[REDACTED]" + seg[last_at_pos:]
    if not after_at:
        return seg
    c1 = before_low.find(":")
    c3 = before_low.find("%3a")
    c5 = before_low.find("%253a")
    first_colon_pos = -1
    first_colon_len = 0
    for cpos, clen in ((c1, 1), (c3, 3), (c5, 5)):
        if cpos != -1 and (first_colon_pos == -1 or cpos < first_colon_pos):
            first_colon_pos = cpos
            first_colon_len = clen
    if first_colon_pos != -1:
        if first_colon_pos > 0 and "[REDACTED]" not in before_at:
            prefix = before_low[:first_colon_pos]
            rest_before = before_low[first_colon_pos + first_colon_len :]
            if (
                prefix in _SAFE_COLON_AT_PREFIXES
                and rest_before
                and ":" not in rest_before
                and "%3a" not in rest_before
                and "%253a" not in rest_before
            ):
                return seg
        return seg if before_at == "[REDACTED]" else "[REDACTED]" + seg[last_at_pos:]
    if ("[REDACTED]" in before_at or after_at.startswith("[REDACTED]")) and before_at != "[REDACTED]":
        return "[REDACTED]" + seg[last_at_pos:]
    return seg


def _replace_bare_userinfo_token_str(tok: str) -> str:
    if "%" not in tok:
        return _replace_bare_userinfo_segment(tok)
    parts = _PCT_DELIM_SPLIT_RE.split(tok)
    if len(parts) == 1:
        return _replace_bare_userinfo_segment(tok)
    out_parts = [part if idx % 2 == 1 else _replace_bare_userinfo_segment(part) for idx, part in enumerate(parts)]
    # Handle percent-encoded @%2F / %40%2F smuggling across adjacent split segments.
    idx = 0
    while idx + 2 < len(out_parts):
        delim_low = out_parts[idx + 1].lower()
        if delim_low in ("%2f", "%252f"):
            cur_seg = out_parts[idx]
            cur_at, cur_at_len, _ = _find_last_at_in_span(cur_seg)
            if cur_at != -1 and cur_at + cur_at_len == len(cur_seg):
                if cur_at > 0 and cur_seg[:cur_at] != "[REDACTED]":
                    out_parts[idx] = "[REDACTED]" + cur_seg[cur_at:]
                nxt_idx = idx + 2
                while nxt_idx < len(out_parts) and out_parts[nxt_idx] == "" and nxt_idx + 1 < len(out_parts):
                    if out_parts[nxt_idx + 1].lower() in ("%2f", "%252f"):
                        nxt_idx += 2
                    else:
                        break
                if nxt_idx < len(out_parts) and out_parts[nxt_idx]:
                    nxt_seg = out_parts[nxt_idx]
                    nxt_at, _, _ = _find_last_at_in_span(nxt_seg)
                    if nxt_at > 0 and nxt_seg[:nxt_at] != "[REDACTED]":
                        out_parts[nxt_idx] = "[REDACTED]" + nxt_seg[nxt_at:]
        idx += 2
    return "".join(out_parts)


def _redact_bare_userinfo(text: str) -> str:
    has_raw_at = "@" in text
    has_pct = "%" in text
    if not has_raw_at:
        if not has_pct:
            return text
        lower_check = text.lower()
        if "%40" not in lower_check and "%2540" not in lower_check:
            return text
        if (
            "%2540" not in lower_check
            and "%40%2f" not in lower_check
            and "%40/" not in lower_check
            and lower_check.count("%40") == lower_check.count("%2f%2f[redacted]%40")
        ):
            return text
    elif not has_pct and text.count("@") == text.count("//[REDACTED]@"):
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    emit_cursor = 0
    while cursor < n:
        if not has_pct:
            at_pos = text.find("@", cursor)
            if at_pos == -1:
                break
            # Fast O(1) skip for already-redacted [REDACTED]@host or [REDACTED]@/<no-@> segments.
            if (
                at_pos >= cursor + 10
                and text[at_pos - 10 : at_pos] == "[REDACTED]"
                and (at_pos == cursor + 10 or text[at_pos - 11] in _BARE_DELIM_CHARS)
            ):
                seg_m = _BARE_SEG_RE.match(text, at_pos)
                seg_end = at_pos + 1 if seg_m is None else seg_m.end()
                if seg_end > at_pos + 1 and "@" not in text[at_pos + 1 : seg_end]:
                    cursor = seg_end
                    continue
                if seg_end == at_pos + 1 and seg_end < n and text[seg_end] == "/":
                    nxt_pos = seg_end + 1
                    while nxt_pos < n and text[nxt_pos] == "/":
                        nxt_pos += 1
                    nxt_m = _BARE_SEG_RE.match(text, nxt_pos)
                    if nxt_m is None:
                        cursor = nxt_pos
                        continue
                    if "@" not in text[nxt_pos : nxt_m.end()]:
                        cursor = nxt_m.end()
                        continue
        else:
            at_m = _AT_ONLY_RE.search(text, cursor)
            if at_m is None:
                break
            at_pos = at_m.start()

        seg_start = at_pos
        while seg_start > cursor:
            ch = text[seg_start - 1]
            if ch not in _BARE_DELIM_CHARS:
                seg_start -= 1
                continue
            if ch == "]":
                r_end = seg_start
                while r_end > cursor and text[r_end - 1] == "]":
                    r_end -= 1
                if r_end >= cursor + 9 and text[r_end - 9 : r_end] == "[REDACTED":
                    l_start = r_end - 9
                    extra_l = 0
                    while l_start > cursor and extra_l < 3 and text[l_start - 1] == "[":
                        l_start -= 1
                        extra_l += 1
                    seg_start = l_start
                    continue
            break

        seg_m = _BARE_SEG_RE.match(text, at_pos)
        seg_end = at_pos + 1 if seg_m is None else seg_m.end()
        tok = text[seg_start:seg_end]
        replaced = _replace_bare_userinfo_token_str(tok)

        # Bare colon-slash smuggling (e.g. user:/secret@example.com without scheme).
        if replaced == tok and seg_start >= 2 and text[seg_start - 1] == "/" and text[seg_start - 2] == ":":
            t_at, _, _ = _find_last_at_in_span(tok)
            if t_at > 0 and tok[:t_at] != "[REDACTED]":
                replaced = "[REDACTED]" + tok[t_at:]

        # Bare @/ smuggling (e.g. user@/secret@example.com/a, @/secret@example.com/a, secret@/example.com/a).
        tok_at, tok_at_len, _ = _find_last_at_in_span(tok)
        trailing_at = tok_at != -1 and tok_at + tok_at_len == len(tok)
        if trailing_at and seg_end < n:
            sl_m = _EXTRA_SLASH_RE.match(text, seg_end)
            if sl_m is not None:
                if tok_at > 0 and tok[:tok_at] != "[REDACTED]" and replaced == tok:
                    replaced = "[REDACTED]" + tok[tok_at:]
                if replaced != tok:
                    out.append(text[emit_cursor:seg_start])
                    out.append(replaced)
                    emit_cursor = seg_end
                j = seg_end
                while j < n:
                    sl_m2 = _EXTRA_SLASH_RE.match(text, j)
                    if sl_m2 is None:
                        break
                    nxt_m = _BARE_SEG_RE.match(text, sl_m2.end())
                    if nxt_m is None:
                        break
                    nxt_end = nxt_m.end()
                    nxt_seg = text[sl_m2.end() : nxt_end]
                    nxt_at, nxt_at_len, _ = _find_last_at_in_span(nxt_seg)
                    if nxt_at <= 0:
                        break
                    if nxt_seg[:nxt_at] != "[REDACTED]":
                        out.append(text[emit_cursor : sl_m2.end()])
                        out.append("[REDACTED]")
                        emit_cursor = sl_m2.end() + nxt_at
                    j = nxt_end
                    if sl_m2.end() + nxt_at + nxt_at_len != j:
                        break
                cursor = j
                continue

        if replaced != tok:
            out.append(text[emit_cursor:seg_start])
            out.append(replaced)
            emit_cursor = seg_end
        cursor = seg_end
    if not out:
        return text
    out.append(text[emit_cursor:])
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    has_long_flag = "--" in text
    lower_text = text.lower()
    has_cred_cmd = any(cmd in lower_text for cmd in _CRED_CMD_HINTS)
    has_colon = ":" in text
    has_upper_u = "-U" in text
    has_redacted = "REDACTED]" in text
    if not has_long_flag and not has_cred_cmd and not has_colon and not (has_upper_u and has_redacted):
        return text
    has_python = "python" in text
    flag_re = _CLI_FLAG_RE if has_long_flag else _CLI_SHORT_U_RE
    out: List[str] = []
    n = len(text)
    cursor = 0
    emit_cursor = 0
    seg_end = -1
    seg_cred_end = n + 1
    seg_py_end = n + 1
    while cursor < n:
        match = flag_re.search(text, cursor)
        if match is None:
            break
        flag = match.group("flag").lower()
        sep = match.group("sep") or ""
        val_start = match.end()
        if val_start >= n:
            break
        if not sep and flag != "-u":
            cursor = val_start
            continue
        val_quote = _match_opening_quote(text, val_start)
        if val_quote:
            val_end = _consume_quoted_value(text, val_start, val_quote)
            close_len = len(val_quote) if text[val_end - len(val_quote) : val_end] == val_quote else 0
            raw_val = text[val_start + len(val_quote) : val_end - close_len]
        else:
            val_m = _CLI_UNQUOTED_VAL_RE.match(text, val_start)
            if val_m is None:
                cursor = val_start
                continue
            val_end = val_m.end()
            close_len = 0
            raw_val = text[val_start:val_end]
        if not raw_val:
            cursor = val_end
            continue

        should_redact = True
        if flag in ("-u", "--user"):
            mstart = match.start()
            if mstart >= seg_end:
                prev_bound = 0 if seg_end == -1 else seg_end
                sep_pos = max(
                    text.rfind("\n", prev_bound, mstart),
                    text.rfind(";", prev_bound, mstart),
                    text.rfind("|", prev_bound, mstart),
                    text.rfind("&", prev_bound, mstart),
                )
                seg_start = sep_pos + 1 if sep_pos != -1 else prev_bound
                next_sep = _CMD_SEP_RE.search(text, mstart)
                seg_end = n if next_sep is None else next_sep.start()
                if has_cred_cmd:
                    cm = _CRED_CMD_WORD_RE.search(text, seg_start, seg_end)
                    seg_cred_end = n + 1 if cm is None else cm.end()
                else:
                    seg_cred_end = n + 1
                if (
                    not has_long_flag
                    and seg_cred_end > seg_end
                    and not (has_upper_u and has_redacted)
                    and (not has_colon or ":" not in text[seg_start:seg_end])
                ):
                    cursor = seg_end
                    continue
                if has_python:
                    pm = _PYTHON_WORD_RE.search(text, seg_start, seg_end)
                    seg_py_end = n + 1 if pm is None else pm.end()
                else:
                    seg_py_end = n + 1
            in_cred_cmd = mstart >= seg_cred_end
            if flag == "-u":
                is_upper = match.group("flag") == "-U"
                if is_upper:
                    should_redact = (":" in raw_val) or in_cred_cmd or (raw_val == "[REDACTED]")
                elif has_python and mstart >= seg_py_end and not in_cred_cmd:
                    should_redact = False
                else:
                    should_redact = (":" in raw_val) or in_cred_cmd
            elif _DIGITS_RE.fullmatch(raw_val) is not None and not in_cred_cmd:
                should_redact = False

        if not should_redact:
            cursor = val_end
            continue

        if not val_quote and "REDACTED]" in raw_val:
            while val_end < n and text[val_end] in (" ", "\t"):
                sp = val_end
                while sp < n and text[sp] in (" ", "\t"):
                    sp += 1
                nxt_m = _CLI_UNQUOTED_VAL_RE.match(text, sp)
                if nxt_m is None:
                    break
                nxt_val = text[sp : nxt_m.end()]
                if not _is_secret_like_token(nxt_val):
                    break
                val_end = nxt_m.end()

        out.append(text[emit_cursor:val_start])
        if val_quote:
            out.append(val_quote + "[REDACTED]" + (val_quote if close_len else ""))
        else:
            out.append("[REDACTED]")
        emit_cursor = val_end
        cursor = val_end
    if not out:
        return text
    out.append(text[emit_cursor:])
    return "".join(out)


def _consume_param_value(text: str, start: int, *, is_next: bool = False) -> int:
    stop_re = _NEXT_STOP_RE if is_next else _PARAM_STOP_RE
    pos = start
    while True:
        match = stop_re.search(text, pos)
        if match is None:
            return len(text)
        mpos = match.start()
        if match.group(0) == "]":
            if mpos >= start + 9 and text[mpos - 9 : mpos] == "[REDACTED":
                end_br = mpos + 1
                while end_br < len(text) and text[end_br] == "]":
                    end_br += 1
                pos = end_br
                continue
        return mpos


def _extend_redacted_param_tail(text: str, val_start: int, val_end: int, *, is_next: bool) -> int:
    n = len(text)
    raw_val = text[val_start:val_end]
    # Handle token=// [REDACTED]secret or token=// [REDACTED] secret smuggling.
    if raw_val == "//" and val_end < n and text[val_end] in (" ", "\t"):
        sp = val_end
        while sp < n and text[sp] in (" ", "\t"):
            sp += 1
        if sp < n:
            nxt_end = _consume_param_value(text, sp, is_next=is_next)
            nxt_val = text[sp:nxt_end]
            if "REDACTED]" in nxt_val or _is_secret_like_token(nxt_val):
                val_end = nxt_end
                raw_val = text[val_start:val_end]
    # Handle token=[REDACTED] <secret_token> smuggling without consuming prose or next k=v.
    if "REDACTED]" in raw_val:
        while val_end < n and text[val_end] in (" ", "\t"):
            sp = val_end
            while sp < n and text[sp] in (" ", "\t"):
                sp += 1
            if sp + 2 <= n and text[sp : sp + 2] == "//":
                sp2 = sp + 2
                while sp2 < n and text[sp2] in (" ", "\t"):
                    sp2 += 1
                sp = sp2
            if sp >= n:
                break
            nxt_end = _consume_param_value(text, sp, is_next=is_next)
            nxt_val = text[sp:nxt_end]
            if not nxt_val:
                break
            if "REDACTED]" in nxt_val or _is_secret_like_token(nxt_val):
                val_end = nxt_end
                continue
            break
    return val_end


def _redact_params_and_kv(text: str) -> str:
    has_eq = "=" in text
    has_pct = "%" in text
    if not has_eq and not has_pct and (":" not in text or text.count(":") == text.count("://")):
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    emit_cursor = 0
    line_start = 0
    prev_scan = 0
    while cursor < n:
        match = _KV_RE.search(text, cursor)
        if match is None:
            break
        key_raw = match.group("key_q")
        if key_raw is None:
            key_raw = match.group("key_u")
        key_norm = key_raw.lower().replace("-", "_")
        if key_norm not in _SECRET_KV_SET:
            cursor = match.end()
            continue
        start = match.start()
        nl = text.rfind("\n", prev_scan, start)
        if nl != -1:
            line_start = nl + 1
        prev_scan = start
        key_indent = _line_indent(text, line_start)
        sep = match.group("sep")
        sep_stripped = sep.strip(" \t")
        is_colon = sep_stripped == ":"
        val_start = match.end()

        if key_norm in ("next", "key", "authorization", "proxy_authorization") and is_colon:
            cursor = val_start
            continue
        if val_start >= n:
            break

        val_quote = _match_opening_quote(text, val_start)
        if val_quote:
            val_end = _consume_quoted_value(text, val_start, val_quote)
            close_len = len(val_quote) if text[val_end - len(val_quote) : val_end] == val_quote else 0
            out.append(text[emit_cursor:val_start])
            out.append(val_quote + "[REDACTED]" + (val_quote if close_len else ""))
            emit_cursor = val_end
            cursor = val_end
            continue

        if is_colon:
            eol = text.find("\n", val_start)
            line_end = n if eol == -1 else eol
            raw_val = text[val_start:line_end]
            if _YAML_BLOCK_HEADER_RE.match(raw_val) is not None:
                val_end = _consume_indented_continuation(text, line_end, key_indent) if line_end < n else line_end
                out.append(text[emit_cursor:val_start])
                out.append("[REDACTED]")
                emit_cursor = val_end
                cursor = val_end
                continue
            stop = val_start
            while stop < line_end and text[stop] not in _COLON_STOP_CHARS:
                stop += 1
            if not text[val_start:stop].strip(" \t"):
                cursor = stop
                continue
            out.append(text[emit_cursor:val_start])
            out.append("[REDACTED]")
            emit_cursor = stop
            cursor = stop
            continue

        is_next = key_norm == "next"
        val_end = _consume_param_value(text, val_start, is_next=is_next)
        if val_end == val_start:
            cursor = val_start
            continue
        first_tok = text[val_start:val_end]
        if (
            key_norm in ("authorization", "proxy_authorization")
            and first_tok.lower() in _KNOWN_AUTH_SCHEMES
            and val_end < n
            and text[val_end] in (" ", "\t")
        ):
            sp = val_end
            while sp < n and text[sp] in (" ", "\t"):
                sp += 1
            cred_end = _consume_param_value(text, sp, is_next=False)
            if cred_end > sp:
                cred_end = _extend_redacted_param_tail(text, sp, cred_end, is_next=False)
                out.append(text[emit_cursor:val_start])
                out.append(first_tok + " [REDACTED]")
                emit_cursor = cred_end
                cursor = cred_end
                continue
        val_end = _extend_redacted_param_tail(text, val_start, val_end, is_next=is_next)
        out.append(text[emit_cursor:val_start])
        out.append("[REDACTED]")
        emit_cursor = val_end
        cursor = val_end
    if not out:
        return text
    out.append(text[emit_cursor:])
    return "".join(out)


def _is_basic_auth_like(val: str) -> bool:
    if val.startswith("[REDACTED]") or val.startswith("[[REDACTED]]"):
        return True
    if len(val) < 4:
        return False
    if _BASIC_SYM_OR_DIGIT_RE.search(val) is not None:
        return True
    if val.islower() or val.isupper():
        return False
    if val[0].isupper() and val[1:].islower():
        return False
    return True


_AUTH_SCHEME_HINTS = ("bearer", "basic", "digest", "aws4-hmac-sha256", "ssws", "bot", "oauth", "token")
_TOKEN_HINTS = (
    ".",
    "xox",
    "xapp-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "glptt-",
    "gldt-",
    "glrt-",
    "gloas-",
    "AKIA",
    "ASIA",
    "AROA",
    "AIDA",
    "AGPA",
    "ANPA",
    "ANVA",
    "AIza",
    "1//",
    "GOCSPX-",
    "sk_",
    "pk_",
    "rk_",
    "whsec_",
    "sk-",
    "pypi-",
    "npm_",
    "hf_",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
)
_STANDALONE_CONT_RE = re.compile(r"[^\s\"',;]+")


def _redact_standalone_auth_schemes(text: str) -> str:
    if " " not in text and "\t" not in text:
        return text
    lower = text.lower()
    if not any(hint in lower for hint in _AUTH_SCHEME_HINTS):
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    emit_cursor = 0
    while cursor < n:
        match = _STANDALONE_AUTH_RE.search(text, cursor)
        if match is None:
            break
        scheme_kv = match.group("scheme_kv")
        if scheme_kv is not None:
            out.append(text[emit_cursor : match.start()])
            out.append("%s [REDACTED]" % scheme_kv)
            emit_cursor = match.end()
            cursor = match.end()
            continue
        scheme = match.group("scheme")
        val = match.group("val")
        low = scheme.lower()
        end_pos = match.end()
        if val == "//" and end_pos < n and text[end_pos] in (" ", "\t"):
            sp = end_pos
            while sp < n and text[sp] in (" ", "\t"):
                sp += 1
            nxt_m = _STANDALONE_CONT_RE.match(text, sp)
            if nxt_m is not None:
                nxt_val = text[sp : nxt_m.end()]
                if "REDACTED]" in nxt_val or _is_secret_like_token(nxt_val) or low == "bearer":
                    end_pos = nxt_m.end()
                    val = nxt_val
        if low == "basic" and not _is_basic_auth_like(val):
            cursor = match.end()
            continue
        if low == "oauth" and len(val) < 16 and "=" not in val and "REDACTED]" not in val:
            cursor = match.end()
            continue
        if low == "bot" and len(val) < 16 and "REDACTED]" not in val:
            cursor = match.end()
            continue
        if low == "token" and "REDACTED]" not in val and not _is_secret_like_token(val):
            cursor = match.end()
            continue
        if "REDACTED]" in val:
            while end_pos < n and text[end_pos] in (" ", "\t"):
                sp = end_pos
                while sp < n and text[sp] in (" ", "\t"):
                    sp += 1
                if sp + 2 <= n and text[sp : sp + 2] == "//":
                    sp2 = sp + 2
                    while sp2 < n and text[sp2] in (" ", "\t"):
                        sp2 += 1
                    sp = sp2
                nxt_m = _STANDALONE_CONT_RE.match(text, sp)
                if nxt_m is None:
                    break
                nxt_val = text[sp : nxt_m.end()]
                if "REDACTED]" in nxt_val or _is_secret_like_token(nxt_val):
                    end_pos = nxt_m.end()
                    continue
                break
        replacement = "%s [REDACTED]" % scheme
        if text[match.start() : end_pos] != replacement:
            out.append(text[emit_cursor : match.start()])
            out.append(replacement)
            emit_cursor = end_pos
        cursor = end_pos
    if not out:
        return text
    out.append(text[emit_cursor:])
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    if len(text) < 16:
        return text
    if "." in text:
        lower = text.lower()
        if "slack.com" in lower:
            text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group("prefix") + "[REDACTED]", text)
        if "discord" in lower:
            text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group("prefix") + "[REDACTED]", text)
    if not any(hint in text for hint in _TOKEN_HINTS):
        return text
    return _TOKEN_PREFIX_RE.sub("[REDACTED]", text)


def _collapse_redacted_markers(text: str) -> str:
    if "REDACTED" not in text:
        return text
    if "[[REDACTED]" in text or "[REDACTED]]" in text:
        text = _COLLAPSE_BRACKETS_RE.sub("[REDACTED]", text)
    if "[REDACTED]" in text:
        text = _COLLAPSE_GLUED_TAIL_RE.sub("[REDACTED]", text)
    if "[REDACTED][REDACTED]" in text:
        text = _COLLAPSE_ADJ_RE.sub("[REDACTED]", text)
    return text


def _sanitize_diagnostic(text: Any) -> str:
    raw = text if type(text) is str else str(text)
    if len(raw) > _MAX_DIAGNOSTIC_SCAN_CHARS:
        raw = raw[:_MAX_DIAGNOSTIC_SCAN_CHARS]
        truncated = True
    else:
        truncated = False
    cleaned = _strip_ansi_and_controls(raw)
    cleaned = _redact_pem_and_der(cleaned)
    cleaned = _redact_uri_userinfo(cleaned)
    cleaned = _redact_headers(cleaned)
    cleaned = _redact_bare_userinfo(cleaned)
    cleaned = _redact_cli_flags(cleaned)
    cleaned = _redact_params_and_kv(cleaned)
    cleaned = _redact_standalone_auth_schemes(cleaned)
    cleaned = _redact_token_prefixes(cleaned)
    cleaned = _collapse_redacted_markers(cleaned)
    if truncated:
        cleaned += "... [truncated]"
    return cleaned


def _format_error_msg(prefix: str, exc: BaseException) -> str:
    sanitized = _sanitize_diagnostic("%s%s" % (prefix, exc))
    if len(sanitized) > _MAX_ERROR_MSG_CHARS:
        return sanitized[:_MAX_ERROR_MSG_CHARS] + "... [truncated]"
    return sanitized


def _read_regular_file_utf8(path: str, label: str, *, max_bytes: int, dir_fd: Optional[int] = None) -> str:
    fd = os.open(path, _SAFE_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("%s is not a regular file" % label)
        if st.st_nlink != 1:
            raise ValueError("%s must not be a hardlinked file" % label)
        if st.st_size > max_bytes:
            raise ValueError("%s exceeds maximum size (%d bytes)" % (label, max_bytes))
        chunks: List[bytes] = []
        total = 0
        while True:
            to_read = min(65536, max_bytes - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("%s exceeds maximum size (%d bytes)" % (label, max_bytes))
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        text = b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not valid UTF-8" % label) from exc
    if "\x00" in text:
        raise ValueError("%s contains NUL byte" % label)
    return text


def _validate_pubkey_line(line: str, source_label: str) -> str:
    if len(line.encode("utf-8")) > _MAX_PUBKEY_LINE_BYTES:
        raise ValueError("%s contains a public key line exceeding maximum length" % source_label)
    if _has_forbidden_char(line):
        raise ValueError("%s contains forbidden control or Unicode characters" % source_label)
    if _HEREDOC_SENTINEL in line:
        raise ValueError("%s contains forbidden heredoc delimiter" % source_label)
    upper = line.upper()
    if "-----BEGIN" in upper or "PRIVATE KEY" in upper:
        raise ValueError("%s appears to contain private key material" % source_label)
    parts = [part for part in line.split(" ") if part]
    if len(parts) < 2:
        raise ValueError("%s contains an invalid SSH public key line" % source_label)
    if parts[0] not in _ALLOWED_PUBKEY_TYPES:
        raise ValueError("%s contains an unsupported SSH public key type" % source_label)
    if _BASE64_TOKEN_RE.fullmatch(parts[1]) is None:
        raise ValueError("%s contains an invalid SSH public key blob" % source_label)
    return line


def _parse_pubkey_text(text: str, source_label: str) -> List[str]:
    lines: List[str] = []
    for raw_line in text.split("\n"):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        if _has_forbidden_char(raw_line):
            raise ValueError("%s contains forbidden control or Unicode characters" % source_label)
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(_validate_pubkey_line(stripped, source_label))
        if len(lines) > _MAX_PUBKEY_COUNT:
            raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
    return lines


def _validate_inline_pubkeys(raw_keys: Any) -> List[str]:
    if type(raw_keys) not in (list, tuple):
        raise ValueError("public_keys must be a list of strings")
    if len(raw_keys) > _MAX_PUBKEY_COUNT:
        raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
    lines: List[str] = []
    for idx, item in enumerate(raw_keys):
        if type(item) is not str:
            raise ValueError("public_keys[%d] must be a string" % idx)
        if _has_forbidden_char(item):
            raise ValueError("public_keys[%d] contains forbidden control or Unicode characters" % idx)
        stripped = item.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(_validate_pubkey_line(stripped, "public_keys[%d]" % idx))
    return lines


def _read_keys_dir(keys_dir: str) -> List[str]:
    expanded = _validate_and_expand_path(keys_dir, "keys_dir")
    try:
        dir_fd = os.open(expanded, _SAFE_DIR_FLAGS)
    except FileNotFoundError:
        return []
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise ValueError("keys_dir is not a directory")
        # Prefer the fleet key alone and fail closed if it exists as a symlink or invalid file.
        try:
            fleet_text = _read_regular_file_utf8(
                FLEET_PUBKEY_NAME,
                os.path.join(expanded, FLEET_PUBKEY_NAME),
                max_bytes=_MAX_PUBKEY_FILE_BYTES,
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            pass
        else:
            return _parse_pubkey_text(fleet_text, os.path.join(expanded, FLEET_PUBKEY_NAME))

        entries = sorted(name for name in os.listdir(dir_fd) if not name.startswith(".") and name.endswith(".pub"))
        if len(entries) > _MAX_PUBKEY_FILES:
            raise ValueError("keys_dir contains too many *.pub files (max %d)" % _MAX_PUBKEY_FILES)
        lines: List[str] = []
        total_bytes = 0
        for name in entries:
            if name in (".", "..") or "/" in name or _has_forbidden_char(name):
                raise ValueError("keys_dir contains an invalid entry name")
            label = os.path.join(expanded, name)
            text = _read_regular_file_utf8(
                name,
                label,
                max_bytes=min(_MAX_PUBKEY_FILE_BYTES, _MAX_PUBKEY_TOTAL_BYTES - total_bytes),
                dir_fd=dir_fd,
            )
            total_bytes += len(text.encode("utf-8"))
            lines.extend(_parse_pubkey_text(text, label))
            if len(lines) > _MAX_PUBKEY_COUNT:
                raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
        return lines
    finally:
        os.close(dir_fd)


def _read_explicit_pubkey_files(paths: Sequence[Any]) -> List[str]:
    if len(paths) > _MAX_PUBKEY_FILES:
        raise ValueError("too many public_key_files (max %d)" % _MAX_PUBKEY_FILES)
    lines: List[str] = []
    total_bytes = 0
    for idx, raw_path in enumerate(paths):
        expanded = _validate_and_expand_path(raw_path, "public_key_files[%d]" % idx)
        text = _read_regular_file_utf8(
            expanded,
            expanded,
            max_bytes=min(_MAX_PUBKEY_FILE_BYTES, _MAX_PUBKEY_TOTAL_BYTES - total_bytes),
        )
        total_bytes += len(text.encode("utf-8"))
        lines.extend(_parse_pubkey_text(text, expanded))
        if len(lines) > _MAX_PUBKEY_COUNT:
            raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
    return lines


def _guarded_run_command(
    run_command: Callable[..., Any],
) -> Callable[..., Tuple[int, str, str]]:
    def _runner(cmd: Any, *args: Any, **kwargs: Any) -> Tuple[int, str, str]:
        if type(cmd) not in (list, tuple) or not cmd:
            raise ValueError("run_command requires a non-empty list or tuple argv")
        argv: List[str] = []
        for idx, part in enumerate(cmd):
            if type(part) is not str:
                raise ValueError("run_command argv[%d] must be a string" % idx)
            if "\x00" in part:
                raise ValueError("run_command argv[%d] contains NUL byte" % idx)
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in part):
                raise ValueError("run_command argv[%d] contains lone surrogate" % idx)
            argv.append(part)
        if kwargs.get("use_unsafe_shell"):
            raise ValueError("run_command must not enable use_unsafe_shell")
        if kwargs.get("expand_user_and_vars") is True:
            raise ValueError("run_command must not enable expand_user_and_vars")
        kwargs.setdefault("expand_user_and_vars", False)
        result = run_command(argv, *args, **kwargs)
        if type(result) not in (list, tuple) or len(result) != 3:
            raise RuntimeError("run_command returned unexpected result shape")
        rc, out, err = result
        if type(rc) is not int:
            raise RuntimeError("run_command returned non-integer return code")
        out_str = out.decode("utf-8", errors="replace") if type(out) is bytes else (out if type(out) is str else "")
        err_str = err.decode("utf-8", errors="replace") if type(err) is bytes else (err if type(err) is str else "")
        if rc != 0:
            if len(out_str) > _MAX_CMD_ERR_CHARS:
                out_str = out_str[:_MAX_CMD_ERR_CHARS]
            if len(err_str) > _MAX_CMD_ERR_CHARS:
                err_str = err_str[:_MAX_CMD_ERR_CHARS]
        return rc, out_str, err_str

    return _runner


def _validate_result(result: Any) -> Dict[str, Any]:
    if type(result) is not dict:
        raise RuntimeError("bootstrap_device returned invalid result type")
    expected_bools = ("changed", "keys_changed", "openssh_changed", "sshd_changed", "run_as_available")
    for key in expected_bools:
        if type(result.get(key)) is not bool:
            raise RuntimeError("bootstrap_device returned invalid %s field" % key)
    if type(result.get("public_key_count")) is not int:
        raise RuntimeError("bootstrap_device returned invalid public_key_count field")
    return result


def resolve_pubkey_lines(module: Any) -> List[str]:
    public_keys = module.params["public_keys"]
    if type(public_keys) not in (list, tuple):
        raise ValueError("public_keys must be a list of strings")
    if public_keys:
        return _validate_inline_pubkeys(public_keys)
    paths = module.params["public_key_files"]
    if type(paths) not in (list, tuple):
        raise ValueError("public_key_files must be a list of paths")
    if not paths:
        return _read_keys_dir(module.params["keys_dir"])
    return _read_explicit_pubkey_files(paths)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            keys_dir=dict(type="path", default="~/.ssh"),
            public_key_files=dict(type="list", elements="path", default=[]),
            public_keys=dict(type="list", elements="str", default=[], no_log=False),
            install_openssh=dict(type="bool", default=True),
            start_sshd=dict(type="bool", default=True),
            termux_package=dict(type="str", default="com.termux"),
            host=dict(type="str"),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        connect = _validate_bool(module.params["connect"], "connect")
        install_openssh = _validate_bool(module.params["install_openssh"], "install_openssh")
        start_sshd = _validate_bool(module.params["start_sshd"], "start_sshd")
        termux_package = _validate_package(module.params["termux_package"])
        host = _validate_host(module.params["host"])
    except ValueError as exc:
        module.fail_json(msg=_format_error_msg("invalid parameter: ", exc))

    try:
        lines = resolve_pubkey_lines(module)
    except (OSError, ValueError, UnicodeError) as exc:
        module.fail_json(msg=_format_error_msg("failed to read public keys: ", exc))

    if not lines:
        module.fail_json(msg="no public keys found — set public_keys, public_key_files, or add *.pub under keys_dir")

    try:
        result = _validate_result(
            bootstrap_device(
                _guarded_run_command(module.run_command),
                device,
                lines,
                connect=connect,
                install_openssh_pkg=install_openssh,
                start_sshd_service=start_sshd,
                check_mode=module.check_mode,
                termux_pkg=termux_package,
                host=host,
            )
        )
    except (OSError, RuntimeError, ValueError, UnicodeError) as exc:
        module.fail_json(msg=_format_error_msg("", exc))

    module.exit_json(**result)


if __name__ == "__main__":
    main()
