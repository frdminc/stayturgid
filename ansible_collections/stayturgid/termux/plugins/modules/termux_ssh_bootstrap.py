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
    r"(?<![A-Za-z0-9+/=])"
    r"(?:AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r"|MII[CEJ][A-Za-z0-9+/=]{24,}"
    r"|MHcCAQEEI[A-Za-z0-9+/=]{20,}"
    r"|MC4CAQAwBQYDK2VwBCIEI[A-Za-z0-9+/=]{20,})"
    r"(?![A-Za-z0-9+/=])"
)

_SECRET_HEADER_NAMES = (
    "proxy-authorization",
    "authorization",
    "set-cookie",
    "cookie",
    "x-goog-api-key",
    "x-goog-signature",
    "x-goog-credential",
    "x-goog-security-token",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
    "x-api-key",
    "api-key",
    "private-token",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-vault-token",
    "x-gitlab-token",
    "x-github-token",
    "x-secret",
    "x-token",
)

_AUTH_SCHEME_HEADERS = frozenset({"authorization", "proxy-authorization"})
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
    r"(?:(?P<q>\\?[\"'])(?P<name_q>[A-Za-z][A-Za-z0-9-]{2,31})(?P=q)"
    r"|(?<![A-Za-z0-9_-])(?P<name_u>[A-Za-z][A-Za-z0-9-]{2,31}))"
    r"[ \t]*:[ \t]*",
)

# Explicit non-backtracking alternation matching raw, backslash-escaped, and 1x/2x pct-encoded double slashes.
_URI_OPENER_RE = re.compile(r"(?://|\\/\\/|\\\\/\\\\/|%2[fF]%2[fF]|%252[fF]%252[fF])")
_PCT_DELIM_3 = frozenset({"%2f", "%3f", "%23", "%3b"})
_PCT_DELIM_5 = frozenset({"%252f", "%253f", "%2523", "%253b"})
_AUTH_STOP_CHARS = frozenset(" \t\n\r/\\?#;\"'><)]},")
_URI_PROTO_REL_PREV = frozenset(" \t\n\r\"'(<[{,=")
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
    "proxy-password",
    "proxy-pass",
    "proxy-user",
    "http-password",
    "client-secret",
    "access-token",
    "refresh-token",
    "id-token",
    "auth-token",
    "bearer-token",
    "session-token",
    "private-token",
    "api-key",
    "apikey",
    "auth-key",
    "signing-key",
    "secret-key",
    "passphrase",
    "password",
    "passwd",
    "secret",
    "token",
    "user",
)

_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--(?:" + "|".join(re.escape(f) for f in _CLI_SECRET_FLAGS) + r")|-[uU])"
    r"(?P<sep>=|[ \t]+)?",
    re.IGNORECASE,
)

_CRED_COMMANDS = frozenset({"curl", "wget", "aria2c", "http", "https", "smbclient", "ldapsearch"})
_CRED_CMD_IN_SEG_RE = re.compile(
    r"(?:^|[ \t/])(?:curl|wget|aria2c|http|https|smbclient|ldapsearch)(?:[ \t]+[^ \t\n;|&]+)*[ \t]+$",
    re.IGNORECASE,
)
_PYTHON_CMD_RE = re.compile(r"(?:^|[ \t\n/;|&])python(?:3(?:\.\d+)?)?[ \t]+$")
_DIGITS_RE = re.compile(r"^[0-9]+$")

_SECRET_KV_KEYS = (
    "authorization_code",
    "x_goog_security_token",
    "x_goog_credential",
    "x_goog_signature",
    "x_goog_api_key",
    "x_goog_sig",
    "x_amz_security_token",
    "x_amz_credential",
    "x_amz_signature",
    "x-goog-security-token",
    "x-goog-credential",
    "x-goog-signature",
    "x-goog-api-key",
    "x-goog-sig",
    "x-amz-security-token",
    "x-amz-credential",
    "x-amz-signature",
    "webhook_secret",
    "signing_secret",
    "session_secret",
    "client_secret",
    "private_token",
    "security_token",
    "session_token",
    "refresh_token",
    "access_token",
    "bearer_token",
    "github_token",
    "gitlab_token",
    "discord_token",
    "slack_token",
    "vault_token",
    "oauth_token",
    "csrf_token",
    "xsrf_token",
    "auth_token",
    "api_token",
    "bot_token",
    "jwt_secret",
    "hmac_secret",
    "api_secret",
    "auth_secret",
    "encryption_key",
    "private_key",
    "signing_key",
    "master_key",
    "secret_key",
    "access_key",
    "client_key",
    "auth_key",
    "api_key",
    "apikey",
    "id_token",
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
    "next",
)

_SECRET_KV_SET = frozenset(_SECRET_KV_KEYS)
_KV_RE = re.compile(
    r"(?:(?P<q>\\?[\"'])(?P<key_q>[A-Za-z][A-Za-z0-9_-]{2,31})(?P=q)"
    r"|(?<![A-Za-z0-9_-])(?P<key_u>[A-Za-z][A-Za-z0-9_-]{2,31}))"
    r"(?P<sep>[ \t]*:[ \t]*|[ \t]*=[ \t]*|%3[dD]|%253[dD])",
)

_NONBLANK_RE = re.compile(r"[^ \t\n]")
_TOKEN_RE = re.compile(r"[^ \t\n\r/\\'\"()\[\]{}<>,;?#=]+")
_PARAM_STOP_RE = re.compile(r"[ \t\n\r&;#?\"')\]}<>]|%(?:26|3[bBfF]|23|2526|253[bBfF]|2523)|\\[\"'nr]")
_NEXT_STOP_RE = re.compile(r"[ \t\n\r&;#\"')\]}<>]|%(?:26|3[bB]|23|2526|253[bB]|2523)|\\[\"'nr]")
_COLON_AT_SUB_RE = re.compile(r"(?:%253[aA]|%3[aA]|:|%2540|%40|@)")
_YAML_BLOCK_HEADER_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?=\n|$)")
_COLON_STOP_CHARS = frozenset("\n,}]")

_STANDALONE_AUTH_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:(?P<scheme_kv>Digest|AWS4-HMAC-SHA256)[ \t]+"
    r"(?P<val_kv>(?:[A-Za-z0-9_-]+=(?:\"[^\"\r\n]*\"|[^\s\"',;]+))"
    r"(?:,[ \t]*[A-Za-z0-9_-]+=(?:\"[^\"\r\n]*\"|[^\s\"',;]+))*)"
    r"|(?P<scheme>Bearer|Basic|SSWS|Bot|OAuth)[ \t]+(?P<val>[^\s\"',;]+))",
    re.IGNORECASE,
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|[MNO][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,45}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|xapp-[0-9]+-[A-Za-z0-9-]+-[0-9]+-[A-Za-z0-9]+"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|gl(?:pat|ptt|dt)-[A-Za-z0-9_-]{20,}"
    r"|(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|1//[0-9A-Za-z_-]{20,}"
    r"|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|sk-(?:proj-|ant-[A-Za-z0-9_-]+-)?[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|hvs\.[A-Za-z0-9_-]{20,}"
    r"|dop_v1_[0-9a-f]{40,})"
    r"(?![A-Za-z0-9_-])"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?P<prefix>(?:https?:(?://|\\/\\/))?hooks\.slack\.com(?:/|\\/)(?:services|workflows|triggers)(?:/|\\/))[A-Za-z0-9/_\\-]{8,}",
    re.IGNORECASE,
)
_COLLAPSE_BRACKETS_RE = re.compile(r"\[+REDACTED\]+")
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
    return _DER_OR_AGE_RE.sub("[REDACTED]", text)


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
    if ":" not in text:
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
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
        if name_lower not in _SECRET_HEADER_SET:
            out.append(text[cursor : match.end()])
            cursor = match.end()
            continue
        start = match.start()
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
                out.append(text[cursor:val_start])
                out.append(val_quote + replacement + (val_quote if close_len else ""))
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
            out.append(text[cursor:val_end])
            cursor = val_end
            continue
        replacement = _format_auth_header_value(raw_val) if name_lower in _AUTH_SCHEME_HEADERS else "[REDACTED]"
        out.append(text[cursor:name_start])
        out.append(name + ": " + replacement)
        cursor = val_end
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _extract_scheme_before_opener(text: str, opener_start: int) -> Tuple[bool, str]:
    """Return (is_authority_opener, lower_scheme_or_empty)."""
    if opener_start == 0:
        return True, ""
    lower_prev = text[max(0, opener_start - 5) : opener_start].lower()
    colon_len = 0
    if lower_prev.endswith(":"):
        colon_len = 1
    elif lower_prev.endswith("%3a"):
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
    prev_ch = text[opener_start - 1]
    if prev_ch in _URI_PROTO_REL_PREV:
        return True, ""
    lower_eq = text[max(0, opener_start - 5) : opener_start].lower()
    if lower_eq.endswith("%3d") or lower_eq.endswith("%253d"):
        return True, ""
    return False, ""


def _redact_uri_userinfo(text: str) -> str:
    if "//" not in text and "\\/" not in text and "%" not in text:
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    while cursor < n:
        match = _URI_OPENER_RE.search(text, cursor)
        if match is None:
            break
        is_opener, scheme = _extract_scheme_before_opener(text, match.start())
        auth_start = match.end()
        if not is_opener:
            out.append(text[cursor:auth_start])
            cursor = auth_start
            continue
        j = auth_start
        last_at_pos = -1
        last_at_len = 0
        has_colon = False
        while j < n:
            ch = text[j]
            if ch in _AUTH_STOP_CHARS:
                break
            if ch == "%":
                low5 = text[j : j + 5].lower()
                low3 = low5[:3]
                if low5 in _PCT_DELIM_5 or low3 in _PCT_DELIM_3:
                    break
                if low5 == "%2540":
                    last_at_pos = j
                    last_at_len = 5
                    j += 5
                    continue
                if low3 == "%40":
                    last_at_pos = j
                    last_at_len = 3
                    j += 3
                    continue
                if low5 == "%253a":
                    has_colon = True
                    j += 5
                    continue
                if low3 == "%3a":
                    has_colon = True
                    j += 3
                    continue
            elif ch == "@":
                last_at_pos = j
                last_at_len = 1
            elif ch == ":":
                has_colon = True
            j += 1
        if last_at_pos != -1:
            userinfo = text[auth_start:last_at_pos]
            if scheme in _SSH_SCHEMES and not has_colon and _SIMPLE_USER_RE.fullmatch(userinfo):
                out.append(text[cursor:j])
            else:
                out.append(text[cursor:auth_start])
                out.append("[REDACTED]")
                out.append(text[last_at_pos : last_at_pos + last_at_len])
                out.append(text[last_at_pos + last_at_len : j])
        else:
            out.append(text[cursor:j])
        cursor = j
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


_PCT_EQ_SPLIT_RE = re.compile(r"(%253[dD]|%3[dD])")


def _replace_bare_userinfo_segment(seg: str) -> str:
    if "%" not in seg:
        last_at_pos = seg.rfind("@")
        if last_at_pos <= 0 or last_at_pos + 1 >= len(seg):
            return seg
        first_colon_pos = seg.find(":", 0, last_at_pos)
        if first_colon_pos == -1 or first_colon_pos == 0:
            return seg
        prefix = seg[:first_colon_pos].lower()
        if (
            prefix in _SAFE_COLON_AT_PREFIXES
            and seg.find(":", first_colon_pos + 1, last_at_pos) == -1
            and first_colon_pos + 1 < last_at_pos
        ):
            return seg
        return "[REDACTED]" + seg[last_at_pos:]

    last_at_pos = -1
    last_at_len = 0
    first_colon_pos = -1
    first_colon_len = 0
    colon_count = 0
    for m in _COLON_AT_SUB_RE.finditer(seg):
        tok = m.group(0).lower()
        pos = m.start()
        if tok in ("@", "%40", "%2540"):
            last_at_pos = pos
            last_at_len = len(tok)
        else:
            if first_colon_pos == -1:
                first_colon_pos = pos
                first_colon_len = len(tok)
            if last_at_pos == -1 or pos < last_at_pos:
                colon_count += 1
    if last_at_pos == -1 or first_colon_pos == -1 or first_colon_pos >= last_at_pos:
        return seg
    if last_at_pos + last_at_len >= len(seg):
        return seg
    if first_colon_pos == 0:
        return seg
    prefix = seg[:first_colon_pos].lower()
    if prefix in _SAFE_COLON_AT_PREFIXES and colon_count == 1 and first_colon_pos + first_colon_len < last_at_pos:
        return seg
    return "[REDACTED]" + seg[last_at_pos:]


def _replace_bare_userinfo_token(match: re.Match[str]) -> str:
    tok = match.group(0)
    if "%" not in tok:
        if "@" not in tok or ":" not in tok:
            return tok
        return _replace_bare_userinfo_segment(tok)
    parts = _PCT_EQ_SPLIT_RE.split(tok)
    if len(parts) == 1:
        return _replace_bare_userinfo_segment(tok)
    return "".join(part if idx % 2 == 1 else _replace_bare_userinfo_segment(part) for idx, part in enumerate(parts))


def _redact_bare_userinfo(text: str) -> str:
    has_raw_at = "@" in text
    has_raw_colon = ":" in text
    if not (has_raw_at and has_raw_colon):
        if "%" not in text:
            return text
        lower_check = text.lower()
        has_at = has_raw_at or "%40" in lower_check or "%2540" in lower_check
        has_colon = has_raw_colon or "%3a" in lower_check or "%253a" in lower_check
        if not (has_at and has_colon):
            return text
    return _TOKEN_RE.sub(_replace_bare_userinfo_token, text)


def _prev_command_word(text: str, pos: int) -> str:
    chunk = text[max(0, pos - 48) : pos].rstrip(" \t")
    if not chunk:
        return ""
    last = chunk.rsplit(None, 1)[-1]
    return last.rsplit("/", 1)[-1].lower()


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    changed = False
    while cursor < n:
        match = _CLI_FLAG_RE.search(text, cursor)
        if match is None:
            break
        flag = match.group("flag").lower()
        sep = match.group("sep") or ""
        val_start = match.end()
        if val_start >= n:
            break
        if not sep and flag not in ("-u",):
            out.append(text[cursor:val_start])
            cursor = val_start
            continue
        val_quote = _match_opening_quote(text, val_start)
        if val_quote:
            val_end = _consume_quoted_value(text, val_start, val_quote)
            close_len = len(val_quote) if text[val_end - len(val_quote) : val_end] == val_quote else 0
            raw_val = text[val_start + len(val_quote) : val_end - close_len]
        else:
            j = val_start
            while j < n and text[j] not in (" ", "\t", "\n", '"', "'", ";", ")", "]", "}"):
                j += 1
            val_end = j
            close_len = 0
            raw_val = text[val_start:val_end]
        if not raw_val:
            out.append(text[cursor:val_end])
            cursor = val_end
            continue
        prev_window = text[max(0, match.start() - 64) : match.start()]
        prev_cmd = _prev_command_word(text, match.start())
        in_cred_cmd = prev_cmd in _CRED_COMMANDS or (_CRED_CMD_IN_SEG_RE.search(prev_window) is not None)
        should_redact = True
        if flag == "-u":
            is_upper = match.group("flag") == "-U"
            if is_upper:
                should_redact = (":" in raw_val) or in_cred_cmd or (raw_val == "[REDACTED]")
            elif _PYTHON_CMD_RE.search(prev_window):
                should_redact = False
            else:
                should_redact = (":" in raw_val) or in_cred_cmd
        elif flag == "--user":
            if _DIGITS_RE.fullmatch(raw_val) and not in_cred_cmd:
                should_redact = False
        if not should_redact:
            out.append(text[cursor:val_end])
            cursor = val_end
            continue
        out.append(text[cursor:val_start])
        if val_quote:
            out.append(val_quote + "[REDACTED]" + (val_quote if close_len else ""))
        else:
            out.append("[REDACTED]")
        cursor = val_end
        changed = True
    if not changed:
        return text
    out.append(text[cursor:])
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


def _redact_params_and_kv(text: str) -> str:
    if ":" not in text and "=" not in text and "%" not in text:
        return text
    out: List[str] = []
    n = len(text)
    cursor = 0
    line_start = 0
    prev_scan = 0
    changed = False
    while cursor < n:
        match = _KV_RE.search(text, cursor)
        if match is None:
            break
        key_raw = match.group("key_q")
        if key_raw is None:
            key_raw = match.group("key_u")
        key_lower = key_raw.lower()
        if key_lower not in _SECRET_KV_SET:
            out.append(text[cursor : match.end()])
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

        if key_lower == "next" and is_colon:
            out.append(text[cursor:val_start])
            cursor = val_start
            continue
        if val_start >= n:
            break

        val_quote = _match_opening_quote(text, val_start)
        if val_quote:
            val_end = _consume_quoted_value(text, val_start, val_quote)
            close_len = len(val_quote) if text[val_end - len(val_quote) : val_end] == val_quote else 0
            out.append(text[cursor:val_start])
            out.append(val_quote + "[REDACTED]" + (val_quote if close_len else ""))
            cursor = val_end
            changed = True
            continue

        if is_colon:
            eol = text.find("\n", val_start)
            line_end = n if eol == -1 else eol
            raw_val = text[val_start:line_end]
            if _YAML_BLOCK_HEADER_RE.match(raw_val) is not None:
                val_end = _consume_indented_continuation(text, line_end, key_indent) if line_end < n else line_end
                out.append(text[cursor:val_start])
                out.append("[REDACTED]")
                cursor = val_end
                changed = True
                continue
            stop = val_start
            while stop < line_end and text[stop] not in _COLON_STOP_CHARS:
                stop += 1
            if not text[val_start:stop].strip(" \t"):
                out.append(text[cursor:stop])
                cursor = stop
                continue
            out.append(text[cursor:val_start])
            out.append("[REDACTED]")
            cursor = stop
            changed = True
            continue

        val_end = _consume_param_value(text, val_start, is_next=(key_lower == "next"))
        if val_end == val_start:
            out.append(text[cursor:val_start])
            cursor = val_start
            continue
        out.append(text[cursor:val_start])
        out.append("[REDACTED]")
        cursor = val_end
        changed = True
    if not changed:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _is_basic_auth_like(val: str) -> bool:
    if val.startswith("[REDACTED]"):
        return True
    has_lower = False
    has_upper = False
    for ch in val:
        if ch in "=:+/" or ("0" <= ch <= "9"):
            return True
        if "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            has_upper = True
    return len(val) >= 4 and has_lower and has_upper


_AUTH_SCHEME_HINTS = ("bearer", "basic", "digest", "aws4-hmac-sha256", "ssws", "bot", "oauth")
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
    "sk-",
    "pypi-",
    "npm_",
    "hf_",
    "dop_v1_",
)


def _replace_standalone_auth(match: re.Match[str]) -> str:
    scheme_kv = match.group("scheme_kv")
    if scheme_kv is not None:
        return "%s [REDACTED]" % scheme_kv
    scheme = match.group("scheme")
    val = match.group("val")
    low = scheme.lower()
    if low == "basic" and not _is_basic_auth_like(val):
        return match.group(0)
    if low == "oauth" and len(val) < 16 and "=" not in val and not val.startswith("[REDACTED]"):
        return match.group(0)
    if low == "bot" and len(val) < 16 and not val.startswith("[REDACTED]"):
        return match.group(0)
    return "%s [REDACTED]" % scheme


def _redact_standalone_auth_schemes(text: str) -> str:
    if " " not in text and "\t" not in text:
        return text
    lower = text.lower()
    if not any(hint in lower for hint in _AUTH_SCHEME_HINTS):
        return text
    return _STANDALONE_AUTH_RE.sub(_replace_standalone_auth, text)


def _redact_token_prefixes(text: str) -> str:
    if len(text) < 16:
        return text
    if "slack.com" in text.lower():
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group("prefix") + "[REDACTED]", text)
    if not any(hint in text for hint in _TOKEN_HINTS):
        return text
    return _TOKEN_PREFIX_RE.sub("[REDACTED]", text)


def _collapse_redacted_markers(text: str) -> str:
    if "REDACTED" not in text:
        return text
    text = _COLLAPSE_BRACKETS_RE.sub("[REDACTED]", text)
    return _COLLAPSE_ADJ_RE.sub("[REDACTED]", text)


def _sanitize_diagnostic(text: Any) -> str:
    raw = text if type(text) is str else str(text)
    if len(raw) > _MAX_DIAGNOSTIC_SCAN_CHARS:
        raw = raw[:_MAX_DIAGNOSTIC_SCAN_CHARS]
        truncated = True
    else:
        truncated = False
    cleaned = _strip_ansi_and_controls(raw)
    cleaned = _redact_pem_and_der(cleaned)
    cleaned = _redact_headers(cleaned)
    cleaned = _redact_uri_userinfo(cleaned)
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
