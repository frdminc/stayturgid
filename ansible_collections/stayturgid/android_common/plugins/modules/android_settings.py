#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_settings
short_description: Idempotent Android settings put via adb
description:
  - Ensures C(settings put) values in the C(secure), C(global), or C(system) namespaces.
  - Optionally skips all changes when a required package is not installed.
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  settings:
    description: Settings to ensure.
    type: list
    elements: dict
    required: true
    suboptions:
      namespace:
        type: str
        required: true
        choices: [secure, global, system]
      key:
        type: str
        required: true
      value:
        type: str
        required: true
  require_package:
    description: When set, skip all changes if this package is not installed.
    type: str
  lockdown_management_host:
    description:
      - Address the control node manages this device through (normally C(ansible_host)).
      - Used by the always-on VPN lockdown interlock, see I(notes).
    type: str
  lockdown_management_port:
    description: TCP port on I(lockdown_management_host) the interlock must reach (Termux sshd by default).
    type: int
    default: 8022
notes:
  - "Lockdown interlock (stayturgid#289): a request for C(secure/always_on_vpn_lockdown=1)
    is honoured only when (1) a tunN/tailscale interface on the device holds an IPv4 in
    100.64.0.0/10, so Tailscale is logged in and connected, (2) I(device) is a USB serial
    or that same tailnet address, so lockdown cannot cut the adb path used to write and
    revert the setting (an mDNS wireless-debugging id such as
    C(adb-SERIAL-xxxx._adb-tls-connect._tcp) is a LAN path, not USB, and is refused),
    (3) I(lockdown_management_host) is that same tailnet address, so Ansible already
    reaches the device over the VPN, and (4) a TCP connect from the
    control node to that host and I(lockdown_management_port) succeeds. Otherwise lockdown
    is written as C(0), a warning names the failed check, and C(lockdown_interlock.blocked)
    is true. Blocking traffic outside a VPN that is not up would sever ADB-over-TCP and
    Termux SSH, and recovery is physical."
  - "After lockdown C(1) is actually written (not in check mode), the module probes twice,
    about 2 s and 6 s after the write: each time it re-reads the device's tailnet address
    over adb and re-probes the management path. Both rounds must pass. If any check fails
    it writes lockdown C(0) back, warns, and reports
    C(lockdown_interlock.stage=post_write). If that revert itself fails the module fails
    the task with recovery instructions, because the device may now be unreachable."
"""

EXAMPLES = r"""
- name: Tailscale always-on VPN
  stayturgid.android_common.android_settings:
    device: "{{ adb_target }}"
    require_package: com.tailscale.ipn
    settings:
      - namespace: secure
        key: always_on_vpn_app
        value: com.tailscale.ipn
      - namespace: secure
        key: always_on_vpn_lockdown
        value: "1"
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: Whether any setting was updated.
  type: bool
skipped:
  description: True when C(require_package) is missing from the device.
  type: bool
results:
  description: Per-setting outcomes.
  type: list
lockdown_interlock:
  description:
    - Present when lockdown=1 was requested. C(blocked), C(reason), C(device_tailnet_ip) and
      C(stage) (C(precheck) when the request was refused before any write, C(verified) when it
      was honoured, C(post_write) when it was written and then reverted).
  type: dict
"""

import ipaddress
import math
import os
import re
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import time
import unicodedata
from typing import Any, Callable, Mapping

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    normalize_adb_output,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
    resolve_timeout_bin,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

LOCKDOWN_NAMESPACE = "secure"
LOCKDOWN_KEY = "always_on_vpn_lockdown"
MANAGEMENT_CONNECT_TIMEOUT = 5
# Android applies the lockdown firewall rules shortly after the setting lands;
# probe at each of these offsets (seconds after the write) so a pass is not just
# the old rules still in place. Every round must pass.
LOCKDOWN_PROBE_AT_SECONDS = (2, 6)
# A wireless-debugging id from mDNS discovery (Android 11+), e.g.
# "adb-SERIAL-JIE0Dg (2)._adb-tls-connect._tcp". It has no colon but is a LAN path.
MDNS_ADB_MARKERS = ("._adb-tls-connect", "._adb-tls-pairing", "._tcp")

VALID_NAMESPACES = ("secure", "global", "system")
TAILNET_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

MAX_TIMEOUT_SECONDS = 300.0
MAX_CAPTURE_BYTES = 1024 * 1024
MAX_DEVICE_LEN = 256
MAX_KEY_LEN = 256
MAX_VALUE_LEN = 4096
MAX_PACKAGE_LEN = 255
MAX_HOST_LEN = 255
MAX_DIAGNOSTIC_LEN = 4096
_KILL_GRACE_SECONDS = 0.2
_REAP_WAIT_SECONDS = 1.0
_DEFAULT_SAFE_PATH = "/usr/bin:/bin"
_REDACTED = "[REDACTED]"

_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "ANDROID_ADB_SERVER_PORT",
    "ANDROID_ADB_SERVER_ADDRESS",
    "ADB_SERVER_SOCKET",
    "ADB_VENDOR_KEYS",
    "ANDROID_SDK_HOME",
    "ANDROID_USER_HOME",
)

_USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_MDNS_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._() -]{0,255}\Z")
_SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,255}\Z")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
_HOSTNAME_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?\Z"
)
_PORT_DIGITS_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
_CANONICAL_IPV4_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\Z")

_ANSI_TRIGGER_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_INPUT_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_BAD_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_URI_AUTH_INTEREST_RE = re.compile(r"[ \t\n\r'\"`<>)}\\\,;/?#@:%]")
_ENC_KEY_PREFIXES = (
    ("2523", True),
    ("253f", True),
    ("2526", True),
    ("253b", True),
    ("253d", False),
    ("252f", False),
    ("253a", False),
    ("23", True),
    ("3f", True),
    ("26", True),
    ("3b", True),
    ("3d", False),
    ("2f", False),
    ("3a", False),
    ("20", False),
    ("0a", False),
    ("0d", False),
    ("09", False),
    ("22", False),
    ("27", False),
)

_ORIG_ANSIBLE_RUN_COMMAND = AnsibleModule.run_command


def _join(*parts: str) -> str:
    return "".join(parts)


_PEM_LABEL_RE = re.compile(r"^[A-Z0-9][A-Z0-9 -]{0,63}$")
_PEM_KEYWORDS = (
    _join("PRI", "VATE"),
    _join("PUB", "LIC"),
    _join("K", "EY"),
    _join("CERTI", "FICATE"),
    _join("CE", "RT"),
    _join("PG", "P"),
    _join("OPEN", "SSH"),
    _join("ENCR", "YPTED"),
    "DSA",
    "EC",
    "RSA",
    "REQUEST",
    "CSR",
    "SSH",
    _join("SEC", "RET"),
    "X509",
    "PKCS",
    "CRL",
    "TRUSTED",
)

_SENSITIVE_HEADER_NAMES = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-secret-key",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
    "x-goog-api-key",
    "api-key",
    "apikey",
    "private-token",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
)

_SENSITIVE_HEADER_START_RE = re.compile(
    r"(?<![A-Za-z0-9_\"'\\-])(" + "|".join(re.escape(name) for name in _SENSITIVE_HEADER_NAMES) + r")[ \t]*:[ \t]*",
    re.IGNORECASE,
)

_ANY_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}[ \t]*:")
_HEADER_SCHEMES = frozenset(
    (
        "bearer",
        "basic",
        "digest",
        "hawk",
        "token",
        "oauth",
        "apikey",
        "api-key",
        "negotiate",
        "ntlm",
        "aws4-hmac-sha256",
        "signature",
    )
)

_CLI_FLAG_NAMES = (
    "token",
    "access[-_]token",
    "auth[-_]token",
    "refresh[-_]token",
    "id[-_]token",
    "api[-_]?key",
    "password",
    "passwd",
    "pass",
    "secret",
    "client[-_]secret",
    "private[-_]key",
    "bearer",
    "session",
    "cookie",
    "authorization",
)
_CLI_FLAG_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[{'\",;]))(--(?:" + "|".join(_CLI_FLAG_NAMES) + r"))(?:([=])|([ \t]+))",
    re.IGNORECASE,
)
_CLI_USER_FLAG_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[{'\",;]))(?:(--(?:proxy[-_])?user|-u)(?:(=)|([ \t]+))|(-u)(?=[^-\s]))",
    re.IGNORECASE,
)

_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(bearer|oauth|digest|hawk|basic)(?=[ \t\r\n])",
    re.IGNORECASE,
)
_BASIC_NON_SECRET_WORDS = frozenset(
    ("auth", "authentication", "check", "mode", "error", "path", "info", "help", "usage", "test", "basic", "setup")
)

_ALWAYS_SENSITIVE_KEYS = frozenset(
    (
        "token",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "auth_token",
        "auth-token",
        "api_key",
        "api-key",
        "apikey",
        "x-api-key",
        "x_api_key",
        "x-auth-token",
        "x_auth_token",
        "x-access-token",
        "x-secret-key",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
        "x-goog-api-key",
        "x-goog-signature",
        "x-goog-credential",
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "client-secret",
        "private_key",
        "private-key",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "sid",
        "sig",
        "signature",
        "credential",
        "credentials",
        "bearer",
        "cookie",
        "set-cookie",
        "jwt",
        "oauth_token",
        "oauth_signature",
        "authorization",
        "proxy-authorization",
        "private-token",
        "auth",
        "pass",
        "otp",
        "auth_code",
        "auth-code",
        "hmac",
    )
)
_COLON_UNQUOTED_SENSITIVE_KEYS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-secret-key",
        "x-amz-security-token",
        "x-goog-api-key",
        "api-key",
        "apikey",
        "api_key",
        "private-token",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "client-secret",
        "token",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "auth_token",
        "auth-token",
        "private_key",
        "private-key",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "x-signature",
        "x-hub-signature",
        "x-hub-signature-256",
    )
)
_QUERY_ONLY_KEYS = frozenset(("key", "code"))
_REDIRECT_KEYS = frozenset(("next", "return", "return_to", "redirect", "redirect_uri", "redirect_url", "callback"))
_EXCLUDED_BARE_SCHEMES = frozenset(("mailto", "urn", "sip", "sips", "tel", "data", "cid", "mid"))

_HDR_ROOT_TRIGGERS = ("auth", "cookie", "key", "token", "secret", "sig")
_KV_ROOT_TRIGGERS = (
    "token",
    "key",
    "pass",
    "pwd",
    "secret",
    "sess",
    "sid",
    "sig",
    "cred",
    "bearer",
    "cookie",
    "jwt",
    "auth",
    "code",
    "next",
    "return",
    "redirect",
    "callback",
    "otp",
    "hmac",
)

_ALL_KV_KEYS_SORTED = tuple(sorted(_ALWAYS_SENSITIVE_KEYS | _QUERY_ONLY_KEYS | _REDIRECT_KEYS, key=len, reverse=True))
_KV_CANDIDATE_RE = re.compile(
    r"(" + "|".join(re.escape(k) for k in _ALL_KV_KEYS_SORTED) + r")(?:\\\"|[\"'])?[ \t]*(%253[dD]|%3[dD]|[=:])",
    re.IGNORECASE,
)
_URI_DELIM_STOP = frozenset((" ", "\t", "\n", "\r", "'", '"', "`", "<", ">", ")", "}", "\\", ",", ";"))
_VALUE_STOP_CHARS = frozenset((" ", "\t", "\n", "\r", "&", ";", "#", "'", '"', "`", ")", "}", ",", "<", ">"))

_SLACK_HOOK_NEEDLE = _join("hooks", ".slack", ".com/services/")
_PREFIX_TOKEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        _SLACK_HOOK_NEEDLE,
        re.compile(r"https?://" + _join("hooks", r"\.slack", r"\.com/services/") + r"[A-Za-z0-9/_-]{8,}"),
    ),
    (_join("xai", "-"), re.compile(r"(?<![A-Za-z0-9_])" + _join("xai", "-") + r"[A-Za-z0-9_-]{8,}")),
    (_join("glp", "at-"), re.compile(r"(?<![A-Za-z0-9_])" + _join("glp", "at-") + r"[A-Za-z0-9_-]{8,}")),
    (_join("ya", "29."), re.compile(r"(?<![A-Za-z0-9_])" + _join("ya", r"29\.") + r"[A-Za-z0-9._-]{8,}")),
    (_join("hf", "_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("hf", "_") + r"[A-Za-z0-9]{8,}")),
    (_join("np", "m_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("np", "m_") + r"[A-Za-z0-9]{8,}")),
    (_join("sk_", "live_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("sk_", "live_") + r"[A-Za-z0-9]{8,}")),
    (_join("sk_", "test_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("sk_", "test_") + r"[A-Za-z0-9]{8,}")),
    (_join("rk_", "live_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("rk_", "live_") + r"[A-Za-z0-9]{8,}")),
    (_join("rk_", "test_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("rk_", "test_") + r"[A-Za-z0-9]{8,}")),
    (_join("sk-", "proj-"), re.compile(r"(?<![A-Za-z0-9_])" + _join("sk-", "proj-") + r"[A-Za-z0-9_-]{8,}")),
    (_join("sk-", "ant-"), re.compile(r"(?<![A-Za-z0-9_])" + _join("sk-", "ant-") + r"[A-Za-z0-9_-]{8,}")),
    (_join("s", "k-"), re.compile(r"(?<![A-Za-z0-9_])" + _join("s", "k-") + r"[A-Za-z0-9_-]{16,}")),
    (_join("gh", "p_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("gh", "p_") + r"[A-Za-z0-9]{10,}")),
    (_join("gh", "o_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("gh", "o_") + r"[A-Za-z0-9]{10,}")),
    (_join("gh", "u_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("gh", "u_") + r"[A-Za-z0-9]{10,}")),
    (_join("gh", "s_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("gh", "s_") + r"[A-Za-z0-9]{10,}")),
    (_join("gh", "r_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("gh", "r_") + r"[A-Za-z0-9]{10,}")),
    (_join("git", "hub_pat_"), re.compile(r"(?<![A-Za-z0-9_])" + _join("git", "hub_pat_") + r"[A-Za-z0-9_]{10,}")),
    (_join("xo", "x"), re.compile(r"(?<![A-Za-z0-9_])" + _join("xo", "x[baprs]-") + r"[A-Za-z0-9-]{8,}")),
    (_join("AK", "IA"), re.compile(r"(?<![A-Za-z0-9_])" + _join("AK", "IA") + r"[0-9A-Z]{16}(?![A-Za-z0-9_])")),
    (_join("AS", "IA"), re.compile(r"(?<![A-Za-z0-9_])" + _join("AS", "IA") + r"[0-9A-Z]{16}(?![A-Za-z0-9_])")),
    (_join("AI", "za"), re.compile(r"(?<![A-Za-z0-9_])" + _join("AI", "za") + r"[0-9A-Za-z_-]{16,}")),
    (
        _join("ey", "J"),
        re.compile(
            r"(?<![A-Za-z0-9_-])"
            + _join("ey", "J")
            + r"[A-Za-z0-9_-]{8,}\."
            + _join("ey", "J")
            + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
        ),
    ),
)
_DISCORD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{20,32}\.[A-Za-z0-9_-]{5,10}\.[A-Za-z0-9_-]{25,120}(?![A-Za-z0-9_-])"
)


def _is_exact_str(value: object) -> bool:
    return type(value) is str


def _as_exact_timeout(value: object) -> float | None:
    if type(value) is int:
        fval = float(value)
    elif type(value) is float:
        fval = value
    else:
        return None
    if not math.isfinite(fval) or fval <= 0.0 or fval > MAX_TIMEOUT_SECONDS:
        return None
    return fval


def _has_disallowed_chars(text: str) -> bool:
    if _ANSI_TRIGGER_RE.search(text):
        return True
    if _INPUT_CONTROL_RE.search(text):
        return True
    if _NON_ASCII_RE.search(text):
        for ch in text:
            if ord(ch) > 0x7F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
                return True
    return False


def _validate_exact_str(value: object, label: str, max_len: int, allow_empty: bool = False) -> str:
    if not _is_exact_str(value):
        raise ValueError("%s must be a plain str" % label)
    text = value
    if not isinstance(text, str):
        raise ValueError("%s must be a plain str" % label)
    if not allow_empty and not text:
        raise ValueError("%s must not be empty" % label)
    if len(text) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (label, max_len))
    if _has_disallowed_chars(text):
        raise ValueError("%s contains disallowed control or invisible characters" % label)
    return text


def _validate_home(home: object) -> str:
    text = _validate_exact_str(home, "HOME", MAX_VALUE_LEN)
    if not os.path.isabs(text):
        raise ValueError("HOME must be an absolute path")
    if ".." in text.split("/") or (os.sep != "/" and ".." in text.split(os.sep)):
        raise ValueError("HOME must not contain '..' path segments")
    return text


def _validate_port(port: object) -> int:
    if type(port) is not int:
        raise ValueError("port must be an exact int")
    if port < 1 or port > 65535:
        raise ValueError("port must be between 1 and 65535")
    return port


def _validate_timeout(timeout: object) -> float:
    fval = _as_exact_timeout(timeout)
    if fval is None:
        raise ValueError("timeout must be a finite exact int or float in (0, %s]" % MAX_TIMEOUT_SECONDS)
    return fval


def _is_canonical_ipv4(addr: object) -> bool:
    if type(addr) is not str or not _CANONICAL_IPV4_RE.match(addr):
        return False
    try:
        ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    return True


def _is_tailnet_ipv4(addr: object) -> bool:
    if not _is_canonical_ipv4(addr):
        return False
    if type(addr) is not str:
        return False
    try:
        return ipaddress.IPv4Address(addr) in TAILNET_NETWORK
    except ValueError:
        return False


def _is_valid_ipv6(addr: str) -> bool:
    if not addr or _has_disallowed_chars(addr):
        return False
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return False
    return True


def _is_valid_host(host: object) -> bool:
    if type(host) is not str or not host or len(host) > MAX_HOST_LEN:
        return False
    if host.startswith("-") or _has_disallowed_chars(host):
        return False
    if _is_canonical_ipv4(host):
        return True
    if _is_valid_ipv6(host):
        return True
    if not _HOSTNAME_RE.match(host):
        return False
    last_label = host.rstrip(".").rpartition(".")[2]
    return not last_label.isdigit()


def _is_mdns_device(device: str) -> bool:
    if not any(marker in device for marker in MDNS_ADB_MARKERS):
        return False
    if device.strip() != device:
        return False
    return bool(_MDNS_DEVICE_RE.match(device))


def _split_host_port(device: str) -> tuple[str, int] | None:
    if device.startswith("["):
        close_idx = device.find("]")
        if close_idx == -1 or close_idx + 2 > len(device) or device[close_idx + 1] != ":":
            return None
        host = device[1:close_idx]
        port_str = device[close_idx + 2 :]
        if not _PORT_DIGITS_RE.match(port_str) or not _is_valid_ipv6(host):
            return None
        port = int(port_str)
        return (host, port) if 1 <= port <= 65535 else None
    if device.count(":") != 1:
        return None
    host, _sep, port_str = device.partition(":")
    if not _PORT_DIGITS_RE.match(port_str) or not _is_valid_host(host):
        return None
    port = int(port_str)
    return (host, port) if 1 <= port <= 65535 else None


def _validate_device(device: object) -> str:
    text = _validate_exact_str(device, "device", MAX_DEVICE_LEN)
    if text.startswith("-"):
        raise ValueError("device must not start with '-'")
    if _is_mdns_device(text):
        return text
    if ":" in text:
        if _split_host_port(text) is None:
            raise ValueError("device host:port target is invalid")
        return text
    if not _USB_SERIAL_RE.match(text):
        raise ValueError("device serial contains invalid characters")
    return text


def _validate_namespace(namespace: object) -> str:
    text = _validate_exact_str(namespace, "namespace", 16)
    if text not in VALID_NAMESPACES:
        raise ValueError("namespace must be one of %s" % ", ".join(VALID_NAMESPACES))
    return text


def _validate_key(key: object) -> str:
    text = _validate_exact_str(key, "key", MAX_KEY_LEN)
    if text.startswith("-") or not _SETTING_KEY_RE.match(text):
        raise ValueError("setting key is invalid")
    return text


def _validate_value(value: object) -> str:
    return _validate_exact_str(value, "value", MAX_VALUE_LEN, allow_empty=True)


def _validate_package(package: object) -> str:
    text = _validate_exact_str(package, "require_package", MAX_PACKAGE_LEN)
    if text.startswith("-") or not _PACKAGE_RE.match(text):
        raise ValueError("require_package is invalid")
    return text


def _validate_management_host(host: object) -> str | None:
    if host is None:
        return None
    text = _validate_exact_str(host, "lockdown_management_host", MAX_HOST_LEN, allow_empty=True)
    if text == "":
        return ""
    if not _is_valid_host(text):
        raise ValueError("lockdown_management_host is invalid")
    return text


# --- Day-1 O(N) diagnostic sanitizer ----------------------------------------


def _strip_ansi(text: str) -> str:
    if not _ANSI_TRIGGER_RE.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                i = j + 1 if j < n and 0x40 <= ord(text[j]) <= 0x7E else j
                continue
            if nxt in ("]", "P", "X", "^", "_"):
                j = i + 2
                while j < n:
                    c = text[j]
                    if c == "\x07" or c == "\x9c":
                        j += 1
                        break
                    if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
            if 0x20 <= ord(nxt) <= 0x2F:
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                i = j + 1 if j < n else j
                continue
            i += 2
            continue
        if ch == "\x9b":
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            i = j + 1 if j < n and 0x40 <= ord(text[j]) <= 0x7E else j
            continue
        if ch in ("\x90", "\x98", "\x9d", "\x9e", "\x9f"):
            j = i + 1
            while j < n:
                c = text[j]
                if c == "\x07" or c == "\x9c":
                    j += 1
                    break
                if c == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_bad_controls(text: str) -> str:
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    if _BAD_CONTROL_RE.search(cleaned):
        cleaned = _BAD_CONTROL_RE.sub("", cleaned)
    if _NON_ASCII_RE.search(cleaned):
        out: list[str] = []
        for ch in cleaned:
            if ord(ch) > 0x7F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
                continue
            out.append(ch)
        cleaned = "".join(out)
    return cleaned


def _redact_pem(text: str) -> str:
    marker = "-----BEGIN "
    if marker not in text:
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    while pos < n:
        start = text.find(marker, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        hdr_close = text.find("-----", start + len(marker), min(n, start + 100))
        if hdr_close == -1:
            out.append(text[start : start + len(marker)])
            pos = start + len(marker)
            continue
        label = text[start + len(marker) : hdr_close]
        if not _PEM_LABEL_RE.match(label) or not any(kw in label for kw in _PEM_KEYWORDS):
            out.append(text[start : start + len(marker)])
            pos = start + len(marker)
            continue
        hdr_end = hdr_close + 5
        end_pos = text.find("-----END ", hdr_end)
        if end_pos == -1:
            out.append(_REDACTED)
            break
        end_close = text.find("-----", end_pos + 9, min(n, end_pos + 100))
        if end_close == -1:
            out.append(_REDACTED)
            break
        out.append(_REDACTED)
        pos = end_close + 5
    return "".join(out)


def _header_value_needs_next_line(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    lower = stripped.lower()
    if lower in _HEADER_SCHEMES:
        return True
    if stripped.endswith("\\"):
        return True
    return False


def _find_sensitive_header_match(line: str) -> tuple[str, str] | None:
    pos = 0
    n = len(line)
    while pos < n:
        m = _SENSITIVE_HEADER_START_RE.search(line, pos)
        if not m:
            return None
        start = m.start()
        prefix_idx = start - 1
        while prefix_idx >= 0 and line[prefix_idx] in (" ", "\t"):
            prefix_idx -= 1
        if prefix_idx < 0 or line[prefix_idx] in (";", "|", ":"):
            return line[: m.end()], line[m.end() :]
        pos = m.end()
    return None


def _redact_headers(text: str) -> str:
    if ":" not in text:
        return text
    low = text.lower()
    if not any(tok in low for tok in _HDR_ROOT_TRIGGERS):
        return text
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        found = _find_sensitive_header_match(line)
        if found is None:
            out.append(line)
            i += 1
            continue
        prefix, rest = found
        out.append(prefix + _REDACTED)
        needs_next = _header_value_needs_next_line(rest)
        i += 1
        while i < total and lines[i] and lines[i][0] in (" ", "\t"):
            i += 1
        if needs_next:
            k = i
            while k < total and not lines[k].strip():
                k += 1
            if k < total and not _ANY_HEADER_NAME_RE.match(lines[k]):
                i = k + 1
                while i < total and lines[i] and lines[i][0] in (" ", "\t"):
                    i += 1
            elif k > i:
                i = k
    return "\n".join(out)


def _match_ci(text: str, pos: int, token: str) -> bool:
    end = pos + len(token)
    if end > len(text):
        return False
    return text[pos:end].lower() == token


def _is_uri_prefix_ok(text: str, pos: int) -> bool:
    if pos == 0:
        return True
    prev = text[pos - 1]
    if prev in (" ", "\t", "\n", "\r", "'", '"', "`", "(", "[", "]", "{", "<", ",", ";", "="):
        return True
    if pos >= 3 and text[pos - 3 : pos].lower() == "%3d":
        return True
    if pos >= 5 and text[pos - 5 : pos].lower() == "%253d":
        return True
    return False


def _is_redacted_at(text: str, pos: int) -> bool:
    return pos + 10 <= len(text) and text[pos : pos + 10].lower() == "[redacted]"


def _skip_hws_or_enc(text: str, pos: int, enc_level: int) -> int:
    n = len(text)
    j = pos
    while j < n:
        ch = text[j]
        if ch in (" ", "\t"):
            j += 1
            continue
        if ch == "%":
            if _match_ci(text, j, "%20") or _match_ci(text, j, "%09"):
                j += 3
                continue
            if enc_level == 2 and (_match_ci(text, j, "%2520") or _match_ci(text, j, "%2509")):
                j += 5
                continue
        break
    return j


def _match_uri_opener(text: str, pos: int) -> tuple[int, int, bool] | None:
    """Return (opener_len, enc_level, is_scheme_uri) or None."""
    ch = text[pos]
    if ch == ":":
        if text.startswith("://", pos):
            return 3, 0, True
        if text.startswith(":\\/\\/", pos):
            return 5, 0, True
        if text.startswith(":\\\\/\\\\/", pos):
            return 7, 0, True
        return None
    if ch == "/":
        if text.startswith("//", pos) and (pos == 0 or text[pos - 1] != ":"):
            if _is_uri_prefix_ok(text, pos) or _is_redacted_at(text, _skip_hws_or_enc(text, pos + 2, 0)):
                return 2, 0, False
        return None
    if ch == "\\":
        if text.startswith("\\/\\/", pos) and (pos == 0 or text[pos - 1] != ":"):
            if _is_uri_prefix_ok(text, pos) or _is_redacted_at(text, _skip_hws_or_enc(text, pos + 4, 0)):
                return 4, 0, False
        if text.startswith("\\\\/\\\\/", pos) and (pos == 0 or text[pos - 1] != ":"):
            if _is_uri_prefix_ok(text, pos) or _is_redacted_at(text, _skip_hws_or_enc(text, pos + 6, 0)):
                return 6, 0, False
        return None
    if ch == "%":
        if _match_ci(text, pos, "%3a%2f%2f"):
            return 9, 1, True
        if _match_ci(text, pos, "%253a%252f%252f"):
            return 15, 2, True
        if _match_ci(text, pos, "%2f%2f"):
            prev_is_colon = pos >= 3 and text[pos - 3 : pos].lower() == "%3a"
            if not prev_is_colon and (
                _is_uri_prefix_ok(text, pos) or _is_redacted_at(text, _skip_hws_or_enc(text, pos + 6, 1))
            ):
                return 6, 1, False
        if _match_ci(text, pos, "%252f%252f"):
            prev_is_colon = pos >= 5 and text[pos - 5 : pos].lower() == "%253a"
            if not prev_is_colon and (
                _is_uri_prefix_ok(text, pos) or _is_redacted_at(text, _skip_hws_or_enc(text, pos + 10, 2))
            ):
                return 10, 2, False
    return None


def _is_uri_stopper_after_ws(text: str, pos: int, enc_level: int) -> bool:
    n = len(text)
    if pos >= n:
        return True
    ch = text[pos]
    if ch in ("\n", "\r", "'", '"', "`", "<", ">", ")", "}", ",", ";"):
        return True
    if ch == "%":
        if _match_ci(text, pos, "%0a") or _match_ci(text, pos, "%0d"):
            return True
        if enc_level == 2 and (_match_ci(text, pos, "%250a") or _match_ci(text, pos, "%250d")):
            return True
    if ch == "\\":
        return _match_uri_opener(text, pos) is not None or not (
            text.startswith("\\/", pos) or text.startswith("\\\\/", pos)
        )
    if _match_uri_opener(text, pos) is not None:
        return True
    k = pos
    lim = min(n, pos + 32)
    while k < lim and (text[k].isalnum() or text[k] in ("+", ".", "-")):
        k += 1
    if k > pos and k < n:
        if text[k] == ":" and text[pos:k].lower() in _EXCLUDED_BARE_SCHEMES:
            return True
        if text[k] in (":", "%"):
            op = _match_uri_opener(text, k)
            if op is not None and op[2]:
                return True
    return False


_URI_OPENER_FAST_RE = re.compile(r"://|//")
_URI_OPENER_RE = re.compile(
    r"://|:\\\\/\\\\/|:\\/\\/|%3[aA]%2[fF]%2[fF]|%253[aA]%252[fF]%252[fF]|//|\\\\/\\\\/|\\/\\/|%2[fF]%2[fF]|%252[fF]%252[fF]"
)


def _redact_uri_authorities(text: str) -> str:
    has_raw = "://" in text or "//" in text
    has_bs_slash = "\\/" in text
    has_enc = False
    if "%" in text:
        low = text.lower()
        has_enc = "%2f%2f" in low or "%252f%252f" in low
    if not has_raw and not has_bs_slash and not has_enc:
        return text
    opener_re = _URI_OPENER_RE if (has_bs_slash or has_enc) else _URI_OPENER_FAST_RE
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        om = opener_re.search(text, i)
        if not om:
            out.append(text[i:])
            break
        pos = om.start()
        opener = _match_uri_opener(text, pos)
        if opener is None:
            out.append(text[i : om.end()])
            i = om.end()
            continue
        out.append(text[i:pos])
        opener_len, enc_level, is_scheme = opener
        auth_start = pos + opener_len
        out.append(text[pos:auth_start])

        ws_after_open = _skip_hws_or_enc(text, auth_start, enc_level)
        if ws_after_open > auth_start and _is_redacted_at(text, ws_after_open):
            j = ws_after_open
            saw_redacted = True
        else:
            j = auth_start
            saw_redacted = _is_redacted_at(text, auth_start)
        first_slash = -1
        first_slash_len = 0
        first_colon = -1
        first_colon_len = 0
        first_qh = -1
        last_at_before_slash = -1
        last_at_after_slash = -1
        while j < n:
            cj = text[j]
            if cj != "@" and cj != "/" and cj != ":":
                im = _URI_AUTH_INTEREST_RE.search(text, j)
                if not im:
                    j = n
                    break
                j = im.start()
                cj = text[j]
            if cj == "@":
                while j + 1 < n and text[j + 1] == "@":
                    j += 1
                if first_slash == -1:
                    last_at_before_slash = j
                else:
                    last_at_after_slash = j
                j += 1
                continue
            if cj == "/":
                if first_slash == -1:
                    first_slash = j
                    first_slash_len = 1
                j += 1
                while j < n and text[j] == "/":
                    j += 1
                continue
            if cj == ":":
                if first_slash != -1 and (
                    text.startswith("://", j)
                    or (has_bs_slash and (text.startswith(":\\/\\/", j) or text.startswith(":\\\\/\\\\/", j)))
                ):
                    first_qh = j
                    break
                if first_slash == -1 and first_colon == -1:
                    first_colon = j
                    first_colon_len = 1
                j += 1
                continue
            if cj in (" ", "\t"):
                after_ws = _skip_hws_or_enc(text, j, enc_level)
                prev_is_redacted = j >= auth_start + 10 and text[j - 10 : j].lower() == "[redacted]"
                prev_is_redacted_colon = j >= auth_start + 11 and text[j - 11 : j].lower() == "[redacted]:"
                next_is_redacted = _is_redacted_at(text, after_ws)
                if prev_is_redacted:
                    saw_redacted = True
                next_is_at = after_ws < n and (
                    text[after_ws] == "@"
                    or _match_ci(text, after_ws, "%40")
                    or (enc_level == 2 and _match_ci(text, after_ws, "%2540"))
                )
                if (
                    prev_is_redacted
                    or prev_is_redacted_colon
                    or next_is_redacted
                    or (next_is_at and (saw_redacted or first_colon != -1))
                ) and not _is_uri_stopper_after_ws(text, after_ws, enc_level):
                    j = after_ws
                    continue
                break
            if cj == "\\":
                if has_bs_slash and text.startswith("\\/", j):
                    if first_slash == -1:
                        first_slash = j
                        first_slash_len = 2
                    j += 2
                    continue
                if has_bs_slash and text.startswith("\\\\/", j):
                    if first_slash == -1:
                        first_slash = j
                        first_slash_len = 3
                    j += 3
                    continue
                break
            if cj in _URI_DELIM_STOP:
                break
            if cj == "%":
                if j + 2 >= n:
                    j += 1
                    continue
                esc = text[j : j + 3].lower()
                if esc in ("%0a", "%0d"):
                    break
                if esc in ("%20", "%09"):
                    after_ws = _skip_hws_or_enc(text, j, enc_level)
                    prev_is_redacted = j >= auth_start + 10 and text[j - 10 : j].lower() == "[redacted]"
                    prev_is_redacted_colon = j >= auth_start + 11 and text[j - 11 : j].lower() == "[redacted]:"
                    next_is_redacted = _is_redacted_at(text, after_ws)
                    if prev_is_redacted:
                        saw_redacted = True
                    next_is_at = after_ws < n and (
                        text[after_ws] == "@"
                        or _match_ci(text, after_ws, "%40")
                        or (enc_level == 2 and _match_ci(text, after_ws, "%2540"))
                    )
                    if (
                        prev_is_redacted
                        or prev_is_redacted_colon
                        or next_is_redacted
                        or (next_is_at and (saw_redacted or first_colon != -1))
                    ) and not _is_uri_stopper_after_ws(text, after_ws, enc_level):
                        j = after_ws
                        continue
                    break
                if enc_level == 2 and esc == "%25":
                    esc2 = text[j : j + 5].lower()
                    if esc2 in ("%250a", "%250d"):
                        break
                    if esc2 in ("%2520", "%2509"):
                        after_ws = _skip_hws_or_enc(text, j, enc_level)
                        prev_is_redacted = j >= auth_start + 10 and text[j - 10 : j].lower() == "[redacted]"
                        prev_is_redacted_colon = j >= auth_start + 11 and text[j - 11 : j].lower() == "[redacted]:"
                        next_is_redacted = _is_redacted_at(text, after_ws)
                        if prev_is_redacted:
                            saw_redacted = True
                        next_is_at = after_ws < n and (
                            text[after_ws] == "@"
                            or _match_ci(text, after_ws, "%40")
                            or _match_ci(text, after_ws, "%2540")
                        )
                        if (
                            prev_is_redacted
                            or prev_is_redacted_colon
                            or next_is_redacted
                            or (next_is_at and (saw_redacted or first_colon != -1))
                        ) and not _is_uri_stopper_after_ws(text, after_ws, enc_level):
                            j = after_ws
                            continue
                        break
                    if esc2 in ("%253f", "%2523"):
                        first_qh = j
                        break
                    if esc2 == "%2540":
                        if first_slash == -1:
                            last_at_before_slash = j
                        else:
                            last_at_after_slash = j
                        j += 5
                        continue
                    if esc2 == "%252f":
                        if first_slash == -1:
                            first_slash = j
                            first_slash_len = 5
                        j += 5
                        continue
                    if esc2 == "%253a":
                        if first_slash != -1 and _match_uri_opener(text, j) is not None:
                            first_qh = j
                            break
                        if first_slash == -1 and first_colon == -1:
                            first_colon = j
                            first_colon_len = 5
                        j += 5
                        continue
                elif esc in ("%3f", "%23"):
                    first_qh = j
                    break
                elif esc == "%40":
                    if first_slash == -1:
                        last_at_before_slash = j
                    else:
                        last_at_after_slash = j
                    j += 3
                    continue
                elif esc == "%2f":
                    if first_slash == -1:
                        first_slash = j
                        first_slash_len = 3
                    j += 3
                    continue
                elif esc == "%3a":
                    if first_slash != -1 and _match_uri_opener(text, j) is not None:
                        first_qh = j
                        break
                    if first_slash == -1 and first_colon == -1:
                        first_colon = j
                        first_colon_len = 3
                    j += 3
                    continue
                elif esc == "%25":
                    esc2 = text[j : j + 5].lower()
                    if esc2 in ("%253f", "%2523"):
                        first_qh = j
                        break
                j += 1
                continue
            if cj in ("?", "#"):
                first_qh = j
                break
            j += 1
        tok_end = first_qh if first_qh != -1 else j

        redact_end = -1
        if last_at_before_slash != -1:
            before_at_low = text[auth_start:last_at_before_slash].lower()
            if last_at_after_slash != -1 and first_slash != -1:
                if text[last_at_before_slash] == "%":
                    at_before_len = 5 if _match_ci(text, last_at_before_slash, "%2540") else 3
                else:
                    at_before_len = 1
                after_at_host = text[last_at_before_slash + at_before_len : first_slash]
                is_real_host_after_at = (
                    bool(after_at_host)
                    and ("." in after_at_host or after_at_host.lower() == "localhost")
                    and first_slash + first_slash_len == last_at_after_slash
                )
                if (
                    is_scheme
                    and (last_at_before_slash == auth_start or first_colon != -1 or "[redacted]" in before_at_low)
                    and not (before_at_low == "[redacted]" and is_real_host_after_at)
                ):
                    redact_end = last_at_after_slash
                elif "[redacted]" in before_at_low and not is_real_host_after_at:
                    redact_end = last_at_after_slash
                else:
                    redact_end = last_at_before_slash
            else:
                redact_end = last_at_before_slash
        elif last_at_after_slash != -1 and first_slash != -1:
            auth_before_after_at_low = text[auth_start:last_at_after_slash].lower()
            if first_colon != -1:
                user_part = text[auth_start:first_colon]
                pw_part = text[first_colon + first_colon_len : first_slash]
                after_slash_pos = first_slash + first_slash_len
                is_host_port_at_path = (
                    bool(user_part)
                    and bool(_PORT_DIGITS_RE.match(pw_part))
                    and int(pw_part) <= 65535
                    and after_slash_pos == last_at_after_slash
                    and "[redacted]" not in auth_before_after_at_low
                )
                if not is_host_port_at_path:
                    redact_end = last_at_after_slash
            else:
                before_slash = text[auth_start:first_slash]
                after_slash_pos = first_slash + first_slash_len
                if "[redacted]" in auth_before_after_at_low or before_slash == "":
                    redact_end = last_at_after_slash
                elif (
                    "." not in before_slash
                    and before_slash.lower() != "localhost"
                    and after_slash_pos == last_at_after_slash
                ):
                    redact_end = last_at_after_slash

        if redact_end != -1:
            out.append(_REDACTED)
            out.append(text[redact_end:tok_end])
        else:
            out.append(text[auth_start:tok_end])
        i = tok_end if tok_end > auth_start else auth_start
    return "".join(out)


def _redact_bare_userinfo(text: str) -> str:
    if "@" not in text and "%40" not in text.lower():
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    stop = frozenset(
        (" ", "\t", "\n", "\r", "'", '"', "`", "<", ">", "(", ")", "[", "]", "{", "}", ",", ";", "=", "?", "#")
    )
    while i < n:
        if text[i] in stop:
            out.append(text[i])
            i += 1
            continue
        start = i
        first_colon = -1
        first_colon_len = 0
        first_slash = -1
        last_at = -1
        while i < n and text[i] not in stop:
            if text[i] == "/":
                if first_slash == -1:
                    first_slash = i
            elif text[i] == ":" and first_slash == -1 and first_colon == -1:
                first_colon = i
                first_colon_len = 1
            elif text[i] == "%" and _match_ci(text, i, "%3a") and first_slash == -1 and first_colon == -1:
                first_colon = i
                first_colon_len = 3
            elif text[i] == "@":
                last_at = i
            elif text[i] == "%" and _match_ci(text, i, "%40"):
                last_at = i
            i += 1
        token = text[start:i]
        if (
            last_at != -1
            and first_colon != -1
            and first_colon < last_at
            and (first_slash == -1 or first_slash > last_at)
        ):
            user_part = text[start:first_colon]
            pw_part = text[first_colon + first_colon_len : last_at]
            at_len = 3 if text[last_at] == "%" else 1
            host_part = text[last_at + at_len : i].split("/", 1)[0]
            if (
                user_part
                and pw_part
                and host_part
                and user_part.lower() not in _EXCLUDED_BARE_SCHEMES
                and not pw_part.startswith("//")
            ):
                out.append(_REDACTED)
                out.append(text[last_at:i])
                continue
        out.append(token)
    return "".join(out)


def _scan_secret_value(
    text: str, start: int, allow_quoted_spaces: bool = True, stop_on_equals: bool = False
) -> tuple[int, int]:
    """Return (val_start, val_end) for a single secret value starting at start (no backtracking)."""
    n = len(text)
    if start >= n:
        return start, start
    if text.startswith('\\\\\\"', start):
        j = start + 4
        while j < n:
            if text.startswith('\\\\\\"', j):
                return start, j + 4
            if text[j] in ("\n", "\r"):
                break
            j += 1
        return start, j
    if text.startswith('\\"', start):
        j = start + 2
        while j < n:
            if text.startswith('\\\\\\"', j):
                j += 4
                continue
            if text.startswith('\\"', j):
                return start, j + 2
            if text[j] in ("\n", "\r"):
                break
            j += 1
        return start, j
    ch = text[start]
    if allow_quoted_spaces and ch in ('"', "'"):
        quote = ch
        j = start + 1
        while j < n:
            if text[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if text[j] == quote:
                return start, j + 1
            if text[j] in ("\n", "\r"):
                break
            j += 1
        return start, j
    j = start
    bracket_depth = 0
    while j < n:
        cj = text[j]
        if cj == "[":
            bracket_depth += 1
            j += 1
            continue
        if cj == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                j += 1
                continue
            break
        if cj in _VALUE_STOP_CHARS:
            break
        if stop_on_equals and cj == "=":
            break
        if cj == "\\" and j + 1 < n and text[j + 1] in ('"', "'"):
            break
        if cj == "%":
            if _match_ci(text, j, "%26") or _match_ci(text, j, "%23") or _match_ci(text, j, "%3b"):
                break
            if _match_ci(text, j, "%2526") or _match_ci(text, j, "%2523") or _match_ci(text, j, "%253b"):
                break
        j += 1
    return start, j


def _redact_auth_schemes(text: str) -> str:
    if not _AUTH_SCHEME_RE.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        m = _AUTH_SCHEME_RE.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i : m.end()])
        scheme = m.group(1).lower()
        pos = m.end()
        ws_end = pos
        while ws_end < n and text[ws_end] in (" ", "\t"):
            ws_end += 1
        if ws_end < n and text[ws_end] == "\n":
            nl_end = ws_end + 1
            while nl_end < n and text[nl_end] in (" ", "\t", "\n"):
                nl_end += 1
            if nl_end < n and not _ANY_HEADER_NAME_RE.match(text[nl_end : min(n, nl_end + 80)]):
                ws_end = nl_end
        out.append(text[pos:ws_end] if ws_end == pos or text[pos:ws_end].find("\n") == -1 else " ")
        if ws_end >= n:
            i = n
            break
        if scheme in ("digest", "hawk"):
            j = ws_end
            first = True
            while j < n:
                if not first:
                    k = j
                    while k < n and text[k] in (",", " ", "\t"):
                        k += 1
                    if k == j:
                        break
                    j = k
                eq = text.find("=", j, min(n, j + 32))
                if eq == -1 or any(c in (" ", "\t", "\n") for c in text[j:eq]):
                    if first:
                        _vs, j = _scan_secret_value(text, ws_end)
                    break
                _vs, j = _scan_secret_value(text, eq + 1)
                first = False
            out.append(_REDACTED)
            i = j
            continue
        val_start, val_end = _scan_secret_value(text, ws_end)
        if val_end <= val_start:
            i = ws_end
            continue
        val = text[val_start:val_end]
        if scheme == "basic":
            unq = val.strip('"').strip("'").lower()
            if unq in _BASIC_NON_SECRET_WORDS and not val.startswith(('"', "'", '\\"', "[")):
                out.append(val)
                i = val_end
                continue
        out.append(_REDACTED)
        i = val_end
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "--" in text:
        out: list[str] = []
        n = len(text)
        i = 0
        while i < n:
            m = _CLI_FLAG_RE.search(text, i)
            if not m:
                out.append(text[i:])
                break
            out.append(text[i : m.end()])
            _vs, val_end = _scan_secret_value(text, m.end())
            if val_end > m.end():
                out.append(_REDACTED)
                i = val_end
            else:
                i = m.end()
        text = "".join(out)
    if "-u" in text or "-U" in text or ("--" in text and ("user" in text.lower())):
        out2: list[str] = []
        n = len(text)
        i = 0
        while i < n:
            m = _CLI_USER_FLAG_RE.search(text, i)
            if not m:
                out2.append(text[i:])
                break
            out2.append(text[i : m.end()])
            vs, val_end = _scan_secret_value(text, m.end())
            if val_end > m.end() and ":" in text[vs:val_end]:
                out2.append(_REDACTED)
                i = val_end
            else:
                i = m.end()
        text = "".join(out2)
    return text


def _extract_kv_key(text: str, sep_pos: int) -> tuple[str, int, bool, bool]:
    """Return (lowercased_key, key_start, was_quoted, has_query_prefix)."""
    k_end = sep_pos
    while k_end > 0 and text[k_end - 1] in (" ", "\t"):
        k_end -= 1
    was_quoted = False
    if k_end >= 2 and text[k_end - 2 : k_end] == '\\"':
        was_quoted = True
        k_end -= 2
    elif k_end >= 1 and text[k_end - 1] in ('"', "'"):
        was_quoted = True
        k_end -= 1
    lim = max(0, k_end - 40)
    k_start = k_end
    while k_start > lim and (text[k_start - 1].isalnum() or text[k_start - 1] in ("_", "-")):
        k_start -= 1
    key = text[k_start:k_end].lower()
    p = k_start
    if p > 0 and text[p - 1] == "%":
        for enc_pfx, pfx_is_q in _ENC_KEY_PREFIXES:
            if key.startswith(enc_pfx):
                key = key[len(enc_pfx) :]
                k_start += len(enc_pfx)
                if pfx_is_q:
                    return key, k_start, was_quoted, True
                p = k_start
                break
    if was_quoted:
        if p >= 2 and text[p - 2 : p] == '\\"':
            p -= 2
        elif p >= 1 and text[p - 1] in ('"', "'"):
            p -= 1
    has_q = False
    if p > 0 and text[p - 1] in ("?", "&", ";", "#"):
        has_q = True
    elif p >= 3 and text[p - 3 : p].lower() in ("%3f", "%26", "%3b", "%23"):
        has_q = True
    elif p >= 5 and text[p - 5 : p].lower() in ("%253f", "%2526", "%253b", "%2523"):
        has_q = True
    return key, k_start, was_quoted, has_q


def _redact_kv_and_query(text: str) -> str:
    if "=" not in text and ":" not in text:
        low = text.lower()
        if "%3d" not in low and "%253d" not in low:
            return text
    else:
        low = text.lower()
    if not any(tok in low for tok in _KV_ROOT_TRIGGERS):
        return text
    active_keys = [k for k in _ALL_KV_KEYS_SORTED if k in low]
    if not active_keys:
        return text
    if len(active_keys) == len(_ALL_KV_KEYS_SORTED):
        pattern = _KV_CANDIDATE_RE
    else:
        pattern = re.compile(
            r"(" + "|".join(re.escape(k) for k in active_keys) + r")(?:\\\"|[\"'])?[ \t]*(%253[dD]|%3[dD]|[=:])",
            re.IGNORECASE,
        )
    if not pattern.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        m = pattern.search(text, i)
        if not m:
            out.append(text[i:])
            break
        sep_pos = m.start(2)
        sep_end = m.end(2)
        sep = text[sep_pos:sep_end]
        key, _k_start, was_quoted, has_q = _extract_kv_key(text, sep_pos)
        is_enc_sep = sep.startswith("%")
        should_redact = False
        if key in _ALWAYS_SENSITIVE_KEYS:
            if sep != ":" or was_quoted or key in _COLON_UNQUOTED_SENSITIVE_KEYS:
                should_redact = True
        elif key in _QUERY_ONLY_KEYS and sep != ":":
            if has_q or is_enc_sep:
                should_redact = True
        elif key in _REDIRECT_KEYS and sep != ":":
            should_redact = True

        if not should_redact:
            out.append(text[i:sep_end])
            i = sep_end
            continue

        val_start = sep_end
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        _vs, val_end = _scan_secret_value(text, val_start)
        if val_end <= val_start:
            out.append(text[i:val_start])
            i = val_start
            continue
        raw_val = text[val_start:val_end]
        if key in _REDIRECT_KEYS:
            low_val = raw_val.lower()
            has_risky = (
                raw_val == _REDACTED
                or "=" in raw_val
                or "@" in raw_val
                or "//" in raw_val
                or "\\/" in raw_val
                or "%3d" in low_val
                or "%253d" in low_val
                or "%40" in low_val
                or "%2540" in low_val
                or "%2f%2f" in low_val
                or "%252f%252f" in low_val
            )
            if not has_risky:
                out.append(text[i:val_end])
                i = val_end
                continue
        out.append(text[i:val_start])
        if raw_val.startswith('\\"') and raw_val.endswith('\\"') and len(raw_val) >= 4:
            out.append('\\"')
            out.append(_REDACTED)
            out.append('\\"')
        elif len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
            out.append(raw_val[0])
            out.append(_REDACTED)
            out.append(raw_val[-1])
        else:
            out.append(_REDACTED)
        i = val_end
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    for needle, pattern in _PREFIX_TOKEN_RULES:
        if needle in text:
            text = pattern.sub(_REDACTED, text)
    if "." in text:
        text = _DISCORD_TOKEN_RE.sub(_REDACTED, text)
    return text


def sanitize_diagnostic(text: object) -> str:
    """Redact ANSI/control chars, PEM blocks, credentials, auth headers, and secret URLs in O(N)."""
    if text is None:
        return ""
    if type(text) is bytes:
        s = text.decode("utf-8", errors="replace")
    elif type(text) is str:
        s = text
    else:
        s = str(text)
    if not s:
        return ""
    s = _strip_ansi(s)
    s = _strip_bad_controls(s)
    s = _redact_pem(s)
    s = _redact_headers(s)
    s = _redact_uri_authorities(s)
    s = _redact_cli_flags(s)
    s = _redact_bare_userinfo(s)
    s = _redact_auth_schemes(s)
    s = _redact_kv_and_query(s)
    s = _redact_token_prefixes(s)
    return s.strip()


def _truncate_diagnostic(text: str, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 15] + "...[truncated]"


def _safe_diag(text: object) -> str:
    return _truncate_diagnostic(sanitize_diagnostic(text))


# --- Hardened subprocess execution ------------------------------------------


def _is_safe_executable(path: str) -> bool:
    if not path or not os.path.isabs(path) or _has_disallowed_chars(path):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def _sanitize_path_env(raw_path: object) -> str:
    if type(raw_path) is not str or _has_disallowed_chars(raw_path):
        return _DEFAULT_SAFE_PATH
    parts = [p for p in raw_path.split(os.pathsep) if p and os.path.isabs(p)]
    return os.pathsep.join(parts) if parts else _DEFAULT_SAFE_PATH


def _build_subprocess_env(base_env: Mapping[str, Any] | None = None) -> dict[str, str]:
    source: Mapping[str, Any] = os.environ if base_env is None else base_env
    home = _validate_home(source.get("HOME"))
    env: dict[str, str] = {"HOME": home, "PATH": _sanitize_path_env(source.get("PATH"))}
    for key in _ENV_ALLOWLIST:
        if key in ("HOME", "PATH"):
            continue
        if key not in source:
            continue
        val = source[key]
        if type(val) is not str or _has_disallowed_chars(val):
            raise ValueError("environment variable %s contains invalid value" % key)
        if key == "ANDROID_ADB_SERVER_PORT" and (not _PORT_DIGITS_RE.match(val) or int(val) > 65535):
            raise ValueError("ANDROID_ADB_SERVER_PORT is invalid")
        env[key] = val
    return env


def _resolve_executable(
    name: str, get_bin_path_fn: Callable[..., Any] | None = None, safe_path: str | None = None
) -> str | None:
    if type(name) is not str or not name or name.startswith("-") or _has_disallowed_chars(name):
        raise ValueError("executable name is invalid")
    if os.path.isabs(name):
        return name if _is_safe_executable(name) else None
    if get_bin_path_fn is not None:
        try:
            candidate = get_bin_path_fn(name)
        except Exception:
            candidate = None
        if type(candidate) is str and _is_safe_executable(candidate):
            return candidate
    found = shutil.which(name, path=safe_path if safe_path is not None else _sanitize_path_env(os.environ.get("PATH")))
    if type(found) is str and _is_safe_executable(found):
        return found
    return None


def _kill_process_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is int and pid > 1:
        try:
            os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    _kill_process_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=_KILL_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    _kill_process_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=_REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _bound_text_output(value: object, max_bytes: int = MAX_CAPTURE_BYTES) -> tuple[str, bool]:
    if value is None:
        return "", False
    if type(value) is bytes:
        if len(value) > max_bytes:
            return value[:max_bytes].decode("utf-8", errors="replace"), True
        return value.decode("utf-8", errors="replace"), False
    text = value if type(value) is str else str(value)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        return encoded[:max_bytes].decode("utf-8", errors="replace"), True
    return text, False


def _run_subprocess_bounded(
    argv: list[str] | tuple[str, ...],
    timeout: float | int = DEFAULT_FAST_TIMEOUT,
    env: Mapping[str, Any] | None = None,
    max_bytes: int = MAX_CAPTURE_BYTES,
    get_bin_path_fn: Callable[..., Any] | None = None,
    what: str = "ADB command",
) -> tuple[int, str, str]:
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("command argv must be a non-empty list or tuple")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive exact int")
    timeout_sec = _validate_timeout(timeout)
    validated_args: list[str] = []
    for idx, arg in enumerate(argv):
        validated_args.append(_validate_exact_str(arg, "argv[%d]" % idx, MAX_VALUE_LEN * 2))
    safe_env = _build_subprocess_env(env)
    exe = _resolve_executable(validated_args[0], get_bin_path_fn=get_bin_path_fn, safe_path=safe_env["PATH"])
    if not exe:
        return 127, "", _safe_diag("%s executable not found: %s" % (what, validated_args[0]))
    exec_argv = [exe] + validated_args[1:]

    proc = subprocess.Popen(
        exec_argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=safe_env,
    )
    sel = selectors.DefaultSelector()
    buffers: dict[int, bytearray] = {}
    overflowed = False
    timed_out = False
    deadline = time.monotonic() + timeout_sec
    try:
        stdout_pipe = proc.stdout
        stderr_pipe = proc.stderr
        if stdout_pipe is not None:
            os.set_blocking(stdout_pipe.fileno(), False)
            sel.register(stdout_pipe, selectors.EVENT_READ, data=1)
            buffers[1] = bytearray()
        if stderr_pipe is not None:
            os.set_blocking(stderr_pipe.fileno(), False)
            sel.register(stderr_pipe, selectors.EVENT_READ, data=2)
            buffers[2] = bytearray()

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _mask in events:
                fileobj: Any = key.fileobj
                fd_tag = int(key.data)
                try:
                    chunk = os.read(fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(fileobj)
                    continue
                buf = buffers[fd_tag]
                if len(buf) + len(chunk) > max_bytes:
                    overflowed = True
                    break
                buf.extend(chunk)
            if overflowed:
                break

        if timed_out or overflowed:
            _terminate_and_reap(proc)
        else:
            remaining = deadline - time.monotonic()
            try:
                proc.wait(timeout=max(0.0, remaining))
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_and_reap(proc)
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    if timed_out:
        return 124, "", _safe_diag("%s timed out after %ss" % (what, timeout_sec))
    if overflowed:
        return 125, "", _safe_diag("%s output exceeded %d bytes" % (what, max_bytes))

    rc = proc.returncode if type(proc.returncode) is int else 1
    try:
        out_text = bytes(buffers.get(1, b"")).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return 1, "", _safe_diag("%s produced invalid UTF-8 output" % what)
    err_text = bytes(buffers.get(2, b"")).decode("utf-8", errors="replace")
    return rc, out_text, _safe_diag(err_text)


def _run_adb_command(
    run_command: Callable[..., Any],
    argv: list[str],
    timeout: float | int = DEFAULT_FAST_TIMEOUT,
    get_bin_path_fn: Callable[..., Any] | None = None,
    what: str = "ADB command",
) -> tuple[int, str, str]:
    timeout_sec = _validate_timeout(timeout)
    validated_args = [_validate_exact_str(arg, "argv[%d]" % i, MAX_VALUE_LEN * 2) for i, arg in enumerate(argv)]
    if getattr(run_command, "_stayturgid_bounded_runner", False) is True:
        return _run_subprocess_bounded(
            validated_args,
            timeout=timeout_sec,
            get_bin_path_fn=get_bin_path_fn,
            what=what,
        )
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)
    exec_cmd = list(validated_args)
    if timeout_bin and (not exec_cmd or exec_cmd[0] != timeout_bin):
        timeout_arg = str(max(1, int(math.ceil(timeout_sec))))
        exec_cmd = [timeout_bin, timeout_arg] + exec_cmd
    rc, raw_out, raw_err = run_command(exec_cmd)
    out_text, out_over = _bound_text_output(raw_out)
    err_text, err_over = _bound_text_output(raw_err)
    if out_over or err_over:
        return 125, "", _safe_diag("%s output exceeded %d bytes" % (what, MAX_CAPTURE_BYTES))
    if rc == 124:
        timeout_msg = "%s timed out after %ss: %s" % (what, timeout_sec, " ".join(validated_args))
        err_text = (err_text + "\n" if err_text else "") + timeout_msg
    return rc, out_text, _safe_diag(err_text)


def _make_bounded_runner(get_bin_path_fn: Callable[..., Any] | None = None) -> Callable[..., tuple[int, str, str]]:
    def _runner(argv: list[str]) -> tuple[int, str, str]:
        return _run_subprocess_bounded(argv, timeout=DEFAULT_FAST_TIMEOUT, get_bin_path_fn=get_bin_path_fn)

    setattr(_runner, "_stayturgid_bounded_runner", True)
    return _runner


def _is_unpatched_ansible_run_command(module: Any) -> bool:
    rc_attr = getattr(module, "run_command", None)
    return getattr(rc_attr, "__func__", None) is _ORIG_ANSIBLE_RUN_COMMAND


def _module_run_command(module: Any) -> Callable[..., Any]:
    return getattr(module, "_stayturgid_exec_runner", module.run_command)


def _adb_connect(
    run_command: Callable[..., Any], device: str, timeout: float | int = DEFAULT_FAST_TIMEOUT
) -> tuple[int, str, str]:
    valid_device = _validate_device(device)
    if ":" not in valid_device:
        return 0, "", ""
    return _run_adb_command(run_command, ["adb", "connect", valid_device], timeout=timeout)


def _adb_shell(
    run_command: Callable[..., Any], device: str, shell_cmd: str, timeout: float | int = DEFAULT_FAST_TIMEOUT
) -> tuple[int, str, str]:
    valid_device = _validate_device(device)
    valid_cmd = _validate_exact_str(shell_cmd, "shell_cmd", MAX_VALUE_LEN * 2)
    return _run_adb_command(run_command, ["adb", "-s", valid_device, "shell", valid_cmd], timeout=timeout)


def _package_installed(run_command: Callable[..., Any], device: str, package: str) -> bool:
    valid_pkg = _validate_package(package)
    rc, out, _err = _adb_shell(run_command, device, "pm list packages --user 0 %s" % shlex.quote(valid_pkg))
    if rc != 0:
        return False
    expected = "package:%s" % valid_pkg
    return any(line.strip() == expected for line in normalize_adb_output(out).splitlines())


def _settings_get(run_command: Callable[..., Any], device: str, namespace: str, key: str) -> tuple[int, str, str]:
    valid_ns = _validate_namespace(namespace)
    valid_key = _validate_key(key)
    cmd = "settings get %s %s" % (shlex.quote(valid_ns), shlex.quote(valid_key))
    return _adb_shell(run_command, device, cmd)


def _settings_put(
    run_command: Callable[..., Any], device: str, namespace: str, key: str, value: str
) -> tuple[int, str, str]:
    valid_ns = _validate_namespace(namespace)
    valid_key = _validate_key(key)
    valid_val = _validate_value(value)
    cmd = "settings put %s %s %s" % (shlex.quote(valid_ns), shlex.quote(valid_key), shlex.quote(valid_val))
    return _adb_shell(run_command, device, cmd)


def _parse_tailnet_ipv4(ip_addr_output: str) -> str | None:
    for line in normalize_adb_output(ip_addr_output).splitlines():
        fields = line.split()
        if "inet" not in fields:
            continue
        idx = fields.index("inet")
        if idx < 1 or idx + 1 >= len(fields):
            continue
        iface = fields[idx - 1]
        if not (iface.startswith("tun") or iface.startswith("tailscale")):
            continue
        addr = fields[idx + 1].split("/", 1)[0]
        if _is_tailnet_ipv4(addr):
            return addr
    return None


def _device_tailnet_ipv4(run_command: Callable[..., Any], device: str) -> str | None:
    rc, out, _err = _adb_shell(run_command, device, "ip -4 -o addr show 2>/dev/null")
    if rc != 0:
        return None
    return _parse_tailnet_ipv4(out)


def ensure_setting(
    run_command: Callable[..., Any],
    device: str,
    namespace: str,
    key: str,
    value: str,
    check_mode: bool,
) -> tuple[bool, str]:
    valid_device = _validate_device(device)
    valid_ns = _validate_namespace(namespace)
    valid_key = _validate_key(key)
    valid_val = _validate_value(value)
    if type(check_mode) is not bool:
        raise ValueError("check_mode must be a bool")
    rc, out, _err = _settings_get(run_command, valid_device, valid_ns, valid_key)
    current = normalize_adb_output(out if rc == 0 else "")
    if current == valid_val:
        return False, "already"
    if check_mode:
        return True, "would_set"
    rc, _out, err = _settings_put(run_command, valid_device, valid_ns, valid_key, valid_val)
    if rc == 0:
        return True, "set"
    return False, _safe_diag(normalize_adb_output(err)) or "failed"


def tcp_reachable(host: object, port: object, timeout: object = MANAGEMENT_CONNECT_TIMEOUT) -> bool:
    if not _is_valid_host(host) or type(host) is not str:
        return False
    if type(port) is not int or port < 1 or port > 65535:
        return False
    timeout_sec = _as_exact_timeout(timeout)
    if timeout_sec is None:
        return False
    try:
        sock = socket.create_connection((host, port), timeout=timeout_sec)
    except OSError:
        return False
    try:
        sock.close()
    except OSError:
        pass
    return True


def adb_target_kind(device: str) -> str:
    """Classify the adb target: ``usb`` (bare serial), ``tailnet`` (100.64/10 host:port) or ``other``.

    Wireless targets the adb_device lookup returns are either ``host:port``
    (LAN :5555, mDNS ip:port, tailnet :5555) or an mDNS service id such as
    ``adb-SERIAL-xxxx (2)._adb-tls-connect._tcp``. The service id has no colon
    but is a LAN wireless-debugging path, so it is ``other``. Only a bare
    serial with neither marker is ``usb``.
    """
    if type(device) is not str or not device or device.startswith("-") or _has_disallowed_chars(device):
        return "other"
    if any(marker in device for marker in MDNS_ADB_MARKERS):
        return "other"
    if ":" not in device:
        return "usb" if _USB_SERIAL_RE.match(device) else "other"
    hp = _split_host_port(device)
    if hp is None:
        return "other"
    return "tailnet" if _is_tailnet_ipv4(hp[0]) else "other"


def lockdown_interlock(
    run_command: Callable[..., Any],
    device: str,
    management_host: str | None,
    management_port: int,
    reachable: Callable[..., bool] = tcp_reachable,
) -> tuple[bool, str, str | None]:
    """Return (allowed, reason, device_tailnet_ip) for enabling VPN lockdown (#289)."""
    try:
        valid_device = _validate_device(device)
    except ValueError:
        return False, "adb target is invalid and cannot be verified for lockdown", None
    tailnet_ip = _device_tailnet_ipv4(run_command, valid_device)
    if not tailnet_ip:
        return (
            False,
            "Tailscale is not logged in and connected on the device (no 100.64.0.0/10 address on a tun interface)",
            None,
        )
    target_kind = adb_target_kind(valid_device)
    if target_kind == "other":
        return (
            False,
            _safe_diag(
                "adb target %s is a LAN or mDNS path, not USB or the tailnet; lockdown could cut the path used to write "
                "and revert it" % valid_device
            ),
            tailnet_ip,
        )
    hp = _split_host_port(valid_device) if target_kind == "tailnet" else None
    if target_kind == "tailnet" and (hp is None or hp[0] != tailnet_ip):
        return (
            False,
            _safe_diag("adb target %s is not the device's tailnet address %s" % (valid_device, tailnet_ip)),
            tailnet_ip,
        )
    if not management_host:
        return False, "no management host given, so the management path cannot be verified", tailnet_ip
    if not _is_valid_host(management_host):
        return False, "management host is invalid, so the management path cannot be verified", tailnet_ip
    if type(management_port) is not int or management_port < 1 or management_port > 65535:
        return False, "management port is invalid, so the management path cannot be verified", tailnet_ip
    if not _is_tailnet_ipv4(management_host):
        return (
            False,
            _safe_diag(
                "the control node manages this device through %s, which is not a tailnet address; lockdown would cut that path"
                % management_host
            ),
            tailnet_ip,
        )
    if management_host != tailnet_ip:
        return (
            False,
            _safe_diag("management host %s is not the device's tailnet address %s" % (management_host, tailnet_ip)),
            tailnet_ip,
        )
    if not reachable(management_host, management_port):
        return (
            False,
            _safe_diag(
                "management path %s:%s is not reachable from the control node over the tailnet"
                % (management_host, management_port)
            ),
            tailnet_ip,
        )
    return True, "verified", tailnet_ip


def apply_lockdown_interlock(module: Any, device: str, settings: list[dict[str, str]]) -> dict[str, Any] | None:
    """Rewrite a lockdown=1 request to 0 unless the interlock passes. Returns the interlock report or None."""
    wants_lockdown = [
        item
        for item in settings
        if item["namespace"] == LOCKDOWN_NAMESPACE and item["key"] == LOCKDOWN_KEY and item["value"] == "1"
    ]
    if not wants_lockdown:
        return None
    allowed, reason, tailnet_ip = lockdown_interlock(
        _module_run_command(module),
        device,
        module.params.get("lockdown_management_host"),
        module.params.get("lockdown_management_port"),
        reachable=tcp_reachable,
    )
    safe_reason = _safe_diag(reason)
    if not allowed:
        for item in wants_lockdown:
            item["value"] = "0"
        module.warn(
            _safe_diag(
                "always_on_vpn_lockdown=1 refused, left at 0 (stayturgid#289 interlock): %s. "
                "Log in to Tailscale on the device and manage it through its tailnet address first." % safe_reason
            )
        )
    return dict(
        blocked=not allowed,
        reason=safe_reason,
        device_tailnet_ip=tailnet_ip,
        stage="verified" if allowed else "precheck",
    )


def verify_lockdown_after_write(
    run_command: Callable[..., Any],
    device: str,
    management_host: str | None,
    management_port: int,
    reachable: Callable[..., bool] = tcp_reachable,
) -> tuple[bool, str]:
    """Re-probe after lockdown=1 has landed, once per LOCKDOWN_PROBE_AT_SECONDS. Returns (ok, reason).

    The pre-check proves the paths were healthy before the write; this proves
    they survived it. Both probes go the same way the control node manages the
    device, so a failure here is exactly the severed-channel hazard of #289,
    caught while the adb path (USB or tailnet, per the pre-check) can still
    revert it. Two rounds catch firewall rules that Android applies a few
    seconds late; every round must pass.
    """
    valid_device = _validate_device(device)
    if not management_host or not _is_valid_host(management_host):
        return False, "management host is invalid during post-write verification"
    if type(management_port) is not int or management_port < 1 or management_port > 65535:
        return False, "management port is invalid during post-write verification"
    elapsed = 0
    for at in LOCKDOWN_PROBE_AT_SECONDS:
        time.sleep(at - elapsed)
        elapsed = at
        if not _device_tailnet_ipv4(run_command, valid_device):
            return (
                False,
                "the device's tailnet address was gone, or adb stopped answering, %s s after lockdown was enabled" % at,
            )
        if not reachable(management_host, management_port):
            return (
                False,
                _safe_diag(
                    "management path %s:%s stopped answering from the control node %s s after lockdown was enabled"
                    % (management_host, management_port, at)
                ),
            )
    return True, "verified"


def back_off_lockdown_if_unhealthy(
    module: Any,
    device: str,
    results: list[dict[str, str]],
    interlock: dict[str, Any] | None,
) -> None:
    """After a real lockdown=1 write, verify and revert to 0 on any failure (#289 back-off)."""
    if interlock is None or interlock["blocked"] or module.check_mode:
        return
    wrote = [
        r for r in results if r["namespace"] == LOCKDOWN_NAMESPACE and r["key"] == LOCKDOWN_KEY and r["status"] == "set"
    ]
    if not wrote:
        return
    run_cmd = _module_run_command(module)
    ok, reason = verify_lockdown_after_write(
        run_cmd,
        device,
        module.params.get("lockdown_management_host"),
        module.params.get("lockdown_management_port"),
        reachable=tcp_reachable,
    )
    if ok:
        return
    safe_reason = _safe_diag(reason)
    rc, _out, err = _settings_put(run_cmd, device, LOCKDOWN_NAMESPACE, LOCKDOWN_KEY, "0")
    interlock.update(blocked=True, reason=safe_reason, stage="post_write")
    if rc != 0:
        err_msg = _safe_diag(normalize_adb_output(err)) or "adb returned rc=%s" % rc
        module.fail_json(
            msg=_safe_diag(
                "always_on_vpn_lockdown=1 was written but %s, and reverting it to 0 failed (%s). "
                "The device may be cut off from the control node: connect it over USB and run "
                "`adb shell settings put secure always_on_vpn_lockdown 0` (stayturgid#289)." % (safe_reason, err_msg)
            ),
            lockdown_interlock=interlock,
            results=results,
        )
    for r in wrote:
        r["value"] = "0"
        r["status"] = "reverted"
    module.warn(
        _safe_diag(
            "always_on_vpn_lockdown=1 reverted to 0 (stayturgid#289 interlock, post-write check): %s. "
            "Nothing was severed; the management path and adb target were re-checked before giving up." % safe_reason
        )
    )


def _validate_module_params(
    params: Mapping[str, Any],
) -> tuple[str, bool, list[dict[str, str]], str | None, str | None, int]:
    device = _validate_device(params.get("device"))
    connect = params.get("connect")
    if type(connect) is not bool:
        raise ValueError("connect must be a bool")
    raw_settings = params.get("settings")
    if type(raw_settings) is not list:
        raise ValueError("settings must be a list")
    settings: list[dict[str, str]] = []
    for idx, item in enumerate(raw_settings):
        if type(item) is not dict:
            raise ValueError("settings[%d] must be a dict" % idx)
        settings.append(
            dict(
                namespace=_validate_namespace(item.get("namespace")),
                key=_validate_key(item.get("key")),
                value=_validate_value(item.get("value")),
            )
        )
    raw_pkg = params.get("require_package")
    require_package = None if raw_pkg is None else _validate_package(raw_pkg)
    management_host = _validate_management_host(params.get("lockdown_management_host"))
    management_port = _validate_port(params.get("lockdown_management_port"))
    return device, connect, settings, require_package, management_host, management_port


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            settings=dict(
                type="list",
                elements="dict",
                required=True,
                options=dict(
                    namespace=dict(
                        type="str",
                        required=True,
                        choices=list(VALID_NAMESPACES),
                    ),
                    key=dict(type="str", required=True),
                    value=dict(type="str", required=True),
                ),
            ),
            require_package=dict(type="str"),
            lockdown_management_host=dict(type="str"),
            lockdown_management_port=dict(type="int", default=8022),
        ),
        supports_check_mode=True,
    )
    use_bounded = _is_unpatched_ansible_run_command(module)
    plain_run_command(module)

    try:
        _validate_home(os.environ.get("HOME"))
        device, connect, settings, require_package, management_host, management_port = _validate_module_params(
            module.params
        )
    except ValueError as exc:
        module.fail_json(msg=_safe_diag(str(exc)))
        return

    module.params["lockdown_management_host"] = management_host
    module.params["lockdown_management_port"] = management_port
    if use_bounded:
        exec_runner: Callable[..., Any] = _make_bounded_runner(get_bin_path_fn=module.get_bin_path)
    else:
        exec_runner = module.run_command
    setattr(module, "_stayturgid_exec_runner", exec_runner)

    results: list[dict[str, str]] = []
    changed = False
    skipped = False

    if connect and not module.check_mode:
        _adb_connect(exec_runner, device)

    if require_package and not _package_installed(exec_runner, device, require_package):
        skipped = True
        module.exit_json(changed=False, skipped=True, results=[])
        return

    interlock = apply_lockdown_interlock(module, device, settings)

    for item in settings:
        item_changed, status = ensure_setting(
            exec_runner,
            device,
            item["namespace"],
            item["key"],
            item["value"],
            module.check_mode,
        )
        changed = changed or item_changed
        results.append(
            dict(
                namespace=item["namespace"],
                key=item["key"],
                value=item["value"],
                status=status,
            )
        )

    back_off_lockdown_if_unhealthy(module, device, results, interlock)

    extra: dict[str, Any] = {} if interlock is None else dict(lockdown_interlock=interlock)
    module.exit_json(changed=changed, skipped=skipped, results=results, **extra)


if __name__ == "__main__":
    main()
