#!/usr/bin/env python3
"""Run fleet-wide Termux pkg update/upgrade via Ansible (nightly launchd entry).

Standard Termux package maintenance is ``pkg update`` + ``pkg upgrade -y``
(apt under the hood). This wrapper invokes the same
``stayturgid.termux.termux_pkg`` path used at deploy time (mirror pin +
``apt-get full-upgrade`` / ``pkg upgrade``), over SSH to every inventory host.

Usage:
  python3 control/bin/termux_pkg_nightly.py
  python3 control/bin/termux_pkg_nightly.py --limit oneui-device
  CHECK=1 python3 control/bin/termux_pkg_nightly.py   # ansible --check

Logs: ~/.config/stayturgid/logs/termux-pkg-nightly.log
Telemetry (#310): one ``termux_pkg_error`` record per failed or unreachable
host in ~/.config/stayturgid/stats/termux_pkg.jsonl (Vector -> OpenObserve
stream ``termux_pkg``), and a Hermes notice when the set of failing hosts
changes. The playbook runs with ``ignore_unreachable``, so an offline phone
leaves ansible at rc=0; it is found in the output instead. A run that fails
before any host reports (rc != 0, no host lines) sends a run-level notice
instead, once per distinct failure. Only whole-fleet, non-check runs notify
or touch the notice state: a ``--limit``/``HOSTS=`` run says nothing about
the hosts it skipped. The state records a notice only after Hermes accepted
it, so a gateway outage retries on the next run instead of losing the alert.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control.lib import hermes_notify
from control.lib.ansible_context import AnsibleConfigError, require_inventory, resolve_ansible_context, resolved_env
from control.lib.fleet_deploy_lock import FleetLockHeld, fleet_lock
from control.lib.secretspec_exec import BoundaryUnavailable, secretspec_run
from control.lib.stats import record_termux_pkg_error, record_termux_pkg_result, record_termux_pkg_run

PLAYBOOK = REPO_ROOT / "ansible" / "playbooks" / "fleet" / "termux-pkg-upgrade.yml"
CHECK_UPDATES = REPO_ROOT / "control" / "bin" / "check_termux_pkg_updates.py"
LOG_DIR = Path.home() / ".config" / "stayturgid" / "logs"
LOG = LOG_DIR / "termux-pkg-nightly.log"
MAX_LOG_LINES = 4000
# Last notified per-host failure set (and run-level failure, if any), so Hermes
# hears about a change (a new failure, a different one, or recovery), not the
# same offline phone nightly.
STATE_PATH = Path.home() / ".local" / "state" / "stayturgid" / "termux-pkg-nightly.json"

# Bounds for safe file reads, JSON pre-parse gates, and subprocess capture.
_MAX_LOG_BYTES = 8 * 1024 * 1024
_MAX_STATE_BYTES = 256 * 1024
_MAX_RESULT_BYTES = 256 * 1024
_MAX_RESULT_FILES = 256
_MAX_JSON_DEPTH = 32
_MAX_JSON_NODES = 10_000
_MAX_PACKAGES_PER_HOST = 5000
_MAX_STDOUT_BYTES = 8 * 1024 * 1024
_MAX_STDERR_BYTES = 2 * 1024 * 1024
_MAX_PATH_LEN = 4096
_MAX_TIMEOUT_SEC = 86_400
_READ_CHUNK_BYTES = 65_536
_TERM_GRACE_SEC = 2.0
_REAP_TIMEOUT_SEC = 2.0

_IGNORABLE_DIR_FSYNC_ERRNOS: frozenset[int] = frozenset(
    code
    for name in ("EINVAL", "EROFS", "EBADF", "ENOTSUP", "EOPNOTSUPP")
    if isinstance(code := getattr(errno, name, None), int)
)

_FORBIDDEN_UNICODE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_HOST_ITEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$")
_PACKAGE_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$")
_TIMEOUT_RE = re.compile(r"^[0-9]{1,6}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

_ALLOWED_ENV_KEYS = frozenset(
    (
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "LC_COLLATE",
        "LC_NUMERIC",
        "LC_TIME",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "OBJC_DISABLE_INITIALIZE_FORK_SAFETY",
        "STAYTURGID_ROOT",
        "STAYTURGID_SITE_DIR",
        "STAYTURGID_FLEET_LOCK_PATH",
        "STAYTURGID_SKIP_FRESHNESS_CHECK",
        "STAYTURGID_SECRETSPEC_DIRECT",
        "STAYTURGID_TERMUX_PKG_TIMEOUT",
        "STAYTURGID_TERMUX_PKG_CHECK_TIMEOUT",
        "TENDCF_SITE",
        "OPS_ROOT",
        "HOSTS",
        "CHECK",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NO_PROXY",
        "no_proxy",
        "PYTHONUNBUFFERED",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "CI",
        "ANSIBLE_CONFIG",
        "ANSIBLE_ROLES_PATH",
        "ANSIBLE_COLLECTIONS_PATH",
        "ANSIBLE_CALLBACKS_ENABLED",
        "ANSIBLE_GATHERING",
        "ANSIBLE_HOST_KEY_CHECKING",
        "ANSIBLE_LOCAL_TEMP",
        "ANSIBLE_REMOTE_TEMP",
        "ANSIBLE_INVENTORY",
        "ANSIBLE_SSH_ARGS",
        "ANSIBLE_SSH_COMMON_ARGS",
        "ANSIBLE_SSH_CONTROL_PATH",
        "ANSIBLE_SSH_CONTROL_PATH_DIR",
        "ANSIBLE_PRIVATE_KEY_FILE",
        "ANSIBLE_REMOTE_USER",
        "ANSIBLE_VERBOSITY",
        "ANSIBLE_NOCOLOR",
        "ANSIBLE_FORCE_COLOR",
        "ANSIBLE_STDOUT_CALLBACK",
        "ANSIBLE_PIPELINING",
        "ANSIBLE_TIMEOUT",
        "ANSIBLE_FORKS",
        "ANSIBLE_LOG_PATH",
        "ANSIBLE_PERSISTENT_CONNECT_TIMEOUT",
        "ANSIBLE_PERSISTENT_COMMAND_TIMEOUT",
    )
)

# `fatal: [s24]: UNREACHABLE! => {...}` / `fatal: [s24]: FAILED! => {...}`.
_FATAL_RE = re.compile(r"^fatal: \[([^\]\s]+)\]: (UNREACHABLE|FAILED)! => (.*)$")
# `fatal: [s24 -> localhost]: ...` is the delegated telemetry write, the only
# delegated task in the playbook: it says nothing about the upgrade on s24 and
# must not page as a failed or unreachable host.
_DELEGATED_FATAL_RE = re.compile(r"^fatal: \[([^\]\s]+) -> [^\]]+\]: ")
# `s24                        : ok=5    changed=1    unreachable=0    failed=1 ...`
_RECAP_RE = re.compile(r"^(\S+)\s+:\s+ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)")
_MAX_ERROR_CHARS = 500
STALE_INDEX_ERROR = "pkg update failed; upgraded against cached indexes (mirror unreachable or dead?)"


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = "[REDACTED]"
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]")
_ESC_2BYTE_RE = re.compile(r"\x1b[@-Z\\-_]")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PEM_LABEL_RE = re.compile(r"^[A-Z0-9 ._-]{1,80}$")
_NEW_HEADER_LINE_RE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9_-]{1,40}:[ \t]|(?:ok|fatal|changed|skipping|failed|unreachable): \[|TASK \[|PLAY \[|PLAY RECAP)"
)
_STANDALONE_AUTH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(bearer|basic|digest|hawk|aws4-hmac-sha256)[ \t]+",
    re.IGNORECASE,
)
_HAWK_PARAM_RE = re.compile(r"^(?:id|ts|nonce|mac|ext|hash|app|dlg)=", re.IGNORECASE)
_DIGEST_PARAM_RE = re.compile(r"^(?:username|realm|nonce|uri|response|opaque|qop|nc|cnonce|algorithm)=", re.IGNORECASE)
_SIGV4_PARAM_RE = re.compile(r"^(?:credential|signedheaders|signature)=", re.IGNORECASE)

_SLACK_HOOK_PREFIXES = (
    _join("hooks.", "slack", ".com/", "services/"),
    _join("hooks.", "slack-gov", ".com/", "services/"),
)

_TOKEN_PREFIXES = (
    (_join("gh", "p_"), 16, False),
    (_join("gh", "o_"), 16, False),
    (_join("gh", "u_"), 16, False),
    (_join("gh", "s_"), 16, False),
    (_join("gh", "r_"), 16, False),
    (_join("github_", "pat_"), 20, False),
    (_join("AK", "IA"), 16, False),
    (_join("AS", "IA"), 16, False),
    (_join("xox", "b-"), 10, False),
    (_join("xox", "p-"), 10, False),
    (_join("xox", "a-"), 10, False),
    (_join("xox", "r-"), 10, False),
    (_join("sk-", "proj-"), 12, False),
    (_join("sk-", "ant-"), 12, False),
    (_join("sk-", "live-"), 12, False),
    (_join("sk_", "live_"), 12, False),
    (_join("sk_", "test_"), 12, False),
    (_join("rk_", "live_"), 12, False),
    (_join("rk_", "test_"), 12, False),
    (_join("wh", "sec_"), 12, False),
    (_join("xa", "i-"), 12, False),
    (_join("gl", "pat-"), 12, True),
    (_join("ya", "29."), 12, True),
    (_join("hf", "_"), 12, False),
    (_join("np", "m_"), 12, False),
    (_join("mf", "a."), 40, False),
)
_TOKEN_PREFIX_META = {prefix: (min_tail, allow_dots) for prefix, min_tail, allow_dots in _TOKEN_PREFIXES}
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    + "|".join(
        re.escape(prefix) for prefix, _, _ in sorted(_TOKEN_PREFIXES, key=lambda item: len(item[0]), reverse=True)
    )
    + r")"
)
_DISCORD_RE = re.compile(r"(?<![A-Za-z0-9_.-])[MNO][A-Za-z0-9_-]{18,32}\.[A-Za-z0-9_-]{5,8}\.[A-Za-z0-9_-]{20,45}")
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")

_AUTH_HEADER_NAMES = frozenset(("authorization", "proxy-authorization"))
_SENSITIVE_HEADERS = frozenset(
    (
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "private-token",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "x-secret-key",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
        "x-goog-signature",
        "x-goog-credential",
        "x-gitlab-token",
        "x-github-token",
        "x-vault-token",
        "x-functions-key",
        "ocp-apim-subscription-key",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-slack-signature",
    )
)
_KNOWN_AUTH_SCHEMES = frozenset(
    (
        "bearer",
        "basic",
        "digest",
        "hawk",
        "oauth",
        "negotiate",
        "ntlm",
        "aws4-hmac-sha256",
        "dpop",
        "token",
    )
)
_SENSITIVE_KV_KEYS = frozenset(
    (
        "api_key",
        "apikey",
        "x_api_key",
        "api_token",
        "apitoken",
        "api_secret",
        "apisecret",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "x_auth_token",
        "x_access_token",
        "refresh_token",
        "refreshtoken",
        "id_token",
        "idtoken",
        "session_token",
        "sessiontoken",
        "csrf_token",
        "csrftoken",
        "xsrf_token",
        "x_xsrf_token",
        "bearer_token",
        "bot_token",
        "private_token",
        "webhook_secret",
        "client_secret",
        "clientsecret",
        "private_key",
        "privatekey",
        "signing_key",
        "signingkey",
        "secret_key",
        "secretkey",
        "master_key",
        "encryption_key",
        "auth_secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "session_id",
        "sessionid",
        "aws_access_key_id",
        "awsaccesskeyid",
        "aws_secret_access_key",
        "aws_session_token",
        "x_amz_security_token",
        "x_amz_signature",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
        "x_ms_sig",
        "x_signature",
        "x_hub_signature",
        "x_hub_signature_256",
        "x_slack_signature",
        "x_gitlab_token",
        "x_github_token",
        "x_vault_token",
        "x_functions_key",
        "ocp_apim_subscription_key",
        "oauth_token",
        "oauth_token_secret",
        "oauth_signature",
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "x_csrf_token",
        "x_session_token",
        "x_secret_key",
        "token",
        "secret",
    )
)
_QUERY_ONLY_KEYS = frozenset(
    (
        "key",
        "auth",
        "sig",
        "signature",
        "hmac",
        "code",
        "auth_code",
        "authorization_code",
        "device_code",
        "access_code",
        "otp",
        "totp",
        "pass",
        "cred",
        "creds",
        "credential",
        "credentials",
        "jwt",
        "sid",
    )
)
_CLI_SECRET_FLAGS = frozenset(
    (
        "token",
        "api_key",
        "apikey",
        "api_token",
        "apitoken",
        "api_secret",
        "apisecret",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "refresh_token",
        "refreshtoken",
        "id_token",
        "idtoken",
        "session_token",
        "sessiontoken",
        "csrf_token",
        "csrftoken",
        "xsrf_token",
        "bearer_token",
        "bot_token",
        "private_token",
        "vault_token",
        "gitlab_token",
        "github_token",
        "webhook_secret",
        "client_secret",
        "clientsecret",
        "private_key",
        "privatekey",
        "signing_key",
        "signingkey",
        "secret_key",
        "secretkey",
        "master_key",
        "encryption_key",
        "auth_secret",
        "secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
    )
)
_CLI_USER_FLAGS = frozenset(("u", "user", "proxy_user"))
_CLI_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_.-])(--?[A-Za-z][A-Za-z0-9_-]{0,39}|-[uU])(?:[ \t]+|=|(?=[\"']))")
_BARE_USERINFO_SKIP_PREFIXES = frozenset(("mailto", "sip", "sips", "xmpp", "acct", "urn"))
_BARE_USERINFO_LEFT_STOPS = frozenset(
    (" ", "\t", "\n", "\r", '"', "'", "(", ")", "[", "]", "{", "}", "<", ">", ",", ";", "&", "?", "#", "=", "/", "\\")
)
_BARE_USERINFO_RIGHT_STOPS = frozenset(
    (" ", "\t", "\n", "\r", '"', "'", "(", ")", "[", "]", "{", "}", "<", ">", ",", ";", "&", "?", "#", "/", "\\")
)
_KV_KEY_PATTERN = "|".join(
    re.escape(key).replace("_", "[_-]")
    for key in sorted(
        {k.replace("-", "_") for k in _SENSITIVE_HEADERS | _SENSITIVE_KV_KEYS | _QUERY_ONLY_KEYS},
        key=len,
        reverse=True,
    )
)
_KV_CANDIDATE_PLAIN_RE = re.compile(rf"(?:{_KV_KEY_PATTERN})(?:\\\"|[\"'])?[ \t]*(?P<sep>[:=])")
_KV_CANDIDATE_PCT_RE = re.compile(rf"(?:{_KV_KEY_PATTERN})(?:\\\"|[\"'])?[ \t]*(?P<sep>[:=]|%3d|%253d)")
_MATRIX_KEYS = frozenset(("jsessionid", "phpsessid", "aspsessionid", "session_id", "sessionid", "sid"))
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_KEY_CHAR_SET = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
_QUERY_DELIM_SEPS = ("?", "&", ";", "#")
_ENCODED_QUERY_DELIMS = ("%2523", "%2526", "%253b", "%253f", "%23", "%26", "%3b", "%3f")
_URI_PLAIN_NEEDLES = (("://", True), ("//", False))
_URI_ALL_NEEDLES = (
    ("%253a%252f%252f", True),
    ("%252f%252f", False),
    ("%3a%2f%2f", True),
    ("%2f%2f", False),
    ("%3a//", True),
    (":%2f%2f", True),
    ("://", True),
    ("//", False),
)
_URI_SCHEME_PLAIN_NEEDLES = ("://",)
_URI_SCHEME_ALL_NEEDLES = ("%253a%252f%252f", "%3a%2f%2f", "%3a//", ":%2f%2f", "://")
_URI_DBL_PREV_PLAIN = frozenset(("", " ", "\t", "\n", "\r", "=", '"', "'", "(", "[", "<", ",", ";", "&", "?", "#"))
_URI_DBL_PREV_PCT = (
    "%2520",
    "%2509",
    "%250a",
    "%250d",
    "%253d",
    "%2522",
    "%2527",
    "%2528",
    "%255b",
    "%253c",
    "%252c",
    "%253b",
    "%2526",
    "%253f",
    "%2523",
    "%20",
    "%09",
    "%0a",
    "%0d",
    "%3d",
    "%22",
    "%27",
    "%28",
    "%5b",
    "%3c",
    "%2c",
    "%3b",
    "%26",
    "%3f",
    "%23",
)
_ENCODED_URI_HARD_STOPS = (
    "%2520",
    "%2509",
    "%250a",
    "%250d",
    "%2522",
    "%2527",
    "%253c",
    "%253e",
    "%2529",
    "%257d",
    "%253f",
    "%2523",
    "%252c",
    "%2526",
    "%253b",
    "%20",
    "%09",
    "%0a",
    "%0d",
    "%22",
    "%27",
    "%3c",
    "%3e",
    "%29",
    "%7d",
    "%3f",
    "%23",
    "%2c",
    "%26",
    "%3b",
)
_HARD_URI_STOPS = frozenset((" ", "\t", "\n", "\r", '"', "'", ">", "<", ")", "}", "?", "#", ","))
_HARD_TOKEN_STOPS = frozenset((" ", "\t", "\n", "\r", "&", ";", "#", ",", "}", ")", ">", "<", '"', "'"))


class _CachedFinder:
    """Cache next occurrence per needle so forward scans stay strictly O(N)."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._cache: dict[str, int] = {}

    def find(self, needle: str, start: int) -> int:
        pos = self._cache.get(needle)
        if pos == -1:
            return -1
        if pos is None or pos < start:
            pos = self._text.find(needle, start)
            self._cache[needle] = pos
        return pos


def _has_forbidden_chars(value: str, *, allow_newlines: bool = False) -> bool:
    if "\x00" in value:
        return True
    if "\x1b" in value:
        return True
    for ch in value:
        if allow_newlines and ch in ("\n", "\r", "\t"):
            continue
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _validate_exact_str(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int = _MAX_PATH_LEN,
) -> str:
    if not isinstance(value, str) or type(value) is not str:
        raise ValueError(f"{label} must be an exact str")
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds max length {max_len}")
    if not allow_empty and not value:
        raise ValueError(f"{label} must not be empty")
    if _has_forbidden_chars(value):
        raise ValueError(f"{label} contains forbidden control or format characters")
    return value


def _validate_home(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    raw = env.get("HOME")
    home = _validate_exact_str(raw, "HOME", allow_empty=False, max_len=_MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    path = Path(home)
    if ".." in path.parts:
        raise ValueError("HOME must not contain path traversal segments")
    return path


def _validate_path(path: Path, label: str, *, require_abs: bool = True) -> Path:
    raw = str(path)
    _validate_exact_str(raw, label, allow_empty=False, max_len=_MAX_PATH_LEN)
    if require_abs and not os.path.isabs(raw):
        raise ValueError(f"{label} must be an absolute path")
    if ".." in path.parts:
        raise ValueError(f"{label} must not contain path traversal segments")
    return path


def _validate_host(value: object, label: str = "host") -> str:
    host = _validate_exact_str(value, label, allow_empty=False, max_len=128)
    if host.startswith("-") or ".." in host or "/" in host or "\\" in host:
        raise ValueError(f"{label} is not a valid host identifier")
    if not _HOST_ITEM_RE.match(host):
        raise ValueError(f"{label} contains invalid characters")
    return host


def _is_valid_host(value: object) -> bool:
    try:
        _validate_host(value)
    except ValueError:
        return False
    return True


def _validate_limit(value: object, label: str = "--limit") -> str:
    raw = _validate_exact_str(value, label, allow_empty=False, max_len=2048)
    items = raw.split(",")
    validated: list[str] = []
    for item in items:
        validated.append(_validate_host(item, label=label))
    return ",".join(validated)


def _validate_limit_env(value: object) -> str | None:
    raw = _validate_exact_str(value, "HOSTS", allow_empty=True, max_len=2048)
    parts = [part for part in raw.replace(",", " ").split() if part]
    if not parts:
        return None
    return ",".join(_validate_host(part, label="HOSTS") for part in parts)


def _validate_package_name(value: object) -> str:
    pkg = _validate_exact_str(value, "package", allow_empty=False, max_len=128)
    if pkg.startswith("-") or ".." in pkg or "/" in pkg or "\\" in pkg:
        raise ValueError("package name contains forbidden prefix or traversal")
    if not _PACKAGE_NAME_RE.match(pkg):
        raise ValueError("package name contains invalid characters")
    return pkg


def _validate_package_entry(value: object) -> str:
    entry = _validate_exact_str(value, "upgraded_package", allow_empty=False, max_len=256)
    if entry.startswith("-") or ".." in entry or "/" in entry or "\\" in entry:
        raise ValueError("package entry contains forbidden prefix or traversal")
    parts = entry.split(" ")
    if len(parts) == 1:
        return _validate_package_name(parts[0])
    if len(parts) == 2:
        name = _validate_package_name(parts[0])
        ver = parts[1]
        if ver.startswith("-") or ".." in ver or not _PACKAGE_VER_RE.match(ver):
            raise ValueError("package version contains invalid characters")
        return f"{name} {ver}"
    raise ValueError("package entry has unexpected format")


def _parse_timeout_env(name: str, default: int, *, minimum: int = 1, maximum: int = _MAX_TIMEOUT_SEC) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    text = _validate_exact_str(raw, name, allow_empty=False, max_len=16)
    if not _TIMEOUT_RE.match(text):
        raise ValueError(f"{name} must be a positive integer")
    value = int(text)
    if value < minimum or value > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _build_subprocess_env(environ: Mapping[str, str], *, extra_path_prefix: str = "") -> dict[str, str]:
    safe: dict[str, str] = {}
    for key, val in environ.items():
        if not isinstance(key, str) or type(key) is not str:
            continue
        if not isinstance(val, str) or type(val) is not str:
            continue
        if key not in _ALLOWED_ENV_KEYS or not _ENV_KEY_RE.match(key):
            continue
        if _has_forbidden_chars(key) or _has_forbidden_chars(val):
            continue
        if key == "HOME" and (not val or not os.path.isabs(val) or ".." in Path(val).parts):
            continue
        safe[key] = val
    if extra_path_prefix:
        base_path = safe.get("PATH", "/usr/bin:/bin")
        if not base_path.startswith(extra_path_prefix + ":"):
            safe["PATH"] = f"{extra_path_prefix}:{base_path}"
    return safe


def _strip_escape_sequences(text: str) -> str:
    """Strip OSC/DCS/SOS/PM/APC/CSI/C1 escape sequences in O(N) time."""
    if "\x1b" not in text and (text.isascii() or not any("\x80" <= ch <= "\x9f" for ch in text)):
        return text
    out: list[str] = []
    finder = _CachedFinder(text)
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\x1b" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "]":
                bel = finder.find("\x07", i + 2)
                st = finder.find("\x1b\\", i + 2)
                nl = finder.find("\n", i + 2)
                end = -1
                end_len = 0
                if bel != -1 and (nl == -1 or bel < nl):
                    end = bel
                    end_len = 1
                if st != -1 and (nl == -1 or st < nl) and (end == -1 or st < end):
                    end = st
                    end_len = 2
                if end != -1:
                    i = end + end_len
                    continue
                i += 2
                continue
            if nxt in ("P", "X", "^", "_"):
                st = finder.find("\x1b\\", i + 2)
                nl = finder.find("\n", i + 2)
                if st != -1 and (nl == -1 or st < nl):
                    i = st + 2
                    continue
                i += 2
                continue
        elif ch == "\x9d":
            bel = finder.find("\x07", i + 1)
            st = finder.find("\x9c", i + 1)
            nl = finder.find("\n", i + 1)
            end = -1
            if bel != -1 and (nl == -1 or bel < nl):
                end = bel
            if st != -1 and (nl == -1 or st < nl) and (end == -1 or st < end):
                end = st
            if end != -1:
                i = end + 1
                continue
            i += 1
            continue
        elif ch in ("\x90", "\x98", "\x9e", "\x9f"):
            st = finder.find("\x9c", i + 1)
            nl = finder.find("\n", i + 1)
            if st != -1 and (nl == -1 or st < nl):
                i = st + 1
                continue
            i += 1
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    cleaned = _CSI_RE.sub("", cleaned)
    cleaned = _ESC_2BYTE_RE.sub("", cleaned)
    return cleaned


def _strip_controls_and_ansi(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = _strip_escape_sequences(normalized)
    if stripped.isascii():
        return _ASCII_CTRL_RE.sub("", stripped)
    out: list[str] = []
    for ch in stripped:
        if ch in ("\n", "\t"):
            out.append(ch)
            continue
        if ch == "\x1b" or ch == "\x00":
            continue
        cat = unicodedata.category(ch)
        if cat in ("Zl", "Zp"):
            out.append("\n")
            continue
        if cat in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        out.append(ch)
    return "".join(out)


def _redact_pem(text: str) -> str:
    if "-----" not in text:
        return text
    lower = text.translate(_ASCII_LOWER)
    needle = "-----begin "
    finder = _CachedFinder(lower)
    pos = finder.find(needle, 0)
    if pos == -1:
        return text
    out: list[str] = []
    emit = 0
    n = len(text)
    while pos != -1:
        hdr_start = pos + len(needle)
        nl = finder.find("\n", hdr_start)
        close = finder.find("-----", hdr_start)
        if close == -1 or (nl != -1 and close > nl) or (close - hdr_start) > 80:
            pos = finder.find(needle, hdr_start)
            continue
        label = text[hdr_start:close]
        upper_label = label.upper()
        is_secret_block = (
            "PRIVATE" in upper_label
            or "SECRET" in upper_label
            or "TOKEN" in upper_label
            or ("KEY" in upper_label and "PUBLIC KEY" not in upper_label)
        )
        if not is_secret_block or not _PEM_LABEL_RE.match(label):
            pos = finder.find(needle, close + 5)
            continue
        after_hdr = close + 5
        end_marker = f"-----end {label.translate(_ASCII_LOWER)}-----"
        end_pos = finder.find("-----end ", after_hdr)
        block_end = -1
        while end_pos != -1:
            if lower.startswith(end_marker, end_pos):
                block_end = end_pos + len(end_marker)
                break
            end_pos = finder.find("-----end ", end_pos + 9)
        if block_end == -1:
            blank = finder.find("\n\n", after_hdr)
            block_end = blank if blank != -1 else n
        out.append(text[emit:pos])
        out.append(_RED)
        emit = block_end
        pos = finder.find(needle, emit)
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _redact_slack_webhooks(text: str) -> str:
    lower = text.translate(_ASCII_LOWER)
    if "hooks." not in lower:
        return text
    finder = _CachedFinder(lower)
    candidates: list[tuple[int, int]] = []
    for prefix in _SLACK_HOOK_PREFIXES:
        pos = finder.find(prefix, 0)
        if pos != -1:
            candidates.append((pos, len(prefix)))
    if not candidates:
        return text
    out: list[str] = []
    emit = 0
    n = len(text)
    i = 0
    while i < n:
        best_pos = -1
        best_len = 0
        for prefix in _SLACK_HOOK_PREFIXES:
            pos = finder.find(prefix, i)
            if pos != -1 and (best_pos == -1 or pos < best_pos):
                best_pos = pos
                best_len = len(prefix)
        if best_pos == -1:
            break
        val_start = best_pos + best_len
        j = val_start
        while j < n and text[j] not in _HARD_TOKEN_STOPS and text[j] not in ("?",):
            j += 1
        out.append(text[emit:val_start])
        out.append(_RED)
        emit = j
        i = j
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _starts_encoded_uri_stop(lower: str, pos: int) -> bool:
    code = lower[pos + 1 : pos + 3]
    if code not in (
        "20",
        "09",
        "0a",
        "0d",
        "22",
        "27",
        "3c",
        "3e",
        "29",
        "7d",
        "3f",
        "23",
        "2c",
        "26",
        "3b",
        "25",
    ):
        return False
    if code != "25":
        return True
    return lower.startswith(_ENCODED_URI_HARD_STOPS, pos)


def _peek_uri_ws_end(text: str, lower: str, pos: int, limit: int, has_pct: bool) -> int:
    j = pos
    while j < limit:
        ch = text[j]
        if ch in (" ", "\t"):
            j += 1
            continue
        if has_pct and ch == "%":
            if lower.startswith(("%20", "%09"), j):
                j += 3
                continue
            if lower.startswith(("%2520", "%2509"), j):
                j += 5
                continue
        break
    return j


def _skip_after_red_ws(text: str, lower: str, ws_end: int, limit: int, has_pct: bool) -> int:
    if ws_end >= limit:
        return -1
    if text.startswith(_RED, ws_end):
        return ws_end
    scan_start = ws_end
    if text.startswith("//", scan_start):
        scan_start += 2
        while scan_start < limit and text[scan_start] == "/":
            scan_start += 1
        scan_start = _peek_uri_ws_end(text, lower, scan_start, limit, has_pct)
        if scan_start >= limit:
            return -1
        if text.startswith(_RED, scan_start):
            return scan_start
    j = scan_start
    while j < limit:
        ch = text[j]
        if ch in _HARD_URI_STOPS:
            break
        if has_pct and ch == "%" and _starts_encoded_uri_stop(lower, j):
            break
        if ch == "@":
            return scan_start
        if has_pct and ch == "%" and lower.startswith(("%40", "%2540"), j):
            return scan_start
        j += 1
    after_tok = _peek_uri_ws_end(text, lower, j, limit, has_pct)
    if after_tok > j and after_tok < limit:
        if text[after_tok] == "@" or (has_pct and lower.startswith(("%40", "%2540"), after_tok)):
            return after_tok
    return -1


def _find_uri_hard_end(text: str, lower: str, start: int, finder: _CachedFinder, has_pct: bool) -> int:
    n = len(text)
    limit = n
    next_scheme = -1
    scheme_needles = _URI_SCHEME_ALL_NEEDLES if has_pct else _URI_SCHEME_PLAIN_NEEDLES
    for needle in scheme_needles:
        pos = finder.find(needle, start)
        if pos != -1 and (next_scheme == -1 or pos < next_scheme):
            next_scheme = pos
    if next_scheme != -1:
        k = next_scheme
        floor = max(start, next_scheme - 32)
        while k > floor and text[k - 1] in _SCHEME_CHARS:
            k -= 1
        limit = k
    bracket_depth = 0
    j = start
    while j < limit:
        ch = text[j]
        if ch == "[" and text.startswith(_RED, j):
            j += len(_RED)
            if j < limit and text[j] == "/" and text.startswith("//", j):
                sl_end = j + 2
                while sl_end < limit and text[sl_end] == "/":
                    sl_end += 1
                ws_end = _peek_uri_ws_end(text, lower, sl_end, limit, has_pct)
                if ws_end > sl_end:
                    cont = _skip_after_red_ws(text, lower, ws_end, limit, has_pct)
                    if cont != -1:
                        j = cont
                        continue
                    return j
                j = sl_end
                continue
            ws_end = _peek_uri_ws_end(text, lower, j, limit, has_pct)
            if ws_end > j:
                cont = _skip_after_red_ws(text, lower, ws_end, limit, has_pct)
                if cont != -1:
                    j = cont
                    continue
                return j
            continue
        if ch == "/" and text.startswith("//", j):
            sl_end = j + 2
            while sl_end < limit and text[sl_end] == "/":
                sl_end += 1
            ws_end = _peek_uri_ws_end(text, lower, sl_end, limit, has_pct)
            if ws_end > sl_end:
                cont = _skip_after_red_ws(text, lower, ws_end, limit, has_pct)
                if cont != -1 and text.startswith(_RED, cont):
                    j = cont
                    continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            else:
                nxt = text[j + 1] if j + 1 < n else ""
                if nxt == "" or nxt in _HARD_URI_STOPS or nxt == "]":
                    return j
        elif ch in _HARD_URI_STOPS:
            return j
        elif has_pct and ch == "%" and _starts_encoded_uri_stop(lower, j):
            return j
        j += 1
    return limit


def _rfind_last_at(text: str, lower: str, start: int, end: int, has_pct: bool) -> tuple[int, int]:
    best_pos = text.rfind("@", start, end)
    best_len = 1 if best_pos != -1 else 0
    if has_pct:
        p1 = lower.rfind("%40", start, end)
        if p1 > best_pos:
            best_pos = p1
            best_len = 3
        p2 = lower.rfind("%2540", start, end)
        if p2 > best_pos:
            best_pos = p2
            best_len = 5
    return best_pos, best_len


def _has_dbl_slash_prev(text: str, lower: str, pos: int, has_pct: bool) -> bool:
    if pos == 0:
        return True
    prev = text[pos - 1]
    if prev in _URI_DBL_PREV_PLAIN:
        return True
    if has_pct:
        for enc in _URI_DBL_PREV_PCT:
            elen = len(enc)
            if pos >= elen and lower[pos - elen : pos] == enc:
                return True
    return False


def _redact_uris(text: str, lower: str | None = None) -> str:
    has_pct = "%" in text
    has_lit_at = "@" in text
    if not has_lit_at:
        if not has_pct:
            return text
        if lower is None:
            lower = text.translate(_ASCII_LOWER)
        if "%40" not in lower and "%2540" not in lower:
            return text
    if "://" not in text and "//" not in text:
        if not has_pct:
            return text
        if lower is None:
            lower = text.translate(_ASCII_LOWER)
        if "%2f%2f" not in lower and "%252f%252f" not in lower:
            return text
    if has_pct:
        scan_lower = text.translate(_ASCII_LOWER) if lower is None else lower
    else:
        scan_lower = text
    needles = _URI_ALL_NEEDLES if has_pct else _URI_PLAIN_NEEDLES
    finder = _CachedFinder(scan_lower)
    out: list[str] = []
    emit = 0
    n = len(text)
    i = 0
    while i < n:
        best_pos = -1
        best_len = 0
        best_is_scheme = False
        for needle, is_scheme in needles:
            pos = finder.find(needle, i)
            if pos == -1:
                continue
            nlen = len(needle)
            if best_pos == -1 or pos < best_pos or (pos == best_pos and nlen > best_len):
                best_pos = pos
                best_len = nlen
                best_is_scheme = is_scheme
        if best_pos == -1:
            break
        if best_is_scheme:
            k = best_pos
            floor = max(emit, best_pos - 32)
            while k > floor and text[k - 1] in _SCHEME_CHARS:
                k -= 1
            if k < best_pos and text[k].isalpha():
                auth_start = best_pos + best_len
                hard_end = _find_uri_hard_end(text, scan_lower, auth_start, finder, has_pct)
                at_pos, at_len = _rfind_last_at(text, scan_lower, auth_start, hard_end, has_pct)
                if at_pos != -1:
                    out.append(text[emit:auth_start])
                    out.append(_RED)
                    out.append(text[at_pos : at_pos + at_len])
                    emit = at_pos + at_len
                    i = emit
                    continue
                i = max(auth_start, hard_end)
                continue
            i = best_pos + best_len
            continue
        if _has_dbl_slash_prev(text, scan_lower, best_pos, has_pct):
            auth_start = best_pos + best_len
            scan_start = auth_start
            ws_end = _peek_uri_ws_end(text, scan_lower, auth_start, n, has_pct)
            if ws_end > auth_start:
                if text.startswith(_RED, ws_end):
                    scan_start = ws_end
                else:
                    i = auth_start
                    continue
            hard_end = _find_uri_hard_end(text, scan_lower, scan_start, finder, has_pct)
            at_pos, at_len = _rfind_last_at(text, scan_lower, scan_start, hard_end, has_pct)
            if at_pos != -1:
                out.append(text[emit:auth_start])
                out.append(_RED)
                out.append(text[at_pos : at_pos + at_len])
                emit = at_pos + at_len
                i = emit
                continue
            i = max(auth_start, hard_end)
            continue
        i = best_pos + best_len
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _extract_key_before_sep(
    lower: str,
    sep_pos: int,
    emit_floor: int,
    *,
    has_pct: bool = True,
) -> tuple[str, str, str, bool]:
    """Return (raw_key, normalized_key, key_quote, is_query_context) before sep_pos."""
    j = sep_pos
    while j > emit_floor and lower[j - 1] in (" ", "\t"):
        j -= 1
    key_quote = ""
    if j >= emit_floor + 2 and lower[j - 2 : j] == '\\"':
        key_quote = '\\"'
        j -= 2
    elif j > emit_floor and lower[j - 1] in ('"', "'"):
        key_quote = lower[j - 1]
        j -= 1
    key_end = j
    floor = max(emit_floor, key_end - 80)
    if not has_pct:
        while j > floor and lower[j - 1] in _KEY_CHAR_SET:
            j -= 1
        if j == key_end:
            return "", "", "", False
        key_start = j
        raw_key = lower[key_start:key_end]
        norm_key = raw_key
    else:
        parts: list[str] = []
        while j > floor:
            ch = lower[j - 1]
            if ch in ("3", "6", "b", "f"):
                if j - 5 >= floor and lower[j - 5] == "%":
                    tail5 = lower[j - 5 : j]
                    if tail5 == "%255f":
                        parts.append("_")
                        j -= 5
                        continue
                    if tail5 in ("%2523", "%2526", "%253b", "%253f"):
                        break
                if j - 3 >= floor and lower[j - 3] == "%":
                    tail3 = lower[j - 3 : j]
                    if tail3 == "%5f":
                        parts.append("_")
                        j -= 3
                        continue
                    if tail3 in ("%23", "%26", "%3b", "%3f"):
                        break
            elif ch == "d":
                if j - 5 >= floor and lower[j - 5 : j] == "%252d":
                    parts.append("-")
                    j -= 5
                    continue
                if j - 3 >= floor and lower[j - 3 : j] == "%2d":
                    parts.append("-")
                    j -= 3
                    continue
            if ch in _KEY_CHAR_SET:
                parts.append(ch)
                j -= 1
                continue
            break
        if not parts:
            return "", "", "", False
        key_start = j
        raw_key = lower[key_start:key_end]
        norm_key = "".join(reversed(parts))
    if key_quote:
        qlen = len(key_quote)
        if key_start < emit_floor + qlen or lower[key_start - qlen : key_start] != key_quote:
            return "", "", "", False
        before_pos = key_start - qlen
    else:
        before_pos = key_start
    if before_pos == 0:
        return raw_key, norm_key, key_quote, False
    prev = lower[before_pos - 1]
    if prev in _QUERY_DELIM_SEPS:
        return raw_key, norm_key, key_quote, True
    if has_pct and prev in ("3", "6", "b", "f"):
        for enc in _ENCODED_QUERY_DELIMS:
            elen = len(enc)
            if before_pos >= elen and lower[before_pos - elen : before_pos] == enc:
                return raw_key, norm_key, key_quote, True
    if prev in (" ", "\t", "\n", "\r", ",", "|", "{", "(", "[", '"', "'", "/", "\\", "<", ">"):
        return raw_key, norm_key, key_quote, False
    if key_quote == '\\"' and before_pos >= 2 and lower[before_pos - 2 : before_pos] in ("\\n", "\\r", "\\t"):
        return raw_key, norm_key, key_quote, False
    return "", "", "", False


def _consume_quoted_value(text: str, quote_pos: int, quote: str, finder: _CachedFinder) -> int:
    """Scan past a quoted value (supporting ``\"`` JSON-escaped quotes)."""
    n = len(text)
    if quote == '\\"':
        j = quote_pos + 2
        while j < n:
            if text[j] == "\n":
                return j
            if text[j] == "\\":
                bs_start = j
                while j < n and text[j] == "\\":
                    j += 1
                bs_count = j - bs_start
                if j < n and text[j] == '"':
                    if bs_count == 1:
                        return bs_start
                    j += 1
                    continue
                if bs_count == 1 and j < n and text[j] in ("n", "r"):
                    return bs_start
                if j < n:
                    j += 1
                continue
            j += 1
        return n
    j = quote_pos + 1
    while j < n:
        ch = text[j]
        if ch == "\n":
            return j
        if ch == "\\":
            j += 2
            continue
        if ch == quote:
            return j
        j += 1
    return n


def _consume_header_eol(text: str, val_start: int, finder: _CachedFinder) -> int:
    n = len(text)
    end = finder.find("\n", val_start)
    if end == -1:
        return n
    while end < n and text[end] == "\n":
        ls = end + 1
        if ls >= n or text[ls] not in (" ", "\t"):
            break
        while ls < n and text[ls] in (" ", "\t"):
            ls += 1
        if ls >= n or text[ls] == "\n":
            end = ls
            continue
        if _NEW_HEADER_LINE_RE.match(text[ls : min(ls + 48, n)]):
            break
        nxt = finder.find("\n", ls)
        if nxt == -1:
            return n
        end = nxt
    return end


def _consume_unquoted_token_value(
    text: str,
    lower: str,
    val_start: int,
    *,
    is_matrix: bool,
    key_after_bracket: bool,
) -> int:
    n = len(text)
    j = val_start
    if text.startswith("//", j):
        j += 2
        while j < n and text[j] == "/":
            j += 1
        ws_after_sl = j
        while ws_after_sl < n and text[ws_after_sl] in (" ", "\t"):
            ws_after_sl += 1
        if ws_after_sl > j and text.startswith(_RED, ws_after_sl):
            j = ws_after_sl
        while j < n and text.startswith(_RED, j):
            j += len(_RED)
            ws_end = j
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end == j or ws_end >= n:
                break
            if text.startswith(_RED, ws_end):
                j = ws_end
                continue
            if text.startswith("//", ws_end):
                sl = ws_end + 2
                while sl < n and text[sl] == "/":
                    sl += 1
                while sl < n and text[sl] in (" ", "\t"):
                    sl += 1
                if sl < n and text[sl] not in _HARD_TOKEN_STOPS:
                    j = sl
                    continue
                break
            peek_end = ws_end
            has_kv_delim = False
            while peek_end < n and text[peek_end] not in _HARD_TOKEN_STOPS:
                if text[peek_end] in ("=", ":"):
                    has_kv_delim = True
                    break
                peek_end += 1
            if peek_end > ws_end and not has_kv_delim:
                j = peek_end
            break
    bracket_depth = 0
    while j < n:
        ch = text[j]
        if ch == "[":
            bracket_depth += 1
            j += 1
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                j += 1
                continue
            nxt = text[j + 1] if j + 1 < n else ""
            if key_after_bracket or nxt == "" or nxt in _HARD_TOKEN_STOPS:
                return j
            j += 1
            continue
        if ch in (" ", "\t", "\n", "\r"):
            return j
        if bracket_depth == 0:
            if ch in ("&", ";", "#", ",", "}", ")", ">", "<"):
                return j
            if is_matrix and ch == "/":
                return j
            if ch == "\\" and j + 1 < n and text[j + 1] == '"':
                nxt = text[j + 2] if j + 2 < n else ""
                if nxt == "" or nxt in _HARD_TOKEN_STOPS or nxt == ":" or nxt == "]":
                    return j
            if ch in ('"', "'"):
                nxt = text[j + 1] if j + 1 < n else ""
                if nxt == "" or nxt in _HARD_TOKEN_STOPS or nxt == ":" or nxt == "]":
                    return j
                j += 1
                continue
            if ch == "%":
                hit = False
                for enc in _ENCODED_QUERY_DELIMS:
                    if lower.startswith(enc, j):
                        hit = True
                        break
                if hit:
                    return j
        j += 1
    return n


def _auth_replacement(text: str, lower: str, val_start: int, val_end: int, *, is_auth_hdr: bool) -> str:
    if not is_auth_hdr:
        return _RED
    ws = lower.find(" ", val_start, val_end)
    tab = lower.find("\t", val_start, val_end)
    sp = -1
    if ws != -1:
        sp = ws
    if tab != -1 and (sp == -1 or tab < sp):
        sp = tab
    if sp != -1:
        scheme_lower = lower[val_start:sp]
        if scheme_lower in _KNOWN_AUTH_SCHEMES:
            return f"{text[val_start:sp]} {_RED}"
    return _RED


def _redact_bare_userinfo(text: str) -> str:
    """Redact bare user:pass@host credentials without a URI scheme in O(N) time."""
    if "@" not in text or ":" not in text:
        return text
    n = len(text)
    out: list[str] = []
    emit = 0
    seg_floor = 0
    i = 0
    while i < n:
        at_pos = text.find("@", i)
        if at_pos == -1:
            break
        left = at_pos
        while left > seg_floor and text[left - 1] not in _BARE_USERINFO_LEFT_STOPS:
            left -= 1
        colon = text.find(":", left, at_pos)
        if colon == -1 or colon == left:
            seg_floor = at_pos + 1
            i = seg_floor
            continue
        right = at_pos + 1
        last_at = at_pos
        while right < n and text[right] not in _BARE_USERINFO_RIGHT_STOPS:
            if text[right] == "@":
                last_at = right
            right += 1
        if right < n and text[right] == "[" and right == last_at + 1:
            bracket_end = text.find("]", right + 1, min(n, right + 64))
            if (
                bracket_end != -1
                and " " not in text[right + 1 : bracket_end]
                and "\n" not in text[right + 1 : bracket_end]
            ):
                right = bracket_end + 1
        prefix_lower = text[left:colon].translate(_ASCII_LOWER)
        if prefix_lower in _BARE_USERINFO_SKIP_PREFIXES:
            seg_floor = right
            i = max(last_at + 1, right)
            continue
        host_start = last_at + 1
        if host_start >= right or not (text[host_start].isalnum() or text[host_start] == "["):
            seg_floor = right
            i = max(host_start, right)
            continue
        out.append(text[emit:left])
        out.append(_RED)
        out.append("@")
        emit = host_start
        seg_floor = emit
        i = emit
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _iter_kv_seps(lower: str, has_pct: bool) -> list[tuple[int, int]] | None:
    """Return candidate (sep_pos, sep_len) pairs via fast C regex when keys lack %5f/%2d."""
    if has_pct and ("%5f" in lower or "%255f" in lower or "%2d" in lower or "%252d" in lower):
        return None
    pattern = _KV_CANDIDATE_PCT_RE if has_pct else _KV_CANDIDATE_PLAIN_RE
    return [(m.start("sep"), m.end("sep") - m.start("sep")) for m in pattern.finditer(lower)]


def _redact_headers_and_kv(text: str, lower: str | None = None) -> str:
    has_colon = ":" in text
    has_eq = "=" in text
    has_pct = "%" in text
    if not has_colon and not has_eq and not has_pct:
        return text
    if lower is None:
        lower = text.translate(_ASCII_LOWER)
    if not has_colon and not has_eq and "%3d" not in lower and "%253d" not in lower:
        return text
    fast_candidates = _iter_kv_seps(lower, has_pct)
    if fast_candidates is not None and not fast_candidates:
        return text
    finder = _CachedFinder(lower)
    out: list[str] = []
    emit = 0
    n = len(text)
    i = 0
    cand_idx = 0
    cand_len = len(fast_candidates) if fast_candidates is not None else 0
    pos_colon = lower.find(":", 0) if fast_candidates is None else -1
    pos_eq = lower.find("=", 0) if fast_candidates is None else -1
    pos_253d = lower.find("%253d", 0) if (fast_candidates is None and has_pct) else -1
    pos_3d = lower.find("%3d", 0) if (fast_candidates is None and has_pct) else -1
    while i < n:
        if fast_candidates is not None:
            while cand_idx < cand_len and fast_candidates[cand_idx][0] < i:
                cand_idx += 1
            if cand_idx >= cand_len:
                break
            sep_pos, sep_len = fast_candidates[cand_idx]
            cand_idx += 1
        else:
            if pos_colon != -1 and pos_colon < i:
                pos_colon = lower.find(":", i)
            if pos_eq != -1 and pos_eq < i:
                pos_eq = lower.find("=", i)
            if pos_253d != -1 and pos_253d < i:
                pos_253d = lower.find("%253d", i)
            if pos_3d != -1 and pos_3d < i:
                pos_3d = lower.find("%3d", i)
            sep_pos = -1
            sep_len = 0
            if pos_colon != -1:
                sep_pos = pos_colon
                sep_len = 1
            if pos_eq != -1 and (sep_pos == -1 or pos_eq < sep_pos):
                sep_pos = pos_eq
                sep_len = 1
            if pos_253d != -1 and (sep_pos == -1 or pos_253d < sep_pos):
                sep_pos = pos_253d
                sep_len = 5
            if pos_3d != -1 and (sep_pos == -1 or pos_3d < sep_pos):
                sep_pos = pos_3d
                sep_len = 3
            if sep_pos == -1:
                break
        sep = lower[sep_pos : sep_pos + sep_len]
        raw_key, norm_key, key_quote, is_query = _extract_key_before_sep(lower, sep_pos, emit, has_pct=has_pct)
        if not norm_key:
            i = sep_pos + sep_len
            continue
        lookup_key = norm_key.lstrip("-")
        hdr_key = lookup_key.replace("_", "-")
        kv_key = lookup_key.replace("-", "_")
        is_header = hdr_key in _SENSITIVE_HEADERS and sep == ":"
        is_kv = kv_key in _SENSITIVE_KV_KEYS or (is_query and kv_key in _QUERY_ONLY_KEYS)
        if not is_header and not is_kv:
            i = sep_pos + sep_len
            continue
        if is_kv and not is_header and sep == ":" and not key_quote:
            # Bare `token: foo` is still worth redacting for strictly secret keys,
            # while avoiding ordinary prose like `host: ok`.
            if kv_key not in _SENSITIVE_KV_KEYS:
                i = sep_pos + sep_len
                continue
        val_start = sep_pos + sep_len
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if val_start >= n:
            i = val_start
            continue
        is_auth_hdr = hdr_key in _AUTH_HEADER_NAMES
        if key_quote:
            if key_quote == '\\"' and text.startswith('\\"', val_start):
                inner_start = val_start + 2
                inner_end = _consume_quoted_value(text, val_start, '\\"', finder)
                repl = _auth_replacement(text, lower, inner_start, inner_end, is_auth_hdr=is_auth_hdr)
                out.append(text[emit:inner_start])
                out.append(repl)
                emit = inner_end
                i = min(n, inner_end + 2) if text.startswith('\\"', inner_end) else inner_end
                continue
            if key_quote in ('"', "'") and text[val_start] == key_quote:
                inner_start = val_start + 1
                inner_end = _consume_quoted_value(text, val_start, key_quote, finder)
                after = inner_end + 1 if inner_end < n and text[inner_end] == key_quote else inner_end
                peek = after
                while peek < n and text[peek] in (" ", "\t"):
                    peek += 1
                if peek < n and text[peek] not in (",", "}", "]", "\n", "\r"):
                    # Smuggled trailing content after quoted auth value.
                    smug_end = _consume_header_eol(text, peek, finder)
                    repl = _auth_replacement(text, lower, inner_start, smug_end, is_auth_hdr=is_auth_hdr)
                    out.append(text[emit:inner_start])
                    out.append(repl)
                    emit = smug_end
                    i = smug_end
                    continue
                repl = _auth_replacement(text, lower, inner_start, inner_end, is_auth_hdr=is_auth_hdr)
                out.append(text[emit:inner_start])
                out.append(repl)
                emit = inner_end
                i = after
                continue
        if is_header:
            val_end = _consume_header_eol(text, val_start, finder)
            repl = _auth_replacement(text, lower, val_start, val_end, is_auth_hdr=is_auth_hdr)
            out.append(text[emit:val_start])
            out.append(repl)
            emit = val_end
            i = val_end
            continue
        if text[val_start] in ('"', "'") and sep == "=":
            qch = text[val_start]
            inner_start = val_start + 1
            inner_end = _consume_quoted_value(text, val_start, qch, finder)
            after = inner_end + 1 if inner_end < n and text[inner_end] == qch else inner_end
            peek = after
            while peek < n and text[peek] in (" ", "\t"):
                peek += 1
            if peek < n and text[peek] not in _HARD_TOKEN_STOPS and text[peek] != "]":
                val_end = _consume_unquoted_token_value(
                    text,
                    lower,
                    val_start,
                    is_matrix=False,
                    key_after_bracket=False,
                )
                out.append(text[emit:val_start])
                out.append(_RED)
                emit = val_end
                i = val_end
                continue
            out.append(text[emit:inner_start])
            out.append(_RED)
            emit = inner_end
            i = after
            continue
        sep_left = sep_pos
        while sep_left > emit and lower[sep_left - 1] in (" ", "\t"):
            sep_left -= 1
        key_start = sep_left - len(raw_key)
        key_after_bracket = key_start > 0 and text[key_start - 1] == "["
        is_matrix = is_query and kv_key in _MATRIX_KEYS and key_start > 0 and text[key_start - 1] == ";"
        val_end = _consume_unquoted_token_value(
            text,
            lower,
            val_start,
            is_matrix=is_matrix,
            key_after_bracket=key_after_bracket,
        )
        out.append(text[emit:val_start])
        out.append(_RED)
        emit = val_end
        i = val_end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _redact_cli_flags(text: str, lower: str | None = None) -> str:
    """Redact CLI secret flags (--token, --api-key, --password, -u user:pass)."""
    if "-" not in text:
        return text
    if lower is None:
        lower = text.translate(_ASCII_LOWER)
    finder = _CachedFinder(lower)
    out: list[str] = []
    emit = 0
    n = len(text)
    for m in _CLI_FLAG_RE.finditer(text):
        if m.start() < emit:
            continue
        flag = m.group(1)
        norm = flag.lstrip("-").translate(_ASCII_LOWER).replace("-", "_")
        is_user_flag = norm in _CLI_USER_FLAGS
        if not is_user_flag and norm not in _CLI_SECRET_FLAGS:
            continue
        val_start = m.end()
        if val_start >= n or text[val_start] in ("\n", "\r"):
            continue
        if text.startswith('\\"', val_start):
            inner_start = val_start + 2
            inner_end = _consume_quoted_value(text, val_start, '\\"', finder)
            val_slice = text[inner_start:inner_end]
            replace_start, replace_end = inner_start, inner_end
        elif text[val_start] in ('"', "'"):
            qch = text[val_start]
            inner_start = val_start + 1
            inner_end = _consume_quoted_value(text, val_start, qch, finder)
            val_slice = text[inner_start:inner_end]
            replace_start, replace_end = inner_start, inner_end
        else:
            val_end = _consume_unquoted_token_value(
                text,
                lower,
                val_start,
                is_matrix=False,
                key_after_bracket=False,
            )
            val_slice = text[val_start:val_end]
            replace_start, replace_end = val_start, val_end
        if not val_slice or val_slice == _RED:
            continue
        if is_user_flag:
            colon = val_slice.find(":")
            if colon == -1 or "://" in val_slice or "/" in val_slice[:colon]:
                continue
        out.append(text[emit:replace_start])
        out.append(_RED)
        emit = replace_end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _consume_param_list_end(
    text: str,
    start: int,
    param_re: re.Pattern[str],
    *,
    stop_on_semicolon: bool = True,
) -> tuple[int, bool]:
    stops = (" ", "\t", ",", "\n", ";") if stop_on_semicolon else (" ", "\t", ",", "\n")
    n = len(text)
    j = start
    matched = False
    while j < n:
        if text[j] == "\n":
            break
        k = j
        while k < n and text[k] in (" ", "\t", ","):
            k += 1
        if k >= n or text[k] == "\n":
            break
        m = param_re.match(text[k : min(k + 24, n)])
        if not m:
            break
        matched = True
        j = k + m.end()
        if j < n and text[j] in ('"', "'"):
            q = text[j]
            j += 1
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == q:
                    j += 1
                    break
                j += 1
        else:
            while j < n and text[j] not in stops:
                j += 1
    return j, matched


def _redact_standalone_auth(text: str, lower: str | None = None) -> str:
    if lower is None:
        lower = text.translate(_ASCII_LOWER)
    if (
        "bearer" not in lower
        and "basic" not in lower
        and "digest" not in lower
        and "hawk" not in lower
        and "aws4-hmac-sha256" not in lower
    ):
        return text
    out: list[str] = []
    emit = 0
    n = len(text)
    for m in _STANDALONE_AUTH_RE.finditer(text):
        start = m.start()
        if start < emit:
            continue
        scheme = m.group(1).translate(_ASCII_LOWER)
        val_start = m.end()
        if val_start >= n or text[val_start] == "\n":
            continue
        if scheme == "hawk":
            val_end, matched = _consume_param_list_end(text, val_start, _HAWK_PARAM_RE)
            if not matched:
                continue
        elif scheme == "digest":
            val_end, matched = _consume_param_list_end(text, val_start, _DIGEST_PARAM_RE)
            if not matched:
                continue
        elif scheme == "aws4-hmac-sha256":
            val_end, matched = _consume_param_list_end(
                text,
                val_start,
                _SIGV4_PARAM_RE,
                stop_on_semicolon=False,
            )
            if not matched:
                continue
        elif scheme == "basic":
            val_end = _consume_unquoted_token_value(text, lower, val_start, is_matrix=False, key_after_bracket=False)
            if val_end - val_start < 6:
                continue
            tok = text[val_start:val_end]
            looks_cred = (
                any(ch.isdigit() or ch in "+/=_-" for ch in tok)
                or (any(ch.isupper() for ch in tok) and any(ch.islower() for ch in tok))
                or tok.startswith(_RED)
            )
            if not looks_cred:
                continue
        else:
            # bearer
            val_end = _consume_unquoted_token_value(text, lower, val_start, is_matrix=False, key_after_bracket=False)
            if val_end == val_start:
                continue
        out.append(text[emit:val_start])
        out.append(_RED)
        emit = val_end
    if emit == 0:
        return text
    out.append(text[emit:])
    return "".join(out)


def _redact_token_prefixes(text: str) -> str:
    has_under = "_" in text
    has_dash = "-" in text
    has_dot = "." in text
    has_aws = "AK" in text or "AS" in text
    if not (has_under or has_dash or has_dot or has_aws):
        return text
    out: list[str] = []
    emit = 0
    n = len(text)
    for m in _TOKEN_PREFIX_RE.finditer(text):
        pos = m.start()
        if pos < emit:
            continue
        prefix = m.group(1)
        min_tail, allow_dots = _TOKEN_PREFIX_META[prefix]
        tail_start = m.end()
        j = tail_start
        if allow_dots:
            while j < n and (text[j].isalnum() or text[j] in "_.-"):
                j += 1
            while j > tail_start and text[j - 1] == ".":
                j -= 1
        else:
            while j < n and (text[j].isalnum() or text[j] in "_-"):
                j += 1
        if j - tail_start >= min_tail:
            out.append(text[emit:pos])
            out.append(_RED)
            emit = j
    if emit > 0:
        out.append(text[emit:])
        text = "".join(out)
    if has_dot and "." in text:
        text = _DISCORD_RE.sub(_RED, text)
        if "eyJ" in text:
            text = _JWT_RE.sub(_RED, text)
    return text


def _sanitize_text(text: object, *, preserve_newlines: bool = True) -> str:
    """Strictly O(N), idempotent diagnostic sanitizer."""
    if not isinstance(text, str):
        raw = str(text)
    else:
        raw = text
    cleaned = _strip_controls_and_ansi(raw)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_slack_webhooks(cleaned)
    lower: str | None = None
    nxt = _redact_uris(cleaned, lower)
    if nxt is not cleaned:
        cleaned = nxt
        lower = None
    nxt = _redact_bare_userinfo(cleaned)
    if nxt is not cleaned:
        cleaned = nxt
        lower = None
    if lower is None and (
        ":" in cleaned
        or "=" in cleaned
        or "%" in cleaned
        or "-" in cleaned
        or "b" in cleaned
        or "B" in cleaned
        or "d" in cleaned
        or "D" in cleaned
        or "h" in cleaned
        or "H" in cleaned
        or "a" in cleaned
        or "A" in cleaned
    ):
        lower = cleaned.translate(_ASCII_LOWER)
    nxt = _redact_headers_and_kv(cleaned, lower)
    if nxt is not cleaned:
        cleaned = nxt
        lower = None
    nxt = _redact_cli_flags(cleaned, lower)
    if nxt is not cleaned:
        cleaned = nxt
        lower = None
    nxt = _redact_standalone_auth(cleaned, lower)
    if nxt is not cleaned:
        cleaned = nxt
    cleaned = _redact_token_prefixes(cleaned)
    if not preserve_newlines:
        cleaned = cleaned.replace("\n", " ").replace("\t", " ")
    return cleaned


def _safe_read_bytes(
    path: Path,
    *,
    max_bytes: int,
    dir_fd: int | None = None,
    name: str | None = None,
) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    target: str | Path = name if dir_fd is not None and name is not None else path
    fd = os.open(target, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds max size ({max_bytes} bytes): {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds max size ({max_bytes} bytes): {path.name}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _safe_read_text(
    path: Path,
    *,
    max_bytes: int,
    dir_fd: int | None = None,
    name: str | None = None,
) -> str:
    data = _safe_read_bytes(path, max_bytes=max_bytes, dir_fd=dir_fd, name=name)
    return data.decode("utf-8", errors="strict")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write returned zero bytes")
        written += n


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(directory, flags)
    try:
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORABLE_DIR_FSYNC_ERRNOS:
                raise
    finally:
        os.close(dir_fd)


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    _validate_path(path, "output path", require_abs=True)
    data = content.encode("utf-8", errors="strict")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    replaced = False
    try:
        os.fchmod(fd, mode)
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, path)
        replaced = True
        _fsync_dir(path.parent)
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _safe_append_line(path: Path, line: str, *, mode: int = 0o600) -> None:
    _validate_path(path, "log path", require_abs=True)
    data = line.encode("utf-8", errors="strict")
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | os.O_CREAT
        | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(path, flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        _write_all(fd, data)
    finally:
        os.close(fd)


def _precheck_json_structure(raw: str, *, max_bytes: int, max_depth: int, max_nodes: int) -> None:
    if not isinstance(raw, str) or type(raw) is not str:
        raise ValueError("JSON payload must be an exact str")
    if len(raw) > max_bytes:
        raise ValueError(f"JSON payload exceeds max size ({max_bytes} bytes)")
    if len(raw.encode("utf-8", errors="strict")) > max_bytes:
        raise ValueError(f"JSON payload exceeds max size ({max_bytes} bytes)")
    depth = 0
    nodes = 0
    n = len(raw)
    i = 0
    finder = _CachedFinder(raw)
    while i < n:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds limit ({max_nodes})")
            j = i + 1
            while j < n:
                nxt_q = finder.find('"', j)
                if nxt_q == -1:
                    raise ValueError("unterminated JSON string")
                nxt_bs = finder.find("\\", j)
                if nxt_bs == -1 or nxt_bs > nxt_q:
                    i = nxt_q + 1
                    break
                j = nxt_bs + 2
            else:
                raise ValueError("unterminated JSON string")
            continue
        if ch in ("{", "["):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError(f"JSON node count exceeds limit ({max_nodes})")
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced JSON closing delimiter")
            i += 1
            continue
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds limit ({max_nodes})")
        while i < n and raw[i] not in (" ", "\t", "\r", "\n", ",", ":", "{", "}", "[", "]", '"'):
            i += 1
    if depth != 0:
        raise ValueError("unbalanced JSON opening delimiter")


def _reject_lone_surrogates(value: object) -> None:
    stack: list[object] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _SURROGATE_RE.search(cur):
                raise ValueError("JSON payload contains lone surrogate")
        elif isinstance(cur, dict):
            for key, val in cur.items():
                if isinstance(key, str) and _SURROGATE_RE.search(key):
                    raise ValueError("JSON payload contains lone surrogate")
                stack.append(val)
        elif isinstance(cur, list):
            stack.extend(cur)


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if _SURROGATE_RE.search(key):
            raise ValueError("JSON payload contains lone surrogate")
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _reject_nonfinite(token: str) -> NoReturn:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_float_strict(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _safe_json_loads(
    raw: str,
    *,
    max_bytes: int = _MAX_RESULT_BYTES,
    max_depth: int = _MAX_JSON_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
) -> object:
    _precheck_json_structure(raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    data = json.loads(
        raw,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_nonfinite,
        parse_float=_parse_float_strict,
    )
    _reject_lone_surrogates(data)
    return data


@dataclass(frozen=True)
class _CommandResult:
    returncode: int
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> bool:
    """Stop the child's process group with a ``pid > 1`` guard."""
    pid: object = getattr(proc, "pid", None)
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    try:
        os.killpg(pid, signal.SIGTERM)
        deadline = time.monotonic() + _TERM_GRACE_SEC
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                try:
                    os.killpg(pid, 0)
                except ProcessLookupError:
                    return True
            else:
                os.killpg(pid, 0)
            time.sleep(0.05)
        os.killpg(pid, signal.SIGKILL)
        try:
            proc.wait(timeout=_REAP_TIMEOUT_SEC)
        except (subprocess.TimeoutExpired, OSError):
            pass
        os.killpg(pid, 0)
    except ProcessLookupError:
        try:
            proc.wait(timeout=_REAP_TIMEOUT_SEC)
        except (subprocess.TimeoutExpired, OSError):
            pass
        return True
    except PermissionError:
        return False
    return False


def _validate_command(cmd: list[str]) -> list[str]:
    if not isinstance(cmd, list) or type(cmd) is not list or not cmd:
        raise ValueError("command must be a non-empty list of exact strings")
    out: list[str] = []
    for idx, arg in enumerate(cmd):
        out.append(_validate_exact_str(arg, f"cmd[{idx}]", allow_empty=False, max_len=_MAX_PATH_LEN))
    return out


def _run_command_bounded(
    cmd: list[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: float,
    max_stdout_bytes: int = _MAX_STDOUT_BYTES,
    max_stderr_bytes: int = _MAX_STDERR_BYTES,
) -> _CommandResult:
    argv = _validate_command(cmd)
    _validate_path(cwd, "cwd", require_abs=True)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    safe_env = _build_subprocess_env(env)
    deadline = time.monotonic() + float(timeout)
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=safe_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
        close_fds=True,
    )
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_size = 0
    stderr_size = 0
    stdout_truncated = False
    stderr_truncated = False
    sel = selectors.DefaultSelector()
    try:
        for stream, tag in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            if stream is None:
                continue
            fd = stream.fileno()
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ, data=tag)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(
                    cmd=argv,
                    timeout=timeout,
                    output=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
                    stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
                )
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, _READ_CHUNK_BYTES)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    sel.unregister(key.fd)
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                if key.data == "stdout":
                    if stdout_size < max_stdout_bytes:
                        keep = max_stdout_bytes - stdout_size
                        if len(chunk) > keep:
                            stdout_chunks.append(chunk[:keep])
                            stdout_size += keep
                            stdout_truncated = True
                        else:
                            stdout_chunks.append(chunk)
                            stdout_size += len(chunk)
                    else:
                        stdout_truncated = True
                else:
                    if stderr_size < max_stderr_bytes:
                        keep = max_stderr_bytes - stderr_size
                        if len(chunk) > keep:
                            stderr_chunks.append(chunk[:keep])
                            stderr_size += keep
                            stderr_truncated = True
                        else:
                            stderr_chunks.append(chunk)
                            stderr_size += len(chunk)
                    else:
                        stderr_truncated = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process_group(proc)
            raise subprocess.TimeoutExpired(
                cmd=argv,
                timeout=timeout,
                output=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
                stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
            )
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            raise
    except BaseException:
        if proc.poll() is None:
            _terminate_process_group(proc)
        raise
    finally:
        sel.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    return _CommandResult(
        returncode=int(rc),
        stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
        stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
    )


def ts() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str) -> None:
    clean = _sanitize_text(msg, preserve_newlines=False)
    line = "%s  %s\n" % (ts(), clean)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        _safe_append_line(LOG, line, mode=0o600)
    except (OSError, ValueError):
        pass
    print(line, end="")


def trim_log() -> None:
    try:
        text = _safe_read_text(LOG, max_bytes=_MAX_LOG_BYTES)
        lines = text.splitlines(True)
        if len(lines) > MAX_LOG_LINES:
            _atomic_write_text(LOG, "".join(lines[-MAX_LOG_LINES:]), mode=0o600)
    except (OSError, ValueError, UnicodeDecodeError):
        pass


def _fatal_message(payload: str) -> str:
    """Best-effort `msg` from a fatal result; sanitized raw payload if not valid JSON."""
    clean_payload = _sanitize_text(payload, preserve_newlines=False).strip()
    try:
        data = _safe_json_loads(payload, max_bytes=_MAX_RESULT_BYTES)
    except (ValueError, UnicodeDecodeError):
        return clean_payload[:_MAX_ERROR_CHARS]
    if isinstance(data, dict):
        msg = data.get("msg") or data.get("stderr") or data.get("module_stderr") or ""
        if isinstance(msg, str) and msg.strip():
            return _sanitize_text(msg, preserve_newlines=False).strip()[:_MAX_ERROR_CHARS]
    return clean_payload[:_MAX_ERROR_CHARS]


def parse_host_failures(output: str) -> dict[str, dict[str, str]]:
    """Map each host that failed or was unreachable to its status and error.

    A FAILED result outranks UNREACHABLE for the same host (it reached the host
    and the upgrade itself broke). The PLAY RECAP catches a host whose fatal
    line was not printed; with ``ignore_unreachable`` the recap counts an
    unreachable host as ok+ignored, so the fatal lines are the primary source.
    """
    failures: dict[str, dict[str, str]] = {}
    cleaned = _strip_controls_and_ansi(output)
    for line in cleaned.splitlines():
        line = line.strip()
        d = _DELEGATED_FATAL_RE.match(line)
        if d:
            host = d.group(1)
            if _is_valid_host(host):
                log(
                    "WARN: telemetry write for %s failed on the control node: %s"
                    % (host, _sanitize_text(line, preserve_newlines=False)[:200])
                )
            continue
        m = _FATAL_RE.match(line)
        if m:
            host, kind, payload = m.groups()
            if not _is_valid_host(host):
                continue
            status = "failed" if kind == "FAILED" else "unreachable"
            current = failures.get(host)
            if current is None or (current["status"] == "unreachable" and status == "failed"):
                failures[host] = {"status": status, "error": _fatal_message(payload)}
            continue
        m = _RECAP_RE.match(line)
        if m:
            host, unreachable, failed = m.group(1), int(m.group(2)), int(m.group(3))
            if not _is_valid_host(host):
                continue
            if failed and failures.get(host, {}).get("status") != "failed":
                failures[host] = {
                    "status": "failed",
                    "error": failures.get(host, {}).get("error") or "failed=%d in PLAY RECAP" % failed,
                }
            elif unreachable and host not in failures:
                failures[host] = {"status": "unreachable", "error": "unreachable=%d in PLAY RECAP" % unreachable}
    return failures


def parse_recap_hosts(output: str) -> list[str]:
    """Every host named in the PLAY RECAP, in order: the hosts the play covered."""
    hosts: list[str] = []
    cleaned = _strip_controls_and_ansi(output)
    for line in cleaned.splitlines():
        m = _RECAP_RE.match(line.strip())
        if m and _is_valid_host(m.group(1)) and m.group(1) not in hosts:
            hosts.append(m.group(1))
    return hosts


def read_host_results(result_dir: Path | None) -> dict[str, dict[str, object]]:
    """The per-host result files the playbook wrote (#310); bad files are skipped."""
    results: dict[str, dict[str, object]] = {}
    if result_dir is None:
        return results
    try:
        _validate_path(result_dir, "result_dir", require_abs=True)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(result_dir, dir_flags)
    except (OSError, ValueError):
        return results
    try:
        try:
            names = sorted(name for name in os.listdir(dir_fd) if name.endswith(".json"))
        except OSError:
            return results
        if len(names) > _MAX_RESULT_FILES:
            log("WARN: truncating result file scan to %d entries" % _MAX_RESULT_FILES)
            names = names[:_MAX_RESULT_FILES]
        for name in names:
            if "/" in name or "\\" in name or name in (".", ".."):
                continue
            path = result_dir / name
            try:
                raw = _safe_read_text(path, max_bytes=_MAX_RESULT_BYTES, dir_fd=dir_fd, name=name)
                data = _safe_json_loads(raw, max_bytes=_MAX_RESULT_BYTES)
            except (OSError, ValueError, UnicodeDecodeError):
                log("WARN: unreadable result file %s" % name)
                continue
            if not isinstance(data, dict):
                continue
            raw_host = data.get("host")
            host_candidate = raw_host if raw_host is not None and raw_host != "" else path.stem
            if not _is_valid_host(host_candidate):
                log("WARN: invalid host in result file %s" % name)
                continue
            results[str(host_candidate)] = data
    finally:
        os.close(dir_fd)
    return results


def _duration_s(result: dict[str, object]) -> float | None:
    started_raw = result.get("started")
    finished_raw = result.get("finished")
    if not isinstance(started_raw, str) or not isinstance(finished_raw, str):
        return None
    try:
        started = dt.datetime.strptime(started_raw, "%Y-%m-%dT%H:%M:%SZ")
        finished = dt.datetime.strptime(finished_raw, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return max(0.0, (finished - started).total_seconds())


@dataclass
class HostOutcome:
    status: str
    changed: bool = False
    upgraded_packages: list[str] = field(default_factory=list)
    index_update_failed: bool = False
    duration_s: float | None = None
    error: str = ""


def _validated_packages(raw_packages: object) -> list[str]:
    if not isinstance(raw_packages, list):
        return []
    out: list[str] = []
    for item in raw_packages[:_MAX_PACKAGES_PER_HOST]:
        try:
            out.append(_validate_package_entry(item))
        except ValueError:
            log("WARN: skipping invalid upgraded package entry")
    return out


def host_outcomes(
    hosts: list[str], results: dict[str, dict[str, object]], failures: dict[str, dict[str, str]]
) -> dict[str, HostOutcome]:
    """One outcome per host the run covered.

    A parsed failure wins over a result file (the play stops for a failed
    host, and an unreachable one writes none). A host in the recap with
    neither is ``skipped``: it finished the play without reaching the result
    task. A host with ``stayturgid_termux_pkg_upgrade_enabled: false`` ends
    before anything is counted, so ansible leaves it out of the recap and it
    gets no row at all.
    """
    outcomes: dict[str, HostOutcome] = {}
    for host in sorted(set(hosts) | set(results) | set(failures)):
        if not _is_valid_host(host):
            continue
        result = results.get(host, {})
        o = HostOutcome(
            status="skipped",
            changed=bool(result.get("changed")),
            upgraded_packages=_validated_packages(result.get("upgraded_packages")),
            index_update_failed=bool(result.get("index_update_failed")),
            duration_s=_duration_s(result) if result else None,
        )
        if host in failures:
            o.status = failures[host]["status"]
            o.error = _sanitize_text(failures[host]["error"], preserve_newlines=False)
        elif result:
            o.status = "changed" if o.changed else "ok"
            if o.index_update_failed:
                o.error = STALE_INDEX_ERROR
        outcomes[host] = o
    return outcomes


def stale_index_hosts(outcomes: dict[str, HostOutcome]) -> dict[str, dict[str, str]]:
    """Hosts that upgraded but could not refresh their indexes, as notice entries.

    termux_pkg tolerates a failed ``pkg update`` (a mirror sync is routine),
    so such a host reports ok while it may be upgrading against a dead mirror
    for weeks: the case #310 names. It joins the Hermes failing set, which
    already alerts once per change, not nightly.
    """
    return {
        host: {"status": "stale_index", "error": STALE_INDEX_ERROR}
        for host, o in outcomes.items()
        if o.status in ("ok", "changed") and o.index_update_failed
    }


def _failure_keys(failures: dict[str, dict[str, str]]) -> list[str]:
    return sorted("%s:%s" % (host, info["status"]) for host, info in failures.items())


def _read_state() -> dict[str, object] | None:
    try:
        _validate_path(STATE_PATH, "STATE_PATH", require_abs=True)
        raw = _safe_read_text(STATE_PATH, max_bytes=_MAX_STATE_BYTES)
        data = _safe_json_loads(raw, max_bytes=_MAX_STATE_BYTES)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _previous_failure_keys(state: dict[str, object] | None) -> list[str] | None:
    keys = state.get("failing") if state else None
    if not isinstance(keys, list):
        return None
    return [k for k in keys if isinstance(k, str) and type(k) is str and not _has_forbidden_chars(k)]


def _previous_run_failure(state: dict[str, object] | None) -> str | None:
    value = state.get("run_failed") if state else None
    if isinstance(value, str) and type(value) is str and value and not _has_forbidden_chars(value):
        return value
    return None


def _write_state(keys: list[str], run_failed: str | None = None) -> None:
    payload: dict[str, object] = {"checked_at": ts(), "failing": keys}
    if run_failed:
        payload["run_failed"] = _sanitize_text(run_failed, preserve_newlines=False)
    try:
        _atomic_write_text(STATE_PATH, json.dumps(payload, indent=2, allow_nan=False) + "\n", mode=0o600)
    except (OSError, ValueError) as exc:
        log("WARN: could not write %s: %s" % (STATE_PATH, exc))


def _send(message: str) -> bool:
    """One Hermes notice; True only when it was accepted. Never raises."""
    clean_message = _sanitize_text(message, preserve_newlines=True)
    try:
        sent = hermes_notify.notify("stayturgid termux-pkg", clean_message)
    except Exception as exc:  # noqa: BLE001 - a dead transport must not fail the job
        log("WARN: hermes notify failed: %s" % exc)
        return False
    if not sent:
        log("WARN: hermes notify failed; the notice will be retried on the next run")
        return False
    return True


def notify_failure_change(failures: dict[str, dict[str, str]]) -> bool:
    """Hermes-notify when the failing-host set differs from the last one sent.

    Call only for a whole-fleet run that completed (the per-host set is
    meaningful). Also announces that the job runs again after a notified
    run-level failure. Returns True when a notice went out; the state is
    written only then. Never raises: like the telemetry writer, the notice
    must not be able to break the upgrade job.
    """
    state = _read_state()
    keys = _failure_keys(failures)
    previous = _previous_failure_keys(state)
    run_failed = _previous_run_failure(state)
    if keys == (previous or []) and not run_failed:
        return False
    if keys:
        lines = [
            "%s %s: %s" % (host, info["status"], _sanitize_text(info["error"], preserve_newlines=False)[:200])
            for host, info in sorted(failures.items())
        ]
        message = "nightly pkg upgrade problems on %d host(s):\n%s" % (len(failures), "\n".join(lines))
    elif previous:
        message = "nightly pkg upgrade OK again on every reachable host (was: %s)" % ", ".join(previous)
    else:
        message = "nightly pkg upgrade OK on every reachable host"
    if run_failed:
        message = "nightly pkg upgrade runs again (was: %s)\n%s" % (run_failed, message)
    if not _send(message):
        return False
    _write_state(keys)
    return True


def _run_failure_summary(phase: str, error: str) -> str:
    cleaned = _sanitize_text(error, preserve_newlines=True)
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    pick = next((line for line in lines if "ERROR" in line), lines[-1] if lines else "no output")
    return "%s: %s" % (phase, pick[:200])


def notify_run_failure(phase: str, error: str) -> bool:
    """Hermes-notify a whole-fleet run that failed before any host reported.

    Not an "OK again": the per-host set from the last completed run is kept.
    Sent once per distinct failure (phase plus its ERROR line); the state is
    written only when Hermes accepted the notice. Never raises.
    """
    state = _read_state()
    summary = _run_failure_summary(phase, error)
    if _previous_run_failure(state) == summary:
        return False
    if not _send("nightly pkg upgrade did not complete (%s)" % summary):
        return False
    _write_state(_previous_failure_keys(state) or [], run_failed=summary)
    return True


def _run_failed(phase: str, error: str, rc: int, *, notify: bool, notice: str | None = None) -> int:
    """Record a run that ended before any host reported, and tell Hermes once.

    Every early return goes through here: preflight, lock, missing binary and
    timeout used to record telemetry only, so a nightly that never ran stayed
    silent. ``notice`` is a stable text for the Hermes dedup when ``error``
    varies run to run (the lock holder's pid).
    """
    error = _sanitize_text(error, preserve_newlines=True)
    record_termux_pkg_error(phase, error, rc=rc)
    if notify and notify_run_failure(phase, notice or error):
        log("hermes: notified run-level failure")
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--limit",
        default=None,
        help="Ansible --limit (comma-separated hosts); or HOSTS env",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="ansible-playbook --check --diff (or CHECK=1)",
    )
    args = ap.parse_args(argv)
    try:
        raw_check = os.environ.get("CHECK", "0")
        check_env = _validate_exact_str(raw_check, "CHECK", allow_empty=True, max_len=16)
    except ValueError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=False)
    check = args.check or check_env == "1"

    raw_limit_present = args.limit is not None or bool(os.environ.get("HOSTS", "").strip())
    notify_on_preflight = not check and not raw_limit_present
    try:
        _validate_home(os.environ)
        _validate_path(REPO_ROOT, "REPO_ROOT", require_abs=True)
        _validate_path(PLAYBOOK, "PLAYBOOK", require_abs=True)
        _validate_path(CHECK_UPDATES, "CHECK_UPDATES", require_abs=True)
        _validate_path(LOG_DIR, "LOG_DIR", require_abs=True)
        _validate_path(LOG, "LOG", require_abs=True)
        _validate_path(STATE_PATH, "STATE_PATH", require_abs=True)
        if args.limit is not None:
            limit: str | None = _validate_limit(args.limit, label="--limit")
        elif "HOSTS" in os.environ:
            limit = _validate_limit_env(os.environ["HOSTS"])
        else:
            limit = None
        check_timeout = _parse_timeout_env("STAYTURGID_TERMUX_PKG_CHECK_TIMEOUT", 600)
        upgrade_timeout = _parse_timeout_env("STAYTURGID_TERMUX_PKG_TIMEOUT", 3600)
    except ValueError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify_on_preflight)

    # Only a whole-fleet, real run speaks for the fleet.
    notify = not check and not limit

    if not PLAYBOOK.is_file():
        log("ERROR: missing playbook %s" % PLAYBOOK)
        return _run_failed("preflight", "missing playbook %s" % PLAYBOOK, 2, notify=notify)
    try:
        context = resolve_ansible_context(REPO_ROOT)
        require_inventory(context)
    except AnsibleConfigError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)

    try:
        cmd = secretspec_run(
            "ansible-playbook",
            str(PLAYBOOK),
            "-e",
            "stayturgid_repo_root=%s" % REPO_ROOT,
        )
    except (BoundaryUnavailable, ValueError) as exc:
        # A provisioned node whose sudo-secretspec broke (#287 fails closed).
        # Under launchd an uncaught traceback would only reach the .err.log,
        # failing silently every night: record it and tell Hermes once.
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)
    if limit:
        cmd.extend(["--limit", limit])
    if check:
        cmd.extend(["--check", "--diff"])

    # resolved_env() also supplies ANSIBLE_ROLES_PATH/ANSIBLE_COLLECTIONS_PATH —
    # without them ansible-playbook can't resolve stayturgid.termux.termux_pkg.
    # launchd has a minimal PATH; prefer Homebrew ansible.
    env = _build_subprocess_env(resolved_env(REPO_ROOT), extra_path_prefix="/opt/homebrew/bin:/usr/local/bin")

    log("start: config=%s (%s) inventory=%s" % (context.config, context.source, context.inventory))
    log("start: %s" % " ".join(cmd))
    label = "termux_pkg_nightly.py %s" % (limit or "(whole fleet)")

    # Pre-upgrade visibility (#152): hermes-notify which packages are about to
    # be upgraded. Skip in ansible --check mode so dry-runs stay silent.
    # Failures here must not block the upgrade itself.
    if not check and CHECK_UPDATES.is_file():
        pre_cmd = [sys.executable, str(CHECK_UPDATES)]
        if limit:
            pre_cmd.extend(["--limit", limit])
        log("pre-check: %s" % " ".join(pre_cmd))
        try:
            pre = _run_command_bounded(
                pre_cmd,
                cwd=REPO_ROOT,
                env=env,
                timeout=check_timeout,
            )
            if pre.stdout_truncated or pre.stderr_truncated:
                log("WARN: pre-check output truncated at bounded capture limit")
            pre_out = (pre.stdout + pre.stderr).strip()
            if pre_out:
                for line in pre_out.splitlines()[-40:]:
                    log("  | %s" % line)
            log("pre-check rc=%s" % pre.returncode)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            log("WARN: pre-check failed (continuing upgrade): %s" % exc)

    # Each host that finishes writes <dir>/<host>.json (#310). A dry run
    # upgrades nothing, so it records no results.
    result_dir: Path | None = None
    if not check:
        try:
            candidate = Path(tempfile.mkdtemp(prefix="termux-pkg-nightly-"))
            _validate_path(candidate, "result_dir", require_abs=True)
            result_dir = candidate
        except (OSError, ValueError) as exc:
            # Telemetry must not stop the upgrade: run it without per-host rows
            # rather than crash under launchd.
            log("WARN: no per-host telemetry this run, could not create a temp dir: %s" % exc)
    if result_dir is not None:
        cmd.extend(["-e", json.dumps({"stayturgid_termux_pkg_result_dir": str(result_dir)})])
    try:
        return _run_and_report(
            cmd,
            env,
            label,
            limit=limit or "",
            notify=notify,
            result_dir=result_dir,
            timeout=upgrade_timeout,
        )
    finally:
        if result_dir is not None and not result_dir.is_symlink():
            shutil.rmtree(result_dir, ignore_errors=True)


def _run_and_report(
    cmd: list[str],
    env: dict[str, str],
    label: str,
    *,
    limit: str,
    notify: bool,
    result_dir: Path | None,
    timeout: int | None = None,
) -> int:
    started = time.monotonic()
    try:
        run_timeout = _parse_timeout_env("STAYTURGID_TERMUX_PKG_TIMEOUT", 3600) if timeout is None else timeout
    except ValueError as exc:
        log("ERROR: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)
    try:
        with fleet_lock(label):
            r = _run_command_bounded(
                cmd,
                cwd=REPO_ROOT,
                env=env,
                timeout=run_timeout,
            )
    except FleetLockHeld as exc:
        log("ERROR: %s" % exc)
        return _run_failed(
            "lock",
            str(exc),
            3,
            notify=notify,
            notice="the fleet lock was held by another run; tonight's upgrade was skipped",
        )
    except FileNotFoundError:
        log("ERROR: secretspec or ansible-playbook not found on PATH=%s" % env.get("PATH"))
        return _run_failed("preflight", "secretspec or ansible-playbook not found on PATH", 2, notify=notify)
    except subprocess.TimeoutExpired:
        log("ERROR: ansible-playbook timed out")
        return _run_failed("upgrade", "ansible-playbook timed out", 2, notify=notify)
    except (OSError, ValueError) as exc:
        log("ERROR: failed to run ansible-playbook: %s" % exc)
        return _run_failed("preflight", str(exc), 2, notify=notify)
    duration = time.monotonic() - started

    if r.stdout_truncated or r.stderr_truncated:
        log("WARN: ansible-playbook output truncated at bounded capture limit")
    out = (r.stdout + r.stderr).strip()
    if out:
        for line in out.splitlines()[-80:]:
            log("  | %s" % line)
    log("done rc=%s" % r.returncode)
    failures = parse_host_failures(r.stdout)
    for host, info in sorted(failures.items()):
        first_line = info["error"].splitlines()[0] if info["error"] else ""
        log("host %s %s: %s" % (host, info["status"], first_line))
        phase = "unreachable" if info["status"] == "unreachable" else "upgrade"
        record_termux_pkg_error(phase, info["error"], host=host, rc=r.returncode)

    stale: dict[str, dict[str, str]] = {}
    if result_dir is not None:
        outcomes = host_outcomes(parse_recap_hosts(r.stdout), read_host_results(result_dir), failures)
        stale = stale_index_hosts(outcomes)
        for host in sorted(stale):
            log("host %s stale_index: %s" % (host, STALE_INDEX_ERROR))
            record_termux_pkg_error("update", STALE_INDEX_ERROR, host=host, rc=r.returncode)
        run_id = uuid.uuid4().hex[:12]
        statuses: dict[str, int] = {}
        for host, o in outcomes.items():
            statuses[o.status] = statuses.get(o.status, 0) + 1
            record_termux_pkg_result(
                host,
                o.status,
                run_id=run_id,
                changed=o.changed,
                upgraded_packages=o.upgraded_packages,
                index_update_failed=o.index_update_failed,
                duration_s=o.duration_s,
                error=o.error,
                rc=r.returncode,
            )
        record_termux_pkg_run(run_id, rc=r.returncode, duration_s=duration, limit=limit, statuses=statuses)
        log("results: run %s %s" % (run_id, " ".join("%s=%d" % kv for kv in sorted(statuses.items())) or "no hosts"))

    if r.returncode != 0 and not failures:
        # Nothing per-host to attribute it to. Last 20 lines carry the ansible
        # failure summary; the full run stays in the human log. Keep the record
        # small enough for one JSON line.
        tail = "\n".join(out.splitlines()[-20:]) if out else "ansible-playbook rc=%s" % r.returncode
        _run_failed("upgrade", tail, r.returncode, notify=notify)
    elif notify:
        if notify_failure_change({**stale, **failures}):
            log("hermes: notified failing-host set change")
    trim_log()
    # Unreachable-only runs stay rc=0: an offline phone is expected and is now
    # recorded per host, while a real upgrade failure keeps ansible's rc. A
    # stale index stays rc=0 too: the upgrade itself ran.
    return 0 if r.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
