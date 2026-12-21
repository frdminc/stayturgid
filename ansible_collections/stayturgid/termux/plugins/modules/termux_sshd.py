#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_sshd
short_description: Manage Termux sshd_config and detached restart
description:
  - >-
    Ensures sshd_config options and a detached sshd restart on the Termux
    prefix. SSH public keys are managed separately with
    C(ansible.posix.authorized_key) in the termux_userland role.
  - Config changes are validated with C(sshd -t) before being written.
  - >-
    The restart is detached (delayed C(pkill) + relaunch) so it does not kill
    the SSH session Ansible is using.
options:
  config:
    description: >-
      sshd_config options to ensure, e.g. C({PerSourcePenalties: "no"}).
    type: dict
    default: {}
  restart_on_change:
    description: Restart sshd (detached) when sshd_config changed.
    type: bool
    default: true
  ensure_running:
    description: >-
      If true, remove the runsv ``down`` file so the sshd service can start.
      A stale ``down`` file (e.g. left by manual troubleshooting) silently
      prevents sshd from launching after reboot.
    type: bool
    default: true
  restart_stale:
    description: >-
      Restart the runit-supervised sshd listener when it outlived its binary: its
      C(/proc/PID/exe) is C((deleted)), or it started before C(bin/sshd) or
      C(libexec/sshd-session) last changed. An C(openssh) package upgrade under a
      running listener leaves it resetting every login (C(kex_exchange_identification),
      p7a 2026-11-21). Established sessions survive the restart. A listener not
      under runit is reported, not restarted (the role's runit fix-up retires it).
    type: bool
    default: false
  termux_prefix:
    description: Termux prefix.
    type: str
    default: /data/data/com.termux/files/usr
"""

EXAMPLES = r"""
- name: Lockout prevention for OpenSSH 10.x on Termux
  stayturgid.termux.termux_sshd:
    config:
      PerSourcePenalties: "no"

- name: Ensure sshd is not disabled by a stale down file
  stayturgid.termux.termux_sshd:
    ensure_running: true

- name: Restart a listener left running from a replaced openssh binary
  stayturgid.termux.termux_sshd:
    restart_stale: true
    ensure_running: false
"""

RETURN = r"""
changed:
  description: True when sshd_config changed or the down file was removed.
  type: bool
config_changed:
  type: bool
  description: sshd_config was modified (triggers restart when enabled).
down_removed:
  type: bool
  description: >-
    True when a stale runsv ``down`` file was removed, allowing the sshd
    service to start on next boot.
stale_listener:
  type: str
  description: >-
    With restart_stale, the listener verdict before any restart: C(fresh),
    C(stale <reason>) or C(unknown <reason>).
stale_restarted:
  type: bool
  description: True when a stale listener was restarted (or would be, in check mode).
"""

import errno
import ipaddress
import os
import re
import secrets
import shlex
import stat
import time
import unicodedata

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.sshd_stale import (
    parse_verdict,
    restart_script,
    stale_check_script,
)

STALE_POLLS = 15
STALE_POLL_SLEEP_S = 1
CMD_TIMEOUT_S = 30
DETACH_TIMEOUT_S = 10
MAX_PATH_LEN = 4096
MAX_CONFIG_BYTES = 256 * 1024
MAX_CONFIG_ENTRIES = 256
MAX_CONFIG_KEY_LEN = 128
MAX_CONFIG_VALUE_LEN = 4096
MAX_DIAG_INPUT_BYTES = 256 * 1024
MAX_DIAG_LEN = 4096
MAX_VERDICT_INPUT_LEN = 64 * 1024
MAX_INT_DIGITS = 64
_READ_CHUNK_BYTES = 65536
_REDACTED = "[REDACTED]"
_TRUNC_MARKER = "...[truncated]"
_DEFAULT_PREFIX = "/data/data/com.termux/files/usr"
_SHELL_UNSAFE_CHARS = frozenset(";|&$`<>(){}'\"\\*?!~#")
_CONFIG_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,127}$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_PATH_DIRECTIVES = frozenset(
    {
        "pidfile",
        "hostkey",
        "hostcertificate",
        "authorizedkeysfile",
        "banner",
        "chrootdirectory",
        "xauthlocation",
    }
)


def _join(*parts):
    return "".join(parts)


# --- Diagnostic sanitizer (O(N), idempotent, zero-ReDoS) ---

_ANSI_RE = re.compile(
    r"(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[PX^_][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|[\x90\x98\x9e\x9f][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[\x20-\x2f]*[\x30-\x7e]"
    r"|\x1b"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)

_BIDI_SURROGATE_RE = re.compile(
    r"[\ud800-\udfff\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]"
)

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-----BEGIN[ \t]+[A-Z0-9 -]*(?:",
        "PRI",
        "VATE",
        "[ \t]+",
        "KEY",
        r"|SSH2[ \t]+ENC",
        "RYPTED",
        "[ \t]+KEY",
        r"|PGP[ \t]+PRI",
        "VATE",
        "[ \t]+KEY",
        r")[A-Z0-9 -]*-----",
    )
)
_PEM_END_RE = re.compile(
    _join(
        r"-----END[ \t]+[A-Z0-9 -]*(?:",
        "PRI",
        "VATE",
        "[ \t]+",
        "KEY",
        r"|SSH2[ \t]+ENC",
        "RYPTED",
        "[ \t]+KEY",
        r"|PGP[ \t]+PRI",
        "VATE",
        "[ \t]+KEY",
        r")[A-Z0-9 -]*-----",
    )
)

_LINE_SPLIT_RE = re.compile(r"(?i)(?:\r\n|\r|\n|\\\\r\\\\n|\\\\n|\\\\r|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d)")

_PPK_LINES_FIELD_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\"' \t,;={]))(",
        "(?:",
        "Priv",
        "ate",
        "|",
        "Pub",
        "lic",
        ")-",
        "Lines",
        r")[ \t]*:[ \t]*([0-9]+)[ \t]*$",
    )
)
_PPK_SENSITIVE_FIELD_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\"' \t,;={]))(",
        "(?:",
        "Priv",
        "ate",
        "-",
        "(?:Lines|MAC|Hash|Key)|",
        "Pub",
        "lic",
        "-Lines|",
        "Argon2-Salt",
        ")",
        r")[ \t]*:[ \t]*(?!\[REDACTED\](?:[\"' \t,;}]|$))[^\r\n]*",
    )
)

_DER_B64_PKCS8_RE = re.compile(_join(r"(?<![A-Za-z0-9+/_-])", "M", "I", "I", r"[A-Za-z0-9+/=_-]{77,}"))

_KNOWN_PREFIX_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        _join("gh", "p_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("gh", "o_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("gh", "u_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("gh", "s_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("gh", "r_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("github", "_pat_", r"[A-Za-z0-9_]{20,}"),
        "|",
        _join("gl", "pat-", r"[A-Za-z0-9._-]{20,}"),
        "|",
        _join("gl", "dt-", r"[A-Za-z0-9._-]{20,}"),
        "|",
        _join("gl", "rt-", r"[A-Za-z0-9._-]{20,}"),
        "|",
        _join("gl", "cbt-", r"[A-Za-z0-9._-]{20,}"),
        "|",
        _join("xox", "[baprs]-", r"[A-Za-z0-9-]{10,}"),
        "|",
        _join("xa", "pp-", r"[A-Za-z0-9-]{10,}"),
        "|",
        _join("AK", "IA", r"[0-9A-Z]{16}"),
        "|",
        _join("AS", "IA", r"[0-9A-Z]{16}"),
        "|",
        _join("AB", "IA", r"[0-9A-Z]{16}"),
        "|",
        _join("AC", "CA", r"[0-9A-Z]{16}"),
        "|",
        _join("AI", "za", r"[0-9A-Za-z_-]{20,}"),
        "|",
        _join("ya", r"29\.", r"[0-9A-Za-z._-]{20,}"),
        "|",
        _join("sk", "-ant-", r"[A-Za-z0-9_-]{16,}"),
        "|",
        _join("sk", "-proj-", r"[A-Za-z0-9_-]{16,}"),
        "|",
        _join("sk", "-", r"(?!ssh-|ecdsa-)", r"[A-Za-z0-9_-]{20,}"),
        "|",
        _join("sk", "_live_", r"[A-Za-z0-9]{16,}"),
        "|",
        _join("sk", "_test_", r"[A-Za-z0-9]{16,}"),
        "|",
        _join("rk", "_live_", r"[A-Za-z0-9]{16,}"),
        "|",
        _join("rk", "_test_", r"[A-Za-z0-9]{16,}"),
        "|",
        _join("np", "m_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("py", "pi-", r"[A-Za-z0-9_-]{20,}"),
        "|",
        _join("h", "f_", r"[A-Za-z0-9]{20,}"),
        "|",
        _join("S", r"G\.", r"[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}"),
        "|",
        _join("do", "[po]_v1_", r"[a-f0-9]{32,}"),
        "|",
        _join("da", "pi", r"[a-f0-9]{32}"),
        "|",
        _join("AGE", "-SEC", "RET-KEY-1", r"[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}"),
        "|",
        _join("ey", r"J[A-Za-z0-9_-]{8,}\.ey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        r")(?![A-Za-z0-9_-])",
    )
)

_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)(hooks\.slack(?:-gov)?\.com/(?:services|triggers)/)",
        r"[A-Za-z0-9]{6,}/[A-Za-z0-9]{6,}/[A-Za-z0-9_-]{12,}",
    )
)

_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:(?:canary\.|ptb\.)?(?:discord|discordapp)\.com)?(?:/api/(?:v[0-9]+/)?)?/webhooks/)",
        r"[0-9]{8,22}/[A-Za-z0-9._-]{12,}",
    )
)

_AUTH_PARAM_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}[ \t]*=[ \t]*")
_AUTH_CHAIN_HINT_RE = re.compile(
    _join(
        r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=%20))(?:",
        "username|realm|nonce|uri|response|opaque|cnonce|nc|qop|algorithm|userhash|",
        "credential|signedheaders|",
        _join("sig", "nature"),
        r")[ \t]*=",
    )
)
_AUTH_CHAIN_STANDALONE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _join("Dig", "est"),
        "|",
        _join("AWS4-HMAC", "-SHA256"),
        r")([ \t]+|%20)",
    )
)
_AUTH_HOST_STOP_RE = re.compile(r"[ \t\r\n/?#;,\"'<>()]")
_HOST_PORT_RE = re.compile(r"^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$")
_DBL_SLASH_EQ_RED_RE = re.compile(
    r"(//(?:=[ \t]*|[ \t]*=[ \t]*)|=//[ \t]*)(?:\[REDACTED\](?:[ \t]+\[REDACTED\])*)[ \t]+([^\s,;)\]}\"'&]+)"
)

_AUTH_SCHEMES = _join(
    "(?:",
    _join("Bea", "rer"),
    "|",
    _join("Ba", "sic"),
    "|",
    _join("To", "ken"),
    "|",
    _join("Dig", "est"),
    "|",
    _join("Api", "Key"),
    "|",
    _join("AWS4-HMAC", "-SHA256"),
    ")",
)

_SECRET_WORD_ALT = _join(
    "(?:",
    _join("pass", "word"),
    "|",
    _join("pass", "wd"),
    "|",
    _join("pass", "phrase"),
    "|",
    _join("sec", "ret"),
    "|",
    _join("tok", "en"),
    "|",
    _join("api", "[-_]", "key"),
    "|",
    _join("api", "key"),
    "|",
    _join("auth", "_key"),
    "|",
    _join("auth", "_tok", "en"),
    "|",
    _join("auth", "_sec", "ret"),
    "|",
    _join("access", "_key"),
    "|",
    _join("access", "_tok", "en"),
    "|",
    _join("refresh", "_tok", "en"),
    "|",
    _join("client", "_sec", "ret"),
    "|",
    _join("private", "_key"),
    "|",
    _join("cred", "ential"),
    "|",
    _join("cred", "entials"),
    "|",
    _join("session", "_id"),
    "|",
    _join("bea", "rer"),
    ")",
)

_HEADER_NAMES = _join(
    "(?:",
    _join("auth", "orization"),
    "|",
    _join("proxy-", "auth", "orization"),
    "|",
    _join("x-auth-", "tok", "en"),
    "|",
    _join("x-api-", "key"),
    "|",
    _join("x-access-", "tok", "en"),
    "|",
    _join("x-sec", "ret"),
    "|",
    _join("x-tok", "en"),
    "|",
    _join("x-session-", "tok", "en"),
    "|",
    _join("x-gitlab-", "tok", "en"),
    "|",
    _join("x-hub-", "signature(?:-256)?"),
    "|",
    _join("x-amz-security-", "tok", "en"),
    "|",
    _join("x-goog-api-", "key"),
    "|",
    _join("ocp-apim-subscription-", "key"),
    "|",
    _join("private-", "tok", "en"),
    "|",
    _join("api-", "key"),
    "|",
    _join("x-ovh-", "application"),
    "|",
    _join("x-ovh-", "consumer"),
    "|",
    _join("x-ovh-", "signature"),
    "|",
    _join("x-ovh-", "tok", "en"),
    "|",
    _join("set-", "cook", "ie"),
    "|",
    _join("cook", "ie"),
    ")",
)

_HDR_NOCOLON_NAMES = _join(
    "(?:",
    _join("x-auth-", "tok", "en"),
    "|",
    _join("x-api-", "key"),
    "|",
    _join("x-access-", "tok", "en"),
    "|",
    _join("private-", "tok", "en"),
    "|",
    _join("x-ovh-", "application"),
    "|",
    _join("x-ovh-", "consumer"),
    "|",
    _join("x-ovh-", "signature"),
    "|",
    _join("x-ovh-", "tok", "en"),
    ")",
)

_BOUNDARY_PREFIX = r"(?:(?<![A-Za-z0-9-])|(?<=\\n)|(?<=\\r)|(?<=%0[aAdD]))"

_HEADER_COLON_RE = re.compile(
    _join(
        r"(?i)",
        _BOUNDARY_PREFIX,
        r"(",
        _HEADER_NAMES,
        r")([ \t]*:(?:(?:%20)+|[ \t]*)|%3[aA](?:%20)*)",
    )
)

_HEADER_NOCOLON_RE = re.compile(
    _join(
        r"(?i)",
        _BOUNDARY_PREFIX,
        r"(",
        _HDR_NOCOLON_NAMES,
        r")([ \t]*=[ \t]*|[ \t]+|%20)",
    )
)

_AUTH_SCHEME_RE = re.compile(r"(?i)^(" + _AUTH_SCHEMES + r")([ \t]+|%20)")

_ESCAPED_LINE_BREAK_RE = re.compile(r"(?i)(?:\\r\\n|\\n|\\r|%0d%0a|%0a|%0d)")

_KV_RE = re.compile(
    _join(
        r"(?i)(?:(?<![A-Za-z0-9_.-])|(?<=\\n)|(?<=\\r)|(?<=%0[aAdD]))",
        r"(?P<esc>\\{0,3})(?P<quote>[\"']?)",
        r"[A-Za-z0-9_.-]{0,64}",
        _SECRET_WORD_ALT,
        r"(?P=esc)(?P=quote)",
        r"(?P<sep>[ \t]*[:=][ \t]*)",
    )
)

_QUERY_PARAM_NAMES = _join(
    "(?:",
    _join("tok", "en"),
    "|",
    _join("access_", "tok", "en"),
    "|",
    _join("auth_", "tok", "en"),
    "|",
    _join("api_", "key"),
    "|",
    _join("api", "key"),
    "|",
    _join("sec", "ret"),
    "|",
    _join("client_", "sec", "ret"),
    "|",
    _join("pass", "word"),
    "|",
    _join("pass", "wd"),
    "|",
    _join("sig", "nature"),
    "|",
    "sig",
    "|",
    "key",
    "|",
    "auth",
    "|",
    _join("private_", "tok", "en"),
    "|",
    _join("session_", "id"),
    "|",
    "jwt",
    "|",
    _join("bea", "rer"),
    ")",
)

_QUERY_PARAM_RE = re.compile(r"(?i)([?&;]" + _QUERY_PARAM_NAMES + r"=)([^&#\s'\"\r\n]+)")

_CLI_USER_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_.-])(-u|--user)([ \t=]+|(?=[A-Za-z0-9_.%+'\"-]))")

_CLI_SECRET_FLAG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])(--[a-z0-9-]*",
        _SECRET_WORD_ALT,
        r")([ \t]*=[ \t]*|[ \t]+)",
    )
)

_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])(",
        "bea",
        "rer",
        r")([ \t]*[:=][ \t]*|[ \t]+)",
    )
)

_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_.-])(?:",
        r"(?:with|using|bad|invalid|wrong|missing|expired|supplied|provided|passed|got|received|leaked|sent)[ \t]+",
        _SECRET_WORD_ALT,
        r"(?:[ \t]+(?:is|was)[ \t]+|[ \t]*[:=][ \t]*|[ \t]+)",
        r"|",
        _SECRET_WORD_ALT,
        r"[ \t]+(?:is|was)[ \t]+",
        r")",
    )
)

_PROSE_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "auth",
        "authentication",
        "bad",
        "been",
        "configured",
        "denied",
        "empty",
        "error",
        "expected",
        "expired",
        "failed",
        "false",
        "file",
        "for",
        "format",
        "found",
        "from",
        "header",
        "in",
        "invalid",
        "is",
        "missing",
        "mismatch",
        "no",
        "none",
        "not",
        "null",
        "of",
        "or",
        "provided",
        "rejected",
        "required",
        "scheme",
        "set",
        "supplied",
        "the",
        "to",
        "token",
        "true",
        "type",
        "value",
        "valid",
        "was",
        "with",
        "wrong",
    }
)

_SAFE_UNQUOTED_LITERALS = frozenset({"true", "false", "null", "none", "yes", "no"})

_ENCODED_COLON_RE = re.compile(r"(?i)(?::|%3a|%253a)")


def _redacted_marker_len(text, idx):
    return len(_REDACTED) if text.startswith(_REDACTED, idx) else 0


def _consume_line_sep(text, idx):
    n = len(text)
    if idx < n and text[idx] == "\r":
        idx += 1
        if idx < n and text[idx] == "\n":
            idx += 1
        return idx
    if idx < n and text[idx] == "\n":
        return idx + 1
    return idx


def _find_line_end(text, start):
    n = len(text)
    pos_r = text.find("\r", start)
    pos_n = text.find("\n", start)
    if pos_r == -1:
        return n if pos_n == -1 else pos_n
    if pos_n == -1:
        return pos_r
    return pos_r if pos_r < pos_n else pos_n


def _strip_ansi_and_controls(text):
    text = _ANSI_RE.sub("", text)
    if not text.isascii():
        text = _BIDI_SURROGATE_RE.sub("", text)
        text = text.replace("\u2028", "\n").replace("\u2029", "\n")
        if not text.isascii():
            text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text


def _redact_pem_and_ppk(text, lower=None):
    if lower is None:
        lower = text.lower()
    has_pem = "-----BEGIN" in text
    has_ppk = (
        "private-" in lower or "public-lines" in lower or "argon2-salt" in lower or "putty-user-key-file-" in lower
    )
    if not has_pem and not has_ppk:
        return text

    parts = []
    pos = 0
    n = len(text)
    in_pem = False
    ppk_skip = 0
    split_it = _LINE_SPLIT_RE.finditer(text)
    while pos <= n:
        sep_m = next(split_it, None)
        if sep_m is None:
            end = n
            nxt = n + 1
            sep = ""
        else:
            end = sep_m.start()
            nxt = sep_m.end()
            sep = sep_m.group(0)
        line = text[pos:end]

        if in_pem:
            if _PEM_END_RE.search(line):
                in_pem = False
            pos = nxt
            continue

        if has_pem and _PEM_BEGIN_RE.search(line):
            parts.append(_REDACTED + sep)
            in_pem = _PEM_END_RE.search(line) is None
            pos = nxt
            continue

        if ppk_skip > 0:
            ppk_skip -= 1
            pos = nxt
            continue

        if has_ppk and line:
            pl_match = _PPK_LINES_FIELD_RE.search(line)
            if pl_match:
                parts.append(line[: pl_match.start()] + pl_match.group(1) + ": " + _REDACTED + sep)
                try:
                    ppk_skip = min(int(pl_match.group(2)), 4096)
                except ValueError:
                    ppk_skip = 0
                pos = nxt
                continue
            line = _PPK_SENSITIVE_FIELD_RE.sub(r"\1: " + _REDACTED, line)

        parts.append(line + sep)
        pos = nxt
    return "".join(parts)


_KV_PLAIN_STOP_RE = re.compile(r"[ \t\r\n,;)}\]&\"']")
_YAML_PLAIN_STOP_RE = re.compile(r"[\r\n,}]")
_UNQUOTED_STOP_MAP = {
    "\r\n": re.compile(r"[\r\n]"),
    " \t\r\n;,\"'": re.compile(r"[ \t\r\n;,\"']"),
    " \t\r\n;&|\"'": re.compile(r"[ \t\r\n;&|\"']"),
    " \t\r\n,;<>()[]{}\"'": re.compile(r"[ \t\r\n,;<>()\[\]{}\"']"),
    " \t\r\n,;)}]&\"'": _KV_PLAIN_STOP_RE,
    "\r\n,}]": _YAML_PLAIN_STOP_RE,
}


def _scan_value_end(text, start, quote="", esc_len=0, stop_chars="", stop_on_escaped_nl=True):
    n = len(text)
    idx = start
    if quote:
        esc_char = "\\" if esc_len > 0 else ""
        while idx < n:
            ch = text[idx]
            if ch == "\r" or ch == "\n":
                return idx, False
            if esc_len > 0:
                if text.startswith("\\" * esc_len + quote, idx):
                    return idx, True
                if ch == esc_char and idx + 1 < n:
                    idx += 2
                    continue
            else:
                if ch == "\\":
                    idx += 2 if idx + 1 < n else 1
                    continue
                if ch == quote:
                    return idx, True
            idx += 1
        return n, False

    stop_re = _UNQUOTED_STOP_MAP.get(stop_chars)
    if stop_re is None:
        stop_re = re.compile("[" + re.escape(stop_chars) + "]")
    m = stop_re.search(text, start)
    idx = m.start() if m is not None else n
    if stop_on_escaped_nl and idx > start:
        esc_m = _ESCAPED_LINE_BREAK_RE.search(text, start, idx)
        if esc_m is not None:
            return esc_m.start(), False
    return idx, False


def _exact_redacted_end(text, val_start, quote="", stop_chars=" \t\r\n,;)}]&\"'<>"):
    if val_start >= len(text) or text[val_start] != "[":
        return 0, False
    rlen = _redacted_marker_len(text, val_start)
    if not rlen:
        return 0, False
    end = val_start + rlen
    n = len(text)
    if quote:
        if end < n and text[end] == quote:
            return end, True
        return 0, False
    if end == n or text[end] in stop_chars:
        return end, False
    if text[end] == "]":
        k = end
        while k < n and text[k] == "]":
            k += 1
        if k == n or text[k] in stop_chars:
            return end, False
        if text[k] == "\\" and k + 1 < n and text[k + 1] in ("r", "n"):
            return end, False
        if text[k] == "%" and k + 3 <= n and text[k : k + 3].lower() in ("%0d", "%0a", "%20"):
            return end, False
        return 0, False
    # Treat literal escaped line breaks and percent-encoded delimiters as boundaries too.
    if text[end] == "\\" and end + 1 < n and text[end + 1] in ("r", "n"):
        return end, False
    if text[end] == "%" and end + 3 <= n and text[end : end + 3].lower() in ("%0d", "%0a", "%20"):
        return end, False
    return 0, False


def _looks_like_smuggled_token(tok):
    if not tok or tok == _REDACTED:
        return False
    low = tok.lower()
    if low in _PROSE_STOPWORDS or low in _SAFE_UNQUOTED_LITERALS:
        return False
    if tok.startswith("-") or low.startswith(("http://", "https://")):
        return False
    if tok.endswith(":"):
        return False
    if "=" in tok:
        eq = tok.find("=")
        if eq > 0 and eq < len(tok) - 1 and tok[eq - 1].isalpha() and not tok.endswith("="):
            return False
    if len(tok) >= 12:
        return True
    return any(ch.isdigit() or ch.isupper() or ch in "_/+=" for ch in tok)


def _scan_unquoted_token_end(text, start, stop_chars):
    n = len(text)
    stop_re = _UNQUOTED_STOP_MAP.get(stop_chars)
    if stop_re is None:
        stop_re = re.compile("[" + re.escape(stop_chars) + "]")
    m = stop_re.search(text, start)
    end = m.start() if m is not None else n
    if end > start:
        esc_m = _ESCAPED_LINE_BREAK_RE.search(text, start, end)
        if esc_m is not None:
            end = esc_m.start()
    return end


def _consume_smuggled_redacted_end(text, val_start, stop_chars=" \t\r\n,;)}]&\"'"):
    """Consume optional '/'/'=' chunks plus >=1 [REDACTED] and any smuggled tail token."""
    n = len(text)
    if val_start >= n or text[val_start] not in ("[", "/", "="):
        return 0
    rlen = len(_REDACTED)
    if text[val_start] == "[":
        if not text.startswith(_REDACTED, val_start):
            return 0
        end = val_start + rlen
        if end == n or (text[end] in stop_chars and text[end] not in " \t"):
            return end
    idx = val_start
    saw_redacted = False
    while idx < n:
        if text.startswith(_REDACTED, idx):
            saw_redacted = True
            idx += len(_REDACTED)
            continue
        ch = text[idx]
        if ch == "/" or ch == "=":
            idx += 1
            continue
        if ch == " " or ch == "\t":
            ws_end = idx
            while ws_end < n and text[ws_end] in " \t":
                ws_end += 1
            if not saw_redacted:
                if ws_end < n and (text.startswith(_REDACTED, ws_end) or text[ws_end] in "/="):
                    idx = ws_end
                    continue
                return 0
            if ws_end >= n:
                return idx
            if text.startswith(_REDACTED, ws_end):
                idx = ws_end
                continue
            if text[ws_end] in "/=":
                peek = ws_end
                while peek < n and text[peek] in "/=":
                    peek += 1
                while peek < n and text[peek] in " \t":
                    peek += 1
                if peek < n and text.startswith(_REDACTED, peek):
                    idx = ws_end
                    continue
            tok_end = _scan_unquoted_token_end(text, ws_end, stop_chars)
            if tok_end > ws_end:
                pct_sp = text.lower().find("%20", ws_end, tok_end) if "%" in text[ws_end:tok_end] else -1
                if pct_sp != -1:
                    tok_end = pct_sp
            if _looks_like_smuggled_token(text[ws_end:tok_end]):
                return tok_end
            return idx
        if not saw_redacted:
            return 0
        if ch in stop_chars:
            return idx
        if ch == "]":
            k = idx
            while k < n and text[k] == "]":
                k += 1
            if k == n or text[k] in stop_chars:
                return idx
            if text[k] == "\\" and k + 1 < n and text[k + 1] in ("r", "n"):
                return idx
            if text[k] == "%" and k + 3 <= n and text[k : k + 3].lower() in ("%0d", "%0a", "%20"):
                return idx
        if ch == "%" and idx + 3 <= n and text[idx : idx + 3].lower() in ("%0d", "%0a", "%20"):
            return idx
        tok_end = _scan_unquoted_token_end(text, idx, stop_chars)
        return tok_end if tok_end > idx else idx
    return idx if saw_redacted else 0


def _scan_auth_params_end(text, lower, start):
    """Scan an RFC 7616 Digest / AWS4-HMAC-SHA256 parameter chain starting at `start`."""
    n = len(text)
    idx = start
    open_br = 0
    while idx < n and (text[idx] == "[" or (open_br > 0 and text[idx] in " \t")):
        if text[idx] in " \t":
            idx += 1
            continue
        if text.startswith(_REDACTED, idx):
            idx += len(_REDACTED)
            while idx < n and (text[idx] == "]" or text[idx] in " \t"):
                if text[idx] == "]":
                    if open_br > 0:
                        open_br -= 1
                idx += 1
            sep_end = idx
            while sep_end < n and text[sep_end] in " \t":
                sep_end += 1
            if sep_end < n and text[sep_end] == ",":
                sep_end += 1
                while sep_end < n and text[sep_end] in " \t":
                    sep_end += 1
            elif lower.startswith("%20", sep_end):
                while lower.startswith("%20", sep_end):
                    sep_end += 3
                if sep_end < n and text[sep_end] == ",":
                    sep_end += 1
                    while sep_end < n and text[sep_end] in " \t":
                        sep_end += 1
                    while lower.startswith("%20", sep_end):
                        sep_end += 3
            idx = sep_end
            continue
        open_br += 1
        idx += 1

    seen_any = False
    while idx < n:
        ch = text[idx]
        if ch in "\r\n;":
            break
        if _ESCAPED_LINE_BREAK_RE.match(text, idx):
            break
        pm = _AUTH_PARAM_NAME_RE.match(text, idx)
        if pm is None:
            break
        val_i = pm.end()
        if val_i >= n:
            idx = val_i
            seen_any = True
            break
        esc = ""
        quote = ""
        bs_end = val_i
        while bs_end < n and bs_end - val_i < 3 and text[bs_end] == "\\":
            bs_end += 1
        if bs_end < n and text[bs_end] in ('"', "'"):
            esc = text[val_i:bs_end]
            quote = text[bs_end]
            vend, closed = _scan_value_end(text, bs_end + 1, quote=quote, esc_len=len(esc))
            idx = vend + (len(esc) + 1 if closed else 0)
        else:
            vend = _scan_unquoted_token_end(text, val_i, " \t\r\n,;])\"'")
            pct_sp = lower.find("%20", val_i, vend) if "%" in text[val_i:vend] else -1
            if pct_sp != -1:
                vend = pct_sp
            if vend == val_i:
                break
            idx = vend
        seen_any = True

        after = idx
        saw_comma = False
        while after < n:
            if text[after] in " \t":
                after += 1
            elif lower.startswith("%20", after):
                after += 3
            elif text[after] == "," and not saw_comma:
                saw_comma = True
                after += 1
            else:
                break
        if after > idx and after < n and _AUTH_PARAM_NAME_RE.match(text, after):
            idx = after
            continue
        break

    if not seen_any:
        return start
    while open_br > 0 and idx < n and text[idx] == "]":
        idx += 1
        open_br -= 1
    return idx


def _redact_auth_scheme_chains(text, lower=None):
    if lower is None:
        lower = text.lower()
    if "digest" not in lower and "aws4-hmac-sha256" not in lower:
        return text
    it = _AUTH_CHAIN_STANDALONE_RE.finditer(text)
    m = next(it, None)
    if m is None:
        return text
    parts = []
    pos = 0
    changed = False
    n = len(text)
    while m is not None:
        if m.start() < pos:
            m = next(it, None)
            continue
        val_start = m.end()
        chain_end = _scan_auth_params_end(text, lower, val_start)
        if chain_end > val_start and _AUTH_CHAIN_HINT_RE.search(text, val_start, chain_end):
            parts.append(text[pos:val_start])
            parts.append(_REDACTED)
            pos = chain_end
            changed = True
        elif text.startswith("[[", val_start):
            close_idx = text.find("]]", val_start + 2)
            if close_idx != -1:
                seg = text[val_start : close_idx + 2]
                if "\r" not in seg and "\n" not in seg and seg != "[REDACTED]":
                    if not (seg.startswith("[[") and seg.endswith("]]") and seg[2:-2] == "REDACTED"):
                        parts.append(text[pos:val_start])
                        parts.append(_REDACTED)
                        pos = close_idx + 2
                        changed = True
        m = next(it, None)
    if not changed:
        return text
    parts.append(text[pos:n])
    return "".join(parts)


def _redact_query_params(text, lower=None):
    it = _QUERY_PARAM_RE.finditer(text)
    m = next(it, None)
    if m is None:
        return text
    parts = []
    pos = 0
    n = len(text)
    stop_chars = "&# \t\r\n'\",;)]}"
    while m is not None:
        if m.start() < pos:
            m = next(it, None)
            continue
        val_start = m.end(1)
        val_end = m.end(2)
        if text[val_start] in ("[", "/", "="):
            smug_end = _consume_smuggled_redacted_end(text, val_start, stop_chars=stop_chars)
            if smug_end > val_end:
                val_end = smug_end
        parts.append(text[pos:val_start])
        parts.append(_REDACTED)
        pos = val_end
        m = next(it, None)
    parts.append(text[pos:n])
    return "".join(parts)


def _redact_dbl_slash_eq_red(text):
    it = _DBL_SLASH_EQ_RED_RE.finditer(text)
    m = next(it, None)
    if m is None:
        return text
    parts = []
    pos = 0
    changed = False
    while m is not None:
        if m.start() < pos:
            m = next(it, None)
            continue
        if _looks_like_smuggled_token(m.group(2)):
            parts.append(text[pos : m.end(1)])
            parts.append(_REDACTED)
            pos = m.end()
            changed = True
        m = next(it, None)
    if not changed:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _redact_headers(text, lower=None):
    if lower is None:
        lower = text.lower()
    if (
        "auth" not in lower
        and "key" not in lower
        and "tok" not in lower
        and "sec" not in lower
        and "ovh" not in lower
        and "cook" not in lower
        and "sig" not in lower
    ):
        return text

    parts = []
    pos = 0
    n = len(text)
    has_nocolon = "x-" in lower or "private-" in lower
    m1 = _HEADER_COLON_RE.search(text, 0) if (":" in text or "%3a" in lower) else None
    m2 = _HEADER_NOCOLON_RE.search(text, 0) if has_nocolon else None
    if m1 is None and m2 is None:
        return text
    while pos < n:
        if m1 is not None and m1.start() < pos:
            m1 = _HEADER_COLON_RE.search(text, pos)
        if m2 is not None and m2.start() < pos:
            m2 = _HEADER_NOCOLON_RE.search(text, pos)
        if m1 is None and m2 is None:
            parts.append(text[pos:])
            break
        if m2 is None or (m1 is not None and m1.start() <= m2.start()):
            m = m1
            assert_colon = True
        else:
            m = m2
            assert_colon = False

        parts.append(text[pos : m.end()])
        hdr_name = m.group(1).lower()
        val_start = m.end()
        if hdr_name.startswith("cook") or hdr_name.startswith("set-cook"):
            val_end, _closed = _scan_value_end(text, val_start, stop_chars="\r\n")
            raw_val = text[val_start:val_end]
            if not raw_val.strip() or raw_val.strip() == _REDACTED:
                parts.append(raw_val)
            else:
                parts.append(_REDACTED)
            pos = val_end
            continue

        prefix_emit = ""
        is_param_scheme = False
        bracketed_scheme = False
        if assert_colon and "auth" in hdr_name:
            scheme_start = val_start
            skip_br = 0
            while scheme_start < n and text[scheme_start] == "[" and not text.startswith(_REDACTED, scheme_start):
                scheme_start += 1
                skip_br += 1
            scheme_m = _AUTH_SCHEME_RE.match(text[scheme_start : scheme_start + 32])
            if scheme_m is not None:
                scheme_word = scheme_m.group(1).lower()
                is_param_scheme = scheme_word in ("digest", "aws4-hmac-sha256")
                if skip_br > 0 and is_param_scheme:
                    bracketed_scheme = True
                    val_start = scheme_start + len(scheme_m.group(0))
                elif skip_br == 0:
                    prefix_emit = scheme_m.group(0)
                    val_start += len(prefix_emit)

        if is_param_scheme:
            chain_end = _scan_auth_params_end(text, lower, val_start)
            if chain_end > val_start:
                if bracketed_scheme:
                    while chain_end < n and text[chain_end] == "]":
                        chain_end += 1
                parts.append(prefix_emit + _REDACTED)
                pos = chain_end
                continue

        quote = ""
        if val_start < n and text[val_start] in ("'", '"'):
            quote = text[val_start]
            val_start += 1
        stop_chars = " \t\r\n;,\"'"
        if not quote and val_start < n and text[val_start] in ("[", "/", "="):
            smug_end = _consume_smuggled_redacted_end(text, val_start, stop_chars=stop_chars)
            if smug_end:
                parts.append(prefix_emit + _REDACTED)
                pos = smug_end
                continue
        if val_start < n and text[val_start] == "[":
            rend, rclosed = _exact_redacted_end(text, val_start, quote=quote, stop_chars=stop_chars)
            if rend:
                parts.append(prefix_emit + (quote if quote else "") + _REDACTED + (quote if rclosed else ""))
                pos = rend + (1 if rclosed else 0)
                continue

        if quote:
            val_end, closed = _scan_value_end(text, val_start, quote=quote)
        else:
            val_end, closed = _scan_value_end(text, val_start, stop_chars=stop_chars)
            pct_sp = lower.find("%20", val_start, val_end)
            if pct_sp != -1:
                val_end = pct_sp
        raw_val = text[val_start:val_end]
        if not raw_val:
            parts.append(prefix_emit + (quote if quote else "") + (quote if quote and closed else ""))
        else:
            parts.append(prefix_emit + (quote if quote else "") + _REDACTED + (quote if quote and closed else ""))
        pos = val_end + (1 if quote and closed else 0)

    return "".join(parts)


def _redact_kv_pairs(text, lower=None):
    it = _KV_RE.finditer(text)
    m = next(it, None)
    if m is None:
        return text
    if lower is None:
        lower = text.lower()
    check_esc_nl = ("\\" in text) or ("%0" in lower)
    kv_stop_search = _KV_PLAIN_STOP_RE.search
    yaml_stop_search = _YAML_PLAIN_STOP_RE.search
    parts = []
    pos = 0
    line_start = 0
    n = len(text)
    while m is not None:
        m_start = m.start()
        if m_start < pos:
            m = next(it, None)
            continue
        m_end = m.end()
        parts.append(text[pos:m_end])
        val_start = m_end
        if val_start >= n:
            pos = val_start
            break

        ch0 = text[val_start]
        esc = m.group(1)
        quote = m.group(2)

        # Detect quoted value (plain or backslash-escaped JSON quote).
        val_esc = ""
        val_quote = ""
        if esc and quote and text.startswith(esc + quote, val_start):
            val_esc = esc
            val_quote = quote
            val_start += len(esc) + 1
        elif ch0 == "'" or ch0 == '"':
            val_quote = ch0
            val_start += 1

        if val_quote:
            val_end, closed = _scan_value_end(text, val_start, quote=val_quote, esc_len=len(val_esc))
            raw_val = text[val_start:val_end]
            marker = _REDACTED if (raw_val and raw_val != _REDACTED) else raw_val
            open_q = val_esc + val_quote
            close_q = (val_esc + val_quote) if closed else ""
            parts.append(open_q + marker + close_q)
            pos = val_end + (len(val_esc) + 1 if closed else 0)
            m = next(it, None)
            continue

        # Preserve standalone [REDACTED] markers verbatim while absorbing smuggled tails.
        scan_from = val_start
        if ch0 in ("[", "/", "="):
            smug_end = _consume_smuggled_redacted_end(text, val_start, stop_chars=" \t\r\n,;)}]&\"'")
            if smug_end:
                parts.append(_REDACTED)
                pos = smug_end
                m = next(it, None)
                continue
        if ch0 == "[":
            rend, _ = _exact_redacted_end(text, val_start, stop_chars=" \t\r\n,;)}]&\"'")
            if rend:
                parts.append(_REDACTED)
                pos = rend
                m = next(it, None)
                continue
            scan_from = val_start + _redacted_marker_len(text, val_start)

        sep = m.group(3)
        if ":" in sep:
            pr = text.rfind("\r", line_start, m_start)
            pn = text.rfind("\n", line_start, m_start)
            sep_last = pr if pr > pn else pn
            if sep_last != -1:
                line_start = sep_last + 1
            is_yaml_line = not text[line_start:m_start].strip()
        else:
            is_yaml_line = False

        sm = (yaml_stop_search if is_yaml_line else kv_stop_search)(text, scan_from)
        val_end = sm.start() if sm is not None else n
        if check_esc_nl and val_end > scan_from:
            esc_m = _ESCAPED_LINE_BREAK_RE.search(text, scan_from, val_end)
            if esc_m is not None:
                val_end = esc_m.start()

        raw_val = text[val_start:val_end]
        if is_yaml_line:
            comment_idx = raw_val.find(" #")
            if comment_idx != -1:
                val_end = val_start + comment_idx
                raw_val = text[val_start:val_end]
            stripped_val = raw_val.strip()
        else:
            stripped_val = raw_val

        if not stripped_val or stripped_val.lower() in _SAFE_UNQUOTED_LITERALS:
            parts.append(raw_val)
        else:
            trail_ws = raw_val[len(raw_val.rstrip(" \t")) :]
            parts.append(_REDACTED + trail_ws)
        pos = val_end
        m = next(it, None)

    parts.append(text[pos:])
    return "".join(parts)


def _rfind_line_start_bounded(text, floor, idx):
    pos_r = text.rfind("\r", floor, idx)
    pos_n = text.rfind("\n", floor, idx)
    best = pos_r if pos_r > pos_n else pos_n
    return floor if best == -1 else best + 1


def _scan_spaced_cli_pw_end(text, start, stop_chars):
    """Consume a password token after spaced '-u user: pw' or '-u user : pw'."""
    n = len(text)
    if start >= n:
        return start, False, "", False
    ch = text[start]
    if ch in ("'", '"'):
        vend, closed = _scan_value_end(text, start + 1, quote=ch)
        if vend > start + 1:
            return vend + (1 if closed else 0), True, ch, closed
        return start, False, "", False
    vend = _scan_unquoted_token_end(text, start, stop_chars)
    tok = text[start:vend]
    low = tok.lower()
    if not tok or tok.startswith("-") or low.startswith(("http://", "https://")):
        return start, False, "", False
    return vend, True, "", False


def _redact_cli_flags(text, lower=None):
    if lower is None:
        lower = text.lower()
    m1 = _CLI_USER_FLAG_RE.search(text, 0) if ("-u" in text or "--user" in text) else None
    m2 = _CLI_SECRET_FLAG_RE.search(text, 0) if "--" in text else None
    if m1 is None and m2 is None:
        return text
    parts = []
    pos = 0
    n = len(text)
    while pos < n:
        if m1 is not None and m1.start() < pos:
            m1 = _CLI_USER_FLAG_RE.search(text, pos)
        if m2 is not None and m2.start() < pos:
            m2 = _CLI_SECRET_FLAG_RE.search(text, pos)
        if m1 is None and m2 is None:
            parts.append(text[pos:])
            break
        if m2 is None or (m1 is not None and m1.start() <= m2.start()):
            m = m1
            require_colon = True
        else:
            m = m2
            require_colon = False

        parts.append(text[pos : m.end()])
        val_start = m.end()
        quote = ""
        if val_start < n and text[val_start] in ("'", '"'):
            quote = text[val_start]
            val_start += 1
        stop_chars = " \t\r\n;&|\"'"
        if not require_colon and not quote and val_start < n and text[val_start] in ("[", "/", "="):
            smug_end = _consume_smuggled_redacted_end(text, val_start, stop_chars=stop_chars)
            if smug_end:
                parts.append(_REDACTED)
                pos = smug_end
                continue
        if val_start < n and text[val_start] == "[":
            rend, rclosed = _exact_redacted_end(text, val_start, quote=quote, stop_chars=stop_chars)
            if rend:
                parts.append((quote if quote else "") + _REDACTED + (quote if rclosed else ""))
                pos = rend + (1 if rclosed else 0)
                continue
        if quote:
            val_end, closed = _scan_value_end(text, val_start, quote=quote)
        else:
            val_end, closed = _scan_value_end(text, val_start, stop_chars=stop_chars)
        raw_val = text[val_start:val_end]
        should_redact = bool(raw_val)
        consume_end = val_end + (1 if quote and closed else 0)
        close_q = quote if (quote and closed) else ""
        if should_redact and require_colon:
            colon_idx = raw_val.find(":")
            should_redact = colon_idx >= 0 and colon_idx < len(raw_val) - 1
            if not should_redact and not raw_val.lower().startswith(("http://", "https://")):
                ws_pos = consume_end
                while ws_pos < n and text[ws_pos] in " \t":
                    ws_pos += 1
                if colon_idx == len(raw_val) - 1 and not quote:
                    pw_end, ok, _pw_q, _pw_c = _scan_spaced_cli_pw_end(text, ws_pos, stop_chars)
                    if ok:
                        should_redact = True
                        consume_end = pw_end
                        close_q = ""
                elif colon_idx == -1 and ws_pos < n and text[ws_pos] == ":":
                    after_c = ws_pos + 1
                    while after_c < n and text[after_c] in " \t":
                        after_c += 1
                    pw_end, ok, pw_q, pw_c = _scan_spaced_cli_pw_end(text, after_c, stop_chars)
                    if ok:
                        should_redact = True
                        consume_end = pw_end
                        close_q = pw_q if (quote and pw_q == quote and pw_c) else (quote if quote else "")
        parts.append(quote + (_REDACTED if should_redact else raw_val) + close_q)
        pos = consume_end
    return "".join(parts)


def _redact_prose(text, lower=None):
    if lower is None:
        lower = text.lower()
    use_m1 = "bea" in lower
    use_m2 = " " in text or "\t" in text
    m1 = _PROSE_BEARER_RE.search(text, 0) if use_m1 else None
    m2 = _PROSE_TOK_RE.search(text, 0) if use_m2 else None
    if m1 is None and m2 is None:
        return text
    stop_chars = " \t\r\n,;<>()[]{}\"'"
    stop_re = _UNQUOTED_STOP_MAP[stop_chars]
    stop_search = stop_re.search
    check_esc_nl = ("\\" in text) or ("%0" in lower)
    parts = []
    pos = 0
    n = len(text)
    changed = False
    while pos < n:
        if m1 is not None and m1.start() < pos:
            m1 = _PROSE_BEARER_RE.search(text, pos)
        if m2 is not None and m2.start() < pos:
            m2 = _PROSE_TOK_RE.search(text, pos)
        if m1 is None and m2 is None:
            parts.append(text[pos:])
            break
        if m2 is None or (m1 is not None and m1.start() <= m2.start()):
            m = m1
            is_bearer = True
        else:
            m = m2
            is_bearer = False

        parts.append(text[pos : m.end()])
        val_start = m.end()
        quote = ""
        if val_start < n and text[val_start] in ("'", '"'):
            quote = text[val_start]
            val_start += 1
        scan_from = val_start
        if not quote and val_start < n and text[val_start] in ("[", "/", "="):
            smug_end = _consume_smuggled_redacted_end(text, val_start, stop_chars=stop_chars)
            if smug_end:
                changed = True
                parts.append(_REDACTED)
                pos = smug_end
                continue
        if val_start < n and text[val_start] == "[":
            rend, rclosed = _exact_redacted_end(text, val_start, quote=quote, stop_chars=stop_chars)
            if rend:
                parts.append((quote if quote else "") + _REDACTED + (quote if rclosed else ""))
                pos = rend + (1 if rclosed else 0)
                continue
            scan_from = val_start + _redacted_marker_len(text, val_start)
        if quote:
            val_end, closed = _scan_value_end(text, scan_from, quote=quote)
        else:
            sm = stop_search(text, scan_from)
            val_end = sm.start() if sm is not None else n
            if check_esc_nl and val_end > scan_from:
                esc_m = _ESCAPED_LINE_BREAK_RE.search(text, scan_from, val_end)
                if esc_m is not None:
                    val_end = esc_m.start()
            closed = False
        raw_val = text[val_start:val_end]
        sep_text = m.group(0)
        has_explicit_sep = (":" in sep_text) or ("=" in sep_text)
        min_len = 1 if has_explicit_sep else (6 if is_bearer else 4)
        should_redact = len(raw_val) >= min_len and (has_explicit_sep or raw_val.lower() not in _PROSE_STOPWORDS)
        close_q = quote if (quote and closed) else ""
        if should_redact:
            changed = True
            parts.append(quote + _REDACTED + close_q)
        else:
            parts.append(quote + raw_val + close_q)
        pos = val_end + (1 if quote and closed else 0)
    return "".join(parts) if changed else text


def _next_at_marker(text, lower, search_from, cache):
    next_at, next_p40, next_p2540 = cache
    if next_at != -1 and next_at < search_from:
        next_at = text.find("@", search_from)
    if next_p40 != -1 and next_p40 < search_from:
        next_p40 = lower.find("%40", search_from)
    if next_p2540 != -1 and next_p2540 < search_from:
        next_p2540 = lower.find("%2540", search_from)
    cache = (next_at, next_p40, next_p2540)

    best_pos = next_at
    best_len = 1 if next_at != -1 else 0
    if next_p40 != -1 and (best_pos == -1 or next_p40 < best_pos):
        best_pos = next_p40
        best_len = 3
    if next_p2540 != -1 and (best_pos == -1 or next_p2540 < best_pos):
        best_pos = next_p2540
        best_len = 5
    return best_pos, best_len, cache


def _find_scheme_before(text, floor, at_pos):
    """Find rightmost '://' or '//' on the same line between floor and at_pos (bounded)."""
    line_start = _rfind_line_start_bounded(text, floor, at_pos)
    idx = text.rfind("://", line_start, at_pos)
    if idx != -1:
        after_scheme = idx + 3
        seg = text[after_scheme:at_pos]
        if "/" not in seg:
            return after_scheme, True
    idx = text.rfind("//", line_start, at_pos)
    if idx != -1:
        after_slashes = idx + 2
        seg = text[after_slashes:at_pos]
        if "/" not in seg and "\r" not in seg and "\n" not in seg:
            return after_slashes, True
    return -1, False


def _scan_authority_host_end(text, start):
    m = _AUTH_HOST_STOP_RE.search(text, start)
    return m.start() if m is not None else len(text)


def _is_bare_secret_after_redacted_at(host_tok):
    if not host_tok or host_tok == _REDACTED:
        return False
    if "_" in host_tok or "=" in host_tok or "+" in host_tok:
        return True
    if "%" in host_tok and not (host_tok.startswith("[") and "]" in host_tok):
        return True
    if ":" in host_tok:
        return not _HOST_PORT_RE.match(host_tok)
    if "." not in host_tok and host_tok.lower() not in ("localhost", "host") and len(host_tok) >= 6:
        return True
    return False


def _scan_after_at_slash_end(text, lower, start):
    """Scan a smuggled token immediately following '[REDACTED]@/' up to host-stop or next '@' marker."""
    n = len(text)
    end = _scan_authority_host_end(text, start)
    if end > start:
        p_at = text.find("@", start, end)
        p_40 = lower.find("%40", start, end) if "%" in text[start:end] else -1
        p_2540 = lower.find("%2540", start, end) if "%" in text[start:end] else -1
        for p in (p_at, p_40, p_2540):
            if p != -1 and p < end:
                end = p
    return end if end <= n else n


def _is_preceded_by_redacted_slash(text, lower, idx, floor):
    rlen = len(_REDACTED)
    if idx >= floor + rlen + 1 and text[idx - 1] == "/":
        s = idx - 1
        while s > floor and text[s - 1] == "/":
            s -= 1
        if s >= floor + rlen and text.startswith(_REDACTED, s - rlen):
            return True
    if idx >= floor + rlen + 3 and lower[idx - 3 : idx] == "%2f":
        if text.startswith(_REDACTED, idx - 3 - rlen):
            return True
    return False


def _match_smuggled_after_at(text, lower, sep_end, authority_end, n):
    """Return (emit_to, redact_end) when a bare secret, '/<S>', or ' <S>' follows '[REDACTED]@'."""
    host_tok = text[sep_end:authority_end]
    if _is_bare_secret_after_redacted_at(host_tok):
        return sep_end, authority_end
    if not host_tok and authority_end < n:
        ch = text[authority_end]
        if ch == "/":
            slash_end = authority_end
            while slash_end < n and text[slash_end] == "/":
                slash_end += 1
            after_end = _scan_after_at_slash_end(text, lower, slash_end)
            after_tok = text[slash_end:after_end]
            if after_tok and after_tok != _REDACTED:
                return slash_end, after_end
        elif ch in " \t":
            ws_end = authority_end
            while ws_end < n and text[ws_end] in " \t":
                ws_end += 1
            tok_end = _scan_unquoted_token_end(text, ws_end, " \t\r\n,;<>()[]{}\"'")
            if _looks_like_smuggled_token(text[ws_end:tok_end]):
                return ws_end, tok_end
    return 0, 0


def _redact_bare_at_slash(text, lower=None):
    if lower is None:
        lower = text.lower()
    next_at = text.find("@")
    next_p40 = lower.find("%40")
    next_p2540 = lower.find("%2540")
    if next_at == -1 and next_p40 == -1 and next_p2540 == -1:
        return text
    has_pct_at = next_p40 != -1 or next_p2540 != -1
    cache = (next_at, next_p40, next_p2540)
    next_slashes = text.find("//")
    stop_search = _AUTH_HOST_STOP_RE.search
    stop_chars = " \t\r\n/?#;,\"'<>()"
    rlen = len(_REDACTED)
    parts = None
    emit_from = 0
    floor = 0
    search_from = 0
    n = len(text)
    while search_from < n:
        if has_pct_at:
            at_pos, at_len, cache = _next_at_marker(text, lower, search_from, cache)
        else:
            if next_at != -1 and next_at < search_from:
                next_at = text.find("@", search_from)
            at_pos = next_at
            at_len = 1 if next_at != -1 else 0
        if at_pos == -1:
            break

        # Advance over contiguous '[' runs when not at a redaction marker.
        if floor < n and text[floor] == "[" and _redacted_marker_len(text, floor) == 0:
            skip = floor
            while skip < at_pos and text[skip] == "[":
                skip += 1
            if skip > floor:
                floor = skip

        # Find rightmost chained '@'/'%40'/'%2540' within the same authority segment.
        sep_pos = at_pos
        sep_len = at_len
        after_at = sep_pos + sep_len
        if after_at >= n or text[after_at] in stop_chars:
            authority_end = after_at
        else:
            hm = stop_search(text, after_at)
            authority_end = hm.start() if hm is not None else n
            if has_pct_at:
                while True:
                    probe_from = sep_pos + sep_len
                    nxt_pos, nxt_len, cache = _next_at_marker(text, lower, probe_from, cache)
                    if nxt_pos != -1 and nxt_pos < authority_end:
                        sep_pos = nxt_pos
                        sep_len = nxt_len
                    else:
                        break
            else:
                while True:
                    probe_from = sep_pos + sep_len
                    if next_at != -1 and next_at < probe_from:
                        next_at = text.find("@", probe_from)
                    if next_at != -1 and next_at < authority_end:
                        sep_pos = next_at
                        sep_len = 1
                    else:
                        break

        if next_slashes != -1 and next_slashes < floor:
            next_slashes = text.find("//", floor)
        if next_slashes != -1 and next_slashes < sep_pos:
            cred_start, has_scheme = _find_scheme_before(text, floor, sep_pos)
        else:
            cred_start, has_scheme = -1, False
        if has_scheme:
            # Handle https:// user:pass@host and //= [REDACTED] tok@host cleanly.
            cand = cred_start
            while cand < sep_pos and text[cand] in " \t":
                cand += 1
            seg = text[cred_start:sep_pos]
            if "/" in seg or "\r" in seg or "\n" in seg:
                has_scheme = False
            elif " " in seg or "\t" in seg:
                leading_ws = cand > cred_start and (" " not in text[cand:sep_pos] and "\t" not in text[cand:sep_pos])
                if not (leading_ws or _REDACTED in seg or _ENCODED_COLON_RE.search(seg) is not None or "=" in seg):
                    has_scheme = False

        sep_end = sep_pos + sep_len
        if not has_scheme:
            # Scan backwards monotonically down to floor for bare userinfo.
            cred_start = sep_pos
            while cred_start > floor and text[cred_start - 1] not in stop_chars:
                cred_start -= 1
            seg = text[cred_start:sep_pos]
            if seg:
                low_seg = lower[cred_start:sep_pos] if "%" in seg else seg
                has_colon = ":" in seg or "%3a" in low_seg or "%253a" in low_seg
            else:
                has_colon = False
            is_chained = sep_pos != at_pos
            has_path_after = authority_end < n and text[authority_end] == "/"
            has_secret_bare = has_path_after and len(seg) >= 12 and "." not in seg
            smuggled_after_red_slash = bool(seg) and _is_preceded_by_redacted_slash(text, lower, cred_start, floor)
            if not (has_colon or is_chained or has_secret_bare or smuggled_after_red_slash):
                if seg == _REDACTED:
                    emit_to, red_end = _match_smuggled_after_at(text, lower, sep_end, authority_end, n)
                    if red_end:
                        if parts is None:
                            parts = []
                        parts.append(text[emit_from:emit_to])
                        parts.append(_REDACTED)
                        emit_from = red_end
                        floor = red_end
                        search_from = red_end
                        continue
                elif not seg and cred_start > floor and text[cred_start - 1] == "/":
                    if _is_preceded_by_redacted_slash(text, lower, cred_start, floor):
                        emit_to, red_end = _match_smuggled_after_at(text, lower, sep_end, authority_end, n)
                        if red_end:
                            if parts is None:
                                parts = []
                            parts.append(text[emit_from:emit_to])
                            parts.append(_REDACTED)
                            emit_from = red_end
                            floor = red_end
                            search_from = red_end
                            continue
                    prev_end = cred_start - 1
                    prev_start = prev_end
                    while prev_start > floor and text[prev_start - 1] not in stop_chars:
                        prev_start -= 1
                    prev_seg = text[prev_start:prev_end]
                    if (
                        prev_seg
                        and prev_seg != _REDACTED
                        and _is_preceded_by_redacted_slash(text, lower, prev_start, floor)
                    ):
                        if parts is None:
                            parts = []
                        parts.append(text[emit_from:prev_start])
                        parts.append(_REDACTED)
                        emit_from = prev_end
                        floor = sep_end
                        search_from = sep_end
                        continue
                floor = sep_end
                search_from = sep_end
                continue

        seg = text[cred_start:sep_pos]
        if seg == _REDACTED:
            emit_to, red_end = _match_smuggled_after_at(text, lower, sep_end, authority_end, n)
            if red_end:
                if parts is None:
                    parts = []
                parts.append(text[emit_from:emit_to])
                parts.append(_REDACTED)
                emit_from = red_end
                floor = red_end
                search_from = red_end
                continue
            floor = sep_end
            search_from = sep_end
            continue

        if seg:
            if parts is None:
                parts = []
            parts.append(text[emit_from:cred_start])
            parts.append(_REDACTED)
            emit_from = sep_pos
            floor = sep_end
            host_tok = text[floor:authority_end]
            if _is_bare_secret_after_redacted_at(host_tok):
                parts.append(text[emit_from:floor])
                parts.append(_REDACTED)
                emit_from = authority_end
                floor = authority_end
            search_from = floor
        else:
            if cred_start >= floor + rlen and _is_preceded_by_redacted_slash(text, lower, cred_start, floor):
                emit_to, red_end = _match_smuggled_after_at(text, lower, sep_end, authority_end, n)
                if red_end:
                    if parts is None:
                        parts = []
                    parts.append(text[emit_from:emit_to])
                    parts.append(_REDACTED)
                    emit_from = red_end
                    floor = red_end
                    search_from = red_end
                    continue
            floor = sep_end
            search_from = sep_end

    if parts is None:
        return text
    parts.append(text[emit_from:])
    return "".join(parts)


def _collapse_redacted_brackets(text):
    if _REDACTED not in text or ("[[" not in text and "][" not in text):
        return text
    token = _REDACTED
    token_len = len(token)
    inner_len = len("REDACTED")
    parts = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find(token, pos)
        if idx == -1:
            parts.append(text[pos:])
            break
        open_start = idx
        while open_start > pos and text[open_start - 1] == "[":
            open_start -= 1
        close_end = idx + token_len
        while close_end < n and text[close_end] == "]":
            close_end += 1

        open_count = (idx + 1) - open_start
        close_count = close_end - (idx + 1 + inner_len)
        extra = min(open_count, close_count) - 1
        if extra < 0:
            extra = 0
        keep_open = open_count - 1 - extra
        keep_close = close_count - 1 - extra

        between = text[pos:open_start]
        if between:
            parts.append(between)
        if keep_open > 0:
            parts.append("[" * keep_open)
        if not (not between and keep_open == 0 and parts and parts[-1] == token):
            parts.append(token)
        after = close_end
        while text.startswith(token, after):
            after += token_len
        if keep_close > 0:
            parts.append("]" * keep_close)
        pos = after
    return "".join(parts)


def _has_secret_word_hint(lower):
    return (
        "tok" in lower
        or "sec" in lower
        or "pass" in lower
        or "key" in lower
        or "cred" in lower
        or "sess" in lower
        or "bea" in lower
    )


def _redact_secrets(text):
    if not text:
        return ""
    lower = text.lower()
    if (
        "-----BEGIN" in text
        or "private-" in lower
        or "public-lines" in lower
        or "argon2-salt" in lower
        or "putty-user-key-file-" in lower
    ):
        nxt = _redact_pem_and_ppk(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "MII" in text:
        nxt = _DER_B64_PKCS8_RE.sub(_REDACTED, text)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "slack" in lower:
        nxt = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "webhooks/" in lower:
        nxt = _DISCORD_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "@" in text or "%40" in lower or "%2540" in lower:
        nxt = _redact_bare_at_slash(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    has_secret_hint = _has_secret_word_hint(lower)
    if has_secret_hint or "auth" in lower or "ovh" in lower or "cook" in lower or "sig" in lower:
        nxt = _redact_headers(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "digest" in lower or "aws4-hmac-sha256" in lower:
        nxt = _redact_auth_scheme_chains(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "-u" in text or "--" in text:
        nxt = _redact_cli_flags(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if "=" in text and ("?" in text or "&" in text or ";" in text):
        nxt = _redact_query_params(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if has_secret_hint and ("=" in text or ":" in text):
        nxt = _redact_kv_pairs(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if has_secret_hint:
        nxt = _redact_prose(text, lower=lower)
        if nxt is not text:
            text = nxt
            lower = text.lower()
    if (
        "_" in text
        or "-" in text
        or "." in text
        or "AKIA" in text
        or "ASIA" in text
        or "ABIA" in text
        or "ACCA" in text
        or "AIza" in text
        or "dapi" in text
    ):
        text = _KNOWN_PREFIX_RE.sub(_REDACTED, text)
    if "//" in text and "=" in text and _REDACTED in text:
        text = _redact_dbl_slash_eq_red(text)
    if _REDACTED in text and ("[[" in text or "][" in text):
        text = _collapse_redacted_brackets(text)
    return text


def _coerce_text(value):
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _bound_input_text(text, max_chars=MAX_DIAG_INPUT_BYTES):
    if len(text) <= max_chars:
        return text
    cut = max_chars
    # Prefer cutting at whitespace near the limit so tokens are not sliced in half.
    ws_pos = max(text.rfind("\n", max(0, cut - 512), cut), text.rfind(" ", max(0, cut - 512), cut))
    if ws_pos > 0:
        cut = ws_pos
    while cut > 0 and unicodedata.combining(text[cut]):
        cut -= 1
    return text[:cut]


def _truncate_clean(text, max_len=MAX_DIAG_LEN):
    if len(text) <= max_len:
        return text
    budget = max_len - len(_TRUNC_MARKER)
    if budget <= 0:
        return _TRUNC_MARKER[:max_len]
    cut = budget
    # Do not split inside a [REDACTED] marker.
    marker_pos = text.rfind(_REDACTED, 0, min(len(text), cut + len(_REDACTED)))
    if marker_pos != -1 and marker_pos < cut < marker_pos + len(_REDACTED):
        cut = marker_pos
    while cut > 0 and unicodedata.combining(text[cut]):
        cut -= 1
    return text[:cut] + _TRUNC_MARKER


def _sanitize_diag(value, max_len=MAX_DIAG_LEN):
    raw = _coerce_text(value)
    if not raw:
        return ""
    bounded = _bound_input_text(raw, MAX_DIAG_INPUT_BYTES)
    cleaned = _strip_ansi_and_controls(bounded)
    redacted = _redact_secrets(cleaned)
    normalized = redacted.replace("\r\n", "\n").replace("\r", "\n")
    return _truncate_clean(normalized, max_len)


# --- Input validation ---


def _has_forbidden_char(text):
    for ch in text:
        cp = ord(ch)
        if cp <= 0x1F or (0x7F <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF) or cp in (0x2028, 0x2029):
            return True
        if cp > 0x7F and unicodedata.category(ch) == "Cf":
            return True
    return False


def _check_len_utf8(text, max_len, label):
    if len(text) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (label, max_len))
    if _has_forbidden_char(text):
        raise ValueError("%s contains forbidden control, bidi, or surrogate character" % label)
    if len(text.encode("utf-8")) > max_len:
        raise ValueError("%s exceeds maximum UTF-8 byte length (%d)" % (label, max_len))


def _validate_prefix(prefix):
    if not isinstance(prefix, str):
        raise ValueError("termux_prefix must be a string")
    if not prefix or prefix != prefix.strip():
        raise ValueError("termux_prefix must be non-empty without leading or trailing whitespace")
    _check_len_utf8(prefix, MAX_PATH_LEN, "termux_prefix")
    if not prefix.startswith("/"):
        raise ValueError("termux_prefix must be an absolute path")
    if any(part == ".." for part in prefix.split("/")):
        raise ValueError("termux_prefix must not contain '..' traversal segments")
    if any(ch in _SHELL_UNSAFE_CHARS for ch in prefix):
        raise ValueError("termux_prefix contains disallowed shell metacharacters")
    normalized = prefix.rstrip("/")
    if not normalized:
        raise ValueError("termux_prefix must not be the filesystem root")
    try:
        st = os.lstat(normalized)
    except FileNotFoundError:
        return normalized
    except OSError as exc:
        raise ValueError("cannot stat termux_prefix: %s" % exc.strerror)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("termux_prefix must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("termux_prefix must be a directory")
    return normalized


def _check_no_symlink_components(prefix, rel_parts):
    cur = prefix
    for part in rel_parts:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("refusing symlink path component: %s" % part)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("expected directory component: %s" % part)


def _validate_port(value):
    if not _PORT_RE.match(value):
        raise ValueError("Port must be an integer between 1 and 65535")
    port = int(value)
    if port < 1 or port > 65535:
        raise ValueError("Port must be an integer between 1 and 65535")


def _validate_listen_address(value):
    host = value
    port = ""
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            raise ValueError("ListenAddress has unclosed IPv6 bracket")
        host = value[1:close]
        rest = value[close + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("ListenAddress has invalid suffix after IPv6 bracket")
            port = rest[1:]
    elif value.count(":") == 1:
        host, port = value.split(":", 1)

    if port:
        _validate_port(port)

    if not host:
        raise ValueError("ListenAddress host must be non-empty")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        raise ValueError("ListenAddress must be a valid IP address or hostname")


def _validate_config_options(options):
    if not isinstance(options, dict):
        raise ValueError("config must be a mapping")
    if len(options) > MAX_CONFIG_ENTRIES:
        raise ValueError("config exceeds maximum entry count (%d)" % MAX_CONFIG_ENTRIES)

    validated = []
    seen_lower = set()
    total_bytes = 0
    for key, raw_val in options.items():
        if not isinstance(key, str):
            raise ValueError("config keys must be strings")
        _check_len_utf8(key, MAX_CONFIG_KEY_LEN, "config key")
        if not _CONFIG_KEY_RE.match(key):
            raise ValueError("invalid sshd_config key: %s" % key)
        key_l = key.lower()
        if key_l in seen_lower:
            raise ValueError("duplicate case-insensitive sshd_config key: %s" % key)
        seen_lower.add(key_l)

        if isinstance(raw_val, bool):
            raise ValueError("config value for %s must be str or non-bool int" % key)
        if isinstance(raw_val, int):
            if abs(raw_val) >= 10**MAX_INT_DIGITS:
                raise ValueError("integer value for %s exceeds maximum digit count" % key)
            val_str = str(raw_val)
        elif isinstance(raw_val, str):
            if not raw_val or raw_val != raw_val.strip():
                raise ValueError("config value for %s must be non-empty without leading or trailing whitespace" % key)
            _check_len_utf8(raw_val, MAX_CONFIG_VALUE_LEN, "config value for %s" % key)
            val_str = raw_val
        else:
            raise ValueError("config value for %s must be str or non-bool int" % key)

        if key_l == "port":
            _validate_port(val_str)
        elif key_l == "listenaddress":
            _validate_listen_address(val_str)
        elif key_l in _PATH_DIRECTIVES:
            for token in val_str.split():
                if any(part == ".." for part in token.split("/")):
                    raise ValueError("config value for %s must not contain '..' traversal segments" % key)

        total_bytes += len(key.encode("utf-8")) + len(val_str.encode("utf-8")) + 2
        if total_bytes > MAX_CONFIG_BYTES:
            raise ValueError("config exceeds maximum total size (%d bytes)" % MAX_CONFIG_BYTES)
        validated.append((key, val_str))
    return validated


def apply_config(text, options):
    """lineinfile-style keyed replace for each sshd_config option."""
    if not isinstance(text, str):
        raise ValueError("sshd_config text must be a string")
    if len(text.encode("utf-8", errors="replace")) > MAX_CONFIG_BYTES:
        raise ValueError("sshd_config exceeds maximum allowed size (%d bytes)" % MAX_CONFIG_BYTES)
    validated = _validate_config_options(options)
    lines = text.splitlines()
    for key, value in validated:
        wanted = "%s %s" % (key, value)
        pattern = re.compile(r"^#?\s*%s(?:\s|=|$)" % re.escape(key), re.IGNORECASE)
        replaced = False
        for i, line in enumerate(lines):
            if pattern.match(line):
                lines[i] = wanted
                replaced = True
                break
        if not replaced:
            lines.append(wanted)
    return "\n".join(lines) + "\n"


# --- Safe I/O ---


def _open_dir_nofollow(path):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    return os.open(path, flags)


def _read_fd_bounded(fd, max_bytes):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("refusing to read non-regular file")
    if st.st_size > max_bytes:
        raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, _READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def read_file(path, max_bytes=MAX_CONFIG_BYTES):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing to read symlink")
        if exc.errno == errno.EISDIR:
            raise ValueError("refusing to read non-regular file")
        return ""
    try:
        return _read_fd_bounded(fd, max_bytes)
    finally:
        os.close(fd)


def _read_file_in_dir(dir_fd, name, max_bytes=MAX_CONFIG_BYTES):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing to read symlink")
        if exc.errno == errno.EISDIR:
            raise ValueError("refusing to read non-regular file")
        raise
    try:
        return _read_fd_bounded(fd, max_bytes)
    finally:
        os.close(fd)


def _fsync_dir_best_effort(dir_fd):
    try:
        os.fsync(dir_fd)
    except OSError:
        pass


def _remove_down_file(module, prefix, service_dir):
    _check_no_symlink_components(prefix, ("var", "service", "sshd"))
    try:
        dfd = _open_dir_nofollow(service_dir)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing symlink service directory")
        raise
    try:
        try:
            st = os.lstat("down", dir_fd=dfd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("refusing to remove symlink down file")
        if not stat.S_ISREG(st.st_mode):
            return False
        if not module.check_mode:
            try:
                os.unlink("down", dir_fd=dfd)
            except FileNotFoundError:
                return False
            _fsync_dir_best_effort(dfd)
        return True
    finally:
        os.close(dfd)


def _write_and_validate_config(module, prefix, config_dir, new_text, sshd_bin):
    data = new_text.encode("utf-8")
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError("new sshd_config exceeds maximum allowed size (%d bytes)" % MAX_CONFIG_BYTES)

    _check_no_symlink_components(prefix, ("etc", "ssh"))
    dfd = _open_dir_nofollow(config_dir)
    tmp_name = ".sshd_config." + secrets.token_hex(8) + ".ansible-tmp"
    tmp_path = os.path.join(config_dir, tmp_name)
    created = False
    replaced = False
    try:
        try:
            st = os.lstat("sshd_config", dir_fd=dfd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("refusing to overwrite symlink sshd_config")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("refusing to overwrite non-regular sshd_config")

        wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_name, wflags, 0o600, dir_fd=dfd)
        created = True
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("temporary config file is not regular")
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write to temporary sshd_config")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

        rc, _out, err = _run_cmd(
            module,
            [sshd_bin, "-t", "-f", tmp_path],
            timeout_s=CMD_TIMEOUT_S,
            what="sshd -t",
            prefix=prefix,
        )
        if rc != 0:
            module.fail_json(msg=_sanitize_diag("sshd -t rejected new config: %s" % err.strip()))
        os.replace(tmp_name, "sshd_config", src_dir_fd=dfd, dst_dir_fd=dfd)
        replaced = True
        _fsync_dir_best_effort(dfd)
    finally:
        if created and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except FileNotFoundError:
                pass
        os.close(dfd)


# --- Subprocess / run_command guards ---


def _resolve_timeout_bin(module, prefix=""):
    candidates = []
    if hasattr(module, "get_bin_path"):
        try:
            found = module.get_bin_path("timeout")
        except Exception:
            found = None
        if found:
            candidates.append(found)
    if prefix:
        candidates.append(os.path.join(prefix, "bin", "timeout"))
    candidates.extend(("/opt/homebrew/bin/timeout", "/usr/bin/timeout", "/bin/timeout"))
    for cand in candidates:
        if (
            isinstance(cand, str)
            and not _has_forbidden_char(cand)
            and os.path.isfile(cand)
            and os.access(cand, os.X_OK)
        ):
            return cand
    return None


def _validate_argv(cmd):
    if not cmd or not isinstance(cmd, (list, tuple)):
        raise ValueError("command must be a non-empty argument sequence")
    clean = []
    for item in cmd:
        if not isinstance(item, str):
            raise ValueError("command arguments must be strings")
        if "\x00" in item or any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
            raise ValueError("command argument contains forbidden NUL or surrogate character")
        clean.append(item)
    return clean


def _run_cmd(module, cmd, timeout_s=CMD_TIMEOUT_S, what="command", prefix=""):
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < 1 or timeout_s > 3600:
        raise ValueError("invalid command timeout")
    exec_cmd = _validate_argv(cmd)
    timeout_bin = _resolve_timeout_bin(module, prefix=prefix)
    if timeout_bin and exec_cmd[0] != timeout_bin:
        exec_cmd = [timeout_bin, str(timeout_s)] + exec_cmd
    rc, out, err = module.run_command(exec_cmd, expand_user_and_vars=False, errors="replace")
    out_s = _bound_input_text(_coerce_text(out), MAX_DIAG_INPUT_BYTES)
    err_s = _bound_input_text(_coerce_text(err), MAX_DIAG_INPUT_BYTES)
    if rc == 124 and timeout_bin:
        timeout_note = "%s timed out after %ds" % (what, timeout_s)
        err_s = (err_s + "\n" if err_s else "") + timeout_note
    return rc, out_s, err_s


def _build_detached_restart_cmd(prefix):
    bash_q = shlex.quote(os.path.join(prefix, "bin", "bash"))
    sv_q = shlex.quote(os.path.join(prefix, "bin", "sv"))
    svdir_q = shlex.quote(os.path.join(prefix, "var", "service"))
    sshd_q = shlex.quote(os.path.join(prefix, "bin", "sshd"))
    pidfile_q = shlex.quote(os.path.join(prefix, "var", "run", "sshd.pid"))
    restart = (
        "sleep 5; "
        "if [ -x %(sv)s ] && SVDIR=%(svdir)s %(sv)s status sshd >/dev/null 2>&1; "
        "then SVDIR=%(svdir)s %(sv)s restart sshd; "
        "else "
        "pid=''; "
        "if [ -f %(pidfile)s ] && [ ! -L %(pidfile)s ]; then "
        "pid=\"$(head -c 32 %(pidfile)s 2>/dev/null | tr -d '\\r\\n' || true)\"; "
        "fi; "
        'case "$pid" in '
        "''|*[!0-9]*|0*|1) : ;; "
        "*) argv0=\"$(tr '\\0' '\\n' < \"/proc/$pid/cmdline\" 2>/dev/null | head -n 1)\"; "
        'if [ "${argv0##*/}" = "sshd" ]; then kill "$pid" 2>/dev/null || true; sleep 1; fi ;; '
        "esac; "
        "%(sshd)s; fi"
    ) % {"sv": sv_q, "svdir": svdir_q, "pidfile": pidfile_q, "sshd": sshd_q}
    return "nohup %s -c %s </dev/null >/dev/null 2>&1 &" % (bash_q, shlex.quote(restart))


def stale_verdict(module, prefix):
    rc, out, _err = _run_cmd(
        module,
        [os.path.join(prefix, "bin", "bash"), "-c", stale_check_script(prefix)],
        timeout_s=CMD_TIMEOUT_S,
        what="stale sshd check",
        prefix=prefix,
    )
    bounded = _bound_input_text(out, MAX_VERDICT_INPUT_LEN) if rc == 0 else ""
    return parse_verdict(bounded)


def restart_stale_listener(module, prefix):
    """(listener verdict before, restarted?). Fails the module if the new one is not fresh."""
    verdict = stale_verdict(module, prefix)
    verdict_desc = _sanitize_diag(verdict.describe())
    if not verdict.stale:
        return verdict, False
    if not verdict.supervised:
        module.warn("sshd listener is stale (%s) but not supervised by runit: not restarting it here" % verdict_desc)
        return verdict, False
    if module.check_mode:
        return verdict, True
    rc, out, err = _run_cmd(
        module,
        [os.path.join(prefix, "bin", "bash"), "-c", restart_script(prefix)],
        timeout_s=CMD_TIMEOUT_S,
        what="sv restart sshd",
        prefix=prefix,
    )
    if rc != 0:
        detail = _sanitize_diag((err or out).strip())
        module.fail_json(
            msg=_sanitize_diag("sv restart sshd failed (rc=%s): %s" % (rc, detail)),
            stale_listener=verdict_desc,
        )
    now_desc = verdict_desc
    for _ in range(STALE_POLLS):
        now = stale_verdict(module, prefix)
        now_desc = _sanitize_diag(now.describe())
        if now.fresh:
            return verdict, True
        time.sleep(STALE_POLL_SLEEP_S)
    module.fail_json(
        msg=_sanitize_diag("sshd listener is still stale after sv restart (%s)" % now_desc),
        stale_listener=verdict_desc,
    )


def main():
    module = AnsibleModule(
        argument_spec=dict(
            config=dict(type="dict", default={}),
            restart_on_change=dict(type="bool", default=True),
            ensure_running=dict(type="bool", default=True),
            restart_stale=dict(type="bool", default=False),
            termux_prefix=dict(type="str", default=_DEFAULT_PREFIX),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        prefix = _validate_prefix(module.params["termux_prefix"])
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diag("invalid termux_prefix: %s" % exc))

    config_dir = os.path.join(prefix, "etc", "ssh")
    service_dir = os.path.join(prefix, "var", "service", "sshd")
    config_changed = False
    down_removed = False

    # --- ensure_running: remove stale down file ---
    if module.params["ensure_running"]:
        try:
            down_removed = _remove_down_file(module, prefix, service_dir)
        except (OSError, ValueError) as exc:
            module.fail_json(msg=_sanitize_diag("failed to manage runsv down file: %s" % exc))

    if module.params["config"]:
        try:
            _validate_config_options(module.params["config"])
            _check_no_symlink_components(prefix, ("etc", "ssh"))
            try:
                dfd = _open_dir_nofollow(config_dir)
            except FileNotFoundError:
                current = ""
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("refusing symlink ssh config directory")
                raise
            else:
                try:
                    current = _read_file_in_dir(dfd, "sshd_config", MAX_CONFIG_BYTES)
                finally:
                    os.close(dfd)
            new_text = apply_config(current, module.params["config"])
        except (OSError, ValueError) as exc:
            module.fail_json(msg=_sanitize_diag("invalid sshd configuration: %s" % exc))

        if new_text != current:
            config_changed = True
            if not module.check_mode:
                sshd_bin = os.path.join(prefix, "bin", "sshd")
                try:
                    _write_and_validate_config(module, prefix, config_dir, new_text, sshd_bin)
                except (OSError, ValueError) as exc:
                    module.fail_json(msg=_sanitize_diag("failed to update sshd_config: %s" % exc))

    if config_changed and module.params["restart_on_change"] and not module.check_mode:
        # Detached: an inline restart would kill the SSH session Ansible uses.
        # Prefer `sv restart` when runsv supervises sshd (runit owns the
        # process; a bare pkill+sshd would race its automatic restart for
        # port 8022), falling back to PID-verified stop+start.
        bash = os.path.join(prefix, "bin", "bash")
        outer = _build_detached_restart_cmd(prefix)
        rc, out, err = _run_cmd(
            module,
            [bash, "-c", outer],
            timeout_s=DETACH_TIMEOUT_S,
            what="detached sshd restart",
            prefix=prefix,
        )
        if rc != 0:
            detail = _sanitize_diag((err or out).strip())
            module.fail_json(msg=_sanitize_diag("failed to schedule detached sshd restart (rc=%s): %s" % (rc, detail)))

    stale_listener = ""
    stale_restarted = False
    if module.params["restart_stale"]:
        verdict, stale_restarted = restart_stale_listener(module, prefix)
        stale_listener = _sanitize_diag(verdict.describe())

    module.exit_json(
        changed=config_changed or down_removed or stale_restarted,
        config_changed=config_changed,
        down_removed=down_removed,
        stale_listener=stale_listener,
        stale_restarted=stale_restarted,
    )


if __name__ == "__main__":
    main()
