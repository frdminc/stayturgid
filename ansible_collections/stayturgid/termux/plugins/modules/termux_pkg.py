#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_pkg
short_description: Manage Termux packages with update/upgrade recovery
description:
  - Installs or upgrades packages on Termux over SSH with non-interactive apt/dpkg options.
  - Runs C(pkg update) and optional C(pkg upgrade) before install; uses C(--force-confold) for conffile prompts.
options:
  name:
    description: Package name or list of names.
    type: raw
    required: true
  state:
    description: Target state.
    type: str
    choices: [present, latest, absent]
    default: present
  update_cache:
    description: Run C(pkg update) before other operations.
    type: bool
    default: true
  upgrade:
    description: Run C(pkg upgrade -y) before install when C(state=present) or C(state=latest).
    type: bool
    default: true
  force_confold:
    description: Pass dpkg/apt options to keep existing conffiles without prompting.
    type: bool
    default: true
"""

RETURN = r"""
upgraded_packages:
  description:
    - C(name version) for each package apt set up during the upgrade step
      (upgraded or newly pulled in), from its C(Setting up) lines. Empty in
      check mode and when nothing was upgraded. Capped at 200 entries.
  returned: always
  type: list
  elements: str
index_update_failed:
  description:
    - True when C(pkg update) failed and the module continued with the cached
      package indexes. A host that keeps reporting this is upgrading against a
      stale or dead mirror (stayturgid#310).
  returned: always
  type: bool
"""

EXAMPLES = r"""
- name: Ensure Termux packages
  termux_pkg:
    name:
      - openssh
      - android-tools
    state: present
    update_cache: true
    upgrade: true
"""

import errno
import math
import os
import re
import selectors
import shlex
import signal
import subprocess
import time
import unicodedata
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_DEFAULT_TERMUX_PREFIX = "/data/data/com.termux/files/usr"
_MAX_PATH_LEN = 4096
_MAX_PKG_NAME_LEN = 128
_MAX_PKG_COUNT = 512
_MAX_UPGRADED = 200
_DEFAULT_QUERY_TIMEOUT_S = 30.0
_DEFAULT_UPDATE_TIMEOUT_S = 120.0
_DEFAULT_CMD_TIMEOUT_S = 600.0
_MAX_CMD_TIMEOUT_S = 3600.0
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_HARD_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_DIAG_LEN = 16384
_READ_CHUNK_BYTES = 65536
_TERM_GRACE_S = 2.0
_KILL_GRACE_S = 1.0
_REDACTED = "[REDACTED]"
_TRUNC_SUFFIX = "...[truncated]"

_ORIG_RUN_COMMAND = AnsibleModule.run_command

# `Setting up openssh (10.2p1-1) ...` — one line per package apt configured.
_SETTING_UP_RE = re.compile(r"^Setting up (\S+) \(([^)\r\n]+)\)", re.MULTILINE)
_UPGRADED_COUNT_RE = re.compile(r"(?<![0-9])[1-9][0-9]* upgraded")
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?\Z")
_PREFIX_FORBIDDEN_CHARS = frozenset(";&|$`()<>\\\"'*?[]{}!~#\n\r\t")

_ALLOWED_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PREFIX",
    "ANDROID_ROOT",
    "ANDROID_DATA",
)
_ABS_PATH_ENV_KEYS = frozenset({"TMPDIR", "PREFIX", "ANDROID_ROOT", "ANDROID_DATA"})
_PATH_LIST_ENV_KEYS = frozenset({"LD_PRELOAD", "LD_LIBRARY_PATH"})

_ALLOWED_STATES = frozenset({"present", "latest", "absent"})

# Diagnostic sanitizer patterns — strictly linear O(N) anchored/disjoint rules.
_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|\Z)"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c|\Z)"
    r"|\x1b[PX^_](?:[^\x1b]|\x1b(?!\\))*(?:\x1b\\|\Z)"
    r"|[\x90\x98\x9e\x9f][^\x9c]*(?:\x9c|\Z)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]?"
    r"|\x9b[0-?]*[ -/]*[@-~]?"
    r"|\x1b[@-Z\\-_]?"
)

_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 _.-]*(?:PRIVATE KEY|SECRET KEY|PGP PRIVATE|OPENSSH|ENCRYPTED|KEY)[A-Z0-9 _.-]*-----"
)
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 _.-]+-----")

_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"github_pat_[A-Za-z0-9_]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|sk-proj-[A-Za-z0-9_-]{16,}"
    r"|sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|rk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|xai-[A-Za-z0-9_-]{16,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|glsa_[A-Za-z0-9_-]{16,}"
    r"|glrt-[A-Za-z0-9_-]{16,}"
    r"|ya29\.[A-Za-z0-9._-]{16,}"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|npm_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|xapp-[A-Za-z0-9-]{16,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|sk-[A-Za-z0-9]{32,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|[MNO][A-Za-z0-9_-]{18,32}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"
    r")"
)

_SLACK_WEBHOOK_RE = re.compile(
    r"((?:https?://)?hooks\.slack\.com/services/)[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+",
    re.IGNORECASE,
)

_SENSITIVE_HEADERS = (
    r"proxy-authorization|authorization|set-cookie|cookie"
    r"|x-amz-security-token|x-amz-signature|x-amz-credential"
    r"|x-goog-api[ \t_-]*key|x[ \t_-]+api[ \t_-]*key|api[ \t_-]*key"
    r"|x-auth-token|x-access-token|x-secret-token|x-csrf-token|x-xsrf-token"
    r"|x-session-token|x-vault-token|x-gitlab-token|x-github-token"
    r"|private-token|job-token|deploy-token"
)
_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + _SENSITIVE_HEADERS + r")(?:\\\"|[\"'])?[ \t]*:[ \t]*",
    re.IGNORECASE,
)

_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_])(Bearer|Basic|Digest|Hawk|AWS4-HMAC-SHA256)(?=[ \t\n\"'\\]|$)",
    re.IGNORECASE,
)
_AUTH_TOK_STOP_RE = re.compile(r"[ \t\n\"'\\,;)}]")
_SIGV4_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(Credential|Signature)=([^,\s\"'\\]+)",
    re.IGNORECASE,
)
_DIGEST_HAWK_KEY_RE = re.compile(
    r"(?:id|ts|nonce|mac|ext|hash|app|dlg|username|realm|uri|response|cnonce|opaque|qop|nc|algorithm)\s*=",
    re.IGNORECASE,
)
_BASIC_PUNCT_RE = re.compile(r"[0-9+/=:_.-]")
_ASCII_UPPER_RE = re.compile(r"[A-Z]")
_ASCII_LOWER_RE = re.compile(r"[a-z]")
_SCHEME_BEFORE_SLASH_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}\Z")
_NON_CRED_SCHEMES = frozenset({"mailto", "xmpp", "sip", "sips", "tel"})

_SENSITIVE_PARAM_NAMES = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "x_api_key",
        "x_apikey",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "session_token",
        "api_token",
        "private_token",
        "secret",
        "client_secret",
        "api_secret",
        "app_secret",
        "webhook_secret",
        "signing_secret",
        "jwt_secret",
        "secret_key",
        "secret_access_key",
        "password",
        "passwd",
        "pwd",
        "pw",
        "pass",
        "passphrase",
        "code",
        "auth_code",
        "authcode",
        "authorization_code",
        "oauth_code",
        "auth",
        "authorization",
        "sig",
        "signature",
        "hmac",
        "hmac_sig",
        "hmac_signature",
        "hmac_sha256",
        "x_hmac_signature",
        "x_hub_signature",
        "x_hub_signature_256",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "x_goog_signature",
        "x_goog_credential",
        "x_goog_api_key",
        "sas",
        "jwt",
        "session",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "sid",
        "otp",
        "totp",
        "pin",
        "credential",
        "credentials",
        "bearer",
        "oauth_token",
        "oauth_signature",
        "oauth_consumer_key",
        "private_key",
        "access_key",
        "access_key_id",
        "csrf_token",
        "xsrf_token",
        "bot_token",
        "slack_token",
        "github_token",
        "gitlab_token",
        "npm_token",
        "hf_token",
        "security_token",
        "personal_access_token",
        "bearer_token",
        "encryption_key",
        "signing_key",
        "master_key",
        "auth_key",
        "ssh_key",
        "job_token",
        "deploy_token",
    }
)
_KV_KEYS_COLLAPSED = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "pass",
        "pw",
        "clientsecret",
        "apisecret",
        "appsecret",
        "webhooksecret",
        "signingsecret",
        "jwtsecret",
        "secretaccesskey",
        "secretkey",
        "secret",
        "personalaccesstoken",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "apitoken",
        "sessiontoken",
        "bearertoken",
        "privatetoken",
        "csrftoken",
        "xsrftoken",
        "oauthtoken",
        "bottoken",
        "slacktoken",
        "githubtoken",
        "gitlabtoken",
        "npmtoken",
        "hftoken",
        "securitytoken",
        "jobtoken",
        "deploytoken",
        "token",
        "apikey",
        "privatekey",
        "accesskeyid",
        "accesskey",
        "encryptionkey",
        "signingkey",
        "masterkey",
        "authkey",
        "sshkey",
        "credential",
        "credentials",
        "jsessionid",
        "phpsessid",
        "sessionid",
    }
)
_KV_SEP_RE = re.compile(r"[:=]")

_CLI_FLAG_NAMES = (
    r"--(?:token|access-token|access_token|auth-token|auth_token|private-token|private_token"
    r"|session-token|session_token|bearer-token|bearer_token|refresh-token|refresh_token"
    r"|id-token|id_token|api-token|api_token|csrf-token|csrf_token|bot-token|bot_token"
    r"|github-token|github_token|gitlab-token|gitlab_token|npm-token|npm_token|hf-token|hf_token"
    r"|api-key|api_key|apikey|access-key|access_key|secret-key|secret_key"
    r"|client-secret|client_secret|api-secret|api_secret|secret"
    r"|password|passwd|passphrase|pass|pw)"
)
_CLI_USER_FLAG_NAMES = r"(?:--proxy-user|--user|-u|-U)"
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + _CLI_FLAG_NAMES + r"|" + _CLI_USER_FLAG_NAMES + r")(?:(=)|([ \t]+))",
    re.IGNORECASE,
)

_DBL_BRACK_SMUG_RE = re.compile(r"\[\[REDACTED\]\][A-Za-z0-9._~+/=:-]+")
_BARE_LEAD_DELIMS = frozenset(" \t\n\"'<>\\([{,;=:")
_BARE_TAIL_DELIMS = frozenset(" \t\n\"'<>\\)]},;")


def _has_forbidden_control_or_unicode(value: str) -> bool:
    for ch in value:
        if ch == "\x00" or ch == "\x1b":
            return True
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


_ASCII_CTRL_TRANS = str.maketrans({c: None for c in range(0x20) if c not in (9, 10)} | {0x7F: None})
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")


def _filter_non_ascii_ctrl(match: re.Match[str]) -> str:
    ch = match.group(0)
    code = ord(ch)
    if code == 0x85:
        return "\n"
    if code <= 0x9F:
        return ""
    if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
        return ""
    return ch


def _strip_ansi_and_controls(text: str) -> str:
    if "\x1b" in text or not text.isascii():
        cleaned = _ANSI_RE.sub("", text)
    else:
        cleaned = text
    if "\r" in cleaned:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    if cleaned.isascii():
        return cleaned.translate(_ASCII_CTRL_TRANS)
    cleaned = cleaned.translate(_ASCII_CTRL_TRANS)
    return _NON_ASCII_RE.sub(_filter_non_ascii_ctrl, cleaned)


def _redact_pem_blocks(text: str) -> str:
    if "-----BEGIN " not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        out.append(_REDACTED)
        end_match = _PEM_END_RE.search(text, match.end())
        if end_match is None:
            break
        pos = end_match.end()
    return "".join(out)


def _find_line_end(text: str, pos: int) -> int:
    idx = text.find("\n", pos)
    return len(text) if idx == -1 else idx


def _consume_obs_fold_lines(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] == "\n":
        nxt = pos + 1
        if nxt < n and text[nxt] in (" ", "\t"):
            pos = _find_line_end(text, nxt)
        else:
            break
    return pos


def _find_closing_escaped_quote(text: str, pos: int, limit: int) -> int:
    i = pos
    while i < limit:
        ch = text[i]
        if ch == "\\":
            if i + 1 < limit and text[i + 1] == '"':
                return i
            if i + 1 < limit and text[i + 1] in ("n", "r"):
                return i
            i += 2
            continue
        i += 1
    return limit


def _find_closing_quote(text: str, pos: int, quote: str, limit: int) -> int:
    i = pos
    while i < limit:
        ch = text[i]
        if ch == "\\":
            if i + 1 < limit and text[i + 1] in ("n", "r"):
                return i
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return limit


def _redact_headers(text: str) -> str:
    if ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _HEADER_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        hstart = match.start()
        hend = match.end()
        line_start = text.rfind("\n", 0, hstart) + 1
        prefix = text[line_start:hstart]

        # Distinguish JSON/quoted header name from curl -H "Header: value".
        key_open_q = ""
        if hstart >= 2 and text[hstart - 2 : hstart] == '\\"':
            key_open_q = '\\"'
        elif hstart >= 1 and text[hstart - 1] in ('"', "'"):
            key_open_q = text[hstart - 1]
        key_closed_before_colon = False
        colon_idx = text.find(":", match.end(1), hend)
        between = text[match.end(1) : colon_idx] if colon_idx != -1 else ""
        if between.rstrip(" \t") in ('\\"', '"', "'"):
            key_closed_before_colon = True

        # Check standalone line header (only whitespace before header name on line).
        is_line_header = prefix.strip(" \t") == ""

        line_end = _find_line_end(text, hend)
        val_start = hend

        out.append(text[pos:val_start])

        if key_closed_before_colon:
            if text[val_start : val_start + 2] == '\\"':
                close_pos = _find_closing_escaped_quote(text, val_start + 2, line_end)
                out.append('\\"')
                out.append(_REDACTED)
                if close_pos < line_end and text[close_pos : close_pos + 2] == '\\"':
                    out.append('\\"')
                    pos = close_pos + 2
                else:
                    pos = _consume_obs_fold_lines(text, close_pos)
            elif val_start < line_end and text[val_start] in ('"', "'"):
                q = text[val_start]
                close_pos = _find_closing_quote(text, val_start + 1, q, line_end)
                out.append(q)
                out.append(_REDACTED)
                if close_pos < line_end and text[close_pos] == q:
                    out.append(q)
                    pos = close_pos + 1
                else:
                    pos = _consume_obs_fold_lines(text, close_pos)
            else:
                val_end = val_start
                while val_end < line_end and text[val_end] not in ",}]":
                    if text[val_end : val_end + 2] in ("\\n", "\\r"):
                        break
                    val_end += 1
                out.append(_REDACTED)
                pos = val_end
        elif key_open_q == '\\"':
            close_pos = _find_closing_escaped_quote(text, val_start, line_end)
            out.append(_REDACTED)
            pos = close_pos
        elif key_open_q in ('"', "'"):
            close_pos = _find_closing_quote(text, val_start, key_open_q, line_end)
            out.append(_REDACTED)
            pos = close_pos
        elif text[val_start : val_start + 2] == '\\"':
            close_pos = _find_closing_escaped_quote(text, val_start + 2, line_end)
            out.append('\\"')
            out.append(_REDACTED)
            if close_pos < line_end and text[close_pos : close_pos + 2] == '\\"':
                out.append('\\"')
                pos = close_pos + 2
            else:
                pos = close_pos
            if is_line_header:
                trail = pos
                while trail < line_end and text[trail] in (" ", "\t"):
                    trail += 1
                if trail < line_end and text[trail] not in ",}]":
                    pos = line_end
                pos = _consume_obs_fold_lines(text, pos)
        elif val_start < line_end and text[val_start] in ('"', "'"):
            q = text[val_start]
            close_pos = _find_closing_quote(text, val_start + 1, q, line_end)
            out.append(q)
            out.append(_REDACTED)
            if close_pos < line_end and text[close_pos] == q:
                out.append(q)
                pos = close_pos + 1
            else:
                pos = close_pos
            if is_line_header:
                trail = pos
                while trail < line_end and text[trail] in (" ", "\t"):
                    trail += 1
                if trail < line_end and text[trail] not in ",}]":
                    pos = line_end
                pos = _consume_obs_fold_lines(text, pos)
        else:
            val_end = line_end
            esc_nl = text.find("\\n", val_start, line_end)
            esc_cr = text.find("\\r", val_start, line_end)
            if esc_nl != -1 and esc_nl < val_end:
                val_end = esc_nl
            if esc_cr != -1 and esc_cr < val_end:
                val_end = esc_cr
            out.append(_REDACTED)
            pos = val_end
            if is_line_header:
                pos = _consume_obs_fold_lines(text, pos)
    return "".join(out)


def _consume_attr_list(text: str, start: int) -> int:
    n = len(text)
    pos = start
    matched_any = False
    while pos < n:
        scan = pos
        while scan < n and text[scan] in (" ", "\t", "\n"):
            scan += 1
        key_match = _DIGEST_HAWK_KEY_RE.match(text, scan)
        if key_match is None:
            break
        matched_any = True
        pos = key_match.end()
        if text[pos : pos + 2] == '\\"':
            pos = _find_closing_escaped_quote(text, pos + 2, n)
            if text[pos : pos + 2] == '\\"':
                pos += 2
        elif pos < n and text[pos] in ('"', "'"):
            q = text[pos]
            pos = _find_closing_quote(text, pos + 1, q, n)
            if pos < n and text[pos] == q:
                pos += 1
        else:
            while pos < n and text[pos] not in " ,\t\n\"'\\;)}]":
                pos += 1
        ws = pos
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws < n and text[ws] == ",":
            pos = ws + 1
            continue
        break
    return pos if matched_any else start


def _looks_like_basic_secret(raw_tok: str) -> bool:
    """Return True if raw_tok contains basic-auth credential chars in linear O(N) time."""
    if _BASIC_PUNCT_RE.search(raw_tok) is not None:
        return True
    return _ASCII_UPPER_RE.search(raw_tok) is not None and _ASCII_LOWER_RE.search(raw_tok) is not None


def _redact_auth_schemes(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _AUTH_SCHEME_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        scheme = match.group(1)
        scheme_low = scheme.lower()
        ws_start = match.end()
        ws_end = ws_start
        saw_nl = False
        while ws_end < n and text[ws_end] in (" ", "\t", "\n"):
            if text[ws_end] == "\n":
                saw_nl = True
            ws_end += 1

        if scheme_low == "bearer":
            if ws_end == ws_start or ws_end >= n:
                out.append(text[pos:ws_start])
                pos = ws_start
                continue
            # Do not consume a subsequent HTTP header line after a newline.
            if saw_nl:
                line_end = _find_line_end(text, ws_end)
                colon = text.find(":", ws_end, line_end)
                if colon != -1:
                    hdr_cand = text[ws_end:colon]
                    if (
                        hdr_cand
                        and hdr_cand[0].isalpha()
                        and all(c.isalnum() or c == "-" for c in hdr_cand)
                        and (colon + 1 == line_end or text[colon + 1] in (" ", "\t"))
                    ):
                        out.append(text[pos:ws_start])
                        pos = ws_start
                        continue
            tok_start = ws_end
            if text[tok_start : tok_start + 2] == '\\"':
                tok_end = _find_closing_escaped_quote(text, tok_start + 2, _find_line_end(text, tok_start + 2))
                raw_tok = text[tok_start + 2 : tok_end]
                end_pos = tok_end + 2 if text[tok_end : tok_end + 2] == '\\"' else tok_end
                if raw_tok == _REDACTED:
                    out.append(text[pos:end_pos])
                else:
                    out.append(text[pos:ws_start])
                    out.append(" ")
                    out.append(_REDACTED)
                pos = end_pos
                continue
            if text[tok_start] in ('"', "'"):
                q = text[tok_start]
                tok_end = _find_closing_quote(text, tok_start + 1, q, _find_line_end(text, tok_start + 1))
                raw_tok = text[tok_start + 1 : tok_end]
                end_pos = tok_end + 1 if tok_end < n and text[tok_end] == q else tok_end
                if raw_tok == _REDACTED:
                    out.append(text[pos:end_pos])
                else:
                    out.append(text[pos:ws_start])
                    out.append(" ")
                    out.append(_REDACTED)
                pos = end_pos
                continue
            m_tok = _AUTH_TOK_STOP_RE.search(text, tok_start)
            tok_end = n if m_tok is None else m_tok.start()
            raw_tok = text[tok_start:tok_end]
            if not raw_tok or raw_tok == _REDACTED:
                out.append(text[pos:tok_end])
                pos = tok_end
                continue
            out.append(text[pos:ws_start])
            out.append(" ")
            out.append(_REDACTED)
            pos = tok_end
            continue

        if scheme_low == "basic":
            if ws_end == ws_start or ws_end >= n or saw_nl:
                out.append(text[pos:ws_start])
                pos = ws_start
                continue
            tok_start = ws_end
            if text[tok_start : tok_start + 2] == '\\"':
                tok_end = _find_closing_escaped_quote(text, tok_start + 2, _find_line_end(text, tok_start + 2))
                raw_tok = text[tok_start + 2 : tok_end]
                end_pos = tok_end + 2 if text[tok_end : tok_end + 2] == '\\"' else tok_end
                if raw_tok == _REDACTED or not raw_tok:
                    out.append(text[pos:end_pos])
                else:
                    out.append(text[pos:ws_start])
                    out.append(" ")
                    out.append(_REDACTED)
                pos = end_pos
                continue
            if text[tok_start] in ('"', "'"):
                q = text[tok_start]
                tok_end = _find_closing_quote(text, tok_start + 1, q, _find_line_end(text, tok_start + 1))
                raw_tok = text[tok_start + 1 : tok_end]
                end_pos = tok_end + 1 if tok_end < n and text[tok_end] == q else tok_end
                if raw_tok == _REDACTED or not raw_tok:
                    out.append(text[pos:end_pos])
                else:
                    out.append(text[pos:ws_start])
                    out.append(" ")
                    out.append(_REDACTED)
                pos = end_pos
                continue
            m_tok = _AUTH_TOK_STOP_RE.search(text, tok_start)
            tok_end = n if m_tok is None else m_tok.start()
            raw_tok = text[tok_start:tok_end]
            if raw_tok != _REDACTED and len(raw_tok) >= 8 and _looks_like_basic_secret(raw_tok):
                out.append(text[pos:ws_start])
                out.append(" ")
                out.append(_REDACTED)
                pos = tok_end
            else:
                out.append(text[pos:tok_end])
                pos = tok_end
            continue

        if scheme_low in ("digest", "hawk"):
            attr_end = _consume_attr_list(text, ws_end)
            if attr_end > ws_end:
                out.append(text[pos:ws_start])
                out.append(" ")
                out.append(_REDACTED)
                pos = attr_end
            else:
                out.append(text[pos:ws_start])
                pos = ws_start
            continue

        # AWS4-HMAC-SHA256
        sig_end = _consume_sigv4(text, ws_end)
        if sig_end > ws_end:
            out.append(text[pos:ws_start])
            out.append(" ")
            out.append(_REDACTED)
            pos = sig_end
        else:
            out.append(text[pos:ws_start])
            pos = ws_start

    res = "".join(out)
    # Standalone SigV4 Credential=/Signature= fields.
    if "Credential=" in res or "credential=" in res or "Signature=" in res or "signature=" in res:
        res = _SIGV4_STANDALONE_RE.sub(
            lambda m: m.group(0) if m.group(2) == _REDACTED else m.group(1) + "=" + _REDACTED,
            res,
        )
    return res


def _consume_sigv4(text: str, start: int) -> int:
    n = len(text)
    pos = start
    matched_any = False
    while pos < n:
        scan = pos
        while scan < n and text[scan] in (" ", "\t", "\n"):
            scan += 1
        eq = text.find("=", scan, min(n, scan + 24))
        if eq == -1:
            break
        key = text[scan:eq].lower()
        if key not in ("credential", "signedheaders", "signature"):
            break
        matched_any = True
        pos = eq + 1
        while pos < n and text[pos] not in " ,\t\n\"'\\;)}]":
            pos += 1
        ws = pos
        while ws < n and text[ws] in (" ", "\t"):
            ws += 1
        if ws < n and text[ws] == ",":
            pos = ws + 1
            continue
        break
    return pos if matched_any else start


_PCT_RE = re.compile(r"%[0-7][0-9A-Fa-f]")
# Include mixed-case hex pairs (e.g. %2f, %2F, %3a, %3A).
_PCT_HEX_MAP: dict[str, str] = {}
for _b in range(128):
    _lo = "%02x" % _b
    _hi = "%02X" % _b
    _ch = chr(_b)
    _PCT_HEX_MAP["%" + _lo] = _ch
    _PCT_HEX_MAP["%" + _hi] = _ch
    _PCT_HEX_MAP["%" + _lo[0].upper() + _lo[1]] = _ch
    _PCT_HEX_MAP["%" + _lo[0] + _lo[1].upper()] = _ch


def _decode_percent_fast(text: str) -> str:
    return _PCT_RE.sub(lambda m: _PCT_HEX_MAP[m.group(0)], text)


def _map_dec_spans_layer(src: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Map sorted decoded (start, end) spans back to offsets in src in one linear pass."""
    if not spans:
        return []
    targets: list[tuple[int, int, int]] = []
    for idx, (s, e) in enumerate(spans):
        targets.append((s, idx, 0))
        targets.append((e - 1, idx, 1))
    targets.sort()
    starts = [0] * len(spans)
    ends = [0] * len(spans)

    t_idx = 0
    t_len = len(targets)
    dec_pos = 0
    src_pos = 0
    for match in _PCT_RE.finditer(src):
        m_start = match.start()
        gap = m_start - src_pos
        if gap > 0:
            gap_end_dec = dec_pos + gap
            while t_idx < t_len and targets[t_idx][0] < gap_end_dec:
                d_pos, s_idx, is_end = targets[t_idx]
                orig_off = src_pos + (d_pos - dec_pos)
                if is_end:
                    ends[s_idx] = orig_off + 1
                else:
                    starts[s_idx] = orig_off
                t_idx += 1
            dec_pos = gap_end_dec
            src_pos = m_start
        while t_idx < t_len and targets[t_idx][0] == dec_pos:
            _d_pos, s_idx, is_end = targets[t_idx]
            if is_end:
                ends[s_idx] = m_start + 3
            else:
                starts[s_idx] = m_start
            t_idx += 1
        dec_pos += 1
        src_pos = m_start + 3
        if t_idx >= t_len:
            break

    while t_idx < t_len:
        d_pos, s_idx, is_end = targets[t_idx]
        orig_off = src_pos + (d_pos - dec_pos)
        if is_end:
            ends[s_idx] = orig_off + 1
        else:
            starts[s_idx] = orig_off
        t_idx += 1

    return list(zip(starts, ends))


def _map_dec_indices_layer(src: str, dec_indices: list[int]) -> list[int]:
    """Map sorted decoded char indices back to starting offsets in src in one linear pass."""
    if not dec_indices:
        return []
    out = [0] * len(dec_indices)
    t_idx = 0
    t_len = len(dec_indices)
    dec_pos = 0
    src_pos = 0
    for match in _PCT_RE.finditer(src):
        m_start = match.start()
        gap = m_start - src_pos
        if gap > 0:
            gap_end_dec = dec_pos + gap
            while t_idx < t_len and dec_indices[t_idx] < gap_end_dec:
                out[t_idx] = src_pos + (dec_indices[t_idx] - dec_pos)
                t_idx += 1
            dec_pos = gap_end_dec
            src_pos = m_start
        while t_idx < t_len and dec_indices[t_idx] == dec_pos:
            out[t_idx] = m_start
            t_idx += 1
        dec_pos += 1
        src_pos = m_start + 3
        if t_idx >= t_len:
            break
    while t_idx < t_len:
        out[t_idx] = src_pos + (dec_indices[t_idx] - dec_pos)
        t_idx += 1
    return out


def _is_git_ssh_user(text: str, auth_start: int, userinfo: str, after_at: int) -> bool:
    if userinfo != "git":
        return False
    scheme_sep = text.rfind("://", 0, auth_start)
    if scheme_sep == -1:
        return False
    s_idx = scheme_sep
    while s_idx > 0 and text[s_idx - 1] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-":
        s_idx -= 1
    return text[s_idx:scheme_sep].lower() in ("ssh", "git+ssh", "https", "http") and after_at < len(text)


def _should_redact_authority(text: str, auth_start: int, at_pos: int, has_scheme: bool) -> bool:
    userinfo = text[auth_start:at_pos]
    if not userinfo:
        return False
    if userinfo == _REDACTED:
        return False
    if userinfo.lstrip(" \t").startswith(_REDACTED):
        return True
    if _is_git_ssh_user(text, auth_start, userinfo, at_pos + 1):
        return False
    if ":" in userinfo:
        return True
    # empty_user_slash_pw (///pass@host) or slash_only_pw (//user/pass@host)
    if userinfo.startswith("/"):
        return True
    if "/" in userinfo:
        # Preserve benign profile URLs like https://example.com/@alice/post.
        if userinfo.endswith("/") and "." in userinfo[:-1]:
            return False
        return True
    # at_slash_bare (https://user@/path)
    if at_pos + 1 < len(text) and text[at_pos + 1] == "/":
        return True
    if has_scheme and userinfo.lower() == "git":
        return False
    return has_scheme


_URI_HARD_STOP_RE = re.compile(r"[ \t\n\"'<>\\)\]\}?]|://")


def _scan_authority_spans(text: str) -> list[tuple[int, int]]:
    if "@" not in text:
        return []
    spans: list[tuple[int, int]] = []
    n = len(text)
    i = 0
    while i < n:
        slash_idx = text.find("//", i)
        if slash_idx == -1:
            break
        has_scheme = False
        if slash_idx > 0 and text[slash_idx - 1] == ":":
            s_end = slash_idx - 1
            s_start = s_end
            while s_start > 0 and (text[s_start - 1].isalnum() or text[s_start - 1] in "+.-"):
                s_start -= 1
            if s_start < s_end and _SCHEME_BEFORE_SLASH_RE.match(text[s_start:s_end]) is not None:
                if text[s_start:s_end].lower() not in _NON_CRED_SCHEMES:
                    has_scheme = True
        elif slash_idx > 0 and (text[slash_idx - 1].isalnum() or text[slash_idx - 1] == "_"):
            i = slash_idx + 2
            continue

        auth_start = slash_idx + 2
        j = auth_start
        # Handle dbl_slash_red_sp: //[REDACTED] secret@host or // [REDACTED] secret@host
        if j < n and text[j] == " " and text.startswith(_REDACTED, j + 1):
            j += 1
        if text.startswith(_REDACTED, j):
            j += len(_REDACTED)
            while j < n and text[j] in (" ", "\t"):
                j += 1

        m_stop = _URI_HARD_STOP_RE.search(text, j)
        if m_stop is None:
            tok_end = n
            hard_end = n
        elif m_stop.group(0) == "://":
            back = m_stop.start()
            while back > auth_start and (text[back - 1].isalnum() or text[back - 1] in "+.-"):
                back -= 1
            tok_end = back if back > auth_start else m_stop.start() + 1
            hard_end = tok_end
        elif m_stop.group(0) == "?":
            # Stop authority at '?' unless u:p?x@host (':' before '@' and no '=' after '?').
            q_pos = m_stop.start()
            m_after = _URI_HARD_STOP_RE.search(text, q_pos + 1)
            after_end = n if m_after is None else m_after.start()
            if m_after is not None and m_after.group(0) == "://":
                back = m_after.start()
                while back > q_pos and (text[back - 1].isalnum() or text[back - 1] in "+.-"):
                    back -= 1
                after_end = back if back > q_pos else m_after.start() + 1
            at_after = text.rfind("@", q_pos + 1, after_end)
            if at_after != -1 and ":" in text[auth_start:at_after] and "=" not in text[q_pos:at_after]:
                tok_end = after_end
                hard_end = after_end
            else:
                tok_end = q_pos
                hard_end = after_end
        else:
            tok_end = m_stop.start()
            hard_end = tok_end

        last_at = text.rfind("@", j, tok_end)
        if last_at != -1:
            hash_pos = text.find("#", j, last_at)
            if hash_pos != -1 and (":" not in text[auth_start:last_at] or "=" in text[hash_pos:last_at]):
                last_at = text.rfind("@", j, hash_pos)

        if last_at != -1 and _should_redact_authority(text, auth_start, last_at, has_scheme):
            spans.append((auth_start, last_at))
        i = max(hard_end, auth_start)
    return spans


def _in_sorted_spans(pos: int, spans: list[tuple[int, int]], hint: int) -> tuple[bool, int]:
    m = len(spans)
    while hint < m and spans[hint][1] <= pos:
        hint += 1
    if hint < m and spans[hint][0] <= pos < spans[hint][1]:
        return True, hint
    return False, hint


def _scan_bare_userinfo_spans(text: str, covered: list[tuple[int, int]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    n = len(text)
    pos = 0
    hint = 0
    while pos < n:
        at_pos = text.find("@", pos)
        if at_pos == -1:
            break
        inside, hint = _in_sorted_spans(at_pos, covered, hint)
        if inside:
            pos = at_pos + 1
            continue
        end = at_pos + 1
        while end < n and text[end] not in _BARE_TAIL_DELIMS:
            end += 1
        user_start = at_pos
        while user_start > 0 and text[user_start - 1] not in _BARE_LEAD_DELIMS:
            user_start -= 1
        if user_start > 0 and text[user_start - 1] == ":":
            colon_pos = user_start - 1
            u_start = colon_pos
            while u_start > 0 and text[u_start - 1] not in _BARE_LEAD_DELIMS:
                u_start -= 1
            user = text[u_start:colon_pos]
            pw = text[colon_pos + 1 : at_pos]
            host = text[at_pos + 1 : end]
            inside_u, hint = _in_sorted_spans(u_start, covered, hint)
            if (
                not inside_u
                and user
                and pw
                and not pw.startswith("//")
                and user.lower() not in _NON_CRED_SCHEMES
                and not (user == _REDACTED and pw == "")
                and "//" not in user
                and (host != "")
            ):
                spans.append((u_start, at_pos))
        pos = max(end, at_pos + 1)
    return spans


_PARAM_TRIGGERS = (
    "key",
    "token",
    "secret",
    "pass",
    "pw",
    "code",
    "auth",
    "sig",
    "hmac",
    "sas",
    "jwt",
    "sess",
    "sid",
    "otp",
    "pin",
    "cred",
    "bearer",
)


_PARAM_STOP_RE = re.compile(r"[ \t\n\"'<>\\)\]},;&#?\[]")
_PARAM_PAIR_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_-]{0,63})=([^ \t\n\"'<>\\)\]},;&#?\[]*)")


def _scan_param_spans(text: str, literal_hash_set: set[int] | None) -> list[tuple[int, int]]:
    if "=" not in text:
        return []
    low = text.lower()
    if not any(t in low for t in _PARAM_TRIGGERS):
        return []
    out: list[tuple[int, int]] = []
    n = len(text)
    pos = 0
    find_pair = _PARAM_PAIR_RE.search
    find_stop = _PARAM_STOP_RE.search
    sens = _SENSITIVE_PARAM_NAMES
    red = _REDACTED
    dbl_red = "[[" + red[1:-1] + "]]"
    while pos < n:
        m = find_pair(text, pos)
        if m is None:
            break
        kstart = m.start(1)
        raw_key = m.group(1)
        norm_key = raw_key.lower()
        if "-" in norm_key:
            norm_key = norm_key.replace("-", "_")
        if norm_key not in sens:
            pos = m.end(1) + 1
            continue
        vstart = m.start(2)
        vend = m.end(2)
        if vend < n and text[vend] in "[?#":
            is_matrix = kstart > 0 and text[kstart - 1] == ";"
            while vend < n:
                ch = text[vend]
                if ch == "[":
                    if text.startswith(dbl_red, vend):
                        vend += len(dbl_red)
                    elif text.startswith(red, vend):
                        vend += len(red)
                    elif text.startswith("[[", vend):
                        close_br = text.find("]]", vend + 2, n)
                        if (
                            close_br != -1
                            and " " not in text[vend + 2 : close_br]
                            and "\t" not in text[vend + 2 : close_br]
                        ):
                            vend = close_br + 2
                        else:
                            break
                    else:
                        break
                elif ch == "?":
                    if is_matrix:
                        break
                    vend += 1
                elif ch == "#":
                    if literal_hash_set is None or vend in literal_hash_set:
                        break
                    vend += 1
                else:
                    break
                m_stop = find_stop(text, vend)
                if m_stop is None:
                    vend = n
                    break
                vend = m_stop.start()
        if norm_key == "code" and vend > vstart:
            raw_val = text[vstart:vend]
            if raw_val.isascii() and raw_val.isdigit() and len(raw_val) <= 3:
                ws_b = kstart
                while ws_b > 0 and text[ws_b - 1] in (" ", "\t"):
                    ws_b -= 1
                if ws_b < kstart:
                    w_b = ws_b
                    while w_b > 0 and (text[w_b - 1].isalpha() or text[w_b - 1] == "_"):
                        w_b -= 1
                    if text[w_b:ws_b].lower() in ("exit", "return"):
                        pos = vend + 1
                        continue
        if vend > vstart and text[vstart:vend] != red:
            out.append((vstart, vend))
        pos = vend + 1 if vend >= vstart else vstart + 1
    return out


def _literal_hash_positions(dec_text: str, orig_text: str, layers: tuple[str, ...]) -> set[int]:
    if "#" not in dec_text or "#" not in orig_text:
        return set()
    hash_indices = [i for i, ch in enumerate(dec_text) if ch == "#"]
    mapped = hash_indices
    for layer in reversed(layers):
        mapped = _map_dec_indices_layer(layer, mapped)
    return {d_idx for d_idx, o_idx in zip(hash_indices, mapped) if o_idx < len(orig_text) and orig_text[o_idx] == "#"}


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if len(spans) <= 1:
        return spans
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _redact_uris_and_params(text: str) -> str:
    all_spans: list[tuple[int, int]] = []

    auth0 = _scan_authority_spans(text) if "//" in text else []
    if auth0:
        all_spans.extend(auth0)
    if "@" in text:
        all_spans.extend(_scan_bare_userinfo_spans(text, _merge_spans(list(auth0))))
    if "=" in text:
        all_spans.extend(_scan_param_spans(text, None))

    if "%" in text:
        dec1 = _decode_percent_fast(text)
        if dec1 != text:
            spans1: list[tuple[int, int]] = []
            if "//" in dec1:
                spans1.extend(_scan_authority_spans(dec1))
            if "=" in dec1:
                hashes1 = _literal_hash_positions(dec1, text, (text,))
                spans1.extend(_scan_param_spans(dec1, hashes1))
            if spans1:
                all_spans.extend(_map_dec_spans_layer(text, spans1))
            if "%" in dec1:
                dec2 = _decode_percent_fast(dec1)
                if dec2 != dec1:
                    spans2: list[tuple[int, int]] = []
                    if "//" in dec2:
                        spans2.extend(_scan_authority_spans(dec2))
                    if "=" in dec2:
                        hashes2 = _literal_hash_positions(dec2, text, (text, dec1))
                        spans2.extend(_scan_param_spans(dec2, hashes2))
                    if spans2:
                        mapped1 = _map_dec_spans_layer(dec1, spans2)
                        all_spans.extend(_map_dec_spans_layer(text, mapped1))

    if not all_spans:
        return text
    merged = _merge_spans(all_spans)
    out: list[str] = []
    pos = 0
    for start, end in merged:
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _CLI_FLAG_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        flag = match.group(1).lower()
        is_eq = match.group(2) is not None
        is_user_flag = flag in ("-u", "--user", "--proxy-user")
        vstart = match.end()
        if vstart >= n:
            out.append(text[pos:vstart])
            pos = vstart
            continue

        line_end = _find_line_end(text, vstart)
        if text[vstart : vstart + 2] == '\\"':
            vend = _find_closing_escaped_quote(text, vstart + 2, line_end)
            raw_val = text[vstart + 2 : vend]
            end_pos = vend + 2 if text[vend : vend + 2] == '\\"' else vend
            if raw_val == _REDACTED or (is_user_flag and ":" not in raw_val):
                out.append(text[pos:end_pos])
            else:
                out.append(text[pos:vstart])
                out.append('\\"')
                out.append(_REDACTED)
                if text[vend : vend + 2] == '\\"':
                    out.append('\\"')
            pos = end_pos
            continue
        if text[vstart] in ('"', "'"):
            q = text[vstart]
            vend = _find_closing_quote(text, vstart + 1, q, line_end)
            raw_val = text[vstart + 1 : vend]
            end_pos = vend + 1 if vend < line_end and text[vend] == q else vend
            if raw_val == _REDACTED or (is_user_flag and ":" not in raw_val):
                out.append(text[pos:end_pos])
            else:
                out.append(text[pos:vstart])
                out.append(q)
                out.append(_REDACTED)
                if vend < line_end and text[vend] == q:
                    out.append(q)
            pos = end_pos
            continue

        if not is_eq and text.startswith("--", vstart):
            out.append(text[pos:vstart])
            pos = vstart
            continue

        vend = vstart
        while vend < line_end and text[vend] not in " \t\"'\\,;)}":
            vend += 1
        raw_val = text[vstart:vend]
        if not raw_val or raw_val == _REDACTED or (is_user_flag and ":" not in raw_val):
            out.append(text[pos:vend])
        else:
            out.append(text[pos:vstart])
            out.append(_REDACTED)
        pos = vend
    return "".join(out)


def _redact_kv_secrets(text: str) -> str:
    if ":" not in text and "=" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _KV_SEP_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        sep_idx = match.start()
        sep = text[sep_idx]
        # Skip optional whitespace and optional closing quote before ':' or '='.
        kend = sep_idx
        while kend > pos and text[kend - 1] in (" ", "\t"):
            kend -= 1
        if kend >= pos + 2 and text[kend - 2 : kend] == '\\"':
            kend -= 2
        elif kend > pos and text[kend - 1] in ('"', "'"):
            kend -= 1
        kstart = kend
        limit = max(0, kend - 48)
        while kstart > limit:
            ch = text[kstart - 1]
            if ch.isalnum() or ch in "_-":
                kstart -= 1
            else:
                break
        if kstart == kend or not text[kstart].isalpha():
            pos_next = sep_idx + 1
            out.append(text[pos:pos_next])
            pos = pos_next
            continue
        if kstart > 0 and (text[kstart - 1].isalnum() or text[kstart - 1] in "_-"):
            pos_next = sep_idx + 1
            out.append(text[pos:pos_next])
            pos = pos_next
            continue
        collapsed = text[kstart:kend].lower().replace("_", "").replace("-", "")
        if collapsed not in _KV_KEYS_COLLAPSED:
            pos_next = sep_idx + 1
            out.append(text[pos:pos_next])
            pos = pos_next
            continue

        vstart = sep_idx + 1
        while vstart < n and text[vstart] in (" ", "\t"):
            vstart += 1
        line_start = text.rfind("\n", 0, kstart) + 1
        is_yaml_line = sep == ":" and text[line_start:kstart].strip(" \t") == ""
        line_end = _find_line_end(text, vstart)

        out.append(text[pos:vstart])
        if text[vstart : vstart + 2] == '\\"':
            vend = _find_closing_escaped_quote(text, vstart + 2, line_end)
            out.append('\\"')
            out.append(_REDACTED)
            if vend < line_end and text[vend : vend + 2] == '\\"':
                out.append('\\"')
                pos = vend + 2
            else:
                pos = vend
            continue
        if vstart < line_end and text[vstart] in ('"', "'"):
            q = text[vstart]
            vend = _find_closing_quote(text, vstart + 1, q, line_end)
            out.append(q)
            out.append(_REDACTED)
            if vend < line_end and text[vend] == q:
                out.append(q)
                pos = vend + 1
            else:
                pos = vend
            continue

        vend = vstart
        while vend < line_end and text[vend] not in " \t,;)}]" and text[vend : vend + 2] not in ("\\n", "\\r"):
            if text[vend] == "[":
                if text.startswith("[[" + _REDACTED[1:-1] + "]]", vend):
                    vend += len(_REDACTED) + 2
                    continue
                if text.startswith(_REDACTED, vend):
                    vend += len(_REDACTED)
                    continue
                if text.startswith("[[", vend):
                    close_br = text.find("]]", vend + 2, line_end)
                    if (
                        close_br != -1
                        and " " not in text[vend + 2 : close_br]
                        and "\t" not in text[vend + 2 : close_br]
                    ):
                        vend = close_br + 2
                        continue
            vend += 1
        if text[vstart:vend] in ("|", ">", "|-", ">-", "|+", ">+") and is_yaml_line:
            out.append(_REDACTED)
            pos = _consume_obs_fold_lines(text, line_end)
            continue
        raw_val = text[vstart:vend]
        if raw_val == "":
            pos = _consume_obs_fold_lines(text, vstart) if is_yaml_line else vstart
            continue
        if raw_val == _REDACTED:
            out.append(_REDACTED)
            pos = vend
            continue
        out.append(_REDACTED)
        pos = vend
    return "".join(out)


def _sanitize_diagnostic(value: Any, *, max_len: int | None = _MAX_DIAG_LEN) -> str:
    """Strip ANSI/controls and redact secrets in strictly linear O(N) time."""
    if value is None:
        return ""
    if type(value) is bytes:
        text = value.decode("utf-8", errors="replace")
    elif type(value) is str:
        text = value
    else:
        text = str(value)

    if not text:
        return ""

    text = _strip_ansi_and_controls(text)
    if not text:
        return ""

    low = text.lower()
    if "-----BEGIN " in text:
        text = _redact_pem_blocks(text)
        low = text.lower()
    if "hooks.slack.com" in low:
        text = _SLACK_WEBHOOK_RE.sub(r"\1" + _REDACTED, text)
        low = text.lower()
    if "_" in text or "-" in text or "." in text or "AKIA" in text or "ASIA" in text or "AIza" in text:
        new_text = _KNOWN_TOKEN_RE.sub(_REDACTED, text)
        if new_text is not text:
            text = new_text
            low = text.lower()
    if ":" in text and ("auth" in low or "cookie" in low or "key" in low or "token" in low or "amz" in low):
        new_text = _redact_headers(text)
        if new_text is not text:
            text = new_text
            low = text.lower()
    if (
        "bearer" in low
        or "basic" in low
        or "digest" in low
        or "hawk" in low
        or "aws4-" in low
        or "credential=" in low
        or "signature=" in low
    ):
        new_text = _redact_auth_schemes(text)
        if new_text is not text:
            text = new_text
            low = text.lower()
    if "//" in text or "@" in text or "=" in text or "%" in text:
        new_text = _redact_uris_and_params(text)
        if new_text is not text:
            text = new_text
            low = text.lower()
    if "-" in text and ("--" in text or "-u" in low):
        new_text = _redact_cli_flags(text)
        if new_text is not text:
            text = new_text
            low = text.lower()
    if (":" in text or "=" in text) and (
        "pass" in low
        or "pw" in low
        or "secret" in low
        or "token" in low
        or "apikey" in low
        or "api_key" in low
        or "api-key" in low
        or "privatekey" in low
        or "private_key" in low
        or "private-key" in low
        or "accesskey" in low
        or "access_key" in low
        or "access-key" in low
        or "encryptionkey" in low
        or "encryption_key" in low
        or "encryption-key" in low
        or "signingkey" in low
        or "signing_key" in low
        or "signing-key" in low
        or "masterkey" in low
        or "master_key" in low
        or "master-key" in low
        or "authkey" in low
        or "auth_key" in low
        or "auth-key" in low
        or "sshkey" in low
        or "ssh_key" in low
        or "ssh-key" in low
        or "cred" in low
        or "sess" in low
    ):
        text = _redact_kv_secrets(text)
    if "[[REDACTED]]" in text:
        text = _DBL_BRACK_SMUG_RE.sub(_REDACTED, text)

    if max_len is not None and len(text) > max_len:
        if max_len <= len(_TRUNC_SUFFIX):
            return _TRUNC_SUFFIX[:max_len]
        text = text[: max_len - len(_TRUNC_SUFFIX)] + _TRUNC_SUFFIX
    return text


def _validate_abs_path(value: Any, label: str, *, forbid_shell_meta: bool = False, strip_trailing: bool = False) -> str:
    if type(value) is not str:
        raise ValueError("%s must be an exact str" % label)
    if not value:
        raise ValueError("%s must not be empty" % label)
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("%s exceeds maximum length %d" % (label, _MAX_PATH_LEN))
    if _has_forbidden_control_or_unicode(value):
        raise ValueError("%s contains forbidden control or unicode characters" % label)
    if not value.startswith("/"):
        raise ValueError("%s must be an absolute path" % label)
    if forbid_shell_meta and any(ch in _PREFIX_FORBIDDEN_CHARS for ch in value):
        raise ValueError("%s contains forbidden shell metacharacters" % label)
    parts = value.split("/")
    if any(part == ".." for part in parts):
        raise ValueError("%s must not contain '..' path segments" % label)
    if forbid_shell_meta and any(part == "." for part in parts):
        raise ValueError("%s must not contain '.' path segments" % label)
    if strip_trailing:
        normalized = value.rstrip("/")
        if not normalized:
            raise ValueError("%s must not be '/'" % label)
        return normalized
    return value


def _validate_home(value: Any) -> str:
    return _validate_abs_path(value, "HOME")


def _validate_prefix(value: Any) -> str:
    return _validate_abs_path(value, "_termux_prefix", forbid_shell_meta=True, strip_trailing=True)


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) not in (int, float):
        raise ValueError("timeout must be an exact int or float")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout must be finite and within (0, %s]" % _MAX_CMD_TIMEOUT_S) from exc
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_CMD_TIMEOUT_S:
        raise ValueError("timeout must be finite and within (0, %s]" % _MAX_CMD_TIMEOUT_S)
    return val


def _validate_max_output(max_output_bytes: Any) -> int:
    if type(max_output_bytes) is not int or max_output_bytes <= 0 or max_output_bytes > _HARD_MAX_OUTPUT_BYTES:
        raise ValueError("max_output_bytes must be an exact int within (0, %d]" % _HARD_MAX_OUTPUT_BYTES)
    return max_output_bytes


def _validate_pkg_name(pkg: Any) -> str:
    if type(pkg) is not str:
        raise ValueError("package name must be an exact str")
    if not pkg or len(pkg) > _MAX_PKG_NAME_LEN:
        raise ValueError("invalid package name length")
    if _has_forbidden_control_or_unicode(pkg):
        raise ValueError("package name contains forbidden characters")
    if pkg.startswith("-"):
        raise ValueError("package name must not start with '-'")
    if _PKG_NAME_RE.match(pkg) is None:
        raise ValueError("invalid package name: %s" % _sanitize_diagnostic(pkg, max_len=64))
    return pkg


def _build_subprocess_env(prefix: str, source_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if source_env is None else source_env
    if "HOME" not in src:
        raise ValueError("HOME environment variable must be set")
    env: dict[str, str] = {
        "HOME": _validate_home(src["HOME"]),
        "DEBIAN_FRONTEND": "noninteractive",
    }
    for key in _ALLOWED_ENV_KEYS:
        if key not in src:
            continue
        raw = src[key]
        if type(raw) is not str:
            raise ValueError("environment variable %s must be an exact str" % key)
        if _has_forbidden_control_or_unicode(raw):
            raise ValueError("environment variable %s contains forbidden characters" % key)
        if key in _ABS_PATH_ENV_KEYS and raw:
            env[key] = _validate_abs_path(raw, key)
        elif key in _PATH_LIST_ENV_KEYS and raw:
            entries = [e for e in raw.split(":") if e]
            for entry in entries:
                _validate_abs_path(entry, key)
            env[key] = ":".join(entries)
        elif key == "PATH":
            if raw:
                entries = [e for e in raw.split(":") if e]
                for entry in entries:
                    _validate_abs_path(entry, key)
                    if any(part == "." for part in entry.split("/")):
                        raise ValueError("environment variable PATH must not contain '.' path segments")
                env[key] = ":".join(entries)
            else:
                env[key] = ""
        else:
            env[key] = raw
    base_path = env.get("PATH", "/usr/bin:/bin")
    env["PATH"] = "%s/bin:%s" % (prefix, base_path) if base_path else "%s/bin" % prefix
    return env


def _stop_process_group(proc: subprocess.Popen[bytes]) -> bool:
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1:
        try:
            proc.kill()
            proc.wait(timeout=_KILL_GRACE_S)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return proc.poll() is not None

    try:
        for sig, grace in ((signal.SIGTERM, _TERM_GRACE_S), (signal.SIGKILL, _KILL_GRACE_S)):
            try:
                os.killpg(pid, sig)
            except PermissionError:
                pass
            deadline = time.monotonic() + grace
            while True:
                leader_reaped = proc.poll() is not None
                remaining = deadline - time.monotonic()
                try:
                    os.killpg(pid, 0)
                except PermissionError:
                    if sig == signal.SIGKILL and remaining <= 0 and leader_reaped:
                        break
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))
    except ProcessLookupError:
        proc.poll()
        return True

    if proc.poll() is None:
        try:
            proc.kill()
            proc.wait(timeout=_KILL_GRACE_S)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return proc.poll() is not None


def _run_bounded_command(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout: float = _DEFAULT_CMD_TIMEOUT_S,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    if type(argv) is not list or not argv:
        raise ValueError("argv must be a non-empty list")
    for idx, elem in enumerate(argv):
        if type(elem) is not str:
            raise ValueError("argv[%d] must be an exact str" % idx)
        if "\x00" in elem:
            raise ValueError("argv[%d] must not contain NUL" % idx)
    _validate_abs_path(argv[0], "executable", forbid_shell_meta=True)
    if argv[0].startswith("-"):
        raise ValueError("executable must not start with '-'")
    timeout_s = _validate_timeout(timeout)
    cap = _validate_max_output(max_output_bytes)

    deadline = time.monotonic() + timeout_s
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=env,
    )
    buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    truncated: dict[str, bool] = {"stdout": False, "stderr": False}
    timed_out = False
    selector = selectors.DefaultSelector()
    try:
        for stream_name, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if pipe is not None:
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, data=stream_name)

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(timeout=min(remaining, 0.25))
            for key, _mask in events:
                stream_name = key.data
                fd = key.fd
                while True:
                    try:
                        chunk = os.read(fd, _READ_CHUNK_BYTES)
                    except BlockingIOError:
                        break
                    except InterruptedError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            break
                        selector.unregister(key.fileobj)
                        break
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    buf = buffers[stream_name]
                    room = cap - len(buf)
                    if room > 0:
                        buf.extend(chunk[:room])
                    if len(chunk) > room:
                        truncated[stream_name] = True
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                if timed_out:
                    break
            if timed_out:
                break

        if not timed_out:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True

        if timed_out:
            _stop_process_group(proc)
            rc = 124
        else:
            raw_rc = proc.returncode
            rc = raw_rc if type(raw_rc) is int else 1
    finally:
        selector.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    out_text = buffers["stdout"].decode("utf-8", errors="replace")
    err_text = buffers["stderr"].decode("utf-8", errors="replace")
    if truncated["stdout"]:
        out_text += "\n...[stdout truncated]"
    if truncated["stderr"]:
        err_text += "\n...[stderr truncated]"
    if timed_out:
        note = "command timed out after %ss" % timeout_s
        err_text = "%s\n%s" % (err_text, note) if err_text else note
    return rc, out_text, err_text


def _shell(
    module: Any,
    script: str,
    *,
    timeout: float = _DEFAULT_CMD_TIMEOUT_S,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    if type(script) is not str:
        raise ValueError("script must be an exact str")
    if "\x00" in script:
        raise ValueError("script must not contain NUL")
    prefix = _validate_prefix(module.params.get("_termux_prefix", _DEFAULT_TERMUX_PREFIX))
    force_confold = module.params["force_confold"]
    if type(force_confold) is not bool:
        raise ValueError("force_confold must be an exact bool")
    timeout_s = _validate_timeout(timeout)
    cap = _validate_max_output(max_output_bytes)
    env = _build_subprocess_env(prefix)

    bash = prefix + "/bin/bash"
    apt_opts = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold" if force_confold else ""
    header = 'export PATH=%s:"$PATH"\nexport DEBIAN_FRONTEND=noninteractive\nexport APT_OPTS=%s\n' % (
        shlex.quote(prefix + "/bin"),
        shlex.quote(apt_opts),
    )
    argv = [bash, "-c", header + script]

    if isinstance(module, AnsibleModule) and AnsibleModule.run_command is _ORIG_RUN_COMMAND:
        rc, out, err = _run_bounded_command(argv, env=env, timeout=timeout_s, max_output_bytes=cap)
        return rc, _sanitize_diagnostic(out, max_len=None), _sanitize_diagnostic(err, max_len=None)

    raw_rc, raw_out, raw_err = module.run_command(argv, use_unsafe_shell=False)
    rc = raw_rc if type(raw_rc) is int else 1
    out = (
        raw_out
        if type(raw_out) is str
        else (raw_out.decode("utf-8", errors="replace") if type(raw_out) is bytes else str(raw_out or ""))
    )
    err = (
        raw_err
        if type(raw_err) is str
        else (raw_err.decode("utf-8", errors="replace") if type(raw_err) is bytes else str(raw_err or ""))
    )
    out = _sanitize_diagnostic(out, max_len=None)
    err = _sanitize_diagnostic(err, max_len=None)
    if len(out) > cap:
        out = out[:cap] + "\n...[stdout truncated]"
    if len(err) > cap:
        err = err[:cap] + "\n...[stderr truncated]"
    return rc, out, err


def _pkg_list(module: Any, names: Any) -> list[str]:
    del module
    if names is None:
        return []
    if type(names) is str:
        return [_validate_pkg_name(names)]
    if type(names) in (list, tuple):
        if len(names) > _MAX_PKG_COUNT:
            raise ValueError("package list exceeds maximum count %d" % _MAX_PKG_COUNT)
        return [_validate_pkg_name(item) for item in names]
    raise ValueError("name must be a package string or list of strings")


def _setting_up(output: Any) -> list[str]:
    """`name version` for each package apt set up, in order, without repeats."""
    if output is None:
        return []
    if type(output) is not str:
        raise ValueError("output must be an exact str")
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in _SETTING_UP_RE.finditer(output):
        name = _sanitize_diagnostic(match.group(1), max_len=128)
        version = _sanitize_diagnostic(match.group(2), max_len=128)
        entry = "%s %s" % (name, version)
        if entry not in seen_set:
            seen_set.add(entry)
            seen.append(entry)
            if len(seen) >= _MAX_UPGRADED:
                break
    return seen


def _installed(module: Any, pkg: str) -> bool:
    safe_pkg = _validate_pkg_name(pkg)
    rc, _out, _err = _shell(
        module,
        "dpkg-query -W -f='${Status}' -- %s 2>/dev/null | grep -q 'install ok installed'" % shlex.quote(safe_pkg),
        timeout=_DEFAULT_QUERY_TIMEOUT_S,
    )
    return rc == 0


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type="raw", required=False, default=[]),
            state=dict(type="str", default="present", choices=["present", "latest", "absent"]),
            update_cache=dict(type="bool", default=True),
            upgrade=dict(type="bool", default=True),
            force_confold=dict(type="bool", default=True),
            _termux_prefix=dict(type="str", default=_DEFAULT_TERMUX_PREFIX),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    # Reported on every exit so the nightly can record them per host (#310).
    report: dict[str, Any] = {"upgraded_packages": [], "index_update_failed": False}

    try:
        names = _pkg_list(module, module.params["name"])
        state = module.params["state"]
        update_cache = module.params["update_cache"]
        upgrade = module.params["upgrade"]
        force_confold = module.params["force_confold"]
        if type(state) is not str or state not in _ALLOWED_STATES:
            raise ValueError("invalid state")
        if type(update_cache) is not bool:
            raise ValueError("update_cache must be an exact bool")
        if type(upgrade) is not bool:
            raise ValueError("upgrade must be an exact bool")
        if type(force_confold) is not bool:
            raise ValueError("force_confold must be an exact bool")
        prefix = _validate_prefix(module.params.get("_termux_prefix", _DEFAULT_TERMUX_PREFIX))
        _build_subprocess_env(prefix)
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diagnostic(str(exc), max_len=_MAX_DIAG_LEN), **report)
        return

    changed = False
    messages: list[str] = []

    try:
        # update/upgrade mutate the device — skip both in check mode.
        if update_cache and not module.check_mode:
            rc, out, err = _shell(module, "pkg update", timeout=_DEFAULT_UPDATE_TIMEOUT_S)
            if rc != 0:
                # Mirror sync hiccups are routine; apt keeps the old indexes
                # ("They have been ignored, or old ones used instead"), so warn
                # and continue — a truly unusable cache fails at install below.
                module.warn(
                    _sanitize_diagnostic(
                        "pkg update failed (rc=%s, mirror sync?) — continuing with cached package indexes" % rc,
                        max_len=_MAX_DIAG_LEN,
                    )
                )
                messages.append("pkg update failed; used cached indexes")
                report["index_update_failed"] = True
            elif "Fetched" in out or "Get:" in out:
                changed = True

        if upgrade and state in ("present", "latest") and not module.check_mode:
            rc, out, err = _shell(
                module,
                "apt-get -y $APT_OPTS full-upgrade 2>&1 || pkg upgrade -y",
                timeout=_DEFAULT_CMD_TIMEOUT_S,
            )
            if rc != 0:
                module.fail_json(
                    msg="pkg upgrade failed",
                    rc=rc,
                    stdout=_sanitize_diagnostic(out, max_len=_MAX_DIAG_LEN),
                    stderr=_sanitize_diagnostic(err, max_len=_MAX_DIAG_LEN),
                    **report,
                )
                return
            report["upgraded_packages"] = _setting_up(out)
            if _UPGRADED_COUNT_RE.search(out):
                changed = True
                messages.append("upgraded packages")

        if not names:
            module.exit_json(changed=changed, msg=messages or "update/upgrade complete", **report)
            return

        if state == "absent":
            for pkg in names:
                if _installed(module, pkg):
                    if module.check_mode:
                        changed = True
                        continue
                    rc, out, err = _shell(
                        module,
                        "pkg uninstall -y %s" % shlex.quote(pkg),
                        timeout=_DEFAULT_CMD_TIMEOUT_S,
                    )
                    if rc != 0:
                        module.fail_json(
                            msg=_sanitize_diagnostic("failed to remove %s" % pkg, max_len=_MAX_DIAG_LEN),
                            rc=rc,
                            stdout=_sanitize_diagnostic(out, max_len=_MAX_DIAG_LEN),
                            stderr=_sanitize_diagnostic(err, max_len=_MAX_DIAG_LEN),
                            **report,
                        )
                        return
                    changed = True
            module.exit_json(changed=changed, msg=messages, **report)
            return

        missing = [p for p in names if not _installed(module, p)]
        need_upgrade = state == "latest"

        if not missing and not need_upgrade:
            module.exit_json(changed=changed, msg="All requested packages already installed", **report)
            return

        if module.check_mode:
            module.exit_json(changed=True, would_install=missing, **report)
            return

        if missing or need_upgrade:
            # Cache was already refreshed above when update_cache is set — no
            # need to re-run update/upgrade before the install.
            target_pkgs = names if need_upgrade else missing
            install_list = " ".join(shlex.quote(p) for p in target_pkgs)
            rc, out, err = _shell(
                module,
                "pkg install -y %s" % install_list,
                timeout=_DEFAULT_CMD_TIMEOUT_S,
            )
            if rc != 0:
                module.fail_json(
                    msg="pkg install failed",
                    rc=rc,
                    stdout=_sanitize_diagnostic(out, max_len=_MAX_DIAG_LEN),
                    stderr=_sanitize_diagnostic(err, max_len=_MAX_DIAG_LEN),
                    **report,
                )
                return
            changed = True
            messages.append("installed: %s" % install_list)

        module.exit_json(changed=changed, msg=messages, **report)
    except (OSError, ValueError) as exc:
        module.fail_json(msg=_sanitize_diagnostic(str(exc), max_len=_MAX_DIAG_LEN), **report)


if __name__ == "__main__":
    main()
