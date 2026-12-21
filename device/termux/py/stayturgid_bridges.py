#!/data/data/com.termux/files/usr/bin/python3
"""Fast repair bridge daemon.

Polls a trigger file every 2s; when found, deletes it and runs
stayturgid_repair.py.

Deploy to ~/.stayturgid/bin/bridges.py. Started at boot by:
  ~/.termux/boot/start-repair-bridge.sh.
  Shell script is a minimal one-liner (pidfile guard lives here).
"""

from __future__ import annotations

import argparse
import errno
import math
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata

_DEFAULT_PREFIX = "/data/data/com.termux/files/usr"
_DEFAULT_HOME = "/data/data/com.termux/files/home"
_DEFAULT_SD = "/sdcard/stayturgid"

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_MAX_ENV_FILE_BYTES = 65536
_MAX_PIDFILE_BYTES = 64
_MAX_CMDLINE_BYTES = 65536
_MAX_PID = 4_194_304
_MAX_LOG_MSG_CHARS = 16384
_MAX_REPAIR_OUTPUT_BYTES = 65536
_MAX_REPAIR_DRAIN_BYTES = 4 * 1024 * 1024
_REPAIR_TIMEOUT_SEC = 120
_KILL_WAIT_SEC = 5

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ASCII_PID_RE = re.compile(r"\A[0-9]+\Z")
_SAFE_NAME_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_SHELL_META_CHARS = frozenset({"$", "`", ";", "|", "&", "\\", "<", ">", '"', "'"})

_DANGEROUS_ENV_KEYS = frozenset(
    {
        "BASH_ENV",
        "BASHOPTS",
        "CDPATH",
        "ENV",
        "GLOBIGNORE",
        "IFS",
        "NODE_OPTIONS",
        "PERL5LIB",
        "PERL5OPT",
        "PYTHONBREAKPOINT",
        "PYTHONEXECUTABLE",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "RUBYOPT",
        "SHELLOPTS",
    }
)

# --- Diagnostic sanitizer (O(N), idempotent) ---

_ANSI_ESCAPE_RE = re.compile(
    r"(?:"
    r"(?:\x1b\[|\x9b)[0-?]{0,64}[ -/]{0,16}[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]{0,4096}(?:\x07|\x9c|\x1b\\)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]{0,4096}(?:\x1b\\|\x9c)"
    r"|\x1b[()*+][0-9A-Za-z]"
    r"|\x1b[@-Z\\-_]"
    r")"
)
_LINE_BREAK_RE = re.compile(r"\r\n|[\r\n\x0b\x0c\t\x85\u2028\u2029]")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_REDACTED_TOKEN_RE = re.compile(r"\A\[REDACTED(?::[A-Z0-9_]+)?\]\Z")
_REDACTED_SPAN_RE = re.compile(r"\[REDACTED(?::[A-Z0-9_]+)?\]")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")

_URL_SCHEME_RE = re.compile(
    r"(?i)(?:(?:(?<![A-Za-z0-9+.-])|(?<=%(?:3[fFbB]|2[36]|3[dD])))"
    r"[a-z][a-z0-9+.-]{0,31}(?::(?://+|\\\\+)|%3a%2f%2f(?:%2f)?|%253a%252f%252f(?:%252f)?)"
    r"|(?<![A-Za-z0-9:/._-])//)"
)
_URL_STOP_CHARS = frozenset(' \t/?#"<>()[],&}|')
_URL_ENCODED_STOP_RE = re.compile(r"(?i)%(?:25)?(?:2f|3f|23|26)")

_SLACK_WEBHOOK_RE = re.compile(r"(?i)(hooks\.slack\.com/(?:services|workflows|triggers)/)([^\s\"'<>()[\]?#]+)")
_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)((?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/)([^\s\"'<>()[\]?#]+)"
)
_TELEGRAM_WEBHOOK_RE = re.compile(
    r"(?i)(api\.telegram\.org/bot)(\[REDACTED(?::[A-Z0-9_]+)?\]|\d+:[A-Za-z0-9_-]{8,128})"
)

_AUTH_SCHEME_WORDS = (
    "bearer",
    "basic",
    "token",
    "digest",
    "apikey",
    "api-key",
    "oauth",
    "bot",
    "hawk",
    "negotiate",
    "ntlm",
    "ssws",
    "mac",
)
_AUTH_SCHEME_SET = frozenset(_AUTH_SCHEME_WORDS)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=%(?:3[fFbB]|2[36])))"
    r"(?P<kq>[\"']?)(?P<hdr>Proxy-Authorization|Authorization)(?P=kq)"
    r"[ \t]*[:\uff1a][ \t]*"
    r"(?P<vq>[\"']?)(?P<scheme>Bearer|Basic|Token|Digest|ApiKey|API-Key|OAuth|Bot|Hawk|Negotiate|NTLM|SSWS|MAC)[ \t]+"
)
_BARE_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<kw>[Bb][Ee][Aa][Rr][Ee][Rr])[ \t]+"
    r"(?P<val>\[REDACTED(?::[A-Z0-9_]+)?\]|[A-Za-z0-9._~+/=-]{6,4096})"
)
_BEARER_PROSE_WORDS = frozenset(
    {
        "tokens",
        "header",
        "headers",
        "scheme",
        "format",
        "value",
        "values",
        "required",
        "missing",
        "invalid",
        "expired",
        "authentication",
        "authorization",
    }
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=%(?:3[fFbB]|2[36])))"
    r"(?P<kq>[\"']?)(?P<hdr>Set-Cookie|Cookie)(?P=kq)"
    r"[ \t]*[:\uff1a][ \t]*"
)
_COOKIE_STOP_RE = re.compile(r"[\[ )\]}>|]")
_COOKIE_FAST_RE = re.compile(r"(?:[^ [)\]}>|]|(?<=[;,]) +)+")
_SET_COOKIE_FLAGS = frozenset({"httponly", "secure", "partitioned"})
_SET_COOKIE_ATTRS = frozenset({"path", "domain", "expires", "max-age", "samesite", "priority"})
_WEEKDAYS_LOWER = frozenset({"mon", "tue", "wed", "thu", "fri", "sat", "sun"})
_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<flag>--(?:password|passwd|passphrase|access-token|auth-token|refresh-token|"
    r"api-key|apikey|client-secret|secret|token|bearer)|-u|--user)"
    r"(?P<sep>=|[ \t]+)"
    r"(?P<val>\[REDACTED(?::[A-Z0-9_]+)?\]|\"(?:\\.|[^\"\\]){0,4096}\"|'(?:\\.|[^'\\]){0,4096}'|[^\s\"';)\]}>|]+)"
)

_TOKEN_SIGNATURE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA|A3T[A-Z0-9])[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,255}"
    r"|github_pat_[A-Za-z0-9_]{22,255}"
    r"|gl(?:pat|dt|rt|ft|soat|agent|oas|cbt)-[A-Za-z0-9_.-]{16,255}"
    r"|sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{16,255}"
    r"|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}"
    r"|AIza[0-9A-Za-z_-]{20,64}"
    r"|ya29\.[0-9A-Za-z._-]{16,512}"
    r"|1//[0-9A-Za-z_-]{20,256}"
    r"|xox[abcoprse]-[0-9A-Za-z-]{10,255}"
    r"|xapp-\d+-[0-9A-Za-z-]{10,255}"
    r"|\d{8,12}:AA[A-Za-z0-9_-]{25,64}"
    r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,255}"
    r"|whsec_[0-9A-Za-z]{16,255}"
    r"|(?:AC|SK)[0-9a-fA-F]{32}"
    r"|SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,128}"
    r"|key-[0-9a-fA-F]{32}"
    r"|hf_[A-Za-z0-9]{20,255}"
    r"|pypi-[A-Za-z0-9_-]{20,255}"
    r"|npm_[A-Za-z0-9]{20,255}"
    r"|do[por]_v1_[0-9a-fA-F]{32,128}"
    r"|dapi[0-9a-fA-F]{32}(?:-\d)?"
    r"|dp\.(?:pt|st|sa|scim|audit)\.[A-Za-z0-9_-]{20,255}"
    r"|hv[sbr]\.[A-Za-z0-9_-]{20,255}"
    r"|tskey-(?:auth|api|client)-[A-Za-z0-9_-]{16,255}"
    r"|lin_api_[A-Za-z0-9]{20,255}"
    r"|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{20,255}"
    r"|glc_[A-Za-z0-9+/=_-]{20,255}"
    r"|glsa_[A-Za-z0-9_]{20,255}"
    r"|PMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34}"
    r"|AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{50,70}"
    r"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"
    r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{22,255}"
    r"|(?:secret|ntn)_[A-Za-z0-9]{32,64}"
    r"|re_[A-Za-z0-9_]{20,128}"
    r"|gsk_[A-Za-z0-9]{20,255}"
    r"|pplx-[A-Za-z0-9]{20,255}"
    r"|r8_[A-Za-z0-9]{20,255}"
    r"|xai-[A-Za-z0-9]{20,255}"
    r"|ATATT3x[A-Za-z0-9_=-]{20,255}"
    r"|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
    r"|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\."
    r"|MII[A-Za-z0-9+/]{60,}={0,2}"
    r")(?![A-Za-z0-9_-])"
)

_SENSITIVE_SEGMENTS_1 = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "sig",
        "signature",
        "authorization",
        "cookie",
        "nonce",
        "cnonce",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "csrftoken",
        "xsrftoken",
        "privatekey",
        "secretkey",
        "accesskey",
        "signingkey",
        "masterkey",
        "encryptionkey",
        "clientsecret",
        "webhooksecret",
        "apisecret",
        "appsecret",
        "tokensecret",
        "accesstoken",
        "authtoken",
        "refreshtoken",
        "idtoken",
        "sessiontoken",
        "bearertoken",
        "bottoken",
        "privatetoken",
        "accountkey",
        "sharedaccesskey",
        "sharedaccesssignature",
        "awsaccesskeyid",
        "awssecretaccesskey",
        "awssecretkey",
        "awssessiontoken",
        "pgpassword",
        "proxyauthorization",
        "oauthtoken",
        "jwt",
    }
)
_SENSITIVE_SEGMENTS_2 = frozenset(
    {
        "apikey",
        "apisecret",
        "appsecret",
        "privatekey",
        "secretkey",
        "accesskey",
        "authkey",
        "signingkey",
        "masterkey",
        "encryptionkey",
        "clientsecret",
        "webhooksecret",
        "tokensecret",
        "accesstoken",
        "authtoken",
        "refreshtoken",
        "idtoken",
        "sessiontoken",
        "bearertoken",
        "bottoken",
        "privatetoken",
        "accountkey",
        "consumerkey",
        "consumersecret",
        "dbpass",
        "redispass",
        "smtppass",
        "pgpass",
        "mysqlpass",
        "ldappass",
        "proxypass",
        "authpass",
        "userpass",
        "bindpass",
        "passwordhash",
        "apikeyhash",
        "xsrftoken",
        "csrftoken",
        "setcookie",
        "proxyauthorization",
        "basicauth",
    }
)
_SENSITIVE_SEGMENTS_3 = frozenset(
    {
        "accesskeyid",
        "secretaccesskey",
        "sharedaccesskey",
        "sharedaccesssignature",
        "oauthtokensecret",
        "oauthconsumersecret",
        "amzsecuritytoken",
        "hubsignature256",
        "mysqlrootpassword",
        "privatekeyid",
    }
)

_KV_HINT_RE = re.compile(r"(?i)pass|pwd|secret|token|key|cred|sig|auth|cookie|nonce|sess|jwt")
_KV_ENTRY_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_%-])|(?<=%(?:3[fFbB]|2[36])))"
    r"(?P<kq>[\"']?)"
    r"(?P<key>(?:[A-Za-z0-9_.-]|%5[fF]){0,127}[denytlsgh6DENYTLSGH])(?:(?:\[\]|%5[bB]%5[dD]))?(?P=kq)"
    r"[ \t]*(?P<sep>[:=\uff1a\uff1d]|%3[dD])[ \t]*"
)
_KV_VALUE_RE = re.compile(
    r"(?P<val>\[(?:REDACTED|redacted)(?::[A-Za-z0-9_]+)?\](?:(?!%2[36]|%3[bB])[^\s&;,#)}\]>|\"'])*"
    r"|\"(?:\\.|[^\"\\]){0,8192}\"?"
    r"|'(?:\\.|[^'\\]){0,8192}'?"
    r"|(?:(?!%2[36]|%3[bB])[^\s&;,#)}\]>|\"'])+)"
)
_KEY_SPLIT_RE = re.compile(r"[_.-]+")


def _has_forbidden_unicode(text: str) -> bool:
    if text.isascii():
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in text)


def _validate_exact_str(value: object, label: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{label} must be exact str")
    return value


def _validate_path(value: object, label: str, *, require_abs: bool = False) -> str:
    path = _validate_exact_str(value, label)
    if not path or not path.strip():
        raise ValueError(f"{label} must be non-empty")
    if _has_forbidden_unicode(path):
        raise ValueError(f"{label} contains forbidden control or format characters")
    if require_abs and not os.path.isabs(path):
        raise ValueError(f"{label} must be an absolute path")
    if ".." in path.split("/"):
        raise ValueError(f"{label} must not contain parent traversal segments")
    return path


def _validate_abs_path(value: object, label: str) -> str:
    return _validate_path(value, label, require_abs=True)


def _validate_safe_name(value: object, label: str, pattern: re.Pattern[str]) -> str:
    name = _validate_exact_str(value, label)
    if not name or name in (".", "..") or not pattern.match(name):
        raise ValueError(f"invalid {label}")
    return name


def _validate_ascii_pid(raw: str) -> int | None:
    text = raw.strip()
    if not _ASCII_PID_RE.match(text):
        return None
    pid = int(text)
    if pid < 1 or pid > _MAX_PID:
        return None
    return pid


def _resolve_env_dir(env_name: str, default: str) -> str:
    raw = os.environ.get(env_name)
    if raw is None:
        return _validate_abs_path(default, env_name)
    return _validate_abs_path(raw, env_name)


def _strip_unsafe_chars(text: str) -> str:
    if "\x1b" in text or any(0x90 <= ord(ch) <= 0x9F for ch in text):
        text = _ANSI_ESCAPE_RE.sub("", text)
    text = _LINE_BREAK_RE.sub(" ", text)
    if text.isascii():
        return _ASCII_CTRL_RE.sub("", text)
    return "".join("" if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES else ch for ch in text)


def _redact_pem_blocks(text: str) -> str:
    if "PRIVATE KEY" not in text:
        return text
    out: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            out.append(text[pos:])
            break
        out.append(text[pos : begin.start()])
        end = _PEM_END_RE.search(text, begin.end())
        out.append("[REDACTED:PRIVATE_KEY]")
        if end is None:
            pos = len(text)
            break
        pos = end.end()
    return "".join(out)


def _find_last_at_marker(segment: str) -> tuple[int, int]:
    """Return (index, marker_len) of the rightmost @/%40/%2540 in segment, or (-1, 0)."""
    if "%" not in segment:
        idx = segment.rfind("@")
        return (idx, 1) if idx >= 0 else (-1, 0)
    lower = segment.lower()
    best_idx = -1
    best_len = 0
    for marker in ("@", "%40", "%2540"):
        idx = lower.rfind(marker)
        if idx > best_idx:
            best_idx = idx
            best_len = len(marker)
    return best_idx, best_len


def _redact_url_userinfo(text: str) -> str:
    lower = text.lower()
    if "//" not in text and "\\\\" not in text and "%2f%2f" not in lower and "%252f%252f" not in lower:
        return text
    out: list[str] = []
    cursor = 0
    n = len(text)
    for match in _URL_SCHEME_RE.finditer(text):
        start = match.start()
        if start < cursor:
            continue
        scheme = match.group(0)
        after = match.end()
        is_proto_rel = scheme == "//"
        is_encoded_scheme = "%" in scheme
        end = after
        if is_encoded_scheme:
            enc_stop = _URL_ENCODED_STOP_RE.search(text, after)
            limit = enc_stop.start() if enc_stop is not None else n
        else:
            limit = n
        while end < limit and text[end] not in _URL_STOP_CHARS:
            end += 1
        authority = text[after:end]
        at_idx, at_len = _find_last_at_marker(authority)
        if at_idx < 0:
            continue
        userinfo = authority[:at_idx]
        if is_proto_rel and ":" not in userinfo and "%3a" not in userinfo.lower():
            continue
        if _REDACTED_TOKEN_RE.fullmatch(userinfo):
            continue
        out.append(text[cursor:after])
        out.append("[REDACTED]")
        out.append(authority[at_idx : at_idx + at_len])
        cursor = after + at_idx + at_len
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_webhooks(text: str) -> str:
    lower = text.lower()
    if "hooks.slack.com/" in lower:

        def _slack_repl(m: re.Match[str]) -> str:
            val = m.group(2)
            if _REDACTED_TOKEN_RE.fullmatch(val):
                return m.group(0)
            return f"{m.group(1)}[REDACTED]"

        text = _SLACK_WEBHOOK_RE.sub(_slack_repl, text)
    if "discord" in lower and "/webhooks/" in lower:

        def _discord_repl(m: re.Match[str]) -> str:
            val = m.group(2)
            if _REDACTED_TOKEN_RE.fullmatch(val):
                return m.group(0)
            return f"{m.group(1)}[REDACTED]"

        text = _DISCORD_WEBHOOK_RE.sub(_discord_repl, text)
    if "api.telegram.org/bot" in lower:

        def _tg_repl(m: re.Match[str]) -> str:
            val = m.group(2)
            if _REDACTED_TOKEN_RE.fullmatch(val):
                return m.group(0)
            return f"{m.group(1)}[REDACTED]"

        text = _TELEGRAM_WEBHOOK_RE.sub(_tg_repl, text)
    return text


def _consume_digest_params(text: str, pos: int, vq: str) -> int:
    """Advance past Digest auth key=value params in O(N) time."""
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if vq and ch == vq:
            break
        if ch == "[":
            rm = _REDACTED_SPAN_RE.match(text, i)
            if rm is not None:
                i = rm.end()
                continue
        if ch in ")]}>|":
            break
        if ch == " ":
            j = i + 1
            while j < n and text[j] == " ":
                j += 1
            if j >= n:
                break
            k = j
            while k < n and (text[k].isalnum() or text[k] in "_-"):
                k += 1
            if k == j or k >= n or text[k] != "=":
                break
            i = j
            continue
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return i


def _consume_cookie_header(text: str, pos: int, vq: str, *, is_set_cookie: bool) -> tuple[str, int]:
    """Redact Cookie / Set-Cookie values linearly while preserving attributes."""
    n = len(text)
    if vq:
        end = text.find(vq, pos)
        if end < 0:
            end = n
        header_val = text[pos:end]
        next_pos = end
    else:
        end = pos
        while end < n:
            fm = _COOKIE_FAST_RE.match(text, end)
            if fm is not None:
                end = fm.end()
                if end >= n:
                    break
            stop = _COOKIE_STOP_RE.search(text, end)
            if stop is None:
                end = n
                break
            end = stop.start()
            ch = text[end]
            if ch == "[":
                rm = _REDACTED_SPAN_RE.match(text, end)
                if rm is not None:
                    end = rm.end()
                    continue
                end += 1
                continue
            if ch in ")]}>|":
                break
            prev = end - 1
            while prev >= pos and text[prev] == " ":
                prev -= 1
            if prev < pos or text[prev] not in ";,":
                # Stop at unescaped whitespace unless inside Expires=Day, ...
                last_semi = text.rfind(";", pos, end)
                curr_seg = text[last_semi + 1 : end] if last_semi >= pos else text[pos:end]
                if not (
                    is_set_cookie
                    and curr_seg.lstrip(" ").lower().startswith("expires=")
                    and end + 1 < n
                    and (
                        text[end + 1 : end + 4].lower() in _WEEKDAYS_LOWER
                        or text[end - 1 : end] == ","
                        or text[end + 1 : end + 2].isdigit()
                        or text[end + 1 : end + 4].isalpha()
                    )
                ):
                    break
            end += 1
        header_val = text[pos:end]
        next_pos = end

    parts = header_val.split(";")
    redacted_parts: list[str] = []
    for idx, part in enumerate(parts):
        leading = part[: len(part) - len(part.lstrip(" "))]
        stripped = part.lstrip(" ")
        if not stripped:
            redacted_parts.append(part)
            continue
        low = stripped.lower()
        if is_set_cookie and idx > 0:
            if low in _SET_COOKIE_FLAGS:
                redacted_parts.append(part)
                continue
            eq = stripped.find("=")
            if eq > 0 and stripped[:eq].strip().lower() in _SET_COOKIE_ATTRS:
                redacted_parts.append(part)
                continue
        eq = stripped.find("=")
        if eq <= 0:
            redacted_parts.append(part)
            continue
        cname = stripped[:eq]
        cval = stripped[eq + 1 :]
        if not cval or _REDACTED_TOKEN_RE.fullmatch(cval):
            redacted_parts.append(part)
        else:
            redacted_parts.append(f"{leading}{cname}=[REDACTED]")
    return ";".join(redacted_parts), next_pos


def _redact_auth_and_cookies(text: str) -> str:
    lower = text.lower()
    if "authorization" in lower:
        out: list[str] = []
        cursor = 0
        n = len(text)
        for m in _AUTH_HEADER_RE.finditer(text):
            if m.start() < cursor:
                continue
            scheme = m.group("scheme")
            vq = m.group("vq")
            val_start = m.end()
            if not vq and val_start < n and text[val_start] in ('"', "'"):
                vq = text[val_start]
                val_start += 1
            if scheme.lower() == "digest":
                val_end = _consume_digest_params(text, val_start, vq)
                raw_val = text[val_start:val_end]
                if not raw_val or _REDACTED_TOKEN_RE.fullmatch(raw_val):
                    continue
                out.append(text[cursor:val_start])
                out.append("[REDACTED]")
                cursor = val_end
                continue
            if vq:
                val_end = text.find(vq, val_start)
                if val_end < 0:
                    val_end = n
                raw_val = text[val_start:val_end]
            else:
                val_end = val_start
                while val_end < n:
                    if text[val_end] == "[":
                        rm = _REDACTED_SPAN_RE.match(text, val_end)
                        if rm is not None:
                            val_end = rm.end()
                            continue
                    if text[val_end] in " \t\"',;)]}>|":
                        break
                    val_end += 1
                raw_val = text[val_start:val_end]
            if not raw_val or _REDACTED_TOKEN_RE.fullmatch(raw_val):
                continue
            out.append(text[cursor:val_start])
            out.append("[REDACTED]")
            cursor = val_end
        if cursor > 0:
            out.append(text[cursor:])
            text = "".join(out)

    if "cookie" in text.lower():
        out = []
        cursor = 0
        for m in _COOKIE_HEADER_RE.finditer(text):
            if m.start() < cursor:
                continue
            is_set_cookie = m.group("hdr").lower() == "set-cookie"
            vq = ""
            val_start = m.end()
            if val_start < len(text) and text[val_start] in ('"', "'"):
                vq = text[val_start]
                val_start += 1
            redacted, next_pos = _consume_cookie_header(text, val_start, vq, is_set_cookie=is_set_cookie)
            if redacted != text[val_start:next_pos]:
                out.append(text[cursor:val_start])
                out.append(redacted)
                cursor = next_pos
        if cursor > 0:
            out.append(text[cursor:])
            text = "".join(out)

    if "bearer" in text.lower():

        def _bearer_repl(m: re.Match[str]) -> str:
            val = m.group("val")
            if _REDACTED_TOKEN_RE.fullmatch(val) or val.lower() in _BEARER_PROSE_WORDS:
                return m.group(0)
            return f"{m.group('kw')} [REDACTED]"

        text = _BARE_BEARER_RE.sub(_bearer_repl, text)

    if "-" in text:

        def _cli_repl(m: re.Match[str]) -> str:
            flag = m.group("flag")
            val = m.group("val")
            inner = val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'") else val
            if not inner or _REDACTED_TOKEN_RE.fullmatch(inner):
                return m.group(0)
            if flag.lower() in ("-u", "--user") and ":" not in inner:
                return m.group(0)
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                return f"{flag}{m.group('sep')}{val[0]}[REDACTED]{val[0]}"
            return f"{flag}{m.group('sep')}[REDACTED]"

        text = _CLI_FLAG_RE.sub(_cli_repl, text)

    return text


def _is_sensitive_key(raw_key: str) -> bool:
    key = raw_key.lower()
    if "_" not in key and "-" not in key and "." not in key and "%" not in key:
        return key in _SENSITIVE_SEGMENTS_1
    if "%" in key:
        key = key.replace("%5f", "_")
    parts = [p for p in _KEY_SPLIT_RE.split(key) if p]
    if not parts:
        return False
    compact = "".join(parts)
    if compact in _SENSITIVE_SEGMENTS_1:
        return True
    last1 = parts[-1]
    if last1 in _SENSITIVE_SEGMENTS_1:
        return True
    if len(parts) >= 2 and "".join(parts[-2:]) in _SENSITIVE_SEGMENTS_2:
        return True
    if len(parts) >= 3 and "".join(parts[-3:]) in _SENSITIVE_SEGMENTS_3:
        return True
    return False


def _redact_kv_entries(text: str) -> str:
    if (
        "=" not in text
        and ":" not in text
        and "\uff1a" not in text
        and "\uff1d" not in text
        and "%3" not in text.lower()
    ):
        return text
    if _KV_HINT_RE.search(text) is None:
        return text

    out: list[str] = []
    pos = 0
    last_end = 0
    changed = False
    for m in _KV_ENTRY_RE.finditer(text):
        if m.start() < pos:
            continue
        raw_key = m.group(2)
        if not _is_sensitive_key(raw_key):
            continue
        sep = m.group(3)
        val_pos = m.end()
        vm = _KV_VALUE_RE.match(text, val_pos)
        if vm is None:
            continue
        val = vm.group(1)
        norm_compact = _KEY_SPLIT_RE.sub("", raw_key.lower())
        if sep in (":", "\uff1a"):
            if norm_compact in ("cookie", "setcookie"):
                pos = val_pos
                continue
            if norm_compact in ("authorization", "proxyauthorization"):
                tail = text[vm.end() :].lstrip(" \t")
                low_val = val.strip("\"'").lower()
                if low_val == "aws4-hmac-sha256" and "credential=" in tail.lower():
                    pos = val_pos
                    continue
                if low_val in _AUTH_SCHEME_SET and tail.startswith("[REDACTED"):
                    pos = val_pos
                    continue
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            inner = val[1:-1]
            if not inner or _REDACTED_TOKEN_RE.fullmatch(inner):
                pos = vm.end()
                continue
            replacement = f"{val[0]}[REDACTED]{val[0]}"
        elif val and val[0] in ('"', "'"):
            inner = val[1:]
            if not inner or _REDACTED_TOKEN_RE.fullmatch(inner):
                pos = vm.end()
                continue
            replacement = f"{val[0]}[REDACTED]"
        elif _REDACTED_TOKEN_RE.fullmatch(val):
            pos = vm.end()
            continue
        else:
            replacement = "[REDACTED]"
        out.append(text[last_end : vm.start("val")])
        out.append(replacement)
        last_end = vm.end()
        changed = True
        pos = vm.end()
    if not changed:
        return text
    out.append(text[last_end:])
    return "".join(out)


def sanitize_diagnostic(text: str) -> str:
    """Redact credentials, URL userinfo, ANSI/control/BiDi/line-separator chars in O(N) time."""
    cleaned = _validate_exact_str(text, "diagnostic text")
    cleaned = _strip_unsafe_chars(cleaned)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_url_userinfo(cleaned)
    cleaned = _redact_webhooks(cleaned)
    cleaned = _redact_auth_and_cookies(cleaned)
    cleaned = _TOKEN_SIGNATURE_RE.sub("[REDACTED]", cleaned)
    cleaned = _redact_kv_entries(cleaned)
    return cleaned


# --- Hardened POSIX I/O helpers ---


def _open_parent_dir(path: str) -> tuple[int, str]:
    parent = os.path.dirname(path) or "."
    leaf = os.path.basename(path)
    if not leaf or leaf in (".", ".."):
        raise ValueError("path must name a leaf entry")
    dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    return dir_fd, leaf


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(8192, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
    return b"".join(chunks)


def _read_regular_bounded(path: str, max_bytes: int, *, allow_zero_fstat_size: bool = False) -> bytes:
    dir_fd, leaf = _open_parent_dir(path)
    try:
        fd = os.open(leaf, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
    except BaseException:
        os.close(dir_fd)
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if not allow_zero_fstat_size and st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
        return _read_fd_bounded(fd, max_bytes)
    finally:
        os.close(fd)
        os.close(dir_fd)


def _write_bytes_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def _parse_env_sd_line(line: str) -> tuple[bool, str | None]:
    """Parse an `export STAYTURGID_SD=...` line; return (matched, validated_value)."""
    stripped = line.strip()
    if not stripped.startswith("export STAYTURGID_SD="):
        return False, None
    raw_val = stripped.split("=", 1)[1].strip()
    if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
        val = raw_val[1:-1]
    elif '"' in raw_val or "'" in raw_val:
        return True, None
    else:
        val = raw_val
    if any(ch in _SHELL_META_CHARS for ch in val):
        return True, None
    try:
        return True, _validate_abs_path(val, "STAYTURGID_SD")
    except (TypeError, ValueError):
        return True, None


def _read_env_sd(env_file: str) -> str | None:
    try:
        _validate_abs_path(env_file, "env_file")
        raw = _read_regular_bounded(env_file, _MAX_ENV_FILE_BYTES)
    except (OSError, TypeError, ValueError):
        return None
    if b"\x00" in raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    selected: str | None = None
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        matched, value = _parse_env_sd_line(line)
        if matched:
            if value is None:
                return None
            selected = value
    return selected


def _read_proc_cmdline(pid: int) -> str | None:
    proc_dir = f"/proc/{pid}"
    try:
        dir_fd = os.open(proc_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError:
        return None
    try:
        fd = os.open("cmdline", os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
    except OSError:
        os.close(dir_fd)
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        raw = _read_fd_bounded(fd, _MAX_CMDLINE_BYTES)
        return raw.decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
        os.close(dir_fd)


def ts() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _ensure_dir(path: str) -> None:
    try:
        valid = _validate_path(path, "dir_path")
        try:
            st = os.lstat(valid)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return
            return
        except FileNotFoundError:
            pass
        os.makedirs(valid, mode=0o700, exist_ok=True)
    except (OSError, TypeError, ValueError):
        pass


def _log(stg: str, name: str, msg: str) -> None:
    try:
        valid_stg = _validate_path(stg, "stg")
        valid_name = _validate_safe_name(name, "bridge name", _SAFE_NAME_RE)
        clean_msg = sanitize_diagnostic(msg)
        if len(clean_msg) > _MAX_LOG_MSG_CHARS:
            clean_msg = clean_msg[:_MAX_LOG_MSG_CHARS]
        logs_dir = os.path.join(valid_stg, "logs")
        _ensure_dir(logs_dir)
        dir_fd = os.open(logs_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except (OSError, TypeError, ValueError):
        return
    try:
        fd = os.open(
            f"{valid_name}-bridge.log",
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK,
            0o600,
            dir_fd=dir_fd,
        )
    except OSError:
        os.close(dir_fd)
        return
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        line = f"{ts()} [{valid_name}-bridge] {clean_msg}\n".encode("utf-8", errors="replace")
        _write_bytes_all(fd, line)
    except OSError:
        pass
    finally:
        os.close(fd)
        os.close(dir_fd)


def _pidfile_alive(pidfile_path: str) -> bool:
    try:
        valid = _validate_path(pidfile_path, "pidfile_path")
        raw_bytes = _read_regular_bounded(valid, _MAX_PIDFILE_BYTES)
        if b"\x00" in raw_bytes:
            return False
        pid = _validate_ascii_pid(raw_bytes.decode("utf-8"))
        if pid is None:
            return False
        raw = _read_proc_cmdline(pid)
        if raw is None:
            return False
        return "bridges" in raw or "stayturgid_bridges" in raw
    except (OSError, TypeError, ValueError):
        return False


def _write_pidfile(stg: str, pidfile_name: str) -> None:
    valid_stg = _validate_path(stg, "stg")
    valid_name = _validate_safe_name(pidfile_name, "pidfile_name", _SAFE_FILENAME_RE)
    run_dir = os.path.join(valid_stg, "run")
    _ensure_dir(run_dir)
    dir_fd = os.open(run_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    tmp_name = f".{valid_name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    created = False
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        created = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "temp pidfile is not a regular file")
            _write_bytes_all(fd, str(os.getpid()).encode("ascii"))
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)
        os.replace(tmp_name, valid_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created = False
    finally:
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _is_file(p: str) -> bool:
    try:
        valid = _validate_path(p, "path")
        dir_fd, leaf = _open_parent_dir(valid)
    except (OSError, TypeError, ValueError):
        return False
    try:
        st = os.lstat(leaf, dir_fd=dir_fd)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False
    finally:
        os.close(dir_fd)


def _rm(path: str) -> None:
    try:
        valid = _validate_path(path, "path")
        dir_fd, leaf = _open_parent_dir(valid)
    except (OSError, TypeError, ValueError):
        return
    try:
        st = os.lstat(leaf, dir_fd=dir_fd)
        if not stat.S_ISREG(st.st_mode):
            return
        os.unlink(leaf, dir_fd=dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _consume_trigger(path: str) -> bool:
    try:
        valid = _validate_path(path, "trigger_path")
        dir_fd, leaf = _open_parent_dir(valid)
    except (OSError, TypeError, ValueError):
        return False
    try:
        st = os.lstat(leaf, dir_fd=dir_fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        os.unlink(leaf, dir_fd=dir_fd)
        return True
    except OSError:
        return False
    finally:
        os.close(dir_fd)


def _is_executable_regular_file(path: str) -> bool:
    try:
        valid = _validate_abs_path(path, "repair_script")
        dir_fd, leaf = _open_parent_dir(valid)
    except (OSError, TypeError, ValueError):
        return False
    try:
        st = os.lstat(leaf, dir_fd=dir_fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o111) == 0:
            return False
        if os.access in os.supports_dir_fd and os.access in os.supports_follow_symlinks:
            return os.access(leaf, os.X_OK, dir_fd=dir_fd, follow_symlinks=False)
        return os.access(valid, os.X_OK)
    except OSError:
        return False
    finally:
        os.close(dir_fd)


def _is_safe_termux_ld_preload(value: str, prefix: str) -> bool:
    if _has_forbidden_unicode(value):
        return False
    entries = [entry for entry in value.split(":") if entry]
    if not entries:
        return False
    allowed_roots = (prefix.rstrip("/") + "/", "/data/data/com.termux/")
    for entry in entries:
        if not os.path.isabs(entry) or ".." in entry.split("/"):
            return False
        if not any(entry.startswith(root) for root in allowed_roots):
            return False
    return True


def _filter_path_env(value: str) -> str:
    kept: list[str] = []
    for entry in value.split(":"):
        if not entry or not os.path.isabs(entry):
            continue
        if _has_forbidden_unicode(entry) or ".." in entry.split("/"):
            continue
        kept.append(entry)
    return ":".join(kept)


def _build_child_env(home: str, prefix: str, sd: str) -> dict[str, str]:
    valid_home = _validate_abs_path(home, "HOME")
    valid_prefix = _validate_abs_path(prefix, "PREFIX")
    valid_sd = _validate_abs_path(sd, "STAYTURGID_SD")
    child_env: dict[str, str] = {}
    for key, val in os.environ.items():
        if type(key) is not str or type(val) is not str:
            continue
        if not _ENV_KEY_RE.match(key) or "\x00" in val:
            continue
        if key in _DANGEROUS_ENV_KEYS:
            continue
        if key == "LD_PRELOAD":
            if not _is_safe_termux_ld_preload(val, valid_prefix):
                continue
        elif key == "PATH":
            val = _filter_path_env(val)
        child_env[key] = val
    child_env["HOME"] = valid_home
    child_env["PREFIX"] = valid_prefix
    child_env["STAYTURGID_SD"] = valid_sd
    return child_env


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.pid > 1:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=_KILL_WAIT_SEC)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_repair_script(
    repair_script: str,
    *,
    timeout: float = _REPAIR_TIMEOUT_SEC,
    max_output_bytes: int = _MAX_REPAIR_OUTPUT_BYTES,
    max_drain_bytes: int = _MAX_REPAIR_DRAIN_BYTES,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str, bool]:
    valid_script = _validate_abs_path(repair_script, "repair_script")
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    if type(max_output_bytes) is not int or max_output_bytes < 0:
        raise ValueError("max_output_bytes must be a non-negative int")
    if type(max_drain_bytes) is not int or max_drain_bytes < max_output_bytes:
        raise ValueError("max_drain_bytes must be >= max_output_bytes")
    child_env = _build_child_env(HOME, PREFIX, SD) if env is None else env
    proc = subprocess.Popen(
        [valid_script],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=child_env,
        close_fds=True,
        shell=False,
        start_new_session=True,
    )
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _kill_process_group(proc)
        raise RuntimeError("repair script pipes unavailable")

    stdout_fd = stdout_pipe.fileno()
    stderr_fd = stderr_pipe.fileno()
    buffers: dict[int, bytearray] = {
        stdout_fd: bytearray(),
        stderr_fd: bytearray(),
    }
    pipes = {
        stdout_fd: stdout_pipe,
        stderr_fd: stderr_pipe,
    }
    sel = selectors.DefaultSelector()
    drained = 0
    truncated = False
    timed_out = False
    overflow = False
    deadline = time.monotonic() + float(timeout)
    try:
        for fd in pipes:
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            for key, _ in events:
                fd = key.fd
                try:
                    chunk = os.read(fd, 8192)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    sel.unregister(fd)
                    pipes[fd].close()
                    continue
                if not chunk:
                    sel.unregister(fd)
                    pipes[fd].close()
                    continue
                drained += len(chunk)
                buf = buffers[fd]
                room = max_output_bytes - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > room:
                    truncated = True
                if drained > max_drain_bytes:
                    overflow = True
                    break
            if overflow:
                break
    finally:
        for reg_key in list(sel.get_map().values()):
            try:
                sel.unregister(reg_key.fd)
            except (KeyError, OSError):
                pass
        sel.close()
        for pipe in pipes.values():
            if not pipe.closed:
                pipe.close()

    if timed_out:
        _kill_process_group(proc)
        raise subprocess.TimeoutExpired([valid_script], timeout)
    if overflow:
        _kill_process_group(proc)
        raise RuntimeError(f"repair script output exceeded {max_drain_bytes} bytes")

    remaining = max(0.0, deadline - time.monotonic())
    try:
        rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        raise

    stdout_text = buffers[stdout_fd].decode("utf-8", errors="replace")
    stderr_text = buffers[stderr_fd].decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text, truncated


def _run_repair_step(stg: str, sd: str, name: str = "repair") -> bool:
    valid_stg = _validate_path(stg, "stg")
    valid_sd = _validate_path(sd, "sd")
    trigger1 = os.path.join(valid_sd, "run", "repair_now")
    trigger2 = os.path.join(_DEFAULT_SD, "run", "repair_now")
    triggers = (trigger1,) if trigger1 == trigger2 else (trigger1, trigger2)

    seen = False
    for trig in triggers:
        if _consume_trigger(trig):
            seen = True
    if not seen:
        return False

    _log(valid_stg, name, "trigger seen")
    repair_script = os.path.join(valid_stg, "bin", "stayturgid_repair.py")
    if _is_executable_regular_file(repair_script):
        try:
            rc, _out, _err, _trunc = _run_repair_script(
                repair_script,
                timeout=_REPAIR_TIMEOUT_SEC,
                env=_build_child_env(HOME, PREFIX, valid_sd),
            )
            if rc == 0:
                _log(valid_stg, name, "repair complete")
            else:
                _log(valid_stg, name, f"repair complete (rc={rc})")
        except Exception as exc:
            _log(valid_stg, name, f"repair error: {sanitize_diagnostic(str(exc))}")
    else:
        _log(valid_stg, name, f"missing {repair_script}")
    return True


PREFIX = _resolve_env_dir("PREFIX", _DEFAULT_PREFIX)
HOME = _resolve_env_dir("HOME", _DEFAULT_HOME)

STG = os.path.join(HOME, ".stayturgid")
_ENV_FILE = os.path.join(STG, "env")
_env_sd = _read_env_sd(_ENV_FILE)
if _env_sd is not None:
    os.environ["STAYTURGID_SD"] = _env_sd

SD = _resolve_env_dir("STAYTURGID_SD", _DEFAULT_SD)

POLL_SEC = 2


def run_repair_mode() -> None:
    name = "repair"
    _write_pidfile(STG, "bridge.pid")

    while True:
        _run_repair_step(STG, SD, name)
        time.sleep(POLL_SEC)


def main() -> int:
    parser = argparse.ArgumentParser(description="Stayturgid bridge daemon")
    parser.add_argument(
        "--mode",
        required=True,
        choices=["repair"],
        help="Bridge mode: repair (stayturgid_repair.py)",
    )
    _ = parser.parse_args()

    _validate_abs_path(HOME, "HOME")
    _validate_abs_path(PREFIX, "PREFIX")
    _validate_abs_path(STG, "STG")
    _validate_abs_path(SD, "SD")

    for pidfile_name in ("bridges.pid", "bridge.pid"):
        pidfile = os.path.join(STG, "run", pidfile_name)
        if _pidfile_alive(pidfile):
            return 0

    run_repair_mode()

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
    except (OSError, TypeError, ValueError) as exc:
        sys.stderr.write(f"stayturgid_bridges error: {sanitize_diagnostic(str(exc))}\n")
        sys.exit(1)
