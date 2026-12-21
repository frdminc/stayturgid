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
_FSYNC_IGNORED_ERRNOS = frozenset(
    err
    for err in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if err is not None
)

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
_REDACTED_SPAN_RE = re.compile(r"(?i)\[REDACTED(?::[A-Z0-9_]+)?\]")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")

_URL_SCHEME_RE = re.compile(
    r"(?i)(?:(?:(?<![A-Za-z0-9+.-])|(?<=%(?:3[fFbB]|2[36]|3[dD]))|(?<=%25(?:3[fFbB]|2[36]|3[dD])))"
    r"[a-z][a-z0-9+.-]{0,31}(?::(?://+|\\\\+)|%3a%2f%2f(?:%2f)?|%253a%252f%252f(?:%252f)?)"
    r"|(?<![A-Za-z0-9:/._-])//)"
)
_URL_HARD_STOP_CHARS = frozenset(' \t?#"<>(),&}|]')
_URL_ENCODED_STOP_NO_SLASH_RE = re.compile(r"(?i)%(?:25)?(?:3f|23|26)")
_URL_ENCODED_SLASH_RE = re.compile(r"(?i)%(?:25)?2f")
_AT_MARKER_RE = re.compile(r"(?i)@|%40|%2540")
_AT_SLASH_STOP_CHARS = frozenset(" \t?#\"'<>(),&}{}|;=\\")
_NON_CRED_AT_PREFIXES = frozenset({"mailto", "sip", "sips", "xmpp", "tel"})
_SMUGGLE_DELIM_CHARS = frozenset(" \t\r\n&;,#)}\\>|\"'[]")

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
_PARAM_AUTH_SCHEMES = frozenset({"digest", "hawk", "oauth", "mac"})
_HAWK_PARAM_RE = re.compile(r"(?i)(?:^|[\s,])(?:id|mac|nonce|ts)=")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=%(?:3[fFbB]|2[36]))|(?<=%25(?:3[fFbB]|2[36])))"
    r"(?P<kq>(?:\\[\"']|[\"'])?)(?P<hdr>Proxy-Authorization|Authorization)(?P=kq)"
    r"[ \t]*[:\uff1a][ \t]*"
    r"(?P<vq>(?:\\[\"']|[\"'])?)"
    r"(?:(?P<scheme>Bearer|Basic|Token|Digest|ApiKey|API-Key|OAuth|Bot|Hawk|Negotiate|NTLM|SSWS|MAC)[ \t]+"
    r"|(?=\[+REDACTED(?::[A-Z0-9_]+)?\]+))"
)
_BARE_AUTH_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<kw>[Bb][Ee][Aa][Rr][Ee][Rr]|[Bb][Aa][Ss][Ii][Cc])[ \t]+"
)
_BARE_BEARER_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{6,4096}")
_BARE_HAWK_RE = re.compile(r"(?<![A-Za-z0-9_-])(?P<kw>[Hh][Aa][Ww][Kk])[ \t]+(?=[A-Za-z][A-Za-z0-9_-]*=)")
_AUTH_TAIL_STOP_CHARS = frozenset(",;)]}>|\"'")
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
    r"(?:(?<![A-Za-z0-9_%-])|(?<=%(?:3[fFbB]|2[36fF]))|(?<=%25(?:3[fFbB]|2[36fF])))"
    r"(?P<kq>(?:\\[\"']|[\"'])?)"
    r"(?P<key>(?:[A-Za-z0-9_.-]|%(?:25)?5[fF]){0,127}[denytlsgh6DENYTLSGHE])(?:(?:\[\]|%(?:25)?5[bB]%(?:25)?5[dD]))?(?P=kq)"
    r"[ \t]*(?P<sep>[:=\uff1a\uff1d]|%(?:25)?3[dD])[ \t]*"
)
_KV_UNQUOTED_STOP_RE = re.compile(r"[\s&;,#)}\]>|\"'\[]|%(?:25)?(?:2[36]|3[bB])")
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
    if "\x1b" in text or (not text.isascii() and any(0x90 <= ord(ch) <= 0x9F for ch in text)):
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


def _match_redacted_bracket_run(text: str, pos: int) -> tuple[int, bool]:
    """If text[pos:] begins with [+REDACTED...]+, return (end, had_extra_brackets); else (pos, False)."""
    n = len(text)
    i = pos
    while i < n and text[i] == "[":
        i += 1
    open_count = i - pos
    if open_count == 0:
        return pos, False
    rm = _REDACTED_SPAN_RE.match(text, i - 1)
    if rm is None:
        return pos, False
    end = rm.end()
    extra_open = open_count - 1
    close_extra = 0
    while end + close_extra < n and text[end + close_extra] == "]":
        close_extra += 1
    if extra_open > 0:
        if close_extra > 0:
            after_closes = end + close_extra
            if after_closes < n and (
                text[after_closes] not in _SMUGGLE_DELIM_CHARS
                or (text[after_closes] == "[" and _REDACTED_SPAN_RE.match(text, after_closes) is not None)
            ):
                return after_closes, True
            return end + min(close_extra, extra_open), True
        return end, True
    if close_extra > 0:
        after_closes = end + close_extra
        if after_closes < n and (
            text[after_closes] not in _SMUGGLE_DELIM_CHARS
            or (text[after_closes] == "[" and _REDACTED_SPAN_RE.match(text, after_closes) is not None)
        ):
            return after_closes, True
    return end, False


def _is_host_port(segment: str) -> bool:
    """Return True when segment looks like hostname:port (to avoid treating /@path as slash-in-password)."""
    low = segment.lower()
    if "%3a" in low:
        sep = low.rfind("%3a")
        if sep <= 0:
            return False
        host, port = segment[:sep], segment[sep + 3 :]
    elif "%253a" in low:
        sep = low.rfind("%253a")
        if sep <= 0:
            return False
        host, port = segment[:sep], segment[sep + 5 :]
    else:
        sep = segment.rfind(":")
        if sep <= 0:
            return False
        host, port = segment[:sep], segment[sep + 1 :]
    if not host or not port or len(port) > 5 or not port.isascii() or not port.isdigit():
        return False
    port_num = int(port)
    if port_num < 1 or port_num > 65535:
        return False
    return "." in host or host.lower() == "localhost" or (host.startswith("[") and host.endswith("]"))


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


def _scan_url_authority_end(text: str, after: int, seg_limit: int, is_encoded_scheme: bool) -> int:
    """Scan a single disjoint URL segment [after, seg_limit) in O(len) time."""
    if is_encoded_scheme:
        enc_stop = _URL_ENCODED_STOP_NO_SLASH_RE.search(text, after, seg_limit)
        hard_limit = enc_stop.start() if enc_stop is not None else seg_limit
    else:
        hard_limit = seg_limit
    end = after
    hit_slash = False
    while end < hard_limit:
        ch = text[end]
        if ch == "[":
            rend, _ = _match_redacted_bracket_run(text, end)
            if rend > end:
                end = rend
                continue
            break
        if ch in _URL_HARD_STOP_CHARS:
            break
        if ch == "/":
            hit_slash = True
            break
        if is_encoded_scheme and ch == "%" and _URL_ENCODED_SLASH_RE.match(text, end) is not None:
            hit_slash = True
            break
        end += 1
    if not hit_slash:
        return end

    before_slash = text[after:end]
    low_before = before_slash.lower()
    has_at = "@" in before_slash or "%40" in low_before or "%2540" in low_before
    has_colon = ":" in before_slash or "%3a" in low_before or "%253a" in low_before
    if has_at or not has_colon or _is_host_port(before_slash):
        return end

    # Password may contain literal or encoded slashes before @host.
    end2 = end
    seen_at = False
    while end2 < hard_limit:
        ch = text[end2]
        if ch == "[":
            rend, _ = _match_redacted_bracket_run(text, end2)
            if rend > end2:
                end2 = rend
                continue
            break
        if ch in _URL_HARD_STOP_CHARS:
            break
        if ch == "/":
            if seen_at:
                break
            end2 += 1
            continue
        if ch == "@":
            seen_at = True
            end2 += 1
            continue
        if ch == "%":
            if is_encoded_scheme:
                sm = _URL_ENCODED_SLASH_RE.match(text, end2)
                if sm is not None:
                    if seen_at:
                        break
                    end2 = sm.end()
                    continue
            am = _AT_MARKER_RE.match(text, end2)
            if am is not None:
                seen_at = True
                end2 = am.end()
                continue
        end2 += 1
    return end2 if seen_at else end


def _redact_bare_at_userinfo(text: str) -> str:
    """Redact bare user:secret@/repo and smuggled [REDACTED]/query-param userinfo@host in O(N) time."""
    low = text.lower()
    if "@/" not in text and "[redacted" not in low and "=" not in text and "%40" not in low and "%2540" not in low:
        return text
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    out: list[str] = []
    cursor = 0
    prev_limit = 0
    red_at_start = -1
    red_at_end = -1
    n = len(text)
    for m in _AT_MARKER_RE.finditer(text):
        at_start = m.start()
        at_end = m.end()
        if at_start < prev_limit:
            continue
        is_at_slash = (
            (at_end < n and text[at_end] == "/")
            or text[at_end : at_end + 3].lower() == "%2f"
            or text[at_end : at_end + 5].lower() == "%252f"
        )
        start = at_start
        while start > prev_limit:
            ch = text[start - 1]
            if ch == "]":
                search_lo = max(prev_limit, start - 38)
                lbr = text.rfind("[", search_lo, start)
                if lbr >= prev_limit and _REDACTED_SPAN_RE.fullmatch(text[lbr:start]) is not None:
                    start = lbr
                    continue
                if start >= 2 and text[start - 2 : start] == "]]":
                    lbr2 = text.rfind("[", search_lo, start - 1)
                    if (
                        lbr2 >= prev_limit
                        and _REDACTED_SPAN_RE.fullmatch(text[lbr2 : start - 1]) is not None
                        and lbr2 > prev_limit
                        and text[lbr2 - 1] == "["
                    ):
                        start = lbr2 - 1
                        continue
                break
            if ch in _AT_SLASH_STOP_CHARS or ch in "[]/":
                break
            start -= 1
        prev_limit = at_end
        if start == red_at_end and start < at_start and red_at_start >= cursor:
            start = red_at_start
        red_at_start = -1
        red_at_end = -1
        if start >= at_start:
            continue
        candidate = text[start:at_start]
        if candidate.startswith("[") and _REDACTED_TOKEN_RE.fullmatch(candidate):
            red_at_start = start
            red_at_end = at_end
            continue
        low_cand = candidate.lower()
        has_colon = ":" in candidate or "%3a" in low_cand or "%253a" in low_cand
        has_redacted = "[redacted" in low_cand
        after_eq = (
            (start > 0 and text[start - 1] == "=")
            or (start >= 3 and text[start - 3 : start].lower() == "%3d")
            or (start >= 5 and text[start - 5 : start].lower() == "%253d")
        )
        should_redact = False
        if is_at_slash and has_colon:
            should_redact = True
        elif has_redacted and (has_colon or low_cand.startswith("[redacted")):
            should_redact = True
        elif after_eq and has_colon:
            prefix = low_cand.split(":", 1)[0].split("%3a", 1)[0].split("%253a", 1)[0]
            if prefix not in _NON_CRED_AT_PREFIXES:
                should_redact = True
        if not should_redact:
            continue
        out.append(text[cursor:start])
        out.append("[REDACTED]")
        cursor = at_start
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_url_userinfo(text: str) -> str:
    lower = text.lower()
    needs_bare = (
        "@/" in text
        or "[redacted" in lower
        or "=" in text
        or "%40" in lower
        or "%2540" in lower
    )
    if "//" in text or "\\\\" in text or "%2f%2f" in lower or "%252f%252f" in lower:
        matches = list(_URL_SCHEME_RE.finditer(text))
        if matches:
            out: list[str] = []
            cursor = 0
            n = len(text)
            for idx, match in enumerate(matches):
                start = match.start()
                if start < cursor:
                    continue
                scheme = match.group(0)
                after = match.end()
                seg_limit = matches[idx + 1].start() if idx + 1 < len(matches) else n
                is_proto_rel = scheme == "//"
                is_encoded_scheme = "%" in scheme
                end = _scan_url_authority_end(text, after, seg_limit, is_encoded_scheme)
                authority = text[after:end]
                at_idx, at_len = _find_last_at_marker(authority)
                if at_idx < 0:
                    continue
                userinfo = authority[:at_idx]
                low_user = userinfo.lower()
                if (
                    is_proto_rel
                    and ":" not in userinfo
                    and "%3a" not in low_user
                    and "%253a" not in low_user
                    and not low_user.startswith("[redacted")
                    and not low_user.startswith("[[redacted")
                ):
                    continue
                if userinfo.startswith("[") and _REDACTED_TOKEN_RE.fullmatch(userinfo):
                    continue
                out.append(text[cursor:after])
                out.append("[REDACTED]")
                out.append(authority[at_idx : at_idx + at_len])
                cursor = after + at_idx + at_len
            if cursor > 0:
                out.append(text[cursor:])
                text = "".join(out)
    if not needs_bare:
        return text
    return _redact_bare_at_userinfo(text)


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
    """Advance past Digest/Hawk/OAuth/MAC auth key=value params in O(N) time."""
    n = len(text)
    i = pos
    while i < n:
        ch = text[i]
        if vq:
            if vq == '\\"' and ch == "\\":
                if text[i : i + 4] == '\\\\\\"':
                    i += 4
                    continue
                if text[i : i + 2] == '\\"':
                    break
                i += 2 if i + 1 < n else 1
                continue
            if text.startswith(vq, i):
                break
        if ch == "[":
            rend, _ = _match_redacted_bracket_run(text, i)
            if rend > i:
                i = rend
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


def _consume_smuggled_auth_tail(text: str, pos: int) -> int:
    """Consume space-separated smuggled tokens after an auth [REDACTED] marker in O(N) time."""
    n = len(text)
    i = pos
    while i < n:
        j = i
        while j < n and text[j] in " \t":
            j += 1
        if j == i or j >= n:
            break
        if text[j] in _AUTH_TAIL_STOP_CHARS:
            break
        if text[j] == "\\" and text[j : j + 2] in ('\\"', "\\'"):
            break
        if text[j] == "[":
            rend, _ = _match_redacted_bracket_run(text, j)
            if rend > j:
                k = rend
                while k < n and text[k] not in " \t" and text[k] not in _AUTH_TAIL_STOP_CHARS:
                    k += 1
                i = k
                continue
            break
        k = j
        while k < n and text[k] not in " \t" and text[k] not in _AUTH_TAIL_STOP_CHARS:
            if text[k] == "\\" and text[k : k + 2] in ('\\"', "\\'"):
                break
            if text[k] == "[":
                rend, _ = _match_redacted_bracket_run(text, k)
                if rend > k:
                    k = rend
                    continue
                break
            k += 1
        if k == j:
            break
        tok = text[j:k]
        if tok.endswith(":"):
            break
        eq = tok.find("=")
        if eq > 0 and any(ch != "=" for ch in tok[eq + 1 :]):
            break
        if tok.lower() in _BEARER_PROSE_WORDS:
            break
        i = k
    return i


def _scan_unquoted_auth_val(text: str, val_start: int) -> tuple[int, bool]:
    """Scan an unquoted auth value, handling [[REDACTED]] and smuggled tails linearly."""
    n = len(text)
    end = val_start
    had_extra = False
    while end < n:
        ch = text[end]
        if ch == "[":
            rend, extra = _match_redacted_bracket_run(text, end)
            if rend > end:
                end = rend
                had_extra = had_extra or extra
                continue
            break
        if ch == "\\" and text[end : end + 2] in ('\\"', "\\'"):
            break
        if ch in " \t\"',;)]}>|":
            break
        end += 1
    if end == val_start:
        return end, False
    raw = text[val_start:end]
    if "[" in raw and "[redacted" in raw.lower():
        br_end = end
        while br_end < n and text[br_end] == "]":
            br_end += 1
        if br_end > end:
            tail_end = _consume_smuggled_auth_tail(text, br_end)
            if tail_end > br_end:
                return tail_end, True
        if end < n and text[end] in " \t":
            tail_end = _consume_smuggled_auth_tail(text, end)
            if tail_end > end:
                return tail_end, True
    return end, had_extra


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
        last_end = 0
        changed = False
        n = len(text)
        for m in _AUTH_HEADER_RE.finditer(text):
            if m.start() < cursor:
                continue
            scheme = m.group("scheme")
            vq = m.group("vq")
            val_start = m.end()
            vq_start = val_start - len(vq)
            if not vq and val_start < n:
                if text.startswith(('\\"', "\\'"), val_start):
                    vq = text[val_start : val_start + 2]
                    vq_start = val_start
                    val_start += 2
                elif text[val_start] in ('"', "'"):
                    vq = text[val_start]
                    vq_start = val_start
                    val_start += 1
            if scheme is not None and scheme.lower() in _PARAM_AUTH_SCHEMES:
                val_end = _consume_digest_params(text, val_start, vq)
                raw_val = text[val_start:val_end]
                if not vq and val_end > val_start and "[redacted" in raw_val.lower():
                    tail_end = _consume_smuggled_auth_tail(text, val_end)
                    if tail_end > val_end:
                        val_end = tail_end
                        raw_val = text[val_start:val_end]
                if not raw_val or _REDACTED_TOKEN_RE.fullmatch(raw_val):
                    cursor = val_end
                    continue
                out.append(text[last_end:val_start])
                out.append("[REDACTED]")
                last_end = val_end
                cursor = val_end
                changed = True
                continue
            if vq:
                val_end = text.find(vq, val_start)
                if val_end < 0:
                    val_end = n
                    close_end = n
                else:
                    close_end = val_end + len(vq)
                raw_val = text[val_start:val_end]
                if close_end < n:
                    glued_end = close_end
                    if text[glued_end] not in " \t" and text[glued_end] not in _AUTH_TAIL_STOP_CHARS:
                        while (
                            glued_end < n
                            and text[glued_end] not in " \t"
                            and text[glued_end] not in _AUTH_TAIL_STOP_CHARS
                        ):
                            glued_end += 1
                    tail_end = _consume_smuggled_auth_tail(text, glued_end)
                    if tail_end > close_end:
                        out.append(text[last_end:vq_start])
                        out.append("[REDACTED]")
                        last_end = tail_end
                        cursor = tail_end
                        changed = True
                        continue
                if not raw_val or _REDACTED_TOKEN_RE.fullmatch(raw_val):
                    cursor = close_end
                    continue
                out.append(text[last_end:val_start])
                out.append("[REDACTED]")
                last_end = val_end
                cursor = val_end
                changed = True
                continue
            val_end, had_extra = _scan_unquoted_auth_val(text, val_start)
            raw_val = text[val_start:val_end]
            if not raw_val or (not had_extra and _REDACTED_TOKEN_RE.fullmatch(raw_val)):
                cursor = val_end
                continue
            out.append(text[last_end:val_start])
            out.append("[REDACTED]")
            last_end = val_end
            cursor = val_end
            changed = True
        if changed:
            out.append(text[last_end:])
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

    if "hawk" in text.lower():
        out = []
        cursor = 0
        for m in _BARE_HAWK_RE.finditer(text):
            if m.start() < cursor:
                continue
            val_start = m.end()
            val_end = _consume_digest_params(text, val_start, "")
            raw_val = text[val_start:val_end]
            if not raw_val or _REDACTED_TOKEN_RE.fullmatch(raw_val):
                continue
            if _HAWK_PARAM_RE.search(raw_val) is None:
                continue
            out.append(text[cursor:val_start])
            out.append("[REDACTED]")
            cursor = val_end
        if cursor > 0:
            out.append(text[cursor:])
            text = "".join(out)

    low_after = text.lower()
    if "bearer" in low_after or "basic" in low_after:
        out = []
        cursor = 0
        last_end = 0
        changed = False
        n = len(text)
        for m in _BARE_AUTH_SCHEME_RE.finditer(text):
            if m.start() < cursor:
                continue
            kw = m.group("kw")
            val_start = m.end()
            if val_start >= n:
                continue
            if text[val_start] == "[":
                val_end, had_extra = _scan_unquoted_auth_val(text, val_start)
                if val_end <= val_start:
                    continue
                raw_val = text[val_start:val_end]
                if not had_extra and _REDACTED_TOKEN_RE.fullmatch(raw_val):
                    cursor = val_end
                    continue
                out.append(text[last_end:val_start])
                out.append("[REDACTED]")
                last_end = val_end
                cursor = val_end
                changed = True
                continue
            if kw.lower() == "bearer":
                tm = _BARE_BEARER_TOKEN_RE.match(text, val_start)
                if tm is None:
                    continue
                val = tm.group(0)
                if val.lower() in _BEARER_PROSE_WORDS:
                    continue
                out.append(text[last_end:val_start])
                out.append("[REDACTED]")
                last_end = tm.end()
                cursor = tm.end()
                changed = True
        if changed:
            out.append(text[last_end:])
            text = "".join(out)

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
        return key == "key" or key in _SENSITIVE_SEGMENTS_1
    if "%" in key:
        key = key.replace("%255f", "_").replace("%5f", "_")
    parts = [p for p in _KEY_SPLIT_RE.split(key) if p]
    if not parts:
        return False
    compact = "".join(parts)
    if compact == "key" or compact in _SENSITIVE_SEGMENTS_1:
        return True
    last1 = parts[-1]
    if last1 in _SENSITIVE_SEGMENTS_1:
        return True
    if len(parts) >= 2 and "".join(parts[-2:]) in _SENSITIVE_SEGMENTS_2:
        return True
    if len(parts) >= 3 and "".join(parts[-3:]) in _SENSITIVE_SEGMENTS_3:
        return True
    return False


def _scan_kv_value(text: str, pos: int) -> tuple[int, str, str, bool] | None:
    """Scan a KV value linearly, returning (end, val, quote_delim, had_extra_brackets) or None."""
    n = len(text)
    if pos >= n:
        return None
    if text.startswith(('\\"', "\\'"), pos):
        q = text[pos : pos + 2]
        i = pos + 2
        limit = min(n, i + 8192)
        while i < limit:
            if text[i] == "\\":
                if text[i : i + 2] == q:
                    return i + 2, text[pos : i + 2], q, False
                i += 2 if i + 1 < n else 1
                continue
            i += 1
        return i, text[pos:i], q, False
    if text[pos] in ('"', "'"):
        q = text[pos]
        i = pos + 1
        limit = min(n, i + 8192)
        while i < limit:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == q:
                return i + 1, text[pos : i + 1], q, False
            i += 1
        return i, text[pos:i], q, False

    end = pos
    had_extra = False
    while end < n:
        stop = _KV_UNQUOTED_STOP_RE.search(text, end)
        if stop is None:
            end = n
            break
        end = stop.start()
        ch = text[end]
        if ch == "[":
            rend, extra = _match_redacted_bracket_run(text, end)
            if rend > end:
                end = rend
                had_extra = had_extra or extra
                continue
            break
        break
    if end == pos:
        return None
    return end, text[pos:end], "", had_extra


def _redact_kv_entries(text: str) -> str:
    low = text.lower()
    if (
        "=" not in text
        and ":" not in text
        and "\uff1a" not in text
        and "\uff1d" not in text
        and "%3" not in low
        and "%253" not in low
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
        raw_key = m.group("key")
        if not _is_sensitive_key(raw_key):
            continue
        sep = m.group("sep")
        val_pos = m.end()
        scanned = _scan_kv_value(text, val_pos)
        if scanned is None:
            continue
        val_end, val, qdelim, had_extra = scanned
        raw_low = raw_key.lower()
        if "%" in raw_low:
            raw_low = raw_low.replace("%255f", "_").replace("%5f", "_")
        norm_compact = _KEY_SPLIT_RE.sub("", raw_low)
        if sep in (":", "\uff1a"):
            if norm_compact in ("cookie", "setcookie"):
                pos = val_pos
                continue
            if norm_compact in ("authorization", "proxyauthorization"):
                tpos = val_end
                tn = len(text)
                while tpos < tn and text[tpos] in " \t":
                    tpos += 1
                low_val = val.strip("\\\"'").lower()
                if low_val == "aws4-hmac-sha256" and "credential=" in text[tpos : tpos + 64].lower():
                    pos = val_pos
                    continue
                if low_val in _AUTH_SCHEME_SET and text.startswith("[REDACTED", tpos):
                    pos = val_pos
                    continue
        if qdelim:
            qlen = len(qdelim)
            has_close = len(val) >= 2 * qlen and val.endswith(qdelim)
            inner = val[qlen:-qlen] if has_close else val[qlen:]
            if not inner or _REDACTED_TOKEN_RE.fullmatch(inner):
                pos = val_end
                continue
            replacement = f"{qdelim}[REDACTED]{qdelim}" if has_close else f"{qdelim}[REDACTED]"
        elif not had_extra and _REDACTED_TOKEN_RE.fullmatch(val):
            pos = val_end
            continue
        else:
            if had_extra and "[redacted" in val.lower():
                tail_end = _consume_smuggled_auth_tail(text, val_end)
                if tail_end > val_end:
                    val_end = tail_end
            replacement = "[REDACTED]"
        out.append(text[last_end:val_pos])
        out.append(replacement)
        last_end = val_end
        changed = True
        pos = val_end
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
            except OSError as exc:
                if exc.errno not in _FSYNC_IGNORED_ERRNOS:
                    raise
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
