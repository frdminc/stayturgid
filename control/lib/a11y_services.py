"""Pure helpers for reading/parsing enabled_accessibility_services.

Detection-only — no automatic writes, no merge-repair, no backup/restore.
Accessibility is a user-managed setting; all mechanisms detect and notify.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import unquote

logger = logging.getLogger(__name__)

MAX_VALUE_LENGTH = 32768
MAX_SERVICES = 256
MAX_SERVICE_LENGTH = 512
MAX_PACKAGE_LENGTH = 255
MAX_CLASS_LENGTH = 255
MAX_ALIAS_LENGTH = 128
MAX_PROFILES_BYTES = 262144
REDACTED = "[REDACTED]"

try:
    _LIB = Path(__file__).resolve().parent
except OSError:
    _LIB = Path(__file__).parent

_REPO_PROFILES = _LIB / "a11y_profiles.json"


def _resolve_on_device_profiles() -> Path | None:
    try:
        return Path.home() / ".stayturgid" / "a11y_profiles.json"
    except (RuntimeError, KeyError, OSError):
        return None


def _select_profiles_path(on_device: Path | None, repo: Path) -> Path:
    if on_device is not None:
        try:
            if on_device.is_file():
                return on_device
        except OSError:
            pass
    return repo


_ON_DEVICE_PROFILES: Path | None = _resolve_on_device_profiles()
PROFILES_PATH: Path = _select_profiles_path(_ON_DEVICE_PROFILES, _REPO_PROFILES)

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$", re.ASCII)
_CLASS_RE = re.compile(r"^\.?[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$", re.ASCII)
_UNSAFE_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e"
    r"\u2060-\u206f\ud800-\udfff\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]"
)

# Diagnostic sanitizer patterns (mutually exclusive branches / anchored prefixes for linear O(N) runtime).
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\r\n]*"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c\r\n]*"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[@-Z\\-_0-?a-z|~]"
    r"|\x1b"
)
_CTRL_INVISIBLE_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f"
    r"\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]"
)

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PPK_LINES_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([\"']?)Private-Lines\1([ \t]*:[ \t]*)(?:[\"']?)"
    r"\d+(?:(?:\\+(?:r\\+n|n|r)|\n)+[A-Za-z0-9+/=]+(?![A-Za-z0-9+/=:-]))*"
)
_PPK_MAC_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])([\"']?)Private-MAC\1([ \t]*:[ \t]*)([\"']?)[0-9a-fA-F]{8,}\3")

_WEBHOOK_RE = re.compile(
    r"(?i)"
    r"((?:https?://)?(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/)"
    r"[0-9]{1,22}/[A-Za-z0-9._%-]+(?:\?[^\s\"'<>)]*)?"
    r"|((?:https?://)?(?:[A-Za-z0-9-]+\.)?slack(?:-gov|-edge)?\.com/(?:services|triggers|workflows)/)"
    r"[A-Za-z0-9_-]{1,32}/[A-Za-z0-9_-]{1,32}/[A-Za-z0-9_-]{4,}(?:\?[^\s\"'<>)]*)?"
    r"|((?:https?://)?[A-Za-z0-9.-]*(?:webhook\.office\.com|logic\.azure\.com)/)[^\s\"'<>)]+"
)

_HOST_LIKE_RE = re.compile(
    r"^(?:localhost(?::\d{1,5})?(?:/|$)|\[[0-9A-Fa-f:]+\](?::\d{1,5})?(?:/|$)"
    r"|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+(?::\d{1,5})?(?:/|$)"
    r"|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?:\d{1,5}(?:/|$))",
    re.ASCII,
)

_PROSE_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "auth",
        "authentication",
        "authorization",
        "be",
        "been",
        "but",
        "by",
        "can",
        "check",
        "closed",
        "could",
        "credential",
        "credentials",
        "denied",
        "did",
        "disabled",
        "do",
        "does",
        "down",
        "empty",
        "enabled",
        "env",
        "error",
        "expected",
        "expired",
        "failed",
        "field",
        "file",
        "flow",
        "for",
        "format",
        "found",
        "from",
        "had",
        "has",
        "have",
        "header",
        "headers",
        "if",
        "in",
        "invalid",
        "is",
        "it",
        "key",
        "may",
        "might",
        "missing",
        "mode",
        "must",
        "no",
        "none",
        "not",
        "of",
        "ok",
        "on",
        "only",
        "option",
        "or",
        "param",
        "parameter",
        "prefix",
        "present",
        "provided",
        "received",
        "refused",
        "rejected",
        "required",
        "reset",
        "responded",
        "returned",
        "rotated",
        "scheme",
        "secret",
        "should",
        "string",
        "succeeded",
        "the",
        "timed",
        "timeout",
        "to",
        "token",
        "tokens",
        "type",
        "unknown",
        "unreachable",
        "unset",
        "up",
        "value",
        "var",
        "was",
        "were",
        "will",
        "with",
        "would",
    }
)

_NON_SECRET_SENTINELS = frozenset(
    {
        "",
        "none",
        "null",
        "nil",
        "true",
        "false",
        "empty",
        "unset",
        "missing",
        "absent",
        "expired",
        "invalid",
        "required",
        "ok",
        "enabled",
        "disabled",
        "redacted",
        "[redacted]",
        "<redacted>",
        "***",
        "...",
        "yes",
        "no",
        "n/a",
        "na",
        "unknown",
        "error",
        "denied",
    }
)

_SECRET_HEADER_KEYS = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "www_authenticate",
        "proxy_authenticate",
        "x_ovh_consumer",
        "x_ovh_application",
        "x_ovh_signature",
        "ovh_consumer",
        "ovh_application",
        "ovh_signature",
        "x_api_key",
        "x_auth_token",
        "x_access_token",
        "x_secret",
        "x_token",
        "x_gitlab_token",
        "x_github_token",
        "x_slack_signature",
        "x_hub_signature",
        "x_hub_signature_256",
        "x_amz_security_token",
        "x_goog_api_key",
        "x_csrf_token",
        "x_xsrf_token",
        "private_token",
        "job_token",
    }
)

_SECRET_KEY_SUFFIXES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "api_secret",
        "app_secret",
        "application_secret",
        "webhook_secret",
        "signing_secret",
        "hmac_secret",
        "jwt_secret",
        "session_secret",
        "encryption_secret",
        "master_secret",
        "secret_key",
        "secret_access_key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "api_token",
        "session_token",
        "csrf_token",
        "xsrf_token",
        "bot_token",
        "private_token",
        "job_token",
        "deploy_token",
        "personal_access_token",
        "service_token",
        "oauth_token",
        "security_token",
        "sas_token",
        "github_token",
        "gitlab_token",
        "slack_token",
        "discord_token",
        "hf_token",
        "npm_token",
        "pypi_token",
        "vault_token",
        "api_key",
        "apikey",
        "private_key",
        "signing_key",
        "encryption_key",
        "master_key",
        "access_key",
        "consumer_key",
        "application_key",
        "app_key",
        "auth_key",
        "webhook_key",
        "ssh_private_key",
        "ovh_consumer_key",
        "ovh_application_key",
        "ovh_application_secret",
        "ovh_app_key",
        "ovh_app_secret",
        "ovh_secret_key",
        "ovh_api_key",
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "www_authenticate",
        "proxy_authenticate",
        "credentials",
        "credential",
        "webhook_url",
        "session_id",
        "sessionid",
        "consumerkey",
        "applicationkey",
        "applicationsecret",
        "appkey",
        "appsecret",
        "secretkey",
        "privatekey",
        "accesskey",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "authtoken",
        "bearertoken",
        "apitoken",
        "clientsecret",
        "webhookurl",
        "private_mac",
        "pass",
        "db_pass",
        "smtp_pass",
        "auth_pass",
        "bind_pass",
        "ssh_pass",
        "sudo_pass",
        "redis_pass",
        "pg_pass",
        "mysql_pass",
        "proxy_pass",
        "app_pass",
        "api_pass",
        "user_pass",
        "admin_pass",
        "root_pass",
        "key_pass",
        "store_pass",
        "trust_pass",
        "mail_pass",
        "ftp_pass",
    }
)

_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"([\"']?)([A-Za-z_][A-Za-z0-9_.-]{0,80})\1"
    r"([ \t]*(?:=|:(?!//)|%253[dDaA]|%3[dDaA])[ \t]*)"
)
_NEXT_KV_OR_FLAG_RE = re.compile(r"^(?:--?[A-Za-z]|[A-Za-z_][A-Za-z0-9_-]{0,40}[=:])")
_QUOTED_D_RE = re.compile(r'"(?:\\.|[^"\\\n])*"?')
_QUOTED_S_RE = re.compile(r"'(?:\\.|[^'\\\n])*'?")
_UNQUOTED_VAL_RE = re.compile(r"[^\s\"'`<>;&|,}\]]+")
_SMUG_TAIL_RE = re.compile(r"^[ \t]+([^\s\"'`<>;&|,}\]]+)")
_SMUG_ATTACH_RE = re.compile(r"^[/ @][^\s\"'`<>;&|,}\]]*")

_CLI_LONG_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(--(?:(?:x[-_])?api[-_]?key|api[-_]?secret|access[-_]?token|refresh[-_]?token|id[-_]?token"
    r"|(?:x[-_])?auth[-_]?token|personal[-_]?access[-_]?token|bot[-_]?token|deploy[-_]?token"
    r"|private[-_]?token|job[-_]?token|bearer(?:[-_]?token)?|oauth2[-_]?bearer|token"
    r"|secret(?:[-_]?key)?|client[-_]?secret|webhook[-_]?secret|hmac[-_]?secret|jwt[-_]?secret"
    r"|password|passwd|passphrase|pass|pwd|private[-_]?key(?:[-_]?pem)?|auth|credential"
    r"|consumer[-_]?key|application[-_]?key|application[-_]?secret|app[-_]?key|app[-_]?secret"
    r"|ovh[-_]?consumer[-_]?key|ovh[-_]?application[-_]?key|ovh[-_]?application[-_]?secret"
    r"|webhook(?:[-_]?url)?|cookie|proxy[-_]?user|user|signing[-_]?key|encryption[-_]?key"
    r"|master[-_]?key|session(?:[-_]?token|[-_]?id)?))"
    r"(=|[ \t]+)"
)
_CLI_SHORT_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_])(-[uUpPab])(?:(=|[ \t]+)|([^\s\"'`<>;&|,}\]]+))")
_CMD_SPLIT_RE = re.compile(r"(?:\n|&&|\|\||;|\|)")
_USER_FLAG_CMDS = frozenset({"curl", "wget"})
_PASS_FLAG_CMDS = frozenset(
    {"mysql", "mysqldump", "mariadb", "sshpass", "7z", "7za", "7zz", "unzip", "zip", "redis-cli"}
)

_BARE_USERINFO_RE = re.compile(
    r"(?<![A-Za-z0-9_.+@/-])"
    r"("
    r"[A-Za-z0-9._%-]*:(?!//)[^\s\"'`<>@]+@"
    r"|[^\s\"'`<>@:/]*%[0-9A-Fa-f]{2}[^\s\"'`<>@]*@"
    r"|[A-Za-z0-9._%-]+/[A-Za-z0-9._%-]+@"
    r"|[^\s\"'`<>@:/]+@(?=/)"
    r")"
    r"(?=[A-Za-z0-9.\[/-])"
)
_SCHEME_NAMES = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "sftp",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "mongodb",
        "amqp",
        "amqps",
        "ws",
        "wss",
        "git",
        "smtp",
        "smtps",
        "imap",
        "imaps",
        "ldap",
        "ldaps",
        "mailto",
    }
)

_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(bearer)([ \t]+)(\[REDACTED\](?:[/@][^\s\"'`<>;&|,}\]]*)?|[^\s\"'`<>;&|,}\]]+)", re.IGNORECASE
)
_DIGEST_STANDALONE_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])Digest([ \t]+)username[ \t]*=[^\n]*")
_RED_AT_BARE_TOK_RE = re.compile(r"(?<![/])\[REDACTED\]@([^\s\"'`<>;&|,}\]]+)")

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"sk-(?:proj-|svcacct-|admin-|ant-[A-Za-z0-9]+-|or-v1-)?[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:glpat|gldt|glptt|glrt|glsoat|glcbt|glimt|gloas|glft|glffct|glagent)-[A-Za-z0-9._=-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|hf_[A-Za-z0-9]{16,}"
    r"|xox[abprseco]-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|hvs\.[A-Za-z0-9_-]{20,}"
    r"|SK[0-9a-fA-F]{32}"
    r"|(?i:age-secret-key-[a-z0-9]{20,})"
    r"|(?:bot)?[0-9]{6,12}:AA[A-Za-z0-9_-]{20,}"
    r")"
    r"|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"
    r"|(?<![A-Za-z0-9+/])(?:"
    r"b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=_-]{20,}"
    r"|M(?:II|IG|IH)[A-Za-z0-9+/=_-]{77,}"
    r"|MHAw[A-Za-z0-9+/=_-]{76,}"
    r"|M(?:C4CAQAw|EECAQAw|HcCAQEE)[A-Za-z0-9+/=_-]{40,}"
    r")"
)

_PCT_SPAN_RE = re.compile(r"[^\s<>()]*%[0-9A-Fa-f]{2}[^\s<>()]*")
_UNI_ESC_SPAN_RE = re.compile(r"[^\s<>()]*\\u00[2-7][0-9A-Fa-f][^\s<>()]*", re.IGNORECASE)
_UNI_ESC_RE = re.compile(r"\\u00([2-7][0-9A-Fa-f])", re.IGNORECASE)


def _has_unsafe_chars(text: str) -> bool:
    if _UNSAFE_CHAR_RE.search(text):
        return True
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            return True
    return False


def _is_valid_service(svc: str) -> bool:
    if not svc or len(svc) > MAX_SERVICE_LENGTH or _has_unsafe_chars(svc):
        return False
    pkg, sep, cls = svc.partition("/")
    if not sep or "/" in cls:
        return False
    if len(pkg) > MAX_PACKAGE_LENGTH or len(cls) > MAX_CLASS_LENGTH:
        return False
    return bool(_PACKAGE_RE.match(pkg) and _CLASS_RE.match(cls))


def _normalize_key_name(key: str) -> str:
    leaf = key.rsplit(".", 1)[-1] if "." in key else key
    if not (leaf.islower() or leaf.isupper()):
        leaf = _CAMEL_SPLIT_RE.sub(r"\1_\2", leaf)
    if "-" in leaf:
        leaf = leaf.replace("-", "_")
    return leaf.lower()


def _is_secret_key_name(key: str) -> tuple[bool, bool]:
    norm = _normalize_key_name(key)
    if norm in _SECRET_HEADER_KEYS:
        return True, True
    if norm in _SECRET_KEY_SUFFIXES:
        return True, False
    if "_" not in norm:
        return False, False
    idx = len(norm)
    for _ in range(4):
        idx = norm.rfind("_", 0, idx)
        if idx == -1:
            break
        suffix = norm[idx + 1 :]
        if suffix in _SECRET_HEADER_KEYS:
            return True, True
        if suffix in _SECRET_KEY_SUFFIXES:
            return True, False
    return False, False


def _is_prose_word(word: str) -> bool:
    return word.strip(".,:;!?()[]{}\"'").lower() in _PROSE_STOPWORDS


def _is_token_like_bearer(token: str) -> bool:
    if token.startswith(REDACTED):
        return False
    if token.lower() in _PROSE_STOPWORDS:
        return False
    if len(token) >= 16:
        return True
    return any(ch.isdigit() or ch in "_-.+/=%@:" for ch in token)


def _redact_pem_blocks(text: str) -> str:
    if "private key" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        match = _PEM_BEGIN_RE.search(text, pos)
        if not match:
            out.append(text[pos:])
            break
        out.append(text[pos : match.start()])
        end_match = _PEM_END_RE.search(text, match.end())
        if end_match:
            out.append(REDACTED)
            pos = end_match.end()
        else:
            out.append(REDACTED)
            pos = length
    return "".join(out)


def _redact_url_userinfo(text: str) -> str:
    if "//" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        slash_idx = text.find("//", pos)
        if slash_idx == -1:
            out.append(text[pos:])
            break
        slashes_end = slash_idx + 2
        out.append(text[pos:slashes_end])

        # Skip URL-like comment tokens such as "///" only when immediately followed by "/".
        if slashes_end < length and text[slashes_end] == "/":
            pos = slashes_end
            continue

        auth_start = slashes_end
        scan = auth_start
        has_colon = False
        has_slash = False
        last_at = -1
        started_redacted = text.startswith(REDACTED, auth_start)
        slash_after_colon_or_red = False
        redacted_smug_end = -1
        saw_space = False

        if started_redacted:
            r_end = auth_start + len(REDACTED)
            scan = r_end
            # Handle repeated [REDACTED] separated by ":", "/", or whitespace (e.g. eq_dbl_slash_red_red_sp).
            while scan < length:
                if text[scan] in (":", "/"):
                    if text[scan] == ":":
                        has_colon = True
                    else:
                        has_slash = True
                        slash_after_colon_or_red = True
                    scan += 1
                    if text.startswith(REDACTED, scan):
                        scan += len(REDACTED)
                        redacted_smug_end = -1
                        continue
                    # Trailing slash/colon with smuggled non-whitespace token (with or without '@').
                    smug_start = scan
                    while scan < length and text[scan] not in "\n\"'<>;|&?,)}":
                        if text[scan] in " \t":
                            break
                        if text[scan] == "@":
                            last_at = scan
                            scan += 1
                            continue
                        if text[scan] == "/" and scan + 1 < length and text[scan + 1] == "/":
                            break
                        scan += 1
                    if last_at == -1 and scan > smug_start:
                        redacted_smug_end = scan
                    break
                if text[scan] in " \t":
                    saw_space = True
                    ws_start = scan
                    while scan < length and text[scan] in " \t":
                        scan += 1
                    if text.startswith(REDACTED, scan):
                        scan += len(REDACTED)
                        continue
                    tok_start = scan
                    while scan < length and text[scan] not in "\n\"'<>;|&?,)} \t":
                        if text[scan] == "@":
                            last_at = scan
                            scan += 1
                            continue
                        if text[scan] == "/" and scan + 1 < length and text[scan + 1] == "/":
                            break
                        scan += 1
                    if last_at == -1:
                        tok = text[tok_start:scan]
                        if tok and not tok.startswith("-") and not _is_prose_word(tok):
                            redacted_smug_end = scan
                        else:
                            scan = ws_start
                    break
                if text[scan] == "@":
                    last_at = scan
                    scan += 1
                    break
                break

        # Continue scanning authority segment for '@' (including multiple '@', ':' before '/', or '%40').
        while scan < length:
            ch = text[scan]
            if ch in "\n\"'<>;|&?,)}":
                break
            if ch in " \t":
                if started_redacted and saw_space and last_at != -1:
                    break
                break
            if ch == "/":
                if scan + 1 < length and text[scan + 1] == "/":
                    break
                if has_colon or started_redacted:
                    has_slash = True
                    slash_after_colon_or_red = True
                    scan += 1
                    continue
                break
            if ch == ":":
                has_colon = True
            elif ch == "@":
                last_at = scan
            scan += 1

        if last_at != -1:
            # Determine whether there is a valid host after last_at (or a bare token after [REDACTED]@).
            userinfo = text[auth_start:last_at]
            after_at_end = scan
            after_at = text[last_at + 1 : after_at_end]
            if userinfo == REDACTED and not has_slash and not has_colon and not saw_space:
                if after_at and not _HOST_LIKE_RE.match(after_at) and after_at.lower() != "localhost":
                    out.append(REDACTED)
                    pos = after_at_end
                    continue
                out.append(text[auth_start : last_at + 1])
                pos = last_at + 1
                continue
            if has_colon or started_redacted or not has_slash or slash_after_colon_or_red:
                out.append(REDACTED)
                out.append("@")
                pos = last_at + 1
                continue

        if redacted_smug_end != -1:
            out.append(REDACTED)
            pos = redacted_smug_end
            continue

        # Check encoded '@' (%40) in authority when ':' preceded it.
        segment = text[auth_start:scan]
        if ":" in segment and ("%40" in segment or "%2540" in segment):
            lower_seg = segment.lower()
            idx_40 = max(lower_seg.rfind("%2540"), lower_seg.rfind("%40"))
            if idx_40 != -1:
                colon_idx = segment.find(":")
                if colon_idx != -1 and colon_idx < idx_40:
                    slash_idx = segment.find("/")
                    if slash_idx == -1 or idx_40 < slash_idx:
                        out.append(REDACTED)
                        out.append(segment[idx_40:])
                        pos = scan
                        continue

        next_pos = auth_start if scan == auth_start else scan
        out.append(text[auth_start:next_pos])
        pos = next_pos
    return "".join(out)


def _consume_redacted_smuggled(text: str, pos: int) -> int:
    end = pos
    length = len(text)
    while end < length:
        if text[end] in "/@":
            m_att = _SMUG_ATTACH_RE.match(text[end:])
            if not m_att:
                break
            end += m_att.end()
            continue
        m_sp = _SMUG_TAIL_RE.match(text[end:])
        if not m_sp:
            break
        tok = m_sp.group(1)
        if _NEXT_KV_OR_FLAG_RE.match(tok) or _is_prose_word(tok):
            break
        end += m_sp.end()
    return end


def _redact_headers_and_kv(text: str) -> str:
    if "=" not in text and ":" not in text:
        return text
    out: list[str] | None = None
    last_flush = 0
    skip_until = 0
    length = len(text)
    for match in _KV_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until:
            continue
        key = match.group(2)
        if len(key) < 3:
            continue
        is_secret, is_header = _is_secret_key_name(key)
        if not is_secret:
            continue

        val_start = match.end()
        if val_start >= length or text[val_start] == "\n":
            continue

        quote = match.group(1)
        sep = match.group(3)
        preceded_by_quote = ""
        if not quote and m_start > 0 and text[m_start - 1] in ("'", '"'):
            preceded_by_quote = text[m_start - 1]

        if out is None:
            out = []

        if is_header and not quote and not preceded_by_quote:
            nl = text.find("\n", val_start)
            val_end = length if nl == -1 else nl
            raw_val = text[val_start:val_end]
            if raw_val.strip() != REDACTED:
                out.append(text[last_flush:val_start])
                out.append(REDACTED)
                last_flush = val_end
            skip_until = val_end
            continue

        if is_header and preceded_by_quote:
            scan = val_start
            while scan < length and text[scan] != "\n":
                if text[scan] == "\\" and scan + 1 < length:
                    scan += 2
                    continue
                if text[scan] == preceded_by_quote:
                    break
                scan += 1
            raw_val = text[val_start:scan]
            if raw_val.strip() != REDACTED:
                out.append(text[last_flush:val_start])
                out.append(REDACTED)
                last_flush = scan
            skip_until = scan
            continue

        first_ch = text[val_start]
        if first_ch in ('"', "'"):
            q_match = (_QUOTED_D_RE if first_ch == '"' else _QUOTED_S_RE).match(text, val_start)
            if not q_match:
                continue
            token = q_match.group(0)
            has_close = len(token) >= 2 and token.endswith(first_ch)
            inner = token[1:-1] if has_close else token[1:]
            if inner != "" and not (inner.lower() in _NON_SECRET_SENTINELS and not inner.startswith(REDACTED)):
                rep = f"{first_ch}{REDACTED}{first_ch if has_close else ''}"
                if token != rep:
                    out.append(text[last_flush:val_start])
                    out.append(rep)
                    last_flush = q_match.end()
            skip_until = q_match.end()
            continue

        if text.startswith(REDACTED, val_start):
            smug_end = _consume_redacted_smuggled(text, val_start + len(REDACTED))
            if smug_end > val_start + len(REDACTED):
                out.append(text[last_flush:val_start])
                out.append(REDACTED)
                last_flush = smug_end
            skip_until = smug_end
            continue

        u_match = _UNQUOTED_VAL_RE.match(text, val_start)
        if not u_match:
            continue
        raw_val = u_match.group(0)
        norm_key = _normalize_key_name(key)
        skip_red = raw_val.lower() in _NON_SECRET_SENTINELS
        if not skip_red and norm_key == "pass" and (raw_val.isdigit() or raw_val.endswith("%")):
            skip_red = True
        if (
            not skip_red
            and norm_key == "token"
            and raw_val.lower() in _PROSE_STOPWORDS
            and not sep.strip().startswith("=")
        ):
            skip_red = True
        if not skip_red:
            out.append(text[last_flush:val_start])
            out.append(REDACTED)
            last_flush = u_match.end()
        skip_until = u_match.end()

    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


def _command_name_for_segment(segment: str) -> tuple[str, bool]:
    tokens = segment.strip().split()
    if not tokens:
        return "", False
    # Skip leading env assignments like FOO=bar curl ...
    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
        idx += 1
    if idx >= len(tokens):
        return "", False
    cmd = tokens[idx].rsplit("/", 1)[-1].lower()
    is_git_push = cmd == "git" and "push" in tokens[idx + 1 :]
    return cmd, is_git_push


def _redact_cli_value(text: str, val_start: int) -> tuple[str, int]:
    length = len(text)
    if val_start >= length or text[val_start] == "\n":
        return "", val_start
    first_ch = text[val_start]
    if first_ch in ('"', "'"):
        q_match = (_QUOTED_D_RE if first_ch == '"' else _QUOTED_S_RE).match(text, val_start)
        if not q_match:
            return "", val_start
        token = q_match.group(0)
        has_close = len(token) >= 2 and token.endswith(first_ch)
        inner = token[1:-1] if has_close else token[1:]
        if inner == "":
            return token, q_match.end()
        return f"{first_ch}{REDACTED}{first_ch if has_close else ''}", q_match.end()
    if text.startswith(REDACTED, val_start):
        smug_end = _consume_redacted_smuggled(text, val_start + len(REDACTED))
        return REDACTED, smug_end
    u_match = _UNQUOTED_VAL_RE.match(text, val_start)
    if not u_match:
        return "", val_start
    raw_val = u_match.group(0)
    if raw_val.startswith("--"):
        return raw_val, u_match.end()
    if len(raw_val) == 2 and raw_val.startswith("-") and raw_val[1].isalpha():
        return raw_val, u_match.end()
    return REDACTED, u_match.end()


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    # Process command segments independently so git push -u is preserved even on chained lines.
    parts: list[str] = []
    pos = 0
    for sep_match in _CMD_SPLIT_RE.finditer(text):
        seg = text[pos : sep_match.start()]
        parts.append(_redact_cli_segment(seg))
        parts.append(sep_match.group(0))
        pos = sep_match.end()
    parts.append(_redact_cli_segment(text[pos:]))
    return "".join(parts)


def _redact_cli_segment(segment: str) -> str:
    if "-" not in segment:
        return segment
    cmd, is_git_push = _command_name_for_segment(segment)

    out: list[str]
    if "--" in segment:
        out = []
        pos = 0
        length = len(segment)
        while pos < length:
            long_m = _CLI_LONG_FLAG_RE.search(segment, pos)
            if not long_m:
                out.append(segment[pos:])
                break
            out.append(segment[pos : long_m.end()])
            sep = long_m.group(2)
            val_start = long_m.end()
            if sep != "=" and (val_start >= length or segment[val_start] == "\n"):
                pos = val_start
                continue
            rep, new_pos = _redact_cli_value(segment, val_start)
            out.append(rep)
            pos = new_pos
        segment = "".join(out)

    out = []
    pos = 0
    length = len(segment)
    while pos < length:
        short_m = _CLI_SHORT_FLAG_RE.search(segment, pos)
        if not short_m:
            out.append(segment[pos:])
            break
        flag = short_m.group(1)
        attached = short_m.group(3)
        if attached is not None:
            att_start = short_m.start(3)
            if segment.startswith(REDACTED, att_start):
                smug_end = _consume_redacted_smuggled(segment, att_start + len(REDACTED))
                should_redact = (flag == "-u" and (":" in segment[att_start:smug_end] or cmd in _USER_FLAG_CMDS)) or (
                    flag in ("-p", "-P", "-a") and cmd in _PASS_FLAG_CMDS
                )
                if should_redact:
                    out.append(segment[pos : short_m.start()])
                    out.append(flag)
                    out.append(REDACTED)
                    pos = smug_end
                else:
                    out.append(segment[pos:smug_end])
                    pos = smug_end
                continue
            should_redact = (flag == "-u" and (":" in attached or cmd in _USER_FLAG_CMDS)) or (
                flag in ("-p", "-P", "-a") and cmd in _PASS_FLAG_CMDS
            )
            if should_redact:
                out.append(segment[pos : short_m.start()])
                out.append(flag)
                out.append(REDACTED)
            else:
                out.append(segment[pos : short_m.end()])
            pos = short_m.end()
            continue

        val_start = short_m.end()
        if val_start >= length:
            out.append(segment[pos : short_m.end()])
            pos = short_m.end()
            continue

        peek_val, peek_end = _redact_cli_value(segment, val_start)
        raw_peek = segment[val_start:peek_end]
        should_redact = False
        if flag == "-u":
            if not is_git_push and (cmd in _USER_FLAG_CMDS or ":" in raw_peek or "%3a" in raw_peek.lower()):
                should_redact = True
        elif flag == "-U":
            if ":" in raw_peek or cmd in _USER_FLAG_CMDS:
                should_redact = True
        elif flag == "-b":
            if cmd in _USER_FLAG_CMDS or "=" in raw_peek:
                should_redact = True
        elif flag in ("-p", "-P", "-a"):
            if cmd in _PASS_FLAG_CMDS:
                should_redact = True

        if should_redact:
            out.append(segment[pos : short_m.end()])
            out.append(peek_val)
            pos = peek_end
        else:
            out.append(segment[pos : short_m.end()])
            pos = short_m.end()
    return "".join(out)


def _bare_userinfo_repl(match: re.Match[str]) -> str:
    userinfo_at = match.group(1)
    userinfo = userinfo_at[:-1]
    if userinfo == REDACTED:
        return userinfo_at
    if ":" in userinfo:
        left = userinfo.split(":", 1)[0].lower()
        if left == "mailto":
            return userinfo_at
        if left in _SCHEME_NAMES and userinfo.startswith(left + "://"):
            return userinfo_at
    return f"{REDACTED}@"


def _bearer_repl(match: re.Match[str]) -> str:
    label = match.group(1)
    space = match.group(2)
    tok = match.group(3)
    if tok.startswith(REDACTED):
        if len(tok) > len(REDACTED):
            return f"{label}{space}{REDACTED}"
        return match.group(0)
    if _is_token_like_bearer(tok) or label == "Bearer":
        if label == "Bearer" and tok.lower() in _PROSE_STOPWORDS:
            return match.group(0)
        return f"{label}{space}{REDACTED}"
    return match.group(0)


def _bearer_smug_pass(text: str) -> str:
    if "bearer" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    for match in _BEARER_RE.finditer(text):
        out.append(text[pos : match.start()])
        replaced = _bearer_repl(match)
        out.append(replaced)
        new_pos = match.end()
        if match.group(3) == REDACTED:
            smug_end = _consume_redacted_smuggled(text, new_pos)
            new_pos = smug_end
        pos = new_pos
    out.append(text[pos:])
    return "".join(out)


def _red_at_bare_tok_repl(match: re.Match[str]) -> str:
    tok = match.group(1)
    if _HOST_LIKE_RE.match(tok) or tok.lower() == "localhost":
        return match.group(0)
    return REDACTED


def _webhook_repl(match: re.Match[str]) -> str:
    prefix = match.group(1) or match.group(2) or match.group(3) or ""
    return f"{prefix}{REDACTED}"


def _redact_core(text: str) -> str:
    lower = text.lower()
    if "private key" in lower:
        text = _redact_pem_blocks(text)
    if "private-lines" in lower:
        text = _PPK_LINES_RE.sub(r"\1Private-Lines\1\2" + REDACTED, text)
    if "private-mac" in lower:
        text = _PPK_MAC_RE.sub(r"\1Private-MAC\1\2\3" + REDACTED + r"\3", text)
    if "webhook" in lower or "services/" in lower or "triggers/" in lower or "workflows/" in lower:
        text = _WEBHOOK_RE.sub(_webhook_repl, text)
    if "//" in text:
        text = _redact_url_userinfo(text)
    if "=" in text or ":" in text:
        text = _redact_headers_and_kv(text)
    if "-" in text:
        text = _redact_cli_flags(text)
    if "@" in text:
        text = _BARE_USERINFO_RE.sub(_bare_userinfo_repl, text)
    if "bearer" in text.lower():
        text = _bearer_smug_pass(text)
    if "digest" in text.lower():
        text = _DIGEST_STANDALONE_RE.sub(r"Digest\1" + REDACTED, text)
    text = _TOKEN_PREFIX_RE.sub(REDACTED, text)
    if "[REDACTED]@" in text:
        text = _RED_AT_BARE_TOK_RE.sub(_red_at_bare_tok_repl, text)
    return text


def _redact_percent_encoded_spans(text: str) -> str:
    if "%" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        span = match.group(0)
        d1 = unquote(span)
        if d1 != span:
            r1 = _redact_core(d1)
            if r1 != d1:
                return r1
            if "%" in d1:
                d2 = unquote(d1)
                if d2 != d1:
                    r2 = _redact_core(d2)
                    if r2 != d2:
                        return r2
        return span

    return _PCT_SPAN_RE.sub(_repl, text)


def _redact_unicode_escaped_spans(text: str) -> str:
    if "\\u00" not in text.lower():
        return text

    def _repl(match: re.Match[str]) -> str:
        span = match.group(0)
        decoded = _UNI_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), span)
        if decoded != span:
            redacted = _redact_core(decoded)
            if redacted != decoded:
                return redacted
        return span

    return _UNI_ESC_SPAN_RE.sub(_repl, text)


def sanitize_diagnostic(value: object, max_length: int | None = None) -> str:
    """Redact credentials/secrets and strip ANSI, control, BiDi, and surrogate chars."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)

    if max_length is not None and max_length <= 0:
        return ""

    if text:
        text = _LONE_SURROGATE_RE.sub("", text)
        if (
            "\x1b" in text
            or "\x9b" in text
            or "\x9d" in text
            or "\x90" in text
            or "\x98" in text
            or "\x9e" in text
            or "\x9f" in text
        ):
            text = _ANSI_RE.sub("", text)
        if "\r" in text:
            text = text.replace("\r\n", "\n").replace("\r", "")
        text = _CTRL_INVISIBLE_RE.sub("", text)
        text = _redact_core(text)
        if "%" in text:
            text = _redact_percent_encoded_spans(text)
        if "\\" in text:
            text = _redact_unicode_escaped_spans(text)

    if max_length is not None and len(text) > max_length:
        return text[:max_length]
    return text


def normalize_value(raw: str | None) -> str:
    if not isinstance(raw, str) or len(raw) > MAX_VALUE_LENGTH:
        return ""
    text = raw.strip()
    if text in ("", "null", "None"):
        return ""
    if _has_unsafe_chars(text):
        return ""
    return text


def parse_services(raw: str | None) -> list[str]:
    text = normalize_value(raw)
    if not text:
        return []
    parts = text.split(":", MAX_SERVICES)
    if len(parts) > MAX_SERVICES:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for part in parts:
        svc = part.strip()
        if not svc or svc in seen or svc in ("null", "None"):
            continue
        if not _is_valid_service(svc):
            continue
        seen.add(svc)
        out.append(svc)
    return out


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Disallowed JSON constant: {token}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def _empty_profiles() -> dict[str, Any]:
    return {"devices": {}}


def load_profiles() -> dict[str, Any]:
    path: object = PROFILES_PATH
    if isinstance(path, (bytes, bytearray)) or not isinstance(path, (str, os.PathLike)):
        return _empty_profiles()

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return _empty_profiles()
    except OSError as exc:
        logger.warning("Cannot open a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()

    fh = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            logger.warning("Refusing non-regular a11y profiles file: %s", sanitize_diagnostic(path))
            return _empty_profiles()
        if st.st_size > MAX_PROFILES_BYTES:
            logger.warning("Refusing oversized a11y profiles file: %s", sanitize_diagnostic(path))
            return _empty_profiles()
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        logger.warning("Cannot inspect a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()
    finally:
        if fh is None:
            os.close(fd)

    try:
        with fh:
            raw_bytes = fh.read(MAX_PROFILES_BYTES + 1)
    except OSError as exc:
        logger.warning("Cannot read a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()

    if len(raw_bytes) > MAX_PROFILES_BYTES or b"\x00" in raw_bytes:
        logger.warning("Invalid a11y profiles size or NUL byte: %s", sanitize_diagnostic(path))
        return _empty_profiles()

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        logger.warning("Invalid UTF-8 in a11y profiles: %s", sanitize_diagnostic(path))
        return _empty_profiles()

    try:
        data = json.loads(text, parse_constant=_reject_json_constant, object_pairs_hook=_no_duplicate_keys)
    except (json.JSONDecodeError, ValueError, RecursionError, TypeError) as exc:
        logger.warning("Invalid JSON in a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()

    if not isinstance(data, dict):
        return _empty_profiles()
    devices = data.get("devices")
    if not isinstance(devices, dict):
        return _empty_profiles()
    return data


def profile_services(alias: str) -> list[str]:
    if not isinstance(alias, str) or not alias or len(alias) > MAX_ALIAS_LENGTH:
        return []
    if alias != alias.strip() or _has_unsafe_chars(alias):
        return []
    data: object = load_profiles()
    if not isinstance(data, dict):
        return []
    devices = data.get("devices")
    if not isinstance(devices, dict):
        return []
    entry = devices.get(alias)
    if not isinstance(entry, dict):
        return []
    raw_services = entry.get("services")
    if not isinstance(raw_services, list) or len(raw_services) > MAX_SERVICES:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw_services:
        if not isinstance(item, str) or item in seen:
            continue
        if not _is_valid_service(item):
            continue
        seen.add(item)
        out.append(item)
    return out
