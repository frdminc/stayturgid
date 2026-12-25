"""Pure helpers for reading/parsing enabled_accessibility_services.

Detection-only — no automatic writes, no merge-repair, no backup/restore.
Accessibility is a user-managed setting; all mechanisms detect and notify.
"""

from __future__ import annotations

import base64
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
    r"(?i)(?:(?<![A-Za-z0-9_])|(?<=\\n)|(?<=\\r))([\"']?)Private-Lines\1([ \t]*:[ \t]*)(?:[\"']?)"
    r"\d+(?:(?:\\+(?:r\\+n|n|r)|\n)+[A-Za-z0-9+/=]+(?![A-Za-z0-9+/=:-]))*"
)
_PPK_MAC_HASH_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_])|(?<=\\n)|(?<=\\r))([\"']?)(Private-(?:MAC|Hash))\1([ \t]*:[ \t]*)([\"']?)[0-9a-fA-F]{8,}\4"
)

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
        "done",
        "down",
        "empty",
        "enabled",
        "end",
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
        "next",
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
        "retry",
        "returned",
        "rotated",
        "scheme",
        "secret",
        "should",
        "string",
        "subcommand",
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

_COMMON_NON_SECRET_ALNUM = frozenset(
    {
        "sha1",
        "sha256",
        "sha384",
        "sha512",
        "md5",
        "base64",
        "utf8",
        "utf16",
        "ipv4",
        "ipv6",
        "http2",
        "http3",
        "tls12",
        "tls13",
        "oauth2",
        "python3",
        "node22",
        "ubuntu24",
        "ed25519",
        "x25519",
        "ed448",
        "x448",
        "rsa2048",
        "rsa4096",
        "ecdsa256",
        "pkcs8",
        "x509",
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
        "ovh_cons_key",
        "ovh_cons_secret",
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
        "private_hash",
        "signature",
        "hmac",
        "sig",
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

_AUTH_SCHEME_KEYWORDS = frozenset({"basic", "bearer", "digest", "negotiate", "ntlm", "oauth"})
_AUTH_TAIL_EXTRA_STOPWORDS = frozenset({"completed", "ready"})
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_KV_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.-])|(?<=%26)|(?<=%2526)|(?<=%20)|(?<=%2520)|(?<=%3[bB])|(?<=%253[bB])"
    r"|(?<=%2[cC])|(?<=%252[cC])|(?<=%2[fF])|(?<=%252[fF])|(?<=%23)|(?<=%2523)"
    r"|(?<=%22)|(?<=%27)|(?<=%2522)|(?<=%2527))"
    r"(\\{1,4}[\"']|[\"']|%(?:25)?2[27]|)([A-Za-z_][A-Za-z0-9_.-]{0,80})\1"
    r"((?:[ \t]|%(?:25)?20)*(?:=|:(?!//)|%253[dDaA]|%3[dDaA])(?:[ \t]|%(?:25)?20)*)"
)
_KV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,80}$", re.ASCII)
_NEXT_KV_OR_FLAG_RE = re.compile(r"^(?:--?[A-Za-z]|[A-Za-z_][A-Za-z0-9_-]{0,40}[=:])")
_PLAIN_KV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=", re.ASCII)
_PLAIN_PCT_KV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*%(?:25)?3[dD]", re.ASCII)
_PCT_KV_SEP_RE = re.compile(r"%(?:25)?3[dDaA]", re.ASCII)
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$", re.ASCII)
_JWT_SEG_RE = re.compile(r"^[A-Za-z0-9_-]+$", re.ASCII)
_DIR_SEP_RE = re.compile(r"[_-]")
_PLAIN_DIR_WORD_RE = re.compile(r"^(?:[A-Z][a-z]+|[a-z]+|[A-Z]+)$", re.ASCII)
_TITLE_DIGITS_RE = re.compile(r"^[A-Z][a-z]+[0-9]+$", re.ASCII)
_HYPHEN_HDR_NAME_RE = re.compile(r"^(?:[A-Z]+|[A-Z][a-z]+|[a-z]+)(?:-(?:[A-Z]+|[A-Z][a-z]+|[a-z]+))+$", re.ASCII)
_AUTH_SCHEME_NAMES = frozenset({"bearer", "basic", "token", "negotiate", "ntlm", "oauth"})
_AUTH_DIGEST_PARAM_KEYS = frozenset({"response", "nonce", "opaque", "cnonce"})
_HEADER_SCHEME_RED_RE = re.compile(r"(?i)(?:bearer|basic|digest|token|negotiate|ntlm|oauth)[ \t]+")
_QUOTED_D_RE = re.compile(r'"(?:\\.|[^"\\\n])*"?')
_QUOTED_S_RE = re.compile(r"'(?:\\.|[^'\\\n])*'?")
_UNQUOTED_VAL_RE = re.compile(r"[^\s\"'`<>;&|,}\]]+")
_SMUG_STOP_CHARS = frozenset(" \t\n\r\v\f\"'`<>;&|,})")
_AUTH_TAIL_WS_SPLIT_RE = re.compile(r"[\s,;\"'\\]+")
_AUTH_TAIL_PCT_WS_SPLIT_RE = re.compile(r"(?i)(?:%(?:25)?(?:20|2[cC]|3[bB])|[\s,;\"'\\])+")
_AUTH_TAIL_SEG_SPLIT_RE = re.compile(r"[=:/]")
_AUTH_TAIL_PCT_SEG_SPLIT_RE = re.compile(r"(?i)(?:%(?:25)?(?:3[dDaA]|2[fF])|[=:/])")
_WINDOWS_TOP_DIRS = frozenset(
    {
        "users",
        "windows",
        "program",
        "programs",
        "documents",
        "desktop",
        "downloads",
        "pictures",
        "music",
        "videos",
        "public",
        "recovery",
        "perflogs",
        "inetpub",
        "appdata",
        "temp",
        "backup",
        "backups",
        "projects",
        "archive",
        "work",
        "media",
        "games",
        "tools",
    }
)
_BENIGN_EMAIL_PREFIXES = frozenset(
    {
        "users",
        "docs",
        "members",
        "people",
        "authors",
        "profiles",
        "accounts",
        "from",
        "to",
        "org",
        "dir",
    }
)

_SIGNAL_NAMES = frozenset(
    {
        "SIGHUP",
        "SIGINT",
        "SIGQUIT",
        "SIGILL",
        "SIGTRAP",
        "SIGABRT",
        "SIGBUS",
        "SIGFPE",
        "SIGKILL",
        "SIGUSR1",
        "SIGSEGV",
        "SIGUSR2",
        "SIGPIPE",
        "SIGALRM",
        "SIGTERM",
        "SIGSTKFLT",
        "SIGCHLD",
        "SIGCONT",
        "SIGSTOP",
        "SIGTSTP",
        "SIGTTIN",
        "SIGTTOU",
        "SIGURG",
        "SIGXCPU",
        "SIGXFSZ",
        "SIGVTALRM",
        "SIGPROF",
        "SIGWINCH",
        "SIGIO",
        "SIGPWR",
        "SIGSYS",
    }
)
_UNIX_TOP_DIRS = frozenset(
    {
        "bin",
        "usr",
        "etc",
        "var",
        "tmp",
        "opt",
        "lib",
        "lib64",
        "dev",
        "proc",
        "sys",
        "home",
        "root",
        "mnt",
        "srv",
        "sbin",
        "boot",
        "run",
        "data",
        "sdcard",
        "system",
    }
)
_NON_USER_LABELS = frozenset(
    {
        "file",
        "path",
        "dir",
        "directory",
        "cwd",
        "mount",
        "mnt",
        "vol",
        "volume",
        "src",
        "source",
        "dst",
        "dest",
        "destination",
        "root",
        "home",
        "base",
        "prefix",
        "repo",
        "work",
        "workspace",
        "err",
        "error",
        "log",
        "cache",
        "tmp",
        "temp",
        "config",
        "conf",
        "cfg",
        "host",
        "url",
        "uri",
        "app",
        "data",
        "urn",
        "tel",
        "about",
        "blob",
        "content",
        "intent",
        "android-app",
    }
)
_PW_PROSE_WORDS = frozenset(
    {
        "accepted",
        "changed",
        "incorrect",
        "login",
        "long",
        "mismatch",
        "policy",
        "prompt",
        "reset",
        "rule",
        "rules",
        "short",
        "strong",
        "too",
        "updated",
        "weak",
        "wrong",
    }
)
_BASIC_PROSE_WORDS = frozenset(
    {
        "access",
        "auth",
        "config",
        "configuration",
        "credentials",
        "diagnostics",
        "documentation",
        "format",
        "functionality",
        "implementation",
        "information",
        "mode",
        "plan",
        "profile",
        "realm",
        "requirements",
        "service",
        "settings",
        "setup",
        "strategy",
        "syntax",
        "tier",
        "troubleshooting",
        "usage",
        "validation",
        "verification",
    }
)
_NON_DELIM_RE = re.compile(r"[^\s<>()]+")
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")

_CLI_LONG_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(--(?:(?:x[-_])?api[-_]?key|api[-_]?secret|access[-_]?token|refresh[-_]?token|id[-_]?token"
    r"|(?:x[-_])?auth[-_]?token|personal[-_]?access[-_]?token|bot[-_]?token|deploy[-_]?token"
    r"|private[-_]?token|job[-_]?token|bearer(?:[-_]?token)?|oauth2[-_]?bearer|token"
    r"|secret(?:[-_]?key)?|client[-_]?secret|webhook[-_]?secret|hmac[-_]?secret|jwt[-_]?secret"
    r"|password|passwd|passphrase|pass|pwd|private[-_]?key(?:[-_]?pem)?|auth|credential"
    r"|consumer[-_]?key|application[-_]?key|application[-_]?secret|app[-_]?key|app[-_]?secret"
    r"|ovh[-_]?consumer[-_]?key|ovh[-_]?cons[-_]?key|ovh[-_]?cons[-_]?secret|ovh[-_]?application[-_]?key|ovh[-_]?application[-_]?secret"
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
    r"(?<![A-Za-z0-9_])(bearer)([ \t]+)((?://)?\[REDACTED\]|[^\s\"'`<>;&|,}\]]+)",
    re.IGNORECASE,
)
_PCT_BEARER_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])|(?<=%26)|(?<=%2526)|(?<=%20)|(?<=%2520)|(?<=%3[bB])|(?<=%253[bB]))"
    r"(bearer)((?:%2520|%20|[ \t])+)",
    re.IGNORECASE,
)
_BASIC_RE = re.compile(
    r"(?<![A-Za-z0-9_])(basic)([ \t]+)((?://)?\[REDACTED\]|[A-Za-z0-9+/_-]+={0,2})",
    re.IGNORECASE,
)
_PROSE_AUTH_PW_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"((?:with|using|via|for|of|auth(?:enticat\w*)?|login|set|wrong|bad|invalid|incorrect|"
    r"rejected|accepted|supplied|provided|entered|given)[ \t]+(?:the[ \t]+)?"
    r"(?:password|passwd|passphrase|pwd)"
    r"|(?:failed|error|denied|refused|rejected)[,;:]?[ \t]+(?:the[ \t]+)?"
    r"(?:password|passwd|passphrase|pwd)"
    r"|(?:password|passwd|passphrase|pwd)[ \t]+(?:is|was|are|were|set[ \t]+to|equals?)"
    r"|(?:password|passwd|passphrase|pwd)(?=[ \t]+[\"']))"
    r"([ \t]+)"
)
_DIGEST_STANDALONE_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])Digest([ \t]+)username[ \t]*=[^\n]*")
_RED_AT_BARE_TOK_RE = re.compile(r"\[REDACTED\]@([^\s\"'`<>;&|,}\])]+)")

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


def _is_cli_flag(core: str) -> bool:
    return core.startswith("--") or (
        core.startswith("-")
        and (
            len(core) <= 2
            or (all("a" <= ch <= "z" or ch in "-_" for ch in core[1:]) and any("a" <= ch <= "z" for ch in core[1:]))
        )
    )


def _is_plain_dir_name(name: str) -> bool:
    if not name:
        return False
    parts = _DIR_SEP_RE.split(name)
    return all(bool(part) and bool(_PLAIN_DIR_WORD_RE.fullmatch(part)) for part in parts)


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


def _is_host_like(candidate: str) -> bool:
    return bool(candidate and (_HOST_LIKE_RE.match(candidate) or candidate.lower() == "localhost"))


def _trim_trailing_punct(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] in ".)":
        end -= 1
    return end


def _has_pct_hex(span: str) -> bool:
    return bool(_PCT_HEX_RE.search(span))


def _back_up_escaped_quote_bs(text: str, start: int, scan: int, length: int) -> int:
    if scan < length and text[scan] in ('"', "'"):
        bs_count = 0
        probe = scan - 1
        while probe >= start and text[probe] == "\\":
            bs_count += 1
            probe -= 1
        if bs_count % 2 == 1:
            return scan - 1
    return scan


def _scan_attached_after_redacted(text: str, start: int, length: int) -> int:
    scan = start
    while scan < length and text[scan] not in "\n\"'<>;|&?,)}#] \t:/=@":
        if text[scan] == "[" and text.startswith(REDACTED, scan):
            scan += len(REDACTED)
            continue
        if text[scan] == "%" and scan + 3 <= length and text[scan + 1] in "23":
            c2 = text[scan + 2]
            if c2 in "36cCbB":
                sub3 = text[scan : scan + 3].lower()
                if sub3 in ("%26", "%3b", "%23", "%2c"):
                    break
            elif c2 == "5" and scan + 5 <= length:
                sub5 = text[scan : scan + 5].lower()
                if sub5 in ("%2526", "%253b", "%2523", "%252c"):
                    break
        scan += 1
    scan = _back_up_escaped_quote_bs(text, start, scan, length)
    return _trim_trailing_punct(text, start, scan)


_PCT_DELIM_CODES = frozenset({"20", "22", "23", "26", "27", "2c", "2f", "3a", "3b", "3d", "5c"})
_PCT_SEP_CODES = frozenset({"20", "23", "26", "2c", "2f", "3b"})


def _pct_delim_code(text: str, pos: int, limit: int) -> tuple[str, int] | None:
    if pos >= limit or text[pos] != "%":
        return None
    if pos + 5 <= limit and text[pos : pos + 3] == "%25":
        code = text[pos + 3 : pos + 5].lower()
        if code in _PCT_DELIM_CODES:
            return code, 5
    if pos + 3 <= limit:
        code = text[pos + 1 : pos + 3].lower()
        if code in _PCT_DELIM_CODES:
            return code, 3
    return None


def _contains_sensitive_kv_key(text: str, start: int, end: int, limit: int) -> bool:
    """Return True if text[start:end] contains a sensitive KV/header key followed by a sep or quote."""
    pos = start
    while pos < end:
        ch = text[pos]
        if ch.isalpha() or ch == "_":
            k_start = pos
            pos += 1
            while pos < end and (text[pos].isalnum() or text[pos] in "_.-"):
                pos += 1
            key = text[k_start:pos]
            after = pos
            while after < limit:
                if text[after] in " \t":
                    after += 1
                    continue
                if text[after] == "%":
                    if after + 5 <= limit and text[after : after + 5].lower() == "%2520":
                        after += 5
                        continue
                    if after + 3 <= limit and text[after : after + 3].lower() == "%20":
                        after += 3
                        continue
                break
            if after < limit:
                next_ch = text[after]
                is_kv_sep = (
                    next_ch == "="
                    or (next_ch == ":" and not text.startswith("://", after))
                    or (after == end and next_ch in ('"', "'"))
                )
                if not is_kv_sep and next_ch == "%":
                    pd = _pct_delim_code(text, after, limit)
                    if pd is not None and pd[0] in ("3d", "3a"):
                        is_kv_sep = True
                if is_kv_sep and _is_secret_key_name(key)[0]:
                    return True
            continue
        if ch == "%":
            pd = _pct_delim_code(text, pos, end)
            if pd is not None:
                pos += pd[1]
                continue
        pos += 1
    return False


def _has_sensitive_kv_after_dbl_slash(text: str, start: int, length: int) -> bool:
    """Return True if a sensitive KV/header key leads the segment after '//'."""
    end = start
    while end < length and text[end] not in " \t\n\"'<>;|&#?,)}":
        if text[end] == "/" and end + 1 < length and text[end + 1] == "/":
            break
        if text[end] == "%":
            pd = _pct_delim_code(text, end, length)
            if pd is not None and pd[0] == "20":
                peek = end + pd[1]
                while peek < length:
                    if text[peek] in " \t":
                        peek += 1
                        continue
                    if text[peek] == "%":
                        if peek + 5 <= length and text[peek : peek + 5].lower() == "%2520":
                            peek += 5
                            continue
                        if peek + 3 <= length and text[peek : peek + 3].lower() == "%20":
                            peek += 3
                            continue
                    break
                if peek < length:
                    p_ch = text[peek]
                    if p_ch == "=" or (p_ch == ":" and not text.startswith("://", peek)):
                        end = peek + 1
                        continue
                    if p_ch == "%":
                        p_pd = _pct_delim_code(text, peek, length)
                        if p_pd is not None and p_pd[0] in ("3d", "3a"):
                            end = peek + p_pd[1]
                            continue
                break
            if pd is not None and pd[0] in ("23", "26", "2c", "3b"):
                break
            if pd is not None:
                end += pd[1]
                continue
        end += 1
    return end > start and _contains_sensitive_kv_key(text, start, end, length)


def _redact_url_userinfo(text: str) -> str:
    if "//" not in text:
        return text
    out: list[str] = []
    pos = 0
    dbl_slash_checked_until = 0
    length = len(text)
    allow_pct = "%" in text
    cached_nl = -2
    line_end = length
    while pos < length:
        slash_idx = text.find("//", pos)
        if slash_idx == -1:
            out.append(text[pos:])
            break
        red_probe = slash_idx
        while red_probe > pos and text[red_probe - 1] in " \t":
            red_probe -= 1
        if red_probe >= len(REDACTED) and red_probe >= pos and text.startswith(REDACTED, red_probe - len(REDACTED)):
            if not (
                text.startswith("//=://", slash_idx) and _has_sensitive_kv_after_dbl_slash(text, slash_idx + 6, length)
            ):
                smug_end = _consume_redacted_smuggled(text, red_probe)
                if smug_end > slash_idx:
                    out.append(text[pos:red_probe])
                    pos = smug_end
                    continue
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
        if not started_redacted:
            ws_probe = auth_start
            while ws_probe < length and text[ws_probe] in " \t":
                ws_probe += 1
            if ws_probe > auth_start and text.startswith(REDACTED, ws_probe):
                started_redacted = True
                auth_start = ws_probe
                out.append(text[slashes_end:ws_probe])
                scan = ws_probe
        slash_after_colon_or_red = False
        redacted_smug_end = -1
        saw_space = False

        if started_redacted:
            r_end = auth_start + len(REDACTED)
            scan = r_end
            att_end = _scan_attached_after_redacted(text, scan, length)
            if att_end > scan:
                att_tok = text[scan:att_end]
                if _is_secret_key_name(att_tok)[0] or _looks_like_smuggled_secret(att_tok):
                    rhs_end = _consume_smug_rhs(text, att_tok, att_end, length, "%" in text)
                    if rhs_end > att_end:
                        att_end = rhs_end
                redacted_smug_end = att_end
                scan = att_end
                ws_sl = scan
                while ws_sl < length and text[ws_sl] in " \t":
                    ws_sl += 1
                if ws_sl > scan and text.startswith("//", ws_sl):
                    smug_tail = _consume_redacted_smuggled(text, scan, chained=True)
                    if smug_tail > scan:
                        redacted_smug_end = smug_tail
                        scan = smug_tail
            # Handle repeated [REDACTED] separated by ":", "/", "=", or whitespace.
            while scan < length:
                ch = text[scan]
                if ch in (":", "/", "="):
                    if ch == ":":
                        has_colon = True
                    elif ch == "/":
                        has_slash = True
                        slash_after_colon_or_red = True
                    scan += 1
                    ws_after_sep = scan
                    while scan < length and text[scan] in " \t":
                        scan += 1
                    if text.startswith(REDACTED, scan):
                        scan += len(REDACTED)
                        redacted_smug_end = scan
                        att_end = _scan_attached_after_redacted(text, scan, length)
                        if att_end > scan:
                            redacted_smug_end = att_end
                            scan = att_end
                        continue
                    smug_start = scan
                    while scan < length and text[scan] not in "\n\"'<>;|&?,)} \t":
                        if text[scan] == "@":
                            last_at = scan
                            scan += 1
                            continue
                        if text[scan] == "/" and scan + 1 < length and text[scan + 1] == "/":
                            break
                        scan += 1
                    scan = _back_up_escaped_quote_bs(text, smug_start, scan, length)
                    if last_at != -1:
                        break
                    tok = text[smug_start:scan]
                    tok_end = _trim_trailing_punct(text, smug_start, scan)
                    tok_trimmed = text[smug_start:tok_end]
                    if scan > smug_start:
                        if not tok_trimmed or (
                            smug_start > ws_after_sep
                            and (_NEXT_KV_OR_FLAG_RE.match(tok) or _is_prose_word(tok_trimmed))
                        ):
                            scan = ws_after_sep
                            break
                        redacted_smug_end = tok_end if tok_end > smug_start else scan
                        tok_key = tok_trimmed.lstrip("/")
                        if _is_secret_key_name(tok_key)[0] or _looks_like_smuggled_secret(tok_key):
                            rhs_end = _consume_smug_rhs(text, tok_key, redacted_smug_end, length, "%" in text)
                            if rhs_end > redacted_smug_end:
                                redacted_smug_end = rhs_end
                                if redacted_smug_end < length:
                                    att_next = _scan_attached_after_redacted(text, redacted_smug_end, length)
                                    if att_next > redacted_smug_end:
                                        redacted_smug_end = _consume_redacted_smuggled(text, att_next, chained=True)
                        scan = redacted_smug_end
                        continue
                    scan = ws_after_sep
                    break
                if ch in " \t":
                    saw_space = True
                    ws_start = scan
                    while scan < length and text[scan] in " \t":
                        scan += 1
                    if text.startswith(REDACTED, scan):
                        scan += len(REDACTED)
                        redacted_smug_end = scan
                        att_end = _scan_attached_after_redacted(text, scan, length)
                        if att_end > scan:
                            redacted_smug_end = att_end
                            scan = att_end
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
                    scan = _back_up_escaped_quote_bs(text, tok_start, scan, length)
                    if last_at != -1:
                        break
                    tok = text[tok_start:scan]
                    tok_end = _trim_trailing_punct(text, tok_start, scan)
                    tok_trimmed = text[tok_start:tok_end]
                    if tok_trimmed and not _NEXT_KV_OR_FLAG_RE.match(tok) and not _is_prose_word(tok_trimmed):
                        redacted_smug_end = tok_end
                        scan = tok_end
                        continue
                    scan = ws_start
                    break
                if ch == "@":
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
                break
            if ch == "/":
                if scan + 1 < length and text[scan + 1] == "/":
                    break
                if (
                    has_colon
                    or started_redacted
                    or (auth_start + 1 < length and text[auth_start] == "=" and text[auth_start + 1] != "=")
                ):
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
            userinfo = text[auth_start:last_at]
            after_at_end = scan
            after_at = text[last_at + 1 : after_at_end]
            if after_at.startswith("/") or (started_redacted and after_at and not _is_host_like(after_at)):
                trim_end = _trim_trailing_punct(text, last_at + 1, after_at_end)
                next_pos = trim_end if trim_end > last_at + 1 else after_at_end
                if started_redacted:
                    if after_at and (_is_secret_key_name(after_at)[0] or _looks_like_smuggled_secret(after_at)):
                        rhs_end = _consume_smug_rhs(text, after_at, next_pos, length, "%" in text)
                        if rhs_end > next_pos:
                            next_pos = rhs_end
                    next_pos = _consume_redacted_smuggled(text, next_pos)
                    if next_pos < length and text[next_pos] == "%":
                        att_next = _scan_attached_after_redacted(text, next_pos, length)
                        if att_next > next_pos:
                            next_pos = att_next
                out.append(REDACTED)
                pos = next_pos
                continue
            if userinfo == REDACTED and not has_slash and not has_colon and not saw_space:
                if after_at and not _is_host_like(after_at):
                    trim_end = _trim_trailing_punct(text, last_at + 1, after_at_end)
                    next_pos = trim_end if trim_end > last_at + 1 else after_at_end
                    out.append(REDACTED)
                    pos = _consume_redacted_smuggled(text, next_pos)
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
            redacted_smug_end = _back_up_escaped_quote_bs(text, auth_start, redacted_smug_end, length)
            out.append(REDACTED)
            pos = redacted_smug_end
            continue

        segment = text[auth_start:scan]
        # Catch malformed //=<secret> (e.g. url=//=<S> or //=<S>) without '@'.
        if segment.startswith("=") and not started_redacted and len(segment) >= 2:
            val_start = auth_start + 1
            if text.startswith(REDACTED, val_start):
                red_end = val_start + len(REDACTED)
                if text.startswith("//=://", red_end) and _has_sensitive_kv_after_dbl_slash(text, red_end + 6, length):
                    smug_end = red_end
                elif allow_pct:
                    if cached_nl != -1 and val_start > cached_nl:
                        cached_nl = text.find("\n", val_start)
                        line_end = length if cached_nl == -1 else cached_nl
                    smug_end = _consume_header_redacted_tail(text, red_end, line_end, allow_pct=True)
                else:
                    smug_end = _consume_redacted_smuggled(text, red_end)
                out.append("=")
                out.append(REDACTED)
                pos = smug_end
                continue
            if text[val_start] != "=" and text[val_start] not in " \t\n\"'<>;|&?,)}":
                trim_end = _trim_trailing_punct(text, val_start, scan)
                val_end = trim_end if trim_end > val_start else scan
                val_tok = text[val_start:val_end]
                if (
                    val_tok.lower() not in _NON_SECRET_SENTINELS
                    and not (
                        val_tok == ":"
                        and text.startswith("//", val_end)
                        and _has_sensitive_kv_after_dbl_slash(text, val_end + 2, length)
                    )
                    and not _contains_sensitive_kv_key(text, val_start, val_end, length)
                ):
                    if cached_nl != -1 and val_end > cached_nl:
                        cached_nl = text.find("\n", val_end)
                        line_end = length if cached_nl == -1 else cached_nl
                    if allow_pct:
                        smug_end = _consume_header_redacted_tail(text, val_end, line_end, allow_pct=True)
                    else:
                        smug_end = _consume_redacted_smuggled(text, val_end)
                    if (
                        val_tok == ":"
                        and text.startswith("//", val_end)
                        and smug_end < line_end
                        and smug_end >= dbl_slash_checked_until
                    ):
                        next_dbl = text.find("//=", smug_end, line_end)
                        tail_limit = line_end if next_dbl == -1 else next_dbl
                        out.append("=")
                        tail_out: list[str] = []
                        pos, _, dbl_slash_checked_until = _apply_auth_tail_after_redacted(
                            text,
                            val_start,
                            val_start,
                            smug_end,
                            tail_limit,
                            dbl_slash_checked_until,
                            allow_pct,
                            tail_out,
                            val_start,
                            check_start_filter=False,
                            skip_kv_boundary=True,
                            stop_on_digest=False,
                        )
                        if (
                            not allow_pct
                            and pos == smug_end
                            and pos < tail_limit
                            and text[pos].isalnum()
                            and tail_out
                            and tail_out[-1] == REDACTED
                        ):
                            tail_out.append(" ")
                        if pos < tail_limit and dbl_slash_checked_until < tail_limit:
                            pos, adv_checked = _advance_scheme_redacted_tail(
                                text, pos, tail_limit, line_end, allow_pct, tail_out
                            )
                            dbl_slash_checked_until = max(dbl_slash_checked_until, pos, adv_checked)
                        out.extend(tail_out)
                        continue
                    out.append("=")
                    out.append(REDACTED)
                    if smug_end < length and text[smug_end].isalnum() and not allow_pct:
                        out.append(" ")
                    pos = smug_end
                    continue

        # Catch malformed scheme://:/pw and scheme://nonhost:/pw without '@'.
        if has_colon and ":/" in segment and not started_redacted:
            left_part, right_part = segment.split(":/", 1)
            if right_part and not right_part.startswith("/") and not right_part.startswith(REDACTED):
                if (left_part == "" or not _is_host_like(left_part)) and not _contains_sensitive_kv_key(
                    text, auth_start, scan, length
                ):
                    trim_end = _trim_trailing_punct(text, auth_start, scan)
                    out.append(REDACTED)
                    pos = trim_end if trim_end > auth_start else scan
                    continue

        # Check encoded '@' (%40) in authority when ':' preceded it.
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


def _redact_pct_slash_chains(text: str) -> str:
    if "%" not in text or REDACTED not in text:
        return text
    out: list[str] | None = None
    last_flush = 0
    pos = 0
    length = len(text)
    while pos < length:
        idx = text.find(REDACTED, pos)
        if idx == -1:
            break
        after = idx + len(REDACTED)
        ws1 = _skip_ws_or_pct_sp(text, after, length)
        sl_end = -1
        if ws1 + 10 <= length and text[ws1 : ws1 + 10].lower() == "%252f%252f":
            sl_end = ws1 + 10
        elif ws1 + 6 <= length and text[ws1 : ws1 + 6].lower() == "%2f%2f":
            sl_end = ws1 + 6
        if sl_end != -1:
            ws2 = _skip_ws_or_pct_sp(text, sl_end, length)
            if text.startswith(REDACTED, ws2):
                nl = text.find("\n", ws2)
                line_end = length if nl == -1 else nl
                smug_end = _consume_header_redacted_tail(
                    text, ws2 + len(REDACTED), line_end, allow_pct=True, chained=True
                )
                if out is None:
                    out = []
                out.append(text[last_flush:after])
                last_flush = smug_end
                pos = smug_end
                continue
        pos = after
    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


def _scan_smug_token(text: str, start: int, length: int) -> int:
    scan = start
    saw_non_eq = False
    while scan < length:
        ch = text[scan]
        if ch == "[" and text.startswith(REDACTED, scan):
            if saw_non_eq and text[scan - 1] == "=":
                break
            saw_non_eq = True
            scan += len(REDACTED)
            continue
        if ch in _SMUG_STOP_CHARS or ch == "]":
            break
        if scan > start and ch in ",/%" and _starts_with_kv_boundary(text, scan, length, True):
            break
        if ch != "=":
            saw_non_eq = True
        scan += 1
    return scan


def _is_mixed_slash_seg(seg: str) -> bool:
    return (
        len(seg) >= 3
        and "." not in seg
        and ":" not in seg
        and any("A" <= ch <= "Z" for ch in seg)
        and any("a" <= ch <= "z" for ch in seg)
        and any("0" <= ch <= "9" for ch in seg)
        and _TITLE_DIGITS_RE.fullmatch(seg) is None
    )


def _looks_like_smuggled_secret(tok: str) -> bool:
    if not tok:
        return False
    pre_strip = tok.rstrip(".,;")
    pre_low = pre_strip.lower()
    has_frag = "#" in pre_strip or "%23" in pre_low or "%2523" in pre_low
    if (pre_strip.endswith(":") or pre_low.endswith(("%3a", "%253a"))) and not has_frag:
        return False
    core = pre_strip.rstrip(":")
    if not core or len(core) < 5:
        return False
    low = core.lower()
    if core.startswith("[REDACTED") or low.startswith(("http://", "https://")) or (core.endswith(":") and not has_frag):
        return False
    if REDACTED in core:
        core = core.replace(REDACTED, "")
        low_tmp = core.lower()
        for q_pair in ("%2522%2522", "%2527%2527", "%22%22", "%27%27"):
            if q_pair in low_tmp:
                core = re.sub(q_pair, "", core, flags=re.IGNORECASE)
                low_tmp = core.lower()
        if not core or len(core) < 5:
            return False
        low = core.lower()
        has_frag = "#" in core or "%23" in low or "%2523" in low
        if (core.endswith(":") or low.endswith(("%3a", "%253a"))) and not has_frag:
            return False
    if _is_cli_flag(core):
        return False
    if low in _PROSE_STOPWORDS or low in _NON_SECRET_SENTINELS or low in _COMMON_NON_SECRET_ALNUM:
        return False
    stripped_eq = core.rstrip("=")
    if "=" in stripped_eq:
        return False
    if "#" in core:
        return any(_looks_like_smuggled_secret(seg) for seg in core.split("#") if seg)
    if "%" in core and any(m in low for m in ("%2f", "%252f", "%3a", "%253a", "%3d", "%253d")):
        pct_core = core
        if len(pct_core) > 10 and low.startswith(("%2522", "%2527")) and low.endswith(low[:5]):
            pct_core = pct_core[5:-5]
        elif len(pct_core) > 6 and low.startswith(("%22", "%27")) and low.endswith(low[:3]):
            pct_core = pct_core[3:-3]
        pct_low = pct_core.lower()
        raw_parts = [seg for seg in _AUTH_TAIL_PCT_SEG_SPLIT_RE.split(pct_core) if seg and seg != REDACTED]
        parts: list[str] = []
        for seg in raw_parts:
            seg_low = seg.lower()
            if len(seg) > 10 and seg_low.startswith(("%2522", "%2527")) and seg_low.endswith(seg_low[:5]):
                seg = seg[5:-5]
            elif len(seg) > 6 and seg_low.startswith(("%22", "%27")) and seg_low.endswith(seg_low[:3]):
                seg = seg[3:-3]
            if seg:
                parts.append(seg)
        if any(len(seg) >= 5 and not seg.startswith("[REDACTED") and _looks_like_smuggled_secret(seg) for seg in parts):
            return True
        if (
            ("%2f" in pct_low or "%252f" in pct_low)
            and len(pct_core) >= 7
            and "." not in pct_core
            and any(_is_mixed_slash_seg(seg) for seg in parts)
        ):
            return True
        return False
    has_upper = False
    has_lower = False
    has_digit = False
    for ch in core:
        if "A" <= ch <= "Z":
            has_upper = True
            if has_lower and has_digit:
                break
        elif "a" <= ch <= "z":
            has_lower = True
            if has_upper and has_digit:
                break
        elif "0" <= ch <= "9":
            has_digit = True
            if has_upper and has_lower:
                break
    if "/" in core:
        return (
            len(core) >= 16
            and "." not in core
            and has_upper
            and has_lower
            and has_digit
            and bool(_B64_CHARS_RE.fullmatch(core))
        ) or (
            len(core) >= 7
            and "." not in core
            and bool(_B64_CHARS_RE.fullmatch(core.lstrip("/")))
            and any(_is_mixed_slash_seg(seg) for seg in core.split("/"))
        )
    if not has_digit and core.endswith(("Error", "Exception", "Warning")):
        return False
    if has_upper and has_lower and has_digit and not ("." in core and ":" in core):
        return True
    if has_digit and (has_upper or has_lower) and len(core) >= 6 and "." not in core and ":" not in core:
        return True
    if len(core) >= 8 and has_upper and has_lower and not any(ch in "./:_" for ch in core):
        upper_count = 0
        lower_count = 0
        for ch in core:
            if "A" <= ch <= "Z":
                upper_count += 1
            elif "a" <= ch <= "z":
                lower_count += 1
            if upper_count >= 2 and lower_count >= 2:
                return True
    if (
        len(core) >= 8
        and core.isascii()
        and core.isalpha()
        and core.islower()
        and any(stem in core for stem in ("secret", "passwd", "passw", "apikey", "privkey", "tok"))
    ):
        return True
    if (
        len(core) >= 8
        and core.endswith("=")
        and stripped_eq
        and (has_upper or has_digit or "+" in core or "/" in core or "-" in core or core.endswith("=="))
        and _B64_CHARS_RE.fullmatch(core)
    ):
        return True
    if core.count(".") == 2:
        p1, p2, p3 = core.split(".")
        if (
            len(p1) >= 6
            and len(p2) >= 6
            and len(p3) >= 6
            and _JWT_SEG_RE.fullmatch(p1)
            and _JWT_SEG_RE.fullmatch(p2)
            and _JWT_SEG_RE.fullmatch(p3)
        ):
            return True
    return False


def _skip_ws(text: str, pos: int, end: int) -> int:
    while pos < end and text[pos] in " \t":
        pos += 1
    return pos


def _skip_ws_or_pct_sp(text: str, pos: int, end: int) -> int:
    while pos < end:
        ch = text[pos]
        if ch in " \t":
            pos += 1
            continue
        if ch == "%":
            if pos + 5 <= end and text[pos : pos + 5].lower() == "%2520":
                pos += 5
                continue
            if pos + 3 <= end and text[pos : pos + 3].lower() == "%20":
                pos += 3
                continue
        break
    return pos


def _match_pct_quote(text: str, pos: int, limit: int) -> tuple[str, int] | None:
    ch = text[pos]
    if ch in ('"', "'"):
        return ch, 1
    if ch == "%":
        if pos + 5 <= limit:
            sub5 = text[pos : pos + 5].lower()
            if sub5 == "%2522":
                return '"', 5
            if sub5 == "%2527":
                return "'", 5
        if pos + 3 <= limit:
            sub3 = text[pos : pos + 3].lower()
            if sub3 == "%22":
                return '"', 3
            if sub3 == "%27":
                return "'", 3
    return None


def _find_pct_kv_end(text: str, start: int, limit: int) -> int:
    scan = start
    while scan < limit:
        if text[scan] == "%":
            if scan + 3 <= limit and text[scan : scan + 3].lower() in ("%26", "%20", "%3b", "%23"):
                break
            if scan + 5 <= limit and text[scan : scan + 5].lower() in ("%2526", "%2520", "%253b", "%2523"):
                break
        scan += 1
    return scan


def _is_pct_cookie_boundary(text: str, pos: int, limit: int) -> bool:
    if pos >= limit:
        return True
    ch = text[pos]
    if ch in "\n\"'&<>}":
        return True
    if ch == "%":
        if pos + 3 <= limit and text[pos : pos + 3].lower() in ("%26", "%22", "%27"):
            return True
        if pos + 5 <= limit and text[pos : pos + 5].lower() in ("%2526", "%2522", "%2527"):
            return True
    return False


def _ends_with_kv_eq(tok: str, allow_pct: bool) -> bool:
    if tok.endswith("="):
        return bool(tok.rstrip("="))
    if allow_pct:
        low = tok.lower()
        if low.endswith("%3d"):
            return len(low) > 3
        if low.endswith("%253d"):
            return len(low) > 5
    return False


def _is_followed_by_quote_or_redacted(text: str, pos: int, limit: int, allow_pct: bool) -> bool:
    pos = _skip_ws_or_pct_sp(text, pos, limit) if allow_pct else _skip_ws(text, pos, limit)
    if pos >= limit:
        return False
    ch = text[pos]
    if ch in ('"', "'"):
        return True
    if ch == "[" and text.startswith(REDACTED, pos):
        return True
    if allow_pct and ch == "%":
        return _match_pct_quote(text, pos, limit) is not None
    return False


def _consume_in_pct_quote_info(text: str, pos: int, limit: int, quote_ch: str) -> tuple[int, int]:
    while pos < limit:
        if text[pos] == "\n":
            break
        if text[pos] == "\\" and pos + 1 < limit:
            pos += 2
            continue
        if text[pos] == "%":
            if pos + 5 <= limit and text[pos : pos + 5].lower() == "%255c":
                pos += 5
                if pos + 5 <= limit and text[pos : pos + 5].lower() == "%255c":
                    pos += 5
                elif pos < limit:
                    q_esc = _match_pct_quote(text, pos, limit)
                    if q_esc is not None:
                        pos += q_esc[1]
                continue
            if pos + 3 <= limit and text[pos : pos + 3].lower() == "%5c":
                pos += 3
                if pos + 3 <= limit and text[pos : pos + 3].lower() == "%5c":
                    pos += 3
                elif pos < limit:
                    q_esc = _match_pct_quote(text, pos, limit)
                    if q_esc is not None:
                        pos += q_esc[1]
                continue
        q_hit = _match_pct_quote(text, pos, limit)
        if q_hit is not None:
            q_ch, q_len = q_hit
            pos += q_len
            if q_ch == quote_ch:
                return pos, q_len
            continue
        pos += 1
    return pos, 0


def _consume_in_pct_quote(text: str, pos: int, limit: int, quote_ch: str) -> int:
    return _consume_in_pct_quote_info(text, pos, limit, quote_ch)[0]


def _scan_pct_quoted_end(text: str, start: int, limit: int, *, mode: str) -> int:
    pos = start
    is_digest = mode == "digest"
    while pos < limit:
        if not is_digest and text.startswith(REDACTED, pos):
            pos += len(REDACTED)
            continue
        q_hit = _match_pct_quote(text, pos, limit)
        if q_hit is not None:
            if not is_digest or q_hit[1] == 1:
                pre_end = pos
                while pre_end > start:
                    if text[pre_end - 1] in " \t":
                        pre_end -= 1
                    elif pre_end - start >= 5 and text[pre_end - 5 : pre_end].lower() == "%2520":
                        pre_end -= 5
                    elif pre_end - start >= 3 and text[pre_end - 3 : pre_end].lower() == "%20":
                        pre_end -= 3
                    else:
                        break
                pre_low = text[max(start, pre_end - 5) : pre_end].lower()
                if not (pre_low.endswith("=") or pre_low.endswith("%3d") or pre_low.endswith("%253d")):
                    break
            pos = _consume_in_pct_quote(text, pos + q_hit[1], limit, q_hit[0])
            continue
        if is_digest:
            if _is_pct_header_boundary(text, pos, limit, True):
                break
        elif _is_pct_cookie_boundary(text, pos, limit) or text[pos] == "]":
            break
        pos += 1
    return pos


def _scan_pct_cookie_end(text: str, start: int, limit: int) -> int:
    if text.startswith(REDACTED, start):
        pos = start + len(REDACTED)
        after_semi = False
        while pos < limit and not _is_pct_cookie_boundary(text, pos, limit):
            if text[pos] == "]":
                break
            if text.startswith(REDACTED, pos):
                pos += len(REDACTED)
                continue
            if text[pos] == ";":
                pos += 1
                after_semi = True
                continue
            if text[pos] == "%":
                if pos + 3 <= limit and text[pos : pos + 3].lower() == "%3b":
                    pos += 3
                    after_semi = True
                    continue
                if pos + 5 <= limit and text[pos : pos + 5].lower() == "%253b":
                    pos += 5
                    after_semi = True
                    continue
            ws_end = _skip_ws_or_pct_sp(text, pos, limit)
            if ws_end > pos:
                if ws_end >= limit or _is_pct_cookie_boundary(text, ws_end, limit) or text[ws_end] == "]":
                    break
                if text.startswith(REDACTED, ws_end):
                    pos = ws_end + len(REDACTED)
                    continue
                tok_end = _scan_header_tok_end(text, ws_end, limit, True)
                tok = text[ws_end:tok_end]
                tok_low = tok.lower()
                is_kv = (
                    ("=" in tok.rstrip("="))
                    or (tok.endswith("=") and bool(_PLAIN_KV_RE.match(tok)))
                    or ("%3d" in tok_low and bool(_PLAIN_PCT_KV_RE.match(tok)))
                    or ("%253d" in tok_low and bool(_PLAIN_PCT_KV_RE.match(tok)))
                )
                is_hard_stop = (
                    tok_low.endswith((":", "%3a", "%253a"))
                    or tok_low.startswith(("http://", "https://"))
                    or _is_cli_flag(tok)
                )
                if is_kv or (
                    not is_hard_stop
                    and (after_semi or (not _is_header_stop_token(tok, True) and _looks_like_smuggled_secret(tok)))
                ):
                    if is_kv and _ends_with_kv_eq(tok, True):
                        q_start = _skip_ws_or_pct_sp(text, tok_end, limit)
                        q_hit = _match_pct_quote(text, q_start, limit) if q_start < limit else None
                        if q_hit is not None:
                            pos = _consume_in_pct_quote(text, q_start + q_hit[1], limit, q_hit[0])
                            after_semi = False
                            continue
                    pos = tok_end
                    after_semi = tok_low.endswith((";", "%3b", "%253b"))
                    continue
                break
            pos += 1
        if pos < limit and text[pos] != "]":
            if not _is_plain_pct_cookie_qs(text, pos, limit):
                return limit
        return pos
    return _scan_pct_quoted_end(text, start, limit, mode="cookie")


def _is_plain_pct_cookie_qs(text: str, pos: int, limit: int, *, allow_semi: bool = False) -> bool:
    rem = text[pos:limit]
    if not rem:
        return True
    rem_low = rem.lower()
    if rem_low.startswith("&"):
        norm = rem
    elif rem_low.startswith("%26"):
        norm = unquote(rem)
    elif rem_low.startswith("%2526"):
        norm = unquote(unquote(rem))
    elif allow_semi and rem_low.startswith(";"):
        norm = "&" + rem[1:]
    elif allow_semi and rem_low.startswith("%3b"):
        norm = "&" + unquote(rem[3:])
    elif allow_semi and rem_low.startswith("%253b"):
        norm = "&" + unquote(unquote(rem[5:]))
    else:
        return False
    if not norm.startswith("&") or "%" in norm or any(ch in " \t\n\"'`\\/<>@#:{}[]()," for ch in norm):
        return False
    if ";" in norm:
        if not allow_semi:
            return False
        norm = norm.replace(";", "&")
    for pair in norm[1:].split("&"):
        if not pair or "=" not in pair:
            return False
        k, v = pair.split("=", 1)
        if (
            not k
            or "=" in v
            or _is_secret_key_name(k)[0]
            or _looks_like_smuggled_secret(k)
            or _looks_like_smuggled_secret(v)
        ):
            return False
        if ("%" in v or "\\" in v) and _segment_has_smuggled_secret(v, allow_pct=True):
            return False
    return True


def _scan_raw_cookie_redacted_end(text: str, start: int, limit: int) -> int:
    amp = text.find("&", start, limit)
    if "%" in text[start:limit]:
        low = text[start:limit].lower()
        p26 = low.find("%26")
        if p26 != -1 and (amp == -1 or start + p26 < amp):
            amp = start + p26
        p2526 = low.find("%2526")
        if p2526 != -1 and (amp == -1 or start + p2526 < amp):
            amp = start + p2526
    if amp != -1 and _is_plain_pct_cookie_qs(text, amp, limit):
        return amp
    return limit


def _is_pct_header_boundary(text: str, pos: int, limit: int, allow_pct: bool) -> bool:
    if pos >= limit:
        return True
    ch = text[pos]
    if ch in "\n\"'&<>;|,})]":
        return True
    if allow_pct and ch == "%":
        if pos + 5 <= limit and text[pos : pos + 5].lower() in ("%2526", "%253b", "%2523"):
            return True
        if pos + 3 <= limit and text[pos : pos + 3].lower() in ("%26", "%3b", "%23"):
            return True
    return False


def _is_header_stop_token(tok: str, allow_pct: bool, *, val_follows: bool = False) -> bool:
    if not tok:
        return True
    low_raw = tok.lower()
    if low_raw.startswith(("http://", "https://")):
        return True
    core = tok.rstrip('.,;!?)]}"\\')
    if not core or _is_cli_flag(core):
        return True
    low = core.lower()
    has_frag = "#" in core or (allow_pct and ("%23" in low or "%2523" in low))
    if core.endswith(":") and not has_frag:
        return True
    if allow_pct and low.endswith(("%3a", "%253a")) and not has_frag:
        return True
    stripped_eq = core.rstrip("=")
    if "=" in stripped_eq and _PLAIN_KV_RE.match(stripped_eq):
        key_eq = stripped_eq.split("=", 1)[0]
        if key_eq.lower() not in _AUTH_SCHEME_KEYWORDS and (
            _is_secret_key_name(key_eq)[0]
            or _normalize_key_name(key_eq) in _AUTH_DIGEST_PARAM_KEYS
            or _HYPHEN_HDR_NAME_RE.fullmatch(key_eq) is not None
            or not _looks_like_smuggled_secret(key_eq)
        ):
            return True
    if val_follows and _ends_with_kv_eq(core, allow_pct):
        key_part = core.rstrip("=")
        if allow_pct:
            low_k = key_part.lower()
            if low_k.endswith("%253d"):
                key_part = key_part[:-5]
            elif low_k.endswith("%3d"):
                key_part = key_part[:-3]
        if key_part.lower() not in _AUTH_SCHEME_KEYWORDS and (
            not key_part
            or _is_secret_key_name(key_part)[0]
            or _normalize_key_name(key_part) in _AUTH_DIGEST_PARAM_KEYS
            or _HYPHEN_HDR_NAME_RE.fullmatch(key_part) is not None
            or not _looks_like_smuggled_secret(key_part)
        ):
            return True
    if (
        core.endswith("=")
        and not core.endswith("==")
        and _PLAIN_KV_RE.match(core)
        and stripped_eq.lower() not in _AUTH_SCHEME_KEYWORDS
        and (
            _is_secret_key_name(stripped_eq)[0]
            or _normalize_key_name(stripped_eq) in _AUTH_DIGEST_PARAM_KEYS
            or not _looks_like_smuggled_secret(core)
        )
    ):
        return True
    if allow_pct and ("3d" in low) and _PLAIN_PCT_KV_RE.match(core):
        pct_eq = _PLAIN_PCT_KV_RE.match(core)
        if pct_eq is not None:
            sep_len = 5 if low[pct_eq.end() - 5 : pct_eq.end()] == "%253d" else 3
            key_pct = core[: pct_eq.end() - sep_len]
            rhs_pct = core[pct_eq.end() :]
            if _is_secret_key_name(key_pct)[0]:
                return True
            if key_pct.lower() in _AUTH_SCHEME_KEYWORDS:
                return False
            if rhs_pct and _segment_has_smuggled_secret(rhs_pct, True):
                return False
        if ("%3a" in low or "%253a" in low) and _segment_has_smuggled_secret(core, True):
            return False
        return True
    if _is_prose_word(core):
        return True
    if low in _NON_SECRET_SENTINELS and not core.startswith(REDACTED):
        return True
    return False


def _scan_header_tok_end(text: str, pos: int, limit: int, allow_pct: bool) -> int:
    scan = pos
    saw_non_eq = False
    while scan < limit:
        ch = text[scan]
        if ch in " \t\n\"'&<>;|,})]":
            break
        if scan > pos and ch in ",/" and scan + 1 < limit:
            nch = text[scan + 1]
            if (("A" <= nch <= "Z") or ("a" <= nch <= "z") or nch in " \t_\\\"'%") and _starts_with_kv_boundary(
                text, scan, limit, allow_pct
            ):
                break
        if ch == "[" and text.startswith(REDACTED, scan):
            ends_eq = (saw_non_eq and text[scan - 1] == "=") or (
                allow_pct
                and (
                    (scan - pos > 3 and text[scan - 3 : scan].lower() == "%3d")
                    or (scan - pos > 5 and text[scan - 5 : scan].lower() == "%253d")
                )
            )
            if ends_eq:
                break
            saw_non_eq = True
            scan += len(REDACTED)
            continue
        if allow_pct and ch == "%":
            if scan + 3 <= limit and text[scan + 1] in "23":
                c2 = text[scan + 2]
                if c2 in "063bB":
                    sub3 = text[scan : scan + 3].lower()
                    if sub3 in ("%20", "%26", "%3b", "%23"):
                        break
                elif scan > pos and c2 in "cCfF" and text[scan + 1] == "2" and scan + 3 < limit:
                    nch = text[scan + 3]
                    if (
                        ("A" <= nch <= "Z")
                        or ("a" <= nch <= "z")
                        or nch in " \t_\\\"'"
                        or (
                            nch == "%"
                            and scan + 5 < limit
                            and text[scan + 4] == "2"
                            and (
                                text[scan + 5] in "027"
                                or (
                                    text[scan + 5] == "5"
                                    and scan + 7 < limit
                                    and text[scan + 6] == "2"
                                    and text[scan + 7] in "027"
                                )
                            )
                        )
                    ) and _starts_with_kv_boundary(text, scan, limit, True):
                        break
                elif c2 == "5" and scan + 5 <= limit:
                    c4 = text[scan + 4]
                    if c4 in "063bB":
                        sub5 = text[scan : scan + 5].lower()
                        if sub5 in ("%2520", "%2526", "%253b", "%2523"):
                            break
                    elif scan > pos and c4 in "cCfF" and scan + 5 < limit and text[scan + 3] == "2":
                        nch = text[scan + 5]
                        if (
                            ("A" <= nch <= "Z")
                            or ("a" <= nch <= "z")
                            or nch in " \t_\\\"'"
                            or (
                                nch == "%"
                                and scan + 7 < limit
                                and text[scan + 6] == "2"
                                and (
                                    text[scan + 7] in "027"
                                    or (
                                        text[scan + 7] == "5"
                                        and scan + 9 < limit
                                        and text[scan + 8] == "2"
                                        and text[scan + 9] in "027"
                                    )
                                )
                            )
                        ) and _starts_with_kv_boundary(text, scan, limit, True):
                            break
            if scan > pos and text[scan - 1] in "=dD" and _match_pct_quote(text, scan, limit) is not None:
                ends_eq = (saw_non_eq and text[scan - 1] == "=") or (
                    (scan - pos > 3 and text[scan - 3 : scan].lower() == "%3d")
                    or (scan - pos > 5 and text[scan - 5 : scan].lower() == "%253d")
                )
                if ends_eq:
                    break
        if ch != "=":
            saw_non_eq = True
        scan += 1
    return scan


def _strip_kv_sep(sep: str) -> str:
    low = sep.lower()
    start = _skip_ws_or_pct_sp(low, 0, len(low))
    end = len(low)
    while end > start:
        if low[end - 1] in " \t":
            end -= 1
            continue
        if end - start >= 5 and low[end - 5 : end] == "%2520":
            end -= 5
            continue
        if end - start >= 3 and low[end - 3 : end] == "%20":
            end -= 3
            continue
        break
    return low[start:end]


def _match_spaced_kv_sep(text: str, pos: int, limit: int, allow_pct: bool) -> str:
    cur = _skip_ws_or_pct_sp(text, pos, limit) if allow_pct else _skip_ws(text, pos, limit)
    if cur >= limit:
        return ""
    ch = text[cur]
    if ch == "=":
        return "="
    if ch == ":":
        if cur + 3 <= limit and text[cur + 1 : cur + 3] == "//":
            return ""
        return ":"
    if allow_pct and ch == "%":
        if cur + 5 <= limit:
            sub5 = text[cur : cur + 5].lower()
            if sub5 in ("%253d", "%253a"):
                return sub5
        if cur + 3 <= limit:
            sub3 = text[cur : cur + 3].lower()
            if sub3 in ("%3d", "%3a"):
                return sub3
    return ""


def _is_pct_quoted_redacted(tok: str) -> bool:
    if len(tok) > 10 and tok.startswith(("%2522", "%2527")) and tok.endswith(tok[:5]):
        return tok[5:-5] == REDACTED
    if len(tok) > 6 and tok.startswith(("%22", "%27")) and tok.endswith(tok[:3]):
        return tok[3:-3] == REDACTED
    return False


def _is_spaced_kv_key(text: str, tok: str, trim_end: int, limit: int, allow_pct: bool) -> bool:
    sp_sep = _match_spaced_kv_sep(text, trim_end, limit, allow_pct)
    if not sp_sep:
        return False
    key = tok
    if len(key) > 10 and key.startswith(("%2522", "%2527")) and key.endswith(key[:5]):
        key = key[5:-5]
    elif len(key) > 6 and key.startswith(("%22", "%27")) and key.endswith(key[:3]):
        key = key[3:-3]
    if not _KV_KEY_RE.fullmatch(key) or key.lower() in _AUTH_SCHEME_KEYWORDS:
        return False
    if sp_sep in (":", "%3a", "%253a"):
        return (
            _is_secret_key_name(key)[0]
            or not _looks_like_smuggled_secret(key)
            or (_HYPHEN_HDR_NAME_RE.fullmatch(key) is not None)
        )
    return (
        _is_secret_key_name(key)[0]
        or _normalize_key_name(key) in _AUTH_DIGEST_PARAM_KEYS
        or not _looks_like_smuggled_secret(key)
    )


def _consume_orphaned_spaced_kv_rhs(text: str, pos: int, limit: int, allow_pct: bool) -> int:
    sp_sep = _match_spaced_kv_sep(text, pos, limit, allow_pct)
    if not sp_sep:
        return pos
    sep_pos = _skip_ws_or_pct_sp(text, pos, limit) if allow_pct else _skip_ws(text, pos, limit)
    rhs_pos = (
        _skip_ws_or_pct_sp(text, sep_pos + len(sp_sep), limit)
        if allow_pct
        else _skip_ws(text, sep_pos + len(sp_sep), limit)
    )
    if rhs_pos >= limit or text[rhs_pos] == "\n":
        return pos
    ch = text[rhs_pos]
    if ch in ('"', "'"):
        q_m = (_QUOTED_D_RE if ch == '"' else _QUOTED_S_RE).match(text, rhs_pos, limit)
        return q_m.end() if q_m else pos
    if ch == "\\":
        esc_val = _match_escaped_quoted_val(text, rhs_pos)
        if esc_val is not None:
            return min(esc_val[2], limit)
    if allow_pct and ch == "%":
        pq = _match_pct_quote(text, rhs_pos, limit)
        if pq is not None:
            q_ch, q_len = pq
            return _consume_in_pct_quote(text, rhs_pos + q_len, limit, q_ch)
        pd = _pct_delim_code(text, rhs_pos, limit)
        if pd is not None and pd[0] == "5c":
            pq2 = _match_pct_quote(text, rhs_pos + pd[1], limit)
            if pq2 is not None:
                return _consume_in_pct_quote(text, rhs_pos + pd[1] + pq2[1], limit, pq2[0])
    if _is_pct_header_boundary(text, rhs_pos, limit, allow_pct):
        return pos
    raw_end = _scan_header_tok_end(text, rhs_pos, limit, True) if allow_pct else _scan_smug_token(text, rhs_pos, limit)
    rhs_end = _trim_trailing_punct(text, rhs_pos, raw_end)
    return rhs_end if rhs_end > rhs_pos else pos


def _consume_nonempty_quoted_rhs(text: str, pos: int, limit: int, allow_pct: bool) -> int:
    orig_pos = pos
    pos = _skip_ws_or_pct_sp(text, pos, limit) if allow_pct else _skip_ws(text, pos, limit)
    if pos >= limit:
        return orig_pos
    ch = text[pos]
    if ch in ('"', "'"):
        q_m = (_QUOTED_D_RE if ch == '"' else _QUOTED_S_RE).match(text, pos, limit)
        if q_m is not None:
            tok = q_m.group(0)
            has_close = len(tok) >= 2 and tok.endswith(ch)
            inner = tok[1:-1] if has_close else tok[1:]
            if inner:
                return q_m.end()
        return orig_pos
    if allow_pct and ch == "%":
        pq = _match_pct_quote(text, pos, limit)
        if pq is not None:
            q_ch, q_len = pq
            inner_start = pos + q_len
            q_end, close_len = _consume_in_pct_quote_info(text, inner_start, limit, q_ch)
            inner_end = q_end - close_len if close_len > 0 else q_end
            if inner_end > inner_start:
                return q_end
    return orig_pos


def _consume_smug_rhs(text: str, tok: str, pos: int, limit: int, allow_pct: bool) -> int:
    if _ends_with_kv_eq(tok, allow_pct):
        return _consume_nonempty_quoted_rhs(text, pos, limit, allow_pct)
    return _consume_orphaned_spaced_kv_rhs(text, pos, limit, allow_pct)


def _match_quoted_smug_after_sep(text: str, pos: int, limit: int, allow_pct: bool) -> int:
    if pos >= limit:
        return pos
    ch = text[pos]
    if ch in ('"', "'"):
        q_m = (_QUOTED_D_RE if ch == '"' else _QUOTED_S_RE).match(text, pos, limit)
        if q_m is not None:
            tok = q_m.group(0)
            has_close = len(tok) >= 2 and tok.endswith(ch)
            inner = tok[1:-1] if has_close else tok[1:]
            if inner and _segment_has_smuggled_secret(inner, allow_pct, in_quotes=True):
                return q_m.end()
        return pos
    if allow_pct and ch == "%":
        pq = _match_pct_quote(text, pos, limit)
        if pq is not None:
            q_ch, q_len = pq
            inner_start = pos + q_len
            q_end, close_len = _consume_in_pct_quote_info(text, inner_start, limit, q_ch)
            inner_end = q_end - close_len if close_len > 0 else q_end
            inner = text[inner_start:inner_end]
            if inner and _segment_has_smuggled_secret(inner, True, in_quotes=True):
                return q_end
    return pos


def _is_non_hdr_at_slash_smug(
    text: str, tok_start: int, tok_after: str, trim_end: int, limit: int, allow_pct: bool
) -> bool:
    if text[tok_start] != "@":
        return False
    low_after = tok_after.lower()
    if "/" not in tok_after and not (allow_pct and ("%2f" in low_after or "%252f" in low_after)):
        return False
    ws_after = _skip_ws_or_pct_sp(text, trim_end, limit) if allow_pct else _skip_ws(text, trim_end, limit)
    if ws_after <= trim_end or ws_after >= limit:
        return False
    if text[ws_after] in ('"', "'"):
        return False
    km = _KV_RE.match(text, ws_after, limit)
    if km is not None and (
        _is_secret_key_name(km.group(2))[0] or _normalize_key_name(km.group(2)) in _AUTH_DIGEST_PARAM_KEYS
    ):
        return False
    nxt_end = _scan_header_tok_end(text, ws_after, limit, allow_pct)
    nxt_trim = _trim_trailing_punct(text, ws_after, nxt_end)
    if nxt_trim <= ws_after:
        return False
    nxt_tok = text[ws_after:nxt_trim]
    if _is_header_stop_token(
        nxt_tok, allow_pct, val_follows=_is_followed_by_quote_or_redacted(text, nxt_trim, limit, allow_pct)
    ):
        return False
    if nxt_tok.lower() in _AUTH_SCHEME_KEYWORDS:
        return True
    if _is_spaced_kv_key(text, nxt_tok, nxt_trim, limit, allow_pct):
        if nxt_tok.lower() in _AUTH_TAIL_EXTRA_STOPWORDS:
            rhs_end = _consume_orphaned_spaced_kv_rhs(text, nxt_trim, limit, allow_pct)
            if rhs_end > nxt_trim and _segment_has_smuggled_secret(text[nxt_trim:rhs_end], allow_pct):
                return True
        return False
    return _looks_like_smuggled_secret(nxt_tok) or _segment_has_smuggled_secret(nxt_tok, allow_pct)


def _consume_header_redacted_tail(
    text: str, pos: int, limit: int, *, allow_pct: bool, chained: bool = False, preserve_auth_tail: bool = False
) -> int:
    while pos < limit:
        # Handle tokens/separators directly attached to [REDACTED] without whitespace.
        while pos < limit and not _is_pct_header_boundary(text, pos, limit, allow_pct):
            ch = text[pos]
            if ch in " \t":
                break
            if ch == "/" and _starts_with_kv_boundary(text, pos, limit, allow_pct):
                break
            if (
                ch == ":"
                and pos + 1 < limit
                and text[pos + 1] == "/"
                and _starts_with_kv_boundary(text, pos + 1, limit, allow_pct)
            ):
                break
            if allow_pct and ch == "%" and _starts_with_kv_boundary(text, pos, limit, True):
                break
            if allow_pct and ch == "%":
                if pos + 3 <= limit and text[pos : pos + 3].lower() == "%20":
                    break
                if pos + 5 <= limit and text[pos : pos + 5].lower() == "%2520":
                    break
            if ch == ":" and (pos + 1 >= limit or text[pos + 1] in " \t\n"):
                break
            if ch == "[" and text.startswith(REDACTED, pos):
                pos += len(REDACTED)
                chained = True
                continue
            if ch in "/@=:#":
                sep_end = pos + 1
                while sep_end < limit and text[sep_end] in "/@=:#":
                    sep_end += 1
                q_att_end = _match_quoted_smug_after_sep(text, sep_end, limit, allow_pct)
                if q_att_end > sep_end:
                    pos = q_att_end
                    chained = True
                    continue
                raw_end = _scan_header_tok_end(text, pos + 1, limit, allow_pct)
                trim_end = _trim_trailing_punct(text, pos + 1, raw_end)
                if trim_end <= pos + 1:
                    break
                att_tok = text[pos + 1 : trim_end]
                if _looks_like_smuggled_secret(att_tok) or _ends_with_kv_eq(att_tok, allow_pct):
                    rhs_end = _consume_smug_rhs(text, att_tok, trim_end, limit, allow_pct)
                    if rhs_end > trim_end:
                        trim_end = rhs_end
                pos = trim_end
                chained = True
                continue
            if allow_pct and ch == "%":
                sep_end = pos
                while sep_end < limit and text[sep_end] == "%":
                    if sep_end + 5 <= limit and text[sep_end : sep_end + 5].lower() in ("%253d", "%253a", "%252f"):
                        sep_end += 5
                    elif sep_end + 3 <= limit and text[sep_end : sep_end + 3].lower() in ("%3d", "%3a", "%2f"):
                        sep_end += 3
                    else:
                        break
                if sep_end > pos:
                    q_att_end = _match_quoted_smug_after_sep(text, sep_end, limit, allow_pct)
                    if q_att_end > sep_end:
                        pos = q_att_end
                        chained = True
                        continue
            raw_end = _scan_header_tok_end(text, pos, limit, allow_pct)
            raw_end = _back_up_escaped_quote_bs(text, pos, raw_end, limit)
            trim_end = _trim_trailing_punct(text, pos, raw_end)
            if trim_end <= pos:
                break
            att_tok = text[pos:trim_end]
            if _looks_like_smuggled_secret(att_tok) or _ends_with_kv_eq(att_tok, allow_pct):
                rhs_end = _consume_smug_rhs(text, att_tok, trim_end, limit, allow_pct)
                if rhs_end > trim_end:
                    trim_end = rhs_end
            pos = trim_end
            chained = True

        if _is_pct_header_boundary(text, pos, limit, allow_pct):
            is_frag = pos < limit and (
                text[pos] == "#"
                or (
                    allow_pct
                    and text[pos] == "%"
                    and text[pos : min(limit, pos + 5)].lower().startswith(("%23", "%2523"))
                )
            )
            if (
                (chained or (not preserve_auth_tail and is_frag))
                and pos < limit
                and not _starts_with_kv_boundary(text, pos, limit, allow_pct)
            ):
                v_after = _skip_auth_tail_delim(text, pos, limit, allow_pct)
                if v_after > pos and v_after < limit:
                    q_end = _match_quoted_smug_after_sep(text, v_after, limit, allow_pct)
                    if q_end > v_after:
                        chained = True
                        pos = q_end
                        continue
                    raw_d = _scan_header_tok_end(text, v_after, limit, allow_pct)
                    trim_d = _trim_trailing_punct(text, v_after, raw_d)
                    if trim_d > v_after:
                        d_tok = text[v_after:trim_d]
                        d_vf = _is_followed_by_quote_or_redacted(text, trim_d, limit, allow_pct)
                        if (
                            not _is_header_stop_token(d_tok, allow_pct, val_follows=d_vf)
                            and not _is_spaced_kv_key(text, d_tok, trim_d, limit, allow_pct)
                            and (_looks_like_smuggled_secret(d_tok) or _segment_has_smuggled_secret(d_tok, allow_pct))
                        ):
                            rhs_d = _consume_smug_rhs(text, d_tok, trim_d, limit, allow_pct)
                            chained = True
                            pos = rhs_d if rhs_d > trim_d else trim_d
                            continue
            break
        ws_end = _skip_ws_or_pct_sp(text, pos, limit) if allow_pct else _skip_ws(text, pos, limit)
        if ws_end == pos or ws_end >= limit or _is_pct_header_boundary(text, ws_end, limit, allow_pct):
            break
        tok_start = ws_end
        probe = tok_start
        while probe < limit:
            if text[probe] in "/@=:":
                probe += 1
                continue
            if allow_pct and text[probe] == "%":
                if probe + 5 <= limit and text[probe : probe + 5].lower() in ("%253d", "%253a", "%252f"):
                    probe += 5
                    continue
                if probe + 3 <= limit and text[probe : probe + 3].lower() in ("%3d", "%3a", "%2f"):
                    probe += 3
                    continue
            break
        if text.startswith(REDACTED, probe):
            chained = True
            pos = probe + len(REDACTED)
            continue
        if probe > tok_start and probe < limit:
            ws_after = _skip_ws_or_pct_sp(text, probe, limit) if allow_pct else _skip_ws(text, probe, limit)
            if ws_after > probe and ws_after < limit:
                if text.startswith(REDACTED, ws_after):
                    chained = True
                    pos = ws_after + len(REDACTED)
                    continue
                sep_tok = text[tok_start:probe].lower()
                is_sep = sep_tok in (
                    "=",
                    ":",
                    "@",
                    "/",
                    "//",
                    ":/",
                    ":%2f",
                    ":%252f",
                    "%3a/",
                    "%3a%2f",
                    "%253a/",
                    "%253a%2f",
                    "%253a%252f",
                    "%3d",
                    "%253d",
                    "%3a",
                    "%253a",
                    "%2f",
                    "%252f",
                    "%2f%2f",
                    "%252f%252f",
                )
                if is_sep:
                    q_smug_end = _match_quoted_smug_after_sep(text, ws_after, limit, allow_pct)
                    if q_smug_end > ws_after:
                        chained = True
                        pos = q_smug_end
                        continue
                if is_sep and not _is_pct_header_boundary(text, ws_after, limit, allow_pct):
                    raw_after = _scan_header_tok_end(text, ws_after, limit, allow_pct)
                    trim_after = _trim_trailing_punct(text, ws_after, raw_after)
                    if trim_after > ws_after:
                        next_tok = text[ws_after:trim_after]
                        val_follows_next = _is_followed_by_quote_or_redacted(text, trim_after, limit, allow_pct)
                        if (
                            not (allow_pct and _is_pct_quoted_redacted(next_tok))
                            and not _is_header_stop_token(next_tok, allow_pct, val_follows=val_follows_next)
                            and not _is_spaced_kv_key(text, next_tok, trim_after, limit, allow_pct)
                            and (
                                _looks_like_smuggled_secret(next_tok)
                                or _segment_has_smuggled_secret(next_tok, allow_pct)
                            )
                        ):
                            chained = True
                            rhs_end = _consume_smug_rhs(text, next_tok, trim_after, limit, allow_pct)
                            if rhs_end > trim_after:
                                trim_after = rhs_end
                            pos = trim_after
                            continue
                        if not (allow_pct and _is_pct_quoted_redacted(next_tok)) and not _is_header_stop_token(
                            next_tok, allow_pct, val_follows=val_follows_next
                        ):
                            sp2 = _match_spaced_kv_sep(text, trim_after, limit, allow_pct)
                            if sp2:
                                sp2_pos = (
                                    _skip_ws_or_pct_sp(text, trim_after, limit)
                                    if allow_pct
                                    else _skip_ws(text, trim_after, limit)
                                )
                                rhs2_start = (
                                    _skip_ws_or_pct_sp(text, sp2_pos + len(sp2), limit)
                                    if allow_pct
                                    else _skip_ws(text, sp2_pos + len(sp2), limit)
                                )
                                q2 = _match_quoted_smug_after_sep(text, rhs2_start, limit, allow_pct)
                                if q2 > rhs2_start:
                                    chained = True
                                    pos = q2
                                    continue
                        if allow_pct and next_tok.lower().endswith(("%3d", "%253d")) and val_follows_next:
                            after_eq = _skip_ws_or_pct_sp(text, trim_after, limit)
                            pq = _match_pct_quote(text, after_eq, limit) if after_eq < limit else None
                            if pq is not None:
                                q_end2 = _consume_in_pct_quote(text, after_eq + pq[1], limit, pq[0])
                                if q_end2 < limit and text[q_end2] == "=":
                                    rhs3_end = _scan_header_tok_end(text, q_end2 + 1, limit, allow_pct)
                                    rhs3_trim = _trim_trailing_punct(text, q_end2 + 1, rhs3_end)
                                    if rhs3_trim > q_end2 + 1 and _looks_like_smuggled_secret(
                                        text[q_end2 + 1 : rhs3_trim]
                                    ):
                                        chained = True
                                        pos = rhs3_trim
                                        continue
                        emp_tok = next_tok.rstrip("#")
                        if emp_tok in ('""', "''", "%22%22", "%27%27", "%2522%2522", "%2527%2527"):
                            emp_end = ws_after + len(emp_tok)
                            after_emp = _skip_auth_tail_delim(text, emp_end, limit, allow_pct)
                            if after_emp > emp_end and after_emp < limit:
                                q_emp = _match_quoted_smug_after_sep(text, after_emp, limit, allow_pct)
                                if q_emp > after_emp:
                                    chained = True
                                    pos = q_emp
                                    continue
        if probe > tok_start:
            raw_end = _scan_header_tok_end(text, tok_start, limit, allow_pct)
            trim_end = _trim_trailing_punct(text, tok_start, raw_end)
            if trim_end <= probe:
                break
            tok_after = text[probe:trim_end]
            val_follows = _is_followed_by_quote_or_redacted(text, trim_end, limit, allow_pct)
            tok_after_stop = tok_after
            if (
                tok_after.endswith(REDACTED)
                and len(tok_after) > len(REDACTED)
                and tok_after[: -len(REDACTED)].lower().endswith((":", "%3a", "%253a"))
            ):
                tok_after_stop = tok_after[: -len(REDACTED)]
            if (
                _is_header_stop_token(tok_after_stop, allow_pct, val_follows=val_follows)
                and not _is_non_hdr_at_slash_smug(text, tok_start, tok_after, trim_end, limit, allow_pct)
            ) or _is_spaced_kv_key(text, tok_after, trim_end, limit, allow_pct):
                break
            full_tok = text[tok_start:trim_end]
            sep_low = text[tok_start:probe].lower()
            is_chain_sep = (
                chained
                or text[tok_start] in "@=:"
                or text.startswith("//", tok_start)
                or (allow_pct and sep_low in ("%3d", "%253d", "%3a", "%253a", "%2f%2f", "%252f%252f"))
                or (
                    (text[tok_start] == "/" or (allow_pct and sep_low in ("%2f", "%252f")))
                    and _looks_like_smuggled_secret(tok_after)
                )
            )
            if not full_tok.lower().startswith(("http://", "https://")) and is_chain_sep:
                chained = True
                if allow_pct and probe < limit and text[probe] == "%":
                    pq_sep = _match_pct_quote(text, probe, limit)
                    if pq_sep is not None:
                        pos = _consume_in_pct_quote(text, probe + pq_sep[1], limit, pq_sep[0])
                        continue
                if _looks_like_smuggled_secret(tok_after):
                    rhs_end = _consume_smug_rhs(text, tok_after, trim_end, limit, allow_pct)
                    if rhs_end > trim_end:
                        trim_end = rhs_end
                pos = trim_end
                continue
            break
        if not preserve_auth_tail and allow_pct and text[tok_start] == "%":
            pq = _match_pct_quote(text, tok_start, limit)
            if pq is not None:
                q_ch, q_len = pq
                q_end, close_len = _consume_in_pct_quote_info(text, tok_start + q_len, limit, q_ch)
                inner_end = q_end - close_len if close_len > 0 else q_end
                inner = text[tok_start + q_len : inner_end]
                q_tok = text[tok_start:q_end]
                if (
                    inner
                    and not _is_pct_quoted_redacted(q_tok)
                    and not _is_spaced_kv_key(text, q_tok, q_end, limit, True)
                    and _segment_has_smuggled_secret(inner, True, in_quotes=True)
                ):
                    chained = True
                    pos = q_end
                    continue
        raw_end = _scan_header_tok_end(text, tok_start, limit, allow_pct)
        trim_end = _trim_trailing_punct(text, tok_start, raw_end)
        if trim_end <= tok_start:
            break
        tok = text[tok_start:trim_end]
        if allow_pct and _is_pct_quoted_redacted(tok):
            break
        val_follows = _is_followed_by_quote_or_redacted(text, trim_end, limit, allow_pct)
        tok_for_stop = tok
        if tok_for_stop.startswith("#") and _contains_sensitive_kv_key(
            tok_for_stop, 1, len(tok_for_stop), len(tok_for_stop)
        ):
            break
        if allow_pct and tok.startswith("%"):
            pd_c = _pct_delim_code(tok, 0, len(tok))
            if pd_c is not None and pd_c[0] == "2c":
                tok_for_stop = tok[pd_c[1] :]
            elif pd_c is not None and pd_c[0] == "23":
                if _contains_sensitive_kv_key(tok, pd_c[1], len(tok), len(tok)):
                    break
        if allow_pct and ("%3a" in tok_for_stop.lower() or "%253a" in tok_for_stop.lower()):
            km_stop = _KV_RE.match(tok_for_stop)
            if (
                km_stop is not None
                and _strip_kv_sep(km_stop.group(3)) in ("%3a", "%253a")
                and km_stop.group(2).lower() not in _AUTH_SCHEME_KEYWORDS
                and not _looks_like_smuggled_secret(km_stop.group(2))
            ):
                rhs_s = tok_for_stop[km_stop.end() :]
                pq_rhs = _match_pct_quote(rhs_s, 0, len(rhs_s)) if rhs_s else None
                if pq_rhs is not None:
                    q_end_r, cl_r = _consume_in_pct_quote_info(rhs_s, pq_rhs[1], len(rhs_s), pq_rhs[0])
                    if q_end_r == len(rhs_s) and cl_r > 0:
                        rhs_s = rhs_s[pq_rhs[1] : q_end_r - cl_r]
                if not _segment_has_smuggled_secret(rhs_s, True):
                    break
        if _is_header_stop_token(tok_for_stop, allow_pct, val_follows=val_follows):
            break
        if _is_spaced_kv_key(text, tok_for_stop, trim_end, limit, allow_pct):
            if chained and tok_for_stop.lower() in _AUTH_TAIL_EXTRA_STOPWORDS:
                rhs_end = _consume_orphaned_spaced_kv_rhs(text, trim_end, limit, allow_pct)
                if rhs_end > trim_end and _segment_has_smuggled_secret(text[trim_end:rhs_end], allow_pct):
                    chained = True
                    pos = rhs_end
                    continue
            break
        if not chained and not _looks_like_smuggled_secret(tok):
            if tok.lower() in _AUTH_SCHEME_KEYWORDS:
                rhs_end = _consume_orphaned_spaced_kv_rhs(text, trim_end, limit, allow_pct)
                if rhs_end > trim_end:
                    chained = True
                    pos = rhs_end
                    continue
            break
        if _looks_like_smuggled_secret(tok):
            chained = True
            rhs_end = _consume_smug_rhs(text, tok, trim_end, limit, allow_pct)
            if rhs_end > trim_end:
                trim_end = rhs_end
        pos = trim_end
    return pos


def _consume_redacted_smuggled(text: str, pos: int, *, chained: bool = False, allow_pct: bool | None = None) -> int:
    end = pos
    length = len(text)
    allow_pct_rhs = ("%" in text) if allow_pct is None else allow_pct
    att_end = _scan_attached_after_redacted(text, end, length)
    if att_end > end:
        if _looks_like_smuggled_secret(text[end:att_end]):
            rhs_end = _consume_smug_rhs(text, text[end:att_end], att_end, length, allow_pct_rhs)
            if rhs_end > att_end:
                att_end = rhs_end
                if att_end < length and text[att_end] == "%":
                    att_next = _scan_attached_after_redacted(text, att_end, length)
                    if att_next > att_end:
                        att_end = att_next
        end = att_end
        chained = True
    while end < length:
        ch = text[end]
        if ch == "[" and text.startswith(REDACTED, end):
            end += len(REDACTED)
            chained = True
            continue
        if ch in "/@=:":
            if ch == "/" and _starts_with_kv_boundary(text, end, length, allow_pct_rhs):
                break
            if (
                ch == ":"
                and end + 1 < length
                and text[end + 1] == "/"
                and _starts_with_kv_boundary(text, end + 1, length, allow_pct_rhs)
            ):
                break
            scan = end + 1
            while scan < length and text[scan] in " \t":
                scan += 1
            if scan >= length:
                break
            saw_ws = scan > end + 1
            if saw_ws and not text.startswith(REDACTED, scan):
                peek_end = _scan_smug_token(text, scan, length)
                trim_end = _trim_trailing_punct(text, scan, peek_end)
                if trim_end <= scan:
                    break
                tok = text[scan:trim_end]
                val_follows = _is_followed_by_quote_or_redacted(text, trim_end, length, allow_pct_rhs)
                if _is_header_stop_token(tok, allow_pct_rhs, val_follows=val_follows) or _is_spaced_kv_key(
                    text, tok, trim_end, length, allow_pct_rhs
                ):
                    break
                if not chained and not _looks_like_smuggled_secret(tok):
                    break
                if _looks_like_smuggled_secret(tok):
                    rhs_end = _consume_smug_rhs(text, tok, trim_end, length, allow_pct_rhs)
                    if rhs_end > trim_end:
                        trim_end = rhs_end
                        if trim_end < length and text[trim_end] == "%":
                            att_next = _scan_attached_after_redacted(text, trim_end, length)
                            if att_next > trim_end:
                                trim_end = att_next
                        chained = True
                end = trim_end
                continue
            tok_start = scan
            scan_end = _scan_smug_token(text, tok_start, length)
            cand_end = _trim_trailing_punct(text, tok_start, scan_end)
            if cand_end <= tok_start:
                break
            if text.startswith(REDACTED, tok_start) or not saw_ws:
                chained = True
            if not text.startswith(REDACTED, tok_start) and _looks_like_smuggled_secret(text[tok_start:cand_end]):
                rhs_end = _consume_smug_rhs(text, text[tok_start:cand_end], cand_end, length, allow_pct_rhs)
                if rhs_end > cand_end:
                    cand_end = rhs_end
                    if cand_end < length:
                        att_next = _scan_attached_after_redacted(text, cand_end, length)
                        if att_next > cand_end:
                            cand_end = att_next
                    chained = True
            end = cand_end
            continue
        if ch in " \t":
            scan = end
            while scan < length and text[scan] in " \t":
                scan += 1
            if scan >= length:
                break
            tok_start = scan
            probe = tok_start
            while probe < length and text[probe] in "/@=:":
                probe += 1
            is_red_tok = text.startswith(REDACTED, probe)
            if not is_red_tok and probe > tok_start and probe < length and text[probe] in " \t":
                ws_after = probe
                while ws_after < length and text[ws_after] in " \t":
                    ws_after += 1
                if text.startswith(REDACTED, ws_after):
                    chained = True
                    end = ws_after + len(REDACTED)
                    att_end = _scan_attached_after_redacted(text, end, length)
                    if att_end > end:
                        end = att_end
                    continue
                if ws_after < length and text[tok_start:probe] in ("=", ":", "@", "/", "//", ":/"):
                    q_smug_end = _match_quoted_smug_after_sep(text, ws_after, length, allow_pct_rhs)
                    if q_smug_end > ws_after:
                        chained = True
                        end = q_smug_end
                        continue
                    raw_after = _scan_smug_token(text, ws_after, length)
                    trim_after = _trim_trailing_punct(text, ws_after, raw_after)
                    if trim_after > ws_after:
                        next_tok = text[ws_after:trim_after]
                        val_follows_next = _is_followed_by_quote_or_redacted(text, trim_after, length, allow_pct_rhs)
                        if (
                            not _is_header_stop_token(next_tok, allow_pct_rhs, val_follows=val_follows_next)
                            and not _is_spaced_kv_key(text, next_tok, trim_after, length, allow_pct_rhs)
                            and (
                                _looks_like_smuggled_secret(next_tok)
                                or _segment_has_smuggled_secret(next_tok, allow_pct_rhs)
                            )
                        ):
                            chained = True
                            rhs_end = _consume_smug_rhs(text, next_tok, trim_after, length, allow_pct_rhs)
                            if rhs_end > trim_after:
                                trim_after = rhs_end
                                if trim_after < length and text[trim_after] == "%":
                                    att_next = _scan_attached_after_redacted(text, trim_after, length)
                                    if att_next > trim_after:
                                        trim_after = att_next
                            end = trim_after
                            continue
            scan_end = _scan_smug_token(text, tok_start, length)
            cand_end = _trim_trailing_punct(text, tok_start, scan_end)
            if cand_end <= tok_start:
                break
            if is_red_tok:
                chained = True
            else:
                tok = text[tok_start:cand_end]
                val_follows = _is_followed_by_quote_or_redacted(text, cand_end, length, allow_pct_rhs)
                if probe > tok_start and not tok.lower().startswith(("http://", "https://")):
                    tok_after = text[probe:cand_end]
                    tok_after_stop = tok_after
                    if (
                        tok_after.endswith(REDACTED)
                        and len(tok_after) > len(REDACTED)
                        and tok_after[: -len(REDACTED)].lower().endswith((":", "%3a", "%253a"))
                    ):
                        tok_after_stop = tok_after[: -len(REDACTED)]
                    if (
                        cand_end <= probe
                        or (
                            _is_header_stop_token(tok_after_stop, allow_pct_rhs, val_follows=val_follows)
                            and not _is_non_hdr_at_slash_smug(
                                text, tok_start, tok_after, cand_end, length, allow_pct_rhs
                            )
                        )
                        or _is_spaced_kv_key(text, tok_after, cand_end, length, allow_pct_rhs)
                    ):
                        break
                    if (
                        chained
                        or text[tok_start] in "@=:"
                        or text.startswith("//", tok_start)
                        or (text[tok_start] == "/" and _looks_like_smuggled_secret(tok_after))
                    ):
                        chained = True
                        if _looks_like_smuggled_secret(tok_after):
                            rhs_end = _consume_smug_rhs(text, tok_after, cand_end, length, allow_pct_rhs)
                            if rhs_end > cand_end:
                                cand_end = rhs_end
                    else:
                        break
                else:
                    if _is_header_stop_token(tok, allow_pct_rhs, val_follows=val_follows) or _is_spaced_kv_key(
                        text, tok, cand_end, length, allow_pct_rhs
                    ):
                        break
                    if not chained and not _looks_like_smuggled_secret(tok):
                        if tok.lower() in _AUTH_SCHEME_KEYWORDS:
                            rhs_end = _consume_orphaned_spaced_kv_rhs(text, cand_end, length, allow_pct_rhs)
                            if rhs_end > cand_end:
                                chained = True
                                end = rhs_end
                                continue
                        break
                    if _looks_like_smuggled_secret(tok):
                        rhs_end = _consume_smug_rhs(text, tok, cand_end, length, allow_pct_rhs)
                        if rhs_end > cand_end:
                            cand_end = rhs_end
                            chained = True
            end = cand_end
            continue
        break
    return end


def _match_escaped_quoted_val(text: str, val_start: int) -> tuple[str, str, int] | None:
    """Match a backslash-escaped quoted value (e.g. \\"secret\\").

    Returns (delimiter, inner_text, end_offset) or None if not starting with \\{1,4}["'].
    """
    length = len(text)
    scan = val_start
    while scan < length and scan - val_start < 4 and text[scan] == "\\":
        scan += 1
    bs_len = scan - val_start
    if bs_len == 0 or scan >= length or text[scan] not in ('"', "'"):
        return None
    quote_ch = text[scan]
    delim = text[val_start : scan + 1]
    inner_start = scan + 1
    scan = inner_start
    while scan < length and text[scan] != "\n":
        if text[scan] == "\\":
            run_start = scan
            while scan < length and text[scan] == "\\":
                scan += 1
            bs_count = scan - run_start
            if scan < length and text[scan] == quote_ch:
                if bs_count == bs_len:
                    return delim, text[inner_start:run_start], scan + 1
                scan += 1
                continue
            continue
        scan += 1
    return delim, text[inner_start:scan], scan


def _segment_has_smuggled_secret(segment: str, allow_pct: bool, *, in_quotes: bool = False) -> bool:
    if not segment:
        return False
    split_ws = _AUTH_TAIL_PCT_WS_SPLIT_RE if (allow_pct and "%" in segment) else _AUTH_TAIL_WS_SPLIT_RE
    for raw_tok in split_ws.split(segment):
        tok = raw_tok.replace(REDACTED, "").strip(".,;!?)]}")
        if not tok:
            continue
        tok_low = tok.lower()
        skip_direct = (
            allow_pct and "%" in tok and any(m in tok_low for m in ("%2f", "%252f", "%3a", "%253a", "%3d", "%253d"))
        )
        if not skip_direct and _looks_like_smuggled_secret(tok):
            return True
        if tok_low.startswith(("http://", "https://")):
            continue
        if "=" in tok:
            _, rhs = tok.split("=", 1)
            rhs_clean = rhs.strip(".,;!?)]}")
            if rhs_clean and _looks_like_smuggled_secret(rhs_clean):
                return True
        split_sub = _AUTH_TAIL_PCT_SEG_SPLIT_RE if (allow_pct and "%" in tok) else _AUTH_TAIL_SEG_SPLIT_RE
        parts = [part.strip(".,;!?)]}") for part in split_sub.split(tok)]
        non_empty = [part for part in parts if part]
        has_frag = "#" in tok or (allow_pct and ("%23" in tok_low or "%2523" in tok_low))
        if not in_quotes and not has_frag and len(non_empty) <= 1 and tok_low.endswith((":", "%3a", "%253a")):
            continue
        for sub in non_empty:
            if _looks_like_smuggled_secret(sub):
                return True
        if (
            ("/" in tok or (allow_pct and ("%2f" in tok_low or "%252f" in tok_low)))
            and len(tok) >= 7
            and len(non_empty) >= 2
            and any(_is_mixed_slash_seg(part) for part in non_empty)
        ):
            return True
    return False


def _is_mid_path_colon(text: str, v_start: int, pos: int, allow_pct_hdr: bool) -> bool:
    if pos <= v_start:
        return False
    prev_end = -1
    if text[pos - 1] == "/":
        prev_end = pos - 1
    elif allow_pct_hdr and text[pos - 1] in "fF":
        if pos - v_start >= 5 and text[pos - 5 : pos].lower() == "%252f":
            prev_end = pos - 5
        elif pos - v_start >= 3 and text[pos - 3 : pos].lower() == "%2f":
            prev_end = pos - 3
    if prev_end <= v_start:
        return False
    prev_ch = text[prev_end - 1]
    return prev_ch.isalnum() or prev_ch in "_.-"


def _auth_tail_colon_span_has_secret(
    text: str, v_start: int, auth_tail_until: int, allow_pct_hdr: bool, *, stop_on_digest: bool = True
) -> tuple[bool, int]:
    kv_iter = _KV_RE.finditer(text, v_start, auth_tail_until)
    next_kv = next(kv_iter, None)
    pos = v_start
    found_secret = False
    span_end = auth_tail_until
    while pos < auth_tail_until:
        while next_kv is not None and next_kv.start() < pos:
            next_kv = next(kv_iter, None)
        if next_kv is not None and next_kv.start() == pos:
            n_key = next_kv.group(2)
            n_sep = _strip_kv_sep(next_kv.group(3))
            if len(n_key) >= 3:
                n_is_sec, _ = _is_secret_key_name(n_key)
                n_is_dig = (
                    stop_on_digest
                    and n_sep.startswith(("=", "%3d", "%253d"))
                    and _normalize_key_name(n_key) in _AUTH_DIGEST_PARAM_KEYS
                )
                prev_eq = False
                if next_kv.group(1) and pos > v_start:
                    bp = pos
                    while bp > v_start:
                        if text[bp - 1] in " \t":
                            bp -= 1
                        elif allow_pct_hdr and bp - v_start >= 5 and text[bp - 5 : bp].lower() == "%2520":
                            bp -= 5
                        elif allow_pct_hdr and bp - v_start >= 3 and text[bp - 3 : bp].lower() == "%20":
                            bp -= 3
                        else:
                            break
                    bp_low = text[max(v_start, bp - 5) : bp].lower()
                    prev_eq = bp_low.endswith("=") or (allow_pct_hdr and bp_low.endswith(("%3d", "%253d")))
                n_is_hdr = (
                    n_sep in (":", "%3a", "%253a")
                    and n_key.lower() not in _AUTH_SCHEME_KEYWORDS
                    and not prev_eq
                    and not (pos > v_start and text[pos - 1] == "@")
                    and not _is_mid_path_colon(text, v_start, pos, allow_pct_hdr)
                    and (_HYPHEN_HDR_NAME_RE.fullmatch(n_key) is not None or not _looks_like_smuggled_secret(n_key))
                )
                if n_is_sec or n_is_dig or n_is_hdr:
                    span_end = pos
                    break
                if (
                    n_sep in (":", "%3a", "%253a")
                    and not _is_mid_path_colon(text, v_start, pos, allow_pct_hdr)
                    and _looks_like_smuggled_secret(n_key)
                    and next_kv.end() < auth_tail_until
                    and text[next_kv.end()] not in " \t\n"
                ):
                    found_secret = True
            next_kv = next(kv_iter, None)
        ch = text[pos]
        if ch in ('"', "'"):
            q_m = (_QUOTED_D_RE if ch == '"' else _QUOTED_S_RE).match(text, pos, auth_tail_until)
            q_end = q_m.end() if q_m else pos + 1
            has_close = bool(q_m and len(q_m.group(0)) >= 2 and q_m.group(0).endswith(ch))
            inner = text[pos + 1 : q_end - 1] if has_close else text[pos + 1 : q_end]
            if not found_secret and _segment_has_smuggled_secret(inner, allow_pct_hdr, in_quotes=True):
                found_secret = True
            pos = q_end
            continue
        if allow_pct_hdr and ch == "%":
            pq = _match_pct_quote(text, pos, auth_tail_until)
            if pq is not None:
                q_ch, q_len = pq
                inner_start = pos + q_len
                q_end, close_len = _consume_in_pct_quote_info(text, inner_start, auth_tail_until, q_ch)
                inner_end = q_end - close_len if close_len > 0 else q_end
                if not found_secret and _segment_has_smuggled_secret(text[inner_start:inner_end], True, in_quotes=True):
                    found_secret = True
                pos = q_end
                continue
        stop_at = next_kv.start() if next_kv is not None else auth_tail_until
        scan = pos
        while scan < stop_at:
            sc = text[scan]
            if sc in ('"', "'"):
                break
            if allow_pct_hdr and sc == "%" and _match_pct_quote(text, scan, auth_tail_until) is not None:
                break
            scan += 1
        if scan > pos and not found_secret and _segment_has_smuggled_secret(text[pos:scan], allow_pct_hdr):
            found_secret = True
        pos = scan
    return found_secret, span_end


def _trim_auth_tail_sep(
    text: str, v_start: int, span_end: int, allow_pct_hdr: bool, *, preserve_slash: bool = False
) -> int:
    end = span_end
    while end > v_start:
        if text[end - 1] in " \t,;" or (preserve_slash and text[end - 1] in "/#"):
            end -= 1
            continue
        if allow_pct_hdr:
            if end - v_start >= 5 and text[end - 5 : end].lower() in (
                ("%2520", "%252c", "%253b", "%252f", "%2523") if preserve_slash else ("%2520", "%252c", "%253b")
            ):
                end -= 5
                continue
            if end - v_start >= 3 and text[end - 3 : end].lower() in (
                ("%20", "%2c", "%3b", "%2f", "%23") if preserve_slash else ("%20", "%2c", "%3b")
            ):
                end -= 3
                continue
        break
    return end


def _redact_auth_tail_colon_value(text: str, v_start: int, redact_end: int, allow_pct_hdr: bool) -> str:
    first_ch = text[v_start]
    if first_ch in ('"', "'"):
        q_m = (_QUOTED_D_RE if first_ch == '"' else _QUOTED_S_RE).match(text, v_start, redact_end)
        if q_m and q_m.end() == redact_end:
            tok = q_m.group(0)
            has_close = len(tok) >= 2 and tok.endswith(first_ch)
            return f"{first_ch}{REDACTED}{first_ch if has_close else ''}"
    elif allow_pct_hdr and first_ch == "%":
        pq = _match_pct_quote(text, v_start, redact_end)
        if pq is not None:
            q_ch, q_len = pq
            q_end, close_len = _consume_in_pct_quote_info(text, v_start + q_len, redact_end, q_ch)
            if q_end == redact_end:
                open_delim = text[v_start : v_start + q_len]
                close_delim = text[q_end - close_len : q_end] if close_len > 0 else ""
                if close_len == 0 or close_delim.lower() != open_delim.lower():
                    return REDACTED
                return f"{open_delim}{REDACTED}{close_delim}"
    return REDACTED


def _starts_with_kv_boundary(text: str, pos: int, limit: int, allow_pct: bool) -> bool:
    if pos >= limit:
        return True
    ch = text[pos]
    delim_len = 0
    is_comma = False
    if ch in "&;":
        delim_len = 1
    elif ch in ",/":
        delim_len = 1
        is_comma = True
    elif allow_pct and ch == "%":
        if pos + 3 <= limit and text[pos + 1] in "23":
            c2 = text[pos + 2]
            if c2 == "5" and pos + 5 <= limit:
                sub5 = text[pos : pos + 5].lower()
                if sub5 in ("%2526", "%253b"):
                    delim_len = 5
                elif sub5 in ("%252c", "%252f"):
                    delim_len = 5
                    is_comma = True
            elif c2 in "6bBcCfF":
                sub3 = text[pos : pos + 3].lower()
                if sub3 in ("%26", "%3b"):
                    delim_len = 3
                elif sub3 in ("%2c", "%2f"):
                    delim_len = 3
                    is_comma = True
    if delim_len == 0:
        return False
    nxt = pos + delim_len
    if nxt >= limit:
        return False
    fch = text[nxt]
    if fch in " \t":
        after_delim = _skip_ws_or_pct_sp(text, nxt, limit) if allow_pct else _skip_ws(text, nxt, limit)
    elif (
        allow_pct
        and fch == "%"
        and nxt + 2 < limit
        and text[nxt + 1] == "2"
        and (text[nxt + 2] == "0" or (text[nxt + 2] == "5" and nxt + 4 < limit and text[nxt + 3 : nxt + 5] == "20"))
    ):
        after_delim = _skip_ws_or_pct_sp(text, nxt, limit)
    else:
        after_delim = nxt
    if after_delim >= limit:
        return False
    ach = text[after_delim]
    if not (
        ("A" <= ach <= "Z")
        or ("a" <= ach <= "z")
        or ach in "_\\\"'"
        or (
            ach == "%"
            and after_delim + 2 < limit
            and text[after_delim + 1] == "2"
            and (
                text[after_delim + 2] in "27"
                or (
                    text[after_delim + 2] == "5"
                    and after_delim + 4 < limit
                    and text[after_delim + 3] == "2"
                    and text[after_delim + 4] in "27"
                )
            )
        )
    ):
        return False
    kv_m = _KV_RE.match(text, after_delim, limit)
    if kv_m is None:
        return False
    m_key = kv_m.group(2)
    if (
        len(m_key) == 1
        and m_key.isupper()
        and kv_m.group(3).strip() == ":"
        and kv_m.end() < limit
        and text[kv_m.end()] == "/"
    ):
        return False
    if is_comma:
        return _is_secret_key_name(m_key)[0]
    return (
        _is_secret_key_name(m_key)[0]
        or _HYPHEN_HDR_NAME_RE.fullmatch(m_key) is not None
        or not _looks_like_smuggled_secret(m_key)
    )


def _should_check_auth_tail_start(text: str, pos: int, limit: int, allow_pct_hdr: bool) -> bool:
    if pos >= limit:
        return False
    ch = text[pos]
    if ch in ('"', "'", "=", ":", "/", "@", "#"):
        return True
    if ch in ",;&":
        return not _starts_with_kv_boundary(text, pos, limit, allow_pct_hdr)
    if allow_pct_hdr and ch == "%":
        if _match_pct_quote(text, pos, limit) is not None:
            return True
        low5 = text[pos : min(limit, pos + 5)].lower()
        if low5.startswith(("%3d", "%253d", "%3a", "%253a", "%23", "%2523")):
            return True
        if low5.startswith(("%2c", "%252c", "%3b", "%253b", "%26", "%2526")):
            return not _starts_with_kv_boundary(text, pos, limit, allow_pct_hdr)
    if _KV_RE.match(text, pos, limit) is not None:
        return True
    tok_end = _scan_header_tok_end(text, pos, limit, allow_pct_hdr)
    if tok_end > pos:
        tok_span = text[pos:tok_end]
        if tok_span.lower() in _AUTH_SCHEME_KEYWORDS:
            return True
        if "=" in tok_span or ":" in tok_span or "/" in tok_span:
            return True
        if allow_pct_hdr and "%" in tok_span:
            low_span = tok_span.lower()
            if "%2f" in low_span or "%252f" in low_span:
                return True
        if tok_end < limit:
            if text[tok_end] in ("#", '"', "'"):
                return True
            if allow_pct_hdr and (
                text[tok_end : min(limit, tok_end + 5)].lower().startswith(("%23", "%2523"))
                or _match_pct_quote(text, tok_end, limit) is not None
            ):
                return True
            if _match_spaced_kv_sep(text, tok_end, limit, allow_pct_hdr):
                return True
    return False


def _skip_auth_tail_delim(text: str, pos: int, limit: int, allow_pct_hdr: bool) -> int:
    cur = _skip_ws_or_pct_sp(text, pos, limit) if allow_pct_hdr else _skip_ws(text, pos, limit)
    while cur < limit:
        ch = text[cur]
        if ch in ",;#&":
            cur += 1
        elif allow_pct_hdr and ch == "%":
            if cur + 5 <= limit and text[cur : cur + 5].lower() in ("%252c", "%253b", "%2523", "%2526"):
                cur += 5
            elif cur + 3 <= limit and text[cur : cur + 3].lower() in ("%2c", "%3b", "%23", "%26"):
                cur += 3
            else:
                break
        else:
            break
        cur = _skip_ws_or_pct_sp(text, cur, limit) if allow_pct_hdr else _skip_ws(text, cur, limit)
    return cur


def _redact_auth_tail_gap(
    text: str, gap_start: int, auth_tail_until: int, allow_pct_hdr: bool, *, stop_on_digest: bool = True
) -> tuple[str | None, int, int, int]:
    v_start = _skip_auth_tail_delim(text, gap_start, auth_tail_until, allow_pct_hdr)
    if v_start >= auth_tail_until:
        return None, v_start, auth_tail_until, auth_tail_until
    has_sec, span_end = _auth_tail_colon_span_has_secret(
        text, v_start, auth_tail_until, allow_pct_hdr, stop_on_digest=stop_on_digest
    )
    if not has_sec:
        return None, v_start, span_end, span_end
    redact_end = _trim_auth_tail_sep(text, v_start, span_end, allow_pct_hdr, preserve_slash=span_end < auth_tail_until)
    if redact_end <= v_start:
        return None, v_start, span_end, span_end
    rep = _redact_auth_tail_colon_value(text, v_start, redact_end, allow_pct_hdr)
    return rep, v_start, redact_end, max(redact_end, span_end)


def _apply_auth_tail_after_redacted(
    text: str,
    red_start: int,
    base_end: int,
    keep_end: int,
    auth_tail_until: int,
    colon_checked_until: int,
    allow_pct_hdr: bool,
    out: list[str],
    last_flush: int,
    *,
    check_start_filter: bool,
    skip_kv_boundary: bool,
    stop_on_digest: bool = True,
) -> tuple[int, int, int]:
    rep: str | None = None
    v_start = keep_end
    redact_end = keep_end
    checked_end = colon_checked_until
    if keep_end < auth_tail_until and keep_end >= colon_checked_until:
        gap_v = _skip_ws_or_pct_sp(text, keep_end, auth_tail_until)
        if gap_v < auth_tail_until:
            check_pos = -1
            if check_start_filter:
                if _should_check_auth_tail_start(text, gap_v, auth_tail_until, allow_pct_hdr):
                    check_pos = gap_v
                else:
                    cur_w = gap_v
                    saw_stopword = False
                    while cur_w < auth_tail_until:
                        w_end = cur_w
                        while w_end < auth_tail_until and (("A" <= text[w_end] <= "Z") or ("a" <= text[w_end] <= "z")):
                            w_end += 1
                        if w_end == cur_w:
                            break
                        word_low = text[cur_w:w_end].lower()
                        if word_low not in _PROSE_STOPWORDS and word_low not in _NON_SECRET_SENTINELS:
                            if word_low not in _AUTH_TAIL_EXTRA_STOPWORDS:
                                break
                            after_ex = _skip_ws_or_pct_sp(text, w_end, auth_tail_until)
                            if after_ex < auth_tail_until and (
                                text[after_ex] in ('"', "'")
                                or (allow_pct_hdr and _match_pct_quote(text, after_ex, auth_tail_until) is not None)
                            ):
                                break
                        saw_stopword = True
                        cur_w = _skip_ws_or_pct_sp(text, w_end, auth_tail_until)
                    if cur_w < auth_tail_until:
                        if saw_stopword and _should_check_auth_tail_start(text, cur_w, auth_tail_until, allow_pct_hdr):
                            check_pos = cur_w
                        else:
                            w_tok_end = _scan_header_tok_end(text, cur_w, auth_tail_until, allow_pct_hdr)
                            w_tok_trim = _trim_trailing_punct(text, cur_w, w_tok_end)
                            if w_tok_trim > cur_w:
                                w_tok = text[cur_w:w_tok_trim]
                                if saw_stopword and _looks_like_smuggled_secret(w_tok):
                                    check_pos = cur_w
                                elif not w_tok.lower().endswith((":", "%3a", "%253a")):
                                    after_w = _skip_ws_or_pct_sp(text, w_tok_end, auth_tail_until)
                                    if after_w < auth_tail_until and (
                                        text[after_w] in ('"', "'")
                                        or (
                                            allow_pct_hdr
                                            and _match_pct_quote(text, after_w, auth_tail_until) is not None
                                        )
                                    ):
                                        check_pos = cur_w
            elif not skip_kv_boundary:
                check_pos = gap_v
            elif _starts_with_kv_boundary(text, gap_v, auth_tail_until, allow_pct_hdr):
                if not stop_on_digest and _is_plain_pct_cookie_qs(text, gap_v, auth_tail_until, allow_semi=True):
                    if keep_end > base_end:
                        out.append(text[last_flush:red_start])
                        out.append(REDACTED)
                        last_flush = keep_end
                    return last_flush, auth_tail_until, max(colon_checked_until, auth_tail_until)
                if not stop_on_digest:
                    check_pos = gap_v
            else:
                check_pos = gap_v
            if check_pos != -1:
                rep, v_start, redact_end, checked_end = _redact_auth_tail_gap(
                    text, check_pos, auth_tail_until, allow_pct_hdr, stop_on_digest=stop_on_digest
                )
    if rep == REDACTED:
        out.append(text[last_flush:red_start])
        out.append(REDACTED)
        if (
            redact_end < auth_tail_until
            and not _is_pct_header_boundary(text, redact_end, auth_tail_until, allow_pct_hdr)
            and text[redact_end] not in " \t"
            and not (
                allow_pct_hdr
                and (
                    text[redact_end : redact_end + 3].lower() == "%20"
                    or text[redact_end : redact_end + 5].lower() == "%2520"
                )
            )
        ):
            out.append(" ")
        return redact_end, redact_end, max(colon_checked_until, redact_end)
    if keep_end > base_end:
        out.append(text[last_flush:red_start])
        out.append(REDACTED)
        last_flush = keep_end
    if rep is not None:
        if text[v_start:redact_end] != rep:
            out.append(text[last_flush:v_start])
            out.append(rep)
            last_flush = redact_end
        return last_flush, redact_end, max(colon_checked_until, redact_end)
    return last_flush, keep_end, max(colon_checked_until, checked_end)


def _apply_auth_tail_after_kv(
    text: str,
    m_start: int,
    end_pos: int,
    auth_tail_until: int,
    colon_checked_until: int,
    allow_pct_hdr: bool,
    out: list[str],
    last_flush: int,
) -> tuple[int, int, int]:
    if m_start >= auth_tail_until or end_pos >= auth_tail_until or end_pos < colon_checked_until:
        return last_flush, end_pos, colon_checked_until
    gap_v = _skip_ws_or_pct_sp(text, end_pos, auth_tail_until)
    if gap_v >= auth_tail_until or _starts_with_kv_boundary(text, gap_v, auth_tail_until, allow_pct_hdr):
        return last_flush, end_pos, colon_checked_until
    rep, v_start, redact_end, checked_end = _redact_auth_tail_gap(text, gap_v, auth_tail_until, allow_pct_hdr)
    if rep is None:
        return last_flush, end_pos, max(colon_checked_until, checked_end)
    if text[v_start:redact_end] != rep:
        out.append(text[last_flush:v_start])
        out.append(rep)
        last_flush = redact_end
    return last_flush, redact_end, max(colon_checked_until, redact_end)


def _apply_auth_tail_scan_kv(
    text: str,
    start_pos: int,
    tail_limit: int,
    checked_until: int,
    allow_pct: bool,
    out: list[str],
    last_flush: int,
    *,
    stop_on_digest: bool = False,
) -> tuple[int, int]:
    """Scan spaced/encoded KV and header keys in [start_pos, tail_limit) for smuggled secrets."""
    if start_pos >= tail_limit:
        return last_flush, checked_until
    if "=" not in text and ":" not in text and "%" not in text:
        return last_flush, tail_limit
    skip_until = start_pos
    for kv_m in _KV_RE.finditer(text, start_pos, tail_limit):
        m_start = kv_m.start()
        if m_start < skip_until or m_start < checked_until:
            continue
        k_name = kv_m.group(2)
        if len(k_name) >= 3 and _is_secret_key_name(k_name)[0]:
            continue
        tail_sep = _strip_kv_sep(kv_m.group(3))
        if tail_sep.startswith(("=", "%3d", "%253d")):
            last_flush, skip_until, checked_until = _handle_auth_tail_nonsecret_eq(
                text, m_start, kv_m.end(), tail_limit, checked_until, allow_pct, out, last_flush
            )
        elif tail_sep in (":", "%3a", "%253a"):
            rep, v_start, redact_end, c_end = _redact_auth_tail_gap(
                text, kv_m.end(), tail_limit, allow_pct, stop_on_digest=stop_on_digest
            )
            if rep is None:
                checked_until = max(checked_until, c_end)
            else:
                if text[v_start:redact_end] != rep:
                    out.append(text[last_flush:v_start])
                    out.append(rep)
                    last_flush = redact_end
                skip_until = redact_end
                checked_until = max(checked_until, redact_end)
    return last_flush, max(checked_until, tail_limit)


def _scan_auth_tail_kv_val_end(text: str, v_pos: int, auth_tail_until: int, allow_pct_hdr: bool) -> int:
    if v_pos >= auth_tail_until:
        return v_pos
    v_end = v_pos
    if text[v_pos] in ('"', "'"):
        q_m = (_QUOTED_D_RE if text[v_pos] == '"' else _QUOTED_S_RE).match(text, v_pos, auth_tail_until)
        v_end = q_m.end() if q_m else v_pos
    elif allow_pct_hdr and text[v_pos] == "%":
        pq = _match_pct_quote(text, v_pos, auth_tail_until)
        if pq is not None:
            v_end = _consume_in_pct_quote(text, v_pos + pq[1], auth_tail_until, pq[0])
    if text.startswith(REDACTED, v_pos):
        return v_pos + len(REDACTED)
    if v_end == v_pos:
        if allow_pct_hdr:
            scan = v_pos
            while scan < auth_tail_until:
                ch = text[scan]
                if ch == "]" and text[v_pos:scan].endswith("[REDACTED"):
                    scan += 1
                    continue
                if ch in " \t\n\"'`<>;&|,}]":
                    break
                if ch == "%":
                    if scan + 5 <= auth_tail_until and text[scan : scan + 5].lower() in (
                        "%2520",
                        "%2526",
                        "%253b",
                        "%2523",
                        "%252c",
                    ):
                        break
                    if scan + 3 <= auth_tail_until and text[scan : scan + 3].lower() in (
                        "%20",
                        "%26",
                        "%3b",
                        "%23",
                        "%2c",
                    ):
                        break
                scan += 1
            v_end = scan
            if "%" in text[v_pos:v_end]:
                v_end = _find_pct_kv_end(text, v_pos, v_end)
        else:
            u_m = _UNQUOTED_VAL_RE.match(text, v_pos, auth_tail_until)
            if u_m is not None:
                v_end = u_m.end()
                while v_end < auth_tail_until and text[v_end] == "]" and text[v_pos:v_end].endswith("[REDACTED"):
                    v_end += 1
                    u_next = _UNQUOTED_VAL_RE.match(text, v_end, auth_tail_until)
                    if u_next is not None:
                        v_end = u_next.end()
    return v_end


def _handle_auth_tail_nonsecret_eq(
    text: str,
    m_start: int,
    v_pos: int,
    auth_tail_until: int,
    colon_checked_until: int,
    allow_pct_hdr: bool,
    out: list[str],
    last_flush: int,
) -> tuple[int, int, int]:
    v_end = _scan_auth_tail_kv_val_end(text, v_pos, auth_tail_until, allow_pct_hdr)
    if v_end <= v_pos:
        return last_flush, v_pos, colon_checked_until
    val_tok = text[v_pos:v_end]
    if (
        val_tok != REDACTED
        and not val_tok.startswith(REDACTED)
        and _segment_has_smuggled_secret(val_tok, allow_pct_hdr, in_quotes=val_tok[:1] in ('"', "'"))
    ):
        out.append(text[last_flush:v_pos])
        out.append(REDACTED)
        last_flush = v_end
    return _apply_auth_tail_after_kv(
        text, m_start, v_end, auth_tail_until, colon_checked_until, allow_pct_hdr, out, last_flush
    )


def _redact_headers_and_kv(text: str) -> str:
    if "=" not in text and ":" not in text and not ("%" in text and _PCT_KV_SEP_RE.search(text)):
        return text
    out: list[str] | None = None
    last_flush = 0
    skip_until = 0
    auth_tail_until = 0
    colon_checked_until = 0
    allow_pct_hdr = "%" in text
    length = len(text)
    for match in _KV_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until:
            continue
        key = match.group(2)
        if len(key) < 3:
            if m_start < auth_tail_until and m_start >= colon_checked_until and out is not None:
                tail_sep_s = _strip_kv_sep(match.group(3))
                if tail_sep_s.startswith(("=", "%3d", "%253d")):
                    last_flush, skip_until, colon_checked_until = _handle_auth_tail_nonsecret_eq(
                        text, m_start, match.end(), auth_tail_until, colon_checked_until, allow_pct_hdr, out, last_flush
                    )
                elif tail_sep_s in (":", "%3a", "%253a"):
                    rep, v_start, redact_end, checked_end = _redact_auth_tail_gap(
                        text, match.end(), auth_tail_until, allow_pct_hdr
                    )
                    if rep is None:
                        colon_checked_until = max(colon_checked_until, checked_end)
                    else:
                        if text[v_start:redact_end] != rep:
                            out.append(text[last_flush:v_start])
                            out.append(rep)
                            last_flush = redact_end
                        skip_until = redact_end
                        colon_checked_until = max(colon_checked_until, redact_end)
            continue
        is_secret, is_header = _is_secret_key_name(key)
        if m_start < auth_tail_until and not is_secret:
            tail_sep = _strip_kv_sep(match.group(3))
            if tail_sep.startswith(("=", "%3d", "%253d")) and _normalize_key_name(key) in _AUTH_DIGEST_PARAM_KEYS:
                is_secret = True
            elif tail_sep in (":", "%3a", "%253a") and m_start >= colon_checked_until:
                rep, v_start, redact_end, checked_end = _redact_auth_tail_gap(
                    text, match.end(), auth_tail_until, allow_pct_hdr
                )
                if rep is None:
                    colon_checked_until = max(colon_checked_until, checked_end)
                    continue
                if text[v_start:redact_end] != rep:
                    if out is None:
                        out = []
                    out.append(text[last_flush:v_start])
                    out.append(rep)
                    last_flush = redact_end
                skip_until = redact_end
                colon_checked_until = max(colon_checked_until, redact_end)
                continue
            elif tail_sep.startswith(("=", "%3d", "%253d")) and m_start >= colon_checked_until and out is not None:
                last_flush, skip_until, colon_checked_until = _handle_auth_tail_nonsecret_eq(
                    text, m_start, match.end(), auth_tail_until, colon_checked_until, allow_pct_hdr, out, last_flush
                )
                continue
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

        norm_key = _normalize_key_name(key)
        sep_low = _strip_kv_sep(sep)
        is_pct_sep = sep_low in ("%3d", "%253d", "%3a", "%253a")

        if is_header and not quote and not preceded_by_quote:
            nl = text.find("\n", val_start)
            val_end = length if nl == -1 else nl
            is_auth_hdr = norm_key in ("authorization", "proxy_authorization", "www_authenticate", "proxy_authenticate")
            if sep_low in ("%3a", "%253a"):
                cur = _skip_ws_or_pct_sp(text, val_start, val_end)
                if not is_auth_hdr and norm_key not in ("cookie", "set_cookie"):
                    if cur >= val_end:
                        skip_until = cur
                        continue
                    if text[cur:val_end] != REDACTED:
                        out.append(text[last_flush:cur])
                        out.append(REDACTED)
                        last_flush = val_end
                    skip_until = val_end
                    continue
                if _is_pct_header_boundary(text, cur, val_end, True):
                    skip_until = cur
                    continue
                if norm_key in ("cookie", "set_cookie"):
                    ck_end = _scan_pct_cookie_end(text, cur, val_end)
                    if ck_end > cur:
                        if text[cur:ck_end] != REDACTED:
                            out.append(text[last_flush:cur])
                            out.append(REDACTED)
                            last_flush = ck_end
                        skip_until = ck_end
                        continue
                tok1_end = _scan_header_tok_end(text, cur, val_end, True)
                tok1_low = text[cur:tok1_end].lower()
                scheme_seen = False
                if tok1_low == "digest":
                    dig_start = _skip_ws_or_pct_sp(text, tok1_end, val_end)
                    if dig_start == tok1_end or _is_pct_header_boundary(text, dig_start, val_end, True):
                        skip_until = dig_start
                        continue
                    if text.startswith(REDACTED, dig_start):
                        keep_end = _scan_pct_quoted_end(text, dig_start + len(REDACTED), val_end, mode="digest")
                        if keep_end < val_end and not _is_plain_pct_cookie_qs(text, keep_end, val_end):
                            keep_end = val_end
                        if keep_end > dig_start + len(REDACTED):
                            out.append(text[last_flush:dig_start])
                            out.append(REDACTED)
                            last_flush = keep_end
                        skip_until = keep_end
                        continue
                    dig_end = _scan_pct_quoted_end(text, dig_start, val_end, mode="digest")
                    if dig_end < val_end and not _is_plain_pct_cookie_qs(text, dig_end, val_end):
                        dig_end = val_end
                    if dig_end > dig_start:
                        out.append(text[last_flush:dig_start])
                        out.append(REDACTED)
                        last_flush = dig_end
                    skip_until = dig_end
                    continue
                if tok1_low in _AUTH_SCHEME_NAMES:
                    after_scheme = _skip_ws_or_pct_sp(text, tok1_end, val_end)
                    if after_scheme == tok1_end or _is_pct_header_boundary(text, after_scheme, val_end, True):
                        skip_until = after_scheme
                        continue
                    token_start = after_scheme
                    scheme_seen = True
                else:
                    token_start = cur
                if text.startswith(REDACTED, token_start):
                    auth_tail_until = val_end
                    keep_end = _consume_header_redacted_tail(
                        text,
                        token_start + len(REDACTED),
                        val_end,
                        allow_pct=True,
                        preserve_auth_tail=True,
                    )
                    last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                        text,
                        token_start,
                        token_start + len(REDACTED),
                        keep_end,
                        auth_tail_until,
                        colon_checked_until,
                        True,
                        out,
                        last_flush,
                        check_start_filter=True,
                        skip_kv_boundary=False,
                    )
                    continue
                if text.startswith("//" + REDACTED, token_start):
                    auth_tail_until = val_end
                    keep_end = _consume_header_redacted_tail(
                        text,
                        token_start + 2 + len(REDACTED),
                        val_end,
                        allow_pct=True,
                        chained=True,
                        preserve_auth_tail=False,
                    )
                    last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                        text,
                        token_start,
                        token_start,
                        keep_end,
                        auth_tail_until,
                        colon_checked_until,
                        True,
                        out,
                        last_flush,
                        check_start_filter=True,
                        skip_kv_boundary=False,
                    )
                    continue
                tok_end = _scan_header_tok_end(text, token_start, val_end, True)
                trim_end = _trim_trailing_punct(text, token_start, tok_end)
                if trim_end <= token_start:
                    skip_until = tok_end
                    continue
                raw_tok = text[token_start:trim_end]
                if raw_tok.lower() in _NON_SECRET_SENTINELS or (scheme_seen and raw_tok.lower() in _PROSE_STOPWORDS):
                    skip_until = trim_end
                    continue
                keep_end = _consume_header_redacted_tail(text, trim_end, val_end, allow_pct=True)
                out.append(text[last_flush:token_start])
                out.append(REDACTED)
                last_flush = keep_end
                skip_until = keep_end
                continue

            if norm_key not in ("cookie", "set_cookie") and not is_auth_hdr:
                raw_val = text[val_start:val_end]
                if raw_val.strip() != REDACTED:
                    out.append(text[last_flush:val_start])
                    out.append(REDACTED)
                    last_flush = val_end
                skip_until = val_end
                continue

            red_start = -1
            if text.startswith(REDACTED, val_start):
                red_start = val_start
            elif text.startswith("//" + REDACTED, val_start):
                if norm_key in ("cookie", "set_cookie"):
                    ck_end = _scan_raw_cookie_redacted_end(text, val_start + 2 + len(REDACTED), val_end)
                    out.append(text[last_flush:val_start])
                    out.append(REDACTED)
                    last_flush = ck_end
                    skip_until = ck_end
                    continue
                auth_tail_until = val_end
                keep_end = _consume_header_redacted_tail(
                    text,
                    val_start + 2 + len(REDACTED),
                    val_end,
                    allow_pct=allow_pct_hdr,
                    chained=True,
                    preserve_auth_tail=False,
                )
                last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                    text,
                    val_start,
                    val_start,
                    keep_end,
                    auth_tail_until,
                    colon_checked_until,
                    allow_pct_hdr,
                    out,
                    last_flush,
                    check_start_filter=True,
                    skip_kv_boundary=False,
                )
                continue
            else:
                scheme_m = _HEADER_SCHEME_RED_RE.match(text, val_start)
                if scheme_m and scheme_m.end() <= val_end and text.startswith(REDACTED, scheme_m.end()):
                    red_start = scheme_m.end()
            if red_start != -1:
                if norm_key in ("cookie", "set_cookie"):
                    ck_end = _scan_raw_cookie_redacted_end(text, red_start + len(REDACTED), val_end)
                    if ck_end > red_start + len(REDACTED):
                        out.append(text[last_flush:red_start])
                        out.append(REDACTED)
                        last_flush = ck_end
                    skip_until = ck_end
                    continue
                auth_tail_until = val_end
                keep_end = _consume_header_redacted_tail(
                    text,
                    red_start + len(REDACTED),
                    val_end,
                    allow_pct=allow_pct_hdr,
                    chained=False,
                    preserve_auth_tail=True,
                )
                last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                    text,
                    red_start,
                    red_start + len(REDACTED),
                    keep_end,
                    auth_tail_until,
                    colon_checked_until,
                    allow_pct_hdr,
                    out,
                    last_flush,
                    check_start_filter=True,
                    skip_kv_boundary=False,
                )
                continue
            raw_val = text[val_start:val_end]
            scheme_m = _HEADER_SCHEME_RED_RE.match(text, val_start)
            if scheme_m and scheme_m.end() < val_end:
                after_sc = scheme_m.end()
                tok_end = _scan_header_tok_end(text, after_sc, val_end, allow_pct_hdr)
                tok_trim = _trim_trailing_punct(text, after_sc, tok_end)
                if tok_trim > after_sc and (
                    tok_trim == val_end or _is_pct_header_boundary(text, tok_trim, val_end, allow_pct_hdr)
                ):
                    tok_low = text[after_sc:tok_trim].lower()
                    if tok_low in _NON_SECRET_SENTINELS or tok_low in _PROSE_STOPWORDS:
                        skip_until = tok_trim
                        continue
            if (
                norm_key in ("authorization", "proxy_authorization")
                and raw_val.strip().lower() in ("bearer", "basic")
                and val_end < length
                and text[val_end] == "\n"
            ):
                fold_start = _skip_ws(text, val_end + 1, length)
                if fold_start < length and text[fold_start] != "\n":
                    fold_nl = text.find("\n", fold_start)
                    fold_end = length if fold_nl == -1 else fold_nl
                    tok_end = _scan_header_tok_end(text, fold_start, fold_end, allow_pct_hdr)
                    tok_trim = _trim_trailing_punct(text, fold_start, tok_end)
                    if tok_trim > fold_start:
                        fold_tok = text[fold_start:tok_trim]
                        if fold_tok.startswith(REDACTED):
                            keep_end = _consume_header_redacted_tail(
                                text, fold_start + len(REDACTED), fold_end, allow_pct=allow_pct_hdr
                            )
                            out.append(text[last_flush:val_start])
                            out.append(f"{raw_val.strip()} {REDACTED}")
                            last_flush = keep_end
                            skip_until = keep_end
                            continue
                        if not _is_header_stop_token(fold_tok, allow_pct_hdr):
                            keep_end = _consume_header_redacted_tail(text, tok_trim, fold_end, allow_pct=allow_pct_hdr)
                            out.append(text[last_flush:val_start])
                            out.append(f"{raw_val.strip()} {REDACTED}")
                            last_flush = keep_end
                            skip_until = keep_end
                            continue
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

        val_pos = _skip_ws_or_pct_sp(text, val_start, length) if is_pct_sep else val_start
        if val_pos >= length or text[val_pos] == "\n":
            skip_until = val_pos
            continue
        first_ch = text[val_pos]
        if first_ch in ('"', "'"):
            q_match = (_QUOTED_D_RE if first_ch == '"' else _QUOTED_S_RE).match(text, val_pos)
            if not q_match:
                continue
            token = q_match.group(0)
            has_close = len(token) >= 2 and token.endswith(first_ch)
            inner = token[1:-1] if has_close else token[1:]
            if inner != "" and not (inner.lower() in _NON_SECRET_SENTINELS and not inner.startswith(REDACTED)):
                rep = f"{first_ch}{REDACTED}{first_ch if has_close else ''}"
                if token != rep:
                    out.append(text[last_flush:val_pos])
                    out.append(rep)
                    last_flush = q_match.end()
            if m_start >= auth_tail_until:
                nl = text.find("\n", q_match.end())
                auth_tail_until = length if nl == -1 else nl
            last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_kv(
                text, m_start, q_match.end(), auth_tail_until, colon_checked_until, allow_pct_hdr, out, last_flush
            )
            continue

        if first_ch == "%":
            pq = _match_pct_quote(text, val_pos, length)
            if pq is not None:
                q_ch, q_len = pq
                nl = text.find("\n", val_pos)
                line_end = length if nl == -1 else nl
                inner_start = val_pos + q_len
                q_end, close_len = _consume_in_pct_quote_info(text, inner_start, line_end, q_ch)
                inner_end = q_end - close_len if close_len > 0 else q_end
                inner = text[inner_start:inner_end]
                if inner != "" and not (inner.lower() in _NON_SECRET_SENTINELS and not inner.startswith(REDACTED)):
                    open_delim = text[val_pos:inner_start]
                    close_delim = text[inner_end:q_end] if close_len > 0 else ""
                    rep = f"{open_delim}{REDACTED}{close_delim}"
                    if text[val_pos:q_end] != rep:
                        out.append(text[last_flush:val_pos])
                        out.append(rep)
                        last_flush = q_end
                q_final = q_end
                if (
                    q_end < line_end
                    and not _is_pct_header_boundary(text, q_end, line_end, True)
                    and (
                        text[q_end] in ":="
                        or text[q_end : min(line_end, q_end + 5)].lower().startswith(("%3d", "%253d", "%3a", "%253a"))
                    )
                ):
                    q_tail = _consume_header_redacted_tail(text, q_end, line_end, allow_pct=True, chained=True)
                    if q_tail > q_end:
                        if last_flush < q_end:
                            out.append(text[last_flush:q_end])
                        last_flush = q_tail
                        q_final = q_tail
                if m_start >= auth_tail_until:
                    auth_tail_until = line_end
                last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_kv(
                    text,
                    m_start,
                    q_final,
                    auth_tail_until,
                    colon_checked_until,
                    allow_pct_hdr,
                    out,
                    last_flush,
                )
                continue

        if first_ch == "\\":
            esc_val = _match_escaped_quoted_val(text, val_pos)
            if esc_val is not None:
                delim, inner, val_end = esc_val
                has_close = text[val_pos:val_end].endswith(delim) and val_end >= val_pos + 2 * len(delim)
                if inner != "" and not (inner.lower() in _NON_SECRET_SENTINELS and not inner.startswith(REDACTED)):
                    rep = f"{delim}{REDACTED}{delim if has_close else ''}"
                    if text[val_pos:val_end] != rep:
                        out.append(text[last_flush:val_pos])
                        out.append(rep)
                        last_flush = val_end
                if m_start >= auth_tail_until:
                    nl = text.find("\n", val_end)
                    auth_tail_until = length if nl == -1 else nl
                last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_kv(
                    text, m_start, val_end, auth_tail_until, colon_checked_until, allow_pct_hdr, out, last_flush
                )
                continue

        if text.startswith(REDACTED, val_pos):
            nl = text.find("\n", val_pos)
            line_end = length if nl == -1 else nl
            in_auth_tail = m_start < auth_tail_until
            if not in_auth_tail:
                auth_tail_until = line_end
            if is_pct_sep or allow_pct_hdr:
                smug_end = _consume_header_redacted_tail(text, val_pos + len(REDACTED), line_end, allow_pct=True)
            else:
                smug_end = _consume_redacted_smuggled(text, val_pos + len(REDACTED))
            last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                text,
                val_pos,
                val_pos + len(REDACTED),
                smug_end,
                auth_tail_until,
                colon_checked_until,
                allow_pct_hdr,
                out,
                last_flush,
                check_start_filter=False,
                skip_kv_boundary=True,
                stop_on_digest=in_auth_tail,
            )
            continue

        dbl_red_end = -1
        if text.startswith("//" + REDACTED, val_pos):
            dbl_red_end = val_pos + 2 + len(REDACTED)
        elif text.startswith("//", val_pos):
            after_sl = (
                _skip_ws_or_pct_sp(text, val_pos + 2, length)
                if (is_pct_sep or allow_pct_hdr)
                else _skip_ws(text, val_pos + 2, length)
            )
            if after_sl > val_pos + 2 and text.startswith(REDACTED, after_sl):
                dbl_red_end = after_sl + len(REDACTED)
        if dbl_red_end != -1:
            nl = text.find("\n", val_pos)
            line_end = length if nl == -1 else nl
            in_auth_tail = m_start < auth_tail_until
            if not in_auth_tail:
                auth_tail_until = line_end
            if is_pct_sep or allow_pct_hdr:
                smug_end = _consume_header_redacted_tail(text, dbl_red_end, line_end, allow_pct=True, chained=True)
            else:
                smug_end = _consume_redacted_smuggled(text, dbl_red_end, chained=True)
            last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                text,
                val_pos,
                val_pos,
                smug_end,
                auth_tail_until,
                colon_checked_until,
                allow_pct_hdr,
                out,
                last_flush,
                check_start_filter=False,
                skip_kv_boundary=True,
                stop_on_digest=in_auth_tail,
            )
            continue

        u_match = _UNQUOTED_VAL_RE.match(text, val_pos)
        if not u_match:
            continue
        val_end = u_match.end()
        while (
            val_end < length
            and text[val_end] == "]"
            and val_end + 1 - len(REDACTED) >= val_pos
            and text.startswith(REDACTED, val_end + 1 - len(REDACTED))
        ):
            val_end += 1
            u_next = _UNQUOTED_VAL_RE.match(text, val_end)
            if u_next is not None:
                val_end = u_next.end()
        if is_pct_sep and "%" in text[val_pos:val_end]:
            val_end = _find_pct_kv_end(text, val_pos, val_end)
            if val_end <= val_pos:
                low_v = text[val_pos : min(length, val_pos + 5)].lower()
                if m_start < auth_tail_until or low_v.startswith(("%3b", "%253b", "%26", "%2526", "%23", "%2523")):
                    nl = text.find("\n", val_pos)
                    line_end = length if nl == -1 else nl
                    in_auth_tail = m_start < auth_tail_until
                    if not in_auth_tail:
                        auth_tail_until = line_end
                    last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                        text,
                        val_pos,
                        val_pos,
                        val_pos,
                        auth_tail_until,
                        colon_checked_until,
                        allow_pct_hdr,
                        out,
                        last_flush,
                        check_start_filter=False,
                        skip_kv_boundary=True,
                        stop_on_digest=in_auth_tail,
                    )
                    continue
                skip_until = val_pos
                continue
        raw_val = text[val_pos:val_end]
        skip_red = raw_val.lower() in _NON_SECRET_SENTINELS
        if not skip_red and norm_key == "pass" and (raw_val.isdigit() or raw_val.endswith("%")):
            skip_red = True
        if not skip_red and norm_key == "sig":
            preceded_by_query = m_start > 0 and text[m_start - 1] in ("?", "&")
            is_eq = sep_low.startswith("=") or sep_low.startswith("%3d") or sep_low.startswith("%253d")
            if raw_val.upper() in _SIGNAL_NAMES:
                skip_red = True
            elif not preceded_by_query:
                if not is_eq:
                    if raw_val.lower() in _PROSE_STOPWORDS or (raw_val.isdigit() and len(raw_val) <= 2):
                        skip_red = True
                elif raw_val.isdigit() and len(raw_val) <= 2:
                    skip_red = True
        if (
            not skip_red
            and norm_key == "token"
            and raw_val.lower() in _PROSE_STOPWORDS
            and not (sep_low.startswith("=") or sep_low.startswith("%3d") or sep_low.startswith("%253d"))
        ):
            skip_red = True
        if not skip_red:
            nl = text.find("\n", val_end)
            line_end = length if nl == -1 else nl
            in_auth_tail = m_start < auth_tail_until
            if not in_auth_tail:
                auth_tail_until = line_end
            if is_pct_sep or allow_pct_hdr:
                smug_end = _consume_header_redacted_tail(text, val_end, line_end, allow_pct=True)
            else:
                smug_end = _consume_redacted_smuggled(text, val_end)
            last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_redacted(
                text,
                val_pos,
                val_pos,
                smug_end,
                auth_tail_until,
                colon_checked_until,
                allow_pct_hdr,
                out,
                last_flush,
                check_start_filter=False,
                skip_kv_boundary=True,
                stop_on_digest=in_auth_tail,
            )
        else:
            nl = text.find("\n", val_end)
            line_end = length if nl == -1 else nl
            last_flush, skip_until, colon_checked_until = _apply_auth_tail_after_kv(
                text,
                m_start,
                val_end,
                auth_tail_until if m_start < auth_tail_until else line_end,
                colon_checked_until,
                allow_pct_hdr,
                out,
                last_flush,
            )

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
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].lstrip("(").startswith("-"):
        idx += 1
    if idx >= len(tokens):
        return "", False
    cmd = tokens[idx].lstrip("(\"'").rsplit("/", 1)[-1].lower()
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
        if "%" in text:
            nl = text.find("\n", val_start)
            line_end = length if nl == -1 else nl
            smug_end = _consume_header_redacted_tail(text, val_start + len(REDACTED), line_end, allow_pct=True)
        else:
            smug_end = _consume_redacted_smuggled(text, val_start + len(REDACTED))
        return REDACTED, smug_end
    if text.startswith("//" + REDACTED, val_start):
        if "%" in text:
            nl = text.find("\n", val_start)
            line_end = length if nl == -1 else nl
            smug_end = _consume_header_redacted_tail(
                text, val_start + 2 + len(REDACTED), line_end, allow_pct=True, chained=True
            )
        else:
            smug_end = _consume_redacted_smuggled(text, val_start + 2 + len(REDACTED), chained=True)
        return REDACTED, smug_end
    u_match = _UNQUOTED_VAL_RE.match(text, val_start)
    if not u_match:
        return "", val_start
    u_end = u_match.end()
    while (
        u_end < length
        and text[u_end] == "]"
        and u_end + 1 - len(REDACTED) >= val_start
        and text.startswith(REDACTED, u_end + 1 - len(REDACTED))
    ):
        u_end += 1
        u_next = _UNQUOTED_VAL_RE.match(text, u_end)
        if u_next is not None:
            u_end = u_next.end()
    val_end = _trim_trailing_punct(text, val_start, u_end)
    if val_end <= val_start:
        return "", val_start
    raw_val = text[val_start:val_end]
    if raw_val.startswith("--"):
        return raw_val, val_end
    if len(raw_val) == 2 and raw_val.startswith("-") and raw_val[1].isalpha():
        return raw_val, val_end
    return REDACTED, val_end


def _find_cli_tail_limit(segment: str, start: int, line_end: int) -> int:
    """Stop CLI redacted-tail scanning before a following CLI flag or URL."""
    pos = start
    while pos < line_end:
        ch = segment[pos]
        if ch in " \t":
            ws_end = _skip_ws(segment, pos, line_end)
            if ws_end < line_end:
                nch = segment[ws_end]
                if (
                    nch == "-"
                    and ws_end + 1 < line_end
                    and (segment[ws_end + 1].isalpha() or segment[ws_end + 1] == "-")
                ):
                    return pos
                if segment.startswith(("http://", "https://"), ws_end):
                    return pos
            pos = ws_end
            continue
        pos += 1
    return line_end


def _apply_cli_redacted_tail(
    segment: str,
    rep_start: int,
    base_end: int,
    tail_start: int,
    line_end: int,
    out: list[str],
    last_flush: int,
    *,
    chained: bool = False,
) -> int:
    allow_pct = "%" in segment
    if allow_pct:
        smug_end = _consume_header_redacted_tail(segment, tail_start, line_end, allow_pct=True, chained=chained)
    else:
        smug_end = _consume_redacted_smuggled(segment, tail_start, chained=chained, allow_pct=False)
    tail_limit = _find_cli_tail_limit(segment, smug_end, line_end)
    last_flush, skip_until, checked_until = _apply_auth_tail_after_redacted(
        segment,
        rep_start,
        base_end,
        smug_end,
        tail_limit,
        tail_start,
        allow_pct,
        out,
        last_flush,
        check_start_filter=False,
        skip_kv_boundary=True,
        stop_on_digest=False,
    )
    if last_flush <= rep_start:
        out.append(segment[last_flush:rep_start])
        out.append(REDACTED)
        last_flush = smug_end
        skip_until = max(skip_until, smug_end)
    scan_from = max(skip_until, smug_end)
    if scan_from < tail_limit:
        last_flush, checked_until = _apply_auth_tail_scan_kv(
            segment,
            scan_from,
            tail_limit,
            checked_until,
            allow_pct,
            out,
            last_flush,
            stop_on_digest=False,
        )
    return last_flush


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
            if rep == REDACTED:
                is_red = segment.startswith(REDACTED, val_start)
                is_chained = segment.startswith("//" + REDACTED, val_start)
                tail_start = (
                    val_start + 2 + len(REDACTED) if is_chained else (val_start + len(REDACTED) if is_red else new_pos)
                )
                base_end = val_start + len(REDACTED) if is_red else val_start
                pos = _apply_cli_redacted_tail(
                    segment, val_start, base_end, tail_start, length, out, val_start, chained=is_chained
                )
            else:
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
            raw_att_end = short_m.end()
            while (
                raw_att_end < length
                and segment[raw_att_end] == "]"
                and raw_att_end + 1 - len(REDACTED) >= att_start
                and segment.startswith(REDACTED, raw_att_end + 1 - len(REDACTED))
            ):
                raw_att_end += 1
                u_next = _UNQUOTED_VAL_RE.match(segment, raw_att_end)
                if u_next is not None:
                    raw_att_end = u_next.end()
            att_end = _trim_trailing_punct(segment, att_start, raw_att_end)
            if segment.startswith(REDACTED, att_start):
                is_dbl_dash = short_m.start() > 0 and segment[short_m.start() - 1] == "-"
                allow_pct = "%" in segment
                smug_end = (
                    att_end
                    if is_dbl_dash
                    else (
                        _consume_header_redacted_tail(segment, att_start + len(REDACTED), length, allow_pct=True)
                        if allow_pct
                        else _consume_redacted_smuggled(segment, att_start + len(REDACTED), allow_pct=False)
                    )
                )
                should_redact = (flag == "-u" and (":" in segment[att_start:smug_end] or cmd in _USER_FLAG_CMDS)) or (
                    flag in ("-p", "-P", "-a") and cmd in _PASS_FLAG_CMDS
                )
                if should_redact:
                    if is_dbl_dash:
                        out.append(segment[pos : att_start + len(REDACTED)])
                        pos = att_start + len(REDACTED)
                    else:
                        out.append(segment[pos : short_m.start()])
                        out.append(flag)
                        pos = _apply_cli_redacted_tail(
                            segment,
                            att_start,
                            att_start + len(REDACTED),
                            att_start + len(REDACTED),
                            length,
                            out,
                            att_start,
                        )
                else:
                    out.append(segment[pos:smug_end])
                    pos = smug_end
                continue
            if segment.startswith("//" + REDACTED, att_start):
                allow_pct = "%" in segment
                smug_end = (
                    _consume_header_redacted_tail(
                        segment, att_start + 2 + len(REDACTED), length, allow_pct=True, chained=True
                    )
                    if allow_pct
                    else _consume_redacted_smuggled(
                        segment, att_start + 2 + len(REDACTED), chained=True, allow_pct=False
                    )
                )
                should_redact = (flag == "-u" and cmd in _USER_FLAG_CMDS) or (
                    flag in ("-p", "-P", "-a") and cmd in _PASS_FLAG_CMDS
                )
                if should_redact:
                    out.append(segment[pos : short_m.start()])
                    out.append(flag)
                    pos = _apply_cli_redacted_tail(
                        segment,
                        att_start,
                        att_start,
                        att_start + 2 + len(REDACTED),
                        length,
                        out,
                        att_start,
                        chained=True,
                    )
                else:
                    out.append(segment[pos:smug_end])
                    pos = smug_end
                continue
            if att_end <= att_start:
                out.append(segment[pos : short_m.end()])
                pos = short_m.end()
                continue
            attached_clean = segment[att_start:att_end]
            should_redact = (flag == "-u" and (":" in attached_clean or cmd in _USER_FLAG_CMDS)) or (
                flag in ("-p", "-P", "-a") and cmd in _PASS_FLAG_CMDS
            )
            if should_redact:
                out.append(segment[pos : short_m.start()])
                out.append(flag)
                out.append(REDACTED)
                pos = att_end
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
            if peek_val == REDACTED:
                is_red = segment.startswith(REDACTED, val_start)
                is_chained = segment.startswith("//" + REDACTED, val_start)
                tail_start = (
                    val_start + 2 + len(REDACTED) if is_chained else (val_start + len(REDACTED) if is_red else peek_end)
                )
                base_end = val_start + len(REDACTED) if is_red else val_start
                pos = _apply_cli_redacted_tail(
                    segment, val_start, base_end, tail_start, length, out, val_start, chained=is_chained
                )
            else:
                out.append(peek_val)
                pos = peek_end
        else:
            out.append(segment[pos : short_m.end()])
            pos = short_m.end()
    return "".join(out)


def _is_already_redacted_userinfo(userinfo: str) -> bool:
    if userinfo == REDACTED:
        return True
    suffix = ":" + REDACTED
    if not userinfo.endswith(suffix):
        return False
    user_part = userinfo[: -len(suffix)]
    if not user_part:
        return False
    if user_part == "u/" + REDACTED:
        return True
    user_low = user_part.lower()
    if (
        "/" in user_part
        or ":" in user_part
        or "%2f" in user_low
        or "%252f" in user_low
        or "%3a" in user_low
        or "%253a" in user_low
        or any(ch.isspace() for ch in user_part)
    ):
        return False
    return True


def _redact_bare_at_userinfo(text: str) -> str:
    if "@" not in text:
        return text
    length = len(text)
    out: list[str] | None = None
    last_flush = 0
    scan_bound = 0
    search_pos = 0
    prev_was_red_at = False
    prev_red_at_end = -1
    stop_back = " \t\n\r\v\f\"'`<>;&|,})(=?"
    stop_fwd = " \t\n\r\v\f\"'`<>;&|,})"

    while search_pos < length:
        at = text.find("@", search_pos)
        if at == -1:
            break
        start = at
        red_enc_prefix_start = -1
        while start > scan_bound and text[start - 1] not in stop_back:
            if (
                start - scan_bound >= 3 + len(REDACTED)
                and text[start - 3 : start].lower() in ("%20", "%23", "%26", "%2c", "%3b")
                and text.startswith(REDACTED, start - 3 - len(REDACTED))
            ):
                red_enc_prefix_start = start - 3 - len(REDACTED)
                break
            if (
                start - scan_bound >= 5 + len(REDACTED)
                and text[start - 5 : start].lower() in ("%2520", "%2523", "%2526", "%252c", "%253b")
                and text.startswith(REDACTED, start - 5 - len(REDACTED))
            ):
                red_enc_prefix_start = start - 5 - len(REDACTED)
                break
            start -= 1

        # Scan after '@' (preserving atomic [REDACTED] if present).
        if text.startswith(REDACTED, at + 1):
            after_end = at + 1 + len(REDACTED)
        else:
            after_end = at + 1
            while after_end < length and text[after_end] not in stop_fwd:
                if text[after_end] == "[" and text.startswith(REDACTED, after_end):
                    after_end += len(REDACTED)
                    continue
                if text[after_end] in "]@":
                    break
                after_end += 1
        trim_after_end = _trim_trailing_punct(text, at + 1, after_end)
        after_at = text[at + 1 : trim_after_end]

        userinfo = text[start:at]
        if prev_was_red_at and start == prev_red_at_end and userinfo:
            if out is None:
                out = []
            # Merge chained user:p@ss@host into a single [REDACTED]@host (or [REDACTED]).
            if after_at.startswith("/") or after_at == REDACTED or (after_at and not _is_host_like(after_at)):
                out.pop()
                out.append(REDACTED)
                last_flush = trim_after_end if trim_after_end > at + 1 else after_end
                prev_was_red_at = False
                prev_red_at_end = -1
                scan_bound = last_flush
                search_pos = last_flush
                continue
            last_flush = at + 1
            prev_red_at_end = at + 1
            scan_bound = at + 1
            search_pos = at + 1
            continue

        prev_was_red_at = False
        prev_red_at_end = -1

        if not userinfo:
            scan_bound = at + 1
            search_pos = at + 1
            continue

        if _is_already_redacted_userinfo(userinfo):
            if after_at and (after_at.startswith("/") or not _is_host_like(after_at)):
                if out is None:
                    out = []
                out.append(text[last_flush:start])
                out.append(REDACTED)
                last_flush = trim_after_end if trim_after_end > at + 1 else after_end
                scan_bound = last_flush
                search_pos = last_flush
                continue
            scan_bound = at + 1
            search_pos = at + 1
            continue

        should_redact = False
        is_scheme_url = False
        if ":" in userinfo:
            left = userinfo.split(":", 1)[0].lower()
            if left == "mailto" and userinfo.count(":") == 1:
                is_scheme_url = True
            elif left in _SCHEME_NAMES and userinfo.startswith(left + "://"):
                after_scheme = userinfo[len(left) + 3 :]
                if ":" in after_scheme and not (
                    userinfo.endswith("/") and "/" not in after_scheme[:-1] and _is_host_like(after_scheme)
                ):
                    should_redact = True
                else:
                    is_scheme_url = True
            else:
                should_redact = True

        if not should_redact and not is_scheme_url and not userinfo.endswith("/"):
            if _has_pct_hex(userinfo):
                should_redact = True
            elif "/" in userinfo and not userinfo.startswith("/") and userinfo.count("/") == 1:
                prefix, user_part = userinfo.split("/", 1)
                if (
                    prefix.lower() not in _BENIGN_EMAIL_PREFIXES
                    or _looks_like_smuggled_secret(user_part)
                    or (after_at and not _is_host_like(after_at))
                ) and not _is_host_like(prefix):
                    should_redact = True
            elif after_at.startswith("/"):
                should_redact = True

        rep_start = start
        if (
            not should_redact
            and not is_scheme_url
            and red_enc_prefix_start != -1
            and ((after_at and not _is_host_like(after_at)) or _looks_like_smuggled_secret(userinfo))
        ):
            should_redact = True
            rep_start = red_enc_prefix_start
        if not should_redact and start > max(last_flush, scan_bound) and text[start - 1] in " \t":
            min_bound = max(last_flush, scan_bound)
            prev_end = start
            matched_red = False
            last_red_start = -1
            while prev_end > min_bound:
                ws_probe = prev_end
                while ws_probe > min_bound and text[ws_probe - 1] in " \t":
                    ws_probe -= 1
                if ws_probe == prev_end:
                    break
                if ws_probe - len(REDACTED) >= min_bound and text.startswith(REDACTED, ws_probe - len(REDACTED)):
                    matched_red = True
                    last_red_start = ws_probe - len(REDACTED)
                    prev_end = last_red_start
                    continue
                break
            if matched_red and last_red_start != -1:
                preceded_by_sep = last_red_start > min_bound and text[last_red_start - 1] in "/:"
                if preceded_by_sep or _looks_like_smuggled_secret(userinfo):
                    should_redact = True
                    rep_start = last_red_start
                    if preceded_by_sep:
                        while rep_start > min_bound and text[rep_start - 1] not in stop_back:
                            rep_start -= 1

        if should_redact:
            if out is None:
                out = []
            if rep_start == start and (
                after_at == "" or after_at.startswith("/") or after_at == REDACTED or not _is_host_like(after_at)
            ):
                min_bound = max(last_flush, scan_bound)
                probe_r = rep_start
                while probe_r - len(REDACTED) >= min_bound and text.startswith(REDACTED, probe_r - len(REDACTED)):
                    rep_start = probe_r - len(REDACTED)
                    probe_r = rep_start
                if rep_start == start and start > last_flush and text[start - 1] == "@":
                    ws_p = start - 1
                    while ws_p > last_flush and text[ws_p - 1] in " \t":
                        ws_p -= 1
                    if ws_p - len(REDACTED) >= last_flush and text.startswith(REDACTED, ws_p - len(REDACTED)):
                        rep_start = ws_p - len(REDACTED)
                elif rep_start == start and start > min_bound and text[start - 1] in " \t":
                    ws_p = start
                    while ws_p > min_bound and text[ws_p - 1] in " \t":
                        ws_p -= 1
                    if ws_p - len(REDACTED) >= min_bound and text.startswith(REDACTED, ws_p - len(REDACTED)):
                        rep_start = ws_p - len(REDACTED)
                    elif (
                        ws_p - 2 >= min_bound
                        and text[ws_p - 2 : ws_p] == "//"
                        and (ws_p - 3 < min_bound or text[ws_p - 3] != ":")
                    ):
                        sl_p = ws_p - 2
                        while sl_p > min_bound and text[sl_p - 1] in " \t":
                            sl_p -= 1
                        if sl_p - len(REDACTED) >= min_bound and text.startswith(REDACTED, sl_p - len(REDACTED)):
                            rep_start = sl_p - len(REDACTED)
            out.append(text[last_flush:rep_start])
            if after_at == "" or after_at.startswith("/") or after_at == REDACTED or not _is_host_like(after_at):
                out.append(REDACTED)
                end_pos = trim_after_end if trim_after_end > at + 1 else (after_end if after_at == REDACTED else at + 1)
                last_flush = end_pos
                scan_bound = end_pos
                search_pos = end_pos
            else:
                out.append(REDACTED + "@")
                last_flush = at + 1
                prev_was_red_at = True
                prev_red_at_end = at + 1
                scan_bound = at + 1
                search_pos = at + 1
            continue

        scan_bound = at + 1
        search_pos = at + 1

    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


def _redact_bare_slash_only_pw(text: str) -> str:
    if ":/" not in text:
        return text
    length = len(text)
    out: list[str] | None = None
    last_flush = 0
    pos = 0
    stop_fwd = " \t\n\r\v\f\"'`<>;&|,}]("

    while pos < length:
        idx = text.find(":/", pos)
        if idx == -1:
            break
        if idx + 2 < length and text[idx + 2] == "/":
            pos = idx + 3
            continue
        left_start = idx
        while left_start > last_flush and (text[left_start - 1].isalnum() or text[left_start - 1] in "._-"):
            left_start -= 1
        pct_sep_before = False
        if left_start > last_flush and text[left_start - 1] == "%":
            pd = _pct_delim_code(text, left_start - 1, idx)
            if pd is not None:
                left_start += pd[1] - 1
                pct_sep_before = pd[0] in _PCT_SEP_CODES or pd[0] in ("22", "27")
        right_start = idx + 2
        right_end = right_start
        while right_end < length:
            if text[right_end] == "[" and text.startswith(REDACTED, right_end):
                right_end += len(REDACTED)
                continue
            if text[right_end] in stop_fwd:
                break
            right_end += 1
        right_trim_end = _trim_trailing_punct(text, right_start, right_end)
        right = text[right_start:right_trim_end]
        left = text[left_start:idx]

        kv_check_start = right_start
        while kv_check_start < right_trim_end:
            if text[kv_check_start] in "#;&,":
                kv_check_start += 1
                continue
            pd_l = _pct_delim_code(text, kv_check_start, right_trim_end) if text[kv_check_start] == "%" else None
            if pd_l is not None and pd_l[0] in ("23", "3b", "26", "2c"):
                kv_check_start += pd_l[1]
                continue
            break
        kv_check_end = kv_check_start
        while kv_check_end < right_trim_end:
            if text[kv_check_end] in "#;&,":
                break
            if text[kv_check_end] == "%":
                pd_e = _pct_delim_code(text, kv_check_end, right_trim_end)
                if pd_e is not None and pd_e[0] in ("23", "3b", "26", "2c"):
                    break
            kv_check_end += 1

        has_sens_kv = _contains_sensitive_kv_key(text, kv_check_start, kv_check_end, length)
        should_redact = False
        redact_left_only = False
        if (
            right
            and "/" not in right
            and not right.startswith(REDACTED)
            and right.lower() not in _UNIX_TOP_DIRS
            and right.lower() not in _PROSE_STOPWORDS
            and right.lower() not in _NON_SECRET_SENTINELS
            and not has_sens_kv
            and not (
                right.lower().endswith(("=", ":", "%3d", "%253d", "%3a", "%253a"))
                and right_trim_end < length
                and text[right_trim_end] in ('"', "'")
            )
        ):
            if left == "":
                if (
                    pct_sep_before
                    or left_start == 0
                    or not (text[left_start - 1].isalnum() or text[left_start - 1] in "._-")
                ):
                    should_redact = True
            elif (
                len(left) >= 2
                and left.lower() not in _SCHEME_NAMES
                and left.lower() not in _NON_USER_LABELS
                and not _is_host_like(left)
                and (
                    ":" in right
                    or len(right) >= 6
                    or any(ch.isdigit() for ch in right)
                    or (any(ch.islower() for ch in right) and any(ch.isupper() for ch in right))
                )
            ):
                should_redact = True
            elif (
                len(left) == 1
                and left.isalnum()
                and right.lower() not in _WINDOWS_TOP_DIRS
                and not (left.isupper() and _is_plain_dir_name(right))
                and (
                    ":" in right
                    or len(right) >= 6
                    or any(ch.isdigit() for ch in right)
                    or (any(ch.islower() for ch in right) and any(ch.isupper() for ch in right))
                    or any(not ch.isalnum() and ch not in "_-" for ch in right)
                )
            ):
                should_redact = True
        elif has_sens_kv and len(left) >= 6 and _looks_like_smuggled_secret(left):
            should_redact = True
            redact_left_only = True

        if should_redact:
            if out is None:
                out = []
            rep_start = left_start
            if len(left) <= 1 and left_start > last_flush:
                prev_end = left_start
                while prev_end > last_flush:
                    if prev_end - len(REDACTED) >= last_flush and text.startswith(REDACTED, prev_end - len(REDACTED)):
                        rep_start = prev_end - len(REDACTED)
                        prev_end = rep_start
                        continue
                    ws_probe = prev_end
                    while ws_probe > last_flush:
                        if text[ws_probe - 1] in " \t":
                            ws_probe -= 1
                        elif ws_probe - 5 >= last_flush and text[ws_probe - 5 : ws_probe].lower() == "%2520":
                            ws_probe -= 5
                        elif ws_probe - 3 >= last_flush and text[ws_probe - 3 : ws_probe].lower() == "%20":
                            ws_probe -= 3
                        else:
                            break
                    if ws_probe == prev_end:
                        break
                    if ws_probe - len(REDACTED) >= last_flush and text.startswith(REDACTED, ws_probe - len(REDACTED)):
                        rep_start = ws_probe - len(REDACTED)
                        prev_end = rep_start
                        continue
                    break
            out.append(text[last_flush:rep_start])
            out.append(REDACTED)
            end_pos = idx if redact_left_only else right_trim_end
            last_flush = end_pos
            pos = idx + 2 if redact_left_only else end_pos
            continue

        pos = right_end if right_end > idx + 2 else idx + 2

    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


def _redact_bare_userinfo(text: str) -> str:
    if "@" in text:
        text = _redact_bare_at_userinfo(text)
    if ":/" in text:
        text = _redact_bare_slash_only_pw(text)
    return text


def _redact_pct_bearer(text: str) -> str:
    if "%" not in text or "bearer" not in text.lower():
        return text
    matches = list(_PCT_BEARER_RE.finditer(text))
    if not matches:
        return text
    out: list[str] = []
    pos = 0
    checked_until = 0
    length = len(text)
    cached_nl = -2
    line_end = length
    for idx, match in enumerate(matches):
        if match.start() < pos:
            continue
        label = match.group(1)
        space = match.group(2)
        tok_start = match.end()
        if "%" not in space:
            continue
        if tok_start > cached_nl:
            cached_nl = text.find("\n", tok_start)
            line_end = length if cached_nl == -1 else cached_nl
        if _is_pct_header_boundary(text, tok_start, line_end, True):
            continue
        tok_end = _scan_header_tok_end(text, tok_start, line_end, True)
        trim_end = _trim_trailing_punct(text, tok_start, tok_end)
        if trim_end <= tok_start:
            continue
        tok = text[tok_start:trim_end]
        is_red = tok.startswith(REDACTED)
        is_chained = tok.startswith("//" + REDACTED)
        if not is_red and not is_chained:
            tok_low = tok.lower()
            if tok_low in _NON_SECRET_SENTINELS or (label == "Bearer" and tok_low in _PROSE_STOPWORDS):
                continue
            if not (_is_token_like_bearer(tok) or label == "Bearer"):
                continue
        next_start = matches[idx + 1].start() if idx + 1 < len(matches) else length
        tail_limit = min(line_end, next_start)
        tail_start = (
            tok_start + 2 + len(REDACTED) if is_chained else (tok_start + len(REDACTED) if is_red else trim_end)
        )
        keep_end = _consume_header_redacted_tail(text, tail_start, line_end, allow_pct=True, chained=is_chained)
        if keep_end > tail_limit:
            next_idx = idx + 1
            while next_idx < len(matches) and matches[next_idx].start() < keep_end:
                next_idx += 1
            next_start = matches[next_idx].start() if next_idx < len(matches) else length
            tail_limit = min(line_end, next_start)
        out.append(text[pos:tok_start])
        base_end = tok_start + len(REDACTED) if is_red else tok_start
        pos, _, checked_until = _apply_auth_tail_after_redacted(
            text,
            tok_start,
            base_end,
            keep_end,
            tail_limit,
            checked_until,
            True,
            out,
            tok_start,
            check_start_filter=True,
            skip_kv_boundary=True,
            stop_on_digest=False,
        )
        if is_red and pos == tok_start:
            out.append(REDACTED)
            pos = keep_end
        if (
            pos < tail_limit
            and checked_until < tail_limit
            and (
                keep_end > tail_start
                or _should_check_auth_tail_start(text, _skip_ws_or_pct_sp(text, pos, tail_limit), tail_limit, True)
            )
        ):
            pos, adv_checked = _advance_scheme_redacted_tail(text, pos, tail_limit, line_end, True, out)
            checked_until = max(checked_until, pos, adv_checked)
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _advance_scheme_redacted_tail(
    text: str, pos: int, tail_limit: int, line_end: int, allow_pct: bool, out: list[str]
) -> tuple[int, int]:
    checked_until = pos
    while pos < tail_limit and out and out[-1] in (REDACTED, " "):
        prev_pos = pos
        adv_pos = _skip_ws_or_pct_sp(text, pos, tail_limit) if allow_pct else _skip_ws(text, pos, tail_limit)
        if adv_pos >= tail_limit:
            return pos, checked_until
        if adv_pos > pos:
            gap_end = (
                _consume_header_redacted_tail(text, pos, tail_limit, allow_pct=True, chained=False)
                if allow_pct
                else _consume_redacted_smuggled(text, pos, chained=False, allow_pct=False)
            )
            if gap_end > adv_pos:
                pos = gap_end
                continue
        elif out[-1] == REDACTED and _is_pct_header_boundary(text, pos, tail_limit, allow_pct):
            if _is_plain_pct_cookie_qs(text, pos, tail_limit, allow_semi=True):
                return pos, checked_until
            tmp_out: list[str] = []
            pos, _, c_end = _apply_auth_tail_after_redacted(
                text,
                pos,
                pos,
                pos,
                tail_limit,
                pos,
                allow_pct,
                tmp_out,
                pos,
                check_start_filter=False,
                skip_kv_boundary=True,
                stop_on_digest=False,
            )
            checked_until = max(checked_until, pos, c_end)
            if len(tmp_out) >= 2 and tmp_out[0] == "" and tmp_out[1] == REDACTED:
                out.extend(tmp_out[2:])
            else:
                out.extend(tmp_out)
            if pos > prev_pos:
                continue
        else:
            tail_slice = " " + text[pos:tail_limit]
            gap_end = (
                _consume_header_redacted_tail(tail_slice, 0, len(tail_slice), allow_pct=True, chained=False)
                if allow_pct
                else _consume_redacted_smuggled(tail_slice, 0, chained=False, allow_pct=False)
            )
            if gap_end > 0:
                new_pos = pos + gap_end - 1
                if out[-1] == " " and (
                    new_pos >= line_end
                    or (new_pos < tail_limit and _is_pct_header_boundary(text, new_pos, tail_limit, allow_pct))
                ):
                    out.pop()
                pos = new_pos
                if pos > prev_pos:
                    continue
        kv_pos = _skip_auth_tail_delim(text, pos, tail_limit, allow_pct)
        if text.startswith(":/", kv_pos):
            kv_pos = (
                _skip_ws_or_pct_sp(text, kv_pos + 2, tail_limit)
                if allow_pct
                else _skip_ws(text, kv_pos + 2, tail_limit)
            )
        kv_m = _KV_RE.match(text, kv_pos, tail_limit)
        if kv_m is not None and _strip_kv_sep(kv_m.group(3)) in (":", "%3a", "%253a"):
            rep, v_s, r_e, c_e = _redact_auth_tail_gap(text, kv_m.end(), tail_limit, allow_pct, stop_on_digest=False)
            if rep is not None and r_e > prev_pos:
                checked_until = max(checked_until, r_e, c_e)
                if out[-1] == " " and text[pos:v_s].startswith(" "):
                    out.pop()
                out.append(text[pos:v_s])
                out.append(rep)
                pos = r_e
                if pos < tail_limit and checked_until < tail_limit:
                    scan_out: list[str] = []
                    last_f, scan_c = _apply_auth_tail_scan_kv(
                        text, pos, tail_limit, max(pos, checked_until), allow_pct, scan_out, pos, stop_on_digest=False
                    )
                    checked_until = max(checked_until, scan_c)
                    if scan_out:
                        out.extend(scan_out)
                        out.append(text[last_f:tail_limit])
                        return tail_limit, tail_limit
                continue
            if rep is None:
                checked_until = max(checked_until, c_e)
        if kv_pos < tail_limit and checked_until < tail_limit:
            scan_out = []
            last_f, scan_c = _apply_auth_tail_scan_kv(
                text, kv_pos, tail_limit, max(pos, checked_until), allow_pct, scan_out, pos, stop_on_digest=False
            )
            checked_until = max(checked_until, scan_c)
            if scan_out:
                if out[-1] == " " and scan_out[0].startswith(" "):
                    out.pop()
                out.extend(scan_out)
                out.append(text[last_f:tail_limit])
                return tail_limit, tail_limit
        return pos, checked_until
    if pos < tail_limit and checked_until < tail_limit:
        scan_out = []
        last_f, scan_c = _apply_auth_tail_scan_kv(
            text, pos, tail_limit, max(pos, checked_until), allow_pct, scan_out, pos, stop_on_digest=False
        )
        checked_until = max(checked_until, scan_c)
        if scan_out:
            out.extend(scan_out)
            out.append(text[last_f:tail_limit])
            return tail_limit, tail_limit
    return pos, checked_until


def _bearer_smug_pass(text: str) -> str:
    if "bearer" not in text.lower():
        return text
    allow_pct = "%" in text
    length = len(text)
    matches = list(_BEARER_RE.finditer(text))
    out: list[str] = []
    pos = 0
    checked_until = 0
    cached_nl = -2
    line_end = length
    for idx, match in enumerate(matches):
        if match.start() < pos:
            continue
        out.append(text[pos : match.start()])
        label = match.group(1)
        space = match.group(2)
        tok_start = match.start(3)
        tok_end = match.end(3)
        if tok_start > cached_nl:
            cached_nl = text.find("\n", tok_start)
            line_end = length if cached_nl == -1 else cached_nl
        while (
            tok_end < line_end
            and text[tok_end] == "]"
            and tok_end + 1 - len(REDACTED) >= tok_start
            and text.startswith(REDACTED, tok_end + 1 - len(REDACTED))
        ):
            tok_end += 1
            u_next = _UNQUOTED_VAL_RE.match(text, tok_end, line_end)
            if u_next is not None:
                tok_end = u_next.end()
        q_probe = tok_start
        while q_probe < line_end:
            if text[q_probe] in ":=":
                q_probe += 1
                continue
            if allow_pct and text[q_probe] == "%":
                pd = _pct_delim_code(text, q_probe, line_end)
                if pd is not None and pd[0] in ("3a", "3d"):
                    q_probe += pd[1]
                    continue
            break
        while q_probe < line_end:
            if text[q_probe] == "\\":
                q_probe += 1
                continue
            if allow_pct and text[q_probe] == "%":
                pd = _pct_delim_code(text, q_probe, line_end)
                if pd is not None and pd[0] == "5c":
                    q_probe += pd[1]
                    continue
            break
        quoted_end = -1
        if q_probe < line_end:
            if text[q_probe] in ('"', "'"):
                if allow_pct:
                    quoted_end = _consume_in_pct_quote(text, q_probe + 1, line_end, text[q_probe])
                else:
                    q_m = (_QUOTED_D_RE if text[q_probe] == '"' else _QUOTED_S_RE).match(text, q_probe, line_end)
                    if q_m is not None:
                        quoted_end = q_m.end()
            elif allow_pct and text[q_probe] == "%":
                pq = _match_pct_quote(text, q_probe, line_end)
                if pq is not None:
                    quoted_end = _consume_in_pct_quote(text, q_probe + pq[1], line_end, pq[0])
        if quoted_end > tok_start:
            tok_end = quoted_end
        elif allow_pct and "%" in match.group(3):
            pct_end = _find_pct_kv_end(text, tok_start, tok_end)
            if pct_end > tok_start:
                tok_end = pct_end
            elif _starts_with_kv_boundary(text, tok_start, line_end, True):
                pd0 = _pct_delim_code(text, tok_start, line_end)
                after0 = _skip_ws_or_pct_sp(text, tok_start + pd0[1], line_end) if pd0 is not None else tok_start + 1
                km0 = _KV_RE.match(text, after0, line_end)
                if km0 is not None and _is_secret_key_name(km0.group(2))[0]:
                    tok_end = pct_end
        if tok_end <= tok_start:
            out.append(label)
            out.append(space)
            pos = tok_start
            continue
        tok = text[tok_start:tok_end]
        is_red = tok.startswith(REDACTED) or tok.startswith("//" + REDACTED)
        should_redact = is_red or (
            (_is_token_like_bearer(tok) or label == "Bearer")
            and not (label == "Bearer" and tok.lower() in _PROSE_STOPWORDS and tok_end == match.end(3))
        )
        if should_redact:
            next_start = matches[idx + 1].start() if idx + 1 < len(matches) else length
            tail_limit = min(line_end, next_start)
            is_chained = tok.startswith("//")
            keep_end = (
                _consume_header_redacted_tail(text, tok_end, line_end, allow_pct=True, chained=is_chained)
                if allow_pct
                else _consume_redacted_smuggled(text, tok_end, chained=is_chained, allow_pct=False)
            )
            if keep_end > tail_limit:
                next_idx = idx + 1
                while next_idx < len(matches) and matches[next_idx].start() < keep_end:
                    next_idx += 1
                next_start = matches[next_idx].start() if next_idx < len(matches) else length
                tail_limit = min(line_end, next_start)
            out.append(f"{label}{space}")
            pos, _, checked_until = _apply_auth_tail_after_redacted(
                text,
                tok_start,
                tok_start,
                keep_end,
                tail_limit,
                checked_until,
                allow_pct,
                out,
                tok_start,
                check_start_filter=False,
                skip_kv_boundary=True,
                stop_on_digest=False,
            )
            if pos < tail_limit and checked_until < tail_limit:
                pos, adv_checked = _advance_scheme_redacted_tail(text, pos, tail_limit, line_end, allow_pct, out)
                checked_until = max(checked_until, pos, adv_checked)
            continue
        out.append(text[match.start() : tok_end])
        pos = tok_end
    out.append(text[pos:])
    return "".join(out)


def _is_basic_b64_token(token: str) -> bool:
    low = token.lower()
    if low in _PROSE_STOPWORDS or low in _BASIC_PROSE_WORDS or low in _NON_SECRET_SENTINELS:
        return False
    if len(token) >= 4 and len(token) % 4 != 1:
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            decoded = b""
        if len(decoded) >= 3 and b":" in decoded and all(0x20 <= b <= 0x7E for b in decoded):
            return True
    if len(token) >= 12 and (
        any(ch.isdigit() for ch in token)
        or any(ch in "+/=" for ch in token)
        or (any(ch.islower() for ch in token) and any(ch.isupper() for ch in token))
    ):
        return True
    return False


def _redact_basic_b64(text: str) -> str:
    if "basic" not in text.lower():
        return text
    out: list[str] | None = None
    pos = 0
    checked_until = 0
    length = len(text)
    allow_pct = "%" in text
    cached_nl = -2
    line_end = length
    matches = list(_BASIC_RE.finditer(text))
    for idx, match in enumerate(matches):
        if match.start() < pos:
            continue
        label = match.group(1)
        space = match.group(2)
        tok = match.group(3)
        tok_start = match.start(3)
        end = match.end()
        is_red = tok.startswith(REDACTED) or tok.startswith("//" + REDACTED)
        if not is_red and end < length and text[end] == "=":
            continue
        if is_red or _is_basic_b64_token(tok):
            if out is None:
                out = []
            out.append(text[pos : match.start()])
            out.append(f"{label}{space}")
            if end > cached_nl:
                cached_nl = text.find("\n", end)
                line_end = length if cached_nl == -1 else cached_nl
            next_start = matches[idx + 1].start() if idx + 1 < len(matches) else length
            tail_limit = min(line_end, next_start)
            is_chained = tok.startswith("//")
            keep_end = (
                _consume_header_redacted_tail(text, end, line_end, allow_pct=True, chained=is_chained)
                if allow_pct
                else _consume_redacted_smuggled(text, end, chained=is_chained, allow_pct=False)
            )
            if keep_end > tail_limit:
                next_idx = idx + 1
                while next_idx < len(matches) and matches[next_idx].start() < keep_end:
                    next_idx += 1
                next_start = matches[next_idx].start() if next_idx < len(matches) else length
                tail_limit = min(line_end, next_start)
            pos, _, checked_until = _apply_auth_tail_after_redacted(
                text,
                tok_start,
                tok_start,
                keep_end,
                tail_limit,
                checked_until,
                allow_pct,
                out,
                tok_start,
                check_start_filter=False,
                skip_kv_boundary=True,
                stop_on_digest=False,
            )
            if pos < tail_limit and checked_until < tail_limit:
                pos, adv_checked = _advance_scheme_redacted_tail(text, pos, tail_limit, line_end, allow_pct, out)
                checked_until = max(checked_until, pos, adv_checked)
            continue
    if out is None:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_prose_auth_pw(text: str) -> str:
    lower = text.lower()
    if "password" not in lower and "passwd" not in lower and "passphrase" not in lower and "pwd" not in lower:
        return text
    out: list[str] | None = None
    last_flush = 0
    skip_until = 0
    length = len(text)
    for match in _PROSE_AUTH_PW_RE.finditer(text):
        if match.start() < skip_until:
            continue
        val_start = match.end()
        if val_start >= length or text[val_start] == "\n":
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
                    if out is None:
                        out = []
                    out.append(text[last_flush:val_start])
                    out.append(rep)
                    last_flush = q_match.end()
            skip_until = q_match.end()
            continue
        if text.startswith(REDACTED, val_start):
            smug_end = _consume_redacted_smuggled(text, val_start + len(REDACTED))
            if smug_end > val_start + len(REDACTED):
                if out is None:
                    out = []
                out.append(text[last_flush:val_start])
                out.append(REDACTED)
                last_flush = smug_end
            skip_until = smug_end
            continue
        u_match = _UNQUOTED_VAL_RE.match(text, val_start)
        if not u_match:
            continue
        val_end = _trim_trailing_punct(text, val_start, u_match.end())
        if val_end <= val_start:
            continue
        raw_val = text[val_start:val_end]
        low_val = raw_val.lower()
        if (
            raw_val.startswith("-")
            or _NEXT_KV_OR_FLAG_RE.match(raw_val)
            or low_val in _NON_SECRET_SENTINELS
            or low_val in _PROSE_STOPWORDS
            or low_val in _PW_PROSE_WORDS
        ):
            skip_until = val_end
            continue
        if out is None:
            out = []
        out.append(text[last_flush:val_start])
        out.append(REDACTED)
        last_flush = val_end
        skip_until = val_end
    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


def _red_at_bare_tok_repl(match: re.Match[str]) -> str:
    tok = match.group(1)
    if _is_host_like(tok):
        return match.group(0)
    trim_end = _trim_trailing_punct(tok, 0, len(tok))
    if trim_end < len(tok):
        return REDACTED + tok[trim_end:]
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
    if "private-mac" in lower or "private-hash" in lower:
        text = _PPK_MAC_HASH_RE.sub(r"\1\2\1\3\4" + REDACTED + r"\4", text)
    if "webhook" in lower or "services/" in lower or "triggers/" in lower or "workflows/" in lower:
        text = _WEBHOOK_RE.sub(_webhook_repl, text)
    if "//" in text:
        text = _redact_url_userinfo(text)
    if "%" in text and REDACTED in text:
        text = _redact_pct_slash_chains(text)
    if "=" in text or ":" in text or ("%" in text and _PCT_KV_SEP_RE.search(text)):
        text = _redact_headers_and_kv(text)
    if "-" in text:
        text = _redact_cli_flags(text)
    if "@" in text or ":/" in text:
        text = _redact_bare_userinfo(text)
    low_now = text.lower()
    if "bearer" in low_now:
        if "%" in text:
            text = _redact_pct_bearer(text)
        text = _bearer_smug_pass(text)
        low_now = text.lower()
    if "basic" in low_now:
        text = _redact_basic_b64(text)
        low_now = text.lower()
    if "digest" in low_now:
        text = _DIGEST_STANDALONE_RE.sub(r"Digest\1" + REDACTED, text)
    if "password" in low_now or "passwd" in low_now or "passphrase" in low_now or "pwd" in low_now:
        text = _redact_prose_auth_pw(text)
    text = _TOKEN_PREFIX_RE.sub(REDACTED, text)
    if "[REDACTED]@" in text:
        new_text = _RED_AT_BARE_TOK_RE.sub(_red_at_bare_tok_repl, text)
        if new_text != text:
            text = new_text
            if "//" in text:
                text = _redact_url_userinfo(text)
            low_after = text.lower()
            if "bearer" in low_after:
                text = _bearer_smug_pass(text)
            if "basic" in low_after:
                text = _redact_basic_b64(text)
    if "// [REDACTED]" in text or "//[REDACTED]" in text or "[REDACTED]//" in text or "[REDACTED] //" in text:
        text = _redact_url_userinfo(text)
    return text


def _redact_percent_encoded_spans(text: str) -> str:
    if "%" not in text:
        return text
    out: list[str] | None = None
    last_flush = 0
    skip_until = 0
    for match in _NON_DELIM_RE.finditer(text):
        m_start = match.start()
        if m_start < skip_until:
            if match.end() <= skip_until:
                continue
            m_start = skip_until
        span = text[m_start : match.end()]
        if "%" not in span or not _PCT_HEX_RE.search(span):
            continue
        d1 = unquote(span)
        rep = span
        cand_for_smug = ""
        if d1 != span:
            d1_ext = ""
            d1_ext_sep = ""
            kv_ok = False
            t_len = len(text)
            peek = match.end()
            if "//=" in d1 and span.lower().endswith(("%20", "%2520")):
                while peek < t_len:
                    if text[peek] in " \t":
                        peek += 1
                        continue
                    if text[peek] == "%":
                        if peek + 5 <= t_len and text[peek : peek + 5].lower() == "%2520":
                            peek += 5
                            continue
                        if peek + 3 <= t_len and text[peek : peek + 3].lower() == "%20":
                            peek += 3
                            continue
                    break
                if peek < t_len:
                    p_ch = text[peek]
                    if p_ch == "=" or (p_ch == ":" and not text.startswith("://", peek)):
                        d1_ext_sep = p_ch
                    elif p_ch == "%":
                        p_pd = _pct_delim_code(text, peek, t_len)
                        if p_pd is not None and p_pd[0] in ("3d", "3a"):
                            d1_ext_sep = text[peek : peek + p_pd[1]]
                    if d1_ext_sep:
                        d1_ext = d1_ext_sep if d1.endswith((" ", "\t")) else (" " + d1_ext_sep)
            if d1_ext:
                r1_ext = _redact_core(d1 + d1_ext)
                if r1_ext == d1 + d1_ext:
                    for m_kv in _KV_RE.finditer(text, m_start, min(t_len, peek + 32)):
                        if m_kv.end() > peek:
                            kv_ok = _is_secret_key_name(m_kv.group(2))[0]
                            break
                    r1 = d1 if kv_ok else _redact_core(d1)
                elif r1_ext.endswith(d1_ext):
                    r1 = r1_ext[: -len(d1_ext)]
                else:
                    r1 = _redact_core(d1)
            else:
                r1 = _redact_core(d1)
            if r1 != d1:
                rep = r1
                cand_for_smug = r1
                cur = r1
                for _ in range(2):
                    if "%" not in cur or not _PCT_HEX_RE.search(cur):
                        break
                    d_next = unquote(cur)
                    if d_next == cur:
                        break
                    r_next = _redact_core(d_next)
                    if r_next == d_next:
                        break
                    cur = r_next
                    rep = r_next
                    cand_for_smug = r_next
            elif "%" in d1:
                d2 = unquote(d1)
                if d2 != d1:
                    if d1_ext_sep:
                        d2_ext = d1_ext_sep if d2.endswith((" ", "\t")) else (" " + d1_ext_sep)
                        r2_ext = _redact_core(d2 + d2_ext)
                        if r2_ext == d2 + d2_ext:
                            r2 = d2 if kv_ok else _redact_core(d2)
                        elif r2_ext.endswith(d2_ext):
                            r2 = r2_ext[: -len(d2_ext)]
                        else:
                            r2 = _redact_core(d2)
                    else:
                        r2 = _redact_core(d2)
                    if r2 != d2:
                        rep = r2
                        cand_for_smug = r2
                    else:
                        cand_for_smug = d2
                else:
                    cand_for_smug = d1
            else:
                cand_for_smug = d1
        span_end = match.end()
        if cand_for_smug.rstrip(" \t").endswith(REDACTED):
            smug_end = _consume_header_redacted_tail(text, span_end, len(text), allow_pct=True)
            if smug_end > span_end:
                span_end = smug_end
        if rep != span or span_end > match.end():
            if out is None:
                out = []
            out.append(text[last_flush:m_start])
            out.append(rep)
            last_flush = span_end
            skip_until = span_end
    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


def _redact_unicode_escaped_spans(text: str) -> str:
    if "\\u00" not in text.lower():
        return text
    out: list[str] | None = None
    last_flush = 0
    skip_until = 0
    for match in _NON_DELIM_RE.finditer(text):
        if match.start() < skip_until:
            continue
        span = match.group(0)
        if "\\u00" not in span.lower():
            continue
        decoded = _UNI_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), span)
        rep = span
        cand_for_smug = ""
        if decoded != span:
            redacted = _redact_core(decoded)
            cand_for_smug = redacted
            if redacted != decoded:
                rep = redacted
        span_end = match.end()
        if cand_for_smug.rstrip(" \t").endswith(REDACTED):
            smug_end = _consume_redacted_smuggled(text, span_end)
            if smug_end > span_end:
                span_end = smug_end
        if rep != span or span_end > match.end():
            if out is None:
                out = []
            out.append(text[last_flush : match.start()])
            out.append(rep)
            last_flush = span_end
            skip_until = span_end
    if out is None:
        return text
    out.append(text[last_flush:])
    return "".join(out)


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
            pct_text = _redact_percent_encoded_spans(text)
            if pct_text is not text:
                text = _redact_core(pct_text)
        if "\\" in text:
            uni_text = _redact_unicode_escaped_spans(text)
            if uni_text is not text:
                text = _redact_core(uni_text)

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
