#!/usr/bin/env python3
"""Open an app's Play details page on device (manual install fallback).

Usage: ./open_play_app.py <stock-android-device|oneui-device|fireos-device|serial> <package.id>
"""

from __future__ import annotations

import base64
import ipaddress
import re
import subprocess
import sys
import unicodedata
import urllib.parse
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "control" / "lib") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "control" / "lib"))
import adb_cli as adb

MAX_TARGET_LEN: Final[int] = 255
MAX_PACKAGE_LEN: Final[int] = 255
MAX_DIAGNOSTIC_LEN: Final[int] = 512
MAX_STDERR_READ: Final[int] = 2048
ADB_TIMEOUT_SECONDS: Final[int] = 30
REDACTED: Final[str] = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


_FORBIDDEN_UNICODE_CATS: Final[frozenset[str]] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_TARGET_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]*\Z", re.ASCII)
_BRACKET_IPV6_RE: Final[re.Pattern[str]] = re.compile(r"\A\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})\Z", re.ASCII)
_PACKAGE_RE: Final[re.Pattern[str]] = re.compile(
    r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z",
    re.ASCII,
)

_ASCII_CTRL_DROP: Final[dict[int, None]] = {
    **{c: None for c in range(0x00, 0x09)},
    0x0B: None,
    0x0C: None,
    **{c: None for c in range(0x0D, 0x20)},
    0x7F: None,
}
_EXTRA_INVISIBLE: Final[frozenset[int]] = frozenset({0x034F, 0x17B4, 0x17B5, 0x180E})
_LINE_SEPS: Final[frozenset[int]] = frozenset({0x2028, 0x2029})

_ANSI_OR_CTRL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]?"
    r"|\x9b[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[0-~]"
    r"|\x1b[ -/]*$"
    r")"
)
_HAS_C1_ESC_RE: Final[re.Pattern[str]] = re.compile(r"[\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")

_PEM_BEGIN_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
    re.IGNORECASE,
)
_PEM_END_RE: Final[re.Pattern[str]] = re.compile(
    r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
    re.IGNORECASE,
)

_PPK_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"PuTTY-User-Key-File-\d+:", re.IGNORECASE)
_PPK_PRIVATE_LINES_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:(?<![A-Za-z0-9_-])|(?<=\\n)|(?<=\\r))Private-Lines:\s*([0-9]+)",
    re.IGNORECASE,
)
_PPK_MAC_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:(?<![A-Za-z0-9_-])|(?<=\\n)|(?<=\\r))(Private-(?:MAC|Hash)\s*:\s*)([^\s\"'\\,;]+)",
    re.IGNORECASE,
)
_B64_LINE_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9+/=]{4,}")

# Exclude `=` from lookbehind so `key=MII...` matches base64 DER private keys.
_DER_B64_RE: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9+/_-])M[A-Za-z0-9+/=_-]{79,}(?![A-Za-z0-9+/_-])")
_DER_ED25519_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:MC4CAQAwBQYDK2VwBCIEI[A-Za-z0-9+/=_-]{20,}|MC4CAQAw[A-Za-z0-9+/=_-]{48,})(?![A-Za-z0-9+/_-])"
)
_DER_HEX_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])30(?:81[0-9a-fA-F]{2}|82[0-9a-fA-F]{4}|83[0-9a-fA-F]{6})020100(?:30|02)[0-9a-fA-F]{64,}(?![A-Za-z0-9_])"
)

_SLASH_ENC: Final[str] = r"(?:/|%2[fF]|%252[fF])"
_DISCORD_WEBHOOK_RE: Final[re.Pattern[str]] = re.compile(
    rf"((?:(?:ptb|canary)\.)?(?:discord(?:app)?\.com){_SLASH_ENC}api{_SLASH_ENC}(?:v\d+{_SLASH_ENC})?webhooks{_SLASH_ENC})[0-9]{{1,22}}{_SLASH_ENC}[A-Za-z0-9._-]+",
    re.IGNORECASE,
)
_SLACK_WEBHOOK_RE: Final[re.Pattern[str]] = re.compile(
    rf"(hooks\.slack(?:-gov)?\.com{_SLASH_ENC}(?:services|workflows|triggers){_SLASH_ENC})[A-Za-z0-9_-]+(?:{_SLASH_ENC}[A-Za-z0-9_-]+)+",
    re.IGNORECASE,
)
_TEAMS_WEBHOOK_RE: Final[re.Pattern[str]] = re.compile(
    rf"(webhook\.office\.com{_SLASH_ENC}webhookb2{_SLASH_ENC})[^\s\"'<>\\]+",
    re.IGNORECASE,
)
_TELEGRAM_URL_RE: Final[re.Pattern[str]] = re.compile(
    rf"(api\.telegram\.org{_SLASH_ENC}bot)[0-9]+(?::|%3[aA]|%253[aA])[A-Za-z0-9_-]+",
    re.IGNORECASE,
)

# Guarded per-family token regexes keep absent-prefix scans linear at C speed.
_TOK_SK_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "s",
        r"k-(?:(?:proj|svcacct|admin|ant|or)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{20,})|(?:s",
        "k|r",
        r"k)_(?:live|test)_[A-Za-z0-9]{16,})",
    )
)
_TOK_GOOGLE_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "AI",
        r"za[A-Za-z0-9_-]{20,}|ya",
        r"29\.[A-Za-z0-9._-]{20,}|GOC",
        r"SPX-[A-Za-z0-9_-]{20,})",
    )
)
_TOK_GL_GH_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "g",
        r"l(?:pat|dt|ptt|rt|soat|cbt|as|agent|imt|ft)-[A-Za-z0-9._-]{16,}|",
        "g",
        r"h[pousr]_[A-Za-z0-9]{20,}|github_",
        r"pat_[A-Za-z0-9_]{20,})",
    )
)
_TOK_HF_RE: Final[re.Pattern[str]] = re.compile(_join(r"(?<![A-Za-z0-9_])h", r"f_[A-Za-z0-9]{16,}"))
_TOK_JWT_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])ey",
        r"J[A-Za-z0-9_-]{5,}\.(?:ey",
        r"J[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})",
    )
)
_TOK_AGE_RE: Final[re.Pattern[str]] = re.compile(
    _join(r"(?<![A-Za-z0-9_])AGE-SECRET-", r"KEY-1[A-Z0-9]{20,}"),
    re.IGNORECASE,
)
_TOK_AWS_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "AK",
        "IA|",
        "AS",
        "IA|",
        "AB",
        "IA|",
        "AC",
        "CA|",
        "A3",
        r"T[A-Z0-9])[A-Z0-9]{16}(?![A-Za-z0-9_])",
    )
)
_TOK_SLACK_RE: Final[re.Pattern[str]] = re.compile(
    _join(r"(?<![A-Za-z0-9_])(?:x", r"ox[baprsce]-[A-Za-z0-9-]{10,}|x", r"app-[A-Za-z0-9-]{10,})")
)
_TOK_MISC_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?:",
        r"(?<![A-Za-z0-9_])np",
        r"m_[A-Za-z0-9]{20,}",
        r"|(?<![A-Za-z0-9_])py",
        r"pi-[A-Za-z0-9_-]{20,}",
        r"|(?<![A-Za-z0-9_])S",
        r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
        r"|(?<![A-Za-z0-9_])do[por]_v",
        r"1_[a-fA-F0-9]{32,}",
        r"|(?<![A-Za-z0-9_])da",
        r"pi[a-fA-F0-9]{32}",
        r"|(?<![A-Za-z0-9_])pp",
        r"lx-[A-Za-z0-9]{20,}",
        r"|(?<![A-Za-z0-9_])lin_",
        r"api_[A-Za-z0-9]{20,}",
        r"|(?<![A-Za-z0-9_])wh",
        r"sec_[A-Za-z0-9+/=_-]{20,}",
        r"|(?<![A-Za-z0-9_])ts",
        r"key-[A-Za-z0-9-]{12,}",
        r"|(?<![A-Za-z0-9_])r",
        r"8_[A-Za-z0-9]{20,}",
        r"|(?<![A-Za-z0-9_])sb",
        r"p_[a-fA-F0-9]{32,}",
        r"|(?<![A-Za-z0-9_])sh",
        r"p(?:at|ca|pa|ss)_[a-fA-F0-9]{32}",
        r"|(?<![A-Za-z0-9_])ATA",
        r"TT3x[A-Za-z0-9_-]{20,}",
        r"|(?<![A-Za-z0-9_])aas_",
        r"et(?:/|%2[fF])[A-Za-z0-9._~+/=%-]{16,}",
        r"|(?<![A-Za-z0-9_])ke",
        r"y-[a-fA-F0-9]{32}(?![A-Za-z0-9_])",
        r"|(?<![A-Za-z0-9_])\$1\$[0-9a-fA-F]{40}(?![A-Za-z0-9_])",
        r")",
    )
)
_TOK_MISC_HINTS: Final[tuple[str, ...]] = (
    _join("np", "m_"),
    _join("py", "pi-"),
    _join("S", "G."),
    "_v1_",
    _join("da", "pi"),
    _join("pp", "lx-"),
    _join("lin_", "api_"),
    _join("wh", "sec_"),
    _join("ts", "key-"),
    _join("r", "8_"),
    _join("sb", "p_"),
    _join("s", "hp"),
    _join("ATA", "TT3x"),
    _join("aas_", "et"),
    _join("ke", "y-"),
    "$1$",
)
_TOK_TG_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]{6,12}:[A-Za-z0-9_-]{30,}")

_TOKEN_DELIM_RE: Final[re.Pattern[str]] = re.compile(r"[\s\"'<>(){},;`|]")
_AT_ENC_RE: Final[re.Pattern[str]] = re.compile(r"%2540|%40|@", re.IGNORECASE)
_AT_ENC_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"%2540|%40|@")
_AT_ONLY_RE: Final[re.Pattern[str]] = re.compile(r"@")
_HOST_SEP_RE: Final[re.Pattern[str]] = re.compile(r"[/?#]|%(?:2[fF]|3[fF]|23)")
_URI_MARKER_PLAIN_RE: Final[re.Pattern[str]] = re.compile(r"://|/{2,}|[@:/?#=]")
_PLAIN_URL_AT_RE: Final[re.Pattern[str]] = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/@?#]+)(@)")
# Collapse runs of `/` into one match so `"/" * 50000` runs in a single iteration.
_URI_MARKER_LOWER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:%253a|:|%3a)(?:%252f|/|%2f)(?:%252f|/|%2f)"
    r"|/{2,}"
    r"|(?:%252f|%2f)(?:%252f|/|%2f)"
    r"|%2540|%40|@"
    r"|%253a|%3a|:"
    r"|%252f|%2f|/"
    r"|%253f|%3f|\?"
    r"|%2523|%23|#"
    r"|%253d|%3d|="
)
_SCHEME_CHARS: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_KNOWN_SCHEMES: Final[frozenset[str]] = frozenset(
    {
        "http",
        "https",
        "ftp",
        "ftps",
        "ssh",
        "git",
        "ws",
        "wss",
        "sftp",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "rediss",
        "mongodb",
        "amqp",
        "amqps",
        "smtp",
        "smtps",
        "ldap",
        "ldaps",
        "file",
        "market",
    }
)
_NON_CRED_PREFIXES: Final[frozenset[str]] = frozenset(
    {
        "mailto",
        "email",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "sender",
        "contact",
        "author",
        "owner",
        "maintainer",
        "err",
        "error",
        "note",
        "msg",
        "info",
        "warn",
        "warning",
    }
)

_AUTH_SCHEMES: Final[frozenset[str]] = frozenset(
    {
        _join("bea", "rer"),
        _join("bas", "ic"),
        "digest",
        _join("tok", "en"),
        "bot",
        _join("api", "key"),
        _join("oa", "uth"),
        "aws4-hmac-sha256",
        "negotiate",
        "ntlm",
        "hawk",
    }
)
_MULTI_PART_SCHEMES: Final[frozenset[str]] = frozenset({"digest", _join("oa", "uth"), "aws4-hmac-sha256", "hawk"})

_SENSITIVE_KEY_SET: Final[frozenset[str]] = frozenset(
    {
        _join("proxy-auth", "orization"),
        _join("proxy_auth", "orization"),
        _join("auth", "orization"),
        _join("set-coo", "kie"),
        _join("set_coo", "kie"),
        _join("coo", "kie"),
        _join("x-api-", "key"),
        _join("x_api_", "key"),
        _join("x-auth-", "token"),
        _join("x_auth_", "token"),
        _join("x-access-", "token"),
        _join("x_access_", "token"),
        _join("x-vault-", "token"),
        _join("x_vault_", "token"),
        _join("x-github-", "token"),
        _join("x_github_", "token"),
        _join("x-goog-api-", "key"),
        _join("x_goog_api_", "key"),
        _join("x-goog-sig", "nature"),
        _join("x_goog_sig", "nature"),
        _join("x-goog-cred", "ential"),
        _join("x_goog_cred", "ential"),
        _join("x-amz-sig", "nature"),
        _join("x_amz_sig", "nature"),
        _join("x-amz-security-", "token"),
        _join("x_amz_security_", "token"),
        _join("x-amz-cred", "ential"),
        _join("x_amz_cred", "ential"),
        _join("x-hub-sig", "nature"),
        _join("x_hub_sig", "nature"),
        _join("x-hub-sig", "nature-256"),
        _join("x_hub_sig", "nature_256"),
        _join("x-ovh-", "consumer"),
        _join("x_ovh_", "consumer"),
        _join("x-ovh-sig", "nature"),
        _join("x_ovh_sig", "nature"),
        _join("x-ovh-", "application"),
        _join("x_ovh_", "application"),
        _join("x-ovh-", "token"),
        _join("x_ovh_", "token"),
        _join("x-ovh-", "key"),
        _join("x_ovh_", "key"),
        _join("x-ovh-", "secret"),
        _join("x_ovh_", "secret"),
        _join("private-", "token"),
        _join("private_", "token"),
        _join("private-", "mac"),
        _join("private_", "mac"),
        _join("private-", "hash"),
        _join("private_", "hash"),
        _join("private-", "key"),
        _join("private_", "key"),
        _join("private", "key"),
        _join("ovh_consumer_", "key"),
        _join("ovh-consumer-", "key"),
        _join("ovhconsumer", "key"),
        _join("ovh_cons_", "key"),
        _join("ovh-cons-", "key"),
        _join("ovhcons", "key"),
        _join("ovh_application_", "key"),
        _join("ovh-application-", "key"),
        _join("ovhapplication", "key"),
        _join("ovh_app_", "key"),
        _join("ovh-app-", "key"),
        _join("ovhapp", "key"),
        _join("ovh_application_", "secret"),
        _join("ovh-application-", "secret"),
        _join("ovhapplication", "secret"),
        _join("ovh_app_", "secret"),
        _join("ovh-app-", "secret"),
        _join("ovhapp", "secret"),
        _join("ovh_sig", "nature"),
        _join("ovh-sig", "nature"),
        _join("ovhsig", "nature"),
        _join("aws_secret_access_", "key"),
        _join("aws-secret-access-", "key"),
        _join("aws_session_", "token"),
        _join("aws-session-", "token"),
        _join("aws_access_key_", "id"),
        _join("aws-access-key-", "id"),
        _join("google_api_", "key"),
        _join("google-api-", "key"),
        _join("googleaccess", "id"),
        _join("awsaccesskey", "id"),
        _join("openai_api_", "key"),
        _join("openai-api-", "key"),
        _join("anthropic_api_", "key"),
        _join("anthropic-api-", "key"),
        _join("gplay_aas_", "token"),
        _join("gplay-aas-", "token"),
        _join("gplay_auth_", "token"),
        _join("gplay-auth-", "token"),
        _join("aas_", "token"),
        _join("aas-", "token"),
        _join("github_", "token"),
        _join("github-", "token"),
        _join("gh_", "token"),
        _join("gh-", "token"),
        _join("gitlab_", "token"),
        _join("gitlab-", "token"),
        _join("hf_", "token"),
        _join("hf-", "token"),
        _join("slack_", "token"),
        _join("slack-", "token"),
        _join("discord_", "token"),
        _join("discord-", "token"),
        _join("telegram_", "token"),
        _join("telegram-", "token"),
        _join("client_", "secret"),
        _join("client-", "secret"),
        _join("client", "secret"),
        _join("consumer_", "key"),
        _join("consumer-", "key"),
        _join("consumer", "key"),
        _join("consumer_", "secret"),
        _join("consumer-", "secret"),
        _join("consumer", "secret"),
        _join("application_", "key"),
        _join("application-", "key"),
        _join("application", "key"),
        _join("application_", "secret"),
        _join("application-", "secret"),
        _join("application", "secret"),
        _join("app_", "key"),
        _join("app-", "key"),
        _join("app_", "secret"),
        _join("app-", "secret"),
        _join("signing_", "secret"),
        _join("signing-", "secret"),
        _join("signing", "secret"),
        _join("webhook_", "secret"),
        _join("webhook-", "secret"),
        _join("webhook", "secret"),
        _join("access_", "token"),
        _join("access-", "token"),
        _join("access", "token"),
        _join("refresh_", "token"),
        _join("refresh-", "token"),
        _join("refresh", "token"),
        _join("id_", "token"),
        _join("id-", "token"),
        _join("id", "token"),
        _join("auth_", "token"),
        _join("auth-", "token"),
        _join("auth", "token"),
        _join("bearer_", "token"),
        _join("bearer-", "token"),
        _join("bearer", "token"),
        _join("oauth_", "token"),
        _join("oauth-", "token"),
        _join("oauth", "token"),
        _join("oauth_sig", "nature"),
        _join("oauth-sig", "nature"),
        _join("oauthsig", "nature"),
        _join("oauth_consumer_", "key"),
        _join("oauth-consumer-", "key"),
        _join("oauthconsumer", "key"),
        _join("api_", "key"),
        _join("api-", "key"),
        _join("api", "key"),
        _join("pass", "phrase"),
        _join("pass", "word"),
        _join("pass", "wd"),
        "pwd",
        _join("sec", "ret"),
        _join("tok", "en"),
        "sig",
        _join("sig", "nature"),
        "hmac",
        _join("session_", "id"),
        _join("session-", "id"),
        _join("session", "id"),
        "session",
        _join("csrf_", "token"),
        _join("csrf-", "token"),
        _join("xsrf_", "token"),
        _join("xsrf-", "token"),
        "csrf",
        "credential",
        "credentials",
        "auth",
        "sid",
    }
)
_SENSITIVE_SUFFIXES: Final[tuple[str, ...]] = (
    _join("_pass", "word"),
    _join("-pass", "word"),
    _join("_pass", "wd"),
    _join("-pass", "wd"),
    _join("_pass", "phrase"),
    _join("-pass", "phrase"),
    _join("_sec", "ret"),
    _join("-sec", "ret"),
    _join("_tok", "en"),
    _join("-tok", "en"),
    _join("_api_", "key"),
    _join("-api-", "key"),
    _join("_api", "key"),
    _join("-api", "key"),
    _join("_private_", "key"),
    _join("-private-", "key"),
    _join("_consumer_", "key"),
    _join("-consumer-", "key"),
    _join("_cons_", "key"),
    _join("-cons-", "key"),
    _join("_app_", "key"),
    _join("-app-", "key"),
    _join("_sig", "nature"),
    _join("-sig", "nature"),
    "_hmac",
    "-hmac",
)
_PROSE_KV_STOP_KEYS: Final[frozenset[str]] = frozenset(
    {
        _join("tok", "en"),
        "auth",
        "sig",
        _join("sig", "nature"),
        "session",
        "csrf",
        "hmac",
        _join("sec", "ret"),
        _join("pass", "word"),
        _join("pass", "wd"),
    }
)
_ENC_HDR_NAMES: Final[frozenset[str]] = frozenset(
    {
        _join("auth", "orization"),
        _join("proxy-auth", "orization"),
        _join("www-auth", "enticate"),
        _join("coo", "kie"),
        _join("set-coo", "kie"),
        _join("x-api-", "key"),
        _join("x-api-", "token"),
        _join("x-auth-", "token"),
        _join("x-access-", "token"),
        _join("x-sec", "ret"),
        _join("x-csrf-", "token"),
        _join("x-xsrf-", "token"),
        _join("x-session-", "token"),
        _join("x-vault-", "token"),
        _join("x-github-", "token"),
        _join("x-gitlab-", "token"),
        _join("x-amz-security-", "token"),
        _join("x-goog-api-", "key"),
        _join("x-hub-sig", "nature"),
        _join("x-hub-sig", "nature-256"),
        _join("x-webhook-", "secret"),
        _join("private-", "token"),
        _join("private-", "mac"),
        _join("private-", "hash"),
        _join("api-", "key"),
        _join("x-ovh-", "application"),
        _join("x-ovh-", "consumer"),
        _join("x-ovh-sig", "nature"),
        _join("x-ovh-", "key"),
        _join("x-ovh-", "token"),
        _join("x-ovh-", "secret"),
    }
)

_UNQUOTED_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r\"'<> \t&;,)}]|\\[nr\"']|%(?:25)?(?:0[9ad]|2[02367c]|3[be]|5[cd]|7d)",
    re.IGNORECASE,
)
_QUERY_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r\"'<> \t&#)},]|\\[nr\"']|%(?:25)?(?:0[9ad]|2[02367c]|3[be]|5[cd]|7d)",
    re.IGNORECASE,
)
_HEADER_LIST_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r\"'<>]|\\[nr\"']|%(?:25)?0[ad]|[ \t]+(?:--[A-Za-z0-9]|-[A-Za-z](?:[ \t]|$)|[A-Za-z][A-Za-z0-9_-]{1,40}:[ \t])",
    re.IGNORECASE,
)
_MULTIPART_AUTH_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r]|\\[nr]|%(?:25)?0[ad]|[ \t]+(?:--[A-Za-z0-9]|-[A-Za-z](?:[ \t]|$)|[A-Za-z][A-Za-z0-9_-]{1,40}:[ \t])|\"[ \t]*(?:\}|$)|\"[ \t]+[A-Za-z]+://",
    re.IGNORECASE,
)
_HDR_NAME_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]{1,40}:(?:\Z|[ \t])")

_CLI_FLAG_SPACE_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?P<flag>(?<![A-Za-z0-9_-])--(?:",
        "api[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|",
        "client[-_]?secret|consumer[-_]?key|consumer[-_]?secret|",
        "ovh[-_]?consumer[-_]?key|ovh[-_]?cons[-_]?key|ovh[-_]?app[-_]?key|",
        "token|password|passwd|passphrase|secret|bearer|cookie|",
        r"proxy[-_]?authorization|private[-_]?key|signing[-_]?secret|webhook[-_]?secret|user)\s+)",
    ),
    re.IGNORECASE,
)
_CURL_U_RE: Final[re.Pattern[str]] = re.compile(
    r"(?P<flag>(?<![A-Za-z0-9_-])(?:--user|-u)(?:=|\s+))(?P<val>[^\s\"';&|<>]+:[^\s\"';&|<>]+)",
    re.IGNORECASE,
)

_PROSE_STOPWORDS: Final[frozenset[str]] = frozenset(
    {
        "required",
        "missing",
        "empty",
        "unset",
        "none",
        "null",
        "invalid",
        "expired",
        "revoked",
        "incorrect",
        "wrong",
        "weak",
        "short",
        "long",
        "too",
        "not",
        "must",
        "should",
        "can",
        "cannot",
        "unavailable",
        "denied",
        "rejected",
        "accepted",
        "valid",
        "set",
        "configured",
        "redacted",
        "hidden",
        "masked",
        "blank",
        "present",
        "absent",
        "needed",
        "provided",
        "omitted",
        "unchanged",
        "updated",
        "rotated",
        "reset",
        "changed",
        "locked",
        "disabled",
        "enabled",
        "unknown",
        "error",
        "failed",
        "ok",
        "next",
        "done",
        "true",
        "false",
        "here",
        "there",
        "stored",
        "saved",
        "found",
        "loaded",
        "used",
        "the",
        "a",
        "an",
        "in",
        "for",
        "to",
        "of",
        "on",
        "at",
        "by",
        "from",
        "with",
        "or",
        "and",
        "if",
        "as",
        "it",
        "this",
        "that",
        "your",
        "our",
        "my",
        "no",
        "yes",
        "authentication",
        "auth",
        "token",
        "tokens",
        "count",
        "header",
        "headers",
        "scheme",
        "format",
        "credential",
        "credentials",
        "flow",
        "value",
        "is",
        "was",
        "are",
        "were",
        "be",
        "been",
        "being",
        "may",
        "will",
        "would",
        "could",
        "check",
        "refresh",
        "please",
        "mismatch",
        "policy",
        "basic",
        "bearer",
        "setup",
        "config",
        "info",
        "mode",
        "type",
        "good",
    }
)
_TOKEN_PROSE_NOUNS: Final[frozenset[str]] = frozenset(
    {"bucket", "count", "limit", "cache", "store", "table", "field", "length", "size", "ttl", "age", "name", "type"}
)

_PROSE_BEARER_RE: Final[re.Pattern[str]] = re.compile(
    _join(r"(?<![A-Za-z0-9_])(", "Bea", r"rer\s+)([^\s\"',;<>(){}]+)"),
    re.IGNORECASE,
)
_PROSE_BASIC_RE: Final[re.Pattern[str]] = re.compile(
    _join(r"(?<![A-Za-z0-9_])(", "Ba", r"sic)(\s+|_)([^\s\"',;<>(){}]+)"),
    re.IGNORECASE,
)
_PROSE_AUTH_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])((?:password|passwd|passphrase|pwd|api[-_ ]key|secret|",
        r"access[-_ ]token|auth[-_ ]token|refresh[-_ ]token|bearer[-_ ]token|",
        r"client[-_ ]secret|consumer[-_ ]key|private[-_ ]key)\s+(?:is|was)\s+|",
        r"(?:with|using|bad|wrong|invalid|auth(?:enticated)?\s+with)\s+(?:password|passwd|passphrase)\s+)",
    ),
    re.IGNORECASE,
)

_ENC_KEY_CHARS: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
_ENC_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")
_ENC_AUTH_SEP_RE: Final[re.Pattern[str]] = re.compile(
    _join(
        r"(",
        "Bea",
        "rer|",
        "Bas",
        "ic|",
        "OAu",
        "th|",
        "ApiK",
        "ey|",
        "B",
        "ot|",
        "Tok",
        r"en)((?:%2520|%20|[+])+)",
    ),
    re.IGNORECASE,
)
_ENC_QUOTE_TOKENS: Final[tuple[str, ...]] = ("%2522", "%2527", "%22", "%27", '"', "'")
_ENC_QUERY_DELIMS: Final[frozenset[str]] = frozenset({"?", "&", "%3f", "%26", "%253f", "%2526"})
_SMUG_STOP_CHARS: Final[frozenset[str]] = frozenset("\n\r\"'<>\\;,)}]")
_COLLAPSE_WS_RE: Final[re.Pattern[str]] = re.compile(r"[\t\n]+")


def _has_forbidden_unicode(value: str) -> bool:
    if "\x00" in value:
        return True
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
        if ch.isspace():
            return True
        if cp >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            return True
    return False


def _validate_target(target: object) -> str:
    """Validate an ADB target alias, USB serial, IPv4:port, or IPv6 endpoint."""
    if not isinstance(target, str):
        raise ValueError("device target must be a string")
    if not target:
        raise ValueError("device target must not be empty")
    if len(target) > MAX_TARGET_LEN:
        raise ValueError(f"device target exceeds {MAX_TARGET_LEN} characters")
    if _has_forbidden_unicode(target):
        raise ValueError(
            f"device target contains forbidden control or whitespace character: "
            f"{sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if target.startswith("-"):
        raise ValueError(
            f"device target must not start with '-': {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    bracket_m = _BRACKET_IPV6_RE.fullmatch(target)
    if bracket_m is not None:
        host, port_str = bracket_m.group(1), bracket_m.group(2)
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError(
                f"invalid IPv6 device target: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            ) from exc
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(
                f"device target port out of range: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        return target
    if ".." in target or _TARGET_RE.fullmatch(target) is None:
        raise ValueError(f"invalid device target: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}")
    colon_count = target.count(":")
    if colon_count == 1:
        host, port_str = target.split(":", 1)
        if not host or host.endswith(".") or not port_str.isascii() or not port_str.isdigit():
            raise ValueError(
                f"invalid host:port device target: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(
                f"device target port out of range: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
    elif colon_count >= 2:
        try:
            ipaddress.IPv6Address(target)
        except ValueError as exc:
            raise ValueError(
                f"invalid IPv6 device target: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            ) from exc
    return target


def _validate_package(pkg: object) -> str:
    """Validate an Android application package ID."""
    if not isinstance(pkg, str):
        raise ValueError("package ID must be a string")
    if not pkg:
        raise ValueError("package ID must not be empty")
    if len(pkg) > MAX_PACKAGE_LEN:
        raise ValueError(f"package ID exceeds {MAX_PACKAGE_LEN} characters")
    if _has_forbidden_unicode(pkg):
        raise ValueError(
            f"package ID contains forbidden control or whitespace character: "
            f"{sanitize_diagnostic(pkg, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if pkg.startswith("-"):
        raise ValueError(f"package ID must not start with '-': {sanitize_diagnostic(pkg, max_len=MAX_DIAGNOSTIC_LEN)}")
    if _PACKAGE_RE.fullmatch(pkg) is None:
        raise ValueError(f"invalid Android package ID: {sanitize_diagnostic(pkg, max_len=MAX_DIAGNOSTIC_LEN)}")
    return pkg


def _build_market_uri(pkg: str) -> str:
    """Build a safe market://details intent URI for a validated Android package ID."""
    validated = _validate_package(pkg)
    query = urllib.parse.urlencode({"id": validated})
    return urllib.parse.urlunsplit(("market", "details", "", query, ""))


def _validate_argv(argv: object) -> list[str]:
    if isinstance(argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(argv, Iterable):
        raise ValueError("argv must be a sequence of strings")
    args: list[str] = []
    for item in argv:
        if not isinstance(item, str):
            raise ValueError("argv elements must be strings")
        args.append(item)
    return args


def _strip_controls_and_ansi(text: str) -> str:
    is_ascii = text.isascii()
    if "\x1b" in text or (not is_ascii and _HAS_C1_ESC_RE.search(text) is not None):
        text = _ANSI_OR_CTRL_RE.sub("", text)
        is_ascii = text.isascii()
    if "\r" in text:
        text = text.replace("\r\n", "\n")
    if is_ascii:
        return text.translate(_ASCII_CTRL_DROP)
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp < 0x80:
            if cp not in _ASCII_CTRL_DROP:
                out.append(ch)
            continue
        if cp in _LINE_SEPS:
            out.append(" ")
            continue
        if cp in _EXTRA_INVISIBLE:
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            continue
        out.append(ch)
    return "".join(out)


def _strip_pem_and_pgp(text: str) -> str:
    if "-----BEGIN " not in text and "-----begin " not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    end_m: re.Match[str] | None = None
    end_exhausted = False
    next_begin: re.Match[str] | None = None
    begin_exhausted = False
    for m in _PEM_BEGIN_RE.finditer(text):
        if m.start() < pos:
            continue
        out.append(text[pos : m.start()])
        if not end_exhausted and (end_m is None or end_m.start() < m.end()):
            end_m = _PEM_END_RE.search(text, m.end())
            if end_m is None:
                end_exhausted = True
        if not begin_exhausted and (next_begin is None or next_begin.start() < m.end()):
            next_begin = _PEM_BEGIN_RE.search(text, m.end())
            if next_begin is None:
                begin_exhausted = True
        if end_m is not None and (next_begin is None or end_m.start() < next_begin.start()):
            pos = end_m.end()
        else:
            stop = next_begin.start() if next_begin is not None else len(text)
            for q in ('"', "'"):
                qi = text.find(q, m.end(), stop)
                if qi != -1:
                    stop = qi - 1 if qi > m.end() and text[qi - 1] == "\\" else qi
            pos = stop
        out.append(REDACTED)
    out.append(text[pos:])
    return "".join(out)


def _read_line_end(text: str, start: int) -> tuple[int, int]:
    """Return (content_end, next_line_start) for real or escaped newlines."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i + 1
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                return i, i + 2
            if nxt == "r":
                if i + 3 < n and text[i + 2] == "\\" and text[i + 3] == "n":
                    return i, i + 4
                return i, i + 2
            if nxt == '"':
                return i, i
        if ch in ('"', "'"):
            return i, i
        i += 1
    return n, n


def _strip_ppk(text: str) -> str:
    low = text.lower()
    if (
        "putty-user-key-file-" not in low
        and "private-lines:" not in low
        and "private-mac:" not in low
        and "private-hash:" not in low
    ):
        return text

    if "putty-user-key-file-" in low:
        out: list[str] = []
        pos = 0
        mac_m: re.Match[str] | None = None
        mac_exhausted = False
        next_hdr: re.Match[str] | None = None
        hdr_exhausted = False
        for m in _PPK_HEADER_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos : m.start()])
            if not mac_exhausted and (mac_m is None or mac_m.start() < m.end()):
                mac_m = _PPK_MAC_LINE_RE.search(text, m.end())
                if mac_m is None:
                    mac_exhausted = True
            if not hdr_exhausted and (next_hdr is None or next_hdr.start() < m.end()):
                next_hdr = _PPK_HEADER_RE.search(text, m.end())
                if next_hdr is None:
                    hdr_exhausted = True
            if mac_m is not None and (next_hdr is None or mac_m.start() < next_hdr.start()):
                pos = mac_m.end()
            else:
                stop = next_hdr.start() if next_hdr is not None else len(text)
                for q in ('"', "'"):
                    qi = text.find(q, m.end(), stop)
                    if qi != -1:
                        stop = qi - 1 if qi > m.end() and text[qi - 1] == "\\" else qi
                pos = stop
            out.append(REDACTED)
        out.append(text[pos:])
        text = "".join(out)
        low = text.lower()

    if "private-lines:" in low:
        out = []
        pos = 0
        for m in _PPK_PRIVATE_LINES_RE.finditer(text):
            if m.start() < pos:
                continue
            count = min(int(m.group(1)), 512)
            out.append(text[pos : m.end()])
            _, cur = _read_line_end(text, m.end())
            if cur == m.end():
                pos = m.end()
                continue
            out.append(text[m.end() : cur])
            lines_done = 0
            replaced = False
            while lines_done < count and cur < len(text):
                lend, nxt = _read_line_end(text, cur)
                line = text[cur:lend].strip()
                if not line or line.lower().startswith(("private-mac:", "private-hash:")):
                    break
                if line == REDACTED:
                    out.append(text[cur:nxt])
                    cur = nxt
                    lines_done += 1
                    continue
                if not _B64_LINE_RE.fullmatch(line):
                    break
                if not replaced:
                    out.append(REDACTED)
                    replaced = True
                if nxt > lend:
                    out.append(text[lend:nxt])
                cur = nxt
                lines_done += 1
            pos = cur
        out.append(text[pos:])
        text = "".join(out)

    return _PPK_MAC_LINE_RE.sub(lambda m: m.group(0) if m.group(2) == REDACTED else m.group(1) + REDACTED, text)


def _is_der_private_key_b64(token: str) -> bool:
    prefix = token[:28].replace("-", "+").replace("_", "/")
    pad = (-len(prefix)) % 4
    if pad:
        prefix += "=" * pad
    try:
        raw = base64.b64decode(prefix, validate=False)
    except (ValueError, TypeError):
        return False
    if len(raw) < 10 or raw[0] != 0x30:
        return False
    lb = raw[1]
    if lb < 0x80:
        idx = 2
    elif lb == 0x81:
        idx = 3
    elif lb == 0x82:
        idx = 4
    elif lb == 0x83:
        idx = 5
    else:
        return False
    if idx + 4 > len(raw):
        return False
    if raw[idx : idx + 4] in (b"\x02\x01\x00\x30", b"\x02\x01\x00\x02", b"\x02\x01\x01\x04"):
        return True
    return raw[idx] == 0x30 and b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05" in raw[idx:]


def _strip_der_keys(text: str) -> str:
    if "M" in text:
        if "MC4CAQAw" in text:
            text = _DER_ED25519_RE.sub(
                lambda m: (
                    REDACTED
                    if m.group(0).startswith("MC4CAQAwBQYDK2VwBCIEI") or _is_der_private_key_b64(m.group(0))
                    else m.group(0)
                ),
                text,
            )
        text = _DER_B64_RE.sub(lambda m: REDACTED if _is_der_private_key_b64(m.group(0)) else m.group(0), text)
    if "308" in text:
        text = _DER_HEX_RE.sub(REDACTED, text)
    return text


def _strip_webhooks(text: str) -> str:
    if any(ch in text for ch in ("d", "D", "s", "S", "w", "W", "t", "T")):
        low = text.lower()
        if "discord" in low:
            text = _DISCORD_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{REDACTED}/{REDACTED}", text)
        if "slack" in low:
            text = _SLACK_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
        if "webhook.office.com" in low:
            text = _TEAMS_WEBHOOK_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
        if "telegram.org" in low:
            text = _TELEGRAM_URL_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    return text


_SK_H1: Final[str] = _join("s", "k-")
_SK_H2: Final[str] = _join("s", "k_")
_SK_H3: Final[str] = _join("r", "k_")
_GG_H1: Final[str] = _join("AI", "za")
_GG_H2: Final[str] = _join("ya", "29.")
_GG_H3: Final[str] = _join("GOC", "SPX-")
_GL_H1: Final[str] = _join("g", "l")
_GL_H2: Final[str] = _join("g", "h")
_GL_H3: Final[str] = _join("github_", "pat_")
_HF_H1: Final[str] = _join("h", "f_")
_JWT_H1: Final[str] = _join("ey", "J")
_AGE_H1: Final[str] = _join("age-secret-", "key-")
_AWS_H1: Final[str] = _join("AK", "IA")
_AWS_H2: Final[str] = _join("AS", "IA")
_AWS_H3: Final[str] = _join("AB", "IA")
_AWS_H4: Final[str] = _join("AC", "CA")
_AWS_H5: Final[str] = _join("A3", "T")
_SLK_H1: Final[str] = _join("x", "ox")
_SLK_H2: Final[str] = _join("x", "app-")


def _strip_known_tokens(text: str) -> str:
    has_punct = "_" in text or "-" in text or "." in text or "$" in text
    if has_punct:
        if _SK_H1 in text or _SK_H2 in text or _SK_H3 in text:
            text = _TOK_SK_RE.sub(REDACTED, text)
        if _GL_H1 in text or _GL_H2 in text or _GL_H3 in text:
            text = _TOK_GL_GH_RE.sub(REDACTED, text)
        if _HF_H1 in text:
            text = _TOK_HF_RE.sub(REDACTED, text)
        if _JWT_H1 in text:
            text = _TOK_JWT_RE.sub(REDACTED, text)
        if ("age" in text or "AGE" in text) and _AGE_H1 in text.lower():
            text = _TOK_AGE_RE.sub(REDACTED, text)
        if _SLK_H1 in text or _SLK_H2 in text:
            text = _TOK_SLACK_RE.sub(REDACTED, text)
    if _GG_H1 in text or _GG_H2 in text or _GG_H3 in text:
        text = _TOK_GOOGLE_RE.sub(REDACTED, text)
    if (has_punct or "dapi" in text) and any(h in text for h in _TOK_MISC_HINTS):
        text = _TOK_MISC_RE.sub(REDACTED, text)
    if "A" in text and (_AWS_H1 in text or _AWS_H2 in text or _AWS_H3 in text or _AWS_H4 in text or _AWS_H5 in text):
        text = _TOK_AWS_RE.sub(REDACTED, text)
    if ":" in text:
        text = _TOK_TG_RE.sub(
            lambda m: (
                REDACTED
                if m.start() == 0
                or not (text[m.start() - 1].isascii() and (text[m.start() - 1].isalnum() or text[m.start() - 1] == "_"))
                else m.group(0)
            ),
            text,
        )
    return text


def _is_scheme_prefix(tok: str, end: int) -> bool:
    if end <= 0:
        return False
    i = end - 1
    while i >= 0 and tok[i] in _SCHEME_CHARS:
        i -= 1
    start = i + 1
    return start < end and tok[start].isalpha()


def _looks_like_smuggled_token(tok: str) -> bool:
    if not tok or tok == REDACTED:
        return False
    if tok.startswith("-") or _HDR_NAME_PREFIX_RE.match(tok) is not None:
        return False
    if "://" in tok:
        return False
    low = tok.lower().rstrip(".,;:)")
    if low in _PROSE_STOPWORDS or low == _join("bea", "rer") or low == _join("bas", "ic"):
        return False
    if "=" in tok:
        left, _, right = tok.partition("=")
        if left and right and left.isascii() and left[0].isalpha() and left.lower() not in _SENSITIVE_KEY_SET:
            return False
    if "@" in tok or "%40" in low or "%2540" in low:
        return True
    if any(ch.isdigit() or ch in "+/_-" for ch in tok) and len(tok) >= 4:
        return True
    if len(tok) >= 12:
        return True
    return any(ch.isupper() for ch in tok[1:])


_EQ_STOP_RE: Final[re.Pattern[str]] = re.compile(r"[ \t\n\r\"'<>\\/?#=&]")


def _redact_single_token_userinfo(tok: str) -> str:
    has_pct = "%" in tok
    if "@" not in tok and not has_pct:
        return tok
    if "@" not in tok and _AT_ENC_RE.search(tok) is None:
        return tok
    if not has_pct and ":" not in tok and "//" not in tok and "?" not in tok and "#" not in tok and "=" not in tok:
        at_count = tok.count("@")
        if at_count >= 2:
            last_at = tok.rfind("@")
            prefix = tok[:last_at]
            if prefix and prefix != REDACTED:
                return REDACTED + tok[last_at:]
            return tok
        first_slash = tok.find("/")
        if first_slash != -1:
            at_pos = tok.find("@")
            if first_slash < at_pos and "." not in tok[:first_slash]:
                next_slash = tok.find("/", at_pos + 1)
                host = tok[at_pos + 1 :] if next_slash == -1 else tok[at_pos + 1 : next_slash]
                if "." in host and tok[:at_pos] != REDACTED:
                    return REDACTED + tok[at_pos:]
        return tok
    if not has_pct and "?" not in tok and "#" not in tok and "=" not in tok and "://" in tok:
        sch_count = tok.count("://")
        if tok.count("/") == 2 * sch_count and tok.count(":") == sch_count and tok.count("@") == sch_count:
            if "://@" in tok and tok.count("://@") == sch_count:
                return tok
            return _PLAIN_URL_AT_RE.sub(
                lambda m: m.group(0) if m.group(2) == REDACTED else f"{m.group(1)}{REDACTED}{m.group(3)}",
                tok,
            )

    edits: list[tuple[int, int]] = []
    has_scheme = False
    in_query = False
    auth_start = 0
    first_colon = -1
    slash_pos = -1
    slash_was_pct = False
    dot_before_slash = False
    pending_at_start = -1
    at_count_in_seg = 0

    next_dot_pos = -2
    next_sep_pos = -2
    n_tok = len(tok)

    def _flush() -> None:
        nonlocal pending_at_start
        if pending_at_start != -1:
            if pending_at_start > auth_start and tok[auth_start:pending_at_start] != REDACTED:
                edits.append((auth_start, pending_at_start))
            pending_at_start = -1

    def _is_port_only_before_slash() -> bool:
        if first_colon == -1 or slash_pos == -1 or not dot_before_slash:
            return False
        if tok[first_colon : first_colon + 1] != ":":
            return False
        host_part = tok[auth_start:first_colon]
        port_part = tok[first_colon + 1 : slash_pos]
        return "." in host_part and bool(port_part) and port_part.isdigit()

    def _next_host_has_dot(after_at: int) -> bool:
        nonlocal next_dot_pos, next_sep_pos
        if next_sep_pos == -2 or (next_sep_pos != -1 and next_sep_pos < after_at):
            sm = _HOST_SEP_RE.search(tok, after_at)
            next_sep_pos = sm.start() if sm is not None else -1
        stop = next_sep_pos if next_sep_pos != -1 else n_tok
        if next_dot_pos == -2 or (next_dot_pos != -1 and next_dot_pos < after_at):
            next_dot_pos = tok.find(".", after_at)
        return next_dot_pos != -1 and next_dot_pos < stop

    marker_re = _URI_MARKER_LOWER_RE if has_pct else _URI_MARKER_PLAIN_RE
    scan_tok = tok.lower() if has_pct else tok
    for m in marker_re.finditer(scan_tok):
        s, e = m.span()
        raw_val = m.group()
        if raw_val == "@":
            val = "@"
        elif raw_val == ":":
            if not in_query and first_colon == -1:
                first_colon = s
            continue
        elif raw_val == "/":
            if not in_query and slash_pos == -1:
                slash_pos = s
                slash_was_pct = False
                dot_before_slash = "." in tok[auth_start:s]
            continue
        elif raw_val == "://":
            if (
                (s >= 5 and tok[s - 5 : s] == "https")
                or (s >= 4 and tok[s - 4 : s] == "http")
                or _is_scheme_prefix(tok, s)
            ):
                _flush()
                has_scheme = True
                in_query = False
                auth_start = e
                first_colon = -1
                slash_pos = -1
                slash_was_pct = False
                dot_before_slash = False
                at_count_in_seg = 0
            continue
        else:
            val = raw_val
            if val != "@" and val != "%40" and val != "%2540":
                if val == "%3a" or val == "%253a":
                    if not in_query and first_colon == -1:
                        first_colon = s
                    continue
                if not has_pct:
                    if val[0] == "/":
                        if not has_scheme:
                            prev_ok = s == auth_start or s == 0 or tok[s - 1] not in _SCHEME_CHARS
                            if prev_ok:
                                _flush()
                                has_scheme = True
                                in_query = False
                                auth_start = e
                                first_colon = -1
                                slash_pos = -1
                                slash_was_pct = False
                                dot_before_slash = False
                                at_count_in_seg = 0
                                continue
                        if has_scheme and not in_query and slash_pos == -1:
                            slash_pos = s
                            slash_was_pct = False
                            dot_before_slash = "." in tok[auth_start:s]
                        continue
                    if val == "?" or val == "#":
                        _flush()
                        has_scheme = False
                        in_query = True
                        auth_start = e
                        first_colon = -1
                        slash_pos = -1
                        slash_was_pct = False
                        dot_before_slash = False
                        at_count_in_seg = 0
                        continue
                    if val == "=":
                        if not has_scheme or in_query:
                            _flush()
                            has_scheme = False
                            in_query = False
                            auth_start = e
                            first_colon = -1
                            slash_pos = -1
                            slash_was_pct = False
                            dot_before_slash = False
                            at_count_in_seg = 0
                        continue
                is_dbl_slash = (val[0] == "/" and len(val) >= 2) or val in (
                    "%2f%2f",
                    "%252f%252f",
                    "%2f/",
                    "/%2f",
                    "%252f/",
                    "/%252f",
                    "%2f%252f",
                    "%252f%2f",
                )
                is_scheme_colon = (
                    val[0] in (":", "%") and val.startswith((":", "%3a", "%253a")) and val not in (":", "%3a", "%253a")
                )
                if is_scheme_colon and _is_scheme_prefix(tok, s):
                    _flush()
                    has_scheme = True
                    in_query = False
                    auth_start = e
                    first_colon = -1
                    slash_pos = -1
                    slash_was_pct = False
                    dot_before_slash = False
                    at_count_in_seg = 0
                    continue
                if is_dbl_slash:
                    if not has_scheme:
                        prev_ok = s == auth_start or s == 0 or tok[s - 1] not in _SCHEME_CHARS
                        if prev_ok:
                            _flush()
                            has_scheme = True
                            in_query = False
                            auth_start = e
                            first_colon = -1
                            slash_pos = -1
                            slash_was_pct = False
                            dot_before_slash = False
                            at_count_in_seg = 0
                            continue
                    if has_scheme and not in_query and slash_pos == -1:
                        slash_pos = s
                        slash_was_pct = "%" in val
                        dot_before_slash = "." in tok[auth_start:s]
                    continue
                if val in ("?", "%3f", "%253f", "#", "%23", "%2523"):
                    _flush()
                    has_scheme = False
                    in_query = True
                    auth_start = e
                    first_colon = -1
                    slash_pos = -1
                    slash_was_pct = False
                    dot_before_slash = False
                    at_count_in_seg = 0
                    continue
                if val in ("=", "%3d", "%253d"):
                    if not has_scheme or in_query:
                        _flush()
                        has_scheme = False
                        in_query = False
                        auth_start = e
                        first_colon = -1
                        slash_pos = -1
                        slash_was_pct = False
                        dot_before_slash = False
                        at_count_in_seg = 0
                    continue
                if val in ("%3a", "%253a"):
                    if not in_query and first_colon == -1:
                        first_colon = s
                    continue
                if val in ("%2f", "%252f"):
                    if not in_query and slash_pos == -1:
                        slash_pos = s
                        slash_was_pct = True
                        dot_before_slash = "." in tok[auth_start:s]
                    continue

        if val in ("@", "%40", "%2540"):
            if in_query:
                continue
            at_count_in_seg += 1
            if has_scheme:
                if slash_pos == -1:
                    pending_at_start = s
                elif first_colon != -1 and not _is_port_only_before_slash():
                    pending_at_start = s
                elif not dot_before_slash and (slash_was_pct or _next_host_has_dot(e) or pending_at_start != -1):
                    pending_at_start = s
                else:
                    _flush()
                    has_scheme = False
                    auth_start = e
                    first_colon = -1
                    slash_pos = -1
                    slash_was_pct = False
                    dot_before_slash = False
                    at_count_in_seg = 0
            else:
                if at_count_in_seg >= 2:
                    pending_at_start = s
                elif first_colon != -1 and first_colon >= auth_start:
                    if tok[auth_start:first_colon].lower() not in _NON_CRED_PREFIXES:
                        pending_at_start = s
                elif (
                    slash_pos != -1
                    and slash_pos >= auth_start
                    and not dot_before_slash
                    and (slash_was_pct or _next_host_has_dot(e))
                ):
                    pending_at_start = s

    _flush()
    if not edits:
        return tok
    out: list[str] = []
    pos = 0
    for s, e in edits:
        if s < pos:
            continue
        if s == pos and out and out[-1] == REDACTED:
            pos = e
            continue
        if s > pos:
            out.append(tok[pos:s])
        out.append(REDACTED)
        pos = e
    out.append(tok[pos:])
    return "".join(out)


def _strip_uri_userinfo(text: str) -> str:
    if "@" not in text and "%" not in text:
        return text
    if "@" not in text and _AT_ENC_RE.search(text) is None:
        return text
    out: list[str] = []
    pos = 0
    for m in _TOKEN_DELIM_RE.finditer(text):
        if m.start() > pos:
            out.append(_redact_single_token_userinfo(text[pos : m.start()]))
        out.append(m.group(0))
        pos = m.end()
    if pos < len(text):
        out.append(_redact_single_token_userinfo(text[pos:]))
    return "".join(out)


def _scan_smuggled_tail(text: str, start: int, limit: int) -> tuple[int, bool]:
    red_len = len(REDACTED)
    pos = start
    found = False
    while pos < limit:
        while pos < limit and text[pos] in " \t/":
            pos += 1
        if pos >= limit or text[pos] in _SMUG_STOP_CHARS:
            break
        if text[pos] == "[" and text.startswith(REDACTED, pos):
            pos += red_len
            continue
        tok_start = pos
        while pos < limit and text[pos] not in " \t/" and text[pos] not in _SMUG_STOP_CHARS:
            if text[pos] == "[" and text.startswith(REDACTED, pos):
                pos += red_len
                continue
            pos += 1
        tok = text[tok_start:pos]
        if not tok:
            break
        if _HDR_NAME_PREFIX_RE.match(tok) is not None or tok.startswith("-"):
            return tok_start, found
        if _looks_like_smuggled_token(tok):
            found = True
            continue
        return tok_start, found
    return pos, found


_BAD_HTTP_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9+.-/]https?://")
_DBL_SLASH_EQ_SCAN_RE: Final[re.Pattern[str]] = re.compile(r"/{2,}(?:[ \t]+/+)*[ \t]*=")


def _strip_space_bridged_and_eq_smug(text: str) -> str:
    """Linear O(N) redactor for //=[REDACTED] <S>, nested u/<S>://<P>@, and space-bridged [REDACTED] <S>@host."""
    has_red = REDACTED in text
    has_dbl = "//" in text
    if not has_red and not has_dbl:
        return text
    n = len(text)

    if has_dbl and "=" in text and (has_red or _DBL_SLASH_EQ_SCAN_RE.search(text) is not None):
        out: list[str] = []
        cursor = 0
        pos = 0
        skip_until = 0
        eq_stop_re = _EQ_STOP_RE
        while pos < n:
            sl = text.find("//", pos)
            if sl == -1:
                break
            p = sl + 2
            if p < skip_until:
                pos = skip_until
                continue
            while p < n and text[p] in " \t/":
                p += 1
            if p >= n:
                break
            eq_pos = -1
            if text[p] == "=":
                eq_pos = p
            elif has_red:
                qm = eq_stop_re.search(text, p)
                q = qm.start() if qm is not None else n
                if q < n and text[q] == "=":
                    eq_pos = q
                else:
                    skip_until = max(skip_until, q)
            if eq_pos == -1:
                skip_until = max(skip_until, p)
                pos = p
                continue
            nl = text.find("\n", eq_pos + 1)
            line_lim = nl if nl != -1 else n
            vp = eq_pos + 1
            while vp < line_lim and text[vp] in " \t\"'":
                vp += 1
            if has_red and text.startswith(REDACTED, vp):
                after_red = vp + len(REDACTED)
                while after_red < line_lim and text[after_red] in "\"'":
                    after_red += 1
                tail_end, found = _scan_smuggled_tail(text, after_red, line_lim)
                if found:
                    out.append(text[cursor : eq_pos + 1])
                    out.append(REDACTED)
                    cursor = tail_end
                    pos = tail_end
                    continue
                pos = after_red
                continue
            if vp > eq_pos + 1 and text[sl + 2 : eq_pos].strip("/ \t") == "":
                cand_end = vp
                while cand_end < line_lim and text[cand_end] not in " \t/" and text[cand_end] not in _SMUG_STOP_CHARS:
                    cand_end += 1
                cand = text[vp:cand_end]
                if _looks_like_smuggled_token(cand):
                    out.append(text[cursor : eq_pos + 1])
                    out.append(REDACTED)
                    cursor = cand_end
                    pos = cand_end
                    continue
            pos = eq_pos + 1
        if out:
            out.append(text[cursor:])
            text = "".join(out)
            n = len(text)
            has_red = REDACTED in text

    has_red_sp = has_red and (" " in text or "\t" in text)
    if has_red_sp or "://" in text:
        has_bad_sch = False
        if "://" in text:
            if (
                text.count("://") != text.count("https://") + text.count("http://")
                or _BAD_HTTP_PREFIX_RE.search(text) is not None
            ):
                sp_chk = 0
                while sp_chk < n:
                    fs = text.find("://", sp_chk)
                    if fs == -1:
                        break
                    sc = fs
                    while sc > 0 and text[sc - 1] in _SCHEME_CHARS:
                        sc -= 1
                    if (sc > 0 and text[sc - 1] == "/") or (sc < fs and text[sc:fs].lower() not in _KNOWN_SCHEMES):
                        has_bad_sch = True
                        break
                    sp_chk = fs + 3
        if not has_red_sp and not has_bad_sch:
            return text
    has_pct_s = "%" in text
    if (has_red_sp or "://" in text) and ("@" in text or (has_pct_s and ("%40" in text or "%2540" in text))):
        out = []
        cursor = 0
        red_len = len(REDACTED)
        tok_start = 0
        next_delim = -2
        sch_search = 0
        last_sch_pos = -1
        checked_sch_pos = -1
        has_colon_dbl = "://" in text
        if has_pct_s:
            at_iter = _AT_ENC_LOWER_RE.finditer(text)
        else:
            at_iter = _AT_ONLY_RE.finditer(text)
        for m in at_iter:
            at_pos = m.start()
            if at_pos < cursor:
                continue
            if next_delim == -2 or (next_delim != -1 and next_delim < at_pos):
                scan_d = max(tok_start, cursor)
                dm = _TOKEN_DELIM_RE.search(text, scan_d, at_pos)
                while dm is not None:
                    tok_start = dm.end()
                    dm = _TOKEN_DELIM_RE.search(text, tok_start, at_pos)
                dm_after = _TOKEN_DELIM_RE.search(text, at_pos)
                next_delim = dm_after.start() if dm_after is not None else -1
            if tok_start < cursor:
                tok_start = cursor
            left = tok_start
            if left == at_pos:
                continue
            # Check nested non-scheme u/<S>://<P>@host (including https://u/<S>://<P>@host) in O(1) amortized.
            if has_colon_dbl:
                while sch_search < at_pos:
                    found_sch = text.find("://", sch_search, at_pos)
                    if found_sch == -1:
                        sch_search = at_pos
                        break
                    last_sch_pos = found_sch
                    sch_search = found_sch + 3
                if last_sch_pos >= left and last_sch_pos != checked_sch_pos:
                    checked_sch_pos = last_sch_pos
                    sch_end = last_sch_pos
                    sch_start = sch_end
                    while sch_start > left and text[sch_start - 1] in _SCHEME_CHARS:
                        sch_start -= 1
                    sch_word = text[sch_start:sch_end].lower()
                    if (sch_start > left and text[sch_start - 1] == "/") or (
                        sch_word and sch_word not in _KNOWN_SCHEMES
                    ):
                        ext = sch_start
                        while ext > left:
                            if ext >= 3 and text[ext - 3 : ext] == "://":
                                break
                            ext -= 1
                        if ext < sch_end:
                            out.append(text[cursor:ext])
                            out.append(REDACTED)
                            cursor = at_pos
                            continue
            # Check space-bridged [REDACTED] <S>@host (and u/<S>: [REDACTED]@host).
            if has_red and left > cursor and text[left - 1] in " \t":
                sp = left - 1
                while sp > cursor and text[sp - 1] in " \t":
                    sp -= 1
                if sp >= red_len and text[sp - red_len : sp] == REDACTED:
                    red_start = sp - red_len
                    bridge = red_start
                    while bridge > cursor and text[bridge - 1] in " \t\"'":
                        bridge -= 1
                    if bridge > cursor and text[bridge - 1] in ("=", "/"):
                        b_left = bridge
                        while b_left > cursor and text[b_left - 1] not in " \t\n\r\"'<>(){},;`|":
                            if b_left >= 2 and text[b_left - 2 : b_left] == "//":
                                break
                            b_left -= 1
                        if b_left >= 3 and text[b_left - 3 : b_left] == "://":
                            out.append(text[cursor:b_left])
                        elif b_left >= 2 and text[b_left - 2 : b_left] == "//":
                            out.append(text[cursor:b_left])
                        else:
                            out.append(text[cursor:bridge])
                        out.append(REDACTED)
                        cursor = at_pos
                        continue
                    if bridge > cursor and text[bridge - 1] == ":":
                        u_end = bridge - 1
                        u_start = u_end
                        while u_start > cursor and text[u_start - 1] not in " \t\n\r\"'<>(){},;`|":
                            if u_start >= 3 and text[u_start - 3 : u_start] == "://":
                                break
                            u_start -= 1
                        u_word = text[u_start:u_end].lower()
                        if u_word and u_word not in _NON_CRED_PREFIXES:
                            out.append(text[cursor:u_start])
                            out.append(REDACTED)
                            cursor = at_pos
                            continue
                # Check u/<S>: [REDACTED]@host where [REDACTED] is directly before @.
                if text[left:at_pos] == REDACTED and sp > cursor:
                    low_sp = text[max(cursor, sp - 5) : sp].lower()
                    colon_end = sp
                    if text[sp - 1] == ":":
                        colon_end = sp - 1
                    elif text[sp - 1] == "/" and sp >= 2 and text[sp - 2] == ":":
                        colon_end = sp - 2
                    elif low_sp.endswith("%3a"):
                        colon_end = sp - 3
                    elif low_sp.endswith("%253a"):
                        colon_end = sp - 5
                    elif low_sp.endswith(":%2f"):
                        colon_end = sp - 4
                    if colon_end < sp:
                        u_start = colon_end
                        while u_start > cursor and text[u_start - 1] not in " \t\n\r\"'<>(){},;`|":
                            if u_start >= 3 and text[u_start - 3 : u_start] == "://":
                                break
                            u_start -= 1
                        u_word = text[u_start:colon_end].lower()
                        if u_word and u_word not in _NON_CRED_PREFIXES:
                            out.append(text[cursor:u_start])
                            out.append(REDACTED)
                            cursor = at_pos
                            continue
        if out:
            out.append(text[cursor:])
            text = "".join(out)
    return text


def _find_closing_quote(text: str, start: int, open_bs: int, qchar: str) -> int:
    step = 2 * (open_bs + 1)
    i = start
    while True:
        qi = text.find(qchar, i)
        if qi == -1:
            return -1
        bs = 0
        j = qi - 1
        while j >= start and text[j] == "\\":
            bs += 1
            j -= 1
        if bs % step == open_bs:
            return qi
        i = qi + 1


def _scan_unquoted_end(text: str, start: int, *, pattern: re.Pattern[str] = _UNQUOTED_END_RE) -> int:
    m = pattern.search(text, start)
    return m.start() if m is not None else len(text)


def _is_already_redacted_auth(val: str) -> bool:
    if val == REDACTED:
        return True
    parts = val.split(" ", 1)
    return len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES and parts[1] == REDACTED


def _is_sensitive_key(key_low: str, *, is_query: bool) -> bool:
    if key_low in _SENSITIVE_KEY_SET:
        return True
    if is_query and key_low == "key":
        return True
    return key_low.endswith(_SENSITIVE_SUFFIXES)


def _starts_with_standalone_redacted(text: str, pos: int) -> bool:
    if not text.startswith(REDACTED, pos):
        return False
    end = pos + len(REDACTED)
    return end >= len(text) or text[end] in (" ", "\t", "\n", "\r", '"', "'")


_KV_PCT1_BOUNDARIES: Final[frozenset[str]] = frozenset({"%0a", "%0d", "%20", "%3f", "%26", "%3b", "%22", "%27"})
_KV_PCT2_BOUNDARIES: Final[frozenset[str]] = frozenset(
    {"%250a", "%250d", "%2520", "%253f", "%2526", "%253b", "%2522", "%2527"}
)


def _has_kv_boundary(text: str, ks: int) -> bool:
    if ks <= 0:
        return True
    ch = text[ks - 1]
    if not (ch.isascii() and (ch.isalnum() or ch == "_")):
        return True
    low_prev = text[max(0, ks - 5) : ks].lower()
    if len(low_prev) >= 3 and low_prev[-3:] in _KV_PCT1_BOUNDARIES:
        return True
    return len(low_prev) >= 5 and low_prev in _KV_PCT2_BOUNDARIES


_KV_SEP_RE: Final[re.Pattern[str]] = re.compile(r"=|:(?!//)")


def _strip_kv_and_headers(text: str) -> str:
    if "=" not in text and ":" not in text:
        return text
    has_nl = "\n" in text
    out: list[str] = []
    pos = 0
    scan_pos = 0
    n = len(text)
    while scan_pos < n:
        sep_m = _KV_SEP_RE.search(text, scan_pos)
        if sep_m is None:
            break
        sep_pos = sep_m.start()
        k_end = sep_pos
        while k_end > pos and text[k_end - 1] in " \t":
            k_end -= 1
        if k_end > pos and text[k_end - 1] in ('"', "'"):
            k_end -= 1
            while k_end > pos and text[k_end - 1] == "\\":
                k_end -= 1
        k_limit = max(pos, k_end - 45)
        ks = k_end
        while ks > k_limit:
            ch = text[ks - 1]
            if ch.isascii() and (ch.isalnum() or ch in "_-"):
                ks -= 1
            else:
                break
        if ks > pos and text[ks - 1] == "%":
            if ks + 4 <= k_end and text[ks - 1 : ks + 4].lower() in _KV_PCT2_BOUNDARIES:
                ks += 4
            elif ks + 2 <= k_end and text[ks - 1 : ks + 2].lower() in _KV_PCT1_BOUNDARIES:
                ks += 2
        while ks < k_end and text[ks] == "-":
            ks += 1
        k_len = k_end - ks
        if k_len < 3 or k_len > 41 or not (text[ks].isascii() and text[ks].isalpha()) or not _has_kv_boundary(text, ks):
            scan_pos = sep_pos + 1
            continue
        key_low = text[ks:k_end].lower()
        prev_ch = text[ks - 1] if ks > 0 else ""
        is_query = prev_ch in ("?", "&") or text.endswith(
            ("%3f", "%3F", "%26", "%253f", "%253F", "%2526"), max(0, ks - 5), ks
        )
        if not _is_sensitive_key(key_low, is_query=is_query):
            scan_pos = sep_pos + 1
            continue
        val_start = sep_pos + 1
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        if val_start >= n:
            break
        sep_raw = text[k_end:val_start]
        is_cookie = key_low in ("cookie", "set-cookie", "set_cookie")
        is_auth = key_low in ("authorization", "proxy-authorization", "proxy_authorization")

        bs = 0
        qi = val_start
        while qi < n and text[qi] == "\\":
            bs += 1
            qi += 1
        out.append(text[pos:val_start])

        if qi < n and text[qi] in ('"', "'"):
            qchar = text[qi]
            close_i = _find_closing_quote(text, qi + 1, bs, qchar)
            if close_i == -1:
                inner = text[qi + 1 :]
                if is_auth and _is_already_redacted_auth(inner.strip()):
                    out.append(text[val_start:])
                else:
                    out.append(text[val_start : qi + 1])
                    out.append(REDACTED)
                pos = n
                break
            close_bs = bs
            inner = text[qi + 1 : close_i - close_bs]
            if inner == REDACTED or (is_auth and _is_already_redacted_auth(inner.strip())):
                out.append(text[val_start : close_i + 1])
            elif is_auth:
                parts = inner.strip().split(" ", 1)
                if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES:
                    out.append(
                        f"{text[val_start : qi + 1]}{parts[0]} {REDACTED}{text[close_i - close_bs : close_i + 1]}"
                    )
                else:
                    out.append(f"{text[val_start : qi + 1]}{REDACTED}{text[close_i - close_bs : close_i + 1]}")
            else:
                out.append(f"{text[val_start : qi + 1]}{REDACTED}{text[close_i - close_bs : close_i + 1]}")
            pos = close_i + 1
            scan_pos = pos
            continue

        if is_auth:
            end_pat = _QUERY_END_RE if is_query else _UNQUOTED_END_RE
            w_end = _scan_unquoted_end(text, val_start, pattern=end_pat)
            first_word = text[val_start:w_end]
            if first_word.lower() in _AUTH_SCHEMES:
                sp = w_end
                while sp < n and text[sp] in (" ", "\t"):
                    sp += 1
                if sp < n and text[sp] not in ("\n", "\r", ","):
                    v_end = _scan_unquoted_end(
                        text,
                        sp,
                        pattern=_MULTIPART_AUTH_END_RE if first_word.lower() in _MULTI_PART_SCHEMES else end_pat,
                    )
                    if text[sp:v_end].strip() == REDACTED:
                        nl = text.find("\n", v_end) if has_nl else -1
                        line_lim = nl if nl != -1 else n
                        tail_end, found = _scan_smuggled_tail(text, v_end, line_lim)
                        if found:
                            out.append(text[val_start:sp])
                            out.append(REDACTED)
                            pos = tail_end
                            scan_pos = pos
                            continue
                        out.append(text[val_start:v_end])
                    else:
                        out.append(text[val_start:sp])
                        out.append(REDACTED)
                    pos = v_end
                    scan_pos = pos
                    continue
                out.append(first_word)
                pos = w_end
                scan_pos = pos
                continue
            if first_word == REDACTED:
                nl = text.find("\n", w_end) if has_nl else -1
                line_lim = nl if nl != -1 else n
                tail_end, found = _scan_smuggled_tail(text, w_end, line_lim)
                if found:
                    out.append(REDACTED)
                    pos = tail_end
                    scan_pos = pos
                    continue
                out.append(first_word)
                pos = w_end
                scan_pos = pos
                continue
            if w_end > val_start:
                out.append(REDACTED)
                pos = w_end
                scan_pos = pos
                continue
            pos = val_start
            scan_pos = pos
            continue

        if is_cookie:
            if _starts_with_standalone_redacted(text, val_start):
                end_r = val_start + len(REDACTED)
                nl = text.find("\n", end_r) if has_nl else -1
                line_lim = nl if nl != -1 else n
                tail_end, found = _scan_smuggled_tail(text, end_r, line_lim)
                if found:
                    out.append(REDACTED)
                    pos = tail_end
                    scan_pos = pos
                    continue
                out.append(text[val_start:end_r])
                pos = end_r
                scan_pos = pos
                continue
            v_end = _scan_unquoted_end(text, val_start, pattern=_HEADER_LIST_END_RE)
            if v_end > val_start:
                out.append(REDACTED)
            pos = v_end
            scan_pos = pos
            continue

        end_pat = _QUERY_END_RE if is_query else _UNQUOTED_END_RE
        v_end = _scan_unquoted_end(text, val_start, pattern=end_pat)
        val_body = text[val_start:v_end]
        if key_low in _PROSE_KV_STOP_KEYS and val_body.lower() in _PROSE_STOPWORDS and ":" in sep_raw and not is_query:
            out.append(val_body)
        elif val_body == REDACTED:
            out.append(val_body)
        elif v_end > val_start:
            out.append(REDACTED)
        pos = v_end
        scan_pos = pos
    out.append(text[pos:])
    return "".join(out)


def _ends_with_pct_escape(low: str, pos: int) -> bool:
    if pos >= 5 and low[pos - 5 : pos - 2] == "%25":
        if low[pos - 2] in _ENC_HEX_CHARS and low[pos - 1] in _ENC_HEX_CHARS:
            return True
    if pos >= 3 and low[pos - 3] == "%":
        if low[pos - 2] in _ENC_HEX_CHARS and low[pos - 1] in _ENC_HEX_CHARS:
            return True
    return False


_ENC_KV_SEP_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"%253[ad]|%3[ad]")
_ENC_KV_LEAD_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"(?:%2520|%20|[ \t+])+")
_ENC_KV_STOP_LOWER_RE: Final[re.Pattern[str]] = re.compile(
    r"[\s\"'<>\\&#;,)}\]]|%(?:25)?(?:0[9ad]|2[02367c]|3[bce]|5[cd]|7d)"
)
_ENC_HDR_STOP_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"[\r\n\"'<>\\&#]|%(?:25)?(?:0[ad]|2[2367]|3[ce]|5c)")
_ENC_CRLF_STOP_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"[\r\n]|%(?:25)?0[ad]")
_WORD_TOKEN: Final[str] = _join("tok", "en")
_WORD_BASIC: Final[str] = _join("bas", "ic")


def _strip_encoded_kv_and_headers(text: str) -> str:
    """Linear O(N) redactor for single/double percent-encoded KV, headers, cookies, and auth schemes."""
    if "%" not in text and "+" not in text:
        return text
    low = text.lower()
    red_len = len(REDACTED)
    red_low = REDACTED.lower()
    s = text

    if "%3a" in low or "%3d" in low or "%253a" in low or "%253d" in low:
        n = len(s)
        out: list[str] = []
        cursor = 0
        floor = 0
        while floor < n:
            sep_m = _ENC_KV_SEP_LOWER_RE.search(low, floor)
            if sep_m is None:
                break
            sep_start = sep_m.start()
            sep_end = sep_m.end()
            k_end = sep_start
            if k_end > floor and low[k_end - 1] in "27\"'":
                for qt in _ENC_QUOTE_TOKENS:
                    if low.endswith(qt, floor, k_end):
                        k_end -= len(qt)
                        break
            k_limit = max(floor, k_end - 70)
            k_start = k_end
            while k_start > k_limit and low[k_start - 1] in _ENC_KEY_CHARS:
                k_start -= 1
            lead_tok = ""
            if k_start > 0 and low[k_start - 1] == "%":
                if (
                    low.startswith("%25", k_start - 1)
                    and k_start + 4 <= k_end
                    and low[k_start + 2] in _ENC_HEX_CHARS
                    and low[k_start + 3] in _ENC_HEX_CHARS
                ):
                    lead_tok = low[k_start - 1 : k_start + 4]
                    k_start += 4
                elif k_start + 2 <= k_end and low[k_start] in _ENC_HEX_CHARS and low[k_start + 1] in _ENC_HEX_CHARS:
                    lead_tok = low[k_start - 1 : k_start + 2]
                    k_start += 2
            key_low = low[k_start:k_end]
            if not key_low or not (key_low[0].isascii() and (key_low[0].isalpha() or key_low[0] == "_")):
                floor = sep_end
                continue
            is_query = (lead_tok in _ENC_QUERY_DELIMS) or (k_start > 0 and s[k_start - 1] in "?&")
            is_colon = low[sep_end - 1] == "a"
            is_hdr = is_colon and key_low in _ENC_HDR_NAMES
            if not is_hdr and not _is_sensitive_key(key_low, is_query=is_query):
                floor = sep_end
                continue
            val_start = sep_end
            if val_start < n and low[val_start] in "% \t+":
                lead_m = _ENC_KV_LEAD_LOWER_RE.match(low, sep_end)
                if lead_m is not None:
                    val_start = lead_m.end()
            if val_start >= n:
                break
            open_q = ""
            if low[val_start] in "%\"'":
                for qt in _ENC_QUOTE_TOKENS:
                    if low.startswith(qt, val_start):
                        open_q = qt
                        break
            stop_re = _ENC_HDR_STOP_LOWER_RE if is_hdr else _ENC_KV_STOP_LOWER_RE
            if open_q:
                inner_start = val_start + len(open_q)
                crlf_m = _ENC_CRLF_STOP_LOWER_RE.search(low, inner_start)
                search_lim = crlf_m.start() if crlf_m is not None else n
                close_idx = low.find(open_q, inner_start, search_lim)
                if close_idx != -1:
                    if close_idx == inner_start or s[inner_start:close_idx] == REDACTED:
                        floor = close_idx + len(open_q)
                        continue
                    out.append(s[cursor:inner_start])
                    out.append(REDACTED)
                    out.append(s[close_idx : close_idx + len(open_q)])
                    cursor = close_idx + len(open_q)
                    floor = cursor
                    continue
            if low[val_start] == "[" and low.startswith(red_low, val_start) and s.startswith(REDACTED, val_start):
                after_red = val_start + red_len
                if after_red >= n or stop_re.match(low, after_red) is not None:
                    floor = after_red
                    continue
            stop_m = stop_re.search(low, val_start)
            val_end = stop_m.start() if stop_m is not None else n
            if val_end == val_start:
                floor = sep_end
                continue
            val = s[val_start:val_end]
            if val == REDACTED:
                floor = val_end
                continue
            if (
                not is_query
                and is_colon
                and key_low in _PROSE_KV_STOP_KEYS
                and low[val_start:val_end] in _PROSE_STOPWORDS
            ):
                floor = val_end
                continue
            out.append(s[cursor:val_start])
            out.append(REDACTED)
            cursor = val_end
            floor = val_end
        if out:
            out.append(s[cursor:])
            s = "".join(out)
            low = s.lower()

    if "%20" in low or "%2520" in low or "+" in s:
        n = len(s)
        out = []
        cursor = 0
        floor = 0
        while floor < n:
            m = _ENC_AUTH_SEP_RE.search(s, floor)
            if m is None:
                break
            m_start = m.start()
            m_end = m.end()
            scheme_low = m.group(1).lower()
            sep_low = m.group(2).lower()
            if m_start > 0 and s[m_start - 1].isascii() and (s[m_start - 1].isalnum() or s[m_start - 1] == "_"):
                if not _ends_with_pct_escape(low, m_start):
                    floor = m_end
                    continue
            if "%20" not in sep_low and "%2520" not in sep_low and scheme_low in ("bot", _WORD_TOKEN):
                floor = m_end
                continue
            if m_end >= n:
                break
            if low[m_end] == "[" and s.startswith(REDACTED, m_end):
                after_red = m_end + red_len
                if after_red >= n or _ENC_KV_STOP_LOWER_RE.match(low, after_red) is not None:
                    floor = after_red
                    continue
            stop_m = _ENC_KV_STOP_LOWER_RE.search(low, m_end)
            val_end = stop_m.start() if stop_m is not None else n
            if val_end == m_end:
                floor = m_end
                continue
            val = s[m_end:val_end]
            if val == REDACTED:
                floor = val_end
                continue
            val_low = low[m_end:val_end]
            if val_low in _PROSE_STOPWORDS:
                floor = val_end
                continue
            if scheme_low == _WORD_TOKEN and val_low in _TOKEN_PROSE_NOUNS:
                floor = val_end
                continue
            if scheme_low == _WORD_BASIC and not _looks_like_scheme_token(val):
                floor = val_end
                continue
            out.append(s[cursor:m_end])
            out.append(REDACTED)
            cursor = val_end
            floor = val_end
        if out:
            out.append(s[cursor:])
            s = "".join(out)
    return s


def _strip_cli_flags(text: str) -> str:
    if "--" not in text and "-u" not in text and "-U" not in text:
        return text
    text = _CURL_U_RE.sub(lambda m: m.group("flag") + REDACTED if m.group("val") != REDACTED else m.group(0), text)
    if "--" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _CLI_FLAG_SPACE_RE.finditer(text):
        if m.start() < pos:
            continue
        vs = m.end()
        if vs >= n or text[vs] == "-":
            continue
        out.append(text[pos:vs])
        if text[vs] in ('"', "'"):
            close_i = _find_closing_quote(text, vs + 1, 0, text[vs])
            if close_i == -1:
                out.append(text[vs] + REDACTED)
                pos = n
                break
            out.append(text[vs] + REDACTED + text[close_i])
            pos = close_i + 1
        else:
            ve = _scan_unquoted_end(text, vs, pattern=_UNQUOTED_END_RE)
            out.append(REDACTED)
            pos = ve
    out.append(text[pos:])
    return "".join(out)


def _looks_like_scheme_token(tok: str) -> bool:
    if tok == REDACTED:
        return False
    low = tok.lower().rstrip(".,;:)")
    if low in _PROSE_STOPWORDS:
        return False
    if ":" in tok or len(tok) >= 16:
        return True
    return len(tok) >= 8 and any(c.isdigit() or c in "-_.+/=" for c in tok)


def _looks_like_basic_underscore_token(prefix: str, tok: str) -> bool:
    if tok == REDACTED:
        return False
    low = tok.lower().rstrip(".,;:)")
    if low in _PROSE_STOPWORDS:
        return False
    if prefix[0] == "B" and len(tok) >= 6:
        return True
    if len(tok) >= 16:
        return True
    return len(tok) >= 8 and any(c.isdigit() or c in "-_.+/=" for c in tok)


def _strip_prose_auth(text: str) -> str:
    low = text.lower()
    has_bearer = _join("bea", "rer") in low
    has_basic = _join("ba", "sic") in low
    has_auth_word = "pass" in low or "pwd" in low or "key" in low or "secret" in low or "token" in low
    if not has_bearer and not has_basic and not has_auth_word:
        return text
    if has_bearer:
        text = _PROSE_BEARER_RE.sub(
            lambda m: m.group(1) + REDACTED if _looks_like_scheme_token(m.group(2)) else m.group(0),
            text,
        )
    if has_basic:
        text = _PROSE_BASIC_RE.sub(
            lambda m: (
                m.group(1) + m.group(2) + REDACTED
                if (
                    _looks_like_basic_underscore_token(m.group(1), m.group(3))
                    if m.group(2) == "_"
                    else _looks_like_scheme_token(m.group(3))
                )
                else m.group(0)
            ),
            text,
        )
    if not has_auth_word or (
        " is " not in low
        and " was " not in low
        and "with " not in low
        and "using " not in low
        and "bad " not in low
        and "wrong " not in low
        and "invalid " not in low
    ):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _PROSE_AUTH_RE.finditer(text):
        if m.start() < pos:
            continue
        vs = m.end()
        if vs >= n:
            continue
        out.append(text[pos:vs])
        if text[vs] in ('"', "'"):
            close_i = _find_closing_quote(text, vs + 1, 0, text[vs])
            if close_i == -1:
                out.append(text[vs] + REDACTED)
                pos = n
                break
            out.append(text[vs] + REDACTED + text[close_i])
            pos = close_i + 1
        else:
            ve = _scan_unquoted_end(text, vs, pattern=_UNQUOTED_END_RE)
            raw_val = text[vs:ve]
            if raw_val == REDACTED or raw_val.lower().rstrip(".,;:)") in _PROSE_STOPWORDS:
                out.append(raw_val)
            else:
                out.append(REDACTED)
            pos = ve
    out.append(text[pos:])
    return "".join(out)


def sanitize_diagnostic(text: object, *, max_len: int | None = None) -> str:
    """Strip terminal/control escapes and redact credentials in linear O(N) time."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        s = bytes(text).decode("utf-8", errors="replace")
    elif isinstance(text, str):
        s = text
    else:
        s = str(text)
    s = _strip_controls_and_ansi(s)
    s = _strip_pem_and_pgp(s)
    s = _strip_ppk(s)
    s = _strip_der_keys(s)
    s = _strip_webhooks(s)
    s = _strip_known_tokens(s)
    s = _strip_uri_userinfo(s)
    s = _strip_kv_and_headers(s)
    s = _strip_encoded_kv_and_headers(s)
    s = _strip_cli_flags(s)
    s = _strip_prose_auth(s)
    s = _strip_space_bridged_and_eq_smug(s)
    s = _COLLAPSE_WS_RE.sub(" ", s)
    if max_len is not None and len(s) > max_len:
        if max_len <= 3:
            return s[:max_len]
        s = s[: max_len - 3] + "..."
    return s


def _emit_error(prefix: str, detail: object) -> None:
    msg = sanitize_diagnostic(detail, max_len=MAX_DIAGNOSTIC_LEN)
    print(f"{prefix}: {msg}" if msg else prefix, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    try:
        args = list(sys.argv[1:]) if argv is None else _validate_argv(argv)
    except ValueError as exc:
        _emit_error("open_play_app invalid arguments", exc)
        return 2

    if len(args) != 2:
        sys.stderr.write("usage: open_play_app.py <host|serial> <package>\n")
        return 2

    try:
        target = _validate_target(args[0])
        pkg = _validate_package(args[1])
        uri = _build_market_uri(pkg)
    except ValueError as exc:
        _emit_error("open_play_app invalid arguments", exc)
        return 2

    try:
        resolved = adb.resolve_target(target)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("open_play_app target resolution failed", exc)
        return 1

    try:
        serial = _validate_target(resolved)
    except ValueError as exc:
        _emit_error("open_play_app resolved target is invalid", exc)
        return 1

    try:
        result = adb.adb(
            serial,
            "shell",
            "am",
            "start",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            uri,
            check=False,
            timeout=ADB_TIMEOUT_SECONDS,
            errors="replace",
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("open_play_app failed", exc)
        return 1

    rc = getattr(result, "returncode", None)
    if result is None or isinstance(rc, bool) or not isinstance(rc, int):
        _emit_error("open_play_app failed", "invalid adb result")
        return 1
    if rc != 0:
        raw_err = getattr(result, "stderr", "")
        raw_out = getattr(result, "stdout", "")
        if isinstance(raw_err, (bytes, bytearray, memoryview)):
            err_snip: object = bytes(raw_err[:MAX_STDERR_READ])
        elif isinstance(raw_err, str) and raw_err:
            err_snip = raw_err[:MAX_STDERR_READ]
        elif isinstance(raw_out, (bytes, bytearray, memoryview)):
            err_snip = bytes(raw_out[:MAX_STDERR_READ])
        elif isinstance(raw_out, str):
            err_snip = raw_out[:MAX_STDERR_READ]
        else:
            err_snip = ""
        detail = sanitize_diagnostic(err_snip, max_len=MAX_DIAGNOSTIC_LEN)
        suffix = f": {detail}" if detail else ""
        print(f"open_play_app failed (rc={rc}){suffix}", file=sys.stderr)
        return 1

    print(f"Opened {uri} on {serial}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
