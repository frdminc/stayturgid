#!/usr/bin/env python3
"""gplaycli launcher for the pip-installed gplaycli in Homebrew's Python.

gplaycli imports pkg_resources, which current setuptools no longer ships, so
this prepends pip's vendored copy to PYTHONPATH. matlink-gpapi's generated
_pb2 modules predate protobuf 4 ("Descriptors cannot be created directly"),
so the pure-Python protobuf backend is selected unless the caller set one.
Then gplaycli runs as a module.

Interpreter: $GPLAYCLI_PYTHON, else Homebrew's unversioned python3 (its newest
python@; install there with `uv pip install --python /opt/homebrew/bin/python3
--break-system-packages gplaycli`), else python3 on PATH. No minor is pinned.
"""

from __future__ import annotations

import base64
import errno
import os
import re
import shutil
import subprocess
import sys
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Final

BREW_PYTHON: Final[str] = "/opt/homebrew/bin/python3"
VENDOR_PROBE_CODE: Final[str] = "import os, pip; print(os.path.join(os.path.dirname(pip.__file__), '_vendor'))"
VENDOR_TIMEOUT_SECONDS: Final[int] = 30
MAX_PYTHON_PATH_LEN: Final[int] = 4096
MAX_VENDOR_OUTPUT: Final[int] = 4096
MAX_VENDOR_STDERR: Final[int] = 2048
MAX_DIAGNOSTIC_LEN: Final[int] = 512
REDACTED: Final[str] = "[REDACTED]"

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
    r"(?<![A-Za-z0-9+/_-])MC4CAQAwBQYDK2VwBCIEI[A-Za-z0-9+/=_-]{20,}(?![A-Za-z0-9+/_-])"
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
    r"(?<![A-Za-z0-9_])(?:sk-(?:(?:proj|svcacct|admin|ant|or)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{20,})|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})"
)
_TOK_GOOGLE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])(?:AIza[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9._-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,})"
)
_TOK_GL_GH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])(?:gl(?:pat|dt|ptt|rt|soat|cbt|as|agent|imt|ft)-[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
)
_TOK_HF_RE: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{16,}")
_TOK_JWT_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.(?:eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)
_TOK_AGE_RE: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_])AGE-SECRET-KEY-1[A-Z0-9]{20,}", re.IGNORECASE)
_TOK_AWS_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}(?![A-Za-z0-9_])"
)
_TOK_SLACK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])(?:xox[baprsce]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})"
)
_TOK_MISC_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9_])pypi-[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9_])do[por]_v1_[a-fA-F0-9]{32,}"
    r"|(?<![A-Za-z0-9_])dapi[a-fA-F0-9]{32}"
    r"|(?<![A-Za-z0-9_])pplx-[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9_])whsec_[A-Za-z0-9+/=_-]{20,}"
    r"|(?<![A-Za-z0-9_])tskey-[A-Za-z0-9-]{12,}"
    r"|(?<![A-Za-z0-9_])r8_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9_])sbp_[a-fA-F0-9]{32,}"
    r"|(?<![A-Za-z0-9_])shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"
    r"|(?<![A-Za-z0-9_])ATATT3x[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9_])aas_et(?:/|%2[fF])[A-Za-z0-9._~+/=%-]{16,}"
    r"|(?<![A-Za-z0-9_])key-[a-fA-F0-9]{32}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])\$1\$[0-9a-fA-F]{40}(?![A-Za-z0-9_])"
    r")"
)
_TOK_MISC_HINTS: Final[tuple[str, ...]] = (
    "npm_",
    "pypi-",
    "SG.",
    "_v1_",
    "dapi",
    "pplx-",
    "lin_api_",
    "whsec_",
    "tskey-",
    "r8_",
    "sbp_",
    "shp",
    "ATATT3x",
    "aas_et",
    "key-",
    "$1$",
)
_TOK_TG_RE: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_])[0-9]{6,12}:[A-Za-z0-9_-]{30,}")

_TOKEN_DELIM_RE: Final[re.Pattern[str]] = re.compile(r"[\s\"'<>(){},;`|]")
_AT_ENC_RE: Final[re.Pattern[str]] = re.compile(r"%2540|%40|@", re.IGNORECASE)
# Collapse runs of `/` into one match so `"/" * 50000` runs in a single iteration.
_URI_MARKER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:%253a|:|%3a)(?:%252f|/|%2f)(?:%252f|/|%2f)"
    r"|/{2,}"
    r"|(?:%252f|%2f)(?:%252f|/|%2f)"
    r"|%2540|%40|@"
    r"|%253a|%3a|:"
    r"|%252f|%2f|/"
    r"|%253f|%3f|\?"
    r"|%2523|%23|#"
    r"|%253d|%3d|=",
    re.IGNORECASE,
)
_SCHEME_CHARS: Final[frozenset[str]] = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_NON_CRED_PREFIXES: Final[frozenset[str]] = frozenset(
    {"mailto", "email", "from", "to", "cc", "bcc", "reply-to", "sender", "contact", "author", "owner", "maintainer"}
)

_AUTH_SCHEMES: Final[frozenset[str]] = frozenset(
    {"bearer", "basic", "digest", "token", "bot", "apikey", "oauth", "aws4-hmac-sha256", "negotiate", "ntlm", "hawk"}
)
_MULTI_PART_SCHEMES: Final[frozenset[str]] = frozenset({"digest", "oauth", "aws4-hmac-sha256", "hawk"})

_SENSITIVE_KEY_SET: Final[frozenset[str]] = frozenset(
    {
        "proxy-authorization",
        "proxy_authorization",
        "authorization",
        "set-cookie",
        "set_cookie",
        "cookie",
        "x-api-key",
        "x_api_key",
        "x-auth-token",
        "x_auth_token",
        "x-access-token",
        "x_access_token",
        "x-vault-token",
        "x_vault_token",
        "x-github-token",
        "x_github_token",
        "x-goog-api-key",
        "x_goog_api_key",
        "x-goog-signature",
        "x_goog_signature",
        "x-goog-credential",
        "x_goog_credential",
        "x-amz-signature",
        "x_amz_signature",
        "x-amz-security-token",
        "x_amz_security_token",
        "x-amz-credential",
        "x_amz_credential",
        "x-hub-signature",
        "x_hub_signature",
        "x-hub-signature-256",
        "x_hub_signature_256",
        "x-ovh-consumer",
        "x_ovh_consumer",
        "x-ovh-signature",
        "x_ovh_signature",
        "x-ovh-application",
        "x_ovh_application",
        "private-token",
        "private_token",
        "private-mac",
        "private_mac",
        "private-hash",
        "private_hash",
        "private-key",
        "private_key",
        "privatekey",
        "ovh_consumer_key",
        "ovh-consumer-key",
        "ovhconsumerkey",
        "ovh_cons_key",
        "ovh-cons-key",
        "ovhconskey",
        "ovh_application_key",
        "ovh-application-key",
        "ovhapplicationkey",
        "ovh_app_key",
        "ovh-app-key",
        "ovhappkey",
        "ovh_application_secret",
        "ovh-application-secret",
        "ovhapplicationsecret",
        "ovh_app_secret",
        "ovh-app-secret",
        "ovhappsecret",
        "ovh_signature",
        "ovh-signature",
        "ovhsignature",
        "aws_secret_access_key",
        "aws-secret-access-key",
        "aws_session_token",
        "aws-session-token",
        "aws_access_key_id",
        "aws-access-key-id",
        "google_api_key",
        "google-api-key",
        "googleaccessid",
        "awsaccesskeyid",
        "openai_api_key",
        "openai-api-key",
        "anthropic_api_key",
        "anthropic-api-key",
        "gplay_aas_token",
        "gplay-aas-token",
        "gplay_auth_token",
        "gplay-auth-token",
        "aas_token",
        "aas-token",
        "github_token",
        "github-token",
        "gh_token",
        "gh-token",
        "gitlab_token",
        "gitlab-token",
        "hf_token",
        "hf-token",
        "slack_token",
        "slack-token",
        "discord_token",
        "discord-token",
        "telegram_token",
        "telegram-token",
        "client_secret",
        "client-secret",
        "clientsecret",
        "consumer_key",
        "consumer-key",
        "consumerkey",
        "consumer_secret",
        "consumer-secret",
        "consumersecret",
        "application_key",
        "application-key",
        "applicationkey",
        "application_secret",
        "application-secret",
        "applicationsecret",
        "app_key",
        "app-key",
        "app_secret",
        "app-secret",
        "signing_secret",
        "signing-secret",
        "signingsecret",
        "webhook_secret",
        "webhook-secret",
        "webhooksecret",
        "access_token",
        "access-token",
        "accesstoken",
        "refresh_token",
        "refresh-token",
        "refreshtoken",
        "id_token",
        "id-token",
        "idtoken",
        "auth_token",
        "auth-token",
        "authtoken",
        "bearer_token",
        "bearer-token",
        "bearertoken",
        "oauth_token",
        "oauth-token",
        "oauthtoken",
        "oauth_signature",
        "oauth-signature",
        "oauthsignature",
        "oauth_consumer_key",
        "oauth-consumer-key",
        "oauthconsumerkey",
        "api_key",
        "api-key",
        "apikey",
        "passphrase",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "sig",
        "signature",
        "hmac",
        "session_id",
        "session-id",
        "sessionid",
        "session",
        "csrf_token",
        "csrf-token",
        "xsrf_token",
        "xsrf-token",
        "csrf",
        "credential",
        "credentials",
        "auth",
        "sid",
    }
)
_SENSITIVE_SUFFIXES: Final[tuple[str, ...]] = (
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_passphrase",
    "-passphrase",
    "_secret",
    "-secret",
    "_token",
    "-token",
    "_api_key",
    "-api-key",
    "_apikey",
    "-apikey",
    "_private_key",
    "-private-key",
    "_consumer_key",
    "-consumer-key",
    "_cons_key",
    "-cons-key",
    "_app_key",
    "-app-key",
    "_signature",
    "-signature",
    "_hmac",
    "-hmac",
)
_PROSE_KV_STOP_KEYS: Final[frozenset[str]] = frozenset(
    {"token", "auth", "sig", "signature", "session", "csrf", "hmac", "secret", "password", "passwd"}
)

# Single-branch linear KV matcher paired with O(1) set lookup; also matches after %3F/%26/%253F/%2526.
_KV_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:(?<![A-Za-z0-9_])|(?<=%3[fF])|(?<=253[fF])|(?<=%26)|(?<=2526))"
    r"(?P<key>[A-Za-z][A-Za-z0-9_-]{2,40})(?:\\*[\"'])?(?P<sep>\s*(?:%253[dD]|%3[dD]|=|%253[aA]|%3[aA]|:)\s*)"
)

_UNQUOTED_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r\"'<> \t&;,)}]|\\[nr\"']|%(?:25)?(?:26|23|20)",
    re.IGNORECASE,
)
_QUERY_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r\"'<> \t&#)},]|\\[nr\"']|%(?:25)?(?:26|23|20)",
    re.IGNORECASE,
)
_HEADER_LIST_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r\"'<>]|\\[nr\"']|[ \t]+(?:--[A-Za-z0-9]|-[A-Za-z](?:[ \t]|$))"
)
_MULTIPART_AUTH_END_RE: Final[re.Pattern[str]] = re.compile(
    r"[\n\r]|\\[nr]|[ \t]+(?:--[A-Za-z0-9]|-[A-Za-z](?:[ \t]|$))|\"[ \t]*(?:\}|$)|\"[ \t]+[A-Za-z]+://"
)

_CLI_FLAG_SPACE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?P<flag>(?<![A-Za-z0-9_-])--(?:api[-_]?key|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|client[-_]?secret|consumer[-_]?key|consumer[-_]?secret|ovh[-_]?consumer[-_]?key|ovh[-_]?cons[-_]?key|ovh[-_]?app[-_]?key|token|password|passwd|passphrase|secret|bearer|cookie|proxy[-_]?authorization|private[-_]?key|signing[-_]?secret|webhook[-_]?secret|user)\s+)",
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
    }
)

_PROSE_BEARER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])(Bearer\s+)([^\s\"',;<>(){}]+)",
    re.IGNORECASE,
)
_PROSE_AUTH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])((?:password|passwd|passphrase|pwd|api[-_ ]key|secret|access[-_ ]token|auth[-_ ]token|refresh[-_ ]token|bearer[-_ ]token|client[-_ ]secret|consumer[-_ ]key|private[-_ ]key)\s+(?:is|was)\s+|(?:with|using|bad|wrong|invalid|auth(?:enticated)?\s+with)\s+(?:password|passwd|passphrase)\s+)",
    re.IGNORECASE,
)
_COLLAPSE_WS_RE: Final[re.Pattern[str]] = re.compile(r"[\t\n]+")


class _VendorTimeoutError(RuntimeError):
    """Raised when querying pip's _vendor directory exceeds the timeout."""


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
    for m in _PEM_BEGIN_RE.finditer(text):
        if m.start() < pos:
            continue
        out.append(text[pos : m.start()])
        end_m = _PEM_END_RE.search(text, m.end())
        next_begin = _PEM_BEGIN_RE.search(text, m.end())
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
        for m in _PPK_HEADER_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos : m.start()])
            mac_m = _PPK_MAC_LINE_RE.search(text, m.end())
            next_hdr = _PPK_HEADER_RE.search(text, m.end())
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
        if "MC4CAQAwBQYDK2VwBCIEI" in text:
            text = _DER_ED25519_RE.sub(REDACTED, text)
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


def _strip_known_tokens(text: str) -> str:
    if "sk-" in text or "sk_" in text or "rk_" in text:
        text = _TOK_SK_RE.sub(REDACTED, text)
    if "AIza" in text or "ya29." in text or "GOCSPX-" in text:
        text = _TOK_GOOGLE_RE.sub(REDACTED, text)
    if "gl" in text or "gh" in text or "github_pat_" in text:
        text = _TOK_GL_GH_RE.sub(REDACTED, text)
    if "hf_" in text:
        text = _TOK_HF_RE.sub(REDACTED, text)
    if "eyJ" in text:
        text = _TOK_JWT_RE.sub(REDACTED, text)
    if "age-secret-key-" in text.lower():
        text = _TOK_AGE_RE.sub(REDACTED, text)
    if "AKIA" in text or "ASIA" in text or "ABIA" in text or "ACCA" in text or "A3T" in text:
        text = _TOK_AWS_RE.sub(REDACTED, text)
    if "xox" in text or "xapp-" in text:
        text = _TOK_SLACK_RE.sub(REDACTED, text)
    if any(h in text for h in _TOK_MISC_HINTS):
        text = _TOK_MISC_RE.sub(REDACTED, text)
    if ":" in text:
        text = _TOK_TG_RE.sub(REDACTED, text)
    return text


def _is_scheme_prefix(tok: str, end: int) -> bool:
    if end <= 0:
        return False
    i = end - 1
    while i >= 0 and tok[i] in _SCHEME_CHARS:
        i -= 1
    start = i + 1
    return start < end and tok[start].isalpha()


def _redact_single_token_userinfo(tok: str) -> str:
    if "@" not in tok and "%" not in tok:
        return tok
    if "@" not in tok and _AT_ENC_RE.search(tok) is None:
        return tok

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

    def _flush() -> None:
        nonlocal pending_at_start
        if pending_at_start != -1:
            if tok[auth_start:pending_at_start] != REDACTED:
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
        next_stop = len(tok)
        for sep in ("/", "?", "#", "%2f", "%2F", "%3f", "%3F", "%23"):
            idx = tok.find(sep, after_at)
            if idx != -1 and idx < next_stop:
                next_stop = idx
        return "." in tok[after_at:next_stop]

    for m in _URI_MARKER_RE.finditer(tok):
        s, e = m.start(), m.end()
        raw_val = m.group(0)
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
        else:
            val = raw_val.lower() if "%" in raw_val else raw_val
            if val != "@":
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


def _strip_kv_and_headers(text: str) -> str:
    if "=" not in text and ":" not in text and "%3" not in text and "%253" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _KV_KEY_RE.finditer(text):
        if m.start() < pos:
            continue
        key_low = m.group("key").lower()
        sep_raw = m.group("sep")
        ks = m.start()
        prev_ch = text[ks - 1] if ks > 0 else ""
        is_query = (
            prev_ch in ("?", "&")
            or "%3d" in sep_raw.lower()
            or "%253d" in sep_raw.lower()
            or text.endswith(("%3f", "%3F", "%26", "%253f", "%253F", "%2526"), max(0, ks - 5), ks)
        )
        if not _is_sensitive_key(key_low, is_query=is_query):
            continue
        val_start = m.end()
        if val_start >= n:
            continue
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
                        out.append(text[val_start:v_end])
                    else:
                        out.append(text[val_start:sp])
                        out.append(REDACTED)
                    pos = v_end
                    continue
                out.append(first_word)
                pos = w_end
                continue
            if first_word == REDACTED:
                out.append(first_word)
                pos = w_end
                continue
            if w_end > val_start:
                out.append(REDACTED)
                pos = w_end
                continue
            pos = val_start
            continue

        if is_cookie:
            if _starts_with_standalone_redacted(text, val_start):
                end_r = val_start + len(REDACTED)
                out.append(text[val_start:end_r])
                pos = end_r
                continue
            v_end = _scan_unquoted_end(text, val_start, pattern=_HEADER_LIST_END_RE)
            if v_end > val_start:
                out.append(REDACTED)
            pos = v_end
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
    out.append(text[pos:])
    return "".join(out)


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


def _looks_like_bearer_token(tok: str) -> bool:
    if tok == REDACTED:
        return False
    low = tok.lower().rstrip(".,;:)")
    if low in _PROSE_STOPWORDS:
        return False
    if len(tok) >= 16:
        return True
    return len(tok) >= 8 and any(c.isdigit() or c in "-_.+/=" for c in tok)


def _strip_prose_auth(text: str) -> str:
    low = text.lower()
    has_bearer = "bearer" in low
    has_auth_word = "pass" in low or "pwd" in low or "key" in low or "secret" in low or "token" in low
    if not has_bearer and not has_auth_word:
        return text
    if has_bearer:
        text = _PROSE_BEARER_RE.sub(
            lambda m: m.group(1) + REDACTED if _looks_like_bearer_token(m.group(2)) else m.group(0),
            text,
        )
    if not has_auth_word:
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
    s = _strip_cli_flags(s)
    s = _strip_prose_auth(s)
    s = _COLLAPSE_WS_RE.sub(" ", s)
    if max_len is not None and len(s) > max_len:
        if max_len <= 3:
            return s[:max_len]
        s = s[: max_len - 3] + "..."
    return s


def _has_forbidden_control(value: str) -> bool:
    if "\x00" in value:
        return True
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
        if cp >= 0x80 and unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            return True
    return False


def _validate_python(py: object) -> str:
    if not isinstance(py, str):
        raise ValueError("GPLAYCLI_PYTHON must be a string")
    if not py or py != py.strip():
        raise ValueError("GPLAYCLI_PYTHON must be non-empty without surrounding whitespace")
    if len(py) > MAX_PYTHON_PATH_LEN:
        raise ValueError(f"GPLAYCLI_PYTHON exceeds {MAX_PYTHON_PATH_LEN} characters")
    if _has_forbidden_control(py):
        raise ValueError(
            f"GPLAYCLI_PYTHON contains invalid control character: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if py.startswith("-"):
        raise ValueError(
            f"GPLAYCLI_PYTHON must not start with '-': {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )

    has_sep = "/" in py or (os.altsep is not None and os.altsep in py)
    if not has_sep:
        if py != "python3":
            raise ValueError(
                f"GPLAYCLI_PYTHON bare name must be 'python3' or an absolute path: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        resolved = shutil.which("python3")
        if not resolved:
            raise ValueError("python3 not found on PATH")
        if _has_forbidden_control(resolved) or resolved.startswith("-") or not os.path.isabs(resolved):
            raise ValueError(
                f"resolved python3 path is invalid: {sanitize_diagnostic(resolved, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        # Do not reject symlinks: Homebrew, pyenv, and venv python3 binaries are commonly symlinks.
        if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
            raise ValueError(
                f"resolved python3 is not an executable file: {sanitize_diagnostic(resolved, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        return resolved

    if not os.path.isabs(py):
        raise ValueError(
            f"GPLAYCLI_PYTHON path must be absolute: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    # Do not reject symlinks: Homebrew, pyenv, and venv python3 binaries are commonly symlinks.
    if not os.path.isfile(py) or not os.access(py, os.X_OK):
        raise ValueError(
            f"GPLAYCLI_PYTHON is not an executable file: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    return py


def _exit_code_for_error(exc: BaseException) -> int:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, (_VendorTimeoutError, subprocess.TimeoutExpired)):
            return 124
        if isinstance(cur, FileNotFoundError):
            return 127
        if isinstance(cur, PermissionError):
            return 126
        if isinstance(cur, OSError):
            if cur.errno == errno.ENOENT:
                return 127
            if cur.errno in (errno.EACCES, errno.EPERM, errno.ENOEXEC, errno.EISDIR):
                return 126
        cur = cur.__cause__
    return 1


def vendor_dir(py: str) -> str:
    """Resolve and validate pip's vendored directory path for interpreter `py`."""
    validated_py = _validate_python(py)
    try:
        result = subprocess.run(
            [validated_py, "-c", VENDOR_PROBE_CODE],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=VENDOR_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise _VendorTimeoutError(
            f"pip vendor lookup timed out after {VENDOR_TIMEOUT_SECONDS}s: "
            f"{sanitize_diagnostic(exc, max_len=MAX_DIAGNOSTIC_LEN)}"
        ) from exc
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"pip vendor lookup failed: {sanitize_diagnostic(exc, max_len=MAX_DIAGNOSTIC_LEN)}") from exc

    raw_stdout = result.stdout
    raw_stderr = result.stderr
    if not isinstance(raw_stdout, str):
        raise RuntimeError("pip vendor lookup produced non-text stdout")
    if result.returncode != 0:
        err_snip = raw_stderr[:MAX_VENDOR_STDERR] if isinstance(raw_stderr, str) else ""
        detail = sanitize_diagnostic(err_snip, max_len=MAX_DIAGNOSTIC_LEN)
        suffix = f": {detail}" if detail else ""
        raise RuntimeError(f"pip vendor lookup exited with status {result.returncode}{suffix}")

    if len(raw_stdout) > MAX_VENDOR_OUTPUT:
        raise RuntimeError(f"pip vendor lookup output exceeded {MAX_VENDOR_OUTPUT} characters")
    if "\ufffd" in raw_stdout:
        raise RuntimeError("pip vendor lookup output contained invalid UTF-8")

    if raw_stdout.endswith("\r\n"):
        vendor = raw_stdout[:-2]
    elif raw_stdout.endswith("\n"):
        vendor = raw_stdout[:-1]
    else:
        vendor = raw_stdout

    if not vendor or vendor != vendor.strip():
        raise RuntimeError("pip vendor lookup returned an empty or whitespace-padded path")
    if _has_forbidden_control(vendor):
        raise RuntimeError(
            f"pip vendor path contains control characters: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if ":" in vendor or os.pathsep in vendor:
        raise RuntimeError(
            f"pip vendor path contains path separator: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if not os.path.isabs(vendor):
        raise RuntimeError(
            f"pip vendor path must be absolute: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    parts = vendor.split("/")
    if os.altsep is not None:
        alt_parts: list[str] = []
        for p in parts:
            alt_parts.extend(p.split(os.altsep))
        parts = alt_parts
    if ".." in parts:
        raise RuntimeError(
            f"pip vendor path must not contain '..': {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    # Reject existing symlinks/non-directories; allow nonexistent absolute paths to keep
    # tests/python/test_shell_libs.py:test_gplaycli_wrapper_sets_pythonpath compatible.
    if os.path.lexists(vendor):
        if os.path.islink(vendor):
            raise RuntimeError(
                f"pip vendor path must not be a symlink: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        if not os.path.isdir(vendor):
            raise RuntimeError(
                f"pip vendor path is not a directory: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
    return vendor


def _validate_argv(argv: object) -> list[str]:
    if isinstance(argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(argv, Iterable):
        raise ValueError("argv must be a sequence of strings")
    args: list[str] = []
    for item in argv:
        if not isinstance(item, str):
            raise ValueError("argv elements must be strings")
        if "\x00" in item:
            raise ValueError(f"argv element contains NUL byte: {sanitize_diagnostic(item, max_len=MAX_DIAGNOSTIC_LEN)}")
        args.append(item)
    return args


def _emit_error(prefix: str, detail: object) -> None:
    msg = sanitize_diagnostic(detail, max_len=MAX_DIAGNOSTIC_LEN)
    print(f"{prefix}: {msg}" if msg else prefix, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    try:
        args = list(sys.argv[1:]) if argv is None else _validate_argv(argv)
    except ValueError as exc:
        _emit_error("gplaycli invalid arguments", exc)
        return 2

    raw_py: object = os.environ.get("GPLAYCLI_PYTHON")
    if raw_py is None or raw_py == "":
        candidate: object = (
            BREW_PYTHON if (os.path.isfile(BREW_PYTHON) and os.access(BREW_PYTHON, os.X_OK)) else "python3"
        )
    else:
        candidate = raw_py

    try:
        py = _validate_python(candidate)
    except ValueError as exc:
        _emit_error("gplaycli invalid interpreter", exc)
        return 2

    env = os.environ.copy()
    env.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
    try:
        vendor = vendor_dir(py)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("gplaycli vendor lookup failed", exc)
        return _exit_code_for_error(exc)

    if not isinstance(vendor, str) or "\x00" in vendor or ":" in vendor:
        _emit_error("gplaycli vendor lookup failed", "invalid vendor directory returned")
        return 1

    raw_pp: object = env.get("PYTHONPATH", "")
    existing_pp = raw_pp.replace("\x00", "") if isinstance(raw_pp, str) else ""
    env["PYTHONPATH"] = f"{vendor}:{existing_pp}" if existing_pp else vendor

    try:
        return subprocess.call([py, "-m", "gplaycli.gplaycli", *args], env=env)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("gplaycli execution failed", exc)
        return _exit_code_for_error(exc)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
