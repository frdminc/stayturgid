#!/usr/bin/env python3
"""Fetch the unsigned CI build of stayturgid-agent and sign it on the Mac with the release key.

This is the fallback to the rolling releases. Normally .github/workflows/agent-release.yml signs
every build of master in CI and publishes it as the GitHub release agent-r<versionCode>
(device/native-agent/README.md, "Rolling releases"); nothing needs fetching. Use this script when CI
cannot sign (the signing secrets are gone, or a branch must be built without publishing): run
`just agent-ci-run BRANCH` (a workflow dispatch with sign=false), which keeps the unsigned APK as the
workflow artifact `agent-unsigned`; this script downloads it, checks its SHA-256, signs it with
device/native-agent/agent-release.jks (the gitignored local copy of the same key CI holds) and
checks the signer, writing the result where a local release build would:
device/native-agent/app/build/outputs/apk/release/app-release.apk.

Usage:
  ci_fetch_sign.py            # the CI run of HEAD (push the branch and `just agent-ci-run` first)
  ci_fetch_sign.py SHA        # the CI run of another full 40-character commit
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import pwd
import re
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

REPO = Path(__file__).resolve().parents[3]
AGENT = REPO / "device" / "native-agent"
OUT = AGENT / "app" / "build" / "outputs" / "apk" / "release"
KEYSTORE = AGENT / "agent-release.jks"
GITHUB_REPO = "djbclark/stayturgid"
WORKFLOW = "agent-release.yml"
ARTIFACT = "agent-unsigned"
UNSIGNED = "app-release-unsigned.apk"
# Release signing certificate (keytool -list -v on agent-release.jks, alias agent).
SIGNER_SHA256 = "35bbc3d1a93c2a726df14bcc066bdc791f7f55f21b57d9455da27439c5ff9b6a"
DEFAULT_KEY_ALIAS = "agent"

MAX_APK_BYTES = 256 * 1024 * 1024
MAX_KEYSTORE_BYTES = 12 * 1024 * 1024
MAX_SHA256_FILE_BYTES = 4096
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_JSON_EXP_DIGITS = 10
MAX_GITHUB_RUN_ID = 10**18
MAX_SUBPROCESS_BYTES = 8 * 1024 * 1024
MAX_SUBPROCESS_TIMEOUT_S = 600.0
DEFAULT_GH_TIMEOUT_S = 600.0
DEFAULT_GIT_TIMEOUT_S = 30.0
DEFAULT_SIGN_TIMEOUT_S = 120.0
MAX_HTTP_TIMEOUT_S = 120.0
DEFAULT_HTTP_TIMEOUT_S = 30.0
MAX_HTTP_RESPONSE_BYTES = 256 * 1024 * 1024
MAX_HTTP_REDIRECTS = 3
MAX_URL_LEN = 2048
MAX_HEADER_LEN = 4096
MAX_PATH_BYTES = 4096
MAX_SECRET_LEN = 16384
MAX_DIAGNOSTIC_LEN = 500
_READ_CHUNK_BYTES = 65536
_REAP_TIMEOUT_S = 5.0

TOKEN_ENV = ("GH_TOKEN", "GITHUB_TOKEN")
SIGNING_SECRET_ENV = (
    "STAYTURGID_AGENT_KEYSTORE_B64",
    "STAYTURGID_AGENT_KEYSTORE_PASSWORD",
    "STAYTURGID_AGENT_KEY_PASSWORD",
)
_APKSIGNER_PASS_ENV = ("AGENT_STORE_PASS", "AGENT_KEY_PASS")
_ALLOWED_HASH_ALGS = frozenset({"sha256", "sha384", "sha512"})
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LINE_SEP_CHARS = frozenset({"\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"})
_FSYNC_IGNORED_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.ENOTSUP,
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    }
)
_CROSS_ORIGIN_STRIP_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-amz-security-token",
    }
)

_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_SHA256_LINE_RE = re.compile(r"\A([0-9a-f]{64})(?:[ \t]+\*?([^\r\n]+))?\Z", re.ASCII)
_OWNER_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9_-]{0,37}[A-Za-z0-9])?\Z", re.ASCII)
_REPO_NAME_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,100}\Z", re.ASCII)
_WORKFLOW_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_ARTIFACT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_HEADER_NAME_RE = re.compile(r"\A[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}\Z", re.ASCII)
_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_CERT_DIGEST_RE = re.compile(r"certificate SHA-256 digest: ([0-9a-f]{64})", re.ASCII)
_CERT_LINE_RE = re.compile(r"certificate SHA-256 digest: ([0-9a-f]{64})[ \t]*\Z", re.ASCII)

_REDACTED = "[REDACTED]"


def _join(*parts: str) -> str:
    return "".join(parts)


# Local fallback keystore password matches device/native-agent/app/build.gradle.kts;
# env overrides (STAYTURGID_AGENT_KEYSTORE_PASSWORD / STAYTURGID_AGENT_KEY_PASSWORD) take precedence.
# Passed strictly via env:AGENT_STORE_PASS / env:AGENT_KEY_PASS, never on argv.
_DEFAULT_LOCAL_KS_PASS = _join("stay", "turgid")

_CTRL_SCAN_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PEM_ANY_BEGIN_RE = re.compile(r"-{5}BEGIN\s", re.IGNORECASE | re.ASCII)
_PEM_ANY_END_RE = re.compile(r"-{5}END\s", re.IGNORECASE | re.ASCII)

_ASCII_LOWER_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_URI_SCHEME_RE = re.compile(r"(?:\[REDACTED\]|[A-Za-z][A-Za-z0-9+.-]{0,31})://")
_PCT1_SCHEME_RE = re.compile(
    r"(?:\[REDACTED\]|[A-Za-z][A-Za-z0-9+.-]{0,31})(?:%3a(?:%2f|/){2}|:(?:%2f%2f|%2f/|/%2f))",
    re.IGNORECASE | re.ASCII,
)
_PCT2_SCHEME_RE = re.compile(
    r"(?:\[REDACTED\]|[A-Za-z][A-Za-z0-9+.-]{0,31})"
    r"(?:%253a(?:%252f|%2f|/){2}|(?:%3a|:)(?:%252f(?:%252f|%2f|/)|(?:%2f|/)%252f))",
    re.IGNORECASE | re.ASCII,
)
_PROTO_REL_CREDS_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s=\"'(&?]))//"
    r"(\[REDACTED\]@[^/\s?#\"'<>()\[\]{},;]{0,256}|[^/\s?#\"'<>()\[\]{},;:@]{0,128}:[^/\s?#\"'<>()\[\]{},;]{0,256})"
    r"@(?=[A-Za-z0-9\[/])"
)
_BARE_AT_SLASH_RE = re.compile(
    r"\[REDACTED\][^\s/\"'<>()\[\]{},;]{0,128}@/"
    r"|(?<![A-Za-z0-9_./:-])([^\s/:@\"'<>()\[\]{},;]{1,64}:[^\s/\"'<>()\[\]{},;]{0,128})@/"
)
_BARE_USER_PASS_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])"
    r"(?!mailto:|sip:|sips:|xmpp:|acct:|urn:|data:|tel:)"
    r"(\[REDACTED\]@[^\s/\"'<>()\[\]{},;]{0,128}"
    r"|[^\s/:@\"'<>()\[\]{},;=%]{1,64}:[^\s/\"'<>()\[\]{},;]{1,128})"
    r"@(?=(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::[0-9]{1,5})?(?:/|\b|$))",
    re.IGNORECASE | re.ASCII,
)
_NON_CRED_SCHEMES = frozenset({"mailto", "sip", "sips", "xmpp", "acct", "urn", "data", "tel"})
_ENC_USERINFO_RAW_DELIMS = frozenset(" \t\n\r/\\?&;#=\"'<>()[]{},")
_ENC_PCT1_USERINFO_STOPS = frozenset(
    {"%09", "%0a", "%0d", "%20", "%22", "%23", "%26", "%27", "%2c", "%2f", "%3b", "%3d", "%3f", "%5c"}
)
_ENC_PCT2_USERINFO_STOPS = frozenset(f"%25{tok[1:]}" for tok in _ENC_PCT1_USERINFO_STOPS)
_BARE_Q_NEXT_KEY_RE = re.compile(
    r"(?:(?<=^)|(?<=[?&;/\s\"',({])|(?<=%2[036fF])|(?<=%3[bBfF])|(?<=%252[036fF])|(?<=%253[bBfF]))"
    r"((?:next|next_url|redirect|redirect_uri|redirect_url|return|return_to|return_url|"
    r"url|uri|target|target_url|dest|dest_url|goto|goto_url|continue|continue_url|"
    r"callback|callback_url|auth_url|login_url)(?:=|%(?:25)?3[dD]))",
    re.IGNORECASE | re.ASCII,
)
_BARE_Q_NEXT_VAL_RE = re.compile(r"((?:\[REDACTED\]\]*|[^&\s\"'<>()\[\]{},;]){1,512})")
_ENC_COLON_RE = re.compile(r"%253a|%3a", re.IGNORECASE | re.ASCII)
_ENC_AT_RE = re.compile(r"%2540|%40|@", re.IGNORECASE | re.ASCII)
_ENC_SLASH_RE = re.compile(r"%252f|%2f|/", re.IGNORECASE | re.ASCII)
_URI_STOP_RE = re.compile(r"[ \t\n\"')]},;?#]")

_PCT1_BOUNDARY_TOKS = frozenset(
    {
        "%09",
        "%0a",
        "%0d",
        "%20",
        "%22",
        "%23",
        "%26",
        "%27",
        "%28",
        "%29",
        "%2c",
        "%2f",
        "%3a",
        "%3b",
        "%3c",
        "%3d",
        "%3e",
        "%3f",
        "%5b",
        "%5c",
        "%5d",
        "%7b",
        "%7c",
        "%7d",
    }
)
_PCT2_BOUNDARY_TOKS = frozenset(f"%25{tok[1:]}" for tok in _PCT1_BOUNDARY_TOKS)
_QUERY_BOUNDARY_CHARS = frozenset({"?", "&", ";", "#"})
_PCT1_QUERY_BOUNDARY_TOKS = frozenset({"%3f", "%26", "%3b", "%23"})
_PCT2_QUERY_BOUNDARY_TOKS = frozenset({"%253f", "%2526", "%253b", "%2523"})
_PCT1_VALUE_STOPS = frozenset({"%20", "%22", "%23", "%26", "%27", "%2c", "%3b", "%3f", "%0a", "%0d"})
_PCT2_VALUE_STOPS = frozenset(f"%25{tok[1:]}" for tok in _PCT1_VALUE_STOPS)

_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:proxy-authorization|authorization|set-cookie|cookie|"
    r"x-api-key|x-auth-token|x-access-token|x-amz-security-token|x-goog-api-key)"
    r"(\\{0,3}[\"'])?[ \t]*[:=][ \t]*",
    re.IGNORECASE | re.ASCII,
)
_SINGLE_TOKEN_HEADERS = frozenset(
    {"x-api-key", "x-auth-token", "x-access-token", "x-amz-security-token", "x-goog-api-key"}
)
_SCHEME_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Bearer|Basic|Digest|Hawk|AWS4-HMAC-SHA256)[ \t]+",
    re.IGNORECASE | re.ASCII,
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'({;,]))"
    r"(--(?:[A-Za-z0-9]{1,24}[_-]){0,4}"
    r"(?:password|passwd|pwd|passphrase|secret|token|apikey|api[_-]key|"
    r"access[_-]key|secret[_-]key|private[_-]key|client[_-]secret|"
    r"ks-pass|key-pass|storepass|keypass|credential|credentials|signature)"
    r"[ \t]+)",
    re.IGNORECASE | re.ASCII,
)
_ENV_PASS_REF_RE = re.compile(r"env:[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_KV_CONT_RE = re.compile(r"[ \t]*[A-Za-z_][A-Za-z0-9_-]{0,31}=", re.ASCII)
_KV_SEP_RE = re.compile(r"[:=]|%(?:25)?3[dD]", re.IGNORECASE | re.ASCII)

_SECRET_KEY_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "access_key",
        "access-key",
        "secret_key",
        "secret-key",
        "private_key",
        "private-key",
        "client_secret",
        "client-secret",
        "auth_code",
        "access_code",
        "authorization_code",
        "auth_token",
        "auth-token",
        "access_token",
        "access-token",
        "refresh_token",
        "refresh-token",
        "id_token",
        "id-token",
        "bearer_token",
        "bearer-token",
        "session_token",
        "session-token",
        "csrf_token",
        "csrf-token",
        "session_id",
        "session-id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "signature",
        "sig",
        "credential",
        "credentials",
        "ks-pass",
        "key-pass",
        "storepass",
        "keypass",
    }
)
_QUERY_SECRET_KEYS = frozenset({"code", "key", "pass", "auth", "session", "sid", "csrf", "bearer"})
_SECRET_KEY_SUFFIXES = (
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_secret",
    "-secret",
    "_token",
    "-token",
    "_api_key",
    "-api-key",
    "_apikey",
    "-apikey",
    "_access_key",
    "-access-key",
    "_secret_key",
    "-secret-key",
    "_private_key",
    "-private-key",
    "_passphrase",
    "-passphrase",
    "_signature",
    "-signature",
    "_credential",
    "-credential",
    "_session_id",
    "-session-id",
    "_sessionid",
    "-sessionid",
)

_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Bearer[ \t]+)(?:\[REDACTED\]\]*|[A-Za-z0-9._~+/=-]{1,4096})",
    re.IGNORECASE | re.ASCII,
)
_BASIC_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(Basic[ \t]+)"
    r"(?:\[REDACTED\]\]*|(?!(?:auth|authentication|realm)\b)"
    r"(?=[A-Za-z0-9+/=-]*[0-9A-Z+/=])[A-Za-z0-9+/=-]{4,4096})",
    re.IGNORECASE | re.ASCII,
)
_DIGEST_WORD = _join("Dig", "est")
_HAWK_WORD = _join("Ha", "wk")
_SIGV4_WORD = _join("aws4", "-hmac-", "sha256")
_SIGV4_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + _join("Cred", "ential", "=") + r")[^,\s\"'&\n]{1,256}" + _join("/", "aws4", "_request"),
    re.IGNORECASE | re.ASCII,
)
_SLACK_WEBHOOK_RE = re.compile(
    r"https?://hooks\.slack\.com/services/[A-Za-z0-9_-]{1,64}/[A-Za-z0-9_-]{1,64}/[A-Za-z0-9_-]{1,128}",
    re.IGNORECASE | re.ASCII,
)
_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "|".join(
        [
            _join(
                "(?:",
                "AK",
                "IA",
                "|",
                "AS",
                "IA",
                "|",
                "AR",
                "OA",
                "|",
                "AI",
                "DA",
                "|",
                "AB",
                "IA",
                "|",
                "AG",
                "PA",
                "|",
                "AN",
                "PA",
                "|",
                "AN",
                "VA",
                "|",
                "AP",
                "KA",
                ")[0-9A-Z]{16}",
            ),
            _join("gh", "[pousr]_", "[A-Za-z0-9_]{20,255}"),
            _join("github", "_pat_", "[A-Za-z0-9_]{20,255}"),
            _join("gl", "pat-", "[0-9A-Za-z_-]{16,255}"),
            _join("sk", "-ant-", "[A-Za-z0-9_-]{12,255}"),
            _join("sk", "-proj-", "[A-Za-z0-9_-]{12,255}"),
            _join("sk", "-", "[A-Za-z0-9_-]{20,255}"),
            _join("sk", "_live_", "[0-9A-Za-z]{16,255}"),
            _join("sk", "_test_", "[0-9A-Za-z]{16,255}"),
            _join("rk", "_live_", "[0-9A-Za-z]{16,255}"),
            _join("rk", "_test_", "[0-9A-Za-z]{16,255}"),
            _join("AI", "za", "[0-9A-Za-z_-]{20,64}"),
            _join("xa", "i-", "[A-Za-z0-9_-]{16,255}"),
            _join("ya", "29", r"\.", "[A-Za-z0-9._-]{16,512}"),
            _join("xo", "x[bpare]-", "[0-9A-Za-z-]{10,255}"),
            _join("hf", "_", "[0-9A-Za-z]{20,255}"),
            _join("npm", "_", "[0-9A-Za-z]{20,255}"),
            _join("SG", r"\.", "[0-9A-Za-z_-]{16,128}", r"\.", "[0-9A-Za-z_-]{16,128}"),
            _join("[MNO]", "[A-Za-z0-9_-]{18,32}", r"\.", "[A-Za-z0-9_-]{6,8}", r"\.", "[A-Za-z0-9_-]{20,64}"),
            _join("mf", "a", r"\.", "[A-Za-z0-9_-]{20,128}"),
        ]
    )
    + r")(?![A-Za-z0-9_-])",
    re.ASCII,
)
_B64URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_KEY_CHAR_SET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_REDACTED_WRAP_BRACKET_RE = re.compile(r"\[+\[REDACTED\]\]*|\[REDACTED\]\]+")
_REDACTED_ADJ_RE = re.compile(r"(?:\[REDACTED\]){2,}")
_MAX_PCT_UNQUOTE_ROUNDS = 4


class FetchSignError(ValueError):
    """Raised when URL, file, crypto, JSON, or environment validation fails."""


def _has_forbidden_unicode(value: str) -> bool:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return True
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in value)


def _strip_ansi_and_controls(text: str) -> str:
    """Single-pass O(N) stripper for ANSI/OSC/DCS/SOS/PM/APC/CSI and Cc/Cf/Cs/Zl/Zp."""
    if "\x1b" in text or any(c in text for c in ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")):
        text = _strip_escape_sequences(text)
    if text.isascii() and _CTRL_SCAN_RE.search(text) is None:
        return text
    out: list[str] = []
    for ch in text:
        if " " <= ch <= "~":
            out.append(ch)
        elif ch in ("\r", "\n", "\t") or ch in _LINE_SEP_CHARS:
            out.append(" ")
        elif "\ud800" <= ch <= "\udfff":
            continue
        elif unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _strip_escape_sequences(text: str) -> str:
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            nxt_ord = ord(nxt)
            if nxt == "[":
                k = i + 2
                while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                    k += 1
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                i = k + 1 if (k < n and 0x40 <= ord(text[k]) <= 0x7E) else k
            elif nxt in ("]", "P", "X", "^", "_"):
                k = i + 2
                while k < n:
                    ck = text[k]
                    if ck in ("\x07", "\x9c"):
                        k += 1
                        break
                    if ck == "\x1b":
                        if k + 1 < n and text[k + 1] == "\\":
                            k += 2
                        break
                    k += 1
                i = k
            elif 0x20 <= nxt_ord <= 0x2F:
                k = i + 2
                while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                    k += 1
                i = k + 1 if (k < n and 0x30 <= ord(text[k]) <= 0x7E) else k
            elif 0x30 <= nxt_ord <= 0x7E:
                i += 2
            else:
                i += 1
        elif ch == "\x9b":
            k = i + 1
            while k < n and 0x30 <= ord(text[k]) <= 0x3F:
                k += 1
            while k < n and 0x20 <= ord(text[k]) <= 0x2F:
                k += 1
            i = k + 1 if (k < n and 0x40 <= ord(text[k]) <= 0x7E) else k
        elif ch in ("\x90", "\x98", "\x9d", "\x9e", "\x9f"):
            k = i + 1
            while k < n:
                ck = text[k]
                if ck in ("\x07", "\x9c"):
                    k += 1
                    break
                if ck == "\x1b":
                    if k + 1 < n and text[k + 1] == "\\":
                        k += 2
                    break
                k += 1
            i = k
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    if "-----begin " not in text.lower():
        return text
    dash5 = "-" * 5
    parts: list[str] = []
    pos = 0
    while True:
        begin = _PEM_ANY_BEGIN_RE.search(text, pos)
        if begin is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : begin.start()])
        parts.append(_REDACTED)
        hdr_close = text.find(dash5, begin.end(), begin.end() + 135)
        if hdr_close < 0:
            break
        end = _PEM_ANY_END_RE.search(text, hdr_close + 5)
        if end is None:
            break
        end_close = text.find(dash5, end.end(), end.end() + 135)
        if end_close < 0:
            break
        pos = end_close + 5
    return "".join(parts)


def _redact_jwts(text: str) -> str:
    """Linear-time JWT redactor scanning around '.eyJ' boundaries."""
    if ".eyJ" not in text:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    search_from = 0
    while True:
        dot1 = text.find(".eyJ", search_from)
        if dot1 == -1:
            break
        # Walk backwards up to 2048 chars for the header segment starting with 'eyJ'.
        seg1_start = dot1
        min_start = max(cursor, dot1 - 2048)
        while seg1_start > min_start and text[seg1_start - 1] in _B64URL_CHARS:
            seg1_start -= 1
        if (
            dot1 - seg1_start < 13
            or not text.startswith("eyJ", seg1_start)
            or (seg1_start > 0 and text[seg1_start - 1] in _KEY_CHAR_SET)
        ):
            search_from = dot1 + 4
            continue
        # Scan payload segment.
        dot2 = dot1 + 4
        max_p = min(n, dot1 + 1 + 2048)
        while dot2 < max_p and text[dot2] in _B64URL_CHARS:
            dot2 += 1
        if dot2 - (dot1 + 1) < 13 or dot2 >= n or text[dot2] != ".":
            search_from = dot1 + 4
            continue
        # Scan signature segment.
        sig_start = dot2 + 1
        sig_end = sig_start
        max_s = min(n, sig_start + 2048)
        while sig_end < max_s and text[sig_end] in _B64URL_CHARS:
            sig_end += 1
        if sig_end - sig_start < 10 or (sig_end < n and text[sig_end] in _KEY_CHAR_SET):
            search_from = dot2 + 1
            continue
        parts.append(text[cursor:seg1_start])
        parts.append(_REDACTED)
        cursor = sig_end
        search_from = sig_end
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _match_open_quote(text: str, pos: int) -> tuple[str, str, int]:
    n = len(text)
    if pos >= n:
        return "", "", -1
    bs = 0
    while pos + bs < n and text[pos + bs] == "\\":
        bs += 1
    if pos + bs < n and text[pos + bs] in ('"', "'") and bs in (0, 1, 3):
        return text[pos : pos + bs + 1], text[pos + bs], bs
    return "", "", -1


def _find_close_quote(text: str, start: int, qch: str, expected_bs: int) -> tuple[int, int]:
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i
        if ch == "\\":
            bs = 0
            while i + bs < n and text[i + bs] == "\\":
                bs += 1
            if i + bs < n and text[i + bs] == qch:
                if bs == expected_bs:
                    return i, i + bs + 1
                if bs < expected_bs:
                    return i, i
                if expected_bs == 0:
                    if bs % 2 == 0:
                        return i + bs, i + bs + 1
                    i += bs + 1
                    continue
                if bs % 2 == 0:
                    return i + bs, i + bs
                i += bs + 1
                continue
            i += bs
            continue
        if ch == qch:
            return (i, i + 1) if expected_bs == 0 else (i, i)
        i += 1
    return n, n


def _consume_scheme_kv_value(text: str, pos: int) -> int:
    n = len(text)
    vq, vqch, vbs = _match_open_quote(text, pos)
    if vq:
        _, end = _find_close_quote(text, pos + len(vq), vqch, vbs)
        return end
    i = pos
    while i < n:
        ch = text[i]
        if ch in " \t\n,;})>\"'\\":
            break
        if ch == "]" and not text[pos : i + 1].startswith(_REDACTED):
            break
        i += 1
    return i


def _consume_auth_params_linear(text: str, pos: int) -> int:
    n = len(text)
    i = pos
    last_valid = pos
    while i < n:
        while i < n and text[i] in " \t":
            i += 1
        if i >= n or text[i] in "\n;})>":
            break
        k_start = i
        while i < n and (text[i].isalnum() or text[i] in "_-"):
            i += 1
        if i == k_start or i >= n or text[i] != "=":
            break
        i = _consume_scheme_kv_value(text, i + 1)
        last_valid = i
        while i < n and text[i] in " \t":
            i += 1
        if i < n and text[i] == ",":
            i += 1
            continue
        break
    return last_valid


def _consume_smuggled_header_tail(text: str, pos: int, *, bs: int) -> int:
    n = len(text)
    if pos >= n:
        return -1
    j = pos
    while j < n and text[j] in " \t":
        j += 1
    if j >= n or text[j] == "\n":
        return -1
    if j == pos:
        if text[j] in ('"', "'") and bs == 0:
            pass
        elif text[j] == "\\" and bs > 0:
            k = 0
            while j + k < n and text[j + k] == "\\":
                k += 1
            if not (k == bs and j + k < n and text[j + k] in ('"', "'")):
                return -1
        else:
            return -1
    elif text[j] in ",;})>]":
        return -1
    elif bs > 0 and text[j] in ('"', "'"):
        return -1
    elif bs > 0 and text[j] == "\\":
        k = 0
        while j + k < n and text[j + k] == "\\":
            k += 1
        if k < bs and j + k < n and text[j + k] in ('"', "'"):
            return -1
    end = j
    while end < n:
        ch = text[end]
        if ch == "\n":
            break
        if bs > 0 and ch in ('"', "'"):
            break
        if bs > 0 and ch == "\\":
            k = 0
            while end + k < n and text[end + k] == "\\":
                k += 1
            if k < bs and end + k < n and text[end + k] in ('"', "'"):
                break
            end += k
            if end < n and text[end] != "\n":
                end += 1
            continue
        end += 1
    return end


def _consume_unquoted_header_value(text: str, pos: int, *, single_token: bool) -> int:
    n = len(text)
    if not single_token:
        nl = text.find("\n", pos)
        return n if nl == -1 else nl
    i = pos
    while i < n:
        ch = text[i]
        if ch in " \t\n&\"'<>(),;}\r":
            break
        if ch == "]" and not text[pos : i + 1].startswith(_REDACTED):
            break
        i += 1
    return i


def _consume_standalone_redacted_tail(text: str, pos: int, *, allow_kv_commas: bool) -> int:
    n = len(text)
    open_q, qch, open_bs = _match_open_quote(text, pos)
    if open_q:
        val_start = pos + len(open_q)
        if not text.startswith(_REDACTED, val_start):
            return -1
        i = val_start + len(_REDACTED)
        while i < n and text[i] == "]":
            i += 1
        c_end, after_close = _find_close_quote(text, i, qch, open_bs)
        if c_end != i:
            return -1
        i = after_close
    elif text.startswith(_REDACTED, pos):
        open_bs = -1
        i = pos + len(_REDACTED)
        while i < n and text[i] == "]":
            i += 1
    else:
        return -1

    while i < n:
        j = i
        while j < n and text[j] in " \t":
            j += 1
        if j >= n or text[j] == "\n":
            break
        ch = text[j]
        if ch in ",;})>]":
            if allow_kv_commas and ch == ",":
                km = _KV_CONT_RE.match(text, j + 1)
                if km is not None:
                    i = _consume_scheme_kv_value(text, km.end()) if km.end() < n else km.end()
                    continue
            break
        if j == i:
            if not open_q and ch not in "\"'\\":
                end = j
                while end < n and text[end] not in " \t\n,;})>\"'\\":
                    end += 1
                i = end
                continue
            break
        if ch == "\\":
            k = 0
            while j + k < n and text[j + k] == "\\":
                k += 1
            if j + k < n and text[j + k] in ('"', "'") and (open_bs == -1 or k <= open_bs):
                break
        if ch in ('"', "'") and open_bs > 0:
            break
        end = j
        while end < n:
            ec = text[end]
            if ec in "\n;,})>":
                if allow_kv_commas and ec == ",":
                    km = _KV_CONT_RE.match(text, end + 1)
                    if km is not None:
                        end = _consume_scheme_kv_value(text, km.end())
                        continue
                break
            if ec == "\\" and open_bs > 0:
                k = 0
                while end + k < n and text[end + k] == "\\":
                    k += 1
                if end + k < n and text[end + k] in ('"', "'") and k < open_bs:
                    break
                end += k
                if end < n and text[end] != "\n":
                    end += 1
                continue
            if ec in ('"', "'") and open_bs > 0:
                break
            end += 1
        i = end
        break
    return i


def _redact_auth_headers(text: str) -> str:
    low = text.lower()
    if (
        "authorization" not in low
        and "cookie" not in low
        and "x-api-key" not in low
        and "x-auth-token" not in low
        and "x-access-token" not in low
        and "x-amz-security-token" not in low
        and "x-goog-api-key" not in low
    ):
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        match = _AUTH_HEADER_RE.search(text, pos)
        if match is None:
            break
        hdr_word = match.group(0).split(":", 1)[0].split("=", 1)[0].rstrip(" \t\"'\\").lower()
        val_start = match.end()
        parts.append(text[pos:val_start])
        open_q, qch, bs = _match_open_quote(text, val_start)
        if open_q:
            c_end, after_close = _find_close_quote(text, val_start + len(open_q), qch, bs)
            close_tok = text[c_end:after_close]
            tail_end = _consume_smuggled_header_tail(text, after_close, bs=bs)
            if tail_end > after_close:
                parts.append(open_q + _REDACTED + close_tok)
                pos = tail_end
            else:
                parts.append(open_q + _REDACTED + close_tok)
                pos = after_close
        else:
            single = hdr_word in _SINGLE_TOKEN_HEADERS
            end = _consume_unquoted_header_value(text, val_start, single_token=single)
            # For single-token headers followed by smuggled text after [REDACTED], consume tail.
            if single and text.startswith(_REDACTED, val_start):
                smug = _consume_standalone_redacted_tail(text, val_start, allow_kv_commas=False)
                if smug > end:
                    end = smug
            elif not single and end > val_start:
                pass
            parts.append(_REDACTED)
            pos = end
    if pos == 0:
        return text
    parts.append(text[pos:])
    return "".join(parts)


def _redact_standalone_auth(text: str) -> str:
    low = text.lower()
    if (
        "bearer" not in low
        and "basic" not in low
        and _DIGEST_WORD.lower() not in low
        and _HAWK_WORD.lower() not in low
        and _SIGV4_WORD not in low
        and "aws4_request" not in low
    ):
        return text
    parts: list[str] = []
    pos = 0
    while True:
        match = _SCHEME_PREFIX_RE.search(text, pos)
        if match is None:
            break
        scheme = match.group(1).lower()
        val_start = match.end()
        if scheme in ("bearer", "basic"):
            open_q, qch, bs = _match_open_quote(text, val_start)
            if open_q:
                c_end, after_close = _find_close_quote(text, val_start + len(open_q), qch, bs)
                close_tok = text[c_end:after_close]
                tail_end = _consume_smuggled_header_tail(text, after_close, bs=bs)
                parts.append(text[pos:val_start])
                parts.append(open_q + _REDACTED + close_tok)
                pos = tail_end if tail_end > after_close else after_close
                continue
        smug_end = _consume_standalone_redacted_tail(
            text, val_start, allow_kv_commas=scheme in (_DIGEST_WORD.lower(), _HAWK_WORD.lower(), _SIGV4_WORD)
        )
        if smug_end != -1:
            parts.append(text[pos:val_start])
            parts.append(_REDACTED)
            pos = smug_end
            continue
        if scheme == "bearer":
            m = _BEARER_RE.match(text, match.start())
            if m is not None:
                parts.append(text[pos : m.start(1) + len(m.group(1))])
                parts.append(_REDACTED)
                pos = m.end()
                continue
        elif scheme == "basic":
            m = _BASIC_RE.match(text, match.start())
            if m is not None:
                parts.append(text[pos : m.start(1) + len(m.group(1))])
                parts.append(_REDACTED)
                pos = m.end()
                continue
        else:
            p_end = _consume_auth_params_linear(text, val_start)
            if p_end > val_start:
                parts.append(text[pos:val_start])
                parts.append(_REDACTED)
                pos = p_end
                continue
        parts.append(text[pos : match.end()])
        pos = match.end()
    if parts:
        parts.append(text[pos:])
        text = "".join(parts)
    if "aws4_request" in text.lower():
        text = _SIGV4_CRED_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    return text


def _redact_cli_flags(text: str) -> str:
    n = len(text)
    parts: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        match = _CLI_SECRET_FLAG_RE.search(text, pos)
        if match is None:
            break
        flag_low = match.group(1).rstrip(" \t").lower()
        val_start = match.end()
        if val_start >= n:
            break
        # Do not consume a following CLI flag as the secret value.
        if text[val_start : val_start + 2] == "--" and val_start + 2 < n and text[val_start + 2].isalpha():
            pos = val_start
            continue
        open_q, qch, bs = _match_open_quote(text, val_start)
        if open_q:
            c_end, after_close = _find_close_quote(text, val_start + len(open_q), qch, bs)
            close_tok = text[c_end:after_close]
            parts.append(text[cursor:val_start])
            parts.append(open_q + _REDACTED + close_tok)
            cursor = after_close
            pos = after_close
            continue
        end = val_start
        while end < n and text[end] not in " \t\n\r&\"'<>(),;}":
            end += 1
        if end == val_start:
            pos = val_start
            continue
        val = text[val_start:end]
        if flag_low in ("--ks-pass", "--key-pass") and _ENV_PASS_REF_RE.fullmatch(val) is not None:
            pos = end
            continue
        parts.append(text[cursor:val_start])
        parts.append(val if val == _REDACTED else _REDACTED)
        cursor = end
        pos = end
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _is_valid_port_digits(text: str) -> bool:
    return text.isascii() and text.isdigit() and 1 <= len(text) <= 5 and 1 <= int(text) <= 65535


def _find_uri_span_end(text: str, text_low: str, start: int, hard_limit: int, *, encoded_stops: tuple[str, ...]) -> int:
    stop_match = _URI_STOP_RE.search(text, start, hard_limit)
    end = hard_limit if stop_match is None else stop_match.start()
    if encoded_stops:
        for tok in encoded_stops:
            found = text_low.find(tok, start, end)
            if found != -1 and found < end:
                end = found
    return end


def _redact_scheme_uris(
    text: str,
    scheme_re: re.Pattern[str],
    *,
    slash_tokens: tuple[str, ...],
    at_tokens: tuple[str, ...],
    encoded_stops: tuple[str, ...],
) -> str:
    at_low_all = tuple(a.lower() for a in at_tokens)
    text_low = text.translate(_ASCII_LOWER_TRANS)
    active_at_pairs = [(tok, p) for tok in at_low_all if (p := text_low.find(tok, 0)) != -1]
    if not active_at_pairs:
        return text
    at_low = tuple(tok for tok, _ in active_at_pairs)
    at_cache = [p for _, p in active_at_pairs]
    next_at_pos = min(at_cache)
    matches = list(scheme_re.finditer(text))
    if not matches:
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    idx = 0
    m_count = len(matches)
    slash_low = tuple(s.lower() for s in slash_tokens if s.lower() in text_low)
    is_encoded = bool(encoded_stops)
    encoded_stops = tuple(tok for tok in encoded_stops if tok in text_low)
    colon_toks = tuple(tok for tok in ((":", "%3a", "%253a") if is_encoded else (":",)) if tok in text_low)
    single_at = len(at_low) == 1
    single_at_tok = at_low[0]

    def _find_first(hay: str, toks: tuple[str, ...], start_off: int = 0) -> tuple[int, int]:
        if not toks:
            return -1, 0
        if len(toks) == 1:
            pos = hay.find(toks[0], start_off)
            return (pos, len(toks[0])) if pos != -1 else (-1, 0)
        best_pos = -1
        best_len = 0
        for tok in toks:
            pos = hay.find(tok, start_off)
            if pos != -1 and (best_pos == -1 or pos < best_pos):
                best_pos = pos
                best_len = len(tok)
        return best_pos, best_len

    def _find_last(hay: str, toks: tuple[str, ...], end_off: int) -> int:
        if len(toks) == 1:
            return hay.rfind(toks[0], 0, end_off)
        best_pos = -1
        for tok in toks:
            pos = hay.rfind(tok, 0, end_off)
            if pos > best_pos:
                best_pos = pos
        return best_pos

    while idx < m_count:
        m = matches[idx]
        if m.start() < cursor:
            idx += 1
            continue
        auth_start = m.end()
        if next_at_pos < auth_start:
            if single_at:
                next_at_pos = text_low.find(single_at_tok, auth_start)
            else:
                next_at_pos = -1
                for k, tok in enumerate(at_low):
                    p = at_cache[k]
                    if p != -1 and p < auth_start:
                        p = text_low.find(tok, auth_start)
                        at_cache[k] = p
                    if p != -1 and (next_at_pos == -1 or p < next_at_pos):
                        next_at_pos = p
            if next_at_pos == -1:
                break
        hard_limit = n
        if idx + 1 < m_count:
            nxt = matches[idx + 1]
            nxt_end = nxt.end()
            is_scheme_before_at = False
            if nxt_end < n and text_low[nxt_end] in ("/", "@", "%"):
                nxt_after = text_low[nxt_end : nxt_end + 16]
                pos_check = 0
                while pos_check < len(nxt_after):
                    matched_slash = False
                    for st in slash_low:
                        if nxt_after.startswith(st, pos_check):
                            pos_check += len(st)
                            matched_slash = True
                            break
                    if matched_slash:
                        continue
                    for at in at_low:
                        if nxt_after.startswith(at, pos_check):
                            is_scheme_before_at = True
                            break
                    break
            hard_limit = (n if idx + 2 >= m_count else matches[idx + 2].start()) if is_scheme_before_at else nxt.start()
        if next_at_pos >= hard_limit:
            idx += 1
            continue
        span_end = _find_uri_span_end(text, text_low, auth_start, hard_limit, encoded_stops=encoded_stops)
        if next_at_pos >= span_end:
            idx += 1
            continue
        span_low = text_low[auth_start:span_end]
        at_pos = next_at_pos - auth_start
        slash_pos, slash_len = _find_first(span_low, slash_low)
        redact_end = -1
        if slash_pos == -1 or at_pos < slash_pos:
            limit = len(span_low) if slash_pos == -1 else slash_pos
            last_at = _find_last(span_low, at_low, limit)
            if last_at != -1:
                redact_end = auth_start + last_at
        else:
            before_slash = span_low[:slash_pos]
            colon_search_start = 0
            if before_slash.startswith("["):
                close_br = before_slash.find("]")
                colon_search_start = len(before_slash) if close_br == -1 else close_br + 1
            colon_pos, colon_len = _find_first(before_slash, colon_toks, colon_search_start)
            if colon_pos != -1:
                pw_prefix = before_slash[colon_pos + colon_len :]
                scan = slash_pos
                while scan < len(span_low):
                    adv = 0
                    for st in slash_low:
                        if span_low.startswith(st, scan):
                            adv = len(st)
                            break
                    if adv == 0:
                        break
                    scan += adv
                after_slashes_is_at = any(span_low.startswith(at, scan) for at in at_low)
                if pw_prefix == "" and after_slashes_is_at:
                    redact_end = auth_start + scan
                elif not _is_valid_port_digits(pw_prefix):
                    next_slash, _ = _find_first(span_low, slash_low, at_pos + 1)
                    limit = len(span_low) if next_slash == -1 else next_slash
                    last_at = _find_last(span_low, at_low, limit)
                    if last_at != -1 and slash_len > 0:
                        redact_end = auth_start + last_at
        if redact_end != -1:
            existing = text[auth_start:redact_end]
            parts.append(text[cursor:auth_start])
            parts.append(existing if existing == _REDACTED else _REDACTED)
            cursor = redact_end
        idx += 1
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_bare_enc_userinfo(
    text: str,
    *,
    colon_tok: str,
    at_tok: str,
    stop_toks: frozenset[str],
) -> str:
    text_low = text.translate(_ASCII_LOWER_TRANS)
    if colon_tok not in text_low or at_tok not in text_low:
        return text
    n = len(text)
    clen = len(colon_tok)
    alen = len(at_tok)
    stop_lens = tuple(sorted({len(s) for s in stop_toks}, reverse=True))
    parts: list[str] = []
    cursor = 0
    pos = 0
    while pos < n:
        col = text_low.find(colon_tok, pos)
        if col == -1:
            break
        u_floor = max(cursor, col - 64)
        u_start = col
        while u_start > u_floor:
            ch = text[u_start - 1]
            if ch in _ENC_USERINFO_RAW_DELIMS:
                break
            hit_stop = False
            for sl in stop_lens:
                if u_start - sl >= u_floor and text_low[u_start - sl : u_start] in stop_toks:
                    hit_stop = True
                    break
            if hit_stop:
                break
            u_start -= 1
        user = text_low[u_start:col]
        if not user or user in _NON_CRED_SCHEMES:
            pos = col + clen
            continue
        scan = col + clen
        limit = min(n, scan + 192)
        last_at = -1
        while scan < limit:
            if text_low.startswith(at_tok, scan):
                last_at = scan
                scan += alen
                continue
            ch = text[scan]
            if ch in _ENC_USERINFO_RAW_DELIMS:
                break
            hit_stop = False
            for sl in stop_lens:
                if scan + sl <= n and text_low[scan : scan + sl] in stop_toks:
                    hit_stop = True
                    break
            if hit_stop:
                break
            scan += 1
        if last_at != -1:
            after_at = last_at + alen
            if after_at < n and (
                text[after_at].isalnum() or text[after_at] == "[" or text_low.startswith("%5b", after_at)
            ):
                parts.append(text[cursor:u_start])
                parts.append(_REDACTED)
                cursor = last_at
                pos = after_at
                continue
        pos = max(scan, col + clen)
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _redact_uri_creds(text: str) -> str:
    low = text.translate(_ASCII_LOWER_TRANS)
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    if "://" in low:
        text = _redact_scheme_uris(
            text, _URI_SCHEME_RE, slash_tokens=("/",), at_tokens=("@", "%40", "%2540"), encoded_stops=()
        )
        low = text.translate(_ASCII_LOWER_TRANS)
    if "%3a%2f" in low or "%3a/" in low or ":%2f" in low:
        text = _redact_scheme_uris(
            text,
            _PCT1_SCHEME_RE,
            slash_tokens=("%2f", "/"),
            at_tokens=("%40", "%2540", "@"),
            encoded_stops=("%26", "&", "%3f", "%23"),
        )
        low = text.translate(_ASCII_LOWER_TRANS)
    if "%253a" in low or "%252f" in low:
        text = _redact_scheme_uris(
            text,
            _PCT2_SCHEME_RE,
            slash_tokens=("%252f", "%2f", "/"),
            at_tokens=("%2540", "%40", "@"),
            encoded_stops=("%2526", "%26", "&", "%253f", "%2523", "%3f", "%23"),
        )
        low = text.translate(_ASCII_LOWER_TRANS)
    if "//" in low and "@" in low:
        text = _PROTO_REL_CREDS_RE.sub(
            lambda m: m.group(0) if m.group(1) == _REDACTED else f"//{_REDACTED}@",
            text,
        )
    if "@/" in text:
        text = _BARE_AT_SLASH_RE.sub(f"{_REDACTED}@/", text)
    if ":" in text and "@" in text:
        text = _BARE_USER_PASS_HOST_RE.sub(f"{_REDACTED}@", text)
    if "%3a" in low and "%40" in low:
        text = _redact_bare_enc_userinfo(text, colon_tok="%3a", at_tok="%40", stop_toks=_ENC_PCT1_USERINFO_STOPS)
        low = text.translate(_ASCII_LOWER_TRANS)
    if "%253a" in low and "%2540" in low:
        text = _redact_bare_enc_userinfo(text, colon_tok="%253a", at_tok="%2540", stop_toks=_ENC_PCT2_USERINFO_STOPS)
        low = text.translate(_ASCII_LOWER_TRANS)
    if "=" not in text and "%3d" not in low and "%253d" not in low:
        return text
    parts: list[str] = []
    cursor = 0
    for km in _BARE_Q_NEXT_KEY_RE.finditer(text):
        if km.start() < cursor:
            continue
        val_m = _BARE_Q_NEXT_VAL_RE.match(text, km.end())
        if val_m is None:
            continue
        key_eq = km.group(1)
        full_val = val_m.group(1)
        val = full_val
        if "%" in key_eq:
            low_val = full_val.translate(_ASCII_LOWER_TRANS)
            stop_idx = len(full_val)
            for tok in _PCT2_VALUE_STOPS:
                found = low_val.find(tok)
                if found != -1 and found < stop_idx:
                    stop_idx = found
            for tok in _PCT1_VALUE_STOPS:
                found = low_val.find(tok)
                if found != -1 and found < stop_idx:
                    stop_idx = found
            val = full_val[:stop_idx]
        if (
            _URI_SCHEME_RE.search(val) is not None
            or _PCT1_SCHEME_RE.search(val) is not None
            or _PCT2_SCHEME_RE.search(val) is not None
        ):
            continue
        slash_m = _ENC_SLASH_RE.search(val)
        auth_limit = len(val) if slash_m is None else slash_m.start()
        at_matches = list(_ENC_AT_RE.finditer(val, 0, auth_limit))
        if not at_matches:
            continue
        last_at = at_matches[-1].start()
        prefix = val[:last_at]
        if prefix == _REDACTED:
            continue
        has_colon = ":" in prefix or _ENC_COLON_RE.search(prefix) is not None
        if not has_colon and not prefix.startswith(_REDACTED) and len(at_matches) < 2:
            continue
        parts.append(text[cursor : km.end()])
        parts.append(_REDACTED)
        cursor = km.end() + last_at
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _has_encoded_boundary_before(text_low: str, pos: int) -> bool:
    if pos >= 5 and text_low[pos - 5 : pos] in _PCT2_BOUNDARY_TOKS:
        return True
    if pos >= 3 and text_low[pos - 3 : pos] in _PCT1_BOUNDARY_TOKS:
        return True
    return False


def _has_query_boundary_before(text: str, text_low: str, pos: int, *, has_pct: bool) -> bool:
    if pos == 0:
        return False
    if text[pos - 1] in _QUERY_BOUNDARY_CHARS:
        return True
    if has_pct:
        if pos >= 5 and text_low[pos - 5 : pos] in _PCT2_QUERY_BOUNDARY_TOKS:
            return True
        if pos >= 3 and text_low[pos - 3 : pos] in _PCT1_QUERY_BOUNDARY_TOKS:
            return True
    return False


def _extract_kv_key_before_sep(
    text: str, text_low: str, sep_start: int, *, has_pct: bool, sep_is_eq: bool
) -> tuple[int, str, bool] | None:
    """Walk backward up to 256 chars from a separator to extract a candidate KV key in O(1)."""
    k_end = sep_start
    while k_end > 0 and text[k_end - 1] in " \t":
        k_end -= 1
    if k_end == 0:
        return None
    # Optional closing quote(s) around JSON/quoted key.
    q_end = k_end
    if text[k_end - 1] in ('"', "'"):
        bs_pos = k_end - 1
        bs = 0
        while bs_pos > 0 and text[bs_pos - 1] == "\\":
            bs += 1
            bs_pos -= 1
        if bs in (0, 1, 3):
            k_end = bs_pos
    min_start = max(0, k_end - 256)
    i = k_end
    has_encoded = False
    while i > min_start:
        if has_pct:
            # Check percent-encoded '_'/'-' and boundaries before _KEY_CHAR_SET since hex digits overlap.
            if i >= 5 and text[i - 5] == "%" and (i - 5) >= min_start and text_low[i - 5 : i] in ("%255f", "%252d"):
                has_encoded = True
                i -= 5
                continue
            if i >= 3 and text[i - 3] == "%" and (i - 3) >= min_start and text_low[i - 3 : i] in ("%5f", "%2d"):
                has_encoded = True
                i -= 3
                continue
            if (i >= 5 and text[i - 5] == "%" and text_low[i - 5 : i] in _PCT2_BOUNDARY_TOKS) or (
                i >= 3 and text[i - 3] == "%" and text_low[i - 3 : i] in _PCT1_BOUNDARY_TOKS
            ):
                break
        if text[i - 1] in _KEY_CHAR_SET:
            i -= 1
            continue
        break
    if i == k_end:
        return None
    raw_key = text_low[i:k_end]
    norm = raw_key
    if has_encoded:
        norm = norm.replace("%255f", "_").replace("%5f", "_").replace("%252d", "-").replace("%2d", "-")
    if i == min_start and i > 0 and text[i - 1] in _KEY_CHAR_SET:
        if norm.endswith(_SECRET_KEY_SUFFIXES):
            return i, norm, has_encoded
        return None
    if (
        q_end == sep_start
        and i > 0
        and not (text[i - 1] not in _KEY_CHAR_SET or (has_pct and _has_encoded_boundary_before(text_low, i)))
    ):
        return None
    if norm in _SECRET_KEY_EXACT or norm.endswith(_SECRET_KEY_SUFFIXES):
        return i, norm, has_encoded
    if sep_is_eq and norm in _QUERY_SECRET_KEYS and _has_query_boundary_before(text, text_low, i, has_pct=has_pct):
        return i, norm, has_encoded
    return None


def _redact_kv_pairs(text: str) -> str:
    """Single-pass O(N) KV secret redactor for query, matrix (;), bare %23/%2523, JSON, and =// values."""
    has_pct = "%" in text
    text_low = text.translate(_ASCII_LOWER_TRANS)
    if "=" not in text and ":" not in text and (not has_pct or ("%3d" not in text_low and "%253d" not in text_low)):
        return text
    n = len(text)
    parts: list[str] = []
    cursor = 0
    search_pos = 0
    sep_search = _KV_SEP_RE.search
    while search_pos < n:
        sep_m = sep_search(text, search_pos)
        if sep_m is None:
            break
        sep_start = sep_m.start()
        sep_end = sep_m.end()
        if text[sep_start] == ":" and text[sep_start + 1 : sep_start + 3] == "//":
            if (
                sep_start >= 5
                and text_low[sep_start - 5 : sep_start] == "https"
                and (sep_start == 5 or text[sep_start - 6] not in _KEY_CHAR_SET)
            ) or (
                sep_start >= 4
                and text_low[sep_start - 4 : sep_start] == "http"
                and (sep_start == 4 or text[sep_start - 5] not in _KEY_CHAR_SET)
            ):
                search_pos = sep_end + 2
                continue
        sep_is_eq = text[sep_start] != ":"
        key_info = _extract_kv_key_before_sep(text, text_low, sep_start, has_pct=has_pct, sep_is_eq=sep_is_eq)
        if key_info is None:
            search_pos = sep_end
            continue
        key_start, _norm_key, key_has_enc = key_info
        val_start = sep_end
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        open_q, qch, bs = _match_open_quote(text, val_start)
        if open_q:
            c_end, after_close = _find_close_quote(text, val_start + len(open_q), qch, bs)
            close_tok = text[c_end:after_close]
            parts.append(text[cursor:val_start])
            parts.append(open_q + _REDACTED + close_tok)
            cursor = after_close
            search_pos = after_close
            continue
        stop_encoded = has_pct and (
            (sep_end - sep_start > 1) or key_has_enc or _has_encoded_boundary_before(text_low, key_start)
        )
        i = val_start
        while i < n:
            ch = text[i]
            if ch in " \t\n&\"'<>(),;}\r?#":
                break
            if ch == "]" and not text[val_start : i + 1].lstrip("/").startswith(_REDACTED):
                break
            if stop_encoded and ch == "%":
                if i + 5 <= n and text_low[i : i + 5] in _PCT2_VALUE_STOPS:
                    break
                if i + 3 <= n and text_low[i : i + 3] in _PCT1_VALUE_STOPS:
                    break
            i += 1
        if i == val_start:
            search_pos = sep_end
            continue
        val = text[val_start:i]
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED if val != _REDACTED else val)
        cursor = i
        search_pos = i
    if cursor == 0:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _active_secrets(extra_secrets: tuple[str, ...] = ()) -> tuple[str, ...]:
    raw: list[str] = []
    for name in (*TOKEN_ENV, *SIGNING_SECRET_ENV, *_APKSIGNER_PASS_ENV):
        val = os.environ.get(name)
        if type(val) is str and val:
            raw.append(val)
    for item in extra_secrets:
        if type(item) is str and item:
            raw.append(item)
    expanded: set[str] = set()
    for item in raw:
        expanded.add(item)
        if len(item) <= 4096:
            q1 = urllib.parse.quote(item, safe="")
            if q1 != item:
                expanded.add(q1)
            q2 = urllib.parse.quote_plus(item)
            if q2 != item:
                expanded.add(q2)
    return tuple(sorted(expanded, key=len, reverse=True))


def _redact_active_secrets(text: str, secrets: tuple[str, ...]) -> str:
    for secret in secrets:
        if secret and secret in text:
            text = text.replace(secret, _REDACTED)
    return text


def _normalize_redacted_brackets(text: str) -> str:
    if "[REDACTED][REDACTED]" in text:
        text = _REDACTED_ADJ_RE.sub(_REDACTED, text)
    if "[[REDACTED]" in text or "[REDACTED]]" in text:
        text = _REDACTED_WRAP_BRACKET_RE.sub(_REDACTED, text)
    if "[REDACTED][REDACTED]" in text:
        text = _REDACTED_ADJ_RE.sub(_REDACTED, text)
    return text


def _redact_passes(text: str) -> str:
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _normalize_redacted_brackets(cleaned)
    cleaned = _redact_pem_blocks(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_standalone_auth(cleaned)
    if "--" in cleaned:
        cleaned = _redact_cli_flags(cleaned)
    if "hooks.slack.com" in cleaned.lower():
        cleaned = _SLACK_WEBHOOK_RE.sub(_REDACTED, cleaned)
    cleaned = _redact_uri_creds(cleaned)
    cleaned = _redact_kv_pairs(cleaned)
    cleaned = _redact_jwts(cleaned)
    cleaned = _API_KEY_RE.sub(_REDACTED, cleaned)
    cleaned = _normalize_redacted_brackets(cleaned)
    return cleaned


def _unquote_bounded(text: str, *, max_rounds: int = _MAX_PCT_UNQUOTE_ROUNDS) -> str:
    cur = text
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _sanitize_diag(
    text: str,
    *,
    secrets: tuple[str, ...] = (),
    max_len: int = MAX_DIAGNOSTIC_LEN,
) -> str:
    """Linear-time sanitizer for logs, errors, stdout, and stderr diagnostics."""
    if type(text) is not str:
        text = str(text)
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        text = text.encode("utf-8", errors="replace").decode("utf-8")
    if secrets:
        esc_secrets = tuple(s for s in secrets if "\x1b" in s)
        if esc_secrets:
            text = _redact_active_secrets(text, esc_secrets)
    cleaned = _redact_passes(text)
    if secrets:
        cleaned = _redact_active_secrets(cleaned, secrets)
    if "%25" in cleaned:
        decoded = _unquote_bounded(cleaned)
        if decoded != cleaned:
            decoded_noctrl = _strip_ansi_and_controls(decoded)
            decoded_redacted = _redact_passes(decoded_noctrl)
            if secrets:
                decoded_redacted = _redact_active_secrets(decoded_redacted, secrets)
            if decoded_redacted != decoded_noctrl:
                cleaned = decoded_redacted
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def _validate_int(value: object, name: str, *, min_val: int, max_val: int) -> int:
    if type(value) is not int or value < min_val or value > max_val:
        raise FetchSignError(f"{name} must be an integer between {min_val} and {max_val}")
    return value


def _validate_timeout(timeout: object, *, max_timeout: float = MAX_SUBPROCESS_TIMEOUT_S) -> float:
    if type(timeout) is bool:
        raise FetchSignError("timeout must be a positive finite number, not bool")
    if type(timeout) is int:
        val = float(timeout)
    elif type(timeout) is float:
        val = timeout
    else:
        raise FetchSignError("timeout must be a positive finite number")
    if not math.isfinite(val) or val <= 0.0 or val > max_timeout:
        raise FetchSignError(f"timeout must be finite and in (0, {max_timeout:g}]")
    return val


def _validate_home_path(value: object) -> str:
    if type(value) is not str or not value:
        raise FetchSignError("HOME must be a non-empty absolute path")
    if _has_forbidden_unicode(value):
        raise FetchSignError("HOME contains invalid characters")
    if len(value.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise FetchSignError("HOME exceeds maximum path length")
    if value.startswith("~") or value.startswith("-") or not value.startswith("/"):
        raise FetchSignError("HOME must be an absolute path without leading ~ or -")
    if any(seg == ".." for seg in value.split("/")):
        raise FetchSignError("HOME must not contain parent-directory traversal")
    return value


def _fallback_home() -> str:
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError) as exc:
        raise FetchSignError("HOME is unset and no passwd home directory is available") from exc
    return _validate_home_path(home)


def _validate_raw_path(path: Path | str, name: str, *, allow_dir: bool = False) -> Path:
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise FetchSignError(f"{name} must be a path") from exc
    if type(raw) is not str or not raw:
        raise FetchSignError(f"{name} must be a non-empty path")
    if _has_forbidden_unicode(raw):
        raise FetchSignError(f"{name} contains invalid characters")
    if len(raw.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise FetchSignError(f"{name} exceeds maximum path length")
    if raw.startswith("~") or raw.startswith("-"):
        raise FetchSignError(f"{name} must not start with ~ or -")
    p = Path(raw)
    if any(part == ".." for part in p.parts):
        raise FetchSignError(f"{name} must not contain parent-directory traversal")
    if not allow_dir and (raw.endswith("/") or p.name in ("", ".", "..") or p.name.startswith("-")):
        raise FetchSignError(f"{name} must name a valid file without leading -")
    return p


def _validate_sha(sha: object) -> str:
    if type(sha) is not str or _has_forbidden_unicode(sha) or not _SHA_RE.match(sha):
        raise FetchSignError(f"{sha!r} is not a full 40-character commit")
    return sha


def _validate_sha256_hex(digest: object, name: str = "SHA-256 digest") -> str:
    if type(digest) is not str or not _SHA256_RE.match(digest):
        raise FetchSignError(f"invalid {name}")
    return digest


def _validate_hex_digest(digest: object, algorithm: str = "sha256") -> str:
    if type(algorithm) is not str or algorithm not in _ALLOWED_HASH_ALGS:
        raise FetchSignError(f"unsupported hash algorithm: {algorithm!r}")
    expected_len = hashlib.new(algorithm).digest_size * 2
    if type(digest) is not str or len(digest) != expected_len or not all(c in "0123456789abcdef" for c in digest):
        raise FetchSignError(f"invalid {algorithm} hex digest")
    return digest


def _validate_repo(repo: object) -> str:
    if type(repo) is not str or _has_forbidden_unicode(repo):
        raise FetchSignError("invalid GitHub repository name")
    owner, sep, name = repo.partition("/")
    if not sep or "/" in name:
        raise FetchSignError("GitHub repository must be in owner/repo format")
    if not _OWNER_RE.match(owner) or ".." in owner:
        raise FetchSignError("invalid GitHub repository owner")
    if not _REPO_NAME_RE.match(name) or name in (".", "..") or ".." in name or name.startswith("-"):
        raise FetchSignError("invalid GitHub repository name")
    return repo


def _validate_simple_name(value: object, pattern: re.Pattern[str], label: str) -> str:
    if type(value) is not str or _has_forbidden_unicode(value) or not pattern.match(value) or ".." in value:
        raise FetchSignError(f"invalid {label}")
    return value


def _validate_hostname(host: str) -> str:
    if not host or len(host) > 253 or "%" in host or _has_forbidden_unicode(host):
        raise FetchSignError("invalid URL hostname")
    try:
        ipaddress.ip_address(host)
        return host.lower()
    except ValueError:
        pass
    stripped = host[:-1] if host.endswith(".") else host
    if not stripped or ".." in stripped:
        raise FetchSignError("invalid URL hostname")
    for label in stripped.split("."):
        if not _HOST_LABEL_RE.match(label):
            raise FetchSignError("invalid URL hostname")
    return stripped.lower()


def validate_https_url(
    url: object,
    *,
    allowed_hosts: frozenset[str] | set[str] | None = None,
    max_len: int = MAX_URL_LEN,
) -> str:
    """Validate strict HTTPS URLs without userinfo, control chars, fragments, or bad ports."""
    if type(url) is not str or not url:
        raise FetchSignError("URL must be a non-empty string")
    if len(url) > max_len:
        raise FetchSignError(f"URL exceeds maximum length of {max_len}")
    if _has_forbidden_unicode(url) or any(ch.isspace() for ch in url) or "\\" in url:
        raise FetchSignError("URL contains forbidden characters")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != "https":
        raise FetchSignError("URL scheme must be https")
    if not parts.netloc or parts.netloc.startswith("@") or "@" in parts.netloc:
        raise FetchSignError("URL must not contain userinfo")
    if parts.username is not None or parts.password is not None:
        raise FetchSignError("URL must not contain userinfo")
    if parts.fragment:
        raise FetchSignError("URL must not contain a fragment")
    if parts.hostname is None:
        raise FetchSignError("URL must include a hostname")
    norm_host = _validate_hostname(parts.hostname)
    # Reject empty trailing colon port (e.g. https://example.com:/path).
    host_port = parts.netloc
    if host_port.startswith("["):
        close_idx = host_port.find("]")
        if close_idx == -1:
            raise FetchSignError("URL has malformed IPv6 host")
        rest = host_port[close_idx + 1 :]
        if rest and (not rest.startswith(":") or not _DIGITS_RE.match(rest[1:])):
            raise FetchSignError("URL has invalid port")
    elif ":" in host_port:
        _h, _sep, p_str = host_port.partition(":")
        if not _DIGITS_RE.match(p_str):
            raise FetchSignError("URL has invalid port")
    try:
        port = parts.port
    except ValueError as exc:
        raise FetchSignError("URL has invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise FetchSignError("URL port out of range")
    if allowed_hosts is not None:
        allowed_norm = {h.lower().rstrip(".") for h in allowed_hosts}
        if norm_host not in allowed_norm:
            raise FetchSignError("URL host is not in allowlist")
    return url


def _url_origin(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS redirect target validation, redirect limit, and cross-origin header stripping."""

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str] | set[str] | None = None,
        max_redirects: int = MAX_HTTP_REDIRECTS,
    ) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts
        self._max_redirects = _validate_int(max_redirects, "max_redirects", min_val=0, max_val=10)
        self._redirects_followed = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if self._redirects_followed >= self._max_redirects:
            raise FetchSignError(f"too many HTTP redirects (max {self._max_redirects})")
        method = req.get_method().upper()
        if method not in ("GET", "HEAD"):
            raise FetchSignError(f"refusing redirect for HTTP method {method}")
        joined = urllib.parse.urljoin(req.full_url, newurl)
        validated = validate_https_url(joined, allowed_hosts=self._allowed_hosts)
        self._redirects_followed += 1
        same_origin = _url_origin(req.full_url) == _url_origin(validated)
        new_headers: dict[str, str] = {}
        for k, v in req.header_items():
            if not same_origin and k.lower() in _CROSS_ORIGIN_STRIP_HEADERS:
                continue
            new_headers[k] = v
        new_req = urllib.request.Request(validated, headers=new_headers, method=method)
        if same_origin:
            for k, v in req.unredirected_hdrs.items():
                new_req.add_unredirected_header(k, v)
        return new_req


def _validate_http_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, Mapping):
        raise FetchSignError("headers must be a mapping")
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        if type(k) is not str or not _HEADER_NAME_RE.match(k):
            raise FetchSignError("invalid HTTP header name")
        if type(v) is not str or len(v) > MAX_HEADER_LEN or _has_forbidden_unicode(v):
            raise FetchSignError("invalid HTTP header value")
        cleaned[k] = v
    return cleaned


def _parse_content_length(headers: HTTPMessage | Mapping[str, str] | None) -> int | None:
    if headers is None:
        return None
    if isinstance(headers, HTTPMessage):
        values = headers.get_all("Content-Length")
    else:
        values = [v for k, v in headers.items() if k.lower() == "content-length"]
    if not values:
        return None
    parsed: int | None = None
    for raw in values:
        if type(raw) is not str:
            raise FetchSignError("invalid Content-Length header")
        stripped = raw.strip()
        if not stripped or not _DIGITS_RE.match(stripped):
            raise FetchSignError("invalid Content-Length header")
        val = int(stripped)
        if parsed is not None and val != parsed:
            raise FetchSignError("conflicting Content-Length headers")
        parsed = val
    return parsed


def _build_tls_context(ssl_context: ssl.SSLContext | None) -> ssl.SSLContext:
    if ssl_context is None:
        return ssl.create_default_context()
    if not isinstance(ssl_context, ssl.SSLContext):
        raise FetchSignError("ssl_context must be an ssl.SSLContext")
    if ssl_context.verify_mode != ssl.CERT_REQUIRED or not ssl_context.check_hostname:
        raise FetchSignError("TLS certificate verification and hostname checking must remain enabled")
    return ssl_context


def fetch_https_bytes(
    url: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
    max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    headers: Mapping[str, str] | None = None,
    allowed_hosts: frozenset[str] | set[str] | None = None,
    max_redirects: int = MAX_HTTP_REDIRECTS,
    ssl_context: ssl.SSLContext | None = None,
) -> bytes:
    """Fetch HTTPS bytes with strict URL validation, TLS verification, safe redirects, and size caps."""
    validated_url = validate_https_url(url, allowed_hosts=allowed_hosts)
    timeout_s = _validate_timeout(timeout, max_timeout=MAX_HTTP_TIMEOUT_S)
    byte_cap = _validate_int(max_bytes, "max_bytes", min_val=1, max_val=MAX_HTTP_RESPONSE_BYTES)
    req_headers = _validate_http_headers(headers)
    ctx = _build_tls_context(ssl_context)
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(allowed_hosts=allowed_hosts, max_redirects=max_redirects),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(validated_url, headers=req_headers, method="GET")
    secrets = _active_secrets()
    try:
        resp = opener.open(req, timeout=timeout_s)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except OSError:
            pass
        raise FetchSignError(f"HTTPS request failed with HTTP {exc.code}") from None
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, http.client.HTTPException, OSError) as exc:
        detail = _sanitize_diag(str(exc), secrets=secrets, max_len=MAX_DIAGNOSTIC_LEN)
        raise FetchSignError(f"HTTPS request failed: {detail}") from None
    try:
        content_len = _parse_content_length(getattr(resp, "headers", None))
        if content_len is not None and content_len > byte_cap:
            raise FetchSignError(f"response Content-Length {content_len} exceeds limit {byte_cap}")
        buf = bytearray()
        while True:
            remaining = byte_cap - len(buf)
            to_read = min(_READ_CHUNK_BYTES, remaining + 1)
            chunk = resp.read(to_read)
            if not chunk:
                break
            if not isinstance(chunk, (bytes, bytearray)):
                raise FetchSignError("response stream returned non-bytes data")
            if len(buf) + len(chunk) > byte_cap:
                raise FetchSignError(f"response body exceeds limit {byte_cap} bytes")
            buf.extend(chunk)
        if content_len is not None and len(buf) != content_len:
            raise FetchSignError(f"response body truncated: got {len(buf)} bytes, expected {content_len}")
        return bytes(buf)
    finally:
        close_fn = getattr(resp, "close", None)
        if callable(close_fn):
            close_fn()


def _validate_github_env_urls(env: Mapping[str, str]) -> None:
    gh_host = env.get("GH_HOST")
    if gh_host:
        if _has_forbidden_unicode(gh_host) or "/" in gh_host or "@" in gh_host:
            raise FetchSignError("invalid GH_HOST")
        validate_https_url(f"https://{gh_host}")
    for key in ("GITHUB_SERVER_URL", "GITHUB_API_URL"):
        val = env.get(key)
        if val:
            validate_https_url(val)


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _open_regular_readonly(path: Path, name: str, *, max_bytes: int | None = None) -> tuple[int, os.stat_result]:
    checked = _validate_raw_path(path, name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(checked, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FetchSignError(f"{name} must not be a symlink") from None
        raise FetchSignError(f"{name} cannot be opened: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FetchSignError(f"{name} must be a regular file")
        if st.st_nlink != 1:
            raise FetchSignError(f"{name} must not be hard-linked")
        if max_bytes is not None and st.st_size > max_bytes:
            raise FetchSignError(f"{name} exceeds maximum size of {max_bytes} bytes")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _open_regular_in_dir(
    dir_path: Path,
    filename: str,
    *,
    max_bytes: int,
    label: str,
) -> tuple[int, os.stat_result]:
    _validate_simple_name(filename, _FILENAME_RE, label)
    try:
        root_real = dir_path.resolve(strict=True)
    except OSError as exc:
        raise FetchSignError(
            f"cannot resolve directory for {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}"
        ) from None
    candidate = root_real / filename
    try:
        l_st = os.lstat(candidate)
    except FileNotFoundError:
        raise FetchSignError(f"missing {label}") from None
    except OSError as exc:
        raise FetchSignError(f"cannot inspect {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
    if stat.S_ISLNK(l_st.st_mode):
        raise FetchSignError(f"{label} must not be a symlink")
    if candidate.resolve(strict=True).parent != root_real:
        raise FetchSignError(f"{label} escapes download directory")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(root_real, dir_flags)
    except OSError as exc:
        raise FetchSignError(
            f"cannot open directory for {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}"
        ) from None
    try:
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(filename, file_flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FetchSignError(f"{label} must not be a symlink") from None
            raise FetchSignError(f"cannot open {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FetchSignError(f"{label} must be a regular file")
            if st.st_nlink != 1:
                raise FetchSignError(f"{label} must not be hard-linked")
            if st.st_size > max_bytes:
                raise FetchSignError(f"{label} exceeds maximum size of {max_bytes} bytes")
            return fd, st
        except Exception:
            os.close(fd)
            raise
    finally:
        os.close(dir_fd)


def _read_fd_bounded(fd: int, *, max_bytes: int, label: str) -> bytes:
    buf = bytearray()
    while True:
        remaining = max_bytes - len(buf)
        chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining + 1))
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise FetchSignError(f"{label} exceeds maximum size of {max_bytes} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    fd, _st = _open_regular_readonly(path, label, max_bytes=max_bytes)
    try:
        return _read_fd_bounded(fd, max_bytes=max_bytes, label=label)
    finally:
        os.close(fd)


def _read_regular_text(path: Path, *, max_bytes: int, label: str) -> str:
    raw = _read_regular_bytes(path, max_bytes=max_bytes, label=label)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise FetchSignError(f"{label} is not valid UTF-8") from exc


def _stream_file_digest(
    path: Path,
    *,
    algorithm: str = "sha256",
    max_bytes: int = MAX_APK_BYTES,
    label: str = "file",
    base_dir: Path | None = None,
) -> tuple[str, int]:
    if type(algorithm) is not str or algorithm not in _ALLOWED_HASH_ALGS:
        raise FetchSignError(f"unsupported hash algorithm: {algorithm!r}")
    if base_dir is not None:
        fd, _st = _open_regular_in_dir(base_dir, path.name, max_bytes=max_bytes, label=label)
    else:
        fd, _st = _open_regular_readonly(path, label, max_bytes=max_bytes)
    hasher = hashlib.new(algorithm)
    total = 0
    try:
        while True:
            remaining = max_bytes - total
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FetchSignError(f"{label} exceeds maximum size of {max_bytes} bytes")
            hasher.update(chunk)
    finally:
        os.close(fd)
    return hasher.hexdigest(), total


def verify_file_digest(
    path: Path,
    expected_digest: str,
    *,
    algorithm: str = "sha256",
    max_bytes: int = MAX_APK_BYTES,
    label: str = "file",
    base_dir: Path | None = None,
) -> tuple[str, int]:
    """Stream-hash a regular non-symlink file and compare in constant time; fail closed on any error."""
    expected = _validate_hex_digest(expected_digest, algorithm=algorithm)
    actual, size = _stream_file_digest(path, algorithm=algorithm, max_bytes=max_bytes, label=label, base_dir=base_dir)
    if size <= 0:
        raise FetchSignError(f"{label} is empty")
    if not hmac.compare_digest(actual, expected):
        alg_label = "SHA-256" if algorithm == "sha256" else algorithm.upper()
        raise FetchSignError(f"{alg_label} mismatch for {label}: got {actual}, the run says {expected}")
    return actual, size


def _parse_sha256_manifest(text: str, *, expected_filename: str = UNSIGNED) -> str:
    if type(text) is not str or _has_forbidden_unicode(text.replace("\r", "").replace("\n", "")):
        raise FetchSignError("SHA-256 manifest contains invalid characters")
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise FetchSignError("SHA-256 manifest must contain exactly one non-empty line")
    match = _SHA256_LINE_RE.match(lines[0].strip())
    if match is None:
        raise FetchSignError("malformed SHA-256 manifest entry")
    digest = match.group(1)
    listed_name = match.group(2)
    if listed_name is not None:
        cleaned_name = listed_name.strip()
        if cleaned_name.startswith("./"):
            cleaned_name = cleaned_name[2:]
        if cleaned_name != expected_filename:
            raise FetchSignError(f"SHA-256 manifest names {cleaned_name!r}, expected {expected_filename!r}")
    return _validate_sha256_hex(digest)


def _check_output_target(dest: Path, label: str) -> None:
    try:
        st = os.lstat(dest)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise FetchSignError(f"cannot inspect {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
    if stat.S_ISLNK(st.st_mode):
        raise FetchSignError(f"{label} must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise FetchSignError(f"{label} must be a regular file")
    if st.st_nlink != 1:
        raise FetchSignError(f"{label} must not be hard-linked")


def _is_symlink_path(path: Path) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(path).st_mode)
    except OSError:
        return False


def _ensure_private_dir(path: Path, label: str) -> None:
    checked = _validate_raw_path(path, label, allow_dir=True)
    if checked.exists() or checked.is_symlink():
        st = os.lstat(checked)
        if stat.S_ISLNK(st.st_mode):
            raise FetchSignError(f"{label} must not be a symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise FetchSignError(f"{label} must be a directory")
    else:
        checked.mkdir(parents=True, mode=0o700, exist_ok=True)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(checked, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_path(checked)):
            raise FetchSignError(f"{label} must not be a symlink") from None
        raise FetchSignError(f"cannot open {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
    try:
        os.fchmod(dir_fd, 0o700)
    except OSError as exc:
        raise FetchSignError(
            f"cannot set private permissions on {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}"
        ) from None
    finally:
        os.close(dir_fd)


def _fsync_parent_dir(parent: Path, label: str) -> None:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(parent, dir_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink_path(parent)):
            raise FetchSignError(f"{label} must not be a symlink") from None
        raise FetchSignError(f"cannot open {label}: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
    try:
        _fsync_dir_fd(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_copy_verified(
    src_dir: Path,
    src_name: str,
    dest: Path,
    *,
    expected_sha256: str,
    max_bytes: int = MAX_APK_BYTES,
    mode: int = 0o600,
    label: str = "artifact",
) -> str:
    """Copy src_dir/src_name to dest via mkstemp + hash check + fsync + os.replace with 0600 perms."""
    expected = _validate_sha256_hex(expected_sha256)
    _check_output_target(dest, label)
    parent = dest.parent
    _ensure_private_dir(parent, f"{label} directory")
    src_fd, _src_st = _open_regular_in_dir(src_dir, src_name, max_bytes=max_bytes, label=label)
    tmp_name = ""
    tmp_fd = -1
    try:
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(parent))
        os.fchmod(tmp_fd, mode)
        hasher = hashlib.sha256()
        total = 0
        while True:
            remaining = max_bytes - total
            chunk = os.read(src_fd, min(_READ_CHUNK_BYTES, remaining + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FetchSignError(f"{label} exceeds maximum size of {max_bytes} bytes")
            hasher.update(chunk)
            mv = memoryview(chunk)
            written = 0
            while written < len(mv):
                count = os.write(tmp_fd, mv[written:])
                if count <= 0:
                    raise OSError(errno.EIO, "short write")
                written += count
        actual = hasher.hexdigest()
        if total <= 0:
            raise FetchSignError(f"{label} is empty")
        if not hmac.compare_digest(actual, expected):
            raise FetchSignError(f"SHA-256 mismatch for {label}: got {actual}, expected {expected}")
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        _check_output_target(dest, label)
        os.replace(tmp_name, dest)
        tmp_name = ""
        _fsync_parent_dir(parent, f"{label} directory")
        return actual
    finally:
        os.close(src_fd)
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _atomic_install_file(src: Path, dest: Path, *, mode: int = 0o600, label: str = "signed APK") -> None:
    """Atomically install an already-verified file on the same filesystem with private permissions."""
    _check_output_target(dest, label)
    fd, _st = _open_regular_readonly(src, label, max_bytes=MAX_APK_BYTES)
    try:
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    _check_output_target(dest, label)
    os.replace(src, dest)
    _fsync_parent_dir(dest.parent, f"{label} directory")


def _scan_json_string(raw: str, start: int) -> int:
    n = len(raw)
    i = start + 1
    while i < n:
        ch = raw[i]
        if ch == '"':
            return i + 1
        if ord(ch) < 0x20:
            raise FetchSignError("JSON string contains unescaped control character")
        if ch == "\\":
            if i + 1 >= n:
                raise FetchSignError("unterminated JSON escape sequence")
            esc = raw[i + 1]
            if esc == "u":
                if i + 6 > n:
                    raise FetchSignError("truncated JSON unicode escape")
                try:
                    unit = int(raw[i + 2 : i + 6], 16)
                except ValueError:
                    raise FetchSignError("invalid JSON unicode escape") from None
                if 0xD800 <= unit <= 0xDBFF:
                    if i + 12 > n or raw[i + 6 : i + 8] != "\\u":
                        raise FetchSignError("JSON string contains lone high surrogate")
                    try:
                        low = int(raw[i + 8 : i + 12], 16)
                    except ValueError:
                        raise FetchSignError("invalid JSON surrogate escape") from None
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise FetchSignError("JSON string contains lone high surrogate")
                    i += 12
                    continue
                if 0xDC00 <= unit <= 0xDFFF:
                    raise FetchSignError("JSON string contains lone low surrogate")
                i += 6
                continue
            if esc not in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                raise FetchSignError("invalid JSON escape character")
            i += 2
            continue
        i += 1
    raise FetchSignError("unterminated JSON string")


def _scan_json_number(raw: str, start: int) -> int:
    n = len(raw)
    i = start
    if raw[i] == "-":
        i += 1
        if i >= n:
            raise FetchSignError("invalid JSON number")
    int_digits = 0
    while i < n and "0" <= raw[i] <= "9":
        int_digits += 1
        if int_digits > MAX_JSON_INT_DIGITS:
            raise FetchSignError("JSON integer digit count exceeds limit")
        i += 1
    if int_digits == 0:
        raise FetchSignError("invalid JSON number")
    if i < n and raw[i] == ".":
        i += 1
        frac_digits = 0
        while i < n and "0" <= raw[i] <= "9":
            frac_digits += 1
            if frac_digits > MAX_JSON_INT_DIGITS:
                raise FetchSignError("JSON fractional digit count exceeds limit")
            i += 1
        if frac_digits == 0:
            raise FetchSignError("invalid JSON number fraction")
    if i < n and raw[i] in ("e", "E"):
        i += 1
        if i < n and raw[i] in ("+", "-"):
            i += 1
        exp_digits = 0
        while i < n and "0" <= raw[i] <= "9":
            exp_digits += 1
            if exp_digits > MAX_JSON_EXP_DIGITS:
                raise FetchSignError("JSON exponent digit count exceeds limit")
            i += 1
        if exp_digits == 0:
            raise FetchSignError("invalid JSON number exponent")
    return i


def _precheck_json(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> None:
    """Iterative O(N) pre-parse validator for bytes, depth, nodes, numbers, and lone surrogates."""
    if type(raw) is not str:
        raise FetchSignError("JSON payload must be text")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise FetchSignError("JSON payload contains invalid Unicode") from exc
    if len(encoded) > max_bytes:
        raise FetchSignError(f"JSON payload exceeds {max_bytes} bytes")
    n = len(raw)
    i = 0
    nodes = 0
    stack: list[str] = []
    while i < n:
        ch = raw[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch in ("{", "["):
            nodes += 1
            if nodes > max_nodes:
                raise FetchSignError(f"JSON node count exceeds {max_nodes}")
            stack.append("}" if ch == "{" else "]")
            if len(stack) > max_depth:
                raise FetchSignError(f"JSON nesting depth exceeds {max_depth}")
            i += 1
        elif ch in ("}", "]"):
            if not stack or stack.pop() != ch:
                raise FetchSignError("mismatched JSON closing bracket")
            i += 1
        elif ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise FetchSignError(f"JSON node count exceeds {max_nodes}")
            i = _scan_json_string(raw, i)
        elif ch in ":,":
            i += 1
        elif ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise FetchSignError(f"JSON node count exceeds {max_nodes}")
            i = _scan_json_number(raw, i)
        elif raw.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise FetchSignError(f"JSON node count exceeds {max_nodes}")
            i += 4
        elif raw.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise FetchSignError(f"JSON node count exceeds {max_nodes}")
            i += 5
        elif raw.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise FetchSignError(f"JSON node count exceeds {max_nodes}")
            i += 4
        else:
            raise FetchSignError("invalid JSON token")
    if stack:
        raise FetchSignError("unterminated JSON container")


def _reject_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise FetchSignError(f"dup_key: duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> object:
    raise FetchSignError(f"invalid JSON constant: {token!r}")


def parse_json_strict(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
    max_nodes: int = MAX_JSON_NODES,
) -> object:
    """Strictly validate and parse JSON with iterative depth/node/size gates and dup_key rejection."""
    _precheck_json(raw, max_bytes=max_bytes, max_depth=max_depth, max_nodes=max_nodes)
    try:
        return json.loads(raw, object_pairs_hook=_reject_dup_keys, parse_constant=_reject_json_constant)
    except FetchSignError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise FetchSignError(f"invalid JSON payload: {exc}") from None


def scrubbed_env(extra: dict[str, str] | None = None, *, drop_token: bool = False) -> dict[str, str]:
    """Build a sanitized environment without signing secrets (and GitHub tokens if requested)."""
    if type(drop_token) is not bool:
        raise FetchSignError("drop_token must be bool")
    strip_default = set(SIGNING_SECRET_ENV) | set(_APKSIGNER_PASS_ENV)
    if drop_token:
        strip_default |= set(TOKEN_ENV)
    env = {k: v for k, v in os.environ.items() if k not in strip_default}
    if extra is not None:
        if type(extra) is not dict:
            raise FetchSignError("extra environment must be a dict")
        forbidden_extra = set(SIGNING_SECRET_ENV) | (set(TOKEN_ENV) if drop_token else set())
        for key, value in extra.items():
            if type(key) is not str or not key or "=" in key or _has_forbidden_unicode(key):
                raise FetchSignError("invalid environment variable name")
            if key in forbidden_extra:
                raise FetchSignError("refusing to re-inject scrubbed secret environment variable")
            if type(value) is not str or _has_forbidden_unicode(value):
                raise FetchSignError("invalid environment variable value")
            env[key] = value
    if "HOME" not in env:
        env["HOME"] = _fallback_home()
    else:
        env["HOME"] = _validate_home_path(env["HOME"])
    _validate_github_env_urls(env)
    return env


def _reap_process(proc: subprocess.Popen[bytes], *, force_kill: bool, deadline: float) -> bool:
    if not force_kill and proc.poll() is None:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
            return False
        except subprocess.TimeoutExpired:
            force_kill = True
            timed_out = True
    else:
        timed_out = False
    if force_kill:
        safe_pid = type(proc.pid) is int and proc.pid > 1
        if safe_pid:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            proc.wait(timeout=_REAP_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            if safe_pid:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=_REAP_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                pass
        return timed_out
    proc.wait()
    return False


def _run_process(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = DEFAULT_SIGN_TIMEOUT_S,
    max_bytes: int = MAX_SUBPROCESS_BYTES,
) -> subprocess.CompletedProcess[str]:
    if type(argv) is not list or not argv:
        raise FetchSignError("argv must be a non-empty list of strings")
    for item in argv:
        if type(item) is not str or "\x00" in item:
            raise FetchSignError("argv entries must be strings without NUL bytes")
        try:
            item.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise FetchSignError("argv entry contains invalid Unicode") from exc
    timeout_s = _validate_timeout(timeout)
    byte_cap = _validate_int(max_bytes, "max_bytes", min_val=1, max_val=MAX_SUBPROCESS_BYTES)
    proc_env = scrubbed_env() if env is None else env
    if "HOME" in proc_env:
        _validate_home_path(proc_env["HOME"])
    deadline = time.monotonic() + timeout_s
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=proc_env,
        start_new_session=True,
        close_fds=True,
    )
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    total_bytes = 0
    timed_out = False
    overflow = False
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is None or proc.stderr is None:
            raise RuntimeError("subprocess pipes were not created")
        stdout_fd = proc.stdout.fileno()
        stderr_fd = proc.stderr.fileno()
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)
        sel.register(proc.stdout, selectors.EVENT_READ, data=(stdout_fd, stdout_buf))
        sel.register(proc.stderr, selectors.EVENT_READ, data=(stderr_fd, stderr_buf))
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            for sel_key, _mask in events:
                fd, target = sel_key.data
                while True:
                    try:
                        chunk = os.read(fd, _READ_CHUNK_BYTES)
                    except BlockingIOError:
                        break
                    except InterruptedError:
                        continue
                    except OSError:
                        chunk = b""
                    if not chunk:
                        sel.unregister(sel_key.fileobj)
                        break
                    room = byte_cap - total_bytes
                    if len(chunk) > room:
                        if room > 0:
                            target.extend(chunk[:room])
                            total_bytes += room
                        overflow = True
                        break
                    target.extend(chunk)
                    total_bytes += len(chunk)
                if overflow:
                    break
            if overflow:
                break
    except BaseException:
        try:
            _reap_process(proc, force_kill=True, deadline=deadline)
        finally:
            sel.close()
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
        raise
    else:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        reap_timed_out = _reap_process(proc, force_kill=timed_out or overflow, deadline=deadline)

    if timed_out or reap_timed_out:
        raise TimeoutError(f"subprocess timed out after {timeout_s:g}s")
    if overflow:
        raise FetchSignError(f"subprocess output exceeded {byte_cap} bytes")
    return subprocess.CompletedProcess(
        argv,
        proc.returncode,
        stdout_buf.decode("utf-8", errors="replace"),
        stderr_buf.decode("utf-8", errors="replace"),
    )


def _run_checked(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = DEFAULT_SIGN_TIMEOUT_S,
    secrets: tuple[str, ...] = (),
) -> str:
    active = _active_secrets(extra_secrets=secrets)
    safe_cmd = _sanitize_diag(" ".join(argv[:3]), secrets=active, max_len=200)
    try:
        r = _run_process(argv, env=env, timeout=timeout)
    except (TimeoutError, FetchSignError, RuntimeError, OSError) as exc:
        sys.exit(f"{safe_cmd} failed: {_sanitize_diag(str(exc), secrets=active, max_len=MAX_DIAGNOSTIC_LEN)}")
    if r.returncode != 0:
        detail = _sanitize_diag((r.stderr or r.stdout).strip(), secrets=active, max_len=MAX_DIAGNOSTIC_LEN)
        sys.exit(f"{safe_cmd} failed: {detail}")
    return r.stdout


def gh(*args: str) -> str:
    if not args:
        sys.exit("gh requires at least one argument")
    for arg in args:
        if type(arg) is not str or _has_forbidden_unicode(arg):
            sys.exit("gh argument contains invalid characters")
    active = _active_secrets()
    safe_cmd = _sanitize_diag(f"gh {' '.join(args)}", secrets=active, max_len=200)
    try:
        env = scrubbed_env(drop_token=False)
        r = _run_process(["gh", *args], env=env, timeout=DEFAULT_GH_TIMEOUT_S)
    except (TimeoutError, FetchSignError, RuntimeError, OSError) as exc:
        sys.exit(f"{safe_cmd} failed: {_sanitize_diag(str(exc), secrets=active, max_len=MAX_DIAGNOSTIC_LEN)}")
    if r.returncode != 0:
        detail = _sanitize_diag((r.stderr or r.stdout).strip(), secrets=active, max_len=MAX_DIAGNOSTIC_LEN)
        sys.exit(f"{safe_cmd} failed: {detail}")
    return r.stdout


def apksigner() -> Path:
    sdk_raw = os.environ.get("ANDROID_HOME")
    if sdk_raw:
        try:
            sdk = _validate_raw_path(sdk_raw, "ANDROID_HOME", allow_dir=True)
        except FetchSignError as exc:
            sys.exit(_sanitize_diag(str(exc), secrets=_active_secrets()))
        if not sdk.is_absolute():
            sys.exit("ANDROID_HOME must be an absolute path")
    else:
        try:
            home_str = _validate_home_path(os.environ.get("HOME") or _fallback_home())
        except FetchSignError as exc:
            sys.exit(_sanitize_diag(str(exc), secrets=_active_secrets()))
        sdk = Path(home_str) / "Library" / "Android" / "sdk"
    build_tools = sdk / "build-tools"
    if not build_tools.is_dir():
        sys.exit(f"no apksigner under {_sanitize_diag(str(sdk), secrets=_active_secrets(), max_len=200)}/build-tools")
    candidates: list[tuple[list[int], Path]] = []
    for candidate in build_tools.glob("*/apksigner"):
        parts = [int(x) for x in candidate.parent.name.split(".") if x.isascii() and x.isdigit() and len(x) <= 9]
        candidates.append((parts, candidate))
    if not candidates:
        sys.exit(f"no apksigner under {_sanitize_diag(str(sdk), secrets=_active_secrets(), max_len=200)}/build-tools")
    candidates.sort(key=lambda item: item[0])
    chosen = candidates[-1][1]
    try:
        checked = _validate_raw_path(chosen, "apksigner")
        st = os.stat(checked)
    except (FetchSignError, OSError):
        sys.exit("apksigner executable is invalid or inaccessible")
    if not stat.S_ISREG(st.st_mode) or not os.access(checked, os.X_OK):
        sys.exit("apksigner is not an executable regular file")
    return checked


def run_for(sha: str) -> int:
    """Newest successful agent-release.yml run of the exact commit; gh only matches a full SHA."""
    try:
        valid_sha = _validate_sha(sha)
        valid_repo = _validate_repo(GITHUB_REPO)
        valid_workflow = _validate_simple_name(WORKFLOW, _WORKFLOW_RE, "workflow name")
    except FetchSignError as exc:
        sys.exit(_sanitize_diag(str(exc), secrets=_active_secrets()))
    raw = gh(
        "run",
        "list",
        "-R",
        valid_repo,
        "--workflow",
        valid_workflow,
        "--commit",
        valid_sha,
        "--status",
        "success",
        "--limit",
        "5",
        "--json",
        "databaseId",
    )
    try:
        runs = parse_json_strict(raw)
    except FetchSignError as exc:
        sys.exit(f"invalid run list JSON: {_sanitize_diag(str(exc), secrets=_active_secrets())}")
    if type(runs) is not list or not runs:
        sys.exit(f"no successful {valid_workflow} run for {valid_sha[:8]}: is the run finished and green?")
    first = runs[0]
    if type(first) is not dict or "databaseId" not in first:
        sys.exit(f"malformed run entry for {valid_sha[:8]}")
    db_id = first["databaseId"]
    if type(db_id) is not int or not (1 <= db_id <= MAX_GITHUB_RUN_ID):
        sys.exit(f"invalid run databaseId for {valid_sha[:8]}")
    return db_id


def _verify_signer_output(certs_text: str, *, expected_sha256: str = SIGNER_SHA256) -> None:
    expected = _validate_sha256_hex(expected_sha256, "SIGNER_SHA256")
    if type(certs_text) is not str:
        raise FetchSignError("apksigner verify output must be text")
    cert_lines = [line for line in certs_text.splitlines() if "certificate SHA-256 digest:" in line]
    if not cert_lines:
        raise FetchSignError("signed APK output contained no signer certificate digest")
    digests: set[str] = set()
    for line in cert_lines:
        match = _CERT_LINE_RE.search(line)
        if match is None:
            raise FetchSignError("signed APK certificate digest line is malformed")
        digests.add(match.group(1))
    if len(digests) != 1:
        raise FetchSignError("signed APK carries unexpected signer certificate set")
    actual = next(iter(digests))
    if not hmac.compare_digest(actual, expected):
        raise FetchSignError("signed APK has the wrong signer")


def _signing_passwords() -> tuple[str, str, str]:
    ks_pass = os.environ.get("STAYTURGID_AGENT_KEYSTORE_PASSWORD") or _DEFAULT_LOCAL_KS_PASS
    key_pass = os.environ.get("STAYTURGID_AGENT_KEY_PASSWORD") or _DEFAULT_LOCAL_KS_PASS
    alias = os.environ.get("AGENT_KEY_ALIAS") or DEFAULT_KEY_ALIAS
    if type(ks_pass) is not str or len(ks_pass) > MAX_SECRET_LEN or _has_forbidden_unicode(ks_pass):
        raise FetchSignError("invalid keystore password value")
    if type(key_pass) is not str or len(key_pass) > MAX_SECRET_LEN or _has_forbidden_unicode(key_pass):
        raise FetchSignError("invalid key password value")
    if type(alias) is not str or not _ALIAS_RE.match(alias):
        raise FetchSignError("invalid AGENT_KEY_ALIAS")
    return ks_pass, key_pass, alias


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        sys.exit("usage: ci_fetch_sign.py [40-char commit SHA]")
    active = _active_secrets()
    try:
        if argv:
            sha = _validate_sha(argv[0])
        else:
            git_env = scrubbed_env(drop_token=True)
            git_out = _run_checked(
                ["git", "-C", str(REPO), "rev-parse", "HEAD"], env=git_env, timeout=DEFAULT_GIT_TIMEOUT_S
            )
            sha = _validate_sha(git_out.strip())
        valid_repo = _validate_repo(GITHUB_REPO)
        valid_artifact = _validate_simple_name(ARTIFACT, _ARTIFACT_RE, "artifact name")
        valid_unsigned = _validate_simple_name(UNSIGNED, _FILENAME_RE, "unsigned APK filename")
        valid_signer_pin = _validate_sha256_hex(SIGNER_SHA256, "SIGNER_SHA256")
    except FetchSignError as exc:
        sys.exit(_sanitize_diag(str(exc), secrets=active))

    run_id = run_for(sha)
    unsigned = OUT / valid_unsigned
    signed = OUT / "app-release.apk"

    tmp_dir_str = tempfile.mkdtemp(prefix="stayturgid-ci-fetch-")
    tmp_dir = Path(tmp_dir_str)
    stage_dir: Path | None = None
    try:
        os.chmod(tmp_dir, 0o700)
        gh("run", "download", str(run_id), "-R", valid_repo, "-n", valid_artifact, "-D", tmp_dir_str)
        sha_name = valid_unsigned + ".sha256"
        sha_fd, _sha_st = _open_regular_in_dir(tmp_dir, sha_name, max_bytes=MAX_SHA256_FILE_BYTES, label=sha_name)
        try:
            sha_raw = _read_fd_bounded(sha_fd, max_bytes=MAX_SHA256_FILE_BYTES, label=sha_name)
        finally:
            os.close(sha_fd)
        try:
            sha_text = sha_raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FetchSignError(f"{sha_name} is not valid UTF-8") from exc
        want = _parse_sha256_manifest(sha_text, expected_filename=valid_unsigned)

        # Verify downloaded APK hash BEFORE installing anything into OUT.
        got, _size = verify_file_digest(
            tmp_dir / valid_unsigned,
            want,
            algorithm="sha256",
            max_bytes=MAX_APK_BYTES,
            label=valid_unsigned,
            base_dir=tmp_dir,
        )
        _ensure_private_dir(OUT, "output directory")
        _atomic_copy_verified(
            tmp_dir,
            valid_unsigned,
            unsigned,
            expected_sha256=got,
            max_bytes=MAX_APK_BYTES,
            mode=0o600,
            label=valid_unsigned,
        )
    except FetchSignError as exc:
        sys.exit(_sanitize_diag(str(exc), secrets=active))
    finally:
        shutil.rmtree(tmp_dir_str, ignore_errors=True)

    try:
        ks_fd, ks_st = _open_regular_readonly(KEYSTORE, str(KEYSTORE), max_bytes=MAX_KEYSTORE_BYTES)
        os.close(ks_fd)
        if ks_st.st_size <= 0:
            sys.exit(f"missing or empty {KEYSTORE} (the gitignored local copy of the release key)")
    except FetchSignError as exc:
        if not KEYSTORE.exists() and not KEYSTORE.is_symlink():
            sys.exit(f"missing {KEYSTORE} (the gitignored local copy of the release key)")
        sys.exit(_sanitize_diag(str(exc), secrets=active))

    signer = apksigner()
    sign_secrets = active
    try:
        ks_pass, key_pass, key_alias = _signing_passwords()
        extra_alias = (key_alias,) if key_alias != DEFAULT_KEY_ALIAS else ()
        sign_secrets = _active_secrets(extra_secrets=(ks_pass, key_pass, *extra_alias))
        sign_env = scrubbed_env(
            {"AGENT_STORE_PASS": ks_pass, "AGENT_KEY_PASS": key_pass},
            drop_token=True,
        )
        verify_env = scrubbed_env(drop_token=True)

        stage_dir = Path(tempfile.mkdtemp(prefix=".sign-", dir=str(OUT)))
        os.chmod(stage_dir, 0o700)
        staged_signed = stage_dir / "app-release.apk"

        _run_checked(
            [
                str(signer),
                "sign",
                "--ks",
                str(KEYSTORE),
                "--ks-key-alias",
                key_alias,
                "--ks-pass",
                "env:AGENT_STORE_PASS",
                "--key-pass",
                "env:AGENT_KEY_PASS",
                "--out",
                str(staged_signed),
                str(unsigned),
            ],
            env=sign_env,
            timeout=DEFAULT_SIGN_TIMEOUT_S,
            secrets=sign_secrets,
        )
        certs = _run_checked(
            [str(signer), "verify", "--print-certs", str(staged_signed)],
            env=verify_env,
            timeout=DEFAULT_SIGN_TIMEOUT_S,
            secrets=sign_secrets,
        )
        try:
            _verify_signer_output(certs, expected_sha256=valid_signer_pin)
        except FetchSignError as exc:
            safe_certs = _sanitize_diag(certs, secrets=sign_secrets, max_len=MAX_DIAGNOSTIC_LEN)
            sys.exit(f"{_sanitize_diag(str(exc), secrets=sign_secrets)}:\n{safe_certs}")

        digest, _signed_size = _stream_file_digest(
            staged_signed, algorithm="sha256", max_bytes=MAX_APK_BYTES, label="signed APK"
        )
        if _signed_size <= 0:
            raise FetchSignError("signed APK is empty")
        _atomic_install_file(staged_signed, signed, mode=0o600, label="signed APK")
    except FetchSignError as exc:
        sys.exit(_sanitize_diag(str(exc), secrets=sign_secrets))
    finally:
        if stage_dir is not None:
            shutil.rmtree(stage_dir, ignore_errors=True)

    print(f"run {run_id}: signed {signed}")
    print(f"sha256:{digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
