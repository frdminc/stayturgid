#!/usr/bin/env python3
"""Obtain Google Play AAS token via Chrome EmbeddedSetup + apkeep.

The EmbeddedSetup page hangs forever after "I agree" — that is expected.
This script opens the page, waits until Chrome has a fresh oauth_token cookie,
exchanges it with apkeep for a long-lived AAS token, and writes:

  ~/.config/stayturgid/play.env   (GPLAY_EMAIL + GPLAY_AAS_TOKEN)
  ~/.config/apkeep/apkeep.ini     (optional mirror for apkeep -i)

Requires: Chrome, apkeep on PATH, and (once) Keychain access to Chrome cookies.
Deps: pip install browser-cookie3  (or use a venv).
"""

from __future__ import annotations

import argparse
import errno
import http.client
import json
import math
import os
import re
import secrets
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Any

EMBEDDED_SETUP = "https://accounts.google.com/EmbeddedSetup"
ALLOWED_EMBEDDED_SETUP_HOSTS: tuple[str, ...] = ("accounts.google.com",)

MAX_PATH_LEN = 4096
MAX_EMAIL_LEN = 254
MAX_TOKEN_LEN = 4096
MAX_URL_LEN = 2048
MAX_CRED_BYTES = 16 * 1024
MAX_READ_BYTES = 64 * 1024
MAX_SUBPROCESS_OUTPUT_BYTES = 64 * 1024
MAX_HTTP_RESPONSE_BYTES = 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_JSON_EXP_ABS = 1000
MAX_TIMEOUT_SECONDS = 86_400
MAX_POLL_SECONDS = 3600.0
MAX_HTTP_TIMEOUT_SECONDS = 300.0
APKEEP_TIMEOUT_SECONDS = 120.0
MAX_DIAGNOSTIC_LEN = 512

_IGNORABLE_DIR_FSYNC_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    }
)

_SUBPROCESS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "CARGO_HTTP_CAINFO",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_FAST_PRINTABLE_ASCII_RE = re.compile(r"^[\x20-\x7e]*\Z")
_FAST_PRINTABLE_ASCII_NL_RE = re.compile(r"^[\x20-\x7e\r\n]*\Z")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-/+=:]+$")
_EMAIL_SHELL_SAFE_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z0-9\-]+$")
_AAS_EXTRACT_RE = re.compile(r"(aas_et/[A-Za-z0-9_\-]+)")
_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$"
)
_IPV6_HOST_RE = re.compile(r"^[0-9A-Fa-f:.]+$")
_RAW_SURROGATE_RE = re.compile(r"[\uD800-\uDFFF]")
_HEX4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")

# ---------------------------------------------------------------------------
# Exact type & Unicode / path validation helpers
# ---------------------------------------------------------------------------


def _has_unsafe_unicode(value: str) -> bool:
    """Return True if value contains any Cc, Cf, Cs, Zl, or Zp code point."""
    if _FAST_PRINTABLE_ASCII_RE.match(value) is not None:
        return False
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def _validate_exact_str(
    value: object,
    name: str,
    *,
    allow_empty: bool = False,
    max_len: int = MAX_PATH_LEN,
) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if len(value) > max_len:
        raise ValueError(f"{name} exceeds maximum length ({max_len})")
    if _has_unsafe_unicode(value):
        raise ValueError(f"{name} contains forbidden control, format, surrogate, or line-separator character")
    return value


def _validate_exact_int(
    value: object,
    name: str,
    *,
    min_value: int,
    max_value: int,
) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact int")
    if value < min_value or value > max_value:
        raise ValueError(f"{name} must be between {min_value} and {max_value}")
    return value


def _validate_timeout(value: object, name: str = "timeout", *, max_timeout: float = MAX_HTTP_TIMEOUT_SECONDS) -> float:
    if type(value) is int:
        num = float(value)
    elif type(value) is float:
        num = value
    else:
        raise ValueError(f"{name} must be an exact int or float")
    if not math.isfinite(num) or num <= 0.0 or num > max_timeout:
        raise ValueError(f"{name} must be finite, > 0, and <= {max_timeout}")
    return num


def _validate_home_dir(home_raw: object = None) -> Path:
    raw: object = os.environ.get("HOME") if home_raw is None else home_raw
    home_str = _validate_exact_str(raw, "HOME", max_len=MAX_PATH_LEN)
    if not os.path.isabs(home_str) or not home_str.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    parts = Path(home_str).parts
    if ".." in parts:
        raise ValueError("HOME must not contain '..' components")
    return Path(home_str)


def _validate_path_obj(value: object, name: str) -> Path:
    if not isinstance(value, Path):
        raise ValueError(f"{name} must be a Path")
    raw = str(value)
    _validate_exact_str(raw, name, max_len=MAX_PATH_LEN)
    if not os.path.isabs(raw) or not raw.startswith("/"):
        raise ValueError(f"{name} must be an absolute path")
    if ".." in value.parts:
        raise ValueError(f"{name} must not contain '..' components")
    return value


def _validate_email(email: object) -> str:
    val = _validate_exact_str(email, "email", max_len=MAX_EMAIL_LEN)
    if val.startswith("-"):
        raise ValueError("email must not start with '-'")
    if not _EMAIL_SHELL_SAFE_RE.fullmatch(val):
        raise ValueError("email contains invalid characters or format")
    return val


def _validate_oauth_token(oauth: object) -> str:
    val = _validate_exact_str(oauth, "oauth_token", max_len=MAX_TOKEN_LEN)
    if val.startswith("-"):
        raise ValueError("oauth_token must not start with '-'")
    if not val.startswith("oauth2_4/"):
        raise ValueError("oauth_token must start with 'oauth2_4/'")
    if not _SAFE_TOKEN_RE.fullmatch(val):
        raise ValueError("oauth_token contains invalid characters")
    return val


def _validate_aas_token(aas: object) -> str:
    val = _validate_exact_str(aas, "aas_token", max_len=MAX_TOKEN_LEN)
    if val.startswith("-"):
        raise ValueError("aas_token must not start with '-'")
    if not _SAFE_TOKEN_RE.fullmatch(val):
        raise ValueError("aas_token contains invalid characters")
    return val


def _initial_path_pair() -> tuple[Path | None, Path | None, Path | None]:
    try:
        home = _validate_home_dir()
    except ValueError:
        return (None, None, None)
    cfg = home / ".config" / "stayturgid"
    return (cfg, cfg / "play.env", home / ".config" / "apkeep" / "apkeep.ini")


CONFIG_DIR: Path | None
PLAY_ENV: Path | None
APKEEP_INI: Path | None
CONFIG_DIR, PLAY_ENV, APKEEP_INI = _initial_path_pair()
_INITIAL_CONFIG_DIR = CONFIG_DIR
_INITIAL_PLAY_ENV = PLAY_ENV
_INITIAL_APKEEP_INI = APKEEP_INI


def _resolve_config_paths() -> tuple[Path, Path, Path]:
    """Return validated (config_dir, play_env, apkeep_ini), respecting overrides."""
    if CONFIG_DIR != _INITIAL_CONFIG_DIR or PLAY_ENV != _INITIAL_PLAY_ENV or APKEEP_INI != _INITIAL_APKEEP_INI:
        home: Path | None = None
        if CONFIG_DIR == _INITIAL_CONFIG_DIR or PLAY_ENV == _INITIAL_PLAY_ENV or APKEEP_INI == _INITIAL_APKEEP_INI:
            home = _validate_home_dir()
        cfg = (
            _validate_path_obj(CONFIG_DIR, "CONFIG_DIR")
            if CONFIG_DIR != _INITIAL_CONFIG_DIR
            else (home if home is not None else _validate_home_dir()) / ".config" / "stayturgid"
        )
        play_env = _validate_path_obj(PLAY_ENV, "PLAY_ENV") if PLAY_ENV != _INITIAL_PLAY_ENV else cfg / "play.env"
        apkeep_ini = (
            _validate_path_obj(APKEEP_INI, "APKEEP_INI")
            if APKEEP_INI != _INITIAL_APKEEP_INI
            else (home if home is not None else _validate_home_dir()) / ".config" / "apkeep" / "apkeep.ini"
        )
        return (cfg, play_env, apkeep_ini)

    home = _validate_home_dir()
    cfg = home / ".config" / "stayturgid"
    return (cfg, cfg / "play.env", home / ".config" / "apkeep" / "apkeep.ini")


# ---------------------------------------------------------------------------
# Day-1 O(N) idempotent diagnostic sanitizer
# ---------------------------------------------------------------------------

_REDACTED = "[REDACTED]"

_PROSE_BEARER_WORDS = frozenset(
    {
        "token",
        "tokens",
        "header",
        "headers",
        "auth",
        "authentication",
        "authorization",
        "missing",
        "required",
        "invalid",
        "expired",
        "failed",
        "scheme",
        "value",
        "credentials",
        "credential",
        "not",
        "is",
        "was",
        "for",
        "provided",
        "found",
        "rejected",
        "denied",
        "absent",
        "empty",
        "none",
        "null",
        "error",
        "check",
    }
)

_LINE_BREAK_CHARS = frozenset({"\r", "\n", "\x0b", "\x0c", "\x85", "\u2028", "\u2029", "\t"})

_PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{1,32} )?"
    r"(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|OPENSSH PRIVATE KEY|PGP PRIVATE KEY BLOCK|"
    r"SSH2 ENCRYPTED PRIVATE KEY|EC PRIVATE KEY|RSA PRIVATE KEY|DSA PRIVATE KEY)-----"
)
_PEM_END_RE = re.compile(
    r"-----END (?:[A-Z0-9 ]{1,32} )?"
    r"(?:PRIVATE KEY|ENCRYPTED PRIVATE KEY|OPENSSH PRIVATE KEY|PGP PRIVATE KEY BLOCK|"
    r"SSH2 ENCRYPTED PRIVATE KEY|EC PRIVATE KEY|RSA PRIVATE KEY|DSA PRIVATE KEY)-----"
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<q>\\\"|\\'|[\"']?)(?P<hdr>proxy-authorization|authorization|set-cookie|cookie)(?P=q)"
    r"(?P<sep>[ \t]*[:=][ \t]*)"
)

_SIGV4_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])AWS4-HMAC-SHA256[ \t]+(?!\[REDACTED\](?![A-Za-z0-9_/=+.\-]))[^\r\n\"']+")

_STANDALONE_TOKEN_SPECS: tuple[tuple[re.Pattern[str], str, tuple[str, ...]], ...] = (
    # Google Play / OAuth / API credentials
    (re.compile(r"(?<![A-Za-z0-9_.\-/])aas_et/[A-Za-z0-9_.\-/+=]+"), "redact", ("aas_et/",)),
    (re.compile(r"(?<![A-Za-z0-9_.\-/])aas_[A-Za-z0-9_.\-/+=]{8,}"), "redact", ("aas_",)),
    (re.compile(r"(?<![A-Za-z0-9_.\-/])oauth2_4/[A-Za-z0-9_.\-/+=]+"), "redact", ("oauth2_4/",)),
    (re.compile(r"(?<![A-Za-z0-9_.\-/])ya29\.[A-Za-z0-9_.\-/+=]+"), "redact", ("ya29.",)),
    (re.compile(r"(?<![A-Za-z0-9_.\-/])1//[A-Za-z0-9_\-]{20,}"), "redact", ("1//",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{20,}"), "redact", ("AIza",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])GOCSPX-[A-Za-z0-9_\-]{16,}"), "redact", ("GOCSPX-",)),
    # AWS SigV4 credential fragments (before access key IDs so full scope is redacted)
    (
        re.compile(r"(?i)(?<![A-Za-z0-9_\-])Credential=[A-Za-z0-9_/+.\-]+/aws4_request(?![A-Za-z0-9_])"),
        "credential",
        ("aws4_request",),
    ),
    # AWS access key IDs
    (
        re.compile(
            r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|ASCA)[0-9A-Z]{16}(?![A-Za-z0-9])"
        ),
        "redact",
        ("AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "AROA", "ASCA"),
    ),
    # GitHub / GitLab / Slack / webhooks
    (
        re.compile(r"(?<![A-Za-z0-9_\-])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
        "redact",
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    (re.compile(r"(?<![A-Za-z0-9_\-])github_pat_[A-Za-z0-9_]{20,}"), "redact", ("github_pat_",)),
    (
        re.compile(r"(?<![A-Za-z0-9_\-])(?:glpat|gloas|gldt|glrt)-[A-Za-z0-9_\-]{16,}"),
        "redact",
        ("glpat-", "gloas-", "gldt-", "glrt-"),
    ),
    (re.compile(r"(?<![A-Za-z0-9_\-])(?:xox[aboprs]|xapp)-[A-Za-z0-9\-]{10,}"), "redact", ("xox", "xapp-")),
    (
        re.compile(r"(?i)(?:https?://)?hooks\.slack\.com/services/(?!\[REDACTED\](?![^\s\"'<>)\],;]))[^\s\"'<>)\],;]+"),
        "webhook",
        ("hooks.slack.com",),
    ),
    (
        re.compile(
            r"(?i)(?:https?://)?(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/(?!\[REDACTED\](?![^\s\"'<>)\],;]))[^\s\"'<>)\],;]+"
        ),
        "webhook",
        ("discord",),
    ),
    (
        re.compile(
            r"(?i)(?:https?://)?[A-Za-z0-9.\-]+\.webhook\.office\.com/(?!\[REDACTED\](?![^\s\"'<>)\],;]))[^\s\"'<>)\],;]+"
        ),
        "webhook",
        ("webhook.office.com",),
    ),
    # AI / SaaS / Package / Infra tokens
    (
        re.compile(r"(?<![A-Za-z0-9_\-])sk-(?:proj-|ant-|live-|test-|svcacct-|or-v1-)?[A-Za-z0-9_\-]{16,}"),
        "redact",
        ("sk-",),
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_\-])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"),
        "redact",
        ("_live_", "_test_"),
    ),
    (re.compile(r"(?<![A-Za-z0-9_\-])whsec_[A-Za-z0-9]{16,}"), "redact", ("whsec_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"), "redact", ("SG.",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])key-[0-9a-fA-F]{32}(?![0-9a-fA-F])"), "redact", ("key-",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])npm_[A-Za-z0-9]{20,}"), "redact", ("npm_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])pypi-[A-Za-z0-9_\-]{20,}"), "redact", ("pypi-",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])hf_[A-Za-z0-9]{20,}"), "redact", ("hf_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])hv[sb]\.[A-Za-z0-9_\-]{16,}"), "redact", ("hvs.", "hvb.")),
    (re.compile(r"(?<![A-Za-z0-9_.\-/])s\.[A-Za-z0-9]{24}(?![A-Za-z0-9_.\-/])"), "redact", ("s.",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])do[por]_v1_[0-9a-fA-F]{32,}"), "redact", ("_v1_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])tskey-(?:auth|api|client|ephemeral)-[A-Za-z0-9_\-]{10,}"), "redact", ("tskey-",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])AGE-SECRET-KEY-1[0-9A-Z]{20,}"), "redact", ("AGE-SECRET-KEY-1",)),
    (re.compile(r"(?<![0-9A-Za-z])[0-9]{8,11}:AA[A-Za-z0-9_\-]{30,}"), "redact", (":AA",)),
    (
        re.compile(r"(?<![A-Za-z0-9_\-])shp(?:at|pa|ca|ss)_[0-9a-fA-F]{20,}"),
        "redact",
        ("shpat_", "shppa_", "shpca_", "shpss_"),
    ),
    (re.compile(r"(?<![A-Za-z0-9_\-])lin_api_[A-Za-z0-9]{20,}"), "redact", ("lin_api_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])dp\.st\.[A-Za-z0-9_.\-]{16,}"), "redact", ("dp.st.",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])sbp_[0-9a-fA-F]{20,}"), "redact", ("sbp_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])pscale_tkn_[A-Za-z0-9_\-]{20,}"), "redact", ("pscale_tkn_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])ATATT3x[A-Za-z0-9_\-+=]{20,}"), "redact", ("ATATT3x",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])glsa_[A-Za-z0-9_]{20,}"), "redact", ("glsa_",)),
    (re.compile(r"(?<![A-Za-z0-9_\-])vercel_[A-Za-z0-9_]{20,}"), "redact", ("vercel_",)),
    # JWTs (including unsigned alg:none tokens)
    (re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*"), "redact", ("eyJ",)),
    # Base64 PKCS#1/PKCS#8 private key body prefix
    (re.compile(r"(?<![A-Za-z0-9+/=])MII" r"E[A-Za-z0-9+/=]{24,}"), "redact", ("MII" + "E",)),
)

_URL_SECRET_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "id_token",
        "oauth_token",
        "aas_token",
        "session_token",
        "session",
        "session_id",
        "sessionid",
        "jsessionid",
        "phpsessid",
        "api_key",
        "api-key",
        "apikey",
        "key",
        "client_secret",
        "client-secret",
        "secret",
        "secret_key",
        "password",
        "passwd",
        "pwd",
        "auth",
        "sig",
        "signature",
        "sas",
        "sharedaccesssignature",
        "accountkey",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "x-goog-credential",
        "awsaccesskeyid",
        "googleaccessid",
        "private_key",
        "code",
        "credential",
    }
)

_KV_KEYS_SET = frozenset(
    {
        "aws_secret_access_key",
        "aws_session_token",
        "aws_access_key_id",
        "awsaccesskeyid",
        "shared_access_signature",
        "sharedaccesssignature",
        "database_password",
        "database-password",
        "x-amz-security-token",
        "x-amz-credential",
        "x-amz-signature",
        "x-goog-api-key",
        "x-gitlab-token",
        "x-vault-token",
        "x-access-token",
        "x_access_token",
        "x-auth-token",
        "x_auth_token",
        "x-api-key",
        "x_api_key",
        "anthropic_api_key",
        "openai_api_key",
        "litellm_master_key",
        "litellm_api_key",
        "stripe_api_key",
        "github_token",
        "gitlab_token",
        "slack_token",
        "gh_token",
        "gplay_aas_token",
        "gplay_auth_token",
        "client_secret",
        "client-secret",
        "access_token",
        "access-token",
        "access_key",
        "access-key",
        "refresh_token",
        "refresh-token",
        "session_token",
        "session-token",
        "session_id",
        "session-id",
        "bearer_token",
        "bearer-token",
        "oauth_token",
        "oauth-token",
        "aas_token",
        "aas-token",
        "auth_token",
        "auth-token",
        "csrf_token",
        "csrf-token",
        "xsrf_token",
        "xsrf-token",
        "id_token",
        "id-token",
        "bot_token",
        "bot-token",
        "webhook_secret",
        "webhook-secret",
        "signing_secret",
        "signing-secret",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "master_key",
        "master-key",
        "private_key",
        "private-key",
        "private-token",
        "private_token",
        "secret_key",
        "secret-key",
        "db_password",
        "db-password",
        "account_key",
        "account-key",
        "accountkey",
        "api_key",
        "api-key",
        "apikey",
        "passphrase",
        "password",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "signature",
        "sig",
        "secret",
        "token",
        "jwt",
        "dsn",
        "auth",
    }
)

_KV_ENTRY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<q>\\\"|\\'|[\"']?)(?P<key>[A-Za-z](?:[A-Za-z0-9_-]|%(?:25)?(?:5f|2d)){1,55})(?P=q)"
    r"(?P<sep>[ \t]*[=:][ \t]*|%(?:25)?3d)"
)

_CLI_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<flag>--(?:oauth-token|aas-token|auth-token|access-token|refresh-token|"
    r"api-key|apikey|client-secret|secret-key|private-key|password|passwd|passphrase|"
    r"bearer|credential|secret|token)|-t)"
    r"(?P<sep>=|[ \t]+)"
)

_SCHEME_URL_RE = re.compile(r"(?i)(?<![A-Za-z0-9+.\-])(?:[A-Za-z][A-Za-z0-9+.\-]{0,31})(?:://|:\\/\\/)")
_ENC_SCHEME_URL_RE = re.compile(r"(?i)(?<![A-Za-z0-9+.\-])(?:[A-Za-z][A-Za-z0-9+.\-]{0,31})%3a(?:%2f){2}")
_PROTO_REL_URL_RE = re.compile(r"(?:^|(?<=[\s\"'(=,\[]))//")
_BARE_AT_SLASH_RE = re.compile(r"(?i)(?:@|%40)(?:/|\\/|%2f)")

_URL_QUERY_KV_RE = re.compile(
    r"(?i)(?:[?&;#]|%(?:25)?(?:3f|26|23|3b))"
    r"(?P<key>(?:[A-Za-z0-9_\-]|%(?:25)?(?:5f|2d))+)"
    r"(?P<eq>=|%(?:25)?3d)"
)

_STANDALONE_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?P<scheme>Bearer|Basic|SSWS|Digest)(?P<ws>[ \t]+)")
_STANDALONE_HAWK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])Hawk(?P<ws>[ \t]+)")
_YAML_BLOCK_KEY_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:-[ \t]+)?(?P<q>[\"']?)(?P<key>[A-Za-z][A-Za-z0-9_-]{1,35})(?P=q)"
    r"[ \t]*:[ \t]*[|>][+-]?[1-9]?[ \t]*$"
)

_AUTH_SCHEME_NAMES = frozenset(
    {
        "bearer",
        "basic",
        "digest",
        "hawk",
        "token",
        "apikey",
        "bot",
        "mac",
        "oauth",
        "negotiate",
        "ntlm",
        "ssws",
        "aws4-hmac-sha256",
    }
)
_PROSE_DIGEST_WORDS = _PROSE_BEARER_WORDS | frozenset(
    {
        "mismatch",
        "verified",
        "computed",
        "expected",
        "actual",
        "check",
        "algorithm",
        "header",
        "sha256",
        "sha512",
        "md5",
    }
)
_HAWK_ATTR_KEYS = frozenset({"id", "ts", "nonce", "ext", "mac", "app", "dlg", "hash"})


def _strip_ansi_and_controls(text: str, *, collapse_linebreaks: bool) -> str:
    """Single-pass O(N) ANSI/OSC/DCS/CSI/ESC and Cc/Cf/Cs/Zl/Zp stripper."""
    if collapse_linebreaks:
        if _FAST_PRINTABLE_ASCII_RE.match(text) is not None:
            return text
    elif _FAST_PRINTABLE_ASCII_NL_RE.match(text) is not None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)

        # ESC (0x1B) or 8-bit C1 string/CSI introducers
        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = text[i + 1]
            # String sequences: OSC ']', DCS 'P', SOS 'X', PM '^', APC '_'
            if nxt in "]PX^_":
                i += 2
                while i < n:
                    c2 = text[i]
                    o2 = ord(c2)
                    if o2 == 0x07 or o2 == 0x9C:
                        i += 1
                        break
                    if o2 == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
                continue
            # CSI '['
            if nxt == "[":
                i += 2
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                continue
            # Other 2-byte / nF ESC sequences
            i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                i += 1
            continue

        if code in (0x90, 0x98, 0x9D, 0x9E, 0x9F):
            i += 1
            while i < n:
                o2 = ord(text[i])
                if o2 == 0x07 or o2 == 0x9C:
                    i += 1
                    break
                if o2 == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue

        if code == 0x9B:
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue

        if ch in _LINE_BREAK_CHARS:
            if collapse_linebreaks:
                if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                    i += 2
                else:
                    i += 1
                out.append(" ")
            else:
                if ch in ("\r", "\n"):
                    out.append(ch)
                else:
                    out.append(" ")
                i += 1
            continue

        cat = unicodedata.category(ch)
        if cat in _UNSAFE_UNICODE_CATEGORIES:
            i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    """Linear-time PEM/PGP/SSH private key block redactor."""
    out: list[str] = []
    n = len(text)
    cursor = 0
    while cursor < n:
        m = _PEM_HEADER_RE.search(text, cursor)
        if m is None:
            out.append(text[cursor:])
            break
        out.append(text[cursor : m.start()])
        out.append(_REDACTED)
        end_m = _PEM_END_RE.search(text, m.end())
        if end_m is None:
            break
        cursor = end_m.end()
    return "".join(out)


def _normalize_pct_key(key_low: str) -> str:
    if "%" not in key_low:
        return key_low
    return key_low.replace("%255f", "_").replace("%5f", "_").replace("%252d", "-").replace("%2d", "-")


def _encoded_stop_tokens(encoded_eq: str) -> tuple[str, ...]:
    if encoded_eq == "%253d":
        return ("%2526", "%2523", "%2520", "%253b", "%26", "%23", "%20", "%3b")
    if encoded_eq == "%3d":
        return ("%26", "%23", "%20", "%3b")
    return ()


def _matches_encoded_stop(text: str, pos: int, encoded_stops: tuple[str, ...]) -> bool:
    if not encoded_stops or pos >= len(text) or text[pos] != "%":
        return False
    low5 = text[pos : pos + 5].lower()
    low3 = low5[:3]
    return low5 in encoded_stops or low3 in encoded_stops


def _scan_quoted_end(text: str, start: int, quote: str) -> int:
    """Return index just after matching closing quote, or len(text) if unclosed."""
    n = len(text)
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        if ch in ("\r", "\n"):
            return i
        i += 1
    return n


def _scan_escaped_quoted_end(text: str, start: int, quote_char: str) -> int:
    """Return index just after matching backslash-escaped quote (e.g. \\\"), or EOL/EOF."""
    n = len(text)
    i = start + 2
    while i < n:
        ch = text[i]
        if ch in ("\r", "\n"):
            return i
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == quote_char:
                return i + 2
            i += 2
            continue
        i += 1
    return n


def _redact_yaml_block_secrets(text: str) -> str:
    """Linearly redact YAML block scalar values (| / >) for secret keys before collapsing newlines."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        stripped_nl = line.rstrip("\r\n")
        nl = line[len(stripped_nl) :]
        m = _YAML_BLOCK_KEY_RE.match(stripped_nl)
        if m is None:
            out.append(line)
            i += 1
            continue
        key_low = m.group("key").lower()
        if key_low not in _KV_KEYS_SET and key_low not in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
        ):
            out.append(line)
            i += 1
            continue
        key_indent_len = len(m.group("indent"))
        colon_pos = stripped_nl.find(":", m.end("key"))
        prefix = stripped_nl[: colon_pos + 1]
        out.append(f"{prefix} {_REDACTED}{nl}")
        i += 1
        while i < total:
            nxt = lines[i]
            nxt_stripped = nxt.rstrip("\r\n")
            if not nxt_stripped.strip():
                i += 1
                continue
            nxt_indent = len(nxt_stripped) - len(nxt_stripped.lstrip(" \t"))
            if nxt_indent > key_indent_len:
                i += 1
                continue
            break
    return "".join(out)


def _skip_hws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _consume_auth_quoted_smuggled_tail(text: str, vend: int, *, key_was_quoted: bool) -> int:
    """Consume smuggled trailing unquoted/quoted tokens immediately following a quoted auth value."""
    n = len(text)
    stop_delims = ",}]" if key_was_quoted else ",}])"
    pos = vend
    while pos < n:
        ws_end = _skip_hws(text, pos)
        if ws_end >= n or text[ws_end] in ("\r", "\n"):
            return pos
        ch = text[ws_end]
        if ch in stop_delims:
            return pos
        if ws_end == pos:
            # Glued non-delimiter token right after closing quote
            pass
        if text[ws_end : ws_end + 2] in ('\\"', "\\'"):
            q_end = _scan_escaped_quoted_end(text, ws_end, text[ws_end + 1])
            after_q = _skip_hws(text, q_end)
            if key_was_quoted and after_q < n and text[after_q] == ":":
                return pos
            pos = q_end
            continue
        if ch in ('"', "'"):
            q_end = _scan_quoted_end(text, ws_end, ch)
            after_q = _skip_hws(text, q_end)
            if key_was_quoted and after_q < n and text[after_q] == ":":
                return pos
            pos = q_end
            continue
        if not key_was_quoted:
            # Unquoted header name: consume through end of line
            t_end = ws_end
            while t_end < n and text[t_end] not in ("\r", "\n"):
                t_end += 1
            return t_end
        t_end = ws_end
        while t_end < n and text[t_end] not in " \t\r\n,}]":
            t_end += 1
        pos = t_end
    return pos


def _redact_auth_headers(text: str) -> str:
    """Line-bounded linear redactor for Authorization/Proxy-Authorization/Cookie/Set-Cookie."""
    out: list[str] = []
    n = len(text)
    cursor = 0
    for m in _AUTH_HEADER_RE.finditer(text):
        if m.start() < cursor:
            continue
        out.append(text[cursor : m.end()])
        hdr = m.group("hdr").lower()
        q = m.group("q")
        vstart = m.end()

        if vstart >= n:
            cursor = vstart
            continue

        is_auth_hdr = hdr in ("authorization", "proxy-authorization")
        colon_sep = m.group("sep").lstrip().startswith(":")

        # Handle JSON-escaped quoted values like \"Authorization\": \"Bearer xyz\"
        if text[vstart : vstart + 2] in ('\\"', "\\'") and (q or colon_sep):
            vq = text[vstart : vstart + 2]
            qch = vq[1]
            vend = _scan_escaped_quoted_end(text, vstart, qch)
            has_close = vend >= vstart + 4 and text[vend - 2 : vend] == vq
            inner = text[vstart + 2 : vend - 2 if has_close else vend]
            closing = vq if has_close else ""
            tail_end = _consume_auth_quoted_smuggled_tail(text, vend, key_was_quoted=bool(q))
            if tail_end > vend:
                inner = f"{inner} {text[vend:tail_end].strip()}"
                vend = tail_end
            if is_auth_hdr:
                out.append(vq + _redact_auth_value(inner) + closing)
            else:
                out.append(vq + (_REDACTED if inner.strip() else "") + closing)
            cursor = vend
            continue

        # Handle quoted JSON/dict values like "Authorization": "Bearer xyz"
        if text[vstart] in ("'", '"') and (q or colon_sep):
            vq = text[vstart]
            vend = _scan_quoted_end(text, vstart, vq)
            has_close = vend > vstart + 1 and text[vend - 1] == vq
            inner = text[vstart + 1 : vend - 1 if has_close else vend]
            closing = vq if has_close else ""
            tail_end = _consume_auth_quoted_smuggled_tail(text, vend, key_was_quoted=bool(q))
            if tail_end > vend:
                inner = f"{inner} {text[vend:tail_end].strip()}"
                vend = tail_end
            if is_auth_hdr:
                out.append(vq + _redact_auth_value(inner) + closing)
            else:
                out.append(vq + (_REDACTED if inner.strip() else "") + closing)
            cursor = vend
            continue

        # Unquoted header value runs to end of line
        vend = vstart
        while vend < n and text[vend] not in ("\r", "\n"):
            vend += 1
        raw_val = text[vstart:vend]
        if is_auth_hdr:
            out.append(_redact_auth_value(raw_val))
        else:
            out.append(_REDACTED if raw_val.strip() else raw_val)
        cursor = vend

    out.append(text[cursor:])
    return "".join(out)


def _redact_auth_value(raw_val: str) -> str:
    stripped = raw_val.strip()
    if not stripped or stripped == _REDACTED:
        return raw_val
    parts = stripped.split(None, 1)
    if len(parts) == 2:
        scheme = parts[0]
        if scheme.lower() in _AUTH_SCHEME_NAMES:
            return f"{scheme} {_REDACTED}"
    return _REDACTED


def _is_escaped_quote_stop(text: str, pos: int) -> bool:
    return text[pos] == "\\" and pos + 1 < len(text) and text[pos + 1] in ('"', "'")


def _is_already_redacted_at(
    text: str,
    vstart: int,
    stop_chars: str,
    *,
    encoded_stops: tuple[str, ...] = (),
) -> int | None:
    """If text[vstart:] starts with exact [REDACTED] followed by EOF or a real stop char, return end index."""
    if not text.startswith(_REDACTED, vstart):
        return None
    n = len(text)
    end = vstart + len(_REDACTED)
    if end >= n:
        return end
    ch = text[end]
    if ch == "\\" and _is_escaped_quote_stop(text, end):
        return end
    if encoded_stops and ch == "%" and _matches_encoded_stop(text, end, encoded_stops):
        return end
    if ch == "]":
        p = end
        while p < n and text[p] == "]":
            p += 1
        if p >= n:
            return end
        pch = text[p]
        if pch in stop_chars:
            return end
        if pch == "\\" and _is_escaped_quote_stop(text, p):
            return end
        if encoded_stops and pch == "%" and _matches_encoded_stop(text, p, encoded_stops):
            return end
        return None
    if ch in stop_chars:
        return end
    return None


def _scan_unquoted_value_end(
    text: str,
    vstart: int,
    stop_chars: str,
    *,
    encoded_stops: tuple[str, ...] = (),
) -> int:
    """Scan an unquoted secret value linearly without leaving [[REDACTED]]<tok> or [REDACTED]]<tok> behind."""
    n = len(text)
    vend = vstart
    open_brackets = 0
    while vend < n:
        ch = text[vend]
        if ch == "[":
            if text.startswith(_REDACTED, vend):
                vend += len(_REDACTED)
                continue
            open_brackets += 1
            vend += 1
            continue
        if ch == "]":
            p = vend
            while p < n and text[p] == "]":
                p += 1
            if p >= n:
                trailing_smug = False
            else:
                pch = text[p]
                trailing_smug = (
                    pch not in stop_chars
                    and not (pch == "\\" and _is_escaped_quote_stop(text, p))
                    and not (encoded_stops and pch == "%" and _matches_encoded_stop(text, p, encoded_stops))
                )
            if open_brackets > 0:
                open_brackets -= 1
                if trailing_smug:
                    vend += 1
                    continue
                return vend + 1
            if trailing_smug:
                vend += 1
                continue
            break
        if ch in stop_chars:
            break
        if ch == "\\" and _is_escaped_quote_stop(text, vend):
            break
        if encoded_stops and ch == "%" and _matches_encoded_stop(text, vend, encoded_stops):
            break
        vend += 1
    return vend


def _redact_urls_linear(text: str, text_low: str) -> str:
    """Linear-time URL userinfo + encoded URL + bare @/ + query/fragment secret redactor."""
    has_at = "@" in text
    has_pct = "%" in text
    if has_at or has_pct:
        if "://" in text or ":\\/\\/" in text:
            text = _redact_scheme_userinfo(text, _SCHEME_URL_RE, encoded=False)
        if has_pct and "%3a" in text.lower():
            text = _redact_scheme_userinfo(text, _ENC_SCHEME_URL_RE, encoded=True)
        if has_at and "//" in text:
            text = _redact_proto_rel_userinfo(text)
        text_low = text.lower()
        if "@/" in text or "@\\/" in text or "@%2f" in text_low or "%40/" in text_low or "%40%2f" in text_low:
            text = _redact_bare_at_slash(text)
            text_low = text.lower()
    if (
        ("=" in text and ("?" in text or "&" in text or ";" in text or "#" in text or "%" in text))
        or "%3d" in text_low
        or "%253d" in text_low
    ):
        text = _redact_url_query_params(text)
    return text


def _should_allow_slash_before_at(
    text: str,
    auth_start: int,
    slash_pos: int,
    slash_len: int,
    limit: int,
    *,
    encoded: bool,
) -> bool:
    """Decide whether a slash before '@' belongs to userinfo (e.g. user:/pw@, :/pw@, tok/@) rather than a path."""
    before = text[auth_start:slash_pos]
    if not before:
        return False
    if before == _REDACTED:
        return True
    before_low = before.lower()
    if before.startswith(":") or (encoded and before_low.startswith("%3a")):
        return True
    colon_idx = before.rfind(":")
    colon_len = 1
    if encoded:
        enc_idx = before_low.rfind("%3a")
        if enc_idx > colon_idx:
            colon_idx = enc_idx
            colon_len = 3
    if colon_idx != -1:
        after_colon = before[colon_idx + colon_len :]
        if after_colon == "" or not after_colon.isdigit():
            return True
        # host:digits/... -> only treat as userinfo if host has no dot (not a domain:port URL)
        host_before = before[:colon_idx]
        if "." not in host_before:
            return True
        # Domain:port/@handle has empty segment before '@' and no dot in handle; user:1234/@example.com has a dot
        after_s = slash_pos + slash_len
        if after_s < limit and text[after_s] == "@":
            return False
        if encoded and after_s + 3 <= limit and text[after_s : after_s + 3].lower() == "%40":
            return False
        return False
    if "." not in before:
        return True
    return False


def _redact_scheme_userinfo(text: str, pattern: re.Pattern[str], *, encoded: bool) -> str:
    matches = list(pattern.finditer(text))
    if not matches:
        return text
    out: list[str] = []
    n = len(text)
    cursor = 0
    for idx, m in enumerate(matches):
        auth_start = m.end()
        if m.start() < cursor:
            continue
        limit = matches[idx + 1].start() if idx + 1 < len(matches) else n
        out.append(text[cursor:auth_start])

        # Scan authority segment linearly, strictly bounded by next scheme match (guaranteed O(N))
        i = auth_start
        last_at_start = -1
        allow_slash = False
        while i < limit:
            ch = text[i]
            if ch in " \t\r\n\"'<>`{}),;?#" or (ch == "]" and i == auth_start):
                break
            if ch == "/":
                if last_at_start >= auth_start:
                    break
                if not allow_slash and _should_allow_slash_before_at(text, auth_start, i, 1, limit, encoded=encoded):
                    allow_slash = True
                if allow_slash:
                    i += 1
                    continue
                break
            if ch == "\\":
                if i + 1 < limit and text[i + 1] == "/":
                    if last_at_start >= auth_start:
                        break
                    if not allow_slash and _should_allow_slash_before_at(
                        text, auth_start, i, 2, limit, encoded=encoded
                    ):
                        allow_slash = True
                    if allow_slash:
                        i += 2
                        continue
                    break
                i += 1
                continue
            if encoded:
                if ch == "%":
                    low3 = text[i : i + 3].lower()
                    if low3 in ("%3f", "%23"):
                        break
                    if low3 == "%2f":
                        if last_at_start >= auth_start:
                            break
                        if not allow_slash and _should_allow_slash_before_at(
                            text, auth_start, i, 3, limit, encoded=True
                        ):
                            allow_slash = True
                        if allow_slash:
                            i += 3
                            continue
                        break
                    if low3 == "%40":
                        last_at_start = i
                        i += 3
                        continue
                if ch == "@":
                    last_at_start = i
                    i += 1
                    continue
            else:
                if ch == "%":
                    low3 = text[i : i + 3].lower()
                    if low3 in ("%3f", "%23"):
                        break
                if ch == "@":
                    last_at_start = i
                    i += 1
                    continue
            i += 1
        auth_end = i

        if last_at_start >= auth_start:
            userinfo = text[auth_start:last_at_start]
            if userinfo == _REDACTED:
                out.append(text[auth_start:auth_end])
            else:
                out.append(_REDACTED)
                out.append(text[last_at_start:auth_end])
            cursor = auth_end
        else:
            out.append(text[auth_start:auth_end])
            cursor = auth_end
    out.append(text[cursor:])
    return "".join(out)


def _redact_proto_rel_userinfo(text: str) -> str:
    matches = list(_PROTO_REL_URL_RE.finditer(text))
    if not matches:
        return text
    out: list[str] = []
    n = len(text)
    cursor = 0
    for idx, m in enumerate(matches):
        auth_start = m.end()
        if m.start() < cursor:
            continue
        limit = matches[idx + 1].start() if idx + 1 < len(matches) else n
        i = auth_start
        last_at = -1
        allow_slash = False
        while i < limit:
            ch = text[i]
            if ch in " \t\r\n\"'<>`{}),;?#" or ch == "]":
                break
            if ch == "/":
                if last_at >= auth_start:
                    break
                if not allow_slash and _should_allow_slash_before_at(text, auth_start, i, 1, limit, encoded=False):
                    allow_slash = True
                if allow_slash:
                    i += 1
                    continue
                break
            if ch == "@":
                last_at = i
            i += 1
        auth_end = i
        has_host_or_at_slash = (last_at + 1 < auth_end) or (auth_end < n and text[auth_end] == "/")
        if last_at > auth_start and has_host_or_at_slash:
            out.append(text[cursor:auth_start])
            userinfo = text[auth_start:last_at]
            if userinfo == _REDACTED:
                out.append(text[auth_start:auth_end])
            else:
                out.append(_REDACTED)
                out.append(text[last_at:auth_end])
            cursor = auth_end
    out.append(text[cursor:])
    return "".join(out)


def _redact_bare_at_slash(text: str) -> str:
    """Linearly redact bare userinfo before @/, @\\/, @%2f, %40/, or %40%2f (e.g. [REDACTED]:tok@/repo)."""
    out: list[str] = []
    cursor = 0
    stop_chars = " \t\r\n\"'<>`{}),;?#="
    for m in _BARE_AT_SLASH_RE.finditer(text):
        at_pos = m.start()
        if at_pos < cursor:
            continue
        j = at_pos - 1
        while j >= cursor:
            ch = text[j]
            if ch in stop_chars:
                break
            if ch == "/":
                # Stop at '//' or '\\/' or '://' scheme boundary; allow single '/' only inside user:/pw@/
                if j > cursor and text[j - 1] in ("/", "\\"):
                    break
                if j >= cursor + 2 and text[j - 2 : j + 1] == "://":
                    break
                if j > cursor and text[j - 1] == ":":
                    j -= 1
                    continue
                break
            j -= 1
        ui_start = j + 1
        if ui_start >= at_pos:
            continue
        userinfo = text[ui_start:at_pos]
        if userinfo == _REDACTED:
            continue
        out.append(text[cursor:ui_start])
        out.append(_REDACTED)
        out.append(m.group(0))
        cursor = m.end()
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_url_query_params(text: str) -> str:
    stop_chars = " \t\r\n&;#\"'<>`{}),)]"
    out: list[str] = []
    cursor = 0
    for m in _URL_QUERY_KV_RE.finditer(text):
        if m.start() < cursor:
            continue
        key_low = _normalize_pct_key(m.group("key").lower())
        if key_low not in _URL_SECRET_QUERY_KEYS:
            continue
        vstart = m.end()
        encoded_stops = _encoded_stop_tokens(m.group("eq").lower())
        redacted_end = _is_already_redacted_at(text, vstart, stop_chars, encoded_stops=encoded_stops)
        if redacted_end is not None:
            out.append(text[cursor:redacted_end])
            cursor = redacted_end
            continue
        vend = _scan_unquoted_value_end(text, vstart, stop_chars, encoded_stops=encoded_stops)
        out.append(text[cursor:vstart])
        out.append("" if vend == vstart else _REDACTED)
        cursor = vend
    out.append(text[cursor:])
    return "".join(out)


def _redact_kv_entries(text: str) -> str:
    """Single-pass monotonic-cursor KV redactor anchored on key boundaries."""
    stop_chars = " \t\r\n,;\"'<>`{})]"
    out: list[str] = []
    n = len(text)
    cursor = 0
    for m in _KV_ENTRY_RE.finditer(text):
        if m.start() < cursor:
            continue
        key_low = _normalize_pct_key(m.group("key").lower())
        if key_low not in _KV_KEYS_SET:
            continue
        sep = m.group("sep")
        sep_low = sep.lower()
        encoded_stops = _encoded_stop_tokens(sep_low)
        vstart = m.end()
        out.append(text[cursor:vstart])

        if vstart >= n:
            cursor = vstart
            continue

        # JSON-escaped quoted value
        if text[vstart : vstart + 2] in ('\\"', "\\'"):
            vq = text[vstart : vstart + 2]
            vend = _scan_escaped_quoted_end(text, vstart, vq[1])
            has_close = vend >= vstart + 4 and text[vend - 2 : vend] == vq
            inner = text[vstart + 2 : vend - 2 if has_close else vend]
            if inner in ("", _REDACTED):
                out.append(text[vstart:vend])
            else:
                out.append(vq + _REDACTED + (vq if has_close else ""))
            cursor = vend
            continue

        # Quoted value
        if text[vstart] in ('"', "'"):
            vq = text[vstart]
            vend = _scan_quoted_end(text, vstart, vq)
            has_close = vend > vstart + 1 and text[vend - 1] == vq
            inner = text[vstart + 1 : vend - 1 if has_close else vend]
            if inner in ("", _REDACTED):
                out.append(text[vstart:vend])
            else:
                out.append(vq + _REDACTED + (vq if has_close else ""))
            cursor = vend
            continue

        redacted_end = _is_already_redacted_at(text, vstart, stop_chars, encoded_stops=encoded_stops)
        if redacted_end is not None:
            out.append(_REDACTED)
            cursor = redacted_end
            continue

        vend = _scan_unquoted_value_end(text, vstart, stop_chars, encoded_stops=encoded_stops)
        val = text[vstart:vend]
        if not val:
            out.append(val)
        elif key_low in ("auth", "token", "password", "secret", "credential", "signature", "sig", "jwt") and (
            val.lower() in ("null", "none", "true", "false")
        ):
            out.append(val)
        elif sep.lstrip().startswith(":") and val.lower() in ("null", "none", "true", "false"):
            out.append(val)
        else:
            out.append(_REDACTED)
        cursor = vend

    out.append(text[cursor:])
    return "".join(out)


def _redact_cli_flags(text: str) -> str:
    stop_chars = " \t\r\n,;\"'<>`{})]"
    out: list[str] = []
    n = len(text)
    cursor = 0
    for m in _CLI_FLAG_RE.finditer(text):
        if m.start() < cursor:
            continue
        flag = m.group("flag").lower()
        vstart = m.end()
        if vstart >= n or text[vstart] == "-":
            continue
        if text[vstart] in ('"', "'"):
            vq = text[vstart]
            vend = _scan_quoted_end(text, vstart, vq)
            has_close = vend > vstart + 1 and text[vend - 1] == vq
            inner = text[vstart + 1 : vend - 1 if has_close else vend]
            out.append(text[cursor:vstart])
            if inner in ("", _REDACTED):
                out.append(text[vstart:vend])
            else:
                out.append(vq + _REDACTED + (vq if has_close else ""))
            cursor = vend
            continue
        redacted_end = _is_already_redacted_at(text, vstart, stop_chars)
        if redacted_end is not None:
            out.append(text[cursor:redacted_end])
            cursor = redacted_end
            continue
        vend = _scan_unquoted_value_end(text, vstart, stop_chars)
        val = text[vstart:vend]
        if flag == "-t" and len(val) < 12 and not val.startswith("aas_"):
            continue
        out.append(text[cursor:vstart])
        out.append("" if not val else _REDACTED)
        cursor = vend
    out.append(text[cursor:])
    return "".join(out)


def _looks_like_standalone_cred(scheme: str, val: str) -> bool:
    if val == _REDACTED:
        return False
    low = val.lower()
    scheme_low = scheme.lower()
    if scheme_low == "basic":
        if low in _PROSE_BEARER_WORDS or len(val) < 8:
            return False
        return any(ch.isdigit() or ch in "+/=" or ch.isupper() for ch in val[1:])
    if scheme_low == "digest":
        if low in _PROSE_DIGEST_WORDS or len(val) < 8:
            return False
        if low.startswith(("sha", "md5", "blake", "crc")) and (":" in val or len(val) <= 7):
            return False
        return any(ch.isdigit() or ch in "+/=_" or ch.isupper() for ch in val[1:])
    if low in _PROSE_BEARER_WORDS or len(val) < 6:
        return False
    return True


def _redact_standalone_bearer_linear(text: str) -> str:
    """Linear-time standalone Bearer/Basic/SSWS/Digest redactor closing [REDACTED] <tok> smuggling."""
    stop_chars = " \t\r\n\"',;)}]"
    out: list[str] = []
    n = len(text)
    cursor = 0
    for m in _STANDALONE_BEARER_RE.finditer(text):
        if m.start() < cursor:
            continue
        scheme = m.group("scheme")
        scheme_low = scheme.lower()
        vstart = m.end()
        if vstart >= n:
            continue

        # Handle [REDACTED] / [[REDACTED]] / [REDACTED]] followed by glued or whitespace-separated smuggled tokens
        starts_redacted = False
        red_end: int | None = None
        if text[vstart] == "[":
            red_end = _is_already_redacted_at(text, vstart, stop_chars)
            lead_p = vstart
            while lead_p < n and text[lead_p] == "[" and not text.startswith(_REDACTED, lead_p):
                lead_p += 1
            starts_redacted = red_end is not None or text.startswith(_REDACTED, lead_p)
        if starts_redacted:
            vend = red_end if red_end is not None else _scan_unquoted_value_end(text, vstart, stop_chars)
            has_smug = vend != vstart + len(_REDACTED) or not text.startswith(_REDACTED, vstart)
            # Also check whitespace-separated trailing credential tokens after [REDACTED] (including [REDACTED]] <tok>)
            probe = vend
            while probe < n:
                p_brack = probe
                while p_brack < n and text[p_brack] == "]":
                    p_brack += 1
                ws_end = _skip_hws(text, p_brack)
                if (
                    ws_end == p_brack
                    or ws_end >= n
                    or text[ws_end] in "\r\n\"',;)}]"
                    or _is_escaped_quote_stop(text, ws_end)
                ):
                    break
                tok_end = _scan_unquoted_value_end(text, ws_end, stop_chars)
                tok = text[ws_end:tok_end]
                tok_low = tok.lower()
                if (
                    not tok
                    or tok_low in _PROSE_BEARER_WORDS
                    or tok_low in _PROSE_DIGEST_WORDS
                    or tok_low in _AUTH_SCHEME_NAMES
                    or tok_low.rstrip(":") in ("authorization", "proxy-authorization", "cookie", "set-cookie")
                ):
                    break
                has_smug = True
                probe = tok_end
            if has_smug:
                out.append(text[cursor:vstart])
                out.append(_REDACTED)
                cursor = probe
            else:
                out.append(text[cursor:vend])
                cursor = vend
            continue

        # Handle standalone Digest k=v, ... attribute list
        if scheme_low == "digest":
            eq_scan = _scan_kv_attr_list(text, vstart)
            if eq_scan is not None:
                out.append(text[cursor:vstart])
                out.append(_REDACTED)
                cursor = eq_scan
                continue

        vend = _scan_unquoted_value_end(text, vstart, stop_chars)
        val = text[vstart:vend]
        if not val or not _looks_like_standalone_cred(scheme, val):
            continue
        out.append(text[cursor:vstart])
        out.append(_REDACTED)
        cursor = vend
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _scan_kv_attr_list(text: str, start: int, *, allowed_keys: frozenset[str] | None = None) -> int | None:
    """Scan comma-separated key=value attributes; return end index if matched, else None."""
    n = len(text)
    pos = start
    seen_keys: set[str] = set()
    last_end = start
    while pos < n:
        pos = _skip_hws(text, pos)
        k_start = pos
        while pos < n and (text[pos].isalnum() or text[pos] in "_-"):
            pos += 1
        if pos == k_start or pos >= n or text[pos] != "=":
            break
        key_low = text[k_start:pos].lower()
        if allowed_keys is not None and key_low not in allowed_keys:
            break
        seen_keys.add(key_low)
        pos += 1
        if pos < n and text[pos] in ('"', "'"):
            pos = _scan_quoted_end(text, pos, text[pos])
        else:
            while pos < n and text[pos] not in " \t\r\n,;)}]":
                pos += 1
        last_end = pos
        after = _skip_hws(text, pos)
        if after < n and text[after] == ",":
            pos = after + 1
            continue
        break
    if not seen_keys:
        return None
    if allowed_keys is not None and "mac" not in seen_keys and len(seen_keys) < 2:
        return None
    return last_end


def _redact_standalone_hawk(text: str) -> str:
    """Linearly redact standalone Hawk authentication parameters (e.g. Hawk id=..., mac=...)."""
    out: list[str] = []
    cursor = 0
    for m in _STANDALONE_HAWK_RE.finditer(text):
        if m.start() < cursor:
            continue
        vstart = m.end()
        end = _scan_kv_attr_list(text, vstart, allowed_keys=_HAWK_ATTR_KEYS)
        if end is None:
            continue
        out.append(text[cursor:vstart])
        out.append(_REDACTED)
        cursor = end
    if cursor == 0:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _redact_slack_discord_webhook(m: re.Match[str]) -> str:
    raw = m.group(0)
    low = raw.lower()
    marker = "/services/"
    idx = low.find(marker)
    if idx != -1:
        return raw[: idx + len(marker)] + _REDACTED
    marker = "/api/webhooks/"
    idx = low.find(marker)
    if idx != -1:
        return raw[: idx + len(marker)] + _REDACTED
    idx = low.find(".webhook.office.com/")
    if idx != -1:
        return raw[: idx + len(".webhook.office.com/")] + _REDACTED
    return _REDACTED


def sanitize_diagnostic(value: object) -> str:
    """Return an O(N), idempotent, secret- and control-sequence-redacted diagnostic string."""
    if value is None:
        return ""
    if type(value) is bytes:
        text = value.decode("utf-8", errors="replace")
    elif type(value) is bytearray:
        text = bytes(value).decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = str.__str__(value)
    else:
        text = str(value)

    # 1. Strip ANSI/OSC/DCS/CSI/ESC and invisible Cc/Cf/Cs (keep \r/\n temporarily for PEM/YAML bounds)
    text = _strip_ansi_and_controls(text, collapse_linebreaks=False)
    # 2. Redact PEM / PGP / SSH private key blocks linearly
    if "-----BEGIN " in text:
        text = _redact_pem_blocks(text)
    # 3. Redact YAML block scalar secrets (| / >) before collapsing newlines
    if ":" in text and ("|" in text or ">" in text) and ("\n" in text or "\r" in text):
        text = _redact_yaml_block_secrets(text)
    # 4. Collapse all line breaks / tabs to single spaces (prevents log forging & guarantees header idempotency)
    text = _strip_ansi_and_controls(text, collapse_linebreaks=True)
    text_low = text.lower()
    # 5. Redact Authorization / Proxy-Authorization / Cookie / Set-Cookie headers (handles folded & smuggled values)
    if (":" in text or "=" in text) and ("authorization" in text_low or "cookie" in text_low):
        text = _redact_auth_headers(text)
        text_low = text.lower()
    # 6. Redact SigV4 header values
    if "hmac-sha256" in text_low:
        text = _SIGV4_RE.sub(f"AWS4-HMAC-SHA256 {_REDACTED}", text)
        text_low = text.lower()
    # 7. Redact URLs with userinfo, percent-encoded smuggling, bare @/, and sensitive query/fragment params
    text = _redact_urls_linear(text, text_low)
    text_low = text.lower()
    # 8. Redact standalone credential/token formats with C-speed substring guards
    for pat, mode, guards in _STANDALONE_TOKEN_SPECS:
        if mode == "webhook":
            if not any(g in text_low for g in guards):
                continue
            new_text = pat.sub(_redact_slack_discord_webhook, text)
            if new_text != text:
                text = new_text
                text_low = text.lower()
        elif mode == "credential":
            if not any(g in text_low for g in guards):
                continue
            new_text = pat.sub(f"Credential={_REDACTED}", text)
            if new_text != text:
                text = new_text
                text_low = text.lower()
        else:
            if not any(g in text for g in guards):
                continue
            new_text = pat.sub(_REDACTED, text)
            if new_text != text:
                text = new_text
                text_low = text.lower()
    # 9. Redact CLI secret flags (--oauth-token, --password, -t <aas>, ...)
    if "-" in text:
        text = _redact_cli_flags(text)
        text_low = text.lower()
    # 10. Redact key=value / JSON key:value secrets (monotonic cursor, boundary-anchored, encoded keys)
    if ":" in text or "=" in text or "%3d" in text_low or "%253d" in text_low:
        text = _redact_kv_entries(text)
        text_low = text.lower()
    # 11. Redact standalone Bearer / Basic / SSWS / Digest and Hawk attributes
    if " " in text or "\t" in text:
        if "bearer" in text_low or "basic" in text_low or "ssws" in text_low or "digest" in text_low:
            text = _redact_standalone_bearer_linear(text)
            text_low = text.lower()
        if "hawk" in text_low and "=" in text:
            text = _redact_standalone_hawk(text)
    # 12. Final control/format/surrogate/line-sep guarantee
    if _has_unsafe_unicode(text):
        text = _strip_ansi_and_controls(text, collapse_linebreaks=True)
    return text


def _truncate_diagnostic(text: str, limit: int = MAX_DIAGNOSTIC_LEN) -> str:
    sanitized = sanitize_diagnostic(text)
    if len(sanitized) <= limit:
        return sanitized
    return sanitized[:limit]


# ---------------------------------------------------------------------------
# Strict URL validation & bounded no-redirect HTTP helper
# ---------------------------------------------------------------------------


def validate_url(
    url: object,
    *,
    allowed_schemes: tuple[str, ...] = ("https",),
    allowed_hosts: tuple[str, ...] | None = None,
) -> str:
    """Validate URL scheme, host, port, userinfo, backslashes, and control/format chars."""
    clean = _validate_exact_str(url, "url", max_len=MAX_URL_LEN)
    for ch in clean:
        if ch.isspace() or ch == "\\":
            raise ValueError("url must not contain whitespace or backslashes")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f"url scheme must be one of {allowed_schemes}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("url must not contain userinfo")
    if "%" in parsed.netloc:
        raise ValueError("url host must not contain percent-encoding")
    host = parsed.hostname
    if not host:
        raise ValueError("url must include a host")
    if ":" in host:
        if not _IPV6_HOST_RE.fullmatch(host):
            raise ValueError("url IPv6 host is invalid")
    elif not _HOST_RE.fullmatch(host):
        raise ValueError("url host is invalid")
    if allowed_hosts is not None and host.lower() not in tuple(h.lower() for h in allowed_hosts):
        raise ValueError("url host is not allowed")
    # Reject empty port like 'https://example.com:/' as well as out-of-range ports
    host_part = f"[{host}]" if ":" in host else host
    if parsed.netloc.lower().startswith(host_part.lower() + ":"):
        port_raw = parsed.netloc[len(host_part) + 1 :]
        if not _DIGITS_RE.fullmatch(port_raw):
            raise ValueError("url port is invalid")
        port_val = int(port_raw)
        if port_val < 1 or port_val > 65535:
            raise ValueError("url port out of range")
    else:
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("url port is invalid") from exc
        if port is not None and (port < 1 or port > 65535):
            raise ValueError("url port out of range")
    return clean


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP redirect response."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "redirects are not permitted",
            headers,
            None,
        )


def fetch_bounded_url(
    url: object,
    *,
    timeout: object = 15.0,
    max_bytes: object = MAX_HTTP_RESPONSE_BYTES,
    allowed_hosts: tuple[str, ...] | None = None,
) -> bytes:
    """Perform a bounded HTTPS GET with strict validation, timeout, and no redirects."""
    clean_url = validate_url(url, allowed_schemes=("https",), allowed_hosts=allowed_hosts)
    clean_timeout = _validate_timeout(timeout, "timeout", max_timeout=MAX_HTTP_TIMEOUT_SECONDS)
    clean_max_bytes = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_HTTP_RESPONSE_BYTES)

    tls_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls_ctx),
        _NoRedirectHandler(),
    )
    req = urllib.request.Request(clean_url, method="GET")
    try:
        with opener.open(req, timeout=clean_timeout) as resp:
            final_url = resp.geturl()
            validate_url(final_url, allowed_schemes=("https",), allowed_hosts=allowed_hosts)
            cl_header = resp.headers.get("Content-Length") if resp.headers is not None else None
            if cl_header is not None:
                cl_str = cl_header.strip()
                if not _DIGITS_RE.fullmatch(cl_str):
                    raise ValueError("invalid Content-Length header")
                if int(cl_str) > clean_max_bytes:
                    raise ValueError(f"response exceeds maximum size ({clean_max_bytes} bytes)")
            data = resp.read(clean_max_bytes + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise RuntimeError(f"HTTP request failed: {_truncate_diagnostic(str(exc))}") from exc

    if type(data) is not bytes:
        raise RuntimeError("HTTP response returned unexpected data type")
    if len(data) > clean_max_bytes:
        raise ValueError(f"response exceeds maximum size ({clean_max_bytes} bytes)")
    return data


# ---------------------------------------------------------------------------
# Iterative pre-parse JSON gate BEFORE json.loads
# ---------------------------------------------------------------------------

_STATE_TOP_VALUE = 0
_STATE_ARRAY_FIRST_OR_END = 1
_STATE_ARRAY_VALUE = 2
_STATE_ARRAY_COMMA_OR_END = 3
_STATE_OBJECT_FIRST_OR_END = 4
_STATE_OBJECT_KEY = 5
_STATE_OBJECT_COLON = 6
_STATE_OBJECT_VALUE = 7
_STATE_OBJECT_COMMA_OR_END = 8
_STATE_DONE = 9


def _validate_json_number_token(text: str, start: int, max_int_digits: int) -> int:
    """Validate a single RFC 8259 number token starting at start; return end index."""
    n = len(text)
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        raise ValueError("JSON number missing digits")

    int_start = i
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            raise ValueError("JSON number has leading zero")
        int_digits = 1
        int_part = "0"
    elif "1" <= text[i] <= "9":
        while i < n and "0" <= text[i] <= "9":
            i += 1
        int_digits = i - int_start
        if int_digits > max_int_digits:
            raise ValueError(f"JSON integer exceeds maximum digit limit ({max_int_digits})")
        int_part = text[int_start:i]
    else:
        raise ValueError("JSON number missing integer digits")

    is_float = False
    frac_part = ""
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            raise ValueError("JSON number missing fractional digits")
        if i - frac_start > max_int_digits:
            raise ValueError(f"JSON fractional part exceeds maximum digit limit ({max_int_digits})")
        frac_part = text[frac_start:i]

    exp_val = 0
    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        exp_sign = 1
        if i < n and text[i] in ("+", "-"):
            if text[i] == "-":
                exp_sign = -1
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            raise ValueError("JSON number missing exponent digits")
        exp_digits = text[exp_start:i].lstrip("0") or "0"
        if len(exp_digits) > 6:
            raise ValueError("JSON exponent out of safe range")
        exp_val = exp_sign * int(exp_digits)
        if abs(exp_val) > MAX_JSON_EXP_ABS:
            raise ValueError("JSON exponent out of safe range")

    if is_float:
        _check_json_float_finite(int_part, frac_part, exp_val, text[start:i])
    return i


def _check_json_float_finite(int_part: str, frac_part: str, exp_val: int, raw_token: str) -> None:
    """Reject JSON floats that overflow IEEE 754 binary64 (e.g. 1e309)."""
    nz_int = int_part.lstrip("0")
    if nz_int:
        sci_exp = len(nz_int) - 1 + exp_val
    else:
        nz_frac = frac_part.lstrip("0")
        if not nz_frac:
            return
        leading_zeros = len(frac_part) - len(nz_frac)
        sci_exp = -(leading_zeros + 1) + exp_val
    if sci_exp > sys.float_info.max_10_exp:
        raise ValueError("JSON float overflows finite IEEE 754 range")
    val = float(raw_token)
    if not math.isfinite(val):
        raise ValueError("JSON float is non-finite")


def _validate_json_string_token(text: str, start: int) -> int:
    """Validate a single RFC 8259 string token, rejecting raw and lone escaped surrogates."""
    n = len(text)
    i = start + 1
    while i < n:
        ch = text[i]
        o = ord(ch)
        if ch == '"':
            return i + 1
        if o <= 0x1F:
            raise ValueError("JSON string contains unescaped control character")
        if 0xD800 <= o <= 0xDFFF:
            raise ValueError("JSON string contains raw surrogate code point")
        if ch == "\\":
            i += 1
            if i >= n:
                raise ValueError("JSON string has truncated escape")
            esc = text[i]
            if esc in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                i += 1
                continue
            if esc == "u":
                hex4 = text[i + 1 : i + 5]
                if not _HEX4_RE.fullmatch(hex4):
                    raise ValueError("JSON string has invalid \\u escape")
                cu = int(hex4, 16)
                i += 5
                if 0xD800 <= cu <= 0xDBFF:
                    if text[i : i + 2] != "\\u":
                        raise ValueError("JSON string contains unpaired high surrogate escape")
                    low_hex = text[i + 2 : i + 6]
                    if not _HEX4_RE.fullmatch(low_hex):
                        raise ValueError("JSON string has invalid low surrogate \\u escape")
                    low_cu = int(low_hex, 16)
                    if not (0xDC00 <= low_cu <= 0xDFFF):
                        raise ValueError("JSON string contains unpaired high surrogate escape")
                    i += 6
                elif 0xDC00 <= cu <= 0xDFFF:
                    raise ValueError("JSON string contains unpaired low surrogate escape")
                continue
            raise ValueError("JSON string has invalid escape sequence")
        i += 1
    raise ValueError("JSON string is unterminated")


def _skip_json_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in (" ", "\t", "\r", "\n"):
        i += 1
    return i


def _preparse_validate_json(
    text: str,
    *,
    max_depth: int,
    max_nodes: int,
    max_int_digits: int,
) -> None:
    """Iterative O(N) structural & safety gate executed BEFORE json.loads."""
    if not text:
        raise ValueError("JSON input is empty")
    if text[0] == "\ufeff":
        raise ValueError("JSON input must not start with UTF-8 BOM")
    if _RAW_SURROGATE_RE.search(text) is not None:
        raise ValueError("JSON input contains surrogate code point")

    n = len(text)
    i = 0
    nodes = 0
    container_stack: list[str] = []
    state = _STATE_TOP_VALUE

    while True:
        i = _skip_json_ws(text, i)
        if state == _STATE_DONE:
            if i != n:
                raise ValueError("JSON input has trailing content")
            return
        if i >= n:
            raise ValueError("JSON input ended unexpectedly")

        ch = text[i]
        if state == _STATE_ARRAY_FIRST_OR_END:
            if ch == "]":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            state = _STATE_ARRAY_VALUE
        elif state == _STATE_OBJECT_FIRST_OR_END:
            if ch == "}":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            state = _STATE_OBJECT_KEY
        elif state == _STATE_ARRAY_COMMA_OR_END:
            if ch == "]":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            if ch == ",":
                i += 1
                state = _STATE_ARRAY_VALUE
                continue
            raise ValueError("JSON array expected ',' or ']'")
        elif state == _STATE_OBJECT_COMMA_OR_END:
            if ch == "}":
                container_stack.pop()
                i += 1
                state = _after_value_state(container_stack)
                continue
            if ch == ",":
                i += 1
                state = _STATE_OBJECT_KEY
                continue
            raise ValueError("JSON object expected ',' or '}'")
        elif state == _STATE_OBJECT_COLON:
            if ch != ":":
                raise ValueError("JSON object expected ':'")
            i += 1
            state = _STATE_OBJECT_VALUE
            continue

        if state == _STATE_OBJECT_KEY:
            if ch != '"':
                raise ValueError("JSON object key must be a string")
            i = _validate_json_string_token(text, i)
            state = _STATE_OBJECT_COLON
            continue

        # Expect a JSON value
        nodes += 1
        if nodes > max_nodes:
            raise ValueError(f"JSON node count exceeds maximum ({max_nodes})")

        if ch == "{":
            container_stack.append("{")
            if len(container_stack) > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth})")
            i += 1
            state = _STATE_OBJECT_FIRST_OR_END
        elif ch == "[":
            container_stack.append("[")
            if len(container_stack) > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth})")
            i += 1
            state = _STATE_ARRAY_FIRST_OR_END
        elif ch == '"':
            i = _validate_json_string_token(text, i)
            state = _after_value_state(container_stack)
        elif ch == "-" or ("0" <= ch <= "9"):
            i = _validate_json_number_token(text, i, max_int_digits)
            state = _after_value_state(container_stack)
        elif text.startswith("true", i):
            i += 4
            state = _after_value_state(container_stack)
        elif text.startswith("false", i):
            i += 5
            state = _after_value_state(container_stack)
        elif text.startswith("null", i):
            i += 4
            state = _after_value_state(container_stack)
        else:
            raise ValueError("JSON input contains unexpected token")


def _after_value_state(container_stack: list[str]) -> int:
    if not container_stack:
        return _STATE_DONE
    if container_stack[-1] == "[":
        return _STATE_ARRAY_COMMA_OR_END
    return _STATE_OBJECT_COMMA_OR_END


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"JSON non-standard constant rejected: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("JSON float is non-finite")
    return val


def _reject_duplicate_object_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("JSON object contains duplicate key")
        obj[k] = v
    return obj


def parse_json_bounded(
    raw: object,
    *,
    max_bytes: object = MAX_JSON_BYTES,
    max_depth: object = MAX_JSON_DEPTH,
    max_nodes: object = MAX_JSON_NODES,
    max_int_digits: object = MAX_JSON_INT_DIGITS,
) -> Any:
    """Parse JSON only after passing the iterative pre-parse gate."""
    clean_max_bytes = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_JSON_BYTES)
    clean_max_depth = _validate_exact_int(max_depth, "max_depth", min_value=1, max_value=MAX_JSON_DEPTH)
    clean_max_nodes = _validate_exact_int(max_nodes, "max_nodes", min_value=1, max_value=MAX_JSON_NODES)
    clean_max_int_digits = _validate_exact_int(
        max_int_digits, "max_int_digits", min_value=1, max_value=MAX_JSON_INT_DIGITS
    )

    if type(raw) is bytes:
        if len(raw) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON input is not valid UTF-8") from exc
    elif type(raw) is bytearray:
        if len(raw) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON input is not valid UTF-8") from exc
    elif type(raw) is str:
        if len(raw) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        if _RAW_SURROGATE_RE.search(raw) is not None:
            raise ValueError("JSON input contains surrogate code point")
        if len(raw.encode("utf-8", errors="strict")) > clean_max_bytes:
            raise ValueError(f"JSON input exceeds maximum size ({clean_max_bytes} bytes)")
        text = raw
    else:
        raise ValueError("JSON input must be an exact str, bytes, or bytearray")

    _preparse_validate_json(
        text,
        max_depth=clean_max_depth,
        max_nodes=clean_max_nodes,
        max_int_digits=clean_max_int_digits,
    )
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_reject_duplicate_object_keys,
    )


# ---------------------------------------------------------------------------
# Hardened file I/O (O_NOFOLLOW | O_NONBLOCK, dir_fd, fstat S_ISREG, atomic 0o600)
# ---------------------------------------------------------------------------


def _dir_open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _file_read_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def _is_path_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _open_or_create_dir_fd(target_dir: Path, *, home: Path | None = None, leaf_mode: int = 0o700) -> int:
    """Open target_dir safely with O_DIRECTORY | O_NOFOLLOW, rejecting group/world-writable dirs."""
    _validate_path_obj(target_dir, "target_dir")
    euid = os.geteuid()

    if home is not None and _is_path_within(target_dir, home) and target_dir != home:
        rel_parts = target_dir.relative_to(home).parts
        base_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            cur_fd = os.open(home, base_flags)
        except OSError as exc:
            raise OSError(f"Cannot open HOME directory: {exc}") from exc

        try:
            st_home = os.fstat(cur_fd)
            if not stat.S_ISDIR(st_home.st_mode):
                raise ValueError("HOME is not a directory")
            for idx, part in enumerate(rel_parts):
                is_leaf = idx == len(rel_parts) - 1
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, _dir_open_flags(), dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP), errno.ENOTDIR):
                        raise ValueError(f"Directory component must not be a symlink: {part}") from exc
                    raise
                os.close(cur_fd)
                cur_fd = next_fd
                st = os.fstat(cur_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise ValueError(f"Path component is not a directory: {part}")
                if st.st_uid != euid:
                    raise ValueError(f"Directory is not owned by current user: {part}")
                if st.st_mode & 0o022:
                    raise ValueError(f"Directory must not be group- or world-writable: {part}")
                if is_leaf and (st.st_mode & 0o077):
                    os.fchmod(cur_fd, leaf_mode)
            return cur_fd
        except BaseException:
            os.close(cur_fd)
            raise

    # Outside HOME (e.g., explicit override): refuse symlink leaf dir before mkdir
    if target_dir.is_symlink():
        raise ValueError("Target directory must not be a symlink")
    target_dir.mkdir(parents=True, exist_ok=True, mode=leaf_mode)
    try:
        dir_fd = os.open(target_dir, _dir_open_flags())
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP), errno.ENOTDIR):
            raise ValueError("Target directory must not be a symlink") from exc
        raise
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("Target path is not a directory")
        if st.st_uid != euid:
            raise ValueError("Target directory is not owned by current user")
        if st.st_mode & 0o022:
            raise ValueError("Target directory must not be group- or world-writable")
        if st.st_mode & 0o077:
            os.fchmod(dir_fd, leaf_mode)
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _atomic_write_secret(
    path: Path,
    content: str,
    *,
    home: Path | None = None,
    mode: int = 0o600,
    max_bytes: int = MAX_CRED_BYTES,
) -> None:
    """Atomically write content to path with O_NOFOLLOW, dir_fd, and 0o600 permissions."""
    _validate_path_obj(path, "secret_path")
    name = path.name
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("secret_path must have a valid filename")
    data = content.encode("utf-8", errors="strict")
    if len(data) > max_bytes:
        raise ValueError(f"secret content exceeds maximum size ({max_bytes} bytes)")

    dir_fd = _open_or_create_dir_fd(path.parent, home=home, leaf_mode=0o700)
    tmp_name: str | None = None
    try:
        # Refuse existing symlink or non-regular target file
        try:
            existing = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise ValueError("Secret file target must not be a symlink")
            if not stat.S_ISREG(existing.st_mode):
                raise ValueError("Secret file target must be a regular file")

        tmp_name = f".{name}.{secrets.token_hex(12)}.tmp"
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_name, create_flags, mode, dir_fd=dir_fd)
        try:
            os.fchmod(fd, mode)
            mv = memoryview(data)
            written = 0
            while written < len(data):
                n_written = os.write(fd, mv[written:])
                if n_written <= 0:
                    raise OSError("short write while persisting secret file")
                written += n_written
            os.fsync(fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != len(data):
                raise ValueError("Temporary secret file failed integrity verification")
        finally:
            os.close(fd)

        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno not in _IGNORABLE_DIR_FSYNC_ERRNOS:
                raise
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def read_bounded_file(path: Path, *, max_bytes: int = MAX_READ_BYTES) -> str:
    """Safely read a regular non-symlink UTF-8 file using dir_fd, O_NOFOLLOW | O_NONBLOCK, fstat."""
    _validate_path_obj(path, "path")
    clean_max = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_HTTP_RESPONSE_BYTES)
    name = path.name
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("path must have a valid filename")
    try:
        dir_fd = os.open(path.parent, _dir_open_flags())
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP), errno.ENOTDIR):
            raise ValueError("Parent directory must not be a symlink") from exc
        raise
    try:
        try:
            fd = os.open(name, _file_read_flags(), dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise ValueError("File must not be a symlink") from exc
            raise
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Path must be a regular file")
        if st.st_size > clean_max:
            raise ValueError(f"File exceeds maximum size ({clean_max} bytes)")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

    with fh:
        data = fh.read(clean_max + 1)
    if len(data) > clean_max:
        raise ValueError(f"File exceeds maximum size ({clean_max} bytes)")
    if b"\x00" in data:
        raise ValueError("File contains NUL byte")
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("File is not valid UTF-8") from exc


def _unlink_scratch_files(config_dir: Path, names: tuple[str, ...]) -> None:
    """Safely remove regular files or symlinks inside config_dir via dir_fd without following links."""
    try:
        dir_fd = os.open(config_dir, _dir_open_flags())
    except OSError:
        return
    try:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != os.geteuid():
            return
        for name in names:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
    finally:
        os.close(dir_fd)


def _find_safe_venv_python(home: Path) -> Path | None:
    """Locate ~/.venv-stayturgid-play/bin/python safely using dir_fd and fstat checks."""
    euid = os.geteuid()
    base_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        cur_fd = os.open(home, base_flags)
    except OSError:
        return None
    try:
        for part in (".venv-stayturgid-play", "bin"):
            try:
                next_fd = os.open(part, _dir_open_flags(), dir_fd=cur_fd)
            except OSError:
                return None
            os.close(cur_fd)
            cur_fd = next_fd
            st_dir = os.fstat(cur_fd)
            if not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != euid or (st_dir.st_mode & 0o022):
                return None

        try:
            st_py = os.lstat("python", dir_fd=cur_fd)
        except OSError:
            return None

        venv_py = home / ".venv-stayturgid-play" / "bin" / "python"
        if stat.S_ISLNK(st_py.st_mode):
            # Standard Python venvs symlink bin/python to the base interpreter.
            # Resolve and verify target is regular, executable, owned by root/euid, and not world-writable.
            try:
                raw_target = os.readlink("python", dir_fd=cur_fd)
            except OSError:
                return None
            if _has_unsafe_unicode(raw_target):
                return None
            resolved = Path(os.path.realpath(str(venv_py)))
            if resolved.parts[:2] == ("/", "tmp") or resolved.parts[:3] == ("/", "var", "tmp"):
                return None
            try:
                py_fd = os.open(resolved, _file_read_flags())
            except OSError:
                return None
        elif stat.S_ISREG(st_py.st_mode):
            try:
                py_fd = os.open("python", _file_read_flags(), dir_fd=cur_fd)
            except OSError:
                return None
        else:
            return None

        try:
            st_target = os.fstat(py_fd)
            if not stat.S_ISREG(st_target.st_mode):
                return None
            if st_target.st_uid not in (0, euid):
                return None
            if st_target.st_mode & 0o002:
                return None
            if not (st_target.st_mode & 0o111):
                return None
            if stat.S_ISREG(st_py.st_mode) and (st_target.st_mode & 0o022):
                return None
        finally:
            os.close(py_fd)
        return venv_py
    finally:
        os.close(cur_fd)


# ---------------------------------------------------------------------------
# Core workflow functions
# ---------------------------------------------------------------------------


def _ensure_browser_cookie3_python() -> None:
    """Re-exec under a venv that has browser-cookie3 if system Python lacks it."""
    try:
        import browser_cookie3  # noqa: F401

        return
    except ImportError:
        pass
    # Only the home-dir venv is checked — a fixed /tmp path here would mean
    # execv()'ing a binary from a predictable, world-writable location (see
    # tmpfile security audit, 2026-07-21).
    try:
        home = _validate_home_dir()
    except ValueError as exc:
        sys.stderr.write(f"ERROR: invalid HOME environment: {_truncate_diagnostic(str(exc))}\n")
        raise SystemExit(2) from exc
    py = _find_safe_venv_python(home)
    if py is not None:
        py_str = _validate_exact_str(str(py), "venv_python", max_len=MAX_PATH_LEN)
        script_path = _validate_exact_str(os.path.abspath(__file__), "script_path", max_len=MAX_PATH_LEN)
        safe_args = [_validate_exact_str(arg, "argv", allow_empty=True, max_len=MAX_PATH_LEN) for arg in sys.argv[1:]]
        os.execv(py_str, [py_str, script_path, *safe_args])
    sys.stderr.write(
        "ERROR: browser-cookie3 not installed. Try:\n"
        "  python3 -m venv ~/.venv-stayturgid-play\n"
        "  ~/.venv-stayturgid-play/bin/pip install browser-cookie3\n"
        "  ~/.venv-stayturgid-play/bin/python %s …\n" % _truncate_diagnostic(__file__)
    )
    raise SystemExit(2)


def read_oauth_cookie() -> str | None:
    import browser_cookie3

    cj = browser_cookie3.chrome(domain_name="accounts.google.com")
    for c in cj:
        name = getattr(c, "name", None)
        value = getattr(c, "value", None)
        if type(name) is str and name == "oauth_token" and type(value) is str and value.startswith("oauth2_4/"):
            return _validate_oauth_token(value)
    return None


def _extract_aas_token(text: str, returncode: int) -> str | None:
    m = _AAS_EXTRACT_RE.search(text)
    if m:
        candidate = m.group(1)
        return _validate_aas_token(candidate)
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("aas_et/") or line.startswith("aas_"):
            return _validate_aas_token(line)
    if returncode == 0 and text and not text.lower().startswith("error"):
        if "\n" not in text and " " not in text:
            return _validate_aas_token(text)
    return None


def _sanitized_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a minimal allowlisted environment dictionary for subprocess invocations."""
    src = os.environ if base_env is None else base_env
    sanitized: dict[str, str] = {}
    max_val_len = MAX_PATH_LEN * 4
    for key in _SUBPROCESS_ENV_ALLOWLIST:
        val = src.get(key)
        if type(val) is not str:
            continue
        if len(val) > max_val_len or _has_unsafe_unicode(val):
            continue
        sanitized[key] = val
    return sanitized


def _terminate_process_safely(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a child process (and its process group when pid > 1) and reap it cleanly."""
    if proc.poll() is not None:
        return
    pid = getattr(proc, "pid", 0)
    use_pg = type(pid) is int and pid > 1 and hasattr(os, "killpg")
    try:
        if use_pg:
            os.killpg(pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=0.2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        if use_pg:
            os.killpg(pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _run_subprocess_bounded(
    cmd: list[str],
    *,
    timeout: float = APKEEP_TIMEOUT_SECONDS,
    max_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run cmd via Popen + selectors with bounded output capture, monotonic deadline, and sanitized env."""
    clean_timeout = _validate_timeout(timeout, "timeout", max_timeout=MAX_TIMEOUT_SECONDS)
    clean_max = _validate_exact_int(max_bytes, "max_bytes", min_value=1, max_value=MAX_HTTP_RESPONSE_BYTES)
    proc_env = _sanitized_subprocess_env(env)
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        env=proc_env,
        start_new_session=True,
    )
    streams: dict[int, tuple[IO[bytes], bytearray]] = {}
    sel = selectors.DefaultSelector()
    deadline = time.monotonic() + clean_timeout
    try:
        for stream_obj in (proc.stdout, proc.stderr):
            if stream_obj is None:
                continue
            fd = stream_obj.fileno()
            if hasattr(os, "set_blocking"):
                os.set_blocking(fd, False)
            streams[fd] = (stream_obj, bytearray())
            sel.register(fd, selectors.EVENT_READ)

        out_buf = streams[proc.stdout.fileno()][1] if proc.stdout is not None else bytearray()
        err_buf = streams[proc.stderr.fileno()][1] if proc.stderr is not None else bytearray()

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise subprocess.TimeoutExpired(cmd, clean_timeout)
            events = sel.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(cmd, clean_timeout)
                continue
            for key, _mask in events:
                entry = streams.get(key.fd)
                if entry is None:
                    sel.unregister(key.fd)
                    continue
                fh, buf = entry
                while True:
                    try:
                        chunk = os.read(key.fd, 65536)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        chunk = b""
                    if not chunk:
                        sel.unregister(key.fd)
                        streams.pop(key.fd, None)
                        try:
                            fh.close()
                        except OSError:
                            pass
                        break
                    if len(buf) < clean_max:
                        keep = clean_max - len(buf)
                        buf.extend(chunk[:keep])
        remaining = max(0.0, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
    except BaseException:
        _terminate_process_safely(proc)
        raise
    finally:
        sel.close()
        for fh, _buf in list(streams.values()):
            try:
                fh.close()
            except OSError:
                pass
        streams.clear()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    out_text = bytes(out_buf).decode("utf-8", errors="replace")
    err_text = bytes(err_buf).decode("utf-8", errors="replace")
    return (rc, out_text, err_text)


def exchange_aas(email: str, oauth: str) -> str:
    clean_email = _validate_email(email)
    clean_oauth = _validate_oauth_token(oauth)
    apkeep = shutil.which("apkeep")
    if not apkeep:
        raise SystemExit("ERROR: apkeep not on PATH (brew install apkeep)")
    clean_apkeep = _validate_exact_str(apkeep, "apkeep", max_len=MAX_PATH_LEN)
    # Do not quote the oauth token value in a way that breaks apkeep; pass as argv.
    try:
        returncode, raw_out, raw_err = _run_subprocess_bounded(
            [clean_apkeep, "-e", clean_email, "--oauth-token", clean_oauth],
            timeout=APKEEP_TIMEOUT_SECONDS,
            max_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"apkeep timed out after {APKEEP_TIMEOUT_SECONDS:.0f}s") from exc
    except OSError as exc:
        raise RuntimeError(f"apkeep execution failed: {_truncate_diagnostic(str(exc))}") from exc

    out = raw_out.strip()
    err = raw_err.strip()
    text = "\n".join(x for x in (out, err) if x)
    # apkeep prints "AAS Token: aas_et/…" (sometimes on stderr).
    token = _extract_aas_token(text, returncode)
    if token is not None:
        return token
    diag = _truncate_diagnostic(text)
    raise RuntimeError(diag or ("apkeep failed rc=%s" % returncode))


def write_creds(email: str, aas: str) -> None:
    clean_email = _validate_email(email)
    clean_aas = _validate_aas_token(aas)
    try:
        home: Path | None = _validate_home_dir()
    except ValueError:
        home = None
    _cfg, play_env, apkeep_ini = _resolve_config_paths()

    play = (
        "# Local only — never commit. Generated by obtain_play_aas.py\n"
        "export GPLAY_EMAIL=%r\n"
        "export GPLAY_AAS_TOKEN=%r\n" % (clean_email, clean_aas)
    )
    _atomic_write_secret(play_env, play, home=home, mode=0o600)

    ini = "[google]\nemail = %s\naas_token = %s\n" % (clean_email, clean_aas)
    _atomic_write_secret(apkeep_ini, ini, home=home, mode=0o600)


def main(argv: list[str] | None = None) -> int:
    _ensure_browser_cookie3_python()

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-e", "--email", required=True, help="Google Play account email address")
    p.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="seconds to wait for a fresh oauth cookie (default 300)",
    )
    p.add_argument(
        "--poll",
        type=float,
        default=2.0,
        help="seconds between cookie polls",
    )
    p.add_argument(
        "--no-open",
        action="store_true",
        help="do not open the browser (you already have EmbeddedSetup open)",
    )
    p.add_argument(
        "--smoke-test",
        action="store_true",
        help="after success, try apkeep --list-versions on a free app",
    )
    args = p.parse_args(argv)

    try:
        email = _validate_email(args.email)
        timeout = _validate_exact_int(args.timeout, "--timeout", min_value=1, max_value=MAX_TIMEOUT_SECONDS)
        poll = _validate_timeout(args.poll, "--poll", max_timeout=MAX_POLL_SECONDS)
        if type(args.no_open) is not bool:
            raise ValueError("--no-open must be an exact bool")
        if type(args.smoke_test) is not bool:
            raise ValueError("--smoke-test must be an exact bool")
        embedded_url = validate_url(
            EMBEDDED_SETUP,
            allowed_schemes=("https",),
            allowed_hosts=ALLOWED_EMBEDDED_SETUP_HOSTS,
        )
    except ValueError as exc:
        p.error(_truncate_diagnostic(str(exc)))

    try:
        config_dir, play_env, apkeep_ini = _resolve_config_paths()
    except ValueError as exc:
        print("ERROR: invalid configuration path: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
        return 1

    baseline = read_oauth_cookie()
    if baseline:
        print(
            "Chrome already has an oauth_token (will wait until it changes — stale cookies fail exchange).",
            flush=True,
        )

    if not args.no_open:
        print("Opening EmbeddedSetup in your default browser…", flush=True)
        webbrowser.open(embedded_url)

    print(
        "\nDo this in Chrome:\n"
        "  1. Sign in as %s if asked\n"
        "  2. Click **I agree** on Terms of Service\n"
        "  3. Ignore the forever spinner — that is normal\n"
        "  4. Leave this terminal running; it will pick up the new cookie\n"
        "  5. Approve any macOS Keychain prompt for Chrome cookies\n" % email,
        flush=True,
    )

    deadline = time.monotonic() + timeout
    oauth: str | None = None
    while time.monotonic() < deadline:
        try:
            cur = read_oauth_cookie()
        except Exception as exc:
            print("cookie read error (retrying): %s" % _truncate_diagnostic(str(exc)), flush=True)
            time.sleep(poll)
            continue
        # Need a cookie that differs from baseline (or any cookie if none before).
        if cur and cur != baseline:
            oauth = cur
            print("Fresh oauth_token cookie detected.", flush=True)
            break
        time.sleep(poll)
    else:
        print(
            "ERROR: timed out waiting for a new oauth_token cookie.\n"
            "Open DevTools → Application → Cookies → accounts.google.com → "
            "oauth_token, then re-run after a fresh I-agree click.",
            file=sys.stderr,
        )
        return 1

    print("Exchanging oauth → AAS via apkeep…", flush=True)
    try:
        aas = exchange_aas(email, oauth)
    except (RuntimeError, ValueError) as exc:
        print("ERROR: AAS exchange failed: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
        print(
            "Click I agree again (or restart EmbeddedSetup) for an unused oauth cookie.",
            file=sys.stderr,
        )
        return 1

    try:
        write_creds(email, aas)
    except (OSError, ValueError) as exc:
        print("ERROR: failed to write credentials: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
        return 1

    print(
        "Wrote %s and %s (AAS prefix %s… len %d)"
        % (_truncate_diagnostic(str(play_env)), _truncate_diagnostic(str(apkeep_ini)), aas[:12], len(aas)),
        flush=True,
    )

    # Clear one-time oauth scratch if present
    _unlink_scratch_files(config_dir, ("oauth_token.tmp", "aas_token.tmp"))

    if args.smoke_test:
        print("Smoke: apkeep --list-versions for a free app…", flush=True)
        apkeep = shutil.which("apkeep")
        if not apkeep:
            print("ERROR: apkeep not on PATH (brew install apkeep)", file=sys.stderr)
            return 1
        try:
            clean_apkeep = _validate_exact_str(apkeep, "apkeep", max_len=MAX_PATH_LEN)
            rc_smoke, smoke_out, smoke_err = _run_subprocess_bounded(
                [
                    clean_apkeep,
                    "-a",
                    "com.google.android.youtube",
                    "-d",
                    "google-play",
                    "-e",
                    email,
                    "-t",
                    aas,
                    "--list-versions",
                    "/tmp",  # apkeep's required OUTPUT arg; --list-versions writes nothing
                ],
                timeout=APKEEP_TIMEOUT_SECONDS,
                max_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
            )
            print("apkeep_rc=%s" % rc_smoke, flush=True)
            if smoke_out:
                print(_truncate_diagnostic(smoke_out, 300), flush=True)
            if smoke_err:
                print(_truncate_diagnostic(smoke_err, 300), flush=True)
        except subprocess.TimeoutExpired:
            print("ERROR: smoke test apkeep timed out", file=sys.stderr)
            return 1
        except (OSError, ValueError) as exc:
            print("ERROR: smoke test failed: %s" % _truncate_diagnostic(str(exc)), file=sys.stderr)
            return 1

    print(
        "Done. Source before Ansible/play downloads:\n"
        "  source ~/.config/stayturgid/play.env\n"
        "Then mark H1 ready in human/RESPONSES.md (do not paste the token).",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        raise SystemExit(130)
