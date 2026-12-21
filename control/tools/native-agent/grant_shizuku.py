#!/usr/bin/env python3
"""Grant Shizuku API access to stayturgid-agent (native Kotlin APK).

`pm grant`, then a conditional Shizuku server restart (only if one is already
running) so the grant takes effect immediately. ShizukuConfigManager's
in-memory authorization state -- and shizuku.json's cached flags -- are only
ever reconciled from the real `pm grant`/`pm revoke` state at server
*startup*; hand-patching shizuku.json (the old approach here) has no live
effect on an already-running server, so this no longer touches that file.

Usage:
  ./grant_shizuku.py <host-or-serial> [package]

Default package is the debug build: org.stayturgid.agent.debug
Release package: org.stayturgid.agent
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import unicodedata
from collections.abc import Mapping, Sequence

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
_LIB_DIR = os.path.join(REPO, "control", "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
import stayturgid_device as dev

DEFAULT_PKG = "org.stayturgid.agent.debug"
SHIZUKU_PERM = "moe.shizuku.manager.permission.API_V23"

MAX_DIAG_LEN = 512
_MAX_PKG_LEN = 255
_MAX_TARGET_LEN = 259
_MAX_UID_LEN = 20
_MAX_UID_INT = 10**_MAX_UID_LEN
_REDACTED = "[REDACTED]"

_PKG_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z", re.ASCII)
_UID_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_ERRORS = (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError)

# ---------------------------------------------------------------------------
# Linear O(N) diagnostic sanitizer
# ---------------------------------------------------------------------------
# Step 1: strip invisible/format/BiDi/surrogate and non-ESC/BEL/ST C0/DEL controls
# so control or zero-width chars cannot split escape sequences or tokens.
_PRE_CTRL_AND_INVISIBLE_RE = re.compile(
    "["
    "\x00-\x06\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f"
    "\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2"
    "\u115f\u1160\u180e"
    "\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    "\u3164\ufeff\uffa0\ufff9-\ufffb"
    "\ud800-\udfff"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "]+"
)
_LINE_SEP_RE = re.compile("[\u2028\u2029\r\n]+")

# Step 2: ANSI / ECMA-48 escape sequences (disjoint branches, strictly linear).
_ANSI_ESC_RE = re.compile(
    r"(?:\x1b[\]P_^X]|[\x9d\x90\x9f\x9e\x98])(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[0-~]"
)
_POST_CTRL_RE = re.compile(r"[\x07\x1b\x80-\x9f]+")
_UNUSUAL_SPACE_RE = re.compile(r"[\u00a0\u2000-\u200a\u202f\u205f\u3000]")
_WHITESPACE_RUN_RE = re.compile(r"[\t\n ]+")

# Step 3: Multi-line / escaped key blocks (PEM, SSH2, PPK, headerless PPK, DER PKCS#8).
_PEM_BLOCK_RE = re.compile(
    r"-{4,5}[ \t]*BEGIN[ \t]+[A-Z0-9 _-]{1,64}?-{4,5}"
    r"(?:(?!-{4,5}[ \t]*END\b).)*"
    r"(?:-{4,5}[ \t]*END[ \t]+[A-Z0-9 _-]{1,64}?-{4,5}|\Z)",
    re.DOTALL,
)
_PPK_SEP = r"(?:\\\\(?:r\\\\n|[rn])|\\(?:r\\n|[rn])|\r\n|[\r\n \t])+"
_PPK_LABEL_LA = r"(?!(?:Encryption|Comment|Key-Derivation|Argon2-[A-Za-z]+|Public-Lines|Private-Lines|Private-MAC):)"
_PPK_B64 = _PPK_LABEL_LA + r"[A-Za-z0-9+/=]+"
_PPK_FULL_RE = re.compile(
    r"PuTTY-User-Key-File-[23]:[^\r\n\\\"']*"
    r"(?:"
    + _PPK_SEP
    + r"(?:Encryption|Comment|Key-Derivation|Argon2-[A-Za-z]+|Public-Lines|Private-Lines|Private-MAC):"
    r"[^\r\n\\\"']*(?:" + _PPK_SEP + _PPK_B64 + r")*)*",
    re.IGNORECASE,
)
_PPK_LINES_BLOCK_RE = re.compile(
    r"(?:Public-Lines|Private-Lines):[ \t]*[0-9]+"
    r"(?:" + _PPK_SEP + _PPK_B64 + r")+"
    r"(?:" + _PPK_SEP + r"Private-Lines:[ \t]*[0-9]+(?:" + _PPK_SEP + _PPK_B64 + r")+)*"
    r"(?:" + _PPK_SEP + r"Private-MAC:[ \t]*[0-9a-fA-F]+)?",
    re.IGNORECASE,
)
_PPK_FIELD_RE = re.compile(r"(Private-MAC|Argon2-Salt)(:[ \t]*)([0-9a-fA-F]{8,})", re.IGNORECASE)
_ANSIBLE_VAULT_RE = re.compile(
    r"\$ANSIBLE_VAULT;[0-9.]+;[A-Za-z0-9._-]+(?:;[A-Za-z0-9._-]+)?"
    r"(?:(?:\\\\(?:r\\\\n|[rn])|\\(?:r\\n|[rn])|[\r\n \t])+[0-9a-fA-F]+)*",
)
_DER_PKCS8_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])"
    r"(?:MII|MI[A-P]|MC4CAQ|M[A-Za-z0-9+/=_-]{3}CAQ[AE])"
    r"(?:[A-Za-z0-9+/=_-]|(?:\r?\n|\\n)(?=[A-Za-z0-9+/=_-]{2,}))+"
)
_DER_PKCS8_HEX_RE = re.compile(r"(?<![A-Za-z0-9])3082[0-9a-fA-F]{2}020100[0-9a-fA-F]{68,}")

# Step 4: Slack / Discord webhooks (incl. gov, short IDs [0-9]{1,22}, relative paths).
_SLACK_WEBHOOK_RE = re.compile(
    r"((?:https?://)?hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/)([^\s\"'<>?#&,;)}]+)",
    re.IGNORECASE,
)
_SLACK_REL_WEBHOOK_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(/services/)(T[A-Za-z0-9]+/B[A-Za-z0-9]+/[^\s\"'<>?#&,;)}]+)",
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"((?:https?://)?(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/)"
    r"([0-9]{1,22}|\[REDACTED\])/([^\s\"'<>?#&,;)}]+)",
    re.IGNORECASE,
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:/?api/(?:v[0-9]+/)?|/?)webhooks/)"
    r"([0-9]{1,22}|\[REDACTED\])/([^\s\"'<>?#&,;)}]+)",
    re.IGNORECASE,
)

# Step 5: URIs with userinfo (scheme, percent-encoded, scheme-relative, bare user:pass@ / tok%XX@).
_URI_SCHEME_USER_PASS_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,15}://)([^\s\"'<>/?#@:]*):([^\s\"'<>/?#]+)@",
)
_URI_SCHEME_USER_PASS_SLASH_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,15}://)([^\s\"'<>/?#@:]*):([^\s\"'<>?#@]*[^\s\"'<>/?#@])@",
)
_URI_SCHEME_USER_ONLY_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,15}://)([^\s\"'<>/?#@:]+)@",
)
_URI_SCHEMEREL_USER_PASS_RE = re.compile(
    r"(?<![A-Za-z0-9+.:/-])(//)([^\s\"'<>/?#@:]*):([^\s\"'<>/?#]+)@",
)
_URI_SCHEMEREL_USER_ONLY_RE = re.compile(
    r"(?<![A-Za-z0-9+.:/-])(//)([^\s\"'<>/?#@:]+)@",
)
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_URI_STOP_CHARS = frozenset(" \t\r\n\"'<>/?#@")
_URI_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.[]-")
_URI_PATH_STOP_CHARS = frozenset(" \t\r\n\"'<>")
_NON_CRED_BARE_USERS = frozenset(
    {
        "mailto",
        "email",
        "from",
        "to",
        "cc",
        "bcc",
        "reply-to",
        "author",
        "owner",
        "contact",
        "sender",
        "recipient",
        "http",
        "https",
    }
)
_SSH_SCHEMES = frozenset({"ssh://", "sftp://", "scp://", "git+ssh://"})
_SIMPLE_USER_RE = re.compile(r"\A[A-Za-z0-9._-]{1,32}\Z", re.ASCII)

# Step 6: HTTP headers, Digest auth (header and standalone), and Bearer tokens.
_DIGEST_PARAM = r'[A-Za-z][A-Za-z0-9_-]*[ \t]*=[ \t]*(?:"[^"]*"|\'[^\']*\'|[^\s,;]+)'
_DIGEST_STANDALONE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(Digest[ \t]+)(" + _DIGEST_PARAM + r"(?:[ \t]*,[ \t]*" + _DIGEST_PARAM + r")*)",
    re.IGNORECASE,
)
_DIGEST_BARE_RE = re.compile(r"(?<![A-Za-z0-9_])(Digest[ \t]+)([A-Za-z0-9+/=_-]{16,})", re.IGNORECASE)
_DIGEST_PARAM_KEYS = frozenset({"nonce", "cnonce", "response", "opaque", "username", "realm"})

_AUTH_HEADER_RE = re.compile(
    r"([\"']?(?:Proxy-)?Authorization[\"']?[ \t]*(?::|%3[Aa])[ \t]*[\"']?)"
    r"(Bearer|Basic|Digest|Token|Bot|ApiKey|OAuth|Hawk|DPoP|Negotiate|NTLM|AWS4-HMAC-SHA256|Signature)"
    r"([ \t]+|%20)([^\r\n\"';}]+)",
    re.IGNORECASE,
)
_AUTH_HEADER_ANY_RE = re.compile(
    r"([\"']?(?:Proxy-)?Authorization[\"']?[ \t]*(?::|%3[Aa])[ \t]*[\"']?)([^\r\n\"';}]+)",
    re.IGNORECASE,
)
_AUTH_SCHEME_REDACTED_RE = re.compile(
    r"\A(?:Bearer|Basic|Digest|Token|Bot|ApiKey|OAuth|Hawk|DPoP|Negotiate|NTLM|AWS4-HMAC-SHA256|Signature)"
    r"(?:[ \t]+|%20)\[REDACTED\]\Z",
    re.IGNORECASE,
)
_WWW_AUTH_DIGEST_RE = re.compile(
    r"([\"']?WWW-Authenticate[\"']?[ \t]*:[ \t]*[\"']?Digest[ \t]+)([^\r\n\"'}]+)",
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(
    r"((?<![A-Za-z0-9_-])[\"']?(?:Set-)?Cookie[\"']?[ \t]*(?::|%3[Aa])[ \t]*[\"']?)([^\r\n\"'}]+)",
    re.IGNORECASE,
)
_SENSITIVE_HEADER_RE = re.compile(
    r"((?<![A-Za-z0-9_-])[\"']?"
    r"(?:X-Ovh-(?:Consumer|Signature|Application)|X-(?:Api|Goog-Api|Auth|Access|Secret|Master|Client)-Key"
    r"|X-(?:Auth|Access|Session|Csrf|Xsrf|GitHub|GitLab|Amz-Security)-Token"
    r"|X-(?:Webhook-Secret|Hub-Signature(?:-256)?|Slack-Signature|Stripe-Signature)"
    r"|Private-Token|Api-Key|Auth-Token|http\.extraheader)"
    r"[\"']?[ \t]*(?::|=|%3[AaDd])[ \t]*[\"']?)([^\r\n\"';,}]+)",
    re.IGNORECASE,
)
_BARE_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_])(Bearer(?:[ \t]+|%20))([^\s\"'<>|,;)}]+)", re.IGNORECASE)
_BEARER_PROSE_WORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "is",
        "was",
        "are",
        "were",
        "be",
        "been",
        "being",
        "auth",
        "authentication",
        "authorization",
        "scheme",
        "header",
        "headers",
        "token",
        "tokens",
        "credential",
        "credentials",
        "flow",
        "mode",
        "type",
        "format",
        "value",
        "string",
        "field",
        "prefix",
        "keyword",
        "required",
        "missing",
        "invalid",
        "expired",
        "revoked",
        "failed",
        "failure",
        "error",
        "empty",
        "none",
        "null",
        "true",
        "false",
        "not",
        "no",
        "or",
        "and",
        "of",
        "in",
        "to",
        "for",
        "with",
        "from",
        "by",
        "on",
        "at",
        "as",
        "only",
        "must",
        "should",
        "may",
        "can",
        "will",
        "uses",
        "used",
        "using",
        "expects",
        "expected",
        "needed",
        "provided",
        "present",
        "absent",
        "found",
        "accepted",
        "allowed",
        "denied",
        "rejected",
        "supported",
        "enabled",
        "disabled",
        "configured",
        "set",
        "unset",
        "passed",
        "sent",
        "received",
        "refreshed",
        "example",
        "placeholder",
        "redacted",
        "here",
        "below",
        "above",
        "instead",
        "again",
        "first",
        "then",
        "when",
        "if",
        "but",
        "that",
        "this",
        "these",
        "those",
        "your",
        "my",
        "our",
        "its",
        "their",
        "please",
        "see",
        "use",
        "check",
        "verify",
        "refresh",
        "grant",
        "revoke",
        "handle",
        "support",
        "accept",
        "require",
        "omit",
        "include",
        "provide",
        "pass",
        "send",
        "access",
        "identity",
        "session",
        "oauth",
        "jwt",
        "api",
        "client",
        "user",
        "server",
        "request",
        "response",
        "key",
        "keys",
        "info",
        "status",
        "state",
        "logic",
        "spec",
        "standard",
        "rfc",
        "section",
        "grants",
        "scopes",
        "scope",
        "claims",
        "claim",
        "validation",
        "handling",
        "parsing",
        "extraction",
        "injection",
        "rotation",
        "expiry",
        "expiration",
        "lifetime",
        "ttl",
    }
)

# Step 7: CLI secret flags (single-branch matcher + O(1) set lookup).
_CLI_FLAG_NAMES = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pass",
        "pwd",
        "pw",
        "access-token",
        "refresh-token",
        "id-token",
        "auth-token",
        "api-token",
        "bearer-token",
        "session-token",
        "csrf-token",
        "xsrf-token",
        "bot-token",
        "github-token",
        "gitlab-token",
        "npm-token",
        "slack-token",
        "vault-token",
        "token",
        "api-key",
        "apikey",
        "access-key",
        "secret-key",
        "private-key",
        "signing-key",
        "encryption-key",
        "master-key",
        "consumer-key",
        "app-key",
        "client-key",
        "auth-key",
        "license-key",
        "ssh-key",
        "tls-key",
        "hmac-key",
        "webhook-key",
        "client-secret",
        "app-secret",
        "application-secret",
        "consumer-secret",
        "webhook-secret",
        "signing-secret",
        "api-secret",
        "shared-secret",
        "totp-secret",
        "jwt-secret",
        "cookie-secret",
        "secret",
        "authorization",
        "basic-auth",
        "oauth2-bearer",
        "requirepass",
        "auth",
        "bearer",
        "credential",
        "credentials",
        "creds",
        "set-cookie",
        "cookie",
        "session-id",
        "session",
        "webhook-url",
        "webhook",
        "connection-string",
        "database-url",
        "db-url",
        "dsn",
        "mysql-password",
        "pgpassword",
        "redis-password",
        "smtp-password",
        "proxy-password",
        "bind-dn-password",
        "store-pass",
        "storepass",
        "key-pass",
        "keypass",
        "cert-pass",
        "pfx-pass",
        "p" + "12-pass",
        "gpg-passphrase",
    }
)
_CLI_FLAG_RE = re.compile(
    r"((?<![A-Za-z0-9_])--?[A-Za-z][A-Za-z0-9_-]{0,32})"
    r"(=|:|[ \t]+)"
    r'("(?:[^"\\]|\\.)*(?:"|\Z)|\'[^\']*(?:\'|\Z)|[^\s"\';|&)]+)',
)
_CLI_USER_COLON_RE = re.compile(
    r"((?<![A-Za-z0-9_])(?:-u|-U|--user|--proxy-user)(?:=|[ \t]+|\b(?=[\"']?[^\s\"':;|&)@]+:)))"
    r'(["\']?)([^\s"\':;|&)@]+):([^"\'\s;|&)]+)(["\']?)',
    re.IGNORECASE,
)
_CLI_SHORT_TOOL_RE = re.compile(
    r"(\b(?:sshpass[ \t]+-p|redis-cli[ \t]+-a))"
    r"(=|[ \t]+)"
    r'("(?:[^"\\]|\\.)*(?:"|\Z)|\'[^\']*(?:\'|\Z)|[^\s"\';|&)]+)',
    re.IGNORECASE,
)
_MYSQL_SEG_RE = re.compile(r"\b(?:mysql(?:dump)?|mariadb)\b[^;\n|&]*", re.IGNORECASE)
_MYSQL_PASS_FLAG_RE = re.compile(
    r"((?<=[ \t])-p)(=|[ \t]*)" r'("(?:[^"\\]|\\.)*(?:"|\Z)|\'[^\']*(?:\'|\Z)|[^\s"\';|&)]+)',
)
_OPENSSL_PASS_RE = re.compile(r"(\b-pass(?:in|out)?[ \t]+pass:)([^\s\"';|&)]+)", re.IGNORECASE)
_SAFE_CLI_TOKENS = frozenset({"-h", "--help", "-v", "--verbose", "--debug", "--quiet", "-q", "--json"})

# Step 8: Key-value / env / JSON / YAML / query assignments (single-branch matcher + suffix regex).
_KV_FAST_SUBSTRINGS = (
    "pass",
    "pwd",
    "pw",
    "secret",
    "key",
    "token",
    "sig",
    "ck",
    "webhook",
    "nonce",
    "opaque",
    "cred",
    "dsn",
    "url",
    "uri",
    "auth",
    "pin",
    "otp",
    "cvv",
    "cvc",
    "verifier",
    "assertion",
    "saml",
    "jwt",
    "session",
    "sess",
    "sid",
)
_KV_KEY_SUFFIX_RE = re.compile(
    r"(?:\A|[_-])("
    r"password|passwd|passphrase|pwd|pw|pass"
    r"|store_?pass(?:word)?|key_?pass(?:word)?|keystore_?password"
    r"|secret_?access_?key|secret_?key|client_?secret|app_?secret|application_?secret"
    r"|consumer_?secret|webhook_?secret|signing_?secret|api_?secret|shared_?secret"
    r"|totp_?secret|otp_?secret|jwt_?secret|cookie_?secret|session_?secret|auth_?secret"
    r"|hmac_?secret|encryption_?secret|master_?secret|token_?secret|ovh_?app_?secret"
    r"|ovh_?application_?secret|ovh_?secret|secret"
    r"|api_?key|access_?key(?:_?id)?|private_?key|signing_?key|encryption_?key"
    r"|master_?key|consumer_?key|ovh_?consumer_?key|ovh_?ck|ovh_?app_?key|ovh_?application_?key"
    r"|ovh_?sig(?:nature)?|app_?key|application_?key|auth_?key|client_?key|license_?key"
    r"|account_?key|sharedaccesskey|sharedaccesssignature|hmac_?key|webhook_?key"
    r"|service_?key|ssh_?key|tls_?key|ssl_?key|gpg_?key|pgp_?key|age_?key|fernet_?key"
    r"|aes_?key|decryption_?key|recovery_?key|backup_?key|admin_?key|deploy_?key"
    r"|ts_?authkey|tailscale_?authkey|private[-_]token"
    r"|access_?token|refresh_?token|id_?token|auth_?token|api_?token|bearer_?token"
    r"|session_?token|csrf_?token|xsrf_?token|bot_?token|reset_?token|verify_?token"
    r"|invite_?token|device_?token|push_?token|fcm_?token|apns_?token|oauth_?token"
    r"|jwt_?token|jwt|session_?id|phpsessid|jsessionid|connect\.sid|token"
    r"|webhook_?url|webhook|signature|sig|nonce|cnonce|opaque"
    r"|credentials?|requirepass|connection_?string|database_?url|db_?url"
    r"|redis_?url|mongo_?url|mongodb_?uri|amqp_?url|auth|pin|totp|hotp|otp|cvv|cvc"
    r"|code_?verifier|client_?assertion|samlresponse"
    r")\Z",
    re.IGNORECASE,
)
_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r'(["\']?([A-Za-z0-9_.-]{1,64})["\']?)'
    r"([ \t]*[:=][ \t]*)"
    r'("(?:[^"\\]|\\.)*(?:"|\Z)|\'[^\']*(?:\'|\Z)|[^\s"\'<>&#;,)}]+)',
)
_KV_PCT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"([A-Za-z0-9_.-]{1,64})"
    r"(%3[AaDd])"
    r"((?:(?!%26|%20|%0[AaDd]|%3[Bb])[^\s\"'<>&#;,)}])+)",
    re.IGNORECASE,
)
_KV_LENIENT_KEYS = frozenset({"token", "auth", "pass", "pin", "sig", "signature", "nonce", "cnonce", "opaque"})
_KV_STATUS_WORDS = frozenset(
    {
        "none",
        "null",
        "nil",
        "empty",
        "missing",
        "invalid",
        "expired",
        "revoked",
        "required",
        "unset",
        "omitted",
        "redacted",
        "n/a",
        "true",
        "false",
        "unknown",
        "unavailable",
        "ok",
        "valid",
        "present",
        "absent",
        "yes",
        "no",
        "pass",
        "passed",
        "fail",
        "failed",
        "enabled",
        "disabled",
        "skipped",
        "bearer",
        "basic",
        "digest",
        "oauth",
        "oauth2",
    }
)

# Step 9: Encrypted wrappers & standalone token formats (split by fast literal gates + hoisted \b).
_ENC_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(enc[12](?:[:=.$]|[_-](?=[A-Za-z0-9+/=_-]{8,}))|enc:v[12][:=$]|vault:v[0-9]+:)"
    r"([^\s\"'<>|,;)}]+)",
    re.IGNORECASE,
)
_ENC_DOLLAR_RE = re.compile(r"\$enc[12]\$[^\s\"'<>|,;)}]+", re.IGNORECASE)
_ENC_SOPS_JASYPT_RE = re.compile(r"ENC\[[A-Za-z0-9_.,:+/= -]{8,}\]|ENC\([A-Za-z0-9+/=_-]{8,}\)")
_AGE_SECRET_RE = re.compile(r"(?<![A-Za-z0-9])AGE-SECRET-KEY-[0-9][A-Za-z0-9]{20,}", re.IGNORECASE)
_DOLLAR_SECRET_RE = re.compile(
    r"\$1\$[0-9a-fA-F]{32,64}(?![0-9a-fA-F$])"
    r"|\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}"
    r"|\$argon2(?:id|i|d)\$[^\s\"'<>|,;)}]+"
    r"|\$scrypt\$[^\s\"'<>|,;)}]+"
    r"|\$pbkdf2[A-Za-z0-9_-]*\$[^\s\"'<>|,;)}]+"
    r"|\$[156]\$[^\s\"'<>|,;)}]+\$[^\s\"'<>|,;)}]+"
)
_PCT_TOKEN_RE = re.compile(r"\b(?:gh[pousr]%5[Ff][A-Za-z0-9]{20,}|sk%2[Dd][A-Za-z0-9_-]{16,})")
_DISCORD_BOT_RE = re.compile(r"\b[MNO][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,45}")
_STANDALONE_TOKEN_RE = re.compile(
    r"\b(?:"
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|gAAAAAB[A-Za-z0-9_-]{30,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|gl(?:pat|dt|rt|ptt|cbt|imt|soat|ft|agent|ffct|oas|dat)-[A-Za-z0-9_.-]{16,}"
    r"|GR1348941[A-Za-z0-9_-]{16,}"
    r"|(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}\b"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|ya29\.[0-9A-Za-z_-]{16,}"
    r"|GOCSPX-[0-9A-Za-z_-]{16,}"
    r"|1//[0-9A-Za-z_-]{20,}"
    r"|xox[abceoprs]-[A-Za-z0-9-]{10,}"
    r"|xoxe\.xox[bp]-[A-Za-z0-9-]{10,}"
    r"|x(?:app|wfp)-[A-Za-z0-9-]{10,}"
    r"|mfa\.[A-Za-z0-9_-]{20,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|(?:sk|pk)\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
    r"|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|rubygems_[0-9a-fA-F]{20,}"
    r"|cio[A-Za-z0-9]{20,}"
    r"|AT(?:ATT|CTT)3x[A-Za-z0-9_=-]{20,}"
    r"|ATBB[A-Za-z0-9]{20,}"
    r"|dp\.(?:pt|st|sa|scim|audit|ct)\.[A-Za-z0-9_.-]{20,}"
    r"|lin_(?:api|oauth)_[A-Za-z0-9]{20,}"
    r"|(?:ntn_|secret_)[A-Za-z0-9]{24,}"
    r"|(?:vcp|vci|vca|vck)_[A-Za-z0-9]{20,}"
    r"|nfp_[A-Za-z0-9]{20,}"
    r"|sbp_[A-Za-z0-9]{20,}"
    r"|sb_secret_[A-Za-z0-9_-]{16,}"
    r"|pscale_(?:tkn|oauth|pw)_[A-Za-z0-9_.-]{20,}"
    r"|(?:cfut|cfat|cfrt)_[A-Za-z0-9_-]{20,}"
    r"|v1\.0-[0-9a-fA-F]{20,}-[0-9a-fA-F]{40,}"
    r"|do(?:p|o|r)_v1_[0-9a-fA-F]{32,}"
    r"|glc_[A-Za-z0-9+/=_-]{20,}"
    r"|glsa_[A-Za-z0-9_-]{20,}"
    r"|gra_[A-Za-z0-9]{20,}"
    r"|sntrys?_[A-Za-z0-9+/=_-]{20,}"
    r"|PMAK-[0-9a-fA-F]{20,}-[0-9a-fA-F]{20,}"
    r"|figd_[A-Za-z0-9_-]{20,}"
    r"|dapi[0-9a-fA-F]{24,}(?:-[0-9]+)?"
    r"|(?:SK|AC)[0-9a-fA-F]{32}\b"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}"
    r"|key-[0-9a-fA-F]{32}\b"
    r"|[0-9a-fA-F]{32}-us[0-9]{1,2}\b"
    r"|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{24,}"
    r"|[0-9]{6,12}:AA[A-Za-z0-9_-]{25,40}\b"
    r"|tskey-(?:auth|api|client|ephemeral|reusable)?-?[A-Za-z0-9_-]{12,}"
    r"|hv[sb]\.[A-Za-z0-9_-]{16,}"
    r"|s\.[A-Za-z0-9]{24,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|re_[A-Za-z0-9_]{20,}"
    r"|(?:fo1_|fm[12]_)[A-Za-z0-9+/=_-]{20,}"
    r"|rnd_[A-Za-z0-9]{20,}"
    r"|napi_[A-Za-z0-9]{20,}"
    r"|pcsk_[A-Za-z0-9_]{20,}"
    r"|pat-(?:na1|eu1)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}"
    r"|pat[A-Za-z0-9]{14}\.[0-9a-fA-F]{32,}"
    r"|dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}"
    r"|LTAI[A-Za-z0-9]{12,24}\b"
    r"|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{40,}"
    r"|ops_[A-Za-z0-9_-]{40,}"
    r"|bkua_[0-9a-fA-F]{32,}"
    r"|CCIPAT_[A-Za-z0-9_-]{20,}"
    r"|fw_[A-Za-z0-9]{20,}"
    r"|sgp_[0-9a-fA-F]{20,}"
    r"|sq[upab]_[0-9a-fA-F]{32,}"
    r"|AKCp[A-Za-z0-9]{40,}"
    r"|packagist_[0-9a-fA-F]{20,}"
    r"|FlyV1[ \t]+[A-Za-z0-9+/=_-]{20,}"
    r"|u\+[A-Za-z0-9_-]{18,}"
    r")"
)
_STANDALONE_TRIGGERS = (
    "_",
    "-",
    ".",
    ":AA",
    "1//",
    "eyJ",
    "gAAAAAB",
    "A3T",
    "AKIA",
    "ASIA",
    "AGPA",
    "AIDA",
    "AROA",
    "AIPA",
    "ANPA",
    "ANVA",
    "ABIA",
    "ACCA",
    "AIza",
    "ATATT",
    "ATCTT",
    "ATBB",
    "GR1348941",
    "LTAI",
    "AKCp",
    "cio",
    "dapi",
    "FlyV1",
    "u+",
    "SK",
    "AC",
)


def _is_placeholder(val: str) -> bool:
    return val == _REDACTED or (len(val) >= 3 and val.startswith("<") and val.endswith(">"))


def _peel_trailing_brackets(val: str) -> tuple[str, str]:
    trail = ""
    while val.endswith("]") and val.count("]") > val.count("["):
        val = val[:-1]
        trail += "]"
    return val, trail


def _strip_outer_quotes(val: str) -> tuple[str, str, str]:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[0], val[1:-1], val[-1]
    if val and val[0] in ('"', "'"):
        return val[0], val[1:], ""
    return "", val, ""


def _sub_der_b64(match: re.Match[str]) -> str:
    raw = match.group(0)
    compact = raw.replace("\r", "").replace("\n", "").replace("\\n", "")
    return _REDACTED if len(compact) >= 80 else raw


def _sub_webhook_suffix(match: re.Match[str]) -> str:
    prefix = match.group(1)
    tail, trail = _peel_trailing_brackets(match.group(2))
    if not tail or tail == _REDACTED:
        return match.group(0)
    return f"{prefix}{_REDACTED}{trail}"


def _sub_discord_webhook(match: re.Match[str]) -> str:
    prefix, wid = match.group(1), match.group(2)
    tok, trail = _peel_trailing_brackets(match.group(3))
    if wid == _REDACTED and tok == _REDACTED:
        return match.group(0)
    return f"{prefix}{_REDACTED}/{_REDACTED}{trail}"


def _sub_uri_scheme_user_pass(match: re.Match[str]) -> str:
    scheme, user, secret = match.group(1), match.group(2), match.group(3)
    if _is_placeholder(secret):
        return match.group(0)
    return f"{scheme}{user}:{_REDACTED}@"


def _sub_uri_scheme_user_only(match: re.Match[str]) -> str:
    scheme, user = match.group(1), match.group(2)
    if _is_placeholder(user):
        return match.group(0)
    if scheme.lower() in _SSH_SCHEMES and "%" not in user and _SIMPLE_USER_RE.fullmatch(user):
        return match.group(0)
    return f"{scheme}{_REDACTED}@"


def _redact_bare_at_uris(text: str) -> str:
    """Redact schemeless user:pass@host and pct-encoded user@host in strict O(N) time."""
    out: list[str] = []
    pos = 0
    length = len(text)
    search_from = 0
    while True:
        at = text.find("@", search_from)
        if at == -1:
            break
        left = at
        while left > pos and text[left - 1] not in _URI_STOP_CHARS:
            left -= 1
        # Only inspect schemeless authorities (not immediately preceded by '/' or ':' or '@').
        if left > 0 and text[left - 1] in ("/", ":", "@"):
            search_from = at + 1
            continue
        userinfo = text[left:at]
        if not userinfo:
            search_from = at + 1
            continue
        host_end = at + 1
        while host_end < length and text[host_end] in _URI_HOST_CHARS:
            host_end += 1
        if host_end == at + 1:
            search_from = at + 1
            continue
        # Optional :port and /path.
        end = host_end
        if end < length and text[end] == ":":
            port_end = end + 1
            while port_end < length and text[port_end].isdigit() and port_end - end <= 6:
                port_end += 1
            if port_end > end + 1:
                end = port_end
        has_slash = end < length and text[end] == "/"
        if has_slash:
            while end < length and text[end] not in _URI_PATH_STOP_CHARS:
                end += 1
        host_and_path = text[at + 1 : end]
        colon = userinfo.find(":")
        if colon != -1:
            user = userinfo[:colon]
            secret = userinfo[colon + 1 :]
            if (
                user
                and len(user) <= 64
                and secret
                and not _is_placeholder(secret)
                and not (user.lower() in _NON_CRED_BARE_USERS and "%" not in secret and not has_slash)
            ):
                out.append(text[pos:left])
                out.append(f"{user}:{_REDACTED}@{host_and_path}")
                pos = end
                search_from = end
                continue
        elif "%" in userinfo and not _is_placeholder(userinfo) and _PCT_HEX_RE.search(userinfo):
            out.append(text[pos:left])
            out.append(f"{_REDACTED}@{host_and_path}")
            pos = end
            search_from = end
            continue
        search_from = at + 1
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _sub_digest_standalone(match: re.Match[str]) -> str:
    prefix, params = match.group(1), match.group(2)
    lower_params = params.lower()
    if any(
        f"{k}=" in lower_params or f"{k} =" in lower_params or f"{k}\t=" in lower_params for k in _DIGEST_PARAM_KEYS
    ):
        return f"{prefix}{_REDACTED}"
    return match.group(0)


def _sub_digest_bare(match: re.Match[str]) -> str:
    prefix, tok = match.group(1), match.group(2)
    if _is_placeholder(tok):
        return match.group(0)
    if len(tok) >= 24 or any(ch.isdigit() for ch in tok):
        return f"{prefix}{_REDACTED}"
    return match.group(0)


def _sub_auth_header(match: re.Match[str]) -> str:
    prefix, scheme, sep, val = match.group(1), match.group(2), match.group(3), match.group(4)
    stripped = val.strip()
    if not stripped or _is_placeholder(stripped):
        return match.group(0)
    return f"{prefix}{scheme}{sep}{_REDACTED}"


def _sub_header_value(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    stripped = val.strip()
    if not stripped or _is_placeholder(stripped):
        return match.group(0)
    return f"{prefix}{_REDACTED}"


def _sub_auth_header_any(match: re.Match[str]) -> str:
    prefix, val = match.group(1), match.group(2)
    stripped = val.strip()
    if not stripped or _is_placeholder(stripped) or _AUTH_SCHEME_REDACTED_RE.fullmatch(stripped):
        return match.group(0)
    return f"{prefix}{_REDACTED}"


def _sub_bare_bearer(match: re.Match[str]) -> str:
    prefix = match.group(1)
    val, trail = _peel_trailing_brackets(match.group(2))
    if not val or _is_placeholder(val) or len(val) < 4 or val.lower() in _BEARER_PROSE_WORDS:
        return match.group(0)
    return f"{prefix}{_REDACTED}{trail}"


def _sub_cli_flag(match: re.Match[str]) -> str:
    flag, sep, raw_val = match.group(1), match.group(2), match.group(3)
    open_q, inner, close_q = _strip_outer_quotes(raw_val)
    if not inner or _is_placeholder(inner):
        return match.group(0)
    if sep and sep[0] in (" ", "\t") and not open_q and inner.lower() in _SAFE_CLI_TOKENS:
        return match.group(0)
    return f"{flag}{sep}{open_q}{_REDACTED}{close_q}"


def _sub_cli_flag_checked(match: re.Match[str]) -> str:
    flag = match.group(1)
    norm = flag.lstrip("-").lower().replace("_", "-")
    if norm not in _CLI_FLAG_NAMES:
        return match.group(0)
    return _sub_cli_flag(match)


def _sub_mysql_segment(match: re.Match[str]) -> str:
    return _MYSQL_PASS_FLAG_RE.sub(_sub_cli_flag, match.group(0))


def _sub_cli_user_colon(match: re.Match[str]) -> str:
    prefix, open_q, user, secret, close_q = match.groups()
    if not secret or _is_placeholder(secret):
        return match.group(0)
    return f"{prefix}{open_q}{user}:{_REDACTED}{close_q}"


_KV_EXACT_FAST = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "pw",
        "pass",
        "secret",
        "token",
        "auth",
        "pin",
        "otp",
        "totp",
        "hotp",
        "cvv",
        "cvc",
        "sig",
        "signature",
        "nonce",
        "cnonce",
        "opaque",
        "webhook",
        "credential",
        "credentials",
        "requirepass",
        "dsn",
        "jwt",
        "apikey",
        "consumerkey",
        "appsecret",
        "applicationsecret",
        "clientsecret",
        "ovh_consumer_key",
        "ovh_app_secret",
        "ovh_application_secret",
        "ovh_sig",
        "ovh_signature",
        "ovh_ck",
        "api_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "api_token",
        "client_secret",
        "private_key",
        "secret_key",
        "signing_secret",
    }
)


def _sub_kv(match: re.Match[str]) -> str:
    key_raw, key_name, sep, raw_val = match.group(1), match.group(2), match.group(3), match.group(4)
    key_lower = key_name.lower()
    if key_lower in _KV_EXACT_FAST:
        base_key = key_lower
    else:
        key_match = _KV_KEY_SUFFIX_RE.search(key_name)
        if key_match is None:
            return match.group(0)
        base_key = key_match.group(1).lower()
    open_q, inner, close_q = _strip_outer_quotes(raw_val)
    trail = ""
    if not open_q:
        inner, trail = _peel_trailing_brackets(inner)
    if not inner or _is_placeholder(inner):
        return match.group(0)
    if not open_q and base_key in _KV_LENIENT_KEYS and inner.lower() in _KV_STATUS_WORDS:
        return match.group(0)
    return f"{key_raw}{sep}{open_q}{_REDACTED}{close_q}{trail}"


def _sub_kv_pct(match: re.Match[str]) -> str:
    key_name, sep, raw_val = match.group(1), match.group(2), match.group(3)
    key_lower = key_name.lower()
    if key_lower in _KV_EXACT_FAST:
        base_key = key_lower
    else:
        key_match = _KV_KEY_SUFFIX_RE.search(key_name)
        if key_match is None:
            return match.group(0)
        base_key = key_match.group(1).lower()
    inner, trail = _peel_trailing_brackets(raw_val)
    if not inner or _is_placeholder(inner):
        return match.group(0)
    if base_key in _KV_LENIENT_KEYS and inner.lower() in _KV_STATUS_WORDS:
        return match.group(0)
    return f"{key_name}{sep}{_REDACTED}{trail}"


def _sub_enc_prefix(match: re.Match[str]) -> str:
    prefix = match.group(1)
    val, trail = _peel_trailing_brackets(match.group(2))
    if not val or _is_placeholder(val):
        return match.group(0)
    return f"{prefix}{_REDACTED}{trail}"


def _sub_enc_dollar(match: re.Match[str]) -> str:
    raw, trail = _peel_trailing_brackets(match.group(0))
    return f"{_REDACTED}{trail}" if raw else match.group(0)


def _coerce_text(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            return bytes(value).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return "<unprintable>"
    try:
        return str(value)
    except Exception:
        return "<unprintable>"


def _truncate_clean(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    suffix = "..."
    if limit <= len(suffix):
        return suffix[:limit]
    cut = limit - len(suffix)
    idx = text.rfind(_REDACTED, max(0, cut - len(_REDACTED) + 1), cut + len(_REDACTED))
    if idx != -1 and idx < cut < idx + len(_REDACTED):
        cut = idx
    return text[:cut].rstrip() + suffix


def sanitize_diagnostic(value: object, *, limit: int = MAX_DIAG_LEN) -> str:
    """Strip ANSI/control/invisible chars, redact secrets, collapse to one line, and bound."""
    text = _coerce_text(value)
    text = _PRE_CTRL_AND_INVISIBLE_RE.sub("", text)
    is_ascii = text.isascii()
    if "\r" in text or "\n" in text or not is_ascii:
        text = _LINE_SEP_RE.sub("\n", text)
    if "\x1b" in text or not is_ascii:
        text = _ANSI_ESC_RE.sub("", text)
    if "\x07" in text or "\x1b" in text or not is_ascii:
        text = _POST_CTRL_RE.sub("", text)
    if not is_ascii:
        text = _UNUSUAL_SPACE_RE.sub(" ", text)

    lower = text.lower()

    # Structural key blocks (before flattening newlines).
    if "----" in text:
        text = _PEM_BLOCK_RE.sub(_REDACTED, text)
        lower = text.lower()
    if (
        "putty-user-key-file-" in lower
        or "public-lines:" in lower
        or "private-lines:" in lower
        or "private-mac:" in lower
        or "argon2-salt:" in lower
    ):
        text = _PPK_FULL_RE.sub(_REDACTED, text)
        text = _PPK_LINES_BLOCK_RE.sub(_REDACTED, text)
        text = _PPK_FIELD_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED}", text)
        lower = text.lower()
    if "$ansible_vault;" in lower:
        text = _ANSIBLE_VAULT_RE.sub(_REDACTED, text)
        lower = text.lower()
    if "M" in text:
        text = _DER_PKCS8_B64_RE.sub(_sub_der_b64, text)
    if "3082" in lower:
        text = _DER_PKCS8_HEX_RE.sub(_REDACTED, text)

    # Webhooks & URIs.
    if "slack" in lower or "/services/" in text:
        text = _SLACK_WEBHOOK_RE.sub(_sub_webhook_suffix, text)
        text = _SLACK_REL_WEBHOOK_RE.sub(_sub_webhook_suffix, text)
    if "webhooks/" in lower:
        text = _DISCORD_WEBHOOK_RE.sub(_sub_discord_webhook, text)
        text = _DISCORD_REL_WEBHOOK_RE.sub(_sub_discord_webhook, text)
    if "@" in text:
        if "://" in text:
            text = _URI_SCHEME_USER_PASS_RE.sub(_sub_uri_scheme_user_pass, text)
            text = _URI_SCHEME_USER_PASS_SLASH_RE.sub(
                lambda m: (
                    m.group(0)
                    if _is_placeholder(m.group(3))
                    or ("." in m.group(2) and "/" in m.group(3) and m.group(3).split("/", 1)[0].isdigit())
                    else f"{m.group(1)}{m.group(2)}:{_REDACTED}@"
                ),
                text,
            )
            text = _URI_SCHEME_USER_ONLY_RE.sub(_sub_uri_scheme_user_only, text)
        if "//" in text:
            text = _URI_SCHEMEREL_USER_PASS_RE.sub(_sub_uri_scheme_user_pass, text)
            text = _URI_SCHEMEREL_USER_ONLY_RE.sub(_sub_uri_scheme_user_only, text)
        if ":" in text or "%" in text:
            text = _redact_bare_at_uris(text)
        lower = text.lower()

    # Digest auth before generic auth headers so quoted Digest params are consumed whole.
    if "digest" in lower:
        text = _DIGEST_STANDALONE_RE.sub(_sub_digest_standalone, text)
        text = _DIGEST_BARE_RE.sub(_sub_digest_bare, text)
    if "authorization" in lower:
        text = _AUTH_HEADER_RE.sub(_sub_auth_header, text)
        text = _AUTH_HEADER_ANY_RE.sub(_sub_auth_header_any, text)
    if "www-authenticate" in lower:
        text = _WWW_AUTH_DIGEST_RE.sub(_sub_header_value, text)
    if "cookie" in lower:
        text = _COOKIE_HEADER_RE.sub(_sub_header_value, text)
    if (
        "x-" in lower
        or "private-token" in lower
        or "api-key" in lower
        or "auth-token" in lower
        or "extraheader" in lower
    ):
        text = _SENSITIVE_HEADER_RE.sub(_sub_header_value, text)
    if "bearer" in lower:
        text = _BARE_BEARER_RE.sub(_sub_bare_bearer, text)

    # CLI flags & KV/env/JSON/query assignments.
    if "-" in text and (" " in text or "\t" in text or "=" in text or ":" in text):
        if "-pass" in lower:
            text = _OPENSSL_PASS_RE.sub(
                lambda m: m.group(0) if _is_placeholder(m.group(2)) else f"{m.group(1)}{_REDACTED}",
                text,
            )
        if "sshpass" in lower or "redis-cli" in lower:
            text = _CLI_SHORT_TOOL_RE.sub(_sub_cli_flag, text)
        if "mysql" in lower or "mariadb" in lower:
            text = _MYSQL_SEG_RE.sub(_sub_mysql_segment, text)
        if ":" in text and ("-u" in lower or "--user" in lower or "--proxy-user" in lower):
            text = _CLI_USER_COLON_RE.sub(_sub_cli_user_colon, text)
        text = _CLI_FLAG_RE.sub(_sub_cli_flag_checked, text)
        lower = text.lower()
    if ("=" in text or ":" in text) and any(kw in lower for kw in _KV_FAST_SUBSTRINGS):
        text = _KV_RE.sub(_sub_kv, text)
        lower = text.lower()
    if "%3" in lower and any(kw in lower for kw in _KV_FAST_SUBSTRINGS):
        text = _KV_PCT_RE.sub(_sub_kv_pct, text)
        lower = text.lower()

    # Encrypted wrappers & standalone token formats.
    if "enc" in lower or "vault:" in lower:
        text = _ENC_PREFIX_RE.sub(_sub_enc_prefix, text)
        text = _ENC_DOLLAR_RE.sub(_sub_enc_dollar, text)
        text = _ENC_SOPS_JASYPT_RE.sub(_REDACTED, text)
    if "age-secret-key-" in lower:
        text = _AGE_SECRET_RE.sub(_REDACTED, text)
    if "$" in text:
        text = _DOLLAR_SECRET_RE.sub(_REDACTED, text)
    if "%5f" in lower or "%2d" in lower:
        text = _PCT_TOKEN_RE.sub(_REDACTED, text)
    if text.count(".") >= 2:
        text = _DISCORD_BOT_RE.sub(_REDACTED, text)
    if any(trig in text for trig in _STANDALONE_TRIGGERS):
        text = _STANDALONE_TOKEN_RE.sub(_REDACTED, text)

    if "\t" in text or "\n" in text or "  " in text:
        text = _WHITESPACE_RUN_RE.sub(" ", text).strip()
    else:
        text = text.strip()
    return _truncate_clean(text, limit)


# ---------------------------------------------------------------------------
# Input validation & CLI entry point
# ---------------------------------------------------------------------------
def _usage_text() -> str:
    return (
        f"usage: grant_shizuku.py <host-or-serial> [package]\n  default package: {sanitize_diagnostic(DEFAULT_PKG)}\n"
    )


def _has_bad_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if ch.isspace() or code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _validate_target(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if not raw or len(raw) > _MAX_TARGET_LEN or raw.startswith("-") or _has_bad_char(raw):
        return None
    return raw


def _validate_pkg(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if not raw or len(raw) > _MAX_PKG_LEN or raw.startswith("-") or _has_bad_char(raw):
        return None
    if _PKG_RE.fullmatch(raw) is None:
        return None
    return raw


def _validate_perm(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if not raw or len(raw) > _MAX_PKG_LEN or raw.startswith("-") or _has_bad_char(raw):
        return None
    return raw


def _parse_positive_uid(raw: object) -> str | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        if 0 < raw < _MAX_UID_INT:
            return str(raw)
        return None
    if isinstance(raw, str):
        if not raw or len(raw) > _MAX_UID_LEN or _UID_RE.fullmatch(raw) is None:
            return None
        parsed = int(raw)
        if parsed > 0:
            return str(parsed)
    return None


def _validate_argv(raw_argv: object) -> tuple[str, str] | None:
    if isinstance(raw_argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(raw_argv, Sequence):
        sys.stderr.write(_usage_text())
        return None
    try:
        args = list(raw_argv)
    except (TypeError, ValueError, RuntimeError):
        sys.stderr.write(_usage_text())
        return None
    if not args:
        sys.stderr.write(_usage_text())
        return None
    if len(args) > 2:
        sys.stderr.write(f"ERROR: expected 1 or 2 arguments, got {len(args)}\n{_usage_text()}")
        return None

    target_raw = args[0]
    target = _validate_target(target_raw)
    if target is None:
        detail = (
            sanitize_diagnostic(target_raw)
            if isinstance(target_raw, str)
            else sanitize_diagnostic(type(target_raw).__name__)
        )
        sys.stderr.write(f"ERROR: invalid target: {detail}\n")
        return None

    pkg_raw = args[1] if len(args) > 1 else DEFAULT_PKG
    pkg = _validate_pkg(pkg_raw)
    if pkg is None:
        detail = (
            sanitize_diagnostic(pkg_raw) if isinstance(pkg_raw, str) else sanitize_diagnostic(type(pkg_raw).__name__)
        )
        sys.stderr.write(f"ERROR: invalid package: {detail}\n")
        return None

    return target, pkg


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv: object = sys.argv[1:] if argv is None else argv
    parsed = _validate_argv(raw_argv)
    if parsed is None:
        return 2
    target, pkg = parsed

    perm = _validate_perm(SHIZUKU_PERM)
    if perm is None:
        sys.stderr.write("ERROR: invalid permission configuration\n")
        return 2

    safe_pkg = sanitize_diagnostic(pkg)
    safe_perm = sanitize_diagnostic(perm)
    safe_input_target = sanitize_diagnostic(target)

    try:
        shell = dev.PrivShell(target)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: failed to initialize shell for {safe_input_target}: {sanitize_diagnostic(exc)}\n")
        return 1
    if shell is None:
        sys.stderr.write(f"ERROR: failed to initialize shell for {safe_input_target}\n")
        return 1

    try:
        shell_target_raw: object = getattr(shell, "target", target)
    except _SHELL_ERRORS:
        shell_target_raw = target
    safe_target = sanitize_diagnostic(
        shell_target_raw if shell_target_raw is not None and shell_target_raw != "" else target
    )

    try:
        uid_raw: object = shell.app_uid(pkg)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: could not resolve uid for {safe_pkg}: {sanitize_diagnostic(exc)}\n")
        return 1
    uid = _parse_positive_uid(uid_raw)
    if uid is None:
        if uid_raw in (None, ""):
            sys.stderr.write(f"ERROR: could not resolve uid for {safe_pkg}\n")
        else:
            sys.stderr.write(f"ERROR: could not resolve uid for {safe_pkg}: {sanitize_diagnostic(uid_raw)}\n")
        return 1
    safe_uid = sanitize_diagnostic(uid)

    try:
        granted_raw: object = shell.is_permission_granted(pkg, perm)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: failed to check permission for {safe_pkg}: {sanitize_diagnostic(exc)}\n")
        return 1
    if not isinstance(granted_raw, bool):
        sys.stderr.write(f"ERROR: malformed permission status for {safe_pkg}: {sanitize_diagnostic(granted_raw)}\n")
        return 1
    if granted_raw:
        print(f"Shizuku: {safe_pkg} (uid={safe_uid}) already granted on {safe_target}")
        return 0

    grant_cmd = f"pm grant {shlex.quote(pkg)} {shlex.quote(perm)}"
    try:
        sh_result: object = shell.sh(grant_cmd)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: {sanitize_diagnostic(exc)}\n")
        return 1
    if not isinstance(sh_result, tuple) or len(sh_result) != 2:
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: malformed shell result\n")
        return 1
    rc_raw, out_raw = sh_result
    if not isinstance(rc_raw, int) or isinstance(rc_raw, bool):
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: malformed return code\n")
        return 1
    if out_raw is not None and not isinstance(out_raw, (str, bytes, bytearray)):
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: malformed shell output\n")
        return 1
    if rc_raw != 0:
        safe_out = sanitize_diagnostic("" if out_raw is None else out_raw)
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: {safe_out}\n")
        return 1

    try:
        restart_result: object = shell.restart_shizuku_if_running()
    except _SHELL_ERRORS as exc:
        print(
            f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart failed: "
            f"{sanitize_diagnostic(exc)}"
        )
        print("      grant will only take effect on the next natural restart")
        return 1
    if not isinstance(restart_result, tuple) or len(restart_result) != 2:
        print(f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart returned malformed status")
        print("      grant will only take effect on the next natural restart")
        return 1
    attempted_raw, restart_ok_raw = restart_result
    if not isinstance(attempted_raw, bool) or not isinstance(restart_ok_raw, bool):
        print(f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart returned malformed status")
        print("      grant will only take effect on the next natural restart")
        return 1
    if attempted_raw and not restart_ok_raw:
        print(f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart failed")
        print("      grant will only take effect on the next natural restart")
        return 1

    print(
        f"Shizuku: allowed {safe_pkg} (uid={safe_uid}) on {safe_target}"
        + (" (restarted server)" if attempted_raw else "")
    )
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        sys.exit(130)
    sys.exit(exit_code)
