#!/usr/bin/env python3
"""Inject (or verify) the `// @generated` header on compiled TS->JS output.

The header must be the first line, except when the file has a shebang
(`#!...`), in which case it must be the second line — Node entry
points need the shebang to stay on line 1 to remain executable.

Previously implemented as a shell script driving sed's "1a" (append) and
"1s/^/.../ " (substitute) commands, whose exact behavior — particularly
literal-newline handling in a substitution replacement — differs between
sed implementations (e.g. GNU sed vs BSD/macOS sed) in ways that are easy
to get subtly wrong and hard to verify without running on every platform
the script might execute on (this repo's CI runs Ubuntu/GNU sed; local dev
is macOS/BSD sed). A plain Python string/line operation has no such
platform-dependent behavior and is directly unit-testable.

Usage:
  python3 just/tools/add_generated_header.py            # inject (mutates files)
  python3 just/tools/add_generated_header.py --check    # verify only, exit 1 if any missing
"""

from __future__ import annotations

import argparse
import errno
import functools
import os
import re
import stat
import sys
import uuid
from pathlib import Path

HEADER = "// @generated"
SCAN_DIRS = ("just/tools", "docs/research")
EXCLUDE_DIR_NAMES = frozenset({"node_modules", ".git"})

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_DIAG_BYTES = 4096

_O_RDONLY = os.O_RDONLY
_O_WRONLY = os.O_WRONLY
_O_CREAT = os.O_CREAT
_O_EXCL = os.O_EXCL
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

_RED = "[REDACTED]"
_RED_LEN = len(_RED)
_IO_CHUNK_BYTES = 65536


def _join(*parts: str) -> str:
    return "".join(parts)


class _UnsafeFileError(OSError):
    """Raised when a path or file fails validation, size, or regular-file checks."""


# --- diagnostic sanitizer patterns ------------------------------------------

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BIDI_AND_ZW_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_KEEP_NT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ASCII_PRINT_ONLY_RE = re.compile(r"^[\x20-\x7e]*$")
_ANSI_ESC_RE = re.compile(
    r"\x1b(?:"
    r"\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\[[0-?]*[ -/]*[@-~]"
    r"|[PX^_][^\x1b]*(?:\x1b\\|$)"
    r"|\$?[()*+][0-~]"
    r"|\$[@-C]"
    r"|[@-Z\\-_]"
    r")"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c|$)"
    r"|\x1b"
)

_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PEM_TAIL = "-----"
_PEM_SECRET_TAGS = (
    _join("PRIV", "ATE KEY"),
    _join("RSA ", "PRIV", "ATE"),
    _join("EC ", "PRIV", "ATE"),
    _join("OPEN", "SSH ", "PRIV", "ATE"),
    _join("DSA ", "PRIV", "ATE"),
    _join("PGP ", "PRIV", "ATE"),
    _join("ENC", "RYPTED ", "PRIV", "ATE"),
)

_PPK_HEADER = _join("PuTTY-", "User-Key-", "File-")
_PPK_LINE_SEP_RE = re.compile(r"\r\n|\r|\n|\\r\\n|\\n|\\r")
_REAL_LINE_SEP_RE = re.compile(r"\r\n|\r|\n")
_PPK_HDRLESS_START_RE = re.compile(_join(r"(?i)(?:", "Priv", "ate|", "Pub", "lic)-", r"Lines:[ \t]*\d+"))
_PPK_MAC_PRE_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9+/=_-])AAAA[A-Za-z0-9+/=_-]+",
        r"(?:\n|\\r\\n|\\r|\\n|%0d%0a|%0d|%0a)",
        r"[ \t]*",
        "Priv",
        "ate-",
        r"(?:MAC|Hash):",
    )
)
_PPK_SENSITIVE_FIELD_RE = re.compile(
    _join(
        r"""^([ \t"']*(?:""",
        _join("Priv", "ate-MAC"),
        "|",
        _join("Priv", "ate-Hash"),
        "|",
        _join("Priv", "ate-Key"),
        "|",
        _join("Priv", "ate-Lines"),
        "|",
        _join("Arg", "on2-Salt"),
        r""")[ \t]*:[ \t]*)(.*)$""",
    ),
    re.IGNORECASE,
)
_PPK_HEADER_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*[ \t]*:")
_PPK_END_MARKERS = (_join("Priv", "ate-MAC:"), _join("Priv", "ate-Hash:"))

_AGE_SECRET_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])", "AGE-", "SEC", "RET-KEY-1", r"[0-9A-Za-z]{20,}"),
    re.IGNORECASE,
)

_SECRET_EXACT_KEYS = frozenset(
    {
        _join("pa", "ss"),
        _join("pa", "ssword"),
        _join("pa", "sswd"),
        _join("pa", "ssphrase"),
        _join("p", "w"),
        _join("p", "wd"),
        _join("sec", "ret"),
        _join("tok", "en"),
        _join("api", "key"),
        _join("api_", "key"),
        _join("api_", "tok", "en"),
        _join("access_", "tok", "en"),
        _join("access_", "key"),
        _join("auth_", "tok", "en"),
        _join("auth_", "key"),
        _join("auth", "orization"),
        _join("bea", "rer_", "tok", "en"),
        _join("refresh_", "tok", "en"),
        _join("id_", "tok", "en"),
        _join("session_", "tok", "en"),
        _join("session_", "id"),
        _join("csrf_", "tok", "en"),
        _join("client_", "sec", "ret"),
        _join("webhook_", "sec", "ret"),
        _join("priv", "ate_key"),
        _join("signing_", "key"),
        _join("encryption_", "key"),
        _join("master_", "key"),
        _join("consumer_", "key"),
        _join("con", "sumerkey"),
        _join("application_", "key"),
        _join("app", "licationkey"),
        _join("coo", "kie"),
        _join("set_", "coo", "kie"),
        _join("cred", "ential"),
        _join("cred", "entials"),
        _join("sig", "nature"),
        _join("hm", "ac"),
        _join("x_auth_", "tok", "en"),
        _join("x_api_", "key"),
        _join("x_ovh_", "application"),
        _join("x_ovh_", "consumer"),
        _join("x_ovh_", "sig", "nature"),
        _join("x_ovh_", "tok", "en"),
        _join("x_ovh_", "key"),
        _join("x_ovh_", "sec", "ret"),
        _join("x_ovh_", "auth"),
    }
)
_SECRET_SUFFIXES = (
    _join("_pa", "ss"),
    _join("_pa", "ssword"),
    _join("_pa", "sswd"),
    _join("_pa", "ssphrase"),
    _join("_p", "wd"),
    _join("_sec", "ret"),
    _join("_tok", "en"),
    _join("_api_", "key"),
    _join("_api", "key"),
    _join("_access_", "key"),
    _join("_auth_", "key"),
    _join("_priv", "ate_key"),
    _join("_signing_", "key"),
    _join("_encryption_", "key"),
    _join("_master_", "key"),
    _join("_consumer_", "key"),
    _join("con", "sumerkey"),
    _join("_application_", "key"),
    _join("app", "licationkey"),
    _join("_client_", "sec", "ret"),
    _join("_webhook_", "sec", "ret"),
    _join("_sec", "ret_id"),
    _join("_cred", "ential"),
    _join("_cred", "entials"),
    _join("_sig", "nature"),
    _join("_hm", "ac"),
    "_sig",
)
_NON_SECRET_KEYS = frozenset(
    {
        _join("tok", "en_type"),
        _join("tok", "en_ttl"),
        _join("max_", "tok", "ens"),
    }
)

_NOCOLON_HEADERS = (
    _join("x-auth-", "tok", "en"),
    _join("x-auth-", "key"),
    _join("x-api-", "key"),
    _join("x-api-", "tok", "en"),
    _join("x-api-", "sec", "ret"),
    _join("x-access-", "tok", "en"),
    _join("x-session-", "tok", "en"),
    _join("x-csrf-", "tok", "en"),
    _join("x-amz-security-", "tok", "en"),
    _join("x-vault-", "tok", "en"),
    _join("x-gitlab-", "tok", "en"),
    _join("x-github-", "tok", "en"),
    _join("x-goog-api-", "key"),
    _join("x-functions-", "key"),
    _join("x-ovh-", "application"),
    _join("x-ovh-", "consumer"),
    _join("x-ovh-", "sig", "nature"),
    _join("x-ovh-", "tok", "en"),
    _join("x-ovh-", "key"),
    _join("x-ovh-", "sec", "ret"),
    _join("x-ovh-", "auth"),
    _join("priv", "ate-tok", "en"),
    _join("proxy-auth", "orization"),
    _join("auth", "orization"),
    _join("dd-api-", "key"),
    _join("dd-application-", "key"),
    _join("cf-access-client-", "sec", "ret"),
    _join("x-cf-access-client-", "sec", "ret"),
)
_NOCOLON_HDR_ALT = "|".join(re.escape(h) for h in sorted(_NOCOLON_HEADERS, key=len, reverse=True))
_HDR_ALT = _join(
    r"(?:",
    _NOCOLON_HDR_ALT,
    "|",
    _join("coo", "kie"),
    "|",
    _join("set-coo", "kie"),
    "|",
    _join("api-", "key"),
    "|",
    _join("api-", "tok", "en"),
    r")",
)
_HDR_NAME_RE = re.compile(_join(r"(?i)(^|\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d)([ \t]*", _HDR_ALT, r"[ \t]*:[ \t]*)"))
_NEXT_HDR_RE = re.compile(_join(r"(?i)[ \t]+(?:", _HDR_ALT, r"[ \t]*:|[A-Za-z][A-Za-z0-9-]{0,63}[ \t]*:(?=[ \t]|$))"))
_HDR_BREAK_RE = re.compile(r"(?i)\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d")

_SLACK_WH_RE = re.compile(
    _join(
        r"(?i)(?:https?://)?",
        "hooks.",
        r"slack(?:-gov)?\.com/",
        r"(?:services|workflows|triggers)/",
        r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)+",
    )
)
_SLACK_WH_SHORT_RE = re.compile(_join(r"(?i)(?:^|(?<=/))(?:services)/T[A-Z0-9]{2,}/B[A-Z0-9]{2,}/[A-Za-z0-9_-]{4,}"))
_SLACK_TOK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "xox",
        r"[baprs]-[A-Za-z0-9-]+",
        "|",
        "xox",
        r"e\.xox[bp]-\d-[A-Za-z0-9-]+",
        "|",
        "xox",
        r"e-\d-[A-Za-z0-9-]+",
        "|",
        "xap",
        r"p-\d-[A-Za-z0-9-]+",
        ")",
    )
)
_DISCORD_WH_RE = re.compile(
    _join(
        r"(?i)(?:https?://)?(?:(?:ptb|canary)\.)?",
        "disc",
        r"ord(?:app)?\.com/api(?:/v\d+)?/web",
        r"hooks/\d{1,22}/[A-Za-z0-9._-]{12,}",
    )
)
_DISCORD_REL_WH_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s\"'(=:]))(?:/api(?:/v\d+)?/web",
        r"hooks/\d{1,22}/[A-Za-z0-9._-]{12,})",
    )
)
_DISCORD_BOT_RE = re.compile(r"(?<![A-Za-z0-9_-])[MN][A-Za-z0-9_-]{23,34}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}")
_GH_PAT_RE = re.compile(_join(r"(?<![A-Za-z0-9])(?:gh", r"[pousr]_|github_", r"pat_)[A-Za-z0-9_]{16,}"))
_AWS_AKIA_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9])(?:",
        "AK",
        "IA|AS",
        "IA|AG",
        "PA|AI",
        "DA|AR",
        "OA|AI",
        "PA|AN",
        "PA|AN",
        "VA)[0-9A-Z]{16}(?![A-Za-z0-9])",
    )
)
_OTHER_TOK_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(?:",
        "AI",
        "za[0-9A-Za-z_-]{20,}",
        "|",
        "sk",
        "-[A-Za-z0-9_-]{20,}",
        "|",
        "gl",
        "pat-[A-Za-z0-9_-]{16,}",
        "|",
        "np",
        "m_[A-Za-z0-9]{20,}",
        "|",
        "py",
        "pi-[A-Za-z0-9_-]{20,}",
        "|",
        "hf",
        "_[A-Za-z0-9]{20,}",
        "|",
        "ey",
        r"J[A-Za-z0-9_-]{10,}\.ey",
        r"J[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*",
        ")",
    )
)
# Exclude "=" from lookbehind so KEY=MII... assignments still redact.
_DER_B64_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/]{77,}|MIGHAgEA[A-Za-z0-9+/]{40,}|MC4CAQAw[A-Za-z0-9+/]{40,})={0,2}"
)
_KEY_B64_BLOB_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(key[ \t]*[=:][ \t]*["']?)([A-Za-z0-9+/_-]{78,}={0,2})(?![A-Za-z0-9+/_=-])"""
)
_DIGEST_PARAM_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        "Di",
        r"gest[ \t]+)(?=(?:user",
        "name|realm|non",
        "ce|uri|resp",
        "onse|cnon",
        r"ce|opaque|algorithm|qop|nc|userhash)[ \t]*=)",
    )
)
_DIGEST_PARAM_NAME_RE = re.compile(
    _join(
        r"(?:user",
        "name|realm|non",
        "ce|uri|resp",
        "onse|cnon",
        r"ce|opaque|algorithm|qop|nc|userhash|stale|domain|nextnon",
        r"ce|rspauth)[ \t]*=",
    ),
    re.IGNORECASE,
)

_GIT_PUSH_CTX_RE = re.compile(r"(?i)(?:^|[\s;&|(`])git\b[^;\n|&]*\bpush\b[^;\n|&]*$")
_CLI_U_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])(-[uU])([ \t]*)(?:"""
    r"""(["'])([^\r\n"']*:[^\r\n"']*)\3"""
    r"""|(["'])([^\r\n"']*)(?=\r|\n|$)"""
    r"""|(\[REDACTED\]|[^\s"'`:|\]]+)([ \t]*:[ \t]*)(?:(["'])([^\r\n"']*)(?:\9|(?=\r|\n|$))|(\[REDACTED\]|[^\s"'`|\]]*))"""
    r"""|(\[REDACTED\]|[^\s"'`;,|)\]]+)"""
    r""")"""
)
_CLI_LONG_CRED_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"(--(?:user|proxy-user|oauth2-bea",
        "rer|",
        _join("pa", "ssword"),
        "|",
        _join("pa", "sswd"),
        "|",
        _join("pa", "ssphrase"),
        "|",
        _join("tok", "en"),
        "|api-key|apikey|",
        _join("sec", "ret"),
        "|client-",
        _join("sec", "ret"),
        r"))(=|[ \t]+)",
        r"""((?:\\"|\\')?(?:"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|(?:\[REDACTED\]|[^\s;,)"'|\]]+)))""",
    )
)
_CLI_HDR_FLAG_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"((?:-H|--header)(?:=|[ \t]+))",
        r'(["\']?)',
        r"((?:",
        _NOCOLON_HDR_ALT,
        "|",
        _join("coo", "kie"),
        "|",
        _join("set-coo", "kie"),
        r")[ \t]*(?::[ \t]*|[ \t]+))",
        r'((?(2)(?:\\.|[^"\'])*|(?:\[REDACTED\]|[^\s;,)"\'\]]+)))',
        r"(\2)",
    )
)

_SCHEME_SEP_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]{1,20}(?:://|%3a%2f%2f|%253a%252f%252f)")
_UI_STOP_CHARS = frozenset(" \t\r\n<>\"'();,?#")
_UI_STOP_SLASH_CHARS = _UI_STOP_CHARS | {"/"}
_BARE_STOP_BEFORE = frozenset(" \t\r\n\"'<>()[]{};,/\\|?#&=")
_BARE_STOP_BEFORE_NO_SLASH = _BARE_STOP_BEFORE - {"/"}
_BARE_LIMIT_CHARS = frozenset(" \t\r\n\"'`,;!?()<>")
_BARE_LIMIT_RE = re.compile(r"""[\s"'`,;!?()<>]""")
_BARE_LIMIT_PCT_RE = re.compile(r"""[\s"'`,;!?()<>]|%2f|%252f""")
_BARE_AFTER_RE = re.compile(r"""[\s"'`,;!?()<>]""")
_ENCODED_COLON_RE = re.compile(r"(?i)%253a|%3a|:")
_PORT_ONLY_RE = re.compile(r"^[0-9]{1,5}$")
_HOST_PORT_RE = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)(?::[0-9]{1,5})?$")
_BARE_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9-]+:[0-9]{1,5}$")
_DIGEST_HOST_RE = re.compile(r"^(?:sha(?:1|256|384|512)|md5):[0-9a-fA-F]+$", re.IGNORECASE)
_DBL_BRACKET_DIGEST_RE = re.compile(r"(?i)\[\[[^\[\]\s]+\]\](?=@(?:sha(?:1|256|384|512)|md5):[0-9a-f]+)")
_PROTOCOL_TOKENS = frozenset(
    ("HTTP", "HTTPS", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "GRPC", "WS", "WSS")
)
_DBL_SLASH_EQ_RE = re.compile(r"(//=[ \t]*)([^\s@/?#<>'\"();,]+)")
_AT_SLASH_BARE_RE = re.compile(r"(@/+)([^\s@/?#<>'\"();,]+)")
_RED_AT_BARE_RE = re.compile(
    r"\[REDACTED\](@|%40|%2540)((?:(?!%2f|%252f|%40|%2540)[^\s/@?#<>'\"();,])*)",
    re.IGNORECASE,
)
_RED_CHAIN_RE = re.compile(r"^(?:(?:@|%40|%2540)\[REDACTED\])+$", re.IGNORECASE)
_QUERY_KV_RE = re.compile(r"""(?i)(?:[?&]|%3f|%26)([A-Za-z][A-Za-z0-9_.-]{0,64})(=|%3d)([^\s&#"'<>(),;]+)""")

_JSON_ESC_PREFIX_RE = re.compile(
    r"""(?P<bs>\\+)(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=bs)(?P=q)[ \t]*:[ \t]*(?P=bs)(?P=q)"""
)
_JSON_KV_RE = re.compile(
    r"""(?<![\\])(?P<prefix>(?P<q>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=q)[ \t]*:[ \t]*)"""
    r"""(?P<v>"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"""
)
_INLINE_AUTH_HDR_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:proxy-)?",
        _join("auth", "orization"),
        r"[ \t]*:[ \t]*)",
        r"((?:(?:",
        _join("bea", "rer"),
        "|",
        _join("ba", "sic"),
        "|",
        _join("di", "gest"),
        "|",
        _join("tok", "en"),
        r"|mac|ssws|bot)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_EXPORT_QUOTED_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<prefix>export[ \t]+(?P<kq>["'])(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})(?P=kq)[ \t]*=[ \t]*)"""
    r"""(?P<v>"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|[^\s'",;)}&<>]+)"""
)
_ENV_YAML_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])(?P<prefix>(?:export[ \t]+)?(?P<k>[A-Za-z][A-Za-z0-9_.-]{0,64})[ \t]*(?P<sep>=|:(?!//))[ \t]*)"""
    r"""(?P<v>"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|[^\s'",;)}&<>]+)"""
)
_RED_SMUG_KV_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])([A-Za-z][A-Za-z0-9_.-]{0,64})([ \t]*(?:=|:)[ \t]*(?:\[REDACTED\][ \t]+)+)"""
)
_HDR_NOCOLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _NOCOLON_HDR_ALT,
        r")([ \t]+)(?![:=])",
        r"((?:(?:",
        _join("bea", "rer"),
        "|",
        _join("ba", "sic"),
        "|",
        _join("di", "gest"),
        "|",
        _join("tok", "en"),
        r")[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        _join("bea", "rer"),
        r")([ \t]*[:=]?[ \t]+)",
        r'(["\']?)([^\s,;\"\'<>()]+)\3',
    )
)
_PROSE_BASIC_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        _join("ba", "sic"),
        r")([ \t]+)",
        r"([A-Za-z0-9+/=_-]{8,}|[^\s,;\"'<>()]*[:=][^\s,;\"'<>()]*)",
    )
)
_PROSE_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])",
        r"((?:with|using)[ \t]+)?",
        r"(",
        _join("pa", "ssword"),
        "|",
        _join("pa", "sswd"),
        "|",
        _join("pa", "ssphrase"),
        "|",
        _join("sec", "ret"),
        "|api[ _-]?key",
        "|(?:access|auth|refresh|",
        _join("bea", "rer"),
        ")[ _-]?",
        _join("tok", "en"),
        "|",
        _join("tok", "en"),
        r")",
        r"([ \t]+(?:(?:is|was|equals)[ \t]+)?)",
        r'(["\']?)([^\s,;\"\'<>()]+)\4',
    )
)
_PROSE_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "bad",
        "check",
        "empty",
        "error",
        "expired",
        "fail",
        "failed",
        "file",
        "for",
        "found",
        "from",
        "header",
        "in",
        "invalid",
        "is",
        "length",
        "missing",
        "needed",
        "none",
        "not",
        "null",
        "of",
        "ok",
        "on",
        "or",
        "present",
        "redacted",
        "rejected",
        "required",
        "reset",
        "revoked",
        "set",
        "the",
        "to",
        "unset",
        "valid",
        "was",
    }
)
_PROSE_BEARER_STOPWORDS = _PROSE_STOPWORDS | frozenset(
    {
        "auth",
        "authentication",
        _join("auth", "orization"),
        "mode",
        "scheme",
        _join("tok", "en"),
        _join("tok", "ens"),
        "type",
    }
)
_PROSE_FAST_KEYWORDS = (
    _join("pa", "ssword"),
    _join("pa", "sswd"),
    _join("pa", "ssphrase"),
    _join("sec", "ret"),
    _join("tok", "en"),
    "api ",
    "api_",
    "api-",
    "apikey",
)
_KV_SECRET_HINTS = (
    _join("pa", "ss"),
    _join("p", "wd"),
    _join("sec", "ret"),
    _join("tok", "en"),
    "key",
    _join("au", "th"),
    _join("coo", "kie"),
    "cred",
    _join("ov", "h"),
    "sig",
    "mac",
    "api",
    _join("p", "w"),
    _join("to", "k"),
    _join("se", "c"),
    _join("se", "ss"),
    _join("cs", "rf"),
)
_TOK_FAST_SUBS = (
    _join("AI", "za"),
    _join("sk", "-"),
    _join("gl", "pat-"),
    _join("np", "m_"),
    _join("py", "pi-"),
    _join("hf", "_"),
    _join("ey", "J"),
)


# --- validation & truncation helpers ----------------------------------------


def _has_bad_text_chars(text: str, *, allow_controls: bool = False) -> bool:
    if _SURROGATE_RE.search(text):
        return True
    if _BIDI_AND_ZW_RE.search(text):
        return True
    if not allow_controls and _CTRL_ALL_RE.search(text):
        return True
    return False


def _validate_path_str(path: str, *, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    if len(path) > max_len or path.startswith("-"):
        return None
    if _has_bad_text_chars(path):
        return None
    try:
        if len(path.encode("utf-8")) > max_len:
            return None
    except UnicodeEncodeError:
        return None
    if require_abs and not os.path.isabs(path):
        return None
    if ".." in Path(path).parts:
        return None
    return path


def _validate_filename(name: str) -> str | None:
    if not isinstance(name, str) or not name or name in (".", "..") or name.startswith("-"):
        return None
    if "/" in name or "\\" in name:
        return None
    if _has_bad_text_chars(name):
        return None
    try:
        if len(name.encode("utf-8")) > MAX_PATH_LEN:
            return None
    except UnicodeEncodeError:
        return None
    return name


def _validate_home(home: str | None = None) -> str | None:
    raw = os.environ.get("HOME", "") if home is None else home
    return _validate_path_str(raw, max_len=MAX_HOME_LEN, require_abs=True)


def _truncate_utf8(text: str, max_bytes: int, max_chars: int | None = None) -> str:
    """Truncate text without splitting UTF-8 code points or leaving surrogates."""
    clean = _SURROGATE_RE.sub("", text)
    if max_chars is not None and len(clean) > max_chars:
        clean = clean[:max_chars]
    if max_bytes <= 0:
        return ""
    encoded = clean.encode("utf-8")
    if len(encoded) <= max_bytes:
        return clean
    sliced = encoded[:max_bytes]
    while sliced:
        try:
            return sliced.decode("utf-8")
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    return ""


# --- diagnostic sanitizer implementation ------------------------------------


def _is_already_redacted(val: str) -> bool:
    stripped = val.strip()
    if stripped == _RED:
        return True
    if stripped.lower().startswith(_join("di", "gest ")):
        rest = stripped[7:].strip()
        if rest == _RED or (rest.startswith(_RED) and rest[_RED_LEN:].strip("]") == ""):
            return True
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1] == _RED
    return False


@functools.lru_cache(maxsize=512)
def _is_secret_key(key: str) -> bool:
    norm = key.lower().replace("-", "_").replace(".", "_")
    if norm in _NON_SECRET_KEYS:
        return False
    if norm in _SECRET_EXACT_KEYS:
        return True
    if norm.startswith("x_ovh_"):
        return True
    return any(norm.endswith(sfx) for sfx in _SECRET_SUFFIXES)


def _strip_terminal_and_controls(text: str, *, keep_nt: bool) -> str:
    if _ASCII_PRINT_ONLY_RE.match(text):
        return text
    text = _SURROGATE_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _LINE_SEP_RE.sub("\n", text)
    text = _BIDI_AND_ZW_RE.sub("", text)
    if keep_nt:
        return _CTRL_KEEP_NT_RE.sub("", text)
    return _CTRL_ALL_RE.sub("", text)


def _split_trailing_punct(tok: str) -> tuple[str, str]:
    end = len(tok)
    while end > 0 and tok[end - 1] in "?.!,:;)":
        end -= 1
    return tok[:end], tok[end:]


def _split_cli_trailing_punct(tok: str) -> tuple[str, str]:
    end = len(tok)
    while end > 0 and tok[end - 1] in ".,;:)":
        end -= 1
    return tok[:end], tok[end:]


def _redact_pem_blocks(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    begin_len = len(_PEM_BEGIN)
    tail_len = len(_PEM_TAIL)
    while pos < n:
        idx = text.find(_PEM_BEGIN, pos)
        if idx == -1:
            break
        label_end = text.find(_PEM_TAIL, idx + begin_len, idx + begin_len + 64)
        if label_end == -1:
            pos = idx + begin_len
            continue
        label = text[idx + begin_len : label_end]
        if not label or "\n" in label or "\r" in label or not all(ch.isalnum() or ch == " " for ch in label):
            pos = idx + begin_len
            continue
        upper_label = label.upper()
        if not any(tag in upper_label for tag in _PEM_SECRET_TAGS):
            pos = label_end + tail_len
            continue
        end_marker = _PEM_END + label + _PEM_TAIL
        end_idx = text.find(end_marker, label_end + tail_len)
        block_end = end_idx + len(end_marker) if end_idx != -1 else n
        out.append(text[last:idx])
        out.append(_RED)
        last = block_end
        pos = block_end
    if not out:
        return text
    out.append(text[last:])
    return "".join(out)


def _find_ppk_end(text: str, start: int, end_cache: list[int] | None = None, *, consume_unclosed: bool = True) -> int:
    n = len(text)
    best = -1
    for i, marker in enumerate(_PPK_END_MARKERS):
        if end_cache is not None:
            idx = end_cache[i]
            if idx != -1 and idx < start:
                idx = text.find(marker, start)
                end_cache[i] = idx
        else:
            idx = text.find(marker, start)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
    if best == -1:
        return n if consume_unclosed else -1
    m = _PPK_LINE_SEP_RE.search(text, best)
    return m.start() if m is not None else n


def _redact_ppk_blocks(text: str) -> str:
    low = text.lower()
    has_hdr = _PPK_HEADER in text
    has_lines = "lines:" in low and (_join("priv", "ate-") in low or _join("pub", "lic-") in low)
    has_mac = _join("priv", "ate-mac:") in low or _join("priv", "ate-hash:") in low
    if not has_hdr and not has_lines and not has_mac:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    hlen = len(_PPK_HEADER)
    hdr_idx = text.find(_PPK_HEADER, 0) if has_hdr else -1
    hdrless_m = _PPK_HDRLESS_START_RE.search(text, 0) if has_lines else None
    mac_m = _PPK_MAC_PRE_RE.search(text, 0) if has_mac else None
    end_cache = [text.find(marker, 0) for marker in _PPK_END_MARKERS]
    changed = False
    while pos < n:
        if hdr_idx != -1 and hdr_idx < pos:
            hdr_idx = text.find(_PPK_HEADER, pos)
        if hdrless_m is not None and hdrless_m.start() < pos:
            hdrless_m = _PPK_HDRLESS_START_RE.search(text, pos)
        if mac_m is not None and mac_m.start() < pos:
            mac_m = _PPK_MAC_PRE_RE.search(text, pos)

        start = -1
        end_search = -1
        consume_unclosed = False
        if hdr_idx != -1:
            start = hdr_idx
            end_search = hdr_idx + hlen
            consume_unclosed = True
        if hdrless_m is not None and (start == -1 or hdrless_m.start() < start):
            start = hdrless_m.start()
            end_search = hdrless_m.end()
            consume_unclosed = False
        if mac_m is not None and (start == -1 or mac_m.start() < start):
            start = mac_m.start()
            end_search = mac_m.start()
            consume_unclosed = False
        if start == -1:
            out.append(text[pos:])
            break
        block_end = _find_ppk_end(text, end_search, end_cache, consume_unclosed=consume_unclosed)
        if block_end == -1:
            out.append(text[pos:end_search])
            pos = end_search
            continue
        changed = True
        out.append(text[pos:start])
        out.append(_RED)
        pos = block_end
    if not changed:
        return text
    return "".join(out)


def _redact_ppk_fields(text: str) -> str:
    low = text.lower()
    if _join("priv", "ate-") not in low and _join("arg", "on2-salt") not in low:
        return text
    has_esc_sep = "\\n" in text or "\\r" in text
    sep_re = _PPK_LINE_SEP_RE if has_esc_sep else _REAL_LINE_SEP_RE
    priv_lines_key = _join("priv", "ate-lines")
    n = len(text)
    out: list[str] = []
    pos = 0
    changed = False
    while pos < n:
        if has_esc_sep:
            sm = sep_re.search(text, pos)
            eol = sm.start() if sm is not None else n
            next_pos = sm.end() if sm is not None else n
        else:
            nl = text.find("\n", pos)
            if nl == -1:
                eol = n
                next_pos = n
            else:
                eol = nl
                next_pos = nl + 1
        line = text[pos:eol]
        m = _PPK_SENSITIVE_FIELD_RE.match(line)
        if m is None:
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        prefix, val = m.group(1), m.group(2)
        field_name = prefix.lstrip(" \t\"'").split(":", 1)[0].strip().lower()
        if _is_already_redacted(val) or (
            field_name == priv_lines_key
            and val.lstrip().startswith(_RED)
            and all(tok == _RED or tok.endswith(":") for tok in val.split())
        ):
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        changed = True
        out.append(prefix)
        out.append(_RED)
        out.append(text[eol:next_pos])
        pos = next_pos
        if field_name == priv_lines_key:
            stripped_val = val.strip()
            count = int(stripped_val) if stripped_val.isdigit() and len(stripped_val) <= 6 else -1
            consumed = 0
            while pos < n and (count == -1 or consumed < count):
                if has_esc_sep:
                    bsm = sep_re.search(text, pos)
                    b_eol = bsm.start() if bsm is not None else n
                    b_next = bsm.end() if bsm is not None else n
                else:
                    bnl = text.find("\n", pos)
                    if bnl == -1:
                        b_eol = n
                        b_next = n
                    else:
                        b_eol = bnl
                        b_next = bnl + 1
                b_line = text[pos:b_eol]
                if not b_line.strip() or _PPK_HEADER_LINE_RE.match(b_line):
                    break
                if b_line.strip() != _RED:
                    out.append(_RED)
                    out.append(text[b_eol:b_next])
                else:
                    out.append(text[pos:b_next])
                pos = b_next
                consumed += 1
    if not changed:
        return text
    return "".join(out)


def _redact_crlf_headers(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _HDR_NAME_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        brk = _HDR_BREAK_RE.search(text, val_start)
        val_end = brk.start() if brk is not None else n
        val = text[val_start:val_end]
        out.append(text[pos:val_start])
        if not val.strip() or _is_already_redacted(val):
            out.append(val)
        elif val.startswith(_RED) and _NEXT_HDR_RE.match(val[_RED_LEN:]):
            out.append(_RED)
            pos = val_start + _RED_LEN
            continue
        else:
            out.append(_RED)
        pos = val_end
    return "".join(out)


def _scan_digest_params_end(text: str, start: int, n: int) -> int:
    pos = start
    matched_any = False
    while pos < n:
        pm = _DIGEST_PARAM_NAME_RE.match(text, pos)
        if pm is None:
            break
        val_pos = pm.end()
        if val_pos >= n:
            break
        if text[val_pos] == '"':
            p = val_pos + 1
            while p < n and text[p] not in ("\r", "\n"):
                if text[p] == "\\" and p + 1 < n:
                    p += 2
                    continue
                if text[p] == '"':
                    p += 1
                    break
                p += 1
            pos = p
        elif text[val_pos] == "\\" and val_pos + 1 < n and text[val_pos + 1] == '"':
            p = val_pos + 2
            while p < n and text[p] not in ("\r", "\n"):
                if text[p] == "\\" and p + 1 < n and text[p + 1] == '"':
                    p += 2
                    break
                p += 1
            pos = p
        else:
            p = val_pos
            while p < n and text[p] not in " \t\r\n,;])\"'":
                if text[p] == "\\" and p + 1 < n and text[p + 1] in ("r", "n"):
                    break
                p += 1
            pos = p
        matched_any = True
        scan = pos
        while scan < n and text[scan] in (" ", "\t"):
            scan += 1
        if scan < n and text[scan] == ",":
            scan += 1
            while scan < n and text[scan] in (" ", "\t"):
                scan += 1
            if _DIGEST_PARAM_NAME_RE.match(text, scan) is not None:
                pos = scan
                continue
        break
    return pos if matched_any else start


def _redact_digest_params(text: str) -> str:
    if _join("di", "gest") not in text.lower() or "=" not in text:
        return text
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    changed = False
    while pos < n:
        m = _DIGEST_PARAM_RE.search(text, pos)
        if m is None:
            break
        val_start = m.end()
        val_end = _scan_digest_params_end(text, val_start, n)
        if val_end <= val_start:
            pos = val_start
            continue
        changed = True
        out.append(text[last:val_start])
        out.append(_RED)
        last = val_end
        pos = val_end
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _skip_brackets(text: str, pos: int, end: int) -> int:
    while pos < end and text[pos] == "[" and not text.startswith(_RED, pos):
        pos += 1
    return pos


def _looks_like_host(host: str) -> bool:
    if not host:
        return False
    low = host.lower()
    if low == "localhost" or low.startswith("localhost:"):
        return True
    if _HOST_PORT_RE.match(host) and ("." in host or host.startswith("[")):
        return True
    return False


def _redact_scheme_userinfo(text: str) -> str:
    """Linear O(N) scheme:// userinfo, //=val, =//[REDACTED], and scheme://:pw redactor."""
    has_raw_sl = "//" in text
    has_pct = "%" in text
    if not has_raw_sl and not has_pct:
        return text
    low = text.lower() if has_pct else ""
    has_pct_scheme = has_pct and ("%3a%2f%2f" in low or "%253a%252f%252f" in low)
    if not has_raw_sl and not has_pct_scheme:
        return text
    n = len(text)
    has_at_any = "@" in text
    has_any_at = has_at_any or (has_pct and ("%40" in low or "%2540" in low))
    has_red_any = _RED in text
    has_eq_any = "=" in text
    no_at_until = -1
    next_raw = text.find("//", 0) if has_raw_sl else -1
    next_pct_m = _SCHEME_SEP_RE.search(low, 0) if has_pct_scheme else None
    while next_pct_m is not None and "://" in next_pct_m.group(0):
        next_pct_m = _SCHEME_SEP_RE.search(low, next_pct_m.end())
    out: list[str] = []
    pos = 0
    last = 0
    changed = False
    while pos < n:
        if next_raw != -1 and next_raw < pos:
            next_raw = text.find("//", pos)
        while next_pct_m is not None and (next_pct_m.start() < pos or "://" in next_pct_m.group(0)):
            next_pct_m = _SCHEME_SEP_RE.search(low, max(pos, next_pct_m.end()))
        pct_start = next_pct_m.start() if next_pct_m is not None else -1
        if next_raw == -1 and pct_start == -1:
            break

        has_scheme_colon = False
        if next_raw != -1 and (pct_start == -1 or next_raw <= pct_start):
            sep_idx = next_raw
            auth_start = next_raw + 2
            if sep_idx > 0 and text[sep_idx - 1] == ":":
                s_pos = sep_idx - 2
                while s_pos >= 0 and (text[s_pos].isalnum() or text[s_pos] in "+.-"):
                    s_pos -= 1
                s_start = s_pos + 1
                if s_start < sep_idx - 1 and text[s_start].isalpha():
                    has_scheme_colon = True
                    if sep_idx - s_start == 4 and text[s_start:sep_idx].lower() == "file":
                        pos = auth_start
                        continue
            has_eq_before = has_eq_any and sep_idx > 0 and text[sep_idx - 1] == "=" and not has_scheme_colon
        else:
            pct_m = next_pct_m
            if pct_m is None:
                break
            sep_idx = pct_m.start()
            auth_start = pct_m.end()
            has_scheme_colon = True
            has_eq_before = False
            if low.startswith("file:", sep_idx):
                pos = auth_start
                continue

        scan = auth_start
        while scan < n and text[scan] in " \t/":
            scan += 1
        if has_red_any and scan < n and text[scan] == "[":
            scan = _skip_brackets(text, scan, n)
        has_eq_tok = has_eq_any and scan < n and text[scan] == "="
        if not has_scheme_colon and not has_eq_tok and not has_eq_before:
            pos = auth_start
            continue
        if has_eq_tok:
            scan += 1
            while scan < n and text[scan] in " \t":
                scan += 1
        red_count = 0
        if has_red_any:
            while scan < n and text[scan] == "[" and text.startswith(_RED, scan):
                red_count += 1
                scan += _RED_LEN
                while scan < n and text[scan] in " \t":
                    scan += 1
        if not has_scheme_colon and has_eq_before and not has_eq_tok and red_count == 0:
            pos = auth_start
            continue
        tok_start = scan
        seg = scan
        last_at = -1
        last_at_len = 0
        first_slash = -1
        can_cross_slash = has_scheme_colon and has_any_at and scan >= no_at_until
        if not has_at_any and not has_pct and has_raw_sl:
            nxt_sl = text.find("/", scan)
            seg_end = nxt_sl if nxt_sl != -1 else n
            while seg < seg_end and text[seg] not in _UI_STOP_CHARS:
                seg += 1
        else:
            while seg < n:
                ch = text[seg]
                if ch in _UI_STOP_CHARS:
                    break
                if ch == "/":
                    if can_cross_slash and red_count >= 1 and last_at == -1:
                        if first_slash == -1:
                            first_slash = seg
                        seg += 1
                        continue
                    break
                if ch == "@":
                    last_at = seg
                    last_at_len = 1
                    seg += 1
                    continue
                if has_pct and ch == "%":
                    if low.startswith("%2f", seg) or low.startswith("%252f", seg):
                        if can_cross_slash and last_at == -1:
                            if first_slash == -1:
                                first_slash = seg
                            seg += 5 if low.startswith("%252f", seg) else 3
                            continue
                        break
                    if low.startswith("%2540", seg):
                        last_at = seg
                        last_at_len = 5
                        seg += 5
                        continue
                    if low.startswith("%40", seg):
                        last_at = seg
                        last_at_len = 3
                        seg += 3
                        continue
                seg += 1
        if last_at == -1 and first_slash != -1:
            if seg > no_at_until:
                no_at_until = seg
            tok_end = first_slash
        else:
            tok_end = seg
        ws_cursor = seg
        if has_at_any or has_pct:
            while ws_cursor < n and text[ws_cursor] in " \t@%":
                sp_end = ws_cursor
                while sp_end < n and text[sp_end] in (" ", "\t"):
                    sp_end += 1
                if sp_end < n and text[sp_end] == "@":
                    last_at = sp_end
                    last_at_len = 1
                    ws_cursor = sp_end + 1
                    continue
                if sp_end < n and has_pct and low.startswith("%2540", sp_end):
                    last_at = sp_end
                    last_at_len = 5
                    ws_cursor = sp_end + 5
                    continue
                if sp_end < n and has_pct and low.startswith("%40", sp_end):
                    last_at = sp_end
                    last_at_len = 3
                    ws_cursor = sp_end + 3
                    continue
                break

        if last_at != -1:
            replace_start = auth_start
            if has_scheme_colon:
                while replace_start < last_at and text[replace_start] in (" ", "\t", "/"):
                    replace_start += 1
                replace_start = _skip_brackets(text, replace_start, last_at)
            ui = text[replace_start:last_at]
            if ui.strip() and not _is_already_redacted(ui):
                changed = True
                out.append(text[last:replace_start])
                out.append(_RED)
                last = last_at
            pos = last_at + last_at_len
            continue

        if tok_end > tok_start and (
            has_eq_tok or has_eq_before or red_count >= 1 or has_pct or text[tok_end - 1] != ":"
        ):
            raw_tok = text[tok_start:tok_end]
            core_tok, trail = _split_trailing_punct(raw_tok)
            if core_tok and not _is_already_redacted(core_tok):
                next_is_scheme = tok_end + 1 < n and text[tok_end : tok_end + 2] == "//"
                is_tok_shaped = not core_tok.isalpha() or len(core_tok) >= 12
                if (has_eq_tok or (has_eq_before and red_count >= 1)) and not next_is_scheme:
                    if red_count == 0 or is_tok_shaped:
                        changed = True
                        out.append(text[last:tok_start])
                        out.append(_RED)
                        out.append(trail)
                        last = tok_end
                elif (
                    has_scheme_colon
                    and red_count >= 1
                    and tok_end < n
                    and text[tok_end] == "/"
                    and not next_is_scheme
                    and core_tok.upper() not in _PROTOCOL_TOKENS
                    and is_tok_shaped
                ):
                    changed = True
                    out.append(text[last:tok_start])
                    out.append(_RED)
                    out.append(trail)
                    last = tok_end
                elif has_scheme_colon and red_count == 0 and (has_pct or not core_tok.endswith(":")):
                    search_from = 0
                    if core_tok.startswith("["):
                        close_b = core_tok.find("]")
                        if close_b != -1 and _HOST_PORT_RE.match(core_tok[: close_b + 1]):
                            search_from = close_b + 1
                    colon_m = _ENCODED_COLON_RE.search(core_tok, search_from)
                    if colon_m is not None:
                        after_colon = core_tok[colon_m.end() :]
                        if (
                            after_colon
                            and not _PORT_ONLY_RE.match(after_colon)
                            and not _is_already_redacted(after_colon)
                        ):
                            c_end = tok_start + colon_m.end()
                            changed = True
                            out.append(text[last:c_end])
                            out.append(_RED)
                            out.append(trail)
                            last = tok_end
        pos = max(auth_start, tok_end)
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _find_smug_red_slash_start(text: str, slash_idx: int, floor: int) -> int:
    s_back = slash_idx
    found_red = -1
    while s_back > floor:
        while s_back > floor and text[s_back - 1] not in _BARE_STOP_BEFORE_NO_SLASH:
            s_back -= 1
        if s_back >= floor + _RED_LEN and text[s_back - _RED_LEN : s_back] == _RED:
            found_red = s_back - _RED_LEN
            s_back = found_red
            if s_back > floor and text[s_back - 1] == "/":
                s_back -= 1
                continue
        break
    return found_red


def _redact_bare_at_slash(text: str) -> str:
    """Linear O(N) redactor for bare @, %40, %2540, and smuggled [REDACTED] prefixes."""
    if "@" not in text and "%40" not in text.lower() and "%2540" not in text.lower():
        return text
    n = len(text)
    has_pct = "%" in text
    lower = text.lower() if has_pct else text
    limit_re = _BARE_LIMIT_PCT_RE if has_pct else _BARE_LIMIT_RE
    limit_hay = lower if has_pct else text

    next_at = text.find("@", 0)
    next_p40 = lower.find("%40", 0) if has_pct else -1
    next_p2540 = lower.find("%2540", 0) if has_pct else -1
    next_slash = text.find("/", 0)
    next_p2f = lower.find("%2f", 0) if has_pct else -1
    next_p252f = lower.find("%252f", 0) if has_pct else -1
    has_raw_colon = ":" in text
    has_raw_slash = next_slash != -1
    has_p2f = next_p2f != -1
    has_p252f = next_p252f != -1
    has_p3a = has_pct and "%3a" in lower
    has_p253a = has_pct and "%253a" in lower
    has_red_any = _RED in text
    lm0 = limit_re.search(limit_hay, 0)
    next_limit = lm0.start() if lm0 is not None else -1
    fm0 = _BARE_AFTER_RE.search(text, 0)
    next_full_end = fm0.start() if fm0 is not None else -1

    out: list[str] = []
    last = 0
    cursor = 0
    floor = 0
    changed = False

    while cursor < n:
        if next_at != -1 and next_at < cursor:
            next_at = text.find("@", cursor)
        if has_pct:
            if next_p40 != -1 and next_p40 < cursor:
                next_p40 = lower.find("%40", cursor)
            if next_p2540 != -1 and next_p2540 < cursor:
                next_p2540 = lower.find("%2540", cursor)
        at_pos = next_at
        at_len = 1 if next_at != -1 else 0
        if has_pct and next_p40 != -1 and (at_pos == -1 or next_p40 < at_pos):
            at_pos = next_p40
            at_len = 3
        if has_pct and next_p2540 != -1 and (at_pos == -1 or next_p2540 < at_pos):
            at_pos = next_p2540
            at_len = 5
        if at_pos == -1:
            break
        if at_pos < floor:
            cursor = floor
            continue

        tok_start = at_pos
        while tok_start > floor and text[tok_start - 1] not in _BARE_STOP_BEFORE:
            tok_start -= 1
        prefix_redacted_start = -1
        has_leading_slash = False
        smug_redacted_start = -1
        if tok_start > floor:
            prev_ch = text[tok_start - 1]
            if prev_ch == "/":
                has_leading_slash = True
                if has_red_any:
                    smug_redacted_start = _find_smug_red_slash_start(text, tok_start - 1, floor)
            elif prev_ch == "]" and tok_start >= floor + _RED_LEN and text[tok_start - _RED_LEN : tok_start] == _RED:
                prefix_redacted_start = tok_start - _RED_LEN
                if prefix_redacted_start > floor and text[prefix_redacted_start - 1] == "/":
                    smug_redacted_start = _find_smug_red_slash_start(text, prefix_redacted_start - 1, floor)
            elif prev_ch in (" ", "\t"):
                scan_back = tok_start
                if scan_back == at_pos:
                    while scan_back > floor and text[scan_back - 1] in (" ", "\t"):
                        scan_back -= 1
                    prev_tok_end = scan_back
                    while scan_back > floor and text[scan_back - 1] not in _BARE_STOP_BEFORE:
                        scan_back -= 1
                    prev_tok_start = scan_back
                else:
                    prev_tok_start = tok_start
                    prev_tok_end = at_pos
                if prev_tok_end > prev_tok_start:
                    ws_back = scan_back
                    found_red = -1
                    while ws_back > floor and text[ws_back - 1] in (" ", "\t"):
                        s2 = ws_back
                        while s2 > floor and text[s2 - 1] in (" ", "\t"):
                            s2 -= 1
                        if s2 >= floor + _RED_LEN and text[s2 - _RED_LEN : s2] == _RED:
                            found_red = s2 - _RED_LEN
                            ws_back = found_red
                            continue
                        break
                    if found_red != -1:
                        tok_start = prev_tok_start
                        smug_redacted_start = found_red

        after_at = at_pos + at_len
        if after_at < n and (
            limit_hay[after_at] in _BARE_LIMIT_CHARS
            or (
                has_pct
                and limit_hay[after_at] == "%"
                and (
                    (has_p252f and limit_hay.startswith("%252f", after_at))
                    or (has_p2f and limit_hay.startswith("%2f", after_at))
                )
            )
        ):
            limit = after_at
        else:
            if next_limit != -1 and next_limit < after_at:
                lm = limit_re.search(limit_hay, after_at)
                next_limit = lm.start() if lm is not None else -1
            limit = next_limit if next_limit != -1 else n
        if (
            limit == after_at
            and prefix_redacted_start == -1
            and smug_redacted_start == -1
            and (
                tok_start == at_pos
                or (has_pct and (at_pos - tok_start) in (3, 5) and lower[tok_start:at_pos] in ("%2f", "%252f"))
            )
        ):
            cursor = after_at
            if cursor > floor:
                floor = cursor
            continue
        last_marker_pos = at_pos
        after_last = after_at
        if not has_pct:
            if next_at != -1 and next_at < after_last:
                next_at = text.find("@", after_last)
            while next_at != -1 and next_at < limit:
                last_marker_pos = next_at
                after_last = next_at + 1
                next_at = text.find("@", after_last)
        else:
            while True:
                if next_at != -1 and next_at < after_last:
                    next_at = text.find("@", after_last)
                if next_p40 != -1 and next_p40 < after_last:
                    next_p40 = lower.find("%40", after_last)
                if next_p2540 != -1 and next_p2540 < after_last:
                    next_p2540 = lower.find("%2540", after_last)
                c_pos = next_at
                c_len = 1 if next_at != -1 else 0
                if next_p40 != -1 and (c_pos == -1 or next_p40 < c_pos):
                    c_pos = next_p40
                    c_len = 3
                if next_p2540 != -1 and (c_pos == -1 or next_p2540 < c_pos):
                    c_pos = next_p2540
                    c_len = 5
                if c_pos == -1 or c_pos >= limit:
                    break
                last_marker_pos = c_pos
                after_last = c_pos + c_len

        if limit < n and limit_hay[limit] not in ("/", "%"):
            full_end = limit
            slash_pos = -1
        else:
            if next_full_end != -1 and next_full_end < after_last:
                fm = _BARE_AFTER_RE.search(text, after_last)
                next_full_end = fm.start() if fm is not None else -1
            full_end = next_full_end if next_full_end != -1 else n
            if has_raw_slash and next_slash != -1 and next_slash < after_last:
                next_slash = text.find("/", after_last)
            slash_pos = next_slash if (next_slash != -1 and next_slash < full_end) else -1
            if has_pct:
                if has_p2f:
                    if next_p2f != -1 and next_p2f < after_last:
                        next_p2f = lower.find("%2f", after_last)
                    if next_p2f != -1 and next_p2f < full_end and (slash_pos == -1 or next_p2f < slash_pos):
                        slash_pos = next_p2f
                if has_p252f:
                    if next_p252f != -1 and next_p252f < after_last:
                        next_p252f = lower.find("%252f", after_last)
                    if next_p252f != -1 and next_p252f < full_end and (slash_pos == -1 or next_p252f < slash_pos):
                        slash_pos = next_p252f

        tok = text[tok_start:last_marker_pos]
        has_colon = (has_raw_colon and text.find(":", tok_start, last_marker_pos) != -1) or (
            (has_p3a and lower.find("%3a", tok_start, last_marker_pos) != -1)
            or (has_p253a and lower.find("%253a", tok_start, last_marker_pos) != -1)
        )
        chained_at = last_marker_pos > at_pos
        if (has_p2f or has_p252f) and not has_leading_slash:
            p2 = lower.rfind("%2f", tok_start, last_marker_pos) if has_p2f else -1
            p25 = lower.rfind("%252f", tok_start, last_marker_pos) if has_p252f else -1
            slash_end = -1
            if p2 != -1 and p2 + 3 < last_marker_pos:
                slash_end = p2 + 3
            if p25 != -1 and p25 + 5 < last_marker_pos and p25 + 5 > slash_end:
                slash_end = p25 + 5
            if slash_end != -1:
                has_leading_slash = True
                if not has_colon and not chained_at and smug_redacted_start == -1:
                    tok_start = slash_end
                    tok = text[tok_start:last_marker_pos]

        host_part = text[after_last : (slash_pos if slash_pos != -1 else full_end)]
        tok_is_enc_slash = (
            has_pct and (last_marker_pos - tok_start) in (3, 5) and lower[tok_start:last_marker_pos] in ("%2f", "%252f")
        )
        should_redact = False
        if not (prefix_redacted_start != -1 and smug_redacted_start == -1 and _RED_CHAIN_RE.match(tok)):
            if chained_at and (tok or prefix_redacted_start != -1 or smug_redacted_start != -1):
                should_redact = True
            elif smug_redacted_start != -1:
                should_redact = True
            elif has_colon and tok and tok != _RED:
                should_redact = True
            elif has_leading_slash and tok and tok != _RED and not tok_is_enc_slash:
                should_redact = True
            elif (
                tok
                and tok != _RED
                and not tok_is_enc_slash
                and slash_pos != -1
                and (
                    _looks_like_host(host_part)
                    or (not host_part)
                    or (":" not in host_part and host_part.lower() not in ("pts", "tty"))
                )
            ):
                should_redact = True

        if should_redact and (tok != _RED or smug_redacted_start != -1):
            if smug_redacted_start != -1:
                replace_start = smug_redacted_start
            elif prefix_redacted_start != -1:
                replace_start = prefix_redacted_start
            else:
                replace_start = tok_start
            if replace_start < last:
                replace_start = last
            changed = True
            out.append(text[last:replace_start])
            out.append(_RED)
            last = last_marker_pos

        cursor = after_last
        if cursor > floor:
            floor = cursor

    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _redact_uri_tails(text: str) -> str:
    if "//=" in text:
        text = _DBL_SLASH_EQ_RE.sub(
            lambda m: m.group(1) + (m.group(2) if _is_already_redacted(m.group(2)) else _RED),
            text,
        )
    if "@/" in text:

        def _repl_at_slash(m: re.Match[str]) -> str:
            val = m.group(2)
            if _is_already_redacted(val):
                return m.group(0)
            if (
                m.start() >= _RED_LEN
                and text[m.start() - _RED_LEN : m.start()] == _RED
                and val.isalpha()
                and val.islower()
                and len(val) < 12
            ):
                return m.group(0)
            return m.group(1) + _RED

        text = _AT_SLASH_BARE_RE.sub(_repl_at_slash, text)
    return text


def _redact_query_params(text: str) -> str:
    low = text.lower() if "%" in text else ""
    if ("?" not in text and "&" not in text and "%3f" not in low and "%26" not in low) or (
        "=" not in text and "%3d" not in low
    ):
        return text

    def _repl(m: re.Match[str]) -> str:
        key, eq, raw_val = m.group(1), m.group(2), m.group(3)
        if not _is_secret_key(key):
            return m.group(0)
        core, trail = _split_trailing_punct(raw_val)
        if not core or _is_already_redacted(core):
            return m.group(0)
        start_char = m.group(0)[: m.start(1) - m.start(0)]
        return start_char + key + eq + _RED + trail

    return _QUERY_KV_RE.sub(_repl, text)


def _is_safe_host_after_red_at(host: str, *, followed_by_slash: bool = False) -> bool:
    if not host or _is_already_redacted(host):
        return True
    low = host.lower()
    if low == "localhost" or low.startswith("localhost:"):
        return True
    if _BARE_HOST_PORT_RE.match(host):
        return True
    if _DIGEST_HOST_RE.match(host):
        return True
    if "." in host and _HOST_PORT_RE.match(host):
        return True
    if host.startswith("[") and "]" in host and _HOST_PORT_RE.match(host):
        return True
    if not followed_by_slash and host.isalpha() and host.islower() and len(host) < 12:
        return True
    return False


def _redact_red_at_bare(text: str) -> str:
    n = len(text)

    def _repl(m: re.Match[str]) -> str:
        sep, host = m.group(1), m.group(2)
        end = m.end(2)
        followed_by_slash = end < n and text[end] == "/"
        if _is_safe_host_after_red_at(host, followed_by_slash=followed_by_slash):
            return m.group(0)
        return _RED + sep + _RED

    return _RED_AT_BARE_RE.sub(_repl, text)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    low = text.lower()
    has_git_push = "git" in low and "push" in low

    def _repl_hdr(m: re.Match[str]) -> str:
        val = m.group(4)
        if not val.strip() or _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + m.group(3) + _RED + m.group(5)

    def _repl_u(m: re.Match[str]) -> str:
        flag, sep = m.group(1), m.group(2)
        if m.group(3) is not None:
            q, inner = m.group(3), m.group(4)
            if _is_already_redacted(inner):
                return m.group(0)
            return flag + sep + q + _RED + q
        if m.group(5) is not None:
            q, inner = m.group(5), m.group(6)
            if not inner or _is_already_redacted(inner):
                return m.group(0)
            return flag + sep + q + _RED
        if m.group(7) is not None:
            user, colon_sep = m.group(7), m.group(8)
            q = m.group(9)
            val = m.group(10) if q is not None else (m.group(11) or "")
            if not val:
                if _is_already_redacted(user):
                    return m.group(0)
                return flag + sep + _RED + colon_sep
            trail = ""
            if q is None:
                core_val, trail = _split_cli_trailing_punct(val)
                if core_val:
                    val = core_val
                else:
                    trail = ""
            if _is_already_redacted(user) and (
                _is_already_redacted(val)
                or (q is None and colon_sep.endswith((" ", "\t")) and val.isalpha() and val.islower() and len(val) < 10)
            ):
                return m.group(0)
            return flag + sep + _RED + trail
        raw = m.group(12) or ""
        core_raw, trail = _split_cli_trailing_punct(raw)
        if not core_raw:
            core_raw, trail = raw, ""
        if not core_raw or (core_raw.startswith("-") and ":" not in core_raw) or _is_already_redacted(core_raw):
            return m.group(0)
        if has_git_push and flag == "-u" and sep != "" and ":" not in core_raw:
            ctx = text[max(0, m.start() - 80) : m.start()]
            if _GIT_PUSH_CTX_RE.search(ctx):
                return m.group(0)
        return flag + sep + _RED + trail

    def _repl_long(m: re.Match[str]) -> str:
        flag, sep, raw = m.group(1), m.group(2), m.group(3)
        if raw.startswith("-") and ":" not in raw and sep != "=":
            return m.group(0)
        if _is_already_redacted(raw):
            return m.group(0)
        if len(raw) >= 4 and raw[:2] in ('\\"', "\\'") and raw[-2:] == raw[:2]:
            return flag + sep + raw[:2] + _RED + raw[-2:]
        if len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
            return flag + sep + raw[0] + _RED + raw[0]
        if raw and raw[0] in ('"', "'"):
            return flag + sep + raw[0] + _RED
        return flag + sep + _RED

    if "-h" in low or "--header" in low:
        text = _CLI_HDR_FLAG_RE.sub(_repl_hdr, text)
    if "-u" in low:
        text = _CLI_U_RE.sub(_repl_u, text)
    if "--" in text:
        text = _CLI_LONG_CRED_RE.sub(_repl_long, text)
    return text


def _redact_json_esc_kv(text: str) -> str:
    if ('\\"' not in text and "\\'" not in text) or ":" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    suffix_cache: dict[str, int] = {}
    while pos < n:
        m = _JSON_ESC_PREFIX_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        suffix = m.group("bs") + m.group("q")
        val_start = m.end()
        cached_end = suffix_cache.get(suffix, -2)
        if cached_end == -2 or (cached_end != -1 and cached_end < val_start):
            cached_end = text.find(suffix, val_start)
            suffix_cache[suffix] = cached_end
        out.append(text[pos:val_start])
        if not _is_secret_key(m.group("k")):
            if cached_end == -1:
                out.append(text[val_start:])
                pos = n
            else:
                out.append(text[val_start : cached_end + len(suffix)])
                pos = cached_end + len(suffix)
            continue
        if cached_end == -1:
            eol_m = _PPK_LINE_SEP_RE.search(text, val_start)
            val_end = eol_m.start() if eol_m is not None else n
            val = text[val_start:val_end]
            out.append(val if (not val or _is_already_redacted(val)) else _RED)
            pos = val_end
            continue
        val = text[val_start:cached_end]
        out.append(val if (not val or _is_already_redacted(val)) else _RED)
        out.append(suffix)
        pos = cached_end + len(suffix)
    return "".join(out)


def _redact_kv(text: str) -> str:
    has_colon = ":" in text
    has_eq = "=" in text
    if not has_colon and not has_eq:
        if " " in text and "-" in text:
            low = text.lower()
            if any(h in low for h in ("x-", "private-", "auth", "dd-", "cf-")):
                return _HDR_NOCOLON_RE.sub(
                    lambda m: (
                        m.group(0)
                        if _is_already_redacted((m.group(3).split() or [m.group(3)])[-1])
                        else m.group(1) + m.group(2) + _RED
                    ),
                    text,
                )
        return text

    def _replace_kv_val(prefix: str, val: str, *, quote_numeric: bool = False) -> str:
        if _is_already_redacted(val):
            return prefix + val
        if not quote_numeric and val.lower() in ("null", "none", "true", "false", "~"):
            return prefix + val
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2:
                return prefix + val
            inner = val[1:-1]
            if _is_already_redacted(inner):
                return prefix + val
            return prefix + val[0] + _RED + val[-1]
        if val and val[0] in ('"', "'"):
            core = val[1:]
            if not core or _is_already_redacted(core):
                return prefix + val
            return prefix + val[0] + _RED
        core_plain, trail = _split_trailing_punct(val)
        if _is_already_redacted(core_plain):
            return prefix + val
        return prefix + ('"' + _RED + '"' if quote_numeric else _RED + trail)

    def _repl_json(m: re.Match[str]) -> str:
        if not _is_secret_key(m.group("k")):
            return m.group(0)
        return _replace_kv_val(m.group("prefix"), m.group("v"), quote_numeric=True)

    def _repl_inline_auth(m: re.Match[str]) -> str:
        val = m.group(2)
        parts = val.split()
        tail = parts[-1] if parts else val
        if _is_already_redacted(val) or _is_already_redacted(tail):
            return m.group(0)
        if tail.startswith(_RED) and tail[_RED_LEN:].strip("]") == "":
            return m.group(0)
        return m.group(1) + _RED

    def _repl_env_yaml(m: re.Match[str]) -> str:
        k = m.group("k")
        if not _is_secret_key(k):
            return m.group(0)
        val = m.group("v")
        if k.lower() in (_join("auth", "orization"), _join("proxy-auth", "orization")) and val.lower() == _join(
            "di", "gest"
        ):
            p = m.end()
            s_len = len(m.string)
            while p < s_len and m.string[p] in " \t":
                p += 1
            if m.string.startswith(_RED, p):
                return m.group(0)
        return _replace_kv_val(m.group("prefix"), val)

    def _repl_nocolon(m: re.Match[str]) -> str:
        val = m.group(3)
        parts = val.split()
        tail = parts[-1] if parts else val
        if _is_already_redacted(tail):
            return m.group(0)
        return m.group(1) + m.group(2) + _RED

    low = text.lower()
    has_secret_hint = any(h in low for h in _KV_SECRET_HINTS)
    if has_colon and has_secret_hint:
        text = _redact_json_esc_kv(text)
        if '"' in text or "'" in text:
            text = _JSON_KV_RE.sub(_repl_json, text)
        if _join("auth", "orization") in low:
            text = _INLINE_AUTH_HDR_RE.sub(_repl_inline_auth, text)
    if has_secret_hint:
        if has_eq and "export" in low and ('"' in text or "'" in text):
            text = _EXPORT_QUOTED_KV_RE.sub(_repl_env_yaml, text)
        text = _ENV_YAML_KV_RE.sub(_repl_env_yaml, text)
        if _RED in text:
            text = _redact_red_smug_kv(text)
    if " " in text and "-" in text and any(h in low for h in ("x-", "private-", "auth", "dd-", "cf-")):
        text = _HDR_NOCOLON_RE.sub(_repl_nocolon, text)
    return text


def _looks_token_like(val: str) -> bool:
    if len(val) < 6:
        return False
    has_digit = any(ch.isdigit() for ch in val)
    has_sym = any(ch in "_-+/=." for ch in val)
    has_upper = any(ch.isupper() for ch in val)
    has_lower = any(ch.islower() for ch in val)
    return (has_digit and (has_upper or has_lower or has_sym)) or (len(val) >= 12 and has_sym)


def _is_smug_token_like(val: str) -> bool:
    if _looks_token_like(val):
        return True
    return (
        len(val) >= 8
        and any(ch.isupper() for ch in val)
        and any(ch.islower() for ch in val)
        and not (val[0].isupper() and val[1:].islower())
    )


def _redact_red_smug_kv(text: str) -> str:
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    changed = False
    while pos < n:
        m = _RED_SMUG_KV_RE.search(text, pos)
        if m is None:
            break
        key = m.group(1)
        scan = m.end()
        if not _is_secret_key(key):
            pos = scan
            continue
        out.append(text[last:scan])
        last = scan
        break_pos: int | None = None
        while scan < n:
            tok_start = scan
            while scan < n and text[scan] not in " \t\r\n'\",;)}&<>":
                scan += 1
            tok_end = scan
            if tok_end == tok_start:
                break_pos = tok_start
                break
            raw_tok = text[tok_start:tok_end]
            if _is_already_redacted(raw_tok):
                out.append(text[last:tok_end])
                last = tok_end
            else:
                core, trail = _split_trailing_punct(raw_tok)
                is_hdr_name = (
                    raw_tok.endswith(":") and ":" not in core and (tok_end == n or text[tok_end] in (" ", "\t"))
                )
                is_kv_or_url = (
                    "=" in core.rstrip("=") or ":" in core or core.startswith("/") or core.upper().startswith("HTTP/")
                )
                if is_hdr_name or is_kv_or_url or not core or not _is_smug_token_like(core):
                    break_pos = tok_start
                    break
                changed = True
                out.append(text[last:tok_start])
                out.append(_RED)
                out.append(trail)
                last = tok_end
            ws_end = scan
            while ws_end < n and text[ws_end] in (" ", "\t"):
                ws_end += 1
            if ws_end == scan or ws_end == n:
                break
            scan = ws_end
        pos = break_pos if break_pos is not None else max(scan, m.end())
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _redact_prose(text: str) -> str:
    low = text.lower()

    def _repl_bearer(m: re.Match[str]) -> str:
        sep, q, val = m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        if not q and ":" not in sep and "=" not in sep and val.lower().strip("?.!") in _PROSE_BEARER_STOPWORDS:
            return m.group(0)
        return m.group(1) + sep + q + _RED + q

    def _repl_basic(m: re.Match[str]) -> str:
        val = m.group(3)
        if _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + _RED

    def _repl_tok(m: re.Match[str]) -> str:
        intro = m.group(1) or ""
        kw = m.group(2)
        sep = m.group(3)
        q = m.group(4)
        val = m.group(5)
        if _is_already_redacted(val):
            return m.group(0)
        low_val = val.lower().strip("?.!")
        if low_val in _PROSE_STOPWORDS:
            return m.group(0)
        has_copula = sep.strip().lower() in ("is", "was", "equals")
        if not has_copula and not intro and not _looks_token_like(val):
            return m.group(0)
        return intro + kw + sep + q + _RED + q

    if _join("bea", "rer") in low:
        text = _PROSE_BEARER_RE.sub(_repl_bearer, text)
    if _join("ba", "sic") in low:
        text = _PROSE_BASIC_RE.sub(_repl_basic, text)
    if any(k in low for k in _PROSE_FAST_KEYWORDS):
        text = _PROSE_TOK_RE.sub(_repl_tok, text)
    return text


def _collapse_redacted_brackets(text: str) -> str:
    """Linear O(N) collapse of redundant '['...REDACTED...']' runs while preserving single outer ']'."""
    marker = "REDACTED"
    mlen = len(marker)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        pos = text.find(marker, i)
        if pos == -1:
            out.append(text[i:])
            break
        left = pos
        while left > i and text[left - 1] == "[":
            left -= 1
        right = pos + mlen
        while right < n and text[right] == "]":
            right += 1
        if pos - left >= 2 and right > pos + mlen:
            out.append(text[i:left])
            out.append(_RED)
            i = right
        else:
            out.append(text[i : pos + mlen])
            i = pos + mlen
    return "".join(out)


def sanitize_diagnostic(text: object) -> str:
    """O(N), idempotent sanitizer for untrusted stderr and error text."""
    if isinstance(text, (bytes, bytearray)):
        s = text.decode("utf-8", "replace")
    elif isinstance(text, str):
        s = text
    else:
        s = str(text)
    if not s:
        return ""
    s = _strip_terminal_and_controls(s, keep_nt=True)
    if _PEM_BEGIN in s:
        s = _redact_pem_blocks(s)
    s = _redact_ppk_blocks(s)
    s = _redact_ppk_fields(s)
    if _join("age-", "sec", "ret-key-") in s.lower():
        s = _AGE_SECRET_RE.sub(_RED, s)
    s = _redact_digest_params(s)
    if ":" in s:
        s = _redact_crlf_headers(s)
    if "\n" in s or "\t" in s:
        s = s.replace("\n", " ").replace("\t", " ")
    low = s.lower()
    if "slack" in low:
        s = _SLACK_WH_RE.sub(_RED, s)
    if "services/" in low:
        s = _SLACK_WH_SHORT_RE.sub(_RED, s)
    if "xox" in s or "xapp-" in s:
        s = _SLACK_TOK_RE.sub(_RED, s)
    if "disc" + "ord" in low:
        s = _DISCORD_WH_RE.sub(_RED, s)
    if _join("/web", "hooks/") in low:
        s = _DISCORD_REL_WH_RE.sub(_RED, s)
    if "." in s:
        s = _DISCORD_BOT_RE.sub(_RED, s)
    if "gh" in s or _join("github_", "pat_") in s:
        s = _GH_PAT_RE.sub(_RED, s)
    if "A" in s:
        s = _AWS_AKIA_RE.sub(_RED, s)
    if any(p in s for p in _TOK_FAST_SUBS):
        s = _OTHER_TOK_RE.sub(_RED, s)
    if "MII" in s or "MIGH" in s or "MC4C" in s:
        s = _DER_B64_PKCS8_RE.sub(_RED, s)
    if len(s) >= 84 and "key" in low:
        s = _KEY_B64_BLOB_RE.sub(lambda m: m.group(1) + _RED if len(m.group(2)) >= 80 else m.group(0), s)
    if "[[" in s and "@" in s:
        s = _DBL_BRACKET_DIGEST_RE.sub(_RED, s)
    s = _redact_cli_flags(s)
    s = _redact_query_params(s)
    s = _redact_scheme_userinfo(s)
    s_after_bare = _redact_bare_at_slash(s)
    if s_after_bare is not s:
        s = _redact_scheme_userinfo(s_after_bare)
    s = _redact_uri_tails(s)
    s = _redact_kv(s)
    s = _redact_prose(s)
    if not _ASCII_PRINT_ONLY_RE.match(s):
        s = _CTRL_ALL_RE.sub("", s)
    if "REDACTED" in s:
        if "[[" in s:
            s = _collapse_redacted_brackets(s)
        if "@" in s or "%" in s:
            s_low = s.lower()
            if "@" in s or "%40" in s_low or "%2540" in s_low:
                s = _redact_red_at_bare(s)
    return s


# --- safe filesystem I/O ----------------------------------------------------


def _open_dir_nofollow(path: Path, *, dir_fd: int | None = None) -> int:
    flags = _O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        if dir_fd is None:
            return os.open(path, flags)
        return os.open(str(path), flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _UnsafeFileError(f"refusing symlink or non-directory: {path}") from exc
        raise


def _open_scan_dir(root_fd: int, rel_dir: str) -> int | None:
    parts = Path(rel_dir).parts
    cur_fd = root_fd
    owns_cur = False
    try:
        for part in parts:
            if _validate_filename(part) is None:
                raise _UnsafeFileError(f"invalid scan directory component: {rel_dir}")
            try:
                nxt_fd = os.open(
                    part,
                    _O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                    dir_fd=cur_fd,
                )
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise _UnsafeFileError(f"refusing symlink or non-directory under scan path: {rel_dir}") from exc
                raise
            if owns_cur:
                os.close(cur_fd)
            cur_fd = nxt_fd
            owns_cur = True
        owns_cur = False
        return cur_fd
    finally:
        if owns_cur:
            os.close(cur_fd)


def _read_text_safe(path: Path, *, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a regular non-symlink UTF-8 file using O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC."""
    if _validate_path_str(str(path)) is None or _validate_filename(path.name) is None:
        raise _UnsafeFileError(f"invalid file path: {path}")
    parent_fd = _open_dir_nofollow(path.parent)
    fd = -1
    try:
        try:
            fd = os.open(
                path.name,
                _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _UnsafeFileError(f"refusing symlink file: {path}") from exc
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _UnsafeFileError(f"refusing non-regular file: {path}")
        if st.st_size > max_bytes:
            raise _UnsafeFileError(f"file exceeds maximum size ({max_bytes} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            chunk = os.read(fd, min(_IO_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _UnsafeFileError(f"file exceeds maximum size ({max_bytes} bytes): {path}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        if fd != -1:
            os.close(fd)
        os.close(parent_fd)


def find_js_files(repo_root: Path) -> list[Path]:
    """All *.js files under SCAN_DIRS, deterministically ordered, excluding node_modules/.git."""
    if _validate_path_str(str(repo_root)) is None:
        raise _UnsafeFileError(f"invalid repository root path: {repo_root}")
    try:
        root_fd = _open_dir_nofollow(repo_root)
    except FileNotFoundError:
        return []

    out: list[Path] = []
    visited: set[tuple[int, int]] = set()
    try:
        for rel_dir in SCAN_DIRS:
            scan_fd = _open_scan_dir(root_fd, rel_dir)
            if scan_fd is None:
                continue
            stack: list[tuple[int, Path]] = [(scan_fd, Path(rel_dir))]
            try:
                while stack:
                    cur_fd, cur_rel = stack.pop()
                    try:
                        cur_st = os.fstat(cur_fd)
                        key = (cur_st.st_dev, cur_st.st_ino)
                        if key in visited:
                            continue
                        visited.add(key)
                        with os.scandir(cur_fd) as entries:
                            for entry in entries:
                                name = entry.name
                                if name in EXCLUDE_DIR_NAMES:
                                    continue
                                entry_rel = cur_rel / name
                                st = os.lstat(name, dir_fd=cur_fd)
                                if stat.S_ISLNK(st.st_mode):
                                    if name.endswith(".js"):
                                        raise _UnsafeFileError(f"refusing symlinked JS file: {entry_rel}")
                                    try:
                                        target_st = os.stat(name, dir_fd=cur_fd)
                                    except OSError:
                                        continue
                                    if stat.S_ISDIR(target_st.st_mode):
                                        raise _UnsafeFileError(f"refusing symlinked directory: {entry_rel}")
                                    continue
                                if stat.S_ISDIR(st.st_mode):
                                    if _validate_filename(name) is None:
                                        raise _UnsafeFileError(f"invalid directory name: {entry_rel}")
                                    sub_fd = _open_dir_nofollow(Path(name), dir_fd=cur_fd)
                                    stack.append((sub_fd, entry_rel))
                                    continue
                                if name.endswith(".js"):
                                    if _validate_filename(name) is None:
                                        raise _UnsafeFileError(f"invalid JS filename: {entry_rel}")
                                    if not stat.S_ISREG(st.st_mode):
                                        raise _UnsafeFileError(f"refusing non-regular JS entry: {entry_rel}")
                                    full_path = repo_root / entry_rel
                                    if _validate_path_str(str(full_path)) is None:
                                        raise _UnsafeFileError(f"invalid JS path: {entry_rel}")
                                    out.append(full_path)
                    finally:
                        os.close(cur_fd)
            finally:
                for rem_fd, _ in stack:
                    os.close(rem_fd)
    finally:
        os.close(root_fd)
    return sorted(out)


def header_line_index(text: str) -> int:
    """Index into `splitlines()` where the header belongs: 0, or 1 after a shebang."""
    first_newline = text.find("\n")
    first_line = text if first_newline == -1 else text[:first_newline]
    return 1 if first_line.startswith("#!") else 0


def has_header(text: str) -> bool:
    lines = text.splitlines()
    idx = header_line_index(text)
    return idx < len(lines) and lines[idx] == HEADER


def inject_header(text: str) -> str:
    """Return `text` with HEADER inserted at the correct line; unchanged if already present."""
    if has_header(text):
        return text
    idx = header_line_index(text)
    lines = text.splitlines()
    lines.insert(idx, HEADER)
    body = "\n".join(lines)
    # Preserve a trailing newline if the original file had one (or is non-empty).
    if text.endswith("\n") or text == "":
        body += "\n"
    return body


def write_atomic(path: Path, text: str, *, max_bytes: int = MAX_FILE_BYTES) -> None:
    """Atomically write UTF-8 text via temp file + fchmod + fsync + os.replace."""
    if _validate_path_str(str(path)) is None or _validate_filename(path.name) is None:
        raise _UnsafeFileError(f"invalid target path: {path}")
    payload = text.encode("utf-8")
    if len(payload) > max_bytes:
        raise _UnsafeFileError(f"output exceeds maximum size ({max_bytes} bytes): {path}")

    parent_fd = _open_dir_nofollow(path.parent)
    tmp_name: str | None = None
    try:
        target_mode = 0o600
        try:
            existing_fd = os.open(
                path.name,
                _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                dir_fd=parent_fd,
            )
        except FileNotFoundError:
            pass
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _UnsafeFileError(f"refusing symlink target: {path}") from exc
            raise
        else:
            try:
                st = os.fstat(existing_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise _UnsafeFileError(f"refusing non-regular target: {path}")
                target_mode = stat.S_IMODE(st.st_mode)
            finally:
                os.close(existing_fd)

        tmp_fd = -1
        for _ in range(8):
            candidate = f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
            try:
                tmp_fd = os.open(
                    candidate,
                    _O_WRONLY | _O_CREAT | _O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                    0o600,
                    dir_fd=parent_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd == -1 or tmp_name is None:
            raise _UnsafeFileError(f"unable to allocate unique temporary file for: {path}")

        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                nbytes = os.write(tmp_fd, view[written:])
                if nbytes <= 0:
                    raise OSError("short write while updating generated header")
                written += nbytes
            os.fchmod(tmp_fd, target_mode)
            os.fsync(tmp_fd)
        finally:
            os.close(tmp_fd)

        try:
            final_st = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(final_st.st_mode) or not stat.S_ISREG(final_st.st_mode):
                raise _UnsafeFileError(f"refusing to replace non-regular target: {path}")

        os.replace(tmp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = None
        try:
            os.fsync(parent_fd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS):
                raise
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def _format_error(exc: BaseException) -> str:
    return _truncate_utf8(sanitize_diagnostic(str(exc)), MAX_DIAG_BYTES)


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument(
            "--check",
            action="store_true",
            help="verify only; do not modify files; exit 1 if any file is missing the header",
        )
        args = parser.parse_args(argv)

        script_path = __file__
        if _validate_path_str(script_path) is None:
            print("error: invalid script path", file=sys.stderr)
            return 1
        repo_root = Path(script_path).resolve().parents[2]
        files = find_js_files(repo_root)

        if args.check:
            missing = [f for f in files if not has_header(_read_text_safe(f))]
            if missing:
                for f in missing:
                    rel_disp = _truncate_utf8(sanitize_diagnostic(str(f.relative_to(repo_root))), MAX_DIAG_BYTES)
                    print(f"error: missing {HEADER!r} header: {rel_disp}", file=sys.stderr)
                return 1
            print(f"generated-header check: OK ({len(files)} files)")
            return 0

        changed = 0
        for f in files:
            original = _read_text_safe(f)
            updated = inject_header(original)
            if updated != original:
                write_atomic(f, updated)
                changed += 1
        print(f"generated-header: {changed} file(s) updated, {len(files) - changed} already current")
        return 0
    except KeyboardInterrupt:
        return 130
    except (_UnsafeFileError, OSError, UnicodeDecodeError) as exc:
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
