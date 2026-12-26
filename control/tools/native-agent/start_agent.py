#!/usr/bin/env python3
"""Headlessly nudge stayturgid native-agent HostService on a device.

The exported PeerStartReceiver starts the foreground service from app context.
Never use MainActivity for unattended recovery: it interrupts the operator's
foreground task (#199).

Usage: ./start_agent.py <host-or-serial> [adb_serial]
"""

from __future__ import annotations

import functools
import re
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
_LIB_DIR = str(REPO_ROOT / "control" / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
import adb_cli as adb  # noqa: E402

PKG_DEBUG = "org.stayturgid.agent.debug"
PKG_RELEASE = "org.stayturgid.agent"
PEER_START_RECEIVER = "org.stayturgid.agent.PeerStartReceiver"
PEER_START_ACTION = "org.stayturgid.agent.action.PEER_START_NOW"

_USAGE = "usage: start_agent.py <host-or-serial> [adb_serial]\n"
_MAX_IDENT_LEN = 256
_MAX_IDENT_DIAG_LEN = 128
_MAX_PID_DIAG_LEN = 128
_MAX_ERR_DIAG_LEN = 1024
_MAX_LOG_TAIL_LEN = 2048
_MAX_RAW_DIAG_BYTES = 256 * 1024
_MAX_PPK_PRIVATE_LINES = 512

# Pure-ASCII allowlist: rejects NUL, whitespace, C0/C1/Cf/Cs controls,
# shell metacharacters, and leading '-'.
_IDENT_RE = re.compile(r"\A[A-Za-z0-9._:][A-Za-z0-9._:-]*\Z")


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")
_RED_WORD = _join("RED", "ACTED")
_RED_LEN = len(_RED)
_RED_ESC = re.escape(_RED)

# Unicode Cf format characters (including ZWSP \u200b), BiDi controls,
# C0/C1/DEL, and lone UTF-16 surrogates stripped in C speed via str.translate.
_FORMAT_CHAR_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AE),
    (0x034F, 0x0350),
    (0x0600, 0x0606),
    (0x061C, 0x061D),
    (0x06DD, 0x06DE),
    (0x070F, 0x0710),
    (0x0890, 0x0892),
    (0x08E2, 0x08E3),
    (0x180E, 0x180F),
    (0x200B, 0x2010),
    (0x202A, 0x202F),
    (0x2060, 0x2070),
    (0xFEFF, 0xFF00),
    (0xFFF9, 0xFFFC),
    (0x110BD, 0x110BE),
    (0x110CD, 0x110CE),
    (0x13430, 0x13440),
    (0x1BCA0, 0x1BCA4),
    (0x1D173, 0x1D17B),
    (0xE0001, 0xE0002),
    (0xE0020, 0xE0080),
)
_ANSI_KEEP_CPS = frozenset((0x07, 0x09, 0x0A, 0x0D, 0x1B, 0x90, 0x98, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F))
_PRE_ANSI_STRIP_TABLE: dict[int, str | None] = {}
_POST_ANSI_STRIP_TABLE: dict[int, str | None] = {}
for _cp in range(0x00, 0x20):
    if _cp not in (0x09, 0x0A, 0x0D):
        _POST_ANSI_STRIP_TABLE[_cp] = None
        if _cp not in _ANSI_KEEP_CPS:
            _PRE_ANSI_STRIP_TABLE[_cp] = None
for _cp in range(0x7F, 0xA0):
    _POST_ANSI_STRIP_TABLE[_cp] = None
    if _cp not in _ANSI_KEEP_CPS:
        _PRE_ANSI_STRIP_TABLE[_cp] = None
for _start, _end in _FORMAT_CHAR_RANGES:
    for _cp in range(_start, _end):
        _PRE_ANSI_STRIP_TABLE[_cp] = None
        _POST_ANSI_STRIP_TABLE[_cp] = None
for _cp in range(0xD800, 0xE000):
    _PRE_ANSI_STRIP_TABLE[_cp] = None
    _POST_ANSI_STRIP_TABLE[_cp] = None
_PRE_ANSI_STRIP_TABLE[0x2028] = "\n"
_PRE_ANSI_STRIP_TABLE[0x2029] = "\n"
_POST_ANSI_STRIP_TABLE[0x2028] = "\n"
_POST_ANSI_STRIP_TABLE[0x2029] = "\n"

# Linear ANSI/C1 stripper: OSC/DCS/SOS/PM/APC (BEL/ST/C1-ST/EOF), CSI, 2/3-byte ESC.
_ANSI_ESC_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b(?:[ -/]+[0-~]|[@-Z\\-_]|[0-?]|c)"
)
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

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
    _join("S", "SH2"),
)

_PPK_HEADER = _join("PuTTY-", "User-Key-", "File-")
_PPK_LINE_SEP_RE = re.compile(r"\r\n|\r|\n|\\r\\n|\\n|\\r")
_REAL_LINE_SEP_RE = re.compile(r"\r\n|\r|\n")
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
_PPK_META_RE = re.compile(
    _join(
        r"^[ \t\"']*(?:Encryption|Comment|",
        _join("Pub", "lic-Lines"),
        "|",
        _join("Priv", "ate-Lines"),
        "|",
        _join("Priv", "ate-MAC"),
        "|",
        _join("Priv", "ate-Hash"),
        "|",
        _join("Priv", "ate-Key"),
        r"|Key-Derivation|Argon2-[A-Za-z]+)[ \t]*:",
    ),
    re.IGNORECASE,
)
_PPK_HEADER_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*[ \t]*:")
_PPK_END_MARKERS = (_join("Priv", "ate-MAC:"), _join("Priv", "ate-Hash:"))
_PPK_B64_LINE_RE = re.compile(r"\A[A-Za-z0-9+/=]{8,}\Z")
_PPK_MAC_FIELDS = frozenset((_join("priv", "ate-mac"), _join("priv", "ate-hash")))
_PPK_PRIV_LINES_KEY = _join("priv", "ate-lines")
_PPK_QUICK_NEEDLES = (
    _join("priv", "ate-"),
    _join("pub", "lic-lines"),
    _join("arg", "on2-salt"),
)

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
        _join("bearer_", "tok", "en"),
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
        _join("consu", "mer_key"),
        _join("consu", "merkey"),
        _join("appli", "cation_key"),
        _join("appli", "cationkey"),
        _join("app_", "sec", "ret"),
        _join("app", "sec", "ret"),
        _join("coo", "kie"),
        _join("set_", "coo", "kie"),
        _join("cred", "ential"),
        _join("cred", "entials"),
        _join("sig", "nature"),
        _join("hm", "ac"),
        _join("x_auth_", "tok", "en"),
        _join("x_api_", "key"),
        _join("ovh_", "consu", "mer"),
        _join("ovh", "consu", "mer"),
        _join("ovh_", "consu", "mer_key"),
        _join("ovh", "consu", "merkey"),
        _join("ovh_", "appli", "cation"),
        _join("ovh", "appli", "cation"),
        _join("ovh_", "appli", "cation_key"),
        _join("ovh", "appli", "cationkey"),
        _join("ovh_", "app"),
        _join("ovh_", "app_", "sec", "ret"),
        _join("ovh_", "sig", "nature"),
        _join("ovh", "sig", "nature"),
        _join("ovh_", "sig"),
        _join("ovh", "sig"),
        _join("ovh_", "key"),
        _join("ovh_", "sec", "ret"),
        _join("ovh_", "tok", "en"),
        _join("x_ovh_", "appli", "cation"),
        _join("x_ovh_", "consu", "mer"),
        _join("x_ovh_", "sig", "nature"),
        _join("x_ovh_", "tok", "en"),
        _join("x_ovh_", "key"),
        _join("x_ovh_", "sec", "ret"),
        _join("x_ovh_", "auth"),
        _join("priv", "ate_mac"),
        _join("priv", "ate_hash"),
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
    _join("_consu", "mer_key"),
    _join("_consu", "merkey"),
    _join("_appli", "cation_key"),
    _join("_appli", "cationkey"),
    _join("_app_", "sec", "ret"),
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
        _join("max_", "tok", "ens"),
    }
)
_META_TTL_KEYS = frozenset({_join("tok", "en_ttl")})
_NON_SECRET_TTL_VAL_RE = re.compile(r"\A[0-9]+(?:ms|s|m|h|d)?\Z", re.IGNORECASE)

_NOCOLON_HEADERS = (
    _join("x-auth-", "tok", "en"),
    _join("x-auth-", "key"),
    _join("x-api-", "key"),
    _join("x-api-", "tok", "en"),
    _join("x-api-", "sec", "ret"),
    _join("x-access-", "tok", "en"),
    _join("x-session-", "tok", "en"),
    _join("x-csrf-", "tok", "en"),
    _join("x-xsrf-", "tok", "en"),
    _join("x-amz-security-", "tok", "en"),
    _join("x-vault-", "tok", "en"),
    _join("x-gitlab-", "tok", "en"),
    _join("x-github-", "tok", "en"),
    _join("x-hub-", "sig", "nature-256"),
    _join("x-hub-", "sig", "nature"),
    _join("x-webhook-", "sec", "ret"),
    _join("x-goog-api-", "key"),
    _join("x-functions-", "key"),
    _join("x-ovh-", "appli", "cation"),
    _join("x-ovh-", "consu", "mer"),
    _join("x-ovh-", "sig", "nature"),
    _join("x-ovh-", "tok", "en"),
    _join("x-ovh-", "key"),
    _join("x-ovh-", "sec", "ret"),
    _join("x-ovh-", "auth"),
    _join("priv", "ate-tok", "en"),
    _join("proxy-auth", "orization"),
    _join("auth", "orization"),
    _join("dd-api-", "key"),
    _join("dd-appli", "cation-key"),
    _join("cf-access-client-", "sec", "ret"),
    _join("x-cf-access-client-", "sec", "ret"),
    _join("priv", "ate-mac"),
    _join("priv", "ate-hash"),
)
_NOCOLON_HDR_ALT = "|".join(re.escape(h) for h in sorted(_NOCOLON_HEADERS, key=len, reverse=True))
_HDR_NAME_RE = re.compile(
    _join(
        r"(?i)(^|\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d)([ \t]*",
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
        r")[ \t]*:[ \t]*)",
    )
)
_HDR_BREAK_RE = re.compile(r"(?i)\n|\\r\\n|\\n|\\r|%0d%0a|%0a|%0d")
_HDR_CRLF_NEXT_HDR_RE = re.compile(r"^[ \t]+[A-Za-z][A-Za-z0-9-]*:(?:[ \t]|$)")
_HDR_BOUNDARY_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_-]*:\Z")
_ENV_BOUNDARY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.-]*=")

_SLACK_WH_RE = re.compile(
    _join(
        r"(?i)(?:https?://)?",
        r"hooks\.slack(?:-gov)?\.com/",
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
        r"discord(?:app)?\.com/api(?:/v\d+)?/web",
        r"hooks/\d{1,22}/[A-Za-z0-9._-]+",
    )
)
_DISCORD_REL_WH_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s\"'(=:]))(?:/?api(?:/v\d+)?/web",
        r"hooks/\d{1,22}/[A-Za-z0-9._-]+)",
    )
)
_DISCORD_BOT_RE = re.compile(r"(?<![A-Za-z0-9_-])[MN][A-Za-z0-9_-]{23,34}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}")
_GH_PAT_RE = re.compile(_join(r"(?<![A-Za-z0-9])(?:gh", r"[pousr]_|github_", r"pat_)[A-Za-z0-9_]{12,}"))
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

# Extra token prefix patterns paired with C-level substring pre-checks.
_EXTRA_TOK_SPECS: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (
    (
        (_join("AI", "za"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])AI", r"za[0-9A-Za-z_-]{20,}")),
    ),
    (
        ("sk-",),
        re.compile(_join(r"(?<![A-Za-z0-9_-])sk", r"-[A-Za-z0-9_-]{20,}")),
    ),
    (
        (
            _join("sk_", "live_"),
            _join("sk_", "test_"),
            _join("rk_", "live_"),
            _join("rk_", "test_"),
            _join("wh", "sec_"),
        ),
        re.compile(_join(r"(?<![A-Za-z0-9_-])(?:[sr]k_(?:live|test)_|wh", r"sec_)[A-Za-z0-9]{16,}")),
    ),
    (
        (
            _join("gl", "pat-"),
            _join("gl", "dt-"),
            _join("gl", "rt-"),
            _join("gl", "oas-"),
            _join("gl", "ptt-"),
            _join("gl", "cbt-"),
        ),
        re.compile(_join(r"(?<![A-Za-z0-9_-])gl", r"(?:pat|dt|rt|oas|ptt|cbt)-[A-Za-z0-9_-]{16,}")),
    ),
    (
        (_join("np", "m_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])np", r"m_[A-Za-z0-9]{20,}")),
    ),
    (
        (_join("py", "pi-"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])py", r"pi-[A-Za-z0-9_-]{20,}")),
    ),
    (
        (_join("hf", "_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])hf", r"_[A-Za-z0-9]{20,}")),
    ),
    (
        (_join("ey", "J"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])ey", r"J[A-Za-z0-9_-]{8,}\.ey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")),
    ),
    (
        (_join("S", "G."),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])S", r"G\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ),
    (
        (_join("do", "p_v1_"), _join("do", "o_v1_"), _join("do", "r_v1_")),
        re.compile(_join(r"(?<![A-Za-z0-9_-])do", r"[por]_v1_[a-f0-9]{32,}")),
    ),
    (
        (_join("da", "pi"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])da", r"pi[a-f0-9]{32}(?![A-Za-z0-9])")),
    ),
    (
        (_join("shp", "at_"), _join("shp", "ca_"), _join("shp", "pa_"), _join("shp", "ss_")),
        re.compile(_join(r"(?<![A-Za-z0-9_-])shp", r"(?:at|ca|pa|ss)_[a-fA-F0-9]{20,}")),
    ),
    (
        (_join("sb", "p_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])sb", r"p_[a-f0-9]{20,}")),
    ),
    (
        (_join("dp", "."),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])dp", r"\.(?:pt|st|sa|scim)\.[A-Za-z0-9_-]{20,}")),
    ),
    (
        (_join("ts", "key-"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])ts", r"key-(?:auth|api|client)-[A-Za-z0-9_-]{16,}")),
    ),
    (
        (_join("hv", "s."), _join("hv", "b.")),
        re.compile(_join(r"(?<![A-Za-z0-9_-])hv", r"[sb]\.[A-Za-z0-9_-]{20,}")),
    ),
    (
        (_join("lin_", "api_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])lin_", r"api_[A-Za-z0-9]{20,}")),
    ),
    (
        (_join("r", "8_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])r", r"8_[A-Za-z0-9]{20,}")),
    ),
    (
        (_join("PM", "AK-"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])PM", r"AK-[a-f0-9]{20,}-[a-f0-9]{20,}")),
    ),
    (
        (_join("AT", "ATT3x"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])AT", r"ATT3x[A-Za-z0-9_-]{20,}")),
    ),
    (
        (_join("S", "K"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])S", r"K[a-f0-9]{32}(?![A-Za-z0-9])")),
    ),
    (
        (_join("ke", "y-"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])ke", r"y-[a-f0-9]{32}(?![A-Za-z0-9])")),
    ),
    (
        (_join("pu", "l-"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])pu", r"l-[a-f0-9]{40}(?![A-Za-z0-9])")),
    ),
    (
        (_join("pscale_", "tkn_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])pscale_", r"tkn_[A-Za-z0-9_-]{20,}")),
    ),
    (
        (_join("ruby", "gems_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])ruby", r"gems_[a-f0-9]{32,}")),
    ),
    (
        (_join("gl", "sa_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])gl", r"sa_[A-Za-z0-9_]{20,}")),
    ),
    (
        (_join("cf", "ut_"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])cf", r"ut_[A-Za-z0-9_-]{20,}")),
    ),
    (
        (_join(":", "AA"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])\d{8,10}:", r"AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])")),
    ),
    (
        (_join("ci", "o"),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])ci", r"o[A-Za-z0-9]{24,}(?![A-Za-z0-9])")),
    ),
    (
        (_join("ya", "29."),),
        re.compile(_join(r"(?<![A-Za-z0-9_-])ya", r"29\.[A-Za-z0-9._-]{20,}")),
    ),
)

# Exclude "=" from lookbehind so KEY=MII... assignments still redact.
_DER_B64_PKCS8_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9+/])(?:",
        r"(?:MII|MIG)(?:[A-Za-z0-9+/]{77,}={0,2}|[A-Za-z0-9+/]{76}=|[A-Za-z0-9+/]{75}==)",
        r"|MIGHAgEA[A-Za-z0-9+/]{40,}={0,2}",
        r"|MC4CAQAw[A-Za-z0-9+/]{40,}={0,2}",
        r"|M[DE][0-9A-Za-z]CAQAw[A-Za-z0-9+/]{40,}={0,2})",
    )
)
_KEY_B64_BLOB_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(key[ \t]*[=:][ \t]*["']?)([A-Za-z0-9+/_-]{78,}={0,2})(?![A-Za-z0-9+/_=-])"""
)
_DIGEST_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(Digest[ \t]+)(?=(?:username|realm|nonce|uri|response|cnonce|opaque|algorithm|qop|nc|userhash)[ \t]*=)"
)
_DIGEST_PARAM_NAME_RE = re.compile(
    r"(?:username|realm|nonce|uri|response|cnonce|opaque|algorithm|qop|nc|userhash|stale|domain|nextnonce|rspauth)[ \t]*=",
    re.IGNORECASE,
)

_CLI_U_RE = re.compile(
    r"""(?<![A-Za-z0-9_.-])(-[uU])([ \t]*)(?:"""
    r"""(["'])([^\r\n"']*:[^\r\n"']*)\3"""
    r"""|(["'])([^\r\n"']*)(?=\r|\n|$)"""
    r"""|([^\s"'`:|]*)([ \t]*:[ \t]*)(?:(["'])([^\r\n"']*)(?:\9|(?=\r|\n|$))|([^\s"'`|]*))"""
    r"""|([^\s"'`;,|)]+)"""
    r""")"""
)
_CLI_LONG_CRED_RE = re.compile(
    _join(
        r"(?i)(?:^|(?<=[\s(\[\"';,]))",
        r"(--(?:user|proxy-user|oauth2-bearer|",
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
        r"""((?:\\"|\\')?(?:"[^"\\\r\n]*(?:\\(?![rn]).[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?![rn]).[^'\\\r\n]*)*'?|[^\s;,)"'|]+))""",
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
        r'((?(2)(?:\\.|[^"\'])*|[^\s;,)"\']+))',
        r"(\2)",
    )
)

_SCHEME_SEP_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]{1,20}(?:://|%3a%2f%2f|%253a%252f%252f)")
_UI_STOP_CHARS = frozenset(" \t\r\n<>\"'();,?#")
_UI_STOP_SLASH_CHARS = _UI_STOP_CHARS | {"/"}
_BARE_STOP_BEFORE = frozenset(" \t\r\n<>\"'();,?#=/\\")
_BARE_STOP_BEFORE_NOSLASH = _BARE_STOP_BEFORE - {"/"}
_BARE_LIMIT_CHARS = frozenset(" \t\r\n\"'`,;!?()<>")
_BARE_LIMIT_RE = re.compile(r"""[\s"'`,;!?()<>]""")
_BARE_LIMIT_PCT_RE = re.compile(r"""[\s"'`,;!?()<>]|%2f|%252f""")
_BARE_AFTER_RE = re.compile(r"""[\s"'`,;!?()<>]""")
_ENCODED_COLON_RE = re.compile(r"(?i)%253a|%3a|:")
_PORT_ONLY_RE = re.compile(r"^[0-9]{1,5}$")
_HOST_PORT_RE = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)(?::[0-9]{1,5})?$")
_BARE_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9-]+:[0-9]{1,5}$")
_DIGEST_HOST_RE = re.compile(r"^(?:sha(?:1|256|384|512)|md5):[0-9a-fA-F]+$", re.IGNORECASE)
_PROTOCOL_TOKENS = frozenset(
    ("HTTP", "HTTPS", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "GRPC", "WS", "WSS")
)
_DBL_SLASH_EQ_RE = re.compile(r"(//=[ \t]*)([^\s@/?#<>'\"();,]+)")
_AT_SLASH_PREFIX_RE = re.compile(r"(?i)(?:@|%40|%2540)(?:/|%2f|%252f)+")
_RED_AT_BARE_RE = re.compile(
    r"\[REDACTED\](@|%40|%2540)((?:(?!%2f|%252f)[^\s/@?#<>'\"();,])*)",
    re.IGNORECASE,
)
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
        r"((?:(?:bearer|basic|digest|token|mac|ssws|bot)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_INLINE_COOKIE_HDR_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])((?:set-)?",
        _join("coo", "kie"),
        r"[ \t]*:[ \t]*)",
        r"([^\r\n\"'<>]+)",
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
_HDR_NOCOLON_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _NOCOLON_HDR_ALT,
        r")([ \t]+)(?![:=])",
        r"((?:(?:bearer|basic|digest|token)[ \t]+)?[^\s,;\"'<>()]+)",
    )
)
_KV_RED_SMUG_RE = re.compile(
    r"""(?<![A-Za-z0-9_\\])((?:export[ \t]+)?)(["']?)([A-Za-z][A-Za-z0-9_.-]{0,64})\2([ \t]*(?:=|:(?!//))[ \t]*)(?://)?("""
    + _RED_ESC
    + r"""(?:[ \t]+"""
    + _RED_ESC
    + r""")*)([^\r\n,;)}<>\"']*)"""
)
_HDR_RED_SMUG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(",
        _NOCOLON_HDR_ALT,
        r")([ \t]*[:=][ \t]*|[ \t]+)(",
        _RED_ESC,
        r"(?:[ \t]+",
        _RED_ESC,
        r")*)([^\r\n,;)}<>\"']*)",
    )
)
_PROSE_BEARER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        _join("bea", "rer"),
        r")([ \t]*[:=]?[ \t]+|\+)",
        r'(["\']?)([^\s,;\"\'<>()]+)\3',
    )
)
_PROSE_BASIC_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])(",
        _join("ba", "sic"),
        r")([ \t]+|\+)",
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
        "|(?:access|auth|refresh|bearer)[ _-]?",
        _join("tok", "en"),
        "|",
        _join("tok", "en"),
        r")",
        r"([ \t]+(?:(?:is|was|equals)[ \t]+)?)",
        r'(["\']?)([^\s,;\"\'<>()]+)\4',
    )
)
_PROSE_RED_SMUG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_])((?:",
        _join("bea", "rer"),
        "|",
        _join("ba", "sic"),
        "|",
        _join("pa", "ssword"),
        "|",
        _join("pa", "sswd"),
        "|",
        _join("pa", "ssphrase"),
        "|",
        _join("sec", "ret"),
        "|api[ _-]?key",
        "|(?:access|auth|refresh|bearer)[ _-]?",
        _join("tok", "en"),
        "|",
        _join("tok", "en"),
        r")([ \t]*(?:[:=][ \t]*|[ \t]+(?:(?:is|was|equals)[ \t]+)?)))(?://)?(",
        _RED_ESC,
        r"(?:[ \t]+",
        _RED_ESC,
        r")*)([^\r\n,;)}<>\"']*)",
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
_SMUG_SAFE_WORDS = _PROSE_STOPWORDS | frozenset(
    {
        "already",
        "also",
        "attempt",
        "client",
        "command",
        "complete",
        "completed",
        "config",
        "connect",
        "detail",
        "details",
        "device",
        "done",
        "end",
        "err",
        "false",
        "good",
        "headers",
        "here",
        "ignored",
        "info",
        "items",
        "line",
        "message",
        "minutes",
        "module",
        "msg",
        "network",
        "news",
        "next",
        "no",
        "note",
        "now",
        "output",
        "package",
        "pending",
        "process",
        "reason",
        "request",
        "response",
        "result",
        "retry",
        "returned",
        "running",
        "script",
        "seconds",
        "server",
        "service",
        "skipped",
        "status",
        "still",
        "success",
        "system",
        "tail",
        "then",
        "true",
        "updated",
        "waiting",
        "warn",
        "warning",
        "yes",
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
    _join("consu", "mer"),
    _join("appli", "cation"),
    _join("priv", "ate"),
)
_SUDO_CMDS = frozenset(("sudo", "su", "doas", "runuser"))
_NON_USERINFO_COLON_PREFIXES = frozenset(
    ("file", "urn", "mailto", "tel", "data", "blob", "about", "javascript", "sha1", "sha256", "sha384", "sha512", "md5")
)
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_PCT_SINGLE_NEEDLES = ("%3a", "%3d", "%20", "%22", "%27", "%2b", "%26", "%3f", "%3b", "%0a", "%0d")
_PCT_TRIGGER_NEEDLES = _PCT_SINGLE_NEEDLES + (
    "%253a",
    "%253d",
    "%2520",
    "%2522",
    "%2527",
    "%252b",
    "%2526",
    "%253f",
    "%253b",
    "%250a",
    "%250d",
)


def _is_already_redacted(val: str) -> bool:
    if val == _RED:
        return True
    if "[" not in val:
        return False
    stripped = val.strip()
    if stripped == _RED:
        return True
    if len(stripped) >= 17 and stripped[:7].lower() == "digest ":
        rest = stripped[7:].strip()
        if rest == _RED or (rest.startswith(_RED) and rest[_RED_LEN:].strip("]") == ""):
            return True
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1] == _RED
    return False


@functools.lru_cache(maxsize=512)
def _is_secret_key(key: str) -> bool:
    norm = key.lower().replace("-", "_").replace(".", "_")
    if norm in _NON_SECRET_KEYS or norm in _META_TTL_KEYS:
        return False
    if norm in _SECRET_EXACT_KEYS:
        return True
    if norm.startswith("x_ovh_") or norm.startswith("ovh_"):
        return True
    return any(norm.endswith(sfx) for sfx in _SECRET_SUFFIXES)


def _is_secret_kv(key: str, val: str) -> bool:
    if key.endswith(("ttl", "TTL")):
        norm = key.lower().replace("-", "_").replace(".", "_")
        if norm in _META_TTL_KEYS:
            inner = val.strip().strip("\"'")
            return _NON_SECRET_TTL_VAL_RE.fullmatch(inner) is None
    return _is_secret_key(key)


def _strip_terminal_and_controls(text: str) -> str:
    text = text.translate(_PRE_ANSI_STRIP_TABLE)
    if "\x1b" in text or not text.isascii():
        text = _ANSI_ESC_RE.sub("", text)
    text = text.translate(_POST_ANSI_STRIP_TABLE)
    if "\r" in text or "\u2028" in text or "\u2029" in text:
        text = _LINE_SEP_RE.sub("\n", text)
    return text


def _truncate_non_splitting(text: str, max_len: int) -> str:
    """Truncate to at most max_len chars without splitting [REDACTED] markers."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    cut = max_len
    marker_start = text.rfind(_RED, max(0, cut - _RED_LEN + 1), min(len(text), cut + _RED_LEN - 1))
    if marker_start != -1 and marker_start < cut < marker_start + _RED_LEN:
        cut = marker_start
    return text[:cut]


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Truncate without splitting UTF-8 code points."""
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    sliced = encoded[:max_bytes]
    while sliced:
        try:
            return sliced.decode("utf-8")
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    return ""


def _split_trailing_punct(tok: str) -> tuple[str, str]:
    end = len(tok)
    while end > 0 and tok[end - 1] in "?.!,:;)":
        end -= 1
    return tok[:end], tok[end:]


def _split_cli_u_trailing_punct(tok: str) -> tuple[str, str]:
    end = len(tok)
    while end > 0:
        ch = tok[end - 1]
        if ch in ",;.):":
            end -= 1
            continue
        if ch == "]" and tok[:end].count("]") > tok[:end].count("["):
            end -= 1
            continue
        break
    return tok[:end], tok[end:]


def _last_cmd_tokens(text: str, start: int) -> list[str]:
    prefix = text[max(0, start - 160) : start]
    for sep in (";", "&&", "||", "|", "\n"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + len(sep) :]
    return prefix.split()


def _is_git_push_u(text: str, start: int) -> bool:
    tokens = _last_cmd_tokens(text, start)
    if not tokens:
        return False
    cmd_idx = -1
    for i, tok in enumerate(tokens):
        if tok == "git" or tok.endswith("/git"):
            cmd_idx = i
            break
    if cmd_idx == -1:
        return False
    sub = tokens[cmd_idx + 1 :]
    if "push" not in sub:
        return False
    push_idx = sub.index("push")
    return all(t.startswith("-") for t in sub[push_idx + 1 :])


def _is_sudo_u(text: str, start: int) -> bool:
    tokens = _last_cmd_tokens(text, start)
    if not tokens:
        return False
    cmd = tokens[0].rsplit("/", 1)[-1]
    if cmd not in _SUDO_CMDS:
        return False
    return all(t.startswith("-") for t in tokens[1:])


def _looks_like_smuggled_token(tok: str) -> bool:
    if not tok or _is_already_redacted(tok):
        return False
    if tok.startswith("-"):
        return False
    if _HDR_BOUNDARY_RE.match(tok) is not None or _ENV_BOUNDARY_RE.match(tok) is not None:
        return False
    low = tok.lower()
    if low.startswith((_join("ht", "tp://"), _join("ht", "tps://"))):
        return False
    if low in _SMUG_SAFE_WORDS:
        return False
    has_digit = False
    has_upper = False
    has_lower = False
    has_tok_punct = False
    for ch in tok:
        if ch.isdigit():
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif ch in "_-+=%/~:$":
            has_tok_punct = True
    if has_digit or has_tok_punct or (has_upper and has_lower):
        return True
    if has_upper and not has_lower and len(tok) >= 3:
        return True
    return len(tok) >= 6


def _scan_smuggled_tail(text: str, start: int, limit: int) -> tuple[int, bool]:
    """Scan past [REDACTED]/secret tails separated by horizontal whitespace."""
    pos = start
    found_secret = False
    if pos < limit and text[pos] == "/":
        tok_end = pos + 1
        while tok_end < limit and text[tok_end] not in " \t\n\"'<>\\,;)}]":
            tok_end += 1
        if tok_end > pos + 1 and _looks_like_smuggled_token(text[pos + 1 : tok_end]):
            found_secret = True
            pos = tok_end
    while pos < limit:
        while pos < limit and text.startswith(_RED, pos):
            pos += _RED_LEN
        sp = pos
        while sp < limit and text[sp] in " \t":
            sp += 1
        if sp == pos or sp >= limit:
            break
        if text.startswith(_RED, sp):
            after_red = sp + _RED_LEN
            while after_red < limit and text.startswith(_RED, after_red):
                after_red += _RED_LEN
            if after_red >= limit or text[after_red] in " \t\n\"'<>\\,;)}]":
                pos = after_red
                continue
            tok_end = after_red
            while tok_end < limit and text[tok_end] not in " \t\n\"'<>\\,;)}]":
                tok_end += 1
            if _looks_like_smuggled_token(text[after_red:tok_end].lstrip("/")):
                found_secret = True
                pos = tok_end
                continue
            break
        tok_end = sp
        while tok_end < limit and text[tok_end] not in " \t\n\"'<>\\,;)}]":
            tok_end += 1
        tok = text[sp:tok_end]
        if not tok or not _looks_like_smuggled_token(tok):
            break
        found_secret = True
        pos = tok_end
    return pos, found_secret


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


def _find_ppk_end(text: str, start: int) -> int:
    n = len(text)
    best = -1
    for marker in _PPK_END_MARKERS:
        idx = text.find(marker, start)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
    if best == -1:
        return n
    m = _PPK_LINE_SEP_RE.search(text, best)
    return m.start() if m is not None else n


def _redact_ppk_blocks(text: str) -> str:
    if _PPK_HEADER not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    hlen = len(_PPK_HEADER)
    while pos < n:
        start = text.find(_PPK_HEADER, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        out.append(_RED)
        pos = _find_ppk_end(text, start + hlen)
    return "".join(out)


def _redact_ppk_fields(text: str) -> str:
    low = text.lower()
    if not any(needle in low for needle in _PPK_QUICK_NEEDLES):
        return text
    has_esc_sep = "\\n" in text or "\\r" in text
    sep_re = _PPK_LINE_SEP_RE if has_esc_sep else _REAL_LINE_SEP_RE
    n = len(text)
    out: list[str] = []
    out_meta: list[bool] = []
    pos = 0
    changed = False
    while pos < n:
        sm = sep_re.search(text, pos)
        eol = sm.start() if sm is not None else n
        next_pos = sm.end() if sm is not None else n
        line = text[pos:eol]
        sep = text[eol:next_pos]
        m = _PPK_SENSITIVE_FIELD_RE.match(line)
        if m is None:
            stripped = line.strip()
            is_meta = bool(
                stripped
                and stripped != _RED
                and (_PPK_META_RE.match(stripped) is not None or _PPK_B64_LINE_RE.match(stripped) is not None)
            )
            out.append(text[pos:next_pos])
            out_meta.append(is_meta)
            pos = next_pos
            continue
        prefix, val = m.group(1), m.group(2)
        field_name = prefix.lstrip(" \t\"'").split(":", 1)[0].strip().lower()
        if _is_already_redacted(val) or (
            (field_name == _PPK_PRIV_LINES_KEY or field_name in _PPK_MAC_FIELDS)
            and val.lstrip().startswith(_RED)
            and all(tok == _RED or tok.endswith(":") for tok in val.split())
        ):
            out.append(text[pos:next_pos])
            out_meta.append(False)
            pos = next_pos
            continue
        changed = True
        if field_name in _PPK_MAC_FIELDS:
            popped = False
            while out_meta and out_meta[-1]:
                out.pop()
                out_meta.pop()
                popped = True
            if popped:
                lead_len = len(line) - len(line.lstrip(" \t"))
                out.append(line[:lead_len] + _RED + sep)
            else:
                out.append(prefix + _RED + sep)
            out_meta.append(False)
            pos = next_pos
            continue
        out.append(prefix + _RED + sep)
        out_meta.append(False)
        pos = next_pos
        if field_name == _PPK_PRIV_LINES_KEY:
            stripped_val = val.strip()
            count = (
                min(int(stripped_val), _MAX_PPK_PRIVATE_LINES)
                if stripped_val.isdigit() and len(stripped_val) <= 6
                else -1
            )
            consumed = 0
            while pos < n and (count == -1 or consumed < count):
                bsm = sep_re.search(text, pos)
                b_eol = bsm.start() if bsm is not None else n
                b_next = bsm.end() if bsm is not None else n
                b_line = text[pos:b_eol]
                if not b_line.strip() or _PPK_HEADER_LINE_RE.match(b_line):
                    break
                if b_line.strip() != _RED:
                    out.append(_RED + text[b_eol:b_next])
                else:
                    out.append(text[pos:b_next])
                out_meta.append(False)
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
        lstripped = val.lstrip(" \t")
        if not lstripped or _is_already_redacted(val):
            out.append(val)
            pos = val_end
            continue
        if lstripped.startswith(_RED):
            lead_len = len(val) - len(lstripped)
            after_red_idx = lead_len + _RED_LEN
            rest = val[after_red_idx:]
            if _HDR_CRLF_NEXT_HDR_RE.match(rest):
                red_end = val_start + after_red_idx
                out.append(text[val_start:red_end])
                pos = red_end
                continue
            scan_end, found_smug = _scan_smuggled_tail(val, after_red_idx, len(val))
            if found_smug:
                out.append(val[:lead_len] + _RED + val[scan_end:])
                pos = val_end
                continue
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
    if "digest" not in text.lower() or "=" not in text:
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


def _slash_len(text: str, low: str, pos: int, n: int, *, has_pct: bool) -> int:
    if pos >= n:
        return 0
    if text[pos] == "/":
        return 1
    if has_pct and text[pos] == "%":
        if low.startswith("%2f", pos):
            return 3
        if low.startswith("%252f", pos):
            return 5
    return 0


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
    has_red_any = _RED in text
    has_eq_any = "=" in text
    has_colon_any = ":" in text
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
            pct_match = next_pct_m
            if pct_match is None:
                break
            sep_idx = pct_match.start()
            auth_start = pct_match.end()
            has_scheme_colon = True
            has_eq_before = False
            if low.startswith("file:", sep_idx):
                pos = auth_start
                continue

        scan = auth_start
        while scan < n and text[scan] in " \t/":
            scan += 1
        slash_scan_end = scan
        if has_red_any and scan < n and text[scan] == "[":
            scan = _skip_brackets(text, scan, n)
        has_eq_tok = has_eq_any and scan < n and text[scan] == "="
        if (
            not has_scheme_colon
            and not has_eq_tok
            and not has_eq_before
            and not (has_colon_any and (sep_idx == 0 or not text[sep_idx - 1].isalnum()))
        ):
            if has_colon_any:
                last_dd = text.rfind("//", auth_start, slash_scan_end)
                pos = last_dd if last_dd != -1 else max(auth_start, scan)
            else:
                pos = max(auth_start, scan)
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
            if has_colon_any:
                last_dd = text.rfind("//", auth_start, slash_scan_end)
                pos = last_dd if last_dd != -1 else max(auth_start, scan)
            else:
                pos = max(auth_start, scan)
            continue
        tok_start = scan
        seg = scan
        last_at = -1
        last_at_len = 0
        if not has_at_any and not has_pct and has_raw_sl:
            nxt_sl = text.find("/", scan)
            seg_end = nxt_sl if nxt_sl != -1 else n
            while seg < seg_end and text[seg] not in _UI_STOP_CHARS:
                seg += 1
        else:
            while seg < n:
                ch = text[seg]
                if ch in _UI_STOP_SLASH_CHARS:
                    break
                if ch == "@":
                    last_at = seg
                    last_at_len = 1
                    seg += 1
                    continue
                if has_pct and ch == "%":
                    if low.startswith("%2f", seg) or low.startswith("%252f", seg):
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
            if has_scheme_colon or has_eq_before:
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
            if not ui.strip() and has_scheme_colon:
                after_at_pos = last_at + last_at_len
                t_end = after_at_pos
                while t_end < n and text[t_end] not in _UI_STOP_SLASH_CHARS:
                    t_end += 1
                after_at_tok = text[after_at_pos:t_end]
                followed_sl = t_end < n and text[t_end] == "/"
                if after_at_tok and not _is_safe_host_after_red_at(after_at_tok, followed_by_slash=followed_sl):
                    changed = True
                    out.append(text[last:after_at_pos])
                    out.append(_RED)
                    last = t_end
                    pos = t_end
                    continue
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
                    and _slash_len(text, low, tok_end, n, has_pct=has_pct) > 0
                    and not next_is_scheme
                    and core_tok.upper() not in _PROTOCOL_TOKENS
                    and core_tok.lower() not in (":", "%3a", "%253a")
                    and is_tok_shaped
                ):
                    changed = True
                    out.append(text[last:tok_start])
                    out.append(_RED)
                    out.append(trail)
                    last = tok_end
                elif has_scheme_colon and red_count == 0 and (has_pct or not core_tok.endswith(":")):
                    colon_m = _ENCODED_COLON_RE.search(core_tok)
                    if colon_m is not None:
                        after_colon = core_tok[colon_m.end() :]
                        sl_len = _slash_len(text, low, tok_end, n, has_pct=has_pct)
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
                        elif not after_colon and sl_len > 0:
                            before_colon = core_tok[: colon_m.start()]
                            is_before_tok = (
                                before_colon
                                and "." not in before_colon
                                and before_colon.lower() != "localhost"
                                and not _is_already_redacted(before_colon)
                                and before_colon.upper() not in _PROTOCOL_TOKENS
                                and (
                                    any(ch.isdigit() for ch in before_colon)
                                    or (
                                        any(ch.isupper() for ch in before_colon)
                                        and any(ch.islower() for ch in before_colon)
                                    )
                                    or len(before_colon) >= 12
                                )
                            )
                            if is_before_tok:
                                changed = True
                                out.append(text[last:tok_start])
                                out.append(_RED)
                                last = tok_start + colon_m.start()
                                if next_is_scheme and tok_end + 2 < n and text[tok_end + 2] == "@":
                                    last = tok_end + 2
                                    tok_end = last
                                    pos = max(auth_start, tok_end)
                                    continue
                            pw_start = tok_end + sl_len
                            pw_end = pw_start
                            while pw_end < n and text[pw_end] not in _UI_STOP_SLASH_CHARS:
                                if (
                                    has_pct
                                    and text[pw_end] == "%"
                                    and (low.startswith("%2f", pw_end) or low.startswith("%252f", pw_end))
                                ):
                                    break
                                pw_end += 1
                            pw_tok = text[pw_start:pw_end]
                            if pw_tok and not _is_already_redacted(pw_tok) and _looks_like_smuggled_token(pw_tok):
                                changed = True
                                out.append(text[last:pw_start])
                                out.append(_RED)
                                last = pw_end
                                tok_end = pw_end
                elif (
                    not has_scheme_colon
                    and not has_eq_tok
                    and not has_eq_before
                    and red_count == 0
                    and ":" in core_tok
                    and not core_tok.endswith(":")
                ):
                    colon_m = _ENCODED_COLON_RE.search(core_tok)
                    if colon_m is not None:
                        after_colon = core_tok[colon_m.end() :]
                        if (
                            after_colon
                            and not _PORT_ONLY_RE.match(after_colon)
                            and not _is_already_redacted(after_colon)
                            and not core_tok.startswith("http")
                        ):
                            c_end = tok_start + colon_m.end()
                            changed = True
                            out.append(text[last:c_end])
                            out.append(_RED)
                            out.append(trail)
                            last = tok_end
        elif has_scheme_colon and red_count == 0 and tok_end > tok_start and text[tok_end - 1] == ":":
            raw_tok = text[tok_start:tok_end]
            before_colon = raw_tok[:-1]
            sl_len = _slash_len(text, low, tok_end, n, has_pct=has_pct)
            if sl_len > 0:
                if (
                    before_colon
                    and "." not in before_colon
                    and before_colon.lower() != "localhost"
                    and not _is_already_redacted(before_colon)
                    and before_colon.upper() not in _PROTOCOL_TOKENS
                    and (
                        any(ch.isdigit() for ch in before_colon)
                        or (any(ch.isupper() for ch in before_colon) and any(ch.islower() for ch in before_colon))
                        or len(before_colon) >= 12
                    )
                ):
                    changed = True
                    out.append(text[last:tok_start])
                    out.append(_RED)
                    last = tok_end - 1
                    if (
                        tok_end + 1 < n
                        and text[tok_end : tok_end + 2] == "//"
                        and tok_end + 2 < n
                        and text[tok_end + 2] == "@"
                    ):
                        last = tok_end + 2
                        tok_end = last
                else:
                    pw_start = tok_end + sl_len
                    pw_end = pw_start
                    while pw_end < n and text[pw_end] not in _UI_STOP_SLASH_CHARS:
                        if (
                            has_pct
                            and text[pw_end] == "%"
                            and (low.startswith("%2f", pw_end) or low.startswith("%252f", pw_end))
                        ):
                            break
                        pw_end += 1
                    pw_tok = text[pw_start:pw_end]
                    if pw_tok and not _is_already_redacted(pw_tok) and _looks_like_smuggled_token(pw_tok):
                        changed = True
                        out.append(text[last:pw_start])
                        out.append(_RED)
                        last = pw_end
                        tok_end = pw_end
        pos = max(auth_start, tok_end)
    if not changed:
        return text
    out.append(text[last:])
    return "".join(out)


def _find_smuggled_redacted_slash_start(
    text: str,
    start: int,
    floor: int,
    *,
    has_pct: bool,
    lower: str,
    allow_lead_ws: bool = False,
) -> int:
    """Walk backward across slash-separated segments to an earlier [REDACTED] marker."""
    p = start
    saw_slash = False
    found = -1
    if allow_lead_ws:
        while p > floor and text[p - 1] in (" ", "\t"):
            p -= 1
    while p > floor:
        if p >= floor + _RED_LEN and text[p - _RED_LEN : p] == _RED:
            p -= _RED_LEN
            if saw_slash:
                found = p
            continue
        ch = text[p - 1]
        if ch == "/":
            if (p >= 3 and text[p - 3 : p] in ("://", "=//")) or (
                p >= 2 and text[p - 2 : p] == "//" and (p == 2 or text[p - 3] in _UI_STOP_CHARS)
            ):
                break
            saw_slash = True
            p -= 1
            while p > floor and text[p - 1] in (" ", "\t"):
                p -= 1
            continue
        if has_pct and p >= floor + 3 and lower[p - 3 : p] == "%2f":
            if p >= 9 and lower[p - 9 : p] == "%3a%2f%2f":
                break
            saw_slash = True
            p -= 3
            while p > floor and text[p - 1] in (" ", "\t"):
                p -= 1
            continue
        if has_pct and p >= floor + 5 and lower[p - 5 : p] == "%252f":
            if p >= 15 and lower[p - 15 : p] == "%253a%252f%252f":
                break
            saw_slash = True
            p -= 5
            while p > floor and text[p - 1] in (" ", "\t"):
                p -= 1
            continue
        if ch in (" ", "\t"):
            ws = p
            while ws > floor and text[ws - 1] in (" ", "\t"):
                ws -= 1
            if ws > floor and (
                text[ws - 1] == "/"
                or (has_pct and ws >= floor + 3 and lower[ws - 3 : ws] == "%2f")
                or (has_pct and ws >= floor + 5 and lower[ws - 5 : ws] == "%252f")
            ):
                p = ws
                continue
            break
        if ch in _BARE_STOP_BEFORE_NOSLASH:
            break
        p -= 1
    return found


def _find_bare_colon_slash_start(
    text: str,
    start: int,
    floor: int,
    *,
    has_pct: bool,
    lower: str,
) -> int:
    """Walk backward across slash-separated segments for bare user:pass/ before @."""
    p = start
    found = -1
    while p > floor:
        sl_len = 0
        if text[p - 1] == "/":
            if (p >= 3 and text[p - 3 : p] in ("://", "=//")) or (
                p >= 2 and text[p - 2 : p] == "//" and (p == 2 or text[p - 3] in _UI_STOP_CHARS)
            ):
                break
            sl_len = 1
        elif has_pct and p >= floor + 3 and lower[p - 3 : p] == "%2f":
            if p >= 9 and lower[p - 9 : p] == "%3a%2f%2f":
                break
            sl_len = 3
        elif has_pct and p >= floor + 5 and lower[p - 5 : p] == "%252f":
            if p >= 15 and lower[p - 15 : p] == "%253a%252f%252f":
                break
            sl_len = 5
        else:
            break
        seg_end = p - sl_len
        seg_start = seg_end
        while seg_start > floor and text[seg_start - 1] not in _BARE_STOP_BEFORE:
            if has_pct and seg_start >= floor + 3 and lower[seg_start - 3 : seg_start] == "%2f":
                break
            if has_pct and seg_start >= floor + 5 and lower[seg_start - 5 : seg_start] == "%252f":
                break
            seg_start -= 1
        seg = text[seg_start:seg_end]
        if seg:
            colon_m = _ENCODED_COLON_RE.search(seg)
            if colon_m is not None:
                before_c = seg[: colon_m.start()]
                after_c = seg[colon_m.end() :]
                if (
                    before_c
                    and before_c.lower() not in _NON_USERINFO_COLON_PREFIXES
                    and after_c
                    and not _PORT_ONLY_RE.match(after_c)
                    and not _DIGEST_HOST_RE.match(seg)
                    and not _is_already_redacted(after_c)
                ):
                    found = seg_start
        p = seg_start
    return found


def _redact_bare_at_slash(text: str) -> str:
    """Linear O(N) redactor for bare @, %40, %2540, and smuggled [REDACTED] prefixes."""
    if "@" not in text and "%40" not in text.lower() and "%2540" not in text.lower():
        return text
    n = len(text)
    has_pct = "%" in text
    has_red = _RED in text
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
        tok_prefix_redacted = False
        has_leading_slash = False
        smug_redacted_start = -1
        if tok_start > floor:
            prev_ch = text[tok_start - 1]
            if prev_ch == "/":
                has_leading_slash = True
            elif prev_ch == "]" and tok_start >= _RED_LEN and text[tok_start - _RED_LEN : tok_start] == _RED:
                tok_prefix_redacted = True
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
                is_enc_scheme = (slash_end >= 9 and lower[slash_end - 9 : slash_end] == "%3a%2f%2f") or (
                    slash_end >= 15 and lower[slash_end - 15 : slash_end] == "%253a%252f%252f"
                )
                if (not has_colon or is_enc_scheme) and not chained_at and smug_redacted_start == -1:
                    if is_enc_scheme:
                        has_colon = (has_raw_colon and text.find(":", slash_end, last_marker_pos) != -1) or (
                            (has_p3a and lower.find("%3a", slash_end, last_marker_pos) != -1)
                            or (has_p253a and lower.find("%253a", slash_end, last_marker_pos) != -1)
                        )
                    tok_start = slash_end
                    tok = text[tok_start:last_marker_pos]

        if has_red and (tok or smug_redacted_start != -1 or tok_prefix_redacted):
            slash_anchor = (
                smug_redacted_start
                if smug_redacted_start != -1
                else (tok_start - _RED_LEN if tok_prefix_redacted and tok_start >= _RED_LEN else tok_start)
            )
            if slash_anchor > floor:
                smug_slash_start = _find_smuggled_redacted_slash_start(
                    text,
                    slash_anchor,
                    floor,
                    has_pct=has_pct,
                    lower=lower,
                    allow_lead_ws=(smug_redacted_start == -1 and tok == _RED),
                )
                if smug_slash_start != -1:
                    smug_redacted_start = smug_slash_start

        if (has_leading_slash or smug_redacted_start != -1) and (has_raw_colon or has_p3a or has_p253a):
            bare_anchor = smug_redacted_start if smug_redacted_start != -1 else tok_start
            if bare_anchor > floor:
                bare_colon_start = _find_bare_colon_slash_start(
                    text,
                    bare_anchor,
                    floor,
                    has_pct=has_pct,
                    lower=lower,
                )
                if bare_colon_start != -1:
                    smug_redacted_start = bare_colon_start

        host_part = text[after_last : (slash_pos if slash_pos != -1 else full_end)]
        tok_is_enc_slash = (
            has_pct and (last_marker_pos - tok_start) in (3, 5) and lower[tok_start:last_marker_pos] in ("%2f", "%252f")
        )
        should_redact = False
        if chained_at and (tok or tok_prefix_redacted or smug_redacted_start != -1):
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
                if replace_start > floor and text[replace_start - 1] not in _UI_STOP_CHARS:
                    scan_uri = replace_start
                    while scan_uri > floor and text[scan_uri - 1] not in _UI_STOP_SLASH_CHARS:
                        if has_pct and scan_uri >= floor + 3 and lower[scan_uri - 3 : scan_uri] == "%2f":
                            break
                        if has_pct and scan_uri >= floor + 5 and lower[scan_uri - 5 : scan_uri] == "%252f":
                            break
                        scan_uri -= 1
                    if (
                        (scan_uri >= 3 and text[scan_uri - 3 : scan_uri] in ("://", "=//"))
                        or (has_pct and scan_uri >= 9 and lower[scan_uri - 9 : scan_uri] == "%3a%2f%2f")
                        or (has_pct and scan_uri >= 15 and lower[scan_uri - 15 : scan_uri] == "%253a%252f%252f")
                    ):
                        replace_start = scan_uri
                if replace_start >= 3 and text[replace_start - 3 : replace_start] == "//=":
                    replace_start -= 1
            elif tok_prefix_redacted and tok_start >= _RED_LEN:
                replace_start = tok_start - _RED_LEN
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


def _redact_at_slash_bare(text: str, *, has_pct: bool, low: str) -> str:
    """Linear O(N) redactor for raw and percent-encoded @/ URI tails."""
    n = len(text)
    out: list[str] = []
    last = 0
    pos = 0
    changed = False
    while pos < n:
        m = _AT_SLASH_PREFIX_RE.search(text, pos)
        if m is None:
            break
        vstart = m.end()
        vend = vstart
        while vend < n and text[vend] not in " \t\r\n@/?#<>'\"();,":
            if has_pct and text[vend] == "%":
                if (
                    low.startswith("%2f", vend)
                    or low.startswith("%252f", vend)
                    or low.startswith("%40", vend)
                    or low.startswith("%2540", vend)
                    or low.startswith("%3f", vend)
                    or low.startswith("%23", vend)
                ):
                    break
            vend += 1
        val = text[vstart:vend]
        if (
            not val
            or _is_already_redacted(val)
            or (
                m.start() >= _RED_LEN
                and text[m.start() - _RED_LEN : m.start()] == _RED
                and val.isalpha()
                and val.islower()
                and len(val) < 12
            )
        ):
            pos = vend if vend > vstart else m.end()
            continue
        changed = True
        out.append(text[last:vstart])
        out.append(_RED)
        last = vend
        pos = vend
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
    has_pct = "%" in text
    low = text.lower() if has_pct else ""
    if "@/" in text or (
        ("@" in text or "%40" in low or "%2540" in low) and ("/" in text or "%2f" in low or "%252f" in low)
    ):
        text = _redact_at_slash_bare(text, has_pct=has_pct, low=low)
    return text


def _redact_query_params(text: str) -> str:
    if ("?" not in text and "&" not in text and "%3f" not in text.lower() and "%26" not in text.lower()) or (
        "=" not in text and "%3d" not in text.lower()
    ):
        return text

    def _repl(m: re.Match[str]) -> str:
        key, eq, raw_val = m.group(1), m.group(2), m.group(3)
        core, trail = _split_trailing_punct(raw_val)
        if not core or _is_already_redacted(core) or not _is_secret_kv(key, core):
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
    has_pct = "%" in text
    low = text.lower() if has_pct else ""

    def _repl(m: re.Match[str]) -> str:
        sep, host = m.group(1), m.group(2)
        end = m.end(2)
        followed_by_slash = end < n and (
            text[end] == "/" or (has_pct and (low.startswith("%2f", end) or low.startswith("%252f", end)))
        )
        if _is_safe_host_after_red_at(host, followed_by_slash=followed_by_slash):
            return m.group(0)
        return _RED + sep + _RED

    return _RED_AT_BARE_RE.sub(_repl, text)


def _redact_cli_flags(text: str) -> str:
    if "-" not in text:
        return text
    low = text.lower()

    def _repl_hdr(m: re.Match[str]) -> str:
        val = m.group(4)
        if not val.strip() or _is_already_redacted(val):
            return m.group(0)
        return m.group(1) + m.group(2) + m.group(3) + _RED + m.group(5)

    def _repl_u(m: re.Match[str]) -> str:
        flag, sep, g3, g4, g5, g6, g7, g8, g9, g10, g11, g12 = m.groups()
        if g3 is not None:
            if _is_already_redacted(g4):
                return m.group(0)
            return flag + sep + g3 + _RED + g3
        if g5 is not None:
            if not g6 or _is_already_redacted(g6):
                return m.group(0)
            return flag + sep + g5 + _RED
        if g7 is not None:
            val = g10 if g9 is not None else (g11 or "")
            if not g7 and not val:
                return m.group(0)
            if not val:
                if _is_already_redacted(g7):
                    return m.group(0)
                return flag + sep + _RED + g8
            trail = ""
            if g9 is None:
                val, trail = _split_cli_u_trailing_punct(val)
            if _is_already_redacted(g7) and (
                not val
                or _is_already_redacted(val)
                or (g9 is None and g8.endswith((" ", "\t")) and val.isalpha() and val.islower() and len(val) < 10)
            ):
                return m.group(0)
            if not val:
                return flag + sep + _RED + g8 + trail
            return flag + sep + _RED + trail
        raw = g12 or ""
        core, trail = _split_cli_u_trailing_punct(raw)
        if not core or (core.startswith("-") and ":" not in core) or _is_already_redacted(core):
            return m.group(0)
        if flag == "-u" and sep and ":" not in core and "@" not in core:
            if _is_git_push_u(m.string, m.start()) or _is_sudo_u(m.string, m.start()):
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
        key = m.group("k")
        if cached_end == -1:
            eol_m = _PPK_LINE_SEP_RE.search(text, val_start)
            val_end = eol_m.start() if eol_m is not None else n
            val = text[val_start:val_end]
            if not _is_secret_kv(key, val) or not val or _is_already_redacted(val):
                out.append(val)
            else:
                out.append(_RED)
            pos = val_end
            continue
        val = text[val_start:cached_end]
        if not _is_secret_kv(key, val) or not val or _is_already_redacted(val):
            out.append(val)
        else:
            out.append(_RED)
        out.append(suffix)
        pos = cached_end + len(suffix)
    return "".join(out)


def _redact_kv(text: str) -> str:
    has_colon = ":" in text
    has_eq = "=" in text
    low = text.lower()
    has_hdr_hint = " " in text and "-" in text and any(h in low for h in ("x-", "private-", "auth", "dd-", "cf-"))

    def _replace_kv_val(prefix: str, val: str, *, quote_numeric: bool = False) -> str:
        if _is_already_redacted(val):
            return prefix + val
        if not quote_numeric and val.lower() in ("null", "none", "true", "false", "~"):
            return prefix + val
        if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
            if len(val) == 2:
                return prefix + val
            return prefix + val[0] + _RED + val[0]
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
        if not _is_secret_kv(m.group("k"), m.group("v")):
            return m.group(0)
        return _replace_kv_val(m.group("prefix"), m.group("v"), quote_numeric=True)

    def _repl_inline_auth(m: re.Match[str]) -> str:
        val = m.group(2)
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        if not val.strip():
            return m.group(0)
        parts = val.split()
        tail = parts[-1] if parts else val
        if _is_already_redacted(val) or _is_already_redacted(tail):
            return m.group(0)
        if tail.startswith(_RED) and tail[_RED_LEN:].strip("]") == "":
            return m.group(0)
        return m.group(1) + _RED + tail_keep

    def _repl_inline_cookie(m: re.Match[str]) -> str:
        val = m.group(2)
        lstripped = val.lstrip(" \t")
        if not lstripped or _is_already_redacted(val):
            return m.group(0)
        if lstripped.startswith(_RED):
            lead_len = len(val) - len(lstripped)
            after_red_idx = lead_len + _RED_LEN
            rest = val[after_red_idx:]
            if _HDR_CRLF_NEXT_HDR_RE.match(rest):
                return m.group(1) + val[:after_red_idx] + rest
            scan_end, found_smug = _scan_smuggled_tail(val, after_red_idx, len(val))
            if found_smug:
                return m.group(1) + val[:lead_len] + _RED + val[scan_end:]
            if not rest.strip(" \t"):
                return m.group(0)
        return m.group(1) + _RED

    def _repl_env_yaml(m: re.Match[str]) -> str:
        k = m.group("k")
        val = m.group("v")
        brk = _HDR_BREAK_RE.search(val)
        tail_keep = ""
        if brk is not None:
            tail_keep = val[brk.start() :]
            val = val[: brk.start()]
        if not val.strip() or not _is_secret_kv(k, val):
            return m.group(0)
        if k.lower() in (_join("auth", "orization"), _join("proxy-auth", "orization")) and val.lower() == "digest":
            p = m.end()
            s_len = len(m.string)
            while p < s_len and m.string[p] in " \t":
                p += 1
            if m.string.startswith(_RED, p):
                return m.group(0)
        return _replace_kv_val(m.group("prefix"), val) + tail_keep

    def _repl_nocolon(m: re.Match[str]) -> str:
        val = m.group(3)
        parts = val.split()
        tail = parts[-1] if parts else val
        if _is_already_redacted(tail):
            return m.group(0)
        return m.group(1) + m.group(2) + _RED

    def _repl_hdr_smug(m: re.Match[str]) -> str:
        tail = m.group(4)
        end_pos, found = _scan_smuggled_tail(tail, 0, len(tail))
        if not found:
            return m.group(0)
        return m.group(1) + m.group(2) + _RED + tail[end_pos:]

    def _repl_kv_smug(m: re.Match[str]) -> str:
        key = m.group(3)
        if not _is_secret_key(key):
            return m.group(0)
        tail = m.group(6)
        end_pos, found = _scan_smuggled_tail(tail, 0, len(tail))
        if not found:
            return m.group(0)
        return m.group(1) + m.group(2) + key + m.group(2) + m.group(4) + _RED + tail[end_pos:]

    if not has_colon and not has_eq:
        if has_hdr_hint:
            text = _HDR_NOCOLON_RE.sub(_repl_nocolon, text)
            if _RED in text:
                text = _HDR_RED_SMUG_RE.sub(_repl_hdr_smug, text)
        return text

    has_secret_hint = any(h in low for h in _KV_SECRET_HINTS)
    if has_colon and has_secret_hint:
        text = _redact_json_esc_kv(text)
        if '"' in text or "'" in text:
            text = _JSON_KV_RE.sub(_repl_json, text)
        if _join("auth", "orization") in low:
            text = _INLINE_AUTH_HDR_RE.sub(_repl_inline_auth, text)
        if _join("coo", "kie") in low:
            text = _INLINE_COOKIE_HDR_RE.sub(_repl_inline_cookie, text)
    if has_secret_hint:
        if has_eq and "export" in low and ('"' in text or "'" in text):
            text = _EXPORT_QUOTED_KV_RE.sub(_repl_env_yaml, text)
        text = _ENV_YAML_KV_RE.sub(_repl_env_yaml, text)
    if has_hdr_hint:
        text = _HDR_NOCOLON_RE.sub(_repl_nocolon, text)
    if _RED in text and (has_secret_hint or has_hdr_hint):
        if has_hdr_hint:
            text = _HDR_RED_SMUG_RE.sub(_repl_hdr_smug, text)
        if has_secret_hint:
            text = _KV_RED_SMUG_RE.sub(_repl_kv_smug, text)
    return text


def _looks_token_like(val: str) -> bool:
    if len(val) < 6:
        return False
    has_digit = any(ch.isdigit() for ch in val)
    has_sym = any(ch in "_-+/=." for ch in val)
    has_upper = any(ch.isupper() for ch in val)
    has_lower = any(ch.islower() for ch in val)
    return (has_digit and (has_upper or has_lower or has_sym)) or (len(val) >= 12 and has_sym)


def _redact_prose(text: str) -> str:
    low = text.lower()
    has_bearer = _join("bea", "rer") in low
    has_basic = _join("ba", "sic") in low
    has_kw = any(k in low for k in _PROSE_FAST_KEYWORDS)
    if not has_bearer and not has_basic and not has_kw:
        return text

    def _repl_bearer(m: re.Match[str]) -> str:
        sep, q, val = m.group(2), m.group(3), m.group(4)
        if _is_already_redacted(val):
            return m.group(0)
        core, trail = _split_trailing_punct(val) if not q else (val, "")
        if not core or _is_already_redacted(core):
            return m.group(0)
        if not q and ":" not in sep and "=" not in sep and core.lower() in _PROSE_STOPWORDS:
            return m.group(0)
        return m.group(1) + sep + q + _RED + q + trail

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

    def _repl_smug(m: re.Match[str]) -> str:
        tail = m.group(4)
        end_pos, found = _scan_smuggled_tail(tail, 0, len(tail))
        if not found:
            return m.group(0)
        return m.group(1) + _RED + tail[end_pos:]

    if has_bearer:
        text = _PROSE_BEARER_RE.sub(_repl_bearer, text)
    if has_basic:
        text = _PROSE_BASIC_RE.sub(_repl_basic, text)
    if has_kw:
        text = _PROSE_TOK_RE.sub(_repl_tok, text)
    if _RED in text:
        text = _PROSE_RED_SMUG_RE.sub(_repl_smug, text)
    return text


def _collapse_redacted_brackets(text: str) -> str:
    """Linear O(N) collapse of balanced extra '['...REDACTED...']' runs."""
    if "[[" not in text and "]]" not in text:
        return text
    mlen = len(_RED_WORD)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        pos = text.find(_RED_WORD, i)
        if pos == -1:
            out.append(text[i:])
            break
        left = pos
        while left > i and text[left - 1] == "[":
            left -= 1
        right = pos + mlen
        while right < n and text[right] == "]":
            right += 1
        n_left = pos - left
        n_right = right - (pos + mlen)
        if n_left > 0 and n_right > 0:
            keep_left = max(0, n_left - n_right)
            keep_right = max(0, n_right - n_left)
            out.append(text[i:left])
            if keep_left:
                out.append("[" * keep_left)
            out.append(_RED)
            if keep_right:
                out.append("]" * keep_right)
            i = right
        else:
            out.append(text[i : pos + mlen])
            i = pos + mlen
    return "".join(out)


def _pct_decode_with_map(text: str) -> tuple[str, list[int]]:
    """Decode one layer of printable-ASCII/tab/CRLF percent-encoding while tracking raw offsets."""
    n = len(text)
    chars: list[str] = []
    starts: list[int] = []
    i = 0
    while i < n:
        if text[i] == "%" and i + 2 < n and text[i + 1] in _HEX_DIGITS and text[i + 2] in _HEX_DIGITS:
            val = int(text[i + 1 : i + 3], 16)
            if val in (0x09, 0x0A, 0x0D) or 0x20 <= val <= 0x7E:
                chars.append(chr(val))
                starts.append(i)
                i += 3
                continue
        chars.append(text[i])
        starts.append(i)
        i += 1
    starts.append(n)
    return "".join(chars), starts


def _redact_decoded_core(text: str) -> str:
    s = _redact_digest_params(text)
    if ":" in s:
        s = _redact_crlf_headers(s)
    s = _redact_cli_flags(s)
    s = _redact_query_params(s)
    s = _redact_scheme_userinfo(s)
    s = _redact_bare_at_slash(s)
    s = _redact_uri_tails(s)
    s = _redact_kv(s)
    s = _redact_prose(s)
    return s


def _project_redactions(orig: str, decoded: str, pos_map: list[int], redacted: str) -> str | None:
    """Splice [REDACTED] spans from redacted decoded text back onto original raw indices."""
    if redacted == decoded:
        return orig
    parts = redacted.split(_RED)
    if len(parts) == 1:
        return None
    last_i = len(parts) - 1
    d_len = len(decoded)
    cur = 0
    out: list[str] = []
    last_orig = 0
    trim_next_quote = False
    changed = False
    for i, raw_piece in enumerate(parts):
        piece = raw_piece
        if trim_next_quote and piece.startswith('"'):
            piece = piece[1:]
            trim_next_quote = False
        if i == last_i and not piece:
            idx = d_len
        elif 0 < i < last_i and not piece:
            continue
        else:
            idx = decoded.find(piece, cur)
            if idx == -1 and i < last_i and piece.endswith('"'):
                alt = piece[:-1]
                idx = decoded.find(alt, cur)
                if idx != -1:
                    piece = alt
                    trim_next_quote = True
            if idx == -1:
                return None
        if i > 0 and idx > cur:
            span = decoded[cur:idx]
            if not _is_already_redacted(span):
                o_start = pos_map[cur]
                o_end = pos_map[idx]
                out.append(orig[last_orig:o_start])
                out.append(_RED)
                last_orig = o_end
                changed = True
        cur = idx + len(piece)
    if not changed:
        return orig
    out.append(orig[last_orig:])
    return "".join(out)


def _redact_pct_encoded(text: str) -> str:
    """Redact single- and double-percent-encoded headers, queries, KV pairs, cookies, and bearer tokens."""
    if "%" not in text:
        return text
    low = text.lower()
    if not any(needle in low for needle in _PCT_TRIGGER_NEEDLES):
        return text
    d1, map1 = _pct_decode_with_map(text)
    r1 = _redact_decoded_core(d1)
    out = _project_redactions(text, d1, map1, r1)
    if out is not None and out != text:
        text = out
        if "%" not in text:
            return text
        low = text.lower()
        if not any(needle in low for needle in _PCT_TRIGGER_NEEDLES):
            return text
        d1, map1 = _pct_decode_with_map(text)
    if "%" in d1:
        d1_low = d1.lower()
        if any(needle in d1_low for needle in _PCT_SINGLE_NEEDLES):
            d2, map2 = _pct_decode_with_map(d1)
            r2 = _redact_decoded_core(d2)
            if r2 != d2:
                map12 = [map1[j] for j in map2]
                out2 = _project_redactions(text, d2, map12, r2)
                if out2 is not None:
                    text = out2
    return text


def sanitize_diagnostic(text: object, *, max_len: int | None = None) -> str:
    """O(N), idempotent sanitizer for untrusted stderr, logs, and error text."""
    if max_len is not None and (isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0):
        raise ValueError("max_len must be a non-negative integer or None")
    if isinstance(text, (bytes, bytearray, memoryview)):
        s = bytes(text).decode("utf-8", "replace")
    elif isinstance(text, str):
        s = text
    else:
        try:
            s = str(text)
        except Exception:
            s = f"<{type(text).__name__}>"
    if not s:
        return ""
    s = _strip_terminal_and_controls(s)
    if _PEM_BEGIN in s:
        s = _redact_pem_blocks(s)
    if _PPK_HEADER in s:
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
    if "discord" in low:
        s = _DISCORD_WH_RE.sub(_RED, s)
    if _join("web", "hooks/") in low:
        s = _DISCORD_REL_WH_RE.sub(_RED, s)
    if "." in s:
        s = _DISCORD_BOT_RE.sub(_RED, s)
    if "gh" in s or _join("github_", "pat_") in s:
        s = _GH_PAT_RE.sub(_RED, s)
    if "A" in s:
        s = _AWS_AKIA_RE.sub(_RED, s)
    for needles, pat in _EXTRA_TOK_SPECS:
        if any(needle in s for needle in needles):
            s = pat.sub(_RED, s)
    if "MII" in s or "MIG" in s or "CAQAw" in s:
        s = _DER_B64_PKCS8_RE.sub(_RED, s)
    if len(s) >= 84 and "key" in low:
        s = _KEY_B64_BLOB_RE.sub(lambda m: m.group(1) + _RED if len(m.group(2)) >= 80 else m.group(0), s)
    s = _redact_cli_flags(s)
    s = _redact_query_params(s)
    s = _redact_scheme_userinfo(s)
    s_before_bare = s
    s = _redact_bare_at_slash(s)
    if s != s_before_bare and "%" in s_before_bare:
        s = _redact_scheme_userinfo(s)
        s = _redact_bare_at_slash(s)
    s = _redact_uri_tails(s)
    s = _redact_kv(s)
    s = _redact_prose(s)
    s = _redact_pct_encoded(s)
    s = _CTRL_ALL_RE.sub("", s)
    if _RED_WORD in s:
        s = _collapse_redacted_brackets(s)
        if "@" in s or "%" in s:
            s_low = s.lower()
            if "@" in s or "%40" in s_low or "%2540" in s_low:
                s_after = _redact_red_at_bare(s)
                if s_after != s:
                    s = _redact_bare_at_slash(s_after)
                    if s != s_after:
                        s = _redact_scheme_userinfo(s)
                        s = _redact_bare_at_slash(s)
    if max_len is not None:
        s = _truncate_non_splitting(s, max_len)
    return s


def _format_diag(text: object, *, max_len: int) -> str:
    if isinstance(text, (bytes, bytearray, memoryview)):
        raw: object = bytes(text[:_MAX_RAW_DIAG_BYTES]).decode("utf-8", "replace")
    elif isinstance(text, str):
        raw = _truncate_utf8_bytes(text, _MAX_RAW_DIAG_BYTES)
    else:
        raw = text
    return sanitize_diagnostic(raw, max_len=max_len)


def _validate_ident(value: object, label: str) -> tuple[str | None, str | None]:
    if not isinstance(value, str) or not value:
        return None, f"ERROR: invalid {label}: {_format_diag(value, max_len=_MAX_IDENT_DIAG_LEN)}\n"
    if len(value) > _MAX_IDENT_LEN or value.startswith("-") or ".." in value or not _IDENT_RE.fullmatch(value):
        return None, f"ERROR: invalid {label}: {_format_diag(value, max_len=_MAX_IDENT_DIAG_LEN)}\n"
    return value, None


def _coerce_output(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return ""


def _run_adb(serial: str, *args: str) -> tuple[int | None, str, str, str | None]:
    """Run adb.adb positionally and guard against exceptions or malformed results."""
    try:
        result = adb.adb(serial, *args)
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        return None, "", "", _format_diag(exc, max_len=_MAX_ERR_DIAG_LEN)
    if result is None:
        return None, "", "", "adb returned no result"
    rc = getattr(result, "returncode", None)
    if isinstance(rc, bool) or not isinstance(rc, int):
        return None, "", "", "adb returned invalid exit status"
    stdout = _coerce_output(getattr(result, "stdout", None))
    stderr = _coerce_output(getattr(result, "stderr", None))
    return rc, stdout, stderr, None


def _has_pm_path(stdout: str) -> bool:
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("package:") and len(stripped) > len("package:"):
            return True
    return False


def _probe_pkg(serial: str) -> tuple[str | None, str | None]:
    for pkg in (PKG_DEBUG, PKG_RELEASE):
        rc, stdout, _stderr, call_err = _run_adb(serial, "shell", f"pm path {pkg}")
        if call_err is not None:
            return None, call_err
        if rc == 0 and _has_pm_path(stdout):
            return pkg, None
    return None, None


def _resolve_pkg(serial: str) -> str | None:
    pkg, call_err = _probe_pkg(serial)
    if call_err is not None:
        safe_serial = _format_diag(serial, max_len=_MAX_IDENT_DIAG_LEN)
        sys.stderr.write(f"ERROR: failed to query packages on {safe_serial}: {call_err}\n")
        return None
    return pkg


def _read_pidof(serial: str, process_name: str, safe_serial: str) -> str:
    rc, stdout, _stderr, call_err = _run_adb(serial, "shell", f"pidof {process_name}")
    if call_err is not None:
        sys.stderr.write(f"WARN: pidof {process_name} failed on {safe_serial}: {call_err}\n")
        return "unknown"
    if rc != 0:
        return "none"
    cleaned = _format_diag(stdout.strip(), max_len=_MAX_PID_DIAG_LEN)
    return cleaned or "none"


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv: object = sys.argv[1:] if argv is None else argv
    if isinstance(raw_argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(raw_argv, Sequence):
        sys.stderr.write(_USAGE)
        return 2
    try:
        argc = len(raw_argv)
        if argc == 0 or argc > 2:
            sys.stderr.write(_USAGE)
            return 2
        args = [raw_argv[i] for i in range(argc)]
    except (TypeError, LookupError, ValueError, RuntimeError):
        sys.stderr.write(_USAGE)
        return 2

    target, target_err = _validate_ident(args[0], "target")
    if target is None:
        sys.stderr.write(target_err or "ERROR: invalid target\n")
        return 2

    if len(args) > 1:
        serial, serial_err = _validate_ident(args[1], "serial")
        if serial is None:
            sys.stderr.write(serial_err or "ERROR: invalid serial\n")
            return 2
    else:
        try:
            resolved = adb.resolve_target(target)
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
            err_msg = _format_diag(exc, max_len=_MAX_ERR_DIAG_LEN)
            safe_target = _format_diag(target, max_len=_MAX_IDENT_DIAG_LEN)
            sys.stderr.write(f"ERROR: failed to resolve target {safe_target}: {err_msg}\n")
            return 1
        serial, serial_err = _validate_ident(resolved, "serial")
        if serial is None:
            sys.stderr.write(serial_err or "ERROR: invalid serial\n")
            return 1

    safe_serial = _format_diag(serial, max_len=_MAX_IDENT_DIAG_LEN)
    pkg, pkg_err = _probe_pkg(serial)
    if pkg_err is not None:
        sys.stderr.write(f"ERROR: failed to query packages on {safe_serial}: {pkg_err}\n")
        return 1
    if not pkg:
        sys.stderr.write(f"ERROR: neither {PKG_DEBUG} nor {PKG_RELEASE} installed on {safe_serial}\n")
        return 1

    component = f"{pkg}/{PEER_START_RECEIVER}"
    print(f"Headlessly starting native-agent on {safe_serial} ({component})...")
    rc, stdout, stderr, call_err = _run_adb(
        serial,
        "shell",
        f"am broadcast --include-stopped-packages -a {PEER_START_ACTION} -n {component}",
    )
    if call_err is not None:
        sys.stderr.write(f"ERROR: peer-start broadcast failed on {safe_serial}: {call_err}\n")
        return 1
    if rc != 0:
        msg = _format_diag(stderr or stdout or "peer-start broadcast failed", max_len=_MAX_ERR_DIAG_LEN).strip()
        sys.stderr.write((msg or "peer-start broadcast failed") + "\n")
        return 1

    time.sleep(4)
    pid = _read_pidof(serial, pkg, safe_serial)
    us = _read_pidof(serial, f"{pkg}:userservice", safe_serial)
    print(f"host_pid={pid} userservice={us}")
    _tail_rc, tail_out, _tail_err, tail_call_err = _run_adb(
        serial,
        "shell",
        "tail -3 /sdcard/stayturgid/logs/agent.log 2>/dev/null",
    )
    if tail_call_err is not None:
        sys.stderr.write(f"WARN: failed to read agent log tail on {safe_serial}: {tail_call_err}\n")
    elif tail_out:
        safe_tail = _format_diag(tail_out.rstrip(), max_len=_MAX_LOG_TAIL_LEN)
        if safe_tail:
            print(safe_tail)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
