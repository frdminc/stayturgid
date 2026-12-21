# -*- coding: utf-8 -*-
"""Banner + key-exchange probe of an sshd from the control node.

`sshd -t`, `sv status` and an open port all pass on a listener that resets every
login (p7a, 2026-11-21: stale listener after an openssh upgrade). Only a handshake
shows it. This reads the server's identification string, sends ours, then reads the
server's first binary packet and checks it is SSH_MSG_KEXINIT (20): that proves the
per-connection `sshd-session` started, parsed its host keys and began key exchange.
No keys, no authentication, nothing sent beyond our banner.

A reset before the banner is what the ssh client reports as
`kex_exchange_identification: Connection reset by peer`; the failure text names it.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import ipaddress
import math
import re
import socket
import time
import unicodedata

CLIENT_BANNER = b"SSH-2.0-stayturgid-probe\r\n"
SSH_MSG_KEXINIT = 20
MAX_BANNER = 255
DEADLINE_FACTOR = 3  # one attempt may use at most this many timeouts in total
MAX_PACKET = 35000  # RFC 4253 section 6.1 minimum every implementation must accept

MIN_PORT = 1
MAX_PORT = 65535
MAX_HOST_LEN = 253
MAX_TIMEOUT = 300.0
MAX_DELAY = 300.0
MAX_RETRIES = 100
MAX_BANNER_SNIPPET = 40
MAX_DIAG_ERR_LEN = 512

_REDACTED = "[REDACTED]"
_DISALLOWED_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|[0-9]+)\Z")


def _join(*parts):
    return "".join(parts)


_ASCII_CTRL_DROP = str.maketrans(
    {code: None for code in list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)) + [0x7F]}
)

# Linear ANSI/C1 stripper: OSC/DCS/SOS/PM/APC stop before LF/CR so an unterminated
# sequence cannot swallow subsequent header lines.
_ANSI_ESC_RE = re.compile(
    r"\x1b[\]PX^_](?:[^\x07\x1b\x9c\r\n]+|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c)?"
    r"|[\x90\x98\x9d\x9e\x9f](?:[^\x07\x1b\x9c\r\n]+|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]*[@-~]"
)

_C1_INTRODUCERS = ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PEM_PRIV_WORDS = (_join("PRIV", "ATE"), _join("K", "EY"))
_PEM_PGP_PRIV = _join("PGP ", "PRIV", "ATE ", "K", "EY")

_SENSITIVE_HEADER_KEYS = frozenset(
    (
        "proxyauthorization",
        "authorization",
        "setcookie",
        "cookie",
        "xapikey",
        "apikey",
        "xauthtoken",
        "authtoken",
        "xaccesstoken",
        "accesstoken",
        "xprivatetoken",
        "privatetoken",
        "xamzsecuritytoken",
        "xamzcredential",
        "xamzsignature",
        "xgoogapikey",
        "xgoogsecuritytoken",
        "xgoogsignature",
        "xgoogcredential",
        "xsessiontoken",
        "xcsrftoken",
        "xxsrftoken",
        "xsecrettoken",
        "xsecretkey",
        "xgitlabtoken",
        "xvaulttoken",
        "xslacksignature",
        "xhubsignature256",
        "xhubsignature",
    )
)
_HDR_AUTH_KEYS = frozenset(("authorization", "proxyauthorization"))
_HDR_REDACTED_SCHEME_RE = re.compile(
    r"(?i)^(?:bearer|basic|digest|hawk|token|oauth|apikey|aws4-hmac-sha256)[ \t]+\[REDACTED\]\Z"
)

_AUTH_BOUNDARY_CHARS = frozenset(("\n", "\r", '"', "'", "(", "[", "{", ",", ";", " ", "\t", "|"))

_KV_COLON_KEYS = frozenset(
    (
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "pass",
        "clientsecret",
        "webhooksecret",
        "botsecret",
        "secret",
        "xapikey",
        "apikey",
        "accesskeyid",
        "accesskey",
        "secretaccesskey",
        "secretkey",
        "privatekey",
        "signingkey",
        "encryptionkey",
        "masterkey",
        "xamzsecuritytoken",
        "xamzcredential",
        "xamzsignature",
        "xgoogsecuritytoken",
        "xgoogcredential",
        "xgoogsignature",
        "xauthtoken",
        "privatetoken",
        "authtoken",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "sessiontoken",
        "apitoken",
        "bearertoken",
        "bottoken",
        "githubtoken",
        "gitlabtoken",
        "npmtoken",
        "slacktoken",
        "oauthtoken",
        "csrftoken",
        "xsrftoken",
        "token",
        "credentials",
        "credential",
        "jsessionid",
        "phpsessid",
        "sessionid",
        "signature",
        "sig",
        "sas",
        "otp",
        "totp",
        "hotp",
        "otpcode",
        "totpcode",
        "hotpcode",
        "passcode",
        "mfacode",
        "onetimepassword",
        "onetimecode",
    )
)
_KV_EQ_KEYS = _KV_COLON_KEYS | frozenset(
    (
        "authorizationcode",
        "authcode",
        "code",
        "otptoken",
        "totptoken",
        "mfatoken",
        "proxyauthorization",
        "authorization",
        "auth",
        "bearer",
        "setcookie",
        "cookie",
        "sid",
        "csrf",
        "xsrf",
        "session",
        "jwt",
        "hmac",
        "oauthverifier",
        "oauthsignature",
        "key",
    )
)

_SIGV4_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])AWS4-HMAC-SHA256[ \t]+(?=(?:Credential|SignedHeaders|Signature)=)[^\n\"']+"
)
_SIGV4_SCOPE_RE = re.compile(r"(?i)(?<![A-Za-z0-9/])[A-Z0-9]{16,}/[0-9]{8}/[a-z0-9-]+/[a-z0-9-]+/aws4_request\b")
_SIGV4_CRED_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Credential=)([^&\s\"',;]+/aws4_request\b)")
_SIGV4_SIG_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Signature=)([0-9a-f]{16,})(?![0-9a-f])")

_STANDALONE_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(Hawk|Digest)([ \t]+)(?=(?:id|ts|nonce|mac|ext|hash|app|dlg|username|realm|uri|response|opaque|cnonce|nc|qop|algorithm)=)"
)
_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer)([ \t]+|[ \t]*\n[ \t]+|[ \t]*\\n[ \t]*|[ \t]*[:=][ \t]*)")
_BASIC_RE = re.compile(r"(?<![A-Za-z0-9_])(Basic|basic)([ \t]+|[ \t]*\n[ \t]+|[ \t]*\\n[ \t]*|[ \t]*[:=][ \t]*)")
_API_KEY_SCHEME_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])((?:x[-_ \t]{1,2})?api[-_ \t]{0,2}key)([ \t]+)")
_B64_LIKELY_RE = re.compile(r"^[A-Za-z0-9+/=_-]{6,}\Z")

_SLACK_HOOK_RE = re.compile(
    r"(?i)("
    + _join("hooks", r"\.", "slack", r"\.", "com")
    + r"(?:/|%(?:25)?2f)(?:services|workflows|triggers)(?:/|%(?:25)?2f))[A-Za-z0-9_/%-]{8,}"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    + _join("ey", "J")
    + r"[A-Za-z0-9_-]{6,}(?:\.|%(?:25)?2e)"
    + _join("ey", "J")
    + r"[A-Za-z0-9_-]{6,}(?:\.|%(?:25)?2e)[A-Za-z0-9_-]{4,}"
)
_PREFIX_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + _join("gh", "[pousr]", "_")
    + r"[A-Za-z0-9]{12,}"
    + r"|"
    + _join("github", "_pat_")
    + r"[A-Za-z0-9_]{12,}"
    + r"|"
    + _join("sk", "-", "proj", "-")
    + r"[A-Za-z0-9_-]{12,}"
    + r"|"
    + _join("sk", "-", "svcacct", "-")
    + r"[A-Za-z0-9_-]{12,}"
    + r"|"
    + _join("sk", "-", "admin", "-")
    + r"[A-Za-z0-9_-]{12,}"
    + r"|"
    + _join("sk", "-", "ant", "-")
    + r"[A-Za-z0-9_-]{12,}"
    + r"|"
    + _join("sk", "-")
    + r"[A-Za-z0-9_-]{20,}"
    + r"|"
    + _join("xa", "i-")
    + r"[A-Za-z0-9_-]{12,}"
    + r"|"
    + _join("gl", "pat", "-")
    + r"[A-Za-z0-9_-]{12,}"
    + r"|"
    + _join("ya", "29", r"\.")
    + r"[A-Za-z0-9._-]{12,}"
    + r"|"
    + _join("h", "f_")
    + r"[A-Za-z0-9]{12,}"
    + r"|"
    + _join("np", "m_")
    + r"[A-Za-z0-9]{12,}"
    + r"|"
    + _join("xo", "x[baprs]", "-")
    + r"[A-Za-z0-9-]{10,}"
    + r"|"
    + _join("(?:AK|AB|AC|AS)", "IA")
    + r"[0-9A-Z]{16}(?![0-9A-Z])"
    + r"|"
    + _join("(?:sk|rk)", "_(?:live|test)_")
    + r"[A-Za-z0-9]{12,}"
    + r"|"
    + _join("AI", "za")
    + r"[0-9A-Za-z_-]{35}"
    + r"|"
    + _join("py", "pi", "-")
    + r"[A-Za-z0-9_-]{20,}"
    + r"|"
    + _join("dop", "_v1_")
    + r"[0-9a-fA-F]{32,}"
    + r"|"
    + _join("sb", "p_")
    + r"[0-9a-fA-F]{32,}"
    + r"|"
    + _join("MI", "I[CEFGJK]")
    + r"[A-Za-z0-9+/=_-]{28,}"
    + r")"
)
_DISCORD_RE = re.compile(r"(?<![A-Za-z0-9._-])[MNO][A-Za-z0-9_-]{18,30}\.[A-Za-z0-9_-]{5,8}\.[A-Za-z0-9_-]{25,45}")

_DBL_SLASH_RED_SP_RE = re.compile(r"//[ \t]*\[REDACTED\](?:[ \t]+[^\s@\"'<>]{1,64}){1,3}@")
_URI_TOKEN_RE = re.compile(r"[^\s\"'<>()]+")

_CLI_SECRET_FLAGS = (
    r"access[-_]token|auth[-_]token|api[-_]token|refresh[-_]token|id[-_]token|bearer[-_]token"
    r"|private[-_]token|gitlab[-_]token|github[-_]token|vault[-_]token|bot[-_]token|session[-_]token"
    r"|slack[-_]token|npm[-_]token|oauth[-_]token|token"
    r"|x[-_]api[-_]key|api[-_]key|apikey|access[-_]key[-_]id|access[-_]key|secret[-_]access[-_]key"
    r"|secret[-_]key|signing[-_]key"
    r"|client[-_]secret|webhook[-_]secret|bot[-_]secret|secret"
    r"|password|passwd|pwd|passphrase|pass|auth[-_]header|authorization"
)
_CLI_FLAG_RE = re.compile(r"(?i)(--(?:" + _CLI_SECRET_FLAGS + r"))(?:(=)|([ \t]+))")
_CLI_USER_RE = re.compile(r"(?i)(--(?:proxy[-_])?user(?:=|[ \t]+)|-u[ \t]*)")

_KV_SEP_EQ_RE = re.compile(r"=|%(?:25)?3d", re.IGNORECASE)
_KEY_COLON_SCAN_RE = re.compile(r'(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{3,})(\\"|["\'])?[ \t]*:')
_KEY_HDR_SCAN_RE = re.compile(r'(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{3,})(\\"|["\'])?[ \t]*([:=])')
_KEY_HDR_SP_SCAN_RE = re.compile(r'(?i)(?<![A-Za-z0-9_-])((?:x[-_ \t]{1,2})?api[ \t]{1,2}key)(\\"|["\'])?[ \t]*([:=])')
_KEY_EQ_RAW_SCAN_RE = re.compile(r'(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{3,})(\\"|["\'])?[ \t]*=')
_HDR_STOP_PLAIN_RE = re.compile(r"[\n\\]")
_HDR_STOP_DQ_RE = re.compile(r'[\n"\\]')
_HDR_STOP_SQ_RE = re.compile(r"[\n'\\]")
_TOK_STOP_RE = re.compile(r"[ \t\n\"'<>,;)}\\]")
_EQ_STOP_RE = re.compile(r"[&; \t\n\r\"'<>),}\\]|%(?:25)?(?:26|3b|20|0a|0d|22|27|3e|29)", re.IGNORECASE)

_HEADER_HINTS = ("auth", "cookie", "key", "token", "sig", "cred")
_KV_COLON_HINTS = ("pass", "pwd", "secret", "key", "token", "cred", "sess", "sig", "sas", "otp")
_KV_EQ_HINTS = _KV_COLON_HINTS + ("code", "auth", "bearer", "cookie", "sid", "csrf", "xsrf", "jwt", "hmac")

_EQ_STOP_CHARS = frozenset(("&", ";", " ", "\t", "\n", "\r", '"', "'", "<", ">", ")", ",", "}"))
_EQ_STOP_PCT1 = frozenset(("%26", "%3b", "%20", "%0a", "%0d", "%22", "%27", "%3e", "%29"))
_EQ_STOP_PCT2 = frozenset(("%2526", "%253b", "%2520", "%250a", "%250d", "%2522", "%2527", "%253e", "%2529"))
_BOUNDARY_CHARS = frozenset(
    ("\n", "\r", " ", "\t", '"', "'", "(", "[", "{", "?", "&", ";", "#", ",", "|", "/", ":", "=")
)
_BOUNDARY_PCT1 = frozenset(("%3f", "%26", "%3b", "%23", "%2f", "%3a", "%20", "%0a", "%0d", "%22", "%27", "%3d"))
_BOUNDARY_PCT2 = frozenset(
    ("%253f", "%2526", "%253b", "%2523", "%252f", "%253a", "%2520", "%250a", "%250d", "%2522", "%2527", "%253d")
)
_KEY_ENC_PCT1 = frozenset(("%2d", "%5f"))
_KEY_ENC_PCT2 = frozenset(("%252d", "%255f"))
_YAML_SKIP_VALUES = frozenset(("null", "true", "false", "~"))
_BENIGN_CODE_PREFIX_WORDS = frozenset(
    ("exit", "return", "ret", "status", "result", "error", "err", "rc", "http", "ssh")
)
_JSON_ESC_END_FOLLOWERS = frozenset(("", ",", "}", "]", "\n", '"', "\\"))


class ProbeError(Exception):
    """The handshake failed; ``str()`` is the operator-facing reason."""

    def __init__(self, message):
        super(ProbeError, self).__init__(_sanitize_diag(message))


def _strip_ansi_and_controls(text):
    if "\x1b" in text or (not text.isascii() and any(ch in text for ch in _C1_INTRODUCERS)):
        text = _ANSI_ESC_RE.sub("", text)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.isascii():
        return text.translate(_ASCII_CTRL_DROP)
    out = []
    for ch in text:
        if ch == "\n" or ch == "\t":
            out.append(ch)
        elif ch == "\x85" or ch == "\u2028" or ch == "\u2029":
            out.append("\n")
        elif unicodedata.category(ch) not in _DISALLOWED_UNICODE_CATS:
            out.append(ch)
    return "".join(out)


def _redact_pem(text):
    if "begin " not in text.lower():
        return text
    upper = text.upper()
    out = []
    pos = 0
    length = len(text)
    while pos < length:
        start = upper.find(_PEM_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            break
        hdr_end = upper.find("-----", start + len(_PEM_BEGIN))
        if hdr_end == -1 or hdr_end - start > 64:
            out.append(text[pos : start + len(_PEM_BEGIN)])
            pos = start + len(_PEM_BEGIN)
            continue
        label = upper[start + len(_PEM_BEGIN) : hdr_end]
        is_priv = (_PEM_PRIV_WORDS[0] in label and _PEM_PRIV_WORDS[1] in label) or (_PEM_PGP_PRIV in label)
        if not is_priv:
            out.append(text[pos : hdr_end + 5])
            pos = hdr_end + 5
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        body_start = hdr_end + 5
        end_marker = upper.find(_PEM_END, body_start)
        if end_marker != -1:
            end_close = upper.find("-----", end_marker + len(_PEM_END))
            if end_close != -1 and end_close - end_marker <= 64:
                pos = end_close + 5
                continue
        # Truncated PEM without END marker: consume body lines up to blank line or next header.
        cur = body_start
        while cur < length:
            nl = text.find("\n", cur)
            line_end = length if nl == -1 else nl
            line = text[cur:line_end]
            if cur > body_start and (not line.strip() or (":" in line and line[:1].isalpha())):
                break
            cur = length if nl == -1 else nl + 1
            if nl == -1:
                break
        pos = cur
    return "".join(out)


def _scan_json_esc_value(text, start):
    """Return index of closing ``\\"`` starting at ``start`` (after opening ``\\"``)."""
    i = start
    n = len(text)
    last_close = -1
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == '"':
                last_close = i
                k = i + 2
                while k < n and text[k] in (" ", "\t"):
                    k += 1
                follower = "" if k >= n else text[k]
                if follower in _JSON_ESC_END_FOLLOWERS:
                    return i
                i += 2
                continue
            if nxt == "\\" and i + 2 < n and text[i + 2] == '"':
                i += 3
                continue
            i += 2
            continue
        if text[i] == "\n":
            return last_close
        i += 1
    return last_close


def _normalize_key(raw):
    if "%" in raw:
        low = raw.lower()
        for enc in ("%252d", "%255f", "%2d", "%5f"):
            if enc in low:
                low = low.replace(enc, "")
        return low.replace("-", "").replace("_", "")
    return raw.lower().replace("-", "").replace("_", "")


def _extract_key_before_sep(text, sep_idx, max_len=96):
    """Walk backward from ``sep_idx`` to extract a key token, quote metadata, and start index.

    Returns ``(key_start, norm_key, quote_kind)`` where ``quote_kind`` is ``""``,
    ``'"'``, ``"'"``, or ``'\\"'``. Returns ``None`` if no valid key precedes ``sep_idx``.
    """
    i = sep_idx
    while i > 0 and text[i - 1] in (" ", "\t"):
        i -= 1
    if i == 0:
        return None
    quote_kind = ""
    if i >= 2 and text[i - 2 : i] == '\\"':
        quote_kind = '\\"'
        i -= 2
    elif text[i - 1] in ('"', "'"):
        quote_kind = text[i - 1]
        i -= 1
    key_end = i
    limit = max(0, key_end - max_len)
    while i > limit:
        # Check %25XX and %XX delimiters BEFORE isalnum() so hex digits in %3F/%23/%3B stop the key.
        if i >= 5 and text[i - 5 : i - 2] == "%25":
            if text[i - 5 : i].lower() in _KEY_ENC_PCT2:
                i -= 5
                continue
            break
        if i >= 3 and text[i - 3] == "%":
            if text[i - 3 : i].lower() in _KEY_ENC_PCT1:
                i -= 3
                continue
            break
        ch = text[i - 1]
        if ch.isalnum() or ch in ("_", "-"):
            i -= 1
            continue
        break
    if i == key_end:
        return None
    raw_key = text[i:key_end]
    key_start = i
    if quote_kind == '\\"':
        if key_start < 2 or text[key_start - 2 : key_start] != '\\"':
            return None
        key_start -= 2
    elif quote_kind:
        if key_start < 1 or text[key_start - 1] != quote_kind:
            return None
        key_start -= 1
    return key_start, _normalize_key(raw_key), quote_kind


def _is_already_redacted_header_val(norm_key, val):
    stripped = val.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ('"', "'"):
        inner = stripped[1:-1].strip()
    elif len(stripped) >= 4 and stripped.startswith('\\"') and stripped.endswith('\\"'):
        inner = stripped[2:-2].strip()
    else:
        inner = stripped
    if inner == _REDACTED:
        return True
    if norm_key in _HDR_AUTH_KEYS and _HDR_REDACTED_SCHEME_RE.match(inner):
        return True
    return False


def _scan_plain_header_value(text, start, outer_quote):
    """Consume an HTTP header value using C-speed stops; preserve non-folded LF."""
    n = len(text)
    stop_re = _HDR_STOP_DQ_RE if outer_quote == '"' else (_HDR_STOP_SQ_RE if outer_quote == "'" else _HDR_STOP_PLAIN_RE)
    i = start
    while i < n:
        match = stop_re.search(text, i)
        if match is None:
            return n
        idx = match.start()
        ch = text[idx]
        if ch == "\\":
            if idx + 1 < n and text[idx + 1] in ("r", "n"):
                return idx
            i = idx + 2
            continue
        if outer_quote and ch == outer_quote:
            return idx
        if ch == "\n":
            if not outer_quote and idx + 1 < n and text[idx + 1] in (" ", "\t"):
                i = idx + 1
                continue
            return idx
        i = idx + 1
    return n


def _has_header_boundary(text, start):
    if start == 0:
        return True
    prev = text[start - 1]
    if prev in _AUTH_BOUNDARY_CHARS:
        return True
    if start >= 2 and text[start - 2 : start] in ("\\n", "\\r"):
        return True
    return False


def _apply_header_scan(text, scan_re):
    n = len(text)
    out = []
    pos = 0
    scan = 0
    while scan < n:
        match = scan_re.search(text, scan)
        if match is None:
            break
        raw_key = match.group(1)
        quote_kind = match.group(2) or ""
        sep = match.group(3)
        sep_idx = match.end() - 1
        scan = match.end()
        if sep_idx < pos:
            continue
        norm_key = raw_key.lower()
        if not norm_key.isalnum():
            norm_key = norm_key.replace("-", "").replace("_", "").replace(" ", "").replace("\t", "")
        if norm_key not in _SENSITIVE_HEADER_KEYS:
            continue
        key_start = match.start(1)
        if quote_kind == '\\"':
            if key_start < 2 or text[key_start - 2 : key_start] != '\\"':
                continue
            key_start -= 2
        elif quote_kind:
            if key_start < 1 or text[key_start - 1] != quote_kind:
                continue
            key_start -= 1
        val_start = sep_idx + 1
        while val_start < n and text[val_start] in (" ", "\t"):
            val_start += 1
        if quote_kind == '\\"' and sep == ":" and text[val_start : val_start + 2] == '\\"':
            v_inner_start = val_start + 2
            val_end = _scan_json_esc_value(text, v_inner_start)
            if val_end == -1:
                continue
            val = text[v_inner_start:val_end]
            if val.strip() and not _is_already_redacted_header_val(norm_key, val):
                out.append(text[pos:v_inner_start])
                out.append(_REDACTED)
                pos = val_end
            scan = val_end + 2
            continue
        if quote_kind == '"' and sep == ":" and val_start < n and text[val_start] == '"':
            j = val_start + 1
            while j < n:
                m = _HDR_STOP_DQ_RE.search(text, j)
                if m is None:
                    j = n
                    break
                idx = m.start()
                if text[idx] == "\\":
                    j = idx + 2
                    continue
                j = idx
                break
            if j < n and text[j] == '"':
                inner = text[val_start + 1 : j]
                if inner.strip() and not _is_already_redacted_header_val(norm_key, inner):
                    out.append(text[pos : val_start + 1])
                    out.append(_REDACTED)
                    pos = j
                scan = j + 1
                continue
        if not _has_header_boundary(text, key_start):
            continue
        outer_quote = ""
        if key_start >= 1 and text[key_start - 1] in ('"', "'"):
            outer_quote = text[key_start - 1]
        if sep == ":" and val_start < n and text[val_start] == "\n":
            if val_start + 1 < n and text[val_start + 1] in (" ", "\t"):
                val_end = _scan_plain_header_value(text, val_start, outer_quote)
                val = text[val_start:val_end]
                if val.strip() and not _is_already_redacted_header_val(norm_key, val):
                    out.append(text[pos : sep_idx + 1])
                    out.append(" " + _REDACTED)
                    pos = val_end
                    scan = val_end
            continue
        if val_start < n and text[val_start] in ('"', "'") and not outer_quote:
            qch = text[val_start]
            stop_re = _HDR_STOP_DQ_RE if qch == '"' else _HDR_STOP_SQ_RE
            j = val_start + 1
            while j < n:
                m = stop_re.search(text, j)
                if m is None:
                    j = n
                    break
                idx = m.start()
                if text[idx] == "\\":
                    j = idx + 2
                    continue
                j = idx
                break
            if j < n and text[j] == qch:
                inner = text[val_start + 1 : j]
                if inner.strip() and not _is_already_redacted_header_val(norm_key, inner):
                    out.append(text[pos : val_start + 1])
                    out.append(_REDACTED)
                    pos = j
                scan = j + 1
                continue
            val_end = _scan_plain_header_value(text, val_start, "")
        else:
            val_end = _scan_plain_header_value(text, val_start, outer_quote)
        val = text[val_start:val_end]
        if not val.strip() or _is_already_redacted_header_val(norm_key, val):
            continue
        out.append(text[pos:val_start])
        out.append(_REDACTED)
        pos = val_end
        scan = val_end
    if not pos:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_headers(text):
    if ":" not in text and "=" not in text:
        return text
    low = text.lower()
    if not any(hint in low for hint in _HEADER_HINTS):
        return text
    text = _apply_header_scan(text, _KEY_HDR_SCAN_RE)
    low = text.lower()
    if ("api " in low or "api\t" in low) and "key" in low:
        text = _apply_header_scan(text, _KEY_HDR_SP_SCAN_RE)
    return text


def _scan_auth_param_list(text, start):
    """Consume comma-separated key=value auth params (Digest / Hawk) linearly."""
    n = len(text)
    i = start
    while i < n:
        while i < n and text[i] in (" ", "\t"):
            i += 1
        eq = i
        while eq < n and (text[eq].isalnum() or text[eq] in ("_", "-")):
            eq += 1
        if eq == i or eq >= n or text[eq] != "=":
            return start if i == start else i
        j = eq + 1
        if j < n and text[j] in ('"', "'"):
            q = text[j]
            stop_re = _HDR_STOP_DQ_RE if q == '"' else _HDR_STOP_SQ_RE
            j += 1
            while j < n:
                m = stop_re.search(text, j)
                if m is None:
                    j = n
                    break
                idx = m.start()
                if text[idx] == "\\":
                    j = idx + 2
                    continue
                j = idx + 1 if text[idx] == q else idx
                break
        elif j + 1 < n and text[j : j + 2] == '\\"':
            end_q = _scan_json_esc_value(text, j + 2)
            j = n if end_q == -1 else end_q + 2
        else:
            while j < n and text[j] not in (",", ";", "\n", " ", "\t", '"', "'"):
                j += 1
        i = j
        while i < n and text[i] in (" ", "\t"):
            i += 1
        if i < n and text[i] == ",":
            i += 1
            continue
        break
    return i


def _find_dbl_bracket_close(text, start, cache=None):
    """Find ``]]`` after ``start`` without a newline, cached monotonically in O(N)."""
    search_from = start + 2
    if cache is None:
        close = text.find("]]", search_from)
        if close == -1 or text.find("\n", search_from, close) != -1:
            return -1
        return close
    next_rb = cache[0]
    if next_rb != -2 and next_rb < search_from:
        next_rb = text.find("]]", search_from)
        cache[0] = -2 if next_rb == -1 else next_rb
    if cache[0] == -2:
        return -1
    next_nl = cache[1]
    if next_nl != -2 and next_nl < search_from:
        next_nl = text.find("\n", search_from)
        cache[1] = -2 if next_nl == -1 else next_nl
    if cache[1] != -2 and cache[1] < cache[0]:
        return -1
    return cache[0]


def _trim_unmatched_rbrackets(text, start, end):
    if end <= start or text[end - 1] != "]":
        return end
    # Preserve trailing `]` that balance a `[` within text[start:end].
    balance = text.count("[", start, end) - text.count("]", start, end)
    while end > start and text[end - 1] == "]" and balance < 0:
        end -= 1
        balance += 1
    return end


def _scan_to_stop(text, start, stop_re):
    n = len(text)
    j = start
    while j < n:
        m = stop_re.search(text, j)
        if m is None:
            return n
        idx = m.start()
        if text[idx] == "\\":
            if idx + 1 < n and text[idx + 1] in ("r", "n"):
                return idx
            j = idx + 1
            continue
        return idx
    return n


def _is_secret_like_token(raw_tok, allow_len_only=False):
    if raw_tok[:1] in ('"', "'", "[") or raw_tok.startswith('\\"'):
        return True
    if not _B64_LIKELY_RE.match(raw_tok):
        return False
    if any(ch.isdigit() or ch in ("=", "+", "/", "_") for ch in raw_tok):
        return True
    if any(ch.isupper() for ch in raw_tok) and any(ch.islower() for ch in raw_tok):
        return True
    return allow_len_only and len(raw_tok) >= 12


def _scan_secret_token(text, start, rb_cache=None):
    """Consume a single secret token (quoted, JSON-escaped, double-bracketed, or bare).

    Returns ``(new_end, replacement, skip_if_exact_redacted)``.
    """
    n = len(text)
    if start >= n:
        return start, "", False
    # JSON-escaped quoted token: \"...\"
    if text[start : start + 2] == '\\"':
        end_q = _scan_json_esc_value(text, start + 2)
        if end_q != -1:
            inner = text[start + 2 : end_q]
            if inner == _REDACTED:
                return end_q + 2, text[start : end_q + 2], True
            return end_q + 2, '\\"' + _REDACTED + '\\"', False
    # Single/double quoted token
    if text[start] in ('"', "'"):
        q = text[start]
        stop_re = _HDR_STOP_DQ_RE if q == '"' else _HDR_STOP_SQ_RE
        j = start + 1
        while j < n:
            m = stop_re.search(text, j)
            if m is None:
                j = n
                break
            idx = m.start()
            if text[idx] == "\\":
                j = idx + 2
                continue
            j = idx
            break
        if j < n and text[j] == q:
            inner = text[start + 1 : j]
            if inner == _REDACTED:
                return j + 1, text[start : j + 1], True
            return j + 1, q + _REDACTED + q, False
    # Double-bracketed token: [[...]] (including contiguous smuggled suffix after `]]`)
    if text[start : start + 2] == "[[":
        close = _find_dbl_bracket_close(text, start, rb_cache)
        if close != -1:
            after = close + 2
            end = _trim_unmatched_rbrackets(text, after, _scan_to_stop(text, after, _TOK_STOP_RE))
            return end, _REDACTED, False
    # Exact standalone [REDACTED] followed by a delimiter
    if text.startswith(_REDACTED, start):
        after = start + len(_REDACTED)
        if after == n or text[after] in (" ", "\t", "\n", ",", ";", ")", "]", "}", ">", '"', "'", "\\"):
            if after + 1 < n and text[after : after + 2] in ("\\r", "\\n"):
                return after, _REDACTED, True
            if after == n or text[after] != "\\":
                return after, _REDACTED, True
    # Bare token (including [REDACTED]extra smuggling!)
    j = _trim_unmatched_rbrackets(text, start, _scan_to_stop(text, start, _TOK_STOP_RE))
    if j == start:
        return start, "", False
    return j, _REDACTED, False


def _redact_standalone_auth_and_sigv4(text):
    low = text.lower()
    if "aws4" in low:
        text = _SIGV4_RE.sub("AWS4-HMAC-SHA256 " + _REDACTED, text)
        text = _SIGV4_SCOPE_RE.sub(_REDACTED, text)
        text = _SIGV4_CRED_RE.sub(r"\1" + _REDACTED, text)
        low = text.lower()
    if "signature=" in low:
        text = _SIGV4_SIG_RE.sub(r"\1" + _REDACTED, text)
        low = text.lower()

    if "hawk" in low or "digest" in low:
        out = []
        pos = 0
        for match in _STANDALONE_SCHEME_RE.finditer(text):
            if match.start() < pos:
                continue
            end = _scan_auth_param_list(text, match.end())
            if end <= match.end():
                continue
            out.append(text[pos : match.end()])
            out.append(_REDACTED)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            low = text.lower()

    if "bearer" in low:
        out = []
        pos = 0
        rb_cache = [-1, -1]
        for match in _BEARER_RE.finditer(text):
            if match.start() < pos:
                continue
            sep = match.group(2)
            tok_start = match.end()
            end, repl, kept = _scan_secret_token(text, tok_start, rb_cache)
            if end <= tok_start:
                continue
            if kept and "\n" not in sep and "\\n" not in sep:
                continue
            out.append(text[pos : match.end(1)])
            out.append(" " if ("\n" in sep or "\\n" in sep) else sep)
            out.append(repl)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            low = text.lower()

    if "basic" in low:
        out = []
        pos = 0
        rb_cache = [-1, -1]
        for match in _BASIC_RE.finditer(text):
            if match.start() < pos:
                continue
            scheme = match.group(1)
            sep = match.group(2)
            tok_start = match.end()
            end, repl, kept = _scan_secret_token(text, tok_start, rb_cache)
            if end <= tok_start:
                continue
            raw_tok = text[tok_start:end]
            if kept:
                continue
            if not (
                _is_secret_like_token(raw_tok, allow_len_only=True)
                or ":" in sep
                or "=" in sep
                or (scheme == "Basic" and len(raw_tok) >= 6)
            ):
                continue
            out.append(text[pos : match.end(1)])
            out.append(" " if ("\n" in sep or "\\n" in sep) else sep)
            out.append(repl)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            low = text.lower()

    if "api" in low and "key" in low:
        out = []
        pos = 0
        rb_cache = [-1, -1]
        for match in _API_KEY_SCHEME_RE.finditer(text):
            if match.start() < pos:
                continue
            tok_start = match.end()
            end, repl, kept = _scan_secret_token(text, tok_start, rb_cache)
            if end <= tok_start or kept:
                continue
            raw_tok = text[tok_start:end]
            if not _is_secret_like_token(raw_tok, allow_len_only=False):
                continue
            out.append(text[pos : match.end()])
            out.append(repl)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
    return text


def _redact_prefix_tokens_and_hooks(text):
    if "slack" in text.lower():
        text = _SLACK_HOOK_RE.sub(r"\1" + _REDACTED, text)
    if _join("ey", "J") in text:
        text = _JWT_RE.sub(_REDACTED, text)
    text = _PREFIX_TOKEN_RE.sub(_REDACTED, text)
    if "." in text:
        text = _DISCORD_RE.sub(_REDACTED, text)
    return text


def _is_host_port_slash(before_at):
    """Return True for ``example.com:8080/`` or ``localhost:8080/`` before ``@``."""
    if not before_at.endswith("/"):
        return False
    host_port = before_at[:-1]
    if ":" not in host_port or "/" in host_port:
        return False
    host_part, port_part = host_port.rsplit(":", 1)
    if not port_part.isdigit():
        return False
    port_num = int(port_part)
    if not (MIN_PORT <= port_num <= MAX_PORT):
        return False
    return host_part.lower() == "localhost" or (
        "." in host_part and _HOSTNAME_LABEL_RE.match(host_part.split(".")[0]) is not None
    )


def _should_redact_userinfo(before_at, scheme, has_slash):
    if not before_at:
        return False
    if before_at == _REDACTED:
        return False
    if not has_slash:
        suffix = ":" + _REDACTED
        if before_at.endswith(suffix):
            user = before_at[: -len(suffix)]
            if ":" not in user and "\\" not in user and "@" not in user and "/" not in user:
                return False
        if ":" not in before_at and "\\" not in before_at and "@" not in before_at:
            if scheme in ("ssh", "git+ssh") and _SAFE_USER_RE.match(before_at):
                return False
        return True
    if before_at.startswith(_REDACTED):
        return True
    if "\\" in before_at or "@" in before_at:
        return True
    if ":" in before_at:
        if _is_host_port_slash(before_at):
            return False
        return True
    if before_at.endswith("/"):
        return False
    first = before_at.split("/", 1)[0]
    if "." in first or first.lower() == "localhost":
        return False
    return True


def _find_first_any(low, markers, start, end):
    best = end
    for marker in markers:
        idx = low.find(marker, start, best)
        if idx != -1 and idx < best:
            best = idx
    return best


def _sanitize_encoded_uri_level(tok, slash_sep, at_enc, q_enc, hash_enc, colon_enc):
    low = tok.lower()
    if at_enc not in low:
        return tok
    dbl_slash = slash_sep + slash_sep
    if dbl_slash not in low:
        return tok
    out = []
    pos = 0
    n = len(tok)
    ds_len = len(dbl_slash)
    while pos < n:
        idx = low.find(dbl_slash, pos)
        if idx == -1:
            out.append(tok[pos:])
            break
        ok_start = idx == 0
        if not ok_start and idx >= len(colon_enc) and low[idx - len(colon_enc) : idx] == colon_enc:
            ok_start = True
        if not ok_start and tok[idx - 1] in ("=", "[", "{"):
            ok_start = True
        if not ok_start:
            out.append(tok[pos : idx + ds_len])
            pos = idx + ds_len
            continue
        auth_start = idx + ds_len
        q_or_hash = _find_first_any(low, (q_enc, hash_enc, "?", "#"), auth_start, n)
        last_at = low.rfind(at_enc, auth_start, q_or_hash)
        if last_at == -1:
            out.append(tok[pos : idx + ds_len])
            pos = idx + ds_len
            continue
        before_at = tok[auth_start:last_at]
        has_slash = slash_sep in before_at.lower()
        scheme = ""
        if idx >= len(colon_enc) and low[idx - len(colon_enc) : idx] == colon_enc:
            s_end = idx - len(colon_enc)
            s_start = s_end
            while s_start > 0 and (tok[s_start - 1].isalnum() or tok[s_start - 1] in ("+", ".", "-")):
                s_start -= 1
            scheme = low[s_start:s_end]
        norm_before = before_at.replace(colon_enc, ":").replace(colon_enc.upper(), ":")
        norm_before = norm_before.replace(slash_sep, "/").replace(slash_sep.upper(), "/")
        if _should_redact_userinfo(norm_before, scheme, has_slash):
            out.append(tok[pos:auth_start])
            out.append(_REDACTED)
            pos = last_at
        else:
            out.append(tok[pos : last_at + len(at_enc)])
            pos = last_at + len(at_enc)
    return "".join(out)


def _sanitize_uri_token(tok):
    has_pct = "%" in tok
    low = tok.lower() if has_pct else tok
    has_raw_at = "@" in tok
    has_pct1_at = has_pct and "%40" in low
    has_pct2_at = has_pct and "%2540" in low
    if not (has_raw_at or has_pct1_at or has_pct2_at):
        return tok

    if has_raw_at and "//" in tok:
        out = []
        pos = 0
        n = len(tok)
        while pos < n:
            idx = tok.find("//", pos)
            if idx == -1:
                out.append(tok[pos:])
                break
            ok_start = idx == 0 or tok[idx - 1] in (":", "=", "[", "{")
            if not ok_start:
                out.append(tok[pos : idx + 2])
                pos = idx + 2
                continue
            auth_start = idx + 2
            q_or_hash = _find_first_any(tok, ("?", "#"), auth_start, n)
            last_at = tok.rfind("@", auth_start, q_or_hash)
            if last_at == -1:
                out.append(tok[pos : idx + 2])
                pos = idx + 2
                continue
            before_at = tok[auth_start:last_at]
            scheme = ""
            if idx >= 1 and tok[idx - 1] == ":":
                s_end = idx - 1
                s_start = s_end
                while s_start > 0 and (tok[s_start - 1].isalnum() or tok[s_start - 1] in ("+", ".", "-")):
                    s_start -= 1
                scheme = tok[s_start:s_end].lower()
            has_slash = "/" in before_at
            if _should_redact_userinfo(before_at, scheme, has_slash):
                out.append(tok[pos:auth_start])
                out.append(_REDACTED)
                pos = last_at
            else:
                out.append(tok[pos : last_at + 1])
                pos = last_at + 1
        tok = "".join(out)

    if has_pct1_at:
        tok = _sanitize_encoded_uri_level(tok, "%2f", "%40", "%3f", "%23", "%3a")
    if has_pct2_at:
        tok = _sanitize_encoded_uri_level(tok, "%252f", "%2540", "%253f", "%2523", "%253a")

    # Bare user:pass@host, at_slash_bare, and [REDACTED]/pw@host forms without `//`
    # (including inside query parameter values such as `?next=user:pass@host`).
    cur_low = tok.lower()
    if "@" in tok or "%40" in cur_low or "%2540" in cur_low:
        for at_enc, colon_enc, slash_enc in (("@", ":", "/"), ("%40", "%3a", "%2f"), ("%2540", "%253a", "%252f")):
            cur_low = tok.lower()
            if at_enc not in cur_low:
                continue
            q_or_hash = _find_first_any(cur_low, ("?", "#", "%3f", "%23", "%253f", "%2523"), 0, len(tok))
            # Check authority/prefix region before `?`/`#` (if not already a `//` authority).
            skip_head = False
            if at_enc == "@" and "//" in tok:
                first_ds = tok.find("//")
                if first_ds != -1 and first_ds < q_or_hash:
                    skip_head = True
            if not skip_head:
                last_at = cur_low.rfind(at_enc, 0, q_or_hash)
                if last_at > 0:
                    lead = 0
                    eq_idx = tok.rfind("=", 0, last_at)
                    if eq_idx != -1:
                        lead = eq_idx + 1
                    before = tok[lead:last_at]
                    if not before.lower().startswith("mailto:") and before != _REDACTED:
                        norm = before.replace(colon_enc, ":").replace(colon_enc.upper(), ":")
                        norm = norm.replace(slash_enc, "/").replace(slash_enc.upper(), "/")
                        should_redact = norm.startswith(_REDACTED + "/") or norm.startswith(_REDACTED + ":")
                        if not should_redact and ":" in norm:
                            if not (
                                (
                                    norm.lower().startswith(("ssh:", "git+ssh:"))
                                    and "/" not in norm
                                    and norm.count(":") == 1
                                )
                                or ("/" in norm and _is_host_port_slash(norm))
                            ):
                                should_redact = True
                        if should_redact:
                            tok = tok[:lead] + _REDACTED + tok[last_at:]
                            cur_low = tok.lower()
            # Check bare `k=user:pass@host` values inside the query/fragment portion.
            if q_or_hash < len(tok) and at_enc in cur_low[q_or_hash:]:
                parts = tok[q_or_hash:].split("&")
                changed = False
                for p_idx, part in enumerate(parts):
                    p_low = part.lower()
                    if at_enc not in p_low:
                        continue
                    eq_pos = part.find("=")
                    if eq_pos == -1:
                        continue
                    val = part[eq_pos + 1 :]
                    val_low = val.lower()
                    if "//" in val:
                        continue
                    v_at = val_low.rfind(at_enc)
                    if v_at <= 0:
                        continue
                    v_before = val[:v_at]
                    if v_before.lower().startswith("mailto:") or v_before == _REDACTED:
                        continue
                    v_norm = v_before.replace(colon_enc, ":").replace(colon_enc.upper(), ":")
                    v_norm = v_norm.replace(slash_enc, "/").replace(slash_enc.upper(), "/")
                    if v_norm.startswith(_REDACTED + "/") or v_norm.startswith(_REDACTED + ":") or ":" in v_norm:
                        if (
                            v_norm.lower().startswith(("ssh:", "git+ssh:"))
                            and "/" not in v_norm
                            and v_norm.count(":") == 1
                        ):
                            continue
                        parts[p_idx] = part[: eq_pos + 1] + _REDACTED + val[v_at:]
                        changed = True
                if changed:
                    tok = tok[:q_or_hash] + "&".join(parts)
    return tok


def _redact_uris(text):
    low = text.lower()
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    if _REDACTED in text and "@" in text and "//" in text:
        text = _DBL_SLASH_RED_SP_RE.sub("//" + _REDACTED + "@", text)
    return _URI_TOKEN_RE.sub(lambda m: _sanitize_uri_token(m.group(0)), text)


def _redact_cli_flags(text):
    low = text.lower()
    if "--" not in text and "-u" not in low:
        return text
    out = []
    pos = 0
    rb_cache = [-1, -1]
    for match in _CLI_FLAG_RE.finditer(text):
        start = match.start()
        if start < pos:
            continue
        if start > 0 and text[start - 1] not in (" ", "\t", "\n", '"', "'", "(", "[", "{", ",", ";"):
            continue
        end, repl, kept = _scan_secret_token(text, match.end(), rb_cache)
        if end <= match.end() or kept:
            continue
        out.append(text[pos : match.end()])
        out.append(repl)
        pos = end
    if pos:
        out.append(text[pos:])
        text = "".join(out)
        low = text.lower()

    if "-u" in low or "--user" in low or "--proxy-user" in low or "--proxy_user" in low:
        out = []
        pos = 0
        rb_cache = [-1, -1]
        for match in _CLI_USER_RE.finditer(text):
            start = match.start()
            if start < pos:
                continue
            if start > 0 and text[start - 1] not in (" ", "\t", "\n", '"', "'", "(", "[", "{", ",", ";"):
                continue
            end, repl, kept = _scan_secret_token(text, match.end(), rb_cache)
            if end <= match.end() or kept:
                continue
            raw_val = text[match.end() : end]
            if ":" not in raw_val:
                continue
            inner = (
                raw_val[1:-1]
                if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'")
                else raw_val
            )
            if inner == _REDACTED or (inner.endswith(":" + _REDACTED) and inner.count(":") == 1):
                continue
            out.append(text[pos : match.end()])
            out.append(repl)
            pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
    return text


def _has_kv_boundary(text, pos):
    if pos == 0:
        return True
    if text[pos - 1] in _BOUNDARY_CHARS:
        return True
    if pos >= 3 and text[pos - 3 : pos].lower() in _BOUNDARY_PCT1:
        return True
    if pos >= 5 and text[pos - 5 : pos].lower() in _BOUNDARY_PCT2:
        return True
    if pos >= 2 and text[pos - 2 : pos] in ("\\n", "\\r"):
        return True
    return False


def _scan_eq_value(text, start, rb_cache=None):
    """Consume a query/fragment/matrix/KV ``=`` value linearly (raw or encoded)."""
    n = len(text)
    if start >= n:
        return start, "", False
    if text[start : start + 2] == "[[":
        close = _find_dbl_bracket_close(text, start, rb_cache)
        if close != -1:
            after = close + 2
            end = _trim_unmatched_rbrackets(text, after, _scan_to_stop(text, after, _EQ_STOP_RE))
            return end, _REDACTED, False
    if text[start] in ('"', "'"):
        q = text[start]
        stop_re = _HDR_STOP_DQ_RE if q == '"' else _HDR_STOP_SQ_RE
        j = start + 1
        while j < n:
            m = stop_re.search(text, j)
            if m is None:
                j = n
                break
            idx = m.start()
            if text[idx] == "\\":
                j = idx + 2
                continue
            j = idx
            break
        if j < n and text[j] == q:
            inner = text[start + 1 : j]
            if inner == "" or inner == _REDACTED:
                return j + 1, text[start : j + 1], True
            return j + 1, q + _REDACTED + q, False
    if text.startswith(_REDACTED, start):
        after = start + len(_REDACTED)
        if after == n or text[after] in _EQ_STOP_CHARS or text[after] == "]" or text[after] == "#":
            return after, _REDACTED, True
        if after + 3 <= n and text[after : after + 3].lower() in _EQ_STOP_PCT1:
            return after, _REDACTED, True
        if after + 5 <= n and text[after : after + 5].lower() in _EQ_STOP_PCT2:
            return after, _REDACTED, True
        if after + 2 <= n and text[after : after + 2] in ("\\r", "\\n"):
            return after, _REDACTED, True
    j = _trim_unmatched_rbrackets(text, start, _scan_to_stop(text, start, _EQ_STOP_RE))
    if j == start:
        return start, "", False
    return j, _REDACTED, False


def _is_benign_code_eq(text, key_start, sep_idx, val_start, end, norm_key):
    """Preserve short numeric exit/status codes like ``exit code=0`` while redacting ``?code=``."""
    if norm_key != "code" or text[sep_idx] != "=":
        return False
    val = text[val_start:end]
    if not (1 <= len(val) <= 3 and val.isascii() and val.isdigit()):
        return False
    if key_start == 0 or text[key_start - 1] not in (" ", "\t"):
        return False
    j = key_start - 1
    while j > 0 and text[j - 1] in (" ", "\t"):
        j -= 1
    w_end = j
    while j > 0 and (text[j - 1].isalpha() or text[j - 1] in ("_", "-")):
        j -= 1
    return text[j:w_end].lower() in _BENIGN_CODE_PREFIX_WORDS


def _line_indent(text, pos):
    line_start = text.rfind("\n", 0, pos) + 1
    i = line_start
    while i < len(text) and text[i] in (" ", "\t"):
        i += 1
    return i - line_start


def _scan_yaml_block(text, start, key_indent):
    n = len(text)
    nl = text.find("\n", start)
    if nl == -1:
        return n
    cur = nl + 1
    while cur < n:
        next_nl = text.find("\n", cur)
        line_end = n if next_nl == -1 else next_nl
        line = text[cur:line_end]
        if not line.strip():
            cur = n if next_nl == -1 else next_nl + 1
            continue
        indent = 0
        while indent < len(line) and line[indent] in (" ", "\t"):
            indent += 1
        if indent <= key_indent:
            # Preserve the newline separating the block from the next YAML key.
            return cur - 1 if cur > 0 and text[cur - 1] == "\n" else cur
        cur = n if next_nl == -1 else next_nl + 1
    return cur


def _redact_kv_and_query(text):
    n = len(text)
    low = text.lower()
    if ":" in text and any(hint in low for hint in _KV_COLON_HINTS):
        out = []
        pos = 0
        scan = 0
        rb_cache = [-1, -1]
        while scan < n:
            match = _KEY_COLON_SCAN_RE.search(text, scan)
            if match is None:
                break
            raw_key = match.group(1)
            quote_kind = match.group(2) or ""
            sep_idx = match.end() - 1
            scan = match.end()
            if sep_idx < pos:
                continue
            norm_key = raw_key.lower()
            if not norm_key.isalnum():
                norm_key = norm_key.replace("-", "").replace("_", "")
            if norm_key not in _KV_COLON_KEYS:
                continue
            key_start = match.start(1)
            if quote_kind == '\\"':
                if key_start < 2 or text[key_start - 2 : key_start] != '\\"':
                    continue
                key_start -= 2
            elif quote_kind:
                if key_start < 1 or text[key_start - 1] != quote_kind:
                    continue
                key_start -= 1
            val_start = sep_idx + 1
            while val_start < n and text[val_start] in (" ", "\t"):
                val_start += 1
            if val_start >= n:
                break
            if quote_kind == '\\"' and text[val_start : val_start + 2] == '\\"':
                v_inner = val_start + 2
                val_end = _scan_json_esc_value(text, v_inner)
                if val_end == -1:
                    continue
                val = text[v_inner:val_end]
                if val.strip() and val.strip() != _REDACTED:
                    out.append(text[pos:v_inner])
                    out.append(_REDACTED)
                    pos = val_end
                scan = val_end + 2
                continue
            if not _has_kv_boundary(text, key_start):
                continue
            if text[val_start] in ("|", ">"):
                after_scalar = val_start + 1
                if after_scalar < n and text[after_scalar] in ("-", "+"):
                    after_scalar += 1
                if after_scalar == n or text[after_scalar] == "\n":
                    block_end = _scan_yaml_block(text, after_scalar, _line_indent(text, key_start))
                    out.append(text[pos:val_start])
                    out.append(_REDACTED)
                    pos = block_end
                    scan = block_end
                    continue
            if text[val_start] in ('"', "'"):
                end, repl, kept = _scan_secret_token(text, val_start, rb_cache)
                if end > val_start and not kept:
                    inner = text[val_start + 1 : end - 1]
                    if inner != "" and inner != _REDACTED:
                        out.append(text[pos:val_start])
                        out.append(repl)
                        pos = end
                        scan = end
                continue
            if text[val_start] == "\n":
                continue
            end, repl, kept = _scan_secret_token(text, val_start, rb_cache)
            if end <= val_start or kept:
                continue
            raw_val = text[val_start:end]
            if raw_val.lower() in _YAML_SKIP_VALUES:
                continue
            out.append(text[pos:val_start])
            out.append(repl)
            pos = end
            scan = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
            low = text.lower()

    has_pct = "%" in text
    has_raw_eq = "=" in text
    if (has_raw_eq or (has_pct and ("%3d" in low or "%253d" in low))) and any(hint in low for hint in _KV_EQ_HINTS):
        out = []
        pos = 0
        rb_cache = [-1, -1]
        if has_pct:
            for match in _KV_SEP_EQ_RE.finditer(text):
                sep_idx = match.start()
                if sep_idx < pos:
                    continue
                if sep_idx >= 3 and text[sep_idx - 3] == "%":
                    if text[sep_idx - 3 : sep_idx].lower() not in _KEY_ENC_PCT1:
                        continue
                parsed = _extract_key_before_sep(text, sep_idx)
                if parsed is None:
                    continue
                key_start, norm_key, _quote_kind = parsed
                if norm_key not in _KV_EQ_KEYS or not _has_kv_boundary(text, key_start):
                    continue
                val_start = match.end()
                end, repl, kept = _scan_eq_value(text, val_start, rb_cache)
                if end <= val_start or kept:
                    continue
                if _is_benign_code_eq(text, key_start, sep_idx, val_start, end, norm_key):
                    continue
                out.append(text[pos:val_start])
                out.append(repl)
                pos = end
        else:
            for match in _KEY_EQ_RAW_SCAN_RE.finditer(text):
                val_start = match.end()
                if val_start - 1 < pos:
                    continue
                raw_key = match.group(1)
                norm_key = raw_key.lower()
                if not norm_key.isalnum():
                    norm_key = norm_key.replace("-", "").replace("_", "")
                if norm_key not in _KV_EQ_KEYS:
                    continue
                quote_kind = match.group(2) or ""
                key_start = match.start(1)
                if quote_kind == '\\"':
                    if key_start < 2 or text[key_start - 2 : key_start] != '\\"':
                        continue
                    key_start -= 2
                elif quote_kind:
                    if key_start < 1 or text[key_start - 1] != quote_kind:
                        continue
                    key_start -= 1
                if not _has_kv_boundary(text, key_start):
                    continue
                end, repl, kept = _scan_eq_value(text, val_start, rb_cache)
                if end <= val_start or kept:
                    continue
                if _is_benign_code_eq(text, key_start, val_start - 1, val_start, end, norm_key):
                    continue
                out.append(text[pos:val_start])
                out.append(repl)
                pos = end
        if pos:
            out.append(text[pos:])
            text = "".join(out)
    return text


def _sanitize_diag(text):
    """Linear-time diagnostic sanitizer: strips ANSI/C1/controls and redacts secrets."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    elif type(text) is not str:
        text = str(text)
    if not text:
        return text
    text = _strip_ansi_and_controls(text)
    text = _redact_pem(text)
    text = _redact_headers(text)
    text = _redact_standalone_auth_and_sigv4(text)
    text = _redact_prefix_tokens_and_hooks(text)
    text = _redact_uris(text)
    text = _redact_cli_flags(text)
    text = _redact_kv_and_query(text)
    return text


def _truncate_sanitized(text, limit):
    if len(text) <= limit:
        return text
    cut = text[:limit]
    red_idx = cut.rfind("[")
    if red_idx != -1 and _REDACTED.startswith(cut[red_idx:]):
        return cut[:red_idx]
    return cut


def _banner_snippet(banner):
    decoded = banner.decode("utf-8", errors="replace")
    cleaned = _sanitize_diag(decoded).replace("\n", "").replace("\t", " ")
    return _truncate_sanitized(cleaned, MAX_BANNER_SNIPPET)


def _has_disallowed_chars(value):
    if value.isascii():
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    for ch in value:
        if ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATS:
            return True
    return False


def _validate_host(host):
    if type(host) is not str:
        raise ProbeError("invalid host: expected exact str")
    if not host or len(host) > MAX_HOST_LEN:
        raise ProbeError("invalid host: length must be 1..%d" % MAX_HOST_LEN)
    if _has_disallowed_chars(host) or any(ch.isspace() for ch in host):
        raise ProbeError("invalid host: contains control characters or whitespace")
    if host.startswith("-"):
        raise ProbeError("invalid host: must not start with '-'")
    if ":" in host:
        if host.count("%") > 1:
            raise ProbeError("invalid host: invalid IPv6 zone identifier")
        addr_part, sep, zone = host.partition("%")
        if not addr_part or not all(ch in "0123456789abcdefABCDEF:." for ch in addr_part):
            raise ProbeError("invalid host: malformed IPv6 address")
        if sep and not _IPV6_ZONE_RE.match(zone):
            raise ProbeError("invalid host: invalid IPv6 zone identifier")
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            raise ProbeError("invalid host: malformed IPv6 address")
        return host
    if "%" in host:
        raise ProbeError("invalid host: unexpected '%' in hostname")
    try:
        ipv4 = ipaddress.IPv4Address(host)
    except ValueError:
        ipv4 = None
    if ipv4 is not None:
        if str(ipv4) != host:
            raise ProbeError("invalid host: non-canonical IPv4 address")
        return host
    stripped = host[:-1] if host.endswith(".") else host
    if not stripped or len(stripped) > MAX_HOST_LEN:
        raise ProbeError("invalid host: malformed hostname")
    labels = stripped.split(".")
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ProbeError("invalid host: malformed hostname")
    if all(_NUMERIC_LABEL_RE.match(label) for label in labels):
        raise ProbeError("invalid host: non-canonical numeric address")
    return host


def _validate_port(port):
    if type(port) is not int or not (MIN_PORT <= port <= MAX_PORT):
        raise ProbeError("invalid port: expected exact int in %d..%d" % (MIN_PORT, MAX_PORT))
    return port


def _validate_bounded_number(value, name, lower, upper, strict_lower):
    if type(value) is not int and type(value) is not float:
        raise ProbeError("invalid %s: expected exact int or float" % name)
    try:
        num = float(value)
    except OverflowError:
        raise ProbeError("invalid %s: must be finite" % name)
    if not math.isfinite(num):
        raise ProbeError("invalid %s: must be finite" % name)
    if (num <= lower if strict_lower else num < lower) or num > upper:
        op = ">" if strict_lower else ">="
        raise ProbeError("invalid %s: must be %s %s and <= %s" % (name, op, lower, upper))
    return num


def _validate_retries(retries):
    if type(retries) is not int or not (1 <= retries <= MAX_RETRIES):
        raise ProbeError("invalid retries: expected exact int in 1..%d" % MAX_RETRIES)
    return retries


def _validate_sleep(sleep):
    if not callable(sleep):
        raise ProbeError("invalid sleep: expected callable")
    return sleep


def _remaining(deadline, host, port):
    left = deadline - time.monotonic()
    if left <= 0:
        raise ProbeError("handshake with %s:%s did not finish in time" % (host, port))
    return left


def _read_exact(sock, count, deadline, host, port):
    if type(count) is not int or not (1 <= count <= MAX_PACKET):
        raise ProbeError("invalid read length requested for %s:%s" % (host, port))
    data = bytearray()
    while len(data) < count:
        sock.settimeout(_remaining(deadline, host, port))
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ProbeError("connection closed after %d of %d bytes" % (len(data), count))
        data.extend(chunk)
    return bytes(data)


def _read_banner(sock, deadline, host, port):
    """Bytes up to and including the first newline, at most MAX_BANNER, within the deadline.

    Reads one byte at a time so pipelined bytes belonging to SSH_MSG_KEXINIT stay in the socket.
    """
    data = bytearray()
    while len(data) < MAX_BANNER:
        sock.settimeout(_remaining(deadline, host, port))
        chunk = sock.recv(1)
        if not chunk:
            break
        data.extend(chunk)
        if chunk == b"\n":
            break
    return bytes(data)


def _printable(raw):
    """Only printable ASCII, so a hostile banner cannot put terminal escapes in logs."""
    return "".join(chr(b) for b in raw if 0x20 <= b < 0x7F)


def probe_once(host, port, timeout):
    """One handshake; returns the server's identification string or raises ProbeError."""
    host = _validate_host(host)
    port = _validate_port(port)
    timeout_s = _validate_bounded_number(timeout, "timeout", 0.0, MAX_TIMEOUT, strict_lower=True)
    try:
        sock = socket.create_connection((host, port), timeout=timeout_s)
    except ConnectionResetError:
        raise ProbeError(
            "kex_exchange_identification: connection reset or closed before the ssh banner on %s:%s "
            "(a stale sshd listener after a package upgrade does this; restart it)" % (host, port)
        )
    except (OSError, ValueError, OverflowError, UnicodeError) as exc:
        detail = _truncate_sanitized(_sanitize_diag(str(exc)), MAX_DIAG_ERR_LEN)
        raise ProbeError("cannot connect to %s:%s: %s" % (host, port, detail))
    try:
        deadline = time.monotonic() + timeout_s * DEADLINE_FACTOR
        try:
            banner = _read_banner(sock, deadline, host, port)
        except ConnectionResetError:
            banner = b""
            reset = True
        except OSError as exc:
            detail = _truncate_sanitized(_sanitize_diag(str(exc)), MAX_DIAG_ERR_LEN)
            raise ProbeError("no ssh banner from %s:%s: %s" % (host, port, detail))
        else:
            reset = False
        if not banner.startswith(b"SSH-"):
            if reset or not banner:
                raise ProbeError(
                    "kex_exchange_identification: connection reset or closed before the ssh banner on %s:%s "
                    "(a stale sshd listener after a package upgrade does this; restart it)" % (host, port)
                )
            raise ProbeError("not an ssh server on %s:%s: first line %r" % (host, port, _banner_snippet(banner)))
        if b"\n" not in banner:
            raise ProbeError(
                "incomplete or oversized ssh banner from %s:%s: %r" % (host, port, _banner_snippet(banner))
            )
        banner_line = banner[:-1]
        if banner_line.endswith(b"\r"):
            banner_line = banner_line[:-1]
        if b"\x00" in banner_line or b"\r" in banner_line:
            raise ProbeError("invalid ssh banner from %s:%s: %r" % (host, port, _banner_snippet(banner)))
        ident = _sanitize_diag(_printable(banner_line.strip()))
        try:
            sock.settimeout(_remaining(deadline, host, port))
            sock.sendall(CLIENT_BANNER)
            header = _read_exact(sock, 6, deadline, host, port)
        except ConnectionResetError:
            raise ProbeError(
                "connection reset after the banner (%s) before key exchange on %s:%s" % (ident, host, port)
            )
        except (OSError, ProbeError) as exc:
            detail = _truncate_sanitized(_sanitize_diag(str(exc)), MAX_DIAG_ERR_LEN)
            raise ProbeError("%s: no key exchange packet from %s:%s: %s" % (ident, host, port, detail))
        length = int.from_bytes(header[:4], "big")
        padding_length = header[4]
        msg_type = header[5]
        if not (2 <= length <= MAX_PACKET) or padding_length > length - 2 or msg_type != SSH_MSG_KEXINIT:
            raise ProbeError(
                "%s: first packet from %s:%s is not SSH_MSG_KEXINIT (length %d, type %d)"
                % (ident, host, port, length, msg_type)
            )
        return ident
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe(host, port=8022, timeout=8.0, retries=1, delay=3.0, sleep=time.sleep):
    """Probe up to ``retries`` times; returns ``(ident, attempts)`` or raises ProbeError.

    The last error is raised. A fresh sshd needs a moment, so callers right after a
    restart pass retries > 1.
    """
    host = _validate_host(host)
    port = _validate_port(port)
    timeout_s = _validate_bounded_number(timeout, "timeout", 0.0, MAX_TIMEOUT, strict_lower=True)
    attempts = _validate_retries(retries)
    delay_s = _validate_bounded_number(delay, "delay", 0.0, MAX_DELAY, strict_lower=False)
    sleep_fn = _validate_sleep(sleep)
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return probe_once(host, port, timeout_s), attempt
        except ProbeError as exc:
            last = exc
            if attempt < attempts:
                sleep_fn(delay_s)
    raise ProbeError("%s (after %d attempt%s)" % (last, attempts, "" if attempts == 1 else "s"))
