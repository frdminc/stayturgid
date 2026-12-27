#!/usr/bin/env python3
"""Version, sign and publish the stayturgid-agent APK built by .github/workflows/agent-release.yml.

Subcommands, one per workflow job, so the signing key and the contents:write token never share a
runner and the job that first parses the Gradle-built APK holds neither:

  version                          print the rolling version of this run as `code=..`/`name=..` lines
                                   (append them to $GITHUB_OUTPUT and export them to Gradle).
  check   --apk F --code N         `check` job, no secrets: F must carry versionCode N and our package.
  sign    --apk F --out G          `sign` job, the key and no token: sign F as G and nothing else (no
                                   parsing of the result with the key in the environment).
  verify  --apk G --code N         `verify` job, no secret and no token: G is signed by exactly the fleet
                                   certificate, is our package and its versionCode is N (the number in
                                   the tag); prints `sha256=<digest of G>` for the release job.
  release --apk G --code N --sha256 D
                                   `release` job, the token and no key, parses nothing: G must hash to D,
                                   the digest `verify` approved. Publishes it as the GitHub release
                                   agent-r<N> with one asset, app-release.apk, then prunes old ones.

Versioning: versionCode = GITHUB_RUN_NUMBER + CODE_OFFSET, so every build is newer than the last
and newer than the hand-made agent-v0.9.19 (versionCode 37); versionName = 0.9.<code>+<sha8>.
The release tag is agent-r<versionCode>. Installed apps compare the digest of the release asset
(bootstrap_apks, gh_latest with gh_tag_prefix agent-r) and refuse any APK whose signer is not the
fleet's release certificate (signer_sha256), so a rolling build never needs a pin.

`sign` reads the key from the environment of the `agent-release` Actions environment (master only),
writes it to a 0600 file in a fresh 0700 temporary directory, hands apksigner the passwords through
the environment (never argv) and wipes/removes the file again. Every other subprocess runs without
the key. `verify` refuses an APK whose signer is not exactly the fleet's release certificate, whose
package is not ours, or whose versionCode is not the number in the tag; `release` refuses one that
is not the approved file, one older than a release already published, and a tag that already points
at another commit. The key never reaches the Gradle build.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import errno
import hashlib
import json
import math
import os
import pwd
import re
import secrets as _secrets
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

# Run numbers restart at 1 if the workflow file is renamed (a new workflow), which would make every
# publish look like a downgrade and fail closed: raise the offset by the old run count then.
CODE_OFFSET = 100  # first rolling build (run 1) is versionCode 101, above the hand-made 37
VERSION_BASE = "0.9"
TAG_PREFIX = "agent-r"
ASSET_NAME = "app-release.apk"
KEEP_RELEASES = 10
# SHA-256 of the fleet's release certificate (keytool -list -v on agent-release.jks, alias agent).
SIGNER_SHA256 = "35bbc3d1a93c2a726df14bcc066bdc791f7f55f21b57d9455da27439c5ff9b6a"
# The alias is not secret (it is `agent`); a secret would be masked wherever the word appears in the log.
DEFAULT_ALIAS = "agent"
PACKAGE = "org.stayturgid.agent"
TOKEN_ENV = ("GH_TOKEN", "GITHUB_TOKEN")
SECRET_ENV = {
    "keystore": "STAYTURGID_AGENT_KEYSTORE_B64",
    "store_password": "STAYTURGID_AGENT_KEYSTORE_PASSWORD",
    "key_password": "STAYTURGID_AGENT_KEY_PASSWORD",
}
_APKSIGNER_PASS_ENV = ("AGENT_STORE_PASS", "AGENT_KEY_PASS")

MAX_CODE = 2_147_483_647
MAX_KEEP = 1000
MAX_RELEASE_PAGES = 100
MAX_GITHUB_RUN_ID = 10**18
MAX_SUBPROCESS_TIMEOUT_S = 600.0
_MAX_SUBPROCESS_TIMEOUT_INT = 600
DEFAULT_SUBPROCESS_TIMEOUT_S = 120.0
MAX_SUBPROCESS_BYTES = 8 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 128
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 4300
MAX_JSON_EXP_DIGITS = 10
MAX_KEYSTORE_B64_BYTES = 16 * 1024 * 1024
MAX_KEYSTORE_BYTES = 12 * 1024 * 1024
MAX_SECRET_LEN = 16384
MAX_APK_BYTES = 256 * 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_DIAGNOSTIC_LEN = 800
_READ_CHUNK_BYTES = 65536
_REAP_TIMEOUT_S = 5.0

_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED-PEM]"
_FSYNC_IGNORED_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.ENOTSUP,
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
    }
)

_AGENT_TAG_RE = re.compile(r"\A" + re.escape(TAG_PREFIX) + r"([1-9][0-9]{0,9})\Z", re.ASCII)
_TAG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_OWNER_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9_-]{0,37}[A-Za-z0-9])?\Z", re.ASCII)
_REPO_NAME_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,100}\Z", re.ASCII)
_HOST_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z", re.ASCII)
_SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
_VERSION_SHA_RE = re.compile(r"\A[0-9a-f]{8,40}\Z", re.ASCII)
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_UINT_STR_RE = re.compile(r"\A[1-9][0-9]{0,18}\Z", re.ASCII)
_CODE_ARG_RE = re.compile(r"\A[1-9][0-9]{0,9}\Z", re.ASCII)
_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_BADGING_RE = re.compile(r"package: name='([^']*)' versionCode='([0-9]{1,10})'", re.ASCII)
_CERT_DIGEST_RE = re.compile(r"certificate SHA-256 digest: ([0-9a-f]{64})", re.ASCII)
_CERT_LINE_RE = re.compile(r"certificate SHA-256 digest: ([0-9a-f]{64})\s*\Z", re.ASCII)
_B64_BODY_RE = re.compile(r"\A[A-Za-z0-9+/=]+\Z", re.ASCII)

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PEM_BEGIN_RE = re.compile(r"-{5}BEGIN\s", re.IGNORECASE | re.ASCII)
_PEM_END_RE = re.compile(r"-{5}END\s", re.IGNORECASE | re.ASCII)
_AUTH_HDR_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(?:Proxy-)?Authorization["']?[ \t]*[:=][ \t]*""",
    re.IGNORECASE | re.ASCII,
)
_STANDALONE_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])Bea" + r"rer[ \t]+([^\s\"',;<>)}\]]+)",
    re.IGNORECASE | re.ASCII,
)
_STANDALONE_DIGEST_RE = re.compile(
    r"(?<![A-Za-z0-9_-])Dig" + r"est[ \t]+(?=[A-Za-z][A-Za-z0-9_-]*=)",
    re.IGNORECASE | re.ASCII,
)
_URL_SCHEME_RE = re.compile(r"(?:://|%3a%2f%2f)", re.IGNORECASE | re.ASCII)
_URL_DELIM_RE = re.compile(r"(?:[?#;&]|%3f|%23|%3b|%26)", re.IGNORECASE | re.ASCII)
_URL_STOP_CHARS = frozenset(" \t\r\n\"'<>`)]}")
_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.%-")
_DIGEST_WORD = "dig" + "est"


def _has_invalid_unicode_or_ctrl(text: str, *, allow_ws: bool = False) -> bool:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return True
    for ch in text:
        code = ord(ch)
        if allow_ws and ch in ("\t", "\n", "\r"):
            continue
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            return True
    return False


def _ensure_valid_str(text: str) -> str:
    try:
        text.encode("utf-8", errors="strict")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", errors="replace").decode("utf-8")


def _strip_ansi_and_controls(text: str) -> str:
    """Single-pass O(N) manual ECMA-48 ANSI and C0/C1/DEL control stripper."""
    match = _CTRL_RE.search(text)
    if match is None:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if i > 0:
            match = _CTRL_RE.search(text, i)
            if match is None:
                out.append(text[i:])
                break
        if match.start() > i:
            out.append(text[i : match.start()])
        i = match.start()
        ch = text[i]
        oc = ord(ch)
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
                if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
            elif nxt in ("]", "P", "X", "^", "_"):
                k = i + 2
                while k < n:
                    ck = text[k]
                    if ck == "\x07" or ck == "\x9c":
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
                if k < n and 0x30 <= ord(text[k]) <= 0x7E:
                    i = k + 1
                else:
                    i = k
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
            if k < n and 0x40 <= ord(text[k]) <= 0x7E:
                i = k + 1
            else:
                i = k
        elif ch in ("\x90", "\x98", "\x9d", "\x9e", "\x9f"):
            k = i + 1
            while k < n:
                ck = text[k]
                if ck == "\x07" or ck == "\x9c":
                    k += 1
                    break
                if ck == "\x1b":
                    if k + 1 < n and text[k + 1] == "\\":
                        k += 2
                    break
                k += 1
            i = k
        elif ch in ("\r", "\n", "\t"):
            out.append(" ")
            i += 1
        elif oc < 0x20 or oc == 0x7F or (0x80 <= oc <= 0x9F):
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _redact_pem(text: str) -> str:
    """Redact paired and truncated/128-char-label PEM blocks in linear time."""
    match = _PEM_BEGIN_RE.search(text)
    if match is None:
        return text
    dash5 = "-" * 5
    out: list[str] = []
    pos = 0
    while match is not None:
        out.append(text[pos : match.start()])
        out.append(_REDACTED_PEM)
        hdr_close = text.find(dash5, match.end(), match.end() + 135)
        if hdr_close < 0:
            return "".join(out)
        end_match = _PEM_END_RE.search(text, hdr_close + 5)
        if end_match is None:
            return "".join(out)
        end_close = text.find(dash5, end_match.end(), end_match.end() + 135)
        if end_close < 0:
            return "".join(out)
        pos = end_close + 5
        match = _PEM_BEGIN_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _consume_quoted_value(text: str, pos: int, quote: str) -> int:
    n = len(text)
    k = pos + 1
    while k < n:
        ch = text[k]
        if ch == "\\" and k + 1 < n:
            k += 2
            continue
        if ch == quote:
            return k + 1
        k += 1
    return n


def _consume_auth_params(text: str, pos: int) -> int:
    """Consume comma-separated auth-param pairs (e.g. Digest/AWS4-style) linearly."""
    n = len(text)
    k = pos
    while k < n:
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k >= n or text[k] in (";", "}", "]", "\r", "\n", ">"):
            break
        key_start = k
        while k < n and text[k] in _KEY_CHARS:
            k += 1
        if k == key_start:
            break
        if k < n and text[k] == "=":
            k += 1
            if k < n and text[k] in ('"', "'"):
                k = _consume_quoted_value(text, k, text[k])
            else:
                while k < n:
                    if text[k] == "[":
                        skipped = _skip_redacted_token(text, k)
                        if skipped > k:
                            k = skipped
                            continue
                    if text[k] in (" ", "\t", ",", ";", "}", "]", "\r", "\n", ">", '"', "'"):
                        break
                    k += 1
        elif k < n and text[k] == ":":
            return key_start
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k < n and text[k] == ",":
            k += 1
            continue
        break
    return k


_AUTH_STOP_CHARS = frozenset(" \t,;}]\r\n>\"'<)")


def _consume_auth_token(text: str, pos: int) -> int:
    n = len(text)
    k = pos
    stop_chars = _AUTH_STOP_CHARS
    while k < n:
        ch = text[k]
        if ch == "[":
            skipped = _skip_redacted_token(text, k)
            if skipped > k:
                k = skipped
                continue
        if ch in stop_chars:
            break
        k += 1
    return k


def _consume_auth_header_value(text: str, pos: int) -> tuple[int, str]:
    """Consume single, two-token, quoted, Digest, or custom Authorization header value."""
    n = len(text)
    if pos >= n:
        return pos, _REDACTED
    if text[pos] in ('"', "'"):
        quote = text[pos]
        end = _consume_quoted_value(text, pos, quote)
        if end > pos + 1 and text[end - 1] == quote:
            return end, f"{quote}{_REDACTED}{quote}"
        return end, f"{quote}{_REDACTED}"
    k = _consume_auth_token(text, pos)
    first = text[pos:k]
    if k < n and text[k] == "," and "=" in first:
        after_comma = k + 1
        while after_comma < n and text[after_comma] in (" ", "\t"):
            after_comma += 1
        param_end = _consume_auth_params(text, after_comma)
        if param_end > after_comma and "=" in text[after_comma:param_end]:
            return param_end, _REDACTED
    if k >= n or text[k] not in (" ", "\t"):
        return k, _REDACTED
    ws_end = k
    while ws_end < n and text[ws_end] in (" ", "\t"):
        ws_end += 1
    if ws_end >= n or text[ws_end] in (";", "}", "]", "\r", "\n", ">", ","):
        return k, _REDACTED
    if first.lower() == _DIGEST_WORD:
        end = _consume_auth_params(text, ws_end)
        return (end if end > ws_end else k), _REDACTED
    # Consume a second token (two-token / custom scheme), plus auth-params when present.
    tok2_start = ws_end
    if text[tok2_start] in ('"', "'"):
        end = _consume_quoted_value(text, tok2_start, text[tok2_start])
        return end, _REDACTED
    tok2_end = _consume_auth_token(text, tok2_start)
    tok2 = text[tok2_start:tok2_end]
    if tok2.endswith(":") and "=" not in tok2:
        return k, _REDACTED
    if "=" in tok2 or (tok2_end < n and text[tok2_end] == ","):
        if tok2_end < n and text[tok2_end] == ",":
            after_comma = tok2_end + 1
            while after_comma < n and text[after_comma] in (" ", "\t"):
                after_comma += 1
            param_end = _consume_auth_params(text, after_comma)
            if param_end > after_comma and "=" in text[after_comma:param_end]:
                return param_end, _REDACTED
    return tok2_end, _REDACTED


def _redact_auth_headers(text: str) -> str:
    match = _AUTH_HDR_RE.search(text)
    if match is None:
        return text
    out: list[str] = []
    pos = 0
    while match is not None:
        out.append(text[pos : match.end()])
        end, replacement = _consume_auth_header_value(text, match.end())
        out.append(replacement)
        pos = end
        match = _AUTH_HDR_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _skip_redacted_token(text: str, pos: int) -> int:
    if text[pos] == "[":
        if text.startswith(_REDACTED, pos):
            return pos + len(_REDACTED)
        if text.startswith(_REDACTED_PEM, pos):
            return pos + len(_REDACTED_PEM)
    return pos


def _redact_standalone_auth(text: str) -> str:
    match = _STANDALONE_BEARER_RE.search(text)
    if match is not None:
        out: list[str] = []
        pos = 0
        n = len(text)
        while match is not None:
            tok_start = match.start(1)
            out.append(text[pos:tok_start])
            skipped = _skip_redacted_token(text, tok_start)
            if skipped > tok_start:
                end = skipped
                while end < n:
                    nxt_skip = _skip_redacted_token(text, end)
                    if nxt_skip > end:
                        end = nxt_skip
                        continue
                    if text[end] in _URL_STOP_CHARS or text[end] in (",", ";"):
                        break
                    end += 1
                tok = text[tok_start:end]
                out.append(tok if tok in (_REDACTED, _REDACTED_PEM) else _REDACTED)
                pos = end
            else:
                out.append(_REDACTED)
                pos = match.end()
            match = _STANDALONE_BEARER_RE.search(text, pos)
        out.append(text[pos:])
        text = "".join(out)
    match = _STANDALONE_DIGEST_RE.search(text)
    if match is not None:
        digest_out: list[str] = []
        pos = 0
        while match is not None:
            digest_out.append(text[pos : match.end()])
            end = _consume_auth_params(text, match.end())
            digest_out.append(_REDACTED)
            pos = end if end > match.end() else match.end()
            match = _STANDALONE_DIGEST_RE.search(text, pos)
        digest_out.append(text[pos:])
        text = "".join(digest_out)
    return text


def _match_url_delim(text: str, pos: int) -> int:
    ch = text[pos]
    if ch in ("?", "#", ";", "&"):
        return 1
    if ch == "%" and pos + 2 < len(text):
        tri = text[pos + 1 : pos + 3].lower()
        if tri in ("3f", "23", "3b", "26"):
            return 3
    return 0


def _match_eq(text: str, pos: int) -> int:
    if pos >= len(text):
        return 0
    ch = text[pos]
    if ch == "=":
        return 1
    if ch == "%" and pos + 2 < len(text) and text[pos + 1 : pos + 3].lower() == "3d":
        return 3
    return 0


def _is_url_boundary(text: str, pos: int) -> bool:
    ch = text[pos]
    if ch in _URL_STOP_CHARS:
        return True
    if ch == "," and (pos + 1 >= len(text) or text[pos + 1] in (" ", "\t")):
        return True
    return False


def _redact_url_userinfo(text: str) -> str:
    """Redact URL userinfo (including slash-bearing credentials, :/@, and percent-encoded @) in O(N)."""
    match = _URL_SCHEME_RE.search(text)
    if match is None:
        return text
    n = len(text)
    stop_chars = _URL_STOP_CHARS
    out: list[str] = []
    pos = 0
    while match is not None:
        auth_start = match.end()
        is_pct = match.group(0)[0] == "%"
        k = auth_start
        last_at_start = -1
        last_at_len = 0
        prev_was_slash = False
        in_colon_val = False
        colon_val_empty = False
        colon_val_nonport = False
        colon_slash_run = False
        nonport_colon_pw = False
        while k < n:
            ch = text[k]
            if ch == "[":
                skipped = _skip_redacted_token(text, k)
                if skipped > k:
                    prev_was_slash = False
                    colon_slash_run = False
                    if in_colon_val:
                        colon_val_empty = False
                        colon_val_nonport = True
                    k = skipped
                    continue
            if ch in stop_chars or (ch == "," and (k + 1 >= n or text[k + 1] in (" ", "\t"))):
                break
            if ch in ("?", "#"):
                break
            step = 1
            sym = ch
            if ch == "%" and k + 2 < n:
                tri = text[k + 1 : k + 3].lower()
                if is_pct and tri in ("3f", "23"):
                    break
                if tri == "2f":
                    sym = "/"
                    step = 3
                elif tri == "3a":
                    sym = ":"
                    step = 3
                elif tri == "40":
                    sym = "@"
                    step = 3
            if sym == "@":
                if not prev_was_slash or colon_slash_run or nonport_colon_pw:
                    last_at_start = k
                    last_at_len = step
                    prev_was_slash = False
                    in_colon_val = False
                    colon_val_empty = False
                    colon_val_nonport = False
                    colon_slash_run = False
                    nonport_colon_pw = False
                else:
                    prev_was_slash = False
                    colon_slash_run = False
            elif sym == "/":
                if prev_was_slash:
                    # Keep colon_slash_run across consecutive slashes (e.g. usr://@).
                    pass
                elif in_colon_val and (colon_val_empty or colon_val_nonport):
                    colon_slash_run = True
                    nonport_colon_pw = True
                else:
                    colon_slash_run = False
                in_colon_val = False
                colon_val_empty = False
                colon_val_nonport = False
                prev_was_slash = True
            elif sym == ":":
                prev_was_slash = False
                colon_slash_run = False
                in_colon_val = True
                colon_val_empty = True
                colon_val_nonport = False
            else:
                prev_was_slash = False
                colon_slash_run = False
                if in_colon_val:
                    colon_val_empty = False
                    if step != 1 or not ("0" <= ch <= "9"):
                        colon_val_nonport = True
            k += step
        if last_at_start >= auth_start:
            out.append(text[pos:auth_start])
            out.append(_REDACTED)
            at_end = last_at_start + last_at_len
            out.append(text[last_at_start:at_end])
            pos = at_end
        else:
            out.append(text[pos:k])
            pos = k
        match = _URL_SCHEME_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _redact_fragment_body(fragment: str) -> str:
    """Redact every fragment segment value (or bare segment lacking '='), preserving param keys."""
    if not fragment:
        return fragment
    out: list[str] = []
    n = len(fragment)
    pos = 0
    while pos < n:
        sep_match = _URL_DELIM_RE.search(fragment, pos)
        seg_end = sep_match.start() if sep_match is not None else n
        seg = fragment[pos:seg_end]
        if seg:
            if seg == _REDACTED or seg == _REDACTED_PEM:
                out.append(seg)
            else:
                key_end = 0
                while key_end < len(seg) and seg[key_end] in _KEY_CHARS:
                    if (
                        seg[key_end] == "%"
                        and key_end + 2 < len(seg)
                        and seg[key_end + 1 : key_end + 3].lower() == "3d"
                    ):
                        break
                    key_end += 1
                eq_len = _match_eq(seg, key_end)
                if key_end > 0 and eq_len > 0:
                    val_start = key_end + eq_len
                    val = seg[val_start:]
                    out.append(seg[:val_start])
                    out.append(val if val == _REDACTED_PEM else _REDACTED)
                else:
                    out.append(_REDACTED)
        if sep_match is None:
            break
        out.append(fragment[sep_match.start() : sep_match.end()])
        pos = sep_match.end()
    return "".join(out)


def _redact_url_userinfo_and_fragments(text: str) -> str:
    """Redact URL userinfo (including percent-encoded delimiters/@) and fragments in O(N)."""
    text = _redact_url_userinfo(text)
    match = _URL_SCHEME_RE.search(text)
    if match is None:
        return text
    n = len(text)
    stop_chars = _URL_STOP_CHARS
    out: list[str] = []
    pos = 0
    while match is not None:
        frag_k = match.end()
        while frag_k < n:
            ch = text[frag_k]
            if ch == "[":
                skipped = _skip_redacted_token(text, frag_k)
                if skipped > frag_k:
                    frag_k = skipped
                    continue
            if ch in stop_chars or (ch == "," and (frag_k + 1 >= n or text[frag_k + 1] in (" ", "\t"))):
                break
            delim_len = 0
            if ch == "#":
                delim_len = 1
            elif ch == "%" and frag_k + 2 < n and text[frag_k + 1 : frag_k + 3] == "23":
                delim_len = 3
            if delim_len:
                frag_start = frag_k + delim_len
                frag_end = frag_start
                while frag_end < n:
                    fch = text[frag_end]
                    if fch == "[":
                        f_skipped = _skip_redacted_token(text, frag_end)
                        if f_skipped > frag_end:
                            frag_end = f_skipped
                            continue
                    if fch in stop_chars or (fch == "," and (frag_end + 1 >= n or text[frag_end + 1] in (" ", "\t"))):
                        break
                    frag_end += 1
                out.append(text[pos:frag_start])
                out.append(_redact_fragment_body(text[frag_start:frag_end]))
                pos = frag_end
                frag_k = frag_end
                break
            frag_k += 1
        match = _URL_SCHEME_RE.search(text, max(match.end(), frag_k, pos))
    out.append(text[pos:])
    return "".join(out)


def _redact_url_params(text: str) -> str:
    """Redact query, fragment (including bare-#), matrix (;), and percent-encoded param values in O(N)."""
    match = _URL_DELIM_RE.search(text)
    if match is None:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while match is not None:
        d_start = match.start()
        d_end = match.end()
        delim = text[d_start:d_end].lower()
        key_start = d_end
        k = key_start
        while k < n and text[k] in _KEY_CHARS:
            # Stop before a percent-encoded delimiter or equals sign so `key%3dval` splits cleanly.
            if text[k] == "%" and k + 2 < n and text[k + 1 : k + 3].lower() in ("3d", "3f", "23", "3b", "26"):
                break
            k += 1
        eq_len = _match_eq(text, k)
        if delim in ("#", "%23"):
            frag_end = d_end
            while frag_end < n:
                skipped = _skip_redacted_token(text, frag_end)
                if skipped > frag_end:
                    frag_end = skipped
                    continue
                if _is_url_boundary(text, frag_end):
                    break
                frag_end += 1
            frag_val = text[d_end:frag_end]
            has_eq_in_frag = ("=" in frag_val) or ("%3d" in frag_val.lower())
            if has_eq_in_frag:
                out.append(text[pos:d_end])
                out.append(_redact_fragment_body(frag_val))
                pos = frag_end
                match = _URL_DELIM_RE.search(text, pos)
                continue
            if d_start == 0 or text[d_start - 1] not in (" ", "\t"):
                is_anchor = frag_val.isascii() and (
                    frag_val.isdigit() or (frag_val.startswith("L") and frag_val[1:].isdigit())
                )
                if frag_val and frag_val not in (_REDACTED, _REDACTED_PEM) and not is_anchor:
                    out.append(text[pos:d_end])
                    out.append(_REDACTED)
                    pos = frag_end
                    match = _URL_DELIM_RE.search(text, pos)
                    continue
        if k > key_start and eq_len > 0:
            val_start = k + eq_len
            val_end = val_start
            while val_end < n:
                skipped = _skip_redacted_token(text, val_end)
                if skipped > val_end:
                    val_end = skipped
                    continue
                if _is_url_boundary(text, val_end) or _match_url_delim(text, val_end):
                    break
                val_end += 1
            val = text[val_start:val_end]
            out.append(text[pos:val_start])
            out.append(val if val in (_REDACTED, _REDACTED_PEM) else _REDACTED)
            pos = val_end
            match = _URL_DELIM_RE.search(text, pos)
            continue
        out.append(text[pos:d_end])
        pos = d_end
        match = _URL_DELIM_RE.search(text, pos)
    out.append(text[pos:])
    return "".join(out)


def _active_secrets(
    *,
    extra_env: dict[str, str] | None = None,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[str, ...]:
    raw: list[str] = []
    names = (*SECRET_ENV.values(), *TOKEN_ENV, *_APKSIGNER_PASS_ENV, "AGENT_KEY_ALIAS")
    for source in (os.environ, extra_env):
        if source is None:
            continue
        for name in names:
            val = source.get(name)
            if type(val) is str and val:
                raw.append(val)
                if name == SECRET_ENV["keystore"]:
                    compact = val.replace("\r", "").replace("\n", "")
                    if compact and compact != val:
                        raw.append(compact)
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


def _redact_active_secrets(text: str, active_secrets: tuple[str, ...]) -> str:
    for secret in active_secrets:
        if secret and secret in text:
            text = text.replace(secret, _REDACTED)
    return text


_MAX_PCT_UNQUOTE_ROUNDS = 4


def _redact_passes(text: str) -> str:
    cleaned = _strip_ansi_and_controls(text)
    cleaned = _redact_pem(cleaned)
    cleaned = _redact_auth_headers(cleaned)
    cleaned = _redact_standalone_auth(cleaned)
    cleaned = _redact_url_userinfo_and_fragments(cleaned)
    cleaned = _redact_url_params(cleaned)
    return cleaned


def _unquote_bounded(text: str, *, max_rounds: int = _MAX_PCT_UNQUOTE_ROUNDS) -> str:
    cur = text
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _sanitize_text(
    text: str,
    *,
    secrets: tuple[str, ...] = (),
    max_len: int = MAX_DIAGNOSTIC_LEN,
) -> str:
    """Linear-time sanitizer for logs, errors, stdout, and stderr diagnostics."""
    cleaned = _ensure_valid_str(text)
    if secrets:
        esc_secrets = tuple(s for s in secrets if "\x1b" in s)
        if esc_secrets:
            cleaned = _redact_active_secrets(cleaned, esc_secrets)
    cleaned = _redact_passes(cleaned)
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
        raise ValueError(f"{name} must be an integer between {min_val} and {max_val}")
    return value


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is bool:
        raise ValueError("timeout must be a positive finite number, not bool")
    if type(timeout) is int:
        if timeout <= 0 or timeout > _MAX_SUBPROCESS_TIMEOUT_INT:
            raise ValueError(f"timeout must be in (0, {MAX_SUBPROCESS_TIMEOUT_S:g}]")
        return float(timeout)
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > MAX_SUBPROCESS_TIMEOUT_S:
            raise ValueError(f"timeout must be finite and in (0, {MAX_SUBPROCESS_TIMEOUT_S:g}]")
        return timeout
    raise ValueError("timeout must be a positive finite number")


def _validate_max_bytes(max_bytes: object) -> int:
    return _validate_int(max_bytes, "max_bytes", min_val=1, max_val=MAX_SUBPROCESS_BYTES)


def _validate_repo(repo: object) -> str:
    if type(repo) is not str or _has_invalid_unicode_or_ctrl(repo):
        raise ValueError("invalid GitHub repository name")
    owner, sep, name = repo.partition("/")
    if not sep or "/" in name:
        raise ValueError("GitHub repository must be in owner/repo format")
    if not _OWNER_RE.match(owner) or ".." in owner:
        raise ValueError("invalid GitHub repository owner")
    if not _REPO_NAME_RE.match(name) or name in (".", "..") or ".." in name or name.startswith("-"):
        raise ValueError("invalid GitHub repository name")
    return repo


def _validate_tag(tag: object) -> str:
    if type(tag) is not str or not _TAG_RE.match(tag) or ".." in tag:
        raise ValueError("invalid release tag")
    return tag


def _validate_sha(sha: object) -> str:
    if type(sha) is not str or not _SHA_RE.match(sha):
        raise ValueError("invalid 40-character commit SHA")
    return sha


def _validate_sha256(digest: object) -> str:
    if type(digest) is not str or not _SHA256_RE.match(digest):
        raise ValueError("invalid SHA-256 digest")
    return digest


def _validate_run_id(raw: object) -> str:
    if type(raw) is not str or not _UINT_STR_RE.match(raw) or int(raw) > MAX_GITHUB_RUN_ID:
        raise ValueError("invalid GITHUB_RUN_ID")
    return raw


def _validate_run_number(raw: object) -> int:
    if type(raw) is not str or not _UINT_STR_RE.match(raw):
        raise ValueError("invalid GITHUB_RUN_NUMBER")
    return _validate_int(int(raw), "GITHUB_RUN_NUMBER", min_val=1, max_val=MAX_CODE - CODE_OFFSET)


def _validate_server_url(raw: object) -> str:
    if type(raw) is not str or not (1 <= len(raw) <= 256) or _has_invalid_unicode_or_ctrl(raw):
        raise ValueError("invalid GITHUB_SERVER_URL")
    if any(ch.isspace() for ch in raw):
        raise ValueError("invalid GITHUB_SERVER_URL")
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("GITHUB_SERVER_URL must be an https URL with a hostname")
    if parts.username is not None or parts.password is not None:
        raise ValueError("GITHUB_SERVER_URL must not contain userinfo")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("GITHUB_SERVER_URL must not contain a path, query, or fragment")
    host = parts.hostname
    if not _HOST_RE.match(host) or ".." in host:
        raise ValueError("invalid GITHUB_SERVER_URL hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid GITHUB_SERVER_URL port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("invalid GITHUB_SERVER_URL port")
    return raw.rstrip("/")


def _validate_home_path(value: object) -> str:
    if type(value) is not str or not value:
        raise ValueError("HOME must be a non-empty absolute path")
    if _has_invalid_unicode_or_ctrl(value):
        raise ValueError("HOME contains invalid characters")
    if len(value.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise ValueError("HOME exceeds maximum path length")
    if value.startswith("~") or value.startswith("-") or not value.startswith("/"):
        raise ValueError("HOME must be an absolute path without leading ~ or -")
    if any(seg == ".." for seg in value.split("/")):
        raise ValueError("HOME must not contain parent-directory traversal")
    return value


def _fallback_home() -> str:
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError) as exc:
        raise ValueError("HOME is unset and no passwd home directory is available") from exc
    return _validate_home_path(home)


def _validate_raw_path(path: Path | str, name: str, *, allow_root: bool = False) -> Path:
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise ValueError(f"{name} must be a path") from exc
    if type(raw) is not str or not raw:
        raise ValueError(f"{name} must be a non-empty path")
    if _has_invalid_unicode_or_ctrl(raw):
        raise ValueError(f"{name} contains invalid characters")
    if len(raw.encode("utf-8", errors="strict")) > MAX_PATH_BYTES:
        raise ValueError(f"{name} exceeds maximum path length")
    if raw.startswith("~") or raw.startswith("-"):
        raise ValueError(f"{name} must not start with ~ or -")
    p = Path(raw)
    if any(part == ".." for part in p.parts):
        raise ValueError(f"{name} must not contain parent-directory traversal")
    if not allow_root:
        if raw.endswith("/") or p.name in ("", ".", "..") or p.name.startswith("-"):
            raise ValueError(f"{name} must name a valid file without leading -")
    return p


def _open_regular_readonly(path: Path, name: str, *, max_bytes: int | None = None) -> tuple[int, os.stat_result]:
    checked = _validate_raw_path(path, name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(checked, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{name} must not be a symlink") from None
        raise ValueError(f"{name} cannot be opened: {errno.errorcode.get(exc.errno or 0, 'OS error')}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{name} must be a regular file")
        if max_bytes is not None and st.st_size > max_bytes:
            raise ValueError(f"{name} exceeds maximum size of {max_bytes} bytes")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _validate_apk_input(apk: Path | str, name: str = "apk") -> Path:
    checked = _validate_raw_path(apk, name)
    fd, _st = _open_regular_readonly(checked, name, max_bytes=MAX_APK_BYTES)
    os.close(fd)
    return checked


def _validate_apk_output(signed: Path | str, unsigned: Path, name: str = "output apk") -> Path:
    checked = _validate_raw_path(signed, name)
    parent = checked.parent
    try:
        parent_st = os.stat(parent)
    except OSError as exc:
        raise ValueError(f"{name} parent directory is inaccessible") from exc
    if not stat.S_ISDIR(parent_st.st_mode):
        raise ValueError(f"{name} parent is not a directory")
    try:
        st = os.lstat(checked)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ValueError(f"{name} cannot be inspected") from exc
    else:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{name} must not be a symlink")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{name} must be a regular file")
        if st.st_nlink != 1:
            raise ValueError(f"{name} must not be hard-linked")
        if st.st_size > MAX_APK_BYTES:
            raise ValueError(f"{name} exceeds maximum size of {MAX_APK_BYTES} bytes")
    if checked.resolve(strict=False) == unsigned.resolve(strict=False):
        raise ValueError(f"{name} must differ from the unsigned input APK")
    return checked


def _decode_keystore_b64(raw: str) -> bytearray:
    if type(raw) is not str or not raw:
        raise ValueError("keystore payload must be non-empty")
    if len(raw) > MAX_KEYSTORE_B64_BYTES:
        raise ValueError("keystore payload exceeds maximum size")
    if _has_invalid_unicode_or_ctrl(raw, allow_ws=True) or "\t" in raw:
        raise ValueError("keystore payload contains invalid characters")
    compact = raw.replace("\r", "").replace("\n", "")
    if not compact or len(compact) % 4 != 0 or not _B64_BODY_RE.match(compact):
        raise ValueError("invalid base64 keystore payload")
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64 keystore payload") from None
    if not decoded or len(decoded) > MAX_KEYSTORE_BYTES:
        raise ValueError("decoded keystore payload size is out of bounds")
    return bytearray(decoded)


def _fsync_dir_fd(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _wipe_and_unlink(dir_fd: int, filename: str) -> None:
    flags = os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        wfd = os.open(filename, flags, dir_fd=dir_fd)
    except OSError:
        wfd = -1
    if wfd >= 0:
        try:
            wst = os.fstat(wfd)
            if stat.S_ISREG(wst.st_mode) and wst.st_size > 0:
                target = wst.st_size
                zero_buf = b"\x00" * min(target, _READ_CHUNK_BYTES)
                remaining = target
                os.lseek(wfd, 0, os.SEEK_SET)
                while remaining > 0:
                    chunk = zero_buf if remaining >= len(zero_buf) else zero_buf[:remaining]
                    written = os.write(wfd, chunk)
                    if written <= 0:
                        break
                    remaining -= written
                os.fsync(wfd)
        except OSError:
            pass
        finally:
            try:
                os.close(wfd)
            except OSError:
                pass
    try:
        os.unlink(filename, dir_fd=dir_fd)
    except OSError:
        pass


def version_code(run_number: int) -> int:
    _validate_int(run_number, "run_number", min_val=1, max_val=MAX_CODE - CODE_OFFSET)
    return run_number + CODE_OFFSET


def version_name(code: int, sha: str) -> str:
    _validate_int(code, "code", min_val=1, max_val=MAX_CODE)
    if type(sha) is not str or not _VERSION_SHA_RE.match(sha):
        raise ValueError("invalid commit SHA for version name")
    return f"{VERSION_BASE}.{code}+{sha[:8]}"


def tag_for(code: int) -> str:
    _validate_int(code, "code", min_val=1, max_val=MAX_CODE)
    return f"{TAG_PREFIX}{code}"


def code_of_tag(tag: str) -> int | None:
    if type(tag) is not str:
        return None
    match = _AGENT_TAG_RE.match(tag)
    if not match:
        return None
    value = int(match.group(1))
    return value if 1 <= value <= MAX_CODE else None


def releases_to_prune(tags: list[str], keep: int = KEEP_RELEASES) -> list[str]:
    """Tags of the agent-r releases beyond the `keep` highest versionCodes; other tags are never listed."""
    if type(tags) is not list:
        raise ValueError("tags must be a list")
    _validate_int(keep, "keep", min_val=0, max_val=MAX_KEEP)
    coded_pairs: list[tuple[int, str]] = []
    for tag in tags:
        if type(tag) is not str:
            raise ValueError("each tag must be a string")
        code = code_of_tag(tag)
        if code is not None:
            coded_pairs.append((code, tag))
    coded_pairs.sort(reverse=True)
    return [t for _code, t in coded_pairs[keep:]]


def newest_code(tags: list[str]) -> int:
    if type(tags) is not list:
        raise ValueError("tags must be a list")
    best = 0
    for tag in tags:
        if type(tag) is not str:
            raise ValueError("each tag must be a string")
        code = code_of_tag(tag)
        if code is not None and code > best:
            best = code
    return best


def is_complete(release: dict[str, object]) -> bool:
    """A published (non-draft) release that carries the one asset the fleet installs."""
    if type(release) is not dict:
        return False
    if release.get("draft", False) is not False:
        return False
    assets = release.get("assets")
    if type(assets) is not list or len(assets) != 1:
        return False
    asset = assets[0]
    if type(asset) is not dict:
        return False
    name = asset.get("name")
    return type(name) is str and name == ASSET_NAME


def scrubbed_env(extra: dict[str, str] | None = None, *, drop_token: bool = False) -> dict[str, str]:
    """The environment without the signing secrets (and the GitHub token if asked), plus what one command needs."""
    if type(drop_token) is not bool:
        raise ValueError("drop_token must be bool")
    hidden = set(SECRET_ENV.values()) | (set(TOKEN_ENV) if drop_token else set())
    strip_default = hidden | set(_APKSIGNER_PASS_ENV)
    env = {k: v for k, v in os.environ.items() if k not in strip_default}
    if extra is not None:
        if type(extra) is not dict:
            raise ValueError("extra environment must be a dict")
        for key, value in extra.items():
            if type(key) is not str or not key or "=" in key or _has_invalid_unicode_or_ctrl(key):
                raise ValueError("invalid environment variable name")
            if key in hidden:
                raise ValueError("refusing to re-inject scrubbed secret environment variable")
            if type(value) is not str or "\x00" in value:
                raise ValueError("invalid environment variable value")
            try:
                value.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError("environment variable value contains invalid Unicode") from exc
            env[key] = value
    if "HOME" not in env:
        env["HOME"] = _fallback_home()
    else:
        env["HOME"] = _validate_home_path(env["HOME"])
    return env


def _reap_process(proc: subprocess.Popen[bytes], *, force_kill: bool, deadline: float) -> bool:
    """Terminate/kill and reap a subprocess and its process group; return True if force-killed due to timeout."""
    timed_out = False
    if force_kill or proc.poll() is None:
        if force_kill:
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
                try:
                    proc.kill()
                except OSError:
                    pass
                proc.wait()
            return False
        remaining = max(0.05, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
            return False
        except subprocess.TimeoutExpired:
            timed_out = True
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
    timeout: float = DEFAULT_SUBPROCESS_TIMEOUT_S,
    max_bytes: int = MAX_SUBPROCESS_BYTES,
) -> subprocess.CompletedProcess[str]:
    """Run argv via bounded Popen + selector capture with clean kill/wait reaping."""
    if type(argv) is not list or not argv:
        raise ValueError("argv must be a non-empty list of strings")
    for item in argv:
        if type(item) is not str or "\x00" in item:
            raise ValueError("argv entries must be strings without NUL bytes")
        try:
            item.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("argv entry contains invalid Unicode") from exc
    timeout_s = _validate_timeout(timeout)
    byte_cap = _validate_max_bytes(max_bytes)
    proc_env = scrubbed_env() if env is None else env
    if type(proc_env) is not dict:
        raise ValueError("env must be a dict")
    if "HOME" in proc_env:
        _validate_home_path(proc_env["HOME"])
    for key, value in proc_env.items():
        if type(key) is not str or not key or "=" in key or _has_invalid_unicode_or_ctrl(key):
            raise ValueError("invalid environment variable name")
        if type(value) is not str or "\x00" in value:
            raise ValueError("invalid environment variable value")
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("environment variable value contains invalid Unicode") from exc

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
    reap_timed_out = False
    sel = selectors.DefaultSelector()
    try:
        stdout_pipe = proc.stdout
        stderr_pipe = proc.stderr
        if stdout_pipe is None or stderr_pipe is None:
            raise RuntimeError("subprocess pipes were not created")
        stdout_fd = stdout_pipe.fileno()
        stderr_fd = stderr_pipe.fileno()
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)
        sel.register(stdout_pipe, selectors.EVENT_READ, data=(stdout_fd, stdout_buf))
        sel.register(stderr_pipe, selectors.EVENT_READ, data=(stderr_fd, stderr_buf))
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
        raise ValueError(f"subprocess output exceeded {byte_cap} bytes")
    return subprocess.CompletedProcess(
        argv,
        proc.returncode,
        stdout_buf.decode("utf-8", errors="replace"),
        stderr_buf.decode("utf-8", errors="replace"),
    )


def run(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = DEFAULT_SUBPROCESS_TIMEOUT_S,
    max_bytes: int = MAX_SUBPROCESS_BYTES,
    secrets: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    active = _active_secrets(extra_env=env, extra_secrets=secrets)
    safe_cmd = _sanitize_text(" ".join(argv[:3]), secrets=active, max_len=200) if type(argv) is list else "command"
    try:
        result = _run_process(argv, env=env, timeout=timeout, max_bytes=max_bytes)
    except (TimeoutError, ValueError, RuntimeError, OSError) as exc:
        sys.exit(f"{safe_cmd} failed: {_sanitize_text(str(exc), secrets=active, max_len=MAX_DIAGNOSTIC_LEN)}")
    if result.returncode != 0:
        # argv never holds a secret (passwords travel in the environment), and diagnostics are sanitized.
        detail = _sanitize_text(result.stderr or result.stdout, secrets=active, max_len=MAX_DIAGNOSTIC_LEN)
        sys.exit(f"{safe_cmd} failed (rc {result.returncode}): {detail}")
    return result


def _validate_executable(path: Path, name: str) -> str:
    checked = _validate_raw_path(path, name)
    try:
        st = os.stat(checked)
    except OSError as exc:
        raise ValueError(f"{name} is not accessible") from exc
    if not stat.S_ISREG(st.st_mode) or not os.access(checked, os.X_OK):
        raise ValueError(f"{name} is not an executable regular file")
    return str(checked)


def apksigner() -> str:
    sdk_raw = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ""
    if not sdk_raw:
        sys.exit("no apksigner under Android SDK (ANDROID_HOME/ANDROID_SDK_ROOT unset)")
    try:
        sdk = _validate_raw_path(sdk_raw, "ANDROID_HOME", allow_root=True)
    except ValueError:
        sys.exit("invalid ANDROID_HOME/ANDROID_SDK_ROOT path")
    if not sdk.is_absolute():
        sys.exit("ANDROID_HOME/ANDROID_SDK_ROOT must be an absolute path")
    build_tools = sdk / "build-tools"
    if not build_tools.is_dir():
        sys.exit(f"no apksigner under {_sanitize_text(str(build_tools), secrets=_active_secrets(), max_len=200)}")
    candidates: list[tuple[list[int], Path]] = []
    for candidate in build_tools.glob("*/apksigner"):
        parts = [int(x) for x in candidate.parent.name.split(".") if x.isascii() and x.isdigit() and len(x) <= 9]
        candidates.append((parts, candidate))
    if not candidates:
        sys.exit(f"no apksigner under {_sanitize_text(str(build_tools), secrets=_active_secrets(), max_len=200)}")
    candidates.sort(key=lambda item: item[0])
    chosen = candidates[-1][1]
    try:
        return _validate_executable(chosen, "apksigner")
    except ValueError as exc:
        sys.exit(_sanitize_text(str(exc), secrets=_active_secrets(), max_len=200))


def aapt2() -> str:
    candidate = Path(apksigner()).parent / "aapt2"
    try:
        return _validate_executable(candidate, "aapt2")
    except ValueError as exc:
        sys.exit(_sanitize_text(str(exc), secrets=_active_secrets(), max_len=200))


def apk_badging(apk: Path) -> tuple[str, int]:
    """(package, versionCode) from aapt2; the parser never sees the signing secrets or the GitHub token."""
    apk_path = _validate_apk_input(apk, "apk")
    out = run([aapt2(), "dump", "badging", str(apk_path)], env=scrubbed_env(drop_token=True)).stdout
    match = _BADGING_RE.search(out)
    if not match:
        sys.exit("aapt2 reported no package and versionCode")
    package = match.group(1)
    if _has_invalid_unicode_or_ctrl(package) or len(package) > 256:
        sys.exit("aapt2 reported an invalid package name")
    code = int(match.group(2))
    if not (1 <= code <= MAX_CODE):
        sys.exit("aapt2 reported an out-of-range versionCode")
    return package, code


def sign(unsigned: Path, signed: Path) -> None:
    missing = [name for name in SECRET_ENV.values() if not os.environ.get(name)]
    if missing:
        sys.exit("missing signing secrets (names only): " + ", ".join(missing))

    ks_b64 = os.environ[SECRET_ENV["keystore"]]
    ks_pass = os.environ[SECRET_ENV["store_password"]]
    key_pass = os.environ[SECRET_ENV["key_password"]]
    key_alias_raw = os.environ.get("AGENT_KEY_ALIAS") or DEFAULT_ALIAS
    active = _active_secrets(extra_secrets=(ks_b64, ks_pass, key_pass, key_alias_raw))

    keystore_buf: bytearray | None = None
    base_fd = -1
    cur_fd = -1
    subdir_name = ""
    ks_name = "agent-release.jks"
    ks_created = False
    ks_size = 0

    try:
        if len(ks_pass) > MAX_SECRET_LEN or _has_invalid_unicode_or_ctrl(ks_pass):
            raise ValueError("invalid keystore password value")
        if len(key_pass) > MAX_SECRET_LEN or _has_invalid_unicode_or_ctrl(key_pass):
            raise ValueError("invalid key password value")
        if type(key_alias_raw) is not str or not _ALIAS_RE.match(key_alias_raw):
            raise ValueError("invalid AGENT_KEY_ALIAS")
        key_alias = key_alias_raw
        active = _active_secrets(extra_secrets=(ks_b64, ks_pass, key_pass, key_alias))

        keystore_buf = _decode_keystore_b64(ks_b64)
        ks_size = len(keystore_buf)
        unsigned_path = _validate_apk_input(unsigned, "unsigned apk")
        signed_path = _validate_apk_output(signed, unsigned_path, "signed apk")

        runner_temp = os.environ.get("RUNNER_TEMP") or ""
        if runner_temp:
            base_dir_path = _validate_raw_path(runner_temp, "RUNNER_TEMP", allow_root=True)
            if not base_dir_path.is_absolute():
                raise ValueError("RUNNER_TEMP must be an absolute path")
            base_dir = str(base_dir_path)
        else:
            base_dir = tempfile.gettempdir()

        base_fd = os.open(base_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
        for _attempt in range(8):
            candidate = f"stayturgid-ks-{_secrets.token_hex(16)}"
            try:
                os.mkdir(candidate, 0o700, dir_fd=base_fd)
            except FileExistsError:
                continue
            subdir_name = candidate
            break
        if not subdir_name:
            raise RuntimeError("could not create unique temporary keystore directory")

        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        cur_fd = os.open(subdir_name, dir_flags, dir_fd=base_fd)
        os.fchmod(cur_fd, 0o700)
        cur_st = os.fstat(cur_fd)
        if not stat.S_ISDIR(cur_st.st_mode) or (stat.S_IMODE(cur_st.st_mode) & 0o077) != 0:
            raise RuntimeError("temporary keystore directory permissions are not private")
        _fsync_dir_fd(cur_fd)
        _fsync_dir_fd(base_fd)

        file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        ks_fd = os.open(ks_name, file_flags, 0o600, dir_fd=cur_fd)
        ks_created = True
        try:
            mv = memoryview(keystore_buf)
            written = 0
            while written < ks_size:
                count = os.write(ks_fd, mv[written:])
                if count <= 0:
                    raise OSError(errno.EIO, "short write to temporary keystore")
                written += count
            os.fchmod(ks_fd, 0o600)
            os.fsync(ks_fd)
        finally:
            os.close(ks_fd)
        _fsync_dir_fd(cur_fd)

        keystore_path = Path(base_dir) / subdir_name / ks_name
        # apksigner gets the two passwords and nothing else of the secrets; aapt2, gh and the
        # other tools never see even those.
        env = scrubbed_env(
            {
                "AGENT_STORE_PASS": ks_pass,
                "AGENT_KEY_PASS": key_pass,
            },
            drop_token=True,
        )
        run(
            [
                apksigner(), "sign",
                "--ks", str(keystore_path),
                "--ks-key-alias", key_alias,
                "--ks-pass", "env:AGENT_STORE_PASS",
                "--key-pass", "env:AGENT_KEY_PASS",
                "--out", str(signed_path), str(unsigned_path),
            ],
            env=env,
            secrets=active,
        )  # fmt: skip
    except SystemExit as exc:
        if type(exc.code) is str:
            raise SystemExit(_sanitize_text(exc.code, secrets=active)) from None
        raise
    except ValueError as exc:
        raise ValueError(_sanitize_text(str(exc), secrets=active)) from None
    except RuntimeError as exc:
        raise RuntimeError(_sanitize_text(str(exc), secrets=active)) from None
    except OSError as exc:
        raise RuntimeError(_sanitize_text(f"signing I/O failed: {exc}", secrets=active)) from None
    except Exception as exc:
        raise RuntimeError(_sanitize_text(f"signing failed: {exc}", secrets=active)) from None
    finally:
        if keystore_buf is not None:
            keystore_buf[:] = b"\x00" * len(keystore_buf)
        if cur_fd >= 0:
            if ks_created:
                _wipe_and_unlink(cur_fd, ks_name)
                _fsync_dir_fd(cur_fd)
            try:
                os.close(cur_fd)
            except OSError:
                pass
        if base_fd >= 0:
            if subdir_name:
                try:
                    os.rmdir(subdir_name, dir_fd=base_fd)
                except OSError:
                    pass
                try:
                    _fsync_dir_fd(base_fd)
                except OSError:
                    pass
            try:
                os.close(base_fd)
            except OSError:
                pass


def check_signer(signed: Path) -> None:
    signed_path = _validate_apk_input(signed, "signed apk")
    out = run([apksigner(), "verify", "--print-certs", str(signed_path)], env=scrubbed_env(drop_token=True)).stdout
    cert_lines = [line for line in out.splitlines() if "certificate SHA-256 digest:" in line]
    if not cert_lines or any(_CERT_LINE_RE.search(line) is None for line in cert_lines):
        sys.exit("the signed APK does not carry exactly the fleet release certificate; not publishing")
    digests = set(_CERT_DIGEST_RE.findall(out))
    if digests != {SIGNER_SHA256}:
        sys.exit("the signed APK does not carry exactly the fleet release certificate; not publishing")


def _scan_json_string(raw: str, start: int) -> int:
    n = len(raw)
    i = start + 1
    while i < n:
        ch = raw[i]
        if ch == '"':
            return i + 1
        if ord(ch) < 0x20:
            raise ValueError("JSON string contains unescaped control character")
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated JSON escape sequence")
            esc = raw[i + 1]
            if esc == "u":
                if i + 6 > n:
                    raise ValueError("truncated JSON unicode escape")
                hex_part = raw[i + 2 : i + 6]
                try:
                    unit = int(hex_part, 16)
                except ValueError as exc:
                    raise ValueError("invalid JSON unicode escape") from exc
                if 0xD800 <= unit <= 0xDBFF:
                    if i + 12 > n or raw[i + 6 : i + 8] != "\\u":
                        raise ValueError("JSON string contains lone high surrogate")
                    try:
                        low = int(raw[i + 8 : i + 12], 16)
                    except ValueError as exc:
                        raise ValueError("invalid JSON surrogate escape") from exc
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise ValueError("JSON string contains lone high surrogate")
                    i += 12
                    continue
                if 0xDC00 <= unit <= 0xDFFF:
                    raise ValueError("JSON string contains lone low surrogate")
                i += 6
                continue
            if esc not in ('"', "\\", "/", "b", "f", "n", "r", "t"):
                raise ValueError("invalid JSON escape character")
            i += 2
            continue
        i += 1
    raise ValueError("unterminated JSON string")


def _scan_json_number(raw: str, start: int) -> int:
    n = len(raw)
    i = start
    if raw[i] == "-":
        i += 1
        if i >= n:
            raise ValueError("invalid JSON number")
    int_digits = 0
    while i < n and "0" <= raw[i] <= "9":
        int_digits += 1
        if int_digits > MAX_JSON_INT_DIGITS:
            raise ValueError("JSON integer digit count exceeds limit")
        i += 1
    if int_digits == 0:
        raise ValueError("invalid JSON number")
    if i < n and raw[i] == ".":
        i += 1
        frac_digits = 0
        while i < n and "0" <= raw[i] <= "9":
            frac_digits += 1
            if frac_digits > MAX_JSON_INT_DIGITS:
                raise ValueError("JSON fractional digit count exceeds limit")
            i += 1
        if frac_digits == 0:
            raise ValueError("invalid JSON number fraction")
    if i < n and raw[i] in ("e", "E"):
        i += 1
        if i < n and raw[i] in ("+", "-"):
            i += 1
        exp_digits = 0
        while i < n and "0" <= raw[i] <= "9":
            exp_digits += 1
            if exp_digits > MAX_JSON_EXP_DIGITS:
                raise ValueError("JSON exponent digit count exceeds limit")
            i += 1
        if exp_digits == 0:
            raise ValueError("invalid JSON number exponent")
    return i


def _precheck_json(raw: str) -> None:
    """Iterative O(N) pre-parse validator for bytes, depth, nodes, digits, and lone surrogates."""
    if type(raw) is not str:
        raise ValueError("JSON payload must be text")
    try:
        encoded = raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("JSON payload contains lone surrogate") from exc
    if len(encoded) > MAX_JSON_BYTES:
        raise ValueError(f"JSON payload exceeds {MAX_JSON_BYTES} bytes")
    n = len(raw)
    i = 0
    depth = 0
    nodes = 0
    while i < n:
        ch = raw[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch in ("{", "["):
            depth += 1
            nodes += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting depth exceeds {MAX_JSON_DEPTH}")
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON node count exceeds {MAX_JSON_NODES}")
            i += 1
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("malformed JSON nesting")
            i += 1
            continue
        if ch in (",", ":"):
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON node count exceeds {MAX_JSON_NODES}")
            i = _scan_json_string(raw, i)
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON node count exceeds {MAX_JSON_NODES}")
            i = _scan_json_number(raw, i)
            continue
        if raw.startswith("true", i):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON node count exceeds {MAX_JSON_NODES}")
            i += 4
            continue
        if raw.startswith("false", i):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON node count exceeds {MAX_JSON_NODES}")
            i += 5
            continue
        if raw.startswith("null", i):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError(f"JSON node count exceeds {MAX_JSON_NODES}")
            i += 4
            continue
        raise ValueError("invalid JSON token or non-finite constant")
    if depth != 0:
        raise ValueError("unbalanced JSON nesting")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("JSON object contains duplicate key")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"JSON contains non-finite constant: {_sanitize_text(token, max_len=32)}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("JSON contains non-finite float")
    return value


def _load_json_strict(raw: str) -> object:
    _precheck_json(raw)
    try:
        return json.loads(
            raw,
            strict=True,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON payload: {_sanitize_text(str(exc), max_len=200)}") from None


def gh_json(args: list[str]) -> list[dict[str, object]]:
    if type(args) is not list or not args:
        raise ValueError("gh args must be a non-empty list of strings")
    for item in args:
        if type(item) is not str or "\x00" in item:
            raise ValueError("gh args must be strings without NUL bytes")
    stdout = run(["gh", *args]).stdout
    if type(stdout) is not str:
        raise ValueError("gh stdout must be text")
    data = _load_json_strict(stdout or "[]")
    if type(data) is not list:
        raise ValueError("gh JSON response must be a list")
    for entry in data:
        if type(entry) is not dict:
            raise ValueError("gh JSON list elements must be objects")
    return data


def all_releases(repo: str) -> list[dict[str, object]]:
    checked_repo = _validate_repo(repo)
    releases: list[dict[str, object]] = []
    page = 1
    while page <= MAX_RELEASE_PAGES:
        batch = gh_json(["api", f"repos/{checked_repo}/releases?per_page=100&page={page}"])
        releases.extend(batch)
        if len(batch) < 100:
            return releases
        page += 1
    raise RuntimeError(f"GitHub releases pagination exceeded {MAX_RELEASE_PAGES} pages")


def published_tags(releases: list[dict[str, object]]) -> list[str]:
    if type(releases) is not list:
        raise ValueError("releases must be a list")
    tags: list[str] = []
    for release in releases:
        if type(release) is not dict:
            raise ValueError("each release entry must be a dict")
        draft = release.get("draft", False)
        if type(draft) is not bool:
            raise ValueError("release draft field must be a bool")
        if draft:
            continue
        tag = release.get("tag_name")
        if type(tag) is not str:
            raise ValueError("release tag_name must be a string")
        tags.append(tag)
    return tags


def cmd_version(_args: argparse.Namespace) -> None:
    run_number = _validate_run_number(os.environ.get("GITHUB_RUN_NUMBER", ""))
    sha = _validate_sha(os.environ.get("GITHUB_SHA", ""))
    code = version_code(run_number)
    print(f"code={code}")
    print(f"name={version_name(code, sha)}")


def check_badging(apk: Path, code: int) -> None:
    """The APK is our package and carries exactly the versionCode that names its tag."""
    _validate_int(code, "code", min_val=1, max_val=MAX_CODE)
    apk_path = _validate_apk_input(apk, "apk")
    package, found = apk_badging(apk_path)
    if package != PACKAGE:
        safe_apk = _sanitize_text(str(apk_path), secrets=_active_secrets(), max_len=200)
        safe_pkg = _sanitize_text(package, secrets=_active_secrets(), max_len=200)
        sys.exit(f"{safe_apk} is package {safe_pkg!r}, expected {PACKAGE!r}")
    if found != code:
        safe_apk = _sanitize_text(str(apk_path), secrets=_active_secrets(), max_len=200)
        sys.exit(f"{safe_apk} carries versionCode {found}, expected {code}")


def cmd_check(args: argparse.Namespace) -> None:
    code = _validate_int(args.code, "code", min_val=1, max_val=MAX_CODE)
    check_badging(Path(args.apk), code)
    print(f"{PACKAGE} versionCode {code} ok")


def file_sha256(path: Path) -> str:
    fd, _st = _open_regular_readonly(path, "file", max_bytes=MAX_APK_BYTES)
    digest = hashlib.sha256()
    total = 0
    try:
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_APK_BYTES:
                raise ValueError(f"file exceeds maximum size of {MAX_APK_BYTES} bytes")
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def cmd_verify(args: argparse.Namespace) -> None:
    code = _validate_int(args.code, "code", min_val=1, max_val=MAX_CODE)
    apk = _validate_apk_input(args.apk, "apk")
    check_signer(apk)
    check_badging(apk, code)
    print(f"sha256={file_sha256(apk)}")


def cmd_sign(args: argparse.Namespace) -> None:
    # Nothing here parses the result: the key is in this job's environment. The release job
    # verifies the signer, package and versionCode before anything is published.
    out = _validate_raw_path(args.out, "output apk")
    sign(Path(args.apk), out)
    print(f"signed {_sanitize_text(out.name, secrets=_active_secrets(), max_len=128)}")


def check_tag_commit(repo: str, tag: str, sha: str) -> None:
    """An existing git tag must already point at this run's commit (a pre-planted tag would bind the release to another)."""
    checked_repo = _validate_repo(repo)
    checked_tag = _validate_tag(tag)
    checked_sha = _validate_sha(sha)
    active = _active_secrets()
    try:
        result = _run_process(
            ["gh", "api", f"repos/{checked_repo}/git/ref/tags/{checked_tag}", "--jq", ".object.sha"],
            env=scrubbed_env(),
        )
    except (TimeoutError, ValueError, RuntimeError, OSError) as exc:
        sys.exit(f"could not read the tag {checked_tag}: {_sanitize_text(str(exc), secrets=active, max_len=300)}")
    if result.returncode != 0:
        if "Not Found" in (result.stderr + result.stdout):
            return  # no tag yet: gh creates it at sha
        detail = _sanitize_text(result.stderr or result.stdout, secrets=active, max_len=300)
        sys.exit(f"could not read the tag {checked_tag}: {detail}")
    actual = result.stdout.strip()
    if actual != checked_sha:
        safe_actual = _sanitize_text(actual[:12], secrets=active, max_len=40)
        sys.exit(f"the tag {checked_tag} already points at {safe_actual}, not at {checked_sha[:12]}; not publishing")


def cmd_release(args: argparse.Namespace) -> None:
    repo = _validate_repo(os.environ.get("GITHUB_REPOSITORY", ""))
    sha = _validate_sha(os.environ.get("GITHUB_SHA", ""))
    run_id = _validate_run_id(os.environ.get("GITHUB_RUN_ID", ""))
    code = _validate_int(args.code, "code", min_val=1, max_val=MAX_CODE)
    approved_sha256 = _validate_sha256(args.sha256)
    tag = tag_for(code)
    name = version_name(code, sha)
    apk = _validate_apk_input(args.apk, "apk")
    if apk.name != ASSET_NAME:
        safe_name = _sanitize_text(apk.name, secrets=_active_secrets(), max_len=128)
        sys.exit(f"the release asset must be named {ASSET_NAME}, not {safe_name}")
    # This job holds the write token and parses nothing: the `verify` job already bound the content
    # (fleet certificate, our package, versionCode == tag number) to this exact digest.
    digest = file_sha256(apk)
    if digest != approved_sha256:
        safe_apk = _sanitize_text(str(apk), secrets=_active_secrets(), max_len=200)
        sys.exit(f"{safe_apk} hashes to {digest}, not the {approved_sha256} the verify job approved; not publishing")
    check_tag_commit(repo, tag, sha)
    releases = all_releases(repo)
    if type(releases) is not list or any(type(r) is not dict for r in releases):
        raise ValueError("unexpected releases structure")
    existing = [r for r in releases if r.get("tag_name") == tag]
    if any(is_complete(r) for r in existing):
        print(f"{tag} is already published; nothing to do")
        return
    latest = newest_code(published_tags(releases))
    if latest > code:
        sys.exit(f"{tag} is older than the published {TAG_PREFIX}{latest}; not publishing")
    if existing:  # a draft or an asset-less release left by a failed earlier attempt
        print(f"removing the incomplete {tag}")
        # The release goes, the git tag stays: agent-r* tags are protected (no delete, no update) and a
        # re-created release reuses the tag, which names the same run and commit.
        run(["gh", "release", "delete", tag, "--repo", repo, "--yes"])
    server = _validate_server_url(os.environ.get("GITHUB_SERVER_URL", "https://github.com"))
    notes = (
        f"stayturgid-agent {name} (versionCode {code}), built from {sha} and signed by CI.\n\n"
        f"Build: {server}/{repo}/actions/runs/{run_id}\n"
        f"APK SHA-256: `{digest}`\n"
        f"Signer certificate SHA-256: `{SIGNER_SHA256}`\n"
    )
    run(
        [
            "gh", "release", "create", tag, str(apk),
            "--repo", repo,
            "--target", sha,
            "--title", f"stayturgid-agent {name}",
            "--notes", notes,
            "--latest=false",
        ]
    )  # fmt: skip
    print(f"published {tag}: sha256 {digest}")
    for stale in releases_to_prune(published_tags(all_releases(repo))):
        checked_stale = _validate_tag(stale)
        print(f"pruning {checked_stale}")
        run(["gh", "release", "delete", checked_stale, "--repo", repo, "--yes"])  # tags stay, see above


def _parse_code_arg(raw: str) -> int:
    if not _CODE_ARG_RE.match(raw):
        raise argparse.ArgumentTypeError("code must be a positive base-10 integer")
    value = int(raw)
    if not (1 <= value <= MAX_CODE):
        raise argparse.ArgumentTypeError(f"code must be between 1 and {MAX_CODE}")
    return value


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        sub = parser.add_subparsers(dest="cmd", required=True)
        sub.add_parser("version").set_defaults(fn=cmd_version)
        for name, fn, needs_out in (
            ("check", cmd_check, False),
            ("sign", cmd_sign, True),
            ("verify", cmd_verify, False),
            ("release", cmd_release, False),
        ):
            p = sub.add_parser(name)
            p.add_argument("--apk", required=True)
            if name != "sign":
                p.add_argument("--code", type=_parse_code_arg, required=True)
            if needs_out:
                p.add_argument("--out", required=True)
            if name == "release":
                p.add_argument("--sha256", required=True)
            p.set_defaults(fn=fn)
        args = parser.parse_args(argv)
        args.fn(args)
        return 0
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if type(code) is int:
            return code
        print(_sanitize_text(str(code), secrets=_active_secrets()), file=sys.stderr)
        return 1
    except (ValueError, RuntimeError, OSError, KeyError) as exc:
        print(_sanitize_text(f"error: {exc}", secrets=_active_secrets()), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
