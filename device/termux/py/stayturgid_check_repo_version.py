#!/data/data/com.termux/files/usr/bin/python
"""check-repo-version (Python) — deployed as ~/.stayturgid/bin/stayturgid_check_repo_version.py.

Notify when GitHub's version.json is newer than the last seen version.
Notify-only (updates are applied from the Mac). Migrated from the former
check-repo-version.sh; unit-tested via tests/test-unit.sh (version_check_suite).

Delegates diagnostic redaction to shared ``control/lib/diag_redact.py``
(deployed alongside scripts under ``~/.stayturgid/lib/diag_redact.py``), with a
compact O(N) stdlib-only fallback for standalone invocations.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable
from types import ModuleType
from typing import Any

TERMUX_BIN = "/data/data/com.termux/files/usr/bin"
URL = "https://raw.githubusercontent.com/operator/stayturgid/master/version.json"

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_URL_LEN = 2048
MAX_BODY_BYTES = 65536
MAX_STDERR_BYTES = 16384
MAX_STAMP_BYTES = 4096
MAX_VERSION_LEN = 128
MAX_CHANGELOG_BYTES = 1024
MAX_DIAG_BYTES = 4096
MAX_INT_DIGITS = 4300
MAX_JSON_DEPTH = 32
CURL_CONNECT_TIMEOUT_SEC = 10
CURL_MAX_TIME_SEC = 20
CURL_MAX_REDIRS = 5
CURL_TIMEOUT_SEC = 30.0
EXIT_KEYBOARD_INTERRUPT = 130

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_PATH = getattr(os, "O_PATH", 0)
_O_SEARCH = getattr(os, "O_SEARCH", 0)
_O_DIR_TRAVERSE = _O_PATH or _O_SEARCH or os.O_RDONLY
_MACOS_OS_SYMLINK_ROOTS = ("var", "tmp", "etc")

_RED = "[REDACTED]"
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BAD_TEXT_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)$")


class _StrictJsonError(ValueError):
    """Raised when JSON violates size, depth, integer, constant, or key guards."""


class _OutputLimitExceeded(RuntimeError):
    """Raised when subprocess stdout exceeds its configured byte cap."""


def _candidate_lib_dirs() -> list[str]:
    """Candidate paths for deployed ~/.stayturgid/lib or repo control/lib."""
    here = os.path.dirname(os.path.abspath(__file__))
    dirs = [os.path.join(os.path.dirname(here), "lib")]
    home = os.environ.get("HOME", "")
    if home and os.path.isabs(home) and "\x00" not in home and ".." not in home.split("/"):
        dirs.append(os.path.join(home, ".stayturgid", "lib"))
    repo = here
    while repo != os.path.dirname(repo):
        cand = os.path.join(repo, "control", "lib")
        if os.path.isdir(cand):
            dirs.append(cand)
            break
        repo = os.path.dirname(repo)
    return dirs


def _load_diag_redact() -> ModuleType | None:
    """Import shared diag_redact without mutating os.environ."""
    for lib_dir in _candidate_lib_dirs():
        if os.path.isfile(os.path.join(lib_dir, "diag_redact.py")):
            if lib_dir not in sys.path:
                sys.path.insert(0, lib_dir)
            break
    try:
        import diag_redact as mod

        return mod
    except ImportError:
        try:
            from control.lib import diag_redact as mod

            return mod
        except ImportError:
            return None


_diag_redact: ModuleType | None = _load_diag_redact()

# --- Compact O(N) standalone fallback (used only when diag_redact is absent) ---

_FB_MAX_RAW_CHARS = 65_536
_FB_PRE_TRANSLATE: dict[int, str | None] = {
    **{cp: "\n" for cp in (0x0D, 0x2028, 0x2029)},
    **dict.fromkeys((*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C)),
    **dict.fromkeys((*range(0x200B, 0x200E), 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E)),
    **dict.fromkeys(range(0xD800, 0xE000)),
}
_FB_CTRL_TRANSLATE: dict[int, str | None] = dict.fromkeys(
    (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F, *range(0x80, 0xA0))
)
_FB_ANSI_CHARS = ("\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_FB_ANSI_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x1b[PX^_][^\x1b\r\n]*(?:\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x9d[^\x07\x9c\x1b\r\n]*(?:\x9c|\x07|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"[\x90\x98\x9e\x9f][^\x9c\x1b\r\n]*(?:\x9c|\x1b\\|(?=\x1b|\r|\n|$))"),
    re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"),
    re.compile(r"\x9b[0-?]*[ -/]*[@-~]"),
    re.compile(r"\x1b[()*+\-./][ -~]"),
    re.compile(r"\x1b[@-Z\\-_]"),
)
_FB_PEM_BEGIN = "-----BEGIN "
_FB_PEM_END = "-----END "
_FB_PEM_TAGS = ("PRIVATE KEY", "PGP PRIVATE", "ENCRYPTED PRIVATE", "AGE-SECRET")
_FB_PPK_MARKERS = ("PuTTY-User-Key-File-", "Private-Lines:", "Private-MAC:", "Private-Hash:")
_FB_TOKEN_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("sk-", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"), _RED),
    ("sk-", re.compile(r"(?<![A-Za-z0-9])sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"), _RED),
    ("gh", re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{20,}"), _RED),
    ("github_pat_", re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"), _RED),
    ("AIza", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"), _RED),
    ("ya29.", re.compile(r"(?<![A-Za-z0-9])ya29\.[0-9A-Za-z._-]{20,}"), _RED),
    ("GOCSPX-", re.compile(r"(?<![A-Za-z0-9])GOCSPX-[0-9A-Za-z_-]{20,}"), _RED),
    ("IA", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}"), _RED),
    ("xox", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{10,}"), _RED),
    ("_", re.compile(r"(?<![A-Za-z0-9])(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"), _RED),
    ("eyJ", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), _RED),
    ("npm_", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}"), _RED),
    ("pypi-", re.compile(r"(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{20,}"), _RED),
    ("hf_", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"), _RED),
    ("AGE-SECRET-", re.compile(r"(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[0-9A-Za-z]{20,}"), _RED),
    ("/services/T", re.compile(r"/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), f"/services/{_RED}"),
    ("/webhooks/", re.compile(r"(/(?:api/(?:v\d+/)?)?webhooks/)\d+/[A-Za-z0-9._-]+"), rf"\1{_RED}"),
)
# Bounded scheme quantifier prevents ReDoS on long alphanumeric runs without "://".
_FB_URL_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://")
_FB_URL_HARD_STOP = frozenset(" \t\r\n/?#\"'<>")
_FB_PLACEHOLDERS = frozenset({"", "[redacted]", "<redacted>", "***", "none", "null", "true", "false"})
_FB_ENV_PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_.-]*\}")
_FB_HEADER_RE = re.compile(
    r"""(?i)(?P<name>proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|x-access-token|private-token|x-csrf-token|x-session-token)(?P<trail>\\"|["']?)(?P<sep>[ \t]*[:=][ \t]*)"""
)
_FB_CLI_FLAG_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_-])(?P<flag>--oauth2-bearer|--token|--api-key|--api_key|--password|--secret|--auth|--bearer|--header|--user|-u|(?-i:-H))(?P<sep>[ \t]*=[ \t]*|[ \t]+|(?<=-(?:[uU]|(?-i:H)))(?=[^\s=]))"""
)
_FB_KV_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])(?P<key>client_secret|private_key|auth_token|refresh_token|session_token|signing_key|webhook_secret|access_key|secret_key|consumer_key|api_key|api-key|passphrase|password|passwd|pwd|secret|token|apikey|cookie|credentials|credential|bearer)(?P<trail>\\"|["']?)(?P<sep>[ \t]*[:=][ \t]*)"""
)
_FB_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?P<prefix>Bearer(?:[ \t]+token)?)[ \t]+")
_FB_BASIC_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?P<prefix>Basic)[ \t]+")
_FB_UNQUOTED_STOP = frozenset(" \t\n&;,}])\"'")
_FB_BEARER_STOP = _FB_UNQUOTED_STOP | {"\\"}
_FB_CLI_STOP = frozenset(" \t\n;)\"'")
_FB_NL_STOP = frozenset("\n")
_FB_WS_RE = re.compile(r"[ \t\r\n]+")


def _fb_is_placeholder(raw: str) -> bool:
    s = raw.strip()
    return s.lower() in _FB_PLACEHOLDERS or bool(_FB_ENV_PLACEHOLDER_RE.fullmatch(s))


def _fb_consume_value(text: str, pos: int, unquoted_stop: frozenset[str]) -> tuple[str, str, str, int, bool]:
    """O(N) value scanner handling double, single, JSON-escaped, and unclosed quotes.

    Returns ``(quote, raw_value, end_quote, next_pos, closed)``.
    """
    n = len(text)
    if pos >= n:
        return "", "", "", pos, True
    if text[pos : pos + 2] == r"\"":
        q = r"\""
        i = pos + 2
        while i < n:
            if text[i : i + 2] == r"\\":
                i += 2
                continue
            if text[i : i + 2] == q:
                return q, text[pos + 2 : i], q, i + 2, True
            i += 1
        return q, text[pos + 2 : n], "", n, False
    if text[pos] in ('"', "'"):
        q = text[pos]
        i = pos + 1
        while i < n:
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == q:
                return q, text[pos + 1 : i], q, i + 1, True
            i += 1
        return q, text[pos + 1 : n], "", n, False
    if text.startswith(_RED, pos):
        end = pos + len(_RED)
        if end == n or text[end] in unquoted_stop:
            return "", _RED, "", end, True
    i = pos
    while i < n and text[i] not in unquoted_stop:
        i += 1
    return "", text[pos:i], "", i, True


def _fb_redact_pem(text: str) -> str:
    if _FB_PEM_BEGIN not in text:
        return text
    out: list[str] = []
    pos = 0
    while (idx := text.find(_FB_PEM_BEGIN, pos)) != -1:
        header_end = text.find("-----", idx + len(_FB_PEM_BEGIN))
        tag = text[idx + len(_FB_PEM_BEGIN) : header_end] if header_end != -1 else text[idx : idx + 64]
        if not any(t in tag.upper() for t in _FB_PEM_TAGS):
            out.append(text[pos : idx + len(_FB_PEM_BEGIN)])
            pos = idx + len(_FB_PEM_BEGIN)
            continue
        out.append(text[pos:idx])
        out.append(_RED)
        end_idx = text.find(_FB_PEM_END, idx + len(_FB_PEM_BEGIN))
        if end_idx == -1:
            return "".join(out)
        close_idx = text.find("-----", end_idx + len(_FB_PEM_END))
        pos = close_idx + 5 if close_idx != -1 else len(text)
    out.append(text[pos:])
    return "".join(out)


def _fb_redact_ppk(text: str) -> str:
    if not any(m in text for m in _FB_PPK_MARKERS):
        return text
    lines = text.split("\n")
    out: list[str] = []
    in_ppk = False
    for line in lines:
        if any(m in line for m in _FB_PPK_MARKERS[:2]):
            in_ppk = True
            out.append(_RED)
            continue
        if in_ppk:
            if "Private-MAC:" in line or "Private-Hash:" in line:
                in_ppk = False
            continue
        if "Private-MAC:" in line or "Private-Hash:" in line:
            out.append(_RED)
            continue
        out.append(line)
    return "\n".join(out)


def _fb_redact_url_userinfo(text: str) -> str:
    if "://" not in text:
        return text
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    n = len(text)
    while (m := _FB_URL_SCHEME_RE.search(text, search_pos)) is not None:
        auth_start = m.end()
        i = auth_start
        last_at = -1
        while i < n and text[i] not in _FB_URL_HARD_STOP:
            if text[i] == "@":
                last_at = i
            i += 1
        if last_at != -1:
            out.append(text[emit_pos:auth_start])
            if not _fb_is_placeholder(text[auth_start:last_at]):
                out.append(_RED)
            else:
                out.append(text[auth_start:last_at])
            emit_pos = last_at
        search_pos = max(i, auth_start)
    out.append(text[emit_pos:])
    return "".join(out)


def _fb_redact_with_pattern(
    text: str,
    pattern: re.Pattern[str],
    unquoted_stop: frozenset[str],
    *,
    keep_fn: Callable[[re.Match[str], str], bool] | None = None,
) -> str:
    out: list[str] = []
    emit_pos = 0
    search_pos = 0
    while (m := pattern.search(text, search_pos)) is not None:
        val_start = m.end()
        q, raw, end_q, next_pos, _closed = _fb_consume_value(text, val_start, unquoted_stop)
        if not raw and not q:
            search_pos = val_start
            continue
        out.append(text[emit_pos:val_start])
        if _fb_is_placeholder(raw) or (keep_fn is not None and keep_fn(m, raw)):
            out.append(text[val_start:next_pos])
        else:
            out.append(f"{q}{_RED}{end_q}")
        emit_pos = next_pos
        search_pos = next_pos
    out.append(text[emit_pos:])
    return "".join(out)


def _fb_cli_keep(m: re.Match[str], raw: str) -> bool:
    flag = m.group("flag").lower()
    if flag in ("-u", "--user"):
        colon = raw.find(":")
        return colon == -1 or _fb_is_placeholder(raw[colon + 1 :])
    if flag in ("-h", "--header"):
        colon = raw.find(":")
        return (flag == "-h" and colon == -1) or (colon != -1 and _fb_is_placeholder(raw[colon + 1 :]))
    return False


def _fb_bearer_keep(_m: re.Match[str], raw: str) -> bool:
    return _fb_is_placeholder(raw)


def _fb_redact_auth_schemes(text: str) -> str:
    lower = text.lower()
    if "bearer" in lower:
        text = _fb_redact_with_pattern(text, _FB_BEARER_RE, _FB_BEARER_STOP, keep_fn=_fb_bearer_keep)
    if "basic" in lower:
        text = _fb_redact_with_pattern(
            text,
            _FB_BASIC_RE,
            _FB_BEARER_STOP,
            keep_fn=lambda _m, raw: len(raw) < 4 or _fb_is_placeholder(raw),
        )
    return text


def _sanitize_standalone(value: object) -> str:
    """Compact O(N) fallback sanitizer when shared diag_redact is unavailable."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        s = bytes(value).decode("utf-8", "replace")
    elif isinstance(value, str):
        s = value
    else:
        try:
            s = str(value)
        except Exception:
            return "<unprintable>"
    if not s:
        return ""
    if len(s) > _FB_MAX_RAW_CHARS:
        s = s[:_FB_MAX_RAW_CHARS]
    s = s.replace("\r\n", "\n").translate(_FB_PRE_TRANSLATE)
    if any(ch in s for ch in _FB_ANSI_CHARS):
        for pat in _FB_ANSI_RES:
            s = pat.sub("", s)
    s = _fb_redact_ppk(_fb_redact_pem(s.translate(_FB_CTRL_TRANSLATE)))
    for hint, pat, repl in _FB_TOKEN_RULES:
        if hint in s:
            s = pat.sub(repl, s)
    s = _fb_redact_url_userinfo(s)
    if ":" in s or "=" in s:
        s = _fb_redact_with_pattern(s, _FB_HEADER_RE, _FB_NL_STOP)
    if "-" in s:
        s = _fb_redact_with_pattern(s, _FB_CLI_FLAG_RE, _FB_CLI_STOP, keep_fn=_fb_cli_keep)
    if ":" in s or "=" in s:
        s = _fb_redact_with_pattern(s, _FB_KV_RE, _FB_UNQUOTED_STOP)
    s = _fb_redact_auth_schemes(s)
    return _FB_WS_RE.sub(" ", s).strip()


def sanitize_diagnostic(text: object) -> str:
    """Sanitize untrusted stderr/error/changelog text via shared diag_redact."""
    if _diag_redact is not None:
        return str(_diag_redact.sanitize_diagnostic(text, max_len=None, max_bytes=None, single_line=True))
    return _sanitize_standalone(text)


def _has_bad_text_chars(text: str) -> bool:
    return bool(_BAD_TEXT_CHAR_RE.search(text))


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
    return encoded[:max_bytes].decode("utf-8", "ignore")


def _validate_path_str(path: str, *, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    if len(path) > max_len or _has_bad_text_chars(path):
        return None
    if len(path.encode("utf-8")) > max_len:
        return None
    if require_abs and not os.path.isabs(path):
        return None
    if ".." in path.split("/"):
        return None
    return path


def _validate_home(home: str | None = None) -> str | None:
    raw = os.environ.get("HOME", "") if home is None else home
    return _validate_path_str(raw, max_len=MAX_HOME_LEN, require_abs=True)


def _stamp_path_for_home(home: str | None = None) -> str | None:
    valid = _validate_home(home)
    if valid is None:
        return None
    return os.path.join(valid, ".stayturgid", "state", "repo_version")


STAMP = _stamp_path_for_home() or ""


def _validate_https_url(url: str) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    if len(url) > MAX_URL_LEN or _has_bad_text_chars(url):
        return None
    if len(url.encode("utf-8")) > MAX_URL_LEN:
        return None
    if any(ch.isspace() for ch in url):
        return None
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https":
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    if parsed.fragment:
        return None
    if port not in (None, 443):
        return None
    host = parsed.hostname
    if not host:
        return None
    host_norm = host.rstrip(".").lower()
    if not host_norm or "." not in host_norm or "%" in host_norm:
        return None
    if host_norm == "localhost" or host_norm.endswith((".localhost", ".local", ".internal", ".arpa")):
        return None
    try:
        ip = ipaddress.ip_address(host_norm.strip("[]"))
    except ValueError:
        labels = host_norm.split(".")
        if all(_NUMERIC_OR_HEX_LABEL_RE.match(label) for label in labels):
            return None
        return url
    if not ip.is_global:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None and not ip.ipv4_mapped.is_global:
        return None
    return url


def _open_dir_fd(
    name: str,
    *,
    dir_fd: int | None = None,
    nofollow: bool = True,
    traverse_only: bool = False,
) -> int:
    """Open a directory descriptor without requiring read permission on ancestors.

    Prefers ``O_PATH`` (Linux/Android) or ``O_SEARCH`` when available so
    execute-only ancestors such as Android's ``/data`` (``0771 system:system``)
    can be traversed while keeping ``O_DIRECTORY``/``O_NOFOLLOW`` checks.
    Final directories try ``O_RDONLY`` first so ``fsync`` keeps working,
    falling back to traverse-only mode on ``EACCES``.
    """
    common = _O_DIRECTORY | (_O_NOFOLLOW if nofollow else 0) | _O_CLOEXEC
    if traverse_only and _O_DIR_TRAVERSE != os.O_RDONLY:
        fd = os.open(name, _O_DIR_TRAVERSE | common, dir_fd=dir_fd)
    else:
        try:
            fd = os.open(name, os.O_RDONLY | common, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno != errno.EACCES or _O_DIR_TRAVERSE == os.O_RDONLY:
                raise
            fd = os.open(name, _O_DIR_TRAVERSE | common, dir_fd=dir_fd)
    if not _O_DIRECTORY:
        try:
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.ENOTDIR, "not a directory", name)
        except BaseException:
            os.close(fd)
            raise
    return fd


def _open_dir_chain_nofollow(path: str, *, create: bool = False) -> int:
    """Walk *path* component-by-component with O_NOFOLLOW.

    Allows macOS root-owned OS symlinks (``/var``, ``/tmp``, ``/etc``) strictly
    at ``idx == 0`` on absolute paths when both symlink and target are root-owned.
    """
    is_abs = os.path.isabs(path)
    base = "/" if is_abs else "."
    parts = [p for p in path.split("/") if p and p != "."]
    cur_fd = _open_dir_fd(base, nofollow=False, traverse_only=bool(parts))
    try:
        last_idx = len(parts) - 1
        for idx, part in enumerate(parts):
            if part == "..":
                raise OSError(errno.EINVAL, "parent traversal refused", path)
            is_last = idx == last_idx
            if is_abs and idx == 0 and part in _MACOS_OS_SYMLINK_ROOTS:
                st = os.lstat(part, dir_fd=cur_fd)
                if stat.S_ISLNK(st.st_mode):
                    if st.st_uid != 0:
                        raise OSError(errno.ELOOP, "non-root top-level OS symlink refused", path)
                    next_fd = _open_dir_fd(part, dir_fd=cur_fd, nofollow=False, traverse_only=not is_last)
                    try:
                        nst = os.fstat(next_fd)
                        if not stat.S_ISDIR(nst.st_mode) or nst.st_uid != 0:
                            raise OSError(errno.ELOOP, "OS symlink target invalid", path)
                    except BaseException:
                        os.close(next_fd)
                        raise
                    os.close(cur_fd)
                    cur_fd = next_fd
                    continue
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            next_fd = _open_dir_fd(part, dir_fd=cur_fd, nofollow=True, traverse_only=not is_last)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_dir_nofollow(parent_fd: int, name: str, *, create: bool = False) -> int:
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
    return _open_dir_fd(name, dir_fd=parent_fd, nofollow=True, traverse_only=False)


def _read_fd_bounded(fd: int, max_bytes: int) -> str | None:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > max_bytes:
        return None
    buf = bytearray()
    while True:
        chunk = os.read(fd, min(8192, max_bytes + 1 - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None
    return bytes(buf).decode("utf-8", "replace")


def _write_atomic_checked(dir_fd: int, leaf: str, data: bytes, max_bytes: int) -> bool:
    if len(data) > max_bytes:
        return False
    try:
        existing = os.lstat(leaf, dir_fd=dir_fd)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        return False

    tmp_name = f".{leaf}.{secrets.token_hex(12)}.tmp"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
    write_ok = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                return False
            view = view[written:]
        os.fsync(fd)
        write_ok = True
    finally:
        os.close(fd)
        if not write_ok:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
    try:
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except OSError:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        return False
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    return True


def _write(path: str, text: str, *, max_bytes: int = MAX_STAMP_BYTES) -> None:
    """Write atomically with 0o600 mode, self-healing parent dirs with O_NOFOLLOW."""
    valid_path = _validate_path_str(path)
    if valid_path is None or not isinstance(text, str) or _SURROGATE_RE.search(text) or "\x00" in text:
        return
    data = text.encode("utf-8")
    if len(data) > max_bytes:
        return
    parent = os.path.dirname(valid_path) or "."
    leaf = os.path.basename(valid_path)
    if not leaf or leaf in (".", ".."):
        return
    try:
        dir_fd = _open_dir_chain_nofollow(parent, create=True)
        try:
            _write_atomic_checked(dir_fd, leaf, data, max_bytes)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _read_text(path: str, *, max_bytes: int = MAX_STAMP_BYTES) -> str | None:
    valid_path = _validate_path_str(path)
    if valid_path is None:
        return None
    parent = os.path.dirname(valid_path) or "."
    leaf = os.path.basename(valid_path)
    if not leaf or leaf in (".", ".."):
        return None
    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        dir_fd = _open_dir_chain_nofollow(parent, create=False)
    except OSError:
        return None
    try:
        fd = os.open(leaf, file_flags, dir_fd=dir_fd)
    except OSError:
        return None
    finally:
        os.close(dir_fd)
    try:
        return _read_fd_bounded(fd, max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_stamp_under_home(home: str) -> str | None:
    valid_home = _validate_home(home)
    if valid_home is None:
        return None
    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        home_fd = _open_dir_chain_nofollow(valid_home, create=False)
    except OSError:
        return None
    stg_fd = -1
    state_fd = -1
    file_fd = -1
    try:
        stg_fd = _open_dir_nofollow(home_fd, ".stayturgid", create=False)
        state_fd = _open_dir_nofollow(stg_fd, "state", create=False)
        file_fd = os.open("repo_version", file_flags, dir_fd=state_fd)
        return _read_fd_bounded(file_fd, MAX_STAMP_BYTES)
    except OSError:
        return None
    finally:
        for fd in (file_fd, state_fd, stg_fd, home_fd):
            if fd != -1:
                os.close(fd)


def _write_stamp_under_home(home: str, text: str) -> None:
    valid_home = _validate_home(home)
    if valid_home is None:
        return
    if not isinstance(text, str) or _SURROGATE_RE.search(text) or "\x00" in text:
        return
    data = text.encode("utf-8")
    if len(data) > MAX_STAMP_BYTES:
        return
    try:
        home_fd = _open_dir_chain_nofollow(valid_home, create=False)
    except OSError:
        return
    stg_fd = -1
    state_fd = -1
    try:
        stg_fd = _open_dir_nofollow(home_fd, ".stayturgid", create=True)
        state_fd = _open_dir_nofollow(stg_fd, "state", create=True)
        _write_atomic_checked(state_fd, "repo_version", data, MAX_STAMP_BYTES)
    except OSError:
        pass
    finally:
        for fd in (state_fd, stg_fd, home_fd):
            if fd != -1:
                os.close(fd)


def _strict_int(value: Any, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _StrictJsonError("expected integer, not bool or non-int")
    if value < minimum:
        raise _StrictJsonError("integer below minimum")
    if maximum is not None and value > maximum:
        raise _StrictJsonError("integer above maximum")
    return value


def _parse_int_bounded(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_INT_DIGITS:
        raise _StrictJsonError("integer exceeds digit cap")
    return int(raw)


def _reject_json_constant(name: str) -> Any:
    raise _StrictJsonError(f"disallowed JSON constant: {name}")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise _StrictJsonError("duplicate JSON key")
        obj[key] = val
    return obj


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise _StrictJsonError("JSON nesting depth exceeded")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise _StrictJsonError("unbalanced JSON closing delimiter")


def _strict_json_loads(text: str, *, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
    if not isinstance(text, str):
        raise _StrictJsonError("JSON payload must be text")
    if len(text) > max_bytes or _SURROGATE_RE.search(text) or "\x00" in text:
        raise _StrictJsonError("JSON payload rejected")
    if len(text.encode("utf-8")) > max_bytes:
        raise _StrictJsonError("JSON payload exceeds byte cap")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_dup_keys,
            parse_int=_parse_int_bounded,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise _StrictJsonError("JSON recursion limit exceeded") from exc
    if not isinstance(parsed, dict):
        raise _StrictJsonError("JSON root must be an object")
    return parsed


def _field(text: str, key: str) -> str:
    """Strictly parse version JSON and return a string field, failing closed."""
    if not isinstance(key, str) or not key:
        return ""
    try:
        data = _strict_json_loads(text)
    except (ValueError, json.JSONDecodeError, RecursionError):
        return ""
    val = data.get(key)
    if not isinstance(val, str):
        return ""
    return val


def _clean_version(raw: str) -> str:
    if not raw or len(raw) > MAX_VERSION_LEN or _has_bad_text_chars(raw):
        return ""
    if len(raw.encode("utf-8")) > MAX_VERSION_LEN:
        return ""
    cleaned = sanitize_diagnostic(raw).strip()
    if not cleaned or len(cleaned.encode("utf-8")) > MAX_VERSION_LEN:
        return ""
    return cleaned


def _clean_changelog(raw: str) -> str:
    default = "Run control/bin/deploy_termux.py from your Mac"
    if not raw:
        return default
    cleaned = sanitize_diagnostic(raw).strip()
    if not cleaned:
        return default
    return _truncate_utf8(cleaned, MAX_CHANGELOG_BYTES)


def _reap_process_group(proc: subprocess.Popen[bytes], *, grace_sec: float = 1.0) -> None:
    """Terminate and kill a spawned process group, polling killpg(pid, 0) while reaping."""
    pid = proc.pid
    try:
        own_pgrp = os.getpgrp()
    except OSError:
        own_pgrp = -1
    can_killpg = pid > 0 and pid != own_pgrp

    def _signal_group(sig: signal.Signals) -> None:
        if not can_killpg:
            try:
                proc.terminate() if sig == signal.SIGTERM else proc.kill()
            except OSError:
                pass
            return
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            try:
                proc.terminate() if sig == signal.SIGTERM else proc.kill()
            except OSError:
                pass

    def _poll_until_gone(timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            rc = proc.poll()
            if not can_killpg:
                if rc is not None:
                    return True
            else:
                try:
                    os.killpg(pid, 0)
                except ProcessLookupError:
                    if rc is None:
                        proc.poll()
                    return True
                except PermissionError:
                    if rc is not None:
                        return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.02, remaining))

    _signal_group(signal.SIGTERM)
    if _poll_until_gone(grace_sec):
        return
    _signal_group(signal.SIGKILL)
    _poll_until_gone(grace_sec)
    if proc.poll() is None:
        try:
            proc.wait(timeout=0.1)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _run_bounded(
    cmd: list[str],
    *,
    timeout: float = CURL_TIMEOUT_SEC,
    max_stdout: int = MAX_BODY_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=env,
    )
    out_pipe = proc.stdout
    err_pipe = proc.stderr
    if out_pipe is None or err_pipe is None:
        _reap_process_group(proc)
        raise OSError("failed to capture subprocess pipes")

    out_buf = bytearray()
    err_buf = bytearray()
    sel = selectors.DefaultSelector()
    finished = False
    try:
        os.set_blocking(out_pipe.fileno(), False)
        os.set_blocking(err_pipe.fileno(), False)
        sel.register(out_pipe, selectors.EVENT_READ, "out")
        sel.register(err_pipe, selectors.EVENT_READ, "err")
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            events = sel.select(timeout=remaining)
            if not events:
                raise subprocess.TimeoutExpired(cmd, timeout)
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, 8192)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                if key.data == "out":
                    if len(out_buf) + len(chunk) > max_stdout:
                        raise _OutputLimitExceeded("stdout exceeded cap")
                    out_buf.extend(chunk)
                else:
                    room = max_stderr - len(err_buf)
                    if room > 0:
                        err_buf.extend(chunk[:room])
        remaining = max(0.0, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
        finished = True
    finally:
        sel.close()
        if not finished:
            _reap_process_group(proc)
        for pipe in (out_pipe, err_pipe):
            try:
                pipe.close()
            except OSError:
                pass
    stdout_text = bytes(out_buf).decode("utf-8", "replace")
    stderr_text = sanitize_diagnostic(bytes(err_buf).decode("utf-8", "replace"))
    stderr_text = _truncate_utf8(stderr_text, MAX_DIAG_BYTES)
    return rc, stdout_text, stderr_text


def _build_env() -> dict[str, str]:
    env = os.environ.copy()
    raw_path = env.get("PATH", "")
    if _SURROGATE_RE.search(raw_path) or "\x00" in raw_path:
        raw_path = _SURROGATE_RE.sub("", raw_path.replace("\x00", ""))
    parts = [p for p in raw_path.split(":") if p]
    if not parts or parts[0] != TERMUX_BIN:
        parts.insert(0, TERMUX_BIN)
    env["PATH"] = ":".join(parts)
    env["LC_ALL"] = "C"
    return env


def _fetch_version_json(url: str, *, env: dict[str, str]) -> tuple[int, str, str]:
    valid_url = _validate_https_url(url)
    if valid_url is None:
        return 1, "", "invalid update URL"
    cmd = [
        "curl",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        str(CURL_MAX_REDIRS),
        "--connect-timeout",
        str(CURL_CONNECT_TIMEOUT_SEC),
        "--max-time",
        str(CURL_MAX_TIME_SEC),
        "--max-filesize",
        str(MAX_BODY_BYTES),
        "--",
        valid_url,
    ]
    return _run_bounded(cmd, timeout=CURL_TIMEOUT_SEC, max_stdout=MAX_BODY_BYTES, max_stderr=MAX_STDERR_BYTES, env=env)


def _send_notification(remote: str, changelog: str, *, notify_fn: Callable[[list[str]], Any] | None = None) -> None:
    cmd = [
        "termux-notification",
        "--id",
        "stayturgid-update",
        "--title",
        f"stayturgid {remote} on GitHub",
        "--content",
        changelog,
        "--priority",
        "high",
        "--button",
        "OK",
    ]
    # Never SIGKILL termux-notification — orphan on hang (ResultReturner).
    try:
        if notify_fn is not None:
            notify_fn(cmd)
            return
        import stayturgid_shell as sh

        sh.ensure_lib_path()
        import termux_api as tapi

        tapi.notify(cmd)
    except Exception:
        try:
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError:
            pass


def main() -> int:
    try:
        env = _build_env()
        os.environ["PATH"] = env["PATH"]
        os.environ["LC_ALL"] = env["LC_ALL"]

        home = _validate_home()
        if home is None:
            return 0

        try:
            rc, body, _sanitized_err = _fetch_version_json(URL, env=env)
        except (OSError, subprocess.TimeoutExpired, _OutputLimitExceeded):
            return 0
        if rc != 0:
            return 0  # network failure — quiet

        remote = _clean_version(_field(body, "version"))
        if not remote:
            return 0

        seen = _read_stamp_under_home(home)
        if seen is not None:
            seen = seen.strip()
        if remote == seen:
            return 0

        changelog = _clean_changelog(_field(body, "changelog"))
        _send_notification(remote, changelog)
        _write_stamp_under_home(home, remote + "\n")
        return 0
    except KeyboardInterrupt:
        return EXIT_KEYBOARD_INTERRUPT


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(EXIT_KEYBOARD_INTERRUPT)
