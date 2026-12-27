#!/data/data/com.termux/files/usr/bin/python
"""Screen-awake guard (Python) — deployed as ~/stayturgid_screen_awake_guard.py.

While the screen is held awake (stay-on setting, an app wakelock like Wakey,
or a very long screen_off_timeout), keep a notification up offering one tap to
restore normal screen lock. Called with `check` each boot-loop cycle (900 s as deployed);
`restore [ms]` applies a timeout. Migrated from screen-awake-guard.sh;
unit-tested via tests/test-unit.sh (guard_suite).

A SCREEN_BRIGHT/DIM wakelock tagged 'WindowManager[/displayId:N]' is the
system holding the screen for a visible FLAG_KEEP_SCREEN_ON window (video,
camera, navigation, a kiosk/dashboard view): while it can be attributed to
the foreground app it is intended behavior, so it is not nagged about and
`restore` just sleeps the screen instead of blaming an un-actionable
system tag.
"""

from __future__ import annotations

import errno
import json
import math
import os
import pwd
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import unquote

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_MACOS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})
_MAX_ENV_BYTES = 64 * 1024
_MAX_BASELINE_BYTES = 128
_MAX_CAPTURE_BYTES = 2 * 1024 * 1024
_MAX_DIALOG_BYTES = 16 * 1024
_MAX_TIMEOUT_SEC = 60.0
_MAX_POWER_LINES = 50000
_MAX_WINDOW_LINES = 50000
_MAX_PATH_LEN = 4096
_MAX_PKG_LEN = 255
_MAX_REASON_LEN = 240
_MAX_TAG_LEN = 120
_MAX_DIGITS = 20
_MIN_TIMEOUT_MS = 1000
_MAX_TIMEOUT_MS = 2_147_483_647  # Android Settings.System.SCREEN_OFF_TIMEOUT int max
_MAX_STAY_ON_MASK = 2_147_483_647
_MAX_SANITIZE_PASSES = 6
_MAX_PEM_LABEL_LEN = 256
_MAX_SCHEME_LEN = 32
_MAX_HOST_LEN = 255
_MAX_UNQUOTE_ROUNDS = 4
_MAX_NESTED_DEPTH = 4
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 1024
_MAX_JSON_INT_DIGITS = 4300
_READ_CHUNK_BYTES = 65536
_TMP_CREATE_ATTEMPTS = 16
_KILL_WAIT_SEC = 0.2
_REAP_WAIT_SEC = 1.0

_ASCII_DIGITS_RE = re.compile(r"\A[0-9]{1,20}\Z")
_SAFE_ACTION_PATH_RE = re.compile(r"\A/[A-Za-z0-9_./-]+\Z")
_PEM_LABEL_RE = re.compile(r"\A[A-Za-z0-9 _-]{1,%d}\Z" % _MAX_PEM_LABEL_LEN)
_SCHEME_CHAR_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]{0,%d}\Z" % (_MAX_SCHEME_LEN - 1))
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_HOST_LABEL_RE = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_AUTH_HEADER_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])((?:proxy-)?authorization)(["']?[ \t]*[:=][ \t]*)(["']?)""",
    re.IGNORECASE,
)
_BEARER_WORD = "be" + "arer"
_BEARER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(%s)([ \t]+)([A-Za-z0-9._~+/=-]{8,})" % _BEARER_WORD,
    re.IGNORECASE,
)
_PEM_BEGIN = "-----" + "BE" + "GIN "
_PEM_END = "-----" + "EN" + "D "
_PEM_DASH = "-----"
_REDACTED = "[REDACTED]"
_REDACTED_PEM = "[REDACTED_PEM]"
_DEFAULT_REASON = "screen is held awake"

_ANSI_PRESENT_RE = re.compile(r"[\x1b\x80-\x9f]")
_C1_PRESENT_RE = re.compile(r"[\x80-\x9f]")
_CTRL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")
_QF_START_RE = re.compile(r"[?#;]")
_QUERY_STOP_RE = re.compile(r"""[ \t\r\n"'>)\]#?]""")
_URL_END_RE = re.compile(r"""[ \t\r\n"'>)?#,;]""")
_PCT_TRIGGER_RE = re.compile(r"%(?:25){0,3}(?:23|3[fFbBdDaA])")
_NON_WS_TOKEN_RE = re.compile(r"""[^ \t\r\n"'>)(<]+""")
_LINE_WS_RE = re.compile(r"[\r\n\t]+")
_SENSITIVE_HINT_RE = re.compile(
    r"token|secret|pass|pwd|auth|key|sig|session|sid|jwt|code|cookie|cred|saml|%",
    re.IGNORECASE,
)
_STRING_ESCAPES_7BIT = frozenset({"]", "P", "X", "^", "_"})
_STRING_ESCAPES_C1 = frozenset({0x90, 0x98, 0x9D, 0x9E, 0x9F})

_SENSITIVE_PARAM_EXACT = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth",
        "auth_token",
        "authorization",
        "client_secret",
        "code",
        "cookie",
        "credential",
        "csrf_token",
        "id_token",
        "jsessionid",
        "jwt",
        "key",
        "oauth_token",
        "oauth_verifier",
        "pass",
        "passwd",
        "password",
        "phpsessid",
        "private_key",
        "pwd",
        "refresh_token",
        "samlrequest",
        "samlresponse",
        "secret",
        "session",
        "session_id",
        "session_token",
        "sessionid",
        "set-cookie",
        "sid",
        "sig",
        "signature",
        "token",
        "x-amz-credential",
        "x-amz-security-token",
        "x-amz-signature",
        "x-goog-credential",
        "x-goog-signature",
        "x_api_key",
    }
)
_SENSITIVE_PARAM_SUFFIXES = (
    "_token",
    "-token",
    "_secret",
    "-secret",
    "_password",
    "-password",
    "_passwd",
    "-passwd",
    "_signature",
    "-signature",
    "_api_key",
    "-api-key",
    "_access_key",
    "-access-key",
    "_private_key",
    "-private-key",
    "_security_token",
    "-security-token",
    "_credential",
    "-credential",
    "_sessionid",
    "-sessionid",
)

_QUICK_TIMEOUTS = (
    ("1 minute", 60000),
    ("3 minutes", 180000),
    ("5 minutes", 300000),
    ("10 minutes", 600000),
)
_FULL_TIMEOUTS = (
    ("15 seconds", 15000),
    ("30 seconds", 30000),
    ("1 minute", 60000),
    ("2 minutes", 120000),
    ("5 minutes", 300000),
    ("10 minutes", 600000),
    ("30 minutes", 1800000),
)
_OTHER_CHOICES = frozenset({"Other", "Other…"})


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in text)


def _validate_abs_dir(path: object) -> str:
    if type(path) is not str or not path or len(path) > _MAX_PATH_LEN:
        return ""
    if _has_control_chars(path) or not os.path.isabs(path):
        return ""
    parts = path.split("/")
    if ".." in parts:
        return ""
    normalized = "/" + "/".join(p for p in parts if p and p != ".")
    return normalized


def _resolve_home(environ: Mapping[str, str] | None = None) -> str:
    """Resolve HOME safely: fallback strictly when absent; fail closed if present-invalid."""
    env = os.environ if environ is None else environ
    if "HOME" in env:
        return _validate_abs_dir(env["HOME"])
    try:
        fallback = pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError):
        return ""
    return _validate_abs_dir(fallback)


def _split_safe_abs_file(path: object) -> tuple[list[str], str] | None:
    if type(path) is not str or not path or len(path) > _MAX_PATH_LEN:
        return None
    if _has_control_chars(path) or not os.path.isabs(path) or path.endswith("/"):
        return None
    raw_parts = path.split("/")
    if ".." in raw_parts:
        return None
    parts = [p for p in raw_parts if p and p != "."]
    if not parts:
        return None
    return parts[:-1], parts[-1]


def _dir_mode_safe(st: os.stat_result, *, strict_group: bool) -> bool:
    if not stat.S_ISDIR(st.st_mode):
        return False
    mode = st.st_mode
    sticky = bool(mode & stat.S_ISVTX)
    if (mode & 0o002) != 0 and not sticky:
        return False
    if strict_group and (mode & 0o022) != 0 and not sticky:
        return False
    if (mode & 0o020) != 0 and not sticky and st.st_uid in (0, os.geteuid()):
        return False
    return True


def _open_macos_root_symlink(cur_fd: int, part: str) -> int | None:
    try:
        link_st = os.lstat(part, dir_fd=cur_fd)
        if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
            return None
        target = os.readlink(part, dir_fd=cur_fd)
    except OSError:
        return None
    if target not in (f"private/{part}", f"/private/{part}"):
        return None
    priv_fd = -1
    target_fd = -1
    try:
        priv_fd = os.open("private", os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
        priv_st = os.fstat(priv_fd)
        if priv_st.st_uid != 0 or not _dir_mode_safe(priv_st, strict_group=True):
            return None
        target_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=priv_fd)
        target_st = os.fstat(target_fd)
        if target_st.st_uid != 0 or not _dir_mode_safe(target_st, strict_group=True):
            return None
        result_fd = target_fd
        target_fd = -1
        return result_fd
    except OSError:
        return None
    finally:
        if target_fd >= 0:
            os.close(target_fd)
        if priv_fd >= 0:
            os.close(priv_fd)


def _open_dir_chain(dir_parts: list[str], *, create: bool) -> int | None:
    cur_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
        if not _dir_mode_safe(os.fstat(cur_fd), strict_group=False):
            os.close(cur_fd)
            return None
        for idx, part in enumerate(dir_parts):
            created = False
            next_fd = -1
            try:
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    os.close(cur_fd)
                    return None
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                os.fsync(cur_fd)
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP and sys.platform == "darwin" and idx == 0 and part in _MACOS_ROOT_SYMLINKS:
                    resolved_fd = _open_macos_root_symlink(cur_fd, part)
                    if resolved_fd is None:
                        os.close(cur_fd)
                        return None
                    next_fd = resolved_fd
                else:
                    os.close(cur_fd)
                    return None
            next_st = os.fstat(next_fd)
            if created and next_st.st_uid == os.geteuid():
                os.fchmod(next_fd, 0o700)
                next_st = os.fstat(next_fd)
            if not _dir_mode_safe(next_st, strict_group=False):
                os.close(next_fd)
                os.close(cur_fd)
                return None
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except OSError:
        if cur_fd >= 0:
            os.close(cur_fd)
        return None


def _read_regular_file(path: str, max_bytes: int) -> bytes | None:
    if type(max_bytes) is not int or max_bytes < 0:
        return None
    split = _split_safe_abs_file(path)
    if split is None:
        return None
    dir_parts, filename = split
    dir_fd = _open_dir_chain(dir_parts, create=False)
    if dir_fd is None:
        return None
    fd = -1
    try:
        fd = os.open(filename, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_uid not in (0, os.geteuid()):
            return None
        if (st.st_mode & 0o022) != 0:
            return None
        if st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            want = min(_READ_CHUNK_BYTES, max_bytes + 1 - total)
            try:
                chunk = os.read(fd, want)
            except InterruptedError:
                continue
            except BlockingIOError:
                return None
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except InterruptedError:
            continue
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n


def _write_file_atomic(path: str, content: str) -> bool:
    if type(content) is not str:
        return False
    split = _split_safe_abs_file(path)
    if split is None:
        return False
    dir_parts, filename = split
    dir_fd = _open_dir_chain(dir_parts, create=True)
    if dir_fd is None:
        return False
    fd = -1
    tmp_name: str | None = None
    replaced = False
    try:
        try:
            existing = os.lstat(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            return False

        for _ in range(_TMP_CREATE_ATTEMPTS):
            candidate = f".{filename}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
            try:
                # dir_fd-pinned O_CREAT|O_EXCL|O_NOFOLLOW avoids pathname TOCTOU vs mkstemp.
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            return False

        _write_all(fd, content.encode("utf-8"))
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
        return True
    except OSError:
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _parse_env_bool_flag(raw: str) -> str | None:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        val = val[1:-1]
    if val in ("0", "1"):
        return val
    return None


def _load_env_file(path: str, environ: dict[str, str] | None = None) -> None:
    if not path:
        return
    data = _read_regular_file(path, _MAX_ENV_BYTES)
    if data is None:
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    target = os.environ if environ is None else environ
    prefix = "export STAYTURGID_NO_LOCAL_ADB="
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            parsed = _parse_env_bool_flag(stripped[len(prefix) :])
            if parsed is not None:
                target.setdefault("STAYTURGID_NO_LOCAL_ADB", parsed)


HOME = _resolve_home()
STG = os.path.join(HOME, ".stayturgid") if HOME else ""  # Termux-private root (self-healing)
_ENV_FILE = os.path.join(STG, "env") if STG else ""
_load_env_file(_ENV_FILE)

import stayturgid_shell as sh

sh.ensure_lib_path()
try:
    import termux_api as tapi
except ImportError:
    tapi = None

NID = "stayturgid-screenlock"
PKG_RE = re.compile(r"\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+\Z")
BASELINE_FILE = os.path.join(STG, "state", "screen_timeout_baseline") if STG else ""
MAX_OK_MS = 600000  # timeouts above 10 min count as "held awake"
SELF = os.path.join(STG, "bin", "stayturgid_screen_awake_guard.py") if STG else ""  # notif button target
CMD_TIMEOUT_SEC = 8


def _strip_ansi_ecma48(text: str) -> str:
    """Single-pass O(N) ECMA-48 stripper (7-bit & C1 string/CSI, 0x20..0x2E nF, lone C1)."""
    has_c1 = _C1_PRESENT_RE.search(text) is not None
    if has_c1:
        first_m = _ANSI_PRESENT_RE.search(text)
        if first_m is None:
            return text
        i = first_m.start()
    else:
        i = text.find("\x1b")
        if i < 0:
            return text
    out: list[str] = []
    n = len(text)
    if i > 0:
        out.append(text[:i])
    while i < n:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B:
            if i + 1 >= n:
                break
            nxt = text[i + 1]
            ncode = ord(nxt)
            if nxt in _STRING_ESCAPES_7BIT:
                allow_bel = nxt == "]"
                j = i + 2
                while j < n:
                    jc = ord(text[j])
                    if allow_bel and jc == 0x07:
                        j += 1
                        break
                    if jc == 0x9C:
                        j += 1
                        break
                    if jc == 0x1B and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
            elif nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif 0x20 <= ncode <= 0x2E:
                j = i + 2
                while j < n and 0x20 <= ord(text[j]) <= 0x2E:
                    j += 1
                if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                    j += 1
                i = j
            elif 0x30 <= ncode <= 0x7E:
                i += 2
            else:
                # Leave 0x2F ('/') and non-escape bytes untouched (only drop ESC).
                i += 1
        elif code in _STRING_ESCAPES_C1:
            allow_bel = code == 0x9D
            j = i + 1
            while j < n:
                jc = ord(text[j])
                if allow_bel and jc == 0x07:
                    j += 1
                    break
                if jc == 0x9C:
                    j += 1
                    break
                if jc == 0x1B and j + 1 < n and text[j + 1] == "\\":
                    j += 2
                    break
                j += 1
            i = j
        elif code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
        else:
            # Remaining C1 control (0x80..0x9F).
            i += 1
        if i >= n:
            break
        if has_c1:
            nxt_esc = _ANSI_PRESENT_RE.search(text, i)
            if nxt_esc is None:
                out.append(text[i:])
                break
            nxt_pos = nxt_esc.start()
        else:
            nxt_pos = text.find("\x1b", i)
            if nxt_pos < 0:
                out.append(text[i:])
                break
        if nxt_pos > i:
            out.append(text[i:nxt_pos])
        i = nxt_pos
    return "".join(out)


def _strip_non_line_controls(text: str) -> str:
    return _CTRL_STRIP_RE.sub("", text)


def _index_pem_ends(text: str) -> dict[str, list[int]]:
    ends: dict[str, list[int]] = {}
    pos = 0
    elen = len(_PEM_END)
    dlen = len(_PEM_DASH)
    while True:
        idx = text.find(_PEM_END, pos)
        if idx < 0:
            break
        label_start = idx + elen
        dash_idx = text.find(_PEM_DASH, label_start, label_start + _MAX_PEM_LABEL_LEN + dlen)
        if dash_idx < 0:
            pos = label_start
            continue
        label = text[label_start:dash_idx]
        if _PEM_LABEL_RE.fullmatch(label):
            ends.setdefault(label, []).append(dash_idx + dlen)
            pos = dash_idx + dlen
        else:
            pos = label_start
    return ends


def _redact_pem(text: str) -> str:
    if _PEM_BEGIN not in text:
        return text
    ends = _index_pem_ends(text)
    cursors: dict[str, int] = {}
    out: list[str] = []
    pos = 0
    blen = len(_PEM_BEGIN)
    dlen = len(_PEM_DASH)
    n = len(text)
    while pos < n:
        idx = text.find(_PEM_BEGIN, pos)
        if idx < 0:
            out.append(text[pos:])
            break
        label_start = idx + blen
        dash_idx = text.find(_PEM_DASH, label_start, label_start + _MAX_PEM_LABEL_LEN + dlen)
        if dash_idx < 0:
            out.append(text[pos:label_start])
            pos = label_start
            continue
        label = text[label_start:dash_idx]
        if not _PEM_LABEL_RE.fullmatch(label):
            out.append(text[pos:label_start])
            pos = label_start
            continue
        after_header = dash_idx + dlen
        out.append(text[pos:idx])
        out.append(_REDACTED_PEM)
        candidates = ends.get(label)
        end_pos = -1
        if candidates is not None:
            cur = cursors.get(label, 0)
            while cur < len(candidates) and candidates[cur] <= after_header:
                cur += 1
            cursors[label] = cur
            if cur < len(candidates):
                end_pos = candidates[cur]
        if end_pos < 0:
            break
        pos = end_pos
    return "".join(out)


def _redact_auth_headers(text: str) -> str:
    low = text.lower()
    if "authorization" not in low and _BEARER_WORD not in low:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _AUTH_HEADER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m.start()])
        name = m.group(1)
        sep = m.group(2)
        quote = m.group(3)
        sep_quoted = sep.startswith(('"', "'"))
        if sep_quoted and quote:
            val_start = m.end()
            j = val_start
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == quote or ch in ("\r", "\n"):
                    break
                j += 1
            out.append(name + sep + quote + _REDACTED)
            if j < n and text[j] == quote:
                out.append(quote)
                pos = j + 1
            else:
                pos = j
        else:
            val_start = m.end(2)
            j = val_start
            while j < n and text[j] not in ("\r", "\n"):
                j += 1
            out.append(name + sep + _REDACTED)
            pos = j
    joined = "".join(out)
    return _BEARER_TOKEN_RE.sub(
        lambda bm: bm.group(0) if bm.group(3) == _REDACTED else bm.group(1) + bm.group(2) + _REDACTED,
        joined,
    )


def _unquote_bounded(text: str, max_rounds: int = _MAX_UNQUOTE_ROUNDS) -> str:
    cur = text
    for _ in range(max_rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_sensitive_param(key: str) -> bool:
    norm = _unquote_bounded(key).strip().lower() if "%" in key else key.strip().lower()
    if norm in _SENSITIVE_PARAM_EXACT:
        return True
    return norm.endswith(_SENSITIVE_PARAM_SUFFIXES)


def _is_valid_port(port: str) -> bool:
    if not port or len(port) > 5 or not port.isascii() or not port.isdigit():
        return False
    val = int(port, 10)
    return 1 <= val <= 65535


def _has_invalid_port(before_slash: str) -> bool:
    if not before_slash:
        return False
    if before_slash.startswith("["):
        close_b = before_slash.find("]")
        if close_b < 0:
            return True
        rest = before_slash[close_b + 1 :]
        if not rest:
            return False
        return not (rest.startswith(":") and _is_valid_port(rest[1:]))
    if ":" not in before_slash:
        return False
    if before_slash.count(":") > 1:
        return True
    _host, port = before_slash.split(":", 1)
    return not _is_valid_port(port)


def _is_host_after_at(host_part: str) -> bool:
    if not host_part or len(host_part) > _MAX_HOST_LEN:
        return False
    if host_part.startswith("["):
        close_b = host_part.find("]")
        if close_b <= 1:
            return False
        rest = host_part[close_b + 1 :]
        return not rest or (rest.startswith(":") and _is_valid_port(rest[1:]))
    host = host_part
    if ":" in host_part:
        if host_part.count(":") > 1:
            return False
        host, port = host_part.split(":", 1)
        if not _is_valid_port(port):
            return False
        if not host:
            return False
    low = host.lower()
    if low == "localhost":
        return True
    if "." not in host:
        return False
    labels = host.split(".")
    return len(labels) >= 2 and all(_HOST_LABEL_RE.fullmatch(label) is not None for label in labels)


def _find_slash_userinfo_at(cand: str, first_slash: int, *, host_start: int = 0) -> int:
    has_invalid = _has_invalid_port(cand[host_start:first_slash])
    seg_start = first_slash
    cand_len = len(cand)
    matched_at = -1
    first_at = -1
    while seg_start <= cand_len:
        seg_end = cand.find("/", seg_start)
        if seg_end < 0:
            seg_end = cand_len
        seg = cand[seg_start:seg_end]
        if "@" in seg:
            if first_at < 0:
                first_at = seg_start + seg.find("@")
            last_ai = seg.rfind("@")
            if _is_host_after_at(seg[last_ai + 1 :]):
                matched_at = seg_start + last_ai
        if seg_end == cand_len:
            break
        seg_start = seg_end + 1
    if matched_at >= 0:
        return matched_at
    if has_invalid and first_at >= 0:
        return first_at
    return -1


def _redact_kv(k: str, v: str, depth: int) -> str | None:
    if k and _is_sensitive_param(k):
        return None if v == _REDACTED else k + "=" + _REDACTED
    if depth < _MAX_NESTED_DEPTH and "%" in v and _PCT_TRIGGER_RE.search(v) is not None:
        red_v = _redact_percent_encoded_token(v, depth)
        if red_v != v:
            return k + "=" + red_v
    return None


def _redact_param_segment(segment: str, *, _depth: int = 0) -> str:
    if "=" not in segment:
        return segment
    has_semi = ";" in segment
    changed = False
    parts = segment.split("&")
    rebuilt: list[str] = []
    for part in parts:
        if "=" not in part:
            rebuilt.append(part)
            continue
        if has_semi and ";" in part:
            subparts = part.split(";")
            new_sub: list[str] = []
            for sub in subparts:
                if "=" in sub:
                    k, v = sub.split("=", 1)
                    replacement = _redact_kv(k, v, _depth)
                    if replacement is not None:
                        new_sub.append(replacement)
                        changed = True
                    else:
                        new_sub.append(sub)
                else:
                    new_sub.append(sub)
            rebuilt.append(";".join(new_sub))
        else:
            k, v = part.split("=", 1)
            replacement = _redact_kv(k, v, _depth)
            if replacement is not None:
                rebuilt.append(replacement)
                changed = True
            else:
                rebuilt.append(part)
    return "&".join(rebuilt) if changed else segment


def _redact_url_userinfo(text: str) -> str:
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("://", pos)
        if idx < 0:
            out.append(text[pos:])
            break
        scheme_start = idx
        limit = max(pos, idx - _MAX_SCHEME_LEN)
        while scheme_start > limit and text[scheme_start - 1] in _SCHEME_CHARS:
            scheme_start -= 1
        scheme = text[scheme_start:idx]
        if not _SCHEME_CHAR_RE.fullmatch(scheme):
            out.append(text[pos : idx + 3])
            pos = idx + 3
            continue
        auth_start = idx + 3
        next_slash = text.find("/", auth_start)
        nested_sep = text.find("://", next_slash + 1) if next_slash >= 0 else -1
        bound = nested_sep if nested_sep >= 0 else n
        end_m = _URL_END_RE.search(text, auth_start, bound)
        if end_m is not None:
            tok_end = end_m.start()
        elif nested_sep >= 0:
            tok_end = nested_sep
            while tok_end > next_slash + 1 and text[tok_end - 1] in _SCHEME_CHARS:
                tok_end -= 1
        else:
            tok_end = n
        cand = text[auth_start:tok_end]
        first_slash = cand.find("/")
        out.append(text[pos:auth_start])
        if "@" not in cand:
            out.append(cand)
            pos = tok_end
            continue
        before_slash = cand if first_slash < 0 else cand[:first_slash]
        direct_at = before_slash.rfind("@")
        slash_at = (
            _find_slash_userinfo_at(cand, first_slash, host_start=direct_at + 1 if direct_at >= 0 else 0)
            if first_slash >= 0 and cand.find("@", first_slash) >= 0
            else -1
        )
        best_at = slash_at if slash_at >= 0 else direct_at
        if best_at >= 0:
            out.append(_REDACTED)
            out.append(cand[best_at:])
        else:
            out.append(cand)
        pos = tok_end
    return "".join(out)


def _redact_query_and_fragment(text: str, *, _depth: int = 0) -> str:
    if ("?" not in text and "#" not in text and ";" not in text) or "=" not in text:
        return text
    if _SENSITIVE_HINT_RE.search(text) is None:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    rlen = len(_REDACTED)
    changed = False
    while pos < n:
        m = _QF_START_RE.search(text, pos)
        if m is None:
            if not changed:
                return text
            out.append(text[pos:])
            break
        idx = m.start()
        if idx + 1 >= n or text[idx + 1] in (" ", "\t", "\r", "\n", "?", "#"):
            pos = idx + 1
            if changed:
                out.append(text[m.start() : pos])
            continue
        seg_start = idx + 1
        scan = seg_start
        while True:
            stop = _QUERY_STOP_RE.search(text, scan)
            if stop is None:
                seg_end = n
                break
            sidx = stop.start()
            if text[sidx] == "]" and sidx + 1 - rlen >= seg_start and text[sidx + 1 - rlen : sidx + 1] == _REDACTED:
                scan = sidx + 1
                continue
            seg_end = sidx
            break
        orig_seg = text[seg_start:seg_end]
        red_seg = _redact_param_segment(orig_seg, _depth=_depth)
        if red_seg != orig_seg:
            if not changed:
                changed = True
                out.append(text[:seg_start])
            else:
                out.append(text[pos:seg_start])
            out.append(red_seg)
        elif changed:
            out.append(text[pos:seg_end])
        pos = seg_end
    return "".join(out) if changed else text


def _redact_nested_value(text: str, depth: int) -> str:
    cur = _redact_auth_headers(text)
    cur = _redact_url_userinfo(cur)
    cur = _redact_query_and_fragment(cur, _depth=depth)
    return cur


def _redact_percent_encoded_token(tok: str, depth: int) -> str:
    if depth >= _MAX_NESTED_DEPTH or "%" not in tok:
        return tok
    cur = tok
    for _ in range(_MAX_UNQUOTE_ROUNDS):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
        low = cur.lower()
        if "authorization" in low or _BEARER_WORD in low or "://" in cur or "?" in cur or "#" in cur or ";" in cur:
            red = _redact_nested_value(cur, depth + 1)
            if red != cur:
                return red
    return tok


def _redact_percent_encoded(text: str, *, _depth: int = 0) -> str:
    if _depth >= _MAX_NESTED_DEPTH or "%" not in text:
        return text
    if _PCT_TRIGGER_RE.search(text) is None:
        return text
    out: list[str] = []
    pos = 0
    changed = False
    for m in _NON_WS_TOKEN_RE.finditer(text):
        tok = m.group(0)
        if "%" not in tok or _PCT_TRIGGER_RE.search(tok) is None:
            continue
        red = _redact_percent_encoded_token(tok, _depth)
        if red != tok:
            if not changed:
                changed = True
            out.append(text[pos : m.start()])
            out.append(red)
            pos = m.end()
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def sanitize_text(text: object, *, max_len: int | None = None) -> str:
    """Converged O(N) sanitizer stripping ANSI/controls and redacting credentials."""
    if type(text) is not str:
        return ""
    cur = text
    for _ in range(_MAX_SANITIZE_PASSES):
        nxt = _strip_ansi_ecma48(cur)
        nxt = _strip_non_line_controls(nxt)
        nxt = _redact_pem(nxt)
        nxt = _redact_auth_headers(nxt)
        nxt = _redact_url_userinfo(nxt)
        nxt = _redact_query_and_fragment(nxt)
        nxt = _redact_percent_encoded(nxt)
        if nxt == cur:
            break
        cur = nxt
    cur = _LINE_WS_RE.sub(" ", cur).strip()
    if max_len is not None and len(cur) > max_len:
        cur = cur[:max_len].rstrip()
    return cur


def _safe_preview(value: object) -> str:
    if type(value) is int:
        if value.bit_length() > 128:
            return f"<int:{value.bit_length()}b>"
        return str(value)
    if type(value) is str:
        return sanitize_text(value, max_len=80)
    return sanitize_text(type(value).__name__, max_len=40)


def _validate_args(args: object) -> list[str] | None:
    if not isinstance(args, Sequence) or issubclass(type(args), (str, bytes, bytearray, memoryview)):
        return None
    items = list(args)
    if not items:
        return None
    out: list[str] = []
    for idx, item in enumerate(items):
        if type(item) is not str or "\x00" in item:
            return None
        if idx == 0 and (not item or _has_control_chars(item)):
            return None
        out.append(item)
    return out


def _validate_timeout(timeout: object) -> float | None:
    if type(timeout) is bool:
        return None
    if type(timeout) is not int and type(timeout) is not float:
        return None
    try:
        val = float(timeout)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_SEC:
        return None
    return val


def _parse_ascii_uint(value: object, *, max_digits: int = _MAX_DIGITS, max_value: int | None = None) -> int | None:
    if type(value) is bool:
        return None
    if type(value) is int:
        if value < 0 or value.bit_length() > 4 * max_digits:
            return None
        if value >= 10**max_digits:
            return None
        if max_value is not None and value > max_value:
            return None
        return value
    if type(value) is str:
        if "\x00" in value:
            return None
        cleaned = value.strip(" \t\r\n")
        if not cleaned or len(cleaned) > max_digits:
            return None
        if not _ASCII_DIGITS_RE.fullmatch(cleaned):
            return None
        parsed = int(cleaned, 10)
        if max_value is not None and parsed > max_value:
            return None
        return parsed
    return None


def _parse_ms(value: object) -> int | None:
    parsed = _parse_ascii_uint(value, max_digits=_MAX_DIGITS, max_value=_MAX_TIMEOUT_MS)
    if parsed is None or parsed < _MIN_TIMEOUT_MS:
        return None
    return parsed


def _validate_action_path(path: object) -> str:
    if type(path) is not str or not path or len(path) > _MAX_PATH_LEN:
        return ""
    if not _SAFE_ACTION_PATH_RE.fullmatch(path) or path.endswith("/"):
        return ""
    if ".." in path.split("/"):
        return ""
    return path


def _is_termux_api_name(args: Sequence[str]) -> bool:
    return bool(args) and os.path.basename(args[0]).startswith("termux-")


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    pgid: int | None = None
    try:
        candidate = os.getpgid(proc.pid)
        if candidate > 1 and candidate != os.getpgrp():
            pgid = candidate
    except OSError:
        pgid = None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=_KILL_WAIT_SEC)
        except (subprocess.TimeoutExpired, OSError):
            pass
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=_REAP_WAIT_SEC)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_bounded(args: list[str], timeout: float) -> subprocess.CompletedProcess[str] | None:
    orphan_on_timeout = _is_termux_api_name(args)
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError:
        return None
    if proc.stdout is None or proc.stderr is None:
        if not orphan_on_timeout:
            _kill_process_group(proc)
        return None

    sel = selectors.DefaultSelector()
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    deadline = time.monotonic() + timeout
    kill_needed = False
    try:
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ, data=stdout_buf)
        sel.register(proc.stderr, selectors.EVENT_READ, data=stderr_buf)

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                kill_needed = not orphan_on_timeout
                return None
            events = sel.select(timeout=remaining)
            if not events:
                kill_needed = not orphan_on_timeout
                return None
            for key, _mask in events:
                stream = key.fileobj
                buf = key.data
                fd = key.fd
                while True:
                    try:
                        chunk = os.read(fd, _READ_CHUNK_BYTES)
                    except BlockingIOError:
                        break
                    except InterruptedError:
                        continue
                    except OSError:
                        sel.unregister(stream)
                        break
                    if not chunk:
                        sel.unregister(stream)
                        break
                    if len(buf) + len(chunk) > _MAX_CAPTURE_BYTES:
                        kill_needed = not orphan_on_timeout
                        return None
                    buf.extend(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            kill_needed = not orphan_on_timeout
            return None
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            kill_needed = not orphan_on_timeout
            return None
        return subprocess.CompletedProcess(
            args,
            rc,
            stdout_buf.decode("utf-8", errors="replace"),
            stderr_buf.decode("utf-8", errors="replace"),
        )
    except BaseException:
        kill_needed = not orphan_on_timeout
        raise
    finally:
        try:
            sel.close()
        except OSError:
            pass
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        if kill_needed:
            _kill_process_group(proc)


def _no_local_adb() -> bool:
    return os.environ.get("STAYTURGID_NO_LOCAL_ADB") == "1"


def run(args: Sequence[str], timeout: int | float = CMD_TIMEOUT_SEC) -> subprocess.CompletedProcess[Any] | None:
    """Never SIGKILL Termux:API clients (avoids ResultReturner toasts)."""
    checked_args = _validate_args(args)
    checked_timeout = _validate_timeout(timeout)
    if checked_args is None or checked_timeout is None:
        return None
    if tapi is not None and tapi.is_termux_api(checked_args):
        if tapi.is_fire_and_forget(checked_args):
            return tapi.run_ff(checked_args, timeout=min(checked_timeout, 4.0))
        return tapi.run(checked_args, timeout=checked_timeout)
    return _run_bounded(checked_args, checked_timeout)


def adb_shell(*cmd: str) -> str:
    # Fire OS: Termux cannot reach localhost:5555 — skip rather than hang.
    if _no_local_adb():
        return ""
    checked_cmd = _validate_args(cmd)
    if checked_cmd is None:
        return ""
    full_args = ["adb", "-s", "localhost:5555", "shell", *checked_cmd]
    if _validate_args(full_args) is None:
        return ""
    if not sh.connect(timeout=5):
        return ""
    r = run(full_args)
    if r is None or type(r.returncode) is not int or r.returncode != 0:
        return ""
    stdout = r.stdout if type(r.stdout) is str else ""
    return stdout.replace("\r", "").strip()


def get_timeout() -> str:
    parsed = _parse_ms(adb_shell("settings", "get", "system", "screen_off_timeout"))
    return str(parsed) if parsed is not None else ""


def get_stay_on() -> str:
    parsed = _parse_ascii_uint(
        adb_shell("settings", "get", "global", "stay_on_while_plugged_in"),
        max_digits=_MAX_DIGITS,
        max_value=_MAX_STAY_ON_MASK,
    )
    return str(parsed) if parsed is not None else ""


def power_dump() -> str:
    return adb_shell("dumpsys", "power")


def screen_interactive() -> bool:
    dump = power_dump()
    return "mWakefulness=Awake" in dump or "mIsInteractive: true" in dump


def wakelock_holder(dump: str | None = None) -> str:
    text = power_dump() if dump is None else dump
    if type(text) is not str:
        return ""
    for idx, line in enumerate(text.splitlines()):
        if idx >= _MAX_POWER_LINES:
            break
        if "SCREEN_BRIGHT_WAKE_LOCK" in line or "SCREEN_DIM_WAKE_LOCK" in line:
            # tag is the first single-quoted token
            if "'" in line:
                parts = line.split("'", 2)
                if len(parts) >= 3:
                    return sanitize_text(parts[1], max_len=_MAX_TAG_LEN)
    return ""


def is_keep_screen_on_holder(tag: object) -> bool:
    # WindowManager holds SCREEN_BRIGHT/DIM for uid 1000 while any visible
    # window has FLAG_KEEP_SCREEN_ON; Android reports the tag as
    # 'WindowManager' or 'WindowManager/displayId:N', not the owning app.
    return type(tag) is str and (tag == "WindowManager" or tag.startswith("WindowManager/"))


def foreground_app() -> str:
    # mCurrentFocus is the input-focused window; when that is a system window
    # (NotificationShade, StatusBar, lock screen) it carries no package, so
    # fall back to mFocusedApp — the activity still on screen underneath.
    raw = adb_shell("dumpsys", "window")
    if type(raw) is not str:
        return ""
    lines = raw.splitlines()[:_MAX_WINDOW_LINES]
    for key in ("mCurrentFocus", "mFocusedApp"):
        for line in lines:
            if key in line:
                for field in re.split(r"[ /}\t\r\n]+", line):
                    if len(field) <= _MAX_PKG_LEN and PKG_RE.fullmatch(field):
                        return field
    return ""


def forced_awake_reason() -> str | None:
    """Return a human reason string when the screen is forced awake, else None."""
    stay_val = _parse_ascii_uint(get_stay_on(), max_digits=_MAX_DIGITS, max_value=_MAX_STAY_ON_MASK)
    dump = power_dump()
    if "mStayOn=true" in dump or (stay_val is not None and stay_val != 0):
        return "stay-awake-while-plugged setting is on"
    holder = wakelock_holder(dump)
    if holder:
        if is_keep_screen_on_holder(holder) and foreground_app():
            # The foreground app's window has FLAG_KEEP_SCREEN_ON — it clears
            # the moment that window goes away, so there is nothing stuck to
            # restore and nothing actionable to nag about.
            return None
        if is_keep_screen_on_holder(holder):
            return "keep-screen-on window in the foreground app"
        return "app wakelock: " + holder
    timeout_ms = _parse_ms(get_timeout())
    if timeout_ms is not None and timeout_ms > MAX_OK_MS:
        return "screen timeout is %d min" % (timeout_ms // 60000)
    return None


def save_baseline() -> bool:
    timeout_ms = _parse_ms(get_timeout())
    if timeout_ms is not None and timeout_ms <= MAX_OK_MS:
        return _write_file_atomic(BASELINE_FILE, f"{timeout_ms}\n")
    return False


def read_baseline() -> str:
    data = _read_regular_file(BASELINE_FILE, _MAX_BASELINE_BYTES)
    if data is None:
        return ""
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ""
    parsed = _parse_ms(text)
    if parsed is None or parsed > MAX_OK_MS:
        return ""
    return str(parsed)


def fmt_ms(ms: object) -> str:
    parsed = _parse_ascii_uint(ms, max_digits=_MAX_DIGITS, max_value=_MAX_TIMEOUT_MS)
    if parsed is None:
        raise ValueError("invalid timeout ms")
    return "%ds" % (parsed // 1000) if parsed < 60000 else "%dm" % (parsed // 60000)


def post_notification(reason: object) -> bool:
    self_path = _validate_action_path(SELF)
    if not self_path:
        sys.stderr.write("error: invalid guard script path for notification action\n")
        return False
    safe_reason = sanitize_text(reason, max_len=_MAX_REASON_LEN) or _DEFAULT_REASON
    baseline_ms = _parse_ms(read_baseline())
    if baseline_ms is not None and baseline_ms <= MAX_OK_MS:
        baseline = str(baseline_ms)
        run(
            [
                "termux-notification",
                "--id",
                NID,
                "--priority",
                "high",
                "--alert-once",
                "--title",
                "Screen is being kept awake",
                "--content",
                safe_reason + " — tap to restore normal lock. Ignore to keep it awake.",
                "--button1",
                "Restore lock (%s)" % fmt_ms(baseline_ms),
                "--button1-action",
                "python3 %s restore %s" % (self_path, baseline),
                "--button2",
                "Other timeout…",
                "--button2-action",
                "python3 %s restore" % self_path,
            ]
        )
    else:
        run(
            [
                "termux-notification",
                "--id",
                NID,
                "--priority",
                "high",
                "--alert-once",
                "--title",
                "Screen is being kept awake",
                "--content",
                safe_reason + " — pick a lock timeout to restore. Ignore to keep it awake.",
                "--button1",
                "Set lock timeout…",
                "--button1-action",
                "python3 %s restore" % self_path,
            ]
        )
    return True


def do_check() -> None:
    if _no_local_adb():
        # Cannot read stay-on / wakelock via loopback adb on Fire.
        return
    reason = forced_awake_reason()
    if reason is not None:
        if screen_interactive():
            post_notification(reason)
    else:
        save_baseline()
        run(["termux-notification-remove", NID])


def _dialog_choice(values: object) -> str:
    if type(values) is not str or not values or _has_control_chars(values):
        return ""
    r = run(["termux-dialog", "radio", "-t", "Restore screen lock after", "-v", values])
    if r is None or type(r.returncode) is not int or r.returncode != 0:
        return ""
    stdout = r.stdout if type(r.stdout) is str else ""
    return stdout[:_MAX_DIALOG_BYTES]


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_JSON_ESC_CHARS = frozenset('"\\/bfnrt')
_JSON_DELIM_CHARS = frozenset(" \t\r\n,}] :")


def _reject_json_constant(_value: str) -> Any:
    raise ValueError("non-standard JSON constant")


def _strict_parse_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON float")
    return parsed


def _strict_parse_int(value: str) -> int:
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > _MAX_JSON_INT_DIGITS:
        raise ValueError("oversized JSON integer")
    return int(value, 10)


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = val
    return out


def _scan_json_string(raw: str, start: int) -> int:
    n = len(raw)
    i = start + 1
    while i < n:
        ch = raw[i]
        oc = ord(ch)
        if oc < 0x20 or 0xD800 <= oc <= 0xDFFF:
            return -1
        if ch == '"':
            return i + 1
        if ch == "\\":
            i += 1
            if i >= n:
                return -1
            esc = raw[i]
            if esc == "u":
                if i + 4 >= n:
                    return -1
                hx = raw[i + 1 : i + 5]
                if not all(c in _HEX_CHARS for c in hx):
                    return -1
                unit = int(hx, 16)
                if 0xD800 <= unit <= 0xDBFF:
                    if i + 10 >= n or raw[i + 5] != "\\" or raw[i + 6] != "u":
                        return -1
                    low_hx = raw[i + 7 : i + 11]
                    if not all(c in _HEX_CHARS for c in low_hx):
                        return -1
                    low_unit = int(low_hx, 16)
                    if not (0xDC00 <= low_unit <= 0xDFFF):
                        return -1
                    i += 11
                elif 0xDC00 <= unit <= 0xDFFF:
                    return -1
                else:
                    i += 5
            elif esc in _JSON_ESC_CHARS:
                i += 1
            else:
                return -1
        else:
            i += 1
    return -1


def _precheck_json(raw: str) -> bool:
    if len(raw) > _MAX_DIALOG_BYTES:
        return False
    n = len(raw)
    depth = 0
    nodes = 0
    i = 0
    while i < n:
        ch = raw[i]
        oc = ord(ch)
        if 0xD800 <= oc <= 0xDFFF:
            return False
        if ch == '"':
            nodes += 1
            if nodes > _MAX_JSON_NODES:
                return False
            end = _scan_json_string(raw, i)
            if end < 0:
                return False
            i = end
        elif ch in ("{", "["):
            depth += 1
            nodes += 1
            if depth > _MAX_JSON_DEPTH or nodes > _MAX_JSON_NODES:
                return False
            i += 1
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                return False
            i += 1
        elif ch in (" ", "\t", "\r", "\n", ",", ":"):
            i += 1
        elif ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > _MAX_JSON_NODES:
                return False
            j = i + 1 if ch == "-" else i
            digits = 0
            while j < n and "0" <= raw[j] <= "9":
                digits += 1
                j += 1
            if j < n and raw[j] == ".":
                j += 1
                while j < n and "0" <= raw[j] <= "9":
                    digits += 1
                    j += 1
            if j < n and raw[j] in ("e", "E"):
                j += 1
                if j < n and raw[j] in ("+", "-"):
                    j += 1
                while j < n and "0" <= raw[j] <= "9":
                    digits += 1
                    j += 1
            if digits == 0 or digits > _MAX_JSON_INT_DIGITS:
                return False
            i = j
        elif ch == "t" and raw.startswith("true", i):
            nodes += 1
            if nodes > _MAX_JSON_NODES:
                return False
            i += 4
            if i < n and raw[i] not in _JSON_DELIM_CHARS:
                return False
        elif ch == "f" and raw.startswith("false", i):
            nodes += 1
            if nodes > _MAX_JSON_NODES:
                return False
            i += 5
            if i < n and raw[i] not in _JSON_DELIM_CHARS:
                return False
        elif ch == "n" and raw.startswith("null", i):
            nodes += 1
            if nodes > _MAX_JSON_NODES:
                return False
            i += 4
            if i < n and raw[i] not in _JSON_DELIM_CHARS:
                return False
        else:
            return False
    return depth == 0


def _extract_dialog_text(out: object) -> str:
    if type(out) is not str or not out:
        return ""
    stripped = out.strip()
    if not stripped:
        return ""
    if stripped.startswith("{"):
        if not _precheck_json(stripped):
            return ""
        try:
            data = json.loads(
                stripped,
                strict=True,
                object_pairs_hook=_no_duplicate_pairs,
                parse_constant=_reject_json_constant,
                parse_float=_strict_parse_float,
                parse_int=_strict_parse_int,
            )
        except (ValueError, RecursionError):
            return ""
        if type(data) is not dict:
            return ""
        code = data.get("code")
        if code is not None and (type(code) is not int or code not in (-1, 0)):
            return ""
        text = data.get("text")
        if type(text) is not str:
            return ""
        return sanitize_text(text, max_len=200)
    return sanitize_text(stripped, max_len=200)


def pick_timeout_full() -> int | None:
    out = _dialog_choice("15 seconds,30 seconds,1 minute,2 minutes,5 minutes,10 minutes,30 minutes")
    choice = _extract_dialog_text(out)
    for needle, ms in _FULL_TIMEOUTS:
        if choice == needle:
            return ms
    return None


def pick_timeout() -> int | None:
    out = _dialog_choice("1 minute,3 minutes,5 minutes,10 minutes,Other…")
    choice = _extract_dialog_text(out)
    for needle, ms in _QUICK_TIMEOUTS:
        if choice == needle:
            return ms
    if choice in _OTHER_CHOICES:
        return pick_timeout_full()
    return None


def do_restore(ms: object) -> int:
    if ms is None or ms == "":
        picked = pick_timeout()
        ms_val = _parse_ms(picked)
        if ms_val is None:
            print("restore cancelled")
            return 1
    else:
        ms_val = _parse_ms(ms)
        if ms_val is None:
            sys.stderr.write("error: invalid timeout ms: %s\n" % _safe_preview(ms))
            return 2

    ms_str = str(ms_val)
    adb_shell("settings", "put", "system", "screen_off_timeout", ms_str)
    adb_shell("settings", "put", "global", "stay_on_while_plugged_in", "0")
    adb_shell("svc", "power", "stayon", "false")
    _write_file_atomic(BASELINE_FILE, f"{ms_str}\n")

    holder = sanitize_text(wakelock_holder(), max_len=_MAX_TAG_LEN)
    run(["termux-notification-remove", NID])
    if holder and is_keep_screen_on_holder(holder):
        # Not an app wakelock to switch off: the foreground app's window sets
        # FLAG_KEEP_SCREEN_ON, which ignores the timeout. Sleep now (power-
        # button semantics override keep-screen-on) and say which app it was.
        app = sanitize_text(foreground_app(), max_len=_MAX_PKG_LEN) or "the foreground app"
        run(
            [
                "termux-notification",
                "--id",
                NID,
                "--priority",
                "high",
                "--title",
                "Screen lock restored (%s)" % fmt_ms(ms_val),
                "--content",
                "Screen is off now. %s keeps the screen on while it's open — leave or close it to stop that." % app,
            ]
        )
        adb_shell("input", "keyevent", "KEYCODE_SLEEP")
        print("restored timeout=%sms; keep-screen-on window in %s; screen off" % (ms_str, app))
    elif holder:
        run(
            [
                "termux-notification",
                "--id",
                NID,
                "--priority",
                "high",
                "--title",
                "Screen lock restored (%s)" % fmt_ms(ms_val),
                "--content",
                "But '%s' still holds a wakelock — turn it off in that app." % holder,
            ]
        )
        print("restored timeout=%sms; wakelock holder remains: %s" % (ms_str, holder))
    else:
        run(["termux-toast", "Screen lock restored (%s)" % fmt_ms(ms_val)])
        adb_shell("input", "keyevent", "KEYCODE_SLEEP")
        print("restored timeout=%sms; screen off" % ms_str)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = sys.argv[1:] if argv is None else argv
    if not isinstance(raw_args, Sequence) or issubclass(type(raw_args), (str, bytes, bytearray, memoryview)):
        sys.stderr.write("usage: stayturgid_screen_awake_guard.py check | restore [ms]\n")
        return 2
    args = list(raw_args)
    if any(type(a) is not str or "\x00" in a for a in args):
        sys.stderr.write("usage: stayturgid_screen_awake_guard.py check | restore [ms]\n")
        return 2
    try:
        if not args or (args[0] == "check" and len(args) == 1):
            do_check()
            return 0
        if args[0] == "restore" and len(args) in (1, 2):
            return do_restore(args[1] if len(args) == 2 else "")
        sys.stderr.write("usage: stayturgid_screen_awake_guard.py check | restore [ms]\n")
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
