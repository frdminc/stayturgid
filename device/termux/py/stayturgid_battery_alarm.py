#!/data/data/com.termux/files/usr/bin/python
"""Low-battery tier alerts (Python) — deployed as ~/stayturgid_battery_alarm.py.

Migrated from stayturgid-battery-alarm.sh; unit-tested via tests/test-unit.sh
(battery_suite). Called from the boot loop each ~15 min (900 s as deployed) while discharging.

Python is guaranteed on-device: it's in stayturgid_termux_packages and Ansible
itself requires it (ansible_python_interpreter).
"""

from __future__ import annotations

import datetime
import errno
import json
import math
import os
import pwd
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_FSYNC_IGNORED_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    }
)
_MACOS_ROOT_ALIASES = frozenset({"var", "tmp", "etc"})
_MAX_PATH_LEN = 4096
_MAX_STATE_READ_BYTES = 256 * 1024
_MAX_ENV_READ_BYTES = 64 * 1024
_MAX_WALLPAPER_BYTES = 16 * 1024 * 1024
_MAX_CMD_OUTPUT_BYTES = 2 * 1024 * 1024
_MAX_TIMEOUT_SEC = 3600.0
_MAX_LOG_MSG_CHARS = 4096
_TERMUX_FALLBACK_HOME = "/data/data/com.termux/files/home"

_JSON_MAX_BYTES = 256 * 1024
_JSON_MAX_DEPTH = 64
_JSON_MAX_NODES = 4096
_JSON_MAX_DIGITS = 4300
_JSON_MAX_STR_LEN = 65536
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

_MAX_PCT_ROUNDS = 4
_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://")
_PCT_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_PCT_META_RE = re.compile(r"%(?:25){0,3}(?:2[36]|3[aAbBdDfF]|40)")
_AUTH_HDR_RE = re.compile(
    r"(?<![A-Za-z0-9_])([\"']?)(proxy-authorization|authorization)\1[ \t]*:[ \t]*",
    re.IGNORECASE,
)
_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_PEM_DASH = "-----"
_PEM_LABEL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _.-")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_WS_STOP = frozenset(" \t\n\r\"'<>`")
_PARAM_STOP = frozenset(" \t\n\r\"'<>`)]}")
_UNQUOTED_AUTH_STOP = frozenset(" \t\n\r,;\"'<>`)]}")
_KV_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.")
_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_token",
        "csrf_token",
        "xsrf_token",
        "session_token",
        "bearer",
        "auth",
        "authorization",
        "proxy_authorization",
        "apikey",
        "api_key",
        "x_api_key",
        "key",
        "private_key",
        "sig",
        "signature",
        "x_amz_signature",
        "x_amz_security_token",
        "x_amz_credential",
        "credential",
        "credentials",
        "session",
        "sessionid",
        "sessid",
        "sid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "connect_sid",
        "cookie",
        "set_cookie",
        "jwt",
        "code",
        "oauth_token",
        "oauth_signature",
        "oauth_consumer_key",
        "access_key",
        "secret_key",
        "shared_secret",
        "webhook_secret",
        "signing_key",
        "signing_secret",
        "hmac",
        "mac",
        "nonce",
        "otp",
        "totp",
        "pin",
        "passphrase",
        "cred",
        "creds",
        "sas",
        "sv",
        "se",
        "sp",
        "sr",
        "st",
        "skoid",
        "sktid",
    }
)
_SECRET_KEY_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_pwd",
    "_key",
    "_apikey",
    "_session",
    "_sessionid",
    "_sessid",
    "_sig",
    "_signature",
    "_credential",
    "_credentials",
    "_auth",
    "_cookie",
    "_jwt",
    "_hmac",
    "_passphrase",
    "_cred",
)
_REDIRECT_KEYS = frozenset(
    {
        "next",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "return_to",
        "return_url",
        "continue",
        "dest",
        "destination",
        "url",
        "target",
        "callback",
        "callback_url",
        "goto",
        "to",
        "r",
        "u",
    }
)
_MULTIPART_AUTH_SCHEMES = frozenset({"digest", "hawk", "aws4-hmac-sha256", "oauth", "signature"})


_FORBIDDEN_HOME_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _validate_home_path(val: object) -> str:
    if type(val) is not str:
        raise ValueError("HOME must be a string")
    if not val or len(val) > _MAX_PATH_LEN:
        raise ValueError("HOME must be non-empty and within path limit")
    if any(unicodedata.category(ch) in _FORBIDDEN_HOME_CATEGORIES for ch in val):
        raise ValueError("HOME contains control or format characters")
    if not os.path.isabs(val):
        raise ValueError("HOME must be absolute")
    if ".." in val.split("/"):
        raise ValueError("HOME must not contain parent traversal")
    return val


def _resolve_home(environ=None) -> str:
    """Resolve HOME: fallback when absent, fail closed when present and invalid."""
    env = os.environ if environ is None else environ
    if "HOME" in env:
        return _validate_home_path(env["HOME"])
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        return _validate_home_path(pw_dir)
    except (KeyError, OSError, ValueError):
        return _TERMUX_FALLBACK_HOME


def _open_macos_root_alias(root_fd: int, seg: str) -> int:
    """Follow macOS root symlinks (var/tmp/etc -> private/*) without clearing O_NOFOLLOW."""
    st = os.lstat(seg, dir_fd=root_fd)
    if not stat.S_ISLNK(st.st_mode) or st.st_uid != 0:
        raise OSError(errno.ELOOP, "refusing non-root or non-symlink macOS root alias")
    target = os.readlink(seg, dir_fd=root_fd)
    if target not in ("private/" + seg, "/private/" + seg):
        raise OSError(errno.ELOOP, "unexpected macOS root alias target")
    priv_fd = os.open("private", _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        priv_st = os.fstat(priv_fd)
        if not stat.S_ISDIR(priv_st.st_mode) or priv_st.st_uid != 0 or (priv_st.st_mode & 0o022) != 0:
            raise OSError(errno.EPERM, "unsafe macOS private directory")
        alias_fd = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=priv_fd)
    finally:
        os.close(priv_fd)
    try:
        alias_st = os.fstat(alias_fd)
        mode = stat.S_IMODE(alias_st.st_mode)
        ok_mode = (alias_st.st_mode & 0o022) == 0 or (seg == "tmp" and mode == 0o1777)
        if not stat.S_ISDIR(alias_st.st_mode) or alias_st.st_uid != 0 or not ok_mode:
            raise OSError(errno.EPERM, "unsafe macOS root alias target directory")
        return alias_fd
    except BaseException:
        os.close(alias_fd)
        raise


def _open_dir_fd(dir_path: str, *, create: bool = False, mode: int = 0o700) -> int:
    if type(dir_path) is not str or not dir_path or "\x00" in dir_path or len(dir_path) > _MAX_PATH_LEN:
        raise OSError(errno.EINVAL, "invalid directory path")
    is_abs = os.path.isabs(dir_path)
    parts = [p for p in dir_path.split("/") if p and p != "."]
    if ".." in parts:
        raise OSError(errno.EINVAL, "parent traversal rejected")
    cur_fd = os.open("/" if is_abs else ".", _DIR_OPEN_FLAGS)
    try:
        for idx, seg in enumerate(parts):
            try:
                next_fd = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if (
                    exc.errno == errno.ELOOP
                    and is_abs
                    and idx == 0
                    and sys.platform == "darwin"
                    and seg in _MACOS_ROOT_ALIASES
                ):
                    next_fd = _open_macos_root_alias(cur_fd, seg)
                elif exc.errno == errno.ENOENT and create:
                    try:
                        os.mkdir(seg, mode, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    next_fd = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
            if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
                raise OSError(errno.ENOTDIR, "not a directory")
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_parent_dir_fd(path: str, *, create: bool = False, mode: int = 0o700) -> tuple[int, str]:
    if type(path) is not str or not path or "\x00" in path or len(path) > _MAX_PATH_LEN:
        raise OSError(errno.EINVAL, "invalid file path")
    if path.endswith("/"):
        raise OSError(errno.EISDIR, "path refers to a directory")
    base = os.path.basename(path)
    if base in ("", ".", "..") or "/" in base:
        raise OSError(errno.EINVAL, "invalid basename")
    parent = os.path.dirname(path) or "."
    return _open_dir_fd(parent, create=create, mode=mode), base


def _read_bytes(path: str, *, max_bytes: int = _MAX_STATE_READ_BYTES) -> bytes:
    dfd, name = _open_parent_dir_fd(path, create=False)
    fd = -1
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, "file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            want = min(65536, max_bytes - total + 1)
            try:
                chunk = os.read(fd, want)
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(errno.EFBIG, "file exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dfd)


def _read_prefix_bytes(path: str, nbytes: int, *, max_file_bytes: int = _MAX_WALLPAPER_BYTES) -> bytes:
    dfd, name = _open_parent_dir_fd(path, create=False)
    fd = -1
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if st.st_size > max_file_bytes:
            raise OSError(errno.EFBIG, "file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while total < nbytes:
            try:
                chunk = os.read(fd, nbytes - total)
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dfd)


def _read_tail_bytes(path: str, max_tail: int) -> bytes:
    dfd, name = _open_parent_dir_fd(path, create=False)
    fd = -1
    try:
        fd = os.open(name, _FILE_READ_FLAGS, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        start = max(0, st.st_size - max_tail)
        os.lseek(fd, start, os.SEEK_SET)
        chunks: list[bytes] = []
        total = 0
        while total < max_tail:
            try:
                chunk = os.read(fd, min(65536, max_tail - total))
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dfd)


def _fsync_dir(dfd: int) -> None:
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in _FSYNC_IGNORED_ERRNOS:
            raise


def _write_bytes(path: str, data: bytes) -> None:
    if type(data) is not bytes:
        raise ValueError("data must be bytes")
    dfd, name = _open_parent_dir_fd(path, create=True, mode=0o700)
    fd = -1
    tmp_name: str | None = None
    verified = False
    replaced = False
    try:
        for _ in range(16):
            cand = ".tmp.%s" % os.urandom(8).hex()
            try:
                fd = os.open(
                    cand,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                    0o600,
                    dir_fd=dfd,
                )
                tmp_name = cand
                break
            except FileExistsError:
                continue
        if fd < 0 or tmp_name is None:
            raise OSError(errno.EEXIST, "failed to allocate temp file")
        fd_st = os.fstat(fd)
        path_st = os.lstat(tmp_name, dir_fd=dfd)
        if (
            not stat.S_ISREG(fd_st.st_mode)
            or not stat.S_ISREG(path_st.st_mode)
            or fd_st.st_dev != path_st.st_dev
            or fd_st.st_ino != path_st.st_ino
        ):
            raise OSError(errno.EPERM, "temp file identity mismatch")
        verified = True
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
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        replaced = True
        _fsync_dir(dfd)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_name is not None and verified and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass
        os.close(dfd)


def _entry_exists(path: str) -> bool:
    try:
        dfd, name = _open_parent_dir_fd(path, create=False)
    except OSError:
        return False
    try:
        os.lstat(name, dir_fd=dfd)
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)


def _safe_reg_exists(path: str) -> bool:
    try:
        dfd, name = _open_parent_dir_fd(path, create=False)
    except OSError:
        return False
    try:
        return stat.S_ISREG(os.lstat(name, dir_fd=dfd).st_mode)
    except OSError:
        return False
    finally:
        os.close(dfd)


def _safe_unlink(path: str) -> bool:
    try:
        dfd, name = _open_parent_dir_fd(path, create=False)
    except OSError:
        return False
    try:
        st = os.lstat(name, dir_fd=dfd)
        if not stat.S_ISREG(st.st_mode):
            return False
        os.unlink(name, dir_fd=dfd)
        _fsync_dir(dfd)
        return True
    except OSError:
        return False
    finally:
        os.close(dfd)


def _append_log_line(path: str, line: str) -> None:
    data = line.encode("utf-8", "replace")
    dfd, name = _open_parent_dir_fd(path, create=True, mode=0o700)
    fd = -1
    try:
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "log path is not a regular file")
        os.fchmod(fd, 0o600)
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
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dfd)


def _load_env_file(path: str) -> None:
    try:
        raw = _read_bytes(path, max_bytes=_MAX_ENV_READ_BYTES).decode("utf-8", "replace")
    except OSError:
        return
    for _line in raw.split("\n"):
        _line = _line.rstrip("\r").strip()
        if _line.startswith("export STAYTURGID_NO_LOCAL_ADB="):
            _val = _line.split("=", 1)[1].strip()
            if len(_val) >= 2 and _val[0] == _val[-1] and _val[0] in ('"', "'"):
                _val = _val[1:-1]
            if _val in ("0", "1"):
                os.environ.setdefault("STAYTURGID_NO_LOCAL_ADB", _val)


HOME = _resolve_home()
STG = os.path.join(HOME, ".stayturgid")  # Termux-private root (self-healing)
_ENV_FILE = os.path.join(STG, "env")
_load_env_file(_ENV_FILE)

import stayturgid_shell as sh

sh.ensure_lib_path()
try:
    import termux_api as tapi
except ImportError:
    tapi = None

STATE_FILE = os.path.join(STG, "state", "batt_alerted")
COLOR_DIR = os.path.join(STG, "battery-colors")
WALLPAPER_BACKUP = os.path.join(STG, "state", "wallpaper-backup.png")
SAVED_BRIGHT_FILE = os.path.join(STG, "state", "batt_saved_brightness")
BATT_LOG = os.path.join(STG, "logs", "battery.log")
# Fire OS: termux-battery-status / localhost adb can hang forever.
CMD_TIMEOUT_SEC = 8

TIERS = [30, 25, 20, 15, 10, 5, 4, 3, 2, 1, 0]
TIER_COLOR = {30: "purple", 25: "blue", 20: "green", 15: "yellow", 10: "orange"}
TIER_BLINKS = {30: 1, 25: 2, 20: 3, 15: 4, 10: 5}

# Locate sound (2026-10-05): a lost phone should be found by ear before it dies and
# Find Hub goes blind. The clip (control/tools/gen_locate_sound.py) is a broadband chime:
# broadband sounds with sharp onsets are much easier to locate than pure beeps. It plays
# whatever the phone's DND/silent setting, never 21:00-09:00, and loops from 2% until
# dismissed from its notification or plugged in.
SOUND_FILE = os.path.join(COLOR_DIR, "locate.mp3")
SOUND_CLIP_SEC = 4.0
TIER_SOUND_SEC = {30: 10, 25: 20, 20: 30, 15: 40, 10: 50, 5: 60}
CONTINUOUS_PCT = 2
QUIET_START_H, QUIET_END_H = 21, 9
# Evening warnings, only if the phone is predicted dead before 10:00 tomorrow. The boot
# loop runs every ~15 min, so a pass up to 20 min early schedules the sound for the slot.
EVENING_SLOTS = [((18, 55), 15), ((19, 55), 30), ((20, 55), 60)]
EVENING_DEADLINE_H = 10
IDLE_DRAIN_PER_H = 1.0  # assumed when battery.log has too little history to measure
ZEN_TO_DND = {"1": "priority", "2": "none", "3": "alarms"}  # zen_mode -> set_dnd arg
# stayturgid-agent 0.9.15+ (versionCode 33) plays the clip itself (2026-10-08): only on the
# built-in speaker, never a connected Bluetooth device, at full alarm volume, vibrating the
# whole time. Each clip renews a lease, so the sound stops by itself if this player dies.
# Older agents, or no local adb to check the version: termux-media-player + termux-vibrate.
AGENT_PKG = "org.stayturgid.agent"
AGENT_SOUND_VERSION = 33
AGENT_LEASE_SEC = 15
AGENT_PKGS = (AGENT_PKG, AGENT_PKG + ".debug")
AGENT_TORCH_OFF = AGENT_PKG + ".action.TORCH_OFF"
STATE_DIR = os.path.join(STG, "state")
STATUS_JSON = os.path.join(STATE_DIR, "batt_status.json")  # read by the Mac hub
SOUND_PID = os.path.join(STATE_DIR, "batt_sound.pid")
SOUND_STOP = os.path.join(STATE_DIR, "batt_sound_stop")
CONT_DISMISSED = os.path.join(STATE_DIR, "batt_continuous_dismissed")
# Quiet mode (2026-10-17): epoch seconds until which every audio alert stays off. Set by the
# agent's "Quiet until morning" / "Quiet until 10:00 tomorrow" buttons (`quiet-until <epoch>`) or
# the evening notification's button; an explicit `ring` still plays.
QUIET_UNTIL = os.path.join(STATE_DIR, "quiet_until")
LATE_MORNING_H = 10
EVENING_DONE = os.path.join(STATE_DIR, "batt_evening_done")
_LOG_RE = re.compile(r"^(\S+ \S+) \[batt\] pct=(\d+)% status=(\S+)")


# --- O(N) ANSI/control stripper & secret scrubber ---------------------------------------


def _strip_ansi_and_controls(text: str, *, keep_newlines: bool = False) -> str:
    """Manual O(N) ECMA-48 escape and C0/DEL/C1 control stripper."""
    n = len(text)
    out: list[str] = []
    plain_start = 0
    i = 0
    while i < n:
        ch = text[i]
        o = ord(ch)
        if 0x20 <= o < 0x7F or o >= 0xA0:
            i += 1
            continue
        if i > plain_start:
            out.append(text[plain_start:i])
        if o == 0x1B:  # ESC
            if i + 1 >= n:
                i += 1
            else:
                nx = ord(text[i + 1])
                if nx == 0x5B:  # 7-bit CSI: ESC [
                    i = _consume_csi(text, i + 2)
                elif nx in (0x5D, 0x50, 0x58, 0x5E, 0x5F):  # OSC/DCS/SOS/PM/APC
                    i = _consume_string_seq(text, i + 2, allow_bel=(nx == 0x5D))
                elif 0x40 <= nx <= 0x5F:  # other Fe
                    i += 2
                elif 0x30 <= nx <= 0x3F or 0x60 <= nx <= 0x7E:  # Fp / Fs
                    i += 2
                elif 0x20 <= nx <= 0x2E:  # nF (deliberately excludes '/' 0x2F so \x1b/def -> '/def')
                    j = i + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                        j += 1
                    i = j
                else:
                    i += 1
        elif o == 0x9B:  # C1 CSI
            i = _consume_csi(text, i + 1)
        elif o in (0x9D, 0x90, 0x98, 0x9E, 0x9F):  # C1 OSC/DCS/SOS/PM/APC
            i = _consume_string_seq(text, i + 1, allow_bel=(o == 0x9D))
        elif o == 0x0D:  # CR
            if keep_newlines:
                if i + 1 < n and ord(text[i + 1]) == 0x0A:
                    out.append("\n")
                    i += 2
                else:
                    out.append("\n")
                    i += 1
            else:
                out.append(" ")
                i += 1
        elif o == 0x0A:  # LF
            out.append("\n" if keep_newlines else " ")
            i += 1
        elif o == 0x09:  # TAB
            out.append(" ")
            i += 1
        else:
            # Other C0 (0x00..0x1F), DEL (0x7F), C1 (0x80..0x9F) dropped.
            i += 1
        plain_start = i
    if plain_start < n:
        out.append(text[plain_start:n])
    return "".join(out)


def _consume_csi(text: str, pos: int) -> int:
    n = len(text)
    j = pos
    # Parameter bytes: 0x30-0x3F
    while j < n:
        o = ord(text[j])
        if 0x30 <= o <= 0x3F:
            j += 1
            continue
        break
    # Intermediate bytes: 0x20-0x2F
    while j < n:
        o = ord(text[j])
        if 0x20 <= o <= 0x2F:
            j += 1
            continue
        break
    if j >= n:
        return n  # unterminated CSI
    o = ord(text[j])
    if 0x40 <= o <= 0x7E:
        return j + 1  # final byte
    if o == 0x1B or o == 0x9B:
        return j  # aborted by new ESC / C1 CSI; re-process from j
    if o == 0x18 or o == 0x1A:
        return j + 1  # CAN / SUB aborts and is stripped
    return j  # malformed terminator: stop without swallowing trailing text


def _consume_string_seq(text: str, pos: int, *, allow_bel: bool) -> int:
    n = len(text)
    j = pos
    while j < n:
        o = ord(text[j])
        if allow_bel and o == 0x07:  # BEL
            return j + 1
        if o == 0x9C:  # C1 ST
            return j + 1
        if o == 0x18 or o == 0x1A:  # CAN / SUB
            return j + 1
        if o == 0x1B:
            if j + 1 < n and ord(text[j + 1]) == 0x5C:  # 7-bit ST: ESC \
                return j + 2
            return j  # aborted by new ESC sequence
        if o == 0x9B or o in (0x9D, 0x90, 0x98, 0x9E, 0x9F):
            return j  # aborted by new C1 sequence
        j += 1
    return n  # unterminated multiline sequence


def _is_valid_pem_label(label: str) -> bool:
    if not label or len(label) > 80:
        return False
    for ch in label:
        if ch not in _PEM_LABEL_CHARS:
            return False
    return True


def _skip_b64_lines(text: str, pos: int, limit: int) -> int:
    """Skip base64 continuation lines after a bare PEM header, bounded by `limit`."""
    n = len(text)
    end = limit if limit != -1 else n
    j = pos
    if j < end and text[j] == "\n":
        j += 1
    while j < end:
        nl = text.find("\n", j, end)
        line_end = nl if nl != -1 else end
        line = text[j:line_end].strip(" \t")
        if not line:
            break
        if line.startswith(_PEM_BEGIN):
            break
        all_b64 = True
        for ch in line:
            if ch not in _B64_CHARS:
                all_b64 = False
                break
        if not all_b64:
            break
        if nl == -1:
            j = end
            break
        j = nl + 1
    return j


def _scrub_pem(text: str) -> str:
    """O(N) PEM block and bare header scrubber with monotonic cached indices."""
    n = len(text)
    first = text.find(_PEM_BEGIN)
    if first == -1:
        return text
    out: list[str] = []
    i = 0
    next_begin = first
    next_end = -2  # -2 means uninitialized, -1 means no more END markers
    while next_begin != -1:
        if next_begin > i:
            out.append(text[i:next_begin])
        label_start = next_begin + len(_PEM_BEGIN)
        dash_pos = text.find(_PEM_DASH, label_start, min(n, label_start + 85))
        has_valid_hdr = False
        hdr_end = label_start
        label = ""
        if dash_pos != -1:
            cand = text[label_start:dash_pos]
            if _is_valid_pem_label(cand):
                has_valid_hdr = True
                label = cand
                hdr_end = dash_pos + len(_PEM_DASH)
        after_hdr_begin = text.find(_PEM_BEGIN, hdr_end)
        if has_valid_hdr:
            if next_end != -1 and (next_end == -2 or next_end < hdr_end):
                next_end = text.find(_PEM_END, hdr_end)
            matched_end = False
            if next_end != -1 and (after_hdr_begin == -1 or next_end < after_hdr_begin):
                end_label_start = next_end + len(_PEM_END)
                end_dash = text.find(_PEM_DASH, end_label_start, min(n, end_label_start + 85))
                if end_dash != -1:
                    end_label = text[end_label_start:end_dash]
                    if _is_valid_pem_label(end_label) and end_label == label:
                        out.append("[REDACTED]")
                        i = end_dash + len(_PEM_DASH)
                        matched_end = True
                        if after_hdr_begin != -1 and after_hdr_begin < i:
                            after_hdr_begin = text.find(_PEM_BEGIN, i)
            if not matched_end:
                out.append("[REDACTED]")
                i = _skip_b64_lines(text, hdr_end, after_hdr_begin)
        else:
            out.append("[REDACTED]")
            i = label_start
        next_begin = after_hdr_begin if after_hdr_begin >= i else text.find(_PEM_BEGIN, i)
    if i < n:
        out.append(text[i:n])
    return "".join(out)


def _consume_quoted(text: str, pos: int) -> int:
    n = len(text)
    quote = text[pos]
    j = pos + 1
    while j < n:
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == quote:
            return j + 1
        if ch == "\n":
            return j
        j += 1
    return n


def _is_kv_pair_start(text: str, pos: int) -> tuple[bool, int]:
    """Check if `text[pos:]` starts with `key=`, returning (ok, eq_pos)."""
    n = len(text)
    j = pos
    while j < n and text[j] in _KV_KEY_CHARS:
        j += 1
    if j > pos and j < n and text[j] == "=":
        return True, j
    return False, -1


def _consume_unquoted_auth_token(text: str, pos: int) -> int:
    """Advance through an unquoted auth token, keeping literal `[REDACTED]` intact."""
    n = len(text)
    j = pos
    while j < n:
        if text[j] == "[" and text.startswith("[REDACTED]", j):
            j += 10
            continue
        if text[j] in _UNQUOTED_AUTH_STOP:
            break
        if text[j] == "\\" and j + 1 < n and text[j + 1] != "\n":
            j += 2
            continue
        j += 1
    return j


def _consume_auth_value(text: str, pos: int, key_quote: str) -> int:
    n = len(text)
    j = pos
    if j >= n or text[j] == "\n":
        return j
    if text[j] in ('"', "'"):
        return _consume_quoted(text, j)
    # Read first token (scheme or single credential).
    tok_start = j
    j = _consume_unquoted_auth_token(text, j)
    first_tok = text[tok_start:j]
    if key_quote:
        # Inside JSON/dict quoted value without opening quote at value start.
        while j < n and text[j] != key_quote and text[j] != "\n":
            if text[j] == "\\" and j + 1 < n and text[j + 1] != "\n":
                j += 2
                continue
            j += 1
        return j
    # Look ahead past horizontal whitespace for a second token or k=v parameters.
    sp = j
    while sp < n and text[sp] in (" ", "\t"):
        sp += 1
    if sp == j or sp >= n or text[sp] == "\n":
        return j
    is_kv, eq_pos = _is_kv_pair_start(text, sp)
    if first_tok.lower() in _MULTIPART_AUTH_SCHEMES or is_kv:
        k = sp
        if is_kv:
            while k < n:
                ok_kv, k_eq = _is_kv_pair_start(text, k)
                if not ok_kv:
                    break
                k = k_eq + 1
                if k < n and text[k] in ('"', "'"):
                    k = _consume_quoted(text, k)
                else:
                    k = _consume_unquoted_auth_token(text, k)
                j = k
                nxt = k
                while nxt < n and text[nxt] in (" ", "\t"):
                    nxt += 1
                if nxt < n and text[nxt] == ",":
                    nxt += 1
                    while nxt < n and text[nxt] in (" ", "\t"):
                        nxt += 1
                    k = nxt
                    continue
                break
            return j
        # Known multi-part scheme followed by non-kv token.
        j = sp
    # Second token (e.g. Bearer <tok>, Basic <b64>, Custom "quoted").
    if sp < n and text[sp] in ('"', "'"):
        return _consume_quoted(text, sp)
    # Stop before another header like `Proxy-Authorization:` or `Host:`.
    k = _consume_unquoted_auth_token(text, sp)
    if k > sp and text[k - 1] == ":" and k < n and text[k] in (" ", "\t"):
        return j
    return k


def _scrub_auth_headers(text: str) -> str:
    if ":" not in text:
        return text
    if "authorization" not in text.lower():
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _AUTH_HDR_RE.search(text, pos)
        if m is None:
            break
        start, val_start = m.start(), m.end()
        if start > pos:
            out.append(text[pos:start])
        key_quote = m.group(1)
        header_name = m.group(2)
        val_end = _consume_auth_value(text, val_start, key_quote)
        if key_quote:
            # Consume matching closing quote around value if present.
            if val_end < n and text[val_end] == key_quote:
                val_end += 1
            out.append("%s%s%s: %s[REDACTED]%s" % (key_quote, header_name, key_quote, key_quote, key_quote))
        else:
            out.append("%s: [REDACTED]" % header_name)
        pos = max(val_end, val_start)
    if pos < n:
        out.append(text[pos:n])
    return "".join(out)


def _pct_unquote_once(text: str) -> tuple[str, bool]:
    if "%" not in text:
        return text, False
    changed = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal changed
        code = int(m.group(1), 16)
        if code <= 0x7F:
            changed = True
            return chr(code)
        return m.group(0)

    out = _PCT_HEX_RE.sub(_repl, text)
    return out, changed


def _pct_unquote_bounded(text: str, max_rounds: int = _MAX_PCT_ROUNDS) -> str:
    cur = text
    for _ in range(max_rounds):
        nxt, changed = _pct_unquote_once(cur)
        if not changed:
            break
        cur = nxt
    return cur


def _is_secret_key(raw_key: str) -> bool:
    key = _pct_unquote_bounded(raw_key) if "%" in raw_key else raw_key
    norm = key.lower().replace("-", "_").strip()
    if not norm:
        return False
    if norm in _SECRET_KEYS:
        return True
    return norm.endswith(_SECRET_KEY_SUFFIXES)


def _is_redirect_key(raw_key: str) -> bool:
    key = _pct_unquote_bounded(raw_key) if "%" in raw_key else raw_key
    norm = key.lower().replace("-", "_").strip()
    return norm in _REDIRECT_KEYS


def _find_cred_cut(ap: str, *, allow_slash_user: bool) -> int:
    """Return index of credential-ending '@' in authority+path `ap`, or -1 (O(N))."""
    if "@" not in ap:
        return -1
    n = len(ap)
    first_slash = ap.find("/")
    prefix_end = first_slash if first_slash != -1 else n
    prefix = ap[:prefix_end]
    bracket_close = prefix.rfind("]") if prefix.startswith("[") else -1
    colon_area_start = bracket_close + 1 if bracket_close != -1 else 0
    colon_pos = prefix.find(":", colon_area_start)
    has_colon_before_slash = colon_pos != -1
    ends_with_colon_before_slashes = False
    has_non_port_colon_before_slash = False
    if colon_pos != -1:
        after_colon = prefix[colon_pos + 1 :]
        if after_colon == "":
            ends_with_colon_before_slashes = True
        elif not (
            after_colon.isascii() and after_colon.isdigit() and 1 <= len(after_colon) <= 5 and int(after_colon) <= 65535
        ):
            has_non_port_colon_before_slash = True
    cut = -1
    prev_pos = 0
    slash_check_pos = first_slash
    can_be_slash_cred = first_slash != -1 and (ends_with_colon_before_slashes or has_non_port_colon_before_slash)
    while True:
        at = ap.find("@", prev_pos)
        if at == -1:
            break
        prev_pos = at + 1
        if at == 0:
            continue
        prev_ch = ap[at - 1]
        if prev_ch != "/":
            if allow_slash_user:
                cut = at
            elif has_colon_before_slash or (first_slash != -1 and first_slash < at):
                cut = at
        elif cut == -1 and can_be_slash_cred and first_slash < at:
            while slash_check_pos < at:
                if ap[slash_check_pos] != "/":
                    can_be_slash_cred = False
                    break
                slash_check_pos += 1
            if can_be_slash_cred:
                cut = at
    return cut


def _scrub_matrix_params(path: str) -> str:
    if ";" not in path:
        return path
    n = len(path)
    out: list[str] = []
    i = 0
    while i < n:
        semi = path.find(";", i)
        if semi == -1:
            out.append(path[i:n])
            break
        out.append(path[i : semi + 1])
        seg_start = semi + 1
        next_semi = path.find(";", seg_start)
        next_slash = path.find("/", seg_start)
        if next_semi == -1:
            seg_end = next_slash if next_slash != -1 else n
        elif next_slash == -1:
            seg_end = next_semi
        else:
            seg_end = next_semi if next_semi < next_slash else next_slash
        seg = path[seg_start:seg_end]
        eq = seg.find("=")
        if eq > 0:
            k = seg[:eq]
            if _is_secret_key(k):
                out.append(k + "=[REDACTED]")
            else:
                out.append(seg)
        elif "%" in seg and _PCT_META_RE.search(seg):
            unq = _pct_unquote_bounded(seg)
            scrubbed = _scrub_matrix_params(";" + unq)[1:] if "=" in unq else seg
            out.append(scrubbed if scrubbed != unq else seg)
        else:
            out.append(seg)
        i = seg_end
    return "".join(out)


def _scrub_kv_stream(qs: str, *, depth: int) -> str:
    """Scrub `&`-separated query/fragment key=value pairs in strict O(N)."""
    if not qs:
        return qs
    if "=" not in qs and "%" not in qs:
        return qs
    n = len(qs)
    out: list[str] = []
    i = 0
    while i < n:
        amp = qs.find("&", i)
        seg_end = amp if amp != -1 else n
        seg = qs[i:seg_end]
        eq = seg.find("=")
        if eq > 0:
            k = seg[:eq]
            v = seg[eq + 1 :]
            if _is_secret_key(k):
                out.append(k + "=[REDACTED]")
            elif _is_redirect_key(k):
                if depth >= _MAX_PCT_ROUNDS:
                    out.append(k + "=[REDACTED]")
                else:
                    unq = _pct_unquote_bounded(v) if "%" in v else v
                    scrubbed_v = _scrub_urls_and_params(unq, depth=depth + 1)
                    if scrubbed_v != unq:
                        out.append(k + "=" + scrubbed_v)
                    else:
                        out.append(seg)
            elif "%" in v and _PCT_META_RE.search(v):
                unq = _pct_unquote_bounded(v)
                scrubbed_v = _scrub_urls_and_params(unq, depth=depth + 1)
                if scrubbed_v != unq:
                    out.append(k + "=" + scrubbed_v)
                else:
                    out.append(seg)
            else:
                out.append(seg)
        elif "%" in seg and _PCT_META_RE.search(seg):
            unq = _pct_unquote_bounded(seg)
            scrubbed_s = _scrub_urls_and_params(unq, depth=depth + 1)
            if scrubbed_s != unq:
                out.append(scrubbed_s)
            else:
                out.append(seg)
        else:
            out.append(seg)
        if amp == -1:
            break
        out.append("&")
        i = amp + 1
    return "".join(out)


def _split_ap_query_frag(seg: str) -> tuple[str, str, str]:
    q = seg.find("?")
    h = seg.find("#")
    if q == -1 and h == -1:
        return seg, "", ""
    if q != -1 and (h == -1 or q < h):
        ap = seg[:q]
        if h == -1:
            return ap, seg[q:], ""
        return ap, seg[q:h], seg[h:]
    return seg[:h], "", seg[h:]


def _scrub_url_body(body: str, *, depth: int) -> str:
    ap, query, frag = _split_ap_query_frag(body)
    if "@" in ap:
        cut = _find_cred_cut(ap, allow_slash_user=True)
        if cut != -1:
            ap = "[REDACTED]" + ap[cut:]
    if "%" in ap and _PCT_META_RE.search(ap) and depth < _MAX_PCT_ROUNDS:
        unq = _pct_unquote_bounded(ap)
        if unq != ap:
            scrubbed_ap = _scrub_url_body(unq, depth=depth + 1)
            if scrubbed_ap != unq:
                ap = scrubbed_ap
    if ";" in ap:
        ap = _scrub_matrix_params(ap)
    if query:
        query = "?" + _scrub_kv_stream(query[1:], depth=depth)
    if frag:
        frag = "#" + _scrub_kv_stream(frag[1:], depth=depth)
    return ap + query + frag


def _scrub_bare_token(tok: str, *, depth: int) -> str:
    if not tok:
        return tok
    has_at = "@" in tok
    has_semi = ";" in tok
    has_q = "?" in tok
    has_h = "#" in tok
    has_eq = "=" in tok
    has_pct = "%" in tok
    if not (has_at or has_semi or has_q or has_h or has_eq or has_pct):
        return tok
    if has_q or has_h:
        ap, query, frag = _split_ap_query_frag(tok)
        if ap:
            ap = _scrub_bare_token(ap, depth=depth)
        if query:
            query = "?" + _scrub_kv_stream(query[1:], depth=depth)
        if frag:
            frag = "#" + _scrub_kv_stream(frag[1:], depth=depth)
        return ap + query + frag
    if has_at:
        cut = _find_cred_cut(tok, allow_slash_user=False)
        if cut != -1:
            tok = "[REDACTED]" + tok[cut:]
    if has_semi:
        tok = _scrub_matrix_params(tok)
    if has_eq and "=" in tok:
        if "&" in tok:
            return _scrub_kv_stream(tok, depth=depth)
        eq = tok.find("=")
        k = tok[:eq]
        v = tok[eq + 1 :]
        if _is_secret_key(k):
            return k + "=[REDACTED]"
        if _is_redirect_key(k):
            if depth >= _MAX_PCT_ROUNDS:
                return k + "=[REDACTED]"
            unq = _pct_unquote_bounded(v) if "%" in v else v
            scrubbed_v = _scrub_urls_and_params(unq, depth=depth + 1)
            if scrubbed_v != unq:
                return k + "=" + scrubbed_v
            return tok
    if has_pct and depth < _MAX_PCT_ROUNDS and _PCT_META_RE.search(tok):
        unq = _pct_unquote_bounded(tok)
        if unq != tok:
            scrubbed_t = _scrub_urls_and_params(unq, depth=depth + 1)
            if scrubbed_t != unq:
                return scrubbed_t
    return tok


def _scrub_plain_span(span: str, *, depth: int) -> str:
    if (
        "@" not in span
        and ";" not in span
        and "?" not in span
        and "#" not in span
        and "=" not in span
        and "%" not in span
    ):
        return span
    n = len(span)
    out: list[str] = []
    i = 0
    while i < n:
        ch = span[i]
        if ch in _WS_STOP:
            start = i
            i += 1
            while i < n and span[i] in _WS_STOP:
                i += 1
            out.append(span[start:i])
            continue
        start = i
        i += 1
        while i < n and span[i] not in _WS_STOP:
            i += 1
        tok = span[start:i]
        # Preserve trailing unmatched closing delimiters outside the token.
        trail = ""
        while tok and tok[-1] in (")", "]", "}") and not tok.endswith("[REDACTED]"):
            trail = tok[-1] + trail
            tok = tok[:-1]
        out.append(_scrub_bare_token(tok, depth=depth))
        if trail:
            out.append(trail)
    return "".join(out)


def _scrub_urls_and_params(text: str, *, depth: int = 0) -> str:
    """O(N) URL/authority/matrix/query/fragment/bare-token scrubber with cached scheme search."""
    if not text or depth > _MAX_PCT_ROUNDS:
        return "[REDACTED]" if depth > _MAX_PCT_ROUNDS and text else text
    n = len(text)
    if "://" not in text:
        return _scrub_plain_span(text, depth=depth)
    out: list[str] = []
    pos = 0
    next_m = _SCHEME_RE.search(text, 0)
    while next_m is not None:
        s_start, s_end = next_m.start(), next_m.end()
        if s_start > pos:
            out.append(_scrub_plain_span(text[pos:s_start], depth=depth))
        # Find the next real scheme strictly after this `://` (monotonic cache).
        # Skip `<user>://@host` so `https://usr://@example.test` is scrubbed as one URL.
        search_from = s_end
        after_m = _SCHEME_RE.search(text, search_from)
        while after_m is not None and after_m.end() < n and text[after_m.end()] == "@":
            search_from = after_m.end() + 1
            after_m = _SCHEME_RE.search(text, search_from)
        if s_end < n and text[s_end] == "@":
            # Bare `<user>://@host` (e.g. `usr://@example.test`): redact `<user>://`.
            tail_end = after_m.start() if after_m is not None else n
            url_end = s_end
            while url_end < tail_end and text[url_end] not in _WS_STOP:
                url_end += 1
            if after_m is not None and url_end == tail_end:
                while url_end > s_end and text[url_end - 1] in (",", ";"):
                    url_end -= 1
            out.append("[REDACTED]")
            out.append(_scrub_url_body(text[s_end:url_end], depth=depth))
            pos = url_end
            if after_m is not None and after_m.start() < pos:
                after_m = _SCHEME_RE.search(text, pos)
            next_m = after_m
            continue
        limit = after_m.start() if after_m is not None else n
        url_end = s_end
        while url_end < limit and text[url_end] not in _WS_STOP:
            url_end += 1
        # Split cleanly at trailing ',' or ';' immediately preceding the next scheme.
        if after_m is not None and url_end == limit:
            while url_end > s_end and text[url_end - 1] in (",", ";"):
                url_end -= 1
        # Keep trailing unmatched closing parens/brackets outside query/path tail
        # (never trims inside credentials because '@' would precede them).
        tail_delim = ""
        raw_body = text[s_end:url_end]
        if "?" in raw_body or "#" in raw_body:
            while raw_body and raw_body[-1] in (")", "]", "}") and not raw_body.endswith("[REDACTED]"):
                tail_delim = raw_body[-1] + tail_delim
                raw_body = raw_body[:-1]
        out.append(text[s_start:s_end])
        out.append(_scrub_url_body(raw_body, depth=depth))
        if tail_delim:
            out.append(tail_delim)
        pos = url_end
        if after_m is not None and after_m.start() < pos:
            after_m = _SCHEME_RE.search(text, pos)
        next_m = after_m
    if pos < n:
        out.append(_scrub_plain_span(text[pos:n], depth=depth))
    return "".join(out)


def _sanitize_log_text(text: str) -> str:
    """Strip ANSI/controls and scrub PEMs, auth headers, URLs, matrix/query secrets in O(N)."""
    cleaned = _strip_ansi_and_controls(text, keep_newlines=True)
    cleaned = _scrub_pem(cleaned)
    cleaned = _scrub_auth_headers(cleaned)
    cleaned = _scrub_urls_and_params(cleaned, depth=0)
    cleaned = _strip_ansi_and_controls(cleaned, keep_newlines=False)
    return cleaned


def _log(msg):
    """Write a timestamped entry to the battery log (self-healing dir)."""
    try:
        clean = _sanitize_log_text(str(msg))
        if len(clean) > _MAX_LOG_MSG_CHARS:
            clean = clean[:_MAX_LOG_MSG_CHARS] + "..."
        line = "%s [batt] %s\n" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), clean)
        _append_log_line(BATT_LOG, line)
    except OSError:
        pass


# --- O(N) non-recursive JSON pre-parse gate & strict loader -----------------------------


_JSON_OBJ = 1
_JSON_ARR = 2
_EXPECT_VALUE = 0
_EXPECT_KEY_OR_END = 1
_EXPECT_KEY = 2
_EXPECT_COLON = 3
_EXPECT_COMMA_OR_END = 4
_EXPECT_VALUE_OR_END = 5
_EXPECT_END_ONLY = 6


def _validate_json_text(
    raw: object,
    *,
    max_bytes: int = _JSON_MAX_BYTES,
    max_depth: int = _JSON_MAX_DEPTH,
    max_nodes: int = _JSON_MAX_NODES,
    max_digits: int = _JSON_MAX_DIGITS,
) -> str:
    """Non-recursive O(N) RFC 8259 validator enforced before calling json.loads."""
    if type(raw) is not str:
        raise ValueError("JSON input must be a string")
    n = len(raw)
    if n == 0 or n > max_bytes:
        raise ValueError("JSON input empty or exceeds size limit")
    stack: list[int] = []
    expect = _EXPECT_VALUE
    nodes = 0
    i = 0
    while i < n:
        ch = raw[i]
        # Skip RFC 8259 whitespace.
        if ch in (" ", "\t", "\n", "\r"):
            i += 1
            continue
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in JSON")
        if expect in (_EXPECT_VALUE, _EXPECT_VALUE_OR_END):
            if expect == _EXPECT_VALUE_OR_END and ch == "]":
                stack.pop()
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
                i += 1
                continue
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            if ch == "{":
                if len(stack) >= max_depth:
                    raise ValueError("JSON depth limit exceeded")
                stack.append(_JSON_OBJ)
                expect = _EXPECT_KEY_OR_END
                i += 1
            elif ch == "[":
                if len(stack) >= max_depth:
                    raise ValueError("JSON depth limit exceeded")
                stack.append(_JSON_ARR)
                expect = _EXPECT_VALUE_OR_END
                i += 1
            elif ch == '"':
                i = _scan_json_string(raw, i)
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
            elif ch == "-" or ("0" <= ch <= "9"):
                i = _scan_json_number(raw, i, max_digits=max_digits)
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
            elif ch == "t" and raw[i : i + 4] == "true":
                i += 4
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
            elif ch == "f" and raw[i : i + 5] == "false":
                i += 5
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
            elif ch == "n" and raw[i : i + 4] == "null":
                i += 4
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
            else:
                raise ValueError("invalid JSON value")
        elif expect == _EXPECT_KEY_OR_END:
            if ch == "}":
                stack.pop()
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
                i += 1
            elif ch == '"':
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
                i = _scan_json_string(raw, i)
                expect = _EXPECT_COLON
            else:
                raise ValueError("expected JSON object key or closing brace")
        elif expect == _EXPECT_KEY:
            if ch == '"':
                nodes += 1
                if nodes > max_nodes:
                    raise ValueError("JSON node limit exceeded")
                i = _scan_json_string(raw, i)
                expect = _EXPECT_COLON
            else:
                raise ValueError("expected JSON object key")
        elif expect == _EXPECT_COLON:
            if ch == ":":
                expect = _EXPECT_VALUE
                i += 1
            else:
                raise ValueError("expected colon after JSON key")
        elif expect == _EXPECT_COMMA_OR_END:
            top = stack[-1]
            if ch == ",":
                expect = _EXPECT_KEY if top == _JSON_OBJ else _EXPECT_VALUE
                i += 1
            elif ch == "}" and top == _JSON_OBJ:
                stack.pop()
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
                i += 1
            elif ch == "]" and top == _JSON_ARR:
                stack.pop()
                expect = _EXPECT_COMMA_OR_END if stack else _EXPECT_END_ONLY
                i += 1
            else:
                raise ValueError("expected comma or closing delimiter")
        else:
            raise ValueError("trailing content in JSON")
    if stack or expect != _EXPECT_END_ONLY:
        raise ValueError("incomplete JSON")
    if len(raw.encode("utf-8")) > max_bytes:
        raise ValueError("JSON UTF-8 byte size exceeds limit")
    return raw


def _scan_json_string(raw: str, start: int) -> int:
    n = len(raw)
    i = start + 1
    while i < n:
        ch = raw[i]
        code = ord(ch)
        if ch == '"':
            if i - start > _JSON_MAX_STR_LEN:
                raise ValueError("JSON string exceeds length limit")
            return i + 1
        if code < 0x20:
            raise ValueError("unescaped control character in JSON string")
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate in JSON string")
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("truncated JSON escape")
            esc = raw[i + 1]
            if esc in '"\\/bfnrt':
                i += 2
            elif esc == "u":
                if i + 6 > n:
                    raise ValueError("truncated JSON unicode escape")
                hx = raw[i + 2 : i + 6]
                for hc in hx:
                    if hc not in _HEX_CHARS:
                        raise ValueError("invalid hex in JSON unicode escape")
                u = int(hx, 16)
                if 0xD800 <= u <= 0xDBFF:
                    if i + 12 > n or raw[i + 6 : i + 8] != "\\u":
                        raise ValueError("unpaired high surrogate in JSON")
                    hx2 = raw[i + 8 : i + 12]
                    for hc in hx2:
                        if hc not in _HEX_CHARS:
                            raise ValueError("invalid hex in JSON low surrogate escape")
                    low = int(hx2, 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise ValueError("invalid low surrogate in JSON pair")
                    i += 12
                elif 0xDC00 <= u <= 0xDFFF:
                    raise ValueError("unpaired low surrogate in JSON")
                else:
                    i += 6
            else:
                raise ValueError("invalid JSON escape character")
        else:
            i += 1
    raise ValueError("unterminated JSON string")


def _scan_json_number(raw: str, start: int, *, max_digits: int) -> int:
    n = len(raw)
    i = start
    if raw[i] == "-":
        i += 1
        if i >= n:
            raise ValueError("invalid JSON number")
    digits = 0
    if raw[i] == "0":
        digits += 1
        i += 1
        if i < n and "0" <= raw[i] <= "9":
            raise ValueError("leading zero in JSON number")
    elif "1" <= raw[i] <= "9":
        while i < n and "0" <= raw[i] <= "9":
            digits += 1
            if digits > max_digits:
                raise ValueError("JSON number digit limit exceeded")
            i += 1
    else:
        raise ValueError("invalid JSON number")
    if i < n and raw[i] == ".":
        i += 1
        frac_start = i
        while i < n and "0" <= raw[i] <= "9":
            digits += 1
            if digits > max_digits:
                raise ValueError("JSON number digit limit exceeded")
            i += 1
        if i == frac_start:
            raise ValueError("missing fraction digits in JSON number")
    if i < n and raw[i] in ("e", "E"):
        i += 1
        if i < n and raw[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= raw[i] <= "9":
            digits += 1
            if digits > max_digits:
                raise ValueError("JSON number digit limit exceeded")
            i += 1
        if i == exp_start:
            raise ValueError("missing exponent digits in JSON number")
    return i


def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_json_constant(val: str) -> object:
    raise ValueError("disallowed JSON constant: %s" % val)


def _strict_parse_float(val: str) -> float:
    parsed = float(val)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON float")
    return parsed


def _strict_parse_int(val: str) -> int:
    digits = len(val) - (1 if val.startswith("-") else 0)
    if digits > _JSON_MAX_DIGITS:
        raise ValueError("JSON integer exceeds digit limit")
    return int(val)


def _safe_json_loads(raw: object, *, expect: type) -> object:
    validated = _validate_json_text(raw)
    parsed = json.loads(
        validated,
        strict=True,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_json_constant,
        parse_float=_strict_parse_float,
        parse_int=_strict_parse_int,
    )
    if type(parsed) is not expect:
        raise ValueError("unexpected JSON root type")
    return parsed


# --- Bounded subprocess & timeout validation --------------------------------------------


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is int:
        if timeout <= 0 or timeout > _MAX_TIMEOUT_SEC:
            raise ValueError("timeout out of range")
        return float(timeout)
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > _MAX_TIMEOUT_SEC:
            raise ValueError("timeout must be finite and positive")
        return timeout
    raise ValueError("timeout must be exact int or float")


def _validate_args(args: object) -> list[str]:
    if type(args) is list:
        seq: list[object] | tuple[object, ...] = args
    elif type(args) is tuple:
        seq = args
    else:
        raise ValueError("command args must be a non-empty list or tuple")
    if not seq:
        raise ValueError("command args must be a non-empty list or tuple")
    out: list[str] = []
    for item in seq:
        if type(item) is not str or "\x00" in item:
            raise ValueError("command argument must be a NUL-free string")
        out.append(item)
    return out


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=0.2)
        return
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_bounded(
    args: list[str],
    timeout: float,
    *,
    text: bool = True,
    max_bytes: int | None = None,
    encoding: str = "utf-8",
    errors: str = "replace",
    env=None,
    cwd=None,
):
    cap = max_bytes if max_bytes is not None else (_MAX_CMD_OUTPUT_BYTES if text else _MAX_WALLPAPER_BYTES)
    if type(cap) is not int or cap <= 0:
        raise ValueError("max_bytes must be a positive int")
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            start_new_session=True,
            env=env,
            cwd=cwd,
        )
    except OSError:
        return None
    proc_stdout = proc.stdout
    proc_stderr = proc.stderr
    if proc_stdout is None or proc_stderr is None:
        _kill_and_reap(proc)
        if proc_stdout is not None:
            proc_stdout.close()
        if proc_stderr is not None:
            proc_stderr.close()
        return None
    deadline = time.monotonic() + timeout
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    total_bytes = 0
    overflow = False
    timed_out = False
    sel = selectors.DefaultSelector()
    try:
        os.set_blocking(proc_stdout.fileno(), False)
        os.set_blocking(proc_stderr.fileno(), False)
        sel.register(proc_stdout, selectors.EVENT_READ, data=0)
        sel.register(proc_stderr, selectors.EVENT_READ, data=1)
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _ in events:
                try:
                    chunk = os.read(key.fd, min(65536, cap - total_bytes + 1))
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                total_bytes += len(chunk)
                if total_bytes > cap:
                    overflow = True
                    break
                if key.data == 0:
                    out_chunks.append(chunk)
                else:
                    err_chunks.append(chunk)
            if overflow:
                break
    except OSError:
        _kill_and_reap(proc)
        proc_stdout.close()
        proc_stderr.close()
        return None
    except BaseException:
        _kill_and_reap(proc)
        proc_stdout.close()
        proc_stderr.close()
        raise
    finally:
        sel.close()
        if timed_out or overflow:
            _kill_and_reap(proc)
            proc_stdout.close()
            proc_stderr.close()
    if timed_out or overflow:
        return None
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            if proc.poll() is None:
                _kill_and_reap(proc)
                return None
            rc = proc.returncode
        else:
            rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _kill_and_reap(proc)
        return None
    finally:
        proc_stdout.close()
        proc_stderr.close()
    raw_out = b"".join(out_chunks)
    raw_err = b"".join(err_chunks)
    if text:
        return subprocess.CompletedProcess(
            args,
            rc,
            raw_out.decode(encoding, errors),
            raw_err.decode(encoding, errors),
        )
    return subprocess.CompletedProcess(args, rc, raw_out, raw_err)


def _no_local_adb() -> bool:
    return os.environ.get("STAYTURGID_NO_LOCAL_ADB") == "1"


def run(args, **kw):
    """Best-effort external command; never SIGKILL Termux:API clients."""
    timeout = _validate_timeout(kw.pop("timeout", CMD_TIMEOUT_SEC))
    argv = _validate_args(args)
    if kw.pop("shell", False):
        raise ValueError("shell=True is disallowed")
    if kw:
        text = kw.pop("text", True)
        if type(text) is not bool:
            raise ValueError("text must be a bool")
        max_bytes = kw.pop("max_bytes", None)
        encoding = kw.pop("encoding", "utf-8")
        errors = kw.pop("errors", "replace")
        env = kw.pop("env", None)
        cwd = kw.pop("cwd", None)
        if kw:
            raise ValueError("unsupported subprocess option(s): %s" % ", ".join(sorted(kw)))
        return _run_bounded(
            argv,
            timeout,
            text=text,
            max_bytes=max_bytes,
            encoding=encoding,
            errors=errors,
            env=env,
            cwd=cwd,
        )
    if tapi is not None and tapi.is_termux_api(argv):
        if tapi.is_fire_and_forget(argv):
            return tapi.run_ff(argv, timeout=min(timeout, 4.0))
        return tapi.run(argv, timeout=timeout)
    return _run_bounded(argv, timeout, text=True)


def out_of(args):
    r = run(args)
    if r is None or r.returncode != 0 or type(r.stdout) is not str:
        return ""
    return r.stdout.replace("\r", "").strip()


def adb_shell(*cmd):
    if _no_local_adb():
        return ""
    parts: list[str] = []
    for item in cmd:
        if type(item) is not str or "\x00" in item:
            return ""
        parts.append(item)
    if not sh.connect(timeout=5):
        return ""
    return out_of(["adb", "-s", "localhost:5555", "shell"] + parts)


def is_screen_on():
    """True when the device screen is awake/interactive (local adb)."""
    dump = adb_shell("dumpsys", "power")
    return "mWakefulness=Awake" in dump or "mIsInteractive: true" in dump


def dnd_or_sleep_quiet():
    if adb_shell("settings", "get", "global", "zen_mode") in ("1", "2", "3"):
        return True
    dump = adb_shell("dumpsys", "notification")
    for f in ("PRIORITY", "ALARMS", "NONE"):
        if "mInterruptionFilter=" + f in dump:
            return True
    return adb_shell("cmd", "audio", "get-ringer-mode") == "0"


def alerted_tiers():
    raw = _read(STATE_FILE)
    if not raw:
        return set()
    return {line.strip() for line in raw.split("\n") if line.strip()}


def mark_alerted(tier):
    tiers = alerted_tiers()
    key = str(tier)
    if key not in tiers:
        ordered = [t for t in _read(STATE_FILE).split("\n") if t.strip()]
        ordered.append(key)
        try:
            _write(STATE_FILE, "\n".join(ordered))
        except OSError:
            pass


def save_brightness():
    b = adb_shell("settings", "get", "system", "screen_brightness")
    try:
        _write(SAVED_BRIGHT_FILE, b)
    except OSError:
        pass


def restore_brightness():
    b = _read(SAVED_BRIGHT_FILE).replace("\r", "").strip()
    if b:
        run(["termux-brightness", b])


def wallpaper_backup_valid():
    try:
        magic = _read_prefix_bytes(WALLPAPER_BACKUP, 3, max_file_bytes=_MAX_WALLPAPER_BYTES)
    except OSError:
        return False
    return magic in (b"\x89PN", b"\xff\xd8\xff")


def backup_wallpaper_once():
    if _entry_exists(WALLPAPER_BACKUP):
        return
    if _no_local_adb():
        return
    if sh.connect(timeout=5):
        # exec-out keeps the image byte-exact
        rr = run(["adb", "-s", "localhost:5555", "exec-out", "cmd", "wallpaper", "get-image"], text=False)
        if rr is not None and rr.returncode == 0 and type(rr.stdout) is bytes:
            if 0 < len(rr.stdout) <= _MAX_WALLPAPER_BYTES and rr.stdout[:3] in (b"\x89PN", b"\xff\xd8\xff"):
                try:
                    _write_bytes(WALLPAPER_BACKUP, rr.stdout)
                except OSError:
                    pass
    if not wallpaper_backup_valid():
        _safe_unlink(WALLPAPER_BACKUP)


def restore_wallpaper():
    if wallpaper_backup_valid():
        run(["termux-wallpaper", "-f", WALLPAPER_BACKUP])


def clear_alert_state():
    if _safe_reg_exists(STATE_FILE):
        restore_wallpaper()
        restore_brightness()
        _rm(WALLPAPER_BACKUP, SAVED_BRIGHT_FILE, STATE_FILE)
    run(["termux-notification-remove", "stayturgid-batt"])


def on_power(batt, status=None):
    """True when a charger is attached, even if status is still NOT_CHARGING.

    Matches control/lib/battery_watch.on_charger: charge-limited phones (and some
    OEMs right after plug-in) report PLUGGED_AC/USB/WIRELESS with status
    NOT_CHARGING or briefly DISCHARGING. Alarms must clear on the plug itself.
    """
    st = status if status is not None else batt.get("status", "")
    plugged = batt.get("plugged", "UNPLUGGED") or "UNPLUGGED"
    return st in ("CHARGING", "FULL") or plugged not in ("UNPLUGGED", "")


def read_battery():
    """termux-battery-status as a dict, or {} on timeout/failure (Fire OS hangs)."""
    raw = out_of(["timeout", str(CMD_TIMEOUT_SEC), "termux-battery-status"])
    if not raw:
        return {}
    try:
        parsed = _safe_json_loads(raw, expect=dict)
    except ValueError:
        return {}
    return parsed if type(parsed) is dict else {}


def _read(path):
    try:
        return _read_bytes(path, max_bytes=_MAX_STATE_READ_BYTES).decode("utf-8", "replace").strip()
    except OSError:
        return ""


def _write(path, text):
    _write_bytes(path, (str(text) + "\n").encode("utf-8"))


def _rm(*paths):
    for p in paths:
        _safe_unlink(p)


def quiet_hours(now=None):
    h = (now or datetime.datetime.now()).hour
    return h >= QUIET_START_H or h < QUIET_END_H


def morning_after_sleep(now=None, hour=QUIET_END_H):
    """hour:00 on the morning that ends the current or next sleeping window (QuietMode.kt twin)."""
    now = now or datetime.datetime.now()
    day = now.date() if now.hour < QUIET_END_H else now.date() + datetime.timedelta(days=1)
    return datetime.datetime.combine(day, datetime.time(hour))


def quiet_until(now=None):
    """The quiet-mode deadline as a datetime, or None when audio alerts are on."""
    raw = _read(QUIET_UNTIL)
    if not raw or len(raw) > 20:
        return None
    try:
        until = datetime.datetime.fromtimestamp(int(raw))
    except (ValueError, OverflowError, OSError):
        return None
    return until if until > (now or datetime.datetime.now()) else None


def set_quiet(until):
    """Audio alerts off until `until` (a datetime): stop what is playing, flashlight off."""
    _write(QUIET_UNTIL, str(int(until.timestamp())))
    _log("QUIET until %s" % until.strftime("%Y-%m-%d %H:%M"))
    if not stop_sound():
        torch_off()
    run(["termux-notification-remove", "stayturgid-batt-night"])
    run(["termux-toast", "stayturgid: audio alerts off until %s" % until.strftime("%a %H:%M")])


def quiet_off():
    _rm(QUIET_UNTIL)
    _log("QUIET off")
    run(["termux-toast", "stayturgid: audio alerts back on"])


def drain_per_hour(now=None, window_min=120):
    """%/hour over the current discharge (last 2 h of battery.log); None if too little history."""
    now = now or datetime.datetime.now()
    try:
        raw = _read_tail_bytes(BATT_LOG, 32768).decode("utf-8", "replace")
    except OSError:
        return None
    lines = [line.rstrip("\r") for line in raw.split("\n")]
    samples = []
    for line in lines:
        m = _LOG_RE.match(line)
        if not m:
            continue
        if m.group(3) != "DISCHARGING":
            samples = []  # a charge starts a new discharge
            continue
        try:
            ts = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if (now - ts).total_seconds() <= window_min * 60:
            samples.append((ts, int(m.group(2))))
    if len(samples) < 2:
        return None
    hours = (samples[-1][0] - samples[0][0]).total_seconds() / 3600
    drop = samples[0][1] - samples[-1][1]
    if hours < 0.5 or drop < 1:
        return None
    return drop / hours


def write_status(batt, pct, status, rate):
    """One JSON line for the Mac hub (control/lib/battery_watch.py)."""
    raw_prev = _read(STATUS_JSON) or "{}"
    try:
        prev_obj = _safe_json_loads(raw_prev, expect=dict)
        prev = prev_obj if type(prev_obj) is dict else {}
    except ValueError:
        prev = {}
    prev_last = prev.get("last_charged")
    if type(prev_last) is not int:
        prev_last = None
    now = int(time.time())
    plugged = batt.get("plugged", "UNPLUGGED")
    powered = on_power(batt, status)
    eta_min = None
    if rate and not powered:
        eta_val = pct / rate * 60
        if math.isfinite(eta_val):
            eta_min = int(eta_val)
    st = {
        "ts": now,
        "pct": pct,
        "status": status,
        "plugged": plugged,
        "eta_min": eta_min,
        "last_charged": now if powered else prev_last,
        "quiet_until": int(q.timestamp()) if (q := quiet_until()) else None,
    }
    # Fuel-gauge fields termux-battery-status already fetched. The use sampler
    # reads them from this file instead of calling the API a second time.
    # current is BatteryManager's signed microamps; do not invert it here.
    for key in ("current", "current_average", "charge_counter", "energy", "temperature", "voltage"):
        if batt.get(key) is not None:
            st[key] = batt[key]
    try:
        _write(STATUS_JSON, json.dumps(st, allow_nan=False))
    except (OSError, ValueError):
        pass


def _self_cmd(*args):
    """Shell command line for a notification button that re-enters this script."""
    return " ".join([sys.executable, os.path.abspath(__file__)] + list(args))


def _sound_pid_mode():
    """(pid, mode) of the running player, or (None, None)."""
    try:
        pid_s, mode = _read(SOUND_PID).split()
        pid = int(pid_s)
        if pid <= 0:
            return None, None
        os.kill(pid, 0)
        return pid, mode
    except (ValueError, OSError):
        return None, None


def start_sound(secs, why, delay=0):
    """Detach a player: secs > 0 plays about that long; 0 loops until dismissed,
    plugged in, or quiet hours. It waits `delay` seconds first (stoppable meanwhile)."""
    if not _safe_reg_exists(SOUND_FILE):
        _log("no %s; sound skipped (%s)" % (SOUND_FILE, why))
        return False
    if why != "ring" and quiet_until():
        _log("quiet mode; sound skipped (%s)" % why)
        return False
    if _sound_pid_mode()[0]:
        _log("sound already playing; %s skipped" % why)
        return False
    _rm(SOUND_STOP)
    _log("SOUND %s (%s)" % ("loop" if secs <= 0 else "%ds" % secs, why))
    try:
        subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "sound", str(int(secs)), str(int(delay)), why],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return False
    return True


def agent_plays_sound():
    """True if the installed stayturgid-agent has the locate-sound receiver."""
    out = adb_shell("cmd", "package", "list", "packages", "--user", "0", "--show-versioncode", AGENT_PKG)
    m = re.search(r"^package:%s versionCode:(\d+)" % re.escape(AGENT_PKG), out, re.M)
    return bool(m) and int(m.group(1)) >= AGENT_SOUND_VERSION


def agent_sound(secs, force=False):
    """Have the agent play for `secs` more seconds (a lease renewal); 0 stops it. The agent
    refuses while its quiet mode lasts unless `force` (an explicit ring)."""
    run(
        [
            "am", "broadcast", "-a", AGENT_PKG + ".action.LOCATE_SOUND", "--ei", "secs", str(int(secs)),
            "--ez", "force", "true" if force else "false", "-n", AGENT_PKG + "/.LocateSoundReceiver",
        ]
    )  # fmt: skip


def torch_off():
    """End of a flashlight alarm: termux-torch off twice (an on/off pair can race), then the
    agent's check, which reads the real torch state through CameraManager (0.9.18+)."""
    run(["termux-torch", "off"])
    time.sleep(0.5)
    run(["termux-torch", "off"])
    for pkg in AGENT_PKGS:
        run(["am", "broadcast", "-a", AGENT_TORCH_OFF, "-p", pkg])


def stop_sound(dismiss=True):
    """Stop the player; dismissing a loop keeps it off until the next charge. True if one ran."""
    pid, mode = _sound_pid_mode()
    if not pid:
        return False
    _write(SOUND_STOP, "1")
    if dismiss and mode == "loop":
        _write(CONT_DISMISSED, "1")
    agent_sound(0)
    run(["termux-media-player", "stop"])
    torch_off()
    return True


def _force_audible(music=True):
    """DND off (and max media volume for termux-media-player) while the sound plays;
    returns the undo. The agent sets the alarm volume itself."""
    undo = []
    try:
        if music:
            raw_vol = out_of(["termux-volume"]) or "[]"
            streams_obj = _safe_json_loads(raw_vol, expect=list)
            streams = streams_obj if type(streams_obj) is list else []
        else:
            streams = []
        vol = next(s for s in streams if type(s) is dict and s.get("stream") == "music")
        run(["termux-volume", "music", str(vol["max_volume"])])
        undo.append(lambda v=str(vol["volume"]): run(["termux-volume", "music", v]))
    except (ValueError, StopIteration, KeyError, TypeError, AttributeError):
        pass
    zen = adb_shell("settings", "get", "global", "zen_mode")
    if zen in ZEN_TO_DND:
        adb_shell("cmd", "notification", "set_dnd", "off")
        undo.append(lambda m=ZEN_TO_DND[zen]: adb_shell("cmd", "notification", "set_dnd", m))
    return lambda: [u() for u in undo]


def sound_loop(secs, delay=0, why="ring"):
    """The detached player itself (`sound <secs> [delay] [why]`)."""
    _write(SOUND_PID, "%d %s" % (os.getpid(), "loop" if secs <= 0 else "timed"))
    restore = lambda: None  # noqa: E731
    agent = False
    wake = time.time() + delay
    try:
        while time.time() < wake and not _safe_reg_exists(SOUND_STOP):
            time.sleep(min(5.0, max(0.1, wake - time.time())))
        if _safe_reg_exists(SOUND_STOP):
            return
        # Battery alarms (not an explicit ring) stop as soon as power is connected,
        # without waiting for the next ~15 min boot-loop pass.
        if why != "ring" and on_power(read_battery()):
            _log("power connected; sound aborted (%s)" % why)
            return
        run(
            [
                "termux-notification", "--id", "stayturgid-batt-sound", "--priority", "max",
                "--title", "stayturgid: locate sound playing (%s)" % why,
                "--content", "Tap Stop sound once you have found the device.",
                "--button1", "Stop sound", "--button1-action", _self_cmd("stop-sound"),
            ]
        )  # fmt: skip
        agent = agent_plays_sound()
        restore = _force_audible(music=not agent)
        prev_screen_on = is_screen_on() if why == "ring" else False
        first_clip = True
        end = time.time() + secs
        while not _safe_reg_exists(SOUND_STOP):
            if secs > 0 and time.time() >= end:
                break
            if secs <= 0 and quiet_hours():
                break
            if why != "ring" and quiet_until():
                break
            if why != "ring" and on_power(read_battery()):
                _log("power connected; sound stopped (%s)" % why)
                break
            if why == "ring" and not first_clip:
                scr = is_screen_on()
                if scr and not prev_screen_on:
                    _log("screen turned on; sound stopped (%s)" % why)
                    break
                prev_screen_on = scr
            first_clip = False
            if agent:
                agent_sound(AGENT_LEASE_SEC, force=why == "ring")
            else:
                run(["termux-media-player", "play", SOUND_FILE])
                run(["termux-vibrate", "-f", "-d", str(int(SOUND_CLIP_SEC * 1000))])
            if why == "ring":
                until_next = time.time() + SOUND_CLIP_SEC
                stop_on_screen = False
                while time.time() < until_next and not _safe_reg_exists(SOUND_STOP):
                    scr = is_screen_on()
                    if scr and not prev_screen_on:
                        _log("screen turned on; sound stopped (%s)" % why)
                        stop_on_screen = True
                        break
                    prev_screen_on = scr
                    time.sleep(min(0.5, max(0.05, until_next - time.time())))
                if stop_on_screen:
                    break
            else:
                time.sleep(SOUND_CLIP_SEC)
    finally:
        if agent:
            agent_sound(0)
        run(["termux-media-player", "stop"])
        torch_off()
        restore()
        _rm(SOUND_PID, SOUND_STOP)
        run(["termux-notification-remove", "stayturgid-batt-sound"])


def evening_check(pct, rate, now=None):
    """18:55/19:55/20:55 warnings when the phone is predicted dead before 10:00 tomorrow."""
    now = now or datetime.datetime.now()
    today = now.strftime("%Y-%m-%d")
    if quiet_until(now):
        return
    done = _read(EVENING_DONE).split()
    if done[:1] != [today]:
        done = [today]
    for (h, m), secs in EVENING_SLOTS:
        slot = now.replace(hour=h, minute=m, second=0, microsecond=0)
        key = "%02d%02d" % (h, m)
        if key in done or not (slot - datetime.timedelta(minutes=20) <= now < slot + datetime.timedelta(minutes=5)):
            continue
        done.append(key)
        _write(EVENING_DONE, " ".join(done))
        dead_at = now + datetime.timedelta(hours=pct / (rate or IDLE_DRAIN_PER_H))
        deadline = (now + datetime.timedelta(days=1)).replace(
            hour=EVENING_DEADLINE_H, minute=0, second=0, microsecond=0
        )
        if dead_at >= deadline:
            _log("evening %s: ok until %s" % (key, dead_at.strftime("%a %H:%M")))
            continue
        _log("evening %s: predicted dead ~%s" % (key, dead_at.strftime("%a %H:%M")))
        start_sound(secs, "evening %s" % key, delay=max(0, (slot - now).total_seconds()))
        run(
            [
                "termux-notification", "--id", "stayturgid-batt-night", "--priority", "max",
                "--title", "stayturgid: battery %d%% — likely dead by ~%s" % (pct, dead_at.strftime("%H:%M")),
                "--content", "Plug in before bed.",
                "--button1", "Quiet until morning",
                "--button1-action", _self_cmd("quiet-morning"),
            ]
        )  # fmt: skip


def blink_screen_color(color, count, quiet):
    png = os.path.join(COLOR_DIR, "%s.png" % color)
    black = os.path.join(COLOR_DIR, "black.png")

    backup_wallpaper_once()
    use_wallpaper = _safe_reg_exists(png) and wallpaper_backup_valid()

    save_brightness()
    adb_shell("input", "keyevent", "KEYCODE_WAKEUP")

    if use_wallpaper:
        on_s, off_s = (0.18, 0.10) if quiet else (0.35, 0.20)
    else:
        on_s, off_s = (0.50, 0.30)

    for _ in range(count):
        run(["termux-brightness", "255"])
        if use_wallpaper:
            run(["termux-wallpaper", "-f", png])
        time.sleep(on_s)
        if use_wallpaper and _safe_reg_exists(black):
            run(["termux-wallpaper", "-f", black])
        run(["termux-brightness", "32"])
        time.sleep(off_s)

    if use_wallpaper:
        restore_wallpaper()
    restore_brightness()


def pulse_torch(n, quiet):
    try:
        _pulse_torch(n, quiet)
    finally:
        torch_off()


def _pulse_torch(n, quiet):
    if tapi is not None:
        if quiet:
            tapi.pulse_torch(1, on_s=0.06, off_s=0.0, torch_timeout=2.0)
            return
        tapi.pulse_torch(n, on_s=0.22, off_s=0.18, torch_timeout=2.0)
        return
    if quiet:
        run(["termux-torch", "on"])
        time.sleep(0.06)
        run(["termux-torch", "off"])
        return
    for _ in range(n):
        run(["termux-torch", "on"])
        time.sleep(0.22)
        run(["termux-torch", "off"])
        time.sleep(0.18)


def fire_tier_alert(tier, pct, quiet):
    color = TIER_COLOR.get(tier, "red")
    blinks = TIER_BLINKS.get(tier, 10 if tier <= 5 else 1)
    if tier in TIER_SOUND_SEC and not quiet_hours():
        start_sound(TIER_SOUND_SEC[tier], "battery %s%%" % pct)
    blink_screen_color(color, blinks, quiet)

    if tier <= 15:
        pulse_torch(1 if quiet else blinks, quiet)

    title = "⚠ stayturgid: battery %s%% (tier %d%%)" % (pct, tier)
    if not quiet:
        run(
            [
                "termux-notification",
                "--id",
                "stayturgid-batt",
                "--priority",
                "max",
                "--ongoing",
                "--title",
                title,
                "--content",
                "Not charging — remote access dies when this powers off. Plug in a charger.",
            ]
        )
        run(["termux-toast", "stayturgid: battery %s%% — plug in! (tier %d%%)" % (pct, tier)])
        run(["termux-vibrate", "-d", "400"])
    else:
        run(
            [
                "termux-notification",
                "--id",
                "stayturgid-batt",
                "--priority",
                "max",
                "--ongoing",
                "--alert-once",
                "--title",
                title,
                "--content",
                "Not charging — plug in. (quiet hours: screen/torch only)",
            ]
        )


def on_signal(_sig, _frm):
    restore_wallpaper()
    restore_brightness()
    sys.exit(130)


def main(argv=()):
    cmd = argv[0] if argv else ""
    if cmd == "sound":  # the detached player
        secs = int(argv[1]) if len(argv) > 1 else 0
        delay = int(argv[2]) if len(argv) > 2 else 0
        sound_loop(secs, delay, argv[3] if len(argv) > 3 else "ring")
        return 0
    if cmd == "ring":  # on demand (control/bin/ring_device.py): ignores quiet hours
        start_sound(int(argv[1]) if len(argv) > 1 else 60, "ring")
        return 0
    if cmd == "stop-sound":  # notification button: the flashlight goes off either way
        if not stop_sound():
            torch_off()
        return 0
    if cmd == "quiet-until":  # stayturgid-agent quiet buttons: epoch seconds
        set_quiet(datetime.datetime.fromtimestamp(int(argv[1])))
        return 0
    if cmd in ("quiet-morning", "skip-tonight"):  # evening notification; agents before 0.9.18
        set_quiet(morning_after_sleep())
        return 0
    if cmd == "quiet-off":  # stayturgid-agent "Turn audio alerts back on"
        quiet_off()
        return 0

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    # Prefer short timeout; on Fire, termux-battery-status has been observed to hang.
    batt = read_battery()
    if not batt:
        _log("termux-battery-status returned empty/invalid — skipping cycle")
        return 0
    pct_raw = batt.get("percentage")
    status = batt.get("status", "")
    if pct_raw is None or type(pct_raw) is bool:
        _log("no 'percentage' in battery JSON — skipping")
        return 0
    if type(pct_raw) is int:
        pct = pct_raw
    elif type(pct_raw) is float and math.isfinite(pct_raw):
        pct = int(pct_raw)
    elif type(pct_raw) is str and len(pct_raw) <= 20:
        try:
            pct = int(pct_raw)
        except ValueError:
            _log("invalid 'percentage' in battery JSON — skipping")
            return 0
    else:
        _log("invalid 'percentage' in battery JSON — skipping")
        return 0

    _log("pct=%s%% status=%s plugged=%s" % (pct, status, batt.get("plugged", "?")))

    powered = on_power(batt, status)
    rate = None if powered else drain_per_hour()
    write_status(batt, pct, status, rate)
    if powered:
        stop_sound(dismiss=False)
        _rm(CONT_DISMISSED)
    else:
        evening_check(pct, rate)

    if powered or pct > 30:
        clear_alert_state()
        return 0

    quiet = bool(quiet_until()) or dnd_or_sleep_quiet()

    applicable = [t for t in TIERS if pct <= t]
    if not applicable:
        return 0
    lowest = applicable[-1]

    if str(lowest) not in alerted_tiers():
        _log("FIRING tier=%d (pct=%d, quiet=%s)" % (lowest, pct, quiet))
        fire_tier_alert(lowest, pct, quiet)
        for t in applicable:
            mark_alerted(t)
    else:
        _log("tier=%d already alerted (pct=%d)" % (lowest, pct))

    if pct <= CONTINUOUS_PCT and not quiet_hours() and not _safe_reg_exists(CONT_DISMISSED):
        if not _sound_pid_mode()[0]:
            start_sound(0, "battery %d%%" % pct)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
