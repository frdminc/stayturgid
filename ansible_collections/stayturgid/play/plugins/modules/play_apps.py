#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: play_apps
short_description: Ensure Play apps are installed via apkeep/gplaycli + adb
description:
  - Downloads APKs on the control node (C(apkeep) or C(gplaycli)) and installs
    on a device with C(adb). Optionally spoofs C(com.android.vending) as installer.
  - Google Play downloads require credentials on the control node (env vars or
    gplaycli.conf); see C(docs/modules/play.md).
options:
  apps:
    description: Apps to ensure.
    type: list
    elements: dict
    required: true
    suboptions:
      id:
        type: str
        required: true
        description: Android package name (app id).
      apk_path:
        type: str
        required: false
        description: Use this APK instead of downloading.
  device:
    description: ADB target or fleet alias (resolved on control node).
    type: str
    default: localhost:5555
  state:
    description: Target state.
    type: str
    choices: [present, absent]
    default: present
  download_backend:
    description: Downloader when C(apk_path) is omitted.
    type: str
    choices: [apkeep, gplaycli, none]
    default: apkeep
  apkeep_source:
    description: C(apkeep -d) source when backend is apkeep.
    type: str
    default: apk-pure
  apkeep_options:
    description: C(apkeep -o) options (e.g. C(arch=arm64-v8a) for APKPure).
    type: str
    default: arch=arm64-v8a
  apkeep_bin:
    type: path
    default: apkeep
  gplaycli_bin:
    type: path
    default: control/tools/play/gplaycli.py
  gplaycli_config:
    type: str
    default: ""
  download_dir:
    description:
      - Persistent cache of downloaded APK/XAPK files, re-read across
        invocations by find_apk()/resolve_installable_apks() — not ephemeral
        scratch space, so it belongs outside /tmp (see tmpfile security
        audit, 2026-07-21).
    type: str
    default: ~/.cache/stayturgid/play-apps
  spoof_play_installer:
    description: Pass C(-i com.android.vending) to adb install.
    type: bool
    default: true
  installer_package:
    type: str
    default: com.android.vending
author:
  - stayturgid project
"""

EXAMPLES = r"""
- name: Install a Play app (apk-pure mirror)
  stayturgid.play.play_apps:
    device: stock-android-device
    apps:
      - id: com.google.android.apps.authenticator2
    download_backend: apkeep
    apkeep_source: apk-pure

- name: Install from a local APK
  stayturgid.play.play_apps:
    device: stock-android-device
    apps:
      - id: com.example.app
        apk_path: /tmp/com.example.app.apk
    download_backend: none
"""

RETURN = r"""
changed:
  type: bool
installed:
  type: list
  elements: str
removed:
  type: list
  elements: str
device_resolved:
  type: str
output:
  type: list
  elements: str
"""

import contextlib
import errno
import ipaddress
import math
import os
import re
import secrets
import selectors
import shlex
import signal
import stat
import subprocess
import time
import unicodedata
import zipfile
from typing import Any, Callable, Iterator, Optional, Sequence

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_resolve import (
    resolve_adb,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    resolve_timeout_bin,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    REDACTED as _REDACTED,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

DEFAULT_FAST_TIMEOUT = 30.0
DEFAULT_SLOW_TIMEOUT = 180.0
MAX_CMD_TIMEOUT = 600.0
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_OUTPUT_LIMIT_BYTES = 16 * 1024 * 1024
MAX_DEVICE_LEN = 260
MAX_VALUE_LEN = 4096
MAX_PATH_LEN = 4096
MAX_DIR_SCAN_ENTRIES = 10000
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_XAPK_BYTES = 1024 * 1024 * 1024
MAX_XAPK_ENTRIES = 64
MAX_XAPK_APK_ENTRIES = 32
MAX_XAPK_MEMBER_BYTES = 512 * 1024 * 1024
MAX_XAPK_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_XAPK_COMPRESSION_RATIO = 100
MAX_XAPK_RATIO_CHECK_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
_COPY_CHUNK_BYTES = 64 * 1024
_KILL_GRACE_SECONDS = 2.0
OVERSIZED_OUTPUT_MESSAGE = "[oversized output withheld]"

_IGNORED_DIR_FSYNC_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
        errno.EOPNOTSUPP,
    }
)

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_METACHARS = frozenset(";&|$`<>(){}'\"\\*?~!#%^=,")
_EXEC_METACHARS = frozenset(";&|$`<>(){}'\"\\*?~!#%^=,")

_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
_DEVICE_MDNS_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?\Z"
)
_DEVICE_IPV6_RE = re.compile(r"^\[([0-9A-Fa-f:]{2,45})\](?::([0-9]{1,5}))?\Z")
_DEVICE_USB_RE = re.compile(r"^usb:[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_OPTION_PAIR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*=[A-Za-z0-9_.:+/-]+$")
_INSTALL_USER_RE = re.compile(r"^(?:current|all|[0-9]{1,5})$")
_APK_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\.apk$")
_BARE_EXEC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")

_BASE_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "ADB_VENDOR_KEYS",
        "ADB_SERVER_SOCKET",
        "ANDROID_ADB_SERVER_PORT",
        "ANDROID_ADB_SERVER_ADDRESS",
    }
)
_GPLAYCLI_ENV_ALLOWLIST = _BASE_ENV_ALLOWLIST | frozenset({"GPLAYCLI_PYTHON"})

_REDACTED_FLAGS = frozenset({"-e", "-t", "--auth-token", "--oauth-token", "--token", "--password", "--api-key"})
_REDACTED_FLAG_PREFIXES = tuple(flag + "=" for flag in _REDACTED_FLAGS)

# ---------------------------------------------------------------------------
# Diagnostic sanitizer delegation (shared stayturgid.android_common.diag_redact)
# ---------------------------------------------------------------------------

_PLAY_CLI_FLAG_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])--(?:auth|oauth)[-_]token(?:=|[ \t]+)")
_APKEEP_T_RE = re.compile(r"(?:^|(?<=\s))-t(?:=|[ \t]+)")


def _consume_cli_arg_span(text: str, pos: int) -> int:
    n = len(text)
    if pos >= n:
        return pos
    if text[pos] in ('"', "'"):
        quote = text[pos]
        i = pos + 1
        while i < n:
            ch = text[i]
            if ch == "\n":
                return i
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                return i + 1
            i += 1
        return n
    i = pos
    while i < n and not text[i].isspace() and text[i] not in "\"';,)":
        i += 1
    return i


def _scrub_regex_flag_values(text: str, pattern: re.Pattern[str]) -> str:
    parts: list[str] = []
    cursor = 0
    n = len(text)
    for m in pattern.finditer(text):
        val_start = m.end()
        if val_start < cursor or val_start >= n:
            continue
        if text[val_start] == "-":
            continue
        val_end = _consume_cli_arg_span(text, val_start)
        if val_end <= val_start:
            continue
        val = text[val_start:val_end]
        if val == _REDACTED:
            continue
        parts.append(text[cursor:val_start])
        parts.append(_REDACTED)
        cursor = val_end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


def _scrub_play_cli_flags(text: str) -> str:
    low = text.lower()
    if "--auth" in low or "--oauth" in low:
        text = _scrub_regex_flag_values(text, _PLAY_CLI_FLAG_RE)
    if "apkeep" in low and "-t" in low:
        text = _scrub_regex_flag_values(text, _APKEEP_T_RE)
    return text


def _exceeds_output_bytes(value: object, limit: int = MAX_OUTPUT_BYTES) -> bool:
    if isinstance(value, (bytes, bytearray)):
        return len(value) > limit
    if isinstance(value, memoryview):
        try:
            return value.nbytes > limit
        except (ValueError, BufferError):
            return False
    if isinstance(value, str):
        return len(value) > limit or len(value.encode("utf-8", errors="replace")) > limit
    return False


def sanitize_diagnostic(
    text: Any,
    *,
    max_len: int | None = None,
    single_line: bool = False,
) -> str:
    """Delegate diagnostic scrubbing and secret redaction to shared ``diag_redact``."""
    if _exceeds_output_bytes(text, MAX_OUTPUT_BYTES):
        return OVERSIZED_OUTPUT_MESSAGE
    prepared: Any = text
    if isinstance(text, (bytes, bytearray, memoryview)):
        try:
            raw_bytes = bytes(text)
        except (ValueError, TypeError, BufferError):
            return "<unprintable>"
        low_bytes = raw_bytes.lower()
        if b"--auth" in low_bytes or b"--oauth" in low_bytes or (b"apkeep" in low_bytes and b"-t" in low_bytes):
            prepared = raw_bytes.decode("utf-8", errors="replace")
    if isinstance(prepared, str):
        prepared = _scrub_play_cli_flags(prepared)
    return _shared_sanitize_diagnostic(prepared, max_len=max_len, single_line=single_line)


# ---------------------------------------------------------------------------
# Strict input validation helpers
# ---------------------------------------------------------------------------


def _has_unsafe_chars(value: str) -> bool:
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def _validate_text(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int = MAX_VALUE_LEN,
) -> str:
    if type(value) is not str:
        raise ValueError("%s must be an exact str" % label)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (label, max_len))
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % label)
    if _has_unsafe_chars(value):
        raise ValueError("%s contains disallowed control or escape characters" % label)
    return value


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is int:
        val = float(timeout)
    elif type(timeout) is float:
        val = timeout
    else:
        raise ValueError("timeout must be an exact int or float")
    if not math.isfinite(val) or val <= 0.0 or val > MAX_CMD_TIMEOUT:
        raise ValueError("timeout must be finite and within (0, %s]" % MAX_CMD_TIMEOUT)
    return val


def _validate_max_output_bytes(max_output_bytes: object) -> int:
    if type(max_output_bytes) is not int:
        raise ValueError("max_output_bytes must be an exact int")
    if max_output_bytes <= 0 or max_output_bytes > MAX_OUTPUT_LIMIT_BYTES:
        raise ValueError("max_output_bytes must be within [1, %d]" % MAX_OUTPUT_LIMIT_BYTES)
    return max_output_bytes


def _validated_home() -> str:
    home = os.environ.get("HOME")
    if type(home) is not str or not home:
        raise ValueError("HOME must be set to an absolute control-free exact str path")
    if len(home) > MAX_PATH_LEN or _has_unsafe_chars(home) or not os.path.isabs(home):
        raise ValueError("HOME must be an absolute control-free exact str path")
    if ".." in home.split("/"):
        raise ValueError("HOME must not contain '..' path traversal")
    return home


def _safe_expanduser(path: str) -> str:
    if path == "~":
        return _validated_home()
    if path.startswith("~/"):
        return os.path.join(_validated_home(), path[2:])
    if path.startswith("~"):
        raise ValueError("user-specific tilde expansion is not allowed")
    return path


def _validate_package(pkg: object, label: str = "package") -> str:
    text = _validate_text(pkg, label, max_len=255)
    if text.startswith("-") or not _PKG_RE.match(text):
        raise ValueError("invalid %s name" % label)
    return text


def _is_valid_dns_hostname(host: str) -> bool:
    if not host or ".." in host or host.startswith("."):
        return False
    host_without_dot = host[:-1] if host.endswith(".") else host
    if not host_without_dot or len(host_without_dot) > 253:
        return False
    labels = host_without_dot.split(".")
    if not all(_DNS_LABEL_RE.match(lbl) for lbl in labels):
        return False
    # Reject numeric-only rightmost labels (catches trailing-dot IPv4 like 100.101.1.2. and 999.999.999.999.).
    if labels[-1].isdigit():
        return False
    return True


def _validate_device(device: object) -> str:
    text = _validate_text(device, "device", max_len=MAX_DEVICE_LEN)
    if text.startswith("-") or text != text.strip() or ".." in text or "/" in text or "\\" in text:
        raise ValueError("invalid adb device target")
    if len(text) <= 255 and _DEVICE_MDNS_RE.match(text):
        return text
    if any(ch in _SHELL_METACHARS for ch in text):
        raise ValueError("adb device target contains disallowed shell metacharacters")
    if _DEVICE_USB_RE.match(text):
        return text
    m_v6 = _DEVICE_IPV6_RE.match(text)
    if m_v6:
        try:
            ipaddress.IPv6Address(m_v6.group(1))
        except ValueError as exc:
            raise ValueError("invalid adb IPv6 device target") from exc
        port_s = m_v6.group(2)
        if port_s is not None and (not _PORT_RE.match(port_s) or int(port_s) > 65535):
            raise ValueError("invalid adb device port")
        return text
    if ":" in text:
        host, _sep, port = text.rpartition(":")
        if not _PORT_RE.match(port) or int(port) > 65535:
            raise ValueError("invalid adb device port")
        try:
            ipaddress.IPv4Address(host)
            return text
        except ValueError:
            pass
        if _is_valid_dns_hostname(host):
            return text
        raise ValueError("invalid adb device target")
    if text.endswith("."):
        if _is_valid_dns_hostname(text):
            return text
        raise ValueError("invalid adb device target")
    if len(text) <= 255 and _DEVICE_STANDARD_RE.match(text):
        return text
    raise ValueError("invalid adb device target")


def _validate_executable(bin_path: object, label: str = "executable") -> str:
    text = _validate_text(bin_path, label, max_len=MAX_PATH_LEN)
    if text.startswith("-"):
        raise ValueError("%s must not start with '-'" % label)
    if any(ch in _EXEC_METACHARS for ch in text):
        raise ValueError("%s contains disallowed shell metacharacters" % label)
    if "/" in text:
        parts = text.split("/")
        if ".." in parts:
            raise ValueError("%s must not contain '..' path traversal" % label)
    elif not _BARE_EXEC_RE.match(text):
        raise ValueError("invalid %s name" % label)
    return text


def _validate_path(
    path: object,
    label: str = "path",
    *,
    allow_empty: bool = False,
    allow_tilde: bool = False,
    reject_traversal: bool = True,
) -> str:
    text = _validate_text(path, label, allow_empty=allow_empty, max_len=MAX_PATH_LEN)
    if not text:
        return ""
    if text.startswith("-"):
        raise ValueError("%s must not start with '-'" % label)
    if reject_traversal and ".." in text.split("/"):
        raise ValueError("%s must not contain '..' path traversal" % label)
    if allow_tilde:
        text = _safe_expanduser(text)
    elif text.startswith("~"):
        raise ValueError("%s must not use tilde expansion" % label)
    return text


def _validate_apkeep_source(source: object) -> str:
    text = _validate_text(source, "apkeep_source", max_len=64)
    if text.startswith("-") or not _SOURCE_RE.match(text):
        raise ValueError("invalid apkeep_source")
    return text


def _validate_apkeep_options(options: object) -> str:
    text = _validate_text(options, "apkeep_options", allow_empty=True, max_len=512).strip()
    if not text:
        return ""
    if text.startswith("-"):
        raise ValueError("apkeep_options must not start with '-'")
    for item in text.split(","):
        if not item or not _OPTION_PAIR_RE.match(item):
            raise ValueError("invalid apkeep_options entry")
    return text


def _validate_install_user(user: object) -> str:
    text = _validate_text(user, "install_user", max_len=16)
    if text.startswith("-") or not _INSTALL_USER_RE.match(text):
        raise ValueError("invalid install_user")
    return text


def _validate_apkeep_arg(value: object, label: str) -> str:
    text = _validate_text(value, label, max_len=MAX_VALUE_LEN)
    if text.startswith("-"):
        raise ValueError("%s must not start with '-'" % label)
    if any(ch.isspace() for ch in text):
        raise ValueError("%s must not contain whitespace" % label)
    return text


def _validate_cmd(cmd: object) -> list[str]:
    if not isinstance(cmd, (list, tuple)) or not cmd:
        raise ValueError("command must be a non-empty list or tuple")
    out: list[str] = []
    for idx, arg in enumerate(cmd):
        if idx == 0:
            out.append(_validate_executable(arg, "command executable"))
        else:
            out.append(_validate_text(arg, "command argument", allow_empty=True, max_len=MAX_VALUE_LEN))
    return out


# ---------------------------------------------------------------------------
# Safe filesystem I/O (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, atomic writes)
# ---------------------------------------------------------------------------


def _fsync_dir(dir_path: str) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC
    try:
        dir_fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno in _IGNORED_DIR_FSYNC_ERRNOS:
            return
        raise
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno in _IGNORED_DIR_FSYNC_ERRNOS:
            return
        raise
    finally:
        os.close(dir_fd)


def _open_regular_readonly(path: str, *, max_bytes: int = MAX_FILE_BYTES) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("expected regular file: %s" % sanitize_diagnostic(path))
        if st.st_size > max_bytes:
            raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_regular_file(path: str, *, max_bytes: int = MAX_FILE_BYTES) -> None:
    fd = _open_regular_readonly(path, max_bytes=max_bytes)
    os.close(fd)


def _read_regular_bytes(path: str, *, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    fd = _open_regular_readonly(path, max_bytes=max_bytes)
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_text_utf8(path: str, *, max_bytes: int = MAX_CONFIG_BYTES) -> str:
    data = _read_regular_bytes(path, max_bytes=max_bytes)
    text = data.decode("utf-8", errors="strict")
    if any(unicodedata.category(ch) == "Cs" for ch in text):
        raise ValueError("file contains invalid lone surrogate code points")
    return text


def _atomic_write_stream(
    dest_path: str,
    src_obj: Any,
    *,
    max_member_bytes: int,
    total_written_before: int,
    max_total_bytes: int,
    compress_size: int,
    mode: int = 0o600,
) -> int:
    parent = os.path.dirname(os.path.abspath(dest_path)) or "."
    tmp_fd = -1
    tmp_path = ""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        for _ in range(32):
            candidate = os.path.join(parent, ".tmp-%s-%s" % (os.getpid(), secrets.token_hex(8)))
            try:
                tmp_fd = os.open(candidate, flags, mode)
                tmp_path = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd < 0:
            raise OSError(errno.EEXIST, "could not create temporary file")

        written = 0
        while True:
            chunk = src_obj.read(_COPY_CHUNK_BYTES)
            if not chunk:
                break
            written += len(chunk)
            if written > max_member_bytes:
                raise ValueError("XAPK member exceeds max uncompressed size (%d bytes)" % max_member_bytes)
            if total_written_before + written > max_total_bytes:
                raise ValueError("XAPK total extracted size exceeds limit (%d bytes)" % max_total_bytes)
            if written > MAX_XAPK_RATIO_CHECK_BYTES:
                if compress_size <= 0 or written > compress_size * MAX_XAPK_COMPRESSION_RATIO:
                    raise ValueError("XAPK member compression ratio exceeds safety limit")
            view = memoryview(chunk)
            while view:
                count = os.write(tmp_fd, view)
                view = view[count:]

        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_path, dest_path)
        tmp_path = ""
        _fsync_dir(parent)
        return written
    finally:
        if tmp_fd >= 0:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Subprocess safety helpers (env allowlist, bounded capture, killpg)
# ---------------------------------------------------------------------------


def _build_safe_env(allowlist: frozenset[str] = _BASE_ENV_ALLOWLIST) -> dict[str, str]:
    safe: dict[str, str] = {}
    for key in allowlist:
        val = os.environ.get(key)
        if type(val) is not str:
            continue
        if _has_unsafe_chars(val):
            continue
        if key == "HOME" and (not os.path.isabs(val) or ".." in val.split("/")):
            continue
        safe[key] = val
    return safe


@contextlib.contextmanager
def _scoped_env(allowlist: frozenset[str]) -> Iterator[None]:
    safe = _build_safe_env(allowlist)
    original = dict(os.environ)
    os.environ.clear()
    os.environ.update(safe)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(original)


def _kill_process_group(pid: object, sig: int) -> bool:
    if type(pid) is not int or pid <= 1:
        return False
    if hasattr(os, "getpgrp") and pid == os.getpgrp():
        return False
    try:
        os.killpg(pid, sig)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        return False


def _stop_process_group(proc: subprocess.Popen[bytes], grace_seconds: float = _KILL_GRACE_SECONDS) -> None:
    pid = proc.pid
    if type(pid) is int and pid > 1:
        _kill_process_group(pid, signal.SIGTERM)
        deadline = time.monotonic() + grace_seconds
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return
            except PermissionError:
                break
            time.sleep(0.05)
        if proc.poll() is None:
            _kill_process_group(pid, signal.SIGKILL)
    try:
        proc.wait(timeout=grace_seconds)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _decode_stream_bytes(data: bytes) -> str:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
    return sanitize_diagnostic(text)


def _redact_cmd_summary(cmd: Sequence[str]) -> str:
    if not cmd:
        return ""
    name = os.path.basename(cmd[0])
    out = [sanitize_diagnostic(name)]
    skip_next = False
    for arg in cmd[1:]:
        if skip_next:
            out.append(_REDACTED)
            skip_next = False
            continue
        if arg in _REDACTED_FLAGS:
            out.append(arg)
            skip_next = True
            continue
        if arg.startswith(_REDACTED_FLAG_PREFIXES):
            flag, _sep, _val = arg.partition("=")
            out.append(flag + "=" + _REDACTED)
            continue
        if arg.startswith(("-t", "-e")) and len(arg) > 2:
            out.append(arg[:2] + _REDACTED)
            continue
        out.append(sanitize_diagnostic(arg))
    return " ".join(out)


def _run_subprocess_bounded(
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_FAST_TIMEOUT,
    env_allowlist: frozenset[str] = _BASE_ENV_ALLOWLIST,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    validated = _validate_cmd(cmd)
    valid_timeout = _validate_timeout(timeout)
    valid_limit = _validate_max_output_bytes(max_output_bytes)
    safe_env = _build_safe_env(env_allowlist)

    proc = subprocess.Popen(
        validated,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=safe_env,
    )
    buffers: dict[str, bytearray] = {"out": bytearray(), "err": bytearray()}
    oversized: dict[str, bool] = {"out": False, "err": False}
    discarded: dict[str, int] = {"out": 0, "err": 0}
    hard_discard_cap = valid_limit * 4
    timed_out = False
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "out")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "err")

        deadline = time.monotonic() + valid_timeout
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _mask in events:
                stream = key.fileobj
                tag = str(key.data)
                fd = stream if isinstance(stream, int) else stream.fileno()
                try:
                    chunk = os.read(fd, _COPY_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(stream)
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                buf = buffers[tag]
                if oversized[tag]:
                    discarded[tag] += len(chunk)
                elif len(buf) + len(chunk) > valid_limit:
                    oversized[tag] = True
                    discarded[tag] += len(buf) + len(chunk) - valid_limit
                    buf.clear()
                else:
                    buf.extend(chunk)
                if discarded[tag] > hard_discard_cap:
                    timed_out = False
                    _stop_process_group(proc)
                    sel.unregister(stream)
                    break

        if timed_out:
            _stop_process_group(proc)
            rc = 124
        else:
            remaining = max(0.1, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _stop_process_group(proc)
                rc = 124
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        if proc.poll() is None:
            _stop_process_group(proc)

    out_text = OVERSIZED_OUTPUT_MESSAGE if oversized["out"] else _decode_stream_bytes(bytes(buffers["out"]))
    err_text = OVERSIZED_OUTPUT_MESSAGE if oversized["err"] else _decode_stream_bytes(bytes(buffers["err"]))
    if timed_out:
        msg = "command timed out after %ss: %s" % (valid_timeout, _redact_cmd_summary(validated))
        err_text = (err_text + "\n" if err_text else "") + msg
    return rc, out_text, err_text


def _bound_and_sanitize_text(text: Any, max_output_bytes: int) -> str:
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > max_output_bytes:
            return OVERSIZED_OUTPUT_MESSAGE
        raw = bytes(text)
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            decoded = raw.decode("utf-8", errors="replace")
        return sanitize_diagnostic(decoded)
    if isinstance(text, memoryview):
        try:
            if text.nbytes > max_output_bytes:
                return OVERSIZED_OUTPUT_MESSAGE
            raw = text.tobytes()
        except (ValueError, TypeError, BufferError):
            return "<unprintable>"
        if len(raw) > max_output_bytes:
            return OVERSIZED_OUTPUT_MESSAGE
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            decoded = raw.decode("utf-8", errors="replace")
        return sanitize_diagnostic(decoded)
    if not isinstance(text, str):
        try:
            text = str(text)
        except Exception:
            return "<unprintable>"
    if _exceeds_output_bytes(text, max_output_bytes):
        return OVERSIZED_OUTPUT_MESSAGE
    return sanitize_diagnostic(text)


def _safe_adb_runner(module: Any) -> Callable[..., tuple[int, str, str]]:
    def _runner(cmd: Sequence[str], *args: Any, **kwargs: Any) -> tuple[int, str, str]:
        validated = _validate_cmd(cmd)
        with _scoped_env(_BASE_ENV_ALLOWLIST):
            rc, out, err = module.run_command(validated, *args, **kwargs)
        if type(rc) is not int:
            return 1, "", "run_command returned non-integer exit code"
        err_str = _bound_and_sanitize_text(err, MAX_OUTPUT_BYTES)
        if isinstance(out, bytes):
            if len(out) > MAX_OUTPUT_BYTES:
                return 1, "", err_str or OVERSIZED_OUTPUT_MESSAGE
            out_str = out.decode("utf-8", errors="replace")
        elif isinstance(out, str):
            if _exceeds_output_bytes(out, MAX_OUTPUT_BYTES):
                return 1, "", err_str or OVERSIZED_OUTPUT_MESSAGE
            out_str = out
        else:
            out_str = ""
        return rc, out_str, err_str

    return _runner


def _extract_cmd_credential_values(cmd: Sequence[str]) -> list[str]:
    values: list[str] = []
    cred_flags = frozenset({"-t", "--auth-token", "--oauth-token", "--token", "--password", "--api-key"})
    cred_prefixes = tuple(flag + "=" for flag in cred_flags)
    grab_next = False
    for arg in cmd[1:]:
        if grab_next:
            grab_next = False
            if len(arg) >= 4 and arg != _REDACTED:
                values.append(arg)
            continue
        if arg in cred_flags:
            grab_next = True
            continue
        if arg.startswith(cred_prefixes):
            _flag, _sep, val = arg.partition("=")
            if len(val) >= 4 and val != _REDACTED:
                values.append(val)
            continue
        if arg.startswith("-t") and len(arg) >= 6:
            val = arg[2:]
            if val != _REDACTED:
                values.append(val)
    return values


def _scrub_known_values(text: str, values: Sequence[str]) -> str:
    if not text or not values or text == OVERSIZED_OUTPUT_MESSAGE:
        return text
    scrubbed = text
    for val in values:
        if val in scrubbed:
            scrubbed = scrubbed.replace(val, _REDACTED)
    return sanitize_diagnostic(scrubbed) if scrubbed != text else text


def run_cmd(
    module: Any,
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_FAST_TIMEOUT,
    env_allowlist: frozenset[str] = _BASE_ENV_ALLOWLIST,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> tuple[int, str]:
    validated = _validate_cmd(cmd)
    valid_timeout = _validate_timeout(timeout)
    valid_limit = _validate_max_output_bytes(max_output_bytes)
    cmd_creds = _extract_cmd_credential_values(validated)

    if module is None:
        rc, out, err = _run_subprocess_bounded(
            validated,
            timeout=valid_timeout,
            env_allowlist=env_allowlist,
            max_output_bytes=valid_limit,
        )
        text = ((out or "") + ("\n" + err if err else "")).strip()
        return rc, _scrub_known_values(sanitize_diagnostic(text), cmd_creds)

    get_bin_path_fn = getattr(module, "get_bin_path", None)
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)
    exec_cmd = list(validated)
    if timeout_bin is not None:
        validated_timeout_bin = _validate_executable(timeout_bin, "timeout binary")
        if os.path.isabs(validated_timeout_bin) and exec_cmd[0] != validated_timeout_bin:
            exec_cmd = [validated_timeout_bin, str(max(1, math.ceil(valid_timeout)))] + exec_cmd

    with _scoped_env(env_allowlist):
        rc, out, err = module.run_command(exec_cmd)

    if type(rc) is not int:
        raise ValueError("run_command returned non-integer exit code")

    out_s = _bound_and_sanitize_text(out, valid_limit)
    err_s = _bound_and_sanitize_text(err, valid_limit)
    if rc == 124:
        timeout_msg = "command timed out after %ss: %s" % (valid_timeout, _redact_cmd_summary(validated))
        err_s = (err_s + "\n" if err_s else "") + timeout_msg
    text = ((out_s or "") + ("\n" + err_s if err_s else "")).strip()
    return rc, _scrub_known_values(sanitize_diagnostic(text), cmd_creds)


# ---------------------------------------------------------------------------
# Module logic (preserved signatures, return shapes, check-mode semantics)
# ---------------------------------------------------------------------------


def package_installed(module: Any, device: str, pkg: str) -> bool:
    valid_device = _validate_device(device)
    valid_pkg = _validate_package(pkg)
    rc, out = run_cmd(
        module,
        [
            "adb",
            "-s",
            valid_device,
            "shell",
            "pm",
            "list",
            "packages",
            "--user",
            shlex.quote("0"),
            shlex.quote(valid_pkg),
        ],
        timeout=DEFAULT_FAST_TIMEOUT,
    )
    if rc != 0:
        return False
    target = "package:%s" % valid_pkg
    return any(line.strip() == target for line in (out or "").splitlines())


def _safe_walk_regular_files(root_dir: str, suffix: str) -> list[tuple[float, str]]:
    """List regular non-symlink files matching suffix under root_dir, bounded."""
    matches: list[tuple[float, str]] = []
    if not os.path.isdir(root_dir):
        return matches
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            scanned += 1
            if scanned > MAX_DIR_SCAN_ENTRIES:
                return matches
            if not name.endswith(suffix):
                continue
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            matches.append((st.st_mtime, full))
    return matches


def find_apk(download_dir: str, pkg: str) -> Optional[str]:
    valid_dir = _validate_path(download_dir, "download_dir", allow_tilde=True)
    valid_pkg = _validate_package(pkg)
    entries = _safe_walk_regular_files(valid_dir, ".apk")
    if not entries:
        return None
    entries.sort(key=lambda item: (0 if os.path.basename(item[1]).startswith(valid_pkg) else 1, -item[0], item[1]))
    return entries[0][1]


def find_split_apks(download_dir: str, pkg: str) -> list[str]:
    """Return ordered APK paths for a split set (base first), or [].

    apkeep -o split_apk=true writes under download_dir/<pkg>/*.apk.
    """
    valid_dir = _validate_path(download_dir, "download_dir", allow_tilde=True)
    valid_pkg = _validate_package(pkg)
    split_dir = os.path.join(valid_dir, valid_pkg)
    if os.path.islink(split_dir) or not os.path.isdir(split_dir):
        return []
    root_real = os.path.realpath(valid_dir)
    split_real = os.path.realpath(split_dir)
    if os.path.commonpath([root_real, split_real]) != root_real:
        raise ValueError("split_dir escapes download_dir")
    apks: list[str] = []
    with os.scandir(split_dir) as it:
        for idx, entry in enumerate(it):
            if idx >= MAX_DIR_SCAN_ENTRIES:
                break
            if not entry.name.endswith(".apk"):
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            apks.append(entry.path)
    apks.sort(key=lambda p: (0 if os.path.basename(p) == "%s.apk" % valid_pkg else 1, p))
    return apks if len(apks) >= 2 else []


def _validate_xapk_member(info: zipfile.ZipInfo, seen_basenames: set[str]) -> str:
    name = info.filename
    if type(name) is not str or not name or _has_unsafe_chars(name):
        raise ValueError("unsafe XAPK member filename")
    if info.is_dir():
        raise ValueError("XAPK APK member must not be a directory")
    if info.flag_bits & 0x1:
        raise ValueError("encrypted XAPK entries are not allowed")
    mode = (info.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        raise ValueError("symlink XAPK entries are not allowed")
    if "\\" in name or name.startswith("/") or ":" in name:
        raise ValueError("unsafe XAPK member path")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("XAPK member path contains traversal or empty segment")
    base = parts[-1]
    if base.startswith("-") or not _APK_BASENAME_RE.match(base):
        raise ValueError("invalid XAPK APK member basename")
    if base in seen_basenames:
        raise ValueError("duplicate APK basename in XAPK archive")
    if info.file_size < 0 or info.file_size > MAX_XAPK_MEMBER_BYTES:
        raise ValueError("XAPK member size exceeds safety limit")
    seen_basenames.add(base)
    return base


def extract_xapk(xapk_path: str, dest_dir: str) -> list[str]:
    """APKPure often ships .xapk (zip); extract all APKs safely for install-multiple."""
    valid_xapk = _validate_path(xapk_path, "xapk_path", allow_tilde=True)
    valid_dest = _validate_path(dest_dir, "dest_dir", allow_tilde=True)
    os.makedirs(valid_dest, mode=0o700, exist_ok=True)
    dest_real = os.path.realpath(valid_dest)

    fd = _open_regular_readonly(valid_xapk, max_bytes=MAX_XAPK_BYTES)
    with os.fdopen(fd, "rb") as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_XAPK_ENTRIES:
                raise ValueError("XAPK contains too many entries (%d)" % len(infos))
            apk_infos = [info for info in infos if info.filename.endswith(".apk")]
            if not apk_infos:
                return []
            if len(apk_infos) > MAX_XAPK_APK_ENTRIES:
                raise ValueError("XAPK contains too many APK entries (%d)" % len(apk_infos))

            seen_basenames: set[str] = set()
            planned: list[tuple[zipfile.ZipInfo, str, str]] = []
            declared_total = 0
            for info in apk_infos:
                base = _validate_xapk_member(info, seen_basenames)
                declared_total += info.file_size
                if declared_total > MAX_XAPK_TOTAL_BYTES:
                    raise ValueError("XAPK declared total size exceeds limit")
                out_path = os.path.join(valid_dest, base)
                out_real = os.path.realpath(out_path)
                if os.path.commonpath([dest_real, out_real]) != dest_real:
                    raise ValueError("XAPK extraction path escapes destination directory")
                planned.append((info, base, out_path))

            out_paths: list[str] = []
            total_written = 0
            for info, _base, out_path in planned:
                with zf.open(info, "r") as src:
                    written = _atomic_write_stream(
                        out_path,
                        src,
                        max_member_bytes=MAX_XAPK_MEMBER_BYTES,
                        total_written_before=total_written,
                        max_total_bytes=MAX_XAPK_TOTAL_BYTES,
                        compress_size=info.compress_size,
                    )
                total_written += written
                out_paths.append(out_path)

            out_paths.sort(key=lambda p: (0 if "base" in os.path.basename(p).lower() else 1, p))
            return out_paths


def resolve_installable_apks(download_dir: str, pkg: str) -> list[str]:
    """Return a list of APK paths (length 1 = single, >1 = splits)."""
    valid_dir = _validate_path(download_dir, "download_dir", allow_tilde=True)
    valid_pkg = _validate_package(pkg)
    splits = find_split_apks(valid_dir, valid_pkg)
    if splits:
        return splits
    xapks = _safe_walk_regular_files(valid_dir, ".xapk")
    xapks.sort(key=lambda item: (0 if os.path.basename(item[1]).startswith(valid_pkg) else 1, -item[0], item[1]))
    for _mtime, xapk in xapks:
        extracted = extract_xapk(xapk, valid_dir)
        if extracted:
            return extracted
    apk = find_apk(valid_dir, valid_pkg)
    return [apk] if apk else []


def resolve_installable_apk(download_dir: str, pkg: str) -> Optional[str]:
    """Back-compat: first installable APK path, or None."""
    apks = resolve_installable_apks(download_dir, pkg)
    return apks[0] if apks else None


def apkeep_auth_args(module: Any) -> list[str]:
    args: list[str] = []
    email = os.environ.get("GPLAY_EMAIL", "")
    aas = os.environ.get("GPLAY_AAS_TOKEN", "")
    auth = os.environ.get("GPLAY_AUTH_TOKEN", "")
    oauth = os.environ.get("GPLAY_OAUTH_TOKEN", "")
    if email:
        args.extend(["-e", _validate_apkeep_arg(email, "GPLAY_EMAIL")])
    if aas:
        args.extend(["-t", _validate_apkeep_arg(aas, "GPLAY_AAS_TOKEN")])
    if auth:
        args.extend(["--auth-token", _validate_apkeep_arg(auth, "GPLAY_AUTH_TOKEN")])
    if oauth:
        args.extend(["--oauth-token", _validate_apkeep_arg(oauth, "GPLAY_OAUTH_TOKEN")])
    if module.params.get("apkeep_accept_tos"):
        args.append("--accept-tos")
    return args


def download_apkeep(module: Any, pkg: str, dest: str) -> tuple[int, str]:
    valid_pkg = _validate_package(pkg)
    valid_dest = _validate_path(dest, "download_dir", allow_tilde=True)
    apkeep_bin = _validate_executable(module.params["apkeep_bin"], "apkeep_bin")
    apkeep_source = _validate_apkeep_source(module.params["apkeep_source"])
    opts = _validate_apkeep_options(module.params.get("apkeep_options", ""))
    os.makedirs(valid_dest, mode=0o700, exist_ok=True)
    active_creds = [
        val
        for env_name in ("GPLAY_AAS_TOKEN", "GPLAY_AUTH_TOKEN", "GPLAY_OAUTH_TOKEN")
        if (val := os.environ.get(env_name, "")) and len(val) >= 4
    ]
    cmd = [
        apkeep_bin,
        "-a",
        valid_pkg,
        "-d",
        apkeep_source,
        "-r",
        "1",
    ] + apkeep_auth_args(module)
    if opts:
        cmd.extend(["-o", opts])
    cmd.append(valid_dest)
    rc, out = run_cmd(module, cmd, timeout=DEFAULT_SLOW_TIMEOUT, env_allowlist=_BASE_ENV_ALLOWLIST)
    if active_creds and out and out != OVERSIZED_OUTPUT_MESSAGE:
        scrubbed = out
        for cred in active_creds:
            if cred in scrubbed:
                scrubbed = scrubbed.replace(cred, _REDACTED)
        if scrubbed != out:
            out = sanitize_diagnostic(scrubbed)
    return rc, out


def download_gplaycli(module: Any, pkg: str, dest: str) -> tuple[int, str]:
    valid_pkg = _validate_package(pkg)
    valid_dest = _validate_path(dest, "download_dir", allow_tilde=True)
    gpath = _validate_executable(module.params["gplaycli_bin"], "gplaycli_bin")
    if not os.path.isabs(gpath):
        root_raw = module.params.get("repo_root") or os.environ.get("STAYTURGID_REPO_ROOT", "")
        if root_raw:
            root = _validate_path(root_raw, "repo_root", allow_tilde=True, reject_traversal=False)
            root_real = os.path.realpath(root)
            joined = os.path.join(root_real, gpath)
            joined_real = os.path.realpath(joined)
            if os.path.commonpath([root_real, joined_real]) != root_real:
                raise ValueError("gplaycli_bin escapes repo_root")
            gpath = joined_real
    os.makedirs(valid_dest, mode=0o700, exist_ok=True)
    cmd = [gpath, "-y", "-d", valid_pkg, "-l", valid_dest]
    cfg_raw = module.params.get("gplaycli_config") or ""
    if cfg_raw:
        cfg = _validate_path(cfg_raw, "gplaycli_config", allow_tilde=True)
        _check_regular_file(cfg, max_bytes=MAX_CONFIG_BYTES)
        cmd.extend(["-c", cfg])
    return run_cmd(module, cmd, timeout=DEFAULT_SLOW_TIMEOUT, env_allowlist=_GPLAYCLI_ENV_ALLOWLIST)


def install_apks(module: Any, device: str, apks: Sequence[str], spoof: bool, installer: str) -> tuple[int, str]:
    """Install one APK or a split set via adb install / install-multiple."""
    valid_device = _validate_device(device)
    if not apks:
        return 1, "no APKs to install"
    valid_apks = [_validate_path(apk, "apk_path", allow_tilde=True) for apk in apks]
    if type(spoof) is not bool:
        raise ValueError("spoof_play_installer must be a bool")
    valid_installer = _validate_package(installer, "installer_package") if spoof else ""
    valid_user = _validate_install_user(module.params.get("install_user", "0"))
    user = ("--user", valid_user)
    if len(valid_apks) == 1:
        cmd = ["adb", "-s", valid_device, "install", "-r", *user]
        if spoof:
            cmd.extend(["-i", valid_installer])
        cmd.append(valid_apks[0])
    else:
        cmd = ["adb", "-s", valid_device, "install-multiple", "-r", *user]
        if spoof:
            cmd.extend(["-i", valid_installer])
        cmd.extend(valid_apks)
    return run_cmd(module, cmd, timeout=DEFAULT_SLOW_TIMEOUT)


def install_apk(module: Any, device: str, apk: str, spoof: bool, installer: str) -> tuple[int, str]:
    return install_apks(module, device, [apk], spoof, installer)


def uninstall_pkg(module: Any, device: str, pkg: str) -> tuple[int, str]:
    valid_device = _validate_device(device)
    valid_pkg = _validate_package(pkg)
    return run_cmd(
        module,
        ["adb", "-s", valid_device, "uninstall", "--user", "0", valid_pkg],
        timeout=DEFAULT_SLOW_TIMEOUT,
    )


def ensure_present(module: Any, device: str, spec: Any, outputs: list[str]) -> bool:
    if not isinstance(spec, dict):
        module.fail_json(msg="each app entry must be a dict")
    pkg = _validate_package(spec["id"])
    valid_device = _validate_device(device)
    if package_installed(module, valid_device, pkg):
        return False

    if module.check_mode:
        return True

    apk_path_raw = spec.get("apk_path")
    if apk_path_raw:
        apk_path = _validate_path(apk_path_raw, "apk_path", allow_tilde=True)
        if not os.path.exists(apk_path):
            module.fail_json(msg="apk_path not found for %s: %s" % (pkg, sanitize_diagnostic(apk_path)))
        try:
            _check_regular_file(apk_path, max_bytes=MAX_FILE_BYTES)
        except (OSError, ValueError) as exc:
            module.fail_json(msg="invalid apk_path for %s: %s" % (pkg, sanitize_diagnostic(str(exc))))
        apks = [apk_path]
    else:
        backend = module.params["download_backend"]
        if backend == "none":
            module.fail_json(msg="app %s missing and download_backend=none (set apk_path)" % pkg)
        if backend == "apkeep":
            src = _validate_apkeep_source(module.params["apkeep_source"])
            if src == "google-play" and not (os.environ.get("GPLAY_AAS_TOKEN") or os.environ.get("GPLAY_AUTH_TOKEN")):
                module.fail_json(
                    msg="google-play download needs GPLAY_AAS_TOKEN or GPLAY_AUTH_TOKEN "
                    "(and usually GPLAY_EMAIL) — see docs/modules/play.md",
                )
            dest = _validate_path(module.params["download_dir"], "download_dir", allow_tilde=True)
            rc, out = download_apkeep(module, pkg, dest)
            outputs.append(out)
            if rc != 0:
                module.fail_json(msg="apkeep download failed for %s" % pkg, rc=rc, output=out)
        elif backend == "gplaycli":
            dest = _validate_path(module.params["download_dir"], "download_dir", allow_tilde=True)
            rc, out = download_gplaycli(module, pkg, dest)
            outputs.append(out)
            if rc != 0:
                module.fail_json(
                    msg="gplaycli download failed for %s (configure gplaycli.conf?)" % pkg,
                    rc=rc,
                    output=out,
                )
        else:
            module.fail_json(msg="unknown download_backend: %s" % sanitize_diagnostic(backend))

        apks = resolve_installable_apks(dest, pkg)
        if not apks:
            module.fail_json(
                msg="no APK found for %s under %s after download" % (pkg, sanitize_diagnostic(dest)),
                output=outputs,
            )

    rc, out = install_apks(
        module,
        valid_device,
        apks,
        module.params["spoof_play_installer"],
        module.params["installer_package"],
    )
    outputs.append(out)
    if rc != 0:
        module.fail_json(msg="adb install failed for %s" % pkg, rc=rc, output=out)
    return True


def ensure_absent(module: Any, device: str, pkg: str, outputs: list[str]) -> bool:
    valid_device = _validate_device(device)
    valid_pkg = _validate_package(pkg)
    if not package_installed(module, valid_device, valid_pkg):
        return False
    if module.check_mode:
        return True
    rc, out = uninstall_pkg(module, valid_device, valid_pkg)
    outputs.append(out)
    if rc != 0:
        module.fail_json(msg="adb uninstall failed for %s" % valid_pkg, rc=rc, output=out)
    return True


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            apps=dict(type="list", elements="dict", required=True),
            device=dict(type="str", default="localhost:5555"),
            state=dict(type="str", default="present", choices=["present", "absent"]),
            download_backend=dict(
                type="str",
                default="apkeep",
                choices=["apkeep", "gplaycli", "none"],
            ),
            apkeep_source=dict(type="str", default="apk-pure"),
            apkeep_options=dict(type="str", default="arch=arm64-v8a"),
            apkeep_bin=dict(type="path", default="apkeep"),
            apkeep_accept_tos=dict(type="bool", default=False),
            gplaycli_bin=dict(type="path", default="control/tools/play/gplaycli.py"),
            gplaycli_config=dict(type="str", default=""),
            repo_root=dict(
                type="path",
                default="",
                description="Repo root when gplaycli_bin is a relative path.",
            ),
            download_dir=dict(type="str", default="~/.cache/stayturgid/play-apps"),
            spoof_play_installer=dict(type="bool", default=True),
            installer_package=dict(type="str", default="com.android.vending"),
            install_user=dict(type="str", default="0"),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    outputs: list[str] = []
    changed = False
    installed: list[str] = []
    removed: list[str] = []

    try:
        apps = module.params["apps"]
        if type(apps) is not list:
            module.fail_json(msg="apps must be a list")
        raw_device = _validate_device(module.params["device"])
        device = _validate_device(resolve_adb(raw_device, _safe_adb_runner(module)))

        rc, out = run_cmd(module, ["adb", "connect", device], timeout=DEFAULT_FAST_TIMEOUT)
        outputs.append("adb connect %s: rc=%s %s" % (device, rc, out))
        rc, out = run_cmd(module, ["adb", "-s", device, "shell", "true"], timeout=DEFAULT_FAST_TIMEOUT)
        if rc != 0:
            module.fail_json(msg="adb device %s not reachable" % device, adb_output=out)

        state = module.params["state"]
        for spec in apps:
            if not isinstance(spec, dict):
                module.fail_json(msg="each app entry must be a dict")
            pkg = spec.get("id")
            if not pkg:
                module.fail_json(msg="each app requires 'id' (package name)")
            valid_pkg = _validate_package(pkg)
            if state == "absent":
                if ensure_absent(module, device, valid_pkg, outputs):
                    changed = True
                    removed.append(valid_pkg)
            else:
                if ensure_present(module, device, spec, outputs):
                    changed = True
                    installed.append(valid_pkg)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        module.fail_json(msg=sanitize_diagnostic(str(exc)), output=outputs)
        return

    module.exit_json(
        changed=changed,
        installed=installed,
        removed=removed,
        device_resolved=device,
        output=outputs,
    )


if __name__ == "__main__":
    main()
