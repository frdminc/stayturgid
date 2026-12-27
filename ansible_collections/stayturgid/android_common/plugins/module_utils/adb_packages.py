# -*- coding: utf-8 -*-
"""List installed Android packages via adb."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import math
import os
import re
import selectors
import signal
import subprocess
import sys
import time
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Pattern, Sequence, Tuple

try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
        adb_connect,
        adb_shell,
        normalize_adb_output,
    )
    from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
        REDACTED as _REDACT_TAG,
    )
    from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )
except ImportError:
    _mod_dir = os.path.dirname(os.path.abspath(__file__))
    if _mod_dir not in sys.path:
        sys.path.insert(0, _mod_dir)
    # Same names as the collection import above (non-collection load path); mypy
    # would flag the rebinding as no-redef.
    from adb_shell import (  # type: ignore[no-redef]
        adb_connect,
        adb_shell,
        normalize_adb_output,
    )
    from diag_redact import (  # type: ignore[no-redef]
        REDACTED as _REDACT_TAG,
    )
    from diag_redact import (  # type: ignore[no-redef]
        sanitize_diagnostic as _shared_sanitize_diagnostic,
    )

# Preference order for fdroidrepos:// handler resolution.
FDROID_CLIENTS = (
    ("com.machiav3lli.fdroid", "com.machiav3lli.fdroid/.NeoActivity"),
    ("com.looker.droidify", "com.looker.droidify/.MainActivity"),
    (
        "org.fdroid.fdroid",
        "org.fdroid.fdroid/org.fdroid.fdroid.views.main.MainActivity",
    ),
)

_DEFAULT_TIMEOUT_SECONDS = 30.0
_MAX_TIMEOUT_SECONDS = 3600.0
_KILL_GRACE_SECONDS = 0.5
_WAIT_AFTER_KILL_SECONDS = 1.0
_READ_CHUNK_BYTES = 65536

_MAX_DEVICE_LEN = 256
_MAX_PACKAGE_LEN = 256
_MAX_PATTERN_LEN = 512
_MAX_PATH_LEN = 4096
_MAX_CMD_ARGS = 64
_MAX_CMD_ARG_LEN = 4096
_MAX_OUTPUT_CHARS = 1024 * 1024
_MAX_OUTPUT_BYTES = 1024 * 1024
_MAX_DIAGNOSTIC_CHARS = 4096
_MAX_LIST_PACKAGES = 10000

_PM_LIST_CMD = "pm list packages --user 0"

# Reject C0/C1 controls, bidi/format controls, line/paragraph separators, and lone surrogates.
_STRICT_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ud800-\udfff]")

_DEVICE_RE = re.compile(r"^[A-Za-z0-9\[][A-Za-z0-9._:\[\] -]{0,255}$")
_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})$")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$")


def _has_format_char(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            return True
    return False


def _validate_strict_text(value: Any, name: str, max_len: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % name)
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (name, max_len))
    if _STRICT_UNSAFE_RE.search(value) or _has_format_char(value):
        raise ValueError("%s contains disallowed control, bidi, or surrogate characters" % name)
    return value


def _validate_non_bool_int(
    value: Any, name: str = "value", *, min_value: Optional[int] = None, max_value: Optional[int] = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be a non-bool integer" % name)
    if min_value is not None and value < min_value:
        raise ValueError("%s must be >= %d" % (name, min_value))
    if max_value is not None and value > max_value:
        raise ValueError("%s must be <= %d" % (name, max_value))
    return value


def _validate_timeout(timeout: Any, name: str = "timeout") -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("%s must be a positive finite number" % name)
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("%s must be a positive finite number" % name)
    if val > _MAX_TIMEOUT_SECONDS:
        raise ValueError("%s exceeds maximum (%g seconds)" % (name, _MAX_TIMEOUT_SECONDS))
    return val


def _validate_device(device: Any) -> str:
    dev = _validate_strict_text(device, "device", _MAX_DEVICE_LEN)
    if dev != dev.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if dev.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in dev:
        raise ValueError("device must not contain '..'")
    if not _DEVICE_RE.match(dev):
        raise ValueError("device contains invalid characters: %s" % sanitize_diagnostic(dev, max_chars=80))
    if "[" in dev or "]" in dev:
        m = _IPV6_ENDPOINT_RE.match(dev)
        if not m:
            raise ValueError("invalid bracketed device endpoint: %s" % sanitize_diagnostic(dev, max_chars=80))
        port = int(m.group(2))
        if port < 1 or port > 65535:
            raise ValueError("device endpoint port out of range: %d" % port)
    return dev


def _validate_package(package: Any) -> str:
    pkg = _validate_strict_text(package, "package", _MAX_PACKAGE_LEN)
    if pkg.startswith("-"):
        raise ValueError("package must not start with '-'")
    if not _PACKAGE_RE.match(pkg):
        raise ValueError("invalid package name: %s" % sanitize_diagnostic(pkg, max_chars=80))
    return pkg


def _validate_path(path: Any, name: str = "path") -> str:
    clean = _validate_strict_text(path, name, _MAX_PATH_LEN)
    if clean.startswith("-"):
        raise ValueError("%s must not start with '-'" % name)
    if "\\" in clean:
        raise ValueError("%s must not contain backslashes" % name)
    if ".." in clean.split("/"):
        raise ValueError("%s must not contain '..' traversal segments" % name)
    return clean


def _validate_command_args(cmd: Any) -> List[str]:
    if not isinstance(cmd, (list, tuple)):
        raise ValueError("command must be a list or tuple of strings")
    if not cmd:
        raise ValueError("command must not be empty")
    if len(cmd) > _MAX_CMD_ARGS:
        raise ValueError("command exceeds maximum argument count (%d)" % _MAX_CMD_ARGS)
    result: List[str] = []
    for idx, arg in enumerate(cmd):
        clean = _validate_strict_text(arg, "command[%d]" % idx, _MAX_CMD_ARG_LEN, allow_empty=(idx > 0))
        if idx == 0 and clean.startswith("-"):
            raise ValueError("command executable must not start with '-'")
        result.append(clean)
    return result


def _has_nested_quantifiers(pattern: str) -> bool:
    """Linear-time check for nested quantifiers inside quantified groups."""
    escaped = False
    in_class = False
    group_has_quant: List[bool] = []
    n = len(pattern)
    i = 0
    while i < n:
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            group_has_quant.append(False)
            i += 1
            continue
        if ch == ")":
            had_inner = group_has_quant.pop() if group_has_quant else False
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in ("+", "*", "?", "{"):
                if had_inner:
                    return True
                if group_has_quant:
                    group_has_quant[-1] = True
            elif had_inner and group_has_quant:
                group_has_quant[-1] = True
            i += 1
            continue
        if ch in ("+", "*"):
            if group_has_quant:
                group_has_quant[-1] = True
            i += 1
            continue
        if ch == "{" and i + 1 < n and pattern[i + 1].isdigit():
            close = pattern.find("}", i + 2)
            if close != -1 and group_has_quant:
                group_has_quant[-1] = True
        i += 1
    return False


def _validate_pattern(pattern: Any) -> Optional[Pattern[str]]:
    if pattern is None:
        return None
    clean = _validate_strict_text(pattern, "pattern", _MAX_PATTERN_LEN, allow_empty=True)
    if not clean:
        return None
    if _has_nested_quantifiers(clean):
        raise ValueError("pattern rejected due to nested quantifiers")
    try:
        return re.compile(clean)
    except re.error as exc:
        raise ValueError("invalid regex pattern: %s" % sanitize_diagnostic(str(exc), max_chars=160)) from None


def _coerce_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return str(value)


def _truncate_utf8_bytes(data: bytes, max_bytes: int) -> Tuple[str, bool]:
    if max_bytes <= 0:
        return "", bool(data)
    if len(data) <= max_bytes:
        return data.decode("utf-8", errors="replace"), False
    cut = max_bytes
    while cut > 0 and (data[cut] & 0xC0) == 0x80:
        cut -= 1
    return data[:cut].decode("utf-8", errors="replace"), True


def _truncate_text(
    text: str,
    max_chars: int,
    *,
    prefer_newline: bool = False,
    suffix: str = "",
) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    budget = max_chars - len(suffix)
    if budget <= 0:
        return text[:max_chars]
    cut = budget
    if prefer_newline:
        nl = text.rfind("\n", 0, cut + 1)
        if nl >= 0:
            cut = nl
    # Avoid splitting a lone high surrogate or a combining mark sequence.
    if cut > 0 and 0xD800 <= ord(text[cut - 1]) <= 0xDBFF:
        cut -= 1
    while cut > 0 and cut < len(text) and unicodedata.combining(text[cut]) != 0:
        cut -= 1
    # Avoid splitting a redaction tag.
    tag_len = len(_REDACT_TAG)
    tag_search_start = max(0, cut - tag_len + 1)
    tag_pos = text.find(_REDACT_TAG, tag_search_start, min(len(text), cut + tag_len))
    if tag_pos != -1 and tag_pos < cut < tag_pos + tag_len:
        cut = tag_pos
    return text[:cut] + suffix


def sanitize_diagnostic(text: Any, max_chars: Optional[int] = _MAX_DIAGNOSTIC_CHARS) -> str:
    """Delegate untrusted diagnostic sanitization to shared ``diag_redact``."""
    return _shared_sanitize_diagnostic(text, max_len=max_chars, single_line=True)


def _guarded_run_command(
    run_command: Callable[[Sequence[str]], Any],
    timeout: float = _DEFAULT_TIMEOUT_SECONDS,
) -> Callable[[Sequence[str]], Tuple[int, str, str]]:
    """Wrap caller-supplied run_command with arg validation, output bounds, and sanitization."""
    if not callable(run_command):
        raise ValueError("run_command must be callable")
    _validate_timeout(timeout, "timeout")

    def _wrapper(cmd: Sequence[str]) -> Tuple[int, str, str]:
        safe_cmd = _validate_command_args(cmd)
        raw = run_command(safe_cmd)
        if not isinstance(raw, (tuple, list)) or len(raw) != 3:
            raise RuntimeError("run_command must return a 3-tuple of (rc, stdout, stderr)")
        rc_raw, out_raw, err_raw = raw
        rc = _validate_non_bool_int(rc_raw, "returncode")
        out_text = _coerce_text(out_raw)
        if len(out_text) > _MAX_OUTPUT_CHARS:
            out_text = _truncate_text(out_text, _MAX_OUTPUT_CHARS, prefer_newline=True)
        err_text = sanitize_diagnostic(err_raw, max_chars=_MAX_DIAGNOSTIC_CHARS)
        return rc, out_text, err_text

    return _wrapper


def _reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    pid = proc.pid
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + _KILL_GRACE_SECONDS
    while time.monotonic() < deadline:
        proc.poll()
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
        except (PermissionError, OSError):
            break
        time.sleep(0.02)
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _run_subprocess(
    cmd: Sequence[str],
    timeout: float = _DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
) -> Tuple[int, str, str]:
    """Run a command directly in a new session with bounded output and process-group reaping."""
    safe_cmd = _validate_command_args(cmd)
    safe_timeout = _validate_timeout(timeout, "timeout")
    safe_max_bytes = _validate_non_bool_int(
        max_output_bytes, "max_output_bytes", min_value=1, max_value=16 * 1024 * 1024
    )

    proc = subprocess.Popen(
        safe_cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
    )

    buffers: Dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    truncated: Dict[str, bool] = {"stdout": False, "stderr": False}
    sel = selectors.DefaultSelector()
    timed_out = False
    deadline = time.monotonic() + safe_timeout

    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.1))
            for key, _mask in events:
                stream_name = str(key.data)
                fd = key.fd
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    sel.unregister(key.fileobj)
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = buffers[stream_name]
                room = safe_max_bytes - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > room:
                    truncated[stream_name] = True

        if not timed_out:
            remaining = deadline - time.monotonic()
            if remaining <= 0 and proc.poll() is None:
                timed_out = True
            else:
                try:
                    proc.wait(timeout=max(0.01, remaining))
                except subprocess.TimeoutExpired:
                    timed_out = True

        if timed_out:
            _reap_process_group(proc)
            try:
                proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
    except BaseException:
        _reap_process_group(proc)
        try:
            proc.wait(timeout=_WAIT_AFTER_KILL_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    out_text, out_cut = _truncate_utf8_bytes(bytes(buffers["stdout"]), safe_max_bytes)
    err_raw, _err_cut = _truncate_utf8_bytes(bytes(buffers["stderr"]), safe_max_bytes)
    if truncated["stdout"] or out_cut:
        nl = out_text.rfind("\n")
        if nl >= 0:
            out_text = out_text[:nl]
    if timed_out:
        timeout_msg = "command timed out after %gs" % safe_timeout
        budget = _MAX_DIAGNOSTIC_CHARS - len(timeout_msg) - 1
        err_head = sanitize_diagnostic(err_raw, max_chars=budget) if err_raw and budget > 0 else ""
        err_text = (err_head + " " + timeout_msg) if err_head else timeout_msg[:_MAX_DIAGNOSTIC_CHARS]
        return 124, out_text, err_text
    err_text = sanitize_diagnostic(err_raw, max_chars=_MAX_DIAGNOSTIC_CHARS)
    rc = proc.returncode if isinstance(proc.returncode, int) and not isinstance(proc.returncode, bool) else 1
    return rc, out_text, err_text


def list_packages(run_command: Callable[[Sequence[str]], Any], device: str, connect: bool = True) -> List[str]:
    safe_device = _validate_device(device)
    guarded = _guarded_run_command(run_command, timeout=_DEFAULT_TIMEOUT_SECONDS)
    if connect:
        adb_connect(guarded, safe_device)
    rc, out, _err = adb_shell(guarded, safe_device, _PM_LIST_CMD)
    if rc != 0:
        return []
    pkgs: List[str] = []
    for line in normalize_adb_output(out).splitlines():
        line = line.strip()
        if line.startswith("package:"):
            pkg = line.split(":", 1)[1].strip()
            if pkg and len(pkg) <= _MAX_PACKAGE_LEN and _PACKAGE_RE.match(pkg):
                pkgs.append(pkg)
                if len(pkgs) >= _MAX_LIST_PACKAGES:
                    break
    return pkgs


def packages_matching(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
    pattern: Optional[str] = None,
    connect: bool = True,
) -> List[str]:
    rx = _validate_pattern(pattern)
    pkgs = list_packages(run_command, device, connect=connect)
    if rx is None:
        return pkgs
    return [p for p in pkgs if rx.search(p)]


def package_installed_on_device(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
    package: str,
    connect: bool = True,
) -> bool:
    safe_package = _validate_package(package)
    return safe_package in list_packages(run_command, device, connect=connect)


def preferred_fdroid_component(run_command: Callable[[Sequence[str]], Any], device: str, connect: bool = True) -> str:
    """First installed F-Droid GUI client component, or Neo default."""
    installed = set(list_packages(run_command, device, connect=connect))
    for pkg, component in FDROID_CLIENTS:
        if pkg in installed:
            return component
    return FDROID_CLIENTS[0][1]


def fdroid_components_for_device(
    run_command: Callable[[Sequence[str]], Any], device: str, connect: bool = True
) -> List[str]:
    """All components for installed F-Droid clients (preference order)."""
    installed = set(list_packages(run_command, device, connect=connect))
    return [comp for pkg, comp in FDROID_CLIENTS if pkg in installed]
