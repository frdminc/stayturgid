#!/usr/bin/env python3
"""Mac → Termux SSH invoke for on-device post-UI scripts.

oneui-device/stock-android-device: prefer SSH → ~/.stayturgid/bin/<script>.py (Termux localhost:5555).
On SSH failure (connect error or non-zero), fall back to the caller's Mac adb
path (USB or wireless via resolve_adb).

fireos-device / raw serial / no privileged shell: Mac adb only — Fire OS has no
Termux→localhost:5555 loopback, so SSH-invoking on-device UI cannot work.
"""

from __future__ import annotations

import math
import numbers
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_LIB_DIR = os.path.join(REPO, "control", "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
import stayturgid_device as dev

SSH_OPTS = list(dev.SSH_OPTS)
ON_DEVICE_BIN = "~/.stayturgid/bin"
_SAFE_SCRIPT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DEFAULT_SSH_TIMEOUT = 120.0
_MAX_SSH_TIMEOUT = 3600.0

# Fire OS aliases: no Termux privileged localhost:5555 — never SSH-invoke UI.
MAC_ADB_ONLY_ALIASES = frozenset({"fireos-device"})


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _clean_text(value: object) -> str:
    raw = str(value)
    cleaned = "".join(" " if (ord(c) < 32 or ord(c) == 127) else c for c in raw)
    return " ".join(cleaned.split())


def _validate_script_name(script_name: object) -> str:
    if not isinstance(script_name, str) or ".." in script_name or not _SAFE_SCRIPT_RE.fullmatch(script_name):
        raise ValueError("invalid on-device script name")
    return script_name


def _validate_host(host: object) -> str:
    if (
        not isinstance(host, str)
        or not host
        or host != host.strip()
        or any(c.isspace() for c in host)
        or _has_control_chars(host)
        or host.startswith("-")
    ):
        raise ValueError("invalid SSH target host")
    return host


def _validate_args(args: object) -> list[str]:
    if args is None:
        return []
    if isinstance(args, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(args, Iterable):
        raise ValueError("args must be an iterable of strings without NUL bytes")
    result: list[str] = []
    for item in args:
        if not isinstance(item, str) or "\x00" in item:
            raise ValueError("args must contain only strings without NUL bytes")
        result.append(item)
    return result


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, numbers.Real):
        raise ValueError("timeout must be a finite positive number")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout must be a finite positive number") from exc
    if not math.isfinite(value) or value <= 0.0 or value > _MAX_SSH_TIMEOUT:
        raise ValueError("timeout must be in (0, %s]" % _MAX_SSH_TIMEOUT)
    return value


def host_uses_on_device_ui(alias: str) -> bool:
    """True when Termux localhost:5555 is the expected privileged channel."""
    if (
        not isinstance(alias, str)
        or not alias
        or alias != alias.strip()
        or any(c.isspace() for c in alias)
        or _has_control_chars(alias)
    ):
        return False
    if alias in MAC_ADB_ONLY_ALIASES:
        return False
    row = dev.device_row(alias)
    if not row:
        return False  # raw serial → Mac adb
    return bool(dev.resolve_ssh_host(alias))


def ssh_run_on_device(
    alias: str,
    script_name: str,
    args: list[str] | None = None,
    *,
    timeout: float = _DEFAULT_SSH_TIMEOUT,
) -> int:
    """SSH to alias and run python3 ~/.stayturgid/bin/<script_name> [args]."""
    safe_script = _validate_script_name(script_name)
    safe_args = _validate_args(args)
    safe_timeout = _validate_timeout(timeout)
    if not isinstance(alias, str):
        raise ValueError("invalid SSH target host")
    raw_host = dev.resolve_ssh_host(alias) or alias
    host = _validate_host(raw_host)

    remote = (
        "export PATH=/data/data/com.termux/files/usr/bin:$PATH; "
        "export TMPDIR=/data/data/com.termux/files/usr/tmp; "
        "[ -f ~/.stayturgid/env ] && . ~/.stayturgid/env; "
        "exec python3 %s/%s" % (ON_DEVICE_BIN, safe_script)
    )
    if safe_args:
        remote += " " + " ".join(_shell_quote(a) for a in safe_args)

    print(_clean_text("On-device UI: ssh %s → %s %s" % (host, safe_script, " ".join(safe_args))))
    try:
        r = subprocess.run(
            ["ssh", *SSH_OPTS, "--", host, remote],
            cwd=REPO,
            stdin=subprocess.DEVNULL,
            timeout=safe_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        sys.stderr.write(
            "WARN: on-device UI SSH timed out after %ss (host=%s script=%s)\n"
            % (safe_timeout, _clean_text(host), _clean_text(safe_script))
        )
        return 124
    except OSError as exc:
        sys.stderr.write(
            "WARN: on-device UI SSH failed to execute (host=%s script=%s: %s)\n"
            % (_clean_text(host), _clean_text(safe_script), _clean_text(exc))
        )
        return 127
    return r.returncode


def run_with_mac_fallback(
    alias: str,
    script_name: str,
    args: list[str] | None,
    mac_fn: Callable[[], int],
) -> int:
    """Prefer on-device SSH when expected; on any failure, run mac_fn (Mac adb).

    fireos-device / raw serial skip SSH and call mac_fn immediately.
    """
    if not host_uses_on_device_ui(alias):
        return mac_fn()

    rc = ssh_run_on_device(alias, script_name, args)
    if rc == 0:
        return 0

    sys.stderr.write("WARN: on-device UI via SSH failed (rc=%s) — falling back to Mac adb\n" % rc)
    return mac_fn()


def _shell_quote(text: str) -> str:
    if not isinstance(text, str) or "\x00" in text:
        raise ValueError("shell-quoted value must be a str without NUL bytes")
    return shlex.quote(text)
