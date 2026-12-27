#!/usr/bin/env python3
"""Headlessly nudge stayturgid native-agent HostService on a device.

The exported PeerStartReceiver starts the foreground service from app context.
Never use MainActivity for unattended recovery: it interrupts the operator's
foreground task (#199).

Usage: ./start_agent.py <host-or-serial> [adb_serial]
"""

from __future__ import annotations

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
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic  # noqa: E402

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

# Pure-ASCII allowlist: rejects NUL, whitespace, C0/C1/Cf/Cs controls,
# shell metacharacters, and leading '-'.
_IDENT_RE = re.compile(r"\A[A-Za-z0-9._:][A-Za-z0-9._:-]*\Z", re.ASCII)


def sanitize_diagnostic(text: object, *, max_len: int | None = None) -> str:
    """Delegate diagnostic redaction and sanitization to control/lib/diag_redact.py."""
    if max_len is not None:
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("max_len must be a non-negative integer or None")
        if max_len == 0:
            return ""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _validate_ident(value: object, label: str) -> tuple[str | None, str | None]:
    if not isinstance(value, str) or not value:
        detail = (
            sanitize_diagnostic(value, max_len=_MAX_IDENT_DIAG_LEN)
            if isinstance(value, str)
            else sanitize_diagnostic(type(value).__name__, max_len=_MAX_IDENT_DIAG_LEN)
        )
        return None, f"ERROR: invalid {label}: {detail}\n"
    if len(value) > _MAX_IDENT_LEN or value.startswith("-") or ".." in value or not _IDENT_RE.fullmatch(value):
        return None, f"ERROR: invalid {label}: {sanitize_diagnostic(value, max_len=_MAX_IDENT_DIAG_LEN)}\n"
    return value, None


def _coerce_output(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            return bytes(value).decode("utf-8", "replace")
        except (ValueError, TypeError, BufferError):
            return ""
    return ""


def _run_adb(serial: str, *args: str) -> tuple[int | None, str, str, str | None]:
    """Run adb.adb positionally and guard against exceptions or malformed results."""
    try:
        result = adb.adb(serial, *args)
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        return None, "", "", sanitize_diagnostic(exc, max_len=_MAX_ERR_DIAG_LEN)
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
        safe_serial = sanitize_diagnostic(serial, max_len=_MAX_IDENT_DIAG_LEN)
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
    cleaned = sanitize_diagnostic(stdout.strip(), max_len=_MAX_PID_DIAG_LEN)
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
            err_msg = sanitize_diagnostic(exc, max_len=_MAX_ERR_DIAG_LEN)
            safe_target = sanitize_diagnostic(target, max_len=_MAX_IDENT_DIAG_LEN)
            sys.stderr.write(f"ERROR: failed to resolve target {safe_target}: {err_msg}\n")
            return 1
        serial, serial_err = _validate_ident(resolved, "serial")
        if serial is None:
            sys.stderr.write(serial_err or "ERROR: invalid serial\n")
            return 1

    safe_serial = sanitize_diagnostic(serial, max_len=_MAX_IDENT_DIAG_LEN)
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
        msg = sanitize_diagnostic(stderr or stdout or "peer-start broadcast failed", max_len=_MAX_ERR_DIAG_LEN).strip()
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
        safe_tail = sanitize_diagnostic(tail_out.rstrip(), max_len=_MAX_LOG_TAIL_LEN)
        if safe_tail:
            print(safe_tail)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
