#!/usr/bin/env python3
"""Grant Shizuku API access to stayturgid-agent (native Kotlin APK).

`pm grant`, then a conditional Shizuku server restart (only if one is already
running) so the grant takes effect immediately. ShizukuConfigManager's
in-memory authorization state -- and shizuku.json's cached flags -- are only
ever reconciled from the real `pm grant`/`pm revoke` state at server
*startup*; hand-patching shizuku.json (the old approach here) has no live
effect on an already-running server, so this no longer touches that file.

Usage:
  ./grant_shizuku.py <host-or-serial> [package]

Default package is the debug build: org.stayturgid.agent.debug
Release package: org.stayturgid.agent
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import unicodedata
from collections.abc import Mapping, Sequence

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
_LIB_DIR = os.path.join(REPO, "control", "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
import stayturgid_device as dev
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

DEFAULT_PKG = "org.stayturgid.agent.debug"
SHIZUKU_PERM = "moe.shizuku.manager.permission.API_V23"

MAX_DIAG_LEN = 512
_MAX_PKG_LEN = 255
_MAX_TARGET_LEN = 259
_MAX_UID_LEN = 20
_MAX_UID_INT = 10**_MAX_UID_LEN

_PKG_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z", re.ASCII)
_UID_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_BAD_UNICODE_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_ERRORS = (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError)


def sanitize_diagnostic(value: object, *, limit: int = MAX_DIAG_LEN) -> str:
    """Strip ANSI/control/invisible chars, redact secrets, collapse to one line, and bound."""
    return _shared_sanitize_diagnostic(value, max_len=limit, single_line=True)


# ---------------------------------------------------------------------------
# Input validation & CLI entry point
# ---------------------------------------------------------------------------
def _usage_text() -> str:
    return (
        f"usage: grant_shizuku.py <host-or-serial> [package]\n  default package: {sanitize_diagnostic(DEFAULT_PKG)}\n"
    )


def _has_bad_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if ch.isspace() or code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) in _BAD_UNICODE_CATS:
            return True
    return False


def _validate_target(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if not raw or len(raw) > _MAX_TARGET_LEN or raw.startswith("-") or _has_bad_char(raw):
        return None
    return raw


def _validate_pkg(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if not raw or len(raw) > _MAX_PKG_LEN or raw.startswith("-") or _has_bad_char(raw):
        return None
    if _PKG_RE.fullmatch(raw) is None:
        return None
    return raw


def _validate_perm(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if not raw or len(raw) > _MAX_PKG_LEN or raw.startswith("-") or _has_bad_char(raw):
        return None
    return raw


def _parse_positive_uid(raw: object) -> str | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        if 0 < raw < _MAX_UID_INT:
            return str(raw)
        return None
    if isinstance(raw, str):
        if not raw or len(raw) > _MAX_UID_LEN or _UID_RE.fullmatch(raw) is None:
            return None
        parsed = int(raw)
        if parsed > 0:
            return str(parsed)
    return None


def _validate_argv(raw_argv: object) -> tuple[str, str] | None:
    if isinstance(raw_argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(raw_argv, Sequence):
        sys.stderr.write(_usage_text())
        return None
    try:
        args = list(raw_argv)
    except (TypeError, ValueError, RuntimeError):
        sys.stderr.write(_usage_text())
        return None
    if not args:
        sys.stderr.write(_usage_text())
        return None
    if len(args) > 2:
        sys.stderr.write(f"ERROR: expected 1 or 2 arguments, got {len(args)}\n{_usage_text()}")
        return None

    target_raw = args[0]
    target = _validate_target(target_raw)
    if target is None:
        detail = (
            sanitize_diagnostic(target_raw)
            if isinstance(target_raw, str)
            else sanitize_diagnostic(type(target_raw).__name__)
        )
        sys.stderr.write(f"ERROR: invalid target: {detail}\n")
        return None

    pkg_raw = args[1] if len(args) > 1 else DEFAULT_PKG
    pkg = _validate_pkg(pkg_raw)
    if pkg is None:
        detail = (
            sanitize_diagnostic(pkg_raw) if isinstance(pkg_raw, str) else sanitize_diagnostic(type(pkg_raw).__name__)
        )
        sys.stderr.write(f"ERROR: invalid package: {detail}\n")
        return None

    return target, pkg


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv: object = sys.argv[1:] if argv is None else argv
    parsed = _validate_argv(raw_argv)
    if parsed is None:
        return 2
    target, pkg = parsed

    perm = _validate_perm(SHIZUKU_PERM)
    if perm is None:
        sys.stderr.write("ERROR: invalid permission configuration\n")
        return 2

    safe_pkg = sanitize_diagnostic(pkg)
    safe_perm = sanitize_diagnostic(perm)
    safe_input_target = sanitize_diagnostic(target)

    try:
        shell = dev.PrivShell(target)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: failed to initialize shell for {safe_input_target}: {sanitize_diagnostic(exc)}\n")
        return 1
    if shell is None:
        sys.stderr.write(f"ERROR: failed to initialize shell for {safe_input_target}\n")
        return 1

    try:
        shell_target_raw: object = getattr(shell, "target", target)
    except _SHELL_ERRORS:
        shell_target_raw = target
    safe_target = sanitize_diagnostic(
        shell_target_raw if shell_target_raw is not None and shell_target_raw != "" else target
    )

    try:
        uid_raw: object = shell.app_uid(pkg)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: could not resolve uid for {safe_pkg}: {sanitize_diagnostic(exc)}\n")
        return 1
    uid = _parse_positive_uid(uid_raw)
    if uid is None:
        if uid_raw in (None, ""):
            sys.stderr.write(f"ERROR: could not resolve uid for {safe_pkg}\n")
        else:
            sys.stderr.write(f"ERROR: could not resolve uid for {safe_pkg}: {sanitize_diagnostic(uid_raw)}\n")
        return 1
    safe_uid = sanitize_diagnostic(uid)

    try:
        granted_raw: object = shell.is_permission_granted(pkg, perm)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: failed to check permission for {safe_pkg}: {sanitize_diagnostic(exc)}\n")
        return 1
    if not isinstance(granted_raw, bool):
        sys.stderr.write(f"ERROR: malformed permission status for {safe_pkg}: {sanitize_diagnostic(granted_raw)}\n")
        return 1
    if granted_raw:
        print(f"Shizuku: {safe_pkg} (uid={safe_uid}) already granted on {safe_target}")
        return 0

    grant_cmd = f"pm grant {shlex.quote(pkg)} {shlex.quote(perm)}"
    try:
        sh_result: object = shell.sh(grant_cmd)
    except _SHELL_ERRORS as exc:
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: {sanitize_diagnostic(exc)}\n")
        return 1
    if not isinstance(sh_result, tuple) or len(sh_result) != 2:
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: malformed shell result\n")
        return 1
    rc_raw, out_raw = sh_result
    if not isinstance(rc_raw, int) or isinstance(rc_raw, bool):
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: malformed return code\n")
        return 1
    if out_raw is not None and not isinstance(out_raw, (str, bytes, bytearray)):
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: malformed shell output\n")
        return 1
    if rc_raw != 0:
        safe_out = sanitize_diagnostic("" if out_raw is None else out_raw)
        sys.stderr.write(f"ERROR: pm grant {safe_pkg} {safe_perm} failed: {safe_out}\n")
        return 1

    try:
        restart_result: object = shell.restart_shizuku_if_running()
    except _SHELL_ERRORS as exc:
        print(
            f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart failed: "
            f"{sanitize_diagnostic(exc)}"
        )
        print("      grant will only take effect on the next natural restart")
        return 1
    if not isinstance(restart_result, tuple) or len(restart_result) != 2:
        print(f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart returned malformed status")
        print("      grant will only take effect on the next natural restart")
        return 1
    attempted_raw, restart_ok_raw = restart_result
    if not isinstance(attempted_raw, bool) or not isinstance(restart_ok_raw, bool):
        print(f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart returned malformed status")
        print("      grant will only take effect on the next natural restart")
        return 1
    if attempted_raw and not restart_ok_raw:
        print(f"WARN: granted {safe_pkg} (uid={safe_uid}) but the Shizuku server restart failed")
        print("      grant will only take effect on the next natural restart")
        return 1

    print(
        f"Shizuku: allowed {safe_pkg} (uid={safe_uid}) on {safe_target}"
        + (" (restarted server)" if attempted_raw else "")
    )
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        sys.exit(130)
    sys.exit(exit_code)
