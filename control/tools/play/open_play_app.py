#!/usr/bin/env python3
"""Open an app's Play details page on device (manual install fallback).

Usage: ./open_play_app.py <stock-android-device|oneui-device|fireos-device|serial> <package.id>
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
import unicodedata
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

REPO_ROOT = Path(__file__).resolve().parents[3]
_LIB_DIR = str(REPO_ROOT / "control" / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
import adb_cli as adb
from diag_redact import REDACTED as REDACTED
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

MAX_TARGET_LEN: Final[int] = 255
MAX_PACKAGE_LEN: Final[int] = 255
MAX_DIAGNOSTIC_LEN: Final[int] = 512
MAX_STDERR_READ: Final[int] = 2048
ADB_TIMEOUT_SECONDS: Final[int] = 30

_FORBIDDEN_UNICODE_CATS: Final[frozenset[str]] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_TARGET_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]*\Z", re.ASCII)
_BARE_IPV6_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9A-Fa-f:.]+\Z", re.ASCII)
_BRACKET_IPV6_RE: Final[re.Pattern[str]] = re.compile(r"\A\[([0-9A-Fa-f:.]+)\]:([0-9]{1,5})\Z", re.ASCII)
_PACKAGE_RE: Final[re.Pattern[str]] = re.compile(
    r"\A[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z",
    re.ASCII,
)


def sanitize_diagnostic(text: object, *, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Strip ANSI/control/invisible chars, redact secrets, collapse to one line, and bound."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _has_forbidden_unicode(value: str) -> bool:
    if "\x00" in value:
        return True
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
        if ch.isspace():
            return True
        if cp >= 0x80 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            return True
    return False


def _validate_ipv6_literal(host: str, raw_target: str) -> None:
    """Validate an ASCII IPv6 literal without zone IDs."""
    if _BARE_IPV6_CHARS_RE.fullmatch(host) is None:
        raise ValueError(f"invalid IPv6 device target: {sanitize_diagnostic(raw_target, max_len=MAX_DIAGNOSTIC_LEN)}")
    try:
        addr = ipaddress.IPv6Address(host)
    except ValueError as exc:
        raise ValueError(
            f"invalid IPv6 device target: {sanitize_diagnostic(raw_target, max_len=MAX_DIAGNOSTIC_LEN)}"
        ) from exc
    if addr.scope_id is not None:
        raise ValueError(f"invalid IPv6 device target: {sanitize_diagnostic(raw_target, max_len=MAX_DIAGNOSTIC_LEN)}")


def _validate_target(target: object) -> str:
    """Validate an ADB target alias, USB serial, IPv4:port, or IPv6 endpoint."""
    if not isinstance(target, str):
        raise ValueError("device target must be a string")
    if not target:
        raise ValueError("device target must not be empty")
    if len(target) > MAX_TARGET_LEN:
        raise ValueError(f"device target exceeds {MAX_TARGET_LEN} characters")
    if _has_forbidden_unicode(target):
        raise ValueError(
            f"device target contains forbidden control or whitespace character: "
            f"{sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if target.startswith("-"):
        raise ValueError(
            f"device target must not start with '-': {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    bracket_m = _BRACKET_IPV6_RE.fullmatch(target)
    if bracket_m is not None:
        host, port_str = bracket_m.group(1), bracket_m.group(2)
        _validate_ipv6_literal(host, target)
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(
                f"device target port out of range: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        return target
    colon_count = target.count(":")
    if colon_count >= 2:
        _validate_ipv6_literal(target, target)
        return target
    if ".." in target or _TARGET_RE.fullmatch(target) is None:
        raise ValueError(f"invalid device target: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}")
    if colon_count == 1:
        host, port_str = target.split(":", 1)
        if not host or host.endswith(".") or not port_str.isascii() or not port_str.isdigit():
            raise ValueError(
                f"invalid host:port device target: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(
                f"device target port out of range: {sanitize_diagnostic(target, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
    return target


def _validate_package(pkg: object) -> str:
    """Validate an Android application package ID."""
    if not isinstance(pkg, str):
        raise ValueError("package ID must be a string")
    if not pkg:
        raise ValueError("package ID must not be empty")
    if len(pkg) > MAX_PACKAGE_LEN:
        raise ValueError(f"package ID exceeds {MAX_PACKAGE_LEN} characters")
    if _has_forbidden_unicode(pkg):
        raise ValueError(
            f"package ID contains forbidden control or whitespace character: "
            f"{sanitize_diagnostic(pkg, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if pkg.startswith("-"):
        raise ValueError(f"package ID must not start with '-': {sanitize_diagnostic(pkg, max_len=MAX_DIAGNOSTIC_LEN)}")
    if _PACKAGE_RE.fullmatch(pkg) is None:
        raise ValueError(f"invalid Android package ID: {sanitize_diagnostic(pkg, max_len=MAX_DIAGNOSTIC_LEN)}")
    return pkg


def _build_market_uri(pkg: str) -> str:
    """Build a safe market://details intent URI for a validated Android package ID."""
    validated = _validate_package(pkg)
    query = urllib.parse.urlencode({"id": validated})
    return urllib.parse.urlunsplit(("market", "details", "", query, ""))


def _validate_argv(argv: object) -> list[str]:
    if isinstance(argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(argv, Sequence):
        raise ValueError("argv must be a sequence of strings")
    args: list[str] = []
    for item in argv:
        if not isinstance(item, str):
            raise ValueError("argv elements must be strings")
        args.append(item)
    return args


def _emit_error(prefix: str, detail: object) -> None:
    msg = sanitize_diagnostic(detail, max_len=MAX_DIAGNOSTIC_LEN)
    print(f"{prefix}: {msg}" if msg else prefix, file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = list(sys.argv[1:]) if argv is None else _validate_argv(argv)
    except ValueError as exc:
        _emit_error("open_play_app invalid arguments", exc)
        return 2

    if len(args) != 2:
        sys.stderr.write("usage: open_play_app.py <host|serial> <package>\n")
        return 2

    try:
        target = _validate_target(args[0])
        pkg = _validate_package(args[1])
        uri = _build_market_uri(pkg)
    except ValueError as exc:
        _emit_error("open_play_app invalid arguments", exc)
        return 2

    try:
        resolved = adb.resolve_target(target)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("open_play_app target resolution failed", exc)
        return 1

    try:
        serial = _validate_target(resolved)
    except ValueError as exc:
        _emit_error("open_play_app resolved target is invalid", exc)
        return 1

    try:
        result = adb.adb(
            serial,
            "shell",
            "am",
            "start",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            uri,
            check=False,
            timeout=ADB_TIMEOUT_SECONDS,
            errors="replace",
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("open_play_app failed", exc)
        return 1

    rc = getattr(result, "returncode", None)
    if result is None or isinstance(rc, bool) or not isinstance(rc, int):
        _emit_error("open_play_app failed", "invalid adb result")
        return 1
    if rc != 0:
        raw_err = getattr(result, "stderr", "")
        raw_out = getattr(result, "stdout", "")
        if isinstance(raw_err, (bytes, bytearray, memoryview)) and len(raw_err) > 0:
            err_snip: object = bytes(raw_err[:MAX_STDERR_READ])
        elif isinstance(raw_err, str) and raw_err:
            err_snip = raw_err[:MAX_STDERR_READ]
        elif isinstance(raw_out, (bytes, bytearray, memoryview)) and len(raw_out) > 0:
            err_snip = bytes(raw_out[:MAX_STDERR_READ])
        elif isinstance(raw_out, str):
            err_snip = raw_out[:MAX_STDERR_READ]
        else:
            err_snip = ""
        detail = sanitize_diagnostic(err_snip, max_len=MAX_DIAGNOSTIC_LEN)
        suffix = f": {detail}" if detail else ""
        print(f"open_play_app failed (rc={rc}){suffix}", file=sys.stderr)
        return 1

    print(f"Opened {uri} on {serial}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
