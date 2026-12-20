#!/usr/bin/env python3
"""Run the CFEngine repair policy over SSH for selected fleet targets."""

from __future__ import annotations

import argparse
import math
import numbers
import subprocess
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control.lib.fleet_targets import resolve_hosts

CF_AGENT = "/data/data/com.termux/files/usr/bin/cf-agent"
CF_POLICY = "~/.stayturgid/cfengine/stayturgid.cf"
_DEFAULT_SSH_TIMEOUT = 180.0
_MAX_SSH_TIMEOUT = 3600.0


def _has_control_chars(value: str) -> bool:
    """Return True if *value* contains C0, DEL, or C1 control characters."""

    return any(ord(ch) < 32 or ord(ch) == 127 or 0x80 <= ord(ch) <= 0x9F for ch in value)


def _clean_text(value: object) -> str:
    """Escape C0, DEL, and C1 control characters for safe terminal output."""

    out: list[str] = []
    for ch in str(value):
        code = ord(ch)
        if code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _validate_host(host: object) -> str:
    """Validate an SSH host alias before passing it to ``ssh``."""

    if not isinstance(host, str):
        raise ValueError(f"invalid host alias {_clean_text(repr(host))}: expected a string")
    if not host:
        raise ValueError("invalid host alias: must not be empty")
    if _has_control_chars(host):
        raise ValueError(f"invalid host alias {_clean_text(repr(host))}: contains control characters")
    if host != host.strip() or any(ch.isspace() for ch in host):
        raise ValueError(f"invalid host alias {_clean_text(repr(host))}: contains whitespace")
    if host.startswith("-"):
        raise ValueError(f"invalid host alias {_clean_text(repr(host))}: must not start with '-'")
    if "://" in host:
        raise ValueError(f"invalid host alias (URI scheme not allowed): {_clean_text(host)!r}")
    return host


def _validate_timeout(timeout: object) -> float:
    """Validate a per-host SSH timeout in seconds."""

    if isinstance(timeout, bool) or not isinstance(timeout, numbers.Real):
        raise ValueError(
            f"invalid timeout {_clean_text(repr(timeout))}: must be a finite number in (0, {_MAX_SSH_TIMEOUT:g}]"
        )
    try:
        value = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("timeout must be a positive finite number <= 3600 seconds") from exc
    if not math.isfinite(value) or value <= 0 or value > _MAX_SSH_TIMEOUT:
        raise ValueError(
            f"invalid timeout {_clean_text(repr(timeout))}: must be a finite number in (0, {_MAX_SSH_TIMEOUT:g}]"
        )
    return value


def cf_command(host: str) -> list[str]:
    """Build the SSH command for one inventory-derived SSH alias."""

    safe_host = _validate_host(host)
    return [
        "ssh",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "BatchMode=yes",
        "--",
        safe_host,
        f"export PATH=/data/data/com.termux/files/usr/bin:$PATH; {CF_AGENT} -Kf {CF_POLICY} -D android,linux",
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hosts", nargs="*", help="inventory SSH aliases; explicit hosts override offline status")
    parser.add_argument("--dry-run", action="store_true", help="print selected targets without SSH")
    parser.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_SSH_TIMEOUT,
        help="per-host SSH timeout in seconds",
    )
    args = parser.parse_args(argv)

    try:
        try:
            timeout = _validate_timeout(args.timeout)
        except ValueError as exc:
            print(f"cf-run: {_clean_text(exc)}", file=sys.stderr)
            return 2

        try:
            raw_targets: object = resolve_hosts(args.hosts, repo_root=REPO_ROOT, command_name="cf-run")
        except (OSError, ValueError) as exc:
            print(f"cf-run: {_clean_text(exc)}", file=sys.stderr)
            return 2

        if isinstance(raw_targets, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(
            raw_targets, Iterable
        ):
            print("cf-run: resolved targets must be an iterable of host names.", file=sys.stderr)
            return 2

        try:
            materialized_targets = list(raw_targets)
            targets = [_validate_host(host) for host in materialized_targets]
        except (OSError, ValueError) as exc:
            print(f"cf-run: {_clean_text(exc)}", file=sys.stderr)
            return 2

        if not targets:
            print("cf-run: no eligible targets.", file=sys.stderr)
            return 0
        if args.dry_run:
            print("cf-run targets: " + ", ".join(_clean_text(host) for host in targets))
            return 0

        failed = 0
        for host in targets:
            display_host = _clean_text(host)
            print(f"=== {display_host} ===")
            try:
                result = subprocess.run(
                    cf_command(host),
                    stdin=subprocess.DEVNULL,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                if result.returncode:
                    failed += 1
            except subprocess.TimeoutExpired:
                print(f"cf-run: {display_host}: timed out after {timeout:g}s", file=sys.stderr)
                failed += 1
            except OSError as exc:
                print(f"cf-run: {display_host}: {_clean_text(exc)}", file=sys.stderr)
                failed += 1
            finally:
                print("---")
        return 1 if failed else 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
