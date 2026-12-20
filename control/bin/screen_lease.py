#!/usr/bin/env python3
"""CLI for cross-project device screen-control leases (DSCL v1).

Usage:
  python3 control/bin/screen_lease.py status [device]
  python3 control/bin/screen_lease.py check <device>
  python3 control/bin/screen_lease.py acquire <device> [--purpose TEXT]
  python3 control/bin/screen_lease.py release <device>
  python3 control/bin/screen_lease.py heartbeat <device>

Exit codes:
  0 — free / success
  1 — held by another project (check)
  2 — usage / error
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
_lib_dir = str(REPO / "control" / "lib")
if _lib_dir not in sys.path:
    sys.path.insert(0, _lib_dir)
import device_screen_lease as dsl
import stayturgid_device as dev

_MAX_DEVICE_LEN = 128
_MAX_PURPOSE_LEN = 200


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_device(device: str) -> str:
    if not isinstance(device, str):
        raise ValueError("invalid device: expected string")
    if not device or not device.strip():
        raise ValueError("invalid device: must not be empty")
    if len(device) > _MAX_DEVICE_LEN:
        raise ValueError("invalid device: exceeds max length of %d" % _MAX_DEVICE_LEN)
    if device.startswith("-"):
        raise ValueError("invalid device: must not start with '-'")
    if _has_control_chars(device):
        raise ValueError("invalid device: must not contain control characters")
    if any(ch.isspace() for ch in device):
        raise ValueError("invalid device: must not contain whitespace")
    if "/" in device or "\\" in device or ".." in device:
        raise ValueError("invalid device: must not contain path separators or '..'")
    return device


def _sanitize_line(text: object) -> str:
    if text is None:
        return ""
    return "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in str(text))


def _sanitize_purpose(purpose: object) -> str:
    if not isinstance(purpose, str):
        return "manual"
    cleaned = _sanitize_line(purpose).strip()[:_MAX_PURPOSE_LEN].strip()
    return cleaned or "manual"


def _public_lease(lease: object) -> dict[str, Any]:
    if not isinstance(lease, Mapping):
        return {}
    return {k: v for k, v in lease.items() if not str(k).startswith("_")}


def _ids(device: str) -> list[str]:
    ids = [device]
    seen = {device}

    def _add(raw: object, *, suffix: str = "") -> None:
        if not isinstance(raw, str) or _has_control_chars(raw):
            return
        value = raw.strip()
        if not value or value == "-":
            return
        candidate = f"{value}{suffix}" if suffix else value
        if candidate not in seen:
            seen.add(candidate)
            ids.append(candidate)

    try:
        _add(dev.resolve_adb(device))
        row = dev.device_row(device)
        if row:
            usb, ts_ip, lan = row
            _add(usb)
            _add(ts_ip, suffix=":5555")
            _add(lan, suffix=":5555")
    except (OSError, ValueError, TypeError, RuntimeError, LookupError):
        pass
    return ids


def cmd_status(device: str | None) -> int:
    if device is not None:
        try:
            device = _validate_device(device)
        except ValueError as exc:
            print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
            return 2
    try:
        lines = dsl.status_lines(device)
        store = dsl.leases_dir()
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    for line in lines:
        print(_sanitize_line(line))
    print("store: %s" % _sanitize_line(store))
    return 0


def cmd_check(device: str) -> int:
    try:
        device = _validate_device(device)
    except ValueError as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    try:
        lease = dsl.find_active_lease(device, *(_ids(device)))
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    if not lease:
        print("%s: free" % device)
        return 0
    try:
        holder = dsl.format_holder(lease)
        is_ours = dsl.ours(lease)
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    print("%s: HELD %s" % (device, _sanitize_line(holder)))
    print(json.dumps(_public_lease(lease), indent=2, ensure_ascii=True))
    if is_ours:
        print("(held by this project — safe to renew)")
        return 0
    return 1


def cmd_acquire(device: str, purpose: str) -> int:
    try:
        device = _validate_device(device)
    except ValueError as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    clean_purpose = _sanitize_purpose(purpose)
    try:
        lease = dsl.acquire(
            device,
            device_ids=_ids(device),
            purpose=clean_purpose,
            agent=dsl.agent_id(),
        )
    except dsl.LeaseConflict as e:
        print("CONFLICT: %s" % _sanitize_line(e), file=sys.stderr)
        public = _public_lease(e.lease)
        if public:
            print(
                json.dumps(public, indent=2, ensure_ascii=True),
                file=sys.stderr,
            )
        return 1
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    print(json.dumps(lease, indent=2, ensure_ascii=True))
    return 0


def cmd_release(device: str) -> int:
    try:
        device = _validate_device(device)
    except ValueError as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    try:
        ok = dsl.release(device)
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    print("released=%s device=%s" % (ok, device))
    return 0 if ok else 1


def cmd_heartbeat(device: str) -> int:
    try:
        device = _validate_device(device)
    except ValueError as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    try:
        lease = dsl.heartbeat(device)
    except (OSError, ValueError, RuntimeError) as exc:
        print("ERROR: %s" % _sanitize_line(exc), file=sys.stderr)
        return 2
    if not lease:
        print("no lease to heartbeat for %s" % device, file=sys.stderr)
        return 1
    print(json.dumps(lease, indent=2, ensure_ascii=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="List active leases")
    p_st.add_argument("device", nargs="?", default=None)

    p_ck = sub.add_parser("check", help="Check one device (exit 1 if foreign hold)")
    p_ck.add_argument("device")

    p_ac = sub.add_parser("acquire", help="Acquire lease")
    p_ac.add_argument("device")
    p_ac.add_argument("--purpose", default="manual")

    p_rel = sub.add_parser("release", help="Release our lease")
    p_rel.add_argument("device")

    p_hb = sub.add_parser("heartbeat", help="Extend our lease")
    p_hb.add_argument("device")

    try:
        args = ap.parse_args(argv)
        if args.cmd == "status":
            return cmd_status(args.device)
        if args.cmd == "check":
            return cmd_check(args.device)
        if args.cmd == "acquire":
            return cmd_acquire(args.device, args.purpose)
        if args.cmd == "release":
            return cmd_release(args.device)
        if args.cmd == "heartbeat":
            return cmd_heartbeat(args.device)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
