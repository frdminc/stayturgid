#!/usr/bin/env python3
"""Play the battery locate sound on one or more fleet devices, to find them by ear.

    control/bin/ring_device.py t2e          # ~30 s
    control/bin/ring_device.py all          # all Android devices in devices.conf, ~30 s
    control/bin/ring_device.py s24,t2e 45   # list of devices, ~45 s
    just ring t2e

Rings regardless of quiet hours and the phone's DND/silent setting (an explicit ask).
Stops automatically if the power button is pressed to turn the screen on, or from the
device's "Stop sound" notification button.
"""

from __future__ import annotations

import concurrent.futures
import os
import re
import subprocess
import sys

_LIB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib"))
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from stayturgid_device import SSH_OPTS, iter_devices_conf  # noqa: E402

DEFAULT_SECS = 30
MIN_SECS = 1
MAX_SECS = 600
_TARGET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]*")
_INT_TOKEN_RE = re.compile(r"[+-]?[0-9]+")


def parse_args(argv: list[str], conf_path: str | None = None) -> tuple[list[str], int, bool]:
    """Return ``(hosts, secs, is_all)`` from CLI args. Raises ValueError on bad input."""
    if not argv:
        raise ValueError("missing device target")
    if len(argv) > 1 and _INT_TOKEN_RE.fullmatch(argv[-1]):
        secs = int(argv[-1])
        if not (MIN_SECS <= secs <= MAX_SECS):
            raise ValueError(f"duration must be between {MIN_SECS} and {MAX_SECS} seconds, got {argv[-1]!r}")
        raw_targets = argv[:-1]
    else:
        secs = DEFAULT_SECS
        raw_targets = argv

    tokens: list[str] = []
    for item in raw_targets:
        if "\r" in item or "\n" in item:
            raise ValueError(f"invalid device target: {item!r}")
        for part in re.split(r"[,\s]+", item.strip()):
            if part:
                tokens.append(part)
    if not tokens:
        raise ValueError("missing device target")

    for t in tokens:
        if not _TARGET_RE.fullmatch(t):
            raise ValueError(f"invalid device target: {t!r}")

    is_all = any(t.lower() == "all" for t in tokens)
    hosts: list[str] = []
    seen: set[str] = set()
    for t in tokens:
        if t.lower() == "all":
            try:
                conf_entries = list(iter_devices_conf(conf_path))
            except OSError as exc:
                raise ValueError(f"cannot read devices.conf: {exc}") from exc
            for name, *_rest in conf_entries:
                if not _TARGET_RE.fullmatch(name):
                    raise ValueError(f"invalid device target in devices.conf: {name!r}")
                if name not in seen:
                    seen.add(name)
                    hosts.append(name)
        elif t not in seen:
            seen.add(t)
            hosts.append(t)

    if not hosts:
        raise ValueError("no Android devices found in devices.conf")
    return hosts, secs, is_all


def ring_host(host: str, secs: int) -> tuple[str, int, str]:
    """Trigger `stayturgid_battery_alarm.py ring <secs>` on *host* over SSH.

    Returns ``(host, returncode, detail)``; invalid direct arguments return rc ``2``
    so callers running ``pool.map`` stay consistent with timeout/OS error handling.
    """
    if not isinstance(host, str) or not _TARGET_RE.fullmatch(host):
        return host, 2, "invalid host target"
    if not isinstance(secs, int) or isinstance(secs, bool) or not (MIN_SECS <= secs <= MAX_SECS):
        return host, 2, f"invalid duration: {secs!r}"
    cmd = [
        "ssh",
        *SSH_OPTS,
        "-o",
        "ConnectTimeout=5",
        "--",
        host,
        "python ~/.stayturgid/bin/stayturgid_battery_alarm.py ring %d" % secs,
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15)
        err = (r.stderr or r.stdout or "").strip()
        return host, r.returncode, err
    except subprocess.TimeoutExpired:
        return host, 124, "ssh timed out"
    except (OSError, ValueError) as exc:
        return host, 1, str(exc)


def main(argv: list[str], conf_path: str | None = None) -> int:
    try:
        hosts, secs, is_all = parse_args(argv, conf_path=conf_path)
    except ValueError as exc:
        print("Error: %s\n\n%s" % (exc, __doc__.strip()), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130

    try:
        if len(hosts) == 1:
            results = [ring_host(hosts[0], secs)]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(hosts)) as pool:
                results = list(pool.map(lambda h: ring_host(h, secs), hosts))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130

    ok = 0
    for host, rc, err in results:
        if rc == 0:
            ok += 1
            print("%s: ringing for %ds" % (host, secs))
        else:
            detail = " (%s)" % err if err else ""
            print("%s: failed (rc=%d)%s" % (host, rc, detail), file=sys.stderr)

    if ok == 0:
        return 1
    if not is_all and ok < len(hosts):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
