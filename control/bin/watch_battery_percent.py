#!/usr/bin/env python3
"""Evidence-capture diagnostic for issue #16 (p7a battery-% status bar reset).

This is intentionally **not** a fix. Prior investigation (#16, #41, #42;
see docs/STATUS.md and PR #136) was exhaustive: every `settings put` call in
this repo (Ansible modules, Termux repair/presence/screen-control scripts,
Mac-side control/lib, and the native-agent CatastrophicRepair path) was
audited and none targets `status_bar_show_battery_percent` or any
namespace-wide reset. A live `just deploy p7a` recheck on 2026-08-01 held
the value unchanged throughout. So there is currently no known stayturgid
code path to fix, and guessing at one would risk masking the real cause.

What *was* missing from every past investigation: attribution. Nothing
captured *which* process touched the setting at the moment it changed. This
script implements the next step the last investigation recommended —
snapshot the value and `dumpsys settings` state immediately before/after a
specific stayturgid command, so a future recurrence leaves durable evidence
instead of just "it changed again".

Usage:
  control/bin/watch_battery_percent.py <host> -- <command...>

Example:
  control/bin/watch_battery_percent.py p7a -- just deploy p7a

Writes a JSON evidence record to artifacts/battery-percent-watch/, and exits
with the wrapped command's return code (0/1 changed-state is only reported,
never turned into a failure — this tool must never block a real deploy).
"""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))
import stayturgid_device as dev  # noqa: E402

NAMESPACE = "system"
KEY = "status_bar_show_battery_percent"
OUT_DIR = REPO / "artifacts" / "battery-percent-watch"

# `dumpsys settings` historical-operations lines vary by Android version/OEM
# (e.g. "12-31 09:00:00.123 UPDATE system:status_bar_show_battery_percent
# value=0 default=null ... pkg=com.android.shell"). Permissive by design —
# this augments the raw capture, it does not replace it.
_HISTORY_LINE_RE = re.compile(
    r"(?P<op>UPDATE|INSERT|DELETE)\s+\S*:?\S*"
    r".*?\bpkg=(?P<pkg>[\w.]+)",
    re.IGNORECASE,
)


def parse_setting_value(raw: str | None) -> str | None:
    """Normalize `settings get` output: strip, map the "null" sentinel to None."""
    if raw is None:
        return None
    value = raw.strip()
    if value == "" or value.lower() == "null":
        return None
    return value


def battery_percent_hidden(value: str | None) -> bool:
    """True if the setting is in the "hidden" (bug-reproduced) state."""
    return value in (None, "0")


def extract_dumpsys_attribution(
    dumpsys_text: str | None,
    namespace: str = NAMESPACE,
    key: str = KEY,
) -> list[dict[str, str | None]]:
    """Best-effort attribution for one settings row from `dumpsys settings`
    output. Returns [] (never raises) when the historical-operations
    section is absent or the format doesn't match — the raw dumpsys capture
    saved alongside this is the fallback evidence."""
    hits: list[dict[str, str | None]] = []
    if not dumpsys_text:
        return hits
    needle = f"{namespace}:{key}"
    for line in dumpsys_text.splitlines():
        if needle not in line:
            continue
        match = _HISTORY_LINE_RE.search(line)
        hits.append(
            {
                "line": line.strip(),
                "op": match.group("op").upper() if match else None,
                "pkg": match.group("pkg") if match else None,
            }
        )
    return hits


def build_evidence_record(
    host: str,
    command: Sequence[str],
    before: str | None,
    after: str | None,
    dumpsys_before: str | None,
    dumpsys_after: str | None,
) -> dict[str, Any]:
    changed = before != after
    return {
        "host": host,
        "command": list(command),
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "namespace": NAMESPACE,
        "key": KEY,
        "before": before,
        "after": after,
        "changed": changed,
        "reset_to_hidden": changed and battery_percent_hidden(after),
        "attribution_before": extract_dumpsys_attribution(dumpsys_before),
        "attribution_after": extract_dumpsys_attribution(dumpsys_after),
    }


def _safe_host_slug(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("._") or "host"


def _write_evidence_atomic(out_dir: Path, host: str, record: dict[str, Any]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = _safe_host_slug(host)
    ts = datetime.datetime.now().strftime("%Y%m%dT%H%M%S%f")
    out_path = out_dir / f"{slug}-{ts}.json"
    payload = json.dumps(record, indent=2, sort_keys=True) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=f".{slug}-", suffix=".tmp", dir=out_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, out_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return out_path


def _format_cmd_error(result: subprocess.CompletedProcess[str]) -> str:
    raw = (result.stderr or result.stdout or "").strip()
    if not raw:
        return ""
    first = raw.splitlines()[0]
    if len(first) > 200:
        first = first[:197] + "..."
    return f": {first}"


def _adb(serial: str, *args: str, timeout: float = 20) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [dev.adb_bin(), "-s", serial, "shell", *args],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
    )


def _get_value(serial: str) -> str | None:
    try:
        result = _adb(serial, "settings", "get", NAMESPACE, KEY)
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        print(
            f"[watch-battery-percent] warning: failed to read {NAMESPACE}:{KEY} on {serial}: {exc}",
            file=sys.stderr,
        )
        return None
    if result.returncode != 0:
        print(
            f"[watch-battery-percent] warning: settings get exited {result.returncode} on {serial}"
            f"{_format_cmd_error(result)}",
            file=sys.stderr,
        )
        return None
    return parse_setting_value(result.stdout)


def _get_dumpsys(serial: str) -> str:
    try:
        result = _adb(serial, "dumpsys", "settings", timeout=30)
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        print(
            f"[watch-battery-percent] warning: failed to run dumpsys settings on {serial}: {exc}",
            file=sys.stderr,
        )
        return ""
    if result.returncode != 0:
        print(
            f"[watch-battery-percent] warning: dumpsys settings exited {result.returncode} on {serial}"
            f"{_format_cmd_error(result)}",
            file=sys.stderr,
        )
        return ""
    return result.stdout or ""


def main(argv: Sequence[str]) -> int:
    if "--" not in argv:
        print(__doc__)
        return 2
    sep = argv.index("--")
    host_args, command = list(argv[:sep]), list(argv[sep + 1 :])
    if len(host_args) != 1 or not command:
        print(__doc__)
        return 2
    host = host_args[0]

    try:
        serial = str(dev.resolve_adb(host))
    except (OSError, ValueError, RuntimeError) as exc:
        print(
            f"[watch-battery-percent] warning: failed to resolve adb host {host!r}: {exc}; falling back to {host!r}",
            file=sys.stderr,
        )
        serial = host

    before = _get_value(serial)
    dumpsys_before = _get_dumpsys(serial)
    print(f"[watch-battery-percent] before={before!r} — running: {' '.join(command)}")

    try:
        rc = subprocess.call(command)
    except FileNotFoundError as exc:
        print(f"[watch-battery-percent] command not found: {command[0]} ({exc})", file=sys.stderr)
        return 127
    except OSError as exc:
        print(f"[watch-battery-percent] failed to execute {command[0]}: {exc}", file=sys.stderr)
        return 126
    except KeyboardInterrupt:
        print("[watch-battery-percent] interrupted", file=sys.stderr)
        return 130

    after = _get_value(serial)
    dumpsys_after = _get_dumpsys(serial)

    record = build_evidence_record(host, command, before, after, dumpsys_before, dumpsys_after)
    try:
        out_path = _write_evidence_atomic(OUT_DIR, host, record)
    except OSError as exc:
        print(
            f"[watch-battery-percent] warning: failed to write evidence to {OUT_DIR}: {exc}",
            file=sys.stderr,
        )
        if record["changed"]:
            print(
                f"[watch-battery-percent] CHANGED: {before!r} -> {after!r} (evidence not saved)",
                file=sys.stderr,
            )
        else:
            print(f"[watch-battery-percent] unchanged ({before!r}) (evidence not saved)")
        return rc

    if record["changed"]:
        print(
            f"[watch-battery-percent] CHANGED: {before!r} -> {after!r} — evidence saved to {out_path} "
            "(attach to issue #16)",
            file=sys.stderr,
        )
    else:
        print(f"[watch-battery-percent] unchanged ({before!r}) — evidence saved to {out_path}")

    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("[watch-battery-percent] interrupted", file=sys.stderr)
        raise SystemExit(130)
