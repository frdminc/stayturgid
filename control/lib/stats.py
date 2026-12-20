"""Long-term statistics — JSONL events kept forever (no 30-day rotation).

All stayturgid monitors and heal scripts should call record_event() for:
  - connection_path:   which transport was used for a probe
  - heal_triggered:     which self-heal fired
  - device_status:      online / offline transitions
  - issue_detected:     per-issue occurrence
  - soft_health:        full dual-run probe snapshot (agent_age, watchdog_age, port, …)
  - device_log_failure: an ERR/WARNING-severity line freshly seen in an
    on-device log (Termux ``watchdog.log`` or native-agent ``agent.log``)
    during a fleet-health SSH probe — fields: ``source`` (watchdog.log /
    agent.log), ``severity`` (ERR / WARNING), ``message`` (the raw log
    line, truncated). See ``control/lib/fleet_health.py``'s
    ``extract_devlog_lines()`` and
    ``control/bin/fleet_health_monitor.py``'s
    ``_report_device_log_failures()``.

Primary durable files under ``~/.config/stayturgid/stats/``:

  - ``events.jsonl`` — all event types (local query_events)
  - ``soft_health.jsonl`` — soft_health + device_log_failure, for Vector →
    OpenObserve (device_log_failure rides the same file/stream deliberately —
    Vector's file source only tails soft_health.jsonl, so dual-writing here
    reaches OpenObserve with zero Vector config changes; query by the
    ``type`` field to distinguish rows)

Writers use whole-line append + flush + fsync so a crash mid-write at worst
leaves one corrupt last line (Vector drops parse errors). Vector tails
``soft_health.jsonl`` with disk buffers and end-to-end acks so OpenObserve can
be down for days without data loss.

Query examples::

    from control.lib import stats
    from datetime import datetime, timedelta, timezone
    since = datetime.now(timezone.utc) - timedelta(days=7)
    rows = stats.query_events(since=since, event_type="soft_health", device="example-device")
"""

from __future__ import annotations

import datetime
import json
import math
import os
import stat
import unicodedata
from datetime import timezone
from pathlib import Path

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

MAX_EVENTS_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 1 * 1024 * 1024

_FORBIDDEN_HOME_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _safe_home() -> Path | None:
    """Return validated absolute HOME Path from env without any pwd fallback."""
    raw = os.environ.get("HOME", "")
    if not raw or not raw.strip() or raw != raw.strip():
        return None
    if "\x00" in raw or not os.path.isabs(raw):
        return None
    if any(0xD800 <= ord(ch) <= 0xDFFF or unicodedata.category(ch) in _FORBIDDEN_HOME_CATEGORIES for ch in raw):
        return None
    return Path(raw)


_DEFAULT_HOME = _safe_home()
ROOT: Path | None = _DEFAULT_HOME / ".config" / "stayturgid" if _DEFAULT_HOME is not None else None
STATS_DIR: Path | None = ROOT / "stats" if ROOT is not None else None
EVENTS_JSONL = "events.jsonl"
SOFT_HEALTH_JSONL = "soft_health.jsonl"
TERMUX_PKG_JSONL = "termux_pkg.jsonl"


def _safe_close(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _valid_filename(path: Path) -> bool:
    name = path.name
    return bool(name) and name not in (".", "..") and "/" not in name and "\x00" not in name


def _open_parent_dir_fd(parent: Path) -> int | None:
    try:
        return os.open(
            os.fspath(parent),
            os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
        )
    except OSError:
        return None


def _ensure_dir() -> None:
    if STATS_DIR is None:
        return
    try:
        STATS_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass


def _ensure_regular_jsonl(path: Path) -> bool:
    """Create an empty regular JSONL file without following symlinks or blocking on FIFOs."""
    if not _valid_filename(path):
        return False
    dir_fd = _open_parent_dir_fd(path.parent)
    if dir_fd is None:
        return False
    fd: int | None = None
    try:
        fd = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o644,
            dir_fd=dir_fd,
        )
        return stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        return False
    finally:
        _safe_close(fd)
        _safe_close(dir_fd)


def _finite_float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(fval):
        return None
    return fval


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def _parse_finite_json_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite JSON float rejected: {token}")
    return value


def _loads_strict_json(text: str) -> object:
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_json_float,
    )


def soft_health_path() -> Path:
    """Path Vector tails. Create empty file so the file source can attach early."""
    if STATS_DIR is None:
        raise OSError("HOME is unset or invalid; STATS_DIR is unavailable")
    _ensure_dir()
    path = STATS_DIR / SOFT_HEALTH_JSONL
    _ensure_regular_jsonl(path)
    return path


def termux_pkg_path() -> Path:
    """Path Vector tails for nightly Termux pkg errors. Same contract as
    soft_health_path(): create the file empty so the `file` source can attach
    before the first failure ever happens."""
    if STATS_DIR is None:
        raise OSError("HOME is unset or invalid; STATS_DIR is unavailable")
    _ensure_dir()
    path = STATS_DIR / TERMUX_PKG_JSONL
    _ensure_regular_jsonl(path)
    return path


def _safe_termux_pkg_path() -> Path | None:
    try:
        return termux_pkg_path()
    except OSError:
        return None


def record_termux_pkg_error(
    phase: str, error: str, *, host: str = "", package: str = "", rc: int | None = None
) -> None:
    """Record one nightly-pkg failure for OpenObserve.

    The nightly job's errors previously reached only a local log file, so a
    silent run of failures was invisible off-host (stayturgid#310). Never
    raises: telemetry must not be able to break the upgrade job itself, which
    is the same contract _append_jsonl_line already honours.
    """
    event: dict[str, object] = {
        "ts": ts(),
        "type": "termux_pkg_error",
        "phase": phase,
        "host": host,
        "package": package,
        "error": error,
    }
    if rc is not None:
        event["rc"] = rc
    target = _safe_termux_pkg_path()
    if target is not None:
        _append_jsonl_line(target, event)


def record_termux_pkg_result(
    host: str,
    status: str,
    *,
    run_id: str,
    changed: bool = False,
    upgraded_packages: list[str] | None = None,
    index_update_failed: bool = False,
    duration_s: float | None = None,
    error: str = "",
    rc: int | None = None,
) -> None:
    """Record one host's outcome of one nightly run (stayturgid#310).

    ``status`` is ``changed``, ``ok``, ``failed``, ``unreachable`` or
    ``skipped`` (in the play recap but no result written). Unlike ``termux_pkg_error`` this row is written for healthy
    hosts too, so "quiet because fine" and "quiet because it never ran" are
    different queries. Never raises.
    """
    try:
        packages = list(upgraded_packages or [])
    except TypeError:
        packages = []
    event: dict[str, object] = {
        "ts": ts(),
        "type": "termux_pkg_result",
        "run_id": run_id,
        "host": host,
        "status": status,
        "changed": bool(changed),
        "upgraded_packages": packages,
        "package_count": len(packages),
        "index_update_failed": bool(index_update_failed),
        "error": error,
    }
    safe_duration = _finite_float(duration_s)
    if safe_duration is not None:
        event["duration_s"] = round(safe_duration, 1)
    if rc is not None:
        event["rc"] = rc
    target = _safe_termux_pkg_path()
    if target is not None:
        _append_jsonl_line(target, event)


def record_termux_pkg_run(
    run_id: str,
    *,
    rc: int,
    duration_s: float,
    limit: str = "",
    statuses: dict[str, int] | None = None,
) -> None:
    """One heartbeat row per nightly run that reached ansible (stayturgid#310).

    Its absence for more than a day means the job did not run at all (Mac
    asleep, launchd agent unloaded), which no error row can say. ``limit`` is
    empty for a whole-fleet run. Never raises.
    """
    clean_statuses: dict[str, int] = {}
    if isinstance(statuses, dict):
        for k, v in statuses.items():
            if isinstance(k, str) and type(v) is int and _finite_float(v) is not None:
                clean_statuses[k] = v
    event: dict[str, object] = {
        "ts": ts(),
        "type": "termux_pkg_run",
        "run_id": run_id,
        "rc": rc,
        "limit": limit,
        "statuses": clean_statuses,
        "hosts": sum(clean_statuses.values()),
    }
    safe_duration = _finite_float(duration_s)
    if safe_duration is not None:
        event["duration_s"] = round(safe_duration, 1)
    target = _safe_termux_pkg_path()
    if target is not None:
        _append_jsonl_line(target, event)


def ts() -> str:
    return datetime.datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_jsonl_line(path: Path, event: dict) -> None:
    """Append one complete JSON line; fsync for crash durability.

    Never raises — soft-health must not break fleet_health_monitor.
    """
    try:
        line = json.dumps(event, sort_keys=True, allow_nan=False, default=str) + "\n"
        payload = line.encode("utf-8", errors="replace")
    except (TypeError, ValueError, OverflowError, RecursionError):
        return
    if not _valid_filename(path):
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    dir_fd = _open_parent_dir_fd(path.parent)
    if dir_fd is None:
        return
    fd: int | None = None
    try:
        fd = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o644,
            dir_fd=dir_fd,
        )
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        view = memoryview(payload)
        total = 0
        while total < len(payload):
            written = os.write(fd, view[total:])
            if written <= 0:
                return
            total += written
        try:
            os.fsync(fd)
        except OSError:
            # fsync can fail on some FS; line is still on OS page cache.
            pass
    except OSError:
        pass
    finally:
        _safe_close(fd)
        _safe_close(dir_fd)


def record_event(event_type: str, device: str, **details: object) -> None:
    if STATS_DIR is None:
        return
    _ensure_dir()
    event: dict = {
        "ts": ts(),
        "type": event_type,
        "device": device,
    }
    # Coerce non-JSON-safe values defensively
    for k, v in details.items():
        if v is None:
            event[k] = ""
        elif isinstance(v, float) and not math.isfinite(v):
            event[k] = str(v)
        elif isinstance(v, (str, int, float, bool)):
            event[k] = v
        else:
            event[k] = str(v)

    _append_jsonl_line(STATS_DIR / EVENTS_JSONL, event)

    # Dedicated file for Vector micro-batch → OpenObserve stream soft_health.
    # Keeps OO ingest independent of other event types and easy to re-tail.
    # device_log_failure rides the same file (see module docstring) so it
    # reaches OpenObserve through the existing pipe with no new Vector config.
    if event_type in ("soft_health", "device_log_failure"):
        try:
            sh_path = soft_health_path()
        except OSError:
            return
        _append_jsonl_line(sh_path, event)


def query_events(
    since: datetime.datetime | None = None,
    until: datetime.datetime | None = None,
    event_type: str | None = None,
    device: str | None = None,
) -> list[dict]:
    if STATS_DIR is None:
        return []
    filepath = STATS_DIR / EVENTS_JSONL
    if not _valid_filename(filepath):
        return []

    dir_fd = _open_parent_dir_fd(filepath.parent)
    if dir_fd is None:
        return []

    results: list[dict] = []
    fd: int | None = None
    try:
        fd = os.open(
            filepath.name,
            os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            dir_fd=dir_fd,
        )
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []

        remaining = MAX_EVENTS_BYTES
        skipping_long_line = False
        with os.fdopen(fd, "rb", closefd=False) as f:
            while remaining > 0:
                chunk_limit = min(MAX_LINE_BYTES + 1, remaining)
                raw_line = f.readline(chunk_limit)
                if not raw_line:
                    break
                remaining -= len(raw_line)
                if skipping_long_line:
                    if raw_line.endswith(b"\n"):
                        skipping_long_line = False
                    continue
                if len(raw_line) > MAX_LINE_BYTES:
                    if not raw_line.endswith(b"\n"):
                        skipping_long_line = True
                    continue
                if len(raw_line) == chunk_limit and not raw_line.endswith(b"\n") and remaining == 0:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    ev = _loads_strict_json(line)
                except (ValueError, TypeError, OverflowError, RecursionError):
                    # Corrupt/partial line (crash mid-write) — skip, keep going.
                    continue
                if not isinstance(ev, dict):
                    continue

                if event_type and ev.get("type") != event_type:
                    continue
                if device and ev.get("device") != device:
                    continue

                ev_ts_s = ev.get("ts", "")
                if not isinstance(ev_ts_s, str):
                    continue
                try:
                    ev_ts = datetime.datetime.strptime(ev_ts_s, "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=datetime.timezone.utc
                    )
                except (ValueError, TypeError):
                    continue

                try:
                    if since is not None and ev_ts < since:
                        continue
                    if until is not None and ev_ts > until:
                        continue
                except (TypeError, OverflowError):
                    continue

                ev["_parsed_ts"] = ev_ts
                results.append(ev)
    except OSError:
        pass
    finally:
        _safe_close(fd)
        _safe_close(dir_fd)

    return results


def aggregate_stats(
    since: datetime.datetime | None = None,
    until: datetime.datetime | None = None,
    devices: list[str] | None = None,
) -> dict:
    """Return a structured stats summary for the dashboard."""
    events = query_events(since=since, until=until)

    result: dict = {
        "total_events": len(events),
        "connection_paths": {},  # {"adb:...": 5, "ssh:...": 3}
        "heals": {},  # {"watchdog": 2, "repair": 1, "a11y": 0, ...}
        "device_status": {},  # {"oneui-device": {"online": 42, "offline": 3}, ...}
        "issues": {},  # {"watchdog_stale": 5, "bootloop_down": 3, ...}
        "devices_seen": set(),
        "time_range": {
            "since": since.isoformat() if since else None,
            "until": until.isoformat() if until else None,
        },
    }

    for ev in events:
        raw_dev = ev.get("device", "")
        dev = raw_dev if isinstance(raw_dev, str) else ""
        if devices and dev not in devices:
            continue
        result["devices_seen"].add(dev)

        raw_etype = ev.get("type", "")
        etype = raw_etype if isinstance(raw_etype, str) else ""

        if etype == "connection_path":
            raw_via = ev.get("via", "unknown")
            via = raw_via if isinstance(raw_via, str) else "unknown"
            result["connection_paths"][via] = result["connection_paths"].get(via, 0) + 1

        elif etype == "heal_triggered":
            raw_heal = ev.get("heal", "unknown")
            heal = raw_heal if isinstance(raw_heal, str) else "unknown"
            result["heals"][heal] = result["heals"].get(heal, 0) + 1

        elif etype == "device_status":
            if dev not in result["device_status"]:
                result["device_status"][dev] = {"online": 0, "offline": 0}
            raw_status = ev.get("status", "unknown")
            status = raw_status if isinstance(raw_status, str) else "unknown"
            if status in ("online", "offline"):
                result["device_status"][dev][status] += 1

        elif etype == "issue_detected":
            raw_issue = ev.get("issue", "unknown")
            issue = raw_issue if isinstance(raw_issue, str) else "unknown"
            result["issues"][issue] = result["issues"].get(issue, 0) + 1

        elif etype == "soft_health":
            if "soft_health" not in result:
                result["soft_health"] = {
                    "samples": 0,
                    "agent_stale_samples": 0,
                    "agent_missing_samples": 0,
                    "port_closed_samples": 0,
                    "shizuku_down_samples": 0,
                }
            sh = result["soft_health"]
            sh["samples"] = int(sh["samples"]) + 1
            issues_s = str(ev.get("issues") or "")
            if "agent_stale" in issues_s:
                sh["agent_stale_samples"] = int(sh["agent_stale_samples"]) + 1
            if ev.get("agent_age") in ("missing", None, ""):
                sh["agent_missing_samples"] = int(sh["agent_missing_samples"]) + 1
            port = str(ev.get("port") or "")
            if port in ("CLOSED_NO_SHELL", "closed", "CLOSED"):
                sh["port_closed_samples"] = int(sh["port_closed_samples"]) + 1
            shizuku = str(ev.get("shizuku") or "").lower()
            if shizuku in ("down", "dead", "failed", "false", "0"):
                sh["shizuku_down_samples"] = int(sh["shizuku_down_samples"]) + 1

    result["devices_seen"] = sorted(result["devices_seen"])
    result["connection_paths"] = dict(sorted(result["connection_paths"].items(), key=lambda x: -x[1]))
    result["heals"] = dict(sorted(result["heals"].items(), key=lambda x: -x[1]))
    result["issues"] = dict(sorted(result["issues"].items(), key=lambda x: -x[1]))
    return result
