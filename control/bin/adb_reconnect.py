#!/usr/bin/env python3
"""Reconnect wireless ADB if the device has dropped.

Runs every 60 seconds via launchd (installed by ansible/playbooks/control_node/agents.yml);
exits silently when already connected. Failure alerting belongs to
access_monitor.py (debounced) — this script never notifies on failure.

Python replacement for adb-reconnect.sh: deterministic parsing of
`adb devices`/`adb mdns services`, regex IP extraction, and cache handling
that behave identically on macOS and Linux.

In alias mode it first runs usb_shizuku_heal.py for the phone (a no-op unless
the phone is on USB as an authorised device with 5555 closed or Shizuku down).

Usage: adb_reconnect.py [--all] [--force]                (fleet-wide from devices.conf)
       adb_reconnect.py [--force] <alias>                (single alias from devices.conf)
       adb_reconnect.py [--force] <serial> <ip:port> [ts:port]   (legacy positional)

Candidates, tried in order:
  1. last known-good address (cached per serial)
  2. current LAN IP discovered over USB (handles DHCP changes)
  3. mDNS _adb-tls-connect endpoint (ephemeral port — never cached)
  4. the device's Tailscale address (stable fallback of last resort)

Repeated unreachable passes back off per device (5m -> 10m -> 20m -> 40m ->
60m cap), persisted atomically with mode 0600 and reset to 0 on reconnect.
Pass ``--force`` to bypass an active backoff window.
"""

import contextlib
import datetime
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time

_LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib")
if _LIB not in sys.path:
    sys.path.insert(0, _LIB)
import hermes_notify

try:
    from stayturgid_device import adb_bin as _adb_bin

    ADB = _adb_bin()
except ImportError:
    ADB = os.environ.get("STAYTURGID_ADB", "/opt/homebrew/bin/adb")
# Single Mac root: ~/.config/stayturgid/{devices.conf,logs/,state/}.
ROOT = os.path.join(os.path.expanduser("~"), ".config", "stayturgid")
CONF = os.environ.get("STAYTURGID_DEVICES_CONF", os.path.join(ROOT, "devices.conf"))
LOG = os.path.join(ROOT, "logs", "adb-reconnect.log")
MAX_LINES = 1000
BACKOFF_BASE_SECONDS = 300  # 5m
BACKOFF_MAX_SECONDS = 3600  # 60m cap
BACKOFF_STATE_PREFIX = "adb_reconnect_backoff_"
_SAFE_SERIAL_RE = re.compile(r"[^A-Za-z0-9._-]")
IP_RE = re.compile(r"\d+\.\d+\.\d+\.\d+")
IP_PORT_RE = re.compile(r"\d+\.\d+\.\d+\.\d+:\d+")


def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ensure(path):
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    except OSError:
        pass
    return path


def log(serial, msg):
    try:
        with open(_ensure(LOG), "a") as f:
            f.write("%s  [%s] %s\n" % (ts(), serial, msg))
    except OSError:
        pass


def trim_log(max_lines=MAX_LINES):
    lock_path = LOG + ".lock"
    try:
        with open(lock_path, "a") as lock_fd:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                with open(LOG) as f:
                    lines = f.readlines()
                if len(lines) > max_lines:
                    with open(LOG, "w") as f:
                        f.writelines(lines[-max_lines:])
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
    except OSError:
        pass


def adb(args, timeout=15):
    try:
        return subprocess.run([ADB] + args, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def device_row(alias, conf_path):
    """alias -> (usb, ts_ip, lan) via shared stayturgid_device parser."""
    try:
        from stayturgid_device import device_row as _device_row

        return _device_row(alias, conf_path)
    except Exception:
        pass
    try:
        with open(conf_path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if parts and parts[0] == alias:
                    return tuple((parts[1:] + ["-", "-", "-"])[:3])
    except OSError:
        pass
    return None


def resolve_target(argv):
    """Return (serial, default_ip_or_None, tailscale_ip_or_None) from args/conf."""
    if not argv:
        sys.stderr.write("usage: adb_reconnect.py <alias> | <serial> <ip:port> [ts:port]\n")
        sys.exit(2)
    row = device_row(argv[0], CONF)
    if row:
        usb, ts_ip, lan = row
        serial = argv[0] if usb == "-" else usb
        default_ip = None if lan == "-" else "%s:5555" % lan
        return serial, default_ip, "%s:5555" % ts_ip
    # legacy positional
    if len(argv) < 2:
        sys.stderr.write("legacy mode needs <ip:port>\n")
        sys.exit(2)
    return argv[0], argv[1], (argv[2] if len(argv) > 2 else None)


def identity_ok(addr, expected, alias):
    """The device at ``addr`` reports ro.serialno == the inventory USB serial ``expected``.

    A cached or Wi-Fi address can go stale and be reused by another phone; an
    address is only "connected" for this alias when it is the right device.
    """
    try:
        from stayturgid_device import endpoint_identity_ok
    except Exception:
        return False  # no identity check, no endpoint
    return endpoint_identity_ok(addr, expected, report=lambda m: log(alias, m))


def is_connected(addr):
    r = adb(["devices"])
    return bool(r and ("%s\tdevice" % addr) in r.stdout)


def discover_lan_ip(serial):
    r = adb(["-s", serial, "shell", "ip addr show wlan0 2>/dev/null | grep 'inet '"])
    if not r:
        return None
    m = IP_RE.search(r.stdout)
    return m.group(0) if m else None


def discover_mdns(serial):
    r = adb(["mdns", "services"])
    if not r:
        return None
    for line in r.stdout.splitlines():
        if ("adb-%s-" % serial) in line and "_adb-tls-connect" in line:
            m = IP_PORT_RE.search(line)
            if m:
                return m.group(0)
    return None


def build_candidates(cached, current_ip, mdns_addr, tailscale_ip):
    """Ordered, de-duplicated candidate list."""
    ordered = []
    if current_ip:
        ordered.append("%s:5555" % current_ip)
    if cached:
        ordered.append(cached)
    if mdns_addr:
        ordered.append(mdns_addr)
    if tailscale_ip:
        ordered.append(tailscale_ip)
    seen, out = set(), []
    for a in ordered:
        if a and a not in seen:
            seen.add(a)
            out.append(a)
    return out


def notify(msg):
    # Hermes only (no macOS notification).
    hermes_notify.notify("stayturgid", msg)


def usb_heal(alias):
    """Phone on USB with 5555 closed or Shizuku down: heal it over USB (usb_shizuku_heal.py)."""
    try:
        import usb_shizuku_heal

        usb_shizuku_heal.run_alias(alias)
    except Exception as e:  # a heal problem must never stop the reconnect
        log(alias, "usb heal error: %s" % e)


def _all_aliases(conf_path: str) -> list[str]:
    try:
        from stayturgid_device import iter_devices_conf

        return [row[0] for row in iter_devices_conf(conf_path)]
    except Exception:
        aliases = []
        try:
            with open(conf_path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        aliases.append(line.split()[0])
        except OSError:
            pass
        return aliases


def _as_nonneg_int(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and math.isfinite(value) and value >= 0:
        return int(value)
    return 0


def _as_nonneg_float(value: object) -> float:
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        try:
            f = float(value)
        except OverflowError:
            return 0.0
        return max(0.0, f) if math.isfinite(f) else 0.0
    return 0.0


def _as_optional_float(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            f = float(value)
        except OverflowError:
            return None
        return f if math.isfinite(f) else None
    return None


def _reject_nonfinite(token: str) -> object:
    raise ValueError("non-finite JSON constant: %s" % token)


def backoff_seconds(failures: int) -> int:
    """Exponential backoff: 5m -> 10m -> 20m -> 40m -> 60m cap."""
    if failures <= 0:
        return 0
    return int(min(BACKOFF_MAX_SECONDS, BACKOFF_BASE_SECONDS * (2 ** (failures - 1))))


def backoff_state_path(serial: str) -> str:
    sanitized = _SAFE_SERIAL_RE.sub("_", serial)
    if not sanitized:
        safe = "unknown_%s" % hashlib.sha256(serial.encode("utf-8")).hexdigest()[:8]
    elif sanitized != serial:
        safe = "%s_%s" % (sanitized, hashlib.sha256(serial.encode("utf-8")).hexdigest()[:8])
    else:
        safe = sanitized
    return os.path.join(ROOT, "state", "%s%s.json" % (BACKOFF_STATE_PREFIX, safe))


def _default_backoff_state() -> dict[str, object]:
    return {
        "failures": 0,
        "next_attempt_at": 0.0,
        "last_failure_at": None,
        "offline_since": None,
        "last_success_at": None,
    }


def load_backoff_state(path: str) -> dict[str, object]:
    """Read persisted backoff state, treating missing, symlinked, or corrupt data as fresh."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            log("backoff", "ignoring symlinked state file %s" % path)
        return _default_backoff_state()
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            raw = json.load(f, parse_constant=_reject_nonfinite)
    except (OSError, ValueError):
        return _default_backoff_state()
    if not isinstance(raw, dict):
        return _default_backoff_state()
    return {
        "failures": _as_nonneg_int(raw.get("failures")),
        "next_attempt_at": _as_nonneg_float(raw.get("next_attempt_at")),
        "last_failure_at": _as_optional_float(raw.get("last_failure_at")),
        "offline_since": _as_optional_float(raw.get("offline_since")),
        "last_success_at": _as_optional_float(raw.get("last_success_at")),
    }


def _write_backoff_state(path: str, state: dict[str, object]) -> None:
    parent = os.path.dirname(path) or "."
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".adb_reconnect_backoff_", suffix=".tmp", dir=parent)
    except OSError as e:
        log("backoff", "failed to prepare state write for %s: %s" % (path, e))
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(state, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
    except OSError as e:
        log("backoff", "failed to write state %s: %s" % (path, e))
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


@contextlib.contextmanager
def _backoff_lock(path: str):
    parent = os.path.dirname(path) or "."
    lock_path = path + ".lock"
    lock_fd = None
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o600)
        lock_fd = os.fdopen(fd, "a+")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except OSError as e:
        log("backoff", "failed to lock %s: %s" % (lock_path, e))
        if lock_fd is not None:
            lock_fd.close()
            lock_fd = None
    try:
        yield
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            lock_fd.close()


def _record_failure(serial: str, now: float | None = None) -> dict[str, object]:
    stamp = time.time() if now is None else now
    path = backoff_state_path(serial)
    with _backoff_lock(path):
        prev = load_backoff_state(path)
        failures = _as_nonneg_int(prev.get("failures")) + 1
        offline_since = _as_optional_float(prev.get("offline_since"))
        state: dict[str, object] = {
            "failures": failures,
            "next_attempt_at": stamp + backoff_seconds(failures),
            "last_failure_at": stamp,
            "offline_since": offline_since if offline_since is not None else stamp,
            "last_success_at": _as_optional_float(prev.get("last_success_at")),
        }
        _write_backoff_state(path, state)
    return state


def _reset_backoff(serial: str, now: float | None = None, *, only_if_dirty: bool = False) -> bool:
    path = backoff_state_path(serial)
    if only_if_dirty and not os.path.lexists(path):
        return False
    with _backoff_lock(path):
        prev = load_backoff_state(path)
        dirty = (
            _as_nonneg_int(prev.get("failures")) > 0
            or _as_nonneg_float(prev.get("next_attempt_at")) > 0.0
            or _as_optional_float(prev.get("offline_since")) is not None
        )
        if only_if_dirty and not dirty:
            return False
        stamp = time.time() if now is None else now
        state: dict[str, object] = {
            "failures": 0,
            "next_attempt_at": 0.0,
            "last_failure_at": _as_optional_float(prev.get("last_failure_at")),
            "offline_since": None,
            "last_success_at": stamp,
        }
        _write_backoff_state(path, state)
    return True


def _reconnect_one(argv: list[str], *, force: bool = False) -> int:
    serial, default_ip, tailscale_ip = resolve_target(argv)
    run_started_at = time.time()
    row = device_row(argv[0], CONF) if len(argv) == 1 else None
    expected = row[0] if row else argv[0]  # legacy positional mode: the serial given is the identity

    device_file = os.path.join(ROOT, "state", "device_ip_%s" % serial)
    if len(argv) == 1:
        usb_heal(argv[0])

    try:
        with open(device_file) as f:
            cached = f.read().strip()
    except OSError:
        cached = default_ip or tailscale_ip

    # Already connected on any known-good address?
    for addr in (cached, tailscale_ip):
        if addr and is_connected(addr) and identity_ok(addr, expected, serial):
            _reset_backoff(serial, only_if_dirty=True)
            return 0

    now = time.time()
    if not force:
        state = load_backoff_state(backoff_state_path(serial))
        next_attempt_at = _as_nonneg_float(state.get("next_attempt_at"))
        if next_attempt_at > now:
            remaining = int(max(1, round(next_attempt_at - now)))
            failures = _as_nonneg_int(state.get("failures"))
            log(serial, "backoff active (failures=%d; retry in %ds; use --force to bypass)" % (failures, remaining))
            return 0

    current_ip = discover_lan_ip(serial)
    mdns_addr = discover_mdns(serial)
    candidates = build_candidates(cached, current_ip, mdns_addr, tailscale_ip)

    for addr in candidates:
        log(serial, "trying %s" % addr)
        r = adb(["connect", addr])
        out = r.stdout if r else ""
        log(serial, out.strip() or "(no output)")
        if "connected to" in out:
            if not identity_ok(addr, expected, serial):
                continue
            # Never cache the mDNS endpoint — its port is ephemeral.
            if addr != cached and addr != mdns_addr:
                os.makedirs(os.path.dirname(device_file), exist_ok=True)
                with open(device_file, "w") as f:
                    f.write(addr)
            _reset_backoff(serial, now=time.time())
            notify("Reconnected %s" % addr)
            return 0

    # Opportunistic: a purposefully-off device is not a failure state.
    # Anchor next_attempt_at to run-start time so probe latency doesn't push past StartInterval.
    updated = _record_failure(serial, now=run_started_at)
    failures = _as_nonneg_int(updated.get("failures"))
    log(
        serial,
        "unreachable on all candidates (opportunistic; failures=%d next_backoff=%ds)"
        % (failures, backoff_seconds(failures)),
    )
    return 0


def main(argv=None):
    raw_argv = list(argv if argv is not None else sys.argv[1:])
    force = "--force" in raw_argv
    args = [a for a in raw_argv if a != "--force"]
    if not os.path.exists(ADB):
        return 1
    trim_log()
    if not args or args == ["--all"]:
        for alias in _all_aliases(CONF):
            if force:
                _reconnect_one([alias], force=True)
            else:
                _reconnect_one([alias])
        return 0
    if force:
        return _reconnect_one(args, force=True)
    return _reconnect_one(args)


if __name__ == "__main__":
    sys.exit(main())
