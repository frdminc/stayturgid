#!/usr/bin/env python3
"""Dead-man's switch: alert when a device is unreachable on ALL access paths.

Runs every 15 minutes via launchd (StartInterval from stayturgid_interval_sec: 900;
installed by ansible/playbooks/control_node/agents.yml).
For each device it checks every known address for (a) an ADB connection and
(b) an open SSH port. Only when every path fails for CONSECUTIVE_LIMIT
consecutive runs does it fire a macOS notification — one per outage, not one
per run. Recovery resets the counter and notifies once.

Soft health (watchdog/a11y/sshd echo) is a separate agent:
`control/bin/fleet_health_monitor.py` -> com.stayturgid.fleet-health.

Device list comes from ~/.config/stayturgid/devices.conf (generated from the
Ansible inventory) — no device facts live here.
"""

from __future__ import annotations

import math
import os
import socket
import subprocess
import sys
import tempfile
from types import ModuleType

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_LIB = os.path.join(_REPO, "control", "lib")
for _p in (_REPO, _LIB):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import control.lib.hermes_notify as hermes_notify
from control.lib.site_logging import (
    INFO,
    NOTICE,
    WARNING,
    log,
    trim_log,
)

stats: ModuleType | None
try:
    import control.lib.stats as stats
except Exception:
    stats = None
try:
    from stayturgid_device import adb_bin as _adb_bin

    ADB = _adb_bin()
except ImportError:
    ADB = os.environ.get("STAYTURGID_ADB", "/opt/homebrew/bin/adb")

ROOT = os.path.join(os.path.expanduser("~"), ".config", "stayturgid")
CONF = os.environ.get("STAYTURGID_DEVICES_CONF", os.path.join(ROOT, "devices.conf"))
STATE_DIR = os.path.join(ROOT, "state", "access-monitor")
LOG_NAME = "access-monitor.log"
CONSECUTIVE_LIMIT = 2
SSH_PORT = 8022
_MAX_TCP_TIMEOUT = 3600.0
_MAX_STATE_CHARS = 64


def _access_log(level: int, msg: str) -> None:
    log(LOG_NAME, level, msg, also_print=False)


def notify(title, message, sound=None):
    # Hermes only (no macOS notification); `sound` is accepted for old callers and ignored.
    hermes_notify.notify(title, message)


def read_devices(conf_path):
    """Yield (name, tailscale_ip, lan_ip) from devices.conf."""
    try:
        from stayturgid_device import iter_monitor_hosts
    except Exception:
        iter_monitor_hosts = None
    if iter_monitor_hosts is not None:
        yield from iter_monitor_hosts(conf_path)
        return
    try:
        with open(conf_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 3:
                    name, _usb, ts_ip = parts[0], parts[1], parts[2]
                    lan = parts[3] if len(parts) > 3 else "-"
                    yield name, ts_ip, lan
    except OSError:
        return


def _usb_serial(name):
    # No try/except: a broken import must stop the monitor, not silently switch the identity check off.
    from stayturgid_device import usb_serial_for

    return usb_serial_for(name, CONF)


def _identity_ok(addr, usb_serial):
    """The device at ``addr`` is the inventory's (ro.serialno == usb_serial); see stayturgid_device."""
    from stayturgid_device import endpoint_identity_ok

    return endpoint_identity_ok(addr, usb_serial, report=lambda m: _access_log(WARNING, m))


def _valid_adb_addr(addr):
    if not isinstance(addr, str) or not addr or addr.startswith("-"):
        return False
    return not any(ch.isspace() or ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in addr)


def adb_reachable(addrs, usb_serial="-"):
    """First adb endpoint that answers and is the inventory device (stale LAN IPs may be another phone's)."""
    try:
        listed = (
            subprocess.run(
                [ADB, "devices"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15,
            ).stdout
            or ""
        )
    except (OSError, subprocess.SubprocessError, ValueError, OverflowError):
        listed = ""
    for addr in addrs:
        if not _valid_adb_addr(addr):
            _access_log(WARNING, "skipping invalid adb address: %r" % (addr[:80] if isinstance(addr, str) else addr,))
            continue
        if "%s\tdevice" % addr in listed:
            if _identity_ok(addr, usb_serial):
                return "adb:%s" % addr
            continue
        try:
            out = (
                subprocess.run(
                    [ADB, "connect", addr],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=15,
                ).stdout
                or ""
            )
            if "connected to" in out and _identity_ok(addr, usb_serial):
                return "adb:%s" % addr
        except (OSError, subprocess.SubprocessError, ValueError, OverflowError):
            pass
    return None


def tcp_open(host, port, timeout=5):
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return False
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return False
    try:
        timeout_f = float(timeout)
    except (ValueError, OverflowError):
        return False
    if not math.isfinite(timeout_f) or timeout_f <= 0:
        return False
    timeout_f = min(timeout_f, _MAX_TCP_TIMEOUT)
    try:
        with socket.create_connection((host, port), timeout=timeout_f):
            return True
    except (OSError, ValueError, OverflowError):
        return False


def read_state(state_file):
    try:
        with open(state_file, encoding="utf-8", errors="replace") as f:
            raw = f.read(_MAX_STATE_CHARS + 1)
        if len(raw) > _MAX_STATE_CHARS or not raw.isascii():
            return 0
        text = raw.strip()
        if not text:
            return 0
        value = int(text)
        return value if value >= 0 else 0
    except (OSError, ValueError):
        return 0


def write_state(state_file, n):
    tmp_path = None
    try:
        abs_path = os.path.abspath(state_file)
        parent = os.path.dirname(abs_path)
        fd, tmp_path = tempfile.mkstemp(
            prefix=os.path.basename(abs_path) + ".",
            suffix=".tmp",
            dir=parent,
        )
        try:
            os.fchmod(fd, 0o600)
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with f:
            f.write(str(n))
            f.flush()
        os.replace(tmp_path, abs_path)
        tmp_path = None
    except OSError:
        pass
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _alert_on_offline(name: str) -> bool:
    """Devices are opportunistic by default; alert on offline only when opted in."""
    try:
        from stayturgid_device import device_flag_bool

        return device_flag_bool(name, "alert_on_offline", default=False, conf_path=CONF)
    except Exception:
        return False


def _is_safe_device_name(name):
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    return not any(ch in name for ch in ("/", "\\", "\x00"))


def _safe_notify(name, title, message, sound=None):
    try:
        if sound is None:
            notify(title, message)
        else:
            notify(title, message, sound=sound)
    except Exception as exc:
        _access_log(WARNING, "%s notify failed: %s" % (name, exc))


def _safe_record_event(name, status):
    if not stats:
        return
    try:
        stats.record_event("device_status", name, status=status)
    except Exception as exc:
        _access_log(WARNING, "%s stats.record_event failed: %s" % (name, exc))


def check_device(name, ts_ip, lan_ip, *, alert_on_offline: bool | None = None):
    if not _is_safe_device_name(name):
        _access_log(WARNING, "rejecting unsafe device name: %r" % (name,))
        return

    addrs = []
    if lan_ip != "-":
        addrs.append("%s:5555" % lan_ip)
    addrs.append("%s:5555" % ts_ip)

    if alert_on_offline is None:
        alert_on_offline = _alert_on_offline(name)

    state_file = os.path.join(STATE_DIR, name)
    fails = read_state(state_file)

    ok = adb_reachable(addrs, _usb_serial(name))
    if not ok and tcp_open(ts_ip, SSH_PORT):
        ok = "ssh:%s" % ts_ip

    if ok:
        if fails >= CONSECUTIVE_LIMIT:
            _access_log(NOTICE, "%s RECOVERED via %s" % (name, ok))
            if alert_on_offline:
                _safe_notify(name, "stayturgid access", "%s reachable again (%s)" % (name, ok))
            _safe_record_event(name, "online")
        write_state(state_file, 0)
    else:
        fails += 1
        write_state(state_file, fails)
        if alert_on_offline:
            _access_log(WARNING, "%s unreachable on all paths (consecutive: %d)" % (name, fails))
        else:
            _access_log(INFO, "%s offline/unreachable (opportunistic; consecutive: %d)" % (name, fails))
        if fails == CONSECUTIVE_LIMIT:
            if alert_on_offline:
                _safe_notify(
                    name,
                    "stayturgid access LOST",
                    "%s unreachable on ALL paths (ADB + SSH) for ~10 min" % name,
                    sound="Basso",
                )
            _safe_record_event(name, "offline")


def main():
    try:
        if not os.path.exists(ADB):
            return 1
        if not os.path.exists(CONF):
            return 0
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
        except OSError as exc:
            msg = "failed to create state dir %s: %s" % (STATE_DIR, exc)
            _access_log(WARNING, msg)
            print("access_monitor: %s" % msg, file=sys.stderr)
            return 1
        try:
            trim_log(os.path.join(ROOT, "logs", LOG_NAME), max_age_days=30, max_lines=2000)
        except OSError as exc:
            msg = "failed to trim log: %s" % exc
            _access_log(WARNING, msg)
            print("access_monitor: %s" % msg, file=sys.stderr)
        for name, ts_ip, lan_ip in read_devices(CONF):
            check_device(name, ts_ip, lan_ip)
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
