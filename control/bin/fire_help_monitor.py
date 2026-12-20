#!/usr/bin/env python3
"""Mac launchd: help Fire OS hosts when Shizuku/Handsets look down.

Every 5 minutes: for each host with STAYTURGID_NO_LOCAL_ADB semantics (fireos-device),
if ADB reachable and shizuku_server / Handsets port look down, run
`control/bin/fire_peer_help.py` via Mac adb (fleet adbkey).

Also re-asserts **wireless debugging** (``adb_wifi_enabled=1``) whenever Mac
has a shell — Fire on-device repair cannot do this (no loopback adb), so the
toggle drifts off until Mac/USB help runs. With ShizukuTendCF r2842+ installed
it sends the app a plain HEADLESS_START instead (at most every 10 min) and
leaves the toggle to the app.

Logs: ~/.config/stayturgid/logs/fire-help.log
Disable: STAYTURGID_SKIP_FIRE_HELP=1
"""

from __future__ import annotations

import datetime
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control" / "lib"))


import fire_peer_help as fph

# No try/except: this job repairs a phone unattended, and without the device inventory helpers it would
# guess raw addresses (a stale LAN IP may belong to another tablet). A broken import must stop it.
import stayturgid_device as dev

ROOT = Path.home() / ".config" / "stayturgid"
CONF = Path(os.environ.get("STAYTURGID_DEVICES_CONF", ROOT / "devices.conf"))
# Hosts that need peer/Mac help (no Termux→5555). Override via env CSV.
FIRE_HOSTS = [h.strip() for h in os.environ.get("STAYTURGID_FIRE_HELP_HOSTS", "fireos-device").split(",") if h.strip()]
LOG = ROOT / "logs" / "fire-help.log"
STATE_DIR = ROOT / "state" / "fire-help"
SKIP = os.environ.get("STAYTURGID_SKIP_FIRE_HELP") == "1"
HANDSETS_PORT = int(os.environ.get("STAYTURGID_HANDSETS_PORT_HD8", "9012"))
CONSECUTIVE_LIMIT = 2


def ts() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg: str) -> None:
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG, "a") as f:
            f.write("%s  %s\n" % (ts(), msg))
    except OSError:
        pass


def read_devices():
    try:
        if not CONF.is_file():
            return
    except OSError:
        return
    try:
        rows = list(dev.iter_monitor_hosts(str(CONF)))
    except Exception:
        rows = None
    if rows is not None:
        yield from rows
        return
    try:
        content = CONF.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            name, _usb, ts_ip = parts[0], parts[1], parts[2]
            lan = parts[3] if len(parts) > 3 else "-"
            yield name, ts_ip, lan


_HOST_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_MAX_STATE_BYTES = 64


def _valid_host(host: str) -> bool:
    return bool(_HOST_RE.fullmatch(host)) and host != "." and ".." not in host


def read_state(host: str) -> int:
    if not _valid_host(host):
        log("Refusing state read for invalid host: %r" % (host,))
        return 0
    if os.path.islink(STATE_DIR):
        log("Refusing state read through symlinked state dir: %r" % (str(STATE_DIR),))
        return 0
    p = STATE_DIR / host
    if os.path.islink(p):
        log("Refusing state read through symlinked state file for host: %r" % (host,))
        return 0
    if os.path.dirname(os.path.realpath(p)) != os.path.realpath(STATE_DIR):
        log("Refusing state read outside state dir for host: %r" % (host,))
        return 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(p, flags)
    except OSError:
        return 0
    raw = b""
    f = None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return 0
        f = os.fdopen(fd, "rb")
        raw = f.read(_MAX_STATE_BYTES + 1)
    except OSError:
        return 0
    finally:
        try:
            if f is not None:
                f.close()
            else:
                os.close(fd)
        except OSError:
            pass
    if len(raw) > _MAX_STATE_BYTES:
        return 0
    try:
        text = raw.decode("ascii").strip()
        if not text or not text.isdigit():
            return 0
        return int(text)
    except (UnicodeDecodeError, ValueError):
        return 0


def write_state(host: str, n: int) -> None:
    if not _valid_host(host):
        log("Refusing state write for invalid host: %r" % (host,))
        return
    if os.path.islink(STATE_DIR):
        log("Refusing state write through symlinked state dir: %r" % (str(STATE_DIR),))
        return
    path = STATE_DIR / host
    if os.path.islink(path):
        log("Refusing state write to symlink target for host: %r" % (host,))
        return
    if os.path.dirname(os.path.realpath(path)) != os.path.realpath(STATE_DIR):
        log("Refusing state write outside state dir for host: %r" % (host,))
        return
    tmp_path: str | None = None
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        # Re-check after mkdir in case state_dir or target became a symlink.
        if os.path.islink(STATE_DIR):
            log("Refusing state write through symlinked state dir: %r" % (str(STATE_DIR),))
            return
        if os.path.islink(path):
            log("Refusing state write to symlink target for host: %r" % (host,))
            return
        fd, tmp_path = tempfile.mkstemp(prefix=".fire-help-", dir=STATE_DIR)
        f = None
        try:
            os.fchmod(fd, 0o600)
            f = os.fdopen(fd, "w", encoding="utf-8")
            f.write(str(n))
            f.flush()
        finally:
            if f is not None:
                f.close()
            else:
                os.close(fd)
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as e:
        log("Failed to write state for %s: %s" % (host, e))
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def adb_targets(name: str, ts_ip: str, lan_ip: str) -> list[str]:
    """Ordered adb endpoints: shared resolve_adb first (USB / mDNS wireless-debug),
    then classic LAN/TS :5555. Fire often only has wireless-debugging (random port).

    No raw LAN/TS endpoint is guessed: resolve_adb has already tried both and checked
    ro.serialno, and a stale LAN address may now belong to another tablet. A devices.conf
    row without a USB serial gets no endpoint at all (it cannot be identity-checked).
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(t: str) -> None:
        t = (t or "").strip()
        if not t or t in seen:
            return
        seen.add(t)
        out.append(t)

    try:
        usb = (dev.usb_serial_for(name) or "").strip()
    except (OSError, ValueError) as e:
        log("%s failed to read USB serial: %s" % (name, e))
        return out
    if usb in ("", "-"):
        log("%s has no USB serial in devices.conf: no identity-checked adb endpoint" % name)
        return out
    try:
        resolved = dev.resolve_adb(name)
    except Exception:
        resolved = ""
    # resolve_adb answers with the bare alias when nothing is reachable: not an endpoint to adb connect.
    resolved_str = resolved.strip() if isinstance(resolved, str) else ""
    if resolved_str and resolved_str != name:
        add(resolved_str)
    return out


# Manager labels in dumpsys and headless-start reports. A label conveys no signer or grant information.
_MANAGED_SHIZUKU_VERSION_RE = re.compile(r"(?:ShizukuTendCF|Shizuku\+)\s+\d+(?:\.\d+)*\.r(\d+)\b")


def shizuku_tendcf_revision(text: str | None) -> int | None:
    """Read the revision of either managed manager label in a diagnostic report."""
    match = _MANAGED_SHIZUKU_VERSION_RE.search(text or "")
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def ensure_wireless_debugging(target: str, name: str | None = None) -> str:
    """Keep Developer-options wireless debugging on (Mac shell only; Fire self-heal skip).

    A running Shizuku answers HEADLESS_START with "Already running" and does not
    touch the toggle, so this writes adb_wifi_enabled itself. One call per
    Fire-help pass is the rate limit.
    """
    del name  # kept so existing callers can still pass the host label
    try:
        fph._ensure_connected(target)
    except (SystemExit, OSError, subprocess.TimeoutExpired) as e:
        return "skip:%s" % e
    try:
        cur = fph._shell(target, "settings get global adb_wifi_enabled", timeout=10)
        val = (cur.stdout or "").strip().replace("\r", "")
        if val in ("1", "true"):
            return "up"
        fph._shell(target, "settings put global adb_wifi_enabled 1", timeout=10)
        time.sleep(1)
        again = fph._shell(target, "settings get global adb_wifi_enabled", timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "FAILED:%s" % e
    val2 = (again.stdout or "").strip().replace("\r", "")
    if val2 in ("1", "true"):
        return "repaired"
    return "FAILED:%s" % val2


def needs_help(target: str) -> tuple[bool, bool]:
    """Return (need_shizuku, need_handsets)."""
    try:
        fph._ensure_connected(target)
    except (SystemExit, OSError, subprocess.TimeoutExpired) as e:
        log("%s connect fail: %s" % (target, e))
        return False, False
    try:
        sh = fph._shell(target, "pgrep -f '[s]hizuku_(plus_)?server' >/dev/null && echo up", timeout=10)
        need_sh = "up" not in (sh.stdout or "")
        hs = fph._shell(
            target,
            "toybox nc -z 127.0.0.1 %d >/dev/null 2>&1 && echo up || echo down" % HANDSETS_PORT,
            timeout=10,
        )
        need_hs = "up" not in (hs.stdout or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        log("%s probe fail: %s" % (target, e))
        return False, False
    return need_sh, need_hs


def help_host(name: str, ts_ip: str, lan_ip: str) -> None:
    # Soft-health path may be SSH-only; still try full adb candidate list for help.
    targets = adb_targets(name, ts_ip, lan_ip)
    if not targets:
        log("%s no adb targets" % name)
        return
    try:
        usb = (dev.usb_serial_for(name) or "").strip()
    except (OSError, ValueError) as e:
        log("%s failed to read USB serial: %s" % (name, e))
        return
    if usb in ("", "-"):
        log("%s has no USB serial in devices.conf: no identity-checked adb endpoint" % name)
        return
    target = None
    for t in targets:
        try:
            fph._ensure_connected(t)
        except (SystemExit, OSError, subprocess.TimeoutExpired):
            continue
        # Whatever answered must be this device, not the phone that now holds its old address.
        try:
            identity_ok = t == usb or dev.endpoint_identity_ok(t, usb, report=log)
        except (OSError, subprocess.TimeoutExpired) as e:
            log("%s identity check error for %s: %s" % (name, t, e))
            continue
        if not identity_ok:
            continue
        target = t
        break
    if not target:
        log("%s adb connect failed all targets (%s)" % (name, ",".join(targets[:4])))
        fails = read_state(name) + 1
        write_state(name, fails)
        return

    wifi = ensure_wireless_debugging(target, name)
    if wifi not in ("up", "repaired", "app"):
        log("%s wireless-debug %s via %s" % (name, wifi, target))
    elif wifi == "repaired":
        log("%s wireless-debug re-enabled via %s" % (name, target))

    need_sh, need_hs = needs_help(target)
    if not need_sh and not need_hs:
        if read_state(name) >= CONSECUTIVE_LIMIT:
            log("%s RECOVERED (shizuku+handsets up)" % name)
        write_state(name, 0)
        log("%s ok via %s wifi=%s" % (name, target, wifi))
        return

    actions = ["wifi=%s" % wifi]
    if need_sh:
        try:
            rc = fph.cmd_shizuku_start(target)
        except (SystemExit, OSError, subprocess.TimeoutExpired) as e:
            log("%s shizuku start error via %s: %s" % (name, target, e))
            rc = 1
        actions.append("shizuku=%s" % ("ok" if rc == 0 else "fail"))
    if need_hs:
        try:
            rc = fph.cmd_handsets_start(target, HANDSETS_PORT)
        except (SystemExit, OSError, subprocess.TimeoutExpired) as e:
            log("%s handsets start error via %s: %s" % (name, target, e))
            rc = 1
        actions.append("handsets=%s" % ("ok" if rc == 0 else "fail"))
    log("%s help via %s: %s" % (name, target, " ".join(actions)))
    # Re-check
    need_sh2, need_hs2 = needs_help(target)
    if need_sh2 or need_hs2:
        write_state(name, read_state(name) + 1)
    else:
        write_state(name, 0)


def main() -> int:
    if SKIP:
        return 0
    try:
        if not CONF.is_file():
            return 0
    except OSError as e:
        log("cannot access %s: %s" % (CONF, e))
        return 0
    try:
        devices = list(read_devices())
    except Exception as e:
        log("failed reading devices from %s: %s" % (CONF, e))
        return 0
    for name, ts_ip, lan_ip in devices:
        if name not in FIRE_HOSTS:
            continue
        try:
            help_host(name, ts_ip, lan_ip)
        except Exception as e:
            log("%s error: %s" % (name, e))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
