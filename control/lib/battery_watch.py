#!/usr/bin/env python3
"""Battery watch on the Mac hub: tell the operator before a device dies where it lies.

A phone lost in a messy room is findable (Find Hub, the locate sound) only while it has
battery. Called at the end of every fleet_health_monitor pass (launchd, ~15 min); also
runnable by hand. Reads each phone's ~/.stayturgid/state/batt_status.json (written by
stayturgid_battery_alarm.py) over ssh, and this Mac's own battery from pmset. Sends to
the Hermes Telegram Inbox, and to ntfy.sh when ~/.config/stayturgid/ntfy_topic exists.

Alerts, each once until that device next charges:
  - phone: under 2 h left at its measured drain, or at/below 15%
  - this Mac: under 30 min left (pmset's own estimate)
  - phone: not on a charger for 24 h
Plus a 21:00 roll call of everything unplugged and under 50%, or unreachable.

    control/lib/battery_watch.py            one pass over devices.conf
    control/lib/battery_watch.py --dry-run  print what would be sent; send nothing
    control/lib/battery_watch.py --test     send a test notice to every channel
"""

from __future__ import annotations

import datetime
import http.client
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hermes_notify  # noqa: E402

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_TOPIC_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_MAX_TOPIC_BYTES = 4096
_MAX_STATE_BYTES = 4 * 1024 * 1024
_MAX_STATUS_BYTES = 1_048_576


def _has_ctrl(value: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _sanitize(value: str) -> str:
    return "".join(ch if 0x20 <= ord(ch) and not (0x7F <= ord(ch) <= 0x9F) else " " for ch in value)


def _safe_home() -> str:
    home = os.environ.get("HOME", "").strip()
    if not home or _has_ctrl(home):
        return ""
    return home


_HOME = _safe_home()
ROOT = os.path.join(_HOME, ".config", "stayturgid") if _HOME else ""
STATE_FILE = os.path.join(ROOT, "state", "battery-watch.json") if ROOT else ""
NTFY_TOPIC_FILE = os.path.join(ROOT, "ntfy_topic") if ROOT else ""
DEVICE_STATUS = "~/.stayturgid/state/batt_status.json"
PHONE_ETA_MIN, PHONE_PCT = 120, 15
MAC_ETA_MIN = 30
NO_CHARGE_H = 24
ROLLCALL_H, ROLLCALL_PCT = 21, 50
Status = dict[str, Any]
STALE_MIN = 45  # a status older than this is "last seen", not current


def _finite_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        out = float(value)
    except (OverflowError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _safe_fromtimestamp(ts: object) -> datetime.datetime | None:
    value = _finite_number(ts)
    if value is None:
        return None
    try:
        return datetime.datetime.fromtimestamp(value)
    except (OverflowError, OSError, ValueError):
        return None


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key: %r" % (key,))
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError("non-finite JSON constant: %s" % token)


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON float: %s" % token)
    return value


def _strict_json_loads(text: str) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be str")
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid JSON") from exc


def _validate_file_path(path: object) -> str:
    if not isinstance(path, str) or not path or _has_ctrl(path) or path.endswith("/"):
        raise ValueError("invalid file path")
    return path


def _read_regular_file_utf8(path: str, *, max_bytes: int) -> str:
    _validate_file_path(path)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("invalid max_bytes")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file: %s" % path)
        if st.st_size > max_bytes:
            raise ValueError("file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError("file exceeds size limit")
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8")


def _write_json_atomic(path: str, payload: dict[str, Any]) -> None:
    _validate_file_path(path)
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    data = json.dumps(payload, allow_nan=False).encode("utf-8")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise OSError("refusing to overwrite non-regular file: %s" % path)
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=parent)
    closed = False
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write to temporary file")
            written += n
        os.fsync(fd)
        os.close(fd)
        closed = True
        os.replace(tmp_path, path)
    except BaseException:
        if not closed:
            os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _valid_host(host: object) -> bool:
    if not isinstance(host, str) or not host or host.startswith("-"):
        return False
    if _has_ctrl(host) or any(ch.isspace() for ch in host):
        return False
    return True


def device_status(host: str) -> Status | None:
    """The phone's batt_status.json; None if unreachable, {} if it has none yet."""
    if not _valid_host(host):
        return None
    try:
        r = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=8",
                "-o",
                "LogLevel=ERROR",
                "--",
                host,
                "cat " + DEVICE_STATUS,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        rc: object = r.returncode
        if type(rc) is not int or rc == 255:  # ssh could not connect or invalid return code
            return None
        if rc != 0:  # {}: no status file yet
            return {}
        if not isinstance(r.stdout, str) or len(r.stdout.encode("utf-8")) > _MAX_STATUS_BYTES:
            return {}
        data = _strict_json_loads(r.stdout)
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}
    except (OSError, subprocess.TimeoutExpired):
        return None


def parse_pmset(out: str, now: float) -> Status | None:
    """pmset -g batt -> the same shape as a phone's batt_status.json."""
    now_f = _finite_number(now)
    if not isinstance(out, str) or now_f is None:
        return None
    m = re.search(r"(\d+)%; ([^;]+);\s*(?:(\d+):(\d+) remaining)?", out)
    if not m or "InternalBattery" not in out:
        return None
    pct_s, status_s, hours_s, mins_s = m.group(1), m.group(2), m.group(3), m.group(4)
    if pct_s is None or status_s is None:
        return None
    status_text = status_s.strip()
    on_charger_flag = "AC Power" in out or status_text in ("charging", "charged", "finishing charge")
    try:
        eta = (
            int(hours_s) * 60 + int(mins_s)
            if hours_s is not None and mins_s is not None and not on_charger_flag
            else None
        )
        pct = int(pct_s)
    except ValueError:
        return None
    return {
        "ts": int(now_f),
        "pct": pct,
        "status": status_text,
        "on_charger": on_charger_flag,
        "eta_min": eta,
    }


def mac_status(now: float) -> Status | None:
    try:
        r = subprocess.run(
            ["pmset", "-g", "batt"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    rc: object = r.returncode
    if type(rc) is not int or rc != 0 or not isinstance(r.stdout, str):
        return None
    return parse_pmset(r.stdout, now)


def on_charger(st: Status) -> bool:
    if "on_charger" in st:
        return bool(st["on_charger"])
    return st.get("status") in ("CHARGING", "FULL") or st.get("plugged", "UNPLUGGED") not in ("UNPLUGGED", "")


def _hm(minutes: float) -> str:
    value = _finite_number(minutes)
    if value is None:
        return "0m"
    try:
        mins = max(0, int(value))
    except (OverflowError, ValueError):
        return "0m"
    return "%dh%02dm" % divmod(mins, 60) if mins >= 60 else "%dm" % mins


def evaluate(name: str, st: Status, mem: dict[str, Any], now: float, *, computer: bool = False) -> list[str]:
    """Messages due for one device; updates its slot in mem (the persisted state)."""
    st_raw: object = st
    if not isinstance(st_raw, dict):
        return []
    now_f = _finite_number(now)
    ts = _finite_number(st.get("ts"))
    if now_f is None or ts is None:
        return []
    age = now_f - ts
    if not math.isfinite(age) or age > STALE_MIN * 60:
        return []
    if on_charger(st):
        mem.pop(name, None)
        return []
    seen = mem.get(name)
    if not isinstance(seen, dict):
        seen = {}
        mem[name] = seen
    msgs: list[str] = []
    eta = _finite_number(st.get("eta_min"))
    if eta is not None:
        adj_eta = eta - age / 60
        eta = adj_eta if math.isfinite(adj_eta) else None
    pct_f = _finite_number(st.get("pct"))
    pct = pct_f if pct_f is not None else 100.0
    if computer:
        low = eta is not None and eta <= MAC_ETA_MIN
    else:
        low = (eta is not None and eta <= PHONE_ETA_MIN) or pct <= PHONE_PCT
    if low and not seen.get("low"):
        seen["low"] = True
        left = ", ~%s left" % _hm(eta) if eta is not None else ""
        msgs.append("%s battery %d%%%s, not charging. Plug it in while it can still be found." % (name, int(pct), left))
    last = _finite_number(st.get("last_charged"))
    if not computer and last is not None and last > 0 and not seen.get("nocharge"):
        since = now_f - last
        if math.isfinite(since) and since > NO_CHARGE_H * 3600:
            seen["nocharge"] = True
            msgs.append(
                "%s has not been on a charger for %dh (battery %d%%). Is it lost?"
                % (name, int(since // 3600), int(pct))
            )
    return msgs


def rollcall(statuses: dict[str, Status | None], mem: dict[str, Any], now: float) -> str | None:
    """21:00 roll call (once a day, skipped if the Mac slept through the 21:00 hour)."""
    now_f = _finite_number(now)
    t = _safe_fromtimestamp(now_f)
    if now_f is None or t is None:
        return None
    today = t.strftime("%Y-%m-%d")
    if t.hour != ROLLCALL_H or mem.get("rollcall") == today:
        return None
    mem["rollcall"] = today
    lines: list[str] = []
    for name, st in statuses.items():
        if st is None:
            lines.append("%s: unreachable" % name)
            continue
        if not isinstance(st, dict) or not st:
            continue
        ts = _finite_number(st.get("ts"))
        age = (now_f - ts) if ts is not None else math.inf
        if ts is None or not math.isfinite(age) or age > STALE_MIN * 60:
            seen_dt = _safe_fromtimestamp(ts)
            seen = seen_dt.strftime("%a %H:%M") if seen_dt is not None else "unknown"
            pct_f = _finite_number(st.get("pct"))
            pct = int(pct_f) if pct_f is not None else 0
            lines.append("%s: %d%% when last seen %s" % (name, pct, seen))
        elif not on_charger(st):
            pct_f = _finite_number(st.get("pct"))
            pct_val = pct_f if pct_f is not None else 100.0
            if pct_val < ROLLCALL_PCT:
                lines.append("%s: %d%%, unplugged" % (name, int(pct_val)))
    return ("Bedtime charger roll call: " + "; ".join(lines)) if lines else None


def ntfy(msg: str) -> None:
    msg_raw: object = msg
    if not isinstance(msg_raw, str):
        return
    try:
        topic = _read_regular_file_utf8(NTFY_TOPIC_FILE, max_bytes=_MAX_TOPIC_BYTES).strip()
    except (OSError, ValueError):
        return
    if not topic or topic in (".", "..") or not _TOPIC_RE.fullmatch(topic):
        return
    req = urllib.request.Request(
        "https://ntfy.sh/" + topic,
        data=msg.encode("utf-8", errors="replace"),
        headers={"Title": "stayturgid battery", "Priority": "high", "Tags": "battery"},
    )
    try:
        urllib.request.urlopen(req, timeout=15).close()  # nosec B310 - fixed https://ntfy.sh URL
    except (OSError, http.client.HTTPException, ValueError):
        pass


def send(msg: str) -> None:
    try:
        hermes_notify.notify("battery", msg)
    except Exception:
        pass
    ntfy(msg)


def _load() -> dict[str, Any]:
    try:
        text = _read_regular_file_utf8(STATE_FILE, max_bytes=_MAX_STATE_BYTES)
        data = _strict_json_loads(text)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save(mem: dict[str, Any]) -> None:
    if not isinstance(mem, dict):
        raise ValueError("state must be a dict")
    _write_json_atomic(STATE_FILE, mem)


def run(hosts: list[str], now: float | None = None, *, dry: bool = False) -> list[str]:
    if now is None:
        now_f = datetime.datetime.now().timestamp()
    else:
        checked = _finite_number(now)
        if checked is None:
            raise ValueError("now must be a finite number")
        now_f = checked
    mem = _load()
    devices = mem.get("devices")
    if not isinstance(devices, dict):
        devices = {}
        mem["devices"] = devices
    last_map = devices.get("_last")
    if not isinstance(last_map, dict):
        last_map = {}
        devices["_last"] = last_map
    statuses: dict[str, Status | None] = {}
    msgs: list[str] = []
    valid_hosts = [host for host in hosts if _valid_host(host)]
    for host in valid_hosts:
        st = statuses[host] = device_status(host)
        if not st:
            continue
        last_map[host] = st  # last known, for the roll call
        msgs += evaluate(host, st, devices, now_f)
    mac = mac_status(now_f)
    if mac:
        statuses["mac"] = mac
        msgs += evaluate("mac", mac, devices, now_f, computer=True)
    for host in valid_hosts:  # unreachable: report the last status seen, if any
        if statuses[host] is None:
            cached = last_map.get(host)
            statuses[host] = cached if isinstance(cached, dict) else None
    call = rollcall(statuses, mem, now_f)
    if call:
        msgs.append(call)
    if not dry:
        for m in msgs:
            send(m)
        _save(mem)
    return msgs


def main(argv: list[str]) -> int:
    if argv not in ([], ["--dry-run"], ["--test"]):
        print("usage: battery_watch.py [--dry-run | --test]", file=sys.stderr)
        return 2
    try:
        if argv == ["--test"]:
            send("test notice from control/lib/battery_watch.py")
            return 0
        dry = argv == ["--dry-run"]
        if not dry:
            _validate_file_path(STATE_FILE)
        import stayturgid_device as dev

        hosts = [row[0] for row in dev.iter_devices_conf()]
        for m in run(hosts, dry=dry):
            print(_sanitize(m))
        return 0
    except (OSError, ValueError) as exc:
        msg = _sanitize(str(exc)).strip() or type(exc).__name__
        print(f"battery_watch: {msg}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
