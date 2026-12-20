#!/usr/bin/env python3
"""Fleet dashboard — Flask + HTMX web UI on port 4097.

Reads the same log files as the existing monitors (fleet-health.log,
firerpa-health.log, access-monitor state). Adds optional live probe via
fleet_health.probe_device(). Serves HTMX partials for auto-refreshing
device status cards.

Usage:
  python3 control/bin/dashboard.py [--port 4097]
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[2]
_CONTROL = _REPO / "control"
_LIB = _CONTROL / "lib"
_BIN = _CONTROL / "bin"

for d in [_LIB, _BIN]:
    if str(d) not in sys.path:
        sys.path.append(str(d))
if str(_REPO) not in sys.path:
    sys.path.append(str(_REPO))

from check_fleet_health import read_consecutive as read_fleet_consecutive
from flask import Flask, render_template_string, request
from fleet_health import ISSUE_HINTS, evaluate_health
from fleet_health import probe_device as live_probe
from markupsafe import Markup, escape
from stayturgid_device import SSH_OPTS, PrivShell, adb_bin, iter_devices_conf, resolve_ssh_host

import control.lib.stats as _stats

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SAFE_STATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_TEMPLATE_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_STATE_INT_RE = re.compile(r"^[0-9]{1,16}$")

_MAX_LOG_BYTES = 16 * 1024 * 1024
_MAX_STATE_FILE_BYTES = 64
_MAX_JSON_BYTES = 64 * 1024
_MAX_TEMPLATE_BYTES = 2 * 1024 * 1024
_MAX_SUBPROCESS_TIMEOUT_S = 86400.0

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s]+@")
_URL_SECRET_PARAM_RE = re.compile(
    r"([?&#](?:token|access_token|refresh_token|id_token|api_?key|key|secret|client_secret|"
    r"password|passwd|auth|authorization|sig|signature|session|sessionid|cookie|code)=)[^&#\s]*",
    re.IGNORECASE,
)


def _has_unsafe_chars(value: str) -> bool:
    return "\x00" in value or any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in value)


def _safe_home() -> Path | None:
    """Return HOME as an absolute Path without pwd fallback, rejecting unsafe values."""
    raw = os.environ.get("HOME")
    if not raw or raw != raw.strip() or _has_unsafe_chars(raw):
        return None
    if not os.path.isabs(raw):
        return None
    return Path(raw)


def _is_safe_arg_token(value: object) -> bool:
    if not isinstance(value, str) or not value or value.startswith("-"):
        return False
    if any(ch.isspace() for ch in value):
        return False
    return not _has_unsafe_chars(value)


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout overflows float") from exc
    if not math.isfinite(value) or value <= 0 or value > _MAX_SUBPROCESS_TIMEOUT_S:
        raise ValueError(f"timeout must be in (0, {_MAX_SUBPROCESS_TIMEOUT_S}]")
    return value


def _sanitize_detail(text: str, *, max_len: int = 180) -> str:
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = "".join(
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in cleaned
        if ch in ("\r", "\n", "\t") or unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATEGORIES
    )
    cleaned = _URL_USERINFO_RE.sub(r"\1***@", cleaned)
    cleaned = _URL_SECRET_PARAM_RE.sub(r"\1***", cleaned)
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return "no UID-2000 response"
    return cleaned[:max_len]


def _read_regular_text(
    path: Path | str | None,
    *,
    max_bytes: int = _MAX_LOG_BYTES,
    errors: str = "replace",
    dir_fd: int | None = None,
) -> str | None:
    """Read a UTF-8 regular file without following symlinks, bounded to ``max_bytes``."""
    if path is None or isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        return None
    raw_path = os.fspath(path)
    if not raw_path or "\x00" in raw_path:
        return None
    fd: int | None = None
    try:
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        if dir_fd is None:
            fd = os.open(raw_path, flags)
        else:
            fd = os.open(raw_path, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors=errors)
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _reject_surrogates(value: Any) -> None:
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                raise ValueError("JSON string contains lone surrogate")
        elif isinstance(item, dict):
            for k, v in item.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(item, list):
            stack.extend(item)


def _loads_strict_json(raw: str | bytes | bytearray, *, max_bytes: int = _MAX_JSON_BYTES) -> Any:
    """Parse strict JSON with size cap, no NaN/Infinity/1e999, no dup keys, no lone surrogates."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise ValueError("JSON payload exceeds size cap")
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON payload is not valid UTF-8") from exc
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("JSON payload contains invalid Unicode") from exc
        if len(encoded) > max_bytes:
            raise ValueError("JSON payload exceeds size cap")
        text = raw
    else:
        raise ValueError("JSON payload must be str or bytes")

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant: {token}")

    def _strict_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"non-finite JSON number: {token}")
        return value

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError("JSON object key contains lone surrogate")
            if key in obj:
                raise ValueError(f"duplicate JSON key: {key!r}")
            obj[key] = value
        return obj

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_float=_strict_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except RecursionError as exc:
        raise ValueError("JSON payload nesting too deep") from exc
    _reject_surrogates(parsed)
    return parsed


def _atomic_write_json(path: Path | str, payload: Any, *, max_bytes: int = _MAX_JSON_BYTES) -> None:
    """Atomically write strict JSON to ``path`` with 0o600 permissions."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    raw_path = os.fspath(path)
    if not raw_path or "\x00" in raw_path or raw_path.endswith(("/", "\\")):
        raise ValueError("invalid JSON target path")
    target = Path(raw_path)
    target_name = target.name
    if not target_name or target_name in (".", "..") or "/" in target_name or "\\" in target_name:
        raise ValueError("invalid JSON target filename")
    encoded = json.dumps(payload, indent=2, allow_nan=False).encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise ValueError("JSON payload exceeds size cap")

    dir_fd: int | None = None
    tmp_fd: int | None = None
    tmp_name: str | None = None
    replaced = False
    try:
        dir_fd = os.open(str(target.parent), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        try:
            existing = os.stat(target_name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise OSError(errno.ELOOP, "refusing to replace non-regular file")

        open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
        for _ in range(8):
            candidate = f".{target_name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
            try:
                tmp_fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd is None or tmp_name is None:
            raise FileExistsError("could not allocate unique temp file")

        os.fchmod(tmp_fd, 0o600)
        view = memoryview(encoded)
        while view:
            written = os.write(tmp_fd, view)
            if written <= 0:
                raise OSError(errno.EIO, "short write")
            view = view[written:]
        os.fsync(tmp_fd)
        try:
            os.close(tmp_fd)
        finally:
            tmp_fd = None
        os.replace(tmp_name, target_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    except BaseException:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
            tmp_fd = None
        if tmp_name is not None and not replaced and dir_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


_INITIAL_HOME = _safe_home()
ROOT: Path | None = _INITIAL_HOME / ".config" / "stayturgid" if _INITIAL_HOME is not None else None
_INITIAL_ROOT = ROOT
FLEET_LOG: Path | None = ROOT / "logs" / "fleet-health.log" if ROOT is not None else None
FIRERPA_LOG: Path | None = ROOT / "logs" / "firerpa-health.log" if ROOT is not None else None
ERROR_LOG: Path | None = ROOT / "logs" / "errors.log" if ROOT is not None else None
DEVICES_CONF: Path | None = ROOT / "devices.conf" if ROOT is not None else None
ACCESS_STATE: Path | None = ROOT / "state" / "access-monitor" if ROOT is not None else None
DEFAULT_PORT = 4097


def _pending_ui_path() -> Path | None:
    if ROOT is not _INITIAL_ROOT:
        return ROOT / "state" / "pending_ui.json" if ROOT is not None else None
    home = _safe_home()
    if home is None:
        return None
    return home / ".config" / "stayturgid" / "state" / "pending_ui.json"


def _iter_devices():
    if DEVICES_CONF is None:
        return ()
    return iter_devices_conf(str(DEVICES_CONF))


def _find_device_row(host: object) -> tuple[str, str, str, str, str] | None:
    if not _is_safe_arg_token(host):
        return None
    for name, usb, ts_ip, lan, label in _iter_devices():
        if name == host:
            return (name, usb, ts_ip, lan, label)
    return None


app = Flask(
    __name__,
    template_folder=str(_CONTROL / "templates"),
    static_folder=str(_CONTROL / "static"),
    static_url_path="/static",
)

TAILNET = "example.ts.net"
OC_WEB_URL = f"https://mac.{TAILNET}/opencode/"
NETWORK_URL = f"https://mac.{TAILNET}/"


def _parse_log_ts(s: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _age_s(ts: dt.datetime) -> float:
    return (dt.datetime.now() - ts).total_seconds()


def _age_str(sec: float) -> str:
    if sec < 60:
        return f"{int(sec)}s"
    if sec < 3600:
        return f"{int(sec / 60)}m"
    return f"{int(sec / 3600)}h"


def _badge(value: str, mapping: dict[str, str]) -> str:
    cls = mapping.get(value, "unknown")
    return f'<span class="badge {cls}">{value}</span>'


# ---------------------------------------------------------------------------
# fleet-health.log parsing
# ---------------------------------------------------------------------------
def _parse_space_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for token in text.split():
        if "=" not in token:
            continue
        k, v = token.split("=", 1)
        out[k.strip()] = v.strip()
    return out


_HEALTH_LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?:[A-Z]+\s+)?(\S+)\s+via\s+(\S+):\s+(.*)$")


def _latest_fleet_health() -> dict[str, dict]:
    """host -> {ts, via, **kv_pairs} for latest scrape per host."""
    out: dict[str, dict] = {}
    text = _read_regular_text(FLEET_LOG, max_bytes=_MAX_LOG_BYTES)
    if text is None:
        return out
    for line in text.splitlines():
        m = _HEALTH_LINE_RE.search(line.strip())
        if not m:
            continue
        ts_s, host, via, rest = m.group(1), m.group(2), m.group(3), m.group(4)
        ts = _parse_log_ts(ts_s)
        if ts is None:
            continue
        body: dict[str, Any] = dict(_parse_space_kv(rest))
        body["ts"] = ts
        body["via"] = via
        body["host"] = host
        out[host] = body
    return out


# ---------------------------------------------------------------------------
# firerpa-health.log parsing
# ---------------------------------------------------------------------------
_FIRERPA_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?:[A-Z]+\s+)?(\S+)\s+via\s+firerpa:(\S+):\s+(.*)$"
)


def _latest_firerpa_health() -> dict[str, dict]:
    """host -> {ts, firerpa_ip, firerpa_ver, sshd, shizuku, issues}."""
    out: dict[str, dict] = {}
    text = _read_regular_text(FIRERPA_LOG, max_bytes=_MAX_LOG_BYTES)
    if text is None:
        return out
    for line in text.splitlines():
        m = _FIRERPA_LINE_RE.search(line.strip())
        if not m:
            continue
        ts_s, host, ip, rest = m.group(1), m.group(2), m.group(3), m.group(4)
        ts = _parse_log_ts(ts_s)
        if ts is None:
            continue
        kv = _parse_space_kv(rest)
        out[host] = {
            "ts": ts,
            "firerpa_ip": ip,
            "firerpa_ver": kv.get("firerpa", "?"),
            "firerpa_sshd": kv.get("sshd", "?"),
            "firerpa_shizuku": kv.get("shizuku", "?"),
            "firerpa_issues": kv.get("issues", ""),
        }
    return out


# ---------------------------------------------------------------------------
# access-monitor consecutive counters
# ---------------------------------------------------------------------------
def _read_access_state() -> dict[str, int]:
    """host -> consecutive failure count."""
    out: dict[str, int] = {}
    if ACCESS_STATE is None:
        return out
    dir_fd: int | None = None
    try:
        dir_fd = os.open(os.fspath(ACCESS_STATE), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        with os.scandir(dir_fd) as it:
            for entry in it:
                name = entry.name
                if not _SAFE_STATE_NAME_RE.match(name) or ".." in name:
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                raw = _read_regular_text(name, max_bytes=_MAX_STATE_FILE_BYTES, dir_fd=dir_fd)
                if raw is None:
                    continue
                text = raw.strip()
                if not text:
                    out[name] = 0
                elif _STATE_INT_RE.fullmatch(text):
                    out[name] = int(text)
                else:
                    out[name] = 0
    except OSError:
        return out
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    return out


# ---------------------------------------------------------------------------
# badge helpers
# ---------------------------------------------------------------------------
_SERVICE_OK = {"ok": "ok", "up": "ok", "open": "ok"}
_SERVICE_BAD = {"down": "error", "closed": "error", "failed": "error", "missing": "error"}
_AGE_WARN = 30 * 60
_AGE_CRIT = 45 * 60

_SVC_LABELS = {
    "sshd": "sshd",
    "bootloop": "bootloop",
    "shell5555": "sh 5555",
    "shizuku": "shizuku",
    "cfengine": "cfengine",
    "port": "port",
}


def _svc_cls(value: str | None) -> str:
    if value is None:
        return "unknown"
    v = value.lower()
    if v in _SERVICE_OK or v == "repaired":
        return "ok"
    if v in _SERVICE_BAD or v.startswith(("failed", "closed")):
        return "error"
    return "unknown"


def _svc_badge(key: str, value: str | None, ok_values: frozenset[str] | None = None) -> Markup:
    if value is None:
        value = "?"
    if ok_values and value in ok_values:
        cls = "ok"
    else:
        cls = _svc_cls(value)
    # cls is one of _svc_cls's fixed literal returns; value is explicitly escaped below.
    return Markup(f'<span class="badge {cls}" title="{key}">{escape(value)}</span>')  # nosemgrep  # nosec B704


# B704 is suppressed on the Markup() calls below rather than worked around:
# _age_str() formats an int into a fixed shape like "5m", so nothing
# untrusted reaches the markup.
def _age_badge(sec: int | None) -> Markup:
    if sec is None:
        return Markup('<span class="badge unknown">N/A</span>')
    if sec >= _AGE_CRIT:
        return Markup(f'<span class="badge error">{_age_str(sec)}</span>')  # nosemgrep  # nosec B704
    if sec >= _AGE_WARN:
        return Markup(f'<span class="badge warn">{_age_str(sec)}</span>')  # nosemgrep  # nosec B704
    return Markup(f'<span class="badge ok">{_age_str(sec)}</span>')  # nosemgrep  # nosec B704


# B704 is suppressed on the Markup() call below rather than worked around:
# issues comes from evaluate_health(), which only ever appends hardcoded
# issue codes ("sshd_down", "agent_stale", ...) — never device-reported text.
def _issue_tags(issues: list[str]) -> Markup:
    if not issues:
        return Markup("")
    return Markup(" ".join(f'<span class="tag error">{i}</span>' for i in issues))  # nosemgrep  # nosec B704


HUMAN_ACTIONS = {
    "a11y_failed": (
        "An accessibility probe reported FAILED. Open Android Settings → Accessibility "
        "and check the enabled services on the device screen."
    ),
    "a11y_profile_drift": (
        "Expected accessibility services are missing from this device. "
        "Run: hosts=<host> just verify-heal to merge-restore the profile."
    ),
    "port_closed": (
        "ADB wireless debugging port 5555 is closed. On the device, open "
        "Developer Options → Wireless debugging → enable. Or connect USB and run: "
        "adb tcpip 5555"
    ),
    "sshd_down": (
        "SSH daemon is not running on the device. The repair loop should auto-restart it. "
        "If persistent, run: just deploy-termux <host>"
    ),
    "repair_stale": (
        "The Termux repair loop has not cycled in over 45 minutes. "
        "The self-heal monitor will attempt to restart it. "
        "If persistent, run: hosts=<host> just verify-heal"
    ),
    "repair_missing": "No repair log found. The Termux boot loop may not be running. Run: just deploy-termux <host>",
    "shizuku_down": (
        "Shizuku is not running. The repair loop should auto-restart it. "
        "If persistent, open the Shizuku app and tap Start."
    ),
    "shizuku_auth_unanswered": ISSUE_HINTS["shizuku_auth_unanswered"] + ".",
    "watchdog_stale": (
        "The repair mirror has not cycled in over 30 minutes. "
        "The self-heal monitor attempts to restart it via ADB. "
        "If persistent, run: hosts=<host> just verify-heal"
    ),
    "watchdog_missing": ("No repair-mirror log entries found. Run: hosts=<host> just verify-heal to attempt restart."),
    "bootloop_down": (
        "The Termux boot loop (start-adb.sh) was not detected at probe time. "
        "This is often a false positive (probe timing gap). If persistent, "
        "run: just deploy-termux <host>"
    ),
    "shell5555_down": (
        "Termux cannot reach ADB on localhost:5555. Wireless debugging "
        "may be off or Shizuku's ADB service needs restart. "
        "Run: hosts=<host> just verify-heal"
    ),
    "probe_error": (
        "The fleet-health monitor could not probe this device (ADB missing, "
        "timeout, or script error). Check the fleet-health log for details. "
        "If USB ADB is disconnected, reconnect it."
    ),
    "ssh_echo": (
        "SSH probe echo failed — TCP connection may work but command "
        "execution is failing. Check PerSourcePenalties on the device."
    ),
    "cfengine_down": (
        "CFEngine repair log not found on device. The CFEngine self-heal "
        "policy may not be running. Run: just deploy-termux <host> "
        "to redeploy."
    ),
}


def _rish_probe(hostname: str) -> tuple[bool, str]:
    """Run the canonical UID-2000 probe over the device's Termux SSH path."""
    ssh_host = resolve_ssh_host(hostname)
    if not ssh_host:
        return False, "no Termux SSH path is configured"
    if not _is_safe_arg_token(ssh_host):
        return False, "invalid Termux SSH host"
    try:
        result = subprocess.run(
            ["ssh", *SSH_OPTS, "--", ssh_host, "~/.stayturgid/bin/rish -c 'id -u'"],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, "rish probe timed out or SSH is unavailable"
    rc = result.returncode
    if type(rc) is not int:
        return False, "not authorized (invalid subprocess exit status)"
    lines = (result.stdout or "").strip().splitlines()
    uid = lines[-1].strip() if lines else ""
    if rc == 0 and uid == "2000":
        return True, "authorized (UID 2000)"
    raw_detail = (result.stderr or "").strip() or (result.stdout or "").strip() or "no UID-2000 response"
    return False, "not authorized (%s)" % _sanitize_detail(raw_detail)


def request_shizuku_authorization(hostname: str) -> tuple[bool, str]:
    """Open Shizuku on-device, then verify rish; Android consent stays human-gated."""
    try:
        rc, _output = PrivShell(hostname).sh(
            "am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p moe.shizuku.privileged.api",
            timeout=20,
        )
    except (OSError, ValueError) as exc:
        return False, "could not open Shizuku: %s" % exc
    if rc != 0:
        return False, "could not open Shizuku (device shell rc=%s)" % rc
    ok, detail = _rish_probe(hostname)
    if ok:
        try:
            PrivShell(hostname).sh(
                "am start -a android.intent.action.MAIN -c android.intent.category.HOME",
                timeout=10,
            )
        except (OSError, ValueError):
            pass
        return True, detail
    return False, "Shizuku opened; tap Allow all the time, then retry (%s)" % detail


def _run(args, **kw):
    if kw.get("shell", False) is not False:
        raise ValueError("shell must be False")
    if "timeout" in kw:
        kw["timeout"] = _validate_timeout(kw["timeout"])
    args = list(args)
    if not args:
        raise ValueError("command args must not be empty")
    if args[0] == "adb":
        args[0] = adb_bin()
    for arg in args:
        raw_arg = os.fspath(arg)
        if ("\x00" in raw_arg) if isinstance(raw_arg, str) else (b"\x00" in raw_arg):
            raise ValueError("command argument contains NUL byte")
    if "input" not in kw and "stdin" not in kw:
        kw["stdin"] = subprocess.DEVNULL
    kw.setdefault("encoding", "utf-8")
    kw.setdefault("errors", "replace")
    try:
        r = subprocess.run(args, capture_output=True, text=True, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r is None or type(r.returncode) is not int:
        return None
    return r


def mac_adb_shell(serial, *args, timeout=30):
    if not _is_safe_arg_token(serial):
        raise ValueError("invalid adb serial")
    timeout_s = _validate_timeout(timeout)
    r = _run(["adb", "-s", serial, "shell"] + list(args), timeout=timeout_s)
    if r is None or type(r.returncode) is not int:
        return 127, ""
    return r.returncode, (r.stdout or "").replace("\r", "")


def _safe_elapsed_s(started_at: Any, now: float) -> int:
    if isinstance(started_at, bool) or not isinstance(started_at, (int, float)):
        return 0
    try:
        if not math.isfinite(started_at):
            return 0
        diff = now - float(started_at)
        if not math.isfinite(diff):
            return 0
        return int(diff)
    except (OverflowError, ValueError, TypeError):
        return 0


def get_pending_ui(hostname: str) -> dict | None:
    # 1. Check Mac-side pending UI file
    mac_path = _pending_ui_path()
    raw_mac = _read_regular_text(mac_path, max_bytes=_MAX_JSON_BYTES, errors="strict")
    if raw_mac is not None:
        try:
            data = _loads_strict_json(raw_mac, max_bytes=_MAX_JSON_BYTES)
            if isinstance(data, dict) and data.get("host") == hostname and data.get("status") == "pending":
                data["elapsed_s"] = _safe_elapsed_s(data.get("started_at"), time.time())
                return data
        except (OSError, ValueError, TypeError):
            pass

    # 2. Check Device-side pending UI file
    raw_serial: str | None = None
    for name, usb, _ts_ip, _lan, _label in _iter_devices():
        if name == hostname:
            raw_serial = usb if usb != "-" else ""  # no USB serial: no identity-checked endpoint
            break
    serial = raw_serial if _is_safe_arg_token(raw_serial) else ""
    if serial:
        rc, out = mac_adb_shell(serial, "cat", "/sdcard/stayturgid/state/pending_ui.json", timeout=1.0)
        if rc == 0 and out.strip():
            try:
                data = _loads_strict_json(out.strip(), max_bytes=_MAX_JSON_BYTES)
                if isinstance(data, dict) and data.get("status") == "pending":
                    data["elapsed_s"] = _safe_elapsed_s(data.get("started_at"), time.time())
                    data["is_device"] = True
                    data["serial"] = serial
                    return data
            except (OSError, ValueError, TypeError):
                pass
    return None


def _human_actions(issues: list[str], hostname: str) -> list[dict]:
    out: list[dict] = []
    for tag in issues:
        if tag in HUMAN_ACTIONS:
            msg = HUMAN_ACTIONS[tag].replace("<host>", hostname)
            out.append({"issue": tag, "message": msg, "shizuku_action": tag == "shizuku_down"})
    return out


def _safe_int(s: str | None) -> int | None:
    if s is None or s in ("missing", "unknown", ""):
        return None
    try:
        return int(s)
    except (ValueError, TypeError):
        return None


def _build_services(h: dict) -> list[dict]:
    svc_order = ["sshd", "bootloop", "shell5555", "shizuku", "cfengine", "port"]
    out: list[dict] = []
    for key in svc_order:
        val = h.get(key)
        if val is None or val in ("skip",):
            continue
        out.append({"label": _SVC_LABELS.get(key, key), "value": val, "cls": _svc_cls(val)})
    return out


# ---------------------------------------------------------------------------
# data assembly
# ---------------------------------------------------------------------------
def build_device_data() -> list[dict]:
    health = _latest_fleet_health()
    firerpa = _latest_firerpa_health()
    access_state = _read_access_state()
    fleet_consec = read_fleet_consecutive()

    devices: list[dict] = []
    for name, usb, ts_ip, lan, label in _iter_devices():
        d: dict = {
            "name": name,
            "label": label if label != "-" else name,
            "usb_serial": usb if usb != "-" else "",
            "ts_ip": ts_ip if ts_ip != "-" else "",
            "lan_ip": lan if lan != "-" else "",
            "magicdns": f"{name}.{TAILNET}",
            "health": health.get(name),
            "firerpa": firerpa.get(name),
            "access_fails": access_state.get(name, 0),
            "fleet_consec": fleet_consec.get(name, 0),
        }

        h = d["health"]
        if h is not None:
            report_issues = evaluate_health(h, alias=name)
            d["issues"] = report_issues
            d["health_age_s"] = _age_s(h["ts"])
            d["health_age"] = _age_str(d["health_age_s"])
            d["via_display"] = h.get("via", "?")
            d["services"] = _build_services(h)
            d["agent_age"] = _safe_int(h.get("agent_age"))
            d["watchdog_age"] = _safe_int(h.get("watchdog_age"))
            d["repair_age"] = _safe_int(h.get("repair_age"))
            d["agent_badge"] = _age_badge(d["agent_age"])
            d["watchdog_badge"] = _age_badge(d["watchdog_age"])
            d["repair_badge"] = _age_badge(d["repair_age"])
            d["issue_tags"] = _issue_tags(report_issues)
            d["human_actions"] = _human_actions(report_issues, name)
        else:
            d["issues"] = []
            d["health_age_s"] = None
            d["health_age"] = "--"
            d["via_display"] = "?"
            d["services"] = []
            d["watchdog_age"] = None
            d["repair_age"] = None
            d["watchdog_badge"] = _age_badge(None)
            d["repair_badge"] = _age_badge(None)
            d["issue_tags"] = _issue_tags([])
            d["human_actions"] = []

        fr = d["firerpa"]
        if fr is not None:
            d["firerpa_age_s"] = _age_s(fr["ts"])
            d["firerpa_age"] = _age_str(d["firerpa_age_s"])
            d["firerpa_badge"] = _svc_badge(
                "firerpa", fr.get("firerpa_ver"), ok_values=frozenset({fr.get("firerpa_ver", "?")})
            )
            d["firerpa_sshd_badge"] = _svc_badge("sshd", fr.get("firerpa_sshd"))
            d["firerpa_shizuku_badge"] = _svc_badge("shizuku", fr.get("firerpa_shizuku"))
        else:
            d["firerpa_age_s"] = None
            d["firerpa_age"] = "--"

        d["pending_ui"] = get_pending_ui(name)

        devices.append(d)

    devices.sort(key=lambda x: x["name"])
    return devices


# ---------------------------------------------------------------------------
# templates (inline for single-file portability; also loads from disk)
# ---------------------------------------------------------------------------
def _render_template(name: object, **ctx) -> str:
    if not isinstance(name, str) or not _SAFE_TEMPLATE_NAME_RE.match(name) or ".." in name:
        return "<!-- template not found -->"
    template_dir = _CONTROL / "templates"
    if template_dir.is_symlink():
        return f"<!-- template {escape(name)} not found -->"
    try:
        resolved_dir = template_dir.resolve(strict=True)
    except OSError:
        return f"<!-- template {escape(name)} not found -->"
    template_file = resolved_dir / name
    if template_file.is_symlink():
        return f"<!-- template {escape(name)} not found -->"
    try:
        resolved_file = template_file.resolve(strict=True)
        resolved_file.relative_to(resolved_dir)
    except (OSError, ValueError):
        return f"<!-- template {escape(name)} not found -->"
    dir_fd: int | None = None
    content: str | None = None
    try:
        dir_fd = os.open(os.fspath(resolved_dir), os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
        content = _read_regular_text(name, max_bytes=_MAX_TEMPLATE_BYTES, dir_fd=dir_fd)
    except OSError:
        content = None
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    if content is None:
        return f"<!-- template {escape(name)} not found -->"
    return render_template_string(content, **ctx)  # nosemgrep


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    devices = build_device_data()
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    # Each card is already-rendered HTML; wrap in Markup before interpolating
    # into dashboard.html's {{ cards }} or Jinja re-escapes it (matches the
    # _svc_badge() convention used elsewhere in this file). Jinja has already
    # escaped it, which is why B704 is suppressed on the next line.
    cards = Markup(  # nosec B704
        "\n".join(
            _render_template("_device_card.html", device=d, oc_web_url=OC_WEB_URL, network_url=NETWORK_URL, now=now)
            for d in devices
        )
    )
    return _render_template("dashboard.html", cards=cards, oc_web_url=OC_WEB_URL, network_url=NETWORK_URL, now=now)


@app.route("/api/devices")
def api_devices():
    devices = build_device_data()
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    cards = "\n".join(
        _render_template("_device_card.html", device=d, oc_web_url=OC_WEB_URL, network_url=NETWORK_URL, now=now)
        for d in devices
    )
    return cards


@app.route("/api/probe/<host>", methods=["POST"])
def api_probe(host: str):
    row = _find_device_row(host)
    if row is None:
        return f'<div class="card error">Unknown host: {escape(host)}</div>', 404  # nosemgrep

    name, usb, ts_ip, lan, label = row
    _, report = live_probe(name, ts_ip if ts_ip != "-" else "", lan if lan != "-" else "")

    now = time.strftime("%Y-%m-%d %H:%M:%S")

    if report.get("reachable") == "no":
        d = {
            "name": name,
            "label": label if label != "-" else name,
            "usb_serial": usb if usb != "-" else "",
            "ts_ip": ts_ip if ts_ip != "-" else "",
            "lan_ip": lan if lan != "-" else "",
            "magicdns": f"{name}.{TAILNET}",
            "health": None,
            "firerpa": _latest_firerpa_health().get(name),
            "access_fails": _read_access_state().get(name, 0),
            "fleet_consec": read_fleet_consecutive().get(name, 0),
            "issues": [],
            "health_age_s": None,
            "health_age": "--",
            "via_display": "unreachable",
            "services": [],
            "agent_age": None,
            "watchdog_age": None,
            "repair_age": None,
            "agent_badge": _age_badge(None),
            "watchdog_badge": _age_badge(None),
            "repair_badge": _age_badge(None),
            "issue_tags": _issue_tags([]),
            "human_actions": [],
            "probe_error": True,
        }
    else:
        h = report
        h["ts"] = dt.datetime.now()
        h["via"] = report.get("via", "live")
        report_issues = evaluate_health(h, alias=name)
        d = {
            "name": name,
            "label": label if label != "-" else name,
            "usb_serial": usb if usb != "-" else "",
            "ts_ip": ts_ip if ts_ip != "-" else "",
            "lan_ip": lan if lan != "-" else "",
            "magicdns": f"{name}.{TAILNET}",
            "health": h,
            "firerpa": _latest_firerpa_health().get(name),
            "access_fails": _read_access_state().get(name, 0),
            "fleet_consec": read_fleet_consecutive().get(name, 0),
            "issues": report_issues,
            "health_age_s": 0,
            "health_age": "live",
            "via_display": h.get("via", "live"),
            "services": _build_services(h),
            "agent_age": _safe_int(h.get("agent_age")),
            "watchdog_age": _safe_int(h.get("watchdog_age")),
            "repair_age": _safe_int(h.get("repair_age")),
            "agent_badge": _age_badge(None),
            "watchdog_badge": _age_badge(None),
            "repair_badge": _age_badge(None),
            "issue_tags": _issue_tags(report_issues),
            "human_actions": _human_actions(report_issues, name),
            "probe_live": True,
        }
        aa = d["agent_age"]
        d["agent_badge"] = _age_badge(aa)
        wa = d["watchdog_age"]
        d["watchdog_badge"] = _age_badge(wa)
        ra = d["repair_age"]
        d["repair_badge"] = _age_badge(ra)

    fr = d["firerpa"]
    if fr is not None:
        d["firerpa_age_s"] = _age_s(fr["ts"])
        d["firerpa_age"] = _age_str(d["firerpa_age_s"])
        d["firerpa_badge"] = _svc_badge(
            "firerpa", fr.get("firerpa_ver"), ok_values=frozenset({fr.get("firerpa_ver", "?")})
        )
        d["firerpa_sshd_badge"] = _svc_badge("sshd", fr.get("firerpa_sshd"))
        d["firerpa_shizuku_badge"] = _svc_badge("shizuku", fr.get("firerpa_shizuku"))
    else:
        d["firerpa_age_s"] = None
        d["firerpa_age"] = "--"

    return _render_template("_device_card.html", device=d, oc_web_url=OC_WEB_URL, network_url=NETWORK_URL, now=now)


@app.route("/api/shizuku/<host>", methods=["POST"])
def api_shizuku(host: str):
    """Open Shizuku and immediately verify Termux rish authorization."""
    if _find_device_row(host) is None:
        return '<div class="probe-error">Unknown host: %s</div>' % escape(host), 404  # nosemgrep
    ok, message = request_shizuku_authorization(host)
    cls = "ok" if ok else "warn"
    return '<div class="shizuku-result %s"><strong>Shizuku:</strong> %s</div>' % (cls, escape(message))  # nosemgrep


@app.route("/api/pending_ui/done/<host>", methods=["POST"])
def api_pending_ui_done(host: str):
    """Mark the pending UI request for host as done, allowing blocked scripts to resume."""
    row = _find_device_row(host)
    if row is None:
        return f'<div class="probe-error">Unknown host: {escape(host)}</div>', 404  # nosemgrep
    _name, usb, _ts_ip, _lan, _label = row

    # 1. Update Mac-side pending UI file
    mac_path = _pending_ui_path()
    updated = False
    raw_mac = _read_regular_text(mac_path, max_bytes=_MAX_JSON_BYTES, errors="strict")
    if raw_mac is not None and mac_path is not None:
        try:
            data = _loads_strict_json(raw_mac, max_bytes=_MAX_JSON_BYTES)
            if isinstance(data, dict) and data.get("host") == host:
                data["status"] = "done"
                _atomic_write_json(mac_path, data, max_bytes=_MAX_JSON_BYTES)
                updated = True
        except (OSError, ValueError, TypeError):
            pass

    # 2. Update Device-side pending UI file
    raw_serial = usb if usb != "-" else ""  # no USB serial: no identity-checked endpoint
    serial = raw_serial if _is_safe_arg_token(raw_serial) else ""
    if serial:
        rc, out = mac_adb_shell(serial, "cat", "/sdcard/stayturgid/state/pending_ui.json", timeout=1.0)
        if rc == 0 and out.strip():
            try:
                data = _loads_strict_json(out.strip(), max_bytes=_MAX_JSON_BYTES)
                if isinstance(data, dict):
                    data["status"] = "done"
                    content = json.dumps(data, allow_nan=False)
                    proc = subprocess.run(
                        [adb_bin(), "-s", serial, "shell", "cat > /sdcard/stayturgid/state/pending_ui.json"],
                        input=content,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        capture_output=True,
                        timeout=2.0,
                    )
                    if type(proc.returncode) is int and proc.returncode == 0:
                        updated = True
                        mac_adb_shell(
                            serial,
                            "am",
                            "start",
                            "-a",
                            "android.intent.action.MAIN",
                            "-c",
                            "android.intent.category.HOME",
                            timeout=5.0,
                        )
            except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
                pass

    if updated:
        return f'<div class="shizuku-result ok" style="color: #98c379;"><strong>Done signal sent</strong> for {escape(host)}</div>'  # nosemgrep
    return f'<div class="shizuku-result warn" style="color: #e5c07b;">No pending UI request found for {escape(host)}</div>'  # nosemgrep


@app.route("/health")
def health():
    return "ok", 200, {"Content-Type": "text/plain"}


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------
_TIMEFRAME_RE = re.compile(r"^([0-9]{1,8})[ \t]*([A-Za-z]+)$", re.ASCII)
_MAX_TIMEFRAME_DAYS = 36500
_DEFAULT_TIMEFRAME = dt.timedelta(weeks=1)


def _parse_timeframe(range_str: object) -> dt.timedelta:
    if not isinstance(range_str, str):
        return _DEFAULT_TIMEFRAME
    m = _TIMEFRAME_RE.match(range_str.strip())
    if not m:
        return _DEFAULT_TIMEFRAME
    n = int(m.group(1))
    if n <= 0:
        return _DEFAULT_TIMEFRAME
    raw_unit = m.group(2)
    unit = raw_unit if raw_unit in ("m", "M") else raw_unit.lower()
    if unit in ("m", "min") and n <= _MAX_TIMEFRAME_DAYS * 24 * 60:
        return dt.timedelta(minutes=n)
    if unit in ("h", "hr") and n <= _MAX_TIMEFRAME_DAYS * 24:
        return dt.timedelta(hours=n)
    if unit in ("d", "day") and n <= _MAX_TIMEFRAME_DAYS:
        return dt.timedelta(days=n)
    if unit in ("w", "wk") and n <= _MAX_TIMEFRAME_DAYS // 7:
        return dt.timedelta(weeks=n)
    if unit in ("M", "mo") and n <= _MAX_TIMEFRAME_DAYS // 30:
        return dt.timedelta(days=n * 30)
    if unit in ("y", "yr") and n <= _MAX_TIMEFRAME_DAYS // 365:
        return dt.timedelta(days=n * 365)
    return _DEFAULT_TIMEFRAME


_SELECT_OPTIONS = [
    ("15m", "15 minutes"),
    ("1h", "1 hour"),
    ("6h", "6 hours"),
    ("1d", "1 day"),
    ("3d", "3 days"),
    ("1w", "1 week"),
    ("2w", "2 weeks"),
    ("1M", "1 month"),
    ("3M", "3 months"),
    ("1y", "1 year"),
]


@app.route("/errors")
def errors_page():
    """Show recent device errors from errors.log."""
    _ERROR_LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")
    entries: list[dict] = []
    raw_text = _read_regular_text(ERROR_LOG, max_bytes=_MAX_LOG_BYTES)
    if raw_text is not None:
        raw = raw_text.splitlines()
        for line in reversed(raw[-500:]):
            m = _ERROR_LINE_RE.match(line)
            if not m:
                continue
            ts, level, rest = m.group(1), m.group(2), m.group(3)
            entries.append(
                {
                    "ts": ts,
                    "level": level,
                    "msg": rest[:300],
                    "cls": "error" if level in ("ERR", "CRIT", "EMERG") else ("warn" if level == "WARNING" else "info"),
                }
            )

    return _render_template(
        "errors.html",
        entries=entries,
        count=len(entries),
        oc_web_url=OC_WEB_URL,
        now=time.strftime("%Y-%m-%d %H:%M:%S"),
    )


@app.route("/stats", strict_slashes=False)
def stats_page():
    range_str = request.args.get("range", "1w")
    delta = _parse_timeframe(range_str)
    since = dt.datetime.now(dt.timezone.utc) - delta
    stat_data = _stats.aggregate_stats(since=since)

    devices = [name for name, *_ in _iter_devices()]
    display_range = dict(_SELECT_OPTIONS).get(range_str, range_str)

    return _render_template(
        "stats.html",
        stats=stat_data,
        devices=devices,
        range_str=range_str,
        display_range=display_range,
        select_options=_SELECT_OPTIONS,
        oc_web_url=OC_WEB_URL,
        network_url=NETWORK_URL,
        now=time.strftime("%Y-%m-%d %H:%M:%S"),
    )


@app.route("/api/stats")
def api_stats():
    range_str = request.args.get("range", "1w")
    delta = _parse_timeframe(range_str)
    since = dt.datetime.now(dt.timezone.utc) - delta
    stat_data = _stats.aggregate_stats(since=since)

    devices = [name for name, *_ in _iter_devices()]
    display_range = dict(_SELECT_OPTIONS).get(range_str, range_str)

    return _render_template(
        "_stats_content.html",
        stats=stat_data,
        devices=devices,
        range_str=range_str,
        display_range=display_range,
        select_options=_SELECT_OPTIONS,
        now=time.strftime("%Y-%m-%d %H:%M:%S"),
    )


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="stayturgid fleet dashboard")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Listen port (default: {DEFAULT_PORT})")
    ap.add_argument("--debug", action="store_true", help="Flask debug mode")
    args = ap.parse_args()

    if isinstance(args.port, bool) or not isinstance(args.port, int) or not (1 <= args.port <= 65535):
        sys.stderr.write(f"error: --port must be between 1 and 65535 (got {args.port!r})\n")
        return 2

    try:
        app.run(host="127.0.0.1", port=args.port, debug=args.debug)
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
