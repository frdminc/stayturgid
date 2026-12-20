"""Shared Mac adb helpers for stayturgid CLI scripts."""

from __future__ import annotations

import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

if str(REPO_ROOT / "control" / "lib") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "control" / "lib"))

import stayturgid_device as dev

# IdentityAgent=none + IdentitiesOnly=yes: never reach the 1Password agent (Touch ID prompt
# for unrelated keys, e.g. vps-primary, t2e 2026-10-17); bare-IP/localhost targets match no Host block.
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes"]

_SDCARD_DEFAULT = "/sdcard"
_MAX_TIMEOUT_S = 86400.0
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$")


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in text)


def _sanitize_line(value: object, max_len: int = 240) -> str:
    return "".join(" " if ord(ch) < 32 or 127 <= ord(ch) <= 159 else ch for ch in str(value))[:max_len]


def _validate_serial(serial: str) -> str:
    if (
        not isinstance(serial, str)
        or not serial
        or serial.startswith("-")
        or any(ch.isspace() for ch in serial)
        or _has_control_chars(serial)
    ):
        raise ValueError("invalid adb serial")
    return serial


def _validate_host(host: str) -> str:
    if (
        not isinstance(host, str)
        or not host
        or host.startswith("-")
        or "://" in host
        or any(ch.isspace() for ch in host)
        or _has_control_chars(host)
    ):
        raise ValueError("invalid ssh host")
    return host


def _validate_timeout(timeout: int | float) -> int | float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("invalid timeout")
    try:
        finite = math.isfinite(timeout)
    except OverflowError:
        finite = False
    if not finite or timeout <= 0 or timeout > _MAX_TIMEOUT_S:
        raise ValueError("invalid timeout")
    return timeout


def _validate_remote_path(remote: str) -> str:
    if not isinstance(remote, str) or not remote or remote.startswith("-") or _has_control_chars(remote):
        raise ValueError("invalid remote path")
    return remote


def _validate_local_path(local: object) -> str:
    if isinstance(local, (bytes, bytearray, bool)) or not isinstance(local, (str, os.PathLike)):
        raise ValueError("invalid local path")
    try:
        raw = os.fspath(local)
    except (TypeError, ValueError):
        raise ValueError("invalid local path") from None
    if not isinstance(raw, str) or not raw or _has_control_chars(raw):
        raise ValueError("invalid local path")
    if raw.lstrip().startswith("~") and not raw.startswith("~"):
        raise ValueError("invalid local path")
    if raw.startswith("~"):
        if (raw == "~" or raw.startswith("~/")) and not os.environ.get("HOME", "").strip():
            raise ValueError("invalid local path")
        try:
            expanded = os.path.expanduser(raw)
        except (RuntimeError, ValueError, OSError):
            raise ValueError("invalid local path") from None
        if not expanded or expanded.startswith("~") or _has_control_chars(expanded):
            raise ValueError("invalid local path")
        raw = expanded
    return raw


def _validate_window_s(window_s: int) -> int:
    if isinstance(window_s, bool) or not isinstance(window_s, int) or window_s < 0:
        raise ValueError("invalid logcat window")
    return window_s


def resolve_external_storage(serial: str) -> str:
    """Return the device's external storage path, or fall back to /sdcard."""
    try:
        result = adb(serial, "shell", "echo", "${EXTERNAL_STORAGE:-/sdcard}")
    except (OSError, subprocess.TimeoutExpired):
        return _SDCARD_DEFAULT
    if type(result.returncode) is not int or result.returncode != 0:
        return _SDCARD_DEFAULT
    raw = (result.stdout or _SDCARD_DEFAULT).strip()
    if not raw.startswith("/") or any(ch.isspace() for ch in raw) or _has_control_chars(raw) or ".." in raw.split("/"):
        return _SDCARD_DEFAULT
    return raw


def is_fire_os(serial: str) -> bool:
    """Heuristic: Fire OS devices show amazon in build characteristics."""
    result = adb(serial, "shell", "getprop", "ro.build.characteristics")
    return "amazon" in (result.stdout or "").lower()


def resolve_target(alias: str) -> str:
    return dev.resolve_adb(alias)


def alias_for_host(host: str) -> str | None:
    return dev.alias_for_host(host)


def resolve_ssh(alias: str) -> str:
    return dev.resolve_ssh_host(alias)


def run(
    cmd: list[str],
    *,
    check: bool = False,
    capture: bool = True,
    text: bool = True,
    timeout: int | float = 120,
    input_text: str | None = None,
    errors: str | None = None,
) -> subprocess.CompletedProcess:
    timeout = _validate_timeout(timeout)
    kwargs: dict[str, Any] = {
        "check": check,
        "capture_output": capture,
        "text": text,
        "timeout": timeout,
        "errors": errors,
    }
    if text:
        kwargs["encoding"] = "utf-8"
    if input_text is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = input_text
    return subprocess.run(cmd, **kwargs)


def adb_bin() -> str:
    return dev.adb_bin()


def adb_devices() -> str:
    result = run([adb_bin(), "devices"])
    return result.stdout or ""


def adb(serial: str, *args: str, **kwargs: Any) -> subprocess.CompletedProcess:
    serial = _validate_serial(serial)
    return run([adb_bin(), "-s", serial, *args], **kwargs)


def package_installed(serial: str, package: str) -> bool:
    if not isinstance(package, str) or not _PACKAGE_RE.fullmatch(package):
        raise ValueError("invalid Android package name")
    result = adb(serial, "shell", "pm", "path", package)
    return result.returncode == 0 and "package:" in (result.stdout or "")


def ssh_ok(host: str, *, timeout: int | float = 5) -> bool:
    timeout = _validate_timeout(timeout)
    connect_timeout = max(1, int(timeout))
    try:
        host = _validate_host(host)
    except ValueError:
        return False
    try:
        result = run(
            ["ssh", *SSH_OPTS, "-o", f"ConnectTimeout={connect_timeout}", "--", host, "true"],
            check=False,
            timeout=min(int(_MAX_TIMEOUT_S), connect_timeout + 5),
        )
    except (OSError, subprocess.TimeoutExpired, OverflowError):
        return False
    return type(result.returncode) is int and result.returncode == 0


def ssh_run(host: str, script: str, *, timeout: int | float = 60) -> subprocess.CompletedProcess:
    host = _validate_host(host)
    timeout = _validate_timeout(timeout)
    return run(["ssh", *SSH_OPTS, "--", host, "bash", "-s"], input_text=script, timeout=timeout)


def scp(local: Path | str, host: str, remote: str) -> None:
    local_str = _validate_local_path(local)
    host = _validate_host(host)
    remote = _validate_remote_path(remote)
    run(["scp", "-q", "--", local_str, f"{host}:{remote}"], check=True)


def _dump_activities(serial: str) -> str:
    result = adb(serial, "shell", "dumpsys", "activity", "activities", check=False)
    return (result.stdout or "") + (result.stderr or "")


def debugging_dialog_present(serial: str) -> bool:
    """Detect (never interact with) the 'Allow USB/wireless debugging?' dialog.

    This is a per-network/per-key human consent gate — Android does not let
    it be granted programmatically, and it only needs a human's own tap
    once per network. A prior version of this function tried to accept it
    via blind keyevent sequences (checkbox + Allow), guessing at dialog
    layout across OEM variants. That automation raced with an actual human
    trying to tap the real dialog: fleet_health_monitor.py calls this check
    unconditionally on every health-check pass, and a keyevent-based retry
    firing mid-tap reset the dialog and cancelled the human's in-progress
    interaction (confirmed live on hd8, 2026-07-31 — see issue #43).

    Returns True if the dialog is currently showing, so the caller can
    notify a human to go tap it themselves instead.
    """
    text = _dump_activities(serial)
    return "UsbDebuggingActivity" in text or "WifiDebuggingActivity" in text


# adbd logs this when a new key connects while it believes an "Allow debugging?"
# prompt is already up; it raises no new dialog until adbd restarts.
ADB_PROMPT_PENDING_MARKER = "prompt currently pending, skipping"

# Same restart the fleet already issues through rish (start_adb.py,
# stayturgid_repair.py), wrapped in the nohup setsid detach used for on-device
# scripts, so `adb shell` returns before adbd (and this connection) goes away.
# service.adb.tcp.port survives an adbd restart, so the TCP listener is kept.
# SELinux denies ctl.restart to shell on Fire OS (session-2026-07-25-k1-verification.md).
ADBD_RESTART_DETACHED = "nohup setsid sh -c 'sleep 2; setprop ctl.restart adbd' </dev/null >/dev/null 2>&1 &"


def adb_prompt_pending_in(logcat_text: str) -> bool:
    """True if logcat text carries adbd's 'prompt currently pending' line."""
    return ADB_PROMPT_PENDING_MARKER in (logcat_text or "")


def _recent_logcat(serial: str, window_s: int) -> str | None:
    """Last window_s seconds of adbd logcat, or None if unreadable.

    The stuck-prompt marker is an adbd text line. A full 10-minute dump is
    multi-megabyte and not valid UTF-8 (t2e 2026-11-15: UnicodeDecodeError
    near 3 MB, and the same read timing out at 30s), which failed the whole
    debugging-dialog check. ``adbd:V`` keeps every priority of that one tag.
    """
    window_s = _validate_window_s(window_s)
    script = 'logcat -d -v epoch -s adbd:V -t "$(( $(date +%%s) - %d )).0"' % window_s
    try:
        result = adb(serial, "shell", script, check=False, timeout=15, errors="replace")
    except (subprocess.TimeoutExpired, OSError):
        return None
    return (result.stdout or "") if result.returncode == 0 else None


def check_adb_prompt(serial: str, *, restart_adbd: bool = False, window_s: int = 600) -> str:
    """Detect a stuck adb authorization prompt; restart adbd only when asked.

    Stuck means adbd logged ADB_PROMPT_PENDING_MARKER in the last window_s
    seconds while no UsbDebuggingActivity/WifiDebuggingActivity is showing, so
    no new key can be authorized until adbd restarts. By default this only
    prints the recovery hint. With restart_adbd=True it issues
    ADBD_RESTART_DETACHED and nothing else: no activity is started, and it
    refuses while the debugging dialog is showing, since a restart then drops
    the connection a human is about to allow and adb's re-dial raises another.

    Returns "unknown" (logcat unreadable), "ok" (nothing pending), "dialog"
    (the dialog is up: a human must tap it), "stuck" (hint printed),
    "restarted" or "restart-failed". After "restarted" the caller must
    re-`adb connect` a TCP serial.
    """
    serial = _validate_serial(serial)
    window_s = _validate_window_s(window_s)
    safe_serial = _sanitize_line(serial)
    text = _recent_logcat(serial, window_s)
    if text is None:
        return "unknown"
    if not adb_prompt_pending_in(text):
        return "ok"
    if debugging_dialog_present(serial):
        print("%s: adb auth prompt pending and the debugging dialog is showing; a human must tap it." % safe_serial)
        return "dialog"
    if not restart_adbd:
        print(
            "%s: adbd says an auth prompt is pending but no debugging dialog is showing (stuck prompt). "
            'Recover with: adb -s %s shell "%s" (Fire OS denies this: toggle USB/Wireless debugging '
            "off and on by hand)." % (safe_serial, safe_serial, ADBD_RESTART_DETACHED)
        )
        return "stuck"
    try:
        result = adb(serial, "shell", ADBD_RESTART_DETACHED, check=False, timeout=15)
    except (subprocess.TimeoutExpired, OSError) as exc:
        print("%s: detached adbd restart failed (%s)." % (safe_serial, _sanitize_line(exc)))
        return "restart-failed"
    rc = result.returncode
    if type(rc) is not int or rc != 0:
        print("%s: detached adbd restart did not start (rc=%s)." % (safe_serial, _sanitize_line(rc)))
        return "restart-failed"
    print("%s: stuck adb auth prompt; detached adbd restart issued." % safe_serial)
    return "restarted"


INVERSION_KEY = "accessibility_display_inversion_enabled"


def _inversion_state(serial: str) -> str:
    result = adb(serial, "shell", "settings", "get", "secure", INVERSION_KEY, check=False)
    return (result.stdout or "").strip() if result.returncode == 0 else ""


def app_compatibility_dialog_present(serial: str) -> bool:
    """Detect the 'Android App Compatibility' 16 KB alignment dialog.

    Android 16 shows this for debuggable apps with unaligned native libraries.
    """
    text = _dump_activities(serial)
    return "AppCompatibility" in text or "16 KB" in text


def dismiss_app_compatibility_dialog(serial: str) -> bool:
    """Press OK on the 16 KB alignment dialog, with the display inverted.

    Pressing a key is screen control, so the display is inverted around it (the
    visible "agent has the glass" signal, docs/rules/screen-control-hold.md) and
    nothing is pressed unless inversion reads back on. Returns True if the
    dialog was dismissed; the caller notifies a human either way.
    """
    serial = _validate_serial(serial)
    if not app_compatibility_dialog_present(serial):
        return False
    raw_before = _inversion_state(serial)
    before = raw_before if raw_before in ("0", "1") else "0"
    safe_serial = _sanitize_line(serial)
    adb(serial, "shell", "settings", "put", "secure", INVERSION_KEY, "1", check=False)
    try:
        if _inversion_state(serial) != "1":
            print("Not pressing OK on %s: display inversion did not turn on." % safe_serial)
            return False
        # Tap OK (default focused) to dismiss. ENTER clicks the focused button.
        adb(serial, "shell", "input", "keyevent", "KEYCODE_ENTER", check=False)
        time.sleep(0.3)
    finally:
        if before != "1":
            try:
                adb(serial, "shell", "settings", "put", "secure", INVERSION_KEY, before, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    if not app_compatibility_dialog_present(serial):
        print("Dismissed App Compatibility (16 KB) dialog on %s." % safe_serial)
        return True
    return False
