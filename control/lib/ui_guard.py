"""Centralized guard for stayturgid UI automation.

Blocks UI automation unless STAYTURGID_ALLOW_UI_AUTOMATION=1 is set.
"""

from __future__ import annotations

import json
import math
import numbers
import os
import stat
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

log: Callable[..., None] | None
try:
    from control.lib.site_logging import ERR, log
except ImportError:
    log = None
    ERR = 3

_MAX_STATE_BYTES = 64 * 1024
_DEFAULT_POLL_INTERVAL = 2.0
_MAX_POLL_INTERVAL = 60.0
_MAX_WAIT_SECONDS = 86_400.0
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _clean_text(value: object) -> str:
    text = str(value)
    cleaned = "".join(
        " " if ch in "\t\n\r\v\f" else "" if (ord(ch) < 32 or ord(ch) == 127 or 0x80 <= ord(ch) <= 0x9F) else ch
        for ch in text
    )
    return " ".join(cleaned.split())


def _safe_home_config(subpath: str) -> Path:
    home_env = os.environ.get("HOME")
    if home_env is None or not home_env.strip():
        return Path(".config/stayturgid") / subpath
    try:
        base = Path.home() / ".config" / "stayturgid"
    except RuntimeError:
        base = Path(".config/stayturgid")
    return base / subpath


def _validate_positive_seconds(value: object, *, name: str, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        raise ValueError(f"{name} must be a finite number in (0, {maximum}]")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite number in (0, {maximum}]") from exc
    if not math.isfinite(numeric) or numeric <= 0 or numeric > maximum:
        raise ValueError(f"{name} must be a finite number in (0, {maximum}]")
    return numeric


def _append_error_log(err_log: Path, line: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd: int | None = None
    try:
        err_log.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(err_log, flags, 0o600)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            fd = None
            f.write(line)
    except OSError:
        pass
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_state_atomic(state_file: Path, state_data: dict[str, object]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    if state_file.is_symlink():
        raise OSError(f"refusing to write symlink state file: {state_file}")
    payload = json.dumps(state_data, indent=2, allow_nan=False)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{state_file.name}.",
        suffix=".tmp",
        dir=str(state_file.parent),
    )
    tmp_path = Path(tmp_name)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if state_file.is_symlink():
            raise OSError(f"refusing to replace symlink state file: {state_file}")
        os.replace(tmp_path, state_file)
        replaced = True
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _read_state_status(state_file: Path) -> str:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd: int | None = None
    try:
        fd = os.open(state_file, flags)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "pending"
        chunks: list[bytes] = []
        total = 0
        limit = _MAX_STATE_BYTES + 1
        while total < limit:
            chunk = os.read(fd, limit - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_STATE_BYTES:
            return "pending"
        raw = b"".join(chunks).decode("utf-8", errors="strict")
        data = json.loads(raw, object_pairs_hook=_unique_json_pairs)
        if isinstance(data, dict):
            status = data.get("status")
            if isinstance(status, str):
                return status
        return "pending"
    except (OSError, ValueError, UnicodeError, RecursionError):
        return "pending"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def is_android() -> bool:
    return os.path.exists("/system/bin/app_process") or "com.termux" in os.environ.get("PREFIX", "")


def get_state_file() -> Path:
    if is_android():
        return Path("/sdcard/stayturgid/state/pending_ui.json")
    return _safe_home_config("state/pending_ui.json")


def check_ui_guard(
    host: str,
    action_type: str,
    message: str,
    detect_fn: Callable[[], bool] | None = None,
    *,
    poll_interval: float = _DEFAULT_POLL_INTERVAL,
    max_wait_seconds: float | None = None,
) -> bool:
    """Blocks UI automation if STAYTURGID_ALLOW_UI_AUTOMATION is not '1'.

    Logs the block, sets pending UI request on the dashboard, and polls
    until the user clicks 'Done' on the dashboard, `detect_fn` returns True,
    or `max_wait_seconds` elapses (returning False on timeout).
    """
    validated_poll = _validate_positive_seconds(poll_interval, name="poll_interval", maximum=_MAX_POLL_INTERVAL)
    validated_max_wait: float | None = None
    if max_wait_seconds is not None:
        validated_max_wait = _validate_positive_seconds(
            max_wait_seconds, name="max_wait_seconds", maximum=_MAX_WAIT_SECONDS
        )

    if os.environ.get("STAYTURGID_ALLOW_UI_AUTOMATION") == "1":
        return True

    safe_host = _clean_text(host)
    safe_action = _clean_text(action_type)
    safe_message = _clean_text(message)

    # Centralized warning format
    full_warning = f"\n🚨📱🚨 MANUAL ACTION REQUIRED on {safe_host} ({safe_action}):\n{safe_message}\n"
    sys.stderr.write("=" * 80 + "\n")
    sys.stderr.write(full_warning)
    sys.stderr.write("=" * 80 + "\n\n")

    # Log the blocked action to errors.log
    log_msg = f"UI_AUTOMATION_GATED: {safe_host} blocked on {safe_action}. {safe_message}"
    if log is not None:
        log("errors.log", ERR, log_msg)
    else:
        # Fallback logging if run on-device or without logging library
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        log_line = f"{timestamp}  ERR {log_msg}\n"
        err_log = Path("/sdcard/stayturgid/logs/errors.log") if is_android() else _safe_home_config("logs/errors.log")
        _append_error_log(err_log, log_line)

    # Write state JSON file
    started_at = time.time()
    started_mono = time.monotonic()
    started_at_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started_at))
    state_data: dict[str, object] = {
        "host": safe_host,
        "action_type": safe_action,
        "message": safe_message,
        "started_at": started_at,
        "started_at_str": started_at_str,
        "status": "pending",
    }

    state_file = get_state_file()
    try:
        _write_state_atomic(state_file, state_data)
    except (OSError, ValueError) as e:
        sys.stderr.write(f"WARN: failed to write state file {_clean_text(state_file)}: {_clean_text(e)}\n")

    sys.stderr.write("Entering wait loop. Perform the action manually and click 'Done' on the dashboard.\n")
    try:
        while True:
            # Check state file status
            status = _read_state_status(state_file)
            if status == "done":
                sys.stderr.write("\nUser clicked Done/Resume on dashboard. Proceeding...\n")
                break

            # Check if auto-detected
            if detect_fn:
                try:
                    if detect_fn():
                        sys.stderr.write("\nAuto-detected manual action completed! Proceeding...\n")
                        break
                except Exception:
                    pass

            elapsed_mono = max(0.0, time.monotonic() - started_mono)
            if validated_max_wait is not None and elapsed_mono >= validated_max_wait:
                sys.stderr.write(
                    f"\nTimed out waiting for human UI action on {safe_host} ({safe_action}) "
                    f"after {int(elapsed_mono)}s.\n"
                )
                sys.stderr.flush()
                return False

            elapsed = int(elapsed_mono)
            sys.stderr.write(f"\rWaiting for human UI action on {safe_host} ({safe_action})... {elapsed}s elapsed")
            sys.stderr.flush()
            sleep_for = validated_poll
            if validated_max_wait is not None:
                sleep_for = min(validated_poll, max(0.0, validated_max_wait - elapsed_mono))
            time.sleep(sleep_for)
    finally:
        # Cleanup state file on exit
        try:
            if not state_file.is_symlink() and state_file.is_file():
                state_file.unlink()
        except OSError:
            pass

    return True
