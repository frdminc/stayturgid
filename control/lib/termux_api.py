"""Safe Termux:API invocation — avoid ResultReturner error toasts.

Termux:API talks to the CLI over a local socket. If we SIGKILL the CLI
(``termux-notification``, ``termux-torch``, …) before the app writes back,
the app posts a loud "Error in ResultReturner / Connection refused" toast.
That is usually harmless but noisy (especially on Samsung).

Rules used here:

1. Always ``start_new_session=True`` so an SSH/parent timeout does not
   tear down the API client mid-flight.
2. On soft timeout: **do not kill** the process group — orphan it and
   return. The socket can still complete; we just stop waiting.
3. Serialize calls with a tiny gap so bursts (torch on/off) do not race.
4. Fire-and-forget helpers (notify / toast / vibrate / torch) wait briefly
   then orphan — never SIGKILL.
"""

from __future__ import annotations

import math
import os
import subprocess
import time
from collections.abc import Mapping, Sequence

_FIRE_AND_FORGET = frozenset(
    {
        "termux-notification",
        "termux-notification-remove",
        "termux-toast",
        "termux-vibrate",
        "termux-torch",
        "termux-wallpaper",
        "termux-brightness",
        "termux-wake-lock",
        "termux-wake-unlock",
    }
)

_LAST_CALL_MONO = 0.0
_MIN_GAP_SEC = 0.08
_MAX_SLEEP_SECONDS = 86_400.0


def _is_finite_number(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _require_timeout(timeout: float, name: str = "timeout") -> float:
    if not _is_finite_number(timeout) or timeout <= 0:
        raise ValueError(f"{name} must be a finite positive number")
    return float(timeout)


def _validate_timeout(timeout: float | None, *, allow_none: bool = False) -> float | None:
    if allow_none and timeout is None:
        return None
    if timeout is None or not _is_finite_number(timeout) or timeout <= 0:
        suffix = " or None" if allow_none else ""
        raise ValueError(f"timeout must be a finite positive number{suffix}")
    return float(timeout)


def _safe_positive_timeout(timeout: float, default: float) -> float:
    if not _is_finite_number(timeout) or timeout <= 0:
        return default
    return float(timeout)


def _validate_nonneg_seconds(seconds: float, name: str) -> float:
    if not _is_finite_number(seconds) or seconds < 0 or seconds > _MAX_SLEEP_SECONDS:
        raise ValueError(f"{name} must be a finite non-negative number <= {_MAX_SLEEP_SECONDS:g}")
    return float(seconds)


def _safe_nonneg_seconds(seconds: float, default: float) -> float:
    if not _is_finite_number(seconds) or seconds < 0 or seconds > _MAX_SLEEP_SECONDS:
        return default
    return float(seconds)


def _is_arg_sequence(args: object) -> bool:
    return isinstance(args, Sequence) and not isinstance(args, (str, bytes, bytearray, memoryview, Mapping))


def _normalize_args(args: Sequence[str]) -> list[str] | None:
    if not _is_arg_sequence(args):
        return None
    cmd = list(args)
    if not cmd:
        return None
    for item in cmd:
        if not isinstance(item, str) or "\x00" in item:
            return None
    if cmd[0] == "":
        return None
    return cmd


def _basename(args: Sequence[str]) -> str:
    if not _is_arg_sequence(args) or not args or not isinstance(args[0], str) or not args[0] or "\x00" in args[0]:
        return ""
    return os.path.basename(args[0])


def is_termux_api(args: Sequence[str]) -> bool:
    return _normalize_args(args) is not None and _basename(args).startswith("termux-")


def is_fire_and_forget(args: Sequence[str]) -> bool:
    return _basename(args) in _FIRE_AND_FORGET


def _gap() -> None:
    global _LAST_CALL_MONO
    now = time.monotonic()
    if _LAST_CALL_MONO > 0.0:
        wait = _MIN_GAP_SEC - (now - _LAST_CALL_MONO)
        if 0.0 < wait <= _MIN_GAP_SEC:
            time.sleep(wait)
    _LAST_CALL_MONO = time.monotonic()


def run(
    args: Sequence[str],
    *,
    timeout: float | None = 15,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str] | None:
    """Run a command; never SIGKILL Termux:API clients on timeout.

    Returns ``subprocess.CompletedProcess`` or ``None`` on failure/timeout.
    Timed-out Termux:API processes are left running (orphaned in their own
    session) so ResultReturner can still finish the socket.
    """
    timeout_s = _validate_timeout(timeout, allow_none=True)
    cmd = _normalize_args(args)
    if cmd is None:
        return None
    if input_text is not None and not isinstance(input_text, str):
        raise ValueError("input_text must be str or None")
    if is_termux_api(cmd):
        _gap()

    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout_s,
            input=input_text,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        # Orphan — do NOT killpg. Killing the CLI causes ResultReturner toasts.
        return None
    except (OSError, ValueError):
        return None


def run_ff(
    args: Sequence[str],
    *,
    timeout: float = 3.0,
) -> subprocess.CompletedProcess[str] | None:
    """Fire-and-forget Termux:API: wait briefly, then orphan (never kill)."""
    timeout_s = _require_timeout(timeout)
    cmd = _normalize_args(args)
    if cmd is None:
        return None
    if is_termux_api(cmd):
        _gap()
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
    except (OSError, ValueError):
        return None
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        rc = proc.returncode if proc.returncode is not None else 0
        return subprocess.CompletedProcess(cmd, rc, stdout, stderr)
    except subprocess.TimeoutExpired:
        # Leave the process alone — socket may still complete.
        return subprocess.CompletedProcess(cmd, 0, "", "")


def notify(args: Sequence[str], *, timeout: float = 4.0) -> subprocess.CompletedProcess[str] | None:
    return run_ff(args, timeout=timeout)


def toast(message: str, *, timeout: float = 2.0) -> subprocess.CompletedProcess[str] | None:
    if not isinstance(message, str):
        raise ValueError("message must be str")
    timeout_s = _require_timeout(timeout)
    return run_ff(["termux-toast", message], timeout=timeout_s)


def vibrate(ms: int = 200, *, timeout: float = 2.0) -> subprocess.CompletedProcess[str] | None:
    if isinstance(ms, bool) or not isinstance(ms, int) or ms <= 0:
        raise ValueError("ms must be a positive int")
    timeout_s = _require_timeout(timeout)
    return run_ff(["termux-vibrate", "-d", str(ms)], timeout=timeout_s)


def torch(state: str, *, timeout: float = 2.0) -> subprocess.CompletedProcess[str] | None:
    """state: 'on' | 'off'."""
    if not isinstance(state, str) or state not in ("on", "off"):
        raise ValueError("state must be 'on' or 'off'")
    timeout_s = _require_timeout(timeout)
    return run_ff(["termux-torch", state], timeout=timeout_s)


AGENT_PKGS = ("org.stayturgid.agent", "org.stayturgid.agent.debug")
AGENT_TORCH_OFF = "org.stayturgid.agent.action.TORCH_OFF"


def ensure_torch_off(*, settle_s: float = 0.5, timeout: float = 2.0) -> None:
    """End of a flashlight alarm: off, off again after a settle (an on/off pair can race or a
    Termux:API call can be lost), then stayturgid-agent 0.9.18+ checks the real torch state."""
    safe_timeout = _safe_positive_timeout(timeout, 2.0)
    safe_settle = _safe_nonneg_seconds(settle_s, 0.5)
    torch("off", timeout=safe_timeout)
    time.sleep(safe_settle)
    torch("off", timeout=safe_timeout)
    for pkg in AGENT_PKGS:
        try:
            subprocess.run(
                ["am", "broadcast", "-a", AGENT_TORCH_OFF, "-p", pkg],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=safe_timeout + 4,
                start_new_session=True,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass


def pulse_torch(
    n: int = 1,
    *,
    on_s: float = 0.22,
    off_s: float = 0.18,
    torch_timeout: float = 2.0,
) -> None:
    if isinstance(n, bool) or not isinstance(n, int):
        raise ValueError("n must be an int")
    safe_on = _validate_nonneg_seconds(on_s, "on_s")
    safe_off = _validate_nonneg_seconds(off_s, "off_s")
    safe_timeout = _require_timeout(torch_timeout, "torch_timeout")
    try:
        for _ in range(max(0, n)):
            torch("on", timeout=safe_timeout)
            time.sleep(safe_on)
            torch("off", timeout=safe_timeout)
            time.sleep(safe_off)
    finally:
        ensure_torch_off(timeout=safe_timeout)
