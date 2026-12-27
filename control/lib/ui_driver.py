"""Handsets-backed UI driver for Mac fleet scripts (OPTIONS 57).

Starts a per-device Handsets daemon (app_process + adb forward) and exposes
text/CSS-like taps. Falls back to callers' raw dump+tap when Handsets is
unavailable.

Multi-device: stock ``hs use SERIAL`` rejects ``ip:5555`` / crowded
``adb devices`` lists — we push ``hs.jar``, bind a fixed port per alias, and
talk via ``hs --host 127.0.0.1 --port N``.

Do not run alongside uiautomator2 (exclusive UiAutomation slot).
"""

from __future__ import annotations

import math
import os
import re
import subprocess
import sys
import time
import unicodedata
from contextlib import contextmanager
from typing import Callable, Iterator

# Settings drawer: label TextView ~x=342, Switch ~x=669 → ~327px; 200 is too tight.
_SWITCH_NEAR_PX = 400
_MAX_TIMEOUT_S = 86400.0
_MAX_TIMEOUT_MS = 86_400_000
_UNSAFE_UNICODE_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_PORT_ENV_RE = re.compile(r"[1-9][0-9]{0,4}")
_SELECTOR_META_RE = re.compile(r"""[\\"'[\]():#>,+*~=$^|{};]""")
_SAFE_ID_SHORT_RE = re.compile(r"[A-Za-z0-9._-]+")
_SWIPE_DIRECTIONS = frozenset(("up", "down", "left", "right"))

# Handsets ``hs ui`` rows look like ``-    Switch …`` or ``tap  Switch …``.
_UI_SWITCH_RE = re.compile(
    r"^\s*(?:-\s*)?(?:tap\s+)?Switch\b.*?(\d+)\s*,\s*(\d+)\s*(.*)$",
    re.IGNORECASE,
)
_UI_LABEL_RE = re.compile(
    r'^\s*(?:-\s*)?(?:tap\s+)?.*?"(?P<label>[^"]+)"\s+.*?(?P<x>\d+)\s*,\s*(?P<y>\d+)\s*',
)

# Alias → local forward port (fireos-device/oneui-device/stock-android-device share 9012/9013/9014 to avoid uiautomator2 defaults).
DEFAULT_PORTS = {
    "fireos-device": 9012,
    "oneui-device": 9013,
    "stock-android-device": 9014,
}


class UiDriverError(RuntimeError):
    pass


def _has_unsafe_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in value)


def _sanitize_error_text(value: object, limit: int = 300) -> str:
    if not isinstance(value, str):
        return ""
    parts: list[str] = []
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            code = ord(ch)
            parts.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            parts.append(ch)
    cleaned = "".join(parts).strip()
    if len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


def _safe_home() -> str:
    home = os.environ.get("HOME", "")
    if not isinstance(home, str) or not home or not home.strip():
        raise UiDriverError("HOME environment variable is unset or blank")
    if home != home.strip():
        raise UiDriverError("HOME must not have leading or trailing whitespace")
    if _has_unsafe_chars(home):
        raise UiDriverError("HOME contains unsafe control, bidi, or surrogate characters")
    if not os.path.isabs(home):
        raise UiDriverError("HOME must be an absolute path")
    return home


def _validate_tool_path(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        raise UiDriverError("%s must be a non-empty path" % name)
    if value != value.strip():
        raise UiDriverError("%s must not have leading or trailing whitespace" % name)
    if _has_unsafe_chars(value):
        raise UiDriverError("%s contains unsafe control, bidi, or surrogate characters" % name)
    if value.startswith("-"):
        raise UiDriverError("%s must not start with '-'" % name)
    return value


def _is_valid_tool_path(value: object) -> bool:
    try:
        _validate_tool_path(value, "path")
        return True
    except UiDriverError:
        return False


def _resolve_tool_path(env_name: str, default_name: str) -> str:
    raw = os.environ.get(env_name)
    if raw is not None:
        if raw == "":
            return ""
        return _validate_tool_path(raw, env_name)
    try:
        home = _safe_home()
    except UiDriverError:
        return ""
    return os.path.join(home, ".handsets", default_name)


def _validate_port(port: object, name: str = "port") -> int:
    if type(port) is not int or not (1 <= port <= 65535):
        raise UiDriverError("%s must be an int in 1..65535" % name)
    return port


def _validate_port_env(env: object) -> int | None:
    if env is None or env == "":
        return None
    if isinstance(env, bool) or not isinstance(env, str):
        raise UiDriverError("STAYTURGID_HANDSETS_PORT must be an ASCII integer in 1..65535")
    if not _PORT_ENV_RE.fullmatch(env):
        raise UiDriverError(
            "Invalid STAYTURGID_HANDSETS_PORT: %r (expected ASCII integer 1..65535)" % _sanitize_error_text(env)
        )
    port = int(env)
    if not (1 <= port <= 65535):
        raise UiDriverError("STAYTURGID_HANDSETS_PORT out of range: %d (expected 1..65535)" % port)
    return port


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is int:
        try:
            val = float(timeout)
        except (OverflowError, ValueError) as e:
            raise UiDriverError("timeout is out of range") from e
    elif type(timeout) is float:
        val = timeout
    else:
        raise UiDriverError("timeout must be a finite positive number")
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT_S:
        raise UiDriverError("timeout must be finite, > 0, and <= %g seconds" % _MAX_TIMEOUT_S)
    return val


def _validate_timeout_ms(timeout_ms: object) -> int:
    if type(timeout_ms) is not int or not (1 <= timeout_ms <= _MAX_TIMEOUT_MS):
        raise UiDriverError("timeout_ms must be an int in 1..%d" % _MAX_TIMEOUT_MS)
    return timeout_ms


def _validate_serial(serial: object) -> str:
    if not isinstance(serial, str) or not serial:
        raise UiDriverError("serial must be a non-empty str")
    if serial.startswith("-"):
        raise UiDriverError("serial must not start with '-'")
    if _has_unsafe_chars(serial) or any(ch.isspace() for ch in serial):
        raise UiDriverError("serial must not contain whitespace, control, bidi, or surrogate characters")
    return serial


def _validate_alias(alias: object) -> str:
    if not isinstance(alias, str) or not alias or not alias.strip():
        raise UiDriverError("alias must be a non-empty str")
    if alias != alias.strip():
        raise UiDriverError("alias must not have leading or trailing whitespace")
    if _has_unsafe_chars(alias):
        raise UiDriverError("alias must not contain control, bidi, or surrogate characters")
    return alias


def _validate_alias_allow_empty(alias: object) -> str:
    if not isinstance(alias, str):
        raise UiDriverError("alias must be a str")
    if alias == "":
        return alias
    return _validate_alias(alias)


def _validate_selector_value(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        raise UiDriverError("%s must be a non-empty str" % name)
    if _has_unsafe_chars(value):
        raise UiDriverError("%s must not contain control, bidi, or surrogate characters" % name)
    return value


def _validate_positional_value(value: object, name: str) -> str:
    checked = _validate_selector_value(value, name)
    if checked.startswith("-"):
        raise UiDriverError("%s must not start with '-'" % name)
    return checked


def _validate_swipe_direction(direction: object) -> str:
    if not isinstance(direction, str) or direction not in _SWIPE_DIRECTIONS:
        raise UiDriverError("direction must be one of: down, left, right, up")
    return direction


def _validate_ui_text(value: object) -> str:
    if not isinstance(value, str):
        raise UiDriverError("ui must be a str or None")
    return value


def _escape_selector_attr(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _result_ok(result: object) -> bool:
    rc = getattr(result, "returncode", None)
    return type(rc) is int and rc == 0


def _result_text(result: object, attr: str) -> str:
    value = getattr(result, attr, "")
    return value if isinstance(value, str) else ""


HS_BIN = _resolve_tool_path("STAYTURGID_HANDSETS_BIN", "hs")
HS_JAR = _resolve_tool_path("STAYTURGID_HANDSETS_JAR", "hs.jar")
REMOTE_JAR = "/data/local/tmp/hs.jar"


def port_for(alias: str) -> int:
    safe_alias = _validate_alias_allow_empty(alias)
    override = _validate_port_env(os.environ.get("STAYTURGID_HANDSETS_PORT"))
    if override is not None:
        return override
    return DEFAULT_PORTS.get(safe_alias, 9011)


def handsets_available() -> bool:
    if not _is_valid_tool_path(HS_BIN) or not _is_valid_tool_path(HS_JAR):
        return False
    return os.path.isfile(HS_BIN) and os.path.isfile(HS_JAR)


def _run(cmd: list[str] | tuple[str, ...], timeout: float = 30) -> subprocess.CompletedProcess[str]:
    if not isinstance(cmd, (list, tuple)) or len(cmd) == 0:
        raise UiDriverError("cmd must be a non-empty list or tuple of str")
    cmd_list: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str) or "\x00" in arg:
            raise UiDriverError("cmd entries must be str without embedded NUL bytes")
        cmd_list.append(arg)
    if not cmd_list[0] or not cmd_list[0].strip():
        raise UiDriverError("command executable must be non-empty")
    timeout_s = _validate_timeout(timeout)
    try:
        return subprocess.run(
            cmd_list,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as e:
        raise UiDriverError(
            "subprocess failed for %s: %s" % (_sanitize_error_text(cmd_list[0]), _sanitize_error_text(str(e)))
        ) from e


class HandsetsSession:
    """Context manager: daemon up for one serial, then tear down."""

    def __init__(
        self,
        serial: str,
        alias: str = "",
        port: int | None = None,
        *,
        keep_alive: bool = False,
    ):
        self.serial = _validate_serial(serial)
        self.alias = self.serial if isinstance(alias, str) and alias == "" else _validate_alias(alias)
        self.port = _validate_port(port) if port is not None else port_for(self.alias)
        self.keep_alive = bool(keep_alive)
        self.active = False
        self._nice = "hsd%d" % self.port

    def __enter__(self) -> "HandsetsSession":
        if not handsets_available():
            raise UiDriverError(
                "Handsets not installed (expected %s and %s)"
                % (_sanitize_error_text(HS_BIN), _sanitize_error_text(HS_JAR))
            )
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if not self.keep_alive:
            self.stop()
        self.active = False

    def start(self) -> None:
        serial = _validate_serial(self.serial)
        port = _validate_port(self.port)
        nice = "hsd%d" % port
        _validate_tool_path(HS_BIN, "HS_BIN")
        hs_jar = _validate_tool_path(HS_JAR, "HS_JAR")

        # Kill prior daemon on this port only.
        _run(
            [
                "adb",
                "-s",
                serial,
                "shell",
                "pkill -f '%s' 2>/dev/null; pkill -f 'dev.handsets.daemon.Main --port=%d' 2>/dev/null; true"
                % (nice, port),
            ],
            timeout=15,
        )
        push = _run(
            ["adb", "-s", serial, "push", hs_jar, REMOTE_JAR],
            timeout=60,
        )
        if not _result_ok(push):
            detail = _sanitize_error_text(_result_text(push, "stderr") or _result_text(push, "stdout"))
            raise UiDriverError("adb push hs.jar failed: %s" % detail)
        _run(
            ["adb", "-s", serial, "forward", "--remove", "tcp:%d" % port],
            timeout=10,
        )
        # Start daemon (shell UID via app_process).
        start = (
            "CLASSPATH=%s nohup app_process /system/bin --nice-name=%s "
            "dev.handsets.daemon.Main --port=%d >/data/local/tmp/%s.log 2>&1 &" % (REMOTE_JAR, nice, port, nice)
        )
        launch = _run(["adb", "-s", serial, "shell", start], timeout=15)
        if not _result_ok(launch):
            detail = _sanitize_error_text(_result_text(launch, "stderr") or _result_text(launch, "stdout"))
            raise UiDriverError("adb shell start failed: %s" % detail)
        fwd = _run(
            ["adb", "-s", serial, "forward", "tcp:%d" % port, "tcp:%d" % port],
            timeout=10,
        )
        if not _result_ok(fwd):
            detail = _sanitize_error_text(_result_text(fwd, "stderr") or _result_text(fwd, "stdout"))
            if detail:
                raise UiDriverError("adb forward failed for port %d: %s" % (port, detail))
            raise UiDriverError("adb forward failed for port %d" % port)
        # Wait for ping.
        deadline = time.monotonic() + 12.0
        last = ""
        while time.monotonic() < deadline:
            r = self._hs("dev", "ping", timeout=5)
            if _result_ok(r):
                self.active = True
                return
            last = _sanitize_error_text(_result_text(r, "stderr") or _result_text(r, "stdout"))
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            time.sleep(min(0.4, remaining))
        raise UiDriverError("Handsets daemon did not become ready: %s" % last)

    def stop(self) -> None:
        serial = _validate_serial(self.serial)
        port = _validate_port(self.port)
        nice = "hsd%d" % port
        try:
            _run(
                [
                    "adb",
                    "-s",
                    serial,
                    "shell",
                    "pkill -f '%s' 2>/dev/null; pkill -f 'dev.handsets.daemon.Main --port=%d' 2>/dev/null; true"
                    % (nice, port),
                ],
                timeout=15,
            )
            _run(
                ["adb", "-s", serial, "forward", "--remove", "tcp:%d" % port],
                timeout=10,
            )
        finally:
            self.active = False

    def _hs(self, *args: str, timeout: float = 20) -> subprocess.CompletedProcess[str]:
        hs_bin = _validate_tool_path(HS_BIN, "HS_BIN")
        port = _validate_port(self.port)
        cmd = [
            hs_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            *args,
        ]
        return _run(cmd, timeout=timeout)

    def hs(self, *args: str, timeout: float = 20) -> subprocess.CompletedProcess[str]:
        if not self.active:
            raise UiDriverError("HandsetsSession not active")
        return self._hs(*args, timeout=timeout)

    def tap_text(self, text: str, *, timeout_ms: int = 5000) -> bool:
        safe_text = _validate_positional_value(text, "text")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        r = self.hs("tap", safe_text, "--timeout", str(safe_timeout_ms))
        return _result_ok(r)

    def tap_desc(self, desc: str, *, timeout_ms: int = 5000) -> bool:
        safe_desc = _validate_positional_value(desc, "desc")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        escaped = _escape_selector_attr(safe_desc)
        # content-desc via has-text often works; also try desc attribute.
        selectors: list[str] = []
        if not _SELECTOR_META_RE.search(safe_desc):
            selectors.append(safe_desc)
        selectors.extend(
            (
                '*:has-text("%s")' % escaped,
                '*[desc="%s"]' % escaped,
                '*[content-desc="%s"]' % escaped,
            )
        )
        for sel in selectors:
            r = self.hs("tap", sel, "--timeout", str(safe_timeout_ms))
            if _result_ok(r):
                return True
        return False

    def tap_id(self, resource_id: str, *, timeout_ms: int = 5000) -> bool:
        """Tap by resource-id (full or short name after ``/``)."""
        safe_id = _validate_positional_value(resource_id, "resource_id")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        short = safe_id.rsplit("/", 1)[-1]
        escaped = _escape_selector_attr(safe_id)
        selectors: list[str] = []
        if _SAFE_ID_SHORT_RE.fullmatch(short):
            selectors.append("#%s" % short)
        selectors.extend(
            (
                '*[id="%s"]' % escaped,
                '*[resource-id="%s"]' % escaped,
            )
        )
        for sel in selectors:
            r = self.hs("tap", sel, "--timeout", str(safe_timeout_ms))
            if _result_ok(r):
                return True
        return False

    def find_text(self, text: str, *, timeout_ms: int = 3000) -> bool:
        safe_text = _validate_selector_value(text, "text")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        escaped = _escape_selector_attr(safe_text)
        r = self.hs(
            "find",
            'TextView:has-text("%s")' % escaped,
            "--timeout",
            str(safe_timeout_ms),
        )
        if _result_ok(r):
            return True
        r = self.hs("find", '*:has-text("%s")' % escaped, "--timeout", str(safe_timeout_ms))
        return _result_ok(r)

    def wait_text(self, text: str, *, timeout_ms: int = 10000) -> bool:
        safe_text = _validate_selector_value(text, "text")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        deadline = time.monotonic() + safe_timeout_ms / 1000.0
        while time.monotonic() < deadline:
            if self.find_text(safe_text, timeout_ms=800):
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            time.sleep(min(0.25, remaining))
        return False

    def tap_any_text(self, *labels: str, timeout_ms: int = 3000) -> str | None:
        """Tap the first matching label; return which label, or None."""
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        for label in labels:
            if self.tap_text(label, timeout_ms=safe_timeout_ms):
                return label
        return None

    def ui(self) -> str:
        r = self.hs("ui", timeout=30)
        if not _result_ok(r):
            return ""
        return _result_text(r, "stdout")

    def ui_contains(self, *needles: str) -> bool:
        validated = [_validate_selector_value(n, "needle") for n in needles]
        if not validated:
            return False
        text = self.ui()
        return any(n in text for n in validated)

    def swipe(self, direction: str) -> bool:
        """direction: up|down|left|right (Handsets semantics)."""
        safe_dir = _validate_swipe_direction(direction)
        r = self.hs("swipe", safe_dir)
        return _result_ok(r)

    def go(self, where: str) -> bool:
        safe_where = _validate_positional_value(where, "where")
        r = self.hs("go", safe_where)
        return _result_ok(r)

    def _parse_switch_from_ui(self, label: str, ui: str | None = None) -> tuple[bool, int, int] | None:
        """Return (checked, x, y) from ``hs ui`` table, or None if missing.

        Preference screens list a TextView title then a Switch on the next
        line(s). Prefer the first Switch within a few lines after the label
        (not the globally nearest Switch in a wide window — that grabbed the
        wrong control for Aurora Updates filters).
        """
        safe_label = _validate_selector_value(label, "label")
        text = self.ui() if ui is None else _validate_ui_text(ui)
        if safe_label not in text:
            return None
        lines = text.splitlines()
        for i, line in enumerate(lines):
            mlab = _UI_LABEL_RE.search(line)
            if not mlab:
                continue
            if mlab.group("label") != safe_label and safe_label not in mlab.group("label"):
                continue
            # Prefer Switch shortly after this title row.
            for w in lines[i + 1 : i + 6]:
                if "Switch" not in w:
                    continue
                m = _UI_SWITCH_RE.match(w)
                if not m:
                    continue
                x, y = int(m.group(1)), int(m.group(2))
                rest = m.group(3).lower()
                checked = "checked" in rest
                return checked, x, y
            # Fallback: nearest Switch in a local window (settings drawer).
            ly = int(mlab.group("y"))
            best: tuple[int, bool, int, int] | None = None  # (dy, checked, x, y)
            window = lines[max(0, i - 2) : i + 5]
            for w in window:
                if "Switch" not in w:
                    continue
                m = _UI_SWITCH_RE.match(w)
                if not m:
                    continue
                x, y = int(m.group(1)), int(m.group(2))
                rest = m.group(3).lower()
                checked = "checked" in rest
                dy = abs(y - ly)
                if best is None or dy < best[0]:
                    best = (dy, checked, x, y)
            if best is not None:
                _, checked, x, y = best
                return checked, x, y
        return None

    def switch_near_label(self, label: str, *, timeout_ms: int = 4000) -> tuple[bool | None, bool]:
        """Return (checked: bool|None, ok: bool) for Switch near label text."""
        safe_label = _validate_selector_value(label, "label")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        # UI table first — reliable for settings-drawer Switch rows.
        parsed = self._parse_switch_from_ui(safe_label)
        if parsed is not None:
            return parsed[0], True
        # Selector fallback (wider near radius than Handsets docs' 200).
        sel = 'Switch:near(TextView[text="%s"], %d)' % (_escape_selector_attr(safe_label), _SWITCH_NEAR_PX)
        r = self.hs(
            "find",
            sel,
            "--timeout",
            str(safe_timeout_ms),
            "--nth",
            "1",
        )
        out = (_result_text(r, "stdout") + _result_text(r, "stderr")).lower()
        if _result_ok(r) and out.strip():
            checked: bool | None = None
            if "checked=true" in out or "[check checked]" in out:
                checked = True
            elif "checked=false" in out or "[check]" in out:
                checked = False
            return checked, True
        return None, False

    def switch_coords(self, label: str) -> tuple[int, int] | None:
        safe_label = _validate_selector_value(label, "label")
        parsed = self._parse_switch_from_ui(safe_label)
        if parsed is None:
            return None
        return parsed[1], parsed[2]

    def tap_switch_for_label(self, label: str, *, timeout_ms: int = 5000) -> bool:
        safe_label = _validate_selector_value(label, "label")
        safe_timeout_ms = _validate_timeout_ms(timeout_ms)
        coords = self.switch_coords(safe_label)
        if coords is not None:
            tap_timeout = min(_MAX_TIMEOUT_S, max(10.0, safe_timeout_ms / 1000.0 + 5.0))
            r = self.hs(
                "tap",
                str(coords[0]),
                str(coords[1]),
                timeout=tap_timeout,
            )
            if _result_ok(r):
                return True
        sel = 'Switch:near(TextView[text="%s"], %d)' % (_escape_selector_attr(safe_label), _SWITCH_NEAR_PX)
        r = self.hs("tap", sel, "--timeout", str(safe_timeout_ms), "--nth", "1")
        if _result_ok(r):
            return True
        # Last resort: tap the label (does not always toggle Switch).
        if safe_label.startswith("-"):
            return False
        return self.tap_text(safe_label, timeout_ms=safe_timeout_ms)


def with_handsets(
    serial: str,
    alias: str,
    body: Callable[["HandsetsSession"], int],
    *,
    required: bool = False,
) -> int:
    """Run body(session). If Handsets missing and not required, return 2."""
    if not handsets_available():
        if required:
            raise UiDriverError("Handsets required but not installed")
        return 2
    with HandsetsSession(serial, alias=alias) as session:
        return body(session)


@contextmanager
def try_handsets(serial: str, alias: str) -> Iterator["HandsetsSession | None"]:
    """Yield an active HandsetsSession, or None if unavailable (raw-dump fallback)."""
    if not handsets_available():
        yield None
        return
    session = HandsetsSession(serial, alias=alias)
    try:
        session.start()
        print("UI driver: Handsets on port %d" % session.port)
        yield session
    except UiDriverError as e:
        sys.stderr.write("WARN: Handsets unavailable (%s) — raw dump fallback\n" % _sanitize_error_text(str(e)))
        yield None
    finally:
        try:
            session.stop()
        except (OSError, UiDriverError):
            pass
