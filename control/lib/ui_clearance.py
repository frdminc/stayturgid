#!/usr/bin/env python3
"""Clear PiP and floating overlays before Mac-side UI automation.

YouTube PiP (and similar) can steal taps and hide drawer rows. This module
detects obstructions via dumpsys (no uiautomator unless needed) and dismisses
them with the cheapest reliable action first.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
import time
import unicodedata
import xml.etree.ElementTree as ET
from collections.abc import Callable

from ui_parse import parse_content_desc_center, parse_text_center

_MAX_SERIAL_LEN = 256
_MAX_PACKAGE_LEN = 128
_MAX_DUMP_CHARS = 4 * 1024 * 1024
_MAX_ID_DIGITS = 10
_MAX_STACK_ID = 10**_MAX_ID_DIGITS - 1
_MAX_COORD_DIGITS = 6
_MAX_COORD_VALUE = 10**_MAX_COORD_DIGITS - 1
_MAX_TARGETS_PER_ATTEMPT = 16
_MAX_ACTIONS = 64
_DEFAULT_SCREEN_SIZE = (1080, 2400)
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

PIP_ACTIVITY_MARKERS = (
    "mIsInPictureInPictureMode=true",
    "mLastReportedPictureInPictureMode=true",
    "mode=pinned",
    "rootPinnedTask=Task=",
)
PIP_STACK_MARKERS = (
    "mWindowingMode=pinned",
    "windowingMode=pinned",
)
PIP_WINDOW_MARKERS = (
    "PipMenu",
    "pip_menu",
    "pip_input_consumer",
    "PictureInPicture",
    "pip_expand",
    "PinnedTaskController",
)
PIP_CLOSE_LABELS = (
    "Close",
    "Dismiss",
    "Exit",
    "Exit picture-in-picture",
    "Close picture-in-picture",
)
PROTECTED_PACKAGES = frozenset(
    {
        "com.termux",
        "com.termux.api",
        "com.termux.boot",
        "moe.shizuku.privileged.api",
        "com.android.settings",
        "com.android.systemui",
        "com.sec.android.app.launcher",
    }
)

_ASCII_DIGITS_RE = re.compile(r"[0-9]+", re.ASCII)
_SHELL_METACHAR_RE = re.compile(r"[;&|`$()<>\\'\"!*?{}\[\]~#]")
_ADB_SERIAL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", re.ASCII)
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]+)\]:([1-9][0-9]{0,4})", re.ASCII)
_PACKAGE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", re.ASCII)
_ROOT_TASK_RE = re.compile(r"RootTask id=([0-9]{1,10})\b", re.IGNORECASE | re.ASCII)
_TASK_PKG_RE = re.compile(
    r"taskId=[0-9]{1,10}:\s*([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)/",
    re.ASCII,
)
_PKG_FROM_ACTIVITY_RE = re.compile(
    r"(?:\A|(?<=[\s:({\[=]))([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)/[A-Za-z0-9_.$]+",
    re.ASCII,
)
_WINDOW_PKG_RE = re.compile(
    r"package=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)(?=\s|[,}/)]|$)",
    re.ASCII,
)
_PACKAGE_NAME_RE = re.compile(
    r"packageName=([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)(?=\s|[,}/)]|$)",
    re.ASCII,
)
_FRAME_RE = re.compile(r"frame=\[([0-9]{1,6}),([0-9]{1,6})\]\[([0-9]{1,6}),([0-9]{1,6})\]", re.ASCII)
_ROOT_PINNED_TASK_RE = re.compile(r"rootPinnedTask=Task=([0-9]{1,10})\b", re.ASCII)
_PINNED_ACTIVITY_TASK_RE = re.compile(
    r"\bA=[0-9]{1,10}:([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)(?=\s|[,}/)]|$)",
    re.ASCII,
)
_PHYSICAL_SIZE_RE = re.compile(r"\s*Physical size:\s*([0-9]{1,6})x([0-9]{1,6})\s*", re.ASCII)
_XML_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE | re.ASCII)
_XML_TAG_BOUND_RE = re.compile(r"""[>"']""", re.ASCII)


def _normalize_dump(value: object, *, max_chars: int = _MAX_DUMP_CHARS) -> str:
    """Coerce shell output to a bounded LF-only string; non-str becomes empty."""
    if type(value) is not str:
        return ""
    if len(value) > max_chars:
        value = value[:max_chars]
    return value.replace("\r", "")


def _validate_serial(serial: object) -> str:
    """Validate an ADB target serial before forwarding it to shell callbacks."""
    if type(serial) is not str or not serial or len(serial) > _MAX_SERIAL_LEN:
        raise ValueError("invalid adb serial")
    if serial.startswith("-") or "\x00" in serial:
        raise ValueError("invalid adb serial")
    if any(ch.isspace() or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in serial):
        raise ValueError("invalid adb serial")
    if serial.startswith("["):
        match = _BRACKETED_IPV6_RE.fullmatch(serial)
        if match is None:
            raise ValueError("invalid adb serial")
        host, port_str = match.group(1), match.group(2)
        if ":" not in host or "%" in host or int(port_str) > 65535:
            raise ValueError("invalid adb serial")
        try:
            addr = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("invalid adb serial") from exc
        if addr.scope_id is not None:
            raise ValueError("invalid adb serial")
        return serial
    if ".." in serial or serial.endswith(":"):
        raise ValueError("invalid adb serial")
    if _SHELL_METACHAR_RE.search(serial) or _ADB_SERIAL_RE.fullmatch(serial) is None:
        raise ValueError("invalid adb serial")
    return serial


def _is_valid_package(pkg: object) -> bool:
    """Return True when pkg matches the strict Android package allowlist."""
    return type(pkg) is str and 0 < len(pkg) <= _MAX_PACKAGE_LEN and _PACKAGE_RE.fullmatch(pkg) is not None


def _parse_non_negative_int_token(token: object, max_digits: int) -> int | None:
    """Parse bounded ASCII decimal digits without calling int() on huge strings."""
    if type(token) is not str or not token or len(token) > max_digits:
        return None
    if _ASCII_DIGITS_RE.fullmatch(token) is None:
        return None
    return int(token)


def _parse_positive_int_token(token: object, max_digits: int) -> int | None:
    value = _parse_non_negative_int_token(token, max_digits)
    return value if value is not None and value > 0 else None


def _validate_stack_id(stack_id: object) -> int | None:
    """Return positive non-bool stack id within 10 ASCII digits, or None."""
    if type(stack_id) is not int:
        return None
    if stack_id <= 0 or stack_id > _MAX_STACK_ID:
        return None
    return stack_id


def _validate_screen_size(screen_size: object) -> tuple[int, int] | None:
    """Return positive non-bool (width, height) tuple within coordinate limits, or None."""
    if not isinstance(screen_size, tuple) or len(screen_size) != 2:
        return None
    w, h = screen_size
    if type(w) is not int:
        return None
    if type(h) is not int:
        return None
    if w <= 0 or h <= 0 or w > _MAX_COORD_VALUE or h > _MAX_COORD_VALUE:
        return None
    return (w, h)


def _is_valid_tap_point(point: object, screen_size: tuple[int, int]) -> tuple[int, int] | None:
    """Return validated non-bool (x, y) inside [0, w] x [0, h], or None."""
    if not isinstance(point, tuple) or len(point) != 2:
        return None
    x, y = point
    if type(x) is not int:
        return None
    if type(y) is not int:
        return None
    w, h = screen_size
    if x < 0 or x > w or y < 0 or y > h:
        return None
    return (x, y)


def _parse_screen_size(size_out: object) -> tuple[int, int]:
    """Parse 'Physical size: WxH' safely; fall back to default display size."""
    text = _normalize_dump(size_out)
    screen_size = _DEFAULT_SCREEN_SIZE
    for line in text.splitlines():
        match = _PHYSICAL_SIZE_RE.fullmatch(line)
        if not match:
            continue
        w = _parse_positive_int_token(match.group(1), _MAX_COORD_DIGITS)
        h = _parse_positive_int_token(match.group(2), _MAX_COORD_DIGITS)
        if w is not None and h is not None:
            screen_size = (w, h)
    return screen_size


def _safe_shell(
    shell: Callable[..., object],
    serial: str,
    *args: str,
    max_chars: int = _MAX_DUMP_CHARS,
) -> tuple[int, str]:
    """Invoke shell and normalize (rc, out) so malformed results fail closed."""
    result = shell(serial, *args)
    if not isinstance(result, tuple) or len(result) != 2:
        return 1, ""
    rc, out = result
    if type(rc) is not int:
        return 1, ""
    return rc, _normalize_dump(out, max_chars=max_chars)


def _has_forbidden_xml_decl(xml: str) -> bool:
    """Detect DTD/entity declarations outside XML comments, CDATA, PIs, and quoted attributes."""
    n = len(xml)
    i = 0
    while i < n:
        lt = xml.find("<", i)
        if lt == -1:
            return False
        if xml.startswith("<!--", lt):
            end = xml.find("-->", lt + 4)
            if end == -1:
                return True
            i = end + 3
        elif xml.startswith("<![CDATA[", lt):
            end = xml.find("]]>", lt + 9)
            if end == -1:
                return True
            i = end + 3
        elif xml.startswith("<?", lt):
            end = xml.find("?>", lt + 2)
            if end == -1:
                return True
            i = end + 2
        elif xml.startswith("<!", lt):
            if _XML_FORBIDDEN_DECL_RE.match(xml, lt):
                return True
            i = lt + 2
        else:
            j = lt + 1
            while True:
                m = _XML_TAG_BOUND_RE.search(xml, j)
                if m is None:
                    return True
                ch = m.group(0)
                if ch == ">":
                    i = m.end()
                    break
                close = xml.find(ch, m.end())
                if close == -1:
                    return True
                j = close + 1
    return False


def _is_safe_xml(xml: str) -> bool:
    """Verify XML hierarchy is bounded, free of DTD/entity declarations, and parses cleanly."""
    if not xml or len(xml) > _MAX_DUMP_CHARS:
        return False
    if _has_forbidden_xml_decl(xml):
        return False
    try:
        ET.fromstring(xml)
    except (ET.ParseError, ValueError, RecursionError):
        return False
    return True


def _sanitize_stack_targets(targets: object) -> list[tuple[int, str]]:
    """Filter and bound (stack_id, pkg) targets before invoking stack removal."""
    if not isinstance(targets, (list, tuple)):
        return []
    safe: list[tuple[int, str]] = []
    for entry in targets[:_MAX_TARGETS_PER_ATTEMPT]:
        if not isinstance(entry, tuple) or len(entry) != 2:
            continue
        stack_id = _validate_stack_id(entry[0])
        if stack_id is None:
            continue
        label_pkg = entry[1] if _is_valid_package(entry[1]) else "unknown"
        safe.append((stack_id, label_pkg))
    return safe


def parse_pinned_stacks(stack_dump: str) -> list[tuple[int, str]]:
    """Return (stack_id, package) for pinned / PiP stacks."""
    text = _normalize_dump(stack_dump)
    found: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for match in _ROOT_TASK_RE.finditer(text):
        stack_id = _parse_positive_int_token(match.group(1), _MAX_ID_DIGITS)
        if stack_id is None:
            continue
        chunk = text[match.start() : match.start() + 900]
        if not any(marker in chunk for marker in PIP_STACK_MARKERS):
            continue
        pkg_match = _TASK_PKG_RE.search(chunk)
        if not pkg_match:
            continue
        pkg = pkg_match.group(1)
        if not _is_valid_package(pkg):
            continue
        entry = (stack_id, pkg)
        if entry in seen:
            continue
        seen.add(entry)
        found.append(entry)
        if len(found) >= _MAX_ACTIONS:
            break
    return found


def _packages_from_pinned_activity_tasks(activity_dump: str) -> set[str]:
    packages: set[str] = set()
    text = _normalize_dump(activity_dump)
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if "mode=pinned" in line and "A=" in line:
            for match in _PINNED_ACTIVITY_TASK_RE.finditer(line):
                pkg = match.group(1)
                if _is_valid_package(pkg):
                    packages.add(pkg)
        if "packageName=" not in line:
            continue
        nearby = "\n".join(lines[max(0, idx - 3) : idx + 4])
        if "mode=pinned" not in nearby and "mWindowingMode=pinned" not in nearby:
            continue
        pkg_match = _PACKAGE_NAME_RE.search(line)
        if pkg_match and _is_valid_package(pkg_match.group(1)):
            packages.add(pkg_match.group(1))
    return packages


def _packages_from_pip_windows(window_dump: str) -> set[str]:
    packages: set[str] = set()
    text = _normalize_dump(window_dump)
    if not any(marker in text for marker in PIP_WINDOW_MARKERS):
        return packages
    for line in text.splitlines():
        if not any(marker in line for marker in PIP_WINDOW_MARKERS + ("mWindowingMode=pinned",)):
            continue
        match = _PKG_FROM_ACTIVITY_RE.search(line)
        if match and _is_valid_package(match.group(1)):
            packages.add(match.group(1))
        match = _WINDOW_PKG_RE.search(line)
        if match and _is_valid_package(match.group(1)):
            packages.add(match.group(1))
    return packages


def pinned_stack_targets(activity_dump: str, stack_dump: str) -> list[tuple[int, str]]:
    """Pinned stack ids to remove, with best-effort package label for logging."""
    found = parse_pinned_stacks(stack_dump)
    if found:
        return found
    text = _normalize_dump(activity_dump)
    match = _ROOT_PINNED_TASK_RE.search(text)
    if not match:
        return []
    stack_id = _parse_positive_int_token(match.group(1), _MAX_ID_DIGITS)
    if stack_id is None:
        return []
    pkgs = _packages_from_pinned_activity_tasks(text)
    if pkgs:
        return [(stack_id, sorted(pkgs)[0])]
    return [(stack_id, "unknown")]


def _packages_in_pip_activity(activity_dump: str) -> set[str]:
    packages: set[str] = set()
    lines = _normalize_dump(activity_dump).splitlines()
    candidate_indices: set[int] = set()
    for idx, line in enumerate(lines):
        if any(marker in line for marker in PIP_ACTIVITY_MARKERS):
            candidate_indices.update(range(max(0, idx - 4), min(len(lines), idx + 5)))
    for j in sorted(candidate_indices):
        match = _PKG_FROM_ACTIVITY_RE.search(lines[j])
        if match and _is_valid_package(match.group(1)):
            packages.add(match.group(1))
    return packages


def pip_packages(activity_dump: str, stack_dump: str, window_dump: str = "") -> set[str]:
    """Packages that appear to be in PiP or a pinned overlay."""
    packages: set[str] = set()
    packages.update(_packages_in_pip_activity(activity_dump))
    packages.update(_packages_from_pinned_activity_tasks(activity_dump))
    for _stack_id, pkg in parse_pinned_stacks(stack_dump):
        packages.add(pkg)
    packages.update(_packages_from_pip_windows(window_dump))
    return {p for p in packages if _is_valid_package(p) and p not in PROTECTED_PACKAGES}


def pip_obstruction_detected(
    activity_dump: str,
    stack_dump: str,
    window_dump: str = "",
    *,
    screen_size: tuple[int, int] | None = None,
) -> bool:
    activity_text = _normalize_dump(activity_dump)
    stack_text = _normalize_dump(stack_dump)
    window_text = _normalize_dump(window_dump)
    combined = "\n".join((activity_text, stack_text, window_text))
    if any(marker in combined for marker in PIP_ACTIVITY_MARKERS + PIP_STACK_MARKERS):
        return True
    if parse_pinned_stacks(stack_text):
        return True
    if any(marker in window_text for marker in PIP_WINDOW_MARKERS):
        return True
    if screen_size is not None and _has_small_floating_window(window_text, screen_size):
        return True
    return False


def _has_small_floating_window(window_dump: str, screen_size: tuple[int, int]) -> bool:
    """Heuristic: visible app window much smaller than the display (typical PiP)."""
    validated = _validate_screen_size(screen_size)
    if validated is None:
        return False
    text = _normalize_dump(window_dump)
    if not text:
        return False
    sw, sh = validated
    screen_area = sw * sh
    for match in _FRAME_RE.finditer(text):
        x1 = _parse_non_negative_int_token(match.group(1), _MAX_COORD_DIGITS)
        y1 = _parse_non_negative_int_token(match.group(2), _MAX_COORD_DIGITS)
        x2 = _parse_non_negative_int_token(match.group(3), _MAX_COORD_DIGITS)
        y2 = _parse_non_negative_int_token(match.group(4), _MAX_COORD_DIGITS)
        if x1 is None or y1 is None or x2 is None or y2 is None:
            continue
        if x2 <= x1 or y2 <= y1:
            continue
        w, h = x2 - x1, y2 - y1
        if w < 80 or h < 80:
            continue
        area = w * h
        if area < screen_area * 0.22 and area > screen_area * 0.01:
            # Ignore nav/status slivers; PiP is usually 5–20% of screen.
            chunk_start = max(0, match.start() - 400)
            chunk = text[chunk_start : match.end() + 200]
            if "isReadyForDisplay()=true" not in chunk and "mViewVisibility=0x0" not in chunk:
                continue
            pkg_match = _WINDOW_PKG_RE.search(chunk)
            if pkg_match and _is_valid_package(pkg_match.group(1)):
                return True
    return False


def _try_ui_close_pip(
    serial: str,
    shell: Callable[..., object],
    *,
    screen_size: tuple[int, int] | None = None,
) -> bool:
    """Tap PiP close controls if visible in the current hierarchy."""
    serial = _validate_serial(serial)
    bounds = _DEFAULT_SCREEN_SIZE if screen_size is None else _validate_screen_size(screen_size)
    if bounds is None:
        return False
    dump_path = f"/sdcard/stayturgid_ui_clearance_{secrets.token_hex(8)}.xml"
    try:
        rc, _ = _safe_shell(shell, serial, "uiautomator", "dump", dump_path)
        if rc != 0:
            return False
        rc, xml = _safe_shell(shell, serial, "cat", dump_path, max_chars=_MAX_DUMP_CHARS + 1)
        if rc != 0 or len(xml) > _MAX_DUMP_CHARS:
            return False
        if not _is_safe_xml(xml):
            return False
        for label in PIP_CLOSE_LABELS:
            point: object = None
            try:
                point = parse_text_center(xml, label)
                if not point:
                    point = parse_content_desc_center(xml, label)
            except (ValueError, TypeError, OverflowError, re.error):
                continue
            valid_point = _is_valid_tap_point(point, bounds)
            if valid_point is not None:
                rc, _ = _safe_shell(shell, serial, "input", "tap", str(valid_point[0]), str(valid_point[1]))
                if rc != 0:
                    return False
                time.sleep(0.5)
                return True
        return False
    finally:
        try:
            _safe_shell(shell, serial, "rm", "-f", dump_path)
        except Exception:
            pass


def clear_ui_obstructions(serial: str, shell: Callable[..., object]) -> list[str]:
    """Dismiss PiP / floating overlays. Returns human-readable actions taken."""
    serial = _validate_serial(serial)
    actions: list[str] = []
    rc, size_out = _safe_shell(shell, serial, "wm", "size")
    screen_size = _parse_screen_size(size_out) if rc == 0 else _DEFAULT_SCREEN_SIZE

    for _attempt in range(3):
        rc_a, activity = _safe_shell(shell, serial, "dumpsys", "activity", "activities")
        rc_s, stack = _safe_shell(shell, serial, "cmd", "activity", "stack", "list")
        rc_w, window = _safe_shell(shell, serial, "dumpsys", "window", "windows")
        if rc_a != 0 and rc_s != 0:
            break
        activity_text = activity if rc_a == 0 else ""
        stack_text = stack if rc_s == 0 else ""
        window_text = window if rc_w == 0 else ""
        if not pip_obstruction_detected(activity_text, stack_text, window_text, screen_size=screen_size):
            break

        for stack_id, label_pkg in _sanitize_stack_targets(pinned_stack_targets(activity_text, stack_text)):
            rc, _ = _safe_shell(shell, serial, "cmd", "activity", "stack", "remove", str(stack_id))
            if rc == 0 and len(actions) < _MAX_ACTIONS:
                actions.append("pinned-stack-remove:%s#%s" % (label_pkg, stack_id))

        _safe_shell(shell, serial, "am", "broadcast", "-a", "android.intent.action.CLOSE_SYSTEM_DIALOGS")
        _safe_shell(shell, serial, "input", "keyevent", "KEYCODE_BACK")
        time.sleep(0.35)
        _safe_shell(shell, serial, "input", "keyevent", "KEYCODE_ESCAPE")
        time.sleep(0.35)

        if _try_ui_close_pip(serial, shell, screen_size=screen_size) and len(actions) < _MAX_ACTIONS:
            actions.append("ui-tap-pip-close")

        time.sleep(0.35)
        rc_a2, activity2 = _safe_shell(shell, serial, "dumpsys", "activity", "activities")
        rc_s2, stack2 = _safe_shell(shell, serial, "cmd", "activity", "stack", "list")
        rc_w2, window2 = _safe_shell(shell, serial, "dumpsys", "window", "windows")
        activity2_text = activity2 if rc_a2 == 0 else ""
        stack2_text = stack2 if rc_s2 == 0 else ""
        window2_text = window2 if rc_w2 == 0 else ""
        still_pip = pip_obstruction_detected(activity2_text, stack2_text, window2_text, screen_size=screen_size)
        if still_pip:
            kill_candidates = sorted(
                p
                for p in _packages_from_pinned_activity_tasks(activity2_text)
                if _is_valid_package(p) and p not in PROTECTED_PACKAGES
            )
            for pkg in kill_candidates[:_MAX_TARGETS_PER_ATTEMPT]:
                rc, _ = _safe_shell(shell, serial, "am", "kill", pkg)
                if rc == 0 and len(actions) < _MAX_ACTIONS:
                    actions.append("am-kill-pip:%s" % pkg)

        time.sleep(0.5)

    return actions
