"""Pure helpers for reading/parsing enabled_accessibility_services.

Detection-only — no automatic writes, no merge-repair, no backup/restore.
Accessibility is a user-managed setting; all mechanisms detect and notify.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

if TYPE_CHECKING:
    from .diag_redact import REDACTED as REDACTED
    from .diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
else:
    try:
        from .diag_redact import REDACTED as REDACTED
        from .diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
    except ImportError:
        from diag_redact import REDACTED as REDACTED
        from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

logger = logging.getLogger(__name__)

MAX_VALUE_LENGTH = 32768
MAX_SERVICES = 256
MAX_SERVICE_LENGTH = 512
MAX_PACKAGE_LENGTH = 255
MAX_CLASS_LENGTH = 255
MAX_ALIAS_LENGTH = 128
MAX_PROFILES_BYTES = 262144

try:
    _LIB = Path(__file__).resolve().parent
except OSError:
    _LIB = Path(__file__).parent

_REPO_PROFILES = _LIB / "a11y_profiles.json"


def _resolve_on_device_profiles() -> Path | None:
    try:
        return Path.home() / ".stayturgid" / "a11y_profiles.json"
    except (RuntimeError, KeyError, OSError):
        return None


def _select_profiles_path(on_device: Path | None, repo: Path) -> Path:
    if on_device is not None:
        try:
            if on_device.is_file():
                return on_device
        except OSError:
            pass
    return repo


_ON_DEVICE_PROFILES: Path | None = _resolve_on_device_profiles()
PROFILES_PATH: Path = _select_profiles_path(_ON_DEVICE_PROFILES, _REPO_PROFILES)

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$", re.ASCII)
_CLASS_RE = re.compile(r"^\.?[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$", re.ASCII)
_UNSAFE_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e"
    r"\u2060-\u206f\ud800-\udfff\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]"
)


def _has_unsafe_chars(text: str) -> bool:
    if _UNSAFE_CHAR_RE.search(text):
        return True
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            return True
    return False


def _is_valid_service(svc: str) -> bool:
    if not svc or len(svc) > MAX_SERVICE_LENGTH or _has_unsafe_chars(svc):
        return False
    pkg, sep, cls = svc.partition("/")
    if not sep or "/" in cls:
        return False
    if len(pkg) > MAX_PACKAGE_LENGTH or len(cls) > MAX_CLASS_LENGTH:
        return False
    return bool(_PACKAGE_RE.match(pkg) and _CLASS_RE.match(cls))


def sanitize_diagnostic(value: object, max_length: int | None = None) -> str:
    """Redact credentials/secrets and strip ANSI, control, BiDi, and surrogate chars."""
    return _shared_sanitize_diagnostic(value, max_len=max_length, single_line=False)


def normalize_value(raw: str | None) -> str:
    if not isinstance(raw, str) or len(raw) > MAX_VALUE_LENGTH:
        return ""
    text = raw.strip()
    if text in ("", "null", "None"):
        return ""
    if _has_unsafe_chars(text):
        return ""
    return text


def parse_services(raw: str | None) -> list[str]:
    text = normalize_value(raw)
    if not text:
        return []
    parts = text.split(":", MAX_SERVICES)
    if len(parts) > MAX_SERVICES:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for part in parts:
        svc = part.strip()
        if not svc or svc in seen or svc in ("null", "None"):
            continue
        if not _is_valid_service(svc):
            continue
        seen.add(svc)
        out.append(svc)
    return out


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Disallowed JSON constant: {token}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def _empty_profiles() -> dict[str, Any]:
    return {"devices": {}}


def load_profiles() -> dict[str, Any]:
    path: object = PROFILES_PATH
    if isinstance(path, (bytes, bytearray)) or not isinstance(path, (str, os.PathLike)):
        return _empty_profiles()

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return _empty_profiles()
    except OSError as exc:
        logger.warning("Cannot open a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()

    fh = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            logger.warning("Refusing non-regular a11y profiles file: %s", sanitize_diagnostic(path))
            return _empty_profiles()
        if st.st_size > MAX_PROFILES_BYTES:
            logger.warning("Refusing oversized a11y profiles file: %s", sanitize_diagnostic(path))
            return _empty_profiles()
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        logger.warning("Cannot inspect a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()
    finally:
        if fh is None:
            os.close(fd)

    try:
        with fh:
            raw_bytes = fh.read(MAX_PROFILES_BYTES + 1)
    except OSError as exc:
        logger.warning("Cannot read a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()

    if len(raw_bytes) > MAX_PROFILES_BYTES or b"\x00" in raw_bytes:
        logger.warning("Invalid a11y profiles size or NUL byte: %s", sanitize_diagnostic(path))
        return _empty_profiles()

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        logger.warning("Invalid UTF-8 in a11y profiles: %s", sanitize_diagnostic(path))
        return _empty_profiles()

    try:
        data = json.loads(text, parse_constant=_reject_json_constant, object_pairs_hook=_no_duplicate_keys)
    except (json.JSONDecodeError, ValueError, RecursionError, TypeError) as exc:
        logger.warning("Invalid JSON in a11y profiles %s: %s", sanitize_diagnostic(path), sanitize_diagnostic(exc))
        return _empty_profiles()

    if not isinstance(data, dict):
        return _empty_profiles()
    devices = data.get("devices")
    if not isinstance(devices, dict):
        return _empty_profiles()
    return data


def profile_services(alias: str) -> list[str]:
    if not isinstance(alias, str) or not alias or len(alias) > MAX_ALIAS_LENGTH:
        return []
    if alias != alias.strip() or _has_unsafe_chars(alias):
        return []
    data: object = load_profiles()
    if not isinstance(data, dict):
        return []
    devices = data.get("devices")
    if not isinstance(devices, dict):
        return []
    entry = devices.get(alias)
    if not isinstance(entry, dict):
        return []
    raw_services = entry.get("services")
    if not isinstance(raw_services, list) or len(raw_services) > MAX_SERVICES:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw_services:
        if not isinstance(item, str) or item in seen:
            continue
        if not _is_valid_service(item):
            continue
        seen.add(item)
        out.append(item)
    return out
