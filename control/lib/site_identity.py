#!/usr/bin/env python3
"""Typed interface to the stayturgid Ansible site inventory.

Single source of truth for all non-secret, declared site identity.
Replaces ad-hoc parsing of ``devices.conf`` in individual scripts.

Usage::

    from site_identity import load_site_identity

    site = load_site_identity()
    for alias, device in site.devices.items():
        print(alias, device.ansible_host)

The module resolves the active inventory via :mod:`ansible_context`
(explicit ``ANSIBLE_CONFIG``, site overlay, or upstream fallback), calls
``ansible-inventory --list`` to export JSON, validates the schema, and caches
the result to ``~/.config/stayturgid/.identity_cache.json``.  The cache is
keyed by inventory path and invalidated when the inventory is newer than the
cache file.

Uses only the Python standard library plus the sibling ``ansible_context``
module.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping

import ansible_context as ac

# ---------------------------------------------------------------------------
# Security constants & portable open flags
# ---------------------------------------------------------------------------

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_MAX_CACHE_BYTES = 4 * 1024 * 1024
_MAX_INVENTORY_FILE_BYTES = 4 * 1024 * 1024
_MAX_SUBPROCESS_JSON_BYTES = 16 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_SUBPROCESS_TIMEOUT_SECONDS = 30.0
_MAX_READ_CHUNK_BYTES = 65536
_MAX_SANITIZE_INPUT_CHARS = 65536
_TEMP_CREATE_ATTEMPTS = 16

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ALIAS_RE = re.compile(r"\A[a-z][a-z0-9_-]*\Z")
_PHONE_RE = re.compile(r"\A\+[1-9]\d{1,14}\Z")
_HOSTNAME_LABEL_RE = re.compile(r"\A(?!-)[A-Za-z0-9-]{1,63}(?<!-)\Z")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_MACOS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})
_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)((?:\[[0-9A-Fa-f:.%]+\]|[^\s'\"<>\]\)])+)")

_ALLOWED_CACHE_KEYS = frozenset(
    {
        "inventory_path",
        "inventory_paths",
        "telegram_allowed_users",
        "telegram_home_channel",
        "devices",
        "control_node",
    }
)
_REQUIRED_CACHE_KEYS = frozenset(
    {
        "telegram_allowed_users",
        "telegram_home_channel",
        "devices",
        "control_node",
    }
)
_DEVICE_KEYS = frozenset(
    {
        "alias",
        "ansible_host",
        "device_usb_serial",
        "device_lan_ip",
        "device_label",
        "ansible_port",
        "ansible_user",
        "stayturgid_automation_mode",
        "device_phone_number",
    }
)
_CONTROL_NODE_KEYS = frozenset({"ssh_user", "lan_ip", "tailscale_ip"})


# ---------------------------------------------------------------------------
# Safe character, path, and JSON helpers
# ---------------------------------------------------------------------------


def _has_unsafe_chars(value: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in value)


def _strip_unsafe_chars(value: str) -> str:
    out: list[str] = []
    for ch in value:
        if ch in ("\r", "\n", "\t"):
            out.append(" ")
        elif ch != "\x00" and unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES:
            out.append(ch)
    return "".join(out)


def _split_host_port(authority: str) -> tuple[str, int | None] | None:
    if not authority:
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        host = authority[1:end]
        if not _valid_ip(host):
            return None
        remainder = authority[end + 1 :]
        if not remainder:
            return host, None
        if not remainder.startswith(":"):
            return None
        port_str = remainder[1:]
    elif ":" in authority:
        host, _sep, port_str = authority.partition(":")
        if ":" in port_str or not (_valid_ip(host) or _valid_hostname(host)):
            return None
    else:
        if not (_valid_ip(authority) or _valid_hostname(authority)):
            return None
        return authority, None
    if not _ASCII_DIGITS_RE.fullmatch(port_str) or len(port_str) > 5:
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    return host, port


def _looks_like_explicit_host(host: str) -> bool:
    return "." in host or host.lower() == "localhost" or _valid_ip(host)


def _redact_url_match(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    cut = len(rest)
    for sep in ("?", "#"):
        idx = rest.find(sep)
        if idx != -1 and idx < cut:
            cut = idx
    without_qf = rest[:cut]
    slash_idx = without_qf.find("/")
    if slash_idx == -1:
        authority = without_qf
        path = ""
    else:
        authority = without_qf[:slash_idx]
        path = without_qf[slash_idx:]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    elif ":" in authority and "@" in path:
        at_idx = path.rfind("@")
        before_at = path[:at_idx]
        after_at = path[at_idx + 1 :]
        cand_slash = after_at.find("/")
        cand_authority = after_at if cand_slash == -1 else after_at[:cand_slash]
        cand_path = "" if cand_slash == -1 else after_at[cand_slash:]
        cand_parsed = _split_host_port(cand_authority)
        if cand_parsed is not None:
            auth_parsed = _split_host_port(authority)
            cand_host, cand_port = cand_parsed
            if auth_parsed is None or (
                not _looks_like_explicit_host(auth_parsed[0])
                and (before_at != "/" or _looks_like_explicit_host(cand_host) or cand_port is not None)
            ):
                authority = cand_authority
                path = cand_path
    return f"{scheme}{authority}{path}"


def _sanitize_output(value: object, max_len: int = 500) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)
    if len(text) > _MAX_SANITIZE_INPUT_CHARS:
        text = text[:_MAX_SANITIZE_INPUT_CHARS]
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_DCS_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _strip_unsafe_chars(text)
    text = _URL_RE.sub(_redact_url_match, text)
    return text[:max_len]


def _safe_close(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _safe_home() -> Path | None:
    """Return validated absolute HOME path without falling back to pwd."""
    raw = os.environ.get("HOME")
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return None
    if _has_unsafe_chars(raw) or not os.path.isabs(raw):
        return None
    return Path(raw)


def _is_macos_system_root_symlink(part: str, st: os.stat_result, link_target: str) -> bool:
    return (
        sys.platform == "darwin"
        and part in _MACOS_ROOT_SYMLINKS
        and stat.S_ISLNK(st.st_mode)
        and st.st_uid == 0
        and link_target in (f"private/{part}", f"/private/{part}")
    )


def _open_dir_secure(directory: Path, *, create: bool) -> int:
    """Open *directory* anchored by dir_fd, refusing symlinked ancestors.

    On macOS (``darwin``), permits only the root-owned OS symlinks
    ``/var``, ``/tmp``, and ``/etc`` when they point to ``private/<name>``,
    then opens ``private`` and ``<name>`` with ``O_NOFOLLOW``.
    """
    if not directory.is_absolute() or ".." in directory.parts:
        raise OSError(f"Refusing non-canonical directory path: {directory}")
    if _has_unsafe_chars(str(directory)):
        raise OSError(f"Refusing unsafe directory path: {directory}")

    parts = [part for part in directory.parts[1:] if part not in ("", ".")]
    anchor = directory.anchor
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    dir_fd = os.open(anchor, dir_flags)
    current = Path(anchor)
    try:
        for idx, part in enumerate(parts):
            current = current / part
            try:
                st = os.lstat(part, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode=0o700, dir_fd=dir_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            else:
                if stat.S_ISLNK(st.st_mode):
                    if idx == 0 and sys.platform == "darwin" and part in _MACOS_ROOT_SYMLINKS:
                        target = os.readlink(part, dir_fd=dir_fd)
                        if _is_macos_system_root_symlink(part, st, target):
                            priv_fd = os.open("private", dir_flags, dir_fd=dir_fd)
                            try:
                                next_fd = os.open(part, dir_flags, dir_fd=priv_fd)
                            except BaseException:
                                _safe_close(priv_fd)
                                raise
                            _safe_close(priv_fd)
                            old_fd = dir_fd
                            dir_fd = next_fd
                            _safe_close(old_fd)
                            current = Path(anchor) / "private" / part
                            continue
                    raise OSError(f"Refusing symlinked path component: {current}")
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(f"Refusing non-directory path component: {current}")
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
            old_fd = dir_fd
            dir_fd = next_fd
            _safe_close(old_fd)
        return dir_fd
    except BaseException:
        _safe_close(dir_fd)
        raise


def _read_regular_fd(fd: int, max_bytes: int) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError("Refusing non-regular file")
    if st.st_size > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size of {max_bytes} bytes")
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = (max_bytes + 1) - total
        chunk = os.read(fd, min(_MAX_READ_CHUNK_BYTES, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"File exceeds maximum allowed size of {max_bytes} bytes")
    return b"".join(chunks)


def _read_regular_file_from_dir_fd(dir_fd: int, name: str, max_bytes: int) -> bytes:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    if not name or name in (".", "..") or "/" in name or _has_unsafe_chars(name):
        raise OSError(f"Refusing unsafe filename: {name!r}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        return _read_regular_fd(fd, max_bytes)
    finally:
        _safe_close(fd)


def _read_regular_file_bounded(path: Path, max_bytes: int) -> bytes:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    raw_path = str(path)
    if not raw_path or "\x00" in raw_path:
        raise OSError("Refusing unsafe file path")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(raw_path, flags)
    try:
        return _read_regular_fd(fd, max_bytes)
    finally:
        _safe_close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write while writing file")
        written += n


def _write_file_exclusive_dir_fd(dir_fd: int, name: str, data: bytes) -> None:
    if not name or name in (".", "..") or "/" in name or _has_unsafe_chars(name):
        raise OSError(f"Refusing unsafe filename: {name!r}")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
    except BaseException:
        _safe_close(fd)
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    else:
        os.close(fd)


def _create_unique_temp_file(dir_fd: int, prefix: str) -> tuple[int, str]:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
    pid = os.getpid()
    for _ in range(_TEMP_CREATE_ATTEMPTS):
        candidate = f"{prefix}.{pid}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, 0o600, dir_fd=dir_fd)
            return fd, candidate
        except FileExistsError:
            continue
    raise OSError("Could not create unique temporary cache file")


def _check_json_depth(raw: str, max_depth: int = _MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escape = False
    for ch in raw:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced JSON closing delimiter")


def _no_dup_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key rejected: {key!r}")
        result[key] = value
    return result


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"Non-standard JSON constant rejected: {token}")


def _parse_strict_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite JSON number rejected: {token}")
    return value


def _reject_lone_surrogates(value: object) -> None:
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                raise ValueError("Lone surrogate in JSON string rejected")
        elif isinstance(item, dict):
            for key, val in item.items():
                stack.append(key)
                stack.append(val)
        elif isinstance(item, list):
            stack.extend(item)


def _loads_strict_json(raw: str, *, max_bytes: int) -> object:
    """Parse JSON strictly with byte/depth caps and no non-finite/dup/surrogate values."""
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    if not isinstance(raw, str):
        raise ValueError("JSON input must be a string")
    if len(raw) > max_bytes:
        raise ValueError(f"JSON input exceeds maximum allowed size of {max_bytes} bytes")
    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Lone surrogate in JSON input rejected") from exc
    if len(encoded) > max_bytes:
        raise ValueError(f"JSON input exceeds maximum allowed size of {max_bytes} bytes")
    _check_json_depth(raw, _MAX_JSON_DEPTH)
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_no_dup_object_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded recursion limit") from exc
    _reject_lone_surrogates(parsed)
    return parsed


# ---------------------------------------------------------------------------
# Cache location
# ---------------------------------------------------------------------------

_HOME = _safe_home()
_CACHE_DIR: Path | None = (_HOME / ".config" / "stayturgid") if _HOME is not None else None
_CACHE_FILE: Path | None = (_CACHE_DIR / ".identity_cache.json") if _CACHE_DIR is not None else None


# ---------------------------------------------------------------------------
# Public dataclasses (frozen / immutable)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Device:
    """Declared identity for a single fleet device."""

    alias: str
    ansible_host: str
    device_usb_serial: str
    device_lan_ip: str
    device_label: str
    ansible_port: int
    ansible_user: str
    stayturgid_automation_mode: str
    # Appended after existing fields with a default so any positional
    # Device(...) construction elsewhere keeps binding unchanged (#82).
    device_phone_number: str = "-"


@dataclass(frozen=True)
class ControlNode:
    """Mac control-node network identity (from ``stayturgid_mac_peer``)."""

    ssh_user: str
    lan_ip: str
    tailscale_ip: str


@dataclass(frozen=True)
class Site:
    """Complete declared site identity parsed from the Ansible inventory."""

    telegram_allowed_users: tuple[str, ...]
    telegram_home_channel: str
    devices: dict[str, Device]
    control_node: ControlNode

    def device_order(self) -> list[str]:
        """Return device aliases in deterministic inventory order."""
        return sorted(self.devices.keys())


# ---------------------------------------------------------------------------
# Repository-root discovery
# ---------------------------------------------------------------------------


def _find_repo_root() -> Path:
    """Walk up from this file until ``device/termux/`` and ``control/lib/`` exist."""
    p = Path(__file__).resolve().parent
    while p != p.parent:
        if (p / "device" / "termux").is_dir() and (p / "control" / "lib").is_dir():
            return p
        p = p.parent
    raise RuntimeError(f"Could not determine stayturgid repository root (walked up from {__file__})")


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _valid_ip(address: str) -> bool:
    if not isinstance(address, str) or not address or address != address.strip() or _has_unsafe_chars(address):
        return False
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False


def _valid_hostname(name: str) -> bool:
    """Accept DNS labels and MagicDNS names (non-IP ansible_host values)."""
    if not isinstance(name, str) or not name or name != name.strip() or _has_unsafe_chars(name):
        return False
    if len(name) > 255:
        return False
    if name.endswith("."):
        name = name[:-1]
    if not name:
        return False
    return all(_HOSTNAME_LABEL_RE.fullmatch(part) for part in name.split("."))


def _require_safe_str(value: object, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Expected string for '{label}', got {type(value).__name__}")
    if _has_unsafe_chars(value):
        raise ValueError(f"Unsafe control or format characters in '{label}'")
    if not allow_empty and not value.strip():
        raise ValueError(f"Empty value for '{label}'")
    return value


def _validate_port(raw_port: object, host: str, *, strict_int: bool) -> int:
    if isinstance(raw_port, bool):
        raise ValueError(f"Host '{host}' has non-integer 'ansible_port': '{raw_port}'")
    if type(raw_port) is int:
        port = raw_port
    elif not strict_int and isinstance(raw_port, str):
        if _has_unsafe_chars(raw_port):
            raise ValueError(f"Host '{host}' has invalid 'ansible_port': '{raw_port}'")
        stripped = raw_port.strip()
        if not _ASCII_DIGITS_RE.fullmatch(stripped):
            raise ValueError(f"Host '{host}' has non-integer 'ansible_port': '{raw_port}'")
        port = int(stripped)
    else:
        raise ValueError(f"Host '{host}' has non-integer 'ansible_port': '{raw_port}'")
    if not (1 <= port <= 65535):
        raise ValueError(f"Host '{host}' has out-of-range 'ansible_port': '{port}'")
    return port


def _coerce_optional_text(value: object, label: str) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        raise ValueError(f"Expected string or integer for '{label}', got bool")
    if isinstance(value, int):
        return str(value)
    return _require_safe_str(value, label, allow_empty=True)


def _require(host: str, key: str, hostvars: dict) -> object:
    value = hostvars.get(key)
    if not value:
        raise ValueError(f"Host '{host}' missing required variable: '{key}'")
    return value


# ---------------------------------------------------------------------------
# Core validator
# ---------------------------------------------------------------------------


def _parse_inventory(data: dict) -> Site:
    """Parse and validate ``ansible-inventory --list`` JSON into a ``Site``."""
    if not isinstance(data, dict):
        raise ValueError("Inventory payload must be a JSON object")

    stayturgid_group = data.get("stayturgid", {})
    if not isinstance(stayturgid_group, dict):
        raise ValueError("Inventory 'stayturgid' group must be an object")
    host_list = stayturgid_group.get("hosts", [])
    if not isinstance(host_list, list) or not host_list:
        raise ValueError("Inventory is missing a 'stayturgid' group or it has no hosts")

    meta = data.get("_meta", {})
    if not isinstance(meta, dict):
        raise ValueError("Inventory '_meta' section must be an object")
    hostvars = meta.get("hostvars", {})
    if not isinstance(hostvars, dict):
        raise ValueError("Inventory '_meta.hostvars' section must be an object")

    devices: dict[str, Device] = {}
    serials_seen: set[str] = set()
    mgmt_ips_seen: set[str] = set()
    lan_ips_seen: set[str] = set()

    for host in host_list:
        if not isinstance(host, str) or _has_unsafe_chars(host):
            raise ValueError(f"Invalid host alias entry in 'stayturgid' group: {host!r}")
        if host not in hostvars:
            raise ValueError(f"Host '{host}' is in 'stayturgid' group but missing from _meta.hostvars")
        hvars = hostvars[host]
        if not isinstance(hvars, dict):
            raise ValueError(f"Host '{host}' hostvars entry must be an object")

        # Alias format
        if not _ALIAS_RE.fullmatch(host):
            raise ValueError(
                f"Host alias '{host}' must start with a lowercase letter and contain "
                "only lowercase letters, digits, hyphens, or underscores"
            )

        # ansible_host — IP or DNS name
        ansible_host = _require_safe_str(_require(host, "ansible_host", hvars), f"{host}.ansible_host")
        if not (_valid_ip(ansible_host) or _valid_hostname(ansible_host)):
            raise ValueError(f"Host '{host}' has invalid 'ansible_host' value: '{ansible_host}'")
        if _valid_ip(ansible_host):
            if ansible_host in mgmt_ips_seen:
                raise ValueError(f"Duplicate ansible_host '{ansible_host}' on host '{host}'")
            mgmt_ips_seen.add(ansible_host)

        # device_usb_serial (optional — '-' means no USB route)
        raw_serial = hvars.get("device_usb_serial", "-")
        if raw_serial is None or raw_serial == "":
            usb_serial = "-"
        else:
            usb_serial = _require_safe_str(raw_serial, f"{host}.device_usb_serial")
        if usb_serial != "-":
            if usb_serial in serials_seen:
                raise ValueError(f"Duplicate device_usb_serial '{usb_serial}' on host '{host}'")
            serials_seen.add(usb_serial)

        # device_lan_ip (optional — '-' means unknown)
        raw_lan = hvars.get("device_lan_ip", "-")
        if raw_lan is None or raw_lan == "":
            lan_ip = "-"
        else:
            lan_ip = _require_safe_str(raw_lan, f"{host}.device_lan_ip")
        if lan_ip != "-":
            if not _valid_ip(lan_ip):
                raise ValueError(f"Host '{host}' has invalid 'device_lan_ip' value: '{lan_ip}'")
            if lan_ip in lan_ips_seen:
                raise ValueError(f"Duplicate device_lan_ip '{lan_ip}' on host '{host}'")
            lan_ips_seen.add(lan_ip)

        # device_phone_number (optional — '-' means none)
        raw_phone = hvars.get("device_phone_number", "-")
        if not isinstance(raw_phone, str):
            raise ValueError(f"Host '{host}' has non-string 'device_phone_number' value: '{raw_phone}'")
        if _has_unsafe_chars(raw_phone):
            raise ValueError(f"Host '{host}' has unsafe characters in 'device_phone_number'")
        phone_number: str = raw_phone or "-"
        if phone_number != "-" and not _PHONE_RE.fullmatch(phone_number):
            raise ValueError(
                f"Host '{host}' has invalid 'device_phone_number' value: '{phone_number}' (must be E.164 format)"
            )

        device_label = _require_safe_str(_require(host, "device_label", hvars), f"{host}.device_label")
        port = _validate_port(hvars.get("ansible_port", 8022), host, strict_int=False)
        ansible_user = _require_safe_str(_require(host, "ansible_user", hvars), f"{host}.ansible_user")

        raw_auto = hvars.get("stayturgid_automation_mode", "none")
        if raw_auto is None or raw_auto == "":
            auto_mode = "none"
        else:
            auto_mode = _require_safe_str(raw_auto, f"{host}.stayturgid_automation_mode")

        devices[host] = Device(
            alias=host,
            ansible_host=ansible_host,
            device_usb_serial=usb_serial,
            device_lan_ip=lan_ip,
            device_phone_number=phone_number,
            device_label=device_label,
            ansible_port=port,
            ansible_user=ansible_user,
            stayturgid_automation_mode=auto_mode,
        )

    # Control node — derived from first host's stayturgid_mac_peer / stayturgid_control_*
    first_hvars = hostvars[host_list[0]]
    raw_mac_peer = first_hvars.get("stayturgid_mac_peer")
    if raw_mac_peer is None:
        mac_peer: dict = {}
    elif isinstance(raw_mac_peer, dict):
        mac_peer = raw_mac_peer
    else:
        raise ValueError("Control node 'stayturgid_mac_peer' must be an object")

    raw_ssh_user = first_hvars.get("stayturgid_control_ssh_user") or mac_peer.get("user", "")
    raw_lan_ctrl = mac_peer.get("lan", "")
    raw_ts_ctrl = mac_peer.get("tailscale", "")

    # Resolve Jinja2 template references at runtime (ansible-inventory expands them)
    for key, value in [
        ("ssh_user", raw_ssh_user),
        ("lan_ip", raw_lan_ctrl),
        ("tailscale_ip", raw_ts_ctrl),
    ]:
        if not value:
            raise ValueError(
                f"Control node missing required identity variable: '{key}'. "
                "Check 'stayturgid_mac_peer' in group_vars/stayturgid.yml."
            )

    ssh_user = _require_safe_str(raw_ssh_user, "control_node.ssh_user")
    lan_ip_ctrl = _require_safe_str(raw_lan_ctrl, "control_node.lan_ip")
    if not (_valid_ip(lan_ip_ctrl) or _valid_hostname(lan_ip_ctrl)):
        raise ValueError(f"Control node has invalid 'lan_ip' value: '{lan_ip_ctrl}'")
    tailscale_ip_ctrl = _require_safe_str(raw_ts_ctrl, "control_node.tailscale_ip")
    if not (_valid_ip(tailscale_ip_ctrl) or _valid_hostname(tailscale_ip_ctrl)):
        raise ValueError(f"Control node has invalid 'tailscale_ip' value: '{tailscale_ip_ctrl}'")

    control_node = ControlNode(
        ssh_user=ssh_user,
        lan_ip=lan_ip_ctrl,
        tailscale_ip=tailscale_ip_ctrl,
    )

    # Site-level variables (telegram, etc.)
    first_vars = hostvars[host_list[0]]
    raw_users = _coerce_optional_text(
        first_vars.get("stayturgid_hermes_telegram_allowed_users", ""),
        "stayturgid_hermes_telegram_allowed_users",
    )
    allowed_users = tuple(u.strip() for u in raw_users.split(",") if u.strip())
    home_channel = _coerce_optional_text(
        first_vars.get("stayturgid_hermes_telegram_home_channel", ""),
        "stayturgid_hermes_telegram_home_channel",
    )

    return Site(
        telegram_allowed_users=allowed_users,
        telegram_home_channel=home_channel,
        devices=devices,
        control_node=control_node,
    )


def _validate_cached_site(payload: object, expected_inventories: tuple[Path, ...]) -> Site | None:
    if not isinstance(payload, dict):
        return None
    keys = set(payload.keys())
    if not _REQUIRED_CACHE_KEYS.issubset(keys) or not keys.issubset(_ALLOWED_CACHE_KEYS):
        return None

    expected = [str(p.resolve()) for p in expected_inventories]
    if not expected:
        return None

    if "inventory_paths" in payload and payload["inventory_paths"] is not None:
        cached_paths = payload["inventory_paths"]
        if not isinstance(cached_paths, list) or not cached_paths:
            return None
        normalized_cached: list[str] = []
        for item in cached_paths:
            if not isinstance(item, str) or not item or _has_unsafe_chars(item):
                return None
            normalized_cached.append(str(Path(item).resolve()))
        if normalized_cached != expected:
            return None
        if "inventory_path" in payload and payload["inventory_path"] is not None:
            cached_path = payload["inventory_path"]
            if (
                not isinstance(cached_path, str)
                or not cached_path
                or _has_unsafe_chars(cached_path)
                or str(Path(cached_path).resolve()) != expected[-1]
            ):
                return None
    else:
        cached_path = payload.get("inventory_path")
        if (
            not isinstance(cached_path, str)
            or not cached_path
            or _has_unsafe_chars(cached_path)
            or len(expected) != 1
            or str(Path(cached_path).resolve()) != expected[0]
        ):
            return None

    raw_users = payload["telegram_allowed_users"]
    if not isinstance(raw_users, list):
        return None
    allowed_users = tuple(_require_safe_str(u, "telegram_allowed_users[]") for u in raw_users)
    home_channel = _require_safe_str(payload["telegram_home_channel"], "telegram_home_channel", allow_empty=True)

    raw_devices = payload["devices"]
    if not isinstance(raw_devices, dict) or not raw_devices:
        return None

    devices: dict[str, Device] = {}
    serials_seen: set[str] = set()
    mgmt_ips_seen: set[str] = set()
    lan_ips_seen: set[str] = set()

    for alias_key, raw_dev in raw_devices.items():
        if not isinstance(alias_key, str) or _has_unsafe_chars(alias_key) or not _ALIAS_RE.fullmatch(alias_key):
            return None
        if not isinstance(raw_dev, dict) or set(raw_dev.keys()) != _DEVICE_KEYS:
            return None

        alias = _require_safe_str(raw_dev["alias"], f"{alias_key}.alias")
        if alias != alias_key:
            return None

        ansible_host = _require_safe_str(raw_dev["ansible_host"], f"{alias_key}.ansible_host")
        if not (_valid_ip(ansible_host) or _valid_hostname(ansible_host)):
            return None
        if _valid_ip(ansible_host):
            if ansible_host in mgmt_ips_seen:
                return None
            mgmt_ips_seen.add(ansible_host)

        usb_serial = _require_safe_str(raw_dev["device_usb_serial"], f"{alias_key}.device_usb_serial")
        if usb_serial != "-":
            if usb_serial in serials_seen:
                return None
            serials_seen.add(usb_serial)

        lan_ip = _require_safe_str(raw_dev["device_lan_ip"], f"{alias_key}.device_lan_ip")
        if lan_ip != "-":
            if not _valid_ip(lan_ip) or lan_ip in lan_ips_seen:
                return None
            lan_ips_seen.add(lan_ip)

        phone_number = _require_safe_str(raw_dev["device_phone_number"], f"{alias_key}.device_phone_number")
        if phone_number != "-" and not _PHONE_RE.fullmatch(phone_number):
            return None

        device_label = _require_safe_str(raw_dev["device_label"], f"{alias_key}.device_label")
        port = _validate_port(raw_dev["ansible_port"], alias_key, strict_int=True)
        ansible_user = _require_safe_str(raw_dev["ansible_user"], f"{alias_key}.ansible_user")
        auto_mode = _require_safe_str(
            raw_dev["stayturgid_automation_mode"],
            f"{alias_key}.stayturgid_automation_mode",
        )

        devices[alias_key] = Device(
            alias=alias,
            ansible_host=ansible_host,
            device_usb_serial=usb_serial,
            device_lan_ip=lan_ip,
            device_phone_number=phone_number,
            device_label=device_label,
            ansible_port=port,
            ansible_user=ansible_user,
            stayturgid_automation_mode=auto_mode,
        )

    raw_cn = payload["control_node"]
    if not isinstance(raw_cn, dict) or set(raw_cn.keys()) != _CONTROL_NODE_KEYS:
        return None
    ssh_user = _require_safe_str(raw_cn["ssh_user"], "control_node.ssh_user")
    lan_ip_ctrl = _require_safe_str(raw_cn["lan_ip"], "control_node.lan_ip")
    tailscale_ip_ctrl = _require_safe_str(raw_cn["tailscale_ip"], "control_node.tailscale_ip")
    if not (_valid_ip(lan_ip_ctrl) or _valid_hostname(lan_ip_ctrl)):
        return None
    if not (_valid_ip(tailscale_ip_ctrl) or _valid_hostname(tailscale_ip_ctrl)):
        return None

    return Site(
        telegram_allowed_users=allowed_users,
        telegram_home_channel=home_channel,
        devices=devices,
        control_node=ControlNode(
            ssh_user=ssh_user,
            lan_ip=lan_ip_ctrl,
            tailscale_ip=tailscale_ip_ctrl,
        ),
    )


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------


def _write_cache(site: Site, inventory_paths: tuple[Path, ...]) -> None:
    cache_dir = _CACHE_DIR
    cache_file = _CACHE_FILE
    if cache_dir is None or cache_file is None:
        return
    if cache_file.parent != cache_dir or cache_file.name in ("", ".", ".."):
        return
    if _has_unsafe_chars(str(cache_dir)) or _has_unsafe_chars(str(cache_file)):
        return

    dir_fd: int | None = None
    fd: int | None = None
    tmp_name: str | None = None
    replaced = False
    try:
        resolved = [str(p.resolve()) for p in inventory_paths]
        if not resolved or any(_has_unsafe_chars(r) for r in resolved):
            return
        payload = {
            "inventory_path": resolved[-1],
            "inventory_paths": resolved,
            "telegram_allowed_users": list(site.telegram_allowed_users),
            "telegram_home_channel": site.telegram_home_channel,
            "devices": {alias: asdict(dev) for alias, dev in site.devices.items()},
            "control_node": asdict(site.control_node),
        }
        encoded = json.dumps(payload, indent=2, allow_nan=False).encode("utf-8")
        if len(encoded) > _MAX_CACHE_BYTES:
            return

        dir_fd = _open_dir_secure(cache_dir, create=True)
        fd, tmp_name = _create_unique_temp_file(dir_fd, f".{cache_file.name}")
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, encoded)
            os.fsync(fd)
            close_fd = fd
            fd = None
            os.close(close_fd)
            os.replace(tmp_name, cache_file.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
            os.fsync(dir_fd)
        except BaseException:
            if fd is not None:
                _safe_close(fd)
                fd = None
            if tmp_name is not None and not replaced:
                try:
                    os.unlink(tmp_name, dir_fd=dir_fd)
                except OSError:
                    pass
            raise
    except Exception:
        # Cache write failures must never abort the caller.
        pass
    finally:
        _safe_close(dir_fd)


def _read_cache(expected_inventories: tuple[Path, ...]) -> Site | None:
    cache_file = _CACHE_FILE
    if cache_file is None or cache_file.name in ("", ".", ".."):
        return None
    if _has_unsafe_chars(str(cache_file)):
        return None

    dir_fd: int | None = None
    try:
        dir_fd = _open_dir_secure(cache_file.parent, create=False)
        raw_bytes = _read_regular_file_from_dir_fd(dir_fd, cache_file.name, _MAX_CACHE_BYTES)
        raw_text = raw_bytes.decode("utf-8")
        payload = _loads_strict_json(raw_text, max_bytes=_MAX_CACHE_BYTES)
        return _validate_cached_site(payload, expected_inventories)
    except Exception:
        return None
    finally:
        _safe_close(dir_fd)


def _newest_mtime(paths: tuple[Path, ...]) -> float:
    newest = 0.0

    def _on_walk_error(exc: OSError) -> None:
        raise exc

    for path in paths:
        st = os.lstat(path)
        newest = max(newest, st.st_mtime)
        if stat.S_ISDIR(st.st_mode):
            for dirpath, dirnames, filenames in os.walk(path, followlinks=False, onerror=_on_walk_error):
                for name in dirnames:
                    child_st = os.lstat(os.path.join(dirpath, name))
                    newest = max(newest, child_st.st_mtime)
                for name in filenames:
                    child_st = os.lstat(os.path.join(dirpath, name))
                    newest = max(newest, child_st.st_mtime)
    return newest


def _cache_fresh(inventory_paths: Path | tuple[Path, ...]) -> bool:
    """Return True if the cache is newer than every inventory source file/dir."""
    cache_file = _CACHE_FILE
    if cache_file is None:
        return False
    try:
        cache_st = os.lstat(cache_file)
    except OSError:
        return False
    if not stat.S_ISREG(cache_st.st_mode):
        return False
    paths = (inventory_paths,) if isinstance(inventory_paths, Path) else inventory_paths
    try:
        return cache_st.st_mtime > _newest_mtime(paths)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Inventory resolution
# ---------------------------------------------------------------------------


def resolve_inventory_paths(
    repo_root: Path | None = None,
    environ: Mapping[str, str] | None = None,
    inventory_path: Path | None = None,
) -> tuple[Path, ...]:
    """Return all inventory paths (files or directories) used for identity loading."""
    if inventory_path is not None:
        return (inventory_path,)

    env = os.environ if environ is None else environ
    explicit_config = env.get("ANSIBLE_CONFIG", "").strip()
    explicit_tendcf = "TENDCF_SITE" in env or "TENDCF_OPS_ROOT" in env
    explicit_selector = bool(explicit_config) or explicit_tendcf

    root = repo_root if repo_root is not None else _find_repo_root()
    try:
        context = ac.resolve_ansible_context(root, environ)
        existing = tuple(p for p in context.inventory_paths if p.exists())
        if existing and context.inventory.exists():
            return existing
        if explicit_selector:
            raise ac.AnsibleConfigError(
                f"{context.source} {context.config} selects a missing inventory: {context.inventory}"
            )
    except ac.AnsibleConfigError:
        if explicit_selector:
            raise

    example = root / "ansible" / "inventory" / "hosts.yml.example"
    if example.is_file():
        return (example,)
    raise FileNotFoundError(
        "No inventory available: set ANSIBLE_CONFIG or STAYTURGID_SITE_DIR, "
        "configure OPS_ROOT/.mysite, or ensure ansible/inventory/hosts.yml.example exists"
    )


def resolve_inventory_path(
    repo_root: Path | None = None,
    environ: Mapping[str, str] | None = None,
    inventory_path: Path | None = None,
) -> Path:
    """Return the primary (last-precedence) inventory path used for identity loading."""
    return resolve_inventory_paths(
        repo_root=repo_root,
        environ=environ,
        inventory_path=inventory_path,
    )[-1]


def _open_or_create_subdir_secure(parent_fd: int, rel_parts: tuple[str, ...]) -> int:
    cur_fd = os.dup(parent_fd)
    try:
        for part in rel_parts:
            if part in ("", ".", "..") or "/" in part or _has_unsafe_chars(part):
                raise OSError(f"Refusing unsafe path segment in group_vars: {part!r}")
            try:
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, mode=0o700, dir_fd=cur_fd)
                next_fd = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=cur_fd)
            old_fd = cur_fd
            cur_fd = next_fd
            _safe_close(old_fd)
        return cur_fd
    except BaseException:
        _safe_close(cur_fd)
        raise


def _copy_group_vars_secure(src_gv: Path, target_dir: Path, target_dir_fd: int) -> None:
    try:
        gv_st = os.lstat(src_gv)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(gv_st.st_mode):
        return

    try:
        dest_gv_st = os.lstat("group_vars", dir_fd=target_dir_fd)
    except FileNotFoundError:
        dest_gv_st = None
    if dest_gv_st is not None:
        if not stat.S_ISDIR(dest_gv_st.st_mode):
            raise OSError(f"Refusing non-directory destination group_vars in {target_dir}")
        shutil.rmtree(target_dir / "group_vars")

    os.mkdir("group_vars", mode=0o700, dir_fd=target_dir_fd)
    dest_gv_fd = os.open("group_vars", os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=target_dir_fd)
    try:
        for dirpath, dirnames, filenames in os.walk(src_gv, followlinks=False):
            rel = Path(dirpath).relative_to(src_gv)
            rel_parts = rel.parts if rel != Path(".") else ()
            if any(part in ("", ".", "..") for part in rel_parts):
                continue

            safe_dirs: list[str] = []
            for dname in dirnames:
                sub_src = Path(dirpath) / dname
                try:
                    d_st = os.lstat(sub_src)
                except OSError:
                    continue
                if stat.S_ISDIR(d_st.st_mode):
                    safe_dirs.append(dname)
            dirnames[:] = safe_dirs

            dest_sub_fd = _open_or_create_subdir_secure(dest_gv_fd, rel_parts)
            try:
                for fname in filenames:
                    file_src = Path(dirpath) / fname
                    try:
                        f_st = os.lstat(file_src)
                    except OSError:
                        continue
                    if not stat.S_ISREG(f_st.st_mode):
                        continue
                    try:
                        data = _read_regular_file_bounded(file_src, _MAX_INVENTORY_FILE_BYTES)
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            continue
                        raise
                    _write_file_exclusive_dir_fd(dest_sub_fd, fname, data)
            finally:
                _safe_close(dest_sub_fd)
    finally:
        _safe_close(dest_gv_fd)


def _materialize_ansible_listable_path(inventory_path: Path, tmp_dir: Path | None = None) -> tuple[Path, Path | None]:
    """Return ``(listable_path, created_tmp_dir)`` for ``ansible-inventory``."""
    if inventory_path.suffix in {".yml", ".yaml"} and inventory_path.name != "hosts.yml.example":
        return inventory_path, None
    if inventory_path.name.endswith(".yml.example") or inventory_path.suffix == ".example":
        raw_bytes = _read_regular_file_bounded(inventory_path, _MAX_INVENTORY_FILE_BYTES)
        raw_bytes.decode("utf-8")

        created_dir: Path | None = None
        if tmp_dir is not None:
            target_dir = tmp_dir
            target_dir_fd = _open_dir_secure(target_dir, create=True)
        else:
            raw_created_dir = Path(tempfile.mkdtemp(prefix="stayturgid-inv-"))
            created_dir = raw_created_dir
            try:
                target_dir = raw_created_dir.resolve(strict=True)
                created_dir = target_dir
                target_dir_fd = _open_dir_secure(target_dir, create=False)
            except BaseException:
                shutil.rmtree(created_dir, ignore_errors=True)
                raise

        try:
            _write_file_exclusive_dir_fd(target_dir_fd, "hosts.yml", raw_bytes)
            # Copy sibling group_vars when present so ansible-inventory expands them.
            _copy_group_vars_secure(inventory_path.parent / "group_vars", target_dir, target_dir_fd)
            return target_dir / "hosts.yml", created_dir
        except BaseException:
            if created_dir is not None:
                shutil.rmtree(created_dir, ignore_errors=True)
            raise
        finally:
            _safe_close(target_dir_fd)
    return inventory_path, None


def _ansible_listable_path(inventory_path: Path, tmp_dir: Path | None = None) -> Path:
    """Return a path ansible-inventory will accept as YAML inventory.

    Ansible's yaml inventory plugin declines non-``.yml``/``.yaml`` suffixes, so
    ``hosts.yml.example`` must be materialised to a ``.yml`` path first.
    """
    listable, _created = _materialize_ansible_listable_path(inventory_path, tmp_dir=tmp_dir)
    return listable


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def load_site_identity(
    force_refresh: bool = False,
    inventory_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    repo_root: Path | None = None,
) -> Site:
    """Return the current site identity from the Ansible inventory.

    Args:
        force_refresh: Skip the cache and re-run ``ansible-inventory``.
        inventory_path: Override the resolved inventory path (for testing).
        environ: Optional environment mapping for Ansible context resolution.
        repo_root: Optional repository root (defaults to discovery from this file).

    Returns:
        A validated, immutable :class:`Site` dataclass.

    Raises:
        FileNotFoundError: If no inventory file can be resolved.
        RuntimeError: If ``ansible-inventory`` fails or returns invalid JSON.
        ValueError: If the inventory fails schema validation.
    """
    root = repo_root if repo_root is not None else _find_repo_root()
    inventory_paths = resolve_inventory_paths(
        repo_root=root,
        environ=environ,
        inventory_path=inventory_path,
    )

    for p in inventory_paths:
        if "\x00" in str(p):
            raise RuntimeError("Invalid NUL byte in ansible-inventory invocation")
        if not p.exists():
            raise FileNotFoundError(f"Authoritative inventory not found at: {p}")

    # Serve from cache when fresh for this inventory stack
    if not force_refresh and _cache_fresh(inventory_paths):
        cached = _read_cache(inventory_paths)
        if cached is not None:
            return cached

    created_dirs: list[Path] = []
    try:
        listables_list: list[Path] = []
        for p in inventory_paths:
            listable, created = _materialize_ansible_listable_path(p)
            if created is not None:
                created_dirs.append(created)
            listables_list.append(listable)
        listables = tuple(listables_list)
        inv_args = [arg for p in listables for arg in ("-i", str(p))]
        work_dir = listables[-1] if listables[-1].is_dir() else listables[-1].parent
        cmd = ["ansible-inventory", *inv_args, "--list"]
        work_dir_str = str(work_dir)
        if any("\x00" in arg for arg in cmd) or "\x00" in work_dir_str:
            raise RuntimeError("Invalid NUL byte in ansible-inventory invocation")

        # Export inventory to JSON via ansible-inventory
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                timeout=_SUBPROCESS_TIMEOUT_SECONDS,
                check=False,
                cwd=work_dir_str,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"ansible-inventory timed out after {_SUBPROCESS_TIMEOUT_SECONDS}s\n"
                f"stdout: {_sanitize_output(exc.stdout)}\n"
                f"stderr: {_sanitize_output(exc.stderr)}"
            ) from exc
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"ansible-inventory failed to execute: {_sanitize_output(exc)}") from exc

        if type(result.returncode) is not int or result.returncode != 0:
            raise RuntimeError(
                f"ansible-inventory failed:\n"
                f"stdout: {_sanitize_output(result.stdout)}\n"
                f"stderr: {_sanitize_output(result.stderr)}"
            )

        if not isinstance(result.stdout, str):
            raise RuntimeError("ansible-inventory returned non-text stdout")

        try:
            inventory_data = _loads_strict_json(result.stdout, max_bytes=_MAX_SUBPROCESS_JSON_BYTES)
        except (json.JSONDecodeError, ValueError) as exc:
            raise RuntimeError(
                f"Could not parse ansible-inventory JSON output: {_sanitize_output(exc)}\n"
                f"Raw output: {_sanitize_output(result.stdout[:4096], max_len=500)}"
            ) from exc

        if not isinstance(inventory_data, dict):
            raise RuntimeError("Could not parse ansible-inventory JSON output: top-level value must be an object")

        site = _parse_inventory(inventory_data)
        _write_cache(site, inventory_paths)
        return site
    finally:
        for created in created_dirs:
            shutil.rmtree(created, ignore_errors=True)
