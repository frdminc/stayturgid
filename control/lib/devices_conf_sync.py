"""Keep the rendered devices.conf complete for the hosts a deploy is about to touch.

devices.conf is rendered from the inventory by the control-node pass (roles/control_node,
templates/devices.conf.j2). A host added to the inventory is therefore missing from it until
that pass has run, and the alias lookups and the USB/LAN heal tools all read this file. The
deploy appends the row the template would render for each missing host, using the same
columns, so onboarding a device needs no hand-edited file. The next control-node pass
re-renders the whole file.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path("~/.config/stayturgid/devices.conf")
_MAX_CONF_BYTES = 1 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_FLAG_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]*=[^ ]+$")
_NON_SCALAR_TYPES = (bool, Mapping, list, tuple, set, frozenset, bytes, bytearray, memoryview)


def conf_path() -> Path:
    raw = os.environ.get("STAYTURGID_DEVICES_CONF")
    if raw is None or not raw.strip():
        candidate = DEFAULT_PATH
    elif "\x00" in raw:
        raise ValueError("STAYTURGID_DEVICES_CONF contains a NUL byte")
    else:
        candidate = Path(raw)
    try:
        return candidate.expanduser()
    except RuntimeError as exc:
        raise ValueError(f"cannot expand devices.conf path: {exc}") from exc


def known_aliases(text: str) -> set[str]:
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    aliases: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            aliases.add(stripped.split()[0])
    return aliases


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    low = str(value).strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return default


def _clean_field(
    value: object,
    field: str,
    host: str,
    *,
    default: str | None = None,
    allow_spaces: bool = False,
    forbid_flag_tokens: bool = False,
) -> str:
    if value is None:
        if default is not None:
            return default
        raise ValueError(f"{host} has missing {field}")
    if isinstance(value, _NON_SCALAR_TYPES):
        raise ValueError(f"{host} has invalid {field} value of type {type(value).__name__}")
    raw_s = str(value)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_s):
        raise ValueError(f"{host} has control character in {field}")
    if any(ch.isspace() and ch != " " for ch in raw_s):
        raise ValueError(f"{host} has invalid whitespace in {field}")
    s = raw_s.strip()
    if not s:
        if default is not None:
            return default
        raise ValueError(f"{host} has empty {field}")
    if not allow_spaces and any(ch.isspace() for ch in s):
        raise ValueError(f"{host} has whitespace in {field}")
    if forbid_flag_tokens:
        tokens = s.split(" ") if allow_spaces else (s,)
        if any(_FLAG_TOKEN_RE.match(tok) for tok in tokens):
            raise ValueError(f"{host} has flag-like token in {field}")
    return s


def render_row(host: str, hostvars: Mapping[str, Any]) -> str:
    """The same columns as devices.conf.j2: alias usb_serial tailscale_ip lan_ip label phone [flags]."""
    if not isinstance(host, str):
        raise ValueError(f"host must be a str, got {type(host).__name__}")
    if not host or host != host.strip():
        raise ValueError(f"invalid host alias {host!r}: must be non-empty without surrounding whitespace")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise ValueError(f"invalid host alias {host!r}: contains whitespace or control characters")
    if host.startswith("#"):
        raise ValueError(f"invalid host alias {host!r}: cannot start with '#'")
    if not isinstance(hostvars, Mapping):
        raise ValueError(f"hostvars for {host!r} must be a mapping")
    serial = _clean_field(hostvars.get("device_usb_serial"), "device_usb_serial", host, default="-")
    if serial == "-":
        # No serial, no identity check on its wireless endpoints: refuse the row.
        raise ValueError("%s has no device_usb_serial in the inventory; refusing a devices.conf row for it" % host)
    ip = _clean_field(hostvars.get("ansible_host"), "ansible_host", host, default="-")
    lan = _clean_field(hostvars.get("device_lan_ip"), "device_lan_ip", host, default="-")
    label = _clean_field(
        hostvars.get("device_label"), "device_label", host, default=host, allow_spaces=True, forbid_flag_tokens=True
    )
    phone = _clean_field(
        hostvars.get("device_phone_number"), "device_phone_number", host, default="-", forbid_flag_tokens=True
    )
    cols = [
        host,
        serial,
        ip,
        lan,
        label,
        phone,
    ]
    if _as_bool(hostvars.get("device_alert_on_offline"), False):
        cols.append("alert_on_offline=true")
    if not _as_bool(hostvars.get("device_usb_heal"), True):
        cols.append("usb_heal=false")
    return " ".join(cols)


def missing_rows(text: str, inventory: Mapping[str, Any], hosts: Iterable[str]) -> list[str]:
    if isinstance(hosts, (str, bytes, bytearray, memoryview)) or not isinstance(hosts, Iterable):
        raise ValueError("hosts must be an iterable of host alias strings")
    if not isinstance(inventory, Mapping):
        raise ValueError("inventory must be a mapping")
    seen = set(known_aliases(text))
    meta = inventory.get("_meta")
    hostvars = meta.get("hostvars") if isinstance(meta, Mapping) else None
    if not isinstance(hostvars, Mapping):
        return []
    rows: list[str] = []
    for h in hosts:
        if not isinstance(h, str):
            raise ValueError(f"host alias must be a str, got {type(h).__name__}")
        if h not in seen and h in hostvars:
            entry = hostvars[h]
            if not isinstance(entry, Mapping):
                raise ValueError(f"hostvars[{h!r}] must be a mapping")
            rows.append(render_row(h, entry))
            seen.add(h)
    return rows


def _read_existing_conf(path: Path) -> str:
    if "\x00" in os.fspath(path):
        raise ValueError("devices.conf path contains a NUL byte")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"devices.conf path is not a regular file: {path}")
        if st.st_size > _MAX_CONF_BYTES:
            raise ValueError(f"devices.conf exceeds {_MAX_CONF_BYTES} bytes: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (_MAX_CONF_BYTES + 1) - total
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_CONF_BYTES:
                raise ValueError(f"devices.conf exceeds {_MAX_CONF_BYTES} bytes: {path}")
            chunks.append(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks).decode("utf-8")


def ensure_aliases(inventory: Mapping[str, Any], hosts: Iterable[str], path: Path | None = None) -> list[str]:
    """Append rows for hosts absent from devices.conf; return the aliases added."""
    if path is None:
        target = conf_path()
    else:
        if not isinstance(path, (str, os.PathLike)):
            raise ValueError(f"path must be a str or PathLike, got {type(path).__name__}")
        raw_path = os.fspath(path)
        if not isinstance(raw_path, str):
            raise ValueError("path must be a text path, not bytes")
        if "\x00" in raw_path:
            raise ValueError("devices.conf path contains a NUL byte")
        target = Path(raw_path)
    text = _read_existing_conf(target)
    rows = missing_rows(text, inventory, hosts)
    if not rows:
        return []
    target.parent.mkdir(parents=True, exist_ok=True)
    body = (text if text.endswith("\n") or not text else text + "\n") + "\n".join(rows) + "\n"
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=target.name + ".")
    fd_owned = True
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8")
        fd_owned = False
        with fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
            os.fchmod(fh.fileno(), 0o644)
        os.replace(tmp, target)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return [row.split()[0] for row in rows]
