#!/usr/bin/env python3
"""Live LAN-IP discovery for fleet devices.

The site inventory's ``device_lan_ip`` is a static value, but the phones get
their LAN address from DHCP. By 2026-09-29 every one had drifted (s24
.54 -> .61, t2e .63 -> .62, p7a .60 -> .74), so ``ssh <dev>-lan`` and the
``devices.conf`` LAN column pointed at nothing.

This module discovers each device's current address and records it in
``~/.config/stayturgid/state/lan_ips.json``, then rewrites the two generated
artifacts that carry it in place. The control_node role prefers the same state
file over the inventory value when it re-renders them, so a deploy never
reintroduces a stale address. The fleet-health monitor calls ``refresh()`` on
every run (15 min); ``python3 control/lib/lan_ips.py`` runs it by hand.

Sources, most authoritative first:
1. adb over Tailscale: ``ip -4 -o addr show wlan0`` on the device.
2. ``tailscale status --json``: the peer's direct endpoint (``CurAddr``)
   when it is a private LAN address.
Devices neither source can see keep their last known entry for ``STALE_AFTER``
(7 days); after that the entry is dropped and the inventory's ``device_lan_ip``
applies again. A device with a live address but no ``<name>-lan`` SSH block
gets one cloned from its ``Host <name>`` block. Fixing the address itself is a
router DHCP reservation (MAC-keyed), not code.

An address is only ever trusted for one device. When another device's live
entry holds an address (DHCP handed it over), the older claim is dropped: the
state entry, the ``<name>-lan`` ssh block and the ``devices.conf`` column of
the device that lost it (a stale hd8 address now held by m11, 2026-11-21).
Every ``<name>-lan`` block also pins the host key under ``HostKeyAlias <name>``
with ``StrictHostKeyChecking yes``; ``pin_known_hosts`` copies the keys the
Tailscale entry already trusts onto that alias, so a reassigned LAN address
fails the key check instead of trusting whatever answers.
"""

from __future__ import annotations

import base64
import datetime
import errno
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata
from typing import NoReturn

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_MAX_FILE_BYTES = 4 * 1024 * 1024
_MAX_JSON_BYTES = 16 * 1024 * 1024
_MAX_TIMEOUT = 86400.0
_DEVICE_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_PORT_RE = re.compile(r"^\s*Port(?:\s+|\s*=\s*)(\d{1,5})\s*\Z", re.I)


def _has_unsafe_chars(value: str) -> bool:
    """Return True if ``value`` contains NUL, control, format/bidi, or Unicode line-separator chars."""
    return any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in value)


def _safe_home() -> str | None:
    """Return validated absolute ``HOME`` from the environment, or ``None`` (no ``pwd`` fallback)."""
    raw = os.environ.get("HOME")
    if not isinstance(raw, str) or not raw:
        return None
    if raw != raw.strip() or _has_unsafe_chars(raw) or not os.path.isabs(raw):
        return None
    return raw


def _validate_path(path: object) -> str:
    if not isinstance(path, str) or not path or path != path.strip() or _has_unsafe_chars(path):
        raise ValueError("invalid file path")
    base = os.path.basename(path)
    if not base or base in (".", ".."):
        raise ValueError("file path must name a file")
    return path


def _valid_device_name(name: object) -> bool:
    return isinstance(name, str) and _DEVICE_NAME_RE.fullmatch(name) is not None


def _valid_host_token(value: object) -> bool:
    if not isinstance(value, str) or not value or _has_unsafe_chars(value):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return _valid_device_name(value)


def _validate_executable(value: object) -> str | None:
    if not isinstance(value, str) or not value or value != value.strip() or _has_unsafe_chars(value):
        return None
    return value


def _validate_serial(serial: object) -> str | None:
    if not isinstance(serial, str) or not serial or serial.startswith("-"):
        return None
    if _has_unsafe_chars(serial) or any(ch.isspace() for ch in serial):
        return None
    return serial


def _validate_timeout(timeout: object) -> float | None:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return None
    try:
        val = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TIMEOUT:
        return None
    return val


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = val
    return obj


def _reject_constant(token: str) -> NoReturn:
    raise ValueError("non-finite JSON constant: %r" % (token,))


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _loads_strict_json(raw: object, *, max_bytes: int = _MAX_JSON_BYTES) -> object:
    """Parse strict UTF-8 JSON with size limit, unique keys, finite numbers, and recursion guard."""
    if not isinstance(raw, str):
        raise ValueError("JSON input must be text")
    if len(raw) > max_bytes:
        raise ValueError("JSON payload exceeds %d bytes" % max_bytes)
    try:
        encoded_len = len(raw.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("JSON payload is not valid UTF-8") from exc
    if encoded_len > max_bytes:
        raise ValueError("JSON payload exceeds %d bytes" % max_bytes)
    try:
        return json.loads(
            raw,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc


def _close_quietly(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _open_parent_dir(path: str) -> tuple[int, str, os.stat_result]:
    parent = os.path.dirname(path) or "."
    base = os.path.basename(path)
    if not base or base in (".", ".."):
        raise ValueError("file path must name a file")
    dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            raise OSError(errno.ENOTDIR, "parent path is not a directory", parent)
    except BaseException:
        _close_quietly(dir_fd)
        raise
    return dir_fd, base, dir_st


def _read_regular_text_with_mode(path: str, max_bytes: int = _MAX_FILE_BYTES) -> tuple[str, int]:
    clean_path = _validate_path(path)
    dir_fd: int | None = None
    fd: int | None = None
    try:
        dir_fd, base, _ = _open_parent_dir(clean_path)
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        if os.open in os.supports_dir_fd:
            fd = os.open(base, flags, dir_fd=dir_fd)
        else:
            fd = os.open(clean_path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", clean_path)
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, "file exceeds size limit", clean_path)
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(errno.EFBIG, "file exceeds size limit", clean_path)
            chunks.append(chunk)
        raw = b"".join(chunks)
        if b"\x00" in raw:
            raise ValueError("file contains NUL byte")
        text = raw.decode("utf-8", errors="strict")
        return text, stat.S_IMODE(st.st_mode)
    except UnicodeDecodeError as exc:
        raise ValueError("file is not valid UTF-8") from exc
    finally:
        _close_quietly(fd)
        _close_quietly(dir_fd)


def _read_regular_text(path: str, max_bytes: int = _MAX_FILE_BYTES) -> str:
    """Read a regular, non-symlink UTF-8 text file from a non-symlink parent directory."""
    text, _ = _read_regular_text_with_mode(path, max_bytes=max_bytes)
    return text


def _atomic_write_text(path: str, content: str, mode: int | None = None, *, default_mode: int = 0o644) -> None:
    """Atomically write UTF-8 text to ``path``, refusing symlinks, FIFOs, and symlink parents."""
    clean_path = _validate_path(path)
    try:
        data = content.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("content is not valid UTF-8") from exc
    parent = os.path.dirname(clean_path) or "."
    dir_fd, base, dir_st = _open_parent_dir(clean_path)
    fd: int | None = None
    tmp: str | None = None
    f = None
    try:
        try:
            existing_st = os.lstat(base, dir_fd=dir_fd) if os.lstat in os.supports_dir_fd else os.lstat(clean_path)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None:
            if stat.S_ISLNK(existing_st.st_mode):
                raise OSError(errno.ELOOP, "refusing to overwrite symlink", clean_path)
            if not stat.S_ISREG(existing_st.st_mode):
                raise OSError(errno.EINVAL, "refusing to overwrite non-regular file", clean_path)
            target_mode = stat.S_IMODE(existing_st.st_mode) if mode is None else mode
        else:
            target_mode = default_mode if mode is None else mode
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".lan_ips.")
        os.fchmod(fd, target_mode & 0o777)
        f = os.fdopen(fd, "wb")
        fd = None
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        f.close()
        f = None
        cur_parent_st = os.lstat(parent)
        if (cur_parent_st.st_dev, cur_parent_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise OSError(errno.ELOOP, "parent directory changed during write", parent)
        try:
            cur_st = os.lstat(base, dir_fd=dir_fd) if os.lstat in os.supports_dir_fd else os.lstat(clean_path)
        except FileNotFoundError:
            cur_st = None
        if cur_st is not None:
            if stat.S_ISLNK(cur_st.st_mode):
                raise OSError(errno.ELOOP, "refusing to overwrite symlink", clean_path)
            if not stat.S_ISREG(cur_st.st_mode):
                raise OSError(errno.EINVAL, "refusing to overwrite non-regular file", clean_path)
        os.replace(tmp, clean_path)
        tmp = None
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    except BaseException:
        if f is not None:
            try:
                f.close()
            except OSError:
                pass
        _close_quietly(fd)
        if tmp is not None:
            try:
                if os.unlink in os.supports_dir_fd:
                    os.unlink(os.path.basename(tmp), dir_fd=dir_fd)
                else:
                    os.unlink(tmp)
            except OSError:
                pass
        raise
    finally:
        _close_quietly(dir_fd)


def _sanitize_stderr(text: str) -> str:
    return "".join(
        ch if not _has_unsafe_chars(ch) else ("\\x%02x" % ord(ch) if ord(ch) < 256 else "\\u%04x" % ord(ch))
        for ch in text
    )


_HOME = _safe_home()
ROOT = os.path.join(_HOME, ".config", "stayturgid") if _HOME else ""
STATE_PATH = os.path.join(ROOT, "state", "lan_ips.json") if ROOT else ""
_ENV_DEVICES_CONF = os.environ.get("STAYTURGID_DEVICES_CONF", "")
DEVICES_CONF = (
    (
        _ENV_DEVICES_CONF
        if (_ENV_DEVICES_CONF == _ENV_DEVICES_CONF.strip() and not _has_unsafe_chars(_ENV_DEVICES_CONF))
        else ""
    )
    if _ENV_DEVICES_CONF
    else (os.path.join(ROOT, "devices.conf") if ROOT else "")
)
SSH_FRAGMENT = os.path.join(_HOME, ".ssh", "config.d", "stayturgid") if _HOME else ""
KNOWN_HOSTS = os.path.join(_HOME, ".ssh", "known_hosts") if _HOME else ""

_TAILSCALE_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
_INET_RE = re.compile(r"\binet (\d+\.\d+\.\d+\.\d+)/")


def lan_ipv4(value: object) -> str | None:
    """Return ``value`` if it is a private (RFC 1918) IPv4 LAN address."""
    if not isinstance(value, str) or not value or _has_unsafe_chars(value):
        return None
    try:
        ip = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return None
    if ip in _TAILSCALE_CGNAT or ip.is_loopback or ip.is_link_local or not ip.is_private:
        return None
    return str(ip)


def adb_wlan_ip(serial: str, adb: str = "adb", timeout: float = 8) -> str | None:
    clean_serial = _validate_serial(serial)
    adb_bin = _validate_executable(adb)
    clean_timeout = _validate_timeout(timeout)
    if clean_serial is None or adb_bin is None or clean_timeout is None:
        return None
    try:
        r = subprocess.run(
            [adb_bin, "-s", clean_serial, "shell", "ip -4 -o addr show wlan0"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=clean_timeout,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return None
    if type(r.returncode) is not int or r.returncode != 0:
        return None
    stdout = r.stdout if isinstance(r.stdout, str) else ""
    m = _INET_RE.search(stdout)
    return lan_ipv4(m.group(1)) if m else None


def tailscale_lan_endpoints(tailscale: str = "tailscale", timeout: float = 10) -> dict[str, str]:
    """Map each peer's Tailscale IP to its direct LAN endpoint, when it has one."""
    ts_bin = _validate_executable(tailscale)
    clean_timeout = _validate_timeout(timeout)
    if ts_bin is None or clean_timeout is None:
        return {}
    try:
        r = subprocess.run(
            [ts_bin, "status", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=clean_timeout,
        )
        if type(r.returncode) is not int or r.returncode != 0:
            return {}
        stdout = r.stdout if isinstance(r.stdout, str) else ""
        if not stdout:
            return {}
        data = _loads_strict_json(stdout, max_bytes=_MAX_JSON_BYTES)
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return {}
    if not isinstance(data, dict):
        return {}
    peers = data.get("Peer")
    if not isinstance(peers, dict):
        return {}
    out: dict[str, str] = {}
    for peer in peers.values():
        if not isinstance(peer, dict):
            continue
        cur_addr = peer.get("CurAddr")
        if not isinstance(cur_addr, str) or not cur_addr or _has_unsafe_chars(cur_addr):
            continue
        host = cur_addr.rsplit(":", 1)[0]
        ip = lan_ipv4(host) if host else None
        if not ip:
            continue
        ts_ips = peer.get("TailscaleIPs")
        if not isinstance(ts_ips, list):
            continue
        for ts_ip in ts_ips:
            if (
                isinstance(ts_ip, str)
                and ts_ip
                and not _has_unsafe_chars(ts_ip)
                and not any(ch.isspace() for ch in ts_ip)
            ):
                out[ts_ip] = ip
    return out


def discover(devices, adb: str = "adb") -> dict[str, tuple[str, str]]:
    """Return ``{name: (lan_ip, source)}`` for devices ``[(name, tailscale_ip), ...]``."""
    endpoints = None
    found = {}
    for name, ts_ip in devices:
        if not _valid_device_name(name):
            continue
        ip = adb_wlan_ip("%s:5555" % ts_ip, adb=adb) if isinstance(ts_ip, str) and ts_ip and ts_ip != "-" else None
        if ip:
            found[name] = (ip, "adb")
            continue
        if endpoints is None:
            endpoints = tailscale_lan_endpoints()
        ip = endpoints.get(ts_ip) if isinstance(ts_ip, str) else None
        if ip:
            found[name] = (ip, "tailscale")
    return found


def _host_blocks(text: str) -> list[tuple[list[str], list[str]]]:
    """Split an ssh config fragment into ``(patterns, body lines)`` per ``Host`` line."""
    blocks: list[tuple[list[str], list[str]]] = []
    for line in text.splitlines():
        m = re.match(r"^Host\s+(.+?)\s*$", line)
        if m:
            blocks.append((m.group(1).split(), []))
        elif blocks and line[:1] in (" ", "\t"):
            blocks[-1][1].append(line)
    return blocks


def held_by_others(ips: dict[str, str], name: str) -> set[str]:
    """Addresses that a device other than ``name`` currently holds."""
    return {ip for other, ip in ips.items() if other != name}


def _strict_lines(body: list[str]) -> list[str]:
    """Body lines with one ``StrictHostKeyChecking yes`` (replacing any other value)."""
    kept = [b for b in body if not re.match(r"^\s*StrictHostKeyChecking(\s|=)", b, re.I)]
    return [*kept, "  StrictHostKeyChecking yes"]


TOMBSTONE_MARK = "STAYTURGID-TOMBSTONE"


def tombstone_lines(name: str) -> list[str]:
    """A ``Host <name>-lan`` block that fails loudly: the device has no usable LAN address.

    Without any ``-lan`` block, ``ssh <name>-lan`` falls through to name
    resolution and the catch-all ``Host`` block and may reach something else.
    The HostName is an absolute name under ``.invalid`` (RFC 6761: never
    resolves; the trailing dot stops search domains) and says why, so ssh stops
    with ``Could not resolve hostname <name>-no-usable-lan-address.invalid.``;
    ``CanonicalizeHostname no``, ``ProxyCommand none`` and ``ProxyJump none``
    keep a later catch-all block from routing the name somewhere that could
    resolve it, and the agent is never reached. Keep in step with the tombstone branch of
    ansible/roles/control_node/templates/ssh_config_stayturgid.j2.
    """
    if not _valid_device_name(name):
        raise ValueError("invalid device name for tombstone")
    return [
        "Host %s-lan" % name,
        "  # %s: no usable LAN address for %s (control/lib/lan_ips.py); fails loudly instead of falling through"
        % (TOMBSTONE_MARK, name),
        "  HostName %s-no-usable-lan-address.invalid." % name,
        "  CanonicalizeHostname no",
        "  ProxyCommand none",
        "  ProxyJump none",
        "  IdentityAgent none",
        "  IdentitiesOnly yes",
    ]


def _is_tombstone(body: list[str]) -> bool:
    return any(TOMBSTONE_MARK in b for b in body)


def _sanitize_lan_ip_map(ips: dict[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for raw_name, raw_ip in ips.items():
        if not _valid_device_name(raw_name):
            continue
        valid_ip = lan_ipv4(raw_ip)
        if valid_ip is None:
            continue
        safe[raw_name] = valid_ip
    return safe


def rewrite_ssh_config(text: str, ips: dict[str, str]) -> str:
    """Point each ``Host <name>-lan`` block's HostName at ``ips[name]``.

    A device with a live address but no ``<name>-lan`` block (added to the
    fleet, or its inventory had no LAN address at deploy time) gets one,
    cloned from its ``Host <name>`` block with ``HostKeyAlias <name>`` so the
    CA host certificate still validates whatever the current IP is. Every
    ``-lan`` block is held to ``StrictHostKeyChecking yes`` (a changed or
    unknown key fails instead of being trusted). A block for a device with no
    live address whose HostName is an address another device's live entry holds
    becomes a tombstone (``tombstone_lines``), as does a device that has no
    ``-lan`` block and no live address; a tombstone gives way to a real block
    when the device has a live address again.
    """
    safe_ips = _sanitize_lan_ip_map(ips)
    out: list[str] = []
    lines = text.splitlines(keepends=True)
    known = {p for patterns, _ in _host_blocks(text) for p in patterns}
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^Host[ \t]+(\S+)[ \t]*\r?\n?\Z", line)
        if not (m and m.group(1).endswith("-lan")):
            out.append(line)
            i += 1
            continue
        name = m.group(1)[: -len("-lan")]
        if not _valid_device_name(name):
            out.append(line)
            i += 1
            continue
        j = i + 1
        while j < len(lines) and (lines[j][:1] in (" ", "\t") or not lines[j].strip()):
            j += 1
        block = lines[i + 1 : j]
        trailing: list[str] = []
        while block and not block[-1].strip():
            trailing.insert(0, block.pop())
        ip = safe_ips.get(name)
        if _is_tombstone(block):
            if ip is not None and name in known:
                i = j  # a real block is cloned from the device's own block below
                continue
            out.append(line)
            out.extend(b if b.endswith("\n") else b + "\n" for b in block)
            out.extend(trailing)
            i = j
            continue
        if ip is None:
            current = next(
                (
                    re.match(r"^\s*HostName(?:\s+|\s*=\s*)(\S+)", b, re.I)
                    for b in block
                    if re.match(r"^\s*HostName(\s|=)", b, re.I)
                ),
                None,
            )
            if current and current.group(1) in held_by_others(safe_ips, name):
                out.extend(b + "\n" for b in tombstone_lines(name))
                out.extend(trailing)
                i = j
                continue
        body = block
        if ip:
            new_ip = ip
            body = [
                re.sub(r"^(\s*HostName(?:\s+|\s*=\s*))\S+", lambda mm: mm.group(1) + new_ip, b, flags=re.I)
                for b in block
            ]
        has_alias = any(re.match(r"^\s*HostKeyAlias(\s|=)", b, re.I) for b in body)
        if not has_alias:
            body = [*body, "  HostKeyAlias %s" % name]
        out.append(line)
        out.extend(b if b.endswith("\n") else b + "\n" for b in _strict_lines([b.rstrip("\n") for b in body]))
        out.extend(trailing)
        i = j
    result = "".join(out)
    blocks = _host_blocks(result)
    have = {p for patterns, _ in blocks for p in patterns}
    extra = []
    for name, ip in sorted(safe_ips.items()):
        if "%s-lan" % name in have:
            continue
        source = next((body for patterns, body in blocks if name in patterns), None)
        if source is None:
            continue
        keep = [
            b
            for b in source
            if not re.match(r"^\s*(HostName|HostKeyAlias)(\s|=)", b, re.I)
            and not any(ch in ("\x00", "\r", "\n") for ch in b)
        ]
        body = ["  HostName %s" % ip, "  HostKeyAlias %s" % name, *keep]
        extra.append("\n".join(["Host %s-lan" % name, *_strict_lines(body)]) + "\n")
    # A fleet device (a ``Host <name> <ip>`` block) with no ``-lan`` block and no live address.
    dead = [
        patterns[0]
        for patterns, _ in blocks
        if len(patterns) == 2
        and _valid_device_name(patterns[0])
        and not patterns[0].endswith(("-lan", "-firerpa"))
        and patterns[0] not in safe_ips
        and "%s-lan" % patterns[0] not in have
    ]
    for name in sorted(set(dead)):
        extra.append("\n".join(tombstone_lines(name)) + "\n")
    if extra:
        result += ("" if result.endswith("\n") or not result else "\n") + "".join(extra)
    return result


def rewrite_devices_conf(text: str, ips: dict[str, str]) -> str:
    """Set the lan_ip column (4th field) of each device line in ``ips``.

    A device with no live address whose column holds an address another
    device's live entry holds gets ``-`` (unknown) instead.
    """
    safe_ips = _sanitize_lan_ip_map(ips)
    out = []
    for line in text.splitlines(keepends=True):
        m = re.match(r"^(\S+)([ \t]+\S+[ \t]+\S+[ \t]+)(\S+)", line)
        if m and not line.startswith("#"):
            name = m.group(1)
            if _valid_device_name(name):
                if name in safe_ips:
                    line = name + m.group(2) + safe_ips[name] + line[m.end() :]
                elif m.group(3) in held_by_others(safe_ips, name):
                    line = name + m.group(2) + "-" + line[m.end() :]
        out.append(line)
    return "".join(out)


_KEY_LINE = re.compile(r"^\s*(?P<hosts>\S+)\s+(?P<type>(?:ssh|ecdsa|sk)-\S+)\s+(?P<key>\S+)")


def _names_host(hosts: str, name: str) -> bool:
    """Whether a known_hosts host field names ``name`` (plain list entry or ``|1|`` hash)."""
    if not hosts or _has_unsafe_chars(hosts) or not _valid_device_name(name):
        return False
    if hosts.startswith("|1|"):
        try:
            _, _, salt, digest = hosts.split("|")
            mac = hmac.new(base64.b64decode(salt, validate=True), name.encode(), hashlib.sha1).digest()
            return hmac.compare_digest(mac, base64.b64decode(digest, validate=True))
        except (ValueError, TypeError):
            return False
    wanted = name.lower()
    entries = [h.lower() for h in hosts.split(",")]
    if any(h.startswith("!") and fnmatch.fnmatchcase(wanted, h[1:]) for h in entries):
        return False
    return any(not h.startswith("!") and fnmatch.fnmatchcase(wanted, h) for h in entries)


def _without_name(line: str, name: str) -> str | None:
    """``line`` minus ``name``: None when nothing else is left on the line."""
    km = _KEY_LINE.match(line)
    if not km or "|" in km.group("hosts")[:1]:
        return None
    rest = [h for h in km.group("hosts").split(",") if not _names_host(h, name)]
    return line[: km.start("hosts")] + ",".join(rest) + line[km.end("hosts") :] if rest else None


def pin_known_hosts(ssh_text: str, known_hosts_path: str | None = None, report=None) -> list[str]:
    """Make each ``<name>-lan`` HostKeyAlias trust exactly the keys trusted for the device.

    The ``Host <name> <ip>`` block says which ``[ip]:port`` entry in
    ``known_hosts`` the Tailscale deploy scanned and trusted. The ``<name>``
    alias (what ``HostKeyAlias <name>`` looks up) is made to hold those keys and
    nothing else: every other line naming the alias is removed whatever its key
    type and also when hashed (an address DHCP handed to another phone left
    that phone's keys there under the old accept-new setting), then the trusted
    keys are appended. With no trusted entry to copy (missing or hashed) the
    alias entries are removed too, so the strict check fails closed; the CA host
    certificate (principal ``<name>``) still validates. Marker lines
    (``@cert-authority``, ``@revoked``) are never touched. Returns the aliases
    changed.
    """
    changed: set[str] = set()

    def transform(old: str) -> str:
        lines = old.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        plain = [(line, _KEY_LINE.match(line)) for line in lines]
        trusted: dict[str, dict[str, str]] = {}
        for patterns, body in _host_blocks(ssh_text):
            if len(patterns) != 2 or patterns[0].endswith(("-lan", "-firerpa")):
                continue
            name, ip = patterns
            if not _valid_device_name(name) or not _valid_host_token(ip):
                continue
            port = next((m.group(1) for b in body if (m := _PORT_RE.match(b))), "22")
            if not (1 <= int(port) <= 65535):
                continue
            source = "[%s]:%s" % (ip, port) if port != "22" else ip
            keys = trusted.setdefault(name, {})
            for _line, km in plain:
                if km and source in km.group("hosts").split(","):
                    ktype, key = km.group("type"), km.group("key")
                    if not _has_unsafe_chars(ktype) and not _has_unsafe_chars(key):
                        keys.setdefault(ktype, key)
        for name, keys in sorted(trusted.items()):
            kept: list[str] = []
            have: set[tuple[str, str]] = set()
            for line, km in [(ln, _KEY_LINE.match(ln)) for ln in lines]:
                if not km or not _names_host(km.group("hosts"), name):
                    kept.append(line)
                    continue
                if keys.get(km.group("type")) == km.group("key") and km.group("hosts") == name:
                    kept.append(line)  # already the trusted key under the bare alias
                    have.add((km.group("type"), km.group("key")))
                    continue
                rest = _without_name(line, name)
                if rest is not None:
                    kept.append(rest)
                changed.add(name)
                if report:
                    report(
                        "host key under alias %s (%s) removed: not the Tailscale-trusted key" % (name, km.group("type"))
                    )
            for ktype, key in sorted(keys.items()):
                if (ktype, key) not in have:
                    kept.append("%s %s %s" % (name, ktype, key))
                    changed.add(name)
                    if report:
                        report("host key pinned for %s (%s)" % (name, ktype))
            lines = kept
        return "\n".join(lines) + "\n" if changed else old

    target = known_hosts_path or KNOWN_HOSTS
    try:
        target = _validate_path(target)
    except ValueError:
        return []
    if os.path.islink(target):
        # Keep a symlinked known_hosts (dotfiles) a symlink; _atomic_rewrite still
        # enforces O_NOFOLLOW/S_ISREG on the resolved target and its parent directory.
        target = os.path.realpath(target)
    _atomic_rewrite(target, transform, default_mode=0o600)
    return sorted(changed)


def _atomic_rewrite(path: str, transform, *, default_mode: int = 0o600) -> bool:
    try:
        old, mode = _read_regular_text_with_mode(path)
    except (OSError, ValueError):
        return False
    new = transform(old)
    if new == old:
        return False
    _atomic_write_text(path, new, mode=mode or default_mode, default_mode=default_mode)
    return True


def load_state(path: str = STATE_PATH) -> dict[str, dict[str, str]]:
    try:
        raw = _read_regular_text(path)
        data = _loads_strict_json(raw, max_bytes=_MAX_JSON_BYTES)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# An offline phone's last address is kept this long, then dropped so the
# inventory value (the deploy-time fallback) wins again instead of a
# months-old DHCP lease overriding it forever.
STALE_AFTER = datetime.timedelta(days=7)


def _parse_seen(entry: object) -> datetime.datetime | None:
    if not isinstance(entry, dict):
        return None
    try:
        raw = entry["seen"]
        if not isinstance(raw, str) or not raw or raw != raw.strip() or _has_unsafe_chars(raw):
            return None
        seen = datetime.datetime.fromisoformat(raw)
        if seen.tzinfo is None or seen.utcoffset() is None:
            seen = seen.replace(tzinfo=datetime.timezone.utc)
        else:
            seen = seen.astimezone(datetime.timezone.utc)
        return seen
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return None


def prune_stale(state: dict[str, dict[str, str]], now: datetime.datetime) -> dict[str, str]:
    """Remove entries not seen within ``STALE_AFTER`` (or with no readable ``seen``); return ``{name: old_ip}``."""
    dropped: dict[str, str] = {}
    try:
        now_utc: datetime.datetime | None = (
            now.replace(tzinfo=datetime.timezone.utc)
            if now.tzinfo is None or now.utcoffset() is None
            else now.astimezone(datetime.timezone.utc)
        )
    except (TypeError, ValueError, OverflowError, OSError):
        now_utc = None
    for name, entry in list(state.items()):
        seen = _parse_seen(entry)
        if seen is None or now_utc is None:
            stale = True
        else:
            try:
                stale = now_utc - seen > STALE_AFTER
            except (TypeError, ValueError, OverflowError, OSError):
                stale = True
        if stale:
            old_ip = entry.get("ip", "") if isinstance(entry, dict) else ""
            dropped[name] = old_ip if isinstance(old_ip, str) else ""
            del state[name]
    return dropped


def _seen(entry: object) -> datetime.datetime:
    return _parse_seen(entry) or datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)


def dedupe_state(state: dict[str, dict[str, str]]) -> dict[str, str]:
    """One address, one device: drop the older claim to a shared address; return ``{name: old_ip}``.

    The device seen most recently keeps it (adb reading beats the Tailscale
    endpoint on a tie, then the name decides). A phone that lost its address to
    another device falls back to the inventory value only if that is not held
    by yet another live entry (see ``rewrite_ssh_config``).
    """
    by_ip: dict[str, list[str]] = {}
    for name, entry in state.items():
        ip = entry.get("ip") if isinstance(entry, dict) else None
        if isinstance(ip, str) and ip:
            by_ip.setdefault(ip, []).append(name)
    dropped = {}
    for ip, names in by_ip.items():
        if len(names) < 2:
            continue
        names.sort(key=lambda n: (_seen(state[n]), state[n].get("source") == "adb", n))
        for loser in names[:-1]:
            dropped[loser] = ip
            del state[loser]
    return dropped


def refresh(
    devices,
    state_path: str = STATE_PATH,
    ssh_path: str = SSH_FRAGMENT,
    conf_path: str = DEVICES_CONF,
    adb: str = "adb",
    known_hosts_path: str | None = None,
    report=None,
) -> dict[str, tuple[str | None, str | None]]:
    """Discover, persist, and apply; return ``{name: (old_ip, new_ip)}`` for changes."""
    state = load_state(state_path)
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    now = now_dt.isoformat(timespec="seconds")
    changes: dict[str, tuple[str | None, str | None]] = {}
    for name, (ip, source) in discover(devices, adb=adb).items():
        if not _valid_device_name(name):
            continue
        valid_ip = lan_ipv4(ip)
        if valid_ip is None:
            continue
        prev = state.get(name)
        old = prev.get("ip") if isinstance(prev, dict) else None
        if not isinstance(old, str):
            old = None
        if old != valid_ip:
            changes[name] = (old, valid_ip)
        state[name] = {"ip": valid_ip, "source": source, "seen": now}
    for dropper in (prune_stale, lambda st, _now: dedupe_state(st)):
        for name, old_ip in dropper(state, now_dt).items():
            if old_ip:
                changes[name] = (old_ip, None)
    clean_state_path = _validate_path(state_path)
    state_dir = os.path.dirname(clean_state_path) or "."
    if os.path.islink(state_dir):
        raise OSError(errno.ELOOP, "refusing symlink parent directory", state_dir)
    if not os.path.lexists(state_dir):
        os.makedirs(state_dir, exist_ok=True)
    payload = json.dumps(state, indent=2, sort_keys=True, allow_nan=False) + "\n"
    _atomic_write_text(clean_state_path, payload, default_mode=0o644)
    ips: dict[str, str] = {}
    for name, entry in state.items():
        if not _valid_device_name(name) or not isinstance(entry, dict):
            continue
        valid_ip = lan_ipv4(entry.get("ip"))
        if valid_ip is not None:
            ips[name] = valid_ip
    _atomic_rewrite(ssh_path, lambda t: rewrite_ssh_config(t, ips), default_mode=0o600)
    _atomic_rewrite(conf_path, lambda t: rewrite_devices_conf(t, ips), default_mode=0o644)
    try:
        ssh_text = _read_regular_text(ssh_path)
    except (OSError, ValueError):
        ssh_text = None
    if ssh_text is not None:
        pin_known_hosts(ssh_text, known_hosts_path or KNOWN_HOSTS, report=report)
    return changes


def _devices_from_conf(conf_path: str):
    try:
        text = _read_regular_text(conf_path)
    except (OSError, ValueError):
        return
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#") and _valid_device_name(parts[0]):
            yield parts[0], parts[2]


def devices_from_env(value: str) -> list[tuple[str, str]]:
    """Parse ``STAYTURGID_LAN_DEVICES`` (``name=tailscale_ip`` pairs, whitespace separated)."""
    pairs = []
    for item in value.split():
        name, sep, ts_ip = item.partition("=")
        if sep and _valid_device_name(name) and ts_ip and not ts_ip.startswith("-") and not _has_unsafe_chars(ts_ip):
            pairs.append((name, ts_ip))
    return pairs


def _pin_known_hosts_cli(argv: list[str]) -> int:
    """``lan_ips.py pin-known-hosts [--ssh-config PATH] [--known-hosts PATH]``: pin the aliases; print each changed one."""
    paths = {"--ssh-config": SSH_FRAGMENT, "--known-hosts": KNOWN_HOSTS}
    args = list(argv)
    while args:
        if args[0] not in paths or len(args) < 2:
            sys.stderr.write("usage: lan_ips.py pin-known-hosts [--ssh-config PATH] [--known-hosts PATH]\n")
            return 2
        paths[args[0]] = args[1]
        args = args[2:]
    try:
        ssh_path = _validate_path(paths["--ssh-config"])
        kh_path = _validate_path(paths["--known-hosts"])
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % _sanitize_stderr(str(exc)))
        return 2
    try:
        ssh_text = _read_regular_text(ssh_path)
    except (OSError, ValueError) as exc:
        sys.stderr.write("error: failed to read ssh config: %s\n" % _sanitize_stderr(str(exc)))
        return 1
    for alias in pin_known_hosts(ssh_text, kh_path):
        print(alias)
    return 0


def _main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        if args[:1] == ["pin-known-hosts"]:
            return _pin_known_hosts_cli(args[1:])
        # The role passes the inventory's devices in STAYTURGID_LAN_DEVICES so the
        # first deploy (no devices.conf yet) and newly added phones are discovered
        # too; by hand or from fleet-health the rendered devices.conf is the source.
        devs = devices_from_env(os.environ.get("STAYTURGID_LAN_DEVICES", "")) or list(_devices_from_conf(DEVICES_CONF))
        for name, (old, new) in refresh(devs).items():
            print("%s: %s -> %s" % (name, old or "-", new or "-"))
        return 0
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130
    except (OSError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % _sanitize_stderr(str(exc)))
        return 1


if __name__ == "__main__":
    sys.exit(_main())
