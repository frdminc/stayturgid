#!/usr/bin/env python3
"""Phone → Mac Eternal Terminal: keys, SSH config templates, health helpers.

See docs/modules/control.md (Phone → Mac Eternal Terminal).

Marked Mac authorized_keys block::

  # BEGIN STAYTURGID-ET-MAC
  ssh-ed25519 AAAA… oneui-device-fleet
  …
  # END STAYTURGID-ET-MAC

Never touches ForceCommand / peer-help lines outside the block.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import socket
import stat
import subprocess
import tempfile
import unicodedata
from pathlib import Path
from typing import Any

from ssh_marked_block import ensure_marked_file, replace_marked_block

# --- constants ---------------------------------------------------------------

AK_BEGIN = "# BEGIN STAYTURGID-ET-MAC"
AK_END = "# END STAYTURGID-ET-MAC"
SSH_CFG_BEGIN = "# BEGIN STAYTURGID-CONTROL-ET"
SSH_CFG_END = "# END STAYTURGID-CONTROL-ET"

DEFAULT_ET_PORT = 2022
DEFAULT_SSH_PORT = 22
FLEET_IDENTITY = "id_ed25519_fleet"
# The control node's name in the phones' peers file (``name`` of the ``mac`` peer) and the
# ``HostKeyAlias`` of the ``mac-lan`` block: its host key sits in the phone's known_hosts under it.
MAC_PEER_ALIAS = "mac"
STATE_SUBDIR = "et-mac"

_PUBKEY_LINE = re.compile(r"^(ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-\S+|sk-ssh-\S+)\s+\S+")
_VALID_STRICT_HOST_KEY = frozenset({"yes", "no", "ask", "accept-new", "off"})
_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_MAX_READ_BYTES = 1 * 1024 * 1024
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC: int = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)


# --- validation & safe I/O helpers -------------------------------------------


def _has_bad_char(value: str) -> bool:
    return any(unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES for ch in value)


def _is_clean_str(value: object) -> bool:
    return isinstance(value, str) and not _has_bad_char(value)


def _is_valid_port(port: object) -> bool:
    return type(port) is int and 1 <= port <= 65535


def _is_valid_host(host: object) -> bool:
    return isinstance(host, str) and bool(host) and not _has_bad_char(host) and not any(ch.isspace() for ch in host)


def _validate_port(port: object, name: str = "port") -> int:
    if type(port) is not int or not (1 <= port <= 65535):
        raise ValueError(f"{name} must be an integer between 1 and 65535 (got {port!r})")
    return port


def _validate_timeout(timeout: object) -> int:
    if type(timeout) is not int or not (1 <= timeout <= 86400):
        raise ValueError(f"timeout must be an integer between 1 and 86400 (got {timeout!r})")
    return timeout


def _validate_ssh_token(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    if value.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {value!r}")
    if any(ch.isspace() for ch in value) or _has_bad_char(value):
        raise ValueError(f"{name} must not contain whitespace or control/bidi/NUL characters")
    return value


def _validate_identity(value: object, name: str = "identity") -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty filename segment")
    if value in (".", "..") or "/" in value or "\\" in value:
        raise ValueError(f"{name} must be a single safe filename segment: {value!r}")
    if value.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {value!r}")
    if any(ch.isspace() for ch in value) or _has_bad_char(value):
        raise ValueError(f"{name} must not contain whitespace or control/bidi/NUL characters")
    return value


def _sanitize_cache_host(host: object) -> str:
    if not isinstance(host, str) or _has_bad_char(host):
        raise ValueError("host must be a string without control/bidi/NUL characters")
    safe = re.sub(r"[^\w.-]+", "_", host.strip())
    if not safe or safe in (".", "..") or safe.startswith("."):
        raise ValueError(f"Invalid pubkey cache host: {host!r}")
    return safe


def _sanitize_error(text: str, limit: int = 200) -> str:
    cleaned: list[str] = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            cleaned.append(" ")
        elif unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            continue
        else:
            cleaned.append(ch)
    return " ".join("".join(cleaned).split())[:limit]


def _safe_home() -> Path:
    home = os.environ.get("HOME", "")
    if not home or home != home.strip() or _has_bad_char(home) or not os.path.isabs(home):
        raise ValueError("HOME must be set to an absolute path without outer whitespace or control/bidi characters")
    return Path(home)


def _read_regular_text(path: Path, max_bytes: int = _MAX_READ_BYTES) -> str:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Not a regular file: {path}")
        if st.st_size > max_bytes:
            raise OSError(errno.EFBIG, f"File exceeds {max_bytes} bytes: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (max_bytes + 1) - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(errno.EFBIG, f"File exceeds {max_bytes} bytes: {path}")
            chunks.append(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks).decode("utf-8", errors="strict")


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")


def _loads_strict_json(raw: str) -> Any:
    def _parse_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError(f"Non-finite JSON float not allowed: {token!r}")
        return val

    return json.loads(
        raw,
        object_pairs_hook=_no_duplicate_pairs,
        parse_constant=_reject_json_constant,
        parse_float=_parse_float,
    )


def _atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, f"Refusing to overwrite symlink: {path}")
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Refusing to overwrite non-regular file: {path}")

        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=parent)
        tmp_path = Path(tmp_name)
        closed = False
        replaced = False
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                closed = True  # os.fdopen takes ownership of fd
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, path)
            replaced = True
        except BaseException:
            if not closed:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if not replaced:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        os.fsync(dir_fd)
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def config_root() -> Path:
    override = os.environ.get("STAYTURGID_CONFIG")
    if override is not None and override != "":
        if _has_bad_char(override):
            raise ValueError("STAYTURGID_CONFIG contains invalid control/bidi/NUL characters")
        return Path(override)
    return _safe_home() / ".config" / "stayturgid"


def state_dir() -> Path:
    d = config_root() / "state" / STATE_SUBDIR
    d.mkdir(parents=True, exist_ok=True)
    return d


def control_facts_path() -> Path:
    return state_dir() / "control.json"


def pubkey_cache_path(host: str) -> Path:
    safe = _sanitize_cache_host(host)
    return state_dir() / f"{safe}.pub"


def default_authorized_keys() -> Path:
    return _safe_home() / ".ssh" / "authorized_keys"


def default_devices_conf() -> Path:
    override = os.environ.get("STAYTURGID_DEVICES_CONF")
    if override is not None and override != "":
        if _has_bad_char(override):
            raise ValueError("STAYTURGID_DEVICES_CONF contains invalid control/bidi/NUL characters")
        return Path(override)
    return config_root() / "devices.conf"


def ssh_strict_host_key() -> str:
    """StrictHostKeyChecking mode for fleet SSH/ET (default accept-new on Tailscale).

    Set ``STAYTURGID_SSH_STRICT_HOST_KEY=yes`` (or ``ask``) and optionally
    ``STAYTURGID_SSH_KNOWN_HOSTS=/path/to/known_hosts`` to pin keys (review L6).
    """
    raw = os.environ.get("STAYTURGID_SSH_STRICT_HOST_KEY")
    if raw is None or raw == "":
        raw = os.environ.get("STAYTURGID_SSH_STRICTHOSTKEYCHECKING")
    if raw is None or raw == "":
        return "accept-new"
    if _has_bad_char(raw) or raw != raw.strip():
        raise ValueError(f"Invalid StrictHostKeyChecking value: {raw!r}")
    norm = raw.lower()
    if norm not in _VALID_STRICT_HOST_KEY:
        raise ValueError(f"Invalid StrictHostKeyChecking value: {raw!r}")
    return norm


def _ssh_known_hosts() -> str:
    raw = os.environ.get("STAYTURGID_SSH_KNOWN_HOSTS")
    if raw is None or raw == "":
        return ""
    if _has_bad_char(raw) or any(ch.isspace() for ch in raw):
        raise ValueError("STAYTURGID_SSH_KNOWN_HOSTS must not contain whitespace or control/bidi/NUL characters")
    return raw


def ssh_host_key_cli_opts() -> list[str]:
    """``-o`` options for subprocess ssh regarding host keys."""
    opts = [f"StrictHostKeyChecking={ssh_strict_host_key()}"]
    known = _ssh_known_hosts()
    if known:
        opts.append(f"UserKnownHostsFile={known}")
    return opts


def ssh_host_key_config_lines(indent: str = "    ") -> list[str]:
    """Lines for an OpenSSH config Host block."""
    lines = [f"{indent}StrictHostKeyChecking {ssh_strict_host_key()}"]
    known = _ssh_known_hosts()
    if known:
        lines.append(f"{indent}UserKnownHostsFile {known}")
    return lines


# --- control facts -----------------------------------------------------------


def load_control_facts() -> dict[str, Any]:
    path = control_facts_path()
    try:
        raw = _read_regular_text(path)
        data = _loads_strict_json(raw)
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def save_control_facts(facts: dict[str, Any]) -> None:
    path = control_facts_path()
    payload = json.dumps(facts, indent=2, sort_keys=True, allow_nan=False) + "\n"
    _atomic_write_text(path, payload, mode=0o644)


def merge_control_facts(
    *,
    user: str | None = None,
    tailscale_ip: str | None = None,
    lan_ip: str | None = None,
    et_port: int | None = None,
    ssh_port: int | None = None,
    aliases: list[str] | None = None,
    identity: str | None = None,
    hostname: str | None = None,
) -> dict[str, Any]:
    validated_et_port = _validate_port(et_port, "et_port") if et_port is not None else None
    validated_ssh_port = _validate_port(ssh_port, "ssh_port") if ssh_port is not None else None
    facts = load_control_facts()
    if user:
        facts["user"] = user
    if tailscale_ip:
        facts["tailscale_ip"] = tailscale_ip
    if lan_ip is not None:
        facts["lan_ip"] = lan_ip or ""
    if validated_et_port is not None:
        facts["et_port"] = validated_et_port
    if validated_ssh_port is not None:
        facts["ssh_port"] = validated_ssh_port
    if aliases is not None:
        facts["aliases"] = list(aliases)
    if identity:
        facts["identity"] = identity
    if hostname:
        facts["hostname"] = hostname
    facts.setdefault("user", os.environ.get("USER") or "operator")
    facts.setdefault("et_port", DEFAULT_ET_PORT)
    facts.setdefault("ssh_port", DEFAULT_SSH_PORT)
    facts.setdefault("identity", FLEET_IDENTITY)
    save_control_facts(facts)
    return facts


# --- pubkey cache ------------------------------------------------------------


def normalize_pubkey_line(line: str, *, comment: str | None = None) -> str | None:
    if not _is_clean_str(line):
        return None
    if comment is not None and not _is_clean_str(comment):
        return None
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if not _PUBKEY_LINE.match(stripped):
        return None
    parts = stripped.split()
    if len(parts) < 2:
        return None
    key_type, key_body = parts[0], parts[1]
    cmt = comment if comment is not None else (" ".join(parts[2:]) if len(parts) > 2 else "")
    if cmt:
        return f"{key_type} {key_body} {cmt}"
    return f"{key_type} {key_body}"


def cache_pubkey(host: str, line: str) -> str | None:
    _sanitize_cache_host(host)
    norm = normalize_pubkey_line(line, comment=f"{host}-fleet")
    if not norm:
        # keep original comment if valid key
        norm = normalize_pubkey_line(line)
    if not norm:
        return None
    path = pubkey_cache_path(host)
    _atomic_write_text(path, norm + "\n", mode=0o644)
    return norm


def list_cached_pubkeys() -> list[str]:
    lines: list[str] = []
    for path in sorted(state_dir().glob("*.pub")):
        try:
            raw = _read_regular_text(path).strip()
        except (OSError, ValueError):
            continue
        norm = normalize_pubkey_line(raw)
        if norm:
            lines.append(norm)
    # stable unique by key body
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        parts = line.split()
        body = parts[1] if len(parts) > 1 else line
        if body in seen:
            continue
        seen.add(body)
        out.append(line)
    return out


def collect_fleet_pubkey(host: str, *, timeout: int = 12) -> tuple[bool, str]:
    """SSH to inventory host and slurp id_ed25519_fleet.pub."""
    host = _validate_ssh_token(host, "host")
    _sanitize_cache_host(host)
    timeout = _validate_timeout(timeout)
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={min(timeout, 15)}",
    ]
    for opt in ssh_host_key_cli_opts():
        cmd.extend(["-o", opt])
    cmd.extend(
        [
            "--",
            host,
            f"cat ~/.ssh/{FLEET_IDENTITY}.pub 2>/dev/null || "
            f"cat /data/data/com.termux/files/home/.ssh/{FLEET_IDENTITY}.pub",
        ]
    )
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout + 5,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as e:
        return False, _sanitize_error(str(e))
    if type(proc.returncode) is not int or proc.returncode != 0:
        err = _sanitize_error(proc.stderr or proc.stdout or "ssh failed")
        return False, err or "ssh failed"
    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        return False, "empty pubkey"
    cached = cache_pubkey(host, lines[0])
    if not cached:
        return False, "invalid pubkey"
    return True, cached


def hosts_from_devices_conf(path: Path | None = None) -> list[str]:
    conf = path or default_devices_conf()
    try:
        text = _read_regular_text(conf)
    except (OSError, ValueError):
        return []
    hosts: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            hosts.append(parts[0])
    return hosts


# --- authorized_keys ---------------------------------------------------------


def render_ak_block_body(pubkeys: list[str] | None = None) -> str:
    keys = pubkeys if pubkeys is not None else list_cached_pubkeys()
    lines = [
        "# Fleet id_ed25519_fleet pubkeys — phone→Mac SSH bootstrap for et.",
        "# Managed by control/bin/ensure_et_mac.py / control_node agents.",
        "# Do not edit inside markers; peer-help ForceCommand keys stay outside.",
    ]
    lines.extend(keys)
    return "\n".join(lines)


def apply_authorized_keys(
    path: Path | None = None,
    pubkeys: list[str] | None = None,
) -> bool:
    """Rewrite STAYTURGID-ET-MAC block. Returns True if file changed."""
    ak = path or default_authorized_keys()
    body = render_ak_block_body(pubkeys)
    return ensure_marked_file(ak, begin=AK_BEGIN, end=AK_END, body=body, mode=0o600)


# --- device SSH config -------------------------------------------------------


def _validate_optional_ssh_token(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if value == "":
        return ""
    return _validate_ssh_token(value, name)


def render_device_ssh_config(
    *,
    user: str,
    tailscale_ip: str,
    lan_ip: str = "",
    identity: str = FLEET_IDENTITY,
    aliases: list[str] | None = None,
    hostname_aliases: list[str] | None = None,
) -> str:
    """Render Host block for Termux → Mac (et bootstrap + plain ssh)."""
    user = _validate_ssh_token(user, "user")
    tailscale_ip = _validate_ssh_token(tailscale_ip, "tailscale_ip")
    lan_ip = _validate_optional_ssh_token(lan_ip, "lan_ip")
    identity = _validate_identity(identity, "identity")
    host_tokens: list[str] = []
    for a in aliases or ["mac", "macbook"]:
        tok = _validate_optional_ssh_token(a, "alias")
        if tok and tok not in host_tokens:
            host_tokens.append(tok)
    for a in hostname_aliases or []:
        tok = _validate_optional_ssh_token(a, "hostname_alias")
        if tok and tok not in host_tokens:
            host_tokens.append(tok)
    if tailscale_ip not in host_tokens:
        host_tokens.append(tailscale_ip)
    if lan_ip and lan_ip not in host_tokens:
        host_tokens.append(lan_ip)

    hosts_line = " ".join(host_tokens)
    hk = ssh_host_key_config_lines()
    lines = [
        f"Host {hosts_line}",
        f"    HostName {tailscale_ip}",
        f"    User {user}",
        f"    IdentityFile ~/.ssh/{identity}",
        "    IdentitiesOnly yes",
        "    PreferredAuthentications publickey",
        *hk,
    ]
    if lan_ip and lan_ip != tailscale_ip:
        # The LAN address is DHCP: pin the key to the Mac (HostKeyAlias), never accept a new one.
        # The deploy writes the Mac's host key under the alias in the phone's known_hosts
        # (termux_userland control_et.yml), so no first-use trust is needed.
        lines += [
            "",
            "Host mac-lan",
            f"    HostName {lan_ip}",
            f"    HostKeyAlias {MAC_PEER_ALIAS}",
            f"    User {user}",
            f"    IdentityFile ~/.ssh/{identity}",
            "    IdentitiesOnly yes",
            "    PreferredAuthentications publickey",
            "    StrictHostKeyChecking yes",
        ]
    return "\n".join(lines)


def apply_device_ssh_config_text(existing: str, fragment: str) -> tuple[str, bool]:
    return replace_marked_block(
        existing,
        begin=SSH_CFG_BEGIN,
        end=SSH_CFG_END,
        body=fragment,
    )


# --- health ------------------------------------------------------------------


def etserver_listening(port: int = DEFAULT_ET_PORT, host: str = "127.0.0.1") -> bool:
    if not _is_valid_port(port) or not _is_valid_host(host):
        return False
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except (OSError, ValueError, OverflowError):
        return False


def etserver_launchd_running() -> bool | None:
    """True/False if launchctl known; None if not macOS / not queryable."""
    try:
        proc = subprocess.run(
            ["launchctl", "print", "system/homebrew.mxcl.et"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return None
    if type(proc.returncode) is not int or proc.returncode != 0:
        return False
    out = proc.stdout or ""
    if "state = running" in out:
        return True
    if "state = " in out:
        return False
    return None


def probe_control_ssh(
    *,
    host_token: str = "mac",
    user: str | None = None,
    identity: str | None = None,
    timeout: int = 10,
) -> tuple[bool, str]:
    """BatchMode ssh to control node (from a device, or Mac loopback)."""
    host_token = _validate_ssh_token(host_token, "host_token")
    timeout = _validate_timeout(timeout)
    if user is not None and user != "":
        _validate_ssh_token(user, "user")
    if identity is not None and identity != "":
        _validate_identity(identity, "identity")
    facts = load_control_facts()
    target = host_token
    raw_user = user if user else facts.get("user")
    if raw_user:
        u = _validate_ssh_token(raw_user, "user")
        # if host_token is bare IP, prefix user
        if "@" not in target:
            target = f"{u}@{target}" if re.match(r"^[\d.]+$", host_token) else target
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={timeout}",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
    ]
    for opt in ssh_host_key_cli_opts():
        cmd.extend(["-o", opt])
    raw_ident = identity if identity else (facts.get("identity") or FLEET_IDENTITY)
    ident = _validate_identity(raw_ident, "identity")
    # only force -i when path exists (device) or absolute
    id_path = _safe_home() / ".ssh" / ident
    if id_path.is_file():
        cmd.extend(["-i", str(id_path)])
    cmd.extend(["--", target, "true"])
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout + 5,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as e:
        return False, _sanitize_error(str(e))
    if type(proc.returncode) is int and proc.returncode == 0:
        return True, "ok"
    err = _sanitize_error(proc.stderr or proc.stdout or "fail")
    return False, err or "fail"
