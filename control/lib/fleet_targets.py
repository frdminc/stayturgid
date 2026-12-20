"""Resolve fleet targets from the active Ansible inventory.

The inventory is the authoritative source for a device's fleet status.  Entry
points with a default "all devices" mode use this module so an ``offline``
mark excludes a device consistently.  Explicit command-line hosts are an
intentional operator override.
"""

from __future__ import annotations

import json
import math
import numbers
import os
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .ansible_context import require_inventory, resolve_ansible_context, resolved_env

FLEET_STATUS_VAR = "stayturgid_fleet_status"
_MAX_TIMEOUT_SECONDS = 3600.0
_MAX_INVENTORY_BYTES = 16 * 1024 * 1024
_NON_COLLECTION_TYPES = (str, bytes, bytearray, memoryview)


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _clean_text(value: object) -> str:
    cleaned = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in str(value))
    return " ".join(cleaned.split())


def _validate_host_name(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or any(c.isspace() for c in value)
        or _has_control_chars(value)
    ):
        raise ValueError(f"invalid host name: {_clean_text(value)!r}")
    if value.startswith("-"):
        raise ValueError(f"invalid host name (must not start with '-'): {_clean_text(value)!r}")
    return value


def _validate_timeout(timeout: object) -> float | None:
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not isinstance(timeout, numbers.Real):
        raise ValueError(f"timeout must be a finite positive number of seconds, got {type(timeout).__name__}")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout must be a finite positive number of seconds") from exc
    if not math.isfinite(value) or value <= 0.0 or value > _MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout must be between 0 and {_MAX_TIMEOUT_SECONDS} seconds, got {value!r}")
    return value


def _validate_repo_root(repo_root: object) -> Path:
    if not isinstance(repo_root, (str, os.PathLike)):
        raise ValueError(f"repo_root must be a string or path-like object, got {type(repo_root).__name__}")
    raw = os.fspath(repo_root)
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ValueError(f"invalid repo_root: {_clean_text(raw)!r}")
    return Path(raw)


def parse_inventory_hosts(data: Mapping[str, Any], group: str = "stayturgid") -> list[str]:
    """Return host names in *group* while preserving inventory order."""

    if not isinstance(data, Mapping):
        raise ValueError(f"inventory data must be a mapping, got {type(data).__name__}")
    if not isinstance(group, str) or not group.strip() or _has_control_chars(group):
        raise ValueError(f"invalid inventory group name: {_clean_text(group)!r}")
    if group not in data:
        raise KeyError(group)
    group_data = data[group]
    if not isinstance(group_data, Mapping):
        raise ValueError(f"inventory group {group!r} must be a mapping, got {type(group_data).__name__}")
    if "hosts" not in group_data:
        raise KeyError("hosts")
    hosts = group_data["hosts"]
    if isinstance(hosts, _NON_COLLECTION_TYPES) or not isinstance(hosts, (Mapping, Sequence)):
        raise ValueError(f"inventory hosts for group {group!r} must be a mapping or sequence")
    raw_hosts: Iterable[object] = hosts.keys() if isinstance(hosts, Mapping) else hosts
    result: list[str] = []
    seen: set[str] = set()
    for entry in raw_hosts:
        host = _validate_host_name(entry)
        if host not in seen:
            seen.add(host)
            result.append(host)
    return result


def inventory_list(repo_root: Path, group: str = "stayturgid", *, timeout: float | None = None) -> dict[str, Any]:
    """Load the selected site's evaluated Ansible inventory.

    *timeout* is unbounded by default, matching every existing caller's
    established behavior (a slow dynamic inventory source can legitimately
    take a while). Pass an explicit bound for a caller on a request path
    that must not hang -- e.g. a web request handler.
    """

    root = _validate_repo_root(repo_root)
    bounded_timeout = _validate_timeout(timeout)
    context = resolve_ansible_context(root)
    require_inventory(context)
    result = subprocess.run(
        ["ansible-inventory", *context.inventory_args(), "--list"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        env=resolved_env(root),
        cwd=root,
        timeout=bounded_timeout,
    )
    stdout = result.stdout or ""
    if len(stdout.encode("utf-8")) > _MAX_INVENTORY_BYTES:
        raise ValueError(f"ansible-inventory output exceeds {_MAX_INVENTORY_BYTES} bytes")
    try:
        parsed = json.loads(stdout)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid ansible-inventory JSON: {_clean_text(exc)}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"ansible-inventory JSON root must be an object, got {type(parsed).__name__}")
    return parsed


def offline_hosts(data: Mapping[str, Any], hosts: Iterable[str]) -> list[str]:
    """Return hosts whose authoritative fleet status is ``offline``."""

    if isinstance(hosts, (*_NON_COLLECTION_TYPES, Mapping)) or not isinstance(hosts, Iterable):
        raise ValueError(f"hosts must be a non-mapping iterable of host names, got {type(hosts).__name__}")
    raw_data: object = data
    if not isinstance(raw_data, Mapping):
        return []
    meta = raw_data.get("_meta")
    if not isinstance(meta, Mapping):
        return []
    hostvars = meta.get("hostvars")
    if not isinstance(hostvars, Mapping):
        return []
    result: list[str] = []
    for host in hosts:
        entry = hostvars.get(host)
        if isinstance(entry, Mapping) and entry.get(FLEET_STATUS_VAR) == "offline":
            result.append(host)
    return result


def resolve_hosts(
    explicit_hosts: Iterable[str],
    *,
    repo_root: Path,
    command_name: str,
) -> list[str]:
    """Resolve default targets, omitting offline inventory hosts.

    Explicit hosts retain deploy_fleet.py's established override contract.
    """

    if isinstance(explicit_hosts, (*_NON_COLLECTION_TYPES, Mapping)) or not isinstance(explicit_hosts, Iterable):
        raise ValueError(
            f"explicit_hosts must be a non-mapping iterable of host names, got {type(explicit_hosts).__name__}"
        )
    explicit_list = list(explicit_hosts)
    if explicit_list:
        return [_validate_host_name(host) for host in explicit_list]
    data = inventory_list(repo_root)
    hosts = parse_inventory_hosts(data)
    skipped = offline_hosts(data, hosts)
    if skipped:
        safe_command = _clean_text(command_name)
        safe_skipped = ", ".join(_clean_text(host) for host in skipped)
        print(
            f"{safe_command}: skipping offline host(s) {safe_skipped} "
            f"({FLEET_STATUS_VAR}: offline) — pass explicitly to override",
            file=sys.stderr,
        )
    skipped_set = set(skipped)
    return [host for host in hosts if host not in skipped_set]
