from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from control.lib.ansible_context import resolve_ansible_context, resolved_env
from control.lib.site_logging import WARNING, log

REPO_ROOT = Path(__file__).resolve().parents[2]
LOG_NAME = "firerpa-fleet.log"
_MAX_INVENTORY_BYTES = 16 * 1024 * 1024
_DEFAULT_PORT = 65000
_DEFAULT_CERT_PATH = "/data/local/tmp/firerpa/server/lamda.pem"
_MAX_LOG_LEN = 500


def _has_control_chars(text: str) -> bool:
    return any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in text)


def _sanitize_log(value: object, max_len: int = _MAX_LOG_LEN) -> str:
    raw = str(value)
    cleaned = "".join(
        " " if c in ("\r", "\n", "\t") else c
        for c in raw
        if c in ("\r", "\n", "\t") or not (ord(c) < 32 or 0x7F <= ord(c) <= 0x9F)
    )
    return cleaned[:max_len]


def _log(level: int, msg: str) -> None:
    # get_fleet() can run inside the MCP server's stdio transport, where
    # stdout is the JSON-RPC protocol channel — never print diagnostics
    # there, the log file is the only sink.
    log(LOG_NAME, level, _sanitize_log(msg))


@dataclass(frozen=True)
class FirerpaTarget:
    """Inventory-derived FIRERPA policy for one Android host."""

    alias: str
    ip: str
    usb_serial: str = ""
    enabled: bool = True
    runtime_status: str = "supported"
    recovery_mode: str = "none"
    port: int = _DEFAULT_PORT
    certificate_device_path: str = _DEFAULT_CERT_PATH


def _valid_endpoint_token(value: object) -> str | None:
    if not isinstance(value, str) or _has_control_chars(value):
        return None
    token = value.strip()
    if not token or any(c.isspace() for c in token) or token.startswith("-") or "://" in token:
        return None
    return token


def _as_port(value: object, default: int = _DEFAULT_PORT) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 1 <= value <= 65535 else None
    if isinstance(value, str):
        if _has_control_chars(value):
            return None
        s = value.strip()
        if not s or len(s) > 5 or not (s.isascii() and s.isdigit()):
            return None
        port = int(s)
        return port if 1 <= port <= 65535 else None
    return None


def _as_text_field(value: object, default: str, *, allow_empty: bool = True) -> str | None:
    if value is None:
        return default
    if not isinstance(value, str) or _has_control_chars(value):
        return None
    text = value.strip()
    if not allow_empty and not text:
        return None
    return text


def _as_bool(value: object, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return default


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> NoReturn:
    raise ValueError(f"non-finite JSON constant: {token}")


def get_fleet() -> list[FirerpaTarget]:
    try:
        context = resolve_ansible_context(REPO_ROOT)
        env = resolved_env(REPO_ROOT)
        inventory_args = context.inventory_args()
    except (OSError, ValueError, RuntimeError) as e:
        _log(WARNING, f"Failed to resolve ansible context: {e}")
        return []

    try:
        result = subprocess.run(
            ["ansible-inventory", "--list", *inventory_args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        _log(WARNING, "Failed to resolve inventory: ansible-inventory timed out after 30s")
        return []
    except (OSError, ValueError) as e:
        _log(WARNING, f"Failed to resolve inventory: {e}")
        return []

    if result.returncode != 0:
        _log(WARNING, "Failed to resolve inventory: " + _sanitize_log(result.stderr))
        return []

    stdout: object = result.stdout
    if not isinstance(stdout, str):
        _log(WARNING, "Failed to decode inventory JSON: stdout is not a string")
        return []
    if len(stdout) > _MAX_INVENTORY_BYTES or len(stdout.encode("utf-8", errors="replace")) > _MAX_INVENTORY_BYTES:
        _log(WARNING, f"Failed to resolve inventory: output exceeds {_MAX_INVENTORY_BYTES} bytes")
        return []

    try:
        inv = json.loads(
            stdout,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
        )
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as e:
        _log(WARNING, f"Failed to decode inventory JSON: {e}")
        return []

    if not isinstance(inv, dict):
        _log(WARNING, "Failed to decode inventory JSON: root value is not a mapping")
        return []

    stayturgid_group = inv.get("stayturgid")
    if not isinstance(stayturgid_group, dict):
        return []

    raw_group_hosts = stayturgid_group.get("hosts")
    raw_hosts: list[object] = []
    if isinstance(raw_group_hosts, list) and raw_group_hosts:
        raw_hosts.extend(raw_group_hosts)
    else:
        # Fallback to children of stayturgid if it's a group of groups
        children = stayturgid_group.get("children")
        if isinstance(children, list):
            for child_group in children:
                if not isinstance(child_group, str):
                    continue
                child_data = inv.get(child_group)
                if not isinstance(child_data, dict):
                    continue
                child_hosts = child_data.get("hosts")
                if isinstance(child_hosts, list):
                    raw_hosts.extend(child_hosts)

    hosts: list[str] = []
    seen_raw: set[str] = set()
    for item in raw_hosts:
        if not isinstance(item, str):
            _log(WARNING, f"Skipping non-string host entry in inventory: {type(item).__name__}")
            continue
        if item not in seen_raw:
            seen_raw.add(item)
            hosts.append(item)

    meta = inv.get("_meta")
    raw_hostvars = meta.get("hostvars") if isinstance(meta, dict) else None
    hostvars = raw_hostvars if isinstance(raw_hostvars, dict) else {}

    fleet: list[FirerpaTarget] = []
    seen_aliases: set[str] = set()
    for host in hosts:
        alias = _valid_endpoint_token(host)
        if alias is None:
            _log(WARNING, f"Skipping invalid host alias in inventory: {host!r}")
            continue
        if alias in seen_aliases:
            continue
        seen_aliases.add(alias)

        variables = hostvars[host] if host in hostvars else hostvars.get(alias, {})
        if variables is None:
            variables = {}
        elif not isinstance(variables, dict):
            _log(WARNING, f"Skipping host {alias}: hostvars entry is not a mapping")
            continue

        raw_ip = variables.get("ansible_host")
        if raw_ip is None:
            continue
        ip = _valid_endpoint_token(raw_ip)
        if ip is None:
            _log(WARNING, f"Skipping host {alias}: invalid ansible_host")
            continue

        port = _as_port(variables.get("firerpa_port"), _DEFAULT_PORT)
        if port is None:
            _log(WARNING, f"Skipping host {alias}: invalid firerpa_port")
            continue

        usb_serial = _as_text_field(variables.get("device_usb_serial"), "", allow_empty=True)
        runtime_status = _as_text_field(variables.get("firerpa_runtime_status"), "supported", allow_empty=False)
        recovery_mode = _as_text_field(variables.get("firerpa_recovery_mode"), "none", allow_empty=False)
        cert_path = _as_text_field(
            variables.get("firerpa_certificate_device_path"),
            _DEFAULT_CERT_PATH,
            allow_empty=False,
        )
        if usb_serial is None or runtime_status is None or recovery_mode is None or cert_path is None:
            _log(WARNING, f"Skipping host {alias}: invalid FIRERPA text field in hostvars")
            continue

        fleet.append(
            FirerpaTarget(
                alias=alias,
                ip=ip,
                usb_serial=usb_serial,
                enabled=_as_bool(variables.get("firerpa_enabled"), True),
                runtime_status=runtime_status,
                recovery_mode=recovery_mode,
                port=port,
                certificate_device_path=cert_path,
            )
        )

    return fleet
