#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_a11y_services
short_description: Read and report enabled_accessibility_services via adb
description:
  - Detection-only — no automatic writes or merge-repair.
  - Reads the current accessibility services list.
options:
  device:
    description: ADB serial or C(host:5555).
    type: str
    required: true
  connect:
    description: Run C(adb connect) for wireless targets.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Report accessibility services for oneui-device
  stayturgid.android_common.android_a11y_services:
    device: "{{ lookup('stayturgid.android_common.adb_device', 'oneui-device') }}"
"""

RETURN = r"""
services:
  type: str
services_count:
  type: int
"""


import ipaddress
import re
import subprocess
from collections.abc import Callable, Sequence
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils import (
    a11y_services_util as a11y,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils import (
    adb_shell,
    diag_redact,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_REDACTED: str = diag_redact.REDACTED
_shared_sanitize_diagnostic: Callable[..., str] = diag_redact.sanitize_diagnostic
_MAX_DEVICE_LEN = 255
_MAX_SERVICE_LEN = 512
_MAX_DIAG_LEN = 2048
_MAX_OUTPUT_LEN = 65536
_ADB_TIMEOUT = adb_shell.DEFAULT_FAST_TIMEOUT
_SETTINGS_GET_CMD = "settings get secure enabled_accessibility_services"

_DEVICE_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_DEVICE_MDNS_SPACED_RE = re.compile(r"^adb-[A-Za-z0-9][A-Za-z0-9._-]* \([1-9][0-9]{0,2}\)\._adb-tls-connect\._tcp$")
_DEVICE_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*):([1-9][0-9]{0,4})$")
_DEVICE_IPV6_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:([1-9][0-9]{0,4})$")
_IPV4_LIKE_RE = re.compile(r"^[0-9.]+$")
_SERVICE_COMPONENT_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+/(?:\.[A-Za-z0-9_$]+|[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_$]+)+)$"
)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]+")


def _sanitize_diagnostic(
    value: Any,
    max_len: int | None = _MAX_DIAG_LEN,
    *,
    single_line: bool = False,
) -> str:
    """Delegate terminal/control/bidi stripping and secret redaction to diag_redact."""
    if max_len is not None and max_len <= 0:
        return ""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=single_line)


def _validate_device(device: Any) -> str:
    if not isinstance(device, str):
        raise ValueError("device must be a string")
    if not device:
        raise ValueError("device must not be empty")
    if len(device) > _MAX_DEVICE_LEN:
        raise ValueError("device exceeds maximum length")
    if _CTRL_RE.search(device) or "\r" in device or "\n" in device or "\t" in device:
        raise ValueError("device must not contain control characters")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if device.startswith(".") or ".." in device:
        raise ValueError("device must not contain leading '.' or '..'")

    if _DEVICE_SERIAL_RE.fullmatch(device):
        return device
    if _DEVICE_MDNS_SPACED_RE.fullmatch(device):
        return device

    hp_match = _DEVICE_HOST_PORT_RE.fullmatch(device)
    if hp_match:
        host, port_str = hp_match.group(1), hp_match.group(2)
        if ".." in host or host.startswith(".") or host.endswith("."):
            raise ValueError("invalid device host format")
        if _IPV4_LIKE_RE.fullmatch(host):
            try:
                ipaddress.IPv4Address(host)
            except ValueError as exc:
                raise ValueError("invalid device IPv4 address") from exc
        port = int(port_str)
        if port < 1 or port > 65535:
            raise ValueError("device port must be between 1 and 65535")
        return device

    v6_match = _DEVICE_IPV6_PORT_RE.fullmatch(device)
    if v6_match:
        host, port_str = v6_match.group(1), v6_match.group(2)
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("invalid device IPv6 address") from exc
        port = int(port_str)
        if port < 1 or port > 65535:
            raise ValueError("device port must be between 1 and 65535")
        return device

    raise ValueError("invalid device target format")


def _validate_connect(connect: Any) -> bool:
    if not isinstance(connect, bool):
        raise ValueError("connect must be a boolean")
    return connect


def _coerce_stream(stream: Any, name: str) -> str:
    if stream is None:
        return ""
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    if isinstance(stream, str):
        return stream
    raise TypeError(f"command runner returned invalid {name} type: {type(stream).__name__}")


def _normalize_cmd_result(result: Any) -> tuple[int, str, str]:
    if not isinstance(result, (tuple, list)) or len(result) != 3:
        raise TypeError("command runner must return a (rc, stdout, stderr) 3-tuple")
    rc, out, err = result
    if isinstance(rc, bool) or not isinstance(rc, int):
        raise TypeError(f"command runner returned invalid rc type: {type(rc).__name__}")
    return rc, _coerce_stream(out, "stdout"), _coerce_stream(err, "stderr")


def _validate_argv(cmd: Any) -> list[str]:
    if not isinstance(cmd, Sequence) or isinstance(cmd, (str, bytes)):
        raise TypeError("command must be a sequence of string arguments")
    argv: list[str] = []
    for item in cmd:
        if not isinstance(item, str):
            raise TypeError("command arguments must be strings")
        if "\x00" in item:
            raise ValueError("command arguments must not contain NUL bytes")
        argv.append(item)
    if not argv or not argv[0]:
        raise ValueError("command must be non-empty")
    return argv


def _make_safe_runner(module: AnsibleModule) -> Callable[[Sequence[str]], tuple[int, str, str]]:
    def _run(cmd: Sequence[str]) -> tuple[int, str, str]:
        argv = _validate_argv(cmd)
        result = module.run_command(argv, use_unsafe_shell=False)
        return _normalize_cmd_result(result)

    return _run


def _filter_valid_services(raw_services: list[str]) -> list[str]:
    valid: list[str] = []
    for svc in raw_services:
        if len(svc) > _MAX_SERVICE_LEN or ".." in svc:
            continue
        if _SERVICE_COMPONENT_RE.fullmatch(svc):
            valid.append(svc)
    return valid


def _read_services(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
) -> tuple[int, str, str]:
    valid_device = _validate_device(device)

    def _checked_run(cmd: Sequence[str]) -> tuple[int, str, str]:
        argv = _validate_argv(cmd)
        return _normalize_cmd_result(run_command(argv))

    rc, out, err = adb_shell.adb_shell(
        _checked_run,
        valid_device,
        _SETTINGS_GET_CMD,
        timeout=_ADB_TIMEOUT,
    )
    sanitized_out = _sanitize_diagnostic(out, max_len=_MAX_OUTPUT_LEN)
    sanitized_err = _sanitize_diagnostic(err, max_len=_MAX_DIAG_LEN)
    return rc, sanitized_out, sanitized_err


def settings_get(
    run_command: Callable[[Sequence[str]], Any],
    device: str,
) -> str:
    rc, out, _err = _read_services(run_command, device)
    if rc != 0:
        return ""
    return a11y.normalize_value(out)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params.get("device"))
        connect = _validate_connect(module.params.get("connect"))
    except (ValueError, TypeError) as exc:
        module.fail_json(msg=_sanitize_diagnostic(f"invalid parameters: {exc}"))
        return

    safe_run = _make_safe_runner(module)

    try:
        if connect:
            adb_shell.adb_connect(safe_run, device, timeout=_ADB_TIMEOUT)
        rc, out, err = _read_services(safe_run, device)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        module.fail_json(msg=_sanitize_diagnostic(f"adb command failed: {type(exc).__name__}: {exc}"))
        return

    # Fail loudly on non-zero rc (e.g. offline device or timeout rc=124) instead
    # of silently reporting zero enabled services.
    if rc != 0:
        detail = err or out or "unknown error"
        module.fail_json(
            msg=_sanitize_diagnostic(f"failed to read enabled_accessibility_services (rc={rc}): {detail}"),
            rc=rc,
        )
        return

    # Intentionally preserve the sanitized raw setting value in `services` for
    # compatibility and diagnostics while restricting `services_list` and
    # `services_count` to strictly validated Android component names.
    live = a11y.normalize_value(out)
    services = _filter_valid_services(a11y.parse_services(live))

    module.exit_json(
        services=live,
        services_count=len(services),
        services_list=services,
    )


if __name__ == "__main__":
    main()
