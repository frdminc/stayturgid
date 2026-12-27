#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_appops
short_description: Idempotent Android appops and runtime permission grants via adb
description:
  - Sets C(cmd appops) modes and grants runtime permissions with C(pm grant) over adb.
  - Skips packages that are not installed when C(skip_missing_packages=true).
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  appops:
    description: List of appops to ensure.
    type: list
    elements: dict
    suboptions:
      package:
        type: str
        required: true
      op:
        type: str
        required: true
      mode:
        type: str
        default: allow
        choices: [allow, ignore, deny, default]
  permissions:
    description: Runtime permissions to grant with C(pm grant).
    type: list
    elements: dict
    suboptions:
      package:
        type: str
        required: true
      permission:
        type: str
        required: true
  skip_missing_packages:
    description: Skip grants when the package is not installed on the device.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Grant Termux overlay and notification permissions (privileged shell)
  stayturgid.android_common.android_appops:
    device: localhost:5555
    appops:
      - package: com.termux.api
        op: WRITE_SETTINGS
        mode: allow
      - package: com.termux
        op: SYSTEM_ALERT_WINDOW
        mode: allow
    permissions:
      - package: com.termux
        permission: android.permission.POST_NOTIFICATIONS
"""

RETURN = r"""
changed:
  description: Whether any grant or appops change was applied.
  type: bool
results:
  description: Per-item outcomes.
  type: list
"""

import ipaddress
import math
import os
import re
import unicodedata

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    appops_get,
    appops_set,
    package_installed,
    parse_appops_mode,
    pm_grant,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    DEFAULT_MAX_LEN as _MAX_DIAGNOSTIC_LEN,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_MAX_DEVICE_LEN = 256
_MAX_NAME_LEN = 255
_MAX_OP_LEN = 128
_MAX_ITEMS = 1024
_MIN_TIMEOUT = 0.001
_MAX_TIMEOUT = 300.0
_MAX_CMD_OUTPUT_CHARS = 2 * 1024 * 1024

_ALLOWED_MODES = frozenset(("allow", "ignore", "deny", "default"))

_USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
_MDNS_DEVICE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?\Z"
)
_DOTTED_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*\Z")
_OP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?::[A-Za-z0-9_]+)?\Z")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")


def _has_forbidden_chars(text):
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code > 0x9F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _validate_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % label)
    return value


def _validate_timeout(value):
    if type(value) not in (int, float):
        raise ValueError("timeout must be a finite int or float")
    if type(value) is int:
        if value <= 0 or value > _MAX_TIMEOUT:
            raise ValueError("timeout out of bounds")
        return float(value)
    if not math.isfinite(value) or value < _MIN_TIMEOUT or value > _MAX_TIMEOUT:
        raise ValueError("timeout must be a finite number in bounds")
    return float(value)


def _validate_device(value):
    if type(value) is not str:
        raise ValueError("device must be a string")
    if not value or len(value) > _MAX_DEVICE_LEN:
        raise ValueError("device length out of bounds")
    if value != value.strip() or value.startswith("-"):
        raise ValueError("invalid device identifier")
    if _has_forbidden_chars(value):
        raise ValueError("device contains forbidden control characters")
    if ".." in value:
        raise ValueError("invalid device identifier")
    if _MDNS_DEVICE_RE.match(value):
        return value
    if ":" in value:
        host, _sep, port = value.rpartition(":")
        if not _PORT_RE.match(port) or int(port) > 65535:
            raise ValueError("invalid device port")
        if host.startswith("[") and host.endswith("]"):
            ipaddress.IPv6Address(host[1:-1])
            return value
        if _HOST_RE.match(host):
            return value
        raise ValueError("invalid device host")
    if _USB_SERIAL_RE.match(value):
        return value
    raise ValueError("invalid device identifier")


def _validate_package(value):
    if type(value) is not str:
        raise ValueError("package must be a string")
    if not value or len(value) > _MAX_NAME_LEN or value.startswith("-"):
        raise ValueError("invalid package name")
    if _has_forbidden_chars(value) or not _DOTTED_NAME_RE.match(value):
        raise ValueError("invalid package name")
    return value


def _validate_op(value):
    if type(value) is not str:
        raise ValueError("op must be a string")
    if not value or len(value) > _MAX_OP_LEN or value.startswith("-"):
        raise ValueError("invalid appops op")
    if _has_forbidden_chars(value) or not _OP_NAME_RE.match(value):
        raise ValueError("invalid appops op")
    return value


def _validate_mode(value):
    if type(value) is not str or value not in _ALLOWED_MODES:
        raise ValueError("invalid appops mode")
    return value


def _validate_permission(value):
    if type(value) is not str:
        raise ValueError("permission must be a string")
    if not value or len(value) > _MAX_NAME_LEN or value.startswith("-"):
        raise ValueError("invalid permission name")
    if _has_forbidden_chars(value) or not _DOTTED_NAME_RE.match(value):
        raise ValueError("invalid permission name")
    return value


def _validate_appops(items):
    if items is None:
        return []
    if type(items) not in (list, tuple) or len(items) > _MAX_ITEMS:
        raise ValueError("appops must be a bounded list")
    validated = []
    for item in items:
        if type(item) is not dict:
            raise ValueError("appops entry must be a dict")
        validated.append(
            dict(
                package=_validate_package(item.get("package")),
                op=_validate_op(item.get("op")),
                mode=_validate_mode(item.get("mode", "allow") if "mode" in item else "allow"),
            )
        )
    return validated


def _validate_permissions(items):
    if items is None:
        return []
    if type(items) not in (list, tuple) or len(items) > _MAX_ITEMS:
        raise ValueError("permissions must be a bounded list")
    validated = []
    for item in items:
        if type(item) is not dict:
            raise ValueError("permissions entry must be a dict")
        validated.append(
            dict(
                package=_validate_package(item.get("package")),
                permission=_validate_permission(item.get("permission")),
            )
        )
    return validated


def _coerce_output(value):
    if type(value) is str:
        return value[:_MAX_CMD_OUTPUT_CHARS] if len(value) > _MAX_CMD_OUTPUT_CHARS else value
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value[:_MAX_CMD_OUTPUT_CHARS]) if len(value) > _MAX_CMD_OUTPUT_CHARS else bytes(value)
        return raw.decode("utf-8", errors="replace")
    return ""


def _make_safe_runner(run_command, timeout=DEFAULT_FAST_TIMEOUT, capture=None):
    validated = _validate_timeout(timeout)
    timeout_int = max(1, min(int(_MAX_TIMEOUT), math.ceil(validated)))

    def _safe_run(cmd):
        if type(cmd) not in (list, tuple) or not cmd:
            return 1, "", "invalid command argv"
        exec_cmd = []
        for arg in cmd:
            if type(arg) is not str or _has_forbidden_chars(arg):
                return 1, "", "invalid command argument"
            exec_cmd.append(arg)
        if len(exec_cmd) >= 3 and os.path.basename(exec_cmd[0]) == "timeout" and _ASCII_DIGITS_RE.match(exec_cmd[1]):
            if len(exec_cmd[1]) > 6 or int(exec_cmd[1]) <= 0 or timeout_int != int(DEFAULT_FAST_TIMEOUT):
                exec_cmd[1] = str(timeout_int)
        result = run_command(exec_cmd)
        if type(result) not in (tuple, list) or len(result) != 3:
            return 1, "", "invalid command result"
        rc, out, err = result
        if type(rc) is not int:
            return 1, "", "invalid command return code"
        out_str = _coerce_output(out)
        err_str = _coerce_output(err)
        if capture is not None:
            capture["out"] = out_str
            capture["err"] = err_str
        return rc, out_str, err_str

    return _safe_run


def _sanitize_diagnostic(text, max_len=_MAX_DIAGNOSTIC_LEN):
    """Delegate ANSI/control stripping and secret redaction to diag_redact."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def ensure_appop(run_command, device, package, op, mode, check_mode, timeout=DEFAULT_FAST_TIMEOUT):
    device = _validate_device(device)
    package = _validate_package(package)
    op = _validate_op(op)
    mode = _validate_mode(mode)
    check_mode = _validate_bool(check_mode, "check_mode")
    runner = _make_safe_runner(run_command, timeout=timeout)
    rc, out, _err = appops_get(runner, device, package, op)
    current = parse_appops_mode(out if type(rc) is int and rc == 0 else "")
    if current == mode:
        return False, "already"
    if check_mode:
        return True, "would_set"
    rc, _out, err = appops_set(runner, device, package, op, mode)
    if type(rc) is int and rc == 0:
        return True, "set"
    return False, _sanitize_diagnostic(err) or "failed"


def ensure_permission(run_command, device, package, permission, check_mode, timeout=DEFAULT_FAST_TIMEOUT):
    device = _validate_device(device)
    package = _validate_package(package)
    permission = _validate_permission(permission)
    check_mode = _validate_bool(check_mode, "check_mode")
    capture = {}
    runner = _make_safe_runner(run_command, timeout=timeout, capture=capture)
    if check_mode:
        return True, "would_grant"
    changed, status = pm_grant(runner, device, package, permission)
    item_changed = changed is True
    if status in ("already", "not_requested", "granted"):
        return item_changed, status
    # Preserve original casing from the command output so case-sensitive token prefixes redact.
    if capture:
        raw_combined = "\n".join(part for part in (capture.get("out", ""), capture.get("err", "")) if part)
        return item_changed, _sanitize_diagnostic(raw_combined) or "failed"
    return item_changed, _sanitize_diagnostic(status) or "failed"


def main():
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            appops=dict(
                type="list",
                elements="dict",
                options=dict(
                    package=dict(type="str", required=True),
                    op=dict(type="str", required=True),
                    mode=dict(
                        type="str",
                        default="allow",
                        choices=["allow", "ignore", "deny", "default"],
                    ),
                ),
            ),
            permissions=dict(
                type="list",
                elements="dict",
                options=dict(
                    package=dict(type="str", required=True),
                    permission=dict(type="str", required=True),
                ),
            ),
            skip_missing_packages=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        connect = _validate_bool(module.params["connect"], "connect")
        skip_missing = _validate_bool(module.params["skip_missing_packages"], "skip_missing_packages")
        appops = _validate_appops(module.params["appops"])
        permissions = _validate_permissions(module.params["permissions"])
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diagnostic(str(exc)) or "invalid module parameters")
        return

    runner = _make_safe_runner(module.run_command, timeout=DEFAULT_FAST_TIMEOUT)
    results = []
    changed = False

    if connect and not module.check_mode:
        try:
            adb_connect(runner, device, timeout=int(DEFAULT_FAST_TIMEOUT))
        except (OSError, ValueError, TypeError) as exc:
            module.fail_json(msg=_sanitize_diagnostic(str(exc)) or "adb connect failed")
            return

    for item in appops:
        pkg = item["package"]
        if skip_missing and not package_installed(runner, device, pkg):
            results.append(dict(kind="appops", package=pkg, op=item["op"], status="skipped"))
            continue
        item_changed, status = ensure_appop(
            module.run_command,
            device,
            pkg,
            item["op"],
            item["mode"],
            module.check_mode,
        )
        changed = changed or item_changed
        results.append(dict(kind="appops", package=pkg, op=item["op"], status=status))

    for item in permissions:
        pkg = item["package"]
        perm = item["permission"]
        if skip_missing and not package_installed(runner, device, pkg):
            results.append(dict(kind="permission", package=pkg, permission=perm, status="skipped"))
            continue
        item_changed, status = ensure_permission(module.run_command, device, pkg, perm, module.check_mode)
        changed = changed or item_changed
        results.append(dict(kind="permission", package=pkg, permission=perm, status=status))

    module.exit_json(changed=changed, results=results)


if __name__ == "__main__":
    main()
