#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: shizuku_grant
short_description: Grant Shizuku API access to an app via the privileged adb shell
description:
  - Grants C(moe.shizuku.manager.permission.API_V23) with C(pm grant), then forces
    a Shizuku server restart (only if one is already running) so the grant takes
    effect immediately.
  - Runs on the control node against an adb target with a privileged shell
    (Shizuku adbd, uid 2000).
  - >-
    Historically this module also hand-patched Shizuku's C(shizuku.json)
    authorization file directly. That file's per-app C(flags) are only ever a
    cache reconciled from the real C(pm grant)/C(pm revoke) state at Shizuku
    server *startup* (see C(ShizukuConfigManager)'s constructor upstream) --
    editing it directly, or restarting without first fixing the underlying
    C(pm) grant, has no effect on an already-running server. This module no
    longer touches that file at all; C(pm grant) plus a conditional restart is
    both simpler and is the mechanism actually verified to work end-to-end.
options:
  device:
    description: ADB device serial or C(host:5555) target with privileged shell.
    type: str
    required: true
  package:
    description: App package to authorize (e.g. org.stayturgid.agent, com.termux).
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Grant Shizuku to Neo Store
  stayturgid.android_common.shizuku_grant:
    device: "{{ adb_target }}"
    package: com.machiav3lli.fdroid
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: True when the permission was not already granted (a grant + restart happened).
  type: bool
uid:
  description: Resolved app uid.
  type: str
restarted:
  description: True when a Shizuku server restart was attempted as part of this run.
  type: bool
"""

import ipaddress
import math
import re
import shlex
import unicodedata
from typing import Any, Callable, List, Optional, Tuple

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    permission_granted,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    REDACTED as _SHARED_REDACTED,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.android_common.plugins.module_utils.shizuku import (
    SHIZUKU_PERMISSION,
    parse_uid,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.shizuku_lifecycle import (
    _NATIVE_START,
    restart_shizuku_if_running,
)

REDACTED = _SHARED_REDACTED
TRUNCATED_SUFFIX = "...[truncated]"

MAX_DEVICE_LENGTH = 260
MAX_PACKAGE_LENGTH = 255
MAX_PERMISSION_LENGTH = 255
MAX_UID_LENGTH = 10
MAX_UID_VALUE = 2_147_483_647
MAX_APK_PATH_LENGTH = 512
MAX_TIMEOUT_SECONDS = 600
MAX_ARGV_LEN = 16
MAX_ARG_CHARS = 4096
MAX_COMMAND_OUTPUT_BYTES = 1024 * 1024
MAX_DIAGNOSTIC_CHARS = 2048
OVERSIZED_OUTPUT_MESSAGE = "<output omitted: exceeds %d-byte limit>" % MAX_COMMAND_OUTPUT_BYTES

_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_NUMERIC_DOTTED_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_MDNS_DEVICE_RE = re.compile(
    r"^adb-[A-Za-z0-9._-]{1,128}(?: \([0-9]{1,6}\))?\._adb-tls-(?:connect|pairing)\._tcp(?:\.local)?\.?$"
)
_ANDROID_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_APK_SEGMENT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~=+@-")
_TIMEOUT_ARG_RE = re.compile(r"^[1-9][0-9]{0,4}$")


# ---------------------------------------------------------------------------
# Strict Input & Runtime Validators
# ---------------------------------------------------------------------------


def _contains_unsafe_control(value: str) -> bool:
    """True when value contains NUL, ASCII C0/DEL (incl. tab/LF/CR), C1, or Cc/Cf/Cs/Zl/Zp."""
    for ch in value:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0x80 and unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            return True
    return False


def _validate_exact_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % name)
    return value


def _validate_timeout(timeout: Any) -> int:
    """Validate finite bounded int/float timeout, rejecting bool/NaN/inf/huge values."""
    if type(timeout) is int:
        if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be in range 1..%d" % MAX_TIMEOUT_SECONDS)
        return timeout
    if type(timeout) is float:
        if not math.isfinite(timeout) or timeout <= 0.0 or timeout > float(MAX_TIMEOUT_SECONDS):
            raise ValueError("timeout must be a finite number in range (0, %d]" % MAX_TIMEOUT_SECONDS)
        return max(1, math.ceil(timeout))
    raise ValueError("timeout must be an exact int or float")


def _validate_device(device: Any) -> str:
    """Validate an ADB target: USB serial, host:port, [ipv6]:port, or Android mDNS id."""
    if type(device) is not str:
        raise ValueError("device must be a string")
    if not device or len(device) > MAX_DEVICE_LENGTH:
        raise ValueError("device must be a non-empty string of at most %d chars" % MAX_DEVICE_LENGTH)
    if device != device.strip():
        raise ValueError("device must not have leading or trailing whitespace")
    if _contains_unsafe_control(device):
        raise ValueError("device contains unsafe control characters")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in device:
        raise ValueError("device must not contain '..'")

    if _MDNS_DEVICE_RE.fullmatch(device):
        return device

    if device.startswith("["):
        sep = device.find("]:")
        if sep <= 1:
            raise ValueError("device IPv6 target must use [ipv6]:port format")
        host_part = device[1:sep]
        port_part = device[sep + 2 :]
        if "%" in host_part or not _PORT_RE.fullmatch(port_part):
            raise ValueError("device IPv6 target has invalid host or port")
        port = int(port_part)
        if port < 1 or port > 65535:
            raise ValueError("device port must be in range 1..65535")
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ValueError("device IPv6 address is invalid") from exc
        return device

    if ":" in device:
        parts = device.split(":")
        if len(parts) != 2:
            raise ValueError("device target must use host:port format")
        host_part, port_part = parts
        host_without_dot = host_part[:-1] if host_part.endswith(".") else host_part
        if not host_without_dot or len(host_without_dot) > 253 or not _PORT_RE.fullmatch(port_part):
            raise ValueError("device host:port is invalid")
        port = int(port_part)
        if port < 1 or port > 65535:
            raise ValueError("device port must be in range 1..65535")
        if _NUMERIC_DOTTED_RE.fullmatch(host_without_dot):
            try:
                ipaddress.IPv4Address(host_part)
            except ValueError as exc:
                raise ValueError("device IPv4 address is invalid") from exc
            return device
        if not _HOSTNAME_RE.fullmatch(host_part):
            raise ValueError("device hostname is invalid")
        return device

    if _USB_SERIAL_RE.fullmatch(device):
        return device

    raise ValueError("device format is invalid")


def _validate_android_identifier(value: Any, name: str, max_len: int) -> str:
    if type(value) is not str:
        raise ValueError("%s must be a string" % name)
    if not value or len(value) > max_len:
        raise ValueError("%s must be a non-empty string of at most %d chars" % (name, max_len))
    if _contains_unsafe_control(value):
        raise ValueError("%s contains unsafe control characters" % name)
    if value.startswith("-") or ".." in value:
        raise ValueError("%s is invalid" % name)
    if not _ANDROID_IDENT_RE.fullmatch(value):
        raise ValueError("%s must be a valid dotted Android identifier" % name)
    return value


def _validate_package(package: Any) -> str:
    return _validate_android_identifier(package, "package", MAX_PACKAGE_LENGTH)


def _validate_permission(permission: Any) -> str:
    return _validate_android_identifier(permission, "permission", MAX_PERMISSION_LENGTH)


def _validate_apk_components(value: str, label: str, *, require_apk_suffix: bool = False) -> None:
    """Validate an absolute APK file or directory path in linear time with no regex backtracking."""
    if not value.startswith("/"):
        raise ValueError("%s contains disallowed characters" % label)
    segments = value[1:].split("/")
    if any(not seg or seg == ".." for seg in segments):
        raise ValueError("%s contains unsafe path segments" % label)
    for seg in segments:
        if any(ch not in _APK_SEGMENT_CHARS for ch in seg):
            raise ValueError("%s contains disallowed characters" % label)
    if require_apk_suffix and (not segments[-1].endswith(".apk") or len(segments[-1]) <= 4):
        raise ValueError("%s contains disallowed characters" % label)


def _validate_apk_path(path: Any) -> str:
    if type(path) is not str:
        raise ValueError("apk path must be a string")
    if not path or len(path) > MAX_APK_PATH_LENGTH or _contains_unsafe_control(path):
        raise ValueError("apk path is invalid")
    _validate_apk_components(path, "apk path", require_apk_suffix=True)
    return path


def _validate_apk_dir(apkdir: str) -> str:
    if type(apkdir) is not str:
        raise ValueError("apk dir must be a string")
    candidate = apkdir
    if len(candidate) >= 2 and candidate[0] == "'" and candidate[-1] == "'":
        candidate = candidate[1:-1]
        if "'" in candidate:
            raise ValueError("apk dir has unsafe quoting")
    if not candidate or len(candidate) > MAX_APK_PATH_LENGTH or _contains_unsafe_control(candidate):
        raise ValueError("apk dir is invalid")
    _validate_apk_components(candidate, "apk dir", require_apk_suffix=False)
    return candidate


def _extract_package_uid(pm_output: str, pkg: str) -> Optional[str]:
    """Extract the exact package UID from `pm list packages -U <pkg>` output."""
    if type(pm_output) is not str or not pm_output:
        return None
    target_prefix = "package:" + pkg
    for raw_line in pm_output.replace("\r", "").splitlines():
        parts = raw_line.strip().split()
        if not parts or parts[0] != target_prefix:
            continue
        uid = parse_uid(raw_line)
        if type(uid) is str and 1 <= len(uid) <= MAX_UID_LENGTH and uid.isascii() and uid.isdigit():
            if int(uid) <= MAX_UID_VALUE:
                return uid
    return None


def _coerce_bounded_output(value: Any, name: str) -> str:
    """Coerce run_command output, withholding oversized payloads instead of slicing before redaction."""
    if value is None:
        return ""
    if type(value) is str:
        if len(value) > MAX_COMMAND_OUTPUT_BYTES:
            return OVERSIZED_OUTPUT_MESSAGE
        return value
    if type(value) is bytes:
        if len(value) > MAX_COMMAND_OUTPUT_BYTES:
            return OVERSIZED_OUTPUT_MESSAGE
        return value.decode("utf-8", errors="replace")
    raise ValueError("run_command %s must be str, bytes, or None" % name)


# ---------------------------------------------------------------------------
# Diagnostic Sanitizer (delegated to shared stayturgid.android_common.diag_redact)
# ---------------------------------------------------------------------------


def sanitize_diagnostic(text: Any) -> str:
    """Delegate diagnostic sanitization and secret redaction to shared diag_redact."""
    if type(text) is bytes:
        if len(text) > MAX_COMMAND_OUTPUT_BYTES:
            return OVERSIZED_OUTPUT_MESSAGE
        bounded: Any = text
    elif type(text) is bytearray:
        if len(text) > MAX_COMMAND_OUTPUT_BYTES:
            return OVERSIZED_OUTPUT_MESSAGE
        bounded = bytes(text)
    elif type(text) is memoryview:
        try:
            if text.nbytes > MAX_COMMAND_OUTPUT_BYTES:
                return OVERSIZED_OUTPUT_MESSAGE
            bounded = text.tobytes()
        except (ValueError, TypeError, BufferError):
            return "<unprintable>"
    elif type(text) is str:
        if len(text) > MAX_COMMAND_OUTPUT_BYTES:
            return OVERSIZED_OUTPUT_MESSAGE
        bounded = text
    else:
        bounded = text
    return _shared_sanitize_diagnostic(bounded, max_len=None, single_line=False)


def format_diagnostic(text: Any, max_chars: int = MAX_DIAGNOSTIC_CHARS) -> str:
    """Sanitize diagnostic output BEFORE truncating to `max_chars`."""
    if type(max_chars) is not int or max_chars < len(TRUNCATED_SUFFIX) + 1:
        raise ValueError("max_chars must be an int greater than %d" % len(TRUNCATED_SUFFIX))
    sanitized = sanitize_diagnostic(text).strip()
    if len(sanitized) <= max_chars:
        return sanitized
    cutoff = max_chars - len(TRUNCATED_SUFFIX)
    # Avoid slicing through the middle of a `[REDACTED]` marker.
    marker_start = sanitized.rfind(
        REDACTED,
        max(0, cutoff - len(REDACTED) + 1),
        min(len(sanitized), cutoff + len(REDACTED) - 1),
    )
    if marker_start != -1 and marker_start < cutoff < marker_start + len(REDACTED):
        cutoff = marker_start
    return sanitized[:cutoff].rstrip() + TRUNCATED_SUFFIX


# ---------------------------------------------------------------------------
# Guarded Subprocess / AnsibleModule.run_command Execution
# ---------------------------------------------------------------------------


def _validate_guarded_argv(cmd: Any, expected_device: str) -> Tuple[List[str], List[str]]:
    """Validate list argv (`shell=False`) and return (full_argv, adb_argv)."""
    if type(cmd) is not list and type(cmd) is not tuple:
        raise ValueError("run_command argv must be a list or tuple")
    if not cmd or len(cmd) > MAX_ARGV_LEN:
        raise ValueError("run_command argv length out of bounds")

    argv: List[str] = []
    for arg in cmd:
        if type(arg) is not str:
            raise ValueError("run_command argv elements must be exact str")
        if len(arg) > MAX_ARG_CHARS:
            raise ValueError("run_command argv element exceeds max length")
        if _contains_unsafe_control(arg):
            raise ValueError("run_command argv element contains unsafe control characters")
        argv.append(arg)

    adb_argv = argv
    first = argv[0]
    if first == "timeout" or (first.startswith("/") and first.rsplit("/", 1)[-1] == "timeout"):
        if ".." in first.split("/") or "//" in first:
            raise ValueError("timeout executable path is invalid")
        if len(argv) < 3 or not _TIMEOUT_ARG_RE.fullmatch(argv[1]):
            raise ValueError("timeout wrapper argument is invalid")
        t_val = int(argv[1])
        if t_val < 1 or t_val > MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout wrapper value out of bounds")
        adb_argv = argv[2:]

    if len(adb_argv) < 3 or adb_argv[0] != "adb":
        raise ValueError("unexpected command executable; expected adb")

    if len(adb_argv) == 3 and adb_argv[1] == "connect" and adb_argv[2] == expected_device:
        return argv, adb_argv

    if (
        len(adb_argv) == 5
        and adb_argv[1] == "-s"
        and adb_argv[2] == expected_device
        and adb_argv[3] == "shell"
        and bool(adb_argv[4])
    ):
        shell_cmd = adb_argv[4]
        if shell_cmd.startswith("d=") and "libshizuku.so" in shell_cmd:
            if ";" not in shell_cmd:
                raise ValueError("unexpected shizuku native start command")
            apk_part, rest = shell_cmd[2:].split(";", 1)
            _validate_apk_dir(apk_part)
            expected_rest = _NATIVE_START.split(";", 1)[1]
            if rest != expected_rest:
                raise ValueError("unexpected shizuku native start command body")
        return argv, adb_argv

    raise ValueError("unexpected adb command shape")


def _filter_pm_path_output(out: str) -> Tuple[bool, str]:
    """Validate APK paths returned by `pm path` before `shizuku_lifecycle` can interpolate them."""
    safe_lines: List[str] = []
    saw_package = False
    for raw_line in out.replace("\r", "").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("package:"):
            saw_package = True
            apk_path = stripped.split(":", 1)[1]
            _validate_apk_path(apk_path)
            safe_lines.append("package:" + apk_path)
        else:
            safe_lines.append(stripped)
    if not saw_package:
        return True, out
    return True, "\n".join(safe_lines)


def _make_guarded_run_command(
    raw_run_command: Callable[..., Any],
    expected_device: str,
) -> Callable[..., Tuple[int, str, str]]:
    """Wrap module.run_command with list-argv, control, timeout, and return-value guards."""

    def _guarded_run_command(cmd: Any, *args: Any, **kwargs: Any) -> Tuple[int, str, str]:
        if args:
            raise ValueError("unexpected positional arguments to run_command")
        if kwargs.get("use_unsafe_shell"):
            raise ValueError("use_unsafe_shell is forbidden")
        if kwargs.get("expand_user_and_vars") is True:
            raise ValueError("expand_user_and_vars must remain disabled")

        argv, adb_argv = _validate_guarded_argv(cmd, expected_device)
        result = raw_run_command(argv, **kwargs)
        if (type(result) is not tuple and type(result) is not list) or len(result) != 3:
            raise ValueError("run_command must return a 3-tuple (rc, stdout, stderr)")
        rc, raw_out, raw_err = result
        if type(rc) is not int:
            raise ValueError("run_command exit code must be an exact int")
        out = _coerce_bounded_output(raw_out, "stdout")
        err = _coerce_bounded_output(raw_err, "stderr")

        if (
            rc == 0
            and len(adb_argv) == 5
            and adb_argv[3] == "shell"
            and adb_argv[4].startswith("dumpsys package ")
            and (type(raw_out) is str or type(raw_out) is bytes)
            and len(raw_out) > MAX_COMMAND_OUTPUT_BYTES
        ):
            raise ValueError("dumpsys package stdout exceeded %d-byte limit" % MAX_COMMAND_OUTPUT_BYTES)

        if rc == 0 and len(adb_argv) == 5 and adb_argv[3] == "shell" and adb_argv[4].startswith("pm path "):
            try:
                _ok, out = _filter_pm_path_output(out)
            except ValueError:
                return 1, "", "unsafe apk path from pm path"

        return rc, out, err

    return _guarded_run_command


def _run_adb_connect(
    run_command: Callable[..., Tuple[int, str, str]],
    device: str,
    timeout: Any = DEFAULT_FAST_TIMEOUT,
) -> Tuple[int, str, str]:
    valid_device = _validate_device(device)
    valid_timeout = _validate_timeout(timeout)
    return adb_connect(run_command, valid_device, timeout=valid_timeout)


def _run_adb_shell(
    run_command: Callable[..., Tuple[int, str, str]],
    device: str,
    shell_cmd: str,
    timeout: Any = DEFAULT_FAST_TIMEOUT,
) -> Tuple[int, str, str]:
    valid_device = _validate_device(device)
    if type(shell_cmd) is not str or not shell_cmd or len(shell_cmd) > MAX_ARG_CHARS:
        raise ValueError("shell_cmd must be a bounded non-empty str")
    if _contains_unsafe_control(shell_cmd):
        raise ValueError("shell_cmd contains unsafe control characters")
    valid_timeout = _validate_timeout(timeout)
    return adb_shell(run_command, valid_device, shell_cmd, timeout=valid_timeout)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            package=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        check_mode = _validate_exact_bool(module.check_mode, "check_mode")
        connect = _validate_exact_bool(module.params.get("connect"), "connect")
        device = _validate_device(module.params.get("device"))
        pkg = _validate_package(module.params.get("package"))
        perm = _validate_permission(SHIZUKU_PERMISSION)
    except ValueError as exc:
        module.fail_json(msg=format_diagnostic(str(exc)))
        return

    guarded_run = _make_guarded_run_command(module.run_command, device)

    try:
        if connect and not check_mode:
            _run_adb_connect(guarded_run, device)

        rc, _out, err = _run_adb_shell(guarded_run, device, "true")
        if rc != 0:
            msg = "no adb shell on %s — connect device and ensure Shizuku adbd is up" % device
            detail = format_diagnostic(err)
            if detail:
                msg = "%s: %s" % (msg, detail)
            module.fail_json(msg=msg)
            return

        rc, out, err = _run_adb_shell(guarded_run, device, "pm list packages -U %s" % shlex.quote(pkg))
        if rc == 0 and out == OVERSIZED_OUTPUT_MESSAGE:
            module.fail_json(msg="pm list packages output for %s on %s: %s" % (pkg, device, out))
            return
        uid = _extract_package_uid(out, pkg) if rc == 0 else None
        if not uid:
            msg = "%s not installed on %s" % (pkg, device)
            if rc != 0:
                detail = format_diagnostic(err)
                if detail:
                    msg = "%s: %s" % (msg, detail)
            module.fail_json(msg=msg)
            return

        already_granted = _validate_exact_bool(
            permission_granted(guarded_run, device, pkg, perm),
            "already_granted",
        )

        if check_mode:
            module.exit_json(changed=not already_granted, uid=uid, restarted=False)
            return

        if already_granted:
            module.exit_json(changed=False, uid=uid, restarted=False)
            return

        rc, out, err = _run_adb_shell(
            guarded_run,
            device,
            "pm grant %s %s" % (shlex.quote(pkg), shlex.quote(perm)),
        )
        if rc != 0:
            detail = format_diagnostic(err) or format_diagnostic(out) or ("exit code %d" % rc)
            module.fail_json(msg="pm grant %s %s failed: %s" % (pkg, perm, detail))
            return

        restart_res = restart_shizuku_if_running(guarded_run, device)
        if type(restart_res) is not tuple or len(restart_res) != 2:
            raise ValueError("restart_shizuku_if_running returned an invalid result")
        attempted = _validate_exact_bool(restart_res[0], "attempted")
        restart_ok = _validate_exact_bool(restart_res[1], "restart_ok")
    except (OSError, ValueError, TypeError) as exc:
        module.fail_json(msg=format_diagnostic("shizuku_grant failed: %s" % exc))
        return

    if attempted and not restart_ok:
        module.warn(
            "granted %s but the Shizuku server restart failed — the grant "
            "will only take effect on the next natural restart" % pkg
        )

    module.exit_json(changed=True, uid=uid, restarted=attempted)


if __name__ == "__main__":
    main()
