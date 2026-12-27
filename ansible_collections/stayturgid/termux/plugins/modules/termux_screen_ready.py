#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_screen_ready
short_description: Wait for an awake, unlocked screen before Termux's first adb connect
description:
  - >-
    The first C(adb connect localhost:5555) from a Termux whose adb key is not yet
    authorised raises the "Allow USB debugging?" dialog, and Samsung drops that
    dialog silently on the lock screen (C(startConfirmation: isLockScreenMode)),
    so nobody ever sees it. This module checks C(dumpsys window) isKeyguardShowing
    and C(dumpsys power) mWakefulness over the control node's adb. When the phone
    is asleep or locked it sends one C(hermes-ping) and polls until it is awake and
    unlocked, or fails after C(timeout).
  - With C(only_unless_key_authorized) it does nothing when Termux's own adb key is
    already in adbd's key store (no dialog can be raised then).
  - An unreadable state (adb failure, no dumpsys line) proceeds; the next adb call
    reports the real fault.
  - "Runs on the control node; use with C(delegate_to: localhost)."
options:
  device:
    description: ADB device serial or C(host:5555) target. Empty skips the check.
    type: str
    required: true
  host:
    description: Fleet host name used in the ping text.
    type: str
  purpose:
    description: Words completing "unlock <host> for ..." in the ping.
    type: str
    default: deploy-termux
  timeout:
    description: Seconds to wait for the unlock.
    type: int
    default: 600
  poll_interval:
    description: Seconds between polls.
    type: int
    default: 10
  only_unless_key_authorized:
    description: Skip the check when Termux's adb key is already authorised.
    type: bool
    default: true
"""

EXAMPLES = r"""
- name: Wait for an unlocked screen before Termux's first adb connect
  stayturgid.termux.termux_screen_ready:
    device: "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"
    host: "{{ inventory_hostname }}"
  delegate_to: localhost
"""

RETURN = r"""
checked:
  description: False when the check was skipped (no device, or the key is already authorised).
  type: bool
waited:
  description: True when the phone was locked or asleep and the module waited for it.
  type: bool
key_state:
  description: Termux's adb key state (authorized, unauthorized, no-key, unknown) when it was read.
  type: str
"""

import ipaddress
import math
import os
import re
import signal
import stat
import subprocess
import time
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
    resolve_timeout_bin,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    REDACTED as _REDACTED,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.termux_run_as import (
    adbkey_state,
    wait_for_unlocked_screen,
)

_MAX_DEVICE_LEN = 255
_MAX_HOST_LEN = 253
_MAX_PURPOSE_LEN = 128
_MAX_PATH_LEN = 4096
_MAX_TIMEOUT_S = 3600
_MAX_POLL_INTERVAL_S = 600
_DEFAULT_CMD_TIMEOUT_S = DEFAULT_FAST_TIMEOUT
_MAX_CMD_TIMEOUT_S = 300
_PING_TIMEOUT_S = 60
_MAX_PING_TIMEOUT_S = 60
_KILL_GRACE_S = 1.0
_MAX_ARGV_LEN = 64
_MAX_ARG_LEN = 65536
_MAX_CMD_OUTPUT_CHARS = 1048576
_MAX_DIAGNOSTIC_LEN = 2048
_MAX_PING_MSG_LEN = 512

_VALID_KEY_STATES = frozenset({"", "authorized", "unauthorized", "no-key", "unknown"})
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_META_CHARS = frozenset(";|&$`()<>\\'\"!*?{}[]~#%^=\t\n\r")

_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$")
_DEVICE_MDNS_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?$"
)
_DEVICE_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([1-9][0-9]{0,4})$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_PURPOSE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,126}[A-Za-z0-9._-])?$")


def _has_unsafe_control_or_format(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _has_surrogate(text: str) -> bool:
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
    return False


def _has_shell_metachar(text: str) -> bool:
    return any(ch in _SHELL_META_CHARS for ch in text)


def _validate_device(value: Any) -> str:
    if type(value) is not str:
        raise ValueError("device must be a string")
    if value == "":
        return ""
    if len(value) > _MAX_DEVICE_LEN:
        raise ValueError("device exceeds maximum length (%d)" % _MAX_DEVICE_LEN)
    if _has_unsafe_control_or_format(value):
        raise ValueError("device contains unsafe control or format characters")
    if value != value.strip():
        raise ValueError("device must not contain leading or trailing whitespace")
    if value.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in value:
        raise ValueError("device must not contain '..'")
    if _DEVICE_MDNS_RE.fullmatch(value) is not None:
        return value
    if any(ch.isspace() for ch in value):
        raise ValueError("device must not contain whitespace")

    ipv6_match = _DEVICE_IPV6_ENDPOINT_RE.fullmatch(value)
    if ipv6_match is not None:
        addr_str, port_str = ipv6_match.group(1), ipv6_match.group(2)
        try:
            ipaddress.IPv6Address(addr_str)
        except ValueError:
            raise ValueError("device contains invalid IPv6 address") from None
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            raise ValueError("device port must be between 1 and 65535")
        return value

    if _has_shell_metachar(value) or _DEVICE_STANDARD_RE.fullmatch(value) is None:
        raise ValueError("device contains invalid characters")
    if ":" in value:
        _host_part, port_part = value.rsplit(":", 1)
        if port_part.isdigit():
            port_num = int(port_part)
            if port_num < 1 or port_num > 65535:
                raise ValueError("device port must be between 1 and 65535")
    return value


def _validate_host(value: Any) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise ValueError("host must be a string or None")
    if value == "":
        return ""
    if len(value) > _MAX_HOST_LEN:
        raise ValueError("host exceeds maximum length (%d)" % _MAX_HOST_LEN)
    if _has_unsafe_control_or_format(value):
        raise ValueError("host contains unsafe control or format characters")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError("host must not contain whitespace")
    if value.startswith("-"):
        raise ValueError("host must not start with '-'")
    if ".." in value:
        raise ValueError("host must not contain '..'")
    if _has_shell_metachar(value) or _HOST_RE.fullmatch(value) is None:
        raise ValueError("host contains invalid characters")
    return value


def _validate_purpose(value: Any) -> str:
    if type(value) is not str:
        raise ValueError("purpose must be a string")
    if not value:
        raise ValueError("purpose must not be empty")
    if len(value) > _MAX_PURPOSE_LEN:
        raise ValueError("purpose exceeds maximum length (%d)" % _MAX_PURPOSE_LEN)
    if _has_unsafe_control_or_format(value):
        raise ValueError("purpose contains unsafe control or format characters")
    if value != value.strip():
        raise ValueError("purpose must not have leading or trailing whitespace")
    if value.startswith("-"):
        raise ValueError("purpose must not start with '-'")
    if _has_shell_metachar(value) or _PURPOSE_RE.fullmatch(value) is None:
        raise ValueError("purpose contains invalid characters")
    return value


def _validate_bounded_int(name: str, value: Any, *, min_value: int, max_value: int) -> int:
    if type(value) is not int:
        raise ValueError("%s must be an integer" % name)
    if value < min_value or value > max_value:
        raise ValueError("%s must be between %d and %d" % (name, min_value, max_value))
    return value


def _validate_subprocess_timeout(value: Any, *, max_s: float) -> float:
    if type(value) is int:
        if value <= 0 or value > max_s:
            raise ValueError("subprocess timeout must be between 0 and %g seconds" % max_s)
        return float(value)
    if type(value) is float:
        if not math.isfinite(value) or value <= 0.0 or value > max_s:
            raise ValueError("subprocess timeout must be finite and between 0 and %g seconds" % max_s)
        return value
    raise ValueError("subprocess timeout must be an int or float")


def _validate_bool(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % name)
    return value


def _validate_home_dir(home: Any) -> str:
    if type(home) is not str:
        raise ValueError("HOME must be a string")
    if not home:
        raise ValueError("HOME must not be empty")
    if len(home) > _MAX_PATH_LEN:
        raise ValueError("HOME exceeds maximum path length")
    if _has_unsafe_control_or_format(home):
        raise ValueError("HOME contains unsafe control or format characters")
    if home != home.strip():
        raise ValueError("HOME must not have leading or trailing whitespace")
    if not home.startswith("/") or not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if ".." in home.split("/"):
        raise ValueError("HOME must not contain '..' path segments")
    return home


def _validate_abs_path(name: str, path: Any) -> str:
    if type(path) is not str:
        raise ValueError("%s must be a string" % name)
    if not path or len(path) > _MAX_PATH_LEN:
        raise ValueError("%s length is out of bounds" % name)
    if _has_unsafe_control_or_format(path):
        raise ValueError("%s contains unsafe control or format characters" % name)
    if path != path.strip():
        raise ValueError("%s must not have leading or trailing whitespace" % name)
    if not path.startswith("/") or not os.path.isabs(path):
        raise ValueError("%s must be an absolute path" % name)
    if ".." in path.split("/"):
        raise ValueError("%s must not contain '..' path segments" % name)
    return path


def _sanitize_diagnostic(text: Any) -> str:
    """Delegate diagnostic sanitization and secret redaction to shared diag_redact."""
    if type(text) is bytes:
        bounded: Any = text[: _MAX_CMD_OUTPUT_CHARS * 4]
    elif type(text) is bytearray:
        bounded = bytes(text[: _MAX_CMD_OUTPUT_CHARS * 4])
    elif type(text) is memoryview:
        try:
            if text.ndim == 1 and text.itemsize == 1:
                bounded = text[: _MAX_CMD_OUTPUT_CHARS * 4].tobytes()
            else:
                bounded = text.cast("B")[: _MAX_CMD_OUTPUT_CHARS * 4].tobytes()
        except (ValueError, TypeError, BufferError):
            return "<unprintable>"
    elif type(text) is str and len(text) > _MAX_CMD_OUTPUT_CHARS:
        bounded = text[:_MAX_CMD_OUTPUT_CHARS]
    else:
        bounded = text
    return _shared_sanitize_diagnostic(bounded, max_len=None, single_line=False)


def _truncate_text(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    suffix = "... [truncated]"
    if max_len <= len(suffix):
        cut = max_len
        suffix = ""
    else:
        cut = max_len - len(suffix)
    rlen = len(_REDACTED)
    idx = text.find(_REDACTED, max(0, cut - rlen + 1), min(len(text), cut + rlen - 1))
    if idx != -1 and idx < cut < idx + rlen:
        cut = idx
    return text[:cut] + suffix


def _format_diagnostic(text: Any, *, max_len: int = _MAX_DIAGNOSTIC_LEN) -> str:
    """Sanitize BEFORE truncation so partial secrets cannot leak across truncation boundaries."""
    if max_len <= 0:
        return ""
    sanitized = _sanitize_diagnostic(text)
    return _truncate_text(sanitized, max_len)


def _resolve_hermes_ping(environ: Mapping[str, str] | None = None) -> str | None:
    env = os.environ if environ is None else environ
    raw_home = env.get("HOME")
    if raw_home is None:
        return None
    try:
        home = _validate_home_dir(raw_home)
    except ValueError:
        return None
    candidate = os.path.join(home, ".local", "bin", "hermes-ping")
    try:
        st = os.stat(candidate)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if (st.st_mode & stat.S_IWOTH) != 0:
        return None
    if not os.access(candidate, os.X_OK):
        return None
    return candidate


def _terminate_process_group(proc: subprocess.Popen[bytes], *, grace_s: float = _KILL_GRACE_S) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is int and pid > 1 and hasattr(os, "killpg") and (not hasattr(os, "getpgrp") or pid != os.getpgrp()):
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            try:
                proc.wait(timeout=grace_s)
            except (subprocess.TimeoutExpired, OSError):
                pass
            return
        except (PermissionError, OSError):
            pass
        deadline = time.monotonic() + max(0.0, grace_s)
        while True:
            try:
                proc.poll()
            except OSError:
                pass
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                try:
                    proc.wait(timeout=grace_s)
                except (subprocess.TimeoutExpired, OSError):
                    pass
                return
            except (PermissionError, OSError):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            time.sleep(min(0.02, remaining))
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_s)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _notify_operator(
    message: Any,
    *,
    timeout_s: int | float = _PING_TIMEOUT_S,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Send one bounded, sanitized hermes-ping notice; missing/failing ping never blocks."""
    if type(message) is not str:
        return False
    timeout_val = _validate_subprocess_timeout(timeout_s, max_s=_MAX_PING_TIMEOUT_S)
    sanitized = _format_diagnostic(message, max_len=_MAX_PING_MSG_LEN)
    single_line = " ".join(sanitized.splitlines()).strip()
    if not single_line or single_line.startswith("-") or _has_unsafe_control_or_format(single_line):
        return False
    ping_bin = _resolve_hermes_ping(environ=environ)
    if ping_bin is None:
        return False
    try:
        proc = subprocess.Popen(
            [ping_bin, single_line],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
    except OSError:
        return False
    try:
        rc = proc.wait(timeout=timeout_val)
        return rc == 0
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc)
        return False
    except BaseException:
        _terminate_process_group(proc)
        raise


def _resolve_safe_timeout_bin(get_bin_path_fn: Callable[[str], str | None] | None) -> str | None:
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)
    if timeout_bin is None:
        return None
    return _validate_abs_path("timeout binary", timeout_bin)


def _validate_command_argv(args: Any) -> list[str]:
    if type(args) not in (list, tuple) or not args:
        raise ValueError("command argv must be a non-empty list or tuple")
    if len(args) > _MAX_ARGV_LEN:
        raise ValueError("command argv exceeds maximum length (%d)" % _MAX_ARGV_LEN)
    argv: list[str] = []
    for index, element in enumerate(args):
        if type(element) is not str:
            raise ValueError("command argv[%d] must be a string" % index)
        if "\x00" in element or _has_surrogate(element):
            raise ValueError("command argv[%d] contains unsafe NUL or surrogate characters" % index)
        if len(element) > _MAX_ARG_LEN:
            raise ValueError("command argv[%d] exceeds maximum length" % index)
        argv.append(element)
    executable = argv[0]
    if not executable or executable != executable.strip() or executable.startswith("-"):
        raise ValueError("command executable is invalid")
    if _has_unsafe_control_or_format(executable):
        raise ValueError("command executable contains unsafe control characters")
    return argv


def _coerce_cmd_stream(name: str, value: Any, *, max_len: int) -> str:
    if value is None:
        return ""
    if type(value) is str:
        return value[:max_len]
    if type(value) is bytes:
        return value[: max_len * 4].decode("utf-8", errors="replace")[:max_len]
    raise RuntimeError("unexpected %s type from run_command" % name)


def _make_guarded_run_command(
    module: Any,
    *,
    cmd_timeout_s: int | float = _DEFAULT_CMD_TIMEOUT_S,
) -> Callable[..., tuple[int, str, str]]:
    validated_timeout = _validate_subprocess_timeout(cmd_timeout_s, max_s=_MAX_CMD_TIMEOUT_S)
    timeout_int = max(1, math.ceil(validated_timeout))
    get_bin_path = getattr(module, "get_bin_path", None)
    timeout_bin = _resolve_safe_timeout_bin(get_bin_path if callable(get_bin_path) else None)

    def guarded_run_command(args: Any, *positional: Any, **kwargs: Any) -> tuple[int, str, str]:
        argv = _validate_command_argv(args)
        if kwargs.get("use_unsafe_shell"):
            raise ValueError("use_unsafe_shell is forbidden")
        if kwargs.get("expand_user_and_vars"):
            raise ValueError("expand_user_and_vars is forbidden")
        exec_cmd = list(argv)
        if timeout_bin is not None and exec_cmd[0] != timeout_bin and os.path.basename(exec_cmd[0]) != "timeout":
            exec_cmd = [timeout_bin, "--", str(timeout_int)] + exec_cmd
        result = module.run_command(exec_cmd, *positional, **kwargs)
        if type(result) not in (tuple, list) or len(result) != 3:
            raise RuntimeError("run_command returned an unexpected result shape")
        rc, raw_out, raw_err = result
        if type(rc) is not int:
            raise RuntimeError("run_command returned a non-integer exit code")
        out_text = _coerce_cmd_stream("stdout", raw_out, max_len=_MAX_CMD_OUTPUT_CHARS)
        err_raw = _coerce_cmd_stream("stderr", raw_err, max_len=_MAX_CMD_OUTPUT_CHARS)
        if rc == 124:
            timeout_note = "ADB command timed out after %ds" % timeout_int
            err_raw = (err_raw + "\n" if err_raw else "") + timeout_note
        err_text = _format_diagnostic(err_raw, max_len=_MAX_DIAGNOSTIC_LEN)
        return rc, out_text, err_text

    return guarded_run_command


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            host=dict(type="str"),
            purpose=dict(type="str", default="deploy-termux"),
            timeout=dict(type="int", default=600),
            poll_interval=dict(type="int", default=10),
            only_unless_key_authorized=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params.get("device"))
        host = _validate_host(module.params.get("host"))
        purpose = _validate_purpose(module.params.get("purpose"))
        timeout = _validate_bounded_int("timeout", module.params.get("timeout"), min_value=1, max_value=_MAX_TIMEOUT_S)
        poll_interval = _validate_bounded_int(
            "poll_interval",
            module.params.get("poll_interval"),
            min_value=1,
            max_value=_MAX_POLL_INTERVAL_S,
        )
        only_unless_key_authorized = _validate_bool(
            "only_unless_key_authorized",
            module.params.get("only_unless_key_authorized"),
        )
        check_mode = _validate_bool("check_mode", module.check_mode)
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)), key_state="")
        return

    if not device or check_mode:
        module.exit_json(changed=False, checked=False, waited=False, key_state="")
        return

    try:
        guarded_run = _make_guarded_run_command(module, cmd_timeout_s=min(_DEFAULT_CMD_TIMEOUT_S, timeout))
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)), key_state="")
        return

    key_state = ""
    if only_unless_key_authorized:
        try:
            raw_key_state = adbkey_state(guarded_run, device)
        except (RuntimeError, ValueError, OSError) as exc:
            module.fail_json(msg=_format_diagnostic(str(exc)), key_state="")
            return
        if type(raw_key_state) is not str or raw_key_state not in _VALID_KEY_STATES:
            module.fail_json(msg="adbkey_state returned an invalid key state", key_state="")
            return
        key_state = raw_key_state
        if key_state == "authorized":
            module.exit_json(changed=False, checked=False, waited=False, key_state=key_state)
            return

    effective_poll_s = min(poll_interval, timeout)
    try:
        waited = wait_for_unlocked_screen(
            guarded_run,
            device,
            host=host,
            purpose=purpose,
            timeout_s=timeout,
            poll_s=effective_poll_s,
            notify=_notify_operator,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)), key_state=key_state)
        return

    if type(waited) is not bool:
        module.fail_json(msg="wait_for_unlocked_screen returned a non-boolean waited flag", key_state=key_state)
        return

    module.exit_json(changed=False, checked=True, waited=waited, key_state=key_state)


if __name__ == "__main__":
    main()
