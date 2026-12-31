#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: android_settings
short_description: Idempotent Android settings put via adb
description:
  - Ensures C(settings put) values in the C(secure), C(global), or C(system) namespaces.
  - Optionally skips all changes when a required package is not installed.
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (for wireless targets).
    type: bool
    default: true
  settings:
    description: Settings to ensure.
    type: list
    elements: dict
    required: true
    suboptions:
      namespace:
        type: str
        required: true
        choices: [secure, global, system]
      key:
        type: str
        required: true
      value:
        type: str
        required: true
  require_package:
    description: When set, skip all changes if this package is not installed.
    type: str
  lockdown_management_host:
    description:
      - Address the control node manages this device through (normally C(ansible_host)).
      - Used by the always-on VPN lockdown interlock, see I(notes).
    type: str
  lockdown_management_port:
    description: TCP port on I(lockdown_management_host) the interlock must reach (Termux sshd by default).
    type: int
    default: 8022
notes:
  - "Lockdown interlock (stayturgid#289): a request for C(secure/always_on_vpn_lockdown=1)
    is honoured only when (1) a tunN/tailscale interface on the device holds an IPv4 in
    100.64.0.0/10, so Tailscale is logged in and connected, (2) I(device) is a USB serial
    or that same tailnet address, so lockdown cannot cut the adb path used to write and
    revert the setting (an mDNS wireless-debugging id such as
    C(adb-SERIAL-xxxx._adb-tls-connect._tcp) is a LAN path, not USB, and is refused),
    (3) I(lockdown_management_host) is that same tailnet address, so Ansible already
    reaches the device over the VPN, and (4) a TCP connect from the
    control node to that host and I(lockdown_management_port) succeeds. Otherwise lockdown
    is written as C(0), a warning names the failed check, and C(lockdown_interlock.blocked)
    is true. Blocking traffic outside a VPN that is not up would sever ADB-over-TCP and
    Termux SSH, and recovery is physical."
  - "After lockdown C(1) is actually written (not in check mode), the module probes twice,
    about 2 s and 6 s after the write: each time it re-reads the device's tailnet address
    over adb and re-probes the management path. Both rounds must pass. If any check fails
    it writes lockdown C(0) back, warns, and reports
    C(lockdown_interlock.stage=post_write). If that revert itself fails the module fails
    the task with recovery instructions, because the device may now be unreachable."
"""

EXAMPLES = r"""
- name: Tailscale always-on VPN
  stayturgid.android_common.android_settings:
    device: "{{ adb_target }}"
    require_package: com.tailscale.ipn
    settings:
      - namespace: secure
        key: always_on_vpn_app
        value: com.tailscale.ipn
      - namespace: secure
        key: always_on_vpn_lockdown
        value: "1"
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: Whether any setting was updated.
  type: bool
skipped:
  description: True when C(require_package) is missing from the device.
  type: bool
results:
  description: Per-setting outcomes.
  type: list
lockdown_interlock:
  description:
    - Present when lockdown=1 was requested. C(blocked), C(reason), C(device_tailnet_ip) and
      C(stage) (C(precheck) when the request was refused before any write, C(verified) when it
      was honoured, C(post_write) when it was written and then reverted).
  type: dict
"""

import ipaddress
import math
import os
import re
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import time
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    normalize_adb_output,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
    DEFAULT_FAST_TIMEOUT,
    resolve_timeout_bin,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_REDACTED: str = diag_redact.REDACTED
_shared_sanitize_diagnostic: Callable[..., str] = diag_redact.sanitize_diagnostic

LOCKDOWN_NAMESPACE = "secure"
LOCKDOWN_KEY = "always_on_vpn_lockdown"
MANAGEMENT_CONNECT_TIMEOUT = 5
# Android applies the lockdown firewall rules shortly after the setting lands;
# probe at each of these offsets (seconds after the write) so a pass is not just
# the old rules still in place. Every round must pass.
LOCKDOWN_PROBE_AT_SECONDS = (2, 6)
# A wireless-debugging id from mDNS discovery (Android 11+), e.g.
# "adb-SERIAL-JIE0Dg (2)._adb-tls-connect._tcp". It has no colon but is a LAN path.
MDNS_ADB_MARKERS = ("._adb-tls-connect", "._adb-tls-pairing", "._tcp")

VALID_NAMESPACES = ("secure", "global", "system")
TAILNET_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

MAX_TIMEOUT_SECONDS = 300.0
MAX_CAPTURE_BYTES = 1024 * 1024
MAX_DEVICE_LEN = 260
MAX_KEY_LEN = 256
MAX_VALUE_LEN = 4096
MAX_PACKAGE_LEN = 255
MAX_HOST_LEN = 254
MAX_DIAGNOSTIC_LEN = 4096
_KILL_GRACE_SECONDS = 0.2
_REAP_WAIT_SECONDS = 1.0
_DEFAULT_SAFE_PATH = "/usr/bin:/bin"

_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "ANDROID_ADB_SERVER_PORT",
    "ANDROID_ADB_SERVER_ADDRESS",
    "ADB_SERVER_SOCKET",
    "ADB_VENDOR_KEYS",
    "ANDROID_SDK_HOME",
    "ANDROID_USER_HOME",
)

_USB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_MDNS_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._() -]{0,255}\Z")
_SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,255}\Z")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
_HOSTNAME_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\Z"
)
_PORT_DIGITS_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
_CANONICAL_IPV4_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\Z")
_FORBIDDEN_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))

_ORIG_ANSIBLE_RUN_COMMAND = AnsibleModule.run_command


def _is_exact_str(value: object) -> bool:
    return type(value) is str


def _as_exact_timeout(value: object) -> float | None:
    if type(value) is int:
        fval = float(value)
    elif type(value) is float:
        fval = value
    else:
        return None
    if not math.isfinite(fval) or fval <= 0.0 or fval > MAX_TIMEOUT_SECONDS:
        return None
    return fval


def _has_disallowed_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS:
            return True
    return False


def _validate_exact_str(value: object, label: str, max_len: int, allow_empty: bool = False) -> str:
    if not _is_exact_str(value):
        raise ValueError("%s must be a plain str" % label)
    text = value
    if not isinstance(text, str):
        raise ValueError("%s must be a plain str" % label)
    if not allow_empty and not text:
        raise ValueError("%s must not be empty" % label)
    if len(text) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (label, max_len))
    if _has_disallowed_chars(text):
        raise ValueError("%s contains disallowed control or invisible characters" % label)
    return text


def _validate_home(home: object) -> str:
    text = _validate_exact_str(home, "HOME", MAX_VALUE_LEN)
    if not os.path.isabs(text):
        raise ValueError("HOME must be an absolute path")
    if ".." in text.split("/") or (os.sep != "/" and ".." in text.split(os.sep)):
        raise ValueError("HOME must not contain '..' path segments")
    return text


def _validate_port(port: object) -> int:
    if type(port) is not int:
        raise ValueError("port must be an exact int")
    if port < 1 or port > 65535:
        raise ValueError("port must be between 1 and 65535")
    return port


def _validate_timeout(timeout: object) -> float:
    fval = _as_exact_timeout(timeout)
    if fval is None:
        raise ValueError("timeout must be a finite exact int or float in (0, %s]" % MAX_TIMEOUT_SECONDS)
    return fval


def _is_canonical_ipv4(addr: object) -> bool:
    if type(addr) is not str or not _CANONICAL_IPV4_RE.match(addr):
        return False
    try:
        ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    return True


def _is_tailnet_ipv4(addr: object) -> bool:
    if not _is_canonical_ipv4(addr):
        return False
    if type(addr) is not str:
        return False
    try:
        return ipaddress.IPv4Address(addr) in TAILNET_NETWORK
    except ValueError:
        return False


def _is_valid_ipv6(addr: str) -> bool:
    if not addr or _has_disallowed_chars(addr):
        return False
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return False
    return True


def _is_valid_host(host: object) -> bool:
    if type(host) is not str or not host or len(host) > MAX_HOST_LEN:
        return False
    if host.startswith("-") or _has_disallowed_chars(host):
        return False
    if _is_canonical_ipv4(host):
        return True
    if _is_valid_ipv6(host):
        return True
    if ".." in host:
        return False
    trimmed = host[:-1] if host.endswith(".") else host
    if not trimmed or len(trimmed) > 253:
        return False
    if not _HOSTNAME_RE.match(trimmed):
        return False
    last_label = trimmed.rpartition(".")[2]
    return not last_label.isdigit()


def _is_mdns_device(device: str) -> bool:
    if ".." in device or not any(marker in device for marker in MDNS_ADB_MARKERS):
        return False
    if device.strip() != device:
        return False
    return bool(_MDNS_DEVICE_RE.match(device))


def _split_host_port(device: str) -> tuple[str, int] | None:
    if device.startswith("["):
        close_idx = device.find("]")
        if close_idx == -1 or close_idx + 2 > len(device) or device[close_idx + 1] != ":":
            return None
        host = device[1:close_idx]
        port_str = device[close_idx + 2 :]
        if not _PORT_DIGITS_RE.match(port_str) or not _is_valid_ipv6(host):
            return None
        port = int(port_str)
        return (host, port) if 1 <= port <= 65535 else None
    if device.count(":") != 1:
        return None
    host, _sep, port_str = device.partition(":")
    if not _PORT_DIGITS_RE.match(port_str) or not _is_valid_host(host):
        return None
    port = int(port_str)
    return (host, port) if 1 <= port <= 65535 else None


def _validate_device(device: object) -> str:
    text = _validate_exact_str(device, "device", MAX_DEVICE_LEN)
    if text.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in text:
        raise ValueError("device must not contain '..'")
    if _is_mdns_device(text):
        return text
    if ":" in text:
        if _split_host_port(text) is None:
            raise ValueError("device host:port target is invalid")
        return text
    if not _USB_SERIAL_RE.match(text):
        raise ValueError("device serial contains invalid characters")
    return text


def _validate_namespace(namespace: object) -> str:
    text = _validate_exact_str(namespace, "namespace", 16)
    if text not in VALID_NAMESPACES:
        raise ValueError("namespace must be one of %s" % ", ".join(VALID_NAMESPACES))
    return text


def _validate_key(key: object) -> str:
    text = _validate_exact_str(key, "key", MAX_KEY_LEN)
    if text.startswith("-") or not _SETTING_KEY_RE.match(text):
        raise ValueError("setting key is invalid")
    return text


def _validate_value(value: object) -> str:
    return _validate_exact_str(value, "value", MAX_VALUE_LEN, allow_empty=True)


def _validate_package(package: object) -> str:
    text = _validate_exact_str(package, "require_package", MAX_PACKAGE_LEN)
    if text.startswith("-") or not _PACKAGE_RE.match(text):
        raise ValueError("require_package is invalid")
    return text


def _validate_management_host(host: object) -> str | None:
    if host is None:
        return None
    text = _validate_exact_str(host, "lockdown_management_host", MAX_HOST_LEN, allow_empty=True)
    if text == "":
        return ""
    if not _is_valid_host(text):
        raise ValueError("lockdown_management_host is invalid")
    return text


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = MAX_DIAGNOSTIC_LEN,
    single_line: bool = True,
) -> str:
    """Delegate untrusted diagnostic sanitization to shared ``diag_redact``."""
    if max_len is not None and max_len <= 0:
        return ""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=single_line)


def _safe_diag(text: object, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
    return sanitize_diagnostic(text, max_len=max_len, single_line=True)


# --- Hardened subprocess execution ------------------------------------------


def _is_safe_executable(path: str) -> bool:
    if not path or not os.path.isabs(path) or _has_disallowed_chars(path):
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def _sanitize_path_env(raw_path: object) -> str:
    if type(raw_path) is not str or _has_disallowed_chars(raw_path):
        return _DEFAULT_SAFE_PATH
    parts = [p for p in raw_path.split(os.pathsep) if p and os.path.isabs(p)]
    return os.pathsep.join(parts) if parts else _DEFAULT_SAFE_PATH


def _build_subprocess_env(base_env: Mapping[str, Any] | None = None) -> dict[str, str]:
    source: Mapping[str, Any] = os.environ if base_env is None else base_env
    home = _validate_home(source.get("HOME"))
    env: dict[str, str] = {"HOME": home, "PATH": _sanitize_path_env(source.get("PATH"))}
    for key in _ENV_ALLOWLIST:
        if key in ("HOME", "PATH"):
            continue
        if key not in source:
            continue
        val = source[key]
        if type(val) is not str or _has_disallowed_chars(val):
            raise ValueError("environment variable %s contains invalid value" % key)
        if key == "ANDROID_ADB_SERVER_PORT" and (not _PORT_DIGITS_RE.match(val) or int(val) > 65535):
            raise ValueError("ANDROID_ADB_SERVER_PORT is invalid")
        env[key] = val
    return env


def _resolve_executable(
    name: str, get_bin_path_fn: Callable[..., Any] | None = None, safe_path: str | None = None
) -> str | None:
    if type(name) is not str or not name or name.startswith("-") or _has_disallowed_chars(name):
        raise ValueError("executable name is invalid")
    if os.path.isabs(name):
        return name if _is_safe_executable(name) else None
    if get_bin_path_fn is not None:
        try:
            candidate = get_bin_path_fn(name)
        except Exception:
            candidate = None
        if type(candidate) is str and _is_safe_executable(candidate):
            return candidate
    found = shutil.which(name, path=safe_path if safe_path is not None else _sanitize_path_env(os.environ.get("PATH")))
    if type(found) is str and _is_safe_executable(found):
        return found
    return None


def _kill_process_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is int and pid > 1 and pid != os.getpid() and pid != os.getpgrp():
        try:
            os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    _kill_process_group(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=_KILL_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    _kill_process_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=_REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _bound_text_output(value: object, max_bytes: int = MAX_CAPTURE_BYTES) -> tuple[str, bool]:
    if value is None:
        return "", False
    if type(value) is bytes:
        if len(value) > max_bytes:
            return "", True
        return value.decode("utf-8", errors="replace"), False
    text = value if type(value) is str else str(value)
    if len(text) > max_bytes:
        return "", True
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        return "", True
    return text, False


def _run_subprocess_bounded(
    argv: list[str] | tuple[str, ...],
    timeout: float | int = DEFAULT_FAST_TIMEOUT,
    env: Mapping[str, Any] | None = None,
    max_bytes: int = MAX_CAPTURE_BYTES,
    get_bin_path_fn: Callable[..., Any] | None = None,
    what: str = "ADB command",
) -> tuple[int, str, str]:
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("command argv must be a non-empty list or tuple")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive exact int")
    timeout_sec = _validate_timeout(timeout)
    validated_args: list[str] = []
    for idx, arg in enumerate(argv):
        validated_args.append(_validate_exact_str(arg, "argv[%d]" % idx, MAX_VALUE_LEN * 2))
    safe_env = _build_subprocess_env(env)
    exe = _resolve_executable(validated_args[0], get_bin_path_fn=get_bin_path_fn, safe_path=safe_env["PATH"])
    if not exe:
        return 127, "", _safe_diag("%s executable not found: %s" % (what, validated_args[0]))
    exec_argv = [exe] + validated_args[1:]

    proc = subprocess.Popen(
        exec_argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=True,
        env=safe_env,
    )
    sel = selectors.DefaultSelector()
    buffers: dict[int, bytearray] = {}
    overflowed = False
    timed_out = False
    deadline = time.monotonic() + timeout_sec
    try:
        stdout_pipe = proc.stdout
        stderr_pipe = proc.stderr
        if stdout_pipe is not None:
            os.set_blocking(stdout_pipe.fileno(), False)
            sel.register(stdout_pipe, selectors.EVENT_READ, data=1)
            buffers[1] = bytearray()
        if stderr_pipe is not None:
            os.set_blocking(stderr_pipe.fileno(), False)
            sel.register(stderr_pipe, selectors.EVENT_READ, data=2)
            buffers[2] = bytearray()

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue
            for key, _mask in events:
                fileobj: Any = key.fileobj
                fd_tag = int(key.data)
                try:
                    chunk = os.read(fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(fileobj)
                    continue
                buf = buffers[fd_tag]
                if len(buf) + len(chunk) > max_bytes:
                    overflowed = True
                    break
                buf.extend(chunk)
            if overflowed:
                break

        if timed_out or overflowed:
            _terminate_and_reap(proc)
        else:
            remaining = deadline - time.monotonic()
            try:
                proc.wait(timeout=max(0.0, remaining))
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_and_reap(proc)
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    if timed_out:
        return 124, "", _safe_diag("%s timed out after %ss" % (what, timeout_sec))
    if overflowed:
        return 125, "", _safe_diag("%s output exceeded %d bytes" % (what, max_bytes))

    rc = proc.returncode if type(proc.returncode) is int else 1
    try:
        out_text = bytes(buffers.get(1, b"")).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return 1, "", _safe_diag("%s produced invalid UTF-8 output" % what)
    err_text = bytes(buffers.get(2, b"")).decode("utf-8", errors="replace")
    return rc, out_text, _safe_diag(err_text)


def _run_adb_command(
    run_command: Callable[..., Any],
    argv: list[str],
    timeout: float | int = DEFAULT_FAST_TIMEOUT,
    get_bin_path_fn: Callable[..., Any] | None = None,
    what: str = "ADB command",
) -> tuple[int, str, str]:
    timeout_sec = _validate_timeout(timeout)
    validated_args = [_validate_exact_str(arg, "argv[%d]" % i, MAX_VALUE_LEN * 2) for i, arg in enumerate(argv)]
    if getattr(run_command, "_stayturgid_bounded_runner", False) is True:
        return _run_subprocess_bounded(
            validated_args,
            timeout=timeout_sec,
            get_bin_path_fn=get_bin_path_fn,
            what=what,
        )
    timeout_bin = resolve_timeout_bin(get_bin_path_fn=get_bin_path_fn)
    exec_cmd = list(validated_args)
    if timeout_bin and (not exec_cmd or exec_cmd[0] != timeout_bin):
        timeout_arg = str(max(1, int(math.ceil(timeout_sec))))
        exec_cmd = [timeout_bin, timeout_arg] + exec_cmd
    rc, raw_out, raw_err = run_command(exec_cmd)
    out_text, out_over = _bound_text_output(raw_out)
    err_text, err_over = _bound_text_output(raw_err)
    if out_over or err_over:
        return 125, "", _safe_diag("%s output exceeded %d bytes" % (what, MAX_CAPTURE_BYTES))
    if rc == 124:
        timeout_msg = "%s timed out after %ss: %s" % (what, timeout_sec, " ".join(validated_args))
        err_text = (err_text + "\n" if err_text else "") + timeout_msg
    return rc, out_text, _safe_diag(err_text)


class _BoundedRunner:
    _stayturgid_bounded_runner = True

    def __init__(self, get_bin_path_fn: Callable[..., Any] | None = None) -> None:
        self._get_bin_path_fn = get_bin_path_fn

    def __call__(self, argv: list[str]) -> tuple[int, str, str]:
        return _run_subprocess_bounded(argv, timeout=DEFAULT_FAST_TIMEOUT, get_bin_path_fn=self._get_bin_path_fn)


def _make_bounded_runner(get_bin_path_fn: Callable[..., Any] | None = None) -> Callable[..., tuple[int, str, str]]:
    return _BoundedRunner(get_bin_path_fn=get_bin_path_fn)


def _is_unpatched_ansible_run_command(module: Any) -> bool:
    rc_attr = getattr(module, "run_command", None)
    return getattr(rc_attr, "__func__", None) is _ORIG_ANSIBLE_RUN_COMMAND


def _module_run_command(module: Any) -> Callable[..., Any]:
    return getattr(module, "_stayturgid_exec_runner", module.run_command)


def _adb_connect(
    run_command: Callable[..., Any], device: str, timeout: float | int = DEFAULT_FAST_TIMEOUT
) -> tuple[int, str, str]:
    valid_device = _validate_device(device)
    if ":" not in valid_device:
        return 0, "", ""
    return _run_adb_command(run_command, ["adb", "connect", valid_device], timeout=timeout)


def _adb_shell(
    run_command: Callable[..., Any], device: str, shell_cmd: str, timeout: float | int = DEFAULT_FAST_TIMEOUT
) -> tuple[int, str, str]:
    valid_device = _validate_device(device)
    valid_cmd = _validate_exact_str(shell_cmd, "shell_cmd", MAX_VALUE_LEN * 2)
    return _run_adb_command(run_command, ["adb", "-s", valid_device, "shell", valid_cmd], timeout=timeout)


def _package_installed(run_command: Callable[..., Any], device: str, package: str) -> bool:
    valid_pkg = _validate_package(package)
    rc, out, _err = _adb_shell(run_command, device, "pm list packages --user 0 %s" % shlex.quote(valid_pkg))
    if rc != 0:
        return False
    expected = "package:%s" % valid_pkg
    return any(line.strip() == expected for line in normalize_adb_output(out).splitlines())


def _settings_get(run_command: Callable[..., Any], device: str, namespace: str, key: str) -> tuple[int, str, str]:
    valid_ns = _validate_namespace(namespace)
    valid_key = _validate_key(key)
    cmd = "settings get %s %s" % (shlex.quote(valid_ns), shlex.quote(valid_key))
    return _adb_shell(run_command, device, cmd)


def _settings_put(
    run_command: Callable[..., Any], device: str, namespace: str, key: str, value: str
) -> tuple[int, str, str]:
    valid_ns = _validate_namespace(namespace)
    valid_key = _validate_key(key)
    valid_val = _validate_value(value)
    cmd = "settings put %s %s %s" % (shlex.quote(valid_ns), shlex.quote(valid_key), shlex.quote(valid_val))
    return _adb_shell(run_command, device, cmd)


def _parse_tailnet_ipv4(ip_addr_output: str) -> str | None:
    for line in normalize_adb_output(ip_addr_output).splitlines():
        fields = line.split()
        if "inet" not in fields:
            continue
        idx = fields.index("inet")
        if idx < 1 or idx + 1 >= len(fields):
            continue
        iface = fields[idx - 1]
        if not (iface.startswith("tun") or iface.startswith("tailscale")):
            continue
        addr = fields[idx + 1].split("/", 1)[0]
        if _is_tailnet_ipv4(addr):
            return addr
    return None


def _device_tailnet_ipv4(run_command: Callable[..., Any], device: str) -> str | None:
    rc, out, _err = _adb_shell(run_command, device, "ip -4 -o addr show 2>/dev/null")
    if rc != 0:
        return None
    return _parse_tailnet_ipv4(out)


def ensure_setting(
    run_command: Callable[..., Any],
    device: str,
    namespace: str,
    key: str,
    value: str,
    check_mode: bool,
) -> tuple[bool, str]:
    valid_device = _validate_device(device)
    valid_ns = _validate_namespace(namespace)
    valid_key = _validate_key(key)
    valid_val = _validate_value(value)
    if type(check_mode) is not bool:
        raise ValueError("check_mode must be a bool")
    rc, out, _err = _settings_get(run_command, valid_device, valid_ns, valid_key)
    current = normalize_adb_output(out if rc == 0 else "")
    if current == valid_val:
        return False, "already"
    if check_mode:
        return True, "would_set"
    rc, _out, err = _settings_put(run_command, valid_device, valid_ns, valid_key, valid_val)
    if rc == 0:
        return True, "set"
    return False, _safe_diag(normalize_adb_output(err)) or "failed"


def tcp_reachable(host: object, port: object, timeout: object = MANAGEMENT_CONNECT_TIMEOUT) -> bool:
    if not _is_valid_host(host) or type(host) is not str:
        return False
    if type(port) is not int or port < 1 or port > 65535:
        return False
    timeout_sec = _as_exact_timeout(timeout)
    if timeout_sec is None:
        return False
    try:
        sock = socket.create_connection((host, port), timeout=timeout_sec)
    except OSError:
        return False
    try:
        sock.close()
    except OSError:
        pass
    return True


def adb_target_kind(device: str) -> str:
    """Classify the adb target: ``usb`` (bare serial), ``tailnet`` (100.64/10 host:port) or ``other``.

    Wireless targets the adb_device lookup returns are either ``host:port``
    (LAN :5555, mDNS ip:port, tailnet :5555) or an mDNS service id such as
    ``adb-SERIAL-xxxx (2)._adb-tls-connect._tcp``. The service id has no colon
    but is a LAN wireless-debugging path, so it is ``other``. Only a bare
    serial with neither marker is ``usb``.
    """
    if type(device) is not str or not device or device.startswith("-") or _has_disallowed_chars(device):
        return "other"
    if any(marker in device for marker in MDNS_ADB_MARKERS):
        return "other"
    if ":" not in device:
        return "usb" if _USB_SERIAL_RE.match(device) else "other"
    hp = _split_host_port(device)
    if hp is None:
        return "other"
    return "tailnet" if _is_tailnet_ipv4(hp[0]) else "other"


def lockdown_interlock(
    run_command: Callable[..., Any],
    device: str,
    management_host: str | None,
    management_port: int,
    reachable: Callable[..., bool] = tcp_reachable,
) -> tuple[bool, str, str | None]:
    """Return (allowed, reason, device_tailnet_ip) for enabling VPN lockdown (#289)."""
    try:
        valid_device = _validate_device(device)
    except ValueError:
        return False, "adb target is invalid and cannot be verified for lockdown", None
    tailnet_ip = _device_tailnet_ipv4(run_command, valid_device)
    if not tailnet_ip:
        return (
            False,
            "Tailscale is not logged in and connected on the device (no 100.64.0.0/10 address on a tun interface)",
            None,
        )
    target_kind = adb_target_kind(valid_device)
    if target_kind == "other":
        return (
            False,
            _safe_diag(
                "adb target %s is a LAN or mDNS path, not USB or the tailnet; lockdown could cut the path used to write "
                "and revert it" % valid_device
            ),
            tailnet_ip,
        )
    hp = _split_host_port(valid_device) if target_kind == "tailnet" else None
    if target_kind == "tailnet" and (hp is None or hp[0] != tailnet_ip):
        return (
            False,
            _safe_diag("adb target %s is not the device's tailnet address %s" % (valid_device, tailnet_ip)),
            tailnet_ip,
        )
    if not management_host:
        return False, "no management host given, so the management path cannot be verified", tailnet_ip
    if not _is_valid_host(management_host):
        return False, "management host is invalid, so the management path cannot be verified", tailnet_ip
    if type(management_port) is not int or management_port < 1 or management_port > 65535:
        return False, "management port is invalid, so the management path cannot be verified", tailnet_ip
    if not _is_tailnet_ipv4(management_host):
        return (
            False,
            _safe_diag(
                "the control node manages this device through %s, which is not a tailnet address; lockdown would cut that path"
                % management_host
            ),
            tailnet_ip,
        )
    if management_host != tailnet_ip:
        return (
            False,
            _safe_diag("management host %s is not the device's tailnet address %s" % (management_host, tailnet_ip)),
            tailnet_ip,
        )
    if not reachable(management_host, management_port):
        return (
            False,
            _safe_diag(
                "management path %s:%s is not reachable from the control node over the tailnet"
                % (management_host, management_port)
            ),
            tailnet_ip,
        )
    return True, "verified", tailnet_ip


def apply_lockdown_interlock(module: Any, device: str, settings: list[dict[str, str]]) -> dict[str, Any] | None:
    """Rewrite a lockdown=1 request to 0 unless the interlock passes. Returns the interlock report or None."""
    wants_lockdown = [
        item
        for item in settings
        if item["namespace"] == LOCKDOWN_NAMESPACE and item["key"] == LOCKDOWN_KEY and item["value"] == "1"
    ]
    if not wants_lockdown:
        return None
    allowed, reason, tailnet_ip = lockdown_interlock(
        _module_run_command(module),
        device,
        module.params.get("lockdown_management_host"),
        module.params.get("lockdown_management_port"),
        reachable=tcp_reachable,
    )
    safe_reason = _safe_diag(reason)
    if not allowed:
        for item in wants_lockdown:
            item["value"] = "0"
        module.warn(
            _safe_diag(
                "always_on_vpn_lockdown=1 refused, left at 0 (stayturgid#289 interlock): %s. "
                "Log in to Tailscale on the device and manage it through its tailnet address first." % safe_reason
            )
        )
    return dict(
        blocked=not allowed,
        reason=safe_reason,
        device_tailnet_ip=tailnet_ip,
        stage="verified" if allowed else "precheck",
    )


def verify_lockdown_after_write(
    run_command: Callable[..., Any],
    device: str,
    management_host: str | None,
    management_port: int,
    reachable: Callable[..., bool] = tcp_reachable,
) -> tuple[bool, str]:
    """Re-probe after lockdown=1 has landed, once per LOCKDOWN_PROBE_AT_SECONDS. Returns (ok, reason).

    The pre-check proves the paths were healthy before the write; this proves
    they survived it. Both probes go the same way the control node manages the
    device, so a failure here is exactly the severed-channel hazard of #289,
    caught while the adb path (USB or tailnet, per the pre-check) can still
    revert it. Two rounds catch firewall rules that Android applies a few
    seconds late; every round must pass.
    """
    valid_device = _validate_device(device)
    if not management_host or not _is_valid_host(management_host):
        return False, "management host is invalid during post-write verification"
    if type(management_port) is not int or management_port < 1 or management_port > 65535:
        return False, "management port is invalid during post-write verification"
    elapsed = 0
    for at in LOCKDOWN_PROBE_AT_SECONDS:
        time.sleep(at - elapsed)
        elapsed = at
        if not _device_tailnet_ipv4(run_command, valid_device):
            return (
                False,
                "the device's tailnet address was gone, or adb stopped answering, %s s after lockdown was enabled" % at,
            )
        if not reachable(management_host, management_port):
            return (
                False,
                _safe_diag(
                    "management path %s:%s stopped answering from the control node %s s after lockdown was enabled"
                    % (management_host, management_port, at)
                ),
            )
    return True, "verified"


def back_off_lockdown_if_unhealthy(
    module: Any,
    device: str,
    results: list[dict[str, str]],
    interlock: dict[str, Any] | None,
) -> None:
    """After a real lockdown=1 write, verify and revert to 0 on any failure (#289 back-off)."""
    if interlock is None or interlock["blocked"] or module.check_mode:
        return
    wrote = [
        r for r in results if r["namespace"] == LOCKDOWN_NAMESPACE and r["key"] == LOCKDOWN_KEY and r["status"] == "set"
    ]
    if not wrote:
        return
    run_cmd = _module_run_command(module)
    ok, reason = verify_lockdown_after_write(
        run_cmd,
        device,
        module.params.get("lockdown_management_host"),
        module.params.get("lockdown_management_port"),
        reachable=tcp_reachable,
    )
    if ok:
        return
    safe_reason = _safe_diag(reason)
    rc, _out, err = _settings_put(run_cmd, device, LOCKDOWN_NAMESPACE, LOCKDOWN_KEY, "0")
    interlock.update(blocked=True, reason=safe_reason, stage="post_write")
    if rc != 0:
        err_msg = _safe_diag(normalize_adb_output(err)) or "adb returned rc=%s" % rc
        module.fail_json(
            msg=_safe_diag(
                "always_on_vpn_lockdown=1 was written but %s, and reverting it to 0 failed (%s). "
                "The device may be cut off from the control node: connect it over USB and run "
                "`adb shell settings put secure always_on_vpn_lockdown 0` (stayturgid#289)." % (safe_reason, err_msg)
            ),
            lockdown_interlock=interlock,
            results=results,
        )
    for r in wrote:
        r["value"] = "0"
        r["status"] = "reverted"
    module.warn(
        _safe_diag(
            "always_on_vpn_lockdown=1 reverted to 0 (stayturgid#289 interlock, post-write check): %s. "
            "Nothing was severed; the management path and adb target were re-checked before giving up." % safe_reason
        )
    )


def _validate_module_params(
    params: Mapping[str, Any],
) -> tuple[str, bool, list[dict[str, str]], str | None, str | None, int]:
    device = _validate_device(params.get("device"))
    connect = params.get("connect")
    if type(connect) is not bool:
        raise ValueError("connect must be a bool")
    raw_settings = params.get("settings")
    if type(raw_settings) is not list:
        raise ValueError("settings must be a list")
    settings: list[dict[str, str]] = []
    for idx, item in enumerate(raw_settings):
        if type(item) is not dict:
            raise ValueError("settings[%d] must be a dict" % idx)
        settings.append(
            dict(
                namespace=_validate_namespace(item.get("namespace")),
                key=_validate_key(item.get("key")),
                value=_validate_value(item.get("value")),
            )
        )
    raw_pkg = params.get("require_package")
    require_package = None if raw_pkg is None else _validate_package(raw_pkg)
    management_host = _validate_management_host(params.get("lockdown_management_host"))
    management_port = _validate_port(params.get("lockdown_management_port"))
    return device, connect, settings, require_package, management_host, management_port


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            settings=dict(
                type="list",
                elements="dict",
                required=True,
                options=dict(
                    namespace=dict(
                        type="str",
                        required=True,
                        choices=list(VALID_NAMESPACES),
                    ),
                    key=dict(type="str", required=True),
                    value=dict(type="str", required=True),
                ),
            ),
            require_package=dict(type="str"),
            lockdown_management_host=dict(type="str"),
            lockdown_management_port=dict(type="int", default=8022),
        ),
        supports_check_mode=True,
    )
    use_bounded = _is_unpatched_ansible_run_command(module)
    plain_run_command(module)

    try:
        _validate_home(os.environ.get("HOME"))
        device, connect, settings, require_package, management_host, management_port = _validate_module_params(
            module.params
        )
    except ValueError as exc:
        module.fail_json(msg=_safe_diag(str(exc)))
        return

    module.params["lockdown_management_host"] = management_host
    module.params["lockdown_management_port"] = management_port
    if use_bounded:
        exec_runner: Callable[..., Any] = _make_bounded_runner(get_bin_path_fn=module.get_bin_path)
    else:
        exec_runner = module.run_command
    module._stayturgid_exec_runner = exec_runner

    results: list[dict[str, str]] = []
    changed = False
    skipped = False

    if connect and not module.check_mode:
        _adb_connect(exec_runner, device)

    if require_package and not _package_installed(exec_runner, device, require_package):
        skipped = True
        module.exit_json(changed=False, skipped=True, results=[])
        return

    interlock = apply_lockdown_interlock(module, device, settings)

    for item in settings:
        item_changed, status = ensure_setting(
            exec_runner,
            device,
            item["namespace"],
            item["key"],
            item["value"],
            module.check_mode,
        )
        changed = changed or item_changed
        results.append(
            dict(
                namespace=item["namespace"],
                key=item["key"],
                value=item["value"],
                status=status,
            )
        )

    back_off_lockdown_if_unhealthy(module, device, results, interlock)

    extra: dict[str, Any] = {} if interlock is None else dict(lockdown_interlock=interlock)
    module.exit_json(changed=changed, skipped=skipped, results=results, **extra)


if __name__ == "__main__":
    main()
