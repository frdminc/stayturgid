# -*- coding: utf-8 -*-
"""Lookup plugin: resolve fleet alias to ADB target on the control node."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: adb_device
short_description: Resolve stayturgid fleet alias to ADB serial or host:port
description:
  - Reads C(~/.config/stayturgid/devices.conf) (or C(STAYTURGID_DEVICES_CONF)).
  - Prefers USB serial when the device is connected.
  - Otherwise tries LAN then Tailscale C(ip:5555), running C(adb connect) when needed.
  - Scans connected devices by C(ro.serialno) when inventory IPs drift.
  - Unknown aliases pass through unchanged (raw serial or host:port).
options:
  _terms:
    description: Device alias or raw ADB target.
    required: true
"""

EXAMPLES = r"""
- name: Grant Shizuku using resolved ADB target
  ansible.builtin.command:
    argv: [python3, grant.py, "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"]
  delegate_to: localhost
"""

import importlib
import ipaddress
import math
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display

try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import (
        adb_resolve as _collection_adb_resolve,
    )
    from ansible_collections.stayturgid.android_common.plugins.module_utils import (
        adb_timeout as _collection_adb_timeout,
    )
    from ansible_collections.stayturgid.android_common.plugins.module_utils import (
        diag_redact as _collection_diag_redact,
    )

    _adb_resolve_mod: Any = _collection_adb_resolve
    _adb_timeout_mod: Any = _collection_adb_timeout
    _diag_redact_mod: Any = _collection_diag_redact
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_resolve_mod = importlib.import_module("adb_resolve")
    _adb_timeout_mod = importlib.import_module("adb_timeout")
    _diag_redact_mod = importlib.import_module("diag_redact")

device_row = _adb_resolve_mod.device_row
resolve_adb = _adb_resolve_mod.resolve_adb
DEFAULT_FAST_TIMEOUT = _adb_timeout_mod.DEFAULT_FAST_TIMEOUT
run_command_with_timeout = _adb_timeout_mod.run_command_with_timeout
_shared_sanitize_diagnostic: Any = _diag_redact_mod.sanitize_diagnostic

display = Display()

_MAX_TERMS = 1024
_MAX_TERM_LEN = 4096
_MAX_DEVICE_LEN = 255
_MAX_ARGV_LEN = 64
_MAX_ARG_LEN = 65536
_MAX_CMD_TIMEOUT_S = 300.0
_TIMEOUT_GRACE_S = 5.0
_MAX_CMD_OUTPUT_CHARS = 1048576
_MAX_DIAGNOSTIC_LEN = 2048
_MAX_LABEL_LEN = 255

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHELL_META_CHARS = frozenset(";|&$`()<>\\'\"!*?{}[]~#%^=\t\n\r")

_DEVICE_STANDARD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$")
_DEVICE_MDNS_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?$"
)
_DEVICE_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([1-9][0-9]{0,4})$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_TIMEOUT_ARG_RE = re.compile(r"^[1-9][0-9]{0,5}(?:\.[0-9]+)?$")


def _has_unsafe_control_or_format(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _validate_timeout_value(value: Any, *, name: str = "timeout") -> float:
    if type(value) is int:
        if value <= 0 or value > _MAX_CMD_TIMEOUT_S:
            raise ValueError("%s must be between 0 and %g seconds" % (name, _MAX_CMD_TIMEOUT_S))
        return float(value)
    if type(value) is float:
        if not math.isfinite(value) or value <= 0.0 or value > _MAX_CMD_TIMEOUT_S:
            raise ValueError("%s must be finite and between 0 and %g seconds" % (name, _MAX_CMD_TIMEOUT_S))
        return value
    raise ValueError("%s must be an int or float" % name)


def _validate_device_spec(value: Any, *, name: str = "device") -> str:
    if not isinstance(value, str):
        raise ValueError("%s must be a string" % name)
    raw = str.__str__(value)
    if not raw:
        raise ValueError("%s must not be empty" % name)
    if len(raw) > _MAX_DEVICE_LEN:
        raise ValueError("%s exceeds maximum length (%d)" % (name, _MAX_DEVICE_LEN))
    if _has_unsafe_control_or_format(raw):
        raise ValueError("%s contains unsafe control or format characters" % name)
    if raw != raw.strip():
        raise ValueError("%s must not contain whitespace" % name)
    if raw.startswith("-"):
        raise ValueError("%s must not start with '-'" % name)
    if ".." in raw:
        raise ValueError("%s must not contain '..'" % name)

    if _DEVICE_MDNS_RE.fullmatch(raw) is not None:
        return raw

    if any(ch.isspace() for ch in raw):
        raise ValueError("%s must not contain whitespace" % name)

    ipv6_match = _DEVICE_IPV6_ENDPOINT_RE.fullmatch(raw)
    if ipv6_match is not None:
        addr_str, port_str = ipv6_match.group(1), ipv6_match.group(2)
        try:
            ipaddress.IPv6Address(addr_str)
        except ValueError:
            raise ValueError("%s contains invalid IPv6 address" % name) from None
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            raise ValueError("%s port must be between 1 and 65535" % name)
        return raw

    if any(ch in _SHELL_META_CHARS for ch in raw) or _DEVICE_STANDARD_RE.fullmatch(raw) is None:
        raise ValueError("%s contains invalid characters" % name)
    if ":" in raw:
        if raw.count(":") > 1:
            raise ValueError("%s contains too many ':' separators" % name)
        host_part, port_part = raw.split(":", 1)
        if not host_part or _PORT_RE.fullmatch(port_part) is None:
            raise ValueError("%s contains invalid host:port endpoint" % name)
        port_num = int(port_part)
        if port_num < 1 or port_num > 65535:
            raise ValueError("%s port must be between 1 and 65535" % name)
    return raw


def _validate_term(term: Any) -> str:
    if not isinstance(term, str):
        raise ValueError("term must be a string")
    raw = str.__str__(term)
    if not raw:
        raise ValueError("term must not be empty")
    if len(raw) > _MAX_TERM_LEN:
        raise ValueError("term exceeds maximum length (%d)" % _MAX_TERM_LEN)
    if _has_unsafe_control_or_format(raw):
        raise ValueError("term contains unsafe control or format characters")
    return raw


def _validate_cmd(cmd: Any) -> tuple[list[str], float | None]:
    if isinstance(cmd, (str, bytes, bytearray, Mapping)) or not isinstance(cmd, Sequence):
        raise ValueError("command must be a non-empty sequence of strings")
    if len(cmd) == 0 or len(cmd) > _MAX_ARGV_LEN:
        raise ValueError("command length must be between 1 and %d" % _MAX_ARGV_LEN)
    argv: list[str] = []
    for idx, arg in enumerate(cmd):
        if not isinstance(arg, str):
            raise ValueError("command argument %d must be a string" % idx)
        raw = str.__str__(arg)
        if len(raw) > _MAX_ARG_LEN:
            raise ValueError("command argument %d exceeds maximum length" % idx)
        if _has_unsafe_control_or_format(raw):
            raise ValueError("command argument %d contains unsafe control or format characters" % idx)
        argv.append(raw)

    if not argv[0] or argv[0] != argv[0].strip() or argv[0].startswith("-"):
        raise ValueError("command executable must be a non-flag non-empty string")

    inner_timeout: float | None = None
    if os.path.basename(argv[0]) == "timeout":
        if len(argv) < 3:
            raise ValueError("timeout command must include duration and executable")
        if _TIMEOUT_ARG_RE.fullmatch(argv[1]) is None:
            raise ValueError("timeout duration must be a positive number")
        inner_timeout = _validate_timeout_value(float(argv[1]), name="timeout duration")
        if not argv[2] or argv[2] != argv[2].strip() or argv[2].startswith("-"):
            raise ValueError("wrapped executable must be a non-flag non-empty string")
    return argv, inner_timeout


def _sanitize_diagnostic(
    text: Any,
    *,
    max_len: int | None = _MAX_DIAGNOSTIC_LEN,
    single_line: bool = False,
) -> str:
    """Delegate ANSI/control stripping and secret redaction to diag_redact."""
    return str(_shared_sanitize_diagnostic(text, max_len=max_len, single_line=single_line))


def _sanitize_error(text: Any) -> str:
    return _sanitize_diagnostic(text, max_len=_MAX_DIAGNOSTIC_LEN, single_line=False)


def _sanitize_label(text: Any) -> str:
    return _sanitize_diagnostic(text, max_len=_MAX_LABEL_LEN, single_line=True)


def _target_from_cmd(cmd: Any) -> str:
    """Best-effort device/endpoint label for the device-interaction announcement."""
    if isinstance(cmd, (str, bytes, bytearray, Mapping)) or not isinstance(cmd, Sequence):
        return "control-node adb"
    raw_args = list(cmd)
    if not raw_args or not all(isinstance(item, str) for item in raw_args):
        return "control-node adb"
    args = (
        raw_args[2:]
        if len(raw_args) >= 3
        and os.path.basename(raw_args[0]).endswith("timeout")
        and _TIMEOUT_ARG_RE.fullmatch(raw_args[1]) is not None
        else raw_args
    )
    if "-s" in args:
        idx = args.index("-s")
        if idx + 1 < len(args):
            return _sanitize_label(args[idx + 1])
    if len(args) >= 3 and args[1] == "connect":
        return _sanitize_label(args[2])
    return "control-node adb"


def _raw_run_command(cmd: Sequence[str], timeout: float | None = None) -> tuple[int, str, str]:
    try:
        argv, inner_timeout = _validate_cmd(cmd)
        if timeout is not None:
            effective_timeout = _validate_timeout_value(timeout, name="subprocess timeout")
        elif inner_timeout is not None:
            effective_timeout = min(inner_timeout + _TIMEOUT_GRACE_S, _MAX_CMD_TIMEOUT_S)
        else:
            effective_timeout = _validate_timeout_value(DEFAULT_FAST_TIMEOUT, name="DEFAULT_FAST_TIMEOUT")
    except (ValueError, TypeError) as exc:
        raise AnsibleError("adb_device lookup rejected invalid command: %s" % _sanitize_error(exc)) from None

    target = _target_from_cmd(argv)
    cmd_label = _sanitize_error(" ".join(argv))
    sys.stderr.write("🚨📱🚨 USING — %s — control-node adb query (adb_device lookup) — ~30s default\n" % target)
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=effective_timeout,
            check=False,
        )
        rc = proc.returncode
        if type(rc) is not int:
            raise AnsibleError("adb_device lookup received invalid exit status from %s" % cmd_label)
        stdout = proc.stdout if isinstance(proc.stdout, str) else ""
        stderr = proc.stderr if isinstance(proc.stderr, str) else ""
        if len(stdout) > _MAX_CMD_OUTPUT_CHARS:
            raise AnsibleError("adb_device lookup stdout exceeded %d chars for %s" % (_MAX_CMD_OUTPUT_CHARS, cmd_label))
        if len(stderr) > _MAX_CMD_OUTPUT_CHARS:
            raise AnsibleError("adb_device lookup stderr exceeded %d chars for %s" % (_MAX_CMD_OUTPUT_CHARS, cmd_label))
        return rc, stdout, _sanitize_error(stderr)
    except AnsibleError:
        raise
    except subprocess.TimeoutExpired as exc:
        raise AnsibleError(
            "adb_device lookup timed out after %.1fs running %s: %s"
            % (effective_timeout, cmd_label, _sanitize_error(exc))
        ) from None
    except (OSError, ValueError, TypeError) as exc:
        raise AnsibleError("adb_device lookup failed to run %s: %s" % (cmd_label, _sanitize_error(exc))) from None
    finally:
        sys.stderr.write("🟢📱🟢 FREE — %s — control-node adb query complete\n" % target)


def _run_command(cmd: Sequence[str]) -> tuple[int, str, str]:
    """Query-class adb call from the control node (#59) — wrap with the
    shared coreutils timeout(1) helper so a wedged shell/adbd can't hang
    this lookup forever, even if this function is ever called directly
    rather than via resolve_adb(). No get_bin_path_fn override here
    (defaults to None, same as every adb_resolve.py caller upstream of
    this function) — that's deliberate: it makes this call share the same
    process-wide resolved-binary cache as the outer run_command_with_timeout()
    wrap resolve_adb() already applies, so the double-wrap guard reliably
    recognizes an already-wrapped incoming cmd and no-ops instead of
    prefixing `timeout` a second time. A get_bin_path_fn that resolves
    differently (e.g. shutil.which, which searches $PATH rather than the
    fixed candidate list) could pick a different absolute path than the
    outer wrap and defeat that guard."""
    try:
        argv, _inner_timeout = _validate_cmd(cmd)
        fast_timeout = _validate_timeout_value(DEFAULT_FAST_TIMEOUT, name="DEFAULT_FAST_TIMEOUT")
        rc, out, err = run_command_with_timeout(_raw_run_command, argv, timeout=fast_timeout)
    except AnsibleError:
        raise
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError) as exc:
        raise AnsibleError("adb_device lookup command failed: %s" % _sanitize_error(exc)) from None
    stdout = out if isinstance(out, str) else ""
    stderr = err if isinstance(err, str) else ""
    if len(stdout) > _MAX_CMD_OUTPUT_CHARS:
        raise AnsibleError("adb_device lookup stdout exceeded %d chars" % _MAX_CMD_OUTPUT_CHARS)
    if len(stderr) > _MAX_CMD_OUTPUT_CHARS:
        raise AnsibleError("adb_device lookup stderr exceeded %d chars" % _MAX_CMD_OUTPUT_CHARS)
    return rc, stdout, _sanitize_error(stderr)


class LookupModule(LookupBase):
    def run(self, terms: Any, variables: Any = None, **kwargs: Any) -> list[str]:
        templar = getattr(self, "_templar", None)
        if templar is None or not callable(getattr(templar, "template", None)):
            raise AnsibleError("adb_device lookup requires a configured templar")
        if variables is not None and not isinstance(variables, Mapping):
            raise AnsibleError("adb_device lookup variables must be a mapping")
        if isinstance(terms, (str, bytes, bytearray, Mapping)) or not isinstance(terms, Sequence):
            raise AnsibleError("adb_device lookup terms must be a sequence")
        if len(terms) > _MAX_TERMS:
            raise AnsibleError("adb_device lookup received too many terms (max %d)" % _MAX_TERMS)

        ret: list[str] = []
        for idx, term in enumerate(terms):
            try:
                _validate_term(term)
                templated = templar.template(term)
                alias = _validate_device_spec(templated, name="device")
            except AnsibleError:
                raise
            except (OSError, ValueError, TypeError) as exc:
                raise AnsibleError("adb_device lookup invalid term %d: %s" % (idx, _sanitize_error(exc))) from None

            try:
                row = device_row(alias)
            except AnsibleError:
                raise
            except (OSError, ValueError, TypeError) as exc:
                raise AnsibleError("adb_device lookup failed reading devices.conf: %s" % _sanitize_error(exc)) from None

            # A host added to the inventory is not in the rendered devices.conf until the
            # next control-node pass; resolve it from its own device_usb_serial meanwhile
            # (an unknown alias passes through resolve_adb unchanged, as a raw serial).
            if row is None:
                hostvars = variables.get("hostvars") if variables is not None else None
                host_entry = hostvars.get(alias) if isinstance(hostvars, Mapping) else None
                serial = host_entry.get("device_usb_serial") if isinstance(host_entry, Mapping) else None
                if serial is not None:
                    if not isinstance(serial, str):
                        raise AnsibleError("adb_device lookup: device_usb_serial must be a string")
                    serial_raw = str.__str__(serial)
                    if serial_raw and serial_raw != "-":
                        try:
                            serial_clean = _validate_device_spec(serial_raw, name="device_usb_serial")
                        except ValueError as exc:
                            raise AnsibleError(
                                "adb_device lookup invalid device_usb_serial: %s" % _sanitize_error(exc)
                            ) from None
                        display.vv(
                            "adb_device: %s not in devices.conf; using inventory device_usb_serial"
                            % _sanitize_label(alias)
                        )
                        alias = serial_clean

            try:
                resolved = resolve_adb(alias, run_command=_run_command)
            except AnsibleError:
                raise
            except (OSError, subprocess.TimeoutExpired, ValueError, TypeError) as exc:
                raise AnsibleError("adb_device lookup failed resolving device: %s" % _sanitize_error(exc)) from None

            if not isinstance(resolved, str):
                raise AnsibleError("adb_device lookup resolved device must be a string")
            resolved_raw = str.__str__(resolved)
            if not resolved_raw or len(resolved_raw) > _MAX_DEVICE_LEN or _has_unsafe_control_or_format(resolved_raw):
                raise AnsibleError("adb_device lookup resolved invalid device value")
            ret.append(resolved_raw)
        return ret
