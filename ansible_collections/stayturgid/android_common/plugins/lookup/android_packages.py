# -*- coding: utf-8 -*-
"""Lookup plugin: list installed packages on an adb device."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: android_packages
short_description: List installed packages on an adb device
description:
  - Runs C(pm list packages --user 0) over adb on the control node.
  - Optional second term is a regex filter on package names.
options:
  _terms:
    description: ADB device target; optional regex as second term.
    required: true
"""

EXAMPLES = r"""
- ansible.builtin.set_fact:
    has_neo: "{{ neo_store_package in lookup('stayturgid.android_common.android_packages', adb_target) }}"

- ansible.builtin.set_fact:
    fdroid_clients: "{{ lookup('stayturgid.android_common.android_packages', adb_target, 'fdroid|droidify') }}"
"""

import importlib
import ipaddress
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

_adb_packages: Any
_adb_timeout: Any
_diag_redact: Any
try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_packages as _adb_packages
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_timeout as _adb_timeout
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact as _diag_redact
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_packages = importlib.import_module("adb_packages")
    _adb_timeout = importlib.import_module("adb_timeout")
    _diag_redact = importlib.import_module("diag_redact")

packages_matching: Any = _adb_packages.packages_matching
DEFAULT_FAST_TIMEOUT: Any = _adb_timeout.DEFAULT_FAST_TIMEOUT
run_command_with_timeout: Any = _adb_timeout.run_command_with_timeout
_REDACTED: str = _diag_redact.REDACTED
_shared_sanitize_diagnostic: Any = _diag_redact.sanitize_diagnostic


_MAX_TERMS = 2
_MAX_RAW_TERM_LEN = 1024
_MAX_DEVICE_LEN = 256
_MAX_PATTERN_LEN = 256
_MAX_CMD_ARGS = 64
_MAX_CMD_ARG_LEN = 4096
_MAX_TIMEOUT_SECS = 300
_MAX_STDOUT_LEN = 4 * 1024 * 1024
_MAX_DIAG_LEN = 2048
_MAX_QUANTIFIER_BOUND = 64
_REAP_GRACE_SECS = 0.5
_REAP_POLL_SECS = 0.02
_ALLOWED_KWARGS = frozenset({"wantlist"})
_EXPECTED_SHELL_CMD = "pm list packages --user 0"

# Control, DEL, C1, bidi, zero-width, surrogates, BOM, and Unicode line/paragraph separators.
_FORBIDDEN_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]"
)
_IPV6_ENDPOINT_RE = re.compile(r"^\[([0-9A-Fa-f:]+(?:%[A-Za-z0-9._-]{1,32})?)\]:([0-9]{1,5})$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_HOST_PORT_RE = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?):([0-9]{1,5})$")
_IPV4_LIKE_RE = re.compile(r"^[0-9.]+$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
_BACKREF_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[1-9]|\(\?P=")
_PACKAGE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*")


def _has_forbidden_chars(value: str) -> bool:
    return _FORBIDDEN_CHAR_RE.search(value) is not None


def _validate_raw_term(term: Any, label: str, allow_none: bool = False) -> str | None:
    if term is None:
        if allow_none:
            return None
        raise AnsibleError("android_packages lookup %s must be a string" % label)
    if not isinstance(term, str):
        raise AnsibleError("android_packages lookup %s must be a string" % label)
    if len(term) > _MAX_RAW_TERM_LEN:
        raise AnsibleError("android_packages lookup %s exceeds maximum length (%d)" % (label, _MAX_RAW_TERM_LEN))
    if _has_forbidden_chars(term):
        raise AnsibleError("android_packages lookup %s contains forbidden control or bidi characters" % label)
    return term


def _validate_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit():
        return False
    if len(port_str) > 1 and port_str.startswith("0"):
        return False
    port = int(port_str)
    return 1 <= port <= 65535


def _validate_device_spec(device: Any) -> str:
    if not isinstance(device, str):
        raise AnsibleError("android_packages lookup device target must be a string")
    if not device:
        raise AnsibleError("android_packages lookup device target must not be empty")
    if len(device) > _MAX_DEVICE_LEN:
        raise AnsibleError("android_packages lookup device target exceeds maximum length (%d)" % _MAX_DEVICE_LEN)
    if _has_forbidden_chars(device):
        raise AnsibleError("android_packages lookup device target contains forbidden control or bidi characters")
    if device.startswith("-"):
        raise AnsibleError("android_packages lookup device target must not start with '-'")
    if any(ch.isspace() for ch in device):
        raise AnsibleError("android_packages lookup device target must not contain whitespace")
    if ".." in device:
        raise AnsibleError("android_packages lookup device target contains invalid '..' sequence")

    m_v6 = _IPV6_ENDPOINT_RE.match(device)
    if m_v6:
        addr_raw, port_str = m_v6.group(1), m_v6.group(2)
        if not _validate_port(port_str):
            raise AnsibleError("android_packages lookup device target has invalid port")
        if "%" in addr_raw:
            addr_part, zone = addr_raw.split("%", 1)
            if not _ZONE_ID_RE.match(zone):
                raise AnsibleError("android_packages lookup device target has invalid IPv6 zone identifier")
        else:
            addr_part = addr_raw
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            raise AnsibleError("android_packages lookup device target has invalid IPv6 address")
        return device

    m_hp = _HOST_PORT_RE.match(device)
    if m_hp:
        host, port_str = m_hp.group(1), m_hp.group(2)
        if not _validate_port(port_str):
            raise AnsibleError("android_packages lookup device target has invalid port")
        if _IPV4_LIKE_RE.match(host):
            try:
                ipaddress.IPv4Address(host)
            except ValueError:
                raise AnsibleError("android_packages lookup device target has invalid IPv4 address")
        return device

    if ":" not in device and _SERIAL_RE.match(device):
        return device

    raise AnsibleError("android_packages lookup device target is not a valid ADB device spec")


def _check_regex_safety(pattern: str) -> None:
    """Reject backreferences, oversized bounded quantifiers, and nested quantifiers."""
    if _BACKREF_RE.search(pattern):
        raise AnsibleError("android_packages lookup pattern must not contain backreferences")
    stack: list[bool] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            group_has_quant = stack.pop() if stack else False
            i += 1
            if i < n and pattern[i] in "+*{":
                if group_has_quant and _is_repeating_quantifier(pattern, i):
                    raise AnsibleError("android_packages lookup pattern contains nested quantifiers")
                if stack:
                    stack[-1] = True
            elif group_has_quant and stack:
                stack[-1] = True
            continue
        if ch in "+*":
            if stack:
                stack[-1] = True
            i += 1
            continue
        if ch == "{":
            close = pattern.find("}", i + 1)
            if close != -1:
                body = pattern[i + 1 : close]
                if body and all(c.isdigit() or c == "," for c in body):
                    parts = body.split(",")
                    if len(parts) <= 2 and any(parts):
                        for p in parts:
                            if p and int(p) > _MAX_QUANTIFIER_BOUND:
                                raise AnsibleError(
                                    "android_packages lookup pattern quantifier exceeds %d" % _MAX_QUANTIFIER_BOUND
                                )
                        if stack:
                            stack[-1] = True
                        i = close + 1
                        continue
        i += 1


def _is_repeating_quantifier(pattern: str, pos: int) -> bool:
    ch = pattern[pos]
    if ch in "+*":
        return True
    if ch == "{":
        close = pattern.find("}", pos + 1)
        if close == -1:
            return False
        body = pattern[pos + 1 : close]
        parts = body.split(",")
        if len(parts) == 2:
            if not parts[1]:
                return True
            return parts[1].isdigit() and int(parts[1]) > 1
        if len(parts) == 1 and parts[0].isdigit():
            return int(parts[0]) > 1
    return False


def _validate_pattern(pattern: Any) -> str | None:
    if pattern is None:
        return None
    if not isinstance(pattern, str):
        raise AnsibleError("android_packages lookup pattern must be a string")
    if not pattern:
        return None
    if len(pattern) > _MAX_PATTERN_LEN:
        raise AnsibleError("android_packages lookup pattern exceeds maximum length (%d)" % _MAX_PATTERN_LEN)
    if _has_forbidden_chars(pattern):
        raise AnsibleError("android_packages lookup pattern contains forbidden control or bidi characters")
    _check_regex_safety(pattern)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise AnsibleError("android_packages lookup pattern is invalid regex: %s" % _sanitize_diagnostic(str(exc)))
    return pattern


def _validate_timeout_secs(value: Any) -> int:
    if isinstance(value, bool):
        raise AnsibleError("android_packages lookup timeout must be an integer")
    if isinstance(value, int):
        secs = value
    elif isinstance(value, str) and value.isascii() and value.isdigit():
        secs = int(value)
    else:
        raise AnsibleError("android_packages lookup timeout must be a positive integer")
    if secs < 1 or secs > _MAX_TIMEOUT_SECS:
        raise AnsibleError("android_packages lookup timeout must be between 1 and %d seconds" % _MAX_TIMEOUT_SECS)
    return secs


def _is_timeout_bin(arg: str) -> bool:
    return bool(arg) and os.path.basename(arg) == "timeout"


def _is_adb_bin(arg: str) -> bool:
    return arg == "adb" or (os.path.isabs(arg) and os.path.basename(arg) == "adb")


def _validate_cmd(cmd: Any) -> tuple[list[str], int]:
    if not isinstance(cmd, (list, tuple)):
        raise AnsibleError("android_packages lookup command must be a list or tuple")
    if len(cmd) < 1 or len(cmd) > _MAX_CMD_ARGS:
        raise AnsibleError("android_packages lookup command has invalid argument count")
    items: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str):
            raise AnsibleError("android_packages lookup command arguments must be strings")
        if not arg or len(arg) > _MAX_CMD_ARG_LEN:
            raise AnsibleError("android_packages lookup command argument length is invalid")
        if _has_forbidden_chars(arg):
            raise AnsibleError("android_packages lookup command contains forbidden control or bidi characters")
        items.append(arg)

    if items[0].startswith("-"):
        raise AnsibleError("android_packages lookup command executable must not start with '-'")

    if _is_timeout_bin(items[0]):
        if len(items) < 3:
            raise AnsibleError("android_packages lookup timeout-wrapped command is incomplete")
        timeout_secs = _validate_timeout_secs(items[1])
        py_timeout = min(timeout_secs + 5, _MAX_TIMEOUT_SECS + 5)
        args = items[2:]
    else:
        py_timeout = _validate_timeout_secs(DEFAULT_FAST_TIMEOUT)
        args = items

    if not _is_adb_bin(args[0]):
        raise AnsibleError("android_packages lookup only permits adb commands")

    if len(args) == 3 and args[1] == "connect":
        _validate_device_spec(args[2])
        return items, py_timeout
    if len(args) == 5 and args[1] == "-s" and args[3] == "shell" and args[4] == _EXPECTED_SHELL_CMD:
        _validate_device_spec(args[2])
        return items, py_timeout

    raise AnsibleError("android_packages lookup rejected unsupported adb command shape")


def _sanitize_diagnostic(text: Any, max_len: int | None = _MAX_DIAG_LEN, preserve_newlines: bool = False) -> str:
    """Delegate untrusted diagnostic redaction to shared ``diag_redact``."""
    return str(_shared_sanitize_diagnostic(text, max_len=max_len, single_line=not preserve_newlines))


def _safe_format_cmd(cmd: Sequence[str]) -> str:
    return _sanitize_diagnostic(" ".join(cmd), max_len=512)


def _target_from_cmd(cmd: Any) -> str:
    """Best-effort sanitized device/endpoint label for the device-interaction announcement."""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        return "control-node adb"
    if not all(isinstance(part, str) for part in cmd):
        return "control-node adb"
    args = cmd[2:] if len(cmd) >= 3 and _is_timeout_bin(cmd[0]) else cmd
    if "-s" in args:
        idx = args.index("-s")
        if idx + 1 < len(args):
            return _sanitize_diagnostic(args[idx + 1], max_len=128) or "control-node adb"
    if len(args) >= 3 and args[1] == "connect":
        return _sanitize_diagnostic(args[2], max_len=128) or "control-node adb"
    return "control-node adb"


def _close_pipes(proc: Any) -> None:
    for stream_name in ("stdout", "stderr", "stdin"):
        stream = getattr(proc, stream_name, None)
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _can_signal_process_group(pid: int) -> bool:
    if pid <= 0 or not hasattr(os, "killpg"):
        return False
    if hasattr(os, "getpgrp"):
        try:
            if pid == os.getpgrp():
                return False
        except OSError:
            return False
    return True


def _group_alive(pid: int) -> bool:
    if not hasattr(os, "killpg"):
        return False
    try:
        os.killpg(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _reap_process_group(proc: Any) -> None:
    """Terminate and reap a subprocess session after timeout or failure."""
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and not isinstance(pid, bool) and _can_signal_process_group(pid):
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pid, sig)
            except ProcessLookupError:
                break
            except (OSError, PermissionError):
                try:
                    if sig == signal.SIGTERM:
                        proc.terminate()
                    else:
                        proc.kill()
                except OSError:
                    pass
            deadline = time.monotonic() + _REAP_GRACE_SECS
            while time.monotonic() < deadline:
                proc.poll()
                if not _group_alive(pid):
                    break
                time.sleep(_REAP_POLL_SECS)
            if not _group_alive(pid):
                break
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.communicate(timeout=_REAP_GRACE_SECS)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        _close_pipes(proc)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=_REAP_GRACE_SECS)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass


def _coerce_output(value: Any, label: str) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        raise AnsibleError("android_packages lookup received invalid %s type" % label)
    if len(text) > _MAX_STDOUT_LEN:
        raise AnsibleError("android_packages lookup %s exceeded maximum size (%d bytes)" % (label, _MAX_STDOUT_LEN))
    return text


def _is_package_list_cmd(cmd: Sequence[str]) -> bool:
    args = cmd[2:] if len(cmd) >= 3 and _is_timeout_bin(cmd[0]) else cmd
    return len(args) == 5 and args[1] == "-s" and args[3] == "shell" and args[4] == _EXPECTED_SHELL_CMD


def _validate_package_name(name: str) -> str:
    if not _PACKAGE_NAME_RE.fullmatch(name):
        raise AnsibleError("android_packages lookup received invalid package identifier")
    return name


def _normalize_success_stdout(cmd: Sequence[str], out_text: str) -> str:
    """Preserve valid package-list stdout verbatim while sanitizing non-package lines."""
    if not _is_package_list_cmd(cmd):
        return _sanitize_diagnostic(out_text, max_len=_MAX_DIAG_LEN, preserve_newlines=True)
    out_lines: list[str] = []
    for part in out_text.split("\n"):
        has_cr = part.endswith("\r")
        body = part[:-1] if has_cr else part
        stripped = body.strip()
        if not stripped:
            out_lines.append(part)
        elif stripped.startswith("package:"):
            _validate_package_name(stripped.split(":", 1)[1])
            out_lines.append(part)
        else:
            cleaned = _sanitize_diagnostic(body, max_len=_MAX_DIAG_LEN, preserve_newlines=False)
            out_lines.append(cleaned + ("\r" if has_cr else ""))
    return "\n".join(out_lines)


def _raw_run_command(cmd: Sequence[str]) -> tuple[int, str, str]:
    validated_cmd, py_timeout = _validate_cmd(cmd)
    target = _target_from_cmd(validated_cmd)
    proc: Any = None
    sys.stderr.write("🚨📱🚨 USING — %s — control-node adb query (android_packages lookup) — ~30s default\n" % target)
    try:
        try:
            proc = subprocess.Popen(
                validated_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                start_new_session=True,
            )
            raw_out, raw_err = proc.communicate(timeout=py_timeout)
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise AnsibleError(
                "android_packages lookup timed out running %s: %s"
                % (_safe_format_cmd(validated_cmd), _sanitize_diagnostic(str(exc)))
            )
        except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise AnsibleError(
                "android_packages lookup failed to run %s: %s"
                % (_safe_format_cmd(validated_cmd), _sanitize_diagnostic(str(exc)))
            )

        rc = proc.returncode
        if not isinstance(rc, int) or isinstance(rc, bool):
            raise AnsibleError("android_packages lookup received invalid return code")
        out_text = _coerce_output(raw_out, "stdout")
        err_text = _coerce_output(raw_err, "stderr")
        safe_err = _sanitize_diagnostic(err_text, max_len=_MAX_DIAG_LEN)
        if rc != 0:
            safe_out = _sanitize_diagnostic(out_text, max_len=_MAX_DIAG_LEN)
        else:
            safe_out = _normalize_success_stdout(validated_cmd, out_text)
        return rc, safe_out, safe_err
    finally:
        sys.stderr.write("🟢📱🟢 FREE — %s — control-node adb query complete\n" % target)


def _run_command(cmd: Sequence[str]) -> tuple[int, str, str]:
    """Query-class adb call from the control node (#59) — wrap with the
    shared coreutils timeout(1) helper so a wedged shell/adbd can't hang
    this lookup forever, even if this function is ever called directly
    rather than via packages_matching(). No get_bin_path_fn override here
    (defaults to None, same as every adb_shell.py caller upstream of this
    function) — that's deliberate: it makes this call share the same
    process-wide resolved-binary cache as the outer run_command_with_timeout()
    wrap adb_connect()/adb_shell() already apply, so the double-wrap guard
    reliably recognizes an already-wrapped incoming cmd and no-ops instead
    of prefixing `timeout` a second time. A get_bin_path_fn that resolves
    differently (e.g. shutil.which, which searches $PATH rather than the
    fixed candidate list) could pick a different absolute path than the
    outer wrap and defeat that guard."""
    validated_cmd, _ = _validate_cmd(cmd)
    timeout_secs = _validate_timeout_secs(DEFAULT_FAST_TIMEOUT)
    try:
        rc, out, err = run_command_with_timeout(_raw_run_command, validated_cmd, timeout=timeout_secs)
    except AnsibleError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise AnsibleError("android_packages lookup command execution failed: %s" % _sanitize_diagnostic(str(exc)))
    if not isinstance(rc, int) or isinstance(rc, bool):
        raise AnsibleError("android_packages lookup received invalid return code")
    out_text = _coerce_output(out, "stdout")
    err_text = _coerce_output(err, "stderr")
    safe_err = _sanitize_diagnostic(err_text, max_len=_MAX_DIAG_LEN)
    if rc != 0:
        safe_out = _sanitize_diagnostic(out_text, max_len=_MAX_DIAG_LEN)
    else:
        safe_out = _normalize_success_stdout(validated_cmd, out_text)
    return rc, safe_out, safe_err


class LookupModule(LookupBase):
    def run(
        self,
        terms: Sequence[Any],
        variables: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> list[str]:
        if variables is not None and not isinstance(variables, Mapping):
            raise AnsibleError("android_packages lookup variables must be a mapping")
        unexpected = set(kwargs) - _ALLOWED_KWARGS
        if unexpected:
            raise AnsibleError(
                "android_packages lookup received unsupported option(s): %s"
                % _sanitize_diagnostic(", ".join(sorted(str(k) for k in unexpected)))
            )
        if "wantlist" in kwargs and not isinstance(kwargs["wantlist"], bool):
            raise AnsibleError("android_packages lookup wantlist option must be a boolean")
        if not isinstance(terms, (list, tuple)):
            raise AnsibleError("android_packages lookup terms must be a list or tuple")
        if not terms:
            raise AnsibleError("android_packages lookup requires at least a device term")
        if len(terms) > _MAX_TERMS:
            raise AnsibleError(
                "android_packages lookup accepts at most %d terms (device, optional pattern)" % _MAX_TERMS
            )

        raw_device = _validate_raw_term(terms[0], "device term")
        raw_pattern = _validate_raw_term(terms[1], "pattern term", allow_none=True) if len(terms) > 1 else None

        templar = getattr(self, "_templar", None)
        if templar is None or not callable(getattr(templar, "template", None)):
            raise AnsibleError("android_packages lookup requires an active templar")
        try:
            templated_device = templar.template(raw_device)
            templated_pattern = templar.template(raw_pattern) if raw_pattern is not None else None
        except AnsibleError as exc:
            raise AnsibleError("android_packages lookup templating failed: %s" % _sanitize_diagnostic(str(exc)))
        except (TypeError, ValueError) as exc:
            raise AnsibleError("android_packages lookup templating failed: %s" % _sanitize_diagnostic(str(exc)))

        device = _validate_device_spec(templated_device)
        pattern = _validate_pattern(templated_pattern)
        try:
            result = packages_matching(_run_command, device, pattern=pattern)
        except AnsibleError:
            raise
        except (OSError, subprocess.SubprocessError, re.error, ValueError, TypeError) as exc:
            raise AnsibleError("android_packages lookup failed: %s" % _sanitize_diagnostic(str(exc)))
        if not isinstance(result, list) or not all(isinstance(item, str) for item in result):
            raise AnsibleError("android_packages lookup returned an invalid package list")
        for item in result:
            _validate_package_name(item)
        return result
