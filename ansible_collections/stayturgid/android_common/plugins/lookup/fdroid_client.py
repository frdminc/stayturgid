# -*- coding: utf-8 -*-
"""Lookup plugin: preferred fdroidrepos:// activity component."""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
name: fdroid_client
short_description: Preferred F-Droid GUI client activity for fdroidrepos intents
description:
  - Returns the activity component for the highest-preference installed client
    (Neo Store > Droid-ify > F-Droid), defaulting to Neo Store.
options:
  _terms:
    description: ADB device target.
    required: true
"""

EXAMPLES = r"""
- ansible.builtin.set_fact:
    _fdroid_component: "{{ lookup('stayturgid.android_common.fdroid_client', adb_target) }}"
"""

import importlib
import ipaddress
import math
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from typing import Any

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

_adb_packages: Any
_adb_timeout: Any
_diag_redact: Any
try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_packages as _col_adb_packages
    from ansible_collections.stayturgid.android_common.plugins.module_utils import adb_timeout as _col_adb_timeout
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact as _col_diag_redact
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    _adb_packages = importlib.import_module("adb_packages")
    _adb_timeout = importlib.import_module("adb_timeout")
    _diag_redact = importlib.import_module("diag_redact")
else:
    _adb_packages = _col_adb_packages
    _adb_timeout = _col_adb_timeout
    _diag_redact = _col_diag_redact

fdroid_components_for_device: Callable[..., list[str]] = _adb_packages.fdroid_components_for_device
preferred_fdroid_component: Callable[..., str] = _adb_packages.preferred_fdroid_component
DEFAULT_FAST_TIMEOUT: int = _adb_timeout.DEFAULT_FAST_TIMEOUT
run_command_with_timeout: Callable[..., tuple[int, str, str]] = _adb_timeout.run_command_with_timeout
_REDACTED: str = _diag_redact.REDACTED
_shared_sanitize_diagnostic: Callable[..., str] = _diag_redact.sanitize_diagnostic

_ELLIPSIS = "..."

_MAX_TERM_LEN = 1024
_MAX_DEVICE_LEN = 259
_MAX_CMD_ARGS = 32
_MAX_CMD_ARG_LEN = 4096
_MAX_TIMEOUT_SECS = 300
_SUBPROCESS_TIMEOUT_GRACE = 5
_KILL_GRACE_SECONDS = 0.5
_MAX_DIAGNOSTIC_LEN = 4096
_MAX_STDOUT_LEN = 1_048_576
_MAX_TARGET_LEN = 128
_DIAG_MAX_RAW_CHARS = 65_536
_RAW_TAIL_LOOKAHEAD = 4_096

_UNSAFE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ud800-\udfff\ufeff]")
_HOST_OR_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", re.ASCII)
_IPV6_HOST_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\]:([0-9]+)$", re.ASCII)


def _has_unsafe_chars(value: str) -> bool:
    return _UNSAFE_CHARS_RE.search(value) is not None


def _truncate_preserving_redacted(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    suffix = _ELLIPSIS if max_len >= 4 else ""
    budget = max_len - len(suffix)
    cut = budget
    tok_len = len(_REDACTED)
    search_start = max(0, cut - tok_len + 1)
    search_end = min(len(text), cut + tok_len - 1)
    tok_pos = text.find(_REDACTED, search_start, search_end)
    if tok_pos != -1 and tok_pos < cut < tok_pos + tok_len:
        cut = tok_pos
    return text[:cut] + suffix


def _sanitize_diagnostic(text: Any, max_len: int | None = _MAX_DIAGNOSTIC_LEN, *, single_line: bool = False) -> str:
    """Delegate terminal/control/bidi stripping and secret redaction to diag_redact."""
    if max_len is not None and max_len <= 0:
        return ""
    if (
        max_len is not None
        and max_len > _DIAG_MAX_RAW_CHARS
        and isinstance(text, str)
        and len(text) > _DIAG_MAX_RAW_CHARS
    ):
        # Preserve larger stdout caps (e.g. pm list packages) past diag_redact's
        # 64 KiB diagnostic raw cap while keeping input bounded.
        cleaned = _shared_sanitize_diagnostic(
            text[: max_len + _RAW_TAIL_LOOKAHEAD], max_len=None, single_line=single_line
        )
        return _truncate_preserving_redacted(cleaned, max_len)
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=single_line)


def _validate_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit() or port_str.startswith("0"):
        return False
    port = int(port_str)
    return 1 <= port <= 65535


def _validate_host_or_serial(value: str, *, is_host: bool) -> bool:
    if not value or _HOST_OR_SERIAL_RE.match(value) is None:
        return False
    if ".." in value or value.endswith("-"):
        return False
    if is_host:
        if value.endswith("."):
            return False
        if "." in value and all(ch.isdigit() or ch == "." for ch in value):
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                return False
    return True


def _validate_device(device: Any) -> str:
    if not isinstance(device, str):
        raise AnsibleError("fdroid_client lookup requires a string device target")
    if not device or len(device) > _MAX_DEVICE_LEN:
        raise AnsibleError("fdroid_client lookup rejected invalid device target length")
    if _has_unsafe_chars(device) or device != device.strip() or any(ch.isspace() for ch in device):
        raise AnsibleError(
            "fdroid_client lookup rejected invalid device target: %s"
            % _sanitize_diagnostic(device, max_len=64, single_line=True)
        )
    if device.startswith("-"):
        raise AnsibleError(
            "fdroid_client lookup rejected flag-like device target: %s"
            % _sanitize_diagnostic(device, max_len=64, single_line=True)
        )
    if device.startswith("["):
        ipv6_match = _IPV6_HOST_PORT_RE.match(device)
        if ipv6_match is None or not _validate_port(ipv6_match.group(2)):
            raise AnsibleError(
                "fdroid_client lookup rejected invalid IPv6 device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        try:
            ipaddress.IPv6Address(ipv6_match.group(1))
        except ValueError:
            raise AnsibleError(
                "fdroid_client lookup rejected invalid IPv6 device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        return device
    if ":" in device:
        if device.count(":") != 1:
            raise AnsibleError(
                "fdroid_client lookup rejected invalid device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        host, port = device.split(":", 1)
        if not _validate_host_or_serial(host, is_host=True) or not _validate_port(port):
            raise AnsibleError(
                "fdroid_client lookup rejected invalid host:port device target: %s"
                % _sanitize_diagnostic(device, max_len=64, single_line=True)
            )
        return device
    if not _validate_host_or_serial(device, is_host=False):
        raise AnsibleError(
            "fdroid_client lookup rejected invalid device target: %s"
            % _sanitize_diagnostic(device, max_len=64, single_line=True)
        )
    return device


def _validate_raw_term(term: Any) -> str:
    if not isinstance(term, str):
        raise AnsibleError("fdroid_client lookup requires a string device term")
    if not term or len(term) > _MAX_TERM_LEN:
        raise AnsibleError("fdroid_client lookup rejected invalid device term length")
    if _has_unsafe_chars(term) or not term.strip():
        raise AnsibleError("fdroid_client lookup rejected invalid device term characters")
    return term


def _validate_cmd(cmd: Any) -> list[str]:
    if not isinstance(cmd, (list, tuple)) or not (1 <= len(cmd) <= _MAX_CMD_ARGS):
        raise AnsibleError("fdroid_client lookup rejected invalid command vector")
    exec_cmd: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str) or len(arg) > _MAX_CMD_ARG_LEN or _has_unsafe_chars(arg):
            raise AnsibleError("fdroid_client lookup rejected invalid command argument")
        exec_cmd.append(arg)
    executable = exec_cmd[0]
    if not executable or executable.startswith("-"):
        raise AnsibleError("fdroid_client lookup rejected invalid executable")
    base = os.path.basename(executable)
    if base == "timeout":
        if len(exec_cmd) < 3:
            raise AnsibleError("fdroid_client lookup rejected incomplete timeout command")
        secs = exec_cmd[1]
        if (
            not secs.isascii()
            or not secs.isdigit()
            or secs.startswith("0")
            or not (1 <= int(secs) <= _MAX_TIMEOUT_SECS)
        ):
            raise AnsibleError("fdroid_client lookup rejected invalid timeout duration")
        if not exec_cmd[2] or exec_cmd[2].startswith("-") or os.path.basename(exec_cmd[2]) != "adb":
            raise AnsibleError("fdroid_client lookup rejected unexpected timeout target")
        adb_args = exec_cmd[2:]
    elif base == "adb":
        adb_args = exec_cmd
    else:
        raise AnsibleError(
            "fdroid_client lookup rejected unexpected executable: %s"
            % _sanitize_diagnostic(base, max_len=64, single_line=True)
        )
    if "-s" in adb_args:
        idx = adb_args.index("-s")
        if idx + 1 >= len(adb_args):
            raise AnsibleError("fdroid_client lookup rejected incomplete -s option")
        _validate_device(adb_args[idx + 1])
    if len(adb_args) >= 2 and adb_args[1] == "connect":
        if len(adb_args) < 3:
            raise AnsibleError("fdroid_client lookup rejected incomplete connect command")
        _validate_device(adb_args[2])
    return exec_cmd


def _normalize_timeout(timeout: Any, exec_cmd: list[str]) -> float:
    if timeout is None:
        if len(exec_cmd) >= 3 and os.path.basename(exec_cmd[0]) == "timeout":
            cmd_secs = int(exec_cmd[1])
            return float(min(max(cmd_secs + _SUBPROCESS_TIMEOUT_GRACE, 1), _MAX_TIMEOUT_SECS))
        return float(max(1, min(int(DEFAULT_FAST_TIMEOUT), _MAX_TIMEOUT_SECS)))
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise AnsibleError("fdroid_client lookup rejected invalid timeout value")
    if math.isnan(timeout) or math.isinf(timeout) or timeout <= 0 or timeout > _MAX_TIMEOUT_SECS:
        raise AnsibleError("fdroid_client lookup rejected out-of-range timeout value")
    return float(timeout)


def _reap_process_group(proc: Any) -> None:
    """Terminate and reap a subprocess started with start_new_session=True."""
    pgid = getattr(proc, "pid", None)
    try:
        own_pgid: int | None = os.getpgrp()
    except OSError:
        own_pgid = None
    pgid_int = pgid if isinstance(pgid, int) and not isinstance(pgid, bool) and pgid > 0 and pgid != own_pgid else None
    poll_fn = getattr(proc, "poll", None)
    try:
        killpg_ok = False
        if pgid_int is not None:
            try:
                os.killpg(pgid_int, signal.SIGTERM)
                killpg_ok = True
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if not killpg_ok:
            try:
                proc.terminate()
            except (ProcessLookupError, OSError):
                pass

        group_gone = False
        deadline = time.monotonic() + _KILL_GRACE_SECONDS
        if killpg_ok and pgid_int is not None:
            while time.monotonic() < deadline:
                if callable(poll_fn):
                    poll_fn()
                try:
                    os.killpg(pgid_int, 0)
                except ProcessLookupError:
                    group_gone = True
                    break
                except (PermissionError, OSError):
                    break
                time.sleep(0.02)
        else:
            while time.monotonic() < deadline:
                if callable(poll_fn) and poll_fn() is not None:
                    group_gone = True
                    break
                time.sleep(0.02)

        if not group_gone:
            sigkill_ok = False
            if pgid_int is not None:
                try:
                    os.killpg(pgid_int, signal.SIGKILL)
                    sigkill_ok = True
                except (ProcessLookupError, PermissionError, OSError):
                    pass
            if not sigkill_ok:
                try:
                    proc.kill()
                except (ProcessLookupError, OSError):
                    pass

        try:
            proc.wait(timeout=_KILL_GRACE_SECONDS)
        except (subprocess.TimeoutExpired, OSError):
            pass
    finally:
        for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _target_from_cmd(cmd: Any) -> str:
    """Best-effort sanitized device/endpoint label for the device-interaction announcement."""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        return "control-node adb"
    args = cmd[2:] if len(cmd) >= 2 and isinstance(cmd[0], str) and os.path.basename(cmd[0]) == "timeout" else cmd
    if "-s" in args:
        idx = args.index("-s")
        if idx + 1 < len(args) and isinstance(args[idx + 1], str):
            sanitized = _sanitize_diagnostic(args[idx + 1], max_len=_MAX_TARGET_LEN, single_line=True)
            return sanitized or "control-node adb"
    if len(args) >= 3 and args[1] == "connect" and isinstance(args[2], str):
        sanitized = _sanitize_diagnostic(args[2], max_len=_MAX_TARGET_LEN, single_line=True)
        return sanitized or "control-node adb"
    return "control-node adb"


def _raw_run_command(cmd: Any, timeout: float | int | None = None) -> tuple[int, str, str]:
    exec_cmd = _validate_cmd(cmd)
    timeout_secs = _normalize_timeout(timeout, exec_cmd)
    target = _target_from_cmd(exec_cmd)
    sys.stderr.write("🚨📱🚨 USING — %s — control-node adb query (fdroid_client lookup) — ~30s default\n" % target)
    proc: Any = None
    try:
        proc = subprocess.Popen(
            exec_cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
            close_fds=True,
        )
        stdout, stderr = proc.communicate(timeout=timeout_secs)
        rc = proc.returncode
        if not isinstance(rc, int) or isinstance(rc, bool):
            raise AnsibleError(
                "fdroid_client lookup received invalid return code running %s"
                % _sanitize_diagnostic(" ".join(exec_cmd))
            )
        out_str = _sanitize_diagnostic(stdout if isinstance(stdout, str) else "", max_len=_MAX_STDOUT_LEN)
        err_str = _sanitize_diagnostic(stderr if isinstance(stderr, str) else "", max_len=_MAX_DIAGNOSTIC_LEN)
        return rc, out_str, err_str
    except subprocess.TimeoutExpired:
        if proc is not None:
            _reap_process_group(proc)
        raise AnsibleError(
            "fdroid_client lookup timed out after %gs running %s"
            % (timeout_secs, _sanitize_diagnostic(" ".join(exec_cmd)))
        )
    except AnsibleError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        if proc is not None:
            _reap_process_group(proc)
        raise AnsibleError(
            "fdroid_client lookup failed to run %s: %s"
            % (_sanitize_diagnostic(" ".join(exec_cmd)), _sanitize_diagnostic(str(exc)))
        )
    finally:
        sys.stderr.write("🟢📱🟢 FREE — %s — control-node adb query complete\n" % target)


def _run_command(cmd: Any) -> tuple[int, str, str]:
    """Query-class adb call from the control node (#59) — wrap with the
    shared coreutils timeout(1) helper so a wedged shell/adbd can't hang
    this lookup forever, even if this function is ever called directly
    rather than via preferred_fdroid_component()/fdroid_components_for_device().
    No get_bin_path_fn override here (defaults to None, same as every
    adb_shell.py caller upstream of this function) — that's deliberate: it
    makes this call share the same process-wide resolved-binary cache as
    the outer run_command_with_timeout() wrap adb_connect()/adb_shell()
    already apply, so the double-wrap guard reliably recognizes an
    already-wrapped incoming cmd and no-ops instead of prefixing `timeout`
    a second time. A get_bin_path_fn that resolves differently (e.g.
    shutil.which, which searches $PATH rather than the fixed candidate
    list) could pick a different absolute path than the outer wrap and
    defeat that guard."""
    exec_cmd = _validate_cmd(cmd)
    try:
        rc, out, err = run_command_with_timeout(_raw_run_command, exec_cmd, timeout=DEFAULT_FAST_TIMEOUT)
    except AnsibleError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise AnsibleError("fdroid_client lookup failed: %s" % _sanitize_diagnostic(str(exc)))
    if not isinstance(rc, int) or isinstance(rc, bool):
        raise AnsibleError("fdroid_client lookup received invalid return code")
    out_str = _sanitize_diagnostic(out if isinstance(out, str) else "", max_len=_MAX_STDOUT_LEN)
    err_str = _sanitize_diagnostic(err if isinstance(err, str) else "", max_len=_MAX_DIAGNOSTIC_LEN)
    return rc, out_str, err_str


class LookupModule(LookupBase):
    def run(self, terms: Any, variables: Mapping[str, Any] | None = None, **kwargs: Any) -> list[str]:
        if not isinstance(terms, (list, tuple)) or len(terms) != 1:
            raise AnsibleError("fdroid_client lookup requires exactly one device term")
        if variables is not None and not isinstance(variables, Mapping):
            raise AnsibleError("fdroid_client lookup variables must be a mapping")
        wantlist = kwargs.get("wantlist", False)
        if not isinstance(wantlist, bool):
            raise AnsibleError("fdroid_client lookup wantlist must be a boolean")
        raw_term = _validate_raw_term(terms[0])
        templar = getattr(self, "_templar", None)
        if templar is None or not callable(getattr(templar, "template", None)):
            raise AnsibleError("fdroid_client lookup missing templar")
        try:
            templated = templar.template(raw_term)
        except AnsibleError as exc:
            raise AnsibleError("fdroid_client lookup template error: %s" % _sanitize_diagnostic(str(exc)))
        except (TypeError, ValueError) as exc:
            raise AnsibleError("fdroid_client lookup template error: %s" % _sanitize_diagnostic(str(exc)))
        device = _validate_device(templated)
        try:
            if wantlist:
                result = fdroid_components_for_device(_run_command, device)
            else:
                result = [preferred_fdroid_component(_run_command, device)]
        except AnsibleError:
            raise
        except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
            raise AnsibleError("fdroid_client lookup failed: %s" % _sanitize_diagnostic(str(exc)))
        if not isinstance(result, list) or not all(isinstance(item, str) for item in result):
            raise AnsibleError("fdroid_client lookup received invalid component list")
        return result
