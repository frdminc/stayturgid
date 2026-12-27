#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: native_agent_config
short_description: Reconcile stayturgid native-agent peer configuration over ADB
description:
  - Writes the complete peer target assignment consumed by the native agent.
  - Compares parsed JSON, so formatting differences do not cause false changes.
  - Supports check mode and fails closed when the desired file cannot be installed.
options:
  device:
    description: ADB device serial or C(host:5555) target.
    type: str
    required: true
  package:
    description: Installed native-agent package id.
    type: str
    default: org.stayturgid.agent
  targets:
    description: Complete desired list of peer ADB targets.
    type: list
    elements: str
    required: true
  shizuku_package:
    description: Shizuku package to start on each peer target.
    type: str
    default: moe.shizuku.privileged.api
  connect:
    description: Run C(adb connect) before other operations.
    type: bool
    default: true
"""

RETURN = r"""
changed:
  description: Whether the peer configuration changed.
  type: bool
path:
  description: Reconciled device path.
  type: str
"""

import errno
import ipaddress
import json
import math
import os
import re
import shlex
import stat
import sys
import tempfile
import unicodedata
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_shell import (
    adb_connect,
    adb_shell,
    normalize_adb_output,
    package_installed,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

try:
    from ansible_collections.stayturgid.android_common.plugins.module_utils.adb_timeout import (
        DEFAULT_SLOW_TIMEOUT,
        run_command_with_timeout,
    )
except ImportError:
    _mod_utils = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "module_utils")
    if _mod_utils not in sys.path:
        sys.path.insert(0, _mod_utils)
    import adb_timeout as _adb_timeout

    DEFAULT_SLOW_TIMEOUT = _adb_timeout.DEFAULT_SLOW_TIMEOUT
    run_command_with_timeout = _adb_timeout.run_command_with_timeout

_MAX_CONFIG_BYTES = 256 * 1024
_MAX_JSON_DEPTH = 16
_MAX_JSON_NODES = 4096
_MAX_JSON_INT_DIGITS = 64
_MAX_JSON_FRAC_DIGITS = 64
_MAX_JSON_EXP = 308
_MAX_TARGETS = 256
_MAX_IDENTIFIER_LEN = 255
_MAX_TIMEOUT_SECONDS = 3600
_MAX_DIAGNOSTIC_LEN = 2048

_IGNORED_FSYNC_ERRNOS = frozenset(
    err
    for err in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if err is not None
)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SHELL_META_RE = re.compile(r"[;&|`$<>\\(){}\[\]!#*?~'\"]")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_DEVICE_SAFE_RE = re.compile(r"^[A-Za-z0-9._: -]+$")
_DEVICE_MDNS_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?$"
)
_BRACKET_HOSTPORT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_HEX4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
_JSON_WS_RE = re.compile(r"[ \t\r\n]*")
_JSON_STR_CHUNK_RE = re.compile(r'["\\\x00-\x1f]')
_JSON_NUMBER_RE = re.compile(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?")
_JSON_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}

_J_OBJ_START_OR_END = 0
_J_OBJ_KEY = 1
_J_OBJ_COLON = 2
_J_OBJ_VAL = 3
_J_OBJ_COMMA_OR_END = 4
_J_ARR_START_OR_END = 5
_J_ARR_VAL = 6
_J_ARR_COMMA_OR_END = 7


def _sanitize_diagnostic(value: object, max_len: Optional[int] = None) -> str:
    """Delegate untrusted diagnostic redaction to the shared ``diag_redact`` module_util."""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


def _has_unsafe_control(value: str) -> bool:
    if _CONTROL_RE.search(value) is not None:
        return True
    for ch in value:
        if ord(ch) > 0x9F and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _validate_nonempty_str(value: object, name: str, max_len: int = _MAX_IDENTIFIER_LEN) -> str:
    if type(value) is not str:
        raise ValueError("%s must be a string" % name)
    if not value or value != value.strip():
        raise ValueError("%s must be non-empty and trimmed" % name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (name, max_len))
    if _has_unsafe_control(value):
        raise ValueError("%s contains forbidden control characters" % name)
    return value


def _validate_package(value: object, name: str = "package") -> str:
    pkg = _validate_nonempty_str(value, name)
    if pkg.startswith("-"):
        raise ValueError("%s must not start with '-'" % name)
    if _SHELL_META_RE.search(pkg) is not None or "/" in pkg or ".." in pkg:
        raise ValueError("%s contains forbidden characters" % name)
    if _PACKAGE_RE.match(pkg) is None:
        raise ValueError("%s is not a valid Android package id" % name)
    return pkg


def _validate_host_or_ipv4(host: str, name: str) -> None:
    if not host or host.startswith("-") or ".." in host:
        raise ValueError("%s has invalid host" % name)
    if _HOSTNAME_RE.match(host) is None:
        raise ValueError("%s has invalid host" % name)
    for label in host.split("."):
        if not label or label.startswith("-") or label.endswith("-"):
            raise ValueError("%s has invalid host label" % name)


def _validate_port(port_text: str, name: str) -> None:
    if not port_text or _ASCII_DIGITS_RE.match(port_text) is None:
        raise ValueError("%s has invalid port" % name)
    if len(port_text) > 1 and port_text[0] == "0":
        raise ValueError("%s has invalid port" % name)
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError("%s port must be in 1..65535" % name)


def _validate_device(value: object) -> str:
    device = _validate_nonempty_str(value, "device")
    if device.startswith("-"):
        raise ValueError("device must not start with '-'")
    if "/" in device or "\\" in device or ".." in device:
        raise ValueError("device contains forbidden path characters")
    bracket_match = _BRACKET_HOSTPORT_RE.match(device)
    if bracket_match is not None:
        try:
            ipaddress.IPv6Address(bracket_match.group(1))
        except ValueError:
            raise ValueError("device has invalid IPv6 address") from None
        _validate_port(bracket_match.group(2), "device")
        return device
    if _DEVICE_MDNS_RE.fullmatch(device) is not None:
        return device
    if _SHELL_META_RE.search(device) is not None or _DEVICE_SAFE_RE.match(device) is None:
        raise ValueError("device contains forbidden characters")
    return device


def _validate_target(value: object) -> str:
    target = _validate_nonempty_str(value, "target")
    if target.startswith("-"):
        raise ValueError("target must not start with '-'")
    if " " in target or "/" in target or "\\" in target:
        raise ValueError("target contains forbidden characters")
    bracket_match = _BRACKET_HOSTPORT_RE.match(target)
    if bracket_match is not None:
        try:
            ipaddress.IPv6Address(bracket_match.group(1))
        except ValueError:
            raise ValueError("target has invalid IPv6 address") from None
        _validate_port(bracket_match.group(2), "target")
        return target
    if _SHELL_META_RE.search(target) is not None:
        raise ValueError("target contains forbidden characters")
    if ":" in target:
        host, sep, port_text = target.partition(":")
        if not sep or ":" in port_text:
            raise ValueError("target has invalid host:port format")
        _validate_host_or_ipv4(host, "target")
        _validate_port(port_text, "target")
    else:
        _validate_host_or_ipv4(target, "target")
    return target


def _validate_targets(value: object, allow_tuple: bool = False) -> List[str]:
    if type(value) is list:
        items = value
    elif allow_tuple and type(value) is tuple:
        items = list(value)
    else:
        raise ValueError("targets must be a list")
    if len(items) > _MAX_TARGETS:
        raise ValueError("targets exceeds maximum count (%d)" % _MAX_TARGETS)
    return [_validate_target(item) for item in items]


def _validate_bool(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % name)
    return value


def _validate_timeout(value: object) -> Union[int, float]:
    if type(value) is int:
        if value <= 0 or value > _MAX_TIMEOUT_SECONDS:
            raise ValueError("timeout must be in 1..%d" % _MAX_TIMEOUT_SECONDS)
        return value
    if type(value) is float:
        if not math.isfinite(value) or value <= 0.0 or value > float(_MAX_TIMEOUT_SECONDS):
            raise ValueError("timeout must be finite and in (0, %d]" % _MAX_TIMEOUT_SECONDS)
        return value
    raise ValueError("timeout must be an int or float")


def _validate_tmpdir(value: object) -> str:
    tmpdir = _validate_nonempty_str(value, "tmpdir", max_len=4096)
    if not os.path.isabs(tmpdir):
        raise ValueError("tmpdir must be an absolute path")
    if ".." in tmpdir.split(os.sep):
        raise ValueError("tmpdir must not contain '..' path segments")
    try:
        st = os.lstat(tmpdir)
    except OSError as exc:
        raise ValueError("tmpdir is not accessible: %s" % exc.strerror) from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("tmpdir must be a non-symlink directory")
    return tmpdir


def _fsync_ignore_unsupported(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _IGNORED_FSYNC_ERRNOS:
            raise


def _fsync_directory(dir_path: str) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        dir_fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno in _IGNORED_FSYNC_ERRNOS:
            return
        raise
    try:
        _fsync_ignore_unsupported(dir_fd)
    finally:
        os.close(dir_fd)


def _write_temp_config(tmpdir: str, content: str) -> str:
    if type(content) is not str:
        raise ValueError("config content must be a string")
    if len(content) > _MAX_CONFIG_BYTES:
        raise ValueError("config content exceeds byte limit")
    try:
        payload = content.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise ValueError("config content contains invalid UTF-8") from None
    if len(payload) > _MAX_CONFIG_BYTES:
        raise ValueError("config content exceeds byte limit")

    fd, tmp_path = tempfile.mkstemp(prefix="stayturgid-peer-", suffix=".json", dir=tmpdir)
    keep = False
    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("temporary staging file is not a regular file")
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                chunk = os.write(fd, view[written:])
                if chunk <= 0:
                    raise OSError(errno.EIO, "short write to staging file")
                written += chunk
            _fsync_ignore_unsupported(fd)
        finally:
            os.close(fd)
        _fsync_directory(tmpdir)
        keep = True
        return tmp_path
    finally:
        if not keep:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _decode_json_string(text: str, start: int, collect: bool) -> Optional[Tuple[str, int]]:
    n = len(text)
    if start >= n or text[start] != '"':
        return None
    pos = start + 1
    parts: Optional[List[str]] = [] if collect else None
    while pos < n:
        m = _JSON_STR_CHUNK_RE.search(text, pos)
        if m is None:
            return None
        if parts is not None and m.start() > pos:
            parts.append(text[pos : m.start()])
        ch = m.group(0)
        if ch == '"':
            return ("".join(parts) if parts is not None else "", m.end())
        if ch != "\\":
            return None
        esc_pos = m.end()
        if esc_pos >= n:
            return None
        esc = text[esc_pos]
        mapped = _JSON_ESCAPES.get(esc)
        if mapped is not None:
            if parts is not None:
                parts.append(mapped)
            pos = esc_pos + 1
            continue
        if esc != "u" or esc_pos + 5 > n:
            return None
        hex1 = text[esc_pos + 1 : esc_pos + 5]
        if _HEX4_RE.match(hex1) is None:
            return None
        code = int(hex1, 16)
        if 0xD800 <= code <= 0xDBFF:
            if esc_pos + 11 > n or text[esc_pos + 5 : esc_pos + 7] != "\\u":
                return None
            hex2 = text[esc_pos + 7 : esc_pos + 11]
            if _HEX4_RE.match(hex2) is None:
                return None
            low = int(hex2, 16)
            if not (0xDC00 <= low <= 0xDFFF):
                return None
            if parts is not None:
                parts.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
            pos = esc_pos + 11
            continue
        if 0xDC00 <= code <= 0xDFFF:
            return None
        if parts is not None:
            parts.append(chr(code))
        pos = esc_pos + 5
    return None


def _parse_json_number_end(text: str, pos: int) -> int:
    m = _JSON_NUMBER_RE.match(text, pos)
    if m is None:
        return -1
    int_part = m.group(2)
    frac_part = m.group(3)
    exp_part = m.group(4)
    if len(int_part) > _MAX_JSON_INT_DIGITS:
        return -1
    if frac_part is not None and len(frac_part) > _MAX_JSON_FRAC_DIGITS:
        return -1
    if exp_part is not None:
        digits = exp_part[1:] if exp_part[0] in ("+", "-") else exp_part
        stripped = digits.lstrip("0")
        if len(stripped) > 3:
            return -1
        if not exp_part.startswith("-") and stripped and int(stripped) > _MAX_JSON_EXP:
            return -1
    if frac_part is not None or exp_part is not None:
        try:
            fval = float(m.group(0))
        except ValueError:
            return -1
        if not math.isfinite(fval):
            return -1
    return m.end()


def _skip_json_ws(text: str, pos: int) -> int:
    m = _JSON_WS_RE.match(text, pos)
    return m.end() if m is not None else pos


def _prevalidate_json_object(text: str) -> bool:
    """Iterative O(N) JSON validator enforcing bounds, strict UTF-16, finite numbers, and unique keys."""
    n = len(text)
    if n == 0 or n > _MAX_CONFIG_BYTES:
        return False
    try:
        raw = text.encode("utf-8", "strict")
    except UnicodeEncodeError:
        return False
    if len(raw) > _MAX_CONFIG_BYTES:
        return False

    pos = _skip_json_ws(text, 0)
    if pos >= n or text[pos] != "{":
        return False
    stack: List[Tuple[int, Optional[Set[str]]]] = [(_J_OBJ_START_OR_END, set())]
    pos += 1
    nodes = 1

    while stack:
        pos = _skip_json_ws(text, pos)
        if pos >= n:
            return False
        state, seen_keys = stack[-1]
        ch = text[pos]

        if state == _J_OBJ_START_OR_END:
            if ch == "}":
                stack.pop()
                pos += 1
                continue
            decoded = _decode_json_string(text, pos, collect=True)
            if decoded is None or seen_keys is None:
                return False
            key, pos = decoded
            if key in seen_keys:
                return False
            seen_keys.add(key)
            stack[-1] = (_J_OBJ_COLON, seen_keys)
            continue

        if state == _J_OBJ_KEY:
            decoded = _decode_json_string(text, pos, collect=True)
            if decoded is None or seen_keys is None:
                return False
            key, pos = decoded
            if key in seen_keys:
                return False
            seen_keys.add(key)
            stack[-1] = (_J_OBJ_COLON, seen_keys)
            continue

        if state == _J_OBJ_COLON:
            if ch != ":":
                return False
            pos += 1
            stack[-1] = (_J_OBJ_VAL, seen_keys)
            continue

        if state == _J_OBJ_COMMA_OR_END:
            if ch == ",":
                pos += 1
                stack[-1] = (_J_OBJ_KEY, seen_keys)
                continue
            if ch == "}":
                stack.pop()
                pos += 1
                continue
            return False

        if state == _J_ARR_START_OR_END:
            if ch == "]":
                stack.pop()
                pos += 1
                continue
            stack[-1] = (_J_ARR_COMMA_OR_END, None)
        elif state == _J_ARR_COMMA_OR_END:
            if ch == ",":
                pos += 1
                stack[-1] = (_J_ARR_VAL, None)
                continue
            if ch == "]":
                stack.pop()
                pos += 1
                continue
            return False
        elif state == _J_OBJ_VAL:
            stack[-1] = (_J_OBJ_COMMA_OR_END, seen_keys)
        elif state == _J_ARR_VAL:
            stack[-1] = (_J_ARR_COMMA_OR_END, None)
        else:
            return False

        nodes += 1
        if nodes > _MAX_JSON_NODES:
            return False
        if ch == "{":
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            stack.append((_J_OBJ_START_OR_END, set()))
            pos += 1
        elif ch == "[":
            if len(stack) >= _MAX_JSON_DEPTH:
                return False
            stack.append((_J_ARR_START_OR_END, None))
            pos += 1
        elif ch == '"':
            decoded_val = _decode_json_string(text, pos, collect=False)
            if decoded_val is None:
                return False
            pos = decoded_val[1]
        elif text.startswith("true", pos):
            pos += 4
        elif text.startswith("false", pos):
            pos += 5
        elif text.startswith("null", pos):
            pos += 4
        elif ch == "-" or ("0" <= ch <= "9"):
            num_end = _parse_json_number_end(text, pos)
            if num_end == -1:
                return False
            pos = num_end
        else:
            return False

    pos = _skip_json_ws(text, pos)
    return pos == n


def _reject_json_constant(token: str) -> Any:
    raise ValueError("invalid JSON constant: %s" % token)


def _strict_object_pairs(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = val
    return result


def desired_config(targets: object, shizuku_package: object) -> Dict[str, Any]:
    validated_targets = _validate_targets(targets, allow_tuple=True)
    validated_shizuku = _validate_package(shizuku_package, "shizuku_package")
    return {
        "shizuku_pkg": validated_shizuku,
        "targets": validated_targets,
    }


def parse_config(text: object) -> Optional[Dict[str, Any]]:
    if type(text) is not str:
        return None
    if not _prevalidate_json_object(text):
        return None
    try:
        value = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_json_constant,
        )
    except (TypeError, ValueError):
        return None
    return value if type(value) is dict else None


def external_config_path(package: object) -> str:
    validated_package = _validate_package(package, "package")
    return "/sdcard/Android/data/%s/files/peer.json" % validated_package


def _fail_sanitized(module: Any, prefix: str, detail: object) -> None:
    sanitized = _sanitize_diagnostic(detail, max_len=_MAX_DIAGNOSTIC_LEN)
    module.fail_json(msg="%s%s" % (prefix, sanitized))


def install_config(module: Any, device: object, package: object, content: object) -> str:
    try:
        validated_device = _validate_device(device)
        validated_package = _validate_package(package, "package")
        destination = external_config_path(validated_package)
        tmpdir = _validate_tmpdir(module.tmpdir)
        timeout = _validate_timeout(DEFAULT_SLOW_TIMEOUT)
    except ValueError as exc:
        _fail_sanitized(module, "native-agent config validation failed: ", str(exc))
        raise

    staging = "/data/local/tmp/stayturgid-peer.json"
    safe_device = _sanitize_diagnostic(validated_device)
    try:
        if type(content) is not str:
            raise ValueError("config content must be a string")
        tmp_path = _write_temp_config(tmpdir, content)
    except (OSError, ValueError) as exc:
        _fail_sanitized(module, "native-agent config local staging failed: ", str(exc))
        raise

    try:
        sys.stderr.write("🚨📱🚨 USING — %s — push native-agent peer config — ~3 min\n" % safe_device)
        rc, _out, err = run_command_with_timeout(
            module.run_command,
            ["adb", "-s", validated_device, "push", tmp_path, staging],
            timeout=timeout,
            get_bin_path_fn=module.get_bin_path,
        )
        sys.stderr.write("🟢📱🟢 FREE — %s — push native-agent peer config complete\n" % safe_device)
        if rc != 0:
            _fail_sanitized(module, "native-agent config staging failed: ", normalize_adb_output(err))
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    directory = destination.rsplit("/", 1)[0]
    staged_dest = destination + ".tmp"
    remote_cmd = "mkdir -p -- %s && cp -- %s %s && mv -f -- %s %s; rc=$?; rm -f -- %s %s; exit $rc" % tuple(
        shlex.quote(path) for path in (directory, staging, staged_dest, staged_dest, destination, staged_dest, staging)
    )
    rc, _out, err = adb_shell(module.run_command, validated_device, remote_cmd)
    if rc != 0:
        _fail_sanitized(
            module,
            "native-agent config install failed at %s: " % destination,
            normalize_adb_output(err),
        )
    return destination


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            package=dict(type="str", default="org.stayturgid.agent"),
            targets=dict(type="list", elements="str", required=True),
            shizuku_package=dict(type="str", default="moe.shizuku.privileged.api"),
            connect=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        package = _validate_package(module.params["package"], "package")
        targets = _validate_targets(module.params["targets"], allow_tuple=False)
        shizuku_package = _validate_package(module.params["shizuku_package"], "shizuku_package")
        connect = _validate_bool(module.params["connect"], "connect")
        destination = external_config_path(package)
        wanted = desired_config(targets, shizuku_package)
    except ValueError as exc:
        _fail_sanitized(module, "invalid parameter: ", str(exc))
        return

    if connect and not module.check_mode:
        adb_connect(module.run_command, device)
    if not package_installed(module.run_command, device, package):
        _fail_sanitized(module, "", "%s is not installed on %s" % (package, device))
        return

    rc, out, _err = adb_shell(module.run_command, device, "cat -- %s" % shlex.quote(destination))
    current = parse_config(normalize_adb_output(out)) if rc == 0 else None
    if current == wanted:
        module.exit_json(changed=False, path=destination)
        return
    if module.check_mode:
        module.exit_json(changed=True, path=destination)
        return

    content = json.dumps(wanted, indent=2, sort_keys=True) + "\n"
    install_config(module, device, package, content)

    rc, out, err = adb_shell(module.run_command, device, "cat -- %s" % shlex.quote(destination))
    actual = parse_config(normalize_adb_output(out)) if rc == 0 else None
    if actual != wanted:
        _fail_sanitized(
            module,
            "native-agent config verification failed at %s: " % destination,
            normalize_adb_output(err or out),
        )
        return
    module.exit_json(changed=True, path=destination)


if __name__ == "__main__":
    main()
