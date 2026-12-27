#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_ssh_bootstrap
short_description: Bootstrap Termux SSH authorized_keys over adb (pre-SSH)
description:
  - Installs control-node SSH public keys into Termux C(~/.ssh/authorized_keys)
    via C(adb push) and C(run-as com.termux) — the pre-SSH path before Ansible
    can connect on port 8022.
  - Optionally installs C(openssh) and starts C(sshd).
  - Requires a debuggable Termux build where C(run-as com.termux) succeeds.
  - Runs on the control node; use with C(delegate_to: localhost).
  - Ongoing key sync after SSH works belongs in C(ansible.posix.authorized_key)
    (see C(termux_userland) role).
options:
  device:
    description: ADB device serial or C(host:5555) wireless target.
    type: str
    required: true
  connect:
    description: Run C(adb connect) before other operations (wireless targets).
    type: bool
    default: true
  keys_dir:
    description: Directory searched for C(termux_key.pub) (every C(*.pub) when it
      is absent) when C(public_key_files) and C(public_keys) are omitted.
    type: path
    default: "~/.ssh"
  public_key_files:
    description: Explicit public key file paths on the control node (overrides C(keys_dir) discovery).
    type: list
    elements: path
    default: []
  public_keys:
    description: SSH public key lines to install (overrides file discovery).
    type: list
    elements: str
    default: []
  install_openssh:
    description: Run C(pkg install -y openssh) when the sshd binary is missing.
    type: bool
    default: true
  start_sshd:
    description: Start C(sshd) when it is not already running.
    type: bool
    default: true
  termux_package:
    description: Termux application package name.
    type: str
    default: com.termux
  host:
    description: Fleet host name used in the C(hermes-ping) sent when the phone is
      locked or asleep. The module waits (up to ten minutes) for an unlocked screen
      before it types C(sshd) into Termux. Defaults to C(device).
    type: str
"""

EXAMPLES = r"""
- name: Bootstrap Termux SSH before fleet deploy
  stayturgid.termux.termux_ssh_bootstrap:
    device: "{{ lookup('stayturgid.android_common.adb_device', inventory_hostname) }}"
    keys_dir: "{{ stayturgid_ssh_keys_dir }}"
  delegate_to: localhost

- name: Bootstrap with explicit key files
  stayturgid.termux.termux_ssh_bootstrap:
    device: EXAMPLE-SERIAL-ONEUI
    public_key_files:
      - "{{ lookup('env', 'HOME') }}/.ssh/termux_key.pub"
    connect: false
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: True when keys, openssh, or sshd state changed.
  type: bool
keys_changed:
  type: bool
openssh_changed:
  type: bool
sshd_changed:
  type: bool
run_as_available:
  type: bool
public_key_count:
  type: int
"""

import ipaddress
import os
import re
import stat
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.termux_run_as import (
    FLEET_PUBKEY_NAME,
    bootstrap_device,
)

_HEREDOC_SENTINEL = "STAYTURGID_KEYS_EOF"
_MAX_PUBKEY_FILES = 64
_MAX_PUBKEY_COUNT = 256
_MAX_PUBKEY_FILE_BYTES = 1024 * 1024
_MAX_PUBKEY_TOTAL_BYTES = 1024 * 1024
_MAX_PUBKEY_LINE_BYTES = 16384
_MAX_PARAM_LEN = 255
_MAX_PATH_LEN = 4096
_MAX_ERROR_MSG_CHARS = 4096
_MAX_CMD_ERR_CHARS = 262144

_SAFE_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
)
_SAFE_DIR_FLAGS = _SAFE_OPEN_FLAGS | getattr(os, "O_DIRECTORY", 0)

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ALLOWED_PUBKEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    }
)

_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_DEVICE_MDNS_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?: [A-Za-z0-9._-]+)*(?: \([1-9][0-9]*\))?\._adb-tls-(?:connect|pairing)\._tcp\.?$"
)
_HOST_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,248}$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_BRACKETED_IPV6_PORT_RE = re.compile(r"^\[([0-9A-Fa-f:]+)\]:([0-9]{1,5})$")
_ANDROID_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _has_forbidden_char(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _assert_clean_text(value: Any, field_name: str, *, max_len: int) -> str:
    if type(value) is not str:
        raise ValueError("%s must be a string" % field_name)
    if not value or value != value.strip():
        raise ValueError("%s must be a non-empty trimmed string" % field_name)
    if len(value) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (field_name, max_len))
    if _has_forbidden_char(value):
        raise ValueError("%s contains forbidden control or Unicode characters" % field_name)
    return value


def _has_dotdot_segment(path: str) -> bool:
    return any(segment == ".." for segment in path.split("/"))


def _validated_home() -> str:
    home = os.environ.get("HOME")
    if home is None:
        raise ValueError("HOME must be set to expand '~' paths")
    cleaned = _assert_clean_text(home, "HOME", max_len=_MAX_PATH_LEN)
    if not os.path.isabs(cleaned):
        raise ValueError("HOME must be an absolute path")
    if _has_dotdot_segment(cleaned):
        raise ValueError("HOME must not contain '..' path segments")
    return cleaned


def _validate_and_expand_path(raw_path: Any, field_name: str) -> str:
    path = _assert_clean_text(raw_path, field_name, max_len=_MAX_PATH_LEN)
    if _has_dotdot_segment(path):
        raise ValueError("%s must not contain '..' path segments" % field_name)
    if path == "~":
        return _validated_home()
    if path.startswith("~/"):
        suffix = path[2:]
        if not suffix:
            return _validated_home()
        if suffix.startswith("/"):
            raise ValueError("%s must not use redundant leading slash after '~/'" % field_name)
        return os.path.join(_validated_home(), suffix)
    if path.startswith("~"):
        raise ValueError("%s must not use '~user' expansion" % field_name)
    return path


def _validate_port(port_str: str, field_name: str) -> None:
    if not _PORT_RE.fullmatch(port_str):
        raise ValueError("%s contains an invalid port" % field_name)
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValueError("%s port must be between 1 and 65535" % field_name)


def _validate_device(device: Any) -> str:
    cleaned = _assert_clean_text(device, "device", max_len=_MAX_PARAM_LEN)
    if cleaned.startswith("-"):
        raise ValueError("device must not start with '-'")
    if ".." in cleaned:
        raise ValueError("device must not contain '..'")
    if _DEVICE_MDNS_RE.fullmatch(cleaned) is not None:
        return cleaned
    match_v6 = _BRACKETED_IPV6_PORT_RE.fullmatch(cleaned)
    if match_v6 is not None:
        try:
            ipaddress.IPv6Address(match_v6.group(1))
        except ValueError as exc:
            raise ValueError("device contains an invalid IPv6 address") from exc
        _validate_port(match_v6.group(2), "device")
        return cleaned
    if ":" in cleaned:
        parts = cleaned.split(":")
        if len(parts) != 2:
            raise ValueError("device contains invalid ':' syntax")
        host_part, port_str = parts
        if not _HOST_PART_RE.fullmatch(host_part) or ".." in host_part:
            raise ValueError("device contains an invalid host")
        _validate_port(port_str, "device")
        return cleaned
    if not _SERIAL_RE.fullmatch(cleaned):
        raise ValueError("device contains invalid characters")
    return cleaned


def _validate_package(pkg: Any) -> str:
    cleaned = _assert_clean_text(pkg, "termux_package", max_len=_MAX_PARAM_LEN)
    if not _ANDROID_PKG_RE.fullmatch(cleaned):
        raise ValueError("termux_package must be a valid Android package name")
    return cleaned


def _validate_host(host: Any) -> Optional[str]:
    if host is None:
        return None
    cleaned = _assert_clean_text(host, "host", max_len=_MAX_PARAM_LEN)
    if cleaned.startswith("-"):
        raise ValueError("host must not start with '-'")
    try:
        ipaddress.IPv6Address(cleaned)
        return cleaned
    except ValueError:
        pass
    match_v6 = _BRACKETED_IPV6_PORT_RE.fullmatch(cleaned)
    if match_v6 is not None:
        try:
            ipaddress.IPv6Address(match_v6.group(1))
        except ValueError as exc:
            raise ValueError("host contains an invalid IPv6 address") from exc
        _validate_port(match_v6.group(2), "host")
        return cleaned
    if ":" in cleaned:
        parts = cleaned.split(":")
        if len(parts) != 2:
            raise ValueError("host contains invalid ':' syntax")
        host_part, port_str = parts
        if not _HOST_PART_RE.fullmatch(host_part) or ".." in host_part:
            raise ValueError("host contains invalid characters")
        _validate_port(port_str, "host")
        return cleaned
    if not _SERIAL_RE.fullmatch(cleaned):
        raise ValueError("host contains invalid characters")
    return cleaned


def _validate_bool(value: Any, field_name: str) -> bool:
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % field_name)
    return value


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def _sanitize_diagnostic(text: Any, max_len: int = _MAX_ERROR_MSG_CHARS) -> str:
    """Delegate control stripping, secret redaction, and [REDACTED]-safe truncation to diag_redact."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _format_error_msg(prefix: str, exc: BaseException) -> str:
    try:
        detail = str(exc)
    except Exception:
        detail = type(exc).__name__
    return _sanitize_diagnostic("%s%s" % (prefix, detail))


def _read_regular_file_utf8(path: str, label: str, *, max_bytes: int, dir_fd: Optional[int] = None) -> str:
    fd = os.open(path, _SAFE_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("%s is not a regular file" % label)
        if st.st_nlink != 1:
            raise ValueError("%s must not be a hardlinked file" % label)
        if st.st_size > max_bytes:
            raise ValueError("%s exceeds maximum size (%d bytes)" % (label, max_bytes))
        chunks: List[bytes] = []
        total = 0
        while True:
            to_read = min(65536, max_bytes - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("%s exceeds maximum size (%d bytes)" % (label, max_bytes))
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        text = b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not valid UTF-8" % label) from exc
    if "\x00" in text:
        raise ValueError("%s contains NUL byte" % label)
    return text


def _validate_pubkey_line(line: str, source_label: str) -> str:
    if len(line.encode("utf-8")) > _MAX_PUBKEY_LINE_BYTES:
        raise ValueError("%s contains a public key line exceeding maximum length" % source_label)
    if _has_forbidden_char(line):
        raise ValueError("%s contains forbidden control or Unicode characters" % source_label)
    if _HEREDOC_SENTINEL in line:
        raise ValueError("%s contains forbidden heredoc delimiter" % source_label)
    upper = line.upper()
    if "-----BEGIN" in upper or "PRIVATE KEY" in upper:
        raise ValueError("%s appears to contain private key material" % source_label)
    parts = [part for part in line.split(" ") if part]
    if len(parts) < 2:
        raise ValueError("%s contains an invalid SSH public key line" % source_label)
    if parts[0] not in _ALLOWED_PUBKEY_TYPES:
        raise ValueError("%s contains an unsupported SSH public key type" % source_label)
    if _BASE64_TOKEN_RE.fullmatch(parts[1]) is None:
        raise ValueError("%s contains an invalid SSH public key blob" % source_label)
    return line


def _parse_pubkey_text(text: str, source_label: str) -> List[str]:
    lines: List[str] = []
    for raw_line in text.split("\n"):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        if _has_forbidden_char(raw_line):
            raise ValueError("%s contains forbidden control or Unicode characters" % source_label)
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(_validate_pubkey_line(stripped, source_label))
        if len(lines) > _MAX_PUBKEY_COUNT:
            raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
    return lines


def _validate_inline_pubkeys(raw_keys: Any) -> List[str]:
    if type(raw_keys) not in (list, tuple):
        raise ValueError("public_keys must be a list of strings")
    if len(raw_keys) > _MAX_PUBKEY_COUNT:
        raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
    lines: List[str] = []
    for idx, item in enumerate(raw_keys):
        if type(item) is not str:
            raise ValueError("public_keys[%d] must be a string" % idx)
        if _has_forbidden_char(item):
            raise ValueError("public_keys[%d] contains forbidden control or Unicode characters" % idx)
        stripped = item.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(_validate_pubkey_line(stripped, "public_keys[%d]" % idx))
    return lines


def _read_keys_dir(keys_dir: str) -> List[str]:
    expanded = _validate_and_expand_path(keys_dir, "keys_dir")
    try:
        dir_fd = os.open(expanded, _SAFE_DIR_FLAGS)
    except FileNotFoundError:
        return []
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise ValueError("keys_dir is not a directory")
        # Prefer the fleet key alone and fail closed if it exists as a symlink or invalid file.
        try:
            fleet_text = _read_regular_file_utf8(
                FLEET_PUBKEY_NAME,
                os.path.join(expanded, FLEET_PUBKEY_NAME),
                max_bytes=_MAX_PUBKEY_FILE_BYTES,
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            pass
        else:
            return _parse_pubkey_text(fleet_text, os.path.join(expanded, FLEET_PUBKEY_NAME))

        entries = sorted(name for name in os.listdir(dir_fd) if not name.startswith(".") and name.endswith(".pub"))
        if len(entries) > _MAX_PUBKEY_FILES:
            raise ValueError("keys_dir contains too many *.pub files (max %d)" % _MAX_PUBKEY_FILES)
        lines: List[str] = []
        total_bytes = 0
        for name in entries:
            if name in (".", "..") or "/" in name or _has_forbidden_char(name):
                raise ValueError("keys_dir contains an invalid entry name")
            label = os.path.join(expanded, name)
            text = _read_regular_file_utf8(
                name,
                label,
                max_bytes=min(_MAX_PUBKEY_FILE_BYTES, _MAX_PUBKEY_TOTAL_BYTES - total_bytes),
                dir_fd=dir_fd,
            )
            total_bytes += len(text.encode("utf-8"))
            lines.extend(_parse_pubkey_text(text, label))
            if len(lines) > _MAX_PUBKEY_COUNT:
                raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
        return lines
    finally:
        os.close(dir_fd)


def _read_explicit_pubkey_files(paths: Sequence[Any]) -> List[str]:
    if len(paths) > _MAX_PUBKEY_FILES:
        raise ValueError("too many public_key_files (max %d)" % _MAX_PUBKEY_FILES)
    lines: List[str] = []
    total_bytes = 0
    for idx, raw_path in enumerate(paths):
        expanded = _validate_and_expand_path(raw_path, "public_key_files[%d]" % idx)
        text = _read_regular_file_utf8(
            expanded,
            expanded,
            max_bytes=min(_MAX_PUBKEY_FILE_BYTES, _MAX_PUBKEY_TOTAL_BYTES - total_bytes),
        )
        total_bytes += len(text.encode("utf-8"))
        lines.extend(_parse_pubkey_text(text, expanded))
        if len(lines) > _MAX_PUBKEY_COUNT:
            raise ValueError("too many SSH public keys (max %d)" % _MAX_PUBKEY_COUNT)
    return lines


def _guarded_run_command(
    run_command: Callable[..., Any],
) -> Callable[..., Tuple[int, str, str]]:
    def _runner(cmd: Any, *args: Any, **kwargs: Any) -> Tuple[int, str, str]:
        if type(cmd) not in (list, tuple) or not cmd:
            raise ValueError("run_command requires a non-empty list or tuple argv")
        argv: List[str] = []
        for idx, part in enumerate(cmd):
            if type(part) is not str:
                raise ValueError("run_command argv[%d] must be a string" % idx)
            if "\x00" in part:
                raise ValueError("run_command argv[%d] contains NUL byte" % idx)
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in part):
                raise ValueError("run_command argv[%d] contains lone surrogate" % idx)
            argv.append(part)
        if kwargs.get("use_unsafe_shell"):
            raise ValueError("run_command must not enable use_unsafe_shell")
        if kwargs.get("expand_user_and_vars") is True:
            raise ValueError("run_command must not enable expand_user_and_vars")
        kwargs.setdefault("expand_user_and_vars", False)
        result = run_command(argv, *args, **kwargs)
        if type(result) not in (list, tuple) or len(result) != 3:
            raise RuntimeError("run_command returned unexpected result shape")
        rc, out, err = result
        if type(rc) is not int:
            raise RuntimeError("run_command returned non-integer return code")
        out_str = out.decode("utf-8", errors="replace") if type(out) is bytes else (out if type(out) is str else "")
        err_str = err.decode("utf-8", errors="replace") if type(err) is bytes else (err if type(err) is str else "")
        if rc != 0:
            if len(out_str) > _MAX_CMD_ERR_CHARS:
                out_str = out_str[:_MAX_CMD_ERR_CHARS]
            if len(err_str) > _MAX_CMD_ERR_CHARS:
                err_str = err_str[:_MAX_CMD_ERR_CHARS]
        return rc, out_str, err_str

    return _runner


def _validate_result(result: Any) -> Dict[str, Any]:
    if type(result) is not dict:
        raise RuntimeError("bootstrap_device returned invalid result type")
    expected_bools = ("changed", "keys_changed", "openssh_changed", "sshd_changed", "run_as_available")
    for key in expected_bools:
        if type(result.get(key)) is not bool:
            raise RuntimeError("bootstrap_device returned invalid %s field" % key)
    if type(result.get("public_key_count")) is not int:
        raise RuntimeError("bootstrap_device returned invalid public_key_count field")
    return result


def resolve_pubkey_lines(module: Any) -> List[str]:
    public_keys = module.params["public_keys"]
    if type(public_keys) not in (list, tuple):
        raise ValueError("public_keys must be a list of strings")
    if public_keys:
        return _validate_inline_pubkeys(public_keys)
    paths = module.params["public_key_files"]
    if type(paths) not in (list, tuple):
        raise ValueError("public_key_files must be a list of paths")
    if not paths:
        return _read_keys_dir(module.params["keys_dir"])
    return _read_explicit_pubkey_files(paths)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            device=dict(type="str", required=True),
            connect=dict(type="bool", default=True),
            keys_dir=dict(type="path", default="~/.ssh"),
            public_key_files=dict(type="list", elements="path", default=[]),
            public_keys=dict(type="list", elements="str", default=[], no_log=False),
            install_openssh=dict(type="bool", default=True),
            start_sshd=dict(type="bool", default=True),
            termux_package=dict(type="str", default="com.termux"),
            host=dict(type="str"),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        device = _validate_device(module.params["device"])
        connect = _validate_bool(module.params["connect"], "connect")
        install_openssh = _validate_bool(module.params["install_openssh"], "install_openssh")
        start_sshd = _validate_bool(module.params["start_sshd"], "start_sshd")
        termux_package = _validate_package(module.params["termux_package"])
        host = _validate_host(module.params["host"])
    except ValueError as exc:
        module.fail_json(msg=_format_error_msg("invalid parameter: ", exc))

    try:
        lines = resolve_pubkey_lines(module)
    except (OSError, ValueError, UnicodeError) as exc:
        module.fail_json(msg=_format_error_msg("failed to read public keys: ", exc))

    if not lines:
        module.fail_json(msg="no public keys found — set public_keys, public_key_files, or add *.pub under keys_dir")

    try:
        result = _validate_result(
            bootstrap_device(
                _guarded_run_command(module.run_command),
                device,
                lines,
                connect=connect,
                install_openssh_pkg=install_openssh,
                start_sshd_service=start_sshd,
                check_mode=module.check_mode,
                termux_pkg=termux_package,
                host=host,
            )
        )
    except (OSError, RuntimeError, ValueError, UnicodeError) as exc:
        module.fail_json(msg=_format_error_msg("", exc))

    module.exit_json(**result)


if __name__ == "__main__":
    main()
