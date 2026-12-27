#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: stayturgid_repair_check
short_description: Run stayturgid-repair and parse the STATUS line
description:
  - >-
    Executes the on-device repair script over the Termux SSH connection and
    parses its C(STATUS) output into structured fields.
  - >-
    Mirrors the device-tier C(parse_heal) rule. C(healthy=true) when
    C(port=open) or C(port=skip) (Fire OS without localhost loopback).
options:
  repair_script:
    description: Path to stayturgid-repair on the device.
    type: path
    default: ~/.stayturgid/bin/stayturgid_repair.py
  termux_prefix:
    description: Termux prefix (bash executable lives here).
    type: str
    default: /data/data/com.termux/files/usr
  fail_on_unhealthy:
    description: >-
      When true, fail the task if the script reports an unhealthy STATUS
      (C(rc=1), e.g. C(port=CLOSED_NO_SHELL)). When false, return
      C(healthy=false) but exit successfully. Matches the previous shell
      task C(failed_when) behaviour.
    type: bool
    default: false
"""

EXAMPLES = r"""
- name: Verify repair layer after deploy
  stayturgid.termux.stayturgid_repair_check:
    repair_script: "{{ termux_home }}/.stayturgid/bin/stayturgid_repair.py"
    termux_prefix: "{{ termux_prefix }}"
  register: repair

- name: Show STATUS
  ansible.builtin.debug:
    var: repair.status_line
"""

RETURN = r"""
changed:
  description: Always false — repair check is read-only from Ansible's view.
  type: bool
healthy:
  description: True when port=open or port=skip.
  type: bool
status_line:
  description: Raw STATUS line from repair stdout.
  type: str
port:
  type: str
shizuku:
  type: str
sshd:
  type: str
a11y:
  type: str
shell:
  type: str
rc:
  description: Repair script exit code.
  type: int
skipped:
  description: True in check mode when the script was not run.
  type: bool
"""

import errno
import os
import re
import stat
import unicodedata
from typing import Any

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

STATUS_RE = re.compile(
    r"^STATUS port=(?P<port>\S+) shizuku=(?P<shizuku>\S+) sshd=(?P<sshd>\S+)"
    r"(?: a11y=(?P<a11y>\S+))? shell=(?P<shell>\S+)(?: wifi=(?P<wifi>\S+))?"
)

_MAX_PATH_LEN = 4096
_MAX_STATUS_FILE_BYTES = 65536
_MAX_DIAGNOSTIC_CHARS = 2048
_READ_CHUNK_BYTES = 8192
_SHELL_META_CHARS = frozenset(";|&$`><(){}*?\\'\"!~#[]")
_FORBIDDEN_UCATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))


def _has_forbidden_control_chars(value: str) -> bool:
    """Return True if value contains NUL, ASCII/C1 controls (incl. tab/LF/CR), or Cc/Cf/Cs/Zl/Zp."""
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            return True
        if code >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_UCATS:
            return True
    return False


def _validate_home_dir(value: Any) -> str:
    """Validate HOME as exact str, absolute, trimmed, bounded, control-free, no '..' segments."""
    if type(value) is not str:
        raise ValueError("HOME must be a string")
    if not value or value != value.strip():
        raise ValueError("HOME must be a non-empty trimmed path")
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("HOME exceeds maximum path length")
    if _has_forbidden_control_chars(value):
        raise ValueError("HOME contains forbidden control characters")
    if value.startswith("-") or not value.startswith("/"):
        raise ValueError("HOME must be an absolute path")
    if ".." in value.split("/"):
        raise ValueError("HOME must not contain parent-directory traversal segments")
    return value


def _resolve_home_dir() -> str:
    """Resolve and strictly validate HOME directory without silent fallback on poisoned HOME."""
    if "HOME" in os.environ:
        raw_home: Any = os.environ["HOME"]
    else:
        raw_home = os.path.expanduser("~")
    return _validate_home_dir(raw_home)


def _validate_exec_path(value: Any, field_name: str) -> str:
    """Validate an executable/prefix path against control chars, traversal, option injection, and shell metachars."""
    if type(value) is not str:
        raise ValueError("%s must be a string" % field_name)
    if not value or value != value.strip():
        raise ValueError("%s must be a non-empty trimmed path" % field_name)
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("%s exceeds maximum path length" % field_name)
    if _has_forbidden_control_chars(value):
        raise ValueError("%s contains forbidden control characters" % field_name)
    if value.startswith("-") or not value.startswith("/"):
        raise ValueError("%s must be an absolute path" % field_name)
    if ".." in value.split("/"):
        raise ValueError("%s must not contain parent-directory traversal segments" % field_name)
    if any(ch in _SHELL_META_CHARS for ch in value):
        raise ValueError("%s contains forbidden shell metacharacters" % field_name)
    return value


def _validate_bool(value: Any, field_name: str) -> bool:
    """Require an exact bool value (reject int/str/None)."""
    if type(value) is not bool:
        raise ValueError("%s must be a boolean" % field_name)
    return value


def _validate_script_file(script: str) -> None:
    """Verify repair script exists and is an unlinked regular file (not symlink, special file, or hardlink)."""
    st = os.lstat(script)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("repair script must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("repair script must be a regular file")
    if st.st_nlink != 1:
        raise ValueError("repair script must not have multiple hard links")


def _is_regular_executable_target(path: str) -> bool:
    """Return True if path resolves to a regular file (allows interpreter symlinks like python3 -> python3.12)."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _read_status_file(home: str, max_bytes: int = _MAX_STATUS_FILE_BYTES) -> str:
    """Safely read ~/.stayturgid/run/repair.status using O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC and bounded UTF-8."""
    validated_home = _validate_home_dir(home)
    if type(max_bytes) is not int or max_bytes < 1 or max_bytes > _MAX_STATUS_FILE_BYTES:
        raise ValueError("max_bytes must be a positive integer within limit")

    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    open_fds: list[int] = []
    try:
        try:
            home_fd = os.open(validated_home, os.O_RDONLY | o_directory | o_cloexec)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return ""
            raise ValueError("unable to open HOME directory: %s" % exc.strerror) from exc
        open_fds.append(home_fd)

        parent_fd = home_fd
        for component in (".stayturgid", "run"):
            try:
                next_fd = os.open(
                    component,
                    os.O_RDONLY | o_directory | o_nofollow | o_cloexec,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return ""
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(
                        "repair status path component %s must be a real directory (not a symlink)" % component
                    ) from exc
                raise ValueError("unable to open repair status directory %s: %s" % (component, exc.strerror)) from exc
            open_fds.append(next_fd)
            parent_fd = next_fd

        try:
            file_fd = os.open(
                "repair.status",
                os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return ""
            if exc.errno == errno.ELOOP:
                raise ValueError("repair.status must not be a symlink") from exc
            raise ValueError("unable to open repair.status: %s" % exc.strerror) from exc
        open_fds.append(file_fd)

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("repair.status must be a regular file")
        if st.st_nlink != 1:
            raise ValueError("repair.status must not have multiple hard links")
        if st.st_size > max_bytes:
            raise ValueError("repair.status exceeds maximum size of %d bytes" % max_bytes)

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (max_bytes - total) + 1
            chunk = os.read(file_fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("repair.status exceeds maximum size of %d bytes" % max_bytes)
            chunks.append(chunk)

        raw = b"".join(chunks)
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("repair.status is not valid UTF-8") from exc
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def sanitize_diagnostic(text: Any) -> str:
    """Delegate diagnostic redaction to stayturgid.android_common.diag_redact."""
    return _shared_sanitize_diagnostic(text, max_len=None, single_line=False)


def _format_diagnostic(text: Any, max_chars: int = _MAX_DIAGNOSTIC_CHARS) -> str:
    """Sanitize BEFORE truncating via shared diag_redact so secrets straddling a cut point can never leak."""
    return _shared_sanitize_diagnostic(text, max_len=max_chars, single_line=True)


def _coerce_command_output(value: Any) -> str:
    """Normalize command stdout/stderr into a str safely."""
    if type(value) is str:
        return value
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    raise ValueError("command output must be a string")


def find_status_line(stdout: Any) -> str:
    """Return the last STATUS line from repair stdout, or ""."""
    if type(stdout) is not str:
        return ""
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith("STATUS "):
            return stripped
    return ""


def parse_status_line(line: Any) -> dict[str, str | None] | None:
    """Parse a STATUS line into a dict; None when the line does not match."""
    if type(line) is not str:
        return None
    cleaned = line.strip(" \r\n")
    if not cleaned or _has_forbidden_control_chars(cleaned):
        return None
    match = STATUS_RE.match(cleaned)
    if not match:
        return None
    return match.groupdict()


def is_healthy(parsed: Any) -> bool:
    """Match device_tier.parse_heal — open port or Fire OS skip."""
    if type(parsed) is not dict:
        return False
    port = parsed.get("port")
    return type(port) is str and port in ("open", "skip")


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            repair_script=dict(type="path"),
            termux_prefix=dict(type="str", default="/data/data/com.termux/files/usr"),
            fail_on_unhealthy=dict(type="bool", default=False),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        prefix = _validate_exec_path(module.params.get("termux_prefix"), "termux_prefix")
        home = _resolve_home_dir()
        raw_script = module.params.get("repair_script")
        if raw_script is None:
            script = _validate_exec_path(
                os.path.join(home, ".stayturgid", "bin", "stayturgid_repair.py"),
                "repair_script",
            )
        else:
            script = _validate_exec_path(raw_script, "repair_script")
        fail_on_unhealthy = _validate_bool(module.params.get("fail_on_unhealthy"), "fail_on_unhealthy")
        check_mode = _validate_bool(module.check_mode, "check_mode")
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)))
        return

    if check_mode:
        module.exit_json(
            changed=False,
            healthy=False,
            skipped=True,
            status_line="",
            rc=0,
        )
        return

    try:
        _validate_script_file(script)
    except FileNotFoundError:
        module.fail_json(msg="repair script not found: %s" % _format_diagnostic(script))
        return
    except (ValueError, OSError) as exc:
        module.fail_json(msg="invalid repair script: %s" % _format_diagnostic(str(exc)))
        return

    # Prefer python3 for .py repair scripts (OPTIONS 62 dropped the bash shim).
    # Fall back to bash for legacy shell repair entrypoints.
    python3 = os.path.join(prefix, "bin", "python3")
    bash = os.path.join(prefix, "bin", "bash")
    if script.endswith(".py") and _is_regular_executable_target(python3):
        runner = [python3, "--", script]
    else:
        runner = [bash, "--", script]

    try:
        cmd_result = module.run_command(runner, use_unsafe_shell=False)
    except (OSError, ValueError, TypeError) as exc:
        detail = _format_diagnostic(str(exc)) or type(exc).__name__
        module.fail_json(msg="repair script execution failed: %s" % detail)
        return
    if type(cmd_result) is not tuple or len(cmd_result) != 3:
        module.fail_json(msg="repair script command returned unexpected result")
        return
    rc, raw_stdout, raw_stderr = cmd_result
    if type(rc) is not int:
        module.fail_json(msg="repair script returned invalid exit code")
        return
    try:
        stdout = _coerce_command_output(raw_stdout)
        stderr = _coerce_command_output(raw_stderr)
    except ValueError as exc:
        module.fail_json(msg=_format_diagnostic(str(exc)))
        return

    # STATUS is written to ~/.stayturgid/run/repair.status (not stdout).
    # Fall back to stdout for backward compatibility with older repair scripts.
    raw_status_line = find_status_line(stdout)
    if not raw_status_line:
        try:
            status_file = _read_status_file(home)
        except (ValueError, OSError) as exc:
            module.fail_json(
                msg="failed to read repair status file: %s" % _format_diagnostic(str(exc)),
                rc=rc,
                status_line="",
                healthy=False,
            )
            return
        raw_status_line = find_status_line(status_file) or status_file.strip()

    status_line = _format_diagnostic(raw_status_line) if raw_status_line else ""
    raw_parsed = (
        parse_status_line(raw_status_line)
        if raw_status_line and not _has_forbidden_control_chars(raw_status_line)
        else None
    )
    parsed = parse_status_line(status_line) if raw_parsed is not None and status_line else None
    if is_healthy(parsed) and not is_healthy(raw_parsed):
        parsed = None
    healthy = is_healthy(raw_parsed) and is_healthy(parsed)

    if rc not in (0, 1):
        detail = _format_diagnostic(stderr) or _format_diagnostic(stdout)
        module.fail_json(
            msg="repair script failed (rc=%d): %s" % (rc, detail),
            rc=rc,
            status_line=status_line,
            healthy=healthy,
        )
        return

    if fail_on_unhealthy and not healthy:
        module.fail_json(
            msg="repair STATUS unhealthy: %s" % (status_line or "no STATUS line"),
            rc=rc,
            status_line=status_line,
            healthy=False,
            **(parsed or {}),
        )
        return

    result: dict[str, Any] = dict(
        changed=False,
        # Newer ansible-core infers failed=True for any non-explicit "failed"
        # key when rc != 0 (see ansible._internal._task.UnifiedTaskResult.failed).
        # rc here is the repair script's own exit code, returned as data per
        # this module's fail_on_unhealthy contract — it must not implicitly
        # fail the task.
        failed=False,
        healthy=healthy,
        skipped=False,
        status_line=status_line,
        rc=rc,
    )
    if parsed:
        result.update(parsed)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
