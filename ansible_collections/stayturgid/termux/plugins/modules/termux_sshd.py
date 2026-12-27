#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_sshd
short_description: Manage Termux sshd_config and detached restart
description:
  - >-
    Ensures sshd_config options and a detached sshd restart on the Termux
    prefix. SSH public keys are managed separately with
    C(ansible.posix.authorized_key) in the termux_userland role.
  - Config changes are validated with C(sshd -t) before being written.
  - >-
    The restart is detached (delayed C(pkill) + relaunch) so it does not kill
    the SSH session Ansible is using.
options:
  config:
    description: >-
      sshd_config options to ensure, e.g. C({PerSourcePenalties: "no"}).
    type: dict
    default: {}
  restart_on_change:
    description: Restart sshd (detached) when sshd_config changed.
    type: bool
    default: true
  ensure_running:
    description: >-
      If true, remove the runsv ``down`` file so the sshd service can start.
      A stale ``down`` file (e.g. left by manual troubleshooting) silently
      prevents sshd from launching after reboot.
    type: bool
    default: true
  restart_stale:
    description: >-
      Restart the runit-supervised sshd listener when it outlived its binary: its
      C(/proc/PID/exe) is C((deleted)), or it started before C(bin/sshd) or
      C(libexec/sshd-session) last changed. An C(openssh) package upgrade under a
      running listener leaves it resetting every login (C(kex_exchange_identification),
      p7a 2026-11-21). Established sessions survive the restart. A listener not
      under runit is reported, not restarted (the role's runit fix-up retires it).
    type: bool
    default: false
  termux_prefix:
    description: Termux prefix.
    type: str
    default: /data/data/com.termux/files/usr
"""

EXAMPLES = r"""
- name: Lockout prevention for OpenSSH 10.x on Termux
  stayturgid.termux.termux_sshd:
    config:
      PerSourcePenalties: "no"

- name: Ensure sshd is not disabled by a stale down file
  stayturgid.termux.termux_sshd:
    ensure_running: true

- name: Restart a listener left running from a replaced openssh binary
  stayturgid.termux.termux_sshd:
    restart_stale: true
    ensure_running: false
"""

RETURN = r"""
changed:
  description: True when sshd_config changed or the down file was removed.
  type: bool
config_changed:
  type: bool
  description: sshd_config was modified (triggers restart when enabled).
down_removed:
  type: bool
  description: >-
    True when a stale runsv ``down`` file was removed, allowing the sshd
    service to start on next boot.
stale_listener:
  type: str
  description: >-
    With restart_stale, the listener verdict before any restart: C(fresh),
    C(stale <reason>) or C(unknown <reason>).
stale_restarted:
  type: bool
  description: True when a stale listener was restarted (or would be, in check mode).
"""

import errno
import ipaddress
import os
import re
import secrets
import shlex
import stat
import time
import unicodedata

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command
from ansible_collections.stayturgid.termux.plugins.module_utils.sshd_stale import (
    parse_verdict,
    restart_script,
    stale_check_script,
)

STALE_POLLS = 15
STALE_POLL_SLEEP_S = 1
CMD_TIMEOUT_S = 30
DETACH_TIMEOUT_S = 10
MAX_PATH_LEN = 4096
MAX_CONFIG_BYTES = 256 * 1024
MAX_CONFIG_ENTRIES = 256
MAX_CONFIG_KEY_LEN = 128
MAX_CONFIG_VALUE_LEN = 4096
MAX_DIAG_INPUT_BYTES = 256 * 1024
MAX_DIAG_LEN = 4096
MAX_VERDICT_INPUT_LEN = 64 * 1024
MAX_INT_DIGITS = 64
_READ_CHUNK_BYTES = 65536
_DEFAULT_PREFIX = "/data/data/com.termux/files/usr"
_SHELL_UNSAFE_CHARS = frozenset(";|&$`<>(){}'\"\\*?!~#")
_CONFIG_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,127}$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_PATH_DIRECTIVES = frozenset(
    {
        "pidfile",
        "hostkey",
        "hostcertificate",
        "authorizedkeysfile",
        "banner",
        "chrootdirectory",
        "xauthlocation",
    }
)
_PIDFILE_DIRECTIVE_RE = re.compile(r"^\s*pidfile(?:\s*=\s*|\s+)(.*)$", re.IGNORECASE)
_MATCH_DIRECTIVE_RE = re.compile(r"^\s*match(?:\s*=\s*|\s+|$)", re.IGNORECASE)
_UNSET = object()


# --- Diagnostic sanitizer (delegated to stayturgid.android_common.diag_redact) ---


def _coerce_text(value):
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _bound_input_text(text, max_chars=MAX_DIAG_INPUT_BYTES):
    if len(text) <= max_chars:
        return text
    cut = max_chars
    # Prefer cutting at whitespace near the limit so tokens are not sliced in half.
    ws_pos = max(text.rfind("\n", max(0, cut - 512), cut), text.rfind(" ", max(0, cut - 512), cut))
    if ws_pos > 0:
        cut = ws_pos
    while cut > 0 and unicodedata.combining(text[cut]):
        cut -= 1
    return text[:cut]


def _sanitize_diag(value, max_len=MAX_DIAG_LEN):
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


# --- Input validation ---


def _has_forbidden_char(text):
    for ch in text:
        cp = ord(ch)
        if cp <= 0x1F or (0x7F <= cp <= 0x9F) or (0xD800 <= cp <= 0xDFFF) or cp in (0x2028, 0x2029):
            return True
        if cp > 0x7F and unicodedata.category(ch) == "Cf":
            return True
    return False


def _check_len_utf8(text, max_len, label):
    if len(text) > max_len:
        raise ValueError("%s exceeds maximum length (%d)" % (label, max_len))
    if _has_forbidden_char(text):
        raise ValueError("%s contains forbidden control, bidi, or surrogate character" % label)
    if len(text.encode("utf-8")) > max_len:
        raise ValueError("%s exceeds maximum UTF-8 byte length (%d)" % (label, max_len))


def _validate_prefix(prefix):
    if not isinstance(prefix, str):
        raise ValueError("termux_prefix must be a string")
    if not prefix or prefix != prefix.strip():
        raise ValueError("termux_prefix must be non-empty without leading or trailing whitespace")
    _check_len_utf8(prefix, MAX_PATH_LEN, "termux_prefix")
    if not prefix.startswith("/"):
        raise ValueError("termux_prefix must be an absolute path")
    if any(part == ".." for part in prefix.split("/")):
        raise ValueError("termux_prefix must not contain '..' traversal segments")
    if any(ch in _SHELL_UNSAFE_CHARS for ch in prefix):
        raise ValueError("termux_prefix contains disallowed shell metacharacters")
    normalized = prefix.rstrip("/")
    if not normalized:
        raise ValueError("termux_prefix must not be the filesystem root")
    try:
        st = os.lstat(normalized)
    except FileNotFoundError:
        return normalized
    except OSError as exc:
        raise ValueError("cannot stat termux_prefix: %s" % exc.strerror)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("termux_prefix must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("termux_prefix must be a directory")
    return normalized


def _check_no_symlink_components(prefix, rel_parts):
    cur = prefix
    for part in rel_parts:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("refusing symlink path component: %s" % part)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("expected directory component: %s" % part)


def _validate_port(value):
    if not _PORT_RE.match(value):
        raise ValueError("Port must be an integer between 1 and 65535")
    port = int(value)
    if port < 1 or port > 65535:
        raise ValueError("Port must be an integer between 1 and 65535")


def _validate_listen_address(value):
    host = value
    port = ""
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            raise ValueError("ListenAddress has unclosed IPv6 bracket")
        host = value[1:close]
        rest = value[close + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("ListenAddress has invalid suffix after IPv6 bracket")
            port = rest[1:]
    elif value.count(":") == 1:
        host, port = value.split(":", 1)

    if port:
        _validate_port(port)

    if not host:
        raise ValueError("ListenAddress host must be non-empty")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        raise ValueError("ListenAddress must be a valid IP address or hostname")


def _validate_config_options(options):
    if not isinstance(options, dict):
        raise ValueError("config must be a mapping")
    if len(options) > MAX_CONFIG_ENTRIES:
        raise ValueError("config exceeds maximum entry count (%d)" % MAX_CONFIG_ENTRIES)

    validated = []
    seen_lower = set()
    total_bytes = 0
    for key, raw_val in options.items():
        if not isinstance(key, str):
            raise ValueError("config keys must be strings")
        _check_len_utf8(key, MAX_CONFIG_KEY_LEN, "config key")
        if not _CONFIG_KEY_RE.match(key):
            raise ValueError("invalid sshd_config key: %s" % key)
        key_l = key.lower()
        if key_l in seen_lower:
            raise ValueError("duplicate case-insensitive sshd_config key: %s" % key)
        seen_lower.add(key_l)

        if isinstance(raw_val, bool):
            raise ValueError("config value for %s must be str or non-bool int" % key)
        if isinstance(raw_val, int):
            if abs(raw_val) >= 10**MAX_INT_DIGITS:
                raise ValueError("integer value for %s exceeds maximum digit count" % key)
            val_str = str(raw_val)
        elif isinstance(raw_val, str):
            if not raw_val or raw_val != raw_val.strip():
                raise ValueError("config value for %s must be non-empty without leading or trailing whitespace" % key)
            _check_len_utf8(raw_val, MAX_CONFIG_VALUE_LEN, "config value for %s" % key)
            val_str = raw_val
        else:
            raise ValueError("config value for %s must be str or non-bool int" % key)

        if key_l == "port":
            _validate_port(val_str)
        elif key_l == "listenaddress":
            _validate_listen_address(val_str)
        elif key_l in _PATH_DIRECTIVES:
            for token in val_str.split():
                if any(part == ".." for part in token.split("/")):
                    raise ValueError("config value for %s must not contain '..' traversal segments" % key)

        total_bytes += len(key.encode("utf-8")) + len(val_str.encode("utf-8")) + 2
        if total_bytes > MAX_CONFIG_BYTES:
            raise ValueError("config exceeds maximum total size (%d bytes)" % MAX_CONFIG_BYTES)
        validated.append((key, val_str))
    return validated


def apply_config(text, options):
    """lineinfile-style keyed replace for each sshd_config option."""
    if not isinstance(text, str):
        raise ValueError("sshd_config text must be a string")
    if len(text.encode("utf-8", errors="replace")) > MAX_CONFIG_BYTES:
        raise ValueError("sshd_config exceeds maximum allowed size (%d bytes)" % MAX_CONFIG_BYTES)
    validated = _validate_config_options(options)
    lines = text.splitlines()
    for key, value in validated:
        wanted = "%s %s" % (key, value)
        pattern = re.compile(r"^#?\s*%s(?:\s|=|$)" % re.escape(key), re.IGNORECASE)
        replaced = False
        for i, line in enumerate(lines):
            if pattern.match(line):
                lines[i] = wanted
                replaced = True
                break
        if not replaced:
            lines.append(wanted)
    return "\n".join(lines) + "\n"


# --- Safe I/O ---


def _open_dir_nofollow(path):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    return os.open(path, flags)


def _read_fd_bounded(fd, max_bytes):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("refusing to read non-regular file")
    if st.st_size > max_bytes:
        raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, _READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("file exceeds maximum allowed size (%d bytes)" % max_bytes)
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def read_file(path, max_bytes=MAX_CONFIG_BYTES):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing to read symlink")
        if exc.errno == errno.EISDIR:
            raise ValueError("refusing to read non-regular file")
        return ""
    try:
        return _read_fd_bounded(fd, max_bytes)
    finally:
        os.close(fd)


def _read_file_in_dir(dir_fd, name, max_bytes=MAX_CONFIG_BYTES):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return ""
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing to read symlink")
        if exc.errno == errno.EISDIR:
            raise ValueError("refusing to read non-regular file")
        raise
    try:
        return _read_fd_bounded(fd, max_bytes)
    finally:
        os.close(fd)


def _fsync_dir_best_effort(dir_fd):
    try:
        os.fsync(dir_fd)
    except OSError:
        pass


def _remove_down_file(module, prefix, service_dir):
    _check_no_symlink_components(prefix, ("var", "service", "sshd"))
    try:
        dfd = _open_dir_nofollow(service_dir)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("refusing symlink service directory")
        raise
    try:
        try:
            st = os.lstat("down", dir_fd=dfd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("refusing to remove symlink down file")
        if not stat.S_ISREG(st.st_mode):
            return False
        if not module.check_mode:
            try:
                os.unlink("down", dir_fd=dfd)
            except FileNotFoundError:
                return False
            _fsync_dir_best_effort(dfd)
        return True
    finally:
        os.close(dfd)


def _write_and_validate_config(module, prefix, config_dir, new_text, sshd_bin):
    data = new_text.encode("utf-8")
    if len(data) > MAX_CONFIG_BYTES:
        raise ValueError("new sshd_config exceeds maximum allowed size (%d bytes)" % MAX_CONFIG_BYTES)

    _check_no_symlink_components(prefix, ("etc", "ssh"))
    dfd = _open_dir_nofollow(config_dir)
    tmp_name = ".sshd_config." + secrets.token_hex(8) + ".ansible-tmp"
    tmp_path = os.path.join(config_dir, tmp_name)
    created = False
    replaced = False
    try:
        try:
            st = os.lstat("sshd_config", dir_fd=dfd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("refusing to overwrite symlink sshd_config")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("refusing to overwrite non-regular sshd_config")

        wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_name, wflags, 0o600, dir_fd=dfd)
        created = True
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("temporary config file is not regular")
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, "short write to temporary sshd_config")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

        rc, _out, err = _run_cmd(
            module,
            [sshd_bin, "-t", "-f", tmp_path],
            timeout_s=CMD_TIMEOUT_S,
            what="sshd -t",
            prefix=prefix,
        )
        if rc != 0:
            module.fail_json(msg=_sanitize_diag("sshd -t rejected new config: %s" % err.strip()))
        os.replace(tmp_name, "sshd_config", src_dir_fd=dfd, dst_dir_fd=dfd)
        replaced = True
        _fsync_dir_best_effort(dfd)
    finally:
        try:
            if created and not replaced:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except FileNotFoundError:
                    pass
        finally:
            os.close(dfd)


# --- Subprocess / run_command guards ---


def _resolve_timeout_bin(module, prefix=""):
    candidates = []
    if hasattr(module, "get_bin_path"):
        try:
            found = module.get_bin_path("timeout")
        except Exception:
            found = None
        if found:
            candidates.append(found)
    if prefix:
        candidates.append(os.path.join(prefix, "bin", "timeout"))
    candidates.extend(("/opt/homebrew/bin/timeout", "/usr/bin/timeout", "/bin/timeout"))
    for cand in candidates:
        if (
            isinstance(cand, str)
            and not _has_forbidden_char(cand)
            and os.path.isfile(cand)
            and os.access(cand, os.X_OK)
        ):
            return cand
    return None


def _validate_argv(cmd):
    if not cmd or not isinstance(cmd, (list, tuple)):
        raise ValueError("command must be a non-empty argument sequence")
    clean = []
    for item in cmd:
        if not isinstance(item, str):
            raise ValueError("command arguments must be strings")
        if "\x00" in item or any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
            raise ValueError("command argument contains forbidden NUL or surrogate character")
        clean.append(item)
    return clean


def _run_cmd(module, cmd, timeout_s=CMD_TIMEOUT_S, what="command", prefix=""):
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < 1 or timeout_s > 3600:
        raise ValueError("invalid command timeout")
    exec_cmd = _validate_argv(cmd)
    timeout_bin = _resolve_timeout_bin(module, prefix=prefix)
    if timeout_bin and exec_cmd[0] != timeout_bin:
        exec_cmd = [timeout_bin, str(timeout_s)] + exec_cmd
    rc, out, err = module.run_command(exec_cmd, expand_user_and_vars=False, errors="replace")
    out_s = _bound_input_text(_coerce_text(out), MAX_DIAG_INPUT_BYTES)
    err_s = _bound_input_text(_coerce_text(err), MAX_DIAG_INPUT_BYTES)
    if rc == 124 and timeout_bin:
        timeout_note = "%s timed out after %ds" % (what, timeout_s)
        err_s = (err_s + "\n" if err_s else "") + timeout_note
    return rc, out_s, err_s


def _validate_pidfile(path):
    if not isinstance(path, str):
        raise ValueError("PidFile must be a string")
    if not path or path != path.strip():
        raise ValueError("PidFile must be non-empty without leading or trailing whitespace")
    _check_len_utf8(path, MAX_PATH_LEN, "PidFile")
    if not path.startswith("/"):
        raise ValueError("PidFile must be an absolute path")
    if any(part == ".." for part in path.split("/")):
        raise ValueError("PidFile must not contain '..' traversal segments")
    return path


def _extract_pidfile(config_text, prefix):
    """Return the active listener's configured PidFile from pre-update sshd_config.

    Returns the default ``<prefix>/var/run/sshd.pid`` when ``PidFile`` is absent,
    and ``None`` when ``PidFile`` is ``none`` or invalid/unsafe so restart never
    falls back to stopping an unrelated PID from the default file.
    """
    default_pidfile = os.path.join(prefix, "var", "run", "sshd.pid")
    if not isinstance(config_text, str):
        return default_pidfile
    for line in config_text.splitlines():
        if _MATCH_DIRECTIVE_RE.match(line):
            break
        match = _PIDFILE_DIRECTIVE_RE.match(line)
        if not match:
            continue
        raw = match.group(1).strip()
        if not raw:
            return None
        if raw.startswith('"'):
            try:
                parts = shlex.split(raw, comments=False, posix=True)
            except ValueError:
                return None
            value = parts[0] if parts else ""
        else:
            value = raw.split()[0]
        if not value or value.lower() == "none":
            return None
        try:
            return _validate_pidfile(value)
        except ValueError:
            return None
    return default_pidfile


def _build_detached_restart_cmd(prefix, pidfile=_UNSET):
    bash_q = shlex.quote(os.path.join(prefix, "bin", "bash"))
    sv_q = shlex.quote(os.path.join(prefix, "bin", "sv"))
    svdir_q = shlex.quote(os.path.join(prefix, "var", "service"))
    sshd_q = shlex.quote(os.path.join(prefix, "bin", "sshd"))
    if pidfile is _UNSET:
        pidfile = os.path.join(prefix, "var", "run", "sshd.pid")
    if pidfile is None:
        pid_read = "pid=''; "
    else:
        pidfile_q = shlex.quote(_validate_pidfile(pidfile))
        pid_read = (
            "pid=''; "
            "if [ -f %(pidfile)s ] && [ ! -L %(pidfile)s ]; then "
            "pid=\"$(head -c 32 %(pidfile)s 2>/dev/null | tr -d '\\r\\n' || true)\"; "
            "fi; "
        ) % {"pidfile": pidfile_q}
    restart = (
        "sleep 5; "
        "if [ -x %(sv)s ] && SVDIR=%(svdir)s %(sv)s status sshd >/dev/null 2>&1; "
        "then SVDIR=%(svdir)s %(sv)s restart sshd; "
        "else "
        "%(pid_read)s"
        'case "$pid" in '
        "''|*[!0-9]*|0*|1) : ;; "
        "*) argv0=\"$(tr '\\0' '\\n' < \"/proc/$pid/cmdline\" 2>/dev/null | head -n 1)\"; "
        'if [ "${argv0##*/}" = "sshd" ]; then kill "$pid" 2>/dev/null || true; sleep 1; fi ;; '
        "esac; "
        "%(sshd)s; fi"
    ) % {"sv": sv_q, "svdir": svdir_q, "pid_read": pid_read, "sshd": sshd_q}
    return "nohup %s -c %s </dev/null >/dev/null 2>&1 &" % (bash_q, shlex.quote(restart))


def stale_verdict(module, prefix):
    rc, out, _err = _run_cmd(
        module,
        [os.path.join(prefix, "bin", "bash"), "-c", stale_check_script(prefix)],
        timeout_s=CMD_TIMEOUT_S,
        what="stale sshd check",
        prefix=prefix,
    )
    bounded = _bound_input_text(out, MAX_VERDICT_INPUT_LEN) if rc == 0 else ""
    return parse_verdict(bounded)


def restart_stale_listener(module, prefix):
    """(listener verdict before, restarted?). Fails the module if the new one is not fresh."""
    verdict = stale_verdict(module, prefix)
    verdict_desc = _sanitize_diag(verdict.describe())
    if not verdict.stale:
        return verdict, False
    if not verdict.supervised:
        module.warn("sshd listener is stale (%s) but not supervised by runit: not restarting it here" % verdict_desc)
        return verdict, False
    if module.check_mode:
        return verdict, True
    rc, out, err = _run_cmd(
        module,
        [os.path.join(prefix, "bin", "bash"), "-c", restart_script(prefix)],
        timeout_s=CMD_TIMEOUT_S,
        what="sv restart sshd",
        prefix=prefix,
    )
    if rc != 0:
        detail = _sanitize_diag((err or out).strip())
        module.fail_json(
            msg=_sanitize_diag("sv restart sshd failed (rc=%s): %s" % (rc, detail)),
            stale_listener=verdict_desc,
        )
    now_desc = verdict_desc
    for _ in range(STALE_POLLS):
        now = stale_verdict(module, prefix)
        now_desc = _sanitize_diag(now.describe())
        if now.fresh:
            return verdict, True
        time.sleep(STALE_POLL_SLEEP_S)
    module.fail_json(
        msg=_sanitize_diag("sshd listener is still stale after sv restart (%s)" % now_desc),
        stale_listener=verdict_desc,
    )


def main():
    module = AnsibleModule(
        argument_spec=dict(
            config=dict(type="dict", default={}),
            restart_on_change=dict(type="bool", default=True),
            ensure_running=dict(type="bool", default=True),
            restart_stale=dict(type="bool", default=False),
            termux_prefix=dict(type="str", default=_DEFAULT_PREFIX),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    try:
        prefix = _validate_prefix(module.params["termux_prefix"])
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diag("invalid termux_prefix: %s" % exc))

    config_dir = os.path.join(prefix, "etc", "ssh")
    service_dir = os.path.join(prefix, "var", "service", "sshd")
    config_changed = False
    down_removed = False
    active_pidfile = os.path.join(prefix, "var", "run", "sshd.pid")

    # --- ensure_running: remove stale down file ---
    if module.params["ensure_running"]:
        try:
            down_removed = _remove_down_file(module, prefix, service_dir)
        except (OSError, ValueError) as exc:
            module.fail_json(msg=_sanitize_diag("failed to manage runsv down file: %s" % exc))

    if module.params["config"]:
        try:
            _validate_config_options(module.params["config"])
            _check_no_symlink_components(prefix, ("etc", "ssh"))
            try:
                dfd = _open_dir_nofollow(config_dir)
            except FileNotFoundError:
                current = ""
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("refusing symlink ssh config directory")
                raise
            else:
                try:
                    current = _read_file_in_dir(dfd, "sshd_config", MAX_CONFIG_BYTES)
                finally:
                    os.close(dfd)
            active_pidfile = _extract_pidfile(current, prefix)
            new_text = apply_config(current, module.params["config"])
        except (OSError, ValueError) as exc:
            module.fail_json(msg=_sanitize_diag("invalid sshd configuration: %s" % exc))

        if new_text != current:
            config_changed = True
            if not module.check_mode:
                sshd_bin = os.path.join(prefix, "bin", "sshd")
                try:
                    _write_and_validate_config(module, prefix, config_dir, new_text, sshd_bin)
                except (OSError, ValueError) as exc:
                    module.fail_json(msg=_sanitize_diag("failed to update sshd_config: %s" % exc))

    if config_changed and module.params["restart_on_change"] and not module.check_mode:
        # Detached: an inline restart would kill the SSH session Ansible uses.
        # Prefer `sv restart` when runsv supervises sshd (runit owns the
        # process; a bare pkill+sshd would race its automatic restart for
        # port 8022), falling back to PID-verified stop+start.
        bash = os.path.join(prefix, "bin", "bash")
        outer = _build_detached_restart_cmd(prefix, pidfile=active_pidfile)
        rc, out, err = _run_cmd(
            module,
            [bash, "-c", outer],
            timeout_s=DETACH_TIMEOUT_S,
            what="detached sshd restart",
            prefix=prefix,
        )
        if rc != 0:
            detail = _sanitize_diag((err or out).strip())
            module.fail_json(msg=_sanitize_diag("failed to schedule detached sshd restart (rc=%s): %s" % (rc, detail)))

    stale_listener = ""
    stale_restarted = False
    if module.params["restart_stale"]:
        verdict, stale_restarted = restart_stale_listener(module, prefix)
        stale_listener = _sanitize_diag(verdict.describe())

    module.exit_json(
        changed=config_changed or down_removed or stale_restarted,
        config_changed=config_changed,
        down_removed=down_removed,
        stale_listener=stale_listener,
        stale_restarted=stale_restarted,
    )


if __name__ == "__main__":
    main()
