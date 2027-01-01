#!/usr/bin/python
# -*- coding: utf-8 -*-

from __future__ import absolute_import, annotations, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: termux_pkg
short_description: Manage Termux packages with update/upgrade recovery
description:
  - Installs or upgrades packages on Termux over SSH with non-interactive apt/dpkg options.
  - Runs C(pkg update) and optional C(pkg upgrade) before install; uses C(--force-confold) for conffile prompts.
options:
  name:
    description: Package name or list of names.
    type: raw
    required: true
  state:
    description: Target state.
    type: str
    choices: [present, latest, absent]
    default: present
  update_cache:
    description: Run C(pkg update) before other operations.
    type: bool
    default: true
  upgrade:
    description: Run C(pkg upgrade -y) before install when C(state=present) or C(state=latest).
    type: bool
    default: true
  transaction_timeout:
    description: Maximum seconds for an individual package transaction (not query or index refresh).
    type: int
    default: 1800
  force_confold:
    description: Pass dpkg/apt options to keep existing conffiles without prompting.
    type: bool
    default: true
"""

RETURN = r"""
upgraded_packages:
  description:
    - C(name version) for each package apt set up during the upgrade step
      (upgraded or newly pulled in), from its C(Setting up) lines. Empty in
      check mode and when nothing was upgraded. Capped at 200 entries.
  returned: always
  type: list
  elements: str
telemetry_incomplete:
  description: True when bounded command output was incomplete; changed may be conservative.
  returned: always
  type: bool
mutation_outcome_uncertain:
  description: True when an unsuccessful package mutation may have made changes.
  returned: always
  type: bool
index_update_failed:
  description:
    - True when C(pkg update) failed and the module continued with the cached
      package indexes. A host that keeps reporting this is upgrading against a
      stale or dead mirror (stayturgid#310).
  returned: always
  type: bool
"""

EXAMPLES = r"""
- name: Ensure Termux packages
  termux_pkg:
    name:
      - openssh
      - android-tools
    state: present
    update_cache: true
    upgrade: true
"""

import errno
import ipaddress
import math
import os
import re
import selectors
import shlex
import signal
import subprocess
import time
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    REDACTED as _REDACTED,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.diag_redact import (
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)
from ansible_collections.stayturgid.android_common.plugins.module_utils.plain_run import plain_run_command

_DEFAULT_TERMUX_PREFIX = "/data/data/com.termux/files/usr"
_MAX_PATH_LEN = 4096
_MAX_PKG_NAME_LEN = 128
_MAX_PKG_COUNT = 512
_MAX_UPGRADED = 200
_DEFAULT_QUERY_TIMEOUT_S = 30.0
_DEFAULT_UPDATE_TIMEOUT_S = 120.0
_DEFAULT_CMD_TIMEOUT_S = 1800.0
_MAX_CMD_TIMEOUT_S = 3600.0
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_HARD_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_DIAG_LEN = 16384
_READ_CHUNK_BYTES = 65536
_SETUP_LINE_MAX_BYTES = 4096
_TERM_GRACE_S = 2.0
_KILL_GRACE_S = 1.0

_ORIG_RUN_COMMAND = AnsibleModule.run_command

# `Setting up openssh (10.2p1-1) ...` — one line per package apt configured.
_SETTING_UP_RE = re.compile(r"^Setting up (\S+) \(([^)\r\n]+)\)", re.MULTILINE)
# Strict syntax for independently retained setup telemetry after raw output is capped.
_SETUP_LINE_RE = re.compile(
    rb"Setting up ([a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9][a-z0-9-]{0,127})?) \(([0-9A-Za-z.+:~\-]{1,128})\)(?: \.\.\.)?\r?\Z"
)
_UPGRADED_COUNT_RE = re.compile(r"(?<![0-9])[1-9][0-9]* upgraded")
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?\Z")
_PREFIX_FORBIDDEN_CHARS = frozenset(";&|$`()<>\\\"'*?[]{}!~#\n\r\t")

_ALLOWED_ENV_KEYS = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PREFIX",
    "ANDROID_ROOT",
    "ANDROID_DATA",
)
_PROXY_URL_KEYS = frozenset({"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"})
_NO_PROXY_KEYS = frozenset({"no_proxy", "NO_PROXY"})
_MAX_PROXY_LEN = 4096
_ABS_PATH_ENV_KEYS = frozenset({"TMPDIR", "PREFIX", "ANDROID_ROOT", "ANDROID_DATA"})
_PATH_LIST_ENV_KEYS = frozenset({"LD_PRELOAD", "LD_LIBRARY_PATH"})

_ALLOWED_STATES = frozenset({"present", "latest", "absent"})


def _has_forbidden_control_or_unicode(value: str) -> bool:
    for ch in value:
        if ch == "\x00" or ch == "\x1b":
            return True
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return True
    return False


def _sanitize_diagnostic(
    value: Any,
    *,
    max_len: int | None = _MAX_DIAG_LEN,
    single_line: bool = False,
) -> str:
    """Delegate terminal/control stripping and redaction to shared diag_redact."""
    return str(_shared_sanitize_diagnostic(value, max_len=max_len, single_line=single_line))


def _cut_atomic_redacted(text: str, cut: int) -> str:
    """Cut *text* at most at *cut* without splitting a ``[REDACTED]`` marker."""
    if cut <= 0:
        return ""
    if len(text) <= cut:
        return text
    rlen = len(_REDACTED)
    idx = text.find(_REDACTED, max(0, cut - rlen + 1), min(len(text), cut + rlen - 1))
    if idx != -1 and idx < cut < idx + rlen:
        return text[:idx]
    return text[:cut]


def _failure_tail(value: str) -> str:
    text = _sanitize_diagnostic(value, max_len=None)
    if len(text) <= _MAX_DIAG_LEN:
        return text
    start = len(text) - _MAX_DIAG_LEN
    marker = text.find(_REDACTED, max(0, start - len(_REDACTED) + 1), start + len(_REDACTED))
    if marker != -1 and marker < start < marker + len(_REDACTED):
        start = marker + len(_REDACTED)
    return text[start:]


def _validate_abs_path(value: Any, label: str, *, forbid_shell_meta: bool = False, strip_trailing: bool = False) -> str:
    if type(value) is not str:
        raise ValueError("%s must be an exact str" % label)
    if not value:
        raise ValueError("%s must not be empty" % label)
    if len(value) > _MAX_PATH_LEN:
        raise ValueError("%s exceeds maximum length %d" % (label, _MAX_PATH_LEN))
    if _has_forbidden_control_or_unicode(value):
        raise ValueError("%s contains forbidden control or unicode characters" % label)
    if not value.startswith("/"):
        raise ValueError("%s must be an absolute path" % label)
    if forbid_shell_meta and any(ch in _PREFIX_FORBIDDEN_CHARS for ch in value):
        raise ValueError("%s contains forbidden shell metacharacters" % label)
    parts = value.split("/")
    if any(part == ".." for part in parts):
        raise ValueError("%s must not contain '..' path segments" % label)
    if forbid_shell_meta and any(part == "." for part in parts):
        raise ValueError("%s must not contain '.' path segments" % label)
    if strip_trailing:
        normalized = value.rstrip("/")
        if not normalized:
            raise ValueError("%s must not be '/'" % label)
        return normalized
    return value


def _validate_home(value: Any) -> str:
    return _validate_abs_path(value, "HOME")


def _validate_prefix(value: Any) -> str:
    return _validate_abs_path(value, "_termux_prefix", forbid_shell_meta=True, strip_trailing=True)


def _validate_timeout(timeout: Any) -> float:
    if type(timeout) not in (int, float):
        raise ValueError("timeout must be an exact int or float")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout must be finite and within (0, %s]" % _MAX_CMD_TIMEOUT_S) from exc
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_CMD_TIMEOUT_S:
        raise ValueError("timeout must be finite and within (0, %s]" % _MAX_CMD_TIMEOUT_S)
    return val


def _validate_max_output(max_output_bytes: Any) -> int:
    if type(max_output_bytes) is not int or max_output_bytes <= 0 or max_output_bytes > _HARD_MAX_OUTPUT_BYTES:
        raise ValueError("max_output_bytes must be an exact int within (0, %d]" % _HARD_MAX_OUTPUT_BYTES)
    return max_output_bytes


def _validate_pkg_name(pkg: Any) -> str:
    if type(pkg) is not str:
        raise ValueError("package name must be an exact str")
    if not pkg or len(pkg) > _MAX_PKG_NAME_LEN:
        raise ValueError("invalid package name length")
    if _has_forbidden_control_or_unicode(pkg):
        raise ValueError("package name contains forbidden characters")
    if pkg.startswith("-"):
        raise ValueError("package name must not start with '-'")
    if _PKG_NAME_RE.match(pkg) is None:
        raise ValueError("invalid package name: %s" % _sanitize_diagnostic(pkg, max_len=64, single_line=True))
    return pkg


def _valid_proxy_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            name = host.encode("idna").decode("ascii").removesuffix(".")
        except UnicodeError:
            return False
        return (
            bool(name)
            and len(name) <= 253
            and all(
                re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}", label) is not None and not label.endswith("-")
                for label in name.split(".")
            )
        )
    return True


def _valid_bypass_entry(entry: str) -> bool:
    entry = entry.strip()
    if entry in ("", "*"):
        return True
    if "/" in entry:
        try:
            ipaddress.ip_network(entry, strict=False)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(entry)
        return True
    except ValueError:
        pass
    if entry.startswith(".."):
        return False
    try:
        parsed = urlsplit("//" + entry.removeprefix("."))
        if parsed.path or parsed.query or parsed.fragment or not parsed.hostname:
            return False
        if parsed.netloc.endswith(":"):
            return False
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return False
        return _valid_proxy_host(parsed.hostname)
    except ValueError:
        return False


def _validate_proxy_value(key: str, raw: Any) -> str:
    # Preserve capitalization and spelling: clients disagree on HTTP_PROXY.
    # Explicit malformed values fail closed rather than silently bypass the proxy.
    message = "invalid proxy environment variable %s" % key
    if type(raw) is not str or len(raw) > _MAX_PROXY_LEN or _has_forbidden_control_or_unicode(raw):
        raise ValueError(message)
    if not raw:
        return raw
    if key in _PROXY_URL_KEYS:
        try:
            if any(ch.isspace() for ch in raw) or "\\" in raw:
                raise ValueError(message)
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in ("http", "https", "socks5h") or not parsed.hostname:
                raise ValueError(message)
            if parsed.netloc.count("@") > 1 or re.search(r"%(?![0-9a-fA-F]{2})", parsed.netloc):
                raise ValueError(message)
            if not _valid_proxy_host(parsed.hostname) or parsed.netloc.endswith(":"):
                raise ValueError(message)
            if parsed.port is not None and not 1 <= parsed.port <= 65535:
                raise ValueError(message)
            if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                raise ValueError(message)
        except ValueError:
            raise ValueError(message) from None
    else:
        # no_proxy grammar varies by client. Preserve wildcard, host, domain,
        # IPv4/IPv6, optional ports and CIDR; reject URL/userinfo syntax.
        if any(ch in raw for ch in ("@", "://", "\\", "?", "#")) or not all(
            _valid_bypass_entry(entry) for entry in raw.split(",")
        ):
            raise ValueError(message)
    return raw


def _proxy_configured(env: dict[str, str]) -> bool:
    return any(env.get(key) for key in _PROXY_URL_KEYS | _NO_PROXY_KEYS)


def _diagnostic_output(raw: Any, env: dict[str, str]) -> str:
    # Proxy-aware transports may echo decoded credentials, partial username,
    # normalized URL, or bypass host fragments. No substring scrub can safely
    # infer every form. Withhold nonempty command diagnostics under a proxy.
    if _proxy_configured(env):
        return "[command output withheld with proxy configuration]" if raw else ""
    return _sanitize_diagnostic(raw, max_len=None)


def _machine_stdout(raw: Any, *, truncated: bool, env: dict[str, str], state: dict[str, Any] | None) -> None:
    if state is not None:
        # Private, bounded semantic input only; never serialize this dictionary.
        state["stdout"] = "" if truncated else _sanitize_diagnostic(raw, max_len=None)
        state["proxy_configured"] = _proxy_configured(env)


def _build_subprocess_env(prefix: str, source_env: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if source_env is None else source_env
    if "HOME" not in src:
        raise ValueError("HOME environment variable must be set")
    env: dict[str, str] = {
        "HOME": _validate_home(src["HOME"]),
        "DEBIAN_FRONTEND": "noninteractive",
    }
    for key in _ALLOWED_ENV_KEYS:
        if key not in src:
            continue
        raw = src[key]
        if type(raw) is not str:
            raise ValueError("environment variable %s must be an exact str" % key)
        if _has_forbidden_control_or_unicode(raw):
            raise ValueError("environment variable %s contains forbidden characters" % key)
        if key in _ABS_PATH_ENV_KEYS and raw:
            env[key] = _validate_abs_path(raw, key)
        elif key in _PATH_LIST_ENV_KEYS and raw:
            entries = [e for e in raw.split(":") if e]
            for entry in entries:
                _validate_abs_path(entry, key)
            env[key] = ":".join(entries)
        elif key == "PATH":
            if raw:
                entries = [e for e in raw.split(":") if e]
                for entry in entries:
                    _validate_abs_path(entry, key)
                    if any(part == "." for part in entry.split("/")):
                        raise ValueError("environment variable PATH must not contain '.' path segments")
                env[key] = ":".join(entries)
            else:
                env[key] = ""
        else:
            env[key] = raw
    for key in sorted(_PROXY_URL_KEYS | _NO_PROXY_KEYS):
        if key in src:
            env[key] = _validate_proxy_value(key, src[key])
    base_path = env.get("PATH", "/usr/bin:/bin")
    env["PATH"] = "%s/bin:%s" % (prefix, base_path) if base_path else "%s/bin" % prefix
    return env


def _stop_process_group(proc: subprocess.Popen[bytes]) -> bool:
    pid = getattr(proc, "pid", None)
    if (
        type(pid) is not int
        or pid <= 1
        or not hasattr(os, "killpg")
        or (hasattr(os, "getpgrp") and pid == os.getpgrp())
    ):
        try:
            proc.kill()
            proc.wait(timeout=_KILL_GRACE_S)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return proc.poll() is not None

    try:
        for sig, grace in ((signal.SIGTERM, _TERM_GRACE_S), (signal.SIGKILL, _KILL_GRACE_S)):
            try:
                os.killpg(pid, sig)
            except PermissionError:
                pass
            deadline = time.monotonic() + grace
            while True:
                leader_reaped = proc.poll() is not None
                remaining = deadline - time.monotonic()
                try:
                    os.killpg(pid, 0)
                except PermissionError:
                    if sig == signal.SIGKILL and remaining <= 0 and leader_reaped:
                        break
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))
    except ProcessLookupError:
        proc.poll()
        return True

    if proc.poll() is None:
        try:
            proc.kill()
            proc.wait(timeout=_KILL_GRACE_S)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return proc.poll() is not None


class _SetupSummary:
    """Bounded line scanner; never retain overlong lines or unvalidated fields."""

    def __init__(self, *, withhold: bool) -> None:
        self.withhold = withhold
        self.line = bytearray()
        self.discard = False
        self.entries: list[str] = []
        self.seen: set[str] = set()
        self.had_setup = False
        self.incomplete = False

    def _accept_line(self) -> None:
        match = _SETUP_LINE_RE.fullmatch(self.line)
        if match is None:
            return
        self.had_setup = True
        if self.withhold:
            self.incomplete = True
            return
        entry = _sanitize_diagnostic(
            "%s %s" % (match.group(1).decode("ascii"), match.group(2).decode("ascii")),
            max_len=None,
            single_line=True,
        )
        if entry not in self.seen:
            if len(self.entries) >= _MAX_UPGRADED:
                self.incomplete = True
                return
            self.seen.add(entry)
            self.entries.append(entry)

    def feed(self, chunk: bytes) -> None:
        # Input chunk is bounded by caller. Never accumulate a fragmented
        # oversized line or parse its trailing suffix as a new line.
        pieces = chunk.split(b"\n")
        for index, piece in enumerate(pieces):
            if not self.discard:
                if len(self.line) + len(piece) > _SETUP_LINE_MAX_BYTES:
                    self.line.clear()
                    self.discard = True
                    self.incomplete = True
                else:
                    self.line.extend(piece)
            if index < len(pieces) - 1:
                if not self.discard:
                    self._accept_line()
                self.line.clear()
                self.discard = False

    def finish(self, state: dict[str, Any], *, complete: bool) -> None:
        if complete and not self.discard and self.line:
            self._accept_line()
        elif self.line or self.discard:
            self.incomplete = True
        self.line.clear()
        state.update(setup_entries=self.entries, had_setup=self.had_setup, setup_incomplete=self.incomplete)


def _run_bounded_command(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout: float = _DEFAULT_CMD_TIMEOUT_S,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    output_state: dict[str, bool] | None = None,
    machine_state: dict[str, Any] | None = None,
) -> tuple[int, str, str]:
    if type(argv) is not list or not argv:
        raise ValueError("argv must be a non-empty list")
    for idx, elem in enumerate(argv):
        if type(elem) is not str:
            raise ValueError("argv[%d] must be an exact str" % idx)
        if "\x00" in elem:
            raise ValueError("argv[%d] must not contain NUL" % idx)
    _validate_abs_path(argv[0], "executable", forbid_shell_meta=True)
    if argv[0].startswith("-"):
        raise ValueError("executable must not start with '-'")
    timeout_s = _validate_timeout(timeout)
    cap = _validate_max_output(max_output_bytes)

    deadline = time.monotonic() + timeout_s
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=env,
    )
    buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    truncated: dict[str, bool] = {"stdout": False, "stderr": False}
    timed_out = False
    exited_in_budget = False
    setup = (
        _SetupSummary(withhold=_proxy_configured(env))
        if machine_state is not None and machine_state.get("collect_setup")
        else None
    )
    selector: selectors.BaseSelector | None = None
    try:
        selector = selectors.DefaultSelector()
        for stream_name, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if pipe is not None:
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, data=stream_name)

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(timeout=min(remaining, 0.25))
            if proc.poll() is not None and time.monotonic() <= deadline:
                exited_in_budget = True
            for key, _mask in events:
                stream_name = key.data
                fd = key.fd
                while True:
                    try:
                        chunk = os.read(fd, _READ_CHUNK_BYTES)
                    except BlockingIOError:
                        break
                    except InterruptedError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            break
                        raise OSError("termux command output read failed") from None
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    if setup is not None and stream_name == "stdout":
                        setup.feed(chunk)
                    if not truncated[stream_name]:
                        buf = buffers[stream_name]
                        if len(buf) + len(chunk) > cap:
                            truncated[stream_name] = True
                            buf.clear()
                        else:
                            buf.extend(chunk)
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
                if timed_out:
                    break
            if timed_out:
                break

        if not timed_out:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True

        # Only a leader observed exited inside its budget can complete a
        # small final drain. Inherited pipes still open remain a timeout.
        if timed_out and exited_in_budget and selector.get_map():
            for key in list(selector.get_map().values()):
                for _ in range(2):
                    try:
                        chunk = os.read(key.fd, _READ_CHUNK_BYTES)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        raise OSError("termux command output read failed") from None
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    stream = key.data
                    if setup is not None and stream == "stdout":
                        setup.feed(chunk)
                    if not truncated[stream]:
                        buf = buffers[stream]
                        if len(buf) + len(chunk) > cap:
                            truncated[stream] = True
                            buf.clear()
                        else:
                            buf.extend(chunk)
            timed_out = bool(selector.get_map())
        if timed_out:
            _stop_process_group(proc)
            rc = 124
        else:
            raw_rc = proc.returncode
            rc = raw_rc if type(raw_rc) is int else 1
    except BaseException:
        _stop_process_group(proc)
        raise
    finally:
        try:
            if selector is not None:
                selector.close()
        finally:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

    if output_state is not None:
        output_state.update(stdout_truncated=truncated["stdout"], stderr_truncated=truncated["stderr"])
    if setup is not None and machine_state is not None:
        setup.finish(machine_state, complete=not timed_out)
    raw_stdout = buffers["stdout"].decode("utf-8", errors="replace")
    _machine_stdout(raw_stdout, truncated=truncated["stdout"], env=env, state=machine_state)
    if truncated["stdout"]:
        out_text = "[stdout truncated: output exceeded %d bytes]" % cap
    else:
        out_text = _diagnostic_output(raw_stdout, env)
    if truncated["stderr"]:
        err_text = "[stderr truncated: output exceeded %d bytes]" % cap
    else:
        err_text = _diagnostic_output(buffers["stderr"].decode("utf-8", errors="replace"), env)
    if timed_out:
        note = "command timed out after %ss" % timeout_s
        err_text = "%s\n%s" % (err_text, note) if err_text else note
    return rc, out_text, err_text


def _shell(
    module: Any,
    script: str,
    *,
    timeout: float = _DEFAULT_CMD_TIMEOUT_S,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    output_state: dict[str, bool] | None = None,
    machine_state: dict[str, Any] | None = None,
) -> tuple[int, str, str]:
    if type(script) is not str:
        raise ValueError("script must be an exact str")
    if "\x00" in script:
        raise ValueError("script must not contain NUL")
    prefix = _validate_prefix(module.params.get("_termux_prefix", _DEFAULT_TERMUX_PREFIX))
    force_confold = module.params["force_confold"]
    if type(force_confold) is not bool:
        raise ValueError("force_confold must be an exact bool")
    timeout_s = _validate_timeout(timeout)
    cap = _validate_max_output(max_output_bytes)
    env = _build_subprocess_env(prefix)

    bash = prefix + "/bin/bash"
    apt_opts = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold" if force_confold else ""
    header = 'export PATH=%s:"$PATH"\nexport DEBIAN_FRONTEND=noninteractive\nexport APT_OPTS=%s\n' % (
        shlex.quote(prefix + "/bin"),
        shlex.quote(apt_opts),
    )
    argv = [bash, "-c", header + script]

    if isinstance(module, AnsibleModule) and AnsibleModule.run_command is _ORIG_RUN_COMMAND:
        return _run_bounded_command(
            argv,
            env=env,
            timeout=timeout_s,
            max_output_bytes=cap,
            output_state=output_state,
            machine_state=machine_state,
        )

    raw_rc, raw_out, raw_err = module.run_command(argv, use_unsafe_shell=False)
    rc = raw_rc if type(raw_rc) is int else 1
    out = _diagnostic_output(raw_out, env)
    err = _diagnostic_output(raw_err, env)
    out_truncated = len(out) > cap or (type(raw_out) is str and len(raw_out.encode("utf-8", errors="replace")) > cap)
    err_truncated = len(err) > cap or (type(raw_err) is str and len(raw_err.encode("utf-8", errors="replace")) > cap)
    if machine_state is not None and machine_state.get("collect_setup") and type(raw_out) is str:
        setup = _SetupSummary(withhold=_proxy_configured(env))
        for begin in range(0, len(raw_out), _READ_CHUNK_BYTES // 4):
            setup.feed(raw_out[begin : begin + _READ_CHUNK_BYTES // 4].encode("utf-8", errors="replace"))
        setup.finish(machine_state, complete=rc != 124)
    _machine_stdout(raw_out, truncated=out_truncated, env=env, state=machine_state)
    if output_state is not None:
        output_state.update(stdout_truncated=out_truncated, stderr_truncated=err_truncated)
    if len(out) > cap:
        out = _cut_atomic_redacted(out, cap) + "\n...[stdout truncated]"
    if len(err) > cap:
        err = _cut_atomic_redacted(err, cap) + "\n...[stderr truncated]"
    return rc, out, err


def _pkg_list(module: Any, names: Any) -> list[str]:
    del module
    if names is None:
        return []
    if type(names) is str:
        return [_validate_pkg_name(names)]
    if type(names) in (list, tuple):
        if len(names) > _MAX_PKG_COUNT:
            raise ValueError("package list exceeds maximum count %d" % _MAX_PKG_COUNT)
        return [_validate_pkg_name(item) for item in names]
    raise ValueError("name must be a package string or list of strings")


def _setting_up(output: Any) -> list[str]:
    """`name version` for each package apt set up, in order, without repeats."""
    if output is None:
        return []
    if type(output) is not str:
        raise ValueError("output must be an exact str")
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in _SETTING_UP_RE.finditer(output):
        name = _sanitize_diagnostic(match.group(1), max_len=128, single_line=True)
        version = _sanitize_diagnostic(match.group(2), max_len=128, single_line=True)
        entry = "%s %s" % (name, version)
        if entry not in seen_set:
            seen_set.add(entry)
            seen.append(entry)
            if len(seen) >= _MAX_UPGRADED:
                break
    return seen


def _installed(module: Any, pkg: str, *, repair: set[str] | None = None) -> bool:
    safe_pkg = _validate_pkg_name(pkg)
    output_state: dict[str, bool] = {}
    machine: dict[str, Any] = {}
    rc, out, err = _shell(
        module,
        "dpkg-query -W -f='${Status}' -- %s" % shlex.quote(safe_pkg),
        timeout=_DEFAULT_QUERY_TIMEOUT_S,
        output_state=output_state,
        machine_state=machine,
    )
    out = machine.get("stdout", out)
    # dpkg-query(1): 1 = no package found, 2 = fatal error. Never let a
    # grep pipeline, timeout or incomplete output turn uncertainty into absence.
    if any(output_state.values()) or err.startswith("[stderr truncated:"):
        raise ValueError("package state query incomplete")
    if rc == 1 and not out.strip():
        return False
    if rc != 0:
        raise ValueError("package state query failed (rc=%d)" % rc)
    fields = out.split()
    if len(fields) != 3 or fields[0] not in ("unknown", "install", "hold", "deinstall", "purge") or fields[1] != "ok":
        raise ValueError("package state query returned an unexpected status")
    if fields[2] == "installed":
        return True
    if fields[2] in ("not-installed", "config-files"):
        return False
    if (
        repair is not None
        and fields[0] == "install"
        and fields[2] in ("unpacked", "half-configured", "triggers-awaited", "triggers-pending")
    ):
        repair.add(pkg)
        return False
    # Partially installed or inconsistent state needs attention, not an
    # absent/success result. Never include raw query diagnostics in this error.
    raise ValueError("package state query returned an incomplete package state")


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type="raw", required=False, default=[]),
            state=dict(type="str", default="present", choices=["present", "latest", "absent"]),
            update_cache=dict(type="bool", default=True),
            upgrade=dict(type="bool", default=True),
            force_confold=dict(type="bool", default=True),
            transaction_timeout=dict(type="int", default=int(_DEFAULT_CMD_TIMEOUT_S)),
            _termux_prefix=dict(type="str", default=_DEFAULT_TERMUX_PREFIX),
        ),
        supports_check_mode=True,
    )
    plain_run_command(module)

    # Reported on every exit so the nightly can record them per host (#310).
    report: dict[str, Any] = {
        "upgraded_packages": [],
        "index_update_failed": False,
        "telemetry_incomplete": False,
        "mutation_outcome_uncertain": False,
    }

    try:
        names = _pkg_list(module, module.params["name"])
        state = module.params["state"]
        update_cache = module.params["update_cache"]
        upgrade = module.params["upgrade"]
        force_confold = module.params["force_confold"]
        if type(state) is not str or state not in _ALLOWED_STATES:
            raise ValueError("invalid state")
        if type(update_cache) is not bool:
            raise ValueError("update_cache must be an exact bool")
        if type(upgrade) is not bool:
            raise ValueError("upgrade must be an exact bool")
        if type(force_confold) is not bool:
            raise ValueError("force_confold must be an exact bool")
        transaction_timeout = module.params["transaction_timeout"]
        if type(transaction_timeout) is not int:
            raise ValueError("transaction_timeout must be an exact int")
        _validate_timeout(transaction_timeout)
        prefix = _validate_prefix(module.params.get("_termux_prefix", _DEFAULT_TERMUX_PREFIX))
        _build_subprocess_env(prefix)
    except ValueError as exc:
        module.fail_json(msg=_sanitize_diagnostic(str(exc), max_len=_MAX_DIAG_LEN), **report)
        return

    changed = False
    mutation_pending = False
    repair: set[str] = set()
    messages: list[str] = []

    try:
        # Resolve every requested package before any device mutation. An
        # uncertain query cannot justify a successful no-op or planned install.
        installed = {
            pkg: _installed(module, pkg, repair=repair if state in ("present", "latest") else None) for pkg in names
        }
        # update/upgrade mutate the device — skip both in check mode.
        if update_cache and not module.check_mode:
            telemetry: dict[str, bool] = {}
            machine: dict[str, Any] = {}
            mutation_pending = True
            rc, out, err = _shell(
                module, "pkg update", timeout=_DEFAULT_UPDATE_TIMEOUT_S, output_state=telemetry, machine_state=machine
            )
            semantic = machine.get("stdout", out)
            if any(telemetry.values()):
                changed = True
                report["telemetry_incomplete"] = True
            if "Fetched" in semantic or "Get:" in semantic:
                changed = True
            mutation_pending = False
            if rc == 124:
                report.update(index_update_failed=True, mutation_outcome_uncertain=True)
                module.fail_json(msg="pkg update timed out; no further operations", rc=rc, changed=True, **report)
                return
            if rc != 0:
                # Mirror sync hiccups are routine; apt keeps the old indexes
                # ("They have been ignored, or old ones used instead"), so warn
                # and continue — a truly unusable cache fails at install below.
                module.warn(
                    _sanitize_diagnostic(
                        "pkg update failed (rc=%s, mirror sync?) — continuing with cached package indexes" % rc,
                        max_len=_MAX_DIAG_LEN,
                    )
                )
                messages.append("pkg update failed; used cached indexes")
                report["index_update_failed"] = True
                report["mutation_outcome_uncertain"] = True
                changed = True

        if upgrade and state in ("present", "latest") and not module.check_mode:
            telemetry = {}
            machine = {"collect_setup": True}
            mutation_pending = True
            rc, out, err = _shell(
                module,
                'apt-get -y $APT_OPTS full-upgrade 2>&1 || { rc=$?; [ "$rc" -ne 124 ] || exit 124; pkg upgrade -y; }',
                timeout=transaction_timeout,
                output_state=telemetry,
                machine_state=machine,
            )
            mutation_pending = False
            if any(telemetry.values()):
                changed = True
                report["telemetry_incomplete"] = True
            if rc != 0:
                report["mutation_outcome_uncertain"] = True
                module.fail_json(
                    msg="pkg upgrade failed",
                    rc=rc,
                    changed=True,
                    stdout=_failure_tail(out),
                    stderr=_failure_tail(err),
                    **report,
                )
                return
            semantic = machine.get("stdout", out)
            if telemetry.get("stdout_truncated"):
                setup = machine.get("setup_entries", [])
            else:
                setup = _setting_up(semantic)
            if machine.get("setup_incomplete"):
                report["telemetry_incomplete"] = True
            if setup and machine.get("proxy_configured"):
                # Package/version strings are arbitrary child output too.
                report["telemetry_incomplete"] = True
            else:
                report["upgraded_packages"] = setup
            if setup or machine.get("had_setup") or _UPGRADED_COUNT_RE.search(semantic):
                changed = True
                messages.append("upgraded packages")
            # Full upgrade may have changed the package set. Recheck all
            # requested states before proceeding to individual mutations.
            if repair:
                changed = True
            mutation_pending = bool(repair)
            installed = {pkg: _installed(module, pkg) for pkg in names}
            if any(not installed[pkg] for pkg in repair):
                raise ValueError("package repair remains incomplete")
            repair.clear()
            mutation_pending = False

        if not names:
            module.exit_json(changed=changed, msg=messages or "update/upgrade complete", **report)
            return

        if state == "absent":
            removed_any = False
            for pkg in names:
                # An uninstall may also remove a later requested package, or
                # the list may contain repeats. Revalidate after a real removal
                # while retaining the upfront all-package preflight.
                is_installed = _installed(module, pkg) if removed_any else installed[pkg]
                if is_installed:
                    if module.check_mode:
                        changed = True
                        continue
                    mutation_pending = True
                    telemetry = {}
                    rc, out, err = _shell(
                        module,
                        "pkg uninstall -y %s" % shlex.quote(pkg),
                        timeout=transaction_timeout,
                        output_state=telemetry,
                    )
                    mutation_pending = False
                    if any(telemetry.values()):
                        report["telemetry_incomplete"] = True
                        changed = True
                    if rc != 0:
                        report["mutation_outcome_uncertain"] = True
                        module.fail_json(
                            msg=_sanitize_diagnostic("failed to remove %s" % pkg, max_len=_MAX_DIAG_LEN),
                            rc=rc,
                            changed=True,
                            stdout=_failure_tail(out),
                            stderr=_failure_tail(err),
                            **report,
                        )
                        return
                    changed = True
                    removed_any = True
            module.exit_json(changed=changed, msg=messages, **report)
            return

        missing = [p for p in names if not installed[p]]
        need_upgrade = state == "latest"

        if not missing and not need_upgrade:
            module.exit_json(changed=changed, msg="All requested packages already installed", **report)
            return

        if module.check_mode:
            module.exit_json(changed=True, would_install=missing, **report)
            return

        if missing or need_upgrade:
            # Cache was already refreshed above when update_cache is set — no
            # need to re-run update/upgrade before the install.
            target_pkgs = names if need_upgrade else missing
            install_list = " ".join(shlex.quote(p) for p in target_pkgs)
            telemetry = {}
            machine = {}
            mutation_pending = True
            rc, out, err = _shell(
                module,
                "pkg install -y %s" % install_list,
                timeout=transaction_timeout,
                output_state=telemetry,
                machine_state=machine,
            )
            mutation_pending = False
            if any(telemetry.values()):
                changed = True
                report["telemetry_incomplete"] = True
            if rc != 0:
                report["mutation_outcome_uncertain"] = True
                module.fail_json(
                    msg="pkg install failed",
                    rc=rc,
                    changed=True,
                    stdout=_failure_tail(out),
                    stderr=_failure_tail(err),
                    **report,
                )
                return
            changed = True
            mutation_pending = bool(repair)
            for pkg in sorted(repair):
                if not _installed(module, pkg):
                    raise ValueError("package repair remains incomplete")
            mutation_pending = False
            messages.append("installed: %s" % install_list)

        module.exit_json(changed=changed, msg=messages, **report)
    except (OSError, ValueError) as exc:
        if mutation_pending:
            report["mutation_outcome_uncertain"] = True
        module.fail_json(
            msg=_sanitize_diagnostic(str(exc), max_len=_MAX_DIAG_LEN), changed=changed or mutation_pending, **report
        )


if __name__ == "__main__":
    main()
