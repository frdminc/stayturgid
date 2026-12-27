#!/usr/bin/env python3
"""Network landing page — single page with links to all web services.

Serves on port 8088 (must not collide with Caddy health on 8080). Reads static
definitions from services.json and generated state from the user-local landing
state file. Supports HTMX-based hide/show for unreachable services and
on-demand rescan.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_HERE = Path(__file__).resolve().parent
_REPO = _HERE.parents[1]
_TEMPLATES = _HERE / "templates"

if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))
from flask import Flask, render_template_string, request

from control.landing import state
from control.lib.diag_redact import REDACTED as REDACTED
from control.lib.diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

PORT = 8088  # Phase D4: was 8080 (collided with caddy-health); plists pass --port 8088
app = Flask(__name__, template_folder=str(_TEMPLATES))

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_URL_LEN = 2048
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_TEMPLATE_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 100
MAX_HIDDEN_URLS = 10_000
MAX_SERVICES = 5_000
MAX_SUBPROCESS_OUTPUT_BYTES = 256 * 1024
MAX_DIAG_BYTES = 4096
RESCAN_TIMEOUT_SECONDS = 60.0
REAP_WAIT_SECONDS = 0.5
_ALLOWED_SCHEMES = frozenset({"http", "https", "ssh", "et", "adb", "ard", "tcp", "launchd"})

_ORIG_LOAD_STATE = state.load_state
_ORIG_WRITE_STATE = state.write_state
_RESCAN_LOCK = threading.Lock()

_O_RDONLY = os.O_RDONLY
_O_WRONLY = os.O_WRONLY
_O_CREAT = os.O_CREAT
_O_EXCL = os.O_EXCL
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_ROOT_OS_SYMLINKS = frozenset({"var", "tmp", "etc"})


class _StrictJsonError(ValueError):
    """Raised when JSON fails structural, size, depth, or numeric checks."""


class _OutputLimitExceeded(RuntimeError):
    """Raised when a child process exceeds the bounded stdout/stderr cap."""


class _UnsafeFileError(OSError):
    """Raised when a file or directory fails non-symlink regular-file checks."""


class _StateCapacityError(ValueError):
    """Raised when serialized state exceeds MAX_STATE_BYTES."""


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_BIDI_AND_ZW_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ANSI_ESC_RE = re.compile(
    r"\x1b(?:"
    r"\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\[[0-?]*[ -/]*[@-~]"
    r"|[PX^_][^\x1b]*(?:\x1b\\|$)"
    r"|\$?[()*+][0-~]"
    r"|[@-Z\\-_]"
    r")"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c|$)"
)


def _has_bad_text_chars(text: str, *, allow_controls: bool = False) -> bool:
    if _SURROGATE_RE.search(text):
        return True
    if _BIDI_AND_ZW_RE.search(text):
        return True
    if not allow_controls and _CTRL_ALL_RE.search(text):
        return True
    return False


def _strip_terminal_and_controls(text: str) -> str:
    text = _SURROGATE_RE.sub("", text)
    text = _ANSI_ESC_RE.sub("", text)
    text = _LINE_SEP_RE.sub("", text)
    text = _BIDI_AND_ZW_RE.sub("", text)
    return _CTRL_ALL_RE.sub("", text)


def _truncate_utf8(text: str, max_bytes: int, max_chars: int | None = None) -> str:
    """Truncate text without splitting UTF-8 code points or leaving surrogates."""
    clean = _SURROGATE_RE.sub("", text)
    if max_chars is not None and len(clean) > max_chars:
        clean = clean[:max_chars]
    if max_bytes <= 0:
        return ""
    encoded = clean.encode("utf-8")
    if len(encoded) <= max_bytes:
        return clean
    sliced = encoded[:max_bytes]
    while sliced:
        try:
            return sliced.decode("utf-8")
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    return ""


def sanitize_diagnostic(text: object, *, max_bytes: int | None = MAX_DIAG_BYTES) -> str:
    """Delegate diagnostic redaction and sanitization to control/lib/diag_redact.py."""
    return _shared_sanitize_diagnostic(text, max_len=None, max_bytes=max_bytes, single_line=True)


def _validate_path_str(path: str, *, max_len: int = MAX_PATH_LEN, require_abs: bool = False) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    if len(path) > max_len:
        return None
    if _has_bad_text_chars(path):
        return None
    try:
        if len(path.encode("utf-8")) > max_len:
            return None
    except UnicodeEncodeError:
        return None
    if require_abs and not os.path.isabs(path):
        return None
    parts = Path(path).parts
    if ".." in parts:
        return None
    return path


def _validate_home(home: str | None = None) -> str | None:
    raw = os.environ.get("HOME", "") if home is None else home
    return _validate_path_str(raw, max_len=MAX_HOME_LEN, require_abs=True)


def _validate_service_url(url: object) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    if len(url) > MAX_URL_LEN or _has_bad_text_chars(url):
        return None
    if any(ch.isspace() for ch in url):
        return None
    try:
        if len(url.encode("utf-8")) > MAX_URL_LEN:
            return None
    except UnicodeEncodeError:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return None
    if not parsed.netloc or "@" in parsed.netloc:
        return None
    if parsed.hostname is None or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return url


def _validate_template_name(name: object) -> str | None:
    if not isinstance(name, str) or not name or len(name) > 255:
        return None
    if _has_bad_text_chars(name):
        return None
    if "/" in name or "\\" in name or name in (".", ".."):
        return None
    return name


def _escape_html_comment(raw: object) -> str:
    clean = sanitize_diagnostic(raw)
    clean = clean.replace("--", "").replace("<", "").replace(">", "")
    return _truncate_utf8(clean, 256, 128)


def _sanitize_field_str(val: object, *, max_bytes: int = 2048) -> str:
    if not isinstance(val, str):
        return ""
    clean = _strip_terminal_and_controls(val)
    return _truncate_utf8(clean, max_bytes)


def _strict_int(value: Any, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _StrictJsonError("expected integer")
    if value < minimum:
        raise _StrictJsonError("integer below minimum")
    if maximum is not None and value > maximum:
        raise _StrictJsonError("integer above maximum")
    return value


def _parse_int_bounded(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_INT_DIGITS:
        raise _StrictJsonError("integer exceeds digit cap")
    return int(raw)


def _parse_float_finite(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise _StrictJsonError("non-finite JSON float")
    return value


def _reject_json_constant(name: str) -> Any:
    raise _StrictJsonError(f"disallowed JSON constant: {name}")


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _StrictJsonError("duplicate JSON key")
        out[key] = value
    return out


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise _StrictJsonError("JSON nesting too deep")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _strict_json_loads(text: str, *, max_bytes: int = MAX_STATE_BYTES) -> dict[str, Any]:
    if not isinstance(text, str) or not text:
        raise _StrictJsonError("empty JSON payload")
    if _SURROGATE_RE.search(text) or "\x00" in text:
        raise _StrictJsonError("invalid control or surrogate in JSON")
    try:
        raw_bytes = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _StrictJsonError("invalid UTF-8 in JSON") from exc
    if len(raw_bytes) > max_bytes:
        raise _StrictJsonError("JSON payload exceeds byte cap")
    _check_json_depth(text, MAX_JSON_DEPTH)
    try:
        loaded = json.loads(
            text,
            parse_int=_parse_int_bounded,
            parse_float=_parse_float_finite,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_dup_keys,
        )
    except RecursionError as exc:
        raise _StrictJsonError("JSON recursion limit exceeded") from exc
    except (ValueError, TypeError) as exc:
        raise _StrictJsonError("malformed JSON payload") from exc
    if not isinstance(loaded, dict):
        raise _StrictJsonError("JSON root must be an object")
    return loaded


def _read_text_safe(path: Path, *, max_bytes: int, errors: str = "replace") -> tuple[str | None, bool]:
    """Read a regular non-symlink file safely; return (text, existed)."""
    raw_path = _validate_path_str(str(path), max_len=MAX_PATH_LEN)
    if raw_path is None:
        return None, True
    try:
        fd = os.open(raw_path, _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except FileNotFoundError:
        return None, False
    except OSError:
        return None, True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None, True
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(65536, max_bytes - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, True
            chunks.append(chunk)
    except OSError:
        return None, True
    finally:
        os.close(fd)
    data = b"".join(chunks)
    try:
        return data.decode("utf-8", errors=errors), True
    except UnicodeDecodeError:
        return None, True


def _verify_regular_file_nofollow(path: Path) -> bool:
    raw_path = _validate_path_str(str(path), max_len=MAX_PATH_LEN)
    if raw_path is None:
        return False
    try:
        fd = os.open(raw_path, _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False
    finally:
        os.close(fd)


def _open_parent_dir_nofollow(path: Path) -> int:
    parent = path.parent
    raw_parent = _validate_path_str(str(parent), max_len=MAX_PATH_LEN, require_abs=True)
    if raw_parent is None:
        raise _UnsafeFileError("invalid parent directory path")
    base_flags = _O_RDONLY | _O_DIRECTORY | _O_CLOEXEC
    dir_flags = base_flags | _O_NOFOLLOW
    symlink_dir_errnos = (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP), errno.ENOTDIR)
    cur_fd = os.open("/", base_flags)
    try:
        idx = 0
        for part in Path(raw_parent).parts[1:]:
            if part in ("", "."):
                continue
            if part == "..":
                raise _UnsafeFileError("parent traversal forbidden")
            try:
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(part, mode=0o700, dir_fd=cur_fd)
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in symlink_dir_errnos:
                    try:
                        link_st = os.lstat(part, dir_fd=cur_fd)
                    except OSError:
                        link_st = None
                    if (
                        idx == 0
                        and part in _ROOT_OS_SYMLINKS
                        and link_st is not None
                        and stat.S_ISLNK(link_st.st_mode)
                        and link_st.st_uid == 0
                    ):
                        nxt_fd = os.open(part, base_flags, dir_fd=cur_fd)
                    else:
                        raise
                else:
                    raise
            os.close(cur_fd)
            cur_fd = nxt_fd
            idx += 1
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n


def _write_atomic_checked(path: Path, data: bytes, *, max_bytes: int = MAX_STATE_BYTES) -> None:
    """Atomically write bytes with 0o600 temp file, fsync, and os.replace."""
    if len(data) > max_bytes:
        raise _UnsafeFileError("payload exceeds max write bytes")
    leaf = path.name
    if _validate_template_name(leaf) is None:
        raise _UnsafeFileError("invalid target filename")
    if _validate_path_str(str(path), max_len=MAX_PATH_LEN) is None:
        raise _UnsafeFileError("invalid target path")
    target_path = path if path.is_absolute() else Path.cwd() / path
    dir_fd = _open_parent_dir_nofollow(target_path)
    tmp_name: str | None = None
    try:
        try:
            existing = os.lstat(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise _UnsafeFileError("refusing to replace non-regular target")
        tmp_name = f".{leaf}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        tmp_fd = os.open(tmp_name, _O_WRONLY | _O_CREAT | _O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o600, dir_fd=dir_fd)
        try:
            os.fchmod(tmp_fd, 0o600)
            _write_all(tmp_fd, data)
            os.fsync(tmp_fd)
        except BaseException:
            os.close(tmp_fd)
            raise
        os.close(tmp_fd)
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)


def _safe_read_json_file(path: Path) -> tuple[dict[str, Any] | None, bool]:
    text, existed = _read_text_safe(path, max_bytes=MAX_STATE_BYTES, errors="strict")
    if text is None:
        return None, existed
    try:
        return _strict_json_loads(text, max_bytes=MAX_STATE_BYTES), True
    except _StrictJsonError:
        return None, True


def _serialize_state(data: dict[str, Any]) -> bytes:
    payload = (json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if len(payload) > MAX_STATE_BYTES:
        raise _StateCapacityError("state payload exceeds max write bytes")
    return payload


def _load_state_checked() -> tuple[dict[str, Any], bool]:
    """Load state and return (data, ok), where ok=False means existing state was rejected."""
    if state.load_state is not _ORIG_LOAD_STATE:
        try:
            loaded: object = state.load_state()
        except (OSError, ValueError, TypeError, RecursionError):
            return {}, False
        if isinstance(loaded, dict):
            return loaded, True
        return {}, False

    runtime, existed = _safe_read_json_file(state.STATE_FILE)
    if runtime is not None:
        return runtime, True
    if existed:
        return {}, False
    legacy, _ = _safe_read_json_file(state.CATALOG_FILE)
    if legacy is not None:
        try:
            payload = _serialize_state(legacy)
            _write_atomic_checked(state.STATE_FILE, payload, max_bytes=MAX_STATE_BYTES)
        except (OSError, ValueError, TypeError):
            pass
        return legacy, True
    return {}, True


def _safe_load_state() -> dict[str, Any]:
    loaded, _ok = _load_state_checked()
    return loaded


def _safe_write_state(data: dict[str, Any]) -> None:
    if state.write_state is not _ORIG_WRITE_STATE:
        state.write_state(data)
        return
    payload = _serialize_state(data)
    _write_atomic_checked(state.STATE_FILE, payload, max_bytes=MAX_STATE_BYTES)


def _load_services() -> list[dict[str, Any]]:
    raw = _safe_load_state().get("services", [])
    if not isinstance(raw, list):
        return []
    services: list[dict[str, Any]] = []
    for item in raw[:MAX_SERVICES]:
        if not isinstance(item, dict):
            continue
        url = _validate_service_url(item.get("url"))
        if url is None:
            continue
        cleaned = dict(item)
        cleaned["url"] = url
        if "label" in cleaned:
            cleaned["label"] = _sanitize_field_str(cleaned.get("label"), max_bytes=512)
        if "group" in cleaned:
            cleaned["group"] = _sanitize_field_str(cleaned.get("group"), max_bytes=128)
        if "device" in cleaned:
            cleaned["device"] = _sanitize_field_str(cleaned.get("device"), max_bytes=128)
        if "health_problems" in cleaned and isinstance(cleaned["health_problems"], list):
            cleaned["health_problems"] = [
                _sanitize_field_str(p, max_bytes=256) for p in cleaned["health_problems"][:20] if isinstance(p, str)
            ]
        services.append(cleaned)
    return services


def _extract_hidden(loaded: dict[str, Any]) -> list[str]:
    raw = loaded.get("hidden", [])
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw[:MAX_HIDDEN_URLS]:
        valid = _validate_service_url(item)
        if valid is not None:
            out.append(valid)
    return out


def _load_hidden() -> list[str]:
    return _extract_hidden(_safe_load_state())


def _load_last_scan() -> str:
    raw = _safe_load_state().get("last_scan", "")
    return _sanitize_field_str(raw, max_bytes=128)


def _save_hidden_for_state(base: dict[str, Any], hidden: list[str]) -> None:
    valid_hidden = sorted({u for u in (_validate_service_url(x) for x in hidden[:MAX_HIDDEN_URLS]) if u is not None})
    data = dict(base)
    data["hidden"] = valid_hidden
    _safe_write_state(data)


def _save_hidden(hidden: list[str]) -> bool:
    loaded, ok = _load_state_checked()
    if not ok:
        _emit_diag("refusing to save hidden services: existing state could not be loaded safely")
        return False
    try:
        _save_hidden_for_state(loaded, hidden)
    except (OSError, ValueError, TypeError) as exc:
        _emit_diag(f"failed to save hidden services: {exc}")
        return False
    return True


def _emit_diag(message: str) -> None:
    safe = sanitize_diagnostic(message, max_bytes=MAX_DIAG_BYTES)
    if safe:
        sys.stderr.write(f"landing: {safe}\n")


def _reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.terminate()
        except OSError:
            pass
    deadline = time.monotonic() + REAP_WAIT_SECONDS
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.02)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=REAP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _build_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    if "HOME" in env:
        valid_home = _validate_home(env["HOME"])
        if valid_home is None:
            env.pop("HOME", None)
        else:
            env["HOME"] = valid_home
    return env


def _run_bounded(
    cmd: Sequence[str],
    *,
    timeout: float = RESCAN_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    buffers: dict[int, bytearray] = {}
    streams: dict[int, str] = {}
    stdout_fd = -1
    stderr_fd = -1
    sel: selectors.BaseSelector | None = None
    try:
        stdout_fd = proc.stdout.fileno() if proc.stdout is not None else -1
        stderr_fd = proc.stderr.fileno() if proc.stderr is not None else -1
        sel = selectors.DefaultSelector()
        for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if stream is not None:
                fd = stream.fileno()
                os.set_blocking(fd, False)
                sel.register(stream, selectors.EVENT_READ)
                buffers[fd] = bytearray()
                streams[fd] = name
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(list(cmd), timeout)
            events = sel.select(timeout=min(remaining, 0.2))
            for key, _mask in events:
                fd = key.fd
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = buffers[fd]
                buf.extend(chunk)
                if len(buf) > max_output_bytes:
                    raise _OutputLimitExceeded(f"{streams[fd]} exceeded {max_output_bytes} bytes")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(list(cmd), timeout)
        rc = proc.wait(timeout=remaining)
    except BaseException:
        _reap_process_group(proc)
        raise
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    stdout_bytes = bytes(buffers.get(stdout_fd, b""))
    stderr_bytes = bytes(buffers.get(stderr_fd, b""))
    return rc, stdout_bytes.decode("utf-8", errors="replace"), stderr_bytes.decode("utf-8", errors="replace")


def _render(name: str, **ctx: Any) -> str:
    safe_name = _validate_template_name(name)
    if safe_name is None:
        return f"<!-- {_escape_html_comment(name)} not found -->"
    templates_root = _TEMPLATES.resolve()
    target = (_TEMPLATES / safe_name).resolve()
    if target.parent != templates_root:
        return f"<!-- {_escape_html_comment(safe_name)} not found -->"
    text, _ = _read_text_safe(_TEMPLATES / safe_name, max_bytes=MAX_TEMPLATE_BYTES, errors="strict")
    if text is None or "\x00" in text or _SURROGATE_RE.search(text):
        return f"<!-- {_escape_html_comment(safe_name)} not found -->"
    return render_template_string(text, **ctx)  # nosemgrep


@app.route("/")
def index() -> str:
    services = _load_services()
    _load_hidden()
    last_scan = _load_last_scan()
    now = time.strftime("%Y-%m-%d %H:%M:%S")

    os_groups = state.build_os_hierarchy(services)

    return _render(
        "index.html",
        os_groups=os_groups,
        last_scan=last_scan,
        now=now,
    )


@app.route("/hide", methods=["POST"])
def hide() -> tuple[str, int]:
    raw_url = request.form.get("url", "")
    if not raw_url:
        return "", 204
    url = _validate_service_url(raw_url)
    if url is None:
        return "", 400
    loaded, ok = _load_state_checked()
    if not ok:
        _emit_diag("refusing to save hidden services: existing state could not be loaded safely")
        return "", 409
    hidden = _extract_hidden(loaded)
    if url not in hidden:
        if len(hidden) >= MAX_HIDDEN_URLS:
            return "", 400
        hidden.append(url)
    try:
        _save_hidden_for_state(loaded, hidden)
    except _StateCapacityError:
        return "", 400
    except (ValueError, TypeError) as exc:
        _emit_diag(f"failed to save hidden services: {exc}")
        return "", 400
    except OSError as exc:
        _emit_diag(f"failed to save hidden services: {exc}")
        return "", 500
    return "", 204


@app.route("/rescan", methods=["POST"])
def rescan() -> tuple[str, int]:
    if not _RESCAN_LOCK.acquire(blocking=False):
        return "", 204
    try:
        script = _HERE / "discover.py"
        if script.resolve().parent != _HERE.resolve() or not _verify_regular_file_nofollow(script):
            _emit_diag("rescan script missing or unsafe")
            return "", 204
        try:
            rc, _out, err = _run_bounded(
                [sys.executable, str(script)],
                timeout=RESCAN_TIMEOUT_SECONDS,
                max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
                env=_build_subprocess_env(),
            )
            if rc != 0:
                _emit_diag(f"rescan exited {rc}: {err}")
        except (OSError, subprocess.TimeoutExpired, _OutputLimitExceeded, ValueError) as exc:
            _emit_diag(f"rescan failed: {exc}")
        return "", 204
    finally:
        _RESCAN_LOCK.release()


@app.route("/health")
def health() -> tuple[str, int, dict[str, str]]:
    return "ok", 200, {"Content-Type": "text/plain"}


def _parse_port(raw: str) -> int:
    if not raw or not raw.isascii() or not raw.isdigit():
        raise argparse.ArgumentTypeError("port must be an integer between 1 and 65535")
    try:
        return _strict_int(int(raw), minimum=1, maximum=65535)
    except _StrictJsonError as exc:
        raise argparse.ArgumentTypeError("port must be an integer between 1 and 65535") from exc


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Network landing page")
    ap.add_argument("--port", type=_parse_port, default=PORT, help=f"Listen port (default: {PORT})")
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args(argv)

    try:
        app.run(host="127.0.0.1", port=args.port, debug=args.debug)
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
