#!/usr/bin/env python3
"""Re-post soft_health.jsonl to OpenObserve (catch-up after outages / bad auth).

Vector is the live path; this is the manual / recovery path when:
  - OpenObserve was down for days and sink buffer was cleared
  - 401 Unauthorized dropped events (Vector treats auth as non-retriable)
  - operator wants to re-seed the ``soft_health`` stream from disk SSOT

Never deletes or truncates the JSONL. Skips corrupt lines. Batches POSTs with
retries on 5xx / connection errors (not on permanent 4xx except 429).

Usage:
  sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py
  sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py --since 2026-07-20T00:00:00Z
  sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py --dry-run

The target is passed as `python3 <script>` rather than `./<script>`: the broker
audits the command by basename and refuses an argument containing a path
separator.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import errno
import http.client
import ipaddress
import json
import math
import os
import re
import stat
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

REPO = Path(__file__).resolve().parents[3]
_CONTROL_LIB = str(REPO / "control" / "lib")
if _CONTROL_LIB not in sys.path:
    sys.path.insert(0, _CONTROL_LIB)
import stats  # noqa: E402
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic  # noqa: E402

# The /oo prefix is NOT universal: ZO_BASE_URI remaps every OpenObserve HTTP
# route under it, and serverapps.py sets it to "/oo" only when a Caddy public
# host exists, "" otherwise (Choice E / D7-ROUTES-E). Hardcoding "/oo" sends this
# tool to a 404 on a host serving at the root. Read the same env var the Ansible
# roles and the Vector sink read, so all four agree by construction.
_OO_BASE_URI = os.environ.get("OPENOBSERVE_BASE_URI", "")
DEFAULT_URI = f"http://127.0.0.1:5080{_OO_BASE_URI}/api/default/soft_health/_json"
BATCH = 50
MAX_ATTEMPTS = 12
MAX_ATTEMPTS_LIMIT = 60
MAX_BATCH_ROWS = 5000
MAX_BATCH_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = 1 * 1024 * 1024
MAX_RESPONSE_BYTES = 1 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_KEYS_PER_OBJECT = 1024
MAX_JSON_NODES = 10000
MAX_JSON_INT_DIGITS = 4300
MAX_PATH_LEN = 4096
MAX_URI_LEN = 2048
MAX_BASE_URI_LEN = 512
MAX_CRED_LEN = 4096
MAX_SINCE_LEN = 64
MAX_DIAG_LEN = 512
REQUEST_TIMEOUT_SECONDS = 60.0
MAX_TIMEOUT_SECONDS = 300.0
MAX_BACKOFF_SECONDS = 60
_READ_CHUNK_BYTES = 65536

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ROOT_OS_SYMLINKS = frozenset({"var", "tmp", "etc"})

_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SINCE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})?)?$")
_JSON_STR_SCAN_RE = re.compile(r'["\\\x00-\x1f\ud800-\udfff]')


class ReingestInputError(ValueError):
    """Raised when CLI args, env vars, URLs, or input files fail validation."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Basic Auth credentials are never forwarded."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _has_forbidden_unicode(value: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in value)


def _has_surrogate(value: str) -> bool:
    return any("\ud800" <= ch <= "\udfff" for ch in value)


def _sanitize_diag(value: object, *, max_len: int | None = MAX_DIAG_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to control/lib/diag_redact.py."""
    if max_len is not None:
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("max_len must be a non-negative integer or None")
        if max_len == 0:
            return ""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


def _require_exact_str(
    value: object,
    label: str,
    *,
    allow_empty: bool = False,
    max_len: int | None = None,
) -> str:
    if type(value) is not str:
        raise ReingestInputError(f"{label} must be an exact str")
    if not allow_empty and not value:
        raise ReingestInputError(f"{label} must not be empty")
    if max_len is not None and len(value) > max_len:
        raise ReingestInputError(f"{label} exceeds maximum length of {max_len}")
    if _has_forbidden_unicode(value):
        raise ReingestInputError(f"{label} contains forbidden control, format, surrogate, or line-separator characters")
    return value


def _validate_base_uri(base_uri: object) -> str:
    cleaned = _require_exact_str(base_uri, "OPENOBSERVE_BASE_URI", allow_empty=True, max_len=MAX_BASE_URI_LEN)
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned):
        raise ReingestInputError("OPENOBSERVE_BASE_URI must not contain whitespace")
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        raise ReingestInputError("OPENOBSERVE_BASE_URI must be empty or start with a single '/'")
    if any(ch in cleaned for ch in ("?", "#", "@", "\\")):
        raise ReingestInputError("OPENOBSERVE_BASE_URI contains forbidden URI delimiter")
    if cleaned.endswith("/"):
        raise ReingestInputError("OPENOBSERVE_BASE_URI must not end with '/'")
    for seg in cleaned.split("/")[1:]:
        if not seg or seg in (".", ".."):
            raise ReingestInputError("OPENOBSERVE_BASE_URI contains invalid path segment")
    return cleaned


def _validate_hostname(host: str) -> None:
    if not host or "%" in host:
        raise ReingestInputError("URI host is invalid")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if len(host) > 253:
        raise ReingestInputError("URI hostname exceeds maximum length")
    labels = host.split(".")
    for label in labels:
        if not _HOST_LABEL_RE.match(label):
            raise ReingestInputError("URI hostname contains invalid characters")


def _validate_uri(uri: object) -> str:
    cleaned = _require_exact_str(uri, "URI", allow_empty=False, max_len=MAX_URI_LEN)
    if any(ch.isspace() for ch in cleaned):
        raise ReingestInputError("URI must not contain whitespace")
    if "\\" in cleaned:
        raise ReingestInputError("URI must not contain backslashes")
    if "#" in cleaned:
        raise ReingestInputError("URI must not contain a fragment")
    lower = cleaned.lower()
    if not (lower.startswith("http://") or lower.startswith("https://")):
        raise ReingestInputError("URI scheme must be http or https")
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise ReingestInputError("URI is invalid") from exc
    if parts.scheme not in ("http", "https"):
        raise ReingestInputError("URI scheme must be http or https")
    if not parts.netloc:
        raise ReingestInputError("URI must include a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ReingestInputError("URI must not contain embedded userinfo credentials")
    if parts.fragment:
        raise ReingestInputError("URI must not contain a fragment")
    try:
        port = parts.port
    except ValueError as exc:
        raise ReingestInputError("URI port is invalid") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ReingestInputError("URI port out of range")
    if parts.hostname is None:
        raise ReingestInputError("URI must include a valid host")
    # Reject bare trailing colon in netloc (e.g. http://127.0.0.1:/api).
    netloc_no_ipv6 = parts.netloc.rsplit("]", 1)[1] if parts.netloc.startswith("[") else parts.netloc
    if netloc_no_ipv6.endswith(":"):
        raise ReingestInputError("URI port must not be empty")
    _validate_hostname(parts.hostname)
    return cleaned


def _validate_since(since: object) -> str | None:
    if since is None:
        return None
    cleaned = _require_exact_str(since, "--since", allow_empty=True, max_len=MAX_SINCE_LEN)
    if not cleaned:
        return ""
    if not _SINCE_RE.match(cleaned):
        raise ReingestInputError("--since must be an ISO-8601 date or timestamp")
    norm = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    try:
        if "T" in norm:
            datetime.datetime.fromisoformat(norm)
        else:
            datetime.date.fromisoformat(norm)
    except ValueError as exc:
        raise ReingestInputError("--since is not a valid calendar date/time") from exc
    return cleaned


def _validate_path_str(raw_path: object, label: str, *, require_abs: bool = False) -> Path:
    cleaned = _require_exact_str(raw_path, label, allow_empty=False, max_len=MAX_PATH_LEN)
    if cleaned in (".", "..") or cleaned.endswith(("/", "\\")):
        raise ReingestInputError(f"{label} must refer to a regular file, not a directory")
    if require_abs:
        if not os.path.isabs(cleaned):
            raise ReingestInputError(f"{label} must be an absolute path")
        if ".." in Path(cleaned).parts:
            raise ReingestInputError(f"{label} must not contain '..' segments")
    return Path(cleaned)


def _validate_home_env(env: Mapping[str, object] | None = None) -> None:
    source = os.environ if env is None else env
    if "HOME" not in source:
        return
    home = _require_exact_str(source["HOME"], "HOME", allow_empty=False, max_len=MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise ReingestInputError("HOME must be an absolute path")
    if ".." in Path(home).parts:
        raise ReingestInputError("HOME must not contain '..' segments")


def _validate_credentials(user: object, password: object) -> tuple[str, str]:
    valid_user = _require_exact_str(user, "OPENOBSERVE_ROOT_EMAIL", allow_empty=False, max_len=MAX_CRED_LEN)
    if not valid_user.strip():
        raise ReingestInputError("OPENOBSERVE_ROOT_EMAIL unset")
    if ":" in valid_user:
        raise ReingestInputError("OPENOBSERVE_ROOT_EMAIL must not contain ':'")
    valid_password = _require_exact_str(password, "OPENOBSERVE_ROOT_PASSWORD", allow_empty=True, max_len=MAX_CRED_LEN)
    return valid_user, valid_password


def _validate_timeout(timeout: object) -> float:
    if not isinstance(timeout, (int, float)) or type(timeout) not in (int, float):
        raise ReingestInputError("timeout must be a finite positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SECONDS:
        raise ReingestInputError("timeout must be a finite positive number within bounds")
    return val


def _validate_max_attempts(max_attempts: object) -> int:
    if type(max_attempts) is not int or max_attempts < 1 or max_attempts > MAX_ATTEMPTS_LIMIT:
        raise ReingestInputError("max_attempts must be an integer within bounds")
    return max_attempts


def _validate_batch_size(batch_size: object) -> int:
    if type(batch_size) is not int or batch_size < 1 or batch_size > MAX_BATCH_ROWS:
        raise ReingestInputError("batch size must be an integer within bounds")
    return batch_size


def _reject_non_finite_json(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    if len(pairs) > MAX_JSON_KEYS_PER_OBJECT:
        raise ValueError("JSON object exceeds maximum key count")
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON object key")
        obj[k] = v
    return obj


def _scan_json_string(text: str, start: int) -> int:
    """Validate an RFC 8259 JSON string starting at start; reject lone surrogates and raw controls."""
    n = len(text)
    i = start + 1
    while i < n:
        m = _JSON_STR_SCAN_RE.search(text, i)
        if m is None:
            return -1
        pos = m.start()
        ch = m.group(0)
        if ch == '"':
            return pos + 1
        if ch == "\\":
            esc_pos = pos + 1
            if esc_pos >= n:
                return -1
            esc = text[esc_pos]
            if esc in '"\\/bfnrt':
                i = esc_pos + 1
                continue
            if esc == "u":
                hex_end = esc_pos + 5
                if hex_end > n:
                    return -1
                hx = text[esc_pos + 1 : hex_end]
                if not all(c in "0123456789abcdefABCDEF" for c in hx):
                    return -1
                code = int(hx, 16)
                if 0xD800 <= code <= 0xDBFF:
                    low_end = hex_end + 6
                    if low_end > n or text[hex_end : hex_end + 2] != "\\u":
                        return -1
                    low_hx = text[hex_end + 2 : low_end]
                    if not all(c in "0123456789abcdefABCDEF" for c in low_hx):
                        return -1
                    low_code = int(low_hx, 16)
                    if not (0xDC00 <= low_code <= 0xDFFF):
                        return -1
                    i = low_end
                    continue
                if 0xDC00 <= code <= 0xDFFF:
                    return -1
                i = hex_end
                continue
            return -1
        return -1
    return -1


def _scan_json_number(text: str, start: int) -> int:
    """Validate an RFC 8259 JSON number with bounded integer digits and finite float range."""
    n = len(text)
    i = start
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        return -1
    if text[i] == "0":
        i += 1
        if i < n and "0" <= text[i] <= "9":
            return -1
    elif "1" <= text[i] <= "9":
        int_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i - int_start > MAX_JSON_INT_DIGITS:
            return -1
    else:
        return -1

    is_float = False
    if i < n and text[i] == ".":
        is_float = True
        i += 1
        frac_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == frac_start:
            return -1

    if i < n and text[i] in ("e", "E"):
        is_float = True
        i += 1
        if i < n and text[i] in ("+", "-"):
            i += 1
        exp_start = i
        while i < n and "0" <= text[i] <= "9":
            i += 1
        if i == exp_start:
            return -1

    if is_float:
        if i - start > MAX_JSON_INT_DIGITS + 256:
            return -1
        try:
            fval = float(text[start:i])
        except (ValueError, OverflowError):
            return -1
        if not math.isfinite(fval):
            return -1
    return i


def _precheck_json_object(text: str) -> bool:
    """Iterative pre-parse gate enforcing object root, depth, nodes, keys, digits, finite floats, no surrogates/tail."""
    n = len(text)
    i = 0
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n or text[i] != "{":
        return False

    stack: list[int] = [0]
    counts: list[int] = [0]
    nodes = 1
    i += 1

    while stack:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            return False
        st = stack[-1]
        ch = text[i]
        if st == 0:
            if ch == "}":
                stack.pop()
                counts.pop()
                i += 1
                continue
            if ch != '"':
                return False
            end = _scan_json_string(text, i)
            if end < 0:
                return False
            counts[-1] += 1
            if counts[-1] > MAX_JSON_KEYS_PER_OBJECT:
                return False
            i = end
            stack[-1] = 2
            continue
        if st == 1:
            if ch != '"':
                return False
            end = _scan_json_string(text, i)
            if end < 0:
                return False
            counts[-1] += 1
            if counts[-1] > MAX_JSON_KEYS_PER_OBJECT:
                return False
            i = end
            stack[-1] = 2
            continue
        if st == 2:
            if ch != ":":
                return False
            i += 1
            stack[-1] = 3
            continue
        if st == 4:
            if ch == ",":
                i += 1
                stack[-1] = 1
                continue
            if ch == "}":
                stack.pop()
                counts.pop()
                i += 1
                continue
            return False
        if st == 7:
            if ch == ",":
                i += 1
                stack[-1] = 6
                continue
            if ch == "]":
                stack.pop()
                counts.pop()
                i += 1
                continue
            return False
        if st == 5 and ch == "]":
            stack.pop()
            counts.pop()
            i += 1
            continue

        stack[-1] = 4 if st == 3 else 7
        nodes += 1
        if nodes > MAX_JSON_NODES:
            return False
        if ch == "{":
            if len(stack) >= MAX_JSON_DEPTH:
                return False
            stack.append(0)
            counts.append(0)
            i += 1
        elif ch == "[":
            if len(stack) >= MAX_JSON_DEPTH:
                return False
            stack.append(5)
            counts.append(0)
            i += 1
        elif ch == '"':
            end = _scan_json_string(text, i)
            if end < 0:
                return False
            i = end
        elif ch == "-" or ("0" <= ch <= "9"):
            end = _scan_json_number(text, i)
            if end < 0:
                return False
            i = end
        elif text.startswith("true", i):
            i += 4
        elif text.startswith("false", i):
            i += 5
        elif text.startswith("null", i):
            i += 4
        else:
            return False

    while i < n and text[i] in " \t\r\n":
        i += 1
    return i == n


def _is_valid_json_event(obj: object) -> bool:
    if type(obj) is not dict:
        return False
    if "ts" in obj and obj["ts"] is not None and type(obj["ts"]) is not str:
        return False
    stack: list[tuple[object, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            return False
        node_type = type(node)
        if node_type is dict and isinstance(node, dict):
            if len(node) > MAX_JSON_KEYS_PER_OBJECT:
                return False
            for k, v in node.items():
                if type(k) is not str or _has_surrogate(k):
                    return False
                stack.append((v, depth + 1))
        elif node_type is list and isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
        elif node_type is str and isinstance(node, str):
            if _has_surrogate(node):
                return False
        elif node_type is float and isinstance(node, float):
            if not math.isfinite(node):
                return False
        elif node_type in (int, bool) or node is None:
            continue
        else:
            return False
    return True


def _parse_jsonl_line(raw_line: bytes) -> dict[str, object] | None:
    stripped = raw_line.decode("utf-8", errors="replace").strip(" \t\r\n")
    if not stripped:
        return None
    if not _precheck_json_object(stripped):
        return None
    try:
        ev = json.loads(
            stripped,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json,
        )
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not _is_valid_json_event(ev):
        return None
    return ev


def _open_parent_dir_nofollow(parent: Path) -> int | None:
    """Open parent directory walking each component with O_NOFOLLOW.

    Allows root-owned macOS OS symlinks (/var, /tmp, /etc) only at idx == 0
    with st_uid == 0 while rejecting deeper or non-root symlinks.
    """
    parent_str = str(parent) or "."
    base_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_flags = base_flags | getattr(os, "O_NOFOLLOW", 0)
    symlink_dir_errnos = (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP), errno.ENOTDIR)
    is_abs = parent.is_absolute()
    anchor = "/" if is_abs else "."
    parts = parent.parts[1:] if is_abs else parent.parts
    try:
        cur_fd = os.open(anchor, base_flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ReingestInputError(
            f"cannot open input directory {_sanitize_diag(parent_str, max_len=MAX_DIAG_LEN)}: "
            f"{_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}"
        ) from exc

    try:
        idx = 0
        for part in parts:
            if part in ("", "."):
                continue
            try:
                nxt_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.close(cur_fd)
                return None
            except OSError as exc:
                if exc.errno in symlink_dir_errnos:
                    try:
                        link_st = os.lstat(part, dir_fd=cur_fd)
                    except OSError:
                        link_st = None
                    if (
                        link_st is not None
                        and stat.S_ISLNK(link_st.st_mode)
                        and is_abs
                        and idx == 0
                        and part in _ROOT_OS_SYMLINKS
                        and link_st.st_uid == 0
                    ):
                        try:
                            nxt_fd = os.open(part, base_flags, dir_fd=cur_fd)
                        except FileNotFoundError:
                            os.close(cur_fd)
                            return None
                        except OSError as retry_exc:
                            raise ReingestInputError(
                                f"cannot open input directory {_sanitize_diag(parent_str, max_len=MAX_DIAG_LEN)}: "
                                f"{_sanitize_diag(retry_exc, max_len=MAX_DIAG_LEN)}"
                            ) from retry_exc
                    elif link_st is not None and stat.S_ISLNK(link_st.st_mode):
                        raise ReingestInputError(
                            f"refusing symlink directory: {_sanitize_diag(parent_str, max_len=MAX_DIAG_LEN)}"
                        ) from exc
                    else:
                        raise ReingestInputError(
                            f"cannot open input directory {_sanitize_diag(parent_str, max_len=MAX_DIAG_LEN)}: "
                            f"{_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}"
                        ) from exc
                else:
                    raise ReingestInputError(
                        f"cannot open input directory {_sanitize_diag(parent_str, max_len=MAX_DIAG_LEN)}: "
                        f"{_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}"
                    ) from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            idx += 1
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_regular_jsonl(path: Path) -> IO[bytes] | None:
    """Open a non-symlink regular file safely using dir_fd + O_NOFOLLOW + O_NONBLOCK."""
    name = path.name
    if not name or name in (".", ".."):
        raise ReingestInputError(f"input path must refer to a regular file: {_sanitize_diag(path)}")
    dir_fd = _open_parent_dir_nofollow(path.parent)
    if dir_fd is None:
        return None

    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(name, file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                raise ReingestInputError(
                    f"refusing symlink file: {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}"
                ) from exc
            raise ReingestInputError(
                f"cannot open input file {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}: "
                f"{_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}"
            ) from exc
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ReingestInputError(f"input path is not a regular file: {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}")
        if st.st_size > MAX_FILE_BYTES:
            raise ReingestInputError(
                f"input file exceeds {MAX_FILE_BYTES} bytes: {_sanitize_diag(path, max_len=MAX_DIAG_LEN)}"
            )
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _iter_bounded_lines(fh: IO[bytes]) -> Iterator[bytes | None]:
    """Yield raw lines up to MAX_LINE_BYTES; yield None for each oversized corrupt line."""
    buf = bytearray()
    total_bytes = 0
    discarding = False

    while True:
        chunk = fh.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > MAX_FILE_BYTES:
            raise ReingestInputError(f"input file exceeded {MAX_FILE_BYTES} bytes while reading")

        start = 0
        while start < len(chunk):
            nl = chunk.find(b"\n", start)
            if nl == -1:
                segment = chunk[start:]
                if discarding:
                    break
                if len(buf) + len(segment) > MAX_LINE_BYTES:
                    buf.clear()
                    discarding = True
                    yield None
                else:
                    buf.extend(segment)
                break

            segment = chunk[start:nl]
            start = nl + 1
            if discarding:
                discarding = False
                continue
            if len(buf) + len(segment) > MAX_LINE_BYTES:
                buf.clear()
                yield None
                continue
            if buf:
                buf.extend(segment)
                yield bytes(buf)
                buf.clear()
            else:
                yield segment

    if not discarding and buf:
        yield bytes(buf)


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def _post_batch(
    uri: str,
    user: str,
    password: str,
    rows: list[dict[str, object]],
    *,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    max_attempts: int | None = None,
) -> None:
    valid_uri = _validate_uri(uri)
    valid_user, valid_password = _validate_credentials(user, password)
    valid_timeout = _validate_timeout(timeout)
    attempts = _validate_max_attempts(MAX_ATTEMPTS if max_attempts is None else max_attempts)
    if type(rows) is not list or not rows or len(rows) > MAX_BATCH_ROWS:
        raise ReingestInputError("batch rows must be a non-empty bounded list")
    for row in rows:
        if not _is_valid_json_event(row):
            raise ReingestInputError("batch contains invalid JSON event object")

    try:
        body = json.dumps(rows, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ReingestInputError(f"failed to encode batch JSON: {_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}") from exc
    if len(body) > MAX_BATCH_BYTES:
        raise ReingestInputError(f"encoded batch exceeds {MAX_BATCH_BYTES} bytes")

    req = urllib.request.Request(
        valid_uri,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    token = base64.b64encode(f"{valid_user}:{valid_password}".encode("utf-8")).decode("ascii")
    req.add_header("Authorization", f"Basic {token}")

    opener = _build_opener()
    last_err: str | None = None
    for attempt in range(1, attempts + 1):
        try:
            # URI is validated above (http/https only, no userinfo/fragment/control chars, no redirects).
            with opener.open(req, timeout=valid_timeout) as resp:
                raw_status = getattr(resp, "status", None)
                if type(raw_status) is int and 200 <= raw_status < 300:
                    try:
                        resp_body = resp.read(MAX_RESPONSE_BYTES + 1)
                    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                        raise SystemExit(
                            f"OpenObserve response read failed after HTTP {raw_status}: "
                            f"{_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN)}"
                        ) from None
                    if len(resp_body) > MAX_RESPONSE_BYTES:
                        raise SystemExit(f"OpenObserve response exceeded {MAX_RESPONSE_BYTES} bytes")
                    return
                if type(raw_status) is int and 300 <= raw_status < 400:
                    raise SystemExit(f"OpenObserve redirect refused HTTP {raw_status}")
                raise SystemExit(f"OpenObserve unexpected HTTP {_sanitize_diag(raw_status)}")
        except urllib.error.HTTPError as e:
            code = e.code if type(e.code) is int else 0
            reason = _sanitize_diag(str(e.reason), max_len=MAX_DIAG_LEN)
            try:
                e.close()
            except OSError:
                pass
            last_err = f"HTTP {code}: {reason}"
            # 401/403 — do not spin forever; operator must fix creds
            if code in (401, 403):
                raise SystemExit(
                    f"OpenObserve auth failed HTTP {code}. "
                    "Run via `sudo-secretspec run --reason 'soft health reingest' -- python3 reingest_soft_health.py` "
                    "(and update Vector launchd EnvironmentVariables)."
                ) from None
            if 300 <= code < 400:
                raise SystemExit(f"OpenObserve redirect refused HTTP {code}: {reason}") from None
            if code == 429 or code >= 500:
                if attempt < attempts:
                    time.sleep(min(MAX_BACKOFF_SECONDS, 2**attempt))
                continue
            raise SystemExit(f"OpenObserve rejected batch HTTP {code}: {reason}") from None
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
            last_err = _sanitize_diag(str(e), max_len=MAX_DIAG_LEN)
            if attempt < attempts:
                time.sleep(min(MAX_BACKOFF_SECONDS, 2**attempt))
    raise SystemExit(f"gave up after {attempts} attempts: {last_err}")


def _encoded_row_bytes(row: dict[str, object]) -> int:
    try:
        return len(json.dumps(row, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ReingestInputError(f"failed to encode batch JSON: {_sanitize_diag(exc, max_len=MAX_DIAG_LEN)}") from exc


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--uri", default=os.environ.get("SOFT_HEALTH_OO_URI", DEFAULT_URI))
    p.add_argument("--since", default=None, help="ISO ts inclusive, e.g. 2026-07-20T00:00:00Z")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--file", type=str, default=None, help="override soft_health.jsonl path")
    args = p.parse_args(argv)

    try:
        batch_size = _validate_batch_size(BATCH)
        if "SOFT_HEALTH_OO_URI" not in os.environ and args.uri == DEFAULT_URI:
            _validate_base_uri(_OO_BASE_URI)
        uri = _validate_uri(args.uri)
        since = _validate_since(args.since)
        if args.file is not None:
            path = _validate_path_str(args.file, "--file")
        else:
            _validate_home_env()
            raw_path = stats.soft_health_path()
            if type(raw_path) is str:
                path = _validate_path_str(raw_path, "soft_health_path")
            elif isinstance(raw_path, Path):
                path = _validate_path_str(str(raw_path), "soft_health_path")
            else:
                raise ReingestInputError("soft_health_path returned invalid path type")
        fh = _open_regular_jsonl(path)
    except ReingestInputError as exc:
        print(_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN), file=sys.stderr)
        return 2

    if fh is None:
        print(f"no file: {_sanitize_diag(str(path), max_len=MAX_DIAG_LEN)}")
        return 0

    user = os.environ.get("OPENOBSERVE_ROOT_EMAIL", "")
    password = os.environ.get("OPENOBSERVE_ROOT_PASSWORD", "")
    if not args.dry_run:
        if type(user) is not str or not user.strip():
            fh.close()
            print("OPENOBSERVE_ROOT_EMAIL unset", file=sys.stderr)
            return 2
        try:
            user, password = _validate_credentials(user, password)
        except ReingestInputError as exc:
            fh.close()
            print(_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN), file=sys.stderr)
            return 2

    batch: list[dict[str, object]] = []
    batch_bytes = 2  # "[]" array delimiters
    ok = 0
    skipped = 0
    try:
        with fh:
            for raw_line in _iter_bounded_lines(fh):
                if raw_line is None:
                    skipped += 1
                    continue
                if not raw_line.strip():
                    continue
                ev = _parse_jsonl_line(raw_line)
                if ev is None:
                    skipped += 1
                    continue
                if since:
                    ev_ts = ev.get("ts")
                    ev_ts_str = ev_ts if type(ev_ts) is str else ""
                    if ev_ts_str < since:
                        continue
                row_bytes = _encoded_row_bytes(ev)
                if 2 + row_bytes > MAX_BATCH_BYTES:
                    raise ReingestInputError(f"encoded batch exceeds {MAX_BATCH_BYTES} bytes")
                # Match json.dumps(batch, allow_nan=False) default separators=(", ", ": ").
                if batch and batch_bytes + 2 + row_bytes > MAX_BATCH_BYTES:
                    if not args.dry_run:
                        _post_batch(uri, user, password, batch)
                    ok += len(batch)
                    batch = []
                    batch_bytes = 2
                batch_bytes = (batch_bytes + 2 + row_bytes) if batch else (2 + row_bytes)
                batch.append(ev)
                if len(batch) >= batch_size:
                    if not args.dry_run:
                        _post_batch(uri, user, password, batch)
                    ok += len(batch)
                    batch = []
                    batch_bytes = 2
            if batch:
                if not args.dry_run:
                    _post_batch(uri, user, password, batch)
                ok += len(batch)
    except (ReingestInputError, OSError) as exc:
        print(_sanitize_diag(str(exc), max_len=MAX_DIAG_LEN), file=sys.stderr)
        return 2

    safe_path = _sanitize_diag(str(path), max_len=MAX_DIAG_LEN)
    print(f"{'dry-run ' if args.dry_run else ''}posted={ok} skipped_corrupt={skipped} file={safe_path}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
