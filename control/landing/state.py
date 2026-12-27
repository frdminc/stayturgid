"""Static landing catalog plus user-local discovery state."""

from __future__ import annotations

import errno
import functools
import json
import logging
import math
import os
import re
import secrets
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

_LOGGER = logging.getLogger(__name__)

HERE = Path(__file__).resolve().parent
CATALOG_FILE: Path = HERE / "services.json"

_MAX_STATE_BYTES = 4 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_JSON_NODES = 50_000
_MAX_JSON_INT_DIGITS = 1024
_MAX_JSON_INT_BITS = 3300
_MAX_JSON_NUMBER_CHARS = 1024
_STATE_DIR_MODE = 0o700
_STATE_FILE_MODE = 0o600
_MAX_TEMP_ATTEMPTS = 64
_INVENTORY_TIMEOUT_SECONDS = 30.0

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_TMP_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_DARWIN_ROOT_SYMLINKS: dict[str, tuple[str, ...]] = {
    "var": ("private", "var"),
    "tmp": ("private", "tmp"),
    "etc": ("private", "etc"),
}

_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ASCII_DIGIT_SPLIT_RE = re.compile(r"([0-9]+)")
_JSON_TOKEN_RE = re.compile(r'"|[{}[\]:]|[-0-9.eE+]+|[A-Za-z_]+')
_JSON_STRING_ESC_RE = re.compile(r'["\\]')
_GENERIC_GROUPS = frozenset({"mac", "devices", "android", "computers", "computer", "linux", "other", ""})

SortKeyPart = tuple[int, int, str]
ServiceSortKey = tuple[int, list[SortKeyPart], list[SortKeyPart]]


def _has_control_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES for ch in value)


def _replace_control_chars(value: str) -> str:
    out: list[str] = []
    in_ctrl = False
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            if not in_ctrl:
                out.append(" ")
                in_ctrl = True
        else:
            out.append(ch)
            in_ctrl = False
    return "".join(out).strip()


def _reject_lone_surrogates(value: str) -> None:
    if _LONE_SURROGATE_RE.search(value):
        raise ValueError("Lone surrogate code point is not allowed")


def _clean_text(value: Any) -> str:
    """Return a control-character-free string for valid str inputs, else ''."""
    if not isinstance(value, str):
        return ""
    if _LONE_SURROGATE_RE.search(value):
        return ""
    return _replace_control_chars(value)


def _sanitize_diagnostic(value: object, *, max_len: int = 160) -> str:
    text = str(value)
    cleaned = _replace_control_chars(text)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _validate_home_dir(raw: str) -> Path:
    if not raw or raw != raw.strip():
        raise ValueError("HOME must be a non-empty path without leading/trailing whitespace")
    if _has_control_chars(raw) or _LONE_SURROGATE_RE.search(raw):
        raise ValueError("HOME contains unsafe characters")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise ValueError("HOME must be an absolute path")
    if ".." in candidate.parts or any(part == ".." for part in raw.split(os.sep)):
        raise ValueError("HOME must not contain '..' components")
    if os.altsep and os.altsep in raw:
        raise ValueError("HOME contains unexpected path separator")
    if candidate.parent == candidate:
        raise ValueError("HOME must not be the filesystem root")
    return candidate


def _resolve_home_dir() -> Path:
    if "HOME" in os.environ:
        return _validate_home_dir(os.environ["HOME"])
    try:
        fallback = Path.home()
    except (RuntimeError, OSError, ValueError) as exc:
        raise ValueError("Cannot determine home directory") from exc
    return _validate_home_dir(str(fallback))


def _validate_state_path(path: Path | str, *, label: str) -> Path:
    if isinstance(path, Path):
        raw = str(path)
    elif isinstance(path, str):
        raw = path
    else:
        raise ValueError(f"{label} must be a filesystem path")
    if not raw or raw != raw.strip():
        raise ValueError(f"{label} must be a non-empty path without leading/trailing whitespace")
    if _has_control_chars(raw) or _LONE_SURROGATE_RE.search(raw):
        raise ValueError(f"{label} contains unsafe characters")
    if os.altsep and os.altsep in raw:
        raise ValueError(f"{label} contains unexpected path separator")
    if raw.endswith(os.sep):
        raise ValueError(f"{label} must name a file, not a directory")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise ValueError(f"{label} must be an absolute path")
    if ".." in candidate.parts or any(part == ".." for part in raw.split(os.sep)):
        raise ValueError(f"{label} must not contain '..' components")
    if candidate.parent == candidate or not candidate.name or candidate.name in (".", ".."):
        raise ValueError(f"{label} must name a file inside a directory")
    return candidate


def _resolve_default_state_file() -> Path:
    if "STAYTURGID_LANDING_STATE" in os.environ:
        return _validate_state_path(
            os.environ["STAYTURGID_LANDING_STATE"],
            label="STAYTURGID_LANDING_STATE",
        )
    return _validate_state_path(
        _resolve_home_dir() / ".config" / "stayturgid" / "landing" / "services.json",
        label="STATE_FILE",
    )


def _initial_state_file() -> Path | None:
    try:
        return _resolve_default_state_file()
    except ValueError:
        return None


STATE_FILE: Path | None = _initial_state_file()
_INITIAL_STATE_FILE: Path | None = STATE_FILE


def _active_state_file() -> Path:
    configured = STATE_FILE
    if configured is not _INITIAL_STATE_FILE:
        if configured is None:
            raise ValueError("STATE_FILE must be a filesystem path")
        return _validate_state_path(configured, label="STATE_FILE")
    return _resolve_default_state_file()


def _safe_close(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _open_darwin_root_symlink(root_fd: int, part: str) -> int:
    expected_parts = _DARWIN_ROOT_SYMLINKS[part]
    expected_target = "/".join(expected_parts)
    link_st = os.lstat(part, dir_fd=root_fd)
    if not stat.S_ISLNK(link_st.st_mode) or link_st.st_uid != 0:
        raise OSError(errno.ELOOP, f"Refusing untrusted root symlink: /{part}")
    if os.readlink(part, dir_fd=root_fd) not in (expected_target, f"/{expected_target}"):
        raise OSError(errno.ELOOP, f"Refusing unexpected root symlink target: /{part}")
    cur_fd = os.open(expected_parts[0], _DIR_OPEN_FLAGS, dir_fd=root_fd)
    try:
        first_st = os.fstat(cur_fd)
        if not stat.S_ISDIR(first_st.st_mode) or first_st.st_uid != 0:
            raise OSError(errno.ELOOP, "Refusing untrusted darwin system directory")
        for segment in expected_parts[1:]:
            next_fd = os.open(segment, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            try:
                seg_st = os.fstat(next_fd)
                if not stat.S_ISDIR(seg_st.st_mode) or seg_st.st_uid != 0:
                    raise OSError(errno.ELOOP, "Refusing untrusted darwin system directory")
            except BaseException:
                _safe_close(next_fd)
                raise
            _safe_close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        _safe_close(cur_fd)
        raise
    return cur_fd


def _open_parent_dir_fd(parent: Path, *, create: bool = False, mode: int = _STATE_DIR_MODE) -> int:
    if not parent.is_absolute() or ".." in parent.parts:
        raise OSError(errno.EINVAL, "Directory path must be absolute without '..'")
    parts = parent.parts
    if not parts or parts[0] != os.sep:
        raise OSError(errno.EINVAL, "Directory path must start at filesystem root")

    dir_fd = os.open(os.sep, _DIR_OPEN_FLAGS)
    try:
        for idx, part in enumerate(parts[1:]):
            if not part or part in (".", "..") or os.sep in part or "\x00" in part:
                raise OSError(errno.EINVAL, "Invalid directory component")
            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    raise
                created = False
                try:
                    os.mkdir(part, mode=mode, dir_fd=dir_fd)
                    created = True
                except FileExistsError:
                    created = False
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
                if created:
                    try:
                        os.fchmod(next_fd, mode)
                        os.fsync(dir_fd)
                    except BaseException:
                        _safe_close(next_fd)
                        raise
            except OSError as exc:
                if (
                    exc.errno in (errno.ELOOP, errno.ENOTDIR)
                    and idx == 0
                    and sys.platform == "darwin"
                    and part in _DARWIN_ROOT_SYMLINKS
                ):
                    next_fd = _open_darwin_root_symlink(dir_fd, part)
                else:
                    raise

            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(errno.ENOTDIR, "Expected directory")
            except BaseException:
                _safe_close(next_fd)
                raise

            _safe_close(dir_fd)
            dir_fd = next_fd
    except BaseException:
        _safe_close(dir_fd)
        raise
    return dir_fd


def _reject_json_constant(raw: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not allowed: {raw}")


def _parse_bounded_int(raw: str) -> int:
    if len(raw) > _MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit length")
    return int(raw)


def _parse_finite_float(raw: str) -> float:
    if len(raw) > _MAX_JSON_NUMBER_CHARS:
        raise ValueError("JSON number exceeds maximum length")
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("Non-finite JSON float is not allowed")
    return value


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key is not allowed")
        _reject_lone_surrogates(key)
        obj[key] = value
    return obj


def _check_json_depth(
    text: str,
    max_depth: int | None = None,
    max_nodes: int | None = None,
    max_number_chars: int | None = None,
) -> None:
    limit_depth = _MAX_JSON_DEPTH if max_depth is None else max_depth
    limit_nodes = _MAX_JSON_NODES if max_nodes is None else max_nodes
    limit_number_chars = _MAX_JSON_NUMBER_CHARS if max_number_chars is None else max_number_chars
    depth = 0
    nodes = 0
    pending_string = False
    pos = 0
    text_len = len(text)

    while pos < text_len:
        match = _JSON_TOKEN_RE.search(text, pos)
        if match is None:
            break
        token = match.group(0)
        pos = match.end()

        if pending_string:
            if token != ":":
                nodes += 1
                if nodes > limit_nodes:
                    raise ValueError(f"JSON exceeds maximum node count of {limit_nodes}")
            pending_string = False

        if token == '"':
            while pos < text_len:
                esc_match = _JSON_STRING_ESC_RE.search(text, pos)
                if esc_match is None:
                    pos = text_len
                    break
                if esc_match.group(0) == "\\":
                    pos = esc_match.end() + 1
                    continue
                pos = esc_match.end()
                pending_string = True
                break
        elif token == ":":
            continue
        elif token == "{" or token == "[":
            depth += 1
            if depth > limit_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth of {limit_depth}")
            nodes += 1
            if nodes > limit_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {limit_nodes}")
        elif token == "}" or token == "]":
            if depth > 0:
                depth -= 1
        else:
            first = token[0]
            if first in "-0123456789.eE+" and len(token) > limit_number_chars:
                raise ValueError("JSON number exceeds maximum length")
            nodes += 1
            if nodes > limit_nodes:
                raise ValueError(f"JSON exceeds maximum node count of {limit_nodes}")

    if pending_string:
        nodes += 1
        if nodes > limit_nodes:
            raise ValueError(f"JSON exceeds maximum node count of {limit_nodes}")


def _validate_json_tree(value: Any, *, require_dict_root: bool = True) -> None:
    if require_dict_root and type(value) is not dict:
        raise ValueError("JSON root must be an object")

    nodes = 0
    stack: list[tuple[Any, int, int | None]] = [(value, 0, None)]
    active_containers: set[int] = set()

    while stack:
        current, depth, exit_id = stack.pop()
        if exit_id is not None:
            active_containers.discard(exit_id)
            continue

        nodes += 1
        if nodes > _MAX_JSON_NODES:
            raise ValueError(f"JSON exceeds maximum node count of {_MAX_JSON_NODES}")

        if current is None or type(current) is bool:
            continue
        if type(current) is int:
            if current.bit_length() > _MAX_JSON_INT_BITS:
                raise ValueError("JSON integer exceeds maximum supported size")
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("Non-finite JSON float is not allowed")
            continue
        if type(current) is str:
            _reject_lone_surrogates(current)
            continue
        if type(current) is dict:
            next_depth = depth + 1
            if next_depth > _MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting exceeds maximum depth of {_MAX_JSON_DEPTH}")
            if nodes + len(current) > _MAX_JSON_NODES:
                raise ValueError(f"JSON exceeds maximum node count of {_MAX_JSON_NODES}")
            obj_id = id(current)
            if obj_id in active_containers:
                raise ValueError("Cyclic JSON object is not allowed")
            active_containers.add(obj_id)
            stack.append((None, depth, obj_id))
            for key, item in current.items():
                if type(key) is not str:
                    raise ValueError("JSON object keys must be strings")
                _reject_lone_surrogates(key)
                stack.append((item, next_depth, None))
            continue
        if type(current) is list:
            next_depth = depth + 1
            if next_depth > _MAX_JSON_DEPTH:
                raise ValueError(f"JSON nesting exceeds maximum depth of {_MAX_JSON_DEPTH}")
            if nodes + len(current) > _MAX_JSON_NODES:
                raise ValueError(f"JSON exceeds maximum node count of {_MAX_JSON_NODES}")
            obj_id = id(current)
            if obj_id in active_containers:
                raise ValueError("Cyclic JSON array is not allowed")
            active_containers.add(obj_id)
            stack.append((None, depth, obj_id))
            for item in current:
                stack.append((item, next_depth, None))
            continue
        raise TypeError(f"Unsupported JSON value type: {type(current).__name__}")


def _strict_json_loads(text: str) -> dict[str, Any]:
    if type(text) is not str:
        raise ValueError("JSON input must be text")
    _reject_lone_surrogates(text)
    _check_json_depth(text)
    value = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_int=_parse_bounded_int,
        parse_float=_parse_finite_float,
        object_pairs_hook=_strict_object_pairs_hook,
    )
    _validate_json_tree(value, require_dict_root=True)
    if type(value) is not dict:
        raise ValueError("JSON root must be an object")
    return value


def _read(path: Path) -> dict[str, Any] | None:
    try:
        validated = _validate_state_path(path, label="path")
    except ValueError:
        return None

    dir_fd = -1
    file_fd = -1
    try:
        dir_fd = _open_parent_dir_fd(validated.parent, create=False)
        file_fd = os.open(validated.name, _READ_OPEN_FLAGS, dir_fd=dir_fd)
        _safe_close(dir_fd)
        dir_fd = -1

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > _MAX_STATE_BYTES:
            return None

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (_MAX_STATE_BYTES + 1) - total
            chunk = os.read(file_fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_STATE_BYTES:
                return None
        raw = b"".join(chunks)
    except OSError:
        return None
    finally:
        _safe_close(file_fd)
        _safe_close(dir_fd)

    if b"\x00" in raw:
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
        return _strict_json_loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return None


def load_catalog() -> dict[str, Any]:
    """Read the committed static service definitions."""
    catalog_path = _validate_state_path(CATALOG_FILE, label="CATALOG_FILE")
    return _read(catalog_path) or {"services": [], "hidden": []}


def write_state(data: dict[str, Any]) -> None:
    """Atomically write generated state below the user config directory."""
    target = _active_state_file()
    _validate_json_tree(data, require_dict_root=True)
    serialized = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    _reject_lone_surrogates(serialized)
    payload = serialized.encode("utf-8", errors="strict")
    if len(payload) > _MAX_STATE_BYTES:
        raise ValueError(f"State payload exceeds maximum size of {_MAX_STATE_BYTES} bytes")

    dir_fd = _open_parent_dir_fd(target.parent, create=True, mode=_STATE_DIR_MODE)
    tmp_name: str | None = None
    tmp_fd = -1
    replaced = False
    try:
        try:
            existing_st = os.lstat(target.name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None:
            if stat.S_ISLNK(existing_st.st_mode):
                raise OSError(errno.ELOOP, f"Refusing to overwrite symlink state file: {target.name}")
            if stat.S_ISDIR(existing_st.st_mode):
                raise OSError(errno.EISDIR, f"Refusing to overwrite directory state path: {target.name}")
            if not stat.S_ISREG(existing_st.st_mode):
                raise OSError(errno.EINVAL, f"Refusing to overwrite non-regular state file: {target.name}")

        for _ in range(_MAX_TEMP_ATTEMPTS):
            candidate = f".state.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(candidate, _TMP_OPEN_FLAGS, _STATE_FILE_MODE, dir_fd=dir_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        else:
            raise OSError(errno.EEXIST, "Could not allocate unique temporary state file")

        os.fchmod(tmp_fd, _STATE_FILE_MODE)
        view = memoryview(payload)
        written_total = 0
        while written_total < len(view):
            written = os.write(tmp_fd, view[written_total:])
            if written <= 0:
                raise OSError(errno.EIO, "Short write to landing state temp file")
            written_total += written
        os.fsync(tmp_fd)
        fd_to_close = tmp_fd
        tmp_fd = -1
        os.close(fd_to_close)

        os.replace(tmp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    except BaseException:
        if tmp_fd >= 0:
            _safe_close(tmp_fd)
            tmp_fd = -1
        if tmp_name is not None and not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        if tmp_fd >= 0:
            _safe_close(tmp_fd)
        _safe_close(dir_fd)


def load_state() -> dict[str, Any]:
    """Load runtime state, migrating the old tracked catalog on first use."""
    state_path = _active_state_file()
    state = _read(state_path)
    if state is not None:
        return state
    legacy = _read(_validate_state_path(CATALOG_FILE, label="CATALOG_FILE"))
    if legacy is not None:
        try:
            write_state(legacy)
        except OSError:
            pass
        return legacy
    return load_catalog()


def natural_sort_key(s: Any) -> list[SortKeyPart]:
    """Return a sort key for natural (case-insensitive, numeric-aware) ordering.

    Encodes ASCII digit runs by stripped length and digits so ordering matches
    arbitrary-precision integer order without triggering Python's int() digit limit,
    and tags chunks so mixed text/number positions never raise TypeError.
    """
    text = _clean_text(s) if isinstance(s, str) else ("" if s is None else _clean_text(str(s)))
    parts: list[SortKeyPart] = []
    for chunk in _ASCII_DIGIT_SPLIT_RE.split(text):
        if not chunk:
            continue
        if chunk.isascii() and chunk.isdigit():
            stripped = chunk.lstrip("0") or "0"
            parts.append((0, len(stripped), stripped))
        else:
            parts.append((1, 0, chunk.lower()))
    return parts


def _extract_device_name(service: object) -> str:
    if not isinstance(service, dict):
        return ""
    # If the group is itself a known device name (e.g. group="p7a"), use it directly.
    group = _clean_text(service.get("group"))
    if group not in _GENERIC_GROUPS:
        return group
    device = _clean_text(service.get("device"))
    if device:
        return device
    label = _clean_text(service.get("label"))
    parts = label.split()
    return parts[0] if parts else label


def service_sort_key(s: object) -> ServiceSortKey:
    """Sort key:
    1. Dashboard host (Mac) first (rank 0)
    2. Computers by name (rank 1)
    3. Android devices by name (rank 2)
    4. Other (rank 3)
    Within each name, sort services by label (case-insensitive, natural numbers).
    """
    if not isinstance(s, dict):
        return (3, [], [])
    group = _clean_text(s.get("group"))
    label = _clean_text(s.get("label"))

    if group == "mac":
        cat_rank = 0
        dev_name = "mac"
    elif group in ("computers", "computer"):
        cat_rank = 1
        dev_name = _extract_device_name(s)
    elif group in ("devices", "android"):
        cat_rank = 2
        dev_name = _extract_device_name(s)
    else:
        cat_rank = 3
        dev_name = _extract_device_name(s)

    return (cat_rank, natural_sort_key(dev_name), natural_sort_key(label))


EXAMPLE_DEVICE_NAMES: set[str] = {"fireos-device", "oneui-device", "stock-android-device"}

# Last-resort fallback only -- used when the live Ansible inventory can't be
# resolved (tests, no site configured). _known_android_devices() below is the
# real source of truth; this operator's own fleet aliases are not portable to
# a different site/operator, which is exactly why they shouldn't be the
# primary source in shared dashboard code.
_KNOWN_ANDROID_DEVICES_FALLBACK: frozenset[str] = frozenset({"hd8", "p7a", "s24"})


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("Inventory timeout must be a positive finite number")
    try:
        value = float(timeout)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("Inventory timeout must be a positive finite number") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError("Inventory timeout must be a positive finite number")
    return value


def _is_default_inventory_list(fn: Any) -> bool:
    return (
        callable(fn)
        and getattr(fn, "__module__", None) == "control.lib.fleet_targets"
        and getattr(fn, "__qualname__", None) == "inventory_list"
    )


def _run_inventory_list(repo_root: Path, *, timeout: float) -> dict[str, Any]:
    bounded_timeout = _validate_timeout(timeout)
    from control.lib.ansible_context import require_inventory, resolve_ansible_context, resolved_env

    context = resolve_ansible_context(repo_root)
    require_inventory(context)
    result = subprocess.run(
        ["ansible-inventory", *context.inventory_args(), "--list"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        env=resolved_env(repo_root),
        cwd=repo_root,
        timeout=bounded_timeout,
    )
    stdout = result.stdout
    if not isinstance(stdout, str):
        raise ValueError("ansible-inventory output must be text")
    if len(stdout) > _MAX_STATE_BYTES or len(stdout.encode("utf-8", errors="replace")) > _MAX_STATE_BYTES:
        raise ValueError("ansible-inventory output exceeds size limit")
    return _strict_json_loads(stdout)


def _invoke_inventory_list(fleet_targets: Any, repo_root: Path, *, timeout: float) -> object:
    if _is_default_inventory_list(fleet_targets.inventory_list):
        return _run_inventory_list(repo_root, timeout=timeout)
    return fleet_targets.inventory_list(repo_root, timeout=timeout)


@functools.lru_cache(maxsize=1)
def _known_android_devices() -> frozenset[str]:
    """Real fleet device aliases from the active Ansible inventory.

    A service whose ``group`` is set directly to a device alias (rather than
    the generic ``"devices"``/``"android"`` group) is classified Android by
    matching against this set -- e.g. a per-device dashboard entry. Cached
    for the process lifetime: landing.py calls this per dashboard request,
    and an inventory shell-out per request would be a real cost.
    """
    from control.lib import fleet_targets
    from control.lib.ansible_context import AnsibleConfigError

    repo_root = Path(__file__).resolve().parents[2]
    try:
        # Bounded: this runs on a Flask request path (landing.py calls it per
        # dashboard request, though lru_cache means only the first request
        # actually pays for it) and must not hang the response indefinitely
        # if ansible-inventory's dynamic source is slow or wedged.
        timeout = _validate_timeout(_INVENTORY_TIMEOUT_SECONDS)
        data = _invoke_inventory_list(fleet_targets, repo_root, timeout=timeout)
        if not isinstance(data, dict):
            return _KNOWN_ANDROID_DEVICES_FALLBACK
        hosts: object = fleet_targets.parse_inventory_hosts(data)
    except subprocess.CalledProcessError as exc:
        _LOGGER.debug("Inventory lookup exited with status %s", exc.returncode)
        return _KNOWN_ANDROID_DEVICES_FALLBACK
    except subprocess.TimeoutExpired:
        _LOGGER.debug("Inventory lookup timed out after %ss", _sanitize_diagnostic(_INVENTORY_TIMEOUT_SECONDS))
        return _KNOWN_ANDROID_DEVICES_FALLBACK
    except (
        AnsibleConfigError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
    ) as exc:
        _LOGGER.debug("Inventory lookup failed (%s)", _sanitize_diagnostic(type(exc).__name__))
        return _KNOWN_ANDROID_DEVICES_FALLBACK

    if not isinstance(hosts, (list, tuple, set, frozenset)):
        return _KNOWN_ANDROID_DEVICES_FALLBACK
    cleaned_hosts: set[str] = set()
    for host in hosts:
        if not isinstance(host, str):
            continue
        if not host or host != host.strip() or _has_control_chars(host) or _LONE_SURROGATE_RE.search(host):
            continue
        if host in (".", ".."):
            continue
        cleaned_hosts.add(host)
    return frozenset(cleaned_hosts) if cleaned_hosts else _KNOWN_ANDROID_DEVICES_FALLBACK


def filter_example_devices(services: object) -> list[dict[str, Any]]:
    """Filter out example Android device entries if any actual Android devices are present."""
    if not isinstance(services, (list, tuple)):
        return []
    valid_services = [s for s in services if isinstance(s, dict)]
    device_services = [s for s in valid_services if get_os_category(s) == "Android"]
    actual_devices = {_extract_device_name(s) for s in device_services} - EXAMPLE_DEVICE_NAMES - {""}

    if actual_devices:
        return [
            s
            for s in valid_services
            if get_os_category(s) != "Android" or _extract_device_name(s) not in EXAMPLE_DEVICE_NAMES
        ]
    return valid_services


OS_ORDER: list[str] = ["MacOS", "Linux", "Android", "Other"]


def get_os_category(s: object) -> str:
    if not isinstance(s, dict):
        return "Other"
    group = _clean_text(s.get("group"))
    if group == "mac":
        return "MacOS"
    elif group in ("linux", "computer", "computers"):
        return "Linux"
    elif group in ("devices", "android") or group in _known_android_devices():
        return "Android"
    return "Other"


def get_clean_display_label(s: object, dev_name: object) -> str:
    if not isinstance(s, dict):
        return ""
    lbl = _clean_text(s.get("label"))
    clean_dev = _clean_text(dev_name)
    if clean_dev and clean_dev.lower() != "mac" and lbl.lower().startswith(clean_dev.lower()):
        cleaned = lbl[len(clean_dev) :].strip()
        return cleaned if cleaned else lbl
    return lbl


def build_os_hierarchy(services: object) -> list[dict[str, Any]]:
    """Group services into a 3-level hierarchy: OS -> Device -> Services list."""
    if not isinstance(services, (list, tuple)):
        return []
    filtered = filter_example_devices(services)
    os_map: dict[str, dict[str, list[dict[str, Any]]]] = {}

    for s in filtered:
        os_cat = get_os_category(s)
        dev_name = "mac" if os_cat == "MacOS" else _extract_device_name(s)

        if os_cat not in os_map:
            os_map[os_cat] = {}
        if dev_name not in os_map[os_cat]:
            os_map[os_cat][dev_name] = []

        item = dict(s)
        item["display_label"] = get_clean_display_label(s, dev_name)
        os_map[os_cat][dev_name].append(item)

    hierarchy: list[dict[str, Any]] = []
    for os_cat in OS_ORDER:
        if os_cat in os_map:
            dev_list: list[dict[str, Any]] = []
            for dev_name in sorted(os_map[os_cat].keys(), key=natural_sort_key):
                svcs = sorted(
                    os_map[os_cat][dev_name],
                    key=lambda item: natural_sort_key(item.get("display_label", "")),
                )
                dev_list.append({"name": dev_name, "services": svcs})
            hierarchy.append({"os": os_cat, "devices": dev_list})

    return hierarchy
