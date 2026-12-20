#!/usr/bin/env python3
"""Initialize a private site overlay from product site-contract templates.

Implements Site Contract v1 ``site-init`` (apply / dry-run / docs). See
``docs/architecture/site-contract.md`` §§2–3 and acceptance tests 1, 2, and 6.

Exit codes:
    0  success / no-op
    1  precondition or input failure
    2  would overwrite a user-owned file (no writes performed)
"""

from __future__ import annotations

import argparse
import errno
import os
import re
import secrets
import stat
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal, Sequence, TextIO

from control.lib.site_discovery import (
    DEFAULT_PRIVATE_COMPANION_NAME,
    TENDCF_PUBLIC_PREFIX,
    SiteDiscoveryError,
    expand_user_path,
    is_strict_tendcf_root,
    ops_root,
    reject_private_companion_overlay,
    validate_site_slug,
)
from control.site_contract.site_map import SiteMap, SiteMapError, is_physically_within, load_site_map

try:
    from jinja2 import Environment, StrictUndefined
except ModuleNotFoundError as exc:  # pragma: no cover - exercised when deps missing
    raise SystemExit(
        "error: jinja2 is required for site-init (install ansible-core, or use the project test venv: just test-venv)"
    ) from exc

PRODUCT = "stayturgid"
CONTRACT_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = CONTRACT_DIR / "templates"
REPO_ROOT = CONTRACT_DIR.parents[1]

EXIT_OK = 0
EXIT_PRECONDITION = 1
EXIT_WOULD_OVERWRITE = 2

Mode = Literal["apply", "dry-run", "docs"]
ActionKind = Literal["create", "skip", "overwrite"]

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_MAX_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB
_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|\Z)"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c|\Z)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)

# Bare site name: lowercase letter, then lowercase alphanumerics or hyphens.
_SITE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*\Z")

# Generic paths/names only — docs mode must never emit operator identity.
_DOCS_SITE_NAME = "example"
_DOCS_PRODUCT_ROOT = f"/srv/products/{PRODUCT}"
_DOCS_SITE_DIR = f"/srv/sites/site-{_DOCS_SITE_NAME}"


class SiteInitError(Exception):
    """Precondition or input failure for site-init."""

    def __init__(self, message: str, *, exit_code: int = EXIT_PRECONDITION) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class PlannedFile:
    """One planned file write under the destination site dir."""

    relative_path: str
    content: bytes
    action: ActionKind


@dataclass(frozen=True)
class InitPlan:
    """Fully computed site-init plan (no side effects)."""

    site_name: str
    destination: Path
    product_root: Path
    files: tuple[PlannedFile, ...]

    @property
    def conflicts(self) -> list[PlannedFile]:
        return [item for item in self.files if item.action == "overwrite"]


def _close_fd_quietly(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _sanitize_error_text(text: str) -> str:
    """Strip ANSI escape sequences and Cc/Cf/Cs/Zl/Zp Unicode characters."""
    stripped = _ANSI_ESCAPE_RE.sub("", text)
    return "".join(ch for ch in stripped if unicodedata.category(ch) not in _UNSAFE_UNICODE_CATEGORIES)


def _reject_unsafe_text(value: str, *, label: str) -> None:
    """Reject NUL bytes and Cc/Cf/Cs/Zl/Zp Unicode characters."""
    if not isinstance(value, str):
        raise SiteInitError(f"{label} must be a string")
    for ch in value:
        if ch == "\x00":
            raise SiteInitError(f"{label} must not contain NUL bytes")
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATEGORIES:
            raise SiteInitError(f"{label} contains forbidden control or format character: {ch!r}")


def _reject_path_traversal(raw: str, *, label: str) -> None:
    """Reject '..' traversal segments in a path string."""
    parts = raw.replace("\\", "/").split("/")
    if ".." in parts:
        raise SiteInitError(f"{label} must not contain '..' path traversal: {raw!r}")


def _validate_relative_path(relative: str, *, label: str = "relative path") -> PurePosixPath:
    """Validate a destination-relative POSIX path."""
    _reject_unsafe_text(relative, label=label)
    if not relative:
        raise SiteInitError(f"{label} must not be empty")
    if "\\" in relative:
        raise SiteInitError(f"{label} must not contain backslashes: {relative!r}")
    posix = PurePosixPath(relative)
    if relative.startswith("/") or posix.is_absolute():
        raise SiteInitError(f"{label} must be relative, not absolute: {relative!r}")
    parts = relative.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise SiteInitError(f"{label} contains invalid path component: {relative!r}")
    if not posix.parts or ".." in posix.parts:
        raise SiteInitError(f"{label} contains invalid path component: {relative!r}")
    return posix


def _safe_resolve(path: Path, *, label: str) -> Path:
    """Resolve *path* while converting symlink-loop/OS errors to SiteInitError."""
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise SiteInitError(f"cannot resolve {label} {path}: {exc}") from exc


def _reject_symlink_leaf(path: Path, *, label: str) -> None:
    """Reject *path* if it exists as a symlink (including dangling symlinks)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SiteInitError(f"cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise SiteInitError(f"{label} must not be a symlink: {path}")


def _assert_no_symlink_ancestors(path: Path, *, label: str) -> None:
    """Ensure no existing component of *path* is a symlink or non-directory."""
    if path.is_absolute():
        current = Path(path.anchor)
        parts = path.parts[1:]
    else:
        current = Path.cwd()
        _assert_no_symlink_ancestors(current, label=label)
        parts = path.parts
    for part in parts:
        if part == "..":
            raise SiteInitError(f"{label} must not contain '..' path traversal: {path}")
        if part in {"", "."}:
            continue
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise SiteInitError(f"cannot inspect {label} component {current}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SiteInitError(f"refusing symlinked {label} component: {current}")
        if not stat.S_ISDIR(st.st_mode):
            raise SiteInitError(f"{label} component is not a directory: {current}")


def _read_regular_bytes(
    path: Path | str,
    *,
    max_bytes: int = _MAX_FILE_BYTES,
    label: str = "file",
    dir_fd: int | None = None,
    display_path: Path | None = None,
) -> bytes:
    """Open and read a regular non-symlink file bounded to *max_bytes*."""
    shown: Path | str = display_path if display_path is not None else path
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise SiteInitError(f"{label} must not be a symlink: {shown}") from exc
        if exc.errno == errno.EISDIR:
            raise SiteInitError(f"{label} is a directory; expected a regular file: {shown}") from exc
        raise SiteInitError(f"cannot read {label} {shown}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SiteInitError(f"{label} must be a regular file: {shown}")
        if st.st_size > max_bytes:
            raise SiteInitError(f"{label} exceeds {max_bytes} bytes: {shown}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SiteInitError(f"{label} exceeds {max_bytes} bytes: {shown}")
            chunks.append(chunk)
        return b"".join(chunks)
    except SiteInitError:
        raise
    except OSError as exc:
        raise SiteInitError(f"cannot read {label} {shown}: {exc}") from exc
    finally:
        _close_fd_quietly(fd)


def _open_existing_subpath_no_follow(
    base_fd: int,
    parts: Sequence[str],
    *,
    base_display: Path,
) -> int | None:
    """Open existing subdirectories relative to *base_fd* without following symlinks.

    Always returns a newly owned directory fd (caller must close) or ``None`` if
    any intermediate directory does not exist yet.
    """
    if not parts:
        return os.dup(base_fd)
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.dup(base_fd)
    current_display = base_display
    try:
        for part in parts:
            current_display = current_display / part
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                _close_fd_quietly(cur_fd)
                cur_fd = -1
                return None
            except OSError as exc:
                raise SiteInitError(f"cannot inspect destination directory {current_display}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise SiteInitError(f"destination directory component must not be a symlink: {current_display}")
            if not stat.S_ISDIR(st.st_mode):
                raise SiteInitError(f"destination path component {current_display} is not a directory")
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                _close_fd_quietly(cur_fd)
                cur_fd = -1
                return None
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise SiteInitError(
                        f"destination directory component must not be a symlink: {current_display}"
                    ) from exc
                if exc.errno == errno.ENOTDIR:
                    raise SiteInitError(f"destination path component {current_display} is not a directory") from exc
                raise SiteInitError(f"cannot open destination directory {current_display}: {exc}") from exc
            _close_fd_quietly(cur_fd)
            cur_fd = next_fd
        result = cur_fd
        cur_fd = -1
        return result
    finally:
        if cur_fd >= 0:
            _close_fd_quietly(cur_fd)


def _open_existing_dir_no_follow(path: Path, *, label: str) -> int | None:
    """Open existing *path* without traversing symlinks; return None if absent."""
    _assert_no_symlink_ancestors(path, label=label)
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    if path.is_absolute():
        anchor = Path(path.anchor)
        parts = tuple(part for part in path.parts[1:] if part not in {"", "."})
    else:
        anchor = Path.cwd()
        parts = tuple(part for part in path.parts if part not in {"", "."})
    if ".." in parts:
        raise SiteInitError(f"{label} must not contain '..' path traversal: {path}")
    try:
        anchor_fd = os.open(anchor, dir_flags)
    except OSError as exc:
        raise SiteInitError(f"cannot open {label} root {anchor}: {exc}") from exc
    try:
        return _open_existing_subpath_no_follow(anchor_fd, parts, base_display=anchor)
    finally:
        _close_fd_quietly(anchor_fd)


def _ensure_subpath_dir_fd(
    base_fd: int,
    parts: Sequence[str],
    *,
    base_display: Path,
) -> int:
    """Create (if absent) and open subdirectories relative to *base_fd* without following symlinks."""
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.dup(base_fd)
    current_display = base_display
    try:
        for part in parts:
            current_display = current_display / part
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o777, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise SiteInitError(f"cannot create destination directory {current_display}: {exc}") from exc
                try:
                    st = os.lstat(part, dir_fd=cur_fd)
                except OSError as exc:
                    raise SiteInitError(f"cannot inspect destination directory {current_display}: {exc}") from exc
            except OSError as exc:
                raise SiteInitError(f"cannot inspect destination directory {current_display}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise SiteInitError(f"destination directory component must not be a symlink: {current_display}")
            if not stat.S_ISDIR(st.st_mode):
                raise SiteInitError(f"destination path component {current_display} is not a directory")
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
                    raise SiteInitError(
                        f"destination directory component must not be a symlink: {current_display}"
                    ) from exc
                if exc.errno == errno.ENOTDIR:
                    raise SiteInitError(f"destination path component {current_display} is not a directory") from exc
                raise SiteInitError(f"cannot open destination directory {current_display}: {exc}") from exc
            _close_fd_quietly(cur_fd)
            cur_fd = next_fd
        result = cur_fd
        cur_fd = -1
        return result
    finally:
        if cur_fd >= 0:
            _close_fd_quietly(cur_fd)


def _ensure_dir_fd_no_follow(path: Path, *, label: str) -> int:
    """Ensure *path* exists without traversing or creating across symlinks; return owned dir_fd."""
    _assert_no_symlink_ancestors(path, label=label)
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    if path.is_absolute():
        anchor = Path(path.anchor)
        parts = tuple(part for part in path.parts[1:] if part not in {"", "."})
    else:
        anchor = Path.cwd()
        parts = tuple(part for part in path.parts if part not in {"", "."})
    if ".." in parts:
        raise SiteInitError(f"{label} must not contain '..' path traversal: {path}")
    try:
        anchor_fd = os.open(anchor, dir_flags)
    except OSError as exc:
        raise SiteInitError(f"cannot open {label} root {anchor}: {exc}") from exc
    try:
        return _ensure_subpath_dir_fd(anchor_fd, parts, base_display=anchor)
    finally:
        _close_fd_quietly(anchor_fd)


def _ops_root(env: dict[str, str] | None = None) -> Path:
    try:
        return ops_root(env)
    except SiteDiscoveryError as exc:
        raise SiteInitError(str(exc)) from exc


def validate_site_name(site_name: str) -> str:
    """Return a validated bare site name or raise SiteInitError."""
    _reject_unsafe_text(site_name, label="sitename")
    name = site_name.strip()
    if not name:
        raise SiteInitError("sitename is required (e.g. just site-init sitename=example)")
    if name.startswith("site-"):
        raise SiteInitError(
            f"sitename must be the bare name without the 'site-' prefix "
            f"(got {site_name!r}; use {name.removeprefix('site-')!r})"
        )
    if f"site-{name}" == DEFAULT_PRIVATE_COMPANION_NAME:
        raise SiteInitError(
            f"sitename {name!r} is reserved for the private companion; choose a site overlay name other than 'private'"
        )
    if "/" in name or "\\" in name or name in {".", ".."}:
        raise SiteInitError(f"sitename must not contain path separators: {site_name!r}")
    if not _SITE_NAME_RE.fullmatch(name):
        raise SiteInitError(
            f"sitename must match {_SITE_NAME_RE.pattern} (lowercase letter, then [a-z0-9-]*); got {site_name!r}"
        )
    if len(name) > 63:
        raise SiteInitError(f"sitename is too long ({len(name)} > 63): {site_name!r}")
    return name


def resolve_destination(
    site_name: str,
    *,
    dir_path: str | None = None,
    product_root: Path | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    """Resolve the site directory and enforce public/private separation."""
    name = validate_site_name(site_name)
    product = _safe_resolve(product_root or REPO_ROOT, label="product root")
    if dir_path is not None:
        _reject_unsafe_text(dir_path, label="dir=")
    if dir_path and dir_path.strip():
        stripped_dir = dir_path.strip()
        _reject_path_traversal(stripped_dir, label="dir=")
        try:
            raw_destination = expand_user_path(stripped_dir, env, label="dir=")
        except SiteDiscoveryError as exc:
            raise SiteInitError(str(exc)) from exc
        if not raw_destination.is_absolute():
            raw_destination = Path.cwd() / raw_destination
        _reject_symlink_leaf(raw_destination, label="destination")
        destination = _safe_resolve(raw_destination, label="destination")
    else:
        root = _ops_root(env)
        try:
            strict_tendcf = is_strict_tendcf_root(env)
        except SiteDiscoveryError as exc:
            raise SiteInitError(str(exc)) from exc
        if strict_tendcf:
            try:
                slug = validate_site_slug(name, label="sitename")
            except SiteDiscoveryError as exc:
                raise SiteInitError(str(exc)) from exc
            raw_destination = root / f"{TENDCF_PUBLIC_PREFIX}{slug}"
        else:
            raw_destination = root / f"site-{name}"
        _reject_symlink_leaf(raw_destination, label="destination")
        destination = _safe_resolve(raw_destination, label="destination")

    try:
        reject_private_companion_overlay(raw_destination, env)
    except SiteDiscoveryError as exc:
        raise SiteInitError(str(exc)) from exc
    _reject_nested_in_product(destination, product)
    return destination


def _reject_nested_in_product(destination: Path, product_root: Path) -> None:
    product = _safe_resolve(product_root, label="product root")
    dest = _safe_resolve(destination, label="destination")
    if dest == product:
        raise SiteInitError(
            f"destination {dest} is the product checkout; a private site dir "
            "must not live inside (or as) the public product tree (ADR 005)"
        )
    nested = True
    try:
        dest.relative_to(product)
    except ValueError:
        nested = is_physically_within(dest, product)
    if not nested:
        return
    raise SiteInitError(
        f"destination {dest} is nested inside the product checkout {product}; "
        "a private site dir must never live inside a public product working tree (ADR 005)"
    )


def _template_files() -> list[Path]:
    try:
        root_st = os.lstat(TEMPLATE_DIR)
    except FileNotFoundError as exc:
        raise SiteInitError(f"template directory missing: {TEMPLATE_DIR}") from exc
    except OSError as exc:
        raise SiteInitError(f"cannot inspect template directory {TEMPLATE_DIR}: {exc}") from exc
    if stat.S_ISLNK(root_st.st_mode):
        raise SiteInitError(f"template directory must not be a symlink: {TEMPLATE_DIR}")
    if not stat.S_ISDIR(root_st.st_mode):
        raise SiteInitError(f"template directory is not a directory: {TEMPLATE_DIR}")

    files: list[Path] = []
    for path in sorted(TEMPLATE_DIR.rglob("*")):
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise SiteInitError(f"cannot inspect template entry {path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SiteInitError(f"template entry must not be a symlink: {path}")
        if stat.S_ISDIR(st.st_mode):
            continue
        if not stat.S_ISREG(st.st_mode):
            raise SiteInitError(f"template entry must be a regular file or directory: {path}")
        files.append(path)
    if not files:
        raise SiteInitError(f"no template files under {TEMPLATE_DIR}")
    return files


def _destination_relative(template_path: Path) -> str:
    relative = template_path.relative_to(TEMPLATE_DIR).as_posix()
    if relative.endswith(".j2"):
        return relative[: -len(".j2")]
    return relative


def _render_context(
    *,
    site_name: str,
    product_root: Path,
    site_dir: Path,
    site_map: SiteMap,
) -> dict[str, str]:
    product = str(_safe_resolve(product_root, label="product root"))
    try:
        inventory_path = _validate_relative_path(site_map.relative_path("inventory"), label="inventory path").as_posix()
        registry_ports_path = _validate_relative_path(
            site_map.relative_path("registry_ports"), label="registry_ports path"
        ).as_posix()
        registry_paths_path = _validate_relative_path(
            site_map.relative_path("registry_paths"), label="registry_paths path"
        ).as_posix()
    except ValueError as exc:
        raise SiteInitError(f"invalid site-map path: {exc}") from exc
    return {
        "site_name": site_name,
        "product_root": product,
        "stayturgid_root": product,
        "site_dir": str(_safe_resolve(site_dir, label="site dir")),
        "inventory_path": inventory_path,
        "registry_ports_path": registry_ports_path,
        "registry_paths_path": registry_paths_path,
    }


def _render_template(template_path: Path, context: dict[str, str]) -> bytes:
    environment = Environment(  # nosemgrep
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,  # nosec B701  # renders YAML/TOML/justfile/config, not HTML; escaping would corrupt them
    )
    raw = _read_regular_bytes(template_path, label="template")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SiteInitError(f"template is not valid UTF-8: {template_path}: {exc}") from exc
    rendered = environment.from_string(text).render(**context)
    return rendered.encode("utf-8")


def _load_payload(template_path: Path, context: dict[str, str]) -> bytes:
    if template_path.suffix == ".j2" or template_path.name.endswith(".j2"):
        return _render_template(template_path, context)
    return _read_regular_bytes(template_path, label="template")


def _verify_target_state_at(
    dir_fd: int,
    filename: str,
    *,
    content: bytes,
    action: ActionKind,
    display_path: Path,
) -> bool:
    """Re-verify target inside *dir_fd*; return True to write, False to skip."""
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        if action == "skip":
            raise SiteInitError(f"destination file disappeared before apply: {display_path}")
        return True
    except OSError as exc:
        raise SiteInitError(f"cannot inspect destination path {display_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise SiteInitError(f"destination path must not be a symlink: {display_path}")
    if stat.S_ISDIR(st.st_mode):
        raise SiteInitError(f"destination path {display_path} exists as a directory; expected a file")
    if not stat.S_ISREG(st.st_mode):
        raise SiteInitError(f"destination path {display_path} is not a regular file")

    existing = _read_regular_bytes(
        filename,
        label="destination file",
        dir_fd=dir_fd,
        display_path=display_path,
    )
    if existing != content:
        raise SiteInitError(
            f"refusing to overwrite user-owned file changed before apply: {display_path}",
            exit_code=EXIT_WOULD_OVERWRITE,
        )
    return False


def _preflight_apply_plan(plan: InitPlan) -> list[tuple[PlannedFile, PurePosixPath]]:
    if plan.conflicts:
        paths = ", ".join(item.relative_path for item in plan.conflicts)
        raise SiteInitError(
            f"refusing to overwrite user-owned file(s): {paths}",
            exit_code=EXIT_WOULD_OVERWRITE,
        )
    validated: list[tuple[PlannedFile, PurePosixPath]] = []
    for item in plan.files:
        posix_rel = _validate_relative_path(item.relative_path, label="destination path")
        validated.append((item, posix_rel))

    _assert_no_symlink_ancestors(plan.destination, label="destination")
    dest_fd = _open_existing_dir_no_follow(plan.destination, label="destination")
    if dest_fd is None:
        for item, _posix_rel in validated:
            if item.action == "skip":
                raise SiteInitError(
                    f"destination file disappeared before apply: {plan.destination / item.relative_path}"
                )
        return validated

    try:
        for item, posix_rel in validated:
            display_path = plan.destination / posix_rel
            parent_fd = _open_existing_subpath_no_follow(
                dest_fd,
                posix_rel.parts[:-1],
                base_display=plan.destination,
            )
            if parent_fd is None:
                if item.action == "skip":
                    raise SiteInitError(f"destination file disappeared before apply: {display_path}")
                continue
            try:
                _verify_target_state_at(
                    parent_fd,
                    posix_rel.parts[-1],
                    content=item.content,
                    action=item.action,
                    display_path=display_path,
                )
            finally:
                _close_fd_quietly(parent_fd)
    finally:
        _close_fd_quietly(dest_fd)
    return validated


def _atomic_write_in_dir(
    dir_fd: int,
    filename: str,
    content: bytes,
    *,
    display_path: Path,
    expected_action: ActionKind,
) -> None:
    """Atomically write *content* to *filename* inside *dir_fd* with TOCTOU checks."""
    if not _verify_target_state_at(
        dir_fd,
        filename,
        content=content,
        action=expected_action,
        display_path=display_path,
    ):
        return

    open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW | _O_CLOEXEC
    tmp_name = ""
    fd = -1
    for _ in range(16):
        candidate = f".site-init.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, open_flags, 0o644, dir_fd=dir_fd)
        except FileExistsError:
            continue
        except OSError as exc:
            raise SiteInitError(f"cannot create temp file for {display_path}: {exc}") from exc
        tmp_name = candidate
        break
    if fd < 0:
        raise SiteInitError(f"cannot allocate unique temp file for {display_path}")

    replaced = False
    try:
        view = memoryview(content)
        written = 0
        while written < len(view):
            try:
                count = os.write(fd, view[written:])
            except OSError as exc:
                raise SiteInitError(f"cannot write temp file for {display_path}: {exc}") from exc
            if count <= 0:
                raise SiteInitError(f"short write for {display_path}")
            written += count
        try:
            os.fsync(fd)
        except OSError as exc:
            raise SiteInitError(f"cannot fsync temp file for {display_path}: {exc}") from exc
        close_fd = fd
        fd = -1
        try:
            os.close(close_fd)
        except OSError as exc:
            raise SiteInitError(f"cannot close temp file for {display_path}: {exc}") from exc

        # Re-verify immediately before replacing so a concurrent swap or edit is caught.
        if not _verify_target_state_at(
            dir_fd,
            filename,
            content=content,
            action=expected_action,
            display_path=display_path,
        ):
            return
        try:
            os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except OSError as exc:
            raise SiteInitError(f"cannot atomically install {display_path}: {exc}") from exc
        replaced = True
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            unsupported = {errno.EINVAL}
            for err_name in ("ENOTSUP", "EOPNOTSUPP"):
                code = getattr(errno, err_name, None)
                if isinstance(code, int):
                    unsupported.add(code)
            if exc.errno not in unsupported:
                raise SiteInitError(f"cannot fsync destination directory for {display_path}: {exc}") from exc
    finally:
        if fd >= 0:
            _close_fd_quietly(fd)
        if not replaced and tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def build_plan(
    site_name: str,
    *,
    dir_path: str | None = None,
    map_path: str | None = None,
    product_root: Path | None = None,
    env: dict[str, str] | None = None,
) -> InitPlan:
    """Compute the full init plan without writing anything."""
    name = validate_site_name(site_name)
    if dir_path is not None:
        _reject_unsafe_text(dir_path, label="dir=")
        if dir_path.strip():
            _reject_path_traversal(dir_path.strip(), label="dir=")
    if map_path is not None:
        _reject_unsafe_text(map_path, label="map=")
        if map_path.strip():
            _reject_path_traversal(map_path.strip(), label="map=")
    product = _safe_resolve(product_root or REPO_ROOT, label="product root")
    destination = resolve_destination(name, dir_path=dir_path, product_root=product, env=env)
    try:
        site_map = load_site_map(site_dir=destination, product_root=product, map_path=map_path)
    except (SiteMapError, OSError, RuntimeError, ValueError) as exc:
        raise SiteInitError(str(exc)) from exc
    context = _render_context(
        site_name=name,
        product_root=product,
        site_dir=destination,
        site_map=site_map,
    )

    dest_fd = _open_existing_dir_no_follow(destination, label="destination")
    planned: list[PlannedFile] = []
    try:
        for template_path in _template_files():
            relative = _mapped_destination_relative(template_path, site_map)
            posix_rel = _validate_relative_path(relative, label="destination path")
            content = _load_payload(template_path, context)
            target = destination / posix_rel
            if dest_fd is None:
                action: ActionKind = "create"
            else:
                parent_fd = _open_existing_subpath_no_follow(
                    dest_fd,
                    posix_rel.parts[:-1],
                    base_display=destination,
                )
                if parent_fd is None:
                    action = "create"
                else:
                    try:
                        filename = posix_rel.parts[-1]
                        try:
                            st = os.lstat(filename, dir_fd=parent_fd)
                        except FileNotFoundError:
                            action = "create"
                        except OSError as exc:
                            raise SiteInitError(f"cannot inspect destination path {target}: {exc}") from exc
                        else:
                            if stat.S_ISLNK(st.st_mode):
                                raise SiteInitError(f"destination path must not be a symlink: {target}")
                            if stat.S_ISDIR(st.st_mode):
                                raise SiteInitError(f"destination path {target} exists as a directory; expected a file")
                            if not stat.S_ISREG(st.st_mode):
                                raise SiteInitError(f"destination path {target} is not a regular file")
                            existing = _read_regular_bytes(
                                filename,
                                label="destination file",
                                dir_fd=parent_fd,
                                display_path=target,
                            )
                            action = "skip" if existing == content else "overwrite"
                    finally:
                        _close_fd_quietly(parent_fd)
            planned.append(PlannedFile(relative_path=posix_rel.as_posix(), content=content, action=action))
    finally:
        if dest_fd is not None:
            _close_fd_quietly(dest_fd)

    relative_paths = [item.relative_path for item in planned]
    duplicate_paths = sorted({path for path in relative_paths if relative_paths.count(path) > 1})
    if duplicate_paths:
        raise SiteInitError("site map makes scaffold files collide at: " + ", ".join(duplicate_paths))

    # A site-map remap can also make one planned file's path double as an
    # ancestor directory of another planned file (e.g. `paths.inventory:
    # group_vars` collides with the derived `group_vars/.gitkeep`) — that
    # passes the exact-string dedup above but still crashes apply_plan()
    # mid-write, since one path can't be both a file and a directory.
    path_set = set(relative_paths)
    type_collisions = sorted(
        {
            path
            for path in relative_paths
            for ancestor in PurePosixPath(path).parents
            if str(ancestor) != "." and str(ancestor) in path_set
        }
    )
    if type_collisions:
        raise SiteInitError(
            "site map makes scaffold files collide (one path is used as both a file and a directory): "
            + ", ".join(type_collisions)
        )

    return InitPlan(
        site_name=name,
        destination=destination,
        product_root=product,
        files=tuple(planned),
    )


def _mapped_destination_relative(template_path: Path, site_map: SiteMap) -> str:
    """Map contract-owned scaffold templates onto an existing site layout."""
    default = _destination_relative(template_path)
    try:
        if default == "inventory/hosts.yml":
            relative = site_map.relative_path("inventory")
        elif default == "inventory/group_vars/.gitkeep":
            inventory_parent = site_map.path("inventory").parent
            relative = (inventory_parent / "group_vars/.gitkeep").relative_to(site_map.site_dir).as_posix()
        elif default == "registry/ports.yml":
            relative = site_map.relative_path("registry_ports")
        elif default == "registry/paths.yml":
            relative = site_map.relative_path("registry_paths")
        else:
            relative = default
    except ValueError as exc:
        raise SiteInitError(f"mapped scaffold path escapes site directory: {exc}") from exc
    return _validate_relative_path(relative, label="destination path").as_posix()


def format_action_list(plan: InitPlan) -> str:
    """Exact per-file action list for dry-run (and conflict reporting)."""
    lines = [f"{item.action:9} {item.relative_path}" for item in plan.files]
    return "\n".join(lines) + ("\n" if lines else "")


def apply_plan(plan: InitPlan) -> None:
    """Write planned creates. Refuses if any overwrite or unsafe path would occur."""
    validated = _preflight_apply_plan(plan)
    dest_fd = _ensure_dir_fd_no_follow(plan.destination, label="destination")
    try:
        for item, posix_rel in validated:
            if item.action == "skip":
                continue
            display_path = plan.destination / posix_rel
            parent_fd = _ensure_subpath_dir_fd(
                dest_fd,
                posix_rel.parts[:-1],
                base_display=plan.destination,
            )
            try:
                _atomic_write_in_dir(
                    parent_fd,
                    posix_rel.parts[-1],
                    item.content,
                    display_path=display_path,
                    expected_action=item.action,
                )
            finally:
                _close_fd_quietly(parent_fd)
    finally:
        _close_fd_quietly(dest_fd)


def _docs_markdown() -> str:
    """Self-contained Markdown for mode=docs (generic values only).

    Site Contract v1 §2 + §7: with the Entangled layout, mode=docs is a render
    of product-root ``SITE-CONTRACT.md``. The checked-in document already uses
    only generic/example identity (RFC 5737, ``example`` sitename). This path
    never reads the live site overlay, operator home, or production inventory,
    and writes nothing.
    """
    site_contract = REPO_ROOT / "SITE-CONTRACT.md"
    try:
        st = os.lstat(site_contract)
    except FileNotFoundError as exc:
        raise SiteInitError(
            f"SITE-CONTRACT.md missing at {site_contract}; required for mode=docs "
            "(Site Contract v1 §7 Entangled layout)"
        ) from exc
    except OSError as exc:
        raise SiteInitError(f"cannot inspect SITE-CONTRACT.md at {site_contract}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SiteInitError(f"SITE-CONTRACT.md must be a regular non-symlink file: {site_contract}")

    # Still validate that every scaffold template renders under the fixed
    # generic docs context (StrictUndefined) so docs mode cannot mask broken
    # Jinja templates.
    docs_site_dir = Path(_DOCS_SITE_DIR)
    try:
        docs_site_map = load_site_map(
            site_dir=docs_site_dir,
            product_root=Path(_DOCS_PRODUCT_ROOT),
        )
    except (SiteMapError, OSError, RuntimeError, ValueError) as exc:
        raise SiteInitError(str(exc)) from exc
    context = _render_context(
        site_name=_DOCS_SITE_NAME,
        product_root=Path(_DOCS_PRODUCT_ROOT),
        site_dir=docs_site_dir,
        site_map=docs_site_map,
    )
    for template_path in _template_files():
        _load_payload(template_path, context)

    raw = _read_regular_bytes(site_contract, label="SITE-CONTRACT.md")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SiteInitError(f"SITE-CONTRACT.md is not valid UTF-8: {site_contract}: {exc}") from exc
    if not text.endswith("\n"):
        text += "\n"
    return text


def _parse_mode(value: str) -> Mode:
    _reject_unsafe_text(value, label="mode")
    mode = value.strip().lower()
    if mode == "apply":
        return "apply"
    if mode == "dry-run":
        return "dry-run"
    if mode == "docs":
        return "docs"
    raise SiteInitError(f"mode must be apply, dry-run, or docs; got {value!r}")


def run_site_init(
    *,
    sitename: str,
    dir_path: str | None = None,
    map_path: str | None = None,
    mode: str = "apply",
    product_root: Path | None = None,
    env: dict[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Programmatic entry point used by tests and ``main``."""
    out: TextIO = stdout if stdout is not None else sys.stdout
    err: TextIO = stderr if stderr is not None else sys.stderr
    try:
        parsed_mode = _parse_mode(mode)
        if parsed_mode == "docs":
            print(_docs_markdown(), end="", file=out)
            return EXIT_OK

        plan = build_plan(
            sitename,
            dir_path=dir_path,
            map_path=map_path,
            product_root=product_root,
            env=env,
        )
        action_list = format_action_list(plan)
        if parsed_mode == "dry-run":
            print(action_list, end="", file=out)
            if plan.conflicts:
                conflict_paths = ", ".join(item.relative_path for item in plan.conflicts)
                print(
                    f"error: would overwrite user-owned file(s): {conflict_paths}",
                    file=err,
                )
                return EXIT_WOULD_OVERWRITE
            return EXIT_OK

        # apply
        if plan.conflicts:
            conflict_paths = ", ".join(item.relative_path for item in plan.conflicts)
            print(action_list, end="", file=out)
            print(
                f"error: refusing to overwrite user-owned file(s): {conflict_paths}",
                file=err,
            )
            return EXIT_WOULD_OVERWRITE
        apply_plan(plan)
        # Quiet success: optional summary on stderr for operators.
        created = sum(1 for item in plan.files if item.action == "create")
        skipped = sum(1 for item in plan.files if item.action == "skip")
        print(
            f"site-init: {plan.destination} (created={created}, skipped={skipped}, site_name={plan.site_name})",
            file=err,
        )
        return EXIT_OK
    except SiteInitError as exc:
        print(f"error: {_sanitize_error_text(str(exc))}", file=err)
        return exc.exit_code
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        print(f"error: {_sanitize_error_text(str(exc))}", file=err)
        return EXIT_PRECONDITION


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Initialize a private stayturgid site overlay (Site Contract v1).",
    )
    parser.add_argument("--sitename", default="", help="bare site name (e.g. example → site-example)")
    parser.add_argument("--dir", dest="dir_path", default="", help="explicit destination directory")
    parser.add_argument(
        "--map",
        dest="map_path",
        default="",
        help="optional explicit Site Contract v1 site-map.yml",
    )
    parser.add_argument(
        "--mode",
        default="apply",
        help="apply (default), dry-run, or docs",
    )
    parser.add_argument(
        "assignments",
        nargs="*",
        help="optional KEY=VALUE assignments: sitename=, dir=, map=, mode=",
    )
    return parser


def _merge_assignments(
    *,
    sitename: str,
    dir_path: str,
    map_path: str,
    mode: str,
    assignments: Sequence[str],
) -> tuple[str, str, str, str]:
    """Merge KEY=VALUE tokens (from the just wrapper) into flag values."""
    allowed = {"sitename", "dir", "map", "mode"}
    values = {
        "sitename": sitename,
        "dir": dir_path,
        "map": map_path,
        "mode": mode,
    }
    for key, value in values.items():
        _reject_unsafe_text(value, label=key)
        if key in {"dir", "map"} and value.strip():
            _reject_path_traversal(value.strip(), label=f"{key}=")
    for token in assignments:
        _reject_unsafe_text(token, label="argument")
        if "=" not in token:
            raise SiteInitError(
                f"unknown argument {token!r}; expected sitename= / dir= / map= / mode= or the matching --flag forms"
            )
        key, value = token.split("=", 1)
        if key not in allowed:
            raise SiteInitError(f"unknown assignment {key!r}; expected one of: {', '.join(sorted(allowed))}")
        _reject_unsafe_text(value, label=f"{key}=")
        if key in {"dir", "map"} and value.strip():
            _reject_path_traversal(value.strip(), label=f"{key}=")
        values[key] = value
    return values["sitename"], values["dir"], values["map"], values["mode"]


def main(argv: Sequence[str] | None = None) -> int:
    try:
        parser = build_arg_parser()
        args = parser.parse_args(list(argv) if argv is not None else None)
        sitename, dir_path, map_path, mode = _merge_assignments(
            sitename=args.sitename,
            dir_path=args.dir_path,
            map_path=args.map_path,
            mode=args.mode,
            assignments=args.assignments,
        )
        if not sitename.strip():
            print(
                "error: sitename is required (e.g. just site-init sitename=example  or  --sitename example)",
                file=sys.stderr,
            )
            return EXIT_PRECONDITION
        return run_site_init(
            sitename=sitename,
            dir_path=dir_path or None,
            map_path=map_path or None,
            mode=mode,
        )
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except SiteInitError as exc:
        print(f"error: {_sanitize_error_text(str(exc))}", file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        print(f"error: {_sanitize_error_text(str(exc))}", file=sys.stderr)
        return EXIT_PRECONDITION


if __name__ == "__main__":
    raise SystemExit(main())
