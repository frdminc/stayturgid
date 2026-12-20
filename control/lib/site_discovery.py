"""Shared site-overlay and private-companion discovery.

All product entry points use this module for the implicit portion of site
selection.  Explicit ``ANSIBLE_CONFIG`` and ``STAYTURGID_SITE_DIR`` handling
stays with the caller, while Stage 0 dual-read (``frdminc/tendcf#98``) and the
legacy ``OPS_ROOT/.mysite`` + ``site-*`` fallback contract are defined here once:

- ``tendcf`` multi-site layout (``TENDCF_OPS_ROOT`` default ``~/tendcf-ops``):
  deterministic slug-based pairing of ``tendcf-public-<slug>`` (Ansible overlay)
  and ``tendcf-private-<slug>`` (private companion) selected via
  ``TENDCF_SITE`` or ``$XDG_CONFIG_HOME/tendcf/active-site`` (else
  ``~/.config/tendcf/active-site``).  Fail-closed: never globs a sole directory
  under ``~/tendcf-ops``, rejects symlinks / case mismatches / invalid slugs /
  ``-wt`` worktrees, and never creates legacy ``site-private`` inside
  ``~/tendcf-ops``.
- Legacy ``~/ops`` layout (``OPS_ROOT`` default ``~/ops``): ``OPS_ROOT/.mysite``
  then exactly one qualifying ``site-*`` or ``tendcf-public-*`` checkout,
  excluding reserved ``site-private*`` / ``tendcf-private*`` companions and
  deduplicating Stage 2 bridge symlinks by resolved target.
"""

from __future__ import annotations

import errno
import ipaddress
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|\Z)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_WS_COLLAPSE_RE = re.compile(r" +")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_HOSTNAME_LABEL_RE = re.compile(r"\A(?!-)[A-Za-z0-9-]{1,63}(?<!-)\Z")
_URL_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)((?:\[[0-9A-Fa-f:.%]+\]|[^\s'\"<>\]\)])+)")
_MACOS_ROOT_SYMLINKS = frozenset({"var", "tmp", "etc"})

DEFAULT_PRIVATE_COMPANION_NAME = "site-private"
RESERVED_PRIVATE_NAME = DEFAULT_PRIVATE_COMPANION_NAME
PRIVATE_PREFIX = "site-private-"
PUBLIC_PREFIX = "site-public-"

TENDCF_OPS_ROOT_NAME = "tendcf-ops"
LEGACY_OPS_ROOT_NAME = "ops"
TENDCF_PRIVATE_NAME = "tendcf-private"
TENDCF_PRIVATE_PREFIX = "tendcf-private-"
TENDCF_PUBLIC_PREFIX = "tendcf-public-"
MAX_SITE_SLUG_LENGTH = 64
MAX_ACTIVE_SITE_BYTES = 4096
WORKTREE_SUFFIX = "-wt"

# Lowercase ASCII slug: `\Z` (not `$`) refuses a trailing newline.
SITE_SLUG_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")

PRIVATE_RESERVATION_HINT = (
    "site-private* is reserved for private companions (and tendcf-private* in ~/tendcf-ops); "
    "use site-public-<operator> or tendcf-public-<site> for an overlay."
)


class SiteDiscoveryError(RuntimeError):
    """The configured ops topology cannot select a single site overlay."""


class _NoActiveTendcfSiteError(SiteDiscoveryError):
    """Internal marker: tendcf-ops is active without an explicit site selector."""


@dataclass(frozen=True)
class SiteSelection:
    """A selected site directory and the precedence step that selected it."""

    path: Path
    source: str
    slug: str | None = None
    private_dir: Path | None = None


def _env_map(environ: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if environ is None else environ


def _safe_close(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_symlink_at(target: str | Path, *, dir_fd: int | None = None) -> bool:
    try:
        st = os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode)


def _is_symlink_open_error(exc: OSError, part: str | Path, *, dir_fd: int | None = None) -> bool:
    return exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)) or (
        exc.errno == errno.ENOTDIR and _is_symlink_at(part, dir_fd=dir_fd)
    )


def _is_macos_system_root_symlink(part: str, st: os.stat_result, link_target: str) -> bool:
    return (
        sys.platform == "darwin"
        and part in _MACOS_ROOT_SYMLINKS
        and stat.S_ISLNK(st.st_mode)
        and st.st_uid == 0
        and link_target in (f"private/{part}", f"/private/{part}")
    )


def _open_macos_root_symlink(
    parent_fd: int,
    part: str,
    *,
    dir_flags: int,
    label: str,
    path: Path,
) -> int | None:
    if sys.platform == "darwin" and part in _MACOS_ROOT_SYMLINKS:
        try:
            st = os.lstat(part, dir_fd=parent_fd)
            if not (stat.S_ISLNK(st.st_mode) and st.st_uid == 0):
                return None
            target = os.readlink(part, dir_fd=parent_fd)
        except OSError:
            return None
        if not _is_macos_system_root_symlink(part, st, target):
            return None
        priv_fd = -1
        try:
            priv_fd = os.open("private", dir_flags, dir_fd=parent_fd)
            return os.open(part, dir_flags, dir_fd=priv_fd)
        except OSError as exc:
            raise SiteDiscoveryError(
                f"{label} must not have a symlink ancestor (cannot open /private/{part}): {path}"
            ) from exc
        finally:
            _safe_close(priv_fd)
    return None


def _reject_forbidden_chars(text: str, *, label: str) -> None:
    if "\x00" in text:
        raise SiteDiscoveryError(f"{label} contains a NUL byte")
    for ch in text:
        if unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            raise SiteDiscoveryError(f"{label} contains forbidden control or format character U+{ord(ch):04X}")


def _validate_entry_name(name: str, *, label: str) -> None:
    if not isinstance(name, str) or not name:
        raise SiteDiscoveryError(f"{label} must not be empty")
    _reject_forbidden_chars(name, label=label)
    if name in (".", "..") or ".." in name or "/" in name or "\\" in name:
        raise SiteDiscoveryError(f"Invalid {label}: {name!r}")


def _valid_ip(address: str) -> bool:
    if not address or address != address.strip():
        return False
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return False


def _valid_hostname(name: str) -> bool:
    if not name or len(name) > 255 or name != name.strip():
        return False
    trimmed = name[:-1] if name.endswith(".") else name
    if not trimmed:
        return False
    return all(_HOSTNAME_LABEL_RE.fullmatch(label) for label in trimmed.split("."))


def _split_host_port(authority: str) -> tuple[str, int | None] | None:
    if not authority:
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return None
        host = authority[1:end]
        if not _valid_ip(host):
            return None
        remainder = authority[end + 1 :]
        if not remainder:
            return host, None
        if not remainder.startswith(":"):
            return None
        port_str = remainder[1:]
    elif ":" in authority:
        host, _sep, port_str = authority.partition(":")
        if ":" in port_str or not (_valid_ip(host) or _valid_hostname(host)):
            return None
    else:
        if not (_valid_ip(authority) or _valid_hostname(authority)):
            return None
        return authority, None
    if not _ASCII_DIGITS_RE.fullmatch(port_str) or len(port_str) > 5:
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    return host, port


def _looks_like_explicit_host(host: str) -> bool:
    return "." in host or host.lower() == "localhost" or _valid_ip(host)


def _redact_url_match(match: re.Match[str]) -> str:
    scheme = match.group(1)
    rest = match.group(2)
    cut = len(rest)
    for sep in ("?", "#"):
        idx = rest.find(sep)
        if idx != -1 and idx < cut:
            cut = idx
    without_qf = rest[:cut]
    slash_idx = without_qf.find("/")
    if slash_idx == -1:
        authority = without_qf
        path = ""
    else:
        authority = without_qf[:slash_idx]
        path = without_qf[slash_idx:]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    elif ":" in authority and "@" in path:
        auth_parsed = _split_host_port(authority)
        start = 0
        while True:
            at_idx = path.find("@", start)
            if at_idx == -1:
                break
            before_at = path[:at_idx]
            after_at = path[at_idx + 1 :]
            cand_slash = after_at.find("/")
            cand_authority = after_at if cand_slash == -1 else after_at[:cand_slash]
            cand_path = "" if cand_slash == -1 else after_at[cand_slash:]
            cand_parsed = _split_host_port(cand_authority)
            if cand_parsed is not None:
                cand_host, cand_port = cand_parsed
                if auth_parsed is None or (
                    not _looks_like_explicit_host(auth_parsed[0])
                    and (before_at != "/" or _looks_like_explicit_host(cand_host) or cand_port is not None)
                ):
                    authority = cand_authority
                    path = cand_path
                    break
            start = at_idx + 1
    return f"{scheme}{authority}{path}"


def _sanitize_terminal_text(value: str) -> str:
    """Strip ANSI escape sequences, forbidden controls, and URL userinfo/query/fragment."""

    cleaned = _ANSI_OSC_RE.sub("", value)
    cleaned = _ANSI_DCS_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    out: list[str] = []
    for ch in cleaned:
        if ch in ("\r", "\n", "\t"):
            out.append(" ")
        elif unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATEGORIES:
            out.append(ch)
    cleaned = _WS_COLLAPSE_RE.sub(" ", "".join(out))
    return _URL_RE.sub(_redact_url_match, cleaned)


def _validate_home_raw(raw: object) -> Path:
    if not isinstance(raw, str) or not raw:
        raise SiteDiscoveryError("HOME must be set to a non-empty absolute path")
    _reject_forbidden_chars(raw, label="HOME")
    if raw != raw.strip():
        raise SiteDiscoveryError("HOME must not be blank or contain leading/trailing whitespace")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise SiteDiscoveryError(f"HOME must be an absolute path: {raw!r}")
    return candidate


def _home_dir(env: Mapping[str, str]) -> Path:
    if "HOME" not in env:
        try:
            fallback = Path.home()
        except (OSError, RuntimeError, ValueError) as exc:
            raise SiteDiscoveryError(f"HOME must be set to a non-empty absolute path: {exc}") from exc
        raw_fallback: object = str(fallback) if isinstance(fallback, Path) else fallback
        return _validate_home_raw(raw_fallback)
    return _validate_home_raw(env["HOME"])


def _safe_resolve(path: Path, *, label: str, strict: bool = False) -> Path:
    """Resolve *path* and map filesystem / symlink-loop errors to ``SiteDiscoveryError``."""

    try:
        resolved = path.resolve(strict=strict)
        if not strict:
            try:
                os.stat(resolved)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise
        return resolved
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, RuntimeError) or getattr(exc, "errno", None) == errno.ELOOP:
            raise SiteDiscoveryError(f"Cannot resolve {label} {path} (symlink loop): {exc}") from exc
        raise SiteDiscoveryError(f"Cannot resolve {label} {path}: {exc}") from exc


def _paths_equal_or_samefile(left: Path, right: Path) -> bool:
    """True when *left* and *right* match by path or refer to the same inode (handles APFS casing)."""

    if left == right:
        return True
    try:
        if left.exists() and right.exists() and os.path.samefile(left, right):
            return True
    except OSError:
        pass
    return False


def expand_user_path(
    raw: str,
    environ: Mapping[str, str] | None = None,
    *,
    label: str = "path",
) -> Path:
    """Expand ``~`` / ``~/...`` against ``environ['HOME']`` (else ``Path.home()`` when absent); reject ``..`` and ``~user``."""

    env = _env_map(environ)
    if not isinstance(raw, str) or not raw:
        raise SiteDiscoveryError(f"{label} must not be empty")
    _reject_forbidden_chars(raw, label=label)
    if raw != raw.strip():
        raise SiteDiscoveryError(f"{label} must not be blank or contain leading/trailing whitespace")
    if raw == "~":
        return _home_dir(env)
    if raw.startswith("~/"):
        rest = raw[2:]
        if not rest or rest.startswith("/") or rest.startswith("\\"):
            raise SiteDiscoveryError(f"Malformed tilde path in {label}: {raw!r}")
        if ".." in Path(rest).parts:
            raise SiteDiscoveryError(f"{label} must not contain '..': {raw!r}")
        return _home_dir(env) / rest
    if raw.startswith("~"):
        raise SiteDiscoveryError(f"Unsupported tilde user expansion in {label}: {raw!r}")
    candidate = Path(raw)
    if ".." in candidate.parts:
        raise SiteDiscoveryError(f"{label} must not contain '..': {raw!r}")
    return candidate


def _has_explicit_legacy_ops_root(env: Mapping[str, str]) -> bool:
    return bool(env.get("OPS_ROOT", "").strip())


def has_explicit_tendcf_config(environ: Mapping[str, str] | None = None) -> bool:
    """True when ``TENDCF_SITE`` or ``TENDCF_OPS_ROOT`` is explicitly present in *environ*."""

    env = _env_map(environ)
    return "TENDCF_SITE" in env or "TENDCF_OPS_ROOT" in env


def validate_site_slug(slug: str, *, label: str = "site slug") -> str:
    """Validate ``<site>`` slug grammar (``^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\\Z``, <=64 chars, no ``-wt``)."""

    if not isinstance(slug, str) or not slug:
        raise SiteDiscoveryError(f"{label} must not be empty")
    if "\x00" in slug:
        raise SiteDiscoveryError(f"{label} contains a NUL byte")
    if len(slug) > MAX_SITE_SLUG_LENGTH:
        raise SiteDiscoveryError(f"{label} {slug!r} exceeds maximum length of {MAX_SITE_SLUG_LENGTH} characters")
    if not SITE_SLUG_RE.match(slug):
        raise SiteDiscoveryError(f"Invalid {label} {slug!r}")
    if slug.endswith(WORKTREE_SUFFIX):
        raise SiteDiscoveryError(f"Invalid {label} {slug!r}: suffix {WORKTREE_SUFFIX!r} is reserved for worktrees")
    return slug


def extract_tendcf_public_slug(name: str) -> str | None:
    """Return the validated slug when *name* is ``tendcf-public-<slug>``, else ``None``."""

    if not name.startswith(TENDCF_PUBLIC_PREFIX):
        return None
    candidate = name[len(TENDCF_PUBLIC_PREFIX) :]
    try:
        return validate_site_slug(candidate, label="tendcf-public slug")
    except SiteDiscoveryError:
        return None


def extract_public_overlay_slug(name: str) -> tuple[str, str] | None:
    """Return ``(family, slug)`` for ``tendcf-public-<slug>`` or ``site-public-<slug>``, else ``None``."""

    for family, prefix in (("tendcf", TENDCF_PUBLIC_PREFIX), ("site", PUBLIC_PREFIX)):
        if name.startswith(prefix):
            candidate = name[len(prefix) :]
            try:
                return family, validate_site_slug(candidate, label=f"{prefix} slug")
            except SiteDiscoveryError:
                return None
    return None


def active_site_config_path(environ: Mapping[str, str] | None = None) -> Path:
    """Return ``$XDG_CONFIG_HOME/tendcf/active-site`` (when absolute), else ``~/.config/tendcf/active-site``."""

    env = _env_map(environ)
    raw = env.get("XDG_CONFIG_HOME", "")
    if raw:
        _reject_forbidden_chars(raw, label="XDG_CONFIG_HOME")
        candidate = Path(raw)
        if candidate.is_absolute():
            return candidate / "tendcf" / "active-site"
    return _home_dir(env) / ".config" / "tendcf" / "active-site"


def _open_parent_dir_nofollow(path: Path, *, label: str, missing_ok: bool) -> int | None:
    raw_path = str(path)
    _reject_forbidden_chars(raw_path, label=label)
    if not path.name or path.name in (".", ".."):
        raise SiteDiscoveryError(f"Invalid {label} path: {path}")
    if ".." in path.parts:
        raise SiteDiscoveryError(f"{label} path must not contain '..': {path}")

    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    is_absolute = path.is_absolute()
    if is_absolute:
        anchor = path.anchor or "/"
        ancestors = [part for part in path.parts[1:-1] if part and part != "."]
    else:
        anchor = "."
        ancestors = [part for part in path.parts[:-1] if part and part != "."]

    try:
        dir_fd = os.open(anchor, dir_flags)
    except OSError as exc:
        raise SiteDiscoveryError(f"Cannot open base directory for {label} {path}: {exc}") from exc

    for idx, part in enumerate(ancestors):
        try:
            next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            _safe_close(dir_fd)
            if missing_ok:
                return None
            raise
        except OSError as exc:
            if _is_symlink_open_error(exc, part, dir_fd=dir_fd):
                if is_absolute and idx == 0:
                    try:
                        mac_fd = _open_macos_root_symlink(
                            dir_fd,
                            part,
                            dir_flags=dir_flags,
                            label=label,
                            path=path,
                        )
                    except BaseException:
                        _safe_close(dir_fd)
                        raise
                    if mac_fd is not None:
                        _safe_close(dir_fd)
                        dir_fd = mac_fd
                        continue
                _safe_close(dir_fd)
                raise SiteDiscoveryError(f"{label} must not have a symlink ancestor: {path}") from exc
            _safe_close(dir_fd)
            if exc.errno == errno.ENOTDIR:
                raise SiteDiscoveryError(f"{label} parent is not a directory: {path}") from exc
            raise SiteDiscoveryError(f"Cannot inspect {label} parent directory {path}: {exc}") from exc
        _safe_close(dir_fd)
        dir_fd = next_fd
    return dir_fd


def read_active_site_file(path: Path) -> str | None:
    """Read a plain single-line non-symlink active-site file; return ``None`` if absent, fail closed if invalid."""

    parent_fd = _open_parent_dir_nofollow(path, label="active-site config", missing_ok=True)
    if parent_fd is None:
        return None

    file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path.name, file_flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise SiteDiscoveryError(f"active-site config must not be a symlink: {path}") from exc
        raise SiteDiscoveryError(f"Cannot read active-site config {path}: {exc}") from exc
    finally:
        _safe_close(parent_fd)

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SiteDiscoveryError(f"active-site config must be a regular file: {path}")
        if st.st_size > MAX_ACTIVE_SITE_BYTES:
            raise SiteDiscoveryError(f"active-site config exceeds {MAX_ACTIVE_SITE_BYTES} bytes: {path}")
        fh = os.fdopen(fd, "rb")
        fd_owned = False
    except SiteDiscoveryError:
        raise
    except OSError as exc:
        raise SiteDiscoveryError(f"Cannot inspect active-site config {path}: {exc}") from exc
    finally:
        if fd_owned:
            _safe_close(fd)

    with fh:
        try:
            data = fh.read(MAX_ACTIVE_SITE_BYTES + 1)
        except OSError as exc:
            raise SiteDiscoveryError(f"Cannot read active-site config {path}: {exc}") from exc

    if len(data) > MAX_ACTIVE_SITE_BYTES:
        raise SiteDiscoveryError(f"active-site config exceeds {MAX_ACTIVE_SITE_BYTES} bytes: {path}")
    if b"\x00" in data:
        raise SiteDiscoveryError(f"active-site config contains a NUL byte: {path}")
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SiteDiscoveryError(f"active-site config is not valid UTF-8: {path}: {exc}") from exc

    normalized = raw.replace("\r\n", "\n")
    if "\r" in normalized:
        raise SiteDiscoveryError(f"active-site config contains bare CR characters: {path}")
    for ch in normalized:
        if ch not in ("\n", "\t") and unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            raise SiteDiscoveryError(
                f"active-site config contains forbidden control or format character U+{ord(ch):04X}: {path}"
            )

    entries: list[str] = []
    for line in normalized.split("\n"):
        stripped = line.strip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        entries.append(stripped)

    if not entries:
        raise SiteDiscoveryError(f"active-site config has no site slug: {path}")
    if len(entries) > 1:
        raise SiteDiscoveryError(f"active-site config is ambiguous ({len(entries)} entries): {path}")
    return validate_site_slug(entries[0], label=f"site slug in {path}")


def _explicit_tendcf_ops_root(env: Mapping[str, str]) -> Path | None:
    """Return validated ``TENDCF_OPS_ROOT`` when set, else ``None``; fail closed on invalid values."""

    if "TENDCF_OPS_ROOT" not in env:
        return None
    raw = env["TENDCF_OPS_ROOT"]
    if not raw or raw != raw.strip():
        raise SiteDiscoveryError(
            f"TENDCF_OPS_ROOT must be a non-empty path without leading/trailing whitespace: {raw!r}"
        )
    expanded = expand_user_path(raw, env, label="TENDCF_OPS_ROOT")
    if not expanded.is_absolute() or ".." in expanded.parts:
        raise SiteDiscoveryError(f"TENDCF_OPS_ROOT must be an absolute path without '..': {raw!r}")
    return _safe_resolve(expanded, label="TENDCF_OPS_ROOT")


def _resolve_tendcf_selector(
    env: Mapping[str, str],
    *,
    allow_active_site_file: bool = True,
) -> tuple[str | None, str | None]:
    """Resolve ``TENDCF_SITE`` > XDG ``active-site``; fail closed on malformed inputs."""

    if "TENDCF_SITE" in env:
        slug = validate_site_slug(env["TENDCF_SITE"], label="TENDCF_SITE")
        return slug, "TENDCF_SITE"

    if not allow_active_site_file:
        return None, None
    # An explicit legacy OPS_ROOT without TENDCF_OPS_ROOT/TENDCF_SITE stays isolated
    # from the operator's host ~/.config/tendcf/active-site file.
    if _has_explicit_legacy_ops_root(env) and "TENDCF_OPS_ROOT" not in env:
        return None, None

    cfg = active_site_config_path(env)
    file_slug = read_active_site_file(cfg)
    if file_slug is not None:
        return file_slug, f"active-site ({cfg})"
    return None, None


def _check_exact_site_dir(root: Path, name: str, *, required: bool) -> Path | None:
    """Verify ``<root>/<name>`` is an exact-case real directory inside *root* (no symlinks)."""

    _validate_entry_name(name, label="site directory name")
    root_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    root_fd = -1
    fd = -1
    try:
        try:
            root_fd = os.open(root, root_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)) or (
                exc.errno == errno.ENOTDIR and _is_symlink_at(root)
            ):
                raise SiteDiscoveryError(f"Ops root must not be a symlink: {root}") from exc
            raise SiteDiscoveryError(f"Cannot read ops root {root}: {exc}") from exc

        exact_name: str | None = None
        case_mismatch: str | None = None
        target_lower = name.lower()
        try:
            with os.scandir(root_fd) as entries:
                for entry in entries:
                    if entry.name == name:
                        exact_name = entry.name
                        break
                    if case_mismatch is None and entry.name.lower() == target_lower:
                        case_mismatch = entry.name
        except OSError as exc:
            raise SiteDiscoveryError(f"Cannot read ops root {root}: {exc}") from exc

        if exact_name is None:
            if case_mismatch is not None:
                raise SiteDiscoveryError(f"Wrong directory casing for {name!r} under {root}: found {case_mismatch!r}")
            if required:
                raise SiteDiscoveryError(f"Required site directory not found: {root / name}")
            return None

        candidate = root / exact_name
        try:
            entry_st = os.stat(exact_name, dir_fd=root_fd, follow_symlinks=False)
        except OSError as exc:
            raise SiteDiscoveryError(f"Cannot inspect site directory {candidate}: {exc}") from exc

        if stat.S_ISLNK(entry_st.st_mode):
            raise SiteDiscoveryError(f"Site directory must not be a symlink under tendcf-ops: {candidate}")
        if not stat.S_ISDIR(entry_st.st_mode):
            raise SiteDiscoveryError(f"Site path is not a directory: {candidate}")

        try:
            fd = os.open(exact_name, root_flags, dir_fd=root_fd)
            fd_st = os.fstat(fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)) or (
                exc.errno == errno.ENOTDIR and _is_symlink_at(exact_name, dir_fd=root_fd)
            ):
                raise SiteDiscoveryError(f"Site directory must not be a symlink under tendcf-ops: {candidate}") from exc
            raise SiteDiscoveryError(f"Cannot open site directory {candidate}: {exc}") from exc
    finally:
        _safe_close(fd)
        _safe_close(root_fd)

    if not stat.S_ISDIR(fd_st.st_mode):
        raise SiteDiscoveryError(f"Site path is not a directory: {candidate}")
    if (fd_st.st_dev, fd_st.st_ino) != (entry_st.st_dev, entry_st.st_ino):
        raise SiteDiscoveryError(f"Site directory identity changed during lookup: {candidate}")

    resolved = _safe_resolve(candidate, label="site directory", strict=True)
    try:
        resolved_st = os.lstat(resolved)
    except OSError as exc:
        raise SiteDiscoveryError(f"Cannot stat resolved site directory {resolved}: {exc}") from exc
    if resolved.parent != root or resolved.name != name:
        raise SiteDiscoveryError(f"Site directory resolves outside {root}: {resolved}")
    if (resolved_st.st_dev, resolved_st.st_ino) != (fd_st.st_dev, fd_st.st_ino):
        raise SiteDiscoveryError(f"Site directory resolved identity mismatch: {resolved}")
    return resolved


def _infer_explicit_site_dir(env: Mapping[str, str]) -> Path | None:
    explicit_config = env.get("ANSIBLE_CONFIG", "").strip()
    if explicit_config:
        cfg = expand_user_path(explicit_config, env, label="ANSIBLE_CONFIG")
        cfg = _safe_resolve(cfg if cfg.is_absolute() else (Path.cwd() / cfg), label="ANSIBLE_CONFIG")
        return cfg.parent
    explicit_site = env.get("STAYTURGID_SITE_DIR", "").strip()
    if explicit_site:
        raw_site = expand_user_path(explicit_site, env, label="STAYTURGID_SITE_DIR")
        return _safe_resolve(raw_site, label="STAYTURGID_SITE_DIR")
    return None


def _resolve_configured_private_dir(env: Mapping[str, str], root: Path) -> Path | None:
    raw = env.get("STAYTURGID_PRIVATE_DIR", "").strip()
    if not raw:
        return None
    configured = expand_user_path(raw, env, label="STAYTURGID_PRIVATE_DIR")
    target = configured if configured.is_absolute() else (root / configured)
    return _safe_resolve(target, label="STAYTURGID_PRIVATE_DIR")


def _ensure_no_private_pairing_drift(
    env: Mapping[str, str],
    root: Path,
    paired_private: Path,
    *,
    slug: str,
) -> None:
    configured = _resolve_configured_private_dir(env, root)
    if configured is None:
        return
    paired_resolved = _safe_resolve(paired_private, label="paired private companion")
    if not _paths_equal_or_samefile(configured, paired_resolved):
        raise SiteDiscoveryError(
            f"Cross-site pairing mismatch for site {slug!r}: STAYTURGID_PRIVATE_DIR ({configured}) "
            f"does not match paired private companion {paired_private}."
        )


def _selector_root_and_strictness(env: Mapping[str, str]) -> tuple[Path, bool]:
    """Return ``(root, strict_tendcf_only)`` for deterministic slug-based pairing."""

    explicit_tendcf = _explicit_tendcf_ops_root(env)
    if explicit_tendcf is not None:
        return explicit_tendcf, True
    if _has_explicit_legacy_ops_root(env):
        raw_ops = expand_user_path(env["OPS_ROOT"].strip(), env, label="OPS_ROOT")
        return _safe_resolve(raw_ops, label="OPS_ROOT"), False
    default_tendcf = _home_dir(env) / TENDCF_OPS_ROOT_NAME
    if default_tendcf.is_dir():
        return _safe_resolve(default_tendcf, label="tendcf-ops root"), True
    default_legacy = _home_dir(env) / LEGACY_OPS_ROOT_NAME
    if default_legacy.is_dir():
        return _safe_resolve(default_legacy, label="ops root"), False
    return _safe_resolve(default_tendcf, label="tendcf-ops root"), True


def _resolve_legacy_slug_private(root: Path, slug: str, *, prefer_tendcf: bool) -> Path:
    """Resolve the paired private companion for *slug* under a legacy ``OPS_ROOT`` / ``~/ops``.

    Shared by both ``_resolve_paired_paths_for_slug`` and ``private_companion_path`` so
    Stage 0/2 partial renames never invent a second empty private companion directory.
    """

    tendcf_priv = root / f"{TENDCF_PRIVATE_PREFIX}{slug}"
    site_priv = root / f"{PRIVATE_PREFIX}{slug}"
    tendcf_exists = tendcf_priv.exists() or tendcf_priv.is_symlink()
    site_exists = site_priv.exists() or site_priv.is_symlink()

    if tendcf_exists and site_exists:
        r_tendcf = _safe_resolve(tendcf_priv, label="tendcf private companion")
        r_site = _safe_resolve(site_priv, label="site private companion")
        if not _paths_equal_or_samefile(r_tendcf, r_site):
            raise SiteDiscoveryError(
                f"Ambiguous private companion for slug {slug!r} under {root}: "
                f"both {tendcf_priv} and {site_priv} exist and point to different directories."
            )
        return r_tendcf
    if tendcf_exists:
        return _safe_resolve(tendcf_priv, label="tendcf private companion")
    if site_exists:
        return _safe_resolve(site_priv, label="site private companion")
    return tendcf_priv if prefer_tendcf else site_priv


def _resolve_paired_paths_for_slug(
    root: Path,
    slug: str,
    *,
    strict_tendcf_only: bool,
) -> tuple[Path, Path]:
    """Resolve deterministic ``(public_overlay, private_companion)`` pair for *slug* under *root*."""

    if not root.is_dir():
        raise SiteDiscoveryError(
            f"Ops root is not a directory: {root}. Set TENDCF_OPS_ROOT/OPS_ROOT or create the configured ops workspace."
        )
    resolved_root = _safe_resolve(root, label="ops root", strict=True)
    tendcf_pub_name = f"{TENDCF_PUBLIC_PREFIX}{slug}"
    tendcf_priv_name = f"{TENDCF_PRIVATE_PREFIX}{slug}"

    if strict_tendcf_only:
        pub = _check_exact_site_dir(resolved_root, tendcf_pub_name, required=True)
        assert pub is not None
        priv_existing = _check_exact_site_dir(resolved_root, tendcf_priv_name, required=False)
        priv = priv_existing if priv_existing is not None else (resolved_root / tendcf_priv_name)
        return pub, priv

    # Legacy OPS_ROOT transition mode (Stage 0/2): accept either tendcf-{public,private}-<slug>
    # or site-{public,private}-<slug>, failing closed if both point to distinct directories.
    tendcf_pub = resolved_root / tendcf_pub_name
    site_pub = resolved_root / f"{PUBLIC_PREFIX}{slug}"
    tendcf_exists = tendcf_pub.is_dir()
    site_exists = site_pub.is_dir()

    if tendcf_exists and site_exists:
        r_tendcf = _safe_resolve(tendcf_pub, label="tendcf site overlay")
        r_site = _safe_resolve(site_pub, label="site overlay")
        if not _paths_equal_or_samefile(r_tendcf, r_site):
            raise SiteDiscoveryError(
                f"Ambiguous site overlay for slug {slug!r} under {resolved_root}: "
                f"both {tendcf_pub} and {site_pub} exist and point to different directories."
            )
        pub = r_tendcf
        prefer_tendcf = not tendcf_pub.is_symlink() or site_pub.is_symlink()
    elif tendcf_exists:
        pub = _safe_resolve(tendcf_pub, label="tendcf site overlay")
        prefer_tendcf = True
    elif site_exists:
        pub = _safe_resolve(site_pub, label="site overlay")
        prefer_tendcf = False
    else:
        raise SiteDiscoveryError(
            f"No site overlay found for slug {slug!r} under {resolved_root} "
            f"(expected {tendcf_pub_name} or {PUBLIC_PREFIX}{slug})."
        )

    priv = _resolve_legacy_slug_private(resolved_root, slug, prefer_tendcf=prefer_tendcf)
    if is_reserved_private_name(pub.name) or _paths_equal_or_samefile(
        pub, _safe_resolve(priv, label="private companion")
    ):
        raise SiteDiscoveryError(
            f"Selected site overlay {pub} is reserved for the private companion. {PRIVATE_RESERVATION_HINT}"
        )
    return pub, priv


def _strict_tendcf_root(env: Mapping[str, str]) -> Path | None:
    """Return the active strict ``tendcf-ops`` root when operating in strict mode, else ``None``."""

    explicit_tendcf = _explicit_tendcf_ops_root(env)
    if explicit_tendcf is not None:
        return explicit_tendcf
    if not _has_explicit_legacy_ops_root(env):
        default_tendcf = _home_dir(env) / TENDCF_OPS_ROOT_NAME
        if default_tendcf.is_dir():
            return _safe_resolve(default_tendcf, label="tendcf-ops root")
    return None


def is_strict_tendcf_root(environ: Mapping[str, str] | None = None) -> bool:
    """True when ``TENDCF_OPS_ROOT`` or an existing ``~/tendcf-ops`` (without explicit ``OPS_ROOT``) is active."""

    return _strict_tendcf_root(_env_map(environ)) is not None


def ops_root(environ: Mapping[str, str] | None = None) -> Path:
    """Return the active ops root (``TENDCF_OPS_ROOT`` > ``OPS_ROOT`` > ``~/tendcf-ops`` if present > ``~/ops``)."""

    env = _env_map(environ)
    explicit_tendcf = _explicit_tendcf_ops_root(env)
    if explicit_tendcf is not None:
        return explicit_tendcf
    raw = env.get("OPS_ROOT", "").strip()
    if raw:
        return _safe_resolve(expand_user_path(raw, env, label="OPS_ROOT"), label="OPS_ROOT")
    default_tendcf = _home_dir(env) / TENDCF_OPS_ROOT_NAME
    if default_tendcf.is_dir():
        return _safe_resolve(default_tendcf, label="tendcf-ops root")
    return _safe_resolve(_home_dir(env) / LEGACY_OPS_ROOT_NAME, label="ops root")


def private_companion_path(
    environ: Mapping[str, str] | None = None,
    *,
    site_dir: Path | None = None,
) -> Path:
    """Return the paired or configured private-companion path.

    - In ``tendcf`` pair-bound mode (``TENDCF_SITE``, XDG ``active-site``, or an
      explicit ``tendcf-public-<slug>`` overlay), returns the deterministic
      matched ``tendcf-private-<slug>`` (or ``site-private-<slug>`` during
      pre-move Stage 0 under ``~/ops``) and fails closed on cross-slug,
      cross-root, or ``STAYTURGID_PRIVATE_DIR`` drift.
    - Never defaults to legacy ``site-private`` inside ``~/tendcf-ops``.
    - In legacy ``OPS_ROOT`` / ``~/ops`` mode, preserves ``STAYTURGID_PRIVATE_DIR``
      (resolved relative to ``OPS_ROOT``) and the ``OPS_ROOT/site-private`` default.
    """

    env = _env_map(environ)
    explicit_site = (
        _safe_resolve(expand_user_path(str(site_dir), env, label="site directory"), label="site directory")
        if site_dir is not None
        else _infer_explicit_site_dir(env)
    )

    explicit_parsed = extract_public_overlay_slug(explicit_site.name) if explicit_site is not None else None
    explicit_family = explicit_parsed[0] if explicit_parsed is not None else None
    explicit_slug = explicit_parsed[1] if explicit_parsed is not None else None

    # Skip host active-site when explicit ANSIBLE_CONFIG / STAYTURGID_SITE_DIR is used
    # without TENDCF_OPS_ROOT / TENDCF_SITE.
    allow_active_file = explicit_site is None or "TENDCF_OPS_ROOT" in env
    selector_slug, _source = _resolve_tendcf_selector(env, allow_active_site_file=allow_active_file)

    if selector_slug is not None:
        root, strict_tendcf = _selector_root_and_strictness(env)
        if explicit_site is not None and explicit_slug is not None:
            if explicit_slug != selector_slug:
                raise SiteDiscoveryError(
                    f"Cross-site pairing mismatch: selected site {selector_slug!r} does not match "
                    f"overlay {explicit_site.name!r} (slug {explicit_slug!r})."
                )
            if not _paths_equal_or_samefile(explicit_site.parent, root):
                raise SiteDiscoveryError(
                    f"Cross-root pairing mismatch for site {selector_slug!r}: overlay parent "
                    f"{explicit_site.parent} does not match active ops root {root}."
                )
        if strict_tendcf:
            paired = root / f"{TENDCF_PRIVATE_PREFIX}{selector_slug}"
        else:
            tendcf_pub = root / f"{TENDCF_PUBLIC_PREFIX}{selector_slug}"
            site_pub = root / f"{PUBLIC_PREFIX}{selector_slug}"
            prefer_tendcf = tendcf_pub.is_dir() and (not site_pub.is_dir() or not tendcf_pub.is_symlink())
            paired = _resolve_legacy_slug_private(root, selector_slug, prefer_tendcf=prefer_tendcf)
        _ensure_no_private_pairing_drift(env, root, paired, slug=selector_slug)
        return paired

    if explicit_site is not None and explicit_family == "tendcf" and explicit_slug is not None:
        strict_root = _strict_tendcf_root(env)
        in_strict_parent = strict_root is not None and _paths_equal_or_samefile(explicit_site.parent, strict_root)
        if in_strict_parent:
            paired = explicit_site.parent / f"{TENDCF_PRIVATE_PREFIX}{explicit_slug}"
        else:
            paired = _resolve_legacy_slug_private(explicit_site.parent, explicit_slug, prefer_tendcf=True)
        _ensure_no_private_pairing_drift(env, explicit_site.parent, paired, slug=explicit_slug)
        return paired

    # Legacy / explicit STAYTURGID_PRIVATE_DIR.
    root = ops_root(env)
    configured = _resolve_configured_private_dir(env, root)
    if configured is not None:
        return configured

    # Refuse creating legacy site-private inside ~/tendcf-ops or explicit TENDCF_OPS_ROOT.
    if _strict_tendcf_root(env) is not None:
        if explicit_site is not None:
            # Explicit ANSIBLE_CONFIG / STAYTURGID_SITE_DIR / dir= outside tendcf-public-<slug>
            # stays functional without polluting ~/tendcf-ops with a legacy site-private dir.
            return (
                _safe_resolve(_home_dir(env) / LEGACY_OPS_ROOT_NAME, label="ops root") / DEFAULT_PRIVATE_COMPANION_NAME
            )
        raise _NoActiveTendcfSiteError(
            f"No active tendcf site selected for {root}: refusing to default to legacy "
            f"{DEFAULT_PRIVATE_COMPANION_NAME!r} under tendcf-ops. "
            "Set TENDCF_SITE=<site>, write ~/.config/tendcf/active-site, or set STAYTURGID_PRIVATE_DIR."
        )

    return root / DEFAULT_PRIVATE_COMPANION_NAME


def _step_or_create_dir_nofollow(
    part: str,
    *,
    parent_fd: int,
    path: Path,
    dir_flags: int,
    is_leaf: bool,
    allow_macos_root_symlink: bool = False,
) -> int:
    kind = "private companion" if is_leaf else "private companion parent"
    label = "Private companion" if is_leaf else "Private companion path"
    created = False
    try:
        return os.open(part, dir_flags, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    except OSError as exc:
        if _is_symlink_open_error(exc, part, dir_fd=parent_fd):
            if allow_macos_root_symlink and not is_leaf:
                mac_fd = _open_macos_root_symlink(
                    parent_fd,
                    part,
                    dir_flags=dir_flags,
                    label=label,
                    path=path,
                )
                if mac_fd is not None:
                    return mac_fd
            if is_leaf:
                raise SiteDiscoveryError(f"Private companion must not be a symlink: {path}") from exc
            raise SiteDiscoveryError(f"Private companion path must not have a symlink ancestor: {path}") from exc
        if exc.errno == errno.ENOTDIR:
            raise SiteDiscoveryError(f"{kind.capitalize()} path is not a directory: {path}") from exc
        raise SiteDiscoveryError(f"Cannot inspect {kind} directory {path}: {exc}") from exc

    try:
        os.mkdir(part, 0o700, dir_fd=parent_fd)
        created = True
    except FileExistsError:
        pass
    except OSError as exc:
        raise SiteDiscoveryError(f"Cannot create private companion directory {path}: {exc}") from exc

    try:
        child_fd = os.open(part, dir_flags, dir_fd=parent_fd)
    except OSError as exc:
        if _is_symlink_open_error(exc, part, dir_fd=parent_fd):
            if is_leaf:
                raise SiteDiscoveryError(f"Private companion must not be a symlink: {path}") from exc
            raise SiteDiscoveryError(f"Private companion path must not have a symlink ancestor: {path}") from exc
        if exc.errno == errno.ENOTDIR:
            raise SiteDiscoveryError(f"{kind.capitalize()} path is not a directory: {path}") from exc
        raise SiteDiscoveryError(f"Cannot open {kind} directory {path}: {exc}") from exc

    if created:
        try:
            os.fchmod(child_fd, 0o700)
        except OSError as exc:
            _safe_close(child_fd)
            raise SiteDiscoveryError(f"Cannot set mode 0o700 on {kind} directory {path}: {exc}") from exc
    return child_fd


def _ensure_private_dir(path: Path, *, enforce_strict: bool) -> Path:
    """Create (0o700) and verify a resolved private-companion directory."""

    raw_path = str(path)
    _reject_forbidden_chars(raw_path, label="private companion path")
    if not path.name or path.name in (".", ".."):
        raise SiteDiscoveryError(f"Invalid private companion path: {path}")
    if ".." in path.parts:
        raise SiteDiscoveryError(f"Private companion path must not contain '..': {path}")
    _validate_entry_name(path.name, label="private companion name")

    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    is_absolute = path.is_absolute()
    if is_absolute:
        anchor = path.anchor or "/"
        ancestors = [part for part in path.parts[1:-1] if part and part != "."]
    else:
        anchor = "."
        ancestors = [part for part in path.parts[:-1] if part and part != "."]

    parent_fd = -1
    leaf_fd = -1
    try:
        try:
            parent_fd = os.open(anchor, dir_flags)
        except OSError as exc:
            raise SiteDiscoveryError(f"Cannot open base directory for private companion {path}: {exc}") from exc

        for idx, part in enumerate(ancestors):
            next_fd = _step_or_create_dir_nofollow(
                part,
                parent_fd=parent_fd,
                path=path,
                dir_flags=dir_flags,
                is_leaf=False,
                allow_macos_root_symlink=(is_absolute and idx == 0),
            )
            _safe_close(parent_fd)
            parent_fd = next_fd

        if enforce_strict:
            resolved_parent = _safe_resolve(path.parent, label="private companion parent", strict=True)
            _check_exact_site_dir(resolved_parent, path.name, required=False)

        leaf_fd = _step_or_create_dir_nofollow(
            path.name,
            parent_fd=parent_fd,
            path=path,
            dir_flags=dir_flags,
            is_leaf=True,
        )
        try:
            leaf_st = os.fstat(leaf_fd)
        except OSError as exc:
            raise SiteDiscoveryError(f"Cannot stat private companion directory {path}: {exc}") from exc
        if not stat.S_ISDIR(leaf_st.st_mode):
            raise SiteDiscoveryError(f"Private companion path is not a directory: {path}")
    finally:
        _safe_close(leaf_fd)
        _safe_close(parent_fd)

    if enforce_strict:
        resolved_parent = _safe_resolve(path.parent, label="private companion parent", strict=True)
        verified = _check_exact_site_dir(resolved_parent, path.name, required=True)
        assert verified is not None
        return verified

    return _safe_resolve(path, label="private companion")


def ensure_private_companion(
    environ: Mapping[str, str] | None = None,
    *,
    site_dir: Path | None = None,
    strict_tendcf: bool | None = None,
) -> Path:
    """Ensure the private-companion directory exists without inventing content.

    A missing directory is created locally with owner-only permissions.  This
    deliberately does not initialize Git, clone a private remote, or create
    secrets: those choices are operator-specific.
    """

    env = _env_map(environ)
    path = private_companion_path(env, site_dir=site_dir)
    strict_root = _strict_tendcf_root(env)
    enforce_strict = (
        strict_tendcf
        if strict_tendcf is not None
        else (
            strict_root is not None
            and path.name.startswith(TENDCF_PRIVATE_PREFIX)
            and _paths_equal_or_samefile(_safe_resolve(path.parent, label="private companion parent"), strict_root)
        )
    )
    return _ensure_private_dir(path, enforce_strict=enforce_strict)


def is_reserved_private_name(name: str) -> bool:
    """True (case-insensitively) for ``site-private`` / ``site-private-*`` or ``tendcf-private`` / ``tendcf-private-*``."""

    lowered = name.lower()
    return (
        lowered == RESERVED_PRIVATE_NAME
        or lowered.startswith(PRIVATE_PREFIX)
        or lowered == TENDCF_PRIVATE_NAME
        or lowered.startswith(TENDCF_PRIVATE_PREFIX)
    )


def reject_private_companion_overlay(
    path: Path,
    environ: Mapping[str, str] | None = None,
) -> None:
    """Fail when a selected overlay is a reserved or configured private companion."""

    if is_reserved_private_name(path.name):
        raise SiteDiscoveryError(
            f"Selected site overlay {path} is reserved for the private companion. "
            f"{PRIVATE_RESERVATION_HINT} Set ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite."
        )
    env = _env_map(environ)
    resolved = _safe_resolve(expand_user_path(str(path), env, label="site overlay"), label="site overlay")
    if is_reserved_private_name(resolved.name):
        raise SiteDiscoveryError(
            f"Selected site overlay {resolved} is reserved for the private companion. "
            f"{PRIVATE_RESERVATION_HINT} Set ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite."
        )
    try:
        private_dir = _safe_resolve(private_companion_path(env, site_dir=resolved), label="private companion")
    except _NoActiveTendcfSiteError:
        return
    if _paths_equal_or_samefile(resolved, private_dir):
        raise SiteDiscoveryError(
            f"Selected site overlay {resolved} is reserved for the private companion. "
            f"{PRIVATE_RESERVATION_HINT} Set ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite."
        )


def _pair_for_discovered_tendcf_overlay(
    selected_path: Path,
    root: Path,
    env: Mapping[str, str],
) -> tuple[str | None, Path | None]:
    """Return ``(slug, ensured_private_dir)`` if *selected_path* is ``tendcf-public-<slug>``."""

    slug = extract_tendcf_public_slug(selected_path.name)
    if slug is None or _resolve_configured_private_dir(env, root) is not None:
        return slug, None
    sibling_priv = selected_path.parent / f"{TENDCF_PRIVATE_PREFIX}{slug}"
    root_priv = root / f"{TENDCF_PRIVATE_PREFIX}{slug}"
    if sibling_priv.is_dir():
        return slug, _safe_resolve(sibling_priv, label="tendcf private companion")
    if not _paths_equal_or_samefile(selected_path.parent, root) and root_priv.is_dir():
        return slug, _safe_resolve(root_priv, label="tendcf private companion")
    legacy_sibling_priv = selected_path.parent / f"{PRIVATE_PREFIX}{slug}"
    if not (sibling_priv.exists() or sibling_priv.is_symlink()) and legacy_sibling_priv.is_dir():
        return slug, _safe_resolve(legacy_sibling_priv, label="site private companion")
    return slug, ensure_private_companion(env, site_dir=selected_path, strict_tendcf=False)


def resolve_site_selection(
    environ: Mapping[str, str] | None = None,
    *,
    require_ansible_config: bool = False,
) -> SiteSelection:
    """Resolve the active site overlay via Stage 0 dual-read or legacy ``OPS_ROOT`` discovery.

    Precedence:
    1. Pair-bound ``tendcf`` selector (``TENDCF_SITE`` > XDG ``active-site`` when
       not isolated by explicit legacy ``OPS_ROOT``).
    2. Fail closed if ``TENDCF_OPS_ROOT`` is set or ``~/tendcf-ops`` exists
       (without explicit legacy ``OPS_ROOT``) and no selector is configured —
       never globs a sole directory under ``~/tendcf-ops``.
    3. Legacy ``OPS_ROOT/.mysite``, then exactly one qualifying ``site-*`` or
       ``tendcf-public-*`` checkout under ``OPS_ROOT`` (default ``~/ops``),
       excluding reserved private companions and ``-wt`` worktrees, and
       deduplicating Stage 2 bridge symlinks by resolved target.
    """

    env = _env_map(environ)
    _explicit_tendcf_ops_root(env)

    # 1. Deterministic pair-bound tendcf selector (TENDCF_SITE or XDG active-site).
    selector_slug, selector_source = _resolve_tendcf_selector(env)
    if selector_slug is not None and selector_source is not None:
        root, strict_tendcf = _selector_root_and_strictness(env)
        pub, priv = _resolve_paired_paths_for_slug(root, selector_slug, strict_tendcf_only=strict_tendcf)
        _ensure_no_private_pairing_drift(env, root, priv, slug=selector_slug)
        reject_private_companion_overlay(pub, env)
        if require_ansible_config and not (pub / "ansible.cfg").is_file():
            raise SiteDiscoveryError(
                f"Selected {selector_source} site overlay is missing ansible.cfg: {pub / 'ansible.cfg'}"
            )
        ensured_priv = _ensure_private_dir(priv, enforce_strict=strict_tendcf)
        return SiteSelection(
            path=pub,
            source=selector_source,
            slug=selector_slug,
            private_dir=ensured_priv,
        )

    # 2. If tendcf-ops is active without a selector, fail closed (never glob ~/tendcf-ops).
    strict_root = _strict_tendcf_root(env)
    if strict_root is not None:
        cfg = active_site_config_path(env)
        raise SiteDiscoveryError(
            f"No active tendcf site selected for {strict_root}: tendcf-ops never globs a sole directory. "
            f"Set TENDCF_SITE=<site>, write {cfg}, or set ANSIBLE_CONFIG / STAYTURGID_SITE_DIR."
        )

    # 3. Legacy OPS_ROOT (or ~/ops) path.
    root = ops_root(env)
    configured_private = _resolve_configured_private_dir(env, root)
    expected_legacy_private = (
        configured_private if configured_private is not None else (root / DEFAULT_PRIVATE_COMPANION_NAME)
    )

    mysite = root / ".mysite"
    if mysite.is_dir():
        selected = _safe_resolve(mysite, label="OPS_ROOT/.mysite")
        reject_private_companion_overlay(selected, env)
        slug, tendcf_priv = _pair_for_discovered_tendcf_overlay(selected, root, env)
        if tendcf_priv is not None:
            return SiteSelection(path=selected, source="OPS_ROOT/.mysite", slug=slug, private_dir=tendcf_priv)
        private_dir = ensure_private_companion(env, strict_tendcf=False)
        return SiteSelection(path=selected, source="OPS_ROOT/.mysite", slug=slug, private_dir=private_dir)
    if mysite.exists() or mysite.is_symlink():
        ensure_private_companion(env, strict_tendcf=False)
        raise SiteDiscoveryError(
            f"{mysite} exists but does not resolve to a directory. "
            "Fix or remove .mysite, or set STAYTURGID_SITE_DIR/ANSIBLE_CONFIG explicitly."
        )

    if not root.is_dir():
        ensure_private_companion(env, strict_tendcf=False)
        if not root.is_dir():
            raise SiteDiscoveryError(
                f"OPS_ROOT is not a directory: {root}. "
                "Set STAYTURGID_SITE_DIR/ANSIBLE_CONFIG explicitly or create OPS_ROOT."
            )

    candidates_by_resolved: dict[Path, str] = {}
    for pattern, source_label in (
        ("site-*", "site-* discovery"),
        (f"{TENDCF_PUBLIC_PREFIX}*", "tendcf-public-* discovery"),
    ):
        for candidate in sorted(root.glob(pattern)):
            if is_reserved_private_name(candidate.name) or candidate.name.endswith(WORKTREE_SUFFIX):
                continue
            if candidate.name.startswith(TENDCF_PUBLIC_PREFIX) and extract_tendcf_public_slug(candidate.name) is None:
                continue
            if not candidate.is_dir():
                continue
            try:
                resolved = candidate.resolve()
            except (OSError, RuntimeError):
                continue
            if is_reserved_private_name(resolved.name) or _paths_equal_or_samefile(resolved, expected_legacy_private):
                continue
            if require_ansible_config and not (candidate / "ansible.cfg").is_file():
                continue
            # Deduplicate Stage 2 bridge symlinks pointing to the same physical overlay;
            # keep the first label (site-* discovery) when a legacy name matches first.
            candidates_by_resolved.setdefault(resolved, source_label)

    if len(candidates_by_resolved) == 1:
        selected_path, source_label = next(iter(candidates_by_resolved.items()))
        discovered_slug, tendcf_priv = _pair_for_discovered_tendcf_overlay(selected_path, root, env)
        if tendcf_priv is not None:
            return SiteSelection(
                path=selected_path,
                source=source_label,
                slug=discovered_slug,
                private_dir=tendcf_priv,
            )
        private_dir = ensure_private_companion(env, strict_tendcf=False)
        return SiteSelection(
            path=selected_path,
            source=source_label,
            slug=discovered_slug,
            private_dir=private_dir,
        )

    ensure_private_companion(env, strict_tendcf=False)
    knobs = "ANSIBLE_CONFIG, STAYTURGID_SITE_DIR, or OPS_ROOT/.mysite"
    qualifier = " with an ansible.cfg" if require_ansible_config else ""
    if not candidates_by_resolved:
        raise SiteDiscoveryError(
            f"No site overlay found: {root} contains no qualifying site-* or tendcf-public-* checkout{qualifier} "
            f"({PRIVATE_RESERVATION_HINT}). Set {knobs}."
        )
    listing = ", ".join(str(candidate) for candidate in candidates_by_resolved)
    raise SiteDiscoveryError(
        f"Ambiguous site overlay: multiple qualifying site-* / tendcf-public-* checkouts under {root} ({listing}). "
        f"{PRIVATE_RESERVATION_HINT} Set {knobs}."
    )


def announce_site_selection(
    selection: SiteSelection,
    *,
    stream: TextIO | None = None,
    command: str = "stayturgid",
) -> None:
    """Print the selected site directory and precedence source."""

    output = sys.stderr if stream is None else stream
    safe_command = _sanitize_terminal_text(command)
    safe_path = _sanitize_terminal_text(str(selection.path))
    safe_source = _sanitize_terminal_text(selection.source)
    print(f"{safe_command}: site directory {safe_path} (source: {safe_source})", file=output)
