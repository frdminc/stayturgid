#!/usr/bin/env python3
"""Re-render product-owned generated files in a site overlay (Site Contract v1).

Implements ``site-sync`` (apply / dry-run / docs) and lockfile semantics per
``docs/architecture/site-contract.md`` §4 and acceptance test 3.

Exit codes:
    0  success / no-op
    1  precondition or input failure
    2  would overwrite drifted generated content (unless force-generated)
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, NoReturn, Sequence, TextIO

from control.lib.site_discovery import (
    SiteDiscoveryError,
    SiteSelection,
    announce_site_selection,
    ensure_private_companion,
    expand_user_path,
    reject_private_companion_overlay,
    resolve_site_selection,
)
from control.site_contract.site_map import SiteMap, SiteMapError, load_site_map

try:
    from jinja2 import Environment, StrictUndefined
except ModuleNotFoundError as exc:  # pragma: no cover - exercised when deps missing
    raise SystemExit(
        "error: jinja2 is required for site-sync (install ansible-core, or use the project test venv: just test-venv)"
    ) from exc

try:
    import yaml
except ModuleNotFoundError as exc:  # pragma: no cover
    raise SystemExit(
        "error: PyYAML is required for site-sync (install ansible-core, or use the project test venv: just test-venv)"
    ) from exc

PRODUCT = "stayturgid"
CONTRACT_DIR = Path(__file__).resolve().parent
SYNC_TEMPLATE_DIR = CONTRACT_DIR / "sync_templates"
DEFAULT_MANIFEST_PATH = CONTRACT_DIR / "sync_manifest.yml"
REPO_ROOT = CONTRACT_DIR.parents[1]
LOCKFILE_RELATIVE = f"generated/{PRODUCT}/.lockfile.yml"
GENERATED_PREFIX = f"generated/{PRODUCT}/"

# D6 closed write set (design §2): inventory-derived content may only land in
# these fragment dirs (plus the lockfile), so a host add/remove/rename rewrites
# a bounded, reviewable file set. A template consuming ``inventory_hosts``
# outside this set is a projection bug — refused at plan time (exit 1).
PROJECTION_CLOSED_PREFIXES = tuple(f"generated/{PRODUCT}/fragments/{app}/" for app in ("caddy", "grafana", "olivetin"))
OLIVETIN_FRAGMENT_RELATIVE = f"generated/{PRODUCT}/fragments/olivetin/stayturgid_actions.yaml"

EXIT_OK = 0
EXIT_PRECONDITION = 1
EXIT_WOULD_OVERWRITE = 2

_MAX_VERSION_JSON_BYTES = 64 * 1024
_MAX_YAML_BYTES = 2 * 1024 * 1024
_MAX_TEMPLATE_BYTES = 1 * 1024 * 1024
_MAX_PRODUCT_FILE_BYTES = 2 * 1024 * 1024
_MAX_GENERATED_FILE_BYTES = 16 * 1024 * 1024
_MAX_RENDERED_BYTES = 16 * 1024 * 1024
_MAX_SUBPROCESS_OUTPUT_BYTES = 1 * 1024 * 1024
_SUBPROCESS_TIMEOUT_SECONDS = 30.0

_MAX_YAML_NODES = 100_000
_MAX_YAML_EXPANDED_NODES = 50_000
_MAX_YAML_DEPTH = 64
_MAX_YAML_ALIASES = 100
_MAX_INT_DIGITS = 4300
_MAX_INT_BIT_LENGTH = 14285
_MAX_SANITIZE_CHARS = 65_536
_MAX_METADATA_CHARS = 256

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}\Z")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ASCII_WS_CTRL_RE = re.compile(r"\r\n|[\r\n\t]")
_ANSI_INTRODUCERS = frozenset({"\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f"})
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest|negotiate|apikey|bot)\s+)?)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;\"'<>]+)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"((?:password|passwd|secret|token|api(?:_|%5f|%255f|-)?key|"
    r"access(?:_|%5f|%255f|-)token|id(?:_|%5f|%255f|-)token)\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&\"'<>]+)"
)
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_URL_STOP_CHARS = frozenset(" \t\r\n\v\f'\"`<>(),;|\\")
_MAX_URL_SCHEME_LEN = 64
_MACOS_SYSTEM_ALIASES = frozenset({"var", "tmp", "etc"})
_SYMLINK_ERRNOS = frozenset({errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)})

Mode = Literal["apply", "dry-run", "docs"]
ActionKind = Literal["create", "overwrite", "skip", "delete"]

# Generic paths/names only — docs mode must never emit operator identity.
_DOCS_PRODUCT_ROOT = f"/srv/products/{PRODUCT}"
_DOCS_SITE_DIR = "/srv/sites/site-example"
_DOCS_PRODUCT_VERSION = "0.0.0"
_DOCS_PRODUCT_COMMIT = "0000000000000000000000000000000000000000"
_DOCS_SYNCED = "1970-01-01T00:00:00Z"


class SiteSyncError(Exception):
    """Precondition or input failure for site-sync."""

    def __init__(self, message: str, *, exit_code: int = EXIT_PRECONDITION) -> None:
        super().__init__(message)
        self.exit_code = exit_code


class ForeignLiveConfigError(SiteSyncError):
    """Projection target exists but is not ours — would overwrite user content (exit 2)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=EXIT_WOULD_OVERWRITE)


def _is_exact_int(value: object, expected: int | None = None) -> bool:
    if type(value) is not int:
        return False
    return expected is None or value == expected


def _has_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _has_forbidden_unicode(text: str) -> bool:
    for ch in text:
        if ord(ch) == 0 or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return True
    return False


def _validate_no_forbidden_unicode(text: str, *, label: str) -> None:
    if _has_forbidden_unicode(text):
        raise SiteSyncError(f"{label} contains forbidden control, format, surrogate, or separator character")


def _validate_metadata_str(value: object, *, label: str) -> str:
    if type(value) is not str:
        raise SiteSyncError(f"{label} must be a string; got {type(value).__name__}")
    _validate_no_forbidden_unicode(value, label=label)
    cleaned = value.strip()
    if not cleaned:
        raise SiteSyncError(f"{label} must not be empty")
    if len(cleaned) > _MAX_METADATA_CHARS:
        raise SiteSyncError(f"{label} exceeds {_MAX_METADATA_CHARS} characters")
    return cleaned


def _strip_ansi(text: str) -> str:
    """Single-pass O(N) stripper for OSC, DCS/SOS/PM/APC, CSI, and ESC sequences."""
    if not any(ch in text for ch in _ANSI_INTRODUCERS):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    plain_start = 0
    while i < n:
        ch = text[i]
        if ch not in _ANSI_INTRODUCERS:
            i += 1
            continue
        if i > plain_start:
            out.append(text[plain_start:i])
        if ch == "\x1b":
            if i + 1 >= n:
                i += 1
                plain_start = i
                continue
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                i = j + 1 if j < n and 0x40 <= ord(text[j]) <= 0x7E else j
            elif nxt == "]":
                j = i + 2
                while j < n:
                    cur = text[j]
                    if cur == "\x07" or cur == "\x9c":
                        i = j + 1
                        break
                    if cur == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        i = j + 2
                        break
                    j += 1
                else:
                    i = n
            elif nxt in ("P", "X", "^", "_"):
                j = i + 2
                while j < n:
                    cur = text[j]
                    if cur == "\x9c":
                        i = j + 1
                        break
                    if cur == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                        i = j + 2
                        break
                    j += 1
                else:
                    i = n
            else:
                nxt_code = ord(nxt)
                if 0x30 <= nxt_code <= 0x7E:
                    i += 2
                elif 0x20 <= nxt_code <= 0x2E:
                    # Exclude 0x2F ('/') so \x1b/def strips only \x1b and keeps '/def'.
                    j = i + 1
                    limit = min(n, i + 17)
                    while j < limit and 0x20 <= ord(text[j]) <= 0x2E:
                        j += 1
                    i = j + 1 if j < n and 0x30 <= ord(text[j]) <= 0x7E else i + 1
                else:
                    i += 1
        elif ch == "\x9b":
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            i = j + 1 if j < n and 0x40 <= ord(text[j]) <= 0x7E else j
        elif ch == "\x9d":
            j = i + 1
            while j < n:
                cur = text[j]
                if cur == "\x07" or cur == "\x9c":
                    i = j + 1
                    break
                if cur == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    i = j + 2
                    break
                j += 1
            else:
                i = n
        else:
            # C1 DCS/SOS/PM/APC (\x90, \x98, \x9e, \x9f)
            j = i + 1
            while j < n:
                cur = text[j]
                if cur == "\x9c":
                    i = j + 1
                    break
                if cur == "\x1b" and j + 1 < n and text[j + 1] == "\\":
                    i = j + 2
                    break
                j += 1
            else:
                i = n
        plain_start = i
    if plain_start < n:
        out.append(text[plain_start:n])
    return "".join(out)


def _is_canonical_port(port: str) -> bool:
    if not port or len(port) > 5 or port[0] == "0" or not port.isascii() or not port.isdigit():
        return False
    return 1 <= int(port) <= 65535


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253 or not host.isascii():
        return False
    if host[0] == "." or host[-1] == ".":
        return False
    for label in host.split("."):
        if not label or len(label) > 63 or label[0] == "-" or label[-1] == "-":
            return False
        for ch in label:
            if not (ch.isalnum() or ch == "-"):
                return False
    return True


def _is_valid_host_port(candidate: str) -> bool:
    if not candidate:
        return False
    if candidate[0] == "[":
        close = candidate.find("]")
        if close <= 1 or close > 65:
            return False
        inner = candidate[1:close]
        if "%" in inner:
            inner, zone = inner.split("%", 1)
            if not zone or not zone.isascii():
                return False
            for ch in zone:
                if not (ch.isalnum() or ch in "_.-"):
                    return False
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        rest = candidate[close + 1 :]
        if not rest:
            return True
        return rest[0] == ":" and _is_canonical_port(rest[1:])
    colon = candidate.find(":")
    if colon != -1:
        if candidate.find(":", colon + 1) != -1:
            return False
        return _is_valid_hostname(candidate[:colon]) and _is_canonical_port(candidate[colon + 1 :])
    return _is_valid_hostname(candidate)


def _is_real_authority_host(candidate: str) -> bool:
    if not _is_valid_host_port(candidate):
        return False
    if candidate[0] == "[" or "." in candidate or ":" in candidate:
        return True
    return candidate.lower() == "localhost"


def _scrub_auth_and_path(auth_and_path: str) -> str:
    if "@" not in auth_and_path:
        return auth_and_path
    first_slash = auth_and_path.find("/")
    if first_slash == -1:
        at_idx = auth_and_path.rfind("@")
        return "[REDACTED]" + auth_and_path[at_idx:]

    before_slash = auth_and_path[:first_slash]
    after_slash = auth_and_path[first_slash:]
    at_in_before = before_slash.rfind("@")
    has_prefix_at = at_in_before != -1
    prefix_valid = False if has_prefix_at else _is_valid_host_port(before_slash)
    single_label_bare = (
        not has_prefix_at
        and prefix_valid
        and before_slash[0] != "["
        and "." not in before_slash
        and ":" not in before_slash
    )

    if "@" in after_slash:
        last_real_host_at = -1
        first_at = -1
        last_non_slash_at = -1
        next_slash = -1
        cur = 0
        while True:
            local_at = after_slash.find("@", cur)
            if local_at == -1:
                break
            if first_at == -1:
                first_at = local_at
            if local_at > 0 and after_slash[local_at - 1] != "/":
                last_non_slash_at = local_at
            if local_at >= next_slash:
                next_slash = after_slash.find("/", local_at + 1)
                if next_slash == -1:
                    next_slash = len(after_slash)
            seg_len = next_slash - (local_at + 1)
            if 1 <= seg_len <= 253 and _is_real_authority_host(after_slash[local_at + 1 : next_slash]):
                last_real_host_at = local_at
            cur = local_at + 1

        if last_real_host_at != -1:
            return "[REDACTED]" + after_slash[last_real_host_at:]
        if not has_prefix_at and not prefix_valid:
            return "[REDACTED]" + after_slash[first_at:]
        if single_label_bare and last_non_slash_at != -1:
            return "[REDACTED]" + after_slash[last_non_slash_at:]

    if has_prefix_at:
        return "[REDACTED]" + before_slash[at_in_before:] + after_slash
    return auth_and_path


def _scrub_urls(text: str) -> str:
    """Redact URL userinfo, nested URLs, query values, and fragments in O(N) time."""
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        idx = text.find("://", pos)
        if idx == -1:
            out.append(text[pos:])
            break
        scheme_start = idx
        scheme_floor = max(pos, idx - _MAX_URL_SCHEME_LEN)
        while scheme_start > scheme_floor and text[scheme_start - 1] in _URL_SCHEME_CHARS:
            scheme_start -= 1
        preceded_by_scheme = scheme_start > 0 and text[scheme_start - 1] in _URL_SCHEME_CHARS
        if (
            preceded_by_scheme
            or scheme_start >= idx
            or not text[scheme_start].isascii()
            or not text[scheme_start].isalpha()
        ):
            out.append(text[pos : idx + 3])
            pos = idx + 3
            continue

        body_start = idx + 3
        url_end = body_start
        q_or_f: int | None = None
        in_bracket = False
        cand_scheme_start: int | None = None
        while url_end < length:
            ch = text[url_end]
            if ch in _URL_STOP_CHARS or ord(ch) < 0x20 or ord(ch) == 0x7F:
                break
            if q_or_f is None:
                if ch == "[":
                    in_bracket = True
                    cand_scheme_start = None
                    url_end += 1
                    continue
                if ch == "]" and in_bracket:
                    in_bracket = False
                    cand_scheme_start = None
                    url_end += 1
                    continue
                if ch == "]" and not in_bracket:
                    break
                if ch == "?" or ch == "#":
                    q_or_f = url_end
                    cand_scheme_start = None
                    url_end += 1
                    continue
                if (
                    ch == ":"
                    and not in_bracket
                    and url_end + 3 <= length
                    and text[url_end : url_end + 3] == "://"
                    and cand_scheme_start is not None
                    and text[cand_scheme_start].isascii()
                    and text[cand_scheme_start].isalpha()
                    and (cand_scheme_start == body_start or text[cand_scheme_start - 1] != ":")
                ):
                    url_end = cand_scheme_start
                    break
                if ch in _URL_SCHEME_CHARS:
                    if cand_scheme_start is None:
                        cand_scheme_start = url_end
                else:
                    cand_scheme_start = None
            elif ch == "]":
                break
            url_end += 1

        out.append(text[pos:body_start])
        auth_path_end = q_or_f if q_or_f is not None else url_end
        out.append(_scrub_auth_and_path(text[body_start:auth_path_end]))

        if q_or_f is not None:
            if text[q_or_f] == "?":
                f_idx = text.find("#", q_or_f + 1, url_end)
                q_end = f_idx if f_idx != -1 else url_end
                out.append("?")
                if q_end > q_or_f + 1:
                    out.append("[REDACTED]")
                if f_idx != -1:
                    out.append("#")
                    if url_end > f_idx + 1:
                        out.append("[REDACTED]")
            else:
                out.append("#")
                if url_end > q_or_f + 1:
                    out.append("[REDACTED]")
        pos = url_end
    return "".join(out)


def _scrub_text(value: str, *, max_chars: int = _MAX_SANITIZE_CHARS) -> str:
    """Linear-time sanitizer removing ANSI/control/format chars, URL credentials/queries, and secret values."""
    cap = min(max_chars, _MAX_SANITIZE_CHARS)
    text = value[:cap] if len(value) > cap else value
    text = text.encode("utf-8", errors="replace").decode("utf-8")
    text = _strip_ansi(text)
    text = _scrub_urls(text)
    text = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _SECRET_KV_RE.sub(r"\1[REDACTED]", text)
    text = _ASCII_WS_CTRL_RE.sub(" ", text)
    text = _ASCII_CTRL_RE.sub("", text)
    if not text.isascii():
        cleaned: list[str] = []
        for ch in text:
            cat = unicodedata.category(ch)
            if cat in {"Zl", "Zp"}:
                cleaned.append(" ")
            elif cat in {"Cc", "Cf", "Cs"}:
                continue
            else:
                cleaned.append(ch)
        text = "".join(cleaned)
    return text


def _safe_close(fd: int | None) -> None:
    if fd is not None and fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _decode_strict_utf8(data: bytes, *, label: str) -> str:
    if b"\x00" in data:
        raise SiteSyncError(f"{_scrub_text(label)} contains a NUL byte")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SiteSyncError(f"{_scrub_text(label)} is not valid UTF-8: {_scrub_text(str(exc))}") from exc
    if _has_surrogate(text):
        raise SiteSyncError(f"{_scrub_text(label)} contains surrogate characters")
    return text


def _validate_home_path(raw: object, *, source: str) -> Path:
    if type(raw) is not str:
        raise SiteSyncError(f"{source} must be a non-empty absolute path string")
    if not raw or raw != raw.strip():
        raise SiteSyncError(f"{source} must be a non-empty absolute path without surrounding whitespace")
    _validate_no_forbidden_unicode(raw, label=source)
    if raw.startswith("~"):
        raise SiteSyncError(f"{source} must not contain an unexpanded '~'")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise SiteSyncError(f"{source} must be an absolute path")
    if ".." in candidate.parts:
        raise SiteSyncError(f"{source} must not contain '..'")
    return candidate


def _resolve_home_dir(env: Mapping[str, Any]) -> Path:
    if "HOME" not in env:
        try:
            home = Path.home()
        except (RuntimeError, OSError, ValueError) as exc:
            raise SiteSyncError(f"cannot determine home directory: {_scrub_text(str(exc))}") from exc
        return _validate_home_path(str(home), source="Path.home()")
    return _validate_home_path(env["HOME"], source="HOME")


def _make_abs_no_resolve(path: Path, *, label: str) -> Path:
    if not isinstance(path, Path):
        raise SiteSyncError(f"{label} must be a Path; got {type(path).__name__}")
    raw = str(path)
    if not raw:
        raise SiteSyncError(f"{label} must not be empty")
    _validate_no_forbidden_unicode(raw, label=label)
    if ".." in path.parts:
        raise SiteSyncError(f"{label} must not contain '..': {_scrub_text(raw)!r}")
    if not path.is_absolute():
        return Path.cwd() / path
    return path


def _validate_subprocess_path_arg(path_str: str, *, label: str) -> None:
    _validate_no_forbidden_unicode(path_str, label=label)
    if not path_str or path_str.startswith("-"):
        raise SiteSyncError(f"refusing invalid {label} argument for subprocess: {_scrub_text(path_str)!r}")


def _split_safe_relpath(rel_path: str, *, label: str) -> tuple[str, ...]:
    if type(rel_path) is not str or not rel_path:
        raise SiteSyncError(f"{label} must be a non-empty relative path")
    _validate_no_forbidden_unicode(rel_path, label=label)
    if "\\" in rel_path or rel_path.startswith("/") or rel_path.endswith("/"):
        raise SiteSyncError(f"{label} must be a clean relative POSIX path: {_scrub_text(rel_path)!r}")
    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise SiteSyncError(f"{label} must not contain empty, '.', or '..' segments: {_scrub_text(rel_path)!r}")
    return tuple(parts)


def _validate_contract_relpath(rel_path: str, *, label: str) -> str:
    return "/".join(_split_safe_relpath(rel_path, label=label))


def _validate_generated_relative(rel_path: str, *, label: str) -> str:
    cleaned = _validate_contract_relpath(rel_path, label=label)
    if not cleaned.startswith(GENERATED_PREFIX):
        raise SiteSyncError(f"{label} must be under {GENERATED_PREFIX!r} (got {_scrub_text(cleaned)!r})")
    if cleaned == LOCKFILE_RELATIVE or cleaned.endswith("/.lockfile.yml"):
        raise SiteSyncError(f"{label} must not reference the lockfile itself: {_scrub_text(cleaned)!r}")
    return cleaned


def _open_macos_system_alias_fd(root_fd: int, part: str, path: Path, *, label: str) -> int:
    try:
        link_st = os.lstat(part, dir_fd=root_fd)
        target = os.readlink(part, dir_fd=root_fd)
    except OSError as exc:
        raise SiteSyncError(f"refusing symlink component {part!r} in {label}: {_scrub_text(str(path))}") from exc
    if (
        not stat.S_ISLNK(link_st.st_mode)
        or link_st.st_uid != 0
        or target not in {f"private/{part}", f"/private/{part}"}
    ):
        raise SiteSyncError(f"refusing symlink component {part!r} in {label}: {_scrub_text(str(path))}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    private_fd: int | None = None
    target_fd: int | None = None
    try:
        private_fd = os.open("private", dir_flags, dir_fd=root_fd)
        private_st = os.fstat(private_fd)
        if not stat.S_ISDIR(private_st.st_mode) or private_st.st_uid != 0:
            raise SiteSyncError(f"refusing untrusted /private directory in {label}: {_scrub_text(str(path))}")
        target_fd = os.open(part, dir_flags, dir_fd=private_fd)
        target_st = os.fstat(target_fd)
        if not stat.S_ISDIR(target_st.st_mode) or target_st.st_uid != 0:
            raise SiteSyncError(f"refusing untrusted /private/{part} directory in {label}: {_scrub_text(str(path))}")
        result = target_fd
        target_fd = None
        return result
    except OSError as exc:
        raise SiteSyncError(f"cannot traverse /private/{part} for {label}: {_scrub_text(str(exc))}") from exc
    finally:
        _safe_close(target_fd)
        _safe_close(private_fd)


def _open_dir_nofollow(path: Path, *, label: str) -> int:
    abs_path = _make_abs_no_resolve(path, label=label)
    parts = [part for part in abs_path.parts[1:] if part and part != "."]
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd: int | None = None
    next_fd: int | None = None
    try:
        cur_fd = os.open("/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        for idx, part in enumerate(parts):
            if part == "..":
                raise SiteSyncError(f"{label} must not contain '..': {_scrub_text(str(abs_path))!r}")
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in _SYMLINK_ERRNOS:
                    if sys.platform == "darwin" and idx == 0 and part in _MACOS_SYSTEM_ALIASES:
                        next_fd = _open_macos_system_alias_fd(cur_fd, part, abs_path, label=label)
                    else:
                        raise SiteSyncError(
                            f"refusing symlink component {part!r} in {label}: {_scrub_text(str(abs_path))}"
                        ) from exc
                else:
                    raise SiteSyncError(
                        f"cannot open directory {label} {_scrub_text(str(abs_path))}: {_scrub_text(str(exc))}"
                    ) from exc
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise SiteSyncError(f"{label} component {part!r} is not a directory: {_scrub_text(str(abs_path))}")
            _safe_close(cur_fd)
            cur_fd = next_fd
            next_fd = None
        result = cur_fd
        cur_fd = None
        return result
    except OSError as exc:
        raise SiteSyncError(
            f"cannot open directory {label} {_scrub_text(str(abs_path))}: {_scrub_text(str(exc))}"
        ) from exc
    finally:
        _safe_close(next_fd)
        _safe_close(cur_fd)


def _open_dir_nofollow_from_fd(
    base_fd: int,
    rel_path: str,
    *,
    create: bool = False,
    create_mode: int = 0o700,
    label: str,
) -> int:
    parts = _split_safe_relpath(rel_path, label=label)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd: int | None = None
    next_fd: int | None = None
    try:
        cur_fd = os.dup(base_fd)
        for part in parts:
            created_here = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                if not create:
                    raise SiteSyncError(f"directory does not exist for {label}: {_scrub_text(rel_path)}") from exc
                try:
                    os.mkdir(part, create_mode, dir_fd=cur_fd)
                    created_here = True
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as open_exc:
                    if open_exc.errno in _SYMLINK_ERRNOS:
                        raise SiteSyncError(f"refusing symlink component {part!r} in {label}") from open_exc
                    raise SiteSyncError(
                        f"cannot open created directory {part!r} for {label}: {_scrub_text(str(open_exc))}"
                    ) from open_exc
            except OSError as exc:
                if exc.errno in _SYMLINK_ERRNOS:
                    raise SiteSyncError(f"refusing symlink component {part!r} in {label}") from exc
                raise SiteSyncError(
                    f"cannot open directory component {part!r} in {label}: {_scrub_text(str(exc))}"
                ) from exc
            st = os.fstat(next_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise SiteSyncError(f"path component {part!r} in {label} is not a directory")
            if created_here:
                try:
                    os.fchmod(next_fd, create_mode)
                except OSError as exc:
                    raise SiteSyncError(
                        f"cannot set permissions on directory {part!r} in {label}: {_scrub_text(str(exc))}"
                    ) from exc
            _safe_close(cur_fd)
            cur_fd = next_fd
            next_fd = None
        result = cur_fd
        cur_fd = None
        return result
    finally:
        _safe_close(next_fd)
        _safe_close(cur_fd)


def _read_file_nofollow_from_fd(
    base_fd: int,
    rel_path: str,
    *,
    max_bytes: int,
    label: str,
) -> bytes | None:
    parts = _split_safe_relpath(rel_path, label=label)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd: int | None = None
    next_fd: int | None = None
    leaf_fd: int | None = None
    try:
        cur_fd = os.dup(base_fd)
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno in _SYMLINK_ERRNOS:
                    raise SiteSyncError(f"refusing symlink component {part!r} in {_scrub_text(label)}") from exc
                raise SiteSyncError(
                    f"cannot traverse directory component {part!r} in {_scrub_text(label)}: {_scrub_text(str(exc))}"
                ) from exc
            _safe_close(cur_fd)
            cur_fd = next_fd
            next_fd = None

        leaf = parts[-1]
        try:
            leaf_fd = os.open(leaf, file_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno in _SYMLINK_ERRNOS:
                raise SiteSyncError(f"refusing symlink in {_scrub_text(label)}") from exc
            if exc.errno == errno.EISDIR:
                raise SiteSyncError(f"{_scrub_text(label)} exists as a directory; expected a file") from exc
            raise SiteSyncError(f"cannot open {_scrub_text(label)}: {_scrub_text(str(exc))}") from exc

        st = os.fstat(leaf_fd)
        if stat.S_ISDIR(st.st_mode):
            raise SiteSyncError(f"{_scrub_text(label)} exists as a directory; expected a file")
        if not stat.S_ISREG(st.st_mode):
            raise SiteSyncError(f"{_scrub_text(label)} is not a regular file")
        if st.st_size > max_bytes:
            raise SiteSyncError(f"{_scrub_text(label)} exceeds maximum size of {max_bytes} bytes")

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (max_bytes + 1) - total
            chunk = os.read(leaf_fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise SiteSyncError(f"{_scrub_text(label)} exceeds maximum size of {max_bytes} bytes")
        return b"".join(chunks)
    finally:
        _safe_close(leaf_fd)
        _safe_close(next_fd)
        _safe_close(cur_fd)


def _write_file_atomic_from_fd(
    base_fd: int,
    rel_path: str,
    content: bytes,
    *,
    file_mode: int = 0o600,
    dir_mode: int = 0o700,
    label: str,
) -> None:
    parts = _split_safe_relpath(rel_path, label=label)
    if len(parts) > 1:
        parent_fd = _open_dir_nofollow_from_fd(
            base_fd,
            "/".join(parts[:-1]),
            create=True,
            create_mode=dir_mode,
            label=label,
        )
    else:
        parent_fd = os.dup(base_fd)

    leaf = parts[-1]
    tmp_name: str | None = None
    tmp_fd: int | None = None
    replaced = False
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        try:
            existing_st = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None:
            if stat.S_ISLNK(existing_st.st_mode):
                raise SiteSyncError(f"refusing to overwrite symlink: {_scrub_text(label)}")
            if not stat.S_ISREG(existing_st.st_mode):
                raise SiteSyncError(f"refusing to overwrite non-regular file: {_scrub_text(label)}")

        for _ in range(16):
            candidate = f".site-sync-{secrets.token_hex(8)}.tmp"
            try:
                tmp_fd = os.open(candidate, open_flags, file_mode, dir_fd=parent_fd)
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_fd is None or tmp_name is None:
            raise SiteSyncError(f"cannot allocate temporary file for {_scrub_text(label)}")

        view = memoryview(content)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError("short write returned 0 bytes")
            written += n
        os.fchmod(tmp_fd, file_mode)
        os.fsync(tmp_fd)
        fd_to_close = tmp_fd
        tmp_fd = None
        os.close(fd_to_close)

        os.replace(tmp_name, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
    finally:
        _safe_close(tmp_fd)
        if not replaced and tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        _safe_close(parent_fd)


def _unlink_nofollow_from_fd(base_fd: int, rel_path: str, *, label: str) -> None:
    parts = _split_safe_relpath(rel_path, label=label)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd: int | None = None
    next_fd: int | None = None
    try:
        cur_fd = os.dup(base_fd)
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return
            except OSError as exc:
                if exc.errno in _SYMLINK_ERRNOS:
                    raise SiteSyncError(f"refusing symlink component {part!r} in {_scrub_text(label)}") from exc
                raise SiteSyncError(
                    f"cannot traverse directory component {part!r} in {_scrub_text(label)}: {_scrub_text(str(exc))}"
                ) from exc
            _safe_close(cur_fd)
            cur_fd = next_fd
            next_fd = None

        leaf = parts[-1]
        try:
            st = os.lstat(leaf, dir_fd=cur_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise SiteSyncError(f"refusing to delete symlink: {_scrub_text(label)}")
        if not stat.S_ISREG(st.st_mode):
            raise SiteSyncError(f"refusing to delete non-regular file: {_scrub_text(label)}")
        try:
            os.unlink(leaf, dir_fd=cur_fd)
        except FileNotFoundError:
            return
        try:
            os.fsync(cur_fd)
        except OSError:
            pass
    finally:
        _safe_close(next_fd)
        _safe_close(cur_fd)


def _check_int_bounds(value: int, *, source: str) -> None:
    if value.bit_length() > _MAX_INT_BIT_LENGTH:
        raise SiteSyncError(f"integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(source)}")
    try:
        digit_count = len(str(abs(value)))
    except ValueError as exc:
        raise SiteSyncError(f"integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(source)}") from exc
    if digit_count > _MAX_INT_DIGITS:
        raise SiteSyncError(f"integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(source)}")


def _parse_bounded_json_int(raw: str) -> int:
    digits = raw.lstrip("+-").lstrip("0")
    if len(digits) > _MAX_INT_DIGITS:
        raise SiteSyncError(f"JSON integer exceeds {_MAX_INT_DIGITS}-digit limit")
    value = int(raw)
    _check_int_bounds(value, source="JSON")
    return value


def _reject_nonfinite_json(raw: str) -> NoReturn:
    raise SiteSyncError(f"non-finite JSON constant rejected: {_scrub_text(raw)!r}")


def _prescan_json_bounds(text: str, *, source: str) -> None:
    """Single-pass O(N) pre-parse check for JSON depth, node count, and int digit limit."""
    n = len(text)
    i = 0
    depth = 0
    nodes = 0
    scrubbed_source = _scrub_text(source)
    while i < n:
        ch = text[i]
        if ch == " " or ch == "\t" or ch == "\n" or ch == "\r":
            i += 1
            continue
        if ch == "{" or ch == "[":
            depth += 1
            if depth > _MAX_YAML_DEPTH:
                raise SiteSyncError(f"JSON nesting depth exceeds {_MAX_YAML_DEPTH} in {scrubbed_source}")
            nodes += 1
            if nodes > _MAX_YAML_EXPANDED_NODES:
                raise SiteSyncError(f"JSON document exceeds {_MAX_YAML_EXPANDED_NODES} nodes in {scrubbed_source}")
            i += 1
            continue
        if ch == "}" or ch == "]":
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if ch == '"':
            nodes += 1
            if nodes > _MAX_YAML_EXPANDED_NODES:
                raise SiteSyncError(f"JSON document exceeds {_MAX_YAML_EXPANDED_NODES} nodes in {scrubbed_source}")
            i += 1
            while i < n:
                cur = text[i]
                if cur == "\\":
                    i += 2
                    continue
                if cur == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > _MAX_YAML_EXPANDED_NODES:
                raise SiteSyncError(f"JSON document exceeds {_MAX_YAML_EXPANDED_NODES} nodes in {scrubbed_source}")
            if ch == "-":
                i += 1
            int_start = i
            while i < n and "0" <= text[i] <= "9":
                i += 1
            int_digits = i - int_start
            is_float = False
            if i < n and text[i] == ".":
                is_float = True
                i += 1
                while i < n and "0" <= text[i] <= "9":
                    i += 1
            if i < n and (text[i] == "e" or text[i] == "E"):
                is_float = True
                i += 1
                if i < n and (text[i] == "+" or text[i] == "-"):
                    i += 1
                while i < n and "0" <= text[i] <= "9":
                    i += 1
            if not is_float and int_digits > _MAX_INT_DIGITS:
                raise SiteSyncError(f"JSON integer exceeds {_MAX_INT_DIGITS}-digit limit in {scrubbed_source}")
            continue
        if ch == "t" or ch == "f" or ch == "n":
            nodes += 1
            if nodes > _MAX_YAML_EXPANDED_NODES:
                raise SiteSyncError(f"JSON document exceeds {_MAX_YAML_EXPANDED_NODES} nodes in {scrubbed_source}")
            i += 1
            while i < n and "a" <= text[i] <= "z":
                i += 1
            continue
        i += 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SiteSyncError(f"duplicate JSON key rejected: {_scrub_text(repr(key))}")
        result[key] = value
    return result


def _validate_parsed_structure(root: Any, *, source: str) -> None:
    stack: list[tuple[Any, int]] = [(root, 1)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        if depth > _MAX_YAML_DEPTH:
            raise SiteSyncError(f"nesting depth exceeds {_MAX_YAML_DEPTH} in {_scrub_text(source)}")
        nodes += 1
        if nodes > _MAX_YAML_EXPANDED_NODES:
            raise SiteSyncError(f"document exceeds {_MAX_YAML_EXPANDED_NODES} nodes in {_scrub_text(source)}")
        val_type = type(current)
        if val_type is bool:
            continue
        if val_type is int:
            _check_int_bounds(current, source=source)
        elif val_type is float:
            if not math.isfinite(current):
                raise SiteSyncError(f"non-finite float rejected in {_scrub_text(source)}")
        elif val_type is str:
            if _has_surrogate(current):
                raise SiteSyncError(f"surrogate character rejected in {_scrub_text(source)}")
        elif val_type is dict:
            for key, val in current.items():
                stack.append((key, depth + 1))
                stack.append((val, depth + 1))
        elif val_type in (list, tuple, set):
            for item in current:
                stack.append((item, depth + 1))


def _safe_load_json(text: str, *, source: str, max_bytes: int = _MAX_VERSION_JSON_BYTES) -> Any:
    if type(text) is not str:
        raise SiteSyncError(f"JSON {_scrub_text(source)} must be a string; got {type(text).__name__}")
    if "\x00" in text or _has_surrogate(text):
        raise SiteSyncError(f"invalid control or surrogate character in JSON {_scrub_text(source)}")
    if len(text.encode("utf-8")) > max_bytes:
        raise SiteSyncError(f"JSON {_scrub_text(source)} exceeds {max_bytes} bytes")
    _prescan_json_bounds(text, source=source)
    try:
        data = json.loads(
            text,
            parse_int=_parse_bounded_json_int,
            parse_constant=_reject_nonfinite_json,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except SiteSyncError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError, OverflowError) as exc:
        raise SiteSyncError(f"cannot parse JSON {_scrub_text(source)}: {_scrub_text(str(exc))}") from exc
    _validate_parsed_structure(data, source=source)
    return data


def _validate_yaml_node_graph(root_node: Any, *, source: str) -> None:
    sizes: dict[int, int] = {}
    heights: dict[int, int] = {}
    visiting: set[int] = set()
    stack: list[tuple[Any, bool, int]] = [(root_node, False, 1)]
    while stack:
        node, expanded, depth = stack.pop()
        if depth > _MAX_YAML_DEPTH:
            raise SiteSyncError(f"YAML nesting depth exceeds {_MAX_YAML_DEPTH} in {_scrub_text(source)}")
        node_id = id(node)
        if expanded:
            visiting.discard(node_id)
            total = 1
            max_child_height = 0
            if isinstance(node, yaml.SequenceNode):
                for child in node.value:
                    child_id = id(child)
                    total += sizes[child_id]
                    if total > _MAX_YAML_EXPANDED_NODES:
                        raise SiteSyncError(
                            f"YAML alias expansion exceeds {_MAX_YAML_EXPANDED_NODES} nodes in {_scrub_text(source)}"
                        )
                    if heights[child_id] > max_child_height:
                        max_child_height = heights[child_id]
            elif isinstance(node, yaml.MappingNode):
                for key_node, val_node in node.value:
                    for child in (key_node, val_node):
                        child_id = id(child)
                        total += sizes[child_id]
                        if total > _MAX_YAML_EXPANDED_NODES:
                            raise SiteSyncError(
                                f"YAML alias expansion exceeds {_MAX_YAML_EXPANDED_NODES} nodes in "
                                f"{_scrub_text(source)}"
                            )
                        if heights[child_id] > max_child_height:
                            max_child_height = heights[child_id]
            sizes[node_id] = total
            heights[node_id] = 1 + max_child_height
            if depth - 1 + heights[node_id] > _MAX_YAML_DEPTH:
                raise SiteSyncError(f"YAML nesting depth exceeds {_MAX_YAML_DEPTH} in {_scrub_text(source)}")
            continue
        if node_id in sizes:
            if depth - 1 + heights[node_id] > _MAX_YAML_DEPTH:
                raise SiteSyncError(f"YAML nesting depth exceeds {_MAX_YAML_DEPTH} in {_scrub_text(source)}")
            continue
        if node_id in visiting:
            raise SiteSyncError(f"YAML cyclic alias rejected in {_scrub_text(source)}")
        visiting.add(node_id)
        stack.append((node, True, depth))
        if isinstance(node, yaml.SequenceNode):
            for child in node.value:
                child_id = id(child)
                if child_id in visiting:
                    raise SiteSyncError(f"YAML cyclic alias rejected in {_scrub_text(source)}")
                if child_id not in sizes:
                    stack.append((child, False, depth + 1))
        elif isinstance(node, yaml.MappingNode):
            for key_node, val_node in node.value:
                for child in (key_node, val_node):
                    child_id = id(child)
                    if child_id in visiting:
                        raise SiteSyncError(f"YAML cyclic alias rejected in {_scrub_text(source)}")
                    if child_id not in sizes:
                        stack.append((child, False, depth + 1))


class _BoundedSafeLoader(yaml.SafeLoader):
    """PyYAML SafeLoader enforcing node, alias, depth, and integer-size bounds."""

    def __init__(self, stream: str, *, source: str) -> None:
        super().__init__(stream)
        self._source = source
        self._node_count = 0
        self._alias_count = 0
        self._depth = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        self._depth += 1
        try:
            if self._depth > _MAX_YAML_DEPTH:
                raise SiteSyncError(f"YAML nesting depth exceeds {_MAX_YAML_DEPTH} in {_scrub_text(self._source)}")
            self._node_count += 1
            if self._node_count > _MAX_YAML_NODES:
                raise SiteSyncError(f"YAML node count exceeds {_MAX_YAML_NODES} in {_scrub_text(self._source)}")
            if self.check_event(yaml.AliasEvent):
                self._alias_count += 1
                if self._alias_count > _MAX_YAML_ALIASES:
                    raise SiteSyncError(f"YAML alias count exceeds {_MAX_YAML_ALIASES} in {_scrub_text(self._source)}")
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise SiteSyncError(f"expected a YAML mapping node in {_scrub_text(self._source)}")
        seen_keys: set[Any] = set()
        seen_merge = False
        for key_node, value_node in node.value:
            if getattr(key_node, "tag", None) == "tag:yaml.org,2002:merge":
                if seen_merge:
                    raise SiteSyncError(f"duplicate YAML merge key in {_scrub_text(self._source)}")
                seen_merge = True
                if isinstance(value_node, yaml.MappingNode):
                    self.construct_object(value_node, deep=deep)
                elif isinstance(value_node, yaml.SequenceNode):
                    for subnode in value_node.value:
                        if isinstance(subnode, yaml.MappingNode):
                            self.construct_object(subnode, deep=deep)
                continue
            key = self.construct_object(key_node, deep=deep)
            key_type = type(key)
            if key_type is int:
                _check_int_bounds(key, source=self._source)
            elif key_type is float and not math.isfinite(key):
                raise SiteSyncError(f"non-finite float key rejected in {_scrub_text(self._source)}")
            elif key_type is str and _has_surrogate(key):
                raise SiteSyncError(f"surrogate character in YAML key rejected in {_scrub_text(self._source)}")
            try:
                if key in seen_keys:
                    raise SiteSyncError(
                        f"duplicate YAML mapping key {_scrub_text(repr(key))} in {_scrub_text(self._source)}"
                    )
                seen_keys.add(key)
            except TypeError as exc:
                raise SiteSyncError(f"unhashable YAML mapping key in {_scrub_text(self._source)}") from exc
        return super().construct_mapping(node, deep=deep)

    def construct_yaml_int(self, node: Any) -> int:
        raw = node.value
        if type(raw) is str:
            stripped = raw.lstrip("+-").replace("_", "")
            lowered = stripped.lower()
            if lowered.startswith("0x") and len(lowered[2:].lstrip("0")) > 3572:
                raise SiteSyncError(
                    f"YAML integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(self._source)}"
                )
            if lowered.startswith("0b") and len(lowered[2:].lstrip("0")) > _MAX_INT_BIT_LENGTH:
                raise SiteSyncError(
                    f"YAML integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(self._source)}"
                )
            if lowered.startswith("0o") and len(lowered[2:].lstrip("0")) > 4762:
                raise SiteSyncError(
                    f"YAML integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(self._source)}"
                )
            if not lowered.startswith(("0x", "0b", "0o")) and ":" not in lowered:
                digits = lowered.lstrip("0")
                if len(digits) > _MAX_INT_DIGITS:
                    raise SiteSyncError(
                        f"YAML integer exceeds {_MAX_INT_DIGITS}-digit limit in {_scrub_text(self._source)}"
                    )
        try:
            value = super().construct_yaml_int(node)
        except (ValueError, OverflowError) as exc:
            raise SiteSyncError(
                f"invalid YAML integer in {_scrub_text(self._source)}: {_scrub_text(str(exc))}"
            ) from exc
        if type(value) is int:
            _check_int_bounds(value, source=self._source)
        return value


def _safe_load_yaml(text: str, *, source: str, max_bytes: int = _MAX_YAML_BYTES) -> Any:
    if "\x00" in text or _has_surrogate(text):
        raise SiteSyncError(f"invalid control or surrogate character in YAML {_scrub_text(source)}")
    if len(text.encode("utf-8")) > max_bytes:
        raise SiteSyncError(f"YAML {_scrub_text(source)} exceeds {max_bytes} bytes")
    loader = _BoundedSafeLoader(text, source=source)
    try:
        root_node = loader.get_single_node()
        if root_node is None:
            return None
        _validate_yaml_node_graph(root_node, source=source)
        data = loader.construct_document(root_node)
    except SiteSyncError:
        raise
    except yaml.YAMLError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise SiteSyncError(f"cannot parse YAML {_scrub_text(source)}: {_scrub_text(str(exc))}") from exc
    finally:
        loader.dispose()
    _validate_parsed_structure(data, source=source)
    return data


def _read_optional_yaml_rel(
    site_fd: int,
    site_dir: Path,
    target_path: Path,
    *,
    label: str,
) -> Any | None:
    try:
        rel_path = target_path.relative_to(site_dir).as_posix()
    except ValueError as exc:
        raise SiteSyncError(
            f"{label} escapes site directory {_scrub_text(str(site_dir))}: {_scrub_text(str(target_path))}"
        ) from exc
    raw_bytes = _read_file_nofollow_from_fd(site_fd, rel_path, max_bytes=_MAX_YAML_BYTES, label=label)
    if raw_bytes is None:
        return None
    text = _decode_strict_utf8(raw_bytes, label=label)
    try:
        return _safe_load_yaml(text, source=str(target_path), max_bytes=_MAX_YAML_BYTES)
    except yaml.YAMLError:
        return None


@dataclass(frozen=True)
class ManifestEntry:
    """One product-owned generated file."""

    path: str
    template: str


@dataclass(frozen=True)
class SyncManifest:
    """Parsed product sync manifest."""

    contract_version: int
    product: str
    files: tuple[ManifestEntry, ...]

    def paths(self) -> frozenset[str]:
        return frozenset(entry.path for entry in self.files)


@dataclass(frozen=True)
class PlannedFile:
    """One planned action under generated/<product>/."""

    relative_path: str
    content: bytes | None  # None for delete
    action: ActionKind
    sha256: str | None = None  # of rendered content (None for delete)
    drift: bool = False  # true when on-disk hash != lockfile hash


@dataclass(frozen=True)
class SyncPlan:
    """Fully computed site-sync plan (no side effects until apply)."""

    destination: Path
    product_root: Path
    product_version: str
    product_commit: str
    synced: str
    files: tuple[PlannedFile, ...]
    lockfile_content: bytes
    lockfile_action: ActionKind

    @property
    def drifts(self) -> list[PlannedFile]:
        return [item for item in self.files if item.drift]

    @property
    def has_work(self) -> bool:
        if self.lockfile_action != "skip":
            return True
        return any(item.action != "skip" for item in self.files)


def _reject_nested_in_product(destination: Path, product_root: Path) -> None:
    product = product_root.resolve()
    dest = destination.resolve()
    if dest == product:
        raise SiteSyncError(
            f"destination {_scrub_text(str(dest))} is the product checkout; a private site dir "
            "must not live inside (or as) the public product tree (ADR 005)"
        )
    try:
        dest.relative_to(product)
    except ValueError:
        return
    raise SiteSyncError(
        f"destination {_scrub_text(str(dest))} is nested inside the product checkout {_scrub_text(str(product))}; "
        "a private site dir must never live inside a public product working tree (ADR 005)"
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso_utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_product_version(product_root: Path | None = None) -> str:
    """Read ``version`` from the product's version.json."""
    raw_root = _make_abs_no_resolve(product_root or REPO_ROOT, label="product root")
    root_fd = _open_dir_nofollow(raw_root, label="product root")
    try:
        raw_bytes = _read_file_nofollow_from_fd(
            root_fd,
            "version.json",
            max_bytes=_MAX_VERSION_JSON_BYTES,
            label="product version.json",
        )
    finally:
        _safe_close(root_fd)
    path = raw_root / "version.json"
    if raw_bytes is None:
        raise SiteSyncError(f"product version.json missing: {_scrub_text(str(path))}")
    text = _decode_strict_utf8(raw_bytes, label=f"product version.json {path}")
    data = _safe_load_json(text, source=str(path))
    if type(data) is not dict:
        raise SiteSyncError(f"product version.json root must be a mapping: {_scrub_text(str(path))}")
    version = data.get("version")
    if type(version) is not str or _has_forbidden_unicode(version) or not version.strip():
        raise SiteSyncError(f"product version.json missing string 'version' field: {_scrub_text(str(path))}")
    cleaned = version.strip()
    if len(cleaned) > _MAX_METADATA_CHARS:
        raise SiteSyncError(f"product version.json 'version' exceeds {_MAX_METADATA_CHARS} characters")
    return cleaned


def load_product_commit(product_root: Path | None = None) -> str:
    """Return the full git HEAD SHA of the product checkout."""
    raw_root = _make_abs_no_resolve(product_root or REPO_ROOT, label="product root")
    root_fd = _open_dir_nofollow(raw_root, label="product root")
    _safe_close(root_fd)
    root_str = str(raw_root)
    _validate_subprocess_path_arg(root_str, label="product root")
    try:
        result = subprocess.run(
            ["git", "-C", root_str, "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            close_fds=True,
            timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise SiteSyncError(f"timed out running git rev-parse in product checkout {_scrub_text(root_str)}") from exc
    except OSError as exc:
        raise SiteSyncError(
            f"cannot run git rev-parse in product checkout {_scrub_text(root_str)}: {_scrub_text(str(exc))}"
        ) from exc
    if type(result.returncode) is not int or result.returncode != 0:
        detail = _scrub_text((result.stderr or result.stdout or b"").decode("utf-8", errors="replace").strip())
        raise SiteSyncError(
            f"cannot determine product_commit (git rev-parse HEAD failed in {_scrub_text(root_str)}): {detail}"
        )
    if len(result.stdout) > _MAX_SUBPROCESS_OUTPUT_BYTES:
        raise SiteSyncError(f"git rev-parse output exceeded {_MAX_SUBPROCESS_OUTPUT_BYTES} bytes")
    commit = result.stdout.decode("utf-8", errors="replace").strip()
    if not _GIT_SHA_RE.fullmatch(commit):
        raise SiteSyncError(f"unexpected product_commit from git in {_scrub_text(root_str)}: {_scrub_text(commit)!r}")
    return commit


def load_manifest(manifest_path: Path | None = None) -> SyncManifest:
    """Load and validate the product sync manifest."""
    path = _make_abs_no_resolve(manifest_path or DEFAULT_MANIFEST_PATH, label="sync manifest")
    parent_fd = _open_dir_nofollow(path.parent, label="sync manifest directory")
    try:
        raw_bytes = _read_file_nofollow_from_fd(
            parent_fd,
            path.name,
            max_bytes=_MAX_YAML_BYTES,
            label=f"sync manifest {path}",
        )
    finally:
        _safe_close(parent_fd)
    if raw_bytes is None:
        raise SiteSyncError(f"sync manifest missing: {_scrub_text(str(path))}")
    text = _decode_strict_utf8(raw_bytes, label=f"sync manifest {path}")
    try:
        raw = _safe_load_yaml(text, source=str(path), max_bytes=_MAX_YAML_BYTES)
    except yaml.YAMLError as exc:
        raise SiteSyncError(f"cannot parse sync manifest {_scrub_text(str(path))}: {_scrub_text(str(exc))}") from exc
    if type(raw) is not dict:
        raise SiteSyncError(f"sync manifest root must be a mapping: {_scrub_text(str(path))}")

    contract_version = raw.get("contract_version")
    if not _is_exact_int(contract_version, 1):
        raise SiteSyncError(
            f"sync manifest contract_version must be integer 1 (got {_scrub_text(repr(contract_version))}): "
            f"{_scrub_text(str(path))}"
        )
    product = raw.get("product")
    if type(product) is not str or product != PRODUCT:
        raise SiteSyncError(
            f"sync manifest product must be {PRODUCT!r} (got {_scrub_text(repr(product))}): {_scrub_text(str(path))}"
        )
    files_raw = raw.get("files")
    if type(files_raw) is not list or not files_raw:
        raise SiteSyncError(f"sync manifest must list at least one file under 'files': {_scrub_text(str(path))}")

    entries: list[ManifestEntry] = []
    seen: set[str] = set()
    for index, item in enumerate(files_raw):
        if type(item) is not dict:
            raise SiteSyncError(f"sync manifest files[{index}] must be a mapping: {_scrub_text(str(path))}")
        rel_raw = item.get("path")
        template_raw = item.get("template")
        if type(rel_raw) is not str or not rel_raw.strip():
            raise SiteSyncError(
                f"sync manifest files[{index}].path must be a non-empty string: {_scrub_text(str(path))}"
            )
        if type(template_raw) is not str or not template_raw.strip():
            raise SiteSyncError(
                f"sync manifest files[{index}].template must be a non-empty string: {_scrub_text(str(path))}"
            )
        _validate_no_forbidden_unicode(rel_raw, label=f"sync manifest files[{index}].path")
        _validate_no_forbidden_unicode(template_raw, label=f"sync manifest files[{index}].template")
        rel_stripped = rel_raw.strip()
        template_stripped = template_raw.strip()
        if "\\" in rel_stripped or "\\" in template_stripped:
            raise SiteSyncError(
                f"sync manifest path must not contain backslashes: "
                f"{_scrub_text(rel_stripped)!r} / {_scrub_text(template_stripped)!r}"
            )
        rel = _validate_generated_relative(rel_stripped, label=f"sync manifest files[{index}].path")
        template = _validate_contract_relpath(template_stripped, label=f"sync manifest files[{index}].template")
        if rel in seen:
            raise SiteSyncError(f"sync manifest lists path more than once: {_scrub_text(rel)!r}")
        seen.add(rel)
        entries.append(ManifestEntry(path=rel, template=template))

    return SyncManifest(contract_version=1, product=PRODUCT, files=tuple(entries))


def resolve_site_dir(
    *,
    dir_path: str | None = None,
    product_root: Path | None = None,
    env: Mapping[str, str] | None = None,
    announcement_stream: TextIO | None = None,
) -> Path:
    """Resolve and announce the site directory selected by the shared contract."""
    raw_product = _make_abs_no_resolve(product_root or REPO_ROOT, label="product root")
    product = raw_product.resolve()
    environ: Mapping[str, str] = env if env is not None else os.environ
    _resolve_home_dir(environ)

    if dir_path is not None and type(dir_path) is not str:
        raise SiteSyncError(f"dir_path must be a string; got {type(dir_path).__name__}")
    if dir_path is not None:
        _validate_no_forbidden_unicode(dir_path, label="dir=")
    cleaned_dir = dir_path.strip() if dir_path is not None else ""

    raw_destination: Path
    if cleaned_dir:
        try:
            raw_destination = expand_user_path(cleaned_dir, environ, label="dir=")
        except SiteDiscoveryError as exc:
            raise SiteSyncError(_scrub_text(str(exc))) from exc
        if ".." in raw_destination.parts:
            raise SiteSyncError(f"dir= must not contain '..': {_scrub_text(cleaned_dir)!r}")
        if not raw_destination.is_absolute():
            raw_destination = Path.cwd() / raw_destination
        destination = raw_destination.resolve()
        source = "dir="
        private_ensured = False
    else:
        site_env_raw = environ.get("STAYTURGID_SITE_DIR", "")
        if type(site_env_raw) is not str:
            raise SiteSyncError(f"STAYTURGID_SITE_DIR must be a string; got {type(site_env_raw).__name__}")
        _validate_no_forbidden_unicode(site_env_raw, label="STAYTURGID_SITE_DIR")
        site_env = site_env_raw.strip()
        if site_env:
            try:
                raw_destination = expand_user_path(site_env, environ, label="STAYTURGID_SITE_DIR")
            except SiteDiscoveryError as exc:
                raise SiteSyncError(_scrub_text(str(exc))) from exc
            if ".." in raw_destination.parts:
                raise SiteSyncError(f"STAYTURGID_SITE_DIR must not contain '..': {_scrub_text(site_env)!r}")
            destination = raw_destination.resolve()
            source = "STAYTURGID_SITE_DIR"
            private_ensured = False
        else:
            try:
                selection = resolve_site_selection(environ)
            except SiteDiscoveryError as exc:
                raise SiteSyncError(_scrub_text(str(exc))) from exc
            raw_destination = selection.path
            destination = selection.path
            source = selection.source
            private_ensured = selection.private_dir is not None

    try:
        reject_private_companion_overlay(raw_destination, environ)
    except SiteDiscoveryError as exc:
        raise SiteSyncError(_scrub_text(str(exc))) from exc
    _reject_nested_in_product(destination, product)

    if not destination.exists():
        raise SiteSyncError(f"site directory does not exist ({source}): {_scrub_text(str(destination))}")
    if not destination.is_dir():
        raise SiteSyncError(f"site path is not a directory ({source}): {_scrub_text(str(destination))}")

    if not private_ensured:
        try:
            ensure_private_companion(environ, site_dir=destination)
        except SiteDiscoveryError as exc:
            raise SiteSyncError(_scrub_text(str(exc))) from exc

    announce_site_selection(
        SiteSelection(path=destination, source=source),
        stream=announcement_stream,
        command="site-sync",
    )
    return destination


def _load_lockfile_from_fd(site_fd: int, site_dir: Path) -> dict[str, Any] | None:
    path = site_dir / LOCKFILE_RELATIVE
    raw_bytes = _read_file_nofollow_from_fd(
        site_fd,
        LOCKFILE_RELATIVE,
        max_bytes=_MAX_YAML_BYTES,
        label=f"lockfile {path}",
    )
    if raw_bytes is None:
        return None
    text = _decode_strict_utf8(raw_bytes, label=f"lockfile {path}")
    try:
        data = _safe_load_yaml(text, source=str(path), max_bytes=_MAX_YAML_BYTES)
    except yaml.YAMLError as exc:
        raise SiteSyncError(f"cannot parse lockfile {_scrub_text(str(path))}: {_scrub_text(str(exc))}") from exc
    if data is None:
        return None
    if type(data) is not dict:
        raise SiteSyncError(f"lockfile root must be a mapping: {_scrub_text(str(path))}")
    return data


def load_lockfile(site_dir: Path) -> dict[str, Any] | None:
    """Load existing lockfile or return None if absent."""
    site_fd = _open_dir_nofollow(site_dir, label="site directory")
    try:
        return _load_lockfile_from_fd(site_fd, site_dir)
    finally:
        _safe_close(site_fd)


def lockfile_hashes(lockfile: dict[str, Any] | None) -> dict[str, str]:
    """Map relative path → sha256 from a lockfile document."""
    if not lockfile:
        return {}
    files = lockfile.get("files")
    if files is None:
        return {}
    if type(files) is not list:
        raise SiteSyncError("lockfile 'files' must be a list")
    out: dict[str, str] = {}
    for index, item in enumerate(files):
        if type(item) is not dict:
            raise SiteSyncError(f"lockfile files[{index}] must be a mapping")
        path = item.get("path")
        digest = item.get("sha256")
        if type(path) is not str or _has_forbidden_unicode(path) or not path.strip():
            raise SiteSyncError(f"lockfile files[{index}].path must be a non-empty string")
        if type(digest) is not str or _has_forbidden_unicode(digest) or not digest.strip():
            raise SiteSyncError(f"lockfile files[{index}].sha256 must be a non-empty string")
        out[path.strip()] = digest.strip().lower()
    return out


def _json_string_escape(value: object) -> str:
    """Escape ``value`` for embedding inside an existing double-quoted string
    literal in a rendered fragment (JSON, or a YAML double-quoted scalar —
    JSON's escape set is a strict subset of YAML's double-quoted escapes, so
    this is safe for both). Returns only the escaped content, without the
    surrounding quote characters, so it drops straight into templates that
    already wrap the interpolation in ``"..."``.

    Inventory-controlled values (host.name, host.device_label) are rendered
    into these fragments unescaped otherwise, which lets a crafted host name
    containing a quote inject or corrupt structure in the generated file.
    """
    if type(value) is int:
        _check_int_bounds(value, source="json_string_escape")
    try:
        text = str(value)
        if _has_surrogate(text):
            raise SiteSyncError("json_string_escape value contains surrogate characters")
        return json.dumps(text)[1:-1]
    except (ValueError, OverflowError) as exc:
        raise SiteSyncError(f"cannot JSON-escape template value: {_scrub_text(str(exc))}") from exc


def _shell_quote(value: object) -> str:
    """POSIX-shell-quote ``value`` for embedding as a single argument inside
    a rendered ``shell:`` block (e.g. OliveTin actions). Inventory-controlled
    values (host.name) are otherwise spliced unquoted into a command line,
    which lets a host name containing shell metacharacters break out of the
    intended single argument.
    """
    if type(value) is int:
        _check_int_bounds(value, source="shell_quote")
    try:
        text = str(value)
    except (ValueError, OverflowError) as exc:
        raise SiteSyncError(f"cannot shell-quote template value: {_scrub_text(str(exc))}") from exc
    _validate_no_forbidden_unicode(text, label="shell_quote value")
    return shlex.quote(text)


def _make_product_file_filter(product_root_path: Path | None):
    """Jinja filter emitting a product file verbatim, so a thin sync template
    can re-publish a product-owned source (e.g. taxonomy group_vars) into the
    site's generated tree without duplicating its content into the template.
    The product file stays the single source of truth; the site copy is
    generated + drift-checked like any other fragment. Path is confined to the
    product root."""

    base = _make_abs_no_resolve(product_root_path or REPO_ROOT, label="product root")

    def _product_file(rel_path: str) -> str:
        if type(rel_path) is not str or not rel_path.strip():
            raise SiteSyncError("product_file path must be a non-empty string")
        _validate_no_forbidden_unicode(rel_path, label="product_file path")
        if "\\" in rel_path or rel_path.startswith("/") or rel_path.endswith("/"):
            raise SiteSyncError(f"product_file path escapes product root: {_scrub_text(rel_path)!r}")
        parts = rel_path.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise SiteSyncError(f"product_file path escapes product root: {_scrub_text(rel_path)!r}")
        target = base / rel_path
        base_fd = _open_dir_nofollow(base, label="product root")
        try:
            data = _read_file_nofollow_from_fd(
                base_fd,
                rel_path,
                max_bytes=_MAX_PRODUCT_FILE_BYTES,
                label=f"product_file {rel_path}",
            )
        finally:
            _safe_close(base_fd)
        if data is not None:
            return _decode_strict_utf8(data, label=f"product_file {rel_path}")
        raise SiteSyncError(
            f"product_file source missing: {_scrub_text(rel_path)!r} (looked in {_scrub_text(str(target))})"
        )

    return _product_file


def _render_template(
    template_path: Path,
    context: dict[str, Any],
    product_root_path: Path | None = None,
    *,
    template_text: str | None = None,
) -> bytes:
    # Renders YAML/JSON/Caddy/config fragments, not HTML; HTML escaping would corrupt them.
    environment = Environment(
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        autoescape=False,
    )
    environment.filters["json_string_escape"] = _json_string_escape
    environment.filters["shell_quote"] = _shell_quote
    environment.filters["product_file"] = _make_product_file_filter(product_root_path)
    if template_text is None:
        raw_template = _make_abs_no_resolve(template_path, label="sync template")
        parent_fd = _open_dir_nofollow(raw_template.parent, label="sync template directory")
        try:
            raw_bytes = _read_file_nofollow_from_fd(
                parent_fd,
                raw_template.name,
                max_bytes=_MAX_TEMPLATE_BYTES,
                label=f"sync template {raw_template.name}",
            )
        finally:
            _safe_close(parent_fd)
        if raw_bytes is None:
            raise SiteSyncError(f"sync template missing: {_scrub_text(str(raw_template))}")
        text = _decode_strict_utf8(raw_bytes, label=f"sync template {raw_template.name}")
    else:
        text = template_text
    try:
        rendered = environment.from_string(text).render(**context)
    except SiteSyncError:
        raise
    except Exception as exc:  # StrictUndefined (e.g. unregistered port) → loud exit 1
        raise SiteSyncError(
            f"cannot render sync template {_scrub_text(template_path.name)!r}: {_scrub_text(str(exc))}"
        ) from exc
    if _has_surrogate(rendered):
        raise SiteSyncError(f"rendered sync template {_scrub_text(template_path.name)!r} contains surrogate characters")
    encoded = rendered.encode("utf-8")
    if len(encoded) > _MAX_RENDERED_BYTES:
        raise SiteSyncError(
            f"rendered sync template {_scrub_text(template_path.name)!r} exceeds {_MAX_RENDERED_BYTES} bytes"
        )
    return encoded


def _assert_rendered_content_parses(entry_path: str, content: bytes) -> None:
    """Defense in depth: a rendered fragment must parse as the format its
    extension promises. Catches template-interpolation bugs (e.g. an
    inventory value that breaks JSON/YAML structure despite escaping) before
    a broken file is written to the committed generated/ area."""
    if len(content) > _MAX_RENDERED_BYTES:
        raise SiteSyncError(f"rendered {_scrub_text(entry_path)!r} exceeds {_MAX_RENDERED_BYTES} bytes")
    text = _decode_strict_utf8(content, label=f"rendered {entry_path}")
    if entry_path.endswith(".json"):
        _safe_load_json(text, source=entry_path, max_bytes=_MAX_RENDERED_BYTES)
    elif entry_path.endswith((".yaml", ".yml")):
        try:
            _safe_load_yaml(text, source=entry_path, max_bytes=_MAX_RENDERED_BYTES)
        except yaml.YAMLError as exc:
            raise SiteSyncError(
                f"rendered {_scrub_text(entry_path)!r} is not valid YAML: {_scrub_text(str(exc))}"
            ) from exc


def _assert_projection_closed_set_text(entry_path: str, template_name: str, text: str) -> None:
    """Refuse inventory-consuming templates outside the D6 closed write set."""
    if entry_path.startswith(PROJECTION_CLOSED_PREFIXES):
        return
    if "inventory_hosts" in text:
        allowed = ", ".join(PROJECTION_CLOSED_PREFIXES)
        raise SiteSyncError(
            f"projection bug (closed write set, design §2): template {_scrub_text(template_name)!r} for "
            f"{_scrub_text(entry_path)!r} consumes inventory_hosts but renders outside the closed fragment set "
            f"({allowed}). Inventory-derived content is restricted so host edits stay reviewable."
        )


def _assert_projection_closed_set(entry_path: str, template_path: Path) -> None:
    """Refuse inventory-consuming templates outside the D6 closed write set."""
    if entry_path.startswith(PROJECTION_CLOSED_PREFIXES):
        return
    raw_template = _make_abs_no_resolve(template_path, label="sync template")
    parent_fd = _open_dir_nofollow(raw_template.parent, label="sync template directory")
    try:
        data = _read_file_nofollow_from_fd(
            parent_fd,
            raw_template.name,
            max_bytes=_MAX_TEMPLATE_BYTES,
            label=f"sync template {raw_template.name}",
        )
    finally:
        _safe_close(parent_fd)
    if data is None:
        return
    text = _decode_strict_utf8(data, label=f"sync template {raw_template.name}")
    _assert_projection_closed_set_text(entry_path, raw_template.name, text)


def _collect_inventory_hosts(doc: Any) -> list[dict[str, Any]]:
    """Flatten an Ansible-style inventory document into a list of host dicts.

    The document root maps group names (typically just ``all``) to group
    mappings; each group may carry ``hosts`` and nested ``children`` groups.
    (Pre-D6 this walked only ``children`` keys and returned [] for standard
    ``all:``-rooted inventories — every projection saw zero hosts.)
    """
    out: list[dict[str, Any]] = []
    if type(doc) is not dict:
        return out

    stack: list[tuple[Any, int]] = [(group, 1) for group in reversed(list(doc.values()))]
    seen_groups: set[int] = set()
    visited = 0
    while stack:
        group, depth = stack.pop()
        if type(group) is not dict:
            continue
        if depth > _MAX_YAML_DEPTH:
            raise SiteSyncError(f"inventory group nesting depth exceeds {_MAX_YAML_DEPTH}")
        group_id = id(group)
        if group_id in seen_groups:
            continue
        seen_groups.add(group_id)
        visited += 1
        if visited > _MAX_YAML_NODES:
            raise SiteSyncError(f"inventory group count exceeds {_MAX_YAML_NODES}")
        hosts = group.get("hosts")
        if type(hosts) is dict:
            for name, vars_raw in hosts.items():
                if type(name) is not str:
                    raise SiteSyncError("inventory host name must be a string")
                _validate_no_forbidden_unicode(name, label="inventory host name")
                entry: dict[str, Any] = {"name": name}
                if type(vars_raw) is dict:
                    for key, value in vars_raw.items():
                        if type(key) is not str:
                            raise SiteSyncError("inventory host variable key must be a string")
                        _validate_no_forbidden_unicode(key, label="inventory host variable key")
                        entry[key] = value
                out.append(entry)
        children = group.get("children")
        if type(children) is dict:
            for child in reversed(list(children.values())):
                stack.append((child, depth + 1))
    return out


def _ports_by_service(ports_doc: dict[str, Any]) -> dict[str, int]:
    """Map service name → port from hosts.* and product_defaults.* entries."""
    result: dict[str, int] = {}

    def _ingest(entries: Any) -> None:
        if type(entries) is not list:
            return
        for entry in entries:
            if type(entry) is not dict:
                continue
            service = entry.get("service")
            port = entry.get("port")
            if (
                type(service) is str
                and not _has_forbidden_unicode(service)
                and service.strip()
                and type(port) is int
                and 1 <= port <= 65535
            ):
                result[service.strip()] = port

    hosts = ports_doc.get("hosts")
    if type(hosts) is dict:
        for host_data in hosts.values():
            if type(host_data) is dict:
                _ingest(host_data.get("ports"))
    product_defaults = ports_doc.get("product_defaults")
    if type(product_defaults) is dict:
        for group_entries in product_defaults.values():
            _ingest(group_entries)
    return result


def _site_deploy_name(site_dir: Path, *, site_fd: int | None = None) -> str:
    """Use the primary checkout's name when rendering from a linked site worktree."""
    owned_fd: int | None = None
    active_fd = site_fd
    try:
        if active_fd is None:
            owned_fd = _open_dir_nofollow(site_dir, label="site directory")
            active_fd = owned_fd
        try:
            git_st = os.lstat(".git", dir_fd=active_fd)
        except FileNotFoundError:
            return site_dir.name
        except OSError as exc:
            raise SiteSyncError(
                f"cannot inspect .git in site directory {_scrub_text(str(site_dir))}: {_scrub_text(str(exc))}"
            ) from exc
        if stat.S_ISLNK(git_st.st_mode):
            raise SiteSyncError(f"refusing symlink .git in site directory: {_scrub_text(str(site_dir))}")
        if not stat.S_ISREG(git_st.st_mode):
            return site_dir.name
    finally:
        _safe_close(owned_fd)

    site_str = str(site_dir)
    _validate_subprocess_path_arg(site_str, label="site directory")
    try:
        result = subprocess.run(
            ["git", "-C", site_str, "worktree", "list", "--porcelain", "-z"],
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            close_fds=True,
            timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        raise SiteSyncError(f"timed out determining primary site checkout for {_scrub_text(site_str)}") from exc
    except OSError as exc:
        raise SiteSyncError(
            f"cannot determine primary site checkout for {_scrub_text(site_str)}: {_scrub_text(str(exc))}"
        ) from exc
    if type(result.returncode) is not int or result.returncode != 0:
        detail = _scrub_text((result.stderr or result.stdout or b"").decode("utf-8", errors="replace").strip())
        raise SiteSyncError(f"cannot determine primary site checkout for {_scrub_text(site_str)}: {detail}")
    if len(result.stdout) > _MAX_SUBPROCESS_OUTPUT_BYTES:
        raise SiteSyncError(f"git worktree output exceeded {_MAX_SUBPROCESS_OUTPUT_BYTES} bytes")
    primary = result.stdout.split(b"\0\0", 1)[0].split(b"\0")
    if b"bare" in primary:
        return site_dir.name
    if not primary or not primary[0].startswith(b"worktree "):
        raise SiteSyncError(f"unexpected git worktree output for {_scrub_text(site_str)}")
    primary_raw = os.fsdecode(primary[0].removeprefix(b"worktree "))
    _validate_no_forbidden_unicode(primary_raw, label="primary site checkout")
    primary_name = Path(primary_raw).name
    if not primary_name or primary_name in {".", ".."}:
        raise SiteSyncError(f"invalid primary site checkout name for {_scrub_text(site_str)}")
    return primary_name


def _site_render_context(
    *,
    site_deploy_name: str,
    product_version: str,
    product_commit: str,
    source_template: str,
    site_map: SiteMap,
    site_fd: int | None = None,
) -> dict[str, Any]:
    """Build template context from product identity + site registry/inventory facts.

    Always includes ``ports`` (service→port mapping) and ``inventory_hosts``
    (sorted host list). Fragments that reference an unregistered port fail via
    StrictUndefined (exit 1).
    """
    deploy_root = "${OPS_ROOT:-/Users/djbclark/ops}"
    context: dict[str, Any] = {
        "product": PRODUCT,
        "product_root": f"{deploy_root}/{PRODUCT}",
        "stayturgid_root": f"{deploy_root}/{PRODUCT}",
        "site_dir": f"{deploy_root}/{site_deploy_name}",
        "product_version": product_version,
        "product_commit": product_commit,
        "source_template": source_template,
        "inventory_path": site_map.relative_path("inventory"),
        "registry_ports_path": site_map.relative_path("registry_ports"),
        "registry_paths_path": site_map.relative_path("registry_paths"),
        "ports": {},
        "inventory_hosts": [],
        # Choice E: empty unless site has caddy_public_hostname (ZO_BASE_URI=/oo).
        "openobserve_http_prefix": "",
    }
    owned_fd: int | None = None
    active_fd = site_fd
    try:
        if active_fd is None:
            owned_fd = _open_dir_nofollow(site_map.site_dir, label="site directory")
            active_fd = owned_fd
        inventory = _read_optional_yaml_rel(
            active_fd,
            site_map.site_dir,
            site_map.path("inventory"),
            label="inventory",
        )
        if type(inventory) is dict:
            context["inventory_loaded"] = "true"
            hosts = _collect_inventory_hosts(inventory)
            # Dedupe by name (a host may appear under multiple groups); first wins.
            seen: set[str] = set()
            unique: list[dict[str, Any]] = []
            for host in hosts:
                name_raw = host.get("name", "")
                if type(name_raw) is not str:
                    continue
                _validate_no_forbidden_unicode(name_raw, label="inventory host name")
                if not name_raw or name_raw in seen:
                    continue
                label_raw = host.get("device_label")
                if type(label_raw) is str:
                    _validate_no_forbidden_unicode(label_raw, label="inventory device_label")
                seen.add(name_raw)
                unique.append(host)
            unique.sort(key=lambda item: str(item.get("name", "")))
            context["inventory_hosts"] = unique

        # Optional site facts from registry (never required for the minimal scaffold).
        ports_doc = _read_optional_yaml_rel(
            active_fd,
            site_map.site_dir,
            site_map.path("registry_ports"),
            label="registry_ports",
        )
        if type(ports_doc) is dict:
            reg_product = ports_doc.get("product")
            if type(reg_product) is str:
                _validate_no_forbidden_unicode(reg_product, label="registry product")
                context["registry_product"] = reg_product
            context["ports"] = _ports_by_service(ports_doc)

        paths_doc = _read_optional_yaml_rel(
            active_fd,
            site_map.site_dir,
            site_map.path("registry_paths"),
            label="registry_paths",
        )
        if type(paths_doc) is dict and type(paths_doc.get("prefixes")) is dict:
            # Expose as JSON string for templates that need it later; unused in C3.
            context["registry_has_paths"] = "true"

        # Choice E (D7-ROUTES-E): when the site declares a public front door, own-mode
        # OpenObserve sets ZO_BASE_URI=/oo and remaps API+health under that prefix.
        # Vector sink URIs must match (see stayturgid_sinks.yaml.j2).
        inv_path = site_map.path("inventory")
        primary_gv = inv_path.parent / "group_vars" / "all.yml"
        fallback_gv = site_map.site_dir / "inventory" / "group_vars" / "all.yml"
        gv = _read_optional_yaml_rel(
            active_fd,
            site_map.site_dir,
            primary_gv,
            label="inventory group_vars/all.yml",
        )
        if gv is None and primary_gv != fallback_gv:
            gv = _read_optional_yaml_rel(
                active_fd,
                site_map.site_dir,
                fallback_gv,
                label="inventory group_vars/all.yml",
            )
        if type(gv) is dict:
            public_hostname = gv.get("caddy_public_hostname")
            if type(public_hostname) is str:
                _validate_no_forbidden_unicode(public_hostname, label="caddy_public_hostname")
                if public_hostname.strip():
                    context["openobserve_http_prefix"] = "/oo"
    finally:
        _safe_close(owned_fd)
    return context


def build_lockfile_document(
    *,
    product_version: str,
    product_commit: str,
    synced: str,
    file_hashes: list[tuple[str, str]],
) -> dict[str, Any]:
    """Assemble the lockfile mapping (stable key order for deterministic dump)."""
    return {
        "contract_version": 1,
        "product": PRODUCT,
        "product_version": product_version,
        "product_commit": product_commit,
        "synced": synced,
        "files": [{"path": path, "sha256": digest} for path, digest in file_hashes],
    }


def dump_lockfile(document: dict[str, Any]) -> bytes:
    """Serialize lockfile YAML with a trailing newline."""
    try:
        text = yaml.safe_dump(
            document,
            default_flow_style=False,
            sort_keys=False,
            allow_unicode=True,
        )
    except (yaml.YAMLError, ValueError, RecursionError, OverflowError) as exc:
        raise SiteSyncError(f"cannot serialize lockfile YAML: {_scrub_text(str(exc))}") from exc
    if not text.endswith("\n"):
        text += "\n"
    encoded = text.encode("utf-8")
    if len(encoded) > _MAX_YAML_BYTES:
        raise SiteSyncError(f"serialized lockfile exceeds {_MAX_YAML_BYTES} bytes")
    return encoded


def build_plan(
    *,
    dir_path: str | None = None,
    product_root: Path | None = None,
    env: Mapping[str, str] | None = None,
    force_generated: bool = False,
    manifest_path: Path | None = None,
    product_version: str | None = None,
    product_commit: str | None = None,
    synced: str | None = None,
    announcement_stream: TextIO | None = None,
) -> SyncPlan:
    """Compute the full sync plan without writing anything."""
    raw_product = _make_abs_no_resolve(product_root or REPO_ROOT, label="product root")
    product_fd = _open_dir_nofollow(raw_product, label="product root")
    _safe_close(product_fd)
    product = raw_product.resolve()
    destination = resolve_site_dir(
        dir_path=dir_path,
        product_root=raw_product,
        env=env,
        announcement_stream=announcement_stream,
    )
    try:
        site_map = load_site_map(site_dir=destination, product_root=product)
    except SiteMapError as exc:
        raise SiteSyncError(_scrub_text(str(exc))) from exc

    manifest = load_manifest(manifest_path)
    version = (
        _validate_metadata_str(product_version, label="product_version")
        if product_version is not None
        else load_product_version(raw_product)
    )
    commit = (
        _validate_metadata_str(product_commit, label="product_commit")
        if product_commit is not None
        else load_product_commit(raw_product)
    )
    synced_at = _validate_metadata_str(synced, label="synced") if synced is not None else _iso_utc_now()

    site_fd = _open_dir_nofollow(destination, label="site directory")
    template_root_fd = _open_dir_nofollow(SYNC_TEMPLATE_DIR, label="sync_templates directory")
    try:
        site_deploy_name = _site_deploy_name(destination, site_fd=site_fd)
        existing_lock = _load_lockfile_from_fd(site_fd, destination)
        known_hashes = lockfile_hashes(existing_lock)

        planned: list[PlannedFile] = []
        new_hashes: list[tuple[str, str]] = []

        for entry in manifest.files:
            entry_rel = _validate_generated_relative(entry.path, label="manifest path")
            template_rel = _validate_contract_relpath(entry.template, label="sync template")
            template_path = SYNC_TEMPLATE_DIR / template_rel
            # Keep templates under sync_templates/ (no path escape).
            try:
                template_path.resolve().relative_to(SYNC_TEMPLATE_DIR.resolve())
            except ValueError as exc:
                raise SiteSyncError(
                    f"sync template escapes sync_templates/: {_scrub_text(str(template_path))}"
                ) from exc
            template_bytes = _read_file_nofollow_from_fd(
                template_root_fd,
                template_rel,
                max_bytes=_MAX_TEMPLATE_BYTES,
                label=f"sync template {template_rel}",
            )
            if template_bytes is None:
                raise SiteSyncError(
                    f"sync template missing for {_scrub_text(entry_rel)!r}: {_scrub_text(str(template_path))} "
                    f"(listed in manifest as template={_scrub_text(template_rel)!r})"
                )
            template_text = _decode_strict_utf8(template_bytes, label=f"sync template {template_rel}")

            _assert_projection_closed_set_text(entry_rel, template_path.name, template_text)
            source_template = f"control/site_contract/sync_templates/{template_rel}"
            context = _site_render_context(
                site_deploy_name=site_deploy_name,
                product_version=version,
                product_commit=commit,
                source_template=source_template,
                site_map=site_map,
                site_fd=site_fd,
            )
            content = _render_template(
                template_path, context, product_root_path=raw_product, template_text=template_text
            )
            _assert_rendered_content_parses(entry_rel, content)
            digest = _sha256_bytes(content)
            new_hashes.append((entry_rel, digest))

            target = destination / entry_rel
            # Refuse to write outside generated/<product>/ even if manifest is wrong
            # (already validated) — belt-and-suspenders path check.
            _assert_under_generated(destination, target)

            on_disk = _read_file_nofollow_from_fd(
                site_fd,
                entry_rel,
                max_bytes=_MAX_GENERATED_FILE_BYTES,
                label=entry_rel,
            )
            if on_disk is None:
                planned.append(
                    PlannedFile(
                        relative_path=entry_rel,
                        content=content,
                        action="create",
                        sha256=digest,
                    )
                )
                continue

            on_disk_hash = _sha256_bytes(on_disk)

            if on_disk == content:
                planned.append(
                    PlannedFile(
                        relative_path=entry_rel,
                        content=content,
                        action="skip",
                        sha256=digest,
                    )
                )
                continue

            lock_hash = known_hashes.get(entry_rel)
            if lock_hash is not None and on_disk_hash != lock_hash:
                # Hand-edited generated file (drift).
                planned.append(
                    PlannedFile(
                        relative_path=entry_rel,
                        content=content,
                        action="overwrite",
                        sha256=digest,
                        drift=not force_generated,
                    )
                )
                continue

            if lock_hash is None and on_disk != content:
                # File present but never locked (or lockfile missing). Treat as drift
                # so the first managed sync does not clobber a hand-placed file silently.
                planned.append(
                    PlannedFile(
                        relative_path=entry_rel,
                        content=content,
                        action="overwrite",
                        sha256=digest,
                        drift=not force_generated,
                    )
                )
                continue

            # Lock matches on-disk (managed) but product content changed → overwrite.
            planned.append(
                PlannedFile(
                    relative_path=entry_rel,
                    content=content,
                    action="overwrite",
                    sha256=digest,
                )
            )

        # Deletes: paths in the lockfile that left the product manifest.
        manifest_paths = manifest.paths()
        for locked_path in sorted(known_hashes):
            if locked_path in manifest_paths:
                continue
            if not locked_path.startswith(GENERATED_PREFIX):
                # Corrupt lockfile entry outside generated area — refuse rather than delete.
                raise SiteSyncError(f"lockfile lists path outside {GENERATED_PREFIX!r}: {_scrub_text(locked_path)!r}")
            locked_rel = _validate_generated_relative(locked_path, label="lockfile path")
            on_disk = _read_file_nofollow_from_fd(
                site_fd,
                locked_rel,
                max_bytes=_MAX_GENERATED_FILE_BYTES,
                label=locked_rel,
            )
            if on_disk is not None:
                # Same drift check the overwrite path runs above: a file that
                # left the manifest but was hand-edited since the last sync must
                # not be silently destroyed — refuse (exit 2) unless
                # --force-generated, exactly like acceptance test 3 requires for
                # overwrites.
                on_disk_hash = _sha256_bytes(on_disk)
                lock_hash = known_hashes.get(locked_path)
                drifted = lock_hash is not None and on_disk_hash != lock_hash
                planned.append(
                    PlannedFile(
                        relative_path=locked_rel,
                        content=None,
                        action="delete",
                        sha256=None,
                        drift=drifted and not force_generated,
                    )
                )
            # If already gone, nothing to do (no skip row — not in new manifest).

        content_work = any(item.action != "skip" for item in planned)
        new_hash_map = {path: digest for path, digest in new_hashes}
        existing_lock_bytes = _read_file_nofollow_from_fd(
            site_fd,
            LOCKFILE_RELATIVE,
            max_bytes=_MAX_YAML_BYTES,
            label=LOCKFILE_RELATIVE,
        )

        # Pure no-op when product identity and file hashes match the existing
        # lockfile and every content file is skip. Do not rewrite `synced` alone —
        # that would defeat idempotent second apply.
        if (
            not content_work
            and existing_lock is not None
            and existing_lock_bytes is not None
            and _is_exact_int(existing_lock.get("contract_version"), 1)
            and existing_lock.get("product") == PRODUCT
            and existing_lock.get("product_version") == version
            and existing_lock.get("product_commit") == commit
            and known_hashes == new_hash_map
        ):
            lock_bytes = existing_lock_bytes
            lock_action: ActionKind = "skip"
            preserved = existing_lock.get("synced")
            if type(preserved) is str and not _has_forbidden_unicode(preserved) and preserved.strip():
                synced_at = preserved.strip()
        else:
            lock_doc = build_lockfile_document(
                product_version=version,
                product_commit=commit,
                synced=synced_at,
                file_hashes=new_hashes,
            )
            lock_bytes = dump_lockfile(lock_doc)
            if existing_lock_bytes is not None and existing_lock_bytes == lock_bytes:
                lock_action = "skip"
            elif existing_lock_bytes is not None:
                lock_action = "overwrite"
            else:
                lock_action = "create"
    finally:
        _safe_close(template_root_fd)
        _safe_close(site_fd)

    return SyncPlan(
        destination=destination,
        product_root=product,
        product_version=version,
        product_commit=commit,
        synced=synced_at,
        files=tuple(planned),
        lockfile_content=lock_bytes,
        lockfile_action=lock_action,
    )


def _plan_olivetin_projection(plan: SyncPlan, *, home: Path | None = None):
    """Plan the OliveTin live-config merge (design §2 single-writer projection).

    Returns an ``olivetin_projection.ProjectionPlan``. Raises SiteSyncError
    (exit 1) for bad action files / missing port, ForeignLiveConfigError
    (exit 2) when the live config is not ours.
    """
    from control.site_contract.olivetin_projection import build_projection

    validated_home: Path | None = None
    if home is not None:
        if not isinstance(home, Path):
            raise SiteSyncError(f"home must be a Path; got {type(home).__name__}")
        validated_home = _validate_home_path(str(home), source="home")

    try:
        site_map = load_site_map(site_dir=plan.destination, product_root=plan.product_root)
    except SiteMapError as exc:
        raise SiteSyncError(_scrub_text(str(exc))) from exc
    ports: dict[str, int] = {}
    site_fd = _open_dir_nofollow(plan.destination, label="site directory")
    try:
        ports_doc = _read_optional_yaml_rel(
            site_fd,
            plan.destination,
            site_map.path("registry_ports"),
            label="registry_ports",
        )
    finally:
        _safe_close(site_fd)
    if type(ports_doc) is dict:
        ports = _ports_by_service(ports_doc)
    fragment = next(
        (item.content for item in plan.files if item.relative_path == OLIVETIN_FRAGMENT_RELATIVE),
        None,
    )
    return build_projection(
        site_dir=plan.destination,
        site_map=site_map,
        fragment_content=fragment,
        olivetin_port=ports.get("olivetin"),
        product_version=plan.product_version,
        product_commit=plan.product_commit,
        home=validated_home,
        exc=SiteSyncError,
        foreign_exc=ForeignLiveConfigError,
    )


def _assert_under_generated(site_dir: Path, target: Path) -> None:
    generated_root = (site_dir / f"generated/{PRODUCT}").resolve()
    resolved = target.resolve()
    try:
        resolved.relative_to(generated_root)
    except ValueError as exc:
        raise SiteSyncError(
            f"refusing path outside generated/{PRODUCT}/: {_scrub_text(str(target))} "
            f"(resolved {_scrub_text(str(resolved))})"
        ) from exc


def format_action_list(plan: SyncPlan) -> str:
    """Exact per-file action list for dry-run (includes lockfile)."""
    lines = [f"{item.action:9} {item.relative_path}" for item in plan.files]
    lines.append(f"{plan.lockfile_action:9} {LOCKFILE_RELATIVE}")
    return "\n".join(lines) + ("\n" if lines else "")


def apply_plan(plan: SyncPlan, *, force_generated: bool = False) -> None:
    """Apply planned creates/overwrites/deletes. Refuses on unresolved drift."""
    drifts = plan.drifts
    if drifts and not force_generated:
        paths = ", ".join(_scrub_text(item.relative_path) for item in drifts)
        raise SiteSyncError(
            f"refusing to modify or delete drifted generated file(s): {paths} "
            "(re-run with --force-generated to overwrite/delete inside generated/ only)",
            exit_code=EXIT_WOULD_OVERWRITE,
        )

    site_fd = _open_dir_nofollow(plan.destination, label="site directory")
    try:
        gen_fd = _open_dir_nofollow_from_fd(
            site_fd,
            f"generated/{PRODUCT}",
            create=True,
            create_mode=0o700,
            label=f"generated/{PRODUCT}",
        )
        _safe_close(gen_fd)

        for item in plan.files:
            rel_path = _validate_generated_relative(item.relative_path, label="plan file path")
            target = plan.destination / rel_path
            _assert_under_generated(plan.destination, target)
            if item.action == "skip":
                continue
            if item.action == "delete":
                _unlink_nofollow_from_fd(site_fd, rel_path, label=rel_path)
                continue
            if item.content is None:
                raise SiteSyncError(f"internal error: missing content for {_scrub_text(rel_path)}")
            _write_file_atomic_from_fd(
                site_fd,
                rel_path,
                item.content,
                file_mode=0o600,
                dir_mode=0o700,
                label=rel_path,
            )

        if plan.lockfile_action != "skip":
            lock_path = plan.destination / LOCKFILE_RELATIVE
            _assert_under_generated(plan.destination, lock_path)
            _write_file_atomic_from_fd(
                site_fd,
                LOCKFILE_RELATIVE,
                plan.lockfile_content,
                file_mode=0o600,
                dir_mode=0o700,
                label=LOCKFILE_RELATIVE,
            )
    finally:
        _safe_close(site_fd)


def _docs_markdown() -> str:
    """Self-contained Markdown for mode=docs (generic values only)."""
    manifest = load_manifest()
    # Generic RFC-5737-style ports so fragment templates StrictUndefined-render cleanly.
    docs_ports = {
        "landing": 8088,
        "fleet-dashboard": 4097,
        "opencode-web": 4096,
        "caddy-health": 8080,
        "vector-otlp-grpc": 4317,
        "vector-otlp-http": 4318,
        "vector-api": 8686,
        "openobserve-http": 5080,
        "grafana": 3000,
        "victoriametrics": 8428,
        "olivetin": 1337,
    }
    # Render each template under generic context to prove StrictUndefined + structure.
    template_root_fd = _open_dir_nofollow(SYNC_TEMPLATE_DIR, label="sync_templates directory")
    try:
        for entry in manifest.files:
            template_rel = _validate_contract_relpath(entry.template, label="sync template")
            template_bytes = _read_file_nofollow_from_fd(
                template_root_fd,
                template_rel,
                max_bytes=_MAX_TEMPLATE_BYTES,
                label=f"sync template {template_rel}",
            )
            if template_bytes is None:
                raise SiteSyncError(f"sync template missing: {_scrub_text(str(SYNC_TEMPLATE_DIR / template_rel))}")
            template_text = _decode_strict_utf8(template_bytes, label=f"sync template {template_rel}")
            template_path = SYNC_TEMPLATE_DIR / template_rel
            context: dict[str, Any] = {
                "product": PRODUCT,
                "product_root": _DOCS_PRODUCT_ROOT,
                "stayturgid_root": _DOCS_PRODUCT_ROOT,
                "site_dir": _DOCS_SITE_DIR,
                "product_version": _DOCS_PRODUCT_VERSION,
                "product_commit": _DOCS_PRODUCT_COMMIT,
                "source_template": f"control/site_contract/sync_templates/{template_rel}",
                "inventory_path": "inventory/hosts.yml",
                "registry_ports_path": "registry/ports.yml",
                "registry_paths_path": "registry/paths.yml",
                "ports": docs_ports,
                "inventory_hosts": [{"name": "example-host", "ansible_host": "192.0.2.10"}],
                "openobserve_http_prefix": "",
            }
            _render_template(template_path, context, product_root_path=None, template_text=template_text)
    finally:
        _safe_close(template_root_fd)

    example_hashes = [
        (
            entry.path,
            "0" * 64,
        )
        for entry in manifest.files
    ]
    example_lock = build_lockfile_document(
        product_version=_DOCS_PRODUCT_VERSION,
        product_commit=_DOCS_PRODUCT_COMMIT,
        synced=_DOCS_SYNCED,
        file_hashes=example_hashes,
    )

    rows: list[tuple[str, str, str]] = []
    for entry in manifest.files:
        note = (
            f"Render `control/site_contract/sync_templates/{entry.template}` with product "
            f"identity from `version.json` + `git rev-parse HEAD`, write to `{entry.path}`, "
            "and record sha256 in the lockfile."
        )
        rows.append((entry.path, "Jinja2 render", note))
    rows.append(
        (
            LOCKFILE_RELATIVE,
            "lockfile write",
            "Write YAML lockfile: contract_version, product, product_version, "
            "product_commit, synced (ISO-8601), and files[].{path,sha256}.",
        )
    )

    lines = [
        "# site-sync — manual equivalent (Site Contract v1)",
        "",
        "This document is produced by `just site-sync mode=docs`. It describes every",
        "filesystem step `site-sync` performs so an operator can reproduce generated",
        "area maintenance by hand. Values below are **generic only** (RFC 5737 /",
        "example inventory names); they are not taken from any private site overlay.",
        "",
        "## Preconditions",
        "",
        f"1. Public product checkout available (example path: `{_DOCS_PRODUCT_ROOT}`).",
        f"2. Existing site directory (example: `{_DOCS_SITE_DIR}`) not nested inside the product tree (ADR 005).",
        "3. Destination resolution: explicit `dir=`, else `STAYTURGID_SITE_DIR`, else",
        "   `$OPS_ROOT/.mysite`, else exactly one `site-*` under `$OPS_ROOT` (default",
        "   `~/ops`), excluding reserved `site-private`. The command prints the selected",
        "   directory and precedence source.",
        "4. Product identity: `version.json` → `product_version`; `git rev-parse HEAD` → `product_commit`.",
        "5. Manifest: `control/site_contract/sync_manifest.yml` lists every managed path",
        f"   under `generated/{PRODUCT}/`.",
        "",
        "## CLI",
        "",
        "```text",
        "just site-sync [dir=<path>] [mode=apply|dry-run|docs] [force-generated=1]",
        "```",
        "",
        "- `mode=apply` (default): create/overwrite/delete inside `generated/<product>/` only.",
        "- `mode=dry-run`: print per-file `create` / `overwrite` / `skip` / `delete` actions; no writes.",
        "- `mode=docs`: emit this document; no writes.",
        "- `--force-generated` / `force-generated=1`: overwrite drifted generated files (still only under generated/).",
        "- Exit codes: `0` success/no-op; `1` bad input/precondition; `2` would overwrite drifted content.",
        "- `<site-dir>/site-map.yml` is auto-discovered before defaults. Unknown keys",
        "  fail closed; C4 maps inventory and registries but performs no serverapp writes.",
        "",
        "## Sync rules (spec §4)",
        "",
        "1. Re-render every file in the product manifest from the checked-out product version.",
        "2. Before overwriting, compare on-disk sha256 to the lockfile hash. If they differ",
        "   (hand edit), stop with exit 2 and list drifted paths unless `force-generated`.",
        "3. Paths that leave the product manifest are deleted from the generated area",
        "   (listed in dry-run first).",
        "4. Site facts are read from mapped `inventory`, `registry_ports`, and `registry_paths` locations.",
        "5. Phase C4 never writes outside `generated/<product>/` (no serverapp inject mode).",
        "6. User area outside `generated/<product>/` is never touched.",
        "",
        "## Lockfile shape",
        "",
        "```yaml",
        yaml.safe_dump(example_lock, default_flow_style=False, sort_keys=False).rstrip(),
        "```",
        "",
        "(`sha256` values above are placeholders for documentation only.)",
        "",
        "## Per-file steps (current product manifest)",
        "",
        "| Destination | Action | Manual equivalent |",
        "| --- | --- | --- |",
    ]
    for relative, kind, note in rows:
        safe_note = note.replace("|", "\\|")
        lines.append(f"| `{relative}` | {kind} | {safe_note} |")

    lines.extend(
        [
            "",
            "## Drift recovery",
            "",
            "1. Prefer restoring the generated file from git history of the site repo.",
            "2. Or re-run with `force-generated=1` after reviewing the hand edit.",
            "3. Never hand-edit under `generated/<product>/` going forward.",
            "",
            "## Invariants",
            "",
            f"- Writes only under `generated/{PRODUCT}/` (including `.lockfile.yml`).",
            "- Plan-then-act: dry-run and apply share one action list; exit 2 never partial-writes.",
            "- Second apply with unchanged product content is a no-op (all `skip`).",
            "- Private site data must never nest inside the public product working tree.",
            "",
        ]
    )
    return "\n".join(lines)


def _parse_mode(value: str) -> Mode:
    if type(value) is not str:
        raise SiteSyncError(f"mode must be a string; got {type(value).__name__}")
    _validate_no_forbidden_unicode(value, label="mode")
    mode = value.strip().lower()
    if mode == "apply":
        return "apply"
    if mode == "dry-run":
        return "dry-run"
    if mode == "docs":
        return "docs"
    raise SiteSyncError(f"mode must be apply, dry-run, or docs; got {_scrub_text(value)!r}")


def _parse_bool_flag(value: str | bool | None) -> bool:
    if value is None or value is False:
        return False
    if value is True:
        return True
    if type(value) is not str:
        raise SiteSyncError(f"force-generated must be a bool or string (0/1 or true/false); got {type(value).__name__}")
    _validate_no_forbidden_unicode(value, label="force-generated")
    text = value.strip().lower()
    if text in {"", "0", "false", "no", "off"}:
        return False
    if text in {"1", "true", "yes", "on"}:
        return True
    raise SiteSyncError(f"force-generated must be 0/1 or true/false; got {_scrub_text(value)!r}")


def run_site_sync(
    *,
    dir_path: str | None = None,
    mode: str = "apply",
    force_generated: bool | str = False,
    product_root: Path | None = None,
    env: Mapping[str, str] | None = None,
    manifest_path: Path | None = None,
    product_version: str | None = None,
    product_commit: str | None = None,
    synced: str | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    home: Path | None = None,
) -> int:
    """Programmatic entry point used by tests and ``main``."""
    out: TextIO = stdout if stdout is not None else sys.stdout
    err: TextIO = stderr if stderr is not None else sys.stderr
    try:
        parsed_mode = _parse_mode(mode)
        force = _parse_bool_flag(force_generated)
        if parsed_mode == "docs":
            print(_docs_markdown(), end="", file=out)
            return EXIT_OK

        environ: Mapping[str, str] = env if env is not None else os.environ
        if home is not None:
            if not isinstance(home, Path):
                raise SiteSyncError(f"home must be a Path; got {type(home).__name__}")
            resolved_home = _validate_home_path(str(home), source="home")
        else:
            resolved_home = _resolve_home_dir(environ)

        plan = build_plan(
            dir_path=dir_path,
            product_root=product_root,
            env=environ,
            force_generated=force,
            manifest_path=manifest_path,
            product_version=product_version,
            product_commit=product_commit,
            synced=synced,
            announcement_stream=err,
        )
        action_list = format_action_list(plan)
        # Planned before any write so a foreign live config (exit 2) or bad
        # action file (exit 1) refuses without partial writes.
        projection = _plan_olivetin_projection(plan, home=resolved_home)

        if parsed_mode == "dry-run":
            print(action_list, end="", file=out)
            if projection.action != "noop":
                print(
                    f"{projection.action:9} {_scrub_text(str(projection.live_path))} (olivetin projection)",
                    file=out,
                )
            if plan.drifts and not force:
                drift_paths = ", ".join(_scrub_text(item.relative_path) for item in plan.drifts)
                print(
                    f"error: would modify or delete drifted generated file(s): {drift_paths} "
                    "(re-run with --force-generated to overwrite/delete inside generated/ only)",
                    file=err,
                )
                return EXIT_WOULD_OVERWRITE
            return EXIT_OK

        # apply
        if plan.drifts and not force:
            drift_paths = ", ".join(_scrub_text(item.relative_path) for item in plan.drifts)
            print(action_list, end="", file=out)
            print(
                f"error: refusing to modify or delete drifted generated file(s): {drift_paths} "
                "(re-run with --force-generated to overwrite/delete inside generated/ only)",
                file=err,
            )
            return EXIT_WOULD_OVERWRITE

        apply_plan(plan, force_generated=force)
        if projection.action == "overwrite":
            from control.site_contract.olivetin_projection import apply_projection

            apply_projection(projection)
            print(f"site-sync: olivetin projection: overwrite {_scrub_text(str(projection.live_path))}", file=err)
        elif projection.action == "skip":
            print(
                f"site-sync: olivetin projection: skip {_scrub_text(str(projection.live_path))} (up to date)",
                file=err,
            )
        created = sum(1 for item in plan.files if item.action == "create")
        overwritten = sum(1 for item in plan.files if item.action == "overwrite")
        skipped = sum(1 for item in plan.files if item.action == "skip")
        deleted = sum(1 for item in plan.files if item.action == "delete")
        print(
            f"site-sync: {_scrub_text(str(plan.destination))} "
            f"(created={created}, overwritten={overwritten}, skipped={skipped}, "
            f"deleted={deleted}, lockfile={plan.lockfile_action}, "
            f"product_version={_scrub_text(plan.product_version)}, "
            f"product_commit={_scrub_text(plan.product_commit[:12])})",
            file=err,
        )
        return EXIT_OK
    except SiteSyncError as exc:
        print(f"error: {_scrub_text(str(exc))}", file=err)
        return exc.exit_code
    except OSError as exc:
        print(f"error: {_scrub_text(str(exc))}", file=err)
        return EXIT_PRECONDITION


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that converts usage errors into scrubbed SiteSyncError (exit 1)."""

    def error(self, message: str) -> NoReturn:
        raise SiteSyncError(_scrub_text(message), exit_code=EXIT_PRECONDITION)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        description="Sync product-owned generated files into a stayturgid site overlay (Site Contract v1).",
    )
    parser.add_argument("--dir", dest="dir_path", default="", help="explicit site directory")
    parser.add_argument(
        "--mode",
        default="apply",
        help="apply (default), dry-run, or docs",
    )
    parser.add_argument(
        "--force-generated",
        action="store_true",
        default=False,
        help="overwrite drifted files inside generated/<product>/ only",
    )
    parser.add_argument(
        "assignments",
        nargs="*",
        help="optional KEY=VALUE assignments: dir=, mode=, force-generated=",
    )
    return parser


def _merge_assignments(
    *,
    dir_path: str,
    mode: str,
    force_generated: bool,
    assignments: Sequence[str],
) -> tuple[str, str, bool]:
    """Merge KEY=VALUE tokens (from the just wrapper) into flag values."""
    if type(dir_path) is not str:
        raise SiteSyncError(f"dir must be a string; got {type(dir_path).__name__}")
    if type(mode) is not str:
        raise SiteSyncError(f"mode must be a string; got {type(mode).__name__}")
    if type(force_generated) is not bool:
        raise SiteSyncError(f"force_generated must be a bool; got {type(force_generated).__name__}")
    _validate_no_forbidden_unicode(dir_path, label="dir")
    _validate_no_forbidden_unicode(mode, label="mode")
    allowed = {"dir", "mode", "force-generated"}
    values: dict[str, str] = {
        "dir": dir_path,
        "mode": mode,
        "force-generated": "1" if force_generated else "0",
    }
    for token in assignments:
        if type(token) is not str:
            raise SiteSyncError(f"assignment must be a string; got {type(token).__name__}")
        _validate_no_forbidden_unicode(token, label="assignment")
        if "=" not in token:
            raise SiteSyncError(
                f"unknown argument {_scrub_text(token)!r}; expected dir= / mode= / force-generated= "
                "or the matching --flag forms"
            )
        key, value = token.split("=", 1)
        if key not in allowed:
            raise SiteSyncError(
                f"unknown assignment {_scrub_text(key)!r}; expected one of: {', '.join(sorted(allowed))}"
            )
        if key in {"mode", "force-generated"} and value.strip().startswith("-"):
            raise SiteSyncError(f"invalid value for {key}: {_scrub_text(value)!r}")
        values[key] = value
    return values["dir"], values["mode"], _parse_bool_flag(values["force-generated"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        dir_path, mode, force = _merge_assignments(
            dir_path=args.dir_path,
            mode=args.mode,
            force_generated=args.force_generated,
            assignments=args.assignments,
        )
    except SiteSyncError as exc:
        print(f"error: {_scrub_text(str(exc))}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    try:
        return run_site_sync(
            dir_path=dir_path or None,
            mode=mode,
            force_generated=force,
        )
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
