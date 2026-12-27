#!/usr/bin/env python3
"""Fail closed when SITE-CONTRACT.md and literate C1 templates drift.

Entangled 2.x has no ``tangle --check`` exit code that compares disk to the
document (``entangled tangle`` exits 0 even on conflicts). This module is the
project's equivalent: load ``SITE-CONTRACT.md`` via the Entangled API, compute
expected naked-annotation content for every ``file=`` target, and compare
byte-for-byte with the checked-in templates.

Registry seeds under ``templates/registry/`` are intentionally *not* literate
(single authority: ``generate_registry_seeds``). They must still exist on disk
and are listed as known non-literate scaffold members.

Exit codes:
    0  document and literate templates match; scaffold inventory complete
    1  drift, missing files, unexpected files, or Entangled unavailable
"""

from __future__ import annotations

import argparse
import errno
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Mapping
from pathlib import Path, PosixPath, PurePath, PurePosixPath, PureWindowsPath, WindowsPath

REPO_ROOT = Path(__file__).resolve().parents[2]
_LIB_DIR = str(REPO_ROOT / "control" / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from diag_redact import REDACTED as REDACTED
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

CONTRACT_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = CONTRACT_DIR / "templates"
SITE_CONTRACT_MD = REPO_ROOT / "SITE-CONTRACT.md"
ENTANGLED_TOML = REPO_ROOT / "entangled.toml"

# Generator-owned; must exist but are not Entangled targets.
REGISTRY_SEED_RELATIVE = frozenset(
    {
        "registry/ports.yml",
        "registry/paths.yml",
    }
)

TEMPLATE_PREFIX = "control/site_contract/templates/"

MAX_CONFIG_BYTES = 256 * 1024
MAX_CONTRACT_BYTES = 2 * 1024 * 1024
MAX_TEMPLATE_BYTES = 1 * 1024 * 1024
MAX_TEMPLATE_FILES = 1024
MAX_DIR_DEPTH = 16
_READ_CHUNK_BYTES = 64 * 1024

_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_EXACT_FS_PATH_TYPES = (Path, PosixPath, WindowsPath)
_EXACT_PURE_PATH_TYPES = (Path, PosixPath, WindowsPath, PurePath, PurePosixPath, PureWindowsPath)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class EntangledCheckError(Exception):
    """Parity or inventory failure."""


class EntangledMissing(EntangledCheckError):
    """entangled-cli is not importable: an environment problem, not parity drift.

    Kept apart from parity problems so ``main`` never answers a missing
    dependency with the "edit SITE-CONTRACT.md then entangled tangle" hint,
    which sent a worker editing the document for a venv problem.
    """

    MESSAGE = "entangled-cli missing: run `just test-venv` (installs tests/python/requirements.txt)"


def _require_str(value: object, *, label: str) -> str:
    if type(value) is not str:
        raise EntangledCheckError(f"{label} must be a str")
    return value


def _find_forbidden_char(value: str) -> str | None:
    for ch in value:
        if ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES:
            return f"U+{ord(ch):04X}"
    return None


def _reject_forbidden_chars(value: str, *, label: str) -> str:
    bad = _find_forbidden_char(value)
    if bad is not None:
        raise EntangledCheckError(f"{label} contains forbidden control/format character {bad}")
    return value


def _validate_fs_path(value: object, *, label: str) -> Path:
    if type(value) not in _EXACT_FS_PATH_TYPES:
        raise EntangledCheckError(f"{label} must be a Path")
    raw = str(value)
    _reject_forbidden_chars(raw, label=label)
    return Path(raw)


def _validate_pure_path(value: object, *, label: str) -> PurePath:
    if type(value) not in _EXACT_PURE_PATH_TYPES:
        raise EntangledCheckError(f"{label} must be a Path")
    raw = str(value)
    _reject_forbidden_chars(raw, label=label)
    return PurePath(raw)


def _validate_env_path(environ: Mapping[str, str] | None = None, *, var: str = "HOME") -> Path | None:
    """Validate an environment path variable (e.g. ``HOME``) when present."""
    env: Mapping[str, str] = os.environ if environ is None else environ
    if var not in env:
        return None
    raw = env[var]
    if type(raw) is not str:
        raise EntangledCheckError(f"{var} must be a str")
    if not raw:
        raise EntangledCheckError(f"{var} must not be empty")
    _reject_forbidden_chars(raw, label=var)
    if raw != raw.strip():
        raise EntangledCheckError(f"{var} must not have leading or trailing whitespace")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise EntangledCheckError(f"{var} must be an absolute path")
    if ".." in candidate.parts:
        raise EntangledCheckError(f"{var} must not contain '..' path segments")
    return candidate


def sanitize_diagnostic(text: str) -> str:
    """Delegate diagnostic sanitization and secret redaction to control/lib/diag_redact.py.

    Preserves exact ``str`` validation and unbounded single-line output.
    """
    raw = _require_str(text, label="diagnostic text")
    return _shared_sanitize_diagnostic(raw, max_len=None, single_line=True)


def _format_error(exc: BaseException) -> str:
    return sanitize_diagnostic(str(exc))


def _is_symlink_errno(err: int | None) -> bool:
    return err in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP))


def _open_dir_nofollow(
    path: Path | None,
    *,
    label: str,
    dir_fd: int | None = None,
    name: str | None = None,
) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        if dir_fd is not None and name is not None:
            _reject_forbidden_chars(name, label=label)
            if not name or name in (".", "..") or "/" in name or "\\" in name:
                raise EntangledCheckError(f"unsafe directory entry name for {label}: {sanitize_diagnostic(name)!r}")
            fd = os.open(name, flags, dir_fd=dir_fd)
        elif path is not None:
            fd = os.open(path, flags)
        else:
            raise EntangledCheckError(f"missing directory target for {label}")
    except FileNotFoundError:
        raise
    except OSError as exc:
        if _is_symlink_errno(exc.errno):
            raise EntangledCheckError(f"refusing symlink directory for {label}") from exc
        if exc.errno == errno.ENOTDIR:
            raise EntangledCheckError(f"expected directory for {label}") from exc
        raise EntangledCheckError(f"cannot open directory {label}: {_format_error(exc)}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise EntangledCheckError(f"expected directory for {label}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_root_fd(repo_root: Path | None) -> tuple[Path, int]:
    raw_root: object = REPO_ROOT if repo_root is None else repo_root
    validated = _validate_fs_path(raw_root, label="repo_root")
    try:
        resolved = validated.resolve(strict=True)
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing repo root: {sanitize_diagnostic(str(validated))}") from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise EntangledCheckError(
            f"cannot resolve repo root {sanitize_diagnostic(str(validated))}: {_format_error(exc)}"
        ) from exc
    _reject_forbidden_chars(str(resolved), label="resolved repo_root")
    try:
        fd = _open_dir_nofollow(resolved, label=sanitize_diagnostic(str(resolved)))
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing repo root: {sanitize_diagnostic(str(resolved))}") from exc
    return resolved, fd


def _read_regular_file_at(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    label: str,
) -> tuple[bytes, os.stat_result]:
    _reject_forbidden_chars(name, label=label)
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise EntangledCheckError(f"unsafe file entry name for {label}: {sanitize_diagnostic(name)!r}")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise EntangledCheckError(f"invalid max_bytes for {label}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if _is_symlink_errno(exc.errno):
            raise EntangledCheckError(f"refusing symlink file for {label}") from exc
        raise EntangledCheckError(f"cannot open {label}: {_format_error(exc)}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EntangledCheckError(f"refusing non-regular file for {label}")
        if st.st_size > max_bytes:
            raise EntangledCheckError(f"{label} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise EntangledCheckError(f"{label} exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks), st
    except EntangledCheckError:
        raise
    except OSError as exc:
        raise EntangledCheckError(f"cannot read {label}: {_format_error(exc)}") from exc
    finally:
        os.close(fd)


def _decode_utf8_strict(data: bytes, *, label: str) -> str:
    if b"\x00" in data:
        raise EntangledCheckError(f"{label} contains a NUL byte")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EntangledCheckError(f"{label} is not valid UTF-8: {_format_error(exc)}") from exc


def _read_relative_regular_file(
    root_fd: int,
    rel_posix: str,
    *,
    max_bytes: int,
    label: str,
) -> tuple[bytes, os.stat_result]:
    parts = _validate_relative_posix(rel_posix, label=label)
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for part in parts[:-1]:
            next_fd = _open_dir_nofollow(None, dir_fd=cur_fd, name=part, label=f"{label} parent {part}")
            opened.append(next_fd)
            cur_fd = next_fd
        return _read_regular_file_at(cur_fd, parts[-1], max_bytes=max_bytes, label=label)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _validate_relative_posix(rel: str, *, label: str) -> tuple[str, ...]:
    _reject_forbidden_chars(rel, label=label)
    if not rel:
        raise EntangledCheckError(f"{label} must not be empty")
    if rel.startswith("/") or rel.endswith("/") or "\\" in rel:
        raise EntangledCheckError(f"{label} must be a normalized relative POSIX path: {sanitize_diagnostic(rel)!r}")
    if _WINDOWS_DRIVE_RE.match(rel) is not None:
        raise EntangledCheckError(f"{label} must not include a drive prefix: {sanitize_diagnostic(rel)!r}")
    parts = tuple(rel.split("/"))
    for part in parts:
        if not part or part in (".", ".."):
            raise EntangledCheckError(f"{label} contains unsafe path segment: {sanitize_diagnostic(rel)!r}")
    return parts


def _scan_templates_dir(root_fd: int) -> tuple[dict[str, str], list[str]]:
    """Safely walk ``control/site_contract/templates`` via ``dir_fd`` without following symlinks."""
    problems: list[str] = []
    on_disk: dict[str, str] = {}
    opened: list[int] = []
    try:
        cur_fd = root_fd
        for part in ("control", "site_contract", "templates"):
            try:
                next_fd = _open_dir_nofollow(None, dir_fd=cur_fd, name=part, label=f"templates path component {part}")
            except FileNotFoundError:
                return {}, [f"missing template directory: {TEMPLATE_PREFIX.rstrip('/')}"]
            except EntangledCheckError as exc:
                return {}, [_format_error(exc)]
            opened.append(next_fd)
            cur_fd = next_fd

        seen_files = 0

        def _walk(dir_fd: int, prefix: str, depth: int) -> None:
            nonlocal seen_files
            if depth > MAX_DIR_DEPTH:
                problems.append(f"template directory exceeds max depth {MAX_DIR_DEPTH}: {sanitize_diagnostic(prefix)}")
                return
            try:
                names = sorted(os.listdir(dir_fd))
            except OSError as exc:
                problems.append(f"cannot list template directory {sanitize_diagnostic(prefix)}: {_format_error(exc)}")
                return
            for name in names:
                rel = f"{prefix}{name}" if not prefix else f"{prefix}/{name}"
                bad = _find_forbidden_char(name)
                if bad is not None:
                    problems.append(f"unsafe template entry name contains {bad}: {sanitize_diagnostic(rel)}")
                    continue
                if name in (".", "..") or "/" in name or "\\" in name:
                    problems.append(f"unsafe template entry name: {sanitize_diagnostic(rel)}")
                    continue
                try:
                    entry_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError as exc:
                    problems.append(f"cannot stat template entry {sanitize_diagnostic(rel)}: {_format_error(exc)}")
                    continue
                mode = entry_st.st_mode
                if stat.S_ISLNK(mode):
                    problems.append(f"symlink not allowed in templates/: {sanitize_diagnostic(rel)}")
                    continue
                if stat.S_ISDIR(mode):
                    try:
                        sub_fd = _open_dir_nofollow(None, dir_fd=dir_fd, name=name, label=f"template dir {rel}")
                    except (FileNotFoundError, EntangledCheckError) as exc:
                        problems.append(f"unsafe template directory {sanitize_diagnostic(rel)}: {_format_error(exc)}")
                        continue
                    try:
                        _walk(sub_fd, rel, depth + 1)
                    finally:
                        os.close(sub_fd)
                    continue
                if not stat.S_ISREG(mode):
                    problems.append(f"non-regular file not allowed in templates/: {sanitize_diagnostic(rel)}")
                    continue
                seen_files += 1
                if seen_files > MAX_TEMPLATE_FILES:
                    problems.append(f"templates/ exceeds max file count {MAX_TEMPLATE_FILES}")
                    return
                try:
                    raw, _st = _read_regular_file_at(
                        dir_fd,
                        name,
                        max_bytes=MAX_TEMPLATE_BYTES,
                        label=f"template {rel}",
                    )
                    text = _decode_utf8_strict(raw, label=f"template {rel}")
                except (FileNotFoundError, EntangledCheckError) as exc:
                    problems.append(_format_error(exc))
                    continue
                on_disk[rel] = text

        _walk(cur_fd, "", 0)
        return on_disk, problems
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _require_entangled() -> None:
    try:
        from entangled.config import AnnotationMethod  # noqa: F401
        from entangled.interface import Document  # noqa: F401
        from entangled.io import TransactionMode, transaction  # noqa: F401
        from entangled.io.virtual import FileCache, VirtualFS  # noqa: F401
    except ModuleNotFoundError as exc:  # pragma: no cover - env-dependent
        raise EntangledMissing(EntangledMissing.MESSAGE) from exc


def _load_expected_from_root_fd(root: Path, root_fd: int) -> dict[str, str]:
    _require_entangled()
    from entangled.config import AnnotationMethod
    from entangled.interface import Document
    from entangled.io import TransactionMode, transaction
    from entangled.io.virtual import VirtualFS

    site_contract = root / "SITE-CONTRACT.md"
    entangled_toml = root / "entangled.toml"

    try:
        contract_raw, _contract_st = _read_regular_file_at(
            root_fd,
            "SITE-CONTRACT.md",
            max_bytes=MAX_CONTRACT_BYTES,
            label=f"literate source {site_contract}",
        )
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing literate source: {sanitize_diagnostic(str(site_contract))}") from exc
    contract_text = _decode_utf8_strict(contract_raw, label="SITE-CONTRACT.md")

    try:
        _cfg_raw, cfg_st = _read_regular_file_at(
            root_fd,
            "entangled.toml",
            max_bytes=MAX_CONFIG_BYTES,
            label=f"Entangled config {entangled_toml}",
        )
    except FileNotFoundError as exc:
        raise EntangledCheckError(f"missing Entangled config: {sanitize_diagnostic(str(entangled_toml))}") from exc
    _decode_utf8_strict(_cfg_raw, label="entangled.toml")

    # Entangled resolves config relative to process cwd. Keep cwd pinned to the
    # verified root fd for Document() construction and restore on exit.
    prev_cwd_fd: int | None = None
    prev_cwd_path: str | None = None
    has_fchdir = hasattr(os, "fchdir")
    try:
        if has_fchdir:
            prev_cwd_fd = os.open(".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            os.fchdir(root_fd)
        else:
            prev_cwd_path = os.getcwd()
            os.chdir(root)

        doc = Document()
        try:
            post_cfg_st = os.stat("entangled.toml", dir_fd=root_fd, follow_symlinks=False)
        except OSError as exc:
            raise EntangledCheckError(f"entangled.toml unavailable during load: {_format_error(exc)}") from exc
        if not stat.S_ISREG(post_cfg_st.st_mode) or (post_cfg_st.st_dev, post_cfg_st.st_ino) != (
            cfg_st.st_dev,
            cfg_st.st_ino,
        ):
            raise EntangledCheckError("entangled.toml changed during load")

        # Load input files via hardened dir_fd reads into VirtualFS so Entangled
        # never opens symlinks, FIFOs, or on-disk .entangled/ state.
        virtual_files: dict[str, str] = {}
        input_files = list(doc.input_files()) if hasattr(doc, "input_files") else [Path("SITE-CONTRACT.md")]
        for input_path in input_files:
            pure_input = _validate_pure_path(input_path, label="Entangled input file")
            rel_input = pure_input.as_posix()
            if rel_input == "SITE-CONTRACT.md":
                virtual_files[rel_input] = contract_text
                continue
            try:
                raw_input, _in_st = _read_relative_regular_file(
                    root_fd,
                    rel_input,
                    max_bytes=MAX_CONTRACT_BYTES,
                    label=f"Entangled input {rel_input}",
                )
            except FileNotFoundError as exc:
                raise EntangledCheckError(f"missing Entangled input: {sanitize_diagnostic(rel_input)}") from exc
            virtual_files[rel_input] = _decode_utf8_strict(raw_input, label=rel_input)

        if "SITE-CONTRACT.md" not in virtual_files:
            virtual_files["SITE-CONTRACT.md"] = contract_text
        fs = VirtualFS.from_dict(virtual_files)
        with transaction(TransactionMode.SHOW, fs=fs) as txn:
            doc.load(txn)
            targets = list(doc.reference_map.targets())
            if not targets:
                raise EntangledCheckError(f"{site_contract.name} defines no Entangled file= targets")
            expected: dict[str, str] = {}
            for target in targets:
                path = _validate_pure_path(target, label="Entangled target")
                text, _deps = doc.target_text(path)
                if type(text) is not str:
                    raise EntangledCheckError(
                        f"Entangled target {sanitize_diagnostic(path.as_posix())} returned non-str"
                    )
                # Match Entangled's on-disk write normalization (final newline).
                if text and not text.endswith("\n"):
                    text = text + "\n"
                elif text == "":
                    # Empty fence bodies crash Entangled on write; treat as invalid.
                    raise EntangledCheckError(
                        f"Entangled target {sanitize_diagnostic(path.as_posix())} has empty content"
                    )
                rel = _to_template_relative(path)
                if rel in expected:
                    raise EntangledCheckError(f"duplicate Entangled target for {sanitize_diagnostic(rel)}")
                expected[rel] = text
            # AnnotationMethod documents the naked requirement in entangled.toml.
            _ = AnnotationMethod.NAKED
            return expected
    finally:
        if prev_cwd_fd is not None:
            try:
                os.fchdir(prev_cwd_fd)
            finally:
                os.close(prev_cwd_fd)
        elif prev_cwd_path is not None:
            os.chdir(prev_cwd_path)


def expected_literate_contents(*, repo_root: Path | None = None) -> dict[str, str]:
    """Return relative template path -> expected text from SITE-CONTRACT.md."""
    _require_entangled()
    root, root_fd = _open_root_fd(repo_root)
    try:
        return _load_expected_from_root_fd(root, root_fd)
    finally:
        os.close(root_fd)


def _to_template_relative(path: Path | PurePath) -> str:
    pure = _validate_pure_path(path, label="Entangled target")
    posix = pure.as_posix()
    _reject_forbidden_chars(posix, label="Entangled target")
    if posix.startswith("/") or "\\" in posix or _WINDOWS_DRIVE_RE.match(posix) is not None:
        raise EntangledCheckError(
            f"Entangled target {sanitize_diagnostic(posix)!r} must be a relative path under {TEMPLATE_PREFIX}"
        )
    if posix.startswith(TEMPLATE_PREFIX):
        rel = posix[len(TEMPLATE_PREFIX) :]
    # Allow targets written relative to templates/ only if misconfigured.
    elif posix.startswith("templates/"):
        rel = posix[len("templates/") :]
    else:
        raise EntangledCheckError(
            f"Entangled target {sanitize_diagnostic(posix)!r} is outside {TEMPLATE_PREFIX} "
            "(site-contract literate scope is templates only)"
        )
    _validate_relative_posix(rel, label="Entangled template relative path")
    return rel


def _check_parity_with_count(*, repo_root: Path | None = None) -> tuple[list[str], int]:
    try:
        root, root_fd = _open_root_fd(repo_root)
    except EntangledCheckError as exc:
        return [_format_error(exc)], 0

    try:
        try:
            _raw_contract, _st_c = _read_regular_file_at(
                root_fd,
                "SITE-CONTRACT.md",
                max_bytes=MAX_CONTRACT_BYTES,
                label="SITE-CONTRACT.md",
            )
        except FileNotFoundError:
            return [f"missing {sanitize_diagnostic(str(root / 'SITE-CONTRACT.md'))}"], 0
        except EntangledCheckError as exc:
            return [_format_error(exc)], 0

        try:
            _raw_cfg, _st_cfg = _read_regular_file_at(
                root_fd,
                "entangled.toml",
                max_bytes=MAX_CONFIG_BYTES,
                label="entangled.toml",
            )
        except FileNotFoundError:
            return [f"missing {sanitize_diagnostic(str(root / 'entangled.toml'))}"], 0
        except EntangledCheckError as exc:
            return [_format_error(exc)], 0

        try:
            expected = _load_expected_from_root_fd(root, root_fd)
        except EntangledMissing:
            raise  # environment problem: main() reports it without the parity hint
        except EntangledCheckError as exc:
            return [_format_error(exc)], 0

        on_disk, problems = _scan_templates_dir(root_fd)
    finally:
        os.close(root_fd)

    # Every literate target must match on disk exactly.
    for rel, text in sorted(expected.items()):
        if rel not in on_disk:
            problems.append(f"missing tangled template: {sanitize_diagnostic(rel)}")
            continue
        if on_disk[rel] != text:
            problems.append(f"drift: {sanitize_diagnostic(rel)} (SITE-CONTRACT.md vs templates/)")

    # Scaffold inventory: every on-disk template is literate or a registry seed.
    for rel in sorted(on_disk):
        if rel in expected:
            continue
        if rel in REGISTRY_SEED_RELATIVE:
            continue
        problems.append(
            "unexpected non-literate template (not in SITE-CONTRACT.md and not a registry seed): "
            f"{sanitize_diagnostic(rel)}"
        )

    # Registry seeds must still be present (site-init depends on them).
    for rel in sorted(REGISTRY_SEED_RELATIVE):
        if rel not in on_disk:
            problems.append(f"missing generator-owned registry seed: {sanitize_diagnostic(rel)}")

    # No Entangled target may claim a registry seed path (would dual-own).
    for rel in sorted(expected):
        if rel in REGISTRY_SEED_RELATIVE:
            problems.append(
                f"registry seed {sanitize_diagnostic(rel)} must not be an Entangled target "
                "(single authority: generate_registry_seeds)"
            )

    return problems, len(expected)


def check_parity(*, repo_root: Path | None = None) -> list[str]:
    """Return a list of human-readable problems (empty means OK)."""
    problems, _literate = _check_parity_with_count(repo_root=repo_root)
    return problems


def _validate_argv(argv: list[str] | None) -> list[str] | None:
    if argv is None:
        return None
    if type(argv) is not list:
        raise EntangledCheckError("argv must be a list of str or None")
    for idx, item in enumerate(argv):
        if type(item) is not str:
            raise EntangledCheckError(f"argv[{idx}] must be a str")
        _reject_forbidden_chars(item, label=f"argv[{idx}]")
    return argv


def main(argv: list[str] | None = None) -> int:
    try:
        validated_argv = _validate_argv(argv)
        _validate_env_path(os.environ, var="HOME")
    except EntangledCheckError as exc:
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1

    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(validated_argv)

    prev_cwd = os.getcwd()
    try:
        os.chdir(REPO_ROOT)
        problems, literate = _check_parity_with_count(repo_root=REPO_ROOT)
    except EntangledCheckError as exc:  # includes EntangledMissing: no parity hint
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 1
    finally:
        try:
            os.chdir(prev_cwd)
        except OSError:
            pass

    if problems:
        print("error: site-contract Entangled parity failed:", file=sys.stderr)
        for item in problems:
            print(f"  - {sanitize_diagnostic(item)}", file=sys.stderr)
        print(
            "hint: edit SITE-CONTRACT.md then `entangled tangle --force`, "
            "or restore templates from the document; registry seeds use "
            "`python -m control.site_contract.generate_registry_seeds`",
            file=sys.stderr,
        )
        return 1

    print(
        f"site-contract Entangled parity OK "
        f"({literate} literate templates; {len(REGISTRY_SEED_RELATIVE)} registry seeds generator-owned)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
