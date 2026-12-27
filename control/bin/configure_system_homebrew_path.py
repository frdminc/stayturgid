#!/usr/bin/env python3
"""Configure or check the two optional system Homebrew PATH files on macOS."""

from __future__ import annotations

import argparse
import errno
import os
import secrets
import stat
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import NoReturn

_LIB_DIR = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

FILES = {
    Path("/etc/paths.d/homebrew"): "/opt/homebrew/bin\n/opt/homebrew/sbin\n",
    Path("/etc/ssh/sshd_config.d/50-stayturgid-homebrew-path.conf"): (
        "# stayturgid: expose Homebrew tools to noninteractive SSH sessions.\n"
        "# This affects command execution on the Mac, including ET's remote etterminal.\n"
        "SetEnv PATH=/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\n"
    ),
}

MAX_CONFIG_BYTES = 65536
MAX_PATH_LEN = 4096
_MAX_DIAG_LEN = 512
_FILE_MODE = 0o644
_DIR_MODE = 0o755
_TMP_MODE = 0o600
_MAX_TMP_ATTEMPTS = 32
_DARWIN_ROOT_SYMLINKS = frozenset(("etc", "tmp", "var"))

_BIDI_CHARS = frozenset(
    (
        "\u061c",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2060",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\ufeff",
    )
)


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_bidi(text: str) -> bool:
    return any(ch in _BIDI_CHARS for ch in text)


def _has_forbidden_control(text: str, allow_tabs: bool = False, allow_newlines: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20:
            if allow_tabs and code == 0x09:
                continue
            if allow_newlines and code in (0x0A, 0x0D):
                continue
            return True
        if 0x7F <= code <= 0x9F:
            return True
    return False


def sanitize_diagnostic(text: object, max_len: int | None = _MAX_DIAG_LEN) -> str:
    """Delegate diagnostic redaction and sanitization to control/lib/diag_redact.py."""
    if max_len is not None:
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("Invalid max_len: expected non-negative non-bool int")
        if max_len == 0:
            return ""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _validate_path_common(raw_path: object) -> Path:
    if not isinstance(raw_path, Path):
        raise ValueError(f"Invalid path: expected Path, got {type(raw_path).__name__}")
    raw_str = str(raw_path)
    if (
        not raw_str
        or len(raw_str) > MAX_PATH_LEN
        or _has_surrogate(raw_str)
        or _has_bidi(raw_str)
        or _has_forbidden_control(raw_str)
    ):
        raise ValueError("Invalid path: empty, oversized, or contains forbidden characters")
    if not raw_path.is_absolute():
        raise ValueError("Invalid path: must be absolute")
    if ".." in raw_path.parts:
        raise ValueError("Invalid path: traversal components are not allowed")
    return raw_path


def _validate_dir_path(raw_path: object) -> Path:
    return _validate_path_common(raw_path)


def _validate_file_path(raw_path: object) -> Path:
    path = _validate_path_common(raw_path)
    if path.parent == path or path.name in ("", ".", "..") or "/" in path.name or "\\" in path.name:
        raise ValueError("Invalid path: must refer to a file inside a parent directory")
    return path


def _validate_content(raw_content: object) -> bytes:
    if not isinstance(raw_content, str):
        raise ValueError(f"Invalid content: expected str, got {type(raw_content).__name__}")
    if _has_surrogate(raw_content):
        raise ValueError("Invalid content: contains lone surrogate characters")
    encoded = raw_content.encode("utf-8")
    if len(encoded) > MAX_CONFIG_BYTES:
        raise OSError(errno.EFBIG, "Config content exceeds maximum allowed size")
    return encoded


def _open_parent_dir_fd(parent: Path, *, create: bool = False) -> int:
    safe_parent = _validate_dir_path(parent)
    parts = safe_parent.parts[1:]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(parts):
            created = False
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                # On macOS, /etc, /tmp, and /var are SIP-protected root symlinks to private/*.
                if (
                    idx == 0
                    and sys.platform == "darwin"
                    and part in _DARWIN_ROOT_SYMLINKS
                    and exc.errno in (errno.ELOOP, errno.ENOTDIR)
                ):
                    link_st = os.lstat(part, dir_fd=cur_fd)
                    if (
                        stat.S_ISLNK(link_st.st_mode)
                        and link_st.st_uid == 0
                        and os.readlink(part, dir_fd=cur_fd) == f"private/{part}"
                    ):
                        priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                        os.close(cur_fd)
                        cur_fd = priv_fd
                        next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    else:
                        raise
                elif create and exc.errno == errno.ENOENT:
                    try:
                        os.mkdir(part, _DIR_MODE, dir_fd=cur_fd)
                        created = True
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                    if created:
                        try:
                            os.fchmod(next_fd, _DIR_MODE)
                            os.fsync(cur_fd)
                        except BaseException:
                            os.close(next_fd)
                            raise
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _check_target_not_special(dir_fd: int, name: str) -> None:
    try:
        target_st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(target_st.st_mode):
        raise OSError(errno.ELOOP, f"Refusing symlink target: {name}")
    if stat.S_ISDIR(target_st.st_mode):
        raise OSError(errno.EISDIR, f"Refusing directory target: {name}")
    if not stat.S_ISREG(target_st.st_mode):
        raise OSError(errno.EINVAL, f"Refusing non-regular target: {name}")


def _read_regular_file(path: Path) -> tuple[str, os.stat_result]:
    safe_path = _validate_file_path(path)
    dir_fd = _open_parent_dir_fd(safe_path.parent, create=False)
    try:
        fd = os.open(
            safe_path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise OSError(errno.EISDIR, f"Target is a directory: {safe_path.name}")
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Target is not a regular file: {safe_path.name}")
            if st.st_size > MAX_CONFIG_BYTES:
                raise OSError(errno.EFBIG, f"Target exceeds maximum size: {safe_path.name}")
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = MAX_CONFIG_BYTES + 1 - total
                chunk = os.read(fd, min(remaining, 8192))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_CONFIG_BYTES:
                    raise OSError(errno.EFBIG, f"Target exceeds maximum size: {safe_path.name}")
            return b"".join(chunks).decode("utf-8"), st
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _read_regular_text(path: Path) -> str:
    text, _ = _read_regular_file(path)
    return text


def _file_needs_write(path: Path, content: str) -> bool:
    try:
        existing_text, st = _read_regular_file(path)
    except FileNotFoundError:
        return True
    except (OSError, UnicodeDecodeError) as exc:
        if isinstance(exc, OSError) and exc.errno in (errno.EFBIG,):
            return True
        if isinstance(exc, UnicodeDecodeError):
            return True
        raise
    return existing_text != content or stat.S_IMODE(st.st_mode) != _FILE_MODE or st.st_uid != 0 or st.st_gid != 0


def matches() -> bool:
    for path, expected in FILES.items():
        try:
            text, st = _read_regular_file(path)
        except (OSError, ValueError, UnicodeDecodeError):
            return False
        if text != expected or (stat.S_IMODE(st.st_mode) & 0o022) != 0 or st.st_uid != 0 or st.st_gid != 0:
            return False
    return True


def _write_atomic_in_dir(dir_fd: int, name: str, encoded: bytes) -> None:
    _check_target_not_special(dir_fd, name)
    create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    tmp_name = ""
    fd = -1
    for _ in range(_MAX_TMP_ATTEMPTS):
        candidate = f".{name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, create_flags, _TMP_MODE, dir_fd=dir_fd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or not tmp_name:
        raise OSError(errno.EEXIST, f"Unable to allocate unique temporary file for {name}")
    replaced = False
    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, f"Temporary file is not a regular file: {name}")
            view = memoryview(encoded)
            written = 0
            total = len(encoded)
            while written < total:
                count = os.write(fd, view[written:])
                if count <= 0:
                    raise OSError(errno.EIO, f"Short write to temporary file for {name}")
                written += count
            os.fchown(fd, 0, 0)
            os.fchmod(fd, _FILE_MODE)
            os.fsync(fd)
        finally:
            fd_to_close = fd
            fd = -1
            os.close(fd_to_close)
        _check_target_not_special(dir_fd, name)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass


def write_atomic(path: Path, content: str) -> None:
    safe_path = _validate_file_path(path)
    encoded = _validate_content(content)
    dir_fd = _open_parent_dir_fd(safe_path.parent, create=False)
    try:
        _write_atomic_in_dir(dir_fd, safe_path.name, encoded)
    finally:
        os.close(dir_fd)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {sanitize_diagnostic(message)}\n")
        self.exit(2)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        arg_list: list[str] | None
        if argv is None:
            arg_list = None
        else:
            raw_argv: object = argv
            if isinstance(raw_argv, (str, bytes, bytearray, Mapping)) or not isinstance(raw_argv, Sequence):
                print("error: argv must be a sequence of strings", file=sys.stderr)
                return 2
            arg_list = []
            for item in raw_argv:
                if not isinstance(item, str):
                    print("error: argv elements must be strings", file=sys.stderr)
                    return 2
                arg_list.append(item)
        parser = _SafeArgumentParser(description=__doc__)
        parser.add_argument("--check", action="store_true", help="report drift without writing")
        args = parser.parse_args(arg_list)
        if args.check:
            ok = matches()
            print("system Homebrew PATH: configured" if ok else "WARNING: system Homebrew PATH absent or drifted")
            return 0 if ok else 1
        if os.geteuid() != 0:
            parser.error("must be run through sudo")
        for path, content in FILES.items():
            safe_path = _validate_file_path(path)
            _validate_content(content)
            dir_fd = _open_parent_dir_fd(safe_path.parent, create=True)
            os.close(dir_fd)
            if _file_needs_write(safe_path, content):
                write_atomic(safe_path, content)
        print("system Homebrew PATH: configured")
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        print(f"error: {sanitize_diagnostic(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
