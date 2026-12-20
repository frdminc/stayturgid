#!/usr/bin/env python3
"""Idempotent BEGIN/END marked blocks for ssh config and authorized_keys."""

from __future__ import annotations

import os
import re
import stat
import tempfile
from collections.abc import Iterable
from pathlib import Path

_MAX_FILE_BYTES = 1 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024


def _validate_marker(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} marker must be str")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{name} marker must not contain control characters")
    stripped = value.rstrip()
    if not stripped.strip():
        raise ValueError(f"{name} marker must not be empty or whitespace")
    return stripped


def _validate_path(path: object) -> Path:
    if not isinstance(path, (str, os.PathLike)):
        raise TypeError("path must be str or PathLike")
    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise TypeError("path must resolve to str")
    if not raw.strip():
        raise ValueError("path must not be empty or whitespace")
    if "\x00" in raw:
        raise ValueError("path must not contain NUL bytes")
    return Path(raw)


def _validate_text(value: object, *, allow_none: bool) -> str:
    if allow_none and value is None:
        return ""
    if not isinstance(value, str):
        msg = "text must be str or None" if allow_none else "text must be str"
        raise TypeError(msg)
    return value


def _validate_body(body: object) -> str:
    if isinstance(body, str):
        if "\x00" in body:
            raise ValueError("body must not contain NUL bytes")
        return body.strip("\n")
    if isinstance(body, (bytes, bytearray, memoryview)) or not isinstance(body, Iterable):
        raise TypeError("body must be str or Iterable[str]")
    lines: list[str] = []
    for line in body:
        if not isinstance(line, str):
            raise TypeError("body must be str or Iterable[str]")
        if "\x00" in line:
            raise ValueError("body must not contain NUL bytes")
        lines.append(line.rstrip("\n"))
    return "\n".join(lines).strip("\n")


def _validate_mode(mode: object) -> int:
    if isinstance(mode, bool) or not isinstance(mode, int) or not (0 <= mode <= 0o777):
        raise ValueError("mode must be an integer between 0o000 and 0o777")
    return mode


def replace_marked_block(
    text: str,
    *,
    begin: str,
    end: str,
    body: str | Iterable[str],
) -> tuple[str, bool]:
    """Replace or append a marked block. Returns (new_text, changed)."""
    begin_line = _validate_marker(begin, "begin")
    end_line = _validate_marker(end, "end")
    if begin_line == end_line:
        raise ValueError("begin and end markers must differ")

    existing = _validate_text(text, allow_none=True)
    body_text = _validate_body(body)
    if any(line.rstrip() in (begin_line, end_line) for line in body_text.splitlines()):
        raise ValueError("body must not contain begin or end markers")

    block = begin_line + "\n" + (body_text + "\n" if body_text else "") + end_line + "\n"

    # Match an existing line-anchored block (non-greedy, multiline).
    pattern = re.compile(
        r"^" + re.escape(begin_line) + r"\n(?:.*?\n)?" + re.escape(end_line) + r"(?:\n|$)",
        re.MULTILINE | re.DOTALL,
    )
    if pattern.search(existing):
        # Use a callable replacement so backslashes/group references in block stay literal.
        new_text = pattern.sub(lambda _match: block, existing, count=1)
        if not new_text.endswith("\n") and new_text:
            new_text += "\n"
        return new_text, new_text != existing

    base = existing
    if not base.endswith("\n"):
        base += "\n"
    if base != "\n" and not base.endswith("\n\n"):
        base += "\n"
    new_text = base + block
    if not new_text.endswith("\n"):
        new_text += "\n"
    return new_text, new_text != existing


def read_text(path: Path) -> str:
    """Read a UTF-8 regular file up to _MAX_FILE_BYTES, returning '' only if absent."""
    target = _validate_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        return ""

    chunks: list[bytes] = []
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path must be a regular file")
        if st.st_size > _MAX_FILE_BYTES:
            raise ValueError(f"file exceeds {_MAX_FILE_BYTES} bytes")
        while True:
            remaining = _MAX_FILE_BYTES - total + 1
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_FILE_BYTES:
                raise ValueError(f"file exceeds {_MAX_FILE_BYTES} bytes")
            chunks.append(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks).decode("utf-8")


def write_text_atomic(path: Path, text: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text to path with mode applied before writing."""
    target = _validate_path(path)
    validated_text = _validate_text(text, allow_none=False)
    validated_mode = _validate_mode(mode)

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    fd_owned = True
    try:
        os.fchmod(fd, validated_mode)
        fh = os.fdopen(fd, "w", encoding="utf-8")
        fd_owned = False
        with fh:
            fh.write(validated_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def ensure_marked_file(
    path: Path,
    *,
    begin: str,
    end: str,
    body: str | Iterable[str],
    mode: int = 0o600,
) -> bool:
    """Write marked block into path. Returns True if file changed."""
    old = read_text(path)
    new, changed = replace_marked_block(old, begin=begin, end=end, body=body)
    if changed:
        write_text_atomic(path, new, mode=mode)
    return changed
