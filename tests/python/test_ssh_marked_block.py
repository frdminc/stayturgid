"""Unit tests for control/lib/ssh_marked_block.py."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "control" / "lib"))

import ssh_marked_block as smb

BEGIN = "# BEGIN TEST-BLOCK"
END = "# END TEST-BLOCK"


class _BytesPathLike:
    def __fspath__(self) -> bytes:
        return b"nope"


def test_replace_marked_block_append_empty_and_existing():
    new_empty, changed = smb.replace_marked_block("", begin=BEGIN, end=END, body="line1")
    assert changed is True
    assert new_empty == f"\n{BEGIN}\nline1\n{END}\n"

    none_val: Any = None
    new_none, changed_none = smb.replace_marked_block(none_val, begin=BEGIN, end=END, body="line1")
    assert changed_none is True
    assert new_none == new_empty

    new_no_nl, changed_no_nl = smb.replace_marked_block("existing", begin=BEGIN, end=END, body="line1")
    assert changed_no_nl is True
    assert new_no_nl == f"existing\n\n{BEGIN}\nline1\n{END}\n"

    new_two_nl, changed_two_nl = smb.replace_marked_block("existing\n\n", begin=BEGIN, end=END, body="line1")
    assert changed_two_nl is True
    assert new_two_nl == f"existing\n\n{BEGIN}\nline1\n{END}\n"


def test_replace_marked_block_replace_empty_body_idempotence_and_trailing_newlines():
    existing = f"before\n{BEGIN}\nold\n{END}\nafter"
    updated, changed = smb.replace_marked_block(existing, begin=BEGIN, end=END, body=["a", "b\n"])
    assert changed is True
    assert updated == f"before\n{BEGIN}\na\nb\n{END}\nafter\n"

    same, changed_again = smb.replace_marked_block(updated, begin=BEGIN, end=END, body=(x for x in ("a", "b")))
    assert changed_again is False
    assert same == updated

    cleared, changed_clear = smb.replace_marked_block(updated, begin=BEGIN, end=END, body="")
    assert changed_clear is True
    assert cleared == f"before\n{BEGIN}\n{END}\nafter\n"

    refilled, changed_refill = smb.replace_marked_block(cleared, begin=BEGIN, end=END, body="\n\nnew\n\n")
    assert changed_refill is True
    assert refilled == f"before\n{BEGIN}\nnew\n{END}\nafter\n"

    eof_no_nl = f"{BEGIN}\nold\n{END}"
    eof_new, eof_changed = smb.replace_marked_block(eof_no_nl, begin=BEGIN, end=END, body="old")
    assert eof_changed is True
    assert eof_new == f"{BEGIN}\nold\n{END}\n"


def test_replace_marked_block_backreference_literal_safety():
    tricky = r"prefix \1 \g<0> \\ \n suffix"
    existing = f"top\n{BEGIN}\nold\n{END}\nbottom\n"
    updated, changed = smb.replace_marked_block(existing, begin=BEGIN, end=END, body=tricky)
    assert changed is True
    assert updated == f"top\n{BEGIN}\n{tricky}\n{END}\nbottom\n"

    again, changed_again = smb.replace_marked_block(updated, begin=BEGIN, end=END, body=tricky)
    assert changed_again is False
    assert again == updated


def test_replace_marked_block_line_anchored_matching():
    text = f"prefix {BEGIN}\nkeep\n{END} suffix\n"
    updated, changed = smb.replace_marked_block(text, begin=BEGIN, end=END, body="real")
    assert changed is True
    assert updated == f"prefix {BEGIN}\nkeep\n{END} suffix\n\n{BEGIN}\nreal\n{END}\n"

    end_suffix = f"{BEGIN}\nkeep\n{END} suffix\n"
    updated2, _ = smb.replace_marked_block(end_suffix, begin=BEGIN, end=END, body="real")
    assert updated2.startswith(end_suffix)
    assert updated2.endswith(f"{BEGIN}\nreal\n{END}\n")

    begin_prefix = f"x {BEGIN}\nkeep\n{END}\n"
    updated3, _ = smb.replace_marked_block(begin_prefix, begin=BEGIN, end=END, body="real")
    assert updated3.startswith(begin_prefix)
    assert updated3.endswith(f"{BEGIN}\nreal\n{END}\n")


def test_replace_marked_block_repeated_unclosed_begin_is_linear():
    text = f"{BEGIN}\n" * 5000
    t0 = time.perf_counter()
    updated, changed = smb.replace_marked_block(text, begin=BEGIN, end=END, body="real")
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5
    assert changed is True
    assert updated == f"{text}\n{BEGIN}\nreal\n{END}\n"


def test_replace_marked_block_repeated_begin_matches_first_to_first_end():
    text = f"before\n{BEGIN}\nfirst\n{BEGIN}\nsecond\n{END}\nafter\n{BEGIN}\nother\n{END}\n"
    updated, changed = smb.replace_marked_block(text, begin=BEGIN, end=END, body="real")
    assert changed is True
    assert updated == f"before\n{BEGIN}\nreal\n{END}\nafter\n{BEGIN}\nother\n{END}\n"


def test_replace_marked_block_empty_block_with_and_without_trailing_newline():
    with_nl = f"{BEGIN}\n{END}\n"
    updated, changed = smb.replace_marked_block(with_nl, begin=BEGIN, end=END, body="new")
    assert changed is True
    assert updated == f"{BEGIN}\nnew\n{END}\n"

    same, changed_same = smb.replace_marked_block(with_nl, begin=BEGIN, end=END, body="")
    assert changed_same is False
    assert same == with_nl

    without_nl = f"{BEGIN}\n{END}"
    updated_eof, changed_eof = smb.replace_marked_block(without_nl, begin=BEGIN, end=END, body="new")
    assert changed_eof is True
    assert updated_eof == f"{BEGIN}\nnew\n{END}\n"

    same_eof, changed_same_eof = smb.replace_marked_block(without_nl, begin=BEGIN, end=END, body="")
    assert changed_same_eof is True
    assert same_eof == f"{BEGIN}\n{END}\n"


def test_replace_marked_block_non_exact_begin_and_crlf_preserved():
    for non_exact in (
        f"{BEGIN} \nkeep\n{END}\n",
        f"prefix {BEGIN}\nkeep\n{END}\n",
        f"prefix\r{BEGIN}\nkeep\n{END}\n",
    ):
        updated, changed = smb.replace_marked_block(non_exact, begin=BEGIN, end=END, body="real")
        assert changed is True
        assert updated == f"{non_exact}\n{BEGIN}\nreal\n{END}\n"

    crlf_outside = f"top\r\n{BEGIN}\nold\n{END}\nbottom\r\n"
    updated_crlf, changed_crlf = smb.replace_marked_block(crlf_outside, begin=BEGIN, end=END, body="real")
    assert changed_crlf is True
    assert updated_crlf == f"top\r\n{BEGIN}\nreal\n{END}\nbottom\r\n"


@pytest.mark.parametrize("bad", [None, 123, b"# BEGIN"])
def test_replace_marked_block_rejects_non_str_markers(bad: Any):
    with pytest.raises(TypeError):
        smb.replace_marked_block("", begin=bad, end=END, body="ok")
    with pytest.raises(TypeError):
        smb.replace_marked_block("", begin=BEGIN, end=bad, body="ok")


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "bad\nline",
        "bad\rline",
        "bad\tline",
        "bad\x00line",
        "bad\x1fline",
        "bad\x7fline",
    ],
)
def test_replace_marked_block_rejects_invalid_markers(bad: str):
    with pytest.raises(ValueError):
        smb.replace_marked_block("", begin=bad, end=END, body="ok")
    with pytest.raises(ValueError):
        smb.replace_marked_block("", begin=BEGIN, end=bad, body="ok")


def test_replace_marked_block_rejects_identical_markers():
    with pytest.raises(ValueError, match="differ"):
        smb.replace_marked_block("", begin=BEGIN, end=f"{BEGIN}  ", body="ok")


@pytest.mark.parametrize("bad_text", [123, b"bytes", ["line"]])
def test_replace_marked_block_rejects_invalid_text(bad_text: Any):
    with pytest.raises(TypeError):
        smb.replace_marked_block(bad_text, begin=BEGIN, end=END, body="ok")


@pytest.mark.parametrize(
    "bad_body",
    [
        b"bytes",
        bytearray(b"bytes"),
        memoryview(b"bytes"),
        123,
        None,
        ["ok", 42],
        ["ok", b"bytes"],
        {"k": "v"},
    ],
)
def test_replace_marked_block_rejects_invalid_body_types(bad_body: Any):
    with pytest.raises(TypeError):
        smb.replace_marked_block("", begin=BEGIN, end=END, body=bad_body)


@pytest.mark.parametrize("bad_body", ["ok\x00bad", ["ok", "bad\x00"]])
def test_replace_marked_block_rejects_nul_in_body(bad_body: str | list[str]):
    with pytest.raises(ValueError, match="NUL"):
        smb.replace_marked_block("", begin=BEGIN, end=END, body=bad_body)


@pytest.mark.parametrize(
    "spoof_body",
    [
        BEGIN,
        f"ok\n{END}\nmore",
        f"ok\n{END}   \nmore",
        f"ok\r\n{BEGIN}\r\nmore",
        ["ok", f"line\n{END}"],
        [f"{BEGIN}  "],
    ],
)
def test_replace_marked_block_rejects_marker_spoofing_in_body(spoof_body: str | list[str]):
    with pytest.raises(ValueError, match="markers"):
        smb.replace_marked_block("", begin=BEGIN, end=END, body=spoof_body)


def test_replace_marked_block_allows_marker_substring_in_body_line():
    body = f"# mentions {BEGIN} and {END} inline"
    result, changed = smb.replace_marked_block("", begin=BEGIN, end=END, body=body)
    assert changed is True
    assert f"\n{body}\n{END}\n" in result


def test_read_text_missing_and_valid_and_exact_limit(tmp_path: Path):
    missing = tmp_path / "does_not_exist"
    assert smb.read_text(missing) == ""

    exact = tmp_path / "exact"
    payload = "a" * smb._MAX_FILE_BYTES
    exact.write_text(payload, encoding="utf-8")
    assert smb.read_text(exact) == payload


def test_read_text_fails_closed_on_permission_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "secret"
    target.write_text("keep-me\n", encoding="utf-8")

    def deny(_path: Path, _flags: int) -> int:
        raise PermissionError("denied")

    monkeypatch.setattr(smb.os, "open", deny)
    with pytest.raises(PermissionError):
        smb.read_text(target)


def test_read_text_fails_closed_on_is_a_directory_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(ValueError, match="regular file"):
        smb.read_text(tmp_path)

    def raise_isdir(_path: Path, _flags: int) -> int:
        raise IsADirectoryError("is a directory")

    monkeypatch.setattr(smb.os, "open", raise_isdir)
    with pytest.raises(IsADirectoryError):
        smb.read_text(tmp_path)


def test_read_text_fails_closed_on_fifo(tmp_path: Path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        smb.read_text(fifo)


def test_read_text_fails_closed_on_oversized_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    big = tmp_path / "big"
    big.write_bytes(b"a" * (smb._MAX_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        smb.read_text(big)

    # Also fail closed if the file grows after fstat reported a smaller size.
    real_fstat = os.fstat

    class _FakeStat:
        st_mode = stat.S_IFREG | 0o600
        st_size = 1

    monkeypatch.setattr(smb.os, "fstat", lambda fd: _FakeStat() if fd >= 0 else real_fstat(fd))
    with pytest.raises(ValueError, match="exceeds"):
        smb.read_text(big)


def test_read_text_fails_closed_on_non_utf8(tmp_path: Path):
    bad = tmp_path / "bad_utf8"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        smb.read_text(bad)


@pytest.mark.parametrize("bad_path", ["", "   ", "foo\x00bar", Path("foo\x00bar")])
def test_read_text_and_write_reject_invalid_str_paths(bad_path: Any):
    with pytest.raises(ValueError):
        smb.read_text(bad_path)
    with pytest.raises(ValueError):
        smb.write_text_atomic(bad_path, "x")


@pytest.mark.parametrize("bad_path", [b"foo", _BytesPathLike(), 123, None])
def test_read_text_and_write_reject_non_str_paths(bad_path: Any):
    with pytest.raises(TypeError):
        smb.read_text(bad_path)
    with pytest.raises(TypeError):
        smb.write_text_atomic(bad_path, "x")


def test_write_text_atomic_uses_unique_temp_fchmod_before_write_and_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    target = tmp_path / "nested" / "authorized_keys"
    events: list[tuple[str, Any]] = []

    real_mkstemp = tempfile.mkstemp
    real_fchmod = os.fchmod
    real_fdopen = os.fdopen
    real_fsync = os.fsync
    real_replace = os.replace
    created_tmp: list[str] = []

    def spy_mkstemp(*, dir: Any = None, prefix: Any = None) -> tuple[int, str]:
        assert dir == target.parent
        assert prefix == f".{target.name}."
        fd, name = real_mkstemp(dir=dir, prefix=prefix)
        created_tmp.append(name)
        events.append(("mkstemp", Path(name).name))
        return fd, name

    def spy_fchmod(fd: int, mode: int) -> None:
        events.append(("fchmod", mode))
        real_fchmod(fd, mode)

    def spy_fdopen(fd: int, mode: str, *args: Any, **kwargs: Any) -> Any:
        fh = real_fdopen(fd, mode, *args, **kwargs)
        real_write = fh.write

        def spy_write(data: str) -> int:
            events.append(("write", data))
            return real_write(data)

        setattr(fh, "write", spy_write)
        return fh

    def spy_fsync(fd: int) -> None:
        events.append(("fsync", None))
        real_fsync(fd)

    def spy_replace(src: Any, dst: Any) -> None:
        events.append(("replace", Path(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(smb.tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(smb.os, "fchmod", spy_fchmod)
    monkeypatch.setattr(smb.os, "fdopen", spy_fdopen)
    monkeypatch.setattr(smb.os, "fsync", spy_fsync)
    monkeypatch.setattr(smb.os, "replace", spy_replace)

    smb.write_text_atomic(target, "hello\n", mode=0o400)

    assert target.read_text(encoding="utf-8") == "hello\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o400
    assert [name for name, _ in events] == ["mkstemp", "fchmod", "write", "fsync", "replace"]
    assert events[1] == ("fchmod", 0o400)
    assert created_tmp and not Path(created_tmp[0]).exists()
    assert not target.with_suffix(target.suffix + ".tmp").exists()


def test_write_text_atomic_preserves_original_error_when_unlink_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "file"
    closed_fds: list[int] = []
    real_close = os.close

    def spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fsync(_fd: int) -> None:
        raise RuntimeError("fsync boom")

    def fail_unlink(_path: Any) -> None:
        raise OSError("unlink boom")

    monkeypatch.setattr(smb.os, "close", spy_close)
    monkeypatch.setattr(smb.os, "fsync", fail_fsync)
    monkeypatch.setattr(smb.os, "unlink", fail_unlink)

    with pytest.raises(RuntimeError, match="fsync boom"):
        smb.write_text_atomic(target, "data\n")

    assert not target.exists()
    assert len(closed_fds) == 0


def test_write_text_atomic_closes_fd_when_fchmod_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "file"
    closed_fds: list[int] = []
    unlinked: list[str] = []
    real_close = os.close
    real_unlink = os.unlink

    def spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fchmod(_fd: int, _mode: int) -> None:
        raise PermissionError("fchmod boom")

    def spy_unlink(path: Any) -> None:
        unlinked.append(str(path))
        real_unlink(path)

    monkeypatch.setattr(smb.os, "close", spy_close)
    monkeypatch.setattr(smb.os, "fchmod", fail_fchmod)
    monkeypatch.setattr(smb.os, "unlink", spy_unlink)

    with pytest.raises(PermissionError, match="fchmod boom"):
        smb.write_text_atomic(target, "data\n")

    assert len(closed_fds) == 1
    assert len(unlinked) == 1
    assert not Path(unlinked[0]).exists()


def test_write_text_atomic_closes_fd_when_fdopen_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "file"
    closed_fds: list[int] = []
    unlinked: list[str] = []
    real_close = os.close
    real_unlink = os.unlink

    def spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_fdopen(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("fdopen boom")

    def spy_unlink(path: Any) -> None:
        unlinked.append(str(path))
        real_unlink(path)

    monkeypatch.setattr(smb.os, "close", spy_close)
    monkeypatch.setattr(smb.os, "fdopen", fail_fdopen)
    monkeypatch.setattr(smb.os, "unlink", spy_unlink)

    with pytest.raises(OSError, match="fdopen boom"):
        smb.write_text_atomic(target, "data\n")

    assert len(closed_fds) == 1
    assert len(unlinked) == 1
    assert not Path(unlinked[0]).exists()


def test_write_text_atomic_unlinks_without_double_close_when_replace_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    target = tmp_path / "file"
    closed_fds: list[int] = []
    unlinked: list[str] = []
    real_close = os.close
    real_unlink = os.unlink

    def spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def fail_replace(_src: Any, _dst: Any) -> None:
        raise OSError("replace boom")

    def spy_unlink(path: Any) -> None:
        unlinked.append(str(path))
        real_unlink(path)

    monkeypatch.setattr(smb.os, "close", spy_close)
    monkeypatch.setattr(smb.os, "replace", fail_replace)
    monkeypatch.setattr(smb.os, "unlink", spy_unlink)

    with pytest.raises(OSError, match="replace boom"):
        smb.write_text_atomic(target, "data\n")

    assert len(closed_fds) == 0
    assert len(unlinked) == 1
    assert not Path(unlinked[0]).exists()


@pytest.mark.parametrize("bad_mode", [-1, 0o1000, True, False, "0600", 0.5])
def test_write_text_atomic_rejects_bad_mode(tmp_path: Path, bad_mode: Any):
    target = tmp_path / "should_not_create" / "file"
    with pytest.raises(ValueError, match="mode"):
        smb.write_text_atomic(target, "data\n", mode=bad_mode)
    assert not target.parent.exists()


@pytest.mark.parametrize("bad_text", [None, b"bytes", 123])
def test_write_text_atomic_rejects_bad_text(tmp_path: Path, bad_text: Any):
    target = tmp_path / "should_not_create" / "file"
    with pytest.raises(TypeError, match="text"):
        smb.write_text_atomic(target, bad_text)
    assert not target.parent.exists()


def test_ensure_marked_file_does_not_overwrite_on_read_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ak = tmp_path / "authorized_keys"
    raw_bytes = b"ssh-ed25519 AAAAexisting\n\xff"
    ak.write_bytes(raw_bytes)

    with pytest.raises(UnicodeDecodeError):
        smb.ensure_marked_file(ak, begin=BEGIN, end=END, body="ssh-ed25519 AAAAnew")
    assert ak.read_bytes() == raw_bytes

    def deny(_path: Path, _flags: int) -> int:
        raise PermissionError("denied")

    monkeypatch.setattr(smb.os, "open", deny)
    with pytest.raises(PermissionError):
        smb.ensure_marked_file(ak, begin=BEGIN, end=END, body="ssh-ed25519 AAAAnew")
    assert ak.read_bytes() == raw_bytes


def test_ensure_marked_file_creates_and_is_idempotent(tmp_path: Path):
    ak = tmp_path / "ssh" / "authorized_keys"
    assert smb.ensure_marked_file(ak, begin=BEGIN, end=END, body="k1", mode=0o600) is True
    assert stat.S_IMODE(ak.stat().st_mode) == 0o600
    content = ak.read_text(encoding="utf-8")
    assert f"{BEGIN}\nk1\n{END}\n" in content
    assert smb.ensure_marked_file(ak, begin=BEGIN, end=END, body="k1", mode=0o600) is False
