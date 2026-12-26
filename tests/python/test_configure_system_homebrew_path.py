"""Unit tests for configure_system_homebrew_path safe I/O, validation, and diagnostic sanitization."""

from __future__ import annotations

import errno
import importlib.util
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

_REPO = Path(__file__).resolve().parents[2]
_MOD_PATH = _REPO / "control" / "bin" / "configure_system_homebrew_path.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("configure_system_homebrew_path_unit", _MOD_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module spec from {_MOD_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load_module()


def _join(*parts: str) -> str:
    return "".join(parts)


_RED = _join("[", "RED", "ACTED", "]")
_PW_WORD = _join("pass", "word")
_TOK_WORD = _join("to", "ken")
_AUTH_HDR = _join("Auth", "orization")
_BEARER = _join("Bea", "rer")
_SYNTH_VAL = _join("SyN", "tH9", "kQ2", "xL7")
_SYNTH_USER = _join("al", "ice")
_SYNTH_PASS = _join("vA8", "mP4", "zR6")


def _idem(text: str) -> str:
    once = mod.sanitize_diagnostic(text, max_len=None)
    twice = mod.sanitize_diagnostic(once, max_len=None)
    if twice != once:
        raise AssertionError(f"not idempotent: {once!r} -> {twice!r}")
    return once


def _fake_files(tmp_path: Path) -> dict[Path, str]:
    return {
        tmp_path / "etc" / "paths.d" / "homebrew": mod.FILES[Path("/etc/paths.d/homebrew")],
        tmp_path / "etc" / "ssh" / "sshd_config.d" / "50-stayturgid-homebrew-path.conf": mod.FILES[
            Path("/etc/ssh/sshd_config.d/50-stayturgid-homebrew-path.conf")
        ],
    }


def _populate_files(files: dict[Path, str], mode: int = 0o644) -> None:
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)


def _with_owner(st: os.stat_result, uid: int = 0, gid: int = 0) -> os.stat_result:
    return os.stat_result(
        (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
    )


_REAL_READ_REGULAR_FILE = mod._read_regular_file


def _patch_root_read_owner(monkeypatch: pytest.MonkeyPatch, uid: int = 0, gid: int = 0) -> None:
    def _wrapped(path: Path) -> tuple[str, os.stat_result]:
        text, st = _REAL_READ_REGULAR_FILE(path)
        return text, _with_owner(st, uid=uid, gid=gid)

    monkeypatch.setattr(mod, "_read_regular_file", _wrapped)


def test_public_files_contract_and_mode() -> None:
    expected_paths = {
        Path("/etc/paths.d/homebrew"),
        Path("/etc/ssh/sshd_config.d/50-stayturgid-homebrew-path.conf"),
    }
    if set(mod.FILES.keys()) != expected_paths:
        raise AssertionError(f"Unexpected FILES keys: {mod.FILES.keys()!r}")
    file_mode = stat.S_IMODE(_MOD_PATH.stat().st_mode)
    if file_mode != 0o644:
        raise AssertionError(f"Script must keep mode 0o644, got {oct(file_mode)}")


def test_matches_valid_drift_and_mode_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = _fake_files(tmp_path)
    monkeypatch.setattr(mod, "FILES", files)
    _patch_root_read_owner(monkeypatch, uid=0, gid=0)

    assert mod.matches() is False

    _populate_files(files, mode=0o644)
    assert mod.matches() is True

    # Non-root uid or gid drift must be rejected by matches()
    _patch_root_read_owner(monkeypatch, uid=501, gid=0)
    assert mod.matches() is False
    _patch_root_read_owner(monkeypatch, uid=0, gid=20)
    assert mod.matches() is False
    _patch_root_read_owner(monkeypatch, uid=0, gid=0)
    assert mod.matches() is True

    first = next(iter(files))
    # Content drift
    first.write_text("drifted\n", encoding="utf-8")
    first.chmod(0o644)
    assert mod.matches() is False

    # World-writable / group-writable drift
    first.write_text(files[first], encoding="utf-8")
    first.chmod(0o666)
    assert mod.matches() is False
    first.chmod(0o664)
    assert mod.matches() is False

    # Non-UTF-8 bytes
    first.chmod(0o644)
    first.write_bytes(b"\xff\xfe\xfd")
    assert mod.matches() is False

    # Oversized file
    first.write_bytes(b"a" * (mod.MAX_CONFIG_BYTES + 1))
    assert mod.matches() is False


def test_matches_refuses_symlink_fifo_directory_and_symlinked_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _fake_files(tmp_path)
    monkeypatch.setattr(mod, "FILES", files)
    _patch_root_read_owner(monkeypatch, uid=0, gid=0)
    _populate_files(files, mode=0o644)

    first, second = list(files.keys())

    # Target symlink pointing to valid content
    real_target = tmp_path / "real_homebrew"
    real_target.write_text(files[first], encoding="utf-8")
    real_target.chmod(0o644)
    first.unlink()
    first.symlink_to(real_target)
    assert mod.matches() is False

    # Dangling symlink
    first.unlink()
    first.symlink_to(tmp_path / "missing_target")
    assert mod.matches() is False

    # FIFO (must not block!)
    first.unlink()
    os.mkfifo(first, 0o644)
    assert mod.matches() is False

    # Directory in target slot
    first.unlink()
    first.mkdir(mode=0o755)
    assert mod.matches() is False

    # Restore first, make second's parent a symlink
    first.rmdir()
    first.write_text(files[first], encoding="utf-8")
    first.chmod(0o644)
    assert mod.matches() is True

    real_parent = tmp_path / "real_sshd_d"
    real_parent.mkdir(mode=0o755)
    (real_parent / second.name).write_text(files[second], encoding="utf-8")
    (real_parent / second.name).chmod(0o644)
    second.unlink()
    second.parent.rmdir()
    second.parent.symlink_to(real_parent)
    assert mod.matches() is False


def test_write_atomic_uses_fchown_fchmod_and_fsync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "homebrew"
    events: list[tuple[Any, ...]] = []
    real_fchown = os.fchown
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace

    def fake_fchown(fd: int, uid: int, gid: int) -> None:
        events.append(("fchown", isinstance(fd, int), uid, gid))
        _ = real_fchown

    def spy_fchmod(fd: int, mode: int) -> None:
        events.append(("fchmod", isinstance(fd, int), stat.S_IMODE(mode)))
        real_fchmod(fd, mode)

    def spy_fsync(fd: int) -> None:
        events.append(("fsync", isinstance(fd, int)))
        real_fsync(fd)

    def spy_replace(src: Any, dst: Any, **kwargs: Any) -> None:
        events.append(("replace", "src_dir_fd" in kwargs, "dst_dir_fd" in kwargs))
        real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, "fchown", fake_fchown)
    monkeypatch.setattr(os, "fchmod", spy_fchmod)
    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(os, "replace", spy_replace)

    mod.write_atomic(target, "/opt/homebrew/bin\n")

    assert target.read_text(encoding="utf-8") == "/opt/homebrew/bin\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert ("fchown", True, 0, 0) in events
    assert ("fchmod", True, 0o644) in events
    assert ("replace", True, True) in events
    assert events.count(("fsync", True)) >= 2
    assert list(tmp_path.iterdir()) == [target]


def test_write_atomic_validation_and_symlink_refusals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)

    bad_paths: list[Any] = [
        "not_a_path",
        Path("relative/homebrew"),
        Path("/"),
        Path("/tmp/a/../homebrew"),
        Path("/tmp/bad\x00name"),
        Path("/tmp/bad\nname"),
        Path("/tmp/bad\x1bname"),
        Path("/tmp/bad\u202ename"),
        Path("/tmp/bad\ud800name"),
        Path("/" + "a" * (mod.MAX_PATH_LEN + 1)),
    ]
    for bad_path in bad_paths:
        with pytest.raises(ValueError):
            mod.write_atomic(bad_path, "ok\n")

    with pytest.raises(ValueError):
        mod.write_atomic(tmp_path / "ok", "bad\ud800content")
    with pytest.raises(OSError) as exc_big:
        mod.write_atomic(tmp_path / "ok", "x" * (mod.MAX_CONFIG_BYTES + 1))
    assert exc_big.value.errno == errno.EFBIG

    # Symlinked target refused without modifying target
    decoy = tmp_path / "decoy"
    decoy.write_text("original\n", encoding="utf-8")
    link = tmp_path / "link_target"
    link.symlink_to(decoy)
    with pytest.raises(OSError) as exc_link:
        mod.write_atomic(link, "new\n")
    assert exc_link.value.errno == errno.ELOOP
    assert decoy.read_text(encoding="utf-8") == "original\n"
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".link_target.")] == []

    # FIFO target refused
    fifo = tmp_path / "fifo_target"
    os.mkfifo(fifo, 0o644)
    with pytest.raises(OSError) as exc_fifo:
        mod.write_atomic(fifo, "new\n")
    assert exc_fifo.value.errno == errno.EINVAL

    # Directory target refused
    subdir = tmp_path / "dir_target"
    subdir.mkdir()
    with pytest.raises(OSError) as exc_dir:
        mod.write_atomic(subdir, "new\n")
    assert exc_dir.value.errno == errno.EISDIR

    # Symlinked parent refused (including non-final parent component)
    real_dir = tmp_path / "real_dir"
    nested = real_dir / "nested"
    nested.mkdir(parents=True)
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_dir)
    with pytest.raises(OSError) as exc_parent:
        mod.write_atomic(sym_parent / "file", "new\n")
    assert exc_parent.value.errno in (errno.ELOOP, errno.ENOTDIR)
    with pytest.raises(OSError) as exc_nested_parent:
        mod.write_atomic(sym_parent / "nested" / "file", "new\n")
    assert exc_nested_parent.value.errno in (errno.ELOOP, errno.ENOTDIR)


def test_write_atomic_cleans_up_temp_on_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "homebrew"

    def fail_fchown(fd: int, uid: int, gid: int) -> None:
        raise PermissionError(errno.EPERM, "simulated chown failure")

    monkeypatch.setattr(os, "fchown", fail_fchown)
    with pytest.raises(PermissionError):
        mod.write_atomic(target, "data\n")
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []

    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)

    def fail_replace(src: Any, dst: Any, **kwargs: Any) -> None:
        raise OSError(errno.EIO, "simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError):
        mod.write_atomic(target, "data\n")
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


def test_write_atomic_handles_short_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "homebrew"
    real_write = os.write

    def tiny_write(fd: int, data: Any) -> int:
        return real_write(fd, bytes(data)[:3])

    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
    monkeypatch.setattr(os, "write", tiny_write)

    payload = "alpha-beta-gamma-delta\n"
    mod.write_atomic(target, payload)
    assert target.read_text(encoding="utf-8") == payload


def test_main_check_apply_errors_and_argv_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = _fake_files(tmp_path)
    monkeypatch.setattr(mod, "FILES", files)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
    _patch_root_read_owner(monkeypatch, uid=0, gid=0)

    # Reject bare str, bytes, Mapping, and non-str elements
    bad_argvs: list[Any] = ["--check", b"--check", {"--check": True}, [123]]
    for bad_argv in bad_argvs:
        rc = mod.main(bad_argv)
        assert rc == 2
        capsys.readouterr()

    # --check when absent
    assert mod.main(["--check"]) == 1
    out = capsys.readouterr().out
    assert "WARNING: system Homebrew PATH absent or drifted" in out

    # Non-root apply fails with exit code 2
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit) as exc_exit:
        mod.main([])
    assert exc_exit.value.code == 2
    assert "must be run through sudo" in capsys.readouterr().err

    # Root apply creates missing parent directories and writes files
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert mod.main([]) == 0
    assert "system Homebrew PATH: configured" in capsys.readouterr().out
    assert mod.matches() is True
    for path, content in files.items():
        assert path.read_text(encoding="utf-8") == content
        assert stat.S_IMODE(path.stat().st_mode) == 0o644

    # --check now succeeds
    assert mod.main(["--check"]) == 0
    assert "system Homebrew PATH: configured" in capsys.readouterr().out

    # Root apply refuses symlinked parent directory and sanitizes error
    sym_files = {tmp_path / "sym_etc" / "homebrew": "ok\n"}
    real_etc = tmp_path / "real_etc"
    real_etc.mkdir()
    (tmp_path / "sym_etc").symlink_to(real_etc)
    monkeypatch.setattr(mod, "FILES", sym_files)
    assert mod.main([]) == 1
    err = capsys.readouterr().err
    assert "error:" in err
    assert not (real_etc / "homebrew").exists()

    # KeyboardInterrupt returns 130
    def raise_interrupt() -> bool:
        raise KeyboardInterrupt

    monkeypatch.setattr(mod, "matches", raise_interrupt)
    assert mod.main(["--check"]) == 130


def test_main_sanitizes_oserror_and_cli_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tok = _join("g", "hp_", "A1b2", "C3d4", "E5f6", "G7h8", "I9j0", "K1l2")
    files = _fake_files(tmp_path)
    monkeypatch.setattr(mod, "FILES", files)
    monkeypatch.setattr(os, "geteuid", lambda: 0)

    def fail_write(path: Path, content: str) -> None:
        raise OSError(errno.EIO, _join("boom \x1b[31m\u202e ", tok))

    monkeypatch.setattr(mod, "write_atomic", fail_write)
    assert mod.main([]) == 1
    err = capsys.readouterr().err
    assert tok not in err
    assert "\x1b" not in err
    assert "\u202e" not in err
    assert _RED in err

    bad_flag = _join("--", _TOK_WORD, "=", tok)
    with pytest.raises(SystemExit) as exc_bad:
        mod.main([bad_flag])
    assert exc_bad.value.code == 2
    cli_err = capsys.readouterr().err
    assert tok not in cli_err
    assert _RED in cli_err


def test_sanitize_diag_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._MAX_DIAG_LEN == diag_redact.DEFAULT_MAX_LEN
    assert str(_REPO / "control" / "lib") in sys.path

    calls: list[tuple[object, int | None, bool]] = []

    def spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod.sanitize_diagnostic("hello") == "delegated"
    assert mod.sanitize_diagnostic("world", max_len=123) == "delegated"
    assert mod.sanitize_diagnostic("skip", max_len=0) == ""
    assert calls == [("hello", mod._MAX_DIAG_LEN, True), ("world", 123, True)]


def test_sanitize_diag_coercion_and_truncation() -> None:
    assert mod.sanitize_diagnostic(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert mod.sanitize_diagnostic(12345, max_len=10) == "12345"
    assert mod.sanitize_diagnostic("hello", max_len=0) == ""
    assert mod.sanitize_diagnostic("line1\n  line2\tline3") == "line1 line2 line3"
    with pytest.raises(ValueError, match="max_len"):
        mod.sanitize_diagnostic("x", max_len=True)
    with pytest.raises(ValueError, match="max_len"):
        mod.sanitize_diagnostic("x", max_len=-1)

    sample = "ab " + _RED + " cd"
    trunc = mod.sanitize_diagnostic(sample, max_len=7)
    assert trunc == "ab ..."
    assert "[RE" not in trunc


def test_sanitize_diag_redacts_secrets_and_controls_via_diag_redact() -> None:
    import diag_redact

    pat_tok = _join("g", "hp_", "Z9y8", "X7w6", "V5u4", "T3s2", "R1q0", "P9o8")
    api_tok = _join("s", "k-", "proj-", "0123", "4567", "89Ab", "CdEf", "GhIj")
    pem_hdr = _join("-----BE", "GIN ", "PRI", "VATE ", "KEY-----")
    pem_ftr = _join("-----E", "ND ", "PRI", "VATE ", "KEY-----")
    pem_body = _join("MIIE", "fake", "Body", "1234", "5678")
    scheme = _join("ht", "tps://")
    curl_u = _join("cu", "rl ", "-", "u ")

    cases = [
        (
            _join("\x1b]0;osc\x07\x1b[31m\u202e\u200b\ud800", pat_tok, "\x1b[0m"),
            pat_tok,
        ),
        (_join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " tail"), pem_body),
        (_join("leak ", api_tok, " end"), api_tok),
        (_join(_AUTH_HDR, ": ", _BEARER, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS), _SYNTH_PASS),
        (_join(_PW_WORD, "=", _SYNTH_VAL), _SYNTH_VAL),
    ]
    for raw, needle in cases:
        out = _idem(raw)
        assert out == diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True)
        assert needle not in out
        assert _RED in out
        for bad in ("\x1b", "\u202e", "\u200b", "\ud800"):
            assert bad not in out

    for benign in (
        _join("git push ", "-", "u origin main"),
        "system Homebrew PATH: configured",
    ):
        assert _idem(benign) == benign


def test_main_accepts_empty_sequence_types(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = _fake_files(tmp_path)
    monkeypatch.setattr(mod, "FILES", files)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    _patch_root_read_owner(monkeypatch, uid=0, gid=0)
    args: Sequence[str] = ("--check",)
    assert mod.main(args) == 1
    assert mod.main(()) == 0
    assert mod.main(args) == 0
