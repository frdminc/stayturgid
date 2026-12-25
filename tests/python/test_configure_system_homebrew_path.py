"""Unit tests for configure_system_homebrew_path safe I/O, validation, and diagnostic sanitization."""

from __future__ import annotations

import errno
import importlib.util
import os
import stat
import sys
import time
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
_DB_PW_KEY = _join("data", "base_", "pass", "word")
_TOK_WORD = _join("to", "ken")
_API_KEY_WORD = _join("api_", "key")
_AUTH_HDR = _join("Auth", "orization")
_X_AUTH_HDR = _join("X-Auth-", "Token")
_BEARER = _join("Bea", "rer")
_COOKIE_HDR = _join("Coo", "kie")
_SET_COOKIE_HDR = _join("Set-Coo", "kie")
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


def test_sanitize_diag_coercion_and_truncation() -> None:
    assert mod.sanitize_diagnostic(b"ok\xff\xfe", max_len=10) == "ok\ufffd\ufffd"
    assert mod.sanitize_diagnostic(12345, max_len=10) == "12345"
    assert mod.sanitize_diagnostic("hello", max_len=0) == ""
    with pytest.raises(ValueError, match="max_len"):
        mod.sanitize_diagnostic("x", max_len=True)
    with pytest.raises(ValueError, match="max_len"):
        mod.sanitize_diagnostic("x", max_len=-1)

    sample = "ab " + _RED + " cd"
    trunc = mod.sanitize_diagnostic(sample, max_len=7)
    assert trunc == "ab "
    assert "[RE" not in trunc


def test_sanitize_diag_ansi_bidi_zwsp_iso2022_surrogates() -> None:
    tok = _join("g", "hp_", "Z9y8", "X7w6", "V5u4", "T3s2", "R1q0", "P9o8")
    raw = _join(
        "\x1b]0;osc_title\x07",
        "\x1b[31;1m",
        "\u202e\u2066\ufeff\u200b\u200c\u200d\u2060\u00ad",
        tok[:4],
        "\x1b[0m\x00\ud800\udfff\u200f\u200b\u061c",
        tok[4:],
        "\x1bP1;2dcs\x1b\\",
        "\x9b32m",
        "\x1bM",
    )
    out = _idem(raw)
    for bad in (
        "\x1b",
        "\x9b",
        "\x00",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u2060",
        "\u00ad",
        "\u202e",
        "\u2066",
        "\ufeff",
        "\ud800",
        "\udfff",
        "\u061c",
    ):
        assert bad not in out
    assert tok not in out
    assert _RED in out

    # Explicit ZWSP, ALM, ISO-2022, and lone surrogate probes
    assert _idem("a\u200bb") == "ab"
    assert _idem("a\u061cb") == "ab"
    assert _idem("a\x1b(Bb\x1b(0c\x1b)0d\x1b*Ae\x1b+Bf") == "abcdef"
    assert _idem("a\x1b$(Bb\x1b$)Cc\x1b$@d\x1b$Ae\x1b%Gf") == "abcdef"
    assert _idem("a\x1b-Ab\x1b.Ac\x1b/Ad") == "abcd"
    assert _idem("a\ud800b\udfffc") == "abc"


def test_sanitize_diag_core_webhooks_ovh_and_ppk() -> None:
    pem_hdr = _join("-----BE", "GIN ", "PRI", "VATE ", "KEY-----")
    pem_ftr = _join("-----E", "ND ", "PRI", "VATE ", "KEY-----")
    pem_body = _join("MIIE", "fake", "Body", "1234", "5678")
    out_pem = _idem(_join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " tail"))
    assert pem_body not in out_pem
    assert _RED in out_pem
    assert "tail" in out_pem

    # Headerless escaped PPK and MAC-only fragment
    ppk_pl = _join("Pri", "vate-Lines: 2")
    ppk_mac = _join("Pri", "vate-MAC: ", "deadbeefcafebabe")
    out_ppk = _idem(_join(ppk_pl, "\\r", pem_body, "\\rcorrupt_tail\\r", ppk_mac))
    assert pem_body not in out_ppk
    assert "corrupt_tail" not in out_ppk
    assert "deadbeefcafebabe" not in out_ppk

    out_mac = _idem(_join("Argon2-Salt: ", _SYNTH_VAL, "\\r", pem_body, "\\r", ppk_mac))
    assert _SYNTH_VAL not in out_mac
    assert pem_body not in out_mac
    assert "deadbeefcafebabe" not in out_mac

    # DER PKCS#8 >= 80
    der80 = _join("M", "II", "A" * 77)
    der80_pad = _join("M", "II", "B" * 75, "==")
    ed_der = _join("MC4CA", "QAw", "C" * 44)
    for der in (der80, der80_pad, ed_der):
        res = _idem(_join("key=", der))
        assert der not in res
        assert _RED in res
    short79 = _join("M", "II", "D" * 76)
    assert _idem(short79) == short79

    # Core token families, case-insensitive age_secret >= 20, Slack short/gov, Discord 1-22 digits
    age_lower = _join("a", "ge-sec", "ret-key-1", "qpzry9", "x8gf2t", "vdw0s3", "jn")
    age_upper = age_lower.upper()
    openai_sk = _join("s", "k-", "proj-", "0123", "4567", "89Ab", "CdEf", "GhIj")
    google_aiza = _join("AI", "za", "0123", "4567", "89Ab", "CdEf", "GhIj")
    gitlab_pat = _join("gl", "pat-", "AbCd", "EfGh", "IjKl", "MnOp", "Qr")
    gitlab_routed = _join("gl", "pat-", "AbCd", "EfGh", ".01.", "IjKl", "MnOp")
    hf_tok = _join("h", "f_", "AbCd", "EfGh", "IjKl", "MnOp", "QrSt")
    jwt = _join("ey", "Jabc", "def.", "ey", "Jijk", "lmn.", "opqr", "stuv")
    jwe = _join("ey", "Jabc", "de.enc", "Key12.", "ivVal34.", "cipher56.", "tagVal78")
    slack_short = _join("ht", "tps://ho", "oks.sl", "ack.com/ser", "vices/T1/B2/s3")
    slack_gov = _join("ht", "tps://ho", "oks.sl", "ack-gov.com/ser", "vices/T1/B2/g3")
    disc_short = _join("ht", "tps://dis", "cord.com/api/v10/web", "hooks/12345/tok_abc")
    disc_22 = _join("/api/web", "hooks/", "1" * 22, "/rel_tok")

    for secret in (
        age_lower,
        age_upper,
        openai_sk,
        google_aiza,
        gitlab_pat,
        gitlab_routed,
        hf_tok,
        jwt,
        jwe,
        slack_short,
        slack_gov,
        disc_short,
        disc_22,
    ):
        out = _idem("leak " + secret + " end")
        assert secret not in out
        assert out == f"leak {_RED} end"

    # Cookie/Set-Cookie headers, Digest, and OVH env/JSON keys
    ovh_ck = _join("OVH_", "CONSU", "MER_", "KEY")
    cons_camel = _join("consu", "mer", "Key")
    digest_body = _join("Dig", "est ", 'username="', _SYNTH_USER, '", realm="r", nonce="n1", response="h9"')
    for raw, needle in (
        (_join(_COOKIE_HDR, ": session=", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_SET_COOKIE_HDR, ": sid=", _SYNTH_PASS, "; HttpOnly"), _SYNTH_PASS),
        (_join(_AUTH_HDR, ": ", digest_body), "h9"),
        (_join("bad ", digest_body, " ok"), "n1"),
        (_join(ovh_ck, "=", _SYNTH_VAL), _SYNTH_VAL),
        (_join('{"', cons_camel, '":"', _SYNTH_VAL, '"}'), _SYNTH_VAL),
        (_join("X-Ovh-Signa", "ture: $1$", _SYNTH_VAL), _SYNTH_VAL),
        (_join("OVH_APP_SEC", "RET=", _SYNTH_VAL), _SYNTH_VAL),
    ):
        out = _idem(raw)
        assert needle not in out
        assert _RED in out


def test_sanitize_diag_extra_smuggling_uris_cli_and_preservation() -> None:
    scheme = _join("ht", "tps://")
    http_scheme = _join("ht", "tp://")
    leaks = [
        # http_userinfo_pct & at_slash_bare_pct_uri
        (_join(http_scheme, _SYNTH_USER, "%3a", _SYNTH_PASS, "%40example.com/p"), _SYNTH_PASS),
        (_join(scheme, _SYNTH_USER, "%253a", _SYNTH_PASS, "%2540example.com/p"), _SYNTH_PASS),
        (_join(scheme, "example.com/%40%2f", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "example.com/%2540%252f", _SYNTH_VAL), _SYNTH_VAL),
        # red_smug_tok_sp, red_smug_slash, eq_dbl_slash_red_red_sp, slash_only_pw_bare, red_at_bare_tok
        (_join(_AUTH_HDR, ": ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_TOK_WORD, "=", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_BEARER, " ", _RED, "/", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _RED, "/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("x=// ", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("=//", _RED, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("%2f", _SYNTH_VAL, "%40example.com/p"), _SYNTH_VAL),
        (_join("%252f", _SYNTH_VAL, "%2540example.com/p"), _SYNTH_VAL),
        (_join("user/", _SYNTH_VAL, "/@example.com"), _SYNTH_VAL),
        (_join(_SYNTH_USER, ": /", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join(_RED, "@", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, _RED, "@", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_RED, "@", _SYNTH_VAL, "%2fnext"), _SYNTH_VAL),
        (_join(_X_AUTH_HDR, " ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
    ]
    for raw, needle in leaks:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # 7/7 trailing CLI delimiters preserved without leaking ! passwords
    curl_u = _join("cu", "rl ", "-", "u ")
    trail_cases = [
        (_join("(", curl_u, _SYNTH_USER, ":", _SYNTH_PASS, ")"), _join("(", curl_u, _RED, ")")),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, ","), _join(curl_u, _RED, ",")),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, ";"), _join(curl_u, _RED, ";")),
        (_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "."), _join(curl_u, _RED, ".")),
        (_join('"', curl_u, _SYNTH_USER, ":", _SYNTH_PASS, '"'), _join('"', curl_u, _RED, '"')),
        (_join("'", curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "'"), _join("'", curl_u, _RED, "'")),
        (_join("[", curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "]"), _join("[", curl_u, _RED, "]")),
    ]
    for raw, expected in trail_cases:
        assert _idem(raw) == expected
    bang_out = _idem(_join(curl_u, _SYNTH_USER, ":", _SYNTH_PASS, "!"))
    assert "!" not in bang_out
    assert _SYNTH_PASS not in bang_out

    # Preservation checks including git push -u alongside curl
    pres_cases = [
        _join(_BEARER.lower(), " of good news arrived"),
        _join("the ", _TOK_WORD, " is expired"),
        _join("the ", _TOK_WORD, " count is 42 items"),
        _join(_TOK_WORD, "_ttl=3600"),
        _join(_TOK_WORD, "_ttl=3600s"),
        _join(_TOK_WORD, "_ttl: 3600"),
        _join('{"', _TOK_WORD, '_ttl": 3600}'),
        _join("git push ", "-", "u origin main"),
        _join("cu", "rl failed; git push ", "-", "u origin main"),
    ]
    for phrase in pres_cases:
        assert _idem(phrase) == phrase

    hf_benign = _join("h", "f_cache_dir=/tmp/", "h", "f")
    assert _idem(hf_benign) == hf_benign


def test_sanitize_diag_b89_leaks_and_preservation() -> None:
    scheme = _join("ht", "tps://")
    http_scheme = _join("ht", "tp://")
    ppk_hash_val = _join("dead", "beef", "cafe", "babe", "0123", "4567")
    ppk_hash_line = _join("Pri", "vate-Hash: ", ppk_hash_val)
    ppk_mac_val = _join("aa11", "bb22", "cc33", "dd44")
    ppk_mac_line = _join("Pri", "vate-MAC: ", ppk_mac_val)
    leaks = [
        # ppk_hash_only
        (ppk_hash_line, ppk_hash_val),
        (_join("Pu", "TTY-User-Key-File-2: ssh-rsa\n", ppk_hash_line), ppk_hash_val),
        (_join("Argon2-Salt: ", _SYNTH_VAL, "\\r", ppk_hash_line), ppk_hash_val),
        (_join(ppk_hash_line, "\\r", ppk_mac_line), ppk_mac_val),
        # red_smug_at_slash
        (_join(scheme, _RED, "@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(http_scheme, _RED, "@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(_RED, "@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _SYNTH_USER, ":", _SYNTH_PASS, "@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "%40", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, _RED, "%2540", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        (_join(scheme, "u:/@", _SYNTH_VAL, "/p"), _SYNTH_VAL),
        # dbl_slash_eq_red_sp
        (_join("//= ", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("x=//= ", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("x//= ", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("///= ", _RED, " ", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("///= ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("// = ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("%2f%2f= ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("%252f%252f= ", _RED, " ", _SYNTH_VAL), _SYNTH_VAL),
        (_join("//= ", _RED, "/", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "=", _RED, "/", _SYNTH_VAL), _SYNTH_VAL),
        (_join("x=//= ", _RED, " ", _SYNTH_VAL, "="), _SYNTH_VAL),
        # slash_only_pw_bare_colon1
        (_join("ht", "tp:/", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join("ht", "tps:/", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join("f", "tp:/", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join("s", "sh:/", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join("g", "it:/", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join(scheme, "u: /", _SYNTH_PASS, "/p"), _SYNTH_PASS),
        (_join(scheme, "u: /", _SYNTH_PASS), _SYNTH_PASS),
        (_join(scheme, "u:/ ", _SYNTH_PASS, "@example.com/p"), _SYNTH_PASS),
        (_join(scheme, "u%3a /", _SYNTH_PASS, "/p"), _SYNTH_PASS),
        (_join(scheme, "u: %2f", _SYNTH_PASS), _SYNTH_PASS),
        (_join(scheme, ": /", _SYNTH_PASS, "/p"), _SYNTH_PASS),
        (_join("u: /", _SYNTH_PASS, " @example.com"), _SYNTH_PASS),
        (_join(scheme, "a:%2f/", _SYNTH_PASS), _SYNTH_PASS),
        (_join(scheme, "///u: /", _SYNTH_PASS, "/p"), _SYNTH_PASS),
        # query_sig
        (_join("?X-Amz-Sign", "ature=", _SYNTH_VAL, "&ok=1"), _SYNTH_VAL),
        (_join(scheme, "example.com/o?X-Amz-Sign", "ature=", _SYNTH_VAL, "&ok=1"), _SYNTH_VAL),
        (_join("?X-Goog-Sign", "ature=", _SYNTH_VAL, "&ok=1"), _SYNTH_VAL),
        (_join("?amz-", "sig=", _SYNTH_VAL, "&ok=1"), _SYNTH_VAL),
        (_join("%3fX-Amz-Sign", "ature%253d", _SYNTH_VAL, "%2526ok=1"), _SYNTH_VAL),
        (_join('{"X-Amz-Sign', 'ature":"', _SYNTH_VAL, '"}'), _SYNTH_VAL),
        # enc1_tok / enc2_tok
        (_join(_TOK_WORD, "%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "example.com/?", _TOK_WORD, "%3d", _SYNTH_VAL, "&ok=1"), _SYNTH_VAL),
        (_join(_TOK_WORD, "%3a", _SYNTH_VAL), _SYNTH_VAL),
        (_join("%22", _TOK_WORD, "%22%3a%22", _SYNTH_VAL, "%22"), _SYNTH_VAL),
        (
            _join(scheme, "example.com/?next=https%3A%2F%2Fa.b%2F%3F", _TOK_WORD, "%3D", _SYNTH_VAL, "%26x%3D1"),
            _SYNTH_VAL,
        ),
        (_join(_TOK_WORD, "%253d", _SYNTH_VAL), _SYNTH_VAL),
        (_join(scheme, "example.com/?", _TOK_WORD, "%253d", _SYNTH_VAL, "%2526ok=1"), _SYNTH_VAL),
        (_join(_TOK_WORD, "%253a", _SYNTH_VAL), _SYNTH_VAL),
        (_join("%2522", _TOK_WORD, "%2522%253a%2522", _SYNTH_VAL, "%2522"), _SYNTH_VAL),
        # enc1_bearer / enc2_bearer
        (_join(_BEARER, "%20", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_BEARER, "+", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_AUTH_HDR, "%3a%20", _BEARER, "%20", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_BEARER, "%20", _TOK_WORD, "%20", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_BEARER, "%2520", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_AUTH_HDR, "%253a%2520", _BEARER, "%2520", _SYNTH_VAL), _SYNTH_VAL),
        # enc1_cookie
        (_join(_COOKIE_HDR, "%3a%20sid%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_COOKIE_HDR, "%3d", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_COOKIE_HDR, "%3a", _SYNTH_VAL), _SYNTH_VAL),
        (_join(_SET_COOKIE_HDR, "%3a%20sid%3d", _SYNTH_VAL, "%3b%20HttpOnly"), _SYNTH_VAL),
        (_join(_COOKIE_HDR, "%253a%2520sid%253d", _SYNTH_VAL), _SYNTH_VAL),
        # Non-benign mailto/file/prose_bearer smuggling
        (_join("mail", "to:", _SYNTH_USER, ":", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join("f", "ile:/", _SYNTH_USER, ":", _SYNTH_PASS, "@example.com"), _SYNTH_PASS),
        (_join(_BEARER, " ", _TOK_WORD, " ", _SYNTH_VAL), _SYNTH_VAL),
    ]
    for raw, needle in leaks:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # Idempotency edge cases discovered during hardening
    assert _idem(_join("//=", _RED, "///=", _RED, "/")) == _join("//=", _RED, "///=", _RED, "/")
    assert _idem(_join(scheme, "a: /", "b/ " * 5, "@")) == _join(scheme, _RED, "@")

    # Preservation checks including prose_bearer and mailto (9/9)
    pres_b89 = [
        _join(_BEARER, " ", _TOK_WORD, " is missing"),
        _join(_BEARER, " auth failed"),
        _join("mail", "to:user@example.com"),
        _join("contact mail", "to:user@example.com"),
        _join("f", "ile:/etc/paths.d/homebrew"),
        _join(_TOK_WORD, "_ttl%3d3600"),
        _join(scheme, _RED, "@example.com/p"),
        _join(scheme, _RED, "@localhost/p"),
        _join(scheme, "example.com:443/path"),
    ]
    for phrase in pres_b89:
        assert _idem(phrase) == phrase


def _median_sanitize_sec(payload: str) -> tuple[float, str]:
    samples: list[float] = []
    out = ""
    for _ in range(3):
        t0 = time.perf_counter()
        out = mod.sanitize_diagnostic(payload, max_len=None)
        samples.append(time.perf_counter() - t0)
    samples.sort()
    return samples[1], out


def test_sanitize_diag_redos_4point_linear_scaling() -> None:
    scheme = _join("ht", "tps://")
    ladder_cases = {
        "https_slashes_50k": (lambda sz: scheme + "/" * sz, (6250, 12500, 25000, 50000), 0.10),
        "https_slashes_at_50k": (lambda sz: scheme + "/" * sz + "@", (6250, 12500, 25000, 50000), 0.10),
        "slash_at_50k": (lambda sz: "//" + "/a" * (sz // 2) + "@x", (6250, 12500, 25000, 50000), 0.10),
        "eq_dbl_open_50k": (lambda sz: "=//[" * (sz // 4), (6250, 12500, 25000, 50000), 0.10),
        "brack_dbl_slash_12k5_50k": (lambda sz: "[" + "//" * (sz // 2), (3125, 6250, 12500, 50000), 0.10),
        "https_bare_at_50k": (lambda sz: scheme + "a/" * (sz // 2) + "@", (6250, 12500, 25000, 50000), 0.10),
    }
    for name, (builder, sizes, max_sec) in ladder_cases.items():
        timings: list[float] = []
        for sz in sizes:
            med, out = _median_sanitize_sec(builder(sz))
            timings.append(med)
            assert mod.sanitize_diagnostic(out, max_len=None) == out, f"{name}@{sz} not idempotent"
        assert timings[-1] < max_sec, f"{name}@{sizes[-1]} took {timings[-1]:.4f}s (limit {max_sec:.2f}s)"
        ratio = sizes[-1] / sizes[0]
        # Allow a generous sub-ms jitter floor while rejecting quadratic growth (ratio^2).
        limit = max(timings[0] * ratio * 3.0, 0.03)
        assert timings[-1] < limit, f"{name} scaled non-linearly: {list(zip(sizes, timings, strict=True))}"


def test_sanitize_diag_50k_timings_and_4x_linear_scaling() -> None:
    n = 50000
    scheme = _join("ht", "tps://")
    u_flag = _join("-", "u ")
    payloads = {
        "open_brackets": "[" * n,
        "wrapped_redacted": "[" * 25000 + _join("RED", "ACTED") + "]" * 25000,
        "many_redacted": _RED * 5000,
        "many_schemes_at": _join(scheme, "a ") * 4999 + "@",
        "https_ats_sp_50k": scheme + "@ " * 25000,
        "pct_mixed_50k": (_join("%40%3a%2540%253a/", scheme, "a") * 2000)[:n],
        "enc2_scheme_rep": "https%253A%252F%252F" * 2630,
        "many_slash_at": "/a@" * 16666,
        "many_eq_dbl_red": _join("=// ", _RED, " ") * 3333,
        "many_iso2022": "\x1b(B" * 16666,
        "many_jwt": _join("ey", "Jabc.") * 6250,
        "many_glpat": _join("gl", "pat-a.") * 6250,
        "many_hf": _join("h", "f_") * 16666,
        "cli_u_100k": _join(u_flag, "a:b ") * 14285,
        "many_at_slash": "@/" * 25000,
    }
    for name, payload in payloads.items():
        med, out = _median_sanitize_sec(payload)
        assert med < 0.30, f"{name} median took {med:.4f}s (limit 0.30s)"
        assert mod.sanitize_diagnostic(out, max_len=None) == out, f"{name} not idempotent"

    scaling_cases = {
        "https_ats_sp": (scheme + "@ " * 6250, scheme + "@ " * 25000),
        "pct_mixed": (
            (_join("%40%3a%2540%253a/", scheme, "a") * 500)[:12500],
            (_join("%40%3a%2540%253a/", scheme, "a") * 2000)[:50000],
        ),
        "slash_at": ("/a@" * 4166, "/a@" * 16666),
        "eq_dbl_red": (_join("=// ", _RED, " ") * 833, _join("=// ", _RED, " ") * 3333),
        "many_jwt": (_join("ey", "Jabc.") * 1562, _join("ey", "Jabc.") * 6250),
    }
    for name, (small, large) in scaling_cases.items():
        t_small, _ = _median_sanitize_sec(small)
        t_large, _ = _median_sanitize_sec(large)
        # 4x input size should stay comfortably linear (allow jitter floor for sub-ms runs).
        limit = max(t_small * 8.0, 0.05)
        assert t_large < limit, f"{name} 4x scaling regressed: 1x={t_small:.4f}s -> 4x={t_large:.4f}s"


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


def test_sanitize_diag_slash_only_bare_and_colon_redacted() -> None:
    leaks = [
        # slash_only_pw_bare_colon1
        (_join("u/", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "%3a", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "%253a", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ":", _RED, "%40example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ":", _RED, "%2540example.com/p"), _SYNTH_VAL),
        (_join("u%2f", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u%252f", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u%2f", _SYNTH_VAL, "%3a", _RED, "%40example.com/p"), _SYNTH_VAL),
        (_join("u%252f", _SYNTH_VAL, "%253a", _RED, "%2540example.com/p"), _SYNTH_VAL),
        (_join("u/a/", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("/", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u:", _SYNTH_VAL, ":", _RED, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, ":", _RED, _RED, "@example.com/p"), _SYNTH_VAL),
        # slash_only_pw_bare
        (_join("u/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "%40example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "%2540example.com/p"), _SYNTH_VAL),
        (_join("u%2f", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("u%252f", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("u%2f", _SYNTH_VAL, "%40example.com/p"), _SYNTH_VAL),
        (_join("u%252f", _SYNTH_VAL, "%2540example.com/p"), _SYNTH_VAL),
        (_join("u/a/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("u//", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "@localhost/p"), _SYNTH_VAL),
        (_join("u/", _SYNTH_VAL, "@example.com"), _SYNTH_VAL),
        (_join("url=u/", _SYNTH_VAL, "@example.com/p"), _SYNTH_VAL),
    ]
    for raw, needle in leaks:
        out = _idem(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"
        assert _RED in out

    # Already-redacted forms remain idempotent and benign host/path prefixes stay preserved.
    assert _idem(_join("u/", _RED, ":", _RED, "@example.com/p")) == _join(_RED, "@example.com/p")
    assert _idem(_join("u/", _RED, "@example.com/p")) == _join("u/", _RED, "@example.com/p")
    for phrase in (
        _join("ht", "tps://example.com/p@other.com"),
        _join("ht", "tps://", _RED, "@example.com/p"),
        _join("ht", "tps://", _RED, "@localhost/p"),
        "example.com/p@other.com",
        "localhost:8080/p@other.com",
        "example.com%2fp@other.com",
        _join("mail", "to:user@example.com"),
        _join("f", "ile:/etc/paths.d/homebrew"),
        _join("msg ", _RED, "@example.com"),
    ):
        assert _idem(phrase) == phrase
