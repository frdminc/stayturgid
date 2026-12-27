from __future__ import annotations

import errno
import importlib.util
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

np = pytest.importorskip("numpy")

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "control" / "tools" / "gen_locate_sound.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_locate_sound_mod", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def mod() -> ModuleType:
    return _load_module()


def _install_fake_outputs(mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[Path, Path]:
    out = tmp_path / "termux" / "locate.mp3"
    agent = tmp_path / "agent" / "locate.mp3"
    out.parent.mkdir(parents=True)
    agent.parent.mkdir(parents=True)
    monkeypatch.setattr(mod, "OUT", out)
    monkeypatch.setattr(mod, "AGENT_COPY", agent)
    return out, agent


def _make_fake_ffmpeg(
    monkeypatch: pytest.MonkeyPatch,
    *,
    payload: bytes = b"ID3fake-mp3-data",
    returncode: int = 0,
    stderr: str = "",
    stdout: str = "",
    make_symlink: bool = False,
    exc: BaseException | None = None,
    recorded: dict[str, Any] | None = None,
) -> None:
    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if recorded is not None:
            recorded["cmd"] = cmd
            recorded["kwargs"] = kwargs
        if exc is not None:
            raise exc
        out_path = Path(cmd[-1])
        if returncode == 0:
            if make_symlink:
                target = out_path.parent / "real.mp3"
                target.write_bytes(payload)
                out_path.symlink_to(target)
            else:
                out_path.write_bytes(payload)
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(subprocess, "run", _fake_run)


# --- Public contract & strike() guards ---


def test_public_contracts_and_audio_math_preserved(mod: ModuleType) -> None:
    assert mod.SR == 44100
    assert mod.CLIP_SEC == 4.0
    assert mod.ROOT == REPO_ROOT
    assert mod.OUT == REPO_ROOT / "device/termux/assets/battery-colors/locate.mp3"
    assert mod.AGENT_COPY == REPO_ROOT / "device/native-agent/app/src/main/res/raw/locate.mp3"
    assert mod.NOTES == [659.25, 830.61, 987.77, 1318.5]
    assert mod.PARTIALS == [(1.0, 1.0, 0.9), (2.0, 0.5, 0.5), (3.0, 0.35, 0.35), (4.07, 0.3, 0.22), (6.8, 0.2, 0.12)]

    # Verify deterministic strike math matches a fresh default_rng(7) reference.
    ref_rng = np.random.default_rng(7)
    t = np.arange(int(44100 * 0.6)) / 44100
    tone = sum(a * np.sin(2 * np.pi * 659.25 * k * t) * np.exp(-t / d) for k, a, d in mod.PARTIALS)
    noise = ref_rng.standard_normal(t.size) * np.exp(-t / 0.025)
    noise = np.convolve(noise, [1, -0.6], mode="same")
    attack = np.minimum(1.0, t / 0.002)
    expected = attack * (0.75 * tone / 2.5 + 0.35 * noise)

    actual = mod.strike(659.25)
    assert np.array_equal(actual, expected)


@pytest.mark.parametrize(
    ("freq", "dur"),
    [
        (True, 0.6),
        (False, 0.6),
        (np.bool_(True), 0.6),
        (440.0, True),
        (440.0, False),
        (float("nan"), 0.6),
        (float("inf"), 0.6),
        (float("-inf"), 0.6),
        (440.0, float("nan")),
        (440.0, float("inf")),
        (0.0, 0.6),
        (-100.0, 0.6),
        (440.0, 0.0),
        (440.0, -0.5),
        (20000.1, 0.6),
        (1e9, 0.6),
        (440.0, 30.1),
        (440.0, 1e6),
        (440.0, 1e-9),
        ("440", 0.6),
        (None, 0.6),
        (1 + 2j, 0.6),
        (10**400, 0.6),
    ],
)
def test_strike_rejects_invalid_inputs_without_mutating_rng(mod: ModuleType, freq: Any, dur: Any) -> None:
    before = mod.RNG.bit_generator.state
    with pytest.raises(ValueError):
        mod.strike(freq, dur)
    after = mod.RNG.bit_generator.state
    assert after == before


def test_strike_accepts_numpy_scalars(mod: ModuleType) -> None:
    samples = mod.strike(np.float64(440.0), np.float32(0.01))
    assert samples.size == int(mod.SR * float(np.float32(0.01)))
    assert bool(np.all(np.isfinite(samples)))


# --- main() guards, subprocess bounds, symlink refusal, atomic dir_fd install ---


def test_main_missing_ffmpeg_returns_nonzero(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, agent = _install_fake_outputs(mod, monkeypatch, tmp_path)
    out.write_bytes(b"old-out")
    agent.write_bytes(b"old-agent")
    monkeypatch.setattr(mod.shutil, "which", lambda _name: None)

    assert mod.main() == 1
    assert "ffmpeg not found" in capsys.readouterr().err
    assert out.read_bytes() == b"old-out"
    assert agent.read_bytes() == b"old-agent"


def test_main_guards_silent_and_nonfinite_clip(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_outputs(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")
    called = False

    def _fail_run(*_args: Any, **_kwargs: Any) -> None:
        nonlocal called
        called = True
        raise AssertionError("ffmpeg should not run")

    monkeypatch.setattr(subprocess, "run", _fail_run)
    monkeypatch.setattr(mod, "NOTES", [])
    assert mod.main() == 1
    assert "silent" in capsys.readouterr().err
    assert not called

    monkeypatch.setattr(mod, "NOTES", [659.25])
    monkeypatch.setattr(mod, "strike", lambda _f: np.full(10, float("nan")))
    assert mod.main() == 1
    assert "non-finite" in capsys.readouterr().err
    assert not called


def test_main_success_uses_temp_mp3_and_atomic_dir_fd_install(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, agent = _install_fake_outputs(mod, monkeypatch, tmp_path)
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")
    recorded: dict[str, Any] = {}
    payload = b"ID3\x04\x00test-locate-audio"
    _make_fake_ffmpeg(monkeypatch, payload=payload, recorded=recorded)

    open_calls: list[tuple[Any, int, dict[str, Any]]] = []
    fchmod_calls: list[int] = []
    fsync_count = 0
    replace_calls: list[dict[str, Any]] = []

    real_open = os.open
    real_fchmod = os.fchmod
    real_fsync = os.fsync
    real_replace = os.replace

    def _spy_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        open_calls.append((path, flags, {"mode": mode, "dir_fd": dir_fd}))
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def _spy_fchmod(fd: int, mode: int) -> None:
        fchmod_calls.append(mode)
        real_fchmod(fd, mode)

    def _spy_fsync(fd: int) -> None:
        nonlocal fsync_count
        fsync_count += 1
        real_fsync(fd)

    def _spy_replace(src: Any, dst: Any, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None) -> None:
        replace_calls.append({"src": src, "dst": dst, "src_dir_fd": src_dir_fd, "dst_dir_fd": dst_dir_fd})
        real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "fchmod", _spy_fchmod)
    monkeypatch.setattr(os, "fsync", _spy_fsync)
    monkeypatch.setattr(os, "replace", _spy_replace)

    assert mod.main() == 0

    cmd = recorded["cmd"]
    kwargs = recorded["kwargs"]
    assert cmd[0] == "/usr/bin/ffmpeg"
    assert Path(cmd[-1]) != out
    assert Path(cmd[-1]) != agent
    assert Path(cmd[-1]).parent == Path(cmd[cmd.index("-i") + 1]).parent
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is True
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["timeout"] == 60
    assert kwargs["check"] is False

    expected_stage_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    staged_opens = [c for c in open_calls if c[2]["dir_fd"] is not None and (c[1] & os.O_CREAT)]
    assert len(staged_opens) == 2
    for _, flags, meta in staged_opens:
        assert (flags & expected_stage_flags) == expected_stage_flags
        assert meta["mode"] == 0o600
    assert fchmod_calls == [0o644, 0o644]
    assert fsync_count == 4  # 2 temp files + 2 parent dirs
    assert len(replace_calls) == 2
    for rc in replace_calls:
        assert rc["src_dir_fd"] is not None
        assert rc["dst_dir_fd"] == rc["src_dir_fd"]
        assert rc["dst"] == "locate.mp3"

    assert out.read_bytes() == payload
    assert agent.read_bytes() == payload
    assert stat.S_IMODE(out.stat().st_mode) == 0o644
    assert stat.S_IMODE(agent.stat().st_mode) == 0o644
    assert list(out.parent.iterdir()) == [out]
    assert list(agent.parent.iterdir()) == [agent]
    assert f"{out} {agent}" in capsys.readouterr().out


def test_main_refuses_symlink_targets_and_parents_before_ffmpeg(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")

    def _never_run(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("ffmpeg must not execute for unsafe destinations")

    monkeypatch.setattr(subprocess, "run", _never_run)

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_file = real_dir / "real.mp3"
    real_file.write_bytes(b"real")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    link_file = real_dir / "link.mp3"
    link_file.symlink_to(real_file)
    normal_agent = tmp_path / "agent"
    normal_agent.mkdir()

    cases = [
        (link_file, normal_agent / "locate.mp3"),
        (real_dir / "locate.mp3", link_file),
        (link_dir / "locate.mp3", normal_agent / "locate.mp3"),
        (real_dir / "locate.mp3", link_dir / "locate.mp3"),
        (real_dir, normal_agent / "locate.mp3"),
        (real_dir / ".." / "real" / "locate.mp3", normal_agent / "locate.mp3"),
        (real_dir / "bad\x00name.mp3", normal_agent / "locate.mp3"),
    ]
    for out_path, agent_path in cases:
        monkeypatch.setattr(mod, "OUT", out_path)
        monkeypatch.setattr(mod, "AGENT_COPY", agent_path)
        assert mod.main() == 1
        assert capsys.readouterr().err


def test_main_allows_root_os_var_symlink_but_rejects_deeper_or_nonroot_symlinks(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_var = tmp_path / "private" / "var"
    out_dir = fake_var / "folders" / "termux"
    agent_dir = fake_var / "folders" / "agent"
    out_dir.mkdir(parents=True)
    agent_dir.mkdir(parents=True)
    deep_link = fake_var / "folders" / "link_sub"
    deep_link.symlink_to(out_dir)
    deep_var_link = fake_var / "folders" / "var"
    deep_var_link.symlink_to(out_dir)

    real_open = os.open
    real_close = os.close
    real_lstat = os.lstat
    root_fds: set[int] = set()
    root_var_fallbacks = 0
    lstat_uid = 0

    def _spy_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal root_var_fallbacks
        if path == "/" and dir_fd is None:
            fd = real_open(path, flags, mode)
            root_fds.add(fd)
            return fd
        if path == "var" and dir_fd in root_fds:
            if flags & os.O_NOFOLLOW:
                raise OSError(errno.ELOOP, "simulated macOS root /var symlink")
            assert flags == (os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            root_var_fallbacks += 1
            return real_open(str(fake_var), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def _spy_close(fd: int) -> None:
        root_fds.discard(fd)
        real_close(fd)

    def _spy_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
        if path == "var" and dir_fd in root_fds:
            return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, lstat_uid, 0, 0, 0, 0, 0))
        if dir_fd is None:
            return real_lstat(path)
        return real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(os, "lstat", _spy_lstat)
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")

    payload = b"ID3fake-macos-var-mp3"
    _make_fake_ffmpeg(monkeypatch, payload=payload)
    monkeypatch.setattr(mod, "OUT", Path("/var/folders/termux/locate.mp3"))
    monkeypatch.setattr(mod, "AGENT_COPY", Path("/var/folders/agent/locate.mp3"))
    assert mod.main() == 0
    assert root_var_fallbacks == 2
    assert (out_dir / "locate.mp3").read_bytes() == payload
    assert (agent_dir / "locate.mp3").read_bytes() == payload
    capsys.readouterr()

    def _never_run(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("ffmpeg must not execute for unsafe symlinked parent")

    monkeypatch.setattr(subprocess, "run", _never_run)

    # Deeper symlinked directory under /var/folders must fail closed before ffmpeg.
    monkeypatch.setattr(mod, "OUT", Path("/var/folders/link_sub/locate.mp3"))
    assert mod.main() == 1
    assert "symlinked parent directory" in capsys.readouterr().err

    # Deeper directory named "var" (idx >= 1) must still fail closed before ffmpeg.
    monkeypatch.setattr(mod, "OUT", Path("/var/folders/var/locate.mp3"))
    assert mod.main() == 1
    assert "symlinked parent directory" in capsys.readouterr().err

    # Non-root-owned root /var symlink must fail closed before ffmpeg.
    lstat_uid = 1000
    monkeypatch.setattr(mod, "OUT", Path("/var/folders/termux/locate.mp3"))
    assert mod.main() == 1
    assert "symlinked parent directory" in capsys.readouterr().err


def test_main_sanitizes_ffmpeg_errors_and_handles_empty_or_symlink_output(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, agent = _install_fake_outputs(mod, monkeypatch, tmp_path)
    out.write_bytes(b"orig")
    agent.write_bytes(b"orig")
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")

    secret = _join("sk-", "proj-", "aaaa1111aaaa1111aaaa1111")
    _make_fake_ffmpeg(monkeypatch, returncode=1, stderr=_join("\x1b[31mboom\x1b[0m\n", "tok", "en=", secret))
    assert mod.main() == 1
    err = capsys.readouterr().err
    assert secret not in err
    assert "\x1b" not in err
    assert err.count("\n") == 1
    assert "[REDACTED]" in err
    assert out.read_bytes() == b"orig"

    _make_fake_ffmpeg(monkeypatch, payload=b"", returncode=0)
    assert mod.main() == 1
    assert "empty" in capsys.readouterr().err
    assert out.read_bytes() == b"orig"

    _make_fake_ffmpeg(monkeypatch, payload=b"abc", returncode=0, make_symlink=True)
    assert mod.main() == 1
    assert capsys.readouterr().err
    assert out.read_bytes() == b"orig"

    _make_fake_ffmpeg(
        monkeypatch,
        exc=subprocess.TimeoutExpired(["ffmpeg"], 60, stderr=_join("Author", "ization: Bea", "rer ", secret)),
    )
    assert mod.main() == 1
    err = capsys.readouterr().err
    assert "timed out" in err
    assert secret not in err
    assert "[REDACTED]" in err

    _make_fake_ffmpeg(monkeypatch, exc=OSError(f"exec fail {secret}"))
    assert mod.main() == 1
    err = capsys.readouterr().err
    assert secret not in err
    assert "[REDACTED]" in err

    _make_fake_ffmpeg(monkeypatch, exc=KeyboardInterrupt())
    assert mod.main() == 130
    assert "interrupted" in capsys.readouterr().err


def test_main_cleans_up_staged_temps_when_replace_fails(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, agent = _install_fake_outputs(mod, monkeypatch, tmp_path)
    out.write_bytes(b"keep-out")
    agent.write_bytes(b"keep-agent")
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")
    _make_fake_ffmpeg(monkeypatch, payload=b"new-bytes")

    def _boom_replace(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("rename failed")

    monkeypatch.setattr(os, "replace", _boom_replace)
    assert mod.main() == 1
    assert "rename failed" in capsys.readouterr().err
    assert out.read_bytes() == b"keep-out"
    assert agent.read_bytes() == b"keep-agent"
    assert list(out.parent.iterdir()) == [out]
    assert list(agent.parent.iterdir()) == [agent]


# --- sanitize_diagnostic() delegation to control/lib/diag_redact.py ---


def test_sanitize_diagnostic_delegates_to_diag_redact(mod: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod.REDACTED == diag_redact.REDACTED
    assert str(REPO_ROOT / "control" / "lib") in sys.path

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod.sanitize_diagnostic("hello") == "delegated"
    assert mod.sanitize_diagnostic("world", max_len=42) == "delegated"
    assert mod.sanitize_diagnostic("unbounded", max_len=None) == "delegated"
    assert calls == [
        ("hello", mod.MAX_DIAGNOSTIC_CHARS, True),
        ("world", 42, True),
        ("unbounded", None, True),
    ]


def test_sanitize_diagnostic_coercion_truncation_and_controls(mod: ModuleType) -> None:
    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod.sanitize_diagnostic(bytearray(b"line1\nline2")) == "line1 line2"
    assert mod.sanitize_diagnostic(memoryview(b"mem\tview")) == "mem view"
    assert mod.sanitize_diagnostic("abc", max_len=0) == ""

    dirty = "ok\x1b[31mred\x1b[0m\x1b]0;title\x07\u202e\u200b\ud800\r\nnext"
    cleaned = mod.sanitize_diagnostic(dirty)
    for bad in ("\x1b", "\x07", "title", "\u202e", "\u200b", "\ud800", "\r", "\n"):
        assert bad not in cleaned
    assert cleaned == "okred next"
    assert mod.sanitize_diagnostic(cleaned) == cleaned

    tok = _join("sk-", "proj-", "aaaa1111aaaa1111aaaa1111")
    trunc = mod.sanitize_diagnostic(f"prefix {tok} suffix", max_len=14)
    assert tok not in trunc
    assert len(trunc) <= 14
    assert "[RED" not in trunc


def test_sanitize_diagnostic_redacts_secrets_and_preserves_benign(mod: ModuleType) -> None:
    import diag_redact

    tok = _join("sk-", "proj-", "aaaa1111aaaa1111aaaa1111")
    pw = _join("pass", "1111", "pass")
    val = _join("aaaa1111", "bbbb2222")
    mac = _join("11112222", "33334444")

    probes = [
        (f"err {tok}", tok),
        (_join("ht", "tps://user:", pw, "@example.com/api"), pw),
        (_join("Author", "ization: Bea", "rer ", val), val),
        (_join("tok", "en=", val), val),
        (_join("cu", "rl -u user:", pw, " https://example.com"), pw),
        (_join("Private-", "MAC: ", mac), mac),
    ]
    for raw, needle in probes:
        out = mod.sanitize_diagnostic(raw)
        assert needle not in out
        assert mod.REDACTED in out
        assert out == diag_redact.sanitize_diagnostic(raw, max_len=mod.MAX_DIAGNOSTIC_CHARS, single_line=True)
        assert mod.sanitize_diagnostic(out) == out

    preserved = [
        "ffmpeg: error while opening encoder libmp3lame",
        "git push -u origin main",
        "token_ttl=3600",
        "Contact support@example.org for details",
    ]
    for text in preserved:
        assert mod.sanitize_diagnostic(text) == text
