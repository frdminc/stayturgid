from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import numpy as np
import pytest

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


def test_main_sanitizes_ffmpeg_errors_and_handles_empty_or_symlink_output(
    mod: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, agent = _install_fake_outputs(mod, monkeypatch, tmp_path)
    out.write_bytes(b"orig")
    agent.write_bytes(b"orig")
    monkeypatch.setattr(mod.shutil, "which", lambda _name: "/usr/bin/ffmpeg")

    secret = _join("sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx")
    _make_fake_ffmpeg(monkeypatch, returncode=1, stderr=f"\x1b[31mboom\x1b[0m token={secret}")
    assert mod.main() == 1
    err = capsys.readouterr().err
    assert secret not in err
    assert "\x1b" not in err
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
        exc=subprocess.TimeoutExpired(["ffmpeg"], 60, stderr=f"Authorization: Bearer {secret}"),
    )
    assert mod.main() == 1
    err = capsys.readouterr().err
    assert "timed out" in err
    assert secret not in err

    _make_fake_ffmpeg(monkeypatch, exc=OSError(f"exec fail {secret}"))
    assert mod.main() == 1
    err = capsys.readouterr().err
    assert secret not in err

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


# --- sanitize_diagnostic(): core, webhooks, OVH, extra, trail_cli, ANSI, pres, idempotency, timing ---


def test_sanitize_core_secrets(mod: ModuleType) -> None:
    openai_sk = _join("sk-", "proj-", "AbCdEf1234567890GhIjKlMn")
    google_aiza = _join("AI", "zaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
    gitlab_pat = _join("gl", "pat-", "AbCdEf1234567890.01.xy")
    ghp_tok = _join("gh", "p_", "1234567890AbCdEfGhIjKlMnOpQr")
    hf_tok = _join("hf_", "AbCdEfGhIjKlMnOpQrStUvWx")
    jwt = _join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTYifQ", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y")
    pem_body = _join("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", "ABCDEFGH")
    dash5 = "-" * 5
    pem = _join(dash5, "BEGIN PRIVATE KEY", dash5, "\n", pem_body, "\n", dash5, "END PRIVATE KEY", dash5)
    pem_trunc = _join(dash5, "BEGIN RSA PRIVATE KEY", dash5, "\n", pem_body)
    pgp = _join(
        dash5, "BEGIN PGP PRIVATE KEY BLOCK", dash5, "\n", pem_body, "\n", dash5, "END PGP PRIVATE KEY BLOCK", dash5
    )
    ppk_hash = _join("deadbeef", "0123456789abcdef0123456789abcdef")
    ppk_mac = _join("cafebabe", "0123456789abcdef0123456789abcdef0123456789abcdef")
    ppk_b64 = _join("AAAAB3NzaC1yc2EAAAADAQABAAABAQ", "XYZ123456")
    ppk_esc = _join("Private-Lines: 2\\n", ppk_b64, "\\n", ppk_b64, "\\nPrivate-MAC: ", ppk_mac)
    age_tail_u = _join("QPZRY9X8", "GF2TVDW0", "S3JN54KHCE")
    age_upper = _join("AGE", "-SECRET-", "KEY-1") + age_tail_u
    age_lower = age_upper.lower()
    der_b64 = _join("MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", "0123456789abcdefghijklmnopqrst")
    ed_der = _join("MC4CAQAw", "BQYDK2VwBCIEI", "0123456789abcdef0123456789abcdef0123456789ab")
    cookie_val = _join("sid=", "alpha987654", "; csrf=", "beta123456")
    digest_resp = _join("a1b2c3d4e5f6", "0011223344556677")

    probes = [
        (f"err {openai_sk}", openai_sk),
        (f"err {google_aiza}", google_aiza),
        (f"err {gitlab_pat}", gitlab_pat),
        (f"err {ghp_tok}", ghp_tok),
        (f"err {hf_tok}", hf_tok),
        (f"err {jwt}", jwt),
        (f"Cookie: {cookie_val}", "alpha987654"),
        (f"Set-Cookie: {cookie_val}", "beta123456"),
        (f'Authorization: Digest username="alice", realm="api", nonce="nn99", response="{digest_resp}"', digest_resp),
        (f'Digest username="alice", response="{digest_resp}"', digest_resp),
        (pem, pem_body),
        (pem_trunc, pem_body),
        (pgp, pem_body),
        (f"Private-Hash: {ppk_hash}", ppk_hash),
        (f"Private-MAC: {ppk_mac}", ppk_mac),
        (ppk_esc, ppk_b64),
        (ppk_esc, ppk_mac),
        (f"k={age_upper}", age_upper),
        (f"k={age_lower}", age_lower),
        (f"der={der_b64}", der_b64),
        (f"der={ed_der}", ed_der),
        (_join("https://", "user%40dom:p%40ss%3Aw", "@example.com/api"), "p%40ss%3Aw"),
        (_join("tok%2Fsec", "@example.com/api/v1"), "tok%2Fsec"),
        (_join("https%3A%2F%2F", "usr1%3Apwd9", "%40example.com%2Fapi"), "usr1%3Apwd9"),
        (_join("https%253A%252F%252F", "usr2%253Apwd8", "%2540example.com%252Fapi"), "usr2%253Apwd8"),
        (_join("https%253A%252F%252F", "usr3:pwd7", "%40example.com%252Fapi"), "usr3:pwd7"),
        (_join("usr4%253Apwd6", "@example.com"), "usr4%253Apwd6"),
        (_join("usr5:pwd5", "%2540example.com"), "usr5:pwd5"),
    ]
    for raw, needle in probes:
        out = mod.sanitize_diagnostic(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r}"
        assert "[REDACTED]" in out
        assert mod.sanitize_diagnostic(out) == out


def test_sanitize_webhooks_and_ovh(mod: ModuleType) -> None:
    d_tok = _join("AbCdEfGh", "_1234567890-xyz")
    s_tok = _join("xYz", "987654", "short")
    ovh_ck = _join("ck_", "99887766554433221100aabbccddeeff")
    ovh_ak = _join("ak_", "1122334455667788")
    ovh_as = _join("as_", "aabbccddeeff00112233445566778899")

    probes = [
        (_join("https://discord.com/api/webhooks/", "7/", d_tok), d_tok),
        (_join("https://canary.discordapp.com/api/v10/webhooks/", "1234567890123456789012/", d_tok), d_tok),
        (_join("https://hooks.slack.com/services/", "T1/B2/", s_tok), s_tok),
        (_join("https://hooks.slack-gov.com/services/", "T01/B02/", s_tok), s_tok),
        (f"ovh_consumer_key={ovh_ck}", ovh_ck),
        (f"https://api.example/op?ovh_consumer_key={ovh_ck}&ok=1", ovh_ck),
        (f"https://api.example/op?consumer_key={ovh_ck}&ok=1", ovh_ck),
        (f'"{_join("ovh_cons_key")}": "{ovh_ck}"', ovh_ck),
        (f"ovh_app_key={ovh_ak}", ovh_ak),
        (f"ovh_application_secret={ovh_as}", ovh_as),
        (f"X-Ovh-Consumer: {ovh_ck}", ovh_ck),
    ]
    for raw, needle in probes:
        out = mod.sanitize_diagnostic(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r}"
        assert "[REDACTED]" in out
        assert mod.sanitize_diagnostic(out) == out


def test_sanitize_extra_and_trail_cli(mod: ModuleType) -> None:
    pw = _join("S3cr3t", "Pass99")
    sig = _join("dead", "beef", "9988776655")
    esc_pw = _join("my", "Esc", r"\"Pw", "42")

    extra_probes = [
        (f"https://[REDACTED]:{pw}@example.com/a", pw),
        (f"https://[REDACTED]@{pw}@example.com/a", pw),
        (f"token=[REDACTED]{pw}", pw),
        (f"Authorization: Bearer [REDACTED]{pw}", pw),
        (f"Cookie: [REDACTED]; sid={pw}", pw),
        (f"x=//[REDACTED]:{pw}@example.com/a", pw),
        (f"x=//={pw}@example.com/a", pw),
        (f"/:{pw}@example.com", pw),
        (f"//:{pw}@example.com/path", pw),
        (f"///:{pw}@example.com", pw),
        (f"https:///:{pw}@example.com", pw),
        (f"https://[REDACTED]@{pw}_tok", pw),
        (f"[REDACTED]@{pw}_tok", pw),
        (_join(r"{\"password\":\"", esc_pw, r"\"}"), "myEsc"),
        (_join(r"{\"url\":\"https:\/\/user:", pw, r"@example.com\/path\"}"), pw),
        (f"https://example.com/dl?sig={sig}&ok=1", sig),
        (f"https://example.com/dl?X-Amz-Signature={sig}&ok=1", sig),
        (f"https://example.com/dl?X-Amz-Security-Token={sig}&ok=1", sig),
        (f"https://example.com/dl?X-Goog-Signature={sig}&ok=1", sig),
        (f"next=https%3A%2F%2Fexample.com%2F%3Fsig%3D{sig}%26ok%3D1", sig),
        (f"next=https%253A%252F%252Fexample.com%252F%253Fsig%253D{sig}%2526ok%253D1", sig),
        (f"foo%40bar%2F{pw}@example.com/path", pw),
        (f"https%3a%2f%2fuser%3a{pw}%40example.com%2fp", pw),
        (f"https%253A%252F%252Fuser:{pw}%2540example.com%2Fp", pw),
        ("Bearer [REDACTED]lowercase", "lowercase"),
        ("Authorization: Bearer [REDACTED]lowercase", "lowercase"),
        (_join('{"k":"Private-Lines: 1\\n', pw, '"}'), pw),
        (f"auth failed: password is {pw}", pw),
        (f"authenticated with password {pw}", pw),
        (f"using password '{pw}'", pw),
        (f"bad password {pw}", pw),
    ]
    for raw, needle in extra_probes:
        out = mod.sanitize_diagnostic(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r}"
        assert "[REDACTED]" in out
        assert mod.sanitize_diagnostic(out) == out

    # Idempotency check on tricky delimiter-smuggling shapes.
    for shape in [
        "x=//[REDACTED]@[REDACTED] ",
        "//=[REDACTED] ",
        "https://[REDACTED]:[REDACTED]@example.com/path",
        "token=[REDACTED]",
    ]:
        once = mod.sanitize_diagnostic(shape)
        assert mod.sanitize_diagnostic(once) == once

    # 7+ trailing CLI credential flag patterns.
    cli_probes = [
        (f"tool --password {pw}", pw),
        (f"tool --token={pw}", pw),
        (f"tool --api-key {pw}", pw),
        (f"tool --secret={pw}", pw),
        (_join("curl ", "-u ", "alice", ":", pw, " https://example.com"), pw),
        (f"sshpass -p {pw} ssh host", pw),
        (f"redis-cli -a {pw}", pw),
        (f"mysql -u root -p{pw}", pw),
        (f"docker login -p {pw} registry.example", pw),
        (f"openssl pkey -pass pass:{pw}", pw),
    ]
    for raw, needle in cli_probes:
        out = mod.sanitize_diagnostic(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r}"
        assert "[REDACTED]" in out
        assert mod.sanitize_diagnostic(out) == out


def test_sanitize_ansi_and_invisible_controls(mod: ModuleType) -> None:
    samples = [
        "\x1b[31merr\x1b[0m",
        "\x1b[38;2;255;0;0mrgb\x1b[0m",
        "\x1b[38:5:196mcol\x1b[0m",
        "\x1b[?25lhide\x1b[?25h",
        "\x1b[2J\x1b[Hcls",
        "\x1b[31",
        "\x9b31mc1\x9b0m",
        "\x1b]0;title\x07msg",
        "\x1b]8;;https://evil.example\x07link\x1b]8;;\x07",
        "\x1b]52;c;secret\x1b\\ok",
        "\x9d0;title\x9cok",
        "\x1bP+q41\x1b\\ok",
        "\x1bXsos\x1b\\ok",
        "\x1b^pm\x1b\\ok",
        "\x1b_Gapc\x1b\\ok",
        "\x1bkscr\x1b\\ok",
        "\x1b(B\x1b$B\x1b$(C\x1b%G\x1b#8iso",
        "\x0e\x0fshift",
        "\x1bc\x1b7\x1b8esc",
        "\x1blone",
        "a\rb\x07\x08\x0b\x0c\x7f\x85c",
        "zw\u200b\u200c\u200d\u200e\u200fsp",
        "alm\u061cbidi\u202e\u202c\u2066\u2069x",
        "fmt\u00ad\u2060\ufeff\ufe0f\u2028\u2029y",
        "tag\U000e0041\U000e0100z",
        "sur\ud800\udfffq",
    ]
    for sample in samples:
        out = mod.sanitize_diagnostic(sample)
        assert "\x1b" not in out
        assert "\r" not in out
        assert "\x07" not in out
        assert "\x08" not in out
        assert "\u200b" not in out
        assert "\u061c" not in out
        assert "\u202e" not in out
        assert "\U000e0041" not in out
        assert not any(0xD800 <= ord(ch) <= 0xDFFF for ch in out)
        assert "evil.example" not in out
        assert mod.sanitize_diagnostic(out) == out

    # Ensure zero-width obfuscation cannot evade token redaction.
    obf = _join("s\u200bk-", "proj-", "AbCd\u061cEf1234567890GhIj")
    assert "[REDACTED]" in mod.sanitize_diagnostic(obf)


def test_sanitize_preserves_benign_diagnostics(mod: ModuleType) -> None:
    preserved = [
        "hf_helper credential check ok",
        "missing bearer token in request",
        "Bearer token expired; re-authenticate",
        "token expired: no token provided",
        "token=expired token=none token: missing",
        "token_ttl=3600 token_ttl: 300 --token-ttl 60",
        "git push -u origin cloud/branch",
        "Contact support@example.org for details",
        "git@github.com:org/repo.git",
        "https://example.com/@alice/posts?page=2",
        "docker run -p 8080:80 app:latest",
        "password is incorrect",
        "ffmpeg: error while opening encoder libmp3lame",
    ]
    for text in preserved:
        assert mod.sanitize_diagnostic(text) == text


def test_sanitize_truncates_after_redaction_without_splitting_marker(mod: ModuleType) -> None:
    tok = _join("sk-", "proj-", "AbCdEf1234567890GhIjKlMn")
    out = mod.sanitize_diagnostic(f"prefix {tok} suffix", max_len=24)
    assert tok not in out
    assert len(out) <= 24
    assert "[REDAC..." not in out


def test_sanitize_linear_performance_and_scaling(mod: ModuleType) -> None:
    adversarial_inputs = [
        "https://" + "/" * 50000,
        "/" * 50000 + "@example.com",
        "a:b@" * 12500,
        "\x1b]" * 25000,
        "-u " * 15000,
        "MII" * 20000,
        "x://" * 50000 + "@",
        "=//" * 50000 + "@",
        "https://" + "a@" * 25000,
        "https://" + "a@ " * 16667,
        "x://[REDACTED]:[REDACTED] " * 5000,
        "Bearer " + "//[REDACTED] " * 5000,
    ]
    for payload in adversarial_inputs:
        timings: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            mod.sanitize_diagnostic(payload)
            timings.append(time.perf_counter() - t0)
        timings.sort()
        assert timings[1] < 0.50, f"slow ({timings[1]:.4f}s) on len={len(payload)}"

    def _median(s: str) -> float:
        vals: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            mod.sanitize_diagnostic(s)
            vals.append(time.perf_counter() - t0)
        vals.sort()
        return vals[1]

    small = "https://" + "/" * 15000 + " " + "/" * 15000 + "@example.com"
    large = "https://" + "/" * 60000 + " " + "/" * 60000 + "@example.com"
    t_small = max(_median(small), 1e-4)
    t_large = _median(large)
    ratio = t_large / t_small
    assert ratio < 12.0, f"non-linear scaling ratio={ratio:.2f} (small={t_small:.4f}s, large={t_large:.4f}s)"


def test_sanitize_wave2_regressions(mod: ModuleType) -> None:
    pw = _join("S3cr3t", "Pass99")
    dotted_pw = _join("ab.", "123_tok")
    sec1_tail = _join("I1234567890abcdef", "1234567890abcdef1234567890abcdef1234567890ab")
    sec1_key = _join("MHc", "CAQEE", sec1_tail)
    teams_guid = _join("11111111-2222-3333-4444-555555555555", "@", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    tg_bot = _join("https://api.telegram.org/bot", "123456789:", pw, "/sendMessage")

    probes = [
        (f"Authorization%3A%20Bearer%20{pw}", pw),
        (f"Authorization%253A%2520Bearer%2520{pw}", pw),
        (f"Authorization%3A+Bearer+{pw}", pw),
        (f"Bearer%20{pw}", pw),
        (f"Bearer%2520{pw}", pw),
        (f"Authorization%3A%20Bearer%20[REDACTED] {pw}", pw),
        (f"Authorization%3A%20Bearer%20[REDACTED]%20{pw}", pw),
        (f"Authorization%3A%20Bearer%20{pw}%20extra", pw),
        (f"Cookie%3A%20sid%3D{pw}", pw),
        (f"Cookie%3A%20myfoo%3D{pw}", pw),
        (f"Cookie%3A%20a%3D1%3B%20myfoo%3D{pw}", pw),
        (f"Cookie%3A%20[REDACTED]; myfoo={pw}", pw),
        (f"Set-Cookie%3A%20myfoo%3D{pw}%3B%20HttpOnly", pw),
        (f"Cookie%253A%2520myfoo%253D{pw}", pw),
        (f"token%3A%20{pw}", pw),
        (f"token=[REDACTED] {pw}", pw),
        (f"token: [REDACTED] {pw}", pw),
        (f"token=[REDACTED] /{pw}", pw),
        (f"https://[REDACTED]/{pw}@example.com/p", pw),
        (f"https://[REDACTED]%2F{pw}%40example.com%2Fp", pw),
        (f"https://[REDACTED]/:{pw}@example.com", pw),
        (f"https://[REDACTED]:{pw}", pw),
        (f"https://[REDACTED]/{pw}", pw),
        (f"x=//[REDACTED]/{pw}", pw),
        (f"x=/[REDACTED]/{pw}@example.com", pw),
        (f"x=/[REDACTED] {pw}", pw),
        (f"url=//[REDACTED] [REDACTED] {pw}", pw),
        (f"//=[REDACTED] {pw}", pw),
        (f"Bearer //[REDACTED] [REDACTED] {pw}", pw),
        (f"u/{pw}@example.com/p", pw),
        (f"u/{pw}@example.com", pw),
        (f"u%2F{pw}%40example.com%2Fp", pw),
        (f"u/{pw}:[REDACTED]@example.com/p", pw),
        (f"u/{pw}:[REDACTED]", pw),
        (f"u%2F{pw}%3A[REDACTED]", pw),
        (f"u%2F{pw}%3A[REDACTED]%40example.com%2Fp", pw),
        (f"u:{pw}/x@example.com/p", pw),
        (f"u%3A{pw}%2Fx%40example.com%2Fp", pw),
        (f"@{pw}/host", pw),
        (f"%40{pw}%2Fhost", pw),
        (f"%2540{pw}%252Fhost", pw),
        (f"u@{pw}/example.com/p", pw),
        (f"u%40{pw}%2Fexample.com/p", pw),
        (f"u%2540{pw}%252Fexample.com%252Fp", pw),
        (f"x@{pw}/y", pw),
        (f"u@{dotted_pw}/example.com/p", dotted_pw),
        (f"k={sec1_key}", sec1_tail),
        (_join("ovh_cons_key='", pw, "'"), pw),
        (f"OVH_APP_KEY={pw}", pw),
        (_join("https://outlook.office.com/webhook/", teams_guid, "/IncomingWebhook/", pw, "/9999"), pw),
        (_join("https://outlook.office365.com/webhook/", teams_guid, "/IncomingWebhook/", pw, "/9999"), pw),
        (_join("https://tenant.webhook.office365.com/webhookb2/", pw), pw),
        (_join("https://webhook.office.com/webhookb2/", pw), pw),
        (_join("https://prod-00.westus.logic.azure.com:443/workflows/", pw, "/triggers/manual/paths/invoke"), pw),
        (
            _join(
                "https://org.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/",
                pw,
                "/triggers/manual/paths/invoke",
            ),
            pw,
        ),
        (tg_bot, pw),
    ]
    for raw, needle in probes:
        out = mod.sanitize_diagnostic(raw)
        assert needle not in out, f"leaked {needle!r} in {out!r}"
        assert "[REDACTED]" in out
        assert mod.sanitize_diagnostic(out) == out

    curl_u = _join("cu", "rl", " ", "-u", " ")
    user_sep = _join("alice", ":")
    tc_cases = [
        (_join(curl_u, user_sep, pw, "."), "curl -u [REDACTED]."),
        (_join(curl_u, user_sep, pw, ","), "curl -u [REDACTED],"),
        (_join(curl_u, user_sep, pw, ";"), "curl -u [REDACTED];"),
        (_join(curl_u, user_sep, pw, ")"), "curl -u [REDACTED])"),
        (_join(curl_u, '"', user_sep, pw, '"'), 'curl -u "[REDACTED]"'),
        (_join(curl_u, "'", user_sep, pw, "'"), "curl -u '[REDACTED]'"),
        (_join(curl_u, user_sep, pw, " ok"), "curl -u [REDACTED] ok"),
    ]
    for raw, expected in tc_cases:
        out = mod.sanitize_diagnostic(raw)
        assert out == expected, f"got {out!r}, expected {expected!r}"
        assert mod.sanitize_diagnostic(out) == out

    preserved = [
        "mailto:alice@example.org",
        "foo/bar/@alice/posts",
        "https://[REDACTED]/api/v1/health",
        "token=[REDACTED] ok",
        "token: [REDACTED] missing",
        "@types/node",
        "cli --token=[REDACTED] ok",
        "x=//[REDACTED]@[REDACTED] ",
        "//=[REDACTED] ",
        "https://[REDACTED]:[REDACTED]@example.com/path",
    ]
    for text in preserved:
        assert mod.sanitize_diagnostic(text) == text
