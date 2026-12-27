#!/usr/bin/env python3
"""Generate the battery "locate me" clip: device/termux/assets/battery-colors/locate.mp3,
plus the copy stayturgid-agent plays (app/src/main/res/raw/locate.mp3, 2026-10-08).

Design (2026-10-05): broadband sounds with sharp onsets are much easier to locate than
pure tones, which the ear localizes worst between 1 and 4 kHz (IRSST / University of
Ottawa reverse-alarm studies: broadband alarms gave markedly better localization and far
fewer front-back confusions). To keep it pleasant rather than a hiss, each note is a
rising major-triad marimba-like strike (rich, inharmonic partials spread across the
spectrum) with a short filtered-noise "tick" on the attack, repeated with gaps so every
onset is a fresh localization cue. 4.0 s long; the player loops it.

    python3 control/tools/gen_locate_sound.py   # needs numpy + ffmpeg (libmp3lame)
"""

from __future__ import annotations

import errno
import math
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import wave
from pathlib import Path
from typing import Any

import numpy as np

SR = 44100
CLIP_SEC = 4.0  # keep in sync with SOUND_CLIP_SEC in stayturgid_battery_alarm.py
ROOT = Path(__file__).resolve().parents[2]
_LIB_DIR = str(ROOT / "control" / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from diag_redact import REDACTED as REDACTED
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

OUT = ROOT / "device/termux/assets/battery-colors/locate.mp3"
AGENT_COPY = ROOT / "device/native-agent/app/src/main/res/raw/locate.mp3"
NOTES = [659.25, 830.61, 987.77, 1318.5]  # E5 G#5 B5 E6
PARTIALS = [(1.0, 1.0, 0.9), (2.0, 0.5, 0.5), (3.0, 0.35, 0.35), (4.07, 0.3, 0.22), (6.8, 0.2, 0.12)]

RNG = np.random.default_rng(7)  # fixed seed: regenerating gives the same file

MAX_FREQ_HZ = 20000.0
MAX_DUR_SEC = 30.0
MAX_SAMPLE_RATE = 384000
MAX_CLIP_SEC = 60.0
FFMPEG_TIMEOUT_SEC = 60
MAX_MP3_BYTES = 16 * 1024 * 1024
MAX_DIAGNOSTIC_CHARS = 2000

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ROOT_OS_SYMLINKS = frozenset({"var", "tmp", "etc"})


def sanitize_diagnostic(text: object, *, max_len: int | None = MAX_DIAGNOSTIC_CHARS) -> str:
    """Strip terminal/invisible controls and redact credentials via shared diag_redact."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


# --- Validation & safe atomic file installation ---


def _emit_error(message: str) -> None:
    sanitized = sanitize_diagnostic(message, max_len=MAX_DIAGNOSTIC_CHARS)
    sys.stderr.write(f"gen_locate_sound: {sanitized or 'error'}\n")


def _validate_positive_finite(value: object, name: str, *, maximum: float) -> float:
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, float, np.integer, np.floating)):
        raise ValueError(f"{name} must be a real number")
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} exceeds maximum {maximum}") from exc
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite")
    if num <= 0.0:
        raise ValueError(f"{name} must be > 0")
    if num > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return num


def _validate_sample_rate(value: object) -> int:
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, np.integer)):
        raise ValueError("SR must be a positive integer")
    sr = int(value)
    if sr <= 0 or sr > MAX_SAMPLE_RATE:
        raise ValueError(f"SR must be between 1 and {MAX_SAMPLE_RATE}")
    return sr


def _validate_target_path(target: Path) -> Path:
    raw = str(target)
    if "\x00" in raw:
        raise ValueError(f"destination path contains NUL byte: {target}")
    if target.name in ("", ".", ".."):
        raise ValueError(f"destination must be a file path: {target}")
    if ".." in target.parts:
        raise ValueError(f"destination path must not contain '..': {target}")
    return target if target.is_absolute() else Path.cwd() / target


def _open_parent_dir_no_symlink(target: Path) -> tuple[int, str]:
    path = _validate_target_path(target)
    base_flags = os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC
    dir_flags = base_flags | _O_NOFOLLOW
    eloop_errnos = (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP))
    symlink_dir_errnos = (*eloop_errnos, errno.ENOTDIR)
    cur_fd = os.open("/", dir_flags)
    try:
        for idx, part in enumerate(path.parent.parts[1:]):
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in symlink_dir_errnos:
                    try:
                        link_st = os.lstat(part, dir_fd=cur_fd)
                    except OSError:
                        link_st = None
                    if link_st is not None and stat.S_ISLNK(link_st.st_mode):
                        # On macOS, /var, /tmp, and /etc are root-owned OS symlinks to private/*.
                        if idx == 0 and part in _ROOT_OS_SYMLINKS and link_st.st_uid == 0:
                            next_fd = os.open(part, base_flags, dir_fd=cur_fd)
                        else:
                            raise OSError(errno.ELOOP, f"refusing symlinked parent directory for {target}") from exc
                    elif exc.errno in eloop_errnos:
                        raise OSError(errno.ELOOP, f"refusing symlinked parent directory for {target}") from exc
                    else:
                        raise
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd, path.name


def _assert_target_safe(parent_fd: int, name: str, target: Path) -> None:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"refusing symlink target: {target}")
    if stat.S_ISDIR(st.st_mode):
        raise OSError(errno.EISDIR, f"refusing directory target: {target}")
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"refusing non-regular target: {target}")


def _write_temp_in_dir(parent_fd: int, target_name: str, data: bytes) -> str:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    stem = target_name[:64]
    last_exc: FileExistsError | None = None
    for _ in range(16):
        tmp_name = f".{stem}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
        except FileExistsError as exc:
            last_exc = exc
            continue
        try:
            view = memoryview(data)
            written_total = 0
            while written_total < len(view):
                written = os.write(fd, view[written_total:])
                if written <= 0:
                    raise OSError(errno.EIO, f"short write while staging {target_name}")
                written_total += written
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            raise
        os.close(fd)
        return tmp_name
    raise OSError(errno.EEXIST, f"could not allocate unique temp file for {target_name}") from last_exc


def _read_regular_no_symlink(path: Path, *, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"generated file is not a regular file: {path}")
        if st.st_size <= 0:
            raise ValueError(f"generated MP3 is empty: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"generated MP3 exceeds {max_bytes} bytes: {path}")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        data = fh.read(max_bytes + 1)
    if not data:
        raise ValueError(f"generated MP3 is empty: {path}")
    if len(data) > max_bytes:
        raise ValueError(f"generated MP3 exceeds {max_bytes} bytes: {path}")
    return data


def _write_wav_no_symlink(wav: Path, sr: int, pcm_bytes: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(str(wav), flags, 0o600)
    try:
        fh = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        with wave.open(fh, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(sr)
            w.writeframes(pcm_bytes)


def strike(freq: float, dur: float = 0.6) -> Any:
    sr = _validate_sample_rate(SR)
    freq_hz = _validate_positive_finite(freq, "freq", maximum=MAX_FREQ_HZ)
    dur_sec = _validate_positive_finite(dur, "dur", maximum=MAX_DUR_SEC)
    sample_count = int(sr * dur_sec)
    if sample_count <= 0:
        raise ValueError("dur must produce at least one sample")
    t = np.arange(sample_count) / sr
    tone = sum(a * np.sin(2 * np.pi * freq_hz * k * t) * np.exp(-t / d) for k, a, d in PARTIALS)
    noise = RNG.standard_normal(t.size) * np.exp(-t / 0.025)
    noise = np.convolve(noise, [1, -0.6], mode="same")  # tilt toward highs for a crisp tick
    attack = np.minimum(1.0, t / 0.002)
    return attack * (0.75 * tone / 2.5 + 0.35 * noise)


def main() -> int:
    opened_dirs: list[tuple[Path, int, str]] = []
    staged_temps: list[tuple[int, str]] = []
    try:
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg is None:
            _emit_error("ffmpeg not found in PATH")
            return 1

        sr = _validate_sample_rate(SR)
        clip_sec = _validate_positive_finite(CLIP_SEC, "CLIP_SEC", maximum=MAX_CLIP_SEC)
        clip_samples = int(sr * clip_sec)
        if clip_samples <= 0:
            raise ValueError("CLIP_SEC must produce at least one sample")

        # Validate both destination paths and hold non-symlink parent dir_fds before invoking ffmpeg.
        targets = (Path(OUT), Path(AGENT_COPY))
        for target in targets:
            parent_fd, name = _open_parent_dir_no_symlink(target)
            opened_dirs.append((target, parent_fd, name))
            _assert_target_safe(parent_fd, name, target)

        clip = np.zeros(clip_samples)
        for start in (0.0, 1.9):  # two phrases per clip, with a breath between them
            for i, f in enumerate(NOTES):
                s = strike(f)
                at = int(sr * (start + 0.16 * i))
                if at < clip.size:
                    clip[at : at + s.size] += s[: clip.size - at]
        clip = np.tanh(1.6 * clip)  # gentle saturation: louder on a phone speaker, no clipping
        if clip.size == 0 or not bool(np.all(np.isfinite(clip))):
            raise ValueError("generated audio clip contains non-finite samples")
        peak = float(np.max(np.abs(clip)))
        if not math.isfinite(peak) or peak <= 0.0:
            raise ValueError("generated audio clip is silent or non-finite")
        scale = 0.95 / peak
        if not math.isfinite(scale):
            raise ValueError("generated audio clip peak is too small to normalize")
        clip *= scale
        if not bool(np.all(np.isfinite(clip))):
            raise ValueError("normalized audio clip contains non-finite samples")

        pcm_bytes = (clip * 32767).astype("<i2").tobytes()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            wav = tmp_dir / "locate.wav"
            tmp_mp3 = tmp_dir / "locate.mp3"
            _write_wav_no_symlink(wav, sr, pcm_bytes)
            proc = subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-loglevel",
                    "error",
                    "-i",
                    str(wav),
                    "-codec:a",
                    "libmp3lame",
                    "-b:a",
                    "128k",
                    str(tmp_mp3),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=FFMPEG_TIMEOUT_SEC,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()
                msg = f"ffmpeg failed with exit code {proc.returncode}"
                if detail:
                    msg = f"{msg}: {detail}"
                _emit_error(msg)
                return 1
            mp3_bytes = _read_regular_no_symlink(tmp_mp3, max_bytes=MAX_MP3_BYTES)

        staged: list[tuple[Path, int, str, str]] = []
        for target, parent_fd, name in opened_dirs:
            tmp_name = _write_temp_in_dir(parent_fd, name, mp3_bytes)
            staged_temps.append((parent_fd, tmp_name))
            staged.append((target, parent_fd, name, tmp_name))

        for target, parent_fd, name, _ in staged:
            _assert_target_safe(parent_fd, name, target)

        for _, parent_fd, name, tmp_name in staged:
            os.replace(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            staged_temps.remove((parent_fd, tmp_name))
            os.fsync(parent_fd)

        print(OUT, AGENT_COPY)
        return 0
    except KeyboardInterrupt:
        _emit_error("interrupted")
        return 130
    except subprocess.TimeoutExpired as exc:
        detail = ""
        if exc.stderr:
            detail = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, (bytes, bytearray))
                else str(exc.stderr)
            )
        msg = f"ffmpeg timed out after {FFMPEG_TIMEOUT_SEC}s"
        if detail.strip():
            msg = f"{msg}: {detail.strip()}"
        _emit_error(msg)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _emit_error(str(exc))
        return 1
    finally:
        for parent_fd, tmp_name in staged_temps:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        for _, parent_fd, _ in opened_dirs:
            try:
                os.close(parent_fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
