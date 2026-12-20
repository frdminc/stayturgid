# @heals: HD8-DOZE-WHITELIST HD8-GSF-PINNED HD8-GMS-PINNED
"""Fire HD 8 sideloaded Google Play stack — version pin + Doze whitelist.

Play Services auto-updates (via Play Store) to builds that require
``/system/etc/sysconfig/google.xml`` and ``CHANGE_DEVICE_IDLE_TEMP_WHITELIST``,
which Fire OS lacks. Symptom: repeated ``Google Services Framework has stopped``
dialogs (root crash is ``com.google.android.gms.persistent``).

Pinned APKs ship in the Fire-Tools release (APKMirror bundles). See
``docs/research/fire-os-google-play.md``.
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
import subprocess
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

FIRE_TOOLS_ZIP_URL = "https://github.com/mrhaydendp/Fire-Tools/releases/latest/download/Fire-Tools.zip"
GMS_APKM = "Fire-Tools/Gapps/Google Play Services 24.35.30.apkm"
PLAY_APKM = "Fire-Tools/Gapps/Google Play Store 42.6.23-23.apkm"
GSF_APK = "Fire-Tools/Gapps/Google Services Framework 10-6494331.apk"
PINNED_GSF_VERSION_PREFIX = "10-"
# Fire-Tools pin (legacy / emergency only via --force or STAYTURGID_HD8_PIN_GMS=1).
# 2026-07-10: operator prefers newer GMS/Play over the 24.35.30 pin — auto-heal
# no longer force-downgrades GMS/Play. Keep GSF 10-x + Doze whitelist.
MAX_GMS_VERSION_CODE = 250_000_000
PINNED_GMS_VERSION_CODE = 243_530_013
PINNED_PLAY_VERSION_CODE = 84_262_300
MAX_PLAY_VERSION_CODE = 85_000_000
GMS_PKG = "com.google.android.gms"
GSF_PKG = "com.google.android.gsf"
PLAY_PKG = "com.android.vending"
WHITELIST_PKGS = (GMS_PKG, GSF_PKG)

MAX_APK_SPLITS = 128
MAX_ARCHIVE_MEMBER_BYTES = 512 * 1024 * 1024
MAX_TOTAL_EXTRACT_BYTES = 1024 * 1024 * 1024
_COPY_CHUNK_BYTES = 1024 * 1024
_MIN_FIRE_TOOLS_ZIP_BYTES = 1_000_000

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_CTRL_OR_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
_PACKAGE_RE = re.compile(r"\A[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+\Z")
_VERSION_CODE_RE = re.compile(r"versionCode=([0-9]+)(?:\s|\Z)")


def _safe_home() -> Path | None:
    raw = os.environ.get("HOME")
    if not isinstance(raw, str) or not raw or not raw.strip():
        return None
    if _CTRL_OR_BIDI_RE.search(raw):
        return None
    home = Path(raw)
    if not home.is_absolute():
        return None
    return home


_DEFAULT_HOME = _safe_home()
_INITIAL_FIRE_TOOLS_CACHE: Path | None = (
    _DEFAULT_HOME / ".cache" / "stayturgid" / "fire-tools" if _DEFAULT_HOME is not None else None
)
FIRE_TOOLS_CACHE: Path | None = _INITIAL_FIRE_TOOLS_CACHE


def _validate_path_str(path: object, label: str = "path") -> str:
    if isinstance(path, Path):
        raw = os.fspath(path)
    elif isinstance(path, str):
        raw = path
    else:
        raise ValueError(f"{label} must be a Path or str")
    if not raw or _CTRL_OR_BIDI_RE.search(raw):
        raise ValueError(f"invalid {label}: empty or contains control/bidi characters")
    return raw


def _validate_apk_path(apk: object, label: str = "apk") -> str:
    raw = _validate_path_str(apk, label)
    if isinstance(apk, Path) and (not apk.name or apk.name in (".", "..")):
        raise ValueError(f"invalid {label} path: {apk!r}")
    return raw


def _resolve_cache_dir(cache_dir: Path | None = None) -> Path:
    if cache_dir is not None:
        _validate_path_str(cache_dir, "cache_dir")
        return cache_dir
    if FIRE_TOOLS_CACHE is not _INITIAL_FIRE_TOOLS_CACHE and FIRE_TOOLS_CACHE is not None:
        if not isinstance(FIRE_TOOLS_CACHE, Path):
            raise ValueError("FIRE_TOOLS_CACHE must be a Path or None")
        _validate_path_str(FIRE_TOOLS_CACHE, "FIRE_TOOLS_CACHE")
        return FIRE_TOOLS_CACHE
    home = _safe_home()
    if home is None:
        raise ValueError("HOME is unset or invalid; pass cache_dir explicitly")
    resolved = home / ".cache" / "stayturgid" / "fire-tools"
    _validate_path_str(resolved, "FIRE_TOOLS_CACHE")
    return resolved


def _require_str(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    return value


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _validate_device(device: object) -> str:
    if not isinstance(device, str) or not device:
        raise ValueError("device must be a non-empty string")
    if device.startswith("-"):
        raise ValueError(f"device must not start with '-': {device!r}")
    if _CTRL_OR_BIDI_RE.search(device) or any(ch.isspace() for ch in device):
        raise ValueError(f"device contains whitespace or control/bidi characters: {device!r}")
    return device


def _validate_package(package: object) -> str:
    if not isinstance(package, str) or not _PACKAGE_RE.fullmatch(package):
        raise ValueError(f"invalid Android package name: {package!r}")
    return package


def _validate_version_code(version_code: object, label: str) -> int | None:
    if version_code is None:
        return None
    if type(version_code) is not int:
        raise TypeError(f"{label} must be an int or None, got {type(version_code).__name__}")
    return version_code


def _require_regular_file(path: Path, label: str) -> os.stat_result:
    _validate_path_str(path, label)
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"{label} is not accessible: {path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular non-symlink file: {path}")
    return st


def _check_target_if_exists(path: Path, label: str) -> os.stat_result | None:
    _validate_path_str(path, label)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must not be a symlink or non-regular file: {path}")
    return st


def _require_non_symlink_dir(directory: Path, label: str) -> None:
    _validate_path_str(directory, label)
    try:
        st = os.lstat(directory)
    except OSError as exc:
        raise ValueError(f"{label} is not accessible: {directory}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} must be a non-symlink directory: {directory}")


def _fsync_dir(directory: Path) -> None:
    _validate_path_str(directory, "directory")
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(directory, flags)
    try:
        os.fsync(fd)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def pin_gms_enabled() -> bool:
    """True when fleet heal / repair_if_needed may reinstall Fire-Tools GMS+Play.

    Default **off** (2026-07-10): newer Play Store + device-matched GMS worked
    better for the operator than the 24.35.30 pin. Opt-in with
    ``STAYTURGID_HD8_PIN_GMS=1`` or ``fix_hd8_google_stack.py --force``.
    """
    return os.environ.get("STAYTURGID_HD8_PIN_GMS", "0").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def parse_version_code(dumpsys_package: str) -> int | None:
    text = _require_str(dumpsys_package, "dumpsys_package")
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("versionCode="):
            m = _VERSION_CODE_RE.match(line)
            if m:
                return int(m.group(1))
    return None


def _adb() -> str:
    env_adb = os.environ.get("STAYTURGID_ADB")
    if env_adb is not None and _CTRL_OR_BIDI_RE.search(env_adb):
        raise ValueError("STAYTURGID_ADB contains control or bidi characters")
    try:
        from stayturgid_device import adb_bin
    except ImportError:
        candidate = env_adb if env_adb and env_adb.strip() else "adb"
    else:
        candidate = adb_bin()
    if not isinstance(candidate, str) or not candidate.strip() or _CTRL_OR_BIDI_RE.search(candidate):
        raise ValueError("adb binary path is empty or contains control/bidi characters")
    return candidate


def adb_shell(run_command, device: str, *args: str) -> tuple[int, str, str]:
    valid_device = _validate_device(device)
    for arg in args:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ValueError("adb shell argument must be a string without NUL bytes")
    cmd = [_adb(), "-s", valid_device, "shell", *args]
    rc, out, err = run_command(cmd)
    return rc, out, err


def package_version_code(run_command, device: str, package: str) -> int | None:
    valid_device = _validate_device(device)
    valid_package = _validate_package(package)
    rc, out, _err = adb_shell(run_command, valid_device, "dumpsys", "package", valid_package)
    if type(rc) is not int or rc != 0:
        return None
    out_s = _opt_str(out)
    if out_s is None:
        return None
    return parse_version_code(out_s)


def deviceidle_whitelist_add(run_command, device: str, package: str) -> bool:
    valid_device = _validate_device(device)
    valid_package = _validate_package(package)
    rc, out, err = adb_shell(run_command, valid_device, "cmd", "deviceidle", "whitelist", "+%s" % valid_package)
    rc_ok = type(rc) is int and rc == 0
    if not rc_ok and type(rc) is not int:
        return False
    out_s = _opt_str(out) or ""
    err_s = _opt_str(err) or ""
    text = (out_s + err_s).lower()
    return rc_ok or "added" in text or "already" in text


def ensure_doze_whitelist(run_command, device: str) -> list[str]:
    valid_device = _validate_device(device)
    applied: list[str] = []
    for pkg in WHITELIST_PKGS:
        if deviceidle_whitelist_add(run_command, valid_device, pkg):
            applied.append(pkg)
    return applied


def needs_gms_downgrade(gms_version_code: int | None) -> bool:
    """True when GMS is newer than Fire-Tools pin *and* pin policy is enabled."""
    ver = _validate_version_code(gms_version_code, "gms_version_code")
    if not pin_gms_enabled():
        return False
    if ver is None:
        return False
    return ver > MAX_GMS_VERSION_CODE


def needs_play_downgrade(play_version_code: int | None) -> bool:
    ver = _validate_version_code(play_version_code, "play_version_code")
    if not pin_gms_enabled():
        return False
    if ver is None:
        return False
    return ver > MAX_PLAY_VERSION_CODE


def _ensure_fire_tools_zip(zip_path: Path) -> None:
    """Download Fire-Tools.zip once; flock + unique temp avoid concurrent races (L4)."""
    _validate_path_str(zip_path, "zip_path")
    if not zip_path.name or zip_path.name in (".", ".."):
        raise ValueError(f"invalid zip_path: {zip_path!r}")
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    _require_non_symlink_dir(zip_path.parent, "zip_path parent")
    st = _check_target_if_exists(zip_path, "zip_path")
    if st is not None and st.st_size > _MIN_FIRE_TOOLS_ZIP_BYTES:
        return
    lock_path = zip_path.with_suffix(".lock")
    _validate_path_str(lock_path, "lock_path")
    lock_flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        lock_fd = os.open(lock_path, lock_flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"lock_path must not be a symlink: {lock_path}") from exc
        raise
    locked = False
    try:
        lock_st = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_st.st_mode):
            raise ValueError(f"lock_path must be a regular non-symlink file: {lock_path}")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        locked = True
        # Re-check under lock — another process may have finished the download.
        st = _check_target_if_exists(zip_path, "zip_path")
        if st is not None and st.st_size > _MIN_FIRE_TOOLS_ZIP_BYTES:
            return
        tmp_fd_init, tmp_name = tempfile.mkstemp(prefix=f"{zip_path.name}.", suffix=".part", dir=zip_path.parent)
        tmp = Path(tmp_name)
        try:
            os.close(tmp_fd_init)
        except OSError:
            pass
        try:
            proc = subprocess.run(
                ["curl", "-fsSL", "--proto", "=https", "--tlsv1.2", "-o", str(tmp), "--", FIRE_TOOLS_ZIP_URL],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=300,
                check=False,
            )
            rc = getattr(proc, "returncode", None)
            if type(rc) is not int or rc != 0:
                stderr = getattr(proc, "stderr", "")
                stderr_text = stderr.strip() if isinstance(stderr, str) else ""
                raise RuntimeError(
                    f"curl download failed (rc={rc!r}): {stderr_text}"
                    if stderr_text
                    else f"curl download failed (rc={rc!r})"
                )
            tmp_lstat = _require_regular_file(tmp, "downloaded temp file")
            tmp_fd = os.open(tmp, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
            try:
                tmp_fstat = os.fstat(tmp_fd)
                if not stat.S_ISREG(tmp_fstat.st_mode) or (tmp_fstat.st_dev, tmp_fstat.st_ino) != (
                    tmp_lstat.st_dev,
                    tmp_lstat.st_ino,
                ):
                    raise ValueError(f"downloaded temp file changed or is not regular: {tmp}")
                os.fsync(tmp_fd)
            finally:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            _check_target_if_exists(zip_path, "zip_path")
            os.replace(tmp, zip_path)
            _fsync_dir(zip_path.parent)
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
    finally:
        if locked:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(lock_fd)
        except OSError:
            pass


@contextmanager
def _open_regular_zip(zip_path: Path, label: str) -> Iterator[zipfile.ZipFile]:
    lstat_res = _require_regular_file(zip_path, label)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(zip_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label} must not be a symlink: {zip_path}") from exc
        raise
    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode) or (fstat_res.st_dev, fstat_res.st_ino) != (
            lstat_res.st_dev,
            lstat_res.st_ino,
        ):
            raise ValueError(f"{label} changed or is not a regular file: {zip_path}")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            yield zf
    finally:
        fh.close()


def _validate_zip_member_name(name: str, *, allow_dir: bool = False) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("zip entry name must be a non-empty string")
    if _CTRL_OR_BIDI_RE.search(name):
        raise ValueError("zip entry name contains control or bidi characters")
    if "\\" in name:
        raise ValueError(f"zip entry name contains backslash: {name!r}")
    if name.startswith("/"):
        raise ValueError(f"zip entry name must not be absolute: {name!r}")
    if len(name) >= 2 and name[1] == ":" and name[0].isascii() and name[0].isalpha():
        raise ValueError(f"zip entry name must not contain drive prefix: {name!r}")
    if name.endswith("/"):
        if not allow_dir:
            raise ValueError(f"zip entry must not be a directory: {name!r}")
        stripped = name[:-1]
        if not stripped:
            raise ValueError("zip entry name must not be empty")
        parts = stripped.split("/")
    else:
        parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"zip entry name contains unsafe path segment: {name!r}")
    basename = parts[-1]
    if not basename or basename in (".", ".."):
        raise ValueError(f"zip entry basename is invalid: {name!r}")
    return basename


def _validate_zip_info(info: zipfile.ZipInfo, *, allow_dir: bool = False) -> tuple[str, bool]:
    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode):
        raise ValueError(f"refusing symlink zip entry: {info.filename!r}")
    fmt = stat.S_IFMT(mode)
    is_dir = info.is_dir() or stat.S_ISDIR(mode)
    if is_dir:
        if not allow_dir:
            raise ValueError(f"refusing directory zip entry: {info.filename!r}")
    elif fmt not in (0, stat.S_IFREG):
        raise ValueError(f"refusing special zip entry: {info.filename!r}")
    basename = _validate_zip_member_name(info.filename, allow_dir=allow_dir and is_dir)
    if not is_dir and (info.file_size < 0 or info.file_size > MAX_ARCHIVE_MEMBER_BYTES):
        raise ValueError(f"zip entry exceeds max size ({MAX_ARCHIVE_MEMBER_BYTES} bytes): {info.filename!r}")
    return basename, is_dir


def _stream_zip_member_to_file(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    target: Path,
    dest: Path,
    *,
    total_written: int,
) -> int:
    _check_target_if_exists(target, "extract target")
    max_member_bytes = MAX_ARCHIVE_MEMBER_BYTES
    max_total_bytes = MAX_TOTAL_EXTRACT_BYTES
    read_size = min(_COPY_CHUNK_BYTES, max(1, max_member_bytes + 1))
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".part", dir=dest)
    tmp_path = Path(tmp_name)
    fd_open = True
    member_written = 0
    try:
        with zf.open(info, "r") as src:
            while True:
                chunk = src.read(read_size)
                if not chunk:
                    break
                member_written += len(chunk)
                total_written += len(chunk)
                if member_written > max_member_bytes:
                    raise ValueError(
                        f"archive member exceeds max extracted size ({max_member_bytes} bytes): {info.filename}"
                    )
                if total_written > max_total_bytes:
                    raise ValueError(f"archive extraction exceeds total max size ({max_total_bytes} bytes)")
                view = memoryview(chunk)
                offset = 0
                while offset < len(view):
                    written = os.write(fd, view[offset:])
                    if written <= 0:
                        raise OSError(f"short write while extracting {info.filename}")
                    offset += written
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        os.close(fd)
        fd_open = False
        _check_target_if_exists(target, "extract target")
        os.replace(tmp_path, target)
        _fsync_dir(dest)
        return total_written
    except BaseException:
        if fd_open:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _extract_apkm_splits(apkm_zip: Path, dest: Path) -> list[Path]:
    _require_regular_file(apkm_zip, "apkm_zip")
    _validate_path_str(dest, "dest")
    dest.mkdir(parents=True, exist_ok=True)
    _require_non_symlink_dir(dest, "dest")
    targets: list[Path] = []
    with _open_regular_zip(apkm_zip, "apkm_zip") as zf:
        selected: list[tuple[zipfile.ZipInfo, str]] = []
        seen_basenames: set[str] = set()
        total_declared = 0
        for info in zf.infolist():
            basename, is_dir = _validate_zip_info(info, allow_dir=True)
            if is_dir:
                if basename.endswith(".apk"):
                    raise ValueError(f"refusing directory zip entry masquerading as APK: {info.filename!r}")
                continue
            if not basename.endswith(".apk"):
                continue
            # Case-fold to catch collisions on case-insensitive filesystems (e.g. APFS).
            key = basename.casefold()
            if key in seen_basenames:
                raise ValueError(f"duplicate APK split basename in archive: {basename!r}")
            seen_basenames.add(key)
            selected.append((info, basename))
            if len(selected) > MAX_APK_SPLITS:
                raise ValueError(f"archive exceeds max APK split count ({MAX_APK_SPLITS})")
            total_declared += info.file_size
            if total_declared > MAX_TOTAL_EXTRACT_BYTES:
                raise ValueError(f"archive declared total size exceeds limit ({MAX_TOTAL_EXTRACT_BYTES} bytes)")
        total_written = 0
        for info, basename in selected:
            target = dest / basename
            if _check_target_if_exists(target, "extract target") is None:
                total_written = _stream_zip_member_to_file(zf, info, target, dest, total_written=total_written)
            targets.append(target)
    verified: list[Path] = []
    for target in targets:
        _require_regular_file(target, "extracted APK")
        if not target.name.endswith(".apk"):
            raise ValueError(f"unexpected non-APK target: {target.name!r}")
        verified.append(target)
    return sorted(verified)


def _apkm_from_fire_tools(zip_path: Path, member: str, work_dir: Path) -> Path:
    _require_regular_file(zip_path, "zip_path")
    basename = _validate_zip_member_name(member, allow_dir=False)
    _validate_path_str(work_dir, "work_dir")
    work_dir.mkdir(parents=True, exist_ok=True)
    _require_non_symlink_dir(work_dir, "work_dir")
    out = work_dir / basename
    if _check_target_if_exists(out, "extract target") is None:
        with _open_regular_zip(zip_path, "zip_path") as zf:
            matches = [info for info in zf.infolist() if info.filename == member]
            if not matches:
                raise KeyError(f"There is no item named {member!r} in the archive")
            if len(matches) > 1:
                raise ValueError(f"duplicate archive member: {member!r}")
            info = matches[0]
            _validate_zip_info(info, allow_dir=False)
            _stream_zip_member_to_file(zf, info, out, work_dir, total_written=0)
    _require_regular_file(out, "extracted member")
    return out


def package_version_name(run_command, device: str, package: str) -> str | None:
    valid_device = _validate_device(device)
    valid_package = _validate_package(package)
    rc, out, _err = adb_shell(run_command, valid_device, "dumpsys", "package", valid_package)
    if type(rc) is not int or rc != 0:
        return None
    out_s = _opt_str(out)
    if out_s is None:
        return None
    for line in out_s.splitlines():
        line = line.strip()
        if line.startswith("versionName="):
            parts = line.split("=", 1)[1].split()
            return parts[0] if parts else None
    return None


def needs_gsf_reinstall(gsf_version_name: str | None) -> bool:
    if not gsf_version_name:
        return True
    return not gsf_version_name.startswith(PINNED_GSF_VERSION_PREFIX)


def _install_apk(run_command, device: str, apk: Path) -> tuple[int, str]:
    valid_device = _validate_device(device)
    apk_str = _validate_apk_path(apk, "apk")
    cmd = [_adb(), "-s", valid_device, "install", "-r", "-g", "--user", "0", apk_str]
    rc, out, err = run_command(cmd)
    out_s = _opt_str(out) or ""
    err_s = _opt_str(err) or ""
    return rc, (out_s + err_s).strip()


def reinstall_gsf(run_command, device: str, zip_path: Path, work_dir: Path) -> dict:
    valid_device = _validate_device(device)
    gsf_apk = _apkm_from_fire_tools(zip_path, GSF_APK, work_dir / "apkm")
    _uninstall_user_package(run_command, valid_device, GSF_PKG)
    rc, msg = _install_apk(run_command, valid_device, gsf_apk)
    return {
        "rc": rc,
        "message": msg,
        "version": package_version_name(run_command, valid_device, GSF_PKG),
    }


def _install_splits(run_command, device: str, apks: list[Path]) -> tuple[int, str]:
    valid_device = _validate_device(device)
    if not apks:
        return 1, "no APK splits"
    apk_strs = [_validate_apk_path(p, "apk") for p in apks]
    cmd = [_adb(), "-s", valid_device, "install-multiple", "-r", "-g", "--user", "0", *apk_strs]
    rc, out, err = run_command(cmd)
    out_s = out if isinstance(out, str) else ""
    err_s = err if isinstance(err, str) else ""
    return rc, (out_s + err_s).strip()


def _uninstall_user_package(run_command, device: str, package: str) -> None:
    valid_device = _validate_device(device)
    valid_package = _validate_package(package)
    adb_shell(run_command, valid_device, "pm", "uninstall", "--user", "0", valid_package)


def reinstall_pinned_stack(
    run_command,
    device: str,
    *,
    cache_dir: Path | None = None,
    work_dir: Path | None = None,
) -> dict:
    """Download Fire-Tools GApps (if needed) and install pinned GMS + Play Store."""
    valid_device = _validate_device(device)
    cache = _resolve_cache_dir(cache_dir)
    if work_dir is not None:
        _validate_path_str(work_dir, "work_dir")
        work = work_dir
    else:
        work = cache / "work"
    zip_path = cache / "Fire-Tools.zip"
    _ensure_fire_tools_zip(zip_path)

    gms_apkm = _apkm_from_fire_tools(zip_path, GMS_APKM, work / "apkm")
    play_apkm = _apkm_from_fire_tools(zip_path, PLAY_APKM, work / "apkm")

    gms_splits = _extract_apkm_splits(gms_apkm, work / "gms-splits")
    play_splits = _extract_apkm_splits(play_apkm, work / "play-splits")

    results: dict = {"gsf": {}, "gms": {}, "play": {}}

    results["gsf"] = reinstall_gsf(run_command, valid_device, zip_path, work)

    _uninstall_user_package(run_command, valid_device, GMS_PKG)
    gms_rc, gms_msg = _install_splits(run_command, valid_device, gms_splits)
    results["gms"] = {"rc": gms_rc, "message": gms_msg, "splits": len(gms_splits)}

    _uninstall_user_package(run_command, valid_device, PLAY_PKG)
    play_rc, play_msg = _install_splits(run_command, valid_device, play_splits)
    results["play"] = {"rc": play_rc, "message": play_msg, "splits": len(play_splits)}

    results["whitelist"] = ensure_doze_whitelist(run_command, valid_device)
    results["gms_version"] = package_version_code(run_command, valid_device, GMS_PKG)
    results["play_version"] = package_version_code(run_command, valid_device, PLAY_PKG)
    results["gsf_version"] = package_version_name(run_command, valid_device, GSF_PKG)
    return results


def repair_if_needed(
    run_command,
    device: str,
    *,
    force: bool = False,
    cache_dir: Path | None = None,
) -> dict:
    """Whitelist always; reinstall GSF 10 if missing; pin GMS/Play only if force/opt-in.

    ``force=True`` or ``STAYTURGID_HD8_PIN_GMS=1`` reinstalls Fire-Tools GMS+Play.
    Default path only keeps Doze whitelist + GSF 10-x (does not roll back new Play).
    """
    valid_device = _validate_device(device)
    gms_ver = package_version_code(run_command, valid_device, GMS_PKG)
    play_ver = package_version_code(run_command, valid_device, PLAY_PKG)
    gsf_ver = package_version_name(run_command, valid_device, GSF_PKG)
    whitelist = ensure_doze_whitelist(run_command, valid_device)
    # Full stack pin only when explicitly forced or pin policy enabled + drift.
    pin_stack = force or (pin_gms_enabled() and (needs_gms_downgrade(gms_ver) or needs_play_downgrade(play_ver)))
    out: dict[str, Any] = {
        "gms_version": gms_ver,
        "play_version": play_ver,
        "gsf_version": gsf_ver,
        "whitelist": whitelist,
        "downgraded": False,
        "pin_policy": pin_gms_enabled(),
    }
    if needs_gsf_reinstall(gsf_ver) and not pin_stack:
        cache = _resolve_cache_dir(cache_dir)
        zip_path = cache / "Fire-Tools.zip"
        _ensure_fire_tools_zip(zip_path)
        out["gsf"] = reinstall_gsf(run_command, valid_device, zip_path, (cache / "work"))
        out["gsf_version"] = package_version_name(run_command, valid_device, GSF_PKG)
    if pin_stack:
        out["install"] = reinstall_pinned_stack(run_command, valid_device, cache_dir=cache_dir)
        out["downgraded"] = True
        out["gms_version"] = package_version_code(run_command, valid_device, GMS_PKG)
        out["play_version"] = package_version_code(run_command, valid_device, PLAY_PKG)
        out["gsf_version"] = package_version_name(run_command, valid_device, GSF_PKG)
    return out
