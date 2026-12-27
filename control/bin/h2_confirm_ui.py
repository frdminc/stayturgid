#!/usr/bin/env python3
"""H2 eyeball helper: capture Neo Store settings screenshots.

PARKED — not run by fleet. Manual use only when re-enabling app stores.

Usage: ./control/bin/h2_confirm_ui.py [oneui-device|stock-android-device|fireos-device ...]

Holds one ScreenControlSession per host (inversion on). Navigates settings
screens and saves PNGs under artifacts/h2-confirm/<host>/.
"""

from __future__ import annotations

import errno
import math
import os
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
_LIB_DIR = str(REPO / "control" / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
import screen_control as sc
import stayturgid_device as dev
import ui_driver as uid
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

OUT = REPO / "artifacts" / "h2-confirm"
NEO = "com.machiav3lli.fdroid"

DEFAULT_HOSTS = ("oneui-device", "stock-android-device", "fireos-device")
MAX_TIMEOUT_SEC = 300.0
MAX_ARG_COUNT = 64
MAX_ARG_LEN = 4096
MAX_HOST_LEN = 128
MAX_SERIAL_LEN = 128
MAX_COMPONENT_LEN = 256
MAX_PATH_LEN = 4096
MAX_FILE_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_DIAG_BYTES = 256 * 1024
MAX_SCREENSHOT_BYTES = 32 * 1024 * 1024
DIAG_LOG_MAX_LEN = 1024
_SELECT_SLICE_SEC = 0.25
_READ_CHUNK_BYTES = 65536
_KILL_GRACE_SEC = 0.5
_WAIT_SLICE_SEC = 0.05

_O_NOFOLLOW = int(getattr(os, "O_NOFOLLOW", 0))
_O_NONBLOCK = int(getattr(os, "O_NONBLOCK", 0))
_O_CLOEXEC = int(getattr(os, "O_CLOEXEC", 0))
_O_DIRECTORY = int(getattr(os, "O_DIRECTORY", 0))

_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    code
    for code in (
        errno.EINVAL,
        errno.EROFS,
        errno.EBADF,
        int(getattr(errno, "ENOTSUP", errno.EOPNOTSUPP)),
        int(getattr(errno, "EOPNOTSUPP", errno.EINVAL)),
    )
)

_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "ADB_VENDOR_KEYS",
    "ADB_SERVER_SOCKET",
    "ANDROID_ADB_SERVER_PORT",
    "ANDROID_ADB_SERVER_ADDRESS",
    "SYSTEMROOT",
)

_SAFE_HOST_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._:-]{0,127}|\[[0-9A-Fa-f:]+\](?::[0-9]{1,5})?)$")
_SAFE_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_SAFE_ACTIVITY_RE = re.compile(r"^(?:\.[A-Za-z0-9_$]+|[A-Za-z][A-Za-z0-9_$.]*)$")


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Delegate diagnostic redaction and sanitization to control/lib/diag_redact.py."""
    if max_len is not None:
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
            raise ValueError("max_len must be a non-negative int")
        if max_len == 0:
            return ""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


def _require_exact_str(value: object, label: str, *, allow_empty: bool = False, max_len: int = MAX_ARG_LEN) -> str:
    if type(value) is not str:
        raise ValueError(f"{label} must be an exact str")
    if not allow_empty and not value:
        raise ValueError(f"{label} must not be empty")
    if len(value) > max_len:
        raise ValueError(f"{label} exceeds {max_len} characters")
    for ch in value:
        o = ord(ch)
        if o == 0 or o == 0x1B or o < 0x20 or 0x7F <= o <= 0x9F:
            raise ValueError(f"{label} contains forbidden control character")
        if o >= 0xA0 and unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            raise ValueError(f"{label} contains forbidden Unicode control/format character")
    return value


def _validate_home(value: object) -> str:
    home = _require_exact_str(value, "HOME", max_len=MAX_PATH_LEN)
    if not os.path.isabs(home):
        raise ValueError("HOME must be an absolute path")
    if ".." in Path(home).parts:
        raise ValueError("HOME must not contain path traversal")
    return home


def _validate_host(value: object) -> str:
    host = _require_exact_str(value, "host", max_len=MAX_HOST_LEN)
    if host.startswith("-"):
        raise ValueError("host must not start with '-'")
    if host in (".", "..") or ".." in host or "/" in host or "\\" in host:
        raise ValueError("host contains forbidden path traversal characters")
    if _SAFE_HOST_RE.fullmatch(host) is None:
        raise ValueError("host contains invalid characters")
    return host


def _validate_serial(value: object) -> str:
    serial = _require_exact_str(value, "serial", max_len=MAX_SERIAL_LEN)
    if serial.startswith("-"):
        raise ValueError("serial must not start with '-'")
    if serial in (".", "..") or ".." in serial or "/" in serial or "\\" in serial:
        raise ValueError("serial contains forbidden path traversal characters")
    if _SAFE_HOST_RE.fullmatch(serial) is None:
        raise ValueError("serial contains invalid characters")
    return serial


def _validate_component(value: object) -> tuple[str, str]:
    comp = _require_exact_str(value, "component", max_len=MAX_COMPONENT_LEN)
    if comp.startswith("-"):
        raise ValueError("component must not start with '-'")
    if ".." in comp or "\\" in comp or any(ch.isspace() for ch in comp):
        raise ValueError("component contains forbidden characters")
    parts = comp.split("/")
    if len(parts) != 2:
        raise ValueError("component must be in pkg/activity form")
    pkg, activity = parts
    if _SAFE_PKG_RE.fullmatch(pkg) is None or _SAFE_ACTIVITY_RE.fullmatch(activity) is None:
        raise ValueError("component contains invalid package or activity name")
    return pkg, comp


def _validate_adb_bin(value: object) -> str:
    adb_bin = _require_exact_str(value, "adb_bin", max_len=MAX_PATH_LEN)
    if adb_bin.startswith("-"):
        raise ValueError("adb_bin must not start with '-'")
    if ".." in Path(adb_bin).parts:
        raise ValueError("adb_bin must not contain path traversal")
    return adb_bin


def _validate_timeout(timeout: object) -> float:
    if type(timeout) is not int and type(timeout) is not float:
        raise ValueError("timeout must be a finite positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SEC:
        raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_SEC}]")
    return val


def _validate_output_path(path: object) -> Path:
    if not isinstance(path, Path):
        raise ValueError("output path must be a Path")
    raw = _require_exact_str(os.fspath(path), "output path", max_len=MAX_PATH_LEN)
    if ".." in path.parts:
        raise ValueError("output path must not contain path traversal")
    if path.name in ("", ".", ".."):
        raise ValueError("output path must name a regular file")
    if raw.endswith(("/", "\\")):
        raise ValueError("output path must name a regular file")
    return path


def _build_subprocess_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}
    if "HOME" in source:
        clean["HOME"] = _validate_home(source["HOME"])
    for key in _ENV_ALLOWLIST:
        if key == "HOME" or key not in source:
            continue
        val = _require_exact_str(source[key], f"env {key}", allow_empty=False, max_len=MAX_PATH_LEN)
        if key in ("TMPDIR", "TEMP", "TMP"):
            if not os.path.isabs(val) or ".." in Path(val).parts:
                raise ValueError(f"env {key} must be an absolute path without traversal")
        clean[key] = val
    return clean


def _fsync_dir(dir_fd: int) -> None:
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise


def read_regular_file_utf8(path: Path, *, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a non-symlink regular file with bounded size and strict UTF-8 decoding."""
    _validate_output_path(path)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, int(getattr(errno, "EMLINK", errno.ELOOP))):
            raise ValueError(f"refusing to follow symlink: {sanitize_diagnostic(path)}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {sanitize_diagnostic(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {sanitize_diagnostic(path)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            try:
                chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            except InterruptedError:
                continue
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} bytes: {sanitize_diagnostic(path)}")
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if b"\x00" in data:
        raise ValueError(f"file contains NUL byte: {sanitize_diagnostic(path)}")
    return data.decode("utf-8", errors="strict")


def _ensure_safe_host_dir(base: Path, host: str) -> Path:
    _require_exact_str(os.fspath(base), "output base", max_len=MAX_PATH_LEN)
    if ".." in base.parts:
        raise ValueError("output base must not contain path traversal")
    _validate_host(host)
    base.mkdir(parents=True, exist_ok=True)
    base_fd = os.open(base, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        try:
            os.mkdir(host, 0o700, dir_fd=base_fd)
        except FileExistsError:
            pass
        child_fd = os.open(host, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=base_fd)
        try:
            st = os.fstat(child_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"output directory is not a directory: {sanitize_diagnostic(host)}")
        finally:
            os.close(child_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(f"refusing symlink or non-directory output path: {sanitize_diagnostic(host)}") from exc
        raise
    finally:
        os.close(base_fd)
    return base / host


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    _validate_output_path(path)
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    tmp_name = f".{path.name}.{secrets.token_hex(8)}.tmp"
    tmp_fd = -1
    replaced = False
    try:
        try:
            existing = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise ValueError(f"refusing to overwrite non-regular file: {sanitize_diagnostic(path.name)}")
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        tmp_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write returned zero bytes")
            written += n
        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = -1
        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        _fsync_dir(dir_fd)
    finally:
        if tmp_fd != -1:
            os.close(tmp_fd)
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        os.close(dir_fd)


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    pid = proc.pid
    if type(pid) is not int or pid <= 1:
        return
    try:
        self_pgid = os.getpgrp()
    except OSError:
        self_pgid = -1
    if pid == self_pgid:
        return

    try:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pid, sig)
            except PermissionError:
                # Recheck as children exit, including after a denied signal.
                pass
            deadline = time.monotonic() + _KILL_GRACE_SEC
            while True:
                # Reap the leader so a zombie-only group disappears on Linux and Darwin.
                proc.poll()
                remaining = deadline - time.monotonic()
                try:
                    os.killpg(pid, 0)
                except PermissionError:
                    pass
                if remaining <= 0:
                    break
                time.sleep(min(_WAIT_SLICE_SEC, remaining))
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=_KILL_GRACE_SEC)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_subprocess(
    argv: Sequence[str],
    *,
    timeout: float,
    max_stdout_bytes: int = MAX_OUTPUT_BYTES,
    max_stderr_bytes: int = MAX_DIAG_BYTES,
    env: Mapping[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of exact str")
    if len(argv) > MAX_ARG_COUNT:
        raise ValueError(f"argv exceeds {MAX_ARG_COUNT} entries")
    cmd = [_require_exact_str(arg, "argv item", allow_empty=True, max_len=MAX_ARG_LEN) for arg in argv]
    if not cmd[0]:
        raise ValueError("argv executable must not be empty")
    timeout_s = _validate_timeout(timeout)
    clean_env = _build_subprocess_env(env)
    proc = subprocess.Popen(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=clean_env,
        bufsize=0,
    )
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        _terminate_process_group(proc)
        raise RuntimeError("subprocess pipes unavailable")
    sel = selectors.DefaultSelector()
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    open_streams = [stdout_pipe, stderr_pipe]
    try:
        os.set_blocking(stdout_pipe.fileno(), False)
        os.set_blocking(stderr_pipe.fileno(), False)
        sel.register(stdout_pipe, selectors.EVENT_READ, data=("stdout", stdout_buf, max_stdout_bytes))
        sel.register(stderr_pipe, selectors.EVENT_READ, data=("stderr", stderr_buf, max_stderr_bytes))
        deadline = time.monotonic() + timeout_s
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(cmd, timeout_s, output=bytes(stdout_buf), stderr=bytes(stderr_buf))
            events = sel.select(timeout=min(remaining, _SELECT_SLICE_SEC))
            for key, _mask in events:
                stream_name, buf, limit = key.data
                fd = key.fd
                read_cap = min(_READ_CHUNK_BYTES, limit - len(buf) + 1)
                try:
                    chunk = os.read(fd, read_cap)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf.extend(chunk)
                if len(buf) > limit:
                    _terminate_process_group(proc)
                    raise RuntimeError(f"subprocess {sanitize_diagnostic(cmd[0])} {stream_name} exceeded {limit} bytes")
        while proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(cmd, timeout_s, output=bytes(stdout_buf), stderr=bytes(stderr_buf))
            try:
                proc.wait(timeout=min(remaining, _SELECT_SLICE_SEC))
            except subprocess.TimeoutExpired:
                continue
        return proc.returncode, bytes(stdout_buf), bytes(stderr_buf)
    finally:
        sel.close()
        for stream in open_streams:
            try:
                stream.close()
            except OSError:
                pass
        if proc.poll() is None:
            _terminate_process_group(proc)


def adb(serial: str, *args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    clean_serial = _validate_serial(serial)
    if not args:
        raise ValueError("adb shell requires at least one argument")
    if len(args) > MAX_ARG_COUNT - 4:
        raise ValueError("too many adb shell arguments")
    clean_args = [_require_exact_str(arg, "adb arg", allow_empty=True, max_len=MAX_ARG_LEN) for arg in args]
    if not clean_args[0] or clean_args[0].startswith("-"):
        raise ValueError("adb shell command must not be empty or start with '-'")
    cmd = [_validate_adb_bin(dev.adb_bin()), "-s", clean_serial, "shell", *clean_args]
    rc, out_b, err_b = _run_subprocess(
        cmd,
        timeout=timeout,
        max_stdout_bytes=MAX_OUTPUT_BYTES,
        max_stderr_bytes=MAX_DIAG_BYTES,
    )
    return subprocess.CompletedProcess(
        cmd,
        rc,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
    )


def shot(serial: str, path: Path) -> None:
    clean_serial = _validate_serial(serial)
    clean_path = _validate_output_path(path)
    cmd = [_validate_adb_bin(dev.adb_bin()), "-s", clean_serial, "exec-out", "screencap", "-p"]
    rc, out_b, err_b = _run_subprocess(
        cmd,
        timeout=40,
        max_stdout_bytes=MAX_SCREENSHOT_BYTES,
        max_stderr_bytes=MAX_DIAG_BYTES,
    )
    if rc != 0:
        detail = sanitize_diagnostic(err_b or out_b, max_len=DIAG_LOG_MAX_LEN)
        raise RuntimeError(f"screencap failed (rc={rc}): {detail}")
    _write_bytes_atomic(clean_path, out_b)
    print("  shot", sanitize_diagnostic(clean_path.name), len(out_b), "bytes")


def launch(serial: str, component: str) -> None:
    clean_serial = _validate_serial(serial)
    pkg, clean_component = _validate_component(component)
    adb(clean_serial, "am", "force-stop", pkg)
    time.sleep(0.5)
    adb(clean_serial, "am", "start", "-n", clean_component)
    time.sleep(2.5)


def confirm_neo(host: str, session: Any, hs: Any, out: Path) -> None:
    clean_host = _validate_host(host)
    clean_out = _validate_output_path(out)
    serial = _validate_serial(session.serial)
    print("[%s] Neo Store" % sanitize_diagnostic(clean_host))
    launch(serial, "%s/.NeoActivity" % NEO)
    shot(serial, clean_out / "01_neo_home.png")
    # Settings gear / overflow — try several labels
    opened = False
    if hs is not None:
        for lab in ("Settings", "Preferencias", "Einstellungen"):
            if hs.tap_desc(lab, timeout_ms=1500) or hs.tap_text(lab, timeout_ms=1500):
                opened = True
                break
        if not opened:
            # often bottom nav or overflow content-desc
            for lab in ("More options", "More", "菜单"):
                if hs.tap_desc(lab, timeout_ms=1200):
                    time.sleep(1)
                    if hs.tap_text("Settings", timeout_ms=2000):
                        opened = True
                        break
    time.sleep(1.5)
    shot(serial, clean_out / "02_neo_settings.png")
    if hs is not None:
        hs.tap_text("Installer", timeout_ms=2500) or hs.tap_text("Installation", timeout_ms=2000)
        time.sleep(1.2)
    shot(serial, clean_out / "03_neo_installer.png")
    # scroll for auto-update row
    session.shell("input", "swipe", "540", "1600", "540", "800")
    time.sleep(1)
    shot(serial, clean_out / "04_neo_settings_scrolled.png")


def _validate_devices_conf_if_present() -> None:
    conf_raw = getattr(dev, "DEVICES_CONF", None)
    if type(conf_raw) is not str or not conf_raw:
        return
    conf_path = Path(conf_raw)
    if ".." in conf_path.parts:
        raise ValueError("DEVICES_CONF must not contain path traversal")
    try:
        read_regular_file_utf8(conf_path, max_bytes=MAX_FILE_BYTES)
    except FileNotFoundError:
        return


def confirm_host(host: str) -> Path:
    clean_host = _validate_host(host)
    _validate_devices_conf_if_present()
    serial = _validate_serial(dev.resolve_adb(clean_host))
    adb_bin = _validate_adb_bin(dev.adb_bin())
    rc, _out_b, err_b = _run_subprocess(
        [adb_bin, "connect", serial],
        timeout=30,
        max_stdout_bytes=MAX_OUTPUT_BYTES,
        max_stderr_bytes=MAX_DIAG_BYTES,
    )
    if rc != 0 and err_b:
        sys.stderr.write(
            "WARN %s: adb connect rc=%d: %s\n" % (clean_host, rc, sanitize_diagnostic(err_b, max_len=DIAG_LOG_MAX_LEN))
        )
    out = _ensure_safe_host_dir(OUT, clean_host)
    print("=== H2 confirm %s (%s) ===" % (sanitize_diagnostic(clean_host), sanitize_diagnostic(serial)))

    import ui_guard

    ui_guard.check_ui_guard(
        host=clean_host,
        action_type="H2-CONFIRM-UI",
        message="Please manually perform the Neo Store UI verification.",
    )

    with sc.ScreenControlSession(clean_host, label=clean_host) as session:
        with uid.try_handsets(serial, clean_host) as hs:
            confirm_neo(clean_host, session, hs, out)
    print("[%s] done → %s" % (sanitize_diagnostic(clean_host), sanitize_diagnostic(out)))
    return out


def main(argv: list[str] | None = None) -> int:
    raw_hosts = argv if argv is not None else sys.argv[1:]
    hosts = list(raw_hosts) if raw_hosts else list(DEFAULT_HOSTS)
    # Never skip presence — inversion required for live UI.
    os.environ.pop("STAYTURGID_SKIP_PRESENCE", None)
    for raw_host in hosts:
        safe_label = sanitize_diagnostic(raw_host, max_len=MAX_HOST_LEN)
        try:
            host = _validate_host(raw_host)
            safe_label = sanitize_diagnostic(host, max_len=MAX_HOST_LEN)
            confirm_host(host)
        except sc.ScreenControlError as e:
            sys.stderr.write("ERROR %s: %s\n" % (safe_label, sanitize_diagnostic(e, max_len=DIAG_LOG_MAX_LEN)))
            return 1
        except Exception as e:
            sys.stderr.write("ERROR %s: %s\n" % (safe_label, sanitize_diagnostic(e, max_len=DIAG_LOG_MAX_LEN)))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
