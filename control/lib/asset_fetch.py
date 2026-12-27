"""Fetch one HTTP asset, fastest robust path first.

One call uses one writer. A partial, or an aria2 sidecar, stays with aria2.
Otherwise, when STAYTURGID_FETCH_SSH_HOST is set, a 1 MiB probe may select that
host if it sustains at least 2 MiB/s. The host curls the URL (the URL is on
stdin, never in argv) and the missing tail is appended here. Anything slower,
or an SSH failure before local bytes exist, falls through to aria2 on this
machine. urllib is only the stand-in when aria2c is missing and nothing has
been written yet.

vps-primary reaches the GitHub CDN at datacenter speed, but the copy back to
this Mac was slower than a direct download (2026-10-22). The probe is what
keeps that path from becoming the default.

The caller's timeout is the deploy window. A timeout, or a transfer error
after local bytes exist, raises FetchError and does not start a second writer.
"""

from __future__ import annotations

import errno
import hashlib
import http.client
import math
import os
import shutil
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import BinaryIO

PROBE_BYTES = 1024 * 1024
PROBE_SECONDS = 3.0
PROBE_MIN_BPS = 2_000_000
REMOTE_CACHE = "/var/cache/stayturgid/fetch"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MAX_TIMEOUT_S = 86400.0
_MAX_REMOTE_SIZE_DIGITS = 15

# $1 is the hex cache key. The URL arrives on stdin so it is not in argv.
REMOTE_CURL = (
    """
set -eu
umask 077
url=$(cat)
case "$1" in
  *[!0-9a-f]*|"") echo "refusing cache key" >&2; exit 2 ;;
esac
dir="%s/$1"
mkdir -p "$dir"
curl -fL --retry 5 --retry-delay 2 -C - --output "$dir/asset" -- "$url"
wc -c < "$dir/asset" | tr -d '[:space:]'
"""
    % REMOTE_CACHE
)

ARIA2_ARGS = [
    "--continue=true",
    "--auto-file-renaming=false",
    "--max-connection-per-server=4",
    "--split=4",
    "--min-split-size=4M",
    "--max-tries=10",
    "--retry-wait=5",
    "--timeout=60",
    "--file-allocation=none",
    "--console-log-level=warn",
    "--summary-interval=0",
]


class FetchError(RuntimeError):
    """The one transfer missed the window or failed. The partial is still there."""


def _has_ctrl(value: str) -> bool:
    return any((code := ord(char)) < 0x20 or 0x7F <= code <= 0x9F for char in value)


def _sanitize_detail(detail: object) -> str:
    text = str(detail).strip()[:500]
    cleaned = "".join(" " if (code := ord(char)) < 0x20 or 0x7F <= code <= 0x9F else char for char in text)
    return cleaned.strip()


def _finite_timeout(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("timeout must be a finite number")
    try:
        timeout = float(value)
    except OverflowError as exc:
        raise ValueError(f"timeout must be finite and at most {_MAX_TIMEOUT_S:g}s") from exc
    if not math.isfinite(timeout) or timeout > _MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be finite and at most {_MAX_TIMEOUT_S:g}s")
    return timeout


def _validate_timeout(value: object) -> float:
    timeout = _finite_timeout(value)
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    return timeout


def _validate_url(url: object) -> str:
    if not isinstance(url, str) or not url:
        raise ValueError("url must be a non-empty string")
    if _has_ctrl(url) or any(char.isspace() for char in url):
        raise ValueError("url must not contain whitespace or control characters")
    if url.startswith("-"):
        raise ValueError("url must not start with '-'")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http"):
        raise ValueError(f"unsupported url scheme: {parts.scheme!r}")
    if not parts.hostname:
        raise ValueError("url must include a hostname")
    if parts.username is not None or parts.password is not None:
        raise ValueError("url must not embed credentials")
    _ = parts.port
    return url


def _check_regular_if_exists(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {_sanitize_detail(path)}")


def _validate_destination(destination: Path) -> None:
    raw = str(destination)
    if not raw or _has_ctrl(raw) or raw.endswith("/") or not destination.name or destination.name in (".", ".."):
        raise ValueError(f"invalid destination path: {_sanitize_detail(raw)}")
    _check_regular_if_exists(destination, "destination")
    _check_regular_if_exists(Path(raw + ".aria2"), "aria2 sidecar")


def _open_regular_file(path: Path, flags: int, mode: int = 0o644) -> BinaryIO:
    fd = os.open(path, flags | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"not a regular file: {_sanitize_detail(path)}")
        if flags & os.O_APPEND:
            file_mode = "ab"
        elif flags & os.O_RDWR:
            file_mode = "r+b"
        elif flags & os.O_WRONLY:
            file_mode = "wb"
        else:
            file_mode = "rb"
        return os.fdopen(fd, file_mode)  # type: ignore[return-value]
    except BaseException:
        os.close(fd)
        raise


def _path_exists_lstat(path: Path) -> bool:
    try:
        os.lstat(path)
    except OSError:
        return False
    return True


def _is_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def cache_key(url: str) -> str:
    """Identity of an asset. Query and fragment tokens are not part of it."""
    parts = urllib.parse.urlsplit(url)
    bare = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return hashlib.sha256(bare.encode()).hexdigest()


def _kept(destination: Path) -> str:
    if _have(destination) > 0:
        return f"The partial file was kept at {_sanitize_detail(destination)} and the next deploy continues it."
    return "No partial file was left behind."


def _window_error(destination: Path, timeout_seconds: int) -> FetchError:
    return FetchError(
        f"download of {_sanitize_detail(destination.name)} did not finish within {timeout_seconds}s. "
        f"The transfer was stopped. {_kept(destination)}"
    )


def _failed(destination: Path, detail: str) -> FetchError:
    text = _sanitize_detail(detail)
    return FetchError(f"download of {_sanitize_detail(destination.name)} failed. {_kept(destination)} {text}".rstrip())


def _have(destination: Path) -> int:
    try:
        st = os.lstat(destination)
    except OSError:
        return 0
    if not stat.S_ISREG(st.st_mode):
        return 0
    return st.st_size


def partial_started(destination: Path) -> bool:
    return _have(destination) > 0 or _path_exists_lstat(Path(str(destination) + ".aria2"))


def _host_ok(host: str) -> bool:
    if not isinstance(host, str) or not (1 <= len(host) <= 80):
        return False
    if not host.isascii() or not host[0].isalnum():
        return False
    return all(char.isalnum() or char in "._-" for char in host)


def _ssh(host: str, connect_timeout: int, remote: list[str]) -> list[str]:
    if not _host_ok(host):
        raise ValueError("invalid ssh host")
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "ServerAliveInterval=30",
        "--",
        host,
        *remote,
    ]


def _run(
    cmd: list[str],
    timeout: float,
    *,
    input_bytes: bytes | None = None,
    stdout: int | BinaryIO | None = subprocess.PIPE,
) -> subprocess.CompletedProcess[bytes]:
    checked_timeout = _finite_timeout(timeout)
    if checked_timeout <= 0:
        raise subprocess.TimeoutExpired(cmd, checked_timeout)
    try:
        if input_bytes is None:
            return subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=subprocess.PIPE,
                timeout=checked_timeout,
                check=False,
            )
        return subprocess.run(
            cmd,
            input=input_bytes,
            stdout=stdout,
            stderr=subprocess.PIPE,
            timeout=checked_timeout,
            check=False,
        )
    except OverflowError as exc:
        raise ValueError("timeout overflow") from exc


def _probe_fast(host: str, timeout: float) -> bool:
    try:
        checked_timeout = _finite_timeout(timeout)
    except ValueError:
        return False
    if checked_timeout <= 0:
        return False
    cmd = _ssh(host, 5, ["dd", "if=/dev/zero", "bs=1024", "count=1024", "status=none"])
    started = time.monotonic()
    try:
        completed = _run(cmd, min(PROBE_SECONDS, checked_timeout))
    except (OSError, OverflowError, ValueError, subprocess.TimeoutExpired):
        return False
    elapsed = max(time.monotonic() - started, 0.001)
    if type(completed.returncode) is not int or completed.returncode != 0 or len(completed.stdout) < PROBE_BYTES:
        return False
    return len(completed.stdout) / elapsed >= PROBE_MIN_BPS


def _remote_size(host: str, url: str, timeout: float) -> int | None:
    key = cache_key(url)
    cmd = _ssh(host, 8, ["bash", "-c", REMOTE_CURL, "fetch", key])
    completed = _run(cmd, timeout, input_bytes=url.encode())
    if type(completed.returncode) is not int or completed.returncode != 0:
        return None
    text = completed.stdout.decode("utf-8", "replace").strip()
    if not text.isascii() or not text.isdigit() or len(text) > _MAX_REMOTE_SIZE_DIGITS:
        return None
    return int(text)


def _pull_tail(host: str, url: str, destination: Path, timeout: float) -> bool:
    _validate_destination(destination)
    key = cache_key(url)
    remote = f"{REMOTE_CACHE}/{key}/asset"
    have = _have(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    cmd = _ssh(host, 8, ["tail", "-c", f"+{have + 1}", remote])
    with _open_regular_file(destination, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as out:
        completed = _run(cmd, timeout, stdout=out)
    return type(completed.returncode) is int and completed.returncode == 0


def try_vps(host: str, url: str, destination: Path, timeout_seconds: int) -> bool:
    """Finish destination via host. False means the caller should use aria2.

    Raises FetchError when this path used the window, or wrote local bytes and
    then failed. The caller must not start another writer after that.
    """
    try:
        safe_url = _validate_url(url)
        timeout = _finite_timeout(timeout_seconds)
        _validate_destination(destination)
    except (OSError, ValueError) as exc:
        raise _failed(destination, str(exc)) from exc
    if timeout <= 0:
        raise _window_error(destination, timeout_seconds)
    if partial_started(destination) or not _host_ok(host):
        return False
    deadline = time.monotonic() + timeout
    if not _probe_fast(host, min(PROBE_SECONDS, deadline - time.monotonic())):
        return False
    try:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired("ssh", timeout)
        size = _remote_size(host, safe_url, left)
    except subprocess.TimeoutExpired as exc:
        raise _window_error(destination, timeout_seconds) from exc
    except (OSError, ValueError) as exc:
        if _have(destination) > 0:
            raise _failed(destination, str(exc)) from exc
        return False
    if size is None or size <= 0:
        if _have(destination) > 0:
            raise _failed(destination, "remote cache did not report a size")
        return False
    if _have(destination) == size:
        return True
    before = _have(destination)
    try:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired("ssh", timeout)
        pulled = _pull_tail(host, safe_url, destination, left)
    except subprocess.TimeoutExpired as exc:
        raise _window_error(destination, timeout_seconds) from exc
    except OSError as exc:
        if _have(destination) > before:
            raise _failed(destination, str(exc)) from exc
        try:
            _validate_destination(destination)
        except (OSError, ValueError) as dest_exc:
            raise _failed(destination, str(dest_exc)) from dest_exc
        return False
    except ValueError as exc:
        raise _failed(destination, str(exc)) from exc
    if not pulled:
        if _have(destination) > before:
            raise _failed(destination, "copy from the cache host stopped")
        return False
    if _have(destination) != size:
        raise _failed(destination, f"remote has {size} bytes, local has {_have(destination)}")
    return True


def _download_urllib(url: str, destination: Path, timeout_seconds: int) -> None:
    try:
        safe_url = _validate_url(url)
        timeout = _validate_timeout(timeout_seconds)
        _validate_destination(destination)
        request = urllib.request.Request(safe_url, headers={"User-Agent": "stayturgid-fetch/1"})
        # The URL is the pinned artifact. The sha256 check happens before use.
        with (
            urllib.request.urlopen(request, timeout=timeout) as response,  # nosec B310
            _open_regular_file(destination, os.O_WRONLY | os.O_CREAT | os.O_TRUNC) as out,
        ):
            shutil.copyfileobj(response, out)
    except (OSError, urllib.error.URLError, http.client.HTTPException, ValueError) as exc:
        raise _failed(destination, str(exc)) from exc


def download_aria2(url: str, destination: Path, timeout_seconds: int) -> None:
    """One aria2 transfer into destination. A miss leaves the partial in place."""
    try:
        safe_url = _validate_url(url)
        timeout = _validate_timeout(timeout_seconds)
        _validate_destination(destination)
    except (OSError, ValueError) as exc:
        raise _failed(destination, str(exc)) from exc
    destination.parent.mkdir(parents=True, exist_ok=True)
    aria2c = shutil.which("aria2c")
    if aria2c is None:
        if partial_started(destination):
            raise _failed(destination, f"aria2c is required to continue the partial file at {destination}")
        _download_urllib(safe_url, destination, timeout_seconds)
        return
    cmd = [
        aria2c,
        *ARIA2_ARGS,
        "--dir",
        str(destination.parent),
        "--out",
        destination.name,
        "--",
        safe_url,
    ]
    try:
        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise _window_error(destination, timeout_seconds) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise _failed(destination, str(exc)) from exc
    sidecar = Path(str(destination) + ".aria2")
    if (
        type(completed.returncode) is not int
        or completed.returncode != 0
        or not _is_regular_file(destination)
        or _path_exists_lstat(sidecar)
    ):
        detail = (completed.stderr or completed.stdout or f"aria2c exit {completed.returncode}").strip()
        raise _failed(destination, detail)


def fetch(url: str, destination: Path, timeout_seconds: int, host: str | None = None) -> None:
    """Fetch url into destination. host defaults to STAYTURGID_FETCH_SSH_HOST."""
    try:
        safe_url = _validate_url(url)
        timeout = _finite_timeout(timeout_seconds)
        _validate_destination(destination)
    except (OSError, ValueError) as exc:
        raise _failed(destination, str(exc)) from exc
    if timeout <= 0:
        raise _window_error(destination, timeout_seconds)
    destination.parent.mkdir(parents=True, exist_ok=True)
    chosen = host if host is not None else os.environ.get("STAYTURGID_FETCH_SSH_HOST", "")
    chosen = chosen.strip()
    deadline = time.monotonic() + timeout
    if chosen and not partial_started(destination):
        if try_vps(chosen, safe_url, destination, timeout_seconds):
            return
    remaining = int(deadline - time.monotonic())
    if remaining <= 0:
        raise _window_error(destination, timeout_seconds)
    download_aria2(safe_url, destination, remaining)
