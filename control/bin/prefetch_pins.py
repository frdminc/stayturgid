#!/usr/bin/env python3
"""Fill the control-node caches a deploy already trusts.

The launchd agent and the GitHub Action both run this. Each download takes the
same lock the deploy holds, so the two do not start two transfers of one file.
A partial is kept. A finished APK whose sha256 is wrong is not cached. The
otelcol-contrib archive is the latest upstream release, resolved and cached by
the same cache_otelcol.py the deploy runs, so prefetch fills what it will use.

Pins are read from the checkout. ``git fetch`` plus a fast-forward is attempted
first so a pin pushed from another clone is the one that gets fetched. A fetch
that cannot fast-forward leaves the checkout alone and still fills what is pinned
there. Pass ``--no-update`` to skip that.
"""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import hashlib
import importlib.util
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

_LIB = str(Path(__file__).resolve().parents[1] / "lib")
if _LIB not in sys.path:
    sys.path.insert(0, _LIB)

import asset_fetch  # noqa: E402

# Same digest the deploy uses for ~/.cache/stayturgid/apks/partials/<token>/.
_PARTIAL_FMT = "%s\0%s\0%s"
_SHA = re.compile(r"^[0-9a-f]{64}$")
_OTEL_ARCH_VAR = "stayturgid_otelcol_archive_arch"
_GH_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_URL_QF_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^\s?#\"'<>]+)[?#][^\s\"'<>]*")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
MAX_DEFAULTS_BYTES = 2 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 86400


class PrefetchError(RuntimeError):
    """One pin could not be filled. Other pins still run. A partial is kept."""


class ApkPin(NamedTuple):
    ident: str
    repo: str
    tag: str
    pattern: str
    sha256: str


class OtelTarget(NamedTuple):
    version: str
    arch: str

    @property
    def archive_name(self) -> str:
        return f"otelcol-contrib_{self.version}_{self.arch}.tar.gz"


def _has_control(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)


def _sanitize_detail(text: object, limit: int | None = 300) -> str:
    cleaned = _CTRL_RE.sub(" ", str(text))
    cleaned = _URL_QF_RE.sub(r"\1", cleaned).strip()
    if limit is not None and limit > 0:
        return cleaned[:limit]
    return cleaned


def _check_no_nul_path(path: Path) -> str:
    raw = os.fspath(path)
    if "\x00" in raw:
        raise PrefetchError("path contains a NUL byte")
    return raw


def _validate_segment(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or value in {".", ".."} or "/" in value or "\\" in value:
        raise PrefetchError(f"{_sanitize_detail(label)} is not a safe single path segment")
    if _has_control(value) or value != Path(value).name:
        raise PrefetchError(f"{_sanitize_detail(label)} is not a safe single path segment")
    return value


def _validate_https_url(url: str, label: str) -> str:
    if not url or not url.startswith("https://") or any(ch.isspace() for ch in url) or _has_control(url):
        raise PrefetchError(f"{_sanitize_detail(label)} is not a valid https URL")
    try:
        parts = urllib.parse.urlsplit(url)
        hostname = parts.hostname
    except ValueError as exc:
        raise PrefetchError(f"{_sanitize_detail(label)} is not a valid https URL") from exc
    if parts.scheme != "https" or not hostname:
        raise PrefetchError(f"{_sanitize_detail(label)} is not a valid https URL")
    return url


def _validate_timeout(value: object) -> int:
    if isinstance(value, bool) or type(value) is not int:
        raise PrefetchError(f"download time window must be an integer, got {_sanitize_detail(type(value).__name__)}")
    if value <= 0 or value > MAX_TIMEOUT_SECONDS:
        raise PrefetchError(f"download time window must be between 1 and {MAX_TIMEOUT_SECONDS}, got {value}")
    return value


def _safe_home() -> Path:
    raw = os.environ.get("HOME", "")
    if not raw or any(ch.isspace() for ch in raw) or _has_control(raw) or not Path(raw).is_absolute():
        raise PrefetchError("HOME must be set to a valid absolute path")
    return Path(raw)


def default_apk_cache() -> Path:
    return _safe_home() / ".cache" / "stayturgid" / "apks"


def otel_cache_root() -> Path:
    # The termux_userland role's stayturgid_otelcol_cache_root.
    return _safe_home() / ".cache" / "stayturgid" / "otelcol-contrib"


def otel_cache_dir(version: str) -> Path:
    return otel_cache_root() / _validate_segment(version, "otelcol version")


def wanted_sha256(value: str) -> str:
    text = value.strip()
    if text.startswith("sha256:"):
        text = text[len("sha256:") :]
    text = text.lower()
    if not _SHA.fullmatch(text):
        raise PrefetchError(f"checksum is not a sha256 digest: {value!r}")
    return text


def _open_regular_readonly(path: Path) -> int:
    raw = _check_no_nul_path(path)
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(raw, flags)
    except OSError as exc:
        raise PrefetchError(
            f"cannot open {_sanitize_detail(path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
        ) from exc
    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise PrefetchError(
                f"cannot stat {_sanitize_detail(path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
            ) from exc
        if not stat.S_ISREG(st.st_mode):
            raise PrefetchError(f"{_sanitize_detail(path.name)} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_regular_text(path: Path, *, max_bytes: int = MAX_DEFAULTS_BYTES) -> str:
    fd = _open_regular_readonly(path)
    chunks: list[bytes] = []
    total = 0
    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise PrefetchError(
                f"cannot stat {_sanitize_detail(path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
            ) from exc
        if st.st_size > max_bytes:
            raise PrefetchError(f"{_sanitize_detail(path.name)} exceeds {max_bytes} bytes")
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PrefetchError(f"{_sanitize_detail(path.name)} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    except OSError as exc:
        raise PrefetchError(
            f"cannot read {_sanitize_detail(path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
        ) from exc
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PrefetchError(f"{_sanitize_detail(path.name)} is not valid UTF-8") from exc


def _is_regular_file(path: Path) -> bool:
    raw = _check_no_nul_path(path)
    try:
        st = os.lstat(raw)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def sha256_file(path: Path) -> str:
    fd = _open_regular_readonly(path)
    digest = hashlib.sha256()
    try:
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    except OSError as exc:
        raise PrefetchError(
            f"cannot read {_sanitize_detail(path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
        ) from exc
    finally:
        os.close(fd)
    return digest.hexdigest()


def partial_token(repo: str, tag: str, pattern: str) -> str:
    raw = _PARTIAL_FMT % (repo, tag or "", pattern or "")
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def apk_cache_file(cache_dir: Path, sha: str) -> Path:
    return cache_dir / f"{sha}.apk"


def apk_lock_path(cache_dir: Path, sha: str) -> Path:
    # android_apk.cached_download locks "<sha256>.apk" + ".lock".
    return Path(str(apk_cache_file(cache_dir, sha)) + ".lock")


def apk_partial_dest(cache_dir: Path, pin: ApkPin, asset_name: str) -> Path:
    token = partial_token(pin.repo, pin.tag, pin.pattern)
    return cache_dir / "partials" / token / asset_name


def _unquote(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1]
    return text


def _top_scalars(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line[0] in " \t#-" or ":" not in line:
            continue
        key, val = line.split(":", 1)
        val = val.strip()
        if not val or val in {">", ">-", "|", "|-"}:
            continue
        found[key] = _unquote(val)
    return found


def _finish_apk(item: dict[str, str], pins: list[ApkPin], skipped: list[str]) -> None:
    ident = item.get("id") or "?"
    repo = item.get("gh_repo") or ""
    tag = item.get("gh_tag") or ""
    pattern = item.get("gh_pattern") or ""
    checksum = item.get("checksum") or ""
    # A gh_latest entry (the agent, Termux, Shizuku) has no tag or checksum to fetch ahead: the deploy
    # resolves the newest release, verifies GitHub's digest and fills the cache itself.
    if not (repo and tag and pattern and checksum):
        skipped.append(ident)
        return
    pins.append(ApkPin(ident, repo, tag, pattern, wanted_sha256(checksum)))


def load_apk_pins(text: str) -> tuple[list[ApkPin], list[str]]:
    """Read the bootstrap pin list without PyYAML.

    Launchd's Homebrew python does not have PyYAML. The keys this needs are
    plain scalars, including inside the comment block on the X11 pin.
    """
    pins: list[ApkPin] = []
    skipped: list[str] = []
    current: dict[str, str] | None = None
    in_list = False
    for line in text.splitlines():
        if line.startswith("stayturgid_bootstrap_apks:"):
            in_list = True
            continue
        if not in_list:
            continue
        if line and line[0] not in " \t#":
            break
        if line.startswith("  - id:"):
            if current is not None:
                _finish_apk(current, pins, skipped)
            current = {"id": _unquote(line.split(":", 1)[1])}
            continue
        if current is None or not line.startswith("    ") or line.startswith("    #") or ":" not in line:
            continue
        key, val = line.strip().split(":", 1)
        val = val.strip()
        if key in {"gh_repo", "gh_tag", "gh_pattern", "checksum"} and val and val not in {">", ">-", "|", "|-"}:
            current[key] = _unquote(val)
    if current is not None:
        _finish_apk(current, pins, skipped)
    return pins, skipped


def load_otel_arch(text: str) -> str:
    arch = _top_scalars(text).get(_OTEL_ARCH_VAR, "")
    if not arch:
        raise PrefetchError(f"otelcol defaults no longer set {_OTEL_ARCH_VAR}; prefetch_pins.py must be updated")
    return _validate_segment(arch, _OTEL_ARCH_VAR)


def latest_otel(arch: str) -> OtelTarget:
    module = _cache_otelcol()
    try:
        return OtelTarget(module.resolve_latest_version(), arch)
    except module.ArtifactError as exc:
        raise PrefetchError(str(exc)) from exc


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-finite JSON constant: {token}")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number: {token}")
    return value


def _loads_strict_json(raw: str) -> object:
    if not isinstance(raw, str):
        raise ValueError("JSON payload must be text")
    try:
        return json.loads(
            raw,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON payload: {exc}") from exc


def _gh_asset(repo: str, tag: str, pattern: str) -> tuple[str, str]:
    if (
        not isinstance(repo, str)
        or repo.startswith("-")
        or any(ch.isspace() for ch in repo)
        or _has_control(repo)
        or not _GH_REPO_RE.fullmatch(repo)
    ):
        raise PrefetchError(f"invalid GitHub repository: {_sanitize_detail(repo)!r}")
    if not isinstance(tag, str) or not tag.strip() or tag.startswith("-") or _has_control(tag):
        raise PrefetchError(f"invalid GitHub tag for {repo}: {_sanitize_detail(tag)!r}")
    if not isinstance(pattern, str) or not pattern or _has_control(pattern):
        raise PrefetchError(f"invalid asset pattern for {repo}@{tag}")
    try:
        proc = subprocess.run(
            ["gh", "release", "view", tag, "--repo", repo, "--json", "assets"],
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        raise PrefetchError(f"could not read {repo}@{tag}: {_sanitize_detail(exc)}") from exc
    if type(proc.returncode) is not int or proc.returncode != 0:
        raw_detail = (proc.stderr if isinstance(proc.stderr, str) else "") or (
            proc.stdout if isinstance(proc.stdout, str) else ""
        )
        lines = [line for line in raw_detail.splitlines() if line.strip()]
        tail = _sanitize_detail(lines[-1]) if lines else f"exit {_sanitize_detail(proc.returncode)}"
        raise PrefetchError(f"could not read {repo}@{tag}: {tail}")
    try:
        data = _loads_strict_json(proc.stdout)
    except ValueError as exc:
        raise PrefetchError(f"could not read assets for {repo}@{tag}: {_sanitize_detail(exc)}") from exc
    if not isinstance(data, dict):
        raise PrefetchError(f"could not read assets for {repo}@{tag}")
    assets = data.get("assets")
    if not isinstance(assets, list):
        raise PrefetchError(f"could not read assets for {repo}@{tag}")
    matches: list[tuple[str, str]] = []
    for item in assets:
        if not isinstance(item, dict):
            raise PrefetchError(f"could not read assets for {repo}@{tag}")
        raw_name = item.get("name")
        raw_url = item.get("url")
        if not isinstance(raw_name, str) or not isinstance(raw_url, str):
            raise PrefetchError(f"could not read assets for {repo}@{tag}")
        if fnmatch.fnmatch(raw_name, pattern):
            matches.append((raw_name, raw_url))
    if len(matches) != 1 or not matches[0][0] or not matches[0][1]:
        raise PrefetchError(f"{repo}@{tag} pattern {_sanitize_detail(pattern)!r} matched {len(matches)} assets")
    name, url = matches[0]
    _validate_segment(name, f"{repo}@{tag} asset name")
    _validate_https_url(url, f"{repo}@{tag} asset url")
    return name, url


def _cache_otelcol():
    path = Path(__file__).resolve().parent / "cache_otelcol.py"
    spec = importlib.util.spec_from_file_location("stayturgid_cache_otelcol", path)
    if spec is None or spec.loader is None:
        raise PrefetchError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def _file_lock(lock_path: Path) -> Iterator[None]:
    import fcntl

    raw = _check_no_nul_path(lock_path)
    flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(raw, flags, 0o600)
    except OSError as exc:
        raise PrefetchError(
            f"cannot open lock {_sanitize_detail(lock_path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
        ) from exc
    locked = False
    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PrefetchError(f"lock {_sanitize_detail(lock_path.name)} is not a regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        except OSError as exc:
            raise PrefetchError(
                f"cannot lock {_sanitize_detail(lock_path.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
            ) from exc
        yield
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _check_cached_target(cached: Path) -> bool:
    """Return True if cached exists as a regular non-symlink file, False if absent."""
    raw = _check_no_nul_path(cached)
    try:
        st = os.lstat(raw)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise PrefetchError(
            f"cannot inspect {_sanitize_detail(cached.name)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise PrefetchError(f"{_sanitize_detail(cached.name)} is not a regular file")
    return True


def _fsync_dir(directory: Path) -> None:
    raw = _check_no_nul_path(directory)
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    dir_fd = os.open(raw, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_copy_regular(src: Path, dst: Path) -> None:
    src_fd = _open_regular_readonly(src)
    tmp_name: str | None = None
    dst_fd: int | None = None
    try:
        dst_fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".part", dir=dst.parent)
        while True:
            chunk = os.read(src_fd, 1024 * 1024)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(dst_fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
        os.fchmod(dst_fd, 0o644)
        os.fsync(dst_fd)
        os.close(dst_fd)
        dst_fd = None
        os.replace(tmp_name, dst)
        tmp_name = None
        _fsync_dir(dst.parent)
    finally:
        os.close(src_fd)
        if dst_fd is not None:
            os.close(dst_fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def apk_state(pin: ApkPin, cache_dir: Path) -> str:
    cached = apk_cache_file(cache_dir, pin.sha256)
    if not _is_regular_file(cached):
        return "miss"
    try:
        if sha256_file(cached) == pin.sha256:
            return "hit"
    except PrefetchError:
        return "miss"
    return "miss"


def ensure_apk(pin: ApkPin, cache_dir: Path, timeout: int) -> str:
    """Download one pin under the deploy's lock. Returns ``hit`` or ``fetched``."""
    window = _validate_timeout(timeout)
    _check_no_nul_path(cache_dir)
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PrefetchError(
            f"cannot create cache directory: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
        ) from exc
    cached = apk_cache_file(cache_dir, pin.sha256)
    lock_path = apk_lock_path(cache_dir, pin.sha256)
    with _file_lock(lock_path):
        if _check_cached_target(cached) and sha256_file(cached) == pin.sha256:
            return "hit"
        name, url = _gh_asset(pin.repo, pin.tag, pin.pattern)
        dest = apk_partial_dest(cache_dir, pin, name)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            asset_fetch.fetch(url, dest, window)
        except asset_fetch.FetchError as exc:
            raise PrefetchError(str(exc)) from exc
        except OSError as exc:
            raise PrefetchError(
                f"cannot prepare download for {_sanitize_detail(pin.ident)}: "
                f"{_sanitize_detail(exc.strerror or type(exc).__name__)}"
            ) from exc
        actual = sha256_file(dest)
        if actual != pin.sha256:
            try:
                dest.unlink(missing_ok=True)
                Path(str(dest) + ".aria2").unlink(missing_ok=True)
            except OSError:
                pass
            raise PrefetchError(
                f"download of {_sanitize_detail(pin.ident)} finished with the wrong sha256. The bad file was deleted."
            )
        _check_cached_target(cached)
        try:
            _atomic_copy_regular(dest, cached)
        except OSError as exc:
            raise PrefetchError(
                f"cannot cache {_sanitize_detail(pin.ident)}: {_sanitize_detail(exc.strerror or type(exc).__name__)}"
            ) from exc
        return "fetched"


def otel_state(target: OtelTarget) -> str:
    archive = otel_cache_dir(target.version) / _validate_segment(target.archive_name, "otelcol archive name")
    return "hit" if _is_regular_file(archive) else "miss"


def ensure_otel(target: OtelTarget, timeout: int) -> str:
    state = otel_state(target)
    module = _cache_otelcol()
    try:
        module.cache_latest(
            cache_root=otel_cache_root(),
            architecture=target.arch,
            timeout_seconds=timeout,
            version=target.version,
        )
    except module.ArtifactError as exc:
        raise PrefetchError(str(exc)) from exc
    return "hit" if state == "hit" else "fetched"


def update_checkout(repo: Path) -> str:
    """Fast-forward to origin/master. Never stashes and never rewrites local commits."""
    if "\x00" in os.fspath(repo):
        return "checkout not updated (invalid repository path)"
    try:
        fetch = subprocess.run(
            ["git", "fetch", "origin", "master"],
            cwd=repo,
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return "checkout not updated (git fetch failed)"
    if type(fetch.returncode) is not int or fetch.returncode != 0:
        return "checkout not updated (git fetch failed)"
    try:
        merge = subprocess.run(
            ["git", "merge", "--ff-only", "origin/master"],
            cwd=repo,
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return "checkout not updated (git merge failed)"
    sha = "unknown"
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo,
            stdin=subprocess.DEVNULL,
            check=False,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if type(head.returncode) is int and head.returncode == 0 and isinstance(head.stdout, str):
            sha = _sanitize_detail(head.stdout, limit=64) or "unknown"
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        sha = "unknown"
    if type(merge.returncode) is not int or merge.returncode != 0:
        return f"checkout left at {sha} (origin/master is not a fast-forward)"
    return f"checkout {sha}"


def _window(explicit: int | None) -> int:
    if explicit is not None:
        return _validate_timeout(explicit)
    raw = os.environ.get("STAYTURGID_DOWNLOAD_TIMEOUT_SECONDS", "1800")
    if not raw or _has_control(raw) or len(raw) > 32 or not raw.isascii() or "_" in raw:
        raise PrefetchError("STAYTURGID_DOWNLOAD_TIMEOUT_SECONDS is not a valid integer")
    try:
        window = int(raw, 10)
    except ValueError as exc:
        raise PrefetchError(f"STAYTURGID_DOWNLOAD_TIMEOUT_SECONDS is not an integer: {_sanitize_detail(raw)}") from exc
    return _validate_timeout(window)


def _paths(repo: Path) -> tuple[Path, Path]:
    apk = repo / "ansible_collections/stayturgid/android_common/roles/bootstrap_apks/defaults/main.yml"
    otel = repo / "ansible_collections/stayturgid/termux/roles/termux_userland/defaults/main.yml"
    return apk, otel


def _resolve_repo_root(raw: str) -> Path:
    if not raw or _has_control(raw):
        raise PrefetchError("invalid --repo-root path")
    if raw == "~":
        repo = _safe_home()
    elif raw.startswith("~/"):
        repo = _safe_home() / raw[2:]
    elif raw.startswith("~"):
        raise PrefetchError("unsupported ~user expansion in --repo-root")
    else:
        repo = Path(raw)
    return repo.resolve()


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--repo-root", type=str, default=str(Path(__file__).resolve().parents[2]))
        parser.add_argument("--timeout", type=int, default=None)
        parser.add_argument("--dry-run", action="store_true", help="Report hit or miss. Do not download.")
        parser.add_argument("--no-update", action="store_true", help="Do not fetch or fast-forward the checkout.")
        args = parser.parse_args(argv)
        for stream in (sys.stdout, sys.stderr):
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure is not None:
                reconfigure(line_buffering=True)
        # Empty on purpose disables the host, same as deploy_fleet.repo_env.
        os.environ.setdefault("STAYTURGID_FETCH_SSH_HOST", "vps")
        try:
            repo = _resolve_repo_root(args.repo_root)
            window = _window(args.timeout)
            cache_dir = default_apk_cache()
        except (OSError, RuntimeError, PrefetchError) as exc:
            print(_sanitize_detail(exc, limit=1024), file=sys.stderr)
            return 1
        if not args.no_update and not args.dry_run:
            print(update_checkout(repo))
        apk_file, otel_file = _paths(repo)
        failures: list[str] = []
        try:
            pins, skipped = load_apk_pins(_read_regular_text(apk_file))
            otel_arch = load_otel_arch(_read_regular_text(otel_file))
        except (OSError, PrefetchError) as exc:
            print(_sanitize_detail(exc, limit=1024), file=sys.stderr)
            return 1
        for ident in skipped:
            print(f"skip apk {_sanitize_detail(ident, limit=256)}")
        for pin in pins:
            try:
                if args.dry_run:
                    print(f"{apk_state(pin, cache_dir)} apk {pin.ident}")
                    continue
                print(f"{ensure_apk(pin, cache_dir, window)} apk {pin.ident}")
            except PrefetchError as exc:
                msg = _sanitize_detail(f"{pin.ident}: {exc}", limit=1024)
                failures.append(msg)
                print(_sanitize_detail(f"failed apk {msg}", limit=1024), file=sys.stderr)
        try:
            otel = latest_otel(otel_arch)
            if args.dry_run:
                print(f"{otel_state(otel)} otelcol {otel.version}")
            else:
                print(f"{ensure_otel(otel, window)} otelcol {otel.version}")
        except PrefetchError as exc:
            msg = _sanitize_detail(f"otelcol: {exc}", limit=1024)
            failures.append(msg)
            print(_sanitize_detail(f"failed {msg}", limit=1024), file=sys.stderr)
        return 1 if failures else 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
