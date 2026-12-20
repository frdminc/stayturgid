"""The shared fetcher: a fast host when a probe says so, otherwise one aria2 transfer."""

from __future__ import annotations

import http.client
import io
import os
import subprocess
from pathlib import Path

import asset_fetch
import pytest

URL = "https://example.invalid/releases/app.bin?token=secret"


class Result:
    def __init__(
        self,
        returncode: int = 0,
        stdout: bytes | str = b"",
        stderr: bytes | str = b"",
    ) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _patch_run(monkeypatch: pytest.MonkeyPatch, run) -> None:
    monkeypatch.setattr(asset_fetch.subprocess, "run", run)
    monkeypatch.setattr(asset_fetch.shutil, "which", lambda name: "/usr/bin/aria2c" if name == "aria2c" else None)


def _fast_body(body: bytes):
    """Probe passes, the remote cache reports len(body), and tail writes body."""

    def run(cmd, **kwargs):
        if "if=/dev/zero" in cmd:
            assert "secret" not in " ".join(cmd)
            return Result(stdout=b"x" * asset_fetch.PROBE_BYTES)
        if "bash" in cmd and "-c" in cmd:
            assert "secret" not in " ".join(str(part) for part in cmd)
            assert kwargs["input"] == URL.encode()
            assert cmd[-1] == asset_fetch.cache_key(URL)
            return Result(stdout=str(len(body)).encode() + b"\n")
        if "tail" in cmd:
            assert cmd[cmd.index("-c") + 1] == "+1"
            kwargs["stdout"].write(body)
            return Result()
        raise AssertionError(cmd)

    return run


def test_cache_key_ignores_the_query_token() -> None:
    bare = "https://example.invalid/releases/app.bin"
    assert asset_fetch.cache_key(URL) == asset_fetch.cache_key(bare + "?token=other")
    assert asset_fetch.cache_key(URL) == asset_fetch.cache_key(bare)
    assert asset_fetch.cache_key(URL) != asset_fetch.cache_key(bare + ".2")


def test_partial_or_sidecar_never_switches_to_the_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"

    def boom(*_args, **_kwargs):
        raise AssertionError("ssh")

    _patch_run(monkeypatch, boom)
    dest.write_bytes(b"some")
    assert asset_fetch.try_vps("vps-primary", URL, dest, 30) is False
    dest.unlink()
    Path(str(dest) + ".aria2").write_bytes(b"sidecar")
    assert asset_fetch.try_vps("vps-primary", URL, dest, 30) is False


def test_bad_host_and_a_slow_probe_fall_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"

    def boom(*_args, **_kwargs):
        raise AssertionError("ssh")

    _patch_run(monkeypatch, boom)
    assert asset_fetch.try_vps("-oProxyCommand=evil", URL, dest, 30) is False

    def slow(cmd, **_kwargs):
        assert "if=/dev/zero" in cmd
        return Result(stdout=b"x" * 100)

    _patch_run(monkeypatch, slow)
    assert asset_fetch.try_vps("vps-primary", URL, dest, 30) is False

    def stalled(cmd, **_kwargs):
        raise subprocess.TimeoutExpired(cmd, 3)

    _patch_run(monkeypatch, stalled)
    assert asset_fetch.try_vps("vps-primary", URL, dest, 30) is False

    def refused(cmd, **_kwargs):
        if "if=/dev/zero" in cmd:
            return Result(stdout=b"x" * asset_fetch.PROBE_BYTES)
        return Result(returncode=1, stderr=b"connection refused")

    _patch_run(monkeypatch, refused)
    assert asset_fetch.try_vps("vps-primary", URL, dest, 30) is False
    assert not dest.exists() or dest.stat().st_size == 0


def test_fast_host_streams_the_missing_tail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"
    _patch_run(monkeypatch, _fast_body(b"hello"))
    assert asset_fetch.try_vps("vps-primary", URL, dest, 30) is True
    assert dest.read_bytes() == b"hello"


def test_host_timeout_keeps_the_partial_and_does_not_ask_aria2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"

    def run(cmd, **kwargs):
        if "if=/dev/zero" in cmd:
            return Result(stdout=b"x" * asset_fetch.PROBE_BYTES)
        if "tail" in cmd:
            kwargs["stdout"].write(b"ab")
            raise subprocess.TimeoutExpired(cmd, 30)
        if "bash" in cmd:
            return Result(stdout=b"5\n")
        raise AssertionError("second writer")

    _patch_run(monkeypatch, run)
    with pytest.raises(asset_fetch.FetchError, match="did not finish within 30s") as raised:
        asset_fetch.fetch(URL, dest, 30, host="vps-primary")
    assert "The transfer was stopped" in str(raised.value)
    assert "partial file was kept" in str(raised.value)
    assert dest.read_bytes() == b"ab"


def test_short_copy_is_a_failed_transfer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"

    def run(cmd, **kwargs):
        if "if=/dev/zero" in cmd:
            return Result(stdout=b"x" * asset_fetch.PROBE_BYTES)
        if "bash" in cmd and "-c" in cmd:
            return Result(stdout=b"5\n")
        if "tail" in cmd:
            kwargs["stdout"].write(b"ab")
            return Result()
        raise AssertionError(cmd)

    _patch_run(monkeypatch, run)
    with pytest.raises(asset_fetch.FetchError, match="download of app.bin failed") as raised:
        asset_fetch.try_vps("vps-primary", URL, dest, 30)
    assert "remote has 5 bytes, local has 2" in str(raised.value)
    assert dest.read_bytes() == b"ab"


def test_fetch_continues_a_partial_with_aria2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin.partial"
    dest.write_bytes(b"some")

    def run(cmd, **_kwargs):
        assert "if=/dev/zero" not in cmd
        assert "--continue=true" in cmd
        assert "--quiet" not in cmd
        assert not any(str(part).startswith("--lowest-speed-limit") for part in cmd)
        return Result()

    _patch_run(monkeypatch, run)
    asset_fetch.fetch(URL, dest, 30, host="vps-primary")
    assert dest.read_bytes() == b"some"


def test_slow_probe_falls_through_to_one_aria2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"
    seen: list[list[str]] = []

    def run(cmd, **_kwargs):
        seen.append(list(cmd))
        if "if=/dev/zero" in cmd:
            return Result(stdout=b"x" * 10)
        target = Path(cmd[cmd.index("--dir") + 1]) / cmd[cmd.index("--out") + 1]
        target.write_bytes(b"PK")
        return Result()

    _patch_run(monkeypatch, run)
    asset_fetch.fetch(URL, dest, 30, host="vps-primary")
    assert dest.read_bytes() == b"PK"
    assert sum(1 for cmd in seen if "if=/dev/zero" in cmd) == 1
    assert sum(1 for cmd in seen if any(part.endswith("aria2c") for part in cmd)) == 1


def test_aria2_timeout_names_the_window_and_keeps_the_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin.partial"
    dest.write_bytes(b"some")

    def expire(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))

    _patch_run(monkeypatch, expire)
    with pytest.raises(asset_fetch.FetchError, match="did not finish within 30s") as raised:
        asset_fetch.download_aria2(URL, dest, 30)
    assert "partial file was kept" in str(raised.value)
    assert dest.read_bytes() == b"some"


def test_aria2_failure_does_not_hide_the_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin.partial"
    dest.write_bytes(b"some")

    def fail(_cmd, **_kwargs):
        return Result(returncode=1, stdout="", stderr="connection reset")

    _patch_run(monkeypatch, fail)
    with pytest.raises(asset_fetch.FetchError, match="download of app.bin.partial failed") as raised:
        asset_fetch.download_aria2(URL, dest, 30)
    assert "connection reset" in str(raised.value)
    assert dest.read_bytes() == b"some"


@pytest.mark.parametrize(
    "bad_host",
    [
        "-oProxyCommand=id",
        ".bad",
        "..bad",
        "",
        "bad host",
        "bad/host",
        "a" * 81,
        "v\u00e1s-primary",
    ],
)
def test_host_ok_rejects_unsafe_hosts(bad_host: str) -> None:
    assert asset_fetch._host_ok(bad_host) is False


def test_ssh_inserts_double_dash_and_rejects_bad_host() -> None:
    cmd = asset_fetch._ssh("vps-primary", 5, ["echo", "ok"])
    dash_index = cmd.index("--")
    assert cmd[dash_index + 1] == "vps-primary"
    assert cmd[dash_index + 2 :] == ["echo", "ok"]
    with pytest.raises(ValueError, match="invalid ssh host"):
        asset_fetch._ssh("-oProxyCommand=id", 5, ["echo", "ok"])


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://host/a",
        "data:text/plain,x",
        "-flag",
        "-https://example.invalid/a",
        "https://example.invalid/a\r\nb",
        "https://example.invalid/a\nb",
        "https://example.invalid/a b",
        "https://example.invalid/a\x00b",
        "https://example.invalid/a\x85b",
        "https:///missing-host",
        "https://user:pass@example.invalid/a",
        "https://@example.invalid/a",
        "https://example.invalid:99999/a",
        "",
        123,
    ],
)
def test_validate_url_rejects_unsafe_urls(bad_url: object) -> None:
    with pytest.raises(ValueError):
        asset_fetch._validate_url(bad_url)


def test_validate_url_accepts_http_and_https() -> None:
    assert asset_fetch._validate_url(URL) == URL
    assert asset_fetch._validate_url("http://example.invalid/file.bin") == "http://example.invalid/file.bin"


def test_symlink_and_fifo_refused_for_destination_and_sidecar(tmp_path: Path) -> None:
    target = tmp_path / "target.bin"
    target.write_bytes(b"keep")
    link = tmp_path / "app.bin"
    link.symlink_to(target)

    assert asset_fetch._have(link) == 0
    assert asset_fetch._kept(link) == "No partial file was left behind."
    with pytest.raises(ValueError, match="destination must be a regular file"):
        asset_fetch._validate_destination(link)
    with pytest.raises(OSError):
        asset_fetch._open_regular_file(link, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    with pytest.raises(ValueError, match="destination must be a regular file"):
        asset_fetch._pull_tail("vps-primary", URL, link, 5)
    assert target.read_bytes() == b"keep"

    fifo = tmp_path / "pipe.bin"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="destination must be a regular file"):
        asset_fetch._validate_destination(fifo)
    with pytest.raises(OSError):
        asset_fetch._open_regular_file(fifo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)

    # Sidecar symlink (including dangling) must be detected and rejected.
    dest = tmp_path / "real.bin"
    sidecar = Path(str(dest) + ".aria2")
    sidecar.symlink_to(tmp_path / "missing-target")
    assert asset_fetch.partial_started(dest) is True
    with pytest.raises(ValueError, match="aria2 sidecar must be a regular file"):
        asset_fetch._validate_destination(dest)
    sidecar.unlink()

    sidecar_fifo = Path(str(dest) + ".aria2")
    os.mkfifo(sidecar_fifo)
    with pytest.raises(ValueError, match="aria2 sidecar must be a regular file"):
        asset_fetch._validate_destination(dest)

    with pytest.raises(ValueError, match="invalid destination path"):
        asset_fetch._validate_destination(Path("bad\x00name"))
    with pytest.raises(ValueError, match="invalid destination path"):
        asset_fetch._validate_destination(Path(""))


def test_open_regular_file_rejects_fifo_even_with_reader(tmp_path: Path) -> None:
    fifo = tmp_path / "reader.fifo"
    os.mkfifo(fifo)
    reader_fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(OSError, match="not a regular file"):
            asset_fetch._open_regular_file(fifo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    finally:
        os.close(reader_fd)


def test_run_devnull_and_timeout_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, object]] = []

    def fake_run(_cmd, **kwargs):
        captured.append(dict(kwargs))
        return Result()

    monkeypatch.setattr(asset_fetch.subprocess, "run", fake_run)
    asset_fetch._run(["echo", "hi"], 5)
    assert captured[-1]["stdin"] is subprocess.DEVNULL
    assert "input" not in captured[-1]

    asset_fetch._run(["cat"], 5, input_bytes=b"data")
    assert captured[-1]["input"] == b"data"
    assert "stdin" not in captured[-1]

    for bad_timeout in (True, False, float("nan"), float("inf"), float("-inf"), 1e100, 10**400):
        with pytest.raises(ValueError):
            asset_fetch._run(["echo"], bad_timeout)

    with pytest.raises(subprocess.TimeoutExpired):
        asset_fetch._run(["echo"], 0)
    with pytest.raises(subprocess.TimeoutExpired):
        asset_fetch._run(["echo"], -5)

    def overflow_run(_cmd, **_kwargs):
        raise OverflowError("timeout too large")

    monkeypatch.setattr(asset_fetch.subprocess, "run", overflow_run)
    with pytest.raises(ValueError, match="timeout overflow"):
        asset_fetch._run(["echo"], 5)


def test_probe_fast_timeout_bool_rc_and_overflow(monkeypatch: pytest.MonkeyPatch) -> None:
    assert asset_fetch._probe_fast("vps-primary", True) is False
    assert asset_fetch._probe_fast("vps-primary", float("nan")) is False
    assert asset_fetch._probe_fast("vps-primary", float("inf")) is False

    def bool_rc(_cmd, **_kwargs):
        return Result(returncode=False, stdout=b"x" * asset_fetch.PROBE_BYTES)

    _patch_run(monkeypatch, bool_rc)
    assert asset_fetch._probe_fast("vps-primary", 3) is False

    def overflow(_cmd, **_kwargs):
        raise OverflowError("too large")

    _patch_run(monkeypatch, overflow)
    assert asset_fetch._probe_fast("vps-primary", 3) is False


@pytest.mark.parametrize(
    "result",
    [
        Result(returncode=False, stdout=b"123\n"),
        Result(returncode=True, stdout=b"123\n"),
        Result(returncode=0, stdout="\u00b2\n".encode()),
        Result(returncode=0, stdout=b"1" * 16 + b"\n"),
        Result(returncode=0, stdout=b""),
    ],
)
def test_remote_size_rejects_bad_rc_and_sizes(monkeypatch: pytest.MonkeyPatch, result: Result) -> None:
    _patch_run(monkeypatch, lambda _cmd, **_kwargs: result)
    assert asset_fetch._remote_size("vps-primary", URL, 5) is None


def test_remote_size_accepts_15_digits(monkeypatch: pytest.MonkeyPatch) -> None:
    fifteen = "9" * 15
    _patch_run(monkeypatch, lambda _cmd, **_kwargs: Result(returncode=0, stdout=f"{fifteen}\n".encode()))
    assert asset_fetch._remote_size("vps-primary", URL, 5) == int(fifteen)


def test_download_aria2_hardening(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"
    seen_cmd: list[str] = []
    seen_kwargs: dict[str, object] = {}

    def ok_run(cmd, **kwargs):
        seen_cmd[:] = list(cmd)
        seen_kwargs.update(kwargs)
        dest.write_bytes(b"ok")
        return Result(returncode=0)

    _patch_run(monkeypatch, ok_run)
    asset_fetch.download_aria2(URL, dest, 30)
    dash_index = seen_cmd.index("--")
    assert seen_cmd[dash_index + 1] == URL
    assert seen_kwargs["stdin"] is subprocess.DEVNULL
    assert seen_kwargs["encoding"] == "utf-8"
    assert seen_kwargs["errors"] == "replace"

    def bool_rc(_cmd, **_kwargs):
        return Result(returncode=False, stdout="", stderr="")

    _patch_run(monkeypatch, bool_rc)
    with pytest.raises(asset_fetch.FetchError, match="download of app.bin failed"):
        asset_fetch.download_aria2(URL, dest, 30)

    def os_error(_cmd, **_kwargs):
        raise OSError("exec failed")

    _patch_run(monkeypatch, os_error)
    with pytest.raises(asset_fetch.FetchError, match="exec failed"):
        asset_fetch.download_aria2(URL, dest, 30)


def test_download_urllib_http_exception_bad_url_and_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = tmp_path / "app.bin"

    def raise_http(_request, *, timeout):
        assert timeout == 30.0
        raise http.client.IncompleteRead(b"part")

    monkeypatch.setattr(asset_fetch.urllib.request, "urlopen", raise_http)
    with pytest.raises(asset_fetch.FetchError, match="IncompleteRead"):
        asset_fetch._download_urllib(URL, dest, 30)
    assert not dest.exists()

    def should_not_open(*_args, **_kwargs):
        raise AssertionError("urlopen must not be called")

    monkeypatch.setattr(asset_fetch.urllib.request, "urlopen", should_not_open)
    with pytest.raises(asset_fetch.FetchError, match="unsupported url scheme"):
        asset_fetch._download_urllib("file:///etc/passwd", dest, 30)

    target = tmp_path / "target.bin"
    target.write_bytes(b"safe")
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    with pytest.raises(asset_fetch.FetchError, match="destination must be a regular file"):
        asset_fetch._download_urllib(URL, link, 30)
    assert target.read_bytes() == b"safe"

    monkeypatch.setattr(asset_fetch.urllib.request, "urlopen", lambda *_a, **_k: io.BytesIO(b"hello"))
    asset_fetch._download_urllib(URL, dest, 30)
    assert dest.read_bytes() == b"hello"


def test_failed_sanitizes_control_characters(tmp_path: Path) -> None:
    dest = tmp_path / "app.bin"
    err = asset_fetch._failed(dest, "boom\x00\x1b[31mred\x7f\x85\x9b\nline2\r\t" + "x" * 600)
    msg = str(err)
    assert not asset_fetch._has_ctrl(msg)
    assert "boom" in msg
    assert "line2" in msg
    assert len(msg.split("No partial file was left behind. ", 1)[1]) <= 500


def test_fetch_and_try_vps_validate_timeout_and_url(tmp_path: Path) -> None:
    dest = tmp_path / "app.bin"
    for bad_timeout in (True, False, float("nan"), float("inf"), 1e100):
        with pytest.raises(asset_fetch.FetchError):
            asset_fetch.fetch(URL, dest, bad_timeout)
        with pytest.raises(asset_fetch.FetchError):
            asset_fetch.try_vps("vps-primary", URL, dest, bad_timeout)

    with pytest.raises(asset_fetch.FetchError, match="did not finish within 0s"):
        asset_fetch.fetch(URL, dest, 0)
    with pytest.raises(asset_fetch.FetchError, match="did not finish within -1s"):
        asset_fetch.try_vps("vps-primary", URL, dest, -1)
    with pytest.raises(asset_fetch.FetchError, match="unsupported url scheme"):
        asset_fetch.fetch("file:///etc/passwd", dest, 30)
    with pytest.raises(asset_fetch.FetchError, match="unsupported url scheme"):
        asset_fetch.try_vps("vps-primary", "file:///etc/passwd", dest, 30)
