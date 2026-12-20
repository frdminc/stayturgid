"""Unit tests for control/lib/hermes_notify.py."""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from control.lib import hermes_notify
from control.lib.site_discovery import SiteDiscoveryError


def _write_env(site_dir: Path, content: bytes | str) -> Path:
    env_path = site_dir / "registry" / "telegram-inbox.env"
    env_path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        env_path.write_bytes(content)
    else:
        env_path.write_text(content, encoding="utf-8")
    return env_path


# --- _read_inbox_env ---------------------------------------------------------


def test_read_inbox_env_parses_normal_entries_and_skips_comments_blanks(tmp_path: Path) -> None:
    env_path = _write_env(
        tmp_path,
        "\n".join(
            [
                "",
                "   # leading comment",
                "INBOX_ROUTE_STAYTURGID_CONTROL = telegram:123:456",
                "NO_EQUALS_HERE",
                "=missing_key",
                "INBOX_ROUTE_OTHER=telegram:789:012",
                "   ",
            ]
        )
        + "\n",
    )

    assert hermes_notify._read_inbox_env(env_path) == {
        "INBOX_ROUTE_STAYTURGID_CONTROL": "telegram:123:456",
        "INBOX_ROUTE_OTHER": "telegram:789:012",
    }


def test_read_inbox_env_missing_file_returns_empty_dict(tmp_path: Path) -> None:
    assert hermes_notify._read_inbox_env(tmp_path / "does-not-exist.env") == {}


def test_read_inbox_env_invalid_utf8_uses_replacement(tmp_path: Path) -> None:
    env_path = _write_env(tmp_path, b"INBOX_ROUTE_BAD=telegram:1:\xff2\nINBOX_ROUTE_OK=telegram:3:4\n")

    values = hermes_notify._read_inbox_env(env_path)

    assert values["INBOX_ROUTE_BAD"] == "telegram:1:\ufffd2"
    assert values["INBOX_ROUTE_OK"] == "telegram:3:4"


def test_read_inbox_env_oversize_returns_empty_dict(tmp_path: Path) -> None:
    prefix = b"INBOX_ROUTE_STAYTURGID_CONTROL=telegram:1:2\n# "
    exact_size = prefix + b"a" * (hermes_notify._MAX_ENV_BYTES - len(prefix))
    env_path = _write_env(tmp_path, exact_size)
    assert hermes_notify._read_inbox_env(env_path) == {"INBOX_ROUTE_STAYTURGID_CONTROL": "telegram:1:2"}

    env_path.write_bytes(exact_size + b"a")
    assert hermes_notify._read_inbox_env(env_path) == {}


def test_read_inbox_env_skips_control_chars_in_key_or_value(tmp_path: Path) -> None:
    env_path = _write_env(
        tmp_path,
        (
            b"INBOX_ROUTE_GOOD=telegram:1:2\n"
            b"INBOX_ROUTE_NUL=telegram:1\x00:2\n"
            b"INBOX_ROUTE_BELL=telegram:1\x07:2\n"
            b"INBOX_ROUTE_TAB=telegram:1\t:2\n"
            b"INBOX_ROUTE_ESC=\x1b[31mtelegram:1:2\n"
            b"INBOX_ROUTE_DEL=telegram:1:2\x7f\n"
            b"INBOX_ROUTE\x00_KEY=telegram:1:2\n"
            b"INBOX_ROUTE\x08_KEY=telegram:1:2\n"
            b"INBOX_ROUTE\x7f_KEY=telegram:1:2\n"
        ),
    )

    assert hermes_notify._read_inbox_env(env_path) == {"INBOX_ROUTE_GOOD": "telegram:1:2"}


def test_read_inbox_env_value_error_returns_empty_dict(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    env_path = _write_env(tmp_path, "INBOX_ROUTE_GOOD=telegram:1:2\n")

    def _raise_value_error(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        raise ValueError("embedded null byte")

    monkeypatch.setattr(Path, "open", _raise_value_error)

    assert hermes_notify._read_inbox_env(env_path) == {}


# --- _resolve_site_dir -------------------------------------------------------


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: OSError("cwd failed"),
        lambda: ValueError("bad cwd"),
        lambda: RuntimeError("cwd runtime error"),
    ],
)
def test_resolve_site_dir_wraps_cwd_errors(monkeypatch: pytest.MonkeyPatch, exc_factory: Any) -> None:
    def _bad_cwd() -> Path:
        raise exc_factory()

    monkeypatch.setattr(Path, "cwd", _bad_cwd)

    with pytest.raises(SiteDiscoveryError, match="Site directory resolution failed"):
        hermes_notify._resolve_site_dir({"ANSIBLE_CONFIG": "relative/ansible.cfg"})


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: OSError("resolve failed"),
        lambda: ValueError("bad path"),
        lambda: RuntimeError("symlink loop"),
    ],
)
def test_resolve_site_dir_wraps_resolve_errors_for_explicit_site(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, exc_factory: Any
) -> None:
    target = tmp_path / "site-example"

    def _bad_resolve(self: Path, strict: bool = False) -> Path:
        raise exc_factory()

    monkeypatch.setattr(Path, "resolve", _bad_resolve)

    with pytest.raises(SiteDiscoveryError, match="Site directory resolution failed"):
        hermes_notify._resolve_site_dir({"STAYTURGID_SITE_DIR": str(target)})


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: OSError("stat failed"),
        lambda: ValueError("bad file"),
        lambda: RuntimeError("file check failed"),
    ],
)
def test_resolve_site_dir_wraps_is_file_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, exc_factory: Any
) -> None:
    config = tmp_path / "site-example" / "ansible.cfg"

    def _bad_is_file(self: Path) -> bool:
        raise exc_factory()

    monkeypatch.setattr(Path, "is_file", _bad_is_file)

    with pytest.raises(SiteDiscoveryError, match="Site directory resolution failed"):
        hermes_notify._resolve_site_dir({"ANSIBLE_CONFIG": str(config)})


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: OSError("stat failed"),
        lambda: ValueError("bad dir"),
        lambda: RuntimeError("dir check failed"),
    ],
)
def test_resolve_site_dir_wraps_is_dir_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, exc_factory: Any
) -> None:
    site = tmp_path / "site-example"
    resolved_site = site.resolve()
    real_is_dir = Path.is_dir

    def _bad_is_dir(self: Path) -> bool:
        if self == resolved_site:
            raise exc_factory()
        return real_is_dir(self)

    monkeypatch.setattr(Path, "is_dir", _bad_is_dir)

    with pytest.raises(SiteDiscoveryError, match="Site directory resolution failed"):
        hermes_notify._resolve_site_dir({"STAYTURGID_SITE_DIR": str(site)})


# --- resolve_target ----------------------------------------------------------


def test_resolve_target_valid_route(tmp_path: Path) -> None:
    _write_env(tmp_path, "INBOX_ROUTE_STAYTURGID_CONTROL=telegram:111:222\n")

    assert hermes_notify.resolve_target("stayturgid.control", site_dir=tmp_path) == "telegram:111:222"


def test_resolve_target_missing_route_falls_back(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    _write_env(tmp_path, "INBOX_ROUTE_OTHER=telegram:111:222\n")

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = hermes_notify.resolve_target("stayturgid.control", site_dir=tmp_path)

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("fallback" in record.message for record in caplog.records)


def test_resolve_target_rejects_leading_dash_target(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    _write_env(tmp_path, "INBOX_ROUTE_STAYTURGID_CONTROL=--help\n")

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = hermes_notify.resolve_target("stayturgid.control", site_dir=tmp_path)

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("invalid target" in record.message for record in caplog.records)


def test_resolve_target_rejects_control_char_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(
        hermes_notify,
        "_read_inbox_env",
        lambda _path: {"INBOX_ROUTE_STAYTURGID_CONTROL": "telegram:1:2\x1b[31m"},
    )

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = hermes_notify.resolve_target("stayturgid.control", site_dir=tmp_path)

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("invalid target" in record.message for record in caplog.records)


@pytest.mark.parametrize("bad_target", ["   ", "telegram:1:2 foo", "telegram:1:\ufffd2"])
def test_resolve_target_rejects_whitespace_and_replacement_char_target(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture, bad_target: str
) -> None:
    monkeypatch.setattr(
        hermes_notify,
        "_read_inbox_env",
        lambda _path: {"INBOX_ROUTE_STAYTURGID_CONTROL": bad_target},
    )

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = hermes_notify.resolve_target("stayturgid.control", site_dir=tmp_path)

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("invalid target" in record.message for record in caplog.records)


@pytest.mark.parametrize("bad_route", ["", "   ", "stayturgid\ncontrol", "stayturgid\x00.control", "bad\x7froute", 123])
def test_resolve_target_rejects_invalid_route(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, bad_route: Any
) -> None:
    called = False

    def _fail_resolve(_environ: Any) -> Path:
        nonlocal called
        called = True
        raise AssertionError("_resolve_site_dir should not be called for invalid routes")

    monkeypatch.setattr(hermes_notify, "_resolve_site_dir", _fail_resolve)

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = hermes_notify.resolve_target(bad_route)

    assert target == hermes_notify.FALLBACK_TARGET
    assert called is False
    assert any("invalid route" in record.message for record in caplog.records)


def test_resolve_target_falls_back_on_site_discovery_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def _boom(_environ: Any) -> Path:
        raise SiteDiscoveryError("no site found")

    monkeypatch.setattr(hermes_notify, "_resolve_site_dir", _boom)

    with caplog.at_level(logging.WARNING, logger=hermes_notify.logger.name):
        target = hermes_notify.resolve_target("stayturgid.control")

    assert target == hermes_notify.FALLBACK_TARGET
    assert any("site discovery failed" in record.message for record in caplog.records)


# --- notify ------------------------------------------------------------------


def test_notify_success_sanitizes_nul_preserves_newlines_and_sets_devnull(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(hermes_notify, "resolve_target", lambda _route: "telegram:111:222")
    monkeypatch.setattr(hermes_notify, "_hermes_bin", lambda: "hermes")

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(args, returncode=0)

    monkeypatch.setattr(hermes_notify.subprocess, "run", _fake_run)

    ok = hermes_notify.notify("alert\x00title", "line1\x00\nline2")

    assert ok is True
    assert captured["args"] == ["hermes", "send", "-t", "telegram:111:222", "alerttitle: line1\nline2"]
    assert captured["kwargs"] == {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "timeout": 30,
        "check": False,
    }


def test_notify_nonzero_returns_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hermes_notify, "resolve_target", lambda _route: "telegram:111:222")
    monkeypatch.setattr(hermes_notify, "_hermes_bin", lambda: "hermes")
    monkeypatch.setattr(
        hermes_notify.subprocess,
        "run",
        lambda args, **_kw: subprocess.CompletedProcess(args, returncode=2),
    )

    assert hermes_notify.notify("t", "m") is False


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd=["hermes"], timeout=30),
        FileNotFoundError("hermes not found"),
        ValueError("embedded null byte"),
    ],
)
def test_notify_subprocess_exceptions_return_false(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    monkeypatch.setattr(hermes_notify, "resolve_target", lambda _route: "telegram:111:222")
    monkeypatch.setattr(hermes_notify, "_hermes_bin", lambda: "hermes")

    def _raise(_args: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        raise exc

    monkeypatch.setattr(hermes_notify.subprocess, "run", _raise)

    assert hermes_notify.notify("t", "m") is False
