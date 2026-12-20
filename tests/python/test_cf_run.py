"""Offline-target behavior for the CFEngine SSH entry point."""

from __future__ import annotations

import importlib.util
import math
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "control" / "bin" / "cf_run.py"
SPEC = importlib.util.spec_from_file_location("cf_run", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
cf_run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cf_run)


def test_dry_run_uses_shared_eligible_targets(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cf_run, "resolve_hosts", lambda hosts, **_kwargs: ["s24", "hd8"])

    assert cf_run.main(["--dry-run"]) == 0
    assert capsys.readouterr().out.strip() == "cf-run targets: s24, hd8"


def test_explicit_host_is_passed_as_override(monkeypatch, capsys) -> None:
    calls: list[list[str]] = []

    def fake_resolve_hosts(hosts, **_kwargs):
        calls.append(hosts)
        return hosts

    monkeypatch.setattr(cf_run, "resolve_hosts", fake_resolve_hosts)

    assert cf_run.main(["p7a", "--dry-run"]) == 0
    assert calls == [["p7a"]]
    assert capsys.readouterr().out.strip() == "cf-run targets: p7a"


def test_cf_command_includes_end_of_options_separator() -> None:
    cmd = cf_run.cf_command("s24")
    assert cmd == [
        "ssh",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "BatchMode=yes",
        "--",
        "s24",
        f"export PATH=/data/data/com.termux/files/usr/bin:$PATH; {cf_run.CF_AGENT} -Kf {cf_run.CF_POLICY} -D android,linux",
    ]


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        " ",
        " s24",
        "s24 ",
        "s24 hd8",
        "s24\thd8",
        "s24\nhd8",
        "s24\rhd8",
        "s24\u00a0hd8",
        "-",
        "-oProxyCommand=id",
        "--help",
        "s24\x00",
        "s24\x1b[31m",
        "s24\x7f",
        "s24\x80",
        "s24\x9f",
        None,
        123,
        b"s24",
    ],
)
def test_cf_command_rejects_invalid_hosts(bad_host: object) -> None:
    with pytest.raises(ValueError):
        cf_run.cf_command(bad_host)


@pytest.mark.parametrize(
    "value",
    [
        0,
        0.0,
        -0.0,
        -1,
        -0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        3600.1,
        3601,
        True,
        False,
        "10",
        None,
        10**400,
    ],
)
def test_validate_timeout_rejects_invalid_values(value: object) -> None:
    with pytest.raises(ValueError):
        cf_run._validate_timeout(value)


@pytest.mark.parametrize(("value", "expected"), [(0.5, 0.5), (1, 1.0), (180.0, 180.0), (3600, 3600.0)])
def test_validate_timeout_accepts_valid_values(value: object, expected: float) -> None:
    result = cf_run._validate_timeout(value)
    assert math.isfinite(result)
    assert result == expected


@pytest.mark.parametrize("raw_timeout", ["0", "-5", "nan", "inf", "-inf", "3600.1"])
def test_main_rejects_invalid_timeout_option(monkeypatch, capsys, raw_timeout: str) -> None:
    resolve_called = False
    run_called = False

    def fail_resolve(*_args, **_kwargs):
        nonlocal resolve_called
        resolve_called = True
        return ["s24"]

    def fail_run(*_args, **_kwargs):
        nonlocal run_called
        run_called = True
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(cf_run, "resolve_hosts", fail_resolve)
    monkeypatch.setattr(cf_run.subprocess, "run", fail_run)

    assert cf_run.main([f"--timeout={raw_timeout}"]) == 2
    assert not resolve_called
    assert not run_called
    err = capsys.readouterr().err
    assert err.startswith("cf-run: ")
    assert not cf_run._has_control_chars(err.rstrip("\n"))


@pytest.mark.parametrize(
    "exc",
    [
        OSError("inventory missing\x1b[31m\nforged\x9b"),
        ValueError("bad inventory\r\x7f\x80"),
    ],
)
def test_main_handles_resolve_hosts_errors_with_sanitized_stderr(monkeypatch, capsys, exc: Exception) -> None:
    def boom(*_args, **_kwargs):
        raise exc

    def fail_run(*_args, **_kwargs):
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(cf_run, "resolve_hosts", boom)
    monkeypatch.setattr(cf_run.subprocess, "run", fail_run)

    assert cf_run.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("cf-run: ")
    assert err.count("\n") == 1
    assert not cf_run._has_control_chars(err.rstrip("\n"))
    assert "\x1b" not in err
    assert "\x9b" not in err
    assert "\x7f" not in err
    assert "\x80" not in err


@pytest.mark.parametrize(
    "bad_targets",
    [
        None,
        123,
        "s24",
        b"s24",
        bytearray(b"s24"),
        memoryview(b"s24"),
        {"s24": {}},
        ["s24", "-oProxyCommand=id"],
        ["s24", "bad\x1b[31mhost"],
        ["s24", "bad host"],
        ["s24", 42],
        (host for host in ["s24", "-bad"]),
    ],
)
def test_main_rejects_invalid_targets_before_ssh(monkeypatch, capsys, bad_targets: object) -> None:
    def fail_run(*_args, **_kwargs):
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(cf_run, "resolve_hosts", lambda *_args, **_kwargs: bad_targets)
    monkeypatch.setattr(cf_run.subprocess, "run", fail_run)

    assert cf_run.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("cf-run: ")
    assert err.count("\n") == 1
    assert not cf_run._has_control_chars(err.rstrip("\n"))


def test_main_rejects_leading_dash_cli_host_after_separator(monkeypatch, capsys) -> None:
    def fail_run(*_args, **_kwargs):
        raise AssertionError("subprocess.run should not be called")

    monkeypatch.setattr(cf_run, "resolve_hosts", lambda hosts, **_kwargs: hosts)
    monkeypatch.setattr(cf_run.subprocess, "run", fail_run)

    assert cf_run.main(["--", "-oProxyCommand=id"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("cf-run: ")
    assert not cf_run._has_control_chars(err.rstrip("\n"))


def test_main_materializes_generator_targets_once_and_passes_subprocess_kwargs(monkeypatch, capsys) -> None:
    recorded: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        recorded.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(cf_run, "resolve_hosts", lambda *_args, **_kwargs: (host for host in ["s24", "hd8"]))
    monkeypatch.setattr(cf_run.subprocess, "run", fake_run)

    assert cf_run.main(["--timeout", "42.5"]) == 0
    assert [cmd for cmd, _ in recorded] == [cf_run.cf_command("s24"), cf_run.cf_command("hd8")]
    for _cmd, kwargs in recorded:
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["text"] is True
        assert kwargs["timeout"] == 42.5
        assert kwargs["check"] is False
    out = capsys.readouterr().out
    assert out == "=== s24 ===\n---\n=== hd8 ===\n---\n"


def test_main_continues_after_timeout_oserror_and_nonzero_exit(monkeypatch, capsys) -> None:
    calls: list[str] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        host = cmd[cmd.index("--") + 1]
        calls.append(host)
        if host == "s24":
            raise subprocess.TimeoutExpired(cmd, timeout=12.5)
        if host == "hd8":
            raise OSError("ssh missing\x1b[2J\nline2\x85")
        if host == "tab1":
            return subprocess.CompletedProcess(cmd, 255)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(cf_run, "resolve_hosts", lambda *_args, **_kwargs: ["s24", "hd8", "tab1", "ok1"])
    monkeypatch.setattr(cf_run.subprocess, "run", fake_run)

    assert cf_run.main(["--timeout", "12.5"]) == 1
    assert calls == ["s24", "hd8", "tab1", "ok1"]
    captured = capsys.readouterr()
    assert captured.out == "=== s24 ===\n---\n=== hd8 ===\n---\n=== tab1 ===\n---\n=== ok1 ===\n---\n"
    err_lines = captured.err.splitlines()
    assert len(err_lines) == 2
    assert "s24" in err_lines[0] and "timed out" in err_lines[0] and "12.5s" in err_lines[0]
    assert "hd8" in err_lines[1] and "ssh missing" in err_lines[1]
    assert not cf_run._has_control_chars(err_lines[0])
    assert not cf_run._has_control_chars(err_lines[1])
    assert "\x1b" not in captured.err
    assert "\x85" not in captured.err


def test_main_returns_130_on_keyboard_interrupt_in_resolve(monkeypatch) -> None:
    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cf_run, "resolve_hosts", interrupt)

    assert cf_run.main([]) == 130


def test_main_returns_130_on_keyboard_interrupt_in_subprocess(monkeypatch, capsys) -> None:
    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cf_run, "resolve_hosts", lambda *_args, **_kwargs: ["s24"])
    monkeypatch.setattr(cf_run.subprocess, "run", interrupt)

    assert cf_run.main([]) == 130
    assert capsys.readouterr().out == "=== s24 ===\n---\n"


def test_control_char_helpers() -> None:
    assert cf_run._has_control_chars("a\x00b")
    assert cf_run._has_control_chars("a\x1fb")
    assert cf_run._has_control_chars("a\x7fb")
    assert cf_run._has_control_chars("a\x80b")
    assert cf_run._has_control_chars("a\x9fb")
    assert not cf_run._has_control_chars("s24-ok_01.local")
    assert not cf_run._has_control_chars("a\xa0b")
    cleaned = cf_run._clean_text("x\x00\x1b[31m\r\n\x7f\x80\x9fy")
    assert not cf_run._has_control_chars(cleaned)
    assert cleaned == r"x\x00\x1b[31m\x0d\x0a\x7f\x80\x9fy"


@pytest.mark.parametrize("uri_host", ["ssh://user@host", "scp://host"])
def test_cf_command_rejects_uri_destinations(uri_host: str) -> None:
    with pytest.raises(ValueError, match="URI scheme not allowed"):
        cf_run.cf_command(uri_host)


@pytest.mark.parametrize("exc", [ValueError("cannot convert"), TypeError("bad float")])
def test_validate_timeout_rejects_real_whose_float_raises(exc: Exception) -> None:
    import numbers
    from typing import NoReturn

    class _BadReal(numbers.Real):
        def __float__(self) -> float:
            raise exc

        def __abs__(self) -> NoReturn:
            raise NotImplementedError

        def __add__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __ceil__(self) -> NoReturn:
            raise NotImplementedError

        def __eq__(self, other: object) -> bool:
            return False

        def __floor__(self) -> NoReturn:
            raise NotImplementedError

        def __floordiv__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __le__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __lt__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __mod__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __mul__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __neg__(self) -> NoReturn:
            raise NotImplementedError

        def __pos__(self) -> NoReturn:
            raise NotImplementedError

        def __pow__(self, exponent: object) -> NoReturn:
            raise NotImplementedError

        def __radd__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __rfloordiv__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __rmod__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __rmul__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __round__(self, ndigits: int | None = None) -> NoReturn:
            raise NotImplementedError

        def __rpow__(self, base: object) -> NoReturn:
            raise NotImplementedError

        def __rtruediv__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __truediv__(self, other: object) -> NoReturn:
            raise NotImplementedError

        def __trunc__(self) -> NoReturn:
            raise NotImplementedError

    with pytest.raises(ValueError, match="timeout must be a positive finite number <= 3600 seconds"):
        cf_run._validate_timeout(_BadReal())
