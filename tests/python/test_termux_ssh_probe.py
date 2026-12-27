"""Security hardening, validation, fail-closed probe guards, and diag_redact delegation tests for termux_ssh_probe."""

from __future__ import annotations

import json
import math
from typing import Any

import pytest

from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact
from ansible_collections.stayturgid.termux.plugins.module_utils.ssh_probe import ProbeError
from ansible_collections.stayturgid.termux.plugins.modules import termux_ssh_probe as mod


def _join(*parts: str) -> str:
    """Assemble synthetic secrets, URIs, headers, and markers at runtime."""
    return "".join(parts)


def _run_module(
    mocker: Any,
    args: dict[str, Any],
    probe_side_effect: Any = None,
    params_override: Any = None,
    raise_on_fail: bool = True,
) -> tuple[int | None, dict[str, Any], list[tuple[Any, ...]]]:
    """Run termux_ssh_probe.main() with mocked AnsibleModule hooks and probe()."""
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: dict[str, Any] = {}
    calls: list[tuple[Any, ...]] = []
    exit_code: int | None = None

    def fake_probe(host: Any, port: Any, timeout: Any, retries: Any, delay: Any) -> Any:
        calls.append((host, port, timeout, retries, delay))
        if probe_side_effect is not None:
            return probe_side_effect(host, port, timeout, retries, delay)
        return ("SSH-2.0-OpenSSH_10.6", 1)

    def fake_exit(self: Any, **kw: Any) -> None:
        nonlocal exit_code
        captured.clear()
        captured.update(kw, failed=False)
        exit_code = 0
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        nonlocal exit_code
        captured.clear()
        captured.update(kw, failed=True)
        exit_code = 1
        if raise_on_fail:
            raise SystemExit(1)

    mocker.patch.object(mod, "probe", fake_probe)
    if params_override is not None:
        orig_init = mod.AnsibleModule.__init__

        def patched_init(self: Any, *a: Any, **kw: Any) -> None:
            orig_init(self, *a, **kw)
            self.params = params_override

        mocker.patch.object(mod.AnsibleModule, "__init__", patched_init)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    try:
        mod.main()
    except SystemExit as exc:
        if isinstance(exc.code, int):
            exit_code = exc.code
    return exit_code, captured, calls


def test_defaults_and_valid_probe_contract(mocker: Any) -> None:
    rc, out, calls = _run_module(mocker, {"host": "m11"})
    assert rc == 0
    assert out == {"changed": False, "failed": False, "banner": "SSH-2.0-OpenSSH_10.6", "attempts": 1}
    assert calls == [("m11", 8022, 8.0, 1, 3.0)]


def test_check_mode_runs_read_only_probe(mocker: Any) -> None:
    rc, out, calls = _run_module(
        mocker,
        {
            "host": "phone-1.local",
            "port": 2222,
            "timeout": 2.5,
            "retries": 3,
            "delay": 0.5,
            "_ansible_check_mode": True,
        },
        probe_side_effect=lambda *_a: ("SSH-2.0-OpenSSH_10.6", 2),
    )
    assert rc == 0
    assert out["changed"] is False
    assert out["banner"] == "SSH-2.0-OpenSSH_10.6"
    assert out["attempts"] == 2
    assert calls == [("phone-1.local", 2222, 2.5, 3, 0.5)]


@pytest.mark.parametrize(
    "valid_host",
    [
        "m11",
        "localhost",
        "handset-01.example.com",
        "handset-01.example.com.",
        ".".join(["a" * 63] * 3 + ["b" * 61]),
        ".".join(["a" * 63] * 3 + ["b" * 61]) + ".",
        "127.0.0.1",
        "192.168.1.50",
        "::1",
        "fe80::1%wlan0",
    ],
)
def test_valid_hosts_accepted(mocker: Any, valid_host: str) -> None:
    rc, out, calls = _run_module(mocker, {"host": valid_host})
    assert rc == 0
    assert out["failed"] is False
    assert calls[0][0] == valid_host


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        " ",
        " m11",
        "m11 ",
        "-oProxyCommand=id",
        "--help",
        "m11\x00evil",
        "m11\n8022",
        "m11\x1b[31m",
        "m11\u202eevil",
        "m11\u200bevil",
        _join("ht", "tp://", "example.com"),
        _join("alice", ":", "aaaa1111", "@", "example.com"),
        "example.com/path",
        "example.com:8022",
        "[::1]",
        "fe80::1%",
        "fe80::1%bad/zone",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.0.0.256",
        "a" * 254,
        ".".join(["a" * 63] * 3 + ["b" * 62]),
        ".".join(["a" * 63] * 3 + ["b" * 62]) + ".",
        ".".join(["a" * 63] * 3 + ["b" * 60]) + "..",
        "a" * 64 + ".example.com",
        "-bad.example.com",
        "bad-.example.com",
        "bad..example.com",
        "bad..example.com.",
        ".example.com.",
        ".",
        "..",
        "host_name",
        "host%2f",
    ],
)
def test_invalid_hosts_rejected_without_calling_probe(mocker: Any, bad_host: str) -> None:
    rc, out, calls = _run_module(mocker, {"host": bad_host})
    assert rc == 1
    assert out["failed"] is True
    assert out.get("changed", False) is False
    assert calls == []


def test_host_validation_error_never_echoes_secret(mocker: Any) -> None:
    secret = _join("tok_", "aaaa1111bbbb2222")
    bad_host = _join("ht", "tps://", "user", ":", secret, "@", "example.com")
    rc, out, calls = _run_module(mocker, {"host": bad_host})
    assert rc == 1
    assert secret not in out["msg"]
    assert calls == []


@pytest.mark.parametrize(
    "bad_params",
    [
        {"host": "m11", "port": 0},
        {"host": "m11", "port": -1},
        {"host": "m11", "port": 65536},
        {"host": "m11", "port": True},
        {"host": "m11", "port": "8022"},
        {"host": "m11", "timeout": 0.0},
        {"host": "m11", "timeout": -1.0},
        {"host": "m11", "timeout": math.nan},
        {"host": "m11", "timeout": math.inf},
        {"host": "m11", "timeout": 301.0},
        {"host": "m11", "timeout": True},
        {"host": "m11", "retries": 0},
        {"host": "m11", "retries": -2},
        {"host": "m11", "retries": 101},
        {"host": "m11", "retries": True},
        {"host": "m11", "retries": 2.5},
        {"host": "m11", "delay": -0.1},
        {"host": "m11", "delay": math.nan},
        {"host": "m11", "delay": math.inf},
        {"host": "m11", "delay": 301.0},
        {"host": "m11", "delay": False},
        {"host": "m11", "timeout": 300.0, "retries": 10, "delay": 0.0},
        {"host": 123, "port": 8022, "timeout": 8.0, "retries": 1, "delay": 3.0},
        "not-a-dict",
    ],
)
def test_invalid_parameter_types_and_bounds_fail_closed(mocker: Any, bad_params: Any) -> None:
    rc, out, calls = _run_module(mocker, {"host": "m11"}, params_override=bad_params)
    assert rc == 1
    assert out["failed"] is True
    assert out["changed"] is False
    assert calls == []


def test_delay_zero_is_valid(mocker: Any) -> None:
    rc, out, calls = _run_module(mocker, {"host": "m11", "retries": 2, "delay": 0.0})
    assert rc == 0
    assert out["failed"] is False
    assert calls == [("m11", 8022, 8.0, 2, 0.0)]


@pytest.mark.parametrize(
    "exc_cls",
    [ProbeError, OSError, ValueError, TypeError, OverflowError],
)
def test_probe_exceptions_fail_closed_and_sanitize_and_return(mocker: Any, exc_cls: type[Exception]) -> None:
    secret = _join("aaaa", "1111", "bbbb", "2222")
    raw_msg = _join(
        "\x1b[31mprobe err ",
        "Bear",
        "er ",
        secret,
        "\x9b0m",
    )

    def boom(*_a: Any) -> Any:
        raise exc_cls(raw_msg)

    rc, out, _calls = _run_module(mocker, {"host": "m11"}, probe_side_effect=boom, raise_on_fail=False)
    assert rc == 1
    assert out["failed"] is True
    assert out["changed"] is False
    assert secret not in out["msg"]
    assert diag_redact.REDACTED in out["msg"]
    assert "\x1b" not in out["msg"]
    assert "\x9b" not in out["msg"]


def test_probe_exception_with_broken_str_fails_closed(mocker: Any) -> None:
    class BrokenErr(OSError):
        def __str__(self) -> str:
            raise RuntimeError("boom")

    def boom(*_a: Any) -> Any:
        raise BrokenErr("ignored")

    rc, out, _calls = _run_module(mocker, {"host": "m11"}, probe_side_effect=boom)
    assert rc == 1
    assert out["msg"] == "BrokenErr"


@pytest.mark.parametrize(
    "bad_outcome",
    [
        "SSH-2.0-OpenSSH_10.6",
        ("SSH-2.0-OpenSSH_10.6",),
        ("SSH-2.0-OpenSSH_10.6", 1, "extra"),
        (b"SSH-2.0-OpenSSH_10.6", 1),
        ("SSH-2.0-OpenSSH_10.6", True),
        ("SSH-2.0-OpenSSH_10.6", 0),
        ("SSH-2.0-OpenSSH_10.6", 5),
        ("SSH-2.0-OpenSSH_10.6", "1"),
    ],
)
def test_invalid_probe_result_shape_fails_closed(mocker: Any, bad_outcome: Any) -> None:
    rc, out, _calls = _run_module(
        mocker,
        {"host": "m11", "retries": 3},
        probe_side_effect=lambda *_a: bad_outcome,
        raise_on_fail=False,
    )
    assert rc == 1
    assert out["failed"] is True
    assert out["changed"] is False


def test_banner_is_sanitized_and_bounded(mocker: Any) -> None:
    secret = _join("aaaa", "1111", "bbbb", "2222")
    raw_banner = _join("SSH-2.0-OpenSSH_10.6 \x1b[2J\x9d0;title\x9c", "Bear", "er ", secret, " ", "x" * 300)
    rc, out, _calls = _run_module(
        mocker,
        {"host": "m11"},
        probe_side_effect=lambda *_a: (raw_banner, 1),
    )
    assert rc == 0
    assert secret not in out["banner"]
    assert diag_redact.REDACTED in out["banner"]
    assert "\x1b" not in out["banner"]
    assert "\x9d" not in out["banner"]
    assert len(out["banner"]) <= 255


# --- Sanitizer delegation (engine tests live in test_collection_diag_redact.py) ---


def test_format_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def fake_sanitize(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_sanitize)
    assert mod._format_diagnostic("raw input", limit=123) == "delegated-ok"
    assert mod._safe_exc_text(RuntimeError("boom")) == "delegated-ok"
    assert calls == [
        ("raw input", 123, True),
        ("boom", mod._MAX_DIAGNOSTIC_CHARS, True),
    ]


def test_format_diagnostic_module_smoke_and_preservation() -> None:
    low = _join("aaaa", "1111", "bbbb", "2222")
    pem_body = _join("aaaa1111", "bbbb2222", "cccc3333")
    pem = _join(
        "-----",
        "BE",
        "GIN RSA ",
        "PRIV",
        "ATE ",
        "K",
        "EY-----\n",
        pem_body,
        "\n-----",
        "EN",
        "D RSA ",
        "PRIV",
        "ATE ",
        "K",
        "EY-----\nafter",
    )
    short_u = _join("-", "u")
    long_u = _join("--", "to", "ken")
    probes: list[tuple[str, str]] = [
        (_join("\x1b[31mBe", "\x1b[0marer ", low, "\r\n\x9d0;title\x9c\x07\x00\u202e\u200b"), low),
        (_join("Author", "ization: ", "Dig", "est ", 'username="u", nonce="n", response="', low, '"'), low),
        (_join("X-Auth-", "Tok", "en: ", low), low),
        (_join("to", "ken=", low), low),
        (_join("ht", "tps://", "alice", ":", low, "@", "example.com/api"), low),
        (_join("cu", "rl ", short_u, " alice:", low, " ", "ht", "tps://192.0.2.10"), low),
        (_join(long_u, "=", low), low),
        (_join("ht", "tps://", "hooks", ".slack", ".com", "/services/T00/B00/", low), low),
        (pem, pem_body),
    ]
    for raw, leak in probes:
        cleaned = mod._format_diagnostic(raw)
        assert leak not in cleaned, f"leaked in: {raw!r} -> {cleaned!r}"
        assert diag_redact.REDACTED in cleaned
        for ctrl in ("\x1b", "\x9b", "\x9d", "\x9c", "\x07", "\x00", "\u200b", "\u202e", "\r"):
            assert ctrl not in cleaned
        assert mod._format_diagnostic(cleaned) == cleaned

    benign = [
        "SSH-2.0-OpenSSH_10.6",
        "kex_exchange_identification: connection reset or closed before the ssh banner on m11:8022 (after 5 attempts)",
        "cannot connect to 192.168.1.50:8022: [Errno 111] Connection refused",
        _join("see ", "ht", "tps://", "example.com/docs/v2?page=1&sort=asc and contact alice@example.com"),
        _join("ht", "tps://", "example.com:8080/@alice/post"),
        _join("file", ":///", "etc/hosts"),
        _join("mailto:", "alice@example.com"),
        "git@github.com:org/repo.git",
        _join("ssh ", "-p 8022 ", short_u, " root m11"),
        "basic connectivity check passed; invalid token value ignored; digest mismatch on sha256",
        _join("redirect=", "ht", "tps://", "example.com/ok?host=m11&port=8022"),
        "exit code: 1",
    ]
    for line in benign:
        cleaned = mod._format_diagnostic(line)
        assert cleaned == line, f"altered benign text: {line!r} -> {cleaned!r}"
        assert mod._format_diagnostic(cleaned) == cleaned


def test_format_diagnostic_never_splits_redacted_marker() -> None:
    sample = "abcde[REDACTED]xyz"
    for limit in range(0, len(sample) + 3):
        out = mod._format_diagnostic(sample, limit=limit)
        assert len(out) <= limit
        if diag_redact.REDACTED not in out:
            assert "[R" not in out and "ED]" not in out
        if len(sample) > limit > 3:
            assert out.endswith("...")
        assert mod._format_diagnostic(out, limit=limit) == out
    assert mod._format_diagnostic(sample, limit=10) == "abcde..."
    assert mod._format_diagnostic("[REDACTED]tail", limit=5) == "..."
    assert mod._format_diagnostic("abc", limit=0) == ""
