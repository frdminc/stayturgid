"""Unit tests for android_a11y_services module (detection-only, hardened)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Sequence
from typing import Any

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "plugins", "modules"))

import android_a11y_services as mod


def _join(*parts: str) -> str:
    return "".join(parts)


def run_module(
    mocker: Any,
    args: dict[str, Any],
    cmd_results: list[tuple[str, Any]] | None = None,
    *,
    check_mode: bool = False,
) -> dict[str, Any]:
    module_args = dict(args)
    if check_mode:
        module_args["_ansible_check_mode"] = True
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": module_args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: dict[str, Any] = {}
    calls: list[tuple[Any, dict[str, Any]]] = []

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> Any:
        calls.append((cmd, dict(kw)))
        joined = " ".join(str(x) for x in cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                if isinstance(result, BaseException):
                    raise result
                return result
        if "settings get" in joined:
            return (0, "", "")
        return (0, "", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=False, _calls=calls)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=True, _calls=calls)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured


def _assert_sanitized(
    inp: str,
    *,
    must_hide: Sequence[str] = (),
    must_keep: Sequence[str] = (),
) -> str:
    out1 = mod._sanitize_diagnostic(inp)
    out2 = mod._sanitize_diagnostic(out1)
    assert out1 == out2, f"not idempotent:\n  1={out1!r}\n  2={out2!r}"
    for secret in must_hide:
        assert secret not in out1, f"leaked {secret!r} in {out1!r}"
    for kept in must_keep:
        assert kept in out1, f"lost {kept!r} from {out1!r}"
    return out1


def test_a11y_report_lists_enabled_services(mocker: Any) -> None:
    service = "com.example.app/.ExampleService"
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[
            ("settings get", (0, service, "")),
        ],
    )
    assert out["failed"] is False
    assert service in out["services"]
    assert out["services_count"] == 1
    assert out["services_list"] == [service]


def test_a11y_report_keeps_other_services(mocker: Any) -> None:
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[
            ("settings get", (0, "com.foo/.Bar", "")),
        ],
    )
    assert out["failed"] is False
    assert "com.foo/.Bar" in out["services"]


def test_a11y_report_empty_list(mocker: Any) -> None:
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[
            ("settings get", (0, "null", "")),
        ],
    )
    assert out["failed"] is False
    assert out["services_count"] == 0
    assert out["services"] == ""
    assert out["services_list"] == []


def test_check_mode_reports_without_changing(mocker: Any) -> None:
    service = "com.example.app/com.example.app.Inner$Svc"
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (0, service + "\r\n", ""))],
        check_mode=True,
    )
    assert out["failed"] is False
    assert out["services_count"] == 1
    assert out["services_list"] == [service]
    assert out.get("changed", False) is False


@pytest.mark.parametrize(
    "device",
    [
        "dev",
        "R5CX1234567",
        "emulator-5554",
        "192.0.2.9:5555",
        "100.64.0.1:5555",
        "localhost:5555",
        "phone-1.local:5555",
        "[::1]:5555",
        "[2001:db8::1]:5555",
        "adb-EXAMPLE-SERIAL-FIRE-Av5cQl_adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp.",
        "Pixel 8 (2)._adb-tls-connect._tcp",
    ],
)
def test_accepts_valid_device_targets(mocker: Any, device: str) -> None:
    out = run_module(
        mocker,
        dict(device=device, connect=False),
        cmd_results=[("settings get", (0, "null", ""))],
    )
    assert out["failed"] is False
    assert out["_calls"]
    for _cmd, kw in out["_calls"]:
        assert kw.get("use_unsafe_shell") is False
        assert kw.get("expand_user_and_vars") is False


@pytest.mark.parametrize(
    "device",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "dev foo",
        "-s",
        "--help",
        ".hidden",
        "foo..bar",
        "dev\x00",
        "dev\n",
        "dev\r",
        "dev\t",
        "dev\x9b",
        "dev\u2028",
        "dev\u202e",
        "dev;id",
        "$(id)",
        "dev|cat",
        "dev&whoami",
        "dev`id`",
        "host:0",
        "host:05555",
        "host:65536",
        "host:abc",
        ":5555",
        "999.999.999.999:5555",
        "1.2.3:5555",
        "[not-ipv6]:5555",
        "[fe80::1%25eth0]:5555",
        "Pixel 8  (2)._adb-tls-connect._tcp",
        "Pixel 8 (0)._adb-tls-connect._tcp",
        "Pixel 8 (1000)._adb-tls-connect._tcp",
        "a" * 256,
    ],
)
def test_rejects_invalid_device_targets(mocker: Any, device: str) -> None:
    out = run_module(mocker, dict(device=device, connect=False))
    assert out["failed"] is True
    assert "invalid parameters" in out["msg"] or "embedded null" in out["msg"]
    assert out["_calls"] == []


def test_rejects_non_string_device_and_non_bool_connect() -> None:
    bad_dev: Any
    for bad_dev in (None, 123, True, ["dev"], "dev\x00"):
        with pytest.raises(ValueError):
            mod._validate_device(bad_dev)
    bad_connect: Any
    for bad_connect in (None, "true", 1, []):
        with pytest.raises(ValueError):
            mod._validate_connect(bad_connect)


def test_invalid_device_secret_not_echoed(mocker: Any) -> None:
    secret = _join("gh", "p_", "X" * 36)
    bad_dev = f"dev;{secret}"
    out = run_module(mocker, dict(device=bad_dev, connect=False))
    assert out["failed"] is True
    assert secret not in out["msg"]


def test_connect_is_best_effort_and_uses_safe_kwargs(mocker: Any) -> None:
    out = run_module(
        mocker,
        dict(device="192.0.2.9:5555", connect=True),
        cmd_results=[
            ("connect", (1, "", "already connected")),
            ("settings get", (0, "com.example/.Svc", "")),
        ],
    )
    assert out["failed"] is False
    assert out["services_count"] == 1
    assert len(out["_calls"]) == 2
    for _cmd, kw in out["_calls"]:
        assert kw.get("use_unsafe_shell") is False
        assert kw.get("expand_user_and_vars") is False


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda sec: OSError(f"boom {_join('Bea', 'rer ')} {sec}"),
        lambda sec: ValueError(f"bad {_join('ht', 'tps:', '//u:', sec, '@host.example/p')}"),
        lambda sec: TypeError(f"oops {_join('to', 'ken=', sec)}"),
        lambda sec: subprocess.TimeoutExpired(["adb", "-s", "dev", _join("to", "ken=", sec)], 30),
        lambda sec: subprocess.CalledProcessError(2, ["adb", _join("Bea", "rer ") + sec]),
    ],
)
def test_run_command_exceptions_fail_sanitized(mocker: Any, exc_factory: Any) -> None:
    secret = "exSecretVal987"
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", exc_factory(secret))],
    )
    assert out["failed"] is True
    assert secret not in out["msg"]
    assert "adb command failed" in out["msg"]


@pytest.mark.parametrize(
    "bad_result",
    [
        "not-a-tuple",
        (0, "only-two"),
        (True, "", ""),
        ("0", "", ""),
        (0, 123, ""),
        (0, "", object()),
    ],
)
def test_malformed_run_command_result_fails_cleanly(mocker: Any, bad_result: Any) -> None:
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", bad_result)],
    )
    assert out["failed"] is True
    assert "adb command failed" in out["msg"]


def test_nonzero_rc_and_timeout_fail_sanitized(mocker: Any) -> None:
    secret = "errSecretTok42"
    out_fail = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (1, b"", f"offline {_join('X-Api-', 'Key: ')}{secret}".encode()))],
    )
    assert out_fail["failed"] is True
    assert out_fail["rc"] == 1
    assert secret not in out_fail["msg"]

    out_stdout_fallback = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (2, _join("pass", "word: ", secret), ""))],
    )
    assert out_stdout_fallback["failed"] is True
    assert out_stdout_fallback["rc"] == 2
    assert secret not in out_stdout_fallback["msg"]

    out_timeout = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (124, "", _join("Bea", "rer ") + secret))],
    )
    assert out_timeout["failed"] is True
    assert out_timeout["rc"] == 124
    assert secret not in out_timeout["msg"]


def test_bytes_stdout_and_service_component_filtering(mocker: Any) -> None:
    raw = b"\x1b[32mcom.valid.one/.Svc:com.evil/.Svc;id:com.bad/..:com.valid.two/com.valid.two.Main\x1b[0m\r\n"
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (0, raw, b""))],
    )
    assert out["failed"] is False
    assert "\x1b" not in out["services"]
    # `services` intentionally keeps the sanitized raw string for diagnostics/compat.
    assert "com.evil/.Svc;id" in out["services"]
    assert out["services_list"] == ["com.valid.one/.Svc", "com.valid.two/com.valid.two.Main"]
    assert out["services_count"] == 2


@pytest.mark.parametrize(
    "svc",
    [
        "com.example/.accessibility.AccessibilityService",
        "com.example/.a.b.c.Svc",
        "com.example/.sub.Inner$Svc",
        "com.example/.Svc",
    ],
)
def test_relative_class_accepts_dotted_subpackages(svc: str) -> None:
    assert mod._is_valid_service_component(svc) is True


@pytest.mark.parametrize(
    "svc",
    [
        "com.example/.accessibility.",
        "com.example/.accessibility..Svc",
        "com.example/..accessibility.Svc",
        "com.example/.",
        "com.example/.a.b;id",
        "com.example/.a." + "b." * 20 + "!",
    ],
)
def test_relative_class_rejects_malformed_dots(svc: str) -> None:
    assert mod._is_valid_service_component(svc) is False


def test_dotted_relative_class_is_kept_in_services_list(mocker: Any) -> None:
    raw = "com.example/.accessibility.AccessibilityService:com.foo/.Bar:com.bad/.a..B"
    out = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (0, raw, ""))],
    )
    assert out["failed"] is False
    assert out["services_list"] == ["com.example/.accessibility.AccessibilityService", "com.foo/.Bar"]
    assert out["services_count"] == 2


def test_service_component_regex_is_linear_on_pathological_input() -> None:
    import time

    svc = "com.example/." + "a." * 20000 + "!"
    start = time.perf_counter()
    assert mod._SERVICE_COMPONENT_RE.fullmatch(svc) is None
    assert time.perf_counter() - start < 1.0


def test_settings_get_helper_contract() -> None:
    assert mod.settings_get(lambda cmd: (1, "com.foo/.Bar", "err"), "dev") == ""
    assert mod.settings_get(lambda cmd: (0, "com.foo/.Bar\n", ""), "dev") == "com.foo/.Bar"
    with pytest.raises(ValueError):
        mod.settings_get(lambda cmd: (0, "", ""), "dev;id")


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: Any) -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    # Low-entropy smoke checks through delegation (avoiding Gitleaks literal triggers).
    _assert_sanitized(
        "\x1b[31m" + _join("Bea", "rer ") + "sample00" + "\x1b[0m \x9d0;hid\x9cok\u202e",
        must_hide=("sample00", "\x1b", "\x9d", "\x9c", "\u202e"),
        must_keep=("ok",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//", "alice", ":", "pass00", "@", "host.example/p"),
        must_hide=("alice", "pass00"),
        must_keep=("host.example/p",),
    )
    _assert_sanitized(
        _join("a?to", "ken=sample01&page=2"),
        must_hide=("sample01",),
        must_keep=("page=2",),
    )
    _assert_sanitized(
        _join('{"pass', 'word": "sample02", "ok": 1}'),
        must_hide=("sample02",),
        must_keep=('"ok": 1',),
    )
    _assert_sanitized(
        _join("cu", "rl ", "-u", " ", "user", ":", "pass00", " ", "ht", "tps:", "//example.com"),
        must_hide=("pass00",),
        must_keep=(_join("ht", "tps:", "//example.com"),),
    )
    _assert_sanitized(
        _join("--to", "ken=sample03 --verbose"),
        must_hide=("sample03",),
        must_keep=("--verbose",),
    )
    pem = _join(
        "-----",
        "BEG",
        "IN OPENSSH PRI",
        "VATE KEY-----\n",
        "samplekeybody0000\n",
        "-----",
        "E",
        "ND OPENSSH PRI",
        "VATE KEY-----",
    )
    _assert_sanitized("err: " + pem + "\nafter", must_hide=("samplekeybody0000",), must_keep=("after",))

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = None, single_line: bool = False) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod._sanitize_diagnostic("empty", max_len=0) == ""
    assert mod._sanitize_diagnostic("neg", max_len=-1) == ""
    assert mod._sanitize_diagnostic("probe", max_len=64, single_line=True) == "delegated"
    rc, out, err = mod._read_services(lambda cmd: (0, "out-val", "err-val"), "dev")
    assert (rc, out, err) == (0, "delegated", "delegated")
    assert calls == [
        ("probe", 64, True),
        ("out-val", mod._MAX_OUTPUT_LEN, False),
        ("err-val", mod._MAX_DIAG_LEN, False),
    ]


def test_sanitizer_preserves_benign_urls_and_prose() -> None:
    cases = (
        _join("See ", "ht", "tps:", "//example.com/docs/guide?page=2&lang=en"),
        _join("Profile ", "ht", "tps:", "//example.com/@alice/post"),
        _join("Profile ", "ht", "tps:", "//example.com:8080/@alice/post"),
        _join("Contact help", "@", "example.com or mai", "lto:ops", "@", "example.com"),
        _join("Authori", "zation failed: Ba", "sic configuration loaded; To", "ken validation succeeded."),
        "com.example.app/.ExampleService:com.foo/.Bar",
        _join("Coo", "kie expired during check"),
        _join("UR", "L: ", "ht", "tps:", "//example.com/status"),
        "exit code=1",
        _join("git", "@", "github.com:org/repo.git"),
        # Shared diag_redact intentionally treats "Bearer token <word>" as a credential prefix.
    )
    for text in cases:
        assert mod._sanitize_diagnostic(text) == text


def test_sanitizer_truncation_is_idempotent_and_hides_tail_secret() -> None:
    out1 = mod._sanitize_diagnostic("a " * 1050 + _join("to", "ken=sample09"))
    out2 = mod._sanitize_diagnostic(out1)
    assert out1 == out2
    assert "sample09" not in out1
    assert len(out1) <= mod._MAX_DIAG_LEN
    assert out1.endswith("...")

    # Ensure [REDACTED] straddling the truncation cut is never split.
    for offset in range(1, 10):
        prefix = "x" * (2045 - offset)
        text = prefix + mod._REDACTED + "y" * 50
        trunc = mod._sanitize_diagnostic(text, max_len=2048)
        assert mod._sanitize_diagnostic(trunc, max_len=2048) == trunc
        assert len(trunc) <= 2048
        assert trunc.endswith("...")
        body = trunc[: -len("...")]
        assert body == prefix

    # When marker starts at index 0 and straddles cut, drop the partial marker.
    assert mod._sanitize_diagnostic(mod._REDACTED + "y" * 40, max_len=5) == "..."


def test_validate_argv_and_coerce_stream_guards() -> None:
    assert mod._validate_argv(["adb", "devices"]) == ["adb", "devices"]
    bad_argv: Any
    for bad_argv in ("adb devices", b"adb", 123, ["adb", 42]):
        with pytest.raises(TypeError):
            mod._validate_argv(bad_argv)
    for bad_argv in ([], [""], ["adb", "a\x00b"]):
        with pytest.raises(ValueError):
            mod._validate_argv(bad_argv)

    assert mod._coerce_stream(None, "stdout") == ""
    assert mod._coerce_stream(b"ok", "stdout") == "ok"
    assert mod._coerce_stream("ok", "stderr") == "ok"
    with pytest.raises(TypeError):
        mod._coerce_stream(123, "stdout")


def test_preserves_colon_separated_component_names_and_redacts_non_components(mocker: Any) -> None:
    auth_pair = "com.example.app/.AuthToken:com.android.talkback/.TalkBackService"
    out_auth = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (0, auth_pair, ""))],
    )
    assert out_auth["failed"] is False
    assert out_auth["services_count"] == 2
    assert out_auth["services_list"] == [
        "com.example.app/.AuthToken",
        "com.android.talkback/.TalkBackService",
    ]
    assert out_auth["services"] == auth_pair

    hf_first = _join("com.example.", "hf_", "abcdefghijklmnopqrst/.Svc")
    hf_pair = f"{hf_first}:com.android.talkback/.TalkBackService"
    out_hf = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (0, hf_pair, ""))],
    )
    assert out_hf["failed"] is False
    assert out_hf["services_count"] == 2
    assert out_hf["services_list"] == [hf_first, "com.android.talkback/.TalkBackService"]
    assert out_hf["services"] == hf_pair

    # Non-component runs containing colons (KV and URL userinfo) remain grouped and redacted.
    mixed = _join(
        "com.example.app/.AuthToken:",
        "pass",
        "word: sample02:",
        "ht",
        "tps:",
        "//alice:pass00@host.example/p:",
        "com.android.talkback/.TalkBackService",
    )
    out_mixed = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (0, mixed, ""))],
    )
    assert out_mixed["failed"] is False
    assert out_mixed["services_count"] == 2
    assert out_mixed["services_list"] == [
        "com.example.app/.AuthToken",
        "com.android.talkback/.TalkBackService",
    ]
    assert "sample02" not in out_mixed["services"]
    assert "pass00" not in out_mixed["services"]
    assert "alice" not in out_mixed["services"]
    assert mod._REDACTED in out_mixed["services"]

    # Non-zero rc continues routing stdout directly through _sanitize_diagnostic.
    out_err = run_module(
        mocker,
        dict(device="dev", connect=False),
        cmd_results=[("settings get", (1, auth_pair, ""))],
    )
    assert out_err["failed"] is True
    assert "TalkBackService" not in out_err["msg"]
    assert mod._REDACTED in out_err["msg"]
