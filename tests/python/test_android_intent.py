"""Hardening tests for stayturgid.android_common.android_intent."""

from __future__ import annotations

import importlib.util
import json
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

_MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "ansible_collections/stayturgid/android_common/plugins/modules/android_intent.py"
)
_SPEC = importlib.util.spec_from_file_location("android_intent_under_test", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


def _run_module(
    mocker: Any,
    args: dict[str, Any],
    run_command_fn: Callable[[Any], tuple[int, Any, Any]] | None = None,
    check_mode: bool = False,
) -> tuple[dict[str, Any], list[tuple[list[str], dict[str, Any]]]]:
    payload: dict[str, Any] = dict(args)
    if check_mode:
        payload["_ansible_check_mode"] = True
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": payload})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: dict[str, Any] = {}
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, Any, Any]:
        calls.append((list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)], dict(kw)))
        if run_command_fn is not None:
            return run_command_fn(cmd)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if "am start" in joined:
            return (0, "Starting: Intent", "")
        return (0, "", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured, calls


def test_build_am_start_uses_shlex_quote_and_preserves_extra_types():
    cmd = mod.build_am_start(
        "android.intent.action.VIEW",
        "https://example.com/path?a=1&b=2",
        "application/vnd.android.package-archive;charset=utf-8",
        "com.example.app/.MainActivity",
        {
            "silent": True,
            "retries": 3,
            "ratio": 1.5,
            "neg": "-42",
            "empty": "",
            "note": "it's $(id); `uname` | cat",
        },
    )
    tokens = shlex.split(cmd)
    assert tokens[:4] == ["am", "start", "-a", "android.intent.action.VIEW"]
    assert "-d" in tokens and tokens[tokens.index("-d") + 1] == "https://example.com/path?a=1&b=2"
    assert "-t" in tokens
    assert "-n" in tokens and tokens[tokens.index("-n") + 1] == "com.example.app/.MainActivity"
    assert tokens[tokens.index("silent") + 1] == "true"
    assert tokens[tokens.index("retries") + 1] == "3"
    assert tokens[tokens.index("ratio") + 1] == "1.5"
    assert tokens[tokens.index("neg") + 1] == "-42"
    assert tokens[tokens.index("empty") + 1] == ""
    assert tokens[tokens.index("note") + 1] == "it's $(id); `uname` | cat"


@pytest.mark.parametrize(
    "device",
    [
        "R5CT12345AB",
        "100.64.1.2:5555",
        "[::1]:5555",
        "adb-SERIAL-JIE0Dg (2)._adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(device):
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "device",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "-H",
        "--help",
        "dev\nfoo",
        "dev\tfoo",
        "dev\rfoo",
        "dev\x00foo",
        "dev\x1b[31m",
        "dev\x9b31m",
        "dev\u202efoo",
        "dev\u200bfoo",
        "dev\ud800foo",
        "dev\u2028foo",
        "dev\u2029foo",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "dev..bad",
        _StrSub("dev"),
        123,
    ],
)
def test_validate_device_rejects_invalid_targets(device):
    with pytest.raises(ValueError):
        mod._validate_device(device)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(action="-a", data=None, mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW;id", data=None, mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW\n", data=None, mime_type=None, component=None, extras={}),
        dict(action=_StrSub("android.intent.action.VIEW"), data=None, mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW", data="-d", mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW", data="https://x.test/a b", mime_type=None, component=None, extras={}),
        dict(
            action="android.intent.action.VIEW", data="https://x.test/$(id)", mime_type=None, component=None, extras={}
        ),
        dict(
            action="android.intent.action.VIEW", data="https://x.test/'id'", mime_type=None, component=None, extras={}
        ),
        dict(action="android.intent.action.VIEW", data="not-a-uri", mime_type=None, component=None, extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type="-t", component=None, extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type="text/plain;id", component=None, extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component="-n", extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component="pkg/../Act", extras={}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component="pkg/Act;id", extras={}),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras=_DictSub({"a": "b"})
        ),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"-k": "v"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k;1": "v"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "--user"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\nb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\tb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\rb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\x00b"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\x1b[0mb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": "a\u202eb"}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": _IntSub(1)}),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": _FloatSub(1.0)}
        ),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": float("nan")}
        ),
        dict(
            action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": float("inf")}
        ),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": 10**400}),
        dict(action="android.intent.action.VIEW", data=None, mime_type=None, component=None, extras={"k": ["x"]}),
    ],
)
def test_build_am_start_rejects_invalid_inputs(kwargs):
    with pytest.raises(ValueError):
        mod.build_am_start(**kwargs)


@pytest.mark.parametrize(
    "component",
    [
        "com.android.settings/.Settings$WifiSettingsActivity",
        "com.android.settings/com.android.settings.Settings$WifiSettingsActivity",
        "com.example/.sub.Inner$Activity",
        "com.example/.Outer$Mid$Inner",
        "com.example/.$ProxyActivity",
        "com.example/.Main",
    ],
)
def test_validate_component_accepts_nested_dollar_classes(component):
    assert mod._validate_component(component) == component
    cmd = mod.build_am_start("android.intent.action.VIEW", None, None, component, {})
    assert f"-n {shlex.quote(component)}" in cmd
    if "$" in component:
        assert f"'{component}'" in cmd
    tokens = shlex.split(cmd)
    assert tokens[tokens.index("-n") + 1] == component


@pytest.mark.parametrize(
    "component",
    [
        "$com.example/.Main",
        "com.$example/.Main",
        ".com.example/.Main",
        "com.example./.Main",
        "com.example/.Main.",
        "com.example/..Main",
        "com.example/.sub..Inner",
        "com.example/.",
        "com.example/.Main$;id",
        "com.example/.Main$(id)",
        "com.example/.Main$ x",
        "com.example/.Main\n",
        "com.example/",
        "-com.example/.Main$A",
    ],
)
def test_validate_component_rejects_invalid_component_forms(component):
    with pytest.raises(ValueError):
        mod._validate_component(component)


def test_component_regex_is_linear_on_adversarial_input():
    import time

    adversarial = [
        "com.example/.A" + "a$" * 20000 + "!",
        "com.example/.A" + ".a$" * 15000 + "!",
        "com.example/.A" + "." * 40000 + "!",
        "com.example/.A" + "$" * 40000 + "!",
        "a" + ".b" * 15000 + "/.Main!",
    ]
    for candidate in adversarial:
        start = time.process_time()
        assert mod._COMPONENT_RE.fullmatch(candidate) is None
        assert time.process_time() - start < 1.0


@pytest.mark.parametrize("key", [":settings:show_fragment", ":settings:show_fragment_title", ":a", "a:b.c-d"])
def test_extras_accept_colon_prefixed_android_keys(key):
    out = mod._validate_extras({key: "Wireless"})
    assert out == {key: "Wireless"}
    cmd = mod.build_am_start(
        "android.settings.WIFI_SETTINGS",
        None,
        None,
        "com.android.settings/.Settings$WifiSettingsActivity",
        {key: "Wireless"},
    )
    assert f"--es {shlex.quote(key)} Wireless" in cmd
    tokens = shlex.split(cmd)
    assert tokens[tokens.index(key) + 1] == "Wireless"


@pytest.mark.parametrize(
    "key",
    [
        "",
        "-:settings",
        ".settings",
        ":settings;id",
        ":settings key",
        ":settings\nfoo",
        ":settings\x00foo",
        ":settings\u202efoo",
        ":" + "a" * 256,
        "$k",
    ],
)
def test_extras_reject_invalid_colon_adjacent_keys(key):
    with pytest.raises(ValueError):
        mod._validate_extras({key: "v"})


def test_extras_key_length_boundary_with_leading_colon():
    key = ":" + "a" * 255
    assert mod._validate_extras({key: "v"}) == {key: "v"}


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.5, float("nan"), float("inf"), float("-inf"), 1e9, 10**400, "30", None, _IntSub(5)],
)
def test_validate_timeout_rejects_invalid_values(bad_timeout):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout)


def test_validate_timeout_accepts_bounded_numbers():
    assert mod._validate_timeout(30) == 30
    assert mod._validate_timeout(0.5) == 0.5


def test_am_start_failed_uses_exact_int_rc_and_handles_bytes():
    assert mod.am_start_failed(0, "Starting: Intent") is False
    assert mod.am_start_failed(0, b"Starting: Intent") is False
    assert mod.am_start_failed(0, None) is False
    assert mod.am_start_failed(False, "Starting: Intent") is True
    assert mod.am_start_failed(True, "Starting: Intent") is True
    assert mod.am_start_failed("0", "Starting: Intent") is True
    assert mod.am_start_failed(0.0, "Starting: Intent") is True
    assert mod.am_start_failed(0, object()) is True
    assert mod.am_start_failed(1, "Starting: Intent") is True
    assert mod.am_start_failed(0, "Error: bad intent") is True
    assert mod.am_start_failed(0, "SecurityException") is True
    assert mod.am_start_failed(0, "Activity does not exist") is True


def test_main_plain_run_check_mode_connect_fallback_and_sanitization(mocker):
    out, calls = _run_module(
        mocker,
        dict(device="100.64.1.2:5555", component="com.example/.Main"),
        check_mode=True,
    )
    assert out == {"changed": True, "used_component": True, "failed": False}
    assert calls == []

    bad_check, bad_calls = _run_module(
        mocker,
        dict(device="bad;id", component="com.example/.Main"),
        check_mode=True,
    )
    assert bad_check["failed"] is True
    assert bad_calls == []

    ok, ok_calls = _run_module(
        mocker,
        dict(
            device="100.64.1.2:5555",
            connect=True,
            data="https://example.com/?a=1",
            component="com.example/.Main",
            extras={"msg": "hello $HOME ~/world"},
        ),
    )
    assert ok["failed"] is False
    assert ok["used_component"] is True
    assert any("connect" in c[0] for c in ok_calls)
    assert all(c[1].get("expand_user_and_vars") is False for c in ok_calls)
    assert any("$HOME" in arg for c in ok_calls for arg in c[0])

    secret_val = _join("syn_", "sec", "ret_", "9876", "5432", "10ab", "cdef")
    bearer_hdr = _join("Author", "ization: ", "Bea", "rer ", secret_val)
    big_out = ("x" * (mod.MAX_OUTPUT_CHARS - 20)) + "\n" + bearer_hdr
    fail_out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False, component="com.example/.Main", fallback_implicit=False),
        run_command_fn=lambda cmd: (1, big_out, "E\x1b[31mrror"),
    )
    assert fail_out["failed"] is True
    assert secret_val not in fail_out["msg"]
    assert "...[truncated]" in fail_out["msg"]

    timeout_msg = _join(
        "ADB command timed out after 30s: adb -s dev shell am start -d https://example.com/?tok",
        "en=",
        secret_val,
    )
    to_out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False),
        run_command_fn=lambda cmd: (124, b"", timeout_msg.encode("utf-8")),
    )
    assert to_out["failed"] is True
    assert secret_val not in to_out["msg"]
    assert "[REDACTED]" in to_out["msg"]


def test_main_fallback_implicit_and_exception_handling(mocker):
    def fake(cmd):
        joined = " ".join(cmd)
        if "MainActivity" in joined:
            return (1, b"Error: Activity class does not exist", None)
        return (0, "Starting: Intent", "")

    out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False, component="com.example/.MainActivity", fallback_implicit=True),
        run_command_fn=fake,
    )
    assert out["failed"] is False
    assert out["used_component"] is False
    assert out["output"] == "Starting: Intent"

    secret_val = _join("tok_", "boom_", "1234567890")
    exc_out, _ = _run_module(
        mocker,
        dict(device="dev", connect=False),
        run_command_fn=lambda cmd: (_ for _ in ()).throw(OSError(_join("to", "ken=", secret_val))),
    )
    assert exc_out["failed"] is True
    assert secret_val not in exc_out["msg"]
    assert "[REDACTED]" in exc_out["msg"]


def _assert_sanitized_idempotent(raw: str, forbidden: list[str]) -> str:
    once = mod.sanitize_output(raw)
    twice = mod.sanitize_output(once)
    assert twice == once, "sanitizer is not idempotent:\nonce=%r\ntwice=%r" % (once, twice)
    for item in forbidden:
        assert item not in once, "secret leaked (%r) in %r" % (item, once)
    return once


def test_sanitize_output_delegates_to_shared_diag_redact(monkeypatch):
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    calls = []

    def spy(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated:" + str(value)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod.sanitize_output("line1\nline2") == "delegated:line1\nline2"
    assert calls == [("line1\nline2", None, False)]


def test_sanitize_output_integration_smoke_and_structured_output():
    sec = "aaaa1111"
    curl_bin = _join("cu", "rl")
    flag_u = _join("-", "u")
    flag_user = _join("--", "us", "er")
    creds = _join("alice", ":", sec)
    tok = _join("gh", "p_", "a" * 20)
    pem_hdr = _join("-----BE", "GIN RSA PRI", "VATE KEY-----")
    pem_ftr = _join("-----E", "ND RSA PRI", "VATE KEY-----")
    pem_body = "AAAA" * 8

    assert mod.sanitize_output(None) == ""
    assert mod.sanitize_output(b"ok\xff") == "ok\ufffd"

    probes = [
        (
            _join("A\x1b[31muthor", "ization:\x9b0m Bea", "rer ", sec, "\x1b]0;title\x07\u202e"),
            [sec, "\x1b", "\x9b", "\x07", "\u202e"],
        ),
        (_join("X-Auth-To", "ken: ", sec), [sec]),
        (_join("https://example.com/?to", "ken=", sec, "&x=1"), [sec]),
        (_join("https://", creds, "@example.com/p"), [sec]),
        (_join(curl_bin, " ", flag_u, " ", creds, " https://192.0.2.10"), [sec]),
        (_join(curl_bin, " ", flag_user, "=", creds, " https://192.0.2.10"), [sec]),
        ("x=" + tok, [tok]),
        (pem_hdr + "\n" + pem_body + "\n" + pem_ftr, [pem_body]),
    ]
    for raw, forbidden in probes:
        cleaned = _assert_sanitized_idempotent(raw, forbidden)
        assert mod._REDACTED in cleaned

    structured_outputs = [
        "Starting: Intent { act=android.intent.action.VIEW dat=content://com.example.provider/item/123 cmp=com.example/.Main }",
        "Status: ok\nLaunchState: COLD\nActivity: com.example/.Main\nTotalTime: 123\nWaitTime: 125\nComplete",
        "Warning: Activity not started, intent has been delivered to currently running top-most instance.",
        "device=100.64.1.2:5555",
        "package:com.example.app",
    ]
    for text in structured_outputs:
        assert mod.sanitize_output(text) == text


def test_truncate_sanitized_output_preserves_atomic_redacted():
    suffix = "\n...[truncated]"
    max_chars = 40
    # Place [REDACTED] straddling cut = max_chars - len(suffix) = 25
    payload = "a" * 20 + mod._REDACTED + "z" * 40
    out = mod.truncate_sanitized_output(payload, max_chars=max_chars)
    assert len(out) <= max_chars
    assert out.endswith(suffix)
    assert "[RED" not in out
    assert out == "a" * 20 + suffix

    # Tiny budget <= len(suffix) also avoids splitting [REDACTED]
    tiny = mod.truncate_sanitized_output("a" * 2 + mod._REDACTED + "z" * 10, max_chars=6)
    assert len(tiny) <= 6
    assert "[RED" not in tiny
    assert tiny == "aa"

    assert mod.truncate_sanitized_output("abc", max_chars=0) == ""


def test_validate_data_enforces_uri_scheme_length_bound():
    assert mod._validate_data("fdroidrepos://apt.example/repo") == "fdroidrepos://apt.example/repo"
    sixteen_char_scheme = "a" + "b" * 15 + "://example.com"
    assert mod._validate_data(sixteen_char_scheme) == sixteen_char_scheme
    with pytest.raises(ValueError, match="valid URI scheme"):
        mod._validate_data("a" + "b" * 16 + "://example.com")


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/path/to/resource",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "adb --user 0 shell id",
        "[REDACTED]",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "sorting by key=name value=1",
        "@scope/pkg@1.0.0",
        "token=[REDACTED] status=ok",
        "token=[REDACTED] for call",
    ],
)
def test_sanitizer_preserves_benign_strings(benign):
    assert mod.sanitize_output(benign) == benign
