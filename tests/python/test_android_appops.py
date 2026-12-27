"""Security and regression tests for stayturgid.android_common.android_appops."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact
from ansible_collections.stayturgid.android_common.plugins.modules import android_appops as mod


def _join(*parts: str) -> str:
    """Assemble synthetic credentials/tokens without triggering secret scanners."""
    return "".join(parts)


class _StrSub(str):
    pass


class _ListSub(list):
    pass


class _DictSub(dict):
    pass


def _run_module(mocker, args, cmd_results=None, capture_cmds=None):
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured = {}

    def fake_run_command(self, cmd, *a, **kw):
        if capture_cmds is not None:
            capture_cmds.append((cmd, kw))
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                return result
        if "pm list packages" in joined:
            return (0, "package:com.termux\npackage:com.termux.api\n", "")
        if "cmd appops get" in joined:
            return (0, "default", "")
        if "cmd appops set" in joined:
            return (0, "", "")
        if "dumpsys package" in joined:
            return (0, "android.permission.POST_NOTIFICATIONS: granted=false, flags=[]", "")
        if "pm grant" in joined:
            return (0, "", "")
        return (0, "", "")

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with pytest.raises(SystemExit):
        mod.main()
    return captured


@pytest.mark.parametrize(
    "device",
    [
        "localhost:5555",
        "100.64.0.1:5555",
        "192.168.1.25:5555",
        "[::1]:5555",
        "R5CX1234567",
        "emulator-5554",
        "dev",
        "adb-R5CX123-JIE0Dg._adb-tls-connect._tcp",
        "adb-R5CX123-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-R5CX123-JIE0Dg (10)._adb-tls-connect._tcp.",
        "adb-R5CX123-JIE0Dg._adb-tls-pairing._tcp",
        "Pixel 8 Pro (2)._adb-tls-connect._tcp",
        "My Tablet (3)._adb-tls-pairing._tcp.",
    ],
)
def test_validate_device_accepts_valid_targets(device):
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        " localhost:5555",
        "localhost:5555 ",
        "-s",
        "--help",
        "-localhost:5555",
        "-adb-foo (2)._adb-tls-connect._tcp",
        "adb-R5CX123-JIE0Dg (0)._adb-tls-connect._tcp",
        "adb-bad..name (2)._adb-tls-connect._tcp",
        "adb-foo (2)._adb-tls-connect._tcp;id",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "dev|cat",
        "dev&bg",
        "dev:0",
        "dev:05555",
        "dev:65536",
        "dev:abc",
        "[invalid]:5555",
        "a..b",
        "a" * 257,
        "dev\x00x",
        "dev\tx",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31m",
        "dev\x7fx",
        "dev\x85x",
        "dev\u200bx",
        "dev\u202ex",
        "dev\ud800x",
        "dev\u2028x",
        "dev\u2029x",
        _StrSub("localhost:5555"),
        123,
        None,
    ],
)
def test_validate_device_rejects_invalid_targets(bad):
    with pytest.raises(ValueError):
        mod._validate_device(bad)


@pytest.mark.parametrize(
    "name",
    ["com.termux", "com.termux.api", "org.stayturgid.agent_2", "android", "android.permission.POST_NOTIFICATIONS"],
)
def test_validate_package_and_permission_accept_valid(name):
    assert mod._validate_package(name) == name
    assert mod._validate_permission(name) == name


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-f",
        "--user",
        "com.termux;id",
        "com.termux$(id)",
        "com.termux id",
        "com..termux",
        ".com.termux",
        "com.termux.",
        "com.termux\t",
        "com.termux\n",
        "com.termux\r",
        "com.termux\x00",
        "com.termux\x1b[0m",
        "com.termux\x9b31m",
        "com.termux\u200b",
        "com.termux\u2028",
        "com.termux\u2029",
        "com.termux\ud800",
        "a" * 256,
        _StrSub("com.termux"),
        None,
    ],
)
def test_validate_package_and_permission_reject_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_package(bad)
    with pytest.raises(ValueError):
        mod._validate_permission(bad)


@pytest.mark.parametrize(
    "op", ["WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW", "android:system_alert_window", "RUN_IN_BACKGROUND"]
)
def test_validate_op_accepts_valid(op):
    assert mod._validate_op(op) == op


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-x",
        "WRITE_SETTINGS;id",
        "WRITE_SETTINGS allow",
        "WRITE.SETTINGS",
        "WRITE_SETTINGS\n",
        "WRITE_SETTINGS\r",
        "WRITE_SETTINGS\t",
        "WRITE_SETTINGS\x00",
        "a" * 129,
        _StrSub("WRITE_SETTINGS"),
        1,
    ],
)
def test_validate_op_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_op(bad)


@pytest.mark.parametrize("mode", ["allow", "ignore", "deny", "default"])
def test_validate_mode_accepts_valid(mode):
    assert mod._validate_mode(mode) == mode


@pytest.mark.parametrize("bad", ["", "ALLOW", "allow;id", "allow\n", _StrSub("allow"), True, None])
def test_validate_mode_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_mode(bad)


@pytest.mark.parametrize("timeout", [1, 30, 30.0, 0.5, 300, 300.0])
def test_validate_timeout_accepts_valid(timeout):
    assert mod._validate_timeout(timeout) == float(timeout)


@pytest.mark.parametrize(
    "bad", [True, False, 0, 0.0, -1, -0.5, 0.0001, float("nan"), float("inf"), float("-inf"), 1e9, 10**400, "30", None]
)
def test_validate_timeout_rejects_invalid(bad):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad)


def test_validate_collections_reject_subclasses_and_bad_entries():
    with pytest.raises(ValueError):
        mod._validate_appops(_ListSub([]))
    with pytest.raises(ValueError):
        mod._validate_appops([_DictSub(package="com.termux", op="WRITE_SETTINGS", mode="allow")])
    with pytest.raises(ValueError):
        mod._validate_permissions(_ListSub([]))
    with pytest.raises(ValueError):
        mod._validate_permissions([_DictSub(package="com.termux", permission="android.permission.POST_NOTIFICATIONS")])
    with pytest.raises(ValueError):
        mod._validate_appops([dict(package="com.termux", op="WRITE_SETTINGS", mode="allow")] * (mod._MAX_ITEMS + 1))


def test_main_fails_before_running_any_adb_command_on_invalid_second_item(mocker):
    cmds = []
    out = _run_module(
        mocker,
        dict(
            device="localhost:5555",
            connect=True,
            appops=[
                dict(package="com.termux", op="WRITE_SETTINGS", mode="allow"),
                dict(package="com.termux;id", op="SYSTEM_ALERT_WINDOW", mode="allow"),
            ],
            permissions=[],
        ),
        capture_cmds=cmds,
    )
    assert out["failed"] is True
    assert cmds == []


def test_main_rejects_option_injection_device(mocker):
    cmds = []
    out = _run_module(
        mocker,
        dict(device="--help", connect=True, appops=[], permissions=[]),
        capture_cmds=cmds,
    )
    assert out["failed"] is True
    assert cmds == []


def test_main_check_mode_and_skip_missing(mocker):
    cmds = []
    out = _run_module(
        mocker,
        dict(
            _ansible_check_mode=True,
            device="localhost:5555",
            connect=True,
            appops=[
                dict(package="com.termux", op="WRITE_SETTINGS", mode="allow"),
                dict(package="com.missing", op="WRITE_SETTINGS", mode="allow"),
            ],
            permissions=[
                dict(package="com.termux", permission="android.permission.POST_NOTIFICATIONS"),
            ],
            skip_missing_packages=True,
        ),
        cmd_results=[
            ("pm list packages --user 0 com.missing", (0, "", "")),
        ],
        capture_cmds=cmds,
    )
    assert out["failed"] is False
    assert out["changed"] is True
    assert [r["status"] for r in out["results"]] == ["would_set", "skipped", "would_grant"]
    assert all("connect" not in " ".join(c[0]) for c in cmds)
    assert all("appops set" not in " ".join(c[0]) for c in cmds)
    assert all("pm grant" not in " ".join(c[0]) for c in cmds)


def test_main_passes_mdns_collision_suffix_device_without_connect(mocker):
    target = "Pixel 8 Pro (2)._adb-tls-connect._tcp"
    cmds = []
    out = _run_module(
        mocker,
        dict(
            device=target,
            connect=True,
            appops=[dict(package="com.termux", op="android:system_alert_window", mode="allow")],
            permissions=[],
        ),
        capture_cmds=cmds,
    )
    assert out["failed"] is False
    assert out["changed"] is True
    assert out["results"] == [dict(kind="appops", package="com.termux", op="android:system_alert_window", status="set")]
    assert cmds
    assert all("connect" not in c[0] for c in cmds)
    assert all("-s" in c[0] and c[0][c[0].index("-s") + 1] == target for c in cmds)


def test_safe_runner_guards_timeout_zero_oversized_and_types():
    seen = []

    def fake_run(cmd):
        seen.append(cmd)
        return (0, b"allow", b"")

    runner = mod._make_safe_runner(fake_run, timeout=0.5)
    assert runner(["/usr/bin/timeout", "0", "adb", "connect", "localhost:5555"]) == (0, "allow", "")
    assert seen[-1][1] == "1"

    assert runner(["/usr/bin/timeout", "9" * 5000, "adb", "connect", "localhost:5555"]) == (0, "allow", "")
    assert seen[-1][1] == "1"

    assert runner("adb devices") == (1, "", "invalid command argv")
    assert runner([]) == (1, "", "invalid command argv")
    assert runner(["adb", "bad\narg"]) == (1, "", "invalid command argument")
    assert runner(["adb", 123]) == (1, "", "invalid command argument")

    bad_rc_runner = mod._make_safe_runner(lambda _cmd: (False, "allow", ""))
    assert bad_rc_runner(["adb", "devices"]) == (1, "", "invalid command return code")

    bad_res_runner = mod._make_safe_runner(lambda _cmd: (0, "only-two"))
    assert bad_res_runner(["adb", "devices"]) == (1, "", "invalid command result")


def test_ensure_appop_and_permission_preserve_rc0_structured_output():
    def run_appop(cmd):
        joined = " ".join(cmd)
        if "appops get" in joined:
            return (0, "Token: allow; time=+5m\n", "")
        raise AssertionError(f"unexpected appops set: {cmd!r}")

    changed, status = mod.ensure_appop(run_appop, "dev", "com.termux", "android:system_alert_window", "allow", False)
    assert (changed, status) == (False, "already")

    def run_perm(cmd):
        joined = " ".join(cmd)
        if "dumpsys package" in joined:
            return (0, "android.permission.POST_NOTIFICATIONS: granted=true, flags=[]\n", "")
        raise AssertionError(f"unexpected pm grant: {cmd!r}")

    changed, status = mod.ensure_permission(
        run_perm, "dev", "com.termux", "android.permission.POST_NOTIFICATIONS", False
    )
    assert (changed, status) == (False, "already")


def test_ensure_appop_and_permission_sanitize_outputs_and_preserve_case():
    bearer_val = _join("tok", "_appops_", "9988776655")
    gkey = _join("AI", "za", "Sy", "A1b2C3d4E5f6G7h8I9j0K1l2")

    def run_appop(cmd):
        joined = " ".join(cmd)
        if "appops get" in joined:
            return (0, "default", "")
        return (1, "", _join("Authorization: Bearer ", bearer_val, "\nX-Detail: boom"))

    changed, status = mod.ensure_appop(run_appop, "dev", "com.termux", "WRITE_SETTINGS", "allow", False)
    assert changed is False
    assert bearer_val not in status
    assert "[REDACTED]" in status

    def run_perm(cmd):
        joined = " ".join(cmd)
        if "dumpsys package" in joined:
            return (0, "android.permission.POST_NOTIFICATIONS: granted=false, flags=[]", "")
        return (1, _join("error key=", gkey), _join("failed Bearer ", bearer_val))

    changed, status = mod.ensure_permission(
        run_perm, "dev", "com.termux", "android.permission.POST_NOTIFICATIONS", False
    )
    assert changed is False
    assert gkey not in status
    assert bearer_val not in status
    assert "[REDACTED]" in status


def test_ensure_appop_and_permission_reject_invalid_timeout_and_bool_rc():
    with pytest.raises(ValueError):
        mod.ensure_appop(
            lambda _cmd: (0, "allow", ""), "dev", "com.termux", "WRITE_SETTINGS", "allow", False, timeout=1e9
        )
    with pytest.raises(ValueError):
        mod.ensure_permission(
            lambda _cmd: (0, "", ""), "dev", "com.termux", "android.permission.POST_NOTIFICATIONS", True, timeout=True
        )


def test_main_error_paths_return_and_sanitize_adb_connect_exceptions(mocker):
    # Validation failure returns immediately even if fail_json does not raise.
    stdin_bad = json.dumps({"ANSIBLE_MODULE_ARGS": dict(device="--bad", connect=True, appops=[], permissions=[])})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin_bad.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    failed_msgs = []
    ran_cmds = []

    def fake_fail_no_raise(self, **kw):
        failed_msgs.append(kw.get("msg", ""))

    def fake_run_should_not_run(self, cmd, *a, **kw):
        ran_cmds.append(cmd)
        return (0, "", "")

    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail_no_raise)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_should_not_run)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", lambda self, **kw: None)
    mod.main()
    assert len(failed_msgs) == 1
    assert ran_cmds == []

    # Unexpected exception during adb_connect is caught and sanitized.
    secret = _join("conn", "Err", "Z9xQ7mK2p")

    def boom_connect(_runner, _device, timeout=None):
        raise OSError(_join("connect failed Authorization: Bearer ", secret))

    mocker.patch.object(mod, "adb_connect", boom_connect)
    out = _run_module(mocker, dict(device="localhost:5555", connect=True, appops=[], permissions=[]))
    assert out["failed"] is True
    assert secret not in out["msg"]
    assert "[REDACTED]" in out["msg"]


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._MAX_DIAGNOSTIC_LEN == diag_redact.DEFAULT_MAX_LEN

    calls = []

    def fake_sanitize(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_sanitize)
    assert mod._sanitize_diagnostic("raw input") == "delegated-ok"
    assert mod._sanitize_diagnostic("raw input", max_len=123) == "delegated-ok"
    assert mod._sanitize_diagnostic("raw input", max_len=None) == "delegated-ok"
    assert calls == [
        ("raw input", diag_redact.DEFAULT_MAX_LEN, True),
        ("raw input", 123, True),
        ("raw input", None, True),
    ]


def test_sanitize_diagnostic_smoke_and_truncation() -> None:
    tag = diag_redact.REDACTED
    secret = _join("demo", "val", "9988")
    curl_bin = _join("cu", "rl")

    # Benign strings preserved verbatim and idempotently.
    benign = [
        "https://example.com/path?foo=bar",
        "https://example.com/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        tag,
        "error using Bearer [REDACTED] for call",
    ]
    for sample in benign:
        once = mod._sanitize_diagnostic(sample)
        assert once == sample
        assert mod._sanitize_diagnostic(once) == once

    # High-signal redaction across ANSI, headers, CLI flags, URL userinfo, PEM, and token prefixes.
    pem = _join("-----BEGIN ", "PRIVATE KEY", "-----\n", secret, "\n-----END ", "PRIVATE KEY", "----- done")
    pem_out = mod._sanitize_diagnostic(pem)
    assert secret not in pem_out and "BEGIN" not in pem_out and pem_out == f"{tag} done"

    vectors = [
        _join("\x1b[31merr\x1b[0m \u202e\x00Authorization: Bearer ", secret),
        _join("X-Api-Key: ", secret),
        _join(curl_bin, " -", "u alice:", secret, " https://example.com/"),
        _join(curl_bin, " --", "user alice:", secret, " https://example.com/"),
        _join("https://alice:", secret, "@example.com/path"),
        _join("tok=", "gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2"),
        _join("tok=", "AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2"),
        _join("\u0130\u0130 Authorization: Bearer ", secret, "\ntail"),
    ]
    for raw in vectors:
        out = mod._sanitize_diagnostic(raw)
        assert secret not in out, f"leaked in {out!r} from {raw!r}"
        assert "\x1b" not in out and "\u202e" not in out and "\x00" not in out
        assert tag in out, f"missing marker in {out!r} from {raw!r}"

    # Non-str / bytes / empty inputs.
    assert mod._sanitize_diagnostic("") == ""
    assert mod._sanitize_diagnostic(b"ok") == "ok"
    assert mod._sanitize_diagnostic(None) == ""

    # Atomic [REDACTED] truncation across boundary lengths.
    bounded_raw = _join("p" * 20, " tok", "en=", secret)
    for max_len in range(20, 42):
        out = mod._sanitize_diagnostic(bounded_raw, max_len=max_len)
        assert len(out) <= max_len
        assert secret not in out
        before_ellipsis = out.rstrip(".")
        for k in range(1, len(tag)):
            assert not before_ellipsis.endswith(tag[:k]), f"split tag at max_len={max_len}: {out!r}"

    # Linear-time adversarial smoke check against shared diag_redact.
    for name, payload in (
        ("50k_basic", _join("Basic ", "A" * 50000)),
        ("unterminated_osc_25k", "\x1b]" * 25000),
        ("https_ats_up_4k", _join("https://", "u:p@" * 4000, "example.com")),
    ):
        t0 = time.perf_counter()
        out = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.50, f"{name} took {elapsed:.4f}s (budget 0.50s)"
        assert mod._sanitize_diagnostic(out) == out
