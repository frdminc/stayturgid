"""Security hardening and regression tests for stayturgid.android_common.shizuku_grant."""

from __future__ import annotations

import json
import math
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from ansible_collections.stayturgid.android_common.plugins.modules import shizuku_grant as mod


def _join(*parts: str) -> str:
    """Assemble synthetic test strings from fragments so secret scanners never see raw literals."""
    return "".join(parts)


class _StrSubclass(str):
    pass


class _IntSubclass(int):
    pass


class _FloatSubclass(float):
    pass


def _run_module(
    mocker: Any,
    args: Dict[str, Any],
    cmd_results: Optional[List[Tuple[str, Any]]] = None,
    *,
    check_mode: bool = False,
    expect_fail: bool = False,
    run_command_override: Optional[Callable[..., Any]] = None,
) -> Tuple[Dict[str, Any], List[Tuple[Any, Dict[str, Any]]], List[str]]:
    payload_args: Dict[str, Any] = dict(args)
    if check_mode:
        payload_args["_ansible_check_mode"] = True
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": payload_args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: Dict[str, Any] = {}
    calls: List[Tuple[Any, Dict[str, Any]]] = []
    warnings: List[str] = []

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> Any:
        calls.append((cmd, dict(kw)))
        if run_command_override is not None:
            return run_command_override(cmd, *a, **kw)
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                if callable(result):
                    return result(cmd, *a, **kw)
                return result
        if joined.endswith("shell true"):
            return (0, "", "")
        if "pm list packages -U" in joined:
            return (0, "package:com.machiav3lli.fdroid uid:10002", "")
        if "dumpsys package" in joined:
            return (0, "moe.shizuku.manager.permission.API_V23:\n  granted=false", "")
        if "pm grant" in joined:
            return (0, "", "")
        if "HEADLESS_STATUS" in joined:
            return (0, "", "")
        if "pgrep" in joined:
            return (1, "", "")
        return (0, "", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.update(kw, failed=True)
        raise SystemExit(1)

    def fake_warn(self: Any, warning: str) -> None:
        warnings.append(warning)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.warn", fake_warn)

    with pytest.raises(SystemExit) as exc:
        mod.main()
    if expect_fail:
        assert exc.value.code == 1
        assert captured.get("failed") is True
    else:
        assert exc.value.code == 0
        assert captured.get("failed") is False
    return captured, calls, warnings


# ---------------------------------------------------------------------------
# 1. Input & Runtime Validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "device",
    [
        "dev",
        "R5CX1234ABC",
        "emulator-5554",
        "localhost:5555",
        "localhost.:5555",
        "100.101.1.2:5555",
        "192.168.1.20:5555",
        "phone-1.ts.net:5555",
        "oneui-device.example.org.:5555",
        ("a" * 63 + ".") * 3 + ("a" * 61) + ":5555",
        ("a" * 63 + ".") * 3 + ("a" * 61) + ".:65535",
        "[::1]:5555",
        "[fe80::1]:5555",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-R5CX1234-xyz._adb-tls-connect._tcp.local",
        "adb-R5CX1234-xyz._adb-tls-pairing._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(device: str) -> None:
    assert mod._validate_device(device) == device


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        " ",
        " localhost:5555",
        "localhost:5555 ",
        123,
        True,
        None,
        ["localhost:5555"],
        _StrSubclass("localhost:5555"),
        "a" * 256,
        "a" * 261,
        "-d",
        "--help",
        "-localhost:5555",
        "dev..one",
        "host..local:5555",
        "oneui-device..example.org.:5555",
        "oneui-device.example.org..:5555",
        ".oneui-device.example.org.:5555",
        ".:5555",
        "..:5555",
        ("a" * 63 + ".") * 3 + ("a" * 62) + ":5555",
        ("a" * 63 + ".") * 3 + ("a" * 62) + ".:5555",
        "localhost:0",
        "localhost:65536",
        "localhost:05555",
        "localhost:abc",
        ":5555",
        "a:b:5555",
        "999.999.999.999:5555",
        "999.999.999.999.:5555",
        "100.101.1.2.:5555",
        "12345.:5555",
        "[::1%eth0]:5555",
        "[not-ipv6]:5555",
        "[::1]:0",
        "[::1]:65536",
        "dev;id",
        "dev|id",
        "dev&id",
        "dev$(id)",
        "dev`id`",
        "dev (2)",
        "adb-foo$(id)._adb-tls-connect._tcp",
        "dev\x00x",
        "dev\tx",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31mx",
        "dev\x7fx",
        "dev\x85x",
        "dev\x9b31mx",
        "dev\u200bx",
        "dev\u202ex",
        "dev\ud800x",
        "dev\u2028x",
        "dev\u2029x",
    ],
)
def test_validate_device_rejects_invalid_targets(bad_device: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)


@pytest.mark.parametrize(
    "pkg",
    [
        "com.machiav3lli.fdroid",
        "org.stayturgid.agent",
        "com.termux",
        "com.termux.x11",
        "moe.shizuku.privileged.api",
        "com.example.my_app_2",
    ],
)
def test_validate_package_accepts_valid_packages(pkg: str) -> None:
    assert mod._validate_package(pkg) == pkg


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        None,
        123,
        False,
        _StrSubclass("com.termux"),
        "a." + "b" * 255,
        "termux",
        "-u",
        "--user",
        "-com.termux",
        "com..termux",
        ".com.termux",
        "com.termux.",
        "com.1bad",
        "com.termux;id",
        "com.termux$(id)",
        "com.termux|id",
        "com.termux arg",
        "com.termux\x00",
        "com.termux\t",
        "com.termux\n",
        "com.termux\r",
        "com.termux\x1b[0m",
        "com.termux\x9b0m",
        "com.termux\u200b",
        "com.termux\u202e",
        "com.termux\ud800",
        "com.termux\u2028",
        "com.termux\u2029",
    ],
)
def test_validate_package_rejects_invalid_packages(bad_pkg: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


def test_validate_exact_bool() -> None:
    assert mod._validate_exact_bool(True, "flag") is True
    assert mod._validate_exact_bool(False, "flag") is False
    bad_values: Tuple[Any, ...] = (0, 1, "true", None, [], _IntSubclass(1))
    for bad in bad_values:
        with pytest.raises(ValueError):
            mod._validate_exact_bool(bad, "flag")


def test_validate_timeout_bounds_and_exact_types() -> None:
    assert mod._validate_timeout(1) == 1
    assert mod._validate_timeout(30) == 30
    assert mod._validate_timeout(mod.MAX_TIMEOUT_SECONDS) == mod.MAX_TIMEOUT_SECONDS
    assert mod._validate_timeout(0.1) == 1
    assert mod._validate_timeout(0.5) == 1
    assert mod._validate_timeout(1.2) == 2
    assert mod._validate_timeout(30.0) == 30

    for bad in (
        True,
        False,
        0,
        -1,
        0.0,
        -0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        math.nan,
        1e9,
        10**400,
        mod.MAX_TIMEOUT_SECONDS + 1,
        float(mod.MAX_TIMEOUT_SECONDS) + 0.1,
        "30",
        None,
        _IntSubclass(10),
        _FloatSubclass(10.0),
    ):
        with pytest.raises(ValueError):
            mod._validate_timeout(bad)


def test_validate_apk_path_and_dir() -> None:
    good_apk = "/data/app/~~abc==/moe.shizuku.privileged.api-xyz==/base.apk"
    assert mod._validate_apk_path(good_apk) == good_apk
    assert mod._validate_apk_dir("/data/app/~~abc==/moe.shizuku.privileged.api-xyz==") == (
        "/data/app/~~abc==/moe.shizuku.privileged.api-xyz=="
    )
    assert mod._validate_apk_dir("'/data/app/~~abc==/moe.shizuku.privileged.api'") == (
        "/data/app/~~abc==/moe.shizuku.privileged.api"
    )
    for bad in (
        "",
        "/",
        "/.apk",
        "/data/app/.apk",
        "/data/app/base.apk/",
        "relative/base.apk",
        "/data/app/../base.apk",
        "/data/app//base.apk",
        "/data/app/foo;id/base.apk",
        "/data/app/$(id)/base.apk",
        "/data/app/foo bar/base.apk",
        "/data/app/base.txt",
        "/data/app/foo\n/base.apk",
        123,
    ):
        with pytest.raises(ValueError):
            mod._validate_apk_path(bad)
    for bad_dir in (
        "",
        "/",
        "/data/app/",
        "relative/dir",
        "/data/app/../dir",
        "/data/app//dir",
        "/data/app/foo;id",
        "'/data/app/foo'bar'",
    ):
        with pytest.raises(ValueError):
            mod._validate_apk_dir(bad_dir)


def test_validate_apk_path_and_dir_linear_on_adversarial_input() -> None:
    adversarial = "/+/" + "+/" * 500
    in_bounds = "/+/" + "+/" * 200
    start = time.monotonic()
    with pytest.raises(ValueError):
        mod._validate_apk_path(adversarial)
    with pytest.raises(ValueError):
        mod._validate_apk_dir(adversarial)
    with pytest.raises(ValueError):
        mod._validate_apk_components(adversarial, "apk path", require_apk_suffix=True)
    with pytest.raises(ValueError):
        mod._validate_apk_components(adversarial, "apk dir", require_apk_suffix=False)
    mod._validate_apk_components(adversarial + "base.apk", "apk path", require_apk_suffix=True)
    mod._validate_apk_components(adversarial + "dir", "apk dir", require_apk_suffix=False)
    with pytest.raises(ValueError):
        mod._validate_apk_components(adversarial + "base.txt", "apk path", require_apk_suffix=True)
    with pytest.raises(ValueError):
        mod._validate_apk_path(in_bounds)
    with pytest.raises(ValueError):
        mod._validate_apk_dir(in_bounds)
    assert mod._validate_apk_path(in_bounds + "base.apk") == in_bounds + "base.apk"
    assert mod._validate_apk_dir(in_bounds + "dir") == in_bounds + "dir"
    elapsed = time.monotonic() - start
    assert elapsed < 0.1, f"adversarial APK validation took {elapsed:.3f}s"


def test_extract_package_uid_exact_match_and_bounds() -> None:
    multi = "package:com.termux.api uid:10235\r\npackage:com.termux uid:10234\r\n"
    assert mod._extract_package_uid(multi, "com.termux") == "10234"
    assert mod._extract_package_uid(multi, "com.termux.api") == "10235"
    # Prefix-only match must NOT match com.termux when only com.termux.api is installed.
    assert mod._extract_package_uid("package:com.termux.api uid:10235\n", "com.termux") is None
    # Stray uid without exact package prefix is ignored.
    assert mod._extract_package_uid("error uid:10234", "com.termux") is None
    # Unicode digits and oversized UIDs are rejected.
    assert mod._extract_package_uid("package:com.termux uid:\u0661\u0662\u0663", "com.termux") is None
    assert mod._extract_package_uid("package:com.termux uid:999999999999", "com.termux") is None


# ---------------------------------------------------------------------------
# 2. Subprocess / Guarded run_command Enforcement
# ---------------------------------------------------------------------------


def test_guarded_run_command_rejects_unsafe_invocations_and_returns() -> None:
    seen: List[List[str]] = []

    def raw(cmd: List[str], **kw: Any) -> Tuple[int, str, str]:
        seen.append(cmd)
        return (0, "", "")

    guarded = mod._make_guarded_run_command(raw, "localhost:5555")
    assert guarded(["adb", "-s", "localhost:5555", "shell", "true"]) == (0, "", "")
    assert guarded(["/usr/bin/timeout", "30", "adb", "connect", "localhost:5555"]) == (0, "", "")
    assert len(seen) == 2

    # Shell string, non-str element, control chars, disallowed kwargs, timeout 0, wrong executable/device.
    bad_calls: List[Tuple[Any, Tuple[Any, ...], Dict[str, Any]]] = [
        ("adb -s localhost:5555 shell true", (), {}),
        ([], (), {}),
        (["adb", "-s", "localhost:5555", "shell", 123], (), {}),
        (["adb", "-s", "localhost:5555", "shell", "true\nid"], (), {}),
        (["adb", "-s", "localhost:5555", "shell", "true\tid"], (), {}),
        (["adb", "-s", "localhost:5555", "shell", "true"], ("extra",), {}),
        (["adb", "-s", "localhost:5555", "shell", "true"], (), {"use_unsafe_shell": True}),
        (["adb", "-s", "localhost:5555", "shell", "true"], (), {"expand_user_and_vars": True}),
        (["/usr/bin/timeout", "0", "adb", "-s", "localhost:5555", "shell", "true"], (), {}),
        (["/usr/bin/../bin/timeout", "30", "adb", "-s", "localhost:5555", "shell", "true"], (), {}),
        (["/usr/bin/timeout", "99999", "adb", "-s", "localhost:5555", "shell", "true"], (), {}),
        (["sh", "-c", "id"], (), {}),
        (["adb", "-s", "other:5555", "shell", "true"], (), {}),
        (["adb", "connect", "other:5555"], (), {}),
        (["adb", "-s", "localhost:5555", "shell", "d=/data/app;id; libshizuku.so"], (), {}),
    ]
    for cmd, args, kw in bad_calls:
        with pytest.raises(ValueError):
            guarded(cmd, *args, **kw)

    # Bad return shapes/types (including bool rc where False == 0!).
    for bad_ret in (
        "not-a-tuple",
        (0, ""),
        (False, "", ""),
        (True, "", ""),
        (None, "", ""),
        (0.0, "", ""),
        (0, {"bad": 1}, ""),
        (0, "", ["bad"]),
    ):
        g_bad = mod._make_guarded_run_command(lambda _cmd, _r=bad_ret, **kw: _r, "localhost:5555")
        with pytest.raises(ValueError):
            g_bad(["adb", "-s", "localhost:5555", "shell", "true"])


def test_guarded_run_command_coerces_bytes_and_none_outputs() -> None:
    def raw(_cmd: List[str], **kw: Any) -> Tuple[int, Any, Any]:
        return (0, b"package:com.termux uid:10001\n", None)

    guarded = mod._make_guarded_run_command(raw, "dev")
    rc, out, err = guarded(["adb", "-s", "dev", "shell", "pm list packages -U com.termux"])
    assert rc == 0
    assert out == "package:com.termux uid:10001\n"
    assert err == ""


def test_run_adb_helpers_reject_bad_timeouts_and_controls() -> None:
    def _dummy(_cmd: Any, **kw: Any) -> Tuple[int, str, str]:
        return (0, "", "")

    with pytest.raises(ValueError):
        mod._run_adb_connect(_dummy, "localhost:5555", timeout=True)
    with pytest.raises(ValueError):
        mod._run_adb_shell(_dummy, "localhost:5555", "true", timeout=float("nan"))
    with pytest.raises(ValueError):
        mod._run_adb_shell(_dummy, "localhost:5555", "true", timeout=10**400)
    with pytest.raises(ValueError):
        mod._run_adb_shell(_dummy, "localhost:5555", "true\nid", timeout=5)


# ---------------------------------------------------------------------------
# 3. End-to-End main() Contracts & Defense-in-Depth
# ---------------------------------------------------------------------------


def test_main_check_mode_skips_connect_grant_and_restart(mocker: Any) -> None:
    out, calls, warnings = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=True),
        check_mode=True,
    )
    assert out["changed"] is True
    assert out["uid"] == "10002"
    assert out["restarted"] is False
    assert warnings == []
    joined = [" ".join(c) for c, _ in calls]
    assert not any("adb connect" in j for j in joined)
    assert not any("pm grant" in j for j in joined)
    assert not any("libshizuku.so" in j for j in joined)
    assert all(kw.get("expand_user_and_vars") is False for _, kw in calls)


def test_main_connect_true_runs_adb_connect_for_wireless_not_usb(mocker: Any) -> None:
    out_wifi, calls_wifi, _ = _run_module(
        mocker,
        dict(device="100.101.1.2:5555", package="com.machiav3lli.fdroid", connect=True),
    )
    assert out_wifi["changed"] is True
    assert any("adb connect 100.101.1.2:5555" in " ".join(c) for c, _ in calls_wifi)

    out_usb, calls_usb, _ = _run_module(
        mocker,
        dict(device="R5CX1234ABC", package="com.machiav3lli.fdroid", connect=True),
    )
    assert out_usb["changed"] is True
    assert not any("adb connect" in " ".join(c) for c, _ in calls_usb)


def test_main_fails_closed_before_adb_on_invalid_params(mocker: Any) -> None:
    out, calls, _ = _run_module(
        mocker,
        dict(device="localhost:5555;id", package="com.termux", connect=True),
        expect_fail=True,
    )
    assert calls == []
    assert "device" in out["msg"]

    out2, calls2, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.termux;id", connect=True),
        expect_fail=True,
    )
    assert calls2 == []
    assert "package" in out2["msg"]


def test_main_rejects_package_prefix_collision(mocker: Any) -> None:
    out, calls, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.termux", connect=False),
        cmd_results=[("pm list packages -U", (0, "package:com.termux.api uid:10235\n", ""))],
        expect_fail=True,
    )
    assert "com.termux not installed on localhost:5555" in out["msg"]
    assert not any("pm grant" in " ".join(c) for c, _ in calls)


def test_main_blocks_injected_apk_path_from_compromised_device(mocker: Any) -> None:
    out, calls, warnings = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        cmd_results=[
            ("am broadcast -a moe.shizuku.privileged.api.HEADLESS_STATUS", (0, "result=1", "")),
            (
                "pm path moe.shizuku.privileged.api",
                (0, "package:/data/app/~~x;id/moe.shizuku.privileged.api/base.apk\n", ""),
            ),
        ],
    )
    assert out["changed"] is True
    assert out["restarted"] is True
    assert any("restart failed" in w for w in warnings)
    # Crucially, start_native (`libshizuku.so`) was NEVER invoked with the injected path.
    assert not any("libshizuku.so" in " ".join(c) for c, _ in calls)


def test_main_sanitizes_before_truncation_on_bytes_timeout_and_oserror(mocker: Any) -> None:
    secret = _join("gh", "p_", "0123456789", "abcdefghij", "KLMNOPQRST")
    raw_err = ("\x1b[31m" + ("E" * 3000) + " " + _join("Authori", "zation", ": ", "Bear", "er ", secret)).encode(
        "utf-8"
    )
    out, _, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        cmd_results=[("pm grant", (124, b"", raw_err))],
        expect_fail=True,
    )
    msg = out["msg"]
    assert secret not in msg
    assert "\x1b" not in msg
    assert "pm grant" in msg
    assert msg.endswith(mod.TRUNCATED_SUFFIX)

    os_secret = _join("github", "_pat_", "11ABCDEF", "0123456789", "_abcdefghij")

    def raise_os_err(_cmd: Any, *_a: Any, **_kw: Any) -> Any:
        raise OSError(_join("adb exec failed with ", os_secret))

    out_os, _, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        run_command_override=raise_os_err,
        expect_fail=True,
    )
    assert os_secret not in out_os["msg"]
    assert mod.REDACTED in out_os["msg"]


def test_main_accepts_trailing_dot_dns_target(mocker: Any) -> None:
    out, calls, warnings = _run_module(
        mocker,
        dict(device="oneui-device.example.org.:5555", package="com.machiav3lli.fdroid", connect=True),
    )
    assert out["changed"] is True
    assert out["uid"] == "10002"
    assert warnings == []
    assert any("adb connect oneui-device.example.org.:5555" in " ".join(c) for c, _ in calls)
    assert any("adb -s oneui-device.example.org.:5555 shell" in " ".join(c) for c, _ in calls)


def test_main_sanitizes_adb_shell_probe_failure(mocker: Any) -> None:
    secret = _join("S3c", "Ret", "Tok", "4242")
    out, _, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        cmd_results=[("shell true", (1, "", _join("\x9b31m", "X-Goog-", "Api-Key", ": ", secret)))],
        expect_fail=True,
    )
    assert "no adb shell on localhost:5555" in out["msg"]
    assert secret not in out["msg"]
    assert "\x9b" not in out["msg"]
    assert mod.REDACTED in out["msg"]


def test_oversized_output_withholds_url_credentials_across_cap_boundary(mocker: Any) -> None:
    cap = mod.MAX_COMMAND_OUTPUT_BYTES
    secret = _join("S3c", "Ret", "Pass", "9876")
    prefix_cred = _join("https://", "alice", ":", secret)
    full_url = prefix_cred + "@example.com/api"

    # Case 1: cap cuts right before '@' (removing the '@' that marks URL userinfo).
    # Case 2: cap cuts right inside the password.
    cut_before_at = ("A" * (cap - len(prefix_cred))) + full_url
    cut_mid_pass = ("B" * (cap - (len(prefix_cred) - 4))) + full_url
    assert len(cut_before_at) > cap
    assert len(cut_mid_pass) > cap

    for payload in (cut_before_at, cut_mid_pass):
        payload_bytes = payload.encode("utf-8")
        assert mod._coerce_bounded_output(payload, "stderr") == mod.OVERSIZED_OUTPUT_MESSAGE
        assert mod._coerce_bounded_output(payload_bytes, "stderr") == mod.OVERSIZED_OUTPUT_MESSAGE
        assert mod._coerce_bounded_output(payload, "stdout") == mod.OVERSIZED_OUTPUT_MESSAGE
        assert mod._coerce_bounded_output(payload_bytes, "stdout") == mod.OVERSIZED_OUTPUT_MESSAGE

        for raw in (payload, payload_bytes, bytearray(payload_bytes), memoryview(payload_bytes)):
            sanitized = mod.sanitize_diagnostic(raw)
            assert sanitized == mod.OVERSIZED_OUTPUT_MESSAGE
            assert secret not in sanitized
            assert secret[:6] not in sanitized
            formatted = mod.format_diagnostic(raw)
            assert formatted == mod.OVERSIZED_OUTPUT_MESSAGE
            assert secret not in formatted
            assert secret[:6] not in formatted

    # End-to-end shell probe failure (str and bytes stderr) must withhold oversized stderr without leaking credentials.
    for raw_err in (cut_before_at, cut_before_at.encode("utf-8"), cut_mid_pass):
        out_probe, _, _ = _run_module(
            mocker,
            dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
            cmd_results=[("shell true", (1, "", raw_err))],
            expect_fail=True,
        )
        assert "no adb shell on localhost:5555" in out_probe["msg"]
        assert mod.OVERSIZED_OUTPUT_MESSAGE in out_probe["msg"]
        assert secret not in out_probe["msg"]
        assert secret[:6] not in out_probe["msg"]

    # End-to-end pm grant failure falling back to oversized stdout must also withhold without leaking credentials.
    out_grant, _, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        cmd_results=[("pm grant", (1, cut_before_at, ""))],
        expect_fail=True,
    )
    assert mod.OVERSIZED_OUTPUT_MESSAGE in out_grant["msg"]
    assert secret not in out_grant["msg"]
    assert secret[:6] not in out_grant["msg"]

    # Oversized stdout from pm list packages or dumpsys package fails closed without invoking pm grant.
    out_pm, calls_pm, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        cmd_results=[
            ("pm list packages -U", (0, "package:com.machiav3lli.fdroid uid:10002\n" + ("X" * cap), "")),
        ],
        expect_fail=True,
    )
    assert mod.OVERSIZED_OUTPUT_MESSAGE in out_pm["msg"]
    assert not any("pm grant" in " ".join(c) for c, _ in calls_pm)

    out_ds, calls_ds, _ = _run_module(
        mocker,
        dict(device="localhost:5555", package="com.machiav3lli.fdroid", connect=False),
        cmd_results=[
            (
                "dumpsys package",
                (0, "moe.shizuku.manager.permission.API_V23:\n  granted=true\n" + ("Y" * cap), ""),
            ),
        ],
        expect_fail=True,
    )
    assert "exceeded" in out_ds["msg"]
    assert not any("pm grant" in " ".join(c) for c, _ in calls_ds)

    # Normal-size output (including exact cap boundary) stays unchanged and redacts URL credentials normally.
    exact_cap = ("Z" * (cap - len(full_url))) + full_url
    assert len(exact_cap) == cap
    assert mod._coerce_bounded_output(exact_cap, "stderr") == exact_cap
    assert mod._coerce_bounded_output(exact_cap.encode("utf-8"), "stderr") == exact_cap
    redacted_exact = mod.sanitize_diagnostic(exact_cap)
    assert redacted_exact != mod.OVERSIZED_OUTPUT_MESSAGE
    assert secret not in redacted_exact
    assert redacted_exact.endswith("https://[REDACTED]@example.com/api")


# ---------------------------------------------------------------------------
# 4. Shared diag_redact Delegation & Sanitizer Regression Vectors
# ---------------------------------------------------------------------------


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod.REDACTED == diag_redact.REDACTED

    seen: List[Tuple[Any, Optional[int], bool]] = []

    def spy(value: Any, *, max_len: Optional[int] = None, single_line: bool = True) -> str:
        seen.append((value, max_len, single_line))
        return "delegated:" + str(value)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod.sanitize_diagnostic("hello") == "delegated:hello"
    assert mod.format_diagnostic("world", max_chars=40) == "delegated:world"
    assert seen == [
        ("hello", None, False),
        ("world", None, False),
    ]


def test_sanitize_diagnostic_bounds_oversized_inputs_and_edge_types(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: List[Any] = []

    def spy(value: Any, *, max_len: Optional[int] = None, single_line: bool = True) -> str:
        seen.append(value)
        return "ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    cap = mod.MAX_COMMAND_OUTPUT_BYTES
    # Oversized inputs are withheld with a fixed safe message and never sliced before redaction.
    assert mod.sanitize_diagnostic(b"a" * (cap + 100)) == mod.OVERSIZED_OUTPUT_MESSAGE
    assert mod.sanitize_diagnostic(bytearray(b"b" * (cap + 50))) == mod.OVERSIZED_OUTPUT_MESSAGE
    assert mod.sanitize_diagnostic(memoryview(b"c" * (cap + 25))) == mod.OVERSIZED_OUTPUT_MESSAGE
    assert mod.sanitize_diagnostic(memoryview(b"e" * (cap + 4)).cast("I")) == mod.OVERSIZED_OUTPUT_MESSAGE
    assert mod.sanitize_diagnostic("d" * (cap + 10)) == mod.OVERSIZED_OUTPUT_MESSAGE
    assert seen == []

    # Normal-size inputs up to the cap are forwarded intact.
    assert mod.sanitize_diagnostic(b"a" * cap) == "ok"
    assert mod.sanitize_diagnostic(bytearray(b"b" * 16)) == "ok"
    assert mod.sanitize_diagnostic(memoryview(b"c" * 16).cast("I")) == "ok"
    assert mod.sanitize_diagnostic("d" * 16) == "ok"
    assert [len(v) for v in seen] == [cap, 16, 16, 16]

    monkeypatch.undo()

    class _HostileStr:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    released_mv = memoryview(b"abc")
    released_mv.release()
    assert mod.sanitize_diagnostic(released_mv) == "<unprintable>"
    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(_HostileStr()) == "<unprintable>"
    assert mod.sanitize_diagnostic(mod.OVERSIZED_OUTPUT_MESSAGE) == mod.OVERSIZED_OUTPUT_MESSAGE
    with pytest.raises(ValueError):
        mod.format_diagnostic("ok", max_chars=True)
    with pytest.raises(ValueError):
        mod.format_diagnostic("ok", max_chars=len(mod.TRUNCATED_SUFFIX))


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[?25lhide\x1b[?25h", "hide"),
        ("\x1b[2J\x1b[Hclear", "clear"),
        ("\x9b31mcsi8\x9b0m", "csi8"),
        ("\x9b2Jidx0", "idx0"),
        ("\x1b]0;title\x07ok", "ok"),
        ("\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1b]0;title\x9cok", ""),
        ("\x9d0;osc8\x07ok", "ok"),
        ("\x9d0;osc8\x9cok", "ok"),
        ("\x1b]0;unterminated", ""),
        ("\x1bP+q544e\x1b\\dcs7", "dcs7"),
        ("\x90+q544e\x9cdcs8", "dcs8"),
        ("\x1bXhidden\x1b\\sos7", "sos7"),
        ("\x98hidden\x9csos8", "sos8"),
        ("\x1b^hidden\x1b\\pm7", "pm7"),
        ("\x9ehidden\x9cpm8", "pm8"),
        ("\x1b_hidden\x1b\\apc7", "apc7"),
        ("\x9fhidden\x9capc8", "apc8"),
        ("\x1b", ""),
        ("\x00\x01\x07\x08\x0b\x0c\x7f\x85\x8d\u200b\u202e\u2066\ufeff\ud800clean", "clean"),
        ("a\r\nb\rc\u2028d\u2029e", "a\nb\nc\nd\ne"),
    ],
)
def test_sanitizer_strips_all_ansi_c1_and_controls(raw: str, expected: str) -> None:
    got = mod.sanitize_diagnostic(raw)
    assert got == expected
    assert mod.sanitize_diagnostic(got) == got


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:frdminc/stayturgid.git",
        "https://example.com/api/v1/status?page=2&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:security@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "python3.12 -u /usr/local/bin/app.py",
        "adb --user 0",
        "pm list packages -U com.machiav3lli.fdroid",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "[REDACTED]",
        "https://localhost:8080/@alice/post",
        "https://example.com:8080/@alice.bsky.social/post",
        "https://example.com:8080/users/alice@example.com",
        "curl --oauth2-bearer [REDACTED] https://example.com",
        "X-API-Key header missing",
        "Authorization required",
        "Cookie policy updated",
        "/var/[REDACTED] failed",
        "// [REDACTED] was removed",
        "[Bearer [REDACTED]]",
        "https://example.com/api/[REDACTED]/status",
        "https://[REDACTED]@/var/run",
    ],
)
def test_sanitizer_preserves_benign_strings(benign: str) -> None:
    got = mod.sanitize_diagnostic(benign)
    assert got == benign
    assert mod.sanitize_diagnostic(got) == got


def test_sanitizer_pem_and_putty_ppk() -> None:
    sec = _join("Priv", "KeyBody", "9988")
    pem_full = _join(
        "prefix ",
        "-----BEG",
        "IN ",
        "RSA PRIV",
        "ATE KEY-----\nMIIE",
        sec,
        "AAAAAAAAAAAA\n-----E",
        "ND ",
        "RSA PRIV",
        "ATE KEY----- suffix",
    )
    assert mod.sanitize_diagnostic(pem_full) == "prefix [REDACTED] suffix"
    assert mod.sanitize_diagnostic(mod.sanitize_diagnostic(pem_full)) == "prefix [REDACTED] suffix"

    # Truncated PEM fails closed to [REDACTED] without leaking the key body.
    pem_trunc = _join("-----BEG", "IN ", "PRIV", "ATE KEY-----\nMIIE", sec, "AAAAAAAAAAAA\nnext line")
    r_trunc = mod.sanitize_diagnostic(pem_trunc)
    assert sec not in r_trunc
    assert r_trunc == mod.REDACTED
    assert mod.sanitize_diagnostic(r_trunc) == r_trunc

    pem_esc = _join(
        '{"k": "-----BEG',
        "IN ",
        "EC PRIV",
        "ATE KEY-----\\nMIGH",
        sec,
        "AAAAAAAAAAAA\\n-----E",
        "ND ",
        "EC PRIV",
        'ATE KEY-----"}',
    )
    r_esc = mod.sanitize_diagnostic(pem_esc)
    assert sec not in r_esc
    assert mod.sanitize_diagnostic(r_esc) == r_esc

    ppk = _join(
        "PuTTY-",
        "User-Key-File-2: ssh-rsa\n",
        "Encryption: none\nComment: key\nPublic-Lines: 1\n",
        "AAAAB3NzaC1yc2E",
        "AAAADAQAB\n",
        "Private-",
        "Lines: 1\nAAAA",
        sec,
        "BBBBBBBB\nPrivate-",
        "MAC: 0123456789abcdef",
        "0123456789abcdef\nafter",
    )
    r_ppk = mod.sanitize_diagnostic(ppk)
    assert sec not in r_ppk
    assert "0123456789abcdef" not in r_ppk
    assert "after" in r_ppk
    assert mod.sanitize_diagnostic(r_ppk) == r_ppk


def test_sanitizer_http_headers_and_yaml_json() -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    sec = _join("Hdr", "Sec", "7711")
    cases = [
        _join("X-Goog-", "Api-Key", ": ", sec),
        _join("X-Amz-", "Security-Token", ": ", sec),
        _join("Private-", "Token", ": ", sec),
        _join("curl ", "-", 'H "Authori', "zation: ", "Bear", "er ", sec, '" https://example.com'),
        _join("curl ", "-", "H 'X-API-", "Key: ", sec, "' https://example.com"),
        _join('{\\"raw\\": \\"Authori', "zation: ", "Bear", "er ", sec, '\\r\\nHost: example.com\\"}'),
        _join('{"api_', 'token": "', sec, '", "ok": true}'),
        _join("{'api_", "token': '", sec, "', 'ok': True}"),
        _join('{\\"api_', 'token\\": \\"', sec, '\\"}'),
        _join("api_", "token: ", sec, "\nother: safe"),
    ]
    for raw in cases:
        r1 = mod.sanitize_diagnostic(raw)
        assert r1 == diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=False)
        assert sec not in r1, f"leak in {raw!r} -> {r1!r}"
        assert mod.sanitize_diagnostic(r1) == r1


def test_sanitizer_auth_schemes_uris_cli_and_tokens() -> None:
    sec = _join("Tok", "Val", "5544")
    cases = [
        _join("error using ", "Bear", "er ", sec, " for call"),
        _join("got ", "Bas", "ic ", sec, " failure"),
        _join("https://example.com/cb#", "access_", "token=", sec),
        _join("tok", "en=//", sec),
        _join("authori", "zation=", "Bear", "er ", sec),
        _join("tok", 'en=\\"', sec, '\\"'),
        _join("https://", sec, "@", "example.com/path"),
        _join("https://", "alice", ":", sec, "@", "[::1]:5555/path"),
        _join("https:\\/\\/", "alice", ":", sec, "@", "example.com\\/api"),
        _join("https://", "alice", ":", sec, "@/", "var/run"),
        _join("tok", "en=[[REDACTED]]", sec),
        _join("tok", "en=[REDACTED]", sec),
        _join("tok", "en=", sec, "[REDACTED]"),
        _join("Authori", "zation: [REDACTED] ", sec),
        _join("Bear", "er [REDACTED]", sec),
        _join("https://[REDACTED]", ":", sec, "@", "example.com/p"),
        _join("https://", "alice", ":[REDACTED]@", "example.com/p"),
        _join('{"api_', 'token": "[REDACTED] ', sec, '"}'),
        _join("curl ", "--oauth2-", "bearer ", sec, " https://example.com"),
        _join("curl ", "--bear", "er ", sec, " https://example.com"),
        _join("curl ", "--tok", "en=", sec, " https://example.com"),
        _join("curl ", "--api-", "key ", sec, " https://example.com"),
        _join("curl ", "--pass", "word ", sec, " https://example.com"),
        _join("curl ", "--us", "er alice:", sec, " https://example.com"),
        _join("curl ", "-", "u ", "alice:", sec, " https://example.com"),
        _join("curl ", "-", "ualice:", sec, " https://example.com"),
        _join("curl ", "-", "U ", "proxy:", sec, " https://example.com"),
        _join("sudo ", "-", "u root timeout 30 env FOO=1 curl ", "-", "u ", "alice:", sec, " https://example.com"),
        _join("-", "u ", "alice:", sec),
    ]
    for raw in cases:
        r1 = mod.sanitize_diagnostic(raw)
        assert sec not in r1, f"leak in {raw!r} -> {r1!r}"
        assert mod.sanitize_diagnostic(r1) == r1, f"non-idempotent: {raw!r} -> {r1!r}"

    assert mod.sanitize_diagnostic(_join("redis://:", sec, "@localhost:6379")) == "redis://[REDACTED]@localhost:6379"
    assert mod.sanitize_diagnostic(_join("error using ", "Bear", "er ", sec, " for call")) == (
        "error using Bearer [REDACTED] for call"
    )
    assert mod.sanitize_diagnostic(_join("got ", "Bas", "ic ", sec, " failure")) == "got Basic [REDACTED] failure"

    token_cases = [
        (_join("github", "_pat_", "11ABCDEF", "0123456789", "_abcdefghij"), "11ABCDEF"),
        (_join("gh", "p_", "0123456789", "abcdefghij", "KLMNOP"), "0123456789"),
        (_join("py", "pi-", "AgEIcHlwaS", "5vcmcCJDEyMzQ1Njc4"), "AgEIcHlwa"),
        (_join("AI", "za", "SyA0123456", "789abcdefghijKLMNOPQRSTU"), "SyA0123456"),
        (_join("ya", "29.", "a0AfH6SMC", "0123456789abcdefghij"), "a0AfH6SMC"),
        (_join("AK", "IA", "IOSFODNN", "7EXAMPLE"), "IOSFODNN7"),
        (_join("xo", "xb-", "1234567890", "-1234567890-", "abcdefghijklmn"), "1234567890"),
        (_join("sk-", "proj-", "0123456789", "abcdefghijKLMNOP"), "0123456789"),
        (_join("sk_", "live_", "0123456789", "abcdefghij"), "0123456789"),
        (_join("np", "m_", "0123456789", "abcdefghijKLMN"), "0123456789"),
        (_join("h", "f_", "0123456789", "abcdefghijKLMN"), "0123456789"),
        (
            _join(
                "https://",
                "discord.com/",
                "api/webhooks/",
                "123456789012345678/",
                "abcdefghij",
                "klmnopqrstuvwxyz123456",
            ),
            "abcdefghijklmnopqrstuvwxyz",
        ),
        (
            _join(
                "https://", "hooks.slack.com/", "services/", "T01234567/", "B01234567/", "abcdefghij", "klmnopqrstuvwx"
            ),
            "abcdefghijklmnopqrstuvwx",
        ),
        (
            _join(
                "ey",
                "J",
                "hbGciOiJIUzI1NiJ9.",
                "ey",
                "J",
                "zdWIiOiIxMjM0NTY3ODkwIn0.",
                "SflKxwRJSMe",
                "KKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ),
            "SflKxwRJSMe",
        ),
    ]
    for tok, probe in token_cases:
        raw = "leaked=" + tok
        r1 = mod.sanitize_diagnostic(raw)
        assert probe not in r1, f"token leak: {raw!r} -> {r1!r}"
        assert mod.REDACTED in r1
        assert mod.sanitize_diagnostic(r1) == r1


def test_format_diagnostic_sanitizes_before_truncation_and_avoids_splitting_marker() -> None:
    secret = _join("github", "_pat_", "11ABCDEF", "0123456789", "_abcdefghij")
    payload = "prefix " + ("A" * 40) + " " + secret
    # Raw length > 65, but sanitized length (58) fits inside max_chars=65 without truncation.
    fits = mod.format_diagnostic(payload, max_chars=65)
    assert secret not in fits
    assert fits == "prefix " + ("A" * 40) + " [REDACTED]"

    # Cutoff falls inside [REDACTED]: must back up before marker and append suffix cleanly.
    long_payload = "prefix " + ("A" * 40) + " " + secret + " tail_extra_chars"
    truncated = mod.format_diagnostic(long_payload, max_chars=66)
    assert secret not in truncated
    assert truncated.endswith(mod.TRUNCATED_SUFFIX)
    assert "[RED" not in truncated.replace(mod.REDACTED, "")

    # Secret past diag_redact's 64 KiB diagnostic raw cap is still sanitized before truncation.
    over_64k = ("E" * 70_000) + " " + secret
    sanitized_full = mod.sanitize_diagnostic(over_64k)
    assert secret not in sanitized_full
    assert mod.REDACTED in sanitized_full
    truncated_64k = mod.format_diagnostic(over_64k)
    assert secret not in truncated_64k
    assert truncated_64k.endswith(mod.TRUNCATED_SUFFIX)
