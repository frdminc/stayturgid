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
        "100.101.1.2:5555",
        "192.168.1.20:5555",
        "phone-1.ts.net:5555",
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
        "-d",
        "--help",
        "-localhost:5555",
        "dev..one",
        "host..local:5555",
        "localhost:0",
        "localhost:65536",
        "localhost:05555",
        "localhost:abc",
        ":5555",
        "a:b:5555",
        "999.999.999.999:5555",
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


# ---------------------------------------------------------------------------
# 4. Day-1 O(N) Idempotent Diagnostic Sanitizer Vectors
# ---------------------------------------------------------------------------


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
        ("\x1b]0;title\x9cok", "ok"),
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
        ("\x1b(B\x1b7\x1b8\x1bcok", "ok"),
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
    ],
)
def test_sanitizer_preserves_benign_strings(benign: str) -> None:
    got = mod.sanitize_diagnostic(benign)
    assert got == benign
    assert mod.sanitize_diagnostic(got) == got


def test_sanitizer_pem_putty_ppk_and_der_pkcs8() -> None:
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

    pem_trunc = _join("-----BEG", "IN ", "PRIV", "ATE KEY-----\nMIIE", sec, "AAAAAAAAAAAA\nnext line")
    r_trunc = mod.sanitize_diagnostic(pem_trunc)
    assert sec not in r_trunc
    assert "next line" in r_trunc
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

    # DER PKCS#8 / EC / Ed25519 (including immediately after `=`).
    for der_blob, probe in [
        (_join("blob=", "MII", "Evg", "IBAD", "ANBgkqhkiG9w0BAQEFAASCBKcwggSj"), "IBADAN"),
        (_join("der=", "MIG", "H", "AgEA", "MBMGByqGSM49AgEGCCqGSM49AwEH"), "AgEAMBMG"),
        (_join("ed=", "MC4", "C", "AQAw", "BQYDK2VwBCIEINTuctv5E1hK1bbY"), "INTuctv5"),
        (_join("sec1=", "MHc", "C", "AQEEI", "0123456789abcdef0123456789ab"), "0123456789ab"),
    ]:
        r_der = mod.sanitize_diagnostic(der_blob)
        assert probe not in r_der
        assert mod.REDACTED in r_der
        assert mod.sanitize_diagnostic(r_der) == r_der


def test_sanitizer_http_headers_and_yaml_json() -> None:
    sec = _join("Hdr", "Sec", "7711")
    cases = [
        _join("X-Goog-", "Api-Key", ": ", sec),
        _join("X-Goog-", "Signature", ": ", sec),
        _join("X-Goog-", "Iap-Jwt-", "Assertion: ", sec),
        _join("X-Amz-", "Security-Token", ": ", sec),
        _join("X-Amz-", "Signature", ": ", sec),
        _join("Private-", "Token", ": ", sec),
        _join("API  ", "Key", ": ", sec),
        _join("curl ", "-", 'H "Authori', "zation: ", "Bear", "er ", sec, '" https://example.com'),
        _join("curl ", "-", "H 'X-API-", "Key: ", sec, "' https://example.com"),
        _join("Authori", "zation: ", "Bear", "er part1\r\n  ", sec, "\r\n\tpart3\r\nHost: example.com"),
        _join('{\\"raw\\": \\"Authori', "zation: ", "Bear", "er ", sec, '\\r\\nHost: example.com\\"}'),
        _join('{"api_', 'token": "', sec, '", "ok": true}'),
        _join("{'api_", "token': '", sec, "', 'ok': True}"),
        _join('{\\"api_', 'token\\": \\"', sec, '\\"}'),
        _join("api_", "token: ", sec, "\nother: safe"),
        _join("config:\n  api_", "token: |-\n    line1_", sec, "\n    line2_secret\n  safe: yes"),
        _join("config:\n  sec", "ret: >\n    folded_", sec, "\n  keep: 1"),
    ]
    for raw in cases:
        r1 = mod.sanitize_diagnostic(raw)
        assert sec not in r1, f"leak in {raw!r} -> {r1!r}"
        assert mod.sanitize_diagnostic(r1) == r1

    obs_res = mod.sanitize_diagnostic(
        _join("Authori", "zation: ", "Bear", "er part1\r\n  ", sec, "\r\nHost: example.com")
    )
    assert obs_res == "Authorization: [REDACTED]\nHost: example.com"

    yaml_res = mod.sanitize_diagnostic(
        _join("config:\n  api_", "token: |-\n    line1_", sec, "\n    line2_secret\n  safe: yes")
    )
    assert "safe: yes" in yaml_res
    assert "line2_secret" not in yaml_res


def test_sanitizer_auth_schemes_params_uris_bare_and_smuggling() -> None:
    sec = _join("Tok", "Val", "5544")
    cases = [
        _join("error using ", "Bear", "er ", sec, " for call"),
        _join("got ", "Bas", "ic ", sec, " failure"),
        _join("Dig", 'est username="u", realm="r", nonce="n", response="', sec, '"'),
        _join("AWS4-", "HMAC-SHA256 ", "Credential=id/scope, SignedHeaders=host, Signature=", sec),
        _join("https://example.com/a?", "key=", sec, "&page=1"),
        _join("https://example.com/app;", "jsessionid=", sec, "?page=1"),
        _join("https://example.com/app", "%3B", "jsessionid", "%3D", sec, "%3Fpage%3D1"),
        _join("https://example.com/cb#", "access_", "token=", sec),
        _join("https://example.com/cb?", "code=", sec, "&state=ok"),
        _join("o", "tp=", sec),
        _join("to", "tp=", sec),
        _join("auth_", "code=", sec),
        _join("hm", "ac=", sec),
        _join("x_goog_", "sig=", sec),
        _join("https://example.com/login?", "next=", "https://evil.example/", sec, "&lang=en"),
        _join("tok", "en=//", sec),
        _join("authori", "zation=", "Bear", "er ", sec),
        _join("url=", "https://example.com/auth?", "otp=", sec),
        _join("url=", "https%3A%2F%2Fexample.com%2Fauth", "%3F", "otp", "%3D", sec),
        _join("url=", "https%253A%252F%252Fexample.com%252Fauth", "%253F", "otp", "%253D", sec),
        _join("https://example.com/?", "access%5f", "token%3d", sec, "%26ok=1"),
        _join("https://example.com/?", "access%255f", "token%253d", sec, "%2526ok=1"),
        _join("tok", 'en=\\"', sec, '\\"'),
        # URI userinfo & bare creds (raw, 1x, 2x, backslashed, user-only, slash-only-pw, at-slash-bare).
        _join("https://", sec, "@", "example.com/path"),
        _join("https://", "alice", ":", sec, "@", "[::1]:5555/path"),
        _join("https:\\/\\/", "alice", ":", sec, "@", "example.com\\/api"),
        _join("https%3A%2F%2F", "alice", "%3A", sec, "%40", "example.com%2Fapi"),
        _join("https%253A%252F%252F", "alice", "%253A", sec, "%2540", "example.com%252Fapi"),
        _join("https://", "alice", ":", sec, "@/", "var/run"),
        _join("alice", ":", sec, "@/", "var/run"),
        _join("alice", ":", sec, "@", "example.com"),
        _join("alice", "%3A", sec, "%40", "example.com"),
        # Redaction smuggling (`[[REDACTED]]`, `token=//[REDACTED] <S>`, etc.).
        _join("tok", "en=[[REDACTED]]", sec),
        _join("tok", "en=//[REDACTED] ", sec),
        _join("tok", "en=// [REDACTED] ", sec),
        _join("tok", "en=/[REDACTED] ", sec),
        _join("tok", "en%3D%2F%2F%5BREDACTED%5D%20", sec),
        _join("tok", "en=[REDACTED]", sec),
        _join("tok", "en=", sec, "[REDACTED]"),
        _join("Authori", "zation: [REDACTED] ", sec),
        _join("Bear", "er [REDACTED]", sec),
        _join("Bear", "er //[REDACTED] ", sec),
        _join("Bas", "ic [REDACTED]", sec),
        _join("https://[REDACTED]", ":", sec, "@", "example.com/p"),
        _join("https://", "alice", ":[REDACTED]@", "example.com/p"),
        _join('{"api_', 'token": "[REDACTED] ', sec, '"}'),
        _join("curl ", "--tok", "en //[REDACTED] ", sec, " https://example.com"),
        _join("curl ", "-", "u //[REDACTED] ", sec, " https://example.com"),
    ]
    for raw in cases:
        r1 = mod.sanitize_diagnostic(raw)
        assert sec not in r1, f"leak in {raw!r} -> {r1!r}"
        assert mod.sanitize_diagnostic(r1) == r1, f"non-idempotent: {raw!r} -> {r1!r}"

    # Verify slash_only_pw (URI and bare).
    assert mod.sanitize_diagnostic(_join("https://", "alice", ":/", "@", "example.com/p")) == (
        "https://[REDACTED]@example.com/p"
    )
    assert mod.sanitize_diagnostic(_join("alice", ":/", "@", "example.com")) == "[REDACTED]@example.com"

    # Verify exact preservation of surrounding benign context.
    assert mod.sanitize_diagnostic(_join("error using ", "Bear", "er ", sec, " for call")) == (
        "error using Bearer [REDACTED] for call"
    )
    assert mod.sanitize_diagnostic(_join("got ", "Bas", "ic ", sec, " failure")) == "got Basic [REDACTED] failure"
    assert mod.sanitize_diagnostic(_join("url=", "https://example.com/auth?", "otp=", sec)) == (
        "url=https://example.com/auth?otp=[REDACTED]"
    )
    assert mod.sanitize_diagnostic(_join("https://example.com/app;", "jsessionid=", sec, "?page=1")) == (
        "https://example.com/app;jsessionid=[REDACTED]?page=1"
    )
    assert mod.sanitize_diagnostic(_join("tok", "en=//[REDACTED] ", sec)) == "token=[REDACTED]"
    assert mod.sanitize_diagnostic(_join("tok", "en=[[REDACTED]]")) == "token=[REDACTED]"


def test_sanitizer_cli_flags_and_token_prefixes() -> None:
    sec = _join("Cli", "Sec", "3322")
    cli_cases = [
        _join("curl ", "--oauth2-", "bearer ", sec, " https://example.com"),
        _join("curl ", "--bear", "er ", sec, " https://example.com"),
        _join("curl ", "--tok", "en=", sec, " https://example.com"),
        _join("curl ", "--api-", "key ", sec, " https://example.com"),
        _join("curl ", "--pass", "word ", sec, " https://example.com"),
        _join("curl ", "--us", "er alice:", sec, " https://example.com"),
        _join("curl ", "--proxy-", "user proxy:", sec, " https://example.com"),
        _join("curl ", "-", "u ", "alice:", sec, " https://example.com"),
        _join("curl ", "-", "ualice:", sec, " https://example.com"),
        _join("curl ", "-", "U ", "proxy:", sec, " https://example.com"),
        _join("sudo ", "-", "u root timeout 30 env FOO=1 curl ", "-", "u ", "alice:", sec, " https://example.com"),
        _join("-", "u ", "alice:", sec),
    ]
    for raw in cli_cases:
        r1 = mod.sanitize_diagnostic(raw)
        assert sec not in r1, f"CLI leak: {raw!r} -> {r1!r}"
        assert mod.sanitize_diagnostic(r1) == r1

    token_cases = [
        (_join("github", "_pat_", "11ABCDEF", "0123456789", "_abcdefghij"), "11ABCDEF"),
        (_join("gh", "p_", "0123456789", "abcdefghij", "KLMNOP"), "0123456789"),
        (_join("gl", "pat-", "0123456789", "abcdefghij"), "0123456789"),
        (_join("py", "pi-", "AgEIcHlwaS", "5vcmcCJDEyMzQ1Njc4"), "AgEIcHlwa"),
        (_join("S", "G.", "abcdefgh", "ijklmnop1234", ".ABCDEFGHIJ", "KLMNOP1234567890"), "abcdefghijklmnop"),
        (_join("AI", "za", "SyA0123456", "789abcdefghijKLMNOPQRSTU"), "SyA0123456"),
        (_join("ya", "29.", "a0AfH6SMC", "0123456789abcdefghij"), "a0AfH6SMC"),
        (_join("1/", "/", "0g01234567", "89abcdefghijKLMNOPQRSTUV"), "0g01234567"),
        (_join("AK", "IA", "IOSFODNN", "7EXAMPLE"), "IOSFODNN7"),
        (_join("xo", "xb-", "1234567890", "-1234567890-", "abcdefghijklmn"), "1234567890"),
        (_join("sk-", "proj-", "0123456789", "abcdefghijKLMNOP"), "0123456789"),
        (_join("sk_", "live_", "0123456789", "abcdefghij"), "0123456789"),
        (_join("np", "m_", "0123456789", "abcdefghijKLMN"), "0123456789"),
        (_join("h", "f_", "0123456789", "abcdefghijKLMN"), "0123456789"),
        # Discord 4/4: 18-char (1+17), 26-char (1+25), 33-char (1+32), mfa., and webhook URLs.
        (_join("M", "1234567890", "abcdefg", ".AbCdEf.", "1234567890abcdef", "1234567890a"), "1234567890abcdefg"),
        (
            _join("N", "1234567890", "abcdef123456789", ".AbCdEf.", "1234567890abcdef", "1234567890abcdefghijk"),
            "1234567890abcdef1234",
        ),
        (
            _join(
                "O",
                "1234567890",
                "abcdef1234567890abcdef",
                ".AbCdEf.",
                "1234567890abcdef",
                "1234567890abcdefghijk",
            ),
            "1234567890abcdef12345678",
        ),
        (_join("mf", "a.", "abcdefghij", "klmnopqrstuvwxyz1234567890"), "abcdefghijklmnopqrstuvwxyz"),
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
                "https:\\/\\/",
                "canary.discord.com\\/",
                "api\\/v10\\/webhooks\\/",
                "123456789012345678\\/",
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
                "https%3A%2F%2F",
                "hooks.slack.com%2F",
                "services%2F",
                "T01234567%2F",
                "B01234567%2F",
                "abcdefghij",
                "klmnopqrstuvwx",
            ),
            "abcdefghijklmnopqrstuvwx",
        ),
        (
            _join(
                "https://",
                "hooks.slack.com/",
                "services/",
                "T000AAA/",
                "B000BBB/",
                "AbCdEf",
                "012345",
            ),
            "AbCdEf012345",
        ),
        (
            _join(
                "https%3A%2F%2F",
                "hooks.slack.com%2F",
                "services%2F",
                "T000AAA%2F",
                "B000BBB%2F",
                "AbCdEf",
                "012345",
            ),
            "AbCdEf012345",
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

    # Slack webhook tokens shorter than 12 chars must not trigger false positives.
    short_non_slack = _join("https://", "hooks.slack.com/", "services/", "T000AAA/", "B000BBB/", "AbCdE", "012345")
    assert mod.sanitize_diagnostic(short_non_slack) == short_non_slack


def test_sanitizer_wave2_smuggling_nocolon_and_slash_creds() -> None:
    sec = _join("Dyn", "Probe_", "42Zx")
    pure = _join("abc", "def")
    cases: List[Tuple[str, str, str]] = [
        # red_smug_at_slash / red_smug_colon_slash / red_smug_slash
        ("red_smug_at_slash_bare", _join("[RED", "ACTED]@/"), sec),
        ("red_smug_at_slash_uri", _join("https://[RED", "ACTED]@/"), sec),
        ("red_smug_at_slash_uri_host", _join("https://alice@/[RED", "ACTED] ", sec, "@example.com/a"), sec),
        ("red_smug_at_slash_raw", _join("alice@/[RED", "ACTED] "), sec),
        ("red_smug_at_slash_param", _join("tok", "en=@/[RED", "ACTED] "), sec),
        ("red_smug_colon_slash_bare", _join("[RED", "ACTED]:/"), sec),
        ("red_smug_colon_slash_uri", _join("https://[RED", "ACTED]:/", sec, "@example.com/p"), sec),
        ("red_smug_colon_slash_nested", _join("https://alice:/[RED", "ACTED] ", sec, "@example.com/p"), sec),
        ("red_smug_colon_slash_post", _join("https://alice: [RED", "ACTED]/", sec, "@example.com/p"), sec),
        ("red_smug_colon_slash_foo", _join("foo:/[RED", "ACTED] "), sec),
        ("red_smug_slash_bare", _join("/[RED", "ACTED] "), sec),
        ("red_smug_slash_sp", _join("/ [RED", "ACTED] "), sec),
        ("red_smug_slash_eq_sp", _join("tok", "en=/ [RED", "ACTED] "), sec),
        ("red_smug_slash_bearer", _join("Bear", "er /[RED", "ACTED] "), sec),
        # red_smug_tok_sp / red_smug_tok_sp_uri
        ("red_smug_tok_sp", _join("tok", "en=[RED", "ACTED] "), sec),
        ("red_smug_tok_sp_pct", _join("tok", "en%3D%5BRED", "ACTED%5D%20"), sec),
        ("red_smug_tok_sp_uri", _join("https://example.com/?", "tok", "en=[RED", "ACTED] ", sec, "&x=1"), sec),
        (
            "red_smug_tok_sp_uri_pct",
            _join("https://example.com/%3F", "tok", "en%3D%5BRED", "ACTED%5D%20", sec, "%26x%3D1"),
            sec,
        ),
        # dbl_bracket_* / bearer_* / digest / basic / dbl_slash_* / eq_dbl_bracket_red_red
        ("dbl_bracket_red_sp", _join("[[RED", "ACTED]] "), sec),
        ("dbl_bracket_red_sp_pure", _join("[[RED", "ACTED]] "), pure),
        ("dbl_bracket_bearer", _join("Bear", "er [[RED", "ACTED]] "), sec),
        ("dbl_bracket3_bearer", _join("Bear", "er [[[RED", "ACTED]]] "), sec),
        ("bearer_red_smug_tok", _join("Bear", "er [RED", "ACTED] "), sec),
        ("bearer_red_red_smug", _join("Bear", "er [RED", "ACTED] [RED", "ACTED] "), sec),
        ("bearer_chain_3", _join("Bear", "er [RED", "ACTED] [RED", "ACTED] [RED", "ACTED] "), sec),
        ("dbl_bracket_basic", _join("Bas", "ic [[RED", "ACTED]] "), sec),
        ("dbl_bracket_digest", _join("Dig", "est [[RED", "ACTED]] "), sec),
        ("dbl_bracket_digest_kv", _join("Dig", "est [[RED", 'ACTED]] username="u", response="', sec, '"'), sec),
        ("dbl_slash_red_sp", _join("// [RED", "ACTED] "), sec),
        ("dbl_slash_red_sp2", _join("//[RED", "ACTED] "), sec),
        ("eq_dbl_bracket_red_red", _join("tok", "en=[[RED", "ACTED]] [RED", "ACTED] "), sec),
        ("eq_dbl_bracket_red_red_glued", _join("tok", "en=[[RED", "ACTED]][RED", "ACTED]"), sec),
        # slash_only_pw_colon / slash_only_pw_empty / slash_only_pw_bare
        ("slash_only_pw_colon_pw", _join("https://alice:/", sec, "@example.com/p"), sec),
        ("slash_only_pw_colon_col", _join("https://", sec, ":/:@example.com/p"), sec),
        ("slash_only_pw_colon_sp", _join("https://", sec, ": /@example.com/p"), sec),
        ("slash_only_pw_colon_bs", _join("https://", sec, ":\\/@example.com/p"), sec),
        ("slash_only_pw_colon_after", _join("https://alice:", sec, "/@example.com/p"), sec),
        ("slash_only_pw_empty_after", _join("https://:", sec, "/@example.com/p"), sec),
        ("slash_only_pw_empty_before", _join("https://:/", sec, "@example.com/p"), sec),
        ("slash_only_pw_empty_pct", _join("https%3A%2F%2F%3A", sec, "%2F%40example.com"), sec),
        ("slash_only_pw_bare_col", _join(sec, ":/:@example.com"), sec),
        ("slash_only_pw_bare_scheme_col", _join(sec, "://:@example.com"), sec),
        ("slash_only_pw_bare_slash_pfx", _join("a/", sec, ":/@example.com"), sec),
        ("slash_only_pw_bare_after", _join("alice:", sec, "/@example.com"), sec),
        ("slash_only_pw_bare_before", _join("alice:/", sec, "@example.com"), sec),
        ("slash_only_pw_bare_empty", _join(":/", sec, "@example.com"), sec),
        ("slash_only_pw_bare_pct2", _join(sec, "%253A%252F%2540example.com"), sec),
        # at_slash_bare_uri / at_slash_bare_raw (raw, pct1, pct2)
        ("at_slash_bare_uri", _join("https://alice@/", sec, "@example.com/a"), sec),
        ("at_slash_bare_uri_pure", _join("https://alice@/", pure, "@example.com/a"), pure),
        ("at_slash_bare_pct_uri", _join("https%3A%2F%2Falice%40%2F", sec, "%40example.com%2Fa"), sec),
        ("at_slash_bare_pct2_uri", _join("https%253A%252F%252Falice%2540%252F", sec, "%2540example.com%252Fa"), sec),
        ("at_slash_bare_raw", _join("alice@/", sec, "@example.com"), sec),
        ("at_slash_bare_raw_nosec_at", _join("alice@/", sec), sec),
        ("at_slash_bare_pct2_raw", _join("alice%2540%252F", sec, "%2540example.com"), sec),
        # hdr_x_api_key_nocolon & siblings
        ("hdr_x_api_key_nocolon", _join("X-API-", "Key ", sec), sec),
        ("hdr_api_key_nocolon", _join("API-", "Key ", sec), sec),
        ("hdr_apikey_nocolon", _join("Api", "Key ", sec), sec),
        ("hdr_x_goog_nocolon", _join("X-Goog-", "Api-Key ", sec), sec),
        ("hdr_auth_nocolon", _join("Authori", "zation ", sec), sec),
        # cli_bearer_dbl_brack / cli_bearer_eq_dbl_brack / cli_bearer_dbl_slash_red_red
        ("cli_bearer_dbl_brack", _join("curl --oauth2-", "bearer [[RED", "ACTED]] ", sec, " https://example.com"), sec),
        (
            "cli_bearer_eq_dbl_brack",
            _join("curl --oauth2-", "bearer=[[RED", "ACTED]] ", sec, " https://example.com"),
            sec,
        ),
        (
            "cli_bearer_dbl_slash_red_red",
            _join("curl --oauth2-", "bearer // [RED", "ACTED] [RED", "ACTED] ", sec, " https://example.com"),
            sec,
        ),
        (
            "cli_u_dbl_slash_red_red",
            _join("curl -u // [RED", "ACTED] [RED", "ACTED] ", sec, " https://example.com"),
            sec,
        ),
        (
            "cli_proxy_user_eq_dbl_brack",
            _join("curl --proxy-", "user=[[RED", "ACTED]] ", sec, " https://example.com"),
            sec,
        ),
    ]
    # Append the bare secret when the template stops at the trailing separator.
    for name, prefix, probe in cases:
        raw = prefix if probe in prefix else prefix + probe
        r1 = mod.sanitize_diagnostic(raw)
        assert probe not in r1, f"leak in {name}: {raw!r} -> {r1!r}"
        assert mod.sanitize_diagnostic(r1) == r1, f"non-idempotent in {name}: {raw!r} -> {r1!r}"
        if name.startswith("cli_"):
            assert "https://example.com" in r1, f"trailing URL lost in {name}: {r1!r}"

    # Verify exact preservation of benign context alongside new guards.
    benign_extra: dict[str, Any] = {
        "localhost_port_at": "https://localhost:8080/@alice/post",
        "dotted_handle_at": "https://example.com:8080/@alice.bsky.social/post",
        "path_email": "https://example.com:8080/users/alice@example.com",
        "cli_bearer_red_url": "curl --oauth2-bearer [REDACTED] https://example.com",
        "nocolon_prose_key": "X-API-Key header missing",
        "nocolon_prose_auth": "Authorization required",
        "nocolon_prose_cookie": "Cookie policy updated",
        "slash_prose": "/var/[REDACTED] failed",
        "dbl_slash_prose": "// [REDACTED] was removed",
        "bracketed_bearer": "[Bearer [REDACTED]]",
        "scheme_path_red": "https://example.com/api/[REDACTED]/status",
        "uri_at_var_run": "https://[REDACTED]@/var/run",
    }
    for label, sample in benign_extra.items():
        got = mod.sanitize_diagnostic(sample)
        assert got == sample, f"corrupted {label}: {sample!r} -> {got!r}"
    assert mod.sanitize_diagnostic(_join("redis://:", sec, "@localhost:6379")) == "redis://[REDACTED]@localhost:6379"
    assert (
        mod.sanitize_diagnostic(_join("Bear", "er [RED", "ACTED] ", sec, " for call")) == "Bearer [REDACTED] for call"
    )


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


# ---------------------------------------------------------------------------
# 5. Adversarial O(N) Performance & Idempotency Benchmarks (< 0.06s each)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,payload",
    [
        ("50k_cli_u", _join("-", "u ") * 50000),
        ("100k_cli_u", _join("-", "u ") * 100000),
        ("50k_basic", _join("Bas", "ic", " ") + "A" * 50000),
        ("Basic*8k", _join("Bas", "ic", " ") * 8000),
        ("50k_json_esc", _join('{"authori', 'zation": "', "Bear", "er ") + '\\"' * 50000 + '"}'),
        ("json_esc_50k_bsq", _join('{\\"a\\": \\"') + '\\"' * 25000 + '\\"}'),
        ("50k_query", _join("?", "ke", "y=") + "a" * 50000),
        ("enc_https_bare_at_50k", _join("https%3A", "%2F%2F") + "a@" * 25000),
        ("red_50k", _join("https%3A", "%2F%2F") + "[REDACTED]@" * 5000),
        ("https_ats_up_4k", _join("https:", "//") + _join("u", ":", "p", "@") * 4000),
        ("https_ats_up_8k", _join("https:", "//") + _join("u", ":", "p", "@") * 8000),
        ("dbl_bracket_red", "[" * 25000 + "REDACTED" + "]" * 25000),
        ("eq_dbl_open_50k", _join("tok", "en", "=") + "[[" * 25000),
        ("nested_uri_bomb", _join("https:", "//", "u", ":", "p", "@") * 4000 + "example.com/path"),
        ("pem_unclosed_5k", _join("-----BEG", "IN ", "PRIV", "ATE KEY-----\n") * 5000),
        ("50k_red_smug", _join("[RED", "ACTED] ") * 5000),
        ("50k_dbl_slash_red", _join("// [RED", "ACTED] ") * 4000),
        ("50k_unclosed_bracket_red", "[" * 25000 + "REDACTED"),
        ("50k_nocolon_hdr", _join("X-API-", "Key ") * 5000),
        ("50k_colon_bomb", ":" * 25000 + "x@"),
        ("50k_at_slash", _join("https://", "alice@/") + "a" * 50000),
        ("50k_colon_slash", _join("https://", "alice:/") + "a" * 50000),
        ("50k_bare_at_slash", "a@/" * 16000),
        ("50k_bare_slash_pw_at", "a:/@" * 12000),
    ],
)
def test_sanitizer_linear_time_and_idempotency(name: str, payload: str) -> None:
    t0 = time.perf_counter()
    r1 = mod.sanitize_diagnostic(payload)
    dt1 = time.perf_counter() - t0
    r2 = mod.sanitize_diagnostic(r1)
    assert r1 == r2, f"non-idempotent on {name}"
    assert dt1 < 0.06, f"{name} exceeded 0.06s budget: {dt1 * 1000:.2f}ms"
