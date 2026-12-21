"""Hardening, validation, JSON, file-I/O, and O(N) sanitizer tests for shizuku_start."""

from __future__ import annotations

import json
import os
import stat
import time
from types import SimpleNamespace
from typing import Any

import pytest

from ansible_collections.stayturgid.android_common.plugins.modules import shizuku_start as mod


def _join(*parts: str) -> str:
    return "".join(parts)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubDict(dict):
    pass


def _fake_run(results=None):
    def runner(cmd, *a, **kw):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        for needle, res in results or []:
            if needle in joined:
                return res
        return (0, "", "")

    return runner


def _run_module(mocker, args, cmd_results=None, calls=None, warnings=None):
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured = {}

    def fake_run_command(self, cmd, *a, **kw):
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if calls is not None:
            calls.append((cmd, kw))
        for needle, res in cmd_results or []:
            if needle in joined:
                return res
        return (0, "", "")

    def fake_exit(self, **kw):
        captured.update(kw, failed=False)
        raise SystemExit(0)

    def fake_fail(self, **kw):
        captured.update(kw, failed=True)
        raise SystemExit(1)

    def fake_warn(self, msg):
        if warnings is not None:
            warnings.append(msg)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.warn", fake_warn)

    with pytest.raises(SystemExit):
        mod.main()
    return captured


# --- Validation guards (exact types, controls, option injection, shell metacharacters, paths) ---


@pytest.mark.parametrize(
    "good_device",
    [
        "dev",
        "34201FDH20042H",
        "emulator-5554",
        "100.65.230.108:5555",
        "phone.lan:5555",
        "[::1]:5555",
        "[fd00::1]",
        "adb-SER123-xyz._adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(good_device):
    assert mod._validate_device(good_device) == good_device


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "-e",
        "--help",
        "-s",
        ".hidden",
        ":5555",
        "dev..bad",
        "dev;id",
        "dev|id",
        "dev&id",
        "dev$(id)",
        "dev`id`",
        "dev'x",
        'dev"x',
        "dev/x",
        "dev\\x",
        "dev\x00x",
        "dev\tx",
        "dev\nx",
        "dev\rx",
        "dev\x1b[31mx",
        "dev\x7fx",
        "dev\x85x",
        "dev\x9bx",
        "dev\u200bx",
        "dev\u202ex",
        "dev\ud800x",
        "dev\u2028x",
        "dev\u2029x",
        "[::1]:99999",
        "[::1]:0",
        "a" * 256,
        None,
        123,
        True,
        _SubStr("dev"),
    ],
)
def test_validate_device_rejects_malicious_and_wrong_types(bad_device):
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "",
        "singleword",
        "-moe.shizuku.api",
        "moe.shizuku;id",
        "moe.shizuku$(id)",
        "moe..shizuku",
        "moe.shizuku\nid",
        "moe.shizuku\tid",
        "moe.shizuku\rid",
        "moe.shizuku\x00id",
        "moe.shizuku\x1b[31m",
        "moe.shizuku\u202e",
        "moe.shizuku.1bad",
        "1moe.shizuku",
        "moe.shizuku ",
        "a." + "b" * 256,
        None,
        123,
        _SubStr("moe.shizuku.privileged.api"),
    ],
)
def test_validate_package_rejects_invalid(bad_pkg):
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        -1,
        -0.001,
        float("nan"),
        float("inf"),
        float("-inf"),
        1e9,
        10**400,
        mod.MAX_START_TIMEOUT + 1,
        "15",
        None,
        _SubInt(10),
    ],
)
def test_validate_timeout_rejects_unbounded_and_wrong_types(bad_timeout):
    with pytest.raises(ValueError):
        mod._validate_timeout(bad_timeout, "timeout")


def test_validate_timeout_accepts_exact_bounds():
    assert mod._validate_timeout(0, "t") == 0
    assert mod._validate_timeout(15, "t", allow_float=False) == 15
    assert mod._validate_timeout(0.5, "t", allow_float=True) == 0.5
    assert mod._validate_timeout(mod.MAX_START_TIMEOUT, "t") == mod.MAX_START_TIMEOUT
    with pytest.raises(ValueError):
        mod._validate_timeout(1.5, "t", allow_float=False)


def test_validate_tmpdir_accepts_dots_in_name_and_rejects_traversal_and_symlink(tmp_path):
    dotted = tmp_path / "a..b"
    dotted.mkdir()
    assert mod._validate_tmpdir(str(dotted)) == str(dotted)

    link = tmp_path / "symdir"
    link.symlink_to(dotted)
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(link))

    regular = tmp_path / "regfile"
    regular.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        mod._validate_tmpdir(str(regular))

    for bad in [
        "",
        "relative/dir",
        str(tmp_path) + "/../etc",
        " " + str(dotted),
        str(dotted) + "\n",
        str(dotted) + "\t",
        str(dotted) + "\x00",
        str(dotted) + "\u202e",
        _SubStr(str(dotted)),
        None,
    ]:
        with pytest.raises(ValueError):
            mod._validate_tmpdir(bad)


@pytest.mark.parametrize(
    "good_apk",
    [
        "/data/app/~~aaa==/moe.shizuku.privileged.api-bbb==/base.apk",
        "/data/app/com.example/base.apk",
        "/data/app/.../base.apk",
        "/system/priv-app/Shizuku/Shizuku.apk",
    ],
)
def test_validate_apk_path_accepts_valid(good_apk):
    assert mod._validate_apk_path(good_apk) == good_apk


@pytest.mark.parametrize(
    "bad_apk",
    [
        "",
        "data/app/base.apk",
        "/base.apk",
        "/data/app/foo;id/base.apk",
        "/data/app/$(id)/base.apk",
        "/data/app/`id`/base.apk",
        "/data/app/../etc/base.apk",
        "/data/app/foo bar/base.apk",
        "/data/app/foo\nid/base.apk",
        "/data/app/foo.txt",
        "-rf/base.apk",
        None,
        _SubStr("/data/app/base.apk"),
    ],
)
def test_validate_apk_path_rejects_unsafe(bad_apk):
    with pytest.raises(ValueError):
        mod._validate_apk_path(bad_apk)


def test_validate_fleet_profile_rejects_bad_types_and_bounds() -> None:
    assert mod._validate_fleet_profile(mod.DEFAULT_FLEET_PROFILE) == mod.DEFAULT_FLEET_PROFILE

    with pytest.raises(ValueError):
        mod._validate_fleet_profile("not-a-dict")
    with pytest.raises(ValueError):
        mod._validate_fleet_profile(_SubDict({"mode": "adb"}))
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"": "adb"})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"bad\nkey": "adb"})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"mode": "adb\x00"})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"mode": "adb\t"})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"mode": "adb\u202e"})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"x": float("nan")})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"x": float("inf")})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"x": 10**150})
    with pytest.raises(ValueError):
        mod._validate_fleet_profile({"x": (1, 2)})

    # Deep nesting > MAX_JSON_DEPTH
    deep: dict[str, Any] = {}
    cur = deep
    for _ in range(mod.MAX_JSON_DEPTH + 3):
        nxt: dict[str, Any] = {}
        cur["a"] = nxt
        cur = nxt
    with pytest.raises(ValueError):
        mod._validate_fleet_profile(deep)

    # Excessive nodes > MAX_JSON_NODES
    wide = {"items": list(range(mod.MAX_JSON_NODES + 10))}
    with pytest.raises(ValueError):
        mod._validate_fleet_profile(wide)

    # Oversized serialized bytes
    big = {"k%d" % i: "a" * 2000 for i in range(40)}
    with pytest.raises(ValueError):
        mod._serialize_fleet_profile(big)


# --- Safe temp file I/O & push_fleet_profile ---


def test_push_fleet_profile_safe_temp_file_permissions_and_cleanup(tmp_path):
    observed = {}

    def run_cmd(cmd, *a, **kw):
        if "push" in cmd:
            pushed = cmd[cmd.index("push") + 1]
            st = os.lstat(pushed)
            observed["path"] = pushed
            observed["mode"] = stat.S_IMODE(st.st_mode)
            observed["is_reg"] = stat.S_ISREG(st.st_mode)
            observed["nlink"] = st.st_nlink
            observed["content"] = open(pushed, "rb").read()
        return (0, "", "")

    fake_mod = SimpleNamespace(
        tmpdir=str(tmp_path),
        run_command=run_cmd,
        get_bin_path=lambda _name: None,
    )
    ok, msg = mod.push_fleet_profile(fake_mod, "dev", mod.DEFAULT_FLEET_PROFILE)
    assert ok is True
    assert msg == "ok"
    assert observed["mode"] == 0o600
    assert observed["is_reg"] is True
    assert observed["nlink"] == 1
    assert json.loads(observed["content"].decode("utf-8")) == mod.DEFAULT_FLEET_PROFILE
    assert not os.path.exists(observed["path"])


def test_push_fleet_profile_sanitizes_stderr_and_cleans_up_on_failure(tmp_path):
    staged_paths = []
    secret = _join("gh", "p_", "AbCdEfGhIjKl", "MnOpQrStUvWxYz0123456789")
    bad_err = _join("\x1b[31mpush failed\x1b[0m Authorization: Bearer ", secret, "\x07")

    def run_cmd(cmd, *a, **kw):
        if "push" in cmd:
            staged_paths.append(cmd[cmd.index("push") + 1])
            return (1, "", bad_err)
        return (0, "", "")

    fake_mod = SimpleNamespace(
        tmpdir=str(tmp_path),
        run_command=run_cmd,
        get_bin_path=lambda _name: None,
    )
    ok, msg = mod.push_fleet_profile(fake_mod, "dev", mod.DEFAULT_FLEET_PROFILE)
    assert ok is False
    assert secret not in msg
    assert "\x1b" not in msg
    assert "\x07" not in msg
    assert "[REDACTED]" in msg
    assert len(staged_paths) == 1
    assert not os.path.exists(staged_paths[0])


def test_push_fleet_profile_rejects_symlink_tmpdir(tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_dir = tmp_path / "link"
    sym_dir.symlink_to(real_dir)
    fake_mod = SimpleNamespace(
        tmpdir=str(sym_dir),
        run_command=_fake_run(),
        get_bin_path=lambda _name: None,
    )
    with pytest.raises(ValueError):
        mod.push_fleet_profile(fake_mod, "dev", mod.DEFAULT_FLEET_PROFILE)


# --- Strict iterative O(N) JSON pre-parser & read_fleet_result ---


def test_loads_strict_json_accepts_valid_and_surrogate_pair():
    parsed = mod._loads_strict_json('{"ts": 100, "ok": true, "emoji": "\\uD83D\\uDE00", "f": 1.25}')
    assert parsed == {"ts": 100, "ok": True, "emoji": "\U0001f600", "f": 1.25}


@pytest.mark.parametrize(
    "bad_json",
    [
        "",
        "   ",
        '{"ts": 1, "ts": 2}',
        '{"ts": 1, "\\u0074s": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        '{"x": -1e309}',
        '{"x": 1e99999}',
        '{"x": "\\uD800"}',
        '{"x": "\\uDC00"}',
        '{"x": "\\uD800a"}',
        '{"x": "\\uDC00\\uD800"}',
        '{"x": "\\uD800\\uD800"}',
        '{"x": "\ud800"}',
        '{"x": "bad\nline"}',
        '{"x": "bad\x00nul"}',
        '{"x": 01}',
        '{"x": 1,}',
        "[1,]",
        "{} {}",
        "[" * (mod.MAX_JSON_DEPTH + 2) + "]" * (mod.MAX_JSON_DEPTH + 2),
        "[" + ",".join(["1"] * (mod.MAX_JSON_NODES + 5)) + "]",
        '{"x": ' + "9" * (mod.MAX_JSON_INT_DIGITS + 5) + "}",
        '{"x": "' + "a" * (mod.MAX_JSON_BYTES + 10) + '"}',
    ],
)
def test_loads_strict_json_rejects_malicious_inputs(bad_json):
    with pytest.raises(ValueError):
        mod._loads_strict_json(bad_json)


@pytest.mark.parametrize(
    "bad_payload",
    [
        '{"ts": true}',
        '{"ts": false}',
        '{"ts": -1}',
        '{"ts": 10000000000000}',
        '{"ts": 100, "ts": 200}',
        '{"ts": 100, "x": NaN}',
        '{"ts": 100, "x": 1e999}',
        '{"ts": 100, "x": "\\uD800"}',
    ],
)
def test_read_fleet_result_rejects_strict_json_and_bool_ts(bad_payload):
    run = _fake_run([("last-apply.json", (0, bad_payload, ""))])
    assert mod.read_fleet_result(run, "dev") is None


def test_read_fleet_result_sanitizes_device_message_and_errors():
    tok = _join("py", "pi-", "AgEIcHlwaS5vcmc", "AbCdEfGhIjKl", "MnOpQrStUvWx")
    payload = json.dumps(
        {
            "ts": 1000,
            "success": False,
            "message": _join("\x1b[31mfailed with Bearer ", tok, " for call\x1b[0m"),
            "errors": [_join("https://", "alice", ":", "s3cr3t", "@example.com/a")],
            "profile_sha256": "ab" * 32,
        }
    )
    run = _fake_run([("last-apply.json", (0, payload, ""))])
    res = mod.read_fleet_result(run, "dev")
    assert res is not None
    assert tok not in res["message"]
    assert "\x1b" not in res["message"]
    assert res["message"] == "failed with Bearer [REDACTED] for call"
    assert res["errors"] == ["https://[REDACTED]@example.com/a"]
    assert res["profile_sha256"] == "ab" * 32


def test_device_epoch_rejects_unicode_and_oversized_digits():
    assert mod.device_epoch(_fake_run([("date +%s", (0, "٢٣\n", ""))]), "dev") is None
    assert mod.device_epoch(_fake_run([("date +%s", (0, "²\n", ""))]), "dev") is None
    assert mod.device_epoch(_fake_run([("date +%s", (0, "9" * 30 + "\n", ""))]), "dev") is None
    assert mod.device_epoch(_fake_run([("date +%s", (True, "1700000000\n", ""))]), "dev") is None


# --- Module integration guards ---


def test_module_fails_closed_before_adb_on_invalid_params(mocker):
    for bad_args in [
        dict(device="-e", connect=False),
        dict(device="dev;id", connect=False),
        dict(device="dev", shizuku_pkg="bad;pkg", connect=False),
        dict(device="dev", start_timeout=-5, connect=False),
        dict(device="dev", start_timeout=999999, connect=False),
        dict(device="dev", fleet_profile={"bad\nkey": "x"}, connect=False),
        dict(device="dev", connect=False, _ansible_check_mode=True, shizuku_pkg="-bad"),
    ]:
        calls = []
        out = _run_module(mocker, bad_args, calls=calls)
        assert out.get("failed") is True
        assert calls == []


def test_module_rejects_malicious_apk_path_before_start_native(mocker):
    mocker.patch.object(mod.time, "sleep", lambda _s: None)
    calls = []
    out = _run_module(
        mocker,
        dict(device="dev", connect=False, start_timeout=1),
        cmd_results=[
            ("pm path", (0, "package:/data/app/foo;id/base.apk\n", "")),
            ("HEADLESS_STATUS", (0, 'Broadcast completed: result=3, data="STOPPED AUTH_UNANSWERED"\n', "")),
            ("pgrep", (1, "", "")),
        ],
        calls=calls,
    )
    assert out.get("failed") is True
    assert not any("libshizuku.so" in " ".join(c[0]) for c in calls)


def test_module_uses_plain_run_command_expand_false(mocker):
    calls = []
    out = _run_module(
        mocker,
        dict(device="dev", connect=False, _ansible_check_mode=True),
        cmd_results=[("HEADLESS_STATUS", (0, "Broadcast completed: result=1\n", ""))],
        calls=calls,
    )
    assert out.get("failed") is False
    assert calls
    assert all(kw.get("expand_user_and_vars") is False for _cmd, kw in calls)


def test_module_wait_helpers_reject_bad_timeouts():
    run = _fake_run()
    for bad in (True, float("nan"), float("inf"), -1, 1e9, 10**400):
        with pytest.raises(ValueError):
            mod.wait_while_starting(run, "dev", bad)
        with pytest.raises(ValueError):
            mod.wait_stopped(run, "dev", bad)
        with pytest.raises(ValueError):
            mod.stop_server(run, "dev", timeout=bad)
        with pytest.raises(ValueError):
            mod.wait_fleet_result(run, "dev", since=0, timeout=bad)
    with pytest.raises(ValueError):
        mod.wait_fleet_result(run, "dev", since=True, timeout=0)


# --- Day-1 O(N) idempotent diagnostic sanitizer ---


def _assert_idem(raw: str, *, max_len: int | None = mod.MAX_DIAGNOSTIC_LEN) -> str:
    once = mod._sanitize_diagnostic(raw, max_len=max_len)
    twice = mod._sanitize_diagnostic(once, max_len=max_len)
    assert twice == once, "sanitizer not idempotent:\n1: %r\n2: %r" % (once, twice)
    return once


def test_sanitizer_strips_ansi_c1_and_controls():
    raw = "a\x00b\x07c\x1b[31mred\x1b[0md\x1b]0;title\x07e\x9b32mf\x7fg\x85h\u202ei\u200bj\u2028k\u2029l"
    out = _assert_idem(raw)
    assert out == "abcreddefghijkl"


def test_sanitizer_pem_zero_to_64_label_and_truncated():
    body = _join("MI", "IE", "owIBAAKCAQEAn9", "SyntheticKeyBody", "Line1234567890")
    for label in ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
        pem = _join("before\n-----", "BEGIN ", label, "-----\n", body, "\n-----", "END ", label, "-----\nafter")
        out = _assert_idem(pem)
        assert body not in out
        assert "BEGIN" not in out
        assert "before\n[REDACTED]\nafter" == out

    trunc = _join("err:\n-----", "BEGIN ", "PRIVATE KEY", "-----\n", body, "\n")
    out_trunc = _assert_idem(trunc)
    assert body not in out_trunc
    assert "[REDACTED]" in out_trunc


def test_sanitizer_putty_ppk():
    priv_line = _join("AAAB", "SyntheticPuttyPrivate", "Line1234567890ABCDEF==")
    mac = _join("01234567", "89abcdef", "01234567", "89abcdef", "01234567")
    ppk = _join(
        "PuTTY-User-",
        "Key-File-",
        "3: ssh-ed25519\n",
        "Encryption: none\n",
        "Comment: ops\n",
        "Public-Lines: 1\n",
        "AAAAC3NzaC1lZDI1NTE5",
        "AAAAISyntheticPubKey12345\n",
        "Private-Lines: 1\n",
        priv_line,
        "\n",
        "Private-MAC: ",
        mac,
        "\nafter",
    )
    out = _assert_idem(ppk)
    assert priv_line not in out
    assert mac not in out
    assert out == "[REDACTED]\nafter"


def test_sanitizer_der_b64_pkcs8_including_after_equals():
    der_rsa = _join("MI", "IE", "vgIBADANBgkqhkiG9w0BAQEFAASCB", "KgwggSkAgEAAoIBAQC9Synthetic")
    der_ed = _join("MC4", "CAQA", "wBQYDK2VwBCIEI", "SyntheticEd25519KeyMaterial12345=")
    out1 = _assert_idem(_join("der=", der_rsa))
    assert der_rsa not in out1
    assert out1 == "der=[REDACTED]"
    out2 = _assert_idem(_join("blob=", der_ed))
    assert der_ed not in out2
    assert out2 == "blob=[REDACTED]"


def test_sanitizer_http_headers_all_variants():
    s1 = _join("sec_", "value_one_123")
    s2 = _join("sec_", "value_two_456")
    # Standard, x-goog-*, x-amz-*, private-token, api-key, multi-space API  Key:, CRLF + obs-fold
    raw_hdrs = _join(
        "X-Goog-Api-Key: ",
        s1,
        "\r\n",
        "X-Goog-Signature: ",
        s1,
        "\r\n",
        "X-Amz-Signature: ",
        s1,
        "\r\n",
        "Private-Token: ",
        s1,
        "\r\n",
        "API-Key: ",
        s1,
        "\r\n",
        "API  Key: ",
        s1,
        "\r\n",
        "Authorization: Bearer ",
        s1,
        "\r\n ",
        s2,
        "\r\n\t",
        s2,
        "\r\n",
        "Host: example.com",
    )
    out = _assert_idem(raw_hdrs)
    assert s1 not in out
    assert s2 not in out
    assert "Host: example.com" in out
    assert "API  Key: [REDACTED]" in out
    assert "X-Goog-Api-Key: [REDACTED]" in out
    assert "X-Goog-Signature: [REDACTED]" in out
    assert "X-Amz-Signature: [REDACTED]" in out
    assert "Private-Token: [REDACTED]" in out

    # Quoted -H "..." and --header '...'
    cli_hdr = _join('curl -H "Authorization: Bearer ', s1, "\" --header 'X-Api-Key: ", s2, "' https://example.com")
    out_cli = _assert_idem(cli_hdr)
    assert s1 not in out_cli and s2 not in out_cli
    assert out_cli == "curl -H \"Authorization: [REDACTED]\" --header 'X-Api-Key: [REDACTED]' https://example.com"

    # JSON-escaped headers
    json_esc_hdr = _join('\\"Authorization: Bearer ', s1, '\\r\\nHost: example.com\\"')
    out_je = _assert_idem(json_esc_hdr)
    assert s1 not in out_je
    assert out_je == '\\"Authorization: [REDACTED]\\r\\nHost: example.com\\"'

    json_esc_kv = _join('{\\"Authorization\\": \\"Bearer ', s1, '\\", \\"ok\\": \\"yes\\"}')
    out_kv = _assert_idem(json_esc_kv)
    assert s1 not in out_kv
    assert out_kv == '{\\"Authorization\\": \\"[REDACTED]\\", \\"ok\\": \\"yes\\"}'


def test_sanitizer_yaml_and_json_secrets_incl_block_scalars_and_api_token():
    s1 = _join("my_super_", "secret_line_1")
    s2 = _join("my_super_", "secret_line_2")
    yml = _join("api_token: |\n  ", s1, "\n\n  ", s2, "\nmode: adb\npassword: >-\n  ", s1, "\nport: 5555")
    out_yml = _assert_idem(yml)
    assert s1 not in out_yml and s2 not in out_yml
    assert "api_token: [REDACTED]" in out_yml
    assert "mode: adb" in out_yml
    assert "password: [REDACTED]" in out_yml
    assert "port: 5555" in out_yml

    js = _join('{"api_token": "', s1, '", "otp": 987654, "mode": "adb"}')
    out_js = _assert_idem(js)
    assert s1 not in out_js and "987654" not in out_js
    assert out_js == '{"api_token": "[REDACTED]", "otp": "[REDACTED]", "mode": "adb"}'

    pretty = _join('{\n  "api_token": "', s1, '",\n  "mode": "adb"\n}')
    out_pretty = _assert_idem(pretty)
    assert s1 not in out_pretty
    assert out_pretty == '{\n  "api_token": "[REDACTED]",\n  "mode": "adb"\n}'


def test_sanitizer_standalone_auth_schemes_preserve_prose():
    tok = _join("ey", "J", "syntheticTok123")
    b64 = _join("dXNl", "cjp", "wYXNz")
    assert _assert_idem(_join("error using Bearer ", tok, " for call")) == "error using Bearer [REDACTED] for call"
    assert _assert_idem(_join("got Basic ", b64, " failure")) == "got Basic [REDACTED] failure"
    assert _assert_idem("error using Bearer [REDACTED] for call") == "error using Bearer [REDACTED] for call"
    assert _assert_idem("got Basic [REDACTED] failure") == "got Basic [REDACTED] failure"


def test_sanitizer_query_matrix_fragment_bare_and_next_params():
    sec = _join("val_", "secret_999")
    url = _join(
        "https://example.com/app;jsessionid=",
        sec,
        "?key=",
        sec,
        "&otp=123456&totp=654321&auth_code=",
        sec,
        "&hmac=",
        sec,
        "&x_goog_sig=",
        sec,
        "&authorization=Bearer%20",
        sec,
        "#access_token=",
        sec,
    )
    out = _assert_idem(url)
    assert sec not in out
    assert "123456" not in out and "654321" not in out
    assert ";jsessionid=[REDACTED]?" in out
    assert "key=[REDACTED]" in out
    assert "otp=[REDACTED]" in out
    assert "totp=[REDACTED]" in out
    assert "auth_code=[REDACTED]" in out
    assert "hmac=[REDACTED]" in out
    assert "x_goog_sig=[REDACTED]" in out
    assert "authorization=[REDACTED]" in out
    assert "#access_token=[REDACTED]" in out

    # next= with protocol-relative //, 1x pct-encoded, 2x pct-encoded
    next_raw = _join("https://app.example.com/login?next=//", "u1", ":", "p1", "@evil.com/cb?token=", sec)
    out_nr = _assert_idem(next_raw)
    assert "u1" not in out_nr and "p1" not in out_nr and sec not in out_nr
    assert out_nr == "https://app.example.com/login?next=//[REDACTED]@evil.com/cb?token=[REDACTED]"

    next_enc1 = _join(
        "https://app.example.com/login?next=https%3A%2F%2F",
        "u2",
        "%3A",
        "p2",
        "%40evil.com%2Fcb%3Fkey%3D",
        sec,
        "%26ok%3D1",
    )
    out_e1 = _assert_idem(next_enc1)
    assert "u2" not in out_e1 and "p2" not in out_e1 and sec not in out_e1
    assert "%3Fkey%3D[REDACTED]%26ok%3D1" in out_e1
    assert "https%3A%2F%2F[REDACTED]%40evil.com" in out_e1

    next_enc2 = _join(
        "https://app.example.com/login?next=https%253A%252F%252F",
        "u3",
        "%253A",
        "p3",
        "%2540evil.com%252Fcb%253Ftoken%253D",
        sec,
    )
    out_e2 = _assert_idem(next_enc2)
    assert "u3" not in out_e2 and "p3" not in out_e2 and sec not in out_e2
    assert "https%253A%252F%252F[REDACTED]%2540evil.com" in out_e2
    assert "%253Ftoken%253D[REDACTED]" in out_e2

    # eq_dbl_slash encoded
    eq_enc = _join("redirect=%2F%2F", "u4", "%3A", "p4", "%40evil.com")
    out_eq = _assert_idem(eq_enc)
    assert "u4" not in out_eq and "p4" not in out_eq
    assert out_eq == "redirect=%2F%2F[REDACTED]%40evil.com"

    # Bare authorization=Bearer tok
    out_auth = _assert_idem(_join("authorization=Bearer ", sec, " ok=1"))
    assert sec not in out_auth
    assert out_auth == "authorization=[REDACTED] ok=1"


def test_sanitizer_uri_userinfo_and_smuggling():
    # uri_user_only_at
    assert _assert_idem(_join("https://", "onlyuser", "@example.com/p")) == "https://[REDACTED]@example.com/p"
    # slash_only_pw
    assert _assert_idem(_join("https://", "alice", ":", "pw", "/@example.com/p")) == "https://[REDACTED]@example.com/p"
    assert _assert_idem(_join("https://", "alice", ":/@example.com/p")) == "https://[REDACTED]@example.com/p"
    # at_slash_bare
    assert _assert_idem(_join("https://", "alice", ":", "pw", "@/")) == "https://[REDACTED]@/"
    # backslash-escaped URI in JSON
    assert (
        _assert_idem(_join("https:\\/\\/", "alice", ":", "pw", "@example.com\\/p"))
        == "https:\\/\\/[REDACTED]@example.com\\/p"
    )
    # bare user:pass@host
    assert _assert_idem(_join("db=", "admin", ":", "s3cr3t", "@db.internal:5432")) == "db=[REDACTED]@db.internal:5432"
    # dbl_bracket_red (idem=0)
    assert _assert_idem("[[REDACTED]]") == "[REDACTED]"
    assert _assert_idem("token=[[REDACTED]]") == "token=[REDACTED]"
    assert _assert_idem(_join("token=[[REDACTED]]", "leaked")) == "token=[REDACTED]"
    assert _assert_idem("https://[[REDACTED]]@example.com") == "https://[REDACTED]@example.com"
    # red_smug_at_slash
    assert _assert_idem(_join("https://[REDACTED]/", "secret", "@example.com/p")) == "https://[REDACTED]@example.com/p"
    assert (
        _assert_idem(_join("https%3A%2F%2F[REDACTED]%2F", "secret", "%40example.com"))
        == "https%3A%2F%2F[REDACTED]%40example.com"
    )
    # pct_at
    assert _assert_idem(_join("https://[REDACTED]%40", "secret", "@example.com")) == "https://[REDACTED]@example.com"
    assert _assert_idem(_join("https://", "user", ":", "pw", "%40example.com")) == "https://[REDACTED]%40example.com"
    # rev_at
    assert _assert_idem(_join("https://", "secret", "@[REDACTED]@example.com")) == "https://[REDACTED]@example.com"
    assert _assert_idem(_join("secret", ":[REDACTED]@example.com")) == "[REDACTED]@example.com"
    assert _assert_idem(_join("secret", "@[REDACTED]@example.com")) == "[REDACTED]@example.com"
    # tok_sp
    assert _assert_idem(_join("Authorization: Bearer [REDACTED] ", "leaked_tok")) == "Authorization: [REDACTED]"
    assert _assert_idem(_join('{"token": "[REDACTED] ', 'leaked_tok"}')) == '{"token": "[REDACTED]"}'
    assert _assert_idem(_join("api_token: [REDACTED] ", "leaked_tok")) == "api_token: [REDACTED]"
    assert _assert_idem(_join('curl --token "[REDACTED] ', 'leaked_tok"')) == 'curl --token "[REDACTED]"'
    assert _assert_idem(_join("Bearer [REDACTED]", "leaked_tok")) == "Bearer [REDACTED]"


def test_sanitizer_cli_flags_and_monotonic_command_head():
    pw = _join("my_pw_", "12345")
    cmd = _join(
        "python -u script.py && ",
        "sudo env FOO=1 curl ",
        "-u ",
        "alice:",
        pw,
        " -U ",
        "px:",
        pw,
        " --token ",
        pw,
        " --bearer=",
        pw,
        " --oauth2-bearer ",
        pw,
        " --api-key ",
        pw,
        " --password ",
        pw,
        " --user ",
        "bob:",
        pw,
        " --proxy-user=",
        "px2:",
        pw,
        " https://example.com; adb --user 0",
    )
    out = _assert_idem(cmd)
    assert pw not in out
    assert "alice" not in out
    assert "python -u script.py" in out
    assert "adb --user 0" in out
    assert "-u [REDACTED]" in out
    assert "-U [REDACTED]" in out
    assert "--token [REDACTED]" in out
    assert "--bearer=[REDACTED]" in out
    assert "--oauth2-bearer [REDACTED]" in out
    assert "--api-key [REDACTED]" in out
    assert "--password [REDACTED]" in out
    assert "--user [REDACTED]" in out
    assert "--proxy-user=[REDACTED]" in out


def test_sanitizer_token_prefixes_webhooks_and_jwts():
    samples = [
        _join("py", "pi-", "AgEIcHlwaS5vcmc", "SyntheticToken", "Value12345"),
        _join("S", "G.", "AbCdEfGhIjKl", "MnOpQrStUv", ".", "0123456789AbCd", "EfGhIjKlMnOpQrStUvWxYz"),
        _join("MTIzNDU2Nzg5", "MDEyMzQ1Njc4", ".", "AbCdEf", ".", "0123456789AbCd", "EfGhIjKlMnOpQrSt"),
        _join("mf", "a.", "AbCdEfGhIjKl", "MnOpQrStUvWxYz0123456789"),
        _join(
            "https://discord", ".com/api/webhooks/", "123456789012345678", "/", "AbCdEfGhIjKl", "MnOpQrStUvWxYz012345"
        ),
        _join(
            "https://hooks.slack", ".com/services/", "T00000000", "/", "B00000000", "/", "XXXXXXXXXXXX", "XXXXXXXXXXXX"
        ),
        _join("xox", "b-", "1234567890-", "1234567890123-", "AbCdEfGhIjKlMnOpQr"),
        _join("gh", "p_", "AbCdEfGhIjKl", "MnOpQrStUvWxYz0123456789"),
        _join("gl", "pat-", "AbCdEfGhIj", "KlMnOpQrSt1234"),
        _join("AK", "IA", "01234567", "89ABCDEF"),
        _join("AI", "za", "SyAbCdEfGhIjKl", "MnOpQrStUvWxYz0123456"),
        _join(
            "eyJhbGci",
            "OiJIUzI1NiJ9",
            ".",
            "eyJzdWIiOiIxMj",
            "M0NTY3ODkwIn0",
            ".",
            "AbCdEfGhIjKl",
            "MnOpQrStUvWxYz012345",
        ),
    ]
    for sample in samples:
        out = _assert_idem("seen " + sample + " end")
        assert sample not in out
        assert out == "seen [REDACTED] end"


def test_sanitizer_sanitizes_before_truncation():
    secret = _join("py", "pi-", "AgEIcHlwaS5vcmc", "TailSecret1234567890")
    raw = "x" * 6000 + " " + secret
    out = _assert_idem(raw, max_len=200)
    assert secret not in out
    assert len(out) <= 200
    assert out.endswith("...[truncated]")

    # Secret straddling the truncation boundary is redacted BEFORE truncation.
    boundary_raw = "x" * 185 + " Bearer " + secret
    out_b = _assert_idem(boundary_raw, max_len=200)
    assert secret not in out_b
    assert "TailSecret" not in out_b
    assert len(out_b) <= 200


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/v1/items?page=1&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://localhost/@alice/post",
        "https://[REDACTED]@example.com/@bob/post",
        "file:///var/data/user/@work/file.txt",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "python3 -u script.py",
        "adb --user 0",
        "am start --user 0 -a moe.shizuku.privileged.api.APPLY_FLEET_PROFILE",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "got Digest [REDACTED] failure",
        "Api-Key [REDACTED] for call",
        "token=[REDACTED] https://example.com",
        "token=[REDACTED] token=[REDACTED]",
        "curl -u [REDACTED] https://example.com",
        "curl --oauth2-bearer=[REDACTED] https://example.com",
        "GET /v1?token=[REDACTED] HTTP/1.1",
        "Digest mismatch for file",
        "Digest format=sha256",
        "node_modules/@types/node",
        "dir/alice@example.com",
        "uppercase [REDACTED]",
        "ab" * 32,
    ],
)
def test_sanitizer_preserves_benign_strings(benign):
    assert _assert_idem(benign) == benign


def test_sanitizer_auth_digest_and_nocolon_api_key_headers() -> None:
    sec = _join("s3cr3t", "Z9xQ7mK2p")

    # Core HTTP Digest auth (comma-sep, full params, space-sep, lowercase, param, smuggled tail)
    out_d1 = _assert_idem(_join("Digest ", 'username="bob", ', 'response="', sec, '"'))
    assert sec not in out_d1 and "bob" not in out_d1
    assert out_d1 == "Digest [REDACTED]"

    out_d2 = _assert_idem(
        _join(
            "error: ",
            "Digest ",
            'username="bob", ',
            'realm="api, v1", ',
            'nonce="n123", ',
            'uri="/v1", ',
            'response="',
            sec,
            '", ',
            'opaque="op9" failed',
        )
    )
    assert sec not in out_d2 and "bob" not in out_d2
    assert out_d2 == "error: Digest [REDACTED] failed"

    out_d3 = _assert_idem(_join("Digest ", 'username="bob" ', 'response="', sec, '"'))
    assert sec not in out_d3
    assert out_d3 == "Digest [REDACTED]"

    out_d4 = _assert_idem(_join("digest ", 'username="bob", ', 'response="', sec, '"'))
    assert sec not in out_d4
    assert out_d4 == "digest [REDACTED]"

    out_d5 = _assert_idem(_join("authorization=", "Digest ", 'username="bob", ', 'response="', sec, '" ok=1'))
    assert sec not in out_d5
    assert out_d5 == "authorization=[REDACTED] ok=1"

    assert _assert_idem(_join("Digest ", "[REDACTED] ", sec)) == "Digest [REDACTED]"
    assert _assert_idem(_join("Digest ", "[[REDACTED]] ", sec)) == "Digest [REDACTED]"

    # No-colon API key header variants (Api-Key, ApiKey, X-API-Key) + smuggled tails
    for hdr in ("Api-Key", "ApiKey", "X-API-Key"):
        out_h = _assert_idem(_join(hdr, " ", sec))
        assert sec not in out_h
        assert out_h == _join(hdr, " [REDACTED]")

        out_h_prose = _assert_idem(_join("err ", hdr, " ", sec, " for call"))
        assert sec not in out_h_prose
        assert out_h_prose == _join("err ", hdr, " [REDACTED] for call")

        out_h_smug = _assert_idem(_join(hdr, " ", "[REDACTED] ", sec))
        assert sec not in out_h_smug
        assert out_h_smug == _join(hdr, " [REDACTED]")

        out_h_dbl = _assert_idem(_join(hdr, " ", "[[REDACTED]] ", sec))
        assert sec not in out_h_dbl
        assert out_h_dbl == _join(hdr, " [REDACTED]")


def test_sanitizer_extra_smuggling_and_slash_bypasses() -> None:
    sec = _join("s3cr3t", "Z9xQ7mK2p")

    # red_smug_at_slash (raw, pct-encoded, bare)
    for raw, exp in [
        (_join("https://", "[REDACTED]@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "[REDACTED]%40/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (
            _join("https%3A%2F%2F", "[REDACTED]%40%2F", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        (
            _join("https%3A%2F%2F", "%5BREDACTED%5D%40%2F", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        (_join("[REDACTED]@/", sec, "@example.com"), "[REDACTED]@example.com"),
    ]:
        out = _assert_idem(raw)
        assert sec not in out
        assert out == exp

    # red_smug_tok_sp & red_smug_tok_sp_uri
    for raw, exp in [
        (_join("token=", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("token=", "[[REDACTED]] ", sec), "token=[REDACTED]"),
        (_join("token=", "[REDACTED] ", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("token%3D", "[REDACTED]%20", sec, "%26ok%3D1"), "token%3D[REDACTED]%26ok%3D1"),
        (_join("token%253D", "[REDACTED]%2520", sec, "%2526ok%253D1"), "token%253D[REDACTED]%2526ok%253D1"),
        (_join("token=", "[REDACTED] ", sec, " https://example.com"), "token=[REDACTED] https://example.com"),
        (
            _join("https://example.com/p?token=", "[REDACTED] ", sec, "&ok=1"),
            "https://example.com/p?token=[REDACTED]&ok=1",
        ),
        (_join("https://", "[REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "user:", "[REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "user:", "[REDACTED] ", sec, "%40example.com/a"), "https://[REDACTED]%40example.com/a"),
        (_join("https://", "[REDACTED] ", sec), "https://[REDACTED]"),
    ]:
        out = _assert_idem(raw)
        assert sec not in out
        assert out == exp

    # dbl_bracket_bearer & bearer_red_smug_tok
    for raw, exp in [
        (_join("Bearer ", "[[REDACTED]] ", sec), "Bearer [REDACTED]"),
        (_join("Basic ", "[[[REDACTED]]] ", sec), "Basic [REDACTED]"),
        (_join("Bearer ", "[REDACTED] ", sec), "Bearer [REDACTED]"),
        (_join("Bearer ", "[REDACTED] ", sec, " for call"), "Bearer [REDACTED] for call"),
    ]:
        out = _assert_idem(raw)
        assert sec not in out
        assert out == exp

    # dbl_slash_red_sp, dbl_slash_red_sp2, eq_dbl_slash_red_sp, eq_dbl_slash_red_sp2
    for raw, exp in [
        (_join("// ", "[REDACTED] ", sec), "// [REDACTED]"),
        (_join("//", "[REDACTED] ", sec), "//[REDACTED]"),
        (_join("next=// ", "[REDACTED] ", sec), "next=// [REDACTED]"),
        (_join("next=//", "[REDACTED] ", sec), "next=//[REDACTED]"),
        (_join("next=//", "[REDACTED]", sec), "next=//[REDACTED]"),
        (_join("token=// ", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("token=//", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("token=// ", "[REDACTED] ", sec, " https://example.com"), "token=[REDACTED] https://example.com"),
        (_join("token=//", "[REDACTED] ", sec, " https://example.com"), "token=[REDACTED] https://example.com"),
    ]:
        out = _assert_idem(raw)
        assert sec not in out
        assert out == exp

    # slash_only_pw_empty & slash_only_pw_bare
    for raw, exp in [
        (_join("https:///", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https:////", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://:/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://:", sec, "/@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://:@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https%3A%2F%2F%2F", sec, "%40example.com/a"), "https%3A%2F%2F[REDACTED]%40example.com/a"),
        (_join("next=///", sec, "@example.com/a"), "next=//[REDACTED]@example.com/a"),
        (_join("https://", sec, "/@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("alice:/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("alice:", sec, "/@example.com"), "[REDACTED]@example.com"),
        (_join(sec, ":/@example.com"), "[REDACTED]@example.com"),
        (_join(":/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join(":", sec, "/@example.com"), "[REDACTED]@example.com"),
        (_join(sec, "/@example.com"), "[REDACTED]@example.com"),
        (_join("https%3A%2F%2F", sec, "%2F%40example.com/a"), "https%3A%2F%2F[REDACTED]%40example.com/a"),
    ]:
        out = _assert_idem(raw)
        assert sec not in out
        assert out == exp

    # at_slash_bare_uri, at_slash_bare_pct_uri, at_slash_bare_raw, enc2 bare userinfo
    for raw, exp in [
        (_join("https://", "alice@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice%40/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice@%2f", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice@/", sec, "%40example.com/a"), "https://[REDACTED]%40example.com/a"),
        (
            _join("https%3A%2F%2F", "alice%40%2F", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        (
            _join("https%253A%252F%252F", "alice%2540%252F", sec, "%2540example.com/a"),
            "https%253A%252F%252F[REDACTED]%2540example.com/a",
        ),
        (_join("alice@/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("alice@/", sec, "@example.com/a"), "[REDACTED]@example.com/a"),
        (_join("db=", "alice@/", sec, "@example.com"), "db=[REDACTED]@example.com"),
        (_join("https%253a%252f%252f", "alice", "%2540example.com"), "https%253a%252f%252f[REDACTED]%2540example.com"),
    ]:
        out = _assert_idem(raw)
        assert sec not in out
        assert out == exp


def test_sanitize_json_strings_sanitizes_keys_and_handles_collisions_deterministically() -> None:
    sec1 = _join("s3cr3t", "KeyOne99")
    sec2 = _join("s3cr3t", "KeyTwo88")

    # Dirty key carrying ANSI escapes and a secret is sanitized along with its value.
    dirty: dict[str, Any] = {
        _join("\x1b[31mAuthorization: ", "Bearer ", sec1): _join("Bearer ", sec1),
    }
    res = mod._sanitize_json_strings(dirty)
    assert res == {"Authorization: [REDACTED]": "Bearer [REDACTED]"}
    assert mod._sanitize_json_strings(res) == res

    # Clean key retains its exact slot regardless of insertion order when a dirty key collides.
    c1 = mod._sanitize_json_strings({"ts": 1000, "\x1b[31mts\x1b[0m": "spoofed"})
    assert c1 == {"ts": 1000, "(2) ts": "spoofed"}
    assert mod._sanitize_json_strings(c1) == c1

    c2 = mod._sanitize_json_strings({"\x1b[31mts\x1b[0m": "spoofed", "ts": 1000})
    assert c2 == {"(2) ts": "spoofed", "ts": 1000}
    assert mod._sanitize_json_strings(c2) == c2

    # Multiple dirty keys collapsing to the same sanitized key disambiguate deterministically & idempotently.
    c3 = mod._sanitize_json_strings(
        {
            _join("Authorization: ", "Bearer ", sec1): "v1",
            _join("Authorization: ", "Bearer ", sec2): "v2",
            "nested": [{_join("\x1b[31mtoken=", sec1): _join("https://", "u:", sec2, "@example.com/a")}],
        }
    )
    assert c3 == {
        "Authorization: [REDACTED]": "v1",
        "(2) Authorization: [REDACTED]": "v2",
        "nested": [{"token=[REDACTED]": "https://[REDACTED]@example.com/a"}],
    }
    assert mod._sanitize_json_strings(c3) == c3

    # Empty sanitized keys also disambiguate deterministically & idempotently.
    c4 = mod._sanitize_json_strings({"\x1b[31m": "a", "\x1b[32m": "b"})
    assert c4 == {"": "a", "(2)": "b"}
    assert mod._sanitize_json_strings(c4) == c4

    # End-to-end read_fleet_result preserves clean integer ts despite ANSI-colliding key.
    payload = json.dumps(
        {
            "\x1b[31mts\x1b[0m": "not-an-int",
            "ts": 1000,
            _join("\x1b[31mAuthorization: ", "Bearer ", sec1): _join("Bearer ", sec1),
        }
    )
    fleet_res = mod.read_fleet_result(_fake_run([("last-apply.json", (0, payload, ""))]), "dev")
    assert fleet_res is not None
    assert fleet_res["ts"] == 1000
    assert fleet_res["(2) ts"] == "not-an-int"
    assert fleet_res["Authorization: [REDACTED]"] == "Bearer [REDACTED]"
    assert all(sec1 not in k and "\x1b" not in k for k in fleet_res)


# --- Explicit O(N) < 0.06s performance benchmarks ---


def _build_on_benchmarks() -> list[tuple[str, str]]:
    return [
        ("50k_cli_u", _join("curl ", "-u " * 16667)),
        ("100k_cli_u", _join("curl ", "-u " * 33334)),
        ("100k_cli_x_u", _join("curl ", "-x " * 33330, "-u ", "a:", "b")),
        ("50k_basic", _join("Basic ", "A" * 50000)),
        ("100k_basic", _join("Basic ", "A" * 100000)),
        ("Basic*8k", "Basic " * 8000),
        ("50k_json_esc", _join('{\\"Authorization\\": \\"', '\\"' * 25000, '\\"}')),
        ("50k_query", "https://example.com/?" + "a=1&" * 12500),
        ("50k_colon", "a:b " * 12500),
        ("colon_dbl_open_50k", "a:b//" * 10000),
        ("50k_red_smug", "token=[REDACTED] " * 2940),
        ("50k_dbl_slash_red", "// [REDACTED] " * 3570),
        ("50k_digest", _join("Digest ", "a=1, " * 10000)),
        ("enc_https_bare_at_50k", _join("https%3A%2F%2F", "a" * 50000, "@example.com")),
        ("enc_https_bare_at_100k", _join("https%3A%2F%2F", "a" * 100000, "@example.com")),
        ("enc_https_bare_at_red_50k", _join("https%3A%2F%2F[REDACTED]", "a" * 50000, "@example.com")),
        ("enc2_https_bare_at_50k", _join("https%253A%252F%252F", "a%2540" * 8333, "example.com")),
        ("enc2_lower_50k", _join("https%253a%252f%252f", "a%2540" * 8333, "example.com")),
        ("https_ats_up_4k", _join("https://", "@" * 4000, "u:", "p", "@example.com")),
        ("https_ats_up_8k", _join("https://", "@" * 8000, "u:", "p", "@example.com")),
        ("http_ats_up_4k", _join("http://", "@" * 4000, "u:", "p", "@example.com")),
        ("http_ats_up_8k", _join("http://", "@" * 8000, "u:", "p", "@example.com")),
        ("https_ats_sp_4k", _join("https://", "a@b ") * 4000),
        ("dbl_bracket_red", "[" * 25000 + "REDACTED" + "]" * 25000),
        ("eq_dbl_open_50k", "next=//" + "a" * 50000),
        ("nested_uri_bomb", _join("https://", "a@") * 5000 + "example.com"),
    ]


@pytest.mark.parametrize(
    "name,payload",
    [pytest.param(name, payload, id=name) for name, payload in _build_on_benchmarks()],
)
def test_sanitizer_linear_time_under_60ms(name, payload):
    t0 = time.perf_counter()
    once = mod._sanitize_diagnostic(payload, max_len=None)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.06, "%s took %.4fs (>= 0.06s)" % (name, elapsed)

    # Verify idempotency (idem=0) on every benchmark case too.
    twice = mod._sanitize_diagnostic(once, max_len=None)
    assert twice == once, "%s failed idempotency" % name
    if name == "dbl_bracket_red":
        assert once == "[REDACTED]"
    if name in ("https_ats_up_4k", "https_ats_up_8k"):
        assert once == "https://[REDACTED]@example.com"
    if name in ("http_ats_up_4k", "http_ats_up_8k"):
        assert once == "http://[REDACTED]@example.com"
    if name == "enc_https_bare_at_red_50k":
        assert once == "https%3A%2F%2F[REDACTED]@example.com"
    if name == "enc2_https_bare_at_50k":
        assert once == "https%253A%252F%252F[REDACTED]%2540example.com"
    if name == "enc2_lower_50k":
        assert once == "https%253a%252f%252f[REDACTED]%2540example.com"
