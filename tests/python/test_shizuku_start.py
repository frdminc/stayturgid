"""Hardening, validation, JSON, file-I/O, and diag_redact delegation tests for shizuku_start."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ansible_collections.stayturgid.android_common.plugins.modules import shizuku_start as mod

_DIAG_REDACT_PATH = (
    Path(__file__).resolve().parents[2]
    / "ansible_collections"
    / "stayturgid"
    / "android_common"
    / "plugins"
    / "module_utils"
    / "diag_redact.py"
)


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
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp.",
        "Pixel 8 (2)._adb-tls-connect._tcp",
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
        "Pixel 8 (0)._adb-tls-connect._tcp",
        "Pixel  8 (2)._adb-tls-connect._tcp",
        "Pixel 8 (2)._http._tcp",
        "Pixel 8",
        "-adb-SER123 (2)._adb-tls-connect._tcp",
        "adb..SER123 (2)._adb-tls-connect._tcp",
        "adb-SER123 (2)._adb-tls-connect._tcp;id",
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
            with open(pushed, "rb") as f:
                observed["content"] = f.read()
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


# --- Diagnostic sanitizer delegation (shared stayturgid.android_common.diag_redact) ---


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch) -> None:
    assert Path(mod._shared_sanitize_diagnostic.__code__.co_filename).resolve() == _DIAG_REDACT_PATH.resolve()

    calls: list[tuple[object, int | None, bool]] = []

    def spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated:" + str(value)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod._sanitize_diagnostic("hello", max_len=77) == "delegated:hello"
    assert mod._sanitize_diagnostic("world", single_line=False) == "delegated:world"
    assert mod._sanitize_diagnostic("default") == "delegated:default"
    assert calls == [
        ("hello", 77, True),
        ("world", mod.MAX_DIAGNOSTIC_LEN, False),
        ("default", mod.MAX_DIAGNOSTIC_LEN, True),
    ]


def test_sanitize_diagnostic_integration_smoke() -> None:
    class _Boom:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    tok = _join("gh", "p_", "a" * 20)
    sec = "aaaa1111"
    scheme = _join("ht", "tps://")

    assert mod._sanitize_diagnostic(None) == ""
    assert mod._sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod._sanitize_diagnostic(_Boom()) == "<unprintable>"
    assert mod._sanitize_diagnostic("line1\nline2") == "line1 line2"
    assert mod._sanitize_diagnostic("line1\nline2", single_line=False) == "line1\nline2"

    for sample, needle in [
        ("\x1b[31mred\x1b[0m \u202eok", None),
        ("err " + tok, tok),
        (_join(scheme, "alice", ":", sec, "@example.com/a"), sec),
        (_join("cu", "rl ", "-u ", "alice:", sec, " ", scheme, "example.com"), sec),
        (_join("cu", "rl ", "--user=", "alice:", sec, " ", scheme, "example.com"), sec),
    ]:
        once = mod._sanitize_diagnostic(sample)
        assert mod._sanitize_diagnostic(once) == once
        assert "\x1b" not in once
        assert "\u202e" not in once
        if needle is not None:
            assert needle not in once
            assert "[REDACTED]" in once

    # Redact before truncation and preserve [REDACTED] atomically.
    tail_tok = _join("py", "pi-", "AgEIcHlwaS5vcmc", "TailSecret1234567890")
    out_tail = mod._sanitize_diagnostic("x" * 6000 + " " + tail_tok, max_len=200)
    assert tail_tok not in out_tail
    assert len(out_tail) <= 200

    # Preserve valid Android identifiers and colon-separated structured text.
    for benign in (
        "package:moe.shizuku.privileged.api",
        "100.65.230.108:5555",
        "[fd00::1]:5555",
        "aa:bb:cc:dd:ee:ff",
        "2026-12-27 13:25:01 failed: status=4",
        "fleet-apply-report.v1",
        "13.6.0.r1234.abcdef",
        "ab" * 32,
        "adb --user 0",
        "python -u script.py",
        "error using Bearer [REDACTED] for call",
    ):
        assert mod._sanitize_diagnostic(benign) == benign


def test_sanitize_json_strings_sanitizes_keys_and_handles_collisions_deterministically() -> None:
    sec1 = _join("s3cr3t", "KeyOne99")
    sec2 = _join("s3cr3t", "KeyTwo88")

    # Dirty key carrying ANSI escapes and a secret is sanitized along with its value.
    dirty: dict[str, Any] = {
        _join("\x1b[31mAuthorization: ", "Bearer ", sec1): _join("Bearer ", sec1),
    }
    res = mod._sanitize_json_strings(dirty)
    assert res == {"Authorization: Bearer [REDACTED]": "Bearer [REDACTED]"}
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
        "Authorization: Bearer [REDACTED]": "v1",
        "(2) Authorization: Bearer [REDACTED]": "v2",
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
    assert fleet_res["Authorization: Bearer [REDACTED]"] == "Bearer [REDACTED]"
    assert all(sec1 not in k and "\x1b" not in k for k in fleet_res)
