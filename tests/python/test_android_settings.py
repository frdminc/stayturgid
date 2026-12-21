"""Hardening and sanitizer tests for stayturgid.android_common.android_settings."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import Any

import pytest

from ansible_collections.stayturgid.android_common.plugins.modules import android_settings as mod


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _run_main_with_args(
    mocker: Any, args: dict[str, Any], cmd_results: list[tuple[str, Any]] | None = None
) -> dict[str, Any]:
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": dict(args)})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode())
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)
    captured: dict[str, Any] = {"warnings": [], "commands": []}

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, str, str]:
        joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        captured["commands"].append(list(cmd) if isinstance(cmd, (list, tuple)) else cmd)
        for needle, result in cmd_results or []:
            if needle in joined:
                if callable(result):
                    return result(cmd)
                return result
        if "pm list packages" in joined:
            return (0, "package:com.tailscale.ipn\n", "")
        if "settings get" in joined:
            return (0, "null", "")
        if "settings put" in joined:
            return (0, "", "")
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
    mocker.patch("ansible.module_utils.basic.AnsibleModule.warn", lambda self, msg: captured["warnings"].append(msg))

    with pytest.raises(SystemExit):
        mod.main()
    return captured


# --- Input & type validation ------------------------------------------------


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        "-s",
        "--help",
        "dev\x00x",
        "dev\x1b[31m",
        "dev\u200b",
        "dev\ud800",
        "dev\u2028",
        "dev\u2029",
        "dev;id",
        "dev$(id)",
        "dev`id`",
        "100.101.1.2:0",
        "100.101.1.2:65536",
        "100.101.1.2:05555",
        "100.101.1.2:abc",
        "100.101.01.2:5555",
        "100.101.1.2:5555:6666",
        _StrSub("R5CX1234ABC"),
        123,
    ],
)
def test_validate_device_rejects_bad_inputs(bad_device: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)
    assert mod.adb_target_kind(bad_device) == "other"


@pytest.mark.parametrize(
    ("device", "expected"),
    [
        ("R5CX1234ABC", "usb"),
        ("emulator-5554", "usb"),
        ("100.101.1.2:5555", "tailnet"),
        ("192.168.1.20:5555", "other"),
        ("[::1]:5555", "other"),
        ("adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp", "other"),
    ],
)
def test_validate_device_and_kind_accept_valid_targets(device: str, expected: str) -> None:
    assert mod._validate_device(device) == device
    assert mod.adb_target_kind(device) == expected


@pytest.mark.parametrize("bad_ns", ["", "secure ", "invalid", "-secure", _StrSub("secure"), True])
def test_validate_namespace_rejects_bad_inputs(bad_ns: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_namespace(bad_ns)


@pytest.mark.parametrize(
    "bad_key",
    ["", "-key", "--user", "a b", "a;id", "a\x00b", "a\x1b[0mb", "a\u202eb", "a\ud801b", "a" * 257, _StrSub("k")],
)
def test_validate_key_rejects_bad_inputs(bad_key: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_key(bad_key)


@pytest.mark.parametrize(
    "bad_val",
    ["x\x00y", "x\x1b]0;t\x07y", "x\u200fy", "x\udfffy", "x\u2028y", "x\u2029y", "x\ny", "x" * 4097, _StrSub("1")],
)
def test_validate_value_rejects_bad_inputs(bad_val: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_value(bad_val)


def test_validate_value_allows_empty_and_negative_numeric() -> None:
    assert mod._validate_value("") == ""
    assert mod._validate_value("-1") == "-1"


@pytest.mark.parametrize(
    "bad_pkg",
    ["", "-com.example", "com", "com.example;id", "com.example x", "com.example\n", _StrSub("com.example.app")],
)
def test_validate_package_rejects_bad_inputs(bad_pkg: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_package(bad_pkg)


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "relative/path",
        "/tmp/../etc",
        "/tmp/..",
        "/..",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\tb",
        "/tmp/\x00bad",
        "/tmp/\x1b[31m",
        "/tmp/\u200b",
        "/tmp/\ud800",
        _StrSub("/tmp/ok"),
    ],
)
def test_validate_home_rejects_invalid(bad_home: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_home(bad_home)


@pytest.mark.parametrize(
    "bad_timeout",
    [True, False, 0, -1, -0.5, float("nan"), float("inf"), float("-inf"), 301.0, "5", _IntSub(5), _FloatSub(5.0)],
)
def test_tcp_reachable_rejects_bad_timeout(bad_timeout: Any) -> None:
    assert mod.tcp_reachable("127.0.0.1", 8022, timeout=bad_timeout) is False


@pytest.mark.parametrize("bad_port", [True, False, 0, -1, 65536, "8022", 8022.0, _IntSub(8022)])
def test_tcp_reachable_rejects_bad_port(bad_port: Any) -> None:
    assert mod.tcp_reachable("127.0.0.1", bad_port, timeout=1) is False


@pytest.mark.parametrize(
    "bad_host", ["", "-flag", "bad;host", "100.101.1.2\n", "100.101.1.2\x00", _StrSub("127.0.0.1")]
)
def test_tcp_reachable_rejects_bad_host(bad_host: Any) -> None:
    assert mod.tcp_reachable(bad_host, 8022, timeout=1) is False


def test_parse_tailnet_ipv4_rejects_leading_zeros_and_recovers_next_line() -> None:
    sample = (
        "1: tun0    inet 100.101.01.2/32 scope global tun0\n"
        "2: tailscale0    inet 100.64.2.3/32 scope global tailscale0\n"
    )
    assert mod._parse_tailnet_ipv4(sample) == "100.64.2.3"


# --- Subprocess, quoting, and main() guards ---------------------------------


def test_ensure_setting_quotes_remote_shell_value() -> None:
    seen: list[list[str]] = []

    def fake_run(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(cmd)
        if any("settings get" in part for part in cmd):
            return (0, "old", "")
        return (0, "", "")

    changed, status = mod.ensure_setting(fake_run, "R5CX1234ABC", "secure", "http_proxy", "a b; $(id) 'q'", False)
    assert (changed, status) == (True, "set")
    put_cmd = seen[-1][-1]
    assert "settings put secure http_proxy 'a b; $(id) '\"'\"'q'\"'\"''" == put_cmd


def test_package_installed_requires_exact_package_match() -> None:
    def fake_run(cmd: list[str]) -> tuple[int, str, str]:
        return (0, "package:com.tailscale.ipn.fake\n", "")

    assert mod._package_installed(fake_run, "R5CX1234ABC", "com.tailscale.ipn") is False

    def fake_run_exact(cmd: list[str]) -> tuple[int, str, str]:
        return (0, "package:com.tailscale.ipn.fake\npackage:com.tailscale.ipn\n", "")

    assert mod._package_installed(fake_run_exact, "R5CX1234ABC", "com.tailscale.ipn") is True


def test_build_subprocess_env_allowlists_and_sanitizes_path() -> None:
    extra_secret_key = _join("AWS_", "SECRET", "_KEY")
    extra_secret_val = _join("fake_", "val_", "12345")
    base = {
        "HOME": "/tmp/test-home",
        "PATH": ".:relative:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "ANDROID_ADB_SERVER_PORT": "5037",
        extra_secret_key: extra_secret_val,
    }
    env = mod._build_subprocess_env(base)
    assert env == {
        "HOME": "/tmp/test-home",
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "ANDROID_ADB_SERVER_PORT": "5037",
    }
    assert extra_secret_key not in env


def test_build_subprocess_env_rejects_bad_adb_port_and_home() -> None:
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"HOME": "rel"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"HOME": "/tmp/h", "ANDROID_ADB_SERVER_PORT": "0"})
    with pytest.raises(ValueError):
        mod._build_subprocess_env({"HOME": "/tmp/h", "LANG": "C\nBAD"})


def test_kill_process_group_guards_pid(mocker: Any) -> None:
    killpg = mocker.patch.object(mod.os, "killpg")
    kill = mocker.patch.object(mod.os, "kill")

    for bad_pid in (None, 0, 1, -10, True, False, _IntSub(5555), "5555"):
        fake_proc: Any = type("P", (), {"pid": bad_pid})()
        mod._kill_process_group(fake_proc, mod.signal.SIGTERM)
    killpg.assert_not_called()
    kill.assert_not_called()

    good_proc: Any = type("P", (), {"pid": 4321})()
    mod._kill_process_group(good_proc, mod.signal.SIGTERM)
    killpg.assert_called_once_with(4321, mod.signal.SIGTERM)


def test_run_subprocess_bounded_exec_timeout_overflow_and_utf8() -> None:
    env = {"HOME": os.path.abspath(os.sep + "tmp"), "PATH": "/usr/bin:/bin"}
    rc, out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import os, sys; sys.stdout.write(os.environ.get('UNLISTED', 'absent'))"],
        timeout=5,
        env={**env, "UNLISTED": "should_drop"},
    )
    assert (rc, out, err) == (0, "absent", "")

    rc, _out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=0.15,
        env=env,
    )
    assert rc == 124
    assert "timed out" in err

    rc, _out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 2048)"],
        timeout=5,
        env=env,
        max_bytes=512,
    )
    assert rc == 125
    assert "exceeded" in err

    rc, _out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"],
        timeout=5,
        env=env,
    )
    assert rc == 1
    assert "UTF-8" in err


def test_run_subprocess_bounded_rejects_bad_executable_and_timeout() -> None:
    env = {"HOME": "/tmp", "PATH": "/usr/bin:/bin"}
    with pytest.raises(ValueError):
        mod._run_subprocess_bounded(["-bad"], timeout=1, env=env)
    with pytest.raises(ValueError):
        mod._run_subprocess_bounded([sys.executable, "-c", "pass"], timeout=True, env=env)
    rc, _out, err = mod._run_subprocess_bounded(["/nonexistent-stayturgid-bin"], timeout=1, env=env)
    assert rc == 127
    assert "not found" in err


def test_main_rejects_bad_home_and_bad_device_before_running_commands(
    mocker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", "relative/home")
    out = _run_main_with_args(
        mocker,
        dict(
            device="R5CX1234ABC",
            connect=False,
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="0")],
        ),
    )
    assert out["failed"] is True
    assert "HOME" in out["msg"]
    assert out["commands"] == []

    monkeypatch.setenv("HOME", "/tmp")
    out = _run_main_with_args(
        mocker,
        dict(
            device="-s",
            connect=False,
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="0")],
        ),
    )
    assert out["failed"] is True
    assert out["commands"] == []


def test_main_sanitizes_setting_error_stderr(mocker: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/tmp")
    tok = _join("glp", "at-", "AbCdEfGhIjKlMnOpQrSt")
    out = _run_main_with_args(
        mocker,
        dict(
            device="R5CX1234ABC",
            connect=False,
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="0")],
        ),
        cmd_results=[("settings put", (1, "", "\x1b[31merr Authorization: Bearer " + tok + "\x1b[0m"))],
    )
    assert out["failed"] is False
    assert tok not in out["results"][0]["status"]
    assert "\x1b" not in out["results"][0]["status"]
    assert "[REDACTED]" in out["results"][0]["status"]


def test_main_sanitizes_post_write_revert_failure(mocker: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/tmp")
    tok = _join("sk_", "live_", "1234567890abcdef1234")
    mocker.patch.object(mod, "tcp_reachable", lambda host, port, timeout=5: False)
    mocker.patch.object(mod, "lockdown_interlock", lambda *a, **k: (True, "verified", "100.101.1.2"))
    mocker.patch.object(mod.time, "sleep", lambda _s: None)
    out = _run_main_with_args(
        mocker,
        dict(
            device="100.101.1.2:5555",
            connect=False,
            require_package="com.tailscale.ipn",
            lockdown_management_host="100.101.1.2",
            settings=[dict(namespace="secure", key="always_on_vpn_lockdown", value="1")],
        ),
        cmd_results=[
            ("ip -4 -o addr show", (0, "27: tun0 inet 100.101.1.2/32 scope global tun0\n", "")),
            ("settings get", (0, "0", "")),
            ("settings put secure always_on_vpn_lockdown 0", (1, "", "offline token=" + tok)),
        ],
    )
    assert out["failed"] is True
    assert tok not in out["msg"]
    assert "[REDACTED]" in out["msg"]
    assert "USB" in out["msg"]


def test_run_subprocess_bounded_uses_start_new_session(mocker: Any) -> None:
    seen: dict[str, Any] = {}
    real_popen = subprocess.Popen

    def spy_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        seen.update(kwargs)
        return real_popen(*args, **kwargs)

    mocker.patch.object(mod.subprocess, "Popen", side_effect=spy_popen)
    rc, out, _err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "print('ok')"],
        timeout=5,
        env={"HOME": "/tmp", "PATH": "/usr/bin:/bin"},
    )
    assert rc == 0
    assert out.strip() == "ok"
    assert seen["shell"] is False
    assert seen["start_new_session"] is True
    assert seen["close_fds"] is True


# --- Day-1 O(N) diagnostic sanitizer ----------------------------------------


def _sanitizer_vectors() -> list[tuple[str, str, str]]:
    """Return (name, raw_input, forbidden_secret_substring) tuples with multi-arg _join."""
    s1 = _join("z9Q", "7mX", "2pK", "8vR", "4nT", "6wL")
    s2 = _join("b4N", "9hF", "3cJ", "7qD", "1yM", "5sP")
    pem_hdr = _join("-----BEG", "IN PRI", "VATE K", "EY-----")
    pem_ftr = _join("-----E", "ND PRI", "VATE K", "EY-----")
    pem_body = _join("MI", "IE", "AbCdEfGh", "12345678")
    xai_tok = _join("xai", "-", "1234567890", "abcdefghij")
    glp_tok = _join("glp", "at-", "1234567890", "abcdefghij")
    ya_tok = _join("ya", "29.", "a0AfH6SM", "1234567890")
    hf_tok = _join("hf", "_", "AbCdEfGhIj", "KlMnOpQrSt")
    npm_tok = _join("np", "m_", "AbCdEfGhIj", "KlMnOpQrSt")
    sk_tok = _join("sk_", "live_", "AbCdEfGhIj", "KlMnOpQrSt")
    slk_url = _join("https://", "hooks", ".slack", ".com/services/", "T000AAA", "/B000BBB", "/", s1)
    gh_tok = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWx")
    gh_pat_tok = _join("git", "hub_pat_", "11ABCDEFG_1234567890abcdef")
    akia_tok = _join("AK", "IA", "IOSFODNN7EXAMPLE")
    asia_tok = _join("AS", "IA", "IOSFODNN7EXAMPLE")
    jwt_tok = _join("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".", s1)
    disc_tok = _join("MTEwMjM0NTY3ODkwMTIzNDU2Nzg5", ".", "G1a2b3", ".", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456")
    hawk_hdr = _join('Authorization: Hawk id="', s1, '", ts="1353832234", nonce="j4h3g2", mac="', s2, '"')
    st_hawk = _join('Hawk id="', s1, '", mac="', s2, '"')
    return [
        ("ansi_ctrl", _join("\x1b[31m\x1b]0;title\x07\x9b2Kerr\u200b\ud800\u2028 token=", s1), s1),
        ("pem_full", _join(pem_hdr, "\n", pem_body, "\n", pem_ftr), pem_body),
        ("pem_trunc", _join(pem_hdr, "\n", pem_body), pem_body),
        ("bearer", _join("Authorization: Bearer ", s1), s1),
        ("basic", _join("Authorization: Basic ", s1), s1),
        ("basic_bare", _join("Basic ", s1), s1),
        ("digest", _join('Digest username="u", response="', s1, '"'), s1),
        ("hawk_hdr", hawk_hdr, s2),
        ("st_hawk", st_hawk, s2),
        ("auth_custom", _join("Authorization: CustomScheme ", s1), s1),
        ("auth_quoted", _join('authorization="Bearer ', s1, '"'), s1),
        ("auth_json_esc", _join('{\\"authorization\\": \\"Bearer ', s1, '\\"}'), s1),
        ("cookie", _join("Cookie: sid=", s1, "; other=", s2), s1),
        ("set_cookie", _join("Set-Cookie: session=", s1, "; HttpOnly"), s1),
        ("x_api_key", _join("X-API-Key: ", s1), s1),
        ("x_auth_token", _join("X-Auth-Token: ", s1), s1),
        ("err_prefix_hdr", _join("HTTP error: Authorization: Bearer ", s1), s1),
        ("multiline_hdr", _join("Authorization: Bearer\n  ", s1, "\nHost: example.com"), s1),
        ("crlf_hdr", _join("Authorization: Bearer\r\n\t", s1, "\r\nHost: example.com"), s1),
        ("bearer_dquote_tok", _join('Bearer "', s1, '"'), s1),
        ("bearer_nl_folded", _join("Bearer\n  ", s1), s1),
        ("q_key", _join("https://example.com/api?key=", s1, "&page=1"), s1),
        ("q_code", _join("https://example.com/cb?code=", s1, "&state=ok"), s1),
        ("q_next_pct1", _join("https://example.com/login?next=%2Fcb%3Ftoken%3D", s1), s1),
        ("q_next_pct2", _join("https://example.com/login?next=%2Fcb%253Ftoken%253D", s1), s1),
        ("bare_q_enc_1", _join("token%3D", s1), s1),
        ("bare_q_acc_pct", _join("access_token%253D", s1), s1),
        ("slash_only_pw", _join("https://alice:/@", "example.com/p"), "alice:/"),
        ("empty_user_slash_pw", _join("https://:/", s1, "@example.com/p"), s1),
        ("slash_in_pw", _join("https://alice:", s1, "/", s2, "@example.com/p"), s2),
        ("at_slash_bare", _join("https://", s1, "@/example.com"), s1),
        ("at_slash_at", _join("https://@/", s1, "@example.com/p"), s1),
        (
            "json_esc_hawk",
            _join('{\\"authorization\\": \\"Hawk id=\\\\\\"', s1, '\\\\\\", mac=\\\\\\"', s2, '\\\\\\"\\"}'),
            s2,
        ),
        ("nested_uri", _join("https://host/https://alice:", s1, "@other/p"), s1),
        ("bare_u_p_host", _join("alice:", s1, "@db.example.com:5432/app"), s1),
        ("uri_proto_rel", _join("//alice:", s1, "@example.com/p"), s1),
        ("enc_uri_pct1", _join("https%3A%2F%2Falice%3A", s1, "%40example.com%2Fp"), s1),
        ("enc_uri_pct2", _join("https%253A%252F%252Falice%253A", s1, "%2540example.com%252Fp"), s1),
        ("matrix_jsess", _join("https://example.com/app;jsessionid=", s1), s1),
        ("bare_pct23", _join("%23access_token%3D", s1), s1),
        ("bare_pct2523", _join("%2523access_token%253D", s1), s1),
        ("eq_dbl_slash_raw", _join("target=//alice:", s1, "@example.com/p"), s1),
        ("eq_dbl_slash_enc", _join("target=%2F%2Falice%3A", s1, "%40example.com%2Fp"), s1),
        ("eq_dbl_slash_pct2", _join("target=%252F%252Falice%253A", s1, "%2540example.com%252Fp"), s1),
        ("eq_dbl_slash_next", _join("next=//alice:", s1, "@example.com/p"), s1),
        ("pfx_xai", _join("bad key ", xai_tok), xai_tok),
        ("pfx_glpat", _join("bad key ", glp_tok), glp_tok),
        ("pfx_ya29", _join("bad key ", ya_tok), ya_tok),
        ("pfx_hf", _join("bad key ", hf_tok), hf_tok),
        ("pfx_npm", _join("bad key ", npm_tok), npm_tok),
        ("pfx_discord", _join("bot ", disc_tok), disc_tok),
        ("st_sk_live", _join("stripe ", sk_tok), sk_tok),
        ("slk_hook_st", _join("hook ", slk_url), s1),
        ("pfx_ghp", _join("tok ", gh_tok), gh_tok),
        ("pfx_gh_pat", _join("tok ", gh_pat_tok), gh_pat_tok),
        ("pfx_akia", _join("aws ", akia_tok), akia_tok),
        ("pfx_asia", _join("aws ", asia_tok), asia_tok),
        ("pfx_jwt", _join("jwt ", jwt_tok), s1),
        ("cli_token_flag", _join("adb --token ", s1, " shell"), s1),
        ("cli_api_key_eq", _join("cli --api-key=", s1), s1),
        ("red_smug_hdr", _join("Authorization: [REDACTED]", s1), s1),
        ("red_smug_bearer", _join("Bearer [REDACTED]", s1), s1),
        ("red_smug_uri", _join("https://[REDACTED]", s1, "@example.com/p"), s1),
        ("red_smug_kv", _join("token=[REDACTED]", s1, "&ok=1"), s1),
        ("dbl_brack_bearer", _join("Bearer [[", s1, "]]"), s1),
        ("dbl_brack_kv", _join("token=[[", s1, "]]"), s1),
        ("uri_bs_slash", _join("https:\\/\\/", "al", "ice", ":", s1, "@example.com\\/path"), s1),
        ("uri_bs_slash_json", _join('{\\"url\\":\\"https:\\/\\/', "al", "ice", ":", s1, '@example.com\\/path\\"}'), s1),
        ("uri_bs_slash_rel", _join("\\/\\/", "al", "ice", ":", s1, "@example.com\\/path"), s1),
        ("uri_bs_slash_dbl", _join("https:\\\\/\\\\/", "al", "ice", ":", s1, "@example.com\\\\/path"), s1),
        ("uri_bs_slash_pw_slash", _join("https:\\/\\/", "al", "ice", ":", s2, "\\/", s1, "@example.com\\/path"), s1),
        ("uri_bs_slash_next", _join("next=https:\\/\\/", "al", "ice", ":", s1, "@example.com\\/path"), s1),
        ("red_smug_dbl_slash", _join("https://[REDACTED]//", s1, "@example.com/p"), s1),
        ("red_smug_dbl_slash_rel", _join("//[REDACTED]//", s1, "@example.com/p"), s1),
        ("red_smug_after_brack", _join("[REDACTED]//", "al", "ice", ":", s1, "@example.com/p"), s1),
        ("red_smug_single_slash", _join("https://[REDACTED]/", s1, "@example.com/p"), s1),
        ("red_smug_at_slash_red", _join("https://[REDACTED]@/", s1, "@example.com/p"), s1),
        ("red_smug_host_dbl", _join("https://example.com//[REDACTED]", s1, "@evil.example/p"), s1),
        ("dbl_slash_red_sp", _join("//[REDACTED] ", s1, "@example.com/p"), s1),
        ("dbl_slash_sp_red_sp", _join("// [REDACTED] ", s1, "@example.com/p"), s1),
        ("dbl_slash_red_pct20", _join("target=%2F%2F[REDACTED]%20", s1, "%40example.com%2Fp"), s1),
        ("dbl_slash_red_pct2520", _join("target=%252F%252F[REDACTED]%2520", s1, "%2540example.com%252Fp"), s1),
        ("https_red_sp", _join("https://[REDACTED] ", s1, "@example.com/p"), s1),
        ("cli_u_pw", _join("cu", "rl", " ", "-u", " ", "al", "ice", ":", s1, " https://example.com"), s1),
        ("cli_u_pw_attached", _join("cu", "rl", " ", "-u", "al", "ice", ":", s1, " https://example.com"), s1),
        ("cli_u_pw_at", _join("cu", "rl", " ", "-u", " ", "al", "ice", ":", "p", "@", s1, " https://example.com"), s1),
        ("cli_u_pw_quoted", _join("cu", "rl", " ", "-u", ' "', "al", "ice", ":", s1, '" https://example.com'), s1),
        ("cli_user_pw", _join("cu", "rl", " ", "--us", "er", " ", "al", "ice", ":", s1, " https://example.com"), s1),
        ("cli_user_pw_eq", _join("cu", "rl", " ", "--us", "er=", "al", "ice", ":", s1, " https://example.com"), s1),
        (
            "cli_proxy_u_pw",
            _join("cu", "rl", " ", "--pro", "xy-us", "er", " ", "al", "ice", ":", s1, " https://example.com"),
            s1,
        ),
        (
            "cli_proxy_u_pw_eq",
            _join("cu", "rl", " ", "--pro", "xy-us", "er=", "al", "ice", ":", s1, " https://example.com"),
            s1,
        ),
        ("cli_proxy_cap_u_pw", _join("cu", "rl", " ", "-U", " ", "al", "ice", ":", s1, " https://example.com"), s1),
        ("uri_q_otp", _join("https://example.com/mfa?otp=", s1, "&ok=1"), s1),
        ("uri_q_otp_enc", _join("https://example.com/mfa%3Fotp%3D", s1, "%26ok%3D1"), s1),
        ("uri_q_auth_code", _join("https://example.com/cb?auth_code=", s1, "&state=ok"), s1),
        ("uri_q_auth_code_hy", _join("https://example.com/cb?auth-code=", s1, "&state=ok"), s1),
        ("uri_q_auth_code_enc", _join("https://example.com/cb%3Fauth_code%3D", s1), s1),
        ("uri_q_hmac", _join("https://example.com/hook?hmac=", s1, "&ts=123"), s1),
        ("uri_q_hmac_enc", _join("https://example.com/hook%3Fhmac%3D", s1), s1),
    ]


def test_sanitizer_redacts_all_vectors_and_is_idempotent() -> None:
    idem_failures: list[str] = []
    for name, raw, secret in _sanitizer_vectors():
        once = mod.sanitize_diagnostic(raw)
        assert secret not in once, f"{name} leaked secret: {once!r}"
        assert "\x1b" not in once and "\r" not in once, f"{name} kept control char: {once!r}"
        twice = mod.sanitize_diagnostic(once)
        if twice != once:
            idem_failures.append(f"{name}: {once!r} != {twice!r}")
    assert idem_failures == []


def test_sanitizer_preserves_benign_strings() -> None:
    benign = [
        ("git_ssh", _join("git@", "github.com:org/repo.git")),
        ("https_clean", "https://example.com/api/v1/items?page=2&sort=asc"),
        ("adb_offline", "error: device offline"),
        ("adb_target_msg", "adb target 100.101.9.9:5555 is not the device's tailnet address 100.101.1.2"),
        ("recovery_msg", "connect it over USB and run adb shell settings put secure always_on_vpn_lockdown 0"),
        ("basic_prose", "basic check failed in mode setup"),
        ("https_profile", "https://medium.com/@alice"),
        ("key_prose", "setting key=always_on_vpn_lockdown already set"),
        ("mailto_clean", "contact mailto:ops@example.com for help"),
    ]
    preserved = sum(1 for _name, sample in benign if mod.sanitize_diagnostic(sample) == sample)
    assert preserved == 9
    extra_benign = [
        "adb shell pm list packages --user 0 com.tailscale.ipn",
        "https://example.com:8080/@alice",
        "https://[REDACTED]@example.com/@alice",
        "https://[REDACTED] ok",
        "// [REDACTED] ok",
        "exit code=0 status=ok",
    ]
    for sample in extra_benign:
        assert mod.sanitize_diagnostic(sample) == sample


def test_sanitizer_strict_linear_performance() -> None:
    pem_prefix = _join("-----BEG", "IN PRI", "VATE K", "EY-----\n")
    stress_vectors = [
        ("https_bare_at_50k", "https://" + ("a" * 50000)),
        ("https_bare_at_100k", "https://" + ("a" * 100000)),
        ("https_ats_50k", "https://" + ("@" * 50000)),
        ("https_ats_100k", "https://" + ("@" * 100000)),
        ("enc_https_bare_at_50k", "https%3A%2F%2F" + ("a" * 50000)),
        ("enc_https_pct40_50k", "https%3A%2F%2F" + ("%40" * 16666)),
        ("enc_https_bare_at_100k", "https%3A%2F%2F" + ("a" * 100000)),
        ("enc2_https_bare_at_100k", "https%253A%252F%252F" + ("a" * 100000)),
        ("https_ats_up_8k", "https://" + ("u:p@" * 2000)),
        ("bs_https_bare_50k", "https:\\/\\/" + ("a" * 50000)),
        ("bs_https_slashes_50k", "https:\\/\\/" + ("\\/" * 25000)),
        ("red_sp_bomb_50k", "https://[REDACTED] " * 2600),
        ("dbl_red_sp_bomb_50k", "//[REDACTED] " * 3800),
        ("cli_u_bomb_50k", "-u " * 16000),
        ("cli_user_bomb_50k", "--user " * 7000),
        ("auth_red_2700", "Authorization: " + ("[REDACTED] " * 270)),
        ("token_eq_x5000", "token=" * 5000),
        ("50k_pem_hdr", pem_prefix + ("A" * 50000)),
        ("50k_query", "?" + ("a=b&" * 12500)),
        ("50k_auth_nl", "Authorization: Bearer" + ("\n" * 50000)),
        ("50k_cookie", "Cookie: " + ("a=b; " * 10000)),
        ("50k_eq", "=" * 50000),
        ("50k_colon_hdr", "a: " * 20000),
        ("nested_uri_bomb", "https://" + ("://a" * 12000)),
    ]
    for name, payload in stress_vectors:
        t0 = time.perf_counter()
        _ = mod.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.08, f"{name} exceeded 0.08s: {elapsed:.4f}s"
