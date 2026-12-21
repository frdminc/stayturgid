"""Unit tests for android_a11y_services module (detection-only, hardened)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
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
        cmd_results=[("settings get", (1, b"", f"offline {_join('X-Api-', 'Key ')} {secret}".encode()))],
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


def test_settings_get_helper_contract() -> None:
    assert mod.settings_get(lambda cmd: (1, "com.foo/.Bar", "err"), "dev") == ""
    assert mod.settings_get(lambda cmd: (0, "com.foo/.Bar\n", ""), "dev") == "com.foo/.Bar"
    with pytest.raises(ValueError):
        mod.settings_get(lambda cmd: (0, "", ""), "dev;id")


def test_sanitizer_ansi_controls_and_keys() -> None:
    _assert_sanitized(
        "\x1b[31mBe" + "\x1b[0marer s3cr3tTok",
        must_hide=("s3cr3tTok", "\x1b"),
    )
    _assert_sanitized(
        "\x1b]0;hiddenTitle\x07ok \x1b]2;hiddenTitle2\x1b\\done",
        must_hide=("hiddenTitle", "hiddenTitle2"),
        must_keep=("ok", "done"),
    )
    _assert_sanitized(
        "\x9b31m" + _join("Bea", "rer ") + "c1Sec\x9b0m \x9d0;hid\x9cok\x85",
        must_hide=("c1Sec", "hid", "\x9b", "\x9d", "\x85"),
        must_keep=("ok",),
    )
    _assert_sanitized(
        "Be\x00ar\x08er ctrlSec\x7f",
        must_hide=("ctrlSec", "\x00", "\x08", "\x7f"),
    )
    pem = _join(
        "-----",
        "BEG",
        "IN OPENSSH PRI",
        "VATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n",
        "-----",
        "E",
        "ND OPENSSH PRI",
        "VATE KEY-----",
    )
    _assert_sanitized("err: " + pem + "\nafter", must_hide=("b3BlbnNzaC1rZXktdjE=",), must_keep=("after",))
    _assert_sanitized(
        _join("-----", "BEG", "IN RSA PRI", "VATE KEY-----\nMIIEpAIBAAKCAQEAsecret"),
        must_hide=("MIIEpAIBAAKCAQEAsecret",),
    )
    ppk = _join(
        "err: Pu",
        "TTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\n",
        "Public-Lines: 1\nAAAAC3NzaC1lZDI1NTE5\nPrivate-Lines: 1\n",
        "AAAAsecretBodyBase64XXXX\nPrivate-MAC: deadbeef01\nok-line",
    )
    _assert_sanitized(ppk, must_hide=("AAAAsecretBodyBase64XXXX", "deadbeef01"), must_keep=("ok-line",))


def test_sanitizer_uri_and_bare_userinfo() -> None:
    _assert_sanitized(
        _join("ht", "tps:", "//", "alice", ":", "pw99", "@", "host.example/p"),
        must_hide=("alice", "pw99"),
        must_keep=("host.example/p",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//", "secAtSlash", "@/path"),
        must_hide=("secAtSlash",),
        must_keep=("/path",),
    )
    _assert_sanitized(_join("ht", "tps:", "//", "@/path"), must_keep=("/path",))
    _assert_sanitized(
        _join("ht", "tps:", "//", "bob", ":/@", "host.example/p"),
        must_hide=("bob",),
        must_keep=("host.example/p",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//", "bob", ":", "///@", "host.example/p"),
        must_hide=("bob",),
        must_keep=("host.example/p",),
    )
    _assert_sanitized(
        _join("ht", "tps%3A%2F%2F", "usr1", "%3A", "pw1", "%40", "host.example%2Fp"),
        must_hide=("usr1", "pw1"),
        must_keep=("host.example%2Fp",),
    )
    _assert_sanitized(
        _join("ht", "tps%253A%252F%252F", "usr2", "%253A", "pw2", "%2540", "host.example%252Fp"),
        must_hide=("usr2", "pw2"),
        must_keep=("host.example%252Fp",),
    )
    _assert_sanitized(
        _join("ht", "tps%3A%2F%2F", "usr1", "%3A%2F%40", "host.example"),
        must_hide=("usr1",),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("ht", "tps%253A%252F%252F", "usr2", "%253A%252F%2540", "host.example"),
        must_hide=("usr2",),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//[RED", "ACTED] smuggledPw@host.example/p"),
        must_hide=("smuggledPw",),
        must_keep=("host.example/p",),
    )
    _assert_sanitized(
        _join("ht", "tps%253A%252F%252F%255BRED", "ACTED%255D%2520smug2%2540host.example"),
        must_hide=("smug2",),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//u:p@ss@host.example/p"),
        must_hide=("u:p", "ss@"),
        must_keep=("host.example/p",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//u:p@[::1]:8443/p"),
        must_hide=("u:p",),
        must_keep=("[::1]:8443/p",),
    )
    _assert_sanitized(
        _join("alice", ":", "pw77", "@", "host.example"),
        must_hide=("alice", "pw77"),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("alice", "%3A", "pw77", "%40", "host.example"),
        must_hide=("alice", "pw77"),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("alice", "%253A", "pw77", "%2540", "host.example"),
        must_hide=("alice", "pw77"),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("alice", ":/@", "host.example"),
        must_hide=("alice",),
        must_keep=("host.example",),
    )
    _assert_sanitized(
        _join("[RED", "ACTED] leakVal@host.example"),
        must_hide=("leakVal",),
        must_keep=("host.example",),
    )


def test_sanitizer_params_headers_cli_tails_webhooks_and_prefixes() -> None:
    _assert_sanitized(_join("a?to", "ken=myTok1&page=2"), must_hide=("myTok1",), must_keep=("page=2",))
    _assert_sanitized(_join("a%3Fto", "ken%3DmyTok2%26page%3D2"), must_hide=("myTok2",), must_keep=("page%3D2",))
    _assert_sanitized(
        _join("a%253Fto", "ken%253DmyTok3%2526page%253D2"),
        must_hide=("myTok3",),
        must_keep=("page%253D2",),
    )
    _assert_sanitized(
        _join("cb?ur", "l=", "ht", "tps:", "//evil.example/priv123&ok=1"),
        must_hide=("priv123",),
        must_keep=("ok=1",),
    )
    _assert_sanitized(
        _join("cb?redi", "rect=", "ht", "tps%3A%2F%2Fevil.example%3Fsec%3Ds99&ok=1"),
        must_hide=("s99",),
        must_keep=("ok=1",),
    )
    _assert_sanitized(_join("<a hr", 'ef="', "ht", "tps:", '//evil.example/secretHref">'), must_hide=("secretHref",))
    _assert_sanitized(
        _join("ht", "tps:", "//api.example/x?k", "ey=myApiKeyVal&v=1"),
        must_hide=("myApiKeyVal",),
        must_keep=("v=1",),
    )
    _assert_sanitized(_join("to", "ken= spacedSecret"), must_hide=("spacedSecret",))
    _assert_sanitized(_join('{"pass', 'word": "jsonSec1", "ok": 1}'), must_hide=("jsonSec1",), must_keep=('"ok": 1',))

    dig = _join(
        "Authori",
        "zation: Di",
        "gest user",
        'name="Mufasa", realm="testrealm@host.example", non',
        'ce="dcd98b", uri="/dir", qop=auth, cnon',
        'ce="0a4f", respo',
        'nse="6629fa", opa',
        'que="5ccc"',
    )
    _assert_sanitized(
        dig,
        must_hide=("Mufasa", "dcd98b", "0a4f", "6629fa", "5ccc"),
        must_keep=("testrealm@host.example", "qop=auth"),
    )
    _assert_sanitized(_join("Bea", "rer eySecValue"), must_hide=("eySecValue",))
    _assert_sanitized(_join("Ba", "sic dXNl", "cjpwYXNz"), must_hide=(_join("dXNl", "cjpwYXNz"),))
    _assert_sanitized(_join("To", "ken abc_123"), must_hide=("abc_123",))
    _assert_sanitized(_join("X-Api-", "Key myNoColonKey"), must_hide=("myNoColonKey",))
    _assert_sanitized(_join("X-Auth-", "Token myNoColonTok"), must_hide=("myNoColonTok",))
    _assert_sanitized(_join("Authori", "zation Bea", "rer rawHdrSec"), must_hide=("rawHdrSec",))
    _assert_sanitized(_join("Coo", "kie: sid=abc; theme=dark"), must_hide=("abc", "dark"))
    _assert_sanitized(_join("Coo", "kie sid=abc123"), must_hide=("abc123",))

    _assert_sanitized(_join("--to", "ken=cliSec1 --verbose"), must_hide=("cliSec1",), must_keep=("--verbose",))
    _assert_sanitized(_join("--to", "ken cliSec2 --help"), must_hide=("cliSec2",), must_keep=("--help",))
    _assert_sanitized(_join("--pass", 'word "my pass"'), must_hide=("my pass",))
    _assert_sanitized(_join("--api-", "key=cliKey3"), must_hide=("cliKey3",))
    _assert_sanitized(
        _join("curl -u ", "alice", ":", "curlPw ", "ht", "tps:", "//example.com"),
        must_hide=("curlPw",),
        must_keep=(_join("ht", "tps:", "//example.com"),),
    )

    _assert_sanitized(_join("to", "ken= [RED", "ACTED] smugA smugB"), must_hide=("smugA", "smugB"))
    _assert_sanitized(_join("// [RED", "ACTED] smugC"), must_hide=("smugC",))
    _assert_sanitized(_join("to", "ken=//[RED", "ACTED] smugD"), must_hide=("smugD",))
    _assert_sanitized(_join("Bea", "rer [[RED", "ACTED]] smugE"), must_hide=("smugE",))
    _assert_sanitized(_join("Bea", "rer [RED", "ACTED] smugF1 smugF2"), must_hide=("smugF1", "smugF2"))

    _assert_sanitized(
        _join("ht", "tps:", "//hooks.", "slack.com/", "services/T00/B00/XXXX"),
        must_hide=("T00/B00/XXXX",),
    )
    _assert_sanitized(
        _join("ht", "tps:", "//dis", "cord.com/api/", "web", "hooks/123456/secretTok"),
        must_hide=("secretTok",),
    )
    _assert_sanitized(_join("gh", "p_", "A" * 36), must_hide=("A" * 36,))
    _assert_sanitized(_join("AK", "IA", "0123456789ABCDEF"), must_hide=("0123456789ABCDEF",))
    _assert_sanitized(_join("AI", "za", "B" * 30), must_hide=("B" * 30,))
    _assert_sanitized(_join("s", "k-", "proj-", "C" * 30), must_hide=("C" * 30,))
    _assert_sanitized(_join("ey", "Jabcde", ".ey", "Jfghij", ".klmno"), must_hide=("abcde", "fghij"))
    _assert_sanitized(_join("ts", "key-", "auth-", "D" * 20), must_hide=("D" * 20,))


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
        _join("Bea", "rer to", "ken missing from request"),
    )
    for text in cases:
        assert mod._sanitize_diagnostic(text) == text


def test_sanitizer_wave2_regressions() -> None:
    sec = "Zz9xQ7mK4pR2vW8nT5yH3jL6bC1dF0g"
    der_rsa = _join("MI", "IEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", "D" * 30)
    der_ec = _join("MI", "GHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg", "E" * 30)
    der_ed = _join("MC", "4CAQAwBQYDK2VwBCIEI", "F" * 40)

    # Core leaks: YAML key-values and DER base64 PKCS#8 keys.
    _assert_sanitized(_join("pass", "word: ", sec), must_hide=(sec,))
    _assert_sanitized(_join("  pass", "word: '", sec, "'"), must_hide=(sec,))
    _assert_sanitized(_join("pass", 'word: "', sec, '"'), must_hide=(sec,))
    _assert_sanitized(_join("pass", "word: [RED", "ACTED] ", sec), must_hide=(sec,))
    _assert_sanitized(_join("auth_", "token: ", sec), must_hide=(sec,))
    _assert_sanitized(_join("signing_", "key: ", sec), must_hide=(sec,))
    _assert_sanitized(_join("k", "ey=", der_rsa), must_hide=(der_rsa,))
    _assert_sanitized(der_rsa, must_hide=(der_rsa,))
    _assert_sanitized(_join("k", "ey=", der_ec), must_hide=(der_ec,))
    _assert_sanitized(_join("k", "ey=", der_ed), must_hide=(der_ed,))
    _assert_sanitized(_join("k", "ey=", sec), must_hide=(sec,))
    _assert_sanitized(_join("k", "ey=", "0123456789abcdef0123456789abcdef"), must_hide=("0123456789abcdef",))

    # All 12 extra leak families (multi-arg _join only).
    uri_cases = (
        _join("ht", "tps:", "//[RED", "ACTED]@/", sec, "@example.com/a"),
        _join("ht", "tps:", "//user:[RED", "ACTED]/", sec, "@example.com/a"),
        _join("ht", "tps:", "//user:[RED", "ACTED] /", sec, "@example.com/a"),
        _join("ht", "tps:", "//[RED", "ACTED]/", sec, "@example.com/a"),
        _join("ht", "tps:", "//[RED", "ACTED]%2F", sec, "@example.com/a"),
        _join("ht", "tps:", "//[RED", "ACTED]%252F", sec, "@example.com/a"),
        _join("ht", "tps%3A%2F%2F%5BRED", "ACTED%5D%2F", sec, "%40example.com%2Fa"),
        _join("ht", "tps:", "//user:/", sec, "@example.com/a"),
        _join("ht", "tps:", "//user:", sec, "/@example.com/a"),
        _join("ht", "tps:", "//user:/", sec, "/@example.com/a"),
        _join("user:/", sec, "@example.com"),
        _join(sec, "://@example.com/a"),
        _join(sec, ":///@example.com/a"),
        _join("ht", "tps:", "//:/", sec, "@example.com/a"),
        _join("ht", "tps:", "//:", sec, "/@example.com/a"),
        _join(":/", sec, "@example.com"),
        _join(":///", sec, "@example.com"),
        _join("://", sec, "@example.com/a"),
        _join("ht", "tps:", "///", sec, "@example.com/a"),
        _join("ht", "tps:", "/////", sec, "@example.com/a"),
        _join("ht", "tps%3A%2F%2F%2F", sec, "%40example.com%2Fa"),
        _join("ht", "tps:", "//@/", sec, "@example.com/a"),
        _join("ht", "tps:", "//u@/", sec, "@example.com/a"),
        _join("ht", "tps:", "//@%2F", sec, "@example.com/a"),
        _join("ht", "tps%3A%2F%2F%40%2F", sec, "%40example.com%2Fa"),
        _join("ht", "tps:", "//%2540%252F", sec, "%2540example.com/a"),
        _join("@/", sec, "@example.com/a"),
        _join("[RED", "ACTED]@/", sec, "@example.com/a"),
        _join("%40%2F", sec, "%40example.com/a"),
        _join("%2540%252F", sec, "%2540example.com/a"),
        _join("[RED", "ACTED]/", sec, "@example.com/a"),
    )
    for case in uri_cases:
        _assert_sanitized(case, must_hide=(sec,), must_keep=("example.com",))

    # No-colon apikey header variants.
    for hdr in ("apikey ", "APIKEY ", "api_key ", "x_api_key "):
        _assert_sanitized(_join(hdr, sec), must_hide=(sec,))

    # Escaped JSON key-values (1x, 2x, single-quoted, inner escaped quote, unclosed).
    _assert_sanitized(_join(r"{\"to", r"ken\": \"", sec, r"\"}"), must_hide=(sec,))
    _assert_sanitized(_join(r"{\"to", r"ken\": \"pre\\\"", sec, r"\"}"), must_hide=(sec,))
    _assert_sanitized(_join(r"{\"to", r"ken\": \"", sec), must_hide=(sec,))
    _assert_sanitized(_join('{\\"to', 'ken\\": \\"', sec, '\\"}'), must_hide=(sec,))
    _assert_sanitized(_join("{\\'to", "ken\\': \\'", sec, "\\'}"), must_hide=(sec,))
    _assert_sanitized(
        _join('{\\"to', 'ken\\": \\"', sec, '\\", \\"status\\": \\"ok\\"}'),
        must_hide=(sec,),
        must_keep=('\\"status\\": \\"ok\\"',),
    )

    # Unicode bidi controls and BOM stripped cleanly.
    _assert_sanitized("\u202ehi\u202d\u2067\u2069\ufeff", must_hide=("\u202e", "\u202d", "\u2067", "\ufeff"))

    # Preservation of benign YAML/key/header/URI prose.
    benign = (
        _join("pass", "word: is required"),
        _join("pass", 'word: ""'),
        "apikey missing from header",
        "key=enabled_accessibility_services",
        "key=com.example.foo",
        "file:///srv/app/@foo",
        "C:/data/alice@example.com",
        _join("ht", "tps:", "//[RED", "ACTED]/path/to/page"),
        '{\\"status\\": \\"ok\\", \\"count\\": 3}',
    )
    for text in benign:
        assert mod._sanitize_diagnostic(text) == text


def test_sanitizer_truncation_is_idempotent_and_hides_tail_secret() -> None:
    out1 = mod._sanitize_diagnostic("a " * 1050 + _join("to", "ken=secret123"))
    out2 = mod._sanitize_diagnostic(out1)
    assert out1 == out2
    assert "secret123" not in out1
    assert out1.endswith("...[truncated]")

    # No space in [cut - 64, cut]: [REDACTED] straddling cut must not be split.
    for offset in range(1, 10):
        prefix = "x" * (2033 - offset)
        text = prefix + mod._REDACTED + "y" * 50
        trunc = mod._sanitize_diagnostic(text, max_len=2048)
        assert mod._sanitize_diagnostic(trunc, max_len=2048) == trunc
        assert len(trunc) <= 2048
        assert trunc.endswith("...[truncated]")
        body = trunc[: -len("...[truncated]")].rstrip()
        assert body == prefix

    # When marker starts at index 0 and straddles cut, omit leading space.
    assert mod._sanitize_diagnostic(mod._REDACTED + "y" * 40, max_len=20) == "...[truncated]"


def test_sanitizer_is_linear_time() -> None:
    size = 100_000
    payloads = (
        "a" * size,
        _join("Bea", "rer ") * (size // 7),
        _join("Bea", "rer [RED", "ACTED] ") * (size // 18),
        _join("ht", "tps:", "//") * (size // 8),
        "%25" * (size // 3),
        "a:" * (size // 2),
        "\x1b]" * (size // 2),
        "\x9d" * size,
        _join("-----", "BEG", "IN ") * (size // 11),
        _join("to", "ken= [RED", "ACTED] ") * (size // 18),
        _join("// [RED", "ACTED] ") * (size // 14),
        _join("ht", "tps:", "//") + "a:" * (size // 2) + "@host",
        _join("to", "ken:") + "[[" * (size // 2),
        _join("to", "ken=") + "[" * size,
        _join(r"{\"to", r"ken\": ") + "\\" * (size // 2),
        _join(r"{\"to", r"ken\": \"a\", ") * 2500,
        _join("ht", "tps:", "//") + "a:/" * (size // 6),
        _join("ht", "tps:", "//") + "/@" * (size // 4),
    )
    for payload in payloads:
        t0 = time.perf_counter()
        mod._sanitize_diagnostic(payload, max_len=None)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.06, f"sanitizer exceeded 0.06s budget: {elapsed:.4f}s"
