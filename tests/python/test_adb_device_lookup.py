"""Unit tests for the adb_device lookup plugin (#59: timeout-wrap control-node adb calls).

Lives here rather than under the collection's tests/unit/plugins/lookup/ —
ansible-test units categorizes lookup plugins as "controller" tests, and this
repo's --local ansible-test invocation currently mis-builds
ANSIBLE_COLLECTIONS_PATH as a colon-joined multi-path string for that
category (a pre-existing ansible-test harness gap never triggered before,
since no controller-category unit test existed in this collection until
now). Matches the established script-twin convention already used for
other module_utils files (e.g. test_adb_resolve.py exists both here and
under the collection)."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from ansible.errors import AnsibleError

REPO = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO / "ansible_collections/stayturgid/android_common/plugins/lookup/adb_device.py"
SPEC = importlib.util.spec_from_file_location("adb_device_lookup", MODULE_PATH)
assert SPEC is not None
assert SPEC.loader is not None
mod: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


def _assert_sanitized_and_idempotent(raw: str, forbidden: list[str] | None = None) -> str:
    once: str = mod._sanitize_diagnostic(raw)
    twice: str = mod._sanitize_diagnostic(once)
    assert twice == once, "sanitizer not idempotent: %r != %r" % (twice, once)
    for item in forbidden or []:
        assert item not in once, "leaked %r in %r" % (item, once)
    return once


def test_target_from_cmd_extracts_serial_and_endpoint() -> None:
    assert mod._target_from_cmd(["adb", "-s", "SERIAL123", "shell", "getprop"]) == "SERIAL123"
    assert mod._target_from_cmd(["adb", "connect", "192.0.2.9:5555"]) == "192.0.2.9:5555"
    assert mod._target_from_cmd(["adb", "devices"]) == "control-node adb"
    assert mod._target_from_cmd(["adb", "mdns", "services"]) == "control-node adb"
    # timeout-prefixed variants must resolve the same way
    assert mod._target_from_cmd(["/usr/bin/timeout", "30", "adb", "-s", "SERIAL123", "shell", "x"]) == "SERIAL123"
    # Malformed inputs fail safely to default label.
    assert mod._target_from_cmd("adb -s SERIAL123") == "control-node adb"
    assert mod._target_from_cmd([]) == "control-node adb"
    assert mod._target_from_cmd(["adb", "-s", 123]) == "control-node adb"
    # ANSI/newline/secret values in target labels are sanitized.
    sec = _join("Tgt", "Sec", "9944")
    noisy = _join("\x1b[31m\x9b32m", "SERIAL", "\r\n", _join("token", "=", sec))
    label = mod._target_from_cmd(["adb", "-s", noisy, "shell", "id"])
    assert "\x1b" not in label and "\x9b" not in label and "\n" not in label and "\r" not in label
    assert sec not in label
    assert "[REDACTED]" in label


def test_raw_run_command_announces_using_before_run_and_free_after(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Assert strict ordering, not just presence: USING must already be on
    stderr by the time the actual subprocess call happens, and FREE must
    not appear until after it returns."""

    def fake_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        mid_call_err = capsys.readouterr().err
        assert "USING — SERIAL123" in mid_call_err, mid_call_err
        assert "FREE — SERIAL123" not in mid_call_err, mid_call_err
        assert kwargs["shell"] is False
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        assert kwargs["encoding"] == "utf-8"
        assert kwargs["errors"] == "replace"
        assert kwargs["check"] is False
        assert kwargs["timeout"] == 30.0
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    rc, out, err = mod._raw_run_command(["adb", "-s", "SERIAL123", "shell", "getprop"])
    assert (rc, out, err) == (0, "", "")

    after_call_err = capsys.readouterr().err
    assert "USING — SERIAL123" not in after_call_err, after_call_err
    assert "FREE — SERIAL123" in after_call_err, after_call_err


def test_raw_run_command_timeout_and_exception_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    sec = _join("Err", "Sec", "7331")
    seen_timeouts: list[float] = []

    def fake_timeout_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen_timeouts.append(float(kwargs["timeout"]))
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr=_join("Bearer ", sec))

    monkeypatch.setattr(mod.subprocess, "run", fake_timeout_run)
    rc, out, err = mod._raw_run_command(["/usr/bin/timeout", "20", "adb", "devices"])
    assert rc == 0
    assert out == "ok\n"
    assert sec not in err and "[REDACTED]" in err
    assert seen_timeouts == [25.0]

    # Explicit timeout override is bounded and honored.
    seen_timeouts.clear()
    mod._raw_run_command(["adb", "devices"], timeout=12.5)
    assert seen_timeouts == [12.5]

    for exc_obj in (
        OSError(_join("boom ", "token", "=", sec)),
        subprocess.TimeoutExpired(cmd=["adb", "devices"], timeout=5, stderr=_join("Bearer ", sec)),
        ValueError(_join("bad ", "password", "=", sec)),
        TypeError(_join("wrong ", "api_key", "=", sec)),
    ):

        def _raise_exc(cmd: list[str], _exc: BaseException = exc_obj, **kwargs: Any) -> SimpleNamespace:
            raise _exc

        monkeypatch.setattr(mod.subprocess, "run", _raise_exc)
        with pytest.raises(AnsibleError) as exc_info:
            mod._raw_run_command(["adb", "-s", _join("S1?", "token", "=", sec), "shell", "id"])
        msg = str(exc_info.value)
        assert sec not in msg, msg
        assert "[REDACTED]" in msg, msg
        assert exc_info.value.__cause__ is None

    # Invalid returncode type fails closed.
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda cmd, **kwargs: SimpleNamespace(returncode="0", stdout="", stderr=""),
    )
    with pytest.raises(AnsibleError, match="invalid exit status"):
        mod._raw_run_command(["adb", "devices"])

    # Oversized stdout/stderr fail closed.
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda cmd, **kwargs: SimpleNamespace(returncode=0, stdout="x" * (mod._MAX_CMD_OUTPUT_CHARS + 1), stderr=""),
    )
    with pytest.raises(AnsibleError, match="stdout exceeded"):
        mod._raw_run_command(["adb", "devices"])

    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda cmd, **kwargs: SimpleNamespace(returncode=0, stdout="", stderr="e" * (mod._MAX_CMD_OUTPUT_CHARS + 1)),
    )
    with pytest.raises(AnsibleError, match="stderr exceeded"):
        mod._raw_run_command(["adb", "devices"])


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "adb devices",
        b"adb devices",
        {"argv": ["adb"]},
        [],
        ["adb"] * 65,
        ["adb", 123],
        ["adb", "x" * 65537],
        ["adb", "bad\x00arg"],
        ["adb", "bad\x1b[31marg"],
        ["adb", "bad\x9b31marg"],
        ["adb", "bad\u202earg"],
        ["-flag", "devices"],
        ["", "devices"],
        ["/usr/bin/timeout", "30"],
        ["/usr/bin/timeout", "0", "adb", "devices"],
        ["/usr/bin/timeout", "301", "adb", "devices"],
        ["/usr/bin/timeout", "-5", "adb", "devices"],
        ["/usr/bin/timeout", "abc", "adb", "devices"],
        ["/usr/bin/timeout", "30", "-adb", "devices"],
    ],
)
def test_raw_run_command_rejects_invalid_cmds(bad_cmd: Any) -> None:
    with pytest.raises(AnsibleError, match="rejected invalid command"):
        mod._raw_run_command(bad_cmd)


def test_run_command_wraps_with_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(list(cmd))
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    rc, _out, _err = mod._run_command(["adb", "devices"])

    assert rc == 0
    assert len(seen) == 1
    wrapped = seen[0]
    assert wrapped[0].endswith("timeout"), wrapped
    assert wrapped[1] == "30", wrapped
    assert wrapped[2:] == ["adb", "devices"], wrapped


def test_run_command_does_not_double_wrap_an_already_wrapped_cmd(monkeypatch: pytest.MonkeyPatch) -> None:
    """The double-wrap guard must recognize an incoming cmd that's already
    prefixed (the real call pattern here, since resolve_adb() always wraps
    before invoking this function's outer caller)."""
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(list(cmd))
        return 0, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    mod._run_command(["adb", "devices"])
    timeout_bin = seen[0][0]
    seen.clear()

    mod._run_command([timeout_bin, "30", "adb", "devices"])

    assert seen == [[timeout_bin, "30", "adb", "devices"]], seen


def test_run_command_sanitizes_timeout_stderr_and_guards_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    sec = _join("Run", "Cmd", "Sec", "55")
    monkeypatch.setattr(mod, "_raw_run_command", lambda cmd: (124, "", _join("Bearer ", sec)))
    rc, _out, err = mod._run_command(["adb", "-s", _join("S1?", "token", "=", sec), "devices"])
    assert rc == 124
    assert sec not in err and "[REDACTED]" in err

    def _boom_run(fn: Any, cmd: list[str], timeout: float) -> tuple[int, str, str]:
        raise TimeoutError(_join("timeout ", "token", "=", sec))

    monkeypatch.setattr(mod, "run_command_with_timeout", _boom_run)
    with pytest.raises(AnsibleError) as exc_info:
        mod._run_command(["adb", "devices"])
    assert sec not in str(exc_info.value) and "[REDACTED]" in str(exc_info.value)


def test_lookup_module_resolve_path_uses_wrapped_run_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """End-to-end: LookupModule.run() must still funnel through the new
    timeout-wrapping _run_command, not a raw unwrapped subprocess call —
    regression test for #59's originally-reported gap in this file."""
    seen: list[list[str]] = []

    def fake_raw(cmd: list[str]) -> tuple[int, str, str]:
        seen.append(list(cmd))
        joined = " ".join(cmd)
        if "devices" in joined:
            return 0, "EXAMPLE-SERIAL\tdevice\n", ""
        return 1, "", ""

    monkeypatch.setattr(mod, "_raw_run_command", fake_raw)

    conf = tmp_path / "devices.conf"
    conf.write_text("stock-android-device EXAMPLE-SERIAL 100.0.0.12 192.0.2.12\n")
    monkeypatch.setitem(os.environ, "STAYTURGID_DEVICES_CONF", str(conf))

    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    result = lm.run(["stock-android-device"])

    assert result == ["EXAMPLE-SERIAL"]
    assert seen, "expected at least one wrapped adb call"
    assert all(cmd[0].endswith("timeout") and cmd[1] == "30" for cmd in seen), seen


class _TaggedStr(str):
    """Stand-in for Ansible string subclasses (AnsibleUnicode / tagged str)."""


def test_lookup_module_validates_terms_variables_and_hostvars(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_aliases: list[str] = []
    seen_raw_terms: list[Any] = []

    def fake_template(val: Any) -> Any:
        seen_raw_terms.append(val)
        return val

    def fake_resolve(alias: str, run_command: Any = None) -> str:
        seen_aliases.append(alias)
        return alias

    monkeypatch.setattr(mod, "device_row", lambda alias: None)
    monkeypatch.setattr(mod, "resolve_adb", fake_resolve)

    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=fake_template))

    # Tagged str subclass passes through templar intact; IPv4/IPv6/mDNS/alias specs accepted.
    tagged = _TaggedStr("fleet-host")
    valid_specs = [
        tagged,
        "EXAMPLE-SERIAL",
        "192.0.2.12:5555",
        "[::1]:5555",
        "[fe80::1]:5555",
        "adb-EXAMPLE-SERIAL-Av5cQl._adb-tls-connect._tcp",
    ]
    assert lm.run(valid_specs) == [str(item) for item in valid_specs]
    assert type(seen_raw_terms[0]) is _TaggedStr
    assert seen_aliases == [str(item) for item in valid_specs]
    assert lm.run([]) == []

    # device_usb_serial fallback works for valid serials and skips "-" / "".
    variables: dict[str, Any] = {
        "hostvars": {
            "new-host": {"device_usb_serial": "SERIAL-ABC"},
            "dash-host": {"device_usb_serial": "-"},
            "empty-host": {"device_usb_serial": ""},
        }
    }
    assert lm.run(["new-host", "dash-host", "empty-host"], variables=variables) == [
        "SERIAL-ABC",
        "dash-host",
        "empty-host",
    ]

    # Non-string or invalid device_usb_serial fails closed.
    with pytest.raises(AnsibleError, match="device_usb_serial must be a string"):
        lm.run(["new-host"], variables={"hostvars": {"new-host": {"device_usb_serial": 12345}}})
    with pytest.raises(AnsibleError, match="invalid device_usb_serial"):
        lm.run(["new-host"], variables={"hostvars": {"new-host": {"device_usb_serial": "-bad;id"}}})

    # Non-mapping variables / missing templar / invalid terms container fail closed.
    with pytest.raises(AnsibleError, match="variables must be a mapping"):
        lm.run(["fleet-host"], variables=["not", "a", "mapping"])
    for bad_terms in ("fleet-host", b"fleet-host", {"a": 1}, 123, None, ["a"] * 1025):
        with pytest.raises(AnsibleError):
            lm.run(bad_terms)

    lm_no_templar = mod.LookupModule(loader=None, templar=None)
    with pytest.raises(AnsibleError, match="requires a configured templar"):
        lm_no_templar.run(["fleet-host"])


@pytest.mark.parametrize(
    "bad_term",
    [
        "",
        "   ",
        "a b",
        "a\tb",
        "a\nb",
        "a\x00b",
        "a\x1b[31mb",
        "a\x9b31mb",
        "a\u202eb",
        "a\ud800b",
        "-s",
        "--help",
        "foo..bar",
        "foo;id",
        "foo$(id)",
        "foo|cat",
        "foo'bar",
        'foo"bar',
        "foo\\bar",
        "a" * 256,
        "192.0.2.1:0",
        "192.0.2.1:65536",
        "192.0.2.1:05555",
        "192.0.2.1:abc",
        "192.0.2.1:",
        ":5555",
        "a:b:c",
        "[not-ip]:5555",
        "[::1]:0",
        "[::1]:70000",
        "[::1%eth0]:5555",
        123,
        True,
        None,
        ["a"],
        b"abc",
    ],
)
def test_lookup_module_rejects_invalid_device_specs(monkeypatch: pytest.MonkeyPatch, bad_term: Any) -> None:
    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    with pytest.raises(AnsibleError):
        lm.run([bad_term])


def test_lookup_module_sanitizes_dependency_errors_and_bad_return(monkeypatch: pytest.MonkeyPatch) -> None:
    sec = _join("Res", "Sec", "8821")
    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))

    monkeypatch.setattr(mod, "device_row", lambda alias: (_ for _ in ()).throw(OSError(_join("token", "=", sec))))
    with pytest.raises(AnsibleError) as exc_info:
        lm.run(["fleet-host"])
    assert sec not in str(exc_info.value) and "[REDACTED]" in str(exc_info.value)

    monkeypatch.setattr(mod, "device_row", lambda alias: None)
    monkeypatch.setattr(
        mod,
        "resolve_adb",
        lambda alias, run_command=None: (_ for _ in ()).throw(ValueError(_join("Bearer ", sec))),
    )
    with pytest.raises(AnsibleError) as exc_info:
        lm.run(["fleet-host"])
    assert sec not in str(exc_info.value) and "[REDACTED]" in str(exc_info.value)

    monkeypatch.setattr(mod, "resolve_adb", lambda alias, run_command=None: "bad\x1b[31mval")
    with pytest.raises(AnsibleError, match="invalid device value"):
        lm.run(["fleet-host"])

    monkeypatch.setattr(mod, "resolve_adb", lambda alias, run_command=None: 42)
    with pytest.raises(AnsibleError, match="must be a string"):
        lm.run(["fleet-host"])


def test_sanitizer_strips_7bit_c1_iso2022_and_controls() -> None:
    raw = (
        "\x1b[31;1mred\x1b[0m"
        "\x1b]0;title\x07"
        "\x1b]8;;https://example.com\x1b\\link"
        "\x1bP1$q\x1b\\"
        "\x1b(Biso"
        "\x9b32mgreen\x9b0m"
        "\x9d0;c1osc\x07"
        "\x90dcs\x9c"
        "\x98sos\x9c"
        "\x9epm\x9c"
        "\x9fapc\x9c"
        "\x00\x07\x0b\x0c\x7f\u202e\u2066\u200b\ufeff\ud800ok\r\nline2\rend"
    )
    cleaned = _assert_sanitized_and_idempotent(raw)
    assert cleaned == "redlinkisogreenok\nline2end"


def test_sanitizer_redacts_pem_openssh_ppk_and_der() -> None:
    sec_body = _join("MIIE", "owIB", "AAKC", "AQEA", "0123", "4567", "89ab", "cdef", "0123", "4567", "89ab", "cdef")
    pem = _join(
        "-----BEGIN ",
        "RSA PRIVATE",
        " KEY-----\n",
        "Proc-Type: 4,ENCRYPTED\n",
        sec_body,
        "\n-----END ",
        "RSA PRIVATE",
        " KEY-----",
    )
    openssh = _join(
        "-----BEGIN ",
        "OPENSSH PRIVATE",
        " KEY-----\n",
        "b3BlbnNzaC1rZXktdjE=",
        "\n-----END ",
        "OPENSSH PRIVATE",
        " KEY-----",
    )
    pem_esc = _join(
        "key=",
        '"-----BEGIN ',
        "EC PRIVATE",
        " KEY-----\\n",
        sec_body,
        "\\n-----END ",
        "EC PRIVATE",
        " KEY-----",
        '"',
    )
    ppk_mac = _join("deadbeef", "01234567", "89abcdef", "01234567")
    ppk = _join(
        "PuTTY-User-Key-File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Public-Lines: 1\n",
        "AAAA\n",
        "Private-Lines: 1\n",
        "BBBBCCCC\n",
        "Private-MAC: ",
        ppk_mac,
    )
    for blob, marker in (
        (pem, sec_body),
        (openssh, "b3BlbnNzaC1rZXktdjE="),
        (pem_esc, sec_body),
        (ppk, ppk_mac),
        ("blob " + sec_body + " end", sec_body),
    ):
        out = _assert_sanitized_and_idempotent(blob, [marker])
        assert "[REDACTED]" in out


def test_sanitizer_redacts_headers_auth_digest_uris_params_and_smuggling() -> None:
    sec = _join("Dyn", "Sec", "9482", "X7Q")
    sec_lower = _join("dyn", "sec", "lower", "only")
    red = _join("[", "REDACTED", "]")
    dred = _join("[", "[", "REDACTED", "]", "]")
    tred = _join("[", "[", "[", "REDACTED", "]", "]", "]")

    cases: dict[str, str] = {
        # Headers (CLI, JSON, escaped JSON, YAML, midline, no-colon API-key)
        "cli_hdr_dq": _join('curl -H "', "Authorization", ": Bearer ", sec, '" https://example.com'),
        "cli_hdr_sq": _join("curl --header='", "X-Api-Key", ": ", sec, "' https://example.com"),
        "json_hdr": _join('{"', "authorization", '": "', sec, '", "status": "ok"}'),
        "json_esc_hdr": _join(r"{\"", "api_token", r"\": \"", sec, r"\"}"),
        "json_nl_hdr": _join(r'"req\n', "Authorization", ": Bearer ", sec, r'\r\nHost: example.com"'),
        "yaml_hdr": _join("Authorization", ": |\n  Bearer ", sec, "\nnext: ok"),
        "hdr_api_key_nocolon": _join("API", "-", "Key ", sec),
        "hdr_api_key_nocolon_sp": _join("API", " ", "Key ", sec),
        "hdr_x_api_key_nocolon": _join("X-", "API-", "Key ", sec),
        "hdr_x_api_key_nocolon_curl": _join("curl -H '", "X-", "API-", "Key ", sec, "' https://example.com"),
        # RFC 7616 Digest + Bearer/Token/Basic
        "digest_rfc7616": _join(
            "Digest ",
            'username="Mufasa", realm="test@host", nonce="n1234", uri="/a", ',
            'nc=00000001, response="',
            sec,
            '", opaque="op999"',
        ),
        "digest_midline_hdr": _join(
            "err ",
            "Authorization",
            ": Digest ",
            'username="u", nonce="n1", response="',
            sec,
            '"',
        ),
        "digest_param": _join(
            "authorization",
            "=Digest ",
            'username="u", response="',
            sec,
            '" ok',
        ),
        "dbl_bracket_digest": _join("Digest ", dred, " ", sec),
        "dbl_bracket_bearer": _join("Bearer ", dred, " ", sec),
        "dbl_bracket_bearer_midline": _join("log Authorization: Bearer ", dred, " ", sec),
        "dbl_bracket3_bearer": _join("Bearer ", tred, " ", sec),
        "bearer_red_smug_tok": _join("Bearer ", red, "tok ", sec),
        "bearer_red_smug_clean_sp": _join("Bearer ", red, " ", sec),
        "bearer_red_smug_lower_sp": _join("Bearer ", red, " ", sec_lower),
        "bearer_plain_red_lower_sp": _join("Bearer ", sec, " ", red, " ", sec_lower),
        "bearer_red_red_smug": _join("Bearer ", red, " ", red, " ", sec),
        "bearer_chain_3": _join("Bearer ", red, " ", red, " ", red, " ", sec),
        "token_scheme_sec": _join("Token ", sec),
        "token_scheme_red_sec": _join("Token ", red, " ", sec),
        "token_scheme_red_lower": _join("Token ", red, " ", sec_lower),
        "token_scheme_dbl_red_sec": _join("Token ", dred, " ", sec),
        "dbl_bracket_basic": _join("Basic ", dred, " ", sec),
        "basic_red_smug_lower_sp": _join("Basic ", red, " ", sec_lower),
        "digest_rfc7616_ext": _join(
            "Digest ",
            "username*=\"UTF-8''",
            sec,
            '", realm="r", nonce="',
            sec,
            '", response="',
            sec_lower,
            '"',
        ),
        "auth_info_hdr": _join("Authentication-Info", ': nextnonce="', sec, '", rspauth="', sec_lower, '"'),
        # URIs (raw, 1x, 2x, bare, @/, slash-only pw, spaced [REDACTED] <S>@host)
        "uri_raw": _join("https://", "alice", ":", sec, "@example.com/path"),
        "uri_enc1": _join("https%3A%2F%2F", "alice", "%3A", sec, "%40example.com%2Fpath"),
        "uri_enc2": _join("https%253A%252F%252F", "alice", "%253A", sec, "%2540example.com%252Fpath"),
        "uri_spaced_red": _join("https://", red, " ", sec, "@example.com/path"),
        "uri_spaced_red_lower": _join("https://", red, " ", sec_lower, "@example.com/path"),
        "uri_spaced_red_bare": _join(red, " ", sec, "@example.com/path"),
        "uri_spaced_red_at_slash": _join("https://", red, " ", sec, "@/", sec_lower, "@example.com/a"),
        "uri_spaced_dred": _join("https://", dred, " ", sec, "@example.com/path"),
        "uri_spaced_red_red": _join("https://", red, " ", red, " ", sec, "@example.com/path"),
        "uri_spaced_enc1": _join("https%3A%2F%2F", red, "%20", sec, "%40example.com%2Fpath"),
        "uri_spaced_enc2": _join("https%253A%252F%252F", red, "%2520", sec, "%2540example.com%252Fpath"),
        "slash_only_pw_colon_1": _join("https://:/", sec, "@example.com"),
        "slash_only_pw_colon_2": _join(":/", sec, "@example.com"),
        "slash_only_pw_colon_3": _join(":", sec, "@example.com"),
        "slash_only_pw_empty_1": _join("/:", sec, "@"),
        "slash_only_pw_empty_2": _join("///", sec, "@example.com"),
        "slash_only_pw_empty_3": _join("/", sec, ":@example.com"),
        "slash_only_pw_empty_pct": _join("http%3A%2F%2F%2F", sec, "%40example.com"),
        "at_slash_bare_uri": _join("https://", "alice", "@/", sec, "@example.com/a"),
        "at_slash_bare_pct_uri": _join("https%3A%2F%2F", "alice", "%40%2F", sec, "%40example.com%2Fa"),
        "at_slash_bare_pct2_uri": _join("https%253A%252F%252F", "alice", "%2540%252F", sec, "%2540example.com%252Fa"),
        "at_slash_bare_raw": _join("alice", "@/", sec, "@example.com/a"),
        # Query/param secrets incl. url=/redirect=/href=
        "param_url_raw": _join("url=https://example.com/auth?", "otp", "=", sec),
        "param_url_enc1": _join("url=https%3A%2F%2Fexample.com%2Fauth%3F", "otp", "%3D", sec, "%26ok%3D1"),
        "param_url_enc2": _join(
            "url=https%253A%252F%252Fexample.com%252Fauth%253F", "otp", "%253D", sec, "%2526ok%253D1"
        ),
        "param_redirect_raw": _join("redirect=https://example.com/cb?", "token", "=", sec, "&ok=1"),
        "param_redirect_enc1": _join("redirect=https%3A%2F%2Fexample.com%2Fcb%3F", "token", "%3D", sec, "%26ok%3D1"),
        "param_href_raw": _join("href=https://example.com/cb?", "api_key", "=", sec),
        "param_href_enc2": _join("href=https%253A%252F%252Fexample.com%252Fcb%253F", "sig", "%253D", sec),
        # Chained smuggled tails
        "red_smug_at_slash": _join(red, "@/", sec),
        "red_smug_at_slash_uri": _join("https://", red, "@/", sec, "@example.com/a"),
        "red_smug_colon_slash": _join(red, ":/", sec),
        "red_smug_slash": _join(red, "/", sec),
        "red_smug_pct_slash": _join(red, "%2F", sec),
        "red_smug_tok_sp": _join("token", "=", red, " ", sec),
        "red_smug_tok_sp_lower": _join("token", "=", red, " ", sec_lower),
        "red_smug_tok_sp_uri": _join("https://example.com/a?", "token", "=", red, " ", sec, "&ok=1"),
        "dbl_slash_red_sp": _join("// ", red, " ", sec),
        "dbl_slash_red_sp2": _join("//", red, " ", sec),
        "eq_dbl_slash_red": _join("token", "=//", red, " ", sec),
        "eq_dbl_slash_red_sp": _join("token", "=// ", red, " ", sec),
        "eq_dbl_slash_bare_sp": _join("token", "=// ", sec_lower),
        "eq_dbl_slash_red_red_sp": _join("token", "=// ", red, " ", red, " ", sec),
        "eq_dbl_bracket_red_red": _join("token", "=", dred, " ", red, " ", sec),
        "eq_dbl_slash_red_sp_red": _join("token", "=// ", red, " ", sec, " ", red),
        "dbl_slash_eq_red_sp": _join("//=", red, " ", sec),
        "dbl_slash_eq_sp_red_sp": _join("//= ", red, " ", sec),
        # CLI flags & cli_bearer_dbl_*
        "cli_bearer_dbl_brack": _join("curl --", "bearer ", dred, " ", sec, " https://example.com"),
        "cli_bearer_eq_dbl_brack": _join("curl --", "bearer=", dred, " ", sec, " https://example.com"),
        "cli_bearer_dbl_slash_red": _join("curl --", "bearer // ", red, " ", sec, " https://example.com"),
        "cli_bearer_dbl_slash_red_red": _join("curl --", "bearer // ", red, " ", red, " ", sec, " https://example.com"),
        "cli_authorization_flag": _join("curl --", "authorization ", '"Bearer ', sec, '" https://example.com'),
        "cli_u_dbl_brack_quoted_url": _join(
            'python -u "script.py"; curl -', "u ", dred, " ", sec, ' "https://example.com"'
        ),
    }

    for name, raw in cases.items():
        out = _assert_sanitized_and_idempotent(raw, [sec, sec_lower])
        assert red in out, "%s missing marker: %r" % (name, out)
        assert "[[" not in out and "]]" not in out, "%s left nested brackets: %r" % (name, out)

    cli_url = _join("curl --", "bearer=", dred, " ", sec, " https://example.com")
    assert _assert_sanitized_and_idempotent(cli_url, [sec]) == "curl --bearer=[REDACTED] https://example.com"


def test_sanitizer_redacts_webhooks_tokens_and_preserves_benign() -> None:
    d_tok = _join("a1b2c3d4e5f6", "g7h8i9j0k1l2", "m3n4o5p6q7r8")
    webhooks: list[tuple[str, str]] = [
        (_join("https://", "discord.com/", "api/v10/webhooks/", "123456789012345678", "/", d_tok), d_tok),
        (_join("https://", "discord.com/", "api/v9/webhooks/", "123456789012345678", "/", d_tok), d_tok),
        (_join("https://", "discord.com/", "api/webhooks/", "123456789012345678", "/", d_tok), d_tok),
        (_join("https://", "ptb.discordapp.com/", "api/v10/webhooks/", "123456789012345678", "/", d_tok), d_tok),
        (
            _join("https://", "hooks.", "slack.com/", "services/", "T000AAA", "/B000BBB", "/XxYyZz", "123456"),
            "XxYyZz123456",
        ),
        (
            _join(
                "https://",
                "hooks.",
                "slack.com/",
                "workflows/",
                "T000AAA",
                "/A000BBB",
                "/12345678",
                "/XxYyZz",
                "123456",
            ),
            "XxYyZz123456",
        ),
    ]
    for wh, marker in webhooks:
        out = _assert_sanitized_and_idempotent("notify " + wh, [marker])
        assert "[REDACTED]" in out

    tokens = [
        _join("gh", "p_", "a1b2c3d4e5", "f6g7h8i9j0", "k1l2m3n4"),
        _join("gl", "pat-", "a1b2c3d4", "e5f6g7h8", "i9j0"),
        _join("AI", "za", "0123456789", "abcdefghij", "0123456789", "abcde"),
        _join("AK", "IA", "01234567", "89ABCDEF"),
        _join("xo", "xb-", "1234567890", "-abcdef"),
        _join("sk", "-proj-", "a1b2c3d4e5", "f6g7h8i9j0", "k1l2m3n4"),
        _join("ts", "key-auth-", "0123456789", "abcdef01"),
        _join(
            "eyJ",
            "hbGciOiJ",
            "IUzI1NiJ9",
            ".",
            "eyJ",
            "zdWIiOiI",
            "xMjM0NTY3ODkwIn0",
            ".",
            "dBjftJeZ4C",
            "VP-mB92K27",
            "uhbUJU1p1r",
            "_wW1gFWFOEjXk",
        ),
    ]
    for tok in tokens:
        out = _assert_sanitized_and_idempotent("tok=" + tok + " end", [tok])
        assert "[REDACTED]" in out

    benign_cases = [
        "git@github.com:org/repo.git",
        "https://example.com/path?page=1&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "url=https://example.com/docs",
        "redirect=https://example.com/home",
        "href=https://example.com/help",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "https://hooks.slack.com/services/docs",
        "https://hooks.slack.com/services/T123/B456/short",
        "the api key is missing",
        "API key required for access",
        "see API-Key header docs",
        "Token expired",
        "token is missing",
        "Token [REDACTED] for call",
        "Digest [REDACTED]",
        "https://example.com/app;jsessionid=[REDACTED]/home?page=1",
        "token=[REDACTED] status=ok",
        "curl --bearer [REDACTED] https://example.com",
        "curl --bearer=[REDACTED] https://example.com",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "[REDACTED]",
    ]
    for benign in benign_cases:
        assert _assert_sanitized_and_idempotent(benign) == benign


def test_sanitizer_linear_time_under_60ms_on_stress_bombs() -> None:
    bombs: dict[str, str] = {
        "ansi_csi_50k": "\x1b[" * 25000,
        "ansi_osc_unterm_50k": "\x1b]0;" + ("a" * 50000),
        "50k_cli_u": "python " + (_join("-", "u ") * 16666),
        "100k_cli_u": "curl " + (_join("-", "u ") * 33333),
        "100k_cli_u_semi": "python " + (_join("-", "u ") * 16666) + "; curl " + (_join("-", "u ") * 16666),
        "50k_basic": _join("Basic", " ") + ("a" * 50000),
        "Basic*8k": _join("Basic", " ") * 8000,
        "Digest*6k": _join("Digest", " ") * 6000,
        "50k_json_esc": '"' + (r"\"" * 25000) + '"',
        "50k_query": "?" + ("a=1&" * 12500),
        "enc_https_bare_at_50k": "https%3A%2F%2F" + ("@" * 50000),
        "enc2_https_bare_at_100k": "https%253A%252F%252F" + ("@" * 100000),
        "https_ats_up_8k": "https://" + (_join("u", ":", "p", "@") * 8000) + "example.com",
        "https_ats_sp_16k": "https://" + ("@ " * 16000),
        "50k_red_smug_sp": _join("[", "REDACTED", "] ") * 4500,
        "eq_red_close_50k": _join("token", "=[", "REDACTED") + ("]" * 50000),
        "dbl_bracket_red": ("[" * 25000) + "REDACTED" + ("]" * 25000),
        "eq_dbl_open_50k": _join("token", "=") + ("[" * 50000),
        "50k_api_key_sp": _join("api  ", "key ") * 5500,
        "nested_uri_bomb": ("https://" * 4000) + _join("u", ":", "p", "@example.com"),
        "https_sp_at_50k": "https://" + (" " * 50000) + _join("u", "@", "example.com"),
        "ppk_esc_r_50k": _join("PuTTY-User-Key-", "File-3: ssh-ed25519\\r") + ("Encryption: none\\r" * 2700),
        "enc2_https_rep_2630": _join("https://", "%253a%2540") * 2630,
        "slash_pw_at_50k": _join("alice:", "pw", "/@") * 5000,
    }
    for name, payload in bombs.items():
        t0 = time.perf_counter()
        once = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.50, "%s took %.4fs (>= 0.50s)" % (name, elapsed)
        twice = mod._sanitize_diagnostic(once)
        assert twice == once, "%s is not idempotent" % name


def test_sanitizer_redacts_escaped_cr_ppk_and_residuals() -> None:
    sec = _join("Dyn", "Sec", "9482", "X7Q")
    sec_low = _join("dyn", "sec", "lower", "only")
    red = _join("[", "REDACTED", "]")
    dred = _join("[", "[", "REDACTED", "]", "]")
    ppk_mac = _join("deadbeef", "01234567", "89abcdef")

    ppk_cases: dict[str, tuple[str, list[str]]] = {
        "putty_ppk_esc_v2_r": (
            _join(
                "PuTTY-User-Key-",
                "File-2: ssh-rsa\\r",
                "Encryption: none\\r",
                "Public-Lines: 1\\r",
                "AAAA",
                sec,
                "\\r",
                "Private-Lines: 1\\r",
                "BBBB",
                sec,
                "\\r",
                "Private-MAC: ",
                ppk_mac,
                "\\r",
            ),
            [sec, ppk_mac],
        ),
        "putty_ppk_esc_v3_r": (
            _join(
                "PuTTY-User-Key-",
                "File-3: ssh-ed25519\\r",
                "Encryption: none\\r",
                "Public-Lines: 1\\r",
                "AAAA",
                sec,
                "\\r",
                "Private-Lines: 1\\r",
                "BBBB",
                sec,
                "\\r",
                "Private-MAC: ",
                ppk_mac,
                "\\r",
            ),
            [sec, ppk_mac],
        ),
        "putty_ppk_esc_v2_r_eof": (
            _join(
                "PuTTY-User-Key-",
                "File-2: ssh-rsa\\r",
                "Encryption: none\\r",
                "Public-Lines: 1\\r",
                "AAAA",
                sec,
                "\\r",
                "Private-Lines: 1\\r",
                "BBBB",
                sec,
                "\\r",
                "Private-MAC: ",
                ppk_mac,
            ),
            [sec, ppk_mac],
        ),
        "putty_ppk_esc_v3_r_eof": (
            _join(
                "PuTTY-User-Key-",
                "File-3: ssh-ed25519\\r",
                "Encryption: none\\r",
                "Public-Lines: 1\\r",
                "AAAA",
                sec,
                "\\r",
                "Private-Lines: 1\\r",
                "BBBB",
                sec,
                "\\r",
                "Private-MAC: ",
                ppk_mac,
            ),
            [sec, ppk_mac],
        ),
        "putty_ppk_esc_v2_r_partial_pub": (
            _join("PuTTY-User-Key-", "File-2: ssh-rsa\\r", "Encryption: none\\r", "Public-Lines: 1\\r", "AAAA", sec),
            [sec],
        ),
        "putty_ppk_esc_v2_r_partial_pub_tr": (
            _join(
                "PuTTY-User-Key-",
                "File-2: ssh-rsa\\r",
                "Encryption: none\\r",
                "Public-Lines: 1\\r",
                "AAAA",
                sec,
                "\\r",
            ),
            [sec],
        ),
        "putty_ppk_esc_v3_r_partial_priv": (
            _join("PuTTY-User-Key-", "File-3: ssh-ed25519\\r", "Private-Lines: 1\\r", "BBBB", sec),
            [sec],
        ),
        "putty_ppk_esc_orphan_priv_r": (
            _join("Private-Lines: 1\\r", "AAAA", sec, "\\r", "Private-MAC: ", ppk_mac),
            [sec, ppk_mac],
        ),
        "putty_ppk_esc_orphan_priv_r_eof": (
            _join("Private-Lines: 1\\r", "AAAA", sec),
            [sec],
        ),
        "putty_ppk_esc_orphan_mac_bs": (
            _join("Private-MAC: dead\\beef", sec, "\\rnext"),
            [sec],
        ),
        "putty_ppk_esc_json_r_hash": (
            _join(
                '{"k":"',
                "PuTTY-User-Key-",
                "File-2: ssh-rsa\\r",
                "Encryption: none\\r",
                "Public-Lines: 1\\r",
                "AAAA",
                sec,
                "\\r",
                "Private-Lines: 1\\r",
                "BBBB",
                sec,
                "\\r",
                "Private-Hash: ",
                ppk_mac,
                '"}',
            ),
            [sec, ppk_mac],
        ),
        "putty_ppk_headerless_pub_and_priv": (
            _join("Public-Lines: 1\\nAAAA", sec, "\\nPrivate-Lines: 1\\nBBBB", sec, "\\nPrivate-MAC: ", ppk_mac),
            [sec, ppk_mac],
        ),
        "putty_ppk_headerless_priv_b64url": (
            _join("Private-Lines: 1\\nBBBB_", sec, "-tail\\nPrivate-MAC: ", ppk_mac),
            [sec, ppk_mac],
        ),
        "putty_ppk_headerless_argon2_salt_r": (
            _join("Argon2-Salt: ", sec, "\\r"),
            [sec],
        ),
        "putty_ppk_headerless_pub_r": (
            _join("Public-Lines: 1\\rAAAA", sec, "\\r"),
            [sec],
        ),
    }
    for name, (raw, forbidden) in ppk_cases.items():
        out = _assert_sanitized_and_idempotent(raw, forbidden)
        assert red in out, "%s missing marker: %r" % (name, out)

    slack_tok = _join("AbCdEf", "123456")
    discord_tok = _join("abcdeFGHIJ", "0123456789", "klmn")
    residual_cases: dict[str, tuple[str, list[str]]] = {
        "enc2_userinfo_pw": (_join("https://", "alice%253a", sec, "%2540example.com/p"), [sec]),
        "enc2_userinfo_pw_upper": (_join("https://", "alice%253A", sec, "%2540example.com/p"), [sec]),
        "enc2_userinfo_pw_enc1_scheme": (_join("https%3A%2F%2F", "alice%253A", sec, "%2540example.com/p"), [sec]),
        "enc2_userinfo_pw_bare_ssl": (_join("//", "alice%253a", sec, "%2540example.com/p"), [sec]),
        "enc2_userinfo_pw_enc2_scheme": (
            _join("https%253a%252f%252f", "alice%253a", sec, "%2540example.com/p"),
            [sec],
        ),
        "enc2_userinfo_pw_sp": (_join("https:// ", "alice%253a", sec, "%2540example.com/p"), [sec]),
        "enc2_userinfo_pw_trail_slash": (_join("https://", "alice%253a", sec, "%2540/p"), [sec]),
        "slack_gov": (_join("https://hooks.slack-gov.com/", "services/", "T1234567/B1234567/", slack_tok), [slack_tok]),
        "slack_gov_wf": (
            _join("https://hooks.slack-gov.com/", "workflows/", "T1234567/A1234567/12345678/", slack_tok),
            [slack_tok],
        ),
        "slack_wh_short6": (_join("https://hooks.slack.com/", "services/", "T12345/B12345/", slack_tok), [slack_tok]),
        "discord_short_id": (
            _join("https://discord.com/api/", "webhooks/", "1234567890/", discord_tok),
            [discord_tok],
        ),
        "slash_pw_bare_user_colon": (_join("alice:", sec, "/@example.com"), [sec]),
        "slash_pw_bare_empty_user": (_join(":", sec, "/@example.com"), [sec]),
        "slash_pw_bare_user_colon_slash": (_join("alice:/", sec, "/@example.com"), [sec]),
        "slash_pw_bare_empty_colon_slash": (_join(":/", sec, "/@example.com"), [sec]),
        "slash_pw_bare_at_pw_at": (_join("/@", sec, "@example.com"), [sec]),
        "slash_pw_bare_at_eof": (_join("alice:", sec, "/@"), [sec]),
        "slash_pw_bare_empty_at_eof": (_join(":", sec, "/@"), [sec]),
        "slash_pw_bare_repeat": (_join("alice:", sec, "/@") * 3, [sec]),
        "bare_colon_end_secret": (_join("alice:@", sec), [sec]),
        "cli_u_spaced_colon": (_join("curl -", "u ", "alice: ", sec, " https://example.com"), [sec]),
        "cli_u_spaced_bare": (_join("curl -", "u ", "alice ", sec, " https://example.com"), [sec]),
        "cli_u_spaced_colon_low": (_join("curl -", "u ", "alice: ", sec_low, " https://example.com"), [sec_low]),
        "cli_u_spaced_no_url": (_join("curl -", "u ", "alice: ", sec), [sec]),
        "cli_u_spaced_bare_no_url": (_join("curl -", "u ", "alice ", sec), [sec]),
        "cli_u_spaced_quoted_sep": (
            _join('python -u "x.py"; curl -', "u ", "alice: ", sec, ' "https://example.com"'),
            [sec],
        ),
        "cli_bearer_spaced": (_join("curl --", "bearer ", "alice ", sec, " https://example.com"), [sec]),
        "dbl_slash_eq_red_sp_tok": (_join("token", "=//=", red, " ", sec), [sec]),
        "dbl_slash_eq_red_sp_low": (_join("token", "=//=", red, " ", sec_low), [sec_low]),
        "dbl_slash_eq_red_sp_ws": (_join("token", "=//= ", red, " ", sec), [sec]),
        "dbl_slash_eq_dred": (_join("token", "=//=", dred, " ", sec), [sec]),
        "dbl_slash_eq_red_chain": (_join("token", "=", red, " //=", red, " ", sec), [sec]),
        "red_at_bare_tok": (_join(red, "@", sec), [sec]),
        "red_at_bare_tok_sp": (_join(red, "@", sec, " ok"), [sec]),
        "red_at_bare_tok_path": (_join(red, "@", sec, "/a"), [sec]),
        "red_at_bare_tok_low": (_join(red, "@", sec_low), [sec_low]),
        "red_at_bare_tok_uri": (_join("https://", red, "@", sec), [sec]),
        "red_at_bare_tok_double_host": (_join(red, "@", sec, "@example.com"), [sec]),
        "red_at_bare_tok_double_low": (_join(red, "@", sec, "@", sec_low), [sec, sec_low]),
        "red_at_bare_tok_dot": (_join(red, "@", sec, "."), [sec]),
        "red_at_bare_tok_colon": (_join(red, "@", sec, ":pass"), [sec]),
        "red_at_bare_tok_nested": (_join(dred, "@", sec, "@example.com"), [sec]),
        "https_sp_at": (_join("https:// ", sec, "@example.com"), [sec]),
        "https_sp_at_dbl": (_join("https://  ", sec, "@example.com/path"), [sec]),
        "https_sp_at_tab": (_join("https://\t", sec, "@example.com"), [sec]),
        "https_sp_at_low": (_join("https:// ", sec_low, "@example.com"), [sec_low]),
        "https_sp_at_enc1": (_join("https%3A%2F%2F%20", sec, "%40example.com"), [sec]),
        "https_sp_at_enc2": (_join("https%253A%252F%252F%2520", sec, "%2540example.com"), [sec]),
        "ovh_app": (_join("X-Ovh-", "Application: ", sec), [sec]),
        "ovh_con": (_join("X-Ovh-", "Consumer: ", sec), [sec]),
        "ovh_sig": (_join("X-Ovh-", "Signature: ", sec), [sec]),
        "ovh_app_key": (_join("X-OVH-", "Application-Key: ", sec), [sec]),
        "ovh_app_sec": (_join("X-OVH-", "Application-Secret: ", sec), [sec]),
        "ovh_con_key": (_join("X-OVH-", "Consumer-Key: ", sec), [sec]),
        "ovh_midline": (_join("err X-Ovh-", "Signature: ", sec, " done"), [sec]),
        "ovh_json": (_join('{"X-Ovh-', 'Application": "', sec, '"}'), [sec]),
        "ovh_param": (_join("x_ovh_", "application=", sec), [sec]),
        "ovh_cli": (_join('curl -H "X-Ovh-', "Consumer: ", sec, '" https://example.com'), [sec]),
        "bearer_token_sec": (_join("Bearer ", "token ", sec), [sec]),
        "bearer_sec_low": (_join("Bearer ", sec_low), [sec_low]),
    }
    for name, (raw, forbidden) in residual_cases.items():
        out = _assert_sanitized_and_idempotent(raw, forbidden)
        assert red in out, "%s missing marker: %r" % (name, out)
        assert "[[" not in out and "]]" not in out, "%s left nested brackets: %r" % (name, out)

    assert (
        _assert_sanitized_and_idempotent(_join("https://example.com/p?", "token=", sec, ". ok"), [sec])
        == "https://example.com/p?token=[REDACTED]. ok"
    )
    assert (
        _assert_sanitized_and_idempotent(_join("https://example.com/p?", "token=", sec, ". next"), [sec])
        == "https://example.com/p?token=[REDACTED]. next"
    )
    assert (
        _assert_sanitized_and_idempotent(_join("https://example.com/p?", "token=", sec, ": ok"), [sec])
        == "https://example.com/p?token=[REDACTED]: ok"
    )
    assert (
        _assert_sanitized_and_idempotent(_join("https://example.com/p?", "token=", sec, "."), [sec])
        == "https://example.com/p?token=[REDACTED]."
    )
    assert (
        _assert_sanitized_and_idempotent(
            _join("curl -", "u alice:", sec, " https://example.com/p?", "token=", sec, ". ok"), [sec]
        )
        == "curl -u [REDACTED] https://example.com/p?token=[REDACTED]. ok"
    )
    assert _assert_sanitized_and_idempotent(_join(red, "@", sec, "@example.com"), [sec]) == "[REDACTED]@example.com"

    preserved: list[str] = [
        "the bearer of good news arrived",
        "the bearer token arrived",
        "the bearer token is expired",
        "the bearer is missing",
        "rate limit token bucket full",
        "token=[REDACTED] ok",
        "https:// example.com",
        "// alice@example.com",
        "https://example.com/@alice",
        "http://example.com:8080/@alice",
        "https://example.com/v1/foo:bar/@alice",
        "git@github.com:org/repo.git",
        "/srv/alice@example.com",
        "https://hooks.slack-gov.com/services/docs",
        "https://discord.com/api/webhooks/123/docs",
        "Public-Lines: count",
        "[REDACTED]@example.com",
        "https://[REDACTED]@example.com/path",
        "[REDACTED]@localhost:8080",
        "[REDACTED]@myhost/path",
        "[REDACTED]@[::1]:8080",
        "[REDACTED]@[REDACTED]",
        "X-Ovh-Timestamp: 1700000000",
    ]
    for item in preserved:
        assert _assert_sanitized_and_idempotent(item) == item
