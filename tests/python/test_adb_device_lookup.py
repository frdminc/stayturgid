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
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from ansible.errors import AnsibleError

REPO = Path(__file__).resolve().parents[2]
MODULE_PATH = REPO / "ansible_collections/stayturgid/android_common/plugins/lookup/adb_device.py"
DIAG_REDACT_PATH = REPO / "ansible_collections/stayturgid/android_common/plugins/module_utils/diag_redact.py"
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


def test_lookup_module_allows_mdns_collision_suffix_with_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    """Raw ADB mDNS service IDs with collision suffixes (spaces + parens) must pass through."""
    seen_aliases: list[str] = []

    def fake_resolve(alias: str, run_command: Any = None) -> str:
        seen_aliases.append(alias)
        return alias

    monkeypatch.setattr(mod, "device_row", lambda alias: None)
    monkeypatch.setattr(mod, "resolve_adb", fake_resolve)

    lm = mod.LookupModule(loader=None, templar=SimpleNamespace(template=lambda x: x))
    mdns_specs = [
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (12)._adb-tls-connect._tcp.",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp",
        "Pixel 8 (2)._adb-tls-connect._tcp",
    ]
    assert lm.run(mdns_specs) == mdns_specs
    assert seen_aliases == mdns_specs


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
        " adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp ",
        "-adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg  (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg\u00a0(2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2);id._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg $(id)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (0)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (abc)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2) (3)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp\x00",
        "adb-EXAMPLE-SERIAL..STOCK (2)._adb-tls-connect._tcp",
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


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Path(mod._diag_redact_mod.__file__).resolve() == DIAG_REDACT_PATH.resolve()
    assert mod._shared_sanitize_diagnostic is mod._diag_redact_mod.sanitize_diagnostic

    calls: list[tuple[Any, int | None, bool]] = []

    def fake_shared(value: Any, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_shared)

    assert mod._sanitize_diagnostic("raw") == "delegated"
    assert mod._sanitize_error("err\nline") == "delegated"
    assert mod._sanitize_label("lbl\nline") == "delegated"
    assert calls == [
        ("raw", mod._MAX_DIAGNOSTIC_LEN, False),
        ("err\nline", mod._MAX_DIAGNOSTIC_LEN, False),
        ("lbl\nline", mod._MAX_LABEL_LEN, True),
    ]


def test_sanitize_diagnostic_smoke_and_truncation() -> None:
    tag = _join("[", "RED", "ACTED", "]")
    sec = _join("demo", "val", "12")
    raw = _join("\x1b[31m", "c", "url", " -", "u", " alice:", sec, " \x9b32m", "tok", "en=", sec, "\u202e\nline2")
    err_out = _assert_sanitized_and_idempotent(raw, [sec, "\x1b", "\x9b", "\u202e"])
    assert tag in err_out
    assert "\nline2" in err_out

    lbl_out = mod._sanitize_label(raw)
    assert sec not in lbl_out and "\n" not in lbl_out and tag in lbl_out
    assert mod._sanitize_label(lbl_out) == lbl_out

    cli_long = _join("c", "url", " --", "user", " alice:", sec)
    assert sec not in _assert_sanitized_and_idempotent(cli_long, [sec])

    # Atomic [REDACTED] truncation across boundary lengths.
    prefix = "p" * 20
    bounded_raw = _join(prefix, " tok", "en=", sec)
    for max_len in range(20, 42):
        out = mod._sanitize_diagnostic(bounded_raw, max_len=max_len)
        assert len(out) <= max_len
        assert sec not in out
        before_ellipsis = out.rstrip(".")
        for k in range(1, len(tag)):
            assert not before_ellipsis.endswith(tag[:k]), f"split tag at max_len={max_len}: {out!r}"
