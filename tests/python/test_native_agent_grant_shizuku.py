"""Unit and adversarial security tests for control/tools/native-agent/grant_shizuku.py."""

from __future__ import annotations

import importlib.util
import runpy
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "control" / "tools" / "native-agent" / "grant_shizuku.py"
LIB_DIR = str(ROOT / "control" / "lib")


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str = "grant_shizuku_test"):
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


grant_shizuku = _load_module("grant_shizuku")


class FakeShell:
    def __init__(
        self,
        target: object = "100.64.0.1:5555",
        *,
        uid: object = "10123",
        granted: object = False,
        sh_result: object = (0, ""),
        restart_result: object = (False, True),
    ) -> None:
        self.target = target
        self._uid = uid
        self._granted = granted
        self._sh_result = sh_result
        self._restart_result = restart_result
        self.calls: list[tuple[str, tuple[object, ...]]] = []

    def app_uid(self, pkg: str) -> object:
        self.calls.append(("app_uid", (pkg,)))
        if isinstance(self._uid, BaseException):
            raise self._uid
        return self._uid

    def is_permission_granted(self, pkg: str, perm: str) -> object:
        self.calls.append(("is_permission_granted", (pkg, perm)))
        if isinstance(self._granted, BaseException):
            raise self._granted
        return self._granted

    def sh(self, cmd: str) -> object:
        self.calls.append(("sh", (cmd,)))
        if isinstance(self._sh_result, BaseException):
            raise self._sh_result
        return self._sh_result

    def restart_shizuku_if_running(self) -> object:
        self.calls.append(("restart_shizuku_if_running", ()))
        if isinstance(self._restart_result, BaseException):
            raise self._restart_result
        return self._restart_result


def test_module_attributes_and_idempotent_sys_path() -> None:
    assert Path(grant_shizuku.REPO) == ROOT
    assert grant_shizuku.DEFAULT_PKG == "org.stayturgid.agent.debug"
    assert grant_shizuku.SHIZUKU_PERM == "moe.shizuku.manager.permission.API_V23"

    before = sys.path.count(LIB_DIR)
    _load_module("grant_shizuku_reload_a")
    _load_module("grant_shizuku_reload_b")
    after = sys.path.count(LIB_DIR)
    assert after == before


def test_happy_paths_and_quoting(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    shell = FakeShell(uid=10234, granted=False, sh_result=(0, ""), restart_result=(True, True))
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: shell)

    rc = grant_shizuku.main(["s24"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Shizuku: allowed org.stayturgid.agent.debug (uid=10234) on 100.64.0.1:5555 (restarted server)" in out
    sh_calls = [c for c in shell.calls if c[0] == "sh"]
    assert sh_calls == [("sh", ("pm grant org.stayturgid.agent.debug moe.shizuku.manager.permission.API_V23",))]

    already = FakeShell(target="usb-serial-1", uid="10123", granted=True)
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: already)
    assert grant_shizuku.main(("s24", "org.stayturgid.agent")) == 0
    assert "already granted on usb-serial-1" in capsys.readouterr().out
    assert not any(c[0] in ("sh", "restart_shizuku_if_running") for c in already.calls)

    no_restart = FakeShell(uid="10123", granted=False, sh_result=(0, ""), restart_result=(False, True))
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: no_restart)
    assert grant_shizuku.main(["s24", "com.example.app_1"]) == 0
    out = capsys.readouterr().out
    assert "(restarted server)" not in out
    assert "allowed com.example.app_1 (uid=10123)" in out


def test_shlex_quotes_permission(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    shell = FakeShell(uid="10123", granted=False, sh_result=(0, ""), restart_result=(False, True))
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _target: shell)
    monkeypatch.setattr(grant_shizuku, "SHIZUKU_PERM", "moe.shizuku.API;id")

    assert grant_shizuku.main(["s24"]) == 0
    _ = capsys.readouterr()
    sh_cmd = [c[1][0] for c in shell.calls if c[0] == "sh"][0]
    assert sh_cmd == "pm grant org.stayturgid.agent.debug 'moe.shizuku.API;id'"


@pytest.mark.parametrize(
    "bad_argv",
    [
        "s24",
        b"s24",
        bytearray(b"s24"),
        memoryview(b"s24"),
        {"target": "s24"},
        123,
        [],
        ["s24", "org.stayturgid.agent", "extra"],
        [None],
        [b"s24"],
        [""],
        [" "],
        ["s24\t1"],
        ["s24\n"],
        ["s24\x00"],
        ["s24\x1b[31m"],
        ["s24\u200b"],
        ["s24\u202e"],
        ["s24\ud800"],
        ["-s24"],
        ["--help"],
        ["s" * 260],
        ["s24", None],
        ["s24", ""],
        ["s24", " "],
        ["s24", "org.stayturgid.agent;id"],
        ["s24", "org.stayturgid.agent$(id)"],
        ["s24", "org.stayturgid.agent`id`"],
        ["s24", "org.stayturgid.agent\n"],
        ["s24", "org.stayturgid.agent\x00"],
        ["s24", "org.stayturgid.agent\u200b"],
        ["s24", "-org.stayturgid.agent"],
        ["s24", "singlelabel"],
        ["s24", "1org.stayturgid.agent"],
        ["s24", "org..agent"],
        ["s24", "org.agent."],
        ["s24", "org.ägent.debug"],
        ["s24", "a." + ("b" * 254)],
    ],
)
def test_invalid_argv_rejected_without_calling_shell(
    bad_argv: object,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    called = False

    def fail_shell(_target: str) -> object:
        nonlocal called
        called = True
        raise AssertionError("PrivShell must not be called for invalid argv")

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", fail_shell)
    assert grant_shizuku.main(bad_argv) == 2
    assert not called
    err = capsys.readouterr().err
    assert err
    assert "\x1b[" not in err
    assert "\u200b" not in err
    assert "\u202e" not in err


def test_invalid_argv_error_sanitizes_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_tok = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: FakeShell())
    assert grant_shizuku.main([_join("-", fake_tok)]) == 2
    err = capsys.readouterr().err
    assert fake_tok not in err
    assert "[REDACTED]" in err


class _BadMapping(Mapping[str, str]):
    def __getitem__(self, key: str) -> str:
        raise KeyError(key)

    def __iter__(self):
        return iter(())

    def __len__(self) -> int:
        return 0


def test_custom_mapping_and_bad_perm_rejected(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert grant_shizuku.main(_BadMapping()) == 2
    assert capsys.readouterr().err
    monkeypatch.setattr(grant_shizuku, "SHIZUKU_PERM", "bad\x00perm")
    assert grant_shizuku.main(["s24"]) == 2
    assert "invalid permission" in capsys.readouterr().err


@pytest.mark.parametrize(
    "exc",
    [
        OSError("io fail"),
        ValueError("bad value"),
        RuntimeError("boom"),
        TypeError("wrong type"),
        subprocess.SubprocessError("sub fail"),
    ],
)
def test_shell_exceptions_handled_and_sanitized(
    exc: Exception,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_tok = _join("gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2")
    typed_exc = type(exc)(_join(str(exc), " ", fake_tok, "\x1b[31m"))

    def init_fail(_target: str) -> object:
        raise typed_exc

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", init_fail)
    assert grant_shizuku.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert fake_tok not in err and "\x1b[" not in err

    for field in ("uid", "granted", "sh_result"):
        kwargs = {field: typed_exc}
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, kw=kwargs: FakeShell(**kw))
        assert grant_shizuku.main(["s24"]) == 1
        err = capsys.readouterr().err
        assert fake_tok not in err and "\x1b[" not in err

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: FakeShell(restart_result=typed_exc))
    assert grant_shizuku.main(["s24"]) == 1
    out = capsys.readouterr().out
    assert "WARN:" in out and fake_tok not in out and "\x1b[" not in out


@pytest.mark.parametrize(
    "bad_uid",
    [None, "", 0, -1, True, False, "0", "-5", "10123\n", "10123\x00", " 10123", "١٢٣", 10**25, 10.5, "notnum"],
)
def test_malformed_uid_rejected(
    bad_uid: object,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: FakeShell(uid=bad_uid))
    assert grant_shizuku.main(["s24"]) == 1
    assert "could not resolve uid" in capsys.readouterr().err


def test_malformed_return_shapes_and_target_sanitization(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_tok = _join("npm_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4")

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: None)
    assert grant_shizuku.main(["s24"]) == 1
    assert "failed to initialize shell" in capsys.readouterr().err

    for bad_granted in (1, 0, "true", None, (True,)):
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, bg=bad_granted: FakeShell(granted=bg))
        assert grant_shizuku.main(["s24"]) == 1
        assert "malformed permission status" in capsys.readouterr().err

    for bad_sh in (None, [0, ""], (0,), (0, "", "x"), (True, ""), ("0", ""), (1, {"k": "v"})):
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, bs=bad_sh: FakeShell(sh_result=bs))
        assert grant_shizuku.main(["s24"]) == 1
        assert "malformed" in capsys.readouterr().err

    monkeypatch.setattr(
        grant_shizuku.dev,
        "PrivShell",
        lambda _t: FakeShell(sh_result=(1, _join("boom ", fake_tok, "\x1b[31m"))),
    )
    assert grant_shizuku.main(["s24"]) == 1
    err = capsys.readouterr().err
    assert fake_tok not in err and "\x1b[" not in err and "[REDACTED]" in err

    for bad_restart in (None, [False, True], (False,), (1, True), (False, "yes"), (True, False)):
        monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t, br=bad_restart: FakeShell(restart_result=br))
        assert grant_shizuku.main(["s24"]) == 1
        assert "WARN:" in capsys.readouterr().out

    class RaisingTargetShell(FakeShell):
        @property
        def target(self) -> object:
            raise RuntimeError(fake_tok)

        @target.setter
        def target(self, _value: object) -> None:
            return

    monkeypatch.setattr(grant_shizuku.dev, "PrivShell", lambda _t: RaisingTargetShell(granted=True))
    assert grant_shizuku.main(["s24"]) == 0
    assert "already granted on s24" in capsys.readouterr().out

    monkeypatch.setattr(
        grant_shizuku.dev,
        "PrivShell",
        lambda _t: FakeShell(target=_join("dev ", fake_tok, "\u202e"), granted=True),
    )
    assert grant_shizuku.main(["s24"]) == 0
    out = capsys.readouterr().out
    assert fake_tok not in out and "\u202e" not in out and "[REDACTED]" in out


def test_keyboard_interrupt_in_main_exits_130(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import stayturgid_device as dev_mod

    def raise_interrupt(_target: str) -> object:
        raise KeyboardInterrupt()

    monkeypatch.setattr(dev_mod, "PrivShell", raise_interrupt)
    monkeypatch.setattr(sys, "argv", [str(MODULE_PATH), "s24"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_path(str(MODULE_PATH), run_name="__main__")
    assert excinfo.value.code == 130
    assert capsys.readouterr().err == "interrupted\n"


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert grant_shizuku._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert grant_shizuku.MAX_DIAG_LEN == diag_redact.DEFAULT_MAX_LEN

    calls: list[tuple[object, int | None, bool]] = []

    def fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(grant_shizuku, "_shared_sanitize_diagnostic", fake_shared)
    assert grant_shizuku.sanitize_diagnostic("hello") == "delegated"
    assert grant_shizuku.sanitize_diagnostic("world", limit=42) == "delegated"
    assert grant_shizuku.sanitize_diagnostic("zero", limit=0) == "delegated"
    assert calls == [
        ("hello", grant_shizuku.MAX_DIAG_LEN, True),
        ("world", 42, True),
        ("zero", 0, True),
    ]


def test_sanitize_diagnostic_limits_and_non_str_coercion() -> None:
    assert grant_shizuku.sanitize_diagnostic("abc", limit=0) == ""
    assert grant_shizuku.sanitize_diagnostic("abc", limit=-5) == ""
    assert grant_shizuku.sanitize_diagnostic("abcdef", limit=3) == "abc"
    assert grant_shizuku.sanitize_diagnostic(None) == ""
    assert grant_shizuku.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert grant_shizuku.sanitize_diagnostic(bytearray(b"line1\nline2")) == "line1 line2"
    assert grant_shizuku.sanitize_diagnostic(memoryview(b"mem\tview")) == "mem view"

    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert grant_shizuku.sanitize_diagnostic(Unprintable()) == "<unprintable>"

    long_msg = _join("a" * 505, _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"))
    trunc = grant_shizuku.sanitize_diagnostic(long_msg)
    assert len(trunc) <= grant_shizuku.MAX_DIAG_LEN
    assert grant_shizuku.sanitize_diagnostic(trunc) == trunc


def test_sanitize_diagnostic_redaction_stripping_and_preservation() -> None:
    sec = _join("S3cr", "3tVal", "9876X")
    hex_mac = _join("0123456789", "abcdef0123", "456789abcd", "ef01234567")
    split_tok = _join("gh", "\x1b[31m", "\u200b", "p_", "1234567890", "abcdefghij", "KLMNOPQRST", "123456")

    cleaned = grant_shizuku.sanitize_diagnostic(_join("err\r\n", split_tok, "\u202e\x1b]0;title\x07"))
    assert "1234567890" not in cleaned
    assert "title" not in cleaned
    assert "\n" not in cleaned and "\r" not in cleaned
    assert "\x1b" not in cleaned and "\u200b" not in cleaned and "\u202e" not in cleaned
    assert "[REDACTED]" in cleaned
    assert grant_shizuku.sanitize_diagnostic(cleaned) == cleaned

    cases = [
        ("gh_tok", _join("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"), "a1B2c3D4e5F6"),
        ("sk_tok", _join("sk-", "proj-", "a1B2c3D4e5F6g7H8i9J0"), "a1B2c3D4e5F6"),
        ("url_userinfo", _join("ht", "tps://alice:", sec, "@example.com/api"), sec),
        ("curl_u", _join("cu", "rl -u alice:", sec, " https://example.com"), sec),
        ("curl_h", _join("cu", 'rl -H "Author', "ization: Bea", "rer ", sec, '"'), sec),
        ("ppk_mac", _join("Private-", "MAC: ", hex_mac), hex_mac),
        ("ppk_hash", _join("Private-", "Hash: ", hex_mac), hex_mac),
    ]
    for name, raw, leak in cases:
        once = grant_shizuku.sanitize_diagnostic(raw)
        assert leak not in once, f"leak:{name}: {once!r}"
        assert "[REDACTED]" in once, f"missing_marker:{name}: {once!r}"
        assert grant_shizuku.sanitize_diagnostic(once) == once, f"idem:{name}: {once!r}"

    preserved = [
        "token expired before refresh",
        "git push -u origin main",
        "Shizuku: allowed org.stayturgid.agent.debug (uid=10123) on 100.64.0.1:5555 (restarted server)",
        "Shizuku: org.stayturgid.agent.debug (uid=10123) already granted on s24",
        "ERROR: pm grant org.stayturgid.agent.debug moe.shizuku.manager.permission.API_V23 failed: SecurityException: nope",
        "https://github.com/frdminc/stayturgid/pull/123",
        "git@github.com:frdminc/stayturgid.git alice@example.com",
    ]
    for text in preserved:
        assert grant_shizuku.sanitize_diagnostic(text) == text


def test_invalid_target_with_superscript_digit_exits_2(capsys):
    rc = grant_shizuku.main(["Private-Lines: ²"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "ValueError" not in err
