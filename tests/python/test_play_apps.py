"""Unit tests for hardened play_apps.py."""

from __future__ import annotations

import errno
import io
import json
import os
import signal
import stat
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

from ansible_collections.stayturgid.play.plugins.modules import play_apps as mod  # noqa: E402

_DIAG_REDACT_PATH = (
    REPO_ROOT / "ansible_collections" / "stayturgid" / "android_common" / "plugins" / "module_utils" / "diag_redact.py"
)


def _join(*parts: str) -> str:
    return "".join(parts)


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _run_module(mocker: Any, args: dict[str, Any], cmd_results: list[tuple[str, tuple[int, str, str]]] | None = None):
    payload = dict(args)
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": payload})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    commands: list[list[str]] = []
    captured: dict[str, Any] = {}

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> tuple[int, str, str]:
        cmd_list = list(cmd) if isinstance(cmd, (list, tuple)) else [str(cmd)]
        commands.append(cmd_list)
        joined = " ".join(cmd_list)
        for needle, result in cmd_results or []:
            if needle in joined:
                return result
        if "adb connect" in joined:
            return (0, "connected", "")
        if " shell true" in joined:
            return (0, "", "")
        if "pm list packages" in joined:
            return (0, "", "")
        if "install -r" in joined or "install-multiple" in joined:
            return (0, "Success", "")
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

    with pytest.raises(SystemExit):
        mod.main()
    return captured, commands


# ---------------------------------------------------------------------------
# Diagnostic sanitizer delegation (shared stayturgid.android_common.diag_redact)
# ---------------------------------------------------------------------------


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Path(mod._shared_sanitize_diagnostic.__code__.co_filename).resolve() == _DIAG_REDACT_PATH.resolve()

    calls: list[tuple[object, int | None, bool]] = []

    def spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated:" + str(value)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", spy)
    assert mod.sanitize_diagnostic("hello", max_len=77) == "delegated:hello"
    assert mod.sanitize_diagnostic("world", single_line=True) == "delegated:world"
    assert mod.sanitize_diagnostic("default") == "delegated:default"
    assert calls == [
        ("hello", 77, False),
        ("world", None, True),
        ("default", None, False),
    ]


def test_sanitize_diagnostic_integration_smoke() -> None:
    class _Boom:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    tok = _join("gh", "p_", "a" * 20)
    ap_tok = _join("Zz", "91", "Ab", "Cd", "Ef", "23")
    sec = "aaaa1111"
    scheme = _join("ht", "tps://")

    assert mod.sanitize_diagnostic(None) == ""
    assert mod.sanitize_diagnostic(b"ok\xff") == "ok\ufffd"
    assert mod.sanitize_diagnostic(_Boom()) == "<unprintable>"
    assert mod.sanitize_diagnostic("line1\nline2") == "line1\nline2"
    assert mod.sanitize_diagnostic("line1\nline2", single_line=True) == "line1 line2"

    released = memoryview(b"abc")
    released.release()
    assert mod.sanitize_diagnostic(released) == "<unprintable>"

    for sample, needle in [
        ("\x1b[31mred\x1b[0m \u202eok", None),
        ("err " + tok, tok),
        (_join(scheme, "alice", ":", sec, "@example.com/a"), sec),
        (_join("Authorization: ", "Bear", "er ", sec), sec),
        (_join("apkeep -a com.foo.app -t ", ap_tok), ap_tok),
        (_join("apkeep --auth-", "token ", ap_tok), ap_tok),
        (_join("apkeep --oauth-", "token=", ap_tok), ap_tok),
    ]:
        once = mod.sanitize_diagnostic(sample)
        assert mod.sanitize_diagnostic(once) == once
        assert "\x1b" not in once
        assert "\u202e" not in once
        if needle is not None:
            assert needle not in once
            assert "[REDACTED]" in once

    # Preserve benign identifiers and multiline package output.
    for benign in (
        "package:com.example.one\npackage:com.example.two",
        "git@github.com:org/repo.git",
        "https://example.com/path?page=1&sort=asc",
        "adb -s dev install -r --user 0 /tmp/a.apk",
        "exit code=0 status=ok",
    ):
        assert mod.sanitize_diagnostic(benign) == benign


def test_sanitize_diagnostic_withholds_oversized_without_pre_redaction_slicing() -> None:
    sec = _join("Secret", "Pass", "12345")
    pad = "a" * (mod.MAX_OUTPUT_BYTES - 10)
    oversized_str = _join(pad, " https://alice:", sec, "@example.com/p")
    oversized_bytes = oversized_str.encode("utf-8")

    for payload in (
        oversized_str,
        oversized_bytes,
        bytearray(oversized_bytes),
        memoryview(oversized_bytes),
    ):
        out = mod.sanitize_diagnostic(payload)
        assert out == mod.OVERSIZED_OUTPUT_MESSAGE
        assert sec not in out
        assert "alice" not in out


# ---------------------------------------------------------------------------
# Strict validation & HOME checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_device",
    [
        "dev",
        "stock-android-device",
        "RFCX",
        "100.65.230.108:5555",
        "localhost:5555",
        "phone.lan.:5555",
        "phone.lan.",
        f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 61}.:65535",
        "[::1]:5555",
        "[fd00::1]",
        "usb:1-2.3",
        "adb-SER123-xyz._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-connect._tcp",
        "adb-EXAMPLE-SERIAL-STOCK-JIE0Dg (2)._adb-tls-pairing._tcp.",
        "Pixel 8 (2)._adb-tls-connect._tcp",
    ],
)
def test_validate_device_accepts_valid_targets(valid_device: str) -> None:
    assert mod._validate_device(valid_device) == valid_device


@pytest.mark.parametrize(
    "bad_device",
    [
        "",
        "   ",
        " dev",
        "dev ",
        "-s",
        "--help",
        ".hidden",
        ":5555",
        "dev..bad",
        "dev;reboot",
        "dev/x",
        "dev\\x",
        "dev 1",
        "Pixel 8",
        "Pixel 8 (0)._adb-tls-connect._tcp",
        "Pixel  8 (2)._adb-tls-connect._tcp",
        "100.101.1.2.:5555",
        "999.999.999.999.:5555",
        "999.999.999.999:5555",
        "bad..example.com.:5555",
        f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 62}:65535",
        "[::1]:0",
        "[::1]:99999",
        "a" * 261,
        _StrSub("localhost:5555"),
    ],
)
def test_validate_device_rejects_invalid_targets(bad_device: object) -> None:
    with pytest.raises(ValueError):
        mod._validate_device(bad_device)


def test_validation_rejects_subclasses_controls_and_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError):
        mod._validate_package(_StrSub("com.example.app"))
    with pytest.raises(ValueError):
        mod._validate_package("-com.example.app")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.app;id")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.\x00app")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.\u202eapp")
    with pytest.raises(ValueError):
        mod._validate_package("com.example.\ud800app")
    with pytest.raises(ValueError):
        mod._validate_executable("--exec")
    with pytest.raises(ValueError):
        mod._validate_executable("bin/../../evil")
    with pytest.raises(ValueError):
        mod._validate_apkeep_options("-f")
    with pytest.raises(ValueError):
        mod._validate_apkeep_options("arch=arm64;id")
    assert mod._validate_apkeep_options("arch=arm64-v8a,split_apk=true") == "arch=arm64-v8a,split_apk=true"
    with pytest.raises(ValueError):
        mod._validate_install_user("-1")
    assert mod._validate_install_user("0") == "0"
    assert mod._validate_install_user("current") == "current"

    for bad_timeout in (True, False, _IntSub(5), _FloatSub(5.0), 0, -1, float("inf"), float("nan"), 9999):
        with pytest.raises(ValueError):
            mod._validate_timeout(bad_timeout)
    assert mod._validate_timeout(30) == 30.0
    assert mod._validate_timeout(1.5) == 1.5

    for bad_home in (
        "relative/home",
        "/tmp/bad\x00home",
        "/tmp/bad\nhome",
        "/tmp/bad\rhome",
        "/tmp/bad\thome",
        "/tmp/../etc",
        "~/home",
        "",
    ):
        monkeypatch.setattr(mod.os, "environ", {"HOME": bad_home})
        with pytest.raises(ValueError):
            mod._validated_home()
        assert "HOME" not in mod._build_safe_env()
    monkeypatch.setattr(mod.os, "environ", {"HOME": _StrSub("/tmp")})
    with pytest.raises(ValueError):
        mod._validated_home()
    monkeypatch.setattr(mod.os, "environ", {"HOME": "/tmp/safe-home"})
    assert mod._safe_expanduser("~/.cache/stayturgid") == "/tmp/safe-home/.cache/stayturgid"
    with pytest.raises(ValueError):
        mod._safe_expanduser("~otheruser/.cache")


def test_package_installed_exact_match_and_multiline_preservation() -> None:
    seen: list[list[str]] = []

    class FakeModule:
        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            seen.append(cmd)
            return (0, "package:com.foo.app.extra\npackage:com.foo.app\n", "")

    assert mod.package_installed(FakeModule(), "dev", "com.foo.app") is True
    assert mod.package_installed(FakeModule(), "dev", "com.foo") is False
    assert seen
    assert seen[0][-1] == "com.foo.app"


def test_download_gplaycli_blocks_repo_root_escape(tmp_path: Path) -> None:
    class FakeModule:
        params = {
            "gplaycli_bin": "sub/../../outside.py",
            "repo_root": str(tmp_path),
            "gplaycli_config": "",
        }

        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            return (0, "", "")

    with pytest.raises(ValueError):
        mod.download_gplaycli(FakeModule(), "com.example.app", str(tmp_path / "dl"))


# ---------------------------------------------------------------------------
# Safe I/O: O_NOFOLLOW, size limits, strict UTF-8, fsync_dir, XAPK safety
# ---------------------------------------------------------------------------


def test_safe_io_rejects_symlink_fifo_oversize_and_bad_utf8(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"hello")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(OSError):
        mod._open_regular_readonly(str(link))

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        mod._open_regular_readonly(str(fifo))

    with pytest.raises(ValueError, match="maximum allowed size"):
        mod._read_regular_bytes(str(real), max_bytes=2)

    bad_utf8 = tmp_path / "bad.txt"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeDecodeError):
        mod._read_regular_text_utf8(str(bad_utf8))


@pytest.mark.parametrize(
    "ignored_errno",
    [errno.EINVAL, errno.EROFS, errno.EBADF, getattr(errno, "ENOTSUP", errno.EOPNOTSUPP), errno.EOPNOTSUPP],
)
def test_fsync_dir_ignores_only_expected_errnos(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, ignored_errno: int
) -> None:
    def fake_fsync(fd: int) -> None:
        raise OSError(ignored_errno, "unsupported")

    monkeypatch.setattr(mod.os, "fsync", fake_fsync)
    mod._fsync_dir(str(tmp_path))


@pytest.mark.parametrize("fatal_errno", [errno.EIO, errno.ENOSPC])
def test_fsync_dir_reraises_io_and_nospc(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fatal_errno: int) -> None:
    def fake_fsync(fd: int) -> None:
        raise OSError(fatal_errno, "fatal")

    monkeypatch.setattr(mod.os, "fsync", fake_fsync)
    with pytest.raises(OSError) as excinfo:
        mod._fsync_dir(str(tmp_path))
    assert excinfo.value.errno == fatal_errno


def test_extract_xapk_valid_and_rejects_traversal_symlink_encrypted_dup(tmp_path: Path) -> None:
    good = tmp_path / "com.example.good.xapk"
    dest = tmp_path / "out"
    with zipfile.ZipFile(good, "w") as zf:
        zf.writestr("split_en.apk", b"en")
        zf.writestr("base.apk", b"base")
    extracted = mod.extract_xapk(str(good), str(dest))
    assert [os.path.basename(p) for p in extracted] == ["base.apk", "split_en.apk"]

    bad_trav = tmp_path / "trav.xapk"
    with zipfile.ZipFile(bad_trav, "w") as zf:
        zf.writestr("../evil.apk", b"x")
    with pytest.raises(ValueError, match="traversal"):
        mod.extract_xapk(str(bad_trav), str(tmp_path / "out_trav"))

    bad_sym = tmp_path / "sym.xapk"
    with zipfile.ZipFile(bad_sym, "w") as zf:
        info = zipfile.ZipInfo("link.apk")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(ValueError, match="symlink"):
        mod.extract_xapk(str(bad_sym), str(tmp_path / "out_sym"))

    bad_dup = tmp_path / "dup.xapk"
    with zipfile.ZipFile(bad_dup, "w") as zf:
        zf.writestr("a/base.apk", b"1")
        zf.writestr("b/base.apk", b"2")
    with pytest.raises(ValueError, match="duplicate"):
        mod.extract_xapk(str(bad_dup), str(tmp_path / "out_dup"))

    info_enc = zipfile.ZipInfo("base.apk")
    info_enc.flag_bits |= 0x1
    with pytest.raises(ValueError, match="encrypted"):
        mod._validate_xapk_member(info_enc, set())

    with pytest.raises(ValueError, match="compression ratio"):
        mod._atomic_write_stream(
            str(tmp_path / "bomb.apk"),
            io.BytesIO(b"A" * (mod.MAX_XAPK_RATIO_CHECK_BYTES + 10)),
            max_member_bytes=mod.MAX_XAPK_MEMBER_BYTES,
            total_written_before=0,
            max_total_bytes=mod.MAX_XAPK_TOTAL_BYTES,
            compress_size=100,
        )


def test_find_apk_and_splits_ignore_symlinks(tmp_path: Path) -> None:
    real = tmp_path / "com.foo.app.apk"
    real.write_bytes(b"apk")
    sym = tmp_path / "com.foo.app_link.apk"
    sym.symlink_to(real)
    assert mod.find_apk(str(tmp_path), "com.foo.app") == str(real)

    split_dir = tmp_path / "com.bar.app"
    split_dir.mkdir()
    base = split_dir / "com.bar.app.apk"
    base.write_bytes(b"base")
    split_sym = split_dir / "com.bar.app.sym.apk"
    split_sym.symlink_to(base)
    assert mod.find_split_apks(str(tmp_path), "com.bar.app") == []


# ---------------------------------------------------------------------------
# Subprocess hardening: killpg guard, env allowlist, withheld bounds, timeout
# ---------------------------------------------------------------------------


def test_kill_process_group_guards_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(mod.os, "killpg", lambda pid, sig: calls.append((pid, sig)))
    monkeypatch.setattr(mod.os, "getpgrp", lambda: 9999)

    for bad_pid in (-1, 0, 1, 9999, True, False, _IntSub(100), None, "100"):
        assert mod._kill_process_group(bad_pid, signal.SIGTERM) is False
    assert calls == []
    assert mod._kill_process_group(4242, signal.SIGTERM) is True
    assert calls == [(4242, signal.SIGTERM)]


def test_run_subprocess_bounded_env_allowlist_withholding_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_val = _join("leak", "_", "check", "_", "val")
    monkeypatch.setitem(os.environ, "UNALLOWLISTED_SECRET_VAR", secret_val)

    rc, out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import os; print(os.environ.get('UNALLOWLISTED_SECRET_VAR', 'MISSING'))"],
        timeout=5.0,
    )
    assert rc == 0
    assert out.strip() == "MISSING"
    assert secret_val not in err

    # Normal output within cap is redacted and returned in full.
    sec = _join("Straddle", "Secret", "99")
    normal_payload = _join("x" * 100, " https://alice:", sec, "@example.com/ok")
    rc_ok, out_ok, _ = mod._run_subprocess_bounded(
        [sys.executable, "-c", f"import sys; sys.stdout.write({normal_payload!r})"],
        timeout=5.0,
        max_output_bytes=256,
    )
    assert rc_ok == 0
    assert sec not in out_ok
    assert "[REDACTED]@example.com/ok" in out_ok

    # Oversized output straddling cap is withheld with fixed safe message (never sliced pre-redaction).
    straddle = _join("x" * 240, " https://alice:", sec, "@example.com/p")
    rc_soft, out_soft, _ = mod._run_subprocess_bounded(
        [sys.executable, "-c", f"import sys; sys.stdout.write({straddle!r})"],
        timeout=5.0,
        max_output_bytes=256,
    )
    assert rc_soft == 0
    assert out_soft == mod.OVERSIZED_OUTPUT_MESSAGE
    assert sec not in out_soft
    assert "alice" not in out_soft

    rc_t, out_t, _ = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 4096)"],
        timeout=5.0,
        max_output_bytes=256,
    )
    assert rc_t in (0, -signal.SIGTERM, -signal.SIGKILL)
    assert out_t == mod.OVERSIZED_OUTPUT_MESSAGE

    rc_to, _out_to, err_to = mod._run_subprocess_bounded(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        timeout=0.3,
    )
    assert rc_to == 124
    assert "timed out" in err_to


def test_bound_and_sanitize_text_and_adb_runner_withhold_oversized() -> None:
    sec = _join("Cap", "Boundary", "Secret77")
    pad = "y" * 240
    straddle = _join(pad, " https://bob:", sec, "@example.com/x")

    for payload in (
        straddle,
        straddle.encode("utf-8"),
        bytearray(straddle.encode("utf-8")),
        memoryview(straddle.encode("utf-8")),
    ):
        out = mod._bound_and_sanitize_text(payload, 256)
        assert out == mod.OVERSIZED_OUTPUT_MESSAGE
        assert sec not in out
        assert "bob" not in out

    released = memoryview(b"abc")
    released.release()
    assert mod._bound_and_sanitize_text(released, 256) == "<unprintable>"

    class _FakeAdbMod:
        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            return (0, "z" * (mod.MAX_OUTPUT_BYTES + 10), "")

    rc, out_adb, err_adb = mod._safe_adb_runner(_FakeAdbMod())(["adb", "devices"])
    assert rc == 1
    assert out_adb == ""
    assert err_adb == mod.OVERSIZED_OUTPUT_MESSAGE


def test_run_cmd_redacts_timeout_and_sanitizes_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tok = _join("cred", "Aas", "Val", "123")

    class FakeModule:
        params = {
            "apkeep_bin": "apkeep",
            "apkeep_source": "google-play",
            "apkeep_options": "",
        }

        def get_bin_path(self, name: str) -> str | None:
            return None

        def run_command(self, cmd: list[str]) -> tuple[int, str, str]:
            return (124, _join("Authorization: ", "Bear", "er ", tok), _join("echo ", tok))

    rc, text = mod.run_cmd(FakeModule(), ["apkeep", "-a", "com.foo.app", "-t", tok], timeout=5.0)
    assert rc == 124
    assert tok not in text
    assert "timed out" in text

    monkeypatch.setenv("GPLAY_AAS_TOKEN", tok)
    rc_dl, out_dl = mod.download_apkeep(FakeModule(), "com.foo.app", str(tmp_path / "dl"))
    assert rc_dl == 124
    assert tok not in out_dl

    summary = mod._redact_cmd_summary(["apkeep", "-t" + tok, "--auth-token=" + tok, "--oauth-token", tok])
    assert tok not in summary


def test_main_rejects_symlink_apk_and_invalid_device(mocker: Any, tmp_path: Path) -> None:
    real = tmp_path / "com.example.app.apk"
    real.write_bytes(b"apk")
    sym = tmp_path / "link.apk"
    sym.symlink_to(real)
    res, _ = _run_module(
        mocker,
        {
            "apps": [{"id": "com.example.app", "apk_path": str(sym)}],
            "device": "localhost:5555",
            "download_backend": "none",
        },
    )
    assert res["failed"] is True
    assert "regular file" in res["msg"] or "Too many levels of symbolic links" in res["msg"]

    res_bad, _ = _run_module(
        mocker,
        {
            "apps": [{"id": "com.example.app"}],
            "device": "-bad-device",
            "download_backend": "none",
        },
    )
    assert res_bad["failed"] is True
