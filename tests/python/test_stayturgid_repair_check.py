"""Security hardening, validation, safe I/O, and O(N) sanitizer tests for stayturgid_repair_check."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from ansible_collections.stayturgid.termux.plugins.modules import stayturgid_repair_check as mod


def _join(*parts: str) -> str:
    """Assemble synthetic secrets/credentials at runtime to avoid static secret-scanner hits."""
    return "".join(parts)


def _run_module(
    mocker: Any,
    args: dict[str, Any],
    home_dir: str,
    run_command_side_effect: Any = None,
) -> tuple[int, dict[str, Any], list[tuple[Any, dict[str, Any]]]]:
    """Invoke stayturgid_repair_check.main() with mocked AnsibleModule hooks and patched HOME."""
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: dict[str, Any] = {}
    calls: list[tuple[Any, dict[str, Any]]] = []

    def fake_run_command(self: Any, cmd: Any, *a: Any, **kw: Any) -> Any:
        calls.append((cmd, dict(kw)))
        if run_command_side_effect is not None:
            return run_command_side_effect(cmd, kw)
        return (0, "STATUS port=open shizuku=up sshd=up a11y=up shell=yes\n", "")

    def fake_exit(self: Any, **kw: Any) -> None:
        captured.clear()
        captured.update(kw)
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        captured.clear()
        captured.update(kw)
        captured["failed"] = True
        raise SystemExit(1)

    mocker.patch("ansible.module_utils.basic.AnsibleModule.run_command", fake_run_command)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    with patch.dict(os.environ, {"HOME": home_dir}):
        with pytest.raises(SystemExit) as exc_info:
            mod.main()
    exit_code = exc_info.value.code if isinstance(exc_info.value.code, int) else 1
    return exit_code, captured, calls


def _make_prefix(tmp_path: Path, *, with_python3: bool = False, symlink_python3: bool = False) -> Path:
    prefix = tmp_path / "termux"
    bin_dir = prefix / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    bash = bin_dir / "bash"
    bash.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bash.chmod(0o755)
    if with_python3:
        if symlink_python3:
            real_py = bin_dir / "python3.12"
            real_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            real_py.chmod(0o755)
            (bin_dir / "python3").symlink_to(real_py)
        else:
            py = bin_dir / "python3"
            py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            py.chmod(0o755)
    return prefix


# ---------------------------------------------------------------------------
# Ansible contract, runner argv, check mode, and fail_on_unhealthy semantics
# ---------------------------------------------------------------------------


def test_runner_uses_list_argv_double_dash_and_plain_run_command(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path, with_python3=True, symlink_python3=True)
    script = tmp_path / "stayturgid_repair.py"
    script.write_text("print('ok')\n", encoding="utf-8")

    code, out, calls = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix)},
        str(tmp_path),
    )
    assert code == 0
    assert out["healthy"] is True
    assert out["failed"] is False
    assert out["changed"] is False
    assert out["skipped"] is False
    assert out["rc"] == 0
    assert out["port"] == "open"
    assert len(calls) == 1
    cmd, kw = calls[0]
    assert cmd == [str(prefix / "bin" / "python3"), "--", str(script)]
    assert kw.get("expand_user_and_vars") is False
    assert kw.get("use_unsafe_shell") is False


def test_runner_falls_back_to_bash_for_shell_script_or_missing_python3(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path, with_python3=False)
    py_script = tmp_path / "stayturgid_repair.py"
    py_script.write_text("print('ok')\n", encoding="utf-8")

    code, out, calls = _run_module(
        mocker,
        {"repair_script": str(py_script), "termux_prefix": str(prefix)},
        str(tmp_path),
    )
    assert code == 0
    assert out["healthy"] is True
    assert calls[0][0] == [str(prefix / "bin" / "bash"), "--", str(py_script)]


def test_unhealthy_rc1_respects_fail_on_unhealthy_flag(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")

    def unhealthy(_cmd: Any, _kw: Any) -> tuple[int, str, str]:
        return (1, "STATUS port=CLOSED_NO_SHELL shizuku=down sshd=up shell=no\n", "")

    code_ok, out_ok, _ = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix), "fail_on_unhealthy": False},
        str(tmp_path),
        run_command_side_effect=unhealthy,
    )
    assert code_ok == 0
    assert out_ok["failed"] is False
    assert out_ok["healthy"] is False
    assert out_ok["rc"] == 1
    assert out_ok["port"] == "CLOSED_NO_SHELL"

    code_fail, out_fail, _ = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix), "fail_on_unhealthy": True},
        str(tmp_path),
        run_command_side_effect=unhealthy,
    )
    assert code_fail == 1
    assert out_fail["failed"] is True
    assert out_fail["healthy"] is False
    assert out_fail["port"] == "CLOSED_NO_SHELL"


def test_check_mode_skips_execution_and_accepts_double_dot_filename_in_home(mocker: Any, tmp_path: Path) -> None:
    home_a_dotdot_b = tmp_path / "a..b"
    home_a_dotdot_b.mkdir()
    code, out, calls = _run_module(
        mocker,
        {"_ansible_check_mode": True},
        str(home_a_dotdot_b),
    )
    assert code == 0
    assert out == {
        "changed": False,
        "healthy": False,
        "skipped": True,
        "status_line": "",
        "rc": 0,
    }
    assert calls == []


def test_unexpected_rc_sanitizes_stderr_before_truncation(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")

    secret_tok = _join("pypi-", "AgEIcHlwaS5vcmc", "9876543210abcdef")
    # Place the secret straddling the truncation boundary (2048 chars).
    huge_stderr = ("A" * (mod._MAX_DIAGNOSTIC_CHARS - 8)) + " " + secret_tok + " tail"

    def fail_rc2(_cmd: Any, _kw: Any) -> tuple[int, str, str]:
        return (2, "", huge_stderr)

    code, out, _ = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix)},
        str(tmp_path),
        run_command_side_effect=fail_rc2,
    )
    assert code == 1
    assert "AgEIcHlwaS5vcmc" not in out["msg"]
    assert "pypi-" not in out["msg"]
    assert out["msg"].endswith("...[truncated]")


def test_malformed_run_command_return_values_fail_closed(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    for bad_ret in (
        (True, "", ""),
        ("0", "", ""),
        (0, 12345, ""),
        [0, "", ""],
    ):
        code, out, _ = _run_module(
            mocker,
            {"repair_script": str(script), "termux_prefix": str(prefix)},
            str(tmp_path),
            run_command_side_effect=lambda _c, _k, r=bad_ret: r,
        )
        assert code == 1
        assert out["failed"] is True


@pytest.mark.parametrize("exc_cls", [OSError, ValueError, TypeError])
def test_run_command_exception_boundary_sanitizes_and_fails_json(
    mocker: Any,
    tmp_path: Path,
    exc_cls: type[Exception],
) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    secret = _join("s3cr", "3tZ9xQ", "7mK2p")
    err_msg = _join("\x1b[31mexec failed: Bea", "rer ", secret, "\x1b[0m")

    def raise_err(_c: Any, _k: Any) -> Any:
        raise exc_cls(err_msg)

    code, out, _ = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix)},
        str(tmp_path),
        run_command_side_effect=raise_err,
    )
    assert code == 1
    assert out["failed"] is True
    assert secret not in out["msg"]
    assert "\x1b" not in out["msg"]
    assert "repair script execution failed:" in out["msg"]
    assert "[REDACTED]" in out["msg"]

    def raise_empty(_c: Any, _k: Any) -> Any:
        raise exc_cls()

    code_empty, out_empty, _ = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix)},
        str(tmp_path),
        run_command_side_effect=raise_empty,
    )
    assert code_empty == 1
    assert out_empty["failed"] is True
    assert exc_cls.__name__ in out_empty["msg"]


# ---------------------------------------------------------------------------
# Safe bounded regular-file I/O for repair.status and script target checks
# ---------------------------------------------------------------------------


def test_status_file_read_directly_without_spawning_shell_cat(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    run_dir = tmp_path / ".stayturgid" / "run"
    run_dir.mkdir(parents=True)
    status_file = run_dir / "repair.status"
    status_file.write_text("STATUS port=skip shizuku=skip sshd=up shell=no wifi=up\n", encoding="utf-8")

    code, out, calls = _run_module(
        mocker,
        {"repair_script": str(script), "termux_prefix": str(prefix)},
        str(tmp_path),
        run_command_side_effect=lambda _c, _k: (0, "no status on stdout\n", ""),
    )
    assert code == 0
    assert out["healthy"] is True
    assert out["port"] == "skip"
    assert out["wifi"] == "up"
    # Only the repair script itself was executed — never a second shell 'cat' command.
    assert len(calls) == 1


def test_read_status_file_missing_returns_empty(tmp_path: Path) -> None:
    assert mod._read_status_file(str(tmp_path)) == ""
    (tmp_path / ".stayturgid").mkdir()
    assert mod._read_status_file(str(tmp_path)) == ""
    (tmp_path / ".stayturgid" / "run").mkdir()
    assert mod._read_status_file(str(tmp_path)) == ""


def test_read_status_file_rejects_symlinks_fifo_hardlink_oversize_and_bad_utf8(tmp_path: Path) -> None:
    # 1. Symlink repair.status
    h1 = tmp_path / "h1"
    r1 = h1 / ".stayturgid" / "run"
    r1.mkdir(parents=True)
    target = tmp_path / "secret.txt"
    target.write_text("STATUS port=open shizuku=up sshd=up shell=yes\n", encoding="utf-8")
    (r1 / "repair.status").symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        mod._read_status_file(str(h1))

    # 2. Symlink .stayturgid directory
    h2 = tmp_path / "h2"
    h2.mkdir()
    real_stg = tmp_path / "real_stg"
    (real_stg / "run").mkdir(parents=True)
    (real_stg / "run" / "repair.status").write_text("STATUS port=open shizuku=up sshd=up shell=yes\n", encoding="utf-8")
    (h2 / ".stayturgid").symlink_to(real_stg)
    with pytest.raises(ValueError, match="symlink"):
        mod._read_status_file(str(h2))

    # 3. Symlink run directory
    h3 = tmp_path / "h3"
    (h3 / ".stayturgid").mkdir(parents=True)
    (h3 / ".stayturgid" / "run").symlink_to(real_stg / "run")
    with pytest.raises(ValueError, match="symlink"):
        mod._read_status_file(str(h3))

    # 4. FIFO (must NOT block thanks to O_NONBLOCK)
    h4 = tmp_path / "h4"
    r4 = h4 / ".stayturgid" / "run"
    r4.mkdir(parents=True)
    os.mkfifo(r4 / "repair.status")
    with pytest.raises(ValueError, match="regular file"):
        mod._read_status_file(str(h4))

    # 5. Hardlinked repair.status (st_nlink > 1)
    h5 = tmp_path / "h5"
    r5 = h5 / ".stayturgid" / "run"
    r5.mkdir(parents=True)
    sf5 = r5 / "repair.status"
    sf5.write_text("STATUS port=open shizuku=up sshd=up shell=yes\n", encoding="utf-8")
    os.link(sf5, tmp_path / "hardlink.status")
    with pytest.raises(ValueError, match="hard links"):
        mod._read_status_file(str(h5))

    # 6. Oversized repair.status
    h6 = tmp_path / "h6"
    r6 = h6 / ".stayturgid" / "run"
    r6.mkdir(parents=True)
    (r6 / "repair.status").write_bytes(b"A" * 129)
    with pytest.raises(ValueError, match="maximum size"):
        mod._read_status_file(str(h6), max_bytes=128)

    # 7. Invalid UTF-8 bytes
    h7 = tmp_path / "h7"
    r7 = h7 / ".stayturgid" / "run"
    r7.mkdir(parents=True)
    (r7 / "repair.status").write_bytes(b"\xff\xfeSTATUS")
    with pytest.raises(ValueError, match="UTF-8"):
        mod._read_status_file(str(h7))

    # 8. Invalid max_bytes types (bool is subclass of int!)
    with pytest.raises(ValueError, match="max_bytes"):
        mod._read_status_file(str(tmp_path), max_bytes=True)


def test_script_validation_rejects_symlink_directory_fifo_and_hardlink(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    real = tmp_path / "real.sh"
    real.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    # Symlink script
    sym = tmp_path / "sym.sh"
    sym.symlink_to(real)
    code, out, calls = _run_module(mocker, {"repair_script": str(sym), "termux_prefix": str(prefix)}, str(tmp_path))
    assert code == 1 and "symlink" in out["msg"] and calls == []

    # Directory script
    subdir = tmp_path / "dir.sh"
    subdir.mkdir()
    code, out, calls = _run_module(mocker, {"repair_script": str(subdir), "termux_prefix": str(prefix)}, str(tmp_path))
    assert code == 1 and "regular file" in out["msg"] and calls == []

    # FIFO script
    fifo = tmp_path / "fifo.sh"
    os.mkfifo(fifo)
    code, out, calls = _run_module(mocker, {"repair_script": str(fifo), "termux_prefix": str(prefix)}, str(tmp_path))
    assert code == 1 and "regular file" in out["msg"] and calls == []

    # Hardlinked script
    hl = tmp_path / "hl.sh"
    os.link(real, hl)
    code, out, calls = _run_module(mocker, {"repair_script": str(hl), "termux_prefix": str(prefix)}, str(tmp_path))
    assert code == 1 and "hard links" in out["msg"] and calls == []


# ---------------------------------------------------------------------------
# Strict type, control-character, traversal, shell-meta, and HOME validation
# ---------------------------------------------------------------------------


class _StrSub(str):
    pass


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "   ",
        " /tmp/ok",
        "/tmp/ok ",
        "relative/path",
        "-opt",
        "/tmp/../etc",
        "/tmp/..",
        "/tmp/a\x00b",
        "/tmp/a\tb",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\x1f",
        "/tmp/a\x7f",
        "/tmp/\x1b[31mred",
        "/tmp/\x85c1",
        "/tmp/\x9bcsi",
        "/tmp/bidi\u202e",
        "/tmp/zwsp\u200b",
        "/tmp/surr\ud800",
        "/tmp/lsep\u2028",
        "/tmp/psep\u2029",
        "/" + "a" * 4097,
        _StrSub("/tmp/sub"),
        123,
        True,
        None,
    ],
)
def test_validate_home_dir_rejects_poisoned_values(bad_home: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_home_dir(bad_home)


def test_validate_home_dir_accepts_a_dotdot_b() -> None:
    assert mod._validate_home_dir("/tmp/a..b") == "/tmp/a..b"
    assert mod._validate_exec_path("/tmp/a..b/repair.py", "repair_script") == "/tmp/a..b/repair.py"


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        " /usr",
        "/usr ",
        "relative/bin",
        "-c",
        "--help",
        "/data/../etc",
        "/tmp/a\tb",
        "/tmp/a\nb",
        "/tmp/a\rb",
        "/tmp/a\x00b",
        "/tmp/\x1b[31m",
        "/tmp/\x9b0m",
        "/tmp/a\u200bb",
        "/tmp/a\u2028b",
        "/tmp/a;id",
        "/tmp/a|id",
        "/tmp/a&id",
        "/tmp/$(id)",
        "/tmp/`id`",
        "/tmp/a>out",
        "/tmp/a<in",
        "/tmp/a*b",
        "/tmp/a?b",
        "/tmp/a'b",
        '/tmp/a"b',
        "/tmp/a\\b",
        "/tmp/a[0]",
        _StrSub("/tmp/ok"),
        None,
        True,
        42,
    ],
)
def test_validate_exec_path_rejects_injection_and_controls(bad_path: Any) -> None:
    with pytest.raises(ValueError):
        mod._validate_exec_path(bad_path, "termux_prefix")


def test_poisoned_home_fails_even_in_check_mode(mocker: Any) -> None:
    code, out, calls = _run_module(mocker, {"_ansible_check_mode": True}, "/tmp/../escape")
    assert code == 1
    assert out["failed"] is True
    assert calls == []


def test_status_helpers_exact_types_and_control_rejection() -> None:
    assert mod.find_status_line(None) == ""
    assert mod.find_status_line(123) == ""
    assert mod.parse_status_line(None) is None
    assert mod.parse_status_line(123) is None
    assert mod.parse_status_line("STATUS port=open\x00 shizuku=up sshd=up shell=yes") is None
    assert mod.parse_status_line("STATUS port=open\tshizuku=up sshd=up shell=yes") is None
    assert mod.parse_status_line("STATUS port=open\x1b[0m shizuku=up sshd=up shell=yes") is None
    assert mod.is_healthy(None) is False
    assert mod.is_healthy(["open"]) is False
    assert mod.is_healthy({"port": _StrSub("open")}) is False
    assert mod.is_healthy({"port": "open"}) is True
    assert mod.is_healthy({"port": "skip"}) is True


# ---------------------------------------------------------------------------
# O(N) Idempotent Diagnostic Sanitizer — benign preservation, secrets, smuggling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "benign",
    [
        "git@github.com:org/repo.git",
        "https://example.com/path/to/resource?page=1&sort=asc",
        "https://example.com/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "/usr/bin/python3.12 -u /tmp/script.py",
        "adb --user 0",
        "adb -s emulator-5554 shell pm list packages --user 0",
        "error using Bearer [REDACTED] for call",
        "got Basic [REDACTED] failure",
        "[REDACTED]",
        (
            "STATUS port=open shizuku=up sshd=up a11y=up shell=yes wifi=up "
            "tailscale=up tailscale_policy=ok et_cfg=ok os_release=ok "
            "pkg_upgrade=skip auto_profile=ok shizuku_profile=ok "
            "device_profile=ok env=ok shizuku_auth=ok"
        ),
    ],
)
def test_sanitizer_preserves_benign_strings_verbatim_and_idempotently(benign: str) -> None:
    r1 = mod.sanitize_diagnostic(benign)
    assert r1 == benign
    assert mod.sanitize_diagnostic(r1) == r1


def test_sanitizer_strips_ansi_c1_controls_and_preserves_folding_nl_tab() -> None:
    raw = "\x1b[31merr\x1b[0m \x9b2K\x1b]0;title\x07\x00\x07\u202e\u200b\u2028ok\r\nline2\tcol2"
    out = mod.sanitize_diagnostic(raw)
    assert out == "err ok\nline2\tcol2"
    assert mod.sanitize_diagnostic(out) == out

    # ANSI/control injected inside header name must still be caught after stripping.
    tricky = _join("Auth\x1b[31m", "orization: Bea", "rer ", "topsec99\nHost: ok")
    out2 = mod.sanitize_diagnostic(tricky)
    assert "topsec99" not in out2
    assert out2 == "Authorization: [REDACTED]\nHost: ok"
    assert mod.sanitize_diagnostic(out2) == out2


def test_sanitizer_redacts_pem_putty_ppk_and_der_b64() -> None:
    # PEM with 0-char prefix ({0,64} NOT {1,64})
    pem_zero = _join("-----BEGIN ", "PRIVATE KEY-----\n", "QUFBQUFBQUFBQUFBQUFB", "\n-----END ", "PRIVATE KEY-----")
    r_zero = mod.sanitize_diagnostic(pem_zero)
    assert r_zero == "[REDACTED]" and mod.sanitize_diagnostic(r_zero) == r_zero

    # PEM with 64-char prefix
    pem_64 = _join("-----BEGIN ", "A" * 64, "KEY-----\n", "Ym9keXNlY3JldDEyMzQ1", "\n-----END ", "A" * 64, "KEY-----")
    r_64 = mod.sanitize_diagnostic(pem_64)
    assert r_64 == "[REDACTED]" and mod.sanitize_diagnostic(r_64) == r_64

    # Truncated PEM without END marker
    pem_trunc = _join("-----BEGIN ", "RSA PRIVATE KEY-----\n", "QUFBQUFBQUFBQUFBQUFBQUFB\n", "trailing prose")
    r_trunc = mod.sanitize_diagnostic(pem_trunc)
    assert "QUFBQUFB" not in r_trunc and "trailing prose" in r_trunc and mod.sanitize_diagnostic(r_trunc) == r_trunc

    # PuTTY PPK multiline and JSON-escaped
    ppk = _join(
        "PuTTY-User-Key-File-",
        "3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n",
        "AAABsecretpayload9876543\n",
        "Private-MAC: 0123456789abcdef0123456789abcdef\nnext ok",
    )
    r_ppk = mod.sanitize_diagnostic(ppk)
    assert "AAABsecretpayload" not in r_ppk and "0123456789abcdef" not in r_ppk and "next ok" in r_ppk
    assert mod.sanitize_diagnostic(r_ppk) == r_ppk

    ppk_json = _join('{"k":"PuTTY-User-Key-File-', "2: ssh-rsa\\nPrivate-MAC: ", 'abcdef0123456789abcdef0123456789"}')
    r_ppk_json = mod.sanitize_diagnostic(ppk_json)
    assert "abcdef0123456789" not in r_ppk_json and mod.sanitize_diagnostic(r_ppk_json) == r_ppk_json

    # DER PKCS#8 base64 including right after '='
    der_eq = _join("blob=MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==")
    r_der = mod.sanitize_diagnostic(der_eq)
    assert r_der == "blob=[REDACTED]" and mod.sanitize_diagnostic(r_der) == r_der

    der_ed = _join("data=MC4CAQAw", "BQYDK2VwBCIEIN0123456789abcdefghij")
    r_ed = mod.sanitize_diagnostic(der_ed)
    assert r_ed == "data=[REDACTED]" and mod.sanitize_diagnostic(r_ed) == r_ed


def test_sanitizer_redacts_http_headers_all_variants() -> None:
    cases = [
        (_join("X-Goog-Api-Key: ", "sec_goog_1\nHost: ok"), "sec_goog_1", "X-Goog-Api-Key: [REDACTED]\nHost: ok"),
        (_join("X-Goog-Signature: ", "sec_gsig_2\nHost: ok"), "sec_gsig_2", "X-Goog-Signature: [REDACTED]\nHost: ok"),
        (_join("X-Amz-Signature: ", "sec_asig_3\nHost: ok"), "sec_asig_3", "X-Amz-Signature: [REDACTED]\nHost: ok"),
        (_join("Private-Token: ", "sec_priv_4\nHost: ok"), "sec_priv_4", "Private-Token: [REDACTED]\nHost: ok"),
        (_join("Api-Key: ", "sec_apikey_5\nHost: ok"), "sec_apikey_5", "Api-Key: [REDACTED]\nHost: ok"),
        (_join("API  Key: ", "sec_mspace_6\nHost: ok"), "sec_mspace_6", "API  Key: [REDACTED]\nHost: ok"),
        (
            _join("cu", 'rl -H "Authorization: Bea', 'rer sec_h7" -H "Content-Type: text/plain" https://example.com'),
            "sec_h7",
            'curl -H "Authorization: [REDACTED]" -H "Content-Type: text/plain" https://example.com',
        ),
        (
            _join("Authorization: Bea", "rer p1\r\n ", "p2_fold\r\n\tp3_fold\r\nHost: example.com"),
            "p2_fold",
            "Authorization: [REDACTED]\nHost: example.com",
        ),
        (
            _join('{"hdr":"Authorization: Bea', 'rer jsec1\\r\\n jsec2\\r\\nHost: ok"}'),
            "jsec2",
            '{"hdr":"Authorization: [REDACTED]\\r\\nHost: ok"}',
        ),
    ]
    for payload, secret, expected in cases:
        r1 = mod.sanitize_diagnostic(payload)
        assert secret not in r1
        assert r1 == expected
        assert mod.sanitize_diagnostic(r1) == r1


def test_sanitizer_redacts_auth_schemes_yaml_json_and_params() -> None:
    # Standalone auth schemes preserve trailing prose idempotently
    r_b = mod.sanitize_diagnostic(_join("error using Bea", "rer ", "my_tok_99", " for call"))
    assert r_b == "error using Bearer [REDACTED] for call" and mod.sanitize_diagnostic(r_b) == r_b

    r_ba = mod.sanitize_diagnostic(_join("got Ba", "sic ", "dXNlcjpwYXNz", " failure"))
    assert r_ba == "got Basic [REDACTED] failure" and mod.sanitize_diagnostic(r_ba) == r_ba

    # YAML block scalar & inline api_token
    yml = _join("cfg:\n  api_token: |-\n    ", "sec_line_1\n\n    sec_line_2\n  keep: yes\n")
    r_yml = mod.sanitize_diagnostic(yml)
    assert "sec_line_1" not in r_yml and "sec_line_2" not in r_yml
    assert r_yml == "cfg:\n  api_token: [REDACTED]\n  keep: yes\n"
    assert mod.sanitize_diagnostic(r_yml) == r_yml

    # JSON & JSON-escaped with escaped inner quote
    js = _join('{"api_token": "', "jtok_1", '", "ok": true}')
    r_js = mod.sanitize_diagnostic(js)
    assert r_js == '{"api_token": "[REDACTED]", "ok": true}' and mod.sanitize_diagnostic(r_js) == r_js

    js_esc = _join('{\\"api_token\\": \\"sec_a\\\\\\"sec_b\\", \\"ok\\": 1}')
    r_js_esc = mod.sanitize_diagnostic(js_esc)
    assert "sec_a" not in r_js_esc and "sec_b" not in r_js_esc and '\\"ok\\": 1' in r_js_esc
    assert mod.sanitize_diagnostic(r_js_esc) == r_js_esc

    # Query, matrix, fragment, pct-encoded, and bare params
    q = _join(
        "https://example.com/app;jsessionid=",
        "SESS1",
        "/p?key=",
        "K1",
        "&otp=",
        "111222",
        "&totp=",
        "333444",
        "&auth_code=",
        "AC1",
        "&hmac=",
        "HM1",
        "&x_goog_sig=",
        "GS1",
        "&next=",
        "https://evil.example/cb",
        "&authorization=",
        "Bearer_tok",
        "&ok=1#token=",
        "FRAG1",
    )
    r_q = mod.sanitize_diagnostic(q)
    for leaked in ("SESS1", "K1", "111222", "333444", "AC1", "HM1", "GS1", "evil.example", "Bearer_tok", "FRAG1"):
        assert leaked not in r_q
    assert "&ok=1#token=[REDACTED]" in r_q
    assert ";jsessionid=[REDACTED]/p?" in r_q
    assert mod.sanitize_diagnostic(r_q) == r_q

    # Percent-encoded query params (%3F / %26 / %3D and %253F / %253D)
    pq = _join("https%3A%2F%2Fexample.com%3Fkey%3D", "PK1", "%26ok%3D1")
    r_pq = mod.sanitize_diagnostic(pq)
    assert r_pq == "https%3A%2F%2Fexample.com%3Fkey%3D[REDACTED]%26ok%3D1"
    assert mod.sanitize_diagnostic(r_pq) == r_pq


def test_sanitizer_redacts_uris_smuggling_cli_flags_and_tokens() -> None:
    uri_cases = [
        (_join("https://", "onlyuser", "@example.com/p"), "onlyuser", "https://[REDACTED]@example.com/p"),
        (_join("https://", "bob", ":/@example.com/p"), "bob", "https://[REDACTED]@example.com/p"),
        (_join("https://", "bob", ":///@example.com/p"), "bob", "https://[REDACTED]@example.com/p"),
        (_join("https://", "///", "@example.com/p"), "///", "https://[REDACTED]@example.com/p"),
        (_join("https://", "bob", ":", "pw1", "@/secret"), "pw1", "https://[REDACTED]@/secret"),
        (_join("dest=//", "bob", ":", "pw2", "@example.com/p"), "pw2", "dest=//[REDACTED]@example.com/p"),
        (
            _join("https%3A%2F%2F", "bob", "%3A", "pw3", "%40example.com%2Fp"),
            "pw3",
            "https%3A%2F%2F[REDACTED]%40example.com%2Fp",
        ),
        (
            _join("https%253A%252F%252F", "bob", "%253A", "pw4", "%2540example.com"),
            "pw4",
            "https%253A%252F%252F[REDACTED]%2540example.com",
        ),
        (_join("https:\\/\\/", "bob", ":", "pw5", "@example.com\\/p"), "pw5", "https:\\/\\/[REDACTED]@example.com\\/p"),
        (_join("connect ", "alice", ":", "pw6", "@db.internal:5432"), "pw6", "connect [REDACTED]@db.internal:5432"),
        # Email before URI must not suppress URI redaction
        (
            _join("contact alice@example.com visit https://", "bob", ":", "pw7", "@evil.example/x"),
            "pw7",
            "contact alice@example.com visit https://[REDACTED]@evil.example/x",
        ),
        # [REDACTED] / [[REDACTED]] smuggling variants
        ("token=[[REDACTED]]", "[[", "token=[REDACTED]"),
        (_join("https://[REDACTED]/@", "bob", ":", "pw8", "@host"), "pw8", "https://[REDACTED]@host"),
        (_join("https://[REDACTED]%40", "smug9", "@host"), "smug9", "https://[REDACTED]@host"),
        (_join("https://", "smug10", "@[REDACTED]@host"), "smug10", "https://[REDACTED]@host"),
        (_join("Authorization: Bea", "rer [REDACTED] ", "smug11"), "smug11", "Authorization: [REDACTED]"),
        (_join("Bea", "rer [REDACTED]", "smug12", " for call"), "smug12", "Bearer [REDACTED] for call"),
        (_join("token= ", "smug13", " status=ok"), "smug13", "token=[REDACTED] status=ok"),
    ]
    for payload, secret, expected in uri_cases:
        r1 = mod.sanitize_diagnostic(payload)
        assert secret not in r1
        assert r1 == expected
        assert mod.sanitize_diagnostic(r1) == r1

    # CLI flags & command-head tracking across shell pipelines
    cli_pipe = _join(
        "python -u script.py | cu",
        "rl -u ",
        "bob",
        ":",
        "pw14",
        " -U ",
        "puser15",
        ":",
        "pw15",
        " --token ",
        "t1",
        " --bearer=",
        "t2",
        " --oauth2-bearer ",
        "t3",
        " --api-key ",
        "t4",
        " --password=",
        "t5",
        " --proxy-user ",
        "pu:pp",
        " --user ",
        "u1:p1",
        " https://example.com && adb --user 0",
    )
    r_cli = mod.sanitize_diagnostic(cli_pipe)
    assert r_cli.startswith("python -u script.py | ")
    assert r_cli.endswith(" && adb --user 0")
    for leaked in ("bob", "pw14", "puser15", "pw15", "t1", "t2", "t3", "t4", "t5", "pu:pp", "u1:p1"):
        assert leaked not in r_cli
    assert mod.sanitize_diagnostic(r_cli) == r_cli

    # Token prefixes, webhooks, and JWTs
    tokens = [
        (_join("pypi-", "AgEIcHlwaS5vcmc", "1234567890abcdef"), "AgEIcHlwaS5vcmc"),
        (_join("SG.", "abcdefghijklmnop1234", ".", "1234567890abcdefghijklmnop"), "abcdefghijklmnop1234"),
        (_join("M", "TIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "1234567890abcdefghijklmnopqrs"), "TIzNDU2Nzg5"),
        (_join("mfa.", "abcdefghijklmnopqrstuvwxyz0123456789"), "abcdefghijklmnopqrstuvwxyz"),
        (_join("https://discord.com/api/", "webhooks/", "123456789/", "abcdef1234567890XYZ"), "abcdef1234567890XYZ"),
        (
            _join("https://hooks.slack.com/", "services/", "T00000000/", "B00000000/", "XXXXXXXXXXXXXXXXXXXXXXXX"),
            "XXXXXXXXXXXXXXXXXXXXXXXX",
        ),
        (
            _join(
                "eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk"
            ),
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk",
        ),
    ]
    for tok, secret in tokens:
        r1 = mod.sanitize_diagnostic(tok)
        assert secret not in r1
        assert "[REDACTED]" in r1
        assert mod.sanitize_diagnostic(r1) == r1


def test_sanitizer_closes_smuggling_slash_bare_and_nocolon_header_variants() -> None:
    sec = _join("s3cr", "3tZ9xQ", "7mK2p")
    cases = [
        # [REDACTED] URI smuggling (@/, :/, /, %2f, %5BREDACTED%5D, @<secret>/@)
        (_join("https://", "[REDACTED]", "@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "[REDACTED]", "@///", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "[REDACTED]", "@", sec, "/@example.com/a"), "https://[REDACTED]@example.com/a"),
        (
            _join("https%3A%2F%2F", "%5BREDACTED%5D", "%40%2F", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        (_join("https://", "[REDACTED]", ":/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "[REDACTED]", ":pw/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (
            _join("https%3A%2F%2F", "%5BREDACTED%5D", "%3A%2F", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        (_join("https://", "[REDACTED]", "/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "[REDACTED]", "%2f", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (
            _join("https%3A%2F%2F", "%5BREDACTED%5D", "%40", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        # [REDACTED] space-smuggled tokens in params and URIs
        (_join("tok", "en=", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("tok", "en= ", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("tok", "en=", "[REDACTED] ", sec, " status=ok"), "token=[REDACTED] status=ok"),
        (_join("Tok", "en ", "[REDACTED] ", sec), "Token [REDACTED]"),
        (
            _join("https://example.com/p?", "tok", "en=", "[REDACTED] ", sec, "&ok=1"),
            "https://example.com/p?token=[REDACTED]&ok=1",
        ),
        (
            _join("https%3A%2F%2Fexample.com%2Fp%3F", "tok", "en%3D", "%5BREDACTED%5D%20", sec, "%26ok%3D1"),
            "https%3A%2F%2Fexample.com%2Fp%3Ftoken%3D[REDACTED]%26ok%3D1",
        ),
        (_join("https://", "[REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https:// ", "[REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        # Bearer [[REDACTED]] <S> and Bearer [REDACTED] <S>
        (_join("Bea", "rer ", "[[REDACTED]] ", sec), "Bearer [REDACTED]"),
        (_join("Bea", "rer ", "[REDACTED] ", sec), "Bearer [REDACTED]"),
        (_join("Bea", "rer ", "[REDACTED] ", sec, " for call"), "Bearer [REDACTED] for call"),
        (_join("Ba", "sic ", "[[REDACTED]] ", sec), "Basic [REDACTED]"),
        # // [REDACTED] <S>, //[REDACTED] <S>, token=// [REDACTED] <S>, token=//[REDACTED] <S>
        (_join("// ", "[REDACTED] ", sec), "// [REDACTED]"),
        (_join("//", "[REDACTED] ", sec), "//[REDACTED]"),
        (_join("https:// ", "[REDACTED] ", sec), "https:// [REDACTED]"),
        (_join("https://", "[REDACTED] ", sec), "https://[REDACTED]"),
        (_join("dest=// ", "[REDACTED] ", sec), "dest=// [REDACTED]"),
        (_join("dest=//", "[REDACTED] ", sec), "dest=//[REDACTED]"),
        (_join("tok", "en=// ", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("tok", "en=//", "[REDACTED] ", sec), "token=[REDACTED]"),
        (_join("tok", "en=// ", "[[REDACTED]] ", sec), "token=[REDACTED]"),
        (_join("tok", "en=// ", "[REDACTED] ", sec, " status=ok"), "token=[REDACTED] status=ok"),
        (
            _join("https://example.com/?", "tok", "en=// ", "[REDACTED] ", sec, "&x=1"),
            "https://example.com/?token=[REDACTED]&x=1",
        ),
        # slash_only_pw_bare (URI and raw forms)
        (_join("https://", sec, "/@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", sec, "///@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https%3A%2F%2F", sec, "%2F%40example.com/a"), "https%3A%2F%2F[REDACTED]%40example.com/a"),
        (_join(sec, ":/", "@example.com"), "[REDACTED]@example.com"),
        (_join("alice:/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join(sec, ":///", "@example.com"), "[REDACTED]@example.com"),
        (_join(sec, "/@", "example.com"), "[REDACTED]@example.com"),
        # at_slash_bare (URI, pct-encoded URI, and raw)
        (_join("https://", "alice@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice@///", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice%40/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("https://", "alice@%2f", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (
            _join("https%3A%2F%2F", "alice%40%2F", sec, "%40example.com/a"),
            "https%3A%2F%2F[REDACTED]%40example.com/a",
        ),
        (
            _join("https%253A%252F%252F", "alice%2540%252F", sec, "%2540example.com/a"),
            "https%253A%252F%252F[REDACTED]%2540example.com/a",
        ),
        (_join("alice@/", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("alice@///", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("alice%40/", sec, "%40example.com"), "[REDACTED]%40example.com"),
        (_join("alice@%2f", sec, "@example.com"), "[REDACTED]@example.com"),
        (_join("[REDACTED]", "@/", sec, "@example.com"), "[REDACTED]@example.com"),
        # No-colon API key header variants
        (_join("Api", "-Key ", sec), "Api-Key [REDACTED]"),
        (_join("Api", "Key ", sec), "ApiKey [REDACTED]"),
        (_join("X-API", "-Key ", sec), "X-API-Key [REDACTED]"),
        (_join("X-API", "-Key ", "[REDACTED] ", sec), "X-API-Key [REDACTED]"),
        (_join("Api", "-Key ", "[[REDACTED]] ", sec), "Api-Key [REDACTED]"),
    ]
    for payload, expected in cases:
        r1 = mod.sanitize_diagnostic(payload)
        assert sec not in r1, f"secret leaked in {payload!r} -> {r1!r}"
        assert r1 == expected, f"unexpected output for {payload!r}: {r1!r} != {expected!r}"
        assert mod.sanitize_diagnostic(r1) == r1, f"not idempotent for {payload!r}: {r1!r}"


def test_sanitizer_preserves_benign_urls_and_handles_idempotently() -> None:
    sec = _join("s3cr", "3tZ9xQ", "7mK2p")
    cases = [
        ("https://example.com/@alice/post", "https://example.com/@alice/post"),
        ("https://example.com/users/alice@example.com", "https://example.com/users/alice@example.com"),
        ("https://localhost:8080/@alice/post", "https://localhost:8080/@alice/post"),
        ("https://[::1]:8080/@alice/post", "https://[::1]:8080/@alice/post"),
        (_join("https://", "user:", sec, "@example.com/@alice/post"), "https://[REDACTED]@example.com/@alice/post"),
        ("token=[REDACTED] https://example.com", "token=[REDACTED] https://example.com"),
        ("token=[REDACTED] status=ok", "token=[REDACTED] status=ok"),
        ("Bearer [REDACTED] HTTP/1.1", "Bearer [REDACTED] HTTP/1.1"),
        ("// [REDACTED] ok", "// [REDACTED] ok"),
        (
            _join("cu", "rl -u ", "alice:", sec, " https://example.com"),
            _join("cu", "rl -u [REDACTED] https://example.com"),
        ),
        (
            _join("cu", "rl -u", "alice:", sec, " https://example.com"),
            _join("cu", "rl -u[REDACTED] https://example.com"),
        ),
        (
            _join("cu", "rl -U ", "alice:", sec, " https://example.com"),
            _join("cu", "rl -U [REDACTED] https://example.com"),
        ),
        (
            _join("cu", "rl --oauth2-bea", "rer=", sec, " https://example.com"),
            _join("cu", "rl --oauth2-bea", "rer=[REDACTED] https://example.com"),
        ),
        (
            _join("cu", "rl --oauth2-bea", "rer ", sec, " https://example.com"),
            _join("cu", "rl --oauth2-bea", "rer [REDACTED] https://example.com"),
        ),
    ]
    for payload, expected in cases:
        r1 = mod.sanitize_diagnostic(payload)
        assert sec not in r1
        assert r1 == expected
        assert mod.sanitize_diagnostic(r1) == r1


# ---------------------------------------------------------------------------
# Explicit O(N) < 0.06s worst-case timing & idempotency tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_name", "payload"),
    [
        ("50k_cli_u", _join("cu", "rl ") + ("-u " * 16667)),
        ("100k_cli_u", _join("cu", "rl ") + ("-u " * 33334)),
        ("50k_basic", _join("Ba", "sic ") + ("A" * 50000)),
        ("100k_basic", _join("Ba", "sic ") + ("A" * 100000)),
        ("Basic*8k", _join("Ba", "sic ") * 8000),
        ("50k_json_esc", _join('{"h":"Authorization: Bea', "rer ") + ('\\"' * 25000) + '\\r\\nHost: ok"}'),
        ("50k_query", "https://example.com/p?" + ("a=1&" * 12500) + "key=secret"),
        ("enc_https_bare_at_50k", "https%3A%2F%2F" + ("a" * 50000) + "@example.com"),
        ("enc_https_bare_at_100k", "https%3A%2F%2F" + ("a" * 100000) + "@example.com"),
        ("enc_https_bare_at_red_50k", "https%3A%2F%2F[REDACTED]" + ("a" * 50000) + "@example.com"),
        ("enc2_https_bare_at_50k", "https%253A%252F%252F" + ("a%2540" * 8333) + "example.com"),
        ("bare_enc2_at_50k", ("a%2540" * 8333) + "example.com"),
        ("https_ats_up_4k", "https://" + (_join("u", ":", "p", "@") * 4000) + "host/path"),
        ("https_ats_up_8k", "https://" + (_join("u", ":", "p", "@") * 8000) + "host/path"),
        ("http_ats_up_4k", "http://" + (_join("u", ":", "p", "@") * 4000) + "host/path"),
        ("http_ats_up_8k", "http://" + (_join("u", ":", "p", "@") * 8000) + "host/path"),
        ("https_ats_sp_4k", _join("https://", "u", "@h ") * 4000),
        ("dbl_bracket_red", ("[" * 25000) + "[REDACTED]" + ("]" * 25000)),
        ("eq_dbl_open_50k", "next=//" + ("a" * 50000)),
        ("nested_uri_bomb", ("https://" * 2000) + _join("u", ":", "p", "@host/path")),
        ("nested_uri_dot_bomb", ("https://a.b/" * 2000) + "@alice"),
        ("50k_red_smug", _join("Bea", "rer ") + ("[REDACTED] " * 4500)),
        ("50k_dbl_slash_red", "//[REDACTED] " * 4000),
    ],
)
def test_sanitizer_strict_linear_time_under_60ms_and_idempotent(case_name: str, payload: str) -> None:
    t0 = time.perf_counter()
    r1 = mod.sanitize_diagnostic(payload)
    dt1 = time.perf_counter() - t0
    t1 = time.perf_counter()
    r2 = mod.sanitize_diagnostic(r1)
    dt2 = time.perf_counter() - t1

    assert r1 == r2, f"{case_name} not idempotent"
    assert dt1 < 0.06, f"{case_name} pass 1 too slow: {dt1:.4f}s >= 0.06s"
    assert dt2 < 0.06, f"{case_name} pass 2 too slow: {dt2:.4f}s >= 0.06s"
