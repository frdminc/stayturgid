"""Security hardening, validation, safe I/O, and diag_redact delegation tests for stayturgid_repair_check."""

from __future__ import annotations

import json
import os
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
    assert "[RED..." not in out["msg"]
    assert out["msg"].endswith("...")
    prefix_len = len("repair script failed (rc=2): ")
    assert len(out["msg"]) <= prefix_len + mod._MAX_DIAGNOSTIC_CHARS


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


@pytest.mark.parametrize("source", ["stdout", "status_file"])
@pytest.mark.parametrize("fail_on_unhealthy", [False, True])
@pytest.mark.parametrize(
    "raw_line",
    [
        "STATUS port=op\x00en shizuku=up sshd=up shell=yes",
        "STATUS port=op\x1b[31men shizuku=up sshd=up shell=yes",
        "STATUS port=open\tshizuku=up sshd=up shell=yes",
        "STATUS port=op\x7fen shizuku=up sshd=up shell=yes",
        "STATUS port=op\x9b0men shizuku=up sshd=up shell=yes",
        "STATUS port=op\u200ben shizuku=up sshd=up shell=yes",
        "STATUS port=op\u202een shizuku=up sshd=up shell=yes",
        "STATUS port=op\u034fen shizuku=up sshd=up shell=yes",
        "STATUS  port=open shizuku=up sshd=up shell=yes",
    ],
)
def test_status_line_forbidden_controls_and_sanitizer_smuggling_reported_unhealthy(
    mocker: Any,
    tmp_path: Path,
    source: str,
    fail_on_unhealthy: bool,
    raw_line: str,
) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    if source == "stdout":
        stdout_text = raw_line + "\n"
    else:
        run_dir = tmp_path / ".stayturgid" / "run"
        run_dir.mkdir(parents=True)
        (run_dir / "repair.status").write_text(raw_line + "\n", encoding="utf-8")
        stdout_text = "no status on stdout\n"

    code, out, _ = _run_module(
        mocker,
        {
            "repair_script": str(script),
            "termux_prefix": str(prefix),
            "fail_on_unhealthy": fail_on_unhealthy,
        },
        str(tmp_path),
        run_command_side_effect=lambda _c, _k: (0, stdout_text, ""),
    )

    assert out["healthy"] is False
    assert "port" not in out
    assert not mod._has_forbidden_control_chars(out["status_line"])
    if fail_on_unhealthy:
        assert code == 1
        assert out["failed"] is True
        assert "repair STATUS unhealthy:" in out["msg"]
        assert not mod._has_forbidden_control_chars(out["msg"])
    else:
        assert code == 0
        assert out["failed"] is False


@pytest.mark.parametrize("source", ["stdout", "status_file"])
def test_status_line_nul_smuggling_redacts_secrets_and_strips_controls_in_diagnostics(
    mocker: Any,
    tmp_path: Path,
    source: str,
) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    secret = _join("pypi-", "AgEIcHlwaS5vcmc", "9876543210abcdef")
    raw_line = _join("STATUS port=op\x00en shizuku=up sshd=up shell=yes tok", "en=", secret)

    if source == "stdout":
        stdout_text = raw_line + "\n"
    else:
        run_dir = tmp_path / ".stayturgid" / "run"
        run_dir.mkdir(parents=True)
        (run_dir / "repair.status").write_text(raw_line + "\n", encoding="utf-8")
        stdout_text = ""

    code, out, _ = _run_module(
        mocker,
        {
            "repair_script": str(script),
            "termux_prefix": str(prefix),
            "fail_on_unhealthy": True,
        },
        str(tmp_path),
        run_command_side_effect=lambda _c, _k: (0, stdout_text, ""),
    )

    assert code == 1
    assert out["failed"] is True
    assert out["healthy"] is False
    assert "port" not in out
    assert "\x00" not in out["status_line"]
    assert "\x00" not in out["msg"]
    assert "AgEIcHlwaS5vcmc" not in out["status_line"]
    assert "AgEIcHlwaS5vcmc" not in out["msg"]
    assert "[REDACTED]" in out["status_line"]
    assert "[REDACTED]" in out["msg"]


def test_status_file_leading_nul_fallback_rejected_as_unhealthy(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    run_dir = tmp_path / ".stayturgid" / "run"
    run_dir.mkdir(parents=True)
    (run_dir / "repair.status").write_text("\x00STATUS port=open shizuku=up sshd=up shell=yes\n", encoding="utf-8")

    code, out, _ = _run_module(
        mocker,
        {
            "repair_script": str(script),
            "termux_prefix": str(prefix),
            "fail_on_unhealthy": True,
        },
        str(tmp_path),
        run_command_side_effect=lambda _c, _k: (0, "", ""),
    )

    assert code == 1
    assert out["failed"] is True
    assert out["healthy"] is False
    assert "port" not in out
    assert "\x00" not in out["status_line"]
    assert "\x00" not in out["msg"]


def test_status_line_parsed_fields_remain_redacted(mocker: Any, tmp_path: Path) -> None:
    prefix = _make_prefix(tmp_path)
    script = tmp_path / "repair.sh"
    script.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    secret = _join("s3cr", "3tZ9xQ", "7mK2p")
    raw_line = _join("STATUS port=CLOSED_NO_SHELL shizuku=down sshd=up shell=no wifi=tok", "en=", secret)

    code, out, _ = _run_module(
        mocker,
        {
            "repair_script": str(script),
            "termux_prefix": str(prefix),
            "fail_on_unhealthy": True,
        },
        str(tmp_path),
        run_command_side_effect=lambda _c, _k: (1, raw_line + "\n", ""),
    )

    assert code == 1
    assert out["failed"] is True
    assert out["healthy"] is False
    assert out["port"] == "CLOSED_NO_SHELL"
    assert secret not in out["wifi"]
    assert "[REDACTED]" in out["wifi"]
    assert secret not in out["status_line"]
    assert secret not in out["msg"]


# ---------------------------------------------------------------------------
# Diagnostic sanitizer delegation (engine tests live in test_collection_diag_redact.py)
# ---------------------------------------------------------------------------


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls: list[tuple[Any, int | None, bool]] = []

    def fake_sanitize(value: Any, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_sanitize)
    assert mod.sanitize_diagnostic("raw input") == "delegated-ok"
    assert mod._format_diagnostic("raw formatted", max_chars=123) == "delegated-ok"
    assert calls == [
        ("raw input", None, False),
        ("raw formatted", 123, True),
    ]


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


def test_sanitizer_module_smoke_redaction_and_atomic_truncation() -> None:
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    low = "aaaa1111"
    curl_bin = _join("cu", "rl")
    creds = _join("alice", ":", low)

    probes = [
        (_join("\x1b[31mbad ", "Auth", "orization: Bea", "rer ", low, "\x1b[0m\r\n"), low),
        (_join("X-Auth-", "Tok", "en: ", low), low),
        (_join("tok", "en=", low), low),
        (_join(curl_bin, " ", _join("-", "u"), " ", creds, " https://192.0.2.10"), low),
        (_join(curl_bin, " ", _join("--", "user"), " ", creds, " https://192.0.2.10"), low),
        (_join("https://", "bob", ":", low, "@example.com/p"), low),
        (_join("pypi-", "AgEIcHlwaS5vcmc", "1234567890abcdef"), "AgEIcHlwaS5vcmc"),
    ]
    for raw, leak in probes:
        out = mod._format_diagnostic(raw)
        assert leak not in out, (raw, out)
        assert diag_redact.REDACTED in out
        assert "\x1b" not in out
        assert "\r" not in out
        assert mod._format_diagnostic(out) == out

    # Multi-line sanitize_diagnostic preserves LF/HTAB while stripping ANSI/controls (U+2028 -> LF).
    raw_ml = "\x1b[31merr\x1b[0m \x9b2K\x1b]0;title\x07\x00\x07\u202e\u200b\u2028ok\r\nline2\tcol2"
    out_ml = mod.sanitize_diagnostic(raw_ml)
    assert out_ml == "err \nok\nline2\tcol2"
    assert mod.sanitize_diagnostic(out_ml) == out_ml

    # Atomic [REDACTED] truncation at max_chars boundary.
    payload = "a" * (mod._MAX_DIAGNOSTIC_CHARS - 6) + diag_redact.REDACTED + "tail" * 5
    truncated = mod._format_diagnostic(payload)
    assert len(truncated) <= mod._MAX_DIAGNOSTIC_CHARS
    assert truncated.endswith("...")
    assert "[RED..." not in truncated
    assert mod._format_diagnostic(truncated) == truncated
