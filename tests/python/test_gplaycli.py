"""Unit tests for control/tools/play/gplaycli.py hardening and diag_redact delegation."""

from __future__ import annotations

import errno
import importlib.util
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "control/tools/play/gplaycli.py"
LIB_DIR = str(REPO / "control" / "lib")
CANARY = "aaaabbbb11112222"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_gplaycli(name: str = "gplaycli_under_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gplaycli: Any = _load_gplaycli()


def _make_fake_py(tmp_path: Path, body: str, name: str = "fake_py") -> Path:
    path = tmp_path / name
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert gplaycli._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert gplaycli.REDACTED == diag_redact.REDACTED
    assert gplaycli.MAX_DIAGNOSTIC_LEN == diag_redact.DEFAULT_MAX_LEN
    assert LIB_DIR in sys.path

    before = sys.path.count(LIB_DIR)
    _load_gplaycli("gplaycli_reload_a")
    _load_gplaycli("gplaycli_reload_b")
    assert sys.path.count(LIB_DIR) == before

    calls: list[tuple[object, int | None, bool]] = []

    def _fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(gplaycli, "_shared_sanitize_diagnostic", _fake_shared)
    assert gplaycli.sanitize_diagnostic("hello") == "delegated"
    assert gplaycli.sanitize_diagnostic("world", max_len=42) == "delegated"
    assert gplaycli.sanitize_diagnostic("unbounded", max_len=None) == "delegated"
    assert gplaycli.sanitize_diagnostic("zero", max_len=0) == "delegated"
    assert calls == [
        ("hello", gplaycli.MAX_DIAGNOSTIC_LEN, True),
        ("world", 42, True),
        ("unbounded", None, True),
        ("zero", 0, True),
    ]


def test_sanitize_diagnostic_coercion_truncation_and_redaction() -> None:
    import diag_redact

    assert gplaycli.sanitize_diagnostic(None) == ""
    assert gplaycli.sanitize_diagnostic(b"\xffok") == "\ufffdok"
    assert gplaycli.sanitize_diagnostic(bytearray(b"line1\nline2")) == "line1 line2"
    assert gplaycli.sanitize_diagnostic(memoryview(b"mem\tview")) == "mem view"
    assert gplaycli.sanitize_diagnostic("abcdef", max_len=5) == "ab..."
    assert gplaycli.sanitize_diagnostic("abcdef", max_len=2) == "ab"
    assert gplaycli.sanitize_diagnostic("abcdef", max_len=0) == ""
    assert gplaycli.sanitize_diagnostic("abcdef", max_len=-3) == ""
    assert gplaycli.sanitize_diagnostic("ab [REDACTED] cd", max_len=7) == "ab ..."

    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert gplaycli.sanitize_diagnostic(Unprintable()) == "<unprintable>"

    gh_tok = _join("gh", "p_", "aaaa", "bbbb", "cccc", "dddd", "eeee", "1111")
    sk_tok = _join("sk-", "proj-", "aaaa", "bbbb", "cccc", "dddd")
    dirty = _join("err\r\n\x1b[31m\x1b]0;title\x07\u202e\u200b", gh_tok, "\x1b[0m")
    cleaned = gplaycli.sanitize_diagnostic(dirty)
    assert gh_tok not in cleaned
    assert "title" not in cleaned
    assert "\x1b" not in cleaned and "\u202e" not in cleaned and "\u200b" not in cleaned
    assert "\n" not in cleaned and "\r" not in cleaned
    assert gplaycli.REDACTED in cleaned
    assert gplaycli.sanitize_diagnostic(cleaned) == cleaned

    cases = [
        ("gh_tok", _join("tok ", gh_tok), "aaaabbbbcccc"),
        ("sk_tok", _join("err ", sk_tok), "aaaabbbbcccc"),
        ("bearer", _join("Auth", "orization: ", "Bea", "rer ", CANARY), CANARY),
        ("url_userinfo", _join("ht", "tps://alice:", CANARY, "@example.com/path"), CANARY),
        ("curl_u", _join("cu", "rl -u alice:", CANARY, " https://example.com"), CANARY),
        ("kv_token", _join("to", "ken=", CANARY), CANARY),
    ]
    for name, raw, leak in cases:
        out = gplaycli.sanitize_diagnostic(raw)
        assert out == diag_redact.sanitize_diagnostic(raw, max_len=gplaycli.MAX_DIAGNOSTIC_LEN, single_line=True)
        assert leak not in out, f"leak:{name}: {out!r}"
        assert gplaycli.REDACTED in out, f"missing_marker:{name}: {out!r}"
        assert gplaycli.sanitize_diagnostic(out) == out, f"idem:{name}: {out!r}"

    for benign in (
        "git push -u origin master",
        "contact alice@example.com for help",
        "config: token_ttl=3600 ok",
        "https://github.com/frdminc/stayturgid",
    ):
        assert gplaycli.sanitize_diagnostic(benign) == benign


def test_executable_mode_and_contracts() -> None:
    mode = stat.S_IMODE(SCRIPT.stat().st_mode)
    assert mode == 0o755
    assert gplaycli.BREW_PYTHON == "/opt/homebrew/bin/python3"
    assert callable(gplaycli.vendor_dir)
    assert callable(gplaycli.main)


@pytest.mark.parametrize(
    "bad_py",
    [
        123,
        "   ",
        " /usr/bin/python3",
        "/usr/bin/python3 ",
        "a" * 5000,
        "/tmp/bad\x00py",
        "/tmp/bad\npy",
        "/tmp/bad\x1b[31mpy",
        "-c",
        "--version",
        "relative/python3",
        "not_python3",
    ],
)
def test_main_rejects_invalid_gplaycli_python(
    bad_py: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = bad_py
    monkeypatch.setattr(os, "environ", env)
    assert gplaycli.main(["--help"]) == 2
    err = capsys.readouterr().err
    assert "\x00" not in err and "\x1b" not in err


def test_main_rejects_missing_dir_and_nonexec_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "missing_py"
    subdir = tmp_path / "dir_py"
    subdir.mkdir()
    nonexec = tmp_path / "nonexec_py"
    nonexec.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    nonexec.chmod(0o644)

    for candidate in (missing, subdir, nonexec):
        env = os.environ.copy()
        env["GPLAYCLI_PYTHON"] = str(candidate)
        monkeypatch.setattr(os, "environ", env)
        assert gplaycli.main([]) == 2


def test_main_allows_symlink_python_and_empty_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    real_py = _make_fake_py(
        tmp_path,
        f'if [ "$1" = "-c" ]; then echo "{vendor}"; else echo "OK:$PYTHONPATH:$PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION"; fi\n',
    )
    link_py = tmp_path / "py_link"
    link_py.symlink_to(real_py)

    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = str(link_py)
    monkeypatch.setattr(os, "environ", env)
    assert gplaycli.main(["--help"]) == 0

    resolved_which = shutil.which("python3")
    assert resolved_which is not None
    assert gplaycli._validate_python("python3") == resolved_which

    called: dict[str, Any] = {}

    def _fake_vendor(py: str) -> str:
        called["py"] = py
        return str(vendor)

    def _fake_call(cmd: list[str], env: dict[str, str] | None = None) -> int:
        called["cmd"] = cmd
        called["env"] = env
        return 0

    monkeypatch.setattr(gplaycli, "vendor_dir", _fake_vendor)
    monkeypatch.setattr(subprocess, "call", _fake_call)
    env_empty = os.environ.copy()
    env_empty["GPLAYCLI_PYTHON"] = ""
    env_empty["PYTHONPATH"] = "existing\x00path"
    monkeypatch.setattr(os, "environ", env_empty)
    assert gplaycli.main(["--flag"]) == 0
    assert called["env"]["PYTHONPATH"] == f"{vendor}:existingpath"
    assert called["env"]["PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION"] == "python"


def test_vendor_dir_passes_hardened_subprocess_kwargs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    seen: dict[str, Any] = {}

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout=f"{vendor}\n", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    assert gplaycli.vendor_dir(str(fake_py)) == str(vendor)
    assert seen["kwargs"]["stdin"] is subprocess.DEVNULL
    assert seen["kwargs"]["capture_output"] is True
    assert seen["kwargs"]["encoding"] == "utf-8"
    assert seen["kwargs"]["errors"] == "replace"
    assert seen["kwargs"]["timeout"] == 30
    assert seen["kwargs"]["check"] is False


def test_vendor_dir_rejects_bad_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    real_dir = tmp_path / "real_vendor"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_vendor"
    sym_dir.symlink_to(real_dir)
    reg_file = tmp_path / "not_a_dir"
    reg_file.write_text("x", encoding="utf-8")

    bad_results = [
        subprocess.CompletedProcess(
            [str(fake_py)], 1, stdout="", stderr=_join("Auth", "orization: ", "Bea", "rer ", CANARY, "\x1b[31m")
        ),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="   \n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/a" * 3000 + "\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad\ufffdpath\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad\x00path\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad\npath\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/bad:path\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="relative/vendor\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout="/tmp/../vendor\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout=f"{sym_dir}\n", stderr=""),
        subprocess.CompletedProcess([str(fake_py)], 0, stdout=f"{reg_file}\n", stderr=""),
    ]
    for res in bad_results:
        monkeypatch.setattr(subprocess, "run", lambda *args, _r=res, **kwargs: _r)
        with pytest.raises(RuntimeError) as exc_info:
            gplaycli.vendor_dir(str(fake_py))
        msg = str(exc_info.value)
        assert CANARY not in msg
        assert "\x1b" not in msg

    # Nonexistent absolute paths remain permitted for test_shell_libs.py compatibility.
    nonexistent = str(tmp_path / "does_not_exist_vendor")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout=f"{nonexistent}\n", stderr=""),
    )
    assert gplaycli.vendor_dir(str(fake_py)) == nonexistent


@pytest.mark.parametrize(
    ("exc", "expected_rc"),
    [
        (
            FileNotFoundError(
                errno.ENOENT, _join("missing ", "Auth", "orization: ", "Bea", "rer ", CANARY, "\x1b[31m")
            ),
            127,
        ),
        (PermissionError(errno.EACCES, _join("denied ", "to", "ken=", CANARY)), 126),
        (OSError(errno.ENOEXEC, _join("bad format ", "ht", "tps://", "u", ":", CANARY, "@example.com")), 126),
        (subprocess.TimeoutExpired(["py"], 30), 124),
        (RuntimeError(_join("boom ", "Auth", "orization: ", "Bea", "rer ", CANARY)), 1),
        (ValueError(_join("bad ", "to", "ken=", CANARY)), 1),
        (subprocess.SubprocessError(_join("sub err ", "ovh_con", "sumer_key=", CANARY)), 1),
    ],
)
def test_main_guards_vendor_and_call_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: Exception,
    expected_rc: int,
) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = str(fake_py)
    monkeypatch.setattr(os, "environ", env)

    def _raise(*args: Any, **kwargs: Any) -> Any:
        raise exc

    monkeypatch.setattr(gplaycli, "vendor_dir", _raise)
    assert gplaycli.main([]) == expected_rc
    assert CANARY not in capsys.readouterr().err

    monkeypatch.setattr(gplaycli, "vendor_dir", lambda _py: str(vendor))
    monkeypatch.setattr(subprocess, "call", _raise)
    assert gplaycli.main([]) == expected_rc
    assert CANARY not in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_argv",
    [
        "--help",
        b"--help",
        bytearray(b"--help"),
        memoryview(b"--help"),
        {"a": "b"},
        123,
        [1],
        ["ok", "bad\x00arg"],
    ],
)
def test_main_rejects_invalid_argv(bad_argv: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert gplaycli.main(bad_argv) == 2
    assert "\x00" not in capsys.readouterr().err


def test_vendor_dir_timeout_maps_to_124(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    env = os.environ.copy()
    env["GPLAYCLI_PYTHON"] = str(fake_py)
    monkeypatch.setattr(os, "environ", env)

    def _timeout(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired([str(fake_py)], 30, stderr=_join("to", "ken=", CANARY))

    monkeypatch.setattr(subprocess, "run", _timeout)
    assert gplaycli.main([]) == 124
    assert CANARY not in capsys.readouterr().err


def test_main_preserves_keyboard_interrupt_exit_130(tmp_path: Path) -> None:
    fake_py = _make_fake_py(tmp_path, "exit 0\n")
    code = (
        "import os, runpy, subprocess, sys;"
        f"os.environ['GPLAYCLI_PYTHON'] = {str(fake_py)!r};"
        "subprocess.run = lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt());"
        f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert res.returncode == 130
    assert "interrupted" in res.stderr
