#!/usr/bin/env python3
"""gplaycli launcher for the pip-installed gplaycli in Homebrew's Python.

gplaycli imports pkg_resources, which current setuptools no longer ships, so
this prepends pip's vendored copy to PYTHONPATH. matlink-gpapi's generated
_pb2 modules predate protobuf 4 ("Descriptors cannot be created directly"),
so the pure-Python protobuf backend is selected unless the caller set one.
Then gplaycli runs as a module.

Interpreter: $GPLAYCLI_PYTHON, else Homebrew's unversioned python3 (its newest
python@; install there with `uv pip install --python /opt/homebrew/bin/python3
--break-system-packages gplaycli`), else python3 on PATH. No minor is pinned.
"""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import sys
import unicodedata
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

_LIB_DIR: Final[str] = str(Path(__file__).resolve().parents[2] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from diag_redact import DEFAULT_MAX_LEN as _DEFAULT_MAX_LEN
from diag_redact import REDACTED as REDACTED
from diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic

BREW_PYTHON: Final[str] = "/opt/homebrew/bin/python3"
VENDOR_PROBE_CODE: Final[str] = "import os, pip; print(os.path.join(os.path.dirname(pip.__file__), '_vendor'))"
VENDOR_TIMEOUT_SECONDS: Final[int] = 30
MAX_PYTHON_PATH_LEN: Final[int] = 4096
MAX_VENDOR_OUTPUT: Final[int] = 4096
MAX_VENDOR_STDERR: Final[int] = 2048
MAX_DIAGNOSTIC_LEN: Final[int] = _DEFAULT_MAX_LEN


class _VendorTimeoutError(RuntimeError):
    """Raised when querying pip's _vendor directory exceeds the timeout."""


def sanitize_diagnostic(text: object, *, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Strip terminal/control escapes and redact credentials via shared diag_redact."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def _has_forbidden_control(value: str) -> bool:
    if "\x00" in value:
        return True
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F:
            return True
        if cp >= 0x80 and unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            return True
    return False


def _validate_python(py: object) -> str:
    if not isinstance(py, str):
        raise ValueError("GPLAYCLI_PYTHON must be a string")
    if not py or py != py.strip():
        raise ValueError("GPLAYCLI_PYTHON must be non-empty without surrounding whitespace")
    if len(py) > MAX_PYTHON_PATH_LEN:
        raise ValueError(f"GPLAYCLI_PYTHON exceeds {MAX_PYTHON_PATH_LEN} characters")
    if _has_forbidden_control(py):
        raise ValueError(
            f"GPLAYCLI_PYTHON contains invalid control character: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if py.startswith("-"):
        raise ValueError(
            f"GPLAYCLI_PYTHON must not start with '-': {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )

    has_sep = "/" in py or (os.altsep is not None and os.altsep in py)
    if not has_sep:
        if py != "python3":
            raise ValueError(
                f"GPLAYCLI_PYTHON bare name must be 'python3' or an absolute path: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        resolved = shutil.which("python3")
        if not resolved:
            raise ValueError("python3 not found on PATH")
        if _has_forbidden_control(resolved) or resolved.startswith("-") or not os.path.isabs(resolved):
            raise ValueError(
                f"resolved python3 path is invalid: {sanitize_diagnostic(resolved, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        # Do not reject symlinks: Homebrew, pyenv, and venv python3 binaries are commonly symlinks.
        if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
            raise ValueError(
                f"resolved python3 is not an executable file: {sanitize_diagnostic(resolved, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        return resolved

    if not os.path.isabs(py):
        raise ValueError(
            f"GPLAYCLI_PYTHON path must be absolute: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    # Do not reject symlinks: Homebrew, pyenv, and venv python3 binaries are commonly symlinks.
    if not os.path.isfile(py) or not os.access(py, os.X_OK):
        raise ValueError(
            f"GPLAYCLI_PYTHON is not an executable file: {sanitize_diagnostic(py, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    return py


def _exit_code_for_error(exc: BaseException) -> int:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, (_VendorTimeoutError, subprocess.TimeoutExpired)):
            return 124
        if isinstance(cur, FileNotFoundError):
            return 127
        if isinstance(cur, PermissionError):
            return 126
        if isinstance(cur, OSError):
            if cur.errno == errno.ENOENT:
                return 127
            if cur.errno in (errno.EACCES, errno.EPERM, errno.ENOEXEC, errno.EISDIR):
                return 126
        cur = cur.__cause__
    return 1


def vendor_dir(py: str) -> str:
    """Resolve and validate pip's vendored directory path for interpreter `py`."""
    validated_py = _validate_python(py)
    try:
        result = subprocess.run(
            [validated_py, "-c", VENDOR_PROBE_CODE],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=VENDOR_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise _VendorTimeoutError(
            f"pip vendor lookup timed out after {VENDOR_TIMEOUT_SECONDS}s: "
            f"{sanitize_diagnostic(exc, max_len=MAX_DIAGNOSTIC_LEN)}"
        ) from exc
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"pip vendor lookup failed: {sanitize_diagnostic(exc, max_len=MAX_DIAGNOSTIC_LEN)}") from exc

    raw_stdout = result.stdout
    raw_stderr = result.stderr
    if not isinstance(raw_stdout, str):
        raise RuntimeError("pip vendor lookup produced non-text stdout")
    if result.returncode != 0:
        err_snip = raw_stderr[:MAX_VENDOR_STDERR] if isinstance(raw_stderr, str) else ""
        detail = sanitize_diagnostic(err_snip, max_len=MAX_DIAGNOSTIC_LEN)
        suffix = f": {detail}" if detail else ""
        raise RuntimeError(f"pip vendor lookup exited with status {result.returncode}{suffix}")

    if len(raw_stdout) > MAX_VENDOR_OUTPUT:
        raise RuntimeError(f"pip vendor lookup output exceeded {MAX_VENDOR_OUTPUT} characters")
    if "\ufffd" in raw_stdout:
        raise RuntimeError("pip vendor lookup output contained invalid UTF-8")

    if raw_stdout.endswith("\r\n"):
        vendor = raw_stdout[:-2]
    elif raw_stdout.endswith("\n"):
        vendor = raw_stdout[:-1]
    else:
        vendor = raw_stdout

    if not vendor or vendor != vendor.strip():
        raise RuntimeError("pip vendor lookup returned an empty or whitespace-padded path")
    if _has_forbidden_control(vendor):
        raise RuntimeError(
            f"pip vendor path contains control characters: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if ":" in vendor or os.pathsep in vendor:
        raise RuntimeError(
            f"pip vendor path contains path separator: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    if not os.path.isabs(vendor):
        raise RuntimeError(
            f"pip vendor path must be absolute: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    parts = vendor.split("/")
    if os.altsep is not None:
        alt_parts: list[str] = []
        for p in parts:
            alt_parts.extend(p.split(os.altsep))
        parts = alt_parts
    if ".." in parts:
        raise RuntimeError(
            f"pip vendor path must not contain '..': {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
        )
    # Reject existing symlinks/non-directories; allow nonexistent absolute paths to keep
    # tests/python/test_shell_libs.py:test_gplaycli_wrapper_sets_pythonpath compatible.
    if os.path.lexists(vendor):
        if os.path.islink(vendor):
            raise RuntimeError(
                f"pip vendor path must not be a symlink: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
        if not os.path.isdir(vendor):
            raise RuntimeError(
                f"pip vendor path is not a directory: {sanitize_diagnostic(vendor, max_len=MAX_DIAGNOSTIC_LEN)}"
            )
    return vendor


def _validate_argv(argv: object) -> list[str]:
    if isinstance(argv, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(argv, Iterable):
        raise ValueError("argv must be a sequence of strings")
    args: list[str] = []
    for item in argv:
        if not isinstance(item, str):
            raise ValueError("argv elements must be strings")
        if "\x00" in item:
            raise ValueError(f"argv element contains NUL byte: {sanitize_diagnostic(item, max_len=MAX_DIAGNOSTIC_LEN)}")
        args.append(item)
    return args


def _emit_error(prefix: str, detail: object) -> None:
    msg = sanitize_diagnostic(detail, max_len=MAX_DIAGNOSTIC_LEN)
    print(f"{prefix}: {msg}" if msg else prefix, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    try:
        args = list(sys.argv[1:]) if argv is None else _validate_argv(argv)
    except ValueError as exc:
        _emit_error("gplaycli invalid arguments", exc)
        return 2

    raw_py: object = os.environ.get("GPLAYCLI_PYTHON")
    if raw_py is None or raw_py == "":
        candidate: object = (
            BREW_PYTHON if (os.path.isfile(BREW_PYTHON) and os.access(BREW_PYTHON, os.X_OK)) else "python3"
        )
    else:
        candidate = raw_py

    try:
        py = _validate_python(candidate)
    except ValueError as exc:
        _emit_error("gplaycli invalid interpreter", exc)
        return 2

    env = os.environ.copy()
    env.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
    try:
        vendor = vendor_dir(py)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("gplaycli vendor lookup failed", exc)
        return _exit_code_for_error(exc)

    if not isinstance(vendor, str) or "\x00" in vendor or ":" in vendor:
        _emit_error("gplaycli vendor lookup failed", "invalid vendor directory returned")
        return 1

    raw_pp: object = env.get("PYTHONPATH", "")
    existing_pp = raw_pp.replace("\x00", "") if isinstance(raw_pp, str) else ""
    env["PYTHONPATH"] = f"{vendor}:{existing_pp}" if existing_pp else vendor

    try:
        return subprocess.call([py, "-m", "gplaycli.gplaycli", *args], env=env)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        _emit_error("gplaycli execution failed", exc)
        return _exit_code_for_error(exc)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
