"""Unit tests for control/tools/play/obtain_play_aas.py hardening."""

from __future__ import annotations

import ast
import http.client
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import time
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO / "control" / "tools" / "play" / "obtain_play_aas.py"


def _join(*parts: str) -> str:
    """Assemble synthetic secrets/URLs at runtime to keep test fixtures scanner-safe."""
    return "".join(parts)


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("obtain_play_aas_mod", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["obtain_play_aas_mod"] = module
    spec.loader.exec_module(module)
    return module


mod = _load_module()


class _StrSub(str):
    """str subclass used to ensure exact type checks reject subclasses."""


class _BytesSub(bytes):
    """bytes subclass used to ensure exact type checks reject subclasses."""


class _IntSub(int):
    """int subclass used to ensure exact type checks reject subclasses."""


class _FloatSub(float):
    """float subclass used to ensure exact type checks reject subclasses."""


# ---------------------------------------------------------------------------
# Static AST / hygiene checks on production module
# ---------------------------------------------------------------------------


def test_production_module_has_no_assert_and_parses_as_py310() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH), feature_version=(3, 10))
    asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == [], f"Unexpected assert statements at lines {asserts}"
    assert source.endswith("\n") and not source.endswith("\n\n")
    assert "type: ignore" not in source
    assert "nosec" not in source
    assert _join("adversary", "-verdict") not in source


def test_cli_flags_preserved_in_help(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    fake_bc3 = types.ModuleType("browser_cookie3")
    monkeypatch.setitem(sys.modules, "browser_cookie3", fake_bc3)
    with pytest.raises(SystemExit) as exc_info:
        mod.main(["--help"])
    assert exc_info.value.code == 0
    out = capsys.readouterr().out
    for flag in ("-e", "--email", "--timeout", "--poll", "--no-open", "--smoke-test"):
        assert flag in out


# ---------------------------------------------------------------------------
# Exact type, Unicode category, HOME, email, token validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_char",
    [
        "\x00",
        "\x07",
        "\x0b",
        "\x0c",
        "\x1b",
        "\x7f",
        "\x85",  # Cc (NEL)
        "\r",
        "\n",
        "\t",
        "\u200b",  # Cf (ZWSP)
        "\u202e",  # Cf (RLO)
        "\ufeff",  # Cf (BOM)
        "\u2066",  # Cf (LRI)
        "\u061c",  # Cf (ALM)
        "\ud800",  # Cs (surrogate)
        "\udfff",  # Cs (surrogate)
        "\u2028",  # Zl (line separator)
        "\u2029",  # Zp (paragraph separator)
    ],
)
def test_home_validation_rejects_unsafe_unicode_categories(bad_char: str) -> None:
    with pytest.raises(ValueError):
        mod._validate_home_dir(f"/tmp/fake{bad_char}home")


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "relative/path",
        "/tmp/../etc",
        _StrSub("/tmp/subhome"),
        123,
        b"/tmp/byteshome",
    ],
)
def test_home_validation_rejects_invalid_types_and_paths(bad_home: object) -> None:
    with pytest.raises(ValueError):
        mod._validate_home_dir(bad_home)


def test_home_validation_rejects_unset_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HOME", raising=False)
    with pytest.raises(ValueError):
        mod._validate_home_dir()


def test_exact_type_helpers_reject_subclasses_and_bool() -> None:
    with pytest.raises(ValueError):
        mod._validate_exact_str(_StrSub("ok"), "field")
    with pytest.raises(ValueError):
        mod._validate_exact_int(True, "count", min_value=0, max_value=10)
    with pytest.raises(ValueError):
        mod._validate_exact_int(_IntSub(3), "count", min_value=0, max_value=10)
    with pytest.raises(ValueError):
        mod._validate_timeout(True)
    with pytest.raises(ValueError):
        mod._validate_timeout(_FloatSub(1.5))
    with pytest.raises(ValueError):
        mod._validate_timeout(_IntSub(2))
    with pytest.raises(ValueError):
        mod._validate_timeout(0.0)
    with pytest.raises(ValueError):
        mod._validate_timeout(-1.0)
    with pytest.raises(ValueError):
        mod._validate_timeout(float("nan"))
    with pytest.raises(ValueError):
        mod._validate_timeout(float("inf"))
    assert mod._validate_timeout(5) == 5.0
    assert mod._validate_timeout(1.5) == 1.5


def test_email_and_token_validators() -> None:
    assert mod._validate_email("operator@example.com") == "operator@example.com"
    assert mod._validate_email("a+b@sub.example.co.uk") == "a+b@sub.example.co.uk"
    for bad_email in (
        "",
        "-e@example.com",
        "no-at-sign",
        "bad'quote@example.com",
        'bad"quote@example.com',
        "space user@example.com",
        "user@example.com\n",
        "user@example.com\u202e",
        _StrSub("operator@example.com"),
    ):
        with pytest.raises(ValueError):
            mod._validate_email(bad_email)

    good_oauth = _join("oauth2", "_4/", "0AbCdEf_1234-5678")
    assert mod._validate_oauth_token(good_oauth) == good_oauth
    for bad_oauth in (
        "",
        "wrong/abc",
        _join("oauth2", "_4/", "bad space"),
        _join("oauth2", "_4/", "a\nb"),
        _StrSub(good_oauth),
    ):
        with pytest.raises(ValueError):
            mod._validate_oauth_token(bad_oauth)

    good_aas = _join("aas", "_et/", "AK22t_valid-token.123")
    assert mod._validate_aas_token(good_aas) == good_aas
    for bad_aas in ("", "-flag", "has space", "has'quote", "has\nnewline", "has[bracket]", _StrSub(good_aas)):
        with pytest.raises(ValueError):
            mod._validate_aas_token(bad_aas)


# ---------------------------------------------------------------------------
# Hardened file I/O (O_NOFOLLOW | O_NONBLOCK, dir_fd, fstat, atomic 0o600)
# ---------------------------------------------------------------------------


def test_write_creds_atomic_0600_even_with_open_umask(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)

    email = "user@example.com"
    aas = _join("aas", "_et/", "TEST_TOKEN_ABCDEF123456")
    old_umask = os.umask(0o000)
    try:
        mod.write_creds(email, aas)
    finally:
        os.umask(old_umask)

    play_env = fake_home / ".config" / "stayturgid" / "play.env"
    apkeep_ini = fake_home / ".config" / "apkeep" / "apkeep.ini"
    assert stat.S_IMODE(play_env.stat().st_mode) == 0o600
    assert stat.S_IMODE(apkeep_ini.stat().st_mode) == 0o600
    assert stat.S_IMODE(play_env.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(apkeep_ini.parent.stat().st_mode) == 0o700

    env_text = play_env.read_text(encoding="utf-8")
    assert f"export GPLAY_EMAIL={email!r}\n" in env_text
    assert f"export GPLAY_AAS_TOKEN={aas!r}\n" in env_text
    ini_text = apkeep_ini.read_text(encoding="utf-8")
    assert ini_text == f"[google]\nemail = {email}\naas_token = {aas}\n"
    assert list(play_env.parent.glob("*.tmp")) == []
    assert list(apkeep_ini.parent.glob("*.tmp")) == []


def test_write_creds_rejects_symlink_target_and_symlink_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    cfg = fake_home / ".config" / "stayturgid"
    cfg.mkdir(parents=True, mode=0o700)
    real_target = tmp_path / "decoy.env"
    real_target.write_text("KEEP", encoding="utf-8")
    (cfg / "play.env").symlink_to(real_target)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)

    with pytest.raises(ValueError, match="symlink"):
        mod.write_creds("user@example.com", _join("aas", "_et/", "TEST123456"))
    assert real_target.read_text(encoding="utf-8") == "KEEP"

    # Symlink directory component
    fake_home2 = tmp_path / "home2"
    (fake_home2 / ".config").mkdir(parents=True, mode=0o700)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (fake_home2 / ".config" / "stayturgid").symlink_to(outside)
    monkeypatch.setenv("HOME", str(fake_home2))
    with pytest.raises(ValueError, match="symlink"):
        mod.write_creds("user@example.com", _join("aas", "_et/", "TEST123456"))


def test_write_creds_rejects_fifo_and_group_writable_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = tmp_path / "home"
    cfg = fake_home / ".config" / "stayturgid"
    cfg.mkdir(parents=True, mode=0o700)
    os.mkfifo(cfg / "play.env")
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)

    with pytest.raises(ValueError, match="regular file"):
        mod.write_creds("user@example.com", _join("aas", "_et/", "TEST123456"))

    (cfg / "play.env").unlink()
    os.chmod(cfg, 0o770)
    with pytest.raises(ValueError, match="writable"):
        mod.write_creds("user@example.com", _join("aas", "_et/", "TEST123456"))


def test_read_bounded_file_guards(tmp_path: Path) -> None:
    good = tmp_path / "ok.txt"
    good.write_text("hello world", encoding="utf-8")
    assert mod.read_bounded_file(good, max_bytes=64) == "hello world"

    sym = tmp_path / "sym.txt"
    sym.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        mod.read_bounded_file(sym, max_bytes=64)

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        mod.read_bounded_file(fifo, max_bytes=64)

    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * 100)
    with pytest.raises(ValueError, match="exceeds"):
        mod.read_bounded_file(big, max_bytes=50)

    nul = tmp_path / "nul.txt"
    nul.write_bytes(b"abc\x00def")
    with pytest.raises(ValueError, match="NUL"):
        mod.read_bounded_file(nul, max_bytes=50)

    bad_utf8 = tmp_path / "bad.bin"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="UTF-8"):
        mod.read_bounded_file(bad_utf8, max_bytes=50)


def test_unlink_scratch_files_safe(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")
    (cfg / "oauth_token.tmp").symlink_to(outside)
    (cfg / "aas_token.tmp").mkdir()
    mod._unlink_scratch_files(cfg, ("oauth_token.tmp", "aas_token.tmp"))
    assert outside.read_text(encoding="utf-8") == "keep"
    assert not (cfg / "oauth_token.tmp").exists() and not (cfg / "oauth_token.tmp").is_symlink()
    assert (cfg / "aas_token.tmp").is_dir()


def test_find_safe_venv_python_guards(tmp_path: Path) -> None:
    home = tmp_path / "h"
    bin_dir = home / ".venv-stayturgid-play" / "bin"
    bin_dir.mkdir(parents=True, mode=0o700)
    py = bin_dir / "python"
    py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(py, 0o700)
    assert mod._find_safe_venv_python(home) == py

    # World-writable executable rejected
    os.chmod(py, 0o777)
    assert mod._find_safe_venv_python(home) is None

    # Regular file in /tmp symlink target rejected
    py.unlink()
    tmp_bin = Path("/tmp") / f"stayturgid_fake_py_{os.getpid()}"
    tmp_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(tmp_bin, 0o700)
    try:
        py.symlink_to(tmp_bin)
        assert mod._find_safe_venv_python(home) is None
    finally:
        tmp_bin.unlink(missing_ok=True)


def test_find_safe_venv_python_rejects_canonicalized_macos_tmp_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "h"
    bin_dir = home / ".venv-stayturgid-play" / "bin"
    bin_dir.mkdir(parents=True, mode=0o700)
    py = bin_dir / "python"

    fake_private_tmp = tmp_path / "private" / "tmp"
    fake_private_var_tmp = tmp_path / "private" / "var" / "tmp"
    fake_private_tmp.mkdir(parents=True, mode=0o700)
    fake_private_var_tmp.mkdir(parents=True, mode=0o700)
    safe_dir = tmp_path / "opt" / "python"
    safe_dir.mkdir(parents=True, mode=0o700)

    real_realpath = os.path.realpath

    def _macos_realpath(path: str | os.PathLike[str]) -> str:
        s = os.fspath(path)
        if s == "/tmp":
            return str(fake_private_tmp)
        if s == "/var/tmp":
            return str(fake_private_var_tmp)
        return real_realpath(path)

    monkeypatch.setattr(mod.os.path, "realpath", _macos_realpath)

    for idx, root in enumerate((fake_private_tmp, fake_private_var_tmp)):
        target = root / f"fake_py_{idx}"
        target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(target, 0o700)
        py.unlink(missing_ok=True)
        py.symlink_to(target)
        assert mod._find_safe_venv_python(home) is None

    safe_target = safe_dir / "python3"
    safe_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(safe_target, 0o700)
    py.unlink(missing_ok=True)
    py.symlink_to(safe_target)
    assert mod._find_safe_venv_python(home) == py


# ---------------------------------------------------------------------------
# URL & bounded no-redirect HTTP guards
# ---------------------------------------------------------------------------


def test_validate_url_accepts_embedded_setup_and_rejects_bad_urls() -> None:
    assert mod.validate_url(mod.EMBEDDED_SETUP, allowed_hosts=("accounts.google.com",)) == mod.EMBEDDED_SETUP
    assert mod.validate_url("https://example.com:8443/path?a=1") == "https://example.com:8443/path?a=1"

    bad_urls = [
        "http://accounts.google.com/EmbeddedSetup",
        "file:///etc/passwd",
        "ftp://accounts.google.com/x",
        "javascript:alert(1)",
        "data:text/plain,hi",
        _join("http://", "user", ":", "pw", "@", "accounts.google.com/EmbeddedSetup"),
        _join("https://", "user", ":", "pw", "@", "accounts.google.com/EmbeddedSetup"),
        "https://evil.example/EmbeddedSetup",
        "https://accounts.google.com:0/x",
        "https://accounts.google.com:65536/x",
        "https://accounts.google.com:abc/x",
        "https://accounts.google.com:/x",
        "https://accounts.google.com/a\\b",
        "https://accounts.google.com/a b",
        "https://accounts.google.com/\r\nX-Inject: 1",
        "https://accounts.google.com/\u202e",
        "https://accounts.google.com/\u200b",
        "https://accounts.google.com/\ufeff",
        "https://accounts.google.com/\u2028",
        "https://accounts.google.com/\u2029",
        "https://accounts.google.com/\x85",
        "https://accounts.google.com/\ud800",
        "https://accounts%2egoogle.com/x",
        _StrSub(mod.EMBEDDED_SETUP),
    ]
    for bad in bad_urls:
        with pytest.raises(ValueError):
            mod.validate_url(bad, allowed_hosts=("accounts.google.com",))


def test_fetch_bounded_url_guards_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    redir_closed = [False]

    class _TrackingFp(io.BytesIO):
        def __init__(self, initial: bytes, closed_ref: list[bool]) -> None:
            super().__init__(initial)
            self._closed_ref = closed_ref

        def close(self) -> None:
            self._closed_ref[0] = True
            super().close()

    handler = mod._NoRedirectHandler()
    req = urllib.request.Request("https://accounts.google.com/EmbeddedSetup", method="GET")
    redir_fp = _TrackingFp(b"redirect", redir_closed)
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(req, redir_fp, 302, "Found", http.client.HTTPMessage(), "https://evil.example/")
    try:
        assert exc_info.value.code == 302
        assert "redirects" in str(exc_info.value.reason)
        assert exc_info.value.fp is redir_fp
        assert not redir_fp.closed
    finally:
        exc_info.value.close()
    assert redir_closed[0] is True

    class _FakeResp:
        def __init__(self, body: bytes, cl: str | None = None, url: str = mod.EMBEDDED_SETUP) -> None:
            self._body = io.BytesIO(body)
            self._url = url
            self.headers = http.client.HTTPMessage()
            if cl is not None:
                self.headers["Content-Length"] = cl

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def geturl(self) -> str:
            return self._url

        def read(self, amt: int = -1) -> bytes:
            return self._body.read(amt)

    class _FakeOpener:
        def __init__(self, outcome: Any) -> None:
            self._outcome = outcome

        def open(self, _req: Any, timeout: float) -> Any:
            assert timeout == 2.5
            if isinstance(self._outcome, Exception):
                raise self._outcome
            return self._outcome

    # Happy path
    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener(_FakeResp(b"ok", cl="2")))
    assert (
        mod.fetch_bounded_url(mod.EMBEDDED_SETUP, timeout=2.5, max_bytes=10, allowed_hosts=("accounts.google.com",))
        == b"ok"
    )

    # Oversized Content-Length
    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener(_FakeResp(b"ok", cl="99")))
    with pytest.raises(ValueError, match="maximum size"):
        mod.fetch_bounded_url(mod.EMBEDDED_SETUP, timeout=2.5, max_bytes=10)

    # Oversized body without Content-Length
    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener(_FakeResp(b"x" * 11)))
    with pytest.raises(ValueError, match="maximum size"):
        mod.fetch_bounded_url(mod.EMBEDDED_SETUP, timeout=2.5, max_bytes=10)

    # HTTPException & URLError sanitized
    leak_tok = _join("aas", "_et/", "SECRET_HTTP_ERROR_999")
    for err in (
        http.client.HTTPException(f"boom {leak_tok}"),
        urllib.error.URLError(f"down {leak_tok}"),
        TimeoutError(f"slow {leak_tok}"),
    ):
        monkeypatch.setattr(urllib.request, "build_opener", lambda *_a, e=err: _FakeOpener(e))
        with pytest.raises(RuntimeError) as rt_exc:
            mod.fetch_bounded_url(mod.EMBEDDED_SETUP, timeout=2.5, max_bytes=10)
        assert leak_tok not in str(rt_exc.value)
        assert "[REDACTED]" in str(rt_exc.value)

    # HTTPError response socket is closed before RuntimeError is raised
    closed = [False]
    http_err = urllib.error.HTTPError(
        mod.EMBEDDED_SETUP,
        502,
        f"bad gateway {leak_tok}",
        http.client.HTTPMessage(),
        _TrackingFp(b"err", closed),
    )
    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener(http_err))
    with pytest.raises(RuntimeError) as http_rt_exc:
        mod.fetch_bounded_url(mod.EMBEDDED_SETUP, timeout=2.5, max_bytes=10)
    assert closed[0] is True
    assert leak_tok not in str(http_rt_exc.value)
    assert "[REDACTED]" in str(http_rt_exc.value)

    # Redirect HTTPError raised by _NoRedirectHandler closes the attached response fp
    opener_redir_closed = [False]
    opener_redir_fp = _TrackingFp(b"redir", opener_redir_closed)

    class _RedirectingOpener:
        def open(self, req_arg: Any, timeout: float) -> Any:
            _ = timeout
            return handler.redirect_request(
                req_arg, opener_redir_fp, 302, "Found", http.client.HTTPMessage(), "https://evil.example/"
            )

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _RedirectingOpener())
    with pytest.raises(RuntimeError, match="redirects are not permitted"):
        mod.fetch_bounded_url(mod.EMBEDDED_SETUP, timeout=2.5, max_bytes=10)
    assert opener_redir_closed[0] is True


# ---------------------------------------------------------------------------
# Iterative pre-parse JSON gate BEFORE json.loads
# ---------------------------------------------------------------------------


def test_parse_json_bounded_valid_and_boundary_cases() -> None:
    assert mod.parse_json_bounded('{"a": 1, "b": [true, false, null, "\\uD83D\\uDE00"]}') == {
        "a": 1,
        "b": [True, False, None, "\U0001f600"],
    }
    depth_64 = "[" * 64 + "]" * 64
    expected_64: list[Any] = []
    for _ in range(63):
        expected_64 = [expected_64]
    assert mod.parse_json_bounded(depth_64) == expected_64
    exact_4300 = "1" + "0" * 4299
    assert len(str(mod.parse_json_bounded(exact_4300))) == 4300
    assert mod.parse_json_bounded(b'{"k": 1e-309}') == {"k": 1e-309}


def test_parse_json_bounded_gate_runs_before_json_loads(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def _fail_loads(*_a: Any, **_kw: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("json.loads must not be called for rejected input")

    monkeypatch.setattr(json, "loads", _fail_loads)

    bad_payloads: list[object] = [
        "[" * 65 + "]" * 65,  # depth > 64
        "1" + "0" * 4300,  # int digits > 4300
        "1e309",  # IEEE 754 overflow
        "-1e309",
        "1.7976931348623159e308",
        "1e999999999",
        "NaN",
        "Infinity",
        "-Infinity",
        '{"s": "\ud800"}',  # raw surrogate
        '{"s": "\udfff"}',
        '{"s": "\\uD800"}',  # escaped lone high surrogate
        '{"s": "\\uDC00"}',  # escaped lone low surrogate
        '{"s": "\\uD800\\uD800"}',
        "\ufeff{}",  # BOM
        "",
        "{",
        "[1,]",
        '{"a"}',
        "1 2",
        "0." + "0" * 4500,
        _StrSub("{}"),
        _BytesSub(b"{}"),
    ]
    for payload in bad_payloads:
        with pytest.raises(ValueError):
            mod.parse_json_bounded(payload)
    assert called is False

    # Node cap
    with pytest.raises(ValueError, match="node"):
        mod.parse_json_bounded("[1,2,3,4,5]", max_nodes=5)  # 1 array + 5 ints = 6 nodes
    assert called is False


def test_parse_json_bounded_rejects_duplicate_keys() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        mod.parse_json_bounded('{"a": 1, "a": 2}')


# ---------------------------------------------------------------------------
# Workflow tests (cookie read, exchange_aas, main CLI, smoke test)
# ---------------------------------------------------------------------------


class _FakePipe:
    """In-memory pipe supporting fileno(), os.read() replacement via monkeypatch, and close()."""

    def __init__(self, data: bytes, fake_fd: int) -> None:
        self.data = data
        self.offset = 0
        self._fd = fake_fd
        self.closed = False

    def fileno(self) -> int:
        return self._fd

    def close(self) -> None:
        self.closed = True


class _FakeSelector:
    """Minimal selectors.DefaultSelector double for unit testing _run_subprocess_bounded."""

    def __init__(self, pipes: dict[int, _FakePipe]) -> None:
        self._pipes = pipes
        self._registered: dict[int, Any] = {}

    def register(self, fileobj: int, events: int, data: Any = None) -> Any:
        key = types.SimpleNamespace(fd=fileobj, fileobj=fileobj, events=events, data=data)
        self._registered[fileobj] = key
        return key

    def unregister(self, fileobj: int) -> Any:
        return self._registered.pop(fileobj, None)

    def get_map(self) -> dict[int, Any]:
        return dict(self._registered)

    def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
        _ = timeout
        return [(key, 1) for key in list(self._registered.values())]

    def close(self) -> None:
        self._registered.clear()


def _install_fake_popen(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
) -> list[tuple[list[str], dict[str, Any]]]:
    calls: list[tuple[list[str], dict[str, Any]]] = []
    pipe_map: dict[int, _FakePipe] = {}
    next_fd = [100]

    def _fake_set_blocking(_fd: int, _blocking: bool) -> None:
        return None

    def _fake_read(fd: int, amt: int) -> bytes:
        pipe = pipe_map[fd]
        if pipe.offset >= len(pipe.data):
            return b""
        chunk = pipe.data[pipe.offset : pipe.offset + amt]
        pipe.offset += len(chunk)
        return chunk

    class _FakePopen:
        def __init__(self, cmd: list[str], **kwargs: Any) -> None:
            calls.append((cmd, kwargs))
            rc, out_bytes, err_bytes = handler(cmd, kwargs)
            self._rc = rc
            self.pid = 4242
            out_fd = next_fd[0]
            err_fd = next_fd[0] + 1
            next_fd[0] += 2
            self.stdout = _FakePipe(out_bytes, out_fd)
            self.stderr = _FakePipe(err_bytes, err_fd)
            pipe_map[out_fd] = self.stdout
            pipe_map[err_fd] = self.stderr

        def poll(self) -> int | None:
            return self._rc

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            return self._rc

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    monkeypatch.setattr(mod.subprocess, "Popen", _FakePopen)
    monkeypatch.setattr(mod.selectors, "DefaultSelector", lambda: _FakeSelector(pipe_map))
    monkeypatch.setattr(mod.os, "set_blocking", _fake_set_blocking)
    monkeypatch.setattr(mod.os, "read", _fake_read)
    return calls


def test_read_oauth_cookie_and_exchange_aas(monkeypatch: pytest.MonkeyPatch) -> None:
    good_oauth = _join("oauth2", "_4/", "0AbCdEf_1234-5678")
    good_aas = _join("aas", "_et/", "AK22t_token-value_999")

    class _Cookie:
        def __init__(self, name: object, value: object) -> None:
            self.name = name
            self.value = value

    fake_bc3 = types.ModuleType("browser_cookie3")
    setattr(
        fake_bc3,
        "chrome",
        lambda domain_name: [
            _Cookie(_StrSub("oauth_token"), good_oauth),
            _Cookie("oauth_token", _StrSub(good_oauth)),
            _Cookie("oauth_token", good_oauth),
        ],
    )
    monkeypatch.setitem(sys.modules, "browser_cookie3", fake_bc3)
    assert mod.read_oauth_cookie() == good_oauth

    # Exchange success
    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/usr/bin/apkeep")
    extra_var = _join("UNALLOWLISTED_", "CUSTOM_SECRET")
    monkeypatch.setenv(extra_var, _join("dummy", "_value_123"))

    def _ok_handler(cmd: list[str], kwargs: dict[str, Any]) -> tuple[int, bytes, bytes]:
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["shell"] is False
        assert kwargs["close_fds"] is True
        assert kwargs["start_new_session"] is True
        assert extra_var not in kwargs["env"]
        assert cmd[1:] == ["-e", "u@example.com", "--oauth-token", good_oauth]
        return (0, b"", f"AAS Token: {good_aas}\n".encode("utf-8"))

    _install_fake_popen(monkeypatch, _ok_handler)
    assert mod.exchange_aas("u@example.com", good_oauth) == good_aas

    # Exchange failure sanitizes leaked secrets and ANSI codes
    def _fail_handler(_cmd: list[str], _kwargs: dict[str, Any]) -> tuple[int, bytes, bytes]:
        return (1, b"", f"\x1b[31mERROR\x1b[0m failed with {good_oauth}\u202e".encode("utf-8"))

    _install_fake_popen(monkeypatch, _fail_handler)
    with pytest.raises(RuntimeError) as exc_info:
        mod.exchange_aas("u@example.com", good_oauth)
    err = str(exc_info.value)
    assert good_oauth not in err
    assert "\x1b" not in err
    assert "\u202e" not in err
    assert "[REDACTED]" in err

    # Exchange fails closed on truncated stdout (>64 KiB) so partial token is never returned
    partial_aas = _join("aas", "_et/", "A" * 200)
    truncated_stdout = b"x" * 65499 + f"\nAAS Token: {partial_aas}".encode("utf-8")
    assert len(truncated_stdout) > mod.MAX_SUBPROCESS_OUTPUT_BYTES

    def _truncated_out_handler(_cmd: list[str], _kwargs: dict[str, Any]) -> tuple[int, bytes, bytes]:
        return (0, truncated_stdout, b"")

    _install_fake_popen(monkeypatch, _truncated_out_handler)
    with pytest.raises(RuntimeError, match="truncated") as trunc_exc:
        mod.exchange_aas("u@example.com", good_oauth)
    assert partial_aas not in str(trunc_exc.value)
    assert "aas_et/" not in str(trunc_exc.value)

    # Exchange fails closed on truncated stderr (>64 KiB)
    def _truncated_err_handler(_cmd: list[str], _kwargs: dict[str, Any]) -> tuple[int, bytes, bytes]:
        return (0, f"AAS Token: {good_aas}\n".encode("utf-8"), b"e" * (mod.MAX_SUBPROCESS_OUTPUT_BYTES + 1))

    _install_fake_popen(monkeypatch, _truncated_err_handler)
    with pytest.raises(RuntimeError, match="truncated"):
        mod.exchange_aas("u@example.com", good_oauth)

    # Exchange timeout
    def _timeout_run(cmd: list[str], **_kwargs: Any) -> tuple[int, str, str, bool]:
        raise subprocess.TimeoutExpired(cmd, mod.APKEEP_TIMEOUT_SECONDS)

    monkeypatch.setattr(mod, "_run_subprocess_bounded", _timeout_run)
    with pytest.raises(RuntimeError, match="timed out"):
        mod.exchange_aas("u@example.com", good_oauth)

    # Missing apkeep raises SystemExit message
    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: None)
    with pytest.raises(SystemExit, match="apkeep not on PATH"):
        mod.exchange_aas("u@example.com", good_oauth)


def test_main_happy_path_with_smoke_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    cfg = fake_home / ".config" / "stayturgid"
    cfg.mkdir(parents=True, mode=0o700)
    (cfg / "oauth_token.tmp").write_text("stale", encoding="utf-8")

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)
    monkeypatch.setitem(sys.modules, "browser_cookie3", types.ModuleType("browser_cookie3"))
    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/usr/bin/apkeep")

    old_tok = _join("oauth2", "_4/", "OLD_STALE_TOKEN")
    new_tok = _join("oauth2", "_4/", "NEW_FRESH_TOKEN")
    aas_tok = _join("aas", "_et/", "LONG_AAS_TOKEN_123456")
    seq = iter([old_tok, old_tok, new_tok])
    monkeypatch.setattr(mod, "read_oauth_cookie", lambda: next(seq))
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    opened: list[str] = []

    def _fake_open(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr(mod.webbrowser, "open", _fake_open)

    def _handler(cmd: list[str], _kwargs: dict[str, Any]) -> tuple[int, bytes, bytes]:
        if "--oauth-token" in cmd:
            return (0, f"AAS Token: {aas_tok}\n".encode("utf-8"), b"")
        return (0, f"versions ok {aas_tok}\x1b[32m!\x1b[0m".encode("utf-8"), b"")

    calls = _install_fake_popen(monkeypatch, _handler)
    rc = mod.main(["-e", "op@example.com", "--timeout", "10", "--poll", "0.1", "--smoke-test"])
    assert rc == 0
    assert opened == [mod.EMBEDDED_SETUP]
    assert len(calls) == 2
    assert not (cfg / "oauth_token.tmp").exists()

    out = capsys.readouterr().out
    assert f"AAS prefix {aas_tok[:12]}" in out
    assert f"len {len(aas_tok)}" in out
    assert aas_tok not in out
    assert "\x1b" not in out


def test_main_timeout_and_invalid_cli_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)
    monkeypatch.setitem(sys.modules, "browser_cookie3", types.ModuleType("browser_cookie3"))

    # Invalid CLI flags exit 2
    for bad_args in (
        ["-e", "-bad@example.com"],
        ["-e", "op@example.com", "--timeout", "0"],
        ["-e", "op@example.com", "--poll", "0"],
        ["-e", "op@example.com", "--poll", "nan"],
    ):
        with pytest.raises(SystemExit) as exc_info:
            mod.main(bad_args)
        assert exc_info.value.code == 2

    # Timeout returns 1
    now = [0.0]

    def _adv_mono() -> float:
        now[0] += 5.0
        return now[0]

    monkeypatch.setattr(mod.time, "monotonic", _adv_mono)
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(mod, "read_oauth_cookie", lambda: None)
    rc = mod.main(["-e", "op@example.com", "--timeout", "3", "--poll", "0.5", "--no-open"])
    assert rc == 1
    assert "timed out" in capsys.readouterr().err


def test_main_invalid_baseline_cookie_proceeds_to_embedded_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".config" / "stayturgid").mkdir(parents=True, mode=0o700)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)
    monkeypatch.setitem(sys.modules, "browser_cookie3", types.ModuleType("browser_cookie3"))
    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/usr/bin/apkeep")
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    opened: list[str] = []

    def _fake_open(url: str) -> bool:
        opened.append(url)
        return True

    monkeypatch.setattr(mod.webbrowser, "open", _fake_open)

    fresh_tok = _join("oauth2", "_4/", "FRESH_AFTER_INVALID_BASELINE")
    aas_tok = _join("aas", "_et/", "LONG_AAS_TOKEN_123456")
    calls_count = [0]

    def _fake_read_cookie() -> str | None:
        calls_count[0] += 1
        if calls_count[0] == 1:
            raise ValueError("invalid oauth_token format")
        return fresh_tok

    monkeypatch.setattr(mod, "read_oauth_cookie", _fake_read_cookie)
    _install_fake_popen(
        monkeypatch,
        lambda _cmd, _kwargs: (0, f"AAS Token: {aas_tok}\n".encode("utf-8"), b""),
    )

    rc = mod.main(["-e", "op@example.com", "--timeout", "10", "--poll", "0.1"])
    assert rc == 0
    assert opened == [mod.EMBEDDED_SETUP]
    assert calls_count[0] == 2


def test_main_truncated_exchange_does_not_write_creds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_home = tmp_path / "home"
    cfg = fake_home / ".config" / "stayturgid"
    cfg.mkdir(parents=True, mode=0o700)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(mod, "CONFIG_DIR", mod._INITIAL_CONFIG_DIR)
    monkeypatch.setattr(mod, "PLAY_ENV", mod._INITIAL_PLAY_ENV)
    monkeypatch.setattr(mod, "APKEEP_INI", mod._INITIAL_APKEEP_INI)
    monkeypatch.setitem(sys.modules, "browser_cookie3", types.ModuleType("browser_cookie3"))
    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/usr/bin/apkeep")
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    fresh_tok = _join("oauth2", "_4/", "FRESH_FOR_TRUNC_TEST")
    seq = iter([None, fresh_tok])
    monkeypatch.setattr(mod, "read_oauth_cookie", lambda: next(seq))

    partial_aas = _join("aas", "_et/", "B" * 200)
    truncated_stdout = b"x" * 65499 + f"\nAAS Token: {partial_aas}".encode("utf-8")
    _install_fake_popen(monkeypatch, lambda _cmd, _kwargs: (0, truncated_stdout, b""))

    rc = mod.main(["-e", "op@example.com", "--timeout", "10", "--poll", "0.1", "--no-open"])
    assert rc == 1
    assert "truncated" in capsys.readouterr().err
    assert not (cfg / "play.env").exists()
    assert not (cfg / "apkeep.ini").exists()


# ---------------------------------------------------------------------------
# Diagnostic sanitizer delegation & Play-specific token redaction
# ---------------------------------------------------------------------------


def test_sanitize_diagnostic_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    assert mod.REDACTED == diag_redact.REDACTED
    assert mod.MAX_DIAGNOSTIC_LEN == diag_redact.DEFAULT_MAX_LEN

    calls: list[tuple[object, int | None, bool]] = []
    real_shared = mod._shared_sanitize_diagnostic

    def _spy(
        value: object, *, max_len: int | None = None, max_bytes: int | None = None, single_line: bool = True
    ) -> str:
        calls.append((value, max_len, single_line))
        return real_shared(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod.sanitize_diagnostic("hello\nworld") == "hello world"
    assert mod._truncate_diagnostic("abc", 10) == "abc"
    assert mod.sanitize_diagnostic("ignored", max_len=0) == ""
    assert mod.sanitize_diagnostic("ignored", max_len=-1) == ""
    assert calls == [
        ("hello\nworld", None, True),
        ("abc", mod._MAX_DIAG_RAW_CHARS, True),
    ]


def test_sanitize_diagnostic_play_tokens_and_integration() -> None:
    s_aas = _join("aas", "_et/", "test_tok_0000")
    s_aas_gen = _join("aas", "_gen_", "test_tok_0000")
    s_oauth = _join("oauth2", "_4/", "test_tok_0000")
    s_pw = _join("pw", "0000")
    s_hdr = _join("hdr", "0000")
    s_curl_val = _join("user0:", s_pw)

    probes: list[tuple[str, str, str]] = [
        ("aas_et", f"got {s_aas}", s_aas),
        ("aas_generic", f"got {s_aas_gen}", s_aas_gen),
        ("oauth2_4", f"cookie={s_oauth}", s_oauth),
        ("cli_oauth_space", _join("apkeep --oauth", "-token ", s_oauth), s_oauth),
        ("cli_oauth_eq", _join("apkeep --oauth", "-token=", s_oauth), s_oauth),
        ("cli_oauth_quoted", _join("apkeep --oauth", '-token "', s_oauth, '"'), s_oauth),
        ("cli_t_aas", _join("apkeep -t ", s_aas), s_aas),
        ("url_userinfo", _join("https://", "alice", ":", s_pw, "@example.com/a"), s_pw),
        ("auth_header", _join("Auth", "orization: ", "Bea", "rer ", s_hdr), s_hdr),
        ("kv_password", _join("pass", "word=", s_pw), s_pw),
        ("curl_short_u", _join("cu", "rl ", "-u", " ", s_curl_val, " https://example.com"), s_pw),
        ("curl_long_user", _join("cu", "rl ", "--", "user=", s_curl_val, " https://example.com"), s_pw),
        ("ansi_stripped", f"\x1b[31merr {s_aas}\x1b[0m", s_aas),
    ]
    for label, raw, leaked in probes:
        once = mod.sanitize_diagnostic(raw)
        twice = mod.sanitize_diagnostic(once)
        assert leaked not in once, f"{label} leaked secret: {once!r}"
        assert "[REDACTED]" in once, f"{label} missing [REDACTED]: {once!r}"
        assert once == twice, f"{label} not idempotent: {once!r} != {twice!r}"
        assert not mod._has_unsafe_unicode(once), f"{label} left unsafe unicode: {once!r}"
        assert "[REDACTED]]" not in once, f"{label} doubled bracket: {once!r}"

    # Preserves benign Play diagnostics and scratch filenames
    for benign in (
        "Connection refused to accounts.google.com:443",
        "cannot remove aas_token.tmp",
        "apkeep failed rc=1 status=403 version=0.17.0",
        "Signed in as operator@example.com",
        "apkeep --oauth-token [REDACTED]",
        "[apkeep --oauth-token [REDACTED]]",
    ):
        assert mod.sanitize_diagnostic(benign) == benign

    # Redaction smuggling immediately attached to [REDACTED] is still redacted
    smuggled = mod.sanitize_diagnostic(_join("apkeep --oauth", "-token=[REDACTED]", s_pw))
    assert s_pw not in smuggled
    assert smuggled == "apkeep --oauth-token=[REDACTED]"

    # Truncation must never split [REDACTED]
    prefix = "x" * 10
    truncated = mod._truncate_diagnostic(f"{prefix}{s_aas}", 18)
    assert truncated.endswith("...")
    assert "[RED" not in truncated


def test_open_dir_walk_fd_allows_root_os_symlink_and_rejects_deeper_or_non_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import errno as _errno

    real_open = mod.os.open
    real_lstat = mod.os.lstat
    real_close = mod.os.close

    def _run_case(link_idx_name: str, uid: int, *, expect_ok: bool) -> None:
        opened_fds: list[int] = []
        closed_fds: list[int] = []
        fake_fd = 100

        def _fake_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
            nonlocal fake_fd
            if path == "/":
                fake_fd += 1
                opened_fds.append(fake_fd)
                return fake_fd
            if path == link_idx_name and (flags & getattr(os, "O_NOFOLLOW", 0)):
                raise OSError(_errno.ELOOP, "symlink encountered")
            fake_fd += 1
            opened_fds.append(fake_fd)
            return fake_fd

        def _fake_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
            if path == link_idx_name:
                return os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, uid, 0, 10, 0, 0, 0))
            return real_lstat("/")

        def _fake_close(fd: int) -> None:
            closed_fds.append(fd)

        monkeypatch.setattr(mod.os, "open", _fake_open)
        monkeypatch.setattr(mod.os, "lstat", _fake_lstat)
        monkeypatch.setattr(mod.os, "close", _fake_close)

        if expect_ok:
            fd = mod._open_dir_walk_fd(Path("/var/folders/aa/bb"))
            assert fd > 100
            assert set(opened_fds[:-1]) == set(closed_fds)
        else:
            with pytest.raises(ValueError, match="symlink"):
                mod._open_dir_walk_fd(Path("/var/folders/aa/bb"))
            assert set(opened_fds) == set(closed_fds)
        monkeypatch.setattr(mod.os, "open", real_open)
        monkeypatch.setattr(mod.os, "lstat", real_lstat)
        monkeypatch.setattr(mod.os, "close", real_close)

    # Root-owned /var at idx == 0 allowed
    _run_case("var", 0, expect_ok=True)
    # Non-root /var at idx == 0 rejected
    _run_case("var", 501, expect_ok=False)
    # Deeper root-owned symlink rejected
    _run_case("folders", 0, expect_ok=False)


def test_atomic_write_secret_dir_fsync_error_handling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno as _errno

    real_fsync = os.fsync
    target = tmp_path / "cfg" / "play.env"

    # Unexpected dir_fd errors (EIO, ENOSPC) must propagate
    for fatal_err in (_errno.EIO, _errno.ENOSPC):
        call_count = [0]

        def _fail_dir_fsync(fd: int, err: int = fatal_err, counts: list[int] = call_count) -> None:
            counts[0] += 1
            if counts[0] == 2:
                raise OSError(err, "simulated dir fsync failure")
            real_fsync(fd)

        monkeypatch.setattr(mod.os, "fsync", _fail_dir_fsync)
        with pytest.raises(OSError) as exc_info:
            mod._atomic_write_secret(target, "data", home=tmp_path)
        assert exc_info.value.errno == fatal_err

    # Allowlisted dir_fd errors are ignored
    ignorable = [_errno.EINVAL, _errno.EROFS, _errno.EBADF, getattr(_errno, "ENOTSUP", _errno.EINVAL)]
    eopnotsupp = getattr(_errno, "EOPNOTSUPP", None)
    if eopnotsupp is not None and eopnotsupp not in ignorable:
        ignorable.append(eopnotsupp)
    for ok_err in ignorable:
        call_count = [0]

        def _ignore_dir_fsync(fd: int, err: int = ok_err, counts: list[int] = call_count) -> None:
            counts[0] += 1
            if counts[0] == 2:
                raise OSError(err, "simulated ignorable dir fsync error")
            real_fsync(fd)

        monkeypatch.setattr(mod.os, "fsync", _ignore_dir_fsync)
        mod._atomic_write_secret(target, "data", home=tmp_path)
        assert target.read_text(encoding="utf-8") == "data"

    # File fd fsync EINVAL must still propagate
    def _fail_file_fsync(_fd: int) -> None:
        raise OSError(_errno.EINVAL, "file fsync failed")

    monkeypatch.setattr(mod.os, "fsync", _fail_file_fsync)
    with pytest.raises(OSError) as file_exc:
        mod._atomic_write_secret(target, "data", home=tmp_path)
    assert file_exc.value.errno == _errno.EINVAL


def test_run_subprocess_bounded_truncation_timeout_and_env_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Output exceeding max_bytes is truncated without deadlocking the child
    code_big = (
        "import sys; sys.stdout.write('A' * 4096); sys.stderr.write('B' * 4096); sys.stdout.flush(); sys.stderr.flush()"
    )
    rc, out, err, truncated = mod._run_subprocess_bounded(
        [sys.executable, "-c", code_big],
        timeout=5.0,
        max_bytes=128,
    )
    assert rc == 0
    assert out == "A" * 128
    assert err == "B" * 128
    assert truncated is True

    # 1b. Output exactly equal to max_bytes is not reported as truncated
    code_exact = "import sys; sys.stdout.write('A' * 128); sys.stdout.flush()"
    rc_exact, out_exact, err_exact, trunc_exact = mod._run_subprocess_bounded(
        [sys.executable, "-c", code_exact],
        timeout=5.0,
        max_bytes=128,
    )
    assert rc_exact == 0
    assert out_exact == "A" * 128
    assert err_exact == ""
    assert trunc_exact is False

    # 1c. Output of max_bytes + 1 is reported as truncated
    code_over = "import sys; sys.stdout.write('A' * 129); sys.stdout.flush()"
    rc_over, out_over, _err_over, trunc_over = mod._run_subprocess_bounded(
        [sys.executable, "-c", code_over],
        timeout=5.0,
        max_bytes=128,
    )
    assert rc_over == 0
    assert out_over == "A" * 128
    assert trunc_over is True

    # 2. Timeout terminates and reaps child (even one that ignores SIGTERM)
    code_hang = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(10)"
    t0 = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_subprocess_bounded(
            [sys.executable, "-c", code_hang],
            timeout=0.2,
            max_bytes=128,
        )
    assert time.monotonic() - t0 < 2.5

    # 3. Environment allowlist strips unallowlisted vars while retaining PATH and HOME
    blocked_var = _join("UNALLOWLISTED_", "BLOCKED_ENV")
    blocked_val = _join("blocked_", "sentinel_99")
    monkeypatch.setenv(blocked_var, blocked_val)
    code_env = "import json, os; print(json.dumps(sorted(os.environ.keys())))"
    rc_env, out_env, _err_env, trunc_env = mod._run_subprocess_bounded(
        [sys.executable, "-c", code_env],
        timeout=5.0,
        max_bytes=8192,
    )
    assert rc_env == 0
    assert trunc_env is False
    env_keys = set(json.loads(out_env))
    assert blocked_var not in env_keys
    assert "PATH" in env_keys
    assert "HOME" in env_keys


def test_run_subprocess_bounded_deadline_and_stderr_fairness(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Continuously readable stdout cannot exceed deadline; terminates process group
    terminated: list[Any] = []
    pipe_map: dict[int, _FakePipe] = {}
    out_fd = 500
    err_fd = 501
    out_pipe = _FakePipe(b"", out_fd)
    err_pipe = _FakePipe(b"", err_fd)
    pipe_map[out_fd] = out_pipe
    pipe_map[err_fd] = err_pipe

    class _NeverEndingPopen:
        def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
            self.pid = 5151
            self.stdout = out_pipe
            self.stderr = err_pipe

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            return 0

    now = [0.0]
    reads = [0]

    def _adv_mono() -> float:
        return now[0]

    def _infinite_read(fd: int, amt: int) -> bytes:
        _ = amt
        reads[0] += 1
        now[0] += 0.2
        if fd == out_fd:
            return b"x" * 64
        return b""

    monkeypatch.setattr(mod.subprocess, "Popen", _NeverEndingPopen)
    monkeypatch.setattr(mod.selectors, "DefaultSelector", lambda: _FakeSelector(pipe_map))
    monkeypatch.setattr(mod.os, "set_blocking", lambda _fd, _b: None)
    monkeypatch.setattr(mod.os, "read", _infinite_read)
    monkeypatch.setattr(mod.time, "monotonic", _adv_mono)
    monkeypatch.setattr(mod, "_terminate_process_safely", lambda p: terminated.append(p))

    with pytest.raises(subprocess.TimeoutExpired):
        mod._run_subprocess_bounded(["fake"], timeout=0.5, max_bytes=128)
    assert len(terminated) == 1
    assert reads[0] <= 5

    # 2. Continuously readable stdout does not starve stderr within the same loop
    out_pipe_2 = _FakePipe(b"", out_fd)
    err_pipe_2 = _FakePipe(b"stderr-seen", err_fd)
    pipe_map_2 = {out_fd: out_pipe_2, err_fd: err_pipe_2}
    stderr_reads = [0]
    stdout_reads = [0]
    read_order: list[str] = []

    class _FairPopen:
        def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
            self.pid = 5152
            self.stdout = out_pipe_2
            self.stderr = err_pipe_2

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            return 0

    def _fair_read(fd: int, amt: int) -> bytes:
        _ = amt
        if fd == out_fd:
            stdout_reads[0] += 1
            read_order.append("out")
            return b"O" * 1024 if stdout_reads[0] <= 3 else b""
        stderr_reads[0] += 1
        read_order.append("err")
        if stderr_reads[0] == 1:
            return err_pipe_2.data
        return b""

    monkeypatch.setattr(mod.subprocess, "Popen", _FairPopen)
    monkeypatch.setattr(mod.selectors, "DefaultSelector", lambda: _FakeSelector(pipe_map_2))
    monkeypatch.setattr(mod.os, "read", _fair_read)
    monkeypatch.setattr(mod.time, "monotonic", lambda: 0.0)

    rc, out, err, truncated = mod._run_subprocess_bounded(["fake"], timeout=5.0, max_bytes=64)
    assert rc == 0
    assert out == "O" * 64
    assert err == "stderr-seen"
    assert truncated is True
    assert read_order.index("err") == 1


def test_terminate_process_safely_kills_surviving_descendant_after_leader_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import signal as _signal

    class _FakeLeader:
        def __init__(self, pid: int, returncode: int | None) -> None:
            self.pid = pid
            self._rc = returncode
            self.terminated = False
            self.killed = False
            self.polls = 0
            self.waits: list[float | None] = []

        def poll(self) -> int | None:
            self.polls += 1
            return self._rc

        def wait(self, timeout: float | None = None) -> int:
            self.waits.append(timeout)
            return 0 if self._rc is None else self._rc

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

    own_pgrp = os.getpgrp()
    child_pid = own_pgrp + 1000
    signals: list[tuple[int, int]] = []
    now = [0.0]

    def _adv_mono() -> float:
        now[0] += 0.11
        return now[0]

    def _fake_killpg(pgid: int, sig: int) -> None:
        signals.append((pgid, sig))
        if sig == 0:
            # Simulate surviving SIGTERM-ignoring descendant even after leader exited
            return

    monkeypatch.setattr(mod.os, "killpg", _fake_killpg)
    monkeypatch.setattr(mod.time, "monotonic", _adv_mono)
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    # 1. Leader already exited (poll() == 0) while group survives -> must escalate to SIGKILL
    leader = _FakeLeader(child_pid, 0)
    mod._terminate_process_safely(leader)
    assert signals[0] == (child_pid, _signal.SIGTERM)
    assert any(sig == 0 for _pg, sig in signals)
    assert signals[-1] == (child_pid, _signal.SIGKILL)
    assert leader.polls >= 1
    assert leader.waits == [2.0]

    # 2. Group exits during SIGTERM -> ProcessLookupError returns without SIGKILL
    signals.clear()

    def _fake_killpg_gone(pgid: int, sig: int) -> None:
        signals.append((pgid, sig))
        raise ProcessLookupError

    monkeypatch.setattr(mod.os, "killpg", _fake_killpg_gone)
    gone_leader = _FakeLeader(child_pid, 0)
    mod._terminate_process_safely(gone_leader)
    assert signals == [(child_pid, _signal.SIGTERM)]
    assert gone_leader.polls == 1

    # 3. Own process group must never be passed to os.killpg
    signals.clear()
    monkeypatch.setattr(mod.os, "killpg", _fake_killpg)
    self_group_proc = _FakeLeader(own_pgrp, None)
    mod._terminate_process_safely(self_group_proc)
    assert signals == []
    assert self_group_proc.terminated is True
    assert self_group_proc.killed is False
