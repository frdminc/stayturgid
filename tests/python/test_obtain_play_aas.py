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
    handler = mod._NoRedirectHandler()
    req = urllib.request.Request("https://accounts.google.com/EmbeddedSetup", method="GET")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(req, None, 302, "Found", http.client.HTTPMessage(), "https://evil.example/")
    assert exc_info.value.code == 302
    assert "redirects" in str(exc_info.value.reason)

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

    # Exchange timeout
    def _timeout_run(cmd: list[str], **_kwargs: Any) -> tuple[int, str, str]:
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


# ---------------------------------------------------------------------------
# Diagnostic sanitizer: 46+ core secrets, 15+ URL smuggling, 22+ ANSI/BiDi,
# 9+ preservation probes, idempotency (zero ]] doubling), 18 adversarial 50k-66k
# ---------------------------------------------------------------------------


def _core_secret_probes() -> list[tuple[str, str, str]]:
    """Return (label, raw_input, secret_substring_that_must_disappear) for 48 core secrets."""
    s_aas = _join("aas", "_et/", "AK22t_", "SuperSecret", "AasToken999")
    s_aas_gen = _join("aas", "_generic_", "TokenValue", "123456789")
    s_oauth = _join("oauth2", "_4/", "0AbCdEf", "GhIjKlMn", "OpQrStUvWxYz")
    s_ya29 = _join("ya", "29.", "a0AfH6SMB_", "example_", "google_tok")
    s_1rr = _join("1/", "/", "0g_Refresh", "Token_0123", "456789ab", "cdefghij")
    s_aiza = _join("AI", "za", "SyA1B2C3D4", "E5F6G7H8", "I9J0K1L2M3N4")
    s_goc = _join("GOC", "SPX-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx")
    s_akia = _join("AK", "IA", "IOSFODNN", "7EXAMPLE")
    s_asia = _join("AS", "IA", "IOSFODNN", "7EXAMPLE")
    s_abia = _join("AB", "IA", "12345678", "90ABCDEF")
    s_acca = _join("AC", "CA", "12345678", "90ABCDEF")
    s_sigv4_cred = _join("20261221/", "us-east-1/s3/", "aws4", "_request")
    s_sigv4_sig = _join("abcdef01", "23456789", "abcdef01", "23456789abcdef")
    s_ghp = _join("gh", "p_", "1234567890", "abcdefghij", "klmnopqr")
    s_gho = _join("gh", "o_", "1234567890", "abcdefghij", "klmnopqr")
    s_ghs = _join("gh", "s_", "1234567890", "abcdefghij", "klmnopqr")
    s_ghpat = _join("github", "_pat_", "11ABCDEFG_", "0123456789", "abcdef")
    s_glpat = _join("gl", "pat-", "AbCdEfGh", "IjKlMnOp", "QrSt")
    s_glrt = _join("gl", "rt-", "AbCdEfGh", "IjKlMnOp", "QrSt")
    s_xoxb = _join("xox", "b-", "1234567890", "-1234567890", "-abcdef")
    s_xapp = _join("xap", "p-", "1-A1234567890", "-1234567890", "-abcdef")
    s_slack_wh = _join("T00000000/", "B00000000/", "XXXXXXXX", "XXXXXXXX", "XXXXXXXX")
    s_disc_wh = _join("1234567890/", "abcdefghij", "klmnopqrst", "uvwxyz")
    s_teams_wh = _join("webhookb2/", "abc-def-123/", "IncomingWebhook/", "secret999")
    s_sk = _join("sk", "-proj-", "AbCdEfGh", "IjKlMnOp", "QrStUvWx1234")
    s_ska = _join("sk", "-ant-", "api03-", "AbCdEfGh", "IjKlMnOpQrSt")
    s_str_sk = _join("sk", "_live_", "1234567890", "AbCdEfGhIj")
    s_str_rk = _join("rk", "_test_", "1234567890", "AbCdEfGhIj")
    s_whsec = _join("wh", "sec_", "1234567890", "AbCdEfGhIj")
    s_sg = _join("SG.", "AbCdEfGh", "IjKlMnOpQr", ".StUvWxYz", "0123456789Ab")
    s_mg = _join("key", "-", "01234567", "89abcdef", "01234567", "89abcdef")
    s_npm = _join("np", "m_", "1234567890", "AbCdEfGh", "IjKlMn")
    s_pypi = _join("py", "pi-", "AgEIcHlwaS", "5vcmcCJDEy", "MzQ1Njc4")
    s_hf = _join("h", "f_", "AbCdEfGh", "IjKlMnOp", "QrStUvWxYz")
    s_hvs = _join("hv", "s.", "CAESIG12", "34567890", "abcdef")
    s_do = _join("do", "p_v1_", "01234567", "89abcdef", "01234567", "89abcdef")
    s_ts = _join("ts", "key-auth-", "k12345", "67890-abc", "def123456")
    s_age = _join("AGE", "-SECRET-", "KEY-1", "QPZRY9X8", "GF2TVDW0", "S3JN54KH", "CE6MUA7L")
    s_tg = _join("123456789:", "A", "A", "BbCcDdEe", "FfGgHhIi", "JjKkLlMmNnOoPpQq")
    s_shp = _join("shp", "at_", "01234567", "89abcdef", "0123456789")
    s_lin = _join("lin", "_api_", "12345678", "90AbCdEf", "GhIjKlMn")
    s_dp = _join("dp", ".st.", "prd.", "AbCdEfGh", "IjKlMnOpQr")
    s_sbp = _join("sb", "p_", "01234567", "89abcdef", "0123456789")
    s_psc = _join("pscale", "_tkn_", "12345678", "90AbCdEf", "GhIjKlMn")
    s_atl = _join("ATATT", "3x", "FfGF0AbCd", "EfGhIjKl", "MnOpQrSt")
    s_glsa = _join("gl", "sa_", "12345678", "90AbCdEf", "GhIjKlMn")
    s_vcl = _join("ver", "cel_", "12345678", "90AbCdEf", "GhIjKlMn")
    s_jwt = _join("e", "yJ", "hbGciOiJI", "UzI1NiJ9", ".", "e", "yJ", "zdWIiOiIx", "MjM0NTYifQ", ".sigpart1234")
    s_jwt_none = _join("e", "yJ", "hbGciOiJu", "b25lIn0", ".", "e", "yJ", "zdWIiOiIx", "MjM0NTYifQ", ".")
    s_miie = _join("MI", "IE", "owIBAAKCA", "QEA012345", "6789abcdef0123456")
    s_pem = _join(
        "-----BEGIN ", "RSA ", "PRIVATE ", "KEY", "-----\n", s_miie, "\n-----END ", "RSA ", "PRIVATE ", "KEY", "-----"
    )
    s_pem_trunc = _join("-----BEGIN ", "OPENSSH ", "PRIVATE ", "KEY", "-----\n", "b3BlbnNzaC", "1rZXktdjEAAAA")
    s_acct = _join("Account", "Key=", "AbCdEfGh", "IjKlMnOp", "QrStUvWx==")
    s_sas = _join("SharedAccess", "Sign", "ature=", "sv=2022", "&sig=", "secretvalue123")
    s_bearer = _join("superSecret", "BearerVal42")
    s_basic = _join("dXNlcjpz", "dXBlcnNl", "Y3JldA==")
    s_cookie = _join("sid=", "topsecret", "cookie999")
    s_kv_pw = _join("hunter2", "SecretPw")
    s_kv_tok = _join("tokVal", "987654321")

    return [
        ("aas_et", f"got {s_aas}", s_aas),
        ("aas_generic", f"got {s_aas_gen}", s_aas_gen),
        ("oauth2_4", f"cookie={s_oauth}", s_oauth),
        ("ya29", f"hdr {s_ya29}", s_ya29),
        ("google_refresh", f"rt {s_1rr}", s_1rr),
        ("google_api_key", f"k {s_aiza}", s_aiza),
        ("google_client_secret", f"cs {s_goc}", s_goc),
        ("aws_akia", f"id {s_akia}", s_akia),
        ("aws_asia", f"id {s_asia}", s_asia),
        ("aws_abia", f"id {s_abia}", s_abia),
        ("aws_acca", f"id {s_acca}", s_acca),
        (
            "sigv4_header",
            _join(
                "AWS4-HMAC-SHA256 ",
                "Cred",
                "ential=",
                s_akia,
                "/",
                s_sigv4_cred,
                ", SignedHeaders=host, ",
                "Sign",
                "ature=",
                s_sigv4_sig,
            ),
            s_sigv4_sig,
        ),
        ("sigv4_cred_only", _join("Cred", "ential=", s_akia, "/", s_sigv4_cred), s_sigv4_cred),
        ("ghp", f"tok {s_ghp}", s_ghp),
        ("gho", f"tok {s_gho}", s_gho),
        ("ghs", f"tok {s_ghs}", s_ghs),
        ("github_pat", f"tok {s_ghpat}", s_ghpat),
        ("glpat", f"tok {s_glpat}", s_glpat),
        ("glrt", f"tok {s_glrt}", s_glrt),
        ("xoxb", f"tok {s_xoxb}", s_xoxb),
        ("xapp", f"tok {s_xapp}", s_xapp),
        ("slack_webhook", _join("https://", "hooks.slack.com/", "services/", s_slack_wh), s_slack_wh),
        ("discord_webhook", _join("https://", "discord.com/api/", "webhooks/", s_disc_wh), s_disc_wh),
        ("teams_webhook", _join("https://", "contoso.webhook.", "office.com/", s_teams_wh), s_teams_wh),
        ("openai_proj", f"k {s_sk}", s_sk),
        ("anthropic", f"k {s_ska}", s_ska),
        ("stripe_sk", f"k {s_str_sk}", s_str_sk),
        ("stripe_rk", f"k {s_str_rk}", s_str_rk),
        ("stripe_whsec", f"k {s_whsec}", s_whsec),
        ("sendgrid", f"k {s_sg}", s_sg),
        ("mailgun", f"k {s_mg}", s_mg),
        ("npm", f"k {s_npm}", s_npm),
        ("pypi", f"k {s_pypi}", s_pypi),
        ("hf", f"k {s_hf}", s_hf),
        ("vault_hvs", f"k {s_hvs}", s_hvs),
        ("digitalocean", f"k {s_do}", s_do),
        ("tailscale", f"k {s_ts}", s_ts),
        ("age_key", f"k {s_age}", s_age),
        ("telegram", f"k {s_tg}", s_tg),
        ("shopify", f"k {s_shp}", s_shp),
        ("linear", f"k {s_lin}", s_lin),
        ("doppler", f"k {s_dp}", s_dp),
        ("supabase", f"k {s_sbp}", s_sbp),
        ("planetscale", f"k {s_psc}", s_psc),
        ("atlassian", f"k {s_atl}", s_atl),
        ("grafana", f"k {s_glsa}", s_glsa),
        ("vercel", f"k {s_vcl}", s_vcl),
        ("jwt_signed", f"jwt {s_jwt}", "sigpart1234"),
        ("jwt_none", f"jwt {s_jwt_none}", "zdWIiOiIxMjM0NTYifQ"),
        ("der_miie", f"blob {s_miie}", s_miie),
        ("pem_block", f"before\n{s_pem}\nafter", s_miie),
        ("pem_truncated", f"before\n{s_pem_trunc}", "b3BlbnNzaC1rZXktdjEAAAA"),
        ("azure_acct_key", f"DefaultEndpointsProtocol=https;{s_acct}", "AbCdEfGhIjKlMnOpQrStUvWx"),
        ("azure_sas", s_sas, "secretvalue123"),
        ("auth_bearer_hdr", _join("Auth", "orization: ", "Bea", "rer ", s_bearer), s_bearer),
        ("proxy_auth_basic", _join("Proxy-Auth", "orization: ", "Ba", "sic ", s_basic), s_basic),
        ("cookie_hdr", _join("Coo", "kie: ", s_cookie, "; other=val"), s_cookie),
        ("set_cookie_hdr", _join("Set-Coo", "kie: ", s_cookie, "; HttpOnly"), s_cookie),
        ("json_auth_hdr", _join('{"auth', 'orization": "', "Bea", "rer ", s_bearer, '"}'), s_bearer),
        ("kv_password", _join("pass", "word", "=", s_kv_pw), s_kv_pw),
        ("kv_json_api_key", _join('{"api', '_key": "', s_kv_tok, '"}'), s_kv_tok),
        ("cli_oauth_flag", _join("apkeep --oauth", "-token ", s_oauth), s_oauth),
        ("cli_t_flag", _join("apkeep -t ", s_aas), s_aas),
        ("standalone_bearer", _join("Bea", "rer ", s_bearer), s_bearer),
        ("standalone_basic", _join("Ba", "sic ", s_basic), s_basic),
    ]


def test_sanitizer_core_secrets_and_idempotency() -> None:
    probes = _core_secret_probes()
    assert len(probes) >= 46
    for label, raw, leaked in probes:
        once = mod.sanitize_diagnostic(raw)
        twice = mod.sanitize_diagnostic(once)
        assert leaked not in once, f"{label} leaked secret: {once!r}"
        assert "[REDACTED]" in once, f"{label} missing [REDACTED]: {once!r}"
        assert once == twice, f"{label} not idempotent:\n  once ={once!r}\n  twice={twice!r}"
        assert "[REDACTED]]" not in once or raw.endswith("]"), f"{label} doubled bracket: {once!r}"


def test_sanitizer_url_smuggling_probes_and_zero_bracket_doubling() -> None:
    probes: list[tuple[str, str, str]] = [
        ("std_user_pass", _join("https://", "alice", ":", "s3cr3t", "@", "example.com/path"), "s3cr3t"),
        ("user_only", _join("https://", "tokuser99", "@", "example.com/path"), "tokuser99"),
        ("empty_pass", _join("https://", "alice", ":", "@", "example.com/path"), "alice:"),
        ("empty_user", _join("https://", ":", "onlypass", "@", "example.com/path"), "onlypass"),
        ("at_in_pass", _join("https://", "alice", ":", "p@ss@word", "@", "example.com/p"), "p@ss@word"),
        ("pct_encoded_ui", _join("https://", "alice", "%3a", "p%40ss", "@", "example.com/p"), "p%40ss"),
        ("backslash_at", _join("https://", "alice", ":", "s3cr3t", "\\@", "evil.com/p"), "s3cr3t"),
        ("json_escaped_url", _join("https:\\/\\/", "alice", ":", "s3cr3t", "@", "example.com\\/p"), "s3cr3t"),
        ("proto_rel", _join(" //", "alice", ":", "s3cr3t", "@", "example.com/p"), "s3cr3t"),
        ("postgres_dsn", _join("postgres://", "dbu", ":", "dbpw99", "@", "db:5432/app"), "dbpw99"),
        ("redis_dsn", _join("redis://", ":", "rdspw99", "@", "cache:6379/0"), "rdspw99"),
        ("ipv6_host", _join("https://", "alice", ":", "v6pw99", "@", "[::1]:8443/api"), "v6pw99"),
        ("query_token", _join("https://example.com/a?ok=1&", "tok", "en=", "qsecret99"), "qsecret99"),
        ("query_sigv4", _join("https://example.com/a?", "X-Amz-Sign", "ature=", "deadbeef123456"), "deadbeef123456"),
        ("fragment_tok", _join("https://example.com/cb#access", "_token=", "fragsecret99"), "fragsecret99"),
        ("matrix_jsess", "https://example.com/api;jsessionid=JSESSSECRET99/info", "JSESSSECRET99"),
        (
            "nested_enc_redir",
            _join("https://a.test/?next=https%3A%2F%2F", "bob", "%3A", "npw99", "%40", "evil.test"),
            "npw99",
        ),
        ("bracketed_url", _join("[https://", "alice", ":", "brk99", "@", "example.com?t", "oken=", "tk99]"), "brk99"),
        ("mixed_case_scheme", _join("HTTPS://", "alice", ":", "uppw99", "@", "example.com?API_KEY=upkey99"), "upkey99"),
        ("pct_enc_query", _join("https://a.test/%3ft", "oken%3d", "encqsecret99%26x%3d1"), "encqsecret99"),
        ("zero_width_in_url", _join("https://", "alice", ":", "zw\u200bpw99", "@", "example.com"), "zw"),
    ]
    assert len(probes) >= 15
    for label, raw, leaked in probes:
        once = mod.sanitize_diagnostic(raw)
        twice = mod.sanitize_diagnostic(once)
        assert leaked not in once, f"{label} leaked: {once!r}"
        assert once == twice, f"{label} not idempotent:\n  once ={once!r}\n  twice={twice!r}"
        # Already-redacted must never gain extra closing brackets
        if label != "bracketed_url":
            assert "]]" not in once, f"{label} produced ']]': {once!r}"
    # Explicit already-redacted stability (zero ']]' doubling)
    already = "url=https://[REDACTED]@example.com/a?token=[REDACTED] arr=[https://[REDACTED]@h?token=[REDACTED]]"
    assert mod.sanitize_diagnostic(already) == already


def test_sanitizer_ansi_control_bidi_line_separators() -> None:
    sequences: list[tuple[str, str]] = [
        ("csi_sgr", "\x1b[31merr\x1b[0m"),
        ("csi_cursor", "\x1b[2Jhello"),
        ("csi_private", "\x1b[?25lhide"),
        ("osc_bel", "\x1b]0;title\x07ok"),
        ("osc_st", "\x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\"),
        ("c1_osc", "\x9d0;title\x9cok"),
        ("c1_csi", "\x9b31mred\x9b0m"),
        ("dcs", "\x1bPqdata\x1b\\ok"),
        ("sos", "\x1bXdata\x1b\\ok"),
        ("pm", "\x1b^data\x1b\\ok"),
        ("apc", "\x1b_data\x1b\\ok"),
        ("esc_2byte", "\x1b(Btext\x1bM"),
        ("truncated_csi", "a\x1b[31;4"),
        ("bare_esc", "a\x1b"),
        ("nul_bel_bs_del", "a\x00b\x07c\x08d\x7fe"),
        ("vt_ff_crlf", "a\x0bb\x0cc\r\nd"),
        ("nel_x85", "a\x85b"),
        ("ls_u2028", "a\u2028b"),
        ("ps_u2029", "a\u2029b"),
        ("zwsp_zwnj_zwj", "a\u200bb\u200cc\u200dd"),
        ("bidi_rlo_lri_pdi", "a\u202eb\u2066c\u2069d\u061ce\u202af\u202cg"),
        ("bom_shy_wj_surrogate", "a\ufeffb\u00adc\u2060d\ud800e"),
    ]
    assert len(sequences) >= 22
    for label, raw in sequences:
        once = mod.sanitize_diagnostic(raw)
        twice = mod.sanitize_diagnostic(once)
        assert once == twice, f"{label} not idempotent"
        assert not mod._has_unsafe_unicode(once), f"{label} left unsafe unicode: {once!r}"
        assert "\x1b" not in once, f"{label} left ESC: {once!r}"


def test_sanitizer_preservation_probes() -> None:
    probes = [
        "Connection refused to accounts.google.com:443",
        "sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "request_id=550e8400-e29b-41d4-a716-446655440000",
        "https://accounts.google.com/EmbeddedSetup?hl=en&page=1",
        "Signed in as operator@example.com",
        "git@github.com:org/repo.git",
        "https://youtube.com/@channel",
        "https://example.com:8443/@handle",
        "https://example.com/users/alice@example.com",
        "/usr/local/bin/apkeep not found",
        "apkeep failed rc=1 status=403 version=0.17.0",
        _join("Ba", "sic auth required; ", "Bea", "rer token is expired; ", "pass", "word missing"),
        "Digest mismatch for artifact",
        "usage: max_tokens=2048 prompt_tokens=128 token_count=42",
        "2026-12-21T02:45:00Z elapsed=1.234s",
        _join("Auth", "orization: ", "Bea", "rer [REDACTED]"),
        _join("[", "Bea", "rer [REDACTED]]"),
        _join("url=https://[REDACTED]@example.com/a?t", "oken=[REDACTED]"),
        _join('{"Auth', 'orization": "[REDACTED]", "ok": true}'),
        _join('{\\"Auth', 'orization\\": \\"[REDACTED]\\", \\"ok\\": true}'),
        _join('{\\"Auth', 'orization\\": \\"', "Bea", 'rer [REDACTED]\\"}'),
        "mac=aa:bb:cc:dd:ee:ff",
        "https://[REDACTED]@[::1]:8443/api",
        "https://[REDACTED]@/repo",
        "foo [REDACTED]@/repo",
        "com.google.android.youtube commit=8933ce9ab9770d4805ab0c03def13c680b3fe98a",
    ]
    assert len(probes) >= 9
    for text in probes:
        assert mod.sanitize_diagnostic(text) == text


def test_sanitizer_wave2_core_and_smuggling_leaks() -> None:
    tok = _join("Sec", "Val", "987654", "XyZ")
    vectors: list[tuple[str, str, str]] = [
        ("at_slash_bare_proto_rel", _join("//", "alice", ":", tok, "@/path"), tok),
        ("at_slash_bare_no_scheme", _join("alice", ":", tok, "@/path"), tok),
        ("at_slash_bare_tok_only", _join(tok, "@/repo"), tok),
        ("at_slash_bare_https", _join("https://", "alice", ":", tok, "@/"), tok),
        ("at_slash_bare_pct40", _join("https://", "alice", ":", tok, "%40/path"), tok),
        ("slash_only_pw_after_colon", _join("https://", "alice", ":/", tok, "@example.com"), tok),
        ("slash_only_pw_mid", _join("https://", "alice", ":p/", tok, "@example.com"), tok),
        ("slash_only_pw_trailing", _join("https://", "alice", ":", tok, "/@example.com"), tok),
        ("slash_only_pw_esc_slash", _join("https://", "alice", ":p\\/", tok, "@example.com"), tok),
        ("slash_only_pw_dotless_user", _join("https://", tok, "/pass@example.com"), tok),
        ("slash_only_pw_encoded", _join("https%3a%2f%2f", "alice", "%3a%2f", tok, "%40example.com"), tok),
        ("slash_only_pw_proto_rel", _join("//", "alice", ":/", tok, "@example.com"), tok),
        ("empty_user_slash_pw", _join("https://", ":/", tok, "@example.com"), tok),
        ("empty_user_slash_pw_mid", _join("https://", ":a/", tok, "@example.com"), tok),
        ("empty_user_slash_pw_trail", _join("https://", ":", tok, "/@example.com"), tok),
        ("empty_user_slash_pw_tri", _join("https://", ":///", tok, "@example.com"), tok),
        ("empty_user_slash_pw_enc", _join("https%3a%2f%2f", "%3a%2f", tok, "%40example.com"), tok),
        ("empty_user_slash_pw_proto_rel", _join("//", ":/", tok, "@example.com"), tok),
        ("q_pct5f", _join("https://example.com/?", "access%5f", "token=", tok), tok),
        ("q_pct5f_upper", _join("https://example.com/?", "ACCESS%5F", "TOKEN=", tok), tok),
        ("q_pct5f_enc_eq", _join("https://example.com/?", "access%5f", "token%3d", tok, "%26ok%3d1"), tok),
        ("q_pct255f", _join("https://example.com/?", "access%255f", "token=", tok), tok),
        ("q_pct255f_enc_eq", _join("https://example.com/?", "access%255f", "token%253d", tok, "%2526ok%253d1"), tok),
        ("bare_pct23_id_raw_eq", _join("https://example.com/", "%23", "id_token=", tok), tok),
        ("bare_pct23_id_enc_eq", _join("https://example.com/", "%23", "id_token%3d", tok), tok),
        ("bare_pct23_id_path", _join("/cb", "%23", "id_token=", tok), tok),
        ("bare_pct2523_id_raw_eq", _join("https://example.com/", "%2523", "id_token=", tok), tok),
        ("bare_pct2523_id_enc_eq", _join("https://example.com/", "%2523", "id_token%253d", tok), tok),
        ("bare_q_acc_pct_5f", _join("access%5f", "token=", tok), tok),
        ("bare_q_acc_pct_255f", _join("access%255f", "token=", tok), tok),
        ("bare_q_acc_pct_5f_eq", _join("access%5f", "token%3d", tok), tok),
        ("bare_q_acc_pct_255f_eq", _join("access%255f", "token%253d", tok), tok),
        ("red_smug_bare_bearer", _join("Bea", "rer [REDACTED] ", tok), tok),
        ("red_smug_bare_basic", _join("Ba", "sic [REDACTED] ", tok), tok),
        ("red_smug_bare_ssws", _join("SS", "WS [REDACTED] ", tok), tok),
        ("red_smug_bare_digest", _join("Dig", "est [REDACTED] ", tok), tok),
        ("red_smug_auth_quote_dbl", _join("Auth", 'orization: "[REDACTED]" ', tok), tok),
        ("red_smug_auth_quote_sgl", _join("Auth", "orization: '[REDACTED]' ", tok), tok),
        ("red_smug_json_auth_inline", _join('{"Auth', 'orization": "[REDACTED] ', tok, '"}'), tok),
        ("red_smug_json_auth_adj_q", _join('{"Auth', 'orization": "[REDACTED]" "', tok, '"}'), tok),
        ("red_smug_json_auth_esc", _join('{\\"Auth', 'orization\\": \\"[REDACTED] ', tok, '\\"}'), tok),
        ("red_smug_json_auth_esc_bearer", _join('{\\"Auth', 'orization\\": \\"', "Bea", "rer ", tok, '\\"}'), tok),
        ("red_smug_json_auth_esc_adj_q", _join('{\\"Auth', 'orization\\": \\"[REDACTED]\\" \\"', tok, '\\"}'), tok),
        ("red_smug_at_slash_https", _join("https://", "[REDACTED]:", tok, "@/repo"), tok),
        ("red_smug_at_slash_bare", _join("[REDACTED]:", tok, "@/repo"), tok),
        ("red_smug_at_slash_quoted", _join('url="[REDACTED]:', tok, '@/repo"'), tok),
        ("red_smug_at_slash_after_red", _join("https://", "[REDACTED]/", tok, "@example.com"), tok),
        ("dbl_brack_kv_dbl", _join("tok", "en=[[REDACTED]]", tok), tok),
        ("dbl_brack_kv_sgl", _join("tok", "en=[REDACTED]]", tok), tok),
        ("dbl_brack_kv_tri", _join("tok", "en=[REDACTED]]]", tok), tok),
        ("dbl_brack_auth_sgl", _join("Auth", "orization: [REDACTED]] ", tok), tok),
        ("dbl_brack_auth_dbl", _join("Auth", "orization: [[REDACTED]] ", tok), tok),
        ("dbl_brack_query_dbl", _join("https://api.example/?", "tok", "en=[[REDACTED]]", tok), tok),
        ("dbl_brack_query_sgl", _join("https://api.example/?", "tok", "en=[REDACTED]]", tok), tok),
        ("dbl_brack_bearer_dbl", _join("Bea", "rer [[REDACTED]]", tok), tok),
        ("dbl_brack_bearer_sgl", _join("Bea", "rer [REDACTED]] ", tok), tok),
        ("red_smug_dbl_slash_q", _join("https://api.example/?", "tok", "en=//[REDACTED]", tok), tok),
        ("red_smug_dbl_slash_kv", _join("tok", "en=[REDACTED]//", tok), tok),
        ("red_smug_next_at", _join("https://", "[REDACTED]@a@", tok, "@example.com"), tok),
        ("yaml_secret_pipe", _join("api", "_key: |\n  ", tok, "\nother: safe\n"), tok),
        ("yaml_secret_fold", _join("tok", "en: >-\n  ", tok, "\n"), tok),
        ("yaml_secret_multi", _join("sec", "ret: |+\n  line1\n  ", tok, "\nother: safe\n"), tok),
        ("st_hawk_auth_hdr", _join("Auth", 'orization: Hawk id="abc", ts="1", nonce="n", mac="', tok, '"'), tok),
        ("st_hawk_proxy_hdr", _join("Proxy-Auth", 'orization: Hawk id="abc", mac="', tok, '"'), tok),
        ("st_hawk_standalone", _join('Hawk id="abc", ts="1", nonce="n", mac="', tok, '"'), tok),
        ("auth_digest_hdr", _join("Auth", 'orization: Digest username="a", response="', tok, '"'), tok),
        ("auth_digest_bare", _join("Dig", "est ", tok), tok),
        ("auth_digest_kv", _join("Dig", 'est username="a", response="', tok, '"'), tok),
        ("q_key", _join("https://example.com/?", "k", "ey=", tok), tok),
        ("x_api_key_hdr", _join("X-API-", "Key: ", tok), tok),
        ("x_auth_token_hdr", _join("X-Auth-", "Token: ", tok), tok),
        ("slk_hook_bare", _join("hooks.slack.com/", "services/", "T00000000/B00000000/", tok), tok),
        ("esc_json_kv", _join('{\\"api', '_key\\": \\"', tok, '\\"}'), tok),
    ]
    for label, raw, leaked in vectors:
        once = mod.sanitize_diagnostic(raw)
        twice = mod.sanitize_diagnostic(once)
        assert leaked not in once, f"{label} leaked secret: {once!r}"
        assert "[REDACTED]" in once, f"{label} missing [REDACTED]: {once!r}"
        assert once == twice, f"{label} not idempotent:\n  once ={once!r}\n  twice={twice!r}"
        if "]]" not in raw:
            assert "]]" not in once, f"{label} introduced ']]': {once!r}"

    # Verify YAML block scalar preserves sibling key after redacted block
    yaml_out = mod.sanitize_diagnostic(_join("sec", "ret: |+\n  line1\n  ", tok, "\nother: safe\n"))
    assert "other: safe" in yaml_out


def test_sanitizer_multiline_and_crlf_header_idempotency() -> None:
    tok = _join("Fold", "Secret", "778899")
    cases = [
        ("lf_bearer_folded", _join("Auth", "orization: ", "Bea", "rer\n  ", tok)),
        ("crlf_bearer_folded", _join("Auth", "orization: ", "Bea", "rer\r\n  ", tok)),
        ("lf_empty_bearer", _join("Auth", "orization:\n  ", "Bea", "rer ", tok)),
        ("crlf_empty_bearer", _join("Auth", "orization:\r\n  ", "Bea", "rer ", tok)),
        ("lf_red_folded", _join("Auth", "orization: [REDACTED]\n  ", tok)),
        ("crlf_cookie_folded", _join("Coo", "kie:\r\n  sid=", tok)),
        ("lf_next_hdr", _join("Auth", "orization: ", "Bea", "rer ", tok, "\nHost: example.com")),
    ]
    for label, raw in cases:
        once = mod.sanitize_diagnostic(raw)
        twice = mod.sanitize_diagnostic(once)
        assert tok not in once, f"{label} leaked secret on pass 1: {once!r}"
        assert "[REDACTED]" in once, f"{label} missing [REDACTED]: {once!r}"
        assert once == twice, f"{label} not idempotent:\n  once ={once!r}\n  twice={twice!r}"


def test_atomic_write_secret_dir_fsync_error_handling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno as _errno

    real_fsync = os.fsync
    target = tmp_path / "cfg" / "play.env"

    # Unexpected dir_fd errors (EIO, ENOSPC) must propagate
    for fatal_err in (_errno.EIO, _errno.ENOSPC):
        call_count = [0]

        def _fail_dir_fsync(fd: int, err: int = fatal_err) -> None:
            call_count[0] += 1
            if call_count[0] == 2:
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

        def _ignore_dir_fsync(fd: int, err: int = ok_err) -> None:
            call_count[0] += 1
            if call_count[0] == 2:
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
    rc, out, err = mod._run_subprocess_bounded(
        [sys.executable, "-c", code_big],
        timeout=5.0,
        max_bytes=128,
    )
    assert rc == 0
    assert out == "A" * 128
    assert err == "B" * 128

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
    rc_env, out_env, _err_env = mod._run_subprocess_bounded(
        [sys.executable, "-c", code_env],
        timeout=5.0,
        max_bytes=8192,
    )
    assert rc_env == 0
    env_keys = set(json.loads(out_env))
    assert blocked_var not in env_keys
    assert "PATH" in env_keys
    assert "HOME" in env_keys


def test_sanitizer_adversarial_linear_time() -> None:
    adversarial_inputs: list[tuple[str, str]] = [
        ("https_repeat", "https://" * 8000),
        ("https_long_host", "https://" + "a" * 60_000),
        ("https_colon_repeat", "https://" + "a:b" * 20_000),
        ("https_at_repeat", "https://" + "u@" * 25_000),
        ("https_bare_at_50k", "https://@" * 5555),
        ("https_ats_up_4k", _join("https://", "u", ":", "p", "@") * 4000),
        ("https_ats_up_8k", _join("https://", "u", ":", "p", "@") * 8000),
        ("https_a_at_50k", "https://a@" * 5000),
        ("url_query_x", "https://a?" + "x=1&" * 15_000),
        ("url_query_tok", "https://a?" + "t" + "oken=" * 10_000),
        ("kv_tok_5000", "t" + "oken=" * 5000),
        ("proto_rel_colon", "//" + "a:" * 30_000),
        ("kv_long_val", _join("pass", "word=") + "a" * 60_000),
        ("kv_unclosed_quote", _join("pass", 'word="') + "a" * 60_000),
        ("kv_many_unclosed", _join('"', "sec", 'ret": "') * 5500),
        ("kv_boundary_prefix", "a_t" + "oken_" * 10_000 + "=1"),
        ("bearer_long", _join("Auth", "orization: ", "Bea", "rer ") + "a" * 60_000),
        ("auth_red_2700", _join("Auth", "orization: [REDACTED] ") * 2700),
        ("auth_bearer_3000", _join("Auth", "orization: ", "Bea", "rer tok ") * 3000),
        ("50k_auth_nl", _join("Auth", "orization: ", "Bea", "rer x\n") * 2100),
        ("50k_basic", _join("Ba", "sic ") * 8333),
        ("bare_at_slash_50k", "a@/" * 16_666),
        ("https_slash_pw_50k", "https://u:/@" * 4200),
        ("https_empty_slash_50k", "https://:/@" * 4500),
        ("sigv4_repeat", "AWS4-HMAC-SHA256 " * 3500),
        ("pem_repeat", _join("-----BEGIN ", "PRIVATE ", "KEY-----\n") * 2200),
        ("osc_unterminated", "\x1b]" + "a" * 60_000),
        ("csi_repeat", "\x1b[" + "1;" * 30_000),
        ("eyj_long", _join("ey", "J") + "a" * 60_000),
        ("ak_repeat", _join("AK", "IA") * 15_000),
    ]
    assert len(adversarial_inputs) == 30
    for label, payload in adversarial_inputs:
        t0 = time.perf_counter()
        out = mod.sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"{label} took {elapsed:.4f}s (limit 0.1s)"
        assert isinstance(out, str)
