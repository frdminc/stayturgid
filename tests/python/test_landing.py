"""Unit tests for hardened control/landing/landing.py and diag_redact integration."""

from __future__ import annotations

import argparse
import errno
import io
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

pytest.importorskip("flask")
from control.landing import landing, state
from control.lib import diag_redact

PLACEHOLDER = "aaaa1111"
PLACEHOLDER2 = "bbbb1111"


def _join(*parts: str) -> str:
    return "".join(parts)


def test_sanitize_diagnostic_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert landing._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert landing.REDACTED == diag_redact.REDACTED

    calls: list[tuple[object, int | None, int | None, bool]] = []

    def _fake_shared(
        value: object,
        *,
        max_len: int | None = None,
        max_bytes: int | None = None,
        single_line: bool = True,
    ) -> str:
        calls.append((value, max_len, max_bytes, single_line))
        return "delegated"

    monkeypatch.setattr(landing, "_shared_sanitize_diagnostic", _fake_shared)
    assert landing.sanitize_diagnostic("hello") == "delegated"
    assert landing.sanitize_diagnostic("world", max_bytes=64) == "delegated"
    assert landing.sanitize_diagnostic("unbounded", max_bytes=None) == "delegated"

    stderr_buf = io.StringIO()
    with patch.object(landing.sys, "stderr", stderr_buf):
        landing._emit_diag("disk full")
    assert stderr_buf.getvalue() == "landing: delegated\n"

    assert calls == [
        ("hello", None, landing.MAX_DIAG_BYTES, True),
        ("world", None, 64, True),
        ("unbounded", None, None, True),
        ("disk full", None, landing.MAX_DIAG_BYTES, True),
    ]


def test_sanitize_diagnostic_integration_redaction_and_bounds() -> None:
    raw_hdr = _join("Auth", "orization: ", "Bea", "rer ", PLACEHOLDER).encode("utf-8")
    for payload in (raw_hdr, bytearray(raw_hdr), memoryview(raw_hdr)):
        cleaned = landing.sanitize_diagnostic(payload)
        assert PLACEHOLDER not in cleaned
        assert landing.REDACTED in cleaned

    assert landing.sanitize_diagnostic(b"\xffok") == "\ufffdok"
    assert landing.sanitize_diagnostic(12345) == "12345"
    assert landing.sanitize_diagnostic("abcdef", max_bytes=5) == "ab..."
    assert landing.sanitize_diagnostic("abcdef", max_bytes=2) == "ab"
    assert landing.sanitize_diagnostic("abcdef", max_bytes=0) == ""
    utf8_trunc = landing.sanitize_diagnostic("ab\u00e9\U0001f600cd", max_bytes=7)
    assert len(utf8_trunc.encode("utf-8")) <= 7
    assert utf8_trunc == "ab\u00e9..."

    gh_tok = _join("g", "hp_", PLACEHOLDER * 3)
    probes = [
        (gh_tok, PLACEHOLDER),
        (_join("tok", "en=", PLACEHOLDER), PLACEHOLDER),
        (_join("ht", "tps://", "alice:", PLACEHOLDER, "@192.0.2.55/api"), PLACEHOLDER),
        (_join("cu", "rl ", "-", "u ", "alice:", PLACEHOLDER2, " https://example.com"), PLACEHOLDER2),
        (_join("Private-", "MAC: ", PLACEHOLDER, PLACEHOLDER2), PLACEHOLDER),
    ]
    for raw, secret in probes:
        once = landing.sanitize_diagnostic(_join("err\r\n", raw, "\x1b[31m\u202e"))
        assert secret not in once
        assert landing.REDACTED in once
        assert "\n" not in once and "\r" not in once and "\x1b" not in once and "\u202e" not in once
        assert landing.sanitize_diagnostic(once) == once

    for benign in (
        "rescan exited 1 on 192.0.2.55:8088",
        "token expired before refresh",
        "git push -u origin master",
        "alice@example.com",
    ):
        assert landing.sanitize_diagnostic(benign) == benign


def test_safe_io_atomic_write_and_refusals(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "state" / "services.json"
    landing._write_atomic_checked(target, b'{"services": []}\n')
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert [p.name for p in target.parent.iterdir()] == ["services.json"]
    text, existed = landing._read_text_safe(target, max_bytes=1024)
    assert existed is True
    assert text == '{"services": []}\n'

    # Missing file reports existed=False.
    missing = tmp_path / "missing.json"
    assert landing._read_text_safe(missing, max_bytes=1024) == (None, False)

    # Symlink file refused on read, write, and regular-file check.
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert landing._read_text_safe(link, max_bytes=1024) == (None, True)
    assert landing._verify_regular_file_nofollow(link) is False
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(link, b"{}")
    assert target.read_text(encoding="utf-8") == '{"services": []}\n'

    # Symlinked parent directory refused without creating outside subdir.
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(outside)
    with pytest.raises(OSError):
        landing._write_atomic_checked(sym_parent / "newdir" / "state.json", b"{}")
    assert list(outside.iterdir()) == []

    # Directory and FIFO refused.
    subdir = tmp_path / "adir"
    subdir.mkdir()
    assert landing._read_text_safe(subdir, max_bytes=1024) == (None, True)
    assert landing._verify_regular_file_nofollow(subdir) is False
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert landing._read_text_safe(fifo, max_bytes=1024) == (None, True)
    assert landing._verify_regular_file_nofollow(fifo) is False
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(fifo, b"{}")

    # Oversized read and write refused.
    big = tmp_path / "big.json"
    big.write_bytes(b"x" * 2048)
    assert landing._read_text_safe(big, max_bytes=1024) == (None, True)
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(tmp_path / "too_big.json", b"x" * 2048, max_bytes=1024)
    assert not (tmp_path / "too_big.json").exists()

    # Invalid paths refused.
    for bad in ("", "a\x00b", "a\nb", "a\u202eb", "a\ud800b", "../escape", "a/../b"):
        assert landing._read_text_safe(Path(bad), max_bytes=1024) == (None, True)


def test_open_parent_dir_allows_root_os_var_symlink_but_rejects_deeper_or_nonroot_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_var = tmp_path / "private" / "var"
    folders = fake_var / "folders"
    target_dir = folders / "state"
    target_dir.mkdir(parents=True)
    deep_link = folders / "link_sub"
    deep_link.symlink_to(target_dir)
    deep_var_link = folders / "var"
    deep_var_link.symlink_to(target_dir)

    real_open = os.open
    real_close = os.close
    real_lstat = os.lstat
    root_fds: set[int] = set()
    root_var_fallbacks = 0
    lstat_uid = 0
    sim_errno = errno.ELOOP

    def _spy_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal root_var_fallbacks
        if path == "/" and dir_fd is None:
            fd = real_open(path, flags, mode)
            root_fds.add(fd)
            return fd
        if path == "var" and dir_fd in root_fds:
            if flags & os.O_NOFOLLOW:
                raise OSError(sim_errno, "simulated macOS root /var symlink")
            assert flags == (landing._O_RDONLY | landing._O_DIRECTORY | landing._O_CLOEXEC)
            root_var_fallbacks += 1
            return real_open(
                str(fake_var), landing._O_RDONLY | landing._O_DIRECTORY | landing._O_NOFOLLOW | landing._O_CLOEXEC
            )
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def _spy_close(fd: int) -> None:
        root_fds.discard(fd)
        real_close(fd)

    def _spy_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
        if path == "var" and dir_fd in root_fds:
            return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, lstat_uid, 0, 0, 0, 0, 0))
        if dir_fd is None:
            return real_lstat(path)
        return real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(os, "lstat", _spy_lstat)

    # Root-owned /var symlink fallback succeeds (for ELOOP and ENOTDIR) and writes atomically.
    landing._write_atomic_checked(Path("/var/folders/state/services.json"), b'{"services": []}\n')
    assert root_var_fallbacks == 1
    assert (target_dir / "services.json").read_text(encoding="utf-8") == '{"services": []}\n'

    sim_errno = errno.ENOTDIR
    landing._write_atomic_checked(Path("/var/folders/state/services.json"), b'{"services": [1]}\n')
    assert root_var_fallbacks == 2
    assert (target_dir / "services.json").read_text(encoding="utf-8") == '{"services": [1]}\n'

    # Deeper symlinked directory under /var/folders must fail closed.
    sim_errno = errno.ELOOP
    with pytest.raises(OSError):
        landing._write_atomic_checked(Path("/var/folders/link_sub/services.json"), b"{}\n")

    # Deeper symlink named "var" (idx >= 1) must still fail closed.
    with pytest.raises(OSError):
        landing._write_atomic_checked(Path("/var/folders/var/services.json"), b"{}\n")

    # Non-root-owned root /var symlink (st_uid == 1000) must fail closed.
    lstat_uid = 1000
    with pytest.raises(OSError):
        landing._write_atomic_checked(Path("/var/folders/state/services.json"), b"{}\n")


def test_safe_state_migration_and_symlink_safety(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = tmp_path / "catalog.json"
    runtime = tmp_path / "cfg" / "services.json"
    catalog.write_text(
        json.dumps({"hidden": [], "services": [{"url": "http://example", "label": "Ex", "group": "mac"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    monkeypatch.setattr(state, "STATE_FILE", runtime)

    loaded = landing._safe_load_state()
    assert loaded["services"][0]["url"] == "http://example"
    assert runtime.is_file()
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o600

    # Existing symlink is NOT overwritten by migration.
    real = tmp_path / "real.json"
    real.write_text('{"keep": true}\n', encoding="utf-8")
    sym_state = tmp_path / "sym_services.json"
    sym_state.symlink_to(real)
    monkeypatch.setattr(state, "STATE_FILE", sym_state)
    assert landing._safe_load_state() == {}
    assert real.read_text(encoding="utf-8") == '{"keep": true}\n'

    # Monkeypatched state.load_state / state.write_state still honored.
    written: list[dict[str, object]] = []
    monkeypatch.setattr(state, "load_state", lambda: {"services": [], "hidden": ["http://example"], "last_scan": "t1"})
    monkeypatch.setattr(state, "write_state", lambda data: written.append(dict(data)))
    landing._save_hidden(["http://example", "http://example2"])
    assert written == [{"services": [], "hidden": ["http://example", "http://example2"], "last_scan": "t1"}]


def test_strict_json_guards() -> None:
    assert landing._strict_json_loads('{"a": 1}') == {"a": 1}
    bad_payloads = [
        "",
        "[]",
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": "x\x00y"}',
        '{"a": "x\ud800y"}',
        '{"n": ' + ("9" * (landing.MAX_INT_DIGITS + 1)) + "}",
        ('{"a":' * (landing.MAX_JSON_DEPTH + 2)) + "1" + ("}" * (landing.MAX_JSON_DEPTH + 2)),
        '{"pad": "' + ("\u00e9" * (landing.MAX_STATE_BYTES // 2 + 10)) + '"}',
    ]
    for raw in bad_payloads:
        with pytest.raises(landing._StrictJsonError):
            landing._strict_json_loads(raw)

    with patch.object(landing.json, "loads", side_effect=RecursionError("deep")):
        with pytest.raises(landing._StrictJsonError):
            landing._strict_json_loads('{"a": 1}')

    for bad_int in (True, False, "5", -1, 11):
        with pytest.raises(landing._StrictJsonError):
            landing._strict_int(bad_int, minimum=0, maximum=10)
    assert landing._strict_int(5, minimum=0, maximum=10) == 5


def test_validation_helpers() -> None:
    assert landing._validate_home("/valid/dir") == "/valid/dir"
    for bad_home in (
        "",
        "relative/path",
        "/a/../b",
        "/" + ("a" * landing.MAX_HOME_LEN),
        "/" + ("\u00e9" * (landing.MAX_HOME_LEN // 2 + 1)),
        "/bad\x00dir",
        "/bad\ndir",
        "/bad\u202edir",
        "/bad\ud800dir",
    ):
        assert landing._validate_home(bad_home) is None

    for good_url in (
        "https://mac.example.ts.net/grafana/",
        "http://localhost:8088",
        "http://example",
        "http://[::1]:8080/health",
        "ssh://mac.example.ts.net:22",
        "et://mac.example.ts.net:2022",
        "ard://mac.example.ts.net:3283",
        "adb://127.0.0.1:5555",
        "tcp://127.0.0.1:9000",
        "launchd://com.example.landing",
    ):
        assert landing._validate_service_url(good_url) == good_url

    for bad_url in (
        "",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "ftp://example.com",
        _join("https://", "u", ":", "p", "@example.com"),
        "http://example.com/a b",
        "http://example.com/\x00",
        "http://example.com/\u202e",
        "http://example.com/\ud800",
        "http://example.com:0",
        "http://example.com:70000",
        "http://example.com:abc",
        "http://",
        "https://example.com/" + ("a" * landing.MAX_URL_LEN),
    ):
        assert landing._validate_service_url(bad_url) is None

    sample = "ab\u00e9\U0001f600cd"
    assert landing._truncate_utf8(sample, 5).encode("utf-8") == b"ab\xc3\xa9"
    assert landing._truncate_utf8("x\ud800y", 10) == "xy"

    assert landing._validate_template_name("index.html") == "index.html"
    for bad_name in ("", "../secret.html", "/etc/passwd", "a/b.html", "a\\b.html", "x\x00y", "x\u202ey"):
        assert landing._validate_template_name(bad_name) is None


def test_subprocess_bounded_timeout_overflow_killpg_and_interrupt(tmp_path: Path) -> None:
    rc, out, err = landing._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff'); sys.stderr.buffer.write(b'er\\xfe')"],
        timeout=5.0,
    )
    assert rc == 0
    assert out == "ok\ufffd"
    assert err == "er\ufffd"

    for bad_timeout in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            landing._run_bounded([sys.executable, "-c", "pass"], timeout=bad_timeout)

    # Overflow reaps process group.
    with pytest.raises(landing._OutputLimitExceeded):
        landing._run_bounded(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 50000)"],
            timeout=5.0,
            max_output_bytes=1024,
        )

    # Timeout reaps leader and grandchild in its process group.
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        landing._run_bounded([sys.executable, "-c", script], timeout=0.4)
    time.sleep(0.2)
    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        try:
            os.kill(gc_pid, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        if alive:
            os.kill(gc_pid, signal.SIGKILL)
        assert alive is False

    # PermissionError during killpg falls back to proc.terminate().
    class _FakeProc:
        pid = 12345

        def __init__(self) -> None:
            self.terminated = False
            self.killed = False
            self._rc: int | None = None

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            self.terminated = True
            self._rc = -15

        def kill(self) -> None:
            self.killed = True
            self._rc = -9

        def wait(self, timeout: float | None = None) -> int:
            return self._rc if self._rc is not None else 0

    fake = _FakeProc()
    fake_proc: Any = fake
    with patch.object(landing.os, "killpg", side_effect=PermissionError("denied")):
        landing._reap_process_group(fake_proc)
    assert fake.terminated is True

    # Invalid HOME stripped from subprocess env without mutating os.environ.
    with patch.dict(os.environ, {"HOME": "/bad\nhome"}, clear=False):
        env = landing._build_subprocess_env()
        assert "HOME" not in env
        assert os.environ["HOME"] == "/bad\nhome"


def test_http_routes_render_hide_rescan_health_and_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = tmp_path / "services.json"
    runtime.write_text(
        json.dumps(
            {
                "last_scan": "2026-12-21T10:00:00\u202e\x00",
                "hidden": [],
                "services": [
                    {
                        "url": "http://example:8080",
                        "label": "<script>alert(1)</script>",
                        "group": "mac",
                        "reachable": True,
                    },
                    {"url": "javascript:alert(1)", "label": "bad", "group": "mac", "reachable": True},
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    client = landing.app.test_client()

    # Health endpoint parity.
    hp = client.get("/health")
    assert hp.status_code == 200
    assert hp.data == b"ok"
    assert hp.content_type.startswith("text/plain")

    # Index escapes HTML, drops bad scheme, strips bidi/NUL.
    idx = client.get("/")
    assert idx.status_code == 200
    body = idx.get_data(as_text=True)
    assert "http://example:8080" in body
    assert "javascript:alert(1)" not in body
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
    assert "\u202e" not in body
    assert "\x00" not in body

    # Hide route: empty no-op -> 204, invalid -> 400, valid -> 204 persisted.
    assert client.post("/hide", data={"url": ""}).status_code == 204
    assert client.post("/hide", data={"url": "javascript:alert(1)"}).status_code == 400
    assert client.post("/hide", data={"url": "http://example:8080/\nbad"}).status_code == 400
    assert client.post("/hide", data={"url": "http://example:8080"}).status_code == 204
    saved = json.loads(runtime.read_text(encoding="utf-8"))
    assert saved["hidden"] == ["http://example:8080"]
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o600

    # Template path traversal and symlink refusal.
    assert "-->" in landing._render("../escape.html")
    assert "<script>" not in landing._render("<script>-->.html")
    tpl_dir = tmp_path / "tpl"
    tpl_dir.mkdir()
    secret = tmp_path / "secret.html"
    secret.write_text("SECRET", encoding="utf-8")
    (tpl_dir / "sym.html").symlink_to(secret)
    monkeypatch.setattr(landing, "_TEMPLATES", tpl_dir)
    rendered_sym = landing._render("sym.html")
    assert "SECRET" not in rendered_sym
    assert "not found" in rendered_sym

    # Rescan route emits sanitized diagnostic on failure and returns 204.
    gh_tok = _join("g", "hp_", PLACEHOLDER * 3)
    stderr_buf = io.StringIO()
    with (
        patch.object(landing, "_verify_regular_file_nofollow", return_value=True),
        patch.object(landing, "_run_bounded", return_value=(1, "", f"boom {gh_tok}")),
        patch.object(landing.sys, "stderr", stderr_buf),
    ):
        resp = client.post("/rescan")
    assert resp.status_code == 204
    assert gh_tok not in stderr_buf.getvalue()
    assert landing.REDACTED in stderr_buf.getvalue()

    # Rescan skips cleanly when lock already held.
    assert landing._RESCAN_LOCK.acquire(blocking=False)
    try:
        with patch.object(landing, "_run_bounded") as mock_run:
            assert client.post("/rescan").status_code == 204
            mock_run.assert_not_called()
    finally:
        landing._RESCAN_LOCK.release()

    # CLI port validation and KeyboardInterrupt -> 130.
    assert landing.PORT == 8088
    assert landing._parse_port("8088") == 8088
    for bad_port in ("0", "65536", "-1", "abc", ""):
        with pytest.raises(argparse.ArgumentTypeError):
            landing._parse_port(bad_port)
    with patch.object(landing.app, "run", side_effect=KeyboardInterrupt):
        assert landing.main(["--port", "8088"]) == 130


def test_finite_float_parsing_and_serialization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for raw in ('{"n": 1e400}', '{"n": -1e400}', '{"services": [{"url": "http://example"}], "n": 1e400}'):
        with pytest.raises(landing._StrictJsonError):
            landing._strict_json_loads(raw)

    runtime = tmp_path / "services.json"
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    with pytest.raises(ValueError):
        landing._safe_write_state({"services": [], "bad": float("inf")})
    assert not runtime.exists()

    # Non-finite value returned by a monkeypatched loader is rejected cleanly by _save_hidden.
    monkeypatch.setattr(state, "load_state", lambda: {"services": [], "hidden": [], "bad": float("nan")})
    stderr_buf = io.StringIO()
    with patch.object(landing.sys, "stderr", stderr_buf):
        assert landing._save_hidden(["http://example"]) is False
    assert not runtime.exists()
    assert "failed to save hidden services" in stderr_buf.getvalue()

    # Legacy migration handles ValueError from serialization without crashing.
    monkeypatch.setattr(state, "load_state", landing._ORIG_LOAD_STATE)
    catalog = tmp_path / "catalog.json"
    catalog.write_text('{"services": [], "hidden": []}', encoding="utf-8")
    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    with patch.object(landing, "_serialize_state", side_effect=ValueError("non-finite")):
        loaded, ok = landing._load_state_checked()
    assert ok is True
    assert loaded == {"services": [], "hidden": []}
    assert not runtime.exists()


def test_relative_state_paths_normalized_without_resolving_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    rel_target = Path("services.json")
    landing._write_atomic_checked(rel_target, b'{"services": []}\n')
    assert rel_target.is_file()
    assert stat.S_IMODE(rel_target.stat().st_mode) == 0o600

    rel_nested = Path("sub/services.json")
    landing._write_atomic_checked(rel_nested, b'{"services": []}\n')
    assert rel_nested.is_file()
    assert stat.S_IMODE(rel_nested.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(rel_nested.stat().st_mode) == 0o600

    # Relative symlinked parent and parent traversal must still be rejected.
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "sym_rel").symlink_to(outside)
    with pytest.raises(OSError):
        landing._write_atomic_checked(Path("sym_rel/state.json"), b"{}")
    assert list(outside.iterdir()) == []
    with pytest.raises(landing._UnsafeFileError):
        landing._write_atomic_checked(Path("../escape.json"), b"{}")

    # Relative STATE_FILE works for migration and /hide.
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps({"services": [{"url": "http://example", "label": "Ex", "group": "mac"}]}))
    monkeypatch.setattr(state, "CATALOG_FILE", catalog)
    monkeypatch.setattr(state, "STATE_FILE", Path("migrated.json"))
    client = landing.app.test_client()
    assert client.post("/hide", data={"url": "http://example"}).status_code == 204
    saved = json.loads((tmp_path / "migrated.json").read_text(encoding="utf-8"))
    assert saved["hidden"] == ["http://example"]


def test_hide_refuses_to_overwrite_rejected_existing_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = tmp_path / "services.json"
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    client = landing.app.test_client()

    # Valid JSON exceeding MAX_STATE_BYTES must be left untouched.
    oversized = json.dumps({"services": [{"url": "http://example"}], "pad": "x" * (landing.MAX_STATE_BYTES + 16)})
    runtime.write_text(oversized, encoding="utf-8")
    assert client.post("/hide", data={"url": "http://example"}).status_code == 409
    assert runtime.read_text(encoding="utf-8") == oversized
    assert landing._save_hidden(["http://example"]) is False
    assert runtime.read_text(encoding="utf-8") == oversized

    # Corrupt JSON must be left untouched.
    runtime.write_text("{not valid json", encoding="utf-8")
    assert client.post("/hide", data={"url": "http://example"}).status_code == 409
    assert runtime.read_text(encoding="utf-8") == "{not valid json"

    # Existing state with overflowing float must be left untouched.
    overflow_json = '{"services":[{"url":"http://example"}],"n":1e400}'
    runtime.write_text(overflow_json, encoding="utf-8")
    assert client.post("/hide", data={"url": "http://example"}).status_code == 409
    assert runtime.read_text(encoding="utf-8") == overflow_json

    # Existing symlink must be left untouched.
    real = tmp_path / "real.json"
    real.write_text('{"keep": true}\n', encoding="utf-8")
    sym = tmp_path / "sym.json"
    sym.symlink_to(real)
    monkeypatch.setattr(state, "STATE_FILE", sym)
    assert client.post("/hide", data={"url": "http://example"}).status_code == 409
    assert real.read_text(encoding="utf-8") == '{"keep": true}\n'

    # Monkeypatched loader error must not invoke write_state.
    written: list[dict[str, object]] = []
    monkeypatch.setattr(state, "load_state", lambda: (_ for _ in ()).throw(OSError("boom")))
    monkeypatch.setattr(state, "write_state", lambda data: written.append(dict(data)))
    assert client.post("/hide", data={"url": "http://example"}).status_code == 409
    assert written == []

    # Monkeypatched loader returning non-dict must not invoke write_state.
    monkeypatch.setattr(state, "load_state", lambda: ["not", "a", "dict"])
    assert client.post("/hide", data={"url": "http://example"}).status_code == 409
    assert written == []

    # Missing state file (and no legacy catalog) still allows normal /hide creation.
    monkeypatch.setattr(state, "load_state", landing._ORIG_LOAD_STATE)
    monkeypatch.setattr(state, "write_state", landing._ORIG_WRITE_STATE)
    monkeypatch.setattr(state, "CATALOG_FILE", tmp_path / "no_catalog.json")
    fresh = tmp_path / "fresh.json"
    monkeypatch.setattr(state, "STATE_FILE", fresh)
    assert client.post("/hide", data={"url": "http://example"}).status_code == 204
    assert json.loads(fresh.read_text(encoding="utf-8")) == {"hidden": ["http://example"]}


def test_hide_returns_400_when_serialized_state_exceeds_capacity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Compact JSON with 2,090 distinct 2,000-byte ASCII URLs fits under 4 MiB,
    # while indented serialization exceeds 4 MiB.
    prefix = "http://example.com/"
    pad_len = 2000 - len(prefix) - 6
    urls = [f"{prefix}{i:06d}{'a' * pad_len}" for i in range(2090)]
    compact = json.dumps({"hidden": urls}, separators=(",", ":"))
    assert len(compact.encode("utf-8")) < landing.MAX_STATE_BYTES
    assert len(json.dumps({"hidden": urls}, indent=2, sort_keys=True).encode("utf-8")) > landing.MAX_STATE_BYTES

    runtime = tmp_path / "services.json"
    runtime.write_text(compact, encoding="utf-8")
    monkeypatch.setattr(state, "STATE_FILE", runtime)
    client = landing.app.test_client()

    assert client.post("/hide", data={"url": ""}).status_code == 204
    stderr_buf = io.StringIO()
    with patch.object(landing.sys, "stderr", stderr_buf):
        resp = client.post("/hide", data={"url": "http://example.com/new"})
    assert resp.status_code == 400
    assert stderr_buf.getvalue() == ""
    assert runtime.read_text(encoding="utf-8") == compact


def test_run_bounded_reaps_child_and_closes_pipes_on_selector_and_read_errors() -> None:
    class _FakePipe:
        def __init__(self, fd: int) -> None:
            self._fd = fd
            self.closed = False

        def fileno(self) -> int:
            return self._fd

        def close(self) -> None:
            self.closed = True

    class _FakeProc:
        pid = 99999

        def __init__(self) -> None:
            self.stdout = _FakePipe(101)
            self.stderr = _FakePipe(102)

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 0

    # Failure in selectors.DefaultSelector() still reaps child and closes pipes.
    proc1 = _FakeProc()
    reaped1: list[object] = []
    with (
        patch.object(landing.subprocess, "Popen", return_value=proc1),
        patch.object(landing.selectors, "DefaultSelector", side_effect=OSError(errno.EMFILE, "too many open files")),
        patch.object(landing, "_reap_process_group", side_effect=lambda p: reaped1.append(p)),
    ):
        with pytest.raises(OSError):
            landing._run_bounded(["dummy"], timeout=5.0)
    assert reaped1 == [proc1]
    assert proc1.stdout.closed is True
    assert proc1.stderr.closed is True

    # Failure in sel.register() reaps child and closes selector and pipes.
    proc2 = _FakeProc()
    reaped2: list[object] = []

    class _FailRegisterSelector:
        def __init__(self) -> None:
            self.closed = False

        def register(self, fileobj: object, events: int) -> None:
            raise OSError(errno.ENOMEM, "no memory")

        def close(self) -> None:
            self.closed = True

    sel2 = _FailRegisterSelector()
    with (
        patch.object(landing.subprocess, "Popen", return_value=proc2),
        patch.object(landing.os, "set_blocking"),
        patch.object(landing.selectors, "DefaultSelector", return_value=sel2),
        patch.object(landing, "_reap_process_group", side_effect=lambda p: reaped2.append(p)),
    ):
        with pytest.raises(OSError):
            landing._run_bounded(["dummy"], timeout=5.0)
    assert reaped2 == [proc2]
    assert sel2.closed is True
    assert proc2.stdout.closed is True
    assert proc2.stderr.closed is True

    # Failure in os.read() reaps child and closes selector and pipes.
    proc3 = _FakeProc()
    reaped3: list[object] = []

    class _Key:
        def __init__(self, fd: int, fileobj: object) -> None:
            self.fd = fd
            self.fileobj = fileobj

    class _OneShotSelector:
        def __init__(self) -> None:
            self.closed = False
            self._map: dict[int, object] = {}

        def register(self, fileobj: Any, events: int) -> None:
            self._map[fileobj.fileno()] = fileobj

        def get_map(self) -> dict[int, object]:
            return self._map

        def select(self, timeout: float | None = None) -> list[tuple[_Key, int]]:
            return [(_Key(101, self._map[101]), 1)]

        def unregister(self, fileobj: Any) -> None:
            self._map.pop(fileobj.fileno(), None)

        def close(self) -> None:
            self.closed = True

    sel3 = _OneShotSelector()
    with (
        patch.object(landing.subprocess, "Popen", return_value=proc3),
        patch.object(landing.os, "set_blocking"),
        patch.object(landing.os, "read", side_effect=OSError(errno.EIO, "io error")),
        patch.object(landing.selectors, "DefaultSelector", return_value=sel3),
        patch.object(landing, "_reap_process_group", side_effect=lambda p: reaped3.append(p)),
    ):
        with pytest.raises(OSError):
            landing._run_bounded(["dummy"], timeout=5.0)
    assert reaped3 == [proc3]
    assert sel3.closed is True
    assert proc3.stdout.closed is True
    assert proc3.stderr.closed is True
