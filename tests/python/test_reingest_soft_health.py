"""Unit tests for hardened control/tools/native-agent/reingest_soft_health.py."""

from __future__ import annotations

import ast
import base64
import errno
import http.client
import http.server
import importlib.util
import json
import math
import os
import stat
import sys
import threading
import urllib.error
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
_LIB_DIR = str(ROOT / "control" / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import diag_redact  # noqa: E402

MODULE_PATH = ROOT / "control" / "tools" / "native-agent" / "reingest_soft_health.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str = "reingest_soft_health_test") -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load reingest_soft_health.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


class _MockServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> _MockServer:
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


def test_sanitize_diag_delegates_to_shared_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls: list[tuple[object, int | None, bool]] = []

    def _spy(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", _spy)
    assert mod._sanitize_diag("hello") == "delegated-ok"
    assert mod._sanitize_diag("world", max_len=64) == "delegated-ok"
    assert mod._sanitize_diag("raw", max_len=None) == "delegated-ok"
    assert mod._sanitize_diag("skip", max_len=0) == ""
    assert calls == [
        ("hello", mod.MAX_DIAG_LEN, True),
        ("world", 64, True),
        ("raw", None, True),
    ]

    for bad in (-1, True, False, "16"):
        with pytest.raises(ValueError, match="max_len"):
            mod._sanitize_diag("x", max_len=bad)


def test_sanitize_diag_redacts_active_secrets_and_preserves_benign() -> None:
    basic_b64 = base64.b64encode(_join("user", ":", "aaaa1111").encode("ascii")).decode("ascii")
    probes = [
        ("uri_userinfo", _join("http://", "alice", ":", "aaaa1111", "@192.0.2.10:5080/api"), "aaaa1111"),
        ("auth_bearer", _join("Authorization: ", "Bearer ", "aaaa1111bbbb2222"), "aaaa1111bbbb2222"),
        ("auth_basic", _join("Authorization: ", "Basic ", basic_b64), basic_b64),
        ("kv_password", _join("pass", "word", "=", "aaaa1111"), "aaaa1111"),
        ("curl_user_short", _join("cur", "l ", "-u ", "alice", ":", "aaaa1111", " http://192.0.2.10/"), "aaaa1111"),
        ("curl_user_long", _join("cur", "l ", "--user ", "alice", ":", "bbbb1111", " http://192.0.2.10/"), "bbbb1111"),
    ]
    for probe_id, raw, secret in probes:
        out = mod._sanitize_diag(raw)
        assert secret not in out, f"{probe_id} leaked secret: {out!r}"
        assert diag_redact.REDACTED in out, f"{probe_id} missing redacted marker: {out!r}"
        assert mod._sanitize_diag(out) == out, f"{probe_id} not idempotent: {out!r}"

    ansi_out = mod._sanitize_diag("pre\x1b[31m\r\npost\u200b")
    assert ansi_out == "pre post"
    assert mod._sanitize_diag(ansi_out) == ansi_out

    benign = [
        "OpenObserve health check OK on http://127.0.0.1:5080/api/default/soft_health/_json",
        "posted=50 skipped_corrupt=0 file=/var/log/soft_health.jsonl",
        "HTTP 503 Service Unavailable",
    ]
    for msg in benign:
        assert mod._sanitize_diag(msg) == msg

    long_secret = _join("gh", "p_", "aaaa1111bbbb2222cccc3333")
    trunc = mod._sanitize_diag(f"error prefix {long_secret}", max_len=32)
    assert len(trunc) <= 32
    assert "aaaa1111" not in trunc


@pytest.mark.parametrize(
    "bad_char",
    ["\x00", "\r", "\n", "\x1b", "\x85", "\ud800", "\u202e", "\ufeff", "\u2028", "\u2029", "\u200b"],
)
def test_validation_rejects_forbidden_unicode(bad_char: str) -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_uri(f"http://127.0.0.1:5080/api{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since(f"2026-07-20{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_path_str(f"/tmp/a{bad_char}.jsonl", "--file")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials(f"user{bad_char}", "ok")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("user", f"pw{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_base_uri(f"/oo{bad_char}")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_home_env({"HOME": f"/tmp/home{bad_char}"})


def test_validation_rejects_subclasses_and_invalid_types() -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_uri(_StrSub("http://127.0.0.1:5080/api"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since(_StrSub("2026-07-20"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_path_str(_StrSub("/tmp/a.jsonl"), "--file")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials(_StrSub("user"), "pw")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("user", _StrSub("pw"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_base_uri(_StrSub("/oo"))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(True)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(_FloatSub(1.0))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(math.nan)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(math.inf)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(0.0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(-5.0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_timeout(mod.MAX_TIMEOUT_SECONDS + 1.0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_max_attempts(True)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_max_attempts(_IntSub(3))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_max_attempts(0)
    with pytest.raises(mod.ReingestInputError):
        mod._validate_batch_size(_IntSub(10))
    with pytest.raises(mod.ReingestInputError):
        mod._validate_batch_size(0)
    assert not mod._is_valid_json_event(_DictSub({"ts": "2026-07-20T00:00:00Z"}))


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "ftp://127.0.0.1:5080/api",
        "file:///etc/passwd",
        "http:relative/path",
        _join("http://", "user", ":", "pw", "@127.0.0.1:5080/api"),
        _join("http://", "127.0.0.1:5080", "@", "evil.example/api"),
        "http://127.0.0.1\\@evil.example/api",
        "http://127.0.0.1:5080/api#frag",
        "http://127.0.0.1:0/api",
        "http://127.0.0.1:65536/api",
        "http://127.0.0.1:abc/api",
        "http://127.0.0.1:/api",
        "http://127.0.0.1:5080/api path",
        "http://-bad.example/api",
        "http://[fe80::1%25eth0]:5080/api",
        "http://[::1",
        "http:///no-host",
    ],
)
def test_validate_uri_rejects_bad_urls(bad_uri: str) -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_uri(bad_uri)


def test_validate_uri_accepts_valid_urls() -> None:
    assert mod._validate_uri("http://127.0.0.1:5080/api/default/soft_health/_json")
    assert mod._validate_uri("https://openobserve.local/oo/api/default/soft_health/_json")
    assert mod._validate_uri("http://[::1]:5080/api/default/soft_health/_json")


@pytest.mark.parametrize(
    "bad_base",
    ["oo", "//evil.example", "/oo/", "/oo/../x", "/oo?a=1", "/oo#f", "/oo@evil", "/oo\\x", "/o o"],
)
def test_validate_base_uri_rejects_invalid(bad_base: str) -> None:
    with pytest.raises(mod.ReingestInputError):
        mod._validate_base_uri(bad_base)


def test_validate_home_env_and_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "relative/dir")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_home_env()
    monkeypatch.setenv("HOME", "/tmp/../escape")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_home_env()
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("user:colon", "pw")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_credentials("   ", "pw")
    assert mod._validate_credentials("ops@example.com", "") == ("ops@example.com", "")


def test_validate_since_and_calendar() -> None:
    assert mod._validate_since(None) is None
    assert mod._validate_since("") == ""
    assert mod._validate_since("2026-07-20") == "2026-07-20"
    assert mod._validate_since("2026-07-20T00:00:00Z") == "2026-07-20T00:00:00Z"
    assert mod._validate_since("2026-07-20T12:30:45.123+02:00") == "2026-07-20T12:30:45.123+02:00"
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since("2026-13-45T00:00:00Z")
    with pytest.raises(mod.ReingestInputError):
        mod._validate_since("not-a-timestamp")


def test_safe_file_io_rejects_symlinks_fifo_dir_and_handles_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "absent.jsonl"
    assert mod.main(["--file", str(missing)]) == 0
    assert "no file:" in capsys.readouterr().out

    real = tmp_path / "real.jsonl"
    real.write_text('{"ts":"2026-07-20T00:00:00Z","ok":true}\n', encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    assert mod.main(["--file", str(link), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err

    dangling = tmp_path / "dangling.jsonl"
    dangling.symlink_to(tmp_path / "does-not-exist.jsonl")
    assert mod.main(["--file", str(dangling), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sub_dir = real_dir / "sub"
    sub_dir.mkdir()
    (sub_dir / "b.jsonl").write_text('{"ts":"2026-07-20T00:00:00Z"}\n', encoding="utf-8")
    (real_dir / "a.jsonl").write_text('{"ts":"2026-07-20T00:00:00Z"}\n', encoding="utf-8")
    dir_link = tmp_path / "dir_link"
    dir_link.symlink_to(real_dir)
    assert mod.main(["--file", str(dir_link / "a.jsonl"), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err
    assert mod.main(["--file", str(dir_link / "sub" / "b.jsonl"), "--dry-run"]) == 2
    assert "symlink" in capsys.readouterr().err

    assert mod.main(["--file", str(real_dir), "--dry-run"]) == 2
    assert "not a regular file" in capsys.readouterr().err

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    assert mod.main(["--file", str(fifo), "--dry-run"]) == 2
    assert "not a regular file" in capsys.readouterr().err


@pytest.mark.parametrize("root_name", ["var", "tmp", "etc"])
def test_open_parent_dir_allows_root_os_symlinks_but_rejects_deeper_or_nonroot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, root_name: str
) -> None:
    fake_root_target = tmp_path / "private" / root_name
    folders = fake_root_target / "folders"
    target_dir = folders / "state"
    target_dir.mkdir(parents=True)
    target_file = target_dir / "soft_health.jsonl"
    target_file.write_text('{"ts":"2026-07-20T00:00:00Z"}\n', encoding="utf-8")
    deep_link = folders / "link_sub"
    deep_link.symlink_to(target_dir)
    deep_same_name = folders / root_name
    deep_same_name.symlink_to(target_dir)

    real_open = os.open
    real_close = os.close
    real_lstat = os.lstat
    root_fds: set[int] = set()
    fallbacks = 0
    lstat_uid = 0
    sim_errno = errno.ELOOP
    base_dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)

    def _spy_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal fallbacks
        if path == "/" and dir_fd is None:
            fd = real_open(path, flags, mode)
            root_fds.add(fd)
            return fd
        if dir_fd in root_fds and path in (root_name, "custom"):
            if flags & nofollow_flag:
                raise OSError(sim_errno, "simulated root symlink")
            assert flags == base_dir_flags
            fallbacks += 1
            return real_open(str(fake_root_target), base_dir_flags | nofollow_flag)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def _spy_close(fd: int) -> None:
        root_fds.discard(fd)
        real_close(fd)

    def _spy_lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
        if dir_fd in root_fds and path in (root_name, "custom"):
            return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, lstat_uid, 0, 0, 0, 0, 0))
        if dir_fd is None:
            return real_lstat(path)
        return real_lstat(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(os, "lstat", _spy_lstat)

    # Root-owned OS symlink succeeds for both ELOOP and ENOTDIR.
    fh = mod._open_regular_jsonl(Path(f"/{root_name}/folders/state/soft_health.jsonl"))
    assert fh is not None
    with fh:
        assert fh.read() == b'{"ts":"2026-07-20T00:00:00Z"}\n'
    assert fallbacks == 1

    sim_errno = errno.ENOTDIR
    fh2 = mod._open_regular_jsonl(Path(f"/{root_name}/folders/state/soft_health.jsonl"))
    assert fh2 is not None
    with fh2:
        assert fh2.read() == b'{"ts":"2026-07-20T00:00:00Z"}\n'
    assert fallbacks == 2

    sim_errno = errno.ELOOP
    # Deeper symlink directory fails closed.
    with pytest.raises(mod.ReingestInputError, match="refusing symlink directory"):
        mod._open_regular_jsonl(Path(f"/{root_name}/folders/link_sub/soft_health.jsonl"))

    # Deeper symlink sharing OS dir name (idx >= 1) fails closed.
    with pytest.raises(mod.ReingestInputError, match="refusing symlink directory"):
        mod._open_regular_jsonl(Path(f"/{root_name}/folders/{root_name}/soft_health.jsonl"))

    # Non-allowlisted root symlink fails closed even when root-owned.
    with pytest.raises(mod.ReingestInputError, match="refusing symlink directory"):
        mod._open_regular_jsonl(Path("/custom/folders/state/soft_health.jsonl"))

    # Non-root-owned root symlink fails closed.
    lstat_uid = 1000
    with pytest.raises(mod.ReingestInputError, match="refusing symlink directory"):
        mod._open_regular_jsonl(Path(f"/{root_name}/folders/state/soft_health.jsonl"))


def test_jsonl_skips_corrupt_nan_deep_surrogate_and_oversized_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mod, "MAX_LINE_BYTES", 200)
    deep = "[" * 70 + "]" * 70
    too_deep_obj = '{"a":' * 70 + "1" + "}" * 70
    huge_rec = '{"a":' * 1500 + "1" + "}" * 1500
    oversized = '{"ts":"2026-07-20T00:00:00Z","m":"' + "x" * 300 + '"}'
    lines = [
        '{"ts":"2026-07-20T00:00:00Z","n":1}\r',
        "",
        "not json",
        "[1, 2, 3]",
        '{"ts":"2026-07-20T00:00:00Z","bad":NaN}',
        '{"ts":"2026-07-20T00:00:00Z","bad":Infinity}',
        '{"ts":"2026-07-20T00:00:00Z","bad":-Infinity}',
        '{"ts":"2026-07-20T00:00:00Z","bad":"\\ud800"}',
        '{"ts":123,"n":2}',
        deep,
        too_deep_obj,
        oversized,
        '{"ts":"2026-07-21T00:00:00Z","n":2}',
    ]
    data = ("\n".join(lines)).encode("utf-8")  # intentionally no trailing LF
    p = tmp_path / "soft_health.jsonl"
    p.write_bytes(data)

    # Also verify RecursionError is caught cleanly when line limit permits.
    monkeypatch.setattr(mod, "MAX_LINE_BYTES", 1 * 1024 * 1024)
    assert mod._parse_jsonl_line(huge_rec.encode("utf-8")) is None
    monkeypatch.setattr(mod, "MAX_LINE_BYTES", 200)

    rc = mod.main(["--file", str(p), "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("dry-run posted=2 skipped_corrupt=10 file="), out

    # Verify --since filters inclusively and skips non-matching / missing ts.
    rc2 = mod.main(["--file", str(p), "--dry-run", "--since", "2026-07-21T00:00:00Z"])
    assert rc2 == 0
    assert "dry-run posted=1 skipped_corrupt=10 " in capsys.readouterr().out


def test_parse_jsonl_precheck_and_duplicate_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    real_loads = json.loads

    def _spy_loads(s: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return real_loads(s, *args, **kwargs)

    monkeypatch.setattr(mod.json, "loads", _spy_loads)

    precheck_rejected = [
        ("depth_65", '{"a":' * 65 + "1" + "}" * 65),
        ("depth_129", '{"a":' * 129 + "1" + "}" * 129),
        ("float_ovf", '{"a":1e309}'),
        ("float_ovf_neg", '{"a":-1e309}'),
        ("float_nan", '{"a":NaN}'),
        ("float_inf", '{"a":Infinity}'),
        ("float_ninf", '{"a":-Infinity}'),
        ("int_4301", '{"a":' + "1" * 4301 + "}"),
        ("surrogate_hi", '{"s":"\\uD800"}'),
        ("surrogate_lo", '{"s":"\\uDC00"}'),
        ("surrogate_end", '{"s":"\\uDFFF"}'),
        ("surrogate_hi_ascii", '{"s":"\\ud83da"}'),
        ("surrogate_hi_non_low", '{"s":"\\ud83d\\u0041"}'),
        ("surrogate_hi_hi", '{"s":"\\ud83d\\ud83d"}'),
        ("surrogate_hi_hi_lo", '{"s":"\\ud83d\\ud83d\\udd0b"}'),
        ("surrogate_hi_trunc_u", '{"s":"\\ud83d\\u12"}'),
        ("surrogate_hi_bad_hex", '{"s":"\\ud83d\\udd0z"}'),
        ("surrogate_hi_escaped_bs", '{"s":"\\ud83d\\\\udd0b"}'),
        ("surrogate_hi_upper_u", '{"s":"\\ud83d\\Udd0b"}'),
        ("surrogate_reversed", '{"s":"\\udd0b\\ud83d"}'),
        ("surrogate_key", '{"\\uD800":1}'),
        ("surrogate_key_reversed", '{"\\udc00\\ud800":1}'),
        ("surrogate_key_hi_ascii", '{"\\ud83dx":1}'),
        ("surrogate_escaped_bs_then_lone_hi", '{"s":"\\\\ud83d\\ud800"}'),
        ("surrogate_escaped_bs_then_lone_lo", '{"s":"\\\\ud83d\\udd0b"}'),
        ("trailing_text", '{"a":1} garbage'),
        ("trailing_obj", '{"a":1}{"b":2}'),
        ("trailing_comma", '{"a":1,}'),
        ("trailing_vt", '{"a":1}\x0b'),
        ("root_array", "[1,2,3]"),
    ]
    for label, payload in precheck_rejected:
        calls = 0
        assert mod._parse_jsonl_line(payload.encode("utf-8")) is None, label
        assert calls == 0, f"{label} should reject before json.loads (got {calls})"

    for dup in ['{"a":1,"a":2}', '{"x":{"k":1,"k":2}}', '{"a":1,"\\u0061":2}']:
        calls = 0
        assert mod._parse_jsonl_line(dup.encode("utf-8")) is None, dup
        assert calls == 1, f"{dup} should be rejected by object_pairs_hook"

    valid_cases = [
        ('{"ts":"2026-07-20T00:00:00Z","ok":true,"n":1e-10}', {"ts": "2026-07-20T00:00:00Z", "ok": True, "n": 1e-10}),
        ('{"ts":"2026-07-20T00:00:00Z","m":"\\ud83d\\udd0b"}', {"ts": "2026-07-20T00:00:00Z", "m": "🔋"}),
        ('{"ts":"2026-07-20T00:00:00Z","m":"\\uD83D\\uDD0B"}', {"ts": "2026-07-20T00:00:00Z", "m": "🔋"}),
        ('{"s":"\\uD800\\uDC00"}', {"s": "\U00010000"}),
        ('{"s":"\\uDBFF\\uDFFF"}', {"s": "\U0010ffff"}),
        ('{"\\ud83d\\udd0b":1}', {"🔋": 1}),
        ('{"m":"\\ud83d\\udd0b\\ud83d\\udd0b"}', {"m": "🔋🔋"}),
        ('{"m":"\\\\ud83d\\u0041"}', {"m": "\\ud83dA"}),
        ('{"m":"\\\\ud83d\\\\udd0b"}', {"m": "\\ud83d\\udd0b"}),
        ('{"m":"\\\\\\ud83d\\udd0b"}', {"m": "\\🔋"}),
        (
            json.dumps({"ts": "2026-07-20T00:00:00Z", "msg": "battery 🔋 ok"}, ensure_ascii=True),
            {"ts": "2026-07-20T00:00:00Z", "msg": "battery 🔋 ok"},
        ),
    ]
    for payload, expected in valid_cases:
        calls = 0
        assert mod._parse_jsonl_line(payload.encode("utf-8")) == expected, payload
        assert calls == 1, f"{payload} should pass precheck and call json.loads once (got {calls})"


def test_file_size_limit_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "big.jsonl"
    p.write_text('{"ts":"2026-07-20T00:00:00Z"}\n', encoding="utf-8")
    monkeypatch.setattr(mod, "MAX_FILE_BYTES", 5)
    assert mod.main(["--file", str(p), "--dry-run"]) == 2
    assert "exceeds" in capsys.readouterr().err


def test_main_requires_email_and_batches_posts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "sh.jsonl"
    p.write_text(
        "\n".join(json.dumps({"ts": f"2026-07-2{i}T00:00:00Z", "i": i}) for i in range(3)) + "\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("OPENOBSERVE_ROOT_EMAIL", raising=False)
    monkeypatch.delenv("OPENOBSERVE_ROOT_PASSWORD", raising=False)
    assert mod.main(["--file", str(p)]) == 2
    assert "OPENOBSERVE_ROOT_EMAIL unset" in capsys.readouterr().err

    received: list[tuple[str, str, list[dict[str, Any]]]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, self.headers.get("Authorization", ""), json.loads(body)))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"code":200}')

        def log_message(self, format: str, *args: object) -> None:
            return

    monkeypatch.setattr(mod, "BATCH", 2)
    test_user = _join("ops", "@", "example", ".com")
    test_pass = _join("pw", "-", "test")
    monkeypatch.setenv(_join("OPENOBSERVE_ROOT_", "EMAIL"), test_user)
    monkeypatch.setenv(_join("OPENOBSERVE_ROOT_", "PASS", "WORD"), test_pass)
    with _MockServer(Handler) as srv:
        rc = mod.main(["--file", str(p), "--uri", f"{srv.base_url}/api/default/soft_health/_json"])
    assert rc == 0
    assert "posted=3 skipped_corrupt=0" in capsys.readouterr().out
    assert len(received) == 2
    assert [len(batch) for _, _, batch in received] == [2, 1]
    expected_auth = "Basic " + base64.b64encode(_join(test_user, ":", test_pass).encode("ascii")).decode("ascii")
    assert all(auth == expected_auth for _, auth, _ in received)
    assert all(path == "/api/default/soft_health/_json" for path, _, _ in received)


@pytest.mark.parametrize("redir_code", [301, 302, 307, 308])
def test_post_batch_refuses_redirects_without_forwarding_auth(redir_code: int) -> None:
    target_hits: list[str] = []

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            target_hits.append(self.headers.get("Authorization", ""))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    with _MockServer(TargetHandler) as target:

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.send_response(redir_code)
                self.send_header("Location", f"{target.base_url}/steal")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        with _MockServer(RedirectHandler) as redir:
            with pytest.raises(SystemExit, match=f"redirect refused HTTP {redir_code}"):
                mod._post_batch(
                    f"{redir.base_url}/api",
                    _join("ops", "@", "example", ".com"),
                    _join("sec", "ret", "-", "pw"),
                    [{"ts": "2026-07-20T00:00:00Z"}],
                    timeout=5.0,
                    max_attempts=2,
                )
    assert target_hits == []


def test_post_batch_retries_429_500_http_exception_and_aborts_on_401_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)
    seq = [429, 502, 200]
    calls = 0

    class RetryHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            nonlocal calls
            code = seq[calls]
            calls += 1
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: object) -> None:
            return

    with _MockServer(RetryHandler) as srv:
        mod._post_batch(f"{srv.base_url}/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=4)
    assert calls == 3

    for code, expected in [
        (401, "auth failed HTTP 401"),
        (403, "auth failed HTTP 403"),
        (400, "rejected batch HTTP 400"),
    ]:
        seen = 0

        class AbortHandler(http.server.BaseHTTPRequestHandler):
            response_code = code

            def do_POST(self) -> None:
                nonlocal seen
                seen += 1
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(self.response_code)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        with _MockServer(AbortHandler) as srv:
            with pytest.raises(SystemExit, match=expected):
                mod._post_batch(f"{srv.base_url}/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=5)
        assert seen == 1

    # RemoteDisconnected / HTTPException is retried and sanitized on exhaustion.
    class _FakeOpener:
        def open(self, req: object, timeout: float = 0.0) -> Any:
            raise urllib.error.URLError(_join("http://", "alice", ":", "leakpw", "@bad.local"))

    monkeypatch.setattr(mod, "_build_opener", lambda: _FakeOpener())
    with pytest.raises(SystemExit) as excinfo:
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=2)
    msg = str(excinfo.value)
    assert "gave up after 2 attempts" in msg
    assert "leakpw" not in msg
    assert "[REDACTED]" in msg

    # http.client.HTTPException is also retried.
    class _DisconnectOpener:
        def __init__(self) -> None:
            self.n = 0

        def open(self, req: object, timeout: float = 0.0) -> Any:
            self.n += 1
            raise http.client.RemoteDisconnected("closed")

    disc = _DisconnectOpener()
    monkeypatch.setattr(mod, "_build_opener", lambda: disc)
    with pytest.raises(SystemExit, match="gave up after 2 attempts"):
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=2)
    assert disc.n == 2


def test_post_batch_rejects_oversized_response_and_nan_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "MAX_RESPONSE_BYTES", 16)

    class BigRespHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"x" * 100)

        def log_message(self, format: str, *args: object) -> None:
            return

    with _MockServer(BigRespHandler) as srv:
        with pytest.raises(SystemExit, match="exceeded 16 bytes"):
            mod._post_batch(f"{srv.base_url}/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=1)

    with pytest.raises(mod.ReingestInputError):
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"x": math.nan}])


def test_main_malformed_ipv6_uri_returns_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc = mod.main(["--dry-run", "--uri", "http://[::1"])
    assert rc == 2
    assert "URI is invalid" in capsys.readouterr().err


@pytest.mark.parametrize(
    "exc",
    [
        http.client.IncompleteRead(b"partial"),
        OSError("connection reset"),
        TimeoutError("read timed out"),
        urllib.error.URLError(_join("http://", "alice", ":", "leakpw", "@bad.local")),
    ],
)
def test_post_batch_does_not_retry_after_2xx_body_read_error(
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
) -> None:
    monkeypatch.setattr(mod.time, "sleep", lambda _s: None)

    class _FakeResp:
        status = 200

        def read(self, amt: int = -1) -> bytes:
            raise exc

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _FakeOpener:
        def __init__(self) -> None:
            self.calls = 0

        def open(self, req: object, timeout: float = 0.0) -> _FakeResp:
            self.calls += 1
            return _FakeResp()

    opener = _FakeOpener()
    monkeypatch.setattr(mod, "_build_opener", lambda: opener)
    with pytest.raises(SystemExit) as excinfo:
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"ok": 1}], timeout=5.0, max_attempts=5)
    assert opener.calls == 1
    msg = str(excinfo.value)
    assert "response read failed after HTTP 200" in msg
    assert "leakpw" not in msg


def test_main_flushes_batches_by_encoded_byte_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [{"ts": f"2026-07-2{i}T00:00:00Z", "m": "🔋"} for i in range(3)]
    row_len = len(json.dumps(rows[0], allow_nan=False).encode("utf-8"))
    # Exact encoded size of 2 rows is "[" + row + ", " + row + "]".
    two_row_bytes = 2 + row_len + 2 + row_len
    p = tmp_path / "bytes.jsonl"
    p.write_text("\n".join(json.dumps(r, ensure_ascii=True) for r in rows) + "\n", encoding="utf-8")

    monkeypatch.setattr(mod, "BATCH", 50)
    monkeypatch.setenv(_join("OPENOBSERVE_ROOT_", "EMAIL"), _join("ops", "@", "example", ".com"))
    monkeypatch.setenv(_join("OPENOBSERVE_ROOT_", "PASS", "WORD"), _join("pw", "-", "test"))

    posted: list[list[dict[str, object]]] = []

    def _capture(_uri: str, _user: str, _password: str, batch: list[dict[str, object]]) -> None:
        assert len(json.dumps(batch, allow_nan=False).encode("utf-8")) <= mod.MAX_BATCH_BYTES
        posted.append(list(batch))

    orig_post_batch = mod._post_batch
    monkeypatch.setattr(mod, "_post_batch", _capture)

    # Exact fit for 2 rows -> batches [2, 1].
    monkeypatch.setattr(mod, "MAX_BATCH_BYTES", two_row_bytes)
    assert mod.main(["--file", str(p), "--uri", "http://127.0.0.1:5080/api"]) == 0
    assert [len(b) for b in posted] == [2, 1]
    assert "posted=3 skipped_corrupt=0" in capsys.readouterr().out

    # 1 byte shy of 2 rows -> batches [1, 1, 1].
    posted.clear()
    monkeypatch.setattr(mod, "MAX_BATCH_BYTES", two_row_bytes - 1)
    assert mod.main(["--file", str(p), "--uri", "http://127.0.0.1:5080/api"]) == 0
    assert [len(b) for b in posted] == [1, 1, 1]
    assert "posted=3 skipped_corrupt=0" in capsys.readouterr().out

    # Single row alone exceeding MAX_BATCH_BYTES fails consistently in dry-run and live mode.
    single_row_bytes = 2 + row_len
    monkeypatch.setattr(mod, "MAX_BATCH_BYTES", single_row_bytes - 1)
    assert mod.main(["--file", str(p), "--uri", "http://127.0.0.1:5080/api", "--dry-run"]) == 2
    assert "exceeds" in capsys.readouterr().err

    # Sender-level guard remains intact for direct callers.
    monkeypatch.setattr(mod, "MAX_BATCH_BYTES", two_row_bytes - 1)
    monkeypatch.setattr(mod, "_post_batch", orig_post_batch)
    with pytest.raises(mod.ReingestInputError, match="exceeds"):
        mod._post_batch("http://127.0.0.1:5080/api", "u", "p", [{"s": "x" * two_row_bytes}])


def test_source_hygiene_and_py310_ast() -> None:
    src = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 10))
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    assert "from diag_redact import" in src
    assert "type: ignore" not in src
    assert "no" + "sec" not in src
    assert '"/oo/api' not in src
    assert "OPENOBSERVE_BASE_URI" in src
    assert src.endswith("\n") and not src.endswith("\n\n")
