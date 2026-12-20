"""Unit tests for Termux Handsets wire helpers (no device required)."""

from __future__ import annotations

import errno
import json
import os
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "device" / "termux" / "py"))

# Import module under test without stayturgid_shell connecting.
import stayturgid_handsets as th


def _make_auth_url(scheme: str, userinfo: str, host_path: str) -> str:
    return scheme + "://" + userinfo + "@" + host_path


def _make_pem(label: str, body: str, *, closed: bool = True) -> str:
    block = "-----BEGIN " + label + "-----\n" + body
    if closed:
        block += "\n-----END " + label + "-----"
    return block


# --- Existing baseline tests ---


def test_frame_pack():
    assert th._frame("ping") == b"\x00\x00\x00\x04ping"


def test_checked_flag_capital_k():
    assert th.Session._checked({"flags": "ckKfev"}) is True
    assert th.Session._checked({"flags": "ckfev"}) is False
    assert th.Session._checked({"checked": True}) is True


def test_center_bounds():
    assert th.Session._center({"bounds": [100, 200, 300, 400]}) == (200, 300)
    assert th.Session._center({}) is None


def test_center_for_rid(monkeypatch):
    class Fake(th.Session):
        def __init__(self):
            pass

        def _walk_nodes(self, data=None):
            return [{"rid": "android:id/button1", "bounds": [10, 20, 30, 40], "text": "ALLOW"}]

    s = Fake()
    assert s.center_for("resource-id", "android:id/button1") == (20, 30)
    assert s.center_for("text", "ALLOW") == (20, 30)


def test_dump_text_includes_rid(monkeypatch):
    class Fake(th.Session):
        def __init__(self):
            pass

        def dump(self):
            return {
                "root": {
                    "rid": "com.aurora.store:id/nav_host_fragment",
                    "text": "Apps",
                    "children": [],
                }
            }

    assert "nav_host_fragment" in Fake().dump_text()
    assert "Apps" in Fake().dump_text()


def test_enabled_respects_env(monkeypatch):
    monkeypatch.setenv("STAYTURGID_HANDSETS", "0")
    assert th.enabled() is False
    monkeypatch.setenv("STAYTURGID_HANDSETS", "1")
    monkeypatch.setenv("STAYTURGID_NO_LOCAL_ADB", "1")
    monkeypatch.setenv("STAYTURGID_PEER_BOOTSTRAP", "0")
    monkeypatch.setattr(th.sh, "privileged_shell_expected", lambda: False)
    assert th.enabled() is False


def test_session_refcount_defers_stop(monkeypatch):
    """Nested Session: only last exit stops the daemon (L5)."""
    th._session_refs.clear()
    starts = []
    stops = []
    monkeypatch.setattr(th, "available", lambda: True)
    monkeypatch.setattr(th, "start", lambda port: starts.append(port))
    monkeypatch.setattr(th, "stop", lambda port: stops.append(port))
    monkeypatch.setattr(th, "_peer_bootstrap_enabled", lambda: False)
    monkeypatch.delenv("STAYTURGID_HANDSETS_KEEP", raising=False)

    outer = th.Session(port=9012)
    outer.__enter__()
    assert starts == [9012]
    inner = th.Session(port=9012)
    inner.__enter__()
    assert starts == [9012]  # no second start
    inner.__exit__(None, None, None)
    assert stops == []  # outer still holds ref
    outer.__exit__(None, None, None)
    assert stops == [9012]


def test_session_keep_env_skips_stop(monkeypatch):
    th._session_refs.clear()
    stops = []
    monkeypatch.setattr(th, "available", lambda: True)
    monkeypatch.setattr(th, "start", lambda port: None)
    monkeypatch.setattr(th, "stop", lambda port: stops.append(port))
    monkeypatch.setattr(th, "_peer_bootstrap_enabled", lambda: False)
    monkeypatch.setenv("STAYTURGID_HANDSETS_KEEP", "1")
    s = th.Session(port=9013)
    s.__enter__()
    s.__exit__(None, None, None)
    assert stops == []


# --- HOME, path, bounded regular-file read, and port guards ---


def test_resolve_home_fallback_only_when_absent():
    assert th._resolve_home({}) == th._DEFAULT_TERMUX_HOME
    valid_path = os.sep + os.path.join("opt", "device-home")
    assert th._resolve_home({"HOME": valid_path}) == valid_path


@pytest.mark.parametrize(
    "bad_home",
    [
        "",
        "   ",
        "relative/path",
        "./rel",
        "~",
        "~/sub",
        " /abs",
        "/abs ",
        "/abs\x00nul",
        "/abs\nnl",
        "/abs\x7fdel",
        "/abs\x85c1",
        "/abs/../escape",
        "/",
    ],
)
def test_resolve_home_fails_closed_when_present_invalid(bad_home):
    with pytest.raises(th.HandsetsError):
        th._resolve_home({"HOME": bad_home})


def test_safe_stg_path_does_not_crash_on_invalid_home(monkeypatch):
    monkeypatch.setenv("HOME", "relative-bad-home")
    assert th._safe_stg_path("peers") == ""
    monkeypatch.setattr(th, "_no_local_adb", lambda: True)
    monkeypatch.setenv("STAYTURGID_PEER_BOOTSTRAP", "1")
    monkeypatch.delenv("STAYTURGID_HANDSETS_PORT", raising=False)
    monkeypatch.setattr(th, "_PEERS_PATH", th._IMPORT_PEERS_PATH)
    assert th._peer_bootstrap_enabled() is False


def test_read_peers_rejects_symlink_and_oversize(tmp_path):
    target = tmp_path / "real_peers.json"
    target.write_text(json.dumps({"handsets_port": 9015}), encoding="utf-8")
    link = tmp_path / "peers_link"
    link.symlink_to(target)
    with pytest.raises(th.HandsetsError):
        th._read_peers_config(str(link))

    big = tmp_path / "big_peers.json"
    big.write_bytes(b" " * (th._MAX_PEERS_BYTES + 1))
    with pytest.raises(th.HandsetsError):
        th._read_peers_config(str(big))


def test_read_bounded_regular_file_rejects_non_regular_and_race_growth(monkeypatch):
    fake_fd = 100
    closed: list[int] = []
    calls = {"read": 0}

    def fake_open(path, flags, dir_fd=None):
        return 101 if path == "fifo" else fake_fd

    def fake_fstat(fd):
        if fd == fake_fd:
            return os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return os.stat_result((stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    def fake_close(fd):
        closed.append(fd)

    monkeypatch.setattr(th.os, "open", fake_open)
    monkeypatch.setattr(th.os, "fstat", fake_fstat)
    monkeypatch.setattr(th.os, "close", fake_close)
    with pytest.raises(th.HandsetsError, match="not a regular file"):
        th._read_bounded_regular_file("/opt/fifo", max_bytes=16, label="fifo")
    assert 101 in closed
    assert fake_fd in closed

    # Simulate file growing past cap after fstat reports small size.
    def fake_fstat_reg(fd):
        if fd == fake_fd:
            return os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 4, 0, 0, 0))

    def fake_open_split(path, flags, dir_fd=None):
        return 101 if path == "peers" else fake_fd

    def fake_read(fd, count):
        calls["read"] += 1
        return b"x" * count

    monkeypatch.setattr(th.os, "open", fake_open_split)
    monkeypatch.setattr(th.os, "fstat", fake_fstat_reg)
    monkeypatch.setattr(th.os, "read", fake_read)
    with pytest.raises(th.HandsetsError, match="exceeds max size"):
        th._read_bounded_regular_file("/opt/peers", max_bytes=16, label="peers")
    assert calls["read"] == 1


@pytest.mark.parametrize("root_name", ["var", "tmp", "etc"])
@pytest.mark.parametrize("target_prefix", ["private/", "/private/"])
def test_macos_root_firmlink_allowed_only_when_root_owned(monkeypatch, root_name, target_prefix):
    opened: list[tuple[str, int | None]] = []

    def fake_open(path, flags, dir_fd=None):
        opened.append((path, dir_fd))
        if path == root_name and dir_fd == 10:
            raise OSError(errno.ELOOP, "loop")
        return {"/": 10, "private": 20, root_name: 30, "peers": 40}[path]

    def fake_lstat(path, dir_fd=None):
        return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    def fake_readlink(path, dir_fd=None):
        return target_prefix + root_name

    def fake_fstat(fd):
        mode = stat.S_IFREG | 0o600 if fd == 40 else stat.S_IFDIR | 0o755
        return os.stat_result((mode, 0, 0, 1, 0, 0, 2, 0, 0, 0))

    monkeypatch.setattr(th.os, "open", fake_open)
    monkeypatch.setattr(th.os, "lstat", fake_lstat)
    monkeypatch.setattr(th.os, "readlink", fake_readlink)
    monkeypatch.setattr(th.os, "fstat", fake_fstat)
    monkeypatch.setattr(th.os, "close", lambda fd: None)

    fd, _ = th._open_regular_nofollow("/" + root_name + "/peers", label="peers")
    assert fd == 40
    assert ("private", 10) in opened
    assert (root_name, 20) in opened


def test_macos_root_firmlink_rejects_untrusted_uid_and_target(monkeypatch):
    def fake_open(path, flags, dir_fd=None):
        if path == "var" and dir_fd == 10:
            raise OSError(errno.ELOOP, "loop")
        return 10

    monkeypatch.setattr(th.os, "open", fake_open)
    monkeypatch.setattr(th.os, "close", lambda fd: None)
    monkeypatch.setattr(
        th.os,
        "lstat",
        lambda path, dir_fd=None: os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 1000, 0, 0, 0, 0, 0)),
    )
    monkeypatch.setattr(th.os, "readlink", lambda path, dir_fd=None: "private/var")
    with pytest.raises(th.HandsetsError, match="untrusted root symlink"):
        th._open_regular_nofollow("/var/peers", label="peers")

    monkeypatch.setattr(
        th.os,
        "lstat",
        lambda path, dir_fd=None: os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0)),
    )
    monkeypatch.setattr(th.os, "readlink", lambda path, dir_fd=None: "/evil/var")
    with pytest.raises(th.HandsetsError, match="unexpected root symlink target"):
        th._open_regular_nofollow("/var/peers", label="peers")


def test_default_port_strict_validation(monkeypatch, tmp_path):
    monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", "9014")
    assert th._default_port() == 9014

    for bad in (
        "",
        "0",
        "09012",
        "65536",
        "99999",
        "-1",
        "+9012",
        "9012 ",
        "abc",
        "9" * 5000,
        "\u0669\u0660\u0661\u0662",
    ):
        monkeypatch.setenv("STAYTURGID_HANDSETS_PORT", bad)
        with pytest.raises(th.HandsetsError):
            th._default_port()

    monkeypatch.delenv("STAYTURGID_HANDSETS_PORT", raising=False)
    peers = tmp_path / "peers"
    peers.write_text(json.dumps({"handsets_port": 9020}), encoding="utf-8")
    monkeypatch.setattr(th, "_PEERS_PATH", str(peers))
    monkeypatch.setattr(th, "_no_local_adb", lambda: True)
    monkeypatch.setenv("STAYTURGID_PEER_BOOTSTRAP", "1")
    assert th._default_port() == 9020

    for bad_val in (True, False, 0, 65536, "9020", 9020.0, [9020]):
        peers.write_text(json.dumps({"handsets_port": bad_val}), encoding="utf-8")
        with pytest.raises(th.HandsetsError):
            th._default_port()


# --- Strict JSON parsing ---


@pytest.mark.parametrize(
    "payload",
    [
        b'{"a":1,"a":2}',
        b'{"x": NaN}',
        b'{"x": Infinity}',
        b'{"x": -Infinity}',
        b'{"x": 1e309}',
        b'{"x": "\\ud800"}',
        b'{"x": "\\udc00"}',
        b'{"x": "\\ud800\\u0041"}',
        b'{"x": ' + b"1" * 1001 + b"}",
        b'{"x": 1e' + b"9" * 10 + b"}",
        b"[1, 2, 3]",
        b"\xff\xfe",
        b"",
        b"   ",
    ],
)
def test_strict_json_rejects_malicious_inputs(payload):
    with pytest.raises(th.HandsetsError):
        th._strict_json_loads(payload, max_bytes=4096, max_depth=8, max_nodes=100, label="test")


def test_strict_json_rejects_depth_nodes_bytes_and_raw_surrogate():
    deep = "[" * 10 + "]" * 10
    with pytest.raises(th.HandsetsError, match="depth"):
        th._strict_json_loads(deep, max_bytes=4096, max_depth=8, max_nodes=100, label="test")

    many = '{"a":[' + ",".join("1" for _ in range(25)) + "]}"
    with pytest.raises(th.HandsetsError, match="nodes"):
        th._strict_json_loads(many, max_bytes=4096, max_depth=8, max_nodes=10, label="test")

    with pytest.raises(th.HandsetsError, match="max size"):
        th._strict_json_loads(b'{"k":"' + b"a" * 100 + b'"}', max_bytes=32, max_depth=8, max_nodes=100, label="test")

    with pytest.raises(th.HandsetsError, match="surrogate"):
        th._strict_json_loads('{"k":"\ud800"}', max_bytes=128, max_depth=8, max_nodes=100, label="test")

    valid_pair = th._strict_json_loads(
        b'{"emoji":"\\ud83d\\ude00","n":42}', max_bytes=128, max_depth=8, max_nodes=100, label="test"
    )
    assert valid_pair["n"] == 42


# --- Frame, recv_exact, call, port, timeout guards ---


class _IntSub(int):
    pass


class _StrSub(str):
    pass


@pytest.mark.parametrize(
    "bad_cmd",
    [
        b"ping",
        123,
        None,
        _StrSub("ping"),
        "",
        "ping\x00",
        "ping\n",
        "ping\r",
        "ping\x1b",
        "ping\x7f",
        "ping\x85",
        "a" * (th._MAX_CMD_BYTES + 1),
        "caf\u00e9",
    ],
)
def test_frame_rejects_invalid_commands(bad_cmd):
    with pytest.raises(th.HandsetsError):
        th._frame(bad_cmd)


@pytest.mark.parametrize("bad_port", [True, False, 0, -1, 65536, 9012.0, "9012", _IntSub(9012)])
def test_validate_port_exact_type_and_range(bad_port):
    with pytest.raises(th.HandsetsError):
        th._validate_port(bad_port)


def test_validate_timeout_caps_huge_int_without_overflow():
    assert th._validate_timeout(10**400) == th._MAX_TIMEOUT_SEC
    assert th._validate_timeout(5) == 5.0
    assert th._validate_timeout(2.5) == 2.5
    for bad in (True, False, 0, 0.0, -1, -0.1, float("inf"), float("-inf"), float("nan"), "5", _IntSub(5)):
        with pytest.raises(th.HandsetsError):
            th._validate_timeout(bad)


class _FakeSocket:
    def __init__(self, chunks: list[bytes]):
        self._chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed = False
        self.timeouts: list[float] = []

    def settimeout(self, t: float) -> None:
        self.timeouts.append(t)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, n: int) -> bytes:
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        return chunk[:n]

    def close(self) -> None:
        self.closed = True


def test_call_handles_valid_reply_oversized_frame_eof_and_sanitizes_err(monkeypatch):
    # Valid single frame followed by EOS
    sock = _FakeSocket([struct.pack(">I", 4), b"po", b"ng", struct.pack(">I", 0)])
    monkeypatch.setattr(th.socket, "create_connection", lambda addr, timeout=None: sock)
    assert th.call("ping", port=9012, timeout=5) == b"pong"
    assert sock.closed is True

    # Malicious >16 MiB frame header rejected and socket closed
    sock_big = _FakeSocket([struct.pack(">I", th._MAX_FRAME_BYTES + 1)])
    monkeypatch.setattr(th.socket, "create_connection", lambda addr, timeout=None: sock_big)
    with pytest.raises(th.HandsetsError, match="bad frame length"):
        th.call("dump_active", port=9012, timeout=5)
    assert sock_big.closed is True

    # EOF wrapped into HandsetsError
    sock_eof = _FakeSocket([b"\x00\x00"])
    monkeypatch.setattr(th.socket, "create_connection", lambda addr, timeout=None: sock_eof)
    with pytest.raises(th.HandsetsError, match="eof"):
        th.call("ping", port=9012, timeout=5)
    assert sock_eof.closed is True

    # ERR reply is sanitized
    secret_url = _make_auth_url("https", "alice:s3cr3t", "example.com/api?token=abc123")
    err_body = ("ERR: \x1b[31m" + secret_url + "\x1b[0m").encode("utf-8")
    sock_err = _FakeSocket([struct.pack(">I", len(err_body)), err_body, struct.pack(">I", 0)])
    monkeypatch.setattr(th.socket, "create_connection", lambda addr, timeout=None: sock_err)
    with pytest.raises(th.HandsetsError) as exc_info:
        th.call("ping", port=9012, timeout=5)
    msg = str(exc_info.value)
    assert "s3cr3t" not in msg
    assert "abc123" not in msg
    assert "\x1b" not in msg
    assert sock_err.closed is True

    # OSError from create_connection is wrapped and sanitized
    def bad_connect(addr, timeout=None):
        raise OSError("Authorization: Bearer tok99999")

    monkeypatch.setattr(th.socket, "create_connection", bad_connect)
    with pytest.raises(th.HandsetsError) as conn_exc:
        th.call("ping", port=9012, timeout=5)
    assert "tok99999" not in str(conn_exc.value)


def test_recv_exact_rejects_bad_lengths():
    sock = cast(Any, _FakeSocket([]))
    for bad in (-1, th._MAX_FRAME_BYTES + 1, True, "4"):
        with pytest.raises(th.HandsetsError):
            th._recv_exact(sock, cast(Any, bad))


# --- _adb, _ensure_jar_on_device, start, stop, _start_via_peer ---


def test_adb_validates_args_and_uses_devnull_replace_and_sanitizes(monkeypatch):
    monkeypatch.setattr(th.sh, "connect", lambda: True)
    monkeypatch.setattr(th.sh, "SERIAL", "localhost:5555")
    captured: dict[str, Any] = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        tok = "Bearer " + "topsecretvalue"
        return subprocess.CompletedProcess(argv, 0, stdout="\x1b[32mok\x1b[0m " + tok, stderr="Authorization: xyz")

    monkeypatch.setattr(th.subprocess, "run", fake_run)
    r = th._adb("echo ok", timeout=10**400)
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["errors"] == "replace"
    assert captured["kwargs"]["timeout"] == th._MAX_TIMEOUT_SEC
    assert "topsecretvalue" not in r.stdout
    assert "\x1b" not in r.stdout
    assert "xyz" not in r.stderr

    for bad_arg in ("", "-f", "ok\x00bad", "ok\nline"):
        with pytest.raises(th.HandsetsError):
            th._adb(bad_arg)

    monkeypatch.setattr(th.sh, "SERIAL", "-evil")
    with pytest.raises(th.HandsetsError):
        th._adb("echo ok")


def test_ensure_jar_on_device_rejects_symlink_and_sanitizes_failure(monkeypatch, tmp_path):
    jar = tmp_path / "hs.jar"
    jar.write_bytes(b"jar")
    link = tmp_path / "hs_link.jar"
    link.symlink_to(jar)
    monkeypatch.setattr(th, "_STG_JAR", str(link))
    monkeypatch.setattr(th, "REMOTE_JAR", str(tmp_path / "missing_remote.jar"))
    with pytest.raises(th.HandsetsError, match="not found"):
        th._ensure_jar_on_device()

    monkeypatch.setattr(th, "_STG_JAR", str(jar))
    monkeypatch.setattr(th, "REMOTE_JAR", str(tmp_path / "remote.jar"))
    monkeypatch.setattr(th.sh, "connect", lambda: True)
    monkeypatch.setattr(th.sh, "SERIAL", "localhost:5555")

    def fail_push(argv, **kwargs):
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["errors"] == "replace"
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="Proxy-Authorization: secret123")

    monkeypatch.setattr(th.subprocess, "run", fail_push)
    with pytest.raises(th.HandsetsError) as exc_info:
        th._ensure_jar_on_device()
    assert "secret123" not in str(exc_info.value)


# --- Session iterative walk & argument validation ---


def test_session_dump_strict_and_iterative_walk_caps():
    class FakeDumpSession(th.Session):
        def __init__(self, payload: bytes):
            self.payload = payload
            self.port = 9012
            self.active = True

        def call(self, cmd: str, timeout: float = 8.0) -> bytes:
            return self.payload

    s_dup = FakeDumpSession(b'{"root":{"text":"a","text":"b"}}')
    with pytest.raises(th.HandsetsError, match="duplicate"):
        s_dup.dump()

    # Nested tree within _MAX_DUMP_JSON_DEPTH (2 * 50 + 2 = 102 <= 128) passes dump_text().
    node: dict[str, Any] = {"text": "leaf"}
    for i in range(50):
        node = {"text": "n%d" % i, "children": [node]}
    s_ok = FakeDumpSession(json.dumps({"root": node}).encode("utf-8"))
    assert "leaf" in s_ok.dump_text()

    # Exact _MAX_WALK_DEPTH succeeds iteratively without RecursionError.
    at_limit: dict[str, Any] = {"text": "limit_leaf"}
    for _ in range(th._MAX_WALK_DEPTH):
        at_limit = {"children": [at_limit]}
    assert len(th.Session._iter_nodes(at_limit)) == th._MAX_WALK_DEPTH + 1

    # One more level exceeds _MAX_WALK_DEPTH and fails cleanly without RecursionError.
    too_deep: dict[str, Any] = {"text": "deep_leaf"}
    for _ in range(th._MAX_WALK_DEPTH + 1):
        too_deep = {"children": [too_deep]}
    with pytest.raises(th.HandsetsError, match="depth"):
        th.Session._iter_nodes(too_deep)

    # Cyclic dict halts cleanly on depth cap without RecursionError.
    cyc: dict[str, Any] = {"text": "cyc"}
    cyc["children"] = [cyc]
    with pytest.raises(th.HandsetsError, match="depth"):
        th.Session._iter_nodes(cyc)


def test_session_input_validation():
    sent: list[str] = []

    class FakeCallSession(th.Session):
        def __init__(self):
            self.port = 9012
            self.active = True

        def call(self, cmd: str, timeout: float = 8.0) -> bytes:
            sent.append(cmd)
            return b"ok"

        def dump(self) -> dict[str, Any]:
            return {"root": {"text": "Wi-Fi", "bounds": [0, 10, 100, 30], "children": []}}

    s = FakeCallSession()
    s.tap_xy(10, 20)
    s.swipe("up", 400)
    s.key("KEYCODE_HOME")
    assert sent == ["tap x=10 y=20", "swipe_dir up dur=400", "key KEYCODE_HOME"]

    for bad_xy in (-1, True, 1.5, "10", _IntSub(10)):
        with pytest.raises(th.HandsetsError):
            s.tap_xy(cast(Any, bad_xy), 10)
        with pytest.raises(th.HandsetsError):
            s.tap_xy(10, cast(Any, bad_xy))

    for bad_dir in ("UP", "diagonal", "up;id", "", "up\n", None):
        with pytest.raises(th.HandsetsError):
            s.swipe(cast(Any, bad_dir))

    for bad_dur in (0, -1, 60_001, True, 400.0, "400"):
        with pytest.raises(th.HandsetsError):
            s.swipe("up", cast(Any, bad_dur))

    for bad_key in ("", "HOME\nreboot", "HOME;id", "home x=1", "-v", "a" * 65, "key\x00", 3):
        with pytest.raises(th.HandsetsError):
            s.key(cast(Any, bad_key))

    for bad_tms in (-1, True, 10.5, "100", 300_001):
        with pytest.raises(th.HandsetsError):
            s.switch_near_label("Wi-Fi", timeout_ms=cast(Any, bad_tms))

    assert s.switch_near_label("Wi-Fi", timeout_ms=0) == (False, True)


# --- O(N) sanitizer probes ---


def test_sanitizer_ansi_controls_and_nf_range():
    # Exact 0x20..0x2E nF range preserves '/' after ESC: "\x1b/def" -> "/def".
    assert th._strip_ansi_and_controls("\x1b/def") == "/def"
    assert th._strip_ansi_and_controls("\x1b(Bhello\x1b[31;1mworld\x1b[0m") == "helloworld"
    # Multiline 7-bit & C1 OSC/DCS/SOS/PM/APC
    samples = [
        "\x1b]0;title\nsecret\x07ok",
        "\x1b]0;title\nsecret\x1b\\ok",
        "\x9d0;title\nsecret\x9cok",
        "\x1bPline1\nsecret\x1b\\ok",
        "\x90line1\nsecret\x9cok",
        "\x1bXline1\nsecret\x1b\\ok",
        "\x98line1\nsecret\x9cok",
        "\x1b^line1\nsecret\x1b\\ok",
        "\x9eline1\nsecret\x9cok",
        "\x1b_line1\nsecret\x1b\\ok",
        "\x9fline1\nsecret\x9cok",
        "\x9b31m\x00\x07\x7f\x85\x99ok",
    ]
    for s in samples:
        out = th._strip_ansi_and_controls(s)
        assert out == "ok", repr(s) + " -> " + repr(out)


def test_sanitizer_pem_auth_and_url_edge_cases():
    # PEM closed & unclosed & oversized header (>128 chars)
    pem_closed = _make_pem("PRIVATE KEY", "MIIB" + "AAA", closed=True) + " tail"
    assert th._sanitize_error(pem_closed) == "[REDACTED-PEM] tail"
    pem_open = _make_pem("RSA PRIVATE KEY", "MIIE" + "BBB", closed=False)
    assert th._sanitize_error(pem_open) == "[REDACTED-PEM]"
    long_hdr = "-----BEGIN " + "A" * 160 + "-----"
    assert long_hdr in th._sanitize_error(long_hdr)

    # Authorization / Proxy-Authorization (2-token custom scheme AND 1-token / 3-char)
    for raw, leaked in [
        ("Authorization: " + "Bearer " + "jwt12345", "jwt12345"),
        ("Authorization: " + "Basic " + "dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization: " + "MyScheme " + "tokval", "tokval"),
        ("Proxy-Authorization: " + "Token " + "proxytok", "proxytok"),
        ("Authorization: " + "xyz", "xyz"),
        ("Proxy-Authorization: " + "abc", "abc"),
        ("Bearer " + "standalonetok", "standalonetok"),
        ("Basic " + "Zm9vOmJhcg==", "Zm9vOmJhcg=="),
    ]:
        cleaned = th._sanitize_error(raw)
        assert leaked not in cleaned, raw + " -> " + cleaned
        assert "[REDACTED]" in cleaned

    # URL edge cases: ',', ';', '@'+'/', slash-only pw, dotted/leading-zero/port-0,
    # nested & go_ URLs, percent-encoded nested URLs in non-secret query values, bare #id_token=.
    cases = [
        (_make_auth_url("https", "alice:p,w", "example.com/a"), "p,w"),
        (_make_auth_url("https", "alice:p;w", "example.com/a"), "p;w"),
        (
            _make_auth_url("https", "alice:pw", "example.com,") + _make_auth_url("https", "bob:pw2", "example.org"),
            "pw2",
        ),
        (
            _make_auth_url("https", "alice:pw", "example.com;") + _make_auth_url("https", "bob:pw2", "example.org"),
            "pw2",
        ),
        (_make_auth_url("https", "alice:p/w", "example.com/path"), "p/w"),
        (_make_auth_url("https", "alice:/", "example.com/path"), "alice:/"),
        (_make_auth_url("https", "example.com:0/", "example.org/path"), "example.com:0"),
        (_make_auth_url("https", "example.com:08080/", "example.org/path"), "08080"),
        (_make_auth_url("https", "01.2.3.4/", "example.org/path"), "01.2.3.4"),
        ("go_" + _make_auth_url("https", "alice:gopw", "example.com/x"), "gopw"),
        (
            "https://outer.example/r?next=" + _make_auth_url("https", "alice:nestpw", "inner.example/p?token=nesttok"),
            "nestpw",
        ),
        (
            "https://outer.example/r?next=" + "https%3A%2F%2Falice%3Aencpw%40inner.example%2Fp%3Fapi_key%3Denckey",
            "encpw",
        ),
        (
            "https://outer.example/r?next="
            + "https%253A%252F%252Falice%253Adblpw%2540inner.example%252Fp%253Ftoken%253Ddbltok",
            "dbltok",
        ),
        ("#id_" + "token=" + "baresecret123", "baresecret123"),
        ("#foo=1&id_" + "token=" + "baresecret456&bar=2", "baresecret456"),
        ("####id_" + "token=" + "hashrun789", "hashrun789"),
        ("https://example.com/?a=1,token=" + "commatoken99", "commatoken99"),
        (_make_auth_url("https", "alice:p@ss@word", "example.com/users/@alice"), "p@ss"),
        (_make_auth_url("https", "alice:p@ss/w", "example.com/path"), "p@ss"),
    ]
    for raw, leaked in cases:
        cleaned = th._sanitize_error(raw)
        assert leaked not in cleaned, raw + " -> " + cleaned

    # Legitimate path handle after canonical host[:port] stays intact.
    assert th._sanitize_error("https://example.com:8080/@alice") == "https://example.com:8080/@alice"
    assert th._sanitize_error("https://example.com/@alice") == "https://example.com/@alice"


# --- main() CLI guards ---


def test_main_cli_validation_and_keyboard_interrupt(monkeypatch, capsys):
    assert th.main(["ping", "extra"]) == 2
    assert th.main(["bench", "0"]) == 2
    assert th.main(["bench", "09"]) == 2
    assert th.main(["bench", "1001"]) == 2
    assert th.main(["bench", "abc"]) == 2
    assert th.main(["bad\x00cmd"]) == 2
    assert th.main(["unknown\x1b[31mcmd"]) == 2
    assert "\x1b" not in capsys.readouterr().err

    def raise_kb():
        raise KeyboardInterrupt()

    monkeypatch.setattr(th, "available", raise_kb)
    assert th.main(["ping"]) == 130
    assert "interrupted" in capsys.readouterr().err


# --- 50k O(N) performance benchmarks ---


def test_50k_sanitizer_and_json_and_stack_benchmarks():
    payloads = [
        "-----BEGIN " * 4500,
        "://" * 16000,
        "#" * 50000,
        "\x1b]0;a" * 8000,
        "https://example.com/?a=" + "," * 50000,
        "Authorization: " * 3000,
    ]
    for p in payloads:
        t0 = time.perf_counter()
        th._sanitize_error(p)
        dt = time.perf_counter() - t0
        assert dt < 0.1, f"sanitizer took {dt:.3f}s on {len(p)} chars"

    big_json = '{"items":[' + ",".join('{"text":"x"}' for _ in range(3000)) + "]}"
    t0 = time.perf_counter()
    parsed = th._strict_json_loads(big_json, max_bytes=1024 * 1024, max_depth=64, max_nodes=20_000, label="bench")
    assert time.perf_counter() - t0 < 0.1
    assert len(parsed["items"]) == 3000

    # Deep backslash string inside JSON stays O(N)
    bs_json = '{"s":"' + "\\\\" * 20000 + '"}'
    t0 = time.perf_counter()
    th._strict_json_loads(bs_json, max_bytes=1024 * 1024, max_depth=64, max_nodes=100, label="bench")
    assert time.perf_counter() - t0 < 0.1

    # Wide + deep iterative walk stays < 0.1s
    root: dict[str, Any] = {"text": "root", "children": [{"text": "c%d" % i} for i in range(5000)]}
    t0 = time.perf_counter()
    walked = th.Session._iter_nodes(root)
    assert len(walked) == 5001
    assert time.perf_counter() - t0 < 0.1
