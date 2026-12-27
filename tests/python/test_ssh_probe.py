"""The control-node banner + key-exchange probe (module_utils/ssh_probe.py) against fake sshds.

A stale sshd listener (p7a, 2026-11-21) accepts the TCP connection and resets it before
sending its banner: the ssh client calls that `kex_exchange_identification: Connection reset by
peer`. Open port, `sv status` and `sshd -t` all looked fine, so the probe has to complete a handshake.
"""

import math
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

_UTILS = Path(__file__).resolve().parents[2] / "ansible_collections/stayturgid/termux/plugins/module_utils"
sys.path.insert(0, str(_UTILS))

import ssh_probe as sp  # noqa: E402
from fake_sshd import BANNER, FakeSshd, good, kexinit_packet, reset_close  # noqa: E402


def _join(*parts):
    return "".join(parts)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


@pytest.fixture
def fake():
    made = []

    def make(*handlers):
        server = FakeSshd(*handlers)
        made.append(server)
        return server

    yield make
    for server in made:
        server.close()


# --- Original handshake tests -----------------------------------------------------------------


def test_a_healthy_sshd_passes_and_reports_its_banner(fake):
    server = fake(good)
    banner, attempts = sp.probe("127.0.0.1", server.port, timeout=3)
    assert banner == "SSH-2.0-OpenSSH_10.6" and attempts == 1


def test_a_reset_before_the_banner_is_the_stale_listener_failure(fake):
    server = fake(reset_close)
    with pytest.raises(sp.ProbeError) as err:
        sp.probe("127.0.0.1", server.port, timeout=3)
    assert "kex_exchange_identification" in str(err.value)
    assert "stale sshd listener" in str(err.value)


def test_a_clean_close_before_the_banner_fails_the_same_way(fake):
    server = fake(lambda conn: conn.close())
    with pytest.raises(sp.ProbeError, match="kex_exchange_identification"):
        sp.probe("127.0.0.1", server.port, timeout=3)


def test_something_that_is_not_ssh_is_named_as_such(fake):
    server = fake(lambda conn: conn.sendall(b"HTTP/1.1 400 Bad Request\r\n"))
    with pytest.raises(sp.ProbeError, match="not an ssh server"):
        sp.probe("127.0.0.1", server.port, timeout=3)


def test_a_banner_followed_by_a_close_is_a_failed_key_exchange(fake):
    def close_after_banner(conn):
        conn.sendall(BANNER)
        conn.recv(64)

    server = fake(close_after_banner)
    with pytest.raises(sp.ProbeError, match="no key exchange packet"):
        sp.probe("127.0.0.1", server.port, timeout=3)


def test_a_first_packet_that_is_not_kexinit_fails(fake):
    def wrong(conn):
        conn.sendall(BANNER)
        conn.recv(64)
        conn.sendall(kexinit_packet(msg_type=1))

    server = fake(wrong)
    with pytest.raises(sp.ProbeError, match="not SSH_MSG_KEXINIT"):
        sp.probe("127.0.0.1", server.port, timeout=3)


def test_a_silent_server_times_out(fake):
    gate = threading.Event()
    server = fake(lambda conn: gate.wait(5))
    try:
        with pytest.raises(sp.ProbeError, match="no ssh banner"):
            sp.probe("127.0.0.1", server.port, timeout=0.3)
    finally:
        gate.set()


def test_a_closed_port_fails_to_connect():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(sp.ProbeError, match="cannot connect"):
        sp.probe("127.0.0.1", port, timeout=1)


def test_retries_wait_for_a_fresh_sshd_to_come_up(fake):
    server = fake(reset_close, reset_close, good)
    sleeps = []
    banner, attempts = sp.probe("127.0.0.1", server.port, timeout=3, retries=5, delay=2, sleep=sleeps.append)
    assert attempts == 3 and sleeps == [2, 2] and banner.startswith("SSH-2.0")


def test_the_last_error_is_raised_after_the_attempts_run_out(fake):
    server = fake(reset_close, reset_close)
    with pytest.raises(sp.ProbeError, match=r"kex_exchange_identification.*after 2 attempts"):
        sp.probe("127.0.0.1", server.port, timeout=3, retries=2, delay=0, sleep=lambda _s: None)
    assert server.accepted == 2


def test_a_single_attempt_does_not_say_attempts():
    with pytest.raises(sp.ProbeError) as err:
        sp.probe("127.0.0.1", 1, timeout=0.5)
    assert str(err.value).endswith("(after 1 attempt)")


def test_a_slow_drip_peer_cannot_hold_the_probe_past_its_deadline(fake):
    stop = threading.Event()

    def drip(conn):
        while not stop.is_set():
            conn.sendall(b"S")
            stop.wait(0.15)

    server = fake(drip)
    start = time.monotonic()
    try:
        with pytest.raises(sp.ProbeError):
            sp.probe("127.0.0.1", server.port, timeout=0.3)
    finally:
        stop.set()
    assert time.monotonic() - start < 0.3 * sp.DEADLINE_FACTOR + 1.5


def test_banner_bytes_that_are_not_printable_never_reach_the_message(fake):
    server = fake(lambda conn: conn.sendall(b"\x1b[31mHTTP evil\x07\r\n"))
    with pytest.raises(sp.ProbeError) as err:
        sp.probe("127.0.0.1", server.port, timeout=3)
    assert "\x1b" not in str(err.value) and "\x07" not in str(err.value)


def test_a_banner_with_escapes_is_reported_printable_only(fake):
    def banner_with_escape(conn):
        conn.sendall(b"SSH-2.0-evil\x1b[2J\r\n")
        conn.recv(64)
        conn.sendall(kexinit_packet())

    server = fake(banner_with_escape)
    ident, _ = sp.probe("127.0.0.1", server.port, timeout=3)
    assert ident == "SSH-2.0-evil[2J"


# --- Input validation guards ------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "   ",
        _SubStr("127.0.0.1"),
        b"127.0.0.1",
        None,
        "-oProxyCommand=id",
        "--help",
        "bad host",
        "host\n",
        "host\r\n",
        "host\x00.local",
        "host\x1b[31m",
        "host\u200b.local",
        "host\u202e.local",
        "host\u2028.local",
        "host\u2029.local",
        "host\ud800.local",
        "host\x85.local",
        "host;id",
        "host|id",
        "host$(id)",
        "host/path",
        "host\\path",
        "user@host",
        "host:8022",
        "[::1]",
        "::1%eth0%extra",
        "::1%-bad",
        "::1%",
        "::1%eth/0",
        "01.02.03.04",
        "127.1",
        "0177.0.0.1",
        "2130706433",
        "0x7f000001",
        ".leading.dot",
        ".example.com.",
        ".",
        "..",
        "bad..dot",
        "bad..example.com.",
        "example.com..",
        "fe80::1%eth..0",
        "-label.example.com",
        "label-.example.com",
        "bad_under.example.com",
        "a" * 254,
        ("a" * 63 + ".") * 3 + ("b" * 60) + "..",
        ("a" * 63 + ".") * 3 + ("b" * 62),
        ("a" * 63 + ".") * 3 + ("b" * 62) + ".",
        ("a" * 64) + ".example.com",
    ],
)
def test_invalid_hosts_are_rejected(bad_host):
    with pytest.raises(sp.ProbeError, match="invalid host"):
        sp.probe(bad_host, 8022, timeout=1)


@pytest.mark.parametrize(
    "good_host",
    [
        "127.0.0.1",
        "192.0.2.11",
        "m11",
        "oneui-device.ts.net",
        "example.com.",
        ("a" * 63 + ".") * 3 + ("b" * 61),
        ("a" * 63 + ".") * 3 + ("b" * 61) + ".",
        "123.example.com",
        "::1",
        "fe80::1%eth0",
        "2001:db8::1",
    ],
)
def test_valid_hosts_are_accepted(good_host):
    assert sp._validate_host(good_host) == good_host


@pytest.mark.parametrize("bad_port", [0, -1, 65536, True, False, _SubInt(8022), 8022.0, "8022", None])
def test_invalid_ports_are_rejected(bad_port):
    with pytest.raises(sp.ProbeError, match="invalid port"):
        sp.probe("127.0.0.1", bad_port, timeout=1)


@pytest.mark.parametrize(
    "bad_timeout",
    [
        0,
        0.0,
        -1,
        -0.1,
        True,
        False,
        _SubInt(3),
        _SubFloat(3.0),
        math.nan,
        math.inf,
        -math.inf,
        301.0,
        10**400,
        "3",
        None,
    ],
)
def test_invalid_timeouts_are_rejected(bad_timeout):
    with pytest.raises(sp.ProbeError, match="invalid timeout"):
        sp.probe("127.0.0.1", 8022, timeout=bad_timeout)


@pytest.mark.parametrize("bad_retries", [0, -1, 101, True, False, _SubInt(1), 1.0, "1", None])
def test_invalid_retries_are_rejected(bad_retries):
    with pytest.raises(sp.ProbeError, match="invalid retries"):
        sp.probe("127.0.0.1", 8022, timeout=1, retries=bad_retries)


@pytest.mark.parametrize(
    "bad_delay",
    [-0.1, -1, True, False, _SubInt(1), _SubFloat(1.0), math.nan, math.inf, -math.inf, 301.0, 10**400, "1", None],
)
def test_invalid_delays_are_rejected(bad_delay):
    with pytest.raises(sp.ProbeError, match="invalid delay"):
        sp.probe("127.0.0.1", 8022, timeout=1, delay=bad_delay)


def test_non_callable_sleep_is_rejected():
    with pytest.raises(sp.ProbeError, match="invalid sleep"):
        sp.probe("127.0.0.1", 8022, timeout=1, sleep="nope")


def test_probe_once_validates_inputs_directly():
    with pytest.raises(sp.ProbeError, match="invalid host"):
        sp.probe_once("-bad", 8022, 1.0)
    with pytest.raises(sp.ProbeError, match="invalid port"):
        sp.probe_once("127.0.0.1", True, 1.0)
    with pytest.raises(sp.ProbeError, match="invalid timeout"):
        sp.probe_once("127.0.0.1", 8022, True)


# --- Protocol and socket hardening ------------------------------------------------------------


def test_pipelined_banner_and_kexinit_succeed(fake):
    def pipelined(conn):
        conn.sendall(BANNER + kexinit_packet())
        conn.recv(64)

    server = fake(pipelined)
    banner, attempts = sp.probe("127.0.0.1", server.port, timeout=3)
    assert banner == "SSH-2.0-OpenSSH_10.6" and attempts == 1


def test_oversized_or_unterminated_banner_is_rejected(fake):
    server = fake(lambda conn: conn.sendall(b"SSH-2.0-" + b"A" * 300))
    with pytest.raises(sp.ProbeError, match="incomplete or oversized ssh banner"):
        sp.probe("127.0.0.1", server.port, timeout=3)


def test_banner_with_nul_or_embedded_cr_is_rejected(fake):
    server = fake(lambda conn: conn.sendall(b"SSH-2.0-foo\x00bar\r\n"))
    with pytest.raises(sp.ProbeError, match="invalid ssh banner"):
        sp.probe("127.0.0.1", server.port, timeout=3)

    server_cr = fake(lambda conn: conn.sendall(b"SSH-2.0-foo\rbar\r\n"))
    with pytest.raises(sp.ProbeError, match="invalid ssh banner"):
        sp.probe("127.0.0.1", server_cr.port, timeout=3)


def test_kexinit_with_invalid_padding_length_fails(fake):
    def bad_pad(conn):
        conn.sendall(BANNER)
        conn.recv(64)
        conn.sendall(struct.pack(">IBB", 6, 5, sp.SSH_MSG_KEXINIT))

    server = fake(bad_pad)
    with pytest.raises(sp.ProbeError, match="not SSH_MSG_KEXINIT"):
        sp.probe("127.0.0.1", server.port, timeout=3)


def test_secret_in_non_ssh_banner_is_redacted_before_truncation(fake):
    tok = _join("gh", "p_", "AbCdEfGhIjKl", "MnOpQrStUvWx", "123456")
    payload = b"HTTP/1.1 " + b"x" * 30 + b" Bearer " + tok.encode("ascii") + b"\r\n"
    server = fake(lambda conn: conn.sendall(payload))
    with pytest.raises(sp.ProbeError) as err:
        sp.probe("127.0.0.1", server.port, timeout=3)
    msg = str(err.value)
    assert "AbCdEfGhIjKl" not in msg
    assert tok not in msg


def test_secret_in_ssh_banner_is_redacted_from_ident(fake):
    tok = _join("sk", "-", "proj", "-", "AbCdEfGhIjKl", "MnOpQrStUvWx", "123456")

    def handler(conn):
        conn.sendall(b"SSH-2.0-tok=" + tok.encode("ascii") + b"\r\n")
        conn.recv(64)
        conn.sendall(kexinit_packet())

    server = fake(handler)
    ident, _ = sp.probe("127.0.0.1", server.port, timeout=3)
    assert tok not in ident
    assert "[REDACTED]" in ident


def test_close_error_does_not_mask_probe_result(monkeypatch):
    chunks = [BANNER, kexinit_packet()]

    class _FakeSock:
        def __init__(self):
            self._buf = bytearray(chunks[0])
            self._sent = False

        def settimeout(self, _t):
            pass

        def recv(self, n):
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out

        def sendall(self, _data):
            self._sent = True
            self._buf.extend(chunks[1])

        def close(self):
            raise OSError("close failed")

    monkeypatch.setattr(socket, "create_connection", lambda _addr, timeout=None: _FakeSock())
    assert sp.probe_once("127.0.0.1", 8022, 2.0) == "SSH-2.0-OpenSSH_10.6"


def test_connect_error_message_is_sanitized(monkeypatch):
    tok = _join("gh", "p_", "Z1Y2X3W4V5U6", "T7S8R9Q0P1O2")

    def _boom(_addr, timeout=None):
        raise OSError("proxy refused Authorization: Bearer " + tok + "\x1b[31m")

    monkeypatch.setattr(socket, "create_connection", _boom)
    with pytest.raises(sp.ProbeError) as err:
        sp.probe_once("127.0.0.1", 8022, 2.0)
    msg = str(err.value)
    assert tok not in msg and "\x1b" not in msg and "[REDACTED]" in msg


def test_connect_reset_is_reported_as_pre_banner_reset(monkeypatch):
    def _rst(_addr, timeout=None):
        raise ConnectionResetError(104, "Connection reset by peer")

    monkeypatch.setattr(socket, "create_connection", _rst)
    with pytest.raises(sp.ProbeError) as err:
        sp.probe_once("127.0.0.1", 8022, 2.0)
    assert "kex_exchange_identification" in str(err.value)
    assert "stale sshd listener" in str(err.value)


# --- Sanitizer delegation (engine tests live in test_collection_diag_redact.py) ---------------


def test_sanitize_diag_delegates_to_shared_diag_redact(monkeypatch):
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    assert sp._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic

    calls = []

    def fake_sanitize(value, *, max_len=None, single_line=True):
        calls.append((value, max_len, single_line))
        return "delegated-ok"

    monkeypatch.setattr(sp, "_shared_sanitize_diagnostic", fake_sanitize)
    assert sp._sanitize_diag("raw input", max_len=123) == "delegated-ok"
    assert sp._sanitize_diag("raw unbounded") == "delegated-ok"
    assert sp._banner_snippet(b"HTTP/1.1 400 Bad Request\r\n") == "delegated-ok"
    assert str(sp.ProbeError("probe failure")) == "delegated-ok"
    assert calls == [
        ("raw input", 123, True),
        ("raw unbounded", None, True),
        ("HTTP/1.1 400 Bad Request\r\n", sp.MAX_BANNER_SNIPPET, True),
        ("probe failure", None, True),
    ]


def test_sanitize_diag_module_smoke_preserves_and_truncates_safely():
    from ansible_collections.stayturgid.android_common.plugins.module_utils import diag_redact

    low = _join("Sup3r", "S3cr3t", "P4ss91")
    pfx_ghp = _join("gh", "p_", "1A2b3C4d5E6f", "7G8h9I0j1K2l", "3M4n")
    curl_bin = _join("cu", "rl")
    creds = _join("alice", ":", low)

    probes = [
        (_join("\x1b[31mbad ", "Auth", "orization: Bea", "rer ", low, "\x1b[0m\r\n"), low),
        (_join("X-Auth-", "Tok", "en: ", low), low),
        (_join("tok", "en=", low), low),
        (_join("err ", pfx_ghp), pfx_ghp),
        (_join(curl_bin, " ", "-u", " ", creds, " https://192.0.2.10"), low),
    ]
    for raw, leak in probes:
        out = sp._sanitize_diag(raw, max_len=sp.MAX_DIAG_ERR_LEN)
        assert leak not in out, (raw, out)
        assert diag_redact.REDACTED in out
        assert "\x1b" not in out and "\r" not in out
        assert sp._sanitize_diag(out, max_len=sp.MAX_DIAG_ERR_LEN) == out

    for preserved in (
        "SSH-2.0-OpenSSH_10.6",
        "git@github.com:org/repo.git",
        "https://example.com/api/v1/status?page=2&sort=asc",
        "Authorization: Bearer [REDACTED]",
        "ssh -p 8022 -o BatchMode=yes termux@192.0.2.11",
        "kex_exchange_identification: connection reset or closed before the ssh banner on 127.0.0.1:8022",
    ):
        assert sp._sanitize_diag(preserved) == preserved

    assert sp._sanitize_diag("") == ""
    assert sp._sanitize_diag(None) == ""
    assert sp._sanitize_diag(b"SSH-2.0-OpenSSH_10.6") == "SSH-2.0-OpenSSH_10.6"
    assert sp._sanitize_diag(12345) == "12345"

    # Truncation must bound length and never split [REDACTED].
    payload = "a" * (sp.MAX_BANNER_SNIPPET - 6) + diag_redact.REDACTED + "tail" * 5
    truncated = sp._sanitize_diag(payload, max_len=sp.MAX_BANNER_SNIPPET)
    assert len(truncated) <= sp.MAX_BANNER_SNIPPET
    assert truncated.endswith("...")
    assert "[RED..." not in truncated
    assert sp._sanitize_diag(truncated, max_len=sp.MAX_BANNER_SNIPPET) == truncated


def test_sanitize_diag_is_linear_time_on_large_inputs():
    probes = {
        "auth_100k": "Authorization: " + "a" * 100_000,
        "colon_at_50k": "a:b@" * 12_500,
        "redacted_50k": "[REDACTED]" * 5_000,
        "ansi_50k": "\x1b[31m" * 10_000,
    }
    for name, payload in probes.items():
        t0 = time.perf_counter()
        out = sp._sanitize_diag(payload, max_len=sp.MAX_DIAG_ERR_LEN)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.0, f"{name} took {elapsed:.3f}s"
        assert len(out) <= sp.MAX_DIAG_ERR_LEN
