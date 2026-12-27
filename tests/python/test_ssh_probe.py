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
        "bad..dot",
        "-label.example.com",
        "label-.example.com",
        "bad_under.example.com",
        "a" * 254,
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


# --- Diagnostic sanitizer matrix (all 77 core + 30 extra classes) -----------------------------


def _build_sanitizer_cases():
    """Return (case_name, raw_text, forbidden_secret_substrings)."""
    pw = _join("Sup3r", "S3cr3t", "P4ss91")
    pw2 = _join("Alt", "S3cr3t", "987654")
    tok = _join("t0k", "EnVal", "847291")
    key = _join("k3y", "Val", "736192")
    code = _join("c0d", "EVal", "625183")
    sig = _join("a1b2c3d4", "e5f60718", "293a4b5c")
    cookie_val = _join("sess", "Cookie", "514283")
    jsess = _join("JSESS", "9A8B7C", "6D5E4F")

    pfx_ghp = _join("gh", "p_", "1A2b3C4d5E6f", "7G8h9I0j1K2l", "3M4n")
    pfx_ghpat = _join("github", "_pat_", "11AA22BB33CC", "44DD55EE66FF")
    pfx_sk_proj = _join("sk", "-", "proj", "-", "Ab12Cd34Ef56", "Gh78Ij90Kl12")
    pfx_sk_ant = _join("sk", "-", "ant", "-", "ap", "i03", "-", "Zx98", "Yv76", "Wu54")
    pfx_xai = _join("xa", "i-", "Qw12Er34Ty56", "Ui78Op90As12")
    pfx_glpat = _join("gl", "pat", "-", "Ab12Cd34Ef56", "Gh78Ij90Kl12")
    pfx_ya29 = _join("ya", "29", ".", "a0ARrdaM_1234", "5678AbCdEfGh")
    pfx_hf = _join("h", "f_", "AbCdEfGhIjKl", "MnOpQrStUvWx")
    pfx_npm = _join("np", "m_", "123456AbCdEf", "789012GhIjKl")
    pfx_discord = _join(
        "MTIz", "NDU2Nzg5", "MDEyMzQ1", "Njc4OTA", ".", "AbCdEf", ".", "1234567890", "abcdefghij", "KLMNOPQRST"
    )
    pfx_xoxb = _join("xo", "xb", "-", "1234567890", "-", "AbCdEfGhIjKl")
    pfx_akia = _join("AK", "IA", "IOSFODNN", "7EXAMPLE")
    pfx_asia = _join("AS", "IA", "IOSFODNN", "7EXAMPLE")
    st_sk_live = _join("sk", "_live_", "4eC39HqL", "yjWDarjt", "T1zdp7dc")
    jwt_hdr = _join("ey", "JhbGciOi", "JIUzI1NiJ9")
    jwt_pay = _join("ey", "JzdWIiOi", "IxMjM0NTY3In0")
    jwt_sig = _join("SflKxwRJ", "SMeKKF2Q", "T4fwpMeJ", "f36POk6y", "JV_adQssw5c")
    jwt_tok = _join(jwt_hdr, ".", jwt_pay, ".", jwt_sig)
    slk_tail = _join("T00000000", "/", "B00000000", "/", "X1Y2Z3A4", "B5C6D7E8")
    slk_hook_st = _join("https://", "hooks.", "slack.", "com/services/", slk_tail)
    pem_hdr = _join("-----", "BEGIN ", "RSA ", "PRIV", "ATE ", "K", "EY-----")
    pem_body = _join("MI", "IEowIB", "AAKCAQEA", "01234567", "89abcdef")
    pem_ftr = _join("-----", "END ", "RSA ", "PRIV", "ATE ", "K", "EY-----")
    sigv4_scope = _join(pfx_akia, "/20261221/us-east-1/s3/aws4_request")
    sigv4_sig = _join("9f86d081", "884c7d65", "9a2feaa0", "c55ad015")
    hawk_mac = _join("yi9b", "X7zQ", "1234567890")
    digest_resp = _join("6629fae4", "9393a053", "97450978", "507c4ef1")
    scheme_https = _join("https", "://")
    enc_https_1 = _join("https", "%3A%2F%2F")
    enc_https_2 = _join("https", "%253A%252F%252F")

    return [
        # Controls & ANSI/C1
        ("ansi_csi", "\x1b[31merr\x1b[0m Bearer " + tok, [tok, "\x1b"]),
        ("ansi_osc_bel", "\x1b]0;title\x07Authorization: Bearer " + tok, [tok, "\x1b", "\x07"]),
        ("ansi_osc_unterm_nl", "\x1b]0;title\nAuthorization: Bearer " + tok, [tok, "\x1b"]),
        ("c1_csi", "\x9b31merr\x85Bearer " + tok, [tok, "\x9b", "\x85"]),
        (
            "ctrl_cf_cs_zl_zp",
            "Be\u200bar\u202eer " + tok + "\x00\x7f\ud800\u2028ok\u2029",
            [tok, "\u200b", "\u202e", "\x00", "\x7f", "\ud800", "\u2028", "\u2029"],
        ),
        # PEM / DER
        ("pem_full", pem_hdr + "\n" + pem_body + "\n" + pem_ftr, [pem_body, "BEGIN "]),
        ("pem_trunc", pem_hdr + "\n" + pem_body + "\n\nNext: ok", [pem_body]),
        ("der_b64", "key=" + pem_body + "ABCDEFGH12345678", [pem_body]),
        # Auth headers & schemes
        ("hdr_bearer", "Authorization: Bearer " + tok, [tok]),
        ("hdr_basic", "Authorization: Basic " + tok, [tok]),
        ("hdr_digest", 'Authorization: Digest username="alice", response="' + digest_resp + '"', [digest_resp]),
        ("hdr_hawk", 'Authorization: Hawk id="u1", mac="' + hawk_mac + '"', [hawk_mac]),
        ("hdr_custom", "Authorization: CustomScheme " + tok, [tok]),
        ("proxy_auth", "Proxy-Authorization: Bearer " + tok, [tok]),
        ("st_hawk", 'Hawk id="u1", ts="1", nonce="n1", mac="' + hawk_mac + '"', [hawk_mac]),
        ("standalone_digest", 'Digest username="alice", realm="r", response="' + digest_resp + '"', [digest_resp]),
        ("auth_quoted", 'Authorization: "Bearer ' + tok + '"', [tok]),
        ("auth_quoted_eq", 'Authorization="Basic ' + tok + '"', [tok]),
        ("auth_json_esc", _join('{\\"Authorization\\": \\"Bearer ', tok, '\\"}'), [tok]),
        ("auth_json_inner_esc", _join('{"Authorization": "Bearer \\"', tok, '\\""}'), [tok]),
        ("auth_json_esc_nested", _join('\\"Authorization\\": \\"Bearer \\"', tok, '\\"\\"'), [tok]),
        ("bearer_dquote_tok", 'Bearer "' + tok + '"', [tok]),
        ("bearer_nl_folded", "Bearer\n  " + tok, [tok]),
        # Sensitive headers
        ("hdr_cookie", "Cookie: sid=" + cookie_val + "; other=1", [cookie_val]),
        ("hdr_set_cookie", "Set-Cookie: sid=" + cookie_val + "; HttpOnly", [cookie_val]),
        ("hdr_x_api_key", "X-API-Key: " + key, [key]),
        ("hdr_x_auth_token", "X-Auth-Token: " + tok, [tok]),
        ("hdr_private_token", "private-token: " + tok, [tok]),
        ("hdr_x_amz_sec", "x-amz-security-token: " + tok, [tok]),
        (
            "standalone_sigv4",
            "AWS4-HMAC-SHA256 Credential=" + sigv4_scope + ", SignedHeaders=host, Signature=" + sigv4_sig,
            [sigv4_scope, sigv4_sig, pfx_akia],
        ),
        ("standalone_sigv4_scope", "cred " + sigv4_scope, [pfx_akia, "aws4_request"]),
        # Folded / multiline / CRLF headers
        ("obs_fold_auth", "Authorization:\r\n  Bearer " + tok + "\r\n  " + pw2 + "\r\nHost: example.com", [tok, pw2]),
        ("obs_fold_cookie", "Cookie: a=" + cookie_val + ";\r\n  b=" + pw2 + "\r\nHost: example.com", [cookie_val, pw2]),
        (
            "multiline_hdr",
            "GET / HTTP/1.1\nAuthorization: Bearer " + tok + "\nX-API-Key: " + key + "\nHost: example.com",
            [tok, key],
        ),
        ("crlf_hdr", "GET / HTTP/1.1\r\nAuthorization: Bearer " + tok + "\r\nHost: example.com", [tok]),
        ("escaped_crlf_hdr", "GET /\\r\\nAuthorization: Bearer " + tok + "\\r\\nHost: example.com", [tok]),
        # YAML / JSON KV
        ("yaml_secret", "secret: " + pw, [pw]),
        ("yaml_secret_block", "secret: |\n  " + pw + "\n  " + pw2 + "\nother: ok", [pw, pw2]),
        ("yaml_pw", "password: " + pw, [pw]),
        ("yaml_pw_quoted", "password: '" + pw + "'", [pw]),
        ("json_token", '{"token": "' + tok + '"}', [tok]),
        ("json_apikey", '{"apiKey": "' + key + '"}', [key]),
        ("json_api_key", '{"api_key": "' + key + '"}', [key]),
        ("json_pw", '{"password": "' + pw + '"}', [pw]),
        ("json_esc_pw", _join('{\\"password\\": \\"', pw, '\\"}'), [pw]),
        # Query / encoded query / fragments / matrix / eq_dbl_slash
        ("q_key", scheme_https + "example.com/api?key=" + key + "&page=1", [key]),
        ("q_code", scheme_https + "example.com/cb?code=" + code + "&state=ok", [code]),
        ("uri_q_sig", scheme_https + "example.com/obj?sig=" + sig + "&X-Amz-Signature=" + sigv4_sig, [sig, sigv4_sig]),
        (
            "q_next_pct1",
            scheme_https + "example.com/?next=" + enc_https_1 + "b.example%2Fcb%3Ftoken%3D" + tok + "%26p%3D1",
            [tok],
        ),
        (
            "q_next_pct2",
            scheme_https
            + "example.com/?next="
            + enc_https_2
            + "b.example%252Fcb%253Ftoken%253D"
            + tok
            + "%2526p%253D1",
            [tok],
        ),
        ("bare_q_enc_1", "api_key%3D" + key + "%26foo%3Dbar", [key]),
        ("bare_q_acc_pct", "access_token%3D" + tok + "%26ok%3D1", [tok]),
        ("bare_q_acc_pct2", "access_token%253D" + tok + "%2526ok%253D1", [tok]),
        ("bare_q_acc_enc_underscore", "access%5Ftoken%3D" + tok, [tok]),
        ("matrix_jsess", scheme_https + "example.com/app;jsessionid=" + jsess + ";v=1", [jsess]),
        ("matrix_jsess_enc", scheme_https + "example.com/app%3Bjsessionid%3D" + jsess, [jsess]),
        ("bare_pct23", scheme_https + "example.com/cb%23access_token%3D" + tok, [tok]),
        ("bare_pct2523", scheme_https + "example.com/cb%2523access_token%253D" + tok, [tok]),
        ("raw_hash_tok", scheme_https + "example.com/cb#access_token=" + tok + "&token_type=bearer", [tok]),
        ("tok_with_pct23", scheme_https + "example.com/cb?token=" + tok + "%23" + pw2 + "&ok=1", [tok, pw2]),
        ("eq_dbl_slash_tok", "token=//" + tok + "&ok=1", [tok]),
        ("eq_dbl_slash_pw", "password=//" + pw, [pw]),
        ("eq_dbl_slash_key", "key=//" + key + "/extra", [key]),
        ("eq_dbl_slash_pct", "token=%2F%2F" + tok, [tok]),
        # URI userinfo edge cases
        ("uri_user_pw", scheme_https + "alice:" + pw + "@example.com/path", [pw]),
        ("slash_only_pw", scheme_https + "alice:/@example.com/path", ["alice:/"]),
        ("slash_pw_prefix", scheme_https + "alice:/" + pw + "@example.com/path", [pw]),
        ("empty_user_slash_pw", scheme_https + ":/" + pw + "@example.com/path", [pw]),
        ("empty_user_slash_only", scheme_https + ":/@example.com/path", [":/@"]),
        ("slash_in_pw", scheme_https + "alice:pre/" + pw + "@example.com/path", [pw]),
        ("at_slash_bare", "alice:pre/" + pw + "@example.com", [pw]),
        ("at_slash_bare_empty", ":/" + pw + "@example.com", [pw]),
        ("bare_u_p_host", "alice:" + pw + "@db.internal:5432", [pw]),
        ("uri_proto_rel", "//alice:" + pw + "@example.com/path", [pw]),
        ("uri_proto_rel_slash", "//alice:a/" + pw + "@example.com/path", [pw]),
        ("enc_uri_pct1", enc_https_1 + "alice%3A" + pw + "%40example.com%2Fpath", [pw]),
        ("enc_uri_pct2", enc_https_2 + "alice%253A" + pw + "%2540example.com%252Fpath", [pw]),
        ("uri_multi_at", scheme_https + "alice:" + pw + "@" + pw2 + "@example.com/path", [pw, pw2]),
        ("uri_backslash", scheme_https + "alice:\\" + pw + "@example.com/path", [pw]),
        # Token prefixes, JWT, Slack webhook
        ("pfx_ghp", "err " + pfx_ghp, [pfx_ghp]),
        ("pfx_ghpat", "err " + pfx_ghpat, [pfx_ghpat]),
        ("pfx_sk_proj", "err " + pfx_sk_proj, [pfx_sk_proj]),
        ("pfx_sk_ant", "err " + pfx_sk_ant, [pfx_sk_ant]),
        ("pfx_xai", "err " + pfx_xai, [pfx_xai]),
        ("pfx_glpat", "err " + pfx_glpat, [pfx_glpat]),
        ("pfx_ya29", "err " + pfx_ya29, [pfx_ya29]),
        ("pfx_hf", "err " + pfx_hf, [pfx_hf]),
        ("pfx_npm", "err " + pfx_npm, [pfx_npm]),
        ("pfx_discord", "err " + pfx_discord, [pfx_discord]),
        ("pfx_xoxb", "err " + pfx_xoxb, [pfx_xoxb]),
        ("pfx_akia", "err " + pfx_akia, [pfx_akia]),
        ("pfx_asia", "err " + pfx_asia, [pfx_asia]),
        ("st_sk_live", "err " + st_sk_live, [st_sk_live]),
        ("jwt_tok", "err " + jwt_tok, [jwt_sig, jwt_pay]),
        ("slk_hook_st", "hook " + slk_hook_st, [slk_tail]),
        # CLI flags
        ("cli_token_flag", "tool --token " + tok + " --ok", [tok]),
        ("cli_token_eq", "tool --token=" + tok + " --ok", [tok]),
        ("cli_api_key_flag", "tool --api-key " + key + " --ok", [key]),
        ("cli_api_key_eq", "tool --api-key=" + key + " --ok", [key]),
        ("cli_password_flag", "tool --password " + pw + " --ok", [pw]),
        ("cli_password_eq", "tool --password=" + pw + " --ok", [pw]),
        ("cli_u_pw", _join("curl ", "-u ", "alice", ":", pw, " ", scheme_https, "example.com"), [pw]),
        ("cli_u_attached_pw", _join("curl ", "-u", "alice", ":", pw, " ", scheme_https, "example.com"), [pw]),
        ("cli_user_eq_pw", _join("curl ", "--user=", "alice", ":", pw, " ", scheme_https, "example.com"), [pw]),
        # [REDACTED] smuggling & double brackets
        ("red_smug_colon", scheme_https + "[REDACTED]:" + pw + "@example.com/path", [pw]),
        ("red_smug_at_slash", scheme_https + "[REDACTED]/" + pw + "@example.com/path", [pw]),
        ("red_smug_proto_slash", "//[REDACTED]/" + pw + "@example.com/path", [pw]),
        ("red_smug_bare_slash", "[REDACTED]/" + pw + "@example.com", [pw]),
        ("red_smug_multi_at", scheme_https + "alice:[REDACTED]@" + pw + "@example.com/path", [pw]),
        ("red_smug_bearer", "Bearer [REDACTED]" + tok, [tok]),
        ("red_smug_hdr", "Authorization: Bearer [REDACTED] " + tok, [tok]),
        ("red_smug_cookie", "Cookie: [REDACTED]; sid=" + cookie_val, [cookie_val]),
        ("red_smug_eq", "token=[REDACTED]" + tok + "&ok=1", [tok]),
        ("dbl_slash_red_sp", scheme_https + "[REDACTED] " + pw + "@example.com/path", [pw]),
        ("dbl_slash_red_sp_proto", "// [REDACTED] " + pw + "@example.com/path", [pw]),
        ("dbl_brack_tok", "token=[[" + tok + "]]&ok=1", [tok]),
        ("dbl_brack_bearer", "Bearer [[" + tok + "]]", [tok]),
        ("dbl_brack_redacted", "token=[[REDACTED]]&ok=1", ["[[REDACTED]]"]),
        ("upper_kv", "TOKEN=" + tok + " API_KEY=" + key + " PASSWORD=" + pw, [tok, key, pw]),
        ("upper_hdr", "AUTHORIZATION: BEARER " + tok, [tok]),
        ("b64_eq_pad", scheme_https + "example.com/?token=" + _join("YWJjZA", "==") + "&ok=1", [_join("YWJjZA", "==")]),
        ("mixed_pct26_3d", scheme_https + "example.com/x?a=1%26token%3D" + tok, [tok]),
        ("nested_json_cookie", _join('{"msg":"{\\"cookie\\":\\"sid=', cookie_val, '\\"}"}'), [cookie_val]),
        ("yaml_folded_scalar", "secret: >-\n  " + pw + "\nnext: ok", [pw]),
        ("json_esc_pw_inner", _join('{"password": "a\\"', pw, '"}'), [pw]),
        ("bare_q_pw_pct", "password%3D" + pw, [pw]),
        ("bare_q_key_pct", "key%3D" + key, [key]),
        ("bare_q_code_pct", "code%3D" + code, [code]),
        ("curl_u_empty_user", _join("curl ", "-u ", ":", pw, " ", scheme_https, "example.com"), [pw]),
        ("red_smug_pct_uri", scheme_https + "[REDACTED]%3A" + pw + "@example.com", [pw]),
        ("red_smug_pct_slash_uri", scheme_https + "[REDACTED]%2F" + pw + "@example.com", [pw]),
        ("dbl_brack_red_extra", "token=[[REDACTED]" + tok + "]&ok=1", [tok]),
        ("lower_redacted_pw", "password: [redacted]", ["[redacted]"]),
        ("hdr_auth_nl_only_tok", "Authorization: Bearer\n  " + tok, [tok]),
        ("raw_hash_after_q", scheme_https + "example.com/?token=foo#access_token=" + tok, [tok, "foo"]),
        ("next_bare_u_p", scheme_https + "example.com/?next=alice:" + pw + "@evil.com", [pw]),
        # Regressions: double-bracket smuggling, proxy-user flags, OTP params, spaced API key headers, code=0, Discord
        ("dbl_bracket_red", _join("token=[[REDACTED]]", tok), [tok, "[[REDACTED]]"]),
        ("dbl_bracket_red_q", _join("token=[[REDACTED]]", tok, "&ok=1"), [tok, "[[REDACTED]]"]),
        ("dbl_bracket_red_triple", _join("token=[[REDACTED]]]", tok), [tok, "[[REDACTED]]"]),
        ("dbl_bracket_red_outer", _join("[token=[[REDACTED]]", tok, "]"), [tok, "[[REDACTED]]"]),
        ("dbl_bracket_red_pair", _join("token=[[REDACTED]][[", pw, "]]"), [pw, "[[REDACTED]]"]),
        ("dbl_bracket_red_bearer", _join("Bearer [[REDACTED]]", tok), [tok, "[[REDACTED]]"]),
        ("dbl_bracket_red_colon", _join("token: [[REDACTED]]", tok, ", next: ok"), [tok, "[[REDACTED]]"]),
        (
            "cli_proxy_user_pw",
            _join("curl ", "--proxy-user ", "alice", ":", pw, " ", scheme_https, "example.com"),
            [pw],
        ),
        (
            "cli_proxy_user_eq",
            _join("curl ", "--proxy-user=", "alice", ":", pw, " ", scheme_https, "example.com"),
            [pw],
        ),
        ("cli_proxy_user_quoted", _join('"--proxy-user ', "alice", ":", pw, '"'), [pw]),
        ("cli_U_pw", _join("curl ", "-U ", "alice", ":", pw, " ", scheme_https, "example.com"), [pw]),
        ("cli_U_attached_pw", _join("curl ", "-U", "alice", ":", pw, " ", scheme_https, "example.com"), [pw]),
        ("uri_q_otp", _join(scheme_https, "example.com/verify?otp=", "847", "291", "&ok=1"), [_join("847", "291")]),
        ("uri_q_totp", _join(scheme_https, "example.com/verify?totp=", "918", "273", "&ok=1"), [_join("918", "273")]),
        ("uri_q_hotp", _join(scheme_https, "example.com/verify?hotp=", "564", "738"), [_join("564", "738")]),
        ("uri_q_otp_code", _join(scheme_https, "example.com/verify?otp_code=", "135", "791"), [_join("135", "791")]),
        ("uri_q_passcode", _join(scheme_https, "example.com/verify?passcode=", "246", "802"), [_join("246", "802")]),
        ("uri_q_mfa_code", _join(scheme_https, "example.com/verify?mfa_code=", "357", "913"), [_join("357", "913")]),
        (
            "eq_uri_q_otp",
            _join("next=", scheme_https, "example.com/verify?otp=", "741", "852", "&ok=1"),
            [_join("741", "852")],
        ),
        (
            "eq_uri_q_otp_pct",
            _join("next=", enc_https_1, "example.com%2Fverify%3Fotp%3D", "852", "963"),
            [_join("852", "963")],
        ),
        ("eq_uri_q_otp_nested", _join("url=otp=", "963", "147"), [_join("963", "147")]),
        ("colon_otp", _join("otp: ", "321", "654"), [_join("321", "654")]),
        ("hdr_api_key_sp_name", _join("API Key: ", key), [key]),
        ("hdr_api_key_sp_x", _join("X-API Key: ", key), [key]),
        ("hdr_api_key_sp_x_both", _join("X API Key: ", key), [key]),
        ("hdr_api_key_sp_json", _join('{"API Key": "', key, '"}'), [key]),
        ("hdr_api_key_sp_json_esc", _join('{\\"API Key\\": \\"', key, '\\"}'), [key]),
        ("hdr_api_key_sp_curl", _join("curl ", "-H ", '"API Key: ', key, '"'), [key]),
        ("hdr_api_key_sp_eq", _join("API Key = ", key), [key]),
        ("hdr_api_key_sp_scheme", _join("ApiKey ", key), [key]),
        ("hdr_api_key_sp_scheme_dash", _join("X-API-Key ", key), [key]),
        ("hdr_api_key_sp_scheme_api_dash", _join("API-Key ", key), [key]),
        ("hdr_api_key_sp_scheme_words", _join("API Key ", key), [key]),
        ("hdr_api_key_sp_smug", _join("API Key: [REDACTED] ", key), [key]),
        ("code_q_zero", _join(scheme_https, "example.com/cb?code=0&state=ok"), ["=0&"]),
        ("code_amp_zero", _join(scheme_https, "example.com/cb?state=ok&code=0"), ["=0"]),
        ("code_pct_zero", "code%3D0", ["%3D0"]),
        ("code_six_digit_bare", _join("code=", "123", "456"), [_join("123", "456")]),
        ("code_six_digit_exit", _join("exit code=", "123", "456"), [_join("123", "456")]),
        (
            "pfx_discord_p1_26_m",
            "err "
            + _join("MTIzNDU2Nzg5", "MDEyMzQ1", "Njc4OT", ".", "AbCdEf", ".", "1234567890", "abcdefghij", "KLMNOPQ"),
            [_join("MTIzNDU2Nzg5", "MDEyMzQ1", "Njc4OT", ".", "AbCdEf", ".", "1234567890", "abcdefghij", "KLMNOPQ")],
        ),
        (
            "pfx_discord_p1_26_o",
            "err "
            + _join("OTg3NjU0MzIx", "MDk4NzY1", "NDMyMT", ".", "XyZ123", ".", "0987654321", "jihgfedcba", "QRSTUVW"),
            [_join("OTg3NjU0MzIx", "MDk4NzY1", "NDMyMT", ".", "XyZ123", ".", "0987654321", "jihgfedcba", "QRSTUVW")],
        ),
        (
            "pfx_discord_p1_19",
            "err " + _join("MTIzNDU2Nzg5", "MDEyMzQ", ".", "AbCdEf", ".", "1234567890", "abcdefghij", "KLMNOPQRSTUV"),
            [_join("MTIzNDU2Nzg5", "MDEyMzQ", ".", "AbCdEf", ".", "1234567890", "abcdefghij", "KLMNOPQRSTUV")],
        ),
    ]


def test_diagnostic_sanitizer_redacts_all_classes_and_is_idempotent():
    cases = _build_sanitizer_cases()
    assert len(cases) >= 120
    for name, raw, forbidden in cases:
        once = sp._sanitize_diag(raw)
        twice = sp._sanitize_diag(once)
        for secret in forbidden:
            assert secret not in once, f"{name}: leaked {secret!r} in {once!r}"
        assert once == twice, f"{name}: not idempotent: {once!r} != {twice!r}"


def test_diagnostic_sanitizer_preserves_clean_strings_and_redacted_tag():
    clean_cases = {
        "git_ssh": "git@github.com:org/repo.git",
        "git_ssh_url": "ssh://git@github.com/org/repo.git",
        "https_clean": "https://example.com/api/v1/status?page=2&sort=asc",
        "https_at_handle": "https://example.com/@operator",
        "https_email_query": "https://example.com/contact?email=alice@example.com",
        "redacted_tag": "Authorization: Bearer [REDACTED]",
        "redacted_uri": "https://[REDACTED]@example.com/path",
        "ssh_banner": "SSH-2.0-OpenSSH_10.6",
        "ssh_cli_port": "ssh -p 8022 -o BatchMode=yes termux@192.0.2.11",
        "clean_json": '{"status": "ok", "code": 0, "attempts": 2}',
        "exit_code_zero": "exit code=0 status=ok",
        "exit_code_with_pct": "url=%2Ffoo exit code=0 status=ok",
        "return_code": "return code=1",
        "status_code": "status code=200",
        "ssh_exit_code": "ssh exit code=255",
        "api_key_prose": "API key missing",
        "x_api_key_prose": "X-API-Key header missing",
        "redacted_api_key_sp": "API Key: [REDACTED]",
        "redacted_api_key_scheme": "ApiKey [REDACTED]",
    }
    for name, text in clean_cases.items():
        assert sp._sanitize_diag(text) == text, f"{name}: altered clean string"
        assert sp._sanitize_diag(sp._sanitize_diag(text)) == text


def test_diagnostic_sanitizer_handles_empty_bytes_and_non_str():
    assert sp._sanitize_diag("") == ""
    assert sp._sanitize_diag(b"SSH-2.0-OpenSSH_10.6") == "SSH-2.0-OpenSSH_10.6"
    assert sp._sanitize_diag(12345) == "12345"


def test_diagnostic_sanitizer_is_linear_on_large_adversarial_probes():
    tok = _join("t0k", "EnVal", "847291")
    probes = [
        ("raw_50k_uri_path", "https://example.com/" + "a" * 50000),
        ("raw_100k_uri_path", "https://example.com/" + "a" * 100000),
        ("enc_50k_pct", "https://example.com/" + "%2F" * 17000),
        ("enc_100k_pct25", "https://example.com/" + "%25" * 33000),
        ("raw_100k_query", "https://example.com/?" + "foo=bar&" * 12500),
        ("raw_100k_eq", "a=" * 50000),
        ("raw_100k_colon", "a:" * 50000),
        ("raw_100k_slash", "//" * 50000),
        ("raw_100k_at", "@" * 100000),
        ("raw_100k_auth", "Authorization: " + "a" * 100000),
        ("raw_100k_bearer_rep", "Bearer " * 14000),
        ("raw_100k_tok_val", "token=" + "x" * 100000),
        ("enc_100k_tok_pct", "token%3D" + "%2F" * 33000),
        ("enc_100k_dbl_uri", "https%253A%252F%252F" + "a" * 50000 + "%2540h"),
        ("enc_100k_hash", "%23token%3D" + "x" * 100000),
        ("raw_100k_red_sp", "//[REDACTED]" + " " * 50000 + "a@h"),
        ("raw_100k_u_p_at", "a:" * 25000 + tok + "@h"),
        ("adv_100k_eq_with_hint", "a=" * 50000 + "token=abc"),
        ("adv_100k_colon_with_hint", "a:" * 50000 + "secret: abc"),
        ("adv_100k_key_rep", "notakey=" * 12500),
        ("adv_100k_real_tok_rep", "token=" * 16000),
        ("adv_100k_pct_eq_with_hint", "%3D" * 33000 + "token%3Dabc"),
        ("bearer_dbl_open_100k", "Bearer [[ " * 10000),
        ("eq_dbl_red_100k", _join("token=[[REDACTED]]", "x", " ") * 5000),
        ("api_key_sp_hdr_100k", "API Key: " * 10000),
        ("api_key_scheme_100k", "api key " * 12000),
        ("x_api_key_sp_hdr_100k", "X-API Key: " * 9000),
    ]
    for name, payload in probes:
        start = time.monotonic()
        res = sp._sanitize_diag(payload)
        elapsed = time.monotonic() - start
        assert elapsed < 0.06, f"{name}: took {elapsed:.4f}s (limit 0.06s)"
        assert isinstance(res, str)

    scaling_probes = [
        ("eq_dbl_open", "token=[[ " * 5555, "token=[[ " * 11111),
        ("colon_dbl_open", "token: [[ " * 5000, "token: [[ " * 10000),
    ]
    for name, payload_50k, payload_100k in scaling_probes:
        t0 = time.monotonic()
        res_50k = sp._sanitize_diag(payload_50k)
        elapsed_50k = time.monotonic() - t0
        t1 = time.monotonic()
        res_100k = sp._sanitize_diag(payload_100k)
        elapsed_100k = time.monotonic() - t1
        assert elapsed_50k < 0.06, f"{name}_50k: took {elapsed_50k:.4f}s (limit 0.06s)"
        assert elapsed_100k < 0.12, f"{name}_100k: took {elapsed_100k:.4f}s (limit 0.12s)"
        assert elapsed_100k <= max(elapsed_50k * 3.0, 0.02), (
            f"{name}: super-linear scaling {elapsed_50k:.4f}s -> {elapsed_100k:.4f}s"
        )
        assert isinstance(res_50k, str) and isinstance(res_100k, str)
