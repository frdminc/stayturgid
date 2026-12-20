from unittest import mock

import pytest

from control.bin.firerpa_mcp import (
    _resolve_host,
    device_status,
    get_tailscale_ip,
    heal_device,
    restart_sshd,
)
from control.lib.firerpa_fleet import FirerpaTarget


def test_get_tailscale_ip():
    mock_res = mock.Mock()
    mock_res.returncode = 0
    mock_res.stdout = "Warning: out of date\n100.123.123.123\n"
    with mock.patch("subprocess.run", return_value=mock_res):
        assert get_tailscale_ip() == "100.123.123.123"


def test_resolve_host():
    fleet = [FirerpaTarget(alias="s24", ip="1.2.3.4")]
    with mock.patch("control.bin.firerpa_mcp.get_fleet", return_value=fleet):
        assert _resolve_host("s24").ip == "1.2.3.4"
        assert _resolve_host("unknown") is None


def test_device_status_error():
    with mock.patch("control.bin.firerpa_mcp._connect", side_effect=ValueError("foo")):
        res = device_status("unknown")
        assert "error" in res


@pytest.mark.asyncio
async def test_heal_device_refused():
    mock_ctx = mock.Mock()
    with mock.patch("control.bin.firerpa_mcp.check_consent", return_value=False):
        res = await heal_device("s24", mock_ctx)
        assert res == {"status": "refused"}


@pytest.mark.asyncio
async def test_heal_device_proceed():
    mock_ctx = mock.Mock()
    mock_device = mock.Mock()

    with (
        mock.patch("control.bin.firerpa_mcp.check_consent", return_value=True),
        mock.patch("control.bin.firerpa_mcp._connect", return_value=mock_device),
        mock.patch("control.bin.firerpa_mcp._resolve_host", return_value=True),
        mock.patch("control.bin.firerpa_heal.is_sshd_alive", return_value=True),
        mock.patch("control.bin.firerpa_heal.is_port_5555_alive", return_value=True),
        mock.patch("control.bin.firerpa_heal.is_bootloop_alive", return_value=True),
        mock.patch("control.bin.firerpa_mcp.HealSession") as mock_session,
    ):
        res = await heal_device("s24", mock_ctx)
        assert res["sshd_final"] == "up"
        assert res["shizuku_final"] == "up"

        mock_session.return_value.close.assert_called_once()


@pytest.mark.asyncio
async def test_restart_sshd():
    mock_ctx = mock.Mock()
    mock_device = mock.Mock()

    with (
        mock.patch("control.bin.firerpa_mcp.check_consent", return_value=True),
        mock.patch("control.bin.firerpa_mcp._connect", return_value=mock_device),
        mock.patch("control.bin.firerpa_heal.remove_sshd_down"),
        mock.patch("control.bin.firerpa_heal.restart_sshd", return_value="up"),
        mock.patch("control.bin.firerpa_mcp.HealSession") as mock_session,
    ):
        res = await restart_sshd("s24", mock_ctx)
        assert res == {"status": "up", "consent": "proceeded"}
        mock_session.return_value.add_action.assert_any_call("remove_sshd_down")
        mock_session.return_value.add_action.assert_any_call("restart_sshd")


def _make_request(headers: list[tuple[bytes, bytes]]):
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": headers,
    }
    return Request(scope)


def test_get_bearer_token_subprocess_kwargs_and_valid_token():
    from control.bin import firerpa_mcp

    mock_res = mock.Mock(stdout="valid_token-123\n")
    with (
        mock.patch("control.bin.firerpa_mcp.secretspec_token_command", return_value=["sudo-secretspec", "get"]),
        mock.patch("subprocess.run", return_value=mock_res) as mock_run,
    ):
        assert firerpa_mcp.get_bearer_token() == "valid_token-123"
    kwargs = mock_run.call_args.kwargs
    assert kwargs["stdin"] is firerpa_mcp.subprocess.DEVNULL
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["timeout"] == firerpa_mcp.TOKEN_TIMEOUT_SEC
    assert kwargs["check"] is True


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "\n",
        "   \n",
        " leading\n",
        "trailing \n",
        "has space\n",
        "line1\nline2\n",
        "nul\x00tok\n",
        "ansi\x1b[31mtok\n",
        "bidi\u202etok\n",
        "nonascii-\u00e9\n",
        "a" * 4097 + "\n",
    ],
)
def test_get_bearer_token_rejects_malformed_tokens(stdout):
    from control.bin import firerpa_mcp

    mock_res = mock.Mock(stdout=stdout)
    with (
        mock.patch("control.bin.firerpa_mcp.secretspec_token_command", return_value=["cmd"]),
        mock.patch("subprocess.run", return_value=mock_res),
    ):
        assert firerpa_mcp.get_bearer_token() is None


def test_get_bearer_token_timeout_and_boundary_unavailable():
    import subprocess

    from control.bin import firerpa_mcp
    from control.lib import secretspec_exec

    with (
        mock.patch("control.bin.firerpa_mcp.secretspec_token_command", return_value=["cmd"]),
        mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["cmd"], 10)),
    ):
        assert firerpa_mcp.get_bearer_token() is None

    with mock.patch(
        "control.bin.firerpa_mcp.secretspec_token_command",
        side_effect=secretspec_exec.BoundaryUnavailable("broker missing"),
    ):
        with pytest.raises(secretspec_exec.BoundaryUnavailable):
            firerpa_mcp.get_bearer_token()


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


@pytest.mark.parametrize(
    "bad_timeout",
    [0, -1, float("nan"), float("inf"), float("-inf"), True, False, "5", 10**400, _IntSub(5), _FloatSub(5.0)],
)
def test_validate_timeout_rejects_invalid(bad_timeout):
    from control.bin import firerpa_mcp

    with pytest.raises(ValueError):
        firerpa_mcp._validate_timeout(bad_timeout)


def test_get_tailscale_ip_kwargs_and_ipv4_validation():
    import subprocess

    from control.bin import firerpa_mcp

    mock_res = mock.Mock(returncode=0, stdout="Warning: old\nnot-an-ip\n0.0.0.0\n224.0.0.1\n100.64.10.20\n")
    with mock.patch("subprocess.run", return_value=mock_res) as mock_run:
        assert firerpa_mcp.get_tailscale_ip() == "100.64.10.20"
    kwargs = mock_run.call_args.kwargs
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["timeout"] == firerpa_mcp.TAILSCALE_TIMEOUT_SEC

    bad_res = mock.Mock(returncode=0, stdout="fd7a::1\n999.999.999.999\n100.64.1.1/32\n")
    with mock.patch("subprocess.run", return_value=bad_res):
        assert firerpa_mcp.get_tailscale_ip() == "127.0.0.1"

    bool_rc_res = mock.Mock(returncode=False, stdout="100.64.9.9\n")
    with mock.patch("subprocess.run", return_value=bool_rc_res):
        assert firerpa_mcp.get_tailscale_ip() == "127.0.0.1"

    float_rc_res = mock.Mock(returncode=0.0, stdout="100.64.9.9\n")
    with mock.patch("subprocess.run", return_value=float_rc_res):
        assert firerpa_mcp.get_tailscale_ip() == "127.0.0.1"

    with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["tailscale"], 5)):
        assert firerpa_mcp.get_tailscale_ip() == "127.0.0.1"

    with mock.patch("subprocess.run", side_effect=FileNotFoundError("tailscale")):
        assert firerpa_mcp.get_tailscale_ip() == "127.0.0.1"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_server_token", [None, "", "   ", "bad token", "bad\ntoken", "bad\x00tok"])
async def test_token_auth_middleware_fail_closed_when_server_token_invalid(bad_server_token):
    from control.bin.firerpa_mcp import TokenAuthMiddleware

    mw = TokenAuthMiddleware(app=mock.Mock(), token=bad_server_token)
    req = _make_request([(b"authorization", b"Bearer anything")])
    called = False

    async def call_next(_request):
        nonlocal called
        called = True
        return mock.Mock(status_code=200)

    resp = await mw.dispatch(req, call_next)
    assert resp.status_code == 503
    assert resp.body == b'{"error":"Service unavailable"}'
    assert not called


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"authorization", b"")],
        [(b"authorization", b"Basic dXNlcjpwYXNz")],
        [(b"authorization", b"bearer s3cr3t")],
        [(b"authorization", b"Bearer")],
        [(b"authorization", b"Bearer ")],
        [(b"authorization", b"Bearer  s3cr3t")],
        [(b"authorization", b"Bearer s3cr3t ")],
        [(b"authorization", b"Bearer s3cr3t extra")],
        [(b"authorization", b"Bearer s3cr3t\r\nX-Test: 1")],
        [(b"authorization", b"Bearer s3cr3t\x00")],
        [(b"authorization", b"Bearer wrong")],
        [(b"authorization", b"Bearer s3cr3t"), (b"authorization", b"Bearer wrong")],
    ],
)
async def test_token_auth_middleware_rejects_bad_headers(headers):
    from control.bin.firerpa_mcp import TokenAuthMiddleware

    mw = TokenAuthMiddleware(app=mock.Mock(), token="s3cr3t")
    req = _make_request(headers)

    async def call_next(_request):
        raise AssertionError("call_next must not be called")

    resp = await mw.dispatch(req, call_next)
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"
    assert b"s3cr3t" not in resp.body


@pytest.mark.asyncio
async def test_token_auth_middleware_allows_valid_and_sanitizes_500():
    from starlette.responses import JSONResponse

    from control.bin.firerpa_mcp import TokenAuthMiddleware

    mw = TokenAuthMiddleware(app=mock.Mock(), token="s3cr3t")
    req = _make_request([(b"authorization", b"Bearer s3cr3t")])

    async def ok_next(_request):
        return JSONResponse({"ok": True}, status_code=200)

    resp = await mw.dispatch(req, ok_next)
    assert resp.status_code == 200

    async def boom_next(_request):
        raise RuntimeError("boom with s3cr3t and internal stack")

    with mock.patch("control.bin.firerpa_mcp._log") as mock_log:
        resp_err = await mw.dispatch(req, boom_next)
    assert resp_err.status_code == 500
    assert resp_err.body == b'{"error":"Internal server error"}'
    assert b"s3cr3t" not in resp_err.body
    assert "s3cr3t" not in mock_log.call_args.args[1]


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "   ",
        None,
        123,
        "a" * 129,
        "-s24",
        "--flag",
        ".hidden",
        "a..b",
        "s24;id",
        "s24$(whoami)",
        "s24`id`",
        "s24|sh",
        "s24\x00",
        "s24\n",
        "s24 name",
        "s24\x1b[31m",
        "s24\u202e",
        "s24\u200b",
        "s24\ud800",
        "s24\u2028",
        "s24\u2029",
    ],
)
def test_validate_host_alias_rejects_invalid(bad_host):
    from control.bin import firerpa_mcp

    with pytest.raises(ValueError):
        firerpa_mcp._resolve_host(bad_host)
    with pytest.raises(ValueError):
        firerpa_mcp._connect(bad_host)


def test_validate_host_alias_accepts_max_len():
    from control.bin import firerpa_mcp

    alias = "a" * 128
    assert firerpa_mcp._validate_host_alias(alias) == alias


def test_sanitize_error_strips_ansi_controls_certs_and_url_creds():
    from control.bin import firerpa_mcp

    raw = (
        "fail \x1b[31mred\x1b[0m \x1b[31 "
        "\x1b]0;title\x07 \x9d0;c1osc\x9c "
        "\x1bP+q544e\x1b\\ \x90dcs\x9c \x1b(B\x1b\x85\u202e\u200b\ud800\u2028\u2029\n"
        "url1=https://user:p/a/s@example.com/api "
        "url2=https://user:pass@example.com/@alice/post "
        "url3=https://example.com/@bob/post "
        "url4=https://example.com:8443/@carol/post "
        "url5=https://tok@example.com/x "
        "url6=https://user:end/@example.com/y "
        "Authorization: Bearer topsecret123 "
        "token=myexacttok "
        "-----BEGIN CERTIFICATE-----\nMIIBFAKECERTDATA\n-----END CERTIFICATE-----"
    )
    cleaned = firerpa_mcp._sanitize_error(raw, secrets=("myexacttok",))
    for forbidden in (
        "\x1b",
        "\x9d",
        "\x90",
        "\x9c",
        "\x85",
        "\u202e",
        "\u200b",
        "\ud800",
        "\u2028",
        "\u2029",
        "\n",
        "title",
        "c1osc",
        "dcs",
        "p/a/s",
        "user:pass",
        "tok@example",
        "user:end/",
        "topsecret123",
        "myexacttok",
        "MIIBFAKECERTDATA",
    ):
        assert forbidden not in cleaned
    assert "https://***@example.com/api" in cleaned
    assert "https://***@example.com/@alice/post" in cleaned
    assert "https://example.com/@bob/post" in cleaned
    assert "https://example.com:8443/@carol/post" in cleaned
    assert "https://***@example.com/x" in cleaned
    assert "https://***@example.com/y" in cleaned
    assert "Authorization: Bearer ***" in cleaned
    assert "[redacted cert/key]" in cleaned


def test_sanitize_error_truncates_after_redaction():
    from control.bin import firerpa_mcp

    msg = "x" * 505 + "supersecretvalue"
    cleaned = firerpa_mcp._sanitize_error(msg, secrets=("supersecretvalue",))
    assert cleaned == "x" * 505 + "***"
    assert "supersecret" not in cleaned

    long_msg = "x" * 505 + "supersecretvalue" + "y" * 20
    long_cleaned = firerpa_mcp._sanitize_error(long_msg, secrets=("supersecretvalue",))
    assert len(long_cleaned) == firerpa_mcp._MAX_ERROR_LEN
    assert "supersecret" not in long_cleaned
    assert long_cleaned.endswith("...")


def test_connect_hides_cert_path_and_pem_data():
    from control.bin import firerpa_mcp

    fleet = [FirerpaTarget(alias="s24", ip="100.64.1.2")]
    secret_path = "/opt/private/firerpa-secret.pem"
    with (
        mock.patch("control.bin.firerpa_mcp.get_fleet", return_value=fleet),
        mock.patch("control.bin.firerpa_mcp.certificate_path", side_effect=FileNotFoundError(secret_path)),
        mock.patch("control.bin.firerpa_mcp._log"),
    ):
        with pytest.raises(RuntimeError) as exc_info:
            firerpa_mcp._connect("s24")
    assert secret_path not in str(exc_info.value)

    with (
        mock.patch("control.bin.firerpa_mcp.get_fleet", return_value=fleet),
        mock.patch("control.bin.firerpa_mcp.certificate_path", return_value=secret_path),
        mock.patch(
            "control.bin.firerpa_mcp.Device",
            side_effect=RuntimeError(
                f"bad cert {secret_path} -----BEGIN PRIVATE KEY-----\nSECRETKEY\n-----END PRIVATE KEY-----"
            ),
        ),
    ):
        with pytest.raises(RuntimeError) as exc_info:
            firerpa_mcp._connect("s24")
    err_text = str(exc_info.value)
    assert secret_path not in err_text
    assert "SECRETKEY" not in err_text
    assert "[redacted cert/key]" in err_text


def test_list_fleet_and_device_status_sanitize():
    from control.bin import firerpa_mcp

    fleet = [FirerpaTarget(alias="s24\x1b[31m", ip="100.64.1.2\x00")]
    with mock.patch("control.bin.firerpa_mcp.get_fleet", return_value=fleet):
        assert firerpa_mcp.list_fleet() == [{"alias": "s24", "ip": "100.64.1.2"}]

    with mock.patch("control.bin.firerpa_mcp.get_fleet", side_effect=RuntimeError("Bearer secret123")):
        res = firerpa_mcp.list_fleet()
    assert res == [{"error": "Bearer ***"}]

    bad_res = firerpa_mcp.device_status("-bad;id")
    assert "error" in bad_res

    mock_device = mock.Mock()
    mock_device.server_info.return_value = mock.Mock(version="10.9\x1b[31m")
    with (
        mock.patch("control.bin.firerpa_mcp._connect", return_value=mock_device),
        mock.patch("control.bin.firerpa_heal.is_sshd_alive", return_value=True),
        mock.patch("control.bin.firerpa_heal.is_port_5555_alive", return_value=True),
        mock.patch("control.bin.firerpa_heal.is_bootloop_alive", return_value=True),
    ):
        assert firerpa_mcp.device_status("s24")["firerpa"] == "10.9"


@pytest.mark.asyncio
async def test_mutating_tools_validate_host_and_fail_closed_on_consent_error():
    from control.bin import firerpa_mcp

    mock_ctx = mock.Mock()
    for tool in (
        firerpa_mcp.heal_device,
        firerpa_mcp.restart_sshd,
        firerpa_mcp.restart_shizuku,
        firerpa_mcp.restart_bootloop,
    ):
        with (
            mock.patch("control.bin.firerpa_mcp._resolve_host", return_value=True),
            mock.patch("control.bin.firerpa_mcp.check_consent") as mock_consent,
        ):
            res = await tool("s24;rm", mock_ctx)
        assert "error" in res
        mock_consent.assert_not_called()

        with (
            mock.patch("control.bin.firerpa_mcp._resolve_host", return_value=True),
            mock.patch(
                "control.bin.firerpa_mcp.check_consent",
                side_effect=RuntimeError("Bearer secret999\x1b[31m"),
            ),
        ):
            res = await tool("s24", mock_ctx)
        assert res == {"error": "Bearer ***"}


@pytest.mark.asyncio
async def test_restart_shizuku_and_bootloop_proceed():
    from control.bin import firerpa_mcp

    mock_ctx = mock.Mock()
    mock_device = mock.Mock()
    with (
        mock.patch("control.bin.firerpa_mcp._resolve_host", return_value=True),
        mock.patch("control.bin.firerpa_mcp.check_consent", return_value=True),
        mock.patch("control.bin.firerpa_mcp._connect", return_value=mock_device),
        mock.patch("control.bin.firerpa_heal.restart_shizuku", return_value="repaired\x1b[31m"),
        mock.patch("control.bin.firerpa_heal.restart_bootloop", return_value="up"),
        mock.patch("control.bin.firerpa_mcp.HealSession") as mock_session,
    ):
        assert await firerpa_mcp.restart_shizuku("s24", mock_ctx) == {"status": "repaired"}
        assert await firerpa_mcp.restart_bootloop("s24", mock_ctx) == {"status": "up"}
        assert mock_session.return_value.close.call_count == 2


@pytest.mark.parametrize("bad_port", ["0", "08000", "65536", "-1", "8_000", "+8000", "abc", "\u0661\u0662", "9" * 5000])
def test_main_rejects_invalid_port(bad_port):
    from control.bin import firerpa_mcp

    assert firerpa_mcp.main(["--port", bad_port]) == 2


def test_parse_port_raises_argument_type_error_on_huge_and_leading_zero():
    import argparse

    from control.bin import firerpa_mcp

    for bad_raw in ("0", "08000", "9" * 5000, "\u0661\u0662", "65536"):
        with pytest.raises(argparse.ArgumentTypeError):
            firerpa_mcp._parse_port(bad_raw)
    assert firerpa_mcp._parse_port("8000") == 8000


@pytest.mark.parametrize("bad_port", [True, False, 0, 65536, 80.5, "8000", _IntSub(8000)])
def test_validate_port_rejects_non_int_and_bool(bad_port):
    from control.bin import firerpa_mcp

    with pytest.raises(ValueError):
        firerpa_mcp._validate_port(bad_port)


@pytest.mark.parametrize("bad_host", ["-bad", "bad;host", "999.999.999.999", "fe80::1%eth0", "a" * 129, "a b"])
def test_main_rejects_invalid_host(bad_host):
    from control.bin import firerpa_mcp

    with mock.patch("control.bin.firerpa_mcp._log"):
        assert firerpa_mcp.main(["--host", bad_host]) == 2


def test_main_keyboard_interrupt_and_http_ipv6_brackets():
    from control.bin import firerpa_mcp

    with mock.patch.object(firerpa_mcp.mcp, "run", side_effect=KeyboardInterrupt):
        assert firerpa_mcp.main(["--transport", "stdio"]) == 130

    fake_app = mock.Mock()
    with (
        mock.patch("control.bin.firerpa_mcp.get_bearer_token", return_value="valid_tok"),
        mock.patch.object(firerpa_mcp.mcp, "streamable_http_app", return_value=fake_app) as mock_app,
        mock.patch("control.bin.firerpa_mcp.uvicorn.run") as mock_uvicorn,
    ):
        rc = firerpa_mcp.main(["--transport", "streamable-http", "--host", "::1", "--port", "9000"])
    assert rc == 0
    ts = mock_app.call_args.kwargs["transport_security"]
    assert ts.allowed_hosts == ["[::1]", "[::1]:9000"]
    assert ts.allowed_origins == ["http://[::1]:9000"]
    fake_app.add_middleware.assert_called_once_with(firerpa_mcp.TokenAuthMiddleware, token="valid_tok")
    mock_uvicorn.assert_called_once_with(fake_app, host="::1", port=9000)


def test_main_http_invalid_token_returns_78_without_leaking():
    from control.bin import firerpa_mcp

    with (
        mock.patch("control.bin.firerpa_mcp.get_bearer_token", return_value="bad token secret123"),
        mock.patch("control.bin.firerpa_mcp._log") as mock_log,
    ):
        rc = firerpa_mcp.main(["--transport", "streamable-http"])
    assert rc == 78
    assert "secret123" not in mock_log.call_args.args[1]


def test_host_regexes_use_strict_string_anchors():
    from control.bin import firerpa_mcp

    assert firerpa_mcp._HOST_ALIAS_RE.match("a\n") is None
    assert firerpa_mcp._BIND_HOSTNAME_RE.match("a\n") is None
    assert firerpa_mcp._HOST_ALIAS_RE.match("s24-ok") is not None
    assert firerpa_mcp._BIND_HOSTNAME_RE.match("host.example.com") is not None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("\x1b7", ""),
        ("\x1b !b", ""),
        ("\x1b[31 \x1b]0;title\x07ok", "ok"),
        ("\x1b/def", "/def"),
        ("\x1b[123", ""),
        ("\x9b123", ""),
        ("\x1b 0b", "b"),
        ("abc\x1b", "abc"),
    ],
)
def test_strip_ansi_handles_fragment_edge_cases(raw, expected):
    from control.bin import firerpa_mcp

    assert firerpa_mcp._strip_ansi_and_controls(raw) == expected


def test_sanitize_error_url_and_query_edge_cases():
    from control.bin import firerpa_mcp

    scheme = "https" + "://"
    # Build synthetic credential URLs dynamically using RFC 2606 domains only.
    cases = [
        (scheme + "u:p@s/w" + "@" + "evil.test/x", scheme + "***@evil.test/x", ("p@s/w", "u:p")),
        (scheme + "u:p@s.com/w" + "@" + "example.com/x", scheme + "***@example.com/x", ("p@s.com/w", "s.com/w")),
        (
            scheme + "alice.smith:1234/" + "@" + "example.com/path",
            scheme + "***@example.com/path",
            ("alice.smith:1234",),
        ),
        (scheme + "alice:080/" + "@" + "example.com/path", scheme + "***@example.com/path", ("alice:080",)),
        (scheme + "alice/secret" + "@" + "example.com/x", scheme + "***@example.com/x", ("alice/secret",)),
        (
            scheme + "u:p" + "@" + "a.test/x," + scheme + "u:p" + "@" + "b.test/y",
            scheme + "***@a.test/x," + scheme + "***@b.test/y",
            ("u:p",),
        ),
        (
            scheme + "example.com/ok," + scheme + "u:p" + "@" + "b.test/y",
            scheme + "example.com/ok," + scheme + "***@b.test/y",
            ("u:p",),
        ),
        (
            scheme + "example.com/ok;" + scheme + "u:p" + "@" + "b.test/y",
            scheme + "example.com/ok;" + scheme + "***@b.test/y",
            ("u:p",),
        ),
        (
            "proxy/" + scheme + "u:p/w" + "@" + "example.com/x",
            "proxy/" + scheme + "***@example.com/x",
            ("u:p/w",),
        ),
        (
            scheme + "outer:pw" + "@" + "example.com/go_" + scheme + "inner:pw2" + "@" + "example.test/x",
            scheme + "***@example.com/go_" + scheme + "***@example.test/x",
            ("outer:pw", "inner:pw2"),
        ),
        (scheme + "example.com/x?access_token=SECRET_A", scheme + "example.com/x?access_token=***", ("SECRET_A",)),
        (scheme + "example.com/x?token=SECRET_B", scheme + "example.com/x?token=***", ("SECRET_B",)),
        (scheme + "example.com/x?access%5Ftoken=SECRET_C", scheme + "example.com/x?access%5Ftoken=***", ("SECRET_C",)),
        (
            scheme + "example.com/x?access%255Ftoken=SECRET_D",
            scheme + "example.com/x?access%255Ftoken=***",
            ("SECRET_D",),
        ),
        (
            scheme + "example.com/x?a=1&api-key=SECRET_E#frag",
            scheme + "example.com/x?a=1&api-key=***#frag",
            ("SECRET_E",),
        ),
        (scheme + "[::1]:8080/@alice/repo", scheme + "[::1]:8080/@alice/repo", ()),
        (scheme + "intranet:8080/@alice/repo", scheme + "intranet:8080/@alice/repo", ()),
        (scheme + "example.com/v1/@alice/post", scheme + "example.com/v1/@alice/post", ()),
        (scheme + "example.com/x?token=", scheme + "example.com/x?token=", ()),
    ]
    for raw, expected, forbidden_parts in cases:
        cleaned = firerpa_mcp._sanitize_error(raw)
        assert cleaned == expected, f"raw={raw!r} got={cleaned!r} expected={expected!r}"
        for part in forbidden_parts:
            assert part not in cleaned


def test_sanitize_error_auth_header_single_and_multi_token():
    from control.bin import firerpa_mcp

    assert firerpa_mcp._sanitize_error("Authorization: single_secret") == "Authorization: ***"
    assert firerpa_mcp._sanitize_error("Authorization: single_secret;next") == "Authorization: ***;next"
    assert firerpa_mcp._sanitize_error("Authorization: Basic dXNlcjpwYXNz") == "Authorization: Basic ***"
    assert firerpa_mcp._sanitize_error("Authorization: Bearer topsecret") == "Authorization: Bearer ***"
    assert firerpa_mcp._sanitize_error("Authorization: Custom tok123") == "Authorization: *** ***"
    assert firerpa_mcp._sanitize_error("Authorization: s1 s2") == "Authorization: *** ***"


def test_sanitize_error_path_secrets_and_empty_path():
    from pathlib import Path

    from control.bin import firerpa_mcp

    secret_path = Path("/opt/private/device-cert.pem")
    msg = f"failed loading {secret_path}."
    cleaned = firerpa_mcp._sanitize_error(msg, secrets=(secret_path, Path(""), Path(".")))
    assert cleaned == "failed loading ***."
    assert str(secret_path) not in cleaned


def test_sanitize_error_linear_time_and_scan_truncation():
    import time

    from control.bin import firerpa_mcp

    payloads = [
        "a" * 50_000,
        "\x1b " * 25_000,
        "\x1b" + " " * 50_000,
        "\x1bP" * 25_000,
        "https://" + "/" * 30_000 + "@" + "a" * 10_000,
        "-----BEGIN " * 5_000,
    ]
    for payload in payloads:
        t0 = time.perf_counter()
        firerpa_mcp._sanitize_error(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"slow sanitize ({elapsed:.4f}s) for len={len(payload)}"

    huge_with_boundary_url = ("x" * 65_520) + " https://" + "alice:supersecret" + "@example.com/path"
    assert "supersecret" not in firerpa_mcp._sanitize_error(huge_with_boundary_url)

    ansi_prefix_url = ("\x1b[31m" * 13_104) + " https://" + "alice:supersecret" + "@example.com/path"
    assert "supersecret" not in firerpa_mcp._sanitize_error(ansi_prefix_url)

    huge_unslashed_url = "https://" + "alice:supersecret" + ("a" * 70_000)
    assert "supersecret" not in firerpa_mcp._sanitize_error(huge_unslashed_url)


def test_sanitize_result_value_recursive_cycle_and_depth_guard():
    from control.bin import firerpa_mcp

    shared = ["ok\x1b[31m", 42, True, None]
    nested = {
        "key\x1b[31m": ("Bearer s3cr3t", {"url": "https://" + "u:p" + "@example.com/a?token=TOK"}),
        "shared1": shared,
        "shared2": shared,
    }
    cleaned = firerpa_mcp._sanitize_result_value(nested)
    assert cleaned == {
        "key": ("Bearer ***", {"url": "https://***@example.com/a?token=***"}),
        "shared1": ["ok", 42, True, None],
        "shared2": ["ok", 42, True, None],
    }
    assert isinstance(cleaned["key"], tuple)

    cyc: list[object] = ["ok\x1b[31m"]
    cyc.append(cyc)
    assert firerpa_mcp._sanitize_result_value(cyc) == ["ok", "[cycle]"]

    deep: object = "leaf\x1b[31m"
    for _ in range(40):
        deep = [deep]
    res_deep = firerpa_mcp._sanitize_result_value(deep)
    cur = res_deep
    for _ in range(firerpa_mcp._MAX_RESULT_DEPTH):
        assert isinstance(cur, list)
        cur = cur[0]
    assert cur == "[truncated]"
