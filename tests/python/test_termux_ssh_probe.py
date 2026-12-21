"""Security hardening, validation, fail-closed probe guards, and O(N) sanitizer tests for termux_ssh_probe."""

from __future__ import annotations

import json
import math
import time
from typing import Any

import pytest

from ansible_collections.stayturgid.termux.plugins.module_utils.ssh_probe import ProbeError
from ansible_collections.stayturgid.termux.plugins.modules import termux_ssh_probe as mod


def _join(*parts: str) -> str:
    """Assemble synthetic secrets, URIs, headers, and markers at runtime."""
    return "".join(parts)


def _run_module(
    mocker: Any,
    args: dict[str, Any],
    probe_side_effect: Any = None,
    params_override: Any = None,
    raise_on_fail: bool = True,
) -> tuple[int | None, dict[str, Any], list[tuple[Any, ...]]]:
    """Run termux_ssh_probe.main() with mocked AnsibleModule hooks and probe()."""
    stdin = json.dumps({"ANSIBLE_MODULE_ARGS": args})
    mocker.patch("ansible.module_utils.basic._ANSIBLE_ARGS", stdin.encode("utf-8"))
    mocker.patch("ansible.module_utils.basic._ANSIBLE_PROFILE", "legacy", create=True)

    captured: dict[str, Any] = {}
    calls: list[tuple[Any, ...]] = []
    exit_code: int | None = None

    def fake_probe(host: Any, port: Any, timeout: Any, retries: Any, delay: Any) -> Any:
        calls.append((host, port, timeout, retries, delay))
        if probe_side_effect is not None:
            return probe_side_effect(host, port, timeout, retries, delay)
        return ("SSH-2.0-OpenSSH_10.6", 1)

    def fake_exit(self: Any, **kw: Any) -> None:
        nonlocal exit_code
        captured.clear()
        captured.update(kw, failed=False)
        exit_code = 0
        raise SystemExit(0)

    def fake_fail(self: Any, **kw: Any) -> None:
        nonlocal exit_code
        captured.clear()
        captured.update(kw, failed=True)
        exit_code = 1
        if raise_on_fail:
            raise SystemExit(1)

    mocker.patch.object(mod, "probe", fake_probe)
    if params_override is not None:
        orig_init = mod.AnsibleModule.__init__

        def patched_init(self: Any, *a: Any, **kw: Any) -> None:
            orig_init(self, *a, **kw)
            self.params = params_override

        mocker.patch.object(mod.AnsibleModule, "__init__", patched_init)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.exit_json", fake_exit)
    mocker.patch("ansible.module_utils.basic.AnsibleModule.fail_json", fake_fail)

    try:
        mod.main()
    except SystemExit as exc:
        if isinstance(exc.code, int):
            exit_code = exc.code
    return exit_code, captured, calls


def test_defaults_and_valid_probe_contract(mocker: Any) -> None:
    rc, out, calls = _run_module(mocker, {"host": "m11"})
    assert rc == 0
    assert out == {"changed": False, "failed": False, "banner": "SSH-2.0-OpenSSH_10.6", "attempts": 1}
    assert calls == [("m11", 8022, 8.0, 1, 3.0)]


def test_check_mode_runs_read_only_probe(mocker: Any) -> None:
    rc, out, calls = _run_module(
        mocker,
        {
            "host": "phone-1.local",
            "port": 2222,
            "timeout": 2.5,
            "retries": 3,
            "delay": 0.5,
            "_ansible_check_mode": True,
        },
        probe_side_effect=lambda *_a: ("SSH-2.0-OpenSSH_10.6", 2),
    )
    assert rc == 0
    assert out["changed"] is False
    assert out["banner"] == "SSH-2.0-OpenSSH_10.6"
    assert out["attempts"] == 2
    assert calls == [("phone-1.local", 2222, 2.5, 3, 0.5)]


@pytest.mark.parametrize(
    "valid_host",
    [
        "m11",
        "localhost",
        "handset-01.example.com",
        "handset-01.example.com.",
        "127.0.0.1",
        "192.168.1.50",
        "::1",
        "fe80::1%wlan0",
    ],
)
def test_valid_hosts_accepted(mocker: Any, valid_host: str) -> None:
    rc, out, calls = _run_module(mocker, {"host": valid_host})
    assert rc == 0
    assert out["failed"] is False
    assert calls[0][0] == valid_host


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        " ",
        " m11",
        "m11 ",
        "-oProxyCommand=id",
        "--help",
        "m11\x00evil",
        "m11\n8022",
        "m11\x1b[31m",
        "m11\u202eevil",
        "m11\u200bevil",
        _join("ht", "tp://", "example.com"),
        _join("alice", ":", "s3cr3t", "@", "example.com"),
        "example.com/path",
        "example.com:8022",
        "[::1]",
        "fe80::1%",
        "fe80::1%bad/zone",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.0.0.256",
        "a" * 254,
        "a" * 64 + ".example.com",
        "-bad.example.com",
        "bad-.example.com",
        "bad..example.com",
        ".",
        "host_name",
        "host%2f",
    ],
)
def test_invalid_hosts_rejected_without_calling_probe(mocker: Any, bad_host: str) -> None:
    rc, out, calls = _run_module(mocker, {"host": bad_host})
    assert rc == 1
    assert out["failed"] is True
    assert out.get("changed", False) is False
    assert calls == []


def test_host_validation_error_never_echoes_secret(mocker: Any) -> None:
    secret = _join("tok_", "Sup3rS3cr3tVal99")
    bad_host = _join("ht", "tps://", "user", ":", secret, "@", "example.com")
    rc, out, calls = _run_module(mocker, {"host": bad_host})
    assert rc == 1
    assert secret not in out["msg"]
    assert calls == []


@pytest.mark.parametrize(
    "bad_params",
    [
        {"host": "m11", "port": 0},
        {"host": "m11", "port": -1},
        {"host": "m11", "port": 65536},
        {"host": "m11", "port": True},
        {"host": "m11", "port": "8022"},
        {"host": "m11", "timeout": 0.0},
        {"host": "m11", "timeout": -1.0},
        {"host": "m11", "timeout": math.nan},
        {"host": "m11", "timeout": math.inf},
        {"host": "m11", "timeout": 301.0},
        {"host": "m11", "timeout": True},
        {"host": "m11", "retries": 0},
        {"host": "m11", "retries": -2},
        {"host": "m11", "retries": 101},
        {"host": "m11", "retries": True},
        {"host": "m11", "retries": 2.5},
        {"host": "m11", "delay": -0.1},
        {"host": "m11", "delay": math.nan},
        {"host": "m11", "delay": math.inf},
        {"host": "m11", "delay": 301.0},
        {"host": "m11", "delay": False},
        {"host": "m11", "timeout": 300.0, "retries": 10, "delay": 0.0},
        {"host": 123, "port": 8022, "timeout": 8.0, "retries": 1, "delay": 3.0},
        "not-a-dict",
    ],
)
def test_invalid_parameter_types_and_bounds_fail_closed(mocker: Any, bad_params: Any) -> None:
    rc, out, calls = _run_module(mocker, {"host": "m11"}, params_override=bad_params)
    assert rc == 1
    assert out["failed"] is True
    assert out["changed"] is False
    assert calls == []


def test_delay_zero_is_valid(mocker: Any) -> None:
    rc, out, calls = _run_module(mocker, {"host": "m11", "retries": 2, "delay": 0.0})
    assert rc == 0
    assert out["failed"] is False
    assert calls == [("m11", 8022, 8.0, 2, 0.0)]


@pytest.mark.parametrize(
    "exc_cls",
    [ProbeError, OSError, ValueError, TypeError, OverflowError],
)
def test_probe_exceptions_fail_closed_and_sanitize_and_return(mocker: Any, exc_cls: type[Exception]) -> None:
    secret = _join("Z9x_", "Pr0b3S3cr3t8877")
    raw_msg = _join(
        "\x1b[31mprobe err ",
        "Bear",
        "er ",
        secret,
        "\x9b0m",
    )

    def boom(*_a: Any) -> Any:
        raise exc_cls(raw_msg)

    rc, out, _calls = _run_module(mocker, {"host": "m11"}, probe_side_effect=boom, raise_on_fail=False)
    assert rc == 1
    assert out["failed"] is True
    assert out["changed"] is False
    assert secret not in out["msg"]
    assert "\x1b" not in out["msg"]
    assert "\x9b" not in out["msg"]


def test_probe_exception_with_broken_str_fails_closed(mocker: Any) -> None:
    class BrokenErr(OSError):
        def __str__(self) -> str:
            raise RuntimeError("boom")

    def boom(*_a: Any) -> Any:
        raise BrokenErr("ignored")

    rc, out, _calls = _run_module(mocker, {"host": "m11"}, probe_side_effect=boom)
    assert rc == 1
    assert out["msg"] == "BrokenErr"


@pytest.mark.parametrize(
    "bad_outcome",
    [
        "SSH-2.0-OpenSSH_10.6",
        ("SSH-2.0-OpenSSH_10.6",),
        ("SSH-2.0-OpenSSH_10.6", 1, "extra"),
        (b"SSH-2.0-OpenSSH_10.6", 1),
        ("SSH-2.0-OpenSSH_10.6", True),
        ("SSH-2.0-OpenSSH_10.6", 0),
        ("SSH-2.0-OpenSSH_10.6", 5),
        ("SSH-2.0-OpenSSH_10.6", "1"),
    ],
)
def test_invalid_probe_result_shape_fails_closed(mocker: Any, bad_outcome: Any) -> None:
    rc, out, _calls = _run_module(
        mocker,
        {"host": "m11", "retries": 3},
        probe_side_effect=lambda *_a: bad_outcome,
        raise_on_fail=False,
    )
    assert rc == 1
    assert out["failed"] is True
    assert out["changed"] is False


def test_banner_is_sanitized_and_bounded(mocker: Any) -> None:
    secret = _join("S3cr3t", "Bann3r", "9988")
    raw_banner = _join("SSH-2.0-\x1b[2J\x9d0;title\x9c", "Bear", "er ", secret, "x" * 300)
    rc, out, _calls = _run_module(
        mocker,
        {"host": "m11"},
        probe_side_effect=lambda *_a: (raw_banner, 1),
    )
    assert rc == 0
    assert secret not in out["banner"]
    assert "\x1b" not in out["banner"]
    assert "\x9d" not in out["banner"]
    assert len(out["banner"]) <= 255


def test_sanitizer_strips_7bit_and_8bit_ansi_and_controls() -> None:
    secret = _join("C1S3cr", "3tTok", "77")
    sample = _join(
        "\x1b[31mBe",
        "\x1b[0marer ",
        secret,
        "\n\x9d0;osc-title\x9c",
        "to\u200bken=",
        secret,
        "\r\n\x9b1;32mok\x9b0m\x07\x00\u202e",
        "\n\x1b]0;unterminated\n",
        "pas",
        "sword=",
        secret,
    )
    cleaned = mod._sanitize_diagnostic(sample)
    assert secret not in cleaned
    for ctrl in ("\x1b", "\x9b", "\x9d", "\x9c", "\x07", "\x00", "\u200b", "\u202e", "\r"):
        assert ctrl not in cleaned
    assert "ok" in cleaned
    assert mod._sanitize_diagnostic(cleaned) == cleaned


def test_sanitizer_redacts_pem_openssh_and_ppk() -> None:
    pem_body = _join("MIIEowIBAAKCAQEA", "0123456789ABCDEF", "secretbodydata")
    pem = _join(
        "-----",
        "BE",
        "GIN RSA ",
        "PRIV",
        "ATE ",
        "K",
        "EY-----\n",
        pem_body,
        "\n-----",
        "EN",
        "D RSA ",
        "PRIV",
        "ATE ",
        "K",
        "EY-----\nafter",
    )
    cleaned_pem = mod._sanitize_diagnostic(pem)
    assert pem_body not in cleaned_pem
    assert "after" in cleaned_pem
    assert mod._sanitize_diagnostic(cleaned_pem) == cleaned_pem

    openssh_body = _join("b3BlbnNzaC1rZXktdjE", "AAAA", "secretkeybody")
    openssh_esc = _join(
        "-----",
        "BE",
        "GIN OPEN",
        "SSH ",
        "PRIV",
        "ATE ",
        "K",
        "EY-----\\n",
        openssh_body,
        "\\n-----",
        "EN",
        "D OPEN",
        "SSH ",
        "PRIV",
        "ATE ",
        "K",
        "EY----- tail",
    )
    cleaned_ossh = mod._sanitize_diagnostic(openssh_esc)
    assert openssh_body not in cleaned_ossh
    assert "tail" in cleaned_ossh
    assert mod._sanitize_diagnostic(cleaned_ossh) == cleaned_ossh

    ppk_body = _join("Ppk", "Sample", "Body", "1234", "5678")
    ppk_mac = _join("dead", "beef", "0123", "4567", "89ab", "cdef")
    ppk = _join(
        "PuTTY",
        "-User-",
        "Key-File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Comment: dev\n",
        "Public-Lines: 1\n",
        "AAAAC3NzaC1lZDI1NTE5\n",
        "Private",
        "-Lines: 1\n",
        ppk_body,
        "\n",
        "Private",
        "-MAC: ",
        ppk_mac,
        "\nnext",
    )
    cleaned_ppk = mod._sanitize_diagnostic(ppk)
    assert ppk_body not in cleaned_ppk
    assert ppk_mac not in cleaned_ppk
    assert "next" in cleaned_ppk
    assert mod._sanitize_diagnostic(cleaned_ppk) == cleaned_ppk

    pgp_sec = _join("PgpPrivBody", "0123456789!")
    pgp = _join(
        "-----",
        "BE",
        "GIN PGP ",
        "PRIV",
        "ATE ",
        "K",
        "EY BLOCK-----\nVersion: 1\n\n",
        pgp_sec,
        "\n=abcd\n-----",
        "EN",
        "D PGP ",
        "PRIV",
        "ATE ",
        "K",
        "EY BLOCK-----",
    )
    assert pgp_sec not in mod._sanitize_diagnostic(pgp)
    assert mod._sanitize_diagnostic(mod._sanitize_diagnostic(pgp)) == mod._sanitize_diagnostic(pgp)

    ec_sec = _join("EcPrivUnclosed", "01234567!")
    ec = _join("-----", "BE", "GIN EC ", "PRIV", "ATE ", "K", "EY-----\n", ec_sec, "\nnext")
    cleaned_ec = mod._sanitize_diagnostic(ec)
    assert ec_sec not in cleaned_ec and "next" in cleaned_ec

    trunc_ppk = _join("Private", "-Lines: 1\n", ppk_body, "!\n", "Private", "-MAC: ", ppk_mac)
    cleaned_trunc = mod._sanitize_diagnostic(trunc_ppk)
    assert ppk_body not in cleaned_trunc and ppk_mac not in cleaned_trunc


def test_sanitizer_redacts_uri_userinfo_encoded_and_tricky_forms() -> None:
    sec = _join("PwS3cr", "3tUri", "42")
    cases = [
        _join("ht", "tps://", "alice", ":", sec, "@", "example.com/api"),
        _join("ht", "tps:///", "alice", ":", sec, "@", "example.com/api"),
        _join("ht", "tps://", "alice", ":", sec, "@/path"),
        _join("ht", "tps://", "alice", ":///", "@", "example.com/api"),
        _join("ht", "tps://", "alice", ":", "a/b/", sec, "@", "example.com/api"),
        _join("ht", "tps://", "[REDACTED] ", sec, "@", "example.com/api"),
        _join("ht", "tps%3A%2F%2F", "alice%3A", sec, "%40", "example.com%2Fapi"),
        _join("ht", "tps%253A%252F%252F", "alice%253A", sec, "%2540", "example.com%252Fapi"),
        _join("admin", ":", sec, "@", "db.internal:5432"),
        _join("redirect=", "ht", "tps%3A%2F%2F", "u%3A", sec, "%40", "h%2Fcb%3F", "tok", "en%3D", sec),
        _join("url=", "ht", "tps%253A%252F%252F", "h%252Fcb%253F", "api_", "key%253D", sec),
        _join("href=", "ht", "tps://", "example.com/cb?", "client_", "secret=", sec, "&ok=1"),
    ]
    for raw in cases:
        cleaned = mod._sanitize_diagnostic(raw)
        assert sec not in cleaned, f"leaked in: {raw!r} -> {cleaned!r}"
        assert mod._sanitize_diagnostic(cleaned) == cleaned, f"non-idempotent: {cleaned!r}"


def test_sanitizer_redacts_auth_headers_digest_cli_smuggled_webhooks_and_prefixes() -> None:
    sec = _join("Smuggl3d", "S3cr3t", "991")
    gh_tok = _join("gh", "p_", "AbCdEfGhIjKlMnOpQr")
    aws_key = _join("AK", "IA", "0123456789ABCDEF")
    aws_agpa = _join("AG", "PA", "0123456789ABCDEF")
    sk_tok = _join("sk-", "proj-", "AbCdEfGhIjKlMnOp")
    jwt = _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTYifQ.sigvalue123")
    slack_wh = _join("ht", "tps://", "hooks", ".slack", ".com", "/services/T00/B00/", sec)
    discord_wh = _join("ht", "tps://", "discord", ".com", "/api/", "web", "hooks/12345/", sec)
    tg_wh = _join("ht", "tps://", "api", ".tele", "gram", ".org", "/bot123456:", sec)

    cases = [
        _join("Author", "ization: ", "Dig", "est ", 'username="u", realm="r", nonce="n", response="', sec, '"'),
        _join("Author", "ization: ", "Bear", "er ", sec),
        _join("Author", "ization: ", "Ba", "sic ", sec),
        _join("Bear", "er [[REDACTED]] ", sec),
        _join("Bear", "er [REDACTED] ", sec),
        _join("X-", "API-", "Key ", sec),
        _join("X-", "Auth-", "Token ", sec),
        _join("to", "ken= [REDACTED] ", sec),
        _join("// [REDACTED] ", sec),
        _join("to", "ken=//[REDACTED] ", sec),
        _join("--", "to", "ken=", sec),
        _join("--", "pass", "word ", sec),
        _join("--", "to", "ken= [REDACTED] ", sec),
        _join("-u admin:", sec),
        slack_wh,
        discord_wh,
        tg_wh,
        gh_tok,
        aws_key,
        aws_agpa,
        sk_tok,
        jwt,
    ]
    for raw in cases:
        cleaned = mod._sanitize_diagnostic(raw)
        assert sec not in cleaned or raw in (gh_tok, aws_key, aws_agpa, sk_tok, jwt), f"leaked {raw!r} -> {cleaned!r}"
        if raw in (gh_tok, aws_key, aws_agpa, sk_tok, jwt):
            assert raw not in cleaned, f"prefix token leaked: {raw!r} -> {cleaned!r}"
        assert mod._sanitize_diagnostic(cleaned) == cleaned, f"non-idempotent: {cleaned!r}"

    digest_raw = _join("Author", "ization: ", "Dig", "est ", 'username="u", realm="r", nonce="n", response="', sec, '"')
    assert mod._sanitize_diagnostic(digest_raw) == _join("Author", "ization: ", "Dig", "est [REDACTED]")
    bearer_raw = _join("Author", "ization: ", "Bear", "er ", sec)
    assert mod._sanitize_diagnostic(bearer_raw) == _join("Author", "ization: ", "Bear", "er [REDACTED]")


def test_sanitizer_preserves_benign_diagnostics_urls_and_flags() -> None:
    benign = [
        "SSH-2.0-OpenSSH_10.6",
        "kex_exchange_identification: connection reset or closed before the ssh banner on m11:8022 (after 5 attempts)",
        "cannot connect to 192.168.1.50:8022: [Errno 111] Connection refused",
        _join("see ", "ht", "tps://", "example.com/docs/v2?page=1&sort=asc and contact alice@example.com"),
        _join("ht", "tps://", "example.com:8080/@alice/post"),
        _join("file", ":///", "etc/hosts"),
        _join("mailto:", "alice@example.com"),
        "git@github.com:org/repo.git",
        _join("ssh ", "-p 8022 ", "-u root ", "m11"),
        "basic connectivity check passed; invalid token value ignored; digest mismatch on sha256",
        _join("redirect=", "ht", "tps://", "example.com/ok?host=m11&port=8022"),
        "exit code: 1",
    ]
    for line in benign:
        cleaned = mod._sanitize_diagnostic(line)
        assert cleaned == line, f"altered benign text: {line!r} -> {cleaned!r}"
        assert mod._sanitize_diagnostic(cleaned) == cleaned


def test_sanitizer_linear_timing_on_adversarial_inputs() -> None:
    probes: list[tuple[str, str]] = [
        ("https_repeat", _join("ht", "tps://a") * 15000),
        ("https_ats_sp", _join("ht", "tps://") + "a@ " * 5333),
        ("kv_repeat", _join("to", "ken=a&") * 15000),
        ("eq_dbl_open", _join("to", "ken=") + "[[" * 50000),
        ("tok_lbrack", _join("to", "ken=") + "[" * 100000),
        ("colon_dbl_open", _join("to", "ken:") + "[[" * 50000),
        ("json_esc_rep", _join('{\\"a\\":', '\\"b\\"},') * 4166),
        ("ansi_repeat", "\x1b[" * 50000),
        ("osc_unterminated", "\x1b]" + "a" * 100000),
        ("colon_at_repeat", "a:b@" * 20000),
        ("bearer_repeat", _join("Bear", "er ") * 20000),
        ("plain_large", "x" * 150000),
    ]
    for name, payload in probes:
        start = time.perf_counter()
        out = mod._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - start
        # Generous load-safe wall-clock ceiling still catches O(N^2) blowups (multi-second at 50k-150k).
        assert elapsed <= 0.50, f"{name} too slow: {elapsed:.4f}s"
        assert mod._sanitize_diagnostic(out) == out, f"{name} not idempotent"


def test_sanitizer_redacts_versioned_discord_webhooks() -> None:
    tok68 = _join("a" * 22, "B" * 22, "0" * 24)
    tok26 = _join("c" * 10, "D" * 10, "1" * 6)
    cases: dict[str, tuple[str, str]] = {
        "disc_unver_68": (_join("ht", "tps://", "discord", ".com", "/api/", "web", "hooks/123456/", tok68), tok68),
        "disc_v10_68": (_join("ht", "tps://", "discord", ".com", "/api/v10/", "web", "hooks/123456/", tok68), tok68),
        "disc_app_v10_68": (
            _join("ht", "tps://", "discord", "app.com", "/api/v10/", "web", "hooks/123456/", tok68),
            tok68,
        ),
        "disc_can_v10_68": (
            _join("ht", "tps://", "canary.", "discord", ".com", "/api/v10/", "web", "hooks/123456/", tok68),
            tok68,
        ),
        "disc_ptb_v9_26": (
            _join("ht", "tps://", "ptb.", "discord", ".com", "/api/v9/", "web", "hooks/123456/", tok26),
            tok26,
        ),
        "disc_v9_68": (_join("ht", "tps://", "discord", ".com", "/api/v9/", "web", "hooks/123456/", tok68), tok68),
        "disc_v10_pct": (
            _join("ht", "tps%3A%2F%2F", "discord", ".com%2Fapi%2Fv10%2F", "web", "hooks%2F123456%2F", tok26),
            tok26,
        ),
        "disc_v10_pct2": (
            _join(
                "ht",
                "tps%253A%252F%252F",
                "discord",
                ".com%252Fapi%252Fv10%252F",
                "web",
                "hooks%252F123456%252F",
                tok26,
            ),
            tok26,
        ),
        "disc_v10_esc": (
            _join("ht", "tps:\\/\\/", "discord", ".com\\/api\\/v10\\/", "web", "hooks\\/123456\\/", tok68),
            tok68,
        ),
        "disc_v10_query": (
            _join("ht", "tps://", "discord", ".com", "/api/v10/", "web", "hooks/123456/", tok68, "?wait=true"),
            tok68,
        ),
    }
    for name, (raw, secret) in cases.items():
        cleaned = mod._sanitize_diagnostic(raw)
        assert secret not in cleaned, f"{name} leaked: {cleaned!r}"
        assert mod._sanitize_diagnostic(cleaned) == cleaned, f"{name} not idempotent: {cleaned!r}"


def test_sanitizer_redacts_smuggling_nocolon_apikey_json_esc_and_digest_edge_cases() -> None:
    sec = _join("Smuggl3d", "S3cr3t", "2026")
    alpha_sec = _join("PureAlpha", "Secret", "Token")
    cases: dict[str, tuple[str, str]] = {
        "red_smug_at_slash": (_join("ht", "tps://", "[REDACTED]@/", sec, "@example.com/a"), sec),
        "red_smug_slash": (_join("ht", "tps://", "[REDACTED]/", sec, "@example.com/a"), sec),
        "red_smug_slash_bare": (_join("[REDACTED]/", sec, "@example.com/a"), sec),
        "red_smug_slash_proto": (_join("//[REDACTED]/", sec, "@example.com/a"), sec),
        "red_smug_pct_slash": (_join("ht", "tps://", "[REDACTED]%2F", sec, "@example.com/a"), sec),
        "red_smug_tok_sp": (_join("to", "ken=[REDACTED] ", sec), sec),
        "red_smug_tok_sp2": (_join("to", "ken=[REDACTED]  ", sec), sec),
        "red_smug_tok_glued": (_join("to", "ken=[REDACTED]", sec), sec),
        "red_smug_tok_sp_uri": (_join("ht", "tps://", "user:[REDACTED] ", sec, "@example.com/a"), sec),
        "red_smug_tok_sp_uri_sp": (_join("ht", "tps://", "user: [REDACTED] ", sec, "@example.com/a"), sec),
        "red_smug_tok_sp_query": (_join("ht", "tps://", "example.com/?", "to", "ken=[REDACTED] ", sec), sec),
        "dbl_slash_red_sp2": (_join("//  [REDACTED] ", sec), sec),
        "dbl_slash_red_no_lead_sp2": (_join("//[REDACTED]  ", sec), sec),
        "eq_dbl_bracket_red_red": (_join("to", "ken=[[REDACTED]] [REDACTED] ", sec), sec),
        "eq_dbl_bracket_red_glued": (_join("to", "ken=[[REDACTED]][REDACTED] ", sec), sec),
        "eq_red_red": (_join("to", "ken=[REDACTED][REDACTED] ", sec), sec),
        "eq_red_close2_sp": (_join("to", "ken=[REDACTED]] ", sec), sec),
        "dbl_slash_eq_red_sp": (_join("to", "ken=//=[REDACTED] ", sec), sec),
        "dbl_slash_eq_sp_red_sp": (_join("to", "ken=//= [REDACTED] ", sec), sec),
        "dbl_slash_eq_standalone": (_join("//= [REDACTED] ", sec), sec),
        "eq_dbl_slash_red_red_sp": (_join("to", "ken=//[REDACTED] [REDACTED] ", sec), sec),
        "at_slash_bare_uri": (_join("ht", "tps://", "@", "/", sec, "@example.com/a"), sec),
        "at_slash_bare_user_uri": (_join("ht", "tps://", "user", "@", "/", sec, "@example.com/a"), sec),
        "at_slash_bare_pct_uri": (_join("ht", "tps://", "@", "%2F", sec, "@example.com/a"), sec),
        "at_slash_bare_pct_full": (_join("ht", "tps%3A%2F%2F", "%40%2F", sec, "%40example.com%2Fa"), sec),
        "at_slash_bare_raw": (_join("user", "@", "/", sec, "@example.com/a"), sec),
        "at_slash_bare_raw_empty": (_join("@", "/", sec, "@example.com/a"), sec),
        "at_slash_bare_raw_red": (_join("[REDACTED]", "@", "/", sec, "@example.com/a"), sec),
        "at_slash_bare_raw_pct": (_join("user", "@", "%2F", sec, "%40example.com/a"), sec),
        "hdr_apikey_nocolon_lc": (_join("api", "key ", sec), sec),
        "hdr_apikey_nocolon_uc": (_join("API", "KEY ", sec), sec),
        "hdr_apikey_nocolon_alpha": (_join("api", "key ", alpha_sec), alpha_sec),
        "hdr_xapikey_nocolon": (_join("X-Api", "Key ", sec), sec),
        "hdr_xapi_red_sp": (_join("X-API-", "Key [REDACTED] ", sec), sec),
        "hdr_xapi_dbl_slash_eq": (_join("X-API-", "Key //=[REDACTED] ", sec), sec),
        "cli_tok_red_sp": (_join("--to", "ken=[REDACTED] ", sec), sec),
        "cli_tok_dbl_brack": (_join("--to", "ken=[[REDACTED]] [REDACTED] ", sec), sec),
        "json_esc_kv": (_join('{\\"to', 'ken\\": \\"', sec, '\\"}'), sec),
        "json_esc_kv_dbl": (_join('{\\\\"to', 'ken\\\\": \\\\"', sec, '\\\\"}'), sec),
        "json_esc_kv_single": (_join("{\\'to", "ken\\': \\'", sec, "\\'}"), sec),
        "json_esc_xapi": (_join('{\\"X-API-', 'Key\\": \\"', sec, '\\"}'), sec),
        "json_esc_auth": (_join('{\\"Author', 'ization\\": \\"', "Bear", "er ", sec, '\\"}'), sec),
        "json_esc_digest": (
            _join('{\\"Author', 'ization\\": \\"', "Dig", 'est response=\\\\\\"', sec, '\\\\\\"\\"}'),
            sec,
        ),
        "dbl_bracket_digest": (_join("Author", "ization: ", "Dig", 'est [[REDACTED]] response="', sec, '"'), sec),
        "digest_standalone_dbl": (_join("Dig", 'est [[REDACTED]] response="', sec, '"'), sec),
        "enc2_userinfo_lower": (_join("ht", "tps%253a%252f%252f", "user%253a", sec, "%2540example.com%252fa"), sec),
        "enc2_userinfo_upper": (_join("ht", "tps%253A%252F%252F", "user%253A", sec, "%2540example.com%252Fa"), sec),
        "slash_only_pw_bare": (_join("ht", "tps:///", sec, "@example.com/a"), sec),
    }
    for name, (raw, secret) in cases.items():
        cleaned = mod._sanitize_diagnostic(raw)
        assert secret not in cleaned, f"{name} leaked: {raw!r} -> {cleaned!r}"
        assert "]]" not in cleaned or "[[" in raw, f"{name} corrupted brackets: {cleaned!r}"
        assert mod._sanitize_diagnostic(cleaned) == cleaned, f"{name} not idempotent: {cleaned!r}"

    # Verify bracket corruption is specifically fixed on smuggled double-bracket and //= vectors.
    assert mod._sanitize_diagnostic(_join("to", "ken=[[REDACTED]] [REDACTED] ", sec)) == _join("to", "ken=[REDACTED]")
    assert mod._sanitize_diagnostic(_join("to", "ken=//=[REDACTED] ", sec)) == _join("to", "ken=[REDACTED]")
    assert mod._sanitize_diagnostic(_join("to", "ken=//[REDACTED] [REDACTED] ", sec)) == _join("to", "ken=[REDACTED]")


def test_sanitizer_strips_charset_alt_and_ris_and_preserves_prose_bearer_and_guards() -> None:
    assert mod._sanitize_diagnostic("ok\x1b)0end") == "okend"
    assert mod._sanitize_diagnostic("ok\x1b(0end") == "okend"
    assert mod._sanitize_diagnostic("ok\x1bcend") == "okend"
    assert mod._sanitize_diagnostic("ok\x1b#8end") == "okend"

    preserved = [
        "the bearer of good news arrived",
        "rate limit token budget exhausted",
        _join("[to", "ken=[REDACTED]]"),
        _join("to", "ken=[REDACTED] host=m11"),
        _join("to", "ken=[REDACTED] --verbose"),
        _join('{\\"Author', 'ization\\": \\"', "Bear", 'er [REDACTED]\\"}'),
    ]
    for line in preserved:
        assert mod._sanitize_diagnostic(line) == line


def test_format_diagnostic_never_splits_redacted_marker() -> None:
    sample = "abcde[REDACTED]xyz"
    for limit in range(0, len(sample) + 3):
        out = mod._format_diagnostic(sample, limit=limit)
        assert len(out) <= limit
        if "[REDACTED]" not in out:
            assert "[R" not in out and "ED]" not in out
    assert mod._format_diagnostic(sample, limit=10) == "abcde"
    assert mod._format_diagnostic(sample, limit=15) == "abcde[REDACTED]"
    assert mod._format_diagnostic("[REDACTED][REDACTED]", limit=15) == "[REDACTED]"
    assert mod._format_diagnostic("[REDACTED]tail", limit=5) == ""
    assert mod._format_diagnostic("abc", limit=0) == ""
