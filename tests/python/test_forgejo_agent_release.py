"""Tests for .forgejo/scripts/agent_release.py security hardening and release semantics."""

from __future__ import annotations

import ast
import email.message
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import ssl
import statistics
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".forgejo/scripts/agent_release.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("forgejo_agent_release", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ar = _load_module()


def _join(*parts: str) -> str:
    return "".join(parts)


def _valid_env() -> dict[str, str]:
    return {
        "GITHUB_SERVER_URL": "https://forgejo.example.org/",
        "GITHUB_REPOSITORY": "octo-org/stayturgid.app",
        "GITHUB_SHA": _join("01234567", "89abcdef", "01234567", "89abcdef", "01234567"),
        "GITHUB_RUN_NUMBER": "42",
        "FORGEJO_TOKEN": _join("fj", "test", "tok", "9876543210"),
    }


def _valid_config(**overrides: Any) -> Any:
    env = _valid_env()
    for key, val in overrides.items():
        if val is None:
            env.pop(key, None)
        else:
            env[key] = val
    return ar.load_config(env)


def _write_metadata(out_dir: pathlib.Path, **element_overrides: Any) -> dict[str, Any]:
    element: dict[str, Any] = {
        "versionName": "1.2.3",
        "versionCode": 123,
        "outputFile": "app-release-unsigned.apk",
    }
    element.update(element_overrides)
    payload = {"elements": [element]}
    (out_dir / "output-metadata.json").write_text(json.dumps(payload), encoding="utf-8")
    return payload


class _FakeResponse:
    def __init__(self, body: bytes | list[bytes], headers: dict[str, str] | None = None) -> None:
        self._chunks = [body] if isinstance(body, bytes) else list(body)
        self._pos = 0
        self.headers = headers or {}

    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._chunks):
            return b""
        chunk = self._chunks[self._pos]
        if size is not None and size >= 0 and len(chunk) > size:
            self._chunks[self._pos] = chunk[size:]
            return chunk[:size]
        self._pos += 1
        return chunk

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[urllib.request.Request, float | int | None]] = []

    def open(self, req: urllib.request.Request, timeout: float | int | None = None) -> Any:
        self.calls.append((req, timeout))
        return self._handler(req, timeout)


def test_script_parses_as_python_310() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT), feature_version=(3, 10))
    assert tree is not None
    assert _join("# ", "type: ignore") not in source
    assert _join("# ", "nosec") not in source
    assert _join("# ", "noqa") not in source


def test_import_without_env_does_not_fail() -> None:
    clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.util, pathlib, sys; "
                f"s = importlib.util.spec_from_file_location('m', {str(SCRIPT)!r}); "
                "m = importlib.util.module_from_spec(s); sys.modules['m'] = m; s.loader.exec_module(m); "
                "print(m.PREFIX)"
            ),
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "agent-ci-"


# ---------------------------------------------------------------------------
# Environment and input validation
# ---------------------------------------------------------------------------


def test_load_config_valid_and_defaults() -> None:
    cfg = _valid_config()
    assert cfg.server == "https://forgejo.example.org"
    assert cfg.origin == ("https", "forgejo.example.org", 443)
    assert cfg.repo == "octo-org/stayturgid.app"
    assert cfg.run_number == "42"
    assert cfg.keep_releases == 10
    assert cfg.api == "https://forgejo.example.org/api/v1/repos/octo-org/stayturgid.app"

    cfg_custom = _valid_config(
        GITHUB_SERVER_URL="https://Forgejo.Example.ORG:8443/git/",
        GITHUB_SHA=_join("a" * 32, "b" * 32),
        AGENT_KEEP_RELEASES="25",
    )
    assert cfg_custom.server == "https://forgejo.example.org:8443/git"
    assert cfg_custom.origin == ("https", "forgejo.example.org", 8443)
    assert cfg_custom.keep_releases == 25


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://forgejo.example.org",
        "file:///etc/passwd",
        "ftp://forgejo.example.org",
        "https://",
        _join("https://", "u", ":", "pw", "@forgejo.example.org"),
        "https://user@forgejo.example.org",
        "https://forgejo.example%2eorg",
        "https://forgejo.example.org?a=1",
        "https://forgejo.example.org#frag",
        "https://forgejo.example.org:0",
        "https://forgejo.example.org:70000",
        "https://forgejo.example.org/a/../b",
        "https://forgejo.example.org/a//b",
        "https://forgejo.example.org/a;b",
        "https://forgejo.example.org/a%2fb",
        "https://forgejo.example.org\\evil",
        "https://forgejo.example.org\r\nX-Evil: 1",
        "https://forgejo.example.org\u202e",
        "https://forgejo.example.org\u200b",
        "https://forgejo.example.org\u2028",
        "https://forgejo.example.org\u2029",
        "https://forgejo.example.org " + "a",
        "https://" + ("a" * 2050) + ".example.org",
    ],
)
def test_validate_server_url_rejects_bad_inputs(bad_url: str) -> None:
    with pytest.raises(ar._ValidationError):
        ar.validate_server_url(bad_url)


@pytest.mark.parametrize(
    "bad_repo",
    [
        "",
        "onlyowner",
        "a/b/c",
        "../b",
        "a/..",
        "a/foo..bar",
        ".a/b",
        "a/.b",
        "a/b?x=1",
        "a/b#frag",
        "a/b%2fc",
        "a/b\n",
        "a/b\u200b",
        "-a/b",
        "a/" + ("b" * 260),
    ],
)
def test_validate_repository_rejects_bad_inputs(bad_repo: str) -> None:
    with pytest.raises(ar._ValidationError):
        ar.validate_repository(bad_repo)


@pytest.mark.parametrize(
    "bad_sha",
    ["", "deadbeef", "g" * 40, "a" * 39, "a" * 41, "a" * 63, "a" * 65, ("a" * 40) + "\n"],
)
def test_validate_sha_rejects_bad_inputs(bad_sha: str) -> None:
    with pytest.raises(ar._ValidationError):
        ar.validate_sha(bad_sha)


@pytest.mark.parametrize(
    "bad_run",
    ["", "0", "-1", "+1", "1a", "1 2", "1\n", "1_0", "\u0661\u0662", "9" * 21],
)
def test_validate_run_number_rejects_bad_inputs(bad_run: str) -> None:
    with pytest.raises(ar._ValidationError):
        ar.validate_run_number(bad_run)


@pytest.mark.parametrize(
    "bad_keep",
    ["", "0", "-1", "+1", "1001", "9999999", "10x", "10\n", "\u0665"],
)
def test_validate_keep_releases_rejects_bad_inputs(bad_keep: str) -> None:
    with pytest.raises(ar._ValidationError):
        ar.validate_keep_releases(bad_keep)


def test_validate_token_rejects_bad_inputs_without_echoing() -> None:
    secret_bad = _join("bad", "tok", "999", "\r\nX-Inject: 1")
    for bad in ("", " ", "tok with space", secret_bad, "tok\u200b", "tok\u2028", "tok\ud800", "a" * 4097):
        with pytest.raises(ar._ValidationError) as ei:
            ar.validate_token(bad)
        if "999" in bad:
            assert "999" not in str(ei.value)


# ---------------------------------------------------------------------------
# Strict iterative JSON parsing
# ---------------------------------------------------------------------------


def test_parse_json_strict_valid_and_rejections() -> None:
    assert ar.parse_json_strict(b'{"a": [1, 2, {"b": "ok"}]}', require_type=dict) == {"a": [1, 2, {"b": "ok"}]}
    max_nested = "[" * ar.MAX_JSON_DEPTH + "1" + "]" * ar.MAX_JSON_DEPTH
    assert isinstance(ar.parse_json_strict(max_nested), list)

    too_deep = "[" * (ar.MAX_JSON_DEPTH + 1) + "1" + "]" * (ar.MAX_JSON_DEPTH + 1)
    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict(too_deep)

    extreme_deep = "[" * 5000 + "]" * 5000
    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict(extreme_deep)

    for bad_const in ("NaN", "Infinity", "-Infinity", '{"x": NaN}'):
        with pytest.raises(ar._StrictJsonError):
            ar.parse_json_strict(bad_const)

    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict('{"a": 1, "a": 2}')

    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict("1" * (ar.MAX_JSON_INT_DIGITS + 1))

    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict(b"\xff\xfe")

    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict(b"[]", max_bytes=1)

    with pytest.raises(ar._StrictJsonError):
        ar.parse_json_strict("[1, 2]", require_type=dict)


# ---------------------------------------------------------------------------
# Hardened POSIX file I/O and single-pass hashing
# ---------------------------------------------------------------------------


def test_read_metadata_and_apk_io_guards(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "release"
    out.mkdir()
    _write_metadata(out)
    assert ar.read_metadata(out) == ("1.2.3", 123, "app-release-unsigned.apk")

    apk_bytes = b"PK\x03\x04unsigned-apk-payload"
    apk = out / "app-release-unsigned.apk"
    apk.write_bytes(apk_bytes)
    data, digest = ar._read_regular_bounded(apk, 1024, compute_sha256=True)
    assert data == apk_bytes
    assert digest == hashlib.sha256(apk_bytes).hexdigest()

    with pytest.raises(ar._ValidationError):
        ar._read_regular_bounded(apk, len(apk_bytes) - 1)

    link_apk = out / "link-unsigned.apk"
    link_apk.symlink_to(apk)
    with pytest.raises(OSError):
        ar._read_regular_bounded(link_apk, 1024)

    link_dir = tmp_path / "link-release"
    link_dir.symlink_to(out)
    with pytest.raises(OSError):
        ar.read_metadata(link_dir)

    fifo = out / "fifo-unsigned.apk"
    os.mkfifo(fifo)
    with pytest.raises(ar._ValidationError):
        ar._read_regular_bounded(fifo, 1024)

    for bad_el in (
        {"versionName": "../1.0"},
        {"versionName": "1.0\r\n"},
        {"versionCode": True},
        {"versionCode": 0},
        {"versionCode": -3},
        {"outputFile": "../evil-unsigned.apk"},
        {"outputFile": 'evil"-unsigned.apk'},
        {"outputFile": "dir/app-unsigned.apk"},
    ):
        _write_metadata(out, **bad_el)
        with pytest.raises(ar._ValidationError):
            ar.read_metadata(out)

    (out / "output-metadata.json").write_text('{"elements": []}', encoding="utf-8")
    with pytest.raises(ar._ValidationError):
        ar.read_metadata(out)

    monkeypatch.setattr(ar, "MAX_METADATA_BYTES", 8)
    _write_metadata(out)
    with pytest.raises(ar._ValidationError):
        ar.read_metadata(out)


# ---------------------------------------------------------------------------
# TLS, redirects, bounded HTTP reads, API calls, and release/prune semantics
# ---------------------------------------------------------------------------


def test_ssl_context_and_safe_redirect_handler() -> None:
    ctx = ar._build_ssl_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED

    origin = ("https", "forgejo.example.org", 443)
    req = urllib.request.Request("https://forgejo.example.org/api/v1/repos/a/b/releases")
    req.add_header("Authorization", _join("token ", "fj", "sec", "1234"))

    for bad_target in (
        "https://evil.example.org/steal",
        "https://forgejo.example.org:8443/api/v1/other",
        "http://forgejo.example.org/api/v1/other",
        "file:///etc/passwd",
        _join("https://", "u", ":", "p", "@forgejo.example.org/api/v1/other"),
        "https://forgejo.example.org/a\r\nb",
        "https://forgejo.example.org/a b",
    ):
        handler = ar._SafeRedirectHandler(origin)
        with pytest.raises(urllib.error.HTTPError):
            handler.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, bad_target)

    handler_ok = ar._SafeRedirectHandler(origin, max_redirects=2)
    r1 = handler_ok.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, "/api/v1/repos/a/b/releases?page=1")
    assert r1 is not None and r1.full_url == "https://forgejo.example.org/api/v1/repos/a/b/releases?page=1"
    r2 = handler_ok.redirect_request(r1, io.BytesIO(b""), 302, "Found", {}, "/api/v1/repos/a/b/releases?page=2")
    assert r2 is not None
    with pytest.raises(urllib.error.HTTPError, match="too many redirects"):
        handler_ok.redirect_request(r2, io.BytesIO(b""), 302, "Found", {}, "/api/v1/repos/a/b/releases?page=3")


def test_read_response_bounded_and_call_sanitizes_token() -> None:
    with pytest.raises(ar._ValidationError):
        ar._read_response_bounded(_FakeResponse(b"ok", {"Content-Length": "100"}), 10)
    with pytest.raises(ar._ValidationError):
        ar._read_response_bounded(_FakeResponse([b"123456", b"789012"]), 10)
    assert ar._read_response_bounded(_FakeResponse([b"abc", b"def"]), 6) == b"abcdef"

    cfg = _valid_config()
    seen_timeouts: list[float | int | None] = []

    def _ok_handler(req: urllib.request.Request, timeout: float | int | None) -> _FakeResponse:
        seen_timeouts.append(timeout)
        assert req.get_header("Authorization") == f"token {cfg.token}"
        return _FakeResponse(b'{"id": 7}')

    opener = _FakeOpener(_ok_handler)
    assert ar.call("GET", "/releases/1", config=cfg, opener=opener) == {"id": 7}
    assert seen_timeouts == [120]

    def _404_handler(req: urllib.request.Request, timeout: float | int | None) -> None:
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", email.message.Message(), io.BytesIO(b"nope"))

    assert ar.call("GET", "/releases/tags/x", missing_ok=True, config=cfg, opener=_FakeOpener(_404_handler)) is None

    err_payload = _join("leak ", cfg.token, " and Bearer ", "AbCd", "Ef123456").encode("utf-8")

    def _500_handler(req: urllib.request.Request, timeout: float | int | None) -> None:
        raise urllib.error.HTTPError(
            req.full_url, 500, "Server Error", email.message.Message(), io.BytesIO(err_payload)
        )

    with pytest.raises(SystemExit) as ei:
        ar.call("POST", "/releases", body={"a": 1}, config=cfg, opener=_FakeOpener(_500_handler))
    msg = str(ei.value)
    assert cfg.token not in msg
    assert _join("AbCd", "Ef123456") not in msg
    assert "[REDACTED]" in msg

    def _net_handler(req: urllib.request.Request, timeout: float | int | None) -> None:
        raise urllib.error.URLError(f"boom {cfg.token}")

    with pytest.raises(SystemExit) as ei2:
        ar.call("GET", "/releases", config=cfg, opener=_FakeOpener(_net_handler))
    assert cfg.token not in str(ei2.value)

    def _bad_json_handler(req: urllib.request.Request, timeout: float | int | None) -> _FakeResponse:
        return _FakeResponse(b'{"x": NaN}')

    with pytest.raises(SystemExit) as ei3:
        ar.call("GET", "/releases", config=cfg, opener=_FakeOpener(_bad_json_handler))
    assert "forbidden JSON constant" in str(ei3.value)

    with pytest.raises(ar._ValidationError):
        ar.call("get", "/releases", config=cfg, opener=opener)
    with pytest.raises(ar._ValidationError):
        ar.call("POST", "/releases", content_type="text/plain\r\nX-Evil: 1", config=cfg, opener=opener)


def test_run_release_existing_and_prune_semantics(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _valid_config(AGENT_KEEP_RELEASES="2")
    out = tmp_path / "apk"
    out.mkdir()
    _write_metadata(out)
    apk_bytes = b"PK\x03\x04fake-unsigned-apk"
    (out / "app-release-unsigned.apk").write_bytes(apk_bytes)
    expected_sha = hashlib.sha256(apk_bytes).hexdigest()

    recorded: list[tuple[str, str, dict[str, Any] | None, bytes | None]] = []

    def _fake_call_existing(method: str, path: str, **kwargs: Any) -> Any:
        recorded.append((method, path, kwargs.get("body"), kwargs.get("data")))
        return {"html_url": "https://forgejo.example.org/r/1"}

    monkeypatch.setattr(ar, "call", _fake_call_existing)
    ar._run(cfg, out)
    assert len(recorded) == 1
    assert recorded[0][0] == "GET"
    assert "already released" in capsys.readouterr().out

    recorded.clear()

    def _fake_call_publish(method: str, path: str, **kwargs: Any) -> Any:
        recorded.append((method, path, kwargs.get("body"), kwargs.get("data")))
        if method == "GET" and path.startswith("/releases/tags/"):
            return None
        if method == "POST" and path == "/releases":
            return {"id": 99, "html_url": "https://forgejo.example.org/r/99"}
        if method == "POST" and "/assets?" in path:
            return {"id": 1}
        if method == "GET" and path == "/releases?limit=50&page=1":
            return [
                {"id": 1, "tag_name": "agent-ci-1.0.0-aaaa1111", "created_at": "2026-01-01T00:00:00Z"},
                {"id": 2, "tag_name": "agent-ci-1.1.0-bbbb2222", "created_at": "2026-02-01T00:00:00Z"},
                {"id": 3, "tag_name": "agent-ci-1.2.0-cccc3333", "created_at": "2026-03-01T00:00:00Z"},
                {"id": 4, "tag_name": "other-release-v1", "created_at": "2025-01-01T00:00:00Z"},
            ]
        return None

    monkeypatch.setattr(ar, "call", _fake_call_publish)
    ar._run(cfg, out)
    methods_paths = [(m, p) for m, p, _, _ in recorded]
    assert methods_paths[0][0] == "GET"
    assert methods_paths[1] == ("POST", "/releases")
    post_body = recorded[1][2]
    assert post_body is not None
    assert post_body["tag_name"] == "agent-ci-1.2.3-01234567"
    assert post_body["draft"] is False
    assert post_body["prerelease"] is True
    assert expected_sha in post_body["body"]
    assert f"actions/runs/{cfg.run_number}" in post_body["body"]
    sha_upload_data = recorded[3][3]
    assert sha_upload_data is not None
    assert f"{expected_sha}  stayturgid-agent-1.2.3-01234567-release-unsigned.apk\n".encode("utf-8") in sha_upload_data
    assert ("DELETE", "/releases/1") in methods_paths
    assert ("DELETE", "/tags/agent-ci-1.0.0-aaaa1111") in methods_paths
    assert ("DELETE", "/releases/4") not in methods_paths

    # Signed APK rejected before any HTTP call.
    recorded.clear()
    _write_metadata(out, outputFile="app-release-signed.apk")
    with pytest.raises(SystemExit, match="signed"):
        ar._run(cfg, out)
    assert recorded == []


def test_main_keyboard_interrupt_and_bad_args(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise_ki(env: Any = None) -> Any:
        raise KeyboardInterrupt()

    monkeypatch.setattr(ar, "load_config", _raise_ki)
    with pytest.raises(SystemExit) as ei:
        ar.main([])
    assert ei.value.code == 130

    with pytest.raises(SystemExit, match="unexpected"):
        ar.main(["--extra"])


# ---------------------------------------------------------------------------
# Full linear O(N) sanitize_diagnostic() verification
# ---------------------------------------------------------------------------


def _sanitizer_cases() -> list[tuple[str, str, list[str]]]:
    u = _join("al", "ice")
    pw = _join("Sec", "99pw", "XYZ")
    tok = _join("Tok", "88ab", "CDEF")
    tok_low = _join("tok", "low", "only")
    hdr_auth = _join("Auth", "orization")
    hdr_xauth = _join("X-Auth-", "Token")
    hdr_ovh_app = _join("X-Ovh-", "Application")
    hdr_ovh_con = _join("X-Ovh-", "Consumer")
    hdr_ovh_sig = _join("X-Ovh-", "Signature")
    s_br = _join("Bea", "rer")
    s_bs = _join("Ba", "sic")
    b64_upw = _join("dXNlc", "jpwYX", "NzMTIz")
    gh = _join("gh", "p_", "A" * 24)
    ghf = _join("github_", "pat_", "B" * 28)
    aws = _join("AK", "IA", "0123456789ABCDEF")
    slk = _join("xo", "xb-", "12345-67890-abcdef")
    disc_bot = _join("M" + "a" * 24, ".", "b" * 6, ".", "c" * 28)
    disc_wh = _join("https://discord.com/api/", "webhooks/", "1234567890/", "DiscWhSec_99")
    slack_short = _join("https://x.test/", "services/", "T123/B456/", "aBcD1234")
    slack_gov = _join("https://hooks.slack-gov.com/", "services/", "T12345/B67890/", "GovSecret99")
    jwt = _join("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "SigPart99")
    pem = _join("-----", "BEGIN OPENSSH ", "PRIVATE KEY", "-----\nabcdef123456\n-----", "END OPENSSH PRIVATE KEY-----")
    age = _join("AGE-SECRET-", "KEY-1", "A" * 41)
    ppk_body = _join("AAAA", "b3BlbnNzaC", "1rZXktdjE")
    ppk_mac = _join("Private-", "MAC: deadbeef01234567")
    ppk_hash = _join("Private-", "Hash: cafebabe89abcdef")
    der_rsa = _join("MII", "EowIBAAKCAQEA", "0" * 70)
    der_ed = _join("MC4CAQAw", "BQYDK2VwBCIE", "I" * 44)
    der_ed_url = _join("MC4CAQAw", "BQYDK2VwBCIE", "ab-_cd12" * 6)
    red = _join("[", "REDACTED", "]")
    dred = _join("[", "[", "REDACTED", "]", "]")
    return [
        ("pem", pem, ["abcdef123456"]),
        ("age", age, [age]),
        ("ppk_hdr", _join("PuTTY-User-Key-", "File-2: ssh-rsa\r\n", ppk_body, "\r\n", ppk_mac), [ppk_body, "deadbeef"]),
        ("ppk_hdrless", _join("Private-", "Lines: 1\\r", ppk_body, "\\r", ppk_mac), [ppk_body, "deadbeef"]),
        ("ppk_mac_pre", _join(ppk_body, "\r", ppk_mac), [ppk_body, "deadbeef"]),
        ("ppk_mac_only", _join("err ", ppk_mac), ["deadbeef01234567"]),
        ("ppk_hash_only", _join("err ", ppk_hash), ["cafebabe89abcdef"]),
        ("der_rsa", f"k={der_rsa}", [der_rsa]),
        ("der_b64_ed25519", f"k={der_ed}", [der_ed]),
        ("der_b64_ed25519_url", f"k={der_ed_url}", [der_ed_url]),
        ("slack_short", slack_short, ["aBcD1234"]),
        ("slack_gov", slack_gov, ["GovSecret99"]),
        ("slack_tok", f"x={slk}", [slk]),
        ("discord_wh", disc_wh, ["DiscWhSec_99", "1234567890"]),
        ("discord_rel", _join("/api/v9/", "webhooks/", "123456789012345678/", tok), [tok]),
        ("discord_bot", f"bot {disc_bot}", [disc_bot]),
        ("gh_pat", gh, [gh]),
        ("gh_fine", ghf, [ghf]),
        ("aws", f"id={aws}", [aws]),
        ("jwt", f"j={jwt}", [jwt]),
        ("ovh_app", _join(hdr_ovh_app, ": ", tok), [tok]),
        ("ovh_con_nocolon", _join(hdr_ovh_con, " ", tok), [tok]),
        ("ovh_sig_nocolon", _join(hdr_ovh_sig, " $1$", tok), [tok]),
        ("ovh_json", _join('{"X-Ovh-', 'Secret": "', tok, '"}'), [tok]),
        ("ovh_param", _join("x_ovh_", "application=", tok), [tok]),
        ("json_esc", _join(r"{\"", "pass", r"word\":\"", pw, r"\"}"), [pw]),
        ("inline_auth", _join("err ", hdr_auth, ": ", s_br, " ", tok, " next"), [tok]),
        ("auth_info", _join("Authentication-Info", ': nextnonce="', tok, '", rspauth="', pw, '"'), [tok, pw]),
        ("digest_hdr", _join(hdr_auth, ": Di", 'gest username="', u, '", response="', tok, '"'), [tok]),
        ("digest_bare", _join("Di", "gest username=", u, ", response=", tok), [tok]),
        ("prose_bearer", _join("got ", s_br, " ", tok, " err"), [tok]),
        ("prose_bearer_token", _join(s_br, " token ", tok), [tok]),
        ("prose_basic", _join("got ", s_bs, " ", b64_upw), [b64_upw]),
        ("basic_underscore_b64", _join("got ", s_bs, "_", b64_upw), [b64_upw]),
        ("basic_underscore_tok", _join("hdr ", s_bs, "_", "AbCd1234"), ["AbCd1234"]),
        ("basic_hdr_short", _join(hdr_auth, ": ", s_bs, "_foo"), ["_foo"]),
        ("enc1_kv", _join("url=https%3A%2F%2Fexample.com%2Fauth%3F", "otp", "%3D", tok, "%26ok%3D1"), [tok]),
        (
            "enc2_kv",
            _join("href=https%253A%252F%252Fexample.com%252Fcb%253F", "sig", "%253D", tok, "%2526ok%253D1"),
            [tok],
        ),
        ("enc1_bearer", _join(s_br, "%20", tok, "%26x%3D1"), [tok]),
        ("enc2_bearer", _join(s_br, "%2520", tok, "%2526x%253D1"), [tok]),
        ("enc1_auth_hdr", _join(hdr_auth, "%3A%20", s_br, "%20", tok, "%0d%0aX-Next%3A%20ok"), [tok]),
        ("enc2_auth_hdr", _join(hdr_auth, "%253A%2520", s_br, "%2520", tok, "%2526ok%253D1"), [tok]),
        ("enc1_cookie_hdr", _join("Coo", "kie%3A%20sid%3D", tok, "%3B%20a%3D1%0d%0aX-Next%3A%20ok"), [tok]),
        ("enc2_cookie_hdr", _join("Set-Coo", "kie%253A%2520sid%253D", tok, "%253B%2520Path%253D%252F"), [tok]),
        ("enc1_uri", _join("https%3A%2F%2F", u, "%3A", pw, "%40example.com%2Fp"), [pw]),
        ("enc2_uri", _join("https%253A%252F%252F", u, "%253A", pw, "%2540example.com%252Fp"), [pw]),
        ("enc1_sp_uri", _join("https%3A%2F%2F%20", pw, "%40example.com"), [pw]),
        ("enc2_sp_uri", _join("https%253A%252F%252F%2520", pw, "%2540example.com"), [pw]),
        ("slash_pw_1", _join(u, ":", pw, "/@example.com"), [pw]),
        ("slash_pw_2", _join(":", pw, "/@example.com"), [pw]),
        ("slash_pw_3", _join(u, ":/", pw, "/@example.com"), [pw]),
        ("slash_pw_4", _join(u, ":/", pw, "@dbhost"), [pw, u]),
        ("slash_pw_5", _join(":/", pw, "@dbhost"), [pw]),
        ("red_smug_sp", _join("https://", red, " ", tok, "@example.com"), [tok]),
        ("red_smug_pct_sl", _join("https://", red, "%2f", tok, "%40example.com/p"), [tok, "[RE[REDACTED]"]),
        ("eq_dbl_sl_red", _join("url=//", red, ":", red, " ", tok, "@example.com"), [tok]),
        ("eq_dbl_sl_noat", _join("url=//", red, ":", red, " ", tok), [tok]),
        ("eq_dbl_sl_ws", _join("url=//", red, " ", red, " ", tok), [tok]),
        ("kv_smug_sl", _join("tok", "en=", red, "/", tok_low), [tok_low]),
        ("kv_smug_sp", _join("tok", "en=", red, " ", tok_low), [tok_low]),
        ("red_at_bare", _join("https://", red, "@", tok), [tok]),
        ("red_at_mid", _join("https://", red, "@", tok, "@example.com/repo"), [tok]),
        ("dbl_bracket_digest", _join("[[", gh, "]]@sha256:abcdef"), [gh, "[["]),
        ("cli_bearer_dbl", _join("curl --", "bearer ", dred, " ", tok, " https://example.com"), [tok]),
        ("crlf_start_hdr", _join(hdr_auth, ": ", s_br, " ", tok, "\r\nX-Next: ok"), [tok]),
        ("crlf_start_nospace", _join(hdr_auth, ": ", s_br, " ", tok, "\r\nX-Next:ok"), [tok]),
        ("crlf_start_body", _join(hdr_auth, ": ", s_br, " ", tok, "\r\nbody line"), [tok]),
        ("crlf_start_secret_next", _join(hdr_auth, ": ", s_br, " ", tok, "\r\n", hdr_xauth, ": ", pw), [tok, pw]),
        ("crlf_lit", _join("GET /\\r\\n", hdr_auth, ": ", s_bs, " ", tok, "\\r\\nHost: x"), [tok]),
        ("crlf_pct", _join("x%0d%0a", hdr_xauth, ": ", tok, "%0d%0ay"), [tok]),
    ]


def test_sanitize_diagnostic_classes_and_idempotency() -> None:
    for name, raw, forbidden in _sanitizer_cases():
        once = ar.sanitize_diagnostic(raw)
        twice = ar.sanitize_diagnostic(once)
        thrice = ar.sanitize_diagnostic(twice)
        for bad in forbidden:
            assert bad not in once, f"{name}: leaked {bad!r} in {once!r}"
        assert once == twice == thrice, f"{name}: not idempotent: {once!r} vs {twice!r}"


@pytest.mark.parametrize(
    ("inp", "forbidden", "suffix"),
    [
        (_join("mytool --tok", "en ", "TrailTok1"), ("TrailTok1",), ""),
        (_join("mytool --tok", "en=", "TrailTok2"), ("TrailTok2",), ""),
        (_join("mytool --api-", 'key "', 'Trail ApiKey 3"'), ("Trail ApiKey 3",), ""),
        (_join("(mytool --pass", "word '", "TrailPass4'", ")"), ("TrailPass4",), ")"),
        (_join("curl -sS -u ", "alice", ":", "CurlPw5", "."), ("alice", "CurlPw5"), "."),
        (_join("(curl -sS -u ", "alice", ":", "CurlPw5", ")"), ("alice", "CurlPw5"), ")"),
        (_join("mysql -u root -p", "MysqlPw6", "."), ("MysqlPw6",), "."),
        (_join("(mysql -u root -p", "MysqlPw6", ")"), ("MysqlPw6",), ")"),
        (_join("curl --oauth2-bea", "rer ", "OAuthTok7", "."), ("OAuthTok7",), "."),
        (_join("(curl --oauth2-bea", "rer ", "OAuthTok7", ")"), ("OAuthTok7",), ")"),
    ],
)
def test_sanitize_diagnostic_trail_cli_7(inp: str, forbidden: tuple[str, ...], suffix: str) -> None:
    out = ar.sanitize_diagnostic(inp)
    for bad in forbidden:
        assert bad not in out
    if suffix:
        assert out.endswith(suffix)
    assert ar.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    ("inp", "forbidden"),
    [
        ("\x1b[31;1mred\x1b[0m", ("\x1b",)),
        ("\x1b[2J\x1b[Hok", ("\x1b",)),
        ("\x1b[?2004h\x1b[?25lok", ("\x1b",)),
        ("\x9b31mhi\x9b0m", ("\x9b",)),
        ("\x1b]0;pwn\x07ok", ("\x1b", "\x07", "pwn")),
        ("\x1b]0;pwn\x1b\\ok", ("\x1b", "pwn")),
        ("\x9d0;pwn\x9cok", ("\x9d", "\x9c", "pwn")),
        ("hi \x1b]0;pwn", ("\x1b", "pwn")),
        ("\x1b]8;;https://evil\x07link\x1b]8;;\x07", ("\x1b", "\x07", "evil")),
        ("\x1bP1$r0m\x1b\\ok", ("\x1b", "1$r0m")),
        ("\x90payload\x9cok", ("\x90", "\x9c", "payload")),
        ("\x1b_Gi=1;AAAA\x1b\\ok", ("\x1b", "Gi=1")),
        ("\x1b^hidden\x1b\\ok", ("\x1b", "hidden")),
        ("\x1bXhidden\x1b\\ok", ("\x1b", "hidden")),
        ("\x1b(B\x1b$B\x1b$(D\x1b%Gok", ("\x1b", "$(D")),
        ("\x0e\x0f\x8e\x8fok", ("\x0e", "\x0f", "\x8e", "\x8f")),
        ("\x1bc\x1b7\x1b8\x1bM\x1b=\x1b>ok", ("\x1b",)),
        ("a\rb", ("\r",)),
        ("a\x00\x07\x08\x0b\x0c\x1a\x7f\x85b", ("\x00", "\x07", "\x08", "\x0b", "\x0c", "\x1a", "\x7f", "\x85")),
        ("a\u200b\u200c\u200d\u2060\ufeffb", ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")),
        ("a\u061cb", ("\u061c",)),
        (
            "a\u202e\u202a\u202b\u202c\u202d\u2066\u2067\u2068\u2069\u200e\u200fb",
            ("\u202e", "\u202a", "\u2066", "\u200e", "\u200f"),
        ),
        ("a\u2028\u2029b", ("\u2028", "\u2029")),
        ("a\U000e0041\U000e007fb", ("\U000e0041", "\U000e007f")),
        ("a\ud800\udfffb", ("\ud800", "\udfff")),
        ("a\u00ad\u180eb", ("\u00ad", "\u180e")),
    ],
)
def test_sanitize_diagnostic_ansi_and_unicode_26(inp: str, forbidden: tuple[str, ...]) -> None:
    out = ar.sanitize_diagnostic(inp)
    for bad in forbidden:
        assert bad not in out
    assert ar.sanitize_diagnostic(out) == out


@pytest.mark.parametrize(
    "text",
    [
        "The bearer token was rotated; bearer authentication is required",
        "Bearer authentication failed: invalid header",
        "invalid token received; token expired",
        "token: expired",
        "token_ttl=3600 token_expires_in=60",
        "git push -u origin main",
        "git@github.com:org/repo.git",
        "https://[REDACTED]@github.com/org/repo.git",
        "alice@example.com https://example.com/@alice/post?q=a%20b",
        "mailto:alice@example.com",
        "PATH=:/usr/bin:/bin",
        "scp host:/etc/hosts .",
        "docker -v foo:/bar",
        "http://example.com:/api",
        'Basic realm="api"',
        "basic auth failed",
        "Basic Authentication required",
        "Basic Configuration updated",
        "Basic_auth enabled",
        "process exited sig=15",
        "process exited sig=SIGTERM",
        "password is required",
        "using password: 'YES'",
        "password incorrect",
        "// normal code comment",
        "ubuntu@sha256:abcdef0123456789",
        "Authorization: [REDACTED] X-Next: ok",
    ],
)
def test_sanitize_diagnostic_preservation(text: str) -> None:
    out = ar.sanitize_diagnostic(text)
    assert out == text
    assert ar.sanitize_diagnostic(out) == out


def test_sanitize_diagnostic_secret_values_and_types() -> None:
    tok = _join("fj", "live", "secret", "998877")
    assert ar.sanitize_diagnostic(f"err {tok} end", secret_values=(tok,)) == "err [REDACTED] end"
    assert ar.sanitize_diagnostic(b"ok\xff", secret_values=(tok,)) == "ok\ufffd"
    assert ar.sanitize_diagnostic(12345) == "12345"
    assert ar.sanitize_diagnostic("") == ""
    assert ar.sanitize_diagnostic("[[REDACTED]]") == "[REDACTED]"


def test_sanitizer_50k_100k_timings_under_budget() -> None:
    import time

    n = 50_000
    vectors = {
        "https_slashes": "https://" + ("/" * n),
        "https_slashes_colon": "https://" + ("/" * n) + ":",
        "slash_at": _join("alice:", "pw", "/@") * 5000,
        "eq_dbl_open": _join("token", "=") + ("[" * n),
        "eq_dbl_slash": "//=" * (n // 3),
        "brack_dbl_slash": "[//" * (n // 2),
        "https_bare_at": "https://" + ("@" * n),
        "enc2_https_bare_at_100k": "https%253A%252F%252F" + ("@" * 100_000),
        "pct_mixed": "https://" + ("%252f%2540" * 5000) + "example.com",
        "eq_red_close": _join("token", "=[", "REDACTED") + ("]" * n),
        "dbl_bracket_red": ("[" * (n // 2)) + "REDACTED" + ("]" * (n // 2)),
        "ppk_esc_r": _join("PuTTY-User-Key-", "File-3: ssh-ed25519\\r") + ("Encryption: none\\r" * 2700),
        "git_push_u": "git push " + ("-u " * 16_000),
        "nested_uri_bomb": ("https://" * 4000) + _join("u", ":", "p", "@example.com"),
        "digest_unclosed": _join("Di", "gest ", 'username="', "a" * n),
        "digest_chain": _join("Di", "gest ", "username=a, " * 4000, "response=b"),
        "json_esc_open": r"{\"a\":\"" * (n // 8),
        "ansi_csi": "\x1b[" * (n // 2),
        "ansi_osc": "\x1b]" * (n // 2),
        "mii_rep": "MII" * (n // 3),
        "enc_kv_50k": _join("k", "%3d", "v", "%26") * 6000,
        "enc_hdr_50k": _join("Authorization", "%3a%20") * 2500,
        "basic_rep_50k": _join("Ba", "sic ") * 8000,
        "crlf_hdr_50k": _join("Authorization: ", "a", "\n") * 3000,
    }
    slow: list[str] = []
    for name, payload in vectors.items():
        samples: list[float] = []
        out = ""
        for _ in range(3):
            t0 = time.perf_counter()
            out = ar.sanitize_diagnostic(payload)
            samples.append(time.perf_counter() - t0)
        dt = statistics.median(samples)
        assert isinstance(out, str)
        assert ar.sanitize_diagnostic(out) == out, f"{name} not idempotent"
        if dt >= 0.05:
            slow.append(f"{name}={dt:.4f}s")
    assert slow == [], f"Slow timings: {', '.join(slow)}"
