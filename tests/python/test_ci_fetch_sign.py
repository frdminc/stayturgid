"""Comprehensive security and contract tests for control/tools/native-agent/ci_fetch_sign.py."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import importlib.util
import io
import json
import math
import os
import ssl
import stat
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO / "control" / "tools" / "native-agent" / "ci_fetch_sign.py"
AGENT_RELEASE_PATH = REPO / "scripts" / "ci" / "agent_release.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


mod = _load_module("ci_fetch_sign", SCRIPT_PATH)
agent_release = _load_module("agent_release_ref", AGENT_RELEASE_PATH)

_FORBIDDEN_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_VALID_SHA = "a" * 40
_VALID_PIN = mod.SIGNER_SHA256


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


def _make_fake_sdk(tmp_path: Path, version: str = "34.0.0", body: str = "#!/bin/sh\nexit 0\n") -> Path:
    sdk = tmp_path / "android-sdk"
    tool = sdk / "build-tools" / version / "apksigner"
    tool.parent.mkdir(parents=True, exist_ok=True)
    tool.write_text(body, encoding="utf-8")
    tool.chmod(0o755)
    return sdk


def _make_fake_response(
    chunks: list[bytes],
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
):
    msg = http.client.HTTPMessage()
    if isinstance(headers, dict):
        for k, v in headers.items():
            msg.add_header(k, v)
    elif isinstance(headers, list):
        for k, v in headers:
            msg.add_header(k, v)
    stream = io.BytesIO(b"".join(chunks))

    class _FakeResp:
        def __init__(self) -> None:
            self.headers = msg
            self.closed = False
            self._idx = 0

        def read(self, n: int = -1) -> bytes:
            if chunks and len(chunks) > 1:
                if self._idx >= len(chunks):
                    return b""
                data = chunks[self._idx]
                self._idx += 1
                if n >= 0 and len(data) > n:
                    chunks[self._idx - 1] = data[n:]
                    self._idx -= 1
                    return data[:n]
                return data
            return stream.read(n)

        def close(self) -> None:
            self.closed = True

    return _FakeResp()


def test_signer_pin_matches_agent_release() -> None:
    assert mod.SIGNER_SHA256 == agent_release.SIGNER_SHA256
    assert f'SIGNER_SHA256 = "{agent_release.SIGNER_SHA256}"' in SCRIPT_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# End-to-end / contract tests
# ---------------------------------------------------------------------------


def test_main_success_contract_and_env_only_signing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "release"
    keystore = tmp_path / "local.jks"
    keystore.write_bytes(b"fake-keystore-bytes")
    fake_signer = _make_fake_sdk(tmp_path) / "build-tools" / "34.0.0" / "apksigner"
    unsigned_bytes = b"unsigned-apk-payload"
    unsigned_sha = hashlib.sha256(unsigned_bytes).hexdigest()
    signed_bytes = b"signed-apk-payload"
    signed_sha = hashlib.sha256(signed_bytes).hexdigest()

    monkeypatch.setattr(mod, "OUT", out_dir)
    monkeypatch.setattr(mod, "KEYSTORE", keystore)
    monkeypatch.setattr(mod, "apksigner", lambda: fake_signer)
    monkeypatch.setenv("GH_TOKEN", _join("gh", "p_", "012345", "6789Ab", "CdEfGh", "IjKlMnOpQr"))
    monkeypatch.setenv("STAYTURGID_AGENT_KEYSTORE_PASSWORD", _join("store", "_val_", "123"))
    monkeypatch.setenv("STAYTURGID_AGENT_KEY_PASSWORD", _join("key", "_val_", "456"))
    monkeypatch.setenv("AGENT_KEY_ALIAS", "agent")

    seen_calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_run_process(argv: list[str], *, env=None, timeout=120.0, max_bytes=mod.MAX_SUBPROCESS_BYTES):
        seen_calls.append((list(argv), dict(env or {})))
        if argv[0] == "gh" and argv[1:3] == ["run", "list"]:
            return mod.subprocess.CompletedProcess(argv, 0, json.dumps([{"databaseId": 4242}]), "")
        if argv[0] == "gh" and argv[1:3] == ["run", "download"]:
            dl_dir = Path(argv[argv.index("-D") + 1])
            assert stat.S_IMODE(os.lstat(dl_dir).st_mode) == 0o700
            (dl_dir / mod.UNSIGNED).write_bytes(unsigned_bytes)
            (dl_dir / (mod.UNSIGNED + ".sha256")).write_text(f"{unsigned_sha}  {mod.UNSIGNED}\n", encoding="utf-8")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == str(fake_signer) and argv[1] == "sign":
            # Passwords must travel via env:, never pass: on argv.
            assert "--ks-pass" in argv and argv[argv.index("--ks-pass") + 1] == "env:AGENT_STORE_PASS"
            assert "--key-pass" in argv and argv[argv.index("--key-pass") + 1] == "env:AGENT_KEY_PASS"
            assert not any(a.startswith("pass:") for a in argv)
            assert "GH_TOKEN" not in (env or {})
            assert "STAYTURGID_AGENT_KEYSTORE_PASSWORD" not in (env or {})
            out_apk = Path(argv[argv.index("--out") + 1])
            # Must sign into a staging file inside OUT, not directly onto final app-release.apk.
            assert out_apk != out_dir / "app-release.apk"
            assert out_apk.parent.parent == out_dir
            assert stat.S_IMODE(os.lstat(out_apk.parent).st_mode) == 0o700
            out_apk.write_bytes(signed_bytes)
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == str(fake_signer) and argv[1] == "verify":
            assert "GH_TOKEN" not in (env or {})
            assert "AGENT_STORE_PASS" not in (env or {})
            assert "AGENT_KEY_PASS" not in (env or {})
            return mod.subprocess.CompletedProcess(argv, 0, f"Signer #1 certificate SHA-256 digest: {_VALID_PIN}\n", "")
        raise AssertionError(f"unexpected subprocess call: {argv}")

    monkeypatch.setattr(mod, "_run_process", fake_run_process)

    rc = mod.main([_VALID_SHA])
    assert rc == 0
    stdout = capsys.readouterr().out
    expected_signed = out_dir / "app-release.apk"
    assert stdout == f"run 4242: signed {expected_signed}\nsha256:{signed_sha}\n"
    assert (out_dir / mod.UNSIGNED).read_bytes() == unsigned_bytes
    assert expected_signed.read_bytes() == signed_bytes
    assert stat.S_IMODE(os.lstat(out_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(out_dir / mod.UNSIGNED).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(expected_signed).st_mode) == 0o600
    assert not list(out_dir.glob(".sign-*"))
    assert len(seen_calls) == 4


def test_main_uses_git_head_and_scrubs_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GH_TOKEN", _join("gh", "p_", "AbCdEf", "GhIjKl", "MnOpQr", "StUvWxYz12"))
    monkeypatch.setattr(mod, "OUT", tmp_path / "release")
    monkeypatch.setattr(mod, "KEYSTORE", tmp_path / "missing.jks")
    git_envs: list[dict[str, str]] = []

    def fake_run_process(argv: list[str], *, env=None, timeout=120.0, max_bytes=mod.MAX_SUBPROCESS_BYTES):
        if argv[0] == "git":
            git_envs.append(dict(env or {}))
            return mod.subprocess.CompletedProcess(argv, 0, _VALID_SHA + "\n", "")
        if argv[0] == "gh" and argv[1:3] == ["run", "list"]:
            return mod.subprocess.CompletedProcess(argv, 0, json.dumps([]), "")
        raise AssertionError(f"unexpected call: {argv}")

    monkeypatch.setattr(mod, "_run_process", fake_run_process)
    with pytest.raises(SystemExit, match="no successful agent-release.yml run"):
        mod.main([])
    assert git_envs and "GH_TOKEN" not in git_envs[0]


def test_main_rejects_bad_cli_args_and_sha(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit, match="usage:"):
        mod.main([_VALID_SHA, _VALID_SHA])
    for bad in ("", "abc", "z" * 40, "A" * 40, "-" + "a" * 39, _VALID_SHA + "\n", "a" * 39 + "\x00"):
        with pytest.raises(SystemExit):
            mod.main([bad])


def test_main_fails_closed_before_writing_out_on_bad_checksum(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out_dir = tmp_path / "release"
    monkeypatch.setattr(mod, "OUT", out_dir)
    monkeypatch.setattr(mod, "KEYSTORE", tmp_path / "ks.jks")

    def fake_run_process(argv: list[str], *, env=None, timeout=120.0, max_bytes=mod.MAX_SUBPROCESS_BYTES):
        if argv[1:3] == ["run", "list"]:
            return mod.subprocess.CompletedProcess(argv, 0, json.dumps([{"databaseId": 77}]), "")
        if argv[1:3] == ["run", "download"]:
            dl_dir = Path(argv[argv.index("-D") + 1])
            (dl_dir / mod.UNSIGNED).write_bytes(b"tampered")
            (dl_dir / (mod.UNSIGNED + ".sha256")).write_text(f"{'0' * 64}  {mod.UNSIGNED}\n", encoding="utf-8")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(f"unexpected call: {argv}")

    monkeypatch.setattr(mod, "_run_process", fake_run_process)
    with pytest.raises(SystemExit, match="SHA-256 mismatch"):
        mod.main([_VALID_SHA])
    assert not out_dir.exists()


def test_main_fails_closed_before_installing_wrong_signer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out_dir = tmp_path / "release"
    keystore = tmp_path / "local.jks"
    keystore.write_bytes(b"ks")
    fake_signer = _make_fake_sdk(tmp_path) / "build-tools" / "34.0.0" / "apksigner"
    unsigned_bytes = b"unsigned-ok"
    unsigned_sha = hashlib.sha256(unsigned_bytes).hexdigest()

    monkeypatch.setattr(mod, "OUT", out_dir)
    monkeypatch.setattr(mod, "KEYSTORE", keystore)
    monkeypatch.setattr(mod, "apksigner", lambda: fake_signer)

    def fake_run_process(argv: list[str], *, env=None, timeout=120.0, max_bytes=mod.MAX_SUBPROCESS_BYTES):
        if argv[1:3] == ["run", "list"]:
            return mod.subprocess.CompletedProcess(argv, 0, json.dumps([{"databaseId": 88}]), "")
        if argv[1:3] == ["run", "download"]:
            dl_dir = Path(argv[argv.index("-D") + 1])
            (dl_dir / mod.UNSIGNED).write_bytes(unsigned_bytes)
            (dl_dir / (mod.UNSIGNED + ".sha256")).write_text(f"{unsigned_sha}  {mod.UNSIGNED}\n", encoding="utf-8")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1] == "sign":
            Path(argv[argv.index("--out") + 1]).write_bytes(b"wrongly-signed")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1] == "verify":
            return mod.subprocess.CompletedProcess(argv, 0, f"Signer #1 certificate SHA-256 digest: {'1' * 64}\n", "")
        raise AssertionError(f"unexpected call: {argv}")

    monkeypatch.setattr(mod, "_run_process", fake_run_process)
    with pytest.raises(SystemExit, match="wrong signer"):
        mod.main([_VALID_SHA])
    assert not (out_dir / "app-release.apk").exists()
    assert not list(out_dir.glob(".sign-*"))


def test_main_rejects_dangling_and_live_symlink_keystore(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out_dir = tmp_path / "release"
    dangling = tmp_path / "dangling.jks"
    dangling.symlink_to(tmp_path / "nonexistent.jks")
    unsigned_bytes = b"apk"
    unsigned_sha = hashlib.sha256(unsigned_bytes).hexdigest()

    monkeypatch.setattr(mod, "OUT", out_dir)
    monkeypatch.setattr(mod, "KEYSTORE", dangling)

    def fake_run_process(argv: list[str], *, env=None, timeout=120.0, max_bytes=mod.MAX_SUBPROCESS_BYTES):
        if argv[1:3] == ["run", "list"]:
            return mod.subprocess.CompletedProcess(argv, 0, json.dumps([{"databaseId": 9}]), "")
        if argv[1:3] == ["run", "download"]:
            dl_dir = Path(argv[argv.index("-D") + 1])
            (dl_dir / mod.UNSIGNED).write_bytes(unsigned_bytes)
            (dl_dir / (mod.UNSIGNED + ".sha256")).write_text(f"{unsigned_sha}  {mod.UNSIGNED}\n", encoding="utf-8")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        raise AssertionError(f"unexpected call: {argv}")

    monkeypatch.setattr(mod, "_run_process", fake_run_process)
    with pytest.raises(SystemExit, match="symlink"):
        mod.main([_VALID_SHA])


def test_apksigner_picks_highest_version_and_validates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sdk = _make_fake_sdk(tmp_path, "33.0.2")
    _make_fake_sdk(tmp_path, "35.0.0")
    monkeypatch.setenv("ANDROID_HOME", str(sdk))
    assert mod.apksigner() == sdk / "build-tools" / "35.0.0" / "apksigner"

    monkeypatch.setenv("ANDROID_HOME", "relative/sdk")
    with pytest.raises(SystemExit, match="absolute"):
        mod.apksigner()

    monkeypatch.setenv("ANDROID_HOME", f"{sdk}/../bad")
    with pytest.raises(SystemExit, match="traversal"):
        mod.apksigner()

    (sdk / "build-tools" / "35.0.0" / "apksigner").chmod(0o644)
    monkeypatch.setenv("ANDROID_HOME", str(sdk))
    with pytest.raises(SystemExit, match="executable"):
        mod.apksigner()


# ---------------------------------------------------------------------------
# HTTP / URL hardening tests
# ---------------------------------------------------------------------------


def test_validate_https_url_accepts_valid() -> None:
    assert mod.validate_https_url("https://api.github.com/repos/a/b", allowed_hosts={"api.github.com"})
    assert mod.validate_https_url("https://github.com:443/path?a=1&b=2")
    assert mod.validate_https_url("https://[::1]:8443/v1")
    assert mod.validate_https_url("https://127.0.0.1/health")


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.github.com/repos/a/b",
        "file:///etc/passwd",
        "ftp://github.com/file",
        "javascript:alert(1)",
        "//github.com/path",
        _join("https://", "user", ":", "pw", "@github.com/path"),
        _join("https://", "tok", "@github.com/path"),
        "https://github.com/path#frag",
        "https://github.com:/path",
        "https://github.com:0/path",
        "https://github.com:65536/path",
        "https://github.com:abc/path",
        "https://github.com\\@evil.example/path",
        "https://github.com/path with space",
        "https://github.com/path\r\nX-Evil: 1",
        "https://github.com/path\x00",
        "https://-bad.example/path",
        "https://a..b.example/path",
        "https://[fe80::1%25eth0]:443/path",
        "https:///no-host",
    ],
)
def test_validate_https_url_rejects_bad(bad_url: str) -> None:
    with pytest.raises(mod.FetchSignError):
        mod.validate_https_url(bad_url)


def test_validate_https_url_allowlist_and_length() -> None:
    with pytest.raises(mod.FetchSignError, match="allowlist"):
        mod.validate_https_url("https://evil.example/x", allowed_hosts={"api.github.com"})
    with pytest.raises(mod.FetchSignError, match="maximum length"):
        mod.validate_https_url("https://api.github.com/" + "a" * (mod.MAX_URL_LEN + 10))


def test_safe_redirect_handler_strips_creds_and_blocks_downgrade() -> None:
    handler = mod._SafeRedirectHandler(
        allowed_hosts={"api.github.com", "objects.githubusercontent.com"}, max_redirects=2
    )
    auth_val = _join("Bearer ", "tok_12345")
    cookie_val = _join("sid=", "sess_123")
    req = urllib.request.Request(
        "https://api.github.com/repos/o/r",
        headers={
            "Authorization": auth_val,
            "Proxy-Authorization": auth_val,
            "Cookie": cookie_val,
            "X-API-Key": _join("k_", "abc"),
            "Accept": "application/json",
        },
        method="GET",
    )
    msg = http.client.HTTPMessage()
    fp = io.BytesIO(b"")

    # Same-origin redirect keeps headers.
    r1 = handler.redirect_request(req, fp, 302, "Found", msg, "/repos/o/r/next")
    assert r1 is not None
    assert r1.full_url == "https://api.github.com/repos/o/r/next"
    assert r1.get_header("Authorization") == auth_val

    # Cross-origin redirect strips sensitive headers.
    r2 = handler.redirect_request(r1, fp, 302, "Found", msg, "https://objects.githubusercontent.com/blob")
    assert r2 is not None
    assert r2.get_header("Authorization") is None
    assert r2.get_header("Proxy-authorization") is None
    assert r2.get_header("Cookie") is None
    assert r2.get_header("X-api-key") is None
    assert r2.get_header("Accept") == "application/json"

    # Third redirect exceeds max_redirects=2.
    with pytest.raises(mod.FetchSignError, match="too many"):
        handler.redirect_request(r2, fp, 302, "Found", msg, "https://objects.githubusercontent.com/blob2")

    # Scheme downgrade blocked.
    h2 = mod._SafeRedirectHandler(max_redirects=2)
    with pytest.raises(mod.FetchSignError, match="https"):
        h2.redirect_request(req, fp, 302, "Found", msg, "http://api.github.com/downgrade")

    # Disallowed host blocked.
    h3 = mod._SafeRedirectHandler(allowed_hosts={"api.github.com"}, max_redirects=2)
    with pytest.raises(mod.FetchSignError, match="allowlist"):
        h3.redirect_request(req, fp, 302, "Found", msg, "https://evil.example/loot")

    # Non-GET/HEAD redirect blocked.
    post_req = urllib.request.Request("https://api.github.com/x", method="POST")
    with pytest.raises(mod.FetchSignError, match="method"):
        h2.redirect_request(post_req, fp, 307, "Temp", msg, "https://api.github.com/y")


def test_fetch_https_bytes_limits_tls_and_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    # Timeout validation.
    for bad_t in (True, False, 0, -1, math.nan, math.inf, mod.MAX_HTTP_TIMEOUT_S + 1, "5"):
        with pytest.raises(mod.FetchSignError):
            mod.fetch_https_bytes("https://api.github.com/ok", timeout=bad_t)

    # Byte cap validation.
    for bad_b in (True, 0, -10, mod.MAX_HTTP_RESPONSE_BYTES + 1):
        with pytest.raises(mod.FetchSignError):
            mod.fetch_https_bytes("https://api.github.com/ok", max_bytes=bad_b)

    # Weak TLS context rejected.
    ctx_no_verify = ssl.create_default_context()
    ctx_no_verify.check_hostname = False
    with pytest.raises(mod.FetchSignError, match="TLS"):
        mod.fetch_https_bytes("https://api.github.com/ok", ssl_context=ctx_no_verify)

    ctx_no_cert = ssl.create_default_context()
    ctx_no_cert.check_hostname = False
    ctx_no_cert.verify_mode = ssl.CERT_NONE
    with pytest.raises(mod.FetchSignError, match="TLS"):
        mod.fetch_https_bytes("https://api.github.com/ok", ssl_context=ctx_no_cert)

    # Header injection rejected.
    with pytest.raises(mod.FetchSignError):
        mod.fetch_https_bytes("https://api.github.com/ok", headers={"X-Test": "a\r\nX-Bad: 1"})

    # Oversize Content-Length rejected before reading body.
    resp_big_cl = _make_fake_response([b"abc"], {"Content-Length": "100"})
    monkeypatch.setattr(
        mod.urllib.request, "build_opener", lambda *a: type("O", (), {"open": lambda self, req, timeout: resp_big_cl})()
    )
    with pytest.raises(mod.FetchSignError, match="Content-Length"):
        mod.fetch_https_bytes("https://api.github.com/ok", max_bytes=10)
    assert resp_big_cl.closed

    # Conflicting Content-Length rejected.
    resp_conf = _make_fake_response([b"abc"], [("Content-Length", "3"), ("Content-Length", "4")])
    monkeypatch.setattr(
        mod.urllib.request, "build_opener", lambda *a: type("O", (), {"open": lambda self, req, timeout: resp_conf})()
    )
    with pytest.raises(mod.FetchSignError, match="conflicting"):
        mod.fetch_https_bytes("https://api.github.com/ok", max_bytes=10)

    # Oversize streamed response without Content-Length rejected.
    resp_chunk = _make_fake_response([b"12345", b"67890", b"!"])
    monkeypatch.setattr(
        mod.urllib.request, "build_opener", lambda *a: type("O", (), {"open": lambda self, req, timeout: resp_chunk})()
    )
    with pytest.raises(mod.FetchSignError, match="exceeds limit"):
        mod.fetch_https_bytes("https://api.github.com/ok", max_bytes=10)
    assert resp_chunk.closed

    # Truncated response rejected.
    resp_short = _make_fake_response([b"123"], {"Content-Length": "5"})
    monkeypatch.setattr(
        mod.urllib.request, "build_opener", lambda *a: type("O", (), {"open": lambda self, req, timeout: resp_short})()
    )
    with pytest.raises(mod.FetchSignError, match="truncated"):
        mod.fetch_https_bytes("https://api.github.com/ok", max_bytes=10)

    # Error message sanitization.
    leak = _join("Bearer ", "secret_tok_http_err")

    def boom_open(self, req, timeout):
        raise urllib.error.URLError(leak)

    monkeypatch.setattr(mod.urllib.request, "build_opener", lambda *a: type("O", (), {"open": boom_open})())
    with pytest.raises(mod.FetchSignError) as exc_info:
        mod.fetch_https_bytes("https://api.github.com/ok")
    assert "secret_tok_http_err" not in str(exc_info.value)

    # Valid fetch succeeds and closes response.
    resp_ok = _make_fake_response([b"hel", b"lo"], {"Content-Length": "5"})
    monkeypatch.setattr(
        mod.urllib.request, "build_opener", lambda *a: type("O", (), {"open": lambda self, req, timeout: resp_ok})()
    )
    assert mod.fetch_https_bytes("https://api.github.com/ok", max_bytes=10) == b"hello"
    assert resp_ok.closed


def test_validate_github_env_urls() -> None:
    mod._validate_github_env_urls({"GH_HOST": "github.com", "GITHUB_SERVER_URL": "https://github.com"})
    with pytest.raises(mod.FetchSignError):
        mod._validate_github_env_urls({"GH_HOST": "user@github.com"})
    with pytest.raises(mod.FetchSignError):
        mod._validate_github_env_urls({"GITHUB_API_URL": "http://api.github.com"})


# ---------------------------------------------------------------------------
# Crypto / hash / signer verification tests
# ---------------------------------------------------------------------------


def test_hash_digest_and_manifest_validation() -> None:
    d256 = "a" * 64
    d384 = "b" * 96
    d512 = "c" * 128
    assert mod._validate_hex_digest(d256, "sha256") == d256
    assert mod._validate_hex_digest(d384, "sha384") == d384
    assert mod._validate_hex_digest(d512, "sha512") == d512
    for alg in ("md5", "sha1", "crc32", ""):
        with pytest.raises(mod.FetchSignError, match="unsupported"):
            mod._validate_hex_digest(d256, alg)
    for bad in ("", "A" * 64, "g" * 64, "a" * 63):
        with pytest.raises(mod.FetchSignError):
            mod._validate_hex_digest(bad, "sha256")

    assert mod._parse_sha256_manifest(f"{d256}\n") == d256
    assert mod._parse_sha256_manifest(f"{d256}  {mod.UNSIGNED}\n") == d256
    assert mod._parse_sha256_manifest(f"{d256} *{mod.UNSIGNED}\n") == d256
    assert mod._parse_sha256_manifest(f"{d256}  ./{mod.UNSIGNED}\n") == d256
    for bad_m in (
        "",
        f"{d256}  other.apk\n",
        f"{d256}  ../{mod.UNSIGNED}\n",
        f"{d256}\n{d256}\n",
        f"sha256:{d256}\n",
        f"{'A' * 64}  {mod.UNSIGNED}\n",
        f"{d256}  {mod.UNSIGNED}\x00\n",
    ):
        with pytest.raises(mod.FetchSignError):
            mod._parse_sha256_manifest(bad_m)


def test_verify_file_digest_and_signer_use_compare_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []
    real_compare = hmac.compare_digest

    def spy_compare(a, b):
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(mod.hmac, "compare_digest", spy_compare)

    data = b"signed-payload-bytes"
    digest = hashlib.sha256(data).hexdigest()
    f = tmp_path / "payload.apk"
    f.write_bytes(data)

    got, size = mod.verify_file_digest(f, digest, algorithm="sha256", label="payload.apk")
    assert got == digest and size == len(data)
    assert calls[-1] == (digest, digest)

    with pytest.raises(mod.FetchSignError, match="mismatch"):
        mod.verify_file_digest(f, "0" * 64, algorithm="sha256", label="payload.apk")

    empty = tmp_path / "empty.apk"
    empty.write_bytes(b"")
    with pytest.raises(mod.FetchSignError, match="empty"):
        mod.verify_file_digest(empty, hashlib.sha256(b"").hexdigest(), label="empty.apk")

    mod._verify_signer_output(f"Signer #1 certificate SHA-256 digest: {_VALID_PIN}\n")
    assert calls[-1] == (_VALID_PIN, _VALID_PIN)

    for bad_certs in (
        "",
        "no digest here\n",
        f"Signer #1 certificate SHA-256 digest: {_VALID_PIN} trailing\n",
        f"Signer #1 certificate SHA-256 digest: {_VALID_PIN}\nSigner #2 certificate SHA-256 digest: {'2' * 64}\n",
        f"Signer #1 certificate SHA-256 digest: {'3' * 64}\n",
    ):
        with pytest.raises(mod.FetchSignError):
            mod._verify_signer_output(bad_certs)


# ---------------------------------------------------------------------------
# Safe I/O tests
# ---------------------------------------------------------------------------


def test_safe_io_symlinks_hardlinks_traversal_and_utf8(tmp_path: Path) -> None:
    real = tmp_path / "real.bin"
    real.write_bytes(b"hello")
    sym = tmp_path / "sym.bin"
    sym.symlink_to(real)
    hard = tmp_path / "hard.bin"
    os.link(real, hard)

    with pytest.raises(mod.FetchSignError, match="symlink"):
        mod._read_regular_bytes(sym, max_bytes=100, label="sym")
    with pytest.raises(mod.FetchSignError, match="hard-linked"):
        mod._read_regular_bytes(hard, max_bytes=100, label="hard")
    with pytest.raises(mod.FetchSignError, match="hard-linked"):
        mod._read_regular_bytes(real, max_bytes=100, label="real")
    hard.unlink()

    with pytest.raises(mod.FetchSignError, match="maximum size"):
        mod._read_regular_bytes(real, max_bytes=2, label="real")

    bad_utf8 = tmp_path / "bad.txt"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(mod.FetchSignError, match="UTF-8"):
        mod._read_regular_text(bad_utf8, max_bytes=100, label="bad")

    with pytest.raises(mod.FetchSignError):
        mod._open_regular_in_dir(tmp_path, "../escape", max_bytes=100, label="escape")
    with pytest.raises(mod.FetchSignError, match="symlink"):
        mod._open_regular_in_dir(tmp_path, "sym.bin", max_bytes=100, label="sym")
    with pytest.raises(mod.FetchSignError, match="cannot resolve"):
        mod._open_regular_in_dir(tmp_path / "missing-dir", "a.bin", max_bytes=100, label="a")


def test_atomic_copy_and_install_private_perms(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    src = src_dir / "item.apk"
    data = b"verified-content"
    src.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()

    dest_dir = tmp_path / "dst"
    dest = dest_dir / "item.apk"

    # Bad digest must not leave target or .tmp files.
    with pytest.raises(mod.FetchSignError, match="mismatch"):
        mod._atomic_copy_verified(src_dir, "item.apk", dest, expected_sha256="0" * 64, label="item")
    assert not dest.exists()
    assert not list(dest_dir.glob("*.tmp"))

    # Valid atomic copy sets 0600 on file and 0700 on dir.
    assert mod._atomic_copy_verified(src_dir, "item.apk", dest, expected_sha256=digest, label="item") == digest
    assert dest.read_bytes() == data
    assert stat.S_IMODE(os.lstat(dest_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600

    # Refuses symlink target.
    sym_dest = dest_dir / "sym.apk"
    sym_dest.symlink_to(dest)
    with pytest.raises(mod.FetchSignError, match="symlink"):
        mod._atomic_copy_verified(src_dir, "item.apk", sym_dest, expected_sha256=digest, label="item")

    # Atomic install moves file with 0600.
    staged = dest_dir / "staged.apk"
    staged.write_bytes(b"new-signed")
    staged.chmod(0o644)
    mod._atomic_install_file(staged, dest, mode=0o600, label="signed APK")
    assert not staged.exists()
    assert dest.read_bytes() == b"new-signed"
    assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600


# ---------------------------------------------------------------------------
# JSON pre-parse and dup_key tests
# ---------------------------------------------------------------------------


def test_parse_json_strict_and_run_for(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mod.parse_json_strict('[{"databaseId": 123}]') == [{"databaseId": 123}]

    for bad_json, match, max_b in [
        ('{"a": 1, "a": 2}', "dup_key", 4096),
        ('{"a": 1, "\\u0061": 2}', "dup_key", 4096),
        ("[" * 100 + "]" * 100, "depth", 4096),
        ("[" * 5000 + "]" * 5000, "depth", 65536),
        ('{"a": NaN}', "token|constant", 4096),
        ('{"a": Infinity}', "token|constant", 4096),
        ('{"a": 1e99999999999}', "exponent", 4096),
        ("[" + ",".join(["1"] * 200) + "]", "node count", 4096),
        ('"' + "a" * 5000 + '"', "exceeds", 4096),
        ('{"a": "\\uD800"}', "surrogate", 4096),
        ('{"a": "bad\x01ctrl"}', "control", 4096),
        ('{"a": [1, 2}', "mismatched", 4096),
        ('{"a": 1', "unterminated", 4096),
        ("1" * 4301, "digit count", 8192),
    ]:
        with pytest.raises(mod.FetchSignError, match=match):
            mod.parse_json_strict(bad_json, max_bytes=max_b, max_depth=64, max_nodes=100)

    # run_for rejects malformed databaseId values including bool.
    for payload in (
        '[{"databaseId": true}]',
        '[{"databaseId": "123"}]',
        '[{"databaseId": 0}]',
        '[{"databaseId": -5}]',
        '[{"databaseId": 1, "databaseId": 2}]',
        "{}",
        "[{}]",
    ):
        monkeypatch.setattr(mod, "gh", lambda *a, _p=payload: _p)
        with pytest.raises(SystemExit):
            mod.run_for(_VALID_SHA)


# ---------------------------------------------------------------------------
# Input / env / HOME / subprocess tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_char",
    ["\x00", "\r", "\n", "\x1b", "\x85", "\ud800", "\u202e", "\ufeff", "\u2028", "\u2029", "\u200b"],
)
def test_validation_rejects_forbidden_unicode(bad_char: str) -> None:
    with pytest.raises(mod.FetchSignError):
        mod._validate_home_path(f"/tmp/home{bad_char}")
    with pytest.raises(mod.FetchSignError):
        mod._validate_raw_path(f"/tmp/file{bad_char}.apk", "apk")
    with pytest.raises(mod.FetchSignError):
        mod._validate_sha("a" * 39 + bad_char)
    with pytest.raises(mod.FetchSignError):
        mod.validate_https_url(f"https://api.github.com/{bad_char}")


def test_home_env_and_subprocess_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad_home in ("relative/home", "~/home", "-flag", "/tmp/../escape", ""):
        with pytest.raises(mod.FetchSignError):
            mod._validate_home_path(bad_home)

    with pytest.raises(mod.FetchSignError):
        mod.scrubbed_env({"STAYTURGID_AGENT_KEYSTORE_PASSWORD": _join("a", "b")})
    with pytest.raises(mod.FetchSignError):
        mod.scrubbed_env({"GH_TOKEN": _join("t", "1")}, drop_token=True)

    # Subclass rejection.
    with pytest.raises(mod.FetchSignError):
        mod._validate_sha(_StrSub(_VALID_SHA))
    with pytest.raises(mod.FetchSignError):
        mod._validate_int(_IntSub(1), "x", min_val=0, max_val=10)
    with pytest.raises(mod.FetchSignError):
        mod._validate_timeout(_FloatSub(1.0))

    # Subprocess timeout kills runaway process.
    with pytest.raises(TimeoutError):
        mod._run_process([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.2)

    # Subprocess output cap.
    with pytest.raises(mod.FetchSignError, match="exceeded"):
        mod._run_process([sys.executable, "-c", "import sys; sys.stdout.write('x' * 4096)"], max_bytes=256)


# ---------------------------------------------------------------------------
# Day-1 diagnostic sanitizer tests
# ---------------------------------------------------------------------------


def _build_secret_probes() -> list[tuple[str, str, str]]:
    pem_begin = _join("-----BEGIN ", "RSA ", "PRIV", "ATE ", "KEY-----")
    pem_end = _join("-----END ", "RSA ", "PRIV", "ATE ", "KEY-----")
    openssh_begin = _join("-----BEGIN ", "OPENSSH ", "PRIV", "ATE ", "KEY-----")
    openssh_end = _join("-----END ", "OPENSSH ", "PRIV", "ATE ", "KEY-----")
    pgp_begin = _join("-----BEGIN ", "PGP ", "PRIV", "ATE ", "KEY ", "BLOCK-----")
    pgp_end = _join("-----END ", "PGP ", "PRIV", "ATE ", "KEY ", "BLOCK-----")
    aws_key = _join("AK", "IA", "0123", "4567", "89AB", "CDEF")
    aws_sts = _join("AS", "IA", "FEDC", "BA98", "7654", "3210")
    gh_pat = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    gh_fine = _join("github", "_pat_", "11AA22BB", "33CC44DD", "55EE66FF", "77GG88HH")
    gl_pat = _join("gl", "pat-", "AbCdEf0123456789xyzw")
    oai_key = _join("sk", "-", "AbCdEfGhIjKlMnOpQrStUvWxYz01234")
    ant_key = _join("sk", "-ant-", "api03-AbCdEfGhIjKlMnOpQr")
    proj_key = _join("sk", "-proj-", "AbCdEfGhIjKlMnOpQrStUv")
    stripe_live = _join("sk", "_live_", "0123456789AbCdEfGhIj")
    stripe_rk = _join("rk", "_live_", "0123456789AbCdEfGhIj")
    gcp_key = _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz01")
    slack_key = _join("xo", "xb-", "1234567890-abcdef1234")
    slack_hook = _join(
        "https://", "hooks.", "slack.com/", "services/", "T00000000/", "B00000000/", "XXXXXXXX", "XXXXXXXX", "XXXXXXXX"
    )
    hf_key = _join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz")
    npm_key = _join("npm", "_", "0123456789AbCdEfGhIjKlMn")
    sg_key = _join("SG", ".", "AbCdEfGhIjKlMnOpQr", ".", "StUvWxYz0123456789")
    jwt = _join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y")
    basic_b64 = base64.b64encode(_join("admin", ":", "s3cr3t", "val").encode("ascii")).decode("ascii")
    pem_body = _join("MI", "IE", "owIBAAKCAQEAtestbody")
    sigv4_scheme = _join("AWS4", "-HMAC-", "SHA256")
    sigv4_cred = _join("Cred", "ential", "=")
    sigv4_sig = _join("Sign", "ature", "=")
    sigv4_scope = _join("/20260101/us-east-1/s3/", "aws4", "_request")
    sigv4_short_scope = _join("/d/r/s/", "aws4", "_request")
    return [
        ("uri_basic", _join("http://", "alice", ":", "s3cr3t", "@db.local:5432/app"), "s3cr3t"),
        ("uri_https", _join("https://", "bob", ":", "pw999", "@api.example/v1"), "pw999"),
        ("uri_empty_user", _join("redis://", ":", "redispw", "@127.0.0.1:6379/0"), "redispw"),
        ("uri_token_only", _join("https://", "tokonly99", "@api.example/v1"), "tokonly99"),
        ("uri_at_in_pw", _join("https://", "u", ":", "p@ssword!", "@host.local/path"), "p@ssword!"),
        ("uri_slash_in_pw", _join("https://", "alice", ":", "sec/retpw", "@host.local/path"), "sec/retpw"),
        ("slash_only_pw_1", _join("https://", "alice", ":/", "@host.local/path"), "alice:/"),
        ("slash_only_pw_2", _join("https://", "alice", "://", "@host.local/path"), "alice://"),
        ("slash_only_pw_empty_u", _join("http://", ":/", "@host.local/path"), ":/@"),
        ("slash_only_pw_pct1", _join("https%3A%2F%2F", "alice", "%3A%2F", "%40host.local"), "alice%3A%2F"),
        ("at_slash_bare_uri", _join("https://", "alice", ":", "barepw", "@/path"), "barepw"),
        ("at_slash_bare_token", _join("alice", ":", "baretok9", "@/"), "baretok9"),
        ("redacted_scheme_creds", _join("[REDACTED]://", "alice", ":", "smugpw", "@host.local/a"), "smugpw"),
        (
            "q_next_pct1",
            _join("https://app.local/cb?next=http%3A%2F%2F", "alice", "%3A", "pct1pw", "%40db.local%2Fa&ok=1"),
            "pct1pw",
        ),
        (
            "q_next_pct2",
            _join(
                "https://app.local/cb?next=http%253A%252F%252F", "alice", "%253A", "pct2pw", "%2540db.local%252Fa&ok=1"
            ),
            "pct2pw",
        ),
        ("bare_q_next_enc", _join("next=", "alice", "%3A", "bnextpw", "%40db.local"), "bnextpw"),
        ("bare_q_next_enc_scheme", _join("next=https%3A%2F%2F", "alice", "%3A", "bsnextpw", "%40db.local"), "bsnextpw"),
        ("proto_rel_creds", _join("next=//", "alice", ":", "protopw", "@evil.local/x"), "protopw"),
        ("eq_dbl_slash_query", _join("https://host.local/api?to", "ken=//", "qssSecret99&ok=1"), "qssSecret99"),
        ("eq_dbl_slash_path", _join("https://host.local/api?api_", "key=//", "dir/sec88&ok=1"), "sec88"),
        ("eq_dbl_slash_bare_tok", _join("to", "ken=//", "bareSS77"), "bareSS77"),
        ("eq_dbl_slash_bare_pw", _join("pass", "word", "=//", "barePassSS"), "barePassSS"),
        ("pct_kv_token", _join("https://host.local/?to", "ken%3D", "pctKvSecret&a=1"), "pctKvSecret"),
        ("q_pct5f", _join("https://host.local/api?access%5Fto", "ken=", "pct5fSec1&ok=1"), "pct5fSec1"),
        ("q_pct255f", _join("https://host.local/api?access%255Fto", "ken=", "pct255fSec2&ok=1"), "pct255fSec2"),
        ("q_pct5f_api_key", _join("https://host.local/api?api%5F", "key%3D", "pct5fApi3%26ok%3D1"), "pct5fApi3"),
        ("matrix_jsess", _join("https://host.local/app;jsession", "id=", "jsessSec4?ok=1"), "jsessSec4"),
        ("matrix_jsess_enc", _join("https://host.local/app%3Bjsession", "id%3D", "jsessEnc5%26ok%3D1"), "jsessEnc5"),
        ("bare_pct23_id", _join("app.example/cb%23id_to", "ken=", "pct23IdSec6"), "pct23IdSec6"),
        ("bare_pct23_id_enc", _join("app.example/cb%23id_to", "ken%3D", "pct23IdEnc7%26x%3D1"), "pct23IdEnc7"),
        ("bare_pct2523_id", _join("app.example/cb%2523id_to", "ken=", "pct2523IdSec8"), "pct2523IdSec8"),
        (
            "bare_pct2523_id_enc",
            _join("app.example/cb%2523id_to", "ken%253D", "pct2523IdEnc9%2526x%253D1"),
            "pct2523IdEnc9",
        ),
        ("bare_q_acc_pct", _join("cb%3Faccess_to", "ken%3D", "accPctSec10%26ok%3D1"), "accPctSec10"),
        ("bare_q_acc_pct2", _join("cb%253Faccess%255Fto", "ken%253D", "accPct2Sec11%2526ok%253D1"), "accPct2Sec11"),
        ("kv_pw", _join("pass", "word", "=", "kvVal123"), "kvVal123"),
        ("kv_json_pw", _join('{"pass', 'word": "', 'jsonVal888"}'), "jsonVal888"),
        ("kv_json_esc_token", _join('{\\"to', 'ken\\": \\"', 'escTok777\\"}'), "escTok777"),
        ("kv_client_secret", _join("client_", "secret", "=", "clSec666"), "clSec666"),
        ("auth_bearer_plain", _join("Authorization: ", "Bearer ", "tok_plain_12345"), "tok_plain_12345"),
        ("auth_basic_plain", _join("Authorization: ", "Basic ", basic_b64), basic_b64),
        ("proxy_auth_bearer", _join("Proxy-Authorization: ", "Bearer ", "proxytok_555"), "proxytok_555"),
        (
            "auth_digest",
            _join('Authorization: Digest username="adm", realm="ci", nonce="n1", response="', 'deadbeef1234"'),
            "deadbeef1234",
        ),
        (
            "auth_hawk",
            _join('Authorization: Hawk id="u1", ts="123", nonce="n1", mac="', 'hawkmac9988"'),
            "hawkmac9988",
        ),
        (
            "auth_sigv4",
            _join(
                "Authorization: ",
                sigv4_scheme,
                " ",
                sigv4_cred,
                aws_key,
                sigv4_scope,
                ", SignedHeaders=host, ",
                sigv4_sig,
                "abcd",
                "1234ef",
            ),
            _join("abcd", "1234ef"),
        ),
        ("cookie_header", _join("Cookie: session_id=", "sess_abc123; other=val99"), "sess_abc123"),
        ("x_api_key_header", _join("X-API-Key: ", "xak_secret_42"), "xak_secret_42"),
        ("standalone_bearer", _join("failed with Bearer ", "sb_tok_987654"), "sb_tok_987654"),
        ("standalone_basic", _join("header Basic ", basic_b64), basic_b64),
        ("standalone_digest", _join('Digest username="adm", response="', 'digresp99"'), "digresp99"),
        ("standalone_hawk", _join('Hawk id="adm", mac="', 'hawkresp99"'), "hawkresp99"),
        (
            "standalone_sigv4",
            _join(sigv4_scheme, " ", sigv4_cred, aws_key, sigv4_short_scope, ", ", sigv4_sig, "sig", "9988"),
            _join("sig", "9988"),
        ),
        ("standalone_sigv4_cred", _join(sigv4_cred, aws_key, sigv4_scope), aws_key),
        ("pem_rsa", _join(pem_begin, "\n", pem_body, "\n", pem_end), pem_body),
        ("pem_openssh", _join(openssh_begin, "\\n", pem_body, "\\n", openssh_end), pem_body),
        ("pem_pgp", _join(pgp_begin, "\n", pem_body, "\n", pgp_end), pem_body),
        ("pem_unclosed", _join(pem_begin, "\n", pem_body, "truncated"), pem_body),
        ("key_aws_id", _join("key=", aws_key), aws_key),
        ("key_aws_sts", _join("id ", aws_sts), aws_sts),
        ("key_gh_pat", _join("err ", gh_pat), gh_pat),
        ("key_gh_fine", _join("err ", gh_fine), gh_fine),
        ("key_gl_pat", _join("err ", gl_pat), gl_pat),
        ("key_openai", _join("err ", oai_key), oai_key),
        ("key_anthropic", _join("err ", ant_key), ant_key),
        ("key_proj", _join("err ", proj_key), proj_key),
        ("key_stripe_live", _join("err ", stripe_live), stripe_live),
        ("key_stripe_rk", _join("err ", stripe_rk), stripe_rk),
        ("key_gcp", _join("err ", gcp_key), gcp_key),
        ("key_slack", _join("err ", slack_key), slack_key),
        ("key_slack_hook", _join("POST ", slack_hook), "XXXXXXXXXXXXXXXXXXXXXXXX"),
        ("key_hf", _join("err ", hf_key), hf_key),
        ("key_npm", _join("err ", npm_key), npm_key),
        ("key_sendgrid", _join("err ", sg_key), sg_key),
        ("key_jwt", _join("err ", jwt), jwt),
    ]


def test_sanitizer_all_core_probes_and_idempotency() -> None:
    probes = _build_secret_probes()
    assert len(probes) >= 46
    for probe_id, raw, secret in probes:
        out = mod._sanitize_diag(raw)
        assert secret not in out, f"{probe_id} leaked secret: {out!r}"
        assert "[REDACTED]" in out, f"{probe_id} missing [REDACTED]: {out!r}"
        assert "]]" not in out, f"{probe_id} doubled bracket: {out!r}"
        assert "[REDACTED][REDACTED]" not in out, f"{probe_id} repeated REDACTED: {out!r}"
        assert mod._sanitize_diag(out) == out, f"{probe_id} not idempotent: {out!r}"


def test_sanitizer_auth_quoted_and_json_escaped() -> None:
    cases = [
        (
            "auth_quoted_double",
            _join('{"Authorization": "Bearer ', 'q_sec_111", "Accept": "application/json"}'),
            "q_sec_111",
            '"Accept": "application/json"',
        ),
        (
            "auth_quoted_single",
            _join("{'Proxy-Authorization': 'Basic ", "c2VjcmV0OnB3', 'Host': 'gh'}"),
            "c2VjcmV0OnB3",
            "'Host': 'gh'",
        ),
        (
            "auth_quoted_embedded_esc",
            _join('{"Authorization": "Digest realm=\\"gh\\", response=\\"', 'dig_esc_222\\"", "ok": 1}'),
            "dig_esc_222",
            '"ok": 1',
        ),
        (
            "auth_json_esc_bearer",
            _join('{"headers": "{\\"Authorization\\": \\"Bearer ', 'esc_sec_333\\", \\"Host\\": \\"gh\\"}"}'),
            "esc_sec_333",
            '\\"Host\\": \\"gh\\"',
        ),
        (
            "proxy_auth_json_esc",
            _join('{\\"Proxy-Authorization\\": \\"Bearer ', 'pesc_sec_444\\", \\"X-Id\\": \\"7\\"}'),
            "pesc_sec_444",
            '\\"X-Id\\": \\"7\\"',
        ),
        (
            "auth_json_esc_nested_quote",
            _join('{"h": "{\\"Authorization\\": \\"Digest resp=\\\\\\"', 'nesc_555\\\\\\"\\", \\"k\\": \\"v\\"}"}'),
            "nesc_555",
            '\\"k\\": \\"v\\"',
        ),
        (
            "auth_json_esc_truncated_inner",
            _join('{"headers": "{\\"Authorization\\": \\"Bearer ', 'trunc_666"}'),
            "trunc_666",
            '{"headers":',
        ),
        (
            "auth_json_double_escaped",
            _join('\\\\\\"Authorization\\\\\\": \\\\\\"Bearer ', 'dbl_esc_777\\\\\\"'),
            "dbl_esc_777",
            "Authorization",
        ),
    ]
    for cid, raw, secret, keep in cases:
        out = mod._sanitize_diag(raw)
        assert secret not in out, f"{cid} leaked secret: {out!r}"
        assert keep in out, f"{cid} lost context: {out!r}"
        assert "]]" not in out, f"{cid} doubled bracket: {out!r}"
        assert mod._sanitize_diag(out) == out, f"{cid} not idempotent: {out!r}"


def test_sanitizer_red_smug_no_double_brackets() -> None:
    cases = [
        (_join("Authorization: [REDACTED] ", "smuggled_tok_1"), "smuggled_tok_1"),
        (_join("Authorization: [REDACTED] Bearer ", "smuggled_tok_2"), "smuggled_tok_2"),
        (_join("Authorization: Bearer [REDACTED] ", "smuggled_tok_3"), "smuggled_tok_3"),
        (_join("Authorization: [REDACTED]] ", "smuggled_tok_4"), "smuggled_tok_4"),
        (_join('{"Authorization": "[REDACTED] ', 'smuggled_tok_5"}'), "smuggled_tok_5"),
        (_join('\\"Authorization\\": \\"[REDACTED] ', 'smuggled_tok_6\\"'), "smuggled_tok_6"),
        (_join("Proxy-Authorization: [REDACTED]] ", "smuggled_tok_7"), "smuggled_tok_7"),
        (_join("Bearer [REDACTED] ", "smuggled_bare_1"), "smuggled_bare_1"),
        (_join("Bearer [REDACTED]] ", "smuggled_bare_2"), "smuggled_bare_2"),
        (_join('Bearer "[REDACTED]" ', "smuggled_bare_3"), "smuggled_bare_3"),
        (_join("Basic [REDACTED] ", "smuggled_basic_1"), "smuggled_basic_1"),
        (_join('Digest [REDACTED] username="adm", response="', 'smuggled_dig_1"'), "smuggled_dig_1"),
        (_join('Hawk [REDACTED] id="adm", mac="', 'smuggled_hawk_1"'), "smuggled_hawk_1"),
        (_join('Authorization: "[REDACTED]" ', "smuggled_quote_1"), "smuggled_quote_1"),
        (_join('Authorization: "[REDACTED]" Bearer ', "smuggled_quote_2"), "smuggled_quote_2"),
        (_join("Authorization: '[REDACTED]' ", "smuggled_quote_3"), "smuggled_quote_3"),
        (_join('Authorization: "[REDACTED]""', 'smuggled_quote_4"'), "smuggled_quote_4"),
        (_join("https://app.local/cb?next=[REDACTED]%40", "smuggled_next_1", "%40db.local&ok=1"), "smuggled_next_1"),
        (
            _join("https://app.local/cb?next=[REDACTED]%2540", "smuggled_next_2", "%2540db.local&ok=1"),
            "smuggled_next_2",
        ),
        (
            _join("https://app.local/cb?next=http%3A%2F%2F[REDACTED]%40", "smuggled_next_3", "%40db.local&ok=1"),
            "smuggled_next_3",
        ),
        (
            _join("https://app.local/cb?next=http%3A%2F%2F[REDACTED]%40", "smuggled_next_4", "%2540db.local&ok=1"),
            "smuggled_next_4",
        ),
        (_join("next=//[REDACTED]@", "smuggled_proto_1", "@db.local/x"), "smuggled_proto_1"),
        (_join("next=[REDACTED]@", "smuggled_raw_1", "@db.local"), "smuggled_raw_1"),
        (_join("https://app.local/?to", "ken=//[REDACTED]", "smuggled_ss_1&ok=1"), "smuggled_ss_1"),
        (_join('{"m":"Authorization: \\"[REDACTED]\\" ', 'smuggled_json_q1"}'), "smuggled_json_q1"),
        ("Authorization: [REDACTED]]", None),
        ('Authorization: "[REDACTED]"', None),
        ("Bearer [REDACTED]]", None),
        ("Basic [REDACTED]]", None),
        ("Digest [REDACTED]]", None),
        ("token=[REDACTED]]", None),
    ]
    for raw, secret in cases:
        out = mod._sanitize_diag(raw)
        if secret is not None:
            assert secret not in out, f"smuggling leaked {secret!r}: {out!r}"
        assert "]]" not in out, f"double bracket found in {out!r} (from {raw!r})"
        assert "[REDACTED][REDACTED]" not in out, f"repeated REDACTED in {out!r}"
        assert mod._sanitize_diag(out) == out, f"not idempotent: {raw!r} -> {out!r}"


def test_sanitizer_ansi_controls_active_secrets_and_benign() -> None:
    seqs = [
        "\x1b[31m",
        "\x1b[0m",
        "\x1b[1;33m",
        "\x1b[38;5;196m",
        "\x1b[38;2;255;0;0m",
        "\x1b[2J",
        "\x1b[?25l",
        "\x9b31m",
        "\x1b]0;evil-title\x07",
        "\x1b]8;;https://evil.example\x1b\\",
        "\x9d0;c1-osc\x9c",
        "\x1bPdcs\x1b\\",
        "\x1b_apc\x1b\\",
        "\x1b^pm\x1b\\",
        "\x1bXsos\x1b\\",
        "\x1bc",
        "\x00",
        "\x07",
        "\x08",
        "\x0b",
        "\x0c",
        "\r\n",
        "\x7f",
        "\x85",
        "\u200b",
        "\u200e",
        "\u202a",
        "\u202e",
        "\u2066",
        "\u2069",
        "\ufeff",
        "\u2028",
        "\u2029",
        "\ud800",
        "\udfff",
    ]
    for seq in seqs:
        out = mod._sanitize_diag(f"pre{seq}post")
        assert "pre" in out and "post" in out
        assert all(unicodedata.category(ch) not in _FORBIDDEN_CATS for ch in out)
        assert mod._sanitize_diag(out) == out

    smuggled_key = _join("AK", "\u200b", "IA", "0123", "4567", "89AB", "CDEF")
    assert mod._sanitize_diag(smuggled_key) == "[REDACTED]"

    dyn_secret = _join("dyn_", "val_xyz", "_99")
    assert dyn_secret not in mod._sanitize_diag(f"err {dyn_secret}", secrets=(dyn_secret,))
    esc_secret = _join("esc\x1b", "[31m", "val_88")
    assert "val_88" not in mod._sanitize_diag(f"err {esc_secret}", secrets=(esc_secret,))

    benign = [
        "run 42: signed app-release.apk",
        "SHA-256 mismatch for app-release-unsigned.apk",
        "HTTP 503 Service Unavailable",
        "Connection reset by peer (timeout=60s)",
        "https://example.com/@alice/posts/1",
        "http://[::1]:5080/@alice/repo",
        "https://example.com:8443/api/v1/health?email=ops%40example.com&ok=1",
        "mailto:ops@example.com",
        "git@github.com:djbclark/stayturgid.git",
        "Basic auth required; Authorization header missing",
        "Digest mismatch detected while verifying bundle",
    ]
    for msg in benign:
        assert mod._sanitize_diag(msg) == msg


def test_sanitizer_50k_redos_under_100ms() -> None:
    pem_begin = _join("-----BEGIN ", "RSA ", "PRIV", "ATE ", "KEY-----")
    adv_inputs = [
        _join("to", "ken=") * 9000,
        _join("to", "ken=s&") * 7500,
        pem_begin * 2000,
        "https://h.local/?" + "a=1&" * 13000,
        "Authorization: Bearer a\n" * 2500,
        "Authorization: " + "\n" * 50000,
        "https://" + "a@" * 26000 + "h",
        "https://" * 7000 + "@",
        "https://@" * 5556,
        "https://a@" * 5000,
        "https://a@" * 8000,
        "http://a:" + "a" * 60000,
        "http://a:" + "/" * 60000 + "@h",
        "http%3A%2F%2F" * 4500 + "%40h",
        "https%3A%2F%2F%40" * 2942,
        "http%253A%252F%252F" * 3000 + "%2540h",
        "https%253A%252F%252F%2540" * 2000,
        "\x1b[" + "0" * 60000,
        "\x1b]" + "a" * 60000,
        '\\"Authorization\\": \\"' + "\\\\" * 30000,
        "Authorization: " + "[REDACTED] " * 5500,
        "Bearer " + "[REDACTED] " * 5500,
        "Digest " + "a=b, " * 12000,
        "Hawk " + "a=b, " * 12000,
        "a_" * 30000 + _join("to", "ken=") + "s" * 100,
        "a%5F" * 14000 + _join("to", "ken=") + "s" * 50,
        "%23id_to" + "ken=" + "a" * 60000,
        "next=[REDACTED]" + "%40a" * 18000,
        "eyJ" * 20000,
        "eyJ." * 15000,
        _join("to", "ken=//") + "a" * 60000,
        "\u202e\u200b\x85\u2028\u2029\ufeff" * 10000,
        " a:b" * 12500 + "@h",
        "u%3A" + "p%40" * 13000,
        "--token --token " * 3200,
    ]
    for idx, payload in enumerate(adv_inputs):
        assert len(payload) >= 50000, f"payload {idx} too short: {len(payload)}"
        t0 = time.perf_counter()
        out = mod._sanitize_diag(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.08, f"adversarial input {idx} took {elapsed:.4f}s"
        assert isinstance(out, str)


def test_sanitizer_wave2_residual_leaks_and_idem() -> None:
    xai_tok = _join("xa", "i-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    ya29_tok = _join("ya", "29.", "a0AfH6SMBxAbCdEfGhIjKlMnOpQrStUvWxYz012345")
    discord_tok = _join("MTIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "AbCdEfGhIjKlMnOpQrStUvWxYz012345")
    discord_mfa = _join("mf", "a.", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf")
    cases = [
        ("bare_u_p_host_port", _join("alice", ":", "bareHostPw1", "@db.example:5432/app"), "bareHostPw1"),
        ("bare_u_p_host_path", _join("alice", ":", "bareHostPw2", "@api.example/v1"), "bareHostPw2"),
        ("bare_u_p_host_plain", _join("alice", ":", "bareHostPw3", "@db.example"), "bareHostPw3"),
        ("bare_u_p_host_pct1", _join("alice", "%3A", "barePct1Pw", "%40db.example%2Fa"), "barePct1Pw"),
        ("bare_u_p_host_pct2", _join("alice", "%253A", "barePct2Pw", "%2540db.example%252Fa"), "barePct2Pw"),
        ("q_code", _join("https://app.example/cb?code=", "qCodeSec1&state=1"), "qCodeSec1"),
        ("q_code_pct1", _join("cb%3Fcode%3D", "qCodePctSec2%26ok%3D1"), "qCodePctSec2"),
        ("q_key", _join("https://api.example/v1?key=", "qKeySec1&ok=1"), "qKeySec1"),
        ("q_key_pct1", _join("api%3Fkey%3D", "qKeyPctSec2%26ok%3D1"), "qKeyPctSec2"),
        ("q_pass_pct1", _join("api%3Fpass%3D", "qPassPctSec3%26ok%3D1"), "qPassPctSec3"),
        (
            "q_next_pct1_mixed_1",
            _join("https://app.example/cb?next=https%3A//", "alice", "%3A", "mixPct1Pw", "%40db.example/a"),
            "mixPct1Pw",
        ),
        (
            "q_next_pct1_mixed_2",
            _join("https://app.example/cb?next=https:%2F%2F", "alice", "%3A", "mixPct2Pw", "%40db.example/a"),
            "mixPct2Pw",
        ),
        (
            "q_next_pct1_redirect_uri",
            _join("https://app.example/cb?redirect_uri=https%3A%2F%2F", "alice", "%3A", "redirPw", "%40db.example%2Fa"),
            "redirPw",
        ),
        (
            "q_next_pct1_proto_rel",
            _join("https://app.example/cb?next=//", "alice", "%3A", "protoEncPw", "%40db.example/a"),
            "protoEncPw",
        ),
        (
            "q_next_pct2_alt_param",
            _join("https://app.example/cb?foo=", "alice", "%253A", "altPct2Pw", "%2540db.example%252Fa"),
            "altPct2Pw",
        ),
        ("bare_q_enc_1_tok", _join("cb%3Fto", "ken%3D", "bareQTok1"), "bareQTok1"),
        ("bare_q_enc_1_code", _join("cb%3Fcode%3D", "bareQCode1"), "bareQCode1"),
        ("bare_q_enc_1_key", _join("cb%3Fkey%3D", "bareQKey1"), "bareQKey1"),
        ("bare_q_enc_1_pass", _join("cb%3Fpass%3D", "bareQPass1"), "bareQPass1"),
        ("bare_q_enc_1_url", _join("url%3Dhttps%3A%2F%2Fhost.example%2F%3Fcode%3D", "bareQUrl1"), "bareQUrl1"),
        ("pfx_xai", f"err {xai_tok}", xai_tok),
        ("pfx_ya29", f"err {ya29_tok}", ya29_tok),
        ("pfx_discord", f"err {discord_tok}", discord_tok),
        ("pfx_discord_mfa", f"err {discord_mfa}", discord_mfa),
        ("dbl_brack_tok_1", _join("to", "ken=[[REDACTED]]", "dblSmug1"), "dblSmug1"),
        ("dbl_brack_tok_2", _join("to", "ken=[REDACTED]]", "dblSmug2"), "dblSmug2"),
        ("dbl_brack_tok_3", _join("to", "ken=[REDACTED]", "dblSmug3"), "dblSmug3"),
        ("dbl_brack_tok_4", _join("to", "ken=[[REDACTED][REDACTED]]", "dblSmug4"), "dblSmug4"),
        ("dbl_brack_tok_5", _join("to", "ken=[REDACTED][[REDACTED]]", "dblSmug5"), "dblSmug5"),
        ("red_smug_at_slash_1", _join("[REDACTED]@", "atSlashSmug1", "@/"), "atSlashSmug1"),
        ("red_smug_at_slash_2", _join("[REDACTED]]@", "atSlashSmug2", "@/"), "atSlashSmug2"),
        ("red_smug_at_slash_3", _join("user:[REDACTED]@", "atSlashSmug3", "@/"), "atSlashSmug3"),
        ("red_smug_at_slash_4", _join("[REDACTED]:", "atSlashSmug4", "@/"), "atSlashSmug4"),
        ("red_smug_at_slash_5", _join("[REDACTED]", "atSlashSmug5", "@/"), "atSlashSmug5"),
        ("red_smug_at_slash_6", _join("a/[REDACTED]@", "atSlashSmug6", "@/"), "atSlashSmug6"),
        ("bearer_dquote_tok", _join('Bearer "', 'dqBearer1"'), "dqBearer1"),
        ("bearer_squote_tok", _join("Bearer '", "sqBearer1'"), "sqBearer1"),
        ("bearer_json_esc_tok", _join('{"msg": "Bearer \\"', 'escBearer1\\""}'), "escBearer1"),
        ("bearer_nospace_red", _join("Bearer [REDACTED]", "nsBearer1"), "nsBearer1"),
        ("basic_dquote_tok", _join('Basic "', 'dqBasic1"'), "dqBasic1"),
        ("cli_token_flag", _join("curl --to", "ken ", "cliTokVal1 --url x"), "cliTokVal1"),
        ("cli_api_key_flag", _join("cmd --api-key ", "cliApiKeyVal2"), "cliApiKeyVal2"),
        ("cli_ks_pass_flag", _join("cmd --ks-pass pass:", "cliKsPassVal3"), "cliKsPassVal3"),
        ("cli_key_pass_flag", _join("cmd --key-pass pass:", "cliKeyPassVal4"), "cliKeyPassVal4"),
        ("cli_token_quoted", _join("cmd --to", 'ken "', 'cliQuotedVal5"'), "cliQuotedVal5"),
        ("cli_token_red_smug", _join("cmd --to", "ken [REDACTED]", "cliSmugVal6 --url x"), "cliSmugVal6"),
        ("unicode_i_align", _join("İ https://", "alice", ":", "uniPwVal7", "@host.example/path"), "uniPwVal7"),
    ]
    for cid, raw, secret in cases:
        out = mod._sanitize_diag(raw)
        assert secret not in out, f"{cid} leaked secret: {out!r}"
        assert "[REDACTED]" in out, f"{cid} missing [REDACTED]: {out!r}"
        assert "]]" not in out, f"{cid} doubled bracket: {out!r}"
        assert "[REDACTED][REDACTED]" not in out, f"{cid} repeated REDACTED: {out!r}"
        assert mod._sanitize_diag(out) == out, f"{cid} not idempotent: {out!r}"

    benign = [
        "exit code: 1",
        "exit code=1",
        "duplicate key: foo",
        "tests pass: 10",
        "mailto%3Aops%40example.com",
        "https://app.example/cb?next=https%3A%2F%2Fhost.example%2Fpath%3Femail%3Dops%40example.com",
        "https://api.example.com/v1/items?page=2&limit=50",
        "apksigner sign --ks-pass env:AGENT_STORE_PASS --key-pass env:AGENT_KEY_PASS",
        "cmd --token --verbose",
    ]
    for msg in benign:
        assert mod._sanitize_diag(msg) == msg


def test_wave2_io_reap_and_sign_secrets_hardening(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # _ensure_private_dir propagates unexpected fchmod errors instead of swallowing them.
    priv_dir = tmp_path / "priv"
    priv_dir.mkdir()

    def boom_fchmod(fd: int, mode: int) -> None:
        raise OSError(1, "Operation not permitted")

    with monkeypatch.context() as mp:
        mp.setattr(mod.os, "fchmod", boom_fchmod)
        with pytest.raises(mod.FetchSignError, match="cannot set private permissions"):
            mod._ensure_private_dir(priv_dir, "private dir")

    # _fsync_parent_dir rejects symlinked parent directories using O_NOFOLLOW.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(mod.FetchSignError, match="symlink"):
        mod._fsync_parent_dir(sym_dir, "output directory")

    # _reap_process never calls os.killpg or proc.kill() for non-int or pid <= 1.
    killpg_calls: list[tuple[int, int]] = []

    def spy_killpg(pid: int, sig: int) -> None:
        killpg_calls.append((pid, sig))

    monkeypatch.setattr(mod.os, "killpg", spy_killpg)
    for bad_pid in (0, -1, 1, True):

        class _FakeProc:
            def __init__(self, p) -> None:
                self.pid = p
                self.killed = False

            def poll(self):
                return None

            def kill(self) -> None:
                self.killed = True

            def wait(self, timeout=None) -> int:
                return 0

        fp = _FakeProc(bad_pid)
        mod._reap_process(fp, force_kill=True, deadline=time.monotonic() + 1.0)
        assert not killpg_calls
        assert not fp.killed

    # main() passes sign_secrets on FetchSignError and preserves default alias "agent" in diagnostics.
    out_dir = tmp_path / "release"
    keystore = tmp_path / "local.jks"
    keystore.write_bytes(b"ks-bytes")
    fake_signer = _make_fake_sdk(tmp_path) / "build-tools" / "34.0.0" / "apksigner"
    unsigned_bytes = b"unsigned-payload"
    unsigned_sha = hashlib.sha256(unsigned_bytes).hexdigest()
    custom_ks_pw = _join("custom_", "ks_pw_", "987654")

    monkeypatch.setattr(mod, "OUT", out_dir)
    monkeypatch.setattr(mod, "KEYSTORE", keystore)
    monkeypatch.setattr(mod, "apksigner", lambda: fake_signer)
    monkeypatch.setenv("STAYTURGID_AGENT_KEYSTORE_PASSWORD", custom_ks_pw)
    monkeypatch.setenv("STAYTURGID_AGENT_KEY_PASSWORD", custom_ks_pw)
    monkeypatch.setenv("AGENT_KEY_ALIAS", "agent")

    def fake_run_process(argv: list[str], *, env=None, timeout=120.0, max_bytes=mod.MAX_SUBPROCESS_BYTES):
        if argv[1:3] == ["run", "list"]:
            return mod.subprocess.CompletedProcess(argv, 0, json.dumps([{"databaseId": 55}]), "")
        if argv[1:3] == ["run", "download"]:
            dl_dir = Path(argv[argv.index("-D") + 1])
            (dl_dir / mod.UNSIGNED).write_bytes(unsigned_bytes)
            (dl_dir / (mod.UNSIGNED + ".sha256")).write_text(f"{unsigned_sha}  {mod.UNSIGNED}\n", encoding="utf-8")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1] == "sign":
            Path(argv[argv.index("--out") + 1]).write_bytes(b"signed-payload")
            return mod.subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1] == "verify":
            return mod.subprocess.CompletedProcess(argv, 0, f"Signer #1 certificate SHA-256 digest: {_VALID_PIN}\n", "")
        raise AssertionError(f"unexpected call: {argv}")

    def boom_install(src: Path, dest: Path, *, mode: int = 0o600, label: str = "signed APK") -> None:
        raise mod.FetchSignError(f"agent install failed with {custom_ks_pw}")

    monkeypatch.setattr(mod, "_run_process", fake_run_process)
    monkeypatch.setattr(mod, "_atomic_install_file", boom_install)
    with pytest.raises(SystemExit) as exc_info:
        mod.main([_VALID_SHA])
    msg = str(exc_info.value)
    assert custom_ks_pw not in msg
    assert "agent install failed" in msg


def test_sanitizer_truncation_after_redaction() -> None:
    secret = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    out = mod._sanitize_diag(f"error prefix {secret}", max_len=32)
    assert len(out) <= 32
    assert "AbCdEfGh" not in out
