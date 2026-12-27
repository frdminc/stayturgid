"""Comprehensive security and contract tests for control/tools/native-agent/ci_fetch_sign.py."""

from __future__ import annotations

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
# Diagnostic sanitizer delegation & active-secret tests
# ---------------------------------------------------------------------------


def test_sanitize_diag_delegates_to_diag_redact(monkeypatch: pytest.MonkeyPatch) -> None:
    import diag_redact

    lib_dir = str(REPO / "control" / "lib")
    assert lib_dir in sys.path
    assert mod._shared_sanitize_diagnostic is diag_redact.sanitize_diagnostic
    assert mod._REDACTED == diag_redact.REDACTED

    before = sys.path.count(lib_dir)
    _load_module("ci_fetch_sign_reload_check", SCRIPT_PATH)
    assert sys.path.count(lib_dir) == before

    calls: list[tuple[object, int | None, bool]] = []

    def fake_shared(value: object, *, max_len: int | None = None, single_line: bool = True) -> str:
        calls.append((value, max_len, single_line))
        return "delegated"

    monkeypatch.setattr(mod, "_shared_sanitize_diagnostic", fake_shared)
    assert mod._sanitize_diag("hello") == "delegated"
    assert mod._sanitize_diag("world", max_len=42) == "delegated"
    assert mod._sanitize_diag("unbounded", max_len=None) == "delegated"
    assert mod._sanitize_diag("zero", max_len=0) == "delegated"
    assert mod._sanitize_diag("err val_99", secrets=("val_99",), max_len=40) == "delegated"
    assert calls == [
        ("hello", mod.MAX_DIAGNOSTIC_LEN, True),
        ("world", 42, True),
        ("unbounded", None, True),
        ("zero", 0, True),
        ("err [REDACTED]", 50, True),
    ]


def test_sanitize_diag_active_secrets_and_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    raw_pw = _join("ks ", "pw/", "demo1")
    monkeypatch.setenv("STAYTURGID_AGENT_KEYSTORE_PASSWORD", raw_pw)
    active = mod._active_secrets(extra_secrets=(_join("extra", "_val_", "2"),))
    assert raw_pw in active
    assert "ks%20pw%2Fdemo1" in active
    assert "ks+pw%2Fdemo1" in active
    assert "extra_val_2" in active

    dyn_secret = _join("dyn_", "val_demo", "_99")
    assert dyn_secret not in mod._sanitize_diag(f"err {dyn_secret}", secrets=(dyn_secret,))
    assert "[REDACTED]" in mod._sanitize_diag(f"err {dyn_secret}", secrets=(dyn_secret,))

    esc_secret = _join("esc\x1b", "[31m", "val_88")
    esc_out = mod._sanitize_diag(f"err {esc_secret}", secrets=(esc_secret,))
    assert "val_88" not in esc_out and "[REDACTED]" in esc_out

    zwsp_hidden = _join("err ", "dyn_", "\u200b", "val_demo", "_99")
    zwsp_out = mod._sanitize_diag(zwsp_hidden, secrets=(dyn_secret,))
    assert "val_demo" not in zwsp_out and "[REDACTED]" in zwsp_out

    # Active secret straddling max_len (raw and ZWSP-split) must not leak a prefix.
    boundary_raw = "a" * 28 + dyn_secret
    b_out = mod._sanitize_diag(boundary_raw, secrets=(dyn_secret,), max_len=32)
    assert len(b_out) <= 32
    assert "dyn_" not in b_out and "[RE" not in b_out

    boundary_zwsp = "a" * 28 + _join("dyn_", "\u200b", "val_demo", "_99")
    bz_out = mod._sanitize_diag(boundary_zwsp, secrets=(dyn_secret,), max_len=32)
    assert len(bz_out) <= 32
    assert "dyn_" not in bz_out and "[RE" not in bz_out

    assert mod._sanitize_diag("abc", max_len=0) == ""
    assert mod._sanitize_diag("abc", max_len=-5) == ""
    assert mod._sanitize_diag("abc", secrets=(dyn_secret,), max_len=0) == ""
    assert mod._sanitize_diag(None) == ""
    assert mod._sanitize_diag(b"ok\xff") == "ok\ufffd"

    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert mod._sanitize_diag(Unprintable()) == "<unprintable>"

    gh_tok = _join("gh", "p_", "a1b2c3d4e5", "f6g7h8i9j0", "k1l2m3n4o5", "p6q7r8")
    trunc = mod._sanitize_diag(f"error prefix {gh_tok}", max_len=32)
    assert len(trunc) <= 32
    assert "a1b2c3d4" not in trunc
    assert mod._sanitize_diag(trunc) == trunc


def test_sanitize_diag_redaction_stripping_and_preservation() -> None:
    import diag_redact

    sec = _join("val", "_demo_", "1234")
    gh_tok = _join("gh", "p_", "a1b2c3d4e5", "f6g7h8i9j0", "k1l2m3n4o5", "p6q7r8")
    sk_tok = _join("sk-", "proj-", "a1b2c3d4e5", "f6g7h8i9j0")
    pem_hdr = _join("-----BE", "GIN ", "PRI", "VATE ", "KEY-----")
    pem_ftr = _join("-----E", "ND ", "PRI", "VATE ", "KEY-----")
    pem_body = _join("MI", "IE", "test", "body", "1234")

    dirty = _join("pre\x1b[31m\x1b]0;title\x07\u202e\u200b\ud800\r\n", gh_tok, " post")
    cleaned = mod._sanitize_diag(dirty)
    assert "a1b2c3d4" not in cleaned
    assert "title" not in cleaned
    assert all(unicodedata.category(ch) not in _FORBIDDEN_CATS for ch in cleaned)
    assert "[REDACTED]" in cleaned
    assert mod._sanitize_diag(cleaned) == cleaned

    cases = [
        ("gh_tok", _join("err ", gh_tok), "a1b2c3d4e5"),
        ("sk_tok", _join("err ", sk_tok), "a1b2c3d4e5"),
        ("url_userinfo", _join("ht", "tps://alice:", sec, "@example.com/api"), sec),
        ("curl_u", _join("cu", "rl ", "-", "u alice:", sec, " https://example.com"), sec),
        ("curl_user", _join("cu", "rl ", "--", "user alice:", sec, " https://example.com"), sec),
        ("auth_hdr", _join("Author", "ization: Bea", "rer ", sec), sec),
        ("kv_pw", _join("pass", "word=", sec), sec),
        ("pem_block", _join("err ", pem_hdr, "\n", pem_body, "\n", pem_ftr, " end"), pem_body),
    ]
    for name, raw, leak in cases:
        out = mod._sanitize_diag(raw)
        assert leak not in out, f"leak:{name}: {out!r}"
        assert mod._REDACTED in out, f"missing_marker:{name}: {out!r}"
        assert out == diag_redact.sanitize_diagnostic(raw, max_len=mod.MAX_DIAGNOSTIC_LEN, single_line=True)
        assert mod._sanitize_diag(out) == out, f"idem:{name}: {out!r}"

    benign = [
        "run 42: signed app-release.apk",
        "SHA-256 mismatch for app-release-unsigned.apk",
        "HTTP 503 Service Unavailable",
        "Connection reset by peer (timeout=60s)",
        "apksigner sign --ks-pass env:AGENT_STORE_PASS --key-pass env:AGENT_KEY_PASS",
        "git@github.com:djbclark/stayturgid.git",
        "https://github.com/djbclark/stayturgid/actions/runs/42",
        "mailto:ops@example.com",
        _join("git push ", "-", "u origin master"),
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
